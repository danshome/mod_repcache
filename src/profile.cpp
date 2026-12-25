// SPDX-License-Identifier: Apache-2.0
#include "profile.hpp"
#include <chrono>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <vector>
#ifdef _WIN32
# include <windows.h>
# include <sddl.h>
# include <aclapi.h>
#else
# include <fcntl.h>
# include <sys/file.h>
# include <sys/stat.h>
# include <unistd.h>
#endif

namespace peer {
namespace fs=std::filesystem;
#ifdef _WIN32
// DPAPI protects a blob on disk. Limit who may read or replace it on the
// same machine, including after a manual backup restore or ACL change.
namespace {
// An elevated console can create files for a service running under another
// token. Give Administrators explicit ownership in that case. The interactive
// user's default owner can be a different SID from the service's token.
struct PrivateAccess {
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES),nullptr,FALSE};
    explicit PrivateAccess(bool directory) {
        alignas(DWORD) Byte admins[SECURITY_MAX_SID_SIZE];
        DWORD length=sizeof(admins);
        BOOL elevated=FALSE;
        require(CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins,&length) &&
                CheckTokenMembership(nullptr,admins,&elevated),"cannot check enrollment owner");
        const wchar_t* descriptor=directory
            ? (elevated ? L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
                        : L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")
            : (elevated ? L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
                        : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)");
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor,SDDL_REVISION_1,
                &attributes.lpSecurityDescriptor,nullptr)!=0,"cannot protect enrollment");
    }
    ~PrivateAccess() { LocalFree(attributes.lpSecurityDescriptor); }
    PrivateAccess(const PrivateAccess&)=delete;
    PrivateAccess& operator=(const PrivateAccess&)=delete;
};
bool restricted(HANDLE handle,bool directory) {
    PSECURITY_DESCRIPTOR descriptor=nullptr;
    PSID owner=nullptr;
    PACL acl=nullptr;
    if (GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                        &owner,nullptr,&acl,nullptr,&descriptor)!=ERROR_SUCCESS) return false;
    std::unique_ptr<void,decltype(&LocalFree)> release(descriptor,LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision=0;
    if (!owner || !acl || !acl->AceCount || !IsValidAcl(acl) ||
        !GetSecurityDescriptorControl(descriptor,&control,&revision) ||
        (directory && !(control&SE_DACL_PROTECTED))) return false;
    // For a service installation the owner is normally Administrators or
    // SYSTEM. A single-user process can also own its own enrollment.
    auto trusted=[](PSID sid) {
        return IsWellKnownSid(sid,WinLocalSystemSid) || IsWellKnownSid(sid,WinBuiltinAdministratorsSid);
    };
    if (!trusted(owner)) {
        HANDLE token=nullptr;
        if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return false;
        alignas(TOKEN_USER) Byte storage[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE];
        DWORD n=0;
        bool self=GetTokenInformation(token,TokenUser,storage,sizeof(storage),&n) &&
                  EqualSid(owner,reinterpret_cast<TOKEN_USER*>(storage)->User.Sid);
        CloseHandle(token);
        if (!self) return false;
    }
    PSID rights=nullptr;
    if (!ConvertStringSidToSidW(L"S-1-3-4",&rights)) return false;
    std::unique_ptr<void,decltype(&LocalFree)> release_rights(rights,LocalFree);
    for (DWORD n=0;n<acl->AceCount;++n) {
        void* entry=nullptr;
        if (!GetAce(acl,n,&entry)) return false;
        auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE) return false;
        auto* sid=&ace->SidStart;
        if (!trusted(sid) && !EqualSid(sid,owner) && !EqualSid(sid,rights)) return false;
    }
    return true;
}
}
bool protected_file(HANDLE file) { return restricted(file,false); }
HANDLE new_private_file(const wchar_t* path) {
    PrivateAccess access(false);
    return CreateFileW(path,GENERIC_WRITE,0,&access.attributes,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);
}
namespace {
// Owns a handle: closed when it goes, never copied.
struct HandleClose { void operator()(HANDLE h) const { CloseHandle(h); } };
using Handle=std::unique_ptr<void,HandleClose>;
Handle own(HANDLE h) { return Handle(h==INVALID_HANDLE_VALUE?nullptr:h); }
// FileRenameInfoEx and its flags (Windows 10); older headers lack them, so
// they are written out here with their documented values.
constexpr DWORD rename_replace_if_exists=0x1, rename_posix_semantics=0x2;
constexpr int file_rename_info_ex=22;
// FILE_RENAME_INFO with the Flags member of the Ex form, as the system lays
// it out: a DWORD where older headers have a BOOLEAN.
struct RenameInfoEx {
    DWORD flags;
    HANDLE root;
    DWORD name_bytes;
    WCHAR name[1];
};
#ifdef _MSC_VER   // the SDK's FILE_RENAME_INFO; a wrong layout would only fall back
static_assert(offsetof(RenameInfoEx,root)==offsetof(FILE_RENAME_INFO,RootDirectory) &&
              offsetof(RenameInfoEx,name_bytes)==offsetof(FILE_RENAME_INFO,FileNameLength) &&
              offsetof(RenameInfoEx,name)==offsetof(FILE_RENAME_INFO,FileName) &&
              sizeof(RenameInfoEx)==sizeof(FILE_RENAME_INFO),"FILE_RENAME_INFO layout");
#endif
Replaced move_file(const fs::path& from, const fs::path& to, DWORD flags, unsigned long& error) {
    if (MoveFileExW(from.c_str(),to.c_str(),flags|MOVEFILE_WRITE_THROUGH)!=0) return Replaced::yes;
    error=GetLastError();
    return Replaced::no;
}
}
Read read_checked_file(const fs::path& path, size_t max, bool owner_only, std::vector<unsigned char>& out,
                       unsigned long& error) {
    const Handle file=own(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                                      nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,
                                      nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!file || !GetFileInformationByHandle(file.get(),&info)) {
        error=GetLastError();
        return Read::unreadable;
    }
    if (GetFileType(file.get())!=FILE_TYPE_DISK || (owner_only && !protected_file(file.get())) ||
        (info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) ||
        info.nNumberOfLinks>1 || info.nFileSizeHigh!=0 || info.nFileSizeLow==0 || info.nFileSizeLow>max)
        return Read::unsafe;
    out.resize(info.nFileSizeLow);
    DWORD n=0;
    if (!ReadFile(file.get(),out.data(),info.nFileSizeLow,&n,nullptr)) {
        error=GetLastError();
        return Read::unreadable;
    }
    return n==info.nFileSizeLow?Read::ok:Read::unsafe;   // shorter than it said: changed while read
}
// With POSIX semantics, a target that a reader holds open (sharing delete)
// is replaced, which MoveFileExW cannot do; the handle, opened write-through,
// is then flushed, to give what MOVEFILE_WRITE_THROUGH is asked for. Where
// the system or volume does not take that request, as on an older Windows
// or a non-NTFS volume, or from cannot be opened for it, MoveFileExW with
// MOVEFILE_WRITE_THROUGH is used. The name and buffer are made before the
// handle is opened.
Replaced replace_file(const fs::path& from, const fs::path& to, unsigned long& error) {
    // A null RootDirectory takes a fully qualified name.
    const std::wstring name=fs::absolute(to).wstring();
    const size_t name_bytes=name.size()*sizeof(WCHAR);
    std::vector<unsigned char> buffer(offsetof(RenameInfoEx,name)+name_bytes+sizeof(WCHAR));
    auto* info=reinterpret_cast<RenameInfoEx*>(buffer.data());
    info->flags=rename_replace_if_exists|rename_posix_semantics;
    info->root=nullptr;
    info->name_bytes=static_cast<DWORD>(name_bytes);
    std::memcpy(info->name,name.c_str(),name_bytes+sizeof(WCHAR));
    if (const Handle file=own(CreateFileW(from.c_str(),DELETE|GENERIC_WRITE|SYNCHRONIZE,
                                          FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                                          FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH,nullptr))) {
        if (SetFileInformationByHandle(file.get(),static_cast<FILE_INFO_BY_HANDLE_CLASS>(file_rename_info_ex),
                                       info,static_cast<DWORD>(buffer.size()))!=0) {
            if (FlushFileBuffers(file.get())!=0) return Replaced::yes;
            error=GetLastError();
            return Replaced::unflushed;
        }
        error=GetLastError();
        if (error!=ERROR_INVALID_PARAMETER && error!=ERROR_NOT_SUPPORTED && error!=ERROR_INVALID_FUNCTION)
            return Replaced::no;
    }
    return move_file(from,to,MOVEFILE_REPLACE_EXISTING,error);
}
#endif
void prepare_directory(const std::string& dir, bool create) {
    fs::path path(dir);
    require(path.is_absolute() && path==path.lexically_normal() && dir.size()<1024,
            "expected a dedicated absolute directory");
#ifdef _WIN32
    require(dir.size()<150 && dir.size()>=3 && dir[1]==':' &&
            GetDriveTypeW(path.root_path().c_str())==DRIVE_FIXED,
            "use a private directory on a local disk");
    if (create) {
        PrivateAccess access(true);
        require(CreateDirectoryW(path.c_str(),&access.attributes)!=0,"use a new private directory");
    }
    DWORD flags=GetFileAttributesW(path.c_str());
    require(flags!=INVALID_FILE_ATTRIBUTES && (flags&FILE_ATTRIBUTE_DIRECTORY) &&
            !(flags&FILE_ATTRIBUTE_REPARSE_POINT),"unsafe enrollment path");
    HANDLE folder=CreateFileW(path.c_str(),READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                              nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    require(folder!=INVALID_HANDLE_VALUE,"cannot check enrollment access");
    bool private_acl=restricted(folder,true);
    CloseHandle(folder);
    require(private_acl,"unsafe enrollment permissions");
#else
    if (create) require(mkdir(dir.c_str(),0700)==0,"use a new private directory");
    struct stat st{};
    require(lstat(dir.c_str(),&st)==0 && S_ISDIR(st.st_mode) &&
            st.st_uid==geteuid() && !(st.st_mode&077),"unsafe enrollment path");
#endif
}
struct Instance::Impl {
#ifdef _WIN32
    HANDLE file=INVALID_HANDLE_VALUE;
    ~Impl(){ if (file!=INVALID_HANDLE_VALUE) CloseHandle(file); }
#else
    int file=-1;
    ~Impl(){ if (file>=0) close(file); }
#endif
};
Instance::~Instance()=default;
Instance::Instance(const std::string& dir):impl(std::make_unique<Impl>()) {
    prepare_directory(dir,false);
    auto lock=fs::path(dir)/"instance.lock";
#ifdef _WIN32
    impl->file=CreateFileW(lock.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    require(impl->file!=INVALID_HANDLE_VALUE,"instance already active");
#else
    impl->file=::open(lock.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    require(impl->file>=0 && flock(impl->file,LOCK_EX|LOCK_NB)==0,"instance already active");
#endif
}
void Profile::validate() const {
    Address a(local),b(remote);
    require(local!=remote && created && cluster!=Pin{} && key_name!=Pin{} &&
        local_pin!=Pin{} && remote_pin!=Pin{} && local_pin!=remote_pin &&
        (staged_name==Pin{})==(staged_pin==Pin{}) &&
        (staged_name==Pin{} || retired==Pin{}) && staged_name!=key_name &&
        staged_pin!=local_pin && staged_pin!=remote_pin &&
        remote_next!=remote_pin && remote_next!=local_pin && key_name!=retired,
        "invalid enrollment record");
}
Profile Profile::load(const std::string& dir) {
    prepare_directory(dir,false);
    auto path=fs::path(dir)/"peer.conf";
    require(fs::is_regular_file(fs::symlink_status(path)) && fs::file_size(path)<2048,
            "missing or unsafe enrollment record");
#ifndef _WIN32
    // At most one link: a hard link is refused, but a lookup that meets a save's
    // rename can see the replaced file with none.
    struct stat mode{};
    require(lstat(path.c_str(),&mode)==0 && mode.st_uid==geteuid() &&
            (mode.st_mode&077)==0 && mode.st_nlink<=1,"unsafe enrollment permissions");
#endif
#ifdef _WIN32
    // Read through one checked handle that shares delete, so that a save can
    // replace the file while it is read (replace_file).
    std::vector<unsigned char> bytes;
    unsigned long error=0;
    const Read read=read_checked_file(path,2047,false,bytes,error);
    if (read==Read::unreadable) throw SystemError("cannot read peer settings",error);
    require(read==Read::ok,"invalid peer settings");
    std::istringstream in(std::string(bytes.begin(),bytes.end()));
#else
    std::ifstream in(path,std::ios::binary);
#endif
    std::string format,role,tail;
    Profile p;
    p.directory=dir;
    require(bool(in>>format>>role>>p.local>>p.remote>>p.created) &&
            format=="rcp2" && (role=="primary" || role=="replica"),"invalid peer settings");
    p.primary=role=="primary";
    for (auto field:{&p.cluster,&p.key_name,&p.local_pin,&p.remote_pin,
                     &p.staged_name,&p.staged_pin,&p.remote_next,&p.retired}) {
        std::string text;
        require(bool(in>>text),"incomplete enrollment");
        *field=parse_id<Pin>(text);
    }
    require(!(in>>tail) && in.eof(),"unrecognized settings");
    p.validate();
    return p;
}
void Profile::save(bool first) const {
    validate();
    prepare_directory(directory,false);
    auto file=fs::path(directory)/"peer.conf";
    auto temp=fs::path(directory)/("write-"+hex(random_id()).substr(0,16));
    require(!first || !fs::exists(file),"already enrolled");
    std::ostringstream out;
    out<<"rcp2 "<<(primary?"primary":"replica")<<" "<<local<<" "<<remote<<" "<<created<<"\n";
    for (const auto& field:{cluster,key_name,local_pin,remote_pin,
                            staged_name,staged_pin,remote_next,retired}) out<<hex(field)<<"\n";
    const auto data=out.str();
#ifdef _WIN32
    // The temp file goes on every way out; after a replace its name is gone
    // already, and the delete finds nothing.
    struct TempFile {
        const fs::path& path;
        ~TempFile() { DeleteFileW(path.c_str()); }
    } cleanup{temp};
    unsigned long error=0;
    bool ok=false;
    {
        const Handle h=own(new_private_file(temp.c_str()));
        if (!h) throw SystemError("cannot stage settings",GetLastError());
        DWORD wrote=0;
        ok=WriteFile(h.get(),data.data(),static_cast<DWORD>(data.size()),&wrote,nullptr)!=0;
        if (!ok) error=GetLastError();
        else if (wrote!=data.size()) {
            ok=false;
            error=ERROR_WRITE_FAULT;   // a short write sets no error of its own
        } else if (!FlushFileBuffers(h.get())) {
            ok=false;
            error=GetLastError();
        }
    }
    // The first save must not replace anything; a later one replaces the
    // record even while a reader holds it (replace_file).
    const Replaced done=!ok?Replaced::no:first?move_file(temp,file,0,error):replace_file(temp,file,error);
    // The new record is in place but its rename may not be on the disk yet.
    if (done==Replaced::unflushed) throw SystemError("settings saved but not flushed",error);
    if (done!=Replaced::yes) throw SystemError("cannot save settings",error);
#else
    int fd=::open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if (fd<0) throw SystemError("cannot stage settings",static_cast<uint64_t>(errno));
    const ssize_t wrote=write(fd,data.data(),data.size());
    bool ok=wrote==static_cast<ssize_t>(data.size());
    int error=ok?0:wrote<0?errno:EIO;   // a short write sets no errno of its own
    if (ok && fsync(fd)!=0) {
        ok=false;
        error=errno;
    }
    if (close(fd)!=0 && ok) {
        ok=false;
        error=errno;
    }
    if (ok && ::rename(temp.c_str(),file.c_str())!=0) {
        ok=false;
        error=errno;
    }
    if (!ok) {
        ::unlink(temp.c_str());
        throw SystemError("cannot save settings",static_cast<uint64_t>(error));
    }
    int parent=::open(directory.c_str(),O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    if (parent<0) throw SystemError("settings not durable",static_cast<uint64_t>(errno));
    const int status=fsync(parent);
    const int sync_error=errno;
    close(parent);
    if (status!=0) throw SystemError("settings not durable",static_cast<uint64_t>(sync_error));
#endif
}
} // namespace peer
