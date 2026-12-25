// SPDX-License-Identifier: Apache-2.0
#include "profile.hpp"
#include <chrono>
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
// FileRenameInfoEx and its flags (Windows 10 1809 and later); older headers
// lack them, so they are written out here with their documented values.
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
// Closes a handle when it goes out of scope.
struct HandleCloser {
    HANDLE h;
    ~HandleCloser() { if (h!=INVALID_HANDLE_VALUE) CloseHandle(h); }
};
// What replace_file did: nothing (temp is still there), the replace, or the
// replace without the flush that makes it durable (temp is gone, the new
// record is in place).
enum class Replaced { no, yes, unflushed };
}
// Puts temp in place of target, written through as MOVEFILE_WRITE_THROUGH
// would. With POSIX semantics, a target that a reader holds open (sharing
// delete) is replaced, which MoveFileExW cannot do; the handle is then
// flushed, which makes the rename durable. Where the system or volume does
// not take that request, as on an older Windows or a non-NTFS volume,
// MoveFileExW with MOVEFILE_WRITE_THROUGH is used. The name and buffer are
// made before any handle is opened, and the handle is closed on every path.
static Replaced replace_file(const fs::path& temp, const fs::path& target) {
    // A null RootDirectory takes a fully qualified name.
    const std::wstring name=fs::absolute(target).wstring();
    const size_t name_bytes=name.size()*sizeof(WCHAR);
    std::vector<unsigned char> buffer(offsetof(RenameInfoEx,name)+name_bytes+sizeof(WCHAR));
    auto* info=reinterpret_cast<RenameInfoEx*>(buffer.data());
    info->flags=rename_replace_if_exists|rename_posix_semantics;
    info->root=nullptr;
    info->name_bytes=static_cast<DWORD>(name_bytes);
    std::memcpy(info->name,name.c_str(),name_bytes+sizeof(WCHAR));
    {
        HandleCloser file{CreateFileW(temp.c_str(),DELETE|GENERIC_WRITE|SYNCHRONIZE,
                                      FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH,nullptr)};
        if (file.h!=INVALID_HANDLE_VALUE) {
            if (SetFileInformationByHandle(file.h,static_cast<FILE_INFO_BY_HANDLE_CLASS>(file_rename_info_ex),
                                           info,static_cast<DWORD>(buffer.size()))!=0)
                return FlushFileBuffers(file.h)!=0?Replaced::yes:Replaced::unflushed;
            const DWORD error=GetLastError();
            if (error!=ERROR_INVALID_PARAMETER && error!=ERROR_NOT_SUPPORTED && error!=ERROR_INVALID_FUNCTION)
                return Replaced::no;
        }
    }
    return MoveFileExW(temp.c_str(),target.c_str(),MOVEFILE_WRITE_THROUGH|MOVEFILE_REPLACE_EXISTING)!=0
        ?Replaced::yes:Replaced::no;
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
    struct stat mode{};
    require(lstat(path.c_str(),&mode)==0 && mode.st_uid==geteuid() &&
            (mode.st_mode&077)==0 && mode.st_nlink==1,"unsafe enrollment permissions");
#endif
#ifdef _WIN32
    // Read with delete shared, and closed before parsing, so that a save can
    // replace the file while it is read (replace_file). The handle is checked
    // as the key's is (tls.cpp restore): a regular file on a disk, no reparse
    // point, one link.
    std::string text;
    {
        HANDLE h=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                             nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        require(h!=INVALID_HANDLE_VALUE,"invalid peer settings");
        char buffer[2048];
        BY_HANDLE_FILE_INFORMATION info{};
        DWORD n=0;
        const bool ok=GetFileType(h)==FILE_TYPE_DISK && GetFileInformationByHandle(h,&info) &&
            !(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) &&
            info.nNumberOfLinks==1 && info.nFileSizeHigh==0 && info.nFileSizeLow<sizeof buffer &&
            ReadFile(h,buffer,info.nFileSizeLow,&n,nullptr) && n==info.nFileSizeLow;
        CloseHandle(h);
        require(ok,"invalid peer settings");
        text.assign(buffer,n);
    }
    std::istringstream in(text);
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
    auto h=new_private_file(temp.c_str());
    require(h!=INVALID_HANDLE_VALUE,"cannot stage settings");
    DWORD wrote=0;
    bool ok=WriteFile(h,data.data(),static_cast<DWORD>(data.size()),&wrote,nullptr) &&
            wrote==data.size() && FlushFileBuffers(h);
    CloseHandle(h);
    // The first save must not replace anything; a later one replaces the
    // record even while a reader holds it (replace_file). On any failure
    // before the record is in place, the temp file goes, thrown or not.
    Replaced done=Replaced::no;
    if (ok) {
        try {
            done=first?(MoveFileExW(temp.c_str(),file.c_str(),MOVEFILE_WRITE_THROUGH)!=0?Replaced::yes:Replaced::no):
                       replace_file(temp,file);
        } catch (...) {
            DeleteFileW(temp.c_str());
            throw;
        }
    }
    // The new record is in place but its rename may not be on the disk yet:
    // nothing is deleted, and the caller hears of it.
    if (done==Replaced::unflushed) throw Error("settings saved but not flushed");
    if (done!=Replaced::yes) {
        DeleteFileW(temp.c_str());
        throw Error("cannot save settings");
    }
#else
    int fd=::open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    require(fd>=0,"cannot stage settings");
    bool ok=write(fd,data.data(),data.size())==static_cast<ssize_t>(data.size()) && fsync(fd)==0;
    ok=close(fd)==0 && ok;
    if (!ok || ::rename(temp.c_str(),file.c_str())!=0) {
        ::unlink(temp.c_str());
        throw Error("cannot save settings");
    }
    int parent=::open(directory.c_str(),O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    require(parent>=0,"settings not durable");
    int status=fsync(parent);
    close(parent);
    require(status==0,"settings not durable");
#endif
}
} // namespace peer
