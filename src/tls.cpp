// SPDX-License-Identifier: Apache-2.0
#include "profile.hpp"
#include "stream.hpp"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cstdio>
#include <exception>
#include <utility>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
# error "Peer TLS requires OpenSSL 3.5 or newer"
#endif
#ifdef _WIN32
# include <windows.h>
# include <dpapi.h>
# include <filesystem>
#else
# include <fcntl.h>
# include <sys/stat.h>
# include <unistd.h>
#endif

namespace peer {
namespace {
template<class T, auto destroy> struct Free {
    void operator()(T* p) const { if (p) destroy(p); }
};
template<class T, auto destroy> using Owned=std::unique_ptr<T,Free<T,destroy>>;
using Cert=Owned<X509,X509_free>;
using Key=Owned<EVP_PKEY,EVP_PKEY_free>;
using File=Owned<FILE,fclose>;
using Context=Owned<SSL_CTX,SSL_CTX_free>;
using Session=Owned<SSL,SSL_free>;

Pin public_id(EVP_PKEY* key) {
    unsigned char* bytes=nullptr;
    int len=i2d_PUBKEY(key,&bytes);
    require(len>0,"cannot encode public key");
    Bytes der(bytes,bytes+len);
    OPENSSL_free(bytes);
    return sha384(der);
}

Cert certificate(EVP_PKEY* key) {
    Cert cert(X509_new());
    require(cert && X509_set_version(cert.get(),2)==1,"certificate allocation");
    const auto serial=random_id();
    Owned<BIGNUM,BN_free> number(BN_bin2bn(serial.data(),16,nullptr));
    auto* subject=X509_get_subject_name(cert.get());
    require(number && BN_to_ASN1_INTEGER(number.get(),X509_get_serialNumber(cert.get())) &&
            X509_gmtime_adj(X509_getm_notBefore(cert.get()),-300) &&
            X509_gmtime_adj(X509_getm_notAfter(cert.get()),86400L*90) &&
            X509_set_pubkey(cert.get(),key)==1 &&
            X509_NAME_add_entry_by_txt(subject,"CN",MBSTRING_ASC,
                reinterpret_cast<const Byte*>("cache-peer.invalid"),-1,-1,0)==1 &&
            X509_set_issuer_name(cert.get(),subject)==1,"certificate initialization");
    auto add=[&](int nid,const char* value) {
        Owned<X509_EXTENSION,X509_EXTENSION_free> ext(
            X509V3_EXT_conf_nid(nullptr,nullptr,nid,const_cast<char*>(value)));
        require(ext && X509_add_ext(cert.get(),ext.get(),-1)==1,"certificate extension");
    };
    add(NID_basic_constraints,"critical,CA:FALSE");
    add(NID_key_usage,"critical,digitalSignature");
    add(NID_ext_key_usage,"serverAuth,clientAuth");
    require(X509_sign(cert.get(),key,nullptr)>0,"certificate signing");
    return cert;
}

// The partner is a single pinned end entity, never a system trust anchor.
// An untrusted self-signature is the only exception, verified again after TLS.
int verify(int ok, X509_STORE_CTX* chain) {
    return X509_STORE_CTX_get_error_depth(chain)==0 &&
           (ok || X509_STORE_CTX_get_error(chain)==X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
}
}

Id random_id() {
    Id id;
    require(RAND_bytes(id.data(),static_cast<int>(id.size()))==1,"random unavailable");
    return id;
}
Id sha256(const Bytes& bytes) {
    Id id;
    require(EVP_Digest(bytes.data(),bytes.size(),id.data(),nullptr,EVP_sha256(),nullptr)==1,
            "digest unavailable");
    return id;
}

Pin random_nonce() {
    Pin id;
    require(RAND_bytes(id.data(),static_cast<int>(id.size()))==1,"random unavailable");
    return id;
}
Pin sha384(const Bytes& bytes) {
    Pin digest;
    require(EVP_Digest(bytes.data(),bytes.size(),digest.data(),nullptr,EVP_sha384(),nullptr)==1,
            "SHA-384 unavailable");
    return digest;
}

struct Identity::Impl {
    Key private_key;
    Cert cert;
    explicit Impl(Key k):private_key(std::move(k)),cert(certificate(private_key.get())) {}
};
#ifdef _WIN32
bool protected_file(HANDLE file);
HANDLE new_private_file(const wchar_t* path);
// Machine DPAPI allows the enrollment console and the service to share
// sealed material. The private directory's DACL is essential because a
// machine-scoped blob can be opened by other local accounts if copied.
namespace {
struct Clear {
    Byte* data=nullptr;
    size_t size=0;
    explicit Clear(size_t n):data(static_cast<Byte*>(OPENSSL_malloc(n))),size(n) {
        require(data!=nullptr,"key buffer allocation failed");
    }
    Clear(const Clear&)=delete;
    Clear& operator=(const Clear&)=delete;
    ~Clear() { OPENSSL_clear_free(data,size); }
};
struct Blob {
    DATA_BLOB blob{};
    Blob()=default;
    Blob(const Blob&)=delete;
    Blob& operator=(const Blob&)=delete;
    ~Blob() {
        if (blob.pbData) {
            SecureZeroMemory(blob.pbData,blob.cbData);
            LocalFree(blob.pbData);
        }
    }
};
using Path=std::filesystem::path;
Path path(const std::string& dir,const std::string& name) {
    prepare_directory(dir,false);
    parse_id<Pin>(name);
    return Path(dir)/(name+".dpapi");
}
void persist(const Path& file, EVP_PKEY* key) {
    int n=i2d_PrivateKey(key,nullptr);
    require(n>0 && n<32768,"cannot size identity");
    Clear buffer(static_cast<size_t>(n));
    Byte* out=buffer.data;
    require(i2d_PrivateKey(key,&out)==n,"cannot encode identity");
    DATA_BLOB plain{static_cast<DWORD>(n),buffer.data};
    Blob sealed;
    require(CryptProtectData(&plain,nullptr,nullptr,nullptr,nullptr,
            CRYPTPROTECT_LOCAL_MACHINE|CRYPTPROTECT_UI_FORBIDDEN,&sealed.blob)!=0,
            "machine key protection unavailable");
    HANDLE handle=new_private_file(file.c_str());
    require(handle!=INVALID_HANDLE_VALUE,"identity creation failed");
    DWORD wrote=0;
    bool ok=WriteFile(handle,sealed.blob.pbData,sealed.blob.cbData,&wrote,nullptr) &&
            wrote==sealed.blob.cbData && FlushFileBuffers(handle);
    CloseHandle(handle);
    if (!ok) {
        DeleteFileW(file.c_str());
        throw Error("cannot persist protected identity");
    }
}
Key restore(const Path& file) {
    Bytes encrypted(65536);
    // Delete is shared too, so that a read never makes the retirement of this
    // key (Identity::remove) fail.
    HANDLE handle=CreateFileW(file.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    require(handle!=INVALID_HANDLE_VALUE,"identity unavailable");
    BY_HANDLE_FILE_INFORMATION info{};
    DWORD n=0;
    bool ok=GetFileType(handle)==FILE_TYPE_DISK && protected_file(handle) && GetFileInformationByHandle(handle,&info) &&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) &&
        info.nNumberOfLinks==1 && info.nFileSizeHigh==0 && info.nFileSizeLow>0 &&
        info.nFileSizeLow<=encrypted.size() &&
        ReadFile(handle,encrypted.data(),info.nFileSizeLow,&n,nullptr) && n==info.nFileSizeLow;
    CloseHandle(handle);
    require(ok,"unsafe identity file");
    DATA_BLOB sealed{n,encrypted.data()};
    Blob plain;
    require(CryptUnprotectData(&sealed,nullptr,nullptr,nullptr,nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,&plain.blob) && plain.blob.cbData && plain.blob.cbData<32768,
            "cannot open protected identity");
    const Byte* p=plain.blob.pbData;
    Key key(d2i_AutoPrivateKey(nullptr,&p,static_cast<long>(plain.blob.cbData)));
    require(key && p==plain.blob.pbData+plain.blob.cbData,"invalid protected identity");
    return key;
}
}
#else
namespace {
using Path=std::string;
Path path(const std::string& dir,const std::string& name) {
    prepare_directory(dir,false);
    parse_id<Pin>(name);
    return dir+"/"+name+".key";
}
void persist(const Path& file,EVP_PKEY* key) {
    int fd=::open(file.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    require(fd>=0,"identity creation failed");
    File out(fdopen(fd,"wb"));
    if (!out) ::close(fd);
    if (!out || PEM_write_PrivateKey(out.get(),key,nullptr,nullptr,0,nullptr,nullptr)!=1 ||
            fflush(out.get()) || fsync(fd)) {
        ::unlink(file.c_str());
        throw Error("cannot persist identity");
    }
}
Key restore(const Path& file) {
    int fd=::open(file.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    require(fd>=0,"identity unavailable");
    File in(fdopen(fd,"rb"));
    if (!in) ::close(fd);
    struct stat st{};
    require(in && !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
            st.st_uid==geteuid() && !(st.st_mode&077) && st.st_size>0 && st.st_size<32768,"unsafe identity file");
    return Key(PEM_read_PrivateKey(in.get(),nullptr,[](char*,int,int,void*){return 0;},nullptr));
}
}
#endif

Identity Identity::create(const std::string& dir,const std::string& name) {
    auto file=path(dir,name);
    Owned<EVP_PKEY_CTX,EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_from_name(nullptr,"ML-DSA-87",nullptr));
    EVP_PKEY* raw=nullptr;
    require(ctx && EVP_PKEY_keygen_init(ctx.get())==1 && EVP_PKEY_generate(ctx.get(),&raw)==1,
            "ML-DSA-87 key generation unavailable");
    Key key(raw);
    auto id=public_id(key.get());
    auto owner=std::make_shared<Impl>(std::move(key));
    persist(file,owner->private_key.get());
    return {std::move(owner),id};
}
Identity Identity::open(const std::string& dir,const std::string& name) {
    Key key=restore(path(dir,name));
    require(key && EVP_PKEY_is_a(key.get(),"ML-DSA-87"),"invalid identity");
    auto id=public_id(key.get());
    return {std::make_shared<Impl>(std::move(key)),id};
}
void Identity::remove(const std::string& dir,const std::string& name) {
    auto file=path(dir,name);
#ifdef _WIN32
    require(DeleteFileW(file.c_str()) || GetLastError()==ERROR_FILE_NOT_FOUND,"identity retirement failed");
#else
    require(!::unlink(file.c_str()) || errno==ENOENT,"identity retirement failed");
#endif
}

struct Channel::Impl {
    Socket socket;
    Context context;
    Session session;
    BIO *input=nullptr, *output=nullptr;
    explicit Impl(Socket&& s):socket(std::move(s)),context(SSL_CTX_new(TLS_method())) {}
    void flush(Deadline until) {
        Byte buffer[16384];
        while (BIO_ctrl_pending(output)) {
            int len=BIO_read(output,buffer,sizeof(buffer));
            require(len>0,"invalid encrypted output");
            socket.send_all(buffer,len,until);
        }
    }
    void step(int result,Deadline until) {
        int err=result>0 ? SSL_ERROR_NONE : SSL_get_error(session.get(),result);
        flush(until);
        if (err==SSL_ERROR_WANT_READ) {
            Byte buffer[16384];
            int n=static_cast<int>(socket.receive(buffer,sizeof(buffer),until));
            require(BIO_write(input,buffer,n)==n,"invalid encrypted input");
        } else require(err==SSL_ERROR_WANT_WRITE || err==SSL_ERROR_NONE,"TLS failure");
    }
    void send(const Byte* src,size_t len,Deadline until) {
        while (len) {
            ERR_clear_error();
            int n=SSL_write(session.get(),src,static_cast<int>(std::min<size_t>(len,16384)));
            step(n,until);
            if (n>0) { src+=n; len-=n; }
        }
    }
    void receive(Byte* dest,size_t len,Deadline until) {
        while (len) {
            ERR_clear_error();
            int n=SSL_read(session.get(),dest,static_cast<int>(len));
            step(n,until);
            if (n>0) { dest+=n; len-=n; }
        }
    }
};

namespace {
void configure(SSL_CTX* ctx,const Identity& ident) {
    require(ctx && ident.key && SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION)==1 &&
            SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION)==1 &&
            SSL_CTX_set_ciphersuites(ctx,"TLS_AES_256_GCM_SHA384")==1 &&
            SSL_CTX_set1_groups_list(ctx,"MLKEM1024")==1 &&
            SSL_CTX_set1_sigalgs_list(ctx,"mldsa87")==1 &&
            SSL_CTX_set1_client_sigalgs_list(ctx,"mldsa87")==1 &&
            SSL_CTX_set_max_early_data(ctx,0)==1 && SSL_CTX_set_num_tickets(ctx,0)==1 &&
            SSL_CTX_use_certificate(ctx,ident.key->cert.get())==1 &&
            SSL_CTX_use_PrivateKey(ctx,ident.key->private_key.get())==1 &&
            SSL_CTX_check_private_key(ctx)==1,"invalid TLS configuration");
    SSL_CTX_set_options(ctx,SSL_OP_NO_COMPRESSION|SSL_OP_NO_RENEGOTIATION|SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify_depth(ctx,0);
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,verify);
}

Pin check_peer(SSL* ssl,const Identity& ident,bool server,Channel::Purpose purpose,
               const Pin& expected,const Pin& pending) {
    const auto* cipher=SSL_get_current_cipher(ssl);
    const auto* group=SSL_get0_group_name(ssl);
    int own=0,remote=0;
    require(SSL_version(ssl)==TLS1_3_VERSION && cipher && SSL_CIPHER_get_protocol_id(cipher)==0x1302 &&
            !SSL_session_reused(ssl) && SSL_get_early_data_status(ssl)==SSL_EARLY_DATA_NOT_SENT,
            "unexpected protocol, cipher or resumption");
    require(group && !std::strcmp(group,"MLKEM1024"),"unexpected peer key exchange");
    require(SSL_get_signature_type_nid(ssl,&own)==1 && own==NID_ML_DSA_87 &&
            SSL_get_peer_signature_type_nid(ssl,&remote)==1 && remote==NID_ML_DSA_87,
            "unexpected peer authentication");
    auto* cert=SSL_get0_peer_certificate(ssl);
    auto* key=cert?X509_get0_pubkey(cert):nullptr;
    require(key && EVP_PKEY_is_a(key,"ML-DSA-87") && X509_get_signature_nid(cert)==NID_ML_DSA_87 &&
            X509_NAME_cmp(X509_get_subject_name(cert),X509_get_issuer_name(cert))==0 &&
            X509_verify(cert,key)==1 && X509_check_ca(cert)==0 &&
            X509_cmp_current_time(X509_get0_notBefore(cert))<0 &&
            X509_cmp_current_time(X509_get0_notAfter(cert))>0 &&
            X509_check_purpose(cert,server?X509_PURPOSE_SSL_CLIENT:X509_PURPOSE_SSL_SERVER,0)==1,
            "invalid peer certificate");
    auto fingerprint=public_id(key);
    require(fingerprint!=Pin{} && fingerprint!=ident.pin && (purpose==Channel::Purpose::Pair ||
            (expected!=Pin{} && (fingerprint==expected || fingerprint==pending))),"peer key mismatch");
    return fingerprint;
}
}

Channel::Channel(Socket&& sock,const Identity& ident,bool server,Purpose purpose,
                 const Pin& expected,Deadline until,const Pin& pending)
    :impl(std::make_unique<Impl>(std::move(sock))) {
    auto& i=*impl;
    auto* ctx=i.context.get();
    configure(ctx,ident);
    i.session.reset(SSL_new(ctx));
    auto* ssl=i.session.get();
    require(ssl!=nullptr,"TLS allocation failed");
    Owned<BIO,BIO_free> input(BIO_new(BIO_s_mem())),output(BIO_new(BIO_s_mem()));
    require(input && output,"TLS buffers unavailable");
    i.input=input.release();
    i.output=output.release();
    SSL_set_bio(ssl,i.input,i.output);
    if (server) SSL_set_accept_state(ssl); else SSL_set_connect_state(ssl);
    for (;;) {
        ERR_clear_error();
        int n=SSL_do_handshake(ssl);
        i.step(n,until);
        if (n==1) break;
    }
    fingerprint=check_peer(ssl,ident,server,purpose,expected,pending);
}

#include "framing.inc"
#include "stream.inc"

uint64_t take_tls_error() {
    const unsigned long code=ERR_peek_last_error();
    ERR_clear_error();
    return code;
}
} // namespace peer
