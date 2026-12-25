#include "repcache.h"
#include "quiet_abort.hpp"
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <process.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#include <sys/wait.h>
#endif
#define CHECK(expr) do { QUIET_ABORT_KEPT if (!(expr)) {std::cerr<<"check failed at "<<__LINE__<<'\n'; std::abort();} } while(false)
int main(int argc,char **argv) {
    if (argc>1) {
        auto *child=rc_open_v1(argv[1]);
        rc_record r{};
        CHECK(child);
        CHECK(rc_apply_v1(child,RC_READ,"c","k",nullptr,0,0,&r)==1);
        CHECK(!strcmp(r.data,"example"));
        rc_close_v1(child);
        return 0;
    }
#ifdef _WIN32
    auto name="test"+std::to_string(_getpid());
#else
    auto name="test"+std::to_string(getpid());
#endif
    auto now=std::time(nullptr);
    CHECK(!rc_open_v1("../bad"));
    auto *db=rc_open_v1(name.c_str());
    CHECK(db);
    rc_record r{};
    auto apply=[&](int op,const char *value=nullptr,int64_t expiry=0,int version=0) {
        return rc_apply_v1(db,op,"c","k",value,expiry,version,&r);
    };
    CHECK(apply(RC_CREATE,"expired",now-1)==RC_ERROR);
    CHECK(apply(RC_CREATE,"example",now+120)==1);
    CHECK(apply(RC_CREATE,"duplicate",now+120)==0);
#ifdef _WIN32
    CHECK(_spawnl(_P_WAIT,argv[0],argv[0],name.c_str(),static_cast<char*>(nullptr))==0);
#else
    auto pid=fork();
    CHECK(pid>=0);
    if (!pid) { execl(argv[0],argv[0],name.c_str(),static_cast<char*>(nullptr)); _exit(2); }
    int status=0;
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
#endif
    CHECK(apply(RC_UPDATE,"new",0,2)==RC_CONFLICT);
    CHECK(apply(RC_UPDATE,"new",0,1)==2);
    CHECK(apply(RC_TOUCH_CONTEXT,nullptr,now-1)==1 && apply(RC_READ)==0);
    CHECK(apply(RC_CREATE,"",now+60)==1);
    CHECK(apply(RC_DELETE_CONTEXT)==1 && apply(RC_READ)==0);
    std::vector<std::thread> workers;
    for(int j=0;j<4;++j) workers.emplace_back([&]{
        auto* other=rc_open_v1(name.c_str());
        CHECK(other);
        for(int i=0;i<100;++i)
            CHECK(rc_apply_v1(other,RC_INCREMENT,"c","k",nullptr,now+60,0,nullptr)>0);
        rc_close_v1(other);
    });
    for(auto &t:workers) t.join();
    CHECK(apply(RC_READ)==400 && !strcmp(r.data,"400"));
    CHECK(apply(RC_DELETE)==1 && apply(RC_DELETE)==0);
    auto peerName="p"+name.substr(0,11);
    auto *peer=rc_open_v1(peerName.c_str());
    CHECK(peer);
    CHECK(apply(RC_CREATE,"revoked",now+60)==1);
    CHECK(rc_apply_v1(peer,RC_CREATE,"c","k","revoked",now+60,0,nullptr)==1);
    CHECK(rc_apply_v1(peer,RC_CREATE,"c","live","current",now+120,0,nullptr)==1);
    std::vector<unsigned char> snapshot(RC_MAX_IMAGE);
    uint64_t local=0,source=0,current=0;
    uint32_t length=0;
    CHECK(rc_revision_v1(db,&local)==1);
    CHECK(rc_snapshot_v1(peer,snapshot.data(),RC_MAX_IMAGE,&length,&source)==1);
    CHECK(rc_apply_v1(peer,RC_DELETE,"c","k",nullptr,0,0,nullptr)==1);
    CHECK(rc_revision_v1(peer,&current)==1);
    CHECK(rc_restore_v1(db,snapshot.data(),length,local,current)==RC_CONFLICT);
    CHECK(rc_snapshot_v1(peer,snapshot.data(),RC_MAX_IMAGE,&length,&source)==1);
    CHECK(rc_restore_v1(db,snapshot.data(),length-1,local,source)==RC_ERROR);
    CHECK(rc_restore_v1(db,snapshot.data(),length,local,source)==1);
    CHECK(apply(RC_READ)==0);
    CHECK(rc_apply_v1(db,RC_READ,"c","live",nullptr,0,0,&r)==1);
    CHECK(r.expires==now+120 && !strcmp(r.data,"current"));
    CHECK(rc_restore_v1(db,snapshot.data(),length,local,source)==RC_CONFLICT);
    rc_close_v1(peer);
    rc_close_v1(db);
#ifndef _WIN32
    std::string other="/rc1_"+std::to_string(geteuid())+"_"+peerName;
    shm_unlink(other.c_str());
    unlink(("/tmp"+other+".lock").c_str());
    std::string base="/rc1_"+std::to_string(geteuid())+"_"+name;
    shm_unlink(base.c_str());
    unlink(("/tmp"+base+".lock").c_str());
#endif
}
