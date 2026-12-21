// SPDX-License-Identifier: Apache-2.0
#include "profile.hpp"
#include <iostream>
#include <filesystem>
#include <thread>

namespace peer {
namespace {
Pin binding(const Profile& p, const Pin& first,const Pin& second, Byte purpose) {
    Writer w;
    w.integer(0x52435002,4);
    w.integer(purpose,1);
    w.id(p.primary?p.local_pin:p.remote_pin);
    w.id(p.primary?p.remote_pin:p.local_pin);
    w.id(first);
    w.id(second);
    return sha384(w.data);
}

Socket rendezvous(bool primary,const Address& local,const Address& other) {
    auto stop=Clock::now()+Millis(120000);
    if (primary) {
        auto listen=Socket::listen_on(local);
        std::string address;
        Socket s=listen.accept_one(stop,&address);
        require(address==other.ip,"unexpected peer address");
        return s;
    }
    while (Clock::now()<stop) {
        try { return Socket::connect_to(local,other,Clock::now()+Millis(1500)); }
        catch(const Error&) { std::this_thread::sleep_for(Millis(300)); }
    }
    throw Error("pairing timed out");
}
}
void enroll(bool primary,const std::string& dir,const std::string& local,const std::string& other) {
    Address here(local),there(other);
    require(local!=other,"endpoints must differ");
    prepare_directory(dir,true);
    Instance lock(dir);
    Profile p;
    p.primary=primary;
    p.directory=dir;
    p.local=local;
    p.remote=other;
    p.key_name=random_nonce();
    p.created=utc();
    auto identity=Identity::create(dir,hex(p.key_name));
    p.local_pin=identity.pin;
    try {
        std::cout<<"Waiting for the other console..."<<std::endl;
        auto socket=rendezvous(primary,here,there);
        auto until=Clock::now()+Millis(15000);
        Channel ch(std::move(socket),identity,primary,Channel::Purpose::Pair,{},until);
        std::cout<<"Verified TLS 1.3 / TLS_AES_256_GCM_SHA384 / MLKEM1024 / mutual ML-DSA-87"<<std::endl;
        p.remote_pin=ch.remote();
        // Commit to a nonce and both TLS public keys before revealing either
        // nonce. Human confirmation binds the two live connections.
        auto nonce=random_nonce();
        auto exchange=[&](Byte type,const Pin& value) {
            Writer w;
            w.integer(type,1);
            w.integer(primary,1);
            w.id(value);
            ch.write(w.data,until);
            auto b=ch.read(until,2+value.size());
            Reader r(b);
            require(r.integer(1)==type && r.integer(1)==!primary,"wrong pairing role or message");
            Pin remote=r.id<Pin>();
            r.finish();
            return remote;
        };
        auto commit=exchange(1,binding(p,nonce,{},primary?1:2));
        auto other_nonce=exchange(2,nonce);
        require(commit==binding(p,other_nonce,{},primary?2:1),"pairing commitment mismatch");
        auto a=primary?nonce:other_nonce;
        auto b=primary?other_nonce:nonce;
        p.cluster=binding(p,a,b,3);
        auto code=hex(binding(p,a,b,4));
        std::cout<<"Compare every group on both trusted consoles.\nVerification code:";
        for (size_t pos=0;pos<24;pos+=4) std::cout<<" "<<code.substr(pos,4);
        std::cout<<"\nType MATCH only if both codes are identical. Anything else cancels."<<std::endl;
        std::string answer;
        bool confirm=bool(std::getline(std::cin,answer)) && answer=="MATCH";
        until=Clock::now()+Millis(120000);
        auto accepted=exchange(3,confirm?p.cluster:Pin{});
        require(confirm && accepted==p.cluster,"pairing cancelled");
        p.save(true);
        require(exchange(4,p.cluster)==p.cluster,"peer enrollment unconfirmed");
        std::cout<<"Pairing confirmed."<<std::endl;
    } catch (...) {
        if (!std::filesystem::exists(std::filesystem::path(dir)/"peer.conf"))
            Identity::remove(dir,hex(p.key_name));
        throw;
    }
}
} // namespace peer

#ifdef REPCACHE_STORES
int admin_main(int argc,char** argv);
#ifdef _WIN32
int owner_main(int argc,char** argv);
#endif
#endif

int main(int argc,char** argv) {
#ifdef REPCACHE_STORES
    if (argc>1 && std::string(argv[1])=="--store") return admin_main(argc,argv);
#ifdef _WIN32
    if (argc>1 && std::string(argv[1])=="--owner") return owner_main(argc,argv);
#endif
#endif
    try {
        if (argc==3 && std::string(argv[1])=="--check") {
            auto profile=peer::Profile::load(argv[2]);
            auto local=peer::Identity::open(profile.directory,peer::hex(profile.key_name));
            peer::require(local.pin==profile.local_pin,"incorrect enrolled identity");
            if (profile.staged_pin!=peer::Pin{}) {
                auto next=peer::Identity::open(profile.directory,peer::hex(profile.staged_name));
                peer::require(next.pin==profile.staged_pin,"incorrect staged identity");
            }
            peer::require(profile.created<=peer::utc()+peer::clock_tolerance,"clock error");
            std::cout<<"Local enrollment verified ("<<(profile.primary?"primary":"replica")
                     <<"). Verify the live link with the health probe.\n";
            return 0;
        }
        if (argc!=5 || (std::string(argv[1])!="primary" && std::string(argv[1])!="replica")) {
            std::cerr<<"Usage: repcache-pair primary|replica NEW_DIRECTORY LOCAL_IP:PORT PEER_IP:PORT\n"
                     <<"       repcache-pair --check DIRECTORY\n"
#ifdef REPCACHE_STORES
                     <<"       repcache-pair --store ENDPOINT report|serve-alone\n"
#endif
                     ;
            return 2;
        }
        peer::enroll(std::string(argv[1])=="primary",argv[2],argv[3],argv[4]);
        return 0;
    } catch (const peer::Error& e) {
        std::cerr<<"Pairing failed: "<<e.what()<<"\n";
    } catch (...) {
        std::cerr<<"Pairing failed: check local permissions and current settings\n";
    }
    return 1;
}
