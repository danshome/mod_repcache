// SPDX-License-Identifier: Apache-2.0
#include "mailbox.hpp"
#include "quiet_abort.hpp"
#include <cstdio>
#include <cstdlib>
#include <utility>

using namespace peer;
#define CHECK(expr) do { QUIET_ABORT_KEPT if (!(expr)) {std::fprintf(stderr,"failed line %d\n",__LINE__); std::abort();} } while(false)
template<class Action> void rejects(Action fn) {
    bool failed=false;
    try { fn(); } catch (const Error&) { failed=true; }
    CHECK(failed);
}
Id key(uint64_t n) {
    Id v{};
    for (size_t i=0;i<8;++i) v[i]=static_cast<Byte>(n>>(i*8));
    return v;
}
int main() {
    // Parse documentation addresses without opening connections.
    for (auto host : {"192.0.2.10","198.51.100.20","203.0.113.30","100.64.1.2",
                      "127.0.0.1","10.1.2.3","172.16.2.3","192.168.1.2"}) {
        Address addr(std::string(host)+":27244");
        CHECK(addr.ip==host && addr.port==27244);
    }
    for (auto bad : {"0.0.0.0:1","0.1.2.3:1","169.254.1.2:1","224.0.0.1:1",
                     "239.255.255.255:1","240.0.0.1:1","255.255.255.255:1",
                     "localhost:1","192.0.2.10:0","192.0.2.10:65536","192.0.2.300:1"})
        rejects([&] { (void)Address(bad); });
    Ledger a,b;
    const uint64_t t=1000000;
    {
        Ledger primary,other;
        primary.start();
        auto miss=primary.apply({key(7),0,t,2,{},true},t);
        CHECK(miss.confirmed && !miss.count && !miss.contexts && primary.size()==0);
        CHECK(primary.apply({key(7),1,t,1,key(10)},t).contexts==1);
        auto same=primary.apply({key(7),2,t+1,2,key(10)},t+1);
        CHECK(same.confirmed && same.sources==3 && same.count==2 && same.contexts==1);
        Writer first;
        primary.snapshot(first,t+2);
        Reader initial(first.data);
        other.recover(initial,primary.cursor(),t+2);
        CHECK(other.apply({key(7),3,t+3,1,key(10)},t+3).contexts==1);
        CHECK(other.apply({key(7),4,t+4,1,key(11)},t+4).contexts==2);
        auto saturated=other.apply({key(7),5,t+5,2,key(12)},t+5);
        CHECK(saturated.contexts==2 && saturated.count==5);
        Writer after;
        other.snapshot(after,t+6);
        Reader copy(after.data);
        primary.recover(copy,other.cursor(),t+6);
        auto held=primary.apply({key(7),5,t+3604,1,{},true},t+3604);
        CHECK(held.confirmed && held.count==5 && held.contexts==2);
        CHECK(primary.cursor()==other.cursor());
        rejects([&]{ primary.apply({key(7),5,t+3604,1,key(10),true},t+3604); });
        auto expired=primary.apply({key(7),5,t+3605,1,{},true},t+3605);
        CHECK(expired.confirmed && !expired.count && !expired.contexts && !primary.size());
        CHECK(primary.apply({key(7),6,t+3605,2},t+3605).contexts==0);
        CHECK(primary.apply({key(7),7,t+3605,2,key(11)},t+3605).contexts==1);
        CHECK(primary.apply({key(7),8,t+3605,2,key(12)},t+3605).contexts==2);
        CHECK(primary.apply({key(8),9,t+3605,2,key(12)},t+3605).contexts==1);
        auto damaged=after.data;
        damaged[damaged.size()-2]=1;
        Reader invalid(damaged);
        Ledger sink;
        rejects([&]{ sink.recover(invalid,other.cursor(),t+6); });
        CHECK(sink.cursor().empty());
        Writer wire;
        Job{0,key(1),key(2),false}.write(wire);
        CHECK(wire.data.size()==Job::encoded_size);
        for (Byte bad:{1,2}) {
            wire.data.back()=bad;
            Reader input(wire.data);
            rejects([&]{ Job::read(input); });
        }
        Writer response;
        Change{key(1),1,t,1,key(2),false}.write(response);
        CHECK(response.data.size()==Change::encoded_size);
        response.data.back()=1;
        Reader rejected(response.data);
        rejects([&]{ Change::read(rejected); });
        std::puts("Distinct contexts, bounded retention and non-mutating lookup passed");
    }
    CHECK(a.cursor().empty());
    a.start();
    rejects([&]{ a.start(); });
    CHECK(a.apply({key(1),1,t,1},t).count==1);
    rejects([&]{ a.apply({key(1),1,t,1},t); }); // duplicate
    rejects([&]{ a.apply({key(1),3,t,1},t); }); // gap
    rejects([&]{ a.apply({key(1),2,t,3},t); });
    rejects([&]{ a.apply({key(1),2,t,1},t+clock_tolerance+1); });
    rejects([&]{ a.apply({key(1),2,t-1,2},t); });
    CHECK(a.cursor().sequence==1);
    auto second=a.apply({key(1),2,t+3599,2},t+3599);
    CHECK(second.count==2 && second.sources==3);
    CHECK(a.apply({key(2),3,t+3600,1},t+3600).count==1);
    Writer w;
    a.snapshot(w,t+3600);
    auto saved=a.cursor();
    for (size_t n=0;n<w.data.size();++n) {
        Bytes bytes(w.data.begin(),w.data.begin()+n);
        Reader r(bytes);
        rejects([&]{ b.recover(r,saved,t+3600); });
        CHECK(b.cursor().empty() && b.size()==0);
    }
    auto invalid=w.data;
    invalid.back()=4;
    Reader bad(invalid);
    rejects([&]{ b.recover(bad,saved,t+3600); });
    CHECK(b.cursor().empty());
    Reader good(w.data);
    b.recover(good,saved,t+3600);
    CHECK(b.size()==2 && b.cursor()==saved);
    auto expired=b.apply({key(1),4,t+7199,2},t+7199);
    CHECK(expired.count==1 && expired.sources==2);
    Reader stale(w.data);
    rejects([&]{ b.recover(stale,saved,t+7199); });
    CHECK(b.cursor().sequence==4 && b.size()==2);
    Writer refreshed;
    b.snapshot(refreshed,t+7200);
    CHECK(b.size()==1);
    Ledger full;
    full.start();
    for (size_t i=0;i<max_keys;++i)
        CHECK(full.apply({key(i),i+1,t,1},t).count==1);
    CHECK(full.size()==max_keys);
    CHECK(!full.apply({key(max_keys),max_keys+1,t,2},t).count);
    CHECK(!full.apply({key(max_keys),max_keys+1,t,2},t).confirmed);
    CHECK(full.apply({key(max_keys),max_keys,t,2,{},true},t).confirmed);
    CHECK(full.apply({key(0),max_keys+1,t+1,2},t+1).count==2);
    Writer image;
    full.snapshot(image,t+1);
    CHECK(image.data.size()<max_frame);
    Ledger restored;
    Reader large(image.data);
    restored.recover(large,full.cursor(),t+1);
    CHECK(restored.cursor()==full.cursor() && restored.size()==max_keys);
    CHECK(restored.apply({key(max_keys),max_keys+2,t+3600,2},t+3600).count==1);
    CHECK(restored.size()==2);
    CHECK(restored.apply({key(0),max_keys+3,t+3600,2},t+3600).count==3);
    restored.expire(t+7199);
    CHECK(restored.size()==2);
    restored.expire(t+7200);
    CHECK(restored.size()==0);
    rejects([&]{ restored.expire(t-1); });
    std::puts("Sequence, skew, stale recovery, truncation, exact idle expiry and full capacity passed");
}
