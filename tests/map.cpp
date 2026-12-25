// SPDX-License-Identifier: Apache-2.0
#include "map_store.hpp"
#include "quiet_abort.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <filesystem>

using namespace peer;
#define CHECK(expr) do { QUIET_ABORT_KEPT if (!(expr)) {std::fprintf(stderr,"failed line %d\n",__LINE__);std::abort();} } while(false)
template<class Action> void rejects(Action f) {
    try { f(); } catch (const Error&) { return; }
    std::abort();
}
int main() {
    std::setvbuf(stderr,nullptr,_IONBF,0);
    std::fputs("Checking map initialization\n",stderr);
    auto file=std::filesystem::current_path()/("check-"+hex(random_id())+".lua");
    std::ofstream(file) << R"(
return function(k, now)
    assert(not io and not os and not debug and not load and not require and not pcall)
    if k=="loop" then while true do end end
    if k=="size" then return #string.rep("x",20000000) end
    if k=="delete" then cache.put("a",nil) return 4 end
    if k=="read" then return tonumber(cache.get("a") or "0") end
    if k=="bad" then cache.put("a","99",12) error("abort") end
    if k=="large" then cache.put("a",string.rep("a",65537),12) return 9 end
    if k=="invalid" then cache.put("a","10",0) return 1 end
    if k=="key" then cache.put("a","10",10) cache.get("not a key") return 5 end
    if k=="weight" then cache.put("a","10",10,70000) return 6 end
    if k=="prefix" then cache.total("") return 7 end
    if k=="code" then cache.put("a","8",12) return 255 end
    if k=="full" then cache.put("a","8",12) for i=1,513 do cache.put("b"..i,"z",4) end return 1 end
    local n=tonumber(cache.get("a") or "0")+1
    cache.put("a",tostring(n),1000,6)
    cache.put("also",string.pack(">I8",now),500,7)
    local count,weight=cache.total("a")
    assert(count==2 and weight==13)
    return n
end)";
    MapProgram program(file.string());
    std::filesystem::remove(file);
    MapStore writer,mirror;
    writer.start();
    Writer initial;
    writer.snapshot(initial,1000);
    Reader reader(initial.data);
    mirror.recover(reader,writer.cursor(),1000);
    auto query=[&](uint64_t when,const std::string& key) {
        writer.expire(when);
        mirror.expire(when);
        Writer w;
        auto code=writer.run(program,key,when,w);
        Reader r(w.data);
        CHECK(mirror.apply(r,when)==code);
        r.finish();
        CHECK(writer.cursor()==mirror.cursor() && writer.size()==mirror.size());
        return code;
    };
    CHECK(query(1000001,"read")==0 && query(1000001,"inc")==1 && query(1000002,"inc")==2);
    auto before=writer.cursor();
    for (const auto& k:{"loop","size","bad","invalid","key","weight","prefix","large","code","full","bad input",""}) {
        std::fprintf(stderr,"Checking rollback: %s\n",k);
        CHECK(query(1000003,k)==map_error && writer.cursor()==before);
        CHECK(writer.get("a")->data=="2" && mirror.get("a")->data=="2");
    }
    // Exercise optimized exception unwinding repeatedly with populated state.
    for (int trial=0; trial<128; ++trial) {
        for (const auto& k:{"bad","invalid","key","weight","large","prefix"}) {
            CHECK(query(1000003,k)==map_error && writer.cursor()==before);
        }
        CHECK(query(1000003,"read")==2 && writer.get("a")->data=="2" && mirror.get("a")->data=="2");
        before=writer.cursor();
    }
    Writer image;
    std::fputs("Checking partial snapshots\n",stderr);
    mirror.snapshot(image,1000);
    MapStore restored;
    for (size_t n=0;n<image.data.size();++n) {
        Bytes prefix(image.data.begin(),image.data.begin()+n);
        Reader partial(prefix);
        rejects([&]{ restored.recover(partial,before,1000); });
        CHECK(restored.size()==0 && restored.cursor().empty());
    }
    Reader copy(image.data);
    std::fputs("Checking complete snapshot\n",stderr);
    restored.recover(copy,before,1000);
    CHECK(restored.get("a")->data=="2" && restored.total('a').weight==13);
    CHECK(query(1000502,"read")==2 && writer.size()==1 && mirror.total('a').weight==6);
    CHECK(query(1001002,"read")==0 && writer.size()==0);
    CHECK(query(1001002,"inc")==1 && query(1001003,"delete")==4 && query(1001003,"read")==0);
    rejects([&]{ writer.expire(1000000); });
    std::puts("Map atomicity, instruction and memory limits, ordered expiry and recovery passed");
}
