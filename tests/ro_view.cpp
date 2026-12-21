// SPDX-License-Identifier: Apache-2.0
// A view made from a descriptor opened for reading cannot be made writable.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <string>

#include "ro_page.hpp"
#include "rs_check.hpp"

int main() {
    const std::string name = "/rcs_t" + std::to_string(getpid());
    const int a = shm_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600), b = shm_open(name.c_str(), O_RDONLY, 0);
    CHECK(a >= 0 && b >= 0 && !shm_unlink(name.c_str()) && !ftruncate(a, sizeof(ro::Page)));
    void* rw = mmap(nullptr, sizeof(ro::Page), PROT_READ | PROT_WRITE, MAP_SHARED, a, 0);
    void* ro = mmap(nullptr, sizeof(ro::Page), PROT_READ, MAP_SHARED, b, 0);
    CHECK(rw != MAP_FAILED && ro != MAP_FAILED && !close(a) && !close(b));
    auto* page = static_cast<ro::Page*>(rw);
    ro::lay_out(*page, {"s"}, 1);
    page->slot[0].state.store(2);
    page->beat_ms.store(ro::mono_ms());
    const pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        munmap(rw, sizeof(ro::Page));
        const auto* seen = static_cast<const ro::Page*>(ro);
        if (!ro::admits(seen, ro::need(seen, "s", false), ro::mono_ms())) _exit(1);
        if (!mprotect(ro, sizeof(ro::Page), PROT_READ | PROT_WRITE) || errno != EACCES) _exit(2);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    return 0;
}
