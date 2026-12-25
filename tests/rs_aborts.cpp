// SPDX-License-Identifier: Apache-2.0
// A failed CHECK must end its process at once, never wait on a dialog
// (tests/quiet_abort.hpp). Run with "child" this fails a CHECK; run without,
// it runs itself as that child and passes when the child failed. A child that
// waits instead hangs this test until CTest's TIMEOUT fails it.
#include <cstdlib>
#include <string>

#include "rs_check.hpp"

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "child") {
        CHECK(false);
        return 0;
    }
    std::string command = std::string("\"") + argv[0] + "\" child";
#ifdef _WIN32
    command = "\"" + command + "\"";   // cmd /c strips one outer pair of quotes
#endif
    const int status = std::system(command.c_str());
    return status != 0 ? 0 : 1;
}
