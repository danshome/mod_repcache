// SPDX-License-Identifier: Apache-2.0
// A failed CHECK must end its process at once, never wait on a dialog
// (tests/quiet_abort.hpp). Run with "child" this writes a marker and fails a
// CHECK; run without, it runs itself as that child, its stderr to a file, and
// passes only when the child wrote the marker and the CHECK's line and ended
// as abort ends a process: exit code 3 on Windows, SIGABRT elsewhere. A child
// that waits on a dialog instead hangs this test until CTest's TIMEOUT fails
// it (the child itself may be left behind on the runner then).
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <system_error>

#ifndef _WIN32
#include <sys/wait.h>
#endif

#include "rs_check.hpp"

namespace {

const char* const marker = "rs_check_aborts child";

bool ended_by_abort(int status) {
#ifdef _WIN32
    return status == 3;
#else
    if (status == -1) return false;
    if (WIFSIGNALED(status)) return WTERMSIG(status) == SIGABRT;
    // A shell that ran the child in a process of its own reports 128 + the signal.
    return WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGABRT;
#endif
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "child") {
        std::fprintf(stderr, "%s\n", marker);
        CHECK(false);
        return 0;
    }
    const std::filesystem::path out = std::filesystem::temp_directory_path() /
        ("rs_check_aborts-" + std::to_string(std::random_device{}()) + ".txt");
    std::string command = std::string("\"") + argv[0] + "\" child 2> \"" + out.string() + "\"";
#ifdef _WIN32
    command = "\"" + command + "\"";   // cmd /c strips one outer pair of quotes
#endif
    const int status = std::system(command.c_str());
    std::string text;
    {
        std::ifstream in(out, std::ios::binary);
        text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    std::error_code ignored;
    std::filesystem::remove(out, ignored);
    const bool ran = text.find(marker) != std::string::npos && text.find("failed line") != std::string::npos;
    std::fprintf(stderr, "child status %d, marker and check line %s\n", status, ran ? "seen" : "missing");
    return ran && ended_by_abort(status) ? 0 : 1;
}
