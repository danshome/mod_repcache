// SPDX-License-Identifier: Apache-2.0
// Included by every test that ends with std::abort on a failed check.
#pragma once

#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>

// kernel32's SetErrorMode, declared as <windows.h> does, so that this header
// need not bring <windows.h> and its macros into every test.
extern "C" __declspec(dllimport) unsigned int __stdcall SetErrorMode(unsigned int mode);

// In an MSVC Debug build abort() first opens a modal "abort() has been called"
// box, and a test on an unattended runner then waits for it until CTest's
// timeout. No box and no fault report: CRT reports go to stderr, abort ends
// the process at once (rs_check_aborts checks this), a crash shows no "has
// stopped working" box (SEM_NOGPFAULTERRORBOX 0x2), and a critical error such
// as a missing disk no box either (SEM_FAILCRITICALERRORS 0x1).
inline const bool quiet_abort = [] {
    SetErrorMode(0x0001u | 0x0002u);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#ifdef _DEBUG   // the report calls exist only in a Debug CRT
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    return true;
}();
// Named by every CHECK, so that the initializer above is kept: an inline
// variable that nothing refers to may be dropped.
#define QUIET_ABORT_KEPT static_cast<void>(quiet_abort);
#else
#define QUIET_ABORT_KEPT
#endif
