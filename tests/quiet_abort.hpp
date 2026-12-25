// SPDX-License-Identifier: Apache-2.0
// Included by every test that ends with std::abort on a failed check.
#pragma once

#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>

// In an MSVC Debug build abort() first opens a modal "abort() has been called"
// box, and a test on an unattended runner then waits for it until CTest's
// timeout. No box and no fault report: CRT reports go to stderr, and abort
// ends the process at once (rs_check_aborts checks this).
inline const bool quiet_abort = [] {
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
#endif
