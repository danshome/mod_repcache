// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>

#include <cstdint>
#include <string>

// What the Windows parent leaves for the owner in a section of its own. The
// owner's command line holds that section's name and nothing else. The handle
// values are the owner's: the parent put them into the owner's handle table
// before it let the owner run.
namespace ro {
constexpr uint64_t launch_magic = 0x72636f776e000001;   // raise it when this struct changes
struct Launch {
    uint64_t magic, parent, stop, page;
    uint32_t epoch, delay_ms;
    uint64_t length;          // bytes of settings after this struct
};
// Settings are UTF-8, and so is everything the web server reads. Empty when
// the text is not.
inline std::wstring wide(const std::string& text) {
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(n > 0 ? static_cast<size_t>(n) : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), &out[0], n);
    return out;
}
}  // namespace ro
