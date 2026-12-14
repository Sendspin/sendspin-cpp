// Copyright 2026 Sendspin Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// @file terminal_text.h
/// @brief Escapes untrusted text (anything a server or the network supplied) before a host
/// example writes it to the terminal.
///
/// Every string the library hands a consumer from the server (track metadata, group and server
/// names, server ids, artwork URLs) is untrusted, and so is an mDNS service name. Written to a
/// terminal as it is, an ESC or a C1 CSI starts an escape sequence that can recolor or rewrite
/// earlier lines, set the window title, write the clipboard (OSC 52) or plant a link (OSC 8), and a
/// CR or LF forges a line of its own. This is a shared example helper, not part of the library; it
/// depends only on the standard library, so it can be copied into a downstream project.

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace sendspin_examples {

// RFC 3629 byte ranges, and the control ranges escape_for_terminal() replaces
inline constexpr unsigned char TERMINAL_CONT_MIN = 0x80;  // also the first non-ASCII byte
inline constexpr unsigned char TERMINAL_CONT_MAX = 0xBF;
inline constexpr unsigned char TERMINAL_LEAD2_MIN = 0xC2;  // 0xC0 and 0xC1 start overlong forms
inline constexpr unsigned char TERMINAL_LEAD3_MIN = 0xE0;
inline constexpr unsigned char TERMINAL_LEAD4_MIN = 0xF0;
inline constexpr unsigned char TERMINAL_LEAD_MAX = 0xF4;        // above it lies past U+10FFFF
inline constexpr unsigned char TERMINAL_AFTER_E0_MIN = 0xA0;    // E0 80..9F is overlong
inline constexpr unsigned char TERMINAL_SURROGATE_LEAD = 0xED;  // ED A0..BF is a surrogate
inline constexpr unsigned char TERMINAL_AFTER_ED_MAX = 0x9F;
inline constexpr unsigned char TERMINAL_AFTER_F0_MIN = 0x90;  // F0 80..8F is overlong
inline constexpr unsigned char TERMINAL_AFTER_F4_MAX = 0x8F;  // F4 90.. is past U+10FFFF
inline constexpr unsigned char TERMINAL_FIRST_PRINTABLE = 0x20;  // C0 controls lie below it
inline constexpr unsigned char TERMINAL_DEL = 0x7F;
inline constexpr unsigned char TERMINAL_C1_LEAD = 0xC2;  // U+0080-U+009F is C2 80..C2 9F
inline constexpr unsigned char TERMINAL_C1_LAST_SECOND = 0x9F;
inline constexpr unsigned TERMINAL_NIBBLE_BITS = 4;
inline constexpr unsigned char TERMINAL_NIBBLE_MASK = 0x0F;

/// @brief Length of the well-formed UTF-8 character (RFC 3629) the non-empty `text` starts with,
/// or 0 when it starts with none
inline size_t terminal_utf8_char_length(std::string_view text) {
    const auto lead = static_cast<unsigned char>(text[0]);
    if (lead < TERMINAL_CONT_MIN) {
        return 1;
    }
    if (lead < TERMINAL_LEAD2_MIN || lead > TERMINAL_LEAD_MAX) {
        return 0;
    }
    size_t len = 2;
    unsigned char lo = TERMINAL_CONT_MIN;  // bounds of the first continuation byte
    unsigned char hi = TERMINAL_CONT_MAX;
    if (lead >= TERMINAL_LEAD4_MIN) {
        len = 4;
        lo = lead == TERMINAL_LEAD4_MIN ? TERMINAL_AFTER_F0_MIN : TERMINAL_CONT_MIN;
        hi = lead == TERMINAL_LEAD_MAX ? TERMINAL_AFTER_F4_MAX : TERMINAL_CONT_MAX;
    } else if (lead >= TERMINAL_LEAD3_MIN) {
        len = 3;
        lo = lead == TERMINAL_LEAD3_MIN ? TERMINAL_AFTER_E0_MIN : TERMINAL_CONT_MIN;
        hi = lead == TERMINAL_SURROGATE_LEAD ? TERMINAL_AFTER_ED_MAX : TERMINAL_CONT_MAX;
    }
    if (text.size() < len) {
        return 0;
    }
    for (size_t k = 1; k < len; ++k) {
        const auto c = static_cast<unsigned char>(text[k]);
        if (c < lo || c > hi) {
            return 0;
        }
        lo = TERMINAL_CONT_MIN;
        hi = TERMINAL_CONT_MAX;
    }
    return len;
}

/// @brief `text` with every byte a terminal could act on replaced by a visible escape
///
/// A C0 control (NUL, ESC, CR, LF and the rest of 0x00-0x1F), DEL and every byte outside
/// well-formed UTF-8 become `\xHH`, and a C1 control (U+0080-U+009F) becomes `\u00HH`. Printable
/// ASCII and every other UTF-8 character are kept as they are. The result is one line of printable
/// text, so it also cannot break a text UI's layout with a control byte. That holds on a terminal
/// that decodes UTF-8: one that reads raw 8-bit controls takes the second byte of a character such
/// as U+011B (C4 9B) as CSI.
inline std::string escape_for_terminal(std::string_view text) {
    static constexpr char HEX[] = "0123456789abcdef";
    const auto append_hex = [](std::string& out, const char* prefix, unsigned char byte) {
        out += prefix;
        out += HEX[byte >> TERMINAL_NIBBLE_BITS];
        out += HEX[byte & TERMINAL_NIBBLE_MASK];
    };
    std::string out;
    out.reserve(text.size());
    while (!text.empty()) {
        const auto lead = static_cast<unsigned char>(text[0]);
        const size_t len = terminal_utf8_char_length(text);
        if (lead < TERMINAL_FIRST_PRINTABLE || lead == TERMINAL_DEL || len == 0) {
            append_hex(out, "\\x", lead);
            text.remove_prefix(1);
        } else if (lead == TERMINAL_C1_LEAD &&
                   static_cast<unsigned char>(text[1]) <= TERMINAL_C1_LAST_SECOND) {
            // A C1 control: the code point is its second byte
            append_hex(out, "\\u00", static_cast<unsigned char>(text[1]));
            text.remove_prefix(len);
        } else {
            out.append(text.substr(0, len));
            text.remove_prefix(len);
        }
    }
    return out;
}

}  // namespace sendspin_examples
