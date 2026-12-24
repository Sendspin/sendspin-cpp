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

/// @file inline_text.cpp
/// @brief The control character replacement a server's plain text goes through, and the escape
/// every log line that prints a peer's text applies to it

#include "inline_text.h"

#include <algorithm>
#include <cstring>

namespace sendspin {

namespace {

constexpr unsigned char FIRST_PRINTABLE = 0x20;  // C0 controls lie below it
constexpr unsigned char DEL = 0x7F;
constexpr unsigned char C1_LEAD = 0xC2;  // U+0080-U+009F is C2 80..C2 9F
constexpr unsigned char C1_FIRST_SECOND = 0x80;
constexpr unsigned char C1_LAST_SECOND = 0x9F;
constexpr char HEX_DIGITS[] = "0123456789abcdef";
constexpr unsigned NIBBLE_BITS = 4;
constexpr unsigned char NIBBLE_MASK = 0x0F;

// Bytes of the control character `text`, which is not empty, starts with: 1 for a C0 control or
// DEL, 2 for a C1 control, 0 for anything else. C2 is never a continuation byte, so a caller may
// step through any text bytewise.
size_t control_character_length(std::string_view text) {
    const auto lead = static_cast<unsigned char>(text[0]);
    if (lead < FIRST_PRINTABLE || lead == DEL) {
        return 1;
    }
    if (lead != C1_LEAD || text.size() < 2) {
        return 0;
    }
    const auto second = static_cast<unsigned char>(text[1]);
    return second >= C1_FIRST_SECOND && second <= C1_LAST_SECOND ? 2 : 0;
}

// Writes `prefix` followed by the two hex digits of `byte` at `out`; the caller has checked the
// room.
char* write_hex_escape(char* out, const char* prefix, size_t prefix_len, unsigned char byte) {
    std::memcpy(out, prefix, prefix_len);
    out += prefix_len;
    *out++ = HEX_DIGITS[byte >> NIBBLE_BITS];
    *out++ = HEX_DIGITS[byte & NIBBLE_MASK];
    return out;
}

}  // namespace

void replace_control_characters(std::span<char> text) {
    while (!text.empty()) {
        const size_t len = control_character_length({text.data(), text.size()});
        std::fill_n(text.begin(), len, ' ');
        text = text.subspan(std::max<size_t>(len, 1));
    }
}

size_t escape_text_for_log(std::string_view text, std::span<char> out) {
    static constexpr char BYTE_PREFIX[] = "\\x";
    static constexpr char C1_PREFIX[] = "\\u00";
    static constexpr size_t BYTE_PREFIX_LEN = sizeof(BYTE_PREFIX) - 1;
    static constexpr size_t C1_PREFIX_LEN = sizeof(C1_PREFIX) - 1;
    static constexpr size_t HEX_LEN = 2;
    // PeerLogText's buffer holds LOG_ESCAPE_MAX_GROWTH bytes for each byte of text
    static_assert(BYTE_PREFIX_LEN + HEX_LEN <= LOG_ESCAPE_MAX_GROWTH);
    static_assert(C1_PREFIX_LEN + HEX_LEN <= 2 * LOG_ESCAPE_MAX_GROWTH);  // from 2 bytes

    char* const begin = out.data();
    char* const end = begin + out.size();
    char* pos = begin;
    while (!text.empty()) {
        const size_t control_len = control_character_length(text);
        const size_t char_len = utf8_char_length(text);
        if (control_len == 1 || char_len == 0) {
            // A C0 control, DEL, or a byte that starts no well-formed character
            if (static_cast<size_t>(end - pos) < BYTE_PREFIX_LEN + HEX_LEN) {
                break;
            }
            pos = write_hex_escape(pos, BYTE_PREFIX, BYTE_PREFIX_LEN,
                                   static_cast<unsigned char>(text[0]));
            text.remove_prefix(1);
        } else if (control_len == 2) {
            // A C1 control: its code point is the second byte
            if (static_cast<size_t>(end - pos) < C1_PREFIX_LEN + HEX_LEN) {
                break;
            }
            pos = write_hex_escape(pos, C1_PREFIX, C1_PREFIX_LEN,
                                   static_cast<unsigned char>(text[1]));
            text.remove_prefix(char_len);
        } else {
            if (static_cast<size_t>(end - pos) < char_len) {
                break;
            }
            std::memcpy(pos, text.data(), char_len);
            pos += char_len;
            text.remove_prefix(char_len);
        }
    }
    return static_cast<size_t>(pos - begin);
}

}  // namespace sendspin
