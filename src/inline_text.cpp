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
/// @brief The escape every log line that prints a peer's text applies to it

#include "inline_text.h"

#include <cstring>

namespace sendspin {

namespace {

constexpr unsigned char FIRST_PRINTABLE = 0x20;  // C0 controls lie below it
constexpr unsigned char DEL = 0x7F;
constexpr unsigned char C1_LEAD = 0xC2;  // U+0080-U+009F is C2 80..C2 9F
constexpr unsigned char C1_LAST_SECOND = 0x9F;
constexpr char HEX_DIGITS[] = "0123456789abcdef";
constexpr unsigned NIBBLE_BITS = 4;
constexpr unsigned char NIBBLE_MASK = 0x0F;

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
        const auto lead = static_cast<unsigned char>(text[0]);
        const size_t char_len = utf8_char_length(text);
        if (lead < FIRST_PRINTABLE || lead == DEL || char_len == 0) {
            // A C0 control, DEL, or a byte that starts no well-formed character
            if (static_cast<size_t>(end - pos) < BYTE_PREFIX_LEN + HEX_LEN) {
                break;
            }
            pos = write_hex_escape(pos, BYTE_PREFIX, BYTE_PREFIX_LEN, lead);
            text.remove_prefix(1);
        } else if (lead == C1_LEAD && static_cast<unsigned char>(text[1]) <= C1_LAST_SECOND) {
            // A C1 control (char_len is 2): its code point is the second byte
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
