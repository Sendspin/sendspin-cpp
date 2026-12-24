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

/// @file test_inline_text.cpp
/// @brief Tests for utf8_truncate(), is_valid_utf8(), InlineText, the plain-text control character
/// replacement and the peer-text log escape: cuts on a character boundary, RFC 3629's byte ranges,
/// refusal of text that does not fit, and no control byte left for a terminal to act on, by the
/// library's escape or escape_for_terminal()

#include "inline_text.h"
#include "terminal_text.h"

#include <gtest/gtest.h>

#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace sendspin {
namespace {

// A cut never splits a character: it lands at max_bytes when that is a boundary, and otherwise
// backs off to the start of the character max_bytes falls inside.
TEST(InlineText, Utf8TruncateCutsOnACharacterBoundary) {
    struct Case {
        const char* what;
        std::string_view text;
        size_t max_bytes;
        std::string_view kept;
    };
    // "\xC3\xA9" is U+00E9 (2 bytes), "\xE2\x82\xAC" U+20AC (3), "\xF0\x9F\x8E\xB5" U+1F3B5 (4).
    const Case cases[] = {
        {"Control: fits", "abc", 3, "abc"},
        {"Control: ASCII cut at max", "abcdef", 4, "abcd"},
        {"cut before a lead byte", "abc\xC3\xA9", 3, "abc"},
        {"inside a 2-byte character", "ab\xC3\xA9", 3, "ab"},
        {"Control: after a 2-byte character", "ab\xC3\xA9x", 4, "ab\xC3\xA9"},
        {"inside a 3-byte character", "a\xE2\x82\xAC", 3, "a"},
        {"1 byte into a 4-byte character", "a\xF0\x9F\x8E\xB5", 2, "a"},
        {"3 bytes into a 4-byte character", "a\xF0\x9F\x8E\xB5", 4, "a"},
        {"a run of continuation bytes backs off at most 3", "abc\x80\x80\x80\x80\x80", 7,
         "abc\x80"},
        {"zero bytes", "abc", 0, ""},
        {"only continuation bytes before the cut", "\x80\x80", 1, ""},
    };
    for (const Case& c : cases) {
        EXPECT_EQ(utf8_truncate(c.text, c.max_bytes), c.kept) << c.what;
    }
}

// RFC 3629 section 4: no overlong form, no surrogate, nothing past U+10FFFF, and no character cut
// short. Each range's edge is a row on both sides.
TEST(InlineText, IsValidUtf8FollowsRfc3629) {
    // A 3-byte character with only its first two bytes inside the view, so the bytes past it are
    // readable and only the length check refuses it
    static constexpr char CUT_SHORT[] = "\xE2\x82\xAC";
    struct Case {
        const char* what;
        std::string_view text;
        bool valid;
    };
    const Case cases[] = {
        {"overlong 2-byte NUL", "\xC0\x80", false},
        {"overlong 2-byte, highest", "\xC1\xBF", false},
        {"overlong 3-byte", "\xE0\x80\x80", false},
        {"overlong 3-byte, highest", "\xE0\x9F\xBF", false},
        {"overlong 4-byte", "\xF0\x80\x80\x80", false},
        {"overlong 4-byte, highest", "\xF0\x8F\xBF\xBF", false},
        {"surrogate, lowest", "\xED\xA0\x80", false},
        {"past U+10FFFF", "\xF4\x90\x80\x80", false},
        {"lead byte past F4", "\xF5\x80\x80\x80", false},
        {"lone continuation byte", "\x80", false},
        {"continuation byte above BF", "\xC3\xC0", false},
        {"3-byte, bad third byte", "\xE2\x82\x28", false},
        {"4-byte, bad fourth byte", "\xF0\x9F\x98\x28", false},
        {"cut short", std::string_view(CUT_SHORT, 2), false},
        // Control: the edges each range admits, and ASCII.
        {"ASCII", "a\x7F", true},
        {"lowest 2-byte", "\xC2\x80", true},
        {"highest 2-byte", "\xDF\xBF", true},
        {"lowest 3-byte", "\xE0\xA0\x80", true},
        {"below the surrogates", "\xED\x9F\xBF", true},
        {"highest 3-byte", "\xEF\xBF\xBF", true},
        {"lowest 4-byte", "\xF0\x90\x80\x80", true},
        {"U+10FFFF", "\xF4\x8F\xBF\xBF", true},
        {"whole 3-byte character", std::string_view(CUT_SHORT, 3), true},
    };
    // The host examples' escape_for_terminal() decodes with its own copy of these ranges
    const auto terminal_valid = [](std::string_view text) {
        while (!text.empty()) {
            const size_t len = sendspin_examples::terminal_utf8_char_length(text);
            if (len == 0) {
                return false;
            }
            text.remove_prefix(len);
        }
        return true;
    };
    for (const Case& c : cases) {
        EXPECT_EQ(is_valid_utf8(c.text), c.valid) << c.what;
        EXPECT_EQ(terminal_valid(c.text), c.valid) << c.what;
    }
}

// assign() refuses text over N and leaves the holder empty, NUL-terminated.
TEST(InlineText, AssignRefusesTextOverItsCapacity) {
    InlineText<4> text;
    ASSERT_TRUE(text.assign("abcd"));  // Control: text at the capacity is held
    EXPECT_EQ(text.view(), "abcd");
    EXPECT_FALSE(text.assign("abcde"));
    EXPECT_TRUE(text.empty());
    EXPECT_STREQ(text.c_str(), "");
}

// Every byte a terminal could act on is replaced by a visible escape: a C0 control, DEL and a byte
// outside well-formed UTF-8 by \xHH, a C1 control by \u00HH. Printable text, multi-byte UTF-8
// included, is copied as it is. Each control range's edge is a row on both sides. The host
// examples' escape_for_terminal() follows the same rules, so every row checks it too.
TEST(InlineText, EscapeTextForLogReplacesControlCharacters) {
    struct Case {
        const char* what;
        std::string_view text;
        std::string_view escaped;
    };
    const Case cases[] = {
        {"Control: printable ASCII", "Artist - Title [1]", "Artist - Title [1]"},
        // U+00E9, U+20AC and U+1F3B5: 2, 3 and 4 bytes
        {"Control: multi-byte printable UTF-8", "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x8E\xB5",
         "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x8E\xB5"},
        {"ESC starting an SGR sequence", "\x1B[1;31mred", "\\x1b[1;31mred"},
        {"CR and LF", "a\r\nb", "a\\x0d\\x0ab"},
        {"embedded NUL", std::string_view("a\0b", 3), "a\\x00b"},
        {"highest C0 control", "\x1F", "\\x1f"},
        {"Control: space, the first printable byte", " ", " "},
        {"Control: ~, the last printable byte", "~", "~"},
        {"DEL", "a\x7F", "a\\x7f"},
        {"C1 CSI (U+009B)", "\xC2\x9B" "2J", "\\u009b2J"},
        {"lowest C1 control (U+0080)", "\xC2\x80", "\\u0080"},
        {"highest C1 control (U+009F)", "\xC2\x9F", "\\u009f"},
        {"Control: U+00A0, the first character past C1", "\xC2\xA0", "\xC2\xA0"},
        {"a lone 0x9B, CSI to an 8-bit terminal", "\x9B" "2J", "\\x9b2J"},
        {"a character cut short", "a\xE2\x82", "a\\xe2\\x82"},
        {"an overlong form", "\xC0\xAF", "\\xc0\\xaf"},
    };
    for (const Case& c : cases) {
        std::array<char, 64> out{};
        const size_t size = escape_text_for_log(c.text, out);
        EXPECT_EQ(std::string_view(out.data(), size), c.escaped) << c.what;
        EXPECT_EQ(sendspin_examples::escape_for_terminal(c.text), c.escaped) << c.what;
    }
}

// Each control character becomes one space per byte. Every other byte stays, one that is not
// well-formed UTF-8 included: a continuation byte in the C1 range is a control only after C2.
TEST(InlineText, ReplaceControlCharactersKeepsTheLength) {
    struct Case {
        const char* what;
        std::string_view text;
        std::string_view replaced;
    };
    const Case cases[] = {
        {"Control: empty", "", ""},
        {"Control: the printable neighbors of each range", " ~\xC2\xA0", " ~\xC2\xA0"},
        // U+045B, U+201B and U+1F6DB end in 9B
        {"Control: characters with bytes in the C1 range", "\xD1\x9B\xE2\x80\x9B\xF0\x9F\x9B\x9B",
         "\xD1\x9B\xE2\x80\x9B\xF0\x9F\x9B\x9B"},
        {"Control: lone C1-range bytes", "\x80" "a\x9F", "\x80" "a\x9F"},
        {"Control: C2 with no C1 byte after it", "\xC2" "a\xC2", "\xC2" "a\xC2"},
        {"NUL", std::string_view("a\0b", 3), "a b"},
        {"C0 and DEL edges, in a run", "\x01\x1F\x7F" "a", "   a"},
        {"C1 edges", "a\xC2\x80\xC2\x9F" "b", "a    b"},
        {"C1 after a stray C2", "\xC2\xC2\x9B", "\xC2  "},
        {"a control inside a character cut short", "\xE2\x82\n\xE2\xC2\x9B", "\xE2\x82 \xE2  "},
    };
    for (const Case& c : cases) {
        // An exact heap block, so ASan sees a read past the end
        std::vector<char> text(c.text.begin(), c.text.end());
        replace_control_characters(text);
        EXPECT_EQ(std::string_view(text.data(), text.size()), c.replaced) << c.what;
    }
}

// Output that runs out of room ends before the escape or character that does not fit, never
// inside it, so a log line never prints half an escape or a broken UTF-8 sequence.
TEST(InlineText, EscapeTextForLogNeverSplitsAnEscapeOrACharacter) {
    struct Case {
        const char* what;
        std::string_view text;
        size_t room;
        std::string_view kept;
    };
    const Case cases[] = {
        {"a byte escape one byte short", "a\x1B", 4, "a"},
        {"Control: a byte escape that fits", "a\x1B", 5, "a\\x1b"},
        {"a C1 escape one byte short", "a\xC2\x9B", 6, "a"},
        {"Control: a C1 escape that fits", "a\xC2\x9B", 7, "a\\u009b"},
        {"a 2-byte character one byte short", "ab\xC3\xA9", 3, "ab"},
        {"Control: a 2-byte character that fits", "ab\xC3\xA9", 4, "ab\xC3\xA9"},
        {"a character after an escape that did not fit is dropped too", "\x1B" "a", 3, ""},
    };
    for (const Case& c : cases) {
        std::array<char, 16> out{};
        const size_t size = escape_text_for_log(c.text, std::span<char>(out.data(), c.room));
        EXPECT_EQ(std::string_view(out.data(), size), c.kept) << c.what;
    }
}

// PeerLogText cuts the text to its bound on a character boundary first and escapes what
// is left, so every escape of the kept text fits: text at the bound made only of controls, the
// most it can grow, comes out whole.
TEST(InlineText, PeerLogTextCutsThenEscapes) {
    std::string escaped_esc_run;
    for (size_t i = 0; i < PEER_TEXT_LOG_BYTES; ++i) {
        escaped_esc_run += "\\x1b";
    }
    struct Case {
        const char* what;
        std::string text;
        std::string escaped;
    };
    const Case cases[] = {
        {"Control: short text", "pairing_code_mismatch", "pairing_code_mismatch"},
        {"controls at the bound, the most the text grows", std::string(PEER_TEXT_LOG_BYTES, '\x1B'),
         escaped_esc_run},
        {"controls past the bound", std::string(PEER_TEXT_LOG_BYTES + 1, '\x1B'), escaped_esc_run},
        // 30 + 1 + 2 bytes: the C1 character straddles the bound, so the cut drops it whole and
        // no half of its escape is printed.
        {"a C1 character straddling the bound",
         std::string(PEER_TEXT_LOG_BYTES - 2, 'x') + "\x1B\xC2\x9B",
         std::string(PEER_TEXT_LOG_BYTES - 2, 'x') + "\\x1b"},
    };
    for (const Case& c : cases) {
        const PeerLogText<> logged(c.text);
        EXPECT_EQ(std::string_view(logged.data(), logged.size()), c.escaped) << c.what;
    }

    // A field bounded where it is parsed prints at its own bound.
    const std::string id(PEER_TEXT_LOG_BYTES + 8, 'k');
    const PeerLogText<PEER_TEXT_LOG_BYTES + 8> bounded(id + "\x1B");
    EXPECT_EQ(std::string_view(bounded.data(), bounded.size()), id);
}

}  // namespace
}  // namespace sendspin
