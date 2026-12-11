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

/// @file inline_text.h
/// @brief Bounded text held inside the object, UTF-8 validation and safe truncation, and the
/// bounded, escaped form a log line prints a peer's text in

#pragma once

#include "platform/compiler.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace sendspin {

/// @brief High two bits of a UTF-8 byte, which 0b10 marks as a continuation byte
constexpr uint8_t UTF8_CONTINUATION_MASK = 0xC0;
/// @brief Masked value of a UTF-8 continuation byte
constexpr uint8_t UTF8_CONTINUATION_BITS = 0x80;
/// @brief Continuation bytes one UTF-8 character carries past its lead byte, at most
constexpr int UTF8_MAX_CONTINUATION_BYTES = 3;

/// @brief Returns the longest prefix of `text`, at most `max_bytes` long, that ends on a UTF-8
/// character boundary
///
/// Backs off over at most three continuation bytes, the most one UTF-8 character carries past its
/// lead byte, so text that is not UTF-8 is still cut within three bytes of `max_bytes`.
inline std::string_view utf8_truncate(std::string_view text, size_t max_bytes) {
    if (text.size() <= max_bytes) {
        return text;
    }
    size_t len = max_bytes;
    for (int backed_off = 0; backed_off < UTF8_MAX_CONTINUATION_BYTES && len > 0; ++backed_off) {
        if ((static_cast<uint8_t>(text[len]) & UTF8_CONTINUATION_MASK) != UTF8_CONTINUATION_BITS) {
            break;
        }
        --len;
    }
    return text.substr(0, len);
}

/// @brief Length of the well-formed UTF-8 character (RFC 3629: no overlong form, no surrogate,
/// nothing past U+10FFFF) `text` starts with, or 0 when it is empty or starts with none
inline size_t utf8_char_length(std::string_view text) {
    // RFC 3629 section 4 byte ranges
    constexpr unsigned char CONT_MIN = 0x80;  // also the first non-ASCII byte
    constexpr unsigned char CONT_MAX = 0xBF;
    constexpr unsigned char LEAD2_MIN = 0xC2;  // 0xC0 and 0xC1 only start overlong forms
    constexpr unsigned char LEAD3_MIN = 0xE0;
    constexpr unsigned char LEAD4_MIN = 0xF0;
    constexpr unsigned char LEAD_MAX = 0xF4;        // above it lies past U+10FFFF
    constexpr unsigned char AFTER_E0_MIN = 0xA0;    // E0 80..9F is overlong
    constexpr unsigned char SURROGATE_LEAD = 0xED;  // ED A0..BF encodes a surrogate
    constexpr unsigned char AFTER_ED_MAX = 0x9F;
    constexpr unsigned char AFTER_F0_MIN = 0x90;  // F0 80..8F is overlong
    constexpr unsigned char AFTER_F4_MAX = 0x8F;  // F4 90.. is past U+10FFFF

    if (text.empty()) {
        return 0;
    }
    const auto lead = static_cast<unsigned char>(text[0]);
    if (lead < CONT_MIN) {
        return 1;
    }
    if (lead < LEAD2_MIN || lead > LEAD_MAX) {
        return 0;
    }
    size_t len = 2;
    unsigned char lo = CONT_MIN;  // bounds of the first continuation byte
    unsigned char hi = CONT_MAX;
    if (lead >= LEAD4_MIN) {
        len = 4;
        lo = lead == LEAD4_MIN ? AFTER_F0_MIN : CONT_MIN;
        hi = lead == LEAD_MAX ? AFTER_F4_MAX : CONT_MAX;
    } else if (lead >= LEAD3_MIN) {
        len = 3;
        lo = lead == LEAD3_MIN ? AFTER_E0_MIN : CONT_MIN;
        hi = lead == SURROGATE_LEAD ? AFTER_ED_MAX : CONT_MAX;
    }
    if (text.size() < len) {
        return 0;
    }
    for (size_t k = 1; k < len; ++k) {
        const auto c = static_cast<unsigned char>(text[k]);
        if (c < lo || c > hi) {
            return 0;
        }
        lo = CONT_MIN;
        hi = CONT_MAX;
    }
    return len;
}

/// @brief Whether `text` is well-formed UTF-8 (RFC 3629: no overlong forms, no surrogates)
inline bool is_valid_utf8(std::string_view text) {
    while (!text.empty()) {
        const size_t len = utf8_char_length(text);
        if (len == 0) {
            return false;
        }
        text.remove_prefix(len);
    }
    return true;
}

/// @brief Most bytes of a peer's text (a message type, a reason, an unrecognized value) one log
/// line prints. Every such value messaging.md and pairing.md define fits; the longest,
/// "pairing_code_mismatch", is 21 bytes.
constexpr size_t PEER_TEXT_LOG_BYTES = 32;

/// @brief Most bytes escape_text_for_log() writes for one byte of text: a control byte, or a byte
/// outside well-formed UTF-8, becomes the four bytes `\xHH`
constexpr size_t LOG_ESCAPE_MAX_GROWTH = 4;

/// @brief Writes `text` into `out` with every byte a terminal could act on replaced by a visible
/// escape, and returns the bytes written
///
/// A C0 control (0x00-0x1F: NUL, ESC, CR and LF among them), DEL (0x7F) and every byte outside
/// well-formed UTF-8 (a lone 0x9B is CSI to a terminal that reads 8-bit controls) become `\xHH`;
/// a C1 control (U+0080-U+009F) becomes `\u00HH`. Printable ASCII and every other well-formed
/// UTF-8 character are copied as they are. A character or escape that does not fit in what is left
/// of `out` ends the output before it, so neither is ever split. Writes no NUL.
size_t escape_text_for_log(std::string_view text, std::span<char> out);

/// @brief A peer's text cut to at most MaxTextBytes, on a UTF-8 character boundary, and escaped by
/// escape_text_for_log(), for a log line's `%.*s`
///
/// The buffer holds MaxTextBytes * LOG_ESCAPE_MAX_GROWTH bytes, so the cut text always escapes
/// whole: 128 bytes at the PEER_TEXT_LOG_BYTES default. A log line takes it through
/// log_peer_text(), which keeps it out of the caller's frame.
template <size_t MaxTextBytes = PEER_TEXT_LOG_BYTES>
class PeerLogText {
public:
    explicit PeerLogText(std::string_view text)
        : size_(escape_text_for_log(utf8_truncate(text, MaxTextBytes), this->chars_)) {}

    const char* data() const {
        return this->chars_.data();
    }

    size_t size() const {
        return this->size_;
    }

    std::string_view view() const {
        return {this->chars_.data(), this->size_};
    }

private:
    std::array<char, MaxTextBytes * LOG_ESCAPE_MAX_GROWTH> chars_;
    size_t size_;
};

/// @brief `text` cut to at most MaxTextBytes and escaped, for a log line's `%.*s`
template <size_t MaxTextBytes = PEER_TEXT_LOG_BYTES>
PeerLogText<MaxTextBytes> peer_text_for_log(std::string_view text) {
    return PeerLogText<MaxTextBytes>(text);
}

/// @brief Calls `log(size, data)` with peer_text_for_log<MaxTextBytes>(text), for the `%.*s` of the
/// log line `log` prints
///
/// Every log line that prints a peer's text prints it through this: a type, a reason, an
/// unrecognized value at the PEER_TEXT_LOG_BYTES default, and a field already bounded where it is
/// parsed (a name, a psk_id) at that field's bound. The escape buffer sits in this function's own
/// frame, never inlined into the caller's, so a caller on a task's deepest call chain (the JSON
/// dispatch, the handshake, both of which also send) does not grow by it; this frame is followed
/// only by the log call's own.
template <size_t MaxTextBytes = PEER_TEXT_LOG_BYTES, typename LogFn>
SS_NOINLINE void log_peer_text(std::string_view text, LogFn&& log) {
    const PeerLogText<MaxTextBytes> logged(text);
    log(static_cast<int>(logged.size()), logged.data());
}

/// @brief Text of at most N bytes held inline, NUL-terminated
template <size_t N>
class InlineText {
    static_assert(N <= UINT8_MAX, "InlineText holds its size in a uint8_t");

public:
    InlineText() = default;

    /// @brief Holds `text`.
    /// @return false, leaving the text empty, when `text` is longer than N.
    [[nodiscard]] bool assign(std::string_view text) {
        if (text.size() > N) {
            this->set(std::string_view{});
            return false;
        }
        this->set(text);
        return true;
    }

    std::string_view view() const {
        return {this->chars_.data(), this->size_};
    }

    const char* c_str() const {
        return this->chars_.data();
    }

    bool empty() const {
        return this->size_ == 0;
    }

    static constexpr size_t capacity() {
        return N;
    }

    bool operator==(std::string_view other) const {
        return this->view() == other;
    }

    bool operator==(const InlineText& other) const {
        return this->view() == other.view();
    }

private:
    void set(std::string_view text) {
        text.copy(this->chars_.data(), text.size());
        this->chars_[text.size()] = '\0';
        this->size_ = static_cast<uint8_t>(text.size());
    }

    std::array<char, N + 1> chars_{};
    uint8_t size_{0};
};

/// @brief The view of `text`, or nullopt when it holds no value
template <size_t N>
std::optional<std::string_view> optional_view(const std::optional<InlineText<N>>& text) {
    if (!text.has_value()) {
        return std::nullopt;
    }
    return text->view();
}

}  // namespace sendspin
