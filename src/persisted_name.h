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

/// @file persisted_name.h
/// @brief The layout of a stored name (persistence_keys::CLIENT_NAME, SOURCE_NAME): a length byte,
/// then that many bytes of UTF-8, zero padded

#pragma once

#include "protocol_messages.h"
#include "sendspin/persistence_keys.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace sendspin {

/// @brief A stored name blob: the length byte and the longest name
using PersistedName = std::array<uint8_t, persistence_keys::CLIENT_NAME_SIZE>;

static_assert(persistence_keys::CLIENT_NAME_SIZE == 1 + MAX_FRIENDLY_NAME_BYTES,
              "a stored name holds its length byte and the longest name");

/// @brief Encodes `name` as a stored name blob
inline PersistedName encode_persisted_name(const FriendlyName& name) {
    const std::string_view text = name.view();
    PersistedName blob{};
    blob[0] = static_cast<uint8_t>(text.size());
    std::copy(text.begin(), text.end(), blob.begin() + 1);
    return blob;
}

/// @brief Decodes a stored name blob
/// @return The name, viewing `blob`, or nullopt when its length byte is over
///         MAX_FRIENDLY_NAME_BYTES or the name is not sendable (is_sendable_text()).
inline std::optional<std::string_view> decode_persisted_name(const PersistedName& blob) {
    const size_t length = blob[0];
    if (length > MAX_FRIENDLY_NAME_BYTES) {
        return std::nullopt;
    }
    const std::string_view name(reinterpret_cast<const char*>(blob.data() + 1), length);
    if (!is_sendable_text(name)) {
        return std::nullopt;
    }
    return name;
}

}  // namespace sendspin
