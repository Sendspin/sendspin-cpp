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

#include "pairing_code.h"

#include "platform/crypto.h"

#include <cstring>

namespace sendspin {

// ============================================================================
// pairing_generate_nonce
// ============================================================================

std::array<uint8_t, PAIRING_NONCE_SIZE> pairing_generate_nonce() {
    std::array<uint8_t, PAIRING_NONCE_SIZE> nonce{};
    platform_random_bytes(nonce.data(), nonce.size());
    return nonce;
}

// ============================================================================
// pairing_code_commit
// ============================================================================

std::optional<std::array<uint8_t, PAIRING_COMMIT_SIZE>> pairing_code_commit(const uint8_t* nonce,
                                                                            size_t nonce_len) {
    if (nonce_len != PAIRING_NONCE_SIZE) {
        return std::nullopt;
    }

    const auto* label = reinterpret_cast<const uint8_t*>(PAIRING_COMMIT_LABEL.data());
    size_t label_len = PAIRING_COMMIT_LABEL.size();

    Sha256 h;
    if (!h.ok()) {
        // Same rationale as pairing_code_digest(): a failed hash state finalizes to an all-zero
        // digest, and an all-zero commit_B would go out on the wire as a binding commitment.
        return std::nullopt;
    }
    h.update(label, label_len);
    h.update(nonce, nonce_len);
    auto commitment = h.finalize();
    if (!h.ok()) {
        return std::nullopt;
    }
    return commitment;
}

// ============================================================================
// pairing_code_digest
// ============================================================================

std::optional<std::array<uint8_t, 32>> pairing_code_digest(const uint8_t* handshake_hash,
                                                           size_t hash_len, const uint8_t* nonce_a,
                                                           size_t nonce_a_len,
                                                           const uint8_t* nonce_b,
                                                           size_t nonce_b_len) {
    if (hash_len != SHA256_DIGEST_SIZE || nonce_a_len != PAIRING_NONCE_SIZE ||
        nonce_b_len != PAIRING_NONCE_SIZE) {
        return std::nullopt;
    }

    const auto* label = reinterpret_cast<const uint8_t*>(PAIRING_CODE_DERIVE_LABEL.data());
    size_t label_len = PAIRING_CODE_DERIVE_LABEL.size();

    Sha256 h;
    if (!h.ok()) {
        // noise_hashstate_new_by_name() failed (allocation failure or missing algorithm); h is
        // a no-op in this state and finalize() would silently yield an all-zero digest, which
        // for a pairing code would produce a predictable code instead of failing loudly.
        return std::nullopt;
    }
    h.update(label, label_len);
    h.update(handshake_hash, hash_len);
    h.update(nonce_a, nonce_a_len);
    h.update(nonce_b, nonce_b_len);
    auto digest = h.finalize();
    if (!h.ok()) {
        // A mid-stream update()/finalize() failure; same rationale as the ok() check above:
        // do not derive a code from a zero digest.
        return std::nullopt;
    }
    return digest;
}

// ============================================================================
// pairing_code_digits / pairing_code_qr_bytes
// ============================================================================

/// @brief The radix of the decimal pairing code.
static constexpr uint32_t DECIMAL_BASE = 10;

/// @brief 10^DYNAMIC_PAIRING_CODE_DIGITS, the modulus the digest is reduced by.
static constexpr uint64_t DECIMAL_CODE_MODULUS_WIDE = [] {
    uint64_t modulus = 1;
    for (int i = 0; i < DYNAMIC_PAIRING_CODE_DIGITS; ++i) {
        modulus *= DECIMAL_BASE;
    }
    return modulus;
}();

// Horner's step below forms acc * 256 + byte with acc < modulus, at most 256 * modulus - 1, which
// must stay inside uint32_t.
static_assert(DECIMAL_CODE_MODULUS_WIDE * 256 - 1 <= UINT32_MAX,
              "the code length must keep the Horner reduction inside 32 bits");
static constexpr auto DECIMAL_CODE_MODULUS = static_cast<uint32_t>(DECIMAL_CODE_MODULUS_WIDE);

DynamicPairingCodeDigits pairing_code_digits(const std::array<uint8_t, 32>& digest) {
    // Reduce the big-endian 256-bit digest modulo 10^6 by Horner's method. acc stays below the
    // modulus after every step, so no 64-bit or 128-bit arithmetic is needed.
    uint32_t acc = 0;
    for (size_t i = 0; i < SHA256_DIGEST_SIZE; ++i) {
        acc = (acc * 256 + digest[i]) % DECIMAL_CODE_MODULUS;
    }

    std::array<char, DYNAMIC_PAIRING_CODE_DIGITS> chars{};
    for (int i = DYNAMIC_PAIRING_CODE_DIGITS - 1; i >= 0; --i) {
        chars[static_cast<size_t>(i)] = static_cast<char>('0' + (acc % DECIMAL_BASE));
        acc /= DECIMAL_BASE;
    }
    DynamicPairingCodeDigits code;
    (void)code.assign({chars.data(), chars.size()});  // Exactly the held length
    return code;
}

std::array<uint8_t, QR_PAIRING_CODE_SIZE> pairing_code_qr_bytes(
    const std::array<uint8_t, 32>& digest) {
    std::array<uint8_t, QR_PAIRING_CODE_SIZE> code{};
    std::memcpy(code.data(), digest.data(), QR_PAIRING_CODE_SIZE);
    return code;
}

}  // namespace sendspin
