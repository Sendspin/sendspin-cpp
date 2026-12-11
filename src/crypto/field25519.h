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

/// @file field25519.h
/// @brief Self-contained, constant-time 256-bit modular arithmetic over GF(2^255-19), providing
/// only what CPace-X25519-SHA512 needs. No dependencies beyond platform/compiler.h; one code path
/// on host and ESP32.

#pragma once

#include "platform/compiler.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>

namespace sendspin {
namespace field25519 {

// p = 2^255 - 19, stored as four 64-bit limbs in little-endian order.
// Verified against Python: (2**255-19).to_bytes(32,'little') split into 8-byte chunks.

/// @brief A field element mod p = 2^255-19, stored as four 64-bit limbs (little-endian).
struct Fp {
    uint64_t limbs[4]{};  // limbs[0] = least significant 64 bits
};

// ============================================================================
// Internal helpers
// ============================================================================

// p = 2^255 - 19
static constexpr Fp FP_P = {{
    0xFFFFFFFFFFFFFFEDULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x7FFFFFFFFFFFFFFFULL,
}};

// 2^256 mod p = 38 (because 2^255 = p + 19): the multiplier that folds bits past 2^256 back in
static constexpr uint64_t FP_2_256_MOD_P = 38;

// p - 2 (for Fermat inverse: a^(p-2) mod p)
static constexpr Fp FP_P_MINUS_2 = {{
    0xFFFFFFFFFFFFFFEBULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x7FFFFFFFFFFFFFFFULL,
}};

// (p - 1) / 2 (for Legendre symbol exponentiation)
// (2^255 - 20) / 2 = 2^254 - 10
static constexpr Fp FP_LEGENDRE = {{
    0xFFFFFFFFFFFFFFF6ULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x3FFFFFFFFFFFFFFFULL,
}};

/// @brief Decode 32 little-endian bytes into a Fp.
/// The top bit is not cleared here; callers (Elligator2) clear it themselves.
inline Fp fp_from_le(const uint8_t* b) {
    Fp r;
    for (int i = 0; i < 4; ++i) {
        r.limbs[i] = 0;
        for (int j = 0; j < 8; ++j) {
            r.limbs[i] |= static_cast<uint64_t>(b[i * 8 + j]) << (j * 8);
        }
    }
    return r;
}

/// @brief Encode a Fp into 32 little-endian bytes.
inline std::array<uint8_t, 32> fp_to_le(const Fp& a) {
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 8; ++j) {
            out[i * 8 + j] = static_cast<uint8_t>((a.limbs[i] >> (j * 8)) & 0xFF);
        }
    }
    return out;
}

// ============================================================================
// Constant time
//
// CPace runs this arithmetic on a hash of the pairing code, before the peer has proven it knows
// the code, so how long it takes must not depend on the values: no branch, early exit or memory
// index depends on an operand. Only fp_pow's exponent, a public constant, steers control flow.
//
// That has to hold in the generated code, not just the source. A 32-bit target with no carry
// flag (Xtensa, the ESP32's core) lowers both an unsigned comparison (`a < b`) and the carry
// between the halves of a uint64_t addition into a conditional branch. So:
// - every addition and subtraction is done on 32-bit halves (adc32/sbb32), with the carry or
//   borrow computed from the operands' and result's top bits rather than by a comparison;
// - every product is a 32x32->64 multiply (mul32_wide): a multiply-low and multiply-high pair
//   (`mull`/`muluh` on Xtensa, `mul`/`mulhu` on RISC-V), never a libgcc call;
// - a choice between two values is a mask select (ct_mask64), never `if` or `?:`;
// - value_barrier() hides each sum, mask and multiplier from the optimizer, so it cannot see
//   that a carry is 0 or 1, rebuild a comparison from a carry formula, or expand a multiply by a
//   constant into shifts and adds;
// - the primitives are SS_ALWAYS_INLINE, so even at -Os and -Og they add no call and no stack
//   frame to the field operations that use them.
// In the arithmetic the uint64_t limbs are only ever split, joined, shifted by 32, masked and ORed,
// which a 32-bit target does register by register; the byte conversions and fp_pow's exponent
// walk shift by public amounts only. No `unsigned __int128` either, which 32-bit targets lack:
// there is one code path on every platform, so the host tests validate exactly what runs on the
// device.
// ============================================================================

/// @brief The low 32 bits of `x`.
SS_ALWAYS_INLINE inline uint32_t lo32(uint64_t x) {
    return static_cast<uint32_t>(x);
}

/// @brief The high 32 bits of `x`.
SS_ALWAYS_INLINE inline uint32_t hi32(uint64_t x) {
    return static_cast<uint32_t>(x >> 32);
}

/// @brief The 64-bit value hi:lo.
SS_ALWAYS_INLINE inline uint64_t join64(uint32_t hi, uint32_t lo) {
    return (static_cast<uint64_t>(hi) << 32) | lo;
}

/// @brief The index of a 32-bit word's top bit, where adc32 and sbb32 read the carry or borrow.
static constexpr uint32_t WORD_TOP_BIT = 31;

/// @brief 32-bit a + b + carry_in, carry_in 0 or 1. Returns the low 32 bits; sets carry_out to
/// 0/1: the majority of the top bits of a, b and the carry into them, read from the sum.
SS_ALWAYS_INLINE inline uint32_t adc32(uint32_t a, uint32_t b, uint32_t carry_in,
                                       uint32_t& carry_out) {
    const uint32_t s = value_barrier(a + b + carry_in);
    carry_out = ((a & b) | ((a | b) & ~s)) >> WORD_TOP_BIT;
    return s;
}

/// @brief 32-bit a - b - borrow_in, borrow_in 0 or 1. Returns the low 32 bits; sets borrow_out
/// to 0/1, read from the top bits of a, b and the difference.
SS_ALWAYS_INLINE inline uint32_t sbb32(uint32_t a, uint32_t b, uint32_t borrow_in,
                                       uint32_t& borrow_out) {
    const uint32_t d = value_barrier(a - b - borrow_in);
    borrow_out = ((~a & b) | ((~a | b) & d)) >> WORD_TOP_BIT;
    return d;
}

/// @brief 32x32 -> 64 bit unsigned multiply.
SS_ALWAYS_INLINE inline uint64_t mul32_wide(uint32_t a, uint32_t b) {
    return static_cast<uint64_t>(value_barrier(a)) * value_barrier(b);
}

/// @brief Add a + b + carry_in, carry_in 0 or 1. Returns the low 64 bits; sets carry_out to 0/1.
SS_ALWAYS_INLINE inline uint64_t adc64(uint64_t a, uint64_t b, uint64_t carry_in,
                                       uint64_t& carry_out) {
    uint32_t carry = 0;
    const uint32_t lo = adc32(lo32(a), lo32(b), lo32(carry_in), carry);
    const uint32_t hi = adc32(hi32(a), hi32(b), carry, carry);
    carry_out = carry;
    return join64(hi, lo);
}

/// @brief a + b + carry_in, carry_in 0 or 1, for a sum the caller has bounded below 2^64.
SS_ALWAYS_INLINE inline uint64_t add64(uint64_t a, uint64_t b, uint64_t carry_in = 0) {
    uint64_t carry_out = 0;  // always 0 under the caller's bound
    return adc64(a, b, carry_in, carry_out);
}

/// @brief Subtract a - b - borrow_in, borrow_in 0 or 1. Returns the low 64 bits; sets
/// borrow_out to 0/1.
SS_ALWAYS_INLINE inline uint64_t sbb64(uint64_t a, uint64_t b, uint64_t borrow_in,
                                       uint64_t& borrow_out) {
    uint32_t borrow = 0;
    const uint32_t lo = sbb32(lo32(a), lo32(b), lo32(borrow_in), borrow);
    const uint32_t hi = sbb32(hi32(a), hi32(b), borrow, borrow);
    borrow_out = borrow;
    return join64(hi, lo);
}

/// @brief All ones when `bit` is 1, zero when it is 0.
SS_ALWAYS_INLINE inline uint64_t ct_mask64(uint64_t bit) {
    const uint32_t mask = value_barrier(0U - lo32(bit));
    return join64(mask, mask);
}

/// @brief 64x64 -> 128 bit unsigned multiply. Sets hi:lo to the full product.
inline void mul64_wide(uint64_t a, uint64_t b, uint64_t& hi, uint64_t& lo) {
    const uint64_t ll = mul32_wide(lo32(a), lo32(b));
    const uint64_t lh = mul32_wide(lo32(a), hi32(b));
    const uint64_t hl = mul32_wide(hi32(a), lo32(b));
    const uint64_t hh = mul32_wide(hi32(a), hi32(b));
    // a*b = ll + (lh + hl) * 2^32 + hh * 2^64. The high half cannot overflow: a*b < 2^128.
    uint64_t c1 = 0;
    uint64_t c2 = 0;
    lo = adc64(ll, lh << 32, 0, c1);
    lo = adc64(lo, hl << 32, 0, c2);
    hi = add64(hh, lh >> 32, c1);
    hi = add64(hi, hl >> 32, c2);
}

// ============================================================================
// Fully reduce a value that may be in [0, 2p-1] to [0, p-1].
//
// Always subtracts p, then keeps the original instead when the subtraction borrowed (the value
// was already below p), choosing with a mask rather than a branch.
// Called after add, sub, and mul operations.
// ============================================================================

inline Fp fp_reduce(const Fp& a) {
    Fp r;
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        r.limbs[i] = sbb64(a.limbs[i], FP_P.limbs[i], borrow, borrow);
    }
    const uint64_t keep_a = ct_mask64(borrow);
    for (int i = 0; i < 4; ++i) {
        r.limbs[i] = (a.limbs[i] & keep_a) | (r.limbs[i] & ~keep_a);
    }
    return r;
}

// ============================================================================
// Fully reduce a value anywhere in [0, 2^256) to [0, p-1].
//
// The single conditional subtraction above is only enough for inputs below 2p.
// The 38-fold in fp_mul/fp_scale leaves a value that is merely below 2^256, and
// 2^256 = 2p + 38, so an input in [2p, 2^256) needs a second subtraction: one
// pass would leave it in [p, p+38), i.e. still non-canonical. That band is not
// exotic: it is reachable whenever the true result is congruent to a value
// below 38, which is exactly what an inverse or a Legendre exponentiation
// produces (fp_mul(x, fp_inv(x)) hit it for ~25% of random x, returning p+1
// instead of 1). A non-canonical Fp then encodes to the wrong 32 bytes through
// fp_to_le(), which does not reduce.
//
// Two passes always suffice because 2^256 < 3p.
// ============================================================================

inline Fp fp_reduce_full(const Fp& a) {
    return fp_reduce(fp_reduce(a));
}

/// @brief Fold `carry`, the overflow past 2^256 of a 256-bit value `r` (bounded by 2^26), back
/// into r, leaving a value below 2^256 that is congruent mod p.
///
/// The carry's positional value is 2^256, and 2^256 mod p = 38, so it is added into limb 0 as
/// carry*38. That addition can itself carry out of limb 0 (a carry with positional value 2^64,
/// not 2^256), so it is propagated through limbs 1..3, not folded by 38 again. Only a carry that
/// makes it all the way out of limb 3 a second time has positional value 2^256 and is folded by
/// 38; when it does, limbs 1..3 just wrapped to zero and limb 0 holds a value below carry*38, so
/// adding 38 more cannot overflow limb 0. Every limb is visited whatever the carries are.
inline void fp_fold_carry(Fp& r, uint64_t carry) {
    // carry < 2^26, so carry*38 < 2^32 and one 32x32 multiply gives all of it.
    const uint64_t addend = mul32_wide(lo32(carry), lo32(FP_2_256_MOD_P));
    uint64_t prop = 0;
    r.limbs[0] = adc64(r.limbs[0], addend, 0, prop);
    for (int i = 1; i < 4; ++i) {
        r.limbs[i] = adc64(r.limbs[i], 0, prop, prop);
    }
    r.limbs[0] = add64(r.limbs[0], FP_2_256_MOD_P & ct_mask64(prop));
}

// ============================================================================
// Montgomery-free 256-bit mod-p multiplication using schoolbook 128-bit math.
//
// We compute a * b as a 512-bit product then reduce mod p.
// Reduction of a 512-bit number n mod (2^255-19):
//   n = n_lo + n_hi * 2^256
//   n mod p = n_lo + n_hi * 38   (because 2^255 = p + 19 => 2^256 mod p = 38)
// The fold leaves a value below 2^256, which is 2p + 38, so the final step must be the
// two-subtraction fp_reduce_full(), not a single conditional subtraction.
// ============================================================================

inline Fp fp_mul(const Fp& a, const Fp& b) {
    // lo[0..7]: 512-bit product limbs (lo[0] = least significant 64 bits)
    uint64_t lo[8]{};

    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            // prod = a[i]*b[j] + lo[i+j] + carry, spread across (phi:plo).
            uint64_t phi = 0;
            uint64_t plo = 0;
            mul64_wide(a.limbs[i], b.limbs[j], phi, plo);
            uint64_t c1 = 0, c2 = 0;
            uint64_t t = adc64(plo, lo[i + j], 0, c1);
            t = adc64(t, carry, 0, c2);
            lo[i + j] = t;
            // Equals the full 128-bit prod >> 64; provably <= 2^64-1, so no overflow.
            carry = add64(phi, c1, c2);
        }
        // Row i has written lo[i..i+3] and earlier rows only up to lo[i+3], so lo[i+4] is free.
        lo[i + 4] = carry;
    }

    // Pass 1: fold upper 256 bits (lo[4..7]) using multiplier 38 (see the banner above).
    Fp r;
    uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        // v = lo[i] + lo[i+4]*38 + carry, spread across (mhi:mlo) for the product.
        uint64_t mhi = 0;
        uint64_t mlo = 0;
        mul64_wide(lo[i + 4], FP_2_256_MOD_P, mhi, mlo);  // mhi <= 37
        uint64_t c1 = 0, c2 = 0;
        uint64_t t = adc64(lo[i], mlo, 0, c1);
        t = adc64(t, carry, 0, c2);
        r.limbs[i] = t;
        carry = add64(mhi, c1, c2);  // small (<= ~38)
    }
    // `carry` is the carry out of limb 3, the true overflow past 2^256 (bounded by ~38).
    fp_fold_carry(r, carry);

    // Pass 2: fully reduce (the fold is only bounded by 2^256 = 2p + 38).
    return fp_reduce_full(r);
}

/// @brief Modular addition: (a + b) mod p.
inline Fp fp_add(const Fp& a, const Fp& b) {
    // Compute 256-bit sum (no overflow out of the top since a, b < p < 2^255).
    Fp r;
    uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        r.limbs[i] = adc64(a.limbs[i], b.limbs[i], carry, carry);
    }
    // Result in [0, 2p-2]; conditionally subtract p.
    return fp_reduce(r);
}

/// @brief Modular subtraction: (a - b) mod p.
inline Fp fp_sub(const Fp& a, const Fp& b) {
    // a - b mod p = a + (p - b) mod p
    // Compute p - b (no underflow if b < p).
    Fp p_minus_b;
    {
        uint64_t borrow = 0;
        for (int i = 0; i < 4; ++i) {
            p_minus_b.limbs[i] = sbb64(FP_P.limbs[i], b.limbs[i], borrow, borrow);
        }
    }
    return fp_add(a, p_minus_b);
}

/// @brief Modular exponentiation: base^exp mod p using square-and-multiply.
/// `exp` must be public: the multiply runs only for its set bits, so the time depends on it (and
/// never on `base`). Its only callers pass the constants p-2 and (p-1)/2.
inline Fp fp_pow(const Fp& base, const Fp& exp) {
    Fp result = {{1, 0, 0, 0}};
    Fp cur = base;
    for (uint64_t e : exp.limbs) {
        for (int bit = 0; bit < 64; ++bit) {
            if ((e >> bit) & 1) {
                result = fp_mul(result, cur);
            }
            cur = fp_mul(cur, cur);
        }
    }
    return result;
}

/// @brief Modular inverse: a^(p-2) mod p (Fermat's little theorem).
inline Fp fp_inv(const Fp& a) {
    return fp_pow(a, FP_P_MINUS_2);
}

/// @brief Legendre symbol exponentiation: a^((p-1)/2) mod p.
/// Returns Fp with value 0, 1, or p-1.
inline Fp fp_legendre_pow(const Fp& a) {
    return fp_pow(a, FP_LEGENDRE);
}

/// @brief Scale a Fp by a small integer constant (< 2^26) without full multiplication.
inline Fp fp_scale(const Fp& a, uint64_t s) {
    // The single-step carry fold below is only exact for small scalars: the loop carry can
    // reach ~s, and it is folded back with multiplier 38 assuming it fits alongside limb 0.
    // Callers only pass tiny constants (2 and 486662). Guard against a future large-s caller.
    assert(s < (static_cast<uint64_t>(1) << 26));
    uint64_t carry = 0;
    Fp r;
    for (int i = 0; i < 4; ++i) {
        // prod = a[i]*s + carry, spread across (phi:plo).
        uint64_t phi = 0;
        uint64_t plo = 0;
        mul64_wide(a.limbs[i], s, phi, plo);
        uint64_t c1 = 0;
        r.limbs[i] = adc64(plo, carry, 0, c1);
        carry = add64(phi, c1);  // small: s < 2^26 so phi < 2^26
    }
    // Same carry fold as fp_mul (the bound here is s < 2^26).
    fp_fold_carry(r, carry);
    return fp_reduce_full(r);
}

}  // namespace field25519
}  // namespace sendspin
