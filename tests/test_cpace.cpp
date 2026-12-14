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

// CPace-X25519-SHA512 known-answer tests and round-trip tests.
//
// Expected bytes were extracted by running the Python reference:
//   aiosendspin/.venv/bin/python3 importing aiosendspin.noise.cpace
//   with fixed inputs (see comments per test),
// except CPaceDraft21Vectors, which come from the spec itself.

#include "crypto/cpace.h"
#include "crypto_test_helpers.h"
#include "test_util.h"
#include "field25519.h"
#include "platform/crypto.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local

namespace {

/// Collects what the CPace LV encoders feed it, so a test can read the bytes they hash.
struct ByteSink {
    std::vector<uint8_t> bytes;

    void update(const uint8_t* data, size_t len) {
        this->bytes.insert(this->bytes.end(), data, data + len);
    }
};

/// draft-irtf-cfrg-cpace-21 `lv_cat` of `parts`: cpace_prepend_len() over each in turn.
std::vector<uint8_t> lv_cat(std::initializer_list<std::pair<const uint8_t*, size_t>> parts) {
    ByteSink sink;
    for (const auto& [data, len] : parts) {
        cpace_prepend_len(sink, data, len);
    }
    return sink.bytes;
}

}  // namespace

// ============================================================================
// Building-block KATs
// ============================================================================

// --- cpace_prepend_len / lv_cat ---
// Reference: _prepend_len / _lv_cat in cpace.py. Expected values from running the Python
// reference.

TEST(CPacePrimitives, EncodingPrimitiveKats) {
    struct Row {
        const char* name;
        std::vector<uint8_t> data;
        std::string expected_hex;
    };
    const std::vector<uint8_t> dsi(reinterpret_cast<const uint8_t*>("CPace255"),
                                   reinterpret_cast<const uint8_t*>("CPace255") + 8);
    // A length of 128 needs two varint bytes: 0x80 = (128 & 0x7F) | 0x80, then 0x01 = 128 >> 7.
    std::string long_expected = "8001";
    for (int i = 0; i < 128; ++i) {
        long_expected += "78";
    }
    const Row rows[] = {
        {"empty", {}, "00"},
        {"one-byte", {0x41}, "0141"},
        {"eight-byte-dsi", dsi, "084350616365323535"},
        {"128-bytes-needs-two-varint-bytes", std::vector<uint8_t>(128, 0x78), long_expected},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ByteSink result;
        cpace_prepend_len(result, row.data.empty() ? nullptr : row.data.data(), row.data.size());
        EXPECT_EQ(to_hex(result.bytes), row.expected_hex);
    }

    // _lv_cat is prepend_len applied to each element and concatenated:
    // _lv_cat(b'hello', b'world') = b'\x05hello\x05world'.
    const uint8_t* hello = reinterpret_cast<const uint8_t*>("hello");
    const uint8_t* world = reinterpret_cast<const uint8_t*>("world");
    EXPECT_EQ(to_hex(lv_cat({{hello, 5}, {world, 5}})), "0568656c6c6f05776f726c64");
}

// --- cpace_generator_string ---

TEST(CPacePrimitives, GeneratorStringKat) {
    // _generator_string(b'1234', b'', b'test-session-id-1234567890123456')
    // Expected hex from Python reference.
    const uint8_t* prs = reinterpret_cast<const uint8_t*>("1234");
    const uint8_t* sid = reinterpret_cast<const uint8_t*>("test-session-id-1234567890123456");
    ByteSink sink;
    cpace_generator_string(sink, prs, 4, nullptr, 0, sid, 32);
    const std::vector<uint8_t>& gs = sink.bytes;
    EXPECT_EQ(gs.size(), 162u);
    // Expected: from Python _generator_string(b'1234', b'', b'test-session-id-1234567890123456')
    // Structure: lv(DSI=8B) + lv(prs=4B) + lv(113 zero bytes) + lv(ci='') + lv(sid=32B)
    EXPECT_EQ(to_hex(gs),
        "0843506163653235350431323334710000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0020746573742d73657373696f6e2d69642d3132333435363738393031323334"
        "3536");
}

// --- cpace_decode_u ---

TEST(CPacePrimitives, DecodeUClearsTopBit) {
    // _decode_u(bytes(range(31)) + b'\xff') clears the top bit of byte 31.
    // Expected: same as range(32) with byte 31 having bit 7 cleared.
    // Input: 0x00 .. 0x1e 0xff; expected output: 0x00..0x1e 0x7f
    std::array<uint8_t, 32> src{};
    for (int i = 0; i < 31; ++i) src[i] = static_cast<uint8_t>(i);
    src[31] = 0xff;
    auto result = cpace_decode_u(src.data(), 32);
    EXPECT_EQ(result[31], 0x7fu);
    for (int i = 0; i < 31; ++i) {
        EXPECT_EQ(result[i], static_cast<uint8_t>(i));
    }
}

// --- cpace_elligator2 ---
// Expected values from Python: _elligator2(r_int)

TEST(CPacePrimitives, Elligator2FixedInput) {
    // r_val = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
    // r_le: efcdab9078563412efcdab9078563412efcdab9078563412efcdab9078563412
    // Expected from Python reference.
    auto r = from_hex_arr<32>("efcdab9078563412efcdab9078563412efcdab9078563412efcdab9078563412");
    auto result = cpace_elligator2(r);
    EXPECT_EQ(to_hex(result), "406682120bd67c0502cb7afed2849918c58c0bc36e1cbdbc2184d407f5a9db19");
}

TEST(CPacePrimitives, Elligator2FieldArithmeticStress) {
    // The degenerate inputs plus vectors stressing field reduction/carry across varied bit
    // patterns (all-ones, alternating). The all-ones input exercises modular reduction of a
    // value above p.
    // Expected outputs extracted from the Python reference _elligator2(int.from_bytes(x, 'little')).
    struct V {
        const char* in_le;
        const char* out;
    };
    const V vectors[] = {
        // r = 0 and r = 1, the two degenerate inputs.
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "0000000000000000000000000000000000000000000000000000000000000000"},
        {"0100000000000000000000000000000000000000000000000000000000000000",
         "9cdb525555555555555555555555555555555555555555555555555555555555"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "6edfd66733be3f52309983805b9fcdf8fe48c1640e026e7d36e3fb2305933908"},
        {"dededededededededededededededededededededededededededededededede",
         "42d8f3889968f3caa814ca11b2bc880b35c9c0897f193a1aec578043a43e3948"},
        {"0102030405060708010203040506070801020304050607080102030405060708",
         "bde03792c4903abf825e98667c9d4c4945665581b0e2306ad19e10c564e04773"},
        {"aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55",
         "803fcc2dbcf575f784907707db8080a2657230a71c9caa4a87a57beccfdb323f"},
    };
    for (const auto& v : vectors) {
        auto r = from_hex_arr<32>(v.in_le);
        auto result = cpace_elligator2(r);
        EXPECT_EQ(to_hex(result), v.out) << "elligator2 mismatch for input " << v.in_le;
    }
}

// --- field25519 fp_mul / fp_scale carry chain ---
//
// fp_mul and fp_scale fold a carry that overflows past the top limb (limb 3) back into
// limb 0 by multiplying it by 38 (since 2^256 mod p = 38). That fold-back addition can
// itself carry out of limb 0 (a carry with positional value 2^64, not 2^256), which
// must ripple into limbs 1..3, not be folded by 38 a second time. The vectors below were
// constructed (via a scratch Python/C++ cross-check against exact arbitrary-precision
// (a*b) mod p) specifically to drive limb 0 to the edge of overflow after the main fold
// loop, so they exercise that carry-propagation path. Expected outputs are little-endian
// hex from fp_to_le, matching this file's to_hex/from_hex_arr convention.

TEST(FieldArithmetic, MulAllOnesSquaredForcesCarryPropagation) {
    // a = b = 2^256-1 (all four limbs all-ones). True (a*b) mod p = 0x559, verified against
    // Python arbitrary-precision arithmetic.
    field25519::Fp allones = {{0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
                                0xFFFFFFFFFFFFFFFFULL}};
    auto result = field25519::fp_mul(allones, allones);
    EXPECT_EQ(to_hex(field25519::fp_to_le(result)),
              "5905000000000000000000000000000000000000000000000000000000000000");
}

TEST(FieldArithmetic, MulAllOnesTimesAllOnesMinusOneForcesCarryPropagation) {
    // a = 2^256-1, b = 2^256-2. True (a*b) mod p = 0x534.
    field25519::Fp allones = {{0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
                                0xFFFFFFFFFFFFFFFFULL}};
    field25519::Fp allones_m1 = {{0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL,
                                   0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};
    auto result = field25519::fp_mul(allones, allones_m1);
    EXPECT_EQ(to_hex(field25519::fp_to_le(result)),
              "3405000000000000000000000000000000000000000000000000000000000000");
}

TEST(FieldArithmetic, ScaleByCurveConstantForcesCarryPropagation) {
    // a is a fully reduced field element (a < p) chosen so that a*486662 (the real Elligator2
    // curve-constant caller of fp_scale) drives limb 0 to the edge of overflow after the main
    // fold loop. True (a*486662) mod p verified against Python arbitrary-precision arithmetic.
    field25519::Fp a = {{0x2DE0BF53061137D5ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
                          0x7FFFFFFFFFFFFFFFULL}};
    auto result = field25519::fp_scale(a, 486662ULL);
    EXPECT_EQ(to_hex(field25519::fp_to_le(result)),
              "5d178d0000000000a9e7f9ffffffffffffffffffffffffffffffffffffffff7f");
}

// --- field25519 final reduction ---
//
// The 38-fold in fp_mul/fp_scale leaves a value bounded only by 2^256, and 2^256 = 2p + 38, so
// the final reduction needs TWO conditional subtractions of p. A single subtraction leaves an
// input in [2p, 2^256) sitting in [p, p+38) (still non-canonical), and fp_to_le() does not
// reduce, so the element then encodes to the wrong 32 bytes. The band is reachable exactly when
// the true result is congruent to something below 38, which is what an inverse or a Legendre
// exponentiation produces.

TEST(FieldArithmetic, MulOfInverseIsCanonicalOne) {
    // b is the modular inverse of a, so (a*b) mod p is exactly 1.
    auto a_le = from_hex_arr<32>("5171d8daf80eb7e4b7c102a6f8c63218d0bb218db264c644bfd6fd97c75f6312");
    auto b_le = from_hex_arr<32>("a5aa1eb682b5de7c2d01e7936be026ea2db1f101dd883d3724f04d2461516960");
    auto result = field25519::fp_mul(field25519::fp_from_le(a_le.data()),
                                     field25519::fp_from_le(b_le.data()));
    EXPECT_EQ(to_hex(field25519::fp_to_le(result)),
              "0100000000000000000000000000000000000000000000000000000000000000");
}

TEST(FieldArithmetic, MulByInverseIsCanonicalOneAcrossManyInputs) {
    // The failing band is hit for roughly a quarter of random inputs, so a deterministic sweep
    // is enough to catch a regression. Uses fp_inv (a Legendre-style exponentiation), which is
    // how the CPace pipeline reaches small residues in practice.
    const std::string one_hex =
        "0100000000000000000000000000000000000000000000000000000000000000";
    for (uint64_t seed = 1; seed <= 200; ++seed) {
        std::array<uint8_t, 32> buf{};
        // Cheap deterministic fill; the exact values do not matter, only their spread.
        uint64_t s = seed * 0x9E3779B97F4A7C15ULL;
        for (size_t i = 0; i < buf.size(); ++i) {
            s ^= s >> 30;
            s *= 0xBF58476D1CE4E5B9ULL;
            buf[i] = static_cast<uint8_t>(s >> 24);
        }
        buf[31] &= 0x7F;
        field25519::Fp x = field25519::fp_from_le(buf.data());
        field25519::Fp prod = field25519::fp_mul(x, field25519::fp_inv(x));
        EXPECT_EQ(to_hex(field25519::fp_to_le(prod)), one_hex) << "seed=" << seed;
    }
}

// --- field25519 constant-time primitives against a reference ---
//
// The field arithmetic computes every carry and borrow from the top bits of 32-bit halves and
// chooses with masks, so that no branch depends on a value (field25519.h "Constant time"). These
// tests hold it to plain arithmetic: 128-bit integers for the carry primitives, and for the field
// operations a deliberately naive mod-p reference (compare-and-subtract reduction, double-and-add
// multiplication) that shares nothing with the production fold, over operands at every carry,
// borrow and reduction edge.

namespace {

using U256 = std::array<uint64_t, 4>;  // little-endian limbs, like field25519::Fp

constexpr U256 REF_P = {0xFFFFFFFFFFFFFFEDULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
                        0x7FFFFFFFFFFFFFFFULL};
constexpr U256 REF_TWO_P = {0xFFFFFFFFFFFFFFDAULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
                            0xFFFFFFFFFFFFFFFFULL};

/// a >= b.
bool ref_geq(const U256& a, const U256& b) {
    for (int i = 3; i >= 0; --i) {
        if (a[i] != b[i]) {
            return a[i] > b[i];
        }
    }
    return true;
}

/// a - b mod 2^256.
U256 ref_sub(const U256& a, const U256& b) {
    U256 r{};
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const unsigned __int128 d = static_cast<unsigned __int128>(a[i]) - b[i] - borrow;
        r[i] = static_cast<uint64_t>(d);
        borrow = (d >> 64) != 0 ? 1 : 0;
    }
    return r;
}

/// a mod p, for any a below 2^256.
U256 ref_mod(U256 a) {
    while (ref_geq(a, REF_P)) {
        a = ref_sub(a, REF_P);
    }
    return a;
}

/// (a + b) mod p, for a and b below p.
U256 ref_add_mod(const U256& a, const U256& b) {
    U256 r{};
    unsigned __int128 carry = 0;
    for (int i = 0; i < 4; ++i) {
        const unsigned __int128 s = static_cast<unsigned __int128>(a[i]) + b[i] + carry;
        r[i] = static_cast<uint64_t>(s);
        carry = s >> 64;
    }
    // a + b < 2p < 2^256, so there is no carry out of the top limb.
    return ref_mod(r);
}

/// (a * b) mod p, for any a and b below 2^256, by double-and-add over b's bits.
U256 ref_mul_mod(const U256& a, const U256& b) {
    const U256 a_red = ref_mod(a);
    U256 r{};
    for (int bit = 255; bit >= 0; --bit) {
        r = ref_add_mod(r, r);
        if ((b[bit / 64] >> (bit % 64)) & 1) {
            r = ref_add_mod(r, a_red);
        }
    }
    return r;
}

field25519::Fp to_fp(const U256& a) {
    return {{a[0], a[1], a[2], a[3]}};
}

U256 from_fp(const field25519::Fp& a) {
    return {a.limbs[0], a.limbs[1], a.limbs[2], a.limbs[3]};
}

std::string u256_hex(const U256& a) {
    return to_hex(field25519::fp_to_le(to_fp(a)));
}

/// Operands at the edges: around 0, p, 2p and 2^256, at every 32- and 64-bit limb boundary, the
/// all-ones and alternating patterns, plus a deterministic spread of arbitrary values.
std::vector<U256> edge_operands() {
    constexpr uint64_t ONES = 0xFFFFFFFFFFFFFFFFULL;
    std::vector<U256> v = {
        {0, 0, 0, 0},
        {1, 0, 0, 0},
        {2, 0, 0, 0},
        {18, 0, 0, 0},
        {19, 0, 0, 0},
        {37, 0, 0, 0},
        {38, 0, 0, 0},
        {243331, 0, 0, 0},  // A/2, the Elligator2 correction term
        {0xFFFFFFFFULL, 0, 0, 0},
        {0x100000000ULL, 0, 0, 0},
        {ONES, 0, 0, 0},
        {0, 1, 0, 0},
        {0, 0xFFFFFFFF00000000ULL, 0, 0},
        {ONES, ONES, 0, 0},
        {0, 0, 0, 0x8000000000000000ULL},                       // 2^255 = p + 19
        {ONES, ONES, ONES, 0x7FFFFFFFFFFFFFFFULL},              // 2^255 - 1 = p + 18
        {0x12, 0, 0, 0x8000000000000000ULL},                    // 2^255 + 18 = p + 37
        {ONES, ONES, ONES, ONES},                               // 2^256 - 1 = 2p + 37
        REF_TWO_P,
        {0xFFFFFFFFFFFFFFD9ULL, ONES, ONES, ONES},              // 2p - 1
        {0x5555555555555555ULL, 0xAAAAAAAAAAAAAAAAULL, 0x5555555555555555ULL,
         0xAAAAAAAAAAAAAAAAULL},
        {0x00000000FFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0x00000000FFFFFFFFULL,
         0x7FFFFFFF00000000ULL},
    };
    // p - 2, p - 1, p and p + 1, none of which carries out of the low limb.
    for (uint64_t delta :
         {static_cast<uint64_t>(-2), static_cast<uint64_t>(-1), uint64_t{0}, uint64_t{1}}) {
        U256 x = REF_P;
        x[0] += delta;
        v.push_back(x);
    }
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    for (int n = 0; n < 12; ++n) {
        U256 x{};
        for (auto& limb : x) {
            s ^= s >> 30;
            s *= 0xBF58476D1CE4E5B9ULL;
            s ^= s >> 27;
            limb = s;
        }
        v.push_back(x);
    }
    return v;
}

}  // namespace

TEST(FieldArithmetic, CarryPrimitivesMatchWideArithmetic) {
    // Each value pairs a top bit with every low-bit pattern that changes whether a 32-bit half
    // carries or borrows into the next.
    const std::vector<uint64_t> values = {
        0,
        1,
        0x7FFFFFFFULL,
        0x80000000ULL,
        0xFFFFFFFEULL,
        0xFFFFFFFFULL,
        0x100000000ULL,
        0x7FFFFFFFFFFFFFFFULL,
        0x8000000000000000ULL,
        0x80000000FFFFFFFFULL,
        0xFFFFFFFF00000000ULL,
        0xFFFFFFFFFFFFFFFEULL,
        0xFFFFFFFFFFFFFFFFULL,
        0x123456789ABCDEF0ULL,
    };
    for (uint64_t a : values) {
        for (uint64_t b : values) {
            const auto wide_a = static_cast<unsigned __int128>(a);
            const auto product = wide_a * b;
            uint64_t hi = 0;
            uint64_t lo = 0;
            field25519::mul64_wide(a, b, hi, lo);
            EXPECT_EQ(lo, static_cast<uint64_t>(product)) << std::hex << a << " * " << b;
            EXPECT_EQ(hi, static_cast<uint64_t>(product >> 64)) << std::hex << a << " * " << b;

            for (uint64_t c : {uint64_t{0}, uint64_t{1}}) {
                const auto sum = wide_a + b + c;
                uint64_t carry = 2;
                EXPECT_EQ(field25519::adc64(a, b, c, carry), static_cast<uint64_t>(sum))
                    << std::hex << a << " + " << b << " + " << c;
                EXPECT_EQ(carry, static_cast<uint64_t>(sum >> 64))
                    << std::hex << a << " + " << b << " + " << c;

                const auto diff = wide_a - b - c;
                uint64_t borrow = 2;
                EXPECT_EQ(field25519::sbb64(a, b, c, borrow), static_cast<uint64_t>(diff))
                    << std::hex << a << " - " << b << " - " << c;
                EXPECT_EQ(borrow, (diff >> 64) != 0 ? 1U : 0U)
                    << std::hex << a << " - " << b << " - " << c;
            }
        }
    }
}

TEST(FieldArithmetic, OperationsMatchReferenceOnEdgeOperands) {
    const std::vector<U256> operands = edge_operands();
    for (const U256& a : operands) {
        const U256 a_mod = ref_mod(a);
        EXPECT_EQ(from_fp(field25519::fp_reduce_full(to_fp(a))), a_mod)
            << "fp_reduce_full " << u256_hex(a);
        // fp_reduce takes values below 2p.
        if (!ref_geq(a, REF_TWO_P)) {
            EXPECT_EQ(from_fp(field25519::fp_reduce(to_fp(a))), a_mod) << "fp_reduce " << u256_hex(a);
        }
        for (uint64_t s : {uint64_t{0}, uint64_t{1}, uint64_t{2}, uint64_t{38}, uint64_t{486662},
                           (uint64_t{1} << 26) - 1}) {
            EXPECT_EQ(from_fp(field25519::fp_scale(to_fp(a), s)), ref_mul_mod(a, {s, 0, 0, 0}))
                << "fp_scale " << u256_hex(a) << " by " << s;
        }
        for (const U256& b : operands) {
            EXPECT_EQ(from_fp(field25519::fp_mul(to_fp(a), to_fp(b))), ref_mul_mod(a, b))
                << "fp_mul " << u256_hex(a) << " * " << u256_hex(b);
            // fp_add and fp_sub take canonical operands.
            const U256 b_mod = ref_mod(b);
            EXPECT_EQ(from_fp(field25519::fp_add(to_fp(a_mod), to_fp(b_mod))),
                      ref_add_mod(a_mod, b_mod))
                << "fp_add " << u256_hex(a_mod) << " + " << u256_hex(b_mod);
            // a - b = a + (p - b) mod p, with p - b taken as 0 when b is 0.
            const U256 neg_b = ref_mod(ref_sub(REF_P, b_mod));
            EXPECT_EQ(from_fp(field25519::fp_sub(to_fp(a_mod), to_fp(b_mod))),
                      ref_add_mod(a_mod, neg_b))
                << "fp_sub " << u256_hex(a_mod) << " - " << u256_hex(b_mod);
        }
    }
}

// --- cpace_calculate_generator ---

TEST(CPacePrimitives, CalculateGeneratorKat) {
    // _calculate_generator(b'1234', b'', b'test-session-id-1234567890123456')
    // Expected from Python reference.
    const uint8_t* prs = reinterpret_cast<const uint8_t*>("1234");
    const uint8_t* sid = reinterpret_cast<const uint8_t*>("test-session-id-1234567890123456");
    auto gen = cpace_calculate_generator(prs, 4, nullptr, 0, sid, 32);
    EXPECT_EQ(to_hex(gen), "8fb13a51e2f4d62c9d5d6ae2390b41009cd26e6535d28248df9b5984a7a1de70");
}

// --- x25519_scalar_mult clamping KAT ---
// Proves our noise-c dhstate scalar mult matches the Python reference _scalar_mult,
// which uses X25519PrivateKey.from_private_bytes() (RFC 7748 clamped).

TEST(CPacePrimitives, X25519ScalarMultBasepoint) {
    // scalar = bytes(range(32)), point = X25519 basepoint (u=9)
    // Expected: same as Python _scalar_mult(bytes(range(32)), basepoint)
    // = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"
    uint8_t scalar[32];
    for (int i = 0; i < 32; ++i) scalar[i] = static_cast<uint8_t>(i);
    uint8_t basepoint[32] = {9};  // u=9, rest zeros
    uint8_t out[32] = {};
    EXPECT_TRUE(x25519_scalar_mult(scalar, basepoint, out));
    EXPECT_EQ(to_hex(out, 32), "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f");
}

TEST(CPacePrimitives, X25519ScalarMultGenerator) {
    // scalar = 0x10*32, point = generator from prs='1234'/sid=test32
    // Ya = _scalar_mult(SCALAR_A, gen)
    // Expected: "57551a92c995ea9b792f4e89a18c34459491c1484deddbb1498c29b499286c0f"
    uint8_t scalar[32];
    std::memset(scalar, 0x10, 32);
    const uint8_t* prs = reinterpret_cast<const uint8_t*>("1234");
    const uint8_t* sid = reinterpret_cast<const uint8_t*>("test-session-id-1234567890123456");
    auto gen = cpace_calculate_generator(prs, 4, nullptr, 0, sid, 32);
    uint8_t out[32] = {};
    EXPECT_TRUE(x25519_scalar_mult(scalar, gen.data(), out));
    EXPECT_EQ(to_hex(out, 32), "57551a92c995ea9b792f4e89a18c34459491c1484deddbb1498c29b499286c0f");
}

// SHA-512/HMAC primitives are covered in test_crypto.cpp.

// ============================================================================
// Full round-trip test: role A and role B with same PRS/sid
// ============================================================================

// Helper: run a complete A-B exchange with FIXED scalars by invoking the
// primitive functions directly (bypassing CPace::start's CSPRNG).
// This gives reproducible KAT values.

struct FixedExchange {
    // Fixed scalars (same as Python KAT).
    static constexpr uint8_t SCALAR_A[32] = {
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    };
    static constexpr uint8_t SCALAR_B[32] = {
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    };

    const uint8_t* prs = reinterpret_cast<const uint8_t*>("1234");
    const size_t prs_len = 4;
    const uint8_t* sid = reinterpret_cast<const uint8_t*>("test-session-id-1234567890123456");
    const size_t sid_len = 32;

    std::array<uint8_t, 32> gen{};
    std::array<uint8_t, 32> Ya{};
    std::array<uint8_t, 32> Yb{};
    std::array<uint8_t, 64> mac_key{};
    std::array<uint8_t, 64> Ta{};
    std::array<uint8_t, 64> Tb{};

    bool run() {
        gen = cpace_calculate_generator(prs, prs_len, nullptr, 0, sid, sid_len);
        if (!x25519_scalar_mult(SCALAR_A, gen.data(), Ya.data())) return false;
        if (!x25519_scalar_mult(SCALAR_B, gen.data(), Yb.data())) return false;

        // Shared secret (both sides compute the same value).
        std::array<uint8_t, 32> shared{};
        if (!x25519_scalar_mult(SCALAR_A, Yb.data(), shared.data())) return false;

        // Transcript: lv_cat(Ya, '') + lv_cat(Yb, '')
        auto t_a = lv_cat({{Ya.data(), 32}, {nullptr, 0}});
        auto t_b = lv_cat({{Yb.data(), 32}, {nullptr, 0}});

        // ISK = SHA512(lv_cat(DSI_ISK, sid, shared) + transcript)
        const auto* dsi_isk = reinterpret_cast<const uint8_t*>(CPACE_DSI_ISK.data());
        size_t dsi_isk_len = CPACE_DSI_ISK.size();
        auto lv_prefix = lv_cat({
            {dsi_isk, dsi_isk_len},
            {sid, sid_len},
            {shared.data(), 32},
        });
        Sha512 h_isk;
        h_isk.update(lv_prefix.data(), lv_prefix.size());
        h_isk.update(t_a.data(), t_a.size());
        h_isk.update(t_b.data(), t_b.size());
        auto isk = h_isk.finalize();

        // mac_key = SHA512(MAC_LABEL + sid + ISK)
        const auto* mac_label = reinterpret_cast<const uint8_t*>(CPACE_MAC_LABEL.data());
        size_t mac_label_len = CPACE_MAC_LABEL.size();
        Sha512 h_mac;
        h_mac.update(mac_label, mac_label_len);
        h_mac.update(sid, sid_len);
        h_mac.update(isk.data(), isk.size());
        mac_key = h_mac.finalize();

        // Ta = HMAC-SHA512(mac_key, lv_cat(Ya, ''))
        Ta = hmac_sha512(mac_key.data(), 64, t_a.data(), t_a.size());
        // Tb = HMAC-SHA512(mac_key, lv_cat(Yb, ''))
        Tb = hmac_sha512(mac_key.data(), 64, t_b.data(), t_b.size());
        return true;
    }
};

// The reference values below are shared by FixedScalarIsKnownAnswers (which recomputes the chain
// from the primitives) and FixedScalarDrivesProductionDeriveAndTag (which drives CPace itself).
// Re-derived independently of this implementation from the spec's construction, using hashlib
// plus a from-scratch RFC 7748 Montgomery ladder.
namespace {

constexpr const char* KAT_YA =
    "57551a92c995ea9b792f4e89a18c34459491c1484deddbb1498c29b499286c0f";
constexpr const char* KAT_YB =
    "a057a00be47920856f4ae0574971590e9fb0b5d97b89dba12237957dd8ec577f";
constexpr const char* KAT_ISK =
    "fab2965a5e084943c7d286b66a998daf6af5e370040aec16f544f3e8dbc9ba0f"
    "87149a1a88bc73f0f5c3f9a8fa2cfc78ee88a53941614c69b68c827665f53d3b";
constexpr const char* KAT_MAC_KEY =
    "a1fd9e5cc9cbf898a9ebcd2d69b7fb9ed84c3524de3b6047c5dc06fb8cc81aae"
    "0d0db10ae8d6d231fd2cae0783a60175a875f7cf294a2460278fce192742c8d1";
constexpr const char* KAT_TA =
    "fe47abf1649b3f91ce6e3b38870ac3947a209a1dc1dab2c88db77791e9432426"
    "111e9555562a6f7a41a14079de95617f1396d82c8066f19c8aa486e7f70b8ef0";
constexpr const char* KAT_TB =
    "806b304d1cc3f232ed45afd6d2dc7e08ffd69aeb57ca3c78de75c5d280024a6c"
    "263ec2c6da7414899a91d085b826d63ca320bf50f7b49d985a3db00c8c891e45";

}  // namespace

TEST(CPaceRoundTrip, FixedScalarIsKnownAnswers) {
    FixedExchange fx;
    ASSERT_TRUE(fx.run());

    // Ya, Yb (public shares)
    EXPECT_EQ(to_hex(fx.Ya), KAT_YA);
    EXPECT_EQ(to_hex(fx.Yb), KAT_YB);
    EXPECT_EQ(to_hex(fx.mac_key), KAT_MAC_KEY);
    EXPECT_EQ(to_hex(fx.Ta), KAT_TA);
    EXPECT_EQ(to_hex(fx.Tb), KAT_TB);
}

// -----------------------------------------------------------------------------
// The same vectors, but driven through CPace itself.
//
// FixedScalarIsKnownAnswers above recomputes the ISK/mac_key/tag chain from the primitives, so it
// pins the construction but not CPace::derive()/tag(). Every other CPace test here runs our
// responder against our initiator, which agrees with itself under any consistent change. Between
// them, a wire-visible edit to derive()'s hash inputs would pass the whole file. This test closes
// that: it drives the real derive()/isk()/tag() and compares against the reference vectors, so a
// change that would desync us from a peer running the reference implementation fails here.
// -----------------------------------------------------------------------------

namespace {

/// Replace a started CPace's sampled scalar (the private scalar_, since start() always samples a
/// fresh one from the CSPRNG) with a fixed one, recomputing its public share (public_share_) so the
/// object is left exactly as if start() had sampled that scalar. `gen` must be the generator for
/// the same (prs, ci, sid) the side was started with.
bool force_fixed_scalar(CPace& side, const uint8_t (&scalar)[32],
                        const std::array<uint8_t, 32>& gen) {
    std::memcpy(side.scalar_.data(), scalar, side.scalar_.size());
    return x25519_scalar_mult(side.scalar_.data(), gen.data(), side.public_share_.data());
}

}  // namespace

TEST(CPaceRoundTrip, FixedScalarDrivesProductionDeriveAndTag) {
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("1234"),
                                   reinterpret_cast<const uint8_t*>("1234") + 4);
    const char* sid_chars = "test-session-id-1234567890123456";
    const std::vector<uint8_t> sid(reinterpret_cast<const uint8_t*>(sid_chars),
                                   reinterpret_cast<const uint8_t*>(sid_chars) + 32);
    const std::vector<uint8_t> ci, ad;

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs, sid, ci, ad, ad));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));

    const auto gen = cpace_calculate_generator(prs.data(), prs.size(), nullptr, 0, sid.data(),
                                               sid.size());
    ASSERT_TRUE(force_fixed_scalar(side_a, FixedExchange::SCALAR_A, gen));
    ASSERT_TRUE(force_fixed_scalar(side_b, FixedExchange::SCALAR_B, gen));

    EXPECT_EQ(to_hex(side_a.public_share()), KAT_YA);
    EXPECT_EQ(to_hex(side_b.public_share()), KAT_YB);

    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));
    ASSERT_TRUE(side_b.derive(side_a.public_share().data(), CPACE_SHARE_SIZE));

    // ISK feeds K_wrap for PSK Wrapping, so a drift here silently breaks the wrapped_psk exchange
    // rather than the tag comparison.
    auto isk_a = side_a.isk();
    auto isk_b = side_b.isk();
    ASSERT_TRUE(isk_a.has_value());
    ASSERT_TRUE(isk_b.has_value());
    EXPECT_EQ(to_hex(*isk_a), KAT_ISK);
    EXPECT_EQ(to_hex(*isk_b), KAT_ISK);

    // Ta authenticates (Ya, ADa) and is produced by the INITIATOR; Tb by the RESPONDER.
    auto tag_a = side_a.tag();
    auto tag_b = side_b.tag();
    ASSERT_TRUE(tag_a.has_value());
    ASSERT_TRUE(tag_b.has_value());
    EXPECT_EQ(to_hex(*tag_a), KAT_TA);
    EXPECT_EQ(to_hex(*tag_b), KAT_TB);

    // Each side must also accept the reference bytes for its peer's tag, not merely reproduce
    // them: verify() recomputes the peer MAC over a different (share, ad) pair than tag() does.
    const auto ref_ta = from_hex(KAT_TA);
    const auto ref_tb = from_hex(KAT_TB);
    ASSERT_EQ(ref_ta.size(), CPACE_TAG_SIZE);
    ASSERT_EQ(ref_tb.size(), CPACE_TAG_SIZE);
    EXPECT_TRUE(side_b.verify(ref_ta.data(), ref_ta.size()));
    EXPECT_TRUE(side_a.verify(ref_tb.data(), ref_tb.size()));
}

// -----------------------------------------------------------------------------
// Official draft-irtf-cfrg-cpace-21 test vectors (CPace-X25519-SHA512): G_25519 and
// X25519_points from testvectors.json at tag draft-irtf-cfrg-cpace-21 in
// https://github.com/cfrg/draft-irtf-cfrg-cpace. Unlike the Python-derived KATs above, these
// catch a spec misreading the two implementations share.
// -----------------------------------------------------------------------------

namespace {

namespace draft21 {
constexpr const char* PRS = "50617373776f7264";  // "Password"
constexpr const char* CI = "0b415f696e69746961746f720b425f726573706f6e646572";
constexpr const char* SID = "7e4b4791d6a8ef019b936c79fb7f2c57";
constexpr const char* G = "d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f";
constexpr uint8_t YA_SCALAR[32] = {
    0x21, 0xb4, 0xf4, 0xbd, 0x9e, 0x64, 0xed, 0x35, 0x5c, 0x3e, 0xb6, 0x76, 0xa2, 0x8e, 0xbe, 0xda,
    0xf6, 0xd8, 0xf1, 0x7b, 0xdc, 0x36, 0x59, 0x95, 0xb3, 0x19, 0x09, 0x71, 0x53, 0x04, 0x40, 0x80,
};
constexpr uint8_t YB_SCALAR[32] = {
    0x84, 0x8b, 0x07, 0x79, 0xff, 0x41, 0x5f, 0x0a, 0xf4, 0xea, 0x14, 0xdf, 0x9d, 0xd1, 0xd3, 0xc2,
    0x9a, 0xc4, 0x1d, 0x83, 0x6c, 0x78, 0x08, 0x89, 0x6c, 0x4e, 0xba, 0x19, 0xc5, 0x1a, 0xc4, 0x0a,
};
constexpr const char* ADA = "414461";  // "ADa"
constexpr const char* ADB = "414462";  // "ADb"
constexpr const char* YA = "1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32";
constexpr const char* YB = "248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623";
constexpr const char* K = "5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b";
constexpr const char* ISK_IR = "6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2"
                               "aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263";

// X25519_points: encodings that yield K = 0 for any scalar, so derive() must reject them.
constexpr const char* INVALID_POINTS[] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
};
}  // namespace draft21

}  // namespace

TEST(CPaceDraft21Vectors, ProductionRunMatchesEveryIntermediate) {
    const auto prs = from_hex(draft21::PRS);
    const auto ci = from_hex(draft21::CI);
    const auto sid = from_hex(draft21::SID);
    const auto ada = from_hex(draft21::ADA);
    const auto adb = from_hex(draft21::ADB);

    const auto gen = cpace_calculate_generator(prs.data(), prs.size(), ci.data(), ci.size(),
                                               sid.data(), sid.size());
    EXPECT_EQ(to_hex(gen), draft21::G);

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs, sid, ci, ada, adb));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs, sid, ci, adb, ada));
    ASSERT_TRUE(force_fixed_scalar(side_a, draft21::YA_SCALAR, gen));
    ASSERT_TRUE(force_fixed_scalar(side_b, draft21::YB_SCALAR, gen));
    EXPECT_EQ(to_hex(side_a.public_share()), draft21::YA);
    EXPECT_EQ(to_hex(side_b.public_share()), draft21::YB);

    // derive() does not expose K, so it is recomputed here.
    std::array<uint8_t, 32> k{};
    ASSERT_TRUE(x25519_scalar_mult(draft21::YA_SCALAR, side_b.public_share().data(), k.data()));
    EXPECT_EQ(to_hex(k), draft21::K);

    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));
    ASSERT_TRUE(side_b.derive(side_a.public_share().data(), CPACE_SHARE_SIZE));
    auto isk_a = side_a.isk();
    auto isk_b = side_b.isk();
    ASSERT_TRUE(isk_a.has_value());
    ASSERT_TRUE(isk_b.has_value());
    EXPECT_EQ(to_hex(*isk_a), draft21::ISK_IR);
    EXPECT_EQ(to_hex(*isk_b), draft21::ISK_IR);
}

TEST(CPaceDraft21Vectors, DeriveRejectsEveryInvalidPoint) {
    struct Row {
        const char* share;
        bool accepted;
    };
    std::vector<Row> rows;
    for (const char* hex : draft21::INVALID_POINTS) {
        rows.push_back({hex, false});
    }
    // Control: a valid share must be accepted.
    rows.push_back({draft21::YB, true});

    const auto prs = from_hex(draft21::PRS);
    const auto ci = from_hex(draft21::CI);
    const auto sid = from_hex(draft21::SID);
    const std::vector<uint8_t> ad;
    for (const auto& row : rows) {
        SCOPED_TRACE(row.share);
        CPace side;
        ASSERT_TRUE(side.start(CPaceRole::INITIATOR, prs, sid, ci, ad, ad));
        const auto share = from_hex(row.share);
        EXPECT_EQ(side.derive(share.data(), share.size()), row.accepted);
    }
}

// --- Full CPace object round-trip (CSPRNG scalars) ---

TEST(CPaceRoundTrip, MutualTagVerifySucceeds) {
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("pinpin"),
                                   reinterpret_cast<const uint8_t*>("pinpin") + 6);
    const std::vector<uint8_t> sid(32, 0xAA);
    const std::vector<uint8_t> ci, ad_a, ad_b;

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs, sid, ci, ad_a, ad_b));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs, sid, ci, ad_b, ad_a));

    // Exchange shares.
    ASSERT_TRUE(side_b.derive(side_a.public_share().data(), CPACE_SHARE_SIZE));
    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));

    auto tag_a = side_a.tag();
    auto tag_b = side_b.tag();
    ASSERT_TRUE(tag_a.has_value());
    ASSERT_TRUE(tag_b.has_value());

    // B verifies A's tag; A verifies B's tag.
    EXPECT_TRUE(side_b.verify(tag_a->data(), CPACE_TAG_SIZE));
    EXPECT_TRUE(side_a.verify(tag_b->data(), CPACE_TAG_SIZE));
}

TEST(CPaceRoundTrip, WrongPrsMakesTagsNotVerify) {
    const std::vector<uint8_t> prs_a(reinterpret_cast<const uint8_t*>("rightpin"),
                                     reinterpret_cast<const uint8_t*>("rightpin") + 8);
    const std::vector<uint8_t> prs_b(reinterpret_cast<const uint8_t*>("wrongpin"),
                                     reinterpret_cast<const uint8_t*>("wrongpin") + 8);
    const std::vector<uint8_t> sid(32, 0xBB);
    const std::vector<uint8_t> ci, ad;

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs_a, sid, ci, ad, ad));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs_b, sid, ci, ad, ad));

    ASSERT_TRUE(side_b.derive(side_a.public_share().data(), CPACE_SHARE_SIZE));
    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));

    auto tag_a = side_a.tag();
    auto tag_b = side_b.tag();
    ASSERT_TRUE(tag_a.has_value());
    ASSERT_TRUE(tag_b.has_value());

    // Tags should NOT verify because the PRS values differ.
    EXPECT_FALSE(side_b.verify(tag_a->data(), CPACE_TAG_SIZE));
    EXPECT_FALSE(side_a.verify(tag_b->data(), CPACE_TAG_SIZE));
}

TEST(CPaceRoundTrip, DeriveIsRejectedTwice) {
    // A second derive() must fail so the state machine cannot silently re-key.
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("pinpin"),
                                   reinterpret_cast<const uint8_t*>("pinpin") + 6);
    const std::vector<uint8_t> sid(32, 0xCC);
    const std::vector<uint8_t> ci, ad;

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs, sid, ci, ad, ad));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));

    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));
    EXPECT_FALSE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));
}

// ============================================================================
// Low-order point rejection
// ============================================================================

TEST(CPaceDeriveRejects, AllZeroPeerShare) {
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("test"),
                                   reinterpret_cast<const uint8_t*>("test") + 4);
    const std::vector<uint8_t> sid(32, 0x01);
    const std::vector<uint8_t> ci, ad;

    CPace side;
    ASSERT_TRUE(side.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));

    // All-zero share -> X25519 output is all-zero (low-order).
    // noise-c may return an error OR return zeros; either way derive() must reject.
    std::array<uint8_t, 32> zero_share{};
    EXPECT_FALSE(side.derive(zero_share.data(), 32));
}

TEST(CPaceDeriveRejects, WrongSizePeerShare) {
    const std::vector<uint8_t> prs(1, 0x01);
    const std::vector<uint8_t> sid(32, 0x01);
    const std::vector<uint8_t> ci, ad;

    CPace side;
    ASSERT_TRUE(side.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));

    std::array<uint8_t, 16> short_share{};
    EXPECT_FALSE(side.derive(short_share.data(), 16));
}

// verify() is the one entry point fed an attacker-supplied length: without the guard,
// constant_time_equal() reads CPACE_TAG_SIZE bytes out of whatever the peer sent.
TEST(CPaceDeriveRejects, ShortPeerTagIsRejected) {
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("pinpin"),
                                   reinterpret_cast<const uint8_t*>("pinpin") + 6);
    const std::vector<uint8_t> sid(32, 0xAA);
    const std::vector<uint8_t> ci, ad;

    CPace side_a, side_b;
    ASSERT_TRUE(side_a.start(CPaceRole::INITIATOR, prs, sid, ci, ad, ad));
    ASSERT_TRUE(side_b.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));
    ASSERT_TRUE(side_b.derive(side_a.public_share().data(), CPACE_SHARE_SIZE));
    ASSERT_TRUE(side_a.derive(side_b.public_share().data(), CPACE_SHARE_SIZE));

    auto tag_b = side_b.tag();
    ASSERT_TRUE(tag_b.has_value());
    EXPECT_FALSE(side_a.verify(tag_b->data(), CPACE_TAG_SIZE - 1));
    // Control: the same tag at its full length verifies.
    EXPECT_TRUE(side_a.verify(tag_b->data(), CPACE_TAG_SIZE));
}

// A CPace that never started has no scalar, so a derive against a peer share would compute
// against zeroed state rather than failing.
TEST(CPaceDeriveRejects, DeriveBeforeStartIsRejected) {
    const std::vector<uint8_t> prs(reinterpret_cast<const uint8_t*>("pinpin"),
                                   reinterpret_cast<const uint8_t*>("pinpin") + 6);
    const std::vector<uint8_t> sid(32, 0xAB);
    const std::vector<uint8_t> ci, ad;

    CPace peer;
    ASSERT_TRUE(peer.start(CPaceRole::INITIATOR, prs, sid, ci, ad, ad));

    CPace unstarted;
    EXPECT_FALSE(unstarted.derive(peer.public_share().data(), CPACE_SHARE_SIZE));

    // Control: the same peer share on a started side derives.
    CPace started;
    ASSERT_TRUE(started.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));
    EXPECT_TRUE(started.derive(peer.public_share().data(), CPACE_SHARE_SIZE));
}

// start() holds the sid and both ADs inline, so one past its capacity must fail the start rather
// than overrun it, and a failed start leaves nothing to derive from.
TEST(CPaceDeriveRejects, StartRejectsAnOversizedSidOrAd) {
    struct Row {
        const char* name;
        size_t sid_size;
        size_t ad_size;
        size_t peer_ad_size;
        bool started;
    };
    const Row rows[] = {
        {"Control: every field at its limit", CPACE_MAX_SID_SIZE, CPACE_MAX_AD_SIZE,
         CPACE_MAX_AD_SIZE, true},
        {"sid", CPACE_MAX_SID_SIZE + 1, 0, 0, false},
        {"ad", 32, CPACE_MAX_AD_SIZE + 1, 0, false},
        {"peer ad", 32, 0, CPACE_MAX_AD_SIZE + 1, false},
    };
    const std::vector<uint8_t> prs(6, 0x31);
    const std::vector<uint8_t> ci;
    CPace peer;
    ASSERT_TRUE(peer.start(CPaceRole::INITIATOR, prs, std::vector<uint8_t>(32, 0x01), ci, ci, ci));
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CPace side;
        EXPECT_EQ(side.start(CPaceRole::RESPONDER, prs, std::vector<uint8_t>(row.sid_size, 0x01),
                             ci, std::vector<uint8_t>(row.ad_size, 0x02),
                             std::vector<uint8_t>(row.peer_ad_size, 0x03)),
                  row.started);
        EXPECT_EQ(side.derive(peer.public_share().data(), CPACE_SHARE_SIZE), row.started);
    }
}

TEST(CPaceDeriveRejects, TagBeforeDeriveReturnsNullopt) {
    const std::vector<uint8_t> prs(1, 0x01);
    const std::vector<uint8_t> sid(32, 0x01);
    const std::vector<uint8_t> ci, ad;

    CPace side;
    ASSERT_TRUE(side.start(CPaceRole::RESPONDER, prs, sid, ci, ad, ad));

    EXPECT_FALSE(side.tag().has_value());
    std::array<uint8_t, CPACE_TAG_SIZE> dummy{};
    EXPECT_FALSE(side.verify(dummy.data(), CPACE_TAG_SIZE));
}

// SHA-512 streaming coverage (multi-part matches one-shot) lives in test_crypto.cpp
// (Sha512.StreamingByteByByteMatchesOneShot).
