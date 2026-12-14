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

// Out-of-line instances of the field operations for check_branches.py to disassemble. Never
// linked: the script compiles this file on its own, against a copy of field25519.h with every
// loop unrolled.

#include "crypto/field25519.h"

using namespace sendspin::field25519;

Fp ct_fp_from_le(const uint8_t* b) {
    return fp_from_le(b);
}

std::array<uint8_t, 32> ct_fp_to_le(const Fp& a) {
    return fp_to_le(a);
}

Fp ct_fp_reduce(const Fp& a) {
    return fp_reduce(a);
}

Fp ct_fp_reduce_full(const Fp& a) {
    return fp_reduce_full(a);
}

void ct_fp_fold_carry(Fp& r, uint64_t carry) {
    fp_fold_carry(r, carry);
}

Fp ct_fp_add(const Fp& a, const Fp& b) {
    return fp_add(a, b);
}

Fp ct_fp_sub(const Fp& a, const Fp& b) {
    return fp_sub(a, b);
}

Fp ct_fp_mul(const Fp& a, const Fp& b) {
    return fp_mul(a, b);
}

Fp ct_fp_scale(const Fp& a, uint64_t s) {
    return fp_scale(a, s);
}

// The check's control: with a variable exponent, fp_pow branches on each exponent bit and calls
// fp_mul, so a disassembly or relocation the script stops reading fails rather than passes
Fp ct_fp_pow(const Fp& base, const Fp& exp) {
    return fp_pow(base, exp);
}

Fp ct_fp_inv(const Fp& a) {
    return fp_inv(a);
}

Fp ct_fp_legendre_pow(const Fp& a) {
    return fp_legendre_pow(a);
}
