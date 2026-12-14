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

// Force-included ahead of each file check_branches.py compiles. fp_pow is inlined, so the constant
// exponents of fp_inv and fp_legendre_pow fold its exponent walk away and any branch left depends
// on the data; fp_mul, which it calls up to 512 times, stays out of line and is checked on its own.

#pragma once

namespace sendspin::field25519 {
struct Fp;
__attribute__((noinline)) Fp fp_mul(const Fp& a, const Fp& b);
__attribute__((always_inline)) inline Fp fp_pow(const Fp& base, const Fp& exp);
}  // namespace sendspin::field25519
