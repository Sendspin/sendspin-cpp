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

// Force-included ahead of each file check_branches.py compiles. fp_pow branches on its public
// exponent, so it and fp_mul, its only callee, stay out of line: fp_pow's own code is then only
// the exponent walk, and fp_mul is held to the no-branch rule like the rest.

#pragma once

namespace sendspin::field25519 {
struct Fp;
__attribute__((noinline)) Fp fp_mul(const Fp& a, const Fp& b);
__attribute__((noinline)) Fp fp_pow(const Fp& base, const Fp& exp);
}  // namespace sendspin::field25519
