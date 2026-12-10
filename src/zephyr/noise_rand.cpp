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

// Include standard headers before Zephyr: Zephyr's toolchain/gcc.h defines __unused,
// which collides with glibc's bits/struct_mutex.h on native_sim.
// clang-format off
#include <cstddef>
#include <cstdlib>

#include <zephyr/random/random.h>
// clang-format on

extern "C" void noise_rand_bytes(void* bytes, size_t size);
extern "C" void noise_rand_bytes(void* bytes, size_t size) {
    // No fallback to non-cryptographic randomness for pairing or session keys.
    if (sys_csrand_get(bytes, size) != 0) {
        std::abort();
    }
}
