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

/// @file compiler.h
/// @brief Compiler hints, platform-specific macros and the constant-time value barrier

#pragma once

#include <cstdint>

// Mark a function as hot. The compiler places hot functions in a dedicated
// .text.hot section for better i-cache locality and optimizes them more
// aggressively. Use on per-packet / per-frame functions on the audio receive
// and decode path.
#if defined(__GNUC__) || defined(__clang__)
#define SS_HOT __attribute__((hot))
#else
#define SS_HOT
#endif

// Inline an `inline` function even at -Os and -Og, where the compiler would otherwise call a small
// helper out of line and give it a stack frame of its own. Use on tiny helpers whose callers sit on
// a task's budgeted stack chain.
#if defined(__GNUC__) || defined(__clang__)
#define SS_ALWAYS_INLINE __attribute__((always_inline))
#else
#define SS_ALWAYS_INLINE
#endif

namespace sendspin {

/// @brief Return `x` unchanged, hiding its value from the optimizer.
///
/// The compiler can no longer prove anything about the result (that it is 0 or 1, that it is a
/// constant, that it equals some sum), so it cannot turn constant-time arithmetic on it back into
/// a comparison, a conditional branch, or a shift-and-add sequence. With GCC and Clang it emits no
/// instructions.
SS_ALWAYS_INLINE inline uint32_t value_barrier(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
    return x;
#else
    volatile uint32_t v = x;
    return v;
#endif
}

}  // namespace sendspin
