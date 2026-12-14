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

// Keeps a function out of its callers, so a buffer in its frame never lands in theirs
#if defined(__GNUC__) || defined(__clang__)
#define SS_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define SS_NOINLINE __declspec(noinline)
#else
#define SS_NOINLINE
#endif

namespace sendspin {

/// @brief Return `x` unchanged, hiding its value from the optimizer so constant-time arithmetic
/// on it is not turned back into a comparison or branch. Emits no instructions with GCC and Clang.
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
