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

// Unit tests for CorrectionRate: what soft sync inserts and drops for an error and a drift.

#include "correction_rate.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <cstdint>

using sendspin::CorrectionRate;

namespace {

constexpr uint32_t PIECES_PER_S = 50;

// Frames corrected over `seconds` of 20 ms pieces, the error judged as `error_us` at every fifth.
int frames_over(CorrectionRate& rate, double seconds, int64_t error_us, double drift_ppm,
                uint32_t sample_rate) {
    int frames = 0;
    for (int piece = 0; piece < std::lround(seconds * PIECES_PER_S); ++piece) {
        if (piece % 5 == 0) {
            rate.judge(error_us, drift_ppm, sample_rate);
        }
        const int32_t due = rate.advance(sample_rate / PIECES_PER_S, sample_rate);
        rate.applied(due);
        frames += due;
    }
    return frames;
}

}  // namespace

// The drift is made up from the first piece, and an error within a frame's duration and 5 us is
// left alone, whatever the frame lasts.
TEST(CorrectionRate, TheDriftIsMadeUpAndAnErrorWithinAFrameLeftAlone) {
    struct Row {
        const char* name;
        int64_t error_us;
        double drift_ppm;
        uint32_t sample_rate;
        int min_frames;  // Over a minute
        int max_frames;
    };
    const Row rows[] = {
        {"Control: nothing to do", 0, 0.0, 48000, 0, 0},
        {"a slow output", 0, 100.0, 48000, -288, -287},
        {"a fast output", 0, -100.0, 48000, 287, 288},
        {"within a 21 us frame", 26, 0.0, 48000, 0, 0},
        {"within a 21 us frame, early", -26, 0.0, 48000, 0, 0},
        {"past a 21 us frame", 226, 0.0, 48000, 100, 150},
        {"within a 125 us frame", 130, 0.0, 8000, 0, 0},
        {"past a 5 us frame", 210, 0.0, 192000, 400, 600},
        {"faster than allowed", 0, 9000.0, 48000, -12960, -12959},  // 0.45%
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CorrectionRate rate;
        const int frames = frames_over(rate, 60.0, row.error_us, row.drift_ppm, row.sample_rate);
        EXPECT_GE(frames, row.min_frames);
        EXPECT_LE(frames, row.max_frames);
    }
}

// roles/player/v1.md "Correction quality": an error closes within 10 s and is not overshot, and the
// speed eases in and out, as a sudden change of it is heard as a step in pitch.
TEST(CorrectionRate, AnErrorClosesWithoutASuddenChangeOfSpeed) {
    constexpr uint32_t RATE = 48000;
    constexpr double FRAME_US = 1e6 / RATE;
    constexpr int SECOND = PIECES_PER_S;
    constexpr double MAX_ERROR_US = CorrectionRate::MAX_ERROR_US;
    for (const double start_us : {MAX_ERROR_US, -MAX_ERROR_US, 4900.0, 1500.0}) {
        SCOPED_TRACE(start_us);
        CorrectionRate rate;
        double error_us = start_us;
        double fastest_ppm = 0.0;
        double first_ppm = 0.0;
        for (int second = 0; second < 20; ++second) {
            int frames = 0;
            for (int piece = 0; piece < SECOND; ++piece) {
                rate.judge(std::llround(error_us), 0.0, RATE);
                const int32_t due = rate.advance(RATE / PIECES_PER_S, RATE);
                rate.applied(due);
                frames += due;
                error_us -= due * FRAME_US;
            }
            const double ppm = std::abs(frames) * FRAME_US;
            fastest_ppm = std::max(fastest_ppm, ppm);
            if (second == 0) {
                first_ppm = ppm;
            }
            if (second >= 9) {
                EXPECT_LE(std::abs(error_us), 1000.0) << "after " << second + 1 << " s";
            }
        }
        EXPECT_LE(fastest_ppm, 0.2 * std::abs(start_us));
        EXPECT_LE(first_ppm, 0.6 * fastest_ppm);
        EXPECT_GE(error_us * (start_us > 0 ? 1 : -1), -FRAME_US);
        EXPECT_LE(std::abs(error_us), 3 * FRAME_US);
    }
}

// roles/player/v1.md "Sync accuracy": an error that jumps while another is being closed, as after a
// seek or an underrun that needs no hard sync, only shrinks from there and is not overshot, though
// it is judged once per chunk, here of 7 pieces.
TEST(CorrectionRate, AnErrorThatJumpsIsNotWidenedOrOvershotByTheOldCorrection) {
    constexpr double FRAME_US = 1e6 / 48000;
    for (const double jumped_us : {-4900.0, -450.0, 0.0, 28.0, 200.0, 4900.0}) {
        SCOPED_TRACE(jumped_us);
        CorrectionRate rate;
        // Long enough to close it at about full speed.
        EXPECT_GT(frames_over(rate, 2.0, 4900, 0.0, 48000), 10);
        double error_us = jumped_us;
        for (uint32_t piece = 0; piece < 10 * PIECES_PER_S; ++piece) {
            if (piece % 7 == 0) {
                rate.judge(std::llround(error_us), 0.0, 48000);
            }
            const int32_t due = rate.advance(48000 / PIECES_PER_S, 48000);
            rate.applied(due);
            error_us -= due * FRAME_US;
            ASSERT_GE(error_us, std::min(jumped_us, 0.0) - FRAME_US) << "piece " << piece;
            ASSERT_LE(error_us, std::max(jumped_us, 0.0) + FRAME_US) << "piece " << piece;
        }
        EXPECT_LE(std::abs(error_us), 1000.0);
    }
}

// A hard sync closes the error itself, so what was left of it and its speed go; a frame partly due
// stays due.
TEST(CorrectionRate, AHardSyncStopsTheCorrection) {
    CorrectionRate rate;
    EXPECT_GT(frames_over(rate, 3.0, 4000, 0.0, 48000), 10);
    rate.hold();
    int frames = 0;
    for (int piece = 0; piece < 100; ++piece) {
        const int32_t due = rate.advance(960, 48000);
        rate.applied(due);
        frames += due;
    }
    EXPECT_EQ(frames, 0);
}

// What could not be applied, for want of room in the buffer, comes due again.
TEST(CorrectionRate, FramesNotAppliedStayDue) {
    CorrectionRate rate;
    rate.judge(0, -2100.0, 48000);
    const int32_t due = rate.advance(4800, 48000);
    ASSERT_EQ(due, 10);
    rate.applied(4);
    rate.hold();
    EXPECT_EQ(rate.advance(960, 48000), 6);
}
