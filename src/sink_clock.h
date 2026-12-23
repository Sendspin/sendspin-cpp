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
/// @file sink_clock.h
/// @brief Kalman filter over the audio output's playback reports, estimating when audio written to
/// it plays

#pragma once

#include <cstdint>

namespace sendspin {

/**
 * @brief Smooths the audio output's playback reports into an estimate of when the next audio
 * written to it plays
 *
 * Tracks two numbers: the offset between the client clock and the audio written, and the drift,
 * how fast that offset grows because the output's clock runs slow. One report carries whatever
 * jitter the output's position has, up to milliseconds; the estimate averages it out. Only the
 * output's clock is filtered: the server's has its own filter (SendspinTimeFilter).
 *
 * Usage:
 * 1. Call add_written() with every write the output accepted
 * 2. Call report() with every playback report
 * 3. Read playtime_us() and drift_ppm()
 *
 * @code
 * SinkClock clock;
 * clock.add_written(960, 48000);
 * clock.report(finish_us, queued_us);
 * int64_t next_audio_plays_at = clock.playtime_us();
 * @endcode
 */
class SinkClock {
public:
    /// @brief Counts `frames` accepted by the output at `sample_rate`
    void add_written(uint32_t frames, uint32_t sample_rate);

    /// @brief Takes a playback report
    /// @param finish_us Client time the played audio finishes at.
    /// @param queued_us Duration of the audio written and not yet reported played, 0 for an output
    ///        that reports each write as it takes it.
    /// @return Whether the estimate started over from it: it was the first, or the output's latency
    ///         changed.
    bool report(int64_t finish_us, int64_t queued_us);

    /// @brief Client time the next audio written plays at
    int64_t playtime_us() const;

    /// @brief How fast the output falls behind the client clock, in parts per million; negative
    /// for an output that runs fast
    double drift_ppm() const {
        return this->drift_ppm_;
    }

    /// @brief Takes `playtime_us` as the time the next audio written plays at until a report says
    /// otherwise, for an output that stopped keeping to the estimate. Keeps the drift.
    void restart(int64_t playtime_us);

private:
    /// @brief Takes `offset_us`, measured at `time_us`, as the offset, forgetting the earlier one
    void seed(double offset_us, int64_t time_us);

    // Struct fields
    /// Reports in a row off the estimate by more than MAX_REPORT_ERROR_US on one side
    struct {
        double offset_sum_us{0.0};
        int64_t first_us{0};
        uint32_t count{0};
        bool late{false};
    } outliers_;

    // 64-bit fields
    double written_us_{0.0};  // Audio written so far; a double, so no write's rounding adds up
    double offset_us_{0.0};   // When audio plays, less the audio written before it
    double drift_ppm_{0.0};   // Growth of offset_us_, in us per second
    // Covariance of offset_us_ and drift_ppm_
    double offset_var_{0.0};
    double offset_drift_cov_{0.0};
    double drift_var_{INITIAL_DRIFT_VAR};
    int64_t last_report_us_{0};
    int64_t seeded_us_{0};  // When offset_us_ was last taken over by seed()

    // 8-bit fields
    bool seeded_{false};  // offset_us_ comes from a report

    /// Variance of the drift before any report, (10 ppm)^2: a drift past it is learned in seconds
    /// all the same, while a higher one takes the first reports' jitter for drift.
    static constexpr double INITIAL_DRIFT_VAR = 100.0;
};

}  // namespace sendspin
