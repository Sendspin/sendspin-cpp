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
#include "sink_clock.h"

#include "constants.h"

#include <algorithm>
#include <cmath>

namespace sendspin {

// ============================================================================
// Filter tuning
// ============================================================================

/// Variance of one report, us^2: about one frame at 48 kHz. An output with far more jitter is
/// still averaged over seconds, since the variances below barely let the estimate move.
static constexpr double REPORT_VAR = 500.0;
/// How far the offset wanders on its own, us^2 per second. Higher follows jitter; lower is slower
/// to follow an output whose latency changed.
static constexpr double OFFSET_NOISE = 10.0;
/// How far the drift wanders, ppm^2 per second: a new output or a warming crystal is learned in
/// about a minute.
static constexpr double DRIFT_NOISE = 1e-2;

/// A report this far off is jitter if it stands alone, or an output whose latency changed if
/// OUTLIER_RUN_US of them agree on the side. The first OUTLIER_RUN_US of reports are all taken.
static constexpr double MAX_REPORT_ERROR_US = 5000.0;
static constexpr int64_t OUTLIER_RUN_US = 100000;
/// A report off by more than any output's jitter: its latency changed, so it is taken at once. An
/// output kept from its audio by a busy CPU changes it many times a second.
static constexpr double MAX_JITTER_US = 20000.0;

// ============================================================================
// Public API
// ============================================================================

void SinkClock::add_written(uint32_t frames, uint32_t sample_rate) {
    this->written_us_ +=
        static_cast<double>(frames) * static_cast<double>(US_PER_SECOND) / sample_rate;
}

bool SinkClock::report(int64_t finish_us, int64_t queued_us) {
    const double measured_us = static_cast<double>(finish_us + queued_us) - this->written_us_;
    if (!this->seeded_) {
        this->seed(measured_us, finish_us);
        return true;
    }

    // Predict. A report can carry an earlier time than the one before it.
    const double dt = static_cast<double>(std::max<int64_t>(finish_us - this->last_report_us_, 0)) /
                      static_cast<double>(US_PER_SECOND);
    this->last_report_us_ = std::max(this->last_report_us_, finish_us);
    this->offset_us_ += this->drift_ppm_ * dt;
    this->offset_var_ +=
        dt * (2.0 * this->offset_drift_cov_ + dt * this->drift_var_ + OFFSET_NOISE);
    this->offset_drift_cov_ += dt * this->drift_var_;
    this->drift_var_ += dt * DRIFT_NOISE;

    const double error_us = measured_us - this->offset_us_;
    if (std::abs(error_us) > MAX_REPORT_ERROR_US) {
        const bool late = error_us > 0.0;
        if (this->outliers_.count == 0 || this->outliers_.late != late) {
            this->outliers_ = {
                .offset_sum_us = 0.0, .first_us = finish_us, .count = 0, .late = late};
        }
        this->outliers_.offset_sum_us += measured_us;
        ++this->outliers_.count;
        // An estimate only just made has no better claim than this report: an output's first
        // reports can be off while it starts.
        if (std::abs(error_us) > MAX_JITTER_US || finish_us - this->seeded_us_ < OUTLIER_RUN_US) {
            this->seed(measured_us, finish_us);
            return true;
        }
        if (finish_us - this->outliers_.first_us >= OUTLIER_RUN_US) {
            this->seed(this->outliers_.offset_sum_us / this->outliers_.count, finish_us);
            return true;
        }
        return false;
    }
    this->outliers_.count = 0;

    // Update
    const double offset_gain = this->offset_var_ / (this->offset_var_ + REPORT_VAR);
    const double drift_gain = this->offset_drift_cov_ / (this->offset_var_ + REPORT_VAR);
    this->offset_us_ += offset_gain * error_us;
    this->drift_ppm_ += drift_gain * error_us;
    this->drift_var_ -= drift_gain * this->offset_drift_cov_;
    this->offset_var_ *= 1.0 - offset_gain;
    this->offset_drift_cov_ *= 1.0 - offset_gain;
    return false;
}

int64_t SinkClock::playtime_us() const {
    const double playtime_us = this->offset_us_ + this->written_us_;
    if (!this->seeded_) {
        return static_cast<int64_t>(playtime_us);
    }
    // The offset is the last report's; the audio written next plays once the queue ahead of it
    // has, and the drift goes on until then.
    const double ahead_us = playtime_us - static_cast<double>(this->last_report_us_);
    return static_cast<int64_t>(playtime_us + this->drift_ppm_ * 1e-6 * ahead_us);
}

void SinkClock::restart(int64_t playtime_us) {
    this->offset_us_ = static_cast<double>(playtime_us) - this->written_us_;
    this->seeded_ = false;
}

// ============================================================================
// Private helpers
// ============================================================================

void SinkClock::seed(double offset_us, int64_t time_us) {
    this->offset_us_ = offset_us;
    this->offset_var_ = REPORT_VAR;
    this->offset_drift_cov_ = 0.0;
    this->last_report_us_ = time_us;
    this->seeded_us_ = time_us;
    this->outliers_.count = 0;
    this->seeded_ = true;
}

}  // namespace sendspin
