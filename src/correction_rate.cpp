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
#include "correction_rate.h"

#include "audio_stream_info.h"

#include <algorithm>

namespace sendspin {

/// What the error left alone exceeds a frame's duration by: within a frame, frames would be
/// inserted and dropped in turn.
static constexpr int64_t DEAD_BAND_MARGIN_US = 5;
/// How briskly an error is closed, rad/s: critically damped, so the speed peaks after 1 / this at
/// 0.37 times this times the error, and 3 ms is back within 1 ms in about 5 s. MAX_ERROR_US follows
/// from it.
static constexpr double CLOSING_FREQUENCY = 0.45;
/// Fastest correction, under the 0.5% roles/player/v1.md "Correction quality" allows
static constexpr double MAX_CORRECTION_PPM = 4500.0;
static constexpr double PPM = 1e-6;

void CorrectionRate::judge(int64_t error_us, double drift_ppm, uint32_t sample_rate) {
    const int64_t dead_band_us =
        AudioStreamInfo::frames_to_microseconds(1, sample_rate) + DEAD_BAND_MARGIN_US;
    this->error_us_ =
        static_cast<double>(error_us - std::clamp(error_us, -dead_band_us, dead_band_us));
    this->drift_ppm_ = drift_ppm;
    // A seek, an underrun or a clock step can shrink the error or move it past zero with no hard
    // sync. Critically damped, a speed up to this closes what is left without overshooting.
    const double limit_ppm = CLOSING_FREQUENCY * this->error_us_;
    this->closing_ppm_ =
        std::clamp(this->closing_ppm_, std::min(0.0, limit_ppm), std::max(0.0, limit_ppm));
}

int32_t CorrectionRate::advance(uint32_t frames, uint32_t sample_rate) {
    const double seconds = static_cast<double>(frames) / sample_rate;
    // Microseconds per second are parts per million.
    this->closing_ppm_ += (CLOSING_FREQUENCY * CLOSING_FREQUENCY * this->error_us_ -
                           2.0 * CLOSING_FREQUENCY * this->closing_ppm_) *
                          seconds;
    this->error_us_ -= this->closing_ppm_ * seconds;
    // An output that falls behind the server makes audio play later by itself, so its drift is made
    // up by dropping.
    const double rate_ppm =
        std::clamp(this->closing_ppm_ - this->drift_ppm_, -MAX_CORRECTION_PPM, MAX_CORRECTION_PPM);
    this->owed_frames_ += frames * rate_ppm * PPM;
    return static_cast<int32_t>(this->owed_frames_);
}

void CorrectionRate::hold() {
    this->error_us_ = 0.0;
    this->closing_ppm_ = 0.0;
    this->drift_ppm_ = 0.0;
}

}  // namespace sendspin
