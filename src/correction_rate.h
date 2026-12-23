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
/// @file correction_rate.h
/// @brief How many frames soft sync inserts or drops, eased so the change of speed is not heard

#pragma once

#include <cstdint>

namespace sendspin {

/**
 * @brief Turns the sync error and the clocks' drift into whole frames to insert or drop
 *
 * The drift is made up at once. An error is closed by a change of speed that eases in and out: one
 * that starts at full speed is heard as a step in pitch, however well the frames are blended.
 *
 * Usage:
 * 1. Call judge() with each chunk's error, or hold() when it is hard synced
 * 2. Call advance() with the length of each piece of it, and correct by what it returns
 * 3. Call applied() with the frames corrected
 *
 * @code
 * CorrectionRate rate;
 * rate.judge(error_us, drift_ppm, 48000);
 * rate.applied(adjust(piece, rate.advance(960, 48000)));
 * @endcode
 */
class CorrectionRate {
public:
    /// The largest error to close this way: back within 1 ms in the 10 s roles/player/v1.md
    /// "Correction quality" allows, with little to spare
    static constexpr int64_t MAX_ERROR_US = 14000;

    /// @brief Takes a chunk's error, to close from here on. The speed built up so far is kept as
    /// far as it closes this error without overshooting.
    /// @param error_us When the chunk is due, less when it would play. About a frame of it is left
    ///        alone, the least a correction can close.
    /// @param drift_ppm How fast the output falls behind the server.
    void judge(int64_t error_us, double drift_ppm, uint32_t sample_rate);

    /// @brief Moves on by `frames` of audio
    /// @return Whole frames due by then: positive to insert, negative to drop.
    int32_t advance(uint32_t frames, uint32_t sample_rate);

    /// @brief Takes `frames` off what is due, in advance()'s sign
    void applied(int32_t frames) {
        this->owed_frames_ -= frames;
    }

    /// @brief Stops closing the error and making up the drift until the next judge(), for a hard
    /// sync, which closes the error itself. Frames already due stay due.
    void hold();

    /// @brief Starts over, for a new stream
    void reset() {
        *this = CorrectionRate{};
    }

private:
    // 64-bit fields
    double error_us_{0.0};     // Left to close
    double closing_ppm_{0.0};  // Speed closing it, positive to insert
    double drift_ppm_{0.0};
    double owed_frames_{0.0};  // Due and not yet applied, mostly a part of a frame
};

}  // namespace sendspin
