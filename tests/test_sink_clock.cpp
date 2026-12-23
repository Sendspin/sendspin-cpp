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

// Unit tests for SinkClock, and for the soft sync it steers, against a simulated audio output: a
// clock that runs off the client's by a set rate, a queue, and a position with its own jitter.
// Reaches SyncTask::correction_ppm_for(), the rule the sync thread applies to each chunk.

#include "sink_clock.h"
#include "sync_task.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <iterator>
#include <numbers>
#include <random>
#include <utility>

using sendspin::SinkClock;
using sendspin::SyncTask;

namespace {

constexpr uint32_t RATE = 48000;
constexpr double FRAME_US = 1e6 / RATE;
constexpr uint32_t CHUNK_FRAMES = 1200;  // 25 ms
constexpr double START_US = 1e12;        // Eleven days of uptime

enum class Jitter : uint8_t {
    I2S,    // 15 us, an interrupt's timestamp
    TICKS,  // The position moves every 4 ms, so a report is up to that late
    NOISE,  // 1 ms, random
};

enum class Reports : uint8_t {
    AS_PLAYED,   // Every 15 ms, the frames that have finished
    AS_WRITTEN,  // Within the write, its frames with a finish time ahead: nothing is ever queued
};

// An audio output holding `queue_us` of audio, fed one chunk at a time.
class SimulatedSink {
public:
    SimulatedSink(Jitter jitter, double drift_ppm, double queue_us,
                  Reports reports = Reports::AS_PLAYED)
        : jitter_(jitter), reports_(reports), drift_ppm_(drift_ppm), queue_us_(queue_us) {}

    // What a report is off by on average: no filter can tell it from the output's own delay.
    double bias_us() const {
        return this->jitter_ == Jitter::TICKS ? 2000.0 : 0.0;
    }
    double now_us() const {
        return this->now_us_;
    }
    // When the next audio written really plays.
    double playtime_us() const {
        return this->playtime_us_;
    }
    // The output's latency grows by `us`: everything queued plays later.
    void delay(double us) {
        this->playtime_us_ += us;
        for (Block& block : this->queue_) {
            block.end_us += us;
        }
    }
    void set_drift_ppm(double drift_ppm) {
        this->drift_ppm_ = drift_ppm;
    }

    void write(uint32_t frames, SinkClock& clock) {
        clock.add_written(frames, RATE);
        for (uint32_t left = frames; left > 0;) {
            const uint32_t block = std::min<uint32_t>(left, 48);
            this->playtime_us_ += block * FRAME_US * (1.0 + this->drift_ppm_ * 1e-6);
            this->queue_.push_back({this->playtime_us_, block});
            this->queued_frames_ += block;
            left -= block;
        }
        if (this->reports_ == Reports::AS_WRITTEN) {
            clock.report(std::llround(this->playtime_us_ + this->jitter_us()), 0);
            this->now_us_ = std::max(this->now_us_, this->playtime_us_ - this->queue_us_);
            return;
        }
        // Blocks the writer until the queue has room again, reporting as it plays.
        this->play_until(this->playtime_us_ - this->queue_us_, clock);
    }

private:
    struct Block {
        double end_us;
        uint32_t frames;
    };

    void play_until(double until_us, SinkClock& clock) {
        while (this->next_report_us_ < until_us) {
            double finish_us = 0.0;
            while (!this->queue_.empty() && this->queue_.front().end_us <= this->next_report_us_) {
                finish_us = this->queue_.front().end_us;
                this->queued_frames_ -= this->queue_.front().frames;
                this->queue_.pop_front();
            }
            if (finish_us > 0.0) {
                clock.report(std::llround(finish_us + this->jitter_us()),
                             std::llround(this->queued_frames_ * FRAME_US));
            }
            // Every 15 ms, give or take 3%, so the reports do not keep step with the ticks.
            this->next_report_us_ += 15000.0 * (0.97 + 0.06 * this->uniform());
        }
        this->now_us_ = std::max(this->now_us_, until_us);
    }
    double uniform() {
        return static_cast<double>(this->random_()) / static_cast<double>(std::mt19937::max());
    }
    double normal() {
        return std::sqrt(-2.0 * std::log(this->uniform() + 1e-12)) *
               std::cos(2.0 * std::numbers::pi * this->uniform());
    }
    double jitter_us() {
        switch (this->jitter_) {
            case Jitter::I2S:
                return 15.0 * this->normal();
            case Jitter::TICKS:
                return this->reports_ == Reports::AS_WRITTEN
                           ? 4000.0 * this->uniform()
                           : std::fmod(this->next_report_us_, 4000.0);
            default:
                return 1000.0 * this->normal();
        }
    }

    std::deque<Block> queue_;
    std::mt19937 random_{1};
    Jitter jitter_;
    Reports reports_;
    double drift_ppm_;
    double queue_us_;
    double playtime_us_{START_US};
    double next_report_us_{START_US};
    double now_us_{START_US};
    uint32_t queued_frames_{0};
};

// The sync task's soft sync over a stream of chunks, in frames instead of audio.
struct SoftSync {
    void run(SimulatedSink& sink, double seconds) {
        this->corrections = 0;
        this->worst_error_us = 0.0;
        const double end_us = sink.now_us() + seconds * 1e6;
        while (sink.now_us() < end_us) {
            const double error_us = this->due_us - sink.playtime_us() - sink.bias_us();
            this->worst_error_us = std::max(this->worst_error_us, std::abs(error_us));
            if (std::abs(error_us) > 1000.0) {
                this->last_bad_us = sink.now_us();
            }
            this->owed += CHUNK_FRAMES * 1e-6 *
                          SyncTask::correction_ppm_for(
                              std::llround(this->due_us) - this->clock.playtime_us(),
                              this->clock.drift_ppm() + this->server_drift_ppm, RATE);
            const int frames = static_cast<int>(this->owed);
            this->owed -= frames;
            this->corrections += std::abs(frames);
            sink.write(CHUNK_FRAMES + frames, this->clock);
            this->due_us += CHUNK_FRAMES * FRAME_US * (1.0 - this->server_drift_ppm * 1e-6);
        }
    }
    // Fills the output's queue and starts the timeline where it ends.
    void start(SimulatedSink& sink, double queue_us) {
        for (double filled = 0.0; filled < queue_us + 100'000.0; filled += 10'000.0) {
            sink.write(480, this->clock);
        }
        this->due_us = static_cast<double>(this->clock.playtime_us());
    }

    SinkClock clock;
    double server_drift_ppm{0.0};  // As the time filter has it
    double due_us{0.0};
    double owed{0.0};
    double worst_error_us{0.0};
    double last_bad_us{0.0};
    int corrections{0};
};

}  // namespace

// roles/player/v1.md "Correction quality" (0.5%): the rate makes up the drift and half of what an
// error is beyond a frame each second, up to a cap.
TEST(SinkClock, TheRateMakesUpTheDriftAndClosesAnErrorPastAFrame) {
    struct Row {
        int64_t error_us;
        double drift_ppm;
        double expected_ppm;
        uint32_t sample_rate{RATE};
    };
    const Row rows[] = {
        {0, 0.0, 0.0},           {26, 0.0, 0.0},  // A 21 us frame and the margin
        {-26, 0.0, 0.0},         {226, 0.0, 100.0},
        {-226, 0.0, -100.0},     {0, 33.0, -33.0},
        {226, 33.0, 67.0},       {20'000, 0.0, 4500.0},
        {-20'000, 0.0, -4500.0}, {130, 0.0, 0.0, 8000},      // A 125 us frame
        {330, 0.0, 100.0, 8000}, {210, 0.0, 100.0, 192000},  // A 5 us frame
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(testing::Message() << row.error_us << " us, " << row.drift_ppm << " ppm");
        EXPECT_DOUBLE_EQ(SyncTask::correction_ppm_for(row.error_us, row.drift_ppm, row.sample_rate),
                         row.expected_ppm);
    }
}

// roles/player/v1.md "Sync accuracy" (1 ms): whatever the output's jitter, however it reports, and
// whichever clock drifts, playback stays on time with about as many corrections as the drift needs,
// one frame every 1e6 / (drift * rate) seconds. An error that stands would show the drift not made
// up for, or not carried to the end of a long queue.
TEST(SinkClock, SoftSyncMakesUpTheDriftAndLittleElse) {
    for (const auto [jitter, reports] : {std::pair{Jitter::I2S, Reports::AS_PLAYED},
                                         {Jitter::TICKS, Reports::AS_PLAYED},
                                         {Jitter::NOISE, Reports::AS_PLAYED},
                                         {Jitter::I2S, Reports::AS_WRITTEN},
                                         {Jitter::TICKS, Reports::AS_WRITTEN}}) {
        for (const auto [drift_ppm, server_ppm] : {std::pair{0.0, 0.0},
                                                   {33.0, 0.0},
                                                   {-300.0, 0.0},
                                                   {1000.0, 0.0},
                                                   {0.0, 33.0},
                                                   {0.0, -1000.0},
                                                   {300.0, -300.0}}) {
            SCOPED_TRACE(testing::Message() << "jitter " << static_cast<int>(jitter) << ", reports "
                                            << static_cast<int>(reports) << ", sink " << drift_ppm
                                            << ", server " << server_ppm << " ppm");
            constexpr double QUEUE_US = 1'000'000.0;
            constexpr double SECONDS = 60.0;
            SimulatedSink sink(jitter, drift_ppm, QUEUE_US, reports);
            SoftSync sync;
            sync.server_drift_ppm = server_ppm;
            sync.start(sink, QUEUE_US);
            sync.run(sink, 30.0);  // Settles
            sync.run(sink, SECONDS);

            const double needed = std::abs(drift_ppm + server_ppm) * 1e-6 * RATE * SECONDS;
            EXPECT_LE(sync.corrections, needed + 1.5 * SECONDS);
            EXPECT_LE(sync.worst_error_us, 300.0);
            EXPECT_NEAR(sync.clock.drift_ppm(), drift_ppm, 10.0);
        }
    }
}

// roles/player/v1.md "Correction quality": an error is closed within 10 s. The server's timeline
// moving is acted on at once, as only the output's reports are smoothed; the output's own latency
// changing is learned first, from a run of reports that agree when it is large.
TEST(SinkClock, SoftSyncFollowsAChangeOnEitherSide) {
    struct Row {
        const char* name;
        double timeline_us;
        double latency_us;
        double seconds;
    };
    const Row rows[] = {
        {"Control: no change", 0.0, 0.0, 0.0},
        {"the timeline moves later", 3000.0, 0.0, 3.0},
        {"the timeline moves earlier", -3000.0, 0.0, 3.0},
        {"the output's latency grows", 0.0, 3000.0, 4.0},
    };
    for (const Jitter jitter : {Jitter::I2S, Jitter::TICKS, Jitter::NOISE}) {
        for (const Row& row : rows) {
            SCOPED_TRACE(testing::Message() << row.name << ", jitter " << static_cast<int>(jitter));
            SimulatedSink sink(jitter, 33.0, 300'000.0);
            SoftSync sync;
            sync.start(sink, 300'000.0);
            sync.run(sink, 30.0);
            const double changed_us = sink.now_us();
            sync.last_bad_us = changed_us;
            sync.due_us += row.timeline_us;
            sink.delay(row.latency_us);
            sync.run(sink, 20.0);
            EXPECT_LE(sync.last_bad_us - changed_us, row.seconds * 1e6);
        }
    }
}

// A report too far off to average in counts only when others agree for 100 ms, and then the
// estimate moves to their average at once. It counts alone when it is off by more than jitter can
// be, or when the estimate itself is only just made.
TEST(SinkClock, AFarReportMovesTheEstimateOnlyWhenItIsNotJitter) {
    struct Row {
        const char* name;
        int64_t off_us[4];  // Of a report every 50 ms
        int64_t expected_us;
        bool restart{false};  // After the first of them
    };
    const Row rows[] = {
        {"Control: on time", {0, 0, 0, 0}, 0},
        {"one far off", {0, 0, 0, 10'000}, 0},
        {"far off on either side in turn", {10'000, -10'000, 10'000, -10'000}, 0},
        {"far off, on time, far off", {10'000, 0, 0, 10'000}, 0},
        {"far off for 100 ms", {0, 10'000, 9'000, 11'000}, 10'000},
        {"early for 100 ms", {-10'000, -9'000, -11'000, -10'000}, -10'000},
        {"far off right after a restart", {0, 0, 9'000, 9'000}, 9'000, true},
        {"one off by more than jitter", {0, 0, 0, 30'000}, 30'000},
        {"further each time", {0, 0, 40'000, 90'000}, 90'000},
        {"far off, then by more than jitter", {0, 0, 10'000, 30'000}, 30'000},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SinkClock clock;
        clock.add_written(RATE, RATE);
        int64_t finish_us = 1'000'000;
        int64_t queued_us = 1'000'000;
        const auto play_50_ms = [&](int64_t off_us) {
            finish_us += 50'000;
            queued_us -= 50'000;
            clock.report(finish_us + off_us, queued_us);
        };
        for (int i = 0; i < 4; ++i) {
            play_50_ms(0);
        }
        for (size_t i = 0; i < std::size(row.off_us); ++i) {
            play_50_ms(row.off_us[i]);
            if (row.restart && i == 0) {
                clock.restart(clock.playtime_us());
            }
        }
        EXPECT_NEAR(static_cast<double>(clock.playtime_us()),
                    static_cast<double>(2'000'000 + row.expected_us), 100.0);
    }
}

// The drift is the output's own, so a restart keeps it (the next stream, or a queue that ran dry);
// another output's is learned within minutes.
TEST(SinkClock, TheDriftOutlastsARestartAndFollowsTheOutput) {
    SimulatedSink sink(Jitter::I2S, 33.0, 300'000.0);
    SoftSync sync;
    sync.start(sink, 300'000.0);
    sync.run(sink, 60.0);
    sync.clock.restart(sync.clock.playtime_us());
    EXPECT_NEAR(sync.clock.drift_ppm(), 33.0, 5.0);
    sink.set_drift_ppm(-100.0);
    sync.run(sink, 180.0);
    EXPECT_NEAR(sync.clock.drift_ppm(), -100.0, 10.0);
    EXPECT_LE(sync.worst_error_us, 500.0);
}

// Audio written in lengths that are no whole number of microseconds adds up exactly: an hour of
// 960-frame writes at 44.1 kHz, which would count 13 ppm long if each were rounded.
TEST(SinkClock, WritesAddUpWithoutRounding) {
    SinkClock clock;
    clock.restart(0);
    constexpr int64_t WRITES = 44100 * 3600 / 960;
    for (int64_t i = 0; i < WRITES; ++i) {
        clock.add_written(960, 44100);
    }
    EXPECT_NEAR(static_cast<double>(clock.playtime_us()), WRITES * 960 * 1e6 / 44100, 1.0);
}
