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

#include "sync_task.h"

#include "audio_utils.h"
#include "constants.h"
#include "platform/compiler.h"
#include "platform/logging.h"
#include "platform/thread.h"
#include "platform/time.h"
#include "player_role_impl.h"
#include "protocol_messages.h"
#include "sendspin/client.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <utility>

namespace sendspin {

// ============================================================================
// Static helpers
// ============================================================================

static constexpr int64_t HARD_SYNC_THRESHOLD_US = 5000;
static constexpr int64_t HARD_SYNC_SETTLE_THRESHOLD_US =
    500;  // Tighter threshold used while settling after a hard sync
/// @brief Used in steady state instead of HARD_SYNC_THRESHOLD_US
static constexpr int64_t HARD_SYNC_STEADY_THRESHOLD_US = CorrectionRate::MAX_ERROR_US;
/// @brief How much undisturbed audio makes a steady state, from roles/player/v1.md "Correction
/// quality"
static constexpr int64_t STEADY_STATE_AFTER_US = 10LL * US_PER_SECOND;

/// @brief Fraction bits of a position in a run of fades, and of the weights of a fade's two frames
static constexpr uint32_t FADE_POSITION_BITS = 30;
static constexpr uint32_t FADE_WEIGHT_BITS = 15;
static constexpr int32_t FADE_ONE = 1 << FADE_WEIGHT_BITS;

static constexpr size_t SYNC_TASK_STACK_SIZE = 6192;  // Bounded in tools/stack_usage/README.md

/// @brief Wait time (ms) between retries when time sync is not yet available
static constexpr uint32_t WAIT_FOR_TIME_SYNC_MS = 15U;

/// @brief Timeout (ms) for taking the next encoded audio chunk from the item list
static constexpr uint32_t ENCODED_CHUNK_RECEIVE_TIMEOUT_MS = 15U;

/// @brief Silence (ms) queued per encoded-chunk underflow to keep the DAC fed between chunks. A bit
/// above ENCODED_CHUNK_RECEIVE_TIMEOUT_MS so it spans one more load wait, though not a strict
/// bound: the fill bails as soon as a chunk lands and is paced by sink backpressure.
/// Also the most a hard sync inserts before it measures the gap again (gap_step_frames()).
static constexpr uint32_t UNDERFLOW_SILENCE_KEEPALIVE_MS = 20U;

/// @brief Timeout (ms) for on_audio_output pushes; bounds how long the sync task blocks on the
/// sink before returning to its inner loop to re-check flags and drift.
static constexpr uint32_t AUDIO_WRITE_TIMEOUT_MS = 20U;

/// @brief Sleep (us) after a sink write that took nothing; on ESP-IDF it ends at the first tick
/// after that.
/// on_audio_output() waits up to its timeout for room, but one that returns 0 at once would
/// otherwise spin the loops that retry it, above the consumer's main loop.
static constexpr int64_t EMPTY_WRITE_BACKOFF_US = 1000;

/// @brief Minimum sleep (ms) after an initial-sync push, to let the audio stack begin draining
/// before the next push.
static constexpr uint32_t INITIAL_SYNC_SETTLE_MIN_MS = 2U;

/// @brief Size of the shared silence scratch buffer. Bounds the bytes pushed to the sink per call;
/// silence longer than this is sent over multiple iterations.
static constexpr size_t SILENCE_SCRATCH_BYTES = 1024;
// send_pending_silence() writes at least one whole frame from the scratch.
static_assert(SILENCE_SCRATCH_BYTES >= DECODE_BUFFER_CAPACITY - DECODE_BUFFER_BYTES,
              "the widest frame must fit the scratch");

/// @brief Chunk of zeros streamed to the sink for initial-sync priming and hard-sync gap fills.
/// Never written after zero-initialization (the sink only ever reads its input). Deliberately
/// non-const so it lands in .bss (internal SRAM on ESP-IDF) rather than .rodata (flash): the
/// initial-sync push happens exactly when the server is flooding the inbound ring in PSRAM, and on
/// the ESP32 flash shares the SPI bus with PSRAM, so a flash read here would contend with that
/// flood. .bss costs no heap and no flash; it is reserved and zeroed once at startup.
static uint8_t silence_scratch[SILENCE_SCRATCH_BYTES] = {};

/// @brief How far a fade has gone from one frame to the next at `position`, of which it takes the
/// fraction: a smoothstep, 3t^2 - 2t^3, close to a raised cosine
/// @return Weight of the next frame, below FADE_ONE; the first has the rest.
static SS_ALWAYS_INLINE inline int32_t fade_weight(uint32_t position) {
    constexpr uint32_t ONE = FADE_ONE;
    const uint32_t t = (position >> (FADE_POSITION_BITS - FADE_WEIGHT_BITS)) & (ONE - 1);
    const uint32_t squared = (t * t) >> FADE_WEIGHT_BITS;
    return static_cast<int32_t>((squared * (3 * ONE - 2 * t)) >> FADE_WEIGHT_BITS);
}

/// @brief Mixes `next` into `first` by `weight_q31` in one high-word multiply
/// @return The mix, to within 7 of the 2^31 full scale. It cannot wrap, and up to 24 bits it is
/// never outside the two.
static SS_ALWAYS_INLINE inline int32_t mix_q31(int32_t first, int32_t next, int32_t weight_q31) {
    // Half the way from one to the other, and even, so rounding down cannot carry it past `next`'s
    // end of the range
    const int32_t half = ((next >> 2) - (first >> 2)) * 2;
    const auto quarter = static_cast<uint32_t>((static_cast<int64_t>(half) * weight_q31) >> 32);
    // Unsigned, as the way alone can be longer than an int32_t holds
    return static_cast<int32_t>(static_cast<uint32_t>(first) + quarter * 4);
}

/// @brief Corrections to fade through a piece, for fade_frames()
struct FadeRun {
    size_t count;       // Frames inserted or dropped
    size_t out_frames;  // Frames left after it
    uint64_t step;      // Fades gone through per output frame
    bool insert;
};

/// @brief Fades the frames at `start` through `run` in place, an insert growing toward the end and
/// a drop leaving its first `count` frames unused. Built per sample size, and apart from its
/// caller, as the loop runs for every sample of a piece.
template <size_t SAMPLE_BYTES>
static SS_NOINLINE void fade_frames(uint8_t* start, size_t channels, const FadeRun& run) {
    // Half of the least a sample holds, so that packing rounds: cut off, a fade would shift quiet
    // audio down.
    constexpr auto HALF_STEP = static_cast<int32_t>((1U << (32 - 8 * SAMPLE_BYTES)) >> 1);
    const size_t frame_bytes = channels * SAMPLE_BYTES;
    const uint64_t step = run.step;
    const size_t count = run.count;
    const bool insert = run.insert;
    uint64_t position = step * (run.out_frames - 1);
    uint8_t* const begin = start + (insert ? 0 : count) * frame_bytes;
    // Back to front, so no frame is written over before it is read.
    for (uint8_t* out = begin + run.out_frames * frame_bytes; out != begin; position -= step) {
        out -= frame_bytes;
        // From the frame `faded` corrections put here to the one the next puts here
        const auto faded = static_cast<size_t>(position >> FADE_POSITION_BITS);
        const uint8_t* first = out - (insert ? faded : count - faded) * frame_bytes;
        const int32_t weight = fade_weight(static_cast<uint32_t>(position));
        const uint8_t* next = first;
        if (weight != 0) {  // At 0 the next frame may be outside the audio
            next = insert ? first - frame_bytes : first + frame_bytes;
        }
        const int32_t weight_q31 = weight << (31 - FADE_WEIGHT_BITS);
        for (size_t offset = 0; offset < frame_bytes; offset += SAMPLE_BYTES) {
            pack_q31_as_audio_sample(
                mix_q31(unpack_audio_sample_to_q31(first + offset, SAMPLE_BYTES),
                        unpack_audio_sample_to_q31(next + offset, SAMPLE_BYTES), weight_q31) +
                    HALF_STEP,
                out + offset, SAMPLE_BYTES);
        }
    }
}

/// @brief Byte count for `duration_ms` of silence, rounded down to whole frames so per-write chunks
/// and track_sent_audio() accounting stay on frame boundaries (the ms->bytes result need not
/// align).
static size_t frame_aligned_silence_bytes(const AudioStreamInfo& stream_info,
                                          uint32_t duration_ms) {
    return stream_info.frames_to_bytes(
        stream_info.bytes_to_frames(stream_info.ms_to_bytes(duration_ms)));
}

/// @brief How much of a gap of `gap_frames` to fill before measuring it again, at most
/// `max_frames`: the sink's reports go on moving the estimate while silence is written, most of all
/// once a sink was opened anew for a seek, and silence already written past the gap costs the audio
/// behind it. Never leaves less than half of `max_frames`, which could pass for in sync and stay
/// unfilled.
static uint32_t gap_step_frames(uint32_t gap_frames, uint32_t max_frames) {
    if (gap_frames <= max_frames) {
        return gap_frames;
    }
    return std::min(max_frames, gap_frames / 2);
}

/// @brief The format a sink write reports for PCM of `stream_info`: each sample at its container
/// depth, the whole bytes it is stored in (PlayerRoleListener::on_audio_output())
static AudioFormat audio_format_of(const AudioStreamInfo& stream_info) {
    return {.sample_rate = stream_info.get_sample_rate(),
            .channels = stream_info.get_channels(),
            .bits_per_sample = static_cast<uint8_t>(stream_info.samples_to_bytes(1) * 8)};
}

static const char* const TAG = "sendspin.sync_task";

/// @brief The commands that end a wait for a stream: the IDLE wait for a codec header leaves on
/// each, and the wait for a start acknowledgement wakes on each.
static constexpr uint32_t LEAVE_BITS = EventGroupBits::COMMAND_STOP |
                                       EventGroupBits::COMMAND_STREAM_END |
                                       EventGroupBits::COMMAND_STREAM_CLEAR;

// ============================================================================
// QueuedAudio
// ============================================================================

void QueuedAudio::add(uint32_t sample_rate, uint32_t frames) {
    if (frames == 0) {
        return;
    }
    if (!this->runs_.empty() && this->runs_[this->runs_.size() - 1].sample_rate == sample_rate) {
        this->runs_[this->runs_.size() - 1].frames += frames;
        return;
    }
    if (this->runs_.size() == MAX_RUNS) {
        // Folded by count, so the queue stays in step with the sink's reports; only the folded
        // frames' duration is off. The oldest run, the one the sink is playing, stays exact.
        this->runs_[2].frames += this->runs_[1].frames;
        this->runs_.erase(this->runs_.begin() + 1);
    }
    this->runs_.push_back({.sample_rate = sample_rate, .frames = frames});
}

bool QueuedAudio::remove(uint32_t frames) {
    while (!this->runs_.empty() && frames >= this->runs_[0].frames) {
        frames -= this->runs_[0].frames;
        this->runs_.erase(this->runs_.begin());
    }
    if (this->runs_.empty()) {
        return frames == 0;
    }
    this->runs_[0].frames -= frames;
    return true;
}

uint32_t QueuedAudio::frames() const {
    uint32_t frames = 0;
    for (const Run& run : this->runs_) {
        frames += run.frames;
    }
    return frames;
}

int64_t QueuedAudio::duration_us() const {
    int64_t duration_us = 0;
    for (const Run& run : this->runs_) {
        duration_us += AudioStreamInfo::frames_to_microseconds(run.frames, run.sample_rate);
    }
    return duration_us;
}

// ============================================================================
// Constructor / Destructor
// ============================================================================

SyncTask::~SyncTask() {
    this->stop();
}

bool SyncTask::init(PlayerRole::Impl* player_impl) {
    this->player_impl_ = player_impl;

    if (!this->event_flags_.create()) {
        SS_LOGE(TAG, "Couldn't create event flags.");
        return false;
    }
    return true;
}

bool SyncTask::start(InboundRing* ring, bool task_stack_in_psram, unsigned priority) {
    if (!this->is_initialized()) {
        SS_LOGE(TAG, "Sync task not initialized (call init() first or set audio sink)");
        return false;
    }

    if (this->sync_thread_.joinable()) {
        SS_LOGW(TAG, "Sync task thread already started");
        return false;
    }

    if (!this->inbound_.bind(ring, InboundHolder::PLAYER)) {
        SS_LOGE(TAG, "Couldn't create the encoded item list");
        return false;
    }

    // A fresh thread starts from a clean group: no stale task state and no command signalled
    // between the previous join and this start (cleanup() on a stopped task).
    this->event_flags_.clear_all();

    platform_configure_thread("SsSync", SYNC_TASK_STACK_SIZE, static_cast<int>(priority),
                              task_stack_in_psram);

    this->sync_thread_ = std::thread(thread_entry, this);

    // Wait for the thread to reach IDLE before returning
    const uint32_t reached = this->event_flags_.wait(
        EventGroupBits::TASK_IDLE | EventGroupBits::TASK_STOPPED, false, UINT32_MAX);
    if ((reached & EventGroupBits::TASK_STOPPED) != 0) {
        // Also unbinds the item list, which must not stay registered with this run's ring.
        this->stop();
        return false;
    }

    return true;
}

// ============================================================================
// Public API
// ============================================================================

void SyncTask::signal_stream_end(uint16_t ordinal) {
    // The player role signals lifecycle events unconditionally, but init() only runs when the
    // role has audio formats and a listener; on ESP, setting bits on uncreated event flags is a
    // null-handle crash, so all signal/query paths guard on is_initialized().
    if (!this->is_initialized()) {
        return;
    }
    // The ordinal before the flag, so a task that sees the flag sees the ordinal. Flag first,
    // then wake, so the task observes the command after leaving an item list take; without the
    // wake an idle task would only notice at its next idle-receive timeout.
    this->ended_ordinal_.store(ordinal, std::memory_order_release);
    this->event_flags_.set(EventGroupBits::COMMAND_STREAM_END);
    this->inbound_.items().wake_receiver();
}

void SyncTask::signal_stream_clear() {
    if (!this->is_initialized()) {
        return;
    }
    this->event_flags_.set(EventGroupBits::COMMAND_STREAM_CLEAR);
    this->inbound_.items().wake_receiver();
}

void SyncTask::signal_stream_cut() {
    if (!this->is_initialized()) {
        return;
    }
    // No wake: a task waiting in a take holds no chunk to judge, and the inner loop checks the
    // flag before each step that writes one. A flag a stream leaves unapplied is cleared on idle.
    this->event_flags_.set(EventGroupBits::COMMAND_STREAM_CUT);
}

void SyncTask::signal_stream_start(uint16_t ordinal) {
    if (!this->is_initialized()) {
        return;
    }
    // The ordinal before the flag: the task clears the flag before reading the ordinal, so an
    // acknowledgement stored after that read leaves the flag set for its next wait. Flag, then
    // wake: a task parked waiting for a codec header with none pending takes the acknowledgement
    // as stale and returns to idle (see wait_for_codec_header()).
    this->started_ordinal_.store(ordinal, std::memory_order_release);
    this->event_flags_.set(EventGroupBits::COMMAND_START);
    this->inbound_.items().wake_receiver();
}

bool SyncTask::is_pending_header(void* item) const {
    const ChunkType type = chunk_type(item);
    if (type == CHUNK_TYPE_ENCODED_AUDIO || type == CHUNK_TYPE_STREAM_CLEAR_MARKER) {
        return false;
    }
    return count_after<uint16_t>(inbound_item_header(item)->serial,
                                 this->ended_ordinal_.load(std::memory_order_acquire));
}

int64_t SyncTask::server_timestamp(void* item) {
    const uint8_t* bytes = inbound_item_bytes(item) + 1;
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | bytes[i];
    }
    return static_cast<int64_t>(value);
}

void* SyncTask::take_item(uint32_t timeout_ms) {
    return this->inbound_.take(timeout_ms, this->player_impl_->cleanup_generation);
}

void SyncTask::notify_audio_played(uint32_t frames, int64_t timestamp) {
    // Merge into the shadow slot: sum frames across unread updates and keep
    // the most recent finish_timestamp. The sync thread drains on each inner
    // loop iteration.
    this->playback_progress_slot_.merge(
        [](PlaybackProgress& current, PlaybackProgress&& delta) {
            current.frames_played += delta.frames_played;
            current.finish_timestamp = delta.finish_timestamp;
        },
        PlaybackProgress{frames, timestamp});
}

// ============================================================================
// Private sync helpers
// ============================================================================

SyncTaskState SyncTask::handle_initial_sync(SyncContext& sync_context) {
    if (!sync_context.initial_decode) {
        // Priming done. process_playback_progress() queued the extra startup silence on the first
        // playback notification; drain it before the first real chunk so the decode pipeline has
        // slack to stay ahead of the sink.
        this->send_pending_silence(sync_context);
        if (sync_context.silence_remaining > 0) {
            return SyncTaskState::INITIAL_SYNC;
        }
        return SyncTaskState::LOAD_CHUNK;
    }

    if (sync_context.silence_remaining == 0) {
        sync_context.silence_remaining = frame_aligned_silence_bytes(
            sync_context.current_stream_info, PlayerRoleConfig::INITIAL_SYNC_PRIMING_MS);
    }
    this->send_pending_silence(sync_context);

    return SyncTaskState::INITIAL_SYNC;
}

SyncTaskState SyncTask::handle_load_chunk(SyncContext& sync_context) {
    if (holds_partial_chunk(sync_context)) {
        if (this->decode_piece(sync_context) != DecodeResult::SUCCESS) {
            return SyncTaskState::LOAD_CHUNK;
        }
        const int64_t playtime = sync_context.new_audio_client_playtime;
        if (starved_playtime_floor(playtime, platform_time_us()) != playtime) {
            // roles/player/v1.md "Large errors and startup": the sink ran dry since the last piece,
            // so the chunk is synced again and drops its late part now, not at the next chunk.
            sync_context.release_chunk = false;
        }
        if (!sync_context.release_chunk) {
            return SyncTaskState::SYNCHRONIZE_AUDIO;
        }
        correct_piece(sync_context);
        return SyncTaskState::TRANSFER_AUDIO;
    }
    if (!this->player_impl_->client->is_time_synced()) {
        // Wait for the time filter to receive its first measurement before processing audio chunks.
        // Without a valid time offset, server timestamps can't be correctly converted to client
        // timestamps.
        std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_FOR_TIME_SYNC_MS));
        return SyncTaskState::LOAD_CHUNK;
    }
    if (!this->load_next_chunk(sync_context)) {
        // Bridge underflows with silence only while aligning (startup/post-seek). Outside alignment
        // an empty buffer means the stream is winding down; stuffing silence would pile up in the
        // sink and delay a rapid restart (and a real underrun is better surfaced as an error than
        // masked).
        if (sync_context.aligning && sync_context.next_header == nullptr) {
            this->fill_underflow_silence(sync_context);
        }
        return SyncTaskState::LOAD_CHUNK;
    }
    if (this->decode_chunk(sync_context) != DecodeResult::SUCCESS) {
        return SyncTaskState::LOAD_CHUNK;
    }
    if (sync_context.decode_buffer.available() == 0) {
        // No decoded audio available yet, try again (probably just processed a header)
        return SyncTaskState::LOAD_CHUNK;
    }
    return SyncTaskState::SYNCHRONIZE_AUDIO;
}

SyncTaskState SyncTask::handle_synchronize_audio(SyncContext& sync_context) {
    // Pending here is only what fill_underflow_silence() had left when the chunk arrived. Written
    // now, it would go out ahead of audio placed without it, and make that late.
    sync_context.silence_remaining = 0;

    // roles/player/v1.md "Large errors and startup": recovery from an underrun snaps to the chunk's
    // timestamp, so measure from now rather than from where the last audio ended.
    const int64_t playtime =
        starved_playtime_floor(sync_context.new_audio_client_playtime, platform_time_us());
    if (playtime != sync_context.new_audio_client_playtime) {
        sync_context.sink_clock.restart(playtime);
        sync_context.new_audio_client_playtime = playtime;
        sync_context.undisturbed_us = 0;
    }

    // Predicted error: positive means chunk should play later than our current buffer endpoint
    int64_t raw_error = sync_context.decoded_timestamp - sync_context.new_audio_client_playtime;

    // In steady state a jump would be heard, so more is left to soft sync.
    const int64_t settled_threshold = sync_context.undisturbed_us < STEADY_STATE_AFTER_US
                                          ? HARD_SYNC_THRESHOLD_US
                                          : HARD_SYNC_STEADY_THRESHOLD_US;
    // Tighter while settling after a hard sync, or during initial sync, to end up well aligned
    const int64_t active_threshold =
        sync_context.hard_syncing ? HARD_SYNC_SETTLE_THRESHOLD_US : settled_threshold;

    if ((raw_error > active_threshold) || (raw_error < -active_threshold)) {
        // A hard sync is needed. While aligning (initial-sync priming/alignment or post-seek
        // re-alignment) hard syncs are expected. Otherwise this is an unexpected loss of sync
        // (e.g. buffer underrun): log it once and keep filling with silence until we re-align.
        // Settling on the first chunk past a stream/clear's from_timestamp is outside alignment,
        // so there only an error past HARD_SYNC_THRESHOLD_US is a loss.
        if (!sync_context.aligning && !sync_context.sync_lost &&
            ((raw_error > HARD_SYNC_THRESHOLD_US) || (raw_error < -HARD_SYNC_THRESHOLD_US))) {
            sync_context.sync_lost = true;
            SS_LOGW(TAG, "Lost sync (%" PRId64 "us off)", raw_error);
        }
        sync_context.correction.hold();
        sync_context.undisturbed_us = 0;
    }

    if (raw_error > active_threshold) {
        // Buffer will run out before this chunk is supposed to play - insert silence to fill the
        // gap, a step at a time
        sync_context.hard_syncing = true;

        // Compute silence directly in frames from microseconds (avoids ms truncation)
        uint32_t silence_frames = static_cast<uint32_t>(
            (static_cast<uint64_t>(raw_error) *
             static_cast<uint64_t>(sync_context.current_stream_info.get_sample_rate())) /
            static_cast<uint64_t>(US_PER_SECOND));
        sync_context.silence_remaining =
            sync_context.current_stream_info.frames_to_bytes(gap_step_frames(
                silence_frames,
                sync_context.current_stream_info.bytes_to_frames(frame_aligned_silence_bytes(
                    sync_context.current_stream_info, UNDERFLOW_SILENCE_KEEPALIVE_MS))));

        // Playtime estimate is advanced by transfer_audio() when the silence is actually sent
        sync_context.release_chunk = false;  // Keep decoded audio for after the silence

        SS_LOGV(TAG,
                "Hard sync: filling %" PRIu32 " frames with silence for %" PRId64 "us future error",
                silence_frames, raw_error);
    } else if (raw_error < -active_threshold) {
        // Chunk should have started playing already - drop only the late prefix from the front of
        // the buffer and play the remainder. Usually the chunk is a few milliseconds late and
        // nothing was inserted ahead of it; after an underrun, silence has already filled the gap
        // (one audible discontinuity). Either way a partial drop keeps the disturbance smaller
        // than discarding the whole chunk would. Any sub-threshold residual is left for the next
        // chunk's soft sync to absorb.
        sync_context.hard_syncing = true;

        uint32_t late_frames = static_cast<uint32_t>(
            (static_cast<uint64_t>(-raw_error) *
             static_cast<uint64_t>(sync_context.current_stream_info.get_sample_rate())) /
            static_cast<uint64_t>(US_PER_SECOND));
        size_t late_bytes = sync_context.current_stream_info.frames_to_bytes(late_frames);
        size_t actual_drop = std::min(late_bytes, sync_context.decode_buffer.available());
        sync_context.decode_buffer.decrease_buffer_length(actual_drop);
        uint32_t dropped_frames = sync_context.current_stream_info.bytes_to_frames(actual_drop);
        sync_context.decoded_timestamp +=
            sync_context.current_stream_info.frames_to_microseconds(dropped_frames);

        SS_LOGV(TAG,
                "Hard sync: dropping %" PRIu32 " frames from start of chunk, %" PRId64 "us behind",
                dropped_frames, -raw_error);

        if (sync_context.decode_buffer.available() == 0) {
            // All of it was late; what is left of the chunk is judged piece by piece
            return SyncTaskState::LOAD_CHUNK;
        }
        sync_context.release_chunk = true;
    } else {
        // Within tolerance - exit hard sync mode and correct the rest gradually
        sync_context.hard_syncing = false;

        // First in-tolerance alignment completes alignment and ends a loss of sync.
        sync_context.aligning = false;
        if (sync_context.sync_lost) {
            sync_context.sync_lost = false;
            SS_LOGI(TAG, "Regained sync");
        }

        sync_context.correction.judge(
            raw_error,
            sync_context.sink_clock.drift_ppm() + this->player_impl_->client->server_drift_ppm(),
            sync_context.current_stream_info.get_sample_rate());
        correct_piece(sync_context);
        sync_context.release_chunk = true;
    }
    return SyncTaskState::TRANSFER_AUDIO;
}

SyncTaskState SyncTask::handle_transfer_audio(SyncContext& sync_context) {
    if (!this->transfer_audio(sync_context)) {
        return SyncTaskState::TRANSFER_AUDIO;  // Not done transferring yet
    }
    if (sync_context.decode_buffer.available() > 0) {
        // Decoded audio still waiting (was held back while silence was sent) - re-sync it
        return SyncTaskState::SYNCHRONIZE_AUDIO;
    }
    return SyncTaskState::LOAD_CHUNK;
}

void SyncTask::track_sent_audio(SyncContext& sync_context, size_t bytes_sent) {
    uint32_t frames_sent = sync_context.current_stream_info.bytes_to_frames(bytes_sent);
    sync_context.queued_audio.add(sync_context.current_stream_info.get_sample_rate(), frames_sent);
    sync_context.sink_clock.add_written(frames_sent,
                                        sync_context.current_stream_info.get_sample_rate());
    sync_context.new_audio_client_playtime +=
        sync_context.current_stream_info.frames_to_microseconds(frames_sent);
}

size_t SyncTask::write_to_sink(const SyncContext& sync_context, const uint8_t* data,
                               size_t length) {
    if (this->player_impl_->listener == nullptr) {
        return 0;
    }
    // Every byte handed here is in current_stream_info (see decode_chunk()).
    return this->player_impl_->listener->on_audio_output(
        std::span<const uint8_t>(data, length), audio_format_of(sync_context.current_stream_info),
        AUDIO_WRITE_TIMEOUT_MS);
}

int64_t SyncTask::starved_playtime_floor(int64_t playtime_us, int64_t now_us) {
    if (playtime_us < now_us - HARD_SYNC_THRESHOLD_US) {
        return now_us;
    }
    return playtime_us;
}

bool SyncTask::chunk_is_unplayably_late(int64_t client_timestamp, int64_t expected_duration_us,
                                        int64_t playtime_us) {
    const int64_t duration_us = expected_duration_us > 0
                                    ? expected_duration_us
                                    : static_cast<int64_t>(MAX_AUDIO_CHUNK_MS) * US_PER_MS;
    // A shorter chunk may still be soft-synced.
    return client_timestamp + std::max(duration_us, HARD_SYNC_STEADY_THRESHOLD_US) < playtime_us;
}

void SyncTask::send_pending_silence(SyncContext& sync_context) {
    if (sync_context.silence_remaining == 0) {
        return;
    }

    size_t chunk = std::min<size_t>(sync_context.silence_remaining, sizeof(silence_scratch));
    // Push whole frames only: the scratch size is not necessarily a multiple of bytes_per_frame
    // (e.g. 24-bit stereo), and unaligned writes would mis-account playtime in track_sent_audio()
    // and can violate frame-alignment expectations of some sinks. silence_remaining is itself
    // frame-aligned, so the final chunk stays whole.
    if (sync_context.bytes_per_frame > 0) {
        chunk -= chunk % sync_context.bytes_per_frame;
        if (chunk == 0) {
            chunk = std::min<size_t>(sync_context.silence_remaining, sync_context.bytes_per_frame);
        }
    }
    const size_t bytes_written = this->write_to_sink(sync_context, silence_scratch, chunk);
    this->track_sent_audio(sync_context, bytes_written);
    sync_context.silence_remaining -= bytes_written;
    if (bytes_written == 0) {
        platform_sleep_blocking_us(EMPTY_WRITE_BACKOFF_US);
    }

    if ((bytes_written > 0) && sync_context.initial_decode) {
        // Sent priming zeros - delay slightly to give the audio stack time to start consuming
        std::this_thread::sleep_for(std::chrono::milliseconds(
            std::max<uint32_t>(INITIAL_SYNC_SETTLE_MIN_MS,
                               sync_context.current_stream_info.bytes_to_ms(bytes_written) / 2)));
    }
}

void SyncTask::fill_underflow_silence(SyncContext& sync_context) {
    // Bridge a startup/post-seek underflow: keep the sink fed with silence until the next chunk
    // arrives instead of spinning and draining the DAC. Feeding silence advances
    // new_audio_client_playtime, so handle_synchronize_audio() re-aligns the next chunk against it
    // once one arrives.
    if (this->player_impl_->listener == nullptr) {
        return;
    }
    if (sync_context.silence_remaining == 0) {
        sync_context.silence_remaining = frame_aligned_silence_bytes(
            sync_context.current_stream_info, UNDERFLOW_SILENCE_KEEPALIVE_MS);
    }
    // Drain the window block by block; send_pending_silence() blocks on sink backpressure. The loop
    // re-checks between blocks, so it stops after the current write once a chunk lands or a
    // lifecycle command fires.
    while (
        (sync_context.silence_remaining > 0) && this->inbound_.items().is_empty() &&
        !(this->event_flags_.get() & (COMMAND_STOP | COMMAND_STREAM_END | COMMAND_STREAM_CLEAR))) {
        this->send_pending_silence(sync_context);
    }
}

bool SyncTask::transfer_audio(SyncContext& sync_context) {
    // Pending silence (priming or hard-sync gap fill) goes out before the decoded chunk
    this->send_pending_silence(sync_context);

    if (sync_context.silence_remaining == 0 && sync_context.release_chunk &&
        sync_context.decode_buffer.available() > 0) {
        // The pairing out-channel hold discards the audio scheduled while it lasts (pairing.md
        // "Entering and leaving pairing"). Zeroed where it is written rather than dropped, so the
        // sink still receives every frame and playback resumes in sync when the hold ends.
        if (this->player_impl_->client->is_output_held()) {
            std::memset(sync_context.decode_buffer.get_buffer_start(), 0,
                        sync_context.decode_buffer.available());
        }
        const size_t decode_bytes_written =
            this->write_to_sink(sync_context, sync_context.decode_buffer.get_buffer_start(),
                                sync_context.decode_buffer.available());
        sync_context.decode_buffer.decrease_buffer_length(decode_bytes_written);
        this->track_sent_audio(sync_context, decode_bytes_written);
        if (decode_bytes_written == 0) {
            platform_sleep_blocking_us(EMPTY_WRITE_BACKOFF_US);
        }
    }

    // Keep transferring if there's still data to send
    if (sync_context.silence_remaining > 0) {
        return false;
    }
    if (sync_context.release_chunk && sync_context.decode_buffer.available() > 0) {
        return false;
    }

    return true;
}

bool SyncTask::load_next_chunk(SyncContext& sync_context) {
    if (sync_context.encoded_item == nullptr) {
        void* item = this->take_item(ENCODED_CHUNK_RECEIVE_TIMEOUT_MS);
        if (item == nullptr) {
            // No chunk available to process
            return false;
        }
        const ChunkType type = chunk_type(item);
        if (type != CHUNK_TYPE_ENCODED_AUDIO && type != CHUNK_TYPE_STREAM_CLEAR_MARKER &&
            !count_after<uint16_t>(sync_context.active_ordinal,
                                   this->ended_ordinal_.load(std::memory_order_acquire))) {
            // A codec header taken after a stream/end of the active stream, before the inner loop
            // saw COMMAND_STREAM_END: it belongs to a later stream, so IDLE starts from it.
            sync_context.next_header = item;
            return false;
        }
        sync_context.encoded_item = item;
    }

    return true;
}

void SyncTask::correct_piece(SyncContext& sync_context) {
    const AudioStreamInfo& info = sync_context.current_stream_info;
    const uint32_t frames = info.bytes_to_frames(sync_context.decode_buffer.available());
    sync_context.undisturbed_us += info.frames_to_microseconds(frames);
    const int32_t due = sync_context.correction.advance(frames, info.get_sample_rate());
    if (due != 0) {
        sync_context.correction.applied(adjust_length(sync_context, due));
    }
}

int32_t SyncTask::adjust_length(SyncContext& sync_context, int32_t frames) {
    TransferBuffer& buffer = sync_context.decode_buffer;
    const size_t frame_bytes = sync_context.bytes_per_frame;
    const size_t total = buffer.available() / frame_bytes;
    if (total == 0) {
        return 0;
    }
    const bool insert = frames > 0;
    // The first and last frames stay, and each fade needs a frame besides.
    size_t count = std::min<size_t>(std::abs(frames), (total - 1) / 2);
    if (insert) {
        count = std::min(count, buffer.free() / frame_bytes);
    }
    if (count == 0) {
        return 0;
    }

    const size_t out_frames = insert ? total + count : total - count;
    // Fades gone through per output frame. Rounded up, so the last frame ends the last fade.
    const uint64_t step =
        ((static_cast<uint64_t>(count) << FADE_POSITION_BITS) + out_frames - 2) / (out_frames - 1);
    uint8_t* start = buffer.get_buffer_start();
    const FadeRun run{.count = count, .out_frames = out_frames, .step = step, .insert = insert};
    const size_t channels = sync_context.current_stream_info.get_channels();
    switch (frame_bytes / channels) {
        case 1:
            fade_frames<1>(start, channels, run);
            break;
        case 2:
            fade_frames<2>(start, channels, run);
            break;
        case 3:
            fade_frames<3>(start, channels, run);
            break;
        default:
            fade_frames<4>(start, channels, run);
            break;
    }
    if (insert) {
        buffer.increase_buffer_length(count * frame_bytes);
        return static_cast<int32_t>(count);
    }
    buffer.decrease_buffer_length(count * frame_bytes);
    return -static_cast<int32_t>(count);
}

DecodeResult SyncTask::decode_chunk(SyncContext& sync_context) {
    if (sync_context.encoded_item != nullptr &&
        chunk_type(sync_context.encoded_item) == CHUNK_TYPE_STREAM_CLEAR_MARKER) {
        // Reached the stream/clear marker before the inner loop noticed COMMAND_STREAM_CLEAR
        // (the marker was at the front of an otherwise-empty list). Apply the clear here.
        this->inbound_.return_item(sync_context.encoded_item);
        sync_context.encoded_item = nullptr;
        this->apply_stream_clear(sync_context);
        return DecodeResult::SKIPPED;
    }

    if (chunk_type(sync_context.encoded_item) != CHUNK_TYPE_ENCODED_AUDIO) {
        // New codec header (the stream/clear marker was already handled above)
        sync_context.decoder->reset_decoders();
        AudioStreamInfo decoded_stream_info;
        if (!sync_context.decoder->process_header(
                encoded_data(sync_context.encoded_item), encoded_size(sync_context.encoded_item),
                chunk_type(sync_context.encoded_item), &decoded_stream_info)) {
            SS_LOGE(TAG, "Failed to process audio codec header");
        } else {
            SS_LOGI(TAG,
                    "Processed new codec header: %s, %" PRIu32 " Hz, %" PRIu8 " ch, %" PRIu8 "-bit",
                    to_cstr(sync_context.decoder->get_current_codec()),
                    decoded_stream_info.get_sample_rate(), decoded_stream_info.get_channels(),
                    decoded_stream_info.get_bits_per_sample());
            // Update stream info from the codec header (authoritative source of stream parameters)
            if (decoded_stream_info != sync_context.current_stream_info) {
                sync_context.current_stream_info = decoded_stream_info;
                sync_context.bytes_per_frame = sync_context.current_stream_info.frames_to_bytes(1);
                // Pending silence is counted in the previous format's bytes, which need not be
                // whole frames of this one; the next chunk's sync measures any gap anew.
                sync_context.silence_remaining = 0;
            }
        }
    } else if (sync_context.decoder->get_current_codec() != SendspinCodecFormat::UNSUPPORTED) {
        // The filter may have changed since handle_load_chunk(); see docs/internals.md, "Time
        // Filter Slot".
        const uint16_t output_delay_ms = this->player_impl_->get_effective_output_delay_ms();
        if (output_delay_ms != sync_context.output_delay_ms) {
            sync_context.output_delay_ms = output_delay_ms;
            sync_context.undisturbed_us = 0;
        }
        int64_t client_timestamp = this->player_impl_->client->get_client_time(
                                       server_timestamp(sync_context.encoded_item)) -
                                   static_cast<int64_t>(output_delay_ms) * US_PER_MS -
                                   this->player_impl_->config.fixed_delay_us;

        if (chunk_is_unplayably_late(client_timestamp, sync_context.last_chunk_duration_us,
                                     sync_context.new_audio_client_playtime)) {
            this->inbound_.return_item(sync_context.encoded_item);
            sync_context.encoded_item = nullptr;
            sync_context.undisturbed_us = 0;
            return DecodeResult::SKIPPED;
        }

        // Read first: decode_piece() returns the item of a chunk that is one piece.
        const int64_t chunk_server_timestamp = server_timestamp(sync_context.encoded_item);
        sync_context.chunk_client_timestamp = client_timestamp;
        sync_context.chunk_input_used = 0;
        sync_context.chunk_frames_decoded = 0;
        sync_context.release_chunk = false;
        // The quota covers chunks waiting to decode. The server may refill the whole advertised
        // buffer at a seek or a stream/end, before this task lets go of the chunk in hand.
        this->inbound_.release_charge(sync_context.encoded_item);
        const DecodeResult decoded = this->decode_piece(sync_context);
        if (decoded != DecodeResult::SUCCESS) {
            return decoded;
        }
        sync_context.decoded_server_timestamp = chunk_server_timestamp;
        if (chunk_server_timestamp >= sync_context.pending_cut_us) {
            // roles/player/v1.md "stream/clear player": the first chunk from a cut on may overlap
            // audio the sink already holds, which is dropped rather than soft-synced, so it is
            // aligned against the settle threshold.
            sync_context.hard_syncing = true;
            sync_context.pending_cut_us = INT64_MAX;
        }
        return DecodeResult::SUCCESS;
    }

    // Return the encoded item to the ring
    this->inbound_.return_item(sync_context.encoded_item);
    sync_context.encoded_item = nullptr;

    return DecodeResult::SUCCESS;
}

DecodeResult SyncTask::decode_piece(SyncContext& sync_context) {
    // Straight from the ring storage the chunk was received and decrypted into.
    const size_t size = encoded_size(sync_context.encoded_item);
    size_t consumed = 0;
    size_t decoded_size = 0;
    // With the whole buffer free, a call that decodes nothing would repeat forever.
    if (!sync_context.decoder->decode_audio_chunk(
            encoded_data(sync_context.encoded_item) + sync_context.chunk_input_used,
            size - sync_context.chunk_input_used, sync_context.decode_buffer.get_buffer_end(),
            DECODE_BUFFER_BYTES, &consumed, &decoded_size) ||
        decoded_size == 0) {
        SS_LOGE(TAG, "Failed to decode audio chunk");
        this->inbound_.return_item(sync_context.encoded_item);
        sync_context.encoded_item = nullptr;
        sync_context.undisturbed_us = 0;
        return DecodeResult::FAILED;
    }

    const AudioStreamInfo& stream_info = sync_context.current_stream_info;
    sync_context.decoded_timestamp =
        sync_context.chunk_client_timestamp +
        stream_info.frames_to_microseconds(sync_context.chunk_frames_decoded);
    sync_context.decode_buffer.increase_buffer_length(decoded_size);
    sync_context.chunk_input_used += consumed;
    sync_context.chunk_frames_decoded += stream_info.bytes_to_frames(decoded_size);

    if (sync_context.chunk_input_used == size && !sync_context.decoder->has_pending_output()) {
        // Only a chunk decoded to its end predicts the next one's length.
        sync_context.last_chunk_duration_us =
            stream_info.frames_to_microseconds(sync_context.chunk_frames_decoded);
        this->inbound_.return_item(sync_context.encoded_item);
        sync_context.encoded_item = nullptr;
    }
    return DecodeResult::SUCCESS;
}

bool SyncTask::holds_partial_chunk(const SyncContext& sync_context) {
    return sync_context.encoded_item != nullptr &&
           chunk_type(sync_context.encoded_item) == CHUNK_TYPE_ENCODED_AUDIO;
}

void SyncTask::drop_chunk(SyncContext& sync_context) {
    sync_context.decode_buffer.decrease_buffer_length(sync_context.decode_buffer.available());
    if (!holds_partial_chunk(sync_context)) {
        return;
    }
    sync_context.decoder->discard_chunk(sync_context.decode_buffer.get_buffer_end(),
                                        DECODE_BUFFER_BYTES);
    this->inbound_.return_item(sync_context.encoded_item);
    sync_context.encoded_item = nullptr;
}

bool SyncTask::wait_for_codec_header(SyncContext& sync_context) {
    // Waits for a codec header on the item list, discarding stale audio chunks.

    // The next stream's codec header, taken while the stream before it was still active
    // (load_next_chunk()). Its stream may have ended since.
    if (sync_context.next_header != nullptr) {
        void* item = sync_context.next_header;
        sync_context.next_header = nullptr;
        if (this->is_pending_header(item)) {
            sync_context.encoded_item = item;
            return true;
        }
        this->inbound_.return_item(item);
    }

    while (!(this->event_flags_.get() & LEAVE_BITS)) {
        // A COMMAND_START with no codec header pending is the main loop acknowledging a stream
        // this task already left (a stream/start and stream/end drained in one tick, whose
        // header this task took and returned on the end). The header always precedes its
        // acknowledgement on the list, so one non-blocking take settles it: nothing left means
        // the acknowledgement is stale, and returning to idle clears it and notes the idle state
        // the main loop's held STREAM_END waits for.
        const bool start_pending = (this->event_flags_.get() & COMMAND_START) != 0;
        void* item = this->take_item(start_pending ? 0 : INBOUND_CONSUMER_FALLBACK_WAKE_MS);
        if (item == nullptr) {
            if (start_pending) {
                return false;
            }
            continue;  // Woken or timed out; check flags and try again
        }
        if (this->is_pending_header(item)) {
            sync_context.encoded_item = item;
            return true;
        }
        // Stale audio data, a leftover stream/clear marker, or the codec header of a stream that
        // ended before this task took it: discard it
        this->inbound_.return_item(item);
    }
    return false;
}

bool SyncTask::wait_for_start_acknowledgement(SyncContext& sync_context) {
    while (true) {
        const uint32_t flags = this->event_flags_.get();
        if ((flags & (EventGroupBits::COMMAND_STOP | EventGroupBits::COMMAND_STREAM_END)) != 0) {
            return false;
        }
        if ((flags & EventGroupBits::COMMAND_STREAM_CLEAR) != 0) {
            // A seek before playback began: the stream stays, its audio up to the marker goes.
            this->discard_to_clear_marker(sync_context);
            if (sync_context.encoded_item == nullptr) {
                return false;  // A stream/end landed first and ended the held header's stream
            }
        }
        const uint16_t header_ordinal = inbound_item_header(sync_context.encoded_item)->serial;
        // Clear the wake before reading the ordinal (see signal_stream_start()). Whether one
        // arrived is read from the bits the clear took, not `flags`: one landing after that read
        // still owes its idle note.
        const uint32_t woken = this->event_flags_.clear(EventGroupBits::COMMAND_START);
        const uint16_t started = this->started_ordinal_.load(std::memory_order_acquire);
        // Reached: this stream's start, or a later one acknowledged behind it (a stream/start
        // that changed the format before playback began, whose header the active stream
        // processes in turn).
        if (!count_after<uint16_t>(header_ordinal, started)) {
            return true;
        }
        if ((woken & EventGroupBits::COMMAND_START) != 0) {
            // The start of a stream this task already left (its stream/end overtook its
            // acknowledgement). The main loop holds that stream's STREAM_END until this task
            // reads idle, and this task never ran it, so note idle for it again.
            this->player_impl_->note_sync_idle();
        }
        this->event_flags_.wait(EventGroupBits::COMMAND_START | LEAVE_BITS, false, UINT32_MAX);
    }
}

void SyncTask::apply_stream_clear(SyncContext& sync_context) {
    // Drop any pending hard-sync gap-fill silence. Codec/decoder state, queued_audio and
    // new_audio_client_playtime are deliberately left intact: the audio already handed to the sink
    // keeps draining, and the next chunk's server timestamp lets the sync logic re-align on its
    // own. Force hard_syncing on so that re-alignment uses the tight settle threshold (the
    // post-seek timestamp jump would trigger it anyway, but this is explicit). initial_decode is
    // left as-is: if priming has not finished the caller resumes it via the INITIAL_SYNC state; if
    // it has, we must not re-prime an already-running sink.
    sync_context.silence_remaining = 0;
    sync_context.release_chunk = false;
    sync_context.hard_syncing = true;
    sync_context.pending_cut_us = INT64_MAX;
    // Post-seek re-alignment hard syncs are expected, not a loss of sync. Leave sync_lost as-is
    // so a pre-seek loss of sync still logs its recovery once we re-align.
    sync_context.aligning = true;
    sync_context.undisturbed_us = 0;
    this->event_flags_.clear(EventGroupBits::COMMAND_STREAM_CLEAR);
}

void SyncTask::apply_stream_cut(SyncContext& sync_context, SyncTaskState& sync_state) {
    // Cleared before the cut is read: a cut made after the read sets the flag again.
    this->event_flags_.clear(EventGroupBits::COMMAND_STREAM_CUT);
    // The earliest cut not yet reached: the first chunk at or after it is the replacement's first.
    const int64_t cut = std::min(sync_context.pending_cut_us, this->inbound_.items().last_cut());
    sync_context.pending_cut_us = cut;
    if (sync_context.decode_buffer.available() == 0 && !holds_partial_chunk(sync_context)) {
        return;
    }
    if (sync_context.decoded_server_timestamp < this->inbound_.items().cut_since_take()) {
        if (sync_context.decoded_server_timestamp >= cut) {
            // Taken after the cut, so it is the replacement's first chunk; decode_chunk() ran
            // before the cut was noted, so it is marked here while its sync is still ahead.
            if (sync_state == SyncTaskState::SYNCHRONIZE_AUDIO) {
                sync_context.hard_syncing = true;
            }
            sync_context.pending_cut_us = INT64_MAX;
        }
        return;
    }
    // roles/player/v1.md "stream/clear player": the chunk was listed before the clear and starts
    // at or after its from_timestamp. What of it the sink already took still plays, and the next
    // chunk's sync drops the start of the replacement up to where that ends.
    this->drop_chunk(sync_context);
    sync_context.silence_remaining = 0;
    sync_context.release_chunk = false;
    sync_state = SyncTaskState::LOAD_CHUNK;
}

void SyncTask::discard_to_clear_marker(SyncContext& sync_context) {
    // A stream/clear arrived: discard the audio queued up to the marker the protocol task appends
    // right after signaling. The newest pending codec header on the way is kept in encoded_item,
    // as the audio after the marker needs it: the header WAIT FOR CLIENT ACK holds, or one queued
    // ahead of the marker.
    this->drop_chunk(sync_context);
    void* header = nullptr;
    void* item =
        sync_context.encoded_item != nullptr ? sync_context.encoded_item : this->take_item(0);
    sync_context.encoded_item = nullptr;
    while (item != nullptr) {
        const ChunkType type = chunk_type(item);
        if (this->is_pending_header(item)) {
            if (header != nullptr) {
                this->inbound_.return_item(header);
            }
            header = item;
        } else {
            this->inbound_.return_item(item);
        }
        if (type == CHUNK_TYPE_STREAM_CLEAR_MARKER || (this->event_flags_.get() & COMMAND_STOP)) {
            break;
        }
        item = this->take_item(0);
    }
    sync_context.encoded_item = header;
    this->apply_stream_clear(sync_context);
}

void SyncTask::release_held_item(SyncContext& sync_context) {
    void* item = std::exchange(sync_context.encoded_item, nullptr);
    if (item == nullptr) {
        return;
    }
    // A header still pending once the stream it was held for ended belongs to a later stream.
    if (sync_context.next_header == nullptr && this->is_pending_header(item)) {
        sync_context.next_header = item;
    } else {
        this->inbound_.return_item(item);
    }
}

void SyncTask::reset_context(SyncContext& sync_context) {
    // Reset SyncContext between streams without deallocating buffers. The chunk_* fields are set
    // as each chunk is loaded.
    sync_context.encoded_item = nullptr;
    sync_context.decoded_timestamp = 0;
    sync_context.decoded_server_timestamp = 0;
    sync_context.pending_cut_us = INT64_MAX;
    sync_context.new_audio_client_playtime = 0;
    sync_context.sink_clock.restart(0);
    sync_context.correction.reset();
    sync_context.undisturbed_us = 0;
    sync_context.last_chunk_duration_us = 0;
    sync_context.queued_audio.clear();
    sync_context.current_stream_info = AudioStreamInfo{};
    sync_context.bytes_per_frame = sync_context.current_stream_info.frames_to_bytes(1);
    sync_context.release_chunk = false;
    sync_context.initial_decode = true;
    sync_context.hard_syncing = true;
    sync_context.aligning = true;
    sync_context.sync_lost = false;
    sync_context.silence_remaining = 0;

    // Empty the decode buffer without deallocating
    sync_context.decode_buffer.decrease_buffer_length(sync_context.decode_buffer.available());
    if (sync_context.decoder) {
        sync_context.decoder->reset_decoders();
    }
}

void SyncTask::process_playback_progress(SyncContext& sync_context) {
    PlaybackProgress playback_progress{};
    if (this->playback_progress_slot_.take(playback_progress)) {
        uint32_t frames_played = playback_progress.frames_played;

        if (sync_context.initial_decode && frames_played) {
            // First audio reached the sink. Queue the extra startup silence (replacing any unsent
            // priming silence) for decode-pipeline slack before the sink drains;
            // handle_initial_sync() drains it before the first real chunk.
            sync_context.initial_decode = false;
            sync_context.silence_remaining =
                frame_aligned_silence_bytes(sync_context.current_stream_info,
                                            this->player_impl_->config.extra_startup_silence_ms);
        }

        const uint32_t queued_frames = sync_context.queued_audio.frames();
        if (!sync_context.queued_audio.remove(frames_played)) {
            SS_LOGW(TAG,
                    "Buffered frames underflow: played %" PRIu32 " but only %" PRIu32 " buffered",
                    frames_played, queued_frames);
        }

        if (sync_context.sink_clock.report(playback_progress.finish_timestamp,
                                           sync_context.queued_audio.duration_us())) {
            sync_context.undisturbed_us = 0;
        }
        sync_context.new_audio_client_playtime = sync_context.sink_clock.playtime_us();
    }
}

// ============================================================================
// Lifecycle
// ============================================================================

void SyncTask::stop() {
    if (!this->sync_thread_.joinable()) {
        return;
    }

    // Set the flag before waking: the thread re-checks its command flags after every
    // take return, so this ordering guarantees it observes the stop no matter which
    // wait it was parked in (event flags or item list take).
    this->event_flags_.set(EventGroupBits::COMMAND_STOP);
    this->inbound_.items().wake_receiver();
    this->sync_thread_.join();

    // A stop mid-stream leaves TASK_RUNNING set (only the idle transition clears it). The player's
    // sync-idle gate reads is_running() to decide when a STREAM_END may fire, so a stopped task
    // must read as idle or the stop-time on_stream_end() would wait for a thread that is gone.
    this->event_flags_.clear(EventGroupBits::TASK_RUNNING);

    this->inbound_.unbind();
}

// ============================================================================
// Sync task thread
// ============================================================================

void SyncTask::thread_entry(void* params) {
    SyncTask* this_task = static_cast<SyncTask*>(params);

    // One SyncContext on the task stack and one decode buffer, both kept across streams.
    SyncContext sync_context;
    if (!sync_context.decode_buffer.allocate(
            DECODE_BUFFER_CAPACITY, this_task->player_impl_->config.decode_buffer_location)) {
        SS_LOGE(TAG, "Failed to allocate the decode buffer");
        this_task->event_flags_.set(EventGroupBits::TASK_STOPPED);
        return;
    }
    sync_context.bytes_per_frame = sync_context.current_stream_info.frames_to_bytes(1);
    sync_context.decoder = std::make_unique<SendspinDecoder>();

    // === OUTER LOOP: persists for one started session, until stop() ===
    while (!(this_task->event_flags_.get() & COMMAND_STOP)) {
        // --- IDLE STATE ---
        constexpr uint32_t STREAM_BITS =
            EventGroupBits::TASK_RUNNING | EventGroupBits::COMMAND_STREAM_END |
            EventGroupBits::COMMAND_STREAM_CLEAR | EventGroupBits::COMMAND_START;
        const bool left_stream = (this_task->event_flags_.get() & STREAM_BITS) != 0;
        // A cut the stream left unapplied belongs to it, not to the next one.
        this_task->event_flags_.clear(STREAM_BITS | EventGroupBits::COMMAND_STREAM_CUT);
        this_task->event_flags_.set(EventGroupBits::TASK_IDLE);
        // After TASK_RUNNING is cleared: the main loop holds a STREAM_END until is_running() reads
        // false and re-examines it when this note arrives (PlayerRole::Impl::drain_events()). Only
        // when a stream was running or being started, so an idle wake costs the main loop nothing.
        if (left_stream) {
            this_task->player_impl_->note_sync_idle();
        }

        this_task->reset_context(sync_context);
        this_task->playback_progress_slot_.reset();

        // Wait for a codec header to arrive on the item list (yields CPU with long timeout)
        bool got_header = this_task->wait_for_codec_header(sync_context);

        if (this_task->event_flags_.get() & COMMAND_STOP) {
            break;
        }

        if (!got_header) {
            // Woke due to STREAM_END, STREAM_CLEAR or a stale START during idle.
            // Only drain audio on STREAM_CLEAR; codec headers are preserved.
            if (this_task->event_flags_.get() & COMMAND_STREAM_CLEAR) {
                this_task->discard_to_clear_marker(sync_context);
                // If the drain found a codec header, treat it as if we got one
                got_header = (sync_context.encoded_item != nullptr);
            }
            if (!got_header) {
                continue;
            }
        }

        // --- WAIT FOR CLIENT TO ACKNOWLEDGE START ---
        // The sync task has a codec header and is ready to decode, but must wait for
        // the client's main loop to process any pending stream lifecycle callbacks
        // (end/clear -> start) and acknowledge this header's stream before proceeding. This
        // prevents the task from racing through idle so fast that the client never observes the
        // idle transition, and from starting a stream under an earlier stream's start.
        if (!this_task->wait_for_start_acknowledgement(sync_context)) {
            if (this_task->event_flags_.get() & COMMAND_STOP) {
                break;
            }
            // A stream/end arrived while waiting; loop back to idle to process it
            this_task->release_held_item(sync_context);
            continue;
        }

        // --- ACTIVE STATE ---
        this_task->event_flags_.clear(EventGroupBits::TASK_IDLE | EventGroupBits::COMMAND_START);
        sync_context.active_ordinal = inbound_item_header(sync_context.encoded_item)->serial;

        // Drain any stale playback progress from the previous stream's I2S callbacks
        // before setting TASK_RUNNING. The I2S hardware may still be draining its DMA
        // buffer from the old stream, and those callbacks would corrupt the new stream's
        // queued_audio tracking.
        this_task->playback_progress_slot_.reset();

        this_task->event_flags_.set(EventGroupBits::TASK_RUNNING);

        // Decode the initial codec header
        (void)this_task->decode_chunk(sync_context);

        SyncTaskState sync_state = SyncTaskState::INITIAL_SYNC;

        // === INNER LOOP: state machine for active stream ===
        while (true) {
            uint32_t flags = this_task->event_flags_.get();
            if ((flags & (COMMAND_STOP | COMMAND_STREAM_END)) != 0 ||
                sync_context.next_header != nullptr) {
                break;
            }
            if (flags & COMMAND_STREAM_CLEAR) {
                // Seek within the current stream: discard buffered audio up to the marker, keep the
                // codec/decoder and playtime accounting, and continue decoding the new audio.
                // Re-enter at INITIAL_SYNC: if priming had not finished it resumes there; otherwise
                // handle_initial_sync() falls straight through to LOAD_CHUNK on the next tick.
                this_task->discard_to_clear_marker(sync_context);
                sync_state = SyncTaskState::INITIAL_SYNC;
                continue;
            }
            if (flags & COMMAND_STREAM_CUT) {
                this_task->apply_stream_cut(sync_context, sync_state);
            }

            this_task->process_playback_progress(sync_context);

            switch (sync_state) {
                case SyncTaskState::INITIAL_SYNC:
                    sync_state = this_task->handle_initial_sync(sync_context);
                    break;
                case SyncTaskState::LOAD_CHUNK:
                    sync_state = this_task->handle_load_chunk(sync_context);
                    break;
                case SyncTaskState::SYNCHRONIZE_AUDIO:
                    sync_state = this_task->handle_synchronize_audio(sync_context);
                    break;
                case SyncTaskState::TRANSFER_AUDIO:
                    sync_state = this_task->handle_transfer_audio(sync_context);
                    break;
            }
        }

        // Release a borrowed item: reset_context() drops the pointer without returning it, and a
        // transport may be waiting on ring space behind it.
        this_task->release_held_item(sync_context);

        if (this_task->event_flags_.get() & COMMAND_STOP) {
            break;
        }

        // Don't drain the item list here; the idle wait loop already discards
        // stale audio and stops at codec headers. Draining here would throw away
        // a codec header that arrived during a rapid seek (STREAM_END -> STREAM_START).
    }

    // The idle-state exits above break out while still holding the codec header they received;
    // hand it back so stop() leaves nothing borrowed.
    for (void** held : {&sync_context.encoded_item, &sync_context.next_header}) {
        if (*held != nullptr) {
            this_task->inbound_.return_item(*held);
            *held = nullptr;
        }
    }

    this_task->event_flags_.set(EventGroupBits::TASK_STOPPED);
}

}  // namespace sendspin
