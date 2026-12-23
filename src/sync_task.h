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

/// @file sync_task.h
/// @brief Background sync task that decodes encoded audio, synchronizes to server timestamps, and
/// writes PCM to the audio sink

#pragma once

#include "audio_stream_info.h"
#include "audio_types.h"
#include "decoder.h"
#include "inbound_ring.h"
#include "inline_vector.h"
#include "platform/event_flags.h"
#include "platform/shadow_slot.h"
#include "protocol_messages.h"
#include "sendspin/player_role.h"
#include "sink_clock.h"
#include "transfer_buffer.h"

#include <atomic>
#include <memory>
#include <thread>

namespace sendspin {

/// @brief Timing feedback from the audio output: frames played and the finish timestamp
struct PlaybackProgress {
    uint32_t frames_played;    // Number of audio frames played since last progress update
    int64_t finish_timestamp;  // The timestamp when the audio frames should finish playing
};

/// @brief The audio the sink accepted and has not yet reported played, kept as runs of one sample
/// rate in write order
///
/// Played frames are taken from the oldest run first, so after a stream/start that changes the
/// rate in place (roles/player/v1.md "stream/start"), the frames still queued at the old rate keep
/// their old duration.
class QueuedAudio {
public:
    /// @brief Appends `frames` written at `sample_rate`
    void add(uint32_t sample_rate, uint32_t frames);

    /// @brief Takes `frames` played from the oldest runs
    /// @return false when more were played than were queued; the queue is then empty.
    bool remove(uint32_t frames);

    /// @brief The frames queued, across every run
    uint32_t frames() const;

    /// @brief How long the queued frames play for, each run at its own rate
    int64_t duration_us() const;

    /// @brief Empties the queue
    void clear() {
        this->runs_.clear();
    }

protected:
    struct Run {
        uint32_t sample_rate{0};
        uint32_t frames{0};
    };

    /// A sink plays out one format before opening the next (integration guide, PlayerRoleListener),
    /// so it holds two runs while its reports for the older lag; two more cover updates in that
    /// lag. Past them add() folds the second oldest run into the next.
    static constexpr size_t MAX_RUNS = 4;
    static_assert(MAX_RUNS >= 3, "add() folds the second oldest run into the third");

    InlineVector<Run, MAX_RUNS> runs_;
};

/// @brief States of the sync task's inner decode/playback loop
enum class SyncTaskState : uint8_t {
    INITIAL_SYNC,       // Priming the audio pipeline with silence before playback
    LOAD_CHUNK,         // Decoding the next piece of a chunk, or loading the next one
    SYNCHRONIZE_AUDIO,  // Applying sync corrections (hard or soft) to align playback
    TRANSFER_AUDIO,     // Sending buffered PCM frames to the audio sink
};

/// @brief Result of decoding a piece of an encoded audio chunk
enum class DecodeResult : uint8_t {
    SUCCESS,  // Audio decoded successfully (or header processed)
    SKIPPED,  // Chunk skipped because it cannot be played in time
    FAILED,   // Decoder failed to decode the chunk
};

/// @brief Size of the decode buffer: the decoder's room for a piece of a chunk, and past it one
/// spare frame of the widest listed format (MAX_AUDIO_CHANNELS of 32 bits), or several of a
/// narrower one, for soft sync to insert
static constexpr size_t DECODE_BUFFER_CAPACITY =
    DECODE_BUFFER_BYTES + static_cast<size_t>(MAX_AUDIO_CHANNELS) * sizeof(int32_t);

/// @brief Working state shared across the sync task's inner decode/sync/transfer loop
struct SyncContext {
    // Struct fields
    AudioStreamInfo current_stream_info;  // Contains uint32_t and smaller members
    TransferBuffer decode_buffer;         // One piece of decoded audio on its way to the sink,
                                          // DECODE_BUFFER_CAPACITY bytes
    QueuedAudio queued_audio;             // Written to the sink, not yet reported played
    SinkClock sink_clock;  // Smooths the sink's reports; its drift is kept across streams

    // Pointer fields
    std::unique_ptr<SendspinDecoder> decoder;
    /// The inbound ring item being decoded: an audio chunk, decoded straight from the ring
    /// storage it was received and decrypted into, or a codec header or stream/clear marker the
    /// protocol task wrote. Returned to the ring once processed: a chunk that decodes to more
    /// than one piece stays here until its last (holds_partial_chunk()).
    void* encoded_item{nullptr};
    /// The next stream's codec header, taken while the stream a stream/end had already ended was
    /// still active; IDLE starts from it (load_next_chunk(), wait_for_codec_header()).
    void* next_header{nullptr};

    // 64-bit fields
    int64_t decoded_timestamp{0};  // Timestamp for decoded audio
    /// When the current chunk plays, on the client clock and less the output delays; converted
    /// once, so every piece keeps to one timeline
    int64_t chunk_client_timestamp{0};
    /// Server timestamp of the chunk the decoded audio came from, judged against a
    /// stream/clear's from_timestamp (apply_stream_cut())
    int64_t decoded_server_timestamp{0};
    /// The latest stream/clear's from_timestamp until the first chunk at or after it decodes,
    /// INT64_MAX otherwise (apply_stream_cut(), decode_chunk())
    int64_t pending_cut_us{INT64_MAX};
    /// When the next audio written plays (SinkClock::playtime_us())
    int64_t new_audio_client_playtime{0};
    double correction_ppm{0.0};     // Soft sync's rate for the current chunk (correction_ppm_for())
    double correction_frames{0.0};  // Part of a frame soft sync still owes, positive to insert
    /// How much audio the previous chunk of this stream decoded to, the predicted length of the
    /// next one; 0 until one has decoded.
    int64_t last_chunk_duration_us{0};

    // size_t fields
    size_t bytes_per_frame{0};
    size_t chunk_input_used{0};   // Encoded bytes of the current chunk already decoded
    size_t silence_remaining{0};  // Bytes of silence still to emit before the next/held chunk
                                  // (initial-sync priming or hard-sync gap fill)

    // 32-bit fields
    uint32_t chunk_frames_decoded{0};  // Frames the current chunk has decoded to so far

    // 16-bit fields
    uint16_t active_ordinal{0};  // Ordinal of the codec header the active stream started on

    // 8-bit fields
    bool hard_syncing{true};  // Starts true so initial sync uses tight settle threshold
    bool initial_decode{false};
    bool release_chunk{false};  // The chunk last loaded is synced: its audio may go to the sink,
                                // and its later pieces follow at its correction_ppm,
                                // until the sink runs dry
    bool aligning{true};  // True during initial-sync alignment (both priming phases) and post-seek
                          // re-alignment; cleared on first in-tolerance sync. Hard syncs while
                          // aligning are expected and are not a loss of sync.
    bool sync_lost{false};  // True between an unexpected hard sync and the next in-tolerance
                            // sync; edge-triggers the lost/regained log lines.
};

/// @brief Event flag bits used for sync task lifecycle and command signaling
enum EventGroupBits : uint16_t {
    COMMAND_STOP = (1 << 0),          // Signal task to stop
    COMMAND_STREAM_END = (1 << 1),    // Signal end of current stream
    COMMAND_STREAM_CLEAR = (1 << 2),  // Seek: discard buffered audio up to the clear marker
    COMMAND_START = (1 << 3),       // Wake: a stream start was acknowledged (see started_ordinal_)
    COMMAND_STREAM_CUT = (1 << 4),  // A stream/clear with from_timestamp (signal_stream_cut())
    TASK_RUNNING = (1 << 8),        // Task is actively processing a stream
    TASK_STOPPED = (1 << 10),       // Task thread has exited
    TASK_IDLE = (1 << 12),          // Task is idle, waiting for a new stream
};

/// @brief Self-contained sync task for Sendspin synchronized audio playback
///
/// Manages a persistent background thread that takes encoded audio from its item list (the
/// shared inbound ring items the protocol task appends to it, see InboundItemList), decodes each
/// chunk in place, synchronizes it to server timestamps, and writes PCM data via the player
/// listener. The thread starts once during initialization and idles between streams to avoid
/// thread create/destroy churn on embedded devices.
///
/// The task communicates with the caller via event flags (lifecycle/commands) and a
/// playback progress slot (timing feedback from the audio output).
class SyncTask {
public:
    SyncTask() = default;
    ~SyncTask();

    /// @brief Creates the event flags
    /// @param player_impl The owning PlayerRole::Impl, used for delay, listener, and state
    ///        updates.
    /// @return false on allocation failure.
    bool init(PlayerRole::Impl* player_impl);

    /// @brief Binds the item list to this run's inbound ring, then creates and starts the
    /// persistent sync background thread
    /// Call after init(), once per client start. The thread idles until a codec header arrives.
    /// @param ring The client's inbound ring for this run.
    /// @param task_stack_in_psram Whether to allocate the task stack in PSRAM (ESP-IDF only).
    /// @return false when the thread is already running, or the item list or the decode buffer
    /// cannot be created.
    bool start(InboundRing* ring, bool task_stack_in_psram, unsigned priority);

    /// @brief Signals the task to stop, joins the thread, and returns every item it held or had
    /// not taken to the ring. A later start() creates a fresh thread on the same (still
    /// initialized) flags. No-op when the thread is not running. Main-loop thread only: joins the
    /// sync thread.
    void stop();

    /// @brief Whether init() has been called successfully
    bool is_initialized() const {
        return this->event_flags_.is_created();
    }

    /// @brief The player's end of the inbound ring: the protocol task hands the thread encoded
    /// chunks, codec headers and markers through it, bound to the ring between start() and stop()
    InboundConsumer& inbound() {
        return this->inbound_;
    }

    /// @brief Whether the sync task is actively decoding and syncing a stream; false when idle
    /// (waiting for a stream) or stopped.
    bool is_running() const {
        // Guarded so callers may query before init(); reading uncreated event flags is a
        // null-handle crash on ESP
        if (!this->is_initialized()) {
            return false;
        }
        return (this->event_flags_.get() & EventGroupBits::TASK_RUNNING) != 0U;
    }

    /// @brief Signals the sync task to end the current stream. Non-blocking
    /// The task drains stale audio from its item list and returns to idle, and from then on
    /// discards a codec header numbered `ordinal` or earlier: those streams have ended.
    /// Protocol task, or the main loop once it is joined (the one writer of ended_ordinal_).
    /// @param ordinal The stream ordinal of the latest codec header the player handed over.
    void signal_stream_end(uint16_t ordinal);

    /// @brief Signals the sync task that a stream/clear (seek) occurred. Non-blocking
    /// The task discards buffered audio up to the CHUNK_TYPE_STREAM_CLEAR_MARKER that the caller
    /// must append immediately after this call, then keeps processing the same stream with its
    /// existing codec, decoder, and playtime accounting intact. It does not return to idle.
    /// Thread-safe: may be called from any context.
    void signal_stream_clear();

    /// @brief Signals the sync task that a stream/clear with from_timestamp discarded the listed
    /// audio from a cut on (InboundItemList::discard_from()). Non-blocking. The task drops the
    /// decoded chunk it holds if that chunk starts at or after the cut and keeps playing
    /// otherwise. Protocol task.
    void signal_stream_cut();

    /// @brief Acknowledges the start of stream `ordinal` once the main loop has fired its
    /// on_stream_start() (docs/internals.md, "Stream End and Start"). Main loop.
    /// @param ordinal The ordinal the STREAM_START event carried (InboxEvent::serial).
    void signal_stream_start(uint16_t ordinal);

    /// @brief The ChunkType of an item on the list (InboundItemHeader::type)
    static ChunkType chunk_type(void* item) {
        return static_cast<ChunkType>(inbound_item_header(item)->type);
    }

    /// @brief The encoded bytes an item carries: an audio chunk's frame or a codec header, read in
    /// place from the item
    static const uint8_t* encoded_data(void* item) {
        return inbound_item_data(item);
    }

    /// @brief Length of encoded_data()
    static size_t encoded_size(void* item) {
        return inbound_item_header(item)->data_len;
    }

    /// @brief An audio chunk's server timestamp: roles/player/v1.md "Audio Chunks (Binary)" bytes
    /// 1-8, big-endian, read from the plaintext where it arrived
    static int64_t server_timestamp(void* item);

    /// @brief Called by the audio output when it has played audio frames
    /// Thread-safe: may be called from any context.
    /// @param timestamp Client timestamp when the audio finished playing.
    void notify_audio_played(uint32_t frames, int64_t timestamp);

protected:
    /// @brief Entry point for the persistent sync background thread; `params` is the owning
    /// SyncTask.
    static void thread_entry(void* params);

    /// @brief Handles the INITIAL_SYNC state: feeds zeros to prime the audio pipeline
    SyncTaskState handle_initial_sync(SyncContext& sync_context);

    /// @brief Handles the LOAD_CHUNK state: decodes the next piece of the chunk partly decoded, or
    /// else loads the next encoded chunk and decodes its first
    SyncTaskState handle_load_chunk(SyncContext& sync_context);

    /// @brief Handles the SYNCHRONIZE_AUDIO state: applies sync corrections based on predicted
    /// error.
    SyncTaskState handle_synchronize_audio(SyncContext& sync_context);

    /// @brief Handles the TRANSFER_AUDIO state: sends buffered audio to the sink
    SyncTaskState handle_transfer_audio(SyncContext& sync_context);

    /// @brief Counts audio the sink took in queued_audio, sink_clock and new_audio_client_playtime,
    /// which must always be updated together to keep the playtime estimate consistent.
    void track_sent_audio(SyncContext& sync_context, size_t bytes_sent);

    /// @brief Hands `length` bytes of PCM at `data` to the listener's on_audio_output() with their
    /// format, the stream info in `sync_context`
    /// @return The bytes the listener took.
    size_t write_to_sink(const SyncContext& sync_context, const uint8_t* data, size_t length);

    /// @brief The playtime estimate floored at `now_us` once it trails it by more than
    /// HARD_SYNC_THRESHOLD_US: every frame sent has played, so the sink starved, and the silence
    /// it played on its own went unreported. New audio starts no earlier than now.
    static int64_t starved_playtime_floor(int64_t playtime_us, int64_t now_us);

    /// @brief Whether a chunk is later than its own length, so every frame it decoded to would be
    /// dropped and the decode is wasted. Takes the length the chunk is expected to decode to,
    /// falling back to MAX_AUDIO_CHUNK_MS when the stream has none yet.
    static bool chunk_is_unplayably_late(int64_t client_timestamp, int64_t expected_duration_us,
                                         int64_t playtime_us);

    /// @brief Sends one chunk of pending silence (initial-sync priming or hard-sync gap fill) to
    /// the sink and updates the playtime estimate. No-op when no silence is pending.
    void send_pending_silence(SyncContext& sync_context);

    /// @brief Bridges an encoded-chunk underflow while aligning (startup/post-seek) by feeding the
    /// sink silence (up to UNDERFLOW_SILENCE_KEEPALIVE_MS) instead of letting the DAC run dry,
    /// stopping after the current silence write once a chunk lands or a lifecycle command fires.
    /// Only called while aligning; see handle_load_chunk().
    void fill_underflow_silence(SyncContext& sync_context);

    /// @brief Transfers pending silence (if any) then the decoded chunk to the sink
    /// Returns true when all data has been sent, false if more transfers are needed.
    bool transfer_audio(SyncContext& sync_context);

    /// @brief Loads the next encoded chunk from the item list
    /// Returns true if a chunk is available, false if none ready yet or the item taken was a
    /// later stream's codec header, kept in `sync_context.next_header`.
    bool load_next_chunk(SyncContext& sync_context);

    /// @brief Takes the next item of the player's current teardown generation
    /// (InboundConsumer::take()). Sync thread.
    void* take_item(uint32_t timeout_ms);

    /// @brief The rate soft sync corrects at: the drift's opposite, plus what closes `error_us`
    /// beyond about a frame in a few CORRECTION_TIME_S
    /// @param error_us When a chunk is due, less when it would play.
    /// @param drift_ppm How fast the sink falls behind the server: SinkClock::drift_ppm() plus
    ///        SendspinClient::server_drift_ppm().
    /// @param sample_rate The stream's, for the duration of a frame.
    /// @return Frames to insert per million, negative to drop, within MAX_CORRECTION_PPM.
    static double correction_ppm_for(int64_t error_us, double drift_ppm, uint32_t sample_rate);

    /// @brief Corrects the decoded piece at the chunk's `correction_ppm`, in whole frames; the rest
    /// stays in `correction_frames` for the next piece
    static void correct_piece(SyncContext& sync_context);

    /// @brief Inserts (positive) or drops `frames` frames, spread evenly through the decoded audio.
    /// Each is blended with its neighbor: an inserted one is the average of the two around it, and
    /// a dropped one is averaged into the next.
    /// @return The frames inserted or dropped: fewer than asked when the audio is too short to
    ///         spread them, or the decode buffer has no room.
    static int32_t adjust_length(SyncContext& sync_context, int32_t frames);

    /// @brief Processes the item just loaded: a codec header, a stream/clear marker, or a chunk,
    /// whose first piece it decodes
    DecodeResult decode_chunk(SyncContext& sync_context);

    /// @brief Decodes the current chunk's next piece, as much as fits, into the empty decode
    /// buffer, and returns the chunk's item to the ring once none is left
    /// @return SUCCESS, or FAILED for a chunk that does not decode: its item is returned, and what
    ///         earlier pieces gave the sink stays played.
    DecodeResult decode_piece(SyncContext& sync_context);

    /// @brief Whether `encoded_item` is a chunk with more to decode. True only between pieces: a
    /// chunk is returned to the ring in the step that decodes its last one.
    static bool holds_partial_chunk(const SyncContext& sync_context);

    /// @brief Drops what is left of the current chunk: its decoded audio, and the part not yet
    /// decoded with its item
    void drop_chunk(SyncContext& sync_context);

    /// @brief Waits in IDLE for a pending codec header (is_pending_header()), starting from
    /// `sync_context.next_header` and discarding everything else
    /// @return true with the header in `sync_context.encoded_item`; false on COMMAND_STOP,
    ///         COMMAND_STREAM_END or COMMAND_STREAM_CLEAR, or a COMMAND_START with no header
    ///         pending.
    bool wait_for_codec_header(SyncContext& sync_context);

    /// @brief WAIT FOR CLIENT ACK (docs/playback-sync.md) on the header `encoded_item` holds;
    /// applies a stream/clear in place
    /// @return true once acknowledged; false on COMMAND_STOP or COMMAND_STREAM_END.
    bool wait_for_start_acknowledgement(SyncContext& sync_context);

    /// @brief Whether `item` is a codec header for a stream that has not ended: a header
    /// numbered no later than ended_ordinal_ belongs to a stream whose stream/end the task may
    /// already have consumed before taking the header.
    bool is_pending_header(void* item) const;

    /// @brief Handles a stream/clear (seek): drops the current chunk (drop_chunk()), discards
    /// queued chunks up to (and including) the CHUNK_TYPE_STREAM_CLEAR_MARKER, keeping the newest
    /// pending codec header in `encoded_item`, then applies apply_stream_clear()
    void discard_to_clear_marker(SyncContext& sync_context);

    /// @brief Drops pending silence (it carries the pre-seek timeline), forces hard_syncing on, and
    /// clears COMMAND_STREAM_CLEAR. Codec/decoder state, playtime accounting, and initial_decode
    /// are left intact; the next chunk's server timestamp lets the sync logic re-align on its own.
    /// The caller re-enters the loop at INITIAL_SYNC so unfinished priming resumes.
    void apply_stream_clear(SyncContext& sync_context);

    /// @brief Handles COMMAND_STREAM_CUT: clears it, then drops the current chunk (drop_chunk())
    /// and the gap silence ahead of it when it starts at or after
    /// InboundItemList::cut_since_take(), moving `sync_state` to LOAD_CHUNK, and notes the cut
    /// in `pending_cut_us` for decode_chunk(), or sets hard_syncing itself when the current chunk,
    /// not yet synced, is already the replacement. The codec, the decoder, the playtime accounting
    /// and aligning stay as they are.
    void apply_stream_cut(SyncContext& sync_context, SyncTaskState& sync_state);

    /// @brief Leaves `encoded_item` empty on the way to IDLE: a still-pending codec header moves
    /// to `next_header` for IDLE to start from, anything else goes back to the ring
    void release_held_item(SyncContext& sync_context);

    /// @brief Resets SyncContext between streams without deallocating buffers
    void reset_context(SyncContext& sync_context);

    /// @brief Processes playback progress messages from the speaker to update queued_audio and
    /// playtime.
    void process_playback_progress(SyncContext& sync_context);

    // Struct fields
    EventFlags event_flags_;
    // Latest-wins slot that merges (sum frames, keep latest finish_timestamp)
    // updates from the audio callback and is drained by the sync thread.
    ShadowSlot<PlaybackProgress> playback_progress_slot_;
    std::thread sync_thread_;

    /// See inbound(); InboundConsumer states its threads.
    InboundConsumer inbound_;

    // Pointer fields
    PlayerRole::Impl* player_impl_{nullptr};

    // 16-bit fields
    /// The stream ordinal the main loop last acknowledged (signal_stream_start()). Written on the
    /// main loop before COMMAND_START is set; read on the sync thread after it clears the bit.
    std::atomic<uint16_t> started_ordinal_{0};
    /// The latest stream ordinal a stream/end or a teardown ended (signal_stream_end()). Written
    /// on the protocol task, or the main loop once it is joined, before COMMAND_STREAM_END is
    /// set; read on the sync thread.
    std::atomic<uint16_t> ended_ordinal_{0};
};

}  // namespace sendspin
