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

#include "connection.h"
#include "persisted_name.h"
#include "platform/json_arena.h"
#include "platform/logging.h"
#include "protocol_messages.h"
#include "sendspin/client.h"
#include "source_encoder_flac.h"
#include "source_role_impl.h"
#include "time_filter.h"

#include <algorithm>
#include <cinttypes>
#include <iterator>

static const char* const TAG = "sendspin.source";

// Whether this build has the Opus encoder; an opus config is refused otherwise
#ifdef SENDSPIN_ENABLE_OPUS
static constexpr bool OPUS_ENCODER_ENABLED = true;
#else
static constexpr bool OPUS_ENCODER_ENABLED = false;
#endif

namespace sendspin {

/// @brief The Opus-only format rules: 16-bit capture (the encoder consumes int16), a chunk that
/// is exactly one legal Opus frame, libopus's sample rates and bitrate and complexity ranges, and
/// the 1 or 2 channels roles/source/v1.md "client-stream/start source object" allows
static bool validate_opus_config(const SourceRoleConfig& config) {
    static constexpr uint32_t OPUS_SAMPLE_RATES[] = {8000, 12000, 16000, 24000, 48000};
    // Opus frame durations within the chunk bounds of roles/source/v1.md "Source Audio Chunks
    // (Binary)", up to the 60 ms whose packet at MAX_OPUS_BITRATE still fits
    // OpusSourceEncoder::MAX_PACKET_BYTES (libopus also takes 80, 100, and 120 ms)
    static constexpr uint32_t OPUS_CHUNK_DURATIONS_MS[] = {5, 10, 20, 40, 60};
    const auto contains = [](const auto& values, uint32_t value) {
        return std::find(std::begin(values), std::end(values), value) != std::end(values);
    };
    bool valid = true;
    if (!OPUS_ENCODER_ENABLED) {
        SS_LOGE(TAG, "Rejecting source config: opus is not compiled in (SENDSPIN_ENABLE_OPUS)");
        valid = false;
    }
    if (!contains(OPUS_SAMPLE_RATES, config.sample_rate)) {
        SS_LOGE(TAG,
                "Rejecting source config: opus sample_rate must be 8000, 12000, 16000, 24000, or "
                "48000 (got %" PRIu32 ")",
                config.sample_rate);
        valid = false;
    }
    if (config.channels > MAX_OPUS_CHANNELS) {
        SS_LOGE(TAG, "Rejecting source config: opus channels must be 1 or 2 (got %u)",
                config.channels);
        valid = false;
    }
    if (config.bit_depth != 16) {
        SS_LOGE(TAG, "Rejecting source config: opus bit_depth must be 16 (got %u)",
                config.bit_depth);
        valid = false;
    }
    if (!contains(OPUS_CHUNK_DURATIONS_MS, config.chunk_duration_ms)) {
        SS_LOGE(TAG,
                "Rejecting source config: opus chunk_duration_ms must be 5, 10, 20, 40, or 60 "
                "(got %" PRIu32 ")",
                config.chunk_duration_ms);
        valid = false;
    }
    if (config.opus_bitrate < SourceRoleConfig::MIN_OPUS_BITRATE ||
        config.opus_bitrate > SourceRoleConfig::MAX_OPUS_BITRATE) {
        SS_LOGE(TAG,
                "Rejecting source config: opus_bitrate %" PRIu32 " outside [%" PRIu32 ", %" PRIu32
                "]",
                config.opus_bitrate, SourceRoleConfig::MIN_OPUS_BITRATE,
                SourceRoleConfig::MAX_OPUS_BITRATE);
        valid = false;
    }
    if (config.opus_complexity > SourceRoleConfig::MAX_OPUS_COMPLEXITY) {
        SS_LOGE(TAG, "Rejecting source config: opus_complexity %u exceeds %u",
                config.opus_complexity, SourceRoleConfig::MAX_OPUS_COMPLEXITY);
        valid = false;
    }
    return valid;
}

/// @brief The FLAC-only format rules, which micro-flac's encoder decides (at most 1048575 Hz, at
/// least 16 frames a chunk), plus a worst-case frame that fits one transport message. Checked
/// once the chunk itself is known to be usable.
static bool validate_flac_config(const SourceRoleConfig& config) {
    const size_t max_payload = FlacSourceEncoder::max_payload_bytes(config);
    if (max_payload == 0) {
        SS_LOGE(TAG,
                "Rejecting source config: flac cannot encode %u channels at %" PRIu32
                " Hz in %" PRIu32 " ms chunks (at most 1048575 Hz, at least 16 frames a chunk)",
                config.channels, config.sample_rate, config.chunk_duration_ms);
        return false;
    }
    if (max_payload > SOURCE_MAX_PAYLOAD_BYTES) {
        SS_LOGE(TAG,
                "Rejecting source config: a %" PRIu32
                " ms flac frame can outgrow one transport message",
                config.chunk_duration_ms);
        return false;
    }
    return true;
}

/// @brief Whether the capture format is one every server accepts as flac or pcm: 16 or 24 bit, 1
/// or 2 channels, and 16000, 44100, or 48000 Hz (roles/source/v1.md "server/hello source@v1
/// support object")
static bool in_baseline_format(const SourceRoleConfig& config) {
    static constexpr uint32_t BASELINE_SAMPLE_RATES[] = {16000, 44100, 48000};
    return (config.bit_depth == 16 || config.bit_depth == 24) &&
           (config.channels == 1 || config.channels == 2) &&
           std::find(std::begin(BASELINE_SAMPLE_RATES), std::end(BASELINE_SAMPLE_RATES),
                     config.sample_rate) != std::end(BASELINE_SAMPLE_RATES);
}

// ============================================================================
// Impl constructor / destructor
// ============================================================================

SourceRole::Impl::Impl(SourceRoleConfig config, SendspinClient* client)
    : config(config),
      client(client),
      task(std::make_unique<SourceTask>(this)),
      config_valid(validate_config(config)) {}

SourceRole::Impl::~Impl() {
    // Joined first, while the role it reads its config and gate through is still whole
    this->task.reset();
}

bool SourceRole::Impl::validate_config(const SourceRoleConfig& config) {
    bool valid = true;
    if (config.codec == SendspinCodecFormat::OPUS) {
        valid = validate_opus_config(config);
    } else if (config.codec != SendspinCodecFormat::PCM &&
               config.codec != SendspinCodecFormat::FLAC) {
        SS_LOGE(TAG, "Rejecting source config: codec must be pcm, flac, or opus");
        valid = false;
    }
    if (config.sample_rate == 0) {
        SS_LOGE(TAG, "Rejecting source config: sample_rate must be > 0");
        valid = false;
    }
    if (config.channels == 0 || config.channels > MAX_AUDIO_CHANNELS) {
        SS_LOGE(TAG, "Rejecting source config: channels must be 1 to 8 (got %u)", config.channels);
        valid = false;
    }
    if (config.bit_depth != 16 && config.bit_depth != 24 && config.bit_depth != 32) {
        SS_LOGE(TAG, "Rejecting source config: bit_depth must be 16, 24, or 32 (got %u)",
                config.bit_depth);
        valid = false;
    }
    if (config.chunk_duration_ms < SourceRoleConfig::CHUNK_MIN_MS ||
        config.chunk_duration_ms > SourceRoleConfig::CHUNK_MAX_MS) {
        SS_LOGE(TAG,
                "Rejecting source config: chunk_duration_ms %" PRIu32 " outside [%" PRIu32
                ", %" PRIu32 "]",
                config.chunk_duration_ms, SourceRoleConfig::CHUNK_MIN_MS,
                SourceRoleConfig::CHUNK_MAX_MS);
        valid = false;
    } else if (valid && source_chunk_bytes(config) == 0) {
        SS_LOGE(TAG,
                "Rejecting source config: a %" PRIu32
                " ms chunk holds no whole frame or does not fit one "
                "transport message",
                config.chunk_duration_ms);
        valid = false;
    } else if (valid && config.codec == SendspinCodecFormat::FLAC) {
        valid = validate_flac_config(config);
    }
    if (config.capture_buffer_ms == 0) {
        SS_LOGE(TAG, "Rejecting source config: capture_buffer_ms must be > 0");
        valid = false;
    } else if (valid && source_capture_ring_bytes(config) == 0) {
        SS_LOGE(TAG,
                "Rejecting source config: a capture buffer of %" PRIu32 " ms at %" PRIu32
                " Hz is unusable",
                config.capture_buffer_ms, config.sample_rate);
        valid = false;
    }
    if (valid && !in_baseline_format(config)) {
        SS_LOGW(TAG,
                "Source format %u bit, %u channels, %" PRIu32
                " Hz is outside the set every server accepts; a server that refuses it has its "
                "starts declined",
                config.bit_depth, config.channels, config.sample_rate);
    }
    return valid;
}

// ============================================================================
// SourceRole forwarding (public API -> Impl)
// ============================================================================

SourceRole::SourceRole(SourceRoleConfig config, SendspinClient* client)
    : impl_(std::make_unique<Impl>(config, client)) {}

SourceRole::~SourceRole() = default;

void SourceRole::set_listener(SourceRoleListener* listener) {
    this->impl_->listener = listener;
}

bool SourceRole::write_audio(const uint8_t* data, size_t len, int64_t capture_time_us) {
    return this->impl_->write_audio(data, len, capture_time_us);
}

void SourceRole::set_signal(SourceSignal signal) {
    this->impl_->set_signal(signal);
}

bool SourceRole::is_streaming() const {
    return this->impl_->streaming_active;
}

bool SourceRole::update_name(std::string_view name) {
    return this->impl_->update_name(name);
}

std::string_view SourceRole::name() const {
    return this->impl_->name.view();
}

// ============================================================================
// Impl: Internal integration methods
// ============================================================================

void SourceRole::Impl::attach(Inbox& inbox, SendspinArenaAllocator& arena) {
    this->inbox = &inbox;
    this->json_arena = &arena;
    this->name_slot.bind(inbox, INBOX_TOPIC_SOURCE_NAME);
}

bool SourceRole::Impl::start(SendspinPersistenceProvider* persistence,
                             ProtocolTask* protocol_task) {
    this->persistence = persistence;
    // An invalid config leaves the role inert: never advertised, and any start is ignored.
    if (!this->config_valid) {
        return true;
    }
    // Read when the provider differs from the previous start's, as the client's record store is: a
    // name set this boot stays across a restart, its write rejected or not
    // (SendspinPersistenceProvider::write_blob()). A name the device set while the client was
    // stopped wins over the stored one, and is stored instead.
    if (this->name_set_while_stopped) {
        this->store_name_if_changed();
    } else if (this->name_loaded_from != this->persistence) {
        this->load_name();
    }
    this->name_loaded_from = this->persistence;
    this->name_set_while_stopped = false;
    if (!this->task->start(protocol_task)) {
        SS_LOGE(TAG, "Failed to start the source task");
        return false;
    }
    return true;
}

void SourceRole::Impl::stop() const {
    this->task->stop();
}

void SourceRole::Impl::build_hello_fields(ClientHelloMessage& msg) const {
    if (!this->config_valid) {
        return;
    }
    // messaging.md "client/hello" defines no source@v1_support object for a client, so listing the
    // role is all it advertises.
    msg.supported_roles.push_back(SendspinRole::SOURCE);
}

void SourceRole::Impl::build_state_fields(ClientStateMessage& msg) const {
    // roles/source/v1.md "client/state source object": present while the role is active, with
    // the signal it requires, and a name only while the input has one
    ClientSourceStateObject& source = msg.source.emplace();
    source.signal = this->signal;
    if (this->config.name_adjustable) {
        source.supported_commands.insert(SourceCommand::SET_NAME);
    }
    if (!this->name.empty()) {
        source.name = this->name;
    }
}

// ============================================================================
// Impl: Protocol-task half
// ============================================================================

void SourceRole::Impl::handle_server_command(const ServerSourceCommandObject& command,
                                             SendspinConnection& conn, bool may_start) {
    if (command.command == SourceCommand::STOP) {
        if (command.unsupported_format) {
            // roles/source/v1.md "server/hello source@v1 support object": later starts on this
            // connection announce a baseline format, or are declined
            SS_LOGI(TAG, "The server refused the announced format; later starts on this connection "
                         "use a baseline format or are declined");
            this->baseline_connection_id = conn.get_instance_id();
        }
        this->end_stream(&conn);
        return;
    }
    // roles/source/v1.md "Source command semantics": a start received while unavailable or without
    // 'playback' is ignored, and becoming available does not resume it; one received while an
    // authorization is pending or the stream is open has no effect.
    if (!may_start) {
        SS_LOGI(TAG, "Ignoring source start: the client is unavailable or without playback");
        return;
    }
    if (this->authorized_connection_id != 0 || this->open_connection_id != 0) {
        SS_LOGD(TAG, "Ignoring source start: the stream is already open or authorized");
        return;
    }
    // A rejected config, or a role added after SendspinClient::start(), has no task to stream.
    if (!this->config_valid || this->task->outbound_ring() == nullptr) {
        if (!this->not_running_warned) {
            this->not_running_warned = true;
            SS_LOGW(TAG, "Ignoring source start: the source role is not running");
        }
        return;
    }
    this->authorized_connection_id = conn.get_instance_id();
    this->try_open(conn);
}

void SourceRole::Impl::handle_set_name(std::string_view name) {
    // A name of at most MAX_FRIENDLY_NAME_BYTES (read_name_field()), so it fits
    this->name_slot.update([name](FriendlyName& current) { (void)current.assign(name); });
}

void SourceRole::Impl::end_stream(SendspinConnection* conn) {
    this->authorized_connection_id = 0;
    const uint32_t stream_connection_id = this->open_connection_id;
    if (stream_connection_id == 0) {
        return;  // roles/source/v1.md "Source command semantics": nothing open, so ignored
    }
    this->close_gate();
    if (conn != nullptr && conn->get_instance_id() == stream_connection_id &&
        conn->accepts_app_sends()) {
        if (conn->first_activate_received()) {
            this->send_stream_end(*conn);
        } else {
            // connection.md "Re-handshake": nothing but the handshake until the next activation
            this->owed_end_connection_id = stream_connection_id;
        }
    }
    this->enqueue_stream_event(SourceStreamEventType::STREAMING_STOPPED);
}

void SourceRole::Impl::on_activation_applied(SendspinConnection& conn) {
    if (this->owed_end_connection_id != 0 &&
        this->owed_end_connection_id == conn.get_instance_id()) {
        this->owed_end_connection_id = 0;
        this->send_stream_end(conn);
    }
}

void SourceRole::Impl::send_chunks(SendspinConnection* owner) {
    if (owner != nullptr && this->authorized_connection_id == owner->get_instance_id()) {
        this->try_open(*owner);
    }
    OutboundRing* ring = this->task->outbound_ring();
    if (ring == nullptr) {
        return;
    }
    // The ring holds at most OUTBOUND_RING_ITEM_COUNT chunks, every item being reserved at the
    // largest chunk, so this takes all a tick can find; a chunk completed later wakes the task.
    for (size_t sent = 0; sent < OUTBOUND_RING_ITEM_COUNT; ++sent) {
        size_t capacity = 0;
        void* item = ring->take(&capacity, 0);
        if (item == nullptr) {
            return;
        }
        const OutboundItemHeader header = outbound_item_header(item);
        // A chunk of a closed stream, a dropped chunk, or one on a connection inside its
        // re-handshake's quiet window (connection.md "Re-handshake": the stream persists, and a
        // chunk dropped there is a capture gap like any other) is returned unsent.
        const bool sendable = header.data_len != 0 &&
                              source_gate_admits(this->stream_gate.load(std::memory_order_relaxed),
                                                 header.generation) &&
                              owner != nullptr &&
                              owner->get_instance_id() == this->open_connection_id &&
                              owner->is_operational();
        if (!sendable) {
            ring->return_item(item);
            continue;
        }
        // roles/source/v1.md "Source Audio Chunks (Binary)": the server-clock time the first
        // sample was captured, mapped through this connection's filter (offset and drift) as late
        // as possible, on the thread that feeds it.
        uint8_t* message = outbound_item_message(item);
        message[0] = SENDSPIN_BINARY_SOURCE_AUDIO;
        host_to_be64(owner->time_filter().compute_server_time(header.capture_time_us), message + 1);
        // The send chain owns the item from here on (OutboundRing "Lending"). A failure after
        // the encrypt closes the connection, which the loss pass that follows drops.
        (void)owner->send_app_binary_lent(*ring, item, capacity, header.data_len);
    }
}

void SourceRole::Impl::cleanup() {
    // Bumped first: an event queued before this teardown is void from here on.
    const uint32_t generation =
        this->cleanup_generation.fetch_add(1, std::memory_order_acq_rel) + 1;
    this->authorized_connection_id = 0;
    this->owed_end_connection_id = 0;
    if (this->open_connection_id != 0) {
        this->close_gate();
    }
    push_event_or_log(this->inbox, InboxEventType::SOURCE_CLEARED, 0, TAG, "source cleared event",
                      generation);
}

// ============================================================================
// Impl: Main-loop half
// ============================================================================

void SourceRole::Impl::handle_stream_ring_event(SourceStreamEventType event) {
    const bool started = event == SourceStreamEventType::STREAMING_STARTED;
    if (started == this->streaming_active) {
        return;  // Already reported
    }
    this->streaming_active = started;
    if (started) {
        // An open stream holds high-performance networking, as playback does
        this->client->acquire_high_performance();
        if (this->listener != nullptr) {
            this->listener->on_streaming_started();
        }
        return;
    }
    this->client->release_high_performance();
    if (this->listener != nullptr) {
        this->listener->on_streaming_stopped();
    }
}

void SourceRole::Impl::drain_events() {
    FriendlyName new_name;
    if (this->name_slot.take(new_name)) {
        this->apply_name(new_name, true);
    }
}

void SourceRole::Impl::store_pending_name() {
    FriendlyName new_name;
    if (this->name_slot.take(new_name)) {
        (void)this->adopt_name(new_name);
    }
}

void SourceRole::Impl::complete_teardown() {
    this->handle_stream_ring_event(SourceStreamEventType::STREAMING_STOPPED);
}

// ============================================================================
// Impl: Consumer-facing method implementations
// ============================================================================

bool SourceRole::Impl::write_audio(const uint8_t* data, size_t len, int64_t capture_time_us) const {
    return this->task->write_audio(data, len, capture_time_us);
}

void SourceRole::Impl::set_signal(SourceSignal new_signal) {
    this->signal = new_signal;
    this->client->publish_state();
}

bool SourceRole::Impl::update_name(std::string_view new_name) {
    if (!is_sendable_text(new_name)) {
        SS_LOGE(TAG, "Rejecting input name: not UTF-8, or holds a control character");
        return false;
    }
    const std::string_view kept = utf8_truncate(new_name, MAX_FRIENDLY_NAME_BYTES);
    if (kept.size() < new_name.size()) {
        SS_LOGW(TAG, "Truncating the input name to %zu bytes", MAX_FRIENDLY_NAME_BYTES);
    }
    FriendlyName name;
    (void)name.assign(kept);  // Cut to MAX_FRIENDLY_NAME_BYTES, so it fits
    if (!this->client->is_started()) {
        // Kept over the stored name at start(), which stores it in its place
        this->name_set_while_stopped = true;
    }
    this->apply_name(name, false);
    return true;
}

// ============================================================================
// Impl: Helpers
// ============================================================================

void SourceRole::Impl::try_open(SendspinConnection& conn) {
    if (this->authorized_connection_id != conn.get_instance_id() || !conn.is_time_synced() ||
        !conn.first_activate_received()) {
        return;  // Waits: send_chunks() retries on every tick
    }
    const std::optional<SendspinCodecFormat> codec = this->choose_codec(conn);
    if (!codec.has_value()) {
        // roles/source/v1.md "Source command semantics": clears the authorization and sends
        // client-stream/end without opening a stream
        SS_LOGW(TAG, "Declining source start: the capture format is outside the baseline set");
        this->authorized_connection_id = 0;
        this->send_stream_end(conn);
        return;
    }
    // roles/source/v1.md "Source command semantics": a start authorizes at most one opening.
    this->authorized_connection_id = 0;
    ClientStreamStartMessage start_msg;
    start_msg.codec = *codec;
    start_msg.channels = this->config.channels;
    start_msg.sample_rate = this->config.sample_rate;
    start_msg.bit_depth = this->config.bit_depth;
    start_msg.codec_header = this->task->codec_header(*codec);
    JsonDocument json = make_json_document(*this->json_arena);
    build_client_stream_start_message(&start_msg, json);
    if (conn.send_json(json) != SsErr::OK) {
        // The authorization is consumed: the server must send another start.
        SS_LOGW(TAG, "Failed to send client-stream/start; stream not opened");
        return;
    }
    // A fresh generation, so no audio of an earlier stream is sent on this one. 0 is skipped:
    // it names no stream (SourceTask::encoder_generation_).
    uint32_t generation =
        (this->stream_gate.load(std::memory_order_relaxed) + 1) & SOURCE_GENERATION_MASK;
    if (generation == 0) {
        generation = 1;
    }
    this->stream_codec.store(*codec, std::memory_order_relaxed);
    this->stream_gate.store(SOURCE_GATE_OPEN | generation, std::memory_order_release);
    this->open_connection_id = conn.get_instance_id();
    this->enqueue_stream_event(SourceStreamEventType::STREAMING_STARTED);
}

std::optional<SendspinCodecFormat> SourceRole::Impl::choose_codec(
    const SendspinConnection& conn) const {
    const bool baseline_only = this->baseline_connection_id == conn.get_instance_id();
    if (baseline_only && !in_baseline_format(this->config)) {
        return std::nullopt;
    }
    // roles/source/v1.md "server/hello source@v1 support object": a source announces only a codec
    // the server lists, every server accepts flac and pcm, and the baseline set holds only those
    // two. An OPUS role falls back to flac, which still compresses.
    const SendspinCodecFormat codec = this->config.codec;
    if (codec == SendspinCodecFormat::OPUS && !baseline_only &&
        conn.server_accepts_source_codec(SendspinCodecFormat::OPUS)) {
        return SendspinCodecFormat::OPUS;
    }
    if (codec != SendspinCodecFormat::PCM &&
        conn.server_accepts_source_codec(SendspinCodecFormat::FLAC)) {
        return SendspinCodecFormat::FLAC;
    }
    return SendspinCodecFormat::PCM;
}

void SourceRole::Impl::close_gate() {
    this->stream_gate.store(this->stream_gate.load(std::memory_order_relaxed) & ~SOURCE_GATE_OPEN,
                            std::memory_order_release);
    this->open_connection_id = 0;
}

void SourceRole::Impl::enqueue_stream_event(SourceStreamEventType event) const {
    // A drop leaves the listener out of step with the stream, so it logs at ERROR
    push_event_or_log(this->inbox, InboxEventType::SOURCE_STREAM, static_cast<uint8_t>(event), TAG,
                      event == SourceStreamEventType::STREAMING_STARTED ? "STREAMING_STARTED"
                                                                        : "STREAMING_STOPPED",
                      this->cleanup_generation.load(std::memory_order_acquire),
                      /*error_level=*/true);
}

void SourceRole::Impl::load_name() {
    if (!this->config.name_adjustable || this->persistence == nullptr) {
        return;
    }
    PersistedName blob{};
    if (this->persistence->read_blob(persistence_keys::SOURCE_NAME, blob) ==
        persistence_keys::SOURCE_NAME_SIZE) {
        if (const std::optional<std::string_view> stored = decode_persisted_name(blob)) {
            (void)this->name.assign(stored.value());
            return;
        }
        SS_LOGW(TAG, "Persisted input name is malformed, ignoring");
    }
    // RAM is authoritative for this boot (SendspinPersistenceProvider::write_blob()), so a
    // provider that holds no name is given the one the input has.
    if (!this->name.view().empty()) {
        this->persist_name();
    }
}

void SourceRole::Impl::persist_name() const {
    if (this->config.name_adjustable && this->persistence != nullptr &&
        !this->persistence->write_blob(persistence_keys::SOURCE_NAME,
                                       encode_persisted_name(this->name))) {
        SS_LOGW(TAG, "Failed to persist the input name; the previous one returns at reboot");
    }
}

void SourceRole::Impl::store_name_if_changed() const {
    if (!this->config.name_adjustable || this->persistence == nullptr) {
        return;
    }
    PersistedName stored{};
    if (this->persistence->read_blob(persistence_keys::SOURCE_NAME, stored) ==
            persistence_keys::SOURCE_NAME_SIZE &&
        stored == encode_persisted_name(this->name)) {
        return;
    }
    this->persist_name();
}

bool SourceRole::Impl::adopt_name(const FriendlyName& new_name) {
    // roles/source/v1.md "Input name": a name the input already has costs no flash write.
    if (new_name.view() == this->name.view()) {
        return false;
    }
    this->name = new_name;
    // While the client is stopped the role may hold a provider the platform has since removed or
    // replaced, so a name set then stays in RAM until start() stores it through the one selected.
    if (!this->name_set_while_stopped) {
        this->persist_name();
    }
    return true;
}

void SourceRole::Impl::apply_name(const FriendlyName& new_name, bool from_server) {
    // roles/source/v1.md "Input name": persisted, then reported on each connection
    if (!this->adopt_name(new_name)) {
        return;
    }
    this->client->publish_state();
    if (from_server && this->listener != nullptr) {
        // The drain's own copy, which a name the listener sets from inside the call leaves as it
        // is
        this->listener->on_input_name_changed(new_name.view());
    }
}

void SourceRole::Impl::send_stream_end(SendspinConnection& conn) const {
    // A failure after the encrypt closes the connection, which ends the stream at the server too.
    JsonDocument json = make_json_document(*this->json_arena);
    build_client_stream_end_message(json);
    (void)conn.send_json(json);
}

}  // namespace sendspin
