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

#include "audio_types.h"
#include "inline_text.h"
#include "platform/compiler.h"
#include "platform/logging.h"
#include "player_role_impl.h"
#include "protocol_messages.h"
#include "sendspin/client.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <utility>

static const char* const TAG = "sendspin.player";

/// @brief Reads the output-delay blob (persistence_keys::OUTPUT_DELAY): a native uint16_t.
/// @return The stored value, or nullopt when the blob is absent or not OUTPUT_DELAY_SIZE bytes.
static std::optional<uint16_t> read_output_delay_blob(
    sendspin::SendspinPersistenceProvider& provider) {
    static_assert(sendspin::persistence_keys::OUTPUT_DELAY_SIZE == sizeof(uint16_t));
    std::array<uint8_t, sendspin::persistence_keys::OUTPUT_DELAY_SIZE> blob{};
    if (provider.read_blob(sendspin::persistence_keys::OUTPUT_DELAY, blob) !=
        sendspin::persistence_keys::OUTPUT_DELAY_SIZE) {
        return std::nullopt;
    }
    uint16_t value = 0;
    std::memcpy(&value, blob.data(), sizeof(value));
    return value;
}

/// @brief Size of the big-endian 32-bit send_ahead that follows the timestamp in an audio chunk
/// (roles/player/v1.md "Audio Chunks (Binary)")
static constexpr size_t BINARY_SEND_AHEAD_SIZE = 4;
/// @brief Bytes an audio chunk spends on its header, after the message type byte.
static constexpr size_t AUDIO_CHUNK_HEADER_SIZE =
    sendspin::BINARY_TIMESTAMP_SIZE + BINARY_SEND_AHEAD_SIZE;
/// @brief Upper bound on min_buffer_ms, which roles/player/v1.md "client/state player object"
/// limits to 0-5000
static constexpr uint16_t MAX_MIN_BUFFER_MS = 5000U;
/// @brief Offset of an audio chunk's encoded frame in its plaintext: the message type byte, then
/// the chunk header.
static constexpr size_t AUDIO_FRAME_OFFSET = 1 + AUDIO_CHUNK_HEADER_SIZE;
static_assert(AUDIO_FRAME_OFFSET == sendspin::INBOUND_AUDIO_CHUNK_HEADER_BYTES,
              "the inbound ring's hold window is derived from the same chunk layout");

/// @brief The smallest encoded audio frame the advertised buffer share is derived against
/// (sendspin::INBOUND_MIN_AUDIO_FRAME_BYTES: a 20 ms Opus packet at 64 kbps). FLAC and PCM chunks
/// are usually far larger. A server filling the advertised share with frames below the
/// break-even size overruns the quota, and the excess is dropped with a warning: at the (N-1)/N
/// share below that is the f with (N-1) * (f + AUDIO_CHUNK_OVERHEAD_BYTES) = N * f, 144 bytes
/// with N = 3 and the 72-byte chunk overhead.
static constexpr size_t MIN_AUDIO_FRAME_BYTES = sendspin::INBOUND_MIN_AUDIO_FRAME_BYTES;

/// @brief What one audio chunk costs the player's quota beyond its encoded frame: the ring's
/// per-item overhead (sendspin::INBOUND_ITEM_STORED_OVERHEAD_BYTES) and the bytes ahead of the
/// frame in the plaintext.
static constexpr size_t AUDIO_CHUNK_OVERHEAD_BYTES =
    sendspin::INBOUND_ITEM_STORED_OVERHEAD_BYTES + AUDIO_FRAME_OFFSET;

/// @brief Denominator for the advertised buffer capacity fraction: advertises (N-1)/N of the
/// quota. roles/player/v1.md has the server fill buffer_capacity with encoded frames, and each is
/// held at its stored cost, so (N-1)/N must not exceed the frame's share of its cost at the
/// smallest frame, MIN_AUDIO_FRAME_BYTES / (MIN_AUDIO_FRAME_BYTES + AUDIO_CHUNK_OVERHEAD_BYTES).
static constexpr size_t AUDIO_BUFFER_ADVERTISE_DENOMINATOR =
    (MIN_AUDIO_FRAME_BYTES + AUDIO_CHUNK_OVERHEAD_BYTES) / AUDIO_CHUNK_OVERHEAD_BYTES;
static_assert(AUDIO_BUFFER_ADVERTISE_DENOMINATOR >= 2, "the player must advertise some buffer");
static_assert((AUDIO_BUFFER_ADVERTISE_DENOMINATOR - 1) *
                      (MIN_AUDIO_FRAME_BYTES + AUDIO_CHUNK_OVERHEAD_BYTES) <=
                  AUDIO_BUFFER_ADVERTISE_DENOMINATOR * MIN_AUDIO_FRAME_BYTES,
              "the advertised share must not let the smallest chunks overrun the quota");
static_assert((AUDIO_BUFFER_ADVERTISE_DENOMINATOR - 1) *
                      sendspin::SharedRingLayout::stored_size(sizeof(sendspin::InboundItemHeader) +
                                                              AUDIO_FRAME_OFFSET +
                                                              MIN_AUDIO_FRAME_BYTES +
                                                              sendspin::AEAD_TAG_SIZE) <=
                  AUDIO_BUFFER_ADVERTISE_DENOMINATOR * MIN_AUDIO_FRAME_BYTES,
              "the exact stored size of the smallest chunk must fit the advertised share");
// Whether this build decodes Opus (SENDSPIN_ENABLE_OPUS); opus entries in audio_formats and opus
// streams are refused otherwise
#ifdef SENDSPIN_ENABLE_OPUS
static constexpr bool OPUS_DECODER_ENABLED = true;
#else
static constexpr bool OPUS_DECODER_ENABLED = false;
#endif

// The persistence_keys::MULTICHANNEL_GROUP layout: the speaker count, the id, the name's length
// byte (GROUP_BLOB_NO_NAME for none) and its bytes, then each speaker's channel length and bytes
static constexpr size_t GROUP_BLOB_ID = 1;
static constexpr size_t GROUP_BLOB_NAME_LENGTH = GROUP_BLOB_ID + sendspin::PEER_ID_SIZE;
static constexpr size_t GROUP_BLOB_NAME = GROUP_BLOB_NAME_LENGTH + 1;
static constexpr size_t GROUP_BLOB_SPEAKERS = GROUP_BLOB_NAME + sendspin::MAX_FRIENDLY_NAME_BYTES;
static constexpr size_t GROUP_BLOB_SPEAKER_SIZE = 1 + sendspin::MAX_CHANNEL_BYTES;
static constexpr uint8_t GROUP_BLOB_NO_NAME = 255;
static_assert(GROUP_BLOB_SPEAKERS + sendspin::MAX_MULTICHANNEL_SPEAKERS * GROUP_BLOB_SPEAKER_SIZE ==
                  sendspin::persistence_keys::MULTICHANNEL_GROUP_SIZE,
              "the blob holds the longest group");

/// @brief Whether `group` passes the checks every path applies to a multichannel group
/// (roles/player/v1.md "client/state player object")
static bool is_valid_multichannel_group(const sendspin::MultichannelGroup& group) {
    const auto passes = [](std::string_view text, size_t max_bytes) {
        return sendspin::check_multichannel_group_text(text, max_bytes) ==
               sendspin::MultichannelGroupOutcome::SET;
    };
    return sendspin::is_base64url_id(group.id) &&
           (!group.name.has_value() ||
            passes(group.name.value(), sendspin::MAX_FRIENDLY_NAME_BYTES)) &&
           sendspin::is_multichannel_group_size(group.speakers.size()) &&
           std::all_of(group.speakers.begin(), group.speakers.end(),
                       [&passes](const sendspin::MultichannelSpeaker& speaker) {
                           return passes(speaker.channel, sendspin::MAX_CHANNEL_BYTES);
                       });
}

/// @brief Makes `state` the group `group` describes, one is_valid_multichannel_group() passed
static void assign_multichannel_group(sendspin::MultichannelGroupState& state,
                                      const sendspin::MultichannelGroup& group) {
    state.assign(group.id, group.name);
    for (const sendspin::MultichannelSpeaker& speaker : group.speakers) {
        state.add_channel(speaker.channel);
    }
}

namespace sendspin {

/// @brief Checks the configured formats against the codec rules of the player spec
///
/// roles/player/v1.md "client/hello player@v1 support object" requires supported_formats to be a
/// non-empty list in which the player lists either flac or pcm, since those are the two codecs
/// every server supports and a player is not told which others a server has. Opus may be listed
/// only when this build decodes it (SENDSPIN_ENABLE_OPUS). Every entry has 1 to MAX_AUDIO_CHANNELS
/// channels (MAX_OPUS_CHANNELS for opus) and a sample rate (one Opus decodes to for opus), and a
/// pcm or flac entry a bit depth of 1 to 32, since a stream/start may name only a listed format.
static bool audio_formats_valid(const std::vector<AudioSupportedFormatObject>& formats) {
    bool has_baseline = false;
    bool has_opus = false;
    for (const auto& format : formats) {
        const uint8_t max_channels =
            format.codec == SendspinCodecFormat::OPUS ? MAX_OPUS_CHANNELS : MAX_AUDIO_CHANNELS;
        if (format.channels == 0 || format.channels > max_channels || format.sample_rate == 0 ||
            (format.codec == SendspinCodecFormat::OPUS &&
             !is_opus_sample_rate(format.sample_rate)) ||
            (format.codec != SendspinCodecFormat::OPUS &&
             (format.bit_depth == 0 || format.bit_depth > 32))) {
            SS_LOGE(
                TAG,
                "audio_formats has an entry with a channel count outside 1 to 8 (1 to 2 for "
                "opus), a zero sample rate (for opus, one other than 8000, 12000, 16000, 24000, or "
                "48000), or a bit depth outside 1 to 32");
            return false;
        }
        if (format.codec == SendspinCodecFormat::FLAC || format.codec == SendspinCodecFormat::PCM) {
            has_baseline = true;
        } else if (format.codec == SendspinCodecFormat::OPUS) {
            has_opus = true;
        }
    }
    if (!has_baseline) {
        SS_LOGE(TAG,
                "audio_formats has no flac or pcm entry; servers need not support any other codec");
        return false;
    }
    if (has_opus && !OPUS_DECODER_ENABLED) {
        SS_LOGE(TAG, "audio_formats lists opus but this build has no Opus decoder");
        return false;
    }
    return true;
}

/// @brief Whether `params` is one of `formats`: roles/player/v1.md "stream/start player object"
/// allows only a format the player listed, its bit_depth ignored for opus
static bool format_advertised(const std::vector<AudioSupportedFormatObject>& formats,
                              const PlayerStreamParams& params) {
    return std::any_of(formats.begin(), formats.end(), [&](const AudioSupportedFormatObject& f) {
        return f.codec == params.codec && f.channels == params.channels &&
               f.sample_rate == params.sample_rate &&
               (f.codec == SendspinCodecFormat::OPUS || f.bit_depth == params.bit_depth);
    });
}

/// @brief Whether a FLAC codec header's STREAMINFO describes `params`: the same sample rate and
/// channels, and a bit depth equal to bit_depth or filling it as each write's container depth (a
/// 20-bit stream announced as 24)
static bool flac_header_describes(const FlacCodecHeader& header, const PlayerStreamParams& params) {
    // RFC 9639 section 8.2 "Streaminfo", after "fLaC" and the 4-byte block header: the sample rate
    // is the 20 bits from byte 18, then 3 bits of channels - 1 and 5 bits of bits per sample - 1.
    const uint32_t sample_rate = (static_cast<uint32_t>(header[18]) << 12) |
                                 (static_cast<uint32_t>(header[19]) << 4) | (header[20] >> 4);
    const uint32_t channels = ((header[20] >> 1) & 0x07U) + 1;
    const uint32_t bits = (((header[20] & 0x01U) << 4) | (header[21] >> 4)) + 1;
    return params.sample_rate == sample_rate && params.channels == channels &&
           (params.bit_depth == bits || params.bit_depth == (bits + 7) / 8 * 8);
}

// ============================================================================
// Impl constructor / destructor
// ============================================================================

PlayerRole::Impl::Impl(PlayerRoleConfig config, SendspinClient* client)
    : config(std::move(config)),
      client(client),
      event_state(std::make_unique<EventState>()),
      sync_task(std::make_unique<SyncTask>()) {}

PlayerRole::Impl::~Impl() {
    // Stop the sync task thread first, before destroying other members.
    // External callbacks (e.g., PortAudio) may still call notify_audio_played() on another thread,
    // so the sync task must be stopped while it's still valid.
    this->sync_task.reset();
}

// ============================================================================
// PlayerRole forwarding (public API → Impl)
// ============================================================================

PlayerRole::PlayerRole(PlayerRoleConfig config, SendspinClient* client)
    : impl_(std::make_unique<Impl>(std::move(config), client)) {}

PlayerRole::~PlayerRole() = default;

void PlayerRole::set_listener(PlayerRoleListener* listener) {
    this->impl_->listener = listener;
}

void PlayerRole::notify_audio_played(uint32_t frames, int64_t timestamp) {
    if (this->impl_->sync_task && this->impl_->sync_task->is_running()) {
        this->impl_->sync_task->notify_audio_played(frames, timestamp);
    }
}

void PlayerRole::update_volume(uint8_t volume) {
    this->impl_->update_volume(volume);
}

void PlayerRole::update_muted(bool muted) {
    this->impl_->update_muted(muted);
}

void PlayerRole::update_output_delay(uint16_t delay_ms) {
    this->impl_->update_output_delay(delay_ms);
}

void PlayerRole::set_output_delay_adjustable(bool adjustable) {
    this->impl_->output_delay_adjustable.store(adjustable, std::memory_order_relaxed);
    this->impl_->client->publish_state();
}

bool PlayerRole::update_multichannel_group(std::optional<MultichannelGroup> group) {
    return this->impl_->update_multichannel_group(group);
}

void PlayerRole::set_volume_adjustable(bool adjustable) {
    this->impl_->volume_adjustable = adjustable;
    this->impl_->client->publish_state();
}

void PlayerRole::set_mute_adjustable(bool adjustable) {
    this->impl_->mute_adjustable = adjustable;
    this->impl_->client->publish_state();
}

std::optional<PlayerStreamInfo> PlayerRole::stream_info() const {
    if (!this->impl_->stream_active) {
        return std::nullopt;
    }
    return this->impl_->stream_info;
}

bool PlayerRole::get_muted() const {
    return this->impl_->muted;
}

uint16_t PlayerRole::get_output_delay_ms() const {
    return this->impl_->get_effective_output_delay_ms();
}

uint8_t PlayerRole::get_volume() const {
    return this->impl_->volume;
}

std::optional<MultichannelGroup> PlayerRole::multichannel_group() const {
    return this->impl_->multichannel_group_view();
}

// ============================================================================
// Impl: State updates
// ============================================================================

void PlayerRole::Impl::update_volume(uint8_t volume) {
    this->volume = std::min(volume, VOLUME_MAX);
    this->client->publish_state();
}

void PlayerRole::Impl::update_muted(bool muted) {
    this->muted = muted;
    this->client->publish_state();
}

bool PlayerRole::Impl::update_multichannel_group(std::optional<MultichannelGroup> group) {
    if (group.has_value() && !is_valid_multichannel_group(group.value())) {
        SS_LOGE(TAG, "Rejecting multichannel group: its id, name, speakers or a channel break "
                     "roles/player/v1.md's limits");
        return false;
    }
    std::optional<MultichannelGroupState>& received = this->received_multichannel_group;
    received.reset();
    if (group.has_value()) {
        assign_multichannel_group(received.emplace(), group.value());
    }
    if (!this->client->is_started()) {
        // Kept over the stored group at start(), which stores it in its place
        this->multichannel_group_set_while_stopped = true;
    }
    this->apply_received_multichannel_group(false);
    return true;
}

void PlayerRole::Impl::update_output_delay(uint16_t delay_ms) {
    if (delay_ms > MAX_OUTPUT_DELAY_MS) {
        delay_ms = MAX_OUTPUT_DELAY_MS;
    }
    // A server that re-sends the delay it already set, or a consumer control that lands on the
    // current value, must not cost a flash write.
    bool changed = this->output_delay_ms.exchange(delay_ms, std::memory_order_relaxed) != delay_ms;
    if (changed) {
        this->persist_output_delay();
    }
    this->client->publish_state();
}

// ============================================================================
// Impl: Internal integration methods
// ============================================================================

void PlayerRole::Impl::attach_inbox(Inbox& inbox) {
    this->inbox = &inbox;
    this->event_state->stream_params_slot.bind(inbox, INBOX_TOPIC_PLAYER_STREAM_PARAMS);
    this->event_state->command_slot.bind(inbox, INBOX_TOPIC_PLAYER_COMMAND);
    this->event_state->sync_idle_slot.bind(inbox, INBOX_TOPIC_PLAYER_SYNC_IDLE);
    this->event_state->multichannel_group_slot.bind(inbox, INBOX_TOPIC_PLAYER_MULTICHANNEL_GROUP);
}

bool PlayerRole::Impl::start(SendspinPersistenceProvider* persistence, InboundRing* ring) {
    if (!audio_formats_valid(this->config.audio_formats)) {
        return false;
    }
    if (this->config.min_buffer_ms > MAX_MIN_BUFFER_MS) {
        SS_LOGE(TAG, "min_buffer_ms %u is over the %u roles/player/v1.md allows",
                this->config.min_buffer_ms, MAX_MIN_BUFFER_MS);
        return false;
    }

    this->persistence = persistence;
    this->largest_ring_item_bytes = ring->max_item_message_bytes();
    this->load_output_delay();
    // Read when the provider differs from the previous start's, as the client's record store is: a
    // group set this boot stays across a restart, its write rejected or not
    // (SendspinPersistenceProvider::write_blob()). A group the device set while the client was
    // stopped wins over the stored one, and is stored instead.
    if (this->multichannel_group_set_while_stopped) {
        this->store_multichannel_group_if_changed();
    } else if (this->multichannel_group_loaded_from != persistence) {
        this->load_multichannel_group();
    }
    this->multichannel_group_loaded_from = persistence;
    this->multichannel_group_set_while_stopped = false;

    // A player with no listener has nowhere to write audio, so the sync task is not started and
    // the role reports state and takes commands without ever playing. Unlike a format list no
    // server can serve, this is a legitimate intermediate state for a consumer that wires its
    // output separately.
    if (!this->listener) {
        SS_LOGW(TAG, "Player has no listener: no audio will be played");
        return true;
    }
    // Init once (event flags); the thread is created and its item list bound to this run's ring
    // on every start(), including a restart after stop(), which joined the previous one.
    if (!this->sync_task->is_initialized() && !this->sync_task->init(this)) {
        SS_LOGE(TAG, "Failed to initialize sync task");
        return false;
    }
    if (!this->sync_task->start(ring, this->config.psram_stack, this->config.priority)) {
        SS_LOGE(TAG, "Failed to start sync task thread");
        return false;
    }
    return true;
}

void PlayerRole::Impl::stop() const {
    this->sync_task->stop();
}

void PlayerRole::Impl::build_hello_fields(ClientHelloMessage& msg) {
    msg.supported_roles.push_back(SendspinRole::PLAYER);

    // Advertise the share of the quota that holds encoded frames at the smallest frame size, so
    // the server's fill never overruns the quota, capped so its longest chunk fits one ring item
    PlayerSupportObject player_support = {
        .supported_formats = this->config.audio_formats,
        .buffer_capacity = this->advertised_buffer_capacity(),
    };
    msg.player_v1_support = player_support;
}

size_t PlayerRole::Impl::buffer_capacity_share() const {
    return this->config.audio_buffer_capacity * (AUDIO_BUFFER_ADVERTISE_DENOMINATOR - 1) /
           AUDIO_BUFFER_ADVERTISE_DENOMINATOR;
}

size_t PlayerRole::Impl::advertised_buffer_capacity() const {
    // roles/player/v1.md "Player Buffer Accounting" lets the server send one chunk as long as the
    // advertised capacity. One longer than a Noise frame arrives in fragments and is copied whole
    // into a ring item (handle_binary()), which the ring's largest item bounds; with a large quota
    // that bound is below the share (about 621 KB against 666,666 bytes by default), so the
    // advertisement stops there rather than the ring growing for a chunk no stream needs.
    return std::min(this->buffer_capacity_share(), this->largest_ring_item_bytes);
}

void PlayerRole::Impl::build_state_fields(ClientStateMessage& msg) const {
    ClientPlayerStateObject& player_state = msg.player.emplace();
    bool adjustable = this->output_delay_adjustable.load(std::memory_order_relaxed);
    player_state.output_delay_ms =
        adjustable ? this->output_delay_ms.load(std::memory_order_relaxed) : 0;
    // Never below what the pipeline itself spends: the server extends lead only toward the
    // reported number, so a configured value under that floor would truncate the stream start
    // (roles/player/v1.md "Server Audio Send Constraints").
    player_state.required_lead_time_ms =
        std::max(this->config.required_lead_time_ms.value_or(0),
                 PlayerRoleConfig::pipeline_lead_time_ms(this->config.extra_startup_silence_ms));
    player_state.min_buffer_ms = this->config.min_buffer_ms;
    // roles/player/v1.md "client/state player object": the commands the server may send. volume
    // and muted are required only alongside their command, so a withheld command omits its value.
    if (this->volume_adjustable) {
        player_state.volume = this->volume;
        player_state.supported_commands.insert(SendspinPlayerCommand::VOLUME);
    }
    if (this->mute_adjustable) {
        player_state.muted = this->muted;
        player_state.supported_commands.insert(SendspinPlayerCommand::MUTE);
    }
    if (adjustable) {
        player_state.supported_commands.insert(SendspinPlayerCommand::SET_OUTPUT_DELAY);
    }
    // roles/player/v1.md "Supported commands": a player may report a multichannel group without
    // offering the command, such as one set up in its firmware.
    if (this->config.multichannel_group_adjustable) {
        player_state.supported_commands.insert(SendspinPlayerCommand::SET_MULTICHANNEL_GROUP);
    }
    player_state.multichannel_group = this->multichannel_group;
}

std::optional<AudioChunk> PlayerRole::Impl::parse_audio_chunk(const uint8_t* data, size_t len) {
    if (len < AUDIO_CHUNK_HEADER_SIZE) {
        return std::nullopt;
    }
    return AudioChunk{.timestamp_us = be64_to_host(data),
                      .audio = data + AUDIO_CHUNK_HEADER_SIZE,
                      .audio_len = len - AUDIO_CHUNK_HEADER_SIZE};
}

SS_HOT bool PlayerRole::Impl::handle_binary(InboundMessage& message, bool takes_audio) {
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    // roles/player/v1.md "Audio Chunks (Binary)": a message shorter than its header is a protocol
    // error, so this runs ahead of the discards below (messaging.md "Communication": a discarded
    // payload still gets the role's required message checks).
    auto chunk = parse_audio_chunk(message.data + 1, message.len - 1);
    if (!chunk.has_value()) {
        return false;
    }
    if (!takes_audio) {
        // Audio is discarded while the client is unavailable (roles/player/v1.md "Audio Chunks
        // (Binary)") and on a connection without 'playback' (messaging.md "stream/start").
        SS_LOGV(TAG, "Discarding audio chunk while unavailable or without playback");
        return true;
    }
    InboundConsumer& inbound = this->sync_task->inbound();
    if (inbound.ring() == nullptr) {
        // Verbose on the per-chunk path: start() already warned once.
        SS_LOGV(TAG, "Discarding audio chunk: the sync task is not running");
        return true;
    }
    if (chunk->audio_len == 0) {
        // A complete header carrying no frame is nothing to decode. Verbose because this is the
        // per-chunk path.
        SS_LOGV(TAG, "Audio chunk carries no encoded frame");
        return true;
    }
    // roles/player/v1.md "client/hello player@v1 support object": the server keeps the
    // advertised buffer_capacity, which the quota covers at the smallest chunk size.
    (void)inbound.hand_message(message,
                               {.data_len = static_cast<uint32_t>(chunk->audio_len),
                                .serial = 0,
                                .type = CHUNK_TYPE_ENCODED_AUDIO,
                                .data_offset = AUDIO_FRAME_OFFSET},
                               generation);
    return true;
}

void PlayerRole::Impl::handle_stream_start(const PlayerStreamPayload& player) {
    PlayerStreamParams player_obj = player.params;
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    bool header_sent = false;
    // Numbers the codec header and the STREAM_START, so the sync task starts the stream only on
    // its own acknowledgement. Adopted once the header is handed over.
    const auto ordinal = static_cast<uint16_t>(this->stream_ordinal + 1);

    if (!player_obj.bit_depth.has_value() || !player_obj.channels.has_value() ||
        !player_obj.sample_rate.has_value() || !player_obj.codec.has_value()) {
        SS_LOGE(TAG, "Stream start message missing required audio parameters");
    } else if (!format_advertised(this->config.audio_formats, player_obj)) {
        SS_LOGE(TAG,
                "Stream start format %s %" PRIu32 " Hz %" PRIu8 " ch %" PRIu8
                "-bit is not one the player advertised",
                to_cstr(*player_obj.codec), *player_obj.sample_rate, *player_obj.channels,
                *player_obj.bit_depth);
    } else {
        auto codec = player_obj.codec.value();
        if (codec == SendspinCodecFormat::OPUS) {
            // The codec header below, which sets the format of every write, and the stream params
            // both carry the depth the decoder writes, not stream/start's bit_depth, which is
            // ignored for opus (roles/player/v1.md "stream/start player object").
            player_obj.bit_depth = OPUS_DECODED_BITS_PER_SAMPLE;
        }

        if (codec == SendspinCodecFormat::PCM ||
            (OPUS_DECODER_ENABLED && codec == SendspinCodecFormat::OPUS)) {
            DummyHeader header{};
            header.sample_rate = player_obj.sample_rate.value();
            header.bits_per_sample = player_obj.bit_depth.value();
            header.channels = player_obj.channels.value();

            ChunkType chunk_type = (codec == SendspinCodecFormat::PCM)
                                       ? CHUNK_TYPE_PCM_DUMMY_HEADER
                                       : CHUNK_TYPE_OPUS_DUMMY_HEADER;

            header_sent = this->sync_task->inbound().hand_local(&header, sizeof(DummyHeader),
                                                                {.data_len = sizeof(DummyHeader),
                                                                 .serial = ordinal,
                                                                 .type = chunk_type,
                                                                 .data_offset = 0},
                                                                generation);
            if (!header_sent) {
                SS_LOGE(TAG, "Failed to send codec header");
            }
        } else if (codec == SendspinCodecFormat::FLAC) {
            if (!player.flac_header.has_value()) {
                SS_LOGE(TAG, "FLAC codec header missing");
            } else if (!flac_header_describes(*player.flac_header, player_obj)) {
                // The decoder takes its format from STREAMINFO, so a header that disagrees with the
                // listed format the message names would hand the sink an unlisted one.
                SS_LOGE(TAG, "FLAC codec header does not describe the stream/start format");
            } else {
                header_sent = this->sync_task->inbound().hand_local(
                    player.flac_header->data(), FLAC_CODEC_HEADER_BYTES,
                    {.data_len = FLAC_CODEC_HEADER_BYTES,
                     .serial = ordinal,
                     .type = CHUNK_TYPE_FLAC_HEADER,
                     .data_offset = 0},
                    generation);
                if (!header_sent) {
                    SS_LOGE(TAG, "Failed to send codec header");
                }
            }
        } else {
            SS_LOGE(TAG, "Unsupported codec: %d", static_cast<int>(codec));
        }
    }

    if (!header_sent) {
        this->sync_task->signal_stream_end(this->stream_ordinal);
        this->enqueue_stream_event(PlayerStreamCallbackType::STREAM_END, generation, 0);
        return;
    }
    this->stream_ordinal = ordinal;

    // Write stream params to the inbox slot for the main thread, then signal. The high-performance
    // acquire for playback happens when the main loop drains the STREAM_START event, keeping
    // high_performance_requested_for_playback main-thread-only. Both carry `generation`, so a
    // teardown that runs before the drain takes them leaves a START the drain discards and params
    // it never applies (see drain_events()).
    this->event_state->stream_params_slot.write(PlayerStreamParams{player_obj}, generation);
    this->enqueue_stream_event(PlayerStreamCallbackType::STREAM_START, generation, ordinal);
}

void PlayerRole::Impl::handle_stream_end() const {
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    this->sync_task->signal_stream_end(this->stream_ordinal);
    // The sync task discards the ended stream's audio when it reaches it; its charge goes now,
    // since the next stream may refill the whole buffer first (see handle_stream_clear()).
    this->sync_task->inbound().release_charges();
    this->enqueue_stream_event(PlayerStreamCallbackType::STREAM_END, generation, 0);
}

void PlayerRole::Impl::handle_stream_clear() {
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    // stream/clear is a seek within the active stream: the server flushes our buffered audio and
    // immediately resumes sending new audio with the same codec/params (no new stream/start). Tell
    // the sync task to discard buffered audio, then append a marker so it knows exactly where the
    // discarded (pre-seek) audio ends and the new audio begins. The flag is set before the marker
    // so the sync task starts draining (freeing ring space) before the marker is written.
    // No listener callback: a seek is not a stream lifecycle event for the consumer.
    this->sync_task->signal_stream_clear();
    // roles/player/v1.md "Player Buffer Accounting": the clear resets the server's count, so it
    // may refill the whole advertised buffer before the sync task discards the old audio. Release
    // the old audio's charge now so that refill is not dropped over quota.
    this->sync_task->inbound().release_charges();
    if (!this->sync_task->inbound().hand_local(
            nullptr, 0,
            {.data_len = 0, .serial = 0, .type = CHUNK_TYPE_STREAM_CLEAR_MARKER, .data_offset = 0},
            generation)) {
        // The marker couldn't be appended (no ring space). The sync task will
        // still drain to empty and apply the clear, but the pre-seek/post-seek boundary is lost,
        // so new audio may be discarded along with the old.
        SS_LOGW(TAG, "Failed to append stream/clear marker; seek boundary may be imprecise");
    }
}

void PlayerRole::Impl::handle_stream_clear_from(int64_t from_us) const {
    // roles/player/v1.md "stream/clear player": only the chunks at or after the cut go, and they
    // count as never sent, so returning them releases their charge before the server refills.
    // Codec headers stay listed: the clear does not change the stream's format.
    const size_t discarded =
        this->sync_task->inbound().discard_from(from_us, [](void* item, int64_t cut) {
            return SyncTask::chunk_type(item) == CHUNK_TYPE_ENCODED_AUDIO &&
                   SyncTask::server_timestamp(item) >= cut;
        });
    SS_LOGD(TAG, "Stream clear from %" PRId64 ": discarded %zu chunks", from_us, discarded);
    // The chunk the sync task already took is judged against the same cut there.
    this->sync_task->signal_stream_cut();
}

void PlayerRole::Impl::handle_server_command(const ServerCommandMessage& cmd) const {
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    if (!cmd.player.has_value()) {
        SS_LOGV(TAG, "Server command has no player commands");
        return;
    }
    this->event_state->command_slot.merge(
        [](ServerCommandMessage& current, ServerCommandMessage&& delta) {
            if (!delta.player.has_value()) {
                return;
            }
            if (!current.player.has_value()) {
                current.player = delta.player;
                return;
            }
            // Overlay individual optional fields so different command types
            // don't clobber each other when merged between drain ticks
            const auto& dp = delta.player.value();
            auto& cp = current.player.value();
            if (dp.volume.has_value()) {
                cp.volume = dp.volume;
            }
            if (dp.mute.has_value()) {
                cp.mute = dp.mute;
            }
            if (dp.output_delay_ms.has_value()) {
                cp.output_delay_ms = dp.output_delay_ms;
            }
        },
        ServerCommandMessage{cmd}, generation);
}

void PlayerRole::Impl::handle_set_multichannel_group(JsonVariantConst group) const {
    // Filled in place under the Inbox mutex, so the group is never copied on the protocol task
    this->event_state->multichannel_group_slot.update(
        [group](std::optional<MultichannelGroupState>& slot) {
            if (group.isNull()) {
                slot.reset();
            } else {
                read_multichannel_group(group, &slot.emplace());
            }
        });
}

void PlayerRole::Impl::on_stream_ring_event(const InboxEvent& event) {
    this->awaiting_sync_idle_events.push_back(event);
}

void PlayerRole::Impl::drain_events() {
    // The sync-idle note is taken before is_running() is read below, so an idle transition after
    // that read sets the bit again for the next drain.
    bool sync_idle_note = false;
    (void)this->event_state->sync_idle_slot.take(sync_idle_note);
    ServerCommandMessage cmd_msg{};
    bool have_command = false;
    take_current_payload(*this, this->event_state->command_slot, cmd_msg, have_command, TAG,
                         "server command");

    // --- Server command events (volume, mute, output delay) ---
    // Check each field independently since multiple command types may have been merged into one
    // inbox slot between drain ticks. roles/player/v1.md "server/command player object": a
    // command absent from the current supported_commands is ignored.
    if (have_command && cmd_msg.player.has_value()) {
        const ServerPlayerCommandObject& player_cmd = cmd_msg.player.value();

        if (player_cmd.volume.has_value() && !this->volume_adjustable) {
            SS_LOGD(TAG, "Ignoring volume: not in supported_commands");
        } else if (player_cmd.volume.has_value()) {
            this->update_volume(player_cmd.volume.value());
            if (this->listener) {
                this->listener->on_volume_changed(player_cmd.volume.value());
            }
        }

        if (player_cmd.mute.has_value() && !this->mute_adjustable) {
            SS_LOGD(TAG, "Ignoring mute: not in supported_commands");
        } else if (player_cmd.mute.has_value()) {
            this->update_muted(player_cmd.mute.value());
            if (this->listener) {
                this->listener->on_mute_changed(player_cmd.mute.value());
            }
        }

        const bool delay_advertised = this->output_delay_adjustable.load(std::memory_order_relaxed);
        if (player_cmd.output_delay_ms.has_value() && !delay_advertised) {
            SS_LOGD(TAG, "Ignoring set_output_delay: not in supported_commands");
        } else if (player_cmd.output_delay_ms.has_value()) {
            this->update_output_delay(player_cmd.output_delay_ms.value());
            if (this->listener) {
                this->listener->on_output_delay_changed(
                    this->output_delay_ms.load(std::memory_order_relaxed));
            }
        }
    }

    // --- A server's set_multichannel_group ---
    if (this->event_state->multichannel_group_slot.take(this->received_multichannel_group)) {
        this->apply_received_multichannel_group(true);
    }

    // --- Process awaiting sync idle events ---
    // Stream lifecycle arrivals (STREAM_START/STREAM_END) are appended directly to
    // awaiting_sync_idle_events by on_stream_ring_event(), called from the ring drain in
    // SendspinClient::drain_inbox() before role drain_events() runs each tick, so every event
    // pushed this tick is already in the vector below in FIFO arrival order.
    this->awaiting_sync_idle = false;
    if (!this->awaiting_sync_idle_events.empty()) {
        bool sync_idle = !this->sync_task->is_running();
        size_t processed = 0;
        for (const InboxEvent& event : this->awaiting_sync_idle_events) {
            const auto type = static_cast<PlayerStreamCallbackType>(event.code);
            if (type == PlayerStreamCallbackType::STREAM_END && !sync_idle) {
                // Wait for the sync task to go idle before firing this and anything after it. The
                // sync task writes sync_idle_slot when it does, which runs this drain again.
                this->awaiting_sync_idle = true;
                break;
            }

            switch (type) {
                case PlayerStreamCallbackType::STREAM_END:
                    // Only fire the callback when a stream is actually open: every teardown owes
                    // a STREAM_END (complete_teardown()), and a failed stream start enqueues one
                    // with no preceding START, so gating here keeps on_stream_end() paired 1:1
                    // with on_stream_start().
                    if (this->stream_active) {
                        this->stream_active = false;
                        if (this->listener) {
                            this->listener->on_stream_end();
                        }
                    }
                    if (this->high_performance_requested_for_playback) {
                        this->client->release_high_performance();
                        this->high_performance_requested_for_playback = false;
                    }
                    break;
                case PlayerStreamCallbackType::STREAM_START: {
                    // Request high-performance networking for playback (deferred from the
                    // protocol task's handle_stream_start so the listener callback and the
                    // pairing flag stay on the main thread)
                    if (!this->high_performance_requested_for_playback) {
                        this->client->acquire_high_performance();
                        this->high_performance_requested_for_playback = true;
                    }
                    // The params handle_stream_start() wrote with this START, taken under the
                    // START's own stamp: params a later teardown's next stream wrote while a
                    // callback above ran stay pending for that stream's START. A START left without
                    // its own params keeps the previous ones.
                    PlayerStreamParams stream_params;
                    if (this->event_state->stream_params_slot.take_stamped(stream_params,
                                                                           event.epoch)) {
                        // Complete: handle_stream_start() writes only params it handed on
                        this->stream_info = {
                            .codec = stream_params.codec.value_or(SendspinCodecFormat{}),
                            .sample_rate = stream_params.sample_rate.value_or(0),
                            .channels = stream_params.channels.value_or(0),
                            .bit_depth = stream_params.bit_depth.value_or(0)};
                    }
                    this->stream_active = true;
                    if (this->listener) {
                        this->listener->on_stream_start();
                    }
                    this->sync_task->signal_stream_start(event.serial);
                    // The sync task sets TASK_RUNNING asynchronously after this signal, so the
                    // pre-loop snapshot is stale now: a STREAM_END later in this same batch must
                    // wait for the just-started task to drain
                    sync_idle = false;
                    break;
                }
            }
            ++processed;
        }

        if (processed > 0) {
            this->awaiting_sync_idle_events.erase(
                this->awaiting_sync_idle_events.begin(),
                this->awaiting_sync_idle_events.begin() + static_cast<ptrdiff_t>(processed));
        }
    }
}

void PlayerRole::Impl::cleanup() {
    // Flag the teardown before anything else: it stamps every event queued from here on, so a
    // START this teardown just invalidated is discarded (see cleanup_generation).
    const uint32_t generation =
        this->cleanup_generation.fetch_add(1, std::memory_order_acq_rel) + 1;

    // Return the items the sync task has not taken; one it takes before this carries the earlier
    // stamp, which its take() discards.
    this->sync_task->inbound().recall();

    // End the current stream: the sync task drains and returns to idle. (Not signal_stream_clear():
    // that path is a seek within a live stream and expects a marker to follow.)
    this->sync_task->signal_stream_end(this->stream_ordinal);

    // Discard stale slot content. Stale ring-borne events (an in-flight STREAM_START/STREAM_END
    // queued before this teardown) need no per-queue ring reset either way: on the
    // connection-loss path SendspinClient::cleanup_connection_state()'s inbox.reset_events() has
    // already wiped them, and on the deactivation path, which leaves the ring alone for the roles
    // that stay active, they carry the generation this teardown just left behind and the drain
    // discards them (see event_is_current()).
    this->event_state->stream_params_slot.reset();
    this->event_state->command_slot.reset();

    push_event_or_log(this->inbox, InboxEventType::PLAYER_CLEARED, 0, TAG, "player cleared event",
                      generation);
}

void PlayerRole::Impl::complete_teardown() {
    // The lifecycle events the teardown overtook, replaced by the STREAM_END it owes the
    // listener. The drain fires it once the sync task, which cleanup() told to end the stream,
    // reads idle, and only when a stream is open (see the STREAM_END gate in drain_events()).
    this->awaiting_sync_idle_events.clear();
    this->awaiting_sync_idle_events.push_back(InboxEvent{
        InboxEventType::PLAYER_STREAM, static_cast<uint8_t>(PlayerStreamCallbackType::STREAM_END)});
    this->awaiting_sync_idle = false;
    if (this->high_performance_requested_for_playback) {
        this->client->release_high_performance();
        this->high_performance_requested_for_playback = false;
    }
}

// ============================================================================
// Impl: Helpers
// ============================================================================

void PlayerRole::Impl::enqueue_stream_event(PlayerStreamCallbackType event, uint32_t generation,
                                            uint16_t ordinal) const {
    // A dropped STREAM_START would leave the sync task waiting for its start signal forever;
    // a dropped STREAM_END would leave the consumer believing the stream is still active. Both
    // wedge the stream, so log the drop at ERROR (the helper defaults to WARN, which suits the
    // idempotent CLEARED events but understates a wedged player stream).
    push_event_or_log(
        this->inbox, InboxEventType::PLAYER_STREAM, static_cast<uint8_t>(event), TAG,
        event == PlayerStreamCallbackType::STREAM_START ? "STREAM_START" : "STREAM_END", generation,
        /*error_level=*/true, ordinal);
}

void PlayerRole::Impl::load_output_delay() {
    const std::optional<uint16_t> delay =
        this->persistence ? read_output_delay_blob(*this->persistence) : std::nullopt;
    if (delay.has_value()) {
        if (delay.value() <= MAX_OUTPUT_DELAY_MS) {
            this->output_delay_ms.store(delay.value(), std::memory_order_relaxed);
            SS_LOGI(TAG, "Loaded output delay: %u ms", delay.value());
        } else {
            SS_LOGW(TAG, "Persisted output delay out of range (%u), ignoring", delay.value());
        }
    } else if (this->config.initial_output_delay_ms > 0) {
        const uint16_t initial =
            std::min(this->config.initial_output_delay_ms, MAX_OUTPUT_DELAY_MS);
        this->output_delay_ms.store(initial, std::memory_order_relaxed);
        SS_LOGI(TAG, "Using initial output delay from config: %u ms", initial);
    }
}

uint16_t PlayerRole::Impl::get_effective_output_delay_ms() const {
    return this->output_delay_adjustable.load(std::memory_order_relaxed)
               ? this->output_delay_ms.load(std::memory_order_relaxed)
               : 0;
}

void PlayerRole::Impl::load_multichannel_group() {
    if (!this->config.multichannel_group_adjustable || this->persistence == nullptr) {
        return;
    }
    if (this->persistence->read_blob(persistence_keys::MULTICHANNEL_GROUP,
                                     this->multichannel_group_blob) ==
        persistence_keys::MULTICHANNEL_GROUP_SIZE) {
        if (decode_multichannel_group(this->multichannel_group_blob, this->multichannel_group)) {
            return;
        }
        SS_LOGW(TAG, "Persisted multichannel group is malformed, ignoring");
    }
    // RAM is authoritative for this boot (SendspinPersistenceProvider::write_blob()), so a
    // provider that holds no group is given the one the player has.
    if (this->multichannel_group.has_value()) {
        this->persist_multichannel_group();
    }
}

bool PlayerRole::Impl::adopt_received_multichannel_group() {
    // roles/player/v1.md "Multichannel Groups": a group the player already holds costs no flash
    // write.
    if (this->received_multichannel_group == this->multichannel_group) {
        return false;
    }
    this->multichannel_group = this->received_multichannel_group;
    // While the client is stopped the role may hold a provider the platform has since removed or
    // replaced, so a group set then stays in RAM until start() stores it through the one selected.
    if (!this->multichannel_group_set_while_stopped) {
        this->persist_multichannel_group();
    }
    return true;
}

void PlayerRole::Impl::store_pending_multichannel_group() {
    if (this->event_state->multichannel_group_slot.take(this->received_multichannel_group)) {
        (void)this->adopt_received_multichannel_group();
    }
}

void PlayerRole::Impl::apply_received_multichannel_group(bool from_server) {
    // roles/player/v1.md "Multichannel Groups": persisted, then reported
    if (!this->adopt_received_multichannel_group()) {
        return;
    }
    this->client->publish_state();
    if (from_server && this->listener != nullptr) {
        // A role-owned copy rather than one on the main loop's stack (docs/conventions.md
        // "Embedded resource discipline"): a group the listener sets from inside the call takes
        // the setter's path, which never writes it.
        this->reported_multichannel_group = this->multichannel_group;
        this->listener->on_multichannel_group_changed(
            view_of(this->reported_multichannel_group, this->reported_speaker_views));
    }
}

void PlayerRole::Impl::persist_multichannel_group() {
    if (!this->config.multichannel_group_adjustable || this->persistence == nullptr) {
        return;
    }
    encode_multichannel_group(this->multichannel_group, this->multichannel_group_blob);
    if (!this->persistence->write_blob(persistence_keys::MULTICHANNEL_GROUP,
                                       this->multichannel_group_blob)) {
        SS_LOGW(TAG,
                "Failed to persist the multichannel group; the previous one returns at reboot");
    }
}

void PlayerRole::Impl::store_multichannel_group_if_changed() {
    if (!this->config.multichannel_group_adjustable || this->persistence == nullptr) {
        return;
    }
    if (this->persistence->read_blob(persistence_keys::MULTICHANNEL_GROUP,
                                     this->multichannel_group_blob) ==
            persistence_keys::MULTICHANNEL_GROUP_SIZE &&
        holds_multichannel_group(this->multichannel_group_blob, this->multichannel_group)) {
        return;
    }
    this->persist_multichannel_group();
}

std::optional<MultichannelGroup> PlayerRole::Impl::view_of(
    const std::optional<MultichannelGroupState>& group, SpeakerViews& speakers) {
    if (!group.has_value()) {
        return std::nullopt;
    }
    const auto& channels = group->channels;
    for (size_t i = 0; i < channels.size(); ++i) {
        speakers[i] = MultichannelSpeaker{.channel = channels[i].view()};
    }
    return MultichannelGroup{.id = group->id.view(),
                             .name = optional_view(group->name),
                             .speakers = std::span(speakers.data(), channels.size())};
}

std::optional<MultichannelGroup> PlayerRole::Impl::multichannel_group_view() {
    return view_of(this->multichannel_group, this->speaker_views);
}

void PlayerRole::Impl::encode_multichannel_group(const std::optional<MultichannelGroupState>& group,
                                                 PersistedMultichannelGroup& blob) {
    blob.fill(0);
    if (!group.has_value()) {
        return;
    }
    const auto put = [&blob](size_t offset, std::string_view text) {
        std::copy(text.begin(), text.end(), blob.begin() + static_cast<std::ptrdiff_t>(offset));
    };
    blob[0] = static_cast<uint8_t>(group->channels.size());
    put(GROUP_BLOB_ID, group->id.view());
    blob[GROUP_BLOB_NAME_LENGTH] = GROUP_BLOB_NO_NAME;
    if (group->name.has_value()) {
        blob[GROUP_BLOB_NAME_LENGTH] = static_cast<uint8_t>(group->name->view().size());
        put(GROUP_BLOB_NAME, group->name->view());
    }
    for (size_t i = 0; i < group->channels.size(); ++i) {
        const size_t offset = GROUP_BLOB_SPEAKERS + (i * GROUP_BLOB_SPEAKER_SIZE);
        blob[offset] = static_cast<uint8_t>(group->channels[i].view().size());
        put(offset + 1, group->channels[i].view());
    }
}

bool PlayerRole::Impl::holds_multichannel_group(
    const PersistedMultichannelGroup& blob, const std::optional<MultichannelGroupState>& group) {
    if (!group.has_value()) {
        return blob[0] == 0;
    }
    // Each length byte is compared before the text it bounds, so no view reaches past its field
    // Compared as bytes: a char above 0x7f is negative where char is signed
    const auto holds = [&blob](size_t offset, std::string_view text) {
        return std::equal(text.begin(), text.end(),
                          blob.begin() + static_cast<std::ptrdiff_t>(offset),
                          [](char text_byte, uint8_t blob_byte) {
                              return static_cast<uint8_t>(text_byte) == blob_byte;
                          });
    };
    if (blob[0] != group->channels.size() || !holds(GROUP_BLOB_ID, group->id.view())) {
        return false;
    }
    if (!group->name.has_value()) {
        if (blob[GROUP_BLOB_NAME_LENGTH] != GROUP_BLOB_NO_NAME) {
            return false;
        }
    } else if (blob[GROUP_BLOB_NAME_LENGTH] != group->name->view().size() ||
               !holds(GROUP_BLOB_NAME, group->name->view())) {
        return false;
    }
    for (size_t i = 0; i < group->channels.size(); ++i) {
        const size_t offset = GROUP_BLOB_SPEAKERS + (i * GROUP_BLOB_SPEAKER_SIZE);
        if (blob[offset] != group->channels[i].view().size() ||
            !holds(offset + 1, group->channels[i].view())) {
            return false;
        }
    }
    return true;
}

bool PlayerRole::Impl::decode_multichannel_group(const PersistedMultichannelGroup& blob,
                                                 std::optional<MultichannelGroupState>& out) {
    const auto text = [&blob](size_t offset, size_t length) {
        return std::string_view(reinterpret_cast<const char*>(blob.data() + offset), length);
    };
    const size_t speakers = blob[0];
    if (speakers == 0) {
        out.reset();
        return true;
    }
    // The blob's own bounds first, so no view reaches past its field
    const uint8_t name_length = blob[GROUP_BLOB_NAME_LENGTH];
    if (speakers > MAX_MULTICHANNEL_SPEAKERS ||
        (name_length != GROUP_BLOB_NO_NAME && name_length > MAX_FRIENDLY_NAME_BYTES)) {
        return false;
    }
    SpeakerViews speaker_views{};
    for (size_t i = 0; i < speakers; ++i) {
        const size_t offset = GROUP_BLOB_SPEAKERS + (i * GROUP_BLOB_SPEAKER_SIZE);
        if (blob[offset] > MAX_CHANNEL_BYTES) {
            return false;
        }
        speaker_views[i] = MultichannelSpeaker{.channel = text(offset + 1, blob[offset])};
    }
    const MultichannelGroup group{.id = text(GROUP_BLOB_ID, PEER_ID_SIZE),
                                  .name = name_length == GROUP_BLOB_NO_NAME
                                              ? std::nullopt
                                              : std::optional(text(GROUP_BLOB_NAME, name_length)),
                                  .speakers = std::span(speaker_views.data(), speakers)};
    // The rules update_multichannel_group() holds a group to
    if (!is_valid_multichannel_group(group)) {
        return false;
    }
    assign_multichannel_group(out.emplace(), group);
    return true;
}

void PlayerRole::Impl::persist_output_delay() const {
    if (this->persistence) {
        uint16_t delay = this->output_delay_ms.load(std::memory_order_relaxed);
        if (this->persistence->write_blob(
                persistence_keys::OUTPUT_DELAY,
                std::span(reinterpret_cast<const uint8_t*>(&delay), sizeof(delay)))) {
            SS_LOGD(TAG, "Persisted output delay: %u ms", delay);
        } else {
            SS_LOGW(TAG, "Failed to persist output delay");
        }
    }
}

}  // namespace sendspin
