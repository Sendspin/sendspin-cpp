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

/// PlayerRoleConfig as the player reports and enforces it: the timing parameters the player puts
/// in every client/state player object, and the supported-format list the spec constrains.
///
/// The role's Impl (PlayerRole's private impl_) is driven directly and no sync-task thread is
/// ever started, so nothing here races a background consumer: the encoded ring and the inbox hold
/// whatever a handler put there, and an item is taken as the sync thread would (SyncTask's
/// take_item()). The binary audio chunk header is parsed directly too. The binary dispatch tests
/// never start the client, so they publish and adopt each client/state snapshot and dispatch the
/// message themselves, reaching SendspinClient's protocol_task_, build_client_state(),
/// adopt_client_state(), connection_manager_ (its install_admitted()) and
/// process_binary_message(). The multichannel group tests that start the client stop its
/// protocol_task_ and hand a server's group to the role as the dispatch would
/// (impl_->handle_set_multichannel_group()): only the protocol task writes that slot.

#include "connection.h"
#include "connection_manager.h"
#include "fake_persistence.h"
#include "inbound_test_helpers.h"
#include "inbox.h"
#include "platform/time.h"
#include "player_role_impl.h"  // build_state_fields()
#include "protocol_messages.h"
#include "protocol_task.h"
#include "sync_task.h"
#include "transfer_buffer.h"
#include "visualizer_role_impl.h"
#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/player_role.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

namespace {

PlayerRoleConfig make_player_config() {
    PlayerRoleConfig config;
    config.audio_formats = {{SendspinCodecFormat::FLAC, 2, 44100, 16}};
    return config;
}

SendspinClientConfig make_client_config(const char* name) {
    SendspinClientConfig config;
    config.name = name;
    return config;
}

// The player object of the client/state the role would send, which only the protocol task builds.
ClientPlayerStateObject build_player_state(PlayerRole& player) {
    ClientStateMessage msg;
    player.impl_->build_state_fields(msg);
    EXPECT_TRUE(msg.player.has_value());
    return msg.player.value_or(ClientPlayerStateObject{});
}

}  // namespace

// ============================================================================
// Supported-format validation
// ============================================================================

// roles/player/v1.md "client/hello player@v1 support object": supported_formats is non-empty and
// a player MUST list either flac or pcm, the codecs every server supports. start() refuses a list
// that breaks the rule rather than advertising it, and refuses an opus entry in a build without the
// Opus decoder (SENDSPIN_ENABLE_OPUS), so the hello never advertises a codec it cannot decode. A
// stream/start may name only a listed format, so an entry is refused too without channels and a
// sample rate (one Opus decodes to for opus), with more than 8 channels (2 for opus), or for pcm and
// flac without a bit depth of 1 to 32 (opus ignores the depth).
TEST(PlayerRoleFormats, StartValidatesTheFormatList) {
#ifdef SENDSPIN_ENABLE_OPUS
    constexpr bool OPUS_DECODES = true;
#else
    constexpr bool OPUS_DECODES = false;
#endif
    const AudioSupportedFormatObject flac{SendspinCodecFormat::FLAC, 2, 44100, 16};
    const AudioSupportedFormatObject pcm{SendspinCodecFormat::PCM, 2, 44100, 16};
    const AudioSupportedFormatObject opus{SendspinCodecFormat::OPUS, 2, 48000, 16};
    struct Row {
        const char* name;
        std::vector<AudioSupportedFormatObject> formats;
        bool starts;
    };
    const Row rows[] = {
        {"empty list", {}, false},
        {"opus only", {opus}, false},
        {"Control: flac alone", {flac}, true},
        {"Control: pcm alone", {pcm}, true},
        {"opus beside pcm", {opus, pcm}, OPUS_DECODES},
        {"an entry without channels", {pcm, {SendspinCodecFormat::PCM, 0, 44100, 16}}, false},
        {"Control: an 8-channel entry", {pcm, {SendspinCodecFormat::FLAC, 8, 48000, 24}}, true},
        {"a 9-channel entry", {pcm, {SendspinCodecFormat::PCM, 9, 48000, 16}}, false},
        {"3-channel opus", {pcm, {SendspinCodecFormat::OPUS, 3, 48000, 16}}, false},
        {"opus at a rate it does not decode to",
         {pcm, {SendspinCodecFormat::OPUS, 2, 44100, 16}}, false},
        {"an entry without a sample rate", {pcm, {SendspinCodecFormat::FLAC, 2, 0, 16}}, false},
        {"an entry without a bit depth", {pcm, {SendspinCodecFormat::PCM, 2, 44100, 0}}, false},
        {"Control: a 32-bit entry", {pcm, {SendspinCodecFormat::PCM, 2, 44100, 32}}, true},
        {"an entry deeper than 32 bits", {pcm, {SendspinCodecFormat::FLAC, 2, 44100, 33}}, false},
        {"opus with no bit depth", {pcm, {SendspinCodecFormat::OPUS, 2, 48000, 0}}, OPUS_DECODES},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PlayerRoleConfig config;
        config.audio_formats = row.formats;
        SendspinClient client(make_client_config(row.name));
        client.add_player(std::move(config));
        EXPECT_EQ(client.start(), row.starts);
        if (client.is_started()) {
            client.stop();
        }
    }
}

// ============================================================================
// Timing parameters in client/state
// ============================================================================

// roles/player/v1.md "client/state player object": required_lead_time_ms and min_buffer_ms are
// reported in every player state object. The reported lead time follows the pipeline it
// describes, so raising the startup silence the sync task inserts raises what the server is
// asked to give, and a configured value below what the pipeline spends is raised to it: the
// server extends lead only toward the reported number, so reporting less than the truth
// truncates the stream start.
//
// The expected numbers are spelled out rather than re-derived with pipeline_lead_time_ms():
// that is the production formula, so re-running it here would report whatever the terms became.
// 150 is 25 ms of sync priming, 50 ms of default extra startup silence and 75 ms of pipeline
// start allowance.
TEST(PlayerRoleTimingParameters, ReportedLeadTimeIsTheLargerOfTheConfiguredValueAndThePipeline) {
    struct Row {
        const char* name;
        std::optional<uint16_t> configured_lead_ms;
        std::optional<uint16_t> configured_min_buffer_ms;
        std::optional<uint16_t> extra_startup_silence_ms;
        uint16_t expected_lead_ms;
        uint16_t expected_min_buffer_ms;
    };
    const Row rows[] = {
        {"Control: nothing configured reports the defaults", {}, {}, {}, 150, 500},
        {"configured values above the pipeline are reported unchanged", 321, 654, {}, 321, 654},
        {"startup silence raises the lead time", {}, {}, 400, 500, 500},
        {"configured lead below the pipeline is raised to it", 10, {}, 400, 500, 500},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PlayerRoleConfig player_config = make_player_config();
        player_config.required_lead_time_ms = row.configured_lead_ms;
        if (row.configured_min_buffer_ms.has_value()) {
            player_config.min_buffer_ms = *row.configured_min_buffer_ms;
        }
        if (row.extra_startup_silence_ms.has_value()) {
            player_config.extra_startup_silence_ms = *row.extra_startup_silence_ms;
        }

        SendspinClient client(make_client_config("player-timing"));
        auto& player = client.add_player(std::move(player_config));

        ClientPlayerStateObject state = build_player_state(player);
        EXPECT_EQ(state.required_lead_time_ms, row.expected_lead_ms);
        EXPECT_EQ(state.min_buffer_ms, row.expected_min_buffer_ms);
    }
}

// roles/player/v1.md "client/state player object": min_buffer_ms is 0-5000, and every client/state
// reports the configured value, so start() refuses one over the range rather than sending it.
TEST(PlayerRoleTimingParameters, StartRefusesAMinBufferOverTheSpecRange) {
    struct Row {
        const char* name;
        uint16_t min_buffer_ms;
        bool starts;
    };
    const Row rows[] = {
        {"Control: at the spec maximum", 5000, true},
        {"over the spec maximum", 5001, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PlayerRoleConfig config = make_player_config();
        config.min_buffer_ms = row.min_buffer_ms;
        SendspinClient client(make_client_config(row.name));
        client.add_player(std::move(config));
        EXPECT_EQ(client.start(), row.starts);
        if (client.is_started()) {
            client.stop();
        }
    }
}

// The timing parameters describe the pipeline, not the delay knob: an inadjustable delay reports
// 0 without touching them.
TEST(PlayerRoleTimingParameters, ReportedWhileOutputDelayIsNotAdjustable) {
    SendspinClient client(make_client_config("player-timing-inadjustable"));
    auto& player = client.add_player(make_player_config());
    player.update_output_delay(250);

    ClientPlayerStateObject state = build_player_state(player);
    EXPECT_EQ(state.output_delay_ms, 0);
    EXPECT_EQ(state.required_lead_time_ms,
              PlayerRoleConfig::pipeline_lead_time_ms(
                  PlayerRoleConfig::DEFAULT_EXTRA_STARTUP_SILENCE_MS));
    EXPECT_EQ(state.min_buffer_ms, PlayerRoleConfig::DEFAULT_MIN_BUFFER_MS);
}

// ============================================================================
// Supported commands in client/state
// ============================================================================

// volume and muted are reported only alongside their command. Rows leaving a knob unset check
// its default; the toggled row checks that re-enabling reports the stored value.
TEST(PlayerRoleSupportedCommands, EachAdjustableControlAddsItsCommandAndField) {
    using Cmd = SendspinPlayerCommand;
    struct Row {
        const char* name;
        std::optional<bool> volume;
        std::optional<bool> mute;
        bool delay;
        bool toggled;
        EnumSet<Cmd> commands;
    };
    const Row rows[] = {
        {"Control: defaults", std::nullopt, std::nullopt, false, false, {Cmd::VOLUME, Cmd::MUTE}},
        {"adjustable delay", std::nullopt, std::nullopt, true, false,
         {Cmd::VOLUME, Cmd::MUTE, Cmd::SET_OUTPUT_DELAY}},
        {"fixed volume", false, std::nullopt, false, false, {Cmd::MUTE}},
        {"fixed mute", std::nullopt, false, false, false, {Cmd::VOLUME}},
        {"fixed volume and mute", false, false, true, false, {Cmd::SET_OUTPUT_DELAY}},
        {"volume and mute re-enabled", true, true, false, true, {Cmd::VOLUME, Cmd::MUTE}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinClient client(make_client_config("player-commands"));
        auto& player = client.add_player(make_player_config());
        player.update_volume(40);
        player.update_muted(true);
        if (row.toggled) {
            player.set_volume_adjustable(false);
            player.set_mute_adjustable(false);
        }
        if (row.volume.has_value()) {
            player.set_volume_adjustable(row.volume.value());
        }
        if (row.mute.has_value()) {
            player.set_mute_adjustable(row.mute.value());
        }
        player.set_output_delay_adjustable(row.delay);

        const bool volume_reported = row.volume.value_or(true);
        const bool mute_reported = row.mute.value_or(true);
        ClientPlayerStateObject state = build_player_state(player);
        EXPECT_EQ(state.supported_commands, row.commands);
        EXPECT_EQ(state.volume, volume_reported ? std::optional<uint8_t>(40) : std::nullopt);
        EXPECT_EQ(state.muted, mute_reported ? std::optional<bool>(true) : std::nullopt);
    }
}

// ============================================================================
// Audio chunk header
// ============================================================================

// roles/player/v1.md "Audio Chunks (Binary)": bytes 1-8 timestamp, bytes 9-12 send_ahead, the
// encoded audio frame from byte 13. The message type byte is already stripped here, so the
// header is the first 12 bytes.
TEST(PlayerAudioChunk, HeaderSplitsTimestampFromTheEncodedFrame) {
    const std::vector<uint8_t> chunk = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x42, 0x40,  // timestamp = 1000000
        0x00, 0x01, 0x86, 0xA0,                          // send_ahead = 100000
        0xDE, 0xAD, 0xBE, 0xEF,                          // encoded audio
    };

    auto parsed = PlayerRole::Impl::parse_audio_chunk(chunk.data(), chunk.size());
    ASSERT_TRUE(parsed.has_value());
    // A parser reading the timestamp anywhere but bytes 0-7 would pick up send_ahead bytes.
    EXPECT_EQ(parsed->timestamp_us, 1000000);
    ASSERT_EQ(parsed->audio_len, 4u);
    EXPECT_EQ(parsed->audio, chunk.data() + 12) << "the encoded frame starts past send_ahead";
    EXPECT_EQ(std::vector<uint8_t>(parsed->audio, parsed->audio + parsed->audio_len),
              (std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));
}

// A negative timestamp round-trips as a signed value rather than a huge unsigned one.
TEST(PlayerAudioChunk, TimestampIsSigned) {
    const std::vector<uint8_t> chunk = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,  // timestamp = -2
        0xFF, 0xFF, 0xFF, 0xFF,                          // send_ahead saturated
        0x01,
    };

    auto parsed = PlayerRole::Impl::parse_audio_chunk(chunk.data(), chunk.size());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->timestamp_us, -2);
    EXPECT_EQ(parsed->audio_len, 1u);
}

// A chunk with a complete header but no audio after it is still a parsed header: the empty
// frame is what the caller rejects, not the header length.
TEST(PlayerAudioChunk, HeaderWithNoAudioParsesToAnEmptyFrame) {
    const std::vector<uint8_t> chunk(12, 0x00);

    auto parsed = PlayerRole::Impl::parse_audio_chunk(chunk.data(), chunk.size());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->audio_len, 0u);
}

// A chunk too short to hold the 12-byte header is rejected. Eleven bytes is the interesting
// case: it holds a whole timestamp, so a parser that only checked for the timestamp would
// accept it and hand the codec three bytes of send_ahead.
TEST(PlayerAudioChunk, ShortChunkIsRejected) {
    const std::vector<uint8_t> chunk(16, 0x00);
    for (size_t len = 0; len < 12; ++len) {
        EXPECT_FALSE(PlayerRole::Impl::parse_audio_chunk(chunk.data(), len).has_value())
            << "len=" << len;
    }
    // Control: one more byte makes the header complete.
    EXPECT_TRUE(PlayerRole::Impl::parse_audio_chunk(chunk.data(), 12).has_value());
}

// ============================================================================
// Teardown generation: handlers stamp what they queue with the generation the
// dispatch loaded, and the drains and the sync task discard a stale stamp
// ============================================================================

namespace {

// Binds the sync task's item list to a created `ring` the way SyncTask::start() does, without
// starting its thread, so what a handler handed over stays on the list to be read.
void bind_items(PlayerRole::Impl& impl, InboundRing& ring) {
    EXPECT_TRUE(impl.sync_task->init(&impl));
    EXPECT_TRUE(impl.sync_task->inbound().bind(&ring, InboundHolder::PLAYER));
}

// A PlayerRole::Impl whose item list is bound to a ring of its own but whose sync-task thread was
// never started, bound to its own Inbox. Nothing drains the list or the inbox, so what a handler
// queued, or did not, is directly observable; a running task would discard idle-time audio and
// make the list say nothing either way. Heap-allocated with program lifetime (static deques,
// mirroring make_impl() in test_visualizer_role.cpp): Impl holds atomics, so it is neither
// copyable nor movable, and it keeps a raw SendspinClient* that must outlive it.
/// @param ring A created ring to bind to, or nullptr for one of its own.
std::unique_ptr<PlayerRole::Impl> make_impl(InboundRing* ring = nullptr) {
    static std::deque<SendspinClient> clients;
    static std::deque<Inbox> inboxes;
    static std::deque<InboundRing> rings;

    // Every format the tests in this file stream, since a stream/start may name only a listed one.
    PlayerRoleConfig config;
    config.audio_formats = {
        {SendspinCodecFormat::PCM, 2, 44100, 16},  {SendspinCodecFormat::PCM, 2, 48000, 24},
        {SendspinCodecFormat::PCM, 1, 48000, 24},  {SendspinCodecFormat::PCM, 1, 48000, 16},
        {SendspinCodecFormat::PCM, 1, 96000, 16},  {SendspinCodecFormat::FLAC, 2, 44100, 16},
        {SendspinCodecFormat::FLAC, 2, 44100, 24},
#ifdef SENDSPIN_ENABLE_OPUS
        {SendspinCodecFormat::OPUS, 2, 48000, 16},
#endif
    };
    clients.emplace_back(SendspinClientConfig{});
    auto impl = std::make_unique<PlayerRole::Impl>(std::move(config), &clients.back());
    inboxes.emplace_back();
    impl->attach_inbox(inboxes.back());
    if (ring == nullptr) {
        ring = &rings.emplace_back();
        create_test_ring(*ring);
    }
    bind_items(*impl, *ring);
    return impl;
}

// A stream/start player object the role can serve: PCM sends a synthesized codec header, so the
// blocking header send succeeds and the handler publishes the stream.
PlayerStreamParams pcm_stream_params() {
    PlayerStreamParams params;
    params.codec = SendspinCodecFormat::PCM;
    params.sample_rate = 44100;
    params.channels = 2;
    params.bit_depth = 16;
    return params;
}

ServerCommandMessage volume_command(uint8_t volume) {
    ServerPlayerCommandObject player_cmd;
    player_cmd.command = SendspinPlayerCommand::VOLUME;
    player_cmd.volume = volume;
    ServerCommandMessage cmd;
    cmd.player = player_cmd;
    return cmd;
}

// One audio chunk message as handle_binary receives it: the type byte, the 12-byte header (the
// server timestamp first) and a frame, the frame's first byte set to `marker`.
std::vector<uint8_t> audio_chunk(uint8_t marker = 0xDE, int64_t server_timestamp = 0) {
    std::vector<uint8_t> chunk{SENDSPIN_BINARY_PLAYER_AUDIO};
    for (int shift = 56; shift >= 0; shift -= 8) {
        chunk.push_back(static_cast<uint8_t>(static_cast<uint64_t>(server_timestamp) >> shift));
    }
    chunk.insert(chunk.end(), 4, 0x00);  // send_ahead
    chunk.insert(chunk.end(), {marker, 0xAD, 0xBE, 0xEF});
    return chunk;
}

// An admitted connection with inert transport calls, counting its closes; dispatch reaches a
// role only from the connection that owns it.
class AdmittedTestConnection : public SendspinConnection {
public:
    void start() override {}
    void disconnect(SendspinGoodbyeReason) override {}
    void close_transport_now() override {
        ++this->closes;
    }
    bool is_connected() const override {
        return true;
    }
    SsErr send_binary_message(const uint8_t*, size_t) override {
        return SsErr::OK;
    }
    SsErr send_text_message(const char* /*text*/, size_t /*len*/) override {
        return SsErr::OK;
    }

    int closes{0};
};

}  // namespace

// roles/player/v1.md "Audio Chunks (Binary)": the player discards incoming audio while the
// adopted client/state snapshot reports the client unavailable; a set_available() takes effect
// only once its snapshot is adopted. messaging.md "stream/start": it also discards audio on a
// connection without 'playback'. A discarded chunk's ring item stays with the dispatcher, for
// process_inbound() to return.
TEST(PlayerRoleAvailability, AudioIsDiscardedWhileUnavailableOrWithoutPlayback) {
    struct Row {
        const char* name;
        bool available_when_adopted;
        bool available_on_arrival;
        bool adopted_again;
        bool playback;
        bool queued;
    };
    const Row rows[] = {
        {"Control: available", true, true, false, true, true},
        {"unavailable", false, false, false, true, false},
        {"unavailable, snapshot not yet adopted", true, false, false, true, true},
        {"available again, snapshot not yet adopted", false, true, false, true, false},
        {"Control: available again, snapshot adopted", false, true, true, true, true},
        {"available, connection without playback", true, true, false, false, false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundRing ring;  // outlives the client, whose sync task holds a pointer to it
        create_test_ring(ring);
        SendspinClient client(make_client_config("player-availability"));
        PlayerRole::Impl& impl = *client.add_player(make_player_config()).impl_;
        bind_items(impl, ring);
        auto adopt_snapshot = [&client] {
            client.protocol_task_->publish_state(client.build_client_state());
            client.adopt_client_state();
        };

        client.set_available(row.available_when_adopted);
        adopt_snapshot();
        client.set_available(row.available_on_arrival);
        if (row.adopted_again) {
            adopt_snapshot();
        }

        auto conn = std::make_shared<AdmittedTestConnection>();
        conn->apply_server_activate(
            row.playback ? ActivitySet{SendspinActivity::PLAYBACK} : ActivitySet{},
            ActiveRoles{"player@v1"}, std::nullopt, std::nullopt);
        client.connection_manager_->install_admitted(conn, role_mask_bit(SendspinRole::PLAYER));

        InboundMessage message = receive_into_ring(ring, audio_chunk(), 0);
        client.process_binary_message(*conn, message);
        EXPECT_EQ(!impl.sync_task->inbound().items().is_empty(), row.queued);
        EXPECT_EQ(message.item != nullptr, !row.queued);
        if (message.item != nullptr) {
            ring.return_item(message.item);
        }
    }
}

// roles/player/v1.md "Audio Chunks (Binary)", roles/visualizer/v1.md "Visualization Data
// (Binary)" and roles/artwork/v1.md "Artwork (Binary)": an audio message shorter than 13 bytes, a
// visualization message shorter than 9, or an artwork message shorter than 2 closes the connection, and so does one whose payload the role would discard, the client
// unavailable or the connection without 'playback' (messaging.md "Communication": a discarded
// payload still gets the role's required message checks). A message for a role inactive on the
// connection is discarded unchecked (messaging.md "server/activate"), and so is one with a type
// roles/visualizer/v1.md reserves (messaging.md "Communication": a binary message type the client
// does not implement is ignored). The visualizer and artwork roles are never started, so they have no
// stream.
TEST(BinaryMessageLength, AShortMessageForAnActiveRoleClosesTheConnection) {
    constexpr uint8_t PLAYER = SENDSPIN_BINARY_PLAYER_AUDIO;
    constexpr uint8_t LOUDNESS = SENDSPIN_BINARY_VISUALIZER_LOUDNESS;
    constexpr uint8_t ARTWORK = SENDSPIN_BINARY_ARTWORK_IMAGE;
    struct Row {
        const char* name;
        SendspinRole role;
        uint8_t type;
        size_t len;
        bool active;
        bool available;
        bool playback;
        bool sync_task_running;
        bool closes;
    };
    const Row rows[] = {
        {"player one byte short", SendspinRole::PLAYER, PLAYER, 12, true, true, true, true, true},
        {"player one byte short, unavailable", SendspinRole::PLAYER, PLAYER, 12, true, false, true,
         true, true},
        {"player one byte short, without playback", SendspinRole::PLAYER, PLAYER, 12, true, true,
         false, true, true},
        {"player one byte short, sync task not running", SendspinRole::PLAYER, PLAYER, 12, true,
         true, true, false, true},
        {"player one byte short, role inactive", SendspinRole::PLAYER, PLAYER, 12, false, true, true,
         true, false},
        {"Control: player header with no frame", SendspinRole::PLAYER, PLAYER, 13, true, true, true,
         true, false},
        {"Control: player header with no frame, unavailable", SendspinRole::PLAYER, PLAYER, 13,
         true, false, true, true, false},
        {"Control: player header with no frame, without playback", SendspinRole::PLAYER, PLAYER,
         13, true, true, false, true, false},
        {"visualizer one byte short, no stream", SendspinRole::VISUALIZER, LOUDNESS, 8, true, true,
         true, true, true},
        {"visualizer one byte short, role inactive", SendspinRole::VISUALIZER, LOUDNESS, 8, false,
         true, true, true, false},
        {"Control: visualizer timestamp with no data, no stream", SendspinRole::VISUALIZER,
         LOUDNESS, 9, true, true, true, true, false},
        {"reserved visualizer type with no timestamp", SendspinRole::VISUALIZER, 21, 1, true, true,
         true, true, false},
        {"artwork one byte short", SendspinRole::ARTWORK, ARTWORK, 1, true, true, true, true, true},
        {"artwork one byte short, role inactive", SendspinRole::ARTWORK, ARTWORK, 1, false, true,
         true, true, false},
        {"Control: artwork image part, no stream", SendspinRole::ARTWORK, ARTWORK, 2, true, true,
         true, true, false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundRing ring;  // outlives the client, whose sync task holds a pointer to it
        create_test_ring(ring);
        SendspinClient client(make_client_config("binary-message-length"));
        PlayerRole::Impl& impl = *client.add_player(make_player_config()).impl_;
        VisualizerRoleConfig visualizer_config;
        visualizer_config.stream.types = {VisualizerDataType::LOUDNESS};
        client.add_visualizer(std::move(visualizer_config));
        ArtworkRoleConfig artwork_config;
        artwork_config.preferred_formats.push_back(
            {SendspinImageSource::ALBUM, SendspinImageFormat::JPEG, 100, 100, false});
        client.add_artwork(std::move(artwork_config));
        if (row.sync_task_running) {
            bind_items(impl, ring);
        }
        client.set_available(row.available);
        client.protocol_task_->publish_state(client.build_client_state());
        client.adopt_client_state();

        // An active role is the connection's alone; an inactive one leaves it owning nothing.
        auto conn = std::make_shared<AdmittedTestConnection>();
        conn->apply_server_activate(
            row.playback ? ActivitySet{SendspinActivity::PLAYBACK} : ActivitySet{},
            row.active ? ActiveRoles{to_cstr(row.role)} : ActiveRoles{}, std::nullopt,
            std::nullopt);
        client.connection_manager_->install_admitted(conn,
                                                     row.active ? role_mask_bit(row.role) : 0);

        std::vector<uint8_t> bytes(row.len, 0x00);
        bytes[0] = row.type;
        InboundMessage message = message_over(bytes);
        client.process_binary_message(*conn, message);
        EXPECT_EQ(conn->closes, row.closes ? 1 : 0);
    }
}

// ============================================================================
// The shared inbound ring: zero-copy hand-off, holder quotas, clear marker, recall
// ============================================================================

namespace {

// A visualizer Impl whose drain list is bound to `ring` without its thread, its stream active
// with every defined wire type negotiated.
std::unique_ptr<VisualizerRole::Impl> make_visualizer(InboundRing& ring) {
    static std::deque<Inbox> inboxes;
    auto impl = std::make_unique<VisualizerRole::Impl>(VisualizerRoleConfig{}, nullptr);
    impl->attach_inbox(inboxes.emplace_back());
    impl->stream_active = true;
    impl->negotiated_types_mask = 0x1F;
    EXPECT_TRUE(impl->drain_task->inbound.bind(&ring, InboundHolder::VISUALIZER));
    return impl;
}

// One loudness frame as the visualizer's handle_binary receives it.
std::vector<uint8_t> loudness_frame() {
    std::vector<uint8_t> frame{SENDSPIN_BINARY_VISUALIZER_LOUDNESS};
    frame.insert(frame.end(), 8, 0x00);  // server timestamp
    frame.insert(frame.end(), {0x12, 0x34});
    return frame;
}

// Takes every item on the sync task's list, returning each to the ring, and reports the first
// encoded byte of each (the marker audio_chunk() put there; 0 for an item with no encoded bytes).
std::vector<uint8_t> take_all(PlayerRole::Impl& impl) {
    std::vector<uint8_t> markers;
    void* item = nullptr;
    while ((item = impl.sync_task->take_item(0)) != nullptr) {
        markers.push_back(SyncTask::encoded_size(item) > 0 ? SyncTask::encoded_data(item)[0] : 0);
        impl.sync_task->inbound().return_item(item);
    }
    return markers;
}

}  // namespace

// An audio chunk received into a ring item is decoded from that item: the sync task reads the
// frame and the server timestamp where the transport wrote and the protocol task decrypted them.
// A chunk outside any ring item (reassembled from Noise fragments, or received through the
// fallback buffer) is the one case that is copied, into an item of its own.
TEST(PlayerInboundHandOff, AChunkInARingItemIsDecodedInPlace) {
    struct Row {
        const char* name;
        bool in_ring_item;
    };
    const Row rows[] = {{"received into a ring item", true},
                        {"Control: outside a ring item, copied", false}};
    constexpr int64_t SERVER_TS = 0x0102030405060708;

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        InboundRing& ring = *impl->sync_task->inbound().ring();
        std::vector<uint8_t> chunk = audio_chunk(0xC1, SERVER_TS);
        InboundMessage message =
            row.in_ring_item ? receive_into_ring(ring, chunk, 7) : message_over(chunk, 7);
        const uint8_t* frame_in_message = message.data + 13;

        impl->handle_binary(message, true);
        take_in_ring_order(ring);
        EXPECT_EQ(message.item, nullptr) << "the role must take the item over, or never had one";

        void* item = impl->sync_task->take_item(0);
        ASSERT_NE(item, nullptr);
        const uint8_t* decoded_from = SyncTask::encoded_data(item);
        EXPECT_TRUE(in_ring_storage(ring, decoded_from));
        EXPECT_EQ(decoded_from == frame_in_message, row.in_ring_item)
            << "the frame was copied out of the item it arrived in";
        EXPECT_EQ(SyncTask::encoded_size(item), 4U);
        EXPECT_EQ(decoded_from[0], 0xC1);
        EXPECT_EQ(SyncTask::server_timestamp(item), SERVER_TS);
        impl->sync_task->inbound().return_item(item);
    }
}

// The ring is shared, and each holder's quota bounds what it may keep outstanding. A player past
// its quota drops the chunk with a warning, returning its item, while the visualizer, charged
// against its own quota on the same ring, keeps receiving. The codec header and the clear marker
// the protocol task writes itself are exempt: a server that overran the quota with audio still
// gets its stream started and its seek boundary placed, rather than a header refused into a
// STREAM_END.
TEST(PlayerInboundHandOff, AnOverQuotaPlayerDropsItsChunkWhileTheVisualizerKeepsFlowing) {
    struct Row {
        const char* name;
        size_t player_quota_chunks;
        bool header_and_marker;
        size_t player_items;
    };
    const Row rows[] = {
        {"Control: room for both chunks", 2, false, 2},
        {"room for one chunk", 1, false, 1},
        {"room for one chunk, held by the sync task: its codec header and clear marker still pass",
         1, true, 2},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundRing ring;
        create_test_ring(ring);
        auto player = make_impl(&ring);
        auto visualizer = make_visualizer(ring);

        InboundMessage first = receive_into_ring(ring, audio_chunk(0x01), 0);
        player->handle_binary(first, true);
        const size_t one_chunk = ring.quota(InboundHolder::PLAYER).outstanding();
        ASSERT_GT(one_chunk, 0U);
        ring.quota(InboundHolder::PLAYER).set_limit(row.player_quota_chunks * one_chunk);

        InboundMessage second = receive_into_ring(ring, audio_chunk(0x02), 0);
        player->handle_binary(second, true);
        EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(),
                  std::min<size_t>(2, row.player_quota_chunks) * one_chunk);
        void* held = nullptr;
        if (row.header_and_marker) {
            // A chunk the sync task holds keeps its charge through the clear, so the quota is
            // still full when the marker is handed over.
            held = player->sync_task->take_item(0);
            ASSERT_NE(held, nullptr);
            player->handle_stream_start({pcm_stream_params()});
            player->handle_stream_clear();
            take_in_ring_order(ring);
            EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(), one_chunk);
        }

        InboundMessage frame = receive_into_ring(ring, loudness_frame(), 0);
        visualizer->handle_binary(SENDSPIN_BINARY_VISUALIZER_LOUDNESS, frame);
        EXPECT_GT(ring.quota(InboundHolder::VISUALIZER).outstanding(), 0U)
            << "the player's quota stopped the visualizer";
        EXPECT_FALSE(visualizer->drain_task->inbound.items().is_empty());

        EXPECT_EQ(take_all(*player).size(), row.player_items);
        if (held != nullptr) {
            player->sync_task->inbound().return_item(held);
        }
        visualizer->drain_task->inbound.recall();
        EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(), 0U)
            << "a dropped chunk kept its charge";
        EXPECT_EQ(ring.quota(InboundHolder::VISUALIZER).outstanding(), 0U);
    }
}

// messaging.md "stream/clear": the sync task discards the audio buffered before the clear and
// keeps what the server sent after it. The marker the protocol task appends is the boundary for
// SyncTask's discard_to_clear_marker().
TEST(PlayerInboundHandOff, StreamClearDiscardsUpToItsMarker) {
    struct Row {
        const char* name;
        bool clear;
        std::vector<uint8_t> survivors;
    };
    const Row rows[] = {
        {"Control: no clear, the discard drains everything", false, {}},
        {"a clear between two chunks", true, {0x02}},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        InboundRing& ring = *impl->sync_task->inbound().ring();
        InboundMessage before = receive_into_ring(ring, audio_chunk(0x01), 0);
        impl->handle_binary(before, true);
        if (row.clear) {
            impl->handle_stream_clear();
            take_in_ring_order(ring);
        }
        InboundMessage after = receive_into_ring(ring, audio_chunk(0x02), 0);
        impl->handle_binary(after, true);

        SyncContext context;
        impl->sync_task->discard_to_clear_marker(context);
        EXPECT_EQ(take_all(*impl), row.survivors);
    }
}

// roles/player/v1.md "Player Buffer Accounting": a stream/clear or stream/end resets the server's
// count, so it may refill the whole buffer before the sync task discards the audio queued ahead
// of the boundary. The boundary releases that audio's charge at once, so the refill is kept, and
// the sync task's later return of the old items releases nothing twice. A stream/clear with
// from_timestamp removes only the chunks it discards from the count, so it frees exactly their
// share: here one chunk of the refill fits and the next is over the quota.
TEST(PlayerInboundHandOff, AStreamBoundaryFreesTheQuotaForTheRefillBehindIt) {
    enum class Boundary { NONE, CLEAR, CLEAR_FROM, END };
    struct Row {
        const char* name;
        Boundary boundary;
        std::vector<uint8_t> listed;
    };
    const Row rows[] = {
        {"Control: no boundary, the full quota drops the refill", Boundary::NONE, {0x01, 0x11}},
        // 0x00 is the clear marker, which carries no encoded bytes.
        {"stream/clear", Boundary::CLEAR, {0x01, 0x11, 0x00, 0x02, 0x12}},
        {"stream/clear from the second chunk", Boundary::CLEAR_FROM, {0x01, 0x02}},
        {"stream/end", Boundary::END, {0x01, 0x11, 0x02, 0x12}},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        InboundRing& ring = *impl->sync_task->inbound().ring();
        for (auto [marker, timestamp] : {std::pair<uint8_t, int64_t>{0x01, 100}, {0x11, 200}}) {
            InboundMessage old_chunk = receive_into_ring(ring, audio_chunk(marker, timestamp), 0);
            impl->handle_binary(old_chunk, true);
        }
        const size_t full = ring.quota(InboundHolder::PLAYER).outstanding();
        ASSERT_GT(full, 0U);
        ring.quota(InboundHolder::PLAYER).set_limit(full);

        if (row.boundary == Boundary::CLEAR) {
            impl->handle_stream_clear();
            take_in_ring_order(ring);
        } else if (row.boundary == Boundary::CLEAR_FROM) {
            impl->handle_stream_clear_from(200);
        } else if (row.boundary == Boundary::END) {
            impl->handle_stream_end();
        }
        for (uint8_t marker : {0x02, 0x12}) {
            InboundMessage refill = receive_into_ring(ring, audio_chunk(marker), 0);
            impl->handle_binary(refill, true);
        }

        EXPECT_EQ(take_all(*impl), row.listed);
        EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(), 0U)
            << "an item's charge was kept or released twice";
    }
}

// roles/player/v1.md "stream/clear player": a stream/clear with from_timestamp discards only the
// listed chunks at or after it and keeps the earlier ones playing, and the chunks sent after it
// follow them. A codec header in the discarded stretch stays, since the clear does not change the
// stream's format. Each item taken is reported by its frame's first byte, 0xFF for the header.
TEST(PlayerInboundHandOff, StreamClearFromKeepsTheChunksBeforeItsCut) {
    constexpr uint8_t HEADER = 0xFF;
    struct Row {
        const char* name;
        std::optional<int64_t> cut;
        std::vector<uint8_t> taken;
    };
    const Row rows[] = {
        {"Control: no clear", std::nullopt, {0x01, 0x02, HEADER, 0x03, 0x04}},
        {"Control: a cut after every chunk discards none", 400, {0x01, 0x02, HEADER, 0x03, 0x04}},
        {"a cut at the last chunk", 300, {0x01, 0x02, HEADER, 0x04}},
        {"a cut ahead of the header", 200, {0x01, HEADER, 0x04}},
        {"a cut before every chunk", 0, {HEADER, 0x04}},
        // The PCM header's bytes read as a negative timestamp, so only this cut would reach it
        // without the chunk-type check.
        {"a cut at the earliest timestamp", INT64_MIN, {HEADER, 0x04}},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        InboundRing& ring = *impl->sync_task->inbound().ring();
        const auto receive = [&](uint8_t marker, int64_t timestamp) {
            InboundMessage message = receive_into_ring(ring, audio_chunk(marker, timestamp), 0);
            impl->handle_binary(message, true);
        };
        receive(0x01, 100);
        receive(0x02, 200);
        impl->handle_stream_start({pcm_stream_params()});
        take_in_ring_order(ring);
        receive(0x03, 300);
        if (row.cut.has_value()) {
            impl->handle_stream_clear_from(*row.cut);
        }
        receive(0x04, row.cut.value_or(400));

        std::vector<uint8_t> taken;
        while (void* item = impl->sync_task->take_item(0)) {
            taken.push_back(SyncTask::chunk_type(item) == CHUNK_TYPE_ENCODED_AUDIO
                                ? SyncTask::encoded_data(item)[0]
                                : HEADER);
            impl->sync_task->inbound().return_item(item);
        }
        EXPECT_EQ(taken, row.taken);
        EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(), 0U)
            << "an item's charge was kept or released twice";
    }
}

// A teardown (a dropped connection, a removed role, stop()) moves the role's generation on, and
// the old stream's audio never plays: cleanup() recalls what the sync task has not taken,
// returning it and its quota charge to the ring, and an item the sync task takes between the
// generation bump and the recall is dropped by its generation stamp and returned the same way.
// That window has no observable trigger, so its row moves the generation on directly
// (cleanup_generation), leaving the items listed.
TEST(PlayerInboundHandOff, ATeardownRecallsTheItemsTheSyncTaskHasNotTaken) {
    enum class Teardown { NONE, CLEANUP, GENERATION_ONLY };
    struct Row {
        const char* name;
        Teardown teardown;
        size_t listed_before_take;
        size_t delivered;
    };
    const Row rows[] = {
        {"Control: no teardown", Teardown::NONE, 2, 2},
        {"torn down, recalled by cleanup()", Teardown::CLEANUP, 0, 0},
        {"taken by the sync task before the recall", Teardown::GENERATION_ONLY, 2, 0},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        InboundRing& ring = *impl->sync_task->inbound().ring();
        for (uint8_t marker : {0x01, 0x02}) {
            InboundMessage message = receive_into_ring(ring, audio_chunk(marker), 0);
            impl->handle_binary(message, true);
        }
        if (row.teardown == Teardown::CLEANUP) {
            impl->cleanup();
        } else if (row.teardown == Teardown::GENERATION_ONLY) {
            impl->cleanup_generation.fetch_add(1, std::memory_order_acq_rel);
        }

        EXPECT_EQ(impl->sync_task->inbound().items().is_empty(), row.listed_before_take == 0);
        // Taken under the live generation, as the sync task would: a recalled or stale item is
        // not delivered, and an item left over is.
        EXPECT_EQ(take_all(*impl).size(), row.delivered);
        EXPECT_EQ(ring.quota(InboundHolder::PLAYER).outstanding(), 0U)
            << "an item of the torn-down stream kept its charge";
    }
}

// A server command the drain takes is applied only if it was admitted under the role's current
// generation: one stamped before a teardown (taken by a drain on the far side of it) is dropped,
// not applied after the stream it belonged to was torn down. The slot (event_state's
// command_slot) is written with the old stamp directly, the payload a drain that took it before
// the teardown would hold; no observable call stages that interleaving on demand.
TEST(PlayerTeardownGeneration, ACommandStampedBeforeATeardownIsNotApplied) {
    struct Row {
        const char* name;
        bool stale;
        uint8_t expected_volume;
    };
    const Row rows[] = {{"Control: stamped with the current generation", false, 70},
                        {"stamped before the teardown", true, 0}};
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        const uint32_t before = impl->cleanup_generation.load();
        impl->cleanup();
        impl->event_state->command_slot.write(volume_command(70),
                                              row.stale ? before : impl->cleanup_generation.load());

        impl->drain_events();

        EXPECT_EQ(impl->volume, row.expected_volume);
    }
}

// roles/player/v1.md "client/hello player@v1 support object": the server fills buffer_capacity
// with encoded frames, and each frame costs the quota its stored size in the inbound ring, so the
// player's advertisement starts from the share that holds frames at the smallest chunk size: two
// thirds of its quota (a 160-byte frame stores in 232 bytes). The server's flow control is sized
// from this number, so the share is spelled out rather than bounded. The hello advertises it
// capped at the ring's largest item, which only a run has; ClientLifecycle's ring-size table
// covers the capped value.
TEST(PlayerHello, TheAdvertisedShareOfTheQuotaHoldsEncodedFrames) {
    struct Row {
        const char* name;
        size_t quota;
        size_t advertised;
    };
    const Row rows[] = {
        {"default quota", 1000000, 666666},
        {"a quota divisible by three", 600000, 400000},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinClient client(make_client_config("player-hello-share"));
        PlayerRoleConfig config = make_player_config();
        config.audio_buffer_capacity = row.quota;
        PlayerRole::Impl& impl = *client.add_player(std::move(config)).impl_;
        EXPECT_EQ(impl.buffer_capacity_share(), row.advertised);
    }
}

// roles/player/v1.md "stream/start player object" ignores bit_depth for opus, which decodes to
// 16-bit samples whatever the server sent. The codec header the sync task decodes with and the
// params stream_info() reports both carry the decoded depth.
TEST(PlayerStreamStart, BitDepthIsTheDecodedDepth) {
    struct Row {
        const char* name;
        SendspinCodecFormat codec;
        uint8_t decoded_bit_depth;
    };
    const Row rows[] = {
        {"Control: pcm keeps the server's depth", SendspinCodecFormat::PCM, 24},
#ifdef SENDSPIN_ENABLE_OPUS
        {"opus publishes the decoder's depth", SendspinCodecFormat::OPUS, 16},
#endif
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        PlayerStreamParams params = pcm_stream_params();
        params.codec = row.codec;
        params.sample_rate = 48000;
        params.bit_depth = 24;
        impl->handle_stream_start({params});

        void* header_item = impl->sync_task->take_item(0);
        ASSERT_NE(header_item, nullptr);
        DummyHeader header{};
        ASSERT_EQ(SyncTask::encoded_size(header_item), sizeof(header));
        std::memcpy(&header, SyncTask::encoded_data(header_item), sizeof(header));
        impl->sync_task->inbound().return_item(header_item);
        EXPECT_EQ(header.bits_per_sample, row.decoded_bit_depth);

        PlayerStreamParams published;
        uint32_t generation = 0;
        ASSERT_TRUE(impl->event_state->stream_params_slot.take(published, generation));
        EXPECT_EQ(published.bit_depth, row.decoded_bit_depth);
    }
}

// roles/player/v1.md "stream/start player object": the format MUST be one the player listed, so a
// stream/start naming any other is refused before anything of its stream reaches the sync task or
// the main loop. The opus row of BitDepthIsTheDecodedDepth covers the bit depth opus ignores.
TEST(PlayerStreamStart, AFormatThePlayerDidNotListIsRefused) {
    struct Row {
        const char* name;
        uint32_t sample_rate;
        uint8_t channels;
        uint8_t bit_depth;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: a listed format", 44100, 2, 16, true},
        {"another sample rate", 32000, 2, 16, false},
        {"another channel count", 44100, 6, 16, false},
        {"another bit depth", 44100, 2, 8, false},
        {"a format listed only for opus", 48000, 2, 16, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        PlayerStreamParams params = pcm_stream_params();
        params.sample_rate = row.sample_rate;
        params.channels = row.channels;
        params.bit_depth = row.bit_depth;
        impl->handle_stream_start({params});

        void* header_item = impl->sync_task->take_item(0);
        EXPECT_EQ(header_item != nullptr, row.accepted);
        if (header_item != nullptr) {
            impl->sync_task->inbound().return_item(header_item);
        }
        PlayerStreamParams published;
        uint32_t generation = 0;
        EXPECT_EQ(impl->event_state->stream_params_slot.take(published, generation), row.accepted);
    }
}

namespace {

// A FLAC codec header as stream/start carries it: "fLaC", a last STREAMINFO block header, and a
// STREAMINFO (RFC 9639 section 8.2) of 4096-sample blocks in the given format, its MD5 left
// distinct so a copy that drops or moves a byte shows.
FlacCodecHeader flac_codec_header(uint32_t sample_rate, uint8_t channels, uint8_t bits) {
    FlacCodecHeader header{'f', 'L', 'a', 'C', 0x80, 0x00, 0x00, 0x22, 0x10, 0x00, 0x10, 0x00};
    header[18] = static_cast<uint8_t>(sample_rate >> 12);
    header[19] = static_cast<uint8_t>(sample_rate >> 4);
    header[20] = static_cast<uint8_t>(((sample_rate & 0x0FU) << 4) | ((channels - 1U) << 1) |
                                      ((bits - 1U) >> 4));
    header[21] = static_cast<uint8_t>((bits - 1U) << 4);
    for (size_t i = 26; i < header.size(); ++i) {
        header[i] = static_cast<uint8_t>(i);
    }
    return header;
}

}  // namespace

// roles/player/v1.md "Codec framing": the sync task's FLAC decoder starts from the codec header the
// parse decoded, so the item it takes holds exactly those bytes, typed as a FLAC header.
TEST(PlayerStreamStart, FlacHandsTheParsedHeaderToTheSyncTask) {
    auto impl = make_impl();
    PlayerStreamPayload payload{pcm_stream_params()};
    payload.params.codec = SendspinCodecFormat::FLAC;
    const FlacCodecHeader header = flac_codec_header(44100, 2, 16);
    payload.flac_header = header;
    impl->handle_stream_start(payload);

    void* header_item = impl->sync_task->take_item(0);
    ASSERT_NE(header_item, nullptr);
    EXPECT_EQ(inbound_item_header(header_item)->type, CHUNK_TYPE_FLAC_HEADER);
    ASSERT_EQ(SyncTask::encoded_size(header_item), header.size());
    EXPECT_EQ(std::memcmp(SyncTask::encoded_data(header_item), header.data(), header.size()), 0);
    impl->sync_task->inbound().return_item(header_item);
}

// The FLAC decoder takes its format from STREAMINFO, not from stream/start's fields, so a header
// that describes another format than the listed one the message names is refused: the sink would
// get the unlisted one. A 20-bit stream announced as 24 matches, since each write reports the
// container depth.
TEST(PlayerStreamStart, AFlacHeaderMustDescribeTheAnnouncedFormat) {
    struct Row {
        const char* name;
        FlacCodecHeader header;
        uint8_t announced_bit_depth;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: the announced format", flac_codec_header(44100, 2, 16), 16, true},
        {"another sample rate", flac_codec_header(48000, 2, 16), 16, false},
        {"another channel count", flac_codec_header(44100, 1, 16), 16, false},
        {"a deeper stream", flac_codec_header(44100, 2, 24), 16, false},
        {"a 20-bit stream announced as 24", flac_codec_header(44100, 2, 20), 24, true},
        {"a 16-bit stream announced as 24", flac_codec_header(44100, 2, 16), 24, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto impl = make_impl();
        PlayerStreamPayload payload{pcm_stream_params()};
        payload.params.codec = SendspinCodecFormat::FLAC;
        payload.params.bit_depth = row.announced_bit_depth;
        payload.flac_header = row.header;
        impl->handle_stream_start(payload);

        void* header_item = impl->sync_task->take_item(0);
        EXPECT_EQ(header_item != nullptr, row.accepted);
        if (header_item != nullptr) {
            impl->sync_task->inbound().return_item(header_item);
        }
    }
}

// ============================================================================
// Output delay: spec clamp, write avoidance, and the persisted-value range
// ============================================================================

namespace {

// roles/player/v1.md "client/state player object": output_delay_ms is at most 5000. Spelled out
// rather than read from the production constant, which is what the clamp is being checked against.
constexpr uint16_t SPEC_MAX_OUTPUT_DELAY_MS = 5000;

// The OUTPUT_DELAY blob holding `delay_ms`: a native uint16_t.
std::vector<uint8_t> delay_blob(uint16_t delay_ms) {
    std::vector<uint8_t> blob(sizeof(delay_ms));
    std::memcpy(blob.data(), &delay_ms, sizeof(delay_ms));
    return blob;
}

// A started client whose player persists through `provider`, with the delay knob adjustable so
// get_output_delay_ms() reports the stored value rather than 0.
struct DelayClient {
    explicit DelayClient(InMemoryPersistenceProvider& provider, uint16_t initial_delay_ms = 0)
        : client(make_client_config("player-output-delay")) {
        this->client.set_persistence_provider(&provider);
        PlayerRoleConfig config;
        config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
        config.initial_output_delay_ms = initial_delay_ms;
        this->player = &this->client.add_player(std::move(config));
        EXPECT_TRUE(this->client.start());
        this->player->set_output_delay_adjustable(true);
    }
    ~DelayClient() {
        this->client.stop();
    }

    SendspinClient client;
    PlayerRole* player{nullptr};
};

// The stored delay, or nullopt when no blob of the OUTPUT_DELAY size is stored.
std::optional<uint16_t> persisted_delay(const InMemoryPersistenceProvider& provider) {
    auto blob = provider.blob(persistence_keys::OUTPUT_DELAY);
    if (!blob.has_value() || blob->size() != sizeof(uint16_t)) {
        return std::nullopt;
    }
    uint16_t delay_ms = 0;
    std::memcpy(&delay_ms, blob->data(), sizeof(delay_ms));
    return delay_ms;
}

}  // namespace

// roles/player/v1.md "client/state player object": volume is 0-100, so a consumer value above
// that is reported at the maximum.
TEST(PlayerRoleVolume, ValueOverTheSpecMaximumIsClamped) {
    struct Row {
        uint8_t requested;
        uint8_t reported;
    };
    for (const Row& row : {Row{0, 0}, Row{100, 100}, Row{101, 100}, Row{255, 100}}) {
        SCOPED_TRACE(static_cast<int>(row.requested));
        auto impl = make_impl();
        impl->update_volume(row.requested);
        ClientStateMessage state;
        impl->build_state_fields(state);
        ASSERT_TRUE(state.player.has_value());
        EXPECT_EQ(state.player->volume, row.reported);
    }
}

// roles/player/v1.md "server/command player object": an unadvertised volume or mute command
// reaches neither the listener nor the stored value.
TEST(PlayerRoleSupportedCommands, VolumeAndMuteCommandsAreIgnoredUnlessAdvertised) {
    class LevelListener : public PlayerRoleListener {
    public:
        size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                               uint32_t /*timeout_ms*/) override {
            return pcm.size();
        }
        void on_volume_changed(uint8_t volume) override {
            this->volumes.push_back(volume);
        }
        void on_mute_changed(bool muted) override {
            this->mutes.push_back(muted);
        }
        std::vector<uint8_t> volumes;
        std::vector<bool> mutes;
    };
    struct Row {
        const char* name;
        bool volume;
        bool mute;
    };
    const Row rows[] = {
        {"Control: both advertised", true, true},
        {"volume not advertised", false, true},
        {"mute not advertised", true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        LevelListener listener;  // Outlives the role that holds it
        SendspinClient client(make_client_config("player-command-gate"));
        auto& player = client.add_player(make_player_config());
        player.set_listener(&listener);
        player.set_volume_adjustable(row.volume);
        player.set_mute_adjustable(row.mute);

        ServerPlayerCommandObject player_cmd;
        player_cmd.command = SendspinPlayerCommand::VOLUME;
        player_cmd.volume = 70;
        player_cmd.mute = true;
        ServerCommandMessage cmd;
        cmd.player = player_cmd;
        player.impl_->handle_server_command(cmd);
        player.impl_->drain_events();

        EXPECT_EQ(listener.volumes, row.volume ? std::vector<uint8_t>{70} : std::vector<uint8_t>{});
        EXPECT_EQ(listener.mutes, row.mute ? std::vector<bool>{true} : std::vector<bool>{});
        EXPECT_EQ(player.get_volume(), row.volume ? 70 : 0);
        EXPECT_EQ(player.get_muted(), row.mute);
    }
}

// roles/player/v1.md "server/command player object": set_output_delay is only honored while the
// player advertises it in supported_commands, which the consumer sees as on_output_delay_changed().
TEST(PlayerRoleOutputDelay, SetOutputDelayCommandIsIgnoredUnlessAdvertised) {
    class DelayListener : public PlayerRoleListener {
    public:
        size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                               uint32_t /*timeout_ms*/) override {
            return pcm.size();
        }
        void on_output_delay_changed(uint16_t delay_ms) override {
            this->changes.push_back(delay_ms);
        }
        std::vector<uint16_t> changes;
    };

    for (const bool adjustable : {false, true}) {
        SCOPED_TRACE(adjustable ? "advertised" : "not advertised");
        DelayListener listener;  // Outlives the role that holds it
        auto impl = make_impl();
        impl->listener = &listener;
        impl->output_delay_adjustable.store(adjustable);

        ServerPlayerCommandObject player_cmd;
        player_cmd.command = SendspinPlayerCommand::SET_OUTPUT_DELAY;
        player_cmd.output_delay_ms = 300;
        ServerCommandMessage cmd;
        cmd.player = player_cmd;
        impl->handle_server_command(cmd);
        impl->drain_events();

        EXPECT_EQ(listener.changes, adjustable ? std::vector<uint16_t>{300} : std::vector<uint16_t>{});
    }
}

// A server (or a consumer control) asking for more than the spec allows is held at the maximum
// rather than accepted, so the player never reports a delay it may not run at.
TEST(PlayerRoleOutputDelay, RequestOverTheSpecMaximumIsClamped) {
    InMemoryPersistenceProvider provider;
    DelayClient fixture(provider);

    fixture.player->update_output_delay(60000);
    EXPECT_EQ(fixture.player->get_output_delay_ms(), SPEC_MAX_OUTPUT_DELAY_MS);
    EXPECT_EQ(persisted_delay(provider), SPEC_MAX_OUTPUT_DELAY_MS)
        << "the clamped value must be what is stored";

    // Control: a value inside the range reaches the player unchanged.
    fixture.player->update_output_delay(SPEC_MAX_OUTPUT_DELAY_MS - 1);
    EXPECT_EQ(fixture.player->get_output_delay_ms(), SPEC_MAX_OUTPUT_DELAY_MS - 1);
}

// The configured initial delay is held to the same maximum as a requested one, so a player with
// nothing persisted never reports a delay over the range either.
TEST(PlayerRoleOutputDelay, InitialValueOverTheSpecMaximumIsClamped) {
    struct Row {
        const char* name;
        uint16_t initial;
        uint16_t expected_delay_ms;
    };
    const Row rows[] = {
        {"Control: under the spec maximum", SPEC_MAX_OUTPUT_DELAY_MS - 1,
         SPEC_MAX_OUTPUT_DELAY_MS - 1},
        {"above the spec maximum", 60000, SPEC_MAX_OUTPUT_DELAY_MS},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        DelayClient fixture(provider, row.initial);
        EXPECT_EQ(fixture.player->get_output_delay_ms(), row.expected_delay_ms);
    }
}

// A server that re-sends the delay it already set must not cost a flash write, which on device is
// the difference between an idle session and one that wears NVS down.
TEST(PlayerRoleOutputDelay, SettingTheValueItAlreadyHasCostsNoWrite) {
    InMemoryPersistenceProvider provider;
    DelayClient fixture(provider);

    fixture.player->update_output_delay(1234);
    const int writes = provider.save_attempts(persistence_keys::OUTPUT_DELAY);
    ASSERT_GE(writes, 1);

    fixture.player->update_output_delay(1234);
    EXPECT_EQ(provider.save_attempts(persistence_keys::OUTPUT_DELAY), writes)
        << "an unchanged output delay was written again";

    // Control: a different value is written.
    fixture.player->update_output_delay(1235);
    EXPECT_EQ(provider.save_attempts(persistence_keys::OUTPUT_DELAY), writes + 1);
}

// The player takes the provider the client holds when it starts, so the order of add_player() and
// set_persistence_provider() does not decide whether the stored delay is used.
TEST(PlayerRoleOutputDelay, AProviderSetAfterAddPlayerIsUsed) {
    InMemoryPersistenceProvider provider;
    provider.seed_blob(persistence_keys::OUTPUT_DELAY, delay_blob(120));

    SendspinClient client(make_client_config("player-late-provider"));
    PlayerRoleConfig config;
    config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
    PlayerRole& player = client.add_player(std::move(config));
    client.set_persistence_provider(&provider);
    ASSERT_TRUE(client.start());
    player.set_output_delay_adjustable(true);

    EXPECT_EQ(player.get_output_delay_ms(), 120) << "the stored delay was not loaded";
    player.update_output_delay(130);
    EXPECT_EQ(persisted_delay(provider), 130) << "the new delay was not written";

    client.stop();
}

// A stored blob of the right size that names a delay above the spec maximum is discarded rather
// than loaded and then reported to the server. The configured initial value is not a fallback
// here: it applies only when nothing was stored, so a discarded blob leaves the delay at 0.
TEST(PlayerRoleOutputDelay, PersistedValueIsLoadedOnlyWithinTheSpecRange) {
    struct Row {
        const char* name;
        uint16_t stored;
        uint16_t expected_delay_ms;
    };
    const Row rows[] = {
        {"Control: at the spec maximum", SPEC_MAX_OUTPUT_DELAY_MS, SPEC_MAX_OUTPUT_DELAY_MS},
        {"above the spec maximum", 60000, 0},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::OUTPUT_DELAY, delay_blob(row.stored));

        DelayClient fixture(provider, /*initial_delay_ms=*/77);
        EXPECT_EQ(fixture.player->get_output_delay_ms(), row.expected_delay_ms);
    }
}

// ============================================================================
// Multichannel group (roles/player/v1.md "Multichannel Groups")
// ============================================================================

namespace {

constexpr std::string_view GROUP_ID = "dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88";

/// A multichannel group with its text owned, to build a MultichannelGroup from and to compare one
/// with after the views it was built from are gone.
struct GroupCopy {
    std::string id;
    std::optional<std::string> name;
    std::vector<std::string> channels;

    bool operator==(const GroupCopy&) const = default;
};

std::optional<GroupCopy> copy_of(const std::optional<MultichannelGroup>& group) {
    if (!group.has_value()) {
        return std::nullopt;
    }
    GroupCopy copy{.id = std::string(group->id), .name = std::nullopt, .channels = {}};
    if (group->name.has_value()) {
        copy.name = std::string(group->name.value());
    }
    for (const MultichannelSpeaker& speaker : group->speakers) {
        copy.channels.emplace_back(speaker.channel);
    }
    return copy;
}

/// A network that never comes up: the client starts, and opens no socket.
class OfflineNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        return false;
    }
};

/// Records each group on_multichannel_group_changed() reports.
class GroupRecordingListener : public PlayerRoleListener {
public:
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                           uint32_t /*timeout_ms*/) override {
        return pcm.size();
    }
    void on_multichannel_group_changed(std::optional<MultichannelGroup> group) override {
        this->groups.push_back(copy_of(group));
    }

    std::vector<std::optional<GroupCopy>> groups;
};

/// Hands `group` to update_multichannel_group() through views that are gone once it returns.
bool update_group(PlayerRole& player, const std::optional<GroupCopy>& group) {
    if (!group.has_value()) {
        return player.update_multichannel_group(std::nullopt);
    }
    const GroupCopy storage = group.value();
    std::vector<MultichannelSpeaker> speakers;
    for (const std::string& channel : storage.channels) {
        speakers.push_back({.channel = channel});
    }
    return player.update_multichannel_group(MultichannelGroup{
        .id = storage.id,
        .name = storage.name.has_value() ? std::optional<std::string_view>(storage.name.value())
                                         : std::nullopt,
        .speakers = speakers});
}

/// The group as the player holds it, for the blob codec
MultichannelGroupState state_of(const GroupCopy& group) {
    MultichannelGroupState state;
    EXPECT_TRUE(state.id.assign(group.id));
    if (group.name.has_value()) {
        EXPECT_TRUE(state.name.emplace().assign(group.name.value()));
    }
    for (const std::string& channel : group.channels) {
        InlineText<MAX_CHANNEL_BYTES> text;
        EXPECT_TRUE(text.assign(channel));
        state.channels.push_back(text);
    }
    return state;
}

const GroupCopy LIVING_ROOM{.id = std::string(GROUP_ID), .name = "Living room", .channels = {"front_left"}};
const GroupCopy SURROUND{.id = std::string(GROUP_ID),
                         .name = std::nullopt,
                         .channels = {"front_left", "front_right", "lfe"}};

/// A started client whose player has the multichannel group adjustable or not, on `provider`, with
/// `listener` (which must outlive it) set when given.
struct GroupClient {
    GroupClient(InMemoryPersistenceProvider& provider, bool adjustable,
                PlayerRoleListener* listener = nullptr)
        : client(make_client_config("player-multichannel-group")) {
        this->client.set_network_provider(&this->network);
        this->client.set_persistence_provider(&provider);
        PlayerRoleConfig config;
        config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
        config.multichannel_group_adjustable = adjustable;
        this->player = &this->client.add_player(std::move(config));
        if (listener != nullptr) {
            this->player->set_listener(listener);
        }
        EXPECT_TRUE(this->client.start());
    }
    ~GroupClient() {
        this->client.stop();
    }

    // Declared before the client, which it outlives
    OfflineNetworkProvider network;
    SendspinClient client;
    PlayerRole* player{nullptr};
};

std::vector<uint8_t> group_blob(const std::optional<GroupCopy>& group) {
    PlayerRole::Impl::PersistedMultichannelGroup blob{};
    PlayerRole::Impl::encode_multichannel_group(
        group.has_value() ? std::optional(state_of(group.value())) : std::nullopt, blob);
    return {blob.begin(), blob.end()};
}

}  // namespace

// roles/player/v1.md "client/state player object": a group the device reports keeps the limits a
// server's must, and its name and channels must be sendable (is_sendable_text()); one that breaks
// either is refused and the group held before stays. The role keeps its own copy, so the views
// handed in need not outlive the call.
TEST(PlayerMultichannelGroup, UpdateTakesOnlyAGroupWithinTheSpecLimits) {
    const auto with = [](std::string id, std::optional<std::string> name,
                         std::vector<std::string> channels) {
        return GroupCopy{.id = std::move(id), .name = std::move(name), .channels = std::move(channels)};
    };
    const std::string id(GROUP_ID);
    struct Row {
        const char* name;
        std::optional<GroupCopy> group;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: one speaker", with(id, std::nullopt, {"front_left"}), true},
        {"eight speakers, a 64-byte name and 32-byte channels",
         with(id, std::string(64, 'n'), std::vector<std::string>(8, std::string(32, 'c'))), true},
        {"no group", std::nullopt, true},
        {"an id of 42 characters", with(id.substr(1), std::nullopt, {"lfe"}), false},
        {"an id that is not base64url", with(id.substr(1) + "+", std::nullopt, {"lfe"}), false},
        {"a name over 64 bytes", with(id, std::string(65, 'n'), {"lfe"}), false},
        {"no speakers", with(id, std::nullopt, {}), false},
        {"nine speakers", with(id, std::nullopt, std::vector<std::string>(9, "lfe")), false},
        {"a channel over 32 bytes", with(id, std::nullopt, {std::string(33, 'c')}), false},
        {"a name with a tab", with(id, "Living\troom", {"lfe"}), true},
        {"a name with a control character JSON has no short escape for",
         with(id,
              "Living\x01"
              "room",
              {"lfe"}),
         false},
        {"a channel that is not UTF-8", with(id, std::nullopt, {"front\xC3"}), false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        GroupClient fixture(provider, /*adjustable=*/false);
        ASSERT_TRUE(update_group(*fixture.player, LIVING_ROOM));

        EXPECT_EQ(update_group(*fixture.player, row.group), row.accepted);
        EXPECT_EQ(copy_of(fixture.player->multichannel_group()),
                  row.accepted ? row.group : std::optional(LIVING_ROOM));
    }
}

// roles/player/v1.md "Supported commands": the player lists set_multichannel_group only while the
// group is adjustable, and reports a group it holds either way, such as one set up in firmware.
TEST(PlayerMultichannelGroup, ClientStateReportsTheGroupAndListsTheCommandOnlyWhileAdjustable) {
    struct Row {
        const char* name;
        bool adjustable;
        bool grouped;
    };
    const Row rows[] = {
        {"Control: adjustable, in a group", true, true},
        {"adjustable, in no group", true, false},
        {"not adjustable, in a group", false, true},
        {"not adjustable, in no group", false, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        GroupClient fixture(provider, row.adjustable);
        if (row.grouped) {
            ASSERT_TRUE(update_group(*fixture.player, SURROUND));
        }
        const ClientPlayerStateObject state = build_player_state(*fixture.player);
        EXPECT_EQ(state.supported_commands.contains(SendspinPlayerCommand::SET_MULTICHANNEL_GROUP),
                  row.adjustable);
        ASSERT_EQ(state.multichannel_group.has_value(), row.grouped);
        if (row.grouped) {
            EXPECT_EQ(state.multichannel_group.value(), state_of(SURROUND));
        }
    }
}

// The stored blob (persistence_keys::MULTICHANNEL_GROUP) gives back the group it was written
// from, no group included.
TEST(PlayerMultichannelGroup, AStoredGroupDecodesToTheOneEncoded) {
    const GroupCopy longest{.id = std::string(GROUP_ID),
                            .name = std::string(64, 'n'),
                            .channels = std::vector<std::string>(8, std::string(32, 'c'))};
    const std::optional<GroupCopy> rows[] = {LIVING_ROOM, SURROUND, longest, std::nullopt};
    for (const std::optional<GroupCopy>& group : rows) {
        SCOPED_TRACE(group.has_value() ? group->id + " " + std::to_string(group->channels.size())
                                       : std::string("no group"));
        const std::optional<MultichannelGroupState> state =
            group.has_value() ? std::optional(state_of(group.value())) : std::nullopt;
        std::optional<MultichannelGroupState> decoded = state_of(LIVING_ROOM);
        PlayerRole::Impl::PersistedMultichannelGroup blob{};
        blob.fill(0xFF);  // encode_multichannel_group() writes every byte
        PlayerRole::Impl::encode_multichannel_group(state, blob);
        ASSERT_TRUE(PlayerRole::Impl::decode_multichannel_group(blob, decoded));
        EXPECT_EQ(decoded, state);
        EXPECT_TRUE(PlayerRole::Impl::holds_multichannel_group(blob, state));
    }
}

// holds_multichannel_group(): a stored blob holds only the group it was written from, so start()
// writes a group the device set while stopped unless the provider already stores that one.
TEST(PlayerMultichannelGroup, AStoredBlobHoldsOnlyTheGroupItWasWrittenFrom) {
    const GroupCopy other_id{
        .id = std::string(GROUP_ID).replace(0, 1, "e"), .name = "Living room", .channels = {"front_left"}};
    const GroupCopy other_name{
        .id = std::string(GROUP_ID), .name = "Living room 2", .channels = {"front_left"}};
    const GroupCopy no_name{.id = std::string(GROUP_ID), .name = std::nullopt, .channels = {"front_left"}};
    const GroupCopy other_channel{
        .id = std::string(GROUP_ID), .name = "Living room", .channels = {"front_right"}};
    const GroupCopy longer_channel{
        .id = std::string(GROUP_ID), .name = "Living room", .channels = {"front_left_2"}};
    const GroupCopy two_speakers{
        .id = std::string(GROUP_ID), .name = "Living room", .channels = {"front_left", "lfe"}};
    const GroupCopy shorter_name{
        .id = std::string(GROUP_ID), .name = "Living", .channels = {"front_left"}};
    const GroupCopy same_length_channel{
        .id = std::string(GROUP_ID), .name = "Living room", .channels = {"side_right"}};
    const GroupCopy shorter_channel{
        .id = std::string(GROUP_ID), .name = "Living room", .channels = {"front"}};
    struct Row {
        const char* name;
        std::optional<GroupCopy> compared;
        bool held;
    };
    const Row rows[] = {
        {"Control: the group written", LIVING_ROOM, true},
        {"another id", other_id, false},
        {"another name", other_name, false},
        {"a name the stored one starts with", shorter_name, false},
        {"no name", no_name, false},
        {"another channel", other_channel, false},
        {"a longer channel", longer_channel, false},
        {"another channel of the same length", same_length_channel, false},
        {"a channel the stored one starts with", shorter_channel, false},
        {"one speaker more", two_speakers, false},
        {"no group", std::nullopt, false},
    };
    PlayerRole::Impl::PersistedMultichannelGroup blob{};
    PlayerRole::Impl::encode_multichannel_group(state_of(LIVING_ROOM), blob);
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(PlayerRole::Impl::holds_multichannel_group(
                      blob, row.compared.has_value() ? std::optional(state_of(row.compared.value()))
                                                     : std::nullopt),
                  row.held);
    }
    PlayerRole::Impl::encode_multichannel_group(std::nullopt, blob);
    EXPECT_TRUE(PlayerRole::Impl::holds_multichannel_group(blob, std::nullopt))
        << "a blob written for no group";
    EXPECT_FALSE(PlayerRole::Impl::holds_multichannel_group(blob, state_of(LIVING_ROOM)));
}

// persistence_keys::MULTICHANNEL_GROUP's published layout, assembled by hand rather than by the
// encoder under test: the speaker count, the 43 id characters, the name's length byte (255 for
// none) and 64 name bytes, then each speaker's channel length byte and 32 channel bytes, unused
// bytes zero. One group with a name and one without.
TEST(PlayerMultichannelGroup, TheStoredBlobFollowsThePublishedLayout) {
    const auto by_hand = [](const GroupCopy& group) {
        std::vector<uint8_t> blob(373, 0);
        blob[0] = static_cast<uint8_t>(group.channels.size());
        std::copy(group.id.begin(), group.id.end(), blob.begin() + 1);
        blob[44] = group.name.has_value() ? static_cast<uint8_t>(group.name->size()) : 255;
        if (group.name.has_value()) {
            std::copy(group.name->begin(), group.name->end(), blob.begin() + 45);
        }
        for (size_t i = 0; i < group.channels.size(); ++i) {
            const auto offset = static_cast<std::ptrdiff_t>(109 + (i * 33));
            blob[offset] = static_cast<uint8_t>(group.channels[i].size());
            std::copy(group.channels[i].begin(), group.channels[i].end(),
                      blob.begin() + offset + 1);
        }
        return blob;
    };
    ASSERT_EQ(persistence_keys::MULTICHANNEL_GROUP_SIZE, 373U);
    for (const GroupCopy& group : {LIVING_ROOM, SURROUND}) {
        SCOPED_TRACE(group.name.value_or("no name"));
        EXPECT_EQ(group_blob(group), by_hand(group));
    }
}

// A stored blob whose count, id, name length or a channel length is out of bounds, or whose name or
// a channel is not sendable (is_sendable_text()), is not loaded, and the group held before stays.
TEST(PlayerMultichannelGroup, AMalformedStoredGroupIsNotLoaded) {
    // Byte offsets in the blob: the speaker count, the id, the name length, the first channel's
    // length.
    struct Row {
        const char* name;
        size_t offset;
        uint8_t value;
        bool loaded;
    };
    const Row rows[] = {
        {"Control: the blob as written", 0, 1, true},
        {"nine speakers", 0, 9, false},
        {"an id that is not base64url", 1, '+', false},
        {"a name length over 64", 44, 65, false},
        {"a channel length over 32", 109, 33, false},
        {"a speaker count of 255", 0, 255, false},
        {"a channel length of 255", 109, 255, false},
        {"a name with a control character JSON has no short escape for", 45, 0x01, false},
        {"a name ending in a lone lead byte", 55, 0xC3, false},
        {"a channel with a control character JSON has no short escape for", 110, 0x01, false},
        {"a channel ending in a lone lead byte", 119, 0xC3, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PlayerRole::Impl::PersistedMultichannelGroup blob{};
        PlayerRole::Impl::encode_multichannel_group(state_of(LIVING_ROOM), blob);
        blob[row.offset] = row.value;
        std::optional<MultichannelGroupState> decoded = state_of(SURROUND);
        EXPECT_EQ(PlayerRole::Impl::decode_multichannel_group(blob, decoded), row.loaded);
        EXPECT_EQ(decoded, row.loaded ? state_of(LIVING_ROOM) : state_of(SURROUND));
    }
}

// roles/player/v1.md "Multichannel Groups": a group the player may be told to change is persisted
// and loaded at start, and a change to the group it already holds costs no write. A group that is
// not adjustable never reads or writes the key: a platform provider that knows no such key warns
// on every access.
TEST(PlayerMultichannelGroup, TheGroupIsPersistedOnlyWhileItIsAdjustable) {
    struct Row {
        const char* name;
        bool adjustable;
    };
    const Row rows[] = {
        {"Control: adjustable", true},
        {"not adjustable", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::MULTICHANNEL_GROUP, group_blob(LIVING_ROOM));
        GroupClient fixture(provider, row.adjustable);
        EXPECT_EQ(copy_of(fixture.player->multichannel_group()),
                  row.adjustable ? std::optional(LIVING_ROOM) : std::nullopt);

        ASSERT_TRUE(update_group(*fixture.player, SURROUND));
        ASSERT_TRUE(update_group(*fixture.player, SURROUND));
        ASSERT_TRUE(update_group(*fixture.player, std::nullopt));
        if (row.adjustable) {
            EXPECT_EQ(provider.load_attempts(persistence_keys::MULTICHANNEL_GROUP), 1);
            EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP), 2)
                << "one write for the new group and one for its removal";
            EXPECT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP),
                      group_blob(std::nullopt));
        } else {
            EXPECT_EQ(provider.load_attempts(persistence_keys::MULTICHANNEL_GROUP), 0);
            EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP), 0);
        }
    }
}

namespace {

/// A server's set_multichannel_group group, as the dispatch hands it to the role
JsonDocument server_group_json(const GroupCopy& group) {
    std::string json = R"({"id":")" + group.id + '"';
    if (group.name.has_value()) {
        json += R"(,"name":")" + group.name.value() + '"';
    }
    json += R"(,"speakers":[)";
    for (size_t i = 0; i < group.channels.size(); ++i) {
        json += (i == 0 ? "" : ",") + std::string(R"({"channel":")") + group.channels[i] + R"("})";
    }
    JsonDocument doc;
    EXPECT_FALSE(deserializeJson(doc, json + "]}"));
    return doc;
}

}  // namespace

// A listener that sets a group from inside on_multichannel_group_changed() keeps the server's group
// it was given, unchanged, for the whole call; the group it set is the one the player holds after.
// The client is never started: its inbox is bound by add_player(), and the test hands the server's
// group to the role and drains it as the protocol task and the main loop would.
TEST(PlayerMultichannelGroup, AGroupSetFromInsideTheCallbackLeavesTheOneGiven) {
    // Sets `replacement`, when there is one, then keeps the group it was given
    class ReplacingListener : public PlayerRoleListener {
    public:
        size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                               uint32_t /*timeout_ms*/) override {
            return pcm.size();
        }
        void on_multichannel_group_changed(std::optional<MultichannelGroup> group) override {
            if (this->replacement.has_value()) {
                EXPECT_TRUE(update_group(*this->player, this->replacement));
            }
            this->given.push_back(copy_of(group));
        }

        PlayerRole* player{nullptr};
        std::optional<GroupCopy> replacement;
        std::vector<std::optional<GroupCopy>> given;
    };
    const GroupCopy kitchen{.id = "Xkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC8X",
                            .name = "Kitchen",
                            .channels = {"lfe", "front_right"}};
    struct Row {
        const char* name;
        std::optional<GroupCopy> replacement;
    };
    const Row rows[] = {
        {"Control: the listener sets no group", std::nullopt},
        {"the listener sets another group", kitchen},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ReplacingListener listener;  // Outlives the role that holds it
        SendspinClient client(make_client_config("player-group-reentry"));
        PlayerRoleConfig config;
        config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
        config.multichannel_group_adjustable = true;
        PlayerRole& player = client.add_player(std::move(config));
        player.set_listener(&listener);
        listener.player = &player;
        listener.replacement = row.replacement;

        const JsonDocument doc = server_group_json(LIVING_ROOM);
        player.impl_->handle_set_multichannel_group(doc.as<JsonVariantConst>());
        player.impl_->drain_events();

        ASSERT_EQ(listener.given.size(), 1U);
        EXPECT_EQ(listener.given[0], LIVING_ROOM);
        EXPECT_EQ(copy_of(player.multichannel_group()),
                  row.replacement.has_value() ? row.replacement : std::optional(LIVING_ROOM));
    }
}

// A group the device sets while the client is stopped wins over the stored one: start() keeps it
// and stores it in its place, a removal included, whether the provider was set before or after
// add_player(). A group the provider already stores costs no write, its text compared byte for
// byte, UTF-8 above ASCII included.
TEST(PlayerMultichannelGroup, AGroupSetBeforeStartWinsOverTheStoredOne) {
    const GroupCopy non_ascii_name{
        .id = std::string(GROUP_ID), .name = "K\xC3\xBC" "che", .channels = {"front_left"}};
    const GroupCopy non_ascii_channel{
        .id = std::string(GROUP_ID), .name = std::nullopt, .channels = {"h\xC3\xB6he_links"}};
    struct Row {
        const char* name;
        bool provider_before_add;
        std::optional<GroupCopy> stored;
        std::optional<GroupCopy> set;
        int writes;
    };
    const Row rows[] = {
        {"Control: a group, the provider set before add_player()", true, LIVING_ROOM, SURROUND, 1},
        {"a group, the provider set after add_player()", false, LIVING_ROOM, SURROUND, 1},
        {"a removal, the provider set before add_player()", true, LIVING_ROOM, std::nullopt, 1},
        {"a removal, the provider set after add_player()", false, LIVING_ROOM, std::nullopt, 1},
        {"the stored group", true, LIVING_ROOM, LIVING_ROOM, 0},
        {"the stored group, its name not ASCII", true, non_ascii_name, non_ascii_name, 0},
        {"the stored group, a channel not ASCII", true, non_ascii_channel, non_ascii_channel, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::MULTICHANNEL_GROUP, group_blob(row.stored));
        OfflineNetworkProvider network;
        SendspinClient client(make_client_config("player-group-before-start"));
        client.set_network_provider(&network);
        if (row.provider_before_add) {
            client.set_persistence_provider(&provider);
        }
        PlayerRoleConfig config;
        config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
        config.multichannel_group_adjustable = true;
        PlayerRole& player = client.add_player(std::move(config));
        if (!row.provider_before_add) {
            client.set_persistence_provider(&provider);
        }
        EXPECT_TRUE(update_group(player, row.set));
        ASSERT_TRUE(client.start());
        EXPECT_EQ(copy_of(player.multichannel_group()), row.set);
        EXPECT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(row.set));
        EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP), row.writes);
        client.stop();
    }
}

// A group set while the client is stopped is written nowhere: the provider the client ran with may
// have been removed or replaced since. The next start() stores it once, through the provider set
// then.
TEST(PlayerMultichannelGroup, AGroupSetWhileStoppedIsStoredOnlyThroughTheNextProvider) {
    struct Row {
        const char* name;
        bool replaced;  // otherwise removed, the new provider set only just before start()
    };
    const Row rows[] = {
        {"the provider removed", false},
        {"the provider replaced", true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider earlier;
        InMemoryPersistenceProvider later;
        OfflineNetworkProvider network;
        SendspinClient client(make_client_config("player-group-provider-swap"));
        client.set_network_provider(&network);
        client.set_persistence_provider(&earlier);
        PlayerRoleConfig config;
        config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
        config.multichannel_group_adjustable = true;
        PlayerRole& player = client.add_player(std::move(config));
        ASSERT_TRUE(client.start());
        client.stop();
        const int earlier_writes = earlier.save_attempts(persistence_keys::MULTICHANNEL_GROUP);

        client.set_persistence_provider(row.replaced ? &later : nullptr);
        EXPECT_TRUE(update_group(player, SURROUND));
        EXPECT_EQ(earlier.save_attempts(persistence_keys::MULTICHANNEL_GROUP), earlier_writes);
        EXPECT_EQ(later.save_attempts(persistence_keys::MULTICHANNEL_GROUP), 0);

        client.set_persistence_provider(&later);
        ASSERT_TRUE(client.start());
        EXPECT_EQ(later.save_attempts(persistence_keys::MULTICHANNEL_GROUP), 1);
        EXPECT_EQ(later.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(SURROUND));
        EXPECT_EQ(earlier.save_attempts(persistence_keys::MULTICHANNEL_GROUP), earlier_writes);
        client.stop();
    }
}

// docs/conventions.md "Persistence writes are coalesced and deferred": the groups a server sets
// between two drains cost one write, of the last one, and stop() writes a group still pending. The
// test thread plays the protocol task (protocol_task_ stopped) and hands each group to the role as
// the dispatch would.
TEST(PlayerMultichannelGroup, GroupsSetBetweenTwoDrainsCostOneWrite) {
    const GroupCopy kitchen{.id = std::string(GROUP_ID), .name = "Kitchen", .channels = {"lfe"}};
    // The player starts with LIVING_ROOM, loaded from the provider.
    struct Row {
        const char* name;
        std::vector<GroupCopy> sent;
        std::vector<std::optional<GroupCopy>> reported;
    };
    const Row rows[] = {
        {"Control: three groups", {kitchen, LIVING_ROOM, SURROUND}, {SURROUND}},
        {"the group the player has", {LIVING_ROOM}, {}},
        {"a group, another, then the first again", {LIVING_ROOM, SURROUND, LIVING_ROOM}, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::MULTICHANNEL_GROUP, group_blob(LIVING_ROOM));
        GroupRecordingListener listener;  // Outlives the role that holds it
        GroupClient fixture(provider, /*adjustable=*/true, &listener);
        fixture.client.protocol_task_->stop();
        for (const GroupCopy& group : row.sent) {
            const JsonDocument doc = server_group_json(group);
            fixture.player->impl_->handle_set_multichannel_group(doc.as<JsonVariantConst>());
        }
        fixture.client.loop();
        EXPECT_EQ(copy_of(fixture.player->multichannel_group()), row.sent.back());
        EXPECT_EQ(listener.groups, row.reported);
        EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP),
                  static_cast<int>(row.reported.size()));
        if (!row.reported.empty()) {
            EXPECT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP),
                      group_blob(row.reported.back()));
        }

        const JsonDocument doc = server_group_json(kitchen);
        fixture.player->impl_->handle_set_multichannel_group(doc.as<JsonVariantConst>());
        fixture.client.stop();
        EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP),
                  static_cast<int>(row.reported.size()) + 1);
        EXPECT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(kitchen));
    }
}

// SendspinPersistenceProvider::write_blob(): the role's RAM stays authoritative for the boot, so a
// restart keeps a group whose write was rejected rather than loading the stored one again.
TEST(PlayerMultichannelGroup, ARestartKeepsAGroupWhoseWriteWasRejected) {
    InMemoryPersistenceProvider provider;
    provider.seed_blob(persistence_keys::MULTICHANNEL_GROUP, group_blob(LIVING_ROOM));
    provider.reject_save_keys.insert(persistence_keys::MULTICHANNEL_GROUP);
    GroupClient fixture(provider, /*adjustable=*/true);
    ASSERT_EQ(copy_of(fixture.player->multichannel_group()), LIVING_ROOM);
    ASSERT_TRUE(update_group(*fixture.player, SURROUND));
    ASSERT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(LIVING_ROOM))
        << "the write was rejected";

    fixture.client.stop();
    ASSERT_TRUE(fixture.client.start());
    EXPECT_EQ(copy_of(fixture.player->multichannel_group()), SURROUND);
}

// A group a server set after the last loop() tick is still stored when a running client is
// destroyed, though no listener hears of it. The test thread plays the protocol task.
TEST(PlayerMultichannelGroup, DestroyingARunningClientStoresAPendingGroup) {
    class CountingListener : public PlayerRoleListener {
    public:
        size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                               uint32_t /*timeout_ms*/) override {
            return pcm.size();
        }
        void on_multichannel_group_changed(std::optional<MultichannelGroup> /*group*/) override {
            ++this->changes;
        }

        int changes{0};
    };
    InMemoryPersistenceProvider provider;
    CountingListener listener;  // Outlives the role that holds it
    OfflineNetworkProvider network;
    auto client = std::make_unique<SendspinClient>(make_client_config("player-group-destroyed"));
    client->set_network_provider(&network);
    client->set_persistence_provider(&provider);
    PlayerRoleConfig config;
    config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
    config.multichannel_group_adjustable = true;
    PlayerRole& player = client->add_player(std::move(config));
    player.set_listener(&listener);
    ASSERT_TRUE(client->start());
    client->protocol_task_->stop();
    const JsonDocument doc = server_group_json(SURROUND);
    player.impl_->handle_set_multichannel_group(doc.as<JsonVariantConst>());
    client.reset();
    EXPECT_EQ(provider.save_attempts(persistence_keys::MULTICHANNEL_GROUP), 1);
    EXPECT_EQ(provider.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(SURROUND));
    EXPECT_EQ(listener.changes, 0);
}

// SendspinPersistenceProvider::write_blob(): the role's RAM stays authoritative for the boot. A
// start() with a provider it has not read yet loads the group stored there, or stores the player's
// group in one that holds none.
TEST(PlayerMultichannelGroup, ANewPersistenceProviderLoadsItsGroupOrIsGivenTheCurrentOne) {
    struct Row {
        const char* name;
        bool grouped;
        std::optional<GroupCopy> stored;
        std::optional<GroupCopy> expected;
        int writes;
    };
    const Row rows[] = {
        {"Control: the new provider holds a group", true, LIVING_ROOM, LIVING_ROOM, 0},
        {"the new provider holds none", true, std::nullopt, SURROUND, 1},
        {"no group, the new provider holds none", false, std::nullopt, std::nullopt, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider earlier;
        InMemoryPersistenceProvider later;
        if (row.stored.has_value()) {
            later.seed_blob(persistence_keys::MULTICHANNEL_GROUP, group_blob(row.stored));
        }
        GroupClient fixture(earlier, /*adjustable=*/true);
        if (row.grouped) {
            ASSERT_TRUE(update_group(*fixture.player, SURROUND));
        }
        fixture.client.stop();
        fixture.client.set_persistence_provider(&later);
        ASSERT_TRUE(fixture.client.start());
        EXPECT_EQ(copy_of(fixture.player->multichannel_group()), row.expected);
        EXPECT_EQ(later.save_attempts(persistence_keys::MULTICHANNEL_GROUP), row.writes);
        if (row.writes > 0) {
            EXPECT_EQ(later.blob(persistence_keys::MULTICHANNEL_GROUP), group_blob(SURROUND));
        }
    }
}

// ============================================================================
// Hard sync after an underrun: the gap is measured from now
// ============================================================================

// The estimate an underrun leaves behind (the end of the last audio played) is moved up to the
// current time once it trails it by more than the hard-sync threshold
// (SyncTask::starved_playtime_floor()).
TEST(PlayerHardSync, AStarvedEstimateIsFlooredAtNow) {
    constexpr int64_t NOW = 1'000'000'000;
    struct Row {
        const char* name;
        int64_t playtime;
        int64_t expected;
    };
    const Row rows[] = {
        {"Control: ahead of now", NOW + 50'000, NOW + 50'000},
        {"Control: behind by exactly the threshold", NOW - 5'000, NOW - 5'000},
        {"behind by just over the threshold", NOW - 5'001, NOW},
        {"behind by a long underrun", NOW - 20'000'000, NOW},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(SyncTask::starved_playtime_floor(row.playtime, NOW), row.expected);
    }
}

// A chunk is skipped undecoded (SyncTask::chunk_is_unplayably_late()) only when it is later than
// its own length, predicted from the previous chunk or MAX_AUDIO_CHUNK_MS until one has decoded;
// a less late chunk is decoded.
TEST(PlayerHardSync, OnlyAChunkLaterThanItsOwnLengthIsSkipped) {
    constexpr int64_t PLAYTIME = 1'000'000'000;
    constexpr int64_t TYPICAL_CHUNK_US = 25'000;
    constexpr int64_t NO_ESTIMATE = 0;  // No chunk of the stream has decoded yet
    struct Row {
        const char* name;
        int64_t client_timestamp;
        int64_t expected_duration_us;
        bool expected;
    };
    const Row rows[] = {
        {"Control: due after the estimate", PLAYTIME + 50'000, TYPICAL_CHUNK_US, false},
        {"Control: due exactly at the estimate", PLAYTIME, TYPICAL_CHUNK_US, false},
        {"behind by the hard-sync threshold", PLAYTIME - 5'000, TYPICAL_CHUNK_US, false},
        {"behind by just under its own length", PLAYTIME - 24'000, TYPICAL_CHUNK_US, false},
        {"behind by exactly its own length", PLAYTIME - 25'000, TYPICAL_CHUNK_US, false},
        {"behind by just over its own length", PLAYTIME - 26'000, TYPICAL_CHUNK_US, true},
        {"behind by a long underrun", PLAYTIME - 20'000'000, TYPICAL_CHUNK_US, true},
        {"No estimate yet: behind by more than a typical chunk", PLAYTIME - 100'000, NO_ESTIMATE,
         false},
        {"No estimate yet: behind by exactly the longest chunk", PLAYTIME - 150'000, NO_ESTIMATE,
         false},
        {"No estimate yet: behind by just over the longest chunk", PLAYTIME - 150'001, NO_ESTIMATE,
         true},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(SyncTask::chunk_is_unplayably_late(row.client_timestamp,
                                                     row.expected_duration_us, PLAYTIME),
                  row.expected);
    }
}

namespace {

// A sink that accepts every write and records the bytes in order, and each write's length, first
// byte and format.
struct RecordingSink : PlayerRoleListener {
    struct Write {
        size_t bytes;
        uint8_t first_byte;
        AudioFormat format;
        bool operator==(const Write&) const = default;
    };

    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& format,
                           uint32_t /*timeout_ms*/) override {
        written.insert(written.end(), pcm.begin(), pcm.end());
        writes.push_back({pcm.size(), pcm.empty() ? uint8_t{0} : pcm.front(), format});
        return pcm.size();
    }
    std::vector<uint8_t> written;
    std::vector<Write> writes;
};

}  // namespace

// roles/player/v1.md "Large errors and startup": after a long underrun the estimate still ends
// where the last audio did. Measured from there, a chunk due shortly would get the whole underrun
// as silence ahead of it; measured from now it gets at most its own lead. The test thread runs
// the hard-sync steps (SyncTask's handle_synchronize_audio() and handle_transfer_audio()).
TEST(PlayerHardSync, AfterAnUnderrunTheGapIsMeasuredFromNow) {
    constexpr uint8_t CHUNK_SAMPLE = 0x7F;
    constexpr uint32_t LEAD_FRAMES = 44100;  // 1 s at 44.1 kHz
    constexpr uint32_t CHUNK_FRAMES = 441;
    auto impl = make_impl();
    RecordingSink sink;
    impl->listener = &sink;

    // One decoded chunk due 1 s from now, against an estimate left 20 s behind. The lead is long
    // enough that the chunk still needs a hard sync however slowly this runs.
    SyncContext context;
    context.current_stream_info = AudioStreamInfo(16, 2, 44100);
    context.bytes_per_frame = context.current_stream_info.frames_to_bytes(1);
    const size_t chunk_bytes = context.current_stream_info.frames_to_bytes(CHUNK_FRAMES);
    ASSERT_TRUE(context.decode_buffer.allocate(chunk_bytes + context.bytes_per_frame,
                                               MemoryLocation::PREFER_INTERNAL));
    std::memset(context.decode_buffer.get_buffer_end(), CHUNK_SAMPLE, chunk_bytes);
    context.decode_buffer.increase_buffer_length(chunk_bytes);
    const int64_t now = platform_time_us();
    context.new_audio_client_playtime = now - 20'000'000;
    context.decoded_timestamp = now + 1'000'000;
    context.hard_syncing = false;
    context.aligning = false;

    // The SYNCHRONIZE_AUDIO/TRANSFER_AUDIO states, as the sync thread runs them, until the chunk
    // is out.
    SyncTask& task = *impl->sync_task;
    SyncTaskState state = task.handle_synchronize_audio(context);
    while (state != SyncTaskState::LOAD_CHUNK) {
        state = state == SyncTaskState::SYNCHRONIZE_AUDIO ? task.handle_synchronize_audio(context)
                                                          : task.handle_transfer_audio(context);
    }

    const auto first_chunk_byte = std::find(sink.written.begin(), sink.written.end(), CHUNK_SAMPLE);
    const uint32_t silence_frames = context.current_stream_info.bytes_to_frames(
        static_cast<size_t>(first_chunk_byte - sink.written.begin()));
    // Time passing only shortens the lead, so the bound holds however slowly this runs.
    EXPECT_LE(silence_frames, LEAD_FRAMES);
    // Control: the chunk follows the silence whole.
    EXPECT_EQ(sink.written.end() - first_chunk_byte, static_cast<std::ptrdiff_t>(chunk_bytes));
}

// ============================================================================
// Audio output: the callback the library writes through and the format of every write
// ============================================================================

namespace {

// An audio chunk message as handle_binary() receives it, due at server time 0, its frame `bytes`
// bytes of `fill`.
std::vector<uint8_t> filled_audio_chunk(uint8_t fill, size_t bytes, int64_t server_timestamp = 0) {
    std::vector<uint8_t> chunk = audio_chunk(0xDE, server_timestamp);
    chunk.resize(chunk.size() - 4);  // Drop audio_chunk()'s own frame
    chunk.insert(chunk.end(), bytes, fill);
    return chunk;
}

// A PCM stream/start player object of the given format.
PlayerStreamParams pcm_stream(uint32_t sample_rate, uint8_t channels, uint8_t bit_depth) {
    PlayerStreamParams params;
    params.codec = SendspinCodecFormat::PCM;
    params.sample_rate = sample_rate;
    params.channels = channels;
    params.bit_depth = bit_depth;
    return params;
}

// The helpers below play the sync thread's steps on the test thread (SyncTask's reset_context(),
// decode_chunk(), transfer_audio() and send_pending_silence()), since only the thread otherwise
// writes a stream's audio and silence across a format change.

// A SyncContext as IDLE leaves it for a new stream, past its initial-sync priming, so a silence
// write does not wait for the sink to settle.
void start_context(SyncTask& task, SyncContext& context) {
    context.decoder = std::make_unique<SendspinDecoder>();
    task.reset_context(context);
    context.initial_decode = false;
}

// Takes the next item off the sync task's list and decodes it, as LOAD_CHUNK does.
void decode_next_item(SyncTask& task, SyncContext& context) {
    context.encoded_item = task.take_item(0);
    ASSERT_NE(context.encoded_item, nullptr);
    ASSERT_EQ(task.decode_chunk(context), DecodeResult::SUCCESS);
}

// Runs TRANSFER_AUDIO on the decoded chunk until everything pending is out. Bounded, so a
// listener that takes nothing fails the caller's checks rather than hanging.
void transfer_pending(SyncTask& task, SyncContext& context) {
    context.release_chunk = true;
    for (int pass = 0; pass < 8 && !task.transfer_audio(context); ++pass) {
    }
}

}  // namespace

// roles/player/v1.md "stream/start": a stream/start that updates the running stream changes the
// format from the chunks after it; those before it are in the old one. Each write carries the
// format of its own bytes, the silence included, though the main loop has already applied the
// update by the time the old audio is written.
TEST(PlayerAudioOutput, EachWriteCarriesTheFormatOfItsOwnBytes) {
    constexpr AudioFormat OLD_FORMAT{.sample_rate = 44100, .channels = 2, .bits_per_sample = 16};
    constexpr AudioFormat NEW_FORMAT{.sample_rate = 48000, .channels = 1, .bits_per_sample = 24};
    constexpr uint8_t OLD_SAMPLE = 0xA1;
    constexpr uint8_t NEW_SAMPLE = 0xB2;
    constexpr size_t OLD_FRAME_BYTES = 4;
    constexpr size_t NEW_FRAME_BYTES = 3;
    auto impl = make_impl();
    RecordingSink sink;
    impl->listener = &sink;
    // Every chunk due a second ahead, so none is skipped as late against the playtime the writes
    // below advance.
    impl->config.fixed_delay_us = -1'000'000;

    impl->handle_stream_start(
        {pcm_stream(OLD_FORMAT.sample_rate, OLD_FORMAT.channels, OLD_FORMAT.bits_per_sample)});
    std::vector<uint8_t> old_chunk = filled_audio_chunk(OLD_SAMPLE, 2 * OLD_FRAME_BYTES);
    InboundMessage old_message = message_over(old_chunk);
    impl->handle_binary(old_message, true);
    impl->handle_stream_start(
        {pcm_stream(NEW_FORMAT.sample_rate, NEW_FORMAT.channels, NEW_FORMAT.bits_per_sample)});
    std::vector<uint8_t> new_chunk = filled_audio_chunk(NEW_SAMPLE, 2 * NEW_FRAME_BYTES);
    InboundMessage new_message = message_over(new_chunk);
    impl->handle_binary(new_message, true);

    SyncTask& task = *impl->sync_task;
    SyncContext context;
    start_context(task, context);
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // The old format's header
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // Its chunk
    // A hard-sync gap ahead of it
    context.silence_remaining = 2 * OLD_FRAME_BYTES;
    transfer_pending(task, context);
    // Underflow silence still pending when the update's header is taken: counted in the old
    // format's bytes, which are not whole frames of the new one.
    context.silence_remaining = 2 * OLD_FRAME_BYTES;
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // The update's header
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // Its chunk
    transfer_pending(task, context);
    // A hard-sync gap in the new format
    context.silence_remaining = 2 * NEW_FRAME_BYTES;
    task.send_pending_silence(context);

    using Write = RecordingSink::Write;
    const std::vector<Write> expected = {
        {2 * OLD_FRAME_BYTES, 0x00, OLD_FORMAT},
        {2 * OLD_FRAME_BYTES, OLD_SAMPLE, OLD_FORMAT},
        {2 * NEW_FRAME_BYTES, NEW_SAMPLE, NEW_FORMAT},
        {2 * NEW_FRAME_BYTES, 0x00, NEW_FORMAT},
    };
    ASSERT_EQ(sink.writes.size(), expected.size());
    for (size_t i = 0; i < expected.size(); ++i) {
        SCOPED_TRACE("write " + std::to_string(i));
        EXPECT_EQ(sink.writes[i].bytes, expected[i].bytes);
        EXPECT_EQ(sink.writes[i].first_byte, expected[i].first_byte);
        EXPECT_EQ(sink.writes[i].format, expected[i].format)
            << sink.writes[i].format.sample_rate << " Hz, "
            << int{sink.writes[i].format.channels} << " ch, "
            << int{sink.writes[i].format.bits_per_sample} << "-bit";
    }
}

// pairing.md "Entering and leaving pairing": a player discards the audio scheduled during the
// out-channel hold and afterwards resumes in sync, so a chunk written while held reaches the sink
// as silence of its own length, and the next one after the hold as itself. Reaches
// ConnectionManager::output_held_ (through SendspinClient::connection_manager_), the flag the
// protocol task's refresh_output_hold() sets, since no pairing window opens in this harness.
TEST(PlayerAudioOutput, AudioWrittenWhileOutputIsHeldIsSilence) {
    constexpr AudioFormat FORMAT{.sample_rate = 44100, .channels = 2, .bits_per_sample = 16};
    constexpr uint8_t SAMPLE = 0xA1;
    constexpr size_t CHUNK_BYTES = 8;
    auto impl = make_impl();
    RecordingSink sink;
    impl->listener = &sink;
    impl->config.fixed_delay_us = -1'000'000;

    impl->handle_stream_start(
        {pcm_stream(FORMAT.sample_rate, FORMAT.channels, FORMAT.bits_per_sample)});
    std::vector<uint8_t> held_chunk = filled_audio_chunk(SAMPLE, CHUNK_BYTES);
    InboundMessage held_message = message_over(held_chunk);
    impl->handle_binary(held_message, true);
    std::vector<uint8_t> released_chunk = filled_audio_chunk(SAMPLE, CHUNK_BYTES);
    InboundMessage released_message = message_over(released_chunk);
    impl->handle_binary(released_message, true);

    std::atomic<bool>& held = impl->client->connection_manager_->output_held_;
    SyncTask& task = *impl->sync_task;
    SyncContext context;
    start_context(task, context);
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // The header
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));
    held = true;
    transfer_pending(task, context);
    held = false;
    ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));
    transfer_pending(task, context);

    std::vector<uint8_t> expected(CHUNK_BYTES, 0x00);
    expected.insert(expected.end(), CHUNK_BYTES, SAMPLE);
    EXPECT_EQ(sink.written, expected);
}

// roles/player/v1.md "stream/start": the audio written before an update that changes the sample
// rate plays at the old rate. The sink's queue is timed run by run, its reports taken from the
// oldest run first, so the old audio still queued keeps its own duration. Reached: SyncTask's
// process_playback_progress(), the step that turns a report into the playtime estimate.
TEST(PlayerAudioOutput, AudioQueuedBeforeARateChangeKeepsItsOwnDuration) {
    constexpr uint32_t OLD_RATE = 48000;
    constexpr uint32_t NEW_RATE = 96000;
    constexpr uint32_t CHUNK_FRAMES = 960;  // 20 ms at the old rate, 10 ms at the new one
    constexpr size_t FRAME_BYTES = 2;       // 16-bit mono
    constexpr int64_t FINISH = 1'000'000'000;
    auto impl = make_impl();
    RecordingSink sink;
    impl->listener = &sink;
    // Every chunk due a second ahead, so none is skipped as late.
    impl->config.fixed_delay_us = -1'000'000;

    impl->handle_stream_start({pcm_stream(OLD_RATE, 1, 16)});
    std::vector<uint8_t> old_chunk = filled_audio_chunk(0x11, CHUNK_FRAMES * FRAME_BYTES);
    InboundMessage old_message = message_over(old_chunk);
    impl->handle_binary(old_message, true);
    impl->handle_stream_start({pcm_stream(NEW_RATE, 1, 16)});
    std::vector<uint8_t> new_chunk = filled_audio_chunk(0x22, CHUNK_FRAMES * FRAME_BYTES);
    InboundMessage new_message = message_over(new_chunk);
    impl->handle_binary(new_message, true);

    SyncTask& task = *impl->sync_task;
    SyncContext context;
    start_context(task, context);
    for (int stream = 0; stream < 2; ++stream) {
        ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // The header
        ASSERT_NO_FATAL_FAILURE(decode_next_item(task, context));  // Its chunk
        transfer_pending(task, context);
    }
    ASSERT_EQ(sink.written.size(), 2 * CHUNK_FRAMES * FRAME_BYTES);

    // Each report in turn, the estimate the finish time plus what is still queued.
    struct Report {
        const char* name;
        uint32_t frames_played;
        int64_t queued_us;
    };
    const Report reports[] = {
        {"half the old audio played", 480, 10'000 + 10'000},
        {"the rest of it and half the new audio", 960, 5'000},
        {"more than is queued", 1000, 0},
    };
    for (const Report& report : reports) {
        SCOPED_TRACE(report.name);
        task.notify_audio_played(report.frames_played, FINISH);
        task.process_playback_progress(context);
        EXPECT_EQ(context.new_audio_client_playtime, FINISH + report.queued_us);
    }
}

namespace {

// A player streaming 44.1 kHz stereo PCM, its codec header decoded as the sync thread would, past
// priming and not hard syncing, every chunk due a second ahead so none is skipped as late.
struct CutFixture {
    CutFixture() {
        this->impl->listener = &this->sink;
        this->impl->config.fixed_delay_us = -1'000'000;
        this->impl->handle_stream_start({pcm_stream(44100, 2, 16)});
        start_context(this->task, this->context);
        decode_next_item(this->task, this->context);  // The codec header
        this->context.hard_syncing = false;
    }
    // Queues a 4-frame chunk stamped `server_timestamp`.
    void receive(int64_t server_timestamp) {
        std::vector<uint8_t> chunk = filled_audio_chunk(0x5A, 16, server_timestamp);
        InboundMessage message = message_over(chunk);
        this->impl->handle_binary(message, true);
    }
    std::unique_ptr<PlayerRole::Impl> impl = make_impl();
    RecordingSink sink;
    SyncTask& task = *impl->sync_task;
    SyncContext context;
};

}  // namespace

// The chunk the sync task decoded before a stream/clear with from_timestamp is dropped, with the
// gap silence queued ahead of it, only if it starts at or after the cut; the task then loads the
// next chunk. A replacement queued after the cut and decoded before the task saw it is kept: the
// cut was applied while the replacement was not yet listed. Reaches SyncTask's apply_stream_cut()
// and event_flags_, the step and the flag the sync thread runs and reads.
TEST(PlayerStreamClearFrom, TheDecodedChunkGoesOnlyIfItStartsAtOrAfterTheCut) {
    constexpr int64_t CHUNK_TS = 200;
    constexpr size_t GAP_SILENCE = 64;
    struct Row {
        const char* name;
        int64_t cut;
        bool replacement;
        bool dropped;
    };
    const Row rows[] = {
        {"Control: the chunk starts before the cut", 300, false, false},
        {"the chunk starts at the cut", CHUNK_TS, false, true},
        {"the chunk starts after the cut", 100, false, true},
        {"a replacement queued after the cut", 100, true, false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CutFixture f;
        ASSERT_FALSE(testing::Test::HasFatalFailure());
        if (row.replacement) {
            f.impl->handle_stream_clear_from(row.cut);
        }
        f.receive(CHUNK_TS);
        ASSERT_NO_FATAL_FAILURE(decode_next_item(f.task, f.context));
        if (!row.replacement) {
            f.impl->handle_stream_clear_from(row.cut);
        }
        ASSERT_NE(f.task.event_flags_.get() & COMMAND_STREAM_CUT, 0U);
        const size_t decoded = f.context.decode_buffer.available();
        ASSERT_GT(decoded, 0U);
        f.context.silence_remaining = GAP_SILENCE;
        SyncTaskState state = SyncTaskState::TRANSFER_AUDIO;

        f.task.apply_stream_cut(f.context, state);
        EXPECT_EQ(f.task.event_flags_.get() & COMMAND_STREAM_CUT, 0U);
        EXPECT_EQ(f.context.decode_buffer.available(), row.dropped ? 0U : decoded);
        EXPECT_EQ(f.context.silence_remaining, row.dropped ? 0U : GAP_SILENCE);
        EXPECT_EQ(state, row.dropped ? SyncTaskState::LOAD_CHUNK : SyncTaskState::TRANSFER_AUDIO);
    }
}

// roles/player/v1.md "stream/clear player": the first chunk decoded at or after a cut is aligned
// against the settle threshold (hard_syncing), so an overlap with audio the sink already holds is
// dropped rather than soft-synced; a kept chunk before the cut is not, and the cut is spent on the
// first chunk past it, or on a seek. A replacement decoded before the sync task noted the cut is
// marked when it does, unless its sync already ran. Reaches SyncTask's apply_stream_cut() and
// apply_stream_clear(), the steps the sync thread runs on the cut and seek flags.
TEST(PlayerStreamClearFrom, TheFirstChunkFromTheCutIsAlignedTightly) {
    constexpr int64_t CUT = 200;
    enum class Cut : uint8_t {
        NONE,
        NOTED_BEFORE_DECODE,
        TWO_NOTED,
        NOTED_BEFORE_SYNC,
        NOTED_AFTER_SYNC,
        THEN_SEEK,
    };
    struct Row {
        const char* name;
        Cut cut;
        int64_t chunk_ts;
        bool hard_syncing;
        int64_t pending;
    };
    const Row rows[] = {
        {"Control: no cut", Cut::NONE, CUT, false, INT64_MAX},
        {"a kept chunk before the cut", Cut::NOTED_BEFORE_DECODE, CUT - 1, false, CUT},
        {"the chunk at the cut", Cut::NOTED_BEFORE_DECODE, CUT, true, INT64_MAX},
        {"a chunk after the cut", Cut::NOTED_BEFORE_DECODE, CUT + 100, true, INT64_MAX},
        {"the replacement of an earlier cut than the latest", Cut::TWO_NOTED, CUT, true, INT64_MAX},
        {"the replacement decoded before the cut was noted", Cut::NOTED_BEFORE_SYNC, CUT, true,
         INT64_MAX},
        {"the replacement already synced when the cut was noted", Cut::NOTED_AFTER_SYNC, CUT, false,
         INT64_MAX},
        {"a seek after the cut", Cut::THEN_SEEK, CUT - 1, true, INT64_MAX},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CutFixture f;
        ASSERT_FALSE(testing::Test::HasFatalFailure());
        SyncTaskState state = SyncTaskState::LOAD_CHUNK;
        if (row.cut != Cut::NONE) {
            f.impl->handle_stream_clear_from(CUT);
        }
        if (row.cut == Cut::NOTED_BEFORE_DECODE || row.cut == Cut::TWO_NOTED ||
            row.cut == Cut::THEN_SEEK) {
            f.task.apply_stream_cut(f.context, state);
        }
        if (row.cut == Cut::TWO_NOTED) {
            f.impl->handle_stream_clear_from(CUT + 100);
            f.task.apply_stream_cut(f.context, state);
        }
        if (row.cut == Cut::THEN_SEEK) {
            f.task.apply_stream_clear(f.context);
        }
        f.receive(row.chunk_ts);
        ASSERT_NO_FATAL_FAILURE(decode_next_item(f.task, f.context));
        if (row.cut == Cut::NOTED_BEFORE_SYNC || row.cut == Cut::NOTED_AFTER_SYNC) {
            state = row.cut == Cut::NOTED_BEFORE_SYNC ? SyncTaskState::SYNCHRONIZE_AUDIO
                                                      : SyncTaskState::TRANSFER_AUDIO;
            f.task.apply_stream_cut(f.context, state);
        }
        EXPECT_EQ(f.context.hard_syncing, row.hard_syncing);
        EXPECT_EQ(f.context.pending_cut_us, row.pending)
            << "the cut stays pending until a chunk reaches it, and only that long";
    }
}
