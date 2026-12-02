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

/// Tests for the source role (roles/source/v1.md): chunk bookkeeping and config validation, the
/// capture path and chunk assembly played on the test thread, the stream lifecycle on the
/// protocol task against an in-process stand-in connection over a live Noise session, the FLAC
/// encode path and the Opus one (built with SENDSPIN_ENABLE_OPUS), and a few wire scenarios end to
/// end against FakeEncryptedServer on loopback.

#include "connection_manager.h"
#include "crypto/constants.h"
#include "fake_persistence.h"
#include "lifecycle_test_fixtures.h"
#include "log_capture.h"
#include "loopback_connection.h"
#include "outbound_ring.h"
#include "persisted_name.h"
#include "platform/base64.h"
#include "platform/crypto.h"
#include "platform/time.h"
#include "protocol_messages.h"
#include "protocol_task.h"
#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/source_role.h"
#include "source_encoder_flac.h"
#include "source_role_impl.h"
#include "source_task.h"
#include "time_filter.h"
#ifdef SENDSPIN_ENABLE_OPUS
#include "source_encoder_opus.h"
#include <opus.h>
#endif

#include <gtest/gtest.h>
#include <micro_flac/flac_decoder.h>

#include <ArduinoJson.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <numbers>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

namespace {

// Distinct ports per wire test, apart from those the other lifecycle suites use.
constexpr uint16_t STREAM_TEST_PORT = 19200;
constexpr uint16_t CLOCK_GATE_TEST_PORT = 19201;
constexpr uint16_t CLOCK_GATE_CONTROL_TEST_PORT = 19202;
constexpr uint16_t CLIENT_RESTART_TEST_PORT = 19203;
constexpr uint16_t SOURCE_NAME_NO_RECORD_TEST_PORT = 19144;
constexpr uint16_t SOURCE_NAME_RECORD_TEST_PORT = 19145;
constexpr uint16_t SOURCE_NAME_OFFERED_OVER_CAP_TEST_PORT = 19164;
constexpr uint16_t SOURCE_NAME_FIXED_OVER_CAP_TEST_PORT = 19165;
constexpr uint16_t SOURCE_NAME_INACTIVE_OVER_CAP_TEST_PORT = 19166;
constexpr uint16_t SOURCE_NAME_UNPAIRED_OVER_CAP_TEST_PORT = 19167;
constexpr uint16_t MIXED_COMMAND_VALID_TEST_PORT = 19168;
constexpr uint16_t MIXED_COMMAND_SOURCE_REJECTED_TEST_PORT = 19169;
constexpr uint16_t MIXED_COMMAND_CLIENT_REJECTED_TEST_PORT = 19170;
constexpr uint16_t SOURCE_NAME_NO_PROVIDER_OVER_CAP_TEST_PORT = 19180;
constexpr uint16_t SOURCE_NAME_CLOCK_HELD_OVER_CAP_TEST_PORT = 19181;
constexpr uint16_t SOURCE_NAME_REPAIRING_TEST_PORT = 19182;

/// Whether this build has the Opus encoder; an OPUS config is valid only then.
#ifdef SENDSPIN_ENABLE_OPUS
constexpr bool OPUS_ENABLED = true;
#else
constexpr bool OPUS_ENABLED = false;
#endif

/// The default config's chunk: 20 ms of 48 kHz stereo 16-bit PCM.
constexpr int64_t CHUNK_MS = 20;
constexpr size_t CHUNK_BYTES = 48000 / 1000 * CHUNK_MS * 2 * 2;
/// One write_audio() call: 15 ms, so most chunks start partway into a write and are stamped from
/// its own first sample, not the write's.
constexpr int64_t WRITE_MS = 15;
constexpr size_t WRITE_BYTES = 48000 / 1000 * WRITE_MS * 2 * 2;

/// How far a server clock runs ahead of the client's, so a chunk stamp mapped onto the server
/// clock differs from one left on the client's.
constexpr int64_t SERVER_CLOCK_OFFSET_US = 10 * 1000 * 1000;

class RecordingSourceListener : public SourceRoleListener {
public:
    void on_streaming_started() override {
        ++this->starts;
    }
    void on_streaming_stopped() override {
        ++this->stops;
    }
    void on_input_name_changed(std::string_view name) override {
        this->names.emplace_back(name);
    }

    int starts{0};
    int stops{0};
    std::vector<std::string> names;
};

/// Never reports the network ready, so a started client opens no listening socket.
class NotReadyNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        return false;
    }
};

/// `len` bytes counting up from `first`, wrapping at 256.
std::vector<uint8_t> counting_bytes(size_t len, size_t first) {
    std::vector<uint8_t> bytes(len);
    for (size_t i = 0; i < len; ++i) {
        bytes[i] = static_cast<uint8_t>(first + i);
    }
    return bytes;
}

/// `len` bytes of reproducible white noise, which spends the most bits; `seed` picks the stretch.
std::vector<uint8_t> noise_bytes(size_t len, uint32_t seed) {
    std::vector<uint8_t> bytes(len);
    uint32_t lcg = seed;
    for (uint8_t& byte : bytes) {
        lcg = lcg * 1664525U + 1013904223U;
        byte = static_cast<uint8_t>(lcg >> 24);
    }
    return bytes;
}

std::string source_command_json(const char* command) {
    return std::string(R"({"type":"server/command","payload":{"source":{"command":")") + command +
           "\"}}}";
}

std::string activate_json(const std::string& roles_json) {
    return R"({"type":"server/activate","payload":{"activities":["playback"],"active_roles":)" +
           roles_json + "}}";
}

/// Keeps source@v1 active and drops 'playback'
constexpr const char* DROP_PLAYBACK_JSON =
    R"({"type":"server/activate","payload":{"activities":[],"active_roles":["source@v1"]}})";

/// A source role whose rings exist without its task thread, so the test thread plays the
/// capture thread, the source task (SourceTask::process()) and the protocol task's take. Reached,
/// since no public call stops the source task between its steps: SourceRole's impl_ (the task,
/// and the stream gate and codec a stream opening sets); SourceTask's capture_ring_,
/// outbound_ring_, event_flags_, protocol_task_ (pointed at the client's task), flac_encoder_
/// and opus_encoder_, created or set as start() does but with no thread, so what a step produced
/// stays to be read, and chunk_message_bytes_ (the size a completed chunk is acquired at).
struct CaptureRig {
    explicit CaptureRig(SourceRoleConfig config = {})
        : client(SendspinClientConfig{}),
          source(client.add_source(config)),
          task(*source.impl_->task) {
        this->task.capture_ring_ = std::make_unique<OutboundRing>();
        EXPECT_TRUE(this->task.capture_ring_->create(source_capture_ring_bytes(config),
                                                     MemoryLocation::PREFER_EXTERNAL));
        this->task.outbound_ring_ = std::make_unique<OutboundRing>();
        EXPECT_TRUE(this->task.outbound_ring_->create(
            derive_outbound_ring_bytes(this->task.chunk_message_bytes_, OUTBOUND_RING_ITEM_COUNT),
            MemoryLocation::PREFER_EXTERNAL));
        EXPECT_TRUE(this->task.event_flags_.create());
        this->task.protocol_task_ = this->client.protocol_task_.get();
    }

    /// Opens the gate on `generation` for a stream of `codec`, as the protocol task does when a
    /// stream opens.
    void open(uint32_t generation, SendspinCodecFormat codec = SendspinCodecFormat::PCM) {
        this->source.impl_->stream_codec.store(codec);
        this->source.impl_->stream_gate.store(SOURCE_GATE_OPEN | generation);
    }

    void close() {
        this->source.impl_->stream_gate.store(this->source.impl_->stream_gate.load() &
                                              ~SOURCE_GATE_OPEN);
    }

    /// Writes one WRITE_MS piece of counting bytes stamped `capture_us`.
    bool write(int64_t capture_us) {
        const std::vector<uint8_t> piece = counting_bytes(WRITE_BYTES, this->next_byte);
        this->next_byte += WRITE_BYTES;
        return this->source.write_audio(piece.data(), piece.size(), capture_us);
    }

    /// Runs the source task's steps until the capture ring is drained.
    void drain() {
        for (int i = 0; i < 64; ++i) {
            this->task.process(0);
        }
    }

    /// Takes every completed outbound item: its header and its payload.
    std::vector<std::pair<OutboundItemHeader, std::vector<uint8_t>>> take_chunks() {
        std::vector<std::pair<OutboundItemHeader, std::vector<uint8_t>>> chunks;
        size_t capacity = 0;
        while (void* item = this->task.outbound_ring_->take(&capacity, 0)) {
            const OutboundItemHeader header = outbound_item_header(item);
            const uint8_t* payload = outbound_item_message(item) + SOURCE_CHUNK_HEADER_SIZE;
            const size_t payload_len = header.data_len > SOURCE_CHUNK_HEADER_SIZE
                                           ? header.data_len - SOURCE_CHUNK_HEADER_SIZE
                                           : 0;
            chunks.emplace_back(header, std::vector<uint8_t>(payload, payload + payload_len));
            this->task.outbound_ring_->return_item(item);
        }
        return chunks;
    }

    SendspinClient client;
    SourceRole& source;
    SourceTask& task;
    size_t next_byte{0};
};

}  // namespace

// ============================================================================
// Bookkeeping and validation (pure functions)
// ============================================================================

// A chunk is stamped with its own first sample: one that starts partway into a capture item is
// later than the item's stamp by the frames already consumed (roles/source/v1.md "Source Audio
// Chunks (Binary)").
TEST(SourceBookkeeping, ChunkAnchorsOnItsOwnFirstSample) {
    constexpr size_t STEREO_16 = source_bytes_per_frame(2, 16);
    EXPECT_EQ(STEREO_16, 4U);
    EXPECT_EQ(source_bytes_per_frame(1, 24), 3U);
    EXPECT_EQ(source_ms_to_frames(20, 48000), 960U);
    EXPECT_EQ(source_ms_to_frames(5, 44100), 220U);  // 220.5 frames: only whole frames count
    EXPECT_EQ(source_frames_to_us(960, 48000), 20000);

    // Control: a chunk starting at the item's first byte keeps the item's stamp.
    EXPECT_EQ(source_entry_anchor_us(1000000, 0, STEREO_16, 48000), 1000000);
    // 480 frames (10 ms) into the item.
    EXPECT_EQ(source_entry_anchor_us(1000000, 480 * STEREO_16, STEREO_16, 48000), 1010000);
}

// One chunk, with its 9-byte header, must fit one Noise transport message: the send path
// encrypts it in place and never fragments it. A chunk holding no whole frame is unusable too.
TEST(SourceBookkeeping, ChunkBytesFitOneTransportMessage) {
    struct Row {
        const char* name;
        uint32_t sample_rate;
        uint8_t channels;
        uint8_t bit_depth;
        uint32_t chunk_ms;
        size_t expected;
    };
    const Row rows[] = {
        {"Control: the default 20 ms chunk", 48000, 2, 16, 20, CHUNK_BYTES},
        {"Control: 150 ms of 48 kHz stereo 32-bit fits", 48000, 2, 32, 150, 57600},
        {"150 ms of 48 kHz 8-channel 32-bit does not", 48000, 8, 32, 150, 0},
        {"5 ms at 100 Hz holds no whole frame", 100, 1, 16, 5, 0},
        {"zero channels", 48000, 0, 16, 20, 0},
        {"zero sample rate", 0, 2, 16, 20, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config;
        config.sample_rate = row.sample_rate;
        config.channels = row.channels;
        config.bit_depth = row.bit_depth;
        config.chunk_duration_ms = row.chunk_ms;
        EXPECT_EQ(source_chunk_bytes(config), row.expected);
    }

    // At the bound: the largest fitting chunk is accepted, one frame more is not. 8 channels of
    // 24-bit is a 24-byte frame; 65510 / 24 = 2729 frames.
    SourceRoleConfig at_bound;
    at_bound.channels = 8;
    at_bound.bit_depth = 24;
    at_bound.chunk_duration_ms = 1000;
    at_bound.sample_rate = 2729;
    EXPECT_EQ(source_chunk_bytes(at_bound), 2729U * 24U);
    at_bound.sample_rate = 2730;
    EXPECT_EQ(source_chunk_bytes(at_bound), 0U);
}

// The capture ring's margin covers the per-write overhead down to 0.5 ms writes: the default ring
// takes nearly all of its DEFAULT_CAPTURE_BUFFER_MS in 96-byte writes. A size too large to compute, or too small for
// a ring, is refused.
TEST(SourceBookkeeping, CaptureRingHoldsTheBufferWithItsMargin) {
    constexpr size_t HALF_MS_WRITE = 96;  // 24 frames of 48 kHz stereo 16-bit
    const SourceRoleConfig defaults;
    OutboundRing ring;
    ASSERT_TRUE(ring.create(source_capture_ring_bytes(defaults), MemoryLocation::PREFER_EXTERNAL));
    size_t writes = 0;
    while (void* item = ring.acquire(HALF_MS_WRITE, 0)) {
        ring.complete(item);
        ++writes;
    }
    // Nearly all: 14/15 of it, short only by the ring's own bookkeeping
    EXPECT_GE(writes / 2, SourceRoleConfig::DEFAULT_CAPTURE_BUFFER_MS * 14 / 15)
        << "writes=" << writes << ": the margin did not cover the 0.5 ms writes' overhead";

    struct Row {
        const char* name;
        uint32_t capture_ms;
        uint32_t sample_rate;
        uint8_t channels;
    };
    const Row refused[] = {
        {"too small for a ring", 1, 8000, 1},
        {"too large to size", UINT32_MAX, 48000, 2},
    };
    for (const Row& row : refused) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config;
        config.capture_buffer_ms = row.capture_ms;
        config.sample_rate = row.sample_rate;
        config.channels = row.channels;
        EXPECT_EQ(source_capture_ring_bytes(config), 0U);
    }
}

// Every way a config can be unusable leaves the role inert; values are rejected, never repaired.
TEST(SourceConfigValidation, RejectsUnusableFormats) {
    struct Row {
        const char* name;
        void (*mutate)(SourceRoleConfig&);
        bool valid;
    };
    const Row rows[] = {
        {"Control: the defaults", [](SourceRoleConfig&) {}, true},
        {"Control: 24-bit mono at the 5 ms floor",
         [](SourceRoleConfig& c) {
             c.channels = 1;
             c.bit_depth = 24;
             c.chunk_duration_ms = SourceRoleConfig::CHUNK_MIN_MS;
         },
         true},
        {"zero sample rate", [](SourceRoleConfig& c) { c.sample_rate = 0; }, false},
        {"zero channels", [](SourceRoleConfig& c) { c.channels = 0; }, false},
        {"Control: eight channels", [](SourceRoleConfig& c) { c.channels = 8; }, true},
        {"nine channels", [](SourceRoleConfig& c) { c.channels = 9; }, false},
        {"8-bit samples", [](SourceRoleConfig& c) { c.bit_depth = 8; }, false},
        {"chunk below 5 ms", [](SourceRoleConfig& c) { c.chunk_duration_ms = 4; }, false},
        {"chunk above 150 ms", [](SourceRoleConfig& c) { c.chunk_duration_ms = 151; }, false},
        {"chunk too large for one transport message",
         [](SourceRoleConfig& c) {
             c.channels = 8;
             c.bit_depth = 32;
             c.chunk_duration_ms = 150;
         },
         false},
        {"zero capture buffer", [](SourceRoleConfig& c) { c.capture_buffer_ms = 0; }, false},
        {"capture buffer too large to size",
         [](SourceRoleConfig& c) { c.capture_buffer_ms = UINT32_MAX; }, false},
        {"an unsupported codec",
         [](SourceRoleConfig& c) { c.codec = SendspinCodecFormat::UNSUPPORTED; }, false},
        // FLAC rules: at least 16 frames a chunk, and a worst-case frame within one transport
        // message
        {"Control: flac at the defaults",
         [](SourceRoleConfig& c) { c.codec = SendspinCodecFormat::FLAC; }, true},
        {"Control: flac ignores the opus settings",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.opus_bitrate = 0;
             c.opus_complexity = SourceRoleConfig::MAX_OPUS_COMPLEXITY + 1;
         },
         true},
        {"Control: flac from 32-bit, 8-channel capture",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.channels = 8;
             c.bit_depth = 32;
         },
         true},
        {"Control: flac at a 16-frame chunk",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.sample_rate = 3200;
             c.chunk_duration_ms = 5;
         },
         true},
        {"flac at a 15-frame chunk",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.sample_rate = 3000;
             c.chunk_duration_ms = 5;
         },
         false},
        // 150 ms of 16-bit stereo: the PCM fits one transport message at both rates (up to
        // 109186 Hz), micro-flac's worst-case frame (which charges each stereo channel one bit
        // wider) only at the first
        {"Control: flac whose worst-case frame just fits one transport message",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.sample_rate = 102726;
             c.chunk_duration_ms = 150;
         },
         true},
        {"flac whose worst-case frame outgrows one transport message by a frame",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::FLAC;
             c.sample_rate = 102727;
             c.chunk_duration_ms = 150;
         },
         false},
        // Opus rules: libopus's rates, 1 or 2 channels, 16-bit, one legal frame per chunk; none
        // is valid in a build without the encoder
        {"Control: opus at the defaults",
         [](SourceRoleConfig& c) { c.codec = SendspinCodecFormat::OPUS; }, OPUS_ENABLED},
        {"Control: opus at its lowest rate, mono, shortest frame, and top bitrate and complexity",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.sample_rate = 8000;
             c.channels = 1;
             c.chunk_duration_ms = 5;
             c.opus_bitrate = SourceRoleConfig::MAX_OPUS_BITRATE;
             c.opus_complexity = SourceRoleConfig::MAX_OPUS_COMPLEXITY;
         },
         OPUS_ENABLED},
        {"Control: opus at its longest frame and lowest bitrate",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.chunk_duration_ms = 60;
             c.opus_bitrate = SourceRoleConfig::MIN_OPUS_BITRATE;
         },
         OPUS_ENABLED},
        {"Control: opus at 12 kHz, 10 ms",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.sample_rate = 12000;
             c.chunk_duration_ms = 10;
         },
         OPUS_ENABLED},
        {"Control: opus at 24 kHz, 40 ms",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.sample_rate = 24000;
             c.chunk_duration_ms = 40;
         },
         OPUS_ENABLED},
        {"Control: opus at 16 kHz",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.sample_rate = 16000;
         },
         OPUS_ENABLED},
        {"Control: pcm ignores the opus settings",
         [](SourceRoleConfig& c) {
             c.opus_bitrate = 0;
             c.opus_complexity = SourceRoleConfig::MAX_OPUS_COMPLEXITY + 1;
         },
         true},
        {"opus at 44.1 kHz",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.sample_rate = 44100;
         },
         false},
        {"opus with three channels",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.channels = 3;
         },
         false},
        {"opus from 24-bit capture",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.bit_depth = 24;
         },
         false},
        {"opus 25 ms chunk",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.chunk_duration_ms = 25;
         },
         false},
        {"opus bitrate below libopus's range",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.opus_bitrate = SourceRoleConfig::MIN_OPUS_BITRATE - 1;
         },
         false},
        {"opus bitrate above libopus's range",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.opus_bitrate = SourceRoleConfig::MAX_OPUS_BITRATE + 1;
         },
         false},
        {"opus complexity above libopus's range",
         [](SourceRoleConfig& c) {
             c.codec = SendspinCodecFormat::OPUS;
             c.opus_complexity = SourceRoleConfig::MAX_OPUS_COMPLEXITY + 1;
         },
         false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config;
        row.mutate(config);
        EXPECT_EQ(SourceRole::Impl::validate_config(config), row.valid);
    }
}

// messaging.md "client/hello" and roles/source/v1.md "client/state source object": a usable role
// lists itself in supported_roles, an unusable one not at all, and the state object always carries
// a signal, absent until one is set. The hello and state objects are built without a server,
// through SourceRole's impl_.
TEST(SourceRoleObjects, HelloAndStateFields) {
    SendspinClient client(SendspinClientConfig{});
    SourceRole& source = client.add_source(SourceRoleConfig{});

    ClientHelloMessage hello;
    source.impl_->build_hello_fields(hello);
    ASSERT_EQ(hello.supported_roles.size(), 1U);
    EXPECT_EQ(hello.supported_roles[0], SendspinRole::SOURCE);

    ClientStateMessage state;
    source.impl_->build_state_fields(state);
    ASSERT_TRUE(state.source.has_value());
    EXPECT_EQ(state.source->signal, SourceSignal::ABSENT) << "absent until one is set";
    source.set_signal(SourceSignal::PRESENT);
    source.impl_->build_state_fields(state);
    EXPECT_EQ(state.source->signal, SourceSignal::PRESENT);
    source.set_signal(SourceSignal::ABSENT);
    source.impl_->build_state_fields(state);
    EXPECT_EQ(state.source->signal, SourceSignal::ABSENT);

    // An unusable config is never advertised, and does not fail the client's start.
    SendspinClient bad_client(SendspinClientConfig{});
    SourceRoleConfig bad_config;
    bad_config.channels = 0;
    SourceRole& bad = bad_client.add_source(bad_config);
    ClientHelloMessage bad_hello;
    bad.impl_->build_hello_fields(bad_hello);
    EXPECT_TRUE(bad_hello.supported_roles.empty());
    EXPECT_TRUE(bad.impl_->start(nullptr, nullptr));
    EXPECT_EQ(bad.impl_->task->outbound_ring(), nullptr) << "an unusable source started its task";
}

// ============================================================================
// Capture and chunk assembly (the test thread plays the capture thread and the source task)
// ============================================================================

// write_audio() takes whole frames into an open stream, stamped with the capture time given and
// the generation the gate names; it refuses a closed gate, a partial or empty write and one longer
// than any capture item, and puts nothing in the capture ring when it refuses.
TEST(SourceCapture, WritesWholeFramesIntoAnOpenStream) {
    const size_t bytes_per_frame = source_bytes_per_frame(2, 16);
    const size_t largest_write = [&] {
        CaptureRig probe;
        return probe.task.capture_ring_->max_message_bytes() / bytes_per_frame * bytes_per_frame;
    }();
    struct Row {
        const char* name;
        bool open;
        size_t len;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: whole frames into an open stream", true, WRITE_BYTES, true},
        {"Control: the largest write a capture item holds", true, largest_write, true},
        {"the gate is closed", false, WRITE_BYTES, false},
        {"a partial frame", true, 3, false},
        {"whole frames and a partial one", true, WRITE_BYTES + 2, false},
        {"an empty write", true, 0, false},
        {"one frame longer than any capture item", true, largest_write + bytes_per_frame, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CaptureRig rig;
        if (row.open) {
            rig.open(7);
        }
        const std::vector<uint8_t> piece = counting_bytes(std::max<size_t>(row.len, 1), 0);
        EXPECT_EQ(rig.source.write_audio(piece.data(), row.len, 123456), row.accepted);

        size_t capacity = 0;
        void* item = rig.task.capture_ring_->take(&capacity, 0);
        ASSERT_EQ(item != nullptr, row.accepted);
        if (item != nullptr) {
            const OutboundItemHeader header = outbound_item_header(item);
            EXPECT_EQ(header.capture_time_us, 123456);
            EXPECT_EQ(header.generation, 7U);
            EXPECT_EQ(header.data_len, row.len);
            EXPECT_EQ(std::memcmp(outbound_item_message(item), piece.data(), row.len), 0);
            rig.task.capture_ring_->return_item(item);
        }
    }
}

// A write with no capture time ends now, so its first frame, which chunks are stamped from, is
// one write's duration earlier.
TEST(SourceCapture, UnstampedWriteEndsNow) {
    CaptureRig rig;
    rig.open(1);
    const std::vector<uint8_t> piece(WRITE_BYTES, 0);
    const int64_t before_us = platform_time_us();
    ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), 0));
    const int64_t after_us = platform_time_us();

    size_t capacity = 0;
    void* item = rig.task.capture_ring_->take(&capacity, 0);
    ASSERT_NE(item, nullptr);
    const int64_t stamp = outbound_item_header(item).capture_time_us;
    EXPECT_GE(stamp, before_us - WRITE_MS * 1000);
    EXPECT_LE(stamp, after_us - WRITE_MS * 1000);
    rig.task.capture_ring_->return_item(item);
}

// A run of refused writes belongs to one stream: the first write under a new generation ends the
// last stream's run, logging its count, and a refusal there starts a run of its own. The run
// shows only in the log, so the test reads its count (SourceTask's producer_drop_log_, its
// InboundDropLog::dropped_).
TEST(SourceCapture, EachStreamStartsItsOwnDropRun) {
    CaptureRig rig;
    rig.open(1);
    int64_t stamp = 0;
    while (rig.write(stamp)) {
        stamp += WRITE_MS * 1000;
    }
    EXPECT_FALSE(rig.write(stamp));
    ASSERT_EQ(rig.task.producer_drop_log_.dropped_, 2U);

    // The ring stays full, so the new stream's first write is refused too
    rig.close();
    rig.open(2);
    EXPECT_FALSE(rig.write(stamp));
    EXPECT_EQ(rig.task.producer_drop_log_.dropped_, 1U);
}

// The source task assembles chunks of exactly chunk_duration_ms across write boundaries: the
// payloads concatenate to the captured bytes, each chunk is stamped with its own first sample's
// capture time and its stream's generation, and the protocol task is left the type byte and the
// timestamp to write.
TEST(SourceChunks, ChunksSpanWritesAndAnchorOnTheirFirstSample) {
    CaptureRig rig;
    rig.open(3);
    constexpr int64_t FIRST_CAPTURE_US = 5000000;
    for (int64_t n = 0; n < 4; ++n) {  // 60 ms
        ASSERT_TRUE(rig.write(FIRST_CAPTURE_US + n * WRITE_MS * 1000));
    }
    rig.drain();

    const auto chunks = rig.take_chunks();
    ASSERT_EQ(chunks.size(), 3U);
    for (size_t n = 0; n < chunks.size(); ++n) {
        SCOPED_TRACE(n);
        const auto& [header, payload] = chunks[n];
        EXPECT_EQ(header.generation, 3U);
        EXPECT_EQ(header.data_len, SOURCE_CHUNK_HEADER_SIZE + CHUNK_BYTES);
        EXPECT_EQ(header.capture_time_us,
                  FIRST_CAPTURE_US + static_cast<int64_t>(n) * CHUNK_MS * 1000);
        EXPECT_EQ(payload, counting_bytes(CHUNK_BYTES, n * CHUNK_BYTES));
    }
}

// A chunk carries one stream's audio only. The audio of a stream that closed is never read, a
// chunk the stream changed under part-way is completed empty (the protocol task returns it
// unsent), and the partial chunk in progress when the task stops is completed empty too. The
// stop row runs the task's loop (run()) to its exit.
TEST(SourceChunks, AChunkNeverOutlivesItsStream) {
    struct Chunk {
        uint32_t generation;
        bool full;
    };
    struct Row {
        const char* name;
        std::function<void(CaptureRig&)> stage;
        std::vector<Chunk> expected;
    };
    const Row rows[] = {
        {"Control: one stream throughout",
         [](CaptureRig& rig) {
             rig.open(1);
             rig.write(0);
             rig.write(15000);
             rig.drain();
         },
         {{1, true}}},
        {"the stream changes part-way through a chunk",
         [](CaptureRig& rig) {
             rig.open(1);
             rig.write(0);
             rig.drain();
             rig.open(2);
             rig.write(100000);
             rig.write(115000);
             rig.drain();
         },
         {{0, false}, {2, true}}},
        {"a closed stream's audio waiting in the capture ring",
         [](CaptureRig& rig) {
             rig.open(1);
             rig.write(0);
             rig.write(15000);
             rig.close();
             rig.drain();
         },
         {}},
        {"the task stops with a chunk in progress",
         [](CaptureRig& rig) {
             rig.open(1);
             rig.write(0);
             rig.drain();
             rig.task.event_flags_.set(SourceTaskBits::SOURCE_COMMAND_STOP);
             rig.task.run();
         },
         {{0, false}}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CaptureRig rig;
        row.stage(rig);
        const auto chunks = rig.take_chunks();
        ASSERT_EQ(chunks.size(), row.expected.size());
        for (size_t i = 0; i < chunks.size(); ++i) {
            SCOPED_TRACE(i);
            const OutboundItemHeader& header = chunks[i].first;
            if (row.expected[i].full) {
                EXPECT_EQ(header.generation, row.expected[i].generation);
                EXPECT_EQ(header.data_len, SOURCE_CHUNK_HEADER_SIZE + CHUNK_BYTES);
            } else {
                EXPECT_EQ(header.data_len, 0U) << "a chunk mixing streams was completed";
            }
        }
    }
}

// roles/source/v1.md "Source Audio Chunks (Binary)": after a stall the source resumes from live
// capture rather than burst stale audio. A full capture ring refuses the write and the task drops
// the backlog, and the chunk it has begun, as it takes its next capture item or as it waits for
// outbound room; the next chunk with audio then starts at the first write made after. An outbound
// ring with no room for a chunk is a send stall the capture ring rides out, so the backlog stays,
// as it does for a write too long for any capture item, which is refused without counting as a
// stall. Reached: SourceTask's chunk_item_ (a chunk begun but not filled) and bytes_per_frame_
// (to size a write of whole frames that only its length refuses).
TEST(SourceChunks, AStallResumesFromLiveCapture) {
    enum class Stall : uint8_t {
        NONE,
        OVERSIZED_WRITE,
        CAPTURE_FULL,
        CAPTURE_FULL_MID_CHUNK,
        OUTBOUND_FULL,
        OUTBOUND_FULL_THEN_CAPTURE_FULL
    };
    struct Row {
        const char* name;
        Stall stall;
    };
    const Row rows[] = {
        {"Control: no stall", Stall::NONE},
        {"a write too long for any capture item keeps the backlog", Stall::OVERSIZED_WRITE},
        {"the capture ring overflows", Stall::CAPTURE_FULL},
        {"the capture ring overflows part-way through a chunk", Stall::CAPTURE_FULL_MID_CHUNK},
        {"the outbound ring has no room: the backlog waits", Stall::OUTBOUND_FULL},
        {"the capture ring overflows while the outbound ring has no room",
         Stall::OUTBOUND_FULL_THEN_CAPTURE_FULL},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CaptureRig rig;
        rig.open(1);
        std::vector<void*> held;
        const bool outbound_full = row.stall == Stall::OUTBOUND_FULL ||
                                   row.stall == Stall::OUTBOUND_FULL_THEN_CAPTURE_FULL;
        if (outbound_full) {
            // Every item completed and never taken, as behind a protocol task that cannot send
            OutboundRing& outbound = *rig.task.outbound_ring_;
            while (void* item = outbound.acquire(rig.task.chunk_message_bytes_, 0)) {
                rig.task.outbound_ring_->complete(item);
                held.push_back(item);
            }
        }
        // Backlog: a few writes, or as many as the capture ring holds
        constexpr int64_t BACKLOG_US = 1000000;
        int64_t stamp = BACKLOG_US;
        for (int i = 0; i < 3; ++i) {
            ASSERT_TRUE(rig.write(stamp));
            stamp += WRITE_MS * 1000;
        }
        if (row.stall == Stall::CAPTURE_FULL_MID_CHUNK) {
            rig.task.process(0);  // The first write begins a chunk it does not fill
            ASSERT_NE(rig.task.chunk_item_, nullptr);
        }
        if (row.stall == Stall::OVERSIZED_WRITE) {
            // Whole frames, so the length alone refuses it
            const size_t bytes_per_frame = rig.task.bytes_per_frame_;
            const std::vector<uint8_t> oversized(
                (rig.task.capture_ring_->max_message_bytes() / bytes_per_frame + 1) *
                    bytes_per_frame,
                0);
            ASSERT_FALSE(rig.source.write_audio(oversized.data(), oversized.size(), stamp));
        }
        if (outbound_full) {
            rig.task.process(0);  // Takes the first write and finds no outbound room
        }
        if (row.stall == Stall::CAPTURE_FULL || row.stall == Stall::CAPTURE_FULL_MID_CHUNK ||
            row.stall == Stall::OUTBOUND_FULL_THEN_CAPTURE_FULL) {
            while (rig.write(stamp)) {
                stamp += WRITE_MS * 1000;
            }
        }
        const bool stalled = row.stall == Stall::CAPTURE_FULL ||
                             row.stall == Stall::CAPTURE_FULL_MID_CHUNK ||
                             row.stall == Stall::OUTBOUND_FULL_THEN_CAPTURE_FULL;
        if (stalled || outbound_full) {
            // The next capture item taken, or the next wait for outbound room, at which an
            // overflowed backlog goes
            rig.task.process(0);
            size_t capacity = 0;
            if (stalled) {
                EXPECT_EQ(rig.task.capture_ring_->take(&capacity, 0), nullptr)
                    << "the backlog was kept";
            }
            for (size_t i = 0; i < held.size(); ++i) {
                ASSERT_NE(rig.task.outbound_ring_->take(&capacity, 0), nullptr);
            }
            for (void* item : held) {
                rig.task.outbound_ring_->return_item(item);
            }
        }

        constexpr int64_t LIVE_US = 90000000;
        ASSERT_TRUE(rig.write(LIVE_US));
        ASSERT_TRUE(rig.write(LIVE_US + WRITE_MS * 1000));
        rig.drain();
        const auto chunks = rig.take_chunks();
        const auto first_audio = std::find_if(chunks.begin(), chunks.end(), [](const auto& chunk) {
            return chunk.first.data_len != 0;
        });
        ASSERT_NE(first_audio, chunks.end());
        EXPECT_EQ(first_audio->first.capture_time_us, stalled ? LIVE_US : BACKLOG_US);
    }
}

// ============================================================================
// Stream lifecycle on the protocol task (stand-in connection)
// ============================================================================

namespace {

/// A started client with a source, its protocol task stopped so the test thread plays it, and a
/// stand-in connection over a live Noise session installed as the admitted owner of source@v1.
/// The network never reports ready, so no socket is opened. What the stand-in sends is decrypted
/// on the initiator's side, in order, into wire(), each entry tagged with the step that sent it.
/// Reached, to install the stand-in as the protocol task does and play that task's steps:
/// SendspinClient's protocol_task_ (stopped), connection_manager_ (its install_admitted(),
/// find_admitted(), close_admission() and liveness_timeout_us_, off so the stand-in's silence does
/// not close it), json_arena_, process_json_message(), protocol_tick(),
/// high_performance_ref_count_ (an open stream's hold) and offers_source_name(), whose answer is
/// the listing the client/state the stand-in is never sent would have recorded;
/// SendspinTimeBurst's
/// next_burst_due_time_ (no burst falls due); and SourceRole's impl_ (the task's
/// chunk_message_bytes_, to complete a chunk as the source task would, and the stream gate).
class SourceStandIn {
public:
    struct Peer {
        std::shared_ptr<FailingWriteConnection> conn;
        LoopbackResult loopback;
        size_t decrypted{0};
    };

    /// @param source_config The source's config; an invalid one leaves the role not running.
    /// @param add_after_start Adds the source only once the client has started, so it never runs.
    explicit SourceStandIn(bool synced = true, SourceRoleConfig source_config = {},
                           bool add_after_start = false) {
        SendspinClientConfig config;
        config.name = "Source Stand-in Client";
        this->client = std::make_unique<SendspinClient>(config);
        this->client->set_network_provider(&this->network);
        this->client->set_persistence_provider(&this->persistence);
        if (!add_after_start) {
            this->source = &this->client->add_source(source_config);
        }
        EXPECT_TRUE(this->client->start());
        this->client->protocol_task_->stop();
        if (add_after_start) {
            this->source = &this->client->add_source(source_config);
        }
        this->source->set_listener(&this->listener);
        this->client->connection_manager_->liveness_timeout_us_ = 0;
        this->connect(synced);
    }

    /// Runs the final tick stop() would have the protocol task run, unless the test stopped the
    /// client itself.
    ~SourceStandIn() {
        if (this->client->is_started()) {
            this->client->connection_manager_->close_admission();
            (void)this->client->protocol_tick();
            this->client->stop();
        }
    }

    SourceStandIn(const SourceStandIn&) = delete;
    SourceStandIn& operator=(const SourceStandIn&) = delete;

    /// Installs a fresh stand-in as the admitted owner of source@v1.
    void connect(bool synced) {
        auto loopback = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(loopback.has_value());
        auto conn = std::make_shared<FailingWriteConnection>();
        conn->set_json_arena(*this->client->json_arena_);
        conn->set_noise_session(std::move(loopback->responder_session));
        conn->set_noise_handshake_result(id_text("stand-in-server"), PskCategory::LONG_TERM,
                                         id_text("stand-in"));
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        conn->apply_server_activate({SendspinActivity::PLAYBACK}, ActiveRoles{"source@v1"},
                                    std::nullopt, std::nullopt);
        // No time burst falls due during a test, so no client/time interleaves.
        conn->time_burst().next_burst_due_time_ =
            platform_time_us() / 1000 + SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
        if (synced) {
            sync(*conn);
        }
        this->client->connection_manager_->install_admitted(conn,
                                                            role_mask_bit(SendspinRole::SOURCE));
        // The listing the client/state the stand-in is never sent would have recorded
        this->client->connection_manager_->find_admitted(conn.get())->source_name_listed =
            this->client->offers_source_name(*conn);
        this->peers.push_back(Peer{conn, std::move(loopback.value())});
    }

    FailingWriteConnection& conn() {
        return *this->peers.back().conn;
    }

    /// One measurement: the server clock runs SERVER_CLOCK_OFFSET_US ahead.
    static void sync(SendspinConnection& conn) {
        conn.time_filter().update(SERVER_CLOCK_OFFSET_US, 1000, platform_time_us());
    }

    /// A server message on the current stand-in, as the protocol task dispatches it.
    void deliver(const std::string& json) {
        this->client->json_arena_->reset();
        this->client->process_json_message(this->conn(), json.data(), json.size(),
                                           platform_time_us());
    }

    /// A protocol-task tick, then a main-loop drain.
    void tick() {
        (void)this->client->protocol_tick();
        this->client->loop();
    }

    /// Writes one full chunk of `generation` into the outbound ring as the source task completes
    /// it.
    void produce_chunk(uint32_t generation) {
        SourceTask& task = *this->source->impl_->task;
        void* item = task.outbound_ring()->acquire(task.chunk_message_bytes_, 0);
        ASSERT_NE(item, nullptr);
        const std::vector<uint8_t> payload = counting_bytes(CHUNK_BYTES, 0);
        std::memcpy(outbound_item_message(item) + SOURCE_CHUNK_HEADER_SIZE, payload.data(),
                    payload.size());
        set_outbound_item_header(
            item, OutboundItemHeader{.capture_time_us = platform_time_us(),
                                     .generation = generation,
                                     .data_len = static_cast<uint32_t>(SOURCE_CHUNK_HEADER_SIZE +
                                                                       CHUNK_BYTES)});
        task.outbound_ring()->complete(item);
    }

    /// The generation the gate names, open or not.
    uint32_t generation() const {
        return this->source->impl_->stream_gate.load() & SOURCE_GENERATION_MASK;
    }

    /// Decrypts what the stand-ins sent since the last call into the log, tagged `step`: a
    /// client/state as "state+" or "state-" by its availability, a source chunk as "chunk", the
    /// stream messages as "start" and "end", anything else by its type.
    void collect(int step) {
        for (Peer& peer : this->peers) {
            const auto& frames = peer.conn->sent_binary_;
            for (; peer.decrypted < frames.size(); ++peer.decrypted) {
                std::vector<uint8_t> plaintext =
                    raw_decrypt(peer.loopback.initiator.recv_cs, frames[peer.decrypted]);
                ASSERT_FALSE(plaintext.empty()) << "a frame did not authenticate";
                std::string name;
                if (plaintext[0] == SENDSPIN_BINARY_SOURCE_AUDIO) {
                    name = "chunk";
                    this->chunks.push_back(plaintext);
                } else if (plaintext[0] == MSG_TYPE_JSON_BODY) {
                    JsonDocument doc;
                    ASSERT_FALSE(deserializeJson(
                        doc, std::string(plaintext.begin() + 1, plaintext.end())));
                    const std::string type = doc["type"] | "";
                    if (type == "client/state") {
                        name = doc["payload"]["available"].as<bool>() ? "state+" : "state-";
                        std::string source_object;
                        serializeJson(doc["payload"]["source"], source_object);
                        this->source_states.push_back(source_object);
                    } else if (type == "client-stream/start") {
                        name = "start";
                        std::string source_object;
                        serializeJson(doc["payload"]["source"], source_object);
                        this->stream_starts.push_back(source_object);
                    } else if (type == "client-stream/end") {
                        name = "end";
                    } else {
                        name = type;
                    }
                } else {
                    name = "binary";
                }
                this->wire.push_back(std::to_string(step) + " " + name);
            }
        }
    }

    /// How many chunk items the outbound ring can hand out now; OUTBOUND_RING_ITEM_COUNT once
    /// every chunk sent or returned is back. Leaves the ring as it was.
    size_t free_outbound_items() {
        SourceTask& task = *this->source->impl_->task;
        OutboundRing& ring = *task.outbound_ring();
        std::vector<void*> items;
        while (void* item = ring.acquire(task.chunk_message_bytes_, 0)) {
            ring.complete(item);
            items.push_back(item);
        }
        size_t capacity = 0;
        for (size_t i = 0; i < items.size(); ++i) {
            EXPECT_EQ(ring.take(&capacity, 0), items[i]);
        }
        for (void* item : items) {
            ring.return_item(item);
        }
        return items.size();
    }

    NotReadyNetworkProvider network;
    InMemoryPersistenceProvider persistence;
    RecordingSourceListener listener;
    std::unique_ptr<SendspinClient> client;
    SourceRole* source{nullptr};
    std::vector<Peer> peers;
    std::vector<std::string> wire;
    std::vector<std::vector<uint8_t>> chunks;
    /// The source object of each client-stream/start, serialized.
    std::vector<std::string> stream_starts;
    /// The source object of each client/state, serialized.
    std::vector<std::string> source_states;
};

}  // namespace

// roles/source/v1.md "Source command semantics" and connection.md "Re-handshake", played step by
// step on the protocol task. A start counts only while 'playback' is declared, and dropping it
// ends the stream as removing the role does. Each step is followed by a protocol tick and a
// main-loop drain, and what the server receives is tagged with the step that sent it. A chunk is
// one the source task completed with the stream's generation (or the previous stream's). The
// listener's callbacks stay paired, and an open stream holds high-performance networking. A quiet
// window clears SendspinConnection's first_activate_received_ as a re-handshake's message 1 does,
// which handle_noise_rehandshake() needs a whole re-handshake to reach.
TEST(SourceStream, CommandsOpenAndCloseTheStream) {
    enum class Step : uint8_t {
        START,
        STOP,
        UNAVAILABLE,
        AVAILABLE,
        REMOVE_ROLE,
        RESTORE_ROLE,
        DROP_PLAYBACK,
        CHUNK,
        CHUNK_OF_PREVIOUS_STREAM,
        SYNC,
        QUIET_WINDOW,
        ACTIVATE,
        LOSE_CONNECTION,
    };
    using enum Step;
    struct Row {
        const char* name;
        bool synced;
        std::vector<Step> steps;
        std::vector<std::string> wire;
        int starts;
        int stops;
    };
    const Row rows[] = {
        {"Control: a start opens the stream", true, {START}, {"0 start"}, 1, 0},
        {"Control: a chunk of the open stream is sent", true, {START, CHUNK},
         {"0 start", "1 chunk"}, 1, 0},
        {"a start while open has no effect", true, {START, START}, {"0 start"}, 1, 0},
        {"a stop ends the stream, and a later chunk of it is not sent", true, {START, STOP, CHUNK},
         {"0 start", "1 end"}, 1, 1},
        {"a stop with nothing open is ignored", true, {STOP}, {}, 0, 0},
        {"a chunk of the previous stream is not sent on the next", true,
         {START, STOP, START, CHUNK_OF_PREVIOUS_STREAM}, {"0 start", "1 end", "2 start"}, 2, 1},
        {"a start while unavailable is ignored, and availability does not resume it", true,
         {UNAVAILABLE, START, AVAILABLE}, {"0 state-", "2 state+"}, 0, 0},
        {"becoming unavailable ends the stream before the state reports it", true,
         {START, UNAVAILABLE}, {"0 start", "1 end", "1 state-"}, 1, 1},
        {"removing the role ends the stream; restoring it needs a new start", true,
         {START, REMOVE_ROLE, RESTORE_ROLE}, {"0 start", "1 end", "1 state+", "2 state+"}, 1, 1},
        {"dropping playback ends the stream; restoring it needs a new start", true,
         {START, DROP_PLAYBACK, ACTIVATE}, {"0 start", "1 end"}, 1, 1},
        {"a start without playback is ignored, and restoring playback does not resume it", true,
         {DROP_PLAYBACK, START, ACTIVATE}, {}, 0, 0},
        {"dropping playback cancels an opening still waiting for the time sync", false,
         {START, DROP_PLAYBACK, ACTIVATE, SYNC}, {}, 0, 0},
        {"dropping playback as a quiet window ends sends the end ahead of the state", true,
         {START, QUIET_WINDOW, DROP_PLAYBACK}, {"0 start", "2 end", "2 state+"}, 1, 1},
        {"a lost connection ends the stream without a message", true,
         {START, LOSE_CONNECTION, CHUNK}, {"0 start"}, 1, 1},
        {"the next connection opens on its own start", true, {START, LOSE_CONNECTION, START},
         {"0 start", "2 start"}, 2, 1},
        {"a start before the time sync opens at the first measurement", false, {START, SYNC},
         {"1 start"}, 1, 0},
        {"an opening waits for a quiet window to end", true, {QUIET_WINDOW, START, ACTIVATE},
         {"2 state+", "2 start"}, 1, 0},
        {"a chunk inside a quiet window is dropped and the stream persists", true,
         {START, QUIET_WINDOW, CHUNK, ACTIVATE, CHUNK}, {"0 start", "3 state+", "4 chunk"}, 1, 0},
        {"a stop inside a quiet window owes its end to the activation, ahead of its state", true,
         {START, QUIET_WINDOW, STOP, ACTIVATE}, {"0 start", "3 end", "3 state+"}, 1, 1},
        {"a stop and a start inside a quiet window: the owed end precedes the new start", true,
         {START, QUIET_WINDOW, STOP, START, ACTIVATE},
         {"0 start", "4 end", "4 state+", "4 start"}, 2, 1},
        {"a stop cancels an opening still waiting for the time sync", false, {START, STOP, SYNC},
         {}, 0, 0},
        {"becoming unavailable cancels an opening still waiting for the time sync", false,
         {START, UNAVAILABLE, AVAILABLE, SYNC}, {"3 state+"}, 0, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceStandIn rig(row.synced);
        uint32_t previous_generation = 0;
        for (size_t i = 0; i < row.steps.size(); ++i) {
            switch (row.steps[i]) {
                case START:
                    previous_generation = rig.generation();
                    rig.deliver(source_command_json("start"));
                    break;
                case STOP:
                    rig.deliver(source_command_json("stop"));
                    break;
                case UNAVAILABLE:
                    rig.client->set_available(false);
                    break;
                case AVAILABLE:
                    rig.client->set_available(true);
                    break;
                case REMOVE_ROLE:
                    rig.deliver(activate_json("[]"));
                    break;
                case DROP_PLAYBACK:
                    rig.deliver(DROP_PLAYBACK_JSON);
                    break;
                case RESTORE_ROLE:
                case ACTIVATE:
                    rig.deliver(activate_json(R"(["source@v1"])"));
                    break;
                case CHUNK:
                    rig.produce_chunk(rig.generation());
                    break;
                case CHUNK_OF_PREVIOUS_STREAM:
                    rig.produce_chunk(previous_generation);
                    break;
                case SYNC:
                    SourceStandIn::sync(rig.conn());
                    break;
                case QUIET_WINDOW:
                    // What a re-handshake's Noise message 1 does (handle_noise_rehandshake())
                    rig.conn().first_activate_received_ = false;
                    break;
                case LOSE_CONNECTION:
                    rig.conn().detach_inbound();
                    rig.tick();
                    rig.connect(true);
                    break;
            }
            rig.tick();
            rig.collect(static_cast<int>(i));
        }
        EXPECT_EQ(rig.wire, row.wire);
        EXPECT_EQ(rig.listener.starts, row.starts);
        EXPECT_EQ(rig.listener.stops, row.stops);
        const bool streaming = row.starts > row.stops;
        EXPECT_EQ(rig.source->is_streaming(), streaming);
        EXPECT_EQ(rig.client->high_performance_ref_count_, streaming ? 1 : 0);
        EXPECT_EQ(rig.free_outbound_items(), OUTBOUND_RING_ITEM_COUNT)
            << "a chunk was not returned";
        for (const std::string& start : rig.stream_starts) {
            EXPECT_EQ(start, R"({"codec":"pcm","channels":2,"sample_rate":48000,"bit_depth":16})");
        }
    }
}

// A start reaches only a running role: one whose config was rejected, or one added after the
// client started, has no task to stream, so the start is ignored and capture is refused.
TEST(SourceStream, AStartOpensOnlyARunningRole) {
    struct Row {
        const char* name;
        SourceRoleConfig config;
        bool add_after_start;
        bool opens;
    };
    SourceRoleConfig rejected;
    rejected.chunk_duration_ms = 0;
    const Row rows[] = {
        {"Control: a valid role added before start", SourceRoleConfig{}, false, true},
        {"a rejected config", rejected, false, false},
        {"a role added after start", SourceRoleConfig{}, true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceStandIn rig(true, row.config, row.add_after_start);
        rig.deliver(source_command_json("start"));
        rig.tick();
        rig.collect(0);
        EXPECT_EQ(rig.wire, row.opens ? std::vector<std::string>{"0 start"}
                                      : std::vector<std::string>{});
        EXPECT_EQ(rig.source->is_streaming(), row.opens);
        const std::vector<uint8_t> pcm = counting_bytes(WRITE_BYTES, 0);
        EXPECT_EQ(rig.source->write_audio(pcm.data(), pcm.size(), 0), row.opens);
    }
}

// roles/source/v1.md "server/hello source@v1 support object": after a stop with
// unsupported_format, later starts on that connection announce a format every server accepts
// (flac or pcm at 16 or 24 bit, 1 or 2 channels, 16000, 44100, or 48000 Hz), so an opus source
// falls back to flac, or are declined with client-stream/end (roles/source/v1.md "Source command
// semantics") when the capture format is outside that set. The refusal binds only the
// connection it came on.
TEST(SourceStream, AnUnsupportedFormatStopLimitsLaterStartsToTheBaselineSet) {
    enum class Step : uint8_t { START, STOP, REFUSE, RECONNECT };
    using enum Step;
    struct Row {
        const char* name;
        SourceRoleConfig config;
        std::vector<Step> steps;
        std::vector<std::string> wire;
        std::vector<std::string> codecs;  // The codec of each client-stream/start
    };
    const auto with = [](auto configure) {
        SourceRoleConfig config;
        configure(config);
        return config;
    };
    const SourceRoleConfig opus =
        with([](SourceRoleConfig& c) { c.codec = SendspinCodecFormat::OPUS; });
    const SourceRoleConfig flac =
        with([](SourceRoleConfig& c) { c.codec = SendspinCodecFormat::FLAC; });
    const SourceRoleConfig rate_96k = with([](SourceRoleConfig& c) { c.sample_rate = 96000; });
    const SourceRoleConfig bits_32 = with([](SourceRoleConfig& c) { c.bit_depth = 32; });
    const SourceRoleConfig channels_3 = with([](SourceRoleConfig& c) { c.channels = 3; });
    const SourceRoleConfig mono_24_bit_16k = with([](SourceRoleConfig& c) {
        c.sample_rate = 16000;
        c.channels = 1;
        c.bit_depth = 24;
    });
    const SourceRoleConfig rate_44k1 = with([](SourceRoleConfig& c) { c.sample_rate = 44100; });
    const Row rows[] = {
        {"Control: a plain stop leaves opus announced", opus, {START, STOP, START},
         {"0 start", "1 end", "2 start"}, {"opus", "opus"}},
        {"an opus source announces flac after a refusal", opus, {START, REFUSE, START},
         {"0 start", "1 end", "2 start"}, {"opus", "flac"}},
        {"a flac source keeps flac after a refusal", flac, {START, REFUSE, START},
         {"0 start", "1 end", "2 start"}, {"flac", "flac"}},
        {"16 kHz mono 24 bit is kept after a refusal", mono_24_bit_16k, {START, REFUSE, START},
         {"0 start", "1 end", "2 start"}, {"pcm", "pcm"}},
        {"44.1 kHz is kept after a refusal", rate_44k1, {START, REFUSE, START},
         {"0 start", "1 end", "2 start"}, {"pcm", "pcm"}},
        {"Control: a plain stop leaves 96 kHz announced", rate_96k, {START, STOP, START},
         {"0 start", "1 end", "2 start"}, {"pcm", "pcm"}},
        {"96 kHz is declined after a refusal", rate_96k, {START, REFUSE, START},
         {"0 start", "1 end", "2 end"}, {"pcm"}},
        {"32 bit is declined after a refusal", bits_32, {START, REFUSE, START},
         {"0 start", "1 end", "2 end"}, {"pcm"}},
        {"3 channels are declined after a refusal", channels_3, {START, REFUSE, START},
         {"0 start", "1 end", "2 end"}, {"pcm"}},
        {"the next connection is not bound by the refusal", rate_96k,
         {START, REFUSE, RECONNECT, START}, {"0 start", "1 end", "3 start"}, {"pcm", "pcm"}},
    };
    const std::string hello =
        R"({"type":"server/hello","payload":{"name":"Stand-in","source@v1_support":)"
        R"({"supported_codecs":["pcm","flac","opus"]}}})";
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        if (row.config.codec == SendspinCodecFormat::OPUS && !OPUS_ENABLED) {
            continue;
        }
        SourceStandIn rig(true, row.config);
        rig.deliver(hello);
        for (size_t i = 0; i < row.steps.size(); ++i) {
            switch (row.steps[i]) {
                case START:
                    rig.deliver(source_command_json("start"));
                    break;
                case STOP:
                    rig.deliver(source_command_json("stop"));
                    break;
                case REFUSE:
                    rig.deliver(R"({"type":"server/command","payload":{"source":)"
                                R"({"command":"stop","unsupported_format":true}}})");
                    break;
                case RECONNECT:
                    rig.conn().detach_inbound();
                    rig.tick();
                    rig.connect(true);
                    rig.deliver(hello);
                    break;
            }
            rig.tick();
            rig.collect(static_cast<int>(i));
        }
        EXPECT_EQ(rig.wire, row.wire);
        std::vector<std::string> codecs;
        for (const std::string& start : rig.stream_starts) {
            JsonDocument doc;
            ASSERT_FALSE(deserializeJson(doc, start));
            codecs.push_back(doc["codec"].as<std::string>());
        }
        EXPECT_EQ(codecs, row.codecs);
        EXPECT_EQ(rig.listener.starts, static_cast<int>(row.codecs.size()));
        EXPECT_EQ(rig.source->is_streaming(),
                  !row.wire.empty() && row.wire.back().ends_with("start"));
    }
}

// Captured audio reaches the server as a type 12 binary message: the server-clock time of its
// first sample, mapped through the stream connection's own filter, then the captured bytes
// untouched. The source task is the real one; the test thread plays the capture thread and the
// protocol task.
TEST(SourceStream, CaptureGoesOutStampedOnTheServerClock) {
    SourceStandIn rig;
    rig.deliver(source_command_json("start"));
    rig.tick();
    ASSERT_TRUE(rig.source->is_streaming());

    const int64_t capture_us = platform_time_us();
    const std::vector<uint8_t> pcm = counting_bytes(2 * WRITE_BYTES, 0);
    ASSERT_TRUE(rig.source->write_audio(pcm.data(), WRITE_BYTES, capture_us));
    ASSERT_TRUE(rig.source->write_audio(pcm.data() + WRITE_BYTES, WRITE_BYTES,
                                        capture_us + WRITE_MS * 1000));
    // No timeout: a chunk that never arrives hangs here and the suite watchdog names it.
    while (rig.chunks.empty()) {
        rig.tick();
        rig.collect(1);
        std::this_thread::yield();
    }

    const std::vector<uint8_t>& chunk = rig.chunks.front();
    ASSERT_EQ(chunk.size(), SOURCE_CHUNK_HEADER_SIZE + CHUNK_BYTES);
    EXPECT_EQ(chunk[0], SENDSPIN_BINARY_SOURCE_AUDIO);
    EXPECT_EQ(be64_to_host(chunk.data() + 1),
              rig.conn().time_filter().compute_server_time(capture_us));
    EXPECT_GT(be64_to_host(chunk.data() + 1), capture_us + SERVER_CLOCK_OFFSET_US / 2)
        << "the stamp was left on the client clock";
    EXPECT_TRUE(std::equal(chunk.begin() + SOURCE_CHUNK_HEADER_SIZE, chunk.end(), pcm.begin()));
}

// A chunk send that fails after its encrypt closes the connection, which the tick's loss pass
// drops at once: the stream closes without a message, write_audio() refuses audio and the
// listener hears the stop. The Control row's send succeeds.
TEST(SourceStream, AFailedChunkSendDropsTheConnection) {
    for (const bool fails : {false, true}) {
        SCOPED_TRACE(fails ? "the send fails" : "Control: the send succeeds");
        SourceStandIn rig;
        rig.deliver(source_command_json("start"));
        rig.tick();
        auto conn = rig.peers.back().conn;
        if (fails) {
            conn->writes_before_refusal = 0;
        }
        rig.produce_chunk(rig.generation());
        rig.tick();

        EXPECT_EQ(rig.client->connection_manager_->find_admitted(conn.get()) == nullptr, fails);
        EXPECT_EQ(conn->close_transport_now_calls_, fails ? 1 : 0);
        EXPECT_EQ(rig.listener.stops, fails ? 1 : 0);
        EXPECT_EQ(rig.source->is_streaming(), !fails);
        EXPECT_EQ(rig.free_outbound_items(), OUTBOUND_RING_ITEM_COUNT)
            << "a chunk was not returned";
        // Last: audio the open stream accepts starts a chunk on the source task's thread, which
        // then holds an item
        const std::vector<uint8_t> piece(WRITE_BYTES, 0);
        EXPECT_EQ(rig.source->write_audio(piece.data(), piece.size(), 0), !fails);
    }
}

// SendspinClient::stop() with the stream open: the shutdown pass ends the stream ahead of the
// goodbye, and the drain inside stop() reports the stop and releases the stream's hold. The
// shutdown pass is the stopped protocol task's final tick.
TEST(SourceStream, StopEndsAnOpenStreamAheadOfTheGoodbye) {
    SourceStandIn rig;
    rig.deliver(source_command_json("start"));
    rig.tick();
    rig.collect(0);
    ASSERT_EQ(rig.client->high_performance_ref_count_, 1);

    rig.client->connection_manager_->close_admission();
    (void)rig.client->protocol_tick();
    rig.collect(1);
    rig.client->stop();
    EXPECT_EQ(rig.wire, (std::vector<std::string>{"0 start", "1 end", "1 client/goodbye"}));
    EXPECT_EQ(rig.listener.stops, 1);
    EXPECT_FALSE(rig.source->is_streaming());
    EXPECT_EQ(rig.client->high_performance_ref_count_, 0);
    const std::vector<uint8_t> piece(WRITE_BYTES, 0);
    EXPECT_FALSE(rig.source->write_audio(piece.data(), piece.size(), 0)) << "accepted when stopped";
}

// ============================================================================
// FLAC
// ============================================================================

namespace {

SourceRoleConfig make_flac_config() {
    SourceRoleConfig config;
    config.codec = SendspinCodecFormat::FLAC;
    return config;
}

/// `frames` frames of packed little-endian PCM in the config's format: a 440 Hz sine at half
/// scale plus a little noise, a different phase in each channel, which FLAC's predictors compress
std::vector<uint8_t> music_bytes(size_t frames, const SourceRoleConfig& config, uint32_t seed) {
    const size_t bytes_per_sample = config.bit_depth / 8U;
    std::vector<uint8_t> pcm(frames * config.channels * bytes_per_sample);
    const double amplitude = std::ldexp(0.5, config.bit_depth - 1);
    uint32_t lcg = seed;
    size_t pos = 0;
    for (size_t i = 0; i < frames; ++i) {
        for (uint8_t ch = 0; ch < config.channels; ++ch) {
            lcg = lcg * 1664525U + 1013904223U;
            const double phase =
                2.0 * std::numbers::pi * 440.0 * static_cast<double>(i) / config.sample_rate + ch;
            const auto sample = static_cast<int32_t>(amplitude * std::sin(phase)) +
                                static_cast<int32_t>(lcg >> 28);
            for (size_t b = 0; b < bytes_per_sample; ++b) {
                pcm[pos++] = static_cast<uint8_t>(static_cast<uint32_t>(sample) >> (8 * b));
            }
        }
    }
    return pcm;
}

/// Decodes a stream back to packed PCM as a server does, from client-stream/start's Base64
/// codec_header and the chunk payloads, each of which must be exactly one frame.
std::vector<uint8_t> decode_flac(std::string_view codec_header,
                                 const std::vector<std::vector<uint8_t>>& frames) {
    std::vector<uint8_t> header(codec_header.size());
    size_t header_len = 0;
    EXPECT_EQ(platform_base64_decode(header.data(), header.size(), &header_len,
                                     reinterpret_cast<const uint8_t*>(codec_header.data()),
                                     codec_header.size()),
              0);
    micro_flac::FLACDecoder decoder;
    size_t consumed = 0;
    size_t samples = 0;
    EXPECT_EQ(decoder.decode(header.data(), header_len, static_cast<uint8_t*>(nullptr), 0,
                             consumed, samples),
              micro_flac::FLAC_DECODER_HEADER_READY);
    EXPECT_EQ(consumed, header_len) << "the codec header is the marker and STREAMINFO alone";

    const size_t bytes_per_sample = decoder.get_stream_info().bytes_per_sample();
    std::vector<uint8_t> block(decoder.get_output_buffer_size_samples() * bytes_per_sample);
    std::vector<uint8_t> pcm;
    for (const auto& frame : frames) {
        EXPECT_EQ(decoder.decode(frame.data(), frame.size(), block.data(), block.size(), consumed,
                                 samples),
                  micro_flac::FLAC_DECODER_SUCCESS);
        EXPECT_EQ(consumed, frame.size()) << "a payload is not exactly one frame";
        pcm.insert(pcm.end(), block.begin(),
                   block.begin() + static_cast<std::ptrdiff_t>(samples * bytes_per_sample));
    }
    return pcm;
}

}  // namespace

// roles/source/v1.md "client-stream/start", codec framing: each chunk encodes to one FLAC frame,
// and the codec header plus the frames decode back to exactly the capture at every sample width,
// whether the chunk was assembled in input_buffer() or sits 9 bytes into an outbound item (in ==
// out, unaligned). Incompressible audio is stored verbatim, larger than its PCM but within
// max_payload_bytes(). A chunk longer than one block is refused.
TEST(SourceFlacEncoder, RoundTripsLosslesslyFromEitherPlacement) {
    struct Row {
        const char* name;
        uint32_t sample_rate;
        uint8_t channels;
        uint8_t bit_depth;
        uint32_t chunk_ms;
    };
    const Row rows[] = {
        {"16-bit stereo, 20 ms at 48 kHz", 48000, 2, 16, 20},
        {"24-bit mono, 5 ms at 44.1 kHz", 44100, 1, 24, 5},
        {"32-bit stereo, 10 ms at 16 kHz", 16000, 2, 32, 10},
        {"16-bit, three channels, 10 ms at 16 kHz", 16000, 3, 16, 10},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config = make_flac_config();
        config.sample_rate = row.sample_rate;
        config.channels = row.channels;
        config.bit_depth = row.bit_depth;
        config.chunk_duration_ms = row.chunk_ms;
        ASSERT_TRUE(SourceRole::Impl::validate_config(config));
        FlacSourceEncoder encoder(config);
        ASSERT_TRUE(encoder.init(config));

        const size_t chunk_bytes = source_chunk_bytes(config);
        const size_t frame_bytes = source_bytes_per_frame(row.channels, row.bit_depth);
        const size_t max_payload = encoder.max_payload_bytes();
        std::vector<uint8_t> item(SOURCE_CHUNK_HEADER_SIZE + max_payload);
        uint8_t* payload = item.data() + SOURCE_CHUNK_HEADER_SIZE;
        std::vector<uint8_t> capture;
        std::vector<std::vector<uint8_t>> frames;
        constexpr uint32_t CHUNKS = 6;
        for (uint32_t n = 0; n < CHUNKS; ++n) {
            SCOPED_TRACE(n);
            const bool noise = n == CHUNKS - 1;
            const std::vector<uint8_t> pcm = noise ? noise_bytes(chunk_bytes, n + 1)
                                                   : music_bytes(chunk_bytes / frame_bytes, config,
                                                                 n + 1);
            // Alternating placements, so both carry the stream; the verbatim noise frame is
            // encoded in place
            uint8_t* const in = n % 2 == 0 ? encoder.input_buffer() : payload;
            std::memcpy(in, pcm.data(), chunk_bytes);
            const size_t written = encoder.encode(in, chunk_bytes, payload, max_payload);
            ASSERT_GT(written, 0U);
            EXPECT_EQ(written > chunk_bytes, noise) << written << " bytes from " << chunk_bytes;
            capture.insert(capture.end(), pcm.begin(), pcm.end());
            frames.emplace_back(payload, payload + written);
        }
        EXPECT_EQ(decode_flac(encoder.codec_header(), frames), capture);

        EXPECT_EQ(encoder.encode(payload, chunk_bytes + frame_bytes, payload, max_payload), 0U)
            << "a chunk one frame long was encoded";
    }
}

// reset() restarts the frame numbering for a new stream, and so does running out of frame
// numbers (2^31), rather than failing every chunk after: each encodes the same audio exactly as
// the stream's first frame did. Exhaustion is unreachable otherwise, so the test sets micro-flac's
// FLACEncoder::frame_number_ (through FlacSourceEncoder's encoder_) past the last number.
TEST(SourceFlacEncoder, ResetAndFrameNumberExhaustionRestartTheNumbering) {
    const SourceRoleConfig config = make_flac_config();
    FlacSourceEncoder encoder(config);
    ASSERT_TRUE(encoder.init(config));
    const std::vector<uint8_t> pcm = music_bytes(source_chunk_bytes(config) / 4, config, 1);
    std::vector<uint8_t> out(encoder.max_payload_bytes());
    const auto encode = [&] {
        const size_t written = encoder.encode(pcm.data(), pcm.size(), out.data(), out.size());
        return std::vector<uint8_t>(out.begin(),
                                    out.begin() + static_cast<std::ptrdiff_t>(written));
    };

    const std::vector<uint8_t> first = encode();
    ASSERT_FALSE(first.empty());
    EXPECT_NE(encode(), first) << "Control: the same audio as frame 1 encoded as frame 0";
    encoder.reset();
    EXPECT_EQ(encode(), first);

    // Past micro-flac's last frame number; reaching it for real takes over a year of 20 ms chunks
    encoder.encoder_.frame_number_ = 1U << 31;
    EXPECT_EQ(encode(), first);
}

// The source task reserves each outbound item at the worst-case frame, which a FLAC config always
// needs over its PCM chunk, and each chunk carries one whole frame stamped with its first captured
// sample (FLAC has no encoder delay); white noise stores verbatim, past the PCM, and still decodes
// back to the capture.
TEST(SourceFlacChunks, EachChunkIsOneFrameReservedAtTheWorstCase) {
    const SourceRoleConfig config = make_flac_config();
    CaptureRig rig(config);
    ASSERT_TRUE(rig.task.flac_encoder_->init(config));
    const size_t max_payload = rig.task.flac_encoder_->max_payload_bytes();
    EXPECT_GT(max_payload, CHUNK_BYTES);
    EXPECT_EQ(rig.task.chunk_message_bytes_,
              SOURCE_CHUNK_HEADER_SIZE + max_payload + AEAD_TAG_SIZE);

    constexpr int64_t FIRST_CAPTURE_US = 5000000;
    constexpr int CHUNKS = static_cast<int>(OUTBOUND_RING_ITEM_COUNT);
    std::vector<uint8_t> capture;
    rig.open(1, SendspinCodecFormat::FLAC);
    for (int n = 0; n < CHUNKS; ++n) {
        const std::vector<uint8_t> piece = noise_bytes(CHUNK_BYTES, n + 1);
        ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(),
                                           FIRST_CAPTURE_US + n * CHUNK_MS * 1000));
        rig.drain();
        capture.insert(capture.end(), piece.begin(), piece.end());
    }

    const auto chunks = rig.take_chunks();
    ASSERT_EQ(chunks.size(), static_cast<size_t>(CHUNKS));
    std::vector<std::vector<uint8_t>> frames;
    for (size_t n = 0; n < chunks.size(); ++n) {
        SCOPED_TRACE(n);
        const auto& [header, payload] = chunks[n];
        EXPECT_GT(payload.size(), CHUNK_BYTES) << "a verbatim frame was cut to the PCM's size";
        EXPECT_EQ(header.data_len, SOURCE_CHUNK_HEADER_SIZE + payload.size());
        EXPECT_EQ(header.capture_time_us,
                  FIRST_CAPTURE_US + static_cast<int64_t>(n) * CHUNK_MS * 1000);
        frames.push_back(payload);
    }
    const std::optional<std::string_view> codec_header =
        rig.task.codec_header(SendspinCodecFormat::FLAC);
    ASSERT_TRUE(codec_header.has_value());
    EXPECT_EQ(decode_flac(*codec_header, frames), capture);
}

// Each stream starts the encoder afresh: a second stream fed the same capture opens with the same
// frame as the first, which FLAC produces only from frame number 0. The control shows the
// numbering matters: within one stream the same capture encodes differently later on.
TEST(SourceFlacChunks, EachStreamResetsTheEncoder) {
    const SourceRoleConfig config = make_flac_config();
    CaptureRig rig(config);
    ASSERT_TRUE(rig.task.flac_encoder_->init(config));
    const std::vector<uint8_t> piece = music_bytes(CHUNK_BYTES / 4, config, 1);

    rig.open(1, SendspinCodecFormat::FLAC);
    for (int n = 0; n < 2; ++n) {
        ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), 1000000));
        rig.drain();
    }
    auto chunks = rig.take_chunks();
    rig.open(2, SendspinCodecFormat::FLAC);
    ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), 2000000));
    rig.drain();
    for (auto& chunk : rig.take_chunks()) {
        chunks.push_back(std::move(chunk));
    }
    ASSERT_EQ(chunks.size(), 3U);
    EXPECT_NE(chunks[1].second, chunks[0].second)
        << "Control: the same capture later in a stream encoded the same";
    EXPECT_EQ(chunks[2].second, chunks[0].second)
        << "the second stream's first frame carries the first stream's frame number";
}

// roles/source/v1.md "client-stream/start": a FLAC role announces flac with the codec header (the
// `fLaC` marker and STREAMINFO, in Base64) to a server whose server/hello lists it, and its chunks
// decode with that header back to the capture; to a server that does not, it streams the same
// capture as pcm, with no codec_header. The protocol task and the server are played on the test
// thread; the source task is the real one.
TEST(SourceFlacStream, FlacIsAnnouncedWithItsHeaderOnlyWhenTheServerListsIt) {
    struct Row {
        const char* name;
        SendspinCodecFormat role_codec;
        std::optional<std::string> server_codecs;  // supported_codecs, or no support object
        bool flac;
    };
    const Row rows[] = {
        {"Control: the server lists flac", SendspinCodecFormat::FLAC, R"(["pcm","flac"])", true},
        {"the server sends no source@v1 support object", SendspinCodecFormat::FLAC, std::nullopt,
         false},
        {"a pcm role to a server listing flac", SendspinCodecFormat::PCM, R"(["pcm","flac"])",
         false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config;
        config.codec = row.role_codec;
        SourceStandIn rig(true, config);
        std::string hello = R"({"type":"server/hello","payload":{"name":"Stand-in")";
        if (row.server_codecs.has_value()) {
            hello += R"(,"source@v1_support":{"supported_codecs":)" + *row.server_codecs + "}";
        }
        rig.deliver(hello + "}}");
        rig.deliver(source_command_json("start"));
        rig.tick();
        rig.collect(0);
        ASSERT_EQ(rig.stream_starts.size(), 1U);
        JsonDocument start;
        ASSERT_FALSE(deserializeJson(start, rig.stream_starts[0]));
        EXPECT_EQ(start["codec"].as<std::string>(), row.flac ? "flac" : "pcm");
        EXPECT_EQ(start["codec_header"].is<std::string>(), row.flac);

        const int64_t capture_us = platform_time_us();
        const std::vector<uint8_t> pcm = noise_bytes(2 * WRITE_BYTES, 1);
        ASSERT_TRUE(rig.source->write_audio(pcm.data(), WRITE_BYTES, capture_us));
        ASSERT_TRUE(rig.source->write_audio(pcm.data() + WRITE_BYTES, WRITE_BYTES,
                                            capture_us + WRITE_MS * 1000));
        // No timeout: a chunk that never arrives hangs here and the suite watchdog names it.
        while (rig.chunks.empty()) {
            rig.tick();
            rig.collect(1);
            std::this_thread::yield();
        }

        const std::vector<uint8_t>& chunk = rig.chunks.front();
        const std::vector<uint8_t> payload(chunk.begin() + SOURCE_CHUNK_HEADER_SIZE, chunk.end());
        const std::vector<uint8_t> captured(pcm.begin(), pcm.begin() + CHUNK_BYTES);
        if (row.flac) {
            EXPECT_EQ(decode_flac(start["codec_header"].as<std::string>(), {payload}), captured);
        } else {
            EXPECT_EQ(payload, captured);
        }
    }
}

// ============================================================================
// Opus
// ============================================================================

#ifdef SENDSPIN_ENABLE_OPUS

namespace {

SourceRoleConfig make_opus_config() {
    SourceRoleConfig config;
    config.codec = SendspinCodecFormat::OPUS;
    return config;
}

/// Frames one Opus packet decodes to through micro-opus's decoder, configured from the rate and
/// channels alone as a server's is (roles/source/v1.md "client-stream/start"), or the libopus
/// error.
int opus_packet_frames(const std::vector<uint8_t>& packet, uint32_t rate, uint8_t channels) {
    int err = OPUS_OK;
    OpusDecoder* decoder =
        opus_decoder_create(static_cast<opus_int32>(rate), static_cast<int>(channels), &err);
    if (decoder == nullptr) {
        return err;
    }
    const int max_frames = static_cast<int>(rate / 1000 * 120);  // libopus's longest frame
    std::vector<opus_int16> pcm(static_cast<size_t>(max_frames) * channels);
    const int frames = opus_decode(decoder, packet.data(), static_cast<opus_int32>(packet.size()),
                                   pcm.data(), max_frames, 0);
    opus_decoder_destroy(decoder);
    return frames;
}

/// Gives a rig the Opus encoder its OPUS config's start() would create.
void install_opus_encoder(CaptureRig& rig, const SourceRoleConfig& config) {
    auto encoder = std::make_unique<OpusSourceEncoder>();
    ASSERT_TRUE(encoder->init(config));
    rig.task.opus_encoder_ = std::move(encoder);
}

}  // namespace

// The encoder runs CELT only, whose delay is 2.5 ms at every rate (SILK-capable modes report
// 6.5 ms). OPUS_GET_LOOKAHEAD counts samples at the encoder's rate, so 16 kHz catches a
// conversion at the wrong rate.
TEST(SourceOpusEncoder, LookaheadIsCeltOnlyAtEveryRate) {
    OpusSourceEncoder at48k;
    ASSERT_TRUE(at48k.init(make_opus_config()));
    EXPECT_EQ(at48k.lookahead_us(), 2500);

    SourceRoleConfig mono16k = make_opus_config();
    mono16k.sample_rate = 16000;
    mono16k.channels = 1;
    OpusSourceEncoder at16k;
    ASSERT_TRUE(at16k.init(mono16k));
    EXPECT_EQ(at16k.lookahead_us(), 2500);
}

// micro-opus README, "Pseudostack Sizing": what an encode needs of the pseudostack depends on its
// channels, on whether its chunk outgrows one 20 ms frame, and on the build's arithmetic.
TEST(SourceOpusEncoder, PseudostackMustHoldTheEncode) {
    struct Row {
        const char* name;
        uint8_t channels;
        uint32_t chunk_ms;
        bool floating_point;
        uint32_t least_bytes;
    };
    const Row rows[] = {
        {"mono, fixed point", 1, 20, false, 32768},
        {"stereo, fixed point", 2, 20, false, 49152},
        {"mono over 20 ms, fixed point", 1, 40, false, 57344},
        {"stereo over 20 ms, fixed point", 2, 60, false, 57344},
        {"mono, floating point", 1, 20, true, 36864},
        {"stereo, floating point", 2, 20, true, 61440},
        {"mono over 20 ms, floating point", 1, 40, true, 120000},
        {"stereo over 20 ms, floating point", 2, 60, true, 120000},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config = make_opus_config();
        config.channels = row.channels;
        config.chunk_duration_ms = row.chunk_ms;
        EXPECT_TRUE(
            OpusSourceEncoder::pseudostack_fits(row.least_bytes, config, row.floating_point))
            << "Control: exactly enough";
        EXPECT_FALSE(
            OpusSourceEncoder::pseudostack_fits(row.least_bytes - 1, config, row.floating_point));
    }
}

// Where the PCM sits does not change the packet: assembled in input_buffer() as the task does,
// or in place behind a chunk header (in == out, not int16-aligned), it encodes as from a separate
// buffer. Anything but one full chunk is refused.
TEST(SourceOpusEncoder, InputPlacementLeavesThePacket) {
    constexpr size_t PCM_BYTES = 960 * 4;
    const std::vector<uint8_t> input = noise_bytes(PCM_BYTES, 1);

    OpusSourceEncoder separate;
    ASSERT_TRUE(separate.init(make_opus_config()));
    std::vector<uint8_t> out(OpusSourceEncoder::MAX_PACKET_BYTES);
    const size_t separate_len = separate.encode(input.data(), PCM_BYTES, out.data(), out.size());
    ASSERT_GT(separate_len, 0U);
    out.resize(separate_len);

    OpusSourceEncoder assembled;
    ASSERT_TRUE(assembled.init(make_opus_config()));
    std::memcpy(assembled.input_buffer(), input.data(), PCM_BYTES);
    std::vector<uint8_t> packet(OpusSourceEncoder::MAX_PACKET_BYTES);
    packet.resize(
        assembled.encode(assembled.input_buffer(), PCM_BYTES, packet.data(), packet.size()));
    EXPECT_EQ(packet, out);

    OpusSourceEncoder in_place;
    ASSERT_TRUE(in_place.init(make_opus_config()));
    std::vector<uint8_t> item(SOURCE_CHUNK_HEADER_SIZE + OpusSourceEncoder::MAX_PACKET_BYTES);
    uint8_t* payload = item.data() + SOURCE_CHUNK_HEADER_SIZE;
    std::memcpy(payload, input.data(), PCM_BYTES);
    const size_t in_place_len =
        in_place.encode(payload, PCM_BYTES, payload, OpusSourceEncoder::MAX_PACKET_BYTES);
    EXPECT_EQ(std::vector<uint8_t>(payload, payload + in_place_len), out);

    EXPECT_EQ(separate.encode(input.data(), PCM_BYTES - 4, out.data(), out.size()), 0U)
        << "a chunk one frame short was encoded";
}

// A failed encode returns 0 and logs once per run of failures: the first failure logs, the ones
// after it do not until an encode succeeds again.
TEST(SourceOpusEncoder, AFailureLogsOncePerEpisode) {
    constexpr size_t PCM_BYTES = 960 * 4;
    const std::vector<uint8_t> input = noise_bytes(PCM_BYTES, 1);
    OpusSourceEncoder encoder;
    ASSERT_TRUE(encoder.init(make_opus_config()));
    std::vector<uint8_t> out(OpusSourceEncoder::MAX_PACKET_BYTES);

    StderrCapture capture;
    // No room for a packet: libopus refuses the encode (OPUS_BAD_ARG)
    EXPECT_EQ(encoder.encode(input.data(), PCM_BYTES, out.data(), 0), 0U);
    EXPECT_EQ(encoder.encode(input.data(), PCM_BYTES, out.data(), 0), 0U);
    EXPECT_GT(encoder.encode(input.data(), PCM_BYTES, out.data(), out.size()), 0U)
        << "Control: an encode with room succeeds";
    EXPECT_EQ(encoder.encode(input.data(), PCM_BYTES, out.data(), 0), 0U);
    const std::string log = capture.release();

    size_t error_lines = 0;
    for (size_t at = log.find("E sendspin.source_encoder"); at != std::string::npos;
         at = log.find("E sendspin.source_encoder", at + 1)) {
        ++error_lines;
    }
    EXPECT_EQ(error_lines, 2U) << log;
}

// roles/source/v1.md "client-stream/start", codec framing: each chunk is exactly one Opus packet,
// which decodes to the chunk's frames. The outbound item records the packet's length and is
// reserved at the larger of an Opus packet's worst case and the FLAC fallback's (an OPUS role
// streams FLAC to a server without opus), whose frame of incompressible audio outgrows the PCM
// chunk, and the stamp names the first sample the decoder emits: the chunk's first captured
// sample less the encoder's lookahead.
TEST(SourceOpusChunks, EachChunkIsOnePacketReservedAtTheWorstCase) {
    struct Row {
        const char* name;
        uint32_t sample_rate;
        uint8_t channels;
        uint32_t chunk_ms;
        uint32_t bitrate;
        bool flac_frame_is_larger;
        bool packet_outgrows_pcm;
    };
    const Row rows[] = {
        {"Control: 5 ms of 8 kHz mono at the top bitrate: a packet outgrows its 80 bytes of PCM",
         8000, 1, 5, SourceRoleConfig::MAX_OPUS_BITRATE, false, true},
        {"the defaults, 20 ms of 48 kHz stereo: the FLAC frame is the larger", 48000, 2, 20,
         SourceRoleConfig::DEFAULT_OPUS_BITRATE, true, false},
        {"60 ms of 48 kHz stereo: the FLAC frame is the larger", 48000, 2, 60,
         SourceRoleConfig::DEFAULT_OPUS_BITRATE, true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config = make_opus_config();
        config.sample_rate = row.sample_rate;
        config.channels = row.channels;
        config.chunk_duration_ms = row.chunk_ms;
        config.opus_bitrate = row.bitrate;
        ASSERT_TRUE(SourceRole::Impl::validate_config(config));
        CaptureRig rig(config);
        install_opus_encoder(rig, config);
        const size_t flac_payload = FlacSourceEncoder::max_payload_bytes(config);
        EXPECT_GT(flac_payload, source_chunk_bytes(config));
        EXPECT_EQ(flac_payload > OpusSourceEncoder::MAX_PACKET_BYTES, row.flac_frame_is_larger);
        const size_t reserved_payload =
            row.flac_frame_is_larger ? flac_payload : OpusSourceEncoder::MAX_PACKET_BYTES;
        EXPECT_EQ(rig.task.chunk_message_bytes_,
                  SOURCE_CHUNK_HEADER_SIZE + reserved_payload + AEAD_TAG_SIZE);

        const size_t chunk_bytes = source_chunk_bytes(config);
        const auto chunk_frames = static_cast<int>(chunk_bytes / (2U * row.channels));
        const int64_t chunk_us = static_cast<int64_t>(row.chunk_ms) * 1000;
        constexpr int64_t FIRST_CAPTURE_US = 5000000;
        constexpr int CHUNKS = static_cast<int>(OUTBOUND_RING_ITEM_COUNT);
        rig.open(1, SendspinCodecFormat::OPUS);
        for (int n = 0; n < CHUNKS; ++n) {
            const std::vector<uint8_t> piece = noise_bytes(chunk_bytes, n + 1);
            const int64_t capture_us = FIRST_CAPTURE_US + n * chunk_us;
            ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), capture_us));
            rig.drain();
        }

        const auto chunks = rig.take_chunks();
        ASSERT_EQ(chunks.size(), static_cast<size_t>(CHUNKS));
        size_t largest = 0;
        for (size_t n = 0; n < chunks.size(); ++n) {
            SCOPED_TRACE(n);
            const auto& [header, payload] = chunks[n];
            ASSERT_FALSE(payload.empty()) << "the chunk was dropped";
            EXPECT_EQ(header.data_len, SOURCE_CHUNK_HEADER_SIZE + payload.size());
            EXPECT_EQ(opus_packet_frames(payload, row.sample_rate, row.channels), chunk_frames);
            EXPECT_EQ(header.capture_time_us,
                      FIRST_CAPTURE_US + static_cast<int64_t>(n) * chunk_us - 2500);
            largest = std::max(largest, payload.size());
        }
        EXPECT_EQ(largest > chunk_bytes, row.packet_outgrows_pcm) << "largest packet " << largest;
    }
}

// Each stream starts the encoder afresh: a second stream fed the same capture opens with the same
// packet as the first, which libopus produces only from the same encoder state. The control
// shows the state matters: within one stream the same capture encodes differently later on.
TEST(SourceOpusChunks, EachStreamResetsTheEncoder) {
    const SourceRoleConfig config = make_opus_config();
    CaptureRig rig(config);
    install_opus_encoder(rig, config);
    const size_t chunk_bytes = source_chunk_bytes(config);
    const std::vector<uint8_t> first = noise_bytes(chunk_bytes, 1);
    const std::vector<uint8_t> second = noise_bytes(chunk_bytes, 2);

    rig.open(1, SendspinCodecFormat::OPUS);
    for (const auto* piece : {&first, &second, &first}) {
        ASSERT_TRUE(rig.source.write_audio(piece->data(), piece->size(), 1000000));
        rig.drain();
    }
    auto chunks = rig.take_chunks();  // The ring holds three
    rig.open(2, SendspinCodecFormat::OPUS);
    ASSERT_TRUE(rig.source.write_audio(first.data(), first.size(), 2000000));
    rig.drain();
    for (auto& chunk : rig.take_chunks()) {
        chunks.push_back(std::move(chunk));
    }
    ASSERT_EQ(chunks.size(), 4U);
    EXPECT_NE(chunks[2].second, chunks[0].second)
        << "Control: the same capture later in a stream encoded the same";
    EXPECT_EQ(chunks[3].second, chunks[0].second)
        << "the second stream's first packet carries the first stream's encoder state";
}

namespace {

/// Stands in for the Opus encoder: records the task's calls in order, passes the PCM through, and
/// fails the encodes it is told to.
class RecordingEncoder final : public SourceEncoder {
public:
    size_t encode(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_capacity) override {
        this->calls.emplace_back("encode");
        if (this->failures > 0) {
            --this->failures;
            return 0;
        }
        return this->passthrough.encode(in, in_len, out, out_capacity);
    }
    int64_t lookahead_us() const override {
        return 0;
    }
    void reset() override {
        this->calls.emplace_back("reset");
    }
    void warm_up() override {
        this->calls.emplace_back("warm_up");
    }

    PcmPassthroughEncoder passthrough;
    std::vector<std::string> calls;
    int failures{0};
};

}  // namespace

// The Opus encoder is warmed up on the task's thread once, before the first chunk of its first
// opus stream and ahead of that stream's reset; a stream the protocol task chose pcm for leaves
// it untouched. Warm-up has no host-observable outcome (it only makes micro-opus allocate the
// thread's pseudostack early), so the encoder's call record stands in for one.
TEST(SourceOpusChunks, WarmUpPrecedesTheFirstOpusStreamOnly) {
    using Codec = SendspinCodecFormat;
    struct Row {
        const char* name;
        std::vector<Codec> streams;  // One chunk each, on generations 1, 2, ...
        std::vector<std::string> calls;
    };
    const Row rows[] = {
        {"Control: one opus stream", {Codec::OPUS}, {"warm_up", "reset", "encode"}},
        {"a second opus stream is not warmed up again",
         {Codec::OPUS, Codec::OPUS},
         {"warm_up", "reset", "encode", "reset", "encode"}},
        {"a pcm stream leaves the opus encoder untouched until an opus one",
         {Codec::PCM, Codec::OPUS},
         {"warm_up", "reset", "encode"}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const SourceRoleConfig config = make_opus_config();
        CaptureRig rig(config);
        auto encoder = std::make_unique<RecordingEncoder>();
        RecordingEncoder& recorder = *encoder;
        rig.task.opus_encoder_ = std::move(encoder);

        const std::vector<uint8_t> piece = counting_bytes(source_chunk_bytes(config), 0);
        for (size_t i = 0; i < row.streams.size(); ++i) {
            rig.open(static_cast<uint32_t>(i + 1), row.streams[i]);
            ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), 1000000));
            rig.drain();
        }
        EXPECT_EQ(recorder.calls, row.calls);
        EXPECT_EQ(rig.take_chunks().size(), row.streams.size());
    }
}

// A failed encode drops its own chunk alone: the item is completed empty, which the protocol task
// returns unsent, and the next chunk goes out.
TEST(SourceOpusChunks, AFailedEncodeDropsItsChunkAlone) {
    struct Row {
        const char* name;
        int failures;
        std::vector<bool> sent;
    };
    const Row rows[] = {
        {"Control: every encode succeeds", 0, {true, true}},
        {"the first encode fails", 1, {false, true}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const SourceRoleConfig config = make_opus_config();
        CaptureRig rig(config);
        auto encoder = std::make_unique<RecordingEncoder>();
        encoder->failures = row.failures;
        rig.task.opus_encoder_ = std::move(encoder);

        const std::vector<uint8_t> piece = counting_bytes(source_chunk_bytes(config), 0);
        rig.open(1, SendspinCodecFormat::OPUS);
        for (size_t i = 0; i < row.sent.size(); ++i) {
            ASSERT_TRUE(rig.source.write_audio(piece.data(), piece.size(), 1000000));
            rig.drain();
        }
        const auto chunks = rig.take_chunks();
        ASSERT_EQ(chunks.size(), row.sent.size());
        for (size_t i = 0; i < chunks.size(); ++i) {
            SCOPED_TRACE(i);
            EXPECT_EQ(chunks[i].first.data_len != 0, row.sent[i]);
            if (row.sent[i]) {
                EXPECT_EQ(chunks[i].second, piece);
            }
        }
    }
}

// micro-opus's pseudostack is per thread, so each run of the source task (a stop and a start)
// warms the encoder up again on its own thread before its first opus stream. The real task
// thread runs; start() keeps the stand-in encoder given to it (SourceTask's opus_encoder_), and
// the test thread plays the protocol task. As above, the call record stands in for the
// unobservable warm-up. The role's task is stopped and started directly (impl_'s stop() and
// start()) under one started client.
TEST(SourceOpusStream, EachRunWarmsUpItsOwnThread) {
    SourceStandIn rig(true, make_opus_config());
    SourceRole::Impl& impl = *rig.source->impl_;
    impl.stop();
    auto encoder = std::make_unique<RecordingEncoder>();
    RecordingEncoder& recorder = *encoder;
    impl.task->opus_encoder_ = std::move(encoder);
    rig.deliver(
        R"({"type":"server/hello","payload":{"name":"Stand-in","source@v1_support":)"
        R"({"supported_codecs":["pcm","flac","opus"]}}})");

    const std::vector<uint8_t> pcm = counting_bytes(2 * WRITE_BYTES, 0);
    for (int run = 1; run <= 2; ++run) {
        SCOPED_TRACE(run);
        ASSERT_TRUE(impl.start(&rig.persistence, rig.client->protocol_task_.get()));
        rig.deliver(source_command_json("start"));
        rig.tick();
        ASSERT_TRUE(rig.source->is_streaming());
        ASSERT_TRUE(rig.source->write_audio(pcm.data(), pcm.size(), platform_time_us()));
        // No timeout: a chunk that never arrives hangs here and the suite watchdog names it.
        while (rig.chunks.size() < static_cast<size_t>(run)) {
            rig.tick();
            rig.collect(run);
            std::this_thread::yield();
        }
        rig.deliver(source_command_json("stop"));
        rig.tick();
        impl.stop();
    }
    EXPECT_EQ(std::count(recorder.calls.begin(), recorder.calls.end(), "warm_up"), 2)
        << "the second run's thread was not warmed up";
}

// roles/source/v1.md "server/hello source@v1 support object": a source announces only a codec
// the server lists, and every server accepts flac and pcm. An OPUS role streams Opus, announced
// with no codec_header, to a server whose server/hello lists it, ignoring codec ids it does not
// know; otherwise it streams the same capture as flac, with its codec header, to a server listing
// flac, and as pcm to one that sends no support object. The protocol task and the server are
// played on the test thread; the source task is the real one.
TEST(SourceOpusStream, OpusIsAnnouncedOnlyWhenTheServerListsIt) {
    struct Row {
        const char* name;
        SendspinCodecFormat role_codec;
        std::optional<std::string> server_codecs;  // supported_codecs, or no support object
        const char* announced;
    };
    const Row rows[] = {
        {"Control: the server lists opus", SendspinCodecFormat::OPUS, R"(["pcm","flac","opus"])",
         "opus"},
        {"an unknown codec id beside opus is ignored", SendspinCodecFormat::OPUS,
         R"(["pcm","x-future","flac","opus"])", "opus"},
        {"the server lists pcm and flac", SendspinCodecFormat::OPUS, R"(["pcm","flac"])", "flac"},
        {"the server sends no source@v1 support object", SendspinCodecFormat::OPUS, std::nullopt,
         "pcm"},
        {"a pcm role to a server listing opus", SendspinCodecFormat::PCM,
         R"(["pcm","flac","opus"])", "pcm"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceRoleConfig config;
        config.codec = row.role_codec;
        SourceStandIn rig(true, config);
        std::string hello = R"({"type":"server/hello","payload":{"name":"Stand-in")";
        if (row.server_codecs.has_value()) {
            hello += R"(,"source@v1_support":{"supported_codecs":)" + *row.server_codecs + "}";
        }
        rig.deliver(hello + "}}");
        rig.deliver(source_command_json("start"));
        rig.tick();
        rig.collect(0);
        ASSERT_EQ(rig.stream_starts.size(), 1U);
        JsonDocument start;
        ASSERT_FALSE(deserializeJson(start, rig.stream_starts[0]));
        const std::string announced = row.announced;
        EXPECT_EQ(start["codec"].as<std::string>(), announced);
        EXPECT_EQ(start["codec_header"].is<std::string>(), announced == "flac");
        EXPECT_EQ(start["sample_rate"].as<uint32_t>(), 48000U);

        const int64_t capture_us = platform_time_us();
        const std::vector<uint8_t> pcm = noise_bytes(2 * WRITE_BYTES, 1);
        ASSERT_TRUE(rig.source->write_audio(pcm.data(), WRITE_BYTES, capture_us));
        ASSERT_TRUE(rig.source->write_audio(pcm.data() + WRITE_BYTES, WRITE_BYTES,
                                            capture_us + WRITE_MS * 1000));
        // No timeout: a chunk that never arrives hangs here and the suite watchdog names it.
        while (rig.chunks.empty()) {
            rig.tick();
            rig.collect(1);
            std::this_thread::yield();
        }

        const std::vector<uint8_t>& chunk = rig.chunks.front();
        const std::vector<uint8_t> payload(chunk.begin() + SOURCE_CHUNK_HEADER_SIZE, chunk.end());
        const bool opus = announced == "opus";
        const std::vector<uint8_t> captured(pcm.begin(), pcm.begin() + CHUNK_BYTES);
        if (opus) {
            EXPECT_EQ(opus_packet_frames(payload, 48000, 2), 960);
        } else if (announced == "flac") {
            EXPECT_EQ(decode_flac(start["codec_header"].as<std::string>(), {payload}), captured);
        } else {
            EXPECT_EQ(payload, captured);
        }
        EXPECT_EQ(be64_to_host(chunk.data() + 1),
                  rig.conn().time_filter().compute_server_time(capture_us - (opus ? 2500 : 0)));
    }
}

#endif  // SENDSPIN_ENABLE_OPUS

// ============================================================================
// Wire behavior (loopback)
// ============================================================================

namespace {

SendspinClientConfig make_wire_config(uint16_t port) {
    SendspinClientConfig config;
    config.name = "Source Test Client";
    config.server_port = port;
    config.time_burst_interval_ms = 100;  // Sync promptly after the connect
    return config;
}

FakeEncryptedServerOptions source_server_options() {
    FakeEncryptedServerOptions options;
    options.answer_time = true;
    options.server_clock_offset_us = SERVER_CLOCK_OFFSET_US;
    options.first_roles_json = R"(["source@v1"])";
    return options;
}

/// Messages of `type` in the server's log
size_t count_of(const FakeEncryptedServer& server, const std::string& type) {
    const auto messages = server.messages();
    return static_cast<size_t>(std::count_if(messages.begin(), messages.end(),
                                             [&type](const auto& m) { return m.type == type; }));
}

/// Writes capture in WRITE_MS pieces whose bytes count up from 0, stamped back to back from the
/// first write's time, keeping at most a few pieces ahead of the chunks the server received.
class CaptureFeeder {
public:
    explicit CaptureFeeder(SourceRole& source) : source_(source) {}

    /// Returns false once a write is refused.
    bool feed(size_t chunks_received) {
        constexpr int64_t LEAD_PIECES = 4;
        if (this->written_ms() >=
            static_cast<int64_t>(chunks_received) * CHUNK_MS + LEAD_PIECES * WRITE_MS) {
            return true;
        }
        const std::vector<uint8_t> piece = counting_bytes(WRITE_BYTES, this->next_byte_);
        this->next_byte_ += WRITE_BYTES;
        if (this->first_capture_us_ == 0) {
            this->first_capture_us_ = platform_time_us();
        }
        const int64_t capture_us = this->first_capture_us_ + this->written_ms() * 1000;
        ++this->pieces_written_;
        return this->source_.write_audio(piece.data(), piece.size(), capture_us);
    }

    int64_t first_capture_us() const {
        return this->first_capture_us_;
    }

private:
    int64_t written_ms() const {
        return static_cast<int64_t>(this->pieces_written_) * WRITE_MS;
    }

    SourceRole& source_;
    size_t pieces_written_{0};
    size_t next_byte_{0};
    int64_t first_capture_us_{0};
};

}  // namespace

// A server start opens the stream: chunks carry the captured bytes untouched behind their first
// sample's server-clock capture time, and a stop closes it with client-stream/end after the last
// chunk. Capture is refused outside the stream.
TEST(SourceWire, StreamsPcmBetweenStartAndEnd) {
    RecordingSourceListener listener;
    PairedClientBundle bundle(make_wire_config(STREAM_TEST_PORT));
    SendspinClient& client = bundle.client();
    SourceRole& source = client.add_source(SourceRoleConfig{});
    source.set_listener(&listener);
    ASSERT_TRUE(bundle.start());

    auto server = connect_paired_server(bundle.peer, STREAM_TEST_PORT, source_server_options());
    pump_until(client, [&] {
        return client.is_time_synced() && count_of(*server, "client/state") > 0;
    });

    const std::vector<uint8_t> piece(WRITE_BYTES, 0);
    EXPECT_FALSE(source.write_audio(piece.data(), piece.size(), 0)) << "accepted before a start";

    ASSERT_TRUE(server->send_app_json(source_command_json("start")));
    pump_until(client, [&] { return listener.starts == 1; });

    constexpr size_t CHUNKS = 10;
    CaptureFeeder feeder(source);
    pump_until(client, [&] {
        const size_t received = count_of(*server, "binary");
        EXPECT_TRUE(feeder.feed(received));
        return received >= CHUNKS;
    });

    ASSERT_TRUE(server->send_app_json(source_command_json("stop")));
    pump_until(client, [&] {
        return listener.stops == 1 && count_of(*server, "client-stream/end") == 1;
    });
    EXPECT_FALSE(source.write_audio(piece.data(), piece.size(), 0)) << "accepted after the end";

    const auto messages = server->messages();
    std::optional<size_t> start_index;
    std::optional<size_t> end_index;
    std::vector<size_t> chunk_indices;
    for (size_t i = 0; i < messages.size(); ++i) {
        if (messages[i].type == "client-stream/start") {
            start_index = i;
        } else if (messages[i].type == "client-stream/end") {
            end_index = i;
        } else if (messages[i].type == "binary") {
            chunk_indices.push_back(i);
        }
    }
    ASSERT_TRUE(start_index.has_value());
    ASSERT_TRUE(end_index.has_value());
    ASSERT_GE(chunk_indices.size(), CHUNKS);
    EXPECT_LT(*start_index, chunk_indices.front()) << "a chunk preceded client-stream/start";
    EXPECT_GT(*end_index, chunk_indices.back()) << "a chunk followed client-stream/end";

    // Payloads concatenate to the captured bytes from the first; stamps are on the server clock,
    // SERVER_CLOCK_OFFSET_US ahead of capture.
    size_t expected_byte = 0;
    for (size_t n = 0; n < chunk_indices.size(); ++n) {
        SCOPED_TRACE(n);
        const auto& chunk = messages[chunk_indices[n]].body;
        ASSERT_EQ(chunk.size(), SOURCE_CHUNK_HEADER_SIZE + CHUNK_BYTES);
        EXPECT_EQ(chunk[0], SENDSPIN_BINARY_SOURCE_AUDIO);
        const int64_t capture_us =
            feeder.first_capture_us() + static_cast<int64_t>(n) * CHUNK_MS * 1000;
        EXPECT_GT(be64_to_host(chunk.data() + 1), capture_us + SERVER_CLOCK_OFFSET_US / 2)
            << "the stamp was left on the client clock";
        EXPECT_LT(be64_to_host(chunk.data() + 1), capture_us + SERVER_CLOCK_OFFSET_US * 3 / 2)
            << "the stamp overshot the server clock";
        for (size_t i = SOURCE_CHUNK_HEADER_SIZE; i < chunk.size(); ++i, ++expected_byte) {
            ASSERT_EQ(chunk[i], static_cast<uint8_t>(expected_byte)) << "byte " << i;
        }
    }

    client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
    pump_for(client, 100);
}

// messaging.md "Clock Synchronization": with source@v1 active, the initial client/state waits for
// the time filter's first measurement, so with the filter still empty no client/state goes out.
// The control activates no role, so its state goes out without a clock.
TEST(SourceWire, ClientStateWaitsForTheClockWhileTheSourceIsActive) {
    struct Row {
        const char* name;
        uint16_t port;
        const char* roles;
        bool state_expected;
    };
    const Row rows[] = {
        {"Control: no clocked role active", CLOCK_GATE_CONTROL_TEST_PORT, "[]", true},
        {"source@v1 active", CLOCK_GATE_TEST_PORT, R"(["source@v1"])", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PairedClientBundle bundle(make_wire_config(row.port));
        SendspinClient& client = bundle.client();
        client.add_source(SourceRoleConfig{});
        ASSERT_TRUE(bundle.start());

        FakeEncryptedServerOptions options;  // answer_time off: the filter never gets a sample
        options.first_roles_json = row.roles;
        auto server = connect_paired_server(bundle.peer, row.port, std::move(options));
        pump_until(client, [&] { return client.is_connected() && server->got_client_time(); });
        if (row.state_expected) {
            pump_until(client, [&] { return server->client_state_count() > 0; });
        } else {
            EXPECT_TRUE(never_within([&] { return server->client_state_count() > 0; }, 300));
        }

        client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
        pump_for(client, 100);
    }
}

// SendspinClient::stop() joins the source task with the stream open; the restarted client
// streams again on its next connection once that connection's own start arrives. Destroying a
// client mid-stream joins the task too.
TEST(SourceWire, ClientStopAndDestroyWhileStreaming) {
    std::unique_ptr<FakeEncryptedServer> server;
    {
        RecordingSourceListener listener;
        PairedClientBundle bundle(make_wire_config(CLIENT_RESTART_TEST_PORT));
        SendspinClient& client = bundle.client();
        SourceRole& source = client.add_source(SourceRoleConfig{});
        source.set_listener(&listener);
        ASSERT_TRUE(bundle.start());

        for (int run = 1; run <= 2; ++run) {
            SCOPED_TRACE(run);
            if (run == 2) {
                client.stop();
                EXPECT_EQ(listener.stops, 1);
                EXPECT_FALSE(source.is_streaming());
                const std::vector<uint8_t> piece(WRITE_BYTES, 0);
                EXPECT_FALSE(source.write_audio(piece.data(), piece.size(), 0))
                    << "accepted while stopped";
                // The shutdown pass ended the stream ahead of the goodbye.
                wait_until([&] { return count_of(*server, "client-stream/end") == 1; });
                ASSERT_TRUE(bundle.start());
            }
            server = connect_paired_server(bundle.peer, CLIENT_RESTART_TEST_PORT,
                                           source_server_options());
            pump_until(client, [&] {
                return client.is_time_synced() && count_of(*server, "client/state") > 0;
            });
            ASSERT_TRUE(server->send_app_json(source_command_json("start")));
            pump_until(client, [&] { return listener.starts == run; });
            CaptureFeeder feeder(source);
            pump_until(client, [&] {
                const size_t received = count_of(*server, "binary");
                EXPECT_TRUE(feeder.feed(received));
                return received >= 3;
            });
        }
        // The bundle, and with it the client, goes out of scope with the stream still open.
    }
    ASSERT_NE(server, nullptr);
    wait_until([&] { return server->closed(); });
}

// ============================================================================
// The input's name (roles/source/v1.md "Input name")
// ============================================================================

namespace {

/// The persistence_keys::SOURCE_NAME blob holding `name`.
std::vector<uint8_t> source_name_blob(std::string_view name) {
    FriendlyName text;
    EXPECT_TRUE(text.assign(name));
    const PersistedName blob = encode_persisted_name(text);
    return {blob.begin(), blob.end()};
}

std::string source_set_name_json(const std::string& name) {
    return R"({"type":"server/command","payload":{"source":{"command":"set_name","name":")" +
           name + R"("}}})";
}

SourceRoleConfig name_adjustable_config(bool adjustable) {
    SourceRoleConfig config;
    config.name_adjustable = adjustable;
    return config;
}

}  // namespace

// roles/source/v1.md "client/state source object": the source lists set_name only while its name
// is adjustable, and reports a name only while the input has one, whether a server or the device
// set it (an optical input names itself without set_name). The object is built through SourceRole's
// impl_ (build_state_fields()): no public call returns the role's part of the snapshot.
TEST(SourceInputName, StateListsSetNameOnlyWhileAdjustableAndTheNameWhileItHasOne) {
    struct Row {
        const char* name;
        bool adjustable;
        std::string input_name;
    };
    const Row rows[] = {
        {"Control: adjustable and named", true, "Record player"},
        {"adjustable, no name", true, ""},
        {"not adjustable, named by the device", false, "Optical"},
        {"neither", false, ""},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinClient client(SendspinClientConfig{});
        SourceRole& source = client.add_source(name_adjustable_config(row.adjustable));
        source.update_name(row.input_name);
        ClientStateMessage state;
        source.impl_->build_state_fields(state);
        ASSERT_TRUE(state.source.has_value());
        EXPECT_EQ(state.source->supported_commands.contains(SourceCommand::SET_NAME),
                  row.adjustable);
        ASSERT_EQ(state.source->name.has_value(), !row.input_name.empty());
        if (!row.input_name.empty()) {
            EXPECT_EQ(state.source->name->view(), row.input_name);
        }
    }
}

// A name the device sets is cut at a character boundary to the 64 bytes the input name holds
// (roles/source/v1.md "client/state source object"); an empty one removes the name. One the client
// could not send (is_sendable_text()) is refused, and the name held before stays.
TEST(SourceInputName, UpdateCutsALongNameAtACharacterBoundary) {
    struct Row {
        const char* name;
        std::string given;
        bool accepted;
        std::string kept;
    };
    const Row rows[] = {
        {"Control: a name at the cap", std::string(64, 'n'), true, std::string(64, 'n')},
        {"a name over the cap", std::string(65, 'n'), true, std::string(64, 'n')},
        {"a two-byte character across the cap", std::string(63, 'n') + "\xC3\xA9", true,
         std::string(63, 'n')},
        {"an empty name", "", true, ""},
        {"a name with a tab", "Tape\tdeck", true, "Tape\tdeck"},
        {"a name with a control character JSON has no short escape for",
         "Tape\x01"
         "deck",
         false, "Before"},
        {"a name ending in a lone lead byte", "Tape deck\xC3", false, "Before"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinClient client(SendspinClientConfig{});
        SourceRole& source = client.add_source(SourceRoleConfig{});
        ASSERT_TRUE(source.update_name("Before"));
        EXPECT_EQ(source.update_name(row.given), row.accepted);
        EXPECT_EQ(source.name(), row.kept);
    }
}

// roles/source/v1.md "Input name": a name the source may be told to change is persisted and
// loaded at start, and a name it already has costs no write. A name that is not adjustable never
// reads or writes the key: a platform provider that knows no such key warns on every access.
TEST(SourceInputName, TheNameIsPersistedOnlyWhileItIsAdjustable) {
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
        provider.seed_blob(persistence_keys::SOURCE_NAME, source_name_blob("Stored"));
        NotReadyNetworkProvider network;
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        client.set_persistence_provider(&provider);
        SourceRole& source = client.add_source(name_adjustable_config(row.adjustable));
        ASSERT_TRUE(client.start());
        EXPECT_EQ(source.name(), row.adjustable ? "Stored" : "");

        source.update_name("Turntable");
        source.update_name("Turntable");
        source.update_name("");
        if (row.adjustable) {
            EXPECT_EQ(provider.load_attempts(persistence_keys::SOURCE_NAME), 1);
            EXPECT_EQ(provider.save_attempts(persistence_keys::SOURCE_NAME), 2)
                << "one write for the new name and one for its removal";
            EXPECT_EQ(provider.blob(persistence_keys::SOURCE_NAME), source_name_blob(""));
        } else {
            EXPECT_EQ(provider.load_attempts(persistence_keys::SOURCE_NAME), 0);
            EXPECT_EQ(provider.save_attempts(persistence_keys::SOURCE_NAME), 0);
        }
        client.stop();
    }
}

// A stored name the client could not send (is_sendable_text()) loads as absent.
TEST(SourceInputName, AStoredNameTheClientCouldNotSendLoadsAsAbsent) {
    // A blob written as is: a length byte over 64 is one source_name_blob() cannot produce
    const auto raw_blob = [](uint8_t length) {
        std::vector<uint8_t> blob(persistence_keys::SOURCE_NAME_SIZE, 'n');
        blob[0] = length;
        return blob;
    };
    struct Row {
        const char* name;
        std::vector<uint8_t> blob;
        std::string loaded;
    };
    const Row rows[] = {
        {"Control: a stored name", source_name_blob("Turntable"), "Turntable"},
        {"Control: a raw blob of the longest name", raw_blob(64), std::string(64, 'n')},
        {"a lone lead byte at the end", source_name_blob("Turntable\xC3"), ""},
        {"a control character JSON has no short escape for",
         source_name_blob("Turn\x01"
                          "table"),
         ""},
        {"a length byte of 65", raw_blob(65), ""},
        {"a length byte of 255", raw_blob(255), ""},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::SOURCE_NAME, row.blob);
        NotReadyNetworkProvider network;
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        client.set_persistence_provider(&provider);
        SourceRole& source = client.add_source(name_adjustable_config(true));
        ASSERT_TRUE(client.start());
        EXPECT_EQ(source.name(), row.loaded);
        client.stop();
    }
}

// A listener that names the input from inside on_input_name_changed() keeps the server's name it was
// given, unchanged, for the whole call; the name it set is the input's name after. The client is
// never started: its inbox is bound by add_source(), and the test hands the server's name to the
// role (impl_) and drains it as the protocol task and the main loop would.
TEST(SourceInputName, ANameSetFromInsideTheCallbackLeavesTheOneGiven) {
    // Sets `replacement`, when there is one, then keeps the name it was given
    class RenamingListener : public SourceRoleListener {
    public:
        void on_input_name_changed(std::string_view name) override {
            if (this->replacement.has_value()) {
                EXPECT_TRUE(this->source->update_name(this->replacement.value()));
            }
            this->given.emplace_back(name);
        }

        SourceRole* source{nullptr};
        std::optional<std::string> replacement;
        std::vector<std::string> given;
    };
    struct Row {
        const char* name;
        std::optional<std::string> replacement;
    };
    const Row rows[] = {
        {"Control: the listener sets no name", std::nullopt},
        {"the listener sets another name", "Tape deck"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        RenamingListener listener;  // Outlives the role that holds it
        SendspinClient client(SendspinClientConfig{});
        SourceRole& source = client.add_source(name_adjustable_config(true));
        source.set_listener(&listener);
        listener.source = &source;
        listener.replacement = row.replacement;
        source.impl_->handle_set_name("Record player");
        source.impl_->drain_events();
        EXPECT_EQ(listener.given, std::vector<std::string>{"Record player"});
        EXPECT_EQ(source.name(), row.replacement.value_or("Record player"));
    }
}

// A name the device sets while the client is stopped wins over the stored one: start() keeps it and
// stores it in its place, a removal included, whether the provider was set before or after
// add_source().
TEST(SourceInputName, ANameSetBeforeStartWinsOverTheStoredOne) {
    struct Row {
        const char* name;
        bool provider_before_add;
        const char* set;
    };
    const Row rows[] = {
        {"a name, the provider set before add_source()", true, "Tape deck"},
        {"a name, the provider set after add_source()", false, "Tape deck"},
        {"a removal, the provider set before add_source()", true, ""},
        {"a removal, the provider set after add_source()", false, ""},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::SOURCE_NAME, source_name_blob("Turntable"));
        NotReadyNetworkProvider network;
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        if (row.provider_before_add) {
            client.set_persistence_provider(&provider);
        }
        SourceRole& source = client.add_source(name_adjustable_config(true));
        if (!row.provider_before_add) {
            client.set_persistence_provider(&provider);
        }
        EXPECT_TRUE(source.update_name(row.set));
        ASSERT_TRUE(client.start());
        EXPECT_EQ(source.name(), row.set);
        EXPECT_EQ(provider.blob(persistence_keys::SOURCE_NAME), source_name_blob(row.set));
        client.stop();
    }
}

// A name set while the client is stopped is written nowhere: the provider the client ran with may
// have been removed or replaced since. The next start() stores it once, through the provider set
// then.
TEST(SourceInputName, ANameSetWhileStoppedIsStoredOnlyThroughTheNextProvider) {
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
        NotReadyNetworkProvider network;
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        client.set_persistence_provider(&earlier);
        SourceRole& source = client.add_source(name_adjustable_config(true));
        ASSERT_TRUE(client.start());
        client.stop();
        const int earlier_writes = earlier.save_attempts(persistence_keys::SOURCE_NAME);

        client.set_persistence_provider(row.replaced ? &later : nullptr);
        EXPECT_TRUE(source.update_name("Tape deck"));
        EXPECT_EQ(earlier.save_attempts(persistence_keys::SOURCE_NAME), earlier_writes);
        EXPECT_EQ(later.save_attempts(persistence_keys::SOURCE_NAME), 0);

        client.set_persistence_provider(&later);
        ASSERT_TRUE(client.start());
        EXPECT_EQ(later.save_attempts(persistence_keys::SOURCE_NAME), 1);
        EXPECT_EQ(later.blob(persistence_keys::SOURCE_NAME), source_name_blob("Tape deck"));
        EXPECT_EQ(earlier.save_attempts(persistence_keys::SOURCE_NAME), earlier_writes);
        client.stop();
    }
}

// docs/conventions.md "Persistence writes are coalesced and deferred": the names a server sets
// between two drains cost one write, of the last one, and stop() writes a name still pending. A
// drain that ends on the name the input already has costs no write and no callback, whatever
// names came before it. The test thread plays the protocol task (protocol_task_ stopped) and hands
// each name to the role (impl_) as the dispatch would.
TEST(SourceInputName, NamesSetBetweenTwoDrainsCostOneWrite) {
    // The input starts named "Turntable", loaded from the provider.
    struct Row {
        const char* name;
        std::vector<std::string> sent;
        std::vector<std::string> reported;
    };
    const Row rows[] = {
        {"Control: three names", {"Tape deck", "Record player", "Optical"}, {"Optical"}},
        {"the name the input has", {"Turntable"}, {}},
        {"a name, another, then the first again", {"Turntable", "Tape deck", "Turntable"}, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        provider.seed_blob(persistence_keys::SOURCE_NAME, source_name_blob("Turntable"));
        NotReadyNetworkProvider network;
        RecordingSourceListener listener;  // Outlives the role that holds it
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        client.set_persistence_provider(&provider);
        SourceRole& source = client.add_source(name_adjustable_config(true));
        source.set_listener(&listener);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        for (const std::string& name : row.sent) {
            source.impl_->handle_set_name(name);
        }
        client.loop();
        EXPECT_EQ(source.name(), row.sent.back());
        EXPECT_EQ(listener.names, row.reported);
        EXPECT_EQ(provider.save_attempts(persistence_keys::SOURCE_NAME),
                  static_cast<int>(row.reported.size()));
        if (!row.reported.empty()) {
            EXPECT_EQ(provider.blob(persistence_keys::SOURCE_NAME),
                      source_name_blob(row.reported.back()));
        }

        source.impl_->handle_set_name("Radio");
        client.stop();
        EXPECT_EQ(provider.save_attempts(persistence_keys::SOURCE_NAME),
                  static_cast<int>(row.reported.size()) + 1);
        EXPECT_EQ(provider.blob(persistence_keys::SOURCE_NAME), source_name_blob("Radio"));
    }
}

// SendspinPersistenceProvider::write_blob(): the role's RAM stays authoritative for the boot, so a
// restart keeps a name whose write was rejected rather than loading the stored one again.
TEST(SourceInputName, ARestartKeepsANameWhoseWriteWasRejected) {
    InMemoryPersistenceProvider provider;
    provider.seed_blob(persistence_keys::SOURCE_NAME, source_name_blob("Turntable"));
    provider.reject_save_keys.insert(persistence_keys::SOURCE_NAME);
    NotReadyNetworkProvider network;
    SendspinClient client(SendspinClientConfig{});
    client.set_network_provider(&network);
    client.set_persistence_provider(&provider);
    SourceRole& source = client.add_source(name_adjustable_config(true));
    ASSERT_TRUE(client.start());
    ASSERT_EQ(source.name(), "Turntable");
    ASSERT_TRUE(source.update_name("Tape deck"));
    ASSERT_EQ(provider.blob(persistence_keys::SOURCE_NAME), source_name_blob("Turntable"))
        << "the write was rejected";

    client.stop();
    ASSERT_TRUE(client.start());
    EXPECT_EQ(source.name(), "Tape deck");
    client.stop();
}

// A name a server set after the last loop() tick is still stored when a running client is
// destroyed, though no listener hears of it. The test thread plays the protocol task
// (protocol_task_ stopped) and hands the name to the role (impl_) as the dispatch would.
TEST(SourceInputName, DestroyingARunningClientStoresAPendingName) {
    InMemoryPersistenceProvider provider;
    NotReadyNetworkProvider network;
    RecordingSourceListener listener;  // Outlives the role that holds it
    auto client = std::make_unique<SendspinClient>(SendspinClientConfig{});
    client->set_network_provider(&network);
    client->set_persistence_provider(&provider);
    SourceRole& source = client->add_source(name_adjustable_config(true));
    source.set_listener(&listener);
    ASSERT_TRUE(client->start());
    client->protocol_task_->stop();
    source.impl_->handle_set_name("Tape deck");
    client.reset();
    EXPECT_EQ(provider.save_attempts(persistence_keys::SOURCE_NAME), 1);
    EXPECT_EQ(provider.blob(persistence_keys::SOURCE_NAME), source_name_blob("Tape deck"));
    EXPECT_TRUE(listener.names.empty());
}

// SendspinPersistenceProvider::write_blob(): the role's RAM stays authoritative for the boot. A
// start() with a provider it has not read yet loads the name stored there, or stores the input's
// name in one that holds none.
TEST(SourceInputName, ANewPersistenceProviderLoadsItsNameOrIsGivenTheCurrentOne) {
    struct Row {
        const char* name;
        bool named;
        std::optional<std::string> stored;
        std::string expected;
        int writes;
    };
    const Row rows[] = {
        {"Control: the new provider holds a name", true, "Turntable", "Turntable", 0},
        {"the new provider holds none", true, std::nullopt, "Tape deck", 1},
        {"no name, the new provider holds none", false, std::nullopt, "", 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider earlier;
        InMemoryPersistenceProvider later;
        if (row.stored.has_value()) {
            later.seed_blob(persistence_keys::SOURCE_NAME, source_name_blob(row.stored.value()));
        }
        NotReadyNetworkProvider network;
        SendspinClient client(SendspinClientConfig{});
        client.set_network_provider(&network);
        client.set_persistence_provider(&earlier);
        SourceRole& source = client.add_source(name_adjustable_config(true));
        ASSERT_TRUE(client.start());
        if (row.named) {
            ASSERT_TRUE(source.update_name("Tape deck"));
        }
        client.stop();
        client.set_persistence_provider(&later);
        ASSERT_TRUE(client.start());
        EXPECT_EQ(source.name(), row.expected);
        EXPECT_EQ(later.save_attempts(persistence_keys::SOURCE_NAME), row.writes);
        if (row.writes > 0) {
            EXPECT_EQ(later.blob(persistence_keys::SOURCE_NAME), source_name_blob("Tape deck"));
        }
        client.stop();
    }
}

// roles/source/v1.md "server/command source object": a name is read only from set_name, so a start
// or a stop that carries one moves the stream as usual and renames nothing.
TEST(SourceInputName, AStartOrStopCarryingANameRenamesNothing) {
    const auto with_name = [](const char* command) {
        return std::string(R"({"type":"server/command","payload":{"source":{"command":")") +
               command + R"(","name":"Renamed"}}})";
    };
    SourceStandIn rig(/*synced=*/true, name_adjustable_config(true));
    rig.deliver(with_name("start"));
    rig.tick();
    EXPECT_TRUE(rig.source->is_streaming()) << "Control: the start is taken";
    rig.deliver(with_name("stop"));
    rig.tick();
    EXPECT_FALSE(rig.source->is_streaming()) << "Control: the stop is taken";
    EXPECT_EQ(rig.source->name(), "");
    EXPECT_TRUE(rig.listener.names.empty());
}

// roles/source/v1.md "Input name": a server's set_name names the input, and an empty one removes
// the name; it neither starts nor stops the input stream, a malformed one included. A name over 64
// bytes is a protocol error that closes the connection (messaging.md "Out-of-range values"), and a
// source whose name is not adjustable ignores set_name. The stand-in's session is a paired one.
TEST(SourceInputName, ASetNameNamesTheInputWithoutTouchingTheStream) {
    struct Row {
        const char* name;
        bool adjustable;
        bool streaming;
        std::vector<std::string> messages;
        std::string kept;
        std::vector<std::string> reported;
        bool closes;
    };
    const Row rows[] = {
        {"Control: a name", true, false, {source_set_name_json("Record player")}, "Record player",
         {"Record player"}, false},
        {"a name while the stream is open", true, true, {source_set_name_json("Record player")},
         "Record player", {"Record player"}, false},
        {"an empty name removes it", true, false,
         {source_set_name_json("Record player"), source_set_name_json("")}, "",
         {"Record player", ""}, false},
        {"a name over 64 bytes", true, false, {source_set_name_json(std::string(65, 'n'))}, "", {},
         true},
        {"a set_name without a name", true, false,
         {R"({"type":"server/command","payload":{"source":{"command":"set_name"}}})"}, "", {},
         false},
        {"a name with a tab", true, false, {source_set_name_json(R"(Record\tplayer)")},
         "Record\tplayer", {"Record\tplayer"}, false},
        {"a name with a control character JSON has no short escape for", true, false,
         {source_set_name_json(R"(Record\u0001player)")}, "", {}, false},
        {"the name is not adjustable", false, false, {source_set_name_json("Record player")}, "",
         {}, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceStandIn rig(/*synced=*/true, name_adjustable_config(row.adjustable));
        if (row.streaming) {
            rig.deliver(source_command_json("start"));
            rig.tick();
            ASSERT_TRUE(rig.source->is_streaming());
        }
        for (const std::string& message : row.messages) {
            rig.deliver(message);
            rig.tick();
        }
        EXPECT_EQ(rig.source->name(), row.kept);
        EXPECT_EQ(rig.listener.names, row.reported);
        EXPECT_EQ(rig.conn().close_transport_now_calls_, row.closes ? 1 : 0);
        EXPECT_EQ(rig.listener.starts, row.streaming ? 1 : 0)
            << "set_name started the input stream";
        EXPECT_EQ(rig.listener.stops, 0) << "set_name stopped the input stream";
    }
}

// messaging.md "server/command": what the client takes follows the latest client/state the server
// received, so a state the client could not send leaves the listing it had (takes_source_name()).
// Reached: SendspinClient's publish_client_state(), called straight after the stand-in's write is
// refused, rather than through a tick: a refused write closes the connection, and the next tick
// frees its slot, so only the slot between the two shows the listing the failed send left.
TEST(SourceInputName, AClientStateThatIsNotSentLeavesTheListing) {
    struct Row {
        const char* name;
        bool refused;
    };
    const Row rows[] = {
        {"Control: the client/state is sent", false},
        {"the client/state's write is refused", true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SourceStandIn rig(/*synced=*/true, name_adjustable_config(true));
        rig.tick();  // Adopts the snapshot start() published
        AdmittedEntry* entry = rig.client->connection_manager_->find_admitted(&rig.conn());
        ASSERT_NE(entry, nullptr);
        entry->source_name_listed = false;  // As a client/state that did not list it left it
        if (row.refused) {
            rig.conn().writes_before_refusal = 0;
        }
        rig.client->publish_client_state(&rig.conn());
        EXPECT_EQ(entry->source_name_listed, !row.refused);
    }
}

// roles/source/v1.md "Input name": a client that holds a pairing record does not list the source's
// set_name on an unpaired session, and ignores it there; one that holds none may offer it on any
// session, and the source state it sends next carries the name, or none once an empty name removes
// it. The record belongs to another server, so the Sentinel session is the unpaired one.
TEST(SourceInputName, AClientThatHoldsARecordOffersSetNameOnlyOnPairedSessions) {
    struct Row {
        const char* name;
        bool holds_record;
        uint16_t port;
    };
    const Row rows[] = {
        {"Control: a client that holds no record", false, SOURCE_NAME_NO_RECORD_TEST_PORT},
        {"a client that holds a record", true, SOURCE_NAME_RECORD_TEST_PORT},
    };
    // Whether the source object of the latest client/state lists set_name; nullopt before one
    // with a source object arrived.
    const auto lists_set_name = [](const FakeEncryptedServer& server) -> std::optional<bool> {
        const std::vector<std::string> states = server.client_states();
        JsonDocument doc;
        if (states.empty() || deserializeJson(doc, states.back()) ||
            doc["payload"]["source"].isNull()) {
            return std::nullopt;
        }
        bool listed = false;
        for (JsonVariantConst command :
             doc["payload"]["source"]["supported_commands"].as<JsonArrayConst>()) {
            listed |= command.as<std::string_view>() == "set_name";
        }
        return listed;
    };
    // The name in the source object of the latest client/state: nullopt before one with a source
    // object arrived, an empty optional inside for an object that carries no name.
    const auto reported_name =
        [](const FakeEncryptedServer& server) -> std::optional<std::optional<std::string>> {
        const std::vector<std::string> states = server.client_states();
        JsonDocument doc;
        if (states.empty() || deserializeJson(doc, states.back()) ||
            doc["payload"]["source"].isNull()) {
            return std::nullopt;
        }
        JsonVariantConst name = doc["payload"]["source"]["name"];
        return name.isNull() ? std::optional<std::string>() : name.as<std::string>();
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider provider;
        if (row.holds_record) {
            seed_records(provider, {make_client_record("Earlier Server")});
        }
        TestNetworkProvider network;
        RecordingSourceListener listener;
        SendspinClientConfig config;
        config.name = "Source Name Pairing Test Client";
        config.server_port = row.port;
        SendspinClient client(config);
        client.set_unpaired_access_enabled(true);
        client.add_source(name_adjustable_config(true)).set_listener(&listener);
        client.set_network_provider(&network);
        client.set_persistence_provider(&provider);
        ASSERT_TRUE(client.start());
        FakeEncryptedServerOptions options;
        options.answer_time = true;  // An active source's state waits for clock sync.
        options.first_roles_json = R"(["source@v1"])";
        FakeEncryptedServer server(server_url(row.port), std::string(NOISE_SUITE_CHACHAPOLY),
                                   Identity::generate().value(), std::string(SENTINEL_PSK_ID),
                                   SENTINEL_PSK, std::move(options));
        pump_until(client, [&] { return lists_set_name(server).has_value(); });
        EXPECT_EQ(lists_set_name(server), !row.holds_record);

        ASSERT_TRUE(server.send_app_json(source_set_name_json("Record player")));
        if (row.holds_record) {
            // Must-not-happen window for the rename.
            pump_for(client, 200);
            EXPECT_TRUE(listener.names.empty());
            EXPECT_EQ(client.source()->name(), "");
        } else {
            pump_until(client, [&] { return !listener.names.empty(); });
            EXPECT_EQ(client.source()->name(), "Record player");
            // The next source state on the wire carries the name, and none once it is removed
            pump_until(client, [&] {
                return reported_name(server) == std::optional<std::string>("Record player");
            });
            ASSERT_TRUE(server.send_app_json(source_set_name_json("")));
            pump_until(client, [&] { return listener.names.size() == 2; });
            pump_until(client, [&] {
                const auto now = reported_name(server);
                return now.has_value() && !now->has_value();
            });
        }
        client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
        pump_for(client, 100);
    }
}

// roles/source/v1.md "Input name": an unpaired session is sent the source's set_name only while the
// client holds no pairing record, so the record a pairing elsewhere stores withdraws it there at
// once, on a session without a player too. The stand-in's session is made unpaired, its first state
// is sent as a tick would (publish_client_state()), and the record is stored and announced as
// server/pair-finalize does (record_store_, note_records_changed()): the stand-in has no pairing
// of its own.
TEST(SourceInputName, AStoredRecordWithdrawsSetNameFromAnUnpairedSession) {
    SourceStandIn rig(/*synced=*/true, name_adjustable_config(true));
    rig.conn().set_noise_handshake_result(id_text("stand-in-server"), PskCategory::SENTINEL,
                                          id_text("stand-in"));
    rig.client->publish_client_state(&rig.conn());
    rig.collect(0);
    ASSERT_FALSE(rig.source_states.empty());
    EXPECT_NE(rig.source_states.back().find("set_name"), std::string::npos)
        << "Control: offered with no record held";

    const bool had_records = rig.client->record_store_->has_records();
    ASSERT_TRUE(rig.client->record_store_->store_record_superseding(
        PairingRecord(make_client_record("Paired Server")), {}));
    rig.client->note_records_changed(had_records);
    const size_t states_before = rig.source_states.size();
    rig.collect(1);
    ASSERT_GT(rig.source_states.size(), states_before) << "no client/state was sent again";
    EXPECT_EQ(rig.source_states.back().find("set_name"), std::string::npos);
}

// roles/source/v1.md "Input name": a set_name the connection does not take is ignored before its
// name is read, so a name over 64 bytes closes the connection only where the command is offered and
// the latest client/state listed it. The source MUST keep the name across reboots, so without a
// persistence provider it is never offered.
TEST(SourceInputName, AnUnofferedSetNameIsIgnoredUnread) {
    enum class Session : uint8_t {
        PAIRED,
        UNPAIRED_WITH_RECORD,       // a Sentinel session of a client holding a record
        UNPAIRED_WITHOUT_PROVIDER,  // a Sentinel session of a client with no persistence provider
    };
    struct Row {
        const char* name;
        bool adjustable;
        const char* roles_json;
        Session session;
        bool answer_time;  // false: the source's first client/state waits for the clock
        bool closes;
        uint16_t port;
    };
    const Row rows[] = {
        {"Control: offered", true, R"(["source@v1"])", Session::PAIRED, true, true,
         SOURCE_NAME_OFFERED_OVER_CAP_TEST_PORT},
        {"the name is not adjustable", false, R"(["source@v1"])", Session::PAIRED, true, false,
         SOURCE_NAME_FIXED_OVER_CAP_TEST_PORT},
        {"the source is not active", true, "[]", Session::PAIRED, true, false,
         SOURCE_NAME_INACTIVE_OVER_CAP_TEST_PORT},
        {"an unpaired session of a client that holds a record", true, R"(["source@v1"])",
         Session::UNPAIRED_WITH_RECORD, true, false, SOURCE_NAME_UNPAIRED_OVER_CAP_TEST_PORT},
        {"no persistence provider", true, R"(["source@v1"])", Session::UNPAIRED_WITHOUT_PROVIDER,
         true, false, SOURCE_NAME_NO_PROVIDER_OVER_CAP_TEST_PORT},
        {"the first client/state waits for the clock", true, R"(["source@v1"])", Session::PAIRED,
         false, false, SOURCE_NAME_CLOCK_HELD_OVER_CAP_TEST_PORT},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        RecordingSourceListener listener;  // Outlives the client that holds it
        InMemoryPersistenceProvider provider;
        const PairedPeer peer = make_paired_peer();
        seed_records(provider, {row.session == Session::UNPAIRED_WITH_RECORD
                                    ? make_client_record("Earlier Server")
                                    : peer.record});
        TestNetworkProvider network;
        SendspinClientConfig config;
        config.name = "Unoffered Source Name Test Client";
        config.server_port = row.port;
        SendspinClient client(config);
        client.set_unpaired_access_enabled(row.session != Session::PAIRED);
        client.add_source(name_adjustable_config(row.adjustable)).set_listener(&listener);
        client.set_network_provider(&network);
        client.set_persistence_provider(
            row.session == Session::UNPAIRED_WITHOUT_PROVIDER ? nullptr : &provider);
        ASSERT_TRUE(client.start());
        FakeEncryptedServerOptions options;
        options.answer_time = row.answer_time;  // An active source's state waits for clock sync.
        options.first_roles_json = row.roles_json;
        auto server =
            row.session != Session::PAIRED
                ? std::make_unique<FakeEncryptedServer>(
                      server_url(row.port), std::string(NOISE_SUITE_CHACHAPOLY),
                      Identity::generate().value(), std::string(SENTINEL_PSK_ID), SENTINEL_PSK,
                      std::move(options))
                : std::make_unique<FakeEncryptedServer>(
                      server_url(row.port), std::string(NOISE_SUITE_CHACHAPOLY),
                      peer.server_identity, peer.record.psk_id, peer.psk, std::move(options));
        if (row.answer_time) {
            pump_until(client, [&] { return server->client_state_count() > 0; });
        } else {
            pump_until(client, [&] { return client.is_connected(); });
            pump_for(client, 100);
            ASSERT_EQ(server->client_state_count(), 0);
        }

        ASSERT_TRUE(server->send_app_json(
            source_set_name_json(std::string(MAX_FRIENDLY_NAME_BYTES + 1, 'n'))));
        if (row.closes) {
            pump_until(client, [&] { return server->closed(); });
        } else {
            // Must-not-happen window for the close.
            pump_for(client, 200);
            EXPECT_FALSE(server->closed());
        }
        EXPECT_TRUE(listener.names.empty());
        EXPECT_EQ(client.source()->name(), "");
        client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
        pump_for(client, 100);
    }
}

// roles/source/v1.md "Input name": a paired session that re-handshakes onto the Pairing PSK is
// unpaired, so a client that holds a record withdraws the source's set_name there. The pairing
// activation that follows leaves the roles as they are and still sends client/state without it,
// after client/pair-finalize (pairing.md "Pairing PSK Flow").
TEST(SourceInputName, ARehandshakeOntoThePairingPskWithdrawsSetName) {
    const Identity server_identity = Identity::generate().value();
    PairedPeer peer = make_paired_peer();
    peer.record.server_id = server_identity.peer_id();
    SendspinPairingPsk pairing_psk;
    pairing_psk.psk.fill(0xC7);
    pairing_psk.psk_id = psk_id_for(pairing_psk.psk);
    InMemoryPersistenceProvider provider;
    seed_records(provider, {peer.record});
    const auto encoded_psk = encode_pairing_psk(pairing_psk);
    provider.seed_blob(persistence_keys::PAIRING_PSK, {encoded_psk.begin(), encoded_psk.end()});
    TestNetworkProvider network;
    RecordingSourceListener listener;  // Outlives the client that holds it
    SendspinClientConfig config;
    config.name = "Repairing Source Name Test Client";
    config.server_port = SOURCE_NAME_REPAIRING_TEST_PORT;
    SendspinClient client(config);
    client.add_source(name_adjustable_config(true)).set_listener(&listener);
    // Keeps the source active on the Pairing PSK session (messaging.md "Playback-capable
    // connections")
    client.set_unpaired_access_enabled(true);
    client.set_network_provider(&network);
    client.set_persistence_provider(&provider);
    ASSERT_TRUE(client.start());
    FakeEncryptedServerOptions options;
    options.answer_time = true;  // An active source's state waits for clock sync.
    options.first_roles_json = R"(["source@v1"])";
    options.second_activities_json = R"(["pairing"])";
    options.second_roles_json = "";  // Omitted: the roles stay as they are
    options.second_pairing_method = "pairing_psk";
    FakeEncryptedServer server(server_url(SOURCE_NAME_REPAIRING_TEST_PORT),
                               std::string(NOISE_SUITE_CHACHAPOLY), server_identity,
                               peer.record.psk_id, peer.psk, options);
    // Whether the source object of the latest client/state lists set_name; nullopt before one
    // with a source object arrived.
    const auto lists_set_name = [&server]() -> std::optional<bool> {
        const std::vector<std::string> states = server.client_states();
        JsonDocument doc;
        if (states.empty() || deserializeJson(doc, states.back()) ||
            doc["payload"]["source"].isNull()) {
            return std::nullopt;
        }
        bool listed = false;
        for (JsonVariantConst command :
             doc["payload"]["source"]["supported_commands"].as<JsonArrayConst>()) {
            listed |= command.as<std::string_view>() == "set_name";
        }
        return listed;
    };
    pump_until(client, [&] { return lists_set_name().has_value(); });
    ASSERT_TRUE(lists_set_name().value()) << "Control: set_name is listed while paired";

    ASSERT_TRUE(server.trigger_rehandshake(pairing_psk.psk_id, pairing_psk.psk, "pr"));
    // The client/state the pairing activation owes, the first after it; with no timeout, a state
    // that is never sent hangs here for the suite watchdog to name.
    pump_until(client, [&] {
        return server.learned_psk_id().has_value() &&
               server.client_state_count() > server.client_states_at_last_activate();
    });
    ASSERT_TRUE(lists_set_name().has_value());
    EXPECT_FALSE(lists_set_name().value()) << "set_name is still listed on the unpaired session";
    std::optional<size_t> finalize_at;
    std::optional<size_t> last_state_at;
    const auto messages = server.messages();
    for (size_t i = 0; i < messages.size(); ++i) {
        if (messages[i].type == "client/pair-finalize") {
            finalize_at = i;
        } else if (messages[i].type == "client/state") {
            last_state_at = i;
        }
    }
    ASSERT_TRUE(finalize_at.has_value());
    ASSERT_TRUE(last_state_at.has_value());
    EXPECT_GT(last_state_at.value(), finalize_at.value())
        << "client/state reached the server before client/pair-finalize";
    client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
    pump_for(client, 100);
}

// messaging.md "Out-of-range values": a protocol error anywhere in a server/command closes the
// connection with nothing in the message applied, so a valid sibling of a rejected object is
// neither taken nor persisted. Control: a message whose objects are all valid applies each one.
TEST(SourceInputName, AServerCommandWithARejectedObjectAppliesNoSibling) {
    const std::string over_long(MAX_FRIENDLY_NAME_BYTES + 1, 'n');
    const std::string group =
        R"({"id":"dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88","speakers":[{"channel":"lfe"}]})";
    // A server/command carrying each object whose value is given
    const auto command = [&group](const std::optional<std::string>& client_name, bool with_group,
                                  const std::optional<std::string>& source_name) {
        std::string payload;
        if (client_name.has_value()) {
            payload += R"("client":{"command":"set_name","name":")" + client_name.value() + R"("})";
        }
        if (with_group) {
            payload += std::string(payload.empty() ? "" : ",") +
                       R"("player":{"command":"set_multichannel_group","multichannel_group":)" +
                       group + "}";
        }
        if (source_name.has_value()) {
            payload += std::string(payload.empty() ? "" : ",") +
                       R"("source":{"command":"set_name","name":")" + source_name.value() + R"("})";
        }
        return R"({"type":"server/command","payload":{)" + payload + "}}";
    };
    struct Row {
        const char* name;
        std::string message;
        bool closes;
        uint16_t port;
    };
    const Row rows[] = {
        {"Control: every object valid", command("Renamed", true, "Record player"), false,
         MIXED_COMMAND_VALID_TEST_PORT},
        {"a valid group and an over-long source name", command(std::nullopt, true, over_long),
         true, MIXED_COMMAND_SOURCE_REJECTED_TEST_PORT},
        {"a valid source name and an over-long client name",
         command(over_long, false, "Record player"), true, MIXED_COMMAND_CLIENT_REJECTED_TEST_PORT},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const PairedPeer peer = make_paired_peer();
        InMemoryPersistenceProvider provider;
        seed_records(provider, {peer.record});
        TestNetworkProvider network;
        SendspinClientConfig config;
        config.name = "Configured Name";
        config.name_adjustable = true;
        config.server_port = row.port;
        SendspinClient client(config);
        PlayerRoleConfig player_config = make_pcm_player_config();
        player_config.multichannel_group_adjustable = true;
        client.add_player(std::move(player_config));
        client.add_source(name_adjustable_config(true));
        client.set_network_provider(&network);
        client.set_persistence_provider(&provider);
        ASSERT_TRUE(client.start());
        FakeEncryptedServerOptions options;
        options.answer_time = true;  // Active player and source states wait for clock sync.
        options.first_roles_json = R"(["player@v1","source@v1"])";
        FakeEncryptedServer server(server_url(row.port), std::string(NOISE_SUITE_CHACHAPOLY),
                                   peer.server_identity, peer.record.psk_id, peer.psk,
                                   std::move(options));
        pump_until(client, [&] { return server.client_state_count() > 0; });

        ASSERT_TRUE(server.send_app_json(row.message));
        if (row.closes) {
            pump_until(client, [&] { return server.closed(); });
            // Must-not-happen window for a sibling's drain.
            pump_for(client, 200);
            EXPECT_EQ(client.name(), "Configured Name");
            EXPECT_FALSE(client.player()->multichannel_group().has_value());
            EXPECT_EQ(client.source()->name(), "");
            for (const char* key : {persistence_keys::CLIENT_NAME,
                                    persistence_keys::MULTICHANNEL_GROUP,
                                    persistence_keys::SOURCE_NAME}) {
                EXPECT_EQ(provider.save_attempts(key), 0) << key;
            }
        } else {
            pump_until(client, [&] {
                return client.name() == "Renamed" &&
                       client.player()->multichannel_group().has_value() &&
                       client.source()->name() == "Record player";
            });
            for (const char* key : {persistence_keys::CLIENT_NAME,
                                    persistence_keys::MULTICHANNEL_GROUP,
                                    persistence_keys::SOURCE_NAME}) {
                EXPECT_EQ(provider.save_attempts(key), 1) << key;
            }
            EXPECT_FALSE(server.closed());
        }
        client.disconnect(SendspinGoodbyeReason::SHUTDOWN);
        pump_for(client, 100);
    }
}
