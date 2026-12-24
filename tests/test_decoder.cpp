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

// Unit tests for SendspinDecoder's chunk contract (roles/player/v1.md "Codec framing"): a chunk
// may decode to more than the output buffer holds, and the caller resumes with the rest.

#include "audio_stream_info.h"
#include "audio_types.h"
#include "decoder.h"
#include "encoded_chunk_helpers.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

using sendspin::AudioStreamInfo;
using sendspin::SendspinDecoder;
#ifdef SENDSPIN_ENABLE_OPUS
using sendspin::test::opus_packet_40_ms;
using sendspin::test::OPUS_FRAMES_40_MS;
#endif

namespace {

// flac --blocksize=16 of kSamples: 16-bit mono at 8 kHz. The header is "fLaC" plus STREAMINFO
// (marked last), as the parse of stream/start's codec_header hands it on.
const std::vector<uint8_t> FLAC_HEADER = {
    0x66, 0x4c, 0x61, 0x43, 0x80, 0x00, 0x00, 0x22, 0x00, 0x10, 0x00, 0x10, 0x00, 0x00,
    0x21, 0x00, 0x00, 0x23, 0x01, 0xf4, 0x00, 0xf0, 0x00, 0x00, 0x00, 0x30, 0xe2, 0x6f,
    0x18, 0x66, 0x87, 0x1a, 0x1d, 0xae, 0x60, 0x66, 0x42, 0xbb, 0x98, 0xca, 0x8d, 0x09,
};

// Three 16-sample frames, starting at byte offsets 0, 35 and 68.
const std::vector<uint8_t> FLAC_FRAMES = {
    0xff, 0xf8, 0x64, 0x08, 0x00, 0x0f, 0xce, 0x10, 0x02, 0x47, 0x9f, 0x02, 0x8f, 0x12, 0x11,
    0x1d, 0xc4, 0x3a, 0x3a, 0xc8, 0xa4, 0x74, 0x11, 0xa8, 0xe5, 0x24, 0x11, 0xc4, 0x49, 0xa3,
    0x7c, 0x96, 0x40, 0xf7, 0x7b, 0xff, 0xf8, 0x64, 0x08, 0x01, 0x0f, 0xdb, 0x42, 0x03, 0xb8,
    0xff, 0xcd, 0x63, 0x7f, 0x72, 0x03, 0x08, 0x92, 0x04, 0x28, 0xc2, 0x04, 0x41, 0x02, 0x11,
    0xfa, 0x11, 0xf2, 0x01, 0xea, 0x08, 0xf2, 0xbf, 0xff, 0xf8, 0x64, 0x08, 0x02, 0x0f, 0xe4,
    0x42, 0x03, 0x88, 0xff, 0x9d, 0x63, 0x7e, 0x70, 0x03, 0x0a, 0x15, 0x04, 0xea, 0x42, 0x75,
    0x01, 0x32, 0x70, 0x95, 0x30, 0x48, 0x94, 0x23, 0x4a, 0xd0, 0xc7,
};
constexpr size_t FLAC_FIRST_FRAME_BYTES = 35;
constexpr size_t FLAC_FRAME_PCM_BYTES = 16 * 2;

/// The 48 samples the fixture encodes, as little-endian 16-bit PCM.
std::vector<uint8_t> flac_source_pcm() {
    std::vector<uint8_t> pcm;
    for (int i = 0; i < 48; ++i) {
        const auto sample = static_cast<int16_t>((i * 997 % 2000) - 1000);
        pcm.push_back(static_cast<uint8_t>(sample & 0xff));
        pcm.push_back(static_cast<uint8_t>((sample >> 8) & 0xff));
    }
    return pcm;
}

void start_flac(SendspinDecoder& decoder) {
    AudioStreamInfo info;
    ASSERT_TRUE(decoder.process_header(FLAC_HEADER.data(), FLAC_HEADER.size(),
                                       sendspin::CHUNK_TYPE_FLAC_HEADER, &info));
}

/// Decodes `chunk` the way the sync task does: `room` bytes of output per call, resuming with
/// whatever the previous call left unconsumed or the decoder still holds. Returns the decoded
/// audio and the call count.
std::vector<uint8_t> decode_resuming(SendspinDecoder& decoder, const std::vector<uint8_t>& chunk,
                                     size_t room, int* calls) {
    std::vector<uint8_t> out;
    size_t offset = 0;
    *calls = 0;
    while ((offset < chunk.size() || decoder.has_pending_output()) && *calls < 20) {
        std::vector<uint8_t> buffer(room);
        size_t consumed = 0;
        size_t decoded = 0;
        EXPECT_TRUE(decoder.decode_audio_chunk(chunk.data() + offset, chunk.size() - offset,
                                               buffer.data(), buffer.size(), &consumed, &decoded));
        out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<ptrdiff_t>(decoded));
        offset += consumed;
        ++*calls;
    }
    return out;
}

}  // namespace

// "flac: one or more complete FLAC frames": every frame in a chunk decodes, whether the output has
// room for all of them in one call or for less than one. Room that ends partway through a frame
// splits it, and the next call outputs the rest first.
TEST(Decoder, FlacChunkWithSeveralFramesDecodesEveryFrame) {
    struct Row {
        const char* name;
        size_t room;
        int calls;
    };
    const Row rows[] = {
        {"half a frame", FLAC_FRAME_PCM_BYTES / 2, 6},
        {"one frame", FLAC_FRAME_PCM_BYTES, 3},
        {"a frame and a half: the second frame splits", FLAC_FRAME_PCM_BYTES * 3 / 2, 2},
        {"two frames and a half: the last frame splits", FLAC_FRAME_PCM_BYTES * 5 / 2, 2},
        {"the whole chunk", 3 * FLAC_FRAME_PCM_BYTES, 1},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinDecoder decoder;
        start_flac(decoder);
        int calls = 0;
        EXPECT_EQ(decode_resuming(decoder, FLAC_FRAMES, row.room, &calls), flac_source_pcm());
        EXPECT_EQ(calls, row.calls);
    }
}

// The sync task keeps one decoder for its run and resets it between streams, so a FLAC stream that
// follows another decodes from its own header on the same FLAC decoder (the protected
// flac_decoder(), since a decoder object kept across streams shows nowhere else).
TEST(Decoder, FlacStreamAfterAResetDecodesOnTheSameDecoder) {
    SendspinDecoder decoder;
    start_flac(decoder);
    int calls = 0;
    ASSERT_EQ(decode_resuming(decoder, FLAC_FRAMES, 3 * FLAC_FRAME_PCM_BYTES, &calls),
              flac_source_pcm());
    const micro_flac::FLACDecoder* const first = decoder.flac_decoder();

    decoder.reset_decoders();
    EXPECT_EQ(decoder.flac_decoder(), first) << "the reset released the FLAC decoder";
    start_flac(decoder);
    EXPECT_EQ(decoder.flac_decoder(), first) << "a new FLAC decoder was built for the stream";
    EXPECT_EQ(decode_resuming(decoder, FLAC_FRAMES, 3 * FLAC_FRAME_PCM_BYTES, &calls),
              flac_source_pcm());
}

// Out of room partway through a frame, the decoder counts the split frame as consumed, fills the
// room and holds the rest of the frame.
TEST(Decoder, FlacSplitsAFrameWhenOutOfRoom) {
    SendspinDecoder decoder;
    start_flac(decoder);
    std::vector<uint8_t> buffer(FLAC_FRAME_PCM_BYTES * 3 / 2);
    size_t consumed = 0;
    size_t decoded = 0;
    ASSERT_TRUE(decoder.decode_audio_chunk(FLAC_FRAMES.data(), FLAC_FRAMES.size(), buffer.data(),
                                           buffer.size(), &consumed, &decoded));
    EXPECT_EQ(consumed, 68U);  // The second frame's end; see FLAC_FRAMES
    EXPECT_EQ(decoded, buffer.size());
    EXPECT_TRUE(decoder.has_pending_output());
}

// The codec header fixes the stream, so any FLAC error ends it: the chunk and every later one fail
// until the next codec header.
TEST(Decoder, FlacErrorFailsTheStreamUntilTheNextHeader) {
    // The fixture's first 16 samples encoded at 16 kHz, so only the sample rate differs.
    const std::vector<uint8_t> frame_16k = {
        0xff, 0xf8, 0x65, 0x08, 0x00, 0x0f, 0xd8, 0x10, 0x02, 0x47, 0x9f, 0x02,
        0x8f, 0x12, 0x11, 0x1d, 0xc4, 0x3a, 0x3a, 0xc8, 0xa4, 0x74, 0x11, 0xa8,
        0xe5, 0x24, 0x11, 0xc4, 0x49, 0xa3, 0x7c, 0x96, 0x40, 0x08, 0x84,
    };
    struct Row {
        const char* name;
        std::vector<uint8_t> chunk;
        bool fails;
    };
    const Row rows[] = {
        {"Control: complete frames", FLAC_FRAMES, false},
        {"a chunk ending mid-frame: frames never span chunks",
         std::vector<uint8_t>(FLAC_FRAMES.begin(), FLAC_FRAMES.begin() + FLAC_FIRST_FRAME_BYTES + 10),
         true},
        {"a frame in a new format", frame_16k, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinDecoder decoder;
        start_flac(decoder);
        std::vector<uint8_t> buffer(3 * FLAC_FRAME_PCM_BYTES);
        size_t consumed = 0;
        size_t decoded = 0;
        EXPECT_EQ(decoder.decode_audio_chunk(row.chunk.data(), row.chunk.size(), buffer.data(),
                                             buffer.size(), &consumed, &decoded),
                  !row.fails);
        EXPECT_EQ(decoder.get_current_codec(), row.fails ? sendspin::SendspinCodecFormat::UNSUPPORTED
                                                         : sendspin::SendspinCodecFormat::FLAC);
        EXPECT_EQ(decoder.decode_audio_chunk(FLAC_FRAMES.data(), FLAC_FRAMES.size(), buffer.data(),
                                             buffer.size(), &consumed, &decoded),
                  !row.fails);

        decoder.reset_decoders();
        start_flac(decoder);
        int calls = 0;
        EXPECT_EQ(decode_resuming(decoder, FLAC_FRAMES, 3 * FLAC_FRAME_PCM_BYTES, &calls),
                  flac_source_pcm());
    }
}

// A PCM chunk is copied in one call when the room allows; with less, whole frames are copied per
// call and the caller resumes. A chunk that is not whole frames is rejected.
TEST(Decoder, PcmChunkIsCopiedInWholeFramesAndPartialFramesAreRejected) {
    SendspinDecoder decoder;
    AudioStreamInfo info;
    const sendspin::DummyHeader header{.sample_rate = 48000, .bits_per_sample = 16, .channels = 2};
    ASSERT_TRUE(decoder.process_header(reinterpret_cast<const uint8_t*>(&header), sizeof(header),
                                       sendspin::CHUNK_TYPE_PCM_DUMMY_HEADER, &info));

    std::vector<uint8_t> chunk(info.ms_to_bytes(150));
    for (size_t i = 0; i < chunk.size(); ++i) {
        chunk[i] = static_cast<uint8_t>(i * 7);
    }

    int calls = 0;
    EXPECT_EQ(decode_resuming(decoder, chunk, chunk.size(), &calls), chunk);
    EXPECT_EQ(calls, 1);
    // Room for half the chunk plus part of a frame: the first call still stops at a whole frame.
    EXPECT_EQ(decode_resuming(decoder, chunk, chunk.size() / 2 + 1, &calls), chunk);
    EXPECT_EQ(calls, 2);

    std::vector<uint8_t> buffer(chunk.size());
    size_t consumed = 0;
    size_t decoded = 0;
    EXPECT_FALSE(decoder.decode_audio_chunk(chunk.data(), info.frames_to_bytes(1) + 1,
                                            buffer.data(), buffer.size(), &consumed, &decoded));
}

#ifdef SENDSPIN_ENABLE_OPUS
namespace {

/// Starts an Opus stream the way the sync task does at each codec header.
void start_opus(SendspinDecoder& decoder, uint32_t sample_rate, uint8_t channels) {
    const sendspin::DummyHeader header{
        .sample_rate = sample_rate, .bits_per_sample = 16, .channels = channels};
    AudioStreamInfo info;
    decoder.reset_decoders();
    ASSERT_TRUE(decoder.process_header(reinterpret_cast<const uint8_t*>(&header), sizeof(header),
                                       sendspin::CHUNK_TYPE_OPUS_DUMMY_HEADER, &info));
}

}  // namespace

// An Opus packet longer than the output decodes over several calls, each given the same packet, to
// the audio one call with room for all of it writes.
TEST(Decoder, OpusPacketDecodesWhateverTheRoom) {
    const std::vector<uint8_t> packet = opus_packet_40_ms();
    ASSERT_FALSE(packet.empty());
    constexpr size_t BYTES_20_MS = sendspin::DECODE_BUFFER_BYTES;
    int calls = 0;
    SendspinDecoder whole;
    start_opus(whole, 48000, 2);
    const std::vector<uint8_t> expected = decode_resuming(whole, packet, 2 * BYTES_20_MS, &calls);
    ASSERT_EQ(expected.size(), 2 * BYTES_20_MS);
    EXPECT_EQ(calls, 1);

    for (const size_t room : {BYTES_20_MS, BYTES_20_MS * 3 / 2}) {
        SCOPED_TRACE(room);
        SendspinDecoder decoder;
        start_opus(decoder, 48000, 2);
        EXPECT_EQ(decode_resuming(decoder, packet, room, &calls), expected);
        EXPECT_EQ(calls, 2);
    }
}

// The sync task keeps one decoder for its run, so an Opus stream that follows another decodes in
// its own format, even when the stream before it ended with a packet part decoded.
TEST(Decoder, OpusStreamAfterAPartDecodedPacketDecodesInItsOwnFormat) {
    const std::vector<uint8_t> packet = opus_packet_40_ms();
    ASSERT_FALSE(packet.empty());
    SendspinDecoder decoder;
    for (const uint8_t channels : {uint8_t{1}, uint8_t{2}, uint8_t{1}}) {
        SCOPED_TRACE(static_cast<int>(channels));
        start_opus(decoder, 48000, channels);
        const size_t bytes = static_cast<size_t>(OPUS_FRAMES_40_MS) * channels * sizeof(int16_t);
        int calls = 0;
        EXPECT_EQ(decode_resuming(decoder, packet, bytes, &calls).size(), bytes);
        EXPECT_EQ(calls, 1);

        // Room for half the packet
        std::vector<uint8_t> buffer(bytes / 2);
        size_t consumed = 0;
        size_t decoded = 0;
        ASSERT_TRUE(decoder.decode_audio_chunk(packet.data(), packet.size(), buffer.data(),
                                               buffer.size(), &consumed, &decoded));
        ASSERT_EQ(consumed, 0U);
    }
}

// A packet that does not decode is dropped alone; an error every packet would repeat ends the
// stream.
TEST(Decoder, OpusErrorDropsThePacketOrTheStream) {
    const std::vector<uint8_t> packet = opus_packet_40_ms();
    ASSERT_FALSE(packet.empty());
    struct Row {
        const char* name;
        uint32_t sample_rate;
        std::vector<uint8_t> chunk;
        bool decodes;
        bool stream_continues;
    };
    const Row rows[] = {
        {"Control: a valid packet", 48000, packet, true, true},
        {"a packet of no frames (RFC 6716 section 3.2.5)", 48000, {0xff, 0x00}, false, true},
        {"a sample rate Opus does not decode to", 44100, packet, false, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinDecoder decoder;
        start_opus(decoder, row.sample_rate, 2);
        std::vector<uint8_t> buffer(2 * sendspin::DECODE_BUFFER_BYTES);
        size_t consumed = 0;
        size_t decoded = 0;
        EXPECT_EQ(decoder.decode_audio_chunk(row.chunk.data(), row.chunk.size(), buffer.data(),
                                             buffer.size(), &consumed, &decoded),
                  row.decodes);
        EXPECT_EQ(decoder.get_current_codec(), row.stream_continues
                                                   ? sendspin::SendspinCodecFormat::OPUS
                                                   : sendspin::SendspinCodecFormat::UNSUPPORTED);
        EXPECT_EQ(decoder.decode_audio_chunk(packet.data(), packet.size(), buffer.data(),
                                             buffer.size(), &consumed, &decoded),
                  row.stream_continues);
    }
}
#endif
