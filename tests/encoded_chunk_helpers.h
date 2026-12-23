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

/// @file encoded_chunk_helpers.h
/// @brief PCM and the FLAC and Opus chunks that carry it, for the decoder and sync task tests

#pragma once

#include <gtest/gtest.h>
#include <micro_flac/flac_encoder.h>
#ifdef SENDSPIN_ENABLE_OPUS
#include <opus.h>
#endif

#include <cstddef>
#include <cstdint>
#include <vector>

namespace sendspin::test {

/// `bytes` of PCM in which no two nearby frames are alike, different for each `seed`.
inline std::vector<uint8_t> varied_pcm(size_t bytes, uint8_t seed = 0) {
    std::vector<uint8_t> pcm(bytes);
    for (size_t i = 0; i < bytes; ++i) {
        pcm[i] = static_cast<uint8_t>((i * i / 7) + (i * 31) + (seed * 57U));
    }
    return pcm;
}

/// A FLAC stream: its codec header, and `pcm` as one chunk of `block_frames`-frame FLAC frames.
struct FlacChunk {
    std::vector<uint8_t> header;
    std::vector<uint8_t> chunk;
};

inline FlacChunk encode_flac(const std::vector<uint8_t>& pcm, uint32_t sample_rate,
                             uint8_t channels, uint8_t bit_depth, uint32_t block_frames) {
    micro_flac::FLACEncoderOptions options;
    options.block_size = block_frames;
    micro_flac::FLACEncoder encoder(micro_flac::PcmFormat{sample_rate, channels, bit_depth},
                                    options);
    FlacChunk flac;
    flac.header.resize(micro_flac::FLACEncoder::HEADER_BYTES);
    size_t written = 0;
    EXPECT_EQ(encoder.write_header(flac.header.data(), flac.header.size(), written),
              micro_flac::FLAC_ENCODER_SUCCESS);
    const size_t block_bytes = encoder.get_input_block_bytes();
    EXPECT_EQ(pcm.size() % block_bytes, 0U);
    std::vector<uint8_t> frame(encoder.get_max_output_bytes());
    for (size_t offset = 0; offset + block_bytes <= pcm.size(); offset += block_bytes) {
        size_t consumed = 0;
        EXPECT_EQ(encoder.encode(pcm.data() + offset, block_bytes, frame.data(), frame.size(),
                                 consumed, written),
                  micro_flac::FLAC_ENCODER_SUCCESS);
        flac.chunk.insert(flac.chunk.end(), frame.begin(),
                          frame.begin() + static_cast<std::ptrdiff_t>(written));
    }
    return flac;
}

#ifdef SENDSPIN_ENABLE_OPUS
constexpr int OPUS_FRAMES_40_MS = 1920;  // 40 ms at 48 kHz

/// One 40 ms Opus packet of a 48 kHz stereo ramp, twice the room a decode is given.
inline std::vector<uint8_t> opus_packet_40_ms() {
    int error = OPUS_OK;
    OpusEncoder* encoder = opus_encoder_create(48000, 2, OPUS_APPLICATION_AUDIO, &error);
    EXPECT_EQ(error, OPUS_OK);
    if (encoder == nullptr) {
        return {};
    }
    std::vector<int16_t> pcm(OPUS_FRAMES_40_MS * 2);
    for (size_t i = 0; i < pcm.size(); ++i) {
        pcm[i] = static_cast<int16_t>((i * 97 % 8000) - 4000);
    }
    std::vector<uint8_t> packet(4000);
    const int packet_size = opus_encode(encoder, pcm.data(), OPUS_FRAMES_40_MS, packet.data(),
                                        static_cast<opus_int32>(packet.size()));
    opus_encoder_destroy(encoder);
    EXPECT_GT(packet_size, 0);
    packet.resize(packet_size > 0 ? static_cast<size_t>(packet_size) : 0);
    return packet;
}
#endif

}  // namespace sendspin::test
