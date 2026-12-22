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

/// @file decoder.h
/// @brief Audio decoder wrapper supporting FLAC, raw PCM, and (with SENDSPIN_ENABLE_OPUS) Opus

#pragma once

#include "audio_stream_info.h"
#include "audio_types.h"
#include "platform/memory.h"
#include "protocol_messages.h"     // For MAX_OPUS_CHANNELS
#include "sendspin/player_role.h"  // For SendspinCodecFormat
#include <micro_flac/flac_decoder.h>
#ifdef SENDSPIN_ENABLE_OPUS
#include <micro_opus/opus_packet_decoder.h>
#endif

namespace sendspin {

/// @brief Longest audio chunk a server may send (roles/player/v1.md "Server Audio Send
/// Constraints").
static constexpr uint32_t MAX_AUDIO_CHUNK_MS = 150U;

/// @brief Bits per sample of decoded Opus audio, whatever stream/start's bit_depth says
/// (roles/player/v1.md "stream/start player object": bit_depth is ignored for opus). The decoder
/// writes micro-opus's 16-bit samples.
static constexpr uint8_t OPUS_DECODED_BITS_PER_SAMPLE = 16U;

/// @brief Output room that is enough for every decode_audio_chunk() call: 20 ms of 48 kHz stereo
/// Opus, the longest unit micro-opus writes
static constexpr size_t DECODE_BUFFER_BYTES =
    static_cast<size_t>(48000 / 50) * MAX_OPUS_CHANNELS * (OPUS_DECODED_BITS_PER_SAMPLE / 8);

/**
 * @brief Audio decoder wrapper supporting FLAC, raw PCM, and (with SENDSPIN_ENABLE_OPUS) Opus
 *
 * Manages codec state for a single active stream. The caller first passes a header chunk
 * via process_header() to initialize the decoder and populate an AudioStreamInfo, then
 * calls decode_audio_chunk() for each subsequent encoded chunk. FLAC uses micro_flac. Opus
 * uses micro_opus and is only compiled in with SENDSPIN_ENABLE_OPUS; an Opus header is rejected
 * otherwise. PCM chunks bypass decoding and are copied directly.
 *
 * Usage:
 * 1. Call process_header() with the first chunk to initialize the codec and stream info
 * 2. Allocate an output buffer of at least DECODE_BUFFER_BYTES
 * 3. Call decode_audio_chunk() for each encoded chunk. While it consumes less than the whole
 *    chunk or has_pending_output(), use what it decoded, make at least DECODE_BUFFER_BYTES free,
 *    and call again with the rest, which may be empty; or give the rest up with discard_chunk().
 * 4. Call reset_decoders() when the stream ends or a new stream starts
 *
 * @code
 * SendspinDecoder decoder;
 * AudioStreamInfo stream_info;
 *
 * decoder.process_header(header_data, header_size, CHUNK_TYPE_FLAC_HEADER, &stream_info);
 *
 * std::vector<uint8_t> output(DECODE_BUFFER_BYTES);
 * size_t consumed = 0;
 * size_t decoded_size = 0;
 * decoder.decode_audio_chunk(encoded_data, encoded_size, output.data(), output.size(), &consumed,
 *                            &decoded_size);
 * @endcode
 */
class SendspinDecoder {
public:
    SendspinDecoder() = default;
    ~SendspinDecoder();
    SendspinDecoder(const SendspinDecoder&) = delete;
    SendspinDecoder& operator=(const SendspinDecoder&) = delete;

    /// @brief Ends the stream and resets the FLAC decoder, keeping its storage for the next FLAC
    /// header (process_header() resets the Opus decoder); call it before each codec header's
    /// process_header()
    void reset_decoders();

    /// @brief Sets up the appropriate decoder and processes the codec header (which may be a dummy
    /// header)
    /// @param data Pointer to the header data.
    /// @param data_size Size of the header data in bytes.
    /// @param chunk_type Type of header chunk.
    /// @param[out] stream_info Pointer to AudioStreamInfo that will be filled out when decoding the
    /// header.
    /// @return True if successful, false otherwise.
    bool process_header(const uint8_t* data, size_t data_size, ChunkType chunk_type,
                        AudioStreamInfo* stream_info);

    /// @brief Decodes an encoded audio chunk into a caller-provided buffer.
    /// @details DECODE_BUFFER_BYTES of room is enough for any codec; FLAC and PCM make progress
    /// with room for one sample frame, Opus needs 20 ms of its own format.
    /// @param data Pointer to the encoded audio data.
    /// @param data_size Size of the encoded audio data in bytes; 0 only to output what
    ///        has_pending_output() holds.
    /// @param output_buffer Pointer to the buffer where decoded audio will be written.
    /// @param output_buffer_size Size of the output buffer in bytes.
    /// @param[out] consumed Encoded bytes decoded. Less than data_size, or has_pending_output()
    ///             afterward, means the output ran out of room: make DECODE_BUFFER_BYTES
    ///             free and call again with the rest. The decoder keeps no copy of an Opus
    ///             packet, so its bytes must not change until it is consumed.
    /// @param[out] decoded_size Decoded bytes written.
    /// @return False on a decode error. A FLAC error, or an Opus one that is not the packet's,
    ///         also fails every later chunk, until the next process_header().
    bool decode_audio_chunk(const uint8_t* data, size_t data_size, uint8_t* output_buffer,
                            size_t output_buffer_size, size_t* consumed, size_t* decoded_size);

    /// @brief Gives up the chunk the last decode_audio_chunk() call left partly decoded, so the
    /// next call starts another one
    /// @param scratch Overwritten with the audio dropped; room for at least one frame.
    /// @param scratch_size Size of `scratch` in bytes.
    void discard_chunk(uint8_t* scratch, size_t scratch_size);

    /// @brief Whether the decoder holds the rest of a FLAC frame that the last
    /// decode_audio_chunk() call had no room to output
    bool has_pending_output() const;

    /// @brief Returns the currently active codec format.
    /// @return The codec format in use for decoding.
    SendspinCodecFormat get_current_codec() const {
        return this->current_codec_;
    }

    // ========================================
    // Internal helpers
    // ========================================
protected:
    /// @brief Parses a dummy (non-FLAC) codec header to extract stream parameters.
    /// @param data Pointer to the header data.
    /// @param data_size Size of the header data in bytes.
    /// @param[out] stream_info Populated with stream parameters on success.
    /// @return True if the header was valid and stream_info was populated, false otherwise.
    bool decode_dummy_header(const uint8_t* data, size_t data_size, AudioStreamInfo* stream_info);

    /// @brief The FLAC decoder constructed in flac_decoder_buf_, or nullptr before the first FLAC
    /// header
    micro_flac::FLACDecoder* flac_decoder() {
        return this->flac_decoder_buf_ ? this->flac_decoder_buf_.as<micro_flac::FLACDecoder>()
                                       : nullptr;
    }
    const micro_flac::FLACDecoder* flac_decoder() const {
        return this->flac_decoder_buf_ ? this->flac_decoder_buf_.as<micro_flac::FLACDecoder>()
                                       : nullptr;
    }

    // Struct fields
    AudioStreamInfo current_stream_info_;
    PlatformBuffer flac_decoder_buf_;  // Holds the FLACDecoder object while allocated
#ifdef SENDSPIN_ENABLE_OPUS
    micro_opus::OpusPacketDecoder opus_decoder_;
#endif

    // 32-bit fields
    SendspinCodecFormat current_codec_ = SendspinCodecFormat::UNSUPPORTED;
};

}  // namespace sendspin
