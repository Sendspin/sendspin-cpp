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

#include "decoder.h"

#include "pcm_byte_order.h"
#include "platform/logging.h"

#include <algorithm>
#include <cstring>
#include <new>

#ifdef SENDSPIN_ENABLE_OPUS
// Host builds have no sdkconfig
#if __has_include(<sdkconfig.h>)
#include <sdkconfig.h>
#endif

// alloca puts at least 16 KB on the sync task's stack (SYNC_TASK_STACK_SIZE).
#ifdef CONFIG_OPUS_USE_ALLOCA
#error "The player's Opus decoder needs one of micro-opus's pseudostack allocation modes"
#endif

// micro-opus README, "Pseudostack Sizing": a float stereo decode overruns a smaller pseudostack
// rather than failing. In fixed point every size its Kconfig accepts is enough.
#if defined(CONFIG_OPUS_FLOATING_POINT) && defined(CONFIG_OPUS_PSEUDOSTACK_SIZE) && \
    CONFIG_OPUS_PSEUDOSTACK_SIZE < 28672
#error "Opus decoding in floating point needs CONFIG_OPUS_PSEUDOSTACK_SIZE of at least 28672"
#endif
#endif

namespace sendspin {

static const char* const TAG = "sendspin.decoder";

// Internal RAM: a few hundred bytes of decoder state read on every frame. micro-flac's working
// buffers, tens of KB, stay where its own memory preference puts them.
static constexpr MemoryLocation FLAC_STATE_LOCATION = MemoryLocation::PREFER_INTERNAL;

// The platform heaps align every block to at least a pointer (ESP-IDF's to 4 bytes).
static_assert(alignof(micro_flac::FLACDecoder) <= alignof(void*),
              "a platform heap block must be aligned for the FLAC decoder");

SendspinDecoder::~SendspinDecoder() {
    // flac_decoder_buf_ frees the storage after this body.
    if (micro_flac::FLACDecoder* flac = this->flac_decoder()) {
        flac->~FLACDecoder();
    }
}

void SendspinDecoder::reset_decoders() {
    // process_header() resets the Opus decoder for each stream.
    if (micro_flac::FLACDecoder* flac = this->flac_decoder()) {
        flac->reset();
    }

    this->current_codec_ = SendspinCodecFormat::UNSUPPORTED;
}

bool SendspinDecoder::process_header(const uint8_t* data, size_t data_size, ChunkType chunk_type,
                                     AudioStreamInfo* stream_info) {
    if (data == nullptr || stream_info == nullptr) {
        SS_LOGE(TAG, "Null pointer passed to process_header");
        return false;
    }

    switch (chunk_type) {
        case CHUNK_TYPE_FLAC_HEADER: {
            // Constructed in its buffer on the first FLAC header; reset_decoders() readies it for
            // each later one. micro-flac allocates the rest of its state with FLAC_MALLOC, which
            // fails without aborting; its operator new allocations, an Ogg demuxer and stored
            // metadata blocks, never run here, as the parser admits only a codec_header of fLaC
            // and a last STREAMINFO block (decode_flac_codec_header() in protocol.cpp).
            micro_flac::FLACDecoder* flac = this->flac_decoder();
            if (flac == nullptr) {
                if (!this->flac_decoder_buf_.allocate(sizeof(micro_flac::FLACDecoder),
                                                      FLAC_STATE_LOCATION)) {
                    SS_LOGE(TAG, "Failed to allocate %zu bytes for FLAC decoder",
                            sizeof(micro_flac::FLACDecoder));
                    return false;
                }
                flac = new (this->flac_decoder_buf_.data()) micro_flac::FLACDecoder();
                // Disable CRC check for small speed up; reset() keeps the setting.
                flac->set_crc_check_enabled(false);
            }

            size_t bytes_consumed = 0;
            size_t samples_decoded = 0;
            auto result = flac->decode(data, data_size, static_cast<uint8_t*>(nullptr), 0,
                                       bytes_consumed, samples_decoded);

            if (result == micro_flac::FLAC_DECODER_NEED_MORE_DATA) {
                SS_LOGW(TAG, "Need more data to decode FLAC header");
                return false;
            }

            if (result != micro_flac::FLAC_DECODER_HEADER_READY) {
                SS_LOGE(TAG, "Serious error decoding FLAC header");
                return false;
            }

            const auto& info = flac->get_stream_info();
            this->current_codec_ = SendspinCodecFormat::FLAC;
            this->current_stream_info_ =
                AudioStreamInfo(static_cast<uint8_t>(info.bits_per_sample()),
                                static_cast<uint8_t>(info.num_channels()), info.sample_rate());
            *stream_info = this->current_stream_info_;
            break;
        }
#ifdef SENDSPIN_ENABLE_OPUS
        case CHUNK_TYPE_OPUS_DUMMY_HEADER: {
            if (!this->decode_dummy_header(data, data_size, stream_info)) {
                return false;
            }

            // Also drops a packet the previous stream left partly decoded. The decoder allocates
            // its state at the first packet and keeps it for later streams.
            this->opus_decoder_.reset(stream_info->get_sample_rate(), stream_info->get_channels());
            this->current_stream_info_ = *stream_info;
            this->current_codec_ = SendspinCodecFormat::OPUS;
            break;
        }
#endif
        case CHUNK_TYPE_PCM_DUMMY_HEADER: {
            if (!this->decode_dummy_header(data, data_size, stream_info)) {
                return false;
            }
            this->current_stream_info_ = *stream_info;
            this->current_codec_ = SendspinCodecFormat::PCM;
            break;
        }
        default: {
            SS_LOGE(TAG, "Audio chunk isn't a codec header");
            return false;
        }
    }

    return true;
}

bool SendspinDecoder::decode_audio_chunk(const uint8_t* data, size_t data_size,
                                         uint8_t* output_buffer, size_t output_buffer_size,
                                         size_t* consumed, size_t* decoded_size) {
    if (data == nullptr || (data_size == 0 && !this->has_pending_output()) ||
        output_buffer == nullptr || consumed == nullptr || decoded_size == nullptr) {
        SS_LOGE(TAG, "Invalid data passed to decode_audio_chunk");
        return false;
    }
    *consumed = 0;
    *decoded_size = 0;

    if (this->current_codec_ == SendspinCodecFormat::PCM) {
        // roles/player/v1.md "Codec framing": a PCM chunk is a whole number of frames.
        const size_t frame_bytes = this->current_stream_info_.frames_to_bytes(1);
        if (frame_bytes == 0 || data_size % frame_bytes != 0) {
            SS_LOGE(TAG, "PCM chunk of %zu bytes is not whole frames", data_size);
            return false;
        }
        size_t copy = std::min(data_size, output_buffer_size);
        copy -= copy % frame_bytes;
        std::memcpy(output_buffer, data, copy);
        *consumed = copy;
        *decoded_size = copy;
    } else if (micro_flac::FLACDecoder* flac = this->flac_decoder();
               (flac != nullptr) && (this->current_codec_ == SendspinCodecFormat::FLAC)) {
        // roles/player/v1.md "Codec framing": a FLAC chunk carries one or more complete frames.
        // micro-flac writes as many of a frame's samples as fit and outputs the rest on its next
        // calls, so decode until the input and its pending output are done or the room is.
        const size_t frame_bytes = this->current_stream_info_.frames_to_bytes(1);
        while ((*consumed < data_size || flac->get_pending_samples() > 0) &&
               output_buffer_size - *decoded_size >= frame_bytes) {
            size_t bytes_consumed = 0;
            size_t samples_decoded = 0;
            auto result =
                flac->decode(data + *consumed, data_size - *consumed, output_buffer + *decoded_size,
                             output_buffer_size - *decoded_size, bytes_consumed, samples_decoded);
            if (result != micro_flac::FLAC_DECODER_SUCCESS ||
                (bytes_consumed == 0 && samples_decoded == 0)) {
                // Drop the stream until the next codec header, as for a header that fails. A frame
                // in a format other than the codec header's fails before micro-flac allocates for
                // it.
                if (result == micro_flac::FLAC_DECODER_NEED_MORE_DATA) {
                    SS_LOGE(TAG, "FLAC chunk ends mid-frame; dropping the stream");
                } else {
                    SS_LOGE(TAG, "Error decoding FLAC frame: %d; dropping the stream",
                            static_cast<int>(result));
                }
                this->current_codec_ = SendspinCodecFormat::UNSUPPORTED;
                return false;
            }
            *consumed += bytes_consumed;
            *decoded_size += this->current_stream_info_.samples_to_bytes(samples_decoded);
        }
#ifdef SENDSPIN_ENABLE_OPUS
    } else if (this->current_codec_ == SendspinCodecFormat::OPUS) {
        // A packet longer than the output is written over several calls. *consumed stays 0 until
        // the last one, so the caller passes the same packet again.
        const auto result = this->opus_decoder_.decode(
            data, data_size, output_buffer, output_buffer_size, *decoded_size, *consumed);
        if (result == micro_opus::OPUS_PACKET_DECODER_ERROR_DECODE_FAILED) {
            SS_LOGE(TAG, "Error decoding Opus packet");
            return false;
        }
        if (result != micro_opus::OPUS_PACKET_DECODER_SUCCESS) {
            // An error the next packet would repeat, such as a failed allocation or an unsupported
            // sample rate: drop the stream until the next codec header, as for a header that fails.
            SS_LOGE(TAG, "Opus decoder failed: %d; dropping the stream", static_cast<int>(result));
            this->current_codec_ = SendspinCodecFormat::UNSUPPORTED;
            return false;
        }
        pcm16_le_to_from_host(output_buffer, *decoded_size);
#endif
    } else {
        return false;
    }

    return true;
}

void SendspinDecoder::discard_chunk(uint8_t* scratch, size_t scratch_size) {
#ifdef SENDSPIN_ENABLE_OPUS
    if (this->current_codec_ == SendspinCodecFormat::OPUS) {
        // micro-opus refuses every other packet while one is in flight. The history this also
        // clears belongs to audio the next packet does not follow.
        this->opus_decoder_.reset();
        return;
    }
#endif
    // micro-flac has no call that drops the rest of a frame, so it is output here.
    while (this->has_pending_output()) {
        size_t bytes_consumed = 0;
        size_t samples_decoded = 0;
        if (this->flac_decoder()->decode(nullptr, 0, scratch, scratch_size, bytes_consumed,
                                         samples_decoded) != micro_flac::FLAC_DECODER_SUCCESS) {
            break;
        }
    }
}

bool SendspinDecoder::has_pending_output() const {
    const micro_flac::FLACDecoder* flac = this->flac_decoder();
    return flac != nullptr && this->current_codec_ == SendspinCodecFormat::FLAC &&
           flac->get_pending_samples() > 0;
}

bool SendspinDecoder::decode_dummy_header(const uint8_t* data, size_t data_size,
                                          AudioStreamInfo* stream_info) {
    if (data_size < sizeof(DummyHeader)) {
        SS_LOGE(TAG, "Invalid dummy codec header: size %zu < %zu", data_size, sizeof(DummyHeader));
        return false;
    }

    // Copy into local struct to avoid alignment issues
    DummyHeader header{};
    std::memcpy(&header, data, sizeof(DummyHeader));
    this->current_stream_info_ =
        AudioStreamInfo(header.bits_per_sample, header.channels, header.sample_rate);
    *stream_info = this->current_stream_info_;
    return true;
}

}  // namespace sendspin
