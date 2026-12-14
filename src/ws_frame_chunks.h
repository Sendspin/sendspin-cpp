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

/// @file ws_frame_chunks.h
/// @brief Checks the chunks a WebSocket transport delivers one frame's payload in against that
/// frame

#pragma once

#include <cstddef>
#include <cstdint>

namespace sendspin {

/**
 * @brief Follows one WebSocket frame's payload through the chunks a transport delivers it in
 * (esp_websocket_client posts one event per read, each reporting the frame's header, its payload
 * length, the chunk's offset and the chunk's length), so a receive handler writes no chunk outside
 * the destination it sized for the frame, whatever the transport reports.
 *
 * Between frames a chunk is valid only at offset 0, where it starts a frame. Inside one it must
 * repeat the frame's header and length, start exactly where the previous chunk ended and end
 * within the frame; a zero-length chunk at that offset is valid and moves nothing. The frame is
 * complete with the chunk that reaches its length, which the first one already does for a frame
 * of one chunk or an empty frame.
 *
 * The state is the frame's header and two lengths, all zero between frames, with
 * next_offset_ < frame_len_ inside one.
 * Transport thread only.
 */
class WsFrameChunks {
public:
    /// @brief The verdict on one chunk
    struct Chunk {
        bool valid{false};  ///< The chunk fits: write it and act on first and last
        bool first{false};  ///< It starts a frame: choose the frame's destination now
        bool last{false};   ///< It completes the frame
    };

    /// @brief Checks the chunk of `chunk_len` bytes at `offset` in a frame of `frame_len` bytes
    /// with header `header` and, when it is valid, moves past it.
    /// @param header The frame's opcode and FIN flag, in any encoding the caller keeps the same
    ///        for every chunk of one frame.
    /// @param frame_len The frame's payload length, as this chunk reports it.
    /// @param offset Where this chunk starts in the frame's payload, as it reports it.
    /// @param chunk_len Bytes this chunk carries.
    /// @return The verdict. An invalid chunk changes nothing: the caller closes the connection,
    ///         and next_offset() and frame_len() still say what was expected.
    Chunk accept(uint8_t header, size_t frame_len, size_t offset, size_t chunk_len) {
        Chunk chunk;
        if (this->in_frame()) {
            if (header != this->header_ || frame_len != this->frame_len_ ||
                offset != this->next_offset_ || chunk_len > this->frame_len_ - this->next_offset_) {
                return chunk;
            }
            this->next_offset_ += chunk_len;
        } else {
            if (offset != 0 || chunk_len > frame_len) {
                return chunk;
            }
            this->header_ = header;
            this->frame_len_ = frame_len;
            this->next_offset_ = chunk_len;
            chunk.first = true;
        }
        chunk.valid = true;
        chunk.last = this->next_offset_ == this->frame_len_;
        if (chunk.last) {
            this->reset();
        }
        return chunk;
    }

    /// @brief Forgets the frame in progress, for a transport that stops part-way through one
    void reset() {
        this->frame_len_ = 0;
        this->next_offset_ = 0;
        this->header_ = 0;
    }

    /// @brief Whether a frame has started and not yet completed
    bool in_frame() const {
        return this->next_offset_ < this->frame_len_;
    }

    /// @brief The payload length of the frame in progress, or 0 between frames
    size_t frame_len() const {
        return this->frame_len_;
    }

    /// @brief The offset the next chunk must start at: 0 between frames
    size_t next_offset() const {
        return this->next_offset_;
    }

private:
    size_t frame_len_{0};
    size_t next_offset_{0};
    uint8_t header_{0};
};

}  // namespace sendspin
