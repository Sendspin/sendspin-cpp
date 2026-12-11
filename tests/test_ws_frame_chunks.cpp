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

/// @file test_ws_frame_chunks.cpp
/// @brief Tests for WsFrameChunks: which chunks of a WebSocket frame a receive handler may write
/// into the destination it sized for the frame

#include "ws_frame_chunks.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <memory>
#include <vector>

namespace sendspin {
namespace {

constexpr uint8_t BINARY_FIN = 0x82U;  // The encoding SendspinClientConnection passes
constexpr uint8_t TEXT_FIN = 0x81U;
constexpr size_t MAX_SIZE = std::numeric_limits<size_t>::max();

struct Event {
    uint8_t header;
    size_t frame_len;
    size_t offset;
    size_t chunk_len;
};

/// @brief What accept() is expected to say about one event; `valid` false ends the row, since the
/// handler closes the connection there
struct Expect {
    bool valid;
    bool first;
    bool last;
};

constexpr Expect OK_FIRST{true, true, false};
constexpr Expect OK_MIDDLE{true, false, false};
constexpr Expect OK_LAST{true, false, true};
constexpr Expect OK_WHOLE{true, true, true};
constexpr Expect REFUSED{false, false, false};

struct Row {
    const char* what;
    std::vector<Event> events;
    std::vector<Expect> expected;
};

// Each chunk is valid only where it continues the frame in progress (same header and length,
// starting where the previous chunk ended, ending within the frame) or, between frames, where it
// starts one at offset 0. Every refused row's last event would be written past or outside its
// frame's destination, or into the wrong frame's.
TEST(WsFrameChunks, AChunkIsValidOnlyWhereItContinuesItsFrame) {
    const Row rows[] = {
        {"Control: a frame in three chunks",
         {{BINARY_FIN, 3000, 0, 1024},
          {BINARY_FIN, 3000, 1024, 1024},
          {BINARY_FIN, 3000, 2048, 952}},
         {OK_FIRST, OK_MIDDLE, OK_LAST}},
        {"Control: a frame in one chunk, then the next frame",
         {{BINARY_FIN, 100, 0, 100}, {TEXT_FIN, 50, 0, 50}},
         {OK_WHOLE, OK_WHOLE}},
        {"Control: a zero-length chunk at the expected offset moves nothing",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 1500, 1000, 0}, {BINARY_FIN, 1500, 1000, 500}},
         {OK_FIRST, OK_MIDDLE, OK_LAST}},
        {"Control: a zero-length first chunk does not let a second chunk at 0 restart the frame",
         {{BINARY_FIN, 1500, 0, 0}, {BINARY_FIN, 1500, 0, 1500}},
         {OK_FIRST, OK_LAST}},
        {"Control: an empty frame is complete with its only chunk",
         {{BINARY_FIN, 0, 0, 0}},
         {OK_WHOLE}},
        {"a gap: the next chunk starts past the previous one's end",
         {{BINARY_FIN, 3000, 0, 1024}, {BINARY_FIN, 3000, 1100, 100}},
         {OK_FIRST, REFUSED}},
        {"the offset goes backwards",
         {{BINARY_FIN, 3000, 0, 1024},
          {BINARY_FIN, 3000, 1024, 1024},
          {BINARY_FIN, 3000, 1000, 100}},
         {OK_FIRST, OK_MIDDLE, REFUSED}},
        {"offset 0 mid-frame does not restart into a destination of another size",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 65536, 0, 1024}},
         {OK_FIRST, REFUSED}},
        {"offset 0 mid-frame with the frame's own length is still refused",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 1500, 0, 1000}},
         {OK_FIRST, REFUSED}},
        {"the frame's length changes mid-frame, with a chunk that fits either",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 4000, 1000, 100}},
         {OK_FIRST, REFUSED}},
        {"the frame's header changes mid-frame",
         {{BINARY_FIN, 1500, 0, 1000}, {TEXT_FIN, 1500, 1000, 500}},
         {OK_FIRST, REFUSED}},
        {"a chunk runs past the frame's end",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 1500, 1000, 501}},
         {OK_FIRST, REFUSED}},
        {"a first chunk longer than its frame", {{BINARY_FIN, 1500, 0, 1501}}, {REFUSED}},
        {"offset + length wraps around to inside the frame",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 1500, 1000, MAX_SIZE - 500}},
         {OK_FIRST, REFUSED}},
        {"a negative offset, as a huge size_t",
         {{BINARY_FIN, 1500, 0, 1000}, {BINARY_FIN, 1500, MAX_SIZE, 1}},
         {OK_FIRST, REFUSED}},
        {"a nonzero offset with no frame in progress", {{BINARY_FIN, 1500, 1000, 100}}, {REFUSED}},
        {"a nonzero offset after a frame completed",
         {{BINARY_FIN, 100, 0, 100}, {BINARY_FIN, 1500, 100, 100}},
         {OK_WHOLE, REFUSED}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        ASSERT_EQ(row.events.size(), row.expected.size());
        WsFrameChunks chunks;
        for (size_t i = 0; i < row.events.size(); ++i) {
            SCOPED_TRACE(i);
            const Event& e = row.events[i];
            const WsFrameChunks::Chunk got =
                chunks.accept(e.header, e.frame_len, e.offset, e.chunk_len);
            EXPECT_EQ(got.valid, row.expected[i].valid);
            EXPECT_EQ(got.first, row.expected[i].first);
            EXPECT_EQ(got.last, row.expected[i].last);
        }
    }
}

// The WhiteHats audit's sequence (December 2026, section 4.2, finding #1): esp_websocket_client
// keeps its payload_offset after the transport abandons a frame on a read timeout, so the next
// frame's chunks report that stale offset against their own length. Replayed through a receiver
// that sizes its destination from the first chunk and writes each valid chunk at its offset, as
// SendspinClientConnection::handle_data() does, the 1024-byte chunk at offset 1000 that overflowed
// the 1500-byte fallback buffer is refused before anything is written, and the frame in progress
// still says what it expected.
TEST(WsFrameChunks, TheAuditsStaleOffsetSequenceIsRefusedBeforeAnyWrite) {
    const Event events[] = {
        {BINARY_FIN, 1500, 0, 1000},
        {BINARY_FIN, 1500, 1000, 0},
        {BINARY_FIN, 65536, 1000, 1024},
        {BINARY_FIN, 65536, 2024, 1024},
    };
    const std::vector<uint8_t> payload(1024, 0xA5);
    WsFrameChunks chunks;
    std::unique_ptr<uint8_t[]> dest;
    size_t dest_len = 0;
    size_t written = 0;
    size_t refused_at = MAX_SIZE;
    for (size_t i = 0; i < std::size(events); ++i) {
        const Event& e = events[i];
        const WsFrameChunks::Chunk got =
            chunks.accept(e.header, e.frame_len, e.offset, e.chunk_len);
        if (!got.valid) {
            refused_at = i;
            break;
        }
        if (got.first) {
            dest = std::make_unique<uint8_t[]>(e.frame_len);
            dest_len = e.frame_len;
        }
        // Heap-allocated to its exact length, so ASan reports a write past it
        std::memcpy(dest.get() + e.offset, payload.data(), e.chunk_len);
        written += e.chunk_len;
    }
    EXPECT_EQ(refused_at, 2U);
    EXPECT_EQ(dest_len, 1500U);
    EXPECT_EQ(written, 1000U);
    EXPECT_TRUE(chunks.in_frame());
    EXPECT_EQ(chunks.frame_len(), 1500U);
    EXPECT_EQ(chunks.next_offset(), 1000U);
}

// Between frames (once one completes, or after a transport that stopped part-way through one
// resets the tracker with its destination) only offset 0 is expected, and frame_len() and
// next_offset(), which a refused chunk's log reports, say so.
TEST(WsFrameChunks, BetweenFramesOnlyOffsetZeroIsExpected) {
    WsFrameChunks completed;
    ASSERT_TRUE(completed.accept(BINARY_FIN, 1500, 0, 1000).valid);
    ASSERT_TRUE(completed.accept(BINARY_FIN, 1500, 1000, 500).last);
    EXPECT_FALSE(completed.in_frame());
    EXPECT_EQ(completed.frame_len(), 0U);
    EXPECT_EQ(completed.next_offset(), 0U);

    WsFrameChunks stopped;
    ASSERT_TRUE(stopped.accept(BINARY_FIN, 1500, 0, 1000).valid);
    ASSERT_TRUE(stopped.in_frame());
    // Control: without the reset, a new frame at offset 0 is refused mid-frame
    WsFrameChunks without_reset = stopped;
    EXPECT_FALSE(without_reset.accept(TEXT_FIN, 80, 0, 80).valid);

    stopped.reset();
    EXPECT_FALSE(stopped.in_frame());
    EXPECT_EQ(stopped.frame_len(), 0U);
    EXPECT_EQ(stopped.next_offset(), 0U);
    const WsFrameChunks::Chunk got = stopped.accept(TEXT_FIN, 80, 0, 80);
    EXPECT_TRUE(got.valid);
    EXPECT_TRUE(got.first);
    EXPECT_TRUE(got.last);
}

}  // namespace
}  // namespace sendspin
