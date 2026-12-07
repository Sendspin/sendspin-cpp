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

/// @file time_burst.h
/// @brief Burst-based time synchronization coordinator that selects the best RTT sample per burst
/// for Kalman filter input

#pragma once

#include "sendspin/config.h"

#include <cstdint>
#include <limits>

namespace sendspin {

class SendspinConnection;

/// @brief One server/time reply, measured on the protocol task and handed to its connection's
/// time burst
struct TimeResponse {
    int64_t offset{0};     ///< Server clock minus client clock (microseconds).
    int64_t max_error{0};  ///< Half the round-trip delay (microseconds).
    int64_t timestamp{0};  ///< When the reply arrived, on the client clock (microseconds).
    /// The client_transmitted the reply echoed, identifying the client/time it answers.
    int64_t client_transmitted{0};
};

/// @brief Result of a single SendspinTimeBurst::loop() call
struct TimeBurstResult {
    bool sent;  ///< A time message was sent this call.
    /// A valid burst completed since the last call; the Kalman filter was updated if it got a
    /// measurement. A burst that is not valid ends without one.
    bool burst_completed;
};

/**
 * @brief Burst-based time synchronization coordinator for a single connection
 *
 * Sends a rapid burst of time messages over a WebSocket connection, tracks each RTT
 * measurement, and feeds only the best sample (lowest round-trip delay) of a valid burst to the
 * connection's Kalman filter.
 *
 * messaging.md "Clock Synchronization" bounds the burst size and the spacing, and defines a valid
 * burst: every message answered, with none timing out. A burst opens one interval after the last
 * one opened. Each message waits for its reply at most interval / (burst size + 1); once late
 * ticks have eaten into the time left before the next burst, at most an equal share of that among
 * it and the messages after it, so the waits shorten rather than the burst. A message that gets no
 * reply in time, or that the connection does not send, ends the burst there, and so does the next
 * burst falling due; such a burst feeds the filter nothing. The next burst then opens after the
 * retry delay, if that is sooner than its schedule: the per-message wait after the first such
 * burst, doubled after each further one in a row up to the interval, and the per-message wait
 * again once a burst is valid. A lost reply so delays the next measurement by its own wait plus
 * one retry delay, not an interval, while a server that never answers is retried sooner at first
 * and then settles at the schedule's pace.
 *
 * Each SendspinConnection owns one, beside its time filter, and drives it on the protocol task:
 * 1. Call loop() on each tick while the connection is admitted and operational, and wake again
 *    after ms_until_due(); starts_burst() says when the next loop() opens a burst, which the
 *    caller may hold back until the platform is ready for it
 * 2. Call on_time_response() when a SERVER_TIME response arrives for that connection
 * 3. Call reset() when the connection is dropped
 * 4. Check TimeBurstResult::burst_completed to know when to act on updated time estimates
 *
 * @code
 * SendspinTimeBurst burst;
 * burst.reset();
 *
 * // On the protocol task's tick:
 * const int64_t now_ms = platform_time_us() / US_PER_MS;
 * TimeBurstResult result = burst.loop(conn, now_ms, burst.starts_burst(now_ms), false);
 * if (result.burst_completed && conn->is_time_synced()) {
 *     int64_t server_now = conn->time_filter().compute_server_time(platform_time_us());
 * }
 *
 * // When a SERVER_TIME response arrives:
 * burst.on_time_response(conn, response);
 * @endcode
 */
class SendspinTimeBurst {
public:
    // ========================================
    // Public API
    // ========================================

    /// @brief Drive the burst state machine. Protocol task only.
    /// @param conn The connection that owns this burst, to send time messages on; connected and
    ///        operational (ConnectionManager::run_time_sync() gates it; loop() does not recheck).
    /// @param now_ms platform_time_us() / US_PER_MS, read once by the caller for this call and
    ///        its starts_burst().
    /// @param may_open_burst Whether a burst that is due may be opened (its first time message
    ///        sent) by this call. A burst already open runs on regardless.
    /// @param inbound_backlog Whether received messages are still unread (the protocol task's
    ///        receive pass left some in the ring or a fallback buffer). The message awaiting a
    ///        reply is not given up on while they are, as its reply may be among them; the next
    ///        burst's start still ends the burst.
    /// @return Result indicating whether a message was sent and/or a burst completed.
    TimeBurstResult loop(SendspinConnection* conn, int64_t now_ms, bool may_open_burst,
                         bool inbound_backlog);

    /// @brief Called when a SERVER_TIME response arrives; ignored unless it answers the time
    /// message still pending
    /// @param conn The connection that received the response.
    /// @param response The measurement and the echo identifying the message it answers.
    /// @return true if this completed the burst, which is then valid (the Kalman filter updated if
    ///         the burst got a measurement).
    bool on_time_response(SendspinConnection* conn, const TimeResponse& response);

    /// @brief Whether the next loop() opens a new burst, which sends its first time frame: none is
    /// running, or the one running is due to end, and the interval since the last opened, or the
    /// retry delay after a burst that was not valid, has elapsed
    /// @param now_ms platform_time_us() / US_PER_MS, the value the caller passes loop().
    [[nodiscard]] bool starts_burst(int64_t now_ms) const {
        return now_ms >= this->next_burst_due_time_;
    }

    /// @brief Whether a burst is open: its messages are not all sent and answered, and it has not
    /// ended early
    [[nodiscard]] bool burst_running() const {
        return this->burst_index_ < this->burst_size_;
    }

    /// @brief Milliseconds until loop() has something to do: the next message of a burst (0),
    /// the end of the wait of the message in flight, or the next burst's start
    /// @param now_ms platform_time_us() / US_PER_MS, as loop() reads it.
    /// @return 0 when loop() is due now.
    [[nodiscard]] uint32_t ms_until_due(int64_t now_ms) const;

    // ========================================
    // Lifecycle
    // ========================================

    /// @brief Configures burst parameters and resets the burst. Call before the first loop()
    /// invocation. Defaults match the library's built-in values if configure() is never called.
    /// @param burst_size Number of time messages per burst.
    /// @param burst_interval_ms Milliseconds from one burst's start to the next's; at least
    ///        burst_size + 1, so a message of a burst on time waits at least 1 ms.
    void configure(uint8_t burst_size, int64_t burst_interval_ms);

    /// @brief Reset state (call on connection loss/change); the next burst is due at once
    void reset();

protected:
    // ========================================
    // Internal helpers
    // ========================================

    /// @brief The interval's share each message waits for its reply when the burst is on time
    [[nodiscard]] int64_t message_wait_ms() const {
        return this->burst_interval_ms_ / (this->burst_size_ + 1);
    }

    /// @brief Ends a valid burst, feeding its best measurement, if it has one, to the time filter
    /// @param conn The connection that owns this burst.
    void complete_burst(SendspinConnection* conn);

    /// @brief Ends a burst that is not valid, feeding the time filter nothing, retiring the
    /// message awaiting a reply on the connection, and bringing the next burst forward to the
    /// retry delay (see the class comment)
    /// @param conn The connection that owns this burst.
    /// @param now_ms The clock reading loop() was called with.
    void abandon_burst(SendspinConnection* conn, int64_t now_ms);

    // 64-bit fields
    int64_t best_max_error_{std::numeric_limits<int64_t>::max()};
    int64_t best_offset_{0};
    int64_t best_timestamp_{0};
    // When loop() gives up on the message awaiting a reply (see the class comment)
    int64_t current_message_deadline_{0};
    // When the next burst opens: one interval after the last opened or, if sooner, the retry delay
    // after a burst that was not valid; 0 (due at once on any clock reading) after reset()
    int64_t next_burst_due_time_{0};
    int64_t burst_interval_ms_{SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS};
    // How soon the next burst opens after one that is not valid (see the class comment)
    int64_t retry_delay_ms_{SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS /
                            (SendspinClientConfig::DEFAULT_BURST_SIZE + 1)};
    // client_transmitted of the time message awaiting a reply, 0 when none is (see
    // on_time_response())
    int64_t pending_embedded_{0};

    // 8-bit fields
    uint8_t burst_size_{SendspinClientConfig::DEFAULT_BURST_SIZE};
    // Messages of the open burst answered; burst_size_ when none is open
    uint8_t burst_index_{SendspinClientConfig::DEFAULT_BURST_SIZE};
    // Flag set by on_time_response() when burst completes, consumed by loop()
    bool pending_burst_completed_{false};
};

}  // namespace sendspin
