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

/// @file ws_server.h
/// @brief ESP-IDF WebSocket server listener that accepts incoming Sendspin server connections

#pragma once

#include "inline_vector.h"
#include "platform/memory.h"
#include "sendspin/config.h"
#include "server_connection.h"
#include <esp_err.h>
#include <esp_http_server.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace sendspin {

/// @brief An accepted httpd session whose WebSocket upgrade has not yet been observed.
///
/// The session slot (SendspinWsServer::sessions_) remains the authoritative owner of the
/// connection; this entry's shared_ptr is dropped when the session is delivered, closed, or reaped.
struct PendingUpgrade {
    std::shared_ptr<SendspinServerConnection> conn;  ///< Parallel refcount to the session slot
    int64_t accept_time_us{0};                       ///< Accept stamp for the upgrade deadline
    int sockfd{-1};                                  ///< httpd socket fd, the lookup key
};

/**
 * @brief WebSocket server listener for Sendspin
 *
 * Manages the ESP-IDF httpd that listens for incoming WebSocket connections. The authoritative
 * owner of each accepted SendspinServerConnection is the httpd session: open_callback() pins a
 * shared_ptr in a session slot (sessions_) set via httpd_sess_set_ctx, whose free_fn resets it,
 * and the handlers look it back up with httpd_sess_get_ctx. The protocol task holds the same
 * shared_ptr as a secondary observer.
 *
 * Delivery contract: a connection reaches the NewConnectionCallback only once its WebSocket
 * upgrade has been observed in the HTTP_GET branch of websocket_handler, which refuses a GET
 * httpd has not upgraded, so the rest of the library never sees a socket that might not speak
 * WebSocket; until then it waits in the pending table. IDF >= 5.5.5 / 6.0.1 reaches that branch
 * for the upgrade GET through ws_post_handshake_cb instead of native GET dispatch; the
 * component's Kconfig selects CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT wherever it exists. An
 * upgrade request carrying an Origin header is refused before the handshake
 * (check_upgrade_origin()). tick(), on the protocol task, reaps sessions still undelivered after
 * WS_UPGRADE_TIMEOUT_US, since httpd has no handshake timeout of its own and max_open_sockets is
 * small; a new pending session wakes the task (set_wake_callback()) so the deadline tick()
 * reports covers it.
 */
class SendspinWsServer {
public:
    SendspinWsServer() = default;
    ~SendspinWsServer();

    /// @brief Most httpd sessions open at once: the cap start() puts on max_open_sockets, and the
    /// size of the session slots and the pending table. httpd's default max_open_sockets, the
    /// most its default CONFIG_LWIP_MAX_SOCKETS of 10 allows beside its 3 internal sockets.
    static constexpr uint8_t MAX_SESSIONS = 7;

    /// @brief Callback type for notifying the client of new connections, on the httpd task
    ///
    /// The client receives a shared_ptr; the connection is also pinned to the httpd session via
    /// httpd_sess_set_ctx, which acts as the authoritative owner for the connection's lifetime.
    /// Returns false when the client refused the connection: the server then closes the session,
    /// and the session keeps owning the connection until its close path frees it, so a refusal
    /// never destroys the connection inside the callback.
    using NewConnectionCallback =
        std::function<bool(const std::shared_ptr<SendspinServerConnection>&)>;

    /// @brief Callback that wakes the protocol task, run on the httpd task when a session starts
    /// waiting for its upgrade
    using WakeCallback = std::function<void()>;

    /// @brief Starts the HTTP server and begins listening for WebSocket connections
    /// @param task_stack_in_psram Whether to allocate the HTTP server task stack in PSRAM.
    /// @param task_priority Priority for the HTTP server task.
    /// @param task_stack_size HTTP server task stack size in bytes. Clamped up to
    ///        SendspinClientConfig::DEFAULT_HTTPD_STACK_SIZE if lower.
    /// @return true if server started successfully, false otherwise.
    bool start(bool task_stack_in_psram, unsigned task_priority, size_t task_stack_size);

    /// @brief Stops the HTTP server
    void stop();

    /// @brief Closes sessions still undelivered after WS_UPGRADE_TIMEOUT_US (raw TCP probes that
    /// never speak WebSocket; httpd has no handshake timeout of its own). Protocol task, from
    /// ConnectionManager::tick().
    /// @return Milliseconds until the oldest pending session's deadline, or UINT32_MAX when none
    ///         is pending.
    uint32_t tick();

    /// @brief Configures the maximum number of simultaneous connections
    /// The default supports handoff plus graceful rejection: one established connection, the
    /// manager's nursery, and one spare socket so a surplus peer can receive a goodbye (see
    /// ConnectionManager::NURSERY_CAPACITY's socket-budget invariant).
    /// @param max_connections Maximum number of open sockets, 1 to MAX_SESSIONS; start() clamps a
    ///        larger one.
    void set_max_connections(uint8_t max_connections) {
        this->max_connections_ = max_connections;
    }

    /// @brief Sets the TCP port the WebSocket server listens on
    void set_port(uint16_t port) {
        this->server_port_ = port;
    }

    /// @brief Sets the size of the buffer a dropped frame is read into (discard_buffer()): the
    /// longest message a conforming server sends a live connection,
    /// max(InboundRing::largest_message_bytes(), InboundGate::PRE_ADMISSION_MESSAGE_BYTES). Every
    /// message an admitted connection routes through its fallback buffer is longer than the ring
    /// takes and so than this. Call before start(); a frame longer than it is closed rather than
    /// drained (SendspinServerConnection::discard_frame_payload()).
    void set_discard_capacity(size_t bytes) {
        this->discard_capacity_ = bytes;
        // A buffer a previous run left (stop() keeps it when httpd_stop() failed) may be shorter.
        this->discard_buf_.reset();
    }

    /// @brief The size set_discard_capacity() set
    size_t discard_capacity() const {
        return this->discard_capacity_;
    }

    /// @brief Overrides the ESP-IDF httpd control port
    /// Defaults to 0 (uses ESP_HTTPD_DEF_CTRL_PORT + 1 to avoid conflict with web_server).
    void set_ctrl_port(uint16_t ctrl_port) {
        this->ctrl_port_ = ctrl_port;
    }

    /// @brief Sets the callback to invoke when a new connection is accepted
    void set_new_connection_callback(NewConnectionCallback&& callback) {
        this->new_connection_callback_ = std::move(callback);
    }

    /// @brief Sets the callback run when a session starts waiting for its upgrade, so the
    /// protocol task's next tick() covers its deadline
    void set_wake_callback(WakeCallback&& callback) {
        this->wake_callback_ = std::move(callback);
    }

    /// @brief Whether the server is currently running
    bool is_started() const {
        return this->server_ != nullptr;
    }

    /// @brief Scratch space of discard_capacity() bytes a dropped frame's payload is read into
    /// (SendspinServerConnection::discard_frame_payload()). httpd hands a frame's payload over
    /// only whole: httpd_ws_recv_frame() needs max_len >= the frame length (httpd_ws.c), so a
    /// dropped frame still needs a buffer of its size. Allocated on the first drop, PSRAM
    /// preferred, and kept until stop(): the buffer serves every session, and the frames it
    /// drains (a detached connection's, sent while it is torn down) recur with every release, so
    /// freeing and re-allocating it would churn a block of up to 64 KB through the heap. httpd task
    /// only: every session shares that one task, so one buffer serves them all.
    /// @return nullptr when it cannot be allocated.
    uint8_t* discard_buffer();

protected:
    /// @brief Callback invoked when a new client opens a connection; creates a
    /// SendspinServerConnection in a free session slot and adds it to the pending table.
    /// @return ESP_FAIL, which makes httpd close the session, when no callback is set, no slot is
    ///         free or the connection cannot be allocated.
    static esp_err_t open_callback(httpd_handle_t handle, int sockfd);

    /// @brief httpd's free_fn for a session context: resets the session slot, freeing it
    static void release_session_slot(void* slot);

    /// @brief Callback invoked when a client closes a connection: marks the connection closed and
    /// tells it its transport closed (SendspinConnection::notify_transport_closed())
    static void close_callback(httpd_handle_t handle, int sockfd);

    /// @brief httpd's ws_pre_handshake_cb: refuses an upgrade request that carries an Origin
    /// header with a 403, so its session closes without upgrading and is never delivered
    /// (connection.md "Server Initiated Connections").
    static esp_err_t check_upgrade_origin(httpd_req_t* req);

    /// @brief WebSocket message handler registered with httpd. Doubles as the
    /// ws_post_handshake_cb on IDF versions that provide it: httpd then invokes it with the
    /// upgrade GET request, restoring the pre-6.0.1 dispatch so the upgrade GET is the single
    /// handshake-time upgrade signal on every version.
    static esp_err_t websocket_handler(httpd_req_t* req);

    /// @brief Pops the pending entry for @p sockfd and delivers its connection, marked
    /// WS-upgraded, to the new-connection callback. No-op if the session was already closed or
    /// reaped; the pending-table pop resolves a delivery racing the tick() reap exactly-once.
    void deliver_upgraded(int sockfd);

    /// @brief Removes the pending entry for @p sockfd and returns its connection, or nullptr
    /// if the session was not pending.
    std::shared_ptr<SendspinServerConnection> pop_pending(int sockfd);

    // Struct fields

    /// @brief Guards pending_, between the httpd task and the protocol task's tick(). A leaf: held
    /// only for table mutation/scan; delivery and closing happen outside it.
    std::mutex pending_mutex_;

    /// @brief Accepted sessions whose WebSocket upgrade has not yet been observed. Never full at
    /// a push: an entry is pushed after its session's slot is claimed and popped before that slot
    /// is freed (close_callback() runs before the free_fn), so it holds fewer entries than
    /// sessions_ has in use when open_callback() pushes.
    InlineVector<PendingUpgrade, MAX_SESSIONS> pending_;

    /// @brief Session slots, each the session context (httpd_sess_set_ctx) and authoritative
    /// reference of one open session's connection; a null entry is free.
    ///
    /// httpd task only: open_callback() fills a free entry, close_callback() and
    /// websocket_handler() reach their own through httpd_sess_get_ctx(), and httpd runs the
    /// free_fn (release_session_slot()) as it deletes the session, after its close_fn and outside
    /// any handler for it, then clears the session's context. So an entry is free only once
    /// nothing can reach it; queued send workers hold a weak_ptr, never the slot. httpd frees the
    /// entry before it marks its session free, so with max_open_sockets <= MAX_SESSIONS a new
    /// session always finds one.
    std::array<std::shared_ptr<SendspinServerConnection>, MAX_SESSIONS> sessions_{};

    NewConnectionCallback new_connection_callback_;

    WakeCallback wake_callback_;

    /// @brief Blocks for every accepted connection's queued sends. A member so it outlives each
    /// queued send (the destructor stops the server first); it adds
    /// SEND_BLOCK_SIZE * SEND_BLOCK_COUNT + LENT_BLOCK_SIZE * LENT_BLOCK_COUNT bytes to the server
    /// object.
    SendBlockPools send_pools_;

    /// @brief See discard_buffer(). httpd task only; released by stop() once httpd has stopped.
    PlatformBuffer discard_buf_;

    // Pointer fields

    httpd_handle_t server_{nullptr};

    // Numeric fields

    uint8_t max_connections_{SendspinClientConfig::DEFAULT_SERVER_MAX_CONNECTIONS};

    uint16_t server_port_{SendspinClientConfig::DEFAULT_SERVER_PORT};

    /// @brief httpd control port override (0 = use ESP_HTTPD_DEF_CTRL_PORT + 1)
    uint16_t ctrl_port_{0};

    /// @brief See set_discard_capacity(). Written before start() by the protocol task, or by the
    /// main loop when ConnectionManager::start() starts the server at once; read by the httpd
    /// task, which start() creates after it.
    size_t discard_capacity_{INBOUND_MAX_MESSAGE_BYTES};
};

}  // namespace sendspin
