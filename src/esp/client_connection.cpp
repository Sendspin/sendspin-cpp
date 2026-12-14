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

#include "client_connection.h"

#include "platform/logging.h"
#include "platform/time.h"
#include "platform/types.h"
#include "protocol_messages.h"
#include "sendspin/types.h"
#include "yield_window.h"
#include <esp_err.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include <cstring>
#include <limits>
#include <utility>

namespace sendspin {

static const char* const TAG = "sendspin.client_connection";
// The component's Kconfig selects ESP_WS_CLIENT_SEPARATE_TX_LOCK, so this timeout is spent only
// on other sends, not on the lock the client task holds while handle_data() waits for inbound
// ring space. The exception is a failed write: esp_websocket_client then takes that lock with no
// timeout to abort the connection, so the send waits out the handler's park (bounded by its
// yield-window sleep, at most YIELD_WINDOW_LENGTH_US + YIELD_MAX_UNIT_US plus up to a tick, its
// inbound waits, InboundGate::WRITABLE_WAIT_MS and INBOUND_ACQUIRE_TIMEOUT_MS, plus the rest of
// the frame) rather than deadlocking.
static constexpr uint32_t WEBSOCKET_SEND_TIMEOUT_MS = 10U;

// WebSocket frame opcodes (RFC 6455)
static constexpr uint8_t WS_OP_CONTINUATION = 0x00U;
static constexpr uint8_t WS_OP_TEXT = 0x01U;
static constexpr uint8_t WS_OP_BINARY = 0x02U;
static constexpr uint8_t WS_OP_CLOSE = 0x08U;
static constexpr uint8_t WS_OP_PING = 0x09U;
static constexpr uint8_t WS_OP_PONG = 0x0AU;
// Folded into the opcode for WsFrameChunks, whose header every chunk of a frame repeats
static constexpr uint8_t WS_FIN_BIT = 0x80U;

// ============================================================================
// Constructor / Destructor
// ============================================================================

SendspinClientConnection::SendspinClientConnection(std::string url) : url_(std::move(url)) {}

SendspinClientConnection::~SendspinClientConnection() {
    if (this->client_ != nullptr) {
        esp_websocket_client_stop(this->client_);
        esp_websocket_client_destroy(this->client_);
        this->client_ = nullptr;
    }
    // The stop can end the websocket task between two chunks of a message; the ring item it was
    // receiving into must still be completed.
    this->abandon_inbound_message();
}

void SendspinClientConnection::start() {
    if (this->client_ != nullptr) {
        SS_LOGW(TAG, "Client already started, stopping first");
        esp_websocket_client_stop(this->client_);
        esp_websocket_client_destroy(this->client_);
        this->client_ = nullptr;
    }

    // Configure the websocket client
    esp_websocket_client_config_t config = {};
    config.uri = this->url_.c_str();
    config.disable_auto_reconnect = true;  // A lost connection is not reopened
    // Explicit, so the reaping deadline derived from it (CONNECT_TIMEOUT_MS) is the one in force.
    config.network_timeout_ms = static_cast<int>(NETWORK_TIMEOUT_MS);
    config.task_prio = static_cast<int>(this->task_priority_);
    // Clamp to the documented minimum, the measured stack of this task's deepest call chain (see
    // SendspinClientConfig::DEFAULT_WEBSOCKET_STACK_SIZE).
    size_t task_stack_size = this->task_stack_size_;
    if (task_stack_size < SendspinClientConfig::DEFAULT_WEBSOCKET_STACK_SIZE) {
        SS_LOGW(TAG, "websocket_stack_size %u below minimum %u; clamping",
                static_cast<unsigned>(task_stack_size),
                static_cast<unsigned>(SendspinClientConfig::DEFAULT_WEBSOCKET_STACK_SIZE));
        task_stack_size = SendspinClientConfig::DEFAULT_WEBSOCKET_STACK_SIZE;
    }
    // esp_websocket_client's task_stack field is int; bound the size_t config value so an
    // absurd setting cannot wrap negative instead of just failing task creation.
    if (task_stack_size > static_cast<size_t>(std::numeric_limits<int>::max())) {
        task_stack_size = static_cast<size_t>(std::numeric_limits<int>::max());
    }
    config.task_stack = static_cast<int>(task_stack_size);

    // Create the client
    this->client_ = esp_websocket_client_init(&config);
    if (this->client_ == nullptr) {
        SS_LOGE(TAG, "Failed to initialize websocket client");
        return;
    }

    // Register event handler
    esp_websocket_register_events(this->client_, WEBSOCKET_EVENT_ANY, websocket_event_handler,
                                  this);

    // Start the client
    esp_err_t err = esp_websocket_client_start(this->client_);
    if (err != ESP_OK) {
        SS_LOGE(TAG, "Failed to start websocket client: %s", esp_err_to_name(err));
        esp_websocket_client_destroy(this->client_);
        this->client_ = nullptr;
        return;
    }

    SS_LOGD(TAG, "Client connection starting to %s", this->url_.c_str());
}

// ============================================================================
// SendspinConnection interface implementation
// ============================================================================

void SendspinClientConnection::disconnect(SendspinGoodbyeReason reason) {
    if (!this->is_connected()) {
        return;
    }

    // The send is synchronous (bounded by WEBSOCKET_SEND_TIMEOUT_MS), so the goodbye has been
    // written or has failed before the stop, which runs regardless of the send's result.
    this->send_goodbye_reason(reason);
    if (this->client_ != nullptr) {
        esp_websocket_client_stop(this->client_);
    }
}

void SendspinClientConnection::close_transport_now() {
    // esp_websocket_client_stop() (used by disconnect() above) cannot be called from the
    // websocket task's own event handler (see esp_websocket_client.h's doc comment on
    // esp_websocket_client_stop()): it blocks until that task exits, which deadlocks when called
    // from within the task itself. Stop taking frames without touching the transport; the
    // protocol task reports the loss (the inbound gate is detached by every caller), and the
    // manager drops this connection, whose destructor calls esp_websocket_client_stop() to
    // actually stop it, off the websocket task.
    this->connected_ = false;
}

bool SendspinClientConnection::is_connected() const {
    return this->connected_;
}

SsErr SendspinClientConnection::send_text_message(const char* text, size_t len) {
    if (!this->is_connected()) {
        return SsErr::INVALID_STATE;
    }

    // esp_websocket_client_send_text is synchronous in the current task
    int sent = esp_websocket_client_send_text(this->client_, text, static_cast<int>(len),
                                              pdMS_TO_TICKS(WEBSOCKET_SEND_TIMEOUT_MS));
    if (sent < 0) {
        SS_LOGE(TAG, "Failed to send text message (timeout or error): %d", sent);
        return SsErr::FAIL;
    }

    return SsErr::OK;
}

SsErr SendspinClientConnection::send_binary_message(const uint8_t* data, size_t len) {
    if (!this->is_connected()) {
        return SsErr::INVALID_STATE;
    }

    int sent = esp_websocket_client_send_bin(this->client_, reinterpret_cast<const char*>(data),
                                             static_cast<int>(len),
                                             pdMS_TO_TICKS(WEBSOCKET_SEND_TIMEOUT_MS));
    if (sent < 0) {
        SS_LOGE(TAG, "Failed to send binary message (timeout or error): %d", sent);
        return SsErr::FAIL;
    }

    return SsErr::OK;
}

// ============================================================================
// Private helpers / callbacks
// ============================================================================

void SendspinClientConnection::websocket_event_handler(void* handler_args, esp_event_base_t base,
                                                       int32_t event_id, void* event_data) {
    // Capture receive time immediately for accurate time synchronization
    int64_t receive_time = esp_timer_get_time();

    SendspinClientConnection* conn = static_cast<SendspinClientConnection*>(handler_args);

    switch (event_id) {
        case WEBSOCKET_EVENT_CONNECTED:
            conn->handle_connected();
            break;
        case WEBSOCKET_EVENT_DISCONNECTED:
            conn->handle_disconnected();
            break;
        case WEBSOCKET_EVENT_DATA:
            conn->handle_data(static_cast<esp_websocket_event_data_t*>(event_data), receive_time);
            break;
        case WEBSOCKET_EVENT_ERROR:
            conn->handle_error();
            break;
        case WEBSOCKET_EVENT_FINISH:
            conn->handle_finished();
            break;
        default:
            break;
    }
}

void SendspinClientConnection::handle_connected() {
    SS_LOGD(TAG, "WebSocket connected to %s", this->url_.c_str());
    this->connected_ = true;

    // The protocol task starts the Noise handshake on its next tick. This can run during the
    // destructor's transport join, so it reaches no owner of this connection.
    this->mark_ws_upgraded();
    this->wake_protocol_task();
}

void SendspinClientConnection::handle_disconnected() {
    SS_LOGD(TAG, "WebSocket disconnected from %s", this->url_.c_str());
    this->connected_ = false;
    this->abandon_frame();
    // The protocol task reports the loss once the messages before it are processed.
    this->notify_transport_closed();
}

void SendspinClientConnection::handle_data(const esp_websocket_event_data_t* data,
                                           int64_t receive_time) {
    // connected_ is cleared by close_transport_now() from another thread too, without stopping
    // the transport, so already-buffered frames keep arriving as further DATA events until the
    // manager drops the connection off this task; drop them here, completing a ring item a
    // message was being received into.
    if (!this->connected_) {
        this->abandon_frame();
        return;
    }

    if (data == nullptr) {
        return;
    }

    // Determine frame type: text (0x01), binary (0x02), or continuation (0x00)
    const bool continuation = data->op_code == WS_OP_CONTINUATION;
    if (!continuation && data->op_code != WS_OP_TEXT && data->op_code != WS_OP_BINARY) {
        // Control frames (ping, pong, close): ignored between frames. A frame's payload is
        // contiguous on the wire, so one inside a data frame means the transport abandoned it.
        if (this->frame_chunks_.in_frame()) {
            this->refuse_chunk(data);
        }
        return;
    }
    const bool is_text = data->op_code == WS_OP_TEXT;

    // esp_websocket_client delivers one frame's payload across as many events as its buffer
    // needs, each reporting the chunk's offset in the frame and the frame's length. Neither is
    // trusted: a transport that abandons a frame part-way leaves the client's offset behind, and
    // the next frame's chunks then report it against their own length. Each chunk is checked
    // against the frame its destination was sized for before anything is written, and one that
    // does not fit closes the connection.
    if (data->payload_offset < 0 || data->data_len < 0 || data->payload_len < 0) {
        this->refuse_chunk(data);
        return;
    }
    const auto offset = static_cast<size_t>(data->payload_offset);
    const auto chunk_len = static_cast<size_t>(data->data_len);
    const auto frame_len = static_cast<size_t>(data->payload_len);
    const auto header = static_cast<uint8_t>(data->op_code | (data->fin ? WS_FIN_BIT : 0U));
    const WsFrameChunks::Chunk chunk =
        this->frame_chunks_.accept(header, frame_len, offset, chunk_len);
    if (!chunk.valid) {
        this->refuse_chunk(data);
        return;
    }

    if (!continuation && data->fin) {
        // A single-frame message, the only kind a conforming peer sends: its chunks are copied
        // from the client's buffer straight into the message's destination, a ring item once the
        // connection is admitted. The destination is chosen on the first chunk, from the frame's
        // full length, which frame_chunks_ holds every later chunk to.
        if (chunk.first) {
            // While a burst keeps the socket readable, frame after frame, this task never blocks.
            // Its pause also holds back the server's sends, and with them lwIP's and the Wi-Fi
            // driver's work.
            if (receive_is_back_to_back(this->last_frame_end_us_, receive_time)) {
                this->receive_pacer_.pause(receive_time);
            } else {
                this->receive_pacer_.note_idle();
            }
            const InboundTarget target = this->begin_inbound_message(frame_len, is_text);
            // The unit starts after begin_inbound_message(), which can wait for ring space
            this->receive_pacer_.start_unit(platform_time_us());
            this->chunk_dest_ = target.route == InboundRoute::RECEIVE ? target.data : nullptr;
        }
        // A dropped message's chunks still pass through frame_chunks_, which must see each one
        // to find where the frame ends
        if (this->chunk_dest_ == nullptr) {
            return;
        }
        if (chunk_len > 0) {
            std::memcpy(this->chunk_dest_ + offset, data->data_ptr, chunk_len);
        }
        if (chunk.last) {
            this->chunk_dest_ = nullptr;
            this->end_inbound_message(true, receive_time);
            this->last_frame_end_us_ = platform_time_us();
            this->receive_pacer_.end_unit(this->last_frame_end_us_);
        }
        return;
    }

    // A chunk of a multi-frame message (the rare path; see begin_inbound_fragment()). Each frame's
    // chunks are checked like a single frame's; the fallback buffer is sized from the chunk's own
    // length, the only one this path writes by.
    const bool first = !continuation && chunk.first;
    const bool last = data->fin && chunk.last;
    const InboundTarget target = this->begin_inbound_fragment(chunk_len, first, is_text);
    if (target.route == InboundRoute::RECEIVE) {
        if (chunk_len > 0) {
            std::memcpy(target.data, data->data_ptr, chunk_len);
        }
        this->end_inbound_fragment(chunk_len, last, receive_time);
    } else if (target.route == InboundRoute::DROP) {
        this->end_inbound_fragment(0, last, receive_time);
    }
}

void SendspinClientConnection::refuse_chunk(const esp_websocket_event_data_t* data) {
    if (this->frame_chunks_.in_frame()) {
        SS_LOGE(TAG,
                "WebSocket chunk does not fit its frame (opcode 0x%x, frame %d bytes, offset %d, "
                "%d bytes; expected offset %zu of a %zu-byte frame); closing",
                static_cast<unsigned>(data->op_code), data->payload_len, data->payload_offset,
                data->data_len, this->frame_chunks_.next_offset(), this->frame_chunks_.frame_len());
    } else {
        SS_LOGE(TAG,
                "WebSocket chunk does not start a frame (opcode 0x%x, frame %d bytes, offset %d, "
                "%d bytes); closing",
                static_cast<unsigned>(data->op_code), data->payload_len, data->payload_offset,
                data->data_len);
    }
    this->abandon_frame();
    // Closing stops this handler from taking further chunks (connected_ is cleared), so this logs
    // once per connection.
    this->fail_inbound();
}

void SendspinClientConnection::abandon_frame() {
    this->chunk_dest_ = nullptr;
    this->frame_chunks_.reset();
    this->abandon_inbound_message();
}

void SendspinClientConnection::handle_error() {
    SS_LOGE(TAG, "WebSocket error on connection to %s", this->url_.c_str());
    // Error will typically be followed by a disconnect event
}

void SendspinClientConnection::handle_finished() {
    // Posted on every exit of the websocket task, before it sets its stopped bit, so the
    // connection is still alive here. A stop ends the task with this event alone (only an abort
    // posts DISCONNECTED), and a released connection's reap waits for the close it reports. A
    // repeat after DISCONNECTED is harmless.
    this->connected_ = false;
    this->abandon_frame();
    this->notify_transport_closed();
}

}  // namespace sendspin
