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

/// @file source_role_impl.h
/// @brief Private implementation for the source role (pimpl)

#pragma once

#include "inbox.h"
#include "protocol_messages.h"
#include "sendspin/source_role.h"
#include "source_task.h"
#include "teardown_tracker.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace sendspin {

class ProtocolTask;
class SendspinArenaAllocator;
class SendspinClient;
class SendspinConnection;
class SendspinPersistenceProvider;
struct ClientHelloMessage;
struct ClientStateMessage;
struct ServerSourceCommandObject;

/// @brief Stream lifecycle events the protocol task queues for the main loop
enum class SourceStreamEventType : uint8_t {
    STREAMING_STARTED,  // client-stream/start was sent; write_audio() accepts audio
    STREAMING_STOPPED,  // The stream closed; write_audio() rejects audio
};

/**
 * @brief Private implementation of the source role
 *
 * The protocol-task half runs the input stream's lifecycle (roles/source/v1.md "Source command
 * semantics"; docs/internals.md "Source Stream Start and End"); SourceTask carries the data path.
 */
struct SourceRole::Impl : RoleTeardown {
    Impl(SourceRoleConfig config, SendspinClient* client);
    ~Impl();

    /// @brief Whether a config is a usable capture format, logging every rejection at ERROR.
    static bool validate_config(const SourceRoleConfig& config);

    // ========================================
    // Internal integration methods (called by SendspinClient)
    // ========================================

    /// @param arena The client's JSON arena, which the protocol-task half builds its stream
    ///        messages in.
    void attach(Inbox& inbox, SendspinArenaAllocator& arena);
    /// @brief Starts the source task and, when `persistence` differs from the previous start's,
    /// loads the stored input name, unless the config is invalid, which leaves the role inert.
    /// Main loop, from SendspinClient::start(), before the protocol task starts.
    /// @param persistence The client's provider at this start, or nullptr.
    bool start(SendspinPersistenceProvider* persistence, ProtocolTask* protocol_task);
    /// @brief Joins the source task; no-op if it is not running. Main loop.
    void stop() const;
    void build_hello_fields(ClientHelloMessage& msg) const;
    /// @brief The client/state source object. Main loop, from build_client_state().
    void build_state_fields(ClientStateMessage& msg) const;

    // The protocol-task half. Protocol task; cleanup() also runs on the main loop in
    // SendspinClient::stop() once that task is joined.

    /// @brief A server/command source object from `conn`, which owns the role
    /// (roles/source/v1.md "Source command semantics")
    /// @param may_start Whether the adopted client/state snapshot reports the client available
    /// and `conn` declares 'playback'; a start is ignored otherwise.
    void handle_server_command(const ServerSourceCommandObject& command, SendspinConnection& conn,
                               bool may_start);
    /// @brief Hands the main loop a server's set_name the client takes (roles/source/v1.md "Input
    /// name"). Does not start or stop the input stream.
    void handle_set_name(std::string_view name);
    /// @brief Clears any pending authorization and closes the open stream, sending
    /// client-stream/end on `conn` when the stream is open there, or owing it to the next
    /// activation inside a quiet window.
    /// @param conn The connection that owns or owned the role, or nullptr.
    void end_stream(SendspinConnection* conn);
    /// @brief A server/activate was applied on `conn`: sends the client-stream/end a close inside
    /// its quiet window owed.
    void on_activation_applied(SendspinConnection& conn);
    /// @brief Once per protocol tick: opens a stream authorized on `owner` once it may open, then
    /// sends the chunks the source task completed, at most OUTBOUND_RING_ITEM_COUNT per tick.
    /// @param owner The admitted connection that owns the role, or nullptr.
    void send_chunks(SendspinConnection* owner);
    /// @brief Closes the gate without a message, clears the authorization and queues
    /// SOURCE_CLEARED stamped with the new teardown generation. Recalls nothing: the source holds
    /// no inbound ring item.
    void cleanup();

    // The main-loop half.

    /// @brief Fires the listener callback for a current stream event, keeping started and stopped
    /// paired 1:1 through streaming_active, and holds high-performance networking while the
    /// stream is open. Main loop.
    void handle_stream_ring_event(SourceStreamEventType event);
    /// @brief The main-loop teardown half: the STREAMING_STOPPED a teardown owes the listener, when
    /// a stream was open. Main loop only, through catch_up_teardown().
    void complete_teardown();
    /// @brief Whether a server's set_name waits in name_slot
    bool needs_drain(uint32_t pending_bits) const {
        return (pending_bits & INBOX_TOPIC_SOURCE_NAME) != 0;
    }
    /// @brief Applies a server's set_name from name_slot. Main loop.
    void drain_events();
    /// @brief Stores a name a server set since the last drain, published nowhere and reported to
    /// no listener. Client destructor, once the protocol task is joined.
    void store_pending_name();

    // ========================================
    // Consumer-facing method implementations
    // ========================================

    bool write_audio(const uint8_t* data, size_t len, int64_t capture_time_us) const;
    void set_signal(SourceSignal new_signal);
    bool update_name(std::string_view new_name);

    // ========================================
    // Helpers
    // ========================================

    /// @brief Acts on an opening authorized on `conn` once `conn` is time-synced (chunks are
    /// stamped through its filter) and outside a quiet window: sends client-stream/start and
    /// opens the gate, or declines it when choose_codec() finds no format.
    void try_open(SendspinConnection& conn);
    /// @brief The codec of a stream opened on `conn`: the configured one when the server lists it
    /// (roles/source/v1.md "server/hello source@v1 support object"), otherwise flac for an OPUS
    /// role, and pcm for a FLAC role or when flac is not listed either. After an unsupported_format
    /// stop on `conn`, only a baseline format: flac in place of opus, and nullopt (decline) when
    /// the capture format is outside the baseline set.
    std::optional<SendspinCodecFormat> choose_codec(const SendspinConnection& conn) const;
    /// @brief Closes the gate on the current generation
    void close_gate();
    /// @brief Queues a stream lifecycle event stamped with the current teardown generation
    void enqueue_stream_event(SourceStreamEventType event) const;
    /// @brief Sends client-stream/end on `conn`
    void send_stream_end(SendspinConnection& conn) const;
    /// @brief Loads the stored input name while it is adjustable, or gives a provider that holds
    /// none the input's name. Main loop, start(), when its persistence provider differs from the
    /// previous start()'s (name_loaded_from).
    void load_name();
    /// @brief Writes the input name through the persistence provider while it is adjustable.
    /// Main loop only.
    void persist_name() const;
    /// @brief persist_name(), unless the stored name is already that one. Main loop, start().
    void store_name_if_changed() const;
    /// @brief Makes `new_name` the input's name when it differs, persisted while adjustable. Main
    /// loop, or the client destructor.
    /// @return Whether the name changed.
    bool adopt_name(const FriendlyName& new_name);
    /// @brief adopt_name(), then, for a change, published and reported to the listener when a
    /// server set it. Main loop.
    void apply_name(const FriendlyName& new_name, bool from_server);

    // ========================================
    // Fields
    // ========================================

    // Struct fields
    SourceRoleConfig config;
    /// Last set_signal() value, reported in every client/state; ABSENT until one is set.
    /// Main loop only.
    SourceSignal signal{SourceSignal::ABSENT};
    /// The input's name, empty for none, which name() views. Main loop only.
    FriendlyName name;
    /// The name of a server's set_name, written by the protocol task, latest-wins.
    InboxSlot<FriendlyName> name_slot;

    // Pointer fields
    SendspinClient* client;
    Inbox* inbox{nullptr};
    SendspinArenaAllocator* json_arena{nullptr};
    SourceRoleListener* listener{nullptr};
    /// The client's provider at the latest start(), or nullptr. Main loop only.
    SendspinPersistenceProvider* persistence{nullptr};
    /// The provider the input name was last loaded from; nullopt before the first start(). Main
    /// loop only.
    std::optional<SendspinPersistenceProvider*> name_loaded_from;
    /// Whether update_name() was called while the client was stopped: that name is written nowhere
    /// until the next start(), which keeps it over the stored one and stores it. Main loop only.
    bool name_set_while_stopped{false};
    std::unique_ptr<SourceTask> task;

    // 32-bit fields
    /// Instance id of the connection a pending authorization is for; 0 for none. Protocol task,
    /// like the next three.
    uint32_t authorized_connection_id{0};
    /// Instance id of the connection the open stream belongs to; 0 while closed.
    uint32_t open_connection_id{0};
    /// Instance id of the connection a close inside its quiet window owes client-stream/end; 0
    /// for none.
    uint32_t owed_end_connection_id{0};
    /// Instance id of the connection whose server sent an unsupported_format stop, on which
    /// streams announce only a baseline format (choose_codec()); 0 for none. Kept across role
    /// teardowns: it describes that connection's server.
    uint32_t baseline_connection_id{0};
    /// write_audio()'s gate: SOURCE_GATE_OPEN while a stream is open, and the stream generation
    /// below it. Written by the protocol task (or the main loop in stop() once it is joined) with
    /// release; read with acquire by the capture thread and the source task, and by the protocol
    /// task's chunk sends.
    std::atomic<uint32_t> stream_gate{0};

    // 8-bit fields
    /// The codec of the stream the gate's generation names. Written before the gate opens it,
    /// read by the source task once the gate admitted that generation.
    std::atomic<SendspinCodecFormat> stream_codec{SendspinCodecFormat::PCM};
    /// Set once in the constructor; an invalid config leaves the role inert.
    const bool config_valid;
    /// Keeps the listener's started/stopped callbacks, and the high-performance hold, paired 1:1.
    /// Main loop only.
    bool streaming_active{false};
    /// Whether a start refused because the role is not running was logged. Protocol task only.
    bool not_running_warned{false};
};

}  // namespace sendspin
