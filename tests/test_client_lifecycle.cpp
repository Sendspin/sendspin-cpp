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

/// SendspinClient start/stop/restart: stop() goodbyes every peer, leaves every role and slot
/// reset and its clear callbacks delivered before stop() returns, a restarted client is live
/// again, and a callback fired from inside stop() sees the stopped client.
///
/// The client is driven on loopback ports like test_connection_lifecycle.cpp: a
/// FakeEncryptedServer plays the Sendspin server over the real Noise transport and the test
/// thread pumps client.loop().

#include "artwork_role_impl.h"  // The display slot and its epochs
#include "color_role_impl.h"       // The applied palette and its slot
#include "connection.h"  // StubConnection stands in for a real connection
#include "connection_manager.h"
#include "controller_role_impl.h"  // The applied controller state and its slot
#include "crypto/constants.h"
#include "crypto/keys.h"
#include "fake_persistence.h"
#include "inbound_ring.h"
#include "inbound_test_helpers.h"
#include "lifecycle_test_fixtures.h"
#include "loopback_connection.h"  // run_loopback_handshake(), a stand-in's Noise session
#include "metadata_role_impl.h"  // The applied metadata state and its slot
#include "platform/time.h"
#include "player_role_impl.h"  // Stream start and the sync task
#include "protocol_messages.h"  // SENDSPIN_BINARY_VISUALIZER_LOUDNESS
#include "protocol_task.h"
#include "server_connection.h"  // A delivered connection, handed over without a socket
#include "sendspin/artwork_role.h"
#include "sendspin/client.h"
#include "sendspin/color_role.h"
#include "sendspin/config.h"
#include "sendspin/controller_role.h"
#include "sendspin/metadata_role.h"
#include "sendspin/player_role.h"
#include "sendspin/visualizer_role.h"
#include "sync_task.h"
#include "test_util.h"
#include "time_burst.h"  // ms_until_due(), staged directly
#include "time_filter.h"
#include "visualizer_role_impl.h"  // Ring state after stop()

#include <ArduinoJson.h>
#include <gtest/gtest.h>
#include <ixwebsocket/IXWebSocket.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// Private access. Many tests play the protocol task on the test thread (protocol_task_ stopped,
// protocol_tick()) so nothing ticks between the steps they inspect, and stage or read connections
// in connection_manager_ (install_admitted(), liveness_timeout_us_ off so a stand-in's silence
// does not close it; nursery_, reaping_, close_admission(), drop_connection()), which no public
// call stages or reports. Tests with no server install the primary clock directly (published_
// under published_mutex_). Roles are driven and read through impl_ (player_'s sync_task;
// visualizer_'s drain_task->inbound and its quota) for what no callback marks.

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

namespace {

// Distinct ports per test so a lingering socket from one scenario cannot bleed into the next,
// and disjoint from every other file's block: test_connection_lifecycle.cpp uses 18941-18985,
// test_encrypted_lifecycle.cpp 18991-19019 and 19041-19046, test_role_deactivation.cpp
// 19031-19051.
constexpr uint16_t RESTART_TEST_PORT = 19061;
constexpr uint16_t NURSERY_GOODBYE_TEST_PORT = 19062;
constexpr uint16_t ESTABLISH_REAP_TEST_PORT = 19109;
constexpr uint16_t STREAM_TEST_PORT = 19063;
constexpr uint16_t CALLBACK_TEST_PORT = 19064;
constexpr uint16_t DESTRUCTOR_TEST_PORT = 19065;
constexpr uint16_t ROLLBACK_TEST_PORT = 19066;
constexpr uint16_t HIGH_PERF_TEST_PORT = 19067;
constexpr uint16_t VISUALIZER_TEST_PORT = 19068;
constexpr uint16_t PROVIDER_TEST_PORT = 19070;
constexpr uint16_t ADMISSION_CLOSED_DELIVERY_TEST_PORT = 19071;
constexpr uint16_t STREAM_FILTER_STOPPED_TASK_TEST_PORT = 19072;
constexpr uint16_t STREAM_FILTER_OFFSET_TEST_PORT = 19073;
constexpr uint16_t TIME_FILTER_SLOT_TEST_PORT = 19074;
constexpr uint16_t ADMISSION_CLOSED_TEST_PORT = 19075;
constexpr uint16_t ADMISSION_OPEN_TEST_PORT = 19076;
constexpr uint16_t STREAM_FILTER_MIDSTREAM_TEST_PORT = 19077;
constexpr uint16_t VISUALIZER_SPECTRUM_TEST_PORT = 19078;
constexpr uint16_t VISUALIZER_STALE_TEST_PORT = 19084;
constexpr uint16_t VISUALIZER_OFFSET_TEST_PORT = 19088;
constexpr uint16_t VISUALIZER_HELD_END_TEST_PORT = 19099;
constexpr uint16_t VISUALIZER_HELD_CLEAR_TEST_PORT = 19100;
constexpr uint16_t VISUALIZER_HELD_TEARDOWN_TEST_PORT = 19104;
constexpr uint16_t STREAM_ROLES_TEST_PORT = 19105;
constexpr uint16_t HELLO_TEST_PORT = 19090;
constexpr uint16_t OUTBOUND_GOODBYE_TEST_PORT = 19069;
constexpr uint16_t NETWORK_PROVIDER_TEST_PORT = 19086;
constexpr uint16_t INBOUND_OFF_TEST_PORT = 19106;
constexpr uint16_t HELLO_CAP_ROLLBACK_TEST_PORT = 19107;
constexpr uint16_t VISUALIZER_UPDATE_TEST_PORT = 19108;
constexpr uint16_t VISUALIZER_NOTICE_TEST_PORT = 19113;
constexpr uint16_t VISUALIZER_HELD_STOP_TEST_PORT = 19114;
constexpr uint16_t VISUALIZER_ORDER_END_TEST_PORT = 19115;
constexpr uint16_t VISUALIZER_ORDER_CLEAR_TEST_PORT = 19116;
constexpr uint16_t VISUALIZER_ORDER_DEACTIVATION_TEST_PORT = 19117;
constexpr uint16_t VISUALIZER_ORDER_LOSS_TEST_PORT = 19118;
constexpr uint16_t REFUSED_STREAM_START_TEST_PORT = 19119;
constexpr uint16_t VISUALIZER_HELD_CLEAR_FROM_TEST_PORT = 19120;
constexpr uint16_t VISUALIZER_OUTPUT_HOLD_TEST_PORT = 19121;
#ifndef SENDSPIN_ENABLE_OPUS
constexpr uint16_t OPUS_STREAM_TEST_PORT = 19089;
#endif

SendspinClientConfig make_config(uint16_t port) {
    SendspinClientConfig config;
    config.name = "Client Lifecycle Test Client";
    config.server_port = port;
    return config;
}

/// Reports whether anything is listening on the loopback port.
bool port_accepts(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    const bool connected = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    ::close(fd);
    return connected;
}

/// A loopback listener that never accepts: a connection to it completes the TCP handshake in the
/// backlog and then hears nothing, so an outbound WebSocket attempt neither upgrades nor closes.
class SilentListener {
public:
    SilentListener() {
        this->fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        socklen_t len = sizeof(addr);
        if (this->fd_ >= 0 &&
            ::bind(this->fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
            ::listen(this->fd_, 4) == 0 &&
            ::getsockname(this->fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
            this->port_ = ntohs(addr.sin_port);
        }
    }
    ~SilentListener() {
        this->close();
    }

    /// Takes the next connection off the backlog, blocking with no timeout. The listener still
    /// sends nothing on it.
    /// @return The connection's descriptor, or -1 when the listener is not set up.
    int accept_connection() {
        return this->fd_ >= 0 ? ::accept(this->fd_, nullptr, nullptr) : -1;
    }

    /// Closes the listener, resetting the connections waiting in its backlog. IXWebSocket clears
    /// its cancellation flag when it enters the handshake, so a close() that lands before that
    /// point is forgotten and the connection's destructor (ix::WebSocket::stop()) waits for the
    /// handshake to time out (SendspinClientConnection::HANDSHAKE_TIMEOUT_SECS). The test resets
    /// the attempt first, so stopping the client does not wait out that bound.
    void close() {
        if (this->fd_ >= 0) {
            ::close(this->fd_);
            this->fd_ = -1;
        }
    }
    SilentListener(const SilentListener&) = delete;
    SilentListener& operator=(const SilentListener&) = delete;

    /// The listening port, or 0 when the socket could not be set up.
    uint16_t port() const {
        return this->port_;
    }

private:
    int fd_{-1};
    uint16_t port_{0};
};

/// Records on_metadata_clear() and, from inside it, reads the client and makes the connection
/// requests a callback may make.
class ClearReadingMetadataListener : public MetadataRoleListener {
public:
    explicit ClearReadingMetadataListener(SendspinClient& client) : client_(client) {}

    void on_metadata_clear() override {
        ++this->clears;
        this->started_during_clear = this->client_.is_started();
        this->group_had_state_during_clear = this->client_.group_state().playback_state.has_value();
        this->client_.disconnect(SendspinGoodbyeReason::SHUTDOWN);  // Must be ignored
        this->client_.connect_to("ws://127.0.0.1:1/sendspin");      // Must be ignored
    }

    int clears{0};
    bool started_during_clear{true};
    bool group_had_state_during_clear{true};

private:
    SendspinClient& client_;
};

/// A metadata listener that must never be called; every callback aborts the test.
class ForbiddenMetadataListener : public MetadataRoleListener {
public:
    void on_track_metadata(const TrackMetadata& /*metadata*/) override {
        ADD_FAILURE() << "on_track_metadata() fired on a listener the consumer already released";
    }
    void on_metadata_clear() override {
        ADD_FAILURE() << "on_metadata_clear() fired on a listener the consumer already released";
    }
};

std::string group_update_playing_json() {
    return R"({"type":"group/update","payload":{"playback_state":"playing",)"
           R"("group_id":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0","group_name":"Kitchen"}})";
}

// ============================================================================
// SendspinClient lifecycle
// ============================================================================

// start -> stop -> start, twice over: every stop goodbyes and closes the established peer, resets
// the group state, and leaves nothing listening; every restart accepts a new peer and completes
// its Noise handshake on the identity and record store the first start created. Also pins
// start() as idempotent while running and stop() as a no-op when stopped.
TEST(ClientLifecycle, RestartYieldsALiveClient) {
    PairedClientBundle bundle(make_config(RESTART_TEST_PORT));
    SendspinClient& client = bundle.client();

    EXPECT_FALSE(client.is_started());
    client.stop();  // No-op when stopped
    EXPECT_FALSE(client.is_started());

    for (int cycle = 0; cycle < 3; ++cycle) {
        ASSERT_TRUE(bundle.start());
        EXPECT_TRUE(client.start());  // Already running: reports true, starts nothing twice
        EXPECT_TRUE(client.is_started());

        auto server = connect_paired_server(bundle.peer, RESTART_TEST_PORT);
        pump_until(client, [&] { return client.is_connected(); });
        EXPECT_EQ(refreshed_server_id(client), bundle.peer.server_identity.peer_id());

        // Some group state for stop() to reset.
        ASSERT_TRUE(server->send_app_json(group_update_playing_json()));
        pump_until(client, [&] { return client.group_state().playback_state.has_value(); });

        client.stop();

        EXPECT_FALSE(client.is_started());
        EXPECT_FALSE(client.is_connected());
        EXPECT_FALSE(client.server_information().has_value());
        EXPECT_FALSE(client.group_state().playback_state.has_value());
        EXPECT_FALSE(client.group_state().group_id.has_value());
        EXPECT_FALSE(client.group_state().group_name.has_value());
        // The peer received its goodbye and the close, in that order.
        wait_until([&] { return server->closed(); });
        EXPECT_EQ(server->goodbye_reason().value_or(""), "shutdown");

        // Stopped means quiescent: pumping loop() must not bring the server back up.
        pump_for(client, 100);
        EXPECT_FALSE(port_accepts(RESTART_TEST_PORT));
    }
}

// The identity and record store read the persistence provider once, when start() builds them, so
// a provider installed between a stop and the next start must make start() rebuild both: the
// ephemeral keypair the provider-less run generated was never persisted, so the restarted client
// generates and saves a new one. Control: a restart with the same provider keeps the identity.
TEST(ClientLifecycle, ProviderSetBetweenStopAndStartIsHonored) {
    TestNetworkProvider network;
    SendspinClient client(make_config(PROVIDER_TEST_PORT));
    client.set_network_provider(&network);
    ASSERT_TRUE(client.start());
    const std::string ephemeral_id = client.client_id();
    EXPECT_FALSE(ephemeral_id.empty());
    client.stop();

    InMemoryPersistenceProvider store;
    client.set_persistence_provider(&store);
    ASSERT_TRUE(client.start());
    const std::string persisted_id = client.client_id();
    EXPECT_NE(persisted_id, ephemeral_id);
    EXPECT_TRUE(store.blob(persistence_keys::KEYPAIR).has_value());
    client.stop();

    ASSERT_TRUE(client.start());
    EXPECT_EQ(client.client_id(), persisted_id);
    EXPECT_EQ(store.save_attempts(persistence_keys::KEYPAIR), 1);
    client.stop();
}

// A peer still in the nursery (it handshook and answered the hello but never activated) gets the
// same goodbye and close as the established one, so no peer is left to discover the shutdown by
// timeout. One that has not completed the Noise handshake gets the close alone: messaging.md
// "Communication" allows a goodbye only once the handshake has completed.
TEST(ClientLifecycle, StopGoodbyesOnlyPeersPastTheirHandshake) {
    PairedClientBundle bundle(make_config(NURSERY_GOODBYE_TEST_PORT));
    SendspinClient& client = bundle.client();
    ASSERT_TRUE(bundle.start());

    auto established = connect_paired_server(bundle.peer, NURSERY_GOODBYE_TEST_PORT);
    pump_until(client, [&] { return client.is_connected(); });

    // Runs on the Sentinel PSK, which RecordStore resolves unconditionally, so it needs no record
    // of its own; never activating keeps it in the nursery.
    FakeEncryptedServerOptions mute_options;
    mute_options.suppress_activate = true;
    Identity mute_identity = Identity::generate().value();
    FakeEncryptedServer mute(server_url(NURSERY_GOODBYE_TEST_PORT),
                             std::string(NOISE_SUITE_CHACHAPOLY), mute_identity,
                             std::string(SENTINEL_PSK_ID), SENTINEL_PSK, mute_options);
    pump_until(client, [&] { return mute.client_hello_count() > 0; });

    // A bare WebSocket peer that never answers client/init, so its handshake never completes.
    std::atomic<int> unproven_messages{0};
    std::atomic<bool> unproven_closed{false};
    ix::WebSocket unproven;
    unproven.setUrl(server_url(NURSERY_GOODBYE_TEST_PORT));
    unproven.setDisabledDefaultHeaders({"Origin"});  // as FakeEncryptedServer
    unproven.disableAutomaticReconnection();
    unproven.setOnMessageCallback([&](const ix::WebSocketMessagePtr& msg) {
        if (msg->type == ix::WebSocketMessageType::Message) {
            unproven_messages.fetch_add(1);
        } else if (msg->type == ix::WebSocketMessageType::Close) {
            unproven_closed.store(true);
        }
    });
    unproven.start();
    pump_until(client, [&] { return unproven_messages.load() > 0; });

    client.stop();

    wait_until([&] { return established->closed() && mute.closed() && unproven_closed.load(); });
    EXPECT_EQ(established->goodbye_reason().value_or(""), "shutdown");
    EXPECT_EQ(mute.goodbye_reason().value_or(""), "shutdown");
    EXPECT_EQ(unproven_messages.load(), 1) << "only client/init may precede the handshake";
}

// A peer that completes the handshake but never activates is closed at the establish deadline
// without a goodbye. The test thread plays the protocol task, so scan_nursery() is handed the
// deadline as its clock.
TEST(ClientLifecycle, TheEstablishDeadlineClosesWithoutAGoodbye) {
    struct Row {
        const char* name;
        bool deadline;
        std::optional<std::string> goodbye;
    };
    const Row rows[] = {
        {"the establish deadline", true, std::nullopt},
        {"Control: disconnect()", false, "user_request"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PairedClientBundle bundle(make_config(ESTABLISH_REAP_TEST_PORT));
        SendspinClient& client = bundle.client();
        ASSERT_TRUE(bundle.start());
        FakeEncryptedServerOptions options;
        options.suppress_activate = true;
        auto peer = connect_paired_server(bundle.peer, ESTABLISH_REAP_TEST_PORT, options);
        pump_until(client, [&] { return peer->client_hello_count() > 0; });

        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        if (row.deadline) {
            (void) manager.scan_nursery(platform_time_us() + NURSERY_ESTABLISH_TIMEOUT_US);
        } else {
            manager.disconnect(SendspinGoodbyeReason::USER_REQUEST);
        }
        // No timeout: a peer left open hangs here, and the watchdog names the test.
        wait_until([&] { return peer->closed(); });
        EXPECT_EQ(peer->goodbye_reason(), row.goodbye);

        client.stop();
    }
}

// With a stream playing, stop() ends it (on_stream_end() fires before stop() returns, paired with
// the earlier on_stream_start()) and a restarted client plays a new stream: audio reaches the
// listener again, which needs the sync task thread to have been re-created, not just the server.
TEST(ClientLifecycle, StopEndsTheStreamAndRestartPlaysAgain) {
    CountingPlayerListener listener;
    PairedClientBundle bundle(make_config(STREAM_TEST_PORT));
    SendspinClient& client = bundle.client();
    client.add_player(make_pcm_player_config()).set_listener(&listener);

    FakeEncryptedServerOptions options;
    options.answer_time = true;
    for (int cycle = 0; cycle < 2; ++cycle) {
        ASSERT_TRUE(bundle.start());
        auto server = connect_paired_server(bundle.peer, STREAM_TEST_PORT, options);
        // The first burst is over, so no reply races stop()'s close and loses its goodbye
        // (FakeEncryptedServerOptions::answer_time).
        pump_until_synced(client);

        ASSERT_TRUE(server->send_app_json(stream_start_pcm_json()));
        pump_until(client, [&] { return listener.stream_starts == cycle + 1; });
        EXPECT_EQ(listener.stream_ends, cycle);

        // Audio flowing proves the sync task thread is alive in this cycle.
        const size_t writes_before = listener.audio_writes.load();
        stream_audio_until(client, *server, listener, writes_before + 1);

        client.stop();

        // The clear callback was delivered inside stop(), not left for a loop() tick.
        EXPECT_EQ(listener.stream_ends, cycle + 1);
        EXPECT_EQ(listener.stream_starts, cycle + 1);
        wait_until([&] { return server->closed(); });
        EXPECT_EQ(server->goodbye_reason().value_or(""), "shutdown");
    }
}

#ifndef SENDSPIN_ENABLE_OPUS
// Without the Opus decoder, a stream/start naming opus (a server ignoring the advertised list) is
// refused as a format the player did not list: no codec header reaches the sync task and no
// on_stream_start() fires. The pcm stream/start sent right behind it starts normally; stream
// events drain in arrival order, so once the pcm params are current an accepted opus start would
// already have been counted.
TEST(ClientLifecycle, OpusStreamStartIsRefusedWithoutTheOpusDecoder) {
    CountingPlayerListener listener;
    PairedClientBundle bundle(make_config(OPUS_STREAM_TEST_PORT));
    SendspinClient& client = bundle.client();
    client.add_player(make_pcm_player_config()).set_listener(&listener);
    ASSERT_TRUE(bundle.start());

    auto server = connect_paired_server(bundle.peer, OPUS_STREAM_TEST_PORT);
    pump_until(client, [&] { return client.is_connected(); });
    EXPECT_FALSE(client.player()->stream_info().has_value()) << "no stream is active yet";

    ASSERT_TRUE(server->send_app_json(stream_start_json("opus")));
    ASSERT_TRUE(server->send_app_json(stream_start_pcm_json()));
    pump_until(client, [&] {
        const std::optional<PlayerStreamInfo> stream = client.player()->stream_info();
        return stream.has_value() && stream->codec == SendspinCodecFormat::PCM;
    });
    EXPECT_EQ(listener.stream_starts, 1);

    client.stop();
    EXPECT_EQ(listener.stream_ends, 1);
}
#endif

// A stream/start the player refuses, rejected by the parse (a zero channel count) or naming a
// format the player did not list, ends the stream it would have replaced rather than leaving the
// sync task decoding the server's new format with the old one's parameters.
TEST(ClientLifecycle, ARefusedStreamStartEndsTheRunningStream) {
    CountingPlayerListener listener;
    PairedClientBundle bundle(make_config(REFUSED_STREAM_START_TEST_PORT));
    SendspinClient& client = bundle.client();
    client.add_player(make_pcm_player_config()).set_listener(&listener);
    ASSERT_TRUE(bundle.start());

    auto server = connect_paired_server(bundle.peer, REFUSED_STREAM_START_TEST_PORT);
    pump_until(client, [&] { return client.is_connected(); });

    const char* const refused[] = {
        R"({"type":"stream/start","payload":{"player":{"codec":"pcm","sample_rate":48000,)"
        R"("channels":0,"bit_depth":16}}})",
        R"({"type":"stream/start","payload":{"player":{"codec":"pcm","sample_rate":44100,)"
        R"("channels":2,"bit_depth":16}}})",
    };
    for (const char* const message : refused) {
        SCOPED_TRACE(message);
        const int starts_before = listener.stream_starts;
        const int ends_before = listener.stream_ends;
        ASSERT_TRUE(server->send_app_json(stream_start_pcm_json()));
        pump_until(client, [&] { return listener.stream_starts > starts_before; });
        ASSERT_TRUE(server->send_app_json(message));
        pump_until(client, [&] { return listener.stream_ends > ends_before; });
        EXPECT_FALSE(client.player()->stream_info().has_value());
        EXPECT_EQ(listener.stream_starts, starts_before + 1) << "the refused stream started";
    }

    client.stop();
}

// A listener callback fired from inside stop() sees the client (its started flag and its group
// state) already stopped, and its disconnect() and connect_to() are ignored rather than reaching
// a connection. Afterwards the client restarts normally.
TEST(ClientLifecycle, CallbackDuringStopSeesTheStoppedClient) {
    PairedClientBundle bundle(make_config(CALLBACK_TEST_PORT));
    SendspinClient& client = bundle.client();
    ClearReadingMetadataListener listener(client);
    client.add_metadata().set_listener(&listener);
    ASSERT_TRUE(bundle.start());

    {
        auto server = connect_paired_server(bundle.peer, CALLBACK_TEST_PORT);
        pump_until(client, [&] { return client.is_connected(); });
        // Group state the callback must already see reset.
        ASSERT_TRUE(server->send_app_json(group_update_playing_json()));
        pump_until(client, [&] { return client.group_state().playback_state.has_value(); });

        client.stop();

        EXPECT_EQ(listener.clears, 1);
        EXPECT_FALSE(listener.started_during_clear);
        EXPECT_FALSE(listener.group_had_state_during_clear);
        EXPECT_FALSE(client.is_started());
        // Read from the request slot (take_requests()): the next start() drops whatever waits
        // there, so nothing a peer sees tells an ignored request from one posted and dropped.
        LifecycleRequests requests;
        EXPECT_FALSE(client.protocol_task_->take_requests(requests))
            << "connect_to() or disconnect() inside stop() posted a request";
        wait_until([&] { return server->closed(); });
    }

    ASSERT_TRUE(bundle.start());
    auto server = connect_paired_server(bundle.peer, CALLBACK_TEST_PORT);
    pump_until(client, [&] { return client.is_connected(); });
    client.stop();
    EXPECT_EQ(listener.clears, 2);
}

// Destroying a running client goodbyes its peer like stop() does, but dispatches no clear
// callback: the listener outlives the client, as the role contract requires, and fails the test
// if the destructor calls into it.
TEST(ClientLifecycle, DestructorGoodbyesPeersWithoutCallbacks) {
    std::unique_ptr<FakeEncryptedServer> server;
    ForbiddenMetadataListener listener;
    {
        PairedClientBundle bundle(make_config(DESTRUCTOR_TEST_PORT));
        SendspinClient& client = bundle.client();
        client.add_metadata().set_listener(&listener);
        ASSERT_TRUE(bundle.start());

        server = connect_paired_server(bundle.peer, DESTRUCTOR_TEST_PORT);
        pump_until(client, [&] { return client.is_connected(); });
        // Client destroyed here while established.
    }

    wait_until([&] { return server->closed(); });
    EXPECT_EQ(server->goodbye_reason().value_or(""), "shutdown");
}

// A role that fails to start part-way through start() rolls the roles before it back: here the
// player comes up and the visualizer (a buffer too small to hold one frame) refuses, so start()
// reports failure and the client stays stopped. Replacing the broken role and
// starting again succeeds, which needs the first attempt to have joined the player's sync task:
// SyncTask::start() refuses a thread that is still running, so a rollback that skipped the join
// fails the retry too.
TEST(ClientLifecycle, FailedRoleStartRollsBackAndRetryStartsClean) {
    CountingPlayerListener listener;
    PairedClientBundle bundle(make_config(ROLLBACK_TEST_PORT));
    SendspinClient& client = bundle.client();
    client.add_player(make_pcm_player_config()).set_listener(&listener);

    VisualizerRoleConfig broken;
    broken.stream.types = {VisualizerDataType::LOUDNESS};
    broken.support.buffer_capacity = 0;  // Below one stored frame: start() fails
    broken.stream.rate_max = 30;
    client.add_visualizer(std::move(broken));

    EXPECT_FALSE(client.start());
    EXPECT_FALSE(client.is_started());
    EXPECT_FALSE(client.start());  // Still broken, still refused, still not stuck half-started

    VisualizerRoleConfig working;
    working.stream.types = {VisualizerDataType::LOUDNESS};
    working.support.buffer_capacity = 4096;
    working.stream.rate_max = 30;
    client.add_visualizer(std::move(working));

    ASSERT_TRUE(bundle.start());
    FakeEncryptedServerOptions options;
    options.answer_time = true;
    auto server = connect_paired_server(bundle.peer, ROLLBACK_TEST_PORT, options);
    pump_until(client, [&] { return client.is_connected(); });
    ASSERT_TRUE(server->send_app_json(stream_start_pcm_json()));
    pump_until(client, [&] { return listener.stream_starts == 1; });
    stream_audio_until(client, *server, listener, 1);  // The rolled-back player plays again
    client.stop();
    EXPECT_EQ(listener.stream_ends, 1);
}

// start() measures client/hello once the roles have started, so a hello over the 16384 bytes
// messaging.md "client/hello" allows rolls them back as a failed role start does: the player's
// sync task is stopped and the inbound ring released, and a second start() is refused the same
// way rather than finding them still running. Whether the sync task was stopped (its consumer
// unbound) and the ring released (inbound_ring_) is read directly: nothing public reports either.
TEST(ClientLifecycle, OversizedHelloRollsBackStartedRoles) {
    CountingPlayerListener listener;
    SendspinClientConfig config = make_config(HELLO_CAP_ROLLBACK_TEST_PORT);
    config.application_roles = {
        {"_acme_display@v1", R"({"a":")" + std::string(16384, 'x') + R"("})"}};
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();
    client.add_player(make_pcm_player_config()).set_listener(&listener);

    for (int attempt = 0; attempt < 2; ++attempt) {
        SCOPED_TRACE(attempt);
        EXPECT_FALSE(bundle.start());
        EXPECT_FALSE(client.is_started());
        EXPECT_EQ(client.player_->impl_->sync_task->inbound().ring(), nullptr);
        EXPECT_EQ(client.inbound_ring_, nullptr);
    }
}

// While a server can rename the client (an adjustable name with a persistence provider), start()
// measures client/hello with the longest name a server can set (client_hello_fits()), so a hello
// that fits only with its configured name refuses to start. Without a provider no server can rename
// it, and the configured name is measured.
// The padding is sized from build_client_hello() on a stopped probe client: nothing public builds
// the hello start() measures.
TEST(ClientLifecycle, StartMeasuresAnAdjustableNameAtItsLongest) {
    const auto config_with = [](size_t padding, bool adjustable) {
        SendspinClientConfig config = make_config(0);
        config.name = "n";
        config.name_adjustable = adjustable;
        config.application_roles = {
            {"_acme_display@v1", R"({"a":")" + std::string(padding, 'x') + R"("})"}};
        return config;
    };
    // The padding that puts the hello with its configured name exactly at the cap: a padding byte
    // and a name byte are each one byte of the hello.
    size_t padding = 0;
    {
        SendspinClient probe(config_with(0, false));
        ClientHelloMessage hello;
        probe.build_client_hello(hello);
        // client_hello_fits() sets the fields that vary to their longest, the same on every call.
        size_t fits = 0;
        size_t over = MAX_CLIENT_HELLO_BYTES;
        while (over - fits > 1) {
            const size_t mid = (fits + over) / 2;
            const std::string name = "n" + std::string(mid, 'n');
            hello.name = name;
            (client_hello_fits(hello, false) ? fits : over) = mid;
        }
        padding = fits;
    }

    struct Row {
        const char* name;
        bool adjustable;
        bool provider;
        bool starts;
    };
    const Row rows[] = {
        {"Control: a name that is not adjustable", false, true, true},
        {"an adjustable name with a persistence provider", true, true, false},
        {"an adjustable name with no persistence provider", true, false, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InMemoryPersistenceProvider persistence;
        TestNetworkProvider network;
        SendspinClient client(config_with(padding, row.adjustable));
        client.set_network_provider(&network);
        client.set_persistence_provider(row.provider ? &persistence : nullptr);
        EXPECT_EQ(client.start(), row.starts);
        client.stop();
    }
}

/// How far ahead of now a visualizer frame is stamped so it is still in the future when the drain
/// thread takes it, clear of the time filter's error on the same host.
constexpr int64_t VISUALIZER_LEAD_US = 50 * 1000;

// Pumps until pred() holds, sending one loudness frame per iteration stamped `lead_us` ahead of
// the current time (the drain thread drops a frame whose display time has passed).
void send_loudness_until(SendspinClient& client, FakeEncryptedServer& server, int64_t lead_us,
                         const std::function<bool()>& pred) {
    pump_until(client, [&] {
        if (pred()) {
            return true;
        }
        server.send_binary(SENDSPIN_BINARY_VISUALIZER_LOUDNESS, platform_time_us() + lead_us,
                           std::string("\x00\x10", 2));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });
}

/// Whether at least two items are linked on `list` (head_, tail_), read under its mutex_: the
/// drain thread holds the first frame it took, so these are frames waiting behind it.
bool two_or_more_linked(const InboundItemList& list) {
    std::lock_guard<std::mutex> lock(list.mutex_);
    return list.head_ != INBOUND_LIST_END && list.head_ != list.tail_;
}

// stop() joins the visualizer drain thread and flushes the frames it had buffered, and start()
// clears the stop command, so a restart begins with an empty drain list and a thread that
// delivers. The old frames are stamped far into the future, so the first session's thread parks
// on the first one with the rest buffered behind it when stop() runs.
//
// The list is read directly because nothing a caller or peer observes distinguishes a drained
// list from an abandoned one: the restarted thread drops leftovers before the new peer is time
// synced, and they carry the generation stop()'s teardown moved past, so a take would return
// them anyway.
TEST(ClientLifecycle, StopFlushesBufferedVisualizerFramesAndRestartDelivers) {
    constexpr int64_t OLD_FRAME_LEAD_US = 5 * 1000 * 1000;

    CountingVisualizerListener listener;
    auto config = make_config(VISUALIZER_TEST_PORT);
    config.time_burst_interval_ms = 100;  // Sync promptly after each (re)connect
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();
    client.add_visualizer(make_visualizer_config()).set_listener(&listener);

    FakeEncryptedServerOptions options;
    options.answer_time = true;

    ASSERT_TRUE(bundle.start());
    {
        auto server = connect_paired_server(bundle.peer, VISUALIZER_TEST_PORT, options);
        pump_until_synced(client);
        ASSERT_TRUE(server->send_app_json(stream_start_visualizer_json()));
        // The thread holds the first frame while it waits for its display time; the ones behind
        // it are the list content stop() must return to the ring.
        auto& items = client.visualizer()->impl_->drain_task->inbound.items();
        send_loudness_until(client, *server, OLD_FRAME_LEAD_US,
                            [&] { return two_or_more_linked(items); });
        client.stop();
        EXPECT_TRUE(items.is_empty());
        wait_until([&] { return server->closed(); });
    }
    EXPECT_EQ(listener.loudness.load(), 0U);

    ASSERT_TRUE(bundle.start());
    auto server = connect_paired_server(bundle.peer, VISUALIZER_TEST_PORT, options);
    pump_until_synced(client);
    ASSERT_TRUE(server->send_app_json(stream_start_visualizer_json()));
    send_loudness_until(client, *server, VISUALIZER_LEAD_US,
                        [&] { return listener.loudness.load() >= 1; });
    client.stop();
}

// messaging.md "stream/end" and "stream/clear": a roles list confines each message to the roles
// it names. Each row's first message names only the player. The second names the visualizer and
// is the Control: its callback is queued behind anything the first fired on the same ordered event
// ring, so once it arrives the first has shown whether it reached the visualizer.
TEST(ClientLifecycle, StreamEndAndClearReachOnlyTheNamedRoles) {
    struct Row {
        const char* name;
        const char* first;
        const char* barrier;
        bool barrier_is_clear;
    };
    const Row rows[] = {
        {"stream/end naming only the player",
         R"({"type":"stream/end","payload":{"roles":["player"]}})",
         R"({"type":"stream/clear","payload":{"roles":["visualizer"]}})", true},
        {"stream/clear naming only the player",
         R"({"type":"stream/clear","payload":{"roles":["player"]}})",
         R"({"type":"stream/end","payload":{"roles":["visualizer"]}})", false},
    };

    CountingVisualizerListener listener;
    auto config = make_config(STREAM_ROLES_TEST_PORT);
    config.time_burst_interval_ms = 100;
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();
    client.add_visualizer(make_visualizer_config()).set_listener(&listener);
    ASSERT_TRUE(bundle.start());
    FakeEncryptedServerOptions options;
    options.answer_time = true;
    auto server = connect_paired_server(bundle.peer, STREAM_ROLES_TEST_PORT, options);
    pump_until_synced(client);

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ASSERT_TRUE(server->send_app_json(stream_start_visualizer_json()));
        const int ends = listener.stream_ends;
        const int clears = listener.stream_clears;
        ASSERT_TRUE(server->send_app_json(row.first));
        ASSERT_TRUE(server->send_app_json(row.barrier));
        if (row.barrier_is_clear) {
            pump_until(client, [&] { return listener.stream_clears > clears; });
            EXPECT_EQ(listener.stream_ends, ends) << "the end reached a role it did not name";
        } else {
            pump_until(client, [&] { return listener.stream_ends > ends; });
            EXPECT_EQ(listener.stream_clears, clears) << "the clear reached a role it did not name";
        }
    }
    client.stop();
}

// stream/end, stream/clear and a teardown each return the frame the drain thread holds for its
// display time, and those listed behind it, undelivered, as does a stream/clear from the held
// frame's own timestamp, which fires no clear callback. One frame goes first, and the thread
// holds it once the list is empty with its charge outstanding; stamped an hour ahead, a held
// frame left waiting hangs the pump. stop() joins the thread before the count is read. Control:
// the frames were charged before the boundary.
TEST(ClientLifecycle, AStreamBoundaryReturnsTheVisualizerFrameHeldForItsDisplayTime) {
    constexpr int64_t HELD_FRAME_LEAD_US = 3600LL * 1000 * 1000;
    enum class Boundary : uint8_t { END, CLEAR, CLEAR_FROM, TEARDOWN };
    struct Row {
        const char* name;
        uint16_t port;
        Boundary boundary;
    };
    const Row rows[] = {
        {"stream/end", VISUALIZER_HELD_END_TEST_PORT, Boundary::END},
        {"stream/clear", VISUALIZER_HELD_CLEAR_TEST_PORT, Boundary::CLEAR},
        {"stream/clear from the held frame", VISUALIZER_HELD_CLEAR_FROM_TEST_PORT,
         Boundary::CLEAR_FROM},
        {"a teardown", VISUALIZER_HELD_TEARDOWN_TEST_PORT, Boundary::TEARDOWN},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CountingVisualizerListener listener;
        auto config = make_config(row.port);
        config.time_burst_interval_ms = 100;  // Sync promptly after the connect
        PairedClientBundle bundle(std::move(config));
        SendspinClient& client = bundle.client();
        client.add_visualizer(make_visualizer_config()).set_listener(&listener);

        FakeEncryptedServerOptions options;
        options.answer_time = true;

        ASSERT_TRUE(bundle.start());
        auto server = connect_paired_server(bundle.peer, row.port, options);
        pump_until_synced(client);
        ASSERT_TRUE(server->send_app_json(stream_start_visualizer_json()));
        InboundConsumer& inbound = client.visualizer()->impl_->drain_task->inbound;
        const InboundQuota& quota = inbound.ring()->quota(InboundHolder::VISUALIZER);
        const int64_t held_timestamp = platform_time_us() + HELD_FRAME_LEAD_US;
        ASSERT_TRUE(server->send_binary(SENDSPIN_BINARY_VISUALIZER_LOUDNESS, held_timestamp,
                                        std::string("\x00\x10", 2)));
        pump_until(client,
                   [&] { return inbound.items().is_empty() && quota.outstanding() > 0; });
        send_loudness_until(client, *server, HELD_FRAME_LEAD_US,
                            [&] { return !inbound.items().is_empty(); });

        const int clears = listener.stream_clears;
        switch (row.boundary) {
            case Boundary::END:
                ASSERT_TRUE(server->send_app_json(R"({"type":"stream/end","payload":{}})"));
                break;
            case Boundary::CLEAR:
                ASSERT_TRUE(server->send_app_json(R"({"type":"stream/clear","payload":{}})"));
                break;
            case Boundary::CLEAR_FROM:
                ASSERT_TRUE(server->send_app_json(
                    R"({"type":"stream/clear","payload":{"from_timestamp":)" +
                    std::to_string(held_timestamp) + "}}"));
                break;
            case Boundary::TEARDOWN:
                server.reset();
                break;
        }
        pump_until(client, [&] { return quota.outstanding() == 0; });
        EXPECT_TRUE(inbound.items().is_empty());
        if (row.boundary != Boundary::TEARDOWN) {
            // A frame left held pins the ring until the connection closes over it, and that
            // teardown would return it instead.
            EXPECT_TRUE(client.is_connected()) << "the frame came back through a teardown";
        }
        if (row.boundary == Boundary::CLEAR_FROM) {
            // A clear callback would fire ahead of the end that follows it, so once the end has
            // fired none did: a partial clear is no stream event.
            const int ends = listener.stream_ends;
            ASSERT_TRUE(server->send_app_json(R"({"type":"stream/end","payload":{}})"));
            pump_until(client, [&] { return listener.stream_ends > ends; });
            EXPECT_EQ(listener.stream_clears, clears) << "the partial clear fired a clear callback";
        }
        client.stop();
        EXPECT_EQ(listener.loudness.load(), 0U);
    }
}

/// Records the bins of the last spectrum frame the drain thread delivered.
class RecordingSpectrumListener : public VisualizerRoleListener {
public:
    void on_spectrum_bins(int64_t client_timestamp, std::span<const uint16_t> bins,
                          const VisualizerSpectrumConfig& config) override {
        {
            std::lock_guard<std::mutex> lock(this->mutex_);
            this->bins_.assign(bins.begin(), bins.end());
            this->config_ = config;
            if (!bins.empty()) {
                this->first_bins_.push_back(bins[0]);
            }
            this->client_timestamp_ = client_timestamp;
            this->delivered_at_ = platform_time_us();
        }
        this->frames.fetch_add(1);
    }

    std::vector<uint16_t> last_bins() const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        return this->bins_;
    }

    /// The spectrum configuration the last frame was handed.
    VisualizerSpectrumConfig last_config() const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        return this->config_;
    }

    /// How many delivered frames had `bin` as their first bin.
    size_t delivered(uint16_t bin) const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        return static_cast<size_t>(
            std::count(this->first_bins_.begin(), this->first_bins_.end(), bin));
    }

    /// How long before its client_timestamp the last frame was delivered (negative: after).
    int64_t last_lead_us() const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        return this->client_timestamp_ - this->delivered_at_;
    }

    std::atomic<size_t> frames{0};

private:
    mutable std::mutex mutex_;
    std::vector<uint16_t> bins_;
    std::vector<uint16_t> first_bins_;
    VisualizerSpectrumConfig config_{};
    int64_t client_timestamp_{0};
    int64_t delivered_at_{0};
};

/// A visualizer asking for four spectrum bins.
VisualizerRoleConfig make_spectrum_visualizer_config() {
    VisualizerRoleConfig visualizer;
    visualizer.stream.types = {VisualizerDataType::SPECTRUM};
    visualizer.support.buffer_capacity = 4096;
    visualizer.stream.rate_max = 30;
    visualizer.stream.spectrum = VisualizerSpectrumConfig{
        .n_disp_bins = 4, .scale = VisualizerSpectrumScale::MEL, .f_min = 40, .f_max = 16000};
    return visualizer;
}

/// A visualizer stream/start serving the spectrum make_spectrum_visualizer_config() requests.
constexpr const char* STREAM_START_SPECTRUM_JSON =
    R"({"type":"stream/start","payload":{"visualizer":{"types":["spectrum"],)"
    R"("rate_max":30,"spectrum":{"n_disp_bins":4,"scale":"mel","f_min":40,"f_max":16000}}}})";

// Pumps until pred() holds, sending one four-bin spectrum frame per iteration stamped
// VISUALIZER_LEAD_US ahead, as send_loudness_until() does with loudness frames.
void send_spectrum_until(SendspinClient& client, FakeEncryptedServer& server,
                         const std::function<bool()>& pred) {
    const std::string four_bins("\x00\x0A\x00\x14\x00\x1E\x00\x28", 8);
    pump_until(client, [&] {
        if (pred()) {
            return true;
        }
        server.send_binary(SENDSPIN_BINARY_VISUALIZER_SPECTRUM,
                           platform_time_us() + VISUALIZER_LEAD_US, four_bins);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });
}

// roles/visualizer/v1.md "Server -> Client: stream/start": an admitted stream serves the requested
// spectrum, so on_spectrum_bins() hands over each frame's bins with the requested configuration.
TEST(ClientLifecycle, ADeliveredSpectrumFrameCarriesTheRequestedConfiguration) {
    RecordingSpectrumListener listener;
    auto config = make_config(VISUALIZER_SPECTRUM_TEST_PORT);
    config.time_burst_interval_ms = 100;  // Sync promptly: the drain thread needs client time
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();

    client.add_visualizer(make_spectrum_visualizer_config()).set_listener(&listener);

    FakeEncryptedServerOptions options;
    options.answer_time = true;

    ASSERT_TRUE(bundle.start());
    auto server = connect_paired_server(bundle.peer, VISUALIZER_SPECTRUM_TEST_PORT, options);
    pump_until_synced(client);
    ASSERT_TRUE(server->send_app_json(STREAM_START_SPECTRUM_JSON));

    send_spectrum_until(client, *server, [&] { return listener.frames.load() >= 1; });
    EXPECT_EQ(listener.last_bins(), (std::vector<uint16_t>{10, 20, 30, 40}));
    const VisualizerSpectrumConfig spectrum = listener.last_config();
    EXPECT_EQ(spectrum.n_disp_bins, 4);
    EXPECT_EQ(spectrum.scale, VisualizerSpectrumScale::MEL);
    EXPECT_EQ(spectrum.f_min, 40);
    EXPECT_EQ(spectrum.f_max, 16000);

    client.stop();
}

// A synced client with a four-bin spectrum stream running and its warm-up frames delivered.
// Frames are told apart by their bin values, and every wait retries or samples rather than
// bounding elapsed time, so a slow host can only make a test take longer.
class VisualizerDelivery : public ::testing::Test {
protected:
    void start(uint16_t port, int32_t display_offset_ms = 0, bool offer_dynamic_code = false) {
        auto config = make_config(port);
        config.time_burst_interval_ms = 100;  // Sync promptly: the drain thread needs client time
        if (offer_dynamic_code) {
            config.pairing_code_out_channels = {SendspinPairingCodeChannel::DISPLAY};
            config.pairing_code_formats = {SendspinPairingCodeFormat::DIGITS};
        }
        this->bundle = std::make_unique<PairedClientBundle>(std::move(config));
        VisualizerRoleConfig visualizer = make_spectrum_visualizer_config();
        visualizer.display_offset_ms = display_offset_ms;
        this->client().add_visualizer(std::move(visualizer)).set_listener(&this->listener);

        FakeEncryptedServerOptions options;
        options.answer_time = true;
        ASSERT_TRUE(this->bundle->start());
        this->server = connect_paired_server(this->bundle->peer, port, options);
        pump_until_synced(this->client());
        ASSERT_TRUE(this->server->send_app_json(STREAM_START_SPECTRUM_JSON));
        send_spectrum_until(this->client(), *this->server,
                            [&] { return this->listener.frames.load() >= 1; });
        // Let the warm-up frames still queued behind the first one deliver, so a test's frames
        // reach an idle drain thread instead of waiting behind them.
        auto& items = this->client().visualizer()->impl_->drain_task->inbound.items();
        pump_until(this->client(), [&] { return items.is_empty(); });
        pump_for(this->client(), static_cast<int>(2 * VISUALIZER_LEAD_US / 1000));
    }

    void TearDown() override {
        if (this->bundle) {
            this->client().stop();
        }
    }

    SendspinClient& client() {
        return this->bundle->client();
    }

    /// Sends a spectrum frame whose four bins all hold `bin`, stamped `display_us`.
    void send_frame_at(int64_t display_us, uint16_t bin) {
        std::string bins;
        for (int i = 0; i < 4; ++i) {
            bins.push_back(static_cast<char>(bin >> 8));
            bins.push_back(static_cast<char>(bin & 0xFF));
        }
        this->server->send_binary(SENDSPIN_BINARY_VISUALIZER_SPECTRUM, display_us, bins);
    }

    RecordingSpectrumListener listener;
    std::unique_ptr<PairedClientBundle> bundle;
    std::unique_ptr<FakeEncryptedServer> server;
};

// roles/visualizer/v1.md "Visualization Data (Binary)": data more than the lag bound past its
// delivery time is dropped. The ring is FIFO, so once an in-time frame sent after them is
// delivered, every late frame ahead of it has been judged.
TEST_F(VisualizerDelivery, FramesPastTheLagBoundAreDropped) {
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_STALE_TEST_PORT));
    for (int i = 0; i < 5; ++i) {
        this->send_frame_at(platform_time_us() - VISUALIZER_MAX_DELIVERY_LAG_US - 10 * 1000, 1);
    }
    pump_until(this->client(), [&] {
        if (this->listener.delivered(2) > 0) {
            return true;
        }
        this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, 2);  // Control:
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });

    EXPECT_EQ(this->listener.delivered(1), 0U) << "a frame past the lag bound was delivered";
}

// pairing.md "Pairing Window", out-channel hold: a frame due while output is held is dropped, and
// one after the release is delivered. The held frames are waited past their lag bound,
// after which none could be delivered, held or late, so a slow host only weakens the run.
TEST_F(VisualizerDelivery, FramesDueDuringTheOutputHoldAreDropped) {
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_OUTPUT_HOLD_TEST_PORT, 0, true));
    this->client().confirm_pairing_window();
    pump_until(this->client(), [&] { return this->client().is_output_held(); });

    const int64_t due = platform_time_us() + VISUALIZER_LEAD_US;
    for (int i = 0; i < 5; ++i) {
        this->send_frame_at(due, 1);
    }
    pump_until(this->client(),
               [&] { return platform_time_us() > due + VISUALIZER_MAX_DELIVERY_LAG_US; });

    this->client().cancel_pairing_window();
    pump_until(this->client(), [&] { return !this->client().is_output_held(); });
    pump_until(this->client(), [&] {
        if (this->listener.delivered(2) > 0) {
            return true;
        }
        this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, 2);  // Control:
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });

    EXPECT_EQ(this->listener.delivered(1), 0U) << "a frame due during the hold was delivered";
}

// VisualizerRoleConfig::display_offset_ms shifts delivery from the display time, which the
// callback's client_timestamp still reports. A negative offset is used because a delay is
// checkable without an upper bound: a slow host only delivers later. The wait rounds down to
// whole milliseconds, so delivery can come up to 1 ms before the shifted time.
TEST_F(VisualizerDelivery, DisplayOffsetShiftsDeliveryFromTheDisplayTime) {
    constexpr int32_t OFFSET_MS = -300;
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_OFFSET_TEST_PORT, OFFSET_MS));

    EXPECT_LE(this->listener.last_lead_us(), (OFFSET_MS + 1) * 1000)
        << "delivered " << this->listener.last_lead_us() << " us before the display time";
}

// roles/visualizer/v1.md "Server -> Client: stream/start visualizer object": a stream/start that
// updates the running stream keeps the buffered frames, the one the drain thread holds for its
// display time and those listed behind it. Control: a stream/end and a new stream/start in its
// place return them undelivered (stamped an hour ahead, a frame left waiting hangs the pump). The
// updated frames are stamped HELD_LEAD_US ahead, so they wait for the update; each wait also ends
// at their display time, so a host too slow to send the update before then only weakens the run.
TEST_F(VisualizerDelivery, AnUpdatingStreamStartKeepsTheHeldAndListedFrames) {
    constexpr int64_t HELD_LEAD_US = 1000 * 1000;
    constexpr int64_t FAR_LEAD_US = 3600LL * 1000 * 1000;
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_UPDATE_TEST_PORT));
    InboundConsumer& inbound = this->client().visualizer()->impl_->drain_task->inbound;
    const InboundQuota& quota = inbound.ring()->quota(InboundHolder::VISUALIZER);
    // Sends a frame of `bin`, waits for the drain thread to hold it, then sends one of `bin + 1`
    // and waits for it to be listed behind it.
    const auto hold_two = [&](int64_t display_us, uint16_t bin) {
        this->send_frame_at(display_us, bin);
        pump_until(this->client(), [&] {
            return (inbound.items().is_empty() && quota.outstanding() > 0) ||
                   platform_time_us() >= display_us;
        });
        this->send_frame_at(display_us, static_cast<uint16_t>(bin + 1));
        pump_until(this->client(), [&] {
            return !inbound.items().is_empty() || platform_time_us() >= display_us;
        });
    };

    hold_two(platform_time_us() + HELD_LEAD_US, 1);
    ASSERT_TRUE(this->server->send_app_json(STREAM_START_SPECTRUM_JSON));
    pump_until(this->client(), [&] {
        if (this->listener.delivered(3) > 0) {
            return true;
        }
        this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, 3);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });
    EXPECT_EQ(this->listener.delivered(1), 1U) << "the held frame was not delivered";
    EXPECT_EQ(this->listener.delivered(2), 1U) << "the listed frame was not delivered";

    // Control:
    hold_two(platform_time_us() + FAR_LEAD_US, 4);
    ASSERT_TRUE(this->server->send_app_json(R"({"type":"stream/end","payload":{}})"));
    ASSERT_TRUE(this->server->send_app_json(STREAM_START_SPECTRUM_JSON));
    pump_until(this->client(), [&] {
        if (this->listener.delivered(6) > 0) {
            return true;
        }
        this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, 6);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return false;
    });
    EXPECT_EQ(this->listener.delivered(4), 0U);
    EXPECT_EQ(this->listener.delivered(5), 0U);
}

/// Logs every visualizer callback in the order it fires, from the drain thread and the main loop
/// alike: "started <rate_max>", "end", "clear", and each loudness frame as "frame <value>". The
/// frame whose value is block_value logs "enter <value>", blocks until release(), then logs
/// "exit <value>".
class VisualizerOrderLog : public VisualizerRoleListener {
public:
    void on_loudness(int64_t /*client_timestamp*/, uint16_t value) override {
        if (value != this->block_value.load()) {
            this->log("frame " + std::to_string(value));
            return;
        }
        this->log("enter " + std::to_string(value));
        {
            std::unique_lock<std::mutex> lock(this->mutex_);
            this->gate_.wait(lock, [this] { return this->released_; });
        }
        this->log("exit " + std::to_string(value));
    }
    void on_visualizer_stream_started(const VisualizerStream& stream) override {
        this->log("started " + std::to_string(stream.rate_max));
    }
    void on_visualizer_stream_end() override {
        this->log("end");
    }
    void on_visualizer_stream_clear() override {
        this->log("clear");
    }

    /// Lets a blocked frame callback return, and every later one pass.
    void release() {
        std::lock_guard<std::mutex> lock(this->mutex_);
        this->released_ = true;
        this->gate_.notify_all();
    }
    void clear() {
        std::lock_guard<std::mutex> lock(this->mutex_);
        this->calls_.clear();
    }
    /// Back to a fresh log: empty, blocking no frame. Only with no drain thread running.
    void reset() {
        std::lock_guard<std::mutex> lock(this->mutex_);
        this->calls_.clear();
        this->released_ = false;
        this->block_value = 0;
    }
    bool logged(const std::string& entry) const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        return std::find(this->calls_.begin(), this->calls_.end(), entry) != this->calls_.end();
    }
    /// The log up to and including the first `last`, or all of it when `last` is not logged.
    std::vector<std::string> calls_through(const std::string& last) const {
        std::lock_guard<std::mutex> lock(this->mutex_);
        const auto it = std::find(this->calls_.begin(), this->calls_.end(), last);
        return {this->calls_.begin(), it == this->calls_.end() ? it : it + 1};
    }

    /// The frame value whose callback blocks, 0 for none.
    std::atomic<uint16_t> block_value{0};

private:
    void log(std::string entry) {
        std::lock_guard<std::mutex> lock(this->mutex_);
        this->calls_.push_back(std::move(entry));
    }

    mutable std::mutex mutex_;
    std::condition_variable gate_;
    bool released_{false};
    std::vector<std::string> calls_;
};

/// A visualizer stream/start serving loudness at `rate_max`.
std::string stream_start_loudness_json(unsigned rate_max) {
    return R"({"type":"stream/start","payload":{"visualizer":{"types":["loudness"],"rate_max":)" +
           std::to_string(rate_max) + "}}}";
}

// A synced client with a loudness stream running (rate_max 30), its start fired and its warm-up
// frames delivered, logging to a VisualizerOrderLog. Frames are told apart by their loudness
// value; a callback blocked on the log is released before the client stops.
class VisualizerOrdering : public ::testing::Test {
protected:
    /// The warm-up frames' loudness, a value no row sends. settle()'s markers count up from the
    /// next one.
    static constexpr uint16_t WARM_UP_VALUE = 1000;

    void start(uint16_t port) {
        auto config = make_config(port);
        config.time_burst_interval_ms = 100;  // Sync promptly: the drain thread needs client time
        this->bundle = std::make_unique<PairedClientBundle>(std::move(config));
        this->client().add_visualizer(make_visualizer_config()).set_listener(&this->log);
        FakeEncryptedServerOptions options;
        options.answer_time = true;
        ASSERT_TRUE(this->bundle->start());
        this->server = connect_paired_server(this->bundle->peer, port, options);
        pump_until_synced(this->client());
        ASSERT_TRUE(this->server->send_app_json(stream_start_loudness_json(30)));
        this->send_until_delivered(WARM_UP_VALUE);
        this->settle();
    }

    void TearDown() override {
        this->finish();
    }

    /// Releases a blocked callback, stops and destroys the client, and resets the log, so a row
    /// can start() again.
    void finish() {
        this->log.release();
        if (this->bundle) {
            this->client().stop();
        }
        this->server.reset();
        this->bundle.reset();
        this->log.reset();
    }

    SendspinClient& client() {
        return this->bundle->client();
    }
    VisualizerRole::Impl& impl() {
        return *this->client().visualizer()->impl_;
    }

    /// Sends a loudness frame of `value` stamped `display_us`.
    void send_frame_at(int64_t display_us, uint16_t value) {
        const std::string data{static_cast<char>(value >> 8), static_cast<char>(value & 0xFF)};
        this->server->send_binary(SENDSPIN_BINARY_VISUALIZER_LOUDNESS, display_us, data);
    }

    /// Pumps, sending a frame of `value` VISUALIZER_LEAD_US ahead each turn, until one is
    /// delivered.
    void send_until_delivered(uint16_t value) {
        const std::string entry = "frame " + std::to_string(value);
        pump_until(this->client(), [&] {
            if (this->log.logged(entry)) {
                return true;
            }
            this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, value);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            return false;
        });
    }

    /// Sends one frame of `value` VISUALIZER_LEAD_US ahead and pumps until its callback has logged
    /// `entry` or its lag bound has passed.
    /// @return whether `entry` is logged; if not, this frame was or will be dropped, or its
    /// callback comes late.
    bool try_deliver(uint16_t value, const std::string& entry) {
        const int64_t display_us = platform_time_us() + VISUALIZER_LEAD_US;
        this->send_frame_at(display_us, value);
        pump_until(this->client(), [&] {
            return this->log.logged(entry) ||
                   platform_time_us() > display_us + VISUALIZER_MAX_DELIVERY_LAG_US;
        });
        return this->log.logged(entry);
    }

    /// Sends a marker frame and pumps until it is delivered, then clears the log. A marker still
    /// unlogged at its lag bound is followed by a fresh one with a value of its own. Every frame
    /// sent before the last marker arrived before it, so the drain thread has delivered or dropped
    /// each of them by then, and none lands in the cleared log.
    void settle() {
        bool delivered = false;
        while (!delivered) {
            const uint16_t marker = this->next_settle_value++;
            delivered = this->try_deliver(marker, "frame " + std::to_string(marker));
        }
        this->log.clear();
    }

    /// Whether the drain thread holds no frame and none is listed for it.
    bool idle() {
        InboundConsumer& inbound = this->impl().drain_task->inbound;
        return inbound.items().is_empty() &&
               inbound.ring()->quota(InboundHolder::VISUALIZER).outstanding() == 0;
    }

    VisualizerOrderLog log;
    std::unique_ptr<PairedClientBundle> bundle;
    std::unique_ptr<FakeEncryptedServer> server;
    /// The loudness of settle()'s next marker.
    uint16_t next_settle_value{WARM_UP_VALUE + 1};
};

// Every frame callback of a stream comes after the notice of the configuration it was received
// under: the drain thread holds a frame received after a stream/start, fresh or updating the
// running stream, or after a stream/clear, until the main loop has fired that event, and a frame
// still waiting at its lag bound is dropped as late. Frame 2 follows the event; in the rows the
// main loop runs no loop() until frame 2's lag bound has passed, it is dropped, and the first frame
// delivered after the event is frame 3, sent once the notice has fired. A frame received before an
// update (frame 1) waits for nothing; a run of that row whose frame 1 was itself late shows
// nothing, so it is made again. Control rows: a main loop that fires the event at once lets frame 2
// through behind it. The rows share one connection; each waits out frame 2's lag bound or delivery,
// about 100 ms, or 300 ms for the update whose frame 1 goes first. Each row numbers its frames from
// a base of its own (frame 2 of the second row is loudness 22) and waits out the copies it left in
// flight (settle()) before the next row logs anything.
TEST_F(VisualizerOrdering, AFrameAfterAStreamEventWaitsForItsNotice) {
    enum class Event : uint8_t { FRESH_START, IN_PLACE_START, CLEAR };
    struct Row {
        const char* name;
        Event event;
        bool notice_late;
        std::vector<std::string> expected;
    };
    const Row rows[] = {
        {"a fresh start", Event::FRESH_START, true, {"started 20", "frame 3"}},
        {"Control: a fresh start fired at once", Event::FRESH_START, false,
         {"started 21", "frame 2"}},
        {"an update", Event::IN_PLACE_START, true, {"frame 1", "started 22", "frame 3"}},
        {"Control: an update fired at once", Event::IN_PLACE_START, false,
         {"started 23", "frame 2"}},
        {"a clear", Event::CLEAR, true, {"clear", "frame 3"}},
        {"Control: a clear fired at once", Event::CLEAR, false, {"clear", "frame 2"}},
    };
    // Frame 1's, longer than the others' so that it is rarely late: a start that wrongly drops the
    // frames before it goes unseen in a run where frame 1 is delivered before the start arrives.
    constexpr int64_t UPDATE_LEAD_US = 250 * 1000;
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_NOTICE_TEST_PORT));
    unsigned rate_max = 20;
    uint16_t base = 0;
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        base = static_cast<uint16_t>(base + 10);
        // The row's frame `n`, its log entry, and the row's expected log in its own numbers.
        const auto value = [base](uint16_t n) { return static_cast<uint16_t>(base + n); };
        const auto entry = [&value](uint16_t n) { return "frame " + std::to_string(value(n)); };
        std::vector<std::string> expected = row.expected;
        for (std::string& call : expected) {
            if (call.rfind("frame ", 0) == 0) {
                call = entry(static_cast<uint16_t>(std::stoi(call.substr(6))));
            }
        }
        if (row.event == Event::FRESH_START) {
            ASSERT_TRUE(this->server->send_app_json(R"({"type":"stream/end","payload":{}})"));
            pump_until(this->client(), [&] { return this->log.logged("end"); });
        }
        this->log.clear();
        const std::string notice = row.event == Event::CLEAR
                                       ? std::string("clear")
                                       : "started " + std::to_string(rate_max);
        const std::string message = row.event == Event::CLEAR
                                        ? std::string(R"({"type":"stream/clear","payload":{}})")
                                        : stream_start_loudness_json(rate_max++);

        if (row.notice_late) {
            const bool sends_frame_1 = row.event == Event::IN_PLACE_START;
            bool shown = false;
            while (!shown) {
                const int64_t display_us =
                    platform_time_us() + (sends_frame_1 ? UPDATE_LEAD_US : VISUALIZER_LEAD_US);
                if (sends_frame_1) {
                    this->send_frame_at(display_us, value(1));
                }
                ASSERT_TRUE(this->server->send_app_json(message));
                this->send_frame_at(display_us, value(2));
                wait_until([&] {
                    return platform_time_us() > display_us + VISUALIZER_MAX_DELIVERY_LAG_US &&
                           this->idle();
                });
                // Read before the main loop can fire the notice, which frame 1 precedes.
                shown = !sends_frame_1 || this->log.logged(entry(1));
                pump_until(this->client(), [&] { return this->log.logged(notice); });
                if (!shown) {
                    this->settle();
                }
            }
            this->send_until_delivered(value(3));
            EXPECT_EQ(this->log.calls_through(entry(3)), expected);
        } else {
            ASSERT_TRUE(this->server->send_app_json(message));
            this->send_until_delivered(value(2));
            EXPECT_EQ(this->log.calls_through(entry(2)), expected);
        }
        this->settle();
    }
}

// stop() ends the drain thread's wait for a notice: a frame received after a stream/clear the
// main loop never fires, stamped an hour ahead, is held for that hour unless the stop command
// ends the wait, and a stop that did not would hang the join.
TEST_F(VisualizerOrdering, StopEndsAWaitForANotice) {
    constexpr int64_t HELD_FRAME_LEAD_US = 3600LL * 1000 * 1000;
    ASSERT_NO_FATAL_FAILURE(this->start(VISUALIZER_HELD_STOP_TEST_PORT));
    ASSERT_TRUE(this->server->send_app_json(R"({"type":"stream/clear","payload":{}})"));
    this->send_frame_at(platform_time_us() + HELD_FRAME_LEAD_US, 2);
    InboundConsumer& inbound = this->impl().drain_task->inbound;
    const InboundQuota& quota = inbound.ring()->quota(InboundHolder::VISUALIZER);
    wait_until([&] { return inbound.items().is_empty() && quota.outstanding() > 0; });

    this->client().stop();
    EXPECT_FALSE(this->log.logged("frame 2"));
    EXPECT_TRUE(this->log.logged("end")) << "stop() owes the stream its end";
}

// No frame callback of a stream follows its end, or a clear: the main loop holds the
// on_visualizer_stream_end() or on_visualizer_stream_clear() until the drain thread has left the
// frame callback it was in when the boundary arrived. Frame 1's callback blocks until the test
// releases it, with frame 2, received before the boundary too, behind it; frame 2 is never
// delivered. Frame 1 is sent again until a copy arrives in time to block. The teardowns (the role
// taken out of the active roles, the connection lost) owe the end the same way. After a clear,
// frame 3 flows behind it. Whether the end has fired is read once the main loop holds it
// (VisualizerRole::Impl::awaiting_drain), since no callback marks the hold; a main loop that does
// not hold it fires it on that same pump. Each row connects a client of its own, a teardown row's
// stream being gone, so the test takes about 400 ms a row.
TEST_F(VisualizerOrdering, NoFrameCallbackFollowsItsStreamsEndOrClear) {
    enum class Boundary : uint8_t { END, CLEAR, DEACTIVATION, CONNECTION_LOSS };
    struct Row {
        const char* name;
        uint16_t port;
        Boundary boundary;
    };
    const Row rows[] = {
        {"stream/end", VISUALIZER_ORDER_END_TEST_PORT, Boundary::END},
        {"stream/clear", VISUALIZER_ORDER_CLEAR_TEST_PORT, Boundary::CLEAR},
        {"the role deactivated", VISUALIZER_ORDER_DEACTIVATION_TEST_PORT, Boundary::DEACTIVATION},
        {"the connection lost", VISUALIZER_ORDER_LOSS_TEST_PORT, Boundary::CONNECTION_LOSS},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->finish();
        ASSERT_NO_FATAL_FAILURE(this->start(row.port));
        this->log.block_value = 1;
        while (!this->try_deliver(1, "enter 1")) {
        }
        this->send_frame_at(platform_time_us() + VISUALIZER_LEAD_US, 2);
        InboundItemList& items = this->impl().drain_task->inbound.items();
        wait_until([&] { return !items.is_empty(); });

        const std::string notice = row.boundary == Boundary::CLEAR ? "clear" : "end";
        switch (row.boundary) {
            case Boundary::END:
                ASSERT_TRUE(this->server->send_app_json(R"({"type":"stream/end","payload":{}})"));
                break;
            case Boundary::CLEAR:
                ASSERT_TRUE(this->server->send_app_json(R"({"type":"stream/clear","payload":{}})"));
                break;
            case Boundary::DEACTIVATION:
                ASSERT_TRUE(this->server->send_app_json(
                    R"({"type":"server/activate","payload":{"activities":["playback"],)"
                    R"("active_roles":[]}})"));
                break;
            case Boundary::CONNECTION_LOSS:
                this->server.reset();
                break;
        }
        pump_until(this->client(),
                   [&] { return this->impl().awaiting_drain || this->log.logged(notice); });
        EXPECT_FALSE(this->log.logged(notice)) << "fired while a frame callback was running";

        this->log.release();
        pump_until(this->client(), [&] { return this->log.logged(notice); });
        if (row.boundary == Boundary::CLEAR) {
            this->send_until_delivered(3);
            EXPECT_EQ(this->log.calls_through("frame 3"),
                      (std::vector<std::string>{"enter 1", "exit 1", "clear", "frame 3"}));
        } else {
            EXPECT_EQ(this->log.calls_through(notice),
                      (std::vector<std::string>{"enter 1", "exit 1", "end"}));
        }
        // Frame 2 is judged once the drain thread is idle, and stop() joins a callback it is in.
        wait_until([&] { return this->idle(); });
        this->client().stop();
        EXPECT_FALSE(this->log.logged("frame 2"));
    }
}

// The drain thread reports the boundary it has passed before every wait, including the wait of a
// frame it holds for its notice: the main loop holds a stream/end until the drain thread reports
// passing it, and the fresh stream/start behind the end, whose notice the frame waits for, fires
// only after that. The drain thread takes a frame past a boundary it has not reported when the end,
// the start and the frame all arrive between its report and its take, which the test stages
// deterministically: the drain thread returns a frame stamped with a teardown generation the role
// has left (one handed before a teardown, taken between cleanup()'s generation bump and its recall)
// inside its take, while the test thread, playing the stopped protocol task, holds the ring's lock
// that return needs and queues the end, the start and frame 2. The take resumes with frame 2,
// displayed an hour ahead. A drain thread reporting only before its take would leave the end and
// the start's notice held for that hour, and hang the pump. No server runs: the primary clock is
// installed directly. Reached, since no public call stages this interleaving: the visualizer Impl's
// cleanup(), handle_stream_start(), handle_stream_end(), handle_binary(), cleanup_generation and
// lifecycle_ordinal (the stamps of the frame handed through its drain list's hand_message()) and
// its list's InboundConsumer::items(); and the host InboundRing::ring_'s mtx_.
TEST(VisualizerDrainThread, AFrameHeldPastAnUnreportedBoundaryLetsItsEventsFire) {
    constexpr int64_t FRAME_LEAD_US = 3600LL * 1000 * 1000;
    VisualizerOrderLog log;
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    client.add_visualizer(make_visualizer_config()).set_listener(&log);
    ASSERT_TRUE(client.start());
    client.protocol_task_->stop();
    {
        ConnectionManager& manager = *client.connection_manager_;
        std::lock_guard<std::mutex> lock(manager.published_mutex_);
        manager.published_.primary_slot = 0;
        manager.published_.clocks[0] =
            TimeTransform{.last_update = platform_time_us(), .synced = true};
    }
    VisualizerRole::Impl& impl = *client.visualizer_->impl_;
    InboundConsumer& inbound = impl.drain_task->inbound;
    InboundRing& ring = *inbound.ring();
    // A loudness frame of `value` displayed FRAME_LEAD_US from now, received into a ring item.
    const auto receive = [&ring](uint16_t value) {
        std::vector<uint8_t> bytes{SENDSPIN_BINARY_VISUALIZER_LOUDNESS};
        put_be64(bytes, platform_time_us() + FRAME_LEAD_US);
        bytes.push_back(static_cast<uint8_t>(value >> 8));
        bytes.push_back(static_cast<uint8_t>(value & 0xFF));
        return receive_into_ring(ring, bytes, 0);
    };
    const auto stream = [](uint16_t rate_max) {
        VisualizerStreamPayload payload;
        payload.types = {VisualizerDataType::LOUDNESS};
        payload.rate_max = rate_max;
        return payload;
    };

    // A teardown first, so the role has a generation to have left.
    impl.cleanup();
    client.loop();
    impl.handle_stream_start(stream(30));
    pump_until(client, [&] { return log.logged("started 30"); });
    log.clear();

    InboundMessage stale = receive(1);
    InboundMessage frame = receive(2);
    {
        std::unique_lock<std::mutex> ring_lock(ring.ring_.mtx_);
        ASSERT_TRUE(inbound.hand_message(stale,
                                         {.data_len = 2,
                                          .serial = impl.lifecycle_ordinal,
                                          .type = SENDSPIN_BINARY_VISUALIZER_LOUDNESS,
                                          .data_offset = 1 + BINARY_TIMESTAMP_SIZE},
                                         impl.cleanup_generation.load() - 1));
        // The drain thread takes frame 1 and waits for the lock to return it.
        wait_until([&] { return inbound.items().is_empty(); });
        impl.handle_stream_end();
        impl.handle_stream_start(stream(7));
        impl.handle_binary(SENDSPIN_BINARY_VISUALIZER_LOUDNESS, frame);
    }
    ASSERT_EQ(frame.item, nullptr) << "the role refused frame 2";
    pump_until(client, [&] { return log.logged("started 7"); });
    EXPECT_EQ(log.calls_through("started 7"), (std::vector<std::string>{"end", "started 7"}));
    EXPECT_GT(ring.quota(InboundHolder::VISUALIZER).outstanding(), 0U) << "frame 2 was dropped";
    client.stop();
}

/// Counts high-performance requests and releases without touching the client, as the listener
/// contract requires.
class CountingClientListener : public SendspinClientListener {
public:
    void on_request_high_performance() override {
        ++this->requests;
    }
    void on_release_high_performance() override {
        ++this->releases;
    }

    int requests{0};
    int releases{0};
};

// The high-performance hold taken for a time burst is released inside the connection-loss path
// and again by stop(); request and release stay paired across a peer loss, a reconnect, and the
// stop. With the default interval and no liveness check an unanswered burst, and its hold, stays
// open for its first message's wait (a second), far longer than the test takes to drop the peer.
TEST(ClientLifecycle, HighPerformanceRequestAndReleaseStayPaired) {
    auto config = make_config(HIGH_PERF_TEST_PORT);
    config.liveness_timeout_ms = 0;
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();
    CountingClientListener listener;
    client.set_listener(&listener);
    ASSERT_TRUE(bundle.start());

    auto server = connect_paired_server(bundle.peer, HIGH_PERF_TEST_PORT);
    pump_until(client, [&] { return client.is_connected(); });
    // The default fake server never answers client/time, so the burst waits out its first message
    // and the hold stays held until the connection is lost.
    pump_until(client, [&] { return listener.requests == 1; });
    EXPECT_EQ(listener.releases, 0);

    server.reset();  // Peer goes away mid-burst: drop_connection releases the hold
    pump_until(client, [&] { return listener.releases == 1; });
    // The release is queued before the protocol task publishes the loss, so is_connected() can
    // still read true when the release arrives.
    pump_until(client, [&] { return !client.is_connected(); });

    auto again = connect_paired_server(bundle.peer, HIGH_PERF_TEST_PORT);
    pump_until(client, [&] { return client.is_connected() && listener.requests == 2; });
    client.stop();
    EXPECT_EQ(listener.releases, 2);
}

// ============================================================================
// Stand-in connections
// ============================================================================

/// Connection stand-in with every transport override inert: nothing is sent anywhere, a send
/// reports success, and the connection always reads as connected. Tests that install one in the
/// manager's slot derive from it and override only the one call they are about to observe.
class StubConnection : public SendspinConnection {
public:
    void start() override {}
    void disconnect(SendspinGoodbyeReason) override {}
    void close_transport_now() override {}
    bool is_connected() const override {
        return true;
    }
    SsErr send_binary_message(const uint8_t*, size_t) override {
        return SsErr::OK;
    }
    SsErr send_text_message(const char* /*text*/, size_t /*len*/) override {
        return SsErr::OK;
    }
};

/// Counts client/hello sends, `result` being what each returns, and records the goodbye a drop
/// sends and the transport closes.
class HelloCountingConnection : public StubConnection {
public:
    explicit HelloCountingConnection(SsErr result) : result_(result) {}

    // No Noise session, so send_json() routes the hello here as raw text.
    SsErr send_text_message(const char* text, size_t len) override {
        const std::string msg(text, len);
        if (msg.find("client/hello") != std::string::npos) {
            ++this->hellos;
        }
        return this->result_;
    }

    void disconnect(SendspinGoodbyeReason reason) override {
        this->goodbye = reason;
    }

    void close_transport_now() override {
        ++this->closes;
    }

    int hellos{0};
    int closes{0};
    std::optional<SendspinGoodbyeReason> goodbye;

private:
    SsErr result_;
};

// A nursery connection's client/hello is sent once, when its server/hello has arrived, and never
// again; nothing is sent before then, even with the Noise handshake complete. A send that fails on
// a connected transport is not retried, so the connection is closed without a goodbye and
// dropped; one the transport refuses as no longer connected is left for its close event or the
// establish deadline. The stand-in has no Noise session, so the drop is the
// hello scan's own; the close after the encrypt is covered for other sends by
// NoiseTransport.ASendFailureAfterTheEncryptDropsTheConnectionInItsTick. The stand-in's handshake
// is marked finished (noise_handshake_complete_).
TEST(ClientLifecycle, NurseryHelloIsSentOnceAndAFailedSendDropsTheConnection) {
    struct Row {
        const char* name;
        bool server_hello_received;
        SsErr send_result;
        int hellos;
        bool dropped;
    };
    const Row rows[] = {
        {"Control: sent", true, SsErr::OK, 1, false},
        {"no server/hello yet", false, SsErr::OK, 0, false},
        {"refused by the transport", true, SsErr::INVALID_STATE, 1, false},
        {"the send fails", true, SsErr::FAIL, 1, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClient client(make_config(HELLO_TEST_PORT));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        ConnectionManager& manager = *client.connection_manager_;
        // The test thread plays the protocol task, which owns the nursery.
        client.protocol_task_->stop();
        auto conn = std::make_shared<HelloCountingConnection>(row.send_result);
        conn->noise_handshake_complete_ = true;
        conn->set_server_hello_received(row.server_hello_received);
        conn->set_provisional_time_us(platform_time_us());
        manager.nursery_.push_back(NurseryEntry{.conn = conn, .client_init_sent = true});

        for (int tick = 0; tick < 3; ++tick) {
            (void) manager.scan_nursery(platform_time_us());
        }
        EXPECT_EQ(conn->hellos, row.hellos);
        const bool in_nursery =
            std::any_of(manager.nursery_.begin(), manager.nursery_.end(),
                        [&conn](const NurseryEntry& entry) { return entry.conn == conn; });
        EXPECT_EQ(in_nursery, !row.dropped);
        EXPECT_EQ(conn->closes, row.dropped ? 1 : 0);
        EXPECT_FALSE(conn->goodbye.has_value())
            << "goodbye sent with reason " << static_cast<int>(*conn->goodbye);

        client.stop();
    }
}

// ============================================================================
// Accepts queued at stop()
// ============================================================================

/// Commands waiting in the protocol task's queue (command_count_ under command_mutex_).
size_t queued_commands(ProtocolTask& task) {
    std::lock_guard<std::mutex> lock(task.command_mutex_);
    return task.command_count_;
}

// A peer the server delivers while stop() is under way is refused, never given a nursery slot.
// One queued as an accept before admission closed is refused by the protocol task's final tick;
// one delivered after admission closed is refused at its push (ProtocolTask::close_accepts(),
// which ConnectionManager::close_admission() calls), so its transport closes it and nothing is
// left queued for stop() to refuse. Either way its handshake has not begun, so it is closed with
// no goodbye. The test thread plays the protocol task, so the accept provably sits in the queue
// when admission closes, and the final tick releases the refused connection rather than keeping
// it beside the shutdown pass's. The open row is the control: the same queued accept is admitted
// and stays open.
// The nursery-full rejection is covered by ConnectionLifecycle.FullNurseryOfLivePeersRejectsNewcomer.
// Each row connects a real peer, and the Control row watches 200 ms for a close that must not
// come, so the table takes most of a second. closing_ is read to see an accept refused at stop()
// released at once, not held until finish_stop(), which the peer cannot tell apart.
TEST(ClientLifecycle, StopRefusesAnAcceptWithoutAGoodbye) {
    enum class Taker : uint8_t { FINAL_TICK, AFTER_CLOSE, OPEN_TICK };
    struct AcceptRow {
        const char* name;
        Taker taker;
        uint16_t port;
    };
    const AcceptRow rows[] = {
        {"queued before admission closed: the final tick refuses it", Taker::FINAL_TICK,
         ADMISSION_CLOSED_TEST_PORT},
        {"delivered after admission closed: refused at its push", Taker::AFTER_CLOSE,
         ADMISSION_CLOSED_DELIVERY_TEST_PORT},
        {"Control: admission open", Taker::OPEN_TICK, ADMISSION_OPEN_TEST_PORT},
    };

    for (const AcceptRow& row : rows) {
        SCOPED_TRACE(row.name);
        PairedClientBundle bundle(make_config(row.port));
        SendspinClient& client = bundle.client();
        ASSERT_TRUE(bundle.start());
        client.protocol_task_->stop();
        if (row.taker == Taker::AFTER_CLOSE) {
            client.connection_manager_->close_admission();
        }

        auto peer = connect_paired_server(bundle.peer, row.port);
        if (row.taker != Taker::AFTER_CLOSE) {
            wait_until([&] { return queued_commands(*client.protocol_task_) == 1; });
        }

        switch (row.taker) {
            case Taker::FINAL_TICK:
                // stop()'s order: admission closes, then the task's final tick runs.
                client.connection_manager_->close_admission();
                (void) client.protocol_tick();
                // closing_ holds only the shutdown pass's connections, which bounds it.
                EXPECT_TRUE(client.connection_manager_->closing_.empty())
                    << "a refused accept was kept for finish_stop()";
                break;
            case Taker::AFTER_CLOSE:
                // No timeout: a delivery the queue took instead would never be closed here, since
                // the test thread runs no tick, and the watchdog names the test.
                wait_until([&] { return peer->closed(); });
                EXPECT_EQ(queued_commands(*client.protocol_task_), 0U)
                    << "a delivery after admission closed reached the queue";
                break;
            case Taker::OPEN_TICK:
                (void) client.protocol_tick();
                EXPECT_EQ(client.connection_manager_->nursery_.size(), 1U)
                    << "the queued accept never reached the nursery";
                EXPECT_TRUE(never_within([&] { return peer->closed(); }, 200))
                    << "an admitted peer was closed";
                break;
        }
        if (row.taker != Taker::OPEN_TICK) {
            wait_until([&] { return peer->closed(); });
            EXPECT_EQ(peer->goodbye_reason(), std::nullopt)
                << "a refused newcomer was sent a goodbye ahead of its handshake";
            EXPECT_TRUE(client.connection_manager_->nursery_.empty())
                << "a refused newcomer took a nursery slot";
        }

        client.stop();
    }
}

/// Fills the protocol task's accept slots, so the next delivery finds them all taken. Each carries
/// a connection, as every accept does: one with no transport, which stop() refuses at once. The
/// test thread plays the protocol task, so none is taken.
void fill_accept_slots(ProtocolTask& task) {
    for (;;) {
        ProtocolCommand command;
        command.type = ProtocolCommandType::ACCEPT_CONNECTION;
        command.connection = std::make_shared<SendspinServerConnection>(nullptr);
        if (!task.push_command(std::move(command))) {
            return;
        }
    }
}

// A refused delivery leaves the connection with the transport that delivered it:
// on_new_connection() reports the refusal and keeps no reference, so the delivering thread's own
// reference is the last one and the transport releases the connection once the delivery returns
// (SendspinWsServer::NewConnectionCallback), never inside it. A delivery is refused when every
// accept slot is taken, and once admission is closed (ConnectionManager::close_admission() closes
// the protocol task's accepts), when no tick would take an accept any more. The accepted row is
// the control: the queued accept holds a reference for the protocol task. The delivery is handed
// to on_new_connection() directly.
TEST(ClientLifecycle, ARefusedDeliveryLeavesTheConnectionWithItsTransport) {
    struct Row {
        const char* name;
        bool fill_queue;
        bool refusing;
        bool expected_accepted;
        long expected_use_count;
    };
    const Row rows[] = {
        {"Control: room in the queue", false, false, true, 2},
        {"every accept slot taken", true, false, false, 1},
        {"admission is closed", false, true, false, 1},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        if (row.fill_queue) {
            fill_accept_slots(*client.protocol_task_);
        }
        if (row.refusing) {
            client.connection_manager_->close_admission();
        }

        auto conn = std::make_shared<SendspinServerConnection>(nullptr);
        bool accepted = false;
        // The delivering thread stands in for the transport's.
        std::thread transport(
            [&] { accepted = client.connection_manager_->on_new_connection(conn); });
        transport.join();

        EXPECT_EQ(accepted, row.expected_accepted);
        EXPECT_EQ(conn.use_count(), row.expected_use_count)
            << "who holds the delivered connection after the delivery returns";
        EXPECT_EQ(conn->inbound_gate().is_detached(), !row.expected_accepted)
            << "a refused connection must stop routing what the peer sends";

        client.stop();
    }
}

// A lifecycle request left in its slot after a stop() (a call that raced it on another thread)
// belongs to the run that ended: the next start() begins with no request waiting, so a stale
// connect_to() opens nothing and a stale confirm opens no pairing window. Each is posted straight
// to the stopped client's task (post_requests()), the state such a race leaves, since the public
// entry points refuse while stopped. The Control rows post the same after start() and see it
// acted on (pairing_window_open()).
TEST(ClientLifecycle, AStaleCommandIsNotCarriedIntoTheNextRun) {
    struct Row {
        const char* name;
        bool stale;
        bool request;
    };
    const Row rows[] = {
        {"a connect_to() posted while stopped", true, false},
        {"Control: a connect_to() posted while running", false, false},
        {"a confirm posted while stopped", true, true},
        {"Control: a confirm posted while running", false, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SilentListener silent;
        ASSERT_NE(silent.port(), 0);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.stop();

        auto push = [&] {
            if (row.request) {
                client.protocol_task_->post_requests(
                    {.pairing_window = PairingWindowRequest::CONFIRM});
                return;
            }
            // The attempt waits in the nursery: the listener never answers or closes.
            client.protocol_task_->post_requests(
                {.connect_to = "ws://127.0.0.1:" + std::to_string(silent.port()) + "/sendspin"});
        };
        if (row.stale) {
            push();
        }
        ASSERT_TRUE(client.start());
        // The test thread plays the protocol task from here, so the nursery is read where it is
        // written.
        client.protocol_task_->stop();
        if (!row.stale) {
            push();
        }
        (void) client.protocol_tick();
        const bool acted_on = row.request ? client.connection_manager_->pairing_window_open()
                                          : client.connection_manager_->nursery_.size() == 1U;
        EXPECT_EQ(acted_on, !row.stale);
        silent.close();
        client.stop();
    }
}

std::string loopback_url(uint16_t port) {
    return "ws://127.0.0.1:" + std::to_string(port) + "/sendspin";
}

// Releasing an outbound attempt whose upgrade is still in flight never waits for its transport on
// the protocol task: the release closes the transport without blocking and parks the connection
// in ConnectionManager's reaping list, which frees it once the transport reports its close. Each
// row starts an attempt on a listener that never answers and releases it through one path that
// can: disconnect(), a connect_to() that replaces it, and the nursery's establish reap (staged at
// a clock past the deadline). The test thread plays the protocol task for the release, so no tick
// can reap the attempt before it is inspected, and the attempt is watched through a weak_ptr
// only: right after the release it is alive and parked, which a release that stops the transport
// in place cannot produce, since that destroys the connection inside the release (after waiting
// out the handshake timeout when its close landed before the upgrade began). The real task then
// takes a disconnect() and a connect_to() from another thread while every listener is still
// silent, and the probe listener sees the connect (no timeout): the parked attempt holds up no
// later request. That half does not tell a task that never waited from one that waited and then
// went on; the inspection above is what pins the release. Once the listeners close, the attempt's
// transport reports its close (waited for with no timeout) and the very next tick frees it: the
// reap drops a parked connection on its transport's close, not only at its deadline. Control: an
// attempt nothing releases stays in the nursery with nothing parked; it is the one the real
// task's disconnect() then releases. Each row connects loopback sockets only, so the table runs
// in tens of milliseconds. The parked list is read right after each release (connect_to(),
// disconnect(), scan_nursery()) to see whether it destroyed the connection.
TEST(ClientLifecycle, AReleasedAttemptStillConnectingIsReapedOffTheProtocolTask) {
    enum class Release : uint8_t { DISCONNECT, REPLACED, ESTABLISH_REAP, NONE };
    struct Row {
        const char* name;
        Release release;
    };
    const Row rows[] = {
        {"disconnect() releases it", Release::DISCONNECT},
        {"a connect_to() replaces it", Release::REPLACED},
        {"the establish reap releases it", Release::ESTABLISH_REAP},
        {"Control: nothing releases it", Release::NONE},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SilentListener silent;
        SilentListener replacement;
        SilentListener probe;
        ASSERT_NE(silent.port(), 0);
        ASSERT_NE(replacement.port(), 0);
        ASSERT_NE(probe.port(), 0);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;

        manager.connect_to(loopback_url(silent.port()));
        ASSERT_EQ(manager.nursery_.size(), 1U);
        const std::weak_ptr<SendspinConnection> attempt = manager.nursery_[0].conn;
        switch (row.release) {
            case Release::DISCONNECT:
                manager.disconnect(SendspinGoodbyeReason::USER_REQUEST);
                break;
            case Release::REPLACED:
                manager.connect_to(loopback_url(replacement.port()));
                break;
            case Release::ESTABLISH_REAP:
                (void) manager.scan_nursery(platform_time_us() + NURSERY_ESTABLISH_TIMEOUT_US);
                break;
            case Release::NONE:
                break;
        }
        if (row.release == Release::NONE) {
            EXPECT_TRUE(manager.reaping_.empty()) << "an attempt nothing released was parked";
            EXPECT_EQ(manager.nursery_.size(), 1U);
        } else {
            ASSERT_FALSE(attempt.expired())
                << "the release destroyed the connection in place, joining its transport";
            ASSERT_EQ(manager.reaping_.size(), 1U);
            EXPECT_EQ(manager.reaping_[0].conn, attempt.lock());
            EXPECT_EQ(manager.nursery_.size(), row.release == Release::REPLACED ? 1U : 0U);
        }

        // The real task takes a disconnect() and then a connect_to() from another thread while
        // every listener is still silent; the probe sees the connect once the task has acted on
        // both.
        ASSERT_TRUE(client.protocol_task_->start([&client] { return client.protocol_tick(); },
                                                 SendspinClientConfig::DEFAULT_PROTOCOL_TASK_STACK_SIZE,
                                                 1, false));
        std::thread consumer([&client, &probe] {
            client.disconnect(SendspinGoodbyeReason::USER_REQUEST);
            client.connect_to(loopback_url(probe.port()));
        });
        consumer.join();
        const int probe_fd = probe.accept_connection();
        EXPECT_GE(probe_fd, 0) << "the probe never saw the connect_to() behind the disconnect()";

        // The attempt fails once its listener is gone; the tick after its transport reports the
        // close frees it, long before its reaping deadline.
        client.protocol_task_->stop();
        ASSERT_FALSE(attempt.expired()) << "the attempt was dropped while its listener was silent";
        if (probe_fd >= 0) {
            ::close(probe_fd);
        }
        silent.close();
        replacement.close();
        probe.close();
        wait_until([&] {
            const std::shared_ptr<SendspinConnection> conn = attempt.lock();
            return conn != nullptr && conn->inbound_gate().is_transport_closed();
        });
        (void) client.protocol_tick();
        EXPECT_TRUE(attempt.expired()) << "the reap kept a parked connection whose transport closed";
        client.stop();
    }
}

// Only an attempt still connecting is parked: a released outbound connection whose WebSocket
// upgrade completed is released in place, since its destructor's stop is the short close of an
// open transport and no platform reports the close of one stopped that way, and a parked attempt
// that opens is dropped by the next tick instead of being held to its deadline. The upgrade is
// staged by marking it (mark_ws_upgraded(), what the transport's Open does) once the listener has
// taken the attempt's TCP connection, so IXWebSocket is inside its handshake and the destructor's
// close cancels it at once. The test thread plays the protocol task, so nothing ticks between the
// steps it inspects. Control: an attempt still connecting is parked.
TEST(ClientLifecycle, AnOpenedOutboundConnectionIsNotHeldForReaping) {
    enum class Step : uint8_t { OPENED_THEN_RELEASED, RELEASED_THEN_OPENED, STILL_CONNECTING };
    struct Row {
        const char* name;
        Step step;
    };
    const Row rows[] = {
        {"released after its upgrade: released in place", Step::OPENED_THEN_RELEASED},
        {"opened after its release: the next tick drops it", Step::RELEASED_THEN_OPENED},
        {"Control: still connecting: parked", Step::STILL_CONNECTING},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SilentListener silent;
        ASSERT_NE(silent.port(), 0);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;

        manager.connect_to(loopback_url(silent.port()));
        ASSERT_EQ(manager.nursery_.size(), 1U);
        const std::weak_ptr<SendspinConnection> attempt = manager.nursery_[0].conn;
        const int fd = silent.accept_connection();
        ASSERT_GE(fd, 0);

        if (row.step == Step::OPENED_THEN_RELEASED) {
            attempt.lock()->mark_ws_upgraded();
        }
        manager.disconnect(SendspinGoodbyeReason::USER_REQUEST);
        switch (row.step) {
            case Step::OPENED_THEN_RELEASED:
                EXPECT_TRUE(attempt.expired()) << "a connection that opened was parked";
                EXPECT_TRUE(manager.reaping_.empty());
                break;
            case Step::RELEASED_THEN_OPENED:
                ASSERT_EQ(manager.reaping_.size(), 1U);
                attempt.lock()->mark_ws_upgraded();
                (void) client.protocol_tick();
                EXPECT_TRUE(attempt.expired())
                    << "a parked attempt that opened was held for its deadline";
                break;
            case Step::STILL_CONNECTING:
                EXPECT_FALSE(attempt.expired());
                EXPECT_EQ(manager.reaping_.size(), 1U);
                break;
        }
        ::close(fd);
        silent.close();
        client.stop();
    }
}

// stop() never joins an outbound attempt still connecting, whether it is pending in the nursery
// or was released before the stop: the shutdown pass parks it, and finish_stop() leaves it parked
// rather than destroying it, which on host waits out the handshake timeout (IXWebSocket's close
// takes the mutex the handshake holds). Each row dials a listener that takes the TCP connection
// and never answers, so the attempt is inside its handshake when stop() runs on the real protocol
// task. Right after stop() the attempt is alive, parked and its transport still connecting, which
// a stop() that joined it cannot produce. The attempt is then freed once it finishes: by loop()
// while the client stays stopped (not before), once its listener closes or once it opens (staged
// by marking the upgrade, what the transport's Open does; ESP never closes one that opens after
// its release), or by the protocol task of a restarted client. Control: an attempt whose
// transport closed before the stop is freed by finish_stop() itself (the protocol task is left
// stopped for that row, so no tick reaps it first and no shutdown pass runs). Only the parked
// entry shows stop() left the attempt unjoined.
TEST(ClientLifecycle, StopDoesNotWaitForAnOutboundAttemptStillConnecting) {
    enum class Then : uint8_t { LOOP, OPENS, RESTART };
    struct Row {
        const char* name;
        bool released_before_stop;
        bool closed_before_stop;
        Then then;
    };
    const Row rows[] = {
        {"a pending attempt, freed by loop()", false, false, Then::LOOP},
        {"an attempt released before the stop, freed by loop()", true, false, Then::LOOP},
        {"a pending attempt that opens after the stop, freed by loop()", false, false, Then::OPENS},
        {"a pending attempt, freed by the restarted client", false, false, Then::RESTART},
        {"Control: an attempt whose transport closed is freed by stop()", true, true, Then::LOOP},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SilentListener silent;
        ASSERT_NE(silent.port(), 0);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        // The test thread plays the protocol task to stage the attempt, then the real task runs
        // the stop.
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        manager.connect_to(loopback_url(silent.port()));
        ASSERT_EQ(manager.nursery_.size(), 1U);
        const std::weak_ptr<SendspinConnection> attempt = manager.nursery_[0].conn;
        int fd = silent.accept_connection();
        ASSERT_GE(fd, 0);
        if (row.released_before_stop) {
            manager.disconnect(SendspinGoodbyeReason::USER_REQUEST);
            ASSERT_EQ(manager.reaping_.size(), 1U);
        }
        if (row.closed_before_stop) {
            ::close(fd);
            fd = -1;
            silent.close();
            wait_until([&] { return attempt.lock()->inbound_gate().is_transport_closed(); });
        } else {
            ASSERT_TRUE(client.protocol_task_->start(
                [&client] { return client.protocol_tick(); },
                SendspinClientConfig::DEFAULT_PROTOCOL_TASK_STACK_SIZE, 1, false));
        }

        client.stop();

        if (row.closed_before_stop) {
            EXPECT_TRUE(attempt.expired()) << "stop() kept an attempt whose transport had closed";
            EXPECT_TRUE(manager.reaping_.empty());
            continue;
        }
        ASSERT_FALSE(attempt.expired()) << "stop() destroyed the attempt, joining its transport";
        ASSERT_EQ(manager.reaping_.size(), 1U);
        EXPECT_EQ(manager.reaping_[0].conn, attempt.lock());
        EXPECT_FALSE(attempt.lock()->inbound_gate().is_transport_closed());
        client.loop();
        EXPECT_FALSE(attempt.expired()) << "loop() dropped an attempt still connecting";

        if (row.then == Then::OPENS) {
            attempt.lock()->mark_ws_upgraded();
            client.loop();
            EXPECT_TRUE(attempt.expired()) << "loop() kept an attempt that opened";
            ::close(fd);
            continue;
        }
        if (row.then == Then::RESTART) {
            ASSERT_TRUE(client.start());
        }
        ::close(fd);
        silent.close();
        if (row.then == Then::RESTART) {
            wait_until([&] { return attempt.expired(); });
        } else {
            wait_until([&] { return attempt.lock()->inbound_gate().is_transport_closed(); });
            client.loop();
            EXPECT_TRUE(attempt.expired()) << "loop() kept an attempt whose transport closed";
        }
        client.stop();
    }
}

// Once the shutdown pass has run, the reap pass no longer drops a parked attempt at its deadline:
// that drop joins the transport for what remains of its connect, which would hold up stop()'s
// join of the protocol task. Stand-in connections, whose destructors join no transport, are parked
// with the test thread playing the protocol task and the clock staged past the deadline. Control:
// before the shutdown pass the deadline drops it (park_for_reaping(), then reap_released() at the
// staged clock).
TEST(ClientLifecycle, TheReapDeadlineWaitsForTheNextRunOnceTheShutdownPassRan) {
    for (const bool shutdown : {true, false}) {
        SCOPED_TRACE(shutdown ? "after the shutdown pass" : "Control: before the shutdown pass");
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;

        auto conn = std::make_shared<StubConnection>();
        const std::weak_ptr<SendspinConnection> parked = conn;
        manager.park_for_reaping(std::move(conn));
        if (shutdown) {
            manager.shutdown();
        }
        // An hour on: past every platform's reaping deadline.
        (void) manager.reap_released(platform_time_us() + 3600LL * 1000 * 1000);
        EXPECT_EQ(parked.expired(), !shutdown);
        client.stop();
    }
}

// An outbound connection whose upgrade completed is still goodbyed by stop() (reason shutdown):
// only an attempt still connecting is parked instead.
TEST(ClientLifecycle, StopGoodbyesAnOpenOutboundConnection) {
    TestNetworkProvider network;
    InMemoryPersistenceProvider persistence;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    client.set_persistence_provider(&persistence);
    ASSERT_TRUE(client.start());

    FakeOutboundEncryptedServer server(OUTBOUND_GOODBYE_TEST_PORT,
                                       std::string(NOISE_SUITE_CHACHAPOLY),
                                       Identity::generate().value(), std::string(SENTINEL_PSK_ID),
                                       SENTINEL_PSK, R"({"activities":[],"active_roles":[]})");
    ASSERT_TRUE(server.listen());
    server.start();
    client.connect_to(server_url(OUTBOUND_GOODBYE_TEST_PORT));
    pump_until(client, [&] { return client.is_connected(); });

    client.stop();

    wait_until([&] { return server.goodbye_reason().has_value(); });
    EXPECT_EQ(server.goodbye_reason().value_or(""), "shutdown");
    EXPECT_TRUE(client.connection_manager_->reaping_.empty());
}

/// A stand-in outbound attempt whose upgrade never completes.
class OutboundStubConnection : public StubConnection {
public:
    bool is_outbound() const override {
        return true;
    }
};

// A full reaping list makes room by dropping the entry parked longest, so the list stays bounded
// (REAPING_CAPACITY) however fast connections are released, except by the one spare entry the
// shutdown pass parks into. Stand-in connections, whose
// destructors join no transport, are parked directly (park_for_reaping()) with the test thread
// playing the protocol task, so no reap pass frees one first. Control: a list filled to capacity
// drops nothing.
TEST(ClientLifecycle, AFullReapingListDropsTheConnectionParkedLongest) {
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    ASSERT_TRUE(client.start());
    client.protocol_task_->stop();
    ConnectionManager& manager = *client.connection_manager_;

    std::vector<std::weak_ptr<SendspinConnection>> parked;
    for (size_t i = 0; i < ConnectionManager::REAPING_CAPACITY; ++i) {
        auto conn = std::make_shared<StubConnection>();
        parked.push_back(conn);
        manager.park_for_reaping(std::move(conn));
    }
    ASSERT_EQ(manager.reaping_.size(), ConnectionManager::REAPING_CAPACITY);
    for (size_t i = 0; i < parked.size(); ++i) {
        EXPECT_FALSE(parked[i].expired()) << "Control: a list at capacity dropped entry " << i;
    }

    auto newest = std::make_shared<StubConnection>();
    manager.park_for_reaping(newest);
    EXPECT_EQ(manager.reaping_.size(), ConnectionManager::REAPING_CAPACITY);
    EXPECT_TRUE(parked[0].expired()) << "the entry parked longest was kept";
    for (size_t i = 1; i < parked.size(); ++i) {
        EXPECT_FALSE(parked[i].expired()) << "entry " << i << " was dropped in its place";
    }
    EXPECT_EQ(manager.reaping_[manager.reaping_.size() - 1].conn, newest);
    newest.reset();

    // The shutdown pass parks the pending outbound attempt into the spare entry: it evicts
    // nothing, since an eviction's join would hold up stop().
    for (size_t i = 1; i < parked.size(); ++i) {
        ASSERT_FALSE(parked[i].expired());
    }
    auto pending = std::make_shared<OutboundStubConnection>();
    const std::weak_ptr<SendspinConnection> pending_ref = pending;
    manager.nursery_.push_back(NurseryEntry{.conn = std::move(pending)});
    manager.shutdown();
    EXPECT_EQ(manager.reaping_.size(), ConnectionManager::REAPING_CAPACITY + 1);
    for (size_t i = 1; i < parked.size(); ++i) {
        EXPECT_FALSE(parked[i].expired()) << "the shutdown pass evicted entry " << i;
    }
    EXPECT_EQ(manager.reaping_[manager.reaping_.size() - 1].conn, pending_ref.lock());
    client.stop();
}

/// Records, in order, the client/leave, client/command and client/state messages and the goodbyes
/// sent on it.
class RecordingConnection : public StubConnection {
public:
    void disconnect(SendspinGoodbyeReason reason) override {
        this->events.push_back("goodbye " + std::to_string(static_cast<int>(reason)));
    }
    // No Noise session, so send_json() routes a message here as raw text.
    SsErr send_text_message(const char* text, size_t len) override {
        const std::string msg(text, len);
        if (msg.find("client/leave") != std::string::npos) {
            this->events.emplace_back("leave");
        } else if (msg.find("client/command") != std::string::npos) {
            this->events.emplace_back("command");
        } else if (msg.find("client/state") != std::string::npos) {
            this->events.emplace_back("state");
        } else if (msg.find("client/init") != std::string::npos) {
            this->events.emplace_back("init");
        }
        return SsErr::OK;
    }

    std::vector<std::string> events;
};

std::string goodbye_event(SendspinGoodbyeReason reason) {
    return "goodbye " + std::to_string(static_cast<int>(reason));
}

// The command queue's consumer burst bounds the sends, never the lifecycle requests. Once the burst
// is taken, send_controller_command() and ControllerRole::send_command() report the request the
// protocol task will never see by returning false, while connect_to(), disconnect(), leave(), the
// pairing-window gestures and an unpaired-access change still reach the next tick, which applies
// each once (a second tick repeats nothing, nor does a later post of another request). Each is
// latest-wins: a confirm and a cancel resolve to the later, a second disconnect() replaces the
// first's reason, a leave goes out ahead of the goodbye whatever order they were called in, and a
// connect_to() and a disconnect() resolve by call order (a disconnect cancels an earlier connect, a
// later connect opens after the goodbye). The requests go ahead of the sends queued with them, so a
// controller command queued before a disconnect() is dropped rather than sent after the goodbye, as
// is a client/state published before it, though the stand-in still reads as connected, as an ESP
// server connection does until httpd closes it. A controller command validated before a teardown
// moves the controller's generation on (as a switchover that admits a new owner later in the same
// tick would) is dropped at the drain rather than sent to the new owner, which never offered it;
// the row moves the generation on directly, so the stand-in still owns the role and only the
// stamp check stands between the command and the send. Gap: the same detached check in
// ConnectionManager::leave() has no row, since the tick applies a leave ahead of a disconnect. A
// disconnect that only stop()'s final tick sees, once admission is closed, is dropped in favour of
// the shutdown goodbye. The test thread plays the protocol task, so nothing drains the queue
// between the calls; the closed-admission row runs the tick that stop() would. The stand-in is an
// activated Sentinel connection with an active role, so withdrawing unpaired access closes it, and
// the liveness check is off so silence does not. The controller's offered command is seeded,
// stamped with the role's generation as the drain stamps a mask it applies, so a command reaches
// the queue; a row that drops the stand-in tears the controller down, so it is seeded again before
// the drained queue is tried. The outbound attempts dial a listener that never answers, so an
// attempt opened stays in the nursery. Control: a confirm with room in the queue, and a controller
// command and a state change with no disconnect behind them. send_controller_command() takes the
// controller's cleanup_generation and seeded supported_commands; pairing_window_open() shows
// which gesture won.
TEST(ClientLifecycle, TheCommandQueueRefusesSendsButNeverALifecycleRequest) {
    enum class Call : uint8_t {
        CONFIRM,
        CANCEL,
        LEAVE,
        DISCONNECT,
        DISCONNECT_AGAIN,
        DISCONNECT_ON_TASK,
        UNPAIRED_OFF,
        CONNECT,
        SEND_COMMAND,
        TEAR_DOWN_CONTROLLER,
        TICK,
        CLOSE_ADMISSION,
        SET_UNAVAILABLE,
    };
    struct Row {
        const char* name;
        bool fill_queue;
        std::vector<Call> calls;
        bool window_open;
        std::vector<std::string> events;
        size_t attempts{0};
        bool owns_controller{false};
        /// Whether the stand-in has finished its hello exchange, so a client/state reaches it.
        bool operational{false};
    };
    const std::string user_goodbye = goodbye_event(SendspinGoodbyeReason::USER_REQUEST);
    const Row rows[] = {
        {"Control: a confirm with room in the queue", false, {Call::CONFIRM}, true, {}},
        {"a confirm behind a full queue", true, {Call::CONFIRM}, true, {}},
        {"a confirm then a cancel end cancelled", true, {Call::CONFIRM, Call::CANCEL}, false, {}},
        {"a cancel then a confirm end confirmed", true, {Call::CANCEL, Call::CONFIRM}, true, {}},
        {"a leave behind a full queue", true, {Call::LEAVE}, false, {"leave"}},
        {"a leave, a tick, then a confirm: the leave is not repeated",
         false,
         {Call::LEAVE, Call::TICK, Call::CONFIRM},
         true,
         {"leave"}},
        {"a second disconnect replaces the first's reason",
         true,
         {Call::DISCONNECT, Call::DISCONNECT_AGAIN},
         false,
         {goodbye_event(SendspinGoodbyeReason::ANOTHER_SERVER)}},
        {"a disconnect then a leave: the leave goes out first",
         true,
         {Call::DISCONNECT, Call::LEAVE},
         false,
         {"leave", user_goodbye}},
        {"unpaired access withdrawn behind a full queue",
         true,
         {Call::UNPAIRED_OFF},
         false,
         {goodbye_event(SendspinGoodbyeReason::PAIRING_REQUIRED)}},
        {"a connect_to behind a full queue opens an attempt", true, {Call::CONNECT}, false, {}, 1},
        {"a connect_to then a disconnect: the attempt is cancelled",
         false,
         {Call::CONNECT, Call::DISCONNECT},
         false,
         {user_goodbye},
         0},
        {"a disconnect then a connect_to: the attempt opens after the goodbye",
         false,
         {Call::DISCONNECT, Call::CONNECT},
         false,
         {user_goodbye},
         1},
        {"Control: a controller command is sent",
         false,
         {Call::SEND_COMMAND},
         false,
         {"command"},
         0,
         true},
        {"a controller command queued before a disconnect is not sent",
         false,
         {Call::SEND_COMMAND, Call::DISCONNECT},
         false,
         {user_goodbye},
         0,
         true},
        {"a controller command validated before its owner was torn down is not sent",
         false,
         {Call::SEND_COMMAND, Call::TEAR_DOWN_CONTROLLER},
         false,
         {},
         0,
         true},
        {"Control: a state change is published",
         false,
         {Call::SET_UNAVAILABLE},
         false,
         {"state"},
         0,
         false,
         true},
        {"a state change published before a disconnect is not sent",
         false,
         {Call::SET_UNAVAILABLE, Call::DISCONNECT},
         false,
         {user_goodbye},
         0,
         false,
         true},
        {"a disconnect only the final tick sees: the shutdown goodbye instead",
         false,
         {Call::DISCONNECT, Call::CLOSE_ADMISSION},
         false,
         {goodbye_event(SendspinGoodbyeReason::SHUTDOWN)}},
        {"a disconnect applied before admission closed: no second goodbye at the final tick",
         false,
         {Call::DISCONNECT_ON_TASK, Call::CLOSE_ADMISSION},
         false,
         {user_goodbye}},
    };
    const ClientCommandControllerObject play{.command = SendspinControllerCommand::PLAY};
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SilentListener silent;
        ASSERT_NE(silent.port(), 0);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ControllerRole& controller = client.add_controller();
        client.set_unpaired_access_enabled(true);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        manager.liveness_timeout_us_ = 0;
        auto conn = std::make_shared<RecordingConnection>();
        conn->apply_server_activate({}, ActiveRoles{"player@v1", "controller@v1"},
                                    std::nullopt, std::nullopt);
        conn->set_client_hello_sent(row.operational);
        conn->set_server_hello_received(row.operational);
        // A clock measurement, which the client/state waits for.
        conn->time_filter().update(0, 1000, platform_time_us());
        manager.install_admitted(
            conn, row.owns_controller ? role_mask_bit(SendspinRole::CONTROLLER) : 0);
        auto offer_play = [&controller] {
            controller.impl_->supported_commands =
                (controller.impl_->cleanup_generation.load() << 16) |
                (1U << static_cast<uint8_t>(SendspinControllerCommand::PLAY));
        };
        offer_play();
        // The stamp send_command() passes along with a command it validated.
        auto current_stamp = [&controller] {
            return static_cast<uint16_t>(controller.impl_->cleanup_generation.load());
        };

        if (row.fill_queue) {
            for (size_t i = 0; i < ProtocolTask::CONSUMER_COMMAND_BURST; ++i) {
                ASSERT_TRUE(client.send_controller_command(play, current_stamp()))
                    << "request " << i;
            }
            EXPECT_FALSE(client.send_controller_command(play, current_stamp()))
                << "a send past the consumer burst must be refused";
            EXPECT_FALSE(controller.send_command(play))
                << "a controller command past the consumer burst must be refused";
        }
        for (const Call call : row.calls) {
            switch (call) {
                case Call::CONFIRM:
                    client.confirm_pairing_window();
                    break;
                case Call::CANCEL:
                    client.cancel_pairing_window();
                    break;
                case Call::LEAVE:
                    client.leave();
                    break;
                case Call::DISCONNECT:
                    client.disconnect(SendspinGoodbyeReason::USER_REQUEST);
                    break;
                case Call::DISCONNECT_AGAIN:
                    client.disconnect(SendspinGoodbyeReason::ANOTHER_SERVER);
                    break;
                case Call::DISCONNECT_ON_TASK:
                    // The task applying a disconnect before admission closes.
                    manager.disconnect(SendspinGoodbyeReason::USER_REQUEST);
                    break;
                case Call::UNPAIRED_OFF:
                    client.set_unpaired_access_enabled(false);
                    break;
                case Call::CONNECT:
                    client.connect_to(loopback_url(silent.port()));
                    break;
                case Call::SEND_COMMAND:
                    ASSERT_TRUE(controller.send_command(play));
                    break;
                case Call::TEAR_DOWN_CONTROLLER:
                    // The bump a switchover's cleanup() makes before it admits the new owner.
                    controller.impl_->cleanup_generation.fetch_add(1);
                    break;
                case Call::TICK:
                    (void) client.protocol_tick();
                    break;
                case Call::CLOSE_ADMISSION:
                    // What stop() does before the final tick it joins.
                    manager.close_admission();
                    break;
                case Call::SET_UNAVAILABLE:
                    client.set_available(false);
                    break;
            }
        }

        (void) client.protocol_tick();
        EXPECT_EQ(manager.pairing_window_open(), row.window_open);
        EXPECT_EQ(conn->events, row.events);
        EXPECT_EQ(manager.nursery_.size(), row.attempts) << "outbound attempts in the nursery";
        EXPECT_TRUE(manager.reaping_.empty()) << "an attempt was opened and then released";
        (void) client.protocol_tick();
        EXPECT_EQ(conn->events, row.events) << "a second tick applied a request again";

        // The drained queue takes sends again.
        offer_play();
        EXPECT_TRUE(controller.send_command(play));
        EXPECT_TRUE(client.send_controller_command(play, current_stamp()));

        silent.close();
        client.stop();
        EXPECT_FALSE(client.send_controller_command(play, current_stamp()))
            << "a stopped client refuses";
    }
}

// A disconnect frees the nursery slots it goodbyes before the accept queued with it is taken.
// The nursery holds connected inbound stand-ins whose client/init went out, as accept() leaves
// one; one tick takes the posted disconnect and the queued accept, requests first. The test
// thread plays the protocol task. An admitted newcomer is sent client/init, a refused one
// nothing. The no-disconnect control keeps the capacity check live.
TEST(ClientLifecycle, AnAcceptBehindADisconnectFindsTheNurserySlotsItFreed) {
    struct Row {
        const char* name;
        size_t occupants;
        bool disconnect;
        bool admitted;
    };
    const Row rows[] = {
        {"a full nursery behind a disconnect: admitted", ConnectionManager::NURSERY_CAPACITY, true,
         true},
        {"Control: a full nursery with no disconnect: refused", ConnectionManager::NURSERY_CAPACITY,
         false, false},
        {"Control: room in the nursery behind a disconnect: admitted",
         ConnectionManager::NURSERY_CAPACITY - 1, true, true},
    };
    const std::string user_goodbye = goodbye_event(SendspinGoodbyeReason::USER_REQUEST);
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;

        std::vector<std::shared_ptr<RecordingConnection>> occupants;
        for (size_t i = 0; i < row.occupants; ++i) {
            auto occupant = std::make_shared<RecordingConnection>();
            // Inside its establish window, as accept() starts it, so the nursery scan keeps it.
            occupant->set_provisional_time_us(platform_time_us());
            manager.nursery_.push_back(NurseryEntry{.conn = occupant, .client_init_sent = true});
            occupants.push_back(occupant);
        }
        if (row.disconnect) {
            client.disconnect(SendspinGoodbyeReason::USER_REQUEST);
        }
        auto newcomer = std::make_shared<RecordingConnection>();
        // What the delivery sets (json_arena()) before it queues the accept, for the
        // client/init accept() sends.
        newcomer->set_json_arena(manager.json_arena());
        ProtocolCommand command;
        command.type = ProtocolCommandType::ACCEPT_CONNECTION;
        command.connection = newcomer;
        ASSERT_TRUE(client.protocol_task_->push_command(std::move(command)));

        (void) client.protocol_tick();
        EXPECT_EQ(newcomer->events,
                  row.admitted ? std::vector<std::string>{"init"} : std::vector<std::string>{});
        for (const auto& occupant : occupants) {
            EXPECT_EQ(occupant->events, row.disconnect ? std::vector<std::string>{user_goodbye}
                                                       : std::vector<std::string>{});
        }

        client.stop();
    }
}

// is_connected() is raised only at the end of a tick, after every handler of that tick has run,
// so a thread that sees it true also sees the tick's whole effect (the published slots and the
// events it queued for the drain): a connection admitted (install_admitted(), which refreshes
// the published slots mid-handler) and made operational (on_handshake_complete()) reads as not
// yet connected until the tick ends. A loss lowers the flag at once, without a tick: the drop row
// refreshes and reads false. is_paired() follows the same connection: true for this LONG_TERM
// session, false once it is dropped, and still true while a re-handshake awaits its
// server/activate, when is_connected() already reads false. The test thread plays the protocol
// task. The stand-in has its hellos and its activation done; the liveness check is off. Each step
// (on_handshake_complete(), a drop, a re-handshake's first_activate_received_ and
// refresh_published_state()) is called directly, so is_connected() is read between it and the
// end of the tick, where no public call stops.
TEST(ClientLifecycle, TheConnectedFlagRisesOnlyAtTheEndOfTheTick) {
    enum class Then : uint8_t { NOTHING, DROP, REHANDSHAKE };
    struct Case {
        const char* what;
        Then then;
    };
    const Case cases[] = {
        {"Control: an admission raises it", Then::NOTHING},
        {"a drop lowers the flag without a tick", Then::DROP},
        {"a re-handshake lowers it until its server/activate", Then::REHANDSHAKE},
    };
    for (const Case& c : cases) {
        SCOPED_TRACE(c.what);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        manager.liveness_timeout_us_ = 0;
        auto conn = std::make_shared<StubConnection>();
        conn->set_noise_handshake_result(id_text("server"), PskCategory::LONG_TERM, id_text("psk"));
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        conn->apply_server_activate({SendspinActivity::PLAYBACK}, ActiveRoles{},
                                    std::nullopt, std::nullopt);

        manager.install_admitted(conn, 0);
        EXPECT_FALSE(client.is_connected()) << "raised by the refresh inside the handler";
        client.on_handshake_complete(conn.get());
        EXPECT_FALSE(client.is_connected()) << "raised before the tick ended";
        (void) client.protocol_tick();
        ASSERT_TRUE(client.is_connected()) << "the end of the tick did not raise it";
        EXPECT_TRUE(client.is_paired()) << "the LONG_TERM session read as unpaired";

        if (c.then == Then::DROP) {
            manager.drop_connection(conn.get(), std::nullopt);
            EXPECT_FALSE(client.is_connected()) << "a loss waited for the end of a tick";
            EXPECT_FALSE(client.is_paired()) << "the dropped session still read as paired";
        } else if (c.then == Then::REHANDSHAKE) {
            // What handle_noise_rehandshake() leaves: the same LONG_TERM session, not yet
            // re-activated.
            conn->first_activate_received_ = false;
            manager.refresh_published_state();
            EXPECT_FALSE(client.is_connected()) << "connected before the re-activation";
            (void) client.protocol_tick();
            EXPECT_FALSE(client.is_connected()) << "a tick raised it before the re-activation";
            EXPECT_TRUE(client.is_paired())
                << "the session awaiting re-activation read as unpaired";
            conn->apply_server_activate({SendspinActivity::PLAYBACK}, ActiveRoles{}, std::nullopt,
                                        std::nullopt);
            (void) client.protocol_tick();
            EXPECT_TRUE(client.is_connected()) << "the re-activation did not raise it";
        }
        client.stop();
    }
}

// ============================================================================
// The protocol task's next deadline
// ============================================================================

// SendspinTimeBurst::ms_until_due() is the burst's part of the protocol task's wait: the next
// burst's start, the deadline of the message in flight, or 0 when loop() has work now. The burst's
// state (burst_index_, next_burst_due_time_, pending_embedded_, current_message_deadline_,
// pending_burst_completed_) is staged directly; loop() moves it through these states over real
// time.
TEST(NextDeadline, TheTimeBurstReportsItsNextStep) {
    struct Row {
        const char* name;
        uint8_t burst_index;
        int64_t next_due_ms;
        int64_t pending;
        int64_t deadline_ms;
        bool completed;
        uint32_t expected_ms;
    };
    constexpr int64_t NOW_MS = 1'000'000;
    constexpr uint8_t SIZE = 8;
    constexpr int64_t INTERVAL_MS = 800;
    const Row rows[] = {
        {"between bursts", SIZE, NOW_MS + 300, 0, 0, false, 300},
        {"Control: the next burst is due", SIZE, NOW_MS, 0, 0, false, 0},
        {"a message in flight waits for its deadline", 3, NOW_MS + INTERVAL_MS, 42, NOW_MS + 50,
         false, 50},
        {"Control: ready to send the next message", 3, NOW_MS + INTERVAL_MS, 0, 0, false, 0},
        {"a completed burst is reported at once", SIZE, NOW_MS + INTERVAL_MS, 0, 0, true, 0},
        {"a far interval clamps short of NO_DEADLINE", SIZE, NOW_MS + (1LL << 40), 0, 0, false,
         ProtocolTask::NO_DEADLINE - 1},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        SendspinTimeBurst burst;
        burst.configure(SIZE, INTERVAL_MS);
        burst.burst_index_ = row.burst_index;
        burst.next_burst_due_time_ = row.next_due_ms;
        burst.pending_embedded_ = row.pending;
        burst.current_message_deadline_ = row.deadline_ms;
        burst.pending_burst_completed_ = row.completed;
        EXPECT_EQ(burst.ms_until_due(NOW_MS), row.expected_ms);
    }
}

/// Network provider that never reports ready, so the WebSocket server stays down.
class OfflineNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        return false;
    }
};

/// Network provider that records the threads it is called on, reporting the network ready once
/// the test sets `ready`.
class ThreadRecordingNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        std::lock_guard<std::mutex> lock(this->mutex);
        this->callers.push_back(std::this_thread::get_id());
        return this->ready.load();
    }

    std::atomic<bool> ready{false};
    std::mutex mutex;
    std::vector<std::thread::id> callers;
};

// The network provider is called on the main loop only, by start() and loop(), never by the
// protocol task while the server waits for the network. The provider reports the network down
// through start() and a run of loop() calls, while the protocol task runs its first ticks, then
// up: a later loop() finds it and wakes the task, which starts the server with no timer of its
// own. Every call the provider saw is on the test thread: the calling thread is the contract under
// test, since a call off the main loop races the platform state the provider reads and has no
// other observable outcome. Control: the provider was called, by start() and by loop().
TEST(ClientLifecycle, TheNetworkProviderIsCalledOnTheMainLoopOnly) {
    ThreadRecordingNetworkProvider network;
    SendspinClient client(make_config(NETWORK_PROVIDER_TEST_PORT));
    client.set_network_provider(&network);
    ASSERT_TRUE(client.start());
    const std::thread::id main_loop = std::this_thread::get_id();
    size_t start_calls = 0;
    {
        std::lock_guard<std::mutex> lock(network.mutex);
        start_calls = network.callers.size();
    }
    EXPECT_EQ(start_calls, 1U) << "Control: start() did not poll the provider";

    pump_for(client, 100);
    EXPECT_FALSE(port_accepts(NETWORK_PROVIDER_TEST_PORT));
    network.ready = true;
    pump_until(client, [&] { return port_accepts(NETWORK_PROVIDER_TEST_PORT); });
    client.stop();

    std::lock_guard<std::mutex> lock(network.mutex);
    EXPECT_GT(network.callers.size(), start_calls) << "Control: loop() did not poll the provider";
    for (const std::thread::id caller : network.callers) {
        EXPECT_EQ(caller, main_loop) << "the provider was called off the main loop";
    }
}

// With accept_inbound_connections off the client never listens, yet connect_to() still dials.
// Control: the default listens on the configured port.
TEST(ClientLifecycle, TurningOffInboundConnectionsLeavesOnlyConnectTo) {
    struct Row {
        const char* name;
        bool accept_inbound;
    };
    const Row rows[] = {
        {"off: nothing listens", false},
        {"Control: on: the server listens", true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClientConfig config = make_config(INBOUND_OFF_TEST_PORT);
        config.accept_inbound_connections = row.accept_inbound;
        SendspinClient client(std::move(config));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        pump_for(client, 100);
        EXPECT_EQ(port_accepts(INBOUND_OFF_TEST_PORT), row.accept_inbound);

        SilentListener silent;
        ASSERT_NE(silent.port(), 0);
        client.connect_to(loopback_url(silent.port()));
        const int fd = silent.accept_connection();
        EXPECT_GE(fd, 0) << "connect_to() did not dial";
        // Ends the handshake at once, so the destructor does not wait out its timeout.
        if (fd >= 0) {
            ::close(fd);
        }
        silent.close();
        pump_for(client, 100);
        client.stop();
    }
}

// ConnectionManager::tick() returns the milliseconds until the earliest of its timers, one row per
// timer, so the protocol task sleeps exactly until the next one is due; with none armed it
// returns NO_DEADLINE and the task waits for a wake alone. The Control rows hold a connection, or
// a server the network keeps down (the main loop wakes the task when the network comes up, so
// there is nothing to poll), whose timer is not armed; the running host server in the first has no
// upgrade reap to report (the ESP server's reap deadline, SendspinWsServer::tick(), only builds
// for ESP). The test thread plays the protocol task and stages each timer directly against a
// fixed clock (pairing_window_open_until_us_, ws_server_start_retry_time_us_, and the stand-in's
// first_activate_received_ and last_receive_time_us_).
TEST(NextDeadline, TheTickReportsTheEarliestTimer) {
    constexpr int64_t NOW_US = 3LL << 32;
    constexpr int64_t LIVENESS_US = 30'000'000;
    enum class Stage : uint8_t {
        NOTHING,
        ADMITTED_UNARMED,
        LIVENESS,
        REPROVE,
        ATTEMPT,
        NURSERY,
        WINDOW,
        WINDOW_AND_LIVENESS,
        NETWORK_DOWN,
        SERVER_RETRY,
    };
    struct Row {
        const char* name;
        Stage stage;
        uint32_t expected_ms;
    };
    const Row rows[] = {
        {"Control: nothing armed", Stage::NOTHING, ProtocolTask::NO_DEADLINE},
        {"Control: an admitted connection with no timer armed", Stage::ADMITTED_UNARMED,
         ProtocolTask::NO_DEADLINE},
        {"the liveness timeout, a second of silence in", Stage::LIVENESS,
         static_cast<uint32_t>((LIVENESS_US - 1'000'000) / 1000)},
        {"the re-prove deadline", Stage::REPROVE, static_cast<uint32_t>(REPROVE_TIMEOUT_US / 1000)},
        {"the pairing attempt deadline", Stage::ATTEMPT, 2000},
        {"the nursery establish deadline", Stage::NURSERY,
         static_cast<uint32_t>(NURSERY_ESTABLISH_TIMEOUT_US / 1000)},
        {"the pairing window", Stage::WINDOW, 5000},
        {"the earliest of two", Stage::WINDOW_AND_LIVENESS, 5000},
        {"Control: the server down for the network", Stage::NETWORK_DOWN,
         ProtocolTask::NO_DEADLINE},
        {"the server start retry", Stage::SERVER_RETRY, 3000},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider online;
        OfflineNetworkProvider offline;
        SendspinClient client(make_config(0));
        const bool server_down =
            row.stage == Stage::NETWORK_DOWN || row.stage == Stage::SERVER_RETRY;
        if (server_down) {
            client.set_network_provider(&offline);
        } else {
            client.set_network_provider(&online);
        }
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        manager.liveness_timeout_us_ = 0;

        auto conn = std::make_shared<StubConnection>();
        conn->last_receive_time_us_.store(static_cast<uint32_t>(NOW_US));
        switch (row.stage) {
            case Stage::NOTHING:
            case Stage::NETWORK_DOWN:
                break;
            case Stage::ADMITTED_UNARMED:
                manager.install_admitted(conn, 0);
                break;
            case Stage::LIVENESS:
                manager.liveness_timeout_us_ = LIVENESS_US;
                conn->last_receive_time_us_.store(static_cast<uint32_t>(NOW_US - 1'000'000));
                manager.install_admitted(conn, 0);
                break;
            case Stage::REPROVE:
                conn->set_provisional_time_us(NOW_US);
                manager.install_admitted(conn, 0);
                break;
            case Stage::ATTEMPT:
                conn->first_activate_received_ = true;
                conn->pairing_session().attempt_deadline_us = NOW_US + 2'000'000;
                manager.install_admitted(conn, 0);
                break;
            case Stage::NURSERY:
                conn->set_provisional_time_us(NOW_US);
                manager.nursery_.push_back(NurseryEntry{.conn = conn});
                break;
            case Stage::WINDOW:
                manager.pairing_window_open_until_us_ = NOW_US + 5'000'000;
                break;
            case Stage::WINDOW_AND_LIVENESS:
                manager.liveness_timeout_us_ = LIVENESS_US;
                manager.install_admitted(conn, 0);
                manager.pairing_window_open_until_us_ = NOW_US + 5'000'000;
                break;
            case Stage::SERVER_RETRY:
                manager.ws_server_start_retry_time_us_ = NOW_US + 3'000'000;
                break;
        }

        EXPECT_EQ(manager.tick(NOW_US), row.expected_ms);
        EXPECT_FALSE(conn->inbound_gate().is_detached()) << "nothing was due, yet it was dropped";
        manager.pairing_window_open_until_us_ = 0;
        client.stop();
    }
}

// An admitted connection's message longer than the ring takes waits in its fallback buffer until
// the ring item it wrote first has been taken. The tick whose ring pass takes that item finds the
// message due and asks to run again at once (it returns 0), so the next tick processes it without
// waiting for an unrelated wake; left waiting, the transport would drop the connection's next
// messages once its InboundGate::WRITABLE_WAIT_MS ran out. The Control row's second message fits
// the ring: nothing waits and the tick has no deadline. The client runs with no roles, so its ring
// is sized for JSON, and the stand-in has no Noise session, so the receive pass drops both
// messages unread; what is under test is when the pending message is taken. The stand-in's
// transport side (begin_inbound_message(), end_inbound_message()) writes into inbound_ring_.
TEST(NextDeadline, AFallbackMessageHeldBehindARingItemRunsTheNextTickAtOnce) {
    struct Row {
        const char* name;
        size_t extra_len;  // added to the ring's max_message_bytes()
        uint32_t first_tick;
    };
    const Row rows[] = {
        {"Control: the second message fits the ring", 0, ProtocolTask::NO_DEADLINE},
        {"the second message is longer than the ring takes", 1, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        client.connection_manager_->liveness_timeout_us_ = 0;

        auto conn = std::make_shared<StubConnection>();
        conn->attach_inbound(client.inbound_ring_.get(), client.protocol_task_.get());
        client.connection_manager_->install_admitted(conn, 0);
        InboundGate& gate = conn->inbound_gate();

        // The transport side: a ring item, then the second message.
        const auto receive = [&](size_t len) {
            const auto target = conn->begin_inbound_message(len, false);
            ASSERT_EQ(target.route, SendspinConnection::InboundRoute::RECEIVE);
            std::memset(target.data, 0x5A, len);
            conn->end_inbound_message(true, platform_time_us());
        };
        receive(3);
        receive(client.inbound_ring_->max_message_bytes() + row.extra_len);
        EXPECT_EQ(gate.has_pending_message(), row.extra_len > 0);

        EXPECT_EQ(client.protocol_tick(), row.first_tick);
        EXPECT_EQ(gate.in_flight(), 0U) << "the ring pass left an item untaken";
        EXPECT_EQ(gate.has_pending_message(), row.extra_len > 0)
            << "the fallback message overtook the ring item ahead of it";

        (void)client.protocol_tick();
        EXPECT_FALSE(gate.has_pending_message()) << "the next tick left the message waiting";
        EXPECT_TRUE(gate.may_write());
        client.stop();
    }
}

// ============================================================================
// The main-loop teardown half
// ============================================================================

/// Records the callbacks of the roles that hold main-loop state, in the order they fire: "clear"
/// for a role's clear (the controller, metadata and color clears, the player's and the
/// visualizer's stream end, artwork's clear of channel 0), or "state <n>" for a state carrying n
/// (the controller's volume, the metadata year, the color's primary red, the player's volume or
/// its stream's sample rate in kHz, the visualizer stream's rate_max, the artwork channel
/// displayed). Main loop only, as every one of these callbacks is.
class StateRoleLog : public ControllerRoleListener,
                     public MetadataRoleListener,
                     public ColorRoleListener,
                     public PlayerRoleListener,
                     public VisualizerRoleListener,
                     public ArtworkRoleListener,
                     public SendspinClientListener {
public:
    /// Runs `during_time_sync`, once: drain_inbox() reports the time sync after the catch-up that
    /// heads it and before it reads the event ring.
    void on_time_sync_updated(float /*error*/) override {
        if (this->during_time_sync) {
            std::exchange(this->during_time_sync, nullptr)();
        }
    }
    void on_controller_state(const ServerStateControllerObject& state) override {
        this->calls.push_back("state " + std::to_string(state.volume));
    }
    void on_controller_state_clear() override {
        this->calls.push_back("clear");
    }
    void on_track_metadata(const TrackMetadata& metadata) override {
        this->calls.push_back("state " + std::to_string(metadata.year.value_or(0)));
    }
    void on_metadata_clear() override {
        this->calls.push_back("clear");
    }
    void on_color(const ServerColorStateObject& color) override {
        this->calls.push_back("state " + std::to_string(color.primary.value_or(RgbColor{})[0]));
    }
    void on_color_clear() override {
        this->calls.push_back("clear");
    }
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                           uint32_t /*timeout_ms*/) override {
        return pcm.size();
    }
    void on_stream_start() override {
        // The stream stream_info() reports is applied before this callback fires.
        const std::optional<PlayerStreamInfo> stream = this->player->stream_info();
        const uint32_t rate = stream.has_value() ? stream->sample_rate : 0;
        this->calls.push_back("state " + std::to_string(rate / 1000));
    }
    void on_stream_end() override {
        this->calls.push_back("clear");
    }
    void on_volume_changed(uint8_t volume) override {
        this->calls.push_back("state " + std::to_string(volume));
    }
    void on_visualizer_stream_started(const VisualizerStream& stream) override {
        this->visualizer_rate = static_cast<uint8_t>(stream.rate_max);
        this->calls.push_back("state " + std::to_string(stream.rate_max));
    }
    void on_visualizer_stream_end() override {
        this->visualizer_rate = 0;
        this->calls.push_back("clear");
    }
    void on_image_display(uint8_t slot, uint32_t /*lateness_ms*/) override {
        this->artwork_shown = slot;
        this->calls.push_back("state " + std::to_string(slot));
    }
    // A teardown clears every configured channel; one entry stands for the set.
    void on_image_clear(uint8_t slot) override {
        if (slot == 0) {
            this->artwork_shown = 0;
            this->calls.push_back("clear");
        }
    }

    std::vector<std::string> calls;
    std::function<void()> during_time_sync;
    PlayerRole* player{nullptr};
    uint8_t visualizer_rate{0};  ///< The started stream's rate_max, 0 once it ended
    uint8_t artwork_shown{0};    ///< The channel last displayed, 0 once cleared
};

/// One role with main-loop state, reached the way the protocol task (or, for artwork, the decode
/// thread) and the main loop reach it. `admit` is what the next connection's message produces
/// (the handler a server/state, server/command or stream/start reaches on the protocol task, or
/// the decode thread's display hand-off), `restore` writes the role's slot with an explicit stamp
/// (the payload a drain holds when it took the slot on the far side of a teardown) and, for a
/// role whose payload rides its STREAM_START, queues that START with the same stamp, `drain` is
/// the role's step of drain_inbox(), and `applied` the state the role holds afterwards (0 when
/// cleared). Each value is a state's identifying number. `has_clear` is false for the player's
/// commands, device state a teardown keeps (`keeps_state`), so its rows expect no clear and A's
/// value where a teardown clears.
struct StateRoleAccess {
    const char* name;
    void (*admit)(SendspinClient&, uint8_t value);
    void (*restore)(SendspinClient&, uint8_t value, uint32_t generation);
    void (*teardown)(SendspinClient&);
    void (*drain)(SendspinClient&);
    uint32_t (*generation)(SendspinClient&);
    uint8_t (*applied)(SendspinClient&, const StateRoleLog&);
    bool has_clear;
    bool keeps_state;
};

ControllerStatePayload controller_state_with(uint8_t value) {
    ControllerStatePayload state;
    state.volume = value;
    return state;
}

/// Hands the metadata role's slot a state whose year is `value`, due at once, stamped with
/// `generation`.
void hand_over_metadata_state(SendspinClient& c, uint8_t value, uint32_t generation) {
    c.metadata_->impl_->event_state->slot.arrive(
        [value](MetadataStateBuffer& place) {
            place.payload = MetadataStatePayload{.year = value};  // Timestamp 0: due at once
        },
        generation);
}

/// The metadata role's handler for a state whose year is `value`, due at once.
void handle_metadata_state(SendspinClient& c, uint8_t value) {
    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, R"({"payload":{"metadata":{"timestamp":0,"year":)" +
                                          std::to_string(value) + "}}}"));
    c.metadata_->impl_->handle_server_state(doc.as<JsonObject>());
}

ServerColorStateObject color_state_with(uint8_t value) {
    ServerColorStateObject state;  // Timestamp 0: due at once
    state.primary = RgbColor{value, 0, 0};
    return state;
}

/// A PCM stream whose sample rate is `value` kHz: the player's state value.
PlayerStreamParams player_stream_with(uint8_t value) {
    PlayerStreamParams params;
    params.codec = SendspinCodecFormat::PCM;
    params.sample_rate = static_cast<uint32_t>(value) * 1000;
    params.channels = 2;
    params.bit_depth = 16;
    return params;
}

ServerCommandMessage player_volume_with(uint8_t value) {
    ServerPlayerCommandObject player_cmd;
    player_cmd.command = SendspinPlayerCommand::VOLUME;
    player_cmd.volume = value;
    ServerCommandMessage cmd;
    cmd.player = player_cmd;
    return cmd;
}

VisualizerStreamPayload visualizer_stream_with(uint8_t value) {
    VisualizerStreamPayload stream;
    stream.types = {VisualizerDataType::LOUDNESS};
    stream.rate_max = value;
    return stream;
}

/// The decode thread's hand-off of a display on artwork channel `value`, due at once, under the
/// channel's current epoch.
void write_artwork_display(SendspinClient& c, uint8_t value, uint32_t generation) {
    ArtworkRole::Impl& impl = *c.artwork_->impl_;
    ArtworkDisplayUpdate delta{};
    delta.epochs[value] = impl.slot_epochs[value].load();
    delta.valid_mask = static_cast<uint8_t>(1U << value);
    impl.event_state->display_slot.merge(ArtworkRole::Impl::merge_artwork_display_update,
                                         std::move(delta), generation);
}

// Each row reaches its role's impl_ (controller_, metadata_, color_, player_, visualizer_,
// artwork_) to run a handler (handle_server_state()), write event_state's slots (artwork's
// display_slot under slot_epochs) or queue the player's STREAM_START (enqueue_stream_event()) with
// an old stamp, and read cleanup_generation and the applied state.
const StateRoleAccess STATE_ROLES[] = {
    {"controller",
     [](SendspinClient& c, uint8_t v) {
         c.controller_->impl_->handle_server_state(controller_state_with(v));
     },
     [](SendspinClient& c, uint8_t v, uint32_t g) {
         c.controller_->impl_->event_state->slot.write(controller_state_with(v), g);
     },
     [](SendspinClient& c) { c.controller_->impl_->cleanup(); },
     [](SendspinClient& c) { c.controller_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.controller_->impl_->cleanup_generation.load(); },
     [](SendspinClient& c, const StateRoleLog&) {
         return c.controller_->impl_->controller_state.volume;
     },
     true, false},
    {"metadata", handle_metadata_state, hand_over_metadata_state,
     [](SendspinClient& c) { c.metadata_->impl_->cleanup(); },
     [](SendspinClient& c) { c.metadata_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.metadata_->impl_->cleanup_generation.load(); },
     [](SendspinClient& c, const StateRoleLog&) {
         return static_cast<uint8_t>(c.metadata_->impl_->current.payload.year.value_or(0));
     },
     true, false},
    {"color",
     [](SendspinClient& c, uint8_t v) {
         c.color_->impl_->handle_server_state(color_state_with(v));
     },
     [](SendspinClient& c, uint8_t v, uint32_t g) {
         c.color_->impl_->event_state->slot.arrive(
             [v](ServerColorStateObject& place) { place = color_state_with(v); }, g);
     },
     [](SendspinClient& c) { c.color_->impl_->cleanup(); },
     [](SendspinClient& c) { c.color_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.color_->impl_->cleanup_generation.load(); },
     [](SendspinClient& c, const StateRoleLog&) {
         return c.color_->impl_->color.primary.value_or(RgbColor{})[0];
     },
     true, false},
    {"player stream params",
     [](SendspinClient& c, uint8_t v) {
         c.player_->impl_->handle_stream_start({player_stream_with(v)});
     },
     [](SendspinClient& c, uint8_t v, uint32_t g) {
         PlayerRole::Impl& impl = *c.player_->impl_;
         impl.event_state->stream_params_slot.write(player_stream_with(v), g);
         impl.enqueue_stream_event(PlayerStreamCallbackType::STREAM_START, g, 0);
     },
     [](SendspinClient& c) { c.player_->impl_->cleanup(); },
     [](SendspinClient& c) { c.player_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.player_->impl_->cleanup_generation.load(); },
     [](SendspinClient& c, const StateRoleLog&) {
         const PlayerRole::Impl& impl = *c.player_->impl_;
         if (!impl.stream_active) {
             return uint8_t{0};
         }
         return static_cast<uint8_t>(impl.stream_info.sample_rate / 1000);
     },
     true, false},
    {"player command",
     [](SendspinClient& c, uint8_t v) {
         c.player_->impl_->handle_server_command(player_volume_with(v));
     },
     [](SendspinClient& c, uint8_t v, uint32_t g) {
         c.player_->impl_->event_state->command_slot.write(player_volume_with(v), g);
     },
     [](SendspinClient& c) { c.player_->impl_->cleanup(); },
     [](SendspinClient& c) { c.player_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.player_->impl_->cleanup_generation.load(); },
     [](SendspinClient& c, const StateRoleLog&) { return c.player_->impl_->volume; },
     false, true},
    {"visualizer stream config",
     [](SendspinClient& c, uint8_t v) {
         c.visualizer_->impl_->handle_stream_start(visualizer_stream_with(v));
     },
     // Writes the start notice slot (event_state->start_slot) with a notice numbered by
     // next_ordinal() and queues its STREAM_START (enqueue_stream_event()), as
     // handle_stream_start() does, with the old stamp.
     [](SendspinClient& c, uint8_t v, uint32_t g) {
         VisualizerRole::Impl& impl = *c.visualizer_->impl_;
         VisualizerStream stream;
         stream.loudness = true;
         stream.rate_max = v;
         const uint16_t ordinal = impl.next_ordinal();
         impl.event_state->start_slot.write({.stream = stream, .ordinal = ordinal});
         impl.enqueue_stream_event(VisualizerEventType::STREAM_START, g, ordinal);
     },
     [](SendspinClient& c) { c.visualizer_->impl_->cleanup(); },
     [](SendspinClient& c) { c.visualizer_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.visualizer_->impl_->cleanup_generation.load(); },
     [](SendspinClient&, const StateRoleLog& log) { return log.visualizer_rate; },
     true, false},
    {"artwork display",
     [](SendspinClient& c, uint8_t v) {
         write_artwork_display(c, v, c.artwork_->impl_->cleanup_generation.load());
     },
     write_artwork_display,
     [](SendspinClient& c) { c.artwork_->impl_->cleanup(); },
     [](SendspinClient& c) { c.artwork_->impl_->drain_events(); },
     [](SendspinClient& c) { return c.artwork_->impl_->cleanup_generation.load(); },
     [](SendspinClient&, const StateRoleLog& log) { return log.artwork_shown; },
     true, false},
};

/// A started client with every role that holds main-loop state, all reporting to `log`, whose
/// protocol task the test thread plays: role handlers and teardowns run on the test thread,
/// between the loop() calls the test makes. The player's sync task runs no thread
/// (SyncTask::stop()): its item list (inbound()) is bound to the ring the way SyncTask::start()
/// binds it, so the player's STREAM_END never waits for a thread to go idle and one loop()
/// delivers it. The visualizer's drain thread is joined (impl_->stop()), as stop() joins it, so
/// its held STREAM_END waits for no thread either.
struct StateRoleClient {
    explicit StateRoleClient(StateRoleLog& log) : client(make_config(0)) {
        this->client.set_network_provider(&this->network);
        this->client.set_listener(&log);
        this->client.add_controller().set_listener(&log);
        this->client.add_metadata().set_listener(&log);
        this->client.add_color().set_listener(&log);
        // The rates player_stream_with() marks the streams below with, besides the 48 kHz listed
        // already: a stream/start may name only a listed format.
        PlayerRoleConfig player_config = make_pcm_player_config();
        for (const uint32_t khz : {1U, 2U, 44U}) {
            player_config.audio_formats.push_back({SendspinCodecFormat::PCM, 2, khz * 1000, 16});
        }
        PlayerRole& player = this->client.add_player(std::move(player_config));
        player.set_listener(&log);
        log.player = &player;
        this->client.add_visualizer(make_visualizer_config()).set_listener(&log);
        ArtworkRoleConfig artwork;
        for (uint8_t i = 0; i < ARTWORK_MAX_SLOTS; ++i) {
            artwork.preferred_formats.push_back(
                {SendspinImageSource::ALBUM, SendspinImageFormat::JPEG, 100, 100, false});
        }
        this->client.add_artwork(std::move(artwork)).set_listener(&log);
        EXPECT_TRUE(this->client.start());
        this->client.protocol_task_->stop();
        SyncTask& sync = *this->client.player_->impl_->sync_task;
        InboundRing* ring = sync.inbound().ring();
        sync.stop();
        EXPECT_TRUE(sync.inbound().bind(ring, InboundHolder::PLAYER));
        // The drain thread joined (VisualizerRole::Impl::stop()), so a held end or clear never
        // waits for it, as the player's STREAM_END never waits for its stopped sync thread.
        this->client.visualizer_->impl_->stop();
    }
    ~StateRoleClient() {
        // Hands the list back as SyncTask::stop() would, before stop() releases the ring.
        SyncTask& sync = *this->client.player_->impl_->sync_task;
        sync.inbound().unbind();
        this->client.stop();
    }

    TestNetworkProvider network;
    SendspinClient client;
};

// The teardown reorder guarantee, per role with main-loop state: the connection that owned a
// role is dropped (the role's cleanup() on the protocol task) and the next one delivers its state
// before the main loop runs. The next drain delivers the role's clear before the new state, and
// the new state survives: it is what the role holds afterwards. A teardown nothing follows
// delivers its clear on the next loop() all the same, from the catch-up that heads every drain.
// Three rows stage the interleavings a drain meets across the threads: the teardown and the new
// state landing between that catch-up and the event ring, from the time sync callback
// (post_time_sync_error()), with an event no role takes already in the ring (the player's
// impl_->inbox) so this drain reads it; the new state taken by a role drain; and a payload of the
// torn-down connection that a drain took on the far side of the teardown, which must never be
// applied after the clear. The last two are staged by calling the role's drain step, and by writing
// the slot with the old stamp, through STATE_ROLES: no public call interleaves the threads on
// demand, and the order of the callbacks is the outcome.
TEST(TeardownReorder, AClearAlwaysPrecedesTheNextConnectionsState) {
    enum class Stage : uint8_t {
        CONTROL,
        ONE_LOOP,
        TEARDOWN_ALONE,
        AFTER_THE_HEAD_CATCH_UP,
        TAKEN_BY_THE_ROLE_DRAIN,
        STALE_ACROSS
    };
    struct Row {
        const char* name;
        Stage stage;
        std::vector<std::string> expected_calls;
        uint8_t expected_applied;
    };
    const Row rows[] = {
        {"Control: no teardown, the next state applies", Stage::CONTROL, {"state 2"}, 2},
        {"drop A, admit B, B's state, one loop()", Stage::ONE_LOOP, {"clear", "state 2"}, 2},
        {"drop A, nothing follows", Stage::TEARDOWN_ALONE, {"clear"}, 0},
        {"drop A, B's state, after the drain's catch-up", Stage::AFTER_THE_HEAD_CATCH_UP,
         {"clear", "state 2"},
         2},
        {"B's state taken by a role drain first", Stage::TAKEN_BY_THE_ROLE_DRAIN,
         {"clear", "state 2"},
         2},
        {"A's state taken across the teardown", Stage::STALE_ACROSS, {"clear"}, 0},
    };
    for (const StateRoleAccess& role : STATE_ROLES) {
        for (const Row& row : rows) {
            SCOPED_TRACE(std::string(role.name) + ": " + row.name);
            StateRoleLog log;
            StateRoleClient harness(log);
            SendspinClient& client = harness.client;

            // Connection A's state, applied.
            role.admit(client, 1);
            client.loop();
            ASSERT_EQ(log.calls, std::vector<std::string>{"state 1"});
            log.calls.clear();

            const uint32_t a_generation = role.generation(client);
            switch (row.stage) {
                case Stage::CONTROL:
                    role.admit(client, 2);
                    break;
                case Stage::ONE_LOOP:
                    role.teardown(client);
                    role.admit(client, 2);
                    break;
                case Stage::TEARDOWN_ALONE:
                    role.teardown(client);
                    break;
                case Stage::AFTER_THE_HEAD_CATCH_UP: {
                    InboxEvent unclaimed{};
                    unclaimed.type = InboxEventType::SOURCE_STREAM;  // The client has no source
                    ASSERT_TRUE(client.player_->impl_->inbox->push_event(unclaimed));
                    client.post_time_sync_error(0.0);
                    log.during_time_sync = [&role, &client] {
                        role.teardown(client);
                        role.admit(client, 2);
                    };
                    break;
                }
                case Stage::TAKEN_BY_THE_ROLE_DRAIN:
                    role.teardown(client);
                    role.admit(client, 2);
                    role.drain(client);
                    break;
                case Stage::STALE_ACROSS:
                    role.teardown(client);
                    role.restore(client, 3, a_generation);
                    role.drain(client);
                    break;
            }
            client.loop();

            std::vector<std::string> expected_calls = row.expected_calls;
            if (!role.has_clear) {
                expected_calls.erase(
                    std::remove(expected_calls.begin(), expected_calls.end(), "clear"),
                    expected_calls.end());
            }
            const uint8_t expected_applied =
                row.expected_applied == 0 && role.keeps_state ? 1 : row.expected_applied;
            EXPECT_EQ(log.calls, expected_calls);
            EXPECT_EQ(role.applied(client, log), expected_applied);
        }
    }
}

/// Logs as StateRoleLog does, then runs `during_volume`, once, from inside on_volume_changed().
class VolumeHookLog : public StateRoleLog {
public:
    void on_volume_changed(uint8_t volume) override {
        StateRoleLog::on_volume_changed(volume);
        if (this->during_volume) {
            std::exchange(this->during_volume, nullptr)();
        }
    }

    std::function<void()> during_volume;
};

// A STREAM_START takes only the stream parameters stamped with its own generation. A drain that
// holds stream A's START runs a server command's callback first, and a teardown the protocol task
// runs meanwhile, followed by the next connection's stream/start for stream B, writes B's
// parameters before A's START is processed. A's START leaves them pending (it still fires, with no
// parameters of its own left to apply, and the teardown's owed end follows), so B's
// on_stream_start() reads B's sample rate. The test thread plays the protocol task
// from inside on_volume_changed(), since no public call lands a teardown and a stream/start
// inside one callback: it calls handle_stream_start(), handle_server_command() and cleanup(),
// and the test reads stream_info. Control: without the teardown A's START reads
// A's rate.
TEST(TeardownReorder, AStreamStartTakesOnlyItsOwnStreamParams) {
    struct Row {
        const char* name;
        bool teardown;
        std::vector<std::string> expected_calls;
        uint32_t expected_rate;
    };
    const Row rows[] = {
        {"Control: no teardown, A's START reads A's rate", false, {"state 7", "state 48"}, 48000},
        {"a teardown and B's stream/start during the volume callback",
         true,
         {"state 7", "state 0", "clear", "state 44"},
         44000},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        VolumeHookLog log;
        StateRoleClient harness(log);
        SendspinClient& client = harness.client;
        PlayerRole::Impl& impl = *client.player_->impl_;
        impl.handle_stream_start({player_stream_with(48)});
        impl.handle_server_command(player_volume_with(7));
        if (row.teardown) {
            log.during_volume = [&impl] {
                impl.cleanup();
                impl.handle_stream_start({player_stream_with(44)});
            };
        }
        client.loop();
        client.loop();

        EXPECT_EQ(log.calls, row.expected_calls);
        EXPECT_EQ(impl.stream_info.sample_rate, row.expected_rate);
    }
}

// The metadata role's states wait in its ScheduledStateSlot and reach the listener through
// METADATA_TEXT_BLOCKS text blocks, one each for the slot's oldest and newest places and the main
// loop's current state, which a delivery swaps with the delivered place. So after every step the
// three name each block once, every state reaches the listener with the text it arrived with and
// in order, and the slot leaves pending the state roles/metadata/v1.md "Scheduled metadata
// updates" leaves waiting, with the main loop's copy of its deadline (pending_at()) set exactly
// while one is, once a drain has run. The rows run in order on one client whose protocol task the
// test thread plays: same-window arrivals (a third replacing the scheduled second), a pending
// state replaced by an arrival, a teardown with states pending, a state stamped before it, an
// arrival between a drain's peek and its commit (from the clear its catch-up delivers), a pending
// state that falls due in the callback of the state before it, and a restart. Reaches the role's
// private state (slot_, current, text_of(), fill_place(), arrive(), cleanup_generation,
// drain_events()) because which block each place names and which state waits show nowhere else
// before a deadline the test never reaches; the primary clock is installed by hand, so a
// scheduled state waits for its deadline without a server.
TEST(MetadataSlot, ThreeBlocksCarryEveryStateToTheListenerInOrder) {
    struct TitleLog : MetadataRoleListener {
        void on_track_metadata(const TrackMetadata& metadata) override {
            this->titles.emplace_back(metadata.title.value_or(""));
            if (this->on_title) {
                std::exchange(this->on_title, nullptr)(this->titles.back());
            }
        }
        void on_metadata_clear() override {
            ++this->clears;
            if (this->on_clear) {
                std::exchange(this->on_clear, nullptr)();
            }
        }
        std::vector<std::string> titles;
        int clears{0};
        std::function<void(const std::string&)> on_title;
        std::function<void()> on_clear;
    };
    enum class Step : uint8_t {
        DUE,                // A state due at once arrives
        SCHEDULED,          // A state an hour ahead arrives
        STALE,              // A due state stamped before the last teardown arrives
        DRAIN,              // A main-loop tick
        DRAIN_ARRIVING,     // The role's drain, a scheduled state arriving from the clear it
                            // catches up on, between its peek and its commit
        DRAIN_FALLING_DUE,  // A tick whose first callback brings every scheduled state due
        CLEANUP,            // The protocol task's teardown
        RESTART,
    };
    struct Row {
        const char* what;
        Step step;
        const char* title;
        std::vector<std::string> delivered;  // Titles the step hands the listener, in order
        const char* pending;                 // The pending state's title, nullptr when none
        int clears;
    };
    const Row rows[] = {
        {"Control: a due state arrives", Step::DUE, "A", {}, nullptr, 0},
        {"Control: and is applied", Step::DRAIN, nullptr, {"A"}, nullptr, 0},
        {"a due state", Step::DUE, "B", {}, nullptr, 0},
        {"a scheduled one behind it", Step::SCHEDULED, "C", {}, nullptr, 0},
        {"a third replaces the second", Step::SCHEDULED, "D", {}, nullptr, 0},
        {"the drain applies the first and the third waits", Step::DRAIN, nullptr, {"B"}, "D", 0},
        {"Control: and goes on waiting", Step::DRAIN, nullptr, {}, "D", 0},
        {"a due state replaces the pending one", Step::DUE, "E", {}, nullptr, 0},
        {"a scheduled one behind it", Step::SCHEDULED, "F", {}, nullptr, 0},
        {"the drain applies it and the scheduled one waits", Step::DRAIN, nullptr, {"E"}, "F", 0},
        {"a due state replaces the pending one again", Step::DUE, "G", {}, nullptr, 0},
        {"a scheduled one behind it", Step::SCHEDULED, "H", {}, nullptr, 0},
        {"a teardown with both held", Step::CLEANUP, nullptr, {}, nullptr, 0},
        {"the drain delivers the clear alone", Step::DRAIN, nullptr, {}, nullptr, 1},
        {"a scheduled state after it", Step::SCHEDULED, "J", {}, nullptr, 1},
        {"waits", Step::DRAIN, nullptr, {}, "J", 1},
        {"a state stamped before the teardown", Step::STALE, "K", {}, "J", 1},
        {"is dropped, and the pending one goes on waiting", Step::DRAIN, nullptr, {}, "J", 1},
        {"a teardown", Step::CLEANUP, nullptr, {}, nullptr, 1},
        {"a due state after it", Step::DUE, "L", {}, nullptr, 1},
        {"a scheduled one arriving mid-drain is seen by a fresh peek", Step::DRAIN_ARRIVING, "M",
         {"L"}, "M", 2},
        {"a due state replaces the pending one", Step::DUE, "N", {}, nullptr, 2},
        {"a scheduled one behind it", Step::SCHEDULED, "O", {}, nullptr, 2},
        {"falling due in the first callback, it follows in the same tick", Step::DRAIN_FALLING_DUE,
         nullptr, {"N", "O"}, nullptr, 2},
        {"a scheduled state", Step::SCHEDULED, "R", {}, nullptr, 2},
        {"waits", Step::DRAIN, nullptr, {}, "R", 2},
        {"a restart drops it", Step::RESTART, nullptr, {}, nullptr, 3},
        {"a due state after it", Step::DUE, "S", {}, nullptr, 3},
        {"is applied", Step::DRAIN, nullptr, {"S"}, nullptr, 3},
    };

    TitleLog log;
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    client.add_metadata().set_listener(&log);
    MetadataRole::Impl& impl = *client.metadata_->impl_;
    // The primary clock, in sync with the client's; `offset` moves the server's clock ahead.
    const auto set_clock = [&client](double offset) {
        ConnectionManager& manager = *client.connection_manager_;
        std::lock_guard<std::mutex> lock(manager.published_mutex_);
        manager.published_.primary_slot = 0;
        manager.published_.clocks[0] =
            TimeTransform{.offset = offset, .last_update = platform_time_us(), .synced = true};
    };
    const auto start = [&client, &set_clock] {
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        set_clock(0.0);
    };
    start();
    const int64_t hour = 3600 * static_cast<int64_t>(US_PER_SECOND);
    const int64_t scheduled_at = platform_time_us() + hour;
    const auto state_json = [](const char* title, int64_t timestamp) {
        return R"({"payload":{"metadata":{"timestamp":)" + std::to_string(timestamp) +
               R"(,"title":")" + title + R"("}}})";
    };
    // The protocol task's handler, for a state carrying `title`.
    const auto arrive = [&impl, &state_json](const char* title, int64_t timestamp) {
        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, state_json(title, timestamp)));
        ASSERT_EQ(impl.handle_server_state(doc.as<JsonObject>()), ParseOutcome::PARSED);
    };
    uint32_t before_teardown = 0;
    std::vector<std::string> delivered;

    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        switch (row.step) {
            case Step::DUE:
                arrive(row.title, 1);
                break;
            case Step::SCHEDULED:
                arrive(row.title, scheduled_at);
                break;
            case Step::STALE: {
                JsonDocument doc;
                ASSERT_FALSE(deserializeJson(doc, state_json(row.title, 1)));
                MetadataStateView parsed;
                ASSERT_EQ(process_server_state_metadata(doc.as<JsonObject>(), impl.layout.kept,
                                                        &parsed),
                          ParseOutcome::PARSED);
                impl.event_state->slot.arrive(
                    [&impl, &parsed](MetadataStateBuffer& place) {
                        impl.fill_place(place, parsed);
                    },
                    before_teardown);
                break;
            }
            case Step::DRAIN:
                client.loop();
                break;
            case Step::DRAIN_ARRIVING:
                log.on_clear = [&arrive, &row, scheduled_at] { arrive(row.title, scheduled_at); };
                impl.drain_events();
                break;
            case Step::DRAIN_FALLING_DUE:
                log.on_title = [&set_clock](const std::string&) {
                    set_clock(2.0 * static_cast<double>(hour));
                };
                client.loop();
                set_clock(0.0);
                break;
            case Step::CLEANUP:
                before_teardown = impl.cleanup_generation.load();
                impl.cleanup();
                break;
            case Step::RESTART:
                client.stop();
                start();
                break;
        }

        delivered.insert(delivered.end(), row.delivered.begin(), row.delivered.end());
        EXPECT_EQ(log.titles, delivered);
        EXPECT_EQ(log.clears, row.clears);

        std::array<uint8_t, 3> blocks{};
        std::optional<std::string> pending;
        impl.event_state->slot.slot_.read([&](const auto& places) {
            blocks = {places.oldest.state.block, places.newest.state.block, impl.current.block};
            if (places.pending) {
                pending = std::string(impl.text_of(places.oldest.state, MetadataField::TITLE)
                                          .value_or("(no title)"));
            }
            return 0;
        });
        std::sort(blocks.begin(), blocks.end());
        static_assert(METADATA_TEXT_BLOCKS == 3);
        EXPECT_EQ(blocks, (std::array<uint8_t, 3>{0, 1, 2})) << "a text block has two places";
        EXPECT_EQ(pending, row.pending != nullptr ? std::optional<std::string>(row.pending)
                                                  : std::nullopt);
        // The main loop's copy of the deadline is exact once a drain or a stop() has run.
        if (row.step != Step::DUE && row.step != Step::SCHEDULED && row.step != Step::STALE &&
            row.step != Step::CLEANUP) {
            EXPECT_EQ(impl.event_state->slot.pending_at().has_value(), row.pending != nullptr);
        }
    }
    client.stop();
}

/// Counts the pairing prompts and their dismissals. Main loop only.
class PairingPromptLog : public SendspinClientListener {
public:
    void on_pairing_code(std::string_view /*code*/, SendspinPairingCodeFormat /*format*/) override {
        ++this->displays;
    }
    void on_clear_pairing_code() override {
        ++this->clears;
    }
    void on_open_pairing_window() override {
        ++this->opens;
    }
    void on_close_pairing_window() override {
        ++this->closes;
    }
    void on_hold_output() override {
        ++this->holds;
    }
    void on_release_output() override {
        ++this->releases;
    }

    int displays{0};
    int clears{0};
    int opens{0};
    int closes{0};
    int holds{0};
    int releases{0};
};

// A full teardown drops the pairing notes no drain has delivered, but not a dismissal whose prompt
// an earlier drain already showed: one connection's drop queues it, and the next connection's
// drop (or stop()) before the main loop runs must not wipe it, or the code or window stays on the
// operator's screen. A prompt still pending goes with its dismissal, since the operator never saw
// it, and a dismissal the teardown's own path queues again beside a surviving one is delivered
// once. A later prompt pending behind a shown prompt's dismissal takes only its own dismissals
// with it. The output hold's notes always survive: the pairing window they follow outlives the
// connection. The outcomes of attempts are covered in test_pairing_state_machine.cpp. The notes
// (note_display_pairing_code(), note_open_pairing_window(),
// note_clear_pairing_code(), note_close_pairing_window(), note_hold_output(),
// note_release_output()) are queued and the teardown
// (cleanup_connection_state()) run directly, as the protocol task's handlers do, because no public
// call stages two drops inside one main-loop tick.
TEST(ClientLifecycle, AFullTeardownKeepsTheDismissalsOfShownPrompts) {
    enum class Pending : uint8_t {
        DISMISSALS,
        PROMPTS_AND_DISMISSALS,
        DISMISSALS_THEN_CYCLE,
        HOLD_AND_DISMISSALS,
    };
    struct Row {
        const char* name;
        Pending pending;
        bool teardown;
        bool requeue;
        int expected_prompts;
        int expected_dismissals;
        int expected_holds;
    };
    const Row rows[] = {
        {"Control: no teardown", Pending::DISMISSALS, false, false, 0, 1, 0},
        {"dismissals of shown prompts survive the teardown", Pending::DISMISSALS, true, false, 0,
         1, 0},
        {"a dismissal a second drop queues again is delivered once", Pending::DISMISSALS,
         true, true, 0, 1, 0},
        {"a prompt and its dismissal both pending are dropped together",
         Pending::PROMPTS_AND_DISMISSALS, true, false, 0, 0, 0},
        {"Control: a shown prompt's dismissal then a whole cycle, no teardown",
         Pending::DISMISSALS_THEN_CYCLE, false, false, 1, 2, 0},
        {"a later prompt and dismissal behind a shown prompt's dismissal are dropped, not it",
         Pending::DISMISSALS_THEN_CYCLE, true, false, 0, 1, 0},
        {"the output hold survives the teardown", Pending::HOLD_AND_DISMISSALS, true, false, 0, 1,
         1},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        PairingPromptLog log;
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        client.set_listener(&log);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();

        if (row.pending == Pending::PROMPTS_AND_DISMISSALS) {
            client.note_display_pairing_code("123456", SendspinPairingCodeFormat::DIGITS);
            client.note_open_pairing_window();
        }
        if (row.pending == Pending::HOLD_AND_DISMISSALS) {
            client.note_hold_output();
        }
        client.note_clear_pairing_code();
        client.note_close_pairing_window();
        if (row.pending == Pending::HOLD_AND_DISMISSALS) {
            client.note_release_output();
        }
        if (row.pending == Pending::DISMISSALS_THEN_CYCLE) {
            client.note_display_pairing_code("123456", SendspinPairingCodeFormat::DIGITS);
            client.note_open_pairing_window();
            client.note_clear_pairing_code();
            client.note_close_pairing_window();
        }
        if (row.teardown) {
            client.cleanup_connection_state(ALL_ROLES_MASK);
        }
        if (row.requeue) {
            client.note_clear_pairing_code();
            client.note_close_pairing_window();
            client.cleanup_connection_state(ALL_ROLES_MASK);
        }
        client.loop();

        EXPECT_EQ(log.displays, row.expected_prompts);
        EXPECT_EQ(log.opens, row.expected_prompts);
        EXPECT_EQ(log.clears, row.expected_dismissals);
        EXPECT_EQ(log.closes, row.expected_dismissals);
        EXPECT_EQ(log.holds, row.expected_holds);
        EXPECT_EQ(log.releases, row.expected_holds);
        client.stop();
    }
}

// stop() closes a standing pairing window in the protocol task's final tick, so an output hold
// the listener saw begin is released before stop() returns.
TEST(ClientLifecycle, StopReleasesTheOutputHold) {
    PairingPromptLog log;
    TestNetworkProvider network;
    SendspinClientConfig config = make_config(0);
    config.pairing_code_out_channels = {SendspinPairingCodeChannel::DISPLAY};
    config.pairing_code_formats = {SendspinPairingCodeFormat::DIGITS};
    SendspinClient client(config);
    client.set_network_provider(&network);
    client.set_listener(&log);
    ASSERT_TRUE(client.start());

    client.confirm_pairing_window();
    pump_until(client, [&] { return log.holds > 0; });
    ASSERT_EQ(log.holds, 1);
    ASSERT_TRUE(client.is_output_held());

    client.stop();
    EXPECT_EQ(log.releases, 1);
    EXPECT_FALSE(client.is_output_held());
}

// server_information() reports the latest server the protocol task handed the main loop since the
// last loop(), "none" included: a primary that changes twice between two drains leaves only its
// second value. The test thread plays the protocol task's refresh_published_state()
// (note_server_information()), since no public call changes the primary twice inside one
// main-loop tick.
TEST(ClientLifecycle, ServerInformationTakesTheLatestPrimary) {
    PublishedServer first;
    ASSERT_TRUE(first.server_id.assign("Zmlyc3Qtc2VydmVyLWluZm9ybWF0aW9uLXRlc3QtaWQ"));
    ASSERT_TRUE(first.name.assign("First"));
    PublishedServer second;
    ASSERT_TRUE(second.server_id.assign("c2Vjb25kLXNlcnZlci1pbmZvcm1hdGlvbi10ZXN0LWk"));
    ASSERT_TRUE(second.name.assign("Second"));
    struct Row {
        const char* name;
        const PublishedServer* earlier;
        const PublishedServer* later;
    };
    const Row rows[] = {
        {"Control: one server, then another", &first, &second},
        {"a server, then none", &first, nullptr},
        {"none, then a server", nullptr, &second},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();

        client.note_server_information(row.earlier);
        client.note_server_information(row.later);
        client.loop();

        const std::optional<ServerInformation> info = client.server_information();
        ASSERT_EQ(info.has_value(), row.later != nullptr);
        if (row.later != nullptr) {
            EXPECT_EQ(info->server_id, row.later->server_id.view());
            EXPECT_EQ(info->name, row.later->name.view());
        }
        client.stop();
        EXPECT_FALSE(client.server_information().has_value());
    }
}

// The clear a teardown delivers reads the server the same tick left: a connection's loss publishes
// "none" beside the role's teardown, and the drain takes the server before its catch-up fires the
// clear. The test thread plays the protocol task's two halves of that tick
// (note_server_information(), the metadata impl_->cleanup()).
TEST(ClientLifecycle, AClearReadsTheServerItsTeardownLeft) {
    struct ClearLog : MetadataRoleListener {
        void on_metadata_clear() override {
            this->server_seen = this->client->server_information().has_value();
            ++this->clears;
        }
        SendspinClient* client{nullptr};
        bool server_seen{true};
        int clears{0};
    };
    PublishedServer server;
    ASSERT_TRUE(server.server_id.assign("Y2xlYXItcmVhZHMtdGhlLXNlcnZlci10ZXN0LWlkLTQ"));
    ASSERT_TRUE(server.name.assign("Lost"));
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    ClearLog log;
    log.client = &client;
    client.add_metadata().set_listener(&log);
    ASSERT_TRUE(client.start());
    client.protocol_task_->stop();

    client.note_server_information(&server);
    client.loop();
    ASSERT_TRUE(client.server_information().has_value()) << "Control: the server is current";

    client.note_server_information(nullptr);
    client.metadata_->impl_->cleanup();
    client.loop();
    ASSERT_EQ(log.clears, 1);
    EXPECT_FALSE(log.server_seen) << "the clear read the server its connection's loss replaced";
    client.stop();
}

// ============================================================================
// The high-performance grant
// ============================================================================

/// Records the high-performance edges the listener hears, in order. Main loop only.
class HighPerformanceLog : public SendspinClientListener {
public:
    void on_request_high_performance() override {
        this->edges.emplace_back("request");
    }
    void on_release_high_performance() override {
        this->edges.emplace_back("release");
    }
    void on_time_sync_updated(float /*error*/) override {
        ++this->time_sync_updates;
    }

    std::vector<std::string> edges;
    int time_sync_updates{0};
};

/// An admitted, operational stand-in for a connection whose time burst runs. It holds a Noise
/// session, installed straight into noise_transport_ (with noise_handshake_complete_) as no
/// handshake runs here, so its client/time frames are sent: a message not sent ends its burst.
class OperationalStubConnection : public StubConnection {
public:
    OperationalStubConnection() {
        this->set_client_hello_sent(true);
        this->set_server_hello_received(true);
        this->first_activate_received_ = true;
        std::optional<LoopbackResult> loopback =
            run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        if (!loopback.has_value()) {
            ADD_FAILURE() << "the stand-in's loopback handshake failed, so it cannot send";
            return;
        }
        this->noise_transport_.activate(std::move(loopback->responder_session.value()));
        this->noise_handshake_complete_ = true;
    }
};

/// Whether the burst has written a client/time frame: send_time_message() seeds the frame's write
/// time (time_frame_sent_us_, never 0) before handing it to the transport, the one trace a written
/// frame leaves that another thread may read (an atomic, unlike the frame's tag).
int time_frames_written(const SendspinConnection& conn) {
    return conn.time_frame_sent_us_.load() != 0 ? 1 : 0;
}

// A time burst requests the high-performance hold when it comes due and sends its first
// time frame only once the main loop has granted the request (called the listener); the hold
// stays while a burst runs, passing to the next burst when that one ends it, its release waits
// for nothing, and an acquire and a release queued inside one stalled main-loop tick still reach
// the listener as a request followed by its release. A burst completed before the filter's first
// measurement reports no filter error (on_time_sync_updated()); the measured Control row's filter
// has one (seeded through time_filter()), and its error is reported. The test thread plays the
// protocol task (run_time_sync(), on a stand-in connection in the admitted slot) and the main loop
// (loop()), so a frame that must not be sent yet is proven unsent by the tick having returned
// without writing it, not by a wait; the stand-in's frame write time is read for the reason given
// at time_frames_written(), and the hold from its admitted entry (find_admitted()). The burst's
// due time (next_burst_due_time_) is staged where a row needs it not due or due again, and its end
// (burst_index_ set to burst_size_, pending_embedded_, pending_burst_completed_) where
// on_time_response() would complete it. The first Control row's burst is not due, so nothing is requested.
TEST(HighPerformanceGrant, TheFirstTimeFrameWaitsForTheMainLoop) {
    enum class Stage : uint8_t {
        NOT_DUE,
        WAITS_FOR_GRANT,
        HANDED_ON,
        RELEASE_NOT_GATED,
        STALLED_TICK
    };
    struct Row {
        const char* name;
        Stage stage;
        int expected_frames;
        std::vector<std::string> expected_edges;
        bool measured{false};
        int expected_time_sync_updates{0};
    };
    const Row rows[] = {
        {"Control: a burst that is not due requests nothing", Stage::NOT_DUE, 0, {}},
        {"the first frame waits for the grant", Stage::WAITS_FOR_GRANT, 1, {"request"}},
        {"a burst the next one ends hands it the hold", Stage::HANDED_ON, 1, {"request"}},
        {"the release at the burst's end is not gated, an unmeasured filter reports nothing",
         Stage::RELEASE_NOT_GATED, 1, {"request", "release"}},
        {"Control: a measured filter's error is reported", Stage::RELEASE_NOT_GATED, 1,
         {"request", "release"}, true, 1},
        {"an acquire and a release inside one stalled tick", Stage::STALLED_TICK, 0,
         {"request", "release"}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        HighPerformanceLog log;
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        client.set_listener(&log);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        auto conn = std::make_shared<OperationalStubConnection>();
        manager.install_admitted(conn, 0);

        switch (row.stage) {
            case Stage::NOT_DUE:
                conn->time_burst().next_burst_due_time_ =
                    platform_time_us() / 1000 + SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
                (void) manager.run_time_sync(false);
                client.loop();
                break;
            case Stage::WAITS_FOR_GRANT:
                (void) manager.run_time_sync(false);
                (void) manager.run_time_sync(false);
                EXPECT_EQ(time_frames_written(*conn), 0) << "a frame went out before the grant";
                EXPECT_TRUE(log.edges.empty());
                client.loop();  // The grant
                ASSERT_EQ(log.edges, std::vector<std::string>{"request"});
                (void) manager.run_time_sync(false);
                EXPECT_TRUE(manager.find_admitted(conn.get())->high_performance_held)
                    << "the hold was released while the burst runs";
                break;
            case Stage::HANDED_ON:
                (void) manager.run_time_sync(false);
                client.loop();
                (void) manager.run_time_sync(false);
                ASSERT_EQ(time_frames_written(*conn), 1);
                // The next burst falls due while this one runs.
                conn->time_burst().next_burst_due_time_ = 0;
                (void) manager.run_time_sync(false);
                client.loop();
                EXPECT_TRUE(conn->time_burst().burst_running());
                EXPECT_FALSE(conn->time_burst().starts_burst(0)) << "the next burst did not open";
                EXPECT_TRUE(manager.find_admitted(conn.get())->high_performance_held);
                break;
            case Stage::RELEASE_NOT_GATED:
                (void) manager.run_time_sync(false);
                client.loop();
                (void) manager.run_time_sync(false);
                ASSERT_EQ(time_frames_written(*conn), 1);
                if (row.measured) {
                    conn->time_filter().update(0, 1000, platform_time_us());
                }
                // The burst completes; the tick releases the hold without the main loop.
                conn->time_burst().burst_index_ = conn->time_burst().burst_size_;
                conn->time_burst().pending_embedded_ = 0;
                conn->time_burst().pending_burst_completed_ = true;
                (void) manager.run_time_sync(false);
                EXPECT_FALSE(manager.find_admitted(conn.get())->high_performance_held)
                    << "the release waited for the main loop";
                client.loop();
                break;
            case Stage::STALLED_TICK:
                (void) manager.run_time_sync(false);
                // The connection is lost before the main loop runs: its release joins the
                // acquire the main loop has not applied yet.
                manager.drop_connection(conn.get(), std::nullopt);
                client.loop();
                break;
        }

        EXPECT_EQ(time_frames_written(*conn), row.expected_frames);
        EXPECT_EQ(log.edges, row.expected_edges);
        EXPECT_EQ(log.time_sync_updates, row.expected_time_sync_updates);
        // stop()'s order with the task played here: admission closes, then the task's final tick
        // runs the shutdown pass, which releases a hold still held.
        manager.close_admission();
        (void) client.protocol_tick();
        client.stop();
        // Every request ends with exactly one release, the stop included.
        const auto requests = std::count(log.edges.begin(), log.edges.end(), "request");
        const auto releases = std::count(log.edges.begin(), log.edges.end(), "release");
        EXPECT_EQ(requests, releases) << "a request was left without its release";
    }
}

// Destroying a running client ends every high-performance hold with the client: a hold the main
// loop granted is released exactly once, beside the release the shutdown pass queues for it, and
// a request no drain applied (the main loop never called the listener for it) reaches the
// listener as neither a request nor a release. The test thread plays the protocol task
// (run_time_sync() on a stand-in connection in the admitted slot, then the final tick's shutdown
// pass) and the main loop, so the request is provably queued and, in the second row, provably
// never drained. The granted row is the Control.
TEST(HighPerformanceGrant, DestroyingTheClientReleasesOnlyAGrantedHold) {
    struct Row {
        const char* name;
        bool granted;
        std::vector<std::string> expected_edges;
    };
    const Row rows[] = {
        {"Control: a granted hold is released exactly once", true, {"request", "release"}},
        {"an ungranted request is never heard", false, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        HighPerformanceLog log;  // Outlives the client, as the listener contract requires
        {
            TestNetworkProvider network;
            SendspinClient client(make_config(0));
            client.set_network_provider(&network);
            client.set_listener(&log);
            ASSERT_TRUE(client.start());
            client.protocol_task_->stop();
            ConnectionManager& manager = *client.connection_manager_;
            auto conn = std::make_shared<OperationalStubConnection>();
            manager.install_admitted(conn, 0);

            (void) manager.run_time_sync(false);  // The burst comes due and requests the hold
            ASSERT_TRUE(manager.find_admitted(conn.get())->high_performance_held)
                << "the burst requested no hold";
            if (row.granted) {
                client.loop();
                ASSERT_EQ(log.edges, std::vector<std::string>{"request"});
            }
            // The destructor's order with the task played here: admission closes, then the
            // task's final tick runs the shutdown pass, which queues the hold's release.
            manager.close_admission();
            (void) client.protocol_tick();
            // Destroyed here, the hold granted or the request still queued.
        }
        EXPECT_EQ(log.edges, row.expected_edges);
    }
}

// SendspinTimeBurst::loop() is the one chokepoint that opens a burst, and it opens one only with
// the caller's permission: run_time_sync() grants it only once the high-performance hold was
// granted for the burst starts_burst() reported at the same clock reading. A due burst the caller
// does not permit stays closed and writes no time frame. Control: the same due burst, permitted,
// opens and writes its first frame.
TEST(HighPerformanceGrant, LoopOpensNoBurstWithoutTheCallersPermission) {
    for (const bool permitted : {true, false}) {
        SCOPED_TRACE(permitted ? "Control: permitted" : "not permitted");
        OperationalStubConnection conn;
        SendspinTimeBurst& burst = conn.time_burst();
        const int64_t now_ms = platform_time_us() / 1000;
        ASSERT_TRUE(burst.starts_burst(now_ms));

        (void) burst.loop(&conn, now_ms, permitted, false);

        EXPECT_EQ(time_frames_written(conn), permitted ? 1 : 0);
        EXPECT_EQ(burst.starts_burst(now_ms), !permitted) << "whether the burst was opened";
    }
}

// The grant wakes the protocol task: a burst waiting for it has no deadline of its own, so with the
// real task running and nothing else to wake it, the burst's first time frame goes out after the
// main loop grants and only because of that wake. The stand-in is installed while the test thread
// plays the task, then the task is started again with nothing else armed (liveness off, no
// nursery, the server up). Each wait has no timeout: a missing wake hangs and the suite watchdog
// names this test.
TEST(HighPerformanceGrant, TheGrantWakesTheBurstThatWaitsForIt) {
    HighPerformanceLog log;
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    client.set_listener(&log);
    // Only for the client's Inbox, which the wait below polls: the slot (impl_->event_state->slot)
    // wraps an InboxSlot (slot_) that points at it (inbox_).
    client.add_controller();
    ASSERT_TRUE(client.start());
    client.protocol_task_->stop();
    ConnectionManager& manager = *client.connection_manager_;
    manager.liveness_timeout_us_ = 0;
    Inbox& inbox = *client.controller_->impl_->event_state->slot.slot_.inbox_;
    auto conn = std::make_shared<OperationalStubConnection>();
    manager.install_admitted(conn, 0);
    ASSERT_TRUE(client.protocol_task_->start([&client] { return client.protocol_tick(); },
                                             SendspinClientConfig::DEFAULT_PROTOCOL_TASK_STACK_SIZE,
                                             1, false));

    // The task requests the hold and parks: nothing grants it until the main loop runs.
    wait_until([&] { return (inbox.poll() & INBOX_TOPIC_HIGH_PERFORMANCE) != 0; });
    EXPECT_EQ(time_frames_written(*conn), 0) << "a frame went out before the grant";

    client.loop();  // The grant, and its wake
    ASSERT_EQ(log.edges, std::vector<std::string>{"request"});
    wait_until([&] { return time_frames_written(*conn) == 1; });

    client.stop();
    EXPECT_EQ(log.edges, (std::vector<std::string>{"request", "release"}));
}

// ============================================================================
// Time bursts
// ============================================================================

// start() fails closed on time burst settings out of range: fewer than MIN_BURST_SIZE messages
// (messaging.md "Clock Synchronization"), an interval past MAX_BURST_INTERVAL_MS, which leaves the
// main loop's grant its second under MAX_BURST_SPACING_MS, or one too short to give each message
// a wait of at least 1 ms.
TEST(SendspinClientStart, RejectsTimeBurstSettingsOutOfRange) {
    struct Row {
        const char* name;
        uint8_t size;
        int64_t interval_ms;
        bool expect_started;
    };
    constexpr uint8_t SIZE = SendspinClientConfig::MIN_BURST_SIZE;
    constexpr int64_t MAX_INTERVAL_MS = SendspinClientConfig::MAX_BURST_INTERVAL_MS;
    const Row rows[] = {
        {"Control: a longer burst", static_cast<uint8_t>(2 * SIZE),
         SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS, true},
        {"a burst one message short", static_cast<uint8_t>(SIZE - 1), MAX_INTERVAL_MS, false},
        {"Control: the shortest interval, 1 ms a message", SIZE, SIZE + 1, true},
        {"an interval leaving a message no wait", SIZE, SIZE, false},
        {"Control: the longest interval", SIZE, MAX_INTERVAL_MS, true},
        {"an interval past the longest", SIZE, MAX_INTERVAL_MS + 1, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClientConfig config = make_config(0);
        config.time_burst_size = row.size;
        config.time_burst_interval_ms = row.interval_ms;
        SendspinClient client(config);
        client.set_network_provider(&network);
        EXPECT_EQ(client.start(), row.expect_started);
        client.stop();
    }
}

// ============================================================================
// Stream starts and ends drained in one tick
// ============================================================================

// Each stream/start numbers its codec header and its STREAM_START, and the sync task starts a
// stream only on the main loop's acknowledgement of that stream's number, so stream events the
// main loop drains together, however the sync task interleaved with them, still end each stream
// before the next one starts: every held STREAM_END is released and the last stream plays under
// its own on_stream_start(). The test thread plays the protocol task (handle_stream_clear() and
// the rest), so the stream events are all queued before the main loop runs. The "start and its
// end" row stages the interleaving where the acknowledgement finds no header left (the sync task
// took the header, met the end and went back to waiting); the other rows leave the sync task free
// to interleave as it will, since the outcome must not depend on it. Every wait has no timeout: a
// held end that is never released, or a stream started under an earlier stream's acknowledgement
// (which holds the end behind it while it plays), hangs here and the suite watchdog names this
// test. Staging waits on event_flags_ and the inbox's sync-idle bit.
TEST(ClientLifecycle, StreamEventsDrainedTogetherStartEachStreamOnItsOwnStart) {
    enum class Stage : uint8_t {
        ONE_START,
        START_END,
        START_CLEAR,
        START_END_START,
        PLAYING_END_START_END_START,
    };
    struct Row {
        const char* name;
        Stage stage;
        int expected_starts;
        int expected_ends;
        bool expected_running;
    };
    const Row rows[] = {
        {"Control: a start drained on its own", Stage::ONE_START, 1, 0, true},
        {"a start and its end, the header already returned", Stage::START_END, 1, 1, false},
        {"a start and a clear before its acknowledgement", Stage::START_CLEAR, 1, 0, true},
        {"a start, its end and the next start", Stage::START_END_START, 2, 1, true},
        {"a playing stream's end, a start, its end and the next start",
         Stage::PLAYING_END_START_END_START, 3, 2, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        CountingPlayerListener listener;
        TestNetworkProvider network;
        SendspinClient client(make_config(0));
        client.set_network_provider(&network);
        client.add_player(make_pcm_player_config()).set_listener(&listener);
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        PlayerRole::Impl& player = *client.player_->impl_;
        SyncTask& sync = *player.sync_task;
        PlayerStreamParams params;
        params.codec = SendspinCodecFormat::PCM;
        params.sample_rate = 48000;
        params.channels = 2;
        params.bit_depth = 16;
        const auto start = [&] {
            player.handle_stream_start({params});
        };
        const auto end = [&] { player.handle_stream_end(); };

        switch (row.stage) {
            case Stage::ONE_START:
                start();
                break;
            case Stage::START_END:
                // The sync task takes the header and waits; the end makes it return the header
                // and go idle before the main loop acknowledges the start.
                start();
                wait_until([&] { return sync.inbound().items().is_empty(); });
                end();
                wait_until([&] {
                    return (player.inbox->poll() & INBOX_TOPIC_PLAYER_SYNC_IDLE) != 0;
                });
                break;
            case Stage::START_CLEAR:
                // The sync task takes the header and waits; the clear reaches it there, and the
                // stream it holds still plays once acknowledged. The wait is for the clear being
                // applied, not for an empty list: the flag goes up before the marker is handed, so
                // the sync task may apply the clear first and leave the marker for the active
                // stream to take.
                start();
                wait_until([&] { return sync.inbound().items().is_empty(); });
                player.handle_stream_clear();
                wait_until([&] { return (sync.event_flags_.get() & COMMAND_STREAM_CLEAR) == 0; });
                break;
            case Stage::START_END_START:
                start();
                end();
                start();
                break;
            case Stage::PLAYING_END_START_END_START:
                start();
                pump_until(client, [&] { return sync.is_running(); });
                end();
                start();
                end();
                start();
                break;
        }
        pump_until(client, [&] {
            return listener.stream_starts == row.expected_starts &&
                   listener.stream_ends == row.expected_ends &&
                   sync.is_running() == row.expected_running;
        });

        if (row.stage == Stage::START_END) {
            // The next stream starts on its own start, not on the stale one.
            start();
            pump_until(client, [&] { return listener.stream_starts == 2 && sync.is_running(); });
            EXPECT_EQ(listener.stream_ends, 1);
        }
        client.stop();
        EXPECT_EQ(listener.stream_ends, listener.stream_starts)
            << "every on_stream_start() is paired with an on_stream_end() by stop()";
    }
}

// A stream torn down right after a seek, while the sync task still waits for its start, does not
// take the next stream with it: the sync task handles the end that arrives while it discards for the
// seek before it starts the next stream, whose header that discard took and whose start is already
// acknowledged. No public call holds the sync task inside the discard, so the test holds the ring's
// mutex (InboundRing::ring_, SharedRingBuffer::mtx_), which the task needs to return the chunk it
// discards; the chunk's released charge shows that it is there. Listing a header takes the same
// mutex, so the next stream's is listed before the seek, where the waiting task does not look, and
// the end and the acknowledgement are signalled to the task directly. A teardown recalls the
// seek's marker, so none is listed. The last wait has no timeout: a next stream ended by the
// earlier one's end never plays, and the suite watchdog names this test.
TEST(ClientLifecycle, AStreamEndedDuringASeekBeforeItStartedLeavesTheNextOnePlaying) {
    CountingPlayerListener listener;
    TestNetworkProvider network;
    SendspinClient client(make_config(0));
    client.set_network_provider(&network);
    client.add_player(make_pcm_player_config()).set_listener(&listener);
    ASSERT_TRUE(client.start());
    client.protocol_task_->stop();
    PlayerRole::Impl& player = *client.player_->impl_;
    SyncTask& sync = *player.sync_task;
    InboundRing& ring = *sync.inbound().ring();
    PlayerStreamParams params;
    params.codec = SendspinCodecFormat::PCM;
    params.sample_rate = 48000;
    params.channels = 2;
    params.bit_depth = 16;

    player.handle_stream_start({params});
    const uint16_t torn_down = player.stream_ordinal;
    wait_until([&] { return sync.inbound().items().is_empty(); });
    std::vector<uint8_t> chunk(17, 0);  // The 13 bytes ahead of the audio and one frame
    chunk[0] = SENDSPIN_BINARY_PLAYER_AUDIO;
    InboundMessage message = receive_into_ring(ring, chunk, 0);
    ASSERT_TRUE(player.handle_binary(message, true));
    ASSERT_GT(ring.quota(InboundHolder::PLAYER).outstanding(), 0U);
    player.handle_stream_start({params});

    {
        std::lock_guard<std::mutex> hold(ring.ring_.mtx_);
        sync.signal_stream_clear();
        wait_until([&] { return ring.quota(InboundHolder::PLAYER).outstanding() == 0; });
        sync.signal_stream_end(torn_down);
        sync.signal_stream_start(player.stream_ordinal);
    }

    // One read of the flags: the task clears both on its way to idle.
    wait_until([&] {
        return (sync.event_flags_.get() & (TASK_RUNNING | COMMAND_STREAM_END)) == TASK_RUNNING;
    });
    client.stop();
}

// A codec header the sync task takes while the stream before it is still ACTIVE, the end of that
// stream signalled and the next stream/start's header appended before the task's next take,
// starts the next stream from IDLE instead of being decoded into the stream that ended. The test
// thread plays the sync task: its IDLE take of the first header, the ordinal ACTIVE records for
// it, its next ACTIVE load, then its next IDLE wait. Control: a stream/start with no end between
// is the active stream's own format change, loaded to be decoded in place. No public call holds
// the task between those steps, so the test calls SyncTask's wait_for_codec_header() and
// load_next_chunk() and reads SyncContext's active_ordinal and next_header and the Impl's
// stream_ordinal.
TEST(ClientLifecycle, AHeaderTakenAfterTheActiveStreamEndedStartsTheNextStream) {
    struct Row {
        const char* name;
        bool end_first;
        bool expected_loaded_in_place;
    };
    const Row rows[] = {
        {"Control: a format change of the active stream", false, true},
        {"the next stream's header, taken before the end is seen", true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        StateRoleLog log;
        StateRoleClient harness(log);
        PlayerRole::Impl& player = *harness.client.player_->impl_;
        SyncTask& sync = *player.sync_task;
        sync.event_flags_.clear_all();  // As SyncTask::start() leaves them
        PlayerStreamParams params;
        params.codec = SendspinCodecFormat::PCM;
        params.sample_rate = 48000;
        params.channels = 2;
        params.bit_depth = 16;
        const auto start = [&] {
            player.handle_stream_start({params});
        };

        start();
        SyncContext context;
        ASSERT_TRUE(sync.wait_for_codec_header(context));
        context.active_ordinal = inbound_item_header(context.encoded_item)->serial;
        sync.inbound().return_item(context.encoded_item);  // Decoded: the stream is playing
        context.encoded_item = nullptr;
        if (row.end_first) {
            player.handle_stream_end();
        }
        start();

        EXPECT_EQ(sync.load_next_chunk(context), row.expected_loaded_in_place);
        EXPECT_EQ(context.encoded_item != nullptr, row.expected_loaded_in_place);
        if (!row.expected_loaded_in_place) {
            ASSERT_TRUE(sync.wait_for_codec_header(context)) << "the next stream lost its header";
            EXPECT_EQ(inbound_item_header(context.encoded_item)->serial, player.stream_ordinal);
        }
        for (void* held : {context.encoded_item, context.next_header}) {
            if (held != nullptr) {
                sync.inbound().return_item(held);
            }
        }
    }
}

// ============================================================================
// Time filter slot
// ============================================================================

// 48 kHz stereo 16-bit, the format make_pcm_player_config() advertises.
constexpr uint32_t SINK_SAMPLE_RATE = 48000;
constexpr size_t SINK_FRAME_BYTES = 4;
constexpr size_t SINK_CHUNK_BYTES = SINK_SAMPLE_RATE / 50 * SINK_FRAME_BYTES;  // 20 ms
/// Byte every chunk these tests feed is filled with, so a write the sink takes can be told apart
/// from the silence the sync task emits while priming or filling a hard-sync gap. PCM decoding is
/// a copy, so the pattern survives into the sink.
constexpr uint8_t SINK_AUDIO_MARK = 0x7F;

/// Stands in for an audio sink. Every write is reported back through
/// PlayerRole::notify_audio_played() with the time those frames finish, which is what moves the
/// sync task out of initial-sync priming and into the per-chunk LOAD_CHUNK cycle; a listener that
/// never reports progress leaves it priming forever and no chunk is ever loaded. The write itself
/// is paced so the sink stays slower than a test thread filling the ring.
class VirtualSinkListener : public PlayerRoleListener {
public:
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                           uint32_t /*timeout_ms*/) override {
        const bool marked = std::any_of(pcm.begin(), pcm.end(), [](uint8_t b) { return b != 0; });
        const auto frames = static_cast<uint32_t>(pcm.size() / SINK_FRAME_BYTES);
        const int64_t now = platform_time_us();
        if (this->playhead_us_ < now) {
            this->playhead_us_ = now;
        }
        this->playhead_us_ +=
            static_cast<int64_t>(frames) * 1000000 / static_cast<int64_t>(SINK_SAMPLE_RATE);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        if (this->player_ != nullptr && frames > 0) {
            this->player_->notify_audio_played(frames, this->playhead_us_);
        }
        if (marked && !this->decoded_seen_.exchange(true)) {
            this->first_decoded_.set_value();
        }
        return pcm.size();
    }
    void on_stream_end() override {
        ++this->stream_ends;
    }

    void attach(PlayerRole& player) {
        this->player_ = &player;
    }
    /// True once a write carried SINK_AUDIO_MARK, i.e. a fed chunk was converted and decoded.
    bool decoded() const {
        return this->decoded_seen_.load();
    }
    /// Parks until the first decoded chunk reaches the sink. No timeout: the point of the caller
    /// is that a regression never gets here.
    void wait_for_decoded() {
        this->first_decoded_.get_future().wait();
    }

    int stream_ends{0};

private:
    PlayerRole* player_{nullptr};
    std::atomic<bool> decoded_seen_{false};
    std::promise<void> first_decoded_;
    int64_t playhead_us_{0};  // Sync-task thread only
};

/// Stops the client's protocol task so the calling test can play it: the player's protocol-task
/// handlers and the feeder below then run on one test thread at a time, never beside the task.
void play_protocol_task(SendspinClient& client) {
    client.protocol_task_->stop();
}

/// The connections a test playing the protocol task hands to drain_ring_as_protocol_task().
using ConnectionList = std::vector<std::shared_ptr<SendspinConnection>>;

/// The protocol task's ring drain, for a test playing the task: takes every completed item, which
/// counts the ring-order return of the LOCAL items the feeder hands over, and returns the rest
/// (the time replies a connected server still sends) unprocessed, uncounting each from its
/// connection's in-flight count as the task does (InboundGate::note_item_taken()).
/// @param connections The connections the items can come from, snapshotted beforehand.
void drain_ring_as_protocol_task(InboundRing& ring, const ConnectionList& connections) {
    size_t len = 0;
    void* item = nullptr;
    while ((item = ring.take(&len, 0)) != nullptr) {
        for (const auto& conn : connections) {
            if (conn->get_instance_id() == inbound_item_header(item)->connection_id) {
                conn->inbound_gate().note_item_taken();
            }
        }
        ring.return_item(item);
    }
}

/// Hands `count` marked 20 ms chunks straight to the sync task, stamped in the server's clock from
/// `first_timestamp` onward, each copied into an item the way the protocol task hands over a chunk
/// that arrived outside the ring. Bypasses the server so a test can feed audio while it holds a
/// lock the client's own loop needs. Protocol-task work: the caller plays the task
/// (play_protocol_task()). A batch that finds the ring full or the quota spent stops early; the
/// caller's next batch retries.
void feed_marked_chunks(PlayerRole::Impl& impl, int64_t first_timestamp, int count) {
    SyncTask& sync_task = *impl.sync_task;
    constexpr size_t FRAME_OFFSET = 13;  // type byte, server timestamp, send_ahead
    std::vector<uint8_t> message(FRAME_OFFSET + SINK_CHUNK_BYTES, SINK_AUDIO_MARK);
    message[0] = SENDSPIN_BINARY_PLAYER_AUDIO;
    std::fill(message.begin() + 9, message.begin() + FRAME_OFFSET, 0);
    int64_t timestamp = first_timestamp;
    for (int i = 0; i < count; ++i) {
        for (int byte = 0; byte < 8; ++byte) {
            message[1 + byte] = static_cast<uint8_t>(static_cast<uint64_t>(timestamp) >>
                                                     (56 - 8 * byte));
        }
        InboundMessage chunk{.data = message.data(), .len = message.size()};
        if (!sync_task.inbound().hand_message(
                chunk,
                {.data_len = static_cast<uint32_t>(SINK_CHUNK_BYTES),
                 .serial = 0,
                 .type = CHUNK_TYPE_ENCODED_AUDIO,
                 .data_offset = FRAME_OFFSET},
                impl.cleanup_generation.load(std::memory_order_acquire))) {
            return;
        }
        timestamp += 20 * 1000;
    }
}

/// The lead the fed chunks are stamped with: past the pipeline's own priming and startup silence,
/// so the first chunk is ahead of the sink's playhead rather than late enough to be skipped.
constexpr int64_t SINK_CHUNK_LEAD_US = 250 * 1000;

/// Keeps feeding marked chunks until the sink has decoded one. Each batch is stamped from a fresh
/// read of the clock, so a batch the decoder skipped as late (the gate is
/// the chunk's own length behind the sink's playhead) is followed by one that is early again. A
/// fixed number of chunks would instead leave a loaded machine with nothing left to decode, which
/// hangs the waiter exactly the way a parked sync task does. `server_offset_us` is the server
/// clock's offset from this one, which the stream's time filter was synced to.
class ChunkFeeder {
public:
    /// @param connections The client's connections (snapshot()).
    ChunkFeeder(SendspinClient& client, ConnectionList connections,
                const VirtualSinkListener& listener, int64_t server_offset_us = 0)
        : thread_([&impl = *client.player_->impl_, &listener, server_offset_us,
                   connections = std::move(connections)] {
              while (!listener.decoded()) {
                  drain_ring_as_protocol_task(*impl.sync_task->inbound().ring(), connections);
                  feed_marked_chunks(impl,
                                     platform_time_us() + server_offset_us + SINK_CHUNK_LEAD_US, 4);
                  std::this_thread::sleep_for(std::chrono::milliseconds(10));
              }
          }) {}
    ~ChunkFeeder() {
        this->thread_.join();
    }

    /// The client's connections. Protocol-task work: the caller plays the task.
    static ConnectionList snapshot(SendspinClient& client) {
        ConnectionManager::ConnectionSnapshot snapshot;
        client.connection_manager_->snapshot_connections(snapshot);
        return {snapshot.begin(), snapshot.end()};
    }

private:
    std::thread thread_;
};

// The sync task's per-chunk time getters read the manager's time filter slot, which the protocol
// task publishes, so a chunk decodes while the protocol task is not running at all. A getter that
// waited on the task would park the sync task and no fed chunk would reach the sink. The wait has
// no timeout of its own, since no bound could tell a parked task from a slow machine: the suite
// watchdog in tests/main.cpp names it instead.
TEST(ClientLifecycle, SyncTaskDecodesAChunkWhileTheProtocolTaskIsStopped) {
    VirtualSinkListener listener;
    auto config = make_config(STREAM_FILTER_STOPPED_TASK_TEST_PORT);
    config.time_burst_interval_ms = 100;  // Sync promptly after the connect
    PairedClientBundle bundle(std::move(config));
    SendspinClient& client = bundle.client();
    PlayerRole& player = client.add_player(make_pcm_player_config());
    player.set_listener(&listener);
    listener.attach(player);

    FakeEncryptedServerOptions options;
    options.answer_time = true;
    ASSERT_TRUE(bundle.start());
    auto server = connect_paired_server(bundle.peer, STREAM_FILTER_STOPPED_TASK_TEST_PORT, options);
    pump_until_synced(client);

    ASSERT_TRUE(server->send_app_json(stream_start_pcm_json()));
    SyncTask& sync_task = *client.player_->impl_->sync_task;
    pump_until(client, [&] { return sync_task.is_running(); });
    play_protocol_task(client);

    {
        ChunkFeeder feeder(client, ChunkFeeder::snapshot(client), listener);
        listener.wait_for_decoded();
    }

    client.stop();
    EXPECT_EQ(listener.stream_ends, 1);
}

/// What a test learns about a stand-in connection after it is gone; owned by the test, since
/// the connection is what reports its own destruction.
struct ConnectionObservation {
    std::atomic<int> goodbyes{0};
    std::thread::id destroyed_on{};
    std::atomic<bool> destroyed{false};  // Published last: orders the id above for the reader
};

/// Connection stand-in that records where it was destroyed and how many goodbyes it was asked
/// for. The tests drive the stream through the player's own handlers, so no message traffic
/// reaches it: it exists to carry the stream's time filter, and to be goodbyed and freed.
class ObservedConnection : public StubConnection {
public:
    explicit ObservedConnection(ConnectionObservation* obs) : obs_(obs) {}
    ~ObservedConnection() override {
        this->obs_->destroyed_on = std::this_thread::get_id();
        this->obs_->destroyed.store(true);
    }

    // Counts what the wire would carry: one disconnect() is one goodbye frame.
    void disconnect(SendspinGoodbyeReason) override {
        this->obs_->goodbyes.fetch_add(1);
    }

private:
    ConnectionObservation* obs_;
};

/// The stream the stand-in connection tests start: the format make_pcm_player_config() advertises.
PlayerStreamParams pcm_stream_params() {
    PlayerStreamParams params;
    params.codec = SendspinCodecFormat::PCM;
    params.sample_rate = SINK_SAMPLE_RATE;
    params.channels = 2;
    params.bit_depth = 16;
    return params;
}

/// Config for a client whose current connection is a stand-in: the stand-in never receives
/// anything, so the liveness check is disabled rather than left to drop it as silent.
SendspinClientConfig make_stand_in_config(uint16_t port) {
    SendspinClientConfig config = make_config(port);
    config.liveness_timeout_ms = 0;
    return config;
}

/// Puts `conn` in the manager's admitted slot, owning every role, the way a promotion does, and
/// returns what the slot held; a null `conn` only vacates it. Writes admitted_ and runs
/// refresh_published_state() directly. Protocol-task work: the caller plays the task, or the
/// client is not started.
std::shared_ptr<SendspinConnection> replace_admitted(ConnectionManager& manager,
                                                     std::shared_ptr<SendspinConnection> conn) {
    AdmittedEntry& entry = manager.admitted_[0];
    std::shared_ptr<SendspinConnection> replaced = std::move(entry.conn);
    entry = AdmittedEntry{};
    if (replaced != nullptr) {
        replaced->set_admitted(false);
    }
    if (conn != nullptr) {
        manager.install_admitted(std::move(conn), ALL_ROLES_MASK);
    } else {
        manager.refresh_published_state();
    }
    return replaced;
}

/// Installs a stand-in connection as admitted, the way a promotion does, and starts a stream on it,
/// returning once the sync task is running. The stream is driven through PlayerRole::Impl, since
/// nothing is connected to carry a stream/start, on the test thread, which plays the protocol task
/// from here on. The client must use make_stand_in_config().
void start_stream_on(SendspinClient& client, std::shared_ptr<ObservedConnection> conn) {
    play_protocol_task(client);
    (void) replace_admitted(*client.connection_manager_, std::move(conn));
    PlayerRole::Impl& impl = *client.player_->impl_;
    impl.handle_stream_start({pcm_stream_params()});
    SyncTask& sync_task = *impl.sync_task;
    pump_until(client, [&] { return sync_task.is_running(); });
}

/// Server clock offset the stand-in connections' filters are seeded with: 10 min behind this
/// client, beyond the hang watchdog's budget, so an unconverted chunk cannot age back into a
/// starved sink's window before the watchdog fires.
constexpr int64_t SEEDED_SERVER_OFFSET_US = -10LL * 60 * 1000 * 1000;

/// A stand-in connection whose time filter has taken one measurement of SEEDED_SERVER_OFFSET_US.
std::shared_ptr<ObservedConnection> make_synced_connection(ConnectionObservation* obs) {
    auto conn = std::make_shared<ObservedConnection>(obs);
    conn->time_filter().update(SEEDED_SERVER_OFFSET_US, /*max_error=*/1000, platform_time_us());
    return conn;
}

// The time filter slot follows the primary admitted connection's filter: a synced connection
// converts with its offset, a vacated slot reads as unsynced, the slot never keeps a connection
// alive, an unsynced newcomer installed over a synced one reads its own filter, and each of that
// newcomer's measurements, its first and a later correction, reaches the slot at the protocol
// task's next publish, run on a client never started.
TEST(ClientLifecycle, TheTimeFilterSlotFollowsTheAdmittedConnection) {
    ConnectionObservation dropped_obs;  // All outlive the client
    ConnectionObservation replaced_obs;
    ConnectionObservation newcomer_obs;
    SendspinClient client(make_config(TIME_FILTER_SLOT_TEST_PORT));
    ConnectionManager& manager = *client.connection_manager_;
    constexpr int64_t SERVER_TS_US = 50 * 1000 * 1000;

    (void) replace_admitted(manager, make_synced_connection(&dropped_obs));
    EXPECT_TRUE(client.is_time_synced());
    EXPECT_EQ(client.get_client_time(SERVER_TS_US), SERVER_TS_US - SEEDED_SERVER_OFFSET_US);

    std::shared_ptr<SendspinConnection> slot = replace_admitted(manager, nullptr);
    EXPECT_FALSE(client.is_time_synced());
    EXPECT_EQ(client.get_client_time(SERVER_TS_US), 0);
    slot.reset();
    EXPECT_TRUE(dropped_obs.destroyed.load())
        << "a reference other than the slot's kept the connection alive";

    (void) replace_admitted(manager, make_synced_connection(&replaced_obs));
    ASSERT_TRUE(client.is_time_synced());
    auto newcomer = std::make_shared<ObservedConnection>(&newcomer_obs);
    (void) replace_admitted(manager, newcomer);
    EXPECT_FALSE(client.is_time_synced()) << "the newcomer read the replaced connection's filter";

    // Each measurement is stamped after the last: the filter skips one that is not.
    const int64_t first_measured_at = platform_time_us();
    newcomer->time_filter().update(SEEDED_SERVER_OFFSET_US, /*max_error=*/1000, first_measured_at);
    manager.refresh_published_state();
    EXPECT_TRUE(client.is_time_synced()) << "a measurement after admission never reached the slot";
    EXPECT_EQ(client.get_client_time(SERVER_TS_US), SERVER_TS_US - SEEDED_SERVER_OFFSET_US);

    // A second measurement takes its offset as is, with no drift applied yet.
    constexpr int64_t CORRECTED_OFFSET_US = SEEDED_SERVER_OFFSET_US + 5000;
    newcomer->time_filter().update(CORRECTED_OFFSET_US, /*max_error=*/1000,
                                   first_measured_at + 1000);
    manager.refresh_published_state();
    EXPECT_EQ(client.get_client_time(SERVER_TS_US), SERVER_TS_US - CORRECTED_OFFSET_US)
        << "a correction after the first measurement never reached the slot";
}

// The sync task converts chunks with the current connection's offset. The fed
// chunks are stamped in the server's clock, so a task that never saw the filter (parked unsynced)
// or a conversion that skipped the offset (every chunk late) never reaches the sink. No timeout of
// its own, as in SyncTaskDecodesAChunkWhileTheProtocolTaskIsStopped.
TEST(ClientLifecycle, TheSyncTaskConvertsEachChunkWithTheCurrentOffset) {
    ConnectionObservation observation;  // Outlives the client
    VirtualSinkListener listener;
    TestNetworkProvider network;
    SendspinClient client(make_stand_in_config(STREAM_FILTER_OFFSET_TEST_PORT));
    client.set_network_provider(&network);
    PlayerRole& player = client.add_player(make_pcm_player_config());
    player.set_listener(&listener);
    listener.attach(player);
    ASSERT_TRUE(client.start());

    start_stream_on(client, make_synced_connection(&observation));
    {
        ChunkFeeder feeder(client, ChunkFeeder::snapshot(client), listener,
                           SEEDED_SERVER_OFFSET_US);
        listener.wait_for_decoded();
    }

    client.stop();
    EXPECT_EQ(listener.stream_ends, 1);
}

// A stream's connection dropped mid-stream carries exactly one client/goodbye on its wire and
// is freed on the protocol task (here the test thread, which plays it), never on the sync task's:
// the sync task holds no connection reference of its own. One that did would keep the connection
// alive past the drop and free it on the audio thread when the stream ended.
TEST(ClientLifecycle, ADroppedStreamConnectionIsGoodbyedOnceAndFreedOnTheProtocolTask) {
    ConnectionObservation observation;  // Outlives the client
    CountingPlayerListener listener;
    TestNetworkProvider network;
    SendspinClient client(make_stand_in_config(STREAM_FILTER_MIDSTREAM_TEST_PORT));
    client.set_network_provider(&network);
    client.add_player(make_pcm_player_config()).set_listener(&listener);
    ASSERT_TRUE(client.start());

    auto conn = std::make_shared<ObservedConnection>(&observation);
    SendspinConnection* streamed = conn.get();
    start_stream_on(client, std::move(conn));
    ConnectionManager& manager = *client.connection_manager_;

    manager.drop_connection(streamed, SendspinGoodbyeReason::ANOTHER_SERVER);
    pump_until(client, [&] { return listener.stream_ends == 1; });
    pump_until(client, [&] { return observation.destroyed.load(); });

    EXPECT_EQ(observation.goodbyes.load(), 1)
        << "expected exactly one client/goodbye on this connection's wire";
    // Private read: nothing a caller or peer observes distinguishes the destructor's thread.
    EXPECT_EQ(observation.destroyed_on, std::this_thread::get_id())
        << "the connection was freed on a thread other than the one playing the protocol task";

    client.stop();
}

// Destroying a running client releases the inbound ring only once the role threads are stopped
// and their item lists unbound. A LOCAL item (one the protocol task wrote itself, here a chunk
// copied into the ring) that its holder already returned but the task never took in ring order
// is counted on the ring's reset through its holder's list; with the roles reset first that list
// is freed memory, and the process crashes or is reported by AddressSanitizer. The test thread
// plays the protocol task (handle_binary()), so nothing takes the item in ring order before the
// destructor.
TEST(ClientLifecycle, DestroyingARunningClientWithAReturnedLocalItemIsClean) {
    CountingPlayerListener listener;
    TestNetworkProvider network;
    auto client = std::make_unique<SendspinClient>(make_stand_in_config(0));
    client->set_network_provider(&network);
    client->add_player(make_pcm_player_config()).set_listener(&listener);
    ASSERT_TRUE(client->start());
    play_protocol_task(*client);

    PlayerRole::Impl& impl = *client->player_->impl_;
    InboundRing& ring = *impl.sync_task->inbound().ring();
    std::vector<uint8_t> chunk(13 + 4, 0x00);
    chunk[0] = SENDSPIN_BINARY_PLAYER_AUDIO;
    InboundMessage message;
    message.data = chunk.data();
    message.len = chunk.size();
    impl.handle_binary(message, true);
    // The idle sync task may already have discarded the chunk and emptied the quota, so the
    // hand-over is read from state the sync thread cannot change: the chunk was copied into the
    // ring (ring_'s items_waiting_ under mtx_), where it waits for a ring-order take only this
    // thread (as the protocol task) makes, and was not dropped (drop_log_'s dropped_), which an
    // over-quota hand-over does after the copy.
    size_t waiting = 0;
    {
        std::lock_guard<std::mutex> lock(ring.ring_.mtx_);
        waiting = ring.ring_.items_waiting_;
    }
    ASSERT_EQ(waiting, 1U) << "the chunk was never copied into the ring";
    ASSERT_EQ(impl.sync_task->inbound().drop_log_.dropped_, 0U)
        << "the chunk was copied but dropped instead of handed to the sync task";

    // The idle sync task discards a chunk with no stream behind it, which is its holder's return.
    wait_until([&] { return ring.quota(InboundHolder::PLAYER).outstanding() == 0; });
    client.reset();
}

// The ring's floor and the longest message it takes follow the enabled roles: a 16 KiB JSON
// message every admitted connection can be sent, the longest chunk the player's and the
// visualizer's advertised buffers let the server send, and a maximal Noise frame with the artwork
// role, whatever its image cap: the server sends a refused image's bytes in maximal frames too.
// A client without the player or artwork is floored at two JSON messages (2 x 16,440 =
// 32,880 bytes) instead of two maximal frames (131,152), and a small player's ring follows its
// buffer: 25,000 bytes advertise 16,666, so its chunks are at most 16,682 bytes with the tag and
// the ring is 25,000 + 8,064 held pass-through + 2 x 16,724 = 66,512 bytes; a visualizer
// advertising a seventh of 140,000 bytes is sent messages of up to 20,016, and at 30 loudness
// frames a second (2,040 stored bytes) holds its oldest for 69 s, which pins 69 s of state JSON
// and 9 time bursts behind it (70,656 + 22,464 bytes). Every ring also carries a baseline of two
// of its longest messages that can sit behind a held item (2 x 65,576 bytes with artwork). The
// artwork role adds its quota of one image per channel in flight, sent in parts of at least
// 4,096 bytes (133,024 stored bytes for one default 128 KiB channel: the image plus 61 bytes for
// each of 32 parts; 40,610 for a 40,000-byte one in 10 parts), and behind the player's 87 s hold
// two more returned images (one per 30 s). Controller and metadata hold nothing, so they leave
// the no-role budget unchanged. The time replies follow the configured burst cadence:
// the default player syncing every second instead of every 9 s holds 89 bursts of 8 replies
// (312 stored bytes each) behind its 87 s hold instead of 11. Read from the ring the client
// creates (inbound_ring_'s storage_), so every role's figures and the burst configuration have to
// reach the derivation. Each row also reads the buffer_capacity the stream roles' client/hello
// advertises (build_hello_fields()), which never exceeds the ring's largest item, so any one
// chunk the server may send fits an item: the default player's two-thirds share (666,666 bytes)
// is capped at the default ring's 623,808, while the 25,000-byte player's 16,666, the default
// player's share in the larger rings and the visualizer's seventh stay as derived.
TEST(ClientLifecycle, TheInboundRingFollowsTheEnabledRoles) {
    enum : uint8_t {
        PLAYER = 1 << 0,
        SMALL_PLAYER = 1 << 1,
        VISUALIZER = 1 << 2,
        ARTWORK = 1 << 3,
        SMALL_ARTWORK = 1 << 4,
        CONTROLLER_METADATA = 1 << 5,
        LARGE_VISUALIZER = 1 << 6,
    };
    struct Row {
        const char* name;
        uint8_t roles;
        size_t expected_bytes;
        size_t expected_max_message_bytes;
        /// The buffer_capacity each stream role's client/hello advertises; 0 without the role.
        size_t expected_player_advertised;
        size_t expected_visualizer_advertised;
        int64_t burst_interval_ms{SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS};
    };
    const Row rows[] = {
        {"no roles: two JSON messages", 0, 32880, 16400, 0, 0},
        {"controller and metadata: the no-role budget", CONTROLLER_METADATA, 32880, 16400, 0, 0},
        {"visualizer only: its 4,096-byte quota, 3 s of pass-through, the JSON floor", VISUALIZER,
         45040, 22480, 0, 585},
        {"a 140,000-byte visualizer: 69 s of pass-through, two 20,016-byte messages",
         LARGE_VISUALIZER, 273232, INBOUND_MAX_MESSAGE_BYTES, 0, 20000},
        {"a 25,000-byte player: two of its longest chunks, its share advertised uncapped",
         SMALL_PLAYER, 66512, 33216, 16666, 0},
        {"artwork only: one default image in flight and the two-frame baseline", ARTWORK, 264176,
         INBOUND_MAX_MESSAGE_BYTES, 0, 0},
        {"artwork capped at 40,000-byte images: one in flight and the baseline", SMALL_ARTWORK,
         171764, INBOUND_MAX_MESSAGE_BYTES, 0, 0},
        {"Control: the default player, its advertised share capped at the ring's largest item",
         PLAYER, 1247696, INBOUND_MAX_MESSAGE_BYTES, 623808, 0},
        {"the default player, a time burst every second: its share fits the larger ring", PLAYER,
         1442384, INBOUND_MAX_MESSAGE_BYTES, 666666, 0, 1000},
        {"every role", PLAYER | VISUALIZER | ARTWORK | CONTROLLER_METADATA, 1828344,
         INBOUND_MAX_MESSAGE_BYTES, 666666, 585},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        TestNetworkProvider network;
        SendspinClientConfig config = make_config(0);
        config.time_burst_interval_ms = row.burst_interval_ms;
        SendspinClient client(config);
        client.set_network_provider(&network);
        if ((row.roles & (PLAYER | SMALL_PLAYER)) != 0) {
            PlayerRoleConfig player = make_pcm_player_config();
            player.audio_buffer_capacity = (row.roles & PLAYER) != 0
                                               ? PlayerRoleConfig::DEFAULT_AUDIO_BUFFER_CAPACITY
                                               : 25000;
            client.add_player(player);
        }
        if ((row.roles & (VISUALIZER | LARGE_VISUALIZER)) != 0) {
            VisualizerRoleConfig visualizer = make_visualizer_config();
            if ((row.roles & LARGE_VISUALIZER) != 0) {
                visualizer.support.buffer_capacity = 140000;
            }
            client.add_visualizer(std::move(visualizer));
        }
        if ((row.roles & (ARTWORK | SMALL_ARTWORK)) != 0) {
            ArtworkRoleConfig artwork;
            artwork.preferred_formats.push_back(
                {SendspinImageSource::ALBUM, SendspinImageFormat::JPEG, 100, 100, false});
            if ((row.roles & SMALL_ARTWORK) != 0) {
                artwork.preferred_formats.back().max_image_bytes = 40000;
            }
            client.add_artwork(artwork);
        }
        if ((row.roles & CONTROLLER_METADATA) != 0) {
            client.add_controller();
            client.add_metadata();
        }
        ASSERT_TRUE(client.start());
        EXPECT_EQ(client.inbound_ring_->storage_.size(), row.expected_bytes);
        EXPECT_EQ(client.inbound_ring_->max_message_bytes(), row.expected_max_message_bytes);
        // The local-copy bound is the physical one alone, the Noise-frame cap being a fact about
        // received messages only.
        EXPECT_EQ(client.inbound_ring_->max_item_message_bytes(),
                  SharedRingLayout::max_item_size(row.expected_bytes) - sizeof(InboundItemHeader));
        ClientHelloMessage hello;
        if (client.player_) {
            client.player_->impl_->build_hello_fields(hello);
        }
        if (client.visualizer_) {
            client.visualizer_->impl_->build_hello_fields(hello);
        }
        EXPECT_EQ(hello.player_v1_support ? hello.player_v1_support->buffer_capacity : 0U,
                  row.expected_player_advertised);
        EXPECT_EQ(hello.visualizer_support ? hello.visualizer_support->buffer_capacity : 0U,
                  row.expected_visualizer_advertised);
        client.stop();
    }
}

}  // namespace
