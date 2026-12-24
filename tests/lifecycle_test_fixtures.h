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

/// @file lifecycle_test_fixtures.h
/// @brief Shared scaffolding for the connection-lifecycle integration suites: fake Sendspin
/// "server" peers that speak real Noise KKpsk2 over a real loopback WebSocket, plus the
/// network/persistence providers and the main-loop pump the suites drive them with.
///
/// The fakes play the Noise INITIATOR role using raw noise-c (the project's own NoiseSession
/// class only implements the responder side, matching the "client is always the Noise responder"
/// invariant), reusing the crypto plumbing in noise_test_helpers.h (build_initiator /
/// raw_encrypt / raw_decrypt) but driven over a real socket instead of in-process function calls.

#pragma once

#include "crypto/constants.h"
#include "crypto/keys.h"
#include "noise_test_helpers.h"
#include "record_test_helpers.h"
#include "test_util.h"
#include "platform/base64.h"
#include "platform/crypto.h"
#include "platform/time.h"
#include "sendspin/client.h"
#include "sendspin/color_role.h"
#include "sendspin/metadata_role.h"
#include "sendspin/persistence_codec.h"
#include "sendspin/player_role.h"
#include "sendspin/types.h"
#include "sendspin/visualizer_role.h"

#include <ixwebsocket/IXConnectionState.h>
#include <ixwebsocket/IXWebSocket.h>
#include <ixwebsocket/IXWebSocketMessage.h>
#include <ixwebsocket/IXWebSocketMessageType.h>
#include <ixwebsocket/IXWebSocketServer.h>

// noise-c is a C library
extern "C" {
#include <noise/protocol/buffer.h>
#include <noise/protocol/cipherstate.h>
#include <noise/protocol/constants.h>
#include <noise/protocol/dhstate.h>
#include <noise/protocol/handshakestate.h>
}

#include <ArduinoJson.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace sendspin {

inline std::string server_url(uint16_t port) {
    return "ws://127.0.0.1:" + std::to_string(port) + "/sendspin";
}

class TestNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        return true;
    }
};

// Seeds the client's RecordStore with known LONG_TERM records (server-side pairing is not under
// test here) so a fake server that knows the same psk_id/psk resolves to PskCategory::LONG_TERM,
// matching the PSK category the admission tests need. Optionally also seeds the last-played
// server_id that the rank-0 arbitration tiebreak keys on.
//
// write_blob is left at the base class's rejecting default: nothing here is meant to
// observe writes, and a store that accepted them would let a test's own traffic (a playback
// recency flush, the keypair save) mutate the seed mid-run. Tests that need to observe or shape a write
// bring their own provider.
class TestPersistenceProvider : public SendspinPersistenceProvider {
public:
    explicit TestPersistenceProvider(SendspinPairingRecord record) : records_{std::move(record)} {}

    explicit TestPersistenceProvider(std::vector<SendspinPairingRecord> records)
        : records_(std::move(records)) {}

    /// Seeds persistence_keys::LAST_PLAYED. Must be called before start(), which is where
    /// the client loads it into ConnectionManager::last_played_server_id_.
    void set_last_played_server_id(std::string server_id) {
        this->last_played_server_id_ = std::move(server_id);
    }

    std::optional<size_t> read_blob(std::string_view key, std::span<uint8_t> out) override {
        if (is_record_key(key)) {
            return serve_blob(seeded_record_blob(this->records_, key), out);
        }
        if (key == persistence_keys::LAST_PLAYED && !this->last_played_server_id_.empty()) {
            // Stored as the public key the id encodes.
            return serve_blob(
                blob_bytes(public_key_from_peer_id(this->last_played_server_id_).value()), out);
        }
        return std::nullopt;
    }

private:
    std::vector<SendspinPairingRecord> records_;
    std::string last_played_server_id_;
};

/// Pumps client.loop() until pred() is true. No timeout: a regression hangs here and the suite
/// watchdog reports it by name.
inline void pump_until(SendspinClient& client, const std::function<bool()>& pred) {
    for (;;) {
        client.loop();
        if (pred()) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

/// Pumps client.loop() for a fixed window. Only for spacing events or "must not happen" checks:
/// a window that is too short can miss a regression, never fail a correct run.
///
/// The window every encrypted-lifecycle test ends on, right after disconnect(), is the spacing
/// kind: it gives the queued client/goodbye a few ticks to reach the fake server before the
/// client is destroyed, so the peer sees the close the wire would carry. Nothing is asserted
/// after it, and a test that does assert on the goodbye waits for it instead.
inline void pump_for(SendspinClient& client, int duration_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(duration_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        client.loop();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

/// The server_id server_information() reports, nullopt for none, after one loop(): the protocol
/// task hands the main loop a changed server before it moves the connected flag a test waited
/// on, so that loop() takes it.
inline std::optional<std::string> refreshed_server_id(SendspinClient& client) {
    client.loop();
    const std::optional<ServerInformation> info = client.server_information();
    if (!info.has_value()) {
        return std::nullopt;
    }
    return std::string(info->server_id);
}

/// Waits for pred() without pumping the client: for observations on a fake peer after the client
/// has been stopped or destroyed, when loop() is not the thing that would satisfy the predicate.
/// Unbounded, for the same reason as pump_until.
inline void wait_until(const std::function<bool()>& pred) {
    while (!pred()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

/// Reports whether pred() stayed false for a fixed window, without pumping the client. Only for
/// "must not happen" checks on a monotonic observation: a window that is too short can miss a
/// regression, never fail a correct run. A predicate that must become true waits on wait_until
/// instead, where elapsed time is not part of the verdict.
inline bool never_within(const std::function<bool()>& pred, int duration_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(duration_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return true;
}

/// A fresh long-term pairing record, the PSK behind it, and the server identity the record is
/// bound to, so a test can seed the client's RecordStore and hand the same PSK and identity to a
/// fake server. The record carries that identity's peer_id because every long-term PSK is
/// checked against the server it was minted for (connection.md "Pre-Shared Key"). The connection
/// resolves to PskCategory::LONG_TERM, which admits the empty activity set and {playback}.
struct PairedPeer {
    SendspinPairingRecord record;
    std::array<uint8_t, NOISE_PSK_SIZE> psk{};
    Identity server_identity{Identity::generate().value()};
};

inline PairedPeer make_paired_peer() {
    PairedPeer peer;
    platform_random_bytes(peer.psk.data(), peer.psk.size());
    peer.record.psk_id = psk_id_for(peer.psk);
    peer.record.psk = peer.psk;
    peer.record.server_id = peer.server_identity.peer_id();
    return peer;
}

/// A SendspinClient wired to a fresh PairedPeer's TestNetworkProvider/TestPersistenceProvider,
/// ready for the test to finish any per-scenario setup (extra roles, extra config fields) before
/// calling start(). SendspinClient is not movable (it owns a std::mutex), so it is heap-allocated
/// and this bundle is meant to be constructed once, in place, at the call site, mirroring the
/// peer + network + persistence + client + start + pump bundle every lifecycle test needs.
class PairedClientBundle {
public:
    explicit PairedClientBundle(SendspinClientConfig config)
        : peer(make_paired_peer()),
          persistence(this->peer.record),
          client_(std::make_unique<SendspinClient>(std::move(config))) {
        this->client_->set_network_provider(&this->network);
        this->client_->set_persistence_provider(&this->persistence);
    }

    SendspinClient& client() {
        return *this->client_;
    }

    /// Starts the client, which binds the WS server before it returns (the network provider
    /// reports ready), so a fake server may connect as soon as this returns.
    bool start() {
        return this->client_->start();
    }

    PairedPeer peer;
    TestNetworkProvider network;
    TestPersistenceProvider persistence;

private:
    std::unique_ptr<SendspinClient> client_;
};

/// The psk_category code (messaging.md "noise/handshake") a server declares for a psk_id when the
/// test has not said otherwise: the Sentinel PSK is the one every peer holds, and anything else a
/// fake server was handed is a long-term record. Pairing PSKs are declared explicitly, since no
/// property of the id distinguishes one.
inline const char* default_psk_category_code(const std::string& psk_id) {
    return psk_id == SENTINEL_PSK_ID ? "sn" : "lt";
}

inline std::vector<uint8_t> write_msg1(NoiseHandshakeState* hs, const std::string& psk_id,
                                       const std::string& psk_category) {
    std::string psk_id_json =
        "{\"psk_id\":\"" + psk_id + "\",\"psk_category\":\"" + psk_category + "\"}";
    std::vector<uint8_t> msg1_raw(4096);
    NoiseBuffer msg1_out;
    noise_buffer_set_output(msg1_out, msg1_raw.data(), msg1_raw.size());
    NoiseBuffer payload_in;
    noise_buffer_set_input(
        payload_in, const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(psk_id_json.data())),
        psk_id_json.size());
    if (noise_handshakestate_write_message(hs, &msg1_out, &payload_in) != NOISE_ERROR_NONE) {
        return {};
    }
    msg1_raw.resize(msg1_out.size);
    return msg1_raw;
}

inline std::string noise_handshake_envelope(const std::vector<uint8_t>& noise_bytes) {
    std::string encoded = b64url_encode(noise_bytes.data(), noise_bytes.size());
    JsonDocument doc;
    doc["type"] = "noise/handshake";
    doc["payload"]["data"] = encoded;
    std::string out;
    serializeJson(doc, out);
    return out;
}

/// @brief Shared Noise KKpsk2-INITIATOR simulation logic for FakeEncryptedServer and
/// FakeOutboundEncryptedServer: driving the client/init -> server/init -> noise/handshake
/// msg1/msg2 exchange for the initial handshake, encrypting/sending application frames, and
/// decrypting inbound ones. Two concrete fixtures sit on top of this shared base (rather than
/// one) because they exercise different DUT connection-establishment and
/// disconnect()/close_transport_now() code paths: see FakeOutboundEncryptedServer's class comment
/// for why. Each subclass implements send_text_frame_locked()/send_binary_frame_locked() over its
/// own transport handle and keeps its own type-specific dispatch (client/hello, client/goodbye,
/// in-band re-handshake, etc.).
class NoiseInitiatorFixtureBase {
public:
    virtual ~NoiseInitiatorFixtureBase() {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->init_hs_ != nullptr) {
            noise_handshakestate_free(this->init_hs_);
        }
    }

    std::optional<std::string> goodbye_reason() const {
        std::lock_guard<std::mutex> lock(this->goodbye_mutex_);
        return this->goodbye_reason_;
    }

protected:
    /// @param psk_category The psk_category to declare in the initial handshake's message 1;
    ///                     empty means the default for psk_id (see default_psk_category_code).
    NoiseInitiatorFixtureBase(std::string suite_name, Identity server_identity, std::string psk_id,
                              std::array<uint8_t, NOISE_PSK_SIZE> psk, std::string server_hello_name,
                              std::string psk_category = "")
        : suite_name_(std::move(suite_name)),
          server_identity_(server_identity),
          psk_id_(std::move(psk_id)),
          psk_(psk),
          server_hello_name_(std::move(server_hello_name)),
          psk_category_(psk_category.empty() ? default_psk_category_code(this->psk_id_)
                                             : std::move(psk_category)) {}

    // Sends `frame` as a WebSocket TEXT/BINARY frame over the concrete transport. Caller must
    // hold crypto_mutex_. A dead/absent socket is silently swallowed, matching every call site's
    // pre-refactor behavior of never checking the underlying send's result.
    virtual void send_text_frame_locked(const std::string& frame) = 0;
    virtual void send_binary_frame_locked(const std::string& frame) = 0;

    /// Sends `json` as one Noise transport binary frame: [MSG_TYPE_JSON_BODY | utf8(json)],
    /// encrypted under the currently active send cipher. Caller must hold crypto_mutex_.
    void send_encrypted_locked(const std::string& json) {
        std::vector<uint8_t> plaintext(1 + json.size());
        plaintext[0] = MSG_TYPE_JSON_BODY;
        std::memcpy(plaintext.data() + 1, json.data(), json.size());
        auto ct = raw_encrypt(this->active_.send_cs, plaintext);
        if (ct.empty()) {
            return;
        }
        this->send_binary_frame_locked(std::string(ct.begin(), ct.end()));
    }

    // Drives the client/init leg of the initial handshake: records the client's ephemeral
    // pubkey (client_id_b64), replies with server/init, then builds the Noise INITIATOR state
    // and sends msg1. client_init_text is the raw incoming message, kept verbatim as the first
    // half of the handshake prologue. Caller must hold crypto_mutex_.
    void handle_client_init_locked(const std::string& client_init_text,
                                   const char* client_id_b64) {
        auto client_pub = b64url_decode(client_id_b64);
        if (!client_pub.has_value() || client_pub->size() != X25519_KEY_SIZE) {
            return;
        }
        std::copy(client_pub->begin(), client_pub->end(), this->client_pubkey_.begin());
        this->client_init_text_ = client_init_text;

        JsonDocument sdoc;
        sdoc["type"] = "server/init";
        sdoc["payload"]["server_id"] = this->server_identity_.peer_id();
        sdoc["payload"]["version"] = PROTOCOL_VERSION;
        std::string server_init_text;
        serializeJson(sdoc, server_init_text);
        this->server_init_text_ = server_init_text;
        this->send_text_frame_locked(server_init_text);

        std::string prologue_str = this->client_init_text_ + this->server_init_text_;
        this->init_hs_ = build_initiator(
            this->suite_name_, this->server_identity_.private_bytes.data(),
            this->server_identity_.public_bytes.data(), this->client_pubkey_.data(),
            this->psk_.data(), reinterpret_cast<const uint8_t*>(prologue_str.data()),
            prologue_str.size());
        if (this->init_hs_ == nullptr) {
            return;
        }
        auto msg1_bytes = write_msg1(this->init_hs_, this->psk_id_, this->psk_category_);
        if (msg1_bytes.empty()) {
            noise_handshakestate_free(this->init_hs_);
            this->init_hs_ = nullptr;
            return;
        }
        this->send_text_frame_locked(noise_handshake_envelope(msg1_bytes));
    }

    // Completes the initial handshake from the client's msg2 (data_b64 = payload.data): reads it
    // into init_hs_, splits into the active cipher pair, records the handshake hash (a subclass
    // may need it as the prologue for a later in-band re-handshake), and sends the post-handshake
    // server/hello. Caller must hold crypto_mutex_ and must have already checked
    // init_hs_ != nullptr.
    void handle_initial_msg2_locked(const char* data_b64) {
        auto msg2_bytes = b64url_decode(data_b64);
        if (!msg2_bytes.has_value()) {
            return;
        }
        std::vector<uint8_t> payload_buf(512);
        NoiseBuffer msg2_in;
        noise_buffer_set_input(msg2_in, msg2_bytes->data(), msg2_bytes->size());
        NoiseBuffer payload_out;
        noise_buffer_set_output(payload_out, payload_buf.data(), payload_buf.size());
        if (noise_handshakestate_read_message(this->init_hs_, &msg2_in, &payload_out) !=
            NOISE_ERROR_NONE) {
            noise_handshakestate_free(this->init_hs_);
            this->init_hs_ = nullptr;
            return;
        }
        std::array<uint8_t, 32> h{};
        noise_handshakestate_get_handshake_hash(this->init_hs_, h.data(), h.size());
        NoiseCipherState* send_cs = nullptr;
        NoiseCipherState* recv_cs = nullptr;
        if (noise_handshakestate_split(this->init_hs_, &send_cs, &recv_cs) != NOISE_ERROR_NONE) {
            noise_handshakestate_free(this->init_hs_);
            this->init_hs_ = nullptr;
            return;
        }
        noise_handshakestate_free(this->init_hs_);
        this->init_hs_ = nullptr;

        this->active_.reset();
        this->active_.send_cs = send_cs;
        this->active_.recv_cs = recv_cs;
        this->prior_h_ = h;

        JsonDocument hdoc;
        hdoc["type"] = "server/hello";
        hdoc["payload"]["name"] = this->server_hello_name_;
        std::string hello_text;
        serializeJson(hdoc, hello_text);
        this->send_encrypted_locked(hello_text);
    }

    // Decrypts an inbound binary frame and returns its JSON text, or nullopt if no session is
    // active yet, decrypt fails, or the leading type byte is not MSG_TYPE_JSON_BODY. Does not
    // itself parse the JSON: callers deserialize it into their own JsonDocument. Caller must hold
    // crypto_mutex_.
    std::optional<std::string> decrypt_json_locked(const std::string& bytes) {
        auto pt = this->decrypt_locked(bytes);
        if (!pt.has_value() || pt->front() != MSG_TYPE_JSON_BODY) {
            return std::nullopt;
        }
        return std::string(reinterpret_cast<char*>(pt->data() + 1), pt->size() - 1);
    }

    // Decrypts an inbound binary frame into its plaintext, type byte first, or nullopt if no
    // session is active yet or decrypt fails. Caller must hold crypto_mutex_.
    std::optional<std::vector<uint8_t>> decrypt_locked(const std::string& bytes) {
        if (this->active_.send_cs == nullptr) {
            return std::nullopt;
        }
        std::vector<uint8_t> ct(bytes.begin(), bytes.end());
        auto pt = raw_decrypt(this->active_.recv_cs, std::move(ct));
        if (pt.empty()) {
            return std::nullopt;
        }
        return pt;
    }

    std::string suite_name_;
    Identity server_identity_;
    std::string psk_id_;
    std::array<uint8_t, NOISE_PSK_SIZE> psk_;
    std::string server_hello_name_;
    std::string psk_category_;

    // Guards every field below: the concrete subclass's message handlers run on IXWebSocket's own
    // thread(s), while the test thread may call into subclass methods (trigger_rehandshake,
    // send_tampered_frame, etc.) concurrently. The production responder needs no such lock: every
    // use of its session runs on the protocol task.
    mutable std::mutex crypto_mutex_;
    std::array<uint8_t, X25519_KEY_SIZE> client_pubkey_{};
    std::string client_init_text_;
    std::string server_init_text_;
    NoiseHandshakeState* init_hs_{nullptr};  // pending initial handshake
    CipherPair active_;
    std::array<uint8_t, 32> prior_h_{};

    mutable std::mutex goodbye_mutex_;
    std::optional<std::string> goodbye_reason_;
};

struct FakeEncryptedServerOptions {
    // Sent in the FIRST server/activate, the one that follows client/hello. Unset roles activate
    // every role that client/hello listed: the client acts on a role's traffic only while that role
    // is active (messaging.md "server/activate"), and closes on a role it did not list.
    std::string first_activities_json{R"(["playback"])"};
    std::optional<std::string> first_roles_json;
    // The psk_category the server declares in its Noise message 1 payload. Unset means the
    // default for the psk_id (see default_psk_category_code); tests that hand the fixture a
    // pairing PSK set "pr".
    std::optional<std::string> psk_category;
    // Present only when the first server/activate should select a pairing method (e.g.
    // "pairing_psk"), emitted as the nested payload.pairing object.
    std::optional<std::string> first_pairing_method;
    // Sent in the SECOND server/activate, the one connection.md "Re-handshake" makes the
    // server's first message under the new keys after a trigger_rehandshake() call. Unset roles
    // are the listed ones again, and an empty roles string omits active_roles from the message (see
    // send_activate_locked()).
    std::string second_activities_json{R"(["playback"])"};
    std::optional<std::string> second_roles_json;
    // Mirrors first_pairing_method for the SECOND server/activate: present only when it should
    // select a pairing method too (an in-band re-handshake onto a pairing PSK, mid-connection).
    std::optional<std::string> second_pairing_method;
    // When set, this raw JSON message is sent (encrypted) immediately BEFORE the first
    // server/activate: while the connection has finished the Noise handshake but has not
    // yet been admitted. Used to prove role-bound traffic is refused until admission.
    std::optional<std::string> pre_activate_message;
    // When set, this raw JSON message is sent (encrypted) immediately AFTER the first
    // server/activate, with no client message in between: role traffic a server sends right
    // behind the activation that admits the connection.
    std::optional<std::string> post_activate_message;
    // When true, no server/activate is ever sent. The connection completes the Noise handshake
    // (so its psk_id/category are resolved) and the hello exchange, but never proves itself, so
    // it stays in the nursery instead of being promoted.
    bool suppress_activate{false};
    // When true, client/pair-finalize is recorded but never acked, so the pairing attempt stays
    // in flight and the connection keeps the activation it was admitted on. Tests that need to
    // observe a connection mid-attempt set this; the pairing flows themselves leave it off.
    bool withhold_pair_finalize_ack{false};
    // When true, every client/time is answered with a server/time whose clock is the client's
    // own plus server_clock_offset_us (both sides read platform_time_us()). Off by default: a
    // peer that never answers stays silent, which the liveness tests rely on; each burst then
    // ends when its first message's wait runs out, and no client/state arrives, since the first
    // waits for the clock. A test that asserts a goodbye with this on lets the first burst end
    // before the close: a reply sent to a socket the client has closed resets it, which can
    // discard the goodbye unread.
    bool answer_time{false};
    // With answer_time, the client/time (counted from 0 on the connection) left unanswered, as a
    // server that loses one reply does; none when unset.
    std::optional<int> unanswered_time_message;
    // How far the answered server clock runs ahead of the client's. Nonzero lets a test tell a
    // timestamp mapped onto the server clock from one left on the client's.
    int64_t server_clock_offset_us{0};
};

/// A server that answers client/time, so the client's clock syncs and its client/state arrives.
inline FakeEncryptedServerOptions answering_server_options() {
    FakeEncryptedServerOptions options;
    options.answer_time = true;
    return options;
}

/// The name every FakeEncryptedServer sends in server/hello. Longer than the 22 characters libc++
/// keeps inline, so a heap copy of it shows in the allocation test under either standard library.
inline constexpr const char* FAKE_SERVER_HELLO_NAME = "Fake Encrypted Server Under Test";

class FakeEncryptedServer : public NoiseInitiatorFixtureBase {
public:
    FakeEncryptedServer(const std::string& url, std::string suite_name, Identity server_identity,
                        std::string psk_id, std::array<uint8_t, NOISE_PSK_SIZE> psk,
                        FakeEncryptedServerOptions options = {})
        : NoiseInitiatorFixtureBase(std::move(suite_name), server_identity, std::move(psk_id), psk,
                                    FAKE_SERVER_HELLO_NAME,
                                    options.psk_category.value_or("")),
          options_(std::move(options)) {
        this->ws_.setUrl(url);
        // connection.md "Server Initiated Connections": a server sends no Origin header, and the
        // client refuses an upgrade that carries one.
        this->ws_.setDisabledDefaultHeaders({"Origin"});
        this->ws_.disableAutomaticReconnection();
        this->ws_.setOnMessageCallback(
            [this](const ix::WebSocketMessagePtr& msg) { this->on_message(msg); });
        this->ws_.start();
    }

    ~FakeEncryptedServer() override {
        this->ws_.stop();
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->rehandshake_hs_ != nullptr) {
            noise_handshakestate_free(this->rehandshake_hs_);
        }
    }

    // Starts an in-band re-handshake to (new_psk_id, new_psk), sent encrypted under the
    // currently active session (mirrors handle_noise_rehandshake's "travels under the current
    // transport keys" contract). No-op (returns false) if the initial handshake never completed.
    /// @param psk_category The category to declare for new_psk_id; defaults to the one the id
    ///                     implies (see default_psk_category_code).
    bool trigger_rehandshake(const std::string& new_psk_id,
                             const std::array<uint8_t, NOISE_PSK_SIZE>& new_psk,
                             const std::string& psk_category = "") {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->active_.send_cs == nullptr) {
            return false;
        }
        NoiseHandshakeState* hs =
            build_initiator(this->suite_name_, this->server_identity_.private_bytes.data(),
                            this->server_identity_.public_bytes.data(),
                            this->client_pubkey_.data(), new_psk.data(), this->prior_h_.data(),
                            this->prior_h_.size());
        if (hs == nullptr) {
            return false;
        }
        auto msg1_bytes = write_msg1(
            hs, new_psk_id,
            psk_category.empty() ? default_psk_category_code(new_psk_id) : psk_category);
        if (msg1_bytes.empty()) {
            noise_handshakestate_free(hs);
            return false;
        }
        this->rehandshake_hs_ = hs;
        this->send_encrypted_locked(noise_handshake_envelope(msg1_bytes));
        return true;
    }

    int client_hello_count() const {
        return this->client_hello_count_.load();
    }

    int activate_count() const {
        return this->activate_count_.load();
    }

    /// client_state_count() when the most recent server/activate was sent: a client/state counted
    /// beyond it was sent in answer to that activation or later.
    int client_states_at_last_activate() const {
        return this->client_states_at_last_activate_.load();
    }

    /// The keys of supported_pair_methods from the most recent client/hello, in wire order.
    std::vector<std::string> hello_pair_methods() const {
        std::lock_guard<std::mutex> lock(this->pair_methods_mutex_);
        return this->hello_pair_methods_;
    }

    /// payload.unpaired_access.enabled from the most recent client/hello; nullopt before one, or
    /// when that hello omits it.
    std::optional<bool> hello_unpaired_access() const {
        std::lock_guard<std::mutex> lock(this->pair_methods_mutex_);
        return this->hello_unpaired_access_;
    }

    /// True once the WebSocket upgrade completed. closed() is also true for one that never did.
    bool opened() const {
        return this->opened_.load();
    }

    bool closed() const {
        return this->closed_.load();
    }

    // The PSK (and its derived psk_id) the client generated and sent via client/pair-finalize,
    // captured by the client/pair-finalize handler in handle_binary(). nullopt until pairing has
    // reached that point.
    std::optional<std::array<uint8_t, NOISE_PSK_SIZE>> learned_psk() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->learned_psk_;
    }

    std::optional<std::string> learned_psk_id() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->learned_psk_id_;
    }

    // The hash of the most recent completed Noise handshake, which a pairing-code attempt binds
    // its code and CPace sid to (pairing.md "PAKE").
    std::array<uint8_t, 32> handshake_hash() const {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        return this->prior_h_;
    }

    // Sends an arbitrary application JSON message over the active encrypted session.
    bool send_app_json(const std::string& json) {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->active_.send_cs == nullptr) {
            return false;
        }
        this->send_encrypted_locked(json);
        return true;
    }

    bool got_client_time() const {
        return this->got_client_time_.load();
    }

    // Sends one role binary message over the active encrypted session: type byte, big-endian
    // server timestamp, then the payload (the same body the cleartext wire carries).
    bool send_binary(uint8_t binary_type, int64_t timestamp_us, const std::string& payload) {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->active_.send_cs == nullptr) {
            return false;
        }
        std::vector<uint8_t> plaintext;
        plaintext.reserve(1 + 8 + payload.size());
        plaintext.push_back(binary_type);
        for (int shift = 56; shift >= 0; shift -= 8) {
            plaintext.push_back(static_cast<uint8_t>((timestamp_us >> shift) & 0xFF));
        }
        plaintext.insert(plaintext.end(), payload.begin(), payload.end());
        auto ct = raw_encrypt(this->active_.send_cs, plaintext);
        if (ct.empty()) {
            return false;
        }
        this->send_binary_frame_locked(std::string(ct.begin(), ct.end()));
        return true;
    }

    // Sends one role binary message whose body is already laid out: `body` is the decrypted
    // payload verbatim, starting with its type byte. For the roles whose wire layout is not
    // [type][timestamp][payload]: artwork puts a flags byte before the timestamp, and its parts
    // and cancels carry no timestamp at all (roles/artwork/v1.md "Artwork (Binary)").
    bool send_binary_body(const std::vector<uint8_t>& body) {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (this->active_.send_cs == nullptr) {
            return false;
        }
        auto ct = raw_encrypt(this->active_.send_cs, body);
        if (ct.empty()) {
            return false;
        }
        this->send_binary_frame_locked(std::string(ct.begin(), ct.end()));
        return true;
    }

    // Sends one player audio chunk: SENDSPIN_BINARY_PLAYER_AUDIO (4) with a zeroed PCM payload.
    // roles/player/v1.md "Audio Chunks (Binary)" puts a big-endian uint32 send_ahead between the
    // timestamp and the encoded audio.
    bool send_audio(int64_t timestamp_us, size_t payload_bytes, uint32_t send_ahead_us = 0) {
        std::string body;
        body.reserve(4 + payload_bytes);
        for (int shift = 24; shift >= 0; shift -= 8) {
            body.push_back(static_cast<char>((send_ahead_us >> shift) & 0xFF));
        }
        body.append(payload_bytes, '\0');
        return this->send_binary(4, timestamp_us, body);
    }

    // What the client/pair-init that started the pairing attempt carried, and whether one
    // arrived at all before client/pair-finalize (pairing.md "Pairing PSK Flow" has the client
    // send pair-init immediately before pair-finalize). Absent until a pair-init arrives.
    struct PairInitRecord {
        uint32_t pairing_index{};
        bool has_commit_b{};
    };

    std::optional<PairInitRecord> pair_init() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->pair_init_;
    }

    // Whether a client/pair-init had already arrived when client/pair-finalize did. False both
    // when no finalize has arrived and when one arrived with no init before it.
    bool pair_init_preceded_finalize() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->pair_init_preceded_finalize_;
    }

    int client_leave_count() const {
        return this->client_leave_count_.load();
    }

    // The command each client/command carried, in arrival order. Lets a test show that a role
    // message was, or was not, sent while its role was inactive.
    std::vector<std::string> controller_commands() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->controller_commands_;
    }

    // Each client/command's controller object, serialized, in arrival order. Lets a test read the
    // parameter a command carried (volume, mute, position_ms, offset_ms).
    std::vector<std::string> controller_objects() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->controller_objects_;
    }

    // Number of client/state messages received so far. Used to prove a client/state was, or was
    // not, sent before some later event (e.g. client/pair-finalize): a real server awaiting
    // pair-finalize treats an intervening client/state as a protocol error and hard-drops the
    // connection, so a test asserting the fix must observe this staying at 0 across that window.
    int client_state_count() const {
        return this->client_state_count_.load();
    }

    /// How many client/time messages arrived before the first client/state, -1 until one has.
    int client_times_before_first_state() const {
        return this->client_times_before_first_state_.load();
    }

    /// The client/state messages received, whole, in arrival order. Lets a test read the role
    /// objects a state carried, which is what the server derives each role's stream from.
    std::vector<std::string> client_states() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->client_states_;
    }

    /// One application message the client sent: its JSON type, or "binary" for a role binary
    /// message, and its body (the JSON text, or the whole binary message, type byte first).
    struct WireMessage {
        std::string type;
        std::vector<uint8_t> body;
    };

    /// Every application message received after the Noise handshake, in arrival order. Lets a
    /// test check how JSON messages and binary messages interleave on the wire.
    std::vector<WireMessage> messages() const {
        std::lock_guard<std::mutex> lock(this->messages_mutex_);
        return this->messages_;
    }

    /// pair/abort reasons the client sent, in arrival order.
    std::vector<std::string> pair_abort_reasons() const {
        std::lock_guard<std::mutex> lock(this->pair_mutex_);
        return this->pair_abort_reasons_;
    }

private:
    void on_message(const ix::WebSocketMessagePtr& msg) {
        if (msg->type == ix::WebSocketMessageType::Close ||
            msg->type == ix::WebSocketMessageType::Error) {
            this->closed_.store(true);
            return;
        }
        if (msg->type == ix::WebSocketMessageType::Open) {
            this->opened_.store(true);
            return;
        }
        if (msg->type != ix::WebSocketMessageType::Message) {
            return;
        }
        if (msg->binary) {
            this->handle_binary(msg->str);
        } else {
            this->handle_text(msg->str);
        }
    }

    void send_text_frame_locked(const std::string& frame) override {
        this->ws_.send(frame);
    }

    void send_binary_frame_locked(const std::string& frame) override {
        this->ws_.sendBinary(frame);
    }

    void handle_text(const std::string& text) {
        JsonDocument doc;
        if (deserializeJson(doc, text)) {
            return;
        }
        const char* type = doc["type"] | "";

        if (std::strcmp(type, "client/goodbye") == 0) {
            // A goodbye in CLEARTEXT, which messaging.md "Communication" forbids: recorded like the
            // encrypted one in handle_binary(), so a test that expects none sees it.
            std::lock_guard<std::mutex> glock(this->goodbye_mutex_);
            this->goodbye_reason_ = doc["payload"]["reason"] | "";
            return;
        }

        std::lock_guard<std::mutex> lock(this->crypto_mutex_);

        if (std::strcmp(type, "client/init") == 0) {
            const char* client_id_b64 = doc["payload"]["client_id"] | "";
            this->handle_client_init_locked(text, client_id_b64);
            return;
        }

        if (std::strcmp(type, "noise/handshake") == 0 && this->init_hs_ != nullptr) {
            // The client's msg2 for the INITIAL handshake (still cleartext TEXT per the
            // pre-transport exchange).
            const char* data_b64 = doc["payload"]["data"] | "";
            this->handle_initial_msg2_locked(data_b64);
        }
    }

    void handle_binary(const std::string& bytes) {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        auto plaintext = this->decrypt_locked(bytes);
        if (!plaintext.has_value()) {
            return;
        }
        if (plaintext->front() != MSG_TYPE_JSON_BODY) {
            // A role binary message (the source's audio chunks): logged whole, type byte first.
            std::lock_guard<std::mutex> mlock(this->messages_mutex_);
            this->messages_.push_back({"binary", std::move(plaintext.value())});
            return;
        }
        const std::string json(reinterpret_cast<const char*>(plaintext->data() + 1),
                               plaintext->size() - 1);
        JsonDocument doc;
        if (deserializeJson(doc, json)) {
            return;
        }
        const char* type = doc["type"] | "";
        {
            std::lock_guard<std::mutex> mlock(this->messages_mutex_);
            this->messages_.push_back({type, std::vector<uint8_t>(json.begin(), json.end())});
        }

        if (std::strcmp(type, "client/hello") == 0) {
            this->client_hello_count_.fetch_add(1);
            this->hello_roles_json_ = doc["payload"]["supported_roles"].as<std::string>();
            {
                std::lock_guard<std::mutex> plock(this->pair_methods_mutex_);
                this->hello_pair_methods_.clear();
                for (JsonPairConst m :
                     doc["payload"]["supported_pair_methods"].as<JsonObjectConst>()) {
                    this->hello_pair_methods_.emplace_back(m.key().c_str());
                }
                JsonVariantConst enabled = doc["payload"]["unpaired_access"]["enabled"];
                this->hello_unpaired_access_ =
                    enabled.is<bool>() ? std::optional<bool>(enabled.as<bool>()) : std::nullopt;
            }
            if (this->options_.suppress_activate) {
                return;
            }
            if (this->options_.pre_activate_message.has_value()) {
                // Ordered strictly before the activate on the same encrypted stream, so the DUT
                // sees it while the connection is handshake-complete but not yet admitted.
                this->send_encrypted_locked(this->options_.pre_activate_message.value());
            }
            this->send_activate_locked();
            if (this->options_.post_activate_message.has_value()) {
                this->send_encrypted_locked(this->options_.post_activate_message.value());
            }
            return;
        }

        if (std::strcmp(type, "client/time") == 0) {
            this->got_client_time_.store(true);
            const int index = this->client_time_count_.fetch_add(1);
            if (this->options_.answer_time && this->options_.unanswered_time_message != index) {
                const long long client_transmitted = doc["payload"]["client_transmitted"] | 0LL;
                const int64_t now = platform_time_us() + this->options_.server_clock_offset_us;
                this->send_encrypted_locked(
                    std::string(R"({"type":"server/time","payload":{)") +
                    "\"client_transmitted\":" + std::to_string(client_transmitted) +
                    ",\"server_received\":" + std::to_string(now) +
                    ",\"server_transmitted\":" + std::to_string(now) + "}}");
            }
            return;
        }

        if (std::strcmp(type, "client/goodbye") == 0) {
            const char* reason = doc["payload"]["reason"] | "";
            {
                std::lock_guard<std::mutex> glock(this->goodbye_mutex_);
                this->goodbye_reason_ = reason;
            }
            return;
        }

        if (std::strcmp(type, "client/pair-init") == 0) {
            PairInitRecord record;
            record.pairing_index = doc["payload"]["pairing_index"] | 0U;
            record.has_commit_b = doc["payload"]["commit_B"].is<const char*>();
            std::lock_guard<std::mutex> plock(this->pair_mutex_);
            this->pair_init_ = record;
            return;
        }

        if (std::strcmp(type, "client/pair-finalize") == 0) {
            {
                std::lock_guard<std::mutex> plock(this->pair_mutex_);
                this->pair_init_preceded_finalize_ = this->pair_init_.has_value();
            }
            // The client generated a fresh long-term PSK and is handing it to us to store
            // server-side; ack it so the client commits its own pending record. Capture the PSK
            // (and its derived psk_id) so the test can later trigger the post-pairing in-band
            // re-handshake with it, exactly like a real server rekeying onto the new PSK.
            const char* psk_b64 = doc["payload"]["long_term_psk"] | "";
            auto psk_bytes = b64url_decode(psk_b64);
            if (psk_bytes.has_value() && psk_bytes->size() == NOISE_PSK_SIZE) {
                std::array<uint8_t, NOISE_PSK_SIZE> psk{};
                std::copy(psk_bytes->begin(), psk_bytes->end(), psk.begin());
                {
                    std::lock_guard<std::mutex> plock(this->pair_mutex_);
                    this->learned_psk_ = psk;
                    this->learned_psk_id_ = psk_id_for(psk);
                }
                if (!this->options_.withhold_pair_finalize_ack) {
                    this->send_encrypted_locked(R"({"type":"server/pair-finalize","payload":{}})");
                }
            }
            return;
        }

        if (std::strcmp(type, "pair/abort") == 0) {
            std::lock_guard<std::mutex> plock(this->pair_mutex_);
            this->pair_abort_reasons_.emplace_back(doc["payload"]["reason"] | "");
            return;
        }

        if (std::strcmp(type, "client/leave") == 0) {
            this->client_leave_count_.fetch_add(1);
            return;
        }

        if (std::strcmp(type, "client/command") == 0) {
            std::lock_guard<std::mutex> plock(this->pair_mutex_);
            this->controller_commands_.push_back(doc["payload"]["controller"]["command"] | "");
            std::string object;
            serializeJson(doc["payload"]["controller"], object);
            this->controller_objects_.push_back(std::move(object));
            return;
        }

        if (std::strcmp(type, "client/state") == 0) {
            {
                std::lock_guard<std::mutex> plock(this->pair_mutex_);
                this->client_states_.push_back(json);
            }
            // The snapshot goes first: a reader that sees the count sees it too. This handler
            // thread is the only writer of both.
            if (this->client_state_count_.load() == 0) {
                this->client_times_before_first_state_.store(this->client_time_count_.load());
            }
            this->client_state_count_.fetch_add(1);
            return;
        }

        if (std::strcmp(type, "noise/handshake") == 0 && this->rehandshake_hs_ != nullptr) {
            // The client's msg2 for the in-band re-handshake, still encrypted under the OLD
            // (currently active) session, decrypted above like any other frame.
            const char* data_b64 = doc["payload"]["data"] | "";
            auto msg2_bytes = b64url_decode(data_b64);
            if (!msg2_bytes.has_value()) {
                return;
            }
            std::vector<uint8_t> payload_buf(512);
            NoiseBuffer msg2_in;
            noise_buffer_set_input(msg2_in, msg2_bytes->data(), msg2_bytes->size());
            NoiseBuffer payload_out;
            noise_buffer_set_output(payload_out, payload_buf.data(), payload_buf.size());
            if (noise_handshakestate_read_message(this->rehandshake_hs_, &msg2_in, &payload_out) !=
                NOISE_ERROR_NONE) {
                noise_handshakestate_free(this->rehandshake_hs_);
                this->rehandshake_hs_ = nullptr;
                return;
            }
            std::array<uint8_t, 32> h{};
            noise_handshakestate_get_handshake_hash(this->rehandshake_hs_, h.data(), h.size());
            NoiseCipherState* send_cs = nullptr;
            NoiseCipherState* recv_cs = nullptr;
            if (noise_handshakestate_split(this->rehandshake_hs_, &send_cs, &recv_cs) !=
                NOISE_ERROR_NONE) {
                noise_handshakestate_free(this->rehandshake_hs_);
                this->rehandshake_hs_ = nullptr;
                return;
            }
            noise_handshakestate_free(this->rehandshake_hs_);
            this->rehandshake_hs_ = nullptr;

            // Swap to the new session for all future traffic, exactly like the responder does
            // in handle_noise_rehandshake()/NoiseTransport::send_msg2_and_swap().
            this->active_.reset();
            this->active_.send_cs = send_cs;
            this->active_.recv_cs = recv_cs;
            this->prior_h_ = h;

            // connection.md "Re-handshake": neither hello is re-sent, and server/activate is
            // the server's first message under the new keys.
            if (!this->options_.suppress_activate) {
                this->send_activate_locked();
            }
        }
    }

    // Sends the next server/activate: the first_* options for the one that follows
    // client/hello, the second_* options for every one after a re-handshake. Caller must hold
    // crypto_mutex_.
    void send_activate_locked() {
        this->client_states_at_last_activate_.store(this->client_state_count_.load());
        const bool first = this->activate_count_.fetch_add(1) == 0;
        const std::string& activities = first ? this->options_.first_activities_json
                                              : this->options_.second_activities_json;
        const std::string roles =
            (first ? this->options_.first_roles_json : this->options_.second_roles_json)
                .value_or(this->hello_roles_json_);
        std::string activate = std::string(R"({"type":"server/activate","payload":{)") +
                               R"("activities":)" + activities;
        // An empty roles string means the activate omits active_roles entirely, which is the
        // sticky form: messaging.md "server/activate" keeps the previous set unless the
        // connection is no longer playback-capable, where the client narrows it to empty itself.
        if (!roles.empty()) {
            activate += R"(,"active_roles":)" + roles;
        }
        const std::optional<std::string>& pairing_method =
            first ? this->options_.first_pairing_method : this->options_.second_pairing_method;
        if (pairing_method.has_value()) {
            activate += R"(,"pairing":{"method":")" + pairing_method.value() + "\"}";
        }
        activate += "}}";
        this->send_encrypted_locked(activate);
    }

    ix::WebSocket ws_;
    FakeEncryptedServerOptions options_;

    // pending in-band re-handshake; guarded by crypto_mutex_ (declared on the base class).
    NoiseHandshakeState* rehandshake_hs_{nullptr};

    // supported_roles of the latest client/hello, serialized; guarded by crypto_mutex_.
    std::string hello_roles_json_{"[]"};
    std::atomic<int> client_hello_count_{0};
    std::atomic<int> activate_count_{0};
    mutable std::mutex pair_methods_mutex_;
    std::vector<std::string> hello_pair_methods_;
    std::optional<bool> hello_unpaired_access_;
    std::atomic<bool> opened_{false};
    std::atomic<bool> closed_{false};

    mutable std::mutex messages_mutex_;
    std::vector<WireMessage> messages_;
    mutable std::mutex pair_mutex_;
    std::vector<std::string> client_states_;
    std::optional<std::array<uint8_t, NOISE_PSK_SIZE>> learned_psk_;
    std::optional<std::string> learned_psk_id_;
    std::vector<std::string> controller_commands_;
    std::vector<std::string> controller_objects_;
    std::vector<std::string> pair_abort_reasons_;
    std::optional<PairInitRecord> pair_init_;
    bool pair_init_preceded_finalize_{false};

    std::atomic<int> client_leave_count_{0};
    std::atomic<int> client_state_count_{0};
    std::atomic<int> client_states_at_last_activate_{0};
    std::atomic<bool> got_client_time_{false};
    std::atomic<int> client_time_count_{0};
    std::atomic<int> client_times_before_first_state_{-1};
};

// A fake Sendspin "server" that LISTENS for a real Sendspin client's OUTBOUND connection (backed
// by ix::WebSocketServer), speaking the same Noise KKpsk2-initiator protocol as
// FakeEncryptedServer above.
//
// A test that instead drives client.start() and connects FakeEncryptedServer to it as a WS
// client exercises SendspinServerConnection (host/server_connection.cpp); that class's
// disconnect() only ever calls the already-async trigger_close(), so it never needs the
// non-blocking close close_transport_now() (connection.h) provides.
// SendspinClientConnection::disconnect() (host/client_connection.cpp) does need it: it is reached
// when the SendspinClient itself calls connect_to(), and its stop() joins IXWebSocket's own
// outbound worker thread, which may be waiting on the protocol task the close runs on. This class
// lets the client under test be the outbound connector, so a test can reach that code path.
class FakeOutboundEncryptedServer : public NoiseInitiatorFixtureBase {
public:
    /// @param activate_payload The payload of the server/activate sent in answer to the hello.
    FakeOutboundEncryptedServer(uint16_t port, std::string suite_name, Identity server_identity,
                                std::string psk_id, std::array<uint8_t, NOISE_PSK_SIZE> psk,
                                std::string activate_payload =
                                    R"({"activities":["playback"],"active_roles":[]})")
        : NoiseInitiatorFixtureBase(std::move(suite_name), server_identity, std::move(psk_id), psk,
                                    "Fake Outbound Encrypted Server"),
          activate_payload_(std::move(activate_payload)),
          server_(port, "127.0.0.1") {
        this->server_.setOnConnectionCallback(
            [this](const std::weak_ptr<ix::WebSocket>& weak_ws,
                   const std::shared_ptr<ix::ConnectionState>& /*state*/) {
                auto ws = weak_ws.lock();
                if (!ws) {
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(this->crypto_mutex_);
                    this->ws_ = weak_ws;
                }
                ws->setOnMessageCallback(
                    [this](const ix::WebSocketMessagePtr& msg) { this->on_message(msg); });
            });
    }

    ~FakeOutboundEncryptedServer() override {
        this->server_.stop();
    }

    bool listen() {
        return this->server_.listen().first;
    }

    void start() {
        this->server_.start();
    }

    // Sends a single tampered (bit-flipped) frame under the currently active send cipher,
    // simulating a Noise AEAD decrypt failure on an already-operational transport-mode
    // connection. Returns false if no session is active yet or the socket has gone away.
    bool send_tampered_frame() {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        auto ws = this->ws_.lock();
        if (!ws || this->active_.send_cs == nullptr) {
            return false;
        }
        std::vector<uint8_t> plaintext = {MSG_TYPE_JSON_BODY, 'x'};
        auto ct = raw_encrypt(this->active_.send_cs, plaintext);
        if (ct.empty()) {
            return false;
        }
        ct[ct.size() / 2] ^= 0xFF;  // corrupt the ciphertext/AEAD tag
        ws->sendBinary(std::string(ct.begin(), ct.end()));
        return true;
    }

private:
    void on_message(const ix::WebSocketMessagePtr& msg) {
        if (msg->type != ix::WebSocketMessageType::Message) {
            return;
        }
        if (msg->binary) {
            this->handle_binary(msg->str);
        } else {
            this->handle_text(msg->str);
        }
    }

    void send_text_frame_locked(const std::string& frame) override {
        auto ws = this->ws_.lock();
        if (!ws) {
            return;
        }
        ws->send(frame);
    }

    void send_binary_frame_locked(const std::string& frame) override {
        auto ws = this->ws_.lock();
        if (!ws) {
            return;
        }
        ws->sendBinary(frame);
    }

    void handle_text(const std::string& text) {
        JsonDocument doc;
        if (deserializeJson(doc, text)) {
            return;
        }
        const char* type = doc["type"] | "";

        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        if (!this->ws_.lock()) {
            return;
        }

        if (std::strcmp(type, "client/init") == 0) {
            const char* client_id_b64 = doc["payload"]["client_id"] | "";
            this->handle_client_init_locked(text, client_id_b64);
            return;
        }

        if (std::strcmp(type, "noise/handshake") == 0 && this->init_hs_ != nullptr) {
            // The client's msg2, still cleartext TEXT per the pre-transport exchange.
            const char* data_b64 = doc["payload"]["data"] | "";
            this->handle_initial_msg2_locked(data_b64);
        }
    }

    void handle_binary(const std::string& bytes) {
        std::lock_guard<std::mutex> lock(this->crypto_mutex_);
        auto json_opt = this->decrypt_json_locked(bytes);
        if (!json_opt.has_value()) {
            return;
        }
        JsonDocument doc;
        if (deserializeJson(doc, *json_opt)) {
            return;
        }
        const char* type = doc["type"] | "";

        if (std::strcmp(type, "client/hello") == 0) {
            this->send_encrypted_locked(R"({"type":"server/activate","payload":)" +
                                        this->activate_payload_ + "}");
            return;
        }

        if (std::strcmp(type, "client/goodbye") == 0) {
            const char* reason = doc["payload"]["reason"] | "";
            std::lock_guard<std::mutex> glock(this->goodbye_mutex_);
            this->goodbye_reason_ = reason;
        }
    }

    std::string activate_payload_;
    ix::WebSocketServer server_;

    // ws_ itself is guarded by crypto_mutex_ (declared on the base class): on_message() /
    // handle_text() / handle_binary() run on the WS server's own connection thread, while the
    // test thread calls send_tampered_frame().
    std::weak_ptr<ix::WebSocket> ws_;
};

// ============================================================================
// Shared role listeners
// ============================================================================
//
// One copy of each, because a per-file copy is where two suites quietly start disagreeing about
// what the library does. Every callback here except on_audio_output() and on_loudness() is fired
// from SendspinClient::loop(), which in these suites is the test thread itself, so its counts are
// plain ints; those two are reached from a role thread and are atomic.

/// Counts the player lifecycle callbacks and audio writes; the write itself is a sink.
/// It never reports playback progress, so the sync task stays in initial-sync priming and the
/// writes counted here are priming silence, not decoded chunks. A test of the per-chunk path
/// needs a listener that calls PlayerRole::notify_audio_played() (VirtualSinkListener).
class CountingPlayerListener : public PlayerRoleListener {
public:
    /// The sync task's own thread writes here, unlike the callbacks below.
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                           uint32_t /*timeout_ms*/) override {
        this->audio_writes.fetch_add(1);
        return pcm.size();
    }
    void on_stream_start() override {
        ++this->stream_starts;
    }
    void on_stream_end() override {
        ++this->stream_ends;
    }

    std::atomic<size_t> audio_writes{0};
    int stream_starts{0};
    int stream_ends{0};
};

/// Records what each metadata update carried, and counts the clears behind a teardown.
class RecordingMetadataListener : public MetadataRoleListener {
public:
    void on_track_metadata(const TrackMetadata& metadata) override {
        this->last_title = metadata.title.value_or("");
        this->last_artist = metadata.artist.value_or("");
        this->last_had_progress = metadata.progress.has_value();
        ++this->updates;
    }
    void on_metadata_clear() override {
        ++this->clears;
    }

    int updates{0};
    int clears{0};
    std::string last_title;
    std::string last_artist;
    bool last_had_progress{false};
};

/// The color twin of RecordingMetadataListener.
class RecordingColorListener : public ColorRoleListener {
public:
    void on_color(const ServerColorStateObject& color) override {
        this->last_primary = color.primary.value_or(RgbColor{});
        ++this->updates;
    }
    void on_color_clear() override {
        ++this->clears;
    }

    int updates{0};
    int clears{0};
    RgbColor last_primary{};
};

/// Counts visualizer frames and the stream lifecycle around them.
class CountingVisualizerListener : public VisualizerRoleListener {
public:
    /// The visualizer drain thread delivers frames, unlike the stream callbacks below.
    void on_loudness(int64_t /*client_timestamp*/, uint16_t /*loudness*/) override {
        this->loudness.fetch_add(1);
    }
    void on_visualizer_stream_started(const VisualizerStream& /*stream*/) override {
        ++this->stream_starts;
    }
    void on_visualizer_stream_end() override {
        ++this->stream_ends;
    }
    void on_visualizer_stream_clear() override {
        ++this->stream_clears;
    }

    std::atomic<size_t> loudness{0};
    int stream_starts{0};
    int stream_ends{0};
    int stream_clears{0};
};

// ============================================================================
// Shared message and config builders
// ============================================================================

inline std::string stream_start_json(const char* codec) {
    return std::string(R"({"type":"stream/start","payload":{"player":{"codec":")") + codec +
           R"(","sample_rate":48000,"channels":2,"bit_depth":16}}})";
}

inline std::string stream_start_pcm_json() {
    return stream_start_json("pcm");
}

inline std::string stream_start_visualizer_json() {
    return R"({"type":"stream/start","payload":{"visualizer":{"types":["loudness"],"rate_max":30}}})";
}

inline std::string metadata_state_json(int64_t timestamp, const std::string& title) {
    return R"({"type":"server/state","payload":{"metadata":{"timestamp":)" +
           std::to_string(timestamp) + R"(,"title":")" + title + R"("}}})";
}

/// The loudness-only visualizer the lifecycle suites drive, sized for a handful of frames.
inline VisualizerRoleConfig make_visualizer_config() {
    VisualizerRoleConfig config;
    config.stream.types = {VisualizerDataType::LOUDNESS};
    config.support.buffer_capacity = 4096;
    config.stream.rate_max = 30;
    return config;
}

/// The 48 kHz stereo PCM player the streaming suites drive, sized to hold a few seconds.
inline PlayerRoleConfig make_pcm_player_config() {
    PlayerRoleConfig player_cfg;
    player_cfg.audio_formats.push_back({SendspinCodecFormat::PCM, 2, 48000, 16});
    player_cfg.audio_buffer_capacity = 64 * 1024;
    return player_cfg;
}

// ============================================================================
// Shared drivers
// ============================================================================

inline std::unique_ptr<FakeEncryptedServer> connect_paired_server(
    const PairedPeer& peer, uint16_t port, FakeEncryptedServerOptions options = {}) {
    return std::make_unique<FakeEncryptedServer>(
        server_url(port), std::string(NOISE_SUITE_CHACHAPOLY), peer.server_identity,
        peer.record.psk_id, peer.psk, std::move(options));
}

/// Pumps until the session is up and the time filter has converged, which is what the streaming
/// tests need before a timestamped chunk means anything.
inline void pump_until_synced(SendspinClient& client) {
    pump_until(client, [&] { return client.is_connected() && client.is_time_synced(); });
}

/// Feeds 20 ms PCM chunks, paced in real time, until the listener has taken `target` writes.
inline void stream_audio_until(SendspinClient& client, FakeEncryptedServer& server,
                               CountingPlayerListener& listener, size_t target) {
    constexpr size_t PCM_20MS_BYTES = 48000 / 50 * 2 * 2;
    int64_t next_ts = platform_time_us() + 50 * 1000;
    pump_until(client, [&] {
        if (listener.audio_writes.load() >= target) {
            return true;
        }
        server.send_audio(next_ts, PCM_20MS_BYTES);
        next_ts += 20 * 1000;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));  // real-time pacing
        return false;
    });
}

}  // namespace sendspin
