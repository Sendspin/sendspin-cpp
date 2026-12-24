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

// Integration harness: drives ConnectionManager's code pairing state machine end-to-end for
// both the dynamic and static pairing code, including the abort / cleanup / connection-loss paths
// that
// the dynamic/static pairing code unit tests (test_dynamic_pairing_code.cpp) do not reach. Those
// cover wire
// parse/format, the lockout counter, CPace round-trips, and the client/hello descriptor.
//
// The device under test is the CPace RESPONDER; the "server" side is simulated in-test with
// a CPace INITIATOR (see cpace.h). A FakeConnection (adapted from TestConnection in
// tests/test_noise_transport.cpp) stands in for the transport: it reports a canned Noise
// handshake hash while leaving the Noise session unset, so SendspinConnection::send_json
// emits raw JSON via send_text_message, which this file parses directly with ArduinoJson.
//
// The fixture stops the protocol task right after start() and plays its part on the test
// thread: server-to-client pairing messages are handed to ConnectionManager's handlers
// (on_pairing_message() / on_pair_abort() / on_server_activate(), the same entry points
// process_json_message() calls on the protocol task), and pump() runs one protocol tick (the
// queued commands such as confirm_pairing_window(), the watchdogs and the window lifetime)
// followed by SendspinClient::loop(). ConnectionManager never fires a listener callback itself:
// the protocol task posts the event to the Inbox and loop()'s drain fires it on the test thread,
// so every scenario below pumps and asserts on the RecordingListener rather than on
// ConnectionManager state directly.

#include "connection.h"
#include "connection_manager.h"
#include "constants.h"
#include "crypto/cpace.h"
#include "crypto/pairing_code.h"
#include "crypto/pairing_token.h"
#include "crypto/psk_wrap.h"
#include "platform/base64.h"
#include "platform/time.h"
#include "platform/types.h"
#include "protocol_messages.h"
#include "protocol_task.h"
#include "record_store.h"
#include "record_test_helpers.h"
#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/types.h"
#include "test_util.h"
#include "wrap_test_helpers.h"

#include <ArduinoJson.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

namespace {

// ============================================================================
// FakeConnection: minimal SendspinConnection stand-in
// ============================================================================

/// @brief Concrete SendspinConnection that captures outbound frames and reports a canned
/// Noise handshake hash without ever installing a real Noise session. Adapted from
/// TestConnection in tests/test_noise_transport.cpp; kept as a deliberately separate copy
/// so this harness's needs can diverge without disturbing that file's fixture.
class FakeConnection : public SendspinConnection {
public:
    /// The suite name init_noise_handshake() would record, so the wrapping (pairing.md
    /// "Wrapping") resolves an AEAD cipher without an active Noise session.
    FakeConnection() {
        this->noise_suite_name_ = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";
    }
    ~FakeConnection() override = default;

    // Interface stubs

    void start() override {}
    void disconnect(SendspinGoodbyeReason reason) override {
        this->last_disconnect_reason_ = reason;
        this->disconnect_count_++;
        this->sent_text_before_goodbye_ = this->sent_text_;
    }
    void close_transport_now() override {
        this->close_transport_now_count_++;
    }
    bool is_connected() const override { return this->connected_; }

    SsErr send_text_message(const char* text, size_t len) override {
        const std::string msg(text, len);
        sent_text_.push_back(msg);
        return SsErr::OK;
    }

    SsErr send_binary_message(const uint8_t* data, size_t len) override {
        sent_binary_.push_back(std::vector<uint8_t>(data, data + len));
        return SsErr::OK;
    }

    // Test-only seam: canned handshake hash without a Noise session

    /// Report a fixed 32-byte handshake hash while leaving noise_session_ (and therefore
    /// noise_active_) unset, so send_json() routes through send_text_message() as raw JSON.
    std::optional<std::array<uint8_t, 32>> get_noise_handshake_hash() const override {
        return this->canned_hash_;
    }

    // Accumulated outgoing messages / disconnect bookkeeping

    std::vector<std::string> sent_text_;
    std::vector<std::string> sent_text_before_goodbye_;
    std::vector<std::vector<uint8_t>> sent_binary_;
    int disconnect_count_{0};
    int close_transport_now_count_{0};
    std::optional<SendspinGoodbyeReason> last_disconnect_reason_;

private:
    std::optional<std::array<uint8_t, 32>> canned_hash_{std::array<uint8_t, 32>{}};
    bool connected_{true};
};

// ============================================================================
// RecordingListener: captures every pairing-related callback, in order
// ============================================================================

enum class PairingEventKind {
    STARTED,
    SUCCEEDED,
    FAILED,
    DISPLAY_CODE,
    CLEAR_CODE,
    OPEN_WINDOW,
    CLOSE_WINDOW,
    HOLD_OUTPUT,
    RELEASE_OUTPUT,
};

struct PairingEvent {
    PairingEventKind kind{};
    std::string server_id;              // STARTED / SUCCEEDED / FAILED
    SendspinPairAbortReason reason{};   // FAILED
    std::string code;                   // DISPLAY_CODE
    SendspinPairingCodeFormat format{};  // DISPLAY_CODE
};

class RecordingListener : public SendspinClientListener {
public:
    void on_pairing_attempt(std::string_view server_id) override {
        this->events_.push_back({PairingEventKind::STARTED, std::string(server_id), {}, {}, {}});
    }
    void on_paired(std::string_view server_id) override {
        this->events_.push_back({PairingEventKind::SUCCEEDED, std::string(server_id), {}, {}, {}});
    }
    void on_pairing_aborted(std::string_view server_id, SendspinPairAbortReason reason) override {
        this->events_.push_back({PairingEventKind::FAILED, std::string(server_id), reason, {}, {}});
    }
    void on_pairing_code(std::string_view code, SendspinPairingCodeFormat format) override {
        this->events_.push_back(
            {PairingEventKind::DISPLAY_CODE, {}, {}, std::string(code), format});
    }
    void on_clear_pairing_code() override {
        this->events_.push_back({PairingEventKind::CLEAR_CODE, {}, {}, {}, {}});
    }
    void on_open_pairing_window() override {
        this->events_.push_back({PairingEventKind::OPEN_WINDOW, {}, {}, {}, {}});
    }
    void on_close_pairing_window() override {
        this->events_.push_back({PairingEventKind::CLOSE_WINDOW, {}, {}, {}, {}});
    }
    void on_hold_output() override {
        this->events_.push_back({PairingEventKind::HOLD_OUTPUT, {}, {}, {}, {}});
    }
    void on_release_output() override {
        this->events_.push_back({PairingEventKind::RELEASE_OUTPUT, {}, {}, {}, {}});
    }

    [[nodiscard]] int count(PairingEventKind kind) const {
        int n = 0;
        for (const auto& e : this->events_) {
            if (e.kind == kind) {
                ++n;
            }
        }
        return n;
    }

    [[nodiscard]] bool fired(PairingEventKind kind) const { return this->count(kind) > 0; }

    /// Returns the index of the first event of `kind`, or -1 if never fired. Used to assert
    /// ordering between two callbacks (e.g. code emission must precede its withdrawal).
    [[nodiscard]] int first_index_of(PairingEventKind kind) const {
        for (size_t i = 0; i < this->events_.size(); ++i) {
            if (this->events_[i].kind == kind) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    [[nodiscard]] std::optional<std::string> last_emitted_code() const {
        for (auto it = this->events_.rbegin(); it != this->events_.rend(); ++it) {
            if (it->kind == PairingEventKind::DISPLAY_CODE) {
                return it->code;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<SendspinPairingCodeFormat> last_emitted_format() const {
        for (auto it = this->events_.rbegin(); it != this->events_.rend(); ++it) {
            if (it->kind == PairingEventKind::DISPLAY_CODE) {
                return it->format;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<SendspinPairAbortReason> last_failed_reason() const {
        for (auto it = this->events_.rbegin(); it != this->events_.rend(); ++it) {
            if (it->kind == PairingEventKind::FAILED) {
                return it->reason;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::string> last_failed_server_id() const {
        for (auto it = this->events_.rbegin(); it != this->events_.rend(); ++it) {
            if (it->kind == PairingEventKind::FAILED) {
                return it->server_id;
            }
        }
        return std::nullopt;
    }

    std::vector<PairingEvent> events_;
};

// ============================================================================
// Minimal fake providers
// ============================================================================

/// Network provider that always reports "not ready", so the protocol task never starts the real
/// WebSocket server: these tests inject connections directly and never
/// exercise the transport or accept path.
class FakeNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override { return false; }
};

/// Persistence provider that stores nothing. Counts write_blob() calls per key, still returning
/// false like the base class default, so tests can assert on write counts (e.g. the
/// note_last_played_server() dedup guard) without disturbing the always-fails behavior the
/// record-storage-failure tests rely on.
class FakePersistenceProvider : public SendspinPersistenceProvider {
public:
    bool write_blob(std::string_view key, std::span<const uint8_t> /*data*/) override {
        this->save_attempts_[std::string(key)]++;
        return false;
    }

    [[nodiscard]] int save_attempts(const std::string& key) const {
        auto it = this->save_attempts_.find(key);
        return it == this->save_attempts_.end() ? 0 : it->second;
    }

private:
    std::map<std::string, int> save_attempts_;
};

// ============================================================================
// JSON helpers for asserting on captured outbound frames
// ============================================================================

/// Parse a captured outbound JSON string. Returns false on malformed JSON, for ASSERT_TRUE at
/// the call site.
bool parse_json(const std::string& json, JsonDocument& doc, JsonObject& root) {
    if (deserializeJson(doc, json)) {
        return false;
    }
    root = doc.as<JsonObject>();
    return true;
}

/// Return the last captured frame's "type" field, or "" if sent_text_ is empty.
std::string last_frame_type(const std::vector<std::string>& sent_text) {
    if (sent_text.empty()) {
        return "";
    }
    JsonDocument doc;
    JsonObject root;
    if (!parse_json(sent_text.back(), doc, root)) {
        return "";
    }
    return std::string(root["type"] | "");
}

/// Return true if any captured frame has the given type.
bool any_frame_of_type(const std::vector<std::string>& sent_text, const std::string& type) {
    for (const auto& s : sent_text) {
        JsonDocument doc;
        JsonObject root;
        if (parse_json(s, doc, root) && std::string(root["type"] | "") == type) {
            return true;
        }
    }
    return false;
}

/// The server's ack of client/pair-finalize.
const std::string PAIR_FINALIZE_JSON = R"({"type":"server/pair-finalize","payload":{}})";

/// Return the payload.reason field of the last pair/abort frame, or "" if none was sent.
std::string last_pair_abort_reason(const std::vector<std::string>& sent_text) {
    for (auto it = sent_text.rbegin(); it != sent_text.rend(); ++it) {
        JsonDocument doc;
        JsonObject root;
        if (parse_json(*it, doc, root) && std::string(root["type"] | "") == "pair/abort") {
            return std::string(root["payload"]["reason"] | "");
        }
    }
    return "";
}

// ============================================================================
// Server-side ("stand-in initiator") frame builders, mirroring test_dynamic_pairing_code.cpp
// ============================================================================

/// Build the sid CPace expects: "sendspin-pair-pake-v1" (21 bytes, no NUL) || 32-byte hash ||
/// 4-byte big-endian pairing_index || 4-byte big-endian round (pairing.md "PAKE").
/// `pairing_index` must equal the one the client captured for this attempt
/// (SendspinConnection::bump_pairing_index(), which returns 1 for the first pairing
/// server/activate on a fresh connection, the value every single-enter_pairing() test in this
/// file uses); `round` is 1 for an attempt's first round.
std::vector<uint8_t> make_sid(const std::array<uint8_t, 32>& handshake_hash,
                              uint32_t pairing_index = 1, uint32_t round = 1) {
    static constexpr char PAKE_SID_LABEL[] = "sendspin-pair-pake-v1";
    std::vector<uint8_t> sid;
    sid.insert(sid.end(), PAKE_SID_LABEL, PAKE_SID_LABEL + sizeof(PAKE_SID_LABEL) - 1);
    sid.insert(sid.end(), handshake_hash.begin(), handshake_hash.end());
    for (uint32_t counter : {pairing_index, round}) {
        sid.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        sid.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        sid.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        sid.push_back(static_cast<uint8_t>(counter & 0xFF));
    }
    return sid;
}

std::vector<uint8_t> ascii_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

/// ADa = "server" (the (stand-in) server's own AD), ADb = "client" (the device's own AD);
/// pairing.md "PAKE".
std::vector<uint8_t> ad_server() {
    return ascii_bytes("server");
}
std::vector<uint8_t> ad_client() {
    return ascii_bytes("client");
}

/// One side of a simulated server: a CPace INITIATOR plus the nonce/hash bookkeeping needed to
/// answer either the dynamic or static pairing-code device flow.
struct ServerStandIn {
    CPace initiator;
    std::vector<uint8_t> prs;

    /// Start the initiator over the PRS the operator entered and the sid for one round; the
    /// defaults are make_sid()'s (see its doc comment).
    bool start(std::span<const uint8_t> prs, const std::array<uint8_t, 32>& handshake_hash,
               uint32_t pairing_index = 1, uint32_t round = 1) {
        this->prs.assign(prs.begin(), prs.end());
        const std::vector<uint8_t> empty;
        return this->initiator.start(CPaceRole::INITIATOR, prs,
                                     make_sid(handshake_hash, pairing_index, round), empty,
                                     ad_server(), ad_client());
    }
};

/// Result of PairingStateMachineTest::drive_to_code_emitted(): the emitted code (matches
/// on_pairing_code's argument) and the PRS bytes behind it, plus the handshake hash and
/// nonce_A a later ServerStandIn needs to start CPace over the same PRS and sid.
struct CodeEmissionResult {
    std::string emitted;
    std::vector<uint8_t> prs;
    std::array<uint8_t, 32> handshake_hash{};
    std::array<uint8_t, 32> nonce_a{};
};

}  // namespace

// ============================================================================
// Test fixture: builds a SendspinClient, injects a FakeConnection as the admitted connection,
// and provides helpers to drive the pairing state machine.
//
// This file reaches ConnectionManager's and SendspinClient's private state
// directly: tests/CMakeLists.txt compiles this one translation unit with
// -fno-access-control so the production headers need no test friend
// declarations. Every test plays the protocol task on the test thread
// (SendspinClient::protocol_task_ stopped, its protocol_tick() run by pump()).
// A test that hands a server pairing message to the client reaches
// SendspinClient::connection_manager_ inline, to call the public
// on_pairing_message() or on_pair_abort() as process_json_message() does on
// the protocol task. Access
// shared by several tests goes through a fixture helper below, which names the
// member it reaches and why; a test reaching anything else names it in its own
// comment.
// ============================================================================

class PairingStateMachineTest : public ::testing::Test {
protected:
    void SetUp() override {
        // The harness defaults to a device able to emit a dynamic pairing code (spec "PAKE"'s
        // pairing-method admissibility check in ConnectionManager::on_server_activate() mirrors
        // build_client_hello()'s gating exactly). Tests that need a different capability shape
        // call init_client() again.
        this->init_client(/*pairing_code_emission_supported=*/true);
    }

    /// (Re)build the SendspinClient under test with the given platform capability, and
    /// optionally the factory locations hints the client/hello descriptors advertise.
    /// `pairing_code_emission_supported` stands for the pair of config fields that make a device
    /// able to emit a dynamic pairing code at all: an out-channel and an emission format.
    void init_client(bool pairing_code_emission_supported,
                     std::vector<std::string> pairing_psk_locations = {},
                     std::vector<std::string> static_pairing_code_locations = {}) {
        this->pairing_code_emission_supported_ = pairing_code_emission_supported;
        this->pairing_psk_locations_ = std::move(pairing_psk_locations);
        this->static_pairing_code_locations_ = std::move(static_pairing_code_locations);
        this->build_client();
    }

    /// Rebuild the client with unpaired (Sentinel) access enabled. Only then may a Sentinel
    /// connection carry a non-empty active_roles (messaging.md "Playback-capable connections"),
    /// which an activation has to do before there is any role bit to take back.
    void enable_unpaired_access() {
        this->unpaired_access_enabled_ = true;
        this->build_client();
    }

    /// Shape the device as a static-pairing-code device: the code it was provisioned with, and
    /// no out-channel, since messaging.md "client/hello" permits at most one pairing-code method
    /// in supported_pair_methods and pairing.md "Methods" prefers the dynamic code wherever an
    /// out-channel exists. Rebuilds the client, since SendspinClientConfig is fixed at
    /// construction.
    void configure_static_pairing_code(const std::string& code) {
        this->pairing_code_emission_supported_ = false;
        this->static_pairing_code_ = code;
        this->build_client();
    }

    /// Build the SendspinClient under test from the fixture's current configuration.
    void build_client() {
        SendspinClientConfig config;
        config.name = "PairingStateMachineTestDevice";
        if (this->pairing_code_emission_supported_) {
            config.pairing_code_out_channels = {SendspinPairingCodeChannel::DISPLAY};
            config.pairing_code_formats = {SendspinPairingCodeFormat::DIGITS,
                                           SendspinPairingCodeFormat::QR_CODE};
        }
        config.pairing_psk_locations = this->pairing_psk_locations_;
        config.static_pairing_code_locations = this->static_pairing_code_locations_;
        config.static_pairing_code = this->static_pairing_code_;
        this->client_ = std::make_unique<SendspinClient>(config);
        this->client_->set_listener(&this->listener_);
        this->client_->set_network_provider(&this->network_provider_);
        this->client_->set_persistence_provider(&this->persistence_provider_);
        this->client_->set_unpaired_access_enabled(this->unpaired_access_enabled_);
        this->client_->add_metadata();  // A role for activations to name
        ASSERT_TRUE(this->client_->start());
        // The test thread plays the protocol task from here (pump()), so every handler and scan
        // runs where the assertions can see it.
        this->client_->protocol_task_->stop();
    }

    /// One protocol tick on the test thread, then the main loop's drain.
    void pump() {
        (void) this->client_->protocol_tick();
        this->client_->loop();
    }

    /// The operator's pairing-window gesture, applied: every code-method attempt waits for one
    /// (pairing.md "Pairing Window").
    void make_gesture() {
        this->client_->confirm_pairing_window();
        this->pump();
    }

    /// Pumps until `conn`'s time burst has a client/time frame in flight. Unbounded: a burst that
    /// stopped sending hangs here and the suite watchdog names the test. Reads
    /// SendspinConnection::time_frame_tag_ (protected), where the frame in flight shows, since
    /// the send itself fails without a Noise session.
    void pump_until_time_frame(FakeConnection* conn) {
        while (conn->time_frame_tag_ == 0) {
            this->pump();
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    /// Admits `conn` the way the promotion does, owning the roles its activation made active. A
    /// connection already in the admitted slot is displaced without a teardown; the fixture keeps
    /// its own reference to every connection it injected. Reached, since the harness has no
    /// nursery handshake to promote through: ConnectionManager::admitted_ and
    /// install_admitted(), the promotion's own steps, and SendspinConnection's protected
    /// last_receive_time_us_.
    void admit(const std::shared_ptr<FakeConnection>& conn) {
        for (auto& entry : this->client_->connection_manager_->admitted_) {
            if (entry.conn != nullptr) {
                entry.conn->set_admitted(false);
                entry = AdmittedEntry{};
            }
        }
        conn->time_burst().configure(SendspinClientConfig{}.time_burst_size,
                                     SendspinClientConfig{}.time_burst_interval_ms);
        // Fresh inbound traffic, so the liveness watchdog reads the connection as live.
        conn->last_receive_time_us_.store(static_cast<uint32_t>(platform_time_us()),
                                          std::memory_order_relaxed);
        this->client_->connection_manager_->install_admitted(conn, conn->get_active_role_mask());
    }

    /// Admit a fresh FakeConnection, with the given server_id and
    /// pairing method already applied (as if a server/activate had been admitted;
    /// dynamic_pairing_code activations carry the emission format), and pairing_in_progress
    /// cleared. Returns a raw pointer valid for the test's lifetime.
    ///
    /// The test fixture also keeps its own shared_ptr (injected_conn_) alive independently of
    /// ConnectionManager's admitted slot: abort/cleanup paths (local_abort_pairing,
    /// handle_pair_abort, on_connection_lost) move-and-drop ConnectionManager's slot as part of
    /// tearing the connection down, which would otherwise destroy the FakeConnection out from
    /// under the test (its sent_text_ / disconnect_count_ are asserted AFTER those paths run).
    FakeConnection* inject_current_connection(
        const std::string& server_id, SendspinPairMethod method,
        SendspinPairingCodeFormat format = SendspinPairingCodeFormat::DIGITS) {
        auto conn = std::make_shared<FakeConnection>();
        // pairing_psk pairs iff the matched PSK is the Pairing PSK (messaging.md "server/activate").
        conn->set_noise_handshake_result(id_text(server_id),
                                         method == SendspinPairMethod::PAIRING_PSK
                                             ? PskCategory::PAIRING
                                             : PskCategory::SENTINEL,
                                         /*psk_id=*/IdText{});
        conn->apply_server_activate({SendspinActivity::PAIRING}, std::nullopt, method,
                                    method == SendspinPairMethod::DYNAMIC_PAIRING_CODE
                                        ? std::optional<SendspinPairingCodeFormat>(format)
                                        : std::nullopt);
        conn->set_pairing_in_progress(false);
        FakeConnection* raw = conn.get();
        this->injected_conn_ = conn;
        this->admit(conn);
        return raw;
    }

    /// Admit a fresh FakeConnection WITHOUT applying any activate (no activities, no selected
    /// pair method, first_activate_received() still false). Unlike inject_current_connection,
    /// this lets a test drive the real activation path via post_activate(), so the
    /// first-vs-subsequent activate handling in ConnectionManager::on_server_activate() is
    /// exercised end to end (not bypassed through the handle_enter_pairing() seam).
    FakeConnection* inject_provisional_current_connection(const std::string& server_id) {
        auto conn = std::make_shared<FakeConnection>();
        conn->set_noise_handshake_result(id_text(server_id), PskCategory::SENTINEL,
                                         /*psk_id=*/IdText{});
        FakeConnection* raw = conn.get();
        this->injected_conn_ = conn;
        this->admit(conn);
        return raw;
    }

    /// Drive handle_enter_pairing() for the injected current connection via the same call
    /// ConnectionManager::on_server_activate() makes for a first pairing activate. Reaches the
    /// private handle_enter_pairing() directly rather than replaying the full
    /// activate-arbitration path, since arbitration itself is exercised by test_admission.cpp and
    /// is not the subject of this harness.
    ///
    /// Production bumps pairing_index at the point a pairing server/activate is RECEIVED
    /// (ConnectionManager::on_server_activate(), before the admissibility gate), not
    /// inside handle_enter_pairing() itself: pairing_index must reflect every received activate,
    /// not only ones that reach this helper. This helper skips that loop entirely, so it must bump
    /// here to stand in for "a pairing server/activate was just received for this connection",
    /// matching what every real caller of handle_enter_pairing() already observes.
    void enter_pairing(SendspinConnection* conn) {
        conn->bump_pairing_index();
        this->client_->connection_manager_->handle_enter_pairing(conn);
    }

    /// An operational newcomer from a paired server that activates playback.
    static std::shared_ptr<FakeConnection> playback_newcomer(const std::string& server_id) {
        return operational_newcomer(server_id, PskCategory::LONG_TERM,
                                    {SendspinActivity::PLAYBACK}, std::nullopt, std::nullopt);
    }

    /// An operational newcomer that activates pairing with a dynamic code.
    static std::shared_ptr<FakeConnection> pairing_newcomer(const std::string& server_id) {
        return operational_newcomer(server_id, PskCategory::SENTINEL, {SendspinActivity::PAIRING},
                                    SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                                    SendspinPairingCodeFormat::DIGITS);
    }

    static std::shared_ptr<FakeConnection> operational_newcomer(
        const std::string& server_id, PskCategory category, ActivitySet activities,
        std::optional<SendspinPairMethod> method, std::optional<SendspinPairingCodeFormat> format) {
        auto conn = std::make_shared<FakeConnection>();
        conn->set_noise_handshake_result(
            id_text(server_id), category,
            category == PskCategory::LONG_TERM ? id_text("psk-" + server_id) : IdText{});
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        conn->apply_server_activate(activities, std::nullopt, method, format);
        return conn;
    }

    /// Arbitrates `newcomer` against the admitted connection as the nursery scan does: enters it in
    /// ConnectionManager::nursery_ and promotes it (promote_or_arbitrate_nursery_entry()), both
    /// private.
    void arbitrate(const std::shared_ptr<FakeConnection>& newcomer) {
        ASSERT_TRUE(newcomer->is_operational());
        auto& mgr = *this->client_->connection_manager_;
        mgr.nursery_.push_back(NurseryEntry{.conn = newcomer});
        mgr.promote_or_arbitrate_nursery_entry(mgr.nursery_.begin());
    }

    /// Simulate the connection being lost (the protocol task's loss pass), exercising
    /// ConnectionManager::on_connection_lost() with a pairing attempt in flight.
    void simulate_connection_lost(SendspinConnection* conn) {
        this->client_->connection_manager_->on_connection_lost(conn);
    }

    /// Seam for arbitration checks: should_switch_to_new_server() and the last-playback field
    /// are private to ConnectionManager.
    /// @param last_playback_server_id Sets last_played_server_id_; empty leaves it unset, so
    ///        rule 5's tiebreak is only armed when a non-empty id is passed.
    bool would_switch_to(SendspinConnection* current, SendspinConnection* incoming,
                         const std::string& last_playback_server_id) {
        auto& mgr = *this->client_->connection_manager_;
        mgr.set_last_played_server_id(last_playback_server_id);
        return mgr.should_switch_to_new_server(current, incoming);
    }

    /// Drives SendspinClient::note_last_played_server() and the main loop's flush that follows
    /// it, both private to SendspinClient.
    void note_and_flush_last_played_server(const std::string& server_id) {
        this->client_->note_last_played_server(server_id);
        this->client_->flush_pending_persistence();
    }

    /// Returns the primary admitted connection (nullptr once dropped), reaching the manager
    /// directly. Unlike injected_conn_, this reflects whether the connection is still
    /// actually managed, not just whether the fixture's own reference is still alive.
    SendspinConnection* current_connection() {
        AdmittedEntry* primary = this->client_->connection_manager_->primary();
        return primary != nullptr ? primary->conn.get() : nullptr;
    }

    /// Drive ConnectionManager's real teardown path for `conn` (drop_connection(), private): the
    /// single teardown every drop goes through, which no public call reaches for one connection.
    void drop_connection(SendspinConnection* conn, SendspinGoodbyeReason goodbye) {
        this->client_->connection_manager_->drop_connection(conn, goodbye);
    }

    /// Apply a server/activate on the injected current connection through the real activation
    /// path, ConnectionManager::on_server_activate() (admissibility check, apply_server_activate,
    /// then either the already-admitted branch's leftover-activate handling or
    /// on_handshake_complete()): the call process_json_message() makes on the protocol task.
    void post_activate(ActivitySet activities,
                       std::optional<ActiveRoles> active_roles,
                       std::optional<SendspinPairMethod> pairing_method,
                       std::optional<SendspinPairingCodeFormat> pairing_format = std::nullopt) {
        ServerActivateMessage message;
        message.activities = std::move(activities);
        message.active_roles = std::move(active_roles);
        message.pairing_method = pairing_method;
        message.pairing_format = pairing_format;
        this->client_->connection_manager_->on_server_activate(this->injected_conn_.get(), message);
    }

    /// Leave `conn` as SendspinConnection::handle_noise_rehandshake() does mid-attempt: the hello
    /// exchange done, the next activate a first one, and the attempt no longer marked in progress
    /// though its session and any code it shows are untouched.
    void leave_as_after_rehandshake(FakeConnection* conn) {
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        this->set_awaiting_activate(conn, true);
        conn->set_pairing_in_progress(false);
    }

    /// Put the injected connection into, or out of, the state
    /// SendspinConnection::handle_noise_rehandshake() leaves it in after a session swap: awaiting
    /// its next server/activate, with the re-proving stamp refreshed. The real call needs a live
    /// Noise transport this harness has none of, and the flags are what the protocol tick's
    /// scans under test actually read. first_activate_received_ is private to SendspinConnection.
    void set_awaiting_activate(FakeConnection* conn, bool awaiting) {
        if (awaiting) {
            conn->set_provisional_time_us(platform_time_us());
        }
        conn->first_activate_received_ = !awaiting;
    }

    /// Read the standing pairing-window deadline (0 = closed),
    /// ConnectionManager::pairing_window_open_until_us_, which no public call reports.
    int64_t window_deadline() {
        return this->client_->connection_manager_->pairing_window_open_until_us_;
    }

    /// Force the standing pairing window's deadline (e.g. into the past to simulate expiry).
    void set_window_deadline(int64_t deadline_us) {
        this->client_->connection_manager_->pairing_window_open_until_us_ = deadline_us;
    }

    /// Hand `conn` a server message as process_inbound() does on the protocol task, arena reset
    /// first: SendspinClient::process_json_message() and json_arena_ are private.
    void receive(FakeConnection* conn, const std::string& body) {
        this->client_->json_arena_->reset();
        this->client_->process_json_message(*conn, body.data(), body.size(), platform_time_us());
    }

    /// The server's server/pair-finalize ack, then the drain that delivers on_paired.
    void deliver_pair_finalize_ack(FakeConnection* conn) {
        this->receive(conn, PAIR_FINALIZE_JSON);
        this->pump();
    }

    /// Read the connection the open window is bound to (nullptr until it admits its first
    /// attempt), ConnectionManager::pairing_window_conn_, which no public call reports.
    const SendspinConnection* window_connection() {
        return this->client_->connection_manager_->pairing_window_conn_;
    }

    /// Read the window's failed-attempt count
    /// (ConnectionManager::pairing_window_failed_attempts_), which no public call reports.
    uint32_t window_failed_attempts() {
        return this->client_->connection_manager_->pairing_window_failed_attempts_;
    }

    /// The client's RecordStore (SendspinClient::record_store_, private), whose records no
    /// public call lists.
    RecordStore& record_store() { return *this->client_->record_store_; }

    /// Return the `locations` array on the client/hello descriptor for `method`, or nullopt when
    /// the descriptor omits the hint. Fails the calling test if the method is not advertised at
    /// all. Reaches the private build_client_hello() directly.
    std::optional<std::vector<std::string>> hello_locations(const char* method) {
        JsonDocument doc;
        JsonObject root;
        ClientHelloMessage hello;
        this->client_->build_client_hello(hello);
        EXPECT_TRUE(parse_json(
            built_text([&](JsonDocument& message) { build_client_hello_message(&hello, message); }),
            doc, root));
        JsonVariantConst desc = root["payload"]["supported_pair_methods"][method];
        if (!desc.isUnbound()) {
            if (desc["locations"].isUnbound()) {
                return std::nullopt;
            }
            std::vector<std::string> out;
            for (JsonVariantConst loc : desc["locations"].as<JsonArrayConst>()) {
                out.emplace_back(loc.as<const char*>());
            }
            return out;
        }
        ADD_FAILURE() << "client/hello does not advertise " << method;
        return std::nullopt;
    }

    // =========================================================================
    // CPace pair-init/auth/confirm drive helpers
    //
    // These stage the choreography shared by the dynamic and static pairing-code happy paths (and
    // the connection-loss / abort-ordering tests that ride the front half of it): inject +
    // enter pairing, drive server/pair-init to a emitted code, drive server/pair-auth to a
    // genuine server_kc, then send server/pair-confirm. Each stage asserts its own
    // preconditions internally (ASSERT_TRUE/ASSERT_EQ), so callers wrap the call in
    // ASSERT_NO_FATAL_FAILURE to propagate a failure out of the TEST_F body the way an inline
    // ASSERT_* would (gtest's fatal-assertion `return` only unwinds the helper itself).
    // =========================================================================

    /// Inject a fresh dynamic-pairing-code FakeConnection for `server_id`, make the gesture that
    /// admits it (pairing.md "Pairing Window" gates every dynamic attempt), and drive
    /// handle_enter_pairing(): emits client/pair-init(commit_B), but no code is emitted yet
    /// (server/pair-init has not arrived from the "server", so nonce_A is unknown). Returns the
    /// injected connection.
    FakeConnection* enter_dynamic_code_pairing(
        const std::string& server_id,
        SendspinPairingCodeFormat format = SendspinPairingCodeFormat::DIGITS) {
        this->make_gesture();
        FakeConnection* conn = this->inject_current_connection(
            server_id, SendspinPairMethod::DYNAMIC_PAIRING_CODE, format);
        this->enter_pairing(conn);
        this->pump();
        return conn;
    }

    /// Complete the server/pair-init leg of a dynamic attempt already at handle_enter_pairing():
    /// captures nonce_B from the session, builds nonce_A (each byte i + nonce_a_seed, matching
    /// this file's per-test constants that keep derived codes distinct across tests), derives
    /// the code the way the device does, then schedules+pumps server/pair-init and asserts the
    /// code was emitted (pairing.md "Dynamic Pairing Code Flow": emission only happens once
    /// server/pair-init supplies nonce_A).
    void drive_to_code_emitted(FakeConnection* conn, uint8_t nonce_a_seed,
                               CodeEmissionResult& out) {
        const std::array<uint8_t, 32> nonce_b = conn->pairing_session().nonce_b;
        out.handshake_hash = conn->pairing_session().handshake_hash;
        out.nonce_a = std::array<uint8_t, 32>{};
        for (size_t i = 0; i < out.nonce_a.size(); ++i) {
            out.nonce_a[i] = static_cast<uint8_t>(i + nonce_a_seed);
        }

        auto digest = pairing_code_digest(out.handshake_hash.data(), out.handshake_hash.size(),
                                          out.nonce_a.data(), out.nonce_a.size(), nonce_b.data(),
                                          nonce_b.size());
        ASSERT_TRUE(digest.has_value());
        if (conn->pairing_session().format == SendspinPairingCodeFormat::QR_CODE) {
            auto code = pairing_code_qr_bytes(digest.value());
            out.prs.assign(code.begin(), code.end());
            out.emitted = std::string(format_pairing_code_token(code).view());
        } else {
            out.emitted = std::string(pairing_code_digits(digest.value()).view());
            const auto prs = pairing_code_digits_prs(out.emitted);
            out.prs.assign(prs.begin(), prs.end());
        }

        ServerPairingMessage pair_init_event;
        pair_init_event.kind = PairingMessageKind::PAIR_INIT;
        pair_init_event.nonce_a = out.nonce_a;
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                               pair_init_event);
        this->pump();

        ASSERT_TRUE(this->listener_.fired(PairingEventKind::DISPLAY_CODE));
    }

    /// Complete the server/pair-auth leg of a pairing attempt already at PAIR_INIT: schedules+pumps
    /// server/pair-auth carrying `server`'s public share, asserts the device answered with
    /// client/pair-auth(pake_msg_2), then feeds that share into `server`'s CPace and returns the
    /// resulting server_kc via `server_kc_out` (pairing.md "PAKE"). Callers that need a genuine
    /// server_kc for a successful PAIR_CONFIRM use this; the code-mismatch test fabricates its
    /// own bogus server_kc instead and drives PAIR_AUTH inline (it never calls derive()/tag()).
    void drive_pair_auth(FakeConnection* conn, ServerStandIn& server,
                         std::array<uint8_t, CPACE_TAG_SIZE>& server_kc_out) {
        ServerPairingMessage pair_auth_event;
        pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
        pair_auth_event.pake_msg_1 = server.initiator.public_share();
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                               pair_auth_event);
        this->pump();

        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-auth");
        JsonDocument auth_doc;
        JsonObject auth_root;
        ASSERT_TRUE(parse_json(conn->sent_text_.back(), auth_doc, auth_root));
        auto pake_msg_2_b64 = std::string(auth_root["payload"]["pake_msg_2"] | "");
        auto pake_msg_2 = b64url_decode(pake_msg_2_b64);
        ASSERT_TRUE(pake_msg_2.has_value());
        ASSERT_EQ(pake_msg_2->size(), 32u);

        ASSERT_TRUE(server.initiator.derive(pake_msg_2->data(), pake_msg_2->size()));
        auto server_kc = server.initiator.tag();
        ASSERT_TRUE(server_kc.has_value());
        server_kc_out = server_kc.value();
    }

    /// Hands a server/pair-confirm(server_kc) for the injected connection to
    /// ConnectionManager::on_pairing_message(), then pumps. Shared by every PAIR_CONFIRM step:
    /// the dispatch is identical whether server_kc is genuine or a code-mismatch test's
    /// fabricated tag.
    void send_pair_confirm(const std::array<uint8_t, CPACE_TAG_SIZE>& server_kc) {
        ServerPairingMessage pair_confirm_event;
        pair_confirm_event.kind = PairingMessageKind::PAIR_CONFIRM;
        pair_confirm_event.server_kc = server_kc;
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                               pair_confirm_event);
        this->pump();
    }

    /// Read ConnectionManager::pairing_window_rounds_, the count the dynamic-code round limit is
    /// measured against (pairing.md "Rounds"), which no public call reports.
    uint32_t window_rounds() {
        return this->client_->connection_manager_->pairing_window_rounds_;
    }

    /// Force that same count, so a test can stand one round short of the limit without driving
    /// every round before it. Tests whose subject IS the limit drive the rounds for real.
    void set_window_rounds(uint32_t rounds) {
        this->client_->connection_manager_->pairing_window_rounds_ = rounds;
    }

    /// Begins the next round of a dynamic attempt sitting in AWAIT_SERVER_PAIR_INIT after a
    /// client/pair-retry: hands a server/pair-init for the injected connection to
    /// ConnectionManager::on_pairing_message(), then pumps. A retry round's server/pair-init
    /// carries no nonce_A: the binding values, and so the pairing code the operator is looking at,
    /// do not move between rounds (pairing.md "Rounds").
    void send_retry_round_pair_init() {
        ServerPairingMessage event;
        event.kind = PairingMessageKind::PAIR_INIT;
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(), event);
        this->pump();
    }

    /// Run one whole round that the "server" fails deliberately: it starts CPace over the code
    /// the device actually emitted, under `round`'s sid, so derive() succeeds and only the
    /// confirmation tag is wrong, then answers with a fabricated server_kc. This is the shape a
    /// mistyped code produces at this point in the exchange, as opposed to a low-order-point
    /// derive() failure. Leaves the client wherever its round accounting put it: another
    /// client/pair-retry, or the pair/abort that ends the attempt.
    void drive_failed_round(FakeConnection* conn, const CodeEmissionResult& display,
                            uint32_t round) {
        ServerStandIn server;
        ASSERT_TRUE(server.start(display.prs, display.handshake_hash, /*pairing_index=*/1, round));

        ServerPairingMessage pair_auth_event;
        pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
        pair_auth_event.pake_msg_1 = server.initiator.public_share();
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                               pair_auth_event);
        this->pump();
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-auth");

        std::array<uint8_t, CPACE_TAG_SIZE> bogus_server_kc{};
        bogus_server_kc.fill(0xAB);
        this->send_pair_confirm(bogus_server_kc);
    }

    /// Run one whole static-pairing-code attempt on `conn` that the "server" fails deliberately.
    /// `pairing_index` is the index this attempt's activate carries, which the sid binds and so
    /// the stand-in must run under. Enters pairing, expects the attempt to start without a
    /// further gesture (the window is open), drives the CPace exchange under the correct code,
    /// and answers with a fabricated server_kc.
    void drive_failed_static_attempt(FakeConnection* conn, const std::string& code,
                                     uint32_t pairing_index) {
        this->enter_pairing(conn);
        this->pump();
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");

        ServerStandIn server;
        ASSERT_TRUE(server.start(pairing_code_digits_prs(code),
                                 conn->pairing_session().handshake_hash, pairing_index,
                                 /*round=*/1));

        ServerPairingMessage pair_auth_event;
        pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
        pair_auth_event.pake_msg_1 = server.initiator.public_share();
        this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                               pair_auth_event);
        this->pump();
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-auth");

        std::array<uint8_t, CPACE_TAG_SIZE> bogus_server_kc{};
        bogus_server_kc.fill(0xCD);
        this->send_pair_confirm(bogus_server_kc);
        ASSERT_EQ(last_pair_abort_reason(conn->sent_text_), "pairing_code_mismatch");
    }

    /// Verify the second-to-last frame, client/pair-confirm, carries client_kc and, only in the
    /// dynamic flow, wrapped_nonce_B; then verify the last frame is client/pair-finalize.
    /// `expect_wrapped_nonce` distinguishes the dynamic flow (which opens its commitment
    /// alongside the confirm) from the static one (which sends no commit_B and so has nothing to
    /// open). Callers assert the frame count first, since the required minimum differs by flow.
    void verify_pair_confirm_frame(const std::vector<std::string>& sent_text,
                                   bool expect_wrapped_nonce) {
        JsonDocument confirm_doc;
        JsonObject confirm_root;
        const std::string& confirm_frame = sent_text[sent_text.size() - 2];
        ASSERT_TRUE(parse_json(confirm_frame, confirm_doc, confirm_root));
        EXPECT_STREQ(confirm_root["type"], "client/pair-confirm");
        EXPECT_TRUE(confirm_root["payload"]["client_kc"].is<const char*>());
        // The opening never crosses the wire in the clear under any name (pairing.md "Wrapping").
        EXPECT_TRUE(confirm_root["payload"]["nonce_B"].isUnbound())
            << "nonce_B must never be sent unwrapped";
        if (expect_wrapped_nonce) {
            EXPECT_TRUE(confirm_root["payload"]["wrapped_nonce_B"].is<const char*>())
                << "the dynamic flow's pair-confirm must carry wrapped_nonce_B";
        } else {
            EXPECT_TRUE(confirm_root["payload"]["wrapped_nonce_B"].isUnbound())
                << "the static flow's pair-confirm must NOT carry wrapped_nonce_B";
        }
        EXPECT_EQ(last_frame_type(sent_text), "client/pair-finalize");
    }

    /// Verify the sealed commitment opening (pairing.md "Wrapping"): the client/pair-confirm
    /// frame's wrapped_nonce_B must unwrap, under the key `server` derives independently from
    /// its own sid and ISK, to the preimage of the commit_B the attempt opened with. A
    /// successful decrypt proves the client used the nonce-wrap label and this round's key; the
    /// commitment check proves it sealed the nonce it actually committed to, which is the
    /// binding the server re-derives the pairing code from.
    void verify_wrapped_nonce_opens_commit(const std::vector<std::string>& sent_text,
                                           const ServerStandIn& server) {
        // Frame 0 is the client/pair-init that carried commit_B; the confirm is second to last.
        ASSERT_GE(sent_text.size(), 2u);
        JsonDocument init_doc;
        JsonObject init_root;
        ASSERT_TRUE(parse_json(sent_text.front(), init_doc, init_root));
        ASSERT_STREQ(init_root["type"], "client/pair-init");
        auto commit_b = b64url_decode(std::string(init_root["payload"]["commit_B"] | ""));
        ASSERT_TRUE(commit_b.has_value());

        JsonDocument confirm_doc;
        JsonObject confirm_root;
        ASSERT_TRUE(parse_json(sent_text[sent_text.size() - 2], confirm_doc, confirm_root));
        auto wrapped_bytes =
            b64url_decode(std::string(confirm_root["payload"]["wrapped_nonce_B"] | ""));
        ASSERT_TRUE(wrapped_bytes.has_value());
        ASSERT_EQ(wrapped_bytes->size(), WRAPPED_VALUE_SIZE);
        std::array<uint8_t, WRAPPED_VALUE_SIZE> wrapped{};
        std::memcpy(wrapped.data(), wrapped_bytes->data(), WRAPPED_VALUE_SIZE);

        ASSERT_TRUE(server.initiator.isk().has_value());
        auto nonce_b = unwrap_value_as_server(NONCE_WRAP_LABEL, "ChaChaPoly", server.initiator.sid(),
                                    server.initiator.isk().value(), wrapped);
        ASSERT_TRUE(nonce_b.has_value()) << "server-side unwrap of wrapped_nonce_B failed";
        auto reopened = pairing_code_commit(nonce_b->data(), nonce_b->size());
        ASSERT_TRUE(reopened.has_value());
        EXPECT_TRUE(std::equal(reopened->begin(), reopened->end(), commit_b->begin(),
                               commit_b->end()))
            << "the revealed nonce does not open the commitment sent in client/pair-init";
    }

    /// Verify the sealed PSK (pairing.md "Wrapping"): the last captured frame must be
    /// client/pair-finalize carrying wrapped_psk (never long_term_psk in a code flow), and
    /// `server` (using its own independently-derived ISK/sid, exactly as a real server would)
    /// must be able to unwrap it. A successful AEAD decrypt here proves the client used the
    /// same K_wrap the server derives.
    void verify_wrapped_psk_finalize(const std::vector<std::string>& sent_text,
                                     const ServerStandIn& server) {
        JsonDocument finalize_doc;
        JsonObject finalize_root;
        ASSERT_TRUE(parse_json(sent_text.back(), finalize_doc, finalize_root));
        EXPECT_TRUE(finalize_root["payload"]["long_term_psk"].isUnbound())
            << "code flows must not send long_term_psk in the clear";
        ASSERT_TRUE(finalize_root["payload"]["wrapped_psk"].is<const char*>());
        auto wrapped_bytes =
            b64url_decode(std::string(finalize_root["payload"]["wrapped_psk"] | ""));
        ASSERT_TRUE(wrapped_bytes.has_value());
        ASSERT_EQ(wrapped_bytes->size(), WRAPPED_VALUE_SIZE);
        std::array<uint8_t, WRAPPED_VALUE_SIZE> wrapped_psk{};
        std::memcpy(wrapped_psk.data(), wrapped_bytes->data(), WRAPPED_VALUE_SIZE);

        ASSERT_TRUE(server.initiator.isk().has_value());
        auto unwrapped = unwrap_value_as_server(PSK_WRAP_LABEL, "ChaChaPoly", server.initiator.sid(),
                                    server.initiator.isk().value(), wrapped_psk);
        ASSERT_TRUE(unwrapped.has_value()) << "server-side unwrap_psk failed";
        EXPECT_EQ(unwrapped->size(), 32u);
    }

    std::unique_ptr<SendspinClient> client_;
    RecordingListener listener_;
    FakeNetworkProvider network_provider_;
    FakePersistenceProvider persistence_provider_;

    // Construction-time inputs replayed by build_client() on every rebuild.
    bool pairing_code_emission_supported_{true};
    bool unpaired_access_enabled_{false};
    std::vector<std::string> pairing_psk_locations_;
    std::vector<std::string> static_pairing_code_locations_;
    std::optional<std::string> static_pairing_code_;
    /// Keeps the last-injected FakeConnection alive independently of ConnectionManager's slot
    /// (see inject_current_connection). Only one connection is injected per test.
    std::shared_ptr<SendspinConnection> injected_conn_;
};

// ============================================================================
// Dynamic pairing code: happy path
// ============================================================================

TEST_F(PairingStateMachineTest, DynamicCodeHappyPath) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-1");

    // client/pair-init(commit_B) was emitted, and on_pairing_attempt + on_pairing_code
    // have NOT fired yet (the code is only derived once server/pair-init supplies nonce_A).
    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    const int started = this->listener_.first_index_of(PairingEventKind::STARTED);
    ASSERT_GE(started, 0);
    EXPECT_EQ(this->listener_.events_[started].server_id, "server-dyn-1");
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::DISPLAY_CODE));

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/1, display));
    EXPECT_EQ(this->listener_.last_emitted_code(), display.emitted);

    // Simulated server (INITIATOR) starts CPace with the same derived code.
    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));

    this->send_pair_confirm(server_kc);

    ASSERT_GE(conn->sent_text_.size(), 4u);
    ASSERT_NO_FATAL_FAILURE(
        this->verify_pair_confirm_frame(conn->sent_text_, /*expect_wrapped_nonce=*/true));

    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_nonce_opens_commit(conn->sent_text_, server));
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_psk_finalize(conn->sent_text_, server));

    // Success callbacks: on_clear_pairing_code fires (display -> clear ordering).
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::DISPLAY_CODE),
             this->listener_.first_index_of(PairingEventKind::CLEAR_CODE));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
}

// The qr_code emission format, driven the whole way: the code the operator carries is a
// version-1 pairing token over the digest's first bytes, and CPace consumes those raw bytes as
// PRS rather than the token's text (pairing.md "Pairing code derivation", "PAKE").
TEST_F(PairingStateMachineTest, DynamicCodeQrFormatHappyPath) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-qr",
                                                            SendspinPairingCodeFormat::QR_CODE);

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/7, display));

    // What the application is handed is the token, tagged as the format the server asked for.
    EXPECT_EQ(this->listener_.last_emitted_format(), SendspinPairingCodeFormat::QR_CODE);
    ASSERT_TRUE(this->listener_.last_emitted_code().has_value());
    const std::string emitted = this->listener_.last_emitted_code().value();
    EXPECT_EQ(emitted.rfind("SP:1", 0), 0u) << "a qr_code pairing code is a version-1 token";
    EXPECT_EQ(emitted.size(), 43u);
    EXPECT_EQ(emitted.find('='), std::string::npos) << "the token carries no base32 padding";

    // The server derives the same 24 bytes and runs CPace over them, not over the token text.
    EXPECT_EQ(display.prs.size(), QR_PAIRING_CODE_SIZE);
    const auto token_bytes = pairing_code_digits_prs(emitted);
    EXPECT_NE(display.prs, std::vector<uint8_t>(token_bytes.begin(), token_bytes.end()))
        << "the token's characters are not the PRS";
    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
    this->send_pair_confirm(server_kc);

    ASSERT_NO_FATAL_FAILURE(
        this->verify_pair_confirm_frame(conn->sent_text_, /*expect_wrapped_nonce=*/true));
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_nonce_opens_commit(conn->sent_text_, server));
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_psk_finalize(conn->sent_text_, server));
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
}

// A pairing attempt that reaches PAIR_CONFIRM success already dismisses the emitted code there (see
// the PAIR_CONFIRM handler in connection_manager.cpp). If a pair/abort then ends the same attempt
// a second time via abort_pairing_attempt(), on_clear_pairing_code must NOT fire again for the code
// this attempt already stopped emitting.
TEST_F(PairingStateMachineTest, AbortAfterConfirmDoesNotReclearAlreadyWithdrawnCode) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-abort-after-confirm");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/1, display));

    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));

    this->send_pair_confirm(server_kc);

    // PAIR_CONFIRM succeeded: client/pair-finalize was sent, and the code was already dismissed
    // exactly once.
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-finalize");
    ASSERT_EQ(this->listener_.count(PairingEventKind::CLEAR_CODE), 1);
    ASSERT_FALSE(this->listener_.fired(PairingEventKind::FAILED));

    // The server now aborts the exchange after the code was already dismissed (it can do this
    // any time before the attempt concludes, e.g. the operator cancelled on its side).
    this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                      PairAbortReason::USER_CANCELLED);
    this->pump();

    // The attempt now fails, but on_clear_pairing_code must NOT fire a second time:
    // code_emitted was already reset to false at PAIR_CONFIRM.
    EXPECT_EQ(this->listener_.count(PairingEventKind::CLEAR_CODE), 1)
        << "on_clear_pairing_code must not fire twice for one pairing attempt";
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::USER_CANCELLED);
    // The failure names the server whose attempt it was.
    const std::string server_id(this->injected_conn_->get_server_id().view());
    ASSERT_FALSE(server_id.empty());
    EXPECT_EQ(this->listener_.last_failed_server_id(), server_id);
}

// ============================================================================
// pairing.md "Rounds": a server_kc that does not verify means the operator entered a code this
// device did not emit. The dynamic flow answers with another round rather than ending the
// attempt, each round runs its own CPace under its own sid, and the attempt only fails once the
// round limit is reached.
// ============================================================================

TEST_F(PairingStateMachineTest, DynamicCodeMismatchAsksForAnotherRound) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-2");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/2, display));
    const int emissions_before_retry = this->listener_.count(PairingEventKind::DISPLAY_CODE);

    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));

    // The attempt continues: client/pair-retry, no pair/abort, and nothing that would end the
    // attempt locally.
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-retry");
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "")
        << "a retryable mismatch must not send pair/abort";
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::SUCCEEDED));
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_TRUE(conn->is_pairing_in_progress())
        << "the attempt survives a failed round, so its in-progress flag must stand";

    // The operator keeps looking at the same code, so it is neither withdrawn nor re-emitted
    // (pairing.md "Client verification").
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    EXPECT_EQ(this->listener_.count(PairingEventKind::DISPLAY_CODE), emissions_before_retry);

    EXPECT_EQ(this->window_rounds(), 1u);
}

TEST_F(PairingStateMachineTest, RetryRoundRunsTheNextRoundsSid) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-retry-sid");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/3, display));
    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-retry");

    // Round 2: the server sends server/pair-init again, without nonce_A, and runs CPace under
    // the sid whose round counter now reads 2.
    this->send_retry_round_pair_init();
    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash, /*pairing_index=*/1,
                             /*round=*/2));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
    this->send_pair_confirm(server_kc);

    // Only a second round derived over the round-2 sid produces a server_kc this client
    // verifies, so reaching pair-confirm at all is the assertion: the sid moved with the round.
    ASSERT_NO_FATAL_FAILURE(
        this->verify_pair_confirm_frame(conn->sent_text_, /*expect_wrapped_nonce=*/true));
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_nonce_opens_commit(conn->sent_text_, server));
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_psk_finalize(conn->sent_text_, server));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
}

TEST_F(PairingStateMachineTest, RetryRoundRejectsAReplayOfTheFirstRoundsSid) {
    // Control for RetryRoundRunsTheNextRoundsSid: the same second round, with the same correct
    // pairing code, fails when the server reuses round 1's sid. Without the round in the sid the
    // two runs would agree and this would confirm.
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-replay-sid");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/4, display));
    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-retry");

    this->send_retry_round_pair_init();
    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash, /*pairing_index=*/1,
                             /*round=*/1));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
    this->send_pair_confirm(server_kc);

    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-retry");
    EXPECT_FALSE(any_frame_of_type(conn->sent_text_, "client/pair-confirm"));
    EXPECT_EQ(this->window_rounds(), 2u);
}

TEST_F(PairingStateMachineTest, RoundLimitEndsTheAttemptWithPairingCodeMismatch) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-round-limit");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/5, display));

    // Round 1 already ran to its server/pair-init above; every later round opens with the
    // retry-round server/pair-init the client's client/pair-retry asks for.
    uint32_t round = 1;
    for (;; ++round) {
        ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, round));
        if (last_frame_type(conn->sent_text_) != "client/pair-retry") {
            break;
        }
        ASSERT_LT(round, 64u) << "the client must stop retrying at some point";
        this->send_retry_round_pair_init();
    }

    // pairing.md "Rounds" caps a dynamic pairing code at 20 rounds per pairing window, so the
    // twentieth failure is the one that ends the attempt.
    EXPECT_EQ(round, 20u);
    EXPECT_EQ(this->window_rounds(), 20u);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "pairing_code_mismatch");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::PAIRING_CODE_MISMATCH);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::SUCCEEDED));
    EXPECT_EQ(conn->disconnect_count_, 0)
        << "pairing_code_mismatch leaves the connection open (pairing.md 'pair/abort')";
}

TEST_F(PairingStateMachineTest, RoundLimitExhaustsTheWindowUntilTheNextGesture) {
    // pairing.md "Rounds", "Pairing Window": the round limit exhausts the window, which stays open
    // but admits no further attempt; the next gesture opens a fresh window with a fresh count.
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-exhausted");
    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/6, display));
    this->set_window_rounds(20);
    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));
    ASSERT_EQ(last_pair_abort_reason(conn->sent_text_), "pairing_code_mismatch");
    EXPECT_GT(this->window_deadline(), 0) << "exhausted, not closed";
    EXPECT_TRUE(this->client_->is_output_held()) << "an exhausted window still holds output";

    conn->sent_text_.clear();
    this->listener_.events_.clear();
    this->enter_pairing(conn);
    this->pump();
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
    EXPECT_FALSE(any_frame_of_type(conn->sent_text_, "client/pair-init"));
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

    this->client_->confirm_pairing_window();
    this->pump();
    EXPECT_EQ(this->window_rounds(), 0u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
}

// ============================================================================
// pairing.md "Entering and leaving pairing": pairing runs alongside playback, so a declared
// 'pairing' activity suppresses nothing. Traffic keeps flowing across an attempt and across the
// retry window between a local abort and the server's next server/activate.
// ============================================================================

// Reads and clears time_frame_tag_ so each wait sees a fresh send rather than the last one.
TEST_F(PairingStateMachineTest, TrafficContinuesWhileActivitiesDeclarePairing) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-suppress");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/9, display));

    // Stand at the round limit so the wrong server_kc below ends the attempt instead of asking
    // for another round: the abort, not the retry, is what this test needs to keep traffic
    // flowing across.
    this->set_window_rounds(20);

    // Wrong server_kc: a genuine code mismatch (not concurrent_attempt), so
    // local_abort_pairing keeps the connection open (PairingDropAction::KEEP_OPEN) instead
    // of closing it.
    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));

    ASSERT_EQ(last_pair_abort_reason(conn->sent_text_), "pairing_code_mismatch");
    ASSERT_EQ(conn->disconnect_count_, 0) << "pairing_code_mismatch must leave the connection open";
    ASSERT_FALSE(conn->is_pairing_in_progress())
        << "clear_pairing_state() must clear the local attempt flag on abort";
    ASSERT_TRUE(conn->has_activity(SendspinActivity::PAIRING))
        << "activities_ is untouched by a local abort: only the next server/activate updates it";

    // Complete the hello preconditions is_operational() also requires. A real connection would
    // already have these true long before any server/activate (this one included); the fixture's
    // inject/enter-pairing helpers never touch them, so they are set explicitly here purely to
    // exercise the time-burst gate in ConnectionManager::run_time_sync(), which is otherwise
    // unreachable through this harness.
    conn->set_client_hello_sent(true);
    conn->set_server_hello_received(true);
    ASSERT_TRUE(conn->is_operational());

    // A fresh SendspinTimeBurst starts its first burst immediately (next_burst_due_time_ starts
    // at 0, due on any clock reading), so any tick that reaches the connection's
    // time_burst().loop() sends. The connection still declares 'pairing', which
    // must not stop it: a player keeps its timeline across an attempt and can only do that with a
    // converging filter.
    //
    // Without a Noise session the send itself fails, but send_time_message() records the frame in
    // flight before sending, so a nonzero tag shows the burst reached the send. An unsent message
    // ends the burst and the next waits for the retry delay; each wait below resets the burst to
    // make it due at once, and the suite watchdog names a burst that never sends.
    ASSERT_EQ(conn->time_frame_tag_, 0U);
    conn->time_burst().reset();
    this->pump_until_time_frame(conn);

    // Any change publishes, once the clock has a measurement.
    conn->time_filter().update(0, 1000, platform_time_us());
    this->client_->set_available(false);
    this->pump();
    EXPECT_TRUE(any_frame_of_type(conn->sent_text_, "client/state"))
        << "client/state must keep flowing while activities declare pairing";

    // The activate that leaves pairing changes nothing about any of this.
    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    ASSERT_FALSE(conn->has_activity(SendspinActivity::PAIRING));
    conn->time_frame_tag_ = 0;
    conn->time_burst().reset();
    this->pump_until_time_frame(conn);
}

// ============================================================================
// The attempt timeout inside the re-handshake window
// ============================================================================

// connection.md "Re-handshake": between Noise message 1 and the new server/activate the client
// starts no application message but the handshake, and a pair/abort would be one. pairing.md
// "Entering and leaving pairing" has an expired attempt send pair/abort; the narrower MUST NOT
// wins for the length of the window, and the abort waits for the activation instead.
TEST_F(PairingStateMachineTest, AttemptTimeoutAbortWaitsForThePostRekeyActivate) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-rekey-timeout");
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    const size_t frames_before = conn->sent_text_.size();

    // The attempt's deadline expires while the connection awaits an activation, exactly as it
    // would between a server's Noise message 1 and the activate that follows the swap.
    this->set_awaiting_activate(conn, true);
    conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;

    for (int i = 0; i < 5; ++i) {
        this->pump();
    }
    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "pair/abort must not be sent while the connection awaits a server/activate";
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_INIT)
        << "the attempt is held, not abandoned";
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));

    // Control: the same expired deadline aborts on the next tick once the activation has landed,
    // so the hold is the window and not something that swallowed the timeout outright.
    this->set_awaiting_activate(conn, false);
    this->pump();
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "attempt_timeout");
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
}

// ============================================================================
// Dynamic pairing code: attempt timeout
// ============================================================================

TEST_F(PairingStateMachineTest, DynamicCodeAttemptTimeout) {
    this->make_gesture();
    FakeConnection* conn =
        this->inject_current_connection("server-dyn-3", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");

    // Force the attempt deadline into the past; the next protocol-task tick must detect and abort
    // it.
    conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
    this->pump();

    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "attempt_timeout");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::ATTEMPT_TIMEOUT);
    // No code was ever emitted for this session (timed out before server/pair-init), so
    // on_clear_pairing_code must NOT fire (code_emitted was never set).
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
}

// pairing.md "Entering and leaving pairing": the attempt timeout bounds the Pairing PSK Flow too,
// where the client waits on server/pair-finalize after sending its own.
TEST_F(PairingStateMachineTest, PairingPskAttemptTimeout) {
    FakeConnection* conn =
        this->inject_current_connection("server-psk-timeout", SendspinPairMethod::PAIRING_PSK);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-finalize");

    const int64_t deadline = conn->pairing_session().attempt_deadline_us;
    EXPECT_GT(deadline, platform_time_us()) << "pair-init must arm the attempt deadline";
    this->pump();
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));

    conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
    this->pump();

    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "attempt_timeout");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::ATTEMPT_TIMEOUT);
    EXPECT_FALSE(conn->is_pairing_in_progress());
}

// ============================================================================
// Sequence violations
// ============================================================================

// pairing.md "Sequence violations": a pairing message out of sequence for the selected method
// and the current state is a protocol error, and "Protocol Errors" closes the connection
// without any application-level message. No pair/abort names a reason for it.

TEST_F(PairingStateMachineTest, StaticCodeAttemptClosesOnServerPairInit) {
    // server/pair-init belongs to the dynamic flow alone: the static flow runs from
    // client/pair-init straight to server/pair-auth.
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn = this->inject_current_connection("server-static-seq",
                                                           SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    const size_t frames_before = conn->sent_text_.size();

    ServerPairingMessage pair_init_event;
    pair_init_event.kind = PairingMessageKind::PAIR_INIT;
    pair_init_event.nonce_a = std::array<uint8_t, 32>{};
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_init_event);
    this->pump();

    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "a sequence violation sends no application-level message, pair/abort included";
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "");
    EXPECT_EQ(conn->disconnect_count_, 0) << "the close carries no client/goodbye either";
    EXPECT_EQ(this->current_connection(), nullptr);
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
}

TEST_F(PairingStateMachineTest, OutOfSequenceServerPairAuthClosesSilently) {
    // server/pair-auth while the attempt is still waiting for server/pair-init.
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-seq-auth");
    ASSERT_EQ(conn->pairing_session().step,
              SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_INIT);
    const size_t frames_before = conn->sent_text_.size();

    ServerPairingMessage pair_auth_event;
    pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
    pair_auth_event.pake_msg_1 = std::array<uint8_t, 32>{};
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_auth_event);
    this->pump();

    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "a sequence violation sends no application-level message, pair/abort included";
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "");
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_EQ(this->current_connection(), nullptr);
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
}

TEST_F(PairingStateMachineTest, OutOfSequenceServerPairConfirmClosesSilently) {
    // server/pair-confirm before the exchange has produced anything to confirm.
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-seq-confirm");
    ASSERT_EQ(conn->pairing_session().step,
              SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_INIT);
    const size_t frames_before = conn->sent_text_.size();

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    this->send_pair_confirm(server_kc);

    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "a sequence violation sends no application-level message, pair/abort included";
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "")
        << "in particular not pairing_code_mismatch: nothing was verified";
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_EQ(this->current_connection(), nullptr);
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
}

// pairing.md "Server -> Client: server/pair-init" carries nonce_A in an attempt's first round
// only. A first round without it cannot derive a code, so there is nothing to emit and nothing
// the operator could confirm: a protocol error, closed the same silent way.
TEST_F(PairingStateMachineTest, FirstRoundServerPairInitWithoutNonceClosesSilently) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-nonce-missing");
    ASSERT_EQ(conn->pairing_session().step,
              SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_INIT);
    ASSERT_EQ(conn->pairing_session().round, 0u);
    const size_t frames_before = conn->sent_text_.size();

    ServerPairingMessage pair_init_event;
    pair_init_event.kind = PairingMessageKind::PAIR_INIT;
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_init_event);
    this->pump();

    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "a protocol error sends no application-level message, pair/abort included";
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "");
    EXPECT_EQ(conn->disconnect_count_, 0) << "the close carries no client/goodbye either";
    EXPECT_EQ(this->current_connection(), nullptr);
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::DISPLAY_CODE))
        << "no code can be derived without nonce_A";
}

// The other direction of the same rule: a later round must NOT carry nonce_A, since the binding
// values behind the code the operator is already holding do not move between rounds. Ignoring a
// late one would be no safer, so it closes too.
TEST_F(PairingStateMachineTest, RetryRoundServerPairInitCarryingNonceClosesSilently) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-nonce-late");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/9, display));
    ASSERT_NO_FATAL_FAILURE(this->drive_failed_round(conn, display, /*round=*/1));
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-retry");
    ASSERT_EQ(conn->pairing_session().round, 1u);
    const size_t frames_before = conn->sent_text_.size();

    ServerPairingMessage pair_init_event;
    pair_init_event.kind = PairingMessageKind::PAIR_INIT;
    pair_init_event.nonce_a = display.nonce_a;
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_init_event);
    this->pump();

    EXPECT_EQ(conn->sent_text_.size(), frames_before)
        << "a protocol error sends no application-level message, pair/abort included";
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "");
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_EQ(this->current_connection(), nullptr);
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
}

// ============================================================================
// Dynamic pairing code: malformed server frame
// ============================================================================

// pairing.md "Protocol Errors": "a malformed or missing field ... is a protocol error: the
// detecting side closes the WebSocket without sending any application-level error message, and
// persists nothing." This pins that behavior for the MALFORMED case in
// ConnectionManager::handle_pairing_message: no pair/abort and no client/goodbye, yet the
// transport of the inbound connection is still closed, unless it is already gone. The control is
// a drop that does send a goodbye (a received pair/abort concurrent_attempt), which closes through
// disconnect() instead. The gone transport is FakeConnection::connected_ (private to the fake)
// set false, the state is_connected() reports.
TEST_F(PairingStateMachineTest, DynamicCodeMalformedFrameDuringSessionClosesSilently) {
    struct Row {
        const char* name;
        bool malformed_frame;  // else a received pair/abort concurrent_attempt
        bool transport_open;
        int expected_disconnects;
        int expected_silent_closes;
    };
    const Row rows[] = {
        {"malformed_frame", true, true, 0, 1},
        // A transport already gone has nothing left to close.
        {"malformed_frame_transport_gone", true, false, 0, 0},
        // Control: a drop with a goodbye closes by disconnect(), not by a silent close.
        {"Control: pair_abort_concurrent_attempt", false, true, 1, 0},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->make_gesture();
        FakeConnection* conn = this->inject_current_connection(
            "server-dyn-4", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
        ASSERT_FALSE(conn->is_outbound());
        this->enter_pairing(conn);
        this->pump();
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
        // The listener accumulates across rows, so each row reads its count as a delta.
        const int failed_before = this->listener_.count(PairingEventKind::FAILED);
        conn->connected_ = row.transport_open;

        if (row.malformed_frame) {
            ServerPairingMessage malformed_event;
            malformed_event.kind = PairingMessageKind::MALFORMED;
            this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                                   malformed_event);
        } else {
            this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                              PairAbortReason::CONCURRENT_ATTEMPT);
        }
        this->pump();

        // No pair/abort, or any other application-level message, is sent.
        EXPECT_EQ(conn->sent_text_.size(), 1u);
        EXPECT_EQ(conn->disconnect_count_, row.expected_disconnects);
        EXPECT_EQ(conn->close_transport_now_count_, row.expected_silent_closes);
        EXPECT_EQ(this->current_connection(), nullptr)
            << "the abort must drop the connection from its admitted slot";
        EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE)
            << "clear_pairing_state() must have reset the pairing session (persists nothing)";
        EXPECT_EQ(this->listener_.count(PairingEventKind::FAILED), failed_before + 1);
    }
}

// A malformed message of any type (messaging.md "Binary message type structure"), like a value
// outside its limit (messaging.md "Out-of-range values"), closes the connection silently; one that
// ends a pairing attempt reports it as UNKNOWN. Controls: with no attempt, or after the server
// acked pair-finalize (the attempt already ended at on_paired), the close reports none.
TEST_F(PairingStateMachineTest, AMalformedMessageEndsThePairingAttemptItCloses) {
    struct Row {
        const char* name;
        const char* server_id;
        bool attempt;
        bool finalized;
        int expected_failed;
        std::string body;
    };
    // An activate the attempt would otherwise take as a leftover and restart, keeping the
    // connection open, but for its one active_roles entry outside the role id limits.
    const std::string out_of_range =
        R"({"type":"server/activate","payload":{"activities":["pairing"],)"
        R"("pairing":{"method":"static_pairing_code"},"active_roles":["player @v1"]}})";
    // The aborting rows run last, so no earlier row's attempt is charged to the window.
    const Row rows[] = {
        {"Control: no attempt", "server-malformed-idle", false, false, 0, "[]"},
        {"Control: finalized", "server-malformed-finalized", true, true, 0, "[]"},
        {"attempt in progress", "server-malformed-attempt", true, false, 1, "[]"},
        {"an out-of-range value in an attempt", "server-out-of-range-attempt", true, false, 1,
         out_of_range},
    };
    const std::string code = "13572468";
    this->configure_static_pairing_code(code);
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        FakeConnection* conn =
            this->inject_current_connection(row.server_id, SendspinPairMethod::STATIC_PAIRING_CODE);
        if (row.attempt) {
            this->enter_pairing(conn);
            this->pump();
            this->client_->confirm_pairing_window();
            this->pump();
            ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
        }
        if (row.finalized) {
            ServerStandIn server;
            ASSERT_TRUE(server.start(pairing_code_digits_prs(code),
                                     conn->pairing_session().handshake_hash));
            std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
            ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
            this->send_pair_confirm(server_kc);
            this->deliver_pair_finalize_ack(conn);
        }
        const size_t frames_before = conn->sent_text_.size();
        const int failed_before = this->listener_.count(PairingEventKind::FAILED);

        this->receive(conn, row.body);
        this->pump();

        EXPECT_EQ(conn->sent_text_.size(), frames_before) << "the close sends nothing";
        // Closed silently; a connection the close leaves in its slot has its detached transport
        // closed again by the tick.
        EXPECT_EQ(conn->disconnect_count_, 0);
        EXPECT_GE(conn->close_transport_now_count_, 1);
        EXPECT_EQ(this->listener_.count(PairingEventKind::FAILED),
                  failed_before + row.expected_failed);
        if (row.expected_failed > 0) {
            EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::UNKNOWN);
        }
    }
}

TEST_F(PairingStateMachineTest, DynamicCodeMalformedFrameWithNoActiveSessionIsIgnored) {
    // A connection with no active pairing-code session (pairing_session().step == IDLE) at all: a
    // stray
    // malformed pairing frame must not tear anything down.
    FakeConnection* conn =
        this->inject_current_connection("server-dyn-5", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    ASSERT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);

    ServerPairingMessage malformed_event;
    malformed_event.kind = PairingMessageKind::MALFORMED;
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           malformed_event);
    this->pump();

    EXPECT_TRUE(conn->sent_text_.empty());
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
}

// ============================================================================
// Dynamic pairing code: CPace derive() failure on server/pair-auth (low-order/malformed share)
// ============================================================================

// pairing.md "Protocol Errors": "a CPace share with the wrong length or encoding a low-order point"
// is
// a protocol error, not a pairing_code_mismatch: the detecting side closes the WebSocket without
// sending
// any application-level error message, and persists nothing. A derive() failure happens on the
// peer's raw share BEFORE the code-derived generator can even be compared, so it can never be
// produced by an operator simply mistyping the code (that produces a well-formed shared secret
// that only fails the confirm-tag check exercised by DynamicCodeMismatchAsksForAnotherRound above).
TEST_F(PairingStateMachineTest, DynamicCodeDeriveFailureOnPairAuthClosesSilently) {
    this->make_gesture();
    FakeConnection* conn =
        this->inject_current_connection("server-dyn-7", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");

    std::array<uint8_t, 32> nonce_a{};
    for (size_t i = 0; i < nonce_a.size(); ++i) {
        nonce_a[i] = static_cast<uint8_t>(i + 3);
    }

    ServerPairingMessage pair_init_event;
    pair_init_event.kind = PairingMessageKind::PAIR_INIT;
    pair_init_event.nonce_a = nonce_a;
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_init_event);
    this->pump();
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::DISPLAY_CODE));
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_AUTH);

    // server/pair-auth with an all-zero pake_msg_1: a well-formed-length but low-order X25519
    // point, so CPace::derive() fails on the peer share itself (see
    // CPaceDeriveRejects.AllZeroPeerShare in test_cpace.cpp), independent of any code value.
    ServerPairingMessage pair_auth_event;
    pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
    pair_auth_event.pake_msg_1.fill(0);
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_auth_event);
    this->pump();

    // No pair/abort (or any other application-level message) beyond the earlier
    // client/pair-init and the client/pair-auth this handler itself sends before deriving.
    ASSERT_EQ(conn->sent_text_.size(), 2u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-auth");
    EXPECT_FALSE(any_frame_of_type(conn->sent_text_, "pair/abort"));

    // The close goes through drop_connection() with goodbye=std::nullopt (no client/goodbye
    // either), matching the sibling MALFORMED close.
    EXPECT_EQ(conn->disconnect_count_, 0);
    EXPECT_EQ(this->current_connection(), nullptr)
        << "a CPace derive() failure on the peer's share must close the connection";
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE)
        << "clear_pairing_state() must have reset the pairing session (persists nothing)";
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE))
        << "A code was emitted for this session, so the close must clear it";
}

// pairing.md "Pairing Window" gesture-gates every attempt of both code methods. Without a window
// the client withholds client/pair-init and reports the wait with client/pair-pending instead.
TEST_F(PairingStateMachineTest, CodePairingAttemptsAreGestureGated) {
    for (const SendspinPairMethod method :
         {SendspinPairMethod::STATIC_PAIRING_CODE, SendspinPairMethod::DYNAMIC_PAIRING_CODE}) {
        SCOPED_TRACE(to_cstr(method));
        if (method == SendspinPairMethod::STATIC_PAIRING_CODE) {
            this->configure_static_pairing_code("24681357");
        } else {
            this->init_client(/*pairing_code_emission_supported=*/true);
        }
        this->listener_.events_.clear();
        FakeConnection* conn = this->inject_current_connection("server-gated", method);

        this->enter_pairing(conn);
        this->pump();

        ASSERT_EQ(conn->sent_text_.size(), 1u);
        EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
        EXPECT_EQ(conn->pairing_session().step,
                  SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
        EXPECT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

        // client/pair-pending must carry the pairing_index.
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse_json(conn->sent_text_.back(), doc, root));
        EXPECT_EQ(root["payload"]["pairing_index"] | 0u, 1u);

        this->client_->confirm_pairing_window();
        this->pump();
        ASSERT_EQ(conn->sent_text_.size(), 2u);
        EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    }
}

// connection.md "Re-handshake" bars every new application message until the next server/activate, so
// a gesture made there starts nothing: the window stands open, and the pairing activate that ends
// the re-handshake starts its attempt without a further gesture.
TEST_F(PairingStateMachineTest, AGestureDuringARehandshakeWaitsForTheNextActivate) {
    FakeConnection* conn =
        this->inject_current_connection("server-rekey", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    this->leave_as_after_rehandshake(conn);
    const size_t sent_before = conn->sent_text_.size();

    this->make_gesture();
    EXPECT_EQ(conn->sent_text_.size(), sent_before);
    EXPECT_GT(this->window_deadline(), 0);
    EXPECT_EQ(this->window_connection(), nullptr);

    this->post_activate({SendspinActivity::PAIRING}, std::nullopt,
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                        SendspinPairingCodeFormat::DIGITS);
    ASSERT_EQ(conn->sent_text_.size(), sent_before + 1);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    EXPECT_EQ(this->window_connection(), conn);
}

// A pairing window opened by the operator BEFORE the pairing activate arrives is standing
// state: a gated attempt arriving within its lifetime proceeds without a further gesture
// (and without a client/pair-pending).
TEST_F(PairingStateMachineTest, StandingWindowAdmitsLaterGatedAttempt) {
    this->configure_static_pairing_code("13572468");

    // Gesture first: no attempt is waiting, so the window stands open.
    this->client_->confirm_pairing_window();
    this->pump();
    EXPECT_GT(this->window_deadline(), 0);

    // The gated (static pairing code) pairing activate arrives: pair-init goes out immediately.
    FakeConnection* conn =
        this->inject_current_connection("server-standing", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    EXPECT_FALSE(any_frame_of_type(conn->sent_text_, "client/pair-pending"));
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_SERVER_PAIR_AUTH);
    // Starting an attempt does not spend the window: it runs for its own lifetime, and binds to
    // the connection carrying this first attempt (pairing.md "Pairing Window").
    EXPECT_GT(this->window_deadline(), 0);
    EXPECT_EQ(this->window_connection(), conn);
}

// An expired standing window admits nothing: the gated attempt falls back to
// client/pair-pending and a fresh gesture.
TEST_F(PairingStateMachineTest, ExpiredStandingWindowDoesNotAdmit) {
    this->configure_static_pairing_code("13572468");

    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_GT(this->window_deadline(), 0);
    // Simulate the 5-minute lifetime passing.
    this->set_window_deadline(platform_time_us() - 1);

    FakeConnection* conn =
        this->inject_current_connection("server-expired", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
}

// ============================================================================
// The durations pairing.md recommends, read off the deadlines the client arms. The constants are
// file-static in connection_manager.cpp, so the expected values below are transcribed from the
// spec rather than read back from the code under test. Bracketing the real clock either side of
// the arming call makes the comparison exact rather than approximate: a deadline armed at any t
// in [before, after] satisfies both bounds, so no amount of scheduling stall can fail these.
// The armed deadline is a private read because nothing a peer or a listener observes tells a
// five-minute window from a five-second one without waiting it out.
// ============================================================================

// pairing.md "Pairing Window": five minutes from the operator's gesture.
TEST_F(PairingStateMachineTest, PairingWindowRunsForFiveMinutes) {
    const int64_t before = platform_time_us();
    this->client_->confirm_pairing_window();
    this->pump();
    const int64_t after = platform_time_us();

    const int64_t armed = this->window_deadline();
    ASSERT_GT(armed, 0);
    EXPECT_GE(armed, before + 300LL * US_PER_SECOND);
    EXPECT_LE(armed, after + 300LL * US_PER_SECOND);
}

// pairing.md "Entering and leaving pairing": two minutes from the attempt's first message,
// covering every round it runs.
TEST_F(PairingStateMachineTest, PairingAttemptRunsForTwoMinutes) {
    this->make_gesture();
    FakeConnection* conn = this->inject_current_connection(
        "server-attempt-deadline", SendspinPairMethod::DYNAMIC_PAIRING_CODE);

    const int64_t before = platform_time_us();
    this->enter_pairing(conn);
    this->pump();
    const int64_t after = platform_time_us();

    const int64_t deadline = conn->pairing_session().attempt_deadline_us;
    ASSERT_GT(deadline, 0);
    EXPECT_GE(deadline, before + 120LL * US_PER_SECOND);
    EXPECT_LE(deadline, after + 120LL * US_PER_SECOND);
}

// ============================================================================
// pairing.md "Pairing Window": what closes an open window. Starting an attempt, the fifth failed
// attempt (which exhausts it) and the drop of the connection it is bound to do not; a completed
// pairing and an operator cancellation do. The lifetime expiry is not among them: it stops the
// window admitting anything (ExpiredStandingWindowDoesNotAdmit above) while leaving the deadline
// where it is, so window_deadline() is the wrong observable for it.
// ============================================================================

TEST_F(PairingStateMachineTest, FifthFailedAttemptExhaustsTheWindowWithoutClosingIt) {
    const std::string code = "13572468";
    this->configure_static_pairing_code(code);

    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_GT(this->window_deadline(), 0);

    FakeConnection* conn =
        this->inject_current_connection("server-window-fail", SendspinPairMethod::STATIC_PAIRING_CODE);

    // The first four failures spend the window's budget without closing it: each following
    // attempt starts straight away, with no second gesture.
    for (uint32_t attempt = 1; attempt <= 4; ++attempt) {
        ASSERT_NO_FATAL_FAILURE(this->drive_failed_static_attempt(conn, code, attempt));
        EXPECT_GT(this->window_deadline(), 0) << "failure " << attempt << " must not close it";
        EXPECT_EQ(this->window_failed_attempts(), attempt);
    }

    ASSERT_NO_FATAL_FAILURE(this->drive_failed_static_attempt(conn, code, 5));
    EXPECT_GT(this->window_deadline(), 0) << "the fifth failed attempt exhausts the window, open";

    // The exhausted window admits nothing: the next attempt is withheld for a fresh gesture,
    // which opens a new window with a fresh count.
    conn->sent_text_.clear();
    this->enter_pairing(conn);
    this->pump();
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);

    this->client_->confirm_pairing_window();
    this->pump();
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    EXPECT_EQ(this->window_failed_attempts(), 0u);
}

TEST_F(PairingStateMachineTest, CompletedPairingClosesTheWindow) {
    struct Row {
        const char* name;
        SendspinPairMethod method;
        bool closes;
    };
    const Row rows[] = {
        {"the attempt the gesture admitted", SendspinPairMethod::STATIC_PAIRING_CODE, true},
        {"Control: a pairing_psk attempt, which needs no gesture", SendspinPairMethod::PAIRING_PSK,
         false},
    };
    const std::string code = "13572468";
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->configure_static_pairing_code(code);
        this->client_->confirm_pairing_window();
        this->pump();
        FakeConnection* conn = this->inject_current_connection("server-window-done", row.method);
        this->enter_pairing(conn);
        this->pump();
        if (row.method == SendspinPairMethod::STATIC_PAIRING_CODE) {
            ServerStandIn server;
            ASSERT_TRUE(server.start(pairing_code_digits_prs(code),
                                     conn->pairing_session().handshake_hash));
            std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
            ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
            this->send_pair_confirm(server_kc);
        }
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-finalize");
        EXPECT_GT(this->window_deadline(), 0)
            << "the attempt is not a pairing until the server acks it: a server/activate arriving "
               "here instead would persist nothing";

        this->listener_.events_.clear();
        this->deliver_pair_finalize_ack(conn);
        ASSERT_TRUE(this->listener_.fired(PairingEventKind::SUCCEEDED));
        EXPECT_EQ(this->window_deadline() == 0, row.closes);
    }
}

TEST_F(PairingStateMachineTest, DroppingItsConnectionFreesTheWindowForAnother) {
    this->configure_static_pairing_code("13572468");

    FakeConnection* conn = this->inject_current_connection("server-window-drop",
                                                           SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_EQ(this->window_connection(), conn);

    this->drop_connection(conn, SendspinGoodbyeReason::RESTART);
    EXPECT_GT(this->window_deadline(), 0) << "a drop does not close the window";
    EXPECT_EQ(this->window_connection(), nullptr);

    // Another connection's first attempt rides the same gesture (pairing.md "Pairing Window").
    FakeConnection* next = this->inject_current_connection(
        "server-window-next", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(next);
    this->pump();
    EXPECT_EQ(last_frame_type(next->sent_text_), "client/pair-init");
    EXPECT_EQ(this->window_connection(), next);
}

TEST_F(PairingStateMachineTest, WindowAdmitsOnlyTheConnectionItIsBoundTo) {
    this->configure_static_pairing_code("13572468");

    this->client_->confirm_pairing_window();
    this->pump();
    FakeConnection* bound = this->inject_current_connection("server-window-bound",
                                                            SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(bound);
    this->pump();
    ASSERT_EQ(last_frame_type(bound->sent_text_), "client/pair-init");
    ASSERT_EQ(this->window_connection(), bound);

    // Hold the first connection alive so the second cannot reuse its address and pass the
    // binding check by accident.
    auto keep_alive = this->injected_conn_;
    FakeConnection* other = this->inject_current_connection("server-window-other",
                                                            SendspinPairMethod::STATIC_PAIRING_CODE);
    ASSERT_NE(other, bound);
    this->enter_pairing(other);
    this->pump();

    EXPECT_EQ(last_frame_type(other->sent_text_), "client/pair-pending")
        << "a second server must not ride a gesture the operator made for another one";
    EXPECT_EQ(other->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
    EXPECT_GT(this->window_deadline(), 0) << "the window still belongs to the bound connection";
}

TEST_F(PairingStateMachineTest, OperatorCancellationClosesTheWindowAndEndsTheWaitingAttempt) {
    this->configure_static_pairing_code("13572468");

    FakeConnection* conn = this->inject_current_connection("server-window-cancel",
                                                           SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

    this->client_->cancel_pairing_window();
    this->pump();

    EXPECT_EQ(this->window_deadline(), 0);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "user_cancelled");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::USER_CANCELLED);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
}

TEST_F(PairingStateMachineTest, OperatorCancellationClosesAStandingWindow) {
    // Control for the test above: with no attempt waiting there is nothing to abort, but the
    // standing window is still closed, so the next attempt waits for a fresh gesture.
    this->configure_static_pairing_code("13572468");

    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_GT(this->window_deadline(), 0);

    this->client_->cancel_pairing_window();
    this->pump();
    EXPECT_EQ(this->window_deadline(), 0);
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));

    FakeConnection* conn = this->inject_current_connection("server-window-recancel",
                                                           SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
}

// ============================================================================
// pairing.md "Pairing Window" out-channel hold: a client offering dynamic_pairing_code suspends
// server-driven output while a window is open or an attempt it gated is in progress
// ============================================================================

TEST_F(PairingStateMachineTest, OutputHoldFollowsTheWindowAndTheAttemptItGates) {
    // How the attempt ends once its window has expired: its own timeout, or the activate after an
    // in-band re-handshake, which clears the attempt flag but leaves the session and its code.
    enum class End : uint8_t { ATTEMPT_TIMEOUT, ACTIVATE_AFTER_REHANDSHAKE };
    for (const End end : {End::ATTEMPT_TIMEOUT, End::ACTIVATE_AFTER_REHANDSHAKE}) {
        SCOPED_TRACE(end == End::ATTEMPT_TIMEOUT ? "attempt timeout" : "re-handshake, activate");
        this->init_client(/*pairing_code_emission_supported=*/true);
        this->listener_.events_.clear();

        // A server's pairing activate alone holds nothing: its attempt waits for the gesture.
        FakeConnection* conn = this->inject_current_connection(
            "server-hold", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
        this->enter_pairing(conn);
        this->pump();
        ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
        EXPECT_FALSE(this->client_->is_output_held());
        EXPECT_FALSE(this->listener_.fired(PairingEventKind::HOLD_OUTPUT));

        // The gesture holds output ahead of the code the attempt it admits emits.
        this->make_gesture();
        EXPECT_TRUE(this->client_->is_output_held());
        EXPECT_TRUE(this->listener_.fired(PairingEventKind::HOLD_OUTPUT));
        CodeEmissionResult display;
        ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/12, display));
        EXPECT_LT(this->listener_.first_index_of(PairingEventKind::HOLD_OUTPUT),
                  this->listener_.first_index_of(PairingEventKind::DISPLAY_CODE));

        // The window's lifetime ending does not release the attempt it gated.
        this->set_window_deadline(platform_time_us() - 1);
        this->pump();
        ASSERT_EQ(this->window_deadline(), 0);
        EXPECT_TRUE(this->client_->is_output_held());
        EXPECT_FALSE(this->listener_.fired(PairingEventKind::RELEASE_OUTPUT));

        if (end == End::ACTIVATE_AFTER_REHANDSHAKE) {
            this->leave_as_after_rehandshake(conn);
            this->pump();
            EXPECT_TRUE(this->client_->is_output_held())
                << "the attempt and its code stand until the next activate";
            this->post_activate({}, ActiveRoles{}, std::nullopt);
        } else {
            conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
        }

        // The attempt ending releases the hold, after the code is withdrawn.
        this->pump();
        EXPECT_FALSE(this->client_->is_output_held());
        ASSERT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
        EXPECT_LT(this->listener_.first_index_of(PairingEventKind::CLEAR_CODE),
                  this->listener_.first_index_of(PairingEventKind::RELEASE_OUTPUT));
    }
}

// A gesture made during an attempt opens a fresh window bound to that attempt, so the attempt's
// success closes it and releases the hold rather than leaving it for the window's lifetime.
TEST_F(PairingStateMachineTest, AGestureDuringAnAttemptBindsItsWindowToIt) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-mid-gesture");
    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/13, display));
    this->make_gesture();
    EXPECT_EQ(this->window_connection(), conn);

    ServerStandIn server;
    ASSERT_TRUE(server.start(display.prs, display.handshake_hash));
    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));
    this->send_pair_confirm(server_kc);
    this->deliver_pair_finalize_ack(conn);

    EXPECT_EQ(this->window_deadline(), 0);
    EXPECT_FALSE(this->client_->is_output_held());
}

// stop() ends the hold in its shutdown pass but releases it only behind the code's withdrawal, the
// order an attempt's own end keeps. Runs the shutdown pass the way stop()'s final tick does,
// reaching ConnectionManager::close_admission() through SendspinClient::connection_manager_,
// since the fixture plays the protocol task and stop() would otherwise find it already stopped.
TEST_F(PairingStateMachineTest, StopWithdrawsTheCodeBeforeReleasingTheHold) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-stop-hold");
    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/14, display));

    this->client_->connection_manager_->close_admission();
    (void) this->client_->protocol_tick();
    this->client_->stop();

    const int released = this->listener_.first_index_of(PairingEventKind::RELEASE_OUTPUT);
    ASSERT_GE(released, 0);
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::CLEAR_CODE), released);
    EXPECT_FALSE(this->client_->is_output_held());
}

TEST_F(PairingStateMachineTest, OnlyADeviceOfferingTheDynamicCodeHoldsItsOutput) {
    for (const bool offers_dynamic : {true, false}) {
        SCOPED_TRACE(offers_dynamic ? "Control: dynamic_pairing_code offered" : "static only");
        if (offers_dynamic) {
            this->init_client(/*pairing_code_emission_supported=*/true);
        } else {
            this->configure_static_pairing_code("13572468");
        }
        this->make_gesture();
        EXPECT_GT(this->window_deadline(), 0);
        EXPECT_EQ(this->client_->is_output_held(), offers_dynamic);
    }
}

// ============================================================================
// Static pairing code: happy path
// ============================================================================

TEST_F(PairingStateMachineTest, StaticCodeHappyPath) {
    this->configure_static_pairing_code("13572468");

    FakeConnection* conn =
        this->inject_current_connection("server-static-1", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    // Entering static pairing-code pairing (gesture-gated, no window open) sends
    // client/pair-pending
    // and surfaces the pairing-window prompt; nothing else is sent yet.
    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::STARTED));
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::DISPLAY_CODE))
        << "static pairing code never emits a code from the device";

    const std::array<uint8_t, 32> handshake_hash = conn->pairing_session().handshake_hash;

    // Operator confirms the pairing-window gesture: this must send client/pair-init with no
    // commit_B, but WITH the required pairing_index (pairing.md "Pairing index").
    this->client_->confirm_pairing_window();
    this->pump();

    ASSERT_EQ(conn->sent_text_.size(), 2u);
    JsonDocument init_doc;
    JsonObject init_root;
    ASSERT_TRUE(parse_json(conn->sent_text_.back(), init_doc, init_root));
    EXPECT_STREQ(init_root["type"], "client/pair-init");
    ASSERT_TRUE(init_root["payload"].is<JsonObjectConst>());
    EXPECT_TRUE(init_root["payload"]["commit_B"].isUnbound())
        << "static pairing-code client/pair-init must not carry commit_B";
    ASSERT_TRUE(init_root["payload"]["pairing_index"].is<uint32_t>());
    EXPECT_EQ(init_root["payload"]["pairing_index"].as<uint32_t>(), 1u);

    ServerStandIn server;
    ASSERT_TRUE(server.start(pairing_code_digits_prs("13572468"), handshake_hash));

    std::array<uint8_t, CPACE_TAG_SIZE> server_kc{};
    ASSERT_NO_FATAL_FAILURE(this->drive_pair_auth(conn, server, server_kc));

    this->send_pair_confirm(server_kc);

    // client/pair-confirm must carry client_kc and no opening: the static flow sends no
    // commit_B, so there is nothing to open.
    ASSERT_GE(conn->sent_text_.size(), 2u);
    ASSERT_NO_FATAL_FAILURE(
        this->verify_pair_confirm_frame(conn->sent_text_, /*expect_wrapped_nonce=*/false));

    // PSK wrapping round-trip (pairing.md "Wrapping"), static flavor: see
    // verify_wrapped_psk_finalize()'s doc comment for the rationale.
    ASSERT_NO_FATAL_FAILURE(this->verify_wrapped_psk_finalize(conn->sent_text_, server));

    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::OPEN_WINDOW),
             this->listener_.first_index_of(PairingEventKind::CLOSE_WINDOW));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
}

// ============================================================================
// Entered from a SUBSEQUENT activate
// ============================================================================

// A device that first goes operational on an empty server/activate must still enter pairing
// when the operator later triggers a SUBSEQUENT activate declaring [pairing].
// on_server_activate() must enter pairing on ANY pairing activate on an already-admitted
// connection, not only the first, or a later one is silently dropped as an ordinary "subsequent
// activate" and the attempt never starts (messaging.md "server/activate": an activate may be
// re-sent to change the pairing parameters). This holds for both pairing-code methods; what
// each method does once entered is the business of StaticCodeHappyPath / DynamicCodeHappyPath.
TEST_F(PairingStateMachineTest, SubsequentActivateEntersPairingForEitherCodeMethod) {
    struct Row {
        const char* name;
        SendspinPairMethod method;
        std::optional<SendspinPairingCodeFormat> format;
    };
    // Both flows are gesture-gated, so each stops at the window prompt.
    const Row rows[] = {
        {"static_pairing_code", SendspinPairMethod::STATIC_PAIRING_CODE, std::nullopt},
        {"dynamic_pairing_code", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         SendspinPairingCodeFormat::DIGITS},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        if (row.method == SendspinPairMethod::STATIC_PAIRING_CODE) {
            this->configure_static_pairing_code("13572468");
        } else {
            this->init_client(/*pairing_code_emission_supported=*/true);
        }
        FakeConnection* conn = this->inject_provisional_current_connection("server-sub");

        // The listener accumulates across rows, so each row reads its own event counts as
        // deltas over what the previous row left behind.
        const int started_before = this->listener_.count(PairingEventKind::STARTED);
        const int windows_before = this->listener_.count(PairingEventKind::OPEN_WINDOW);

        // First activate: empty activities -> connection goes operational, no pairing.
        this->post_activate({}, ActiveRoles{}, std::nullopt);
        this->pump();
        EXPECT_EQ(this->listener_.count(PairingEventKind::STARTED), started_before);
        EXPECT_TRUE(conn->sent_text_.empty());

        // Subsequent activate declaring [pairing] -> must enter pairing.
        this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{}, row.method,
                            row.format);
        this->pump();

        EXPECT_EQ(this->listener_.count(PairingEventKind::STARTED), started_before + 1)
            << "a subsequent pairing activate must start the attempt";
        EXPECT_EQ(this->listener_.count(PairingEventKind::OPEN_WINDOW), windows_before + 1);
        EXPECT_EQ(conn->pairing_session().step,
                  SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
        ASSERT_EQ(conn->sent_text_.size(), 1u);
        EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");

        // Confirming the window sends client/pair-init, proving the flow is live and not just
        // prompting.
        this->make_gesture();
        ASSERT_EQ(conn->sent_text_.size(), 2u);
        EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    }
}

// The client checks the emission format on receipt of the ACTIVATION (server/pair-init carries
// only nonce_A): a format the client does not offer, or none at all on a dynamic_pairing_code
// activation, is answered with pair/abort(method_not_supported), leaving the connection open
// (messaging.md "server/activate"). Edits SendspinClient::config_ (private) in place to offer
// digits alone, a shape the fixture's builds (both formats or none) do not produce.
TEST_F(PairingStateMachineTest, UnofferedFormatOnActivationIsRejected) {
    // A device that offers only `digits`, so `qr_code` is a format it does not currently offer.
    this->init_client(/*pairing_code_emission_supported=*/false);
    {
        SendspinClientConfig& cfg = this->client_->config_;
        cfg.pairing_code_out_channels = {SendspinPairingCodeChannel::DISPLAY};
        cfg.pairing_code_formats = {SendspinPairingCodeFormat::DIGITS};
    }
    FakeConnection* conn = this->inject_provisional_current_connection("server-badformat");

    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    ASSERT_TRUE(conn->sent_text_.empty());

    // A format this device does not advertise.
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                        SendspinPairingCodeFormat::QR_CODE);
    this->pump();

    EXPECT_FALSE(this->listener_.fired(PairingEventKind::STARTED));
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_EQ(conn->disconnect_count_, 0) << "the connection must stay open after the abort";

    // Missing entirely on a dynamic_pairing_code activation (a required field): also rejected.
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE, std::nullopt);
    this->pump();
    ASSERT_EQ(conn->sent_text_.size(), 2u);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::STARTED));

    // Control: the format this device does advertise starts the attempt, which waits for the
    // gesture.
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                        SendspinPairingCodeFormat::DIGITS);
    this->pump();
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::STARTED));
    ASSERT_EQ(conn->sent_text_.size(), 3u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
}

// A pairing activate that names no method (absent, or a method string the parser did not
// recognize) starts nothing, so the client must say so instead of ignoring the message: an
// unanswered pairing activate leaves the server waiting on the device indefinitely. A refused
// activate applies none of what it declares: the active_roles it names stay off the connection.
// Control: the same roles on an accepted activate are applied.
TEST_F(PairingStateMachineTest, PairingActivateWithoutMethodIsAborted) {
    // A Sentinel connection may carry roles only with unpaired access on.
    this->enable_unpaired_access();
    FakeConnection* conn = this->inject_provisional_current_connection("server-no-method");

    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    ASSERT_TRUE(conn->sent_text_.empty());

    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{}, std::nullopt);
    this->pump();

    EXPECT_FALSE(this->listener_.fired(PairingEventKind::STARTED));
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "pair/abort");
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_EQ(conn->disconnect_count_, 0) << "the connection must stay open after the abort";

    // The same refusal with roles declared beside the pairing activity.
    const ActiveRoles roles{"metadata@v1"};
    this->post_activate({SendspinActivity::PAIRING}, roles, std::nullopt);
    this->pump();
    ASSERT_EQ(conn->sent_text_.size(), 2u);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_TRUE(conn->get_active_roles().empty()) << "a refused activate applied its active_roles";
    EXPECT_EQ(conn->get_active_role_mask(), 0U);

    this->post_activate({SendspinActivity::PLAYBACK}, roles, std::nullopt);
    this->pump();
    EXPECT_EQ(conn->get_active_roles(), roles) << "Control: an accepted activate applies its roles";
    EXPECT_NE(conn->get_active_role_mask(), 0U);
}

// A pairing method the device does not currently offer is refused the same way an unoffered
// format is: pair/abort(method_not_supported) with the connection left open. This device is
// provisioned with a static pairing code AND able to emit a dynamic one, which messaging.md
// "client/hello" resolves in the dynamic method's favor, so the static one is not on offer
// however completely it is configured.
TEST_F(PairingStateMachineTest, UnofferedPairingMethodOnActivationIsRejected) {
    this->configure_static_pairing_code("13572468");
    this->init_client(/*pairing_code_emission_supported=*/true);
    FakeConnection* conn = this->inject_provisional_current_connection("server-unoffered-method");

    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    ASSERT_TRUE(conn->sent_text_.empty());

    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::STATIC_PAIRING_CODE);
    this->pump();

    EXPECT_FALSE(this->listener_.fired(PairingEventKind::STARTED));
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    ASSERT_EQ(conn->sent_text_.size(), 1u);
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_EQ(conn->disconnect_count_, 0) << "the connection must stay open after the abort";

    // Control: the method this device does offer starts the attempt (waiting for the gesture), so
    // the refusal above is the offer rule and not the gate refusing every pairing activate.
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                        SendspinPairingCodeFormat::DIGITS);
    this->pump();
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::STARTED));
    ASSERT_EQ(conn->sent_text_.size(), 2u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-pending");
}

// The pair/abort that refuses an activation also ends the attempt an earlier one admitted, started
// or not (pairing.md "pair/abort"): the listener hears it end and its prompt is withdrawn, the
// window stays as it was, and neither a late server/pair-finalize nor a later gesture revives it.
TEST_F(PairingStateMachineTest, ARefusedActivateEndsTheAttemptBeforeIt) {
    using Kind = PairingEventKind;
    constexpr auto PSK = SendspinPairMethod::PAIRING_PSK;
    constexpr auto CODE = SendspinPairMethod::DYNAMIC_PAIRING_CODE;
    struct Row {
        const char* name;
        SendspinPairMethod method;
        std::function<void(FakeConnection*)> before;
        std::vector<Kind> events;  // after the refused activate
    };
    const auto enter = [this](FakeConnection* conn) { this->enter_pairing(conn); };
    const auto show_code = [this](FakeConnection* conn) {
        this->make_gesture();
        this->enter_pairing(conn);
        CodeEmissionResult display;
        this->drive_to_code_emitted(conn, /*nonce_a_seed=*/14, display);
    };
    const Row rows[] = {
        {"Control: no attempt", CODE, [](FakeConnection*) {}, {}},
        {"waiting for the gesture", CODE, enter, {Kind::FAILED, Kind::CLOSE_WINDOW}},
        {"waiting for the gesture across a re-handshake", CODE,
         [&](FakeConnection* conn) {
             enter(conn);
             this->leave_as_after_rehandshake(conn);
         },
         {Kind::FAILED, Kind::CLOSE_WINDOW}},
        {"code shown", CODE, show_code, {Kind::FAILED, Kind::CLEAR_CODE}},
        {"code shown across a re-handshake", CODE,
         [&](FakeConnection* conn) {
             show_code(conn);
             this->leave_as_after_rehandshake(conn);
         },
         {Kind::FAILED, Kind::CLEAR_CODE}},
        {"pairing_psk awaiting the finalize", PSK, enter, {Kind::FAILED}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->build_client();
        FakeConnection* conn = this->inject_current_connection("server-a", row.method);
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        ASSERT_NO_FATAL_FAILURE(row.before(conn));
        this->pump();
        this->listener_.events_.clear();
        conn->sent_text_.clear();
        const int64_t window_deadline = this->window_deadline();
        const SendspinConnection* window_connection = this->window_connection();

        this->post_activate({SendspinActivity::PAIRING}, std::nullopt, std::nullopt);
        this->pump();

        std::vector<Kind> events;
        for (const auto& event : this->listener_.events_) {
            events.push_back(event.kind);
        }
        EXPECT_EQ(events, row.events);
        if (!row.events.empty()) {
            EXPECT_EQ(this->listener_.last_failed_reason(),
                      SendspinPairAbortReason::METHOD_NOT_SUPPORTED);
        }
        EXPECT_EQ(this->window_deadline(), window_deadline);
        EXPECT_EQ(this->window_connection(), window_connection);

        this->receive(conn, PAIR_FINALIZE_JSON);
        this->make_gesture();
        EXPECT_FALSE(this->record_store().has_records());
        EXPECT_EQ(conn->sent_text_.size(), 1U)
            << "last frame: " << last_frame_type(conn->sent_text_);
        EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
        EXPECT_EQ(this->current_connection(), conn) << "the refusal leaves the connection open";
    }
}

// ============================================================================
// Static pairing code: mismatch
// ============================================================================

TEST_F(PairingStateMachineTest, StaticCodeMismatchRecordsFailureAndAborts) {
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-static-2", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

    const std::array<uint8_t, 32> handshake_hash = conn->pairing_session().handshake_hash;
    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");

    // Server uses the CORRECT static pairing code so derive() succeeds, then lies about server_kc.
    ServerStandIn server;
    ASSERT_TRUE(server.start(pairing_code_digits_prs("13572468"), handshake_hash));

    ServerPairingMessage pair_auth_event;
    pair_auth_event.kind = PairingMessageKind::PAIR_AUTH;
    pair_auth_event.pake_msg_1 = server.initiator.public_share();
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_auth_event);
    this->pump();
    ASSERT_EQ(last_frame_type(conn->sent_text_), "client/pair-auth");

    std::array<uint8_t, 64> bogus_server_kc{};
    bogus_server_kc.fill(0xCD);
    ServerPairingMessage pair_confirm_event;
    pair_confirm_event.kind = PairingMessageKind::PAIR_CONFIRM;
    pair_confirm_event.server_kc = bogus_server_kc;
    this->client_->connection_manager_->on_pairing_message(this->injected_conn_.get(),
                                                           pair_confirm_event);
    this->pump();

    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "pairing_code_mismatch");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::PAIRING_CODE_MISMATCH);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::SUCCEEDED));

    // Rounds belong to the dynamic pairing code alone (pairing.md "Rounds"): a static code the
    // operator mistyped is the same code on the next round, so the first failure is the last.
    EXPECT_FALSE(any_frame_of_type(conn->sent_text_, "client/pair-retry"));
    EXPECT_EQ(this->window_rounds(), 0u)
        << "the static flow runs no rounds to count";
}

// ============================================================================
// Static pairing code: the gesture wait is unbounded client-side
// ============================================================================

// client/pair-pending does not start the attempt or its timeout (spec: the server applies its
// own timeout and cancels via server/activate), so the wait for the gesture must not be
// aborted by the client's attempt-timeout check.
TEST_F(PairingStateMachineTest, GestureWaitHasNoClientTimeout) {
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-static-3", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));
    ASSERT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
    EXPECT_EQ(conn->pairing_session().attempt_deadline_us, 0)
        << "client/pair-pending must not arm the attempt timeout";

    // Further protocol-task ticks must not abort the waiting session.
    this->pump();
    this->pump();
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));

    // Once the gesture starts the attempt, the timeout IS armed and enforceable.
    this->client_->confirm_pairing_window();
    this->pump();
    ASSERT_GT(conn->pairing_session().attempt_deadline_us, 0);
    conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
    this->pump();

    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "attempt_timeout");
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::ATTEMPT_TIMEOUT);
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::OPEN_WINDOW),
             this->listener_.first_index_of(PairingEventKind::CLOSE_WINDOW));
}

// ============================================================================
// Connection loss mid-pairing
// ============================================================================

TEST_F(PairingStateMachineTest, ConnectionLossDuringStaticPairingWindowClosesWindow) {
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-static-5", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));
    ASSERT_FALSE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
    ASSERT_TRUE(conn->pairing_session().window_shown);

    // Simulate the transport dying mid-window (before the operator ever confirms).
    this->simulate_connection_lost(conn);
    this->pump();

    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW))
        << "on_connection_lost must dismiss a stranded pairing-window prompt";
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::OPEN_WINDOW),
             this->listener_.first_index_of(PairingEventKind::CLOSE_WINDOW));
}

TEST_F(PairingStateMachineTest, ConnectionLossWhileEmittingCodeWithdrawsIt) {
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-7");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/3, display));

    ASSERT_FALSE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    ASSERT_TRUE(conn->pairing_session().code_emitted);

    // Connection dies while the code is still being emitted.
    this->simulate_connection_lost(conn);
    this->pump();

    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE))
        << "on_connection_lost must dismiss a stranded emitted code";
    EXPECT_LT(this->listener_.first_index_of(PairingEventKind::DISPLAY_CODE),
             this->listener_.first_index_of(PairingEventKind::CLEAR_CODE));
}

// ============================================================================
// A received pair/abort that keeps the connection open
// ============================================================================

TEST_F(PairingStateMachineTest, ReceivedAbortReportsAndWithdrawsTheCode) {
    // A current-connection abort (pair/abort from the server) must still deliver
    // on_pairing_aborted AND on_clear_pairing_code, whose attempt and code the listener saw.
    FakeConnection* conn = this->enter_dynamic_code_pairing("server-dyn-8");

    CodeEmissionResult display;
    ASSERT_NO_FATAL_FAILURE(this->drive_to_code_emitted(conn, /*nonce_a_seed=*/4, display));

    // The server aborts the exchange directly (pair/abort), which drives
    // ConnectionManager::handle_pair_abort().
    this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                      PairAbortReason::USER_CANCELLED);
    this->pump();

    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::USER_CANCELLED);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLEAR_CODE));
    // pairing.md "pair/abort": only reason concurrent_attempt closes the connection; user_cancelled
    // leaves it open (pairing state is still cleared above).
    EXPECT_EQ(conn->disconnect_count_, 0);
}

TEST_F(PairingStateMachineTest, ReceivedAbortReportsAndClosesTheWindowPrompt) {
    // Static flavor: abort while AWAIT_PAIRING_WINDOW (before any PAKE exchange even starts)
    // must still fire on_pairing_aborted + on_close_pairing_window.
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-static-6", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

    this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                      PairAbortReason::USER_CANCELLED);
    this->pump();

    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::USER_CANCELLED);
    EXPECT_TRUE(this->listener_.fired(PairingEventKind::CLOSE_WINDOW));
    // pairing.md "pair/abort": only reason concurrent_attempt closes the connection.
    EXPECT_EQ(conn->disconnect_count_, 0);
}

// ============================================================================
// Leftover activate: entering the operational state structurally clears pairing state
// ============================================================================

// A server/activate in place of server/pair-finalize ends the pairing attempt without
// finalizing; the spec requires persisting nothing and discarding any pending long_term_psk.
// The clear is folded into SendspinClient::on_handshake_complete(), the one place every
// "connection is now operational" path converges, so no operational-entry path can leave a
// stale pairing session or pending record behind.
TEST_F(PairingStateMachineTest, LeftoverActivateDiscardsPendingRecordAndPairingSession) {
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-leftover", SendspinPairMethod::STATIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::OPEN_WINDOW));

    // Simulate the state after client/pair-finalize: a pending pairing record awaiting the ack.
    PairingRecord pending;
    pending.psk_id = id_text("test-psk-id");
    conn->set_pending_pairing_record(pending);
    conn->pairing_session().attempt_deadline_us = platform_time_us() + 120LL * 1000LL * 1000LL;

    // The server leaves pairing without finalizing: activate instead of pair-finalize.
    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();

    // Going operational must have discarded the pending record and reset the pairing session.
    // (is_operational() also requires is_handshake_complete(), which FakeConnection never sets,
    // since no real hello handshake runs in this harness, so it is not asserted here.)
    EXPECT_FALSE(conn->take_pending_pairing_record().has_value())
        << "leftover activate must discard the received long_term_psk";
    EXPECT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::IDLE);
    EXPECT_EQ(conn->pairing_session().attempt_deadline_us, 0);
}

// A cancelling server/activate (pairing.md "Entering and leaving pairing") dismisses the code or
// window prompt its attempt left showing, exactly once, and fires no on_pairing_aborted. An open
// pairing window stays open and bound (pairing.md "Pairing Window"). The control row cancels before
// anything was shown. A pairing activate after an in-band re-handshake, which clears only the
// in-progress flag, still dismisses the earlier attempt's prompt before the new one starts
// (leave_as_after_rehandshake()).
TEST_F(PairingStateMachineTest, CancellingActivateDismissesThePromptItLeftShowing) {
    struct Row {
        const char* name;
        SendspinPairMethod method;
        bool emit_code;         // dynamic: drive server/pair-init so the code is emitted
        bool confirm_window;    // static: confirm the gesture (dynamic attempts always have one)
        bool reselect_pairing;  // the cancelling activate selects the same method again
        bool rehandshake;       // a re-handshake lands before the cancelling activate
        int expected_clear_code;
        int expected_close_window;
        bool expected_window_open;
    };
    const Row rows[] = {
        {"Control: dynamic, cancelled before the code was emitted",
         SendspinPairMethod::DYNAMIC_PAIRING_CODE, false, false, false, false, 0, 0, true},
        {"dynamic, code emitted", SendspinPairMethod::DYNAMIC_PAIRING_CODE, true, false, false,
         false, 1, 0, true},
        {"static, gesture prompt showing", SendspinPairMethod::STATIC_PAIRING_CODE, false, false,
         false, false, 0, 1, false},
        {"static, attempt running under a confirmed window",
         SendspinPairMethod::STATIC_PAIRING_CODE, false, true, false, false, 0, 1, true},
        {"static, cancel that selects pairing again", SendspinPairMethod::STATIC_PAIRING_CODE,
         false, false, true, false, 0, 1, false},
        {"static, pairing activate after a re-handshake", SendspinPairMethod::STATIC_PAIRING_CODE,
         false, false, true, true, 0, 1, false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        FakeConnection* conn = nullptr;
        if (row.method == SendspinPairMethod::DYNAMIC_PAIRING_CODE) {
            this->init_client(/*pairing_code_emission_supported=*/true);
            this->listener_.events_.clear();
            conn = this->enter_dynamic_code_pairing("server-cancel");
            if (row.emit_code) {
                CodeEmissionResult display;
                ASSERT_NO_FATAL_FAILURE(
                    this->drive_to_code_emitted(conn, /*nonce_a_seed=*/11, display));
            }
        } else {
            this->configure_static_pairing_code("13572468");
            this->listener_.events_.clear();
            conn = this->inject_current_connection("server-cancel", row.method);
            this->enter_pairing(conn);
            this->pump();
            ASSERT_EQ(this->listener_.count(PairingEventKind::OPEN_WINDOW), 1);
            if (row.confirm_window) {
                this->client_->confirm_pairing_window();
                this->pump();
                ASSERT_EQ(this->window_connection(), conn);
            }
        }
        ASSERT_TRUE(conn->is_pairing_in_progress());
        ASSERT_EQ(this->listener_.count(PairingEventKind::CLEAR_CODE), 0);
        ASSERT_EQ(this->listener_.count(PairingEventKind::CLOSE_WINDOW), 0);
        const size_t events_before_cancel = this->listener_.events_.size();

        if (row.rehandshake) {
            this->leave_as_after_rehandshake(conn);
        }
        if (row.reselect_pairing) {
            this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{}, row.method);
        } else {
            this->post_activate({}, ActiveRoles{}, std::nullopt);
        }
        this->pump();

        EXPECT_EQ(this->listener_.count(PairingEventKind::CLEAR_CODE), row.expected_clear_code);
        EXPECT_EQ(this->listener_.count(PairingEventKind::CLOSE_WINDOW),
                  row.expected_close_window);
        EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED))
            << "a server cancel is not a pairing failure";
        EXPECT_EQ(this->window_deadline() != 0, row.expected_window_open);
        if (row.expected_window_open) {
            EXPECT_EQ(this->window_connection(), conn)
                << "a cancelled attempt must not unbind the window from its connection";
        }

        if (row.reselect_pairing) {
            // The new attempt's prompt follows the old one's dismissal.
            const std::vector<PairingEventKind> expected = {PairingEventKind::CLOSE_WINDOW,
                                                            PairingEventKind::STARTED,
                                                            PairingEventKind::OPEN_WINDOW};
            std::vector<PairingEventKind> actual;
            for (size_t i = events_before_cancel; i < this->listener_.events_.size(); ++i) {
                actual.push_back(this->listener_.events_[i].kind);
            }
            EXPECT_EQ(actual, expected);
            EXPECT_TRUE(conn->is_pairing_in_progress());
        } else {
            EXPECT_FALSE(conn->is_pairing_in_progress());
        }
    }
}

// Pairing notes reach the listener in queue order, however many one drain takes: a pair/abort and
// a re-activate that both land before one drain still end the old attempt and close its prompt
// before the new attempt starts and prompts. The control row drains between the two.
TEST_F(PairingStateMachineTest, AbortThenRestartReachesTheListenerInOrder) {
    struct Row {
        const char* name;
        bool drain_between;
    };
    const Row rows[] = {
        {"Control: a drain between the abort and the activate", true},
        {"abort and activate taken by one drain", false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->configure_static_pairing_code("13572468");
        this->listener_.events_.clear();
        FakeConnection* conn = this->inject_current_connection(
            "server-restart", SendspinPairMethod::STATIC_PAIRING_CODE);
        this->enter_pairing(conn);
        this->pump();
        ASSERT_EQ(this->listener_.count(PairingEventKind::OPEN_WINDOW), 1);
        const size_t events_before_abort = this->listener_.events_.size();

        this->client_->connection_manager_->on_pair_abort(conn, PairAbortReason::USER_CANCELLED);
        if (row.drain_between) {
            this->pump();
        }
        this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                            SendspinPairMethod::STATIC_PAIRING_CODE);
        this->pump();

        const std::vector<PairingEventKind> expected = {
            PairingEventKind::FAILED, PairingEventKind::CLOSE_WINDOW, PairingEventKind::STARTED,
            PairingEventKind::OPEN_WINDOW};
        std::vector<PairingEventKind> actual;
        for (size_t i = events_before_abort; i < this->listener_.events_.size(); ++i) {
            actual.push_back(this->listener_.events_[i].kind);
        }
        EXPECT_EQ(actual, expected);
        EXPECT_EQ(conn->pairing_session().step,
                  SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
    }
}

// ============================================================================
// pairing_index counter (pairing.md "Pairing index")
// ============================================================================

// The pairing_index counter (sent on every client/pair-init and folded into the CPace sid)
// must keep incrementing across repeated pairing server/activate messages on the SAME
// connection (e.g. the operator retries after a stalled attempt), not reset with each attempt.
// It only resets on a fresh Noise handshake (initial or re-handshake). Driven through
// post_activate(), so the bump under test is the production one in on_server_activate()
// rather than the enter_pairing() seam's stand-in for it.
TEST_F(PairingStateMachineTest, PairingIndexIncrementsAcrossRepeatedPairingActivates) {
    FakeConnection* conn = this->inject_provisional_current_connection("server-dyn-idx");
    EXPECT_EQ(conn->get_pairing_index(), 0u);

    // Each repeat ends the abandoned attempt and starts the one its activate admits, so the
    // frames accumulate and the newest client/pair-init is the one to read.
    auto last_pair_init_index = [&]() -> uint32_t {
        for (auto it = conn->sent_text_.rbegin(); it != conn->sent_text_.rend(); ++it) {
            JsonDocument doc;
            JsonObject root;
            if (parse_json(*it, doc, root) &&
                std::string(root["type"] | "") == "client/pair-init") {
                return root["payload"]["pairing_index"] | 0u;
            }
        }
        return 0;
    };

    // An empty activate first, so the pairing activates that follow are subsequent ones on an
    // already-operational connection (the path a repeat actually takes).
    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    ASSERT_TRUE(conn->sent_text_.empty());
    EXPECT_EQ(conn->get_pairing_index(), 0u) << "a non-pairing activate must not count";
    this->make_gesture();

    for (uint32_t expected = 1; expected <= 3; ++expected) {
        this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                            SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                            SendspinPairingCodeFormat::DIGITS);
        this->pump();

        EXPECT_EQ(conn->get_pairing_index(), expected);
        EXPECT_EQ(conn->pairing_session().pairing_index, expected)
            << "the attempt must run under the index its own activate carried";
        EXPECT_EQ(last_pair_init_index(), expected);
    }

    // A fresh Noise handshake resets the counter to zero (reset_pairing_index() is called from
    // connection.cpp at handshake/re-handshake completion; exercised directly here since
    // FakeConnection never runs a real Noise handshake).
    conn->reset_pairing_index();
    EXPECT_EQ(conn->get_pairing_index(), 0u);
}

// pairing_index counts RECEIVED pairing server/activate messages, not accepted attempts: a
// pairing activate the pairing-method admissibility gate rejects (method_not_supported) must
// still count. Unlike PairingIndexIncrementsAcrossRepeatedPairingActivates above (which drives
// handle_enter_pairing() directly via the enter_pairing() test seam, bypassing the gate
// entirely), this test goes through the REAL on_server_activate() admissibility gate via
// post_activate(), the same code path a stray or drifted server activate takes in production,
// to prove the bump (ConnectionManager::on_server_activate(), before the pairing-method
// admissibility check) fires for a rejected activate too, so a second,
// admissible activate on the same connection is not left one behind the server's own count.
TEST_F(PairingStateMachineTest, RejectedActivateStillCountsTowardPairingIndex) {
    FakeConnection* conn = this->inject_provisional_current_connection("server-rejected-idx");

    // First activate: empty activities -> connection goes operational (first_activate_received()
    // becomes true), no pairing. Needed so the next two activates are genuinely "subsequent" and
    // take the same real arbitration path SubsequentActivateEntersStaticCodePairing exercises,
    // rather than the nursery-promotion path (which this lightweight harness does not model).
    this->post_activate({}, ActiveRoles{}, std::nullopt);
    this->pump();
    EXPECT_TRUE(conn->sent_text_.empty());

    // Second activate: [pairing] + pairing_psk, but this connection resolved via the Sentinel PSK
    // (PskCategory::SENTINEL, not PAIRING), so category_ok fails and the admissibility gate rejects
    // it with pair/abort(method_not_supported) and leaves the connection open, WITHOUT ever
    // reaching handle_enter_pairing(). The counter must still have advanced to 1.
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::PAIRING_PSK);
    this->pump();
    EXPECT_EQ(last_pair_abort_reason(conn->sent_text_), "method_not_supported");
    EXPECT_EQ(conn->disconnect_count_, 0) << "method_not_supported must not close the connection";
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::STARTED))
        << "a rejected activate must not start a pairing attempt";
    EXPECT_EQ(conn->get_pairing_index(), 1u)
        << "a rejected pairing server/activate must still count toward pairing_index";

    // Third activate: [pairing] + dynamic_pairing_code, admissible this time (category_ok: the
    // dynamic method does not require a Pairing-category PSK; offered: an out-channel and a
    // format are configured). Must proceed into pairing and its client/pair-init must carry
    // pairing_index == 2: BOTH the rejected and the accepted activate counted.
    this->make_gesture();
    this->post_activate({SendspinActivity::PAIRING}, ActiveRoles{},
                        SendspinPairMethod::DYNAMIC_PAIRING_CODE,
                        SendspinPairingCodeFormat::DIGITS);
    this->pump();

    EXPECT_TRUE(this->listener_.fired(PairingEventKind::STARTED))
        << "the second, admissible pairing activate must proceed";
    // sent_text_ accumulates across the whole test: [0] is the pair/abort from the rejected
    // activate, [1] (the most recent) must be the client/pair-init from the accepted one.
    ASSERT_EQ(conn->sent_text_.size(), 2u);
    EXPECT_EQ(last_frame_type(conn->sent_text_), "client/pair-init");
    EXPECT_EQ(conn->get_pairing_index(), 2u);
    EXPECT_EQ(conn->pairing_session().pairing_index, 2u);

    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse_json(conn->sent_text_.back(), doc, root));
    EXPECT_EQ(root["payload"]["pairing_index"] | 0u, 2u)
        << "the surviving attempt's client/pair-init must carry pairing_index == 2, proving the "
           "rejected activate was not silently dropped from the count";
}

// ============================================================================
// pair/abort close-vs-stay-open semantics (pairing.md "pair/abort")
// ============================================================================

// Reason concurrent_attempt is the ONE pair/abort reason whose sender (and, symmetrically, this
// client on receipt) still closes the connection.
TEST_F(PairingStateMachineTest, PairAbortConcurrentAttemptStillClosesConnection) {
    FakeConnection* conn = this->inject_current_connection("server-dyn-concurrent",
                                                            SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                      PairAbortReason::CONCURRENT_ATTEMPT);
    this->pump();

    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::CONCURRENT_ATTEMPT);
    EXPECT_EQ(conn->disconnect_count_, 1);
}

// A pair/abort that arrives after the receiver has already ended the attempt (here: a local
// attempt-timeout abort) has no effect: it must not fire a second on_pairing_aborted, and must
// not touch the connection.
TEST_F(PairingStateMachineTest, StalePairAbortAfterLocalAbortHasNoEffect) {
    FakeConnection* conn =
        this->inject_current_connection("server-dyn-stale", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    this->enter_pairing(conn);
    this->pump();

    // The client locally aborts first (attempt timeout).
    conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
    this->pump();
    ASSERT_TRUE(this->listener_.fired(PairingEventKind::FAILED));
    EXPECT_EQ(this->listener_.last_failed_reason(), SendspinPairAbortReason::ATTEMPT_TIMEOUT);
    const size_t events_before = this->listener_.events_.size();
    const int disconnects_before = conn->disconnect_count_;

    // A pair/abort from the server races in AFTER the local abort already ended the attempt.
    this->client_->connection_manager_->on_pair_abort(this->injected_conn_.get(),
                                                      PairAbortReason::PAIRING_CODE_MISMATCH);
    this->pump();

    EXPECT_EQ(this->listener_.events_.size(), events_before)
        << "a stale pair/abort must not fire any new listener event";
    EXPECT_EQ(conn->disconnect_count_, disconnects_before);
}

// pairing.md "Entering and leaving pairing" runs an attempt until success or pair/abort, and
// "Sequence violations" makes a pairing message out of sequence a protocol error: a
// server/pair-finalize completes the attempt that sent client/pair-finalize, closes the connection
// of one that has not (reported as UNKNOWN), and means nothing once the attempt is over. A
// pair/abort means nothing then either; during one it reports its reason, UNKNOWN for a reason the
// client does not know, and one with no reason is a protocol error too, as any malformed pairing
// message is. A message that means nothing leaves the connection as it was.
TEST_F(PairingStateMachineTest, AFinalizeOrAbortActsOnlyOnTheAttemptItEnds) {
    using Events = std::vector<PairingEventKind>;
    enum class After : uint8_t { OPERATIONAL, AWAITS_REKEY, CLOSED };
    struct Row {
        const char* name;
        SendspinPairMethod method;
        std::function<void(FakeConnection*)> before;
        std::string body;
        Events events;  // after `before`
        std::optional<SendspinPairAbortReason> reason;
        After after;
    };
    const auto abort_json = [](const std::string& payload) {
        return R"({"type":"pair/abort","payload":)" + payload + "}";
    };
    const std::string cancelled = abort_json(R"({"reason":"user_cancelled"})");
    const std::string unknown = abort_json(R"({"reason":"server_restarting"})");
    const std::string no_reason = abort_json("{}");
    const auto enter = [this](FakeConnection* conn) { this->enter_pairing(conn); };
    const auto time_out = [this](FakeConnection* conn) {
        this->enter_pairing(conn);
        conn->pairing_session().attempt_deadline_us = platform_time_us() - 1;
        this->pump();
        ASSERT_EQ(last_pair_abort_reason(conn->sent_text_), "attempt_timeout");
    };
    const auto finish = [this](FakeConnection* conn) {
        this->enter_pairing(conn);
        this->deliver_pair_finalize_ack(conn);
        ASSERT_TRUE(this->listener_.fired(PairingEventKind::SUCCEEDED));
    };
    const auto nothing = [](FakeConnection*) {};
    constexpr auto PSK = SendspinPairMethod::PAIRING_PSK;
    constexpr auto CODE = SendspinPairMethod::DYNAMIC_PAIRING_CODE;
    using Kind = PairingEventKind;
    const Row rows[] = {
        {"Control: a finalize the attempt awaits", PSK, enter, PAIR_FINALIZE_JSON,
         {Kind::SUCCEEDED}, std::nullopt, After::AWAITS_REKEY},
        {"a finalize with no attempt", PSK, nothing, PAIR_FINALIZE_JSON, {}, std::nullopt,
         After::OPERATIONAL},
        {"a finalize crossing the client's abort", PSK, time_out, PAIR_FINALIZE_JSON, {},
         std::nullopt, After::OPERATIONAL},
        {"a finalize while waiting for the gesture", CODE, enter, PAIR_FINALIZE_JSON,
         {Kind::FAILED, Kind::CLOSE_WINDOW}, SendspinPairAbortReason::UNKNOWN, After::CLOSED},
        {"a second finalize", PSK, finish, PAIR_FINALIZE_JSON, {}, std::nullopt,
         After::AWAITS_REKEY},
        {"Control: an abort during the attempt", PSK, enter, cancelled, {Kind::FAILED},
         SendspinPairAbortReason::USER_CANCELLED, After::OPERATIONAL},
        {"an abort after the finalize", PSK, finish, cancelled, {}, std::nullopt,
         After::AWAITS_REKEY},
        {"an abort for an unrecognized reason", PSK, enter, unknown, {Kind::FAILED},
         SendspinPairAbortReason::UNKNOWN, After::OPERATIONAL},
        {"an abort with no reason", PSK, enter, no_reason, {Kind::FAILED},
         SendspinPairAbortReason::UNKNOWN, After::CLOSED},
        {"a malformed code message during a pairing_psk attempt", PSK, enter,
         R"({"type":"server/pair-auth","payload":{}})", {Kind::FAILED},
         SendspinPairAbortReason::UNKNOWN, After::CLOSED},
        {"an abort with no reason and no attempt", PSK, nothing, no_reason, {}, std::nullopt,
         After::OPERATIONAL},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->build_client();
        FakeConnection* conn = this->inject_current_connection("server-a", row.method);
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        ASSERT_NO_FATAL_FAILURE(row.before(conn));
        this->pump();
        this->listener_.events_.clear();

        this->receive(conn, row.body);
        this->pump();

        Events events;
        for (const auto& event : this->listener_.events_) {
            events.push_back(event.kind);
        }
        EXPECT_EQ(events, row.events);
        EXPECT_EQ(this->listener_.last_failed_reason(), row.reason);
        EXPECT_EQ(conn->close_transport_now_count_ > 0, row.after == After::CLOSED);
        if (row.after != After::CLOSED) {
            EXPECT_EQ(this->current_connection(), conn);
            EXPECT_EQ(conn->is_operational(), row.after == After::OPERATIONAL);
        }
    }
}

// ============================================================================
// Re-proving watchdog (the admitted connection non-operational after a re-handshake or a
// pair-finalize ack; see REPROVE_TIMEOUT_US in connection_manager.h)
// ============================================================================

// SendspinConnection::note_pairing_finalize_ack() resets first_activate_received_ (so
// is_operational() goes false) and re-arms provisional_time_us_, anticipating the server's
// follow-up in-band re-handshake. If the server goes silent instead, the re-prove watchdog
// (ConnectionManager::scan_admitted()) must eventually drop the connection rather than leave it
// wedged non-operational forever. The nursery reaper cannot cover this: the connection is
// admitted, never a nursery member.
// Forces the deadline into the past instead of sleeping REPROVE_TIMEOUT_US (30 s) in a unit test,
// matching the attempt_deadline_us pattern (e.g. DynamicCodeAttemptTimeout above).
TEST_F(PairingStateMachineTest, ReproveWatchdogDropsConnectionAfterFinalizeAckGoesSilent) {
    FakeConnection* conn =
        this->inject_current_connection("server-reprove-silent", SendspinPairMethod::DYNAMIC_PAIRING_CODE);

    // Simulate: the server acked client/pair-finalize (ConnectionManager::handle_pair_finalize()
    // calls this) and is expected to rekey via an in-band re-handshake.
    conn->note_pairing_finalize_ack();
    ASSERT_FALSE(conn->is_operational());
    ASSERT_NE(conn->get_provisional_time_us(), 0);

    // The server then goes silent forever instead of re-handshaking.
    conn->set_provisional_time_us(platform_time_us() - REPROVE_TIMEOUT_US - 1);
    this->pump();

    EXPECT_EQ(this->current_connection(), nullptr)
        << "a connection that never re-proves itself after a pair-finalize ack must eventually "
           "be dropped instead of left wedged non-operational forever";
}

// Companion to the test above, proving the watchdog does NOT over-reap: a connection that is
// operational (is_operational() == true, as a promoted admitted connection always is
// outside the two re-proving windows; see promote_or_arbitrate_nursery_entry()) and legitimately
// mid-pairing, awaiting a human to press a physical gesture with no fixed deadline of its
// own, must survive even though its provisional_time_us_ is stale by far more than
// REPROVE_TIMEOUT_US.
TEST_F(PairingStateMachineTest, ReproveWatchdogDoesNotDropConnectionAwaitingOperatorGesture) {
    this->configure_static_pairing_code("13572468");
    FakeConnection* conn =
        this->inject_current_connection("server-reprove-gesture-wait", SendspinPairMethod::STATIC_PAIRING_CODE);

    // inject_current_connection() does not run a real hello handshake (see the comment on
    // LeftoverActivateDiscardsPendingRecordAndPairingSession above), so is_handshake_complete(),
    // and therefore is_operational(), would otherwise stay false regardless of pairing state.
    // Set it explicitly so this test exercises the same !is_operational() gate a real connection
    // would, and so a false pass (the watchdog skipping this connection only because
    // is_operational() can never be true in this harness) cannot hide a real over-reap bug.
    conn->set_client_hello_sent(true);
    conn->set_server_hello_received(true);
    ASSERT_TRUE(conn->is_operational());

    // The static pairing code is always gesture-gated (pairing.md "Pairing Window"), so with
    // no window open this
    // attempt waits for a human to press a button. AWAIT_PAIRING_WINDOW leaves attempt_deadline_us
    // at 0 (see handle_enter_pairing): the wait has no fixed deadline of its own.
    this->enter_pairing(conn);
    this->pump();
    ASSERT_EQ(conn->pairing_session().step, SendspinConnection::PairingStep::AWAIT_PAIRING_WINDOW);
    ASSERT_TRUE(conn->is_operational())
        << "entering pairing must not itself clear first_activate_received_";

    // A long time passes, far beyond REPROVE_TIMEOUT_US, while the human has not yet acted.
    conn->set_provisional_time_us(platform_time_us() - REPROVE_TIMEOUT_US - 1);
    this->pump();

    EXPECT_EQ(this->current_connection(), conn)
        << "a connection legitimately awaiting a human pairing gesture must not be reaped by the "
           "re-proving watchdog";
    EXPECT_TRUE(conn->is_operational());
    EXPECT_FALSE(this->listener_.fired(PairingEventKind::FAILED));
}

// The admitted flag must be cleared when the admitted connection is dropped.
//
// SendspinConnection::is_admitted() is what the transport routes on and what the protocol
// task's dispatch gate reads to decide whether a connection may drive the roles.
// drop_connection() empties the slot (ConnectionManager::vacate_admitted()), which must clear
// the flag: the dropped connection can outlive the call (the fixture and, on ESP, the httpd
// session keep it), so a missed clear leaves an object that still claims admission.
//
// Asserted on the flag directly rather than end to end: detach_inbound(), called a few
// lines earlier in the same function, independently blocks dispatch from a dropped connection, so
// an end-to-end test cannot tell a cleared flag from a stale one.
TEST_F(PairingStateMachineTest, DropClearsTheAdmittedFlag) {
    FakeConnection* conn = this->inject_current_connection("server-drop-admitted",
                                                           SendspinPairMethod::PAIRING_PSK);
    ASSERT_TRUE(conn->is_admitted());

    this->drop_connection(conn, SendspinGoodbyeReason::SHUTDOWN);

    EXPECT_EQ(this->current_connection(), nullptr) << "the slot must be empty after the drop";
    EXPECT_FALSE(conn->is_admitted())
        << "a dropped connection must not keep claiming the admitted slot";
}

// ============================================================================
// Arbitration against a finalized-but-not-yet-re-proven incumbent
// ============================================================================

// Companion to test_admission.cpp's pure-function tests: those pin what
// should_admit_connection() does with a given admitted_pairing_in_flight, while this pins that
// should_switch_to_new_server() WIRES it correctly: passing the incumbent's real activities and
// signalling the finished pairing through the flag, rather than substituting an empty activity
// set (which would silently drop the incumbent to rank 0 and let rule 5's last_playback tiebreak
// evict a connection that had just finished pairing).
TEST_F(PairingStateMachineTest, FinalizedPairingIsNotEvictedByRankZeroLastPlaybackPeer) {
    FakeConnection* current =
        this->inject_current_connection("paired-server", SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    // The server has acked pair-finalize: pairing is complete, but no post-rekey activate has
    // landed, so get_activities() still reports [PAIRING].
    current->note_pairing_finalize_ack();
    ASSERT_EQ(current->get_activities(), ActivitySet{SendspinActivity::PAIRING});

    // A rank-0 peer (no activities) whose server_id is the last playback server: exactly the
    // inputs admission rule 5 keys on.
    auto newcomer = std::make_shared<FakeConnection>();
    newcomer->set_noise_handshake_result(id_text("old-playback-server"), PskCategory::SENTINEL,
                                         /*psk_id=*/IdText{});
    newcomer->apply_server_activate({}, std::nullopt, std::nullopt, std::nullopt);

    EXPECT_FALSE(this->would_switch_to(current, newcomer.get(), "old-playback-server"))
        << "a rank-0 peer must not displace a just-paired rank-1 connection; suppressing the "
           "in-flight-pairing shield must not also drop the incumbent's rank";

    // The shield really is suppressed though: a rank-2 playback peer wins.
    auto playback = std::make_shared<FakeConnection>();
    playback->set_noise_handshake_result(id_text("playback-server"), PskCategory::SENTINEL,
                                         /*psk_id=*/IdText{});
    playback->apply_server_activate({SendspinActivity::PLAYBACK}, std::nullopt, std::nullopt,
                                    std::nullopt);
    EXPECT_TRUE(this->would_switch_to(current, playback.get(), "old-playback-server"))
        << "a finalized pairing must stop blocking a higher-ranked incoming connection";
}

// connection.md "Multiple servers (server-initiated)" shields a pairing attempt in progress, which
// pairing.md "Entering and leaving pairing" runs from client/pair-init to success or pair/abort. A
// playback newcomer outranks a pairing-only incumbent, so the shield alone decides each row.
TEST_F(PairingStateMachineTest, OnlyAStartedAttemptShieldsItsConnectionFromDisplacement) {
    struct Row {
        const char* name;
        SendspinPairMethod method;
        std::function<void(FakeConnection*)> after_enter;
        bool displaced;
        std::optional<std::string> pair_abort;           // last one the incumbent was sent
        std::optional<SendspinPairAbortReason> failure;  // the one on_pairing_aborted, if any
        int prompts_dismissed;
    };
    const auto nothing = [](FakeConnection*) {};
    const Row rows[] = {
        {"waiting for the gesture", SendspinPairMethod::DYNAMIC_PAIRING_CODE, nothing, true,
         "concurrent_attempt", SendspinPairAbortReason::CONCURRENT_ATTEMPT, 1},
        {"aborted, still declaring pairing", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         [this](FakeConnection*) {
             this->client_->cancel_pairing_window();
             this->pump();
         },
         true, "user_cancelled", SendspinPairAbortReason::USER_CANCELLED, 1},
        // connection.md "Re-handshake" bars a pair/abort until the next server/activate; the
        // goodbye goes out as on any drop, and the listener hears the attempt end.
        {"waiting, then re-handshaking", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         [this](FakeConnection* conn) { this->leave_as_after_rehandshake(conn); }, true,
         std::nullopt, SendspinPairAbortReason::CONCURRENT_ATTEMPT, 1},
        {"waiting, then re-handshaking and cancelled", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         [this](FakeConnection* conn) {
             this->leave_as_after_rehandshake(conn);
             this->client_->cancel_pairing_window();
             this->pump();
         },
         true, std::nullopt, SendspinPairAbortReason::USER_CANCELLED, 1},
        // Its pairing succeeded, so the listener must not hear it aborted.
        {"finalized, awaiting the re-handshake", SendspinPairMethod::PAIRING_PSK,
         [this](FakeConnection* conn) { this->deliver_pair_finalize_ack(conn); }, true,
         std::nullopt, std::nullopt, 0},
        {"Control: started by the gesture", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         [this](FakeConnection*) { this->make_gesture(); }, false, std::nullopt, std::nullopt, 0},
        {"Control: started, then re-handshaking", SendspinPairMethod::DYNAMIC_PAIRING_CODE,
         [this](FakeConnection* conn) {
             this->make_gesture();
             this->leave_as_after_rehandshake(conn);
         },
         false, std::nullopt, std::nullopt, 0},
        {"Control: started without a gesture", SendspinPairMethod::PAIRING_PSK, nothing, false,
         std::nullopt, std::nullopt, 0},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->build_client();
        this->listener_.events_.clear();
        FakeConnection* incumbent = this->inject_current_connection("server-pairing", row.method);
        this->enter_pairing(incumbent);
        this->pump();
        row.after_enter(incumbent);

        const auto newcomer = playback_newcomer("server-playback");
        ASSERT_NO_FATAL_FAILURE(this->arbitrate(newcomer));
        this->client_->loop();

        EXPECT_EQ(this->current_connection(),
                  row.displaced ? static_cast<SendspinConnection*>(newcomer.get()) : incumbent);
        EXPECT_EQ(incumbent->last_disconnect_reason_,
                  row.displaced ? std::optional(SendspinGoodbyeReason::ANOTHER_SERVER)
                                : std::nullopt);
        EXPECT_EQ(newcomer->last_disconnect_reason_,
                  row.displaced ? std::nullopt
                                : std::optional(SendspinGoodbyeReason::CONCURRENT_ATTEMPT));
        // Read as of the goodbye, which closes the transport: a pair/abort after it reaches no one.
        EXPECT_EQ(last_pair_abort_reason(row.displaced ? incumbent->sent_text_before_goodbye_
                                                       : incumbent->sent_text_),
                  row.pair_abort.value_or(""));
        EXPECT_EQ(this->listener_.count(PairingEventKind::FAILED), row.failure.has_value() ? 1 : 0);
        EXPECT_EQ(this->listener_.last_failed_reason(), row.failure);
        EXPECT_EQ(this->listener_.count(PairingEventKind::CLOSE_WINDOW), row.prompts_dismissed);
    }
}

// A teardown wipes the pending notes, and the listener still hears the end of exactly the attempts
// and prompts it heard begin: an attempt it never heard of ends silently with its connection, and
// one it did hear of is not lost to a later teardown in the same main-loop gap. A completed pairing
// is always heard of, since its record is stored. Each row runs with no drain between its steps; the
// events are those of the one drain that follows. SUCCEEDED and FAILED rows name the server, so an
// outcome of the wrong attempt fails. The steps call ConnectionManager's window and shutdown methods
// through SendspinClient::connection_manager_ (private): the client's own calls take effect in a
// tick, and pump() drains with each one.
TEST_F(PairingStateMachineTest, ATeardownKeepsTheEndOfWhatTheListenerSawBegin) {
    using Events = std::vector<std::pair<PairingEventKind, std::string>>;
    struct Row {
        const char* name;
        SendspinPairMethod method;
        bool start_delivered;
        std::function<void(FakeConnection*)> steps;
        Events expected;
    };
    const auto playback_takes_over = [this](FakeConnection*) {
        ASSERT_NO_FATAL_FAILURE(this->arbitrate(playback_newcomer("server-playback")));
    };
    const auto lost = [this](FakeConnection* conn) { this->simulate_connection_lost(conn); };
    // The fixture's protocol task is stopped, so the shutdown pass of its final tick
    // (ConnectionManager::shutdown()) runs here, ahead of stop().
    const auto stopped = [this](FakeConnection*) {
        this->client_->connection_manager_->shutdown();
        this->client_->stop();
    };
    const Events aborted = {{PairingEventKind::FAILED, "server-a"},
                            {PairingEventKind::CLOSE_WINDOW, ""}};
    const Row rows[] = {
        {"unseen, displaced", SendspinPairMethod::DYNAMIC_PAIRING_CODE, false, playback_takes_over,
         {}},
        {"unseen, lost", SendspinPairMethod::DYNAMIC_PAIRING_CODE, false, lost, {}},
        {"seen, displaced by an unseen pairing that is displaced too",
         SendspinPairMethod::DYNAMIC_PAIRING_CODE, true,
         [&](FakeConnection* conn) {
             const auto second = pairing_newcomer("server-b");
             ASSERT_NO_FATAL_FAILURE(this->arbitrate(second));
             ASSERT_EQ(this->current_connection(), second.get());
             playback_takes_over(conn);
         },
         aborted},
        {"unseen, paired and lost, then an unseen second peer lost", SendspinPairMethod::PAIRING_PSK,
         false,
         [&](FakeConnection* conn) {
             this->receive(conn, PAIR_FINALIZE_JSON);
             lost(conn);
             const auto second = pairing_newcomer("server-b");
             ASSERT_NO_FATAL_FAILURE(this->arbitrate(second));
             ASSERT_EQ(this->current_connection(), second.get());
             lost(second.get());
         },
         {{PairingEventKind::STARTED, "server-a"}, {PairingEventKind::SUCCEEDED, "server-a"}}},
        {"unseen, held by a gesture, paired, then lost", SendspinPairMethod::PAIRING_PSK, false,
         [&](FakeConnection* conn) {
             this->client_->connection_manager_->open_pairing_window();
             this->receive(conn, PAIR_FINALIZE_JSON);
             lost(conn);
         },
         {{PairingEventKind::HOLD_OUTPUT, ""},
          {PairingEventKind::STARTED, "server-a"},
          {PairingEventKind::SUCCEEDED, "server-a"}}},
        {"seen, cancelled, then lost", SendspinPairMethod::DYNAMIC_PAIRING_CODE, true,
         [&](FakeConnection* conn) {
             this->client_->connection_manager_->cancel_pairing_window();
             lost(conn);
         },
         aborted},
        {"seen, paired, then lost", SendspinPairMethod::PAIRING_PSK, true,
         [&](FakeConnection* conn) {
             this->receive(conn, PAIR_FINALIZE_JSON);
             lost(conn);
         },
         {{PairingEventKind::SUCCEEDED, "server-a"}}},
        {"unseen, paired, then lost", SendspinPairMethod::PAIRING_PSK, false,
         [&](FakeConnection* conn) {
             this->receive(conn, PAIR_FINALIZE_JSON);
             lost(conn);
         },
         {{PairingEventKind::STARTED, "server-a"}, {PairingEventKind::SUCCEEDED, "server-a"}}},
        {"unseen, stopped", SendspinPairMethod::DYNAMIC_PAIRING_CODE, false, stopped, {}},
        {"seen, stopped", SendspinPairMethod::DYNAMIC_PAIRING_CODE, true, stopped,
         {{PairingEventKind::CLOSE_WINDOW, ""}}},
        {"Control: seen, displaced", SendspinPairMethod::DYNAMIC_PAIRING_CODE, true,
         playback_takes_over, aborted},
        {"Control: unseen, not torn down", SendspinPairMethod::DYNAMIC_PAIRING_CODE, false,
         [](FakeConnection*) {},
         {{PairingEventKind::STARTED, "server-a"}, {PairingEventKind::OPEN_WINDOW, ""}}},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        this->build_client();
        FakeConnection* conn = this->inject_current_connection("server-a", row.method);
        this->enter_pairing(conn);
        if (row.start_delivered) {
            this->client_->loop();
        }
        this->listener_.events_.clear();

        ASSERT_NO_FATAL_FAILURE(row.steps(conn));
        this->client_->loop();

        Events actual;
        for (const PairingEvent& event : this->listener_.events_) {
            actual.emplace_back(event.kind, event.server_id);
        }
        EXPECT_EQ(actual, row.expected);
    }
}

// ============================================================================
// note_last_played_server() same-value dedup guard
// ============================================================================

// A single-server deployment repeats the same server_id on every playback activate, so the
// guard must skip the write (not just rely on the storage backend to dedup) once the id already
// matches ConnectionManager's last-played state; a genuine handoff to a different server_id must
// still go through. The provider's write count is the whole observable: what the guard is
// protecting is the flash the consumer's provider would spend.
TEST_F(PairingStateMachineTest, NoteLastPlayedServerSkipsDuplicateWrite) {
    const std::string server_a = test_peer_id("server-a");
    const std::string server_b = test_peer_id("server-b");
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 0);

    this->note_and_flush_last_played_server(server_a);
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 1);

    // Same server_id again (also covers the post-reboot case, where load_last_played_server()
    // already seeded this value via the same setter): no second write.
    this->note_and_flush_last_played_server(server_a);
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 1);

    // A different server_id must still go through, and must become the value later calls are
    // deduped against.
    this->note_and_flush_last_played_server(server_b);
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 2);
    this->note_and_flush_last_played_server(server_b);
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 2);

    // An empty server_id is not a handoff to anything: it must neither be written nor become the
    // state a later real handoff is deduped against.
    this->note_and_flush_last_played_server("");
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 2);
    this->note_and_flush_last_played_server(server_b);
    EXPECT_EQ(this->persistence_provider_.save_attempts(persistence_keys::LAST_PLAYED), 2)
        << "an empty id must not have displaced the deduped value";
}

// ============================================================================
// client/hello locations hint
// ============================================================================

// The configured hints describe where the shipped secrets were published, and ride every
// client/hello (pairing.md "client/hello pair-method descriptor").
TEST_F(PairingStateMachineTest, HelloAdvertisesConfiguredLocationsForShippedSecrets) {
    this->init_client(/*pairing_code_emission_supported=*/false,
                      /*pairing_psk_locations=*/{"device"},
                      /*static_pairing_code_locations=*/{"leaflet", "operator"});
    this->configure_static_pairing_code("13572468");

    EXPECT_EQ(this->hello_locations("pairing_psk"), (std::vector<std::string>{"device"}));
    EXPECT_EQ(this->hello_locations("static_pairing_code"),
              (std::vector<std::string>{"leaflet", "operator"}));
}

// With nothing configured the hint is omitted rather than guessed at: only the application knows
// where its secrets were published.
TEST_F(PairingStateMachineTest, HelloOmitsLocationsWhenNoneAreConfigured) {
    this->configure_static_pairing_code("13572468");

    EXPECT_FALSE(this->hello_locations("pairing_psk").has_value());
    EXPECT_FALSE(this->hello_locations("static_pairing_code").has_value());
}
