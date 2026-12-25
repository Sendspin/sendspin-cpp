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

// Noise transport KATs: in-process loopback tests exercising:
//   - NoiseHandshake state machine (Sendspin client = Noise responder)
//   - NoiseSession (deferred PSK binding: msg1 read before the PSK is known)
//   - SendspinConnection transport helpers (encrypt/fragment/dispatch)
//
// The "server" side uses raw noise-c as the Noise initiator.
// The client proposes only Noise_KKpsk2_25519_ChaChaPoly_SHA256 (see NOISE_SUITE_CHACHAPOLY
// in crypto/constants.h), so that is the only suite exercised here.

#include "connection.h"
#include "connection_manager.h"
#ifdef SENDSPIN_ENABLE_CONTROLLER
#include "controller_role_impl.h"  // The supported commands a send_command() is checked against
#endif
#include "crypto/constants.h"
#include "inbound_ring.h"
#include "inbound_test_helpers.h"
#include "lifecycle_test_fixtures.h"
#include "log_capture.h"
#include "loopback_connection.h"
#include "crypto/keys.h"
#include "noise_handshake.h"
#include "noise_session.h"
#include "noise_test_helpers.h"
#include "outbound_ring.h"
#include "outbound_test_helpers.h"
#include "platform/base64.h"
#include "platform/crypto.h"
#include "platform/time.h"
#include "platform/types.h"
#include "protocol_task.h"
#include "record_store.h"
#include "record_test_helpers.h"
#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/types.h"
#include "time_burst.h"
#include "test_util.h"

#include <gtest/gtest.h>

// noise-c is a C library
extern "C" {
#include <noise/protocol/buffer.h>
#include <noise/protocol/cipherstate.h>
#include <noise/protocol/constants.h>
#include <noise/protocol/dhstate.h>
#include <noise/protocol/handshakestate.h>
}

#include <ArduinoJson.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

// Private access. Several tests reach a connection's noise_transport_ to make a transport send
// directly (encrypt_in_place() among its calls), which no protocol-task step does on demand, and
// to read what only the transport holds: send_buf_ (the bytes it staged, and their wipe),
// is_send_desynced() and reasm_buf_, whose capacity is the only observable of the reassembly
// growth policy and cap. NoiseSession's send_cipher_ is reached to exhaust the send nonce.

namespace {

/// A parsed copy of `json`, for send_json().
JsonDocument json_doc(const std::string& json) {
    JsonDocument doc;
    deserializeJson(doc, json);
    return doc;
}

/// A document send_json() serializes to exactly `len` (at least 2) bytes: a JSON string of 'A's.
JsonDocument json_doc_of_length(size_t len) {
    JsonDocument doc;
    doc.set(std::string(len - 2, 'A'));
    return doc;
}

/// An allocator that refuses every request, so a document built on it overflows, as one does when
/// the arena's heap fallback fails.
struct RefusingAllocator : ArduinoJson::Allocator {
    void* allocate(size_t /*size*/) override { return nullptr; }
    void deallocate(void* /*ptr*/) override {}
    void* reallocate(void* /*ptr*/, size_t /*new_size*/) override { return nullptr; }
};

/// Pads `json` to exactly `size` bytes with an unrecognized field, which messaging.md "Forward
/// compatibility" has the client ignore, inserted before the closing brace that sits
/// `brace_from_end` bytes from the end.
void pad_with_unknown_field(std::string& json, size_t size, size_t brace_from_end) {
    const size_t field_overhead = std::string_view(R"(,"pad":"")").size();
    ASSERT_LT(json.size() + field_overhead, size);
    const size_t xs = size - json.size() - field_overhead;
    json.insert(json.size() - brace_from_end, R"(,"pad":")" + std::string(xs, 'x') + "\"");
    ASSERT_EQ(json.size(), size);
}

}  // namespace

// ============================================================================
// Suite-parameterized full handshake tests
// ============================================================================

TEST(NoiseHandshakeLoopback, KKpsk2ChaChaPoly_FullHandshake) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value()) << "ChaChaPoly loopback handshake failed";
    // The split() outcome has no public observable; the transport ciphers it installs
    // (NoiseSession's private send_cipher_ and recv_cipher_) are the state production code goes
    // on to use.
    EXPECT_NE(r->responder_session->send_cipher_, nullptr);
    EXPECT_NE(r->responder_session->recv_cipher_, nullptr);
    EXPECT_NE(r->initiator.send_cs, nullptr);
    EXPECT_NE(r->initiator.recv_cs, nullptr);
}

// ============================================================================
// Fragment and reassemble (TestConnection dispatch loop)
// ============================================================================

// raw_decrypt() (from noise_test_helpers.h) decrypts one frame using the initiator recv cipher.

TEST(NoiseTransport, SendJson_SmallJson_ChaChaPoly) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());

    // Install session into TestConnection
    TestConnection conn;
    conn.set_noise_session(std::move(r->responder_session));

    std::string json = "{\"type\":\"test\",\"value\":123}";
    EXPECT_EQ(conn.send_json(json_doc(json)), SsErr::OK);

    ASSERT_EQ(conn.sent_binary_.size(), 1u);
    const auto& ct = conn.sent_binary_[0];

    // Decrypt with initiator recv cipher
    auto pt = raw_decrypt(r->initiator.recv_cs, ct);
    ASSERT_FALSE(pt.empty());
    ASSERT_GE(pt.size(), 1u);
    EXPECT_EQ(pt[0], 0x00u);  // MSG_TYPE_JSON_BODY
    std::string recovered(reinterpret_cast<char*>(pt.data() + 1), pt.size() - 1);
    EXPECT_EQ(recovered, json);
}

// send_json routes plaintext before a transport session exists and encrypted afterwards, on
// NoiseTransport::is_active(). The two frames below are the whole contract: the handshake leg
// goes out in the clear, everything after it is a sealed frame.
TEST(NoiseTransport, SendJson_RoutesRawBeforeSessionEncryptedAfter) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());

    TestConnection conn;

    // Before a session: send_json must send a raw TEXT frame.
    const std::string pre = "{\"type\":\"client/init\"}";
    EXPECT_EQ(conn.send_json(json_doc(pre)), SsErr::OK);
    ASSERT_EQ(conn.sent_text_.size(), 1u);
    EXPECT_EQ(conn.sent_text_[0], pre);
    EXPECT_TRUE(conn.sent_binary_.empty());

    // After installing a session: send_json must encrypt (binary frame), no new TEXT frame.
    conn.set_noise_session(std::move(r->responder_session));
    const std::string post = "{\"type\":\"client/state\",\"value\":7}";
    EXPECT_EQ(conn.send_json(json_doc(post)), SsErr::OK);
    EXPECT_EQ(conn.sent_text_.size(), 1u);  // unchanged
    ASSERT_EQ(conn.sent_binary_.size(), 1u);

    // The encrypted frame decrypts to the JSON body via the initiator's recv cipher.
    auto pt = raw_decrypt(r->initiator.recv_cs, conn.sent_binary_[0]);
    ASSERT_GE(pt.size(), 1u);
    EXPECT_EQ(pt[0], 0x00u);  // MSG_TYPE_JSON_BODY
    std::string recovered(reinterpret_cast<char*>(pt.data() + 1), pt.size() - 1);
    EXPECT_EQ(recovered, post);
}

TEST(NoiseTransport, ReceiveEncryptedBinary_JsonDispatch) {
    // Verify that a binary WS frame encrypted by the initiator is
    // correctly decrypted and dispatched as JSON.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());

    TestConnection conn;
    // The ciphertext is sealed with the initiator's send cipher, as the server would seal it.

    // Build a JSON frame: [0x00 | utf8(json)]
    std::string json = "{\"type\":\"server/play\"}";
    std::vector<uint8_t> plaintext;
    plaintext.push_back(0x00);
    plaintext.insert(plaintext.end(), json.begin(), json.end());

    // Encrypt with initiator send_cs -> this is what the server sends to us
    std::vector<uint8_t> ct(plaintext.size() + 16);
    std::copy(plaintext.begin(), plaintext.end(), ct.begin());
    NoiseBuffer buf;
    noise_buffer_set_inout(buf, ct.data(), plaintext.size(), ct.size());
    ASSERT_EQ(noise_cipherstate_encrypt(r->initiator.send_cs, &buf), NOISE_ERROR_NONE);
    ct.resize(buf.size);

    // Install responder session into the connection
    conn.set_noise_session(std::move(r->responder_session));

    // Wire up a JSON dispatch callback
    std::string dispatched_json;
    conn.on_json = [&dispatched_json](const char* data, size_t len) {
        dispatched_json = std::string(data, len);
    };

    // Inject the ciphertext as if received from the wire
    conn.inject_binary_payload(ct.data(), ct.size());

    EXPECT_EQ(dispatched_json, json);
}

// ============================================================================
// Error cases: driver abort on bad inputs
// ============================================================================

TEST(NoiseHandshakeDriver, CounterpartyMismatchAborts) {
    Identity client_id = Identity::generate().value();
    Identity server_id = Identity::generate().value();
    Identity other_server = Identity::generate().value();  // A different server

    std::array<uint8_t, NOISE_PSK_SIZE> psk{};
    platform_random_bytes(psk.data(), psk.size());
    std::string psk_id_val = psk_id_for(psk);

    RecordStore rs(nullptr);
    SendspinPairingRecord rec;
    rec.psk_id = psk_id_val;
    rec.psk = psk;
    rec.server_id = other_server.peer_id();  // bound to other_server
    rs.store_record_superseding(PairingRecord(rec), {});

    TestArena arena;
    NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
    std::optional<NoiseHandshakeResult> completed;

    std::string client_init(nh.build_client_init());
    std::string server_init_text = make_server_init(server_id.peer_id());
    std::string prologue_str = client_init + server_init_text;
    const uint8_t* prologue = reinterpret_cast<const uint8_t*>(prologue_str.data());
    size_t prologue_len = prologue_str.size();

    // server/init: NEED_MORE
    auto r1 =
        nh.on_text_frame(server_init_text, [](const JsonDocument&) { return true; }, completed);
    EXPECT_EQ(r1, HandshakeFrameResult::NEED_MORE);

    // The initiator uses the stored PSK, so only the counterparty binding differs.
    NoiseHandshakeState* init_hs_raw =
        build_initiator(std::string(NOISE_SUITE_CHACHAPOLY), server_id.private_bytes.data(),
                           server_id.public_bytes.data(), client_id.public_bytes.data(), psk.data(),
                           prologue, prologue_len);
    ASSERT_NE(init_hs_raw, nullptr);
    HsGuard guard(init_hs_raw);

    std::string msg1_text = build_msg1_envelope(init_hs_raw, psk_id_val);
    ASSERT_FALSE(msg1_text.empty());

    auto r2 = nh.on_text_frame(msg1_text, [](const JsonDocument&) { return true; }, completed);
    EXPECT_EQ(r2, HandshakeFrameResult::ABORT);
}

// ============================================================================
// psk_category in the Noise message 1 payload
// ============================================================================

/// What the driver made of one Noise message 1.
struct Msg1Outcome {
    HandshakeFrameResult result{HandshakeFrameResult::ABORT};
    /// Category of the PSK the driver bound, when the handshake completed.
    std::optional<PskCategory> category;
    /// Whether the peer that sent message 1 could read the message 2 that came back.
    bool peer_read_msg2{false};
};

// Drives the handshake driver to Noise message 1 against a store holding one long-term record,
// with the message 1 payload the caller supplies, and reports what the driver made of it. The
// initiator always uses the record's PSK, so message 1 authenticates and the payload is the only
// variable.
Msg1Outcome run_msg1_with_payload(
    const std::function<std::string(const std::string& psk_id)>& make_payload,
    bool store_record = true) {
    Identity client_id = Identity::generate().value();
    Identity server_id = Identity::generate().value();

    std::array<uint8_t, NOISE_PSK_SIZE> psk{};
    platform_random_bytes(psk.data(), psk.size());
    const std::string psk_id = psk_id_for(psk);

    RecordStore rs(nullptr);
    if (store_record) {
        SendspinPairingRecord rec;
        rec.psk_id = psk_id;
        rec.psk = psk;
        rec.server_id = server_id.peer_id();
        rs.store_record_superseding(PairingRecord(rec), {});
    }

    TestArena arena;
    NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
    std::optional<NoiseHandshakeResult> completed;
    const std::string client_init(nh.build_client_init());
    const std::string server_init_text = make_server_init(server_id.peer_id());
    const std::string prologue_str = client_init + server_init_text;

    EXPECT_EQ(
        nh.on_text_frame(server_init_text, [](const JsonDocument&) { return true; }, completed),
        HandshakeFrameResult::NEED_MORE);

    NoiseHandshakeState* init_hs_raw = build_initiator(
        std::string(NOISE_SUITE_CHACHAPOLY), server_id.private_bytes.data(),
        server_id.public_bytes.data(), client_id.public_bytes.data(), psk.data(),
        reinterpret_cast<const uint8_t*>(prologue_str.data()), prologue_str.size());
    EXPECT_NE(init_hs_raw, nullptr);
    if (init_hs_raw == nullptr) {
        return {};
    }
    HsGuard guard(init_hs_raw);

    const std::string msg1_text =
        build_msg1_envelope_with_payload(init_hs_raw, make_payload(psk_id));
    EXPECT_FALSE(msg1_text.empty());

    Msg1Outcome outcome;
    std::string captured_msg2;
    outcome.result = nh.on_text_frame(
        msg1_text,
        [&captured_msg2](const JsonDocument& msg) {
            captured_msg2 = to_text(msg);
            return true;
        },
        completed);
    if (outcome.result != HandshakeFrameResult::COMPLETE) {
        return outcome;
    }

    EXPECT_TRUE(completed.has_value());
    if (completed.has_value()) {
        outcome.category = completed->psk_category;
    }

    // The peer holds the PSK it referenced, so it can only read message 2 if the client bound the
    // same one. A read failure here is the credential-mismatch signal the Sentinel fallback exists
    // to produce.
    auto msg2_bytes = extract_noise_bytes(captured_msg2);
    EXPECT_TRUE(msg2_bytes.has_value());
    if (msg2_bytes.has_value()) {
        std::vector<uint8_t> payload_buf(4096);
        NoiseBuffer msg2_in;
        noise_buffer_set_input(msg2_in, msg2_bytes->data(), msg2_bytes->size());
        NoiseBuffer payload_out;
        noise_buffer_set_output(payload_out, payload_buf.data(), payload_buf.size());
        outcome.peer_read_msg2 =
            noise_handshakestate_read_message(init_hs_raw, &msg2_in, &payload_out) ==
            NOISE_ERROR_NONE;
    }
    return outcome;
}

// connection.md "Pre-Shared Key": the psk_id is compared only against the candidates of the
// declared category, so a psk_id the client holds as a long-term record is a lookup miss when the
// server declares it as its pairing PSK. Being a miss, it takes the Sentinel Fallback rather than
// resolving to the record: without the scoping the connection would come up on the long-term PSK
// and inherit the trust that category carries.
TEST(NoiseHandshakeDriver, PskCategoryMismatchFallsBackToTheSentinelPsk) {
    Msg1Outcome outcome = run_msg1_with_payload([](const std::string& psk_id) {
        return R"({"psk_id":")" + psk_id + R"(","psk_category":"pr"})";
    });
    EXPECT_EQ(outcome.result, HandshakeFrameResult::COMPLETE);
    EXPECT_EQ(outcome.category, PskCategory::SENTINEL);
    EXPECT_FALSE(outcome.peer_read_msg2)
        << "the peer must see the credential mismatch, not a session on its own PSK";
}

// connection.md "Sentinel Fallback": on a lookup miss in the initial handshake the client
// completes message 2 with the Sentinel PSK instead of failing, whichever category the server
// declared. The connection then proceeds as an ordinary unpaired one, and the server learns its
// credential no longer matches (pairing.md "Pairing Records").
TEST(NoiseHandshakeDriver, UnknownPskIdFallsBackToTheSentinelPsk) {
    for (const char* category : {"lt", "pr", "sn"}) {
        Msg1Outcome outcome = run_msg1_with_payload(
            [category](const std::string& psk_id) {
                return R"({"psk_id":")" + psk_id + R"(","psk_category":")" + category + R"("})";
            },
            /*store_record=*/false);
        EXPECT_EQ(outcome.result, HandshakeFrameResult::COMPLETE) << "category " << category;
        EXPECT_EQ(outcome.category, PskCategory::SENTINEL) << "category " << category;
        EXPECT_FALSE(outcome.peer_read_msg2) << "category " << category;
    }

    // An id longer than any psk_id is the same miss, though the record it extends is stored.
    Msg1Outcome over_long = run_msg1_with_payload([](const std::string& psk_id) {
        return R"({"psk_id":")" + psk_id + R"(x","psk_category":"lt"})";
    });
    EXPECT_EQ(over_long.result, HandshakeFrameResult::COMPLETE);
    EXPECT_EQ(over_long.category, PskCategory::SENTINEL);
    EXPECT_FALSE(over_long.peer_read_msg2);

    // So is the stored id with more after a NUL: the id is read at its full length.
    Msg1Outcome nul_suffixed = run_msg1_with_payload([](const std::string& psk_id) {
        return R"({"psk_id":")" + psk_id + R"(\u0000x","psk_category":"lt"})";
    });
    EXPECT_EQ(nul_suffixed.result, HandshakeFrameResult::COMPLETE);
    EXPECT_EQ(nul_suffixed.category, PskCategory::SENTINEL);
    EXPECT_FALSE(nul_suffixed.peer_read_msg2);

    // So is an id of control characters, which the psk_id debug line and the fallback warning
    // both print escaped.
    StderrCapture capture;
    platform_set_log_level(SS_LOG_DEBUG);
    Msg1Outcome controls = run_msg1_with_payload(
        [](const std::string&) {
            return R"({"psk_id":"\u001b[2Jid\r\n\u009b","psk_category":"lt"})";
        },
        /*store_record=*/false);
    const std::string log = capture.release();
    EXPECT_EQ(controls.category, PskCategory::SENTINEL);
    const std::string escaped = "'\\x1b[2Jid\\x0d\\x0a\\u009b'";
    const size_t first = log.find(escaped);
    ASSERT_NE(first, std::string::npos) << log;
    EXPECT_NE(log.find(escaped, first + 1), std::string::npos)
        << "both the debug line and the warning print the id: " << log;
    EXPECT_EQ(log.find('\x1B'), std::string::npos) << log;
    EXPECT_EQ(log.find("\xC2\x9B"), std::string::npos) << log;
}

// messaging.md "noise/handshake": the payload declares which category the referenced PSK is used
// as. The code is not optional, and a code outside the three defined ones makes the payload
// malformed, which connection.md "Failure Handling" makes a silent failure: ABORT is how the
// driver reports one, and SendspinConnection then closes the socket without sending anything.
// Guessing a category instead would defeat the lookup scoping above.
TEST(NoiseHandshakeDriver, Msg1PayloadPskCategoryIsValidated) {
    struct Row {
        const char* name;
        const char* category_field;  // inserted after psk_id, empty for a payload without one
        HandshakeFrameResult expected;
    };
    const Row rows[] = {
        {"code outside the defined set", R"(,"psk_category":"xx")", HandshakeFrameResult::ABORT},
        {"a defined code with more after a NUL", R"(,"psk_category":"lt\u0000x")",
         HandshakeFrameResult::ABORT},
        {"no psk_category at all", "", HandshakeFrameResult::ABORT},
        // Control: the category the client actually holds the psk_id in resolves to the record,
        // and the peer that sent message 1 can read the message 2 that comes back.
        {"category matching the stored record", R"(,"psk_category":"lt")",
         HandshakeFrameResult::COMPLETE},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const std::string category_field = row.category_field;
        Msg1Outcome outcome = run_msg1_with_payload([&category_field](const std::string& psk_id) {
            return R"({"psk_id":")" + psk_id + R"(")" + category_field + "}";
        });
        EXPECT_EQ(outcome.result, row.expected);
        if (row.expected == HandshakeFrameResult::COMPLETE) {
            EXPECT_EQ(outcome.category, PskCategory::LONG_TERM);
            EXPECT_TRUE(outcome.peer_read_msg2);
        }
    }
}

// messaging.md "server/error": the server sends it in place of server/init when it cannot accept
// our client/init, then closes. The handshake aborts, and the reason it carries is kept as one of
// the reasons the spec defines, any other text (or none) as UNKNOWN, rather than the frame being
// treated as an unparseable server/init.
TEST(NoiseHandshakeDriver, ServerErrorWhileAwaitingServerInitAborts) {
    struct Row {
        const char* frame;
        std::optional<ServerErrorReason> expected;
    };
    const Row rows[] = {
        {R"({"type":"server/error","payload":{"reason":"unsupported_version"}})",
         ServerErrorReason::UNSUPPORTED_VERSION},
        {R"({"type":"server/error","payload":{"reason":"unsupported_suite"}})",
         ServerErrorReason::UNSUPPORTED_SUITE},
        {R"({"type":"server/error","payload":{"reason":"malformed"}})",
         ServerErrorReason::MALFORMED},
        {R"({"type":"server/error","payload":{"reason":"Malformed"}})", ServerErrorReason::UNKNOWN},
        {R"({"type":"server/error","payload":{"reason":"malformed\u0000x"}})",
         ServerErrorReason::UNKNOWN},
        {R"({"type":"server/error","payload":{"reason":7}})", ServerErrorReason::UNKNOWN},
        {R"({"type":"server/error","payload":{}})", ServerErrorReason::UNKNOWN},
        // Control: an abort on a frame that is not a server/error leaves no reason to report, so
        // the connection does not attribute a generic failure to the server.
        {R"({"type":"server/init","payload":{"version":99}})", std::nullopt},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.frame);
        Identity client_id = Identity::generate().value();
        RecordStore rs(nullptr);

        TestArena arena;
        NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
        std::optional<NoiseHandshakeResult> completed;
        nh.build_client_init();

        auto r = nh.on_text_frame(row.frame, [](const JsonDocument&) { return true; }, completed);
        EXPECT_EQ(r, HandshakeFrameResult::ABORT);
        EXPECT_EQ(nh.server_error_reason(), row.expected);
    }
}

// The handshake's frames are unauthenticated, so the text it logs from them, an unexpected type
// or a server/error reason, is cut to PEER_TEXT_LOG_BYTES and escaped. The text opens with an ESC,
// which counts as one of those bytes and prints as \x1b.
TEST(NoiseHandshakeDriver, UnexpectedPeerTextIsLoggedEscapedAndOnlyUpToTheBound) {
    const std::string tail(4 * PEER_TEXT_LOG_BYTES, 'x');
    const std::string text = "\\u001b" + tail;  // as the JSON spells it
    struct Row {
        const char* name;
        std::string frame;
    };
    const Row rows[] = {
        {"an unexpected type", R"({"type":")" + text + R"(","payload":{}})"},
        {"a server/error reason",
         R"({"type":"server/error","payload":{"reason":")" + text + R"("}})"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        Identity client_id = Identity::generate().value();
        RecordStore rs(nullptr);
        TestArena arena;
        NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
        std::optional<NoiseHandshakeResult> completed;
        nh.build_client_init();

        StderrCapture capture;
        EXPECT_EQ(nh.on_text_frame(row.frame, [](const JsonDocument&) { return true; }, completed),
                  HandshakeFrameResult::ABORT);
        const std::string log = capture.release();
        EXPECT_NE(log.find("\\x1b" + tail.substr(0, PEER_TEXT_LOG_BYTES - 1)), std::string::npos)
            << "Control: the text is logged at all: " << log;
        EXPECT_EQ(log.find("\\x1b" + tail.substr(0, PEER_TEXT_LOG_BYTES)), std::string::npos)
            << log;
        EXPECT_EQ(log.find('\x1B'), std::string::npos) << log;
    }
}

// A noise/handshake data field longer than any message 1 the client could read is refused before
// its buffer is allocated, so a pre-admission frame cannot make the client hold a peer-sized decode
// buffer.
TEST(NoiseHandshakeDriver, HandshakeDataLongerThanAMsg1IsRefused) {
    struct Row {
        const char* name;
        size_t bytes;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: longest-msg1", MAX_HANDSHAKE_MSG1_BYTES, true},
        {"one-byte-over", MAX_HANDSHAKE_MSG1_BYTES + 1, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const std::vector<uint8_t> bytes(row.bytes, 0x5A);
        const std::string frame = R"({"type":"noise/handshake","payload":{"data":")" +
                                  b64url_encode(bytes.data(), bytes.size()) + R"("}})";
        JsonDocument doc;
        ASSERT_EQ(deserializeJson(doc, frame), DeserializationError::Ok);
        EXPECT_EQ(read_noise_handshake_data(doc.as<JsonObjectConst>(), "test").has_value(),
                  row.accepted);
    }
}

// A server/error after server/init, while the client is waiting for Noise message 1, is refused
// the same way instead of being read as a handshake message.
TEST(NoiseHandshakeDriver, ServerErrorWhileAwaitingMsg1Aborts) {
    Identity client_id = Identity::generate().value();
    Identity server_id = Identity::generate().value();
    RecordStore rs(nullptr);

    TestArena arena;
    NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
    std::optional<NoiseHandshakeResult> completed;
    nh.build_client_init();
    ASSERT_EQ(nh.on_text_frame(make_server_init(server_id.peer_id()),
                               [](const JsonDocument&) { return true; }, completed),
              HandshakeFrameResult::NEED_MORE);

    auto r = nh.on_text_frame(R"({"type":"server/error","payload":{"reason":"malformed"}})",
                              [](const JsonDocument&) { return true; }, completed);
    EXPECT_EQ(r, HandshakeFrameResult::ABORT);
    EXPECT_EQ(nh.server_error_reason(), ServerErrorReason::MALFORMED);
}

// A server/init is accepted only when its type, its server_id, its version and its length are all
// usable: the server_id names the key and the frame goes into the prologue, so each is checked
// before the handshake reads a Noise byte (connection.md "Handshake").
TEST(NoiseHandshakeDriver, ServerInitIsRefusedUnlessWellFormed) {
    enum class ServerId : uint8_t { REAL, TOO_LONG, NON_CANONICAL, NUL_SUFFIXED };
    struct Row {
        const char* name;
        std::string_view type;
        ServerId server_id;
        const char* version;  // as JSON writes it
        HandshakeFrameResult expected;
        size_t padded_to{0};  // the frame's length after an unknown top-level field, 0 for none
    };
    const Row rows[] = {
        // The prologue keeps at most MAX_SERVER_INIT_BYTES of server/init.
        {"longer than the prologue keeps", "server/init", ServerId::REAL, "1",
         HandshakeFrameResult::ABORT, MAX_SERVER_INIT_BYTES + 1},
        {"Control: exactly as long as the prologue keeps", "server/init", ServerId::REAL, "1",
         HandshakeFrameResult::NEED_MORE, MAX_SERVER_INIT_BYTES},
        // The payload is the control's, so only the type field can produce the abort: a frame
        // whose payload would pass must still be refused for arriving under another type.
        {"another envelope type", "wrong/type", ServerId::REAL, "1", HandshakeFrameResult::ABORT},
        // A field is read at its full length, so a NUL cannot cut it back to an acceptable value.
        {"the right type with more after a NUL", std::string_view("server/init\0x", 13),
         ServerId::REAL, "1", HandshakeFrameResult::ABORT},
        {"the server_id with more after a NUL", "server/init", ServerId::NUL_SUFFIXED, "1",
         HandshakeFrameResult::ABORT},
        // A peer id is PEER_ID_SIZE characters of base64url; anything else cannot name a key.
        {"server_id of the wrong length", "server/init", ServerId::TOO_LONG, "1",
         HandshakeFrameResult::ABORT},
        // The right key under a second spelling: stored as the key, it would come back as a
        // different server_id after a reboot.
        {"non-canonical server_id", "server/init", ServerId::NON_CANONICAL, "1",
         HandshakeFrameResult::ABORT},
        {"unsupported version", "server/init", ServerId::REAL, "99", HandshakeFrameResult::ABORT},
        {"version written with a fraction", "server/init", ServerId::REAL, "1.0",
         HandshakeFrameResult::NEED_MORE},
        // Control: the driver accepts it and moves on to waiting for Noise message 1.
        {"well formed", "server/init", ServerId::REAL, "1", HandshakeFrameResult::NEED_MORE},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        Identity client_id = Identity::generate().value();
        Identity server_id = Identity::generate().value();
        RecordStore rs(nullptr);

        TestArena arena;
        NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
        std::optional<NoiseHandshakeResult> completed;
        nh.build_client_init();

        std::string peer_id = server_id.peer_id();
        if (row.server_id == ServerId::TOO_LONG) {
            peer_id = std::string(PEER_ID_SIZE + 2, 'A');
        } else if (row.server_id == ServerId::NON_CANONICAL) {
            peer_id = non_canonical_spelling(peer_id);
        } else if (row.server_id == ServerId::NUL_SUFFIXED) {
            peer_id += std::string("\0x", 2);
        }
        std::string frame = make_server_init(peer_id, row.version, row.type);
        if (row.padded_to != 0) {
            // Inside the payload, whose closing brace precedes the envelope's.
            pad_with_unknown_field(frame, row.padded_to, 2);
            ASSERT_FALSE(HasFatalFailure());
        }
        EXPECT_EQ(nh.on_text_frame(frame, [](const JsonDocument&) { return true; }, completed),
                  row.expected);
    }
}

// ============================================================================
// accept_plaintext: fragment sequence rules (messaging.md "Fragmentation")
// ============================================================================

/// A receiver connection wired to a loopback handshake, with a helper that encrypts one
/// plaintext frame with the peer's send cipher and feeds it in as if it had arrived off the
/// wire. Tracks how many complete messages of each kind were dispatched.
class FragmentReceiver {
public:
    explicit FragmentReceiver(LoopbackResult& r) : server_send_(r.initiator.send_cs) {
        this->conn_.set_noise_session(std::move(r.responder_session));
        this->conn_.on_json = [this](const char* d, size_t n) {
            ++this->json_dispatched_;
            this->last_message_.assign(d, d + n);
        };
        this->conn_.on_binary = [this](InboundMessage& message) {
            ++this->binary_dispatched_;
            this->last_message_.assign(message.data, message.data + message.len);
        };
    }

    /// Injects one already-shaped plaintext frame.
    void inject(const std::vector<uint8_t>& plaintext) {
        std::vector<uint8_t> ct = raw_encrypt(this->server_send_, plaintext);
        ASSERT_FALSE(ct.empty());
        this->conn_.inject_binary_payload(ct.data(), ct.size());
    }

    /// Injects a type-1 fragment frame: [1][flags][orig_type?][data].
    void inject_fragment(uint8_t flags, const std::vector<uint8_t>& tail) {
        std::vector<uint8_t> pt;
        pt.reserve(2 + tail.size());
        pt.push_back(MSG_TYPE_FRAGMENT);
        pt.push_back(flags);
        pt.insert(pt.end(), tail.begin(), tail.end());
        this->inject(pt);
    }

    bool closed() const {
        return this->conn_.close_transport_now_calls_ > 0;
    }

    /// Gives the connection the admitted slot, which lifts the reassembly cap from
    /// MAX_PRE_ADMISSION_REASSEMBLED_MESSAGE_BYTES to MAX_REASSEMBLED_MESSAGE_BYTES.
    void admit() {
        this->conn_.set_admitted(true);
    }

    TestConnection conn_;
    NoiseCipherState* server_send_;
    std::vector<uint8_t> last_message_;
    int json_dispatched_{0};
    int binary_dispatched_{0};
};

TEST(FragmentSequence, SingleFragmentCarryingBothFlagsDispatches) {
    // Control: for every malformed case below, one frame with FIRST and LAST set is a complete,
    // well-formed fragmented message and must dispatch its orig_type payload intact.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);

    rx.inject_fragment(FRAGMENT_FLAG_FIRST | FRAGMENT_FLAG_LAST,
                       {SENDSPIN_BINARY_PLAYER_AUDIO, 0xAA, 0xBB});

    EXPECT_FALSE(rx.closed());
    EXPECT_EQ(rx.binary_dispatched_, 1);
    EXPECT_EQ(rx.last_message_,
              (std::vector<uint8_t>{SENDSPIN_BINARY_PLAYER_AUDIO, 0xAA, 0xBB}));
}

TEST(FragmentSequence, MultiFragmentMessageDispatchesOnTheLastFragment) {
    // Control: the flags, not a distinct message ID, decide where the message ends. Nothing
    // dispatches until the fragment carrying bit 0 arrives, and then the concatenated data is
    // handed over behind its orig_type.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);

    rx.inject_fragment(FRAGMENT_FLAG_FIRST, {SENDSPIN_BINARY_PLAYER_AUDIO, 0x01});
    EXPECT_EQ(rx.binary_dispatched_, 0) << "mid-reassembly: no complete message yet";
    EXPECT_FALSE(rx.closed()) << "a benign mid-reassembly frame must not close the connection";

    rx.inject_fragment(0, {0x02});
    EXPECT_EQ(rx.binary_dispatched_, 0);

    rx.inject_fragment(FRAGMENT_FLAG_LAST, {0x03});
    EXPECT_EQ(rx.binary_dispatched_, 1);
    EXPECT_EQ(rx.last_message_,
              (std::vector<uint8_t>{SENDSPIN_BINARY_PLAYER_AUDIO, 0x01, 0x02, 0x03}));
    EXPECT_FALSE(rx.closed());
}

// Which of `message` and `complete` holds the received ring item after process_inbound_message().
// The item is a sentinel no ring sees; only its owner is under test.
TEST(FragmentSequence, CompleteMessageCarriesTheRingItemOnlyWhenItIsTheReceivedFrame) {
    struct Row {
        const char* name;
        /// Frames fed before the one carrying the item, through the item-less inject path.
        std::vector<std::vector<uint8_t>> preamble;
        std::vector<uint8_t> last_frame;
        SendspinConnection::InboundDispatch expected_dispatch;
        bool complete_holds_item;
    };
    const std::vector<Row> rows = {
        {"single-frame binary", {}, {SENDSPIN_BINARY_PLAYER_AUDIO, 0xAA},
         SendspinConnection::InboundDispatch::BINARY, true},
        {"reassembled binary",
         {{MSG_TYPE_FRAGMENT, FRAGMENT_FLAG_FIRST, SENDSPIN_BINARY_PLAYER_AUDIO, 0x01}},
         {MSG_TYPE_FRAGMENT, FRAGMENT_FLAG_LAST, 0x02},
         SendspinConnection::InboundDispatch::BINARY, false},
        {"single-frame empty JSON body", {}, {MSG_TYPE_JSON_BODY},
         SendspinConnection::InboundDispatch::JSON, true},
    };

    int sentinel_storage = 0;
    void* const sentinel = &sentinel_storage;
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        FragmentReceiver rx(*r);
        for (const auto& frame : row.preamble) {
            rx.inject(frame);
        }

        std::vector<uint8_t> ct = raw_encrypt(rx.server_send_, row.last_frame);
        ASSERT_FALSE(ct.empty());
        InboundMessage message;
        message.item = sentinel;
        message.data = ct.data();
        message.len = ct.size();
        message.kind = InboundKind::BINARY;
        InboundMessage complete;
        EXPECT_EQ(rx.conn_.process_inbound_message(message, complete), row.expected_dispatch);

        EXPECT_FALSE(rx.closed());
        EXPECT_EQ(complete.item, row.complete_holds_item ? sentinel : nullptr);
        EXPECT_EQ(message.item, row.complete_holds_item ? nullptr : sentinel);
    }
}

// messaging.md "Fragmentation" lists the sequences a receiver must treat as malformed. Each row
// is one of them, and every one closes the connection silently: no goodbye, no frame on the wire,
// nothing dispatched. Only the rows' final injection differs; the preamble that puts a sequence
// in flight is part of the row.
TEST(FragmentSequence, MalformedFragmentSequenceCloses) {
    struct Row {
        std::string name;
        bool expect_closed;
        std::function<void(FragmentReceiver&)> feed;
    };

    std::vector<Row> rows;
    rows.push_back({"first fragment while one is in flight", true, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, '{'});
                        ASSERT_FALSE(rx.closed());
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, '{'});
                    }});
    rows.push_back({"non-first fragment with none in flight", true, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_LAST, {'A', 'B'});
                    }});
    rows.push_back({"non-fragment message while one is in flight", true, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, '{'});
                        ASSERT_FALSE(rx.closed());
                        rx.inject({MSG_TYPE_JSON_BODY, 'H', 'i'});
                    }});
    // Bits 2-7 are reserved and MUST be zero. Each is a row of its own so the mask cannot be
    // narrowed to a single bit and still pass.
    for (int bit = 2; bit < 8; ++bit) {
        rows.push_back({"reserved flag bit " + std::to_string(bit), true,
                        [bit](FragmentReceiver& rx) {
                            const uint8_t flags = static_cast<uint8_t>(
                                FRAGMENT_FLAG_FIRST | FRAGMENT_FLAG_LAST | (1u << bit));
                            rx.inject_fragment(flags, {MSG_TYPE_JSON_BODY, '{', '}'});
                        }});
    }
    // Fragments do not nest: a first fragment naming the fragment ID as its orig_type is
    // malformed.
    rows.push_back({"orig_type naming the fragment id", true, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_FRAGMENT, 0xAA});
                    }});
    // A fragment frame that stops before its flags byte cannot be placed in the sequence at all.
    rows.push_back({"fragment frame without its flags byte", true, [](FragmentReceiver& rx) {
                        rx.inject({MSG_TYPE_FRAGMENT});
                    }});
    rows.push_back({"first fragment without an orig_type", true, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {});
                    }});
    // A message being discarded is still in flight, so the rules apply to it unchanged.
    rows.push_back({"non-fragment message inside a discarded sequence", true,
                    [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_RESERVED_FIRST, 0xAA});
                        ASSERT_FALSE(rx.closed());
                        rx.inject({MSG_TYPE_JSON_BODY, 'H', 'i'});
                    }});
    // Nor does discarding an over-cap message end its sequence. This is the case the
    // discard-instead-of-reset behavior makes reachable: resetting on the over-cap frame would
    // have made the fragment below look like a legitimate fresh message.
    rows.push_back({"first fragment inside a discarded over-cap sequence", true,
                    [](FragmentReceiver& rx) {
                        rx.admit();  // MAX_REASSEMBLED_MESSAGE_BYTES is the admitted cap.
                        const size_t chunk = static_cast<size_t>(MAX_TRANSPORT_PLAINTEXT) - 2;
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, 0xAA});
                        size_t data_len = 1;
                        while (data_len + chunk <= MAX_REASSEMBLED_MESSAGE_BYTES) {
                            rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));
                            data_len += chunk;
                        }
                        rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));  // over the cap
                        ASSERT_FALSE(rx.closed());
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, '{'});
                    }});
    // Control: the same receiver, fed a well-formed single-frame message, dispatches it and
    // stays open.
    rows.push_back({"well-formed single fragment", false, [](FragmentReceiver& rx) {
                        rx.inject_fragment(FRAGMENT_FLAG_FIRST | FRAGMENT_FLAG_LAST,
                                           {SENDSPIN_BINARY_PLAYER_AUDIO, 0xAA});
                    }});

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        FragmentReceiver rx(*r);

        row.feed(rx);

        EXPECT_EQ(rx.closed(), row.expect_closed);
        if (row.expect_closed) {
            EXPECT_EQ(rx.json_dispatched_, 0);
            EXPECT_EQ(rx.binary_dispatched_, 0);
            EXPECT_TRUE(rx.conn_.disconnect_calls_.empty()) << "a malformed sequence is silent";
            EXPECT_TRUE(rx.conn_.sent_text_.empty());
            EXPECT_TRUE(rx.conn_.sent_binary_.empty());
        } else {
            EXPECT_EQ(rx.binary_dispatched_, 1);
        }
    }
}

// A frame already received when the close was decided still reaches the protocol task, so
// close_silently() detaches the inbound gate rather than relying on the transport being gone.
// TestConnection::close_transport_now() only counts, leaving that gate as the one thing that can
// keep this well-formed message from reaching a role.
TEST(FragmentSequence, AFrameLandingAfterTheCloseDoesNotDispatch) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);

    rx.inject_fragment(FRAGMENT_FLAG_LAST, {'A', 'B'});  // malformed: none in flight
    ASSERT_TRUE(rx.closed());

    rx.inject_fragment(FRAGMENT_FLAG_FIRST | FRAGMENT_FLAG_LAST,
                       {SENDSPIN_BINARY_PLAYER_AUDIO, 0xAA});
    EXPECT_EQ(rx.binary_dispatched_, 0);
}

TEST(FragmentSequence, ReservedOrigTypeIsDiscardedWithoutReassembly) {
    // The ignore rules let the receiver throw away the data of a message whose orig_type it does
    // not implement. IDs 2-3 are reserved, so nothing can implement them: the message is never
    // dispatched, the connection stays open, and the sequence is still tracked to its last
    // fragment, which is what lets the following message be accepted as a fresh first fragment.
    for (uint8_t orig_type = MSG_TYPE_RESERVED_FIRST; orig_type <= MSG_TYPE_RESERVED_LAST;
         ++orig_type) {
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        FragmentReceiver rx(*r);

        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {orig_type, 0xAA});
        rx.inject_fragment(0, {0xBB});
        rx.inject_fragment(FRAGMENT_FLAG_LAST, {0xCC});

        EXPECT_FALSE(rx.closed()) << "orig_type " << static_cast<int>(orig_type)
                                  << " is unimplemented, not malformed";
        EXPECT_EQ(rx.binary_dispatched_, 0) << "a discarded message must not be dispatched";
        EXPECT_EQ(rx.json_dispatched_, 0);

        // The sequence ended with that last fragment, so the next message starts cleanly.
        rx.inject_fragment(FRAGMENT_FLAG_FIRST | FRAGMENT_FLAG_LAST,
                           {SENDSPIN_BINARY_PLAYER_AUDIO, 0x11});
        EXPECT_EQ(rx.binary_dispatched_, 1);
        EXPECT_EQ(rx.last_message_,
                  (std::vector<uint8_t>{SENDSPIN_BINARY_PLAYER_AUDIO, 0x11}));
    }
}

TEST(FragmentSequence, OverCapMessageIsDiscardedWithoutClosing) {
    // Outgrowing MAX_REASSEMBLED_MESSAGE_BYTES is not one of the enumerated malformed sequences
    // (a legitimate peer could simply be sending an oversized image), so the rest of the message
    // is discarded, the connection stays open, and the sequence runs to its last fragment.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);
    rx.admit();  // MAX_REASSEMBLED_MESSAGE_BYTES is the admitted connection's cap.

    // Continuation frames at the largest size a single Noise frame allows: its plaintext is
    // MAX_TRANSPORT_PLAINTEXT bytes, two of which are the fragment type and flags.
    const size_t chunk = static_cast<size_t>(MAX_TRANSPORT_PLAINTEXT) - 2;
    rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, 0xAA});
    size_t data_len = 1;
    while (data_len + chunk <= MAX_REASSEMBLED_MESSAGE_BYTES) {
        rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));
        data_len += chunk;
    }
    ASSERT_FALSE(rx.closed());

    // This one pushes the total past the cap.
    rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));
    EXPECT_FALSE(rx.closed()) << "exceeding the reassembly cap must not close the connection";
    EXPECT_EQ(rx.json_dispatched_, 0);

    rx.inject_fragment(FRAGMENT_FLAG_LAST, {'Z'});
    EXPECT_EQ(rx.json_dispatched_, 0) << "the over-cap message must never be dispatched";
    EXPECT_FALSE(rx.closed());

    // The connection is not wedged: the next message reassembles normally.
    rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, '{'});
    rx.inject_fragment(FRAGMENT_FLAG_LAST, {'}'});
    EXPECT_EQ(rx.json_dispatched_, 1) << "connection must still be usable after the discard";
    EXPECT_EQ(rx.last_message_, (std::vector<uint8_t>{'{', '}'}));
}

TEST(FragmentSequence, ReassemblyBufferNeverGrowsPastTheCap) {
    // The reassembly buffer grows geometrically and keeps its capacity for the connection's
    // life, so the doubling is what decides the peak, not the message. A peer picks its fragment
    // sizes: the largest message the cap admits arrives one small fragment past a buffer that is
    // already nearly a full MAX_REASSEMBLED_MESSAGE_BYTES, which is where an unclamped double
    // reserves ~2 MiB (~3 MiB in flight while the realloc copies), times MAX_OPEN_CONNECTIONS.
    // The dispatched message is the same either way, so the buffer's capacity is what is read.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);
    rx.admit();  // MAX_REASSEMBLED_MESSAGE_BYTES is the admitted connection's cap.

    const size_t chunk = static_cast<size_t>(MAX_TRANSPORT_PLAINTEXT) - 2;
    rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY, 0xAA});
    size_t data_len = 1;
    while (data_len + chunk <= MAX_REASSEMBLED_MESSAGE_BYTES) {
        rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));
        data_len += chunk;
    }
    // Everything the cap still has room for, which no full-size fragment could deliver. It
    // reaches past the buffer the full fragments left behind, so the growth step runs on it.
    const size_t tail = MAX_REASSEMBLED_MESSAGE_BYTES - data_len;
    ASSERT_GT(tail, 0u) << "the fragment sizes no longer leave a partial fragment under the cap";
    ASSERT_LT(tail, chunk);
    rx.inject_fragment(FRAGMENT_FLAG_LAST, std::vector<uint8_t>(tail, 'X'));

    EXPECT_FALSE(rx.closed());
    EXPECT_EQ(rx.json_dispatched_, 1)
        << "a message that fits the cap must still reassemble and dispatch";
    EXPECT_LE(rx.conn_.noise_transport_.reasm_buf_.size(), MAX_REASSEMBLED_MESSAGE_BYTES + 1)
        << "the reassembly buffer outgrew the largest message it will ever hold";
}

TEST(FragmentSequence, PreAdmissionMessageOverTheTightCapIsDiscarded) {
    // Every peer on the network holds the Sentinel PSK, so a connection that has not won the
    // admitted slot must not be able to pin MAX_REASSEMBLED_MESSAGE_BYTES in its nursery slot.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    FragmentReceiver rx(*r);

    const size_t chunk = 4096;
    const size_t chunks = MAX_PRE_ADMISSION_REASSEMBLED_MESSAGE_BYTES / chunk + 1;
    ASSERT_LT(chunk * chunks, MAX_REASSEMBLED_MESSAGE_BYTES)
        << "the message must be over the pre-admission cap but under the admitted one";

    auto send_message = [&] {
        rx.inject_fragment(FRAGMENT_FLAG_FIRST, {MSG_TYPE_JSON_BODY});
        for (size_t i = 0; i + 1 < chunks; ++i) {
            rx.inject_fragment(0, std::vector<uint8_t>(chunk, 'X'));
        }
        rx.inject_fragment(FRAGMENT_FLAG_LAST, std::vector<uint8_t>(chunk, 'X'));
    };

    send_message();
    EXPECT_FALSE(rx.closed()) << "exceeding the pre-admission cap must not close the connection";
    EXPECT_EQ(rx.json_dispatched_, 0)
        << "a message over the pre-admission cap was reassembled and dispatched";
    // The pin matters as much as the dispatch: the buffer keeps whatever the growth step
    // reserved for the connection's life, so a clamp left at the admitted cap would let this
    // sequence park a multiple of the tight cap in a nursery slot.
    EXPECT_LE(rx.conn_.noise_transport_.reasm_buf_.size(),
              MAX_PRE_ADMISSION_REASSEMBLED_MESSAGE_BYTES + 1)
        << "the reassembly buffer outgrew the cap in force before admission";

    // Control: the same message on the same connection, once it holds the admitted slot.
    rx.admit();
    send_message();
    EXPECT_FALSE(rx.closed());
    EXPECT_EQ(rx.json_dispatched_, 1)
        << "the admitted connection must reassemble a message the 1 MiB cap admits";
    EXPECT_EQ(rx.last_message_.size(), chunk * chunks) << "the JSON body is the message minus "
                                                          "its orig_type byte";

    // Losing the slot narrows the cap again. A dropped connection keeps receiving through its
    // deferred-release window, which is the whole point: it must not be able to hold the
    // admitted connection's buffer once it is no longer the admitted connection.
    rx.conn_.set_admitted(false);
    send_message();
    EXPECT_FALSE(rx.closed());
    EXPECT_EQ(rx.json_dispatched_, 1) << "the cap must narrow again when the slot is vacated";
}

TEST(NoiseTransportDispatch, HandshakeAbortClosesConnection) {
    // A fatal initial-handshake error (here: a psk_category outside the three the protocol
    // defines, which messaging.md "noise/handshake" makes a malformed payload) must close the
    // connection. An unresolvable psk_id is not such an error: it takes the Sentinel Fallback.
    // Driven through process_inbound_message() -> handle_noise_handshake_text(), unlike the
    // NoiseHandshakeDriver.*Aborts tests, which only prove the state machine returns ABORT.
    Identity client_id = Identity::generate().value();
    Identity server_id = Identity::generate().value();
    RecordStore rs(nullptr);

    TestArena arena;  // Declared before the connection, which keeps a pointer to it.
    TestConnection conn;
    conn.set_json_arena(arena);
    conn.init_noise_handshake(client_id, rs, NOISE_SUITE_CHACHAPOLY);
    conn.send_noise_client_init();
    ASSERT_EQ(conn.sent_text_.size(), 1u);
    std::string client_init_text = conn.sent_text_[0];

    std::string server_init_text = make_server_init(server_id.peer_id());
    conn.inject_text_payload(server_init_text);
    EXPECT_TRUE(conn.disconnect_calls_.empty()) << "server/init alone must not close";
    EXPECT_EQ(conn.close_transport_now_calls_, 0) << "server/init alone must not close";

    // Build a msg1 whose payload declares a category the protocol does not define.
    std::string prologue_str = client_init_text + server_init_text;
    const uint8_t* prologue = reinterpret_cast<const uint8_t*>(prologue_str.data());
    size_t prologue_len = prologue_str.size();

    std::array<uint8_t, NOISE_PSK_SIZE> psk{};
    platform_random_bytes(psk.data(), psk.size());
    std::string psk_id = psk_id_for(psk);

    NoiseHandshakeState* init_hs_raw =
        build_initiator(std::string(NOISE_SUITE_CHACHAPOLY), server_id.private_bytes.data(),
                           server_id.public_bytes.data(), client_id.public_bytes.data(), psk.data(),
                           prologue, prologue_len);
    ASSERT_NE(init_hs_raw, nullptr);
    HsGuard guard(init_hs_raw);

    std::string msg1_text = build_msg1_envelope(init_hs_raw, psk_id, "xx");
    ASSERT_FALSE(msg1_text.empty());

    conn.inject_text_payload(msg1_text);

    // The handshake must have aborted and the connection must have been closed silently: torn
    // down via close_transport_now() (not disconnect()), with no goodbye (only the earlier
    // client/init is in sent_text_).
    EXPECT_EQ(conn.close_transport_now_calls_, 1)
        << "an aborted initial handshake must close the connection";
    EXPECT_TRUE(conn.disconnect_calls_.empty());
    EXPECT_EQ(conn.sent_text_.size(), 1u) << "only client/init was sent; no goodbye";
    EXPECT_TRUE(conn.sent_binary_.empty());
}

// ============================================================================
// End-to-end fragment + reassembly through the receive (decrypt) path
// ============================================================================

// raw_encrypt() (from noise_test_helpers.h) encrypts one plaintext frame with the "server" send
// cipher (advances its nonce).

/// Split a type-prefixed plaintext into wire fragment frames, per messaging.md
/// "Fragmentation", as a server sends a message longer than one frame.
static std::vector<std::vector<uint8_t>> server_fragment_frames(
    const std::vector<uint8_t>& plaintext) {
    std::vector<std::vector<uint8_t>> frames;
    const size_t maxp = static_cast<size_t>(MAX_TRANSPORT_PLAINTEXT);
    if (plaintext.size() <= maxp) {
        frames.push_back(plaintext);
        return frames;
    }
    const uint8_t orig_type = plaintext[0];
    const uint8_t* data = plaintext.data() + 1;
    const size_t data_len = plaintext.size() - 1;
    const size_t first_cap = maxp - 3;
    const size_t cont_cap = maxp - 2;

    const size_t first_chunk = std::min(data_len, first_cap);
    std::vector<uint8_t> first;
    first.reserve(3 + first_chunk);
    first.push_back(MSG_TYPE_FRAGMENT);
    first.push_back(static_cast<uint8_t>(
        FRAGMENT_FLAG_FIRST | ((first_chunk == data_len) ? FRAGMENT_FLAG_LAST : 0)));
    first.push_back(orig_type);
    first.insert(first.end(), data, data + first_chunk);
    frames.push_back(std::move(first));

    size_t offset = first_chunk;
    while (offset < data_len) {
        const size_t chunk = std::min(data_len - offset, cont_cap);
        const bool is_last = (offset + chunk >= data_len);
        std::vector<uint8_t> cont;
        cont.reserve(2 + chunk);
        cont.push_back(MSG_TYPE_FRAGMENT);
        cont.push_back(is_last ? FRAGMENT_FLAG_LAST : 0);
        cont.insert(cont.end(), data + offset, data + offset + chunk);
        frames.push_back(std::move(cont));
        offset += chunk;
    }
    return frames;
}

/// Fragment a large JSON body on the "server" side, feed every encrypted frame into a
/// receiver connection, and verify the reassembled JSON is dispatched intact.
static void run_fragment_reassemble_receive(const std::string& suite) {
    auto r = run_loopback_handshake(suite);
    ASSERT_TRUE(r.has_value());
    NoiseCipherState* server_send = r->initiator.send_cs;

    TestConnection conn;
    conn.set_noise_session(std::move(r->responder_session));
    // A message this size is role traffic, which only flows on an admitted connection; before
    // admission the far smaller MAX_PRE_ADMISSION_REASSEMBLED_MESSAGE_BYTES applies.
    conn.set_admitted(true);

    std::string received;
    int calls = 0;
    conn.on_json = [&received, &calls](const char* d, size_t n) {
        received.assign(d, n);
        ++calls;
    };

    // plaintext = [0x00] + json; json well over MAX_TRANSPORT_PLAINTEXT to force several frames.
    std::string big_json(200000, 'X');
    std::vector<uint8_t> plaintext;
    plaintext.reserve(1 + big_json.size());
    plaintext.push_back(MSG_TYPE_JSON_BODY);
    plaintext.insert(plaintext.end(), big_json.begin(), big_json.end());

    const auto frames = server_fragment_frames(plaintext);
    ASSERT_GE(frames.size(), 3u);
    for (const auto& f : frames) {
        const auto ct = raw_encrypt(server_send, f);
        EXPECT_FALSE(ct.empty());
        conn.inject_binary_payload(ct.data(), ct.size());
    }

    EXPECT_EQ(calls, 1);
    EXPECT_EQ(received, big_json);
}

TEST(NoiseTransport, FragmentReassembleReceive_ChaChaPoly) {
    run_fragment_reassemble_receive(std::string(NOISE_SUITE_CHACHAPOLY));
}

// ============================================================================
// Transport-mode decrypt failure: a tampered ciphertext is dropped, not dispatched
// ============================================================================

TEST(NoiseTransport, TamperedCiphertextClosesConnection) {
    // An AEAD failure in transport mode must not just drop the frame: the
    // underlying Noise decrypt never advances the receive-direction nonce counter on an auth
    // failure, so leaving the connection open would desync it permanently (every later frame
    // would also fail forever). Spec Failure Handling also mandates closing silently here.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    NoiseCipherState* server_send = r->initiator.send_cs;

    TestConnection conn;
    conn.set_noise_session(std::move(r->responder_session));

    int calls = 0;
    conn.on_json = [&calls](const char* /*d*/, size_t /*n*/) { ++calls; };
    conn.on_binary = [&calls](InboundMessage& /*message*/) { ++calls; };

    std::string json = "{\"x\":1}";
    std::vector<uint8_t> pt;
    pt.push_back(MSG_TYPE_JSON_BODY);
    pt.insert(pt.end(), json.begin(), json.end());
    auto ct = raw_encrypt(server_send, pt);

    // Flip a byte; the AEAD tag check must fail, the frame must be dropped, and the
    // connection must be closed silently, with no application-level message sent.
    ASSERT_GT(ct.size(), 0u);
    ct[ct.size() / 2] ^= 0xFF;
    conn.inject_binary_payload(ct.data(), ct.size());

    EXPECT_EQ(calls, 0) << "tampered ciphertext must not be dispatched";
    EXPECT_EQ(conn.close_transport_now_calls_, 1)
        << "a transport-mode AEAD failure must close the connection";
    EXPECT_TRUE(conn.disconnect_calls_.empty());
    EXPECT_TRUE(conn.sent_text_.empty());
    EXPECT_TRUE(conn.sent_binary_.empty());
}

// messaging.md "Binary message type structure": an authentic message whose plaintext is empty is a
// protocol error, closed silently. Control: a plaintext of its ID byte alone is a message, handed
// on for its role to judge.
TEST(NoiseTransport, AnEmptyPlaintextClosesSilently) {
    struct Row {
        const char* name;
        std::vector<uint8_t> plaintext;
        bool closes;
    };
    const Row rows[] = {
        {"empty plaintext", {}, true},
        {"Control: the ID byte alone", {SENDSPIN_BINARY_PLAYER_AUDIO}, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        FragmentReceiver rx(*r);

        rx.inject(row.plaintext);

        EXPECT_EQ(rx.closed(), row.closes);
        EXPECT_EQ(rx.binary_dispatched_ + rx.json_dispatched_, row.closes ? 0 : 1);
        EXPECT_TRUE(rx.conn_.disconnect_calls_.empty()) << "the close must be silent";
        EXPECT_TRUE(rx.conn_.sent_binary_.empty());
    }
}

// connection.md "Failure Handling": a cleartext message after the switch to transport mode is a
// silent failure, even one that would be valid JSON.
TEST(NoiseTransport, CleartextFrameInTransportModeClosesSilently) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());

    TestConnection conn;
    conn.set_noise_session(std::move(r->responder_session));
    int calls = 0;
    conn.on_json = [&calls](const char* /*d*/, size_t /*n*/) { ++calls; };

    conn.inject_text_payload(R"({"type":"server/state","payload":{}})");

    EXPECT_EQ(calls, 0);
    EXPECT_EQ(conn.close_transport_now_calls_, 1);
    EXPECT_TRUE(conn.disconnect_calls_.empty()) << "the close must be silent";
    EXPECT_TRUE(conn.sent_text_.empty());
    EXPECT_TRUE(conn.sent_binary_.empty());
}

// ============================================================================
// send_buf_ growth: the reused send buffer grows on demand instead of a fixed
// MAX_TRANSPORT_PLAINTEXT + 16 allocation. There is no accessor for its capacity, so this
// exercises growth indirectly: a sequence of increasing sizes (including a shrink back down,
// which must not lose or corrupt data) and the exact MAX_TRANSPORT_PLAINTEXT boundary, all
// round-tripping through encrypt/decrypt correctly on one shared transport instance.
// ============================================================================

TEST(NoiseTransport, SendJson_GrowingSizesRoundTrip) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());

    TestConnection conn;
    conn.set_noise_session(std::move(r->responder_session));

    const size_t maxp = static_cast<size_t>(MAX_TRANSPORT_PLAINTEXT);
    // json length -> plaintext length (1 + json length) stays <= maxp for every size here, so
    // every send is one frame staged in send_buf_. Includes a shrink (8192 -> 64) to confirm a
    // smaller send after a large one still works correctly.
    const size_t json_lens[] = {2, 64, 200, 2000, 8192, 64, maxp - 1};

    for (size_t json_len : json_lens) {
        const std::string json = '"' + std::string(json_len - 2, 'A') + '"';

        conn.sent_binary_.clear();
        ASSERT_EQ(conn.send_json(json_doc_of_length(json_len)), SsErr::OK)
            << "json_len=" << json_len;
        ASSERT_EQ(conn.sent_binary_.size(), 1u) << "json_len=" << json_len;

        auto pt = raw_decrypt(r->initiator.recv_cs, conn.sent_binary_[0]);
        ASSERT_FALSE(pt.empty()) << "json_len=" << json_len;
        EXPECT_EQ(pt[0], 0x00u);  // MSG_TYPE_JSON_BODY
        std::string recovered(reinterpret_cast<char*>(pt.data() + 1), pt.size() - 1);
        EXPECT_EQ(recovered, json) << "json_len=" << json_len;
    }
}

TEST(NoiseTransport, SendsBeforeTheSessionExistsReportInvalidState) {
    // Every transport send is guarded on is_active(): with no session installed there is no
    // cipher to seal with, and the caller is told the state is wrong rather than having its
    // message sent in the clear or dropped silently. A lent binary message has no cleartext
    // fallback either, and its item goes back to the ring unsent.
    TestConnection conn;
    TestOutboundRing lent(64);

    // A refused JSON message is wiped where it was staged: it may carry key material
    // (client/pair-finalize), which a successful send would have encrypted over.
    const std::string json = R"({"type":"client/state"})";
    char* staged = conn.noise_transport_.stage_json(json.size());
    ASSERT_NE(staged, nullptr);
    std::memcpy(staged, json.data(), json.size());
    EXPECT_EQ(conn.noise_transport_.send_staged_json(json.size()), SsErr::INVALID_STATE);
    EXPECT_EQ(std::string(staged, json.size()), std::string(json.size(), '\0'))
        << "the refused message was left staged";
    const std::vector<uint8_t> payload = {SENDSPIN_BINARY_PLAYER_AUDIO, 0x01};
    void* refused = lent.take_filled(payload);
    ASSERT_NE(refused, nullptr);
    EXPECT_EQ(conn.send_app_binary_lent(lent.ring, refused, lent.capacity, payload.size()),
              SsErr::INVALID_STATE);
    EXPECT_TRUE(conn.sent_binary_.empty());
    EXPECT_TRUE(conn.sent_text_.empty()) << "a lent message went out in the clear";
    EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT) << "the refused item was not returned";

    // Control: with a session installed the same two calls seal and send.
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    conn.set_noise_session(std::move(r->responder_session));
    EXPECT_EQ(conn.send_json(json_doc(json)), SsErr::OK);
    void* sent = lent.take_filled(payload);
    ASSERT_NE(sent, nullptr);
    EXPECT_EQ(conn.send_app_binary_lent(lent.ring, sent, lent.capacity, payload.size()), SsErr::OK);
    EXPECT_EQ(conn.sent_binary_.size(), 2u);
    EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT);
}

// encrypt_in_place() seals a frame the peer authenticates. A buffer without the AEAD tag room is
// refused before the encrypt, spending no nonce, so the next frame still authenticates; a failed
// encrypt marks the send desynced, since a send nonce may be spent (the Noise specification,
// section 5.1 "The CipherState object"). The encrypt is made to fail by exhausting the send
// nonce, the one failure a live session can meet.
TEST(NoiseTransport, EncryptInPlaceRefusesMissingTagRoomAndMarksAFailedEncrypt) {
    enum class Case : uint8_t { FITS, NO_TAG_ROOM, NONCE_EXHAUSTED };
    struct Row {
        const char* name;
        Case c;
        bool sealed;
        bool desynced;
    };
    const Row rows[] = {
        {"Control: room for the tag", Case::FITS, true, false},
        {"one byte short of the tag room", Case::NO_TAG_ROOM, false, false},
        {"the send nonce is exhausted", Case::NONCE_EXHAUSTED, false, true},
    };
    const std::vector<uint8_t> message = {SENDSPIN_BINARY_PLAYER_AUDIO, 0x01, 0x02, 0x03};
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        NoiseCipherState* send_cs = r->responder_session->send_cipher_;
        NoiseTransport transport;
        transport.activate(std::move(*r->responder_session));
        if (row.c == Case::NONCE_EXHAUSTED) {
            ASSERT_EQ(noise_cipherstate_set_nonce(send_cs, UINT64_MAX), NOISE_ERROR_NONE);
        }

        std::vector<uint8_t> buf(message.size() + AEAD_TAG_SIZE);
        std::copy(message.begin(), message.end(), buf.begin());
        const size_t capacity = row.c == Case::NO_TAG_ROOM ? buf.size() - 1 : buf.size();
        const size_t ct_len = transport.encrypt_in_place(buf.data(), capacity, message.size());
        EXPECT_EQ(transport.is_send_desynced(), row.desynced);
        if (row.sealed) {
            ASSERT_EQ(ct_len, buf.size());
            EXPECT_EQ(raw_decrypt(r->initiator.recv_cs, buf), message);
        } else {
            EXPECT_EQ(ct_len, 0U);
        }

        if (!row.desynced) {
            // The next frame authenticates, so the refusal spent no nonce.
            std::vector<uint8_t> next(message.size() + AEAD_TAG_SIZE);
            std::copy(message.begin(), message.end(), next.begin());
            ASSERT_EQ(transport.encrypt_in_place(next.data(), next.size(), message.size()),
                      next.size());
            EXPECT_EQ(raw_decrypt(r->initiator.recv_cs, next), message);
        }
    }
}

// ============================================================================
// Malformed Noise message 1 aborts the handshake
// ============================================================================

// Noise message 1 that cannot be read as one aborts the handshake rather than being retried or
// ignored (connection.md "Failure Handling"), and so does one whose payload is longer than the
// MAX_HANDSHAKE_MESSAGE_BYTES the client decrypts.
TEST(NoiseHandshakeDriver, MalformedMsg1Aborts) {
    struct Row {
        const char* name;
        bool well_formed;                  // build message 1 with a real initiator
        std::vector<uint8_t> noise_bytes;  // the frame's noise bytes when it is not well formed
        HandshakeFrameResult expected;
        size_t payload_size{0};  // a well-formed payload padded to this length, 0 for unpadded
    };
    const Row rows[] = {
        {"a payload longer than the client decrypts", true, {}, HandshakeFrameResult::ABORT,
         MAX_HANDSHAKE_MESSAGE_BYTES + 1},
        {"Control: a payload exactly as long as the client decrypts", true, {},
         HandshakeFrameResult::COMPLETE, MAX_HANDSHAKE_MESSAGE_BYTES},
        {"empty noise bytes", false, {}, HandshakeFrameResult::ABORT},
        // Well-formed base64url, but fails Noise authentication as message 1.
        {"garbage of a plausible length", false, std::vector<uint8_t>(64, 0xAB),
         HandshakeFrameResult::ABORT},
        // Control: a message 1 a real initiator wrote over the same prologue completes, so the
        // aborts above are the driver reading the bytes rather than refusing every message 1.
        // The store holds no record, so the driver takes the Sentinel fallback; that is a message
        // 2 concern, since KKpsk2 mixes the PSK after message 1 is read.
        {"a well formed message 1", true, {}, HandshakeFrameResult::COMPLETE},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        Identity client_id = Identity::generate().value();
        Identity server_id = Identity::generate().value();
        RecordStore rs(nullptr);

        TestArena arena;
        NoiseHandshake nh(client_id, rs, NOISE_SUITE_CHACHAPOLY, arena);
        std::optional<NoiseHandshakeResult> completed;
        const std::string client_init(nh.build_client_init());
        const std::string server_init_text = make_server_init(server_id.peer_id());
        auto send_fn = [](const JsonDocument&) { return true; };
        ASSERT_EQ(nh.on_text_frame(server_init_text, send_fn, completed),
                  HandshakeFrameResult::NEED_MORE);

        if (!row.well_formed) {
            EXPECT_EQ(nh.on_text_frame(make_noise_handshake_envelope(row.noise_bytes), send_fn,
                                       completed),
                      row.expected);
            continue;
        }

        const std::string prologue_str = client_init + server_init_text;
        std::array<uint8_t, NOISE_PSK_SIZE> psk{};
        platform_random_bytes(psk.data(), psk.size());
        NoiseHandshakeState* init_hs_raw = build_initiator(
            std::string(NOISE_SUITE_CHACHAPOLY), server_id.private_bytes.data(),
            server_id.public_bytes.data(), client_id.public_bytes.data(), psk.data(),
            reinterpret_cast<const uint8_t*>(prologue_str.data()), prologue_str.size());
        ASSERT_NE(init_hs_raw, nullptr);
        HsGuard guard(init_hs_raw);

        std::string payload = R"({"psk_id":")" + psk_id_for(psk) + R"(","psk_category":"lt"})";
        if (row.payload_size != 0) {
            pad_with_unknown_field(payload, row.payload_size, 1);
            ASSERT_FALSE(HasFatalFailure());
        }
        const std::string msg1_text = build_msg1_envelope_with_payload(init_hs_raw, payload);
        ASSERT_FALSE(msg1_text.empty());
        EXPECT_EQ(nh.on_text_frame(msg1_text, send_fn, completed), row.expected);
    }
}

// ============================================================================
// Concurrent sends
// ============================================================================

// ============================================================================
// client/time send stamps
// ============================================================================

/// TestConnection that holds each transport frame's write hook instead of running it, so a test
/// can run it later, as a transport that queues its writes does.
class DeferredWriteConnection : public TestConnection {
public:
    SsErr send_transport_frame(const uint8_t* data, size_t len,
                               const NoiseTransport::FrameWriteHook& before_write) override {
        this->sent_binary_.emplace_back(data, data + len);
        this->hooks_.push_back(before_write);
        return SsErr::OK;
    }

    /// Stages a JSON message and sends it with a write hook, as send_time_message() does;
    /// send_json() takes none.
    SsErr send_json_with_hook(const std::string& json, const NoiseTransport::FrameWriteHook& hook) {
        char* staged = this->noise_transport_.stage_json(json.size());
        if (staged == nullptr) {
            return SsErr::NO_MEM;
        }
        std::memcpy(staged, json.data(), json.size());
        return this->noise_transport_.send_staged_json(json.size(), hook);
    }

    std::vector<NoiseTransport::FrameWriteHook> hooks_;
};

// The hook marks the moment the message goes to the socket, so it rides the message's frame.
TEST(NoiseTransport, SendStagedJsonHandsItsWriteHookToTheFrame) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    DeferredWriteConnection conn;
    conn.set_noise_session(std::move(r->responder_session));
    auto hook = []() {};

    ASSERT_EQ(conn.send_json_with_hook("{}", hook), SsErr::OK);
    ASSERT_EQ(conn.hooks_.size(), 1U);
    EXPECT_TRUE(conn.hooks_[0]);
}

// On a transport that writes synchronously, the default send_transport_frame() runs the hook
// before the write, never after it. Reached: SendspinConnection::send_transport_frame(), which
// is protected, called directly since its default is what is under test.
TEST(NoiseTransport, SendTransportFrameRunsTheHookBeforeTheWrite) {
    class OrderRecordingConnection : public TestConnection {
    public:
        SsErr send_binary_message(const uint8_t* data, size_t len) override {
            this->events_.emplace_back("write");
            return TestConnection::send_binary_message(data, len);
        }
        std::vector<std::string> events_;
    };
    OrderRecordingConnection conn;
    const uint8_t frame[] = {0x00};

    ASSERT_EQ(conn.send_transport_frame(frame, sizeof(frame),
                                        [&conn]() { conn.events_.emplace_back("hook"); }),
              SsErr::OK);
    EXPECT_EQ(conn.events_, (std::vector<std::string>{"hook", "write"}));
}

/// The client_transmitted carried by a client/time frame the connection sent, read back through
/// the peer's receive cipher (frames must be decrypted in the order they were sent).
static int64_t sent_client_transmitted(NoiseCipherState* recv_cs, const std::vector<uint8_t>& frame) {
    auto pt = raw_decrypt(recv_cs, frame);
    EXPECT_GE(pt.size(), 1U);
    JsonDocument doc;
    EXPECT_FALSE(deserializeJson(doc, reinterpret_cast<const char*>(pt.data() + 1), pt.size() - 1));
    return doc["payload"]["client_transmitted"].as<int64_t>();
}

/// Whether `burst`'s next burst falls due exactly at `due_ms`: starts_burst() reads false just
/// before and true then, which a frame count cannot tell (a burst's next message and the next
/// burst's first both write one).
static bool next_burst_due_at(const SendspinTimeBurst& burst, int64_t due_ms) {
    return !burst.starts_burst(due_ms - 1) && burst.starts_burst(due_ms);
}

// A server/time reply is matched by its echo to the one client/time in flight, and only once. A
// connection that never sent client/time (any nursery peer) has nothing in flight, including for
// an echo whose low 32 bits are 0, the tag that means "none". Neither does a frame the burst gave
// up on.
TEST(NoiseTransport, OnlyTheTimeFrameInFlightIsClaimedAndOnlyOnce) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    DeferredWriteConnection conn;
    conn.set_noise_session(std::move(r->responder_session));

    EXPECT_FALSE(conn.claim_time_frame(int64_t{1} << 32).has_value());
    EXPECT_FALSE(conn.claim_time_frame(1000).has_value());

    const int64_t embedded = conn.send_time_message();
    ASSERT_NE(embedded, 0);
    ASSERT_EQ(conn.sent_binary_.size(), 1U);
    const int64_t echo = sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_[0]);
    EXPECT_EQ(echo, embedded) << "send_time_message() returns the time the frame carries";

    EXPECT_FALSE(conn.claim_time_frame(echo - 1).has_value()) << "an echo of another frame";
    const std::optional<int64_t> sent = conn.claim_time_frame(echo);
    ASSERT_TRUE(sent.has_value());
    EXPECT_EQ(*sent, echo) << "until its hook runs, a frame counts as written at the time it carries";
    EXPECT_FALSE(conn.claim_time_frame(echo).has_value()) << "a frame is claimed once";

    ASSERT_NE(conn.send_time_message(), 0);
    ASSERT_EQ(conn.sent_binary_.size(), 2U);
    const int64_t cancelled = sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_[1]);
    conn.cancel_time_frame();
    EXPECT_FALSE(conn.claim_time_frame(cancelled).has_value());
}

// The claim reports when the write hook ran, and never a time before the one the frame carries,
// even if a leftover hook that sampled the clock before the seed stored an earlier one. That
// earlier time is stored straight into time_frame_sent_us_, since no send produces it on demand.
TEST(NoiseTransport, TimeFrameClaimReportsTheSocketWriteTime) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    DeferredWriteConnection conn;
    conn.set_noise_session(std::move(r->responder_session));

    ASSERT_NE(conn.send_time_message(), 0);
    const int64_t echo = sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_[0]);
    // The hook must sample a later microsecond than the time the frame carries.
    while (platform_time_us() <= echo) {
    }
    ASSERT_EQ(conn.hooks_.size(), 1U);
    ASSERT_TRUE(conn.hooks_[0]);
    conn.hooks_[0]();
    const int64_t after_hook = platform_time_us();
    const std::optional<int64_t> sent = conn.claim_time_frame(echo);
    ASSERT_TRUE(sent.has_value());
    EXPECT_GT(*sent, echo);
    EXPECT_LE(*sent, after_hook);

    ASSERT_NE(conn.send_time_message(), 0);
    const int64_t second = sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_[1]);
    conn.time_frame_sent_us_.store(static_cast<uint32_t>(second) - 5);
    EXPECT_EQ(conn.claim_time_frame(second), std::optional<int64_t>(second));
}

// Both halves of the frame in flight are low 32 bits of the microsecond clock, so a write that
// lands just after they wrap is still a small delay on top of the full 64-bit echo. The frame is
// seeded straight into time_frame_tag_ and time_frame_sent_us_, since no send lands a write just
// past the wrap on demand.
TEST(NoiseTransport, TimeFrameWriteDelaySurvivesTheLow32BitWrap) {
    DeferredWriteConnection conn;
    constexpr uint32_t TAG = 0xFFFFFF00U;
    constexpr int64_t ECHO = (int64_t{5} << 32) | TAG;
    conn.time_frame_sent_us_.store(0x100U);
    conn.time_frame_tag_ = TAG;
    EXPECT_EQ(conn.claim_time_frame(ECHO), std::optional<int64_t>(ECHO + 0x200));
}

// A reply counts toward the burst only when its whole echo is that of the message still pending.
// The protocol task matches only the low 32 bits and claims at most one reply per message, but a
// claimed reply can be drained after loop() sent the next message; counted, any of these would
// complete a two-message burst on one real exchange.
TEST(TimeBurst, CountsOnlyTheReplyToItsPendingMessage) {
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    DeferredWriteConnection conn;
    conn.set_noise_session(std::move(r->responder_session));
    conn.set_client_hello_sent(true);
    conn.set_server_hello_received(true);
    auto reply = [](int64_t echo) {
        TimeResponse response;
        response.offset = 10;
        response.max_error = 50;
        response.timestamp = 1;
        response.client_transmitted = echo;
        return response;
    };
    auto sent_echo = [&](size_t index) {
        return sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.at(index));
    };

    SendspinTimeBurst burst;
    // Long enough that loop() never gives up on a message or opens the next burst here.
    burst.configure(/*burst_size=*/2, /*burst_interval_ms=*/120000);
    burst.loop(&conn, platform_time_us() / 1000, true, false);
    const int64_t first = sent_echo(0);

    EXPECT_FALSE(burst.on_time_response(&conn, reply(first + 1)));
    EXPECT_FALSE(burst.on_time_response(&conn, reply(first)))
        << "the real reply ends the burst only if a reply above was counted";
    EXPECT_FALSE(burst.on_time_response(&conn, reply(first))) << "no message is pending";

    burst.loop(&conn, platform_time_us() / 1000, true, false);
    const int64_t second = sent_echo(1);
    EXPECT_FALSE(burst.on_time_response(&conn, reply(first)))
        << "a reply to the first message, drained after the second was sent";
    EXPECT_FALSE(burst.on_time_response(&conn, reply(second + (int64_t{1} << 32))))
        << "an echo matching the pending message only in its low 32 bits";
    EXPECT_TRUE(burst.on_time_response(&conn, reply(second)))
        << "the second real reply ends the burst";
}

// A message loop() gives up on is retired on the connection, so its late reply is not claimed, and
// the burst, already dropped, does not count one claimed just before that either. loop() gives up
// on it once the interval's share for it has passed, not before, however much time the burst has
// left: the first reply arrives at once, so the whole interval is left for the last message, more
// than its share. The first message is answered, so no later send overwrites the retired
// message's frame or echo.
TEST(TimeBurst, ATimedOutMessageIsRetired) {
    constexpr int64_t NOW_MS = 1'000'000;
    constexpr int64_t INTERVAL_MS = 1000;
    constexpr uint8_t SIZE = 2;
    auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
    ASSERT_TRUE(r.has_value());
    DeferredWriteConnection conn;
    conn.set_noise_session(std::move(r->responder_session));
    conn.set_client_hello_sent(true);
    conn.set_server_hello_received(true);

    SendspinTimeBurst burst;
    burst.configure(SIZE, INTERVAL_MS);
    burst.loop(&conn, NOW_MS, true, false);
    TimeResponse reply;
    reply.max_error = 50;
    reply.client_transmitted =
        sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.at(0));
    ASSERT_FALSE(burst.on_time_response(&conn, reply));
    burst.loop(&conn, NOW_MS, true, false);
    ASSERT_EQ(conn.sent_binary_.size(), 2U);
    const int64_t echo = sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.at(1));
    // The whole interval is still left for the last message; its share is less.
    constexpr int64_t SHARE_MS = INTERVAL_MS / (SIZE + 1);
    (void) burst.loop(&conn, NOW_MS + SHARE_MS - 1, true, false);
    EXPECT_TRUE(burst.burst_running()) << "loop() gave up before the message's share passed";
    (void) burst.loop(&conn, NOW_MS + SHARE_MS, true, false);
    EXPECT_FALSE(burst.burst_running()) << "loop() did not give up once the share passed";
    ASSERT_EQ(conn.sent_binary_.size(), 2U) << "a message after the burst's last";

    EXPECT_FALSE(conn.claim_time_frame(echo).has_value());
    TimeResponse late;
    late.max_error = 50;
    late.client_transmitted = echo;
    EXPECT_FALSE(burst.on_time_response(&conn, late))
        << "counted, the late reply would count past the burst its retirement dropped";
}

// A reply the protocol task has not yet read when its message's wait passes (its receive pass
// left messages in the ring or a fallback buffer) may have arrived in time, so loop() does not
// give up on the message while that backlog stands, and the reply, once read, completes a valid
// burst. The next burst's start still ends the burst, backlog or not. Control: with no backlog
// the message is given up at its deadline and its reply, read after, counts for nothing. Every
// message before the last is answered at once.
TEST(TimeBurst, AReplyStillUnreadAtItsDeadlineCounts) {
    constexpr int64_t NOW_MS = 1'000'000;
    constexpr int64_t INTERVAL_MS = SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
    constexpr uint8_t SIZE = SendspinClientConfig::MIN_BURST_SIZE;
    constexpr int64_t SHARE_MS = INTERVAL_MS / (SIZE + 1);
    struct Row {
        const char* name;
        bool backlog;
        int64_t check_ms;  ///< When loop() runs with the last reply still unread.
        bool expected_synced;
    };
    const Row rows[] = {
        {"Control: no backlog at the deadline", false, NOW_MS + SHARE_MS, false},
        {"a backlog at the deadline", true, NOW_MS + SHARE_MS, true},
        {"a backlog at the next burst's start", true, NOW_MS + INTERVAL_MS, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        DeferredWriteConnection conn;
        conn.set_noise_session(std::move(r->responder_session));
        conn.set_client_hello_sent(true);
        conn.set_server_hello_received(true);
        SendspinTimeBurst burst;
        burst.configure(SIZE, INTERVAL_MS);
        auto reply_to_last = [&] {
            TimeResponse reply;
            reply.max_error = 50;
            reply.timestamp = NOW_MS * 1000;  // The filter takes only a time after its last (0).
            reply.client_transmitted =
                sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.back());
            return reply;
        };

        for (int i = 0; i < SIZE - 1; ++i) {
            ASSERT_TRUE(burst.loop(&conn, NOW_MS, true, false).sent);
            ASSERT_FALSE(burst.on_time_response(&conn, reply_to_last()));
        }
        ASSERT_TRUE(burst.loop(&conn, NOW_MS, true, false).sent);
        const TimeResponse last = reply_to_last();
        (void) burst.loop(&conn, row.check_ms, true, row.backlog);
        (void) burst.on_time_response(&conn, last);

        EXPECT_EQ(conn.is_time_synced(), row.expected_synced);
    }
}

// messaging.md "Clock Synchronization": a burst is valid when it has at least 8 messages and none
// of its replies timed out, and only a valid burst feeds the filter. A reply that does not arrive
// within its message's wait, or a message the connection does not send, ends the burst there, and
// so does the next burst falling due; such a burst reports no completion, feeds the filter nothing,
// leaves the connection up and brings the next burst forward to the per-message wait after its
// end (one the next burst ended opens that one at once, which sends its first message). Every
// answered message is answered at once. The Control row's burst is answered in full.
TEST(TimeBurst, OnlyAValidBurstFeedsTheFilter) {
    constexpr int64_t START_MS = 1'000'000;
    constexpr int64_t INTERVAL_MS = SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
    constexpr uint8_t SIZE = SendspinClientConfig::DEFAULT_BURST_SIZE;
    constexpr int64_t SHARE_MS = INTERVAL_MS / (SIZE + 1);
    enum class End : uint8_t { ANSWERED, TIMED_OUT, NOT_SENT, NEXT_BURST };
    struct Row {
        const char* name;
        End end;
        int answers;                   ///< Messages answered before the burst ends.
        size_t expected_frames;        ///< Written by the burst and any it opens at its end.
        int64_t expected_next_due_ms;  ///< From the burst's end.
    };
    const Row rows[] = {
        {"Control: every reply arrives", End::ANSWERED, SIZE, SIZE, INTERVAL_MS},
        {"the last reply times out", End::TIMED_OUT, SIZE - 1, SIZE, SHARE_MS},
        {"a middle reply times out, and the burst sends no more", End::TIMED_OUT, 3, 4, SHARE_MS},
        {"the first message is not sent", End::NOT_SENT, 0, 0, SHARE_MS},
        {"the next burst falls due before the last reply", End::NEXT_BURST, SIZE - 1, SIZE + 1,
         INTERVAL_MS},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        DeferredWriteConnection conn;
        std::optional<LoopbackResult> r;
        if (row.end != End::NOT_SENT) {  // No Noise session refuses every send.
            r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
            ASSERT_TRUE(r.has_value());
            conn.set_noise_session(std::move(r->responder_session));
        }
        conn.set_client_hello_sent(true);
        conn.set_server_hello_received(true);
        SendspinTimeBurst burst;
        burst.configure(SIZE, INTERVAL_MS);

        TimeBurstResult result = burst.loop(&conn, START_MS, true, false);
        for (int i = 0; i < row.answers; ++i) {
            TimeResponse reply;
            reply.max_error = 50;
            reply.timestamp = START_MS * 1000;  // The filter takes only a time after its last (0).
            reply.client_transmitted =
                sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.back());
            if (!burst.on_time_response(&conn, reply)) {
                result = burst.loop(&conn, START_MS, true, false);
            }
        }
        int64_t end_ms = START_MS;
        if (row.end == End::TIMED_OUT) {
            end_ms += burst.ms_until_due(START_MS);
        } else if (row.end == End::NEXT_BURST) {
            end_ms += INTERVAL_MS;
        }
        if (row.end != End::NOT_SENT) {
            result = burst.loop(&conn, end_ms, true, false);
        }

        EXPECT_EQ(result.burst_completed, row.end == End::ANSWERED);
        EXPECT_EQ(conn.sent_binary_.size(), row.expected_frames);
        EXPECT_EQ(conn.is_time_synced(), row.end == End::ANSWERED);
        EXPECT_TRUE(next_burst_due_at(burst, end_ms + row.expected_next_due_ms));
        EXPECT_FALSE(conn.inbound_gate().is_detached()) << "the burst's end closed the connection";
    }
}

// After a burst that is not valid the next opens after the retry delay when that is sooner than
// its schedule: the per-message wait (500 ms here) after the first, doubled after each further
// one in a row until the schedule is sooner, and the per-message wait again after a valid burst.
// So a lost reply costs its wait plus one retry delay, a server that never answers is retried
// sooner at first and then settles at the schedule's pace, and a send that keeps failing waits
// rather than re-ticking at once. The burst is
// driven at each time ms_until_due() names, each answered burst's replies arrive at once, and the
// times bursts open are recorded from the first. The Control row answers every burst.
TEST(TimeBurst, ABurstThatIsNotValidBringsTheNextForward) {
    constexpr int64_t START_MS = 1'000'000;
    // Not the defaults, which the burst's members start at: configure() must set the delay.
    constexpr int64_t INTERVAL_MS = 4500;
    constexpr uint8_t SIZE = 8;
    static_assert(INTERVAL_MS / (SIZE + 1) == 500, "the expected times below assume a 500 ms wait");
    struct Row {
        const char* name;
        bool sends;
        std::vector<bool> answered;  ///< Whether each burst in turn is answered.
        std::vector<int64_t> expected_opens_ms;
    };
    const Row rows[] = {
        {"Control: every burst answered", true, {true, true, true}, {0, 4500, 9000}},
        {"no burst answered", true, std::vector<bool>(6, false),
         {0, 1000, 2500, 5000, 9500, 14000}},
        {"a valid burst resets the delay", true, {false, false, true, false, false},
         {0, 1000, 2500, 7000, 8000}},
        {"no message sent", false, std::vector<bool>(6, false), {0, 500, 1500, 3500, 7500, 12000}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        DeferredWriteConnection conn;
        std::optional<LoopbackResult> r;
        if (row.sends) {  // No Noise session refuses every send.
            r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
            ASSERT_TRUE(r.has_value());
            conn.set_noise_session(std::move(r->responder_session));
        }
        conn.set_client_hello_sent(true);
        conn.set_server_hello_received(true);
        SendspinTimeBurst burst;
        burst.configure(SIZE, INTERVAL_MS);

        std::vector<int64_t> opens_ms;
        int64_t now_ms = START_MS;
        // Bounded, so a burst that re-ticks at once fails rather than hangs.
        for (int tick = 0; tick < 1000 && opens_ms.size() < row.expected_opens_ms.size(); ++tick) {
            const bool opening = !burst.burst_running() && burst.starts_burst(now_ms);
            if (opening) {
                opens_ms.push_back(now_ms - START_MS);
            }
            if (burst.loop(&conn, now_ms, true, false).sent) {
                // Read even when unanswered: the peer decrypts frames in the order sent.
                const int64_t echo =
                    sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.back());
                if (row.answered.at(opens_ms.size() - 1)) {
                    TimeResponse reply;
                    reply.max_error = 50;
                    reply.timestamp = now_ms * 1000;
                    reply.client_transmitted = echo;
                    (void) burst.on_time_response(&conn, reply);
                }
            }
            now_ms += burst.ms_until_due(now_ms);
        }
        EXPECT_EQ(opens_ms, row.expected_opens_ms);
    }
}

// messaging.md "Clock Synchronization" bounds how far apart consecutive bursts start, so a burst
// opens one interval after the last opened. Each message waits at most a share of the time left,
// so a burst whose replies each arrive at the end of their waits, with each tick LATE_MS behind
// its deadline, still gets every reply before the next opens. A fresh burst is due at once, even
// just after the clock's zero (an ESP clock counts from boot). The burst is driven at each time
// ms_until_due() names plus the row's lateness, on the clock loop() takes. A burst opened at the
// check sets the next one due one interval later.
TEST(TimeBurst, EachBurstOpensOneIntervalAfterTheLastOpened) {
    constexpr int64_t START_MS = 1'000'000;
    constexpr int64_t INTERVAL_MS = SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
    constexpr uint8_t SIZE = SendspinClientConfig::DEFAULT_BURST_SIZE;
    constexpr int64_t LATE_MS = 400;
    struct Row {
        const char* name;
        bool open;
        bool replies_late;  ///< Each reply arrives 1 ms before its message's wait ends.
        int64_t late_ms;
        int64_t check_ms;
        size_t expected_frames;  ///< Written before the check.
        bool expected_opens;     ///< loop() at the check opens a burst.
    };
    const Row rows[] = {
        {"Control: one interval after the last opened", true, false, 0, START_MS + INTERVAL_MS,
         SIZE, true},
        {"short of one interval after the last opened", true, false, 0, START_MS + INTERVAL_MS - 1,
         SIZE, false},
        {"replies at the end of their waits, ticked late, all arrive before the next opens", true,
         true, LATE_MS, START_MS + INTERVAL_MS, SIZE, true},
        {"a fresh burst, just after the clock's zero", false, false, 0, 5, 0, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        DeferredWriteConnection conn;
        conn.set_noise_session(std::move(r->responder_session));
        conn.set_client_hello_sent(true);
        conn.set_server_hello_received(true);
        SendspinTimeBurst burst;
        burst.configure(SIZE, INTERVAL_MS);
        if (row.open) {
            int64_t now_ms = START_MS;
            bool sent = burst.loop(&conn, now_ms, true, false).sent;
            ASSERT_TRUE(sent) << "the burst did not open";
            while (true) {
                if (sent) {
                    const int64_t wait_ms = row.replies_late ? burst.ms_until_due(now_ms) - 1 : 0;
                    if (now_ms + wait_ms >= row.check_ms) {
                        break;
                    }
                    now_ms += wait_ms;
                    TimeResponse reply;
                    reply.max_error = 50;
                    reply.timestamp = now_ms * 1000;
                    reply.client_transmitted =
                        sent_client_transmitted(r->initiator.recv_cs, conn.sent_binary_.back());
                    (void) burst.on_time_response(&conn, reply);
                }
                const int64_t step_ms = burst.ms_until_due(now_ms) + row.late_ms;
                if (now_ms + step_ms >= row.check_ms) {
                    break;
                }
                now_ms += step_ms;
                sent = burst.loop(&conn, now_ms, true, false).sent;
            }
        }
        EXPECT_EQ(conn.sent_binary_.size(), row.expected_frames);
        EXPECT_EQ(conn.is_time_synced(), row.open) << "whether the burst got every reply";
        (void) burst.loop(&conn, row.check_ms, true, false);
        EXPECT_EQ(next_burst_due_at(burst, row.check_ms + INTERVAL_MS), row.expected_opens);
    }
}

// client/time is sent only over the Noise transport, which every operational connection has.
TEST(NoiseTransport, TimeMessageNeedsTheNoiseTransport) {
    DeferredWriteConnection conn;
    EXPECT_EQ(conn.send_time_message(), 0);
    EXPECT_TRUE(conn.sent_text_.empty());
    EXPECT_TRUE(conn.sent_binary_.empty());
}

// ============================================================================
// Send failures
// ============================================================================

// A send that fails from the encrypt on closes the connection without a goodbye
// (connection.md "Failure Handling"), and every later send is refused before its encrypt. A
// refusal before the encrypt leaves the connection up, and its next frame decrypts on the peer.
// A detached connection or a closed transport is not closed again, and its next send is still
// refused. A lent message's item goes back to the ring on every row that sends one. The encrypt
// fails by exhausting the send nonce, the one failure a live session can meet. The transport's
// frame_sink_ is removed for one send, a refusal before the encrypt that send_json() cannot
// otherwise meet.
TEST(NoiseTransport, OnlyASendFailureAfterTheEncryptClosesTheConnection) {
    enum class Send : uint8_t {
        SINGLE,
        OVERSIZED_JSON,
        OVERFLOWED_JSON,
        NO_FRAME_SINK,
        ENCRYPT_FAILS,
        LENT,
        FRAGMENT_TYPED_LENT,
    };
    struct Row {
        const char* name;
        Send send;
        int writes_before_refusal;
        bool detached_first;
        bool transport_closed_first;
        SsErr expected;
        bool desynced;
        bool detached;
        int closes;
    };
    const Row rows[] = {
        {"Control: the write succeeds", Send::SINGLE, -1, false, false, SsErr::OK, false, false,
         0},
        {"the write fails", Send::SINGLE, 0, false, false, SsErr::FAIL, true, true, 1},
        {"refused before the encrypt: no frame sink", Send::NO_FRAME_SINK, -1, false, false,
         SsErr::INVALID_STATE, false, false, 0},
        {"refused before the encrypt: a JSON message longer than one frame", Send::OVERSIZED_JSON,
         -1, false, false, SsErr::NO_MEM, false, false, 0},
        {"refused before the encrypt: a JSON document that overflowed its allocator",
         Send::OVERFLOWED_JSON, -1, false, false, SsErr::NO_MEM, false, false, 0},
        {"the write fails on a detached connection", Send::SINGLE, 0, true, false, SsErr::FAIL,
         true, true, 0},
        {"the write is refused by a closed transport", Send::SINGLE, -1, false, true,
         SsErr::INVALID_STATE, true, false, 0},
        {"the encrypt fails", Send::ENCRYPT_FAILS, -1, false, false, SsErr::FAIL, true, true, 1},
        {"Control: a lent message is written", Send::LENT, -1, false, false, SsErr::OK, false,
         false, 0},
        {"a lent message's write fails", Send::LENT, 0, false, false, SsErr::FAIL, true, true, 1},
        {"refused before the encrypt: a fragment-typed lent message", Send::FRAGMENT_TYPED_LENT,
         -1, false, false, SsErr::FAIL, false, false, 0},
        {"refused before the encrypt: a lent message on a detached connection", Send::LENT, 0,
         true, false, SsErr::INVALID_STATE, false, true, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        FailingWriteConnection conn;
        NoiseCipherState* send_cs = r->responder_session->send_cipher_;
        conn.set_noise_session(std::move(r->responder_session));
        conn.writes_before_refusal = row.writes_before_refusal;
        TestOutboundRing lent(64);
        if (row.detached_first) {
            conn.detach_inbound();
        }
        if (row.transport_closed_first) {
            conn.lose_transport();
        }

        // A refusal before the encrypt, or a failed encrypt, leaves the plaintext staged: it must be
        // wiped, as a client/pair-finalize there carries the long-term PSK.
        const std::string state_json = R"({"type":"client/state"})";
        auto staged_is_wiped = [&conn, &state_json]() {
            const uint8_t* staged = conn.noise_transport_.send_buf_.data();
            return std::all_of(staged, staged + 1 + state_json.size(),
                               [](uint8_t b) { return b == 0; });
        };
        SsErr err = SsErr::OK;
        switch (row.send) {
            case Send::SINGLE:
                err = conn.send_json(json_doc(R"({"type":"client/state"})"));
                break;
            case Send::OVERSIZED_JSON:
                err = conn.send_json(json_doc_of_length(MAX_TRANSPORT_PLAINTEXT));
                break;
            case Send::OVERFLOWED_JSON: {
                RefusingAllocator refusing;
                JsonDocument doc(&refusing);
                doc["type"] = "client/state";
                ASSERT_TRUE(doc.overflowed());
                err = conn.send_json(doc);
                break;
            }
            case Send::NO_FRAME_SINK: {
                NoiseTransport::FrameSink sink = std::move(conn.noise_transport_.frame_sink_);
                conn.noise_transport_.frame_sink_ = nullptr;
                err = conn.send_json(json_doc(state_json));
                conn.noise_transport_.frame_sink_ = std::move(sink);
                EXPECT_TRUE(staged_is_wiped()) << "the refused message was left staged";
                break;
            }
            case Send::ENCRYPT_FAILS:
                ASSERT_EQ(noise_cipherstate_set_nonce(send_cs, UINT64_MAX), NOISE_ERROR_NONE);
                err = conn.send_json(json_doc(state_json));
                EXPECT_TRUE(staged_is_wiped()) << "the unencrypted message was left staged";
                break;
            case Send::LENT:
            case Send::FRAGMENT_TYPED_LENT: {
                const std::vector<uint8_t> message = {
                    static_cast<uint8_t>(row.send == Send::LENT ? SENDSPIN_BINARY_PLAYER_AUDIO
                                                                : MSG_TYPE_FRAGMENT),
                    0xAA};
                void* item = lent.take_filled(message);
                ASSERT_NE(item, nullptr);
                err = conn.send_app_binary_lent(lent.ring, item, lent.capacity, message.size());
                EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT)
                    << "the lent item did not come back";
                break;
            }
        }
        EXPECT_EQ(err, row.expected) << "err=" << static_cast<int>(err);
        EXPECT_EQ(conn.noise_transport_.is_send_desynced(), row.desynced);
        EXPECT_EQ(conn.inbound_gate().is_detached(), row.detached);
        EXPECT_EQ(conn.close_transport_now_calls_, row.closes);
        EXPECT_TRUE(conn.disconnect_calls_.empty()) << "a goodbye was attempted";

        // The next send: refused once desynced, otherwise authenticated by the peer.
        const size_t frames_before = conn.sent_binary_.size();
        conn.writes_before_refusal = -1;
        const SsErr next = conn.send_json(json_doc(R"({"type":"client/goodbye"})"));
        if (row.desynced) {
            EXPECT_EQ(next, SsErr::INVALID_STATE);
            EXPECT_EQ(conn.sent_binary_.size(), frames_before)
                << "a frame went out after the failure";
            EXPECT_EQ(conn.inbound_gate().is_detached(), row.detached) << "the gate moved";
            EXPECT_EQ(conn.close_transport_now_calls_, row.closes) << "closed a second time";
        } else {
            ASSERT_EQ(next, SsErr::OK);
            ASSERT_GT(conn.sent_binary_.size(), frames_before);
            for (size_t i = 0; i < conn.sent_binary_.size(); ++i) {
                EXPECT_FALSE(raw_decrypt(r->initiator.recv_cs, conn.sent_binary_[i]).empty())
                    << "frame " << i << " does not authenticate on the peer";
            }
        }
    }
}

// send_binary_lent() encrypts the message where it lies and lends its item to the transport, and
// the item comes back to the ring on every path: from the default send_lent_frame() after the
// write (the item is still out while the write runs), or from send_binary_lent() itself on a
// refusal before the encrypt or a failed encrypt. A failed encrypt (the send nonce exhausted) or a
// failed write desynchronizes the send, and the next lent send is refused with its item returned;
// after any other row the next lent frame authenticates.
TEST(NoiseTransport, ALentBinarySendReturnsItsItemOnEveryPath) {
    enum class Case : uint8_t {
        SENT,
        EMPTY,
        OVER_ONE_FRAME,
        FRAGMENT_TYPED,
        NO_TAG_ROOM,
        OVER_CAPACITY,
        NO_SESSION,
        NONCE_EXHAUSTED,
        WRITE_FAILS,
    };
    struct Row {
        const char* name;
        Case c;
        SsErr expected;
        bool desynced;
        bool written;
    };
    const Row rows[] = {
        {"Control: the frame is written", Case::SENT, SsErr::OK, false, true},
        {"an empty message", Case::EMPTY, SsErr::FAIL, false, false},
        {"a message longer than one frame", Case::OVER_ONE_FRAME, SsErr::FAIL, false, false},
        {"a fragment-typed message", Case::FRAGMENT_TYPED, SsErr::FAIL, false, false},
        {"an item without the tag room", Case::NO_TAG_ROOM, SsErr::FAIL, false, false},
        {"a message longer than the item", Case::OVER_CAPACITY, SsErr::FAIL, false, false},
        {"no session", Case::NO_SESSION, SsErr::INVALID_STATE, false, false},
        {"the encrypt fails: the send nonce is exhausted", Case::NONCE_EXHAUSTED, SsErr::FAIL, true,
         false},
        {"the write fails", Case::WRITE_FAILS, SsErr::FAIL, true, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        std::vector<uint8_t> message(row.c == Case::OVER_ONE_FRAME ? MAX_TRANSPORT_PLAINTEXT + 1
                                                                   : 6);
        for (size_t i = 0; i < message.size(); ++i) {
            message[i] = static_cast<uint8_t>(i * 7);
        }
        message[0] =
            row.c == Case::FRAGMENT_TYPED ? MSG_TYPE_FRAGMENT : SENDSPIN_BINARY_PLAYER_AUDIO;
        const size_t len = row.c == Case::EMPTY ? 0 : message.size();
        TestOutboundRing lent(message.size() + AEAD_TAG_SIZE);

        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        NoiseCipherState* send_cs = r->responder_session->send_cipher_;
        FailingWriteConnection conn;
        if (row.c != Case::NO_SESSION) {
            conn.set_noise_session(std::move(r->responder_session));
        }
        if (row.c == Case::NONCE_EXHAUSTED) {
            ASSERT_EQ(noise_cipherstate_set_nonce(send_cs, UINT64_MAX), NOISE_ERROR_NONE);
        }
        conn.writes_before_refusal = row.c == Case::WRITE_FAILS ? 0 : -1;

        size_t capacity = lent.capacity;
        if (row.c == Case::NO_TAG_ROOM) {
            capacity = len + AEAD_TAG_SIZE - 1;
        } else if (row.c == Case::OVER_CAPACITY) {
            capacity = len - 1;
        }
        int writes = 0;
        size_t free_during_write = 0;
        conn.during_write = [&] {
            ++writes;
            free_during_write = lent.free_items();
        };
        void* item = lent.take_filled(message);
        ASSERT_NE(item, nullptr);
        const SsErr err = conn.noise_transport_.send_binary_lent(lent.ring, item, capacity, len);
        conn.during_write = nullptr;
        EXPECT_EQ(err, row.expected) << "err=" << static_cast<int>(err);
        EXPECT_EQ(writes, row.written ? 1 : 0);
        if (row.written) {
            EXPECT_EQ(free_during_write, OUTBOUND_RING_ITEM_COUNT - 1)
                << "the item was returned before its write";
        }
        EXPECT_EQ(conn.noise_transport_.is_send_desynced(), row.desynced);
        EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT) << "the item did not come back";
        if (row.expected == SsErr::OK) {
            ASSERT_EQ(conn.sent_binary_.size(), 1U);
            EXPECT_EQ(raw_decrypt(r->initiator.recv_cs, conn.sent_binary_[0]), message);
        } else {
            EXPECT_TRUE(conn.sent_binary_.empty()) << "a refused message reached the wire";
        }

        if (!row.desynced && row.c != Case::NO_SESSION) {
            // The next lent frame authenticates, so no refusal spent a nonce.
            const std::vector<uint8_t> next = {SENDSPIN_BINARY_PLAYER_AUDIO, 0x42};
            const size_t frames_before = conn.sent_binary_.size();
            void* next_item = lent.take_filled(next);
            ASSERT_NE(next_item, nullptr);
            ASSERT_EQ(conn.noise_transport_.send_binary_lent(lent.ring, next_item, lent.capacity,
                                                             next.size()),
                      SsErr::OK);
            ASSERT_EQ(conn.sent_binary_.size(), frames_before + 1);
            EXPECT_EQ(raw_decrypt(r->initiator.recv_cs, conn.sent_binary_.back()), next);
            EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT);
        } else if (row.desynced) {
            // A desynced send refuses the next lent frame and returns its item.
            const std::vector<uint8_t> next = {SENDSPIN_BINARY_PLAYER_AUDIO, 0x42};
            const size_t frames_before = conn.sent_binary_.size();
            void* next_item = lent.take_filled(next);
            ASSERT_NE(next_item, nullptr);
            EXPECT_EQ(conn.noise_transport_.send_binary_lent(lent.ring, next_item, lent.capacity,
                                                             next.size()),
                      SsErr::INVALID_STATE);
            EXPECT_EQ(conn.sent_binary_.size(), frames_before) << "a refused frame was written";
            EXPECT_EQ(lent.free_items(), OUTBOUND_RING_ITEM_COUNT) << "the item did not come back";
        }
    }
}

// A send that fails after its encrypt drops its connection in its own tick, once and without a
// goodbye, from each protocol-task step that sends: the commands, the client/state pass, the time
// bursts (after step 6, so step 10 drops it) and a release's goodbye. The test thread plays the
// protocol task and the main loop; the stopped task's final tick took the client/state start()
// published, before the stand-in was installed. In the Control row every send goes out and the
// peer authenticates every frame in order. Reached, since no public call installs a stand-in
// admitted connection over a live Noise session: SendspinClient's connection_manager_,
// protocol_task_ (stopped), json_arena_ (for the stand-in's goodbye) and protocol_tick();
// ConnectionManager::install_admitted() and liveness_timeout_us_ (off, so the stand-in's silence
// does not close it); SendspinTimeBurst::next_burst_due_time_ (a burst due only in the row
// that sends client/time); and the controller's impl_, whose supported_commands it seeds,
// stamped with its cleanup_generation, so a send_command() is queued.
TEST(NoiseTransport, ASendFailureAfterTheEncryptDropsTheConnectionInItsTick) {
    enum class Site : uint8_t { NONE, TIME, CLIENT_STATE, CONTROLLER, GOODBYE };
    struct Row {
        const char* name;
        Site site;
    };
    const Row rows[] = {
        {"Control: every send succeeds", Site::NONE},
        {"client/time", Site::TIME},
        {"client/state", Site::CLIENT_STATE},
#ifdef SENDSPIN_ENABLE_CONTROLLER
        {"a controller command", Site::CONTROLLER},
#endif
        {"the goodbye of a disconnect()", Site::GOODBYE},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        auto r = run_loopback_handshake(std::string(NOISE_SUITE_CHACHAPOLY));
        ASSERT_TRUE(r.has_value());
        TestNetworkProvider network;
        SendspinClientConfig config;
        config.name = "Send Failure Test Client";
        config.server_port = 0;
        SendspinClient client(config);
        client.set_network_provider(&network);
#ifdef SENDSPIN_ENABLE_CONTROLLER
        ControllerRole& controller = client.add_controller();
#endif
        ASSERT_TRUE(client.start());
        client.protocol_task_->stop();
        ConnectionManager& manager = *client.connection_manager_;
        manager.liveness_timeout_us_ = 0;

        auto conn = std::make_shared<FailingWriteConnection>();
        conn->set_json_arena(*client.json_arena_);
        conn->set_noise_session(std::move(r->responder_session));
        conn->set_client_hello_sent(true);
        conn->set_server_hello_received(true);
        conn->apply_server_activate({SendspinActivity::PLAYBACK}, ActiveRoles{"controller@v1"},
                                    std::nullopt, std::nullopt);
        // A clock measurement, which the client/state waits for.
        conn->time_filter().update(0, 1000, platform_time_us());
        // Not due until the row opens it, so only the row's own site sends.
        conn->time_burst().next_burst_due_time_ =
            platform_time_us() / 1000 + SendspinClientConfig::DEFAULT_BURST_INTERVAL_MS;
        manager.install_admitted(conn, role_mask_bit(SendspinRole::CONTROLLER));

        const bool time = row.site == Site::TIME || row.site == Site::NONE;
        if (time) {
            // The burst asks for the high-performance hold, which the main loop grants.
            conn->time_burst().next_burst_due_time_ = 0;
            (void) client.protocol_tick();
            client.loop();
        }
        if (row.site != Site::NONE) {
            conn->writes_before_refusal = 0;
        }
        if (row.site == Site::CLIENT_STATE || row.site == Site::NONE) {
            client.set_available(false);
        }
#ifdef SENDSPIN_ENABLE_CONTROLLER
        if (row.site == Site::CONTROLLER || row.site == Site::NONE) {
            controller.impl_->supported_commands =
                (controller.impl_->cleanup_generation.load() << 16) |
                (1U << static_cast<uint8_t>(SendspinControllerCommand::PLAY));
            ASSERT_TRUE(controller.send_command({.command = SendspinControllerCommand::PLAY}));
        }
#endif
        if (row.site == Site::GOODBYE) {
            client.disconnect(SendspinGoodbyeReason::USER_REQUEST);
        }
        (void) client.protocol_tick();

        const bool dropped = row.site != Site::NONE;
        EXPECT_EQ(manager.find_admitted(conn.get()) == nullptr, dropped);
        EXPECT_EQ(conn->refused_writes, dropped ? 1 : 0)
            << "a frame was encrypted after the failed one";
        EXPECT_EQ(conn->close_transport_now_calls_, dropped ? 1 : 0);
        const std::vector<SendspinGoodbyeReason> goodbyes =
            row.site == Site::GOODBYE
                ? std::vector<SendspinGoodbyeReason>{SendspinGoodbyeReason::USER_REQUEST}
                : std::vector<SendspinGoodbyeReason>{};
        EXPECT_EQ(conn->disconnect_calls_, goodbyes);
        if (!dropped) {
            // A client/state and a client/time, behind a client/command.
            size_t expected_frames = 2;
#ifdef SENDSPIN_ENABLE_CONTROLLER
            ++expected_frames;
#endif
            EXPECT_EQ(conn->sent_binary_.size(), expected_frames);
            for (size_t i = 0; i < conn->sent_binary_.size(); ++i) {
                EXPECT_FALSE(raw_decrypt(r->initiator.recv_cs, conn->sent_binary_[i]).empty())
                    << "frame " << i << " does not authenticate on the peer";
            }
        }

        manager.close_admission();
        (void) client.protocol_tick();
        client.stop();
    }
}

// ============================================================================
// Inbound receive path: what a transport hands the protocol task
// ============================================================================

namespace {

// A TestConnection wired to its own inbound ring and an unstarted protocol task (whose wake is
// then a no-op), as the connection manager wires a real one.
struct InboundHarness {
    InboundHarness() {
        create_test_ring(this->ring);
        this->conn.attach_inbound(&this->ring, &this->task);
    }

    // Over a ring of `ring_bytes`, which sets the longest message it takes.
    explicit InboundHarness(size_t ring_bytes) {
        EXPECT_TRUE(this->ring.create(ring_bytes, MemoryLocation::PREFER_EXTERNAL));
        this->conn.attach_inbound(&this->ring, &this->task);
    }

    // Receives one complete message as a single-frame transport does.
    TestConnection::InboundRoute receive(const std::vector<uint8_t>& bytes) {
        const TestConnection::InboundTarget target =
            this->conn.begin_inbound_message(bytes.size(), /*is_text=*/false);
        if (target.route == TestConnection::InboundRoute::RECEIVE) {
            std::memcpy(target.data, bytes.data(), bytes.size());
            this->conn.end_inbound_message(true, platform_time_us());
        }
        return target.route;
    }

    InboundRing ring;
    ProtocolTask task{1};
    TestConnection conn;
};

}  // namespace

// The fallback buffer holds one message at a time, and the transport may not overwrite the one in
// flight before the protocol task has consumed it. An unadmitted connection, which never writes
// into the shared ring, waits up to InboundGate::WRITABLE_WAIT_MS for that and is then closed
// rather than parking the transport thread. An admitted connection's message longer than the ring
// takes waits only INBOUND_ACQUIRE_TIMEOUT_MS, as a ring acquire does, and then closes the
// connection too: a frame never received and decrypted would leave the Noise receive nonce
// behind. Either way the message in flight is kept. The Control rows consume the first message in
// time. The two rows that leave the first message pending wait out those bounds (about 600 ms
// together): the bound running out is the behavior under test.
TEST(InboundReceive, TheFallbackBufferHandsOverOneMessageAtATime) {
    struct Row {
        const char* name;
        bool admitted;
        bool consume_first;
        TestConnection::InboundRoute second_route;
    };
    const Row rows[] = {
        {"Control: unadmitted, consumed before the next arrives", false, true,
         TestConnection::InboundRoute::RECEIVE},
        {"unadmitted, the next arrives while the first is pending", false, false,
         TestConnection::InboundRoute::CLOSE},
        {"Control: admitted, consumed before the next arrives", true, true,
         TestConnection::InboundRoute::RECEIVE},
        {"admitted, the next arrives while the first is pending", true, false,
         TestConnection::InboundRoute::CLOSE},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        // A ring sized for JSON, so an admitted connection's longer messages take the buffer.
        InboundHarness h(inbound_ring_min_storage_bytes(INBOUND_JSON_MESSAGE_BYTES));
        h.conn.set_admitted(row.admitted);
        const size_t len = row.admitted ? h.ring.max_message_bytes() + 1 : 3;
        const std::vector<uint8_t> first(len, 0x01);
        const std::vector<uint8_t> second(len, 0x0A);

        ASSERT_EQ(h.receive(first), TestConnection::InboundRoute::RECEIVE);
        size_t taken_len = 0;
        EXPECT_EQ(h.ring.take(&taken_len, 0), nullptr) << "the message was written into the ring";
        EXPECT_FALSE(h.conn.inbound_gate().may_write()) << "the first message is in flight";

        InboundMessage pending;
        ASSERT_TRUE(h.conn.pending_message(pending));
        if (row.consume_first) {
            h.conn.consume_pending_message();
        }

        EXPECT_EQ(h.receive(second), row.second_route);
        ASSERT_TRUE(h.conn.pending_message(pending));
        const std::vector<uint8_t>& expected = row.consume_first ? second : first;
        EXPECT_EQ(std::vector<uint8_t>(pending.data, pending.data + pending.len), expected)
            << "the message in flight was overwritten or lost";
        const bool closed = row.second_route == TestConnection::InboundRoute::CLOSE;
        EXPECT_EQ(h.conn.close_transport_now_calls_, closed ? 1 : 0);
        EXPECT_EQ(h.conn.inbound_gate().is_detached(), closed);
    }
}

// An admitted connection's message that finds no ring item within INBOUND_ACQUIRE_TIMEOUT_MS
// closes the connection rather than being dropped: a frame never received and decrypted would
// leave the Noise receive nonce behind. Messages of the longest size the ring takes arrive with
// nothing taken until one finds no room; the Control row takes and returns each item, as the
// protocol task does, so the ring never fills. The closing row waits out the bound once (about
// 200 ms): the bound running out is the behavior under test.
TEST(InboundReceive, AnAdmittedMessageWithNoRingSpaceClosesTheConnection) {
    struct Row {
        const char* name;
        bool take_each;
        TestConnection::InboundRoute last_route;
    };
    const Row rows[] = {
        {"Control: each item taken before the next arrives", true,
         TestConnection::InboundRoute::RECEIVE},
        {"nothing taken until the ring is full", false, TestConnection::InboundRoute::CLOSE},
    };
    constexpr int MAX_MESSAGES = 8;
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h(inbound_ring_min_storage_bytes(INBOUND_JSON_MESSAGE_BYTES));
        h.conn.set_admitted(true);
        const std::vector<uint8_t> message(h.ring.max_message_bytes(), 0x5A);
        TestConnection::InboundRoute route = TestConnection::InboundRoute::RECEIVE;
        int received = 0;
        for (; received < MAX_MESSAGES; ++received) {
            route = h.receive(message);
            if (route != TestConnection::InboundRoute::RECEIVE) {
                break;
            }
            if (row.take_each) {
                size_t taken_len = 0;
                void* item = h.ring.take(&taken_len, 0);
                ASSERT_NE(item, nullptr) << "message " << received << " never reached the ring";
                h.conn.inbound_gate().note_item_taken();
                h.ring.return_item(item);
            }
        }
        EXPECT_EQ(route, row.last_route) << "after " << received << " messages";
        const bool closed = row.last_route == TestConnection::InboundRoute::CLOSE;
        EXPECT_EQ(h.conn.close_transport_now_calls_, closed ? 1 : 0);
        EXPECT_EQ(h.conn.inbound_gate().is_detached(), closed);
    }
}

// A message larger than the cap in force closes the connection: before admission that is
// InboundGate::PRE_ADMISSION_MESSAGE_BYTES, after it one Noise frame (INBOUND_MAX_MESSAGE_BYTES).
// No conforming peer sends either, and the transport learns the length before receiving a byte.
// An empty message, which no phase of the connection accepts, closes it in either state too.
// The pre-admission cap is judged once the message still pending is consumed, since that message
// may be the server/activate that admits the connection: the behind-admission row leaves a
// message pending and has a second thread admit the connection and consume it, as the protocol
// task's activation does, while the over-cap message waits. The thread sleeps first so the
// transport is likely waiting already; if it is not, the message finds the connection admitted
// and the row still passes.
TEST(InboundReceive, AMessageOverTheCapInForceClosesTheConnection) {
    struct Row {
        const char* name;
        bool admitted;
        bool admitted_behind_pending;
        size_t len;
        TestConnection::InboundRoute route;
    };
    const Row rows[] = {
        {"Control: pre-admission, at the cap", false, false,
         InboundGate::PRE_ADMISSION_MESSAGE_BYTES, TestConnection::InboundRoute::RECEIVE},
        {"pre-admission, one byte over", false, false, InboundGate::PRE_ADMISSION_MESSAGE_BYTES + 1,
         TestConnection::InboundRoute::CLOSE},
        {"one byte over behind the pending message that admits it", false, true,
         InboundGate::PRE_ADMISSION_MESSAGE_BYTES + 1, TestConnection::InboundRoute::RECEIVE},
        {"Control: pre-admission, one byte", false, false, 1, TestConnection::InboundRoute::RECEIVE},
        {"pre-admission, zero length", false, false, 0, TestConnection::InboundRoute::CLOSE},
        {"admitted, zero length", true, false, 0, TestConnection::InboundRoute::CLOSE},
        {"Control: admitted, one Noise frame", true, false, INBOUND_MAX_MESSAGE_BYTES,
         TestConnection::InboundRoute::RECEIVE},
        {"admitted, one byte over a Noise frame", true, false, INBOUND_MAX_MESSAGE_BYTES + 1,
         TestConnection::InboundRoute::CLOSE},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(row.admitted);
        std::thread activation;
        if (row.admitted_behind_pending) {
            ASSERT_EQ(h.receive(std::vector<uint8_t>(3, 0x01)),
                      TestConnection::InboundRoute::RECEIVE);
            activation = std::thread([&h] {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                h.conn.set_admitted(true);
                h.conn.consume_pending_message();
            });
        }

        EXPECT_EQ(h.receive(std::vector<uint8_t>(row.len, 0x5A)), row.route);
        if (activation.joinable()) {
            activation.join();
        }
        const bool closed = row.route == TestConnection::InboundRoute::CLOSE;
        EXPECT_EQ(h.conn.close_transport_now_calls_, closed ? 1 : 0);
        EXPECT_EQ(h.conn.inbound_gate().is_detached(), closed)
            << "a closed connection must stop dispatching what it already received";
    }
}

// A message split across WebSocket frames is assembled in the connection's fallback buffer and
// held to the same cap as a single-frame message, applied to its running total, so a peer cannot
// pass the cap with frames that are each under it.
TEST(InboundReceive, AMultiFrameMessageIsCappedOnItsRunningTotal) {
    struct Row {
        const char* name;
        bool admitted;
        size_t cap;
        size_t second_len;
        TestConnection::InboundRoute route;
    };
    const Row rows[] = {
        {"Control: pre-admission, total at the cap", false,
         InboundGate::PRE_ADMISSION_MESSAGE_BYTES, 10, TestConnection::InboundRoute::RECEIVE},
        {"pre-admission, total one byte over", false, InboundGate::PRE_ADMISSION_MESSAGE_BYTES,
         11, TestConnection::InboundRoute::CLOSE},
        {"Control: admitted, total at one Noise frame", true, INBOUND_MAX_MESSAGE_BYTES, 10,
         TestConnection::InboundRoute::RECEIVE},
        {"admitted, total one byte over", true, INBOUND_MAX_MESSAGE_BYTES, 11,
         TestConnection::InboundRoute::CLOSE},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(row.admitted);
        const size_t first_len = row.cap - 10;

        const TestConnection::InboundTarget first = h.conn.begin_inbound_fragment(
            first_len, /*first=*/true, /*is_text=*/false);
        ASSERT_EQ(first.route, TestConnection::InboundRoute::RECEIVE);
        std::memset(first.data, 0x11, first_len);
        h.conn.end_inbound_fragment(first_len, /*last=*/false, platform_time_us());

        const TestConnection::InboundTarget second = h.conn.begin_inbound_fragment(
            row.second_len, /*first=*/false, /*is_text=*/false);
        EXPECT_EQ(second.route, row.route);
        EXPECT_EQ(h.conn.close_transport_now_calls_,
                  row.route == TestConnection::InboundRoute::CLOSE ? 1 : 0);
        if (second.route != TestConnection::InboundRoute::RECEIVE) {
            continue;
        }
        std::memset(second.data, 0x22, row.second_len);
        h.conn.end_inbound_fragment(row.second_len, /*last=*/true, platform_time_us());

        // The whole message reaches the protocol task: in a ring item once admitted (the one
        // copy this path costs), as the pending message before.
        size_t len = 0;
        if (row.admitted) {
            void* item = h.ring.take(&len, 0);
            ASSERT_NE(item, nullptr);
            h.conn.inbound_gate().note_item_taken();
            h.ring.return_item(item);
        } else {
            InboundMessage pending;
            ASSERT_TRUE(h.conn.pending_message(pending));
            len = pending.len;
        }
        EXPECT_EQ(len, row.cap);
    }
}

// A message split across WebSocket frames whose frames are all empty closes the connection, as an
// empty single-frame message does, in either admission state. Control: a one-byte total.
TEST(InboundReceive, AnEmptyMultiFrameMessageClosesTheConnection) {
    struct Row {
        const char* name;
        bool admitted;
        size_t second_len;
    };
    const Row rows[] = {
        {"pre-admission, empty", false, 0},
        {"Control: pre-admission, one byte", false, 1},
        {"admitted, empty", true, 0},
        {"Control: admitted, one byte", true, 1},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(row.admitted);

        ASSERT_EQ(h.conn.begin_inbound_fragment(0, /*first=*/true, /*is_text=*/false).route,
                  TestConnection::InboundRoute::RECEIVE);
        h.conn.end_inbound_fragment(0, /*last=*/false, platform_time_us());
        const TestConnection::InboundTarget last =
            h.conn.begin_inbound_fragment(row.second_len, /*first=*/false, /*is_text=*/false);
        ASSERT_EQ(last.route, TestConnection::InboundRoute::RECEIVE);
        if (row.second_len > 0) {
            std::memset(last.data, 0x22, row.second_len);
        }
        h.conn.end_inbound_fragment(row.second_len, /*last=*/true, platform_time_us());

        const bool closes = row.second_len == 0;
        EXPECT_EQ(h.conn.close_transport_now_calls_, closes ? 1 : 0);
        EXPECT_EQ(h.conn.inbound_gate().is_detached(), closes);
    }
}

// An admitted connection's message longer than the ring takes (a ring sized for JSON, as a client
// without the player or artwork role has) is still delivered: through the fallback buffer, and in
// its place between the connection's ring items. The protocol task gets it only once the ring item
// received before it is taken, and the transport writes nothing more until it is consumed. The
// Control rows fit their ring and arrive in a ring item behind the first.
TEST(InboundReceive, AMessageLongerThanTheRingTakesArrivesInOrderThroughTheFallbackBuffer) {
    struct Row {
        const char* name;
        size_t ring_bytes;
        size_t extra_len;  // added to the ring's max_message_bytes()
        bool via_fallback;
    };
    const size_t json_ring = inbound_ring_min_storage_bytes(INBOUND_JSON_MESSAGE_BYTES);
    const Row rows[] = {
        {"Control: the longest message a JSON-sized ring takes", json_ring, 0, false},
        {"one byte longer than a JSON-sized ring takes", json_ring, 1, true},
        {"a maximal frame on a JSON-sized ring", json_ring,
         INBOUND_MAX_MESSAGE_BYTES - INBOUND_JSON_MESSAGE_BYTES, true},
        {"Control: a maximal frame on a ring sized for one", INBOUND_RING_MIN_STORAGE_BYTES, 0,
         false},
    };
    const std::vector<uint8_t> first{0x01, 0x02, 0x03};

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h(row.ring_bytes);
        h.conn.set_admitted(true);
        const std::vector<uint8_t> second(h.ring.max_message_bytes() + row.extra_len, 0x5A);

        ASSERT_EQ(h.receive(first), TestConnection::InboundRoute::RECEIVE);
        ASSERT_EQ(h.receive(second), TestConnection::InboundRoute::RECEIVE)
            << "the longer message was not delivered";
        EXPECT_EQ(h.conn.close_transport_now_calls_, 0);

        // The ring item received first comes first, whichever way the second arrived.
        InboundMessage pending;
        EXPECT_FALSE(h.conn.pending_message(pending))
            << "the fallback message overtook the ring item received before it";
        size_t len = 0;
        void* item = h.ring.take(&len, 0);
        ASSERT_NE(item, nullptr);
        EXPECT_EQ(std::vector<uint8_t>(inbound_item_bytes(item), inbound_item_bytes(item) + len),
                  first);
        h.conn.inbound_gate().note_item_taken();
        h.ring.return_item(item);

        if (row.via_fallback) {
            EXPECT_EQ(h.ring.take(&len, 0), nullptr) << "the longer message went into the ring";
            EXPECT_FALSE(h.conn.inbound_gate().may_write())
                << "the transport may overwrite the message before it is consumed";
            ASSERT_TRUE(h.conn.pending_message(pending));
            EXPECT_FALSE(pending.data >= h.ring.storage() &&
                         pending.data < h.ring.storage() + row.ring_bytes);
            EXPECT_EQ(std::vector<uint8_t>(pending.data, pending.data + pending.len), second);
            h.conn.consume_pending_message();
        } else {
            item = h.ring.take(&len, 0);
            ASSERT_NE(item, nullptr);
            EXPECT_EQ(len, second.size());
            h.conn.inbound_gate().note_item_taken();
            h.ring.return_item(item);
            EXPECT_FALSE(h.conn.pending_message(pending));
        }
        EXPECT_EQ(h.conn.inbound_gate().in_flight(), 0U);
        EXPECT_TRUE(h.conn.inbound_gate().may_write());
    }
}

// A transport that stops part-way through a message it is receiving into a ring item cannot
// cancel the acquire, so it completes the item as DISCARD: the protocol task must never be handed
// it, and the connection's in-flight count must not keep a close waiting on it.
TEST(InboundReceive, AnAbandonedRingItemIsNeverHandedToTheProtocolTask) {
    struct Row {
        const char* name;
        bool abandon;
    };
    const Row rows[] = {{"Control: received", false}, {"abandoned part-way", true}};
    const std::vector<uint8_t> bytes{0x04, 0x05, 0x06, 0x07};

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(true);

        const TestConnection::InboundTarget target =
            h.conn.begin_inbound_message(bytes.size(), /*is_text=*/false);
        ASSERT_EQ(target.route, TestConnection::InboundRoute::RECEIVE);
        ASSERT_TRUE(in_ring_storage(h.ring, target.data)) << "an admitted message skipped the ring";
        std::memcpy(target.data, bytes.data(), bytes.size() / 2);
        if (row.abandon) {
            h.conn.abandon_inbound_message();
        } else {
            std::memcpy(target.data + bytes.size() / 2, bytes.data() + bytes.size() / 2,
                        bytes.size() - bytes.size() / 2);
            h.conn.end_inbound_message(true, platform_time_us());
        }

        size_t len = 0;
        void* item = h.ring.take(&len, 0);
        EXPECT_EQ(item != nullptr, !row.abandon);
        if (item != nullptr) {
            const uint8_t* received = inbound_item_bytes(item);
            EXPECT_EQ(std::vector<uint8_t>(received, received + len), bytes);
            h.conn.inbound_gate().note_item_taken();
            h.ring.return_item(item);
        }
        EXPECT_EQ(h.conn.inbound_gate().in_flight(), 0U);
    }
}

// RFC 6455 section 5.4: a continuation frame continues an open fragmented message, and the
// fragments of one message are not interleaved with another data message. The ESP transports
// track no fragment state and pass either violation on, so the connection closes over it rather
// than append to a fallback buffer that may hold a message the protocol task is reading.
TEST(InboundReceive, AFrameOutOfFragmentSequenceClosesTheConnection) {
    // What the connection's fallback buffer holds when the second frame arrives: a pending
    // single-frame message, the first fragment of an open message, or a pending message
    // assembled from fragments.
    enum class Before : uint8_t { PENDING_SINGLE, OPEN_ASSEMBLY, PENDING_ASSEMBLED };
    enum class Second : uint8_t { CONTINUATION, SINGLE_FRAME, FIRST_FRAGMENT };
    struct Row {
        const char* name;
        Before before;
        Second second;
        TestConnection::InboundRoute route;
    };
    const Row rows[] = {
        {"Control: continuation after a first fragment", Before::OPEN_ASSEMBLY,
         Second::CONTINUATION, TestConnection::InboundRoute::RECEIVE},
        {"continuation with no fragmented message open", Before::PENDING_SINGLE,
         Second::CONTINUATION, TestConnection::InboundRoute::CLOSE},
        {"continuation after a fragmented message ended", Before::PENDING_ASSEMBLED,
         Second::CONTINUATION, TestConnection::InboundRoute::CLOSE},
        {"single-frame message inside a fragmented message", Before::OPEN_ASSEMBLY,
         Second::SINGLE_FRAME, TestConnection::InboundRoute::CLOSE},
        {"fragmented message started inside another", Before::OPEN_ASSEMBLY,
         Second::FIRST_FRAGMENT, TestConnection::InboundRoute::CLOSE},
    };
    const std::vector<uint8_t> single{0x01, 0x02, 0x03};
    const std::vector<uint8_t> first{0x11, 0x12};
    const std::vector<uint8_t> second{0x21, 0x22, 0x23, 0x24};

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;

        // An unadmitted connection's message waits in the fallback buffer for the protocol task.
        if (row.before == Before::PENDING_SINGLE) {
            ASSERT_EQ(h.receive(single), TestConnection::InboundRoute::RECEIVE);
        } else {
            const TestConnection::InboundTarget target = h.conn.begin_inbound_fragment(
                first.size(), /*first=*/true, /*is_text=*/false);
            ASSERT_EQ(target.route, TestConnection::InboundRoute::RECEIVE);
            std::memcpy(target.data, first.data(), first.size());
            h.conn.end_inbound_fragment(first.size(), row.before == Before::PENDING_ASSEMBLED,
                                        platform_time_us());
        }
        InboundMessage pending;
        const uint8_t* pending_data = nullptr;
        if (row.before != Before::OPEN_ASSEMBLY) {
            ASSERT_TRUE(h.conn.pending_message(pending));
            pending_data = pending.data;
        }

        TestConnection::InboundRoute route;
        if (row.second != Second::SINGLE_FRAME) {
            const TestConnection::InboundTarget target = h.conn.begin_inbound_fragment(
                second.size(), /*first=*/row.second == Second::FIRST_FRAGMENT,
                /*is_text=*/false);
            route = target.route;
            if (route == TestConnection::InboundRoute::RECEIVE) {
                std::memcpy(target.data, second.data(), second.size());
                h.conn.end_inbound_fragment(second.size(), /*last=*/true, platform_time_us());
            }
        } else {
            route = h.receive(second);
        }
        EXPECT_EQ(route, row.route);
        const bool closed = row.route == TestConnection::InboundRoute::CLOSE;
        EXPECT_EQ(h.conn.close_transport_now_calls_, closed ? 1 : 0);
        EXPECT_EQ(h.conn.inbound_gate().is_detached(), closed);

        if (row.before == Before::OPEN_ASSEMBLY) {
            if (!closed) {
                std::vector<uint8_t> assembled = first;
                assembled.insert(assembled.end(), second.begin(), second.end());
                ASSERT_TRUE(h.conn.pending_message(pending));
                EXPECT_EQ(std::vector<uint8_t>(pending.data, pending.data + pending.len),
                          assembled);
            }
            continue;
        }
        // The message the protocol task holds is neither moved nor overwritten.
        const std::vector<uint8_t>& held = row.before == Before::PENDING_SINGLE ? single : first;
        ASSERT_TRUE(h.conn.pending_message(pending));
        EXPECT_EQ(pending.data, pending_data) << "the pending message's buffer moved";
        EXPECT_EQ(std::vector<uint8_t>(pending.data, pending.data + pending.len), held);
    }
}

// The liveness stamp is taken when a message is complete, not when its first bytes arrive: a
// transport stalled part-way through a message holds a ring item every later item waits behind,
// and the liveness watchdog is what bounds that hold.
TEST(InboundReceive, TheLivenessStampIsTakenWhenAMessageCompletes) {
    enum class Shape : uint8_t { SINGLE_FRAME, MULTI_FRAME };
    struct Row {
        const char* name;
        bool admitted;
        bool detached;  // the transport drops the message rather than receiving it
        Shape shape;
        bool complete;  // the transport delivers the message's last bytes
        bool stamped;
    };
    const Row rows[] = {
        {"Control: admitted single frame, completed", true, false, Shape::SINGLE_FRAME, true,
         true},
        {"admitted single frame, ring item acquired and not completed", true, false,
         Shape::SINGLE_FRAME, false, false},
        {"Control: unadmitted single frame, completed", false, false, Shape::SINGLE_FRAME, true,
         true},
        {"unadmitted single frame, begun and not completed", false, false, Shape::SINGLE_FRAME,
         false, false},
        {"Control: multi-frame message, last fragment in", true, false, Shape::MULTI_FRAME, true,
         true},
        {"multi-frame message, first fragment only", true, false, Shape::MULTI_FRAME, false,
         false},
        // A dropped single frame holds nothing, so its start stands in for its completion.
        {"dropped single frame, stamped at its start", true, true, Shape::SINGLE_FRAME, false,
         true},
        {"Control: dropped multi-frame message, last fragment in", true, true, Shape::MULTI_FRAME,
         true, true},
        {"dropped multi-frame message, first fragment only", true, true, Shape::MULTI_FRAME, false,
         false},
    };
    const std::vector<uint8_t> bytes{0x31, 0x32, 0x33, 0x34};

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(row.admitted);
        if (row.detached) {
            h.conn.inbound_gate().detach();
        }
        const TestConnection::InboundRoute route = row.detached
                                                       ? TestConnection::InboundRoute::DROP
                                                       : TestConnection::InboundRoute::RECEIVE;
        ASSERT_EQ(h.conn.get_last_receive_time_us(), 0U);

        if (row.shape == Shape::SINGLE_FRAME) {
            const TestConnection::InboundTarget target =
                h.conn.begin_inbound_message(bytes.size(), /*is_text=*/false);
            ASSERT_EQ(target.route, route);
            if (target.route == TestConnection::InboundRoute::RECEIVE) {
                std::memcpy(target.data, bytes.data(), bytes.size());
                EXPECT_EQ(h.conn.get_last_receive_time_us(), 0U) << "stamped before completion";
                if (row.complete) {
                    h.conn.end_inbound_message(true, platform_time_us());
                }
            }
        } else {
            const TestConnection::InboundTarget target = h.conn.begin_inbound_fragment(
                bytes.size(), /*first=*/true, /*is_text=*/false);
            ASSERT_EQ(target.route, route);
            size_t received = 0;
            if (target.route == TestConnection::InboundRoute::RECEIVE) {
                std::memcpy(target.data, bytes.data(), bytes.size());
                received = bytes.size();
            }
            h.conn.end_inbound_fragment(received, /*last=*/false, platform_time_us());
            EXPECT_EQ(h.conn.get_last_receive_time_us(), 0U) << "stamped before completion";
            if (row.complete) {
                const TestConnection::InboundTarget last = h.conn.begin_inbound_fragment(
                    0, /*first=*/false, /*is_text=*/false);
                ASSERT_EQ(last.route, route);
                h.conn.end_inbound_fragment(0, /*last=*/true, platform_time_us());
            }
        }
        EXPECT_EQ(h.conn.get_last_receive_time_us() != 0U, row.stamped);

        // Every acquired item is completed (see InboundRing::acquire()).
        h.conn.abandon_inbound_message();
        size_t len = 0;
        while (void* item = h.ring.take(&len, 0)) {
            h.conn.inbound_gate().note_item_taken();
            h.ring.return_item(item);
        }
    }
}

// A message's receive stamp is its completion stamp on every route.
TEST(InboundReceive, AMessageIsStampedWhenItFinishesArriving) {
    enum class Shape : uint8_t { SINGLE_FRAME, MULTI_FRAME };
    struct Row {
        const char* name;
        bool admitted;  // admitted: a ring item; unadmitted: the fallback buffer
        Shape shape;
    };
    const Row rows[] = {
        {"single frame into a ring item", true, Shape::SINGLE_FRAME},
        {"single frame into the fallback buffer", false, Shape::SINGLE_FRAME},
        {"multi-frame into a ring item", true, Shape::MULTI_FRAME},
        {"multi-frame into the fallback buffer", false, Shape::MULTI_FRAME},
    };
    constexpr int64_t MIDDLE_US = 3'000;
    constexpr int64_t COMPLETE_US = 5'000;
    const std::vector<uint8_t> bytes(64, 0x42);

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        InboundHarness h;
        h.conn.set_admitted(row.admitted);

        if (row.shape == Shape::SINGLE_FRAME) {
            const TestConnection::InboundTarget target =
                h.conn.begin_inbound_message(bytes.size(), /*is_text=*/false);
            ASSERT_EQ(target.route, TestConnection::InboundRoute::RECEIVE);
            std::memcpy(target.data, bytes.data(), bytes.size());
            h.conn.end_inbound_message(true, COMPLETE_US);
        } else {
            const size_t first_len = bytes.size() / 2;
            const TestConnection::InboundTarget first = h.conn.begin_inbound_fragment(
                first_len, /*first=*/true, /*is_text=*/false);
            ASSERT_EQ(first.route, TestConnection::InboundRoute::RECEIVE);
            std::memcpy(first.data, bytes.data(), first_len);
            h.conn.end_inbound_fragment(first_len, /*last=*/false, MIDDLE_US);
            const TestConnection::InboundTarget second = h.conn.begin_inbound_fragment(
                bytes.size() - first_len, /*first=*/false, /*is_text=*/false);
            ASSERT_EQ(second.route, TestConnection::InboundRoute::RECEIVE);
            std::memcpy(second.data, bytes.data() + first_len, bytes.size() - first_len);
            h.conn.end_inbound_fragment(bytes.size() - first_len, /*last=*/true, COMPLETE_US);
        }

        if (row.admitted) {
            size_t len = 0;
            void* item = h.ring.take(&len, 0);
            ASSERT_NE(item, nullptr) << "the admitted message skipped the ring";
            EXPECT_EQ(inbound_item_header(item)->receive_time_us, COMPLETE_US);
            h.conn.inbound_gate().note_item_taken();
            h.ring.return_item(item);
        } else {
            InboundMessage pending;
            ASSERT_TRUE(h.conn.pending_message(pending));
            EXPECT_EQ(pending.receive_time_us, COMPLETE_US);
            h.conn.consume_pending_message();
        }
    }
}
