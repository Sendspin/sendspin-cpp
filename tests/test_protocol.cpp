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

// Unit tests for the wire-protocol parsing/formatting in protocol.cpp. This is the highest-value
// surface to test: lots of subtle branching (optional-field handling, range validation,
// malformed-input handling) where a bug is silent rather than a crash, plus a hand-rolled int64
// formatter that we can check against snprintf as a free correctness oracle.

#include "application_role.h"
#include "log_capture.h"
#include "platform/base64.h"
#include "protocol_messages.h"
#include "sendspin/color_role.h"
#include "sendspin/config.h"
#include "sendspin/controller_role.h"
#include "sendspin/metadata_role.h"
#include "sendspin/player_role.h"
#include "sendspin/source_role.h"
#include "sendspin/types.h"
#include "sendspin/visualizer_role.h"
#include "test_util.h"
#include <ArduinoJson.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace sendspin;  // NOLINT(google-build-using-namespace): test-local convenience

namespace {

// Parses a JSON string and returns the root object via the out-parameter, keeping the backing
// document alive in the caller. Returns false if the JSON is malformed.
bool parse(const std::string& json, JsonDocument& doc, JsonObject& root) {
    if (deserializeJson(doc, json)) {
        return false;
    }
    root = doc.as<JsonObject>();
    return true;
}

// Every stream/start section, as a connection that owns all three stream roles takes them.
const EnumSet<SendspinRole> STREAM_START_ROLES{SendspinRole::PLAYER, SendspinRole::ARTWORK,
                                               SendspinRole::VISUALIZER};

// Whether process_stream_start_message() parsed the message. A malformed message ends its streams
// rather than closing the connection, so it is never REJECTED here.
bool stream_start_accepted(JsonObject root, EnumSet<SendspinRole> roles, StreamStartMessage* msg) {
    const ParseOutcome outcome = process_stream_start_message(root, roles, msg);
    EXPECT_NE(outcome, ParseOutcome::REJECTED);
    return outcome == ParseOutcome::PARSED;
}

const EnumSet<MetadataField> ALL_METADATA_FIELDS{
    MetadataField::TITLE, MetadataField::ARTIST, MetadataField::ALBUM_ARTIST, MetadataField::ALBUM,
    MetadataField::ARTWORK_URL};

// A metadata state parsed for the fields it keeps, its text read back from the document it views.
struct ParsedMetadata {
    explicit ParsedMetadata(EnumSet<MetadataField> kept = ALL_METADATA_FIELDS) : kept(kept) {}

    // Parses `root`'s metadata object into this state.
    ParseOutcome parse(JsonObject root) {
        return process_server_state_metadata(root, this->kept, &this->view);
    }

    // The text the state holds for `field`.
    std::optional<std::string> text(MetadataField field) const {
        const auto i = static_cast<size_t>(field);
        if (!this->view.payload.text_sizes[i].has_value()) {
            return std::nullopt;
        }
        return std::string(this->view.text[i], *this->view.payload.text_sizes[i]);
    }

    // Holds `text` for `field`, as an earlier parse would have left it.
    void hold(MetadataField field, const std::string& text) {
        const auto i = static_cast<size_t>(field);
        this->held[i] = text;
        this->view.text[i] = this->held[i].data();
        this->view.payload.text_sizes[i] = static_cast<uint16_t>(text.size());
    }

    EnumSet<MetadataField> kept;
    MetadataStateView view;
    std::array<std::string, METADATA_FIELD_COUNT> held;
    MetadataStatePayload& payload{view.payload};
};

}  // namespace

// ============================================================================
// Enum <-> wire-string round-trips
// ============================================================================

// Every enum the wire carries, with the string the spec spells for it. A to_cstr typo, or a
// parser that stops short of the enum's end (enum_from_string()), drops a field with no local
// symptom, so each value is checked in both directions and each parser is shown rejecting an
// unrecognized string rather than defaulting. Each table lists its whole enum: a value given a wire
// string and not listed here fails.
TEST(Protocol, EnumWireStringsRoundTrip) {
    // Checks to_cstr against the wire string, the parse back to the same value, and that the
    // parser rejects `unknown`: to_cstr()'s fallback, where no enumerator's wire string is that.
    auto round_trip = [](const char* enum_name, auto rows, auto from_string, const char* unknown) {
        SCOPED_TRACE(enum_name);
        for (const auto& [value, wire] : rows) {
            SCOPED_TRACE(wire);
            EXPECT_STREQ(to_cstr(value), wire);
            const auto parsed = from_string(wire);
            ASSERT_TRUE(parsed.has_value());
            EXPECT_EQ(parsed.value(), value);
        }
        EXPECT_FALSE(from_string(unknown).has_value());
        // What follows the last row is no enumerator with a wire string: it maps to the fallback.
        using Enum = decltype(rows[0].first);
        EXPECT_STREQ(to_cstr(static_cast<Enum>(rows.size())), to_cstr(static_cast<Enum>(0xFF)));
    };
    // Enums the client only writes: no parser to round-trip through.
    auto emitted_as = [](const char* enum_name, auto rows) {
        SCOPED_TRACE(enum_name);
        for (const auto& [value, wire] : rows) {
            EXPECT_STREQ(to_cstr(value), wire);
        }
    };

    round_trip("SendspinCodecFormat",
               std::array{
                   std::pair{SendspinCodecFormat::FLAC, "flac"},
                   std::pair{SendspinCodecFormat::OPUS, "opus"},
                   std::pair{SendspinCodecFormat::PCM, "pcm"},
               },
               codec_format_from_string, "unsupported");

    round_trip("SendspinControllerCommand",
               std::array{
                   std::pair{SendspinControllerCommand::PLAY, "play"},
                   std::pair{SendspinControllerCommand::PAUSE, "pause"},
                   std::pair{SendspinControllerCommand::STOP, "stop"},
                   std::pair{SendspinControllerCommand::NEXT, "next"},
                   std::pair{SendspinControllerCommand::PREVIOUS, "previous"},
                   std::pair{SendspinControllerCommand::VOLUME, "volume"},
                   std::pair{SendspinControllerCommand::MUTE, "mute"},
                   std::pair{SendspinControllerCommand::REPEAT_OFF, "repeat_off"},
                   std::pair{SendspinControllerCommand::REPEAT_ONE, "repeat_one"},
                   std::pair{SendspinControllerCommand::REPEAT_ALL, "repeat_all"},
                   std::pair{SendspinControllerCommand::SHUFFLE, "shuffle"},
                   std::pair{SendspinControllerCommand::UNSHUFFLE, "unshuffle"},
                   std::pair{SendspinControllerCommand::SWITCH, "switch"},
                   std::pair{SendspinControllerCommand::SEEK, "seek"},
                   std::pair{SendspinControllerCommand::SEEK_RELATIVE, "seek_relative"},
               },
               controller_command_from_string, "unknown");

    round_trip("SendspinActivity",
               std::array{
                   std::pair{SendspinActivity::PLAYBACK, "playback"},
                   std::pair{SendspinActivity::PAIRING, "pairing"},
               },
               activity_from_string, "unknown");

    round_trip("SendspinPairMethod",
               std::array{
                   std::pair{SendspinPairMethod::PAIRING_PSK, "pairing_psk"},
                   std::pair{SendspinPairMethod::DYNAMIC_PAIRING_CODE, "dynamic_pairing_code"},
                   std::pair{SendspinPairMethod::STATIC_PAIRING_CODE, "static_pairing_code"},
               },
               pair_method_from_string, "unknown");
    EXPECT_FALSE(pair_method_from_string("").has_value());

    round_trip("PairAbortReason",
               std::array{
                   std::pair{PairAbortReason::ATTEMPT_TIMEOUT, "attempt_timeout"},
                   std::pair{PairAbortReason::CONCURRENT_ATTEMPT, "concurrent_attempt"},
                   std::pair{PairAbortReason::METHOD_NOT_SUPPORTED, "method_not_supported"},
                   std::pair{PairAbortReason::PAIRING_CODE_MISMATCH, "pairing_code_mismatch"},
                   std::pair{PairAbortReason::USER_CANCELLED, "user_cancelled"},
               },
               pair_abort_reason_from_string, "unknown");

    round_trip("SendspinPairingCodeFormat",
               std::array{
                   std::pair{SendspinPairingCodeFormat::DIGITS, "digits"},
                   std::pair{SendspinPairingCodeFormat::QR_CODE, "qr_code"},
               },
               pairing_code_format_from_string, "unknown");

    round_trip("SendspinPlaybackState",
               std::array{
                   std::pair{SendspinPlaybackState::PLAYING, "playing"},
                   std::pair{SendspinPlaybackState::STOPPED, "stopped"},
               },
               playback_state_from_string, "paused");

    round_trip("SendspinPlayerCommand",
               std::array{
                   std::pair{SendspinPlayerCommand::VOLUME, "volume"},
                   std::pair{SendspinPlayerCommand::MUTE, "mute"},
                   std::pair{SendspinPlayerCommand::SET_OUTPUT_DELAY, "set_output_delay"},
                   std::pair{SendspinPlayerCommand::SET_MULTICHANNEL_GROUP,
                             "set_multichannel_group"},
               },
               player_command_from_string, "unknown");

    round_trip("SourceCommand",
               std::array{
                   std::pair{SourceCommand::START, "start"},
                   std::pair{SourceCommand::STOP, "stop"},
                   std::pair{SourceCommand::SET_NAME, "set_name"},
               },
               source_command_from_string, "unknown");

    round_trip("SendspinRepeatMode",
               std::array{
                   std::pair{SendspinRepeatMode::OFF, "off"},
                   std::pair{SendspinRepeatMode::ONE, "one"},
                   std::pair{SendspinRepeatMode::ALL, "all"},
               },
               repeat_mode_from_string, "two");

    round_trip("SendspinImageFormat",
               std::array{
                   std::pair{SendspinImageFormat::JPEG, "jpeg"},
                   std::pair{SendspinImageFormat::PNG, "png"},
               },
               image_format_from_string, "bmp");

    round_trip("SendspinImageSource",
               std::array{
                   std::pair{SendspinImageSource::ALBUM, "album"},
                   std::pair{SendspinImageSource::ARTIST, "artist"},
                   std::pair{SendspinImageSource::NONE, "none"},
               },
               image_source_from_string, "label");

    round_trip("VisualizerDataType",
               std::array{
                   std::pair{VisualizerDataType::BEAT, "beat"},
                   std::pair{VisualizerDataType::LOUDNESS, "loudness"},
                   std::pair{VisualizerDataType::F_PEAK, "f_peak"},
                   std::pair{VisualizerDataType::SPECTRUM, "spectrum"},
                   std::pair{VisualizerDataType::PEAK, "peak"},
               },
               visualizer_data_type_from_string, "unknown");

    round_trip("VisualizerSpectrumScale",
               std::array{
                   std::pair{VisualizerSpectrumScale::MEL, "mel"},
                   std::pair{VisualizerSpectrumScale::LOG, "log"},
                   std::pair{VisualizerSpectrumScale::LIN, "lin"},
               },
               visualizer_spectrum_scale_from_string, "bark");

    round_trip("ClientCommand",
               std::array{
                   std::pair{ClientCommand::SET_NAME, "set_name"},
               },
               client_command_from_string, "unknown");

    round_trip(
        "SendspinRole",
        std::array{
            std::pair{SendspinRole::PLAYER, "player@v1"},
            std::pair{SendspinRole::CONTROLLER, "controller@v1"},
            std::pair{SendspinRole::METADATA, "metadata@v1"},
            std::pair{SendspinRole::ARTWORK, "artwork@v1"},
            std::pair{SendspinRole::VISUALIZER, "visualizer@v1"},
            std::pair{SendspinRole::COLOR, "color@v1"},
            std::pair{SendspinRole::SOURCE, "source@v1"},
        },
        role_from_string, "source@v2");

    emitted_as("SourceSignal", std::array{
                                   std::pair{SourceSignal::PRESENT, "present"},
                                   std::pair{SourceSignal::ABSENT, "absent"},
                               });

    emitted_as("SendspinGoodbyeReason",
               std::array{
                   std::pair{SendspinGoodbyeReason::UNAUTHORIZED, "unauthorized"},
                   std::pair{SendspinGoodbyeReason::PAIRING_REQUIRED, "pairing_required"},
                   std::pair{SendspinGoodbyeReason::CONCURRENT_ATTEMPT, "concurrent_attempt"},
                   std::pair{SendspinGoodbyeReason::UNPAIRED, "unpaired"},
                   std::pair{SendspinGoodbyeReason::ANOTHER_SERVER, "another_server"},
                   std::pair{SendspinGoodbyeReason::SHUTDOWN, "shutdown"},
                   std::pair{SendspinGoodbyeReason::RESTART, "restart"},
                   std::pair{SendspinGoodbyeReason::USER_REQUEST, "user_request"},
               });
}

// ============================================================================
// Message-type dispatch
// ============================================================================

TEST(Protocol, DetermineMessageType) {
    JsonDocument doc;
    JsonObject root;

    ASSERT_TRUE(parse(R"({"type":"server/hello"})", doc, root));
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::SERVER_HELLO);

    ASSERT_TRUE(parse(R"({"type":"stream/clear"})", doc, root));
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::STREAM_CLEAR);

    ASSERT_TRUE(parse(R"({"type":"made/up"})", doc, root));
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::UNKNOWN);

    ASSERT_TRUE(parse(R"({})", doc, root));  // missing type field
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::UNKNOWN);

    // The whole type is compared, so an escaped NUL does not cut it short to a known one.
    ASSERT_TRUE(parse(R"({"type":"server/hello\u0000x"})", doc, root));
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::UNKNOWN);
}

// ============================================================================
// server/time NTP-style offset computation
// ============================================================================

TEST(Protocol, ServerTimeOffsetAndError) {
    JsonDocument doc;
    JsonObject root;
    // Microsecond clock values sit above 2^32, so the arithmetic must be carried in 64 bits; the
    // worked formulas below show only the low digits, which carry all the deltas.
    ASSERT_TRUE(parse(R"({"payload":{"client_transmitted":5000000001000,)"
                      R"("server_received":5000000001500,"server_transmitted":5000000001600}})",
                      doc, root));

    ServerTimeMessage time_msg;
    ASSERT_TRUE(process_server_time_message(root, &time_msg));
    EXPECT_EQ(time_msg.client_transmitted, 5000000001000);
    EXPECT_EQ(time_msg.server_received, 5000000001500);
    EXPECT_EQ(time_msg.server_transmitted, 5000000001600);

    int64_t offset = 0;
    int64_t max_error = 0;
    // The frame reached the socket 200 us after the time it carries; T1 is the socket time, not
    // the echo.
    const int64_t client_sent = 5000000001200;
    const int64_t client_received = 5000000002000;
    compute_time_exchange(time_msg, client_sent, client_received, &offset, &max_error);

    // offset = ((T2-T1) + (T3-T4)) / 2 = ((1500-1200) + (1600-2000)) / 2 = -50
    EXPECT_EQ(offset, -50);
    // max_error = ((T4-T1) - (T3-T2)) / 2 = ((2000-1200) - (1600-1500)) / 2 = 350
    EXPECT_EQ(max_error, 350);
}

// messaging.md "server/time": client_transmitted, server_received and server_transmitted are
// required integers. A missing or non-integer one rejects the message; each row puts its bad value
// in a different field so every field's check is exercised. The 64-bit width is pinned by
// ServerTimeOffsetAndError.
TEST(Protocol, ServerTimeTimestampsMustBeIntegers) {
    struct Row {
        const char* name;
        const char* payload;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: integer timestamps",
         R"({"client_transmitted":1000,"server_received":1500,"server_transmitted":1600})", true},
        {"whole numbers written with a fraction",
         R"({"client_transmitted":1000.0,"server_received":1500.0,"server_transmitted":1600.0})",
         true},
        {"numeric string client_transmitted",
         R"({"client_transmitted":"1000","server_received":1500,"server_transmitted":1600})",
         false},
        {"float server_received",
         R"({"client_transmitted":1000,"server_received":1500.5,"server_transmitted":1600})",
         false},
        {"missing server_transmitted", R"({"client_transmitted":1000,"server_received":1500})",
         false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/time","payload":)") + row.payload + "}",
                          doc, root));
        ServerTimeMessage time_msg{};
        EXPECT_EQ(process_server_time_message(root, &time_msg), row.accepted);
    }
}

// ============================================================================
// Metadata and color full-state parsing
//
// messaging.md "server/state": every message carries the full state of each role object it
// includes, so an included object replaces what the client held; a field it omits has no value.
// ============================================================================

TEST(Protocol, MetadataObjectIsParsedIntoState) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/state","payload":{"metadata":)"
                      R"({"timestamp":123,"title":"Song","artist":"Band","year":1999,"track":4,)"
                      R"("progress":{"track_progress":1000,"track_duration":240000,)"
                      R"("playback_speed":1000}}}})",
                      doc, root));

    ParsedMetadata metadata;
    ASSERT_EQ(metadata.parse(root), ParseOutcome::PARSED);

    EXPECT_EQ(metadata.payload.timestamp, 123);
    EXPECT_EQ(metadata.text(MetadataField::TITLE), "Song");
    EXPECT_EQ(metadata.text(MetadataField::ARTIST), "Band");
    EXPECT_EQ(metadata.payload.year.value_or(0), 1999);
    EXPECT_EQ(metadata.payload.track.value_or(0), 4);
    ASSERT_TRUE(metadata.payload.progress.has_value());
    EXPECT_EQ(metadata.payload.progress->track_progress, 1000u);
    EXPECT_EQ(metadata.payload.progress->track_duration, 240000u);
    EXPECT_EQ(metadata.payload.progress->playback_speed, 1000u);
}

// A field the object omits has no value, whatever the target struct held before.
TEST(Protocol, MetadataObjectReplacesEveryFieldItOmits) {
    ParsedMetadata metadata;
    metadata.hold(MetadataField::TITLE, "Old title");
    metadata.hold(MetadataField::ARTIST, "Old artist");
    metadata.payload.progress = MetadataProgressObject{5000, 240000, 1000};

    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/state","payload":{"metadata":)"
                      R"({"timestamp":200,"artist":"New artist"}}})",
                      doc, root));
    ASSERT_EQ(metadata.parse(root), ParseOutcome::PARSED);

    EXPECT_EQ(metadata.payload.timestamp, 200);
    EXPECT_EQ(metadata.text(MetadataField::ARTIST), "New artist");
    EXPECT_EQ(metadata.text(MetadataField::TITLE), std::nullopt);
    // roles/metadata/v1.md "server/state metadata object": omitting progress clears the position.
    EXPECT_FALSE(metadata.payload.progress.has_value());
}

// roles/metadata/v1.md "server/state metadata object": each text field is at most 255 bytes in
// UTF-8, artwork_url 2048, and a longer one is a protocol error (messaging.md "Out-of-range
// values"). A value that is not a string is no value. Every row runs at both caps.
TEST(Protocol, MetadataTextIsKeptOrRejected) {
    struct Row {
        const char* what;
        // The value as JSON: `cap + fill_from_cap` ASCII bytes, quoted, or `json` as is when set
        int fill_from_cap;
        const char* json;
        FieldOutcome outcome;
    };
    const Row rows[] = {
        {"Control: at the cap", 0, nullptr, FieldOutcome::KEPT},
        {"one byte over", 1, nullptr, FieldOutcome::REJECTED},
        {"null", 0, "null", FieldOutcome::ABSENT},
        {"a number", 0, "7", FieldOutcome::ABSENT},
    };
    for (const size_t cap : {MAX_METADATA_TEXT_BYTES, MAX_METADATA_URL_BYTES}) {
        for (const Row& row : rows) {
            SCOPED_TRACE(std::string(row.what) + " at " + std::to_string(cap));
            const std::string sent(cap + row.fill_from_cap, 'a');
            const std::string value =
                row.json != nullptr ? std::string(row.json) : R"(")" + sent + R"(")";
            JsonDocument doc;
            JsonObject root;
            ASSERT_TRUE(parse(R"({"field":)" + value + "}", doc, root));

            std::string_view text;
            ASSERT_EQ(metadata_text_from_wire(root["field"], "field", cap, &text), row.outcome);
            if (row.outcome == FieldOutcome::KEPT) {
                EXPECT_EQ(text, sent);
            }
        }
    }
}

// MetadataRoleConfig: a field the role does not keep is dropped as it is parsed, so the
// state carries no value for it and its text is never viewed, while every kept field is. An
// unkept field over its cap still rejects the object, since the cap holds whether or not the
// client keeps it.
TEST(Protocol, MetadataFieldsNotKeptAreDropped) {
    struct Row {
        const char* what;
        EnumSet<MetadataField> kept;
        std::string title;
        ParseOutcome outcome;
    };
    const std::string long_title(MAX_METADATA_TEXT_BYTES + 1, 't');
    const Row rows[] = {
        {"Control: every field kept", ALL_METADATA_FIELDS, "Song", ParseOutcome::PARSED},
        {"title and artwork_url kept", {MetadataField::TITLE, MetadataField::ARTWORK_URL}, "Song",
         ParseOutcome::PARSED},
        {"no field kept", {}, "Song", ParseOutcome::PARSED},
        {"a kept title over its cap", ALL_METADATA_FIELDS, long_title, ParseOutcome::REJECTED},
        {"an unkept title over its cap", {MetadataField::ARTIST}, long_title,
         ParseOutcome::REJECTED},
    };
    const std::pair<MetadataField, std::string> sent[] = {
        {MetadataField::ARTIST, "Band"},
        {MetadataField::ALBUM_ARTIST, "Various"},
        {MetadataField::ALBUM, "Record"},
        {MetadataField::ARTWORK_URL, "http://example.com/art.jpg"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        std::string json = R"({"type":"server/state","payload":{"metadata":{"timestamp":1,)";
        json += R"("title":")" + row.title + R"(")";
        for (const auto& [field, text] : sent) {
            json += std::string(R"(,")") + to_cstr(field) + R"(":")" + text + R"(")";
        }
        json += "}}}";
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(json, doc, root));

        ParsedMetadata metadata(row.kept);
        ASSERT_EQ(metadata.parse(root), row.outcome);
        if (row.outcome == ParseOutcome::REJECTED) {
            continue;
        }
        const auto expected = [&row](MetadataField field, const std::string& text) {
            return row.kept.contains(field) ? std::optional<std::string>(text) : std::nullopt;
        };
        EXPECT_EQ(metadata.text(MetadataField::TITLE), expected(MetadataField::TITLE, row.title));
        for (const auto& [field, text] : sent) {
            SCOPED_TRACE(to_cstr(field));
            EXPECT_EQ(metadata.text(field), expected(field, text));
        }
    }
}

// roles/metadata/v1.md and roles/color/v1.md "server/state ... object": timestamp is a required
// integer (server-clock microseconds, so wider than 32 bits). A missing or non-integer one rejects
// the whole object, which is reported as absent rather than partially applied, and leaves the
// caller's state untouched.
TEST(Protocol, StateObjectTimestampMustBeAnInteger) {
    struct Row {
        const char* name;
        const char* timestamp_field;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: 64-bit integer timestamp", R"("timestamp":1700000000000000,)", true},
        {"whole timestamp written with a fraction", R"("timestamp":7.0,)", true},
        {"missing timestamp", "", false},
        {"numeric string timestamp", R"("timestamp":"7",)", false},
        {"float timestamp", R"("timestamp":7.5,)", false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;

        ASSERT_TRUE(parse(std::string(R"({"type":"server/state","payload":{"metadata":{)") +
                              row.timestamp_field + R"("title":"New"}}})",
                          doc, root));
        ParsedMetadata metadata;
        metadata.hold(MetadataField::TITLE, "Kept");
        EXPECT_EQ(metadata.parse(root), row.accepted ? ParseOutcome::PARSED
                                                     : ParseOutcome::IGNORED);
        EXPECT_EQ(metadata.text(MetadataField::TITLE), row.accepted ? "New" : "Kept");

        ASSERT_TRUE(parse(std::string(R"({"type":"server/state","payload":{"color":{)") +
                              row.timestamp_field + R"("primary":[10,20,30]}}})",
                          doc, root));
        ServerColorStateObject color;
        color.primary = RgbColor{1, 2, 3};
        EXPECT_EQ(process_server_state_color(root, &color),
                  row.accepted ? ParseOutcome::PARSED : ParseOutcome::IGNORED);
        ASSERT_TRUE(color.primary.has_value());
        const RgbColor expected_primary = row.accepted ? RgbColor{10, 20, 30} : RgbColor{1, 2, 3};
        EXPECT_EQ(color.primary.value(), expected_primary);
    }
}

// roles/color/v1.md "server/state color object": a component that is not an integer drops the
// whole color it belongs to, and the palette the message carried replaces the previous one
// wholesale, so a color it omits is cleared rather than kept.
TEST(Protocol, ColorObjectIsParsedIntoStateAndDropsANonIntegerColor) {
    struct Row {
        const char* name;
        const char* accent_json;
        bool accent_kept;
    };
    const Row rows[] = {
        {"Control: components in range", "[1,2,3]", true},
        {"whole components written with a fraction or an exponent", "[1.0,2e1,-0.0]", true},
        {"non-integer component", R"([10,"x",30])", false},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ServerColorStateObject color;
        color.accent = RgbColor{1, 2, 3};
        color.on_dark = RgbColor{9, 9, 9};

        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/state","payload":{"color":{"timestamp":7,)"
                                      R"("primary":[10,20,30],"accent":)") +
                              row.accent_json + "}}}",
                          doc, root));
        ASSERT_EQ(process_server_state_color(root, &color), ParseOutcome::PARSED);

        EXPECT_EQ(color.timestamp, 7);
        ASSERT_TRUE(color.primary.has_value());
        EXPECT_EQ(color.primary.value(), (RgbColor{10, 20, 30}));
        EXPECT_EQ(color.accent.has_value(), row.accent_kept);
        EXPECT_FALSE(color.on_dark.has_value()) << "the served palette replaces the previous one";
    }
}

// ============================================================================
// Scalar field validation: strict types, range bounds, warn-and-drop
// ============================================================================

namespace {

constexpr auto VOLUME = SendspinPlayerCommand::VOLUME;
constexpr auto MUTE = SendspinPlayerCommand::MUTE;
constexpr auto SET_OUTPUT_DELAY = SendspinPlayerCommand::SET_OUTPUT_DELAY;
constexpr auto SET_MULTICHANNEL_GROUP = SendspinPlayerCommand::SET_MULTICHANNEL_GROUP;
const EnumSet<SendspinPlayerCommand> EVERY_PLAYER_COMMAND{VOLUME, MUTE, SET_OUTPUT_DELAY,
                                                          SET_MULTICHANNEL_GROUP};

// Wraps a player command object in a server/command envelope, parses it, and returns the parsed
// player command (nullopt if the envelope or command failed to parse). The command object's fields
// are std::optional, so has_value() cleanly distinguishes an applied field from a dropped one.
std::optional<ServerPlayerCommandObject> parse_player_command(const std::string& player_json) {
    const std::string json =
        R"({"type":"server/command","payload":{"player":)" + player_json + "}}";
    JsonDocument doc;
    JsonObject root;
    if (!parse(json, doc, root)) {
        return std::nullopt;
    }
    ServerCommandMessage msg;
    if (process_server_command_message(root, EVERY_PLAYER_COMMAND, &msg) != ParseOutcome::PARSED) {
        return std::nullopt;
    }
    return msg.player;
}

}  // namespace

// Booleans are strict: only genuine JSON true/false is accepted; a 0/1 integer is dropped.
TEST(Protocol, PlayerCommandBooleanStrictness) {
    // Control: a genuine JSON boolean is applied.
    auto real_bool = parse_player_command(R"({"command":"mute","mute":true})");
    ASSERT_TRUE(real_bool.has_value());
    ASSERT_TRUE(real_bool->mute.has_value());
    EXPECT_TRUE(real_bool->mute.value());

    auto int_bool = parse_player_command(R"({"command":"mute","mute":1})");
    ASSERT_TRUE(int_bool.has_value());
    EXPECT_FALSE(int_bool->mute.has_value());  // integer 1 is not a JSON boolean -> dropped
}

// roles/player/v1.md "server/command player object": the object is judged by its `command` first.
// One the connection does not take, the role does not define or the object lacks is ignored,
// whatever its values. For one it takes, any value out of range rejects the object (messaging.md
// "Out-of-range values"), and only the value it names is applied.
TEST(Protocol, PlayerCommandIsJudgedBeforeItsValues) {
    struct Row {
        const char* name;
        EnumSet<SendspinPlayerCommand> taken;
        const char* player;
        ParseOutcome outcome;
        std::optional<uint8_t> volume;
        std::optional<bool> mute;
        std::optional<uint16_t> output_delay_ms;
    };
    const auto& ALL = EVERY_PLAYER_COMMAND;
    const auto P = ParseOutcome::PARSED;
    const auto I = ParseOutcome::IGNORED;
    const auto R = ParseOutcome::REJECTED;
    const Row rows[] = {
        {"Control: volume", ALL, R"({"command":"volume","volume":50})", P, 50, {}, {}},
        {"Control: volume out of range", ALL, R"({"command":"volume","volume":101})", R, {}, {},
         {}},
        {"mute beside a volume in range", ALL, R"({"command":"mute","mute":true,"volume":40})", P,
         {}, true, {}},
        {"mute beside a volume out of range", ALL,
         R"({"command":"mute","mute":true,"volume":101})", R, {}, {}, {}},
        {"mute not taken, beside a volume out of range", {VOLUME},
         R"({"command":"mute","mute":true,"volume":101})", I, {}, {}, {}},
        {"volume beside the other values", ALL,
         R"({"command":"volume","volume":50,"mute":true,"output_delay_ms":300})", P, 50, {}, {}},
        {"volume beside a delay out of range", ALL,
         R"({"command":"volume","volume":50,"output_delay_ms":5001})", R, {}, {}, {}},
        {"set_output_delay beside the other values", ALL,
         R"({"command":"set_output_delay","output_delay_ms":300,"mute":true,"volume":40})", P, {},
         {}, 300},
        {"volume without its value, the others present", ALL,
         R"({"command":"volume","mute":true,"output_delay_ms":300})", P, {}, {}, {}},
        {"volume not taken, out of range", {MUTE, SET_OUTPUT_DELAY},
         R"({"command":"volume","volume":101})", I, {}, {}, {}},
        {"set_multichannel_group beside the other values", ALL,
         R"({"command":"set_multichannel_group","volume":50,"mute":true,"output_delay_ms":300})", P,
         {}, {}, {}},
        {"set_multichannel_group beside a volume out of range", ALL,
         R"({"command":"set_multichannel_group","volume":101})", R, {}, {}, {}},
        {"set_multichannel_group with a malformed group", ALL,
         R"({"command":"set_multichannel_group","multichannel_group":5})", I, {}, {}, {}},
        {"set_multichannel_group with a group out of range", ALL,
         R"({"command":"set_multichannel_group","multichannel_group":{"speakers":[]}})", R, {}, {},
         {}},
        {"set_multichannel_group not taken, its group out of range", {VOLUME},
         R"({"command":"set_multichannel_group","multichannel_group":{"speakers":[]}})", I, {}, {},
         {}},
        {"volume beside a malformed group", ALL,
         R"({"command":"volume","volume":50,"multichannel_group":5})", P, 50, {}, {}},
        {"volume beside a group out of range", ALL,
         R"({"command":"volume","volume":50,"multichannel_group":{"speakers":[]}})", R, {}, {}, {}},
        {"a command the role does not define", ALL, R"({"command":"set_balance","volume":101})", I,
         {}, {}, {}},
        {"no command", ALL, R"({"volume":50})", I, {}, {}, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/command","payload":{"player":)") +
                              row.player + "}}",
                          doc, root));
        ServerCommandMessage msg;
        EXPECT_EQ(process_server_command_message(root, row.taken, &msg), row.outcome);
        EXPECT_EQ(msg.player.has_value(), row.outcome == P);
        const auto cmd = msg.player.value_or(ServerPlayerCommandObject{});
        EXPECT_EQ(cmd.volume, row.volume);
        EXPECT_EQ(cmd.mute, row.mute);
        EXPECT_EQ(cmd.output_delay_ms, row.output_delay_ms);
    }
}

// A required scalar in stream/start that is out of range (a channel count past uint8_t, or zero,
// which is no rate, channel count or depth) is dropped, leaving the player object incomplete, so
// the whole message is rejected instead of being accepted with a bogus value.
TEST(Protocol, StreamStartRejectsOutOfRangeRequiredScalar) {
    struct Row {
        const char* name;
        const char* sample_rate;
        const char* channels;
        const char* bit_depth;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: in range", "44100", "2", "16", true},
        {"whole numbers written with a fraction or an exponent", "48e3", "2.0", "16.0", true},
        {"channels past uint8_t", "44100", "300", "16", false},
        {"zero channels", "44100", "0", "16", false},
        {"zero sample rate", "0", "2", "16", false},
        {"zero bit depth", "44100", "2", "0", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const std::string json = std::string(R"({"type":"stream/start","payload":{"player":{)") +
                                 R"("codec":"pcm","sample_rate":)" + row.sample_rate +
                                 R"(,"channels":)" + row.channels + R"(,"bit_depth":)" +
                                 row.bit_depth + "}}}";
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(json.c_str(), doc, root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, STREAM_START_ROLES, &msg), row.accepted);
        // A rejected section is reset, so the fields that did parse do not survive into the
        // caller's message beside the dropped one.
        EXPECT_EQ(msg.player.has_value(), row.accepted);
    }

    // Control: opus ignores the depth (roles/player/v1.md "stream/start player object"), so a zero
    // one passes.
    JsonDocument opus_doc;
    JsonObject opus_root;
    ASSERT_TRUE(parse(R"({"type":"stream/start","payload":{"player":{"codec":"opus",)"
                      R"("sample_rate":48000,"channels":2,"bit_depth":0}}})",
                      opus_doc, opus_root));
    StreamStartMessage opus_msg;
    EXPECT_TRUE(stream_start_accepted(opus_root, STREAM_START_ROLES, &opus_msg));
}

// roles/player/v1.md "Codec framing": a FLAC codec_header is required and carries the fLaC marker
// followed by the STREAMINFO block, in standard Base64, so the parse accepts exactly that and
// decodes it, with STREAMINFO marked as the last metadata block whether or not the server marked
// it. pcm carries none, and a header beside it is not read.
TEST(Protocol, StreamStartFlacCodecHeaderMustBeMarkerAndStreamInfo) {
    // What the accepted flac headers decode to: fLaC, a last STREAMINFO block header of length 34,
    // and a 48 kHz stereo 16-bit STREAMINFO.
    constexpr FlacCodecHeader DECODED = {'f',  'L',  'a',  'C',  0x80, 0x00, 0x00, 0x22, 0x10,
                                         0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                         0x0b, 0xb8, 0x02, 0xf0};
    struct Row {
        const char* name;
        const char* codec;
        const char* header;  // The codec_header member, or nullptr to omit it
        bool accepted;
    };
    const Row rows[] = {
        {"Control: the marker and a last STREAMINFO", "flac",
         R"("ZkxhQ4AAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA")", true},
        {"no header", "flac", nullptr, false},
        {"bad Base64", "flac", R"("ZkxhQ4AAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAA*")", false},
        {"a space in place of a character", "flac",
         R"("ZkxhQ4AAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAA ")", false},
        {"an extra padding character", "flac",
         R"("ZkxhQ4AAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA=")", false},
        {"the marker misspelled", "flac",
         R"("ZkxBQ4AAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA")", false},
        {"STREAMINFO not marked last", "flac",
         R"("ZkxhQwAAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA")", true},
        {"a block type other than STREAMINFO", "flac",
         R"("ZkxhQ4EAACIQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA")", false},
        {"a block length other than 34", "flac",
         R"("ZkxhQ4AAACEQABAAAAAAAAAAC7gC8AAAAAAAAAAAAAAAAAAAAAAAAAAA")", false},
        {"pcm without a header", "pcm", nullptr, true},
        {"pcm beside a header it does not read", "pcm", R"("not base64")", true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        std::string player = std::string(R"({"codec":")") + row.codec +
                             R"(","sample_rate":48000,"channels":2,"bit_depth":16)";
        if (row.header != nullptr) {
            player += std::string(R"(,"codec_header":)") + row.header;
        }
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(R"({"type":"stream/start","payload":{"player":)" + player + "}}}", doc,
                          root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, STREAM_START_ROLES, &msg), row.accepted);
        ASSERT_EQ(msg.player.has_value(), row.accepted);
        if (row.accepted) {
            const bool flac = std::string_view(row.codec) == "flac";
            ASSERT_EQ(msg.player->flac_header.has_value(), flac);
            if (flac) {
                EXPECT_EQ(*msg.player->flac_header, DECODED);
            }
        }
    }
}

// A stream/start carrying a malformed section is rejected whole, so a well-formed section beside
// it does not start a stream of its own: the client's caller applies nothing and ends the streams
// of the roles the message carried (rejected_roles). Without that rule a server could start half
// the stream it asked for.
TEST(Protocol, StreamStartWithAMalformedPlayerDropsAValidArtworkSection) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"stream/start","payload":{"player":{"codec":"pcm",)"
                      R"("sample_rate":44100,"channels":300,"bit_depth":16},)"
                      R"("artwork":{"channels":[{"source":"album","format":"jpeg",)"
                      R"("width":100,"height":100}]}}})",
                      doc, root));
    StreamStartMessage msg;
    EXPECT_EQ(process_stream_start_message(root, STREAM_START_ROLES, &msg), ParseOutcome::IGNORED);
    EXPECT_FALSE(msg.player.has_value());
    EXPECT_FALSE(msg.artwork.has_value())
        << "the artwork section survived a message the parser rejected";
    EXPECT_TRUE(msg.rejected_roles.contains(SendspinRole::PLAYER));
    EXPECT_TRUE(msg.rejected_roles.contains(SendspinRole::ARTWORK));
    // Control: a role whose section the message did not carry keeps its stream.
    EXPECT_FALSE(msg.rejected_roles.contains(SendspinRole::VISUALIZER));

    // Control: the same artwork section alone is accepted and carried through.
    JsonDocument doc_ok;
    JsonObject root_ok;
    ASSERT_TRUE(parse(R"({"type":"stream/start","payload":{"artwork":{"channels":)"
                      R"([{"source":"album","format":"jpeg","width":100,"height":100}]}}})",
                      doc_ok, root_ok));
    StreamStartMessage ok;
    EXPECT_EQ(process_stream_start_message(root_ok, STREAM_START_ROLES, &ok), ParseOutcome::PARSED);
    ASSERT_TRUE(ok.artwork.has_value());
    ASSERT_TRUE(ok.artwork->channels.has_value());
    EXPECT_EQ(ok.artwork->channels->size(), 1u);
}

// As with server/state, only the sections of the roles the parser is given are parsed, so a section
// no role takes is not validated either: the malformed player section that rejects the message for
// a connection owning the player is skipped for one owning only artwork.
TEST(Protocol, StreamStartParsesOnlyTheTakenSections) {
    struct Row {
        const char* name;
        EnumSet<SendspinRole> roles;
        bool accepted;
        bool has_artwork;
    };
    const Row rows[] = {
        {"Control: the player section is taken, so its malformed channels reject the message",
         STREAM_START_ROLES, false, false},
        {"the player section is skipped and the artwork section taken",
         EnumSet<SendspinRole>{SendspinRole::ARTWORK}, true, true},
        {"no section is taken", EnumSet<SendspinRole>{}, true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(R"({"type":"stream/start","payload":{"player":{"codec":"pcm",)"
                          R"("sample_rate":44100,"channels":300,"bit_depth":16},)"
                          R"("artwork":{"channels":[{"source":"album","format":"jpeg",)"
                          R"("width":100,"height":100}]}}})",
                          doc, root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, row.roles, &msg), row.accepted);
        EXPECT_FALSE(msg.player.has_value());
        EXPECT_EQ(msg.artwork.has_value(), row.has_artwork);
    }
}

// Spec "stream/start artwork object": format, width and height are required unless source is
// 'none', so a bare 'none' channel ahead of a streamed one is valid, while a streamed channel
// missing any of them still rejects the message.
TEST(Protocol, StreamStartArtworkFieldsRequiredUnlessSourceNone) {
    struct Case {
        const char* channels;
        bool accepted;
    };
    const Case cases[] = {
        {R"([{"source":"none"},{"source":"album","format":"jpeg","width":100,"height":100}])",
         true}, // Control:
        {R"([{"source":"album","format":"jpeg","width":100}])", false},
        {R"([{"source":"album","format":"jpeg","height":100}])", false},
        {R"([{"source":"album","width":100,"height":100}])", false},
        {R"([{"format":"jpeg","width":100,"height":100}])", false},
    };
    for (const Case& c : cases) {
        JsonDocument doc;
        JsonObject root;
        std::string json = std::string(R"({"type":"stream/start","payload":{"artwork":{"channels":)") +
                           c.channels + "}}}";
        ASSERT_TRUE(parse(json.c_str(), doc, root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, STREAM_START_ROLES, &msg), c.accepted)
            << c.channels;
        EXPECT_EQ(msg.artwork.has_value(), c.accepted) << c.channels;
        if (c.accepted) {
            ASSERT_EQ(msg.artwork->channels->size(), 2u);
            EXPECT_EQ((*msg.artwork->channels)[0].source, SendspinImageSource::NONE);
            EXPECT_FALSE((*msg.artwork->channels)[0].format.has_value());
        }
    }
}

// roles/artwork/v1.md "stream/start artwork object": the channels array is never longer than 4,
// the slots a binary message can address, so a longer one is a protocol error (messaging.md
// "Out-of-range values").
TEST(Protocol, StreamStartArtworkChannelsAtMostFour) {
    const std::string channel = R"({"source":"none"})";
    for (const size_t count : {size_t{4}, size_t{5}}) {
        SCOPED_TRACE(count);
        std::string channels = "[";
        for (size_t i = 0; i < count; ++i) {
            channels += (i == 0 ? "" : ",") + channel;
        }
        channels += "]";
        JsonDocument doc;
        JsonObject root;
        const std::string json =
            R"({"type":"stream/start","payload":{"artwork":{"channels":)" + channels + "}}}";
        ASSERT_TRUE(parse(json.c_str(), doc, root));
        StreamStartMessage msg;
        // Control: four channels, every slot, are accepted.
        const bool accepted = count <= 4;
        EXPECT_EQ(process_stream_start_message(root, STREAM_START_ROLES, &msg),
                  accepted ? ParseOutcome::PARSED : ParseOutcome::REJECTED);
        if (accepted) {
            ASSERT_TRUE(msg.artwork.has_value());
            EXPECT_EQ(msg.artwork->channels->size(), count);
        }
    }
}

// roles/artwork/v1.md "stream/start artwork object": the channels array is required, so an artwork
// object without one rejects the whole message and the valid player section beside it does not
// start a stream.
TEST(Protocol, StreamStartRejectsAnArtworkSectionWithoutChannels) {
    struct Row {
        const char* name;
        const char* artwork;
        bool accepted;
    };
    const Row rows[] = {
        {"Control: a channels array", R"({"channels":[{"source":"none"}]})", true},
        {"no channels", R"({})", false},
        {"channels that is not an array", R"({"channels":5})", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"stream/start","payload":{)"
                                      R"("player":{"codec":"pcm","sample_rate":48000,)"
                                      R"("channels":2,"bit_depth":16},"artwork":)") +
                              row.artwork + "}}",
                          doc, root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, STREAM_START_ROLES, &msg), row.accepted);
        EXPECT_EQ(msg.player.has_value(), row.accepted)
            << "the player section survived a message the parser rejected";
        EXPECT_EQ(msg.artwork.has_value(), row.accepted);
    }
}

// messaging.md "stream/end" and "stream/clear": `roles` names the unversioned stream roles; an
// omitted list applies to every role, and an entry that names none of them is ignored. A `roles`
// that is present but not an array is malformed and ignored, and an empty one is outside the list's
// length limit (messaging.md "Out-of-range values").
TEST(Protocol, StreamEndAndClearRolesParse) {
    struct Row {
        const char* payload;
        ParseOutcome outcome;
        std::optional<EnumSet<SendspinRole>> expected;
    };
    const auto P = ParseOutcome::PARSED;
    const Row rows[] = {
        {R"({})", P, std::nullopt},
        {R"({"roles":null})", P, std::nullopt},
        {R"({"roles":["player"]})", P, EnumSet<SendspinRole>{SendspinRole::PLAYER}},
        {R"({"roles":["artwork","visualizer"]})", P,
         EnumSet<SendspinRole>{SendspinRole::ARTWORK, SendspinRole::VISUALIZER}},
        {R"({"roles":["player@v1","controller",7]})", P, EnumSet<SendspinRole>{}},
        {R"({"roles":"player"})", ParseOutcome::IGNORED, std::nullopt},
        {R"({"roles":[]})", ParseOutcome::REJECTED, std::nullopt},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.payload);
        for (const char* type : {"stream/end", "stream/clear"}) {
            SCOPED_TRACE(type);
            JsonDocument doc;
            JsonObject root;
            const std::string json =
                std::string(R"({"type":")") + type + R"(","payload":)" + row.payload + "}";
            ASSERT_TRUE(parse(json.c_str(), doc, root));
            StreamRoles roles;
            ParseOutcome outcome = ParseOutcome::IGNORED;
            if (std::string_view(type) == "stream/end") {
                StreamEndMessage msg;
                outcome = process_stream_end_message(root, &msg);
                roles = msg.roles;
            } else {
                StreamClearMessage msg;
                outcome = process_stream_clear_message(root, &msg);
                roles = msg.roles;
            }
            EXPECT_EQ(outcome, row.outcome);
            if (row.outcome == ParseOutcome::PARSED) {
                EXPECT_EQ(roles, row.expected);
            }
        }
    }
}

// messaging.md "stream/clear": `from_timestamp` is an optional signed server clock time; one that
// is present but not an integer is malformed and rejects the message. The rows also stand for how
// integer_from_wire() reads any integer field: by the number's value, however it is written.
TEST(Protocol, StreamClearFromTimestampParse) {
    struct Row {
        const char* payload;
        bool accepted;
        std::optional<int64_t> expected;
    };
    const Row rows[] = {
        {R"({})", true, std::nullopt},  // Control: absent
        {R"({"from_timestamp":null})", true, std::nullopt},
        {R"({"from_timestamp":1700000000123456})", true, 1700000000123456},  // Control
        {R"({"from_timestamp":-5})", true, -5},
        {R"({"from_timestamp":48000.0})", true, 48000},
        {R"({"from_timestamp":1e3})", true, 1000},
        {R"({"from_timestamp":-0.0})", true, 0},
        {R"({"from_timestamp":1700000000123457.0})", true, 1700000000123457},  // Needs a double
        {R"({"from_timestamp":"12"})", false, std::nullopt},
        {R"({"from_timestamp":1.5})", false, std::nullopt},
        {R"({"from_timestamp":9223372036854775808})", false, std::nullopt},  // 2^63
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.payload);
        JsonDocument doc;
        JsonObject root;
        const std::string json = std::string(R"({"type":"stream/clear","payload":)") +
                                 row.payload + "}";
        ASSERT_TRUE(parse(json.c_str(), doc, root));
        StreamClearMessage msg;
        EXPECT_EQ(process_stream_clear_message(root, &msg),
                  row.accepted ? ParseOutcome::PARSED : ParseOutcome::IGNORED);
        if (row.accepted) {
            EXPECT_EQ(msg.from_timestamp, row.expected);
        }
    }
}

// Enum fields are validated against the known wire strings: a recognized value is applied, an
// unrecognized one is dropped (leaving the field untouched) rather than clearing or storing garbage.
TEST(Protocol, GroupUpdatePlaybackStateValidation) {
    {
        // Control: a recognized wire string is applied.
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(
            parse(R"({"type":"group/update","payload":{"playback_state":"playing",)"
                  R"("group_id":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0"}})",
                  doc, root));
        GroupUpdateMessage msg;
        ASSERT_TRUE(process_group_update_message(root, &msg));
        ASSERT_TRUE(msg.group.playback_state.has_value());
        EXPECT_EQ(msg.group.playback_state.value(), SendspinPlaybackState::PLAYING);
    }
    {
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(
            parse(R"({"type":"group/update","payload":{"playback_state":"bogus",)"
                  R"("group_id":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0"}})",
                  doc, root));
        GroupUpdateMessage msg;
        ASSERT_TRUE(process_group_update_message(root, &msg));
        EXPECT_FALSE(msg.group.playback_state.has_value());  // unknown state dropped
    }
}

// messaging.md "group/update": a group_id is 43 base64url characters, and every message carries
// it; any other value, or none, is a protocol error.
TEST(Protocol, GroupIdIsKeptOrRejected) {
    struct Row {
        const char* what;
        std::string member;  // the payload's group_id member as JSON, empty when absent
        bool kept;
    };
    const std::string conforming = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0";
    const auto id = [](const std::string& text) { return R"("group_id":")" + text + R"(")"; };
    const Row rows[] = {
        {"Control: 43 base64url characters", id(conforming), true},
        {"a UUID, every character base64url", id("3f2504e0-4f89-41d3-9a0c-0305e82c3301"), false},
        {"44 base64url characters", id(std::string(44, 'A')), false},
        {"43 characters, one the standard alphabet's '+'", id(std::string(42, 'A') + "+"), false},
        {"empty", id(""), false},
        {"null", R"("group_id":null)", false},
        {"absent", "", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse("{" + row.member + "}", doc, root));
        IdText group_id{};
        ASSERT_EQ(group_id_from_wire(root["group_id"], &group_id), row.kept);
        EXPECT_EQ(group_id.view(), row.kept ? conforming : "");
    }
}

// messaging.md "server/hello": name is required, so a message without it is rejected; server_id
// comes from the Noise handshake result.
TEST(Protocol, ServerHelloRequiresName) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/hello","payload":{}})", doc, root));
    ServerHelloMessage msg;
    EXPECT_EQ(process_server_hello_message(root, &msg), ParseOutcome::IGNORED);

    // Control: the same envelope carrying a name parses.
    JsonDocument doc_ok;
    JsonObject root_ok;
    ASSERT_TRUE(parse(R"({"type":"server/hello","payload":{"name":"srv"}})", doc_ok, root_ok));
    ServerHelloMessage ok;
    ASSERT_EQ(process_server_hello_message(root_ok, &ok), ParseOutcome::PARSED);
    EXPECT_EQ(ok.name.view(), "srv");
}

// messaging.md "server/hello" and "group/update": the names are plain text (README.md
// "Definitions"), read with every control character replaced.
TEST(Protocol, ServerAndGroupNamesLoseTheirControlCharacters) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"payload":{"name":"a\u0000b\u009b","group_name":"c\n\u007fd",)"
                      R"("group_id":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0"}})",
                      doc, root));
    ServerHelloMessage hello;
    ASSERT_EQ(process_server_hello_message(root, &hello), ParseOutcome::PARSED);
    EXPECT_EQ(hello.name.view(), "a b  ");
    GroupUpdateMessage update;
    ASSERT_TRUE(process_group_update_message(root, &update));
    ASSERT_TRUE(update.group.group_name.has_value());
    EXPECT_EQ(update.group.group_name->view(), "c  d");
}

// messaging.md "Out-of-range values": a field value outside the fixed range or length limit its
// definition gives is a protocol error the client closes the connection on. Each limit has a
// Control row at it and a row past it.
TEST(Protocol, ValuesOutsideTheirLimitsAreRejected) {
    using Parser = ParseOutcome (*)(JsonObject);
    const Parser player_command = [](JsonObject root) {
        ServerCommandMessage msg;
        return process_server_command_message(root, EVERY_PLAYER_COMMAND, &msg);
    };
    const Parser controller = [](JsonObject root) {
        ControllerStatePayload state;
        return process_server_state_controller(root, &state);
    };
    const Parser color = [](JsonObject root) {
        ServerColorStateObject state;
        return process_server_state_color(root, &state);
    };
    const Parser metadata = [](JsonObject root) { return ParsedMetadata().parse(root); };
    const Parser hello = [](JsonObject root) {
        ServerHelloMessage msg;
        return process_server_hello_message(root, &msg);
    };
    const Parser activate = [](JsonObject root) {
        ServerActivateMessage msg;
        return process_server_activate_message(root, &msg);
    };
    const Parser group = [](JsonObject root) {
        GroupUpdateMessage msg;
        return process_group_update_message(root, &msg) ? ParseOutcome::PARSED
                                                        : ParseOutcome::REJECTED;
    };
    const auto command = [](const std::string& player) {
        return R"({"type":"server/command","payload":{"player":)" + player + "}}";
    };
    const auto state = [](const char* section, const std::string& object) {
        return std::string(R"({"type":"server/state","payload":{")") + section + R"(":)" +
               object + "}}";
    };
    const auto server_hello = [](const std::string& name, const std::string& languages) {
        return R"({"type":"server/hello","payload":{"name":")" + name + R"(","languages":)" +
               languages + "}}";
    };
    const auto active_role = [](const std::string& role) {
        return R"({"type":"server/activate","payload":{"activities":["playback"],)"
               R"("active_roles":[")" +
               role + R"("]}})";
    };
    const auto group_name = [](const std::string& name) {
        return R"({"type":"group/update","payload":{)"
               R"("group_id":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0","group_name":")" +
               name + R"("}})";
    };
    const std::string tag(35, 't');
    const std::string eight_tags = R"([")" + tag + R"(","b","c","d","e","f","g","h"])";
    const std::string role = "_" + std::string(MAX_ROLE_ID_BYTES - 4, 'r') + "@v1";
    const auto P = ParseOutcome::PARSED;
    const auto R = ParseOutcome::REJECTED;
    struct Row {
        const char* what;
        Parser parser;
        std::string json;
        ParseOutcome outcome;
    };
    const Row rows[] = {
        {"Control: player volume 100", player_command,
         command(R"({"command":"volume","volume":100})"), P},
        {"player volume 101", player_command, command(R"({"command":"volume","volume":101})"), R},
        {"player volume 300, past a uint8", player_command,
         command(R"({"command":"volume","volume":300})"), R},
        {"Control: output_delay_ms 5000", player_command,
         command(R"({"command":"set_output_delay","output_delay_ms":5000})"), P},
        {"output_delay_ms 5001", player_command,
         command(R"({"command":"set_output_delay","output_delay_ms":5001})"), R},
        {"Control: controller volume 0", controller, state("controller", R"({"volume":0})"), P},
        {"controller volume -1", controller, state("controller", R"({"volume":-1})"), R},
        {"Control: color component 255", color,
         state("color", R"({"timestamp":1,"primary":[255,0,0]})"), P},
        {"color component 256", color, state("color", R"({"timestamp":1,"primary":[256,0,0]})"),
         R},
        {"output_delay_ms 1e19", player_command,
         command(R"({"command":"set_output_delay","output_delay_ms":1e19})"), R},
        {"output_delay_ms -1e19", player_command,
         command(R"({"command":"set_output_delay","output_delay_ms":-1e19})"), R},
        {"color component 256.0", color,
         state("color", R"({"timestamp":1,"primary":[256.0,0,0]})"), R},
        {"color of four components", color,
         state("color", R"({"timestamp":1,"primary":[1,2,3,4]})"), R},
        {"Control: track 1", metadata, state("metadata", R"({"timestamp":1,"track":1})"), P},
        {"track 1e19", metadata, state("metadata", R"({"timestamp":1,"track":1e19})"), P},
        {"track 0", metadata, state("metadata", R"({"timestamp":1,"track":0})"), R},
        {"Control: a 64-byte server name, 8 languages, one of 35 bytes", hello,
         server_hello(std::string(MAX_FRIENDLY_NAME_BYTES, 'n'), eight_tags), P},
        {"a 65-byte server name", hello,
         server_hello(std::string(MAX_FRIENDLY_NAME_BYTES + 1, 'n'), R"(["en"])"), R},
        {"9 languages", hello, server_hello("srv", R"(["a","b","c","d","e","f","g","h","i"])"), R},
        {"Control: one language", hello, server_hello("srv", R"(["en"])"), P},
        {"no languages", hello, server_hello("srv", "[]"), R},
        {"a 36-byte language tag", hello, server_hello("srv", R"([")" + tag + R"(t"])"), R},
        {"Control: a 64-byte active_roles entry", activate, active_role(role), P},
        {"a 65-byte active_roles entry", activate, active_role(role + "1"), R},
        {"an active_roles entry with a space", activate, active_role("player @v1"), R},
        {"Control: a 64-byte group_name", group,
         group_name(std::string(MAX_FRIENDLY_NAME_BYTES, 'g')), P},
        {"a 65-byte group_name", group, group_name(std::string(MAX_FRIENDLY_NAME_BYTES + 1, 'g')),
         R},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(row.json, doc, root));
        EXPECT_EQ(row.parser(root), row.outcome);
    }
}

// roles/source/v1.md "server/hello source@v1 support object": the codecs the server accepts in
// client-stream/start, which must include pcm and flac, with unrecognized identifiers ignored. A
// malformed object rejects only itself, never the hello.
TEST(Protocol, ServerHelloSourceSupportListsAcceptedCodecs) {
    using Codecs = EnumSet<SendspinCodecFormat>;
    const Codecs PCM_FLAC{SendspinCodecFormat::PCM, SendspinCodecFormat::FLAC};
    struct Row {
        const char* payload;
        std::optional<Codecs> codecs;
    };
    const Row rows[] = {
        // Control: a listed codec set parses.
        {R"("source@v1_support":{"supported_codecs":["pcm","flac","opus"]})",
         Codecs{SendspinCodecFormat::PCM, SendspinCodecFormat::FLAC, SendspinCodecFormat::OPUS}},
        // An unrecognized identifier is dropped, the rest kept.
        {R"("source@v1_support":{"supported_codecs":["pcm","mp3","flac"]})", PCM_FLAC},
        // A repeated identifier names its codec once.
        {R"("source@v1_support":{"supported_codecs":["pcm","flac","pcm"]})", PCM_FLAC},
        // A non-string entry rejects the object.
        {R"("source@v1_support":{"supported_codecs":["pcm",7,"flac"]})", std::nullopt},
        // A list without both pcm and flac rejects the object.
        {R"("source@v1_support":{"supported_codecs":[]})", std::nullopt},
        {R"("source@v1_support":{"supported_codecs":["mp3"]})", std::nullopt},
        {R"("source@v1_support":{"supported_codecs":["pcm","opus"]})", std::nullopt},
        {R"("source@v1_support":{"supported_codecs":["opus"]})", std::nullopt},
        // No support object: the server does not support source@v1.
        {R"("languages":["en"])", std::nullopt},
        // A support object without a codec array is rejected as a whole.
        {R"("source@v1_support":{})", std::nullopt},
        {R"("source@v1_support":{"supported_codecs":"pcm"})", std::nullopt},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.payload);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/hello","payload":{"name":"srv",)") +
                              row.payload + "}}",
                          doc, root));
        ServerHelloMessage msg;
        ASSERT_EQ(process_server_hello_message(root, &msg), ParseOutcome::PARSED);
        EXPECT_EQ(msg.name, "srv");
        EXPECT_EQ(msg.source_codecs, row.codecs);
    }
}

// roles/visualizer/v1.md "Server -> Client: stream/start visualizer object": types (a string[]) and
// rate_max are required, tracks_downbeats is required if types includes 'beat', and a stream that
// advertises SPECTRUM carries a valid spectrum config with a non-zero bin count, without which the
// expected size of binary spectrum messages is indeterminate. Like any malformed section, a
// visualizer object missing one rejects the whole message, so the valid player section beside it
// does not start a stream. An unrecognized type string is skipped, and the types are a subset, so
// a repeat is held once.
TEST(Protocol, StreamStartRejectsAnIncompleteVisualizerSection) {
    struct Row {
        const char* name;
        const char* visualizer;
        bool accepted;
        bool tracks_downbeats;
        uint8_t spectrum_bins;  // 0: no spectrum config
        EnumSet<VisualizerDataType> types{};
    };
    const Row rows[] = {
        {"Control: SPECTRUM with a valid config",
         R"({"types":["spectrum"],"rate_max":30,)"
         R"("spectrum":{"n_disp_bins":32,"scale":"log","f_min":20,"f_max":20000}})",
         true, false, 32, {VisualizerDataType::SPECTRUM}},
        {"Control: beat with tracks_downbeats",
         R"({"types":["beat"],"rate_max":30,"tracks_downbeats":true})", true, true, 0,
         {VisualizerDataType::BEAT}},
        {"Control: an unrecognized type is skipped and a repeated one counted once",
         R"({"types":["peak","bogus","loudness","peak"],"rate_max":30})", true, false, 0,
         {VisualizerDataType::LOUDNESS, VisualizerDataType::PEAK}},
        {"no types", R"({"rate_max":30})", false, false, 0},
        {"types that is not an array", R"({"types":"loudness","rate_max":30})", false, false, 0},
        {"a types entry that is not a string", R"({"types":["loudness",42],"rate_max":30})", false,
         false, 0},
        {"no rate_max", R"({"types":["loudness"]})", false, false, 0},
        {"a rate_max that is not an integer", R"({"types":["loudness"],"rate_max":"30"})", false,
         false, 0},
        {"beat without tracks_downbeats", R"({"types":["beat"],"rate_max":30})", false, false, 0},
        {"a tracks_downbeats that is not a boolean",
         R"({"types":["beat"],"rate_max":30,"tracks_downbeats":1})", false, false, 0},
        {"SPECTRUM with no spectrum object", R"({"types":["spectrum"],"rate_max":30})", false,
         false, 0},
        {"a zero bin count",
         R"({"types":["spectrum"],"rate_max":30,"spectrum":{"n_disp_bins":0,"scale":"log",)"
         R"("f_min":20,"f_max":20000}})",
         false, false, 0},
        {"a bin count that is not an integer",
         R"({"types":["spectrum"],"rate_max":30,"spectrum":{"n_disp_bins":"32","scale":"log",)"
         R"("f_min":20,"f_max":20000}})",
         false, false, 0},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"stream/start","payload":{)"
                                      R"("player":{"codec":"pcm","sample_rate":48000,)"
                                      R"("channels":2,"bit_depth":16},"visualizer":)") +
                              row.visualizer + "}}",
                          doc, root));
        StreamStartMessage msg;
        EXPECT_EQ(stream_start_accepted(root, STREAM_START_ROLES, &msg), row.accepted);
        EXPECT_EQ(msg.player.has_value(), row.accepted)
            << "the player section survived a message the parser rejected";
        ASSERT_EQ(msg.visualizer.has_value(), row.accepted);
        if (row.accepted) {
            EXPECT_EQ(msg.visualizer->rate_max, 30);
            EXPECT_EQ(msg.visualizer->types, row.types);
            EXPECT_EQ(msg.visualizer->tracks_downbeats, row.tracks_downbeats);
            ASSERT_EQ(msg.visualizer->spectrum.has_value(), row.spectrum_bins != 0);
            if (row.spectrum_bins != 0) {
                EXPECT_EQ(msg.visualizer->spectrum->n_disp_bins, row.spectrum_bins);
            }
        }
    }
}

// supported_commands is validated element-by-element. roles/controller/v1.md "server/state
// controller object" has clients ignore an entry they do not recognize, so it is dropped (and
// logged) while the valid commands around it are kept. The same section makes them a subset, so a
// repeated command is held once.
TEST(Protocol, ControllerSupportedCommandsValidation) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/state","payload":{"controller":)"
                      R"({"supported_commands":["mute","bogus","play","mute"]}}})",
                      doc, root));
    ControllerStatePayload controller;
    ASSERT_EQ(process_server_state_controller(root, &controller), ParseOutcome::PARSED);

    EXPECT_EQ(controller.supported_commands,
              (ControllerCommandSet{SendspinControllerCommand::PLAY, SendspinControllerCommand::MUTE}))
        << "\"bogus\" kept or a valid command dropped";
}

// A field the object omits goes back to its default, whatever the target struct held before, the
// same way the metadata and color objects replace what they omit.
TEST(Protocol, ControllerObjectReplacesEveryFieldItOmits) {
    ControllerStatePayload controller;
    controller.supported_commands = {SendspinControllerCommand::PAUSE};
    controller.volume = 50;
    controller.muted = true;
    controller.repeat = SendspinRepeatMode::ALL;
    controller.shuffle = true;
    controller.seek_max_ms = 215000;

    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/state","payload":{"controller":)"
                      R"({"supported_commands":["play"]}}})",
                      doc, root));
    ASSERT_EQ(process_server_state_controller(root, &controller), ParseOutcome::PARSED);

    EXPECT_EQ(controller.supported_commands, ControllerCommandSet{SendspinControllerCommand::PLAY});
    EXPECT_EQ(controller.volume, 0);
    EXPECT_FALSE(controller.muted);
    EXPECT_EQ(controller.repeat, SendspinRepeatMode::OFF);
    EXPECT_FALSE(controller.shuffle);
    EXPECT_FALSE(controller.seek_max_ms.has_value());
}

// seek_max_ms is the seekable upper bound for absolute seeks: parsed when the server includes it,
// and left absent when omitted so a consumer can tell "unknown range" from 0.
TEST(Protocol, ControllerSeekMaxIsParsedOnlyWhenServed) {
    struct Row {
        const char* name;
        const char* controller_json;
        std::optional<uint32_t> expected;
    };
    const Row rows[] = {
        {"Control: served", R"({"supported_commands":["seek"],"seek_max_ms":215000})", 215000u},
        {"omitted", R"({"supported_commands":["seek_relative"]})", std::nullopt},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/state","payload":{"controller":)") +
                              row.controller_json + "}}",
                          doc, root));
        ControllerStatePayload controller;
        ASSERT_EQ(process_server_state_controller(root, &controller), ParseOutcome::PARSED);
        EXPECT_EQ(controller.seek_max_ms, row.expected);
    }
}

// ============================================================================
// format_client_time_message: hand-rolled int64 formatter checked against snprintf
// ============================================================================

// snprintf is the reference implementation; the hand-rolled formatter must match it byte-for-byte.
static std::string reference_time_message(int64_t v) {
    char buf[128];
    std::snprintf(buf, sizeof(buf),
                  R"({"type":"client/time","payload":{"client_transmitted":%lld}})",
                  static_cast<long long>(v));
    return std::string(buf);
}

// The hand-rolled clz-based formatter must match the oracle byte for byte: first the boundary
// values a random draw practically never produces (digit-count edges, and INT64_MIN, whose
// negation overflows), then thousands of pseudo-random int64s for the digit counts in between.
TEST(Protocol, FormatTimeMessageMatchesSnprintf) {
    char buf[TIME_MESSAGE_BUF_SIZE];
    auto check = [&buf](int64_t v) {
        const size_t n = format_client_time_message(buf, sizeof(buf), v);
        ASSERT_GT(n, 0u) << "v=" << v;
        ASSERT_EQ(std::string(buf, n), reference_time_message(v)) << "v=" << v;
    };

    const int64_t edge_cases[] = {0,   1,     -1,     9,         10,        99,
                                  100, 12345, -12345, INT64_MAX, INT64_MIN, INT64_MIN + 1};
    for (const int64_t v : edge_cases) {
        check(v);
    }

    std::mt19937_64 rng(0xC0FFEE);  // fixed seed -> deterministic, reproducible failures
    std::uniform_int_distribution<int64_t> dist(INT64_MIN, INT64_MAX);
    for (int i = 0; i < 20000; ++i) {
        check(dist(rng));
    }
}

TEST(Protocol, FormatTimeMessageRejectsTooSmallBuffer) {
    char buf[10];
    EXPECT_EQ(format_client_time_message(buf, sizeof(buf), 123), 0u);
}

// ============================================================================
// Outgoing message formatting (round-trip through the parser)
// ============================================================================

TEST(Protocol, FormatClientCommandVolume) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message({.command = SendspinControllerCommand::VOLUME, .volume = 50},
                                     message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["type"], "client/command");
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "volume");
    EXPECT_EQ(doc["payload"]["controller"]["volume"].as<int>(), 50);
    // The mute payload belongs to a different command and must not leak in.
    EXPECT_FALSE(doc["payload"]["controller"]["mute"].is<bool>());
}

// MUTE carries a boolean payload (a separate branch from VOLUME's uint8_t).
TEST(Protocol, FormatClientCommandMute) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message({.command = SendspinControllerCommand::MUTE, .muted = true},
                                     message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "mute");
    ASSERT_TRUE(doc["payload"]["controller"]["mute"].is<bool>());
    EXPECT_TRUE(doc["payload"]["controller"]["mute"].as<bool>());
    EXPECT_FALSE(doc["payload"]["controller"]["volume"].is<int>());
}

// SEEK carries an absolute position_ms; unrelated payload fields must not leak in.
TEST(Protocol, FormatClientCommandSeek) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message(
            {.command = SendspinControllerCommand::SEEK, .position_ms = 30000}, message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "seek");
    ASSERT_TRUE(doc["payload"]["controller"]["position_ms"].is<uint32_t>());
    EXPECT_EQ(doc["payload"]["controller"]["position_ms"].as<uint32_t>(), 30000u);
    EXPECT_FALSE(doc["payload"]["controller"]["offset_ms"].is<int>());
    EXPECT_FALSE(doc["payload"]["controller"]["volume"].is<int>());
}

// SEEK_RELATIVE carries a signed offset_ms (negative offsets seek backward).
TEST(Protocol, FormatClientCommandSeekRelative) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message(
            {.command = SendspinControllerCommand::SEEK_RELATIVE, .offset_ms = -10000}, message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "seek_relative");
    ASSERT_TRUE(doc["payload"]["controller"]["offset_ms"].is<int>());
    EXPECT_EQ(doc["payload"]["controller"]["offset_ms"].as<int>(), -10000);
    EXPECT_FALSE(doc["payload"]["controller"]["position_ms"].is<int>());
}

// A parameter that does not match the command is dropped at serialization (position_ms on VOLUME).
TEST(Protocol, FormatClientCommandDropsMismatchedParam) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message(
            {.command = SendspinControllerCommand::VOLUME, .volume = 40, .position_ms = 99999},
            message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "volume");
    EXPECT_EQ(doc["payload"]["controller"]["volume"].as<int>(), 40);
    EXPECT_FALSE(doc["payload"]["controller"]["position_ms"].is<int>());
}

// A no-argument command (PLAY) emits just the command, with no payload fields present.
TEST(Protocol, FormatClientCommandNoArgs) {
    const std::string out = built_text([&](JsonDocument& message) {
        build_client_command_message({.command = SendspinControllerCommand::PLAY}, message);
    });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["controller"]["command"], "play");
    EXPECT_FALSE(doc["payload"]["controller"]["volume"].is<int>());
    EXPECT_FALSE(doc["payload"]["controller"]["mute"].is<bool>());
}

// Every device_info identity field (product_name, manufacturer, software_version, mac_address)
// is optional and serialized only when present.
TEST(Protocol, FormatClientHelloDeviceInfoFieldsPresent) {
    ClientHelloMessage msg;
    msg.name = "Speaker";
    DeviceInfoObject info{};
    info.product_name = "Speaker Pro";
    info.manufacturer = "ESPHome";
    info.software_version = "1.2.3";
    info.mac_address = "aa:bb:cc:dd:ee:ff";
    msg.device_info = info;

    const std::string out =
        built_text([&](JsonDocument& message) { build_client_hello_message(&msg, message); });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["payload"]["device_info"]["product_name"], "Speaker Pro");
    EXPECT_STREQ(doc["payload"]["device_info"]["manufacturer"], "ESPHome");
    EXPECT_STREQ(doc["payload"]["device_info"]["software_version"], "1.2.3");
    EXPECT_STREQ(doc["payload"]["device_info"]["mac_address"], "aa:bb:cc:dd:ee:ff");
}

// roles/visualizer/v1.md "client/hello visualizer@v1 support object": buffer_capacity is the
// object's only field. The stream configuration is dynamic and belongs to client/state, so a
// hello that repeated it there would put the server on a superseded reading of the session.
TEST(Protocol, FormatClientHelloVisualizerSupport) {
    ClientHelloMessage msg;
    msg.name = "Speaker";
    msg.supported_roles.push_back(SendspinRole::VISUALIZER);
    VisualizerSupportObject vis{};
    vis.buffer_capacity = 8192;
    msg.visualizer_support = vis;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    EXPECT_STREQ(doc["payload"]["supported_roles"][0], "visualizer@v1");
    JsonObject support = doc["payload"]["visualizer@v1_support"];
    EXPECT_EQ(support["buffer_capacity"].as<int>(), 8192);
    EXPECT_EQ(support.size(), 1U);
    EXPECT_TRUE(support["types"].isUnbound());
    EXPECT_TRUE(support["rate_max"].isUnbound());
    EXPECT_TRUE(support["spectrum"].isUnbound());
}

// roles/visualizer/v1.md "client/state visualizer object": the requested types, the periodic
// frame-rate cap, and the spectrum layout, which is sent only with that type.
TEST(Protocol, FormatClientStateVisualizerCarriesStreamConfig) {
    ClientStateMessage msg;
    ClientVisualizerStateObject vis{};
    const std::array types = {VisualizerDataType::BEAT, VisualizerDataType::LOUDNESS,
                              VisualizerDataType::F_PEAK, VisualizerDataType::SPECTRUM,
                              VisualizerDataType::PEAK};
    vis.types = types;
    vis.rate_max = 60;
    vis.spectrum = VisualizerSpectrumConfig{
        .n_disp_bins = 32,
        .scale = VisualizerSpectrumScale::MEL,
        .f_min = 40,
        .f_max = 16000,
    };
    msg.visualizer = vis;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    JsonObject state = doc["payload"]["visualizer"];
    ASSERT_TRUE(state["types"].is<JsonArray>());
    EXPECT_EQ(state["types"].size(), 5U);
    EXPECT_STREQ(state["types"][4], "peak");
    EXPECT_EQ(state["rate_max"].as<int>(), 60);
    EXPECT_EQ(state["spectrum"]["n_disp_bins"].as<int>(), 32);
    EXPECT_STREQ(state["spectrum"]["scale"], "mel");
    EXPECT_EQ(state["spectrum"]["f_min"].as<int>(), 40);
    EXPECT_EQ(state["spectrum"]["f_max"].as<int>(), 16000);
    // buffer_capacity is a hello field; repeating it here is not part of this object.
    EXPECT_TRUE(state["buffer_capacity"].isUnbound());
}

// A client that asks for no visualization data still reports both required keys: types as an
// empty array, and the frame-rate cap that applies once it asks for a periodic type.
TEST(Protocol, FormatClientStateVisualizerWithoutTypesStillReportsRateMax) {
    ClientStateMessage msg;
    ClientVisualizerStateObject vis{};
    vis.rate_max = 24;
    msg.visualizer = vis;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    ASSERT_TRUE(doc["payload"]["visualizer"]["types"].is<JsonArrayConst>());
    EXPECT_EQ(doc["payload"]["visualizer"]["types"].as<JsonArrayConst>().size(), 0u);
    EXPECT_EQ(doc["payload"]["visualizer"]["rate_max"].as<int>(), 24);
    EXPECT_TRUE(doc["payload"]["visualizer"]["spectrum"].isUnbound());
}

// Control: a client with no visualizer role sends no visualizer object at all.
TEST(Protocol, FormatClientStateOmitsVisualizerWhenUnset) {
    ClientStateMessage msg;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_TRUE(doc["payload"]["visualizer"].isUnbound());
}

// Unset optional identity fields must not emit their keys.
TEST(Protocol, FormatClientHelloDeviceInfoFieldsAbsent) {
    ClientHelloMessage msg;
    msg.name = "Speaker";
    msg.device_info = DeviceInfoObject{};

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    EXPECT_FALSE(doc["payload"]["device_info"]["product_name"].is<const char*>());
    EXPECT_FALSE(doc["payload"]["device_info"]["manufacturer"].is<const char*>());
    EXPECT_FALSE(doc["payload"]["device_info"]["software_version"].is<const char*>());
    EXPECT_FALSE(doc["payload"]["device_info"]["mac_address"].is<const char*>());
}

// ============================================================================
// Application-specific roles in client/hello
// ============================================================================

// messaging.md "client/hello": application-specific roles follow the library's own roles in
// supported_roles, and a support object is keyed "<role>_support", for a name as long as start()
// admits too. The role without one sends no key, and the defined role keeps its place and its
// support object.
TEST(Protocol, FormatClientHelloApplicationRoles) {
    ClientHelloMessage msg;
    msg.name = "Speaker";
    msg.supported_roles.push_back(SendspinRole::VISUALIZER);
    VisualizerSupportObject vis{};
    vis.buffer_capacity = 4096;
    msg.visualizer_support = vis;
    const std::string longest =
        "_" + std::string(MAX_APPLICATION_ROLE_NAME_BYTES - 4, 'a') + "@v1";
    const SendspinApplicationRole app_roles[] = {
        {"_acme_pairing@v1", std::string(R"({"port":8930})")},
        {"_acme_display@v2", std::nullopt},
        {longest, std::string(R"({"b":true})")},
    };
    msg.application_roles = app_roles;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    JsonArrayConst roles = doc["payload"]["supported_roles"];
    ASSERT_EQ(roles.size(), 4U);
    EXPECT_STREQ(roles[0], "visualizer@v1");
    EXPECT_STREQ(roles[1], "_acme_pairing@v1");
    EXPECT_STREQ(roles[2], "_acme_display@v2");
    EXPECT_EQ(roles[3].as<std::string>(), longest);

    JsonObjectConst support = doc["payload"]["_acme_pairing@v1_support"];
    ASSERT_FALSE(support.isNull());
    EXPECT_EQ(support.size(), 1U);
    EXPECT_EQ(support["port"].as<int>(), 8930);
    EXPECT_TRUE(doc["payload"]["_acme_display@v2_support"].isUnbound());
    EXPECT_TRUE(doc["payload"][longest + "_support"]["b"].as<bool>());
    EXPECT_EQ(doc["payload"]["visualizer@v1_support"]["buffer_capacity"].as<int>(), 4096);
}

// README.md "Application-Specific Roles": a leading `_` and an explicit `@version`.
TEST(ApplicationRole, NameNeedsLeadingUnderscoreAndVersion) {
    struct Row {
        const char* name;
        std::string role;
        bool expect_ok;
    };
    // MAX_APPLICATION_ROLE_NAME_BYTES bytes with "_" and "@v1"
    const std::string longest =
        "_" + std::string(MAX_APPLICATION_ROLE_NAME_BYTES - 4, 'a') + "@v1";
    const Row rows[] = {
        {"defined role", "player@v1", false},
        {"no version", "_acme_display", false},
        {"empty version", "_acme_display@", false},
        {"no name", "_@v1", false},
        {"two @", "_acme@v1@v2", false},
        {"space", "_acme display@v1", false},
        {"quote, which JSON escapes", "_acme\"display@v1", false},
        {"backslash, which JSON escapes", "_acme\\display@v1", false},
        {"DEL", "_acme\x7f" "display@v1", false},
        {"non-ASCII", "_acme\xc3\xa9@v1", false},
        {"empty", "", false},
        {"one byte too long", "_a" + longest.substr(1), false},
        // Control: well-formed names, the shortest and the longest included.
        {"vendor-prefixed", "_acme_display@v1", true},
        {"shortest", "_a@1", true},
        {"longest", longest, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(is_valid_application_role_name(row.role), row.expect_ok);
    }
}

// The support object is embedded without a second parse, so start() sends ArduinoJson's own
// serialization: anything but one JSON object, an object nested deeper than client/hello's 10
// levels leave room for under its root and payload (messaging.md "client/hello"), or strings that
// are not UTF-8 or hold a control byte (which the serializer would emit raw), is refused, and
// lenient input the parser accepts goes out as standard JSON.
TEST(ApplicationRole, SupportJsonIsNormalizedToOneObject) {
    struct Row {
        const char* name;
        std::string json;
        std::optional<std::string> expect;
    };
    // An object nested `levels` deep, itself level 1
    const auto nested = [](size_t levels) {
        std::string json = "{}";
        for (size_t i = 1; i < levels; ++i) {
            json = R"({"a":)" + json + "}";
        }
        return json;
    };
    const Row rows[] = {
        {"nested 9 levels", nested(9), std::nullopt},
        {"array", "[1]", std::nullopt},
        {"number", "8930", std::nullopt},
        {"truncated", R"({"port":)", std::nullopt},
        {"trailing value", R"({"port":1}{})", std::nullopt},
        {"trailing junk", R"({"port":1} x)", std::nullopt},
        {"invalid UTF-8", "{\"a\":\"\xc3\x28\"}", std::nullopt},
        {"surrogate in UTF-8", "{\"a\":\"\xed\xa0\x80\"}", std::nullopt},
        {"empty", "", std::nullopt},
        {"unquoted key", "{port:1}", R"({"port":1})"},
        {"single quotes", "{'a':'b'}", R"({"a":"b"})"},
        {"raw control byte", "{\"a\":\"x\x01\"}", std::nullopt},
        {"escaped control byte", R"({"a":"x\u0001"})", std::nullopt},
        // Control: objects, with surrounding whitespace, nesting and multi-byte UTF-8.
        {"object", R"({"port":8930})", R"({"port":8930})"},
        {"empty object", "{}", "{}"},
        {"padded", " { \"a\" : {\"b\":[1,2]}}\n", R"({"a":{"b":[1,2]}})"},
        {"nested 8 levels", nested(8), nested(8)},
        {"UTF-8", "{\"a\":\"\xc3\xa9\xf0\x9f\x8e\xb5\"}", "{\"a\":\"\xc3\xa9\xf0\x9f\x8e\xb5\"}"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(normalize_support_object_json(row.json), row.expect);
    }
}

// messaging.md "client/hello": at most 16384 bytes. client_hello_fits() measures the longest hello
// a connection could send from the one start() builds: unpaired access off ("false" is longer than
// "true") and a MAC address where none was detected yet.
TEST(Protocol, ClientHelloFitsMeasuresTheLongestHello) {
    constexpr size_t CAP = 16384;
    const auto wire_size = [](const ClientHelloMessage& msg) {
        return built_text([&](JsonDocument& message) { build_client_hello_message(&msg, message); })
            .size();
    };
    // What a detected MAC adds to the hello
    size_t mac_bytes = 0;
    {
        ClientHelloMessage msg;
        msg.device_info.emplace();
        const size_t without = wire_size(msg);
        msg.device_info->mac_address = "aa:bb:cc:dd:ee:ff";
        mac_bytes = wire_size(msg) - without;
    }

    struct Row {
        const char* name;
        bool unpaired_access;
        bool has_mac;
        size_t size;  // the hello's size as given, set by padding its name
        bool expect_fits;
    };
    const Row rows[] = {
        {"one byte over", false, true, CAP + 1, false},
        {"a MAC detected later puts it over", false, false, CAP - mac_bytes + 1, false},
        {"unpaired access turned off puts it over", true, true, CAP, false},
        // Control: the longest hello exactly at the cap.
        {"exactly the cap", false, true, CAP, true},
        {"room left for a MAC detected later", false, false, CAP - mac_bytes, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientHelloMessage msg;
        msg.device_info.emplace();
        if (row.has_mac) {
            msg.device_info->mac_address = "aa:bb:cc:dd:ee:ff";
        }
        msg.unpaired_access_enabled = row.unpaired_access;
        msg.name = "";  // a default string_view, with no data, goes out as null
        const std::string name(row.size - wire_size(msg), 'n');
        msg.name = name;
        ASSERT_EQ(wire_size(msg), row.size);
        EXPECT_EQ(client_hello_fits(msg, false), row.expect_fits);
    }
}

// A server can rename a client whose name is adjustable to any name it would accept, so
// client_hello_fits() measures that hello with the longest: 64 bytes that each escape to two.
TEST(Protocol, ClientHelloFitsMeasuresAnAdjustableNameAtItsLongest) {
    constexpr size_t CAP = 16384;
    const auto wire_size = [](const ClientHelloMessage& msg) {
        return built_text([&](JsonDocument& message) { build_client_hello_message(&msg, message); })
            .size();
    };
    const std::string longest(MAX_FRIENDLY_NAME_BYTES, '"');
    struct Row {
        const char* name;
        bool adjustable;
        size_t size;  // the hello's size with the longest name in place of its own
        bool expect_fits;
    };
    const Row rows[] = {
        {"over the cap with the longest name", true, CAP + 1, false},
        // Control: the longest name exactly at the cap.
        {"the longest name at the cap", true, CAP, true},
        // Control: a name that is not adjustable is measured as it is.
        {"a name that is not adjustable", false, CAP + 1, true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientHelloMessage msg;
        msg.device_info.emplace();
        msg.device_info->mac_address = "aa:bb:cc:dd:ee:ff";
        msg.unpaired_access_enabled = false;
        msg.name = longest;
        msg.device_info->product_name = "";
        const std::string padding(row.size - wire_size(msg), 'p');
        msg.device_info->product_name = padding;
        ASSERT_EQ(wire_size(msg), row.size);
        msg.name = "Kitchen";
        EXPECT_EQ(client_hello_fits(msg, row.adjustable), row.expect_fits);
    }
}

// messaging.md "client/leave": the message carries no payload fields, but the envelope shape is
// the same as every other message's.
TEST(Protocol, FormatClientLeaveHasEmptyPayload) {
    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(
        doc, built_text([&](JsonDocument& message) { build_client_leave_message(message); })));
    EXPECT_STREQ(doc["type"].as<const char*>(), "client/leave");
    ASSERT_TRUE(doc["payload"].is<JsonObject>());
    EXPECT_EQ(doc["payload"].as<JsonObject>().size(), 0U);
}

// ============================================================================
// client/state field set
// ============================================================================

// roles/player/v1.md "client/state player object": output_delay_ms, required_lead_time_ms and
// min_buffer_ms are always present in the player object, each under its own key. The three values
// differ here so a serializer that emitted one of them under another's key would be caught.
TEST(Protocol, FormatClientStatePlayerCarriesTimingFields) {
    ClientStateMessage msg;
    ClientPlayerStateObject player{};
    player.output_delay_ms = 120;
    player.required_lead_time_ms = 340;
    player.min_buffer_ms = 560;
    msg.player = player;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_EQ(doc["payload"]["player"]["output_delay_ms"].as<uint16_t>(), 120);
    EXPECT_EQ(doc["payload"]["player"]["required_lead_time_ms"].as<uint16_t>(), 340);
    EXPECT_EQ(doc["payload"]["player"]["min_buffer_ms"].as<uint16_t>(), 560);
}

// roles/player/v1.md "client/hello player@v1 support object" lists only supported_formats and
// buffer_capacity; the commands the player accepts are reported in client/state instead.
TEST(Protocol, FormatClientHelloPlayerSupportOmitsSupportedCommands) {
    ClientHelloMessage msg;
    msg.name = "Speaker";
    msg.supported_roles.push_back(SendspinRole::PLAYER);
    const std::vector<AudioSupportedFormatObject> formats = {
        {SendspinCodecFormat::FLAC, 2, 44100, 16}};
    PlayerSupportObject support{};
    support.supported_formats = formats;
    support.buffer_capacity = 4096;
    msg.player_v1_support = support;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    EXPECT_TRUE(doc["payload"]["player@v1_support"]["supported_commands"].isUnbound());
    // Control: the support object is there, with the two fields the spec defines for it.
    EXPECT_EQ(doc["payload"]["player@v1_support"]["buffer_capacity"].as<int>(), 4096);
    EXPECT_STREQ(doc["payload"]["player@v1_support"]["supported_formats"][0]["codec"], "flac");
}

// roles/player/v1.md "client/state player object": supported_commands is a required key whose
// value is the (possibly empty) list of commands the player accepts. The set has a gap and is
// built out of order, so every command it holds must still be listed.
TEST(Protocol, FormatClientStatePlayerCarriesSupportedCommands) {
    ClientStateMessage msg;
    ClientPlayerStateObject player{};
    player.supported_commands = {SendspinPlayerCommand::SET_OUTPUT_DELAY,
                                 SendspinPlayerCommand::VOLUME};
    msg.player = player;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    JsonArrayConst commands = doc["payload"]["player"]["supported_commands"].as<JsonArrayConst>();
    ASSERT_EQ(commands.size(), 2u);
    EXPECT_STREQ(commands[0], "volume");
    EXPECT_STREQ(commands[1], "set_output_delay");
}

// Control: a player that accepts no command reports the key as an empty array rather than
// dropping it, which a server reads as a player whose state it must not try to set.
TEST(Protocol, FormatClientStatePlayerEmptySupportedCommandsIsStillEmitted) {
    ClientStateMessage msg;
    msg.player = ClientPlayerStateObject{};

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    ASSERT_TRUE(doc["payload"]["player"]["supported_commands"].is<JsonArrayConst>());
    EXPECT_EQ(doc["payload"]["player"]["supported_commands"].as<JsonArrayConst>().size(), 0u);
}

// roles/player/v1.md "client/state player object": volume and muted are optional keys, written
// only when set. The control row's falsy values are still written.
TEST(Protocol, FormatClientStatePlayerOmitsUnsetVolumeAndMuted) {
    struct Row {
        const char* name;
        std::optional<uint8_t> volume;
        std::optional<bool> muted;
    };
    const Row rows[] = {
        {"Control: both set to falsy values", 0, false},
        {"volume unset", std::nullopt, false},
        {"muted unset", 0, std::nullopt},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientStateMessage msg;
        ClientPlayerStateObject player{};
        player.volume = row.volume;
        player.muted = row.muted;
        msg.player = player;

        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_state_message(&msg, message);
                                     })));
        EXPECT_EQ(doc["payload"]["player"]["volume"].is<int>(), row.volume.has_value());
        EXPECT_EQ(doc["payload"]["player"]["muted"].is<bool>(), row.muted.has_value());
    }
}

// Control: zero is a value the server must see reported, not a reason to omit the key. A
// serializer that skipped falsy timing fields would pass the test above and fail this one.
TEST(Protocol, FormatClientStatePlayerReportsZeroTimingFields) {
    ClientStateMessage msg;
    msg.player = ClientPlayerStateObject{};

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    ASSERT_TRUE(doc["payload"]["player"]["required_lead_time_ms"].is<uint16_t>());
    ASSERT_TRUE(doc["payload"]["player"]["min_buffer_ms"].is<uint16_t>());
    EXPECT_EQ(doc["payload"]["player"]["required_lead_time_ms"].as<uint16_t>(), 0);
    EXPECT_EQ(doc["payload"]["player"]["min_buffer_ms"].as<uint16_t>(), 0);
}

// roles/artwork/v1.md "client/state artwork object": each channels entry carries source, format,
// width and height, positional from channel 0. The two channels differ in every field so a
// serializer that wrote one channel's value under another's key would be caught.
TEST(Protocol, FormatClientStateArtworkChannels) {
    ClientStateMessage msg;
    const std::array<ArtworkChannelFormatObject, 2> channel_formats = {{
        {SendspinImageSource::ALBUM, SendspinImageFormat::JPEG, 320, 240},
        {SendspinImageSource::ARTIST, SendspinImageFormat::PNG, 64, 48},
    }};
    ClientArtworkStateObject artwork{};
    artwork.channels = channel_formats;
    msg.artwork = artwork;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    JsonArrayConst channels = doc["payload"]["artwork"]["channels"].as<JsonArrayConst>();
    ASSERT_EQ(channels.size(), 2u);
    EXPECT_STREQ(channels[0]["source"], "album");
    EXPECT_STREQ(channels[0]["format"], "jpeg");
    EXPECT_EQ(channels[0]["width"].as<int>(), 320);
    EXPECT_EQ(channels[0]["height"].as<int>(), 240);
    EXPECT_STREQ(channels[1]["source"], "artist");
    EXPECT_STREQ(channels[1]["format"], "png");
    EXPECT_EQ(channels[1]["width"].as<int>(), 64);
    EXPECT_EQ(channels[1]["height"].as<int>(), 48);
    // messaging.md "Forward compatibility": a channel carries no key the spec does not define for
    // it, so the dimensions travel under these names only.
    EXPECT_TRUE(channels[0]["media_width"].isUnbound());
    EXPECT_TRUE(channels[0]["media_height"].isUnbound());
}

// A channel whose source is 'none' streams nothing, so it carries no format or size: those keys
// are required only for a channel that is actually served.
TEST(Protocol, FormatClientStateArtworkNoneChannelOmitsFormatAndSize) {
    ClientStateMessage msg;
    const std::array<ArtworkChannelFormatObject, 1> channel_formats = {{
        {SendspinImageSource::NONE, SendspinImageFormat::JPEG, 320, 240},
    }};
    ClientArtworkStateObject artwork{};
    artwork.channels = channel_formats;
    msg.artwork = artwork;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    JsonArrayConst channels = doc["payload"]["artwork"]["channels"].as<JsonArrayConst>();
    ASSERT_EQ(channels.size(), 1u);
    EXPECT_STREQ(channels[0]["source"], "none");
    EXPECT_TRUE(channels[0]["format"].isUnbound());
    EXPECT_TRUE(channels[0]["width"].isUnbound());
    EXPECT_TRUE(channels[0]["height"].isUnbound());
}

// Control: a client with no artwork role sends no artwork object at all, which leaves that role's
// state unchanged on the server rather than declaring an empty channel list.
TEST(Protocol, FormatClientStateOmitsArtworkWhenUnset) {
    ClientStateMessage msg;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_TRUE(doc["payload"]["artwork"].isUnbound());
}

// messaging.md "client/state": the client-level field is the boolean `available`. No top-level
// "state" key may appear: a strict-mode server rejects a client/state carrying an unknown field.
TEST(Protocol, FormatClientStateReportsAvailabilityAsABoolean) {
    for (const bool available : {true, false}) {
        SCOPED_TRACE(available ? "available" : "unavailable");
        ClientStateMessage msg;
        msg.available = available;

        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_state_message(&msg, message);
                                     })));
        ASSERT_TRUE(doc["payload"]["available"].is<bool>());
        EXPECT_EQ(doc["payload"]["available"].as<bool>(), available);
        EXPECT_FALSE(doc["payload"]["state"].is<const char*>())
            << "client/state must not carry the legacy top-level 'state' field";
    }
}

// ============================================================================
// client/hello field set
// ============================================================================

// Under encryption, client/hello must NOT contain client_id or version (they move to client/init).
TEST(Protocol, ClientHelloNoClientIdOrVersion) {
    ClientHelloMessage msg;
    msg.name = "TestDevice";
    const std::string out =
        built_text([&](JsonDocument& message) { build_client_hello_message(&msg, message); });

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_FALSE(doc["payload"]["client_id"].is<const char*>())
        << "client_id must NOT appear in client/hello under encryption";
    EXPECT_FALSE(doc["payload"]["version"].is<int>())
        << "version must NOT appear in client/hello under encryption";
}

// The hello carries no trust field: the server learns the client's trust from the PSK the Noise
// handshake matched (messaging.md "client/hello").
TEST(Protocol, ClientHelloOmitsTrustLevel) {
    ClientHelloMessage msg;
    msg.name = "TestDevice";

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    EXPECT_TRUE(doc["payload"]["trust_level"].isUnbound());
    // Control: the sibling always-emitted field is still there.
    EXPECT_TRUE(doc["payload"]["unpaired_access"]["enabled"].is<bool>());
}

// unpaired_access.enabled is always emitted, carrying whatever the client was configured with.
TEST(Protocol, ClientHelloUnpairedAccessIsAlwaysEmitted) {
    for (const bool enabled : {true, false}) {
        SCOPED_TRACE(enabled ? "enabled" : "disabled");
        ClientHelloMessage msg;
        msg.name = "TestDevice";
        msg.unpaired_access_enabled = enabled;

        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_hello_message(&msg, message);
                                     })));
        EXPECT_EQ(doc["payload"]["unpaired_access"]["enabled"].as<bool>(), enabled);
    }
}

// pairing.md "client/hello pair-method descriptor": supported_pair_methods is an object keyed by
// method identifier, so the method names its descriptor rather than sitting inside it.
TEST(Protocol, ClientHelloPairMethodsAreKeyedByMethod) {
    ClientHelloMessage msg;
    msg.name = "TestDevice";
    const std::vector<std::string> locations = {"device"};
    PairMethodDescriptor psk_desc;
    psk_desc.method = SendspinPairMethod::PAIRING_PSK;
    psk_desc.locations = locations;
    msg.supported_pair_methods.push_back(psk_desc);
    PairMethodDescriptor static_desc;
    static_desc.method = SendspinPairMethod::STATIC_PAIRING_CODE;
    msg.supported_pair_methods.push_back(static_desc);

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    JsonObjectConst methods = doc["payload"]["supported_pair_methods"].as<JsonObjectConst>();
    ASSERT_EQ(methods.size(), 2u);
    ASSERT_TRUE(methods["pairing_psk"].is<JsonObjectConst>());
    ASSERT_TRUE(methods["static_pairing_code"].is<JsonObjectConst>());
    // The key replaces the field: a descriptor that also named itself would look like an
    // unrecognized field to a server reading the descriptor.
    EXPECT_TRUE(methods["pairing_psk"]["method"].isUnbound());
    EXPECT_STREQ(methods["pairing_psk"]["locations"][0], "device");
    EXPECT_TRUE(methods["static_pairing_code"]["locations"].isUnbound());
}

// supported_pair_methods: the field itself is REQUIRED on the wire even when there are no
// methods to advertise (messaging.md "client/hello" section): it must be emitted as an empty object,
// not omitted, since every client is expected to implement at least pairing_psk.
TEST(Protocol, ClientHelloNoSupportedPairMethods) {
    ClientHelloMessage msg;
    msg.name = "TestDevice";
    // supported_pair_methods is empty by default

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    ASSERT_TRUE(doc["payload"]["supported_pair_methods"].is<JsonObjectConst>());
    EXPECT_EQ(doc["payload"]["supported_pair_methods"].as<JsonObjectConst>().size(), 0u);
}

// ============================================================================
// server/activate parse
// ============================================================================

// messaging.md "server/activate": activities is the list the server is turning on. An absent
// active_roles stays nullopt (it is sticky, so an empty list would mean "no roles" instead).
TEST(Protocol, ServerActivateParsesTheActivitiesList) {
    struct Row {
        const char* name;
        const char* activities_json;
        ActivitySet expected;
    };
    const Row rows[] = {
        {"Control: one activity", R"(["playback"])", {SendspinActivity::PLAYBACK}},
        {"both activities",
         R"(["playback","pairing"])",
         {SendspinActivity::PLAYBACK, SendspinActivity::PAIRING}},
        {"none", "[]", {}},
        {"an escaped NUL does not cut a value short", R"(["playback\u0000x"])", {}},
    };

    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/activate","payload":{"activities":)") +
                              row.activities_json + "}}",
                          doc, root));

        ServerActivateMessage msg;
        ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
        EXPECT_EQ(msg.activities, row.expected);
        EXPECT_FALSE(msg.active_roles.has_value()) << "absent active_roles must be nullopt (sticky)";
        EXPECT_FALSE(msg.pairing_method.has_value());
    }
}

// messaging.md "server/activate": a present active_roles is the new set, read as the roles this
// library implements plus whether it names any role at all. A version this library does not
// implement sets no bit but still makes the set non-empty, which admission reads, and so does an
// entry that is not a string. A null active_roles keeps the prior set, and one that is not an array
// rejects the activate. An entry that is neither a role the client lists (here the player and the
// metadata role) nor one of its application roles, which the parser is given, makes the set name an
// unlisted role, wherever it stands in the list.
TEST(Protocol, ServerActivateReadsActiveRoles) {
    const std::vector<SendspinApplicationRole> application_roles = {
        {"_acme_display@v1", std::nullopt}, {"_acme_lights@v1", std::nullopt}};
    const auto player = static_cast<uint16_t>(role_mask_bit(SendspinRole::PLAYER));
    const auto listed =
        static_cast<uint16_t>(player | role_mask_bit(SendspinRole::METADATA));
    struct Row {
        const char* name;
        const char* roles_json;
        bool accepted;
        bool has_roles;
        uint16_t mask;
        bool empty;
        bool names_unlisted_role;
        bool given_application_roles{true};
    };
    const Row rows[] = {
        {"Control: implemented roles", R"(["player@v1","metadata@v1"])", true, true, listed, false,
         false},
        {"an implemented role the client does not list", R"(["player@v1","color@v1"])", true, true,
         static_cast<uint16_t>(player | role_mask_bit(SendspinRole::COLOR)), false, true},
        {"a version this library does not implement", R"(["player@v2"])", true, true, 0, false,
         true},
        {"an explicit empty set", "[]", true, true, 0, true, false},
        {"an entry that is not a string", "[7]", true, true, 0, false, true},
        {"null keeps the prior set", "null", true, false, 0, false, false},
        {"a string", R"("player@v1")", false, false, 0, false, false},
        {"an object", R"({"player@v1":true})", false, false, 0, false, false},
        {"Control: one of the client's application roles", R"(["_acme_lights@v1"])", true, true, 0,
         false, false},
        {"another client's application role", R"(["_other_display@v1"])", true, true, 0, false,
         true},
        {"Control: an application role beside an implemented one",
         R"(["_acme_display@v1","player@v1"])", true, true, player, false, false},
        {"another client's application role, then one of the client's",
         R"(["_other@v1","_acme_display@v1"])", true, true, 0, false, true},
        {"an application role, then another client's", R"(["_acme_display@v1","_other@v1"])",
         true, true, 0, false, true},
        {"no application role given to the parser", R"(["_acme_display@v1"])", true, true, 0,
         false, true, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/activate","payload":{"activities":)"
                                      R"(["playback"],"active_roles":)") +
                              row.roles_json + "}}",
                          doc, root));
        ServerActivateMessage msg;
        const ParseOutcome outcome = process_server_activate_message(
            root, &msg,
            row.given_application_roles ? std::span<const SendspinApplicationRole>(application_roles)
                                        : std::span<const SendspinApplicationRole>());
        EXPECT_EQ(outcome, row.accepted ? ParseOutcome::PARSED : ParseOutcome::IGNORED);
        if (outcome != ParseOutcome::PARSED || !row.accepted) {
            continue;
        }
        EXPECT_EQ(msg.active_roles.has_value(), row.has_roles);
        if (row.has_roles && msg.active_roles.has_value()) {
            EXPECT_EQ(msg.active_roles->mask(), row.mask);
            EXPECT_EQ(msg.active_roles->empty(), row.empty);
            EXPECT_EQ(msg.active_roles->names_unlisted_role(listed), row.names_unlisted_role);
        }
    }
}

// messaging.md "server/activate" nests the pairing parameters: payload.pairing =
// {method, format?, languages?}. The parser must accept this nested form; the flat
// payload.selected_pair_method field is not one this wire format defines.
TEST(Protocol, ServerActivateWithPairingObject) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"pairing":{"method":"pairing_psk"}}})",
        doc, root));

    ServerActivateMessage msg;
    ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
    ASSERT_TRUE(msg.pairing_method.has_value());
    EXPECT_EQ(msg.pairing_method.value(), SendspinPairMethod::PAIRING_PSK);
    EXPECT_FALSE(msg.pairing_format.has_value());
}

// dynamic_pairing_code activations carry the emission format (and optionally languages) inside
// the pairing object; languages is an informational hint and deliberately unparsed, but must not
// break parsing of its siblings.
TEST(Protocol, ServerActivatePairingObjectCarriesFormat) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"pairing":{"method":"dynamic_pairing_code","format":"digits","languages":["ca","es","en"]}}})",
        doc, root));

    ServerActivateMessage msg;
    ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
    ASSERT_TRUE(msg.pairing_method.has_value());
    EXPECT_EQ(msg.pairing_method.value(), SendspinPairMethod::DYNAMIC_PAIRING_CODE);
    ASSERT_TRUE(msg.pairing_format.has_value());
    EXPECT_EQ(msg.pairing_format.value(), SendspinPairingCodeFormat::DIGITS);
}

// The qr_code emission format parses the same way, and an unrecognized format name yields no
// format at all rather than a silently defaulted one: the activation is then not admissible
// (messaging.md "server/activate").
TEST(Protocol, ServerActivatePairingObjectFormatValues) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"pairing":{"method":"dynamic_pairing_code","format":"qr_code"}}})",
        doc, root));
    ServerActivateMessage msg;
    ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
    ASSERT_TRUE(msg.pairing_format.has_value());
    EXPECT_EQ(msg.pairing_format.value(), SendspinPairingCodeFormat::QR_CODE);

    JsonDocument doc2;
    JsonObject root2;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"pairing":{"method":"dynamic_pairing_code","format":"morse"}}})",
        doc2, root2));
    ServerActivateMessage msg2;
    ASSERT_EQ(process_server_activate_message(root2, &msg2), ParseOutcome::PARSED);
    EXPECT_FALSE(msg2.pairing_format.has_value());
}

// payload.selected_pair_method is not a field this wire format defines: a server sending only
// that flat field yields no usable method.
TEST(Protocol, ServerActivateFlatSelectedPairMethodIgnored) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"selected_pair_method":"pairing_psk"}})",
        doc, root));

    ServerActivateMessage msg;
    ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
    EXPECT_FALSE(msg.pairing_method.has_value());
}

// An unrecognized pairing.method string parses as no usable method (the caller answers
// pair/abort method_not_supported).
TEST(Protocol, ServerActivateUnknownPairingMethodIsNullopt) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(
        R"({"type":"server/activate","payload":{"activities":["pairing"],"pairing":{"method":"telepathy"}}})",
        doc, root));

    ServerActivateMessage msg;
    ASSERT_EQ(process_server_activate_message(root, &msg), ParseOutcome::PARSED);
    EXPECT_FALSE(msg.pairing_method.has_value());
}

TEST(Protocol, ServerActivateMissingActivitiesFails) {
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/activate","payload":{}})", doc, root));

    ServerActivateMessage msg;
    EXPECT_EQ(process_server_activate_message(root, &msg), ParseOutcome::IGNORED);
}

// ============================================================================
// Pairing-PSK protocol messages
// ============================================================================

// Every handshake and pairing type string the dispatch recognizes, spelled out as the wire
// spells it. Reached any other way these literals are only exercised by whole encrypted-lifecycle
// scenarios, where a typo in one surfaces as a stalled handshake rather than as a wrong type.
TEST(Protocol, DetermineMessageTypeHandshakeAndPairingTypes) {
    const struct {
        const char* type;
        SendspinServerToClientMessageType expected;
    } cases[] = {
        {"noise/handshake", SendspinServerToClientMessageType::NOISE_HANDSHAKE},
        {"server/pair-init", SendspinServerToClientMessageType::SERVER_PAIR_INIT},
        {"server/pair-auth", SendspinServerToClientMessageType::SERVER_PAIR_AUTH},
        {"server/pair-confirm", SendspinServerToClientMessageType::SERVER_PAIR_CONFIRM},
        {"server/pair-finalize", SendspinServerToClientMessageType::SERVER_PAIR_FINALIZE},
        {"server/unpair", SendspinServerToClientMessageType::SERVER_UNPAIR},
        {"pair/abort", SendspinServerToClientMessageType::PAIR_ABORT},
    };

    for (const auto& test_case : cases) {
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":")") + test_case.type + R"("})", doc, root));
        EXPECT_EQ(determine_message_type(root), test_case.expected) << test_case.type;
    }

    // Control: a type string no entry matches is UNKNOWN, so the table above pins the exact
    // strings rather than a prefix any near-miss would satisfy.
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"type":"server/pair-elsewhere"})", doc, root));
    EXPECT_EQ(determine_message_type(root), SendspinServerToClientMessageType::UNKNOWN);
}

// build_client_pair_finalize_message: the exact wire shape (pairing.md "Client -> Server:
// client/pair-finalize"). long_term_psk is base64url of the 32-byte PSK with no padding, so it is
// exactly 43 characters and decodes back to the bytes that went in.
TEST(Protocol, FormatClientPairFinalizeWireShape) {
    std::array<uint8_t, 32> zeros{};
    std::array<uint8_t, 32> counted{};
    for (size_t i = 0; i < counted.size(); ++i) {
        counted[i] = static_cast<uint8_t>(i + 1);  // 1..32
    }

    for (const auto& psk : {zeros, counted}) {
        SCOPED_TRACE(psk[0] == 0 ? "all-zero psk" : "counting psk");
        const std::string out = built_text(
            [&](JsonDocument& message) { build_client_pair_finalize_message(psk, message); });

        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, out)) << "build_client_pair_finalize_message produced invalid "
                                                   "JSON";
        EXPECT_STREQ(doc["type"], "client/pair-finalize");

        ASSERT_TRUE(doc["payload"]["long_term_psk"].is<const char*>())
            << "long_term_psk field missing or not a string";
        const std::string psk_b64 = doc["payload"]["long_term_psk"].as<std::string>();
        EXPECT_EQ(psk_b64.size(), 43u)
            << "base64url of 32 bytes without padding must be exactly 43 chars";

        auto decoded = b64url_decode(psk_b64);
        ASSERT_TRUE(decoded.has_value()) << "long_term_psk is not valid base64url";
        ASSERT_EQ(decoded->size(), psk.size());
        EXPECT_TRUE(std::equal(decoded->begin(), decoded->end(), psk.begin()))
            << "the encoded psk did not decode back to the bytes that went in";
    }
}

// build_client_pair_retry_message: the message that asks for another round carries an empty
// payload object and nothing else (pairing.md "Client -> Server: client/pair-retry"). The
// binding values are unchanged across rounds, so a field naming any of them would be wrong, not
// merely redundant.
TEST(Protocol, FormatClientPairRetryWireShape) {
    const std::string out =
        built_text([&](JsonDocument& message) { build_client_pair_retry_message(message); });
    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, out));
    EXPECT_STREQ(doc["type"], "client/pair-retry");
    ASSERT_TRUE(doc["payload"].is<JsonObject>());
    EXPECT_EQ(doc["payload"].as<JsonObjectConst>().size(), 0u);
    EXPECT_EQ(doc.as<JsonObjectConst>().size(), 2u);
}

// docs/conventions.md "Embedded resource discipline": a log line prints at most
// PEER_TEXT_LOG_BYTES of a peer's unrecognized value, however long the value is, escaped. The
// value opens with an ESC, which counts as one of those bytes and prints as \x1b.
TEST(Protocol, UnrecognizedPeerTextIsLoggedEscapedAndOnlyUpToTheBound) {
    const std::string tail(4 * PEER_TEXT_LOG_BYTES, 'x');
    const std::string value = "\\u001b" + tail;  // as the JSON spells it
    struct Row {
        const char* name;
        std::string json;
        void (*process)(JsonObject);
    };
    const Row rows[] = {
        {"server/activate pairing.method",
         R"({"type":"server/activate","payload":{"activities":["pairing"],)"
         R"("pairing":{"method":")" +
             value + R"("}}})",
         [](JsonObject root) {
             ServerActivateMessage msg;
             (void)process_server_activate_message(root, &msg);
         }},
        {"pair/abort reason", R"({"type":"pair/abort","payload":{"reason":")" + value + R"("}})",
         [](JsonObject root) {
             PairAbortMessage msg;
             (void)process_pair_abort_message(root, &msg);
         }},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(row.json, doc, root));
        StderrCapture capture;
        row.process(root);
        const std::string log = capture.release();
        EXPECT_NE(log.find("\\x1b" + tail.substr(0, PEER_TEXT_LOG_BYTES - 1)), std::string::npos)
            << "Control: the value is logged at all: " << log;
        EXPECT_EQ(log.find("\\x1b" + tail.substr(0, PEER_TEXT_LOG_BYTES)), std::string::npos)
            << log;
        EXPECT_EQ(log.find('\x1B'), std::string::npos) << log;
    }
}

TEST(Protocol, FormatPairAbortWireShape) {
    const PairAbortReason reasons[] = {
        PairAbortReason::METHOD_NOT_SUPPORTED,
        PairAbortReason::ATTEMPT_TIMEOUT,
        PairAbortReason::USER_CANCELLED,
    };
    for (const auto reason : reasons) {
        const std::string out =
            built_text([&](JsonDocument& message) { build_pair_abort_message(reason, message); });
        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, out)) << "invalid JSON for reason " << to_cstr(reason);
        EXPECT_STREQ(doc["type"], "pair/abort");
        ASSERT_TRUE(doc["payload"]["reason"].is<const char*>());
        EXPECT_STREQ(doc["payload"]["reason"], to_cstr(reason));
    }
}

// process_pair_abort_message: round-trips every PairAbortReason.
TEST(Protocol, PairAbortMessageParseRoundTrip) {
    const PairAbortReason reasons[] = {
        PairAbortReason::ATTEMPT_TIMEOUT,
        PairAbortReason::CONCURRENT_ATTEMPT,
        PairAbortReason::METHOD_NOT_SUPPORTED,
        PairAbortReason::PAIRING_CODE_MISMATCH,
        PairAbortReason::USER_CANCELLED,
    };
    for (const auto reason : reasons) {
        const std::string out =
            built_text([&](JsonDocument& message) { build_pair_abort_message(reason, message); });
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(out, doc, root)) << "invalid JSON for " << to_cstr(reason);

        PairAbortMessage msg;
        ASSERT_TRUE(process_pair_abort_message(root, &msg)) << "parse failed for " << to_cstr(reason);
        EXPECT_EQ(msg.reason, reason);
    }
}

// pairing.md "Protocol errors" names a missing field, so a pair/abort without its reason does not
// parse; an unrecognized reason still aborts, and parses to none.
TEST(Protocol, PairAbortMessageWithoutARecognizedReason) {
    struct Row {
        const char* name;
        const char* payload;
        bool parsed;
    };
    const Row rows[] = {
        {"missing", "{}", false},
        {"null", R"({"reason":null})", false},
        {"not a string", R"({"reason":5})", false},
        {"Control: unrecognized", R"({"reason":"not_a_reason"})", true},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"pair/abort","payload":)") + row.payload + "}",
                          doc, root));
        PairAbortMessage msg;
        EXPECT_EQ(process_pair_abort_message(root, &msg), row.parsed);
        EXPECT_FALSE(msg.reason.has_value());
    }
}

// ============================================================================
// Source role
// ============================================================================

// The binary timestamp is a big-endian two's-complement int64 on every platform, and decoding
// inverts encoding across the full range.
TEST(Protocol, Be64HelpersAreBigEndianAndRoundTrip) {
    struct Row {
        int64_t value;
        std::array<uint8_t, BINARY_TIMESTAMP_SIZE> bytes;
    };
    const Row rows[] = {
        {0x0102030405060708LL, {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}},
        {-2, {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE}},
        {INT64_MAX, {0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
        {INT64_MIN, {0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
        {0, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.value);
        std::array<uint8_t, BINARY_TIMESTAMP_SIZE> bytes{};
        host_to_be64(row.value, bytes.data());
        EXPECT_EQ(bytes, row.bytes);
        EXPECT_EQ(be64_to_host(row.bytes.data()), row.value);
    }
}

// messaging.md "client/hello" defines no source@v1_support object for a client, and messaging.md
// "Forward compatibility" forbids sending fields the spec does not define.
TEST(Protocol, FormatClientHelloSourceSendsNoSupportObject) {
    ClientHelloMessage msg;
    msg.name = "Line In";
    msg.supported_roles.push_back(SendspinRole::SOURCE);

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_hello_message(&msg, message);
                                 })));
    EXPECT_STREQ(doc["payload"]["supported_roles"][0], "source@v1");
    EXPECT_TRUE(doc["payload"]["source@v1_support"].isUnbound());
}

// roles/source/v1.md "client/state source object": absent when unset, and otherwise always
// carrying the signal it requires, absent by default.
TEST(Protocol, FormatClientStateSourceObject) {
    ClientStateMessage msg;
    JsonDocument doc_unset;
    ASSERT_FALSE(deserializeJson(doc_unset, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_TRUE(doc_unset["payload"]["source"].isUnbound());

    msg.source = ClientSourceStateObject{};
    JsonDocument doc_default;
    ASSERT_FALSE(deserializeJson(doc_default, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_STREQ(doc_default["payload"]["source"]["signal"], "absent");

    msg.source = ClientSourceStateObject{.signal = SourceSignal::PRESENT};
    JsonDocument doc_signal;
    ASSERT_FALSE(deserializeJson(doc_signal, built_text([&](JsonDocument& message) {
                                     build_client_state_message(&msg, message);
                                 })));
    EXPECT_STREQ(doc_signal["payload"]["source"]["signal"], "present");
}

// roles/source/v1.md "client-stream/start": the hyphenated type string, every format field, and
// codec_header only when set.
TEST(Protocol, FormatClientStreamStart) {
    ClientStreamStartMessage msg;
    msg.codec = SendspinCodecFormat::PCM;
    msg.channels = 2;
    msg.sample_rate = 48000;
    msg.bit_depth = 16;

    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                     build_client_stream_start_message(&msg, message);
                                 })));
    EXPECT_STREQ(doc["type"], "client-stream/start");
    JsonObject pcm = doc["payload"]["source"];
    EXPECT_STREQ(pcm["codec"], "pcm");
    EXPECT_EQ(pcm["channels"].as<int>(), 2);
    EXPECT_EQ(pcm["sample_rate"].as<uint32_t>(), 48000U);
    EXPECT_EQ(pcm["bit_depth"].as<int>(), 16);
    EXPECT_TRUE(pcm["codec_header"].isUnbound());
    EXPECT_EQ(pcm.size(), 4U);

    msg.codec = SendspinCodecFormat::FLAC;
    msg.bit_depth = 24;
    msg.codec_header = "c2VuZHNwaW4=";
    JsonDocument doc_flac;
    ASSERT_FALSE(deserializeJson(doc_flac, built_text([&](JsonDocument& message) {
                                     build_client_stream_start_message(&msg, message);
                                 })));
    JsonObject flac = doc_flac["payload"]["source"];
    EXPECT_STREQ(flac["codec"], "flac");
    EXPECT_EQ(flac["bit_depth"].as<int>(), 24);
    EXPECT_STREQ(flac["codec_header"], "c2VuZHNwaW4=");
}

// roles/source/v1.md "client-stream/end" defines no fields; the envelope still carries a payload
// object.
TEST(Protocol, FormatClientStreamEndHasEmptyPayload) {
    JsonDocument doc;
    ASSERT_FALSE(deserializeJson(
        doc, built_text([&](JsonDocument& message) { build_client_stream_end_message(message); })));
    EXPECT_STREQ(doc["type"].as<const char*>(), "client-stream/end");
    ASSERT_TRUE(doc["payload"].is<JsonObject>());
    EXPECT_EQ(doc["payload"].as<JsonObject>().size(), 0U);
}

// roles/source/v1.md "server/command source object": command is required with no default, so a
// source object with it missing, unknown, or of the wrong type is rejected as a whole.
// unsupported_format is read only with stop, and only as a JSON boolean; anything else leaves it
// false and keeps the command. The source and player objects are parsed independently: either
// one being malformed leaves the other.
TEST(Protocol, ServerCommandSourceValidation) {
    struct Row {
        const char* payload;
        std::optional<SourceCommand> source;
        bool unsupported_format;
        bool player;
    };
    const Row rows[] = {
        // Control: both commands parse.
        {R"({"source":{"command":"start"}})", SourceCommand::START, false, false},
        {R"({"source":{"command":"stop"}})", SourceCommand::STOP, false, false},
        {R"({"source":{"command":"stop","unsupported_format":true}})", SourceCommand::STOP, true,
         false},
        {R"({"source":{"command":"stop","unsupported_format":false}})", SourceCommand::STOP, false,
         false},
        {R"({"source":{"command":"stop","unsupported_format":1}})", SourceCommand::STOP, false,
         false},
        {R"({"source":{"command":"start","unsupported_format":true}})", SourceCommand::START,
         false, false},
        {R"({"source":{}})", std::nullopt, false, false},
        {R"({"source":{"command":"pause"}})", std::nullopt, false, false},
        {R"({"source":{"command":1}})", std::nullopt, false, false},
        {R"({"source":"start"})", std::nullopt, false, false},
        // No source object at all.
        {R"({"player":{"command":"volume","volume":5}})", std::nullopt, false, true},
        // A malformed source object beside a valid player command keeps the player command.
        {R"({"player":{"command":"volume","volume":5},"source":{"command":"pause"}})",
         std::nullopt, false, true},
        // A malformed player object beside a valid source command keeps the source command.
        {R"({"player":{"command":"teleport"},"source":{"command":"start"}})",
         SourceCommand::START, false, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.payload);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(std::string(R"({"type":"server/command","payload":)") + row.payload + "}",
                          doc, root));
        ServerSourceCommandObject cmd;
        const bool parsed = process_server_command_source(root, &cmd);
        ASSERT_EQ(parsed, row.source.has_value());
        if (parsed) {
            EXPECT_EQ(cmd.command, row.source.value());
            EXPECT_EQ(cmd.unsupported_format, row.unsupported_format);
        }
        ServerCommandMessage player_msg;
        EXPECT_EQ(process_server_command_message(root, EVERY_PLAYER_COMMAND, &player_msg) ==
                      ParseOutcome::PARSED,
                  row.player);
    }
}

// messaging.md "server/command": the client object's set_name carries the new name, plain text of
// at most 64 bytes in UTF-8. A longer one is a protocol error (messaging.md "Out-of-range
// values"); a client object that is malformed or names a command this client does not know is
// ignored.
TEST(Protocol, ServerCommandClientValidation) {
    const std::string longest(MAX_FRIENDLY_NAME_BYTES, 'n');
    const auto set_name = [](const std::string& name_json) {
        return R"({"client":{"command":"set_name","name":)" + name_json + "}}";
    };
    struct Row {
        const char* name;
        std::string payload;
        ClientCommandOutcome outcome;
        std::string set_to;
    };
    const Row rows[] = {
        {"Control: set_name", set_name(R"("Kitchen")"), ClientCommandOutcome::SET_NAME, "Kitchen"},
        {"a name at the cap", set_name('"' + longest + '"'), ClientCommandOutcome::SET_NAME,
         longest},
        {"an empty name", set_name(R"("")"), ClientCommandOutcome::SET_NAME, ""},
        {"control characters, replaced", set_name(R"("Living\u0001room\t\u009b")"),
         ClientCommandOutcome::SET_NAME, "Living room   "},
        {"a name over the cap", set_name('"' + longest + "n\""), ClientCommandOutcome::REJECTED,
         ""},
        {"a name that is not a string", set_name("5"), ClientCommandOutcome::NONE, ""},
        {"set_name without a name", R"({"client":{"command":"set_name"}})",
         ClientCommandOutcome::NONE, ""},
        {"a command this client does not know",
         R"({"client":{"command":"set_icon","name":"Kitchen"}})", ClientCommandOutcome::NONE, ""},
        {"no command", R"({"client":{"name":"Kitchen"}})", ClientCommandOutcome::NONE, ""},
        {"a client object that is not an object", R"({"client":"set_name"})",
         ClientCommandOutcome::NONE, ""},
        {"no client object", R"({"player":{"command":"volume","volume":5}})",
         ClientCommandOutcome::NONE, ""},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(R"({"type":"server/command","payload":)" + row.payload + "}", doc, root));
        FriendlyName name;
        EXPECT_EQ(process_server_command_client(root, &name), row.outcome);
        if (row.outcome == ClientCommandOutcome::SET_NAME) {
            EXPECT_EQ(name.view(), row.set_to);
        }
    }
}

// is_sendable_text(): the JSON writer sends the text as valid JSON and UTF-8. Of the control
// characters, it escapes the five JSON has a short escape for and passes the others through raw.
TEST(Protocol, SendableTextIsUtf8WithOnlyShortEscapedControlCharacters) {
    struct Row {
        const char* name;
        std::string text;
        bool sendable;
    };
    const Row rows[] = {
        {"Control: plain text", "Kitchen", true},
        {"multi-byte UTF-8", "K\xC3\xBC"
                             "che",
         true},
        {"the five short escapes", "\b\f\n\r\t", true},
        {"a quote and a backslash", "\"\\", true},
        {"a control character without a short escape", "a\x01"
                                                       "b",
         false},
        {"the last control character", "a\x1F", false},
        {"NUL", std::string("a\0b", 3), false},
        {"a lone lead byte at the end", "Kitchen\xC3", false},
        {"an overlong form", "\xC0\x80", false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        EXPECT_EQ(is_sendable_text(row.text), row.sendable);
        if (!row.sendable) {
            continue;
        }
        JsonDocument doc;
        doc["name"] = row.text;
        std::string out;
        serializeJson(doc, out);
        EXPECT_TRUE(is_valid_utf8(out));
        // Minified, so any byte below 0x20 would be a raw control character.
        EXPECT_TRUE(std::none_of(out.begin(), out.end(),
                                 [](char c) { return static_cast<unsigned char>(c) < 0x20; }))
            << out;
    }
}

// roles/player/v1.md "client/state player object" and "server/command player object": the
// multichannel_group of a set_multichannel_group. An id that is not 43 base64url characters is a
// protocol error, as is a name, a speaker count or a channel outside its limit (messaging.md
// "Out-of-range values"); a malformed group is ignored, and so is one with a channel the client
// could not send back unchanged (is_sendable_text()); leaving it out removes the stored one; a
// channel this library does not know is kept as it is. A null field counts as absent, as for
// every optional field this library reads: a null group removes, a null name is no name, and a
// null id, speakers list or channel is a required field missing. A value out of its range is a
// protocol error whatever defect beside it would only have the group ignored, in either order.
TEST(Protocol, CheckMultichannelGroup) {
    const std::string id = "dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88";
    const auto group = [](const std::string& id_json, const std::string& rest) {
        return R"({"id":)" + id_json + rest + "}";
    };
    const auto speakers = [](size_t count, const std::string& channel) {
        std::string list = R"(,"speakers":[)";
        for (size_t i = 0; i < count; ++i) {
            list += (i == 0 ? "" : ",") + std::string(R"({"channel":")") + channel + R"("})";
        }
        return list + "]";
    };
    const std::string quoted_id = '"' + id + '"';
    struct Row {
        const char* name;
        std::optional<std::string> group;
        MultichannelGroupOutcome outcome;
    };
    const Row rows[] = {
        {"Control: one named speaker",
         group(quoted_id, R"(,"name":"Living room")" + speakers(1, "front_left")),
         MultichannelGroupOutcome::SET},
        {"eight speakers, a 64-byte name and 32-byte channels",
         group(quoted_id, R"(,"name":")" + std::string(64, 'n') + '"' +
                              speakers(8, std::string(32, 'c'))),
         MultichannelGroupOutcome::SET},
        {"a channel this library does not know", group(quoted_id, speakers(1, "front_wide")),
         MultichannelGroupOutcome::SET},
        {"no name", group(quoted_id, speakers(2, "lfe")), MultichannelGroupOutcome::SET},
        {"a null name", group(quoted_id, R"(,"name":null)" + speakers(1, "lfe")),
         MultichannelGroupOutcome::SET},
        {"a name with control characters",
         group(quoted_id, R"(,"name":"Living\u0001\troom")" + speakers(1, "lfe")),
         MultichannelGroupOutcome::SET},
        {"no multichannel_group", std::nullopt, MultichannelGroupOutcome::REMOVE},
        {"a null multichannel_group", "null", MultichannelGroupOutcome::REMOVE},
        {"an id of 42 characters", group('"' + id.substr(1) + '"', speakers(1, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"an id that is not base64url", group('"' + id.substr(1) + "+\"", speakers(1, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"an id that is not a string", group("5", speakers(1, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"a name over 64 bytes",
         group(quoted_id, R"(,"name":")" + std::string(65, 'n') + '"' + speakers(1, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"no speakers", group(quoted_id, R"(,"speakers":[])"), MultichannelGroupOutcome::REJECTED},
        {"nine speakers", group(quoted_id, speakers(9, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"a channel over 32 bytes", group(quoted_id, speakers(1, std::string(33, 'c'))),
         MultichannelGroupOutcome::REJECTED},
        {"no id", R"({"speakers":[{"channel":"lfe"}]})", MultichannelGroupOutcome::IGNORED},
        {"a null id", group("null", speakers(1, "lfe")), MultichannelGroupOutcome::IGNORED},
        {"a null speakers list", group(quoted_id, R"(,"speakers":null)"),
         MultichannelGroupOutcome::IGNORED},
        {"a null channel", group(quoted_id, R"(,"speakers":[{"channel":null}])"),
         MultichannelGroupOutcome::IGNORED},
        {"a channel with a control character JSON has no short escape for",
         group(quoted_id, speakers(1, R"(front\u0001left)")), MultichannelGroupOutcome::IGNORED},
        {"a name that is not a string", group(quoted_id, R"(,"name":5)" + speakers(1, "lfe")),
         MultichannelGroupOutcome::IGNORED},
        {"no speakers list", group(quoted_id, ""), MultichannelGroupOutcome::IGNORED},
        {"a speaker without a channel", group(quoted_id, R"(,"speakers":[{}])"),
         MultichannelGroupOutcome::IGNORED},
        {"a multichannel_group that is not an object", R"("front_left")",
         MultichannelGroupOutcome::IGNORED},
        {"a name that is not a string, then nine speakers",
         group(quoted_id, R"(,"name":5)" + speakers(9, "lfe")),
         MultichannelGroupOutcome::REJECTED},
        {"nine speakers, then a name that is not a string",
         group(quoted_id, speakers(9, "lfe") + R"(,"name":5)"),
         MultichannelGroupOutcome::REJECTED},
        {"no id, nine speakers", "{" + speakers(9, "lfe").substr(1) + "}",
         MultichannelGroupOutcome::REJECTED},
        {"nine speakers, then a null id", "{" + speakers(9, "lfe").substr(1) + R"(,"id":null})",
         MultichannelGroupOutcome::REJECTED},
        {"a name that is not a string, then a channel over 32 bytes",
         group(quoted_id, R"(,"name":5)" + speakers(1, std::string(33, 'c'))),
         MultichannelGroupOutcome::REJECTED},
        {"a channel with a control character, then one over 32 bytes",
         group(quoted_id, R"(,"speakers":[{"channel":"front\u0001left"},{"channel":")" +
                              std::string(33, 'c') + R"("}])"),
         MultichannelGroupOutcome::REJECTED},
        {"a channel over 32 bytes, then one with a control character",
         group(quoted_id, R"(,"speakers":[{"channel":")" + std::string(33, 'c') +
                              R"("},{"channel":"front\u0001left"}])"),
         MultichannelGroupOutcome::REJECTED},
        {"a speaker without a channel, then a channel over 32 bytes",
         group(quoted_id, R"(,"speakers":[{},{"channel":")" + std::string(33, 'c') + R"("}])"),
         MultichannelGroupOutcome::REJECTED},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        const std::string player =
            R"({"command":"set_multichannel_group")" +
            (row.group.has_value() ? R"(,"multichannel_group":)" + row.group.value() : "") + "}";
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(R"({"type":"server/command","payload":{"player":)" + player + "}}",
                          doc, root));
        EXPECT_EQ(check_multichannel_group(root["payload"]["player"]["multichannel_group"]),
                  row.outcome);
    }
}

// roles/player/v1.md "server/command player object": a multichannel_group check_multichannel_group()
// passed is copied whole, its id, its name and each speaker's channel in the order the speakers
// come, a channel this library does not know included. The name is plain text, so its control
// characters are replaced; a channel is kept as it came.
TEST(Protocol, ReadMultichannelGroupCopiesTheWholeGroup) {
    const std::string id = "dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88";
    JsonDocument doc;
    JsonObject root;
    ASSERT_TRUE(parse(R"({"group":{"id":")" + id +
                          R"(","name":"Living\u0001room","speakers":[{"channel":"front_wide"},)"
                          R"({"channel":"front\tleft"}]}})",
                      doc, root));
    ASSERT_EQ(check_multichannel_group(root["group"]), MultichannelGroupOutcome::SET);
    MultichannelGroupState read;
    read_multichannel_group(root["group"], &read);
    EXPECT_EQ(read.id.view(), id);
    ASSERT_TRUE(read.name.has_value());
    EXPECT_EQ(read.name->view(), "Living room");
    ASSERT_EQ(read.channels.size(), 2U);
    EXPECT_EQ(read.channels[0].view(), "front_wide");
    EXPECT_EQ(read.channels[1].view(), "front\tleft");
}

// roles/player/v1.md "client/state player object": multichannel_group carries its id, its name
// when it has one, and one speaker object per channel, in order; a player in no group leaves it
// out.
TEST(Protocol, FormatClientStatePlayerMultichannelGroup) {
    struct Row {
        const char* name;
        bool grouped;
        bool named;
    };
    const Row rows[] = {
        {"Control: a named group", true, true},
        {"a group with no name", true, false},
        {"no group", false, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientStateMessage msg;
        msg.player = ClientPlayerStateObject{};
        if (row.grouped) {
            MultichannelGroupState group;
            ASSERT_TRUE(group.id.assign("dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88"));
            if (row.named) {
                ASSERT_TRUE(group.name.emplace().assign("Living room"));
            }
            for (const char* channel : {"front_left", "lfe"}) {
                InlineText<MAX_CHANNEL_BYTES> text;
                ASSERT_TRUE(text.assign(channel));
                group.channels.push_back(text);
            }
            msg.player->multichannel_group = group;
        }
        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_state_message(&msg, message);
                                     })));
        JsonVariantConst group = doc["payload"]["player"]["multichannel_group"];
        ASSERT_EQ(!group.isNull(), row.grouped);
        if (!row.grouped) {
            continue;
        }
        EXPECT_EQ(group["id"].as<std::string>(), "dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88");
        EXPECT_EQ(!group["name"].isNull(), row.named);
        ASSERT_EQ(group["speakers"].as<JsonArrayConst>().size(), 2U);
        EXPECT_EQ(group["speakers"][0]["channel"].as<std::string>(), "front_left");
        EXPECT_EQ(group["speakers"][1]["channel"].as<std::string>(), "lfe");
    }
}

// roles/source/v1.md "server/command source object": set_name carries the input's new name, plain
// text of at most 64 bytes, an empty one removing it. A longer one is a protocol error
// (messaging.md "Out-of-range values"), and a set_name without a name string is ignored. The name is
// a view of the document, its control characters left to handle_set_name() to replace.
TEST(Protocol, SourceSetNameValidation) {
    const std::string longest(MAX_FRIENDLY_NAME_BYTES, 'n');
    struct Row {
        const char* name;
        std::string source;
        FieldOutcome outcome;
        std::string set_to;
    };
    const Row rows[] = {
        {"Control: a name", R"({"command":"set_name","name":"Record player"})",
         FieldOutcome::KEPT, "Record player"},
        {"an empty name", R"({"command":"set_name","name":""})", FieldOutcome::KEPT, ""},
        {"a name at the cap", R"({"command":"set_name","name":")" + longest + R"("})",
         FieldOutcome::KEPT, longest},
        {"a name over the cap", R"({"command":"set_name","name":")" + longest + R"(n"})",
         FieldOutcome::REJECTED, ""},
        {"no name", R"({"command":"set_name"})", FieldOutcome::ABSENT, ""},
        {"a name that is not a string", R"({"command":"set_name","name":5})",
         FieldOutcome::ABSENT, ""},
        {"a name with a control character", R"({"command":"set_name","name":"Record\tplayer"})",
         FieldOutcome::KEPT, "Record\tplayer"},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        JsonDocument doc;
        JsonObject root;
        ASSERT_TRUE(parse(R"({"type":"server/command","payload":{"source":)" + row.source + "}}",
                          doc, root));
        ServerSourceCommandObject command;
        ASSERT_TRUE(process_server_command_source(root, &command));
        EXPECT_EQ(command.command, SourceCommand::SET_NAME);
        std::string_view name;
        EXPECT_EQ(source_name_from_wire(root["payload"]["source"]["name"], &name), row.outcome);
        if (row.outcome == FieldOutcome::KEPT) {
            EXPECT_EQ(name, row.set_to);
        }
    }
}

// roles/source/v1.md "client/state source object": supported_commands and name are absent while
// the source accepts no command besides start and stop and while the input has no name.
TEST(Protocol, FormatClientStateSourceNameAndCommands) {
    struct Row {
        const char* name;
        bool lists_set_name;
        bool named;
    };
    const Row rows[] = {
        {"Control: set_name listed and a name", true, true},
        {"a name without set_name, such as an optical input", false, true},
        {"set_name listed, no name yet", true, false},
        {"neither", false, false},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientStateMessage msg;
        msg.source = ClientSourceStateObject{};
        if (row.lists_set_name) {
            msg.source->supported_commands.insert(SourceCommand::SET_NAME);
        }
        if (row.named) {
            ASSERT_TRUE(msg.source->name.emplace().assign("Record player"));
        }
        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_state_message(&msg, message);
                                     })));
        JsonVariantConst source = doc["payload"]["source"];
        ASSERT_FALSE(source.isNull()) << "the source object is sent even empty";
        ASSERT_EQ(!source["supported_commands"].isNull(), row.lists_set_name);
        if (row.lists_set_name) {
            ASSERT_EQ(source["supported_commands"].as<JsonArrayConst>().size(), 1U);
            EXPECT_EQ(source["supported_commands"][0].as<std::string>(), "set_name");
        }
        EXPECT_EQ(source["name"] | std::string("(absent)"), row.named ? "Record player" : "(absent)");
    }
}

// messaging.md "client/state": the client object carries the client-level commands this
// connection may send, an empty list when it may send none, and the client's name. A client that
// offers no client-level command leaves the object out.
TEST(Protocol, FormatClientStateClientObject) {
    struct Row {
        const char* name;
        bool reported;
        EnumSet<ClientCommand> commands;
    };
    const Row rows[] = {
        {"Control: set_name listed", true, {ClientCommand::SET_NAME}},
        {"no command listed", true, {}},
        {"no client object", false, {}},
    };
    for (const Row& row : rows) {
        SCOPED_TRACE(row.name);
        ClientStateMessage msg;
        if (row.reported) {
            ClientLevelStateObject client;
            client.supported_commands = row.commands;
            ASSERT_TRUE(client.name.assign("Kitchen"));
            msg.client = client;
        }
        JsonDocument doc;
        ASSERT_FALSE(deserializeJson(doc, built_text([&](JsonDocument& message) {
                                         build_client_state_message(&msg, message);
                                     })));
        JsonVariantConst client = doc["payload"]["client"];
        ASSERT_EQ(!client.isNull(), row.reported);
        if (!row.reported) {
            continue;
        }
        EXPECT_EQ(client["name"].as<std::string>(), "Kitchen");
        ASSERT_TRUE(client["supported_commands"].is<JsonArrayConst>());
        JsonArrayConst commands = client["supported_commands"].as<JsonArrayConst>();
        ASSERT_EQ(commands.size(), row.commands.contains(ClientCommand::SET_NAME) ? 1U : 0U);
        if (commands.size() == 1) {
            EXPECT_STREQ(commands[0], "set_name");
        }
    }
}
