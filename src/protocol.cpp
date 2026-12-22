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

#include "application_role.h"
#include "platform/base64.h"
#include "platform/json_arena.h"
#include "platform/logging.h"
#include "protocol_messages.h"
#include "sendspin/color_role.h"
#include "sendspin/config.h"
#include "sendspin/controller_role.h"
#include "sendspin/metadata_role.h"
#include "sendspin/player_role.h"
#include "sendspin/source_role.h"
#include "sendspin/types.h"
#include "sendspin/visualizer_role.h"
#include <ArduinoJson.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sendspin {

static const char* const TAG = "sendspin.protocol";

/// @brief messaging.md "server/hello": `languages` holds 1-8 tags of at most 35 bytes each
static constexpr size_t MAX_LANGUAGES = 8;
static constexpr size_t MAX_LANGUAGE_TAG_BYTES = 35;

// ============================================================================
// Static helpers
// ============================================================================

/// @brief Reads an optional unsigned-integer field with strict type and optional range validation.
/// Absent or null returns nullopt silently (a legal state for an optional field). A present value
/// that is the wrong JSON type, outside the target type's range, or outside [min, max] is logged
/// and dropped. Strict about representation: a float or numeric string is rejected, matching a
/// spec-compliant server that sends genuine JSON integers.
template <typename T>
static std::optional<T> read_uint_field(JsonVariantConst var, const char* name,
                                        T min = std::numeric_limits<T>::min(),
                                        T max = std::numeric_limits<T>::max()) {
    if (var.isUnbound() || var.isNull()) {
        return std::nullopt;
    }
    if (!var.is<T>()) {
        SS_LOGW(TAG, "Ignoring field '%s': expected integer in [%llu, %llu]", name,
                static_cast<unsigned long long>(min), static_cast<unsigned long long>(max));
        return std::nullopt;
    }
    T value = var.as<T>();
    if (value < min || value > max) {
        SS_LOGW(TAG, "Ignoring field '%s': %llu outside [%llu, %llu]", name,
                static_cast<unsigned long long>(value), static_cast<unsigned long long>(min),
                static_cast<unsigned long long>(max));
        return std::nullopt;
    }
    return value;
}

/// @brief Reads an optional integer field whose definition gives it a fixed range, [min, max], into
/// `out`; INT64_MAX as `max` is no upper bound. A present integer outside that range is REJECTED
/// (messaging.md "Out-of-range values"); a value of the wrong JSON type (ArduinoJson holds an
/// integer past uint64 as a float), or within the range but beyond what T holds, is logged and
/// left ABSENT, like read_uint_field().
template <typename T>
static FieldOutcome read_ranged_field(JsonVariantConst var, const char* name, int64_t min,
                                      int64_t max, std::optional<T>* out) {
    if (var.isUnbound() || var.isNull()) {
        return FieldOutcome::ABSENT;
    }
    if (!var.is<int64_t>() && !var.is<uint64_t>()) {
        SS_LOGW(TAG, "Ignoring field '%s': expected integer", name);
        return FieldOutcome::ABSENT;
    }
    // A uint64 above INT64_MAX is above every bounded range
    const int64_t value = var.is<int64_t>() ? var.as<int64_t>() : INT64_MAX;
    if (value < min || value > max) {
        SS_LOGW(TAG, "Invalid field '%s': outside [%lld, %lld]; closing connection", name,
                static_cast<long long>(min), static_cast<long long>(max));
        return FieldOutcome::REJECTED;
    }
    if (!var.is<T>()) {
        SS_LOGW(TAG, "Ignoring field '%s': too large", name);
        return FieldOutcome::ABSENT;
    }
    *out = var.as<T>();
    return FieldOutcome::KEPT;
}

/// @brief Reads an optional boolean field. Absent or null returns nullopt silently; a present
/// non-boolean value (including 0/1 integers) is logged and dropped. Strict: only genuine JSON
/// true/false is accepted, matching a spec-compliant server.
static std::optional<bool> read_bool_field(JsonVariantConst var, const char* name) {
    if (var.isUnbound() || var.isNull()) {
        return std::nullopt;
    }
    if (!var.is<bool>()) {
        SS_LOGW(TAG, "Ignoring field '%s': expected boolean", name);
        return std::nullopt;
    }
    return var.as<bool>();
}

/// @brief Reads a stream/end or stream/clear `roles` list into `out`: nullopt when absent or null,
/// otherwise the stream roles it names ('player', 'artwork', 'visualizer'), any other entry
/// ignored.
/// @return IGNORED (logged) when `roles` is present but not an array; REJECTED (logged) when it is
/// empty, since messaging.md "stream/end" and "stream/clear" make it a non-empty list.
static ParseOutcome read_stream_roles(JsonVariantConst var, const char* type, StreamRoles* out) {
    if (var.isNull()) {
        *out = std::nullopt;
        return ParseOutcome::PARSED;
    }
    if (!var.is<JsonArrayConst>()) {
        SS_LOGE(TAG, "Invalid %s message: roles is not an array", type);
        return ParseOutcome::IGNORED;
    }
    if (var.as<JsonArrayConst>().size() == 0) {
        SS_LOGW(TAG, "Invalid %s message: roles is empty; closing connection", type);
        return ParseOutcome::REJECTED;
    }
    EnumSet<SendspinRole> roles;
    for (JsonVariantConst role : var.as<JsonArrayConst>()) {
        const std::string_view name = role | std::string_view("");
        if (name == "player") {
            roles.insert(SendspinRole::PLAYER);
        } else if (name == "artwork") {
            roles.insert(SendspinRole::ARTWORK);
        } else if (name == "visualizer") {
            roles.insert(SendspinRole::VISUALIZER);
        }
    }
    *out = roles;
    return ParseOutcome::PARSED;
}

/// @brief Reads a friendly name into `out`: messaging.md "server/hello" and "group/update" cap one
/// at MAX_FRIENDLY_NAME_BYTES. `var` must hold a string.
/// @return false (logged) when the name is longer, which closes the connection.
static bool read_friendly_name(JsonVariantConst var, const char* field, ServerName* out) {
    if (!out->assign(var.as<std::string_view>())) {
        SS_LOGW(TAG, "Invalid %s: longer than %zu bytes; closing connection", field,
                MAX_FRIENDLY_NAME_BYTES);
        return false;
    }
    return true;
}

// Out of read_enum_field(), so the escape is compiled once rather than once per enum type
static void log_unknown_enum_value(const char* name, std::string_view text) {
    log_peer_text(text, [name](int size, const char* data) {
        SS_LOGW(TAG, "Ignoring field '%s': unknown value '%.*s'", name, size, data);
    });
}

/// @brief Reads an enum field parsed from a wire string via `from_string`. Absent or null returns
/// nullopt silently; a present non-string, or a string that `from_string` does not recognize, is
/// logged and returns nullopt. The caller picks the policy: an optional field leaves its current
/// value untouched, a required field rejects the message. Not for fields that map unknown values to
/// a sentinel.
template <typename E>
static std::optional<E> read_enum_field(JsonVariantConst var, const char* name,
                                        std::optional<E> (*from_string)(std::string_view)) {
    if (var.isUnbound() || var.isNull()) {
        return std::nullopt;
    }
    if (!var.is<const char*>()) {
        SS_LOGW(TAG, "Ignoring field '%s': expected string", name);
        return std::nullopt;
    }
    const auto text = var.as<std::string_view>();
    std::optional<E> value = from_string(text);
    if (!value) {
        log_unknown_enum_value(name, text);
    }
    return value;
}

// roles/player/v1.md "Codec framing": a FLAC codec_header carries the fLaC marker followed by the
// STREAMINFO block, in standard Base64, so it is exactly the bytes FlacCodecHeader holds. With no
// block after it, STREAMINFO is the last metadata block, and RFC 9639 section 8.1 "Metadata Block
// Header" requires its block header to say so; one with the flag clear claims blocks the header
// does not carry (and leaves micro-flac waiting for them).
static constexpr std::array<uint8_t, 8> FLAC_CODEC_HEADER_PREFIX = {
    'f',  'L',  'a',  'C',
    0x80,              // last-metadata-block flag, block type 0 (STREAMINFO)
    0x00, 0x00, 0x22,  // block length 34, big-endian
};
// Four characters per three bytes; 42 bytes need no padding.
static constexpr size_t FLAC_CODEC_HEADER_BASE64_CHARS = 4 * ((FLAC_CODEC_HEADER_BYTES + 2) / 3);

static bool decode_flac_codec_header(std::string_view encoded, FlacCodecHeader* header) {
    // Pins the one 56-character encoding, which the host decoder would otherwise loosen by
    // skipping trailing '=' and whitespace.
    if (encoded.size() != FLAC_CODEC_HEADER_BASE64_CHARS) {
        return false;
    }
    size_t decoded = 0;
    if (platform_base64_decode(header->data(), header->size(), &decoded,
                               reinterpret_cast<const uint8_t*>(encoded.data()),
                               encoded.size()) != 0 ||
        decoded != header->size()) {
        return false;
    }
    return std::equal(FLAC_CODEC_HEADER_PREFIX.begin(), FLAC_CODEC_HEADER_PREFIX.end(),
                      header->begin());
}

static bool process_player_stream_object(const JsonObject player_object,
                                         PlayerStreamPayload* player) {
    if (player == nullptr) {
        return false;
    }
    PlayerStreamParams* player_obj = &player->params;

    if (player_object["codec"].is<JsonVariant>()) {
        auto codec = codec_format_from_string(player_object["codec"].as<std::string_view>());
        player_obj->codec = codec.value_or(SendspinCodecFormat::UNSUPPORTED);
    }

    // Zero is no rate, channel count or depth, though any depth passes for opus, which ignores it
    // (roles/player/v1.md "stream/start player object"); a field left unset fails the section as
    // incomplete.
    if (auto v = read_uint_field<uint32_t>(player_object["sample_rate"], "sample_rate", 1U)) {
        player_obj->sample_rate = v;
    }

    if (auto v = read_uint_field<uint8_t>(player_object["channels"], "channels", uint8_t{1})) {
        player_obj->channels = v;
    }

    const uint8_t min_bit_depth = player_obj->codec == SendspinCodecFormat::OPUS ? 0 : 1;
    if (auto v = read_uint_field<uint8_t>(player_object["bit_depth"], "bit_depth", min_bit_depth)) {
        player_obj->bit_depth = v;
    }

    // codec_header is required for flac and absent for pcm and opus, so only FLAC's is read.
    if (player_obj->codec == SendspinCodecFormat::FLAC &&
        !decode_flac_codec_header(player_object["codec_header"].as<std::string_view>(),
                                  &player->flac_header.emplace())) {
        SS_LOGE(TAG, "Invalid player object: FLAC requires a codec_header of fLaC and STREAMINFO");
        return false;
    }

    return true;
}

static bool process_artwork_channel_object(const JsonObject channel_object,
                                           ServerArtworkChannelObject* channel) {
    if (channel == nullptr) {
        return false;
    }

    if (auto source =
            read_enum_field(channel_object["source"], "source", image_source_from_string)) {
        channel->source = source;
    }

    if (auto format =
            read_enum_field(channel_object["format"], "format", image_format_from_string)) {
        channel->format = format;
    }

    if (auto v = read_uint_field<uint16_t>(channel_object["width"], "width")) {
        channel->width = v;
    }

    if (auto v = read_uint_field<uint16_t>(channel_object["height"], "height")) {
        channel->height = v;
    }

    return true;
}

static ParseOutcome process_server_player_command_object(const JsonObject player_object,
                                                         ServerPlayerCommandObject* player_cmd) {
    auto command = read_enum_field(player_object["command"], "command", player_command_from_string);
    if (!command.has_value()) {
        SS_LOGE(TAG, "Invalid server player command");
        return ParseOutcome::IGNORED;
    }
    player_cmd->command = command.value();

    if (read_ranged_field(player_object["volume"], "volume", 0, VOLUME_MAX, &player_cmd->volume) ==
            FieldOutcome::REJECTED ||
        read_ranged_field(player_object["output_delay_ms"], "output_delay_ms", 0,
                          MAX_OUTPUT_DELAY_MS,
                          &player_cmd->output_delay_ms) == FieldOutcome::REJECTED) {
        return ParseOutcome::REJECTED;
    }

    if (auto v = read_bool_field(player_object["mute"], "mute")) {
        player_cmd->mute = v;
    }

    return ParseOutcome::PARSED;
}

// Parses a single `[R, G, B]` color field of a server/state color object. A field the object does
// not carry, or carries as something other than an array of integers (logged), leaves `out`
// without a value.
// @return false (logged) when the array is not three components in 0-255, which roles/color/v1.md
// "server/state color object" fixes, so the connection closes.
static bool parse_color_field(JsonVariantConst var, const char* name,
                              std::optional<RgbColor>* out) {
    // An explicit null is treated as an absent field rather than a wrong-typed one:
    // roles/color/v1.md defines no null form to log against.
    if (var.isUnbound() || var.isNull()) {
        return true;
    }
    if (!var.is<JsonArrayConst>()) {
        SS_LOGW(TAG, "Ignoring field '%s': expected [R, G, B] array", name);
        return true;
    }
    JsonArrayConst arr = var.as<JsonArrayConst>();
    if (arr.size() != 3) {
        SS_LOGW(TAG, "Invalid field '%s': %zu components; closing connection", name, arr.size());
        return false;
    }
    // Every component is range-checked before a wrong-typed one drops the color.
    std::array<std::optional<uint8_t>, 3> components{};
    for (size_t i = 0; i < 3; i++) {
        if (read_ranged_field(arr[i], name, 0, UINT8_MAX, &components[i]) ==
            FieldOutcome::REJECTED) {
            return false;
        }
    }
    RgbColor color{};
    for (size_t i = 0; i < 3; i++) {
        const std::optional<uint8_t>& component = components[i];
        if (!component.has_value()) {
            return true;  // not an integer; already logged
        }
        color[i] = component.value();
    }
    // cppcheck-suppress autoVariables
    // False positive: RgbColor is std::array<uint8_t, 3> (include/sendspin/color_role.h), a
    // plain value type. This assigns *out by value through std::optional's assignment operator;
    // it does not take the address of the local `color`.
    *out = color;
    return true;
}

// ============================================================================
// Protocol functions
// ============================================================================

// Message type determination

bool has_message_envelope(JsonObject root) {
    return root["type"].is<const char*>() && root["payload"].is<JsonObject>();
}

SendspinServerToClientMessageType determine_message_type(JsonObject root) {
    // Read in place with its length, so a type with an escaped NUL matches no name below.
    const std::string_view type = root["type"] | std::string_view("");

    if (type == "server/hello") {
        return SendspinServerToClientMessageType::SERVER_HELLO;
    }
    if (type == "server/activate") {
        return SendspinServerToClientMessageType::SERVER_ACTIVATE;
    }
    if (type == "server/time") {
        return SendspinServerToClientMessageType::SERVER_TIME;
    }
    if (type == "server/state") {
        return SendspinServerToClientMessageType::SERVER_STATE;
    }
    if (type == "server/command") {
        return SendspinServerToClientMessageType::SERVER_COMMAND;
    }
    if (type == "stream/start") {
        return SendspinServerToClientMessageType::STREAM_START;
    }
    if (type == "stream/end") {
        return SendspinServerToClientMessageType::STREAM_END;
    }
    if (type == "stream/clear") {
        return SendspinServerToClientMessageType::STREAM_CLEAR;
    }
    if (type == "group/update") {
        return SendspinServerToClientMessageType::GROUP_UPDATE;
    }
    if (type == "noise/handshake") {
        return SendspinServerToClientMessageType::NOISE_HANDSHAKE;
    }
    if (type == "server/pair-finalize") {
        return SendspinServerToClientMessageType::SERVER_PAIR_FINALIZE;
    }
    if (type == "pair/abort") {
        return SendspinServerToClientMessageType::PAIR_ABORT;
    }
    if (type == "server/unpair") {
        return SendspinServerToClientMessageType::SERVER_UNPAIR;
    }
    if (type == "server/pair-init") {
        return SendspinServerToClientMessageType::SERVER_PAIR_INIT;
    }
    if (type == "server/pair-auth") {
        return SendspinServerToClientMessageType::SERVER_PAIR_AUTH;
    }
    if (type == "server/pair-confirm") {
        return SendspinServerToClientMessageType::SERVER_PAIR_CONFIRM;
    }

    return SendspinServerToClientMessageType::UNKNOWN;
}

// Message processing

// messaging.md "server/hello": `languages` is a hint for operator-facing output, whose only use
// here would be spoken pairing-code emission (pairing.md "Digits emission"), which this library
// does not implement, so it is checked against its limits but not kept.
static bool languages_within_limits(JsonVariantConst var) {
    if (!var.is<JsonArrayConst>()) {
        return true;
    }
    const JsonArrayConst tags = var.as<JsonArrayConst>();
    if (tags.size() < 1 || tags.size() > MAX_LANGUAGES) {
        SS_LOGW(TAG, "Invalid server/hello: %zu languages; closing connection", tags.size());
        return false;
    }
    for (JsonVariantConst tag : tags) {
        if (tag.is<const char*>() && tag.as<std::string_view>().size() > MAX_LANGUAGE_TAG_BYTES) {
            SS_LOGW(TAG, "Invalid server/hello: a language tag over %zu bytes; closing connection",
                    MAX_LANGUAGE_TAG_BYTES);
            return false;
        }
    }
    return true;
}

ParseOutcome process_server_hello_message(JsonObject root, ServerHelloMessage* hello_msg) {
    // server_id is taken from the Noise handshake result, not parsed here.
    if (!root["payload"]["name"].is<const char*>()) {
        SS_LOGE(TAG, "Invalid server/hello message: missing name");
        return ParseOutcome::IGNORED;
    }
    if (hello_msg == nullptr) {
        return ParseOutcome::PARSED;
    }
    if (!read_friendly_name(root["payload"]["name"], "server/hello name", &hello_msg->name) ||
        !languages_within_limits(root["payload"]["languages"])) {
        return ParseOutcome::REJECTED;
    }

    // roles/source/v1.md "server/hello source@v1 support object": supported_codecs is a required
    // list of strings that must include flac and pcm, and a source ignores the codec identifiers
    // it does not recognize. A malformed object rejects only itself, never the hello.
    const JsonVariantConst source_support = root["payload"]["source@v1_support"];
    if (!source_support.isNull()) {
        const JsonVariantConst codecs = source_support["supported_codecs"];
        if (!codecs.is<JsonArrayConst>()) {
            SS_LOGW(TAG, "Ignoring server/hello source@v1_support: missing supported_codecs");
        } else {
            EnumSet<SendspinCodecFormat> accepted;
            bool all_strings = true;
            for (JsonVariantConst codec : codecs.as<JsonArrayConst>()) {
                if (!codec.is<const char*>()) {
                    all_strings = false;
                    break;
                }
                if (auto format = codec_format_from_string(codec.as<std::string_view>())) {
                    accepted.insert(*format);
                }
            }
            if (!all_strings) {
                SS_LOGW(TAG, "Ignoring server/hello source@v1_support: non-string codec entry");
            } else if (!accepted.contains(SendspinCodecFormat::PCM) ||
                       !accepted.contains(SendspinCodecFormat::FLAC)) {
                SS_LOGW(TAG, "Ignoring server/hello source@v1_support: pcm or flac not listed");
            } else {
                hello_msg->source_codecs = accepted;
            }
        }
    }

    return ParseOutcome::PARSED;
}

ParseOutcome process_server_activate_message(
    JsonObject root, ServerActivateMessage* activate_msg,
    std::span<const SendspinApplicationRole> application_roles) {
    if (!root["payload"]["activities"].is<JsonArrayConst>()) {
        SS_LOGE(TAG, "Invalid server/activate message: missing activities array");
        return ParseOutcome::IGNORED;
    }

    if (activate_msg == nullptr) {
        return ParseOutcome::PARSED;
    }

    activate_msg->activities = ActivitySet{};
    JsonArrayConst activities_array = root["payload"]["activities"].as<JsonArrayConst>();
    for (JsonVariantConst act_var : activities_array) {
        if (act_var.is<const char*>()) {
            auto act = activity_from_string(act_var.as<std::string_view>());
            if (act.has_value()) {
                activate_msg->activities.insert(act.value());
            }
        }
    }

    // messaging.md "server/activate": active_roles is an optional string[] and sticky (omitted
    // keeps the prior set). A present non-array rejects the message, as stream/end's roles does.
    // A non-string entry elsewhere is skipped: in stream/end's roles it only narrows what the
    // message applies to, and in activities it narrows the declared set, which admission reads,
    // but every subset of an allowed set is allowed, so it cannot widen what is admitted. Here
    // skipping it would hide a non-empty set ("Playback-capable connections"), so it counts.
    JsonVariantConst roles_var = root["payload"]["active_roles"];
    if (roles_var.isNull()) {
        activate_msg->active_roles = std::nullopt;
    } else if (roles_var.is<JsonArrayConst>()) {
        ActiveRoles roles;
        for (JsonVariantConst role_var : roles_var.as<JsonArrayConst>()) {
            const std::string_view role = role_var | std::string_view("");
            if (!is_within_role_id_limits(role)) {
                SS_LOGW(TAG, "Invalid server/activate: an active_roles entry outside the role id "
                             "limits; closing connection");
                return ParseOutcome::REJECTED;
            }
            roles.add(role, application_roles);
        }
        activate_msg->active_roles = roles;
    } else {
        SS_LOGE(TAG, "Invalid server/activate message: active_roles is not an array");
        return ParseOutcome::IGNORED;
    }

    // pairing object: required when 'pairing' is in activities, ignored otherwise (the
    // activities check lives in apply_server_activate, which nulls the method outside pairing).
    activate_msg->pairing_method = std::nullopt;
    activate_msg->pairing_format = std::nullopt;
    JsonVariantConst pairing_var = root["payload"]["pairing"];
    if (pairing_var.is<JsonObjectConst>()) {
        activate_msg->pairing_method =
            read_enum_field(pairing_var["method"], "pairing.method", pair_method_from_string);
        activate_msg->pairing_format = read_enum_field(pairing_var["format"], "pairing.format",
                                                       pairing_code_format_from_string);
    }

    return ParseOutcome::PARSED;
}

bool process_server_time_message(JsonObject root, ServerTimeMessage* time_msg) {
    // messaging.md "server/time": all three timestamps are required integers (microsecond clock
    // values, so wider than 32 bits).
    const JsonVariantConst client_transmitted_var = root["payload"]["client_transmitted"];
    const JsonVariantConst server_received_var = root["payload"]["server_received"];
    const JsonVariantConst server_transmitted_var = root["payload"]["server_transmitted"];
    if (!client_transmitted_var.is<int64_t>() || !server_received_var.is<int64_t>() ||
        !server_transmitted_var.is<int64_t>()) {
        SS_LOGE(TAG, "Invalid server/time message: missing or non-integer timestamp");
        return false;
    }

    if (time_msg != nullptr) {
        time_msg->client_transmitted = client_transmitted_var.as<int64_t>();
        time_msg->server_received = server_received_var.as<int64_t>();
        time_msg->server_transmitted = server_transmitted_var.as<int64_t>();
    }
    return true;
}

void compute_time_exchange(const ServerTimeMessage& time_msg, int64_t client_sent,
                           int64_t client_received, int64_t* offset, int64_t* max_error) {
    if (offset != nullptr) {
        *offset = ((time_msg.server_received - client_sent) +
                   (time_msg.server_transmitted - client_received)) /
                  2;
    }

    if (max_error != nullptr) {
        const int64_t delay = (client_received - client_sent) -
                              (time_msg.server_transmitted - time_msg.server_received);
        *max_error = delay / 2;
    }
}

bool is_base64url_id(std::string_view text) {
    return text.size() == PEER_ID_SIZE && std::all_of(text.begin(), text.end(), [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_';
           });
}

bool group_id_from_wire(JsonVariantConst var, IdText* out) {
    if (!var.is<const char*>()) {
        return false;
    }
    const auto raw = var.as<std::string_view>();
    if (!is_base64url_id(raw)) {
        return false;
    }
    (void)out->assign(raw);  // PEER_ID_SIZE characters, so it fits
    return true;
}

bool process_group_update_message(JsonObject root, GroupUpdateMessage* group_msg) {
    if (group_msg == nullptr) {
        return true;
    }

    // Parse optional playback_state
    JsonVariantConst playback_state_var = root["payload"]["playback_state"];
    if (!playback_state_var.isUnbound() && playback_state_var.isNull()) {
        // Field set to null: clear from state
        group_msg->group.playback_state = std::nullopt;
    } else if (auto state = read_enum_field(playback_state_var, "playback_state",
                                            playback_state_from_string)) {
        group_msg->group.playback_state = state;
    }

    IdText group_id{};
    if (!group_id_from_wire(root["payload"]["group_id"], &group_id)) {
        SS_LOGW(TAG, "Invalid group/update: group_id is absent or not 43 base64url characters; "
                     "closing connection");
        return false;
    }
    group_msg->group.group_id = group_id;

    // Parse optional group_name; use empty string to signal clearing
    JsonVariantConst group_name_var = root["payload"]["group_name"];
    if (group_name_var.is<const char*>()) {
        if (!read_friendly_name(group_name_var, "group/update group_name",
                                &group_msg->group.group_name.emplace())) {
            return false;
        }
    } else if (!group_name_var.isUnbound() && group_name_var.isNull()) {
        // Field set to null: use empty string to clear
        group_msg->group.group_name = ServerName{};
    }

    return true;
}

// State delta application

void apply_group_update_deltas(GroupUpdatePayload* current, const GroupUpdatePayload& updates) {
    if (current == nullptr) {
        return;
    }

    // Update playback_state if present in the delta
    if (updates.playback_state.has_value()) {
        current->playback_state = updates.playback_state;
    }

    if (updates.group_id.has_value()) {
        current->group_id = updates.group_id;
    }

    // Update group_name if present in the delta (including empty string for clearing)
    if (updates.group_name.has_value()) {
        current->group_name = updates.group_name;
    }
}

ParseOutcome process_server_command_message(JsonObject root, ServerCommandMessage* cmd_msg) {
    if (cmd_msg == nullptr || !root["payload"]["player"].is<JsonObject>()) {
        return ParseOutcome::IGNORED;
    }
    ServerPlayerCommandObject player_cmd{};
    const ParseOutcome outcome =
        process_server_player_command_object(root["payload"]["player"], &player_cmd);
    if (outcome == ParseOutcome::PARSED) {
        cmd_msg->player = player_cmd;
    }
    return outcome;
}

// A standalone section parser, like the server/state sections below, so a malformed source
// object never affects the player command the same message carries.
bool process_server_command_source(JsonObject root, ServerSourceCommandObject* source_cmd) {
    if (source_cmd == nullptr || !root["payload"]["source"].is<JsonObject>()) {
        return false;
    }
    JsonObject source_object = root["payload"]["source"];
    // roles/source/v1.md "server/command source object": command is required, with no default.
    auto command = read_enum_field(source_object["command"], "command", source_command_from_string);
    if (!command) {
        SS_LOGW(TAG, "Rejecting server/command source object: missing or invalid 'command'");
        return false;
    }
    *source_cmd = ServerSourceCommandObject{.command = command.value()};
    // roles/source/v1.md "server/command source object": unsupported_format only with stop
    if (source_cmd->command == SourceCommand::STOP) {
        source_cmd->unsupported_format =
            read_bool_field(source_object["unsupported_format"], "unsupported_format")
                .value_or(false);
    }
    return true;
}

bool is_sendable_text(std::string_view text) {
    // The JSON writer escapes these; it passes every other control character through raw, which
    // is not valid JSON.
    static constexpr std::string_view SHORT_ESCAPED = "\b\f\n\r\t";
    static constexpr unsigned char FIRST_PRINTABLE = 0x20;
    for (const char c : text) {
        if (static_cast<unsigned char>(c) < FIRST_PRINTABLE &&
            SHORT_ESCAPED.find(c) == std::string_view::npos) {
            return false;
        }
    }
    return is_valid_utf8(text);
}

// A standalone section parser, like process_server_command_source(): a client object that is
// malformed or names an unknown command leaves the role objects beside it.
ClientCommandOutcome process_server_command_client(JsonObject root, FriendlyName* name) {
    if (!root["payload"]["client"].is<JsonObject>()) {
        return ClientCommandOutcome::NONE;
    }
    JsonObject client = root["payload"]["client"];
    // messaging.md "server/command": command is required, and set_name requires its name.
    if (!read_enum_field(client["command"], "command", client_command_from_string)) {
        SS_LOGW(TAG, "Rejecting server/command client object: missing or invalid 'command'");
        return ClientCommandOutcome::NONE;
    }
    std::string_view text;
    switch (read_name_field(client["name"], &text)) {
        case NameFieldOutcome::KEPT:
            (void)name->assign(text);  // At most MAX_FRIENDLY_NAME_BYTES, so it fits
            return ClientCommandOutcome::SET_NAME;
        case NameFieldOutcome::IGNORED:
            return ClientCommandOutcome::NONE;
        case NameFieldOutcome::REJECTED:
            return ClientCommandOutcome::REJECTED;
    }
    return ClientCommandOutcome::NONE;
}

NameFieldOutcome read_name_field(JsonVariantConst var, std::string_view* name) {
    if (!var.is<const char*>()) {
        SS_LOGW(TAG, "Rejecting set_name: 'name' is missing or not a string");
        return NameFieldOutcome::IGNORED;
    }
    *name = var.as<std::string_view>();
    // messaging.md "Out-of-range values": a name over its 64 bytes closes the connection.
    if (name->size() > MAX_FRIENDLY_NAME_BYTES) {
        SS_LOGW(TAG, "Invalid set_name: name longer than %zu bytes; closing connection",
                MAX_FRIENDLY_NAME_BYTES);
        return NameFieldOutcome::REJECTED;
    }
    // Reported back in client/state, so a name that cannot go out is ignored
    if (!is_sendable_text(*name)) {
        SS_LOGW(TAG, "Ignoring set_name: name is not UTF-8 or holds a control character");
        return NameFieldOutcome::IGNORED;
    }
    return NameFieldOutcome::KEPT;
}

bool MultichannelGroupState::operator==(const MultichannelGroupState& other) const {
    return this->id == other.id && this->name == other.name &&
           std::equal(this->channels.begin(), this->channels.end(), other.channels.begin(),
                      other.channels.end());
}

void MultichannelGroupState::assign(std::string_view new_id,
                                    std::optional<std::string_view> new_name) {
    (void)this->id.assign(new_id);
    this->name.reset();
    if (new_name.has_value()) {
        (void)this->name.emplace().assign(new_name.value());
    }
    this->channels.clear();
}

void MultichannelGroupState::add_channel(std::string_view channel) {
    InlineText<MAX_CHANNEL_BYTES> text;
    (void)text.assign(channel);
    this->channels.push_back(text);
}

MultichannelGroupOutcome check_multichannel_group_text(std::string_view text, size_t max_bytes) {
    // roles/player/v1.md "client/state player object": a longer one is out of range (messaging.md
    // "Out-of-range values"); one the client could not report back is ignored.
    if (text.size() > max_bytes) {
        return MultichannelGroupOutcome::REJECTED;
    }
    return is_sendable_text(text) ? MultichannelGroupOutcome::SET
                                  : MultichannelGroupOutcome::IGNORED;
}

MultichannelGroupOutcome check_multichannel_group(JsonVariantConst group) {
    // roles/player/v1.md "server/command player object": leaving multichannel_group out removes
    // the stored one.
    if (group.isNull()) {
        return MultichannelGroupOutcome::REMOVE;
    }
    if (!group.is<JsonObjectConst>()) {
        SS_LOGW(TAG, "Ignoring set_multichannel_group: multichannel_group is not an object");
        return MultichannelGroupOutcome::IGNORED;
    }
    // roles/player/v1.md "client/state player object": an id that is not 43 base64url characters
    // is a protocol error that closes the connection; the other limits are out-of-range values
    // (messaging.md "Out-of-range values"). A defect that only makes the group ignored is noted
    // and every limit still checked, so an out-of-range value anywhere closes the connection.
    const char* ignored = nullptr;
    const auto note_ignored = [&ignored](const char* defect) {
        if (ignored == nullptr) {
            ignored = defect;
        }
    };
    JsonVariantConst id = group["id"];
    if (id.isNull()) {
        note_ignored("multichannel_group has no id");
    } else if (!id.is<const char*>() || !is_base64url_id(id.as<std::string_view>())) {
        SS_LOGW(TAG, "Invalid multichannel group id; closing connection");
        return MultichannelGroupOutcome::REJECTED;
    }
    JsonVariantConst name = group["name"];
    if (!name.isNull()) {
        if (!name.is<const char*>()) {
            note_ignored("name is not a string");
        } else {
            switch (check_multichannel_group_text(name.as<std::string_view>(),
                                                  MAX_FRIENDLY_NAME_BYTES)) {
                case MultichannelGroupOutcome::REJECTED:
                    SS_LOGW(TAG, "Invalid multichannel group name: too long; closing connection");
                    return MultichannelGroupOutcome::REJECTED;
                case MultichannelGroupOutcome::IGNORED:
                    note_ignored("the name is not UTF-8 or holds a control character");
                    break;
                default:
                    break;
            }
        }
    }
    if (!group["speakers"].is<JsonArrayConst>()) {
        note_ignored("speakers is missing or not an array");
    } else {
        JsonArrayConst speakers = group["speakers"].as<JsonArrayConst>();
        if (!is_multichannel_group_size(speakers.size())) {
            SS_LOGW(TAG,
                    "Invalid multichannel group: %zu speakers, not 1 to %zu; closing connection",
                    speakers.size(), MAX_MULTICHANNEL_SPEAKERS);
            return MultichannelGroupOutcome::REJECTED;
        }
        for (JsonVariantConst speaker : speakers) {
            JsonVariantConst channel = speaker["channel"];
            if (!channel.is<const char*>()) {
                note_ignored("a speaker has no channel string");
                continue;
            }
            switch (
                check_multichannel_group_text(channel.as<std::string_view>(), MAX_CHANNEL_BYTES)) {
                case MultichannelGroupOutcome::REJECTED:
                    SS_LOGW(TAG,
                            "Invalid multichannel group channel: too long; closing connection");
                    return MultichannelGroupOutcome::REJECTED;
                case MultichannelGroupOutcome::IGNORED:
                    note_ignored("a channel is not UTF-8 or holds a control character");
                    break;
                default:
                    break;
            }
        }
    }
    if (ignored != nullptr) {
        SS_LOGW(TAG, "Ignoring set_multichannel_group: %s", ignored);
        return MultichannelGroupOutcome::IGNORED;
    }
    return MultichannelGroupOutcome::SET;
}

void read_multichannel_group(JsonVariantConst group, MultichannelGroupState* out) {
    out->assign(group["id"].as<std::string_view>(),
                group["name"].isNull() ? std::nullopt
                                       : std::optional(group["name"].as<std::string_view>()));
    for (JsonVariantConst speaker : group["speakers"].as<JsonArrayConst>()) {
        out->add_channel(speaker["channel"].as<std::string_view>());
    }
}

FieldOutcome metadata_text_from_wire(JsonVariantConst var, const char* name, size_t cap,
                                     std::string_view* out) {
    if (!var.is<const char*>()) {
        if (!var.isUnbound() && !var.isNull()) {
            SS_LOGW(TAG, "Ignoring field '%s': expected string", name);
        }
        return FieldOutcome::ABSENT;
    }
    const auto text = var.as<std::string_view>();
    if (text.size() > cap) {
        SS_LOGW(TAG,
                "Invalid server/state metadata: %s is longer than %zu bytes; closing connection",
                name, cap);
        return FieldOutcome::REJECTED;
    }
    *out = text;
    return FieldOutcome::KEPT;
}

ParseOutcome process_server_state_metadata(JsonObject root, EnumSet<MetadataField> kept,
                                           MetadataStateView* metadata) {
    if (metadata == nullptr || !root["payload"]["metadata"].is<JsonObject>()) {
        return ParseOutcome::IGNORED;
    }
    const JsonObject metadata_object = root["payload"]["metadata"];

    // roles/metadata/v1.md "server/state metadata object": timestamp is a required integer.
    const JsonVariantConst timestamp = metadata_object["timestamp"];
    if (!timestamp.is<int64_t>()) {
        SS_LOGE(TAG, "Invalid metadata state object: missing or non-integer timestamp");
        return ParseOutcome::IGNORED;
    }
    // messaging.md "server/state": every message carries the full state of each role object it
    // includes, so an included metadata object is parsed into a fresh state rather than overlaid
    // on what came before.
    *metadata = MetadataStateView{};
    MetadataStatePayload& payload = metadata->payload;
    payload.timestamp = timestamp.as<int64_t>();

    // A field the role does not keep is still measured against its cap: the cap holds for every
    // field of an active role's object, kept or not.
    for (size_t i = 0; i < METADATA_FIELD_COUNT; ++i) {
        const auto field = static_cast<MetadataField>(i);
        const char* name = to_cstr(field);
        std::string_view value;
        switch (metadata_text_from_wire(metadata_object[name], name, metadata_field_cap(field),
                                        &value)) {
            case FieldOutcome::ABSENT:
                break;
            case FieldOutcome::KEPT:
                if (kept.contains(field)) {
                    metadata->text[i] = value.data();
                    payload.text_sizes[i] = static_cast<uint16_t>(value.size());
                }
                break;
            case FieldOutcome::REJECTED:
                return ParseOutcome::REJECTED;
        }
    }
    if (auto v = read_uint_field<uint16_t>(metadata_object["year"], "year")) {
        payload.year = v;
    }
    // roles/metadata/v1.md "server/state metadata object": track is at least 1, with no maximum
    if (read_ranged_field(metadata_object["track"], "track", 1, std::numeric_limits<int64_t>::max(),
                          &payload.track) == FieldOutcome::REJECTED) {
        return ParseOutcome::REJECTED;
    }

    // roles/metadata/v1.md "server/state metadata object": omitting progress clears the client's
    // position, which the full-state reset above already did.
    if (metadata_object["progress"].is<JsonObject>()) {
        JsonObject progress_object = metadata_object["progress"];
        MetadataProgressObject progress{};
        if (auto v =
                read_uint_field<uint32_t>(progress_object["track_progress"], "track_progress")) {
            progress.track_progress = *v;
        }
        if (auto v =
                read_uint_field<uint32_t>(progress_object["track_duration"], "track_duration")) {
            progress.track_duration = *v;
        }
        if (auto v =
                read_uint_field<uint32_t>(progress_object["playback_speed"], "playback_speed")) {
            progress.playback_speed = *v;
        }
        payload.progress = progress;
    }

    return ParseOutcome::PARSED;
}

// server/state is parsed per section rather than into a single aggregate struct. The color and
// controller sections are out-of-line functions that each fill a caller-owned struct directly, so
// no section's fields are materialized twice (once in a parser frame, once in the caller's). The
// caller keeps both live together in its own frame for one parse of the document; that combined
// frame is on the protocol task, whose stack is bounded on ESP-IDF and covers it (see
// SendspinClientConfig::DEFAULT_PROTOCOL_TASK_STACK_SIZE).

ParseOutcome process_server_state_color(JsonObject root, ServerColorStateObject* color) {
    if (color == nullptr || !root["payload"]["color"].is<JsonObject>()) {
        return ParseOutcome::IGNORED;
    }
    const JsonObject color_object = root["payload"]["color"];

    // roles/color/v1.md "server/state color object": timestamp is a required integer.
    const JsonVariantConst timestamp = color_object["timestamp"];
    if (!timestamp.is<int64_t>()) {
        SS_LOGE(TAG, "Invalid color state object: missing or non-integer timestamp");
        return ParseOutcome::IGNORED;
    }
    // messaging.md "server/state": an included color object carries the full palette, so it is
    // parsed into a fresh state.
    *color = ServerColorStateObject{};
    color->timestamp = timestamp.as<int64_t>();

    const bool within_limits =
        parse_color_field(color_object["background_dark"], "background_dark",
                          &color->background_dark) &&
        parse_color_field(color_object["background_light"], "background_light",
                          &color->background_light) &&
        parse_color_field(color_object["primary"], "primary", &color->primary) &&
        parse_color_field(color_object["accent"], "accent", &color->accent) &&
        parse_color_field(color_object["on_dark"], "on_dark", &color->on_dark) &&
        parse_color_field(color_object["on_light"], "on_light", &color->on_light);

    return within_limits ? ParseOutcome::PARSED : ParseOutcome::REJECTED;
}

ParseOutcome process_server_state_controller(JsonObject root,
                                             ControllerStatePayload* controller_state) {
    if (controller_state == nullptr || !root["payload"]["controller"].is<JsonObject>()) {
        return ParseOutcome::IGNORED;
    }
    const JsonObject controller_object = root["payload"]["controller"];

    // messaging.md "server/state": every message carries the full state of each role object it
    // includes, so an included controller object is parsed into a fresh state rather than
    // overlaid on what came before (matching the metadata and color parsers).
    *controller_state = ControllerStatePayload{};

    // Parse supported_commands array. roles/controller/v1.md "server/state controller object"
    // has clients ignore an entry they do not recognize: drop and log it. The commands are held as
    // a set, so the public list orders them by enumerator and collapses a repeat: the same section
    // makes them a subset, with no order.
    if (controller_object["supported_commands"].is<JsonArray>()) {
        JsonArrayConst commands_array =
            controller_object["supported_commands"].as<JsonArrayConst>();
        for (JsonVariantConst command_var : commands_array) {
            if (auto command = read_enum_field(command_var, "supported_commands",
                                               controller_command_from_string)) {
                controller_state->supported_commands.insert(*command);
            }
        }
    }

    std::optional<uint8_t> volume;
    if (read_ranged_field(controller_object["volume"], "volume", 0, VOLUME_MAX, &volume) ==
        FieldOutcome::REJECTED) {
        return ParseOutcome::REJECTED;
    }
    if (volume) {
        controller_state->volume = *volume;
    }

    // Parse muted
    if (auto v = read_bool_field(controller_object["muted"], "muted")) {
        controller_state->muted = *v;
    }

    // Parse repeat
    if (auto repeat =
            read_enum_field(controller_object["repeat"], "repeat", repeat_mode_from_string)) {
        controller_state->repeat = *repeat;
    }

    // Parse shuffle
    if (auto v = read_bool_field(controller_object["shuffle"], "shuffle")) {
        controller_state->shuffle = *v;
    }

    // Parse seek_max_ms. Present only when the server offers 'seek' and the range is known;
    // left absent (nullopt) otherwise so consumers can distinguish "unknown range" from 0.
    if (auto v = read_uint_field<uint32_t>(controller_object["seek_max_ms"], "seek_max_ms")) {
        controller_state->seek_max_ms = v;
    }

    return ParseOutcome::PARSED;
}

// stream/start's sections, each parsed straight into the caller's optional rather than into a
// local that is then moved in: both copies would otherwise be live at once in the protocol task's
// frame. The player and visualizer parsers return true when their section is absent or valid and
// false when it is malformed; the artwork parser returns a ParseOutcome, REJECTED for more than
// four channels.

static bool process_stream_start_player(JsonObject payload,
                                        std::optional<PlayerStreamPayload>* player) {
    if (!payload["player"].is<JsonObject>()) {
        return true;
    }
    PlayerStreamPayload& player_obj = player->emplace();
    if (!process_player_stream_object(payload["player"], &player_obj)) {
        return false;
    }
    if (!player_obj.params.is_complete()) {
        SS_LOGE(TAG, "Invalid stream/start message: incomplete player object");
        return false;
    }
    return true;
}

static ParseOutcome process_stream_start_artwork(
    JsonObject payload, std::optional<ServerArtworkStreamObject>* artwork) {
    if (!payload["artwork"].is<JsonObject>()) {
        return ParseOutcome::PARSED;
    }
    // roles/artwork/v1.md "stream/start artwork object": the channels array is required, and never
    // longer than 4, the slots a binary message's type byte can address.
    if (!payload["artwork"]["channels"].is<JsonArray>()) {
        SS_LOGE(TAG, "Invalid stream/start message: artwork object without a channels array");
        return ParseOutcome::IGNORED;
    }
    JsonArray channels_array = payload["artwork"]["channels"].as<JsonArray>();
    if (channels_array.size() > ARTWORK_MAX_SLOTS) {
        SS_LOGW(TAG,
                "Invalid stream/start message: %zu artwork channels, at most %zu; closing "
                "connection",
                channels_array.size(), ARTWORK_MAX_SLOTS);
        return ParseOutcome::REJECTED;
    }
    auto& channels = artwork->emplace().channels.emplace();
    for (JsonObject channel_json : channels_array) {
        ServerArtworkChannelObject channel{};
        if (!process_artwork_channel_object(channel_json, &channel)) {
            return ParseOutcome::IGNORED;
        }
        if (!channel.is_complete()) {
            SS_LOGE(TAG, "Invalid stream/start message: incomplete artwork channel");
            return ParseOutcome::IGNORED;
        }
        channels.push_back(channel);
    }
    return ParseOutcome::PARSED;
}

static bool process_stream_start_visualizer(JsonObject payload,
                                            std::optional<VisualizerStreamPayload>* visualizer) {
    if (!payload["visualizer"].is<JsonObject>()) {
        return true;
    }
    VisualizerStreamPayload& vis_obj = visualizer->emplace();
    JsonObject vis_json = payload["visualizer"];

    // roles/visualizer/v1.md "Server -> Client: stream/start visualizer object": types (a string[])
    // and rate_max are required, and tracks_downbeats is required if types includes 'beat'. An
    // unrecognized type string is skipped like any unrecognized enum value. The types are held as a
    // set, so the public list orders them by enumerator and collapses a repeat: the same section
    // makes them a subset of the requested types, with no order.
    const auto rate_max = read_uint_field<uint16_t>(vis_json["rate_max"], "rate_max");
    if (!vis_json["types"].is<JsonArray>() || !rate_max.has_value()) {
        SS_LOGE(TAG, "Invalid stream/start message: incomplete visualizer object");
        return false;
    }
    vis_obj.rate_max = *rate_max;
    bool lists_beat = false;
    bool lists_spectrum = false;
    JsonArray types_array = vis_json["types"].as<JsonArray>();
    for (JsonVariant type_var : types_array) {
        if (!type_var.is<const char*>()) {
            SS_LOGE(TAG, "Invalid stream/start message: a visualizer type that is not a string");
            return false;
        }
        if (auto type = read_enum_field(type_var, "types", visualizer_data_type_from_string)) {
            vis_obj.types.insert(*type);
            lists_beat = lists_beat || *type == VisualizerDataType::BEAT;
            lists_spectrum = lists_spectrum || *type == VisualizerDataType::SPECTRUM;
        }
    }

    if (lists_beat) {
        const auto tracks_downbeats =
            read_bool_field(vis_json["tracks_downbeats"], "tracks_downbeats");
        if (!tracks_downbeats.has_value()) {
            SS_LOGE(TAG, "Invalid stream/start message: beat listed without tracks_downbeats");
            return false;
        }
        vis_obj.tracks_downbeats = *tracks_downbeats;
    }

    // The same section sends the spectrum object "only if `types` includes 'spectrum'". Without a
    // valid one the size of a binary spectrum message is indeterminate, so none could be
    // validated: an absent or malformed field leaves the config unset, which rejects the stream
    // rather than acting on a fabricated default.
    if (vis_json["spectrum"].is<JsonObject>()) {
        JsonObject spec_json = vis_json["spectrum"];
        auto n_disp_bins = read_uint_field<uint8_t>(spec_json["n_disp_bins"], "n_disp_bins", 1);
        auto scale =
            read_enum_field(spec_json["scale"], "scale", visualizer_spectrum_scale_from_string);
        auto f_min = read_uint_field<uint16_t>(spec_json["f_min"], "f_min");
        auto f_max = read_uint_field<uint16_t>(spec_json["f_max"], "f_max");
        if (n_disp_bins && scale && f_min && f_max) {
            vis_obj.spectrum = VisualizerSpectrumConfig{*n_disp_bins, *scale, *f_min, *f_max};
        }
    }
    if (lists_spectrum && !vis_obj.spectrum.has_value()) {
        SS_LOGE(TAG, "Invalid stream/start message: SPECTRUM advertised without a valid "
                     "spectrum config");
        return false;
    }
    return true;
}

ParseOutcome process_stream_start_message(JsonObject root, EnumSet<SendspinRole> roles,
                                          StreamStartMessage* stream_msg) {
    if (stream_msg == nullptr) {
        return ParseOutcome::PARSED;
    }

    // Only the sections of `roles` are parsed, so a section no role takes is neither copied nor
    // validated, as with server/state. A malformed section that is parsed rejects the whole
    // message and resets every section, so a well-formed section beside it never starts half the
    // stream the server asked for.
    JsonObject payload = root["payload"];
    const ParseOutcome artwork = roles.contains(SendspinRole::ARTWORK)
                                     ? process_stream_start_artwork(payload, &stream_msg->artwork)
                                     : ParseOutcome::PARSED;
    if (artwork == ParseOutcome::REJECTED) {
        return ParseOutcome::REJECTED;
    }
    const bool valid = artwork == ParseOutcome::PARSED &&
                       (!roles.contains(SendspinRole::PLAYER) ||
                        process_stream_start_player(payload, &stream_msg->player)) &&
                       (!roles.contains(SendspinRole::VISUALIZER) ||
                        process_stream_start_visualizer(payload, &stream_msg->visualizer));
    if (!valid) {
        stream_msg->player.reset();
        stream_msg->artwork.reset();
        stream_msg->visualizer.reset();
        for (const auto& [role, section] : {std::pair{SendspinRole::PLAYER, "player"},
                                            std::pair{SendspinRole::ARTWORK, "artwork"},
                                            std::pair{SendspinRole::VISUALIZER, "visualizer"}}) {
            if (roles.contains(role) && payload[section].is<JsonObject>()) {
                stream_msg->rejected_roles.insert(role);
            }
        }
    }
    return valid ? ParseOutcome::PARSED : ParseOutcome::IGNORED;
}

ParseOutcome process_stream_end_message(JsonObject root, StreamEndMessage* end_msg) {
    if (end_msg == nullptr) {
        return ParseOutcome::PARSED;
    }
    return read_stream_roles(root["payload"]["roles"], "stream/end", &end_msg->roles);
}

ParseOutcome process_stream_clear_message(JsonObject root, StreamClearMessage* clear_msg) {
    if (clear_msg == nullptr) {
        return ParseOutcome::PARSED;
    }
    const JsonVariantConst from = root["payload"]["from_timestamp"];
    if (!from.isNull() && !from.is<int64_t>()) {
        SS_LOGE(TAG, "Invalid stream/clear message: from_timestamp is not an integer");
        return ParseOutcome::IGNORED;
    }
    clear_msg->from_timestamp =
        from.isNull() ? std::nullopt : std::optional<int64_t>(from.as<int64_t>());
    return read_stream_roles(root["payload"]["roles"], "stream/clear", &clear_msg->roles);
}

// Message formatting

void build_client_hello_message(const ClientHelloMessage* msg, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/hello";
    // Under encryption: client_id and version are carried in client/init, not repeated here.
    root["payload"]["name"] = msg->name;
    if (msg->device_info.has_value()) {
        const auto& info = msg->device_info.value();
        if (info.product_name.has_value()) {
            root["payload"]["device_info"]["product_name"] = info.product_name.value();
        }
        if (info.manufacturer.has_value()) {
            root["payload"]["device_info"]["manufacturer"] = info.manufacturer.value();
        }
        if (info.software_version.has_value()) {
            root["payload"]["device_info"]["software_version"] = info.software_version.value();
        }
        if (info.mac_address.has_value()) {
            root["payload"]["device_info"]["mac_address"] = info.mac_address.value();
        }
    }
    // pairing.md "client/hello pair-method descriptor": supported_pair_methods is an object keyed
    // by pairing method identifier, each value the method's descriptor. It is REQUIRED (every
    // client implements at least pairing_psk, messaging.md "client/hello"), so the object is
    // emitted even for an empty list.
    {
        JsonObject methods_obj = root["payload"]["supported_pair_methods"].to<JsonObject>();
        for (const auto& desc : msg->supported_pair_methods) {
            JsonObject method_obj = methods_obj[to_cstr(desc.method)].to<JsonObject>();
            if (!desc.out_channels.empty()) {
                JsonArray ch_arr = method_obj["out_channels"].to<JsonArray>();
                for (const auto& ch : desc.out_channels) {
                    ch_arr.add(to_cstr(ch));
                }
            }
            if (!desc.formats.empty()) {
                JsonArray fmt_arr = method_obj["formats"].to<JsonArray>();
                for (const auto& fmt : desc.formats) {
                    fmt_arr.add(to_cstr(fmt));
                }
            }
            if (!desc.locations.empty()) {
                JsonArray loc_arr = method_obj["locations"].to<JsonArray>();
                for (const auto& loc : desc.locations) {
                    loc_arr.add(loc);
                }
            }
        }
    }
    root["payload"]["unpaired_access"]["enabled"] = msg->unpaired_access_enabled;
    JsonArray supported_roles_list = root["payload"]["supported_roles"].to<JsonArray>();
    for (const auto& role : msg->supported_roles) {
        supported_roles_list.add(to_cstr(role));
    }
    for (const auto& app_role : msg->application_roles) {
        supported_roles_list.add(app_role.role);
    }

    if (msg->player_v1_support.has_value()) {
        JsonArray formats_list =
            root["payload"]["player@v1_support"]["supported_formats"].to<JsonArray>();
        for (const auto& format : msg->player_v1_support.value().supported_formats) {
            JsonObject format_obj = formats_list.add<JsonObject>();
            format_obj["codec"] = to_cstr(format.codec);
            format_obj["channels"] = format.channels;
            format_obj["sample_rate"] = format.sample_rate;
            format_obj["bit_depth"] = format.bit_depth;
        }
        root["payload"]["player@v1_support"]["buffer_capacity"] =
            msg->player_v1_support.value().buffer_capacity;
    }

    if (msg->visualizer_support.has_value()) {
        // roles/visualizer/v1.md "client/hello visualizer@v1 support object": buffer_capacity is
        // the object's only field; the data types, frame-rate cap and spectrum configuration are
        // dynamic and reported in the client/state visualizer object.
        root["payload"]["visualizer@v1_support"]["buffer_capacity"] =
            msg->visualizer_support.value().buffer_capacity;
    }

    // messaging.md "client/hello": an application-specific role's support object is keyed
    // "<role>_support". start() replaced the text with ArduinoJson's own serialization of one
    // JSON object, so it is embedded without a second parse, and held the name to
    // MAX_APPLICATION_ROLE_NAME_BYTES, so the key is built on the stack rather than in a
    // std::string.
    constexpr std::string_view SUPPORT_SUFFIX = "_support";
    for (const SendspinApplicationRole& app_role : msg->application_roles) {
        if (!app_role.support_json.has_value()) {
            continue;
        }
        std::array<char, MAX_APPLICATION_ROLE_NAME_BYTES + SUPPORT_SUFFIX.size() + 1> key{};
        const size_t role_size = app_role.role.copy(key.data(), MAX_APPLICATION_ROLE_NAME_BYTES);
        SUPPORT_SUFFIX.copy(key.data() + role_size, SUPPORT_SUFFIX.size());
        const std::string& support = app_role.support_json.value();
        root["payload"][key.data()] = serialized(support.data(), support.size());
    }
}

bool client_hello_fits(ClientHelloMessage& msg, bool name_adjustable) {
    // A MAC address as text, without its NUL
    static constexpr std::string_view LONGEST_MAC = "00:00:00:00:00:00";
    static_assert(LONGEST_MAC.size() + 1 == MAC_ADDRESS_TEXT_SIZE);
    // A quote escapes to two bytes, the most any sendable byte takes (is_sendable_text())
    static constexpr auto LONGEST_NAME = [] {
        std::array<char, MAX_FRIENDLY_NAME_BYTES> name{};
        name.fill('"');
        return name;
    }();
    msg.unpaired_access_enabled = false;
    if (msg.device_info.has_value() && !msg.device_info->mac_address.has_value()) {
        msg.device_info->mac_address = LONGEST_MAC;
    }
    if (name_adjustable) {
        msg.name = std::string_view(LONGEST_NAME.data(), LONGEST_NAME.size());
    }

    // Capacity 0: every block comes from the platform allocator, wiped and freed on return
    SendspinArenaAllocator allocator(0);
    JsonDocument doc = make_json_document(allocator);
    build_client_hello_message(&msg, doc);
    if (doc.overflowed()) {
        SS_LOGE(TAG, "Out of memory measuring the client/hello");
        return false;
    }
    const size_t size = measureJson(doc);
    if (size > MAX_CLIENT_HELLO_BYTES) {
        SS_LOGE(TAG, "client/hello would be %zu bytes, over the %zu messaging.md allows", size,
                MAX_CLIENT_HELLO_BYTES);
        return false;
    }
    return true;
}

void build_client_state_message(const ClientStateMessage* msg, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/state";
    // messaging.md "External Source Handling": false means the client will not yield to Sendspin.
    root["payload"]["available"] = msg->available;

    // messaging.md "client/state": supported_commands is required, empty when the client accepts
    // no client-level command on this connection.
    if (msg->client.has_value()) {
        JsonObject client_json = root["payload"]["client"].to<JsonObject>();
        JsonArray commands_list = client_json["supported_commands"].to<JsonArray>();
        msg->client->supported_commands.for_each(
            [&commands_list](ClientCommand cmd) { commands_list.add(to_cstr(cmd)); });
        client_json["name"] = msg->client->name.view();
    }

    if (msg->player.has_value()) {
        const ClientPlayerStateObject& player_state = msg->player.value();
        if (player_state.volume.has_value()) {
            root["payload"]["player"]["volume"] = player_state.volume.value();
        }
        if (player_state.muted.has_value()) {
            root["payload"]["player"]["muted"] = player_state.muted.value();
        }
        root["payload"]["player"]["output_delay_ms"] = player_state.output_delay_ms;
        root["payload"]["player"]["required_lead_time_ms"] = player_state.required_lead_time_ms;
        root["payload"]["player"]["min_buffer_ms"] = player_state.min_buffer_ms;
        // roles/player/v1.md "client/state player object": supported_commands is a required key
        // that is empty when the player accepts no commands, so the array is emitted even then.
        JsonArray commands_list = root["payload"]["player"]["supported_commands"].to<JsonArray>();
        player_state.supported_commands.for_each(
            [&commands_list](SendspinPlayerCommand cmd) { commands_list.add(to_cstr(cmd)); });
        if (player_state.multichannel_group.has_value()) {
            const MultichannelGroupState& group = player_state.multichannel_group.value();
            JsonObject group_json =
                root["payload"]["player"]["multichannel_group"].to<JsonObject>();
            group_json["id"] = group.id.view();
            if (group.name.has_value()) {
                group_json["name"] = group.name->view();
            }
            JsonArray speakers = group_json["speakers"].to<JsonArray>();
            for (const auto& channel : group.channels) {
                speakers.add<JsonObject>()["channel"] = channel.view();
            }
        }
    }

    if (msg->artwork.has_value()) {
        JsonArray channels_list = root["payload"]["artwork"]["channels"].to<JsonArray>();
        for (const auto& channel : msg->artwork.value().channels) {
            JsonObject channel_obj = channels_list.add<JsonObject>();
            channel_obj["source"] = to_cstr(channel.source);
            // roles/artwork/v1.md "client/state artwork object": format, width and height are
            // required unless the channel's source is 'none'.
            if (channel.source != SendspinImageSource::NONE) {
                channel_obj["format"] = to_cstr(channel.format);
                channel_obj["width"] = channel.width;
                channel_obj["height"] = channel.height;
            }
        }
    }

    if (msg->visualizer.has_value()) {
        const auto& vis = msg->visualizer.value();
        JsonObject vis_json = root["payload"]["visualizer"].to<JsonObject>();
        // roles/visualizer/v1.md "client/state visualizer object": types and rate_max are always
        // present (types may be empty to request no data), spectrum whenever it is configured.
        JsonArray types_list = vis_json["types"].to<JsonArray>();
        for (const auto& type : vis.types) {
            types_list.add(to_cstr(type));
        }
        vis_json["rate_max"] = vis.rate_max;
        if (vis.spectrum.has_value()) {
            const VisualizerSpectrumConfig& spec = vis.spectrum.value();
            vis_json["spectrum"]["n_disp_bins"] = spec.n_disp_bins;
            vis_json["spectrum"]["scale"] = to_cstr(spec.scale);
            vis_json["spectrum"]["f_min"] = spec.f_min;
            vis_json["spectrum"]["f_max"] = spec.f_max;
        }
    }

    // roles/source/v1.md "client/state source object": signal is required; supported_commands and
    // name are absent while there is none.
    if (msg->source.has_value()) {
        const ClientSourceStateObject& source = msg->source.value();
        JsonObject source_json = root["payload"]["source"].to<JsonObject>();
        source_json["signal"] = to_cstr(source.signal);
        if (source.supported_commands != EnumSet<SourceCommand>{}) {
            JsonArray commands_list = source_json["supported_commands"].to<JsonArray>();
            source.supported_commands.for_each(
                [&commands_list](SourceCommand cmd) { commands_list.add(to_cstr(cmd)); });
        }
        if (source.name.has_value()) {
            source_json["name"] = source.name->view();
        }
    }
}

void build_client_stream_start_message(const ClientStreamStartMessage* msg, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    // roles/source/v1.md "client-stream/start": bit_depth is required even for opus, which ignores
    // it.
    root["type"] = "client-stream/start";
    JsonObject source_json = root["payload"]["source"].to<JsonObject>();
    source_json["codec"] = to_cstr(msg->codec);
    source_json["channels"] = msg->channels;
    source_json["sample_rate"] = msg->sample_rate;
    source_json["bit_depth"] = msg->bit_depth;
    if (msg->codec_header.has_value()) {
        source_json["codec_header"] = msg->codec_header.value();
    }
}

void build_client_stream_end_message(JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client-stream/end";
    // roles/source/v1.md "client-stream/end": no payload fields, but the envelope carries a payload
    // object like every other message.
    root["payload"].to<JsonObject>();
}

void build_client_leave_message(JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/leave";
    // messaging.md "client/leave": no payload fields, but the envelope carries a payload object
    // like every other message.
    root["payload"].to<JsonObject>();
}

void build_client_goodbye_message(SendspinGoodbyeReason reason, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/goodbye";
    root["payload"]["reason"] = to_cstr(reason);
}

namespace {

/// Maximum decimal digits in a uint64_t value.
constexpr int MAX_UINT64_DIGITS = 19;

/// Radix used for two-digit-at-a-time integer formatting.
constexpr uint64_t RADIX_100 = 100U;

/// Threshold for single vs. two-digit final write.
constexpr uint64_t RADIX_10 = 10U;

// Two-digit ASCII lookup. Index 2*N..2*N+1 holds the decimal digits of N for N in [0, 99].
// Lets us emit two characters per 64-bit division instead of one, halving the libgcc
// __udivdi3 calls, which are the expensive part on a 32-bit MCU.
constexpr char TWO_DIGIT_TABLE[201] = "00010203040506070809"
                                      "10111213141516171819"
                                      "20212223242526272829"
                                      "30313233343536373839"
                                      "40414243444546474849"
                                      "50515253545556575859"
                                      "60616263646566676869"
                                      "70717273747576777879"
                                      "80818283848586878889"
                                      "90919293949596979899";

// log10(v) + 1, computed without any division. Uses clz to get an approximate base-10 length
// from the base-2 length, then a single table comparison to round to the exact value.
inline int decimal_digits(uint64_t v) {
    if (v == 0U) {
        return 1;
    }
    // floor(log2(v)) for v != 0
    const int log2 = 63 - __builtin_clzll(v);
    // floor(log10(v)) ≈ floor(log2(v) * log10(2)). 1233 / 4096 ≈ 0.30108, accurate to within 1.
    const int approx = (log2 * 1233) >> 12;
    static constexpr uint64_t POW10[20] = {1ULL,
                                           10ULL,
                                           100ULL,
                                           1000ULL,
                                           10000ULL,
                                           100000ULL,
                                           1000000ULL,
                                           10000000ULL,
                                           100000000ULL,
                                           1000000000ULL,
                                           10000000000ULL,
                                           100000000000ULL,
                                           1000000000000ULL,
                                           10000000000000ULL,
                                           100000000000000ULL,
                                           1000000000000000ULL,
                                           10000000000000000ULL,
                                           100000000000000000ULL,
                                           1000000000000000000ULL,
                                           10000000000000000000ULL};
    return approx + 1 + static_cast<int>(v >= POW10[approx + 1]);
}

}  // namespace

size_t format_client_time_message(char* buf, size_t cap, int64_t client_transmitted) {
    // Hot path on the time-sync send side. ESP-IDF newlib's snprintf("%lld", ...) costs ~50us
    // for a single int64 because it instantiates a full printf state machine and does 64-bit
    // division through generic code. We bypass it entirely: memcpy the two constant chunks
    // around a hand-rolled int64-to-decimal conversion that uses clz for digit count and a
    // two-digit-at-a-time write to halve the 64-bit division count.
    static constexpr char PREFIX[] = R"({"type":"client/time","payload":{"client_transmitted":)";
    static constexpr size_t PREFIX_LEN = sizeof(PREFIX) - 1;
    static constexpr char SUFFIX[] = "}}";
    static constexpr size_t SUFFIX_LEN = sizeof(SUFFIX) - 1;

    // Worst case: prefix + '-' + MAX_UINT64_DIGITS digits + suffix.
    if (cap < PREFIX_LEN + 1 + MAX_UINT64_DIGITS + SUFFIX_LEN) {
        return 0;
    }

    char* p = buf;
    std::memcpy(p, PREFIX, PREFIX_LEN);
    p += PREFIX_LEN;

    uint64_t v = 0;
    if (client_transmitted < 0) {
        *p++ = '-';
        // Cast through uint64_t to handle INT64_MIN without UB
        v = static_cast<uint64_t>(-(client_transmitted + 1)) + 1U;
    } else {
        v = static_cast<uint64_t>(client_transmitted);
    }

    // Place the digit cursor at the end of the integer field and write backwards, two digits
    // per loop iteration. The clz-based digit count means we know exactly where to start.
    const int n = decimal_digits(v);
    char* end = p + n;
    char* w = end;
    while (v >= RADIX_100) {
        const uint64_t q = v / RADIX_100;
        const auto r = static_cast<size_t>(v - q * RADIX_100);
        w -= 2;
        std::memcpy(w, &TWO_DIGIT_TABLE[r * 2U], 2);
        v = q;
    }
    if (v >= RADIX_10) {
        w -= 2;
        std::memcpy(w, &TWO_DIGIT_TABLE[static_cast<size_t>(v) * 2U], 2);
    } else {
        w -= 1;
        *w = static_cast<char>('0' + v);
    }
    p = end;

    std::memcpy(p, SUFFIX, SUFFIX_LEN);
    p += SUFFIX_LEN;

    return static_cast<size_t>(p - buf);
}

void build_client_command_message(const ClientCommandControllerObject& cmd, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/command";
    JsonObject controller = root["payload"]["controller"].to<JsonObject>();
    controller["command"] = to_cstr(cmd.command);
    if (cmd.command == SendspinControllerCommand::VOLUME && cmd.volume.has_value()) {
        controller["volume"] = cmd.volume.value();
    }
    if (cmd.command == SendspinControllerCommand::MUTE && cmd.muted.has_value()) {
        controller["mute"] = cmd.muted.value();
    }
    if (cmd.command == SendspinControllerCommand::SEEK && cmd.position_ms.has_value()) {
        controller["position_ms"] = cmd.position_ms.value();
    }
    if (cmd.command == SendspinControllerCommand::SEEK_RELATIVE && cmd.offset_ms.has_value()) {
        controller["offset_ms"] = cmd.offset_ms.value();
    }
}

// ============================================================================
// Pairing-PSK protocol messages
// ============================================================================

void build_client_pair_finalize_message(const std::array<uint8_t, 32>& psk, JsonDocument& doc) {
    // The document holds the base64 long-term PSK, which admits a server permanently; the arena
    // wipes every block it frees, and the text send_json() serializes is encrypted over in place
    // or wiped (NoiseTransport::send_staged_json()).
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-finalize";
    b64url_encode_to(root["payload"]["long_term_psk"], psk);
}

void build_client_pair_finalize_wrapped_message(const std::array<uint8_t, 48>& wrapped_psk,
                                                JsonDocument& doc) {
    // Wiped like build_client_pair_finalize_message(); see the note there.
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-finalize";
    // Pairing-code flows only (pairing.md "Wrapping"); exactly one of long_term_psk/wrapped_psk
    // is present per message.
    b64url_encode_to(root["payload"]["wrapped_psk"], wrapped_psk);
}

void build_pair_abort_message(PairAbortReason reason, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "pair/abort";
    root["payload"]["reason"] = to_cstr(reason);
}

bool process_pair_abort_message(JsonObject root, PairAbortMessage* abort_msg) {
    if (!root["payload"]["reason"].is<const char*>()) {
        SS_LOGE(TAG, "Invalid pair/abort message: missing reason");
        return false;
    }

    if (abort_msg == nullptr) {
        return true;
    }

    const auto reason_str = root["payload"]["reason"].as<std::string_view>();
    auto reason = pair_abort_reason_from_string(reason_str);
    if (!reason.has_value()) {
        log_peer_text(reason_str, [](int size, const char* data) {
            SS_LOGW(TAG, "pair/abort: unrecognized reason '%.*s'", size, data);
        });
        return false;
    }

    abort_msg->reason = reason.value();
    return true;
}

// ============================================================================
// Pairing-code protocol functions
// ============================================================================

bool process_server_pair_init_message(JsonObject root, ServerPairInitPayload* payload) {
    // nonce_A (base64url, 43 chars -> 32 bytes) is present in the attempt's first round only, so
    // an absent field parses to an absent value; the state machine decides whether that is right
    // for the round it is in (pairing.md "Rounds").
    JsonVariantConst nonce_var = root["payload"]["nonce_A"];
    if (nonce_var.isUnbound() || nonce_var.isNull()) {
        if (payload != nullptr) {
            payload->nonce_a = std::nullopt;
        }
        return true;
    }
    if (!nonce_var.is<const char*>()) {
        SS_LOGE(TAG, "server/pair-init: nonce_A is not a string");
        return false;
    }
    std::array<uint8_t, 32> nonce_a{};
    if (!b64url_decode_exact(nonce_var.as<std::string_view>(), nonce_a)) {
        SS_LOGE(TAG, "server/pair-init: nonce_A is not 32 base64url-encoded bytes");
        return false;
    }
    if (payload != nullptr) {
        payload->nonce_a = nonce_a;
    }
    return true;
}

bool process_server_pair_auth_message(JsonObject root, ServerPairAuthPayload* payload) {
    if (!root["payload"]["pake_msg_1"].is<const char*>()) {
        SS_LOGE(TAG, "server/pair-auth: missing pake_msg_1");
        return false;
    }

    std::array<uint8_t, 32> pake_msg_1{};
    if (!b64url_decode_exact(root["payload"]["pake_msg_1"].as<std::string_view>(), pake_msg_1)) {
        SS_LOGE(TAG, "server/pair-auth: pake_msg_1 is not 32 bytes");
        return false;
    }
    if (payload != nullptr) {
        payload->pake_msg_1 = pake_msg_1;
    }
    return true;
}

bool process_server_pair_confirm_message(JsonObject root, ServerPairConfirmPayload* payload) {
    if (!root["payload"]["server_kc"].is<const char*>()) {
        SS_LOGE(TAG, "server/pair-confirm: missing server_kc");
        return false;
    }

    std::array<uint8_t, 64> server_kc{};
    if (!b64url_decode_exact(root["payload"]["server_kc"].as<std::string_view>(), server_kc)) {
        SS_LOGE(TAG, "server/pair-confirm: server_kc is not 64 bytes");
        return false;
    }
    if (payload != nullptr) {
        payload->server_kc = server_kc;
    }
    return true;
}

void build_client_pair_pending_message(uint32_t pairing_index, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-pending";
    root["payload"]["pairing_index"] = pairing_index;
}

void build_client_pair_init_message(const std::array<uint8_t, 32>& commit_b, uint32_t pairing_index,
                                    JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-init";
    b64url_encode_to(root["payload"]["commit_B"], commit_b);
    root["payload"]["pairing_index"] = pairing_index;
}

void build_client_pair_init_message(uint32_t pairing_index, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-init";
    // commit_B belongs to the dynamic pairing code flow only; pairing_index is required on
    // every client/pair-init (pairing.md "client/pair-init").
    root["payload"]["pairing_index"] = pairing_index;
}

void build_client_pair_retry_message(JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-retry";
    // Empty payload, emitted explicitly so the message carries the object every other pairing
    // message does (pairing.md "Client -> Server: client/pair-retry").
    root["payload"].to<JsonObject>();
}

void build_client_pair_auth_message(const std::array<uint8_t, 32>& pake_msg_2, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-auth";
    b64url_encode_to(root["payload"]["pake_msg_2"], pake_msg_2);
}

void build_client_pair_confirm_message(
    const std::array<uint8_t, 64>& client_kc,
    const std::array<uint8_t, WRAPPED_VALUE_SIZE>& wrapped_nonce_b, JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-confirm";
    b64url_encode_to(root["payload"]["client_kc"], client_kc);
    // The commitment opening crosses the wire sealed under the CPace output, never in the clear
    // (pairing.md "Wrapping"): an observer that cannot complete the PAKE cannot reconstruct the
    // pairing code from the handshake it watched.
    b64url_encode_to(root["payload"]["wrapped_nonce_B"], wrapped_nonce_b);
}

void build_client_pair_confirm_message(const std::array<uint8_t, 64>& client_kc,
                                       JsonDocument& doc) {
    JsonObject root = doc.to<JsonObject>();

    root["type"] = "client/pair-confirm";
    // The static flow sends no commit_B, so it has no opening to wrap.
    b64url_encode_to(root["payload"]["client_kc"], client_kc);
}

}  // namespace sendspin
