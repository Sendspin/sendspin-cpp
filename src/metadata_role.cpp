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

#include "audio_stream_info.h"
#include "inline_text.h"
#include "metadata_role_impl.h"
#include "platform/time.h"
#include "protocol_messages.h"
#include "sendspin/client.h"

#include <algorithm>
#include <cstring>
#include <utility>

static const char* const TAG = "sendspin.metadata";

namespace sendspin {

namespace {

/// @brief The text fields `config` keeps
EnumSet<MetadataField> kept_fields(const MetadataRoleConfig& config) {
    EnumSet<MetadataField> kept;
    const std::pair<bool, MetadataField> flags[] = {
        {config.title, MetadataField::TITLE},
        {config.artist, MetadataField::ARTIST},
        {config.album_artist, MetadataField::ALBUM_ARTIST},
        {config.album, MetadataField::ALBUM},
        {config.artwork_url, MetadataField::ARTWORK_URL},
    };
    for (const auto& [keep, field] : flags) {
        if (keep) {
            kept.insert(field);
        }
    }
    return kept;
}

}  // namespace

// ============================================================================
// Impl constructor / destructor
// ============================================================================

MetadataRole::Impl::Impl(MetadataRoleConfig config, SendspinClient* client)
    : config(config),
      layout(metadata_text_layout(kept_fields(config))),
      client(client),
      event_state(std::make_unique<EventState>()) {}

// ============================================================================
// MetadataRole forwarding (public API → Impl)
// ============================================================================

MetadataRole::MetadataRole(MetadataRoleConfig config, SendspinClient* client)
    : impl_(std::make_unique<Impl>(config, client)) {}

MetadataRole::~MetadataRole() = default;

void MetadataRole::set_listener(MetadataRoleListener* listener) {
    this->impl_->listener = listener;
}

uint32_t MetadataRole::get_track_duration_ms() const {
    return this->impl_->get_track_duration_ms();
}

uint32_t MetadataRole::get_track_progress_ms() const {
    return this->impl_->get_track_progress_ms();
}

// ============================================================================
// Impl method implementations
// ============================================================================

uint32_t MetadataRole::Impl::get_track_duration_ms() const {
    const MetadataStatePayload& payload = this->current.payload;
    if (!payload.progress.has_value()) {
        return 0;
    }
    return payload.progress.value().track_duration;
}

uint32_t MetadataRole::Impl::get_track_progress_ms() const {
    const MetadataStatePayload& payload = this->current.payload;
    if (!payload.progress.has_value()) {
        return 0;
    }

    const auto& progress = payload.progress.value();

    // If paused (playback_speed == 0), return the snapshot value directly
    if (progress.playback_speed == 0) {
        return progress.track_progress;
    }

    int64_t client_target = this->client->get_client_time(payload.timestamp);
    if (client_target == 0) {
        return progress.track_progress;
    }

    // calculated_progress = track_progress + (now - metadata_client_time) * playback_speed /
    // 1_000_000
    int64_t elapsed_us = platform_time_us() - client_target;
    int64_t calculated = static_cast<int64_t>(progress.track_progress) +
                         elapsed_us * static_cast<int64_t>(progress.playback_speed) /
                             static_cast<int64_t>(US_PER_SECOND);

    if (progress.track_duration != 0) {
        calculated = std::max(std::min(calculated, static_cast<int64_t>(progress.track_duration)),
                              static_cast<int64_t>(0));
    } else {
        calculated = std::max(calculated, static_cast<int64_t>(0));
    }

    return static_cast<uint32_t>(calculated);
}

void MetadataRole::Impl::attach_inbox(Inbox& inbox) const {
    this->event_state->slot.bind(inbox, INBOX_TOPIC_METADATA);
}

bool MetadataRole::Impl::start() {
    const size_t bytes = METADATA_TEXT_BLOCKS * static_cast<size_t>(this->layout.block_bytes);
    if (bytes == 0 || this->text_blocks) {
        return true;
    }
    if (!this->text_blocks.allocate(bytes, this->config.buffer_location)) {
        SS_LOGE(TAG, "Failed to allocate the %zu byte metadata text buffer", bytes);
        return false;
    }
    return true;
}

void MetadataRole::Impl::build_hello_fields(ClientHelloMessage& msg) {
    msg.supported_roles.push_back(SendspinRole::METADATA);
}

ParseOutcome MetadataRole::Impl::handle_server_state(JsonObject root) {
    const uint32_t generation = this->cleanup_generation.load(std::memory_order_acquire);
    // Parsed, and rejected (logged), with no lock held; only the copy runs under it.
    MetadataStateView parsed;
    const ParseOutcome outcome = process_server_state_metadata(root, this->layout.kept, &parsed);
    if (outcome == ParseOutcome::PARSED) {
        // messaging.md "server/state": each included metadata object is the role's full state,
        // never an overlay on the one before it, so it replaces the place's state whole.
        this->event_state->slot.arrive(
            [this, &parsed](MetadataStateBuffer& place) { this->fill_place(place, parsed); },
            generation);
    }
    return outcome;
}

void MetadataRole::Impl::fill_place(MetadataStateBuffer& place, const MetadataStateView& parsed) {
    place.payload = parsed.payload;
    char* block = reinterpret_cast<char*>(this->text_blocks.data()) +
                  static_cast<size_t>(place.block) * this->layout.block_bytes;
    for (size_t i = 0; i < METADATA_FIELD_COUNT; ++i) {
        const uint16_t size = parsed.payload.text_sizes[i].value_or(0);
        if (size > 0) {
            // At most the field's cap, the room the layout gives it
            char* const text = block + this->layout.offsets[i];
            std::memcpy(text, parsed.text[i], size);
            // roles/metadata/v1.md "server/state metadata object": every text field but
            // artwork_url is plain text
            if (static_cast<MetadataField>(i) != MetadataField::ARTWORK_URL) {
                replace_control_characters({text, size});
            }
        }
    }
}

bool MetadataRole::Impl::state_is_due(int64_t timestamp) const {
    // get_client_time returns 0 when there is no current connection. Without a connection we
    // cannot honor the server-clock deadline, so a state is due at once rather than starving the
    // listener.
    const int64_t client_ts = this->client->get_client_time(timestamp);
    return client_ts == 0 || client_ts <= platform_time_us();
}

std::optional<std::string_view> MetadataRole::Impl::text_of(const MetadataStateBuffer& state,
                                                            MetadataField field) const {
    const auto i = static_cast<size_t>(field);
    const std::optional<uint16_t> size = state.payload.text_sizes[i];
    if (!size.has_value()) {
        return std::nullopt;
    }
    const char* block = reinterpret_cast<const char*>(this->text_blocks.data()) +
                        static_cast<size_t>(state.block) * this->layout.block_bytes;
    return std::string_view(block + this->layout.offsets[i], *size);
}

TrackMetadata MetadataRole::Impl::track_metadata() const {
    const MetadataStatePayload& payload = this->current.payload;
    return {.timestamp = payload.timestamp,
            .title = this->text_of(this->current, MetadataField::TITLE),
            .artist = this->text_of(this->current, MetadataField::ARTIST),
            .album_artist = this->text_of(this->current, MetadataField::ALBUM_ARTIST),
            .album = this->text_of(this->current, MetadataField::ALBUM),
            .artwork_url = this->text_of(this->current, MetadataField::ARTWORK_URL),
            .year = payload.year,
            .track = payload.track,
            .progress = payload.progress};
}

void MetadataRole::Impl::apply_current_state() const {
    if (this->listener == nullptr) {
        return;
    }
    this->listener->on_track_metadata(this->track_metadata());
}

void MetadataRole::Impl::drain_events() {
    // A delivery trades blocks rather than copying text: the delivered place takes the current
    // state's block, which no state still to be delivered names, and the listener views the text
    // in the current block, with no lock held.
    drain_scheduled_state(
        *this, this->event_state->slot,
        [this](MetadataStateBuffer& place) { std::swap(place, this->current); },
        [this] { this->apply_current_state(); }, TAG, "metadata");
}

void MetadataRole::Impl::cleanup() {
    // Bumped first, so the drain discards a payload stamped before it (see RoleTeardown).
    this->cleanup_generation.fetch_add(1, std::memory_order_acq_rel);
    this->event_state->slot.reset();
}

void MetadataRole::Impl::complete_teardown() {
    this->current.payload = {};
    this->event_state->slot.forget_pending();
    if (this->listener) {
        this->listener->on_metadata_clear();
    }
}

}  // namespace sendspin
