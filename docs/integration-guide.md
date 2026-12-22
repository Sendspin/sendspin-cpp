# Integration Guide

This guide describes what you need to implement in order to integrate sendspin-cpp into your application. The library provides the Sendspin protocol, audio decoding, and time synchronization. You provide the audio output, network readiness, and optional persistence.

## Overview

Integration follows this pattern:

1. Create a `SendspinClient` with a configuration struct
2. Add roles (player, controller, metadata, artwork, visualizer, color, source) depending on what your application needs
3. Implement listener interfaces for the roles you added
4. Implement a network provider (required) and optionally a persistence provider
5. Wire listeners and providers to the client and roles
6. Start the server and run the main loop

The only role with a callback to implement is the player role (`on_audio_output()`). All other listener methods have default no-op implementations.

## Headers

Include `sendspin/client.h` for the client class, config types, and shared types. Role headers must be included explicitly for any roles you use:

```cpp
#include "sendspin/client.h"          // SendspinClient, providers, listeners
#include "sendspin/player_role.h"     // PlayerRole, PlayerRoleListener
#include "sendspin/controller_role.h" // ControllerRole, ControllerRoleListener
#include "sendspin/metadata_role.h"   // MetadataRole, MetadataRoleListener
#include "sendspin/artwork_role.h"    // ArtworkRole, ArtworkRoleListener
#include "sendspin/visualizer_role.h" // VisualizerRole, VisualizerRoleListener
#include "sendspin/color_role.h"      // ColorRole, ColorRoleListener
#include "sendspin/source_role.h"     // SourceRole, SourceRoleListener
```

Only include the role headers you need. `client.h` includes `sendspin/config.h` (all configuration structs, including `SendspinClientConfig`) and `sendspin/types.h` transitively.

## Step 1: Configure and Create the Client

```cpp
using namespace sendspin;

// Optional: set log level before creating the client (host builds only, no-op on ESP-IDF)
SendspinClient::set_log_level(LogLevel::INFO);

SendspinClientConfig config;
config.name = "Living Room Speaker";            // Friendly display name
config.product_name = "My Speaker";             // Device product name (optional)
config.manufacturer = "My Company";             // Manufacturer name (optional)
config.software_version = "1.0.0";              // Software version string (optional)

SendspinClient client(std::move(config));
```

`client_id` is not a configuration field. The library derives it automatically from the
static X25519 keypair (`base64url(public_key)`, 43 characters). The keypair is generated
on first boot and, when a `SendspinPersistenceProvider` is set, persisted so that the same
identity survives reboots. After `start()` the derived `client_id` is available
via `client.client_id()`.

The `client_id` uniquely identifies this device to Sendspin servers and must be stable
across reboots for pairing and server-preference to work correctly. Without a persistence
provider the keypair is regenerated on every boot (development use only).

Set `config.name_adjustable` to let servers rename the client (messaging.md "server/command"
"Name"). The client must keep a server's name across reboots, so `set_name` is offered only while
a persistence provider is set (see
[SendspinPersistenceProvider](#sendspinpersistenceprovider-optional)); without one the setting
changes nothing. The library persists the name a server sets under `persistence_keys::CLIENT_NAME`,
reports it in every `client/state`, sends it in `client/hello` from then on, and tells the
application through `SendspinClientListener::on_name_changed()`, after the attempt to persist it;
`client.name()` returns the current name. Publish the mDNS TXT `name` from `client.name()` after
`start()`, which may have loaded a stored name in place of `config.name`, and update it in
`on_name_changed()`. A `start()` whose persistence provider differs from the previous `start()`'s
reads the name stored there, or stores the current one in a provider that holds none; a `start()`
with the same provider as the previous one keeps the current name, also when its write was
rejected. Of the names servers set between two `loop()` calls only the last is written, and
`stop()` writes one still pending, as does destroying a running client, which reports it to no
listener.

`set_name` is offered only on a connection where the server has activated a role this client
supports, one of `config.application_roles` included, and a client that holds a pairing record
offers it only to paired servers (see [Paired Sessions](#paired-sessions)). Elsewhere
`client/state` still carries the `client` object with an empty command list. A `set_name` is
taken only from a connection whose latest `client/state` listed it and that is still offered it;
any other is ignored unread. What happens to a name that breaks the rules:

- A `set_name` in a message whose body is not UTF-8: the connection closes, as for any malformed
  message.
- An offered `set_name` over 64 bytes: the connection closes (messaging.md "Out-of-range values").
- An offered `set_name` holding a control character other than `\b`, `\f`, `\n`, `\r` and `\t`:
  ignored, since `client/state` could not carry it.
- A stored name that is not UTF-8 or holds such a character: loads as absent.

With a persistence provider set, `start()` fails when `client/hello` would not fit its 16384 bytes
with the longest name a server can set. Left off, `config.name` is the name and `CLIENT_NAME` is never read or written.

## Step 2: Add Roles

Add only the roles your application needs. All roles must be added before calling `start()`.

### Player Role (Audio Playback)

The player role handles audio decoding and synchronized playback. It requires a configuration struct that declares which audio formats your hardware supports.

```cpp
PlayerRoleConfig player_config;
player_config.audio_formats = {
    {SendspinCodecFormat::FLAC, 2, 44100, 16},
    {SendspinCodecFormat::FLAC, 2, 48000, 16},
#ifdef SENDSPIN_ENABLE_OPUS
    {SendspinCodecFormat::OPUS, 2, 48000, 16},
#endif
    {SendspinCodecFormat::PCM, 2, 44100, 16},
    {SendspinCodecFormat::PCM, 2, 48000, 16},
};
player_config.audio_buffer_capacity = 1000000;   // Encoded audio held, in bytes (default: 1000000)
player_config.fixed_delay_us = 0;                // Fixed delay offset in microseconds
player_config.initial_output_delay_ms = 0;       // Initial user-adjustable delay
player_config.extra_startup_silence_ms = 50;     // Extra startup silence for decode headroom (default: 50)
// player_config.required_lead_time_ms = 150;   // Startup lead requested from the server;
                                                 // unset derives it from the pipeline
player_config.min_buffer_ms = 500;               // Ongoing buffer requested from the server (default: 500)

auto& player = client.add_player(std::move(player_config));
```

Each `AudioSupportedFormatObject` declares a codec/channels/sample_rate/bit_depth combination. The server selects from these when establishing an audio stream. The list must include at least one `FLAC` or `PCM` entry, since those are the codecs every server supports; `client.start()` fails and logs if it does not. `OPUS` is optional and needs a build with the Opus decoder (`SENDSPIN_ENABLE_OPUS`, on by default); `client.start()` also fails on an `OPUS` entry without it.

The format of the decoded audio comes with each write to the listener (see [PlayerRoleListener](#playerrolelistener-required-if-using-player-role)).

### Controller Role (Playback Commands)

Lets your application send transport commands (play, pause, next, etc.) and receive the server's controller state (volume, mute, repeat, shuffle, supported commands).

```cpp
auto& controller = client.add_controller();
```

### Metadata Role (Track Information)

Receives track metadata (title, artist, album, progress, etc.) from the server. Takes an optional configuration struct with a flag per text field, all kept by default; a field turned off reaches the listener without a value and costs no storage.

```cpp
auto& metadata = client.add_metadata();  // Every text field
// Or only what the display shows:
// auto& metadata = client.add_metadata({.album_artist = false, .album = false, .artwork_url = false});
```

### Artwork Role (Album Art)

Receives album artwork images from the server. Requires a configuration struct declaring preferred image formats per slot.

```cpp
ArtworkRoleConfig artwork_config;
artwork_config.preferred_formats = {
    {SendspinImageSource::ALBUM, SendspinImageFormat::JPEG, 300, 300},
};

auto& artwork = client.add_artwork(std::move(artwork_config));
```

The slot/channel number for each entry is its position (index) in `preferred_formats`; the first entry is slot 0, the second slot 1, and so on. Up to `ARTWORK_MAX_SLOTS` (4) entries are supported. The client reports these channels to the server in its `client/state` artwork object, which is sent once the server activates the role.

Each image arrives as several binary messages that the role reassembles, so `on_image_decode()` fires once per complete image, never per message. `ImageSlotPreference::max_image_bytes` is the channel's memory budget: the role refuses an image the server announces as larger than that (the channel keeps what it was showing and the refusal is logged). While the client runs, the role holds one buffer of that size per configured channel, allocated by `start()` and released by `stop()`, which each image is copied into as its messages arrive; the messages themselves arrive in the client's shared inbound ring (placed by `SendspinClientConfig::inbound_ring_location`), which reserves room for one image of that size per channel in flight and returns each message as soon as it is copied. On a channel with `require_frame_done`, an image that completes while the channel's last delivery is un-acked waits in that buffer until `frame_done()` reopens the gate; a newer image replaces it there. The default, 128 KiB, suits the channel sizes a display client of this class asks for; raise it for a channel whose images are genuinely larger.

### Visualizer Role (Audio Visualization)

Receives real-time beat, loudness, dominant-frequency, onset, and spectrum data synchronized to playback.

```cpp
VisualizerSupportObject vis_support;
vis_support.buffer_capacity = 32768;  // Inbound ring bytes held; ~1/7 is advertised as wire data

VisualizerStreamConfig vis_stream;
vis_stream.types = {
    VisualizerDataType::BEAT,
    VisualizerDataType::LOUDNESS,
    VisualizerDataType::F_PEAK,
    VisualizerDataType::SPECTRUM,
    VisualizerDataType::PEAK,
};
vis_stream.rate_max = 30;  // Set to the display refresh rate
vis_stream.spectrum = VisualizerSpectrumConfig{
    .n_disp_bins = 32,
    .scale = VisualizerSpectrumScale::MEL,
    .f_min = 40,
    .f_max = 16000,
};

auto& visualizer = client.add_visualizer({.support = vis_support, .stream = vis_stream});
```

`support` is the capacity the client advertises once in `client/hello`; `stream` is the
configuration it reports in `client/state`, from which the server derives the stream it
sends. Both are set at construction time, so the stream configuration is reported as
configured and does not change while the client runs.

### Color Role (Audio-Derived Color Palette)

Receives an RGB color palette derived by the server from the currently playing audio (e.g., extracted from album artwork). Useful for LED matrices, status lights, or themed displays. Server-to-client only; no configuration.

```cpp
auto& color = client.add_color();
```

### Source Role (Audio Capture)

Streams audio captured on the device (a line input or a microphone) to the server. The server decides when: its `start` command opens the stream and its `stop` closes it (roles/source/v1.md "Source command semantics"). The `SourceRoleConfig` passed to `add_source()` is the format of every stream the role opens:

```cpp
SourceRoleConfig source_config;
source_config.sample_rate = 48000;
source_config.channels = 2;
source_config.bit_depth = 16;
source_config.codec = SendspinCodecFormat::PCM;  // or FLAC, or OPUS with SENDSPIN_ENABLE_OPUS
auto& source = client.add_source(source_config);
```

An invalid config (see [SourceRoleConfig](#sourceroleconfig)) leaves the role inert; a valid config whose buffers cannot be allocated fails `client.start()` instead. A `FLAC` or `OPUS` role streams its codec only to a server whose `server/hello` lists it. Otherwise an `OPUS` role streams the same capture as FLAC, which still compresses, or as PCM to a server that lists neither (such as one whose `server/hello` has no source support object), and a `FLAC` role streams it as PCM.

Every server accepts FLAC and PCM at 16 or 24 bit, 1 or 2 channels, and 16000, 44100, or 48000 Hz (roles/source/v1.md "server/hello source@v1 support object"); `add_source()` logs a warning for a config outside that set. A server that refuses an announced format stops the stream with `unsupported_format`, and the role's later starts on that connection announce a format within the set (FLAC in place of Opus) or, when the capture format is outside it, are declined with `client-stream/end`.

Feed the capture to `write_audio()` from one capture thread, with the capture time of each buffer's first sample on the client's clock (`SendspinClient::now_us()`), or 0 to have the write stamped as ending now. Interleave the channels in FLAC order for every codec (roles/source/v1.md "client-stream/start source object"): left, right for stereo; front left, front right, front center, LFE, back left, back right for 5.1.

```cpp
source.write_audio(pcm_bytes, len, capture_time_us);
```

It never waits or allocates. It refuses audio while the stream is closed, a write that is not a whole number of frames, a write longer than the capture buffer takes at once (see `capture_buffer_ms` in [SourceRoleConfig](#sourceroleconfig)), and a write that finds the capture buffer full; after a stall the stream resumes from live capture rather than sending the stale backlog. Start capturing in `on_streaming_started()` and stop in `on_streaming_stopped()` (see [SourceRoleListener](#sourcerolelistener)); the client holds high-performance networking (`on_request_high_performance()`) between the two, as it does during playback. Stop calling `write_audio()` before destroying the client.

The role reports the capture input's signal state in every `client/state`, as roles/source/v1.md requires. It is `ABSENT` until set, so a source that detects nothing never hints a start; set it from the main loop thread:

```cpp
source.set_signal(SourceSignal::PRESENT);  // or ABSENT
```

Detecting the signal is up to the application (a jack-detect pin, a link state, or a level meter on the input); call `set_signal()` on each change. The server decides what to do with it (roles/source/v1.md "Default streaming behavior").

The input can carry a name of its own, apart from the client's ("Record player" on a speaker called "Living Room", roles/source/v1.md "Input name"). Set `SourceRoleConfig::name_adjustable` to let servers name it with `set_name`, offered only while a persistence provider is set, since the source must keep the name across reboots: the library then persists the name under `persistence_keys::SOURCE_NAME`, reads it at each `start()` whose persistence provider differs from the previous `start()`'s, reports it in `client/state` and tells the application through `SourceRoleListener::on_input_name_changed()`, after the attempt to persist it. An input the device names itself, such as an optical input, reports its name through `update_name()` from the main loop; a name set while the client is stopped is written nowhere then and wins over the stored one: the next `start()` stores it through the provider set at that point. `name()` returns the current one, empty while it has none:

```cpp
source.update_name("Optical");  // an empty name removes it; false when the name is refused
```

A client that holds a pairing record lets only paired servers name the input (see [Paired Sessions](#paired-sessions)). A `set_name` never starts or stops the input stream.

`examples/source_client/` is a working reference: it captures the default PortAudio input device and feeds `write_audio()` from the capture callback with each buffer's capture time on the client's clock. With `-s` it also reports the signal from the input's level.

### Application-Specific Roles

An application can advertise roles of its own, outside the specification (README.md "Application-Specific Roles"), through `SendspinClientConfig::application_roles`. Each is listed in `client/hello` `supported_roles` after the library's roles, and its support object, if any, is sent as `"<role>_support"`:

```cpp
config.application_roles.push_back({"_acme_display@v1", std::string(R"({"port":8930})")});
config.application_roles.push_back({"_acme_lights@v1", std::nullopt});  // no support object
```

A role name is a leading `_`, a name, `@` and a version, in visible ASCII other than `"` and `\`, and at most 64 bytes (README.md "Role versioning"); include a vendor prefix to avoid collisions. `support_json` is serialized JSON and must be exactly one object, nested at most 8 levels deep (the object itself is level 1) so the hello stays within the 10 levels messaging.md "client/hello" allows; `start()` parses it and sends the parser's own serialization, so lenient input such as an unquoted key goes out as standard JSON. A string that is not UTF-8, or holds a control character the serializer would write back unescaped (a raw one, or an escape such as `\u0001`), is refused. An escaped surrogate outside a valid pair is dropped or replaced by another character, and a number beyond `double` range goes out as `null`, so keep to plain values. The whole `client/hello`, support objects included, must also fit the 16384 bytes messaging.md "client/hello" allows; `start()` builds one to check, counting a MAC address the platform may detect only later and, with `name_adjustable` and a persistence provider, the longest name a server can set. `client.start()` logs an error and returns false on a malformed name, a name listed twice, a support object that does not meet those rules, or a hello over that size. The library only announces these roles: the server may list one in `active_roles`, and what that means, and any messages it carries, is up to the application.

The library does not report which application roles the server activates: it reads `active_roles` into the set of its own roles, whether the list has any entry and whether it names one of `config.application_roles`, which only decides whether the client offers `set_name` there, so an application that needs to know which roles are active learns it through its own channel. An activated application role still makes `active_roles` non-empty, so on a connection that is not playback-capable (messaging.md "server/activate", "Playback-capable connections") the client closes with `unauthorized`, or with `pairing_required` when enabling unpaired access would have admitted it, just as it does for one of its own roles.

## Step 3: Implement Listener Interfaces

A role you add is configured and ready, but only the server decides which roles a session actually
uses, and it may change that set at any time. When an activation removes a role, the library tears
that role down on the spot: a stream role stops its output, drops its buffers, and reports the end
(`on_stream_end()`, `on_visualizer_stream_end()`, `on_image_clear()` for every slot; the source
closes its open input stream with `client-stream/end` and reports `on_streaming_stopped()`), and a
state role drops its state and reports the clear (`on_metadata_clear()`, `on_color_clear()`,
`on_controller_state_clear()`). The connection stays up and the other roles keep running. A clear
callback is therefore not proof that the server is gone; treat it as "this role has nothing to
show" and make it idempotent. Until the server adds the role back, anything it still sends for
that role is ignored rather than acted on, so a removed role stays quiet; when it is added back,
the role resumes normally.

The player, visualizer and source streams also need the server to declare the `playback`
activity, which it declares while the group plays or it wants the source to stream, and may drop
while keeping the roles active. Without it the player and visualizer start no stream and discard
incoming audio and visualization data, and the source ignores a start. Player commands,
`stream/end` and `stream/clear` still apply. An activation that drops
`playback` ends their streams as a role removal does (`on_stream_end()`,
`on_visualizer_stream_end()`, `on_streaming_stopped()`), firing nothing for a stream the server had
already ended; the artwork, metadata, controller and color roles carry on.

### Text from the server is untrusted

Every string the library hands you from a server is that server's own text: `TrackMetadata`'s text
fields (`artwork_url` among them), `GroupState::group_name`, `ServerInformation::name`, a name a
server set (`SendspinClient::name()`, `on_name_changed()`), the name and channels of a multichannel
group a server set (`MultichannelGroup`), an input name a server set (`SourceRole::name()`,
`on_input_name_changed()`) and, with the message trace, each traced message's `plaintext`. With
unpaired access on, any server on the network can send it. The library bounds each field and checks
that it is UTF-8, but does not filter its characters, so it may hold control characters (ESC, CR,
LF, the C1 controls such as U+009B) and embedded NULs. Before you use one:

- Escape it before writing it to a terminal or a log. Written as it is, an ESC or a C1 CSI starts
  an escape sequence that can recolor or rewrite earlier output, set the window title, write the
  clipboard or plant a link, and a CR or LF forges a log line of its own. Replace every C0 control,
  DEL and C1 control with a visible form such as `\x1b`, as `escape_for_terminal()` in
  `examples/common/terminal_text.h` does. Escape for whatever else shows it too: HTML-escape it for
  a web page, and drop or replace what a display cannot draw.
- Treat each view as length-delimited bytes, not a C string. An embedded NUL cuts a `c_str()`
  short, and a `%s` or `%.*s` stops at it whatever its precision: escape the whole view first
  (the NUL becomes `\x00`), then print the escaped text with `%.*s` and its size.
- Check `artwork_url` before fetching it: accept only the schemes you fetch (`http`, `https`) and
  only a host you expect, such as the server's own address. Otherwise a server can point the device
  at any host it can reach, a router's or another device's admin page among them. Turn redirects
  off, or check every redirect target the same way.

`ServerInformation::server_id`, `GroupState::group_id` and the `server_id` the pairing callbacks
pass are not free text: the library takes each only as 43 base64url characters.

The library's own log lines print a server's text bounded and escaped: a C0 control, DEL or a byte
outside well-formed UTF-8 as `\xHH`, a C1 control as `\u00HH`. Other UTF-8 characters are kept,
so this protects a terminal that decodes UTF-8; one that reads raw 8-bit controls takes the second
byte of `ě` (`C4 9B`) as CSI.

The URL you pass to `connect_to()` is yours, not a server's: the library logs it and sends its
path in the WebSocket upgrade request as given. When you build it from discovery (an mDNS host
name or a TXT `path`), check each part first: a path should start with `/` and hold only visible
ASCII (0x21-0x7E, no space).

The message trace's `plaintext` is traced before any check, so it is not necessarily UTF-8: escape
it as above before printing it.

### PlayerRoleListener (Required if Using Player Role)

Override `on_audio_output()`. It is pure virtual, like
`SendspinNetworkProvider::is_network_ready()`, the library's other required method.

```cpp
struct MyPlayerListener : PlayerRoleListener {
    // REQUIRED: Write decoded PCM audio to your audio output, in the format it comes with.
    // Called from a background thread. May block up to timeout_ms.
    // Must return the number of bytes actually written.
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& format,
                           uint32_t timeout_ms) override {
        if (format != output_format) {
            my_audio_output.configure(format.sample_rate, format.channels, format.bits_per_sample);
            output_format = format;
        }
        return my_audio_output.write(pcm.data(), pcm.size(), timeout_ms);
    }

    // Optional: Called when a new audio stream starts.
    void on_stream_start() override {
        my_audio_output.prepare();
    }

    // Optional: Called when the audio stream ends.
    void on_stream_end() override {
        my_audio_output.clear();
    }

    // Optional: Called when the server changes the volume.
    void on_volume_changed(uint8_t volume) override {
        my_audio_output.set_volume(volume);
    }

    // Optional: Called when the server changes the mute state.
    void on_mute_changed(bool muted) override {
        my_audio_output.set_muted(muted);
    }

    // Optional: Called when the server changes the output delay.
    void on_output_delay_changed(uint16_t delay_ms) override { }

    // Optional: Called when a server set the multichannel group, or removed it (nullopt), with
    // PlayerRoleConfig::multichannel_group_adjustable on. The player keeps playing the stream the
    // server sends; it never selects or remaps channels itself.
    void on_multichannel_group_changed(std::optional<MultichannelGroup> group) override { }

    AudioFormat output_format;  // Sync task thread only
};
```

Each write carries the format of exactly its bytes: interleaved, little-endian, signed PCM of `format.channels` channels at `format.sample_rate`, `format.bits_per_sample / 8` bytes per sample (24-bit packed in 3 bytes). `bits_per_sample` is the container depth, 8, 16, 24 or 32: a stream of another depth, such as a 20-bit FLAC stream, is reported at the next multiple of 8, its samples in the top bits. A `stream/start` that changes the format of the running stream applies from the first audio received after it, so the writes of the audio buffered before it keep the old format. Play those out before reopening the output in the new format: every frame a write accepted counts as queued until it is reported played, so report a frame your output discards instead of playing as played when it discards it. Configure the output from the writes rather than from `on_stream_start()`, which the main loop can fire for such an update while the old audio is still being written. For display, `PlayerRole::stream_info()` reports on the main loop what the latest `stream/start` announced, its codec included, or `nullopt` while no stream is active.

A write is always a whole number of frames (`channels * bits_per_sample / 8` bytes), and so must be what the callback returns: the sync task counts played frames from it, and the next write offers the rest of the same bytes.

### Audio Playback Feedback

Your audio output must report back when audio frames have been played. This feedback drives the library's synchronization. Call `notify_audio_played()` from your audio output callback:

```cpp
// In your audio output's playback callback (e.g., PortAudio callback):
player.notify_audio_played(frames_played, current_timestamp_us);
```

- `frames_played`: Number of audio frames (not bytes) just played
- `timestamp`: Client timestamp in microseconds when the audio will finish playing (e.g., from `SendspinClient::now_us()`)

This method is thread-safe and is expected to be called from an audio callback thread.

### MetadataRoleListener

```cpp
struct MyMetadataListener : MetadataRoleListener {
    void on_track_metadata(const TrackMetadata& md) override {
        // Overwrite display state on every call so server clears (nullopt) propagate.
        display_title(md.title.value_or(""));
        display_artist(md.artist.value_or(""));
        display_album(md.album.value_or(""));
        if (md.progress) {
            update_progress_bar(md.progress->track_progress, md.progress->track_duration);
        } else {
            clear_progress_bar();
        }
    }
};
```

The `TrackMetadata` contains these fields (all optional except `timestamp`):

| Field | Type | Description |
|---|---|---|
| `timestamp` | `int64_t` | Server clock µs at which this metadata becomes valid; delivery is held until the synced client clock reaches it |
| `title` | `std::optional<std::string_view>` | Track title, at most 255 bytes |
| `artist` | `std::optional<std::string_view>` | Track artist, at most 255 bytes |
| `album_artist` | `std::optional<std::string_view>` | Album artist, at most 255 bytes |
| `album` | `std::optional<std::string_view>` | Album name, at most 255 bytes |
| `artwork_url` | `std::optional<std::string_view>` | Artwork URL, at most 2048 bytes |
| `year` | `std::optional<uint16_t>` | Release year |
| `track` | `std::optional<uint16_t>` | Track number |
| `progress` | `std::optional<MetadataProgressObject>` | Playback progress (see below) |

`MetadataProgressObject` contains `track_progress` (ms), `track_duration` (ms), and `playback_speed`.

The text views are valid for the duration of the callback: copy a field the listener needs after it returns. The text fields are bounded in UTF-8 bytes as roles/metadata/v1.md "server/state metadata object" caps them. A server that sends a longer one, or any other value outside its range, has the connection closed (messaging.md "Out-of-range values"). A text field turned off in `MetadataRoleConfig` is always `nullopt`.

Every `on_track_metadata()` call carries the full state of the track being described, not a set of changes: a field the server left out of that update is `nullopt`, whatever an earlier update reported for it, and a state without `progress` means there is no position to show. Listeners that mirror metadata into display state should therefore overwrite every displayed value on each call (using e.g. `value_or("")`) rather than merging into what they already show.

You can also poll track progress at any time:

```cpp
uint32_t progress_ms = metadata.get_track_progress_ms();  // Interpolated
uint32_t duration_ms = metadata.get_track_duration_ms();   // 0 = unknown/live
```

### ControllerRoleListener

```cpp
struct MyControllerListener : ControllerRoleListener {
    void on_controller_state(const ServerStateControllerObject& state) override {
        // Update UI with server-side volume, mute, repeat, and shuffle state
        update_volume_slider(state.volume);
        update_mute_button(state.muted);
        update_repeat_icon(state.repeat);
        update_shuffle_icon(state.shuffle);
        // Enable/disable buttons based on supported commands
        enable_buttons(state.supported_commands);
    }
};
```

### ArtworkRoleListener

The artwork role uses a dedicated decode thread for the CPU-bound decode step and the main loop for scheduled display. `on_image_decode()` fires on the decode thread immediately when encoded image data arrives; once decode returns, the server display timestamp is handed off to the main loop, which fires `on_image_display()` once the timestamp is reached. If a newer frame for the same slot finishes decoding before its predecessor's display fires, only the newer one is delivered. Lifecycle callbacks also fire on the main loop thread.

`on_image_display()` reports `lateness_ms`: how far past the (offset-shifted) deadline it fired. Displays are best-effort, so an image that arrives or decodes after its deadline fires as soon as it is ready. Treat a small value as on time; a huge value is the cue to snap instantly. `lateness_ms` is `0` only when there is no connection (no deadline exists), so a connected on-time display always reports a small nonzero value.

```cpp
struct MyArtworkListener : ArtworkRoleListener {
    // THREAD SAFETY: Called from the dedicated decode thread.
    // Decode the encoded image synchronously (e.g., JPEG to bitmap).
    // The data pointer is valid for the duration of this call.
    void on_image_decode(uint8_t slot, const uint8_t* data, size_t length,
                         SendspinImageFormat format) override {
        decoded_images[slot] = decode_image(data, length, format);
    }

    // Called from the main loop thread once the server display timestamp is reached.
    // lateness_ms reports how late the display fired (0 = no connection).
    void on_image_display(uint8_t slot, uint32_t lateness_ms) override {
        display.show_image(slot, decoded_images[slot]);
    }

    // Called from the main loop thread when artwork should be cleared, either for this slot
    // alone or for every slot at the end of a stream.
    void on_image_clear(uint8_t slot) override {
        display.clear_slot(slot);
    }
};
```

**Knowing when there is no artwork.** Artwork stays valid until the server replaces or clears it, and the artwork role is independent of the metadata role, so a track change alone sends nothing: the next track of the same album keeps showing the image already delivered. When an item genuinely has no artwork, the server clears that channel and `on_image_clear()` fires for that slot alone, scheduled to its server timestamp like a display (`display_offset_ms` included) so it lands on the item boundary. `on_image_clear()` also fires for every configured slot on stream end, disconnect, and a `server/activate` that takes the artwork role out of the session's active roles.

| What happened | What the listener sees |
| --- | --- |
| Artwork unchanged (e.g. next track of the same album) | nothing; the current image stays valid |
| Item has no artwork | `on_image_clear(slot)` for that slot |
| Stream ended, connection lost, or the role deactivated | `on_image_clear(slot)` for every configured slot |

**Cross-fades with back-pressure (opt-in).** By default the role decodes and displays every frame as it arrives. A slot can instead opt into a back-pressure gate by setting `ImageSlotPreference::require_frame_done`. With the gate on, the role keeps at most one un-acked *delivery* (a frame or a clear) in flight for that slot. Call `ArtworkRole::frame_done(slot)` from the main loop exactly once for every `on_image_display()` and `on_image_clear()` that slot receives, e.g. once a cross-fade animation finishes. An extra call is a harmless no-op, but a missed one wedges the slot: there is no timeout, the acknowledgment is the contract.

Payloads and a stream end reach the gate differently:

- A **frame or per-channel clear** arriving while a delivery is un-acked is buffered latest-wins and delivered only after `frame_done(slot)`, and then owes its own `frame_done()`. It waits behind the outstanding delivery rather than replacing it, so a consumer presenting a delivery is never interrupted. The exception is a delivery that has not reached `on_image_display()` yet: the server announcing a newer image for the slot replaces it outright, its display never fires, and the gate reopens for the buffered payload.
- A **stream end** is a lifecycle event, not a payload, so it is never buffered: it fires `on_image_clear()` immediately for every configured slot, discards anything buffered, and replaces whatever delivery was outstanding. Exactly one `frame_done()` is owed afterward whatever was in flight.

Pair the gate with `ImageSlotPreference::display_offset_ms` to start a fade before the track boundary (positive fires the display early, mirroring `PlayerRoleConfig::fixed_delay_us`), and use `lateness_ms` to shorten the fade so it still ends on schedule:

```cpp
// Slot 0 has require_frame_done set, so on_image_display() starts a cross-fade and the gate
// stays held until on_fade_complete() acks it.
void on_image_display(uint8_t slot, uint32_t lateness_ms) override {
    display.start_fade(slot, decoded_images[slot], FADE_MS - std::min(lateness_ms, FADE_MS));
}
void on_image_clear(uint8_t slot) override {
    display.clear_slot(slot);
    artwork_role->frame_done(slot);  // a clear is a delivery; ack it
}
void on_fade_complete(uint8_t slot) {
    artwork_role->frame_done(slot);  // release the gate so the next frame can decode
}
```

Call `frame_done()` from the main loop thread. It is a safe no-op when the slot has nothing un-acked (including slots where `require_frame_done` is false), so calling it from inside `on_image_display()`/`on_image_clear()` for an instant, non-animated swap is fine.

### VisualizerRoleListener

```cpp
struct MyVisualizerListener : VisualizerRoleListener {
    // THREAD SAFETY: Data callbacks fire on a dedicated drain thread at each
    // frame's display timestamp, less VisualizerRoleConfig::display_offset_ms.
    // A frame more than 20 ms past its delivery time is dropped, so copy
    // data quickly and defer heavy processing.
    void on_loudness(int64_t client_timestamp, uint16_t loudness) override {
        update_vu_meter(loudness);
    }

    void on_f_peak(int64_t client_timestamp, uint16_t frequency_hz, uint16_t amplitude) override {
        update_peak_display(frequency_hz, amplitude);
    }

    // One bin per requested n_disp_bins, valid for the callback; config is the requested
    // spectrum configuration, which the stream serves.
    void on_spectrum_bins(int64_t client_timestamp, std::span<const uint16_t> bins,
                          const VisualizerSpectrumConfig& config) override {
        update_spectrum_bars(bins);
    }

    // Musical beat events; downbeat marks a bar start when the server tracks downbeats.
    void on_beat(int64_t client_timestamp, bool downbeat) override {
        trigger_beat_animation(downbeat);
    }

    // Energy onset (transient) events, independent of musical timing.
    void on_peak(int64_t client_timestamp, uint8_t strength) override {
        trigger_flash(strength);
    }

    // Called from the main loop thread.
    void on_visualizer_stream_started(const VisualizerStream& stream) override {
        show_meters(stream.loudness, stream.spectrum);
    }
    void on_visualizer_stream_end() override { reset_display(); }
    void on_visualizer_stream_clear() override { reset_display(); }
};
```

The data callbacks run on the visualizer's drain thread and the stream callbacks on the main loop, and the library orders the two:

- `on_visualizer_stream_started()` reports a visualizer `stream/start`, one that starts a stream and one that updates the running stream alike, and every frame received after it is delivered after it. A start whose notice a later start overwrote before it fired is folded into that later one: it fires nothing, so the latest notice before a frame describes the configuration the frame arrived with or a newer one. A frame received before an update keeps the configuration it arrived with (roles/visualizer/v1.md "Server -> Client: stream/start visualizer object") and may still be delivered after the update's notice.
- No data callback of a stream runs after its `on_visualizer_stream_end()`, whether a `stream/end` or a teardown (the role taken out of the active roles, the connection lost, `stop()`) ends it: the main loop holds the end until a data callback in progress has returned. Every new stream's `on_visualizer_stream_started()` follows the end of the one before it, so a display resets in `on_visualizer_stream_end()`.
- `on_visualizer_stream_clear()` comes after every frame delivered from before the clear and before every frame received after it. A `stream/clear` with `from_timestamp` fires no callback: the frames from its cut on are discarded, but for one whose delivery is already under way, and the stream continues with the frames before it.

A frame waits for its notice no longer than its lag bound: one still waiting 20 ms past its delivery time is dropped like any late frame, so a main loop that lags behind a stream's frames loses those that follow a stream event. The end and the clear wait for a data callback in progress, so a callback that blocks delays them. A stream event the library drops for want of room, logged as an error, never fires, and the frames waiting for it are delivered unordered against it.

`VisualizerStream` reports the stream as admitted: the data types the client will receive (those it requested), whether beat frames mark downbeats (only with `beat`), and `rate_max`. The frames carry the rest. A spectrum frame carries the requested `n_disp_bins` bins, under the requested `scale`, `f_min` and `f_max`, all four of which `config` repeats; a stream that serves any other spectrum configuration delivers no spectrum frames. `downbeat` is false unless the stream tracks downbeats.

### ColorRoleListener

```cpp
struct MyColorListener : ColorRoleListener {
    void on_color(const ServerColorStateObject& c) override {
        if (c.background_dark) set_dark_bg(*c.background_dark);
        if (c.background_light) set_light_bg(*c.background_light);
        if (c.primary) set_primary((*c.primary)[0], (*c.primary)[1], (*c.primary)[2]);
        // accent, on_dark, on_light...
    }

    // Called when the cached colors are dropped: the connection was lost, or a
    // server/activate took the color role out of the session's active roles.
    // Reset any displayed colors to a neutral or default state.
    void on_color_clear() override {
        reset_to_defaults();
    }
};
```

The `ServerColorStateObject` contains a `timestamp` and six optional `RgbColor` fields (`std::array<uint8_t, 3>`, ordered `[R, G, B]`):

| Field | Description |
|---|---|
| `timestamp` | Server clock µs at which this color update becomes valid; delivery is held until the synced client clock reaches it, or fires immediately if there is no active connection |
| `background_dark` | Background suitable for dark mode; safe contrast with white text and `on_dark` |
| `background_light` | Background suitable for light mode; safe contrast with black text and `on_light` |
| `primary` | Dominant color, not adjusted for contrast |
| `accent` | Secondary or complementary color, not adjusted for contrast |
| `on_dark` | Light foreground for use on dark backgrounds |
| `on_light` | Dark foreground for use on light backgrounds |

Every `on_color()` call carries the full palette: a color the server left out of that update is `nullopt`, whatever an earlier update reported for it, so listeners render from the palette they are handed rather than merging it into the one they already hold.

### SourceRoleListener

Every callback is optional and fires on the main loop thread; the streaming ones come in pairs:

```cpp
struct MySourceListener : SourceRoleListener {
    void on_streaming_started() override {
        // client-stream/start was sent; write_audio() accepts audio from here on
        capture.start();
    }
    void on_streaming_stopped() override {
        // A server stop, the role's removal, the server dropping playback, the client becoming
        // unavailable, the connection ending, or the client stopping; write_audio() refuses
        // audio again
        capture.stop();
    }
    void on_input_name_changed(std::string_view name) override {
        // A server named the input (SourceRoleConfig::name_adjustable), or removed its name
        // (empty). Its write has been attempted and can have failed, and the client/state update
        // reporting it is queued, not yet sent.
        show_input_name(name);
    }
};
```

## Step 4: Implement Providers

### SendspinNetworkProvider (Required)

The library needs to know when the network is available. This is the only required provider.

```cpp
struct MyNetworkProvider : SendspinNetworkProvider {
    bool is_network_ready() override {
        return wifi_is_connected();  // Your platform's network check
    }
};
```

On host platforms where the network is always available, return `true`:

```cpp
struct HostNetworkProvider : SendspinNetworkProvider {
    bool is_network_ready() override { return true; }
};
```

`is_network_ready()` is called on the main loop only, like the persistence provider: once from
`start()`, then from every `loop()` while the client runs. A server the network kept down at
`start()` starts listening on the protocol task right after the `loop()` that finds the network
ready. Keep it cheap and non-blocking (a read of a flag the platform keeps current), and do not
call back into the client from it.

### SendspinPersistenceProvider (Optional)

Allows the library to persist state across reboots. Required for stable identity and
pairing. On host platforms `examples/common/file_persistence_provider.h` provides
`FilePersistenceProvider`, which persists to a single JSON file (one document mapping each
key below to `base64url(bytes)`) -- use it directly or as a reference implementation.

The interface is a plain byte-blob store: a read, a write, and a commit, independent of what is
being stored:

```cpp
class SendspinPersistenceProvider {
public:
    virtual std::optional<size_t> read_blob(std::string_view key, std::span<uint8_t> out);
    virtual bool write_blob(std::string_view key, std::span<const uint8_t> data);
    virtual bool commit();
};
```

The library owns all serialization. It calls these three methods with one of the fixed keys
below; a provider never needs to parse or interpret the bytes, only store and return them
byte-for-byte.

Every method is invoked on the main loop thread, for every key, so a provider needs no locking
of its own. (A persisted change decided on the protocol task, such as the pairing record
committed when a pairing finalizes, an unpair, or a playback handoff, is staged internally and
written from the next `loop()` call.)
No internal library lock is held across the call, so a slow write does not stall the audio path,
a Noise handshake or any other connection work -- but it does stop the main loop for its
duration, so the call must be one bounded storage operation, and it must not call back into the
client.
Provisioning writes from inside `start()` rather than in response to a runtime event:
`write_blob(persistence_keys::KEYPAIR, ...)` when no valid keypair is stored, and
`write_blob(persistence_keys::PAIRING_PSK, ...)` when no Pairing PSK is stored and none is
configured. `start()` also writes the current value of a setting it keeps into a provider that
differs from the previous `start()`'s and holds none: `write_blob(persistence_keys::CLIENT_NAME,
...)` after a server renamed the client, with `PlayerRoleConfig::multichannel_group_adjustable` on
`write_blob(persistence_keys::MULTICHANNEL_GROUP, ...)` while the player has a group, and with
`SourceRoleConfig::name_adjustable` on `write_blob(persistence_keys::SOURCE_NAME, ...)` while the
input has a name. With those settings on, it writes `MULTICHANNEL_GROUP` and `SOURCE_NAME` too when
`update_multichannel_group()` or the source's `update_name()` set a value while the client was
stopped that the provider does not already store.

#### Keyspace

Every key comes from the `persistence_keys` namespace (`sendspin/persistence_keys.h`, which
`sendspin/client.h` includes), at most 12
characters (comfortably under a typical NVS key's 15-character limit). A provider must not invent its own keys; it only needs to
store and return whatever bytes the library gives it for each of these:

Every blob has a fixed size, published beside its key as a `*_SIZE` constant. The library
always writes exactly that many bytes and treats a stored blob of any other length as absent, so
a provider can store each key as a fixed-size value. `RECORD_ORDER` is the exception: it has no
size constant, is written as exactly `max_pairing_records` bytes, after the clamp to 5..255
described under Record capacity, and is read at any length up to 255 bytes, a longer one being ignored. Integers are in the device's native
byte order: a blob is only ever read back by the device that wrote it.

| Key | Size | Contents |
|---|---|---|
| `persistence_keys::KEYPAIR` | `KEYPAIR_SIZE` (32) | The static X25519 private key. |
| `persistence_keys::RecordSlotKey(n)` | `RECORD_SLOT_SIZE` (64) | ONE `SendspinPairingRecord` as a codec blob (`encode_pairing_record()` / `decode_pairing_record()` in `sendspin/persistence_codec.h`), or 64 zero bytes when slot `n` is free. `n` runs from 0 to `max_pairing_records - 1`; the key is absent until that slot is first filled. |
| `persistence_keys::RECORD_ORDER` | `max_pairing_records` (12 by default) | The occupied slot numbers, least recently used first, one byte each, then `0xFF` in every remaining position. Decides which record a pairing at capacity evicts. |
| `persistence_keys::PAIRING_PSK` | `PAIRING_PSK_SIZE` (32) | The stored `SendspinPairingPsk` as a codec blob (`encode_pairing_psk()` / `decode_pairing_psk()`). Never written while `SendspinClientConfig::pairing_psk` is set, which outranks a stored one. |
| `persistence_keys::LAST_PLAYED` | `LAST_PLAYED_SIZE` (32) | The X25519 public key of the last-playback server, the key its base64url `server_id` encodes. |
| `persistence_keys::OUTPUT_DELAY` | `OUTPUT_DELAY_SIZE` (2) | A `uint16_t`: the player's output delay in milliseconds. |
| `persistence_keys::CLIENT_NAME` | `CLIENT_NAME_SIZE` (65) | The client's name as a server set it: a length byte, then that many bytes of UTF-8, zero padded. Read and written only with `SendspinClientConfig::name_adjustable` set. |
| `persistence_keys::MULTICHANNEL_GROUP` | `MULTICHANNEL_GROUP_SIZE` (373) | The player's multichannel group: its speaker count (0 for none), the 43 characters of its id, its name's length byte (255 for none) and 64 name bytes, then each of 8 speakers' channel length byte and 32 channel bytes, unused bytes zero. Read and written only with `PlayerRoleConfig::multichannel_group_adjustable` set. |
| `persistence_keys::SOURCE_NAME` | `SOURCE_NAME_SIZE` (65) | The source's input name, as a server or the device (`SourceRole::update_name()`) set it, laid out as `CLIENT_NAME`; length 0 for no name. Read and written only with `SourceRoleConfig::name_adjustable` set. |

`sendspin/persistence_codec.h` is public so a custom provider (or a test) can inspect or seed
the record slot / `PAIRING_PSK` content in exactly the format the library itself
produces -- it is not something a provider hand-rolls its own version of. A record is its PSK
and the server's public key; a Pairing PSK blob is the bare PSK. Neither stores its
`psk_id`, which decoding derives from the PSK.

Only the keys a change actually touches are written: a pairing writes one slot (and the order),
a revocation zeroes one slot (and writes the order), and a playback handoff that reorders
recency writes only the order.

#### Durability contract

- `write_blob()` returning `true` means the write was accepted: stored, or queued until the next
  `commit()`. That includes the zeroed write that frees a record slot. A `false` return is
  reported, not retried: the in-memory state
  stays authoritative for the current boot. What the rejection costs decides the level: a write
  that changes which records the next boot holds logs a warning naming the key and what will be lost (or come back) at the next reboot, while a
  write the next boot rebuilds by itself (the recency order in `RECORD_ORDER`) reports at debug.
  For a record slot specifically: a rejected
  write of a just-paired record leaves the pairing working for this boot only
  (`on_paired` still fires; the record is gone after a reboot), and a rejected write
  of a removal means the store still holds the old record and will hand it back at the next boot,
  silently making the revoked PSK valid again (the revoked record is always dropped from RAM
  regardless of the return value). A supersede and an eviction both write the new record over the
  old one's slot, so a rejected write there leaves the OLD record in storage: after a reboot the
  client is paired to the server it evicted, or holds the pre-supersede PSK for a server that has
  already discarded it, which then falls back to unpaired (Sentinel) access.
- `commit()` makes every accepted write durable. The library calls it once after a batch of
  accepted writes that holds pairing material (`KEYPAIR`, `PAIRING_PSK`, or a record slot) and,
  for a pairing, does so before `on_paired` fires. Writes to `RECORD_ORDER`,
  `LAST_PLAYED`, `OUTPUT_DELAY`, `CLIENT_NAME`, `MULTICHANNEL_GROUP` and `SOURCE_NAME` never trigger it, so a provider that queues its writes may
  batch those on its own schedule. A provider that writes through in `write_blob()` keeps the
  default, which returns `true`. A `false` return is logged like a rejected write and not
  retried.
- The library never erases a key: every blob it owns is rewritten in place or left alone (a
  removal zeroes its slot). An application that wipes the keyspace, for example on a factory
  reset, does so against its own store.

#### Record capacity

The library's built-in `RecordStore` caps the number of long-term records it will hold at
`SendspinClientConfig::max_pairing_records`, which defaults to
`SendspinClientConfig::DEFAULT_MAX_PAIRING_RECORDS` (12). The cap is also the number of record
slot keys the store may use, one per record. A pairing at the cap evicts the least recently used
record that no open connection is resolving against, since a pairing never fails for lack of
record storage. A record counts as recently used when a server takes playback on it, not when
it merely connects, and a new record starts as the most recently used. Replacing a record already held for
a given `psk_id` or `server_id` evicts nothing, because that never grows the store. Recency survives a reboot: it is what
`persistence_keys::RECORD_ORDER` holds. An evicted server's next handshake lands in the Sentinel
fallback, where it can offer its operator re-pairing. The protocol requires room for at least 5
records, so a smaller configured cap is raised to that floor, and a cap above 255 is lowered to
that ceiling (so the highest slot is 254, leaving byte value 255 free as the order blob's
padding). Raise or lower the cap by setting `max_pairing_records` before calling `start()`:

```cpp
SendspinClientConfig config;
config.max_pairing_records = 32;
```

Every method has a default no-op / `nullopt` implementation, so you can implement only the
keys your deployment actually needs. The minimum useful set for a deployed device is
`persistence_keys::KEYPAIR` (for stable identity) and the record slot keys (for pairing to
survive reboots).

```cpp
struct MyPersistenceProvider : SendspinPersistenceProvider {
    std::optional<size_t> read_blob(std::string_view key, std::span<uint8_t> out) override {
        size_t len = out.size();
        if (nvs_read_bytes(std::string(key).c_str(), out.data(), &len)) return len;
        return std::nullopt;
    }
    bool write_blob(std::string_view key, std::span<const uint8_t> data) override {
        return nvs_write_bytes(std::string(key).c_str(), data.data(), data.size());
    }
};
```

A provider backed by a single flat NVS namespace (as above) can often implement the whole
interface generically, since every key is already sized to fit and the library handles
serialization. A provider on a store of fixed-size values (such as ESPHome's preferences) can
size each key from its `*_SIZE` constant, and `RECORD_ORDER` from the clamped
`max_pairing_records`; a provider that needs different backing per key (e.g. a plaintext-secrets
file plus separate flash-wear-optimized storage for `OUTPUT_DELAY`) can switch on `key` instead.

### SendspinClientListener (Optional)

Receives client-level events. All callbacks fire on the main loop thread.

```cpp
struct MyClientListener : SendspinClientListener {
    // Called when the server's group/update messages are applied, with only the fields changed
    // by those since the last call (playback state, group id, group name); client.group_state()
    // returns the merged state. The views are valid for the duration of the callback.
    void on_group_state(const GroupState& changes) override {
        if (changes.playback_state) update_playback_indicator(*changes.playback_state);
        if (changes.group_name) update_group_display(*changes.group_name);
    }

    // Called after a time sync burst completes, once the filter has a measurement.
    void on_time_sync_updated(float error) override {
        log_sync_quality(error);
    }

    // Called when a server renamed the client (config.name_adjustable). The name is in use and
    // its write has been attempted; the view is valid for the duration of the callback.
    void on_name_changed(std::string_view name) override {
        update_device_name_display(name);
        update_mdns_txt_name(name);  // The TXT record's `name` follows the client's
    }

    // Called when the library needs low-latency networking (e.g., during active streaming).
    // Use this to disable WiFi power saving on ESP32.
    void on_request_high_performance() override {
        esp_wifi_set_ps(WIFI_PS_NONE);
    }

    // Called when the library no longer needs low-latency networking.
    void on_release_high_performance() override {
        esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    }

    // Called when a server begins a pairing exchange, once per attempt and whatever
    // the method (Pairing PSK, dynamic pairing code, or static pairing code).
    // server_id is the base64url public key of the server initiating pairing. The pairing
    // callbacks' text views are valid for the duration of the callback.
    void on_pairing_attempt(std::string_view server_id) override {
        printf("Pairing started with server %.*s\n", static_cast<int>(server_id.size()),
               server_id.data());
    }

    // Called when pairing completes successfully and the long-term record is stored.
    // Subsequent connections from this server are paired sessions (is_paired()).
    void on_paired(std::string_view server_id) override {
        printf("Pairing succeeded with server %.*s\n", static_cast<int>(server_id.size()),
               server_id.data());
    }

    // Called when a pairing exchange is aborted. Most server-sent abort reasons leave the
    // connection open so the server can retry or resume normal operation; CONCURRENT_ATTEMPT
    // and protocol errors (reported as UNKNOWN) close it.
    void on_pairing_aborted(std::string_view server_id, SendspinPairAbortReason reason) override {
        printf("Pairing failed with server %.*s\n", static_cast<int>(server_id.size()),
               server_id.data());
    }

    // Dynamic pairing code: emit/withdraw the code the device derived. Only invoked when
    // SendspinClientConfig::pairing_code_out_channels and pairing_code_formats are both
    // non-empty. `format` says what `code` is: six decimal digits, or a pairing token to
    // render as a QR code.
    void on_pairing_code(std::string_view code, SendspinPairingCodeFormat format) override {
        show_pairing_code_on_display(code, format);
    }
    void on_clear_pairing_code() override {
        clear_pairing_code_from_display();
    }

    // Prompt/dismiss the operator pairing-window gesture for a gesture-gated attempt (every
    // static and dynamic pairing code attempt with no window open to admit it). Confirm the
    // gesture by calling client.confirm_pairing_window() (thread-safe) once the operator
    // performs it; calling it with no attempt waiting opens a standing 5-minute pairing window
    // that admits the next attempt without a further gesture.
    // client.cancel_pairing_window() closes an open window again.
    void on_open_pairing_window() override {
        prompt_pairing_button_press();
    }
    void on_close_pairing_window() override {
        dismiss_pairing_prompt();
    }

    // Dynamic pairing code: suspend everything a server drives (artwork, metadata, color,
    // lights) while the operator pairs, showing only pairing state; the library silences the
    // audio it writes from now on and drops visualizer frames.
    void on_hold_output() override {
        show_pairing_state_only();
    }
    void on_release_output() override {
        resume_server_driven_output();
    }
};
```

## Step 5: Wire Everything Together

Listeners and providers are set as raw pointers. They must stay alive for as long as the client can call them: until `stop()` returns, or until the client is destroyed if `stop()` is never called. The destructor's only listener call is `on_release_high_performance()` for a hold still outstanding (see [Stopping and Restarting](#stopping-and-restarting)).

```cpp
MyPlayerListener player_listener;
MyMetadataListener metadata_listener;
MyControllerListener controller_listener;
MyClientListener client_listener;
MyNetworkProvider network_provider;
MyPersistenceProvider persistence_provider;

player.set_listener(&player_listener);
metadata.set_listener(&metadata_listener);
controller.set_listener(&controller_listener);
client.set_listener(&client_listener);
client.set_network_provider(&network_provider);         // Required
client.set_persistence_provider(&persistence_provider); // Optional
```

Set every listener and provider before `start()` and leave it in place while the client runs: the library calls them without checking whether they changed, so replacing or clearing one (`set_listener(nullptr)`) while the client runs is not supported, including from inside a callback.

## Step 6: Start and Run

```cpp
// Start the role threads and the protocol task, and arm the WebSocket server (it listens before
// start() returns when the network provider already reports ready, otherwise once loop() finds it
// ready; with accept_inbound_connections off, no server starts).
// Task priorities and PSRAM settings are taken from SendspinClientConfig.
if (!client.start()) {
    // Handle failure
    return 1;
}

// Optionally initiate a client-side connection to a known server URL.
// Without this, the client waits for incoming server connections. With
// accept_inbound_connections off, this is the only way a server reaches it. The URL is taken by
// value: pass a temporary, or std::move() a string you no longer need, to avoid a copy.
client.connect_to("ws://192.168.1.10:8928/sendspin");

// Main loop: call loop() periodically to deliver callbacks. Connection work runs on the library's
// protocol task and does not wait for it.
while (running) {
    client.loop();
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
}

// Clean shutdown: goodbye every peer, tear everything down, deliver the clear callbacks.
client.stop();
```

## Stopping and Restarting

`stop()` is synchronous: when it returns the client is fully stopped. It sends a `client/goodbye` (reason `shutdown`) to every peer and closes each connection right behind its goodbye (a peer whose WebSocket upgrade completes after `stop()` has begun is closed without one). It does not wait for a queued goodbye to be written: the host transports and the ESP outbound connection send synchronously, and the ESP server writes each queued goodbye before the close queued behind it. It then closes the server and every connection still open, joins the role threads, resets every role, and delivers the roles' clear callbacks (`on_stream_end()`, `on_image_clear()`, `on_visualizer_stream_end()`, `on_metadata_clear()`, `on_controller_state_clear()`, `on_color_clear()`, `on_streaming_stopped()`) before returning. An open source stream is ended with `client-stream/end` ahead of its connection's goodbye, except inside a re-handshake's quiet window (connection.md "Re-handshake"): there the end waits for a `server/activate` a stopping client never receives, so the goodbye alone ends the stream. It is a no-op on a stopped client. `is_started()` reports the state, and while stopped `loop()` only frees an outbound attempt `stop()` left connecting (below).

Restarting is `start()` again; start, stop, and start again can be repeated indefinitely, and a restarted client begins with no connection, no group state, and no role state from before the stop.

`stop()` may block, but the wait is bounded. It includes:

- The transports' own close. The host server joins every accepted connection thread; a WebSocket peer completes its close handshake within about 300 ms, but a raw socket that connected and never completed its upgrade request holds the join for the full 3 s request deadline. The ESP server waits for the httpd task to exit, which polls at 100 ms and first finishes any queued send, which can take up to httpd's send timeout for a peer that has stopped reading.
- An open outbound `connect_to()` connection's transport stop, which is synchronous (`esp_websocket_client_stop()` / `ix::WebSocket::stop()`): on ESP up to the websocket task's one-second read poll, and usually at once after the goodbye, since the peer closes on it.
- A listener callback already running on a role thread: the join cannot interrupt it. `on_audio_output()` is bounded by its `timeout_ms`; `on_image_decode()` has no bound.

`stop()` does not wait for an outbound `connect_to()` attempt whose WebSocket upgrade has not completed, whether it is still pending or was released earlier by `disconnect()` or a replacing `connect_to()`. Stopping one would last up to the transport's connect and handshake timeout: 30 s on host (`SendspinClientConnection::HANDSHAKE_TIMEOUT_SECS`, the nursery's establish window), and on ESP esp_websocket_client's `network_timeout_ms` (10 s, `SendspinClientConnection::NETWORK_TIMEOUT_MS`) for each of the connect's three steps (TCP connect, upgrade request, its response), plus the DNS lookup before them, which lwIP's resolver bounds at 7 s per configured DNS server (3 servers by default, so about 21 s). Such an attempt has no peer to goodbye, so `stop()` closes it without blocking and leaves it to end on its own, the same way a replacing `connect_to()` does. It is freed once its transport has finished: by `loop()` while the client stays stopped, once the attempt fails or opens (one that opens is stopped there, on ESP up to the websocket task's one-second read poll), or by the protocol task of the next `start()`, which also drops it once its connect bound has passed (on ESP still waiting out the rest of a stalled DNS lookup there, off the main loop). This keeps `stop()` safe to call from a shutdown hook on a watchdog-supervised task. The waits left are a reap the protocol task had already begun when `stop()` was called (an earlier attempt dropped at its connect bound), which finishes first, and, after a restart while five or more earlier attempts are all still connecting, the oldest of them, which `stop()` evicts to make room. Destroying the client is the exception: the destructor joins such an attempt's transport, up to the bounds above.

A pairing attempt in flight is cut short the same way: `on_clear_pairing_code()` and `on_close_pairing_window()` fire from inside `stop()` for a prompt that was still showing, then `on_release_output()` for an output hold, and every provider write still owed (a long-term record a `server/pair-finalize` had just committed, for example) is performed before `stop()` returns. The identity and record store survive the stop, so a restarted client keeps its `client_id`, its pairing token, and every record.

Listener callbacks fire from inside `stop()`, after every role and the group state have been reset, so a callback that reads the client through its getters sees the stopped state; one that calls `connect_to()` or `disconnect()` is ignored. `is_started()` reads `false` throughout and is safe to call from any thread. Call `start()` and `stop()` only from the main loop thread, and never from a callback (see [Thread Safety Summary](#thread-safety-summary)).

`on_request_high_performance()` and `on_release_high_performance()` fire from the main loop with no internal lock held, and their bodies should only toggle the platform networking mode rather than calling back into the client or a role. A time burst waits for the request to have been delivered before it sends its first time message, so a main loop that stalls delays the next clock measurement rather than measuring it in power-save mode; a release is never delayed that way.

Destroying a running client performs the transport half of `stop()` (goodbye, close, join) and dispatches no role teardown or clear callback; the only listener call is `on_release_high_performance()`, once for each hold the main loop granted and has not released. A request the main loop never delivered is dropped unheard, so the listener never sees a release without its request. Role-thread callbacks (`on_audio_output()`, `on_image_decode()`, visualizer deliveries) can still run until the destructor joins their role, so listeners must outlive the client as described in Step 5. Call `stop()` first when the clear callbacks matter.

## Encryption and Pairing

All connections are encrypted with Noise KKpsk2 (X25519 + ChaChaPoly). This
requires no application-level configuration beyond providing a `SendspinPersistenceProvider`
(so the static keypair survives reboots). Encryption is mandatory; there is no cleartext
fallback.

### Client Identity

The library derives `client_id` from the static X25519 keypair: `base64url(public_key)`
(43 characters, URL-safe, no padding). This string identifies the device to servers. It is
fixed for the lifetime of the keypair.

Without a persistence provider the keypair is regenerated on every boot. Pairing records
and server preferences will not survive reboots in that case.

```cpp
client.start();
printf("client_id: %s\n", client.client_id().c_str());
```

### Pairing

Pairing creates a long-term record for a specific server. After pairing, connections from that
server resolve via the long-term PSK and are paired sessions (`is_paired()`).

Pairing is server-initiated. The server includes `pairing` in the `activities` of its
`server/activate` message; the library handles the exchange automatically. The application
observes pairing via `SendspinClientListener` callbacks:

1. `on_pairing_attempt(server_id)` -- the exchange has begun.
2. `on_paired(server_id)` -- the record is stored; the server will
   re-handshake immediately on the new long-term PSK.
3. `on_pairing_aborted(server_id, reason)` -- the exchange failed. See
   `SendspinPairAbortReason` below for the possible reasons.

   Whether the connection survives depends on the reason. Most reasons the server sends in a
   `pair/abort` leave it open, so the server can re-activate pairing or resume normal operation
   on it. `CONCURRENT_ATTEMPT` closes it, as do protocol errors during the attempt (a malformed
   message, a pairing message out of sequence or a bad CPace share), which are reported as
   `UNKNOWN` and close the transport without sending a `client/goodbye`.

   A persistence provider that rejects the durable write does not fail the pairing:
   `on_paired` fires, the record is authoritative for the rest of this boot, and a
   warning says it will not survive a reboot. Surface that failure from the provider itself if
   the application needs to act on it. The record is dropped outright, with neither callback
   firing, only when the store is at capacity with nothing evictable, which the connection budget
   rules out (`MAX_OPEN_CONNECTIONS` is below the records floor).

   Either way, do not treat this callback as a disconnect notification; poll `is_connected()`
   if the application needs to track that.

A server can also end an attempt with a `server/activate` in place of the next pairing message
(`pairing.md` "Entering and leaving pairing"). Neither `on_paired` nor
`on_pairing_aborted` fires then, but `on_clear_pairing_code` / `on_close_pairing_window` still
withdraw any prompt the attempt showed; a pairing window the operator opened stays open.

#### Pairing PSK

`pairing_psk` is the pairing method every client must implement, so it is always offered and a
Pairing PSK always backs it. Unless the application supplies one, the library generates a random
Pairing PSK on first boot and persists it as a `persistence_keys::PAIRING_PSK` blob. A stored blob
holding an all-zero key or the Sentinel PSK is ignored and replaced the same way. Nothing is
required of the application to enable the method.

To pair, the server must learn that PSK out of band. Surface it as a **pairing token** -- one
`"SP:"`-prefixed string carrying the `client_id` and the PSK together, for the operator to
paste (or scan) into the server:

```cpp
// std::array<char, SendspinClient::PAIRING_TOKEN_LENGTH>, e.g. "SP:0AAAQ..." with no
// terminating NUL; nullopt before start()
auto token = client.client_pairing_token();
if (token) printf("%.*s\n", static_cast<int>(token->size()), token->data());
```

The token is stable for the lifetime of the PSK, so it can be printed at startup, shown in a UI,
or rendered as a QR code.

To ship a device with a factory-provisioned Pairing PSK instead (for example one read from a
factory partition, with its token printed on a label), set it in the config. `pairing.md`
"Pairing PSK Flow" requires it to be drawn from a CSPRNG per device, never shared across devices:

```cpp
std::array<uint8_t, 32> factory_psk = read_factory_psk();  // the device's own 32 random bytes
config.pairing_psk = SendspinPsk(factory_psk);
```

A configured Pairing PSK outranks a stored one and is never written to the persistence provider;
the library derives its `psk_id`. An all-zero key or the published Sentinel PSK is rejected:
`start()` logs an error and returns `false`, so a factory partition that was never written cannot
ship a key every peer knows. `SendspinPsk` wipes its bytes when destroyed, and so does every copy
the client makes; a source buffer such as `factory_psk` above is the application's to wipe.

`client.pairing_token_for(factory_psk)` builds the token for any 32-byte PSK rather than the
one in use, which is what a provisioning tool needs to print the token for a key it provisions.
It returns `nullopt` before `start()`, since the token also carries the client's identity.

After pairing completes, `on_paired` fires and the long-term record is stored
by the library in the first free record slot. Subsequent boots load that same slot; no further
provisioning is needed.

#### Pairing-code pairing

The library also supports the two pairing-code methods, gated by
`SendspinClientConfig::pairing_code_out_channels` / `pairing_code_formats` /
`static_pairing_code`, and driven by the `SendspinClientListener::on_pairing_code` /
`on_clear_pairing_code` / `on_open_pairing_window` / `on_close_pairing_window` callbacks
documented in Step 3 above. A method is advertised only when the platform can carry it: a client
that names no out-channel and no format never offers `dynamic_pairing_code`, and the server is
then limited to the remaining methods.

A client offers at most one pairing-code method, and one with an out-channel offers the dynamic
code, so a device that means to offer `static_pairing_code` leaves `pairing_code_out_channels`
empty.

A **dynamic pairing code** is derived per attempt from the Noise handshake hash and both sides'
nonces, and emitted through `on_pairing_code` as either six decimal digits or a pairing
token to render as a QR code, whichever format the server selected from those advertised. If the
operator types a code the device did not emit, the client asks for another round
(`client/pair-retry`) and keeps the same code on screen. A pairing window allows 20 rounds; a
failed verification in the round that reaches the limit ends the attempt.

A **static pairing code** is the fixed 8-digit value the device shipped with, set in
`SendspinClientConfig::static_pairing_code` and drawn from a CSPRNG per device (`pairing.md` "Static
Pairing Code Flow"). A value that is not exactly 8 decimal digits makes `start()` log an error and
return `false`.

Every attempt of either pairing-code method is **gesture-gated**: the client answers the pairing
activation with `client/pair-pending` and withholds `client/pair-init` until a pairing window is
open. The window opens on the operator gesture (`confirm_pairing_window()`) and lives for 5
minutes. It keeps admitting attempts on the connection that carried its first, and closes on a
completed pairing (the server's `server/pair-finalize` ack, the point at which the record is
stored), on `cancel_pairing_window()`, on expiry, or on the next gesture, which opens a fresh one.
The fifth static attempt whose verification failed, or the dynamic round limit, exhausts it: it
stays open but admits no further attempt, which prompts for a new gesture. When the connection it is
bound to drops, an unexhausted window is free for another connection's first attempt. A gesture
performed before the activation arrives leaves the window standing open, so the next attempt within
its lifetime proceeds without a prompt. A device that offers either pairing-code method should
therefore implement the gesture: prompt on `on_open_pairing_window` and call
`confirm_pairing_window()` once the operator performs it. Without that a gated attempt waits at
`client/pair-pending` until the server's own timeout cancels it.

A device offering the dynamic code also **holds its server-driven output** (`pairing.md` "Pairing
Window", out-channel hold): from the gesture until the window closes and the attempt it gated ends,
so a server cannot have the device show or speak a forged code. `on_hold_output` and
`on_release_output` bracket the hold, and `is_output_held()` reads it from any thread. While held,
the library writes the player's audio as silence of the same length, so playback resumes in sync,
and drops visualizer frames; the application stops presenting artwork, metadata, color and any other
output a server drives, and shows only pairing state. An output that buffers audio past
`on_audio_output()` discards that audio on `on_hold_output`, reporting the discarded frames as played
(see [PlayerRoleListener](#playerrolelistener-required-if-using-player-role)). A server's pairing activation alone never
holds output: the attempt it starts waits for the gesture first.

#### The locations hint

`SendspinClientConfig::pairing_psk_locations` and `static_pairing_code_locations` tell a server
where the operator can find each secret (`"device"`, `"leaflet"`, `"operator"`), and ride out as
the `locations` hint on the matching `client/hello` pair-method descriptor. Only the application
knows where its secrets were published, so an empty value omits the hint rather than guessing:
a code on the device label is `{"device"}`, a pairing token in the box is `{"leaflet"}`, and a
secret an operator provisioned out of band is `{"operator"}`.

The secrets themselves are `pairing_psk` (or the generated Pairing PSK) and
`static_pairing_code` in the same config, so an application that sets one sets its hint beside
it.

### Paired Sessions

`is_paired()` reports whether the active connection is a paired session, which the PSK that
resolved during the Noise handshake decides:

| PSK used | `is_paired()` | Meaning |
|---------|---------------|---------|
| Long-term record | `true` | Server holds a record minted for it during pairing |
| Sentinel or Pairing PSK | `false` | Unpaired access |

Like `is_connected()`, it can be called from any thread and reflects the protocol task's last
tick, and it reads `false` while no connection is admitted. An in-band re-handshake can change
it on the same connection: pairing an already-connected server turns it `true` once the
post-pairing rekey completes. Read it before `is_connected()`: between a re-handshake and the
`server/activate` that follows it, it already describes the new session while `is_connected()`
reads `false`, and a `true` `is_connected()` read after it means that session is activated.

A client that holds a pairing record offers the commands that change a setting it keeps only on
paired sessions: `set_output_delay` (roles/player/v1.md "Output delay"),
`set_multichannel_group` (roles/player/v1.md "client/state player object"), `set_name`
(messaging.md "server/command" "Name") and the source's `set_name` (roles/source/v1.md "Input
name"). On an unpaired session its `client/state` leaves them out and the library ignores them.
A client that holds no record offers them on every session.

### Unpaired Access

Paired servers (long-term record) may declare playback and activate roles at any time. Unpaired
servers, those connecting with the Pairing PSK or the Sentinel PSK, are always admitted idle
(activities `[]`) or declaring `pairing`, but may declare playback or activate roles only while
unpaired access is enabled. `pairing.md` "Unpaired Access" makes the default the
manufacturer's choice and a change a local action on the device, so the application owns the
setting. It is off until `set_unpaired_access_enabled()` turns it on:

```cpp
client.set_unpaired_access_enabled(true);
bool on = client.is_unpaired_access_enabled();
```

The call may be made from any thread and works at any time, before the first `start()` and while
stopped included; the next `start()` advertises and admits against the value it left.

The library never persists the setting. An application that keeps it across reboots stores it
and restores it by calling `set_unpaired_access_enabled()` before `start()`, so the first
`client/hello` and admission already use it. If that stored value is lost, restore off rather
than the out-of-box default unless the application's own record shows the device has never been
set up, or a damaged store reopens unauthenticated access an operator turned off.

A call on a running client applies the new value to the live connections as `pairing.md`
"Unpaired Access" describes:

- Turning it off closes every connection that only unpaired access was admitting (an unpaired
  server with playback or active roles) with `client/goodbye` reason `pairing_required`. Paired
  connections, and unpaired ones with neither playback nor active roles, stay open.
- Turning it on closes each unpaired connection a server opened that is not declaring pairing
  with reason `restart`, so the server reconnects and reads the new value in the `client/hello`.
  Paired connections and `connect_to()` connections stay open; the latter keep advertising the
  old value until they are reopened. A connection on the Pairing PSK still awaiting its first
  `server/activate` also stays open: it is most likely about to declare pairing, and a restart
  would cost that pairing attempt. If it activates idle instead, it keeps the `client/hello` it
  already read until it reconnects.

Connections admitted with the Sentinel PSK are unpaired sessions (`is_paired()` reads `false`).
Disabling unpaired access after the device is paired is the typical production configuration.

## Sending Commands

If you added the controller role, use it to send playback commands. `send_command` takes a `ClientCommandControllerObject`, built with designated initializers - set only the field the command uses:

```cpp
controller.send_command({.command = SendspinControllerCommand::PLAY});
controller.send_command({.command = SendspinControllerCommand::PAUSE});
controller.send_command({.command = SendspinControllerCommand::NEXT});
controller.send_command({.command = SendspinControllerCommand::PREVIOUS});
controller.send_command({.command = SendspinControllerCommand::STOP});
controller.send_command({.command = SendspinControllerCommand::SHUFFLE});
controller.send_command({.command = SendspinControllerCommand::UNSHUFFLE});
controller.send_command({.command = SendspinControllerCommand::REPEAT_OFF});
controller.send_command({.command = SendspinControllerCommand::REPEAT_ONE});
controller.send_command({.command = SendspinControllerCommand::REPEAT_ALL});

// Commands that carry a parameter set the matching field:
controller.send_command({.command = SendspinControllerCommand::VOLUME, .volume = 75});
controller.send_command({.command = SendspinControllerCommand::MUTE, .muted = true});
controller.send_command({.command = SendspinControllerCommand::MUTE, .muted = false});

// Seek to an absolute position (0 to the controller state's seek_max_ms):
controller.send_command({.command = SendspinControllerCommand::SEEK, .position_ms = 30000});

// Seek by a signed offset from the current position (negative seeks backward):
controller.send_command({.command = SendspinControllerCommand::SEEK_RELATIVE, .offset_ms = -10000});
```

Fields that do not match the command are ignored when the message is serialized. The client drops, with a warning, a command missing from the latest controller state's `supported_commands`, and one without the field it requires (`volume` in 0-100, `muted`, `position_ms`, `offset_ms`); gate your UI on `supported_commands` so such calls are not made. The server clamps seeks to the seekable range.

A command is sent only to the admitted connection that owns the controller role, and only while the server has `controller@v1` among that connection's active roles. Calls made before the first `server/activate`, or after one that removes the role, are dropped rather than queued. `send_command()` checks the command against `supported_commands` and its parameter on the calling thread, then queues the command itself to the protocol task, which formats the `client/command`, applies the gate and sends it. A command validated against an owner that was replaced before the protocol task handled it is dropped there, since the new owner never offered it. It returns `false` for a command it drops itself (not in `supported_commands`, or a missing parameter) and when the request never reached the task: the client is not running, or the request queue is full. The queue holds a small fixed burst of controller commands (eight; `connect_to()`, `disconnect()`, `leave()`, the pairing-window gestures and unpaired-access changes never take a slot and are never refused), so a control that fires faster than the protocol task drains it, such as a rotary encoder sending a volume step per detent, sees `send_command()` return `false` and should coalesce and retry. A `false` for an unsupported command or a missing parameter is not one a retry can fix: retry only on a full queue, and gate the UI on `supported_commands` for the rest. `true` means queued, not sent.

## Accessing Roles

In addition to the references returned by `add_*()`, you can access roles at any time through the client's accessor methods. These return `nullptr` if the role was not added.

```cpp
if (auto* p = client.player()) {
    p->update_volume(75);
}
if (auto* c = client.controller()) {
    c->send_command({.command = SendspinControllerCommand::NEXT});
}
if (auto* m = client.metadata()) {
    uint32_t progress = m->get_track_progress_ms();
}
if (auto* a = client.artwork()) { /* ... */ }
if (auto* v = client.visualizer()) { /* ... */ }
if (auto* col = client.color()) { /* ... */ }
if (auto* s = client.source()) { /* ... */ }
```

Use these accessors when the role reference from `add_*()` is out of scope.

> **Note:** Role registration methods (`add_player()`, etc.), accessor methods (`player()`, etc.), and their backing members are conditionally compiled based on `SENDSPIN_ENABLE_*` flags. When a role is disabled at build time, calling `add_player()` or `client.player()` is a compile error, not a runtime nullptr. See [Compile-Time Role Selection](#compile-time-role-selection) below.

## Updating Player State

Report local state changes back to the server:

```cpp
player.update_volume(75);
player.update_muted(false);
player.update_output_delay(50);  // User-adjustable delay in ms

// Enable/disable output delay adjustment by the server. When disabled, the stored delay
// is not applied to sync timing and is reported as 0 in client state.
player.set_output_delay_adjustable(true);

// A multichannel group the device holds itself, such as one set up in firmware: reported in
// client state, and persisted only with PlayerRoleConfig::multichannel_group_adjustable on. The
// player copies it; false means it was refused: it breaks the spec's limits, or its name or a
// channel is not UTF-8 or holds a control character other than \b, \f, \n, \r and \t.
// The id below is only an illustration. A real one is 32 bytes from a cryptographically secure
// generator, base64url encoded, made once by whoever forms the group, stored, and shared only by
// that group's members: two installations that copy one id are treated as one group.
const MultichannelSpeaker speakers[] = {{.channel = "front_left"}};
player.update_multichannel_group(MultichannelGroup{
    .id = "dkq0o1sWbDR216UH6JWUM70eQpyjPgJqPaGo-PGWC88", .name = "Living room", .speakers = speakers});

// Volume and mute are server-adjustable by default. Disable either for a fixed-level output
// (e.g. line out to an amplifier): client state omits its value and the server's command is ignored.
player.set_volume_adjustable(false);
player.set_mute_adjustable(false);
```

## External Sources

A device can be taken over by something other than Sendspin: a local source, another protocol,
an HDMI input. How it tells the server depends on whether Sendspin may take it back (messaging.md
"External Source Handling").

### Leaving the Group

A device that plays a local source it can be interrupted out of stays available and leaves its
group:

```cpp
client.leave();  // Sends client/leave
```

The server treats this as it treats a client becoming unavailable: the client ends up alone in a
stopped group and rejoins only when an operator switches it back. Availability is unchanged, so
the server may still take the client over for new playback.

Leaving is only meaningful while the group is playing; a client in a stopped group keeps its
grouping by staying. The call needs an admitted connection that has received its first
`server/activate`, and is ignored (with a log) otherwise. It may be called from any thread: the
request is posted to the protocol task, which never refuses it, and calls before the task takes
it send one `client/leave`.

### Reporting Unavailability

A device that will not yield to Sendspin while the other activity runs reports itself
unavailable, and available again as soon as it would yield:

```cpp
client.set_available(false);  // client/state with available: false
client.set_available(true);   // Sendspin may take the device over again
bool available = client.is_available();
```

The server moves an unavailable client into a stopped group of its own and does not take it over
until it is available again. Until the server ends the stream, the player discards the audio
that still arrives. An open source stream closes with `client-stream/end` before the
`client/state` reporting `available: false`, and a start received while unavailable is ignored.
Availability is kept across disconnects and `stop()`/`start()`, and only a change publishes a
`client/state`. Call it from the main loop thread.

## Querying State

The client and roles expose query methods for polling state in your main loop or UI update cycle:

```cpp
// Client state
bool paired = client.is_paired();              // Active connection is a paired session (read first)
bool connected = client.is_connected();       // Active connection with completed handshake
bool synced = client.is_time_synced();         // Time filter has received at least one measurement
bool held = client.is_output_held();           // Server-driven output held for pairing
GroupState group = client.group_state();       // Group id, name, playback state (all optional);
                                               // its views hold until control returns to loop(), or stop()
std::string_view name = client.name();         // The client's name; viewed like group_state()
auto server = client.server_information();     // Active server's id and name as of the last loop(),
                                               // nullopt with none; views held like group_state()'s;
                                               // can trail is_connected() by one loop(), so read it
                                               // each loop rather than on its rising edge

// Player state
uint8_t vol = player.get_volume();
bool muted = player.get_muted();
uint16_t delay = player.get_output_delay_ms();
auto stream = player.stream_info();             // Main loop only; nullopt while no stream is active
auto multichannel_group = player.multichannel_group();  // Main loop only; nullopt in no
                                                        // multichannel group

// Controller state
auto& ctrl = controller.get_controller_state();  // volume, muted, repeat, shuffle, supported_commands, seek_max_ms

// Metadata
uint32_t progress = metadata.get_track_progress_ms();  // Interpolated
uint32_t duration = metadata.get_track_duration_ms();

// Timestamp conversion
int64_t client_ts = client.get_client_time(server_timestamp);
```

## Deprecated API

Using a deprecated member draws a `-Wdeprecated-declarations` warning.

| Deprecated | Replacement |
|---|---|
| `SourceRoleConfig::line_sense` | None: delete the assignment; every source reports its signal through `SourceRole::set_signal()`. Removed in v0.12.0. |

## Thread Safety Summary

The library runs its connection work on its own protocol task (`SsProto`): every handshake,
admission, pairing exchange, time sync, watchdog and send. `loop()` only delivers what that task
and the role threads produced, so a slow main loop delays callbacks but not connections.

Most listener callbacks fire on the main loop thread (the thread calling `client.loop()`). The exceptions are:

| Callback | Thread |
|---|---|
| `PlayerRoleListener::on_audio_output()` | Sync task background thread |
| `ArtworkRoleListener::on_image_decode()` | Dedicated artwork decode thread |
| `ArtworkRoleListener::on_image_display()` | Main loop thread |
| `VisualizerRoleListener` data callbacks (`on_loudness()`, `on_beat()`, `on_f_peak()`, `on_spectrum_bins()`, `on_peak()`) | Dedicated visualizer drain thread, ordered against the stream callbacks on the main loop (see [VisualizerRoleListener](#visualizerrolelistener)) |
| `SendspinClientConfig::message_trace` (built with `SENDSPIN_ENABLE_MESSAGE_TRACE`) | Protocol task |
| All other listener methods | Main loop thread |

Never call `loop()`, `start()` or `stop()` from a listener, role or provider callback. A callback on the main loop already runs inside one of the client's own calls (`loop()`, `start()`, `stop()` or its destructor), none of which supports being re-entered; a callback the table lists on another thread is off the main loop, where these calls never run. To stop or restart the client in response to a callback, record the request in the callback and act on it from the main loop between two `loop()` calls.

`PlayerRole::notify_audio_played()` is thread-safe and is designed to be called from an audio output callback thread.

`ControllerRole::send_command()` is callable from any thread.

`SourceRole::write_audio()` is for exactly one capture thread; the library does not serialize concurrent writers. `SourceRole::set_signal()`, `is_streaming()`, `update_name()` and `name()` are main loop only.

`ArtworkRole::frame_done()` must be called from the main loop thread (typically from inside `on_image_display()`/`on_image_clear()` or when a cross-fade animation completes).

`SendspinPersistenceProvider` calls are on the main loop thread for every key (see the
`SendspinPersistenceProvider` section above). `SendspinNetworkProvider::is_network_ready()` is
also called on the main loop only, from `start()` and `loop()`, and must be cheap and
non-blocking.

Callable from any thread: `connect_to()`, `disconnect()`, `leave()`,
`confirm_pairing_window()`, `cancel_pairing_window()`, `set_unpaired_access_enabled()` and the
getters `is_started()`, `is_connected()`, `is_time_synced()`, `get_client_time()`,
`is_paired()`, `is_output_held()` and `is_unpaired_access_enabled()`. The
requests take effect on the protocol task's next tick; the getters read what that task last
published. Controller commands are queued, so a burst of them can fill the
queue (see [Sending Commands](#sending-commands)); `connect_to()`, `disconnect()`, `leave()`,
the pairing-window gestures and `set_unpaired_access_enabled()` are posted instead, never
refused, and each holds only its latest call (the latest URL, the latest disconnect reason, the
later of a confirm and a cancel). A `connect_to()` and a `disconnect()` resolve by call order: a
`connect_to()` after a `disconnect()` opens the new attempt once the goodbyes are sent, and a
`disconnect()` after a `connect_to()` the task has not acted on cancels it. Posted requests are
applied ahead of the sends queued in the same window, so a send queued before a `disconnect()`
is dropped rather than sent after the goodbye, while a server connection that arrived before it
still goes through admission: a disconnect addresses the current connections, not a newcomer.
Releasing an outbound attempt that is still connecting (a
`disconnect()`, or a `connect_to()` that replaces it) does not wait for its transport either:
the attempt is closed without blocking and freed once its transport has finished, at the latest
once its connect bound has passed (30 s on host; on ESP-IDF three connect steps of 10 s each,
plus the DNS lookup, which lwIP's resolver bounds at 7 s per configured DNS server), so the
requests behind it are not held up, except that on ESP-IDF an attempt dropped at that bound
while its DNS lookup is still running holds the protocol task until the lookup gives up. Everything else (`start()`, `stop()`, `loop()`, the listener, provider and role setters, and role registration) belongs
to the main loop.

The pairing exchange (CPace and SHA-512) runs on the protocol task with the Noise handshakes, so
`protocol_task_stack_size` has to carry the deepest crypto frame.

## Minimal Example

A minimal integration that receives and discards audio:

```cpp
#include "sendspin/client.h"
#include "sendspin/player_role.h"

#include <chrono>
#include <span>
#include <thread>

using namespace sendspin;

struct MinimalPlayer : PlayerRoleListener {
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& format,
                           uint32_t timeout_ms) override {
        return pcm.size();  // Discard audio
    }
};

struct AlwaysReady : SendspinNetworkProvider {
    bool is_network_ready() override { return true; }
};

int main() {
    SendspinClientConfig config;
    config.name = "Minimal Client";

    SendspinClient client(std::move(config));

    PlayerRoleConfig player_config;
    player_config.audio_formats = {{SendspinCodecFormat::PCM, 2, 44100, 16}};
    auto& player = client.add_player(std::move(player_config));

    MinimalPlayer player_listener;
    AlwaysReady network;
    player.set_listener(&player_listener);
    client.set_network_provider(&network);

    client.start();

    while (true) {
        client.loop();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}
```

## Compile-Time Role Selection

By default all roles are enabled. You can disable roles at build time to exclude their code (and dependencies like audio decoders) from the binary. This is useful on constrained targets where flash space matters.

### CMake (Host Builds)

Pass `-D` options to cmake:

```bash
# Disable the player role (excludes decoder and sync task)
cmake -B build -DSENDSPIN_ENABLE_PLAYER=OFF

# Disable all optional roles, keep only the player
cmake -B build -DSENDSPIN_ENABLE_CONTROLLER=OFF \
               -DSENDSPIN_ENABLE_METADATA=OFF \
               -DSENDSPIN_ENABLE_ARTWORK=OFF \
               -DSENDSPIN_ENABLE_VISUALIZER=OFF \
               -DSENDSPIN_ENABLE_COLOR=OFF \
               -DSENDSPIN_ENABLE_SOURCE=OFF
```

Available options (all `ON` by default):

| Option | Controls |
|---|---|
| `SENDSPIN_ENABLE_PLAYER` | Player role, audio decoders (micro-flac, and micro-opus with `SENDSPIN_ENABLE_OPUS`), sync task |
| `SENDSPIN_ENABLE_OPUS` | Opus (micro-opus): the player's decoder and the source's encoder; no effect when both roles are `OFF` |
| `SENDSPIN_ENABLE_CONTROLLER` | Controller role |
| `SENDSPIN_ENABLE_METADATA` | Metadata role |
| `SENDSPIN_ENABLE_ARTWORK` | Artwork role |
| `SENDSPIN_ENABLE_VISUALIZER` | Visualizer role |
| `SENDSPIN_ENABLE_COLOR` | Color role |
| `SENDSPIN_ENABLE_SOURCE` | Source role (audio capture streamed to the server), audio encoders (micro-flac, and micro-opus with `SENDSPIN_ENABLE_OPUS`), source task |

When `SENDSPIN_ENABLE_PLAYER` is `OFF`, micro-flac and micro-opus are fetched only for the source role, whose FLAC and Opus encoders they provide. `SENDSPIN_ENABLE_OPUS=OFF` drops micro-opus alone, for products that cannot ship Opus (see the patent note in the player and source role specs); the player then refuses `OPUS` entries in `audio_formats`, and the source refuses an `OPUS` codec in its config.

### Message trace (host only)

`SENDSPIN_ENABLE_MESSAGE_TRACE` (`OFF` by default) adds `SendspinClientConfig::message_trace`, a callback that receives every protocol message's plaintext (inbound after decryption, outbound before encryption, plus the cleartext text frames), for conformance tooling and interop debugging. The ESP-IDF build has no switch for it. The callback runs on the protocol task and must not block. The pairing secrets a client sends read `"<redacted>"`; `SendspinTracedMessage` in `config.h` documents the fields.

```cpp
config.message_trace = [](const SendspinTracedMessage& message) {
    // message.plaintext is valid only during this call: copy what you keep
};
```

### ESP-IDF (Kconfig)

Role flags are exposed via Kconfig under `Component config → sendspin-cpp`:

```kconfig
CONFIG_SENDSPIN_ENABLE_PLAYER=y
CONFIG_SENDSPIN_ENABLE_OPUS=y
CONFIG_SENDSPIN_ENABLE_CONTROLLER=y
CONFIG_SENDSPIN_ENABLE_METADATA=y
CONFIG_SENDSPIN_ENABLE_ARTWORK=y
CONFIG_SENDSPIN_ENABLE_VISUALIZER=y
CONFIG_SENDSPIN_ENABLE_COLOR=y
CONFIG_SENDSPIN_ENABLE_SOURCE=y
```

The component also selects esp_websocket_client's `ESP_WS_CLIENT_SEPARATE_TX_LOCK`, so sends on an outbound connection (`connect_to()`) take their own lock rather than the one the client task holds while the receive handler waits for inbound ring space. With the source role and Opus enabled, micro-opus must stay in its thread-safe pseudostack allocation mode (the default); the build fails otherwise. With the player role alone, the non-thread-safe mode also works if no other task in the firmware uses micro-opus (its one pseudostack is shared), but alloca still fails the build, since its memory does not fit the sync task's stack. Lowering `CONFIG_OPUS_PSEUDOSTACK_SIZE` below its default has limits too: in floating point the player's decoder needs at least 28672 bytes, or the build fails, and an `OPUS` source needs what micro-opus's README lists for encoding its channels and chunk duration ("Pseudostack Sizing"), or `client.start()` fails. The source's FLAC encoder never turns on micro-flac's LPC or Rice partitioning, so a build that needs neither elsewhere can turn off `MICRO_FLAC_ENCODER_ENABLE_LPC` (about 19 KB of flash) and `MICRO_FLAC_ENCODER_ENABLE_RICE_PARTITIONS` in Kconfig.

### Effect on the API

When a role is disabled, its `add_*()` method, accessor method, and backing member are removed from `client.h` via `#ifdef` guards. Attempting to call `client.add_player()` when `SENDSPIN_ENABLE_PLAYER` is `OFF` produces a compile error. The corresponding role header can still be included (it defines protocol types and the listener interface), but the role class cannot be instantiated.

---

## Configuration Reference

### SendspinClientConfig

Main client configuration passed to the `SendspinClient` constructor.

`client_id` is not a field in `SendspinClientConfig`. It is derived from the static
X25519 keypair and read back via `client.client_id()` after `start()`.

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | `std::string` | (none) | Friendly display name shown in the Sendspin UI. messaging.md "client/hello" allows at most 64 bytes of UTF-8, so `start()` cuts a longer one at a character boundary with a warning; keep it within 64 bytes so the mDNS TXT `name` you publish matches it. |
| `name_adjustable` | `bool` | `false` | Lets servers rename the client with `set_name`, offered only while a persistence provider is set. The name a server sets is persisted under `persistence_keys::CLIENT_NAME`, read by each `start()` whose persistence provider differs from the previous `start()`'s, reported in `client/state` and sent in `client/hello` from then on, and replaces `name`; `on_name_changed()` reports it. Off, `name` is always used and `CLIENT_NAME` is never read or written. |
| `product_name` | `std::optional<std::string>` | unset | Device product name; sent in `client/hello` only when set, cut to 64 bytes like `name` |
| `manufacturer` | `std::optional<std::string>` | unset | Manufacturer name (e.g., `"ESPHome"`); sent in `client/hello` only when set, cut to 64 bytes like `name` |
| `software_version` | `std::optional<std::string>` | unset | Software version string; sent in `client/hello` only when set, cut to 64 bytes like `name` |
| `mac_address` | `std::optional<std::string>` | auto-detected | MAC address of the network interface, lowercase colon-separated (e.g., `"aa:bb:cc:dd:ee:ff"`), sent in `client/hello`. Left unset, the library auto-detects it. ESP-IDF uses the default network interface (Wi-Fi or Ethernet). Host uses a best-effort from the active routable interface. Set explicitly to override (recommended on multi-homed hosts). |
| `pairing_code_out_channels` | `std::vector<SendspinPairingCodeChannel>` | `{}` | Where the device can emit a dynamic pairing code: `DISPLAY`, `SPEAKER`. Advertised as the descriptor's `out_channels`. Empty (or an empty `pairing_code_formats`) means the device cannot emit one, so `dynamic_pairing_code` is not advertised. |
| `pairing_code_formats` | `std::vector<SendspinPairingCodeFormat>` | `{}` | How the device can render a dynamic pairing code: `DIGITS` (six decimal digits), `QR_CODE` (a pairing token to render). Advertised as the descriptor's `formats`; the server picks one from this list. |
| `max_pairing_records` | `size_t` | `12` | Maximum number of long-term pairing records `RecordStore` retains, each costing about 123 B of internal RAM reserved at `start()`. See [Record capacity](#record-capacity). |
| `httpd_psram_stack` | `bool` | `false` | Allocate HTTP server task stack in PSRAM (ESP-IDF only) |
| `httpd_priority` | `unsigned` | `5` | FreeRTOS priority for the HTTP server task (ESP-IDF only) |
| `httpd_stack_size` | `size_t` | `4608` | HTTP server task stack size in bytes (ESP-IDF only). The task runs esp_http_server, receives frames into the inbound ring and runs queued sends. Like every task stack default here, it is derived in `tools/stack_usage/README.md`. Values below the default are clamped up to it with a warning. Raising it is allowed. |
| `websocket_priority` | `unsigned` | `5` | FreeRTOS priority for the WebSocket client task (ESP-IDF only) |
| `websocket_stack_size` | `size_t` | `4608` | esp_websocket_client task stack size in bytes (ESP-IDF only), the outbound connection's transport task. Derived as for `httpd_stack_size`. Values below the default are clamped up to it with a warning. Raising it is allowed. |
| `protocol_task_psram_stack` | `bool` | `false` | Allocate the protocol task (`SsProto`) stack in PSRAM (ESP-IDF only). The task never writes flash (the persistence provider runs on the main loop), so its stack may live in PSRAM; a consumer that already exposes `httpd_psram_stack` (ESPHome does) should pass this through beside it, which moves the largest library task stack out of internal RAM on a device with PSRAM. |
| `protocol_task_priority` | `unsigned` | `5` | FreeRTOS priority for the protocol task (ESP-IDF only). Defaults to the httpd task's priority, below the player's sync task. |
| `protocol_task_stack_size` | `size_t` | `7168` | Protocol task stack size in bytes (ESP-IDF only). Every Noise handshake (including the in-band re-handshake after pairing, with its X25519 crypto), the pairing exchange (CPace and SHA-512), the JSON parse, the role handlers and every send run on this task. Derived as for `httpd_stack_size`. Values below the default are clamped up to it with a warning. |
| `server_port` | `uint16_t` | `8928` | WebSocket server port |
| `accept_inbound_connections` | `bool` | `true` | Whether to run the WebSocket server that servers connect to. `false` leaves `connect_to()` as the only way a server reaches the client, for a client that dials one configured server and must not be reachable by any other; `server_port` is then unused. |
| `server_max_connections` | `uint8_t` | `4` | Maximum simultaneous WebSocket connections (one established, two unproven, and one spare so a surplus peer can be rejected with a goodbye); at most 7 on ESP, where a larger value is clamped |
| `httpd_ctrl_port` | `uint16_t` | `0` | ESP-IDF httpd control port; `0` uses `ESP_HTTPD_DEF_CTRL_PORT + 1` to avoid conflict with the web_server component |
| `time_burst_size` | `uint8_t` | `8` | Number of messages per time sync burst. Below `SendspinClientConfig::MIN_BURST_SIZE` (8) makes `start()` fail. |
| `time_burst_interval_ms` | `int64_t` | `9000` | Milliseconds from the start of one time sync burst to the start of the next. Each message waits for its reply at most `time_burst_interval_ms / (time_burst_size + 1)` (1000 by default), less once late ticks have eaten into the time left before the next burst, before the next is sent. A reply that does not arrive within its wait, or a message the connection does not send, ends the burst without a measurement (messaging.md "Clock Synchronization" feeds the filter only from a burst with every reply), and the next burst then starts after that wait rather than on its schedule, doubling with each such burst in a row until the schedule is sooner and back to one wait after a burst with every reply; a burst still running when the next starts ends there. At most `time_burst_size` or above `SendspinClientConfig::MAX_BURST_INTERVAL_MS` (9000) makes `start()` fail: a burst's first message waits for the main loop's high-performance grant, so a burst starts up to one `loop()` period late, and the cap leaves that a second under messaging.md "Clock Synchronization"'s 10-second spacing (`MAX_BURST_SPACING_MS`). |
| `liveness_timeout_ms` | `std::optional<int64_t>` | unset (`30000`) | Milliseconds of inbound silence before the established connection is dropped as dead, with a `restart` goodbye so a server that was only slow reconnects. Unset is three times `MAX_BURST_SPACING_MS`, tolerating two consecutive time bursts with no reply at any interval `start()` accepts. An explicit value below `time_burst_interval_ms` drops healthy connections. Set or derived, it is capped at `SendspinClientConfig::MAX_LIVENESS_TIMEOUT_MS` (30 minutes). `0` disables the check. |
| `inbound_ring_location` | `MemoryLocation` | `PREFER_EXTERNAL` | Memory placement for the shared inbound ring every admitted connection receives into (sized from the player's `audio_buffer_capacity`, the visualizer's `buffer_capacity`, one image per artwork channel in flight plus the artwork images that arrive behind a held audio chunk, and a baseline every configuration pays, which is also its floor, of two of the longest messages the enabled roles need in one piece: 131,152 bytes with the artwork role or a player whose advertised buffer reaches a Noise frame, 32,880 with neither and no larger visualizer message, two of the player's longest chunks in between; audio is decoded straight out of it) and each connection's fallback buffer, which holds a pre-admission message or a message longer than the ring takes. The sizing budgets the control messages and time replies that arrive while the oldest held audio chunk or visualizer frame, or an artwork part waiting for the decode thread to copy it, is out; an exhausted ring closes the connection ([The Inbound Ring](internals.md#the-inbound-ring)). `PREFER_EXTERNAL` tries SPIRAM first and falls back to internal RAM; `PREFER_INTERNAL` does the reverse. Use `PREFER_INTERNAL` on devices with slow PSRAM (e.g., plain ESP32) to avoid stuttering. ESP-IDF only; ignored on host. |
| `noise_buffer_location` | `MemoryLocation` | `PREFER_EXTERNAL` | Memory placement for the Noise transport's fragment reassembly buffer and the outbound send buffer every JSON message is serialized into. The reassembly buffer grows with the largest fragmented message received (a player audio chunk) and retains its capacity for the life of the connection, so keeping it in SPIRAM protects internal RAM. Independent of `inbound_ring_location` (which covers the inbound ring). ESP-IDF only; ignored on host. |
| `pairing_psk` | `std::optional<SendspinPsk>` | unset | A factory-provisioned Pairing PSK (32 bytes). Outranks a stored one and is never persisted; an all-zero key or the Sentinel PSK makes `start()` fail. Unset loads the stored one or generates and persists one on first boot. See [Pairing PSK](#pairing-psk). |
| `static_pairing_code` | `std::optional<std::string>` | unset | The device's static pairing code, exactly 8 decimal digits. The `static_pairing_code` method is advertised only when this is set and `dynamic_pairing_code` is not advertised. An invalid value makes `start()` fail. |
| `pairing_psk_locations` | `std::vector<std::string>` | `{}` | Where the operator can find the pairing token the device shipped with: any of `"device"`, `"leaflet"`, `"operator"`. Advertised as the informational `locations` hint on the `pairing_psk` descriptor in `client/hello`; empty omits the hint, see [The locations hint](#the-locations-hint). |
| `static_pairing_code_locations` | `std::vector<std::string>` | `{}` | Where the operator can find the static pairing code the device shipped with, same values as above. Advertised on the `static_pairing_code` descriptor in `client/hello`; empty omits the hint. |
| `application_roles` | `std::vector<SendspinApplicationRole>` | `{}` | Application-specific roles listed in `client/hello` `supported_roles` after the library's own, each with an optional support object sent as `"<role>_support"`. A malformed name, a repeated name, a support object that is not one JSON object meeting the rules in [Application-Specific Roles](#application-specific-roles), or a `client/hello` over 16384 bytes makes `start()` fail. |
| `json_arena_size` | `size_t` | `2048` | Size in bytes of a fixed internal-RAM scratch buffer that backs every JSON document the protocol task works with: the parse of each incoming protocol message and every message it builds, instead of PSRAM. Costs this many bytes of internal RAM permanently but removes PSRAM traffic from the protocol task on every message. The arena holds one document at a time: a parsed message is released before the reply it triggers (the `client/state` after a `server/activate`, a pairing reply, a re-handshake's second message) is built. The default covers one steady-state protocol message, including the FLAC stream-start header; a document larger than the budget on its own, such as a large track-metadata message or a `client/hello` carrying large [application support objects](#application-specific-roles), falls back to the platform heap, PSRAM where present (a metadata message arrives once per song, a hello once per connection). That holds on a 32-bit target, where ArduinoJson allocates each variant pool as one 1,024-byte block. Every freed block is wiped, so a document that held key material leaves none behind. Set to `0` to send every document to PSRAM. On host there is no PSRAM distinction, so the arena is just a fixed scratch buffer, and since a variant pool alone is 4 KB there, the default fits no document's pool on host. |
| `message_trace` | `SendspinMessageTraceFn` | empty | Only in a build with `SENDSPIN_ENABLE_MESSAGE_TRACE` (host only): called with every protocol message's plaintext, on the protocol task. See [Message trace (host only)](#message-trace-host-only). |

---

### PlayerRoleConfig

Configuration passed to `client.add_player()`.

| Field | Type | Default | Description |
|---|---|---|---|
| `audio_formats` | `std::vector<AudioSupportedFormatObject>` | `{}` | Audio formats the player supports, in priority order; advertised to the server during the hello handshake. Each `stream/start` must name one of them (`bit_depth` aside for Opus), and a FLAC one carry a STREAMINFO that describes it (a narrower depth in the same whole bytes counts); the player refuses any other and ends the stream it would have replaced. Must list at least one `FLAC` or `PCM` entry, the codecs every server supports; `OPUS` may be listed in addition when the build has the Opus decoder (`SENDSPIN_ENABLE_OPUS`). Every entry needs 1 to 8 `channels` (1 or 2 for `OPUS`) and a `sample_rate` (8000, 12000, 16000, 24000, or 48000 for `OPUS`), and a `FLAC` or `PCM` entry a `bit_depth` of 1 to 32. `start()` fails and logs otherwise. |
| `audio_buffer_capacity` | `size_t` | `1000000` | Bytes of the shared inbound ring the player may hold as encoded audio (its quota; the ring is sized to include it). Each chunk is charged its stored size, so the client advertises the share that holds encoded frames at the smallest chunk size (2/3 of it) to the server; a server filling that share with frames under 144 bytes overruns the quota, and the excess is dropped with a warning. The advertised value is at most the ring's largest item so that any single chunk the server may send fits (623,808 bytes with the default ring, below the 666,666-byte share). The ring also holds the traffic that arrives while the oldest chunk is held (`derive_inbound_ring_bytes()` in `src/inbound_ring.h`), so the default quota yields a 1,247,696-byte ring; a visualizer's frame rate and the artwork channels' images add to it (1,646,768 bytes with one 128 KB artwork channel). Larger buffers absorb more jitter at the cost of memory. While the oldest chunk is held, the control messages and time replies have only that pass-through allowance; a sync task stalled in `on_audio_output()` or a server far over the advertised buffer can exhaust it, and an exhausted ring closes the connection with "ring pinned behind held items" ([The Inbound Ring](internals.md#the-inbound-ring)). |
| `fixed_delay_us` | `int32_t` | `0` | Fixed platform-level delay offset in microseconds (e.g., a known I2S pipeline delay). Applied on top of the user-adjustable output delay. |
| `initial_output_delay_ms` | `uint16_t` | `0` | Initial value for the user-adjustable output delay in milliseconds. Overridden by the persisted value if a `SendspinPersistenceProvider` is set. A value over 5000 is clamped to 5000, as `update_output_delay()` does. |
| `multichannel_group_adjustable` | `bool` | `false` | Lets servers set the player's multichannel group with `set_multichannel_group` (roles/player/v1.md "Multichannel Groups"). The player must keep the group across reboots, so the command is offered only while a persistence provider is set. The group is then persisted under `persistence_keys::MULTICHANNEL_GROUP`. A `start()` whose persistence provider differs from the previous `start()`'s reads the group stored there, where a stored removal (no speakers) removes the group, or stores the current group in a provider that holds none; a `start()` with the same provider as the previous one keeps the current group, also when its write was rejected; a group `update_multichannel_group()` sets while the client is stopped wins over the stored one. It is reported in `client/state`; `on_multichannel_group_changed()` reports a server's change after the attempt to persist it, and of the groups servers set between two `loop()` calls only the last is written, `stop()` writing one still pending, as does destroying a running client, which reports it to no listener. The command is offered only where the player role is active, and a client that holds a pairing record offers it only to paired servers; a `set_multichannel_group` is taken only from a connection whose latest `client/state` listed it and that is still offered it, and any other is ignored unread. A taken one closes the connection on an id that is not 43 base64url characters or a value outside its limits anywhere in the group, and is otherwise ignored when it is malformed or its name or a channel is not UTF-8 or holds a control character other than `\b`, `\f`, `\n`, `\r` and `\t`; a stored group that fails those checks counts as none stored, so the player keeps the group it has and stores it there. Off, the player reports only a group `update_multichannel_group()` sets, and `MULTICHANNEL_GROUP` is never read or written. |
| `extra_startup_silence_ms` | `uint16_t` | `50` | Extra silence inserted at stream start, after the first playback notification and before the first decoded chunk reaches the sink. Added on top of the initial-sync priming silence to give the decode pipeline more slack to stay ahead of the sink, preventing the initial-playback stutter caused by the decoder briefly falling behind. Larger values trade a longer startup delay for more underflow protection; set to `0` to disable. |
| `required_lead_time_ms` | `std::optional<uint16_t>` | unset (`150` with the default startup silence) | Startup lead in milliseconds reported to the server as `required_lead_time_ms`, measured from the server's transmission of a `stream/start` or `stream/clear` to the playback timestamp of the first chunk that can be played in full. Unset reports what the pipeline itself spends: the sync task's 25 ms priming silence, the configured `extra_startup_silence_ms`, and a 75 ms allowance for codec init, the first decode and the audio backend. Set it for an output with more startup latency than that allowance; a value below what the pipeline spends is raised to it. The server treats it as a hint and may give less lead, except for a `stream/clear` with `from_timestamp`. While a stream runs it must also cover the audio the output buffers past `on_audio_output()`, which such a clear cannot recall (roles/player/v1.md "Timing parameters"). |
| `min_buffer_ms` | `uint16_t` | `500` | Ongoing buffer duration in milliseconds reported to the server as `min_buffer_ms`: how much audio the player wants held ahead of playback during a stream to absorb network jitter and decode timing variance. Mostly relevant for live streams. The audio it represents must fit `audio_buffer_capacity` at the highest-bitrate entry in `audio_formats`. At most 5000 (roles/player/v1.md "client/state player object"); `start()` fails and logs over it. |
| `psram_stack` | `bool` | `false` | Allocate sync/decode task stack in PSRAM (ESP-IDF only) |
| `priority` | `unsigned` | `6` | FreeRTOS priority for the sync/decode task (ESP-IDF only). The default value, `6`, is one above the default `httpd_priority` (`5`). If you customize priorities, keep this above `httpd_priority` so the HTTP server task cannot starve the decoder during the initial burst of encoded audio that fills the buffer at stream start. |
| `decode_buffer_location` | `MemoryLocation` | `PREFER_EXTERNAL` | Memory placement preference for the decode transfer buffer. `PREFER_EXTERNAL` tries SPIRAM first and falls back to internal RAM; `PREFER_INTERNAL` does the reverse. ESP-IDF only; ignored on host. |

Each entry in `audio_formats` is an `AudioSupportedFormatObject`:

| Field | Type | Description |
|---|---|---|
| `codec` | `SendspinCodecFormat` | Audio codec (`FLAC`, `OPUS`, or `PCM`) |
| `channels` | `uint8_t` | Number of audio channels, 1 to 8 (1 or 2 for `OPUS`) |
| `sample_rate` | `uint32_t` | Sample rate in Hz |
| `bit_depth` | `uint8_t` | Bits per sample |

---

### MetadataRoleConfig

Configuration passed to `client.add_metadata()`, which defaults it.

| Field | Type | Default | Description |
|---|---|---|---|
| `title`, `artist`, `album_artist`, `album`, `artwork_url` | `bool` | `true` | Whether to keep that text field of `TrackMetadata`. A field set `false` is dropped as each state is parsed and reaches the listener as `nullopt`; `year`, `track` and `progress` are always kept. Each kept field costs its cap (255 bytes, 2048 for `artwork_url`) in each of the three text blocks that carry states from the protocol task to the main loop, allocated by `start()`. With every field kept that is 9,204 bytes of blocks; with `{.artwork_url = false}`, 3,060. `start()` fails, logged, when the blocks cannot be allocated. |
| `buffer_location` | `MemoryLocation` | `PREFER_EXTERNAL` | Memory placement preference for the text blocks. `PREFER_EXTERNAL` tries SPIRAM first and falls back to internal RAM; `PREFER_INTERNAL` does the reverse. ESP-IDF only; ignored on host. |

---

### ArtworkRoleConfig

Configuration passed to `client.add_artwork()`.

| Field | Type | Default | Description |
|---|---|---|---|
| `preferred_formats` | `std::vector<ImageSlotPreference>` | `{}` | Image slot preferences advertised to the server during the hello handshake. Each entry declares an image source, format, and resolution; the slot/channel number is the entry's index in this vector. |
| `psram_stack` | `bool` | `false` | Allocate decode thread stack in PSRAM (ESP-IDF only) |
| `priority` | `unsigned` | `2` | FreeRTOS priority for the decode thread (ESP-IDF only) |

Each entry in `preferred_formats` is an `ImageSlotPreference`. The slot/channel number is the entry's index in `preferred_formats` (first entry is slot 0), so entries are declared in slot order:

| Field | Type | Description |
|---|---|---|
| `source` | `SendspinImageSource` | Image source (`ALBUM` or `ARTIST`) |
| `format` | `SendspinImageFormat` | Image format (`JPEG` or `PNG`) |
| `width` | `uint16_t` | Desired image width in pixels |
| `height` | `uint16_t` | Desired image height in pixels |
| `require_frame_done` | `bool` | Opt-in back-pressure gate (default `false`). When set, the role delivers at most one un-acked frame or clear at a time for this slot; the consumer must call `ArtworkRole::frame_done(slot)` to release the gate. See [ArtworkRoleListener](#artworkrolelistener). |
| `display_offset_ms` | `int32_t` | Shifts the display deadline (default `0`). Positive fires `on_image_display()` earlier (mirroring `PlayerRoleConfig::fixed_delay_us`), negative delays it; lets a cross-fade straddle the track boundary. |
| `max_image_bytes` | `uint32_t` | Largest encoded image this channel holds, in bytes (default 128 KiB). A larger image is refused: the transfer is followed to its end with its bytes dropped and the channel keeps what it was showing. The role holds one assembly buffer of this size per configured channel from `start()` to `stop()`, which an image waits in while a `require_frame_done` channel's last delivery is un-acked, and the inbound ring reserves one image of this size per channel in flight, sent in parts of at least 4,096 bytes (the reference server sends maximal parts of 65,517 bytes): the quota charges each part its stored size, so an image split into smaller parts can exceed it and is dropped while the decode thread is busy. That quota is one image: a second image for the channel arriving behind a complete one still queued while the decode thread is inside a long `on_image_decode()` is dropped, and the channel keeps its current image until the server's next one. A third image arriving while `on_image_decode()` is still inside the first one is dropped the same way, but with no hold window of 30 s or more (artwork alone, or a visualizer holding under 30 s) its refused parts stay pinned behind the queued image, so a stall long enough for time replies and state to arrive behind them can exhaust the ring and close the connection; that takes a callback blocked for about two image cadences or track skips faster than the ring's budget. `0` holds nothing at all. |

---

### VisualizerRoleConfig

Configuration passed to `client.add_visualizer()`.

| Field | Type | Default | Description |
|---|---|--|---|
| `support` | `VisualizerSupportObject` | - | Visualizer capabilities advertised to the server during the hello handshake |
| `stream` | `VisualizerStreamConfig` | - | Stream configuration reported to the server in `client/state` |
| `psram_stack` | `bool` | `false` | Allocate drain thread stack in PSRAM (ESP-IDF only) |
| `display_offset_ms` | `int32_t` | `0` | Fires the data callbacks this far ahead of each frame's display time (negative delays them), for a consumer's own render latency. The callbacks' `client_timestamp` stays the display time. |
| `priority` | `unsigned` | `2` | FreeRTOS priority for the drain thread (ESP-IDF only) |

`VisualizerSupportObject` fields:

| Field | Type | Description |
|---|---|---|
| `buffer_capacity` | `size_t` | Bytes of the shared inbound ring the visualizer may hold (its quota; the ring is sized to include it). Per-item overhead means only ~1/7 holds wire data at the smallest frame size; the client advertises that effective capacity to the server. The advertised value is at most the ring's largest item so that any single chunk the server may send fits, which a seventh of the quota always is. Below 70 bytes (the smallest budget that advertises one frame) the role refuses to start. The ring's pass-through budget assumes the server fills this quota at `rate_max`, the shortest the oldest frame is held; a sparser stream (a few beats a second) holds it longer and pins more traffic behind it than budgeted, which exhausts the ring and closes the connection with "ring pinned behind held items" ([The Inbound Ring](internals.md#the-inbound-ring)) |

`VisualizerStreamConfig` fields:

| Field | Type | Description |
|---|---|---|
| `types` | `std::vector<VisualizerDataType>` | Data stream types to receive (`BEAT`, `LOUDNESS`, `F_PEAK`, `SPECTRUM`, `PEAK`); may be empty to request none. A type a stream serves outside them is dropped |
| `rate_max` | `uint16_t` | Maximum periodic frames per second; set to the display refresh rate. Must be positive when `types` is non-empty, or `SendspinClient::start()` fails |
| `spectrum` | `std::optional<VisualizerSpectrumConfig>` | Spectrum analysis parameters; required when `SPECTRUM` is in `types`, or `SendspinClient::start()` fails |

`VisualizerSpectrumConfig` fields:

| Field | Type | Description |
|---|---|---|
| `n_disp_bins` | `uint8_t` | Number of frequency bins to receive, at least 1; `start()` reserves this many for `on_spectrum_bins()`. A stream that serves another bin count, `scale` or frequency range drops its spectrum frames |
| `scale` | `VisualizerSpectrumScale` | Frequency scale (`MEL`, `LOG`, or `LIN`) |
| `f_min` | `uint16_t` | Minimum frequency in Hz, below `f_max` |
| `f_max` | `uint16_t` | Maximum frequency in Hz |

A `spectrum` outside these limits makes `SendspinClient::start()` fail even without `SPECTRUM` in `types`, since `client/state` reports it either way.

### SourceRoleConfig

Configuration passed to `client.add_source()`. A value that breaks any rule below logs at ERROR and leaves the role inert, neither advertised nor streaming; values are never clamped.

| Field | Type | Default | Description |
|---|---|---|---|
| `codec` | `SendspinCodecFormat` | `PCM` | `PCM` sends the capture bytes untouched; `FLAC` encodes each chunk losslessly into one FLAC frame; `OPUS` encodes each chunk into one CELT-only Opus packet (needs `SENDSPIN_ENABLE_OPUS`). `FLAC` costs the micro-flac encoder (about 2 KB) and a chunk of scratch. `OPUS` costs that FLAC encoder too (its fallback), plus the encoder state and a micro-opus scratch arena for the source task (`CONFIG_OPUS_PSEUDOSTACK_SIZE`: by default about 57 KB in fixed point and 120 KB in floating point, PSRAM-preferring, allocated before the first Opus chunk is encoded), separate from the one the player's sync task holds. |
| `sample_rate` | `uint32_t` | `48000` | Capture rate in Hz, more than 0. `OPUS` takes 8000, 12000, 16000, 24000, or 48000. |
| `channels` | `uint8_t` | `2` | Capture channel count, 1 to 8 (1 or 2 for `OPUS`) |
| `bit_depth` | `uint8_t` | `16` | 16, 24 (3 packed bytes), or 32; `OPUS` takes 16 |
| `chunk_duration_ms` | `uint32_t` | `20` | Audio per chunk, 5 to 150 ms; one chunk with its header must fit one Noise transport message. `FLAC` needs at least 16 frames a chunk, and its worst-case frame, a little over the PCM, must fit too. `OPUS` takes 5, 10, 20, 40, or 60. |
| `capture_buffer_ms` | `uint32_t` | `500` | More than 0 ms; about the longest network stall the stream rides out without a gap; a longer one resumes from live capture. A single write must fit in just under 5/8 of it. |
| `opus_bitrate` | `uint32_t` | `128000` | Opus bitrate in bit/s, 500 to 512000; ignored for `PCM` and `FLAC` |
| `opus_complexity` | `uint8_t` | `2` | Opus encoder complexity, at most 10; ignored for `PCM` and `FLAC` |
| `line_sense` | `bool` | `false` | Deprecated and ignored; every source reports its signal (see `SourceRole::set_signal()`). Removed in v0.12.0. |
| `buffer_location` | `MemoryLocation` | `PREFER_EXTERNAL` | Placement of the capture buffer, the chunk buffer and a `FLAC` or `OPUS` encoder's chunk scratch (ESP-IDF only) |
| `priority` | `unsigned` | `3` | FreeRTOS priority for the source task, below the protocol and httpd tasks (ESP-IDF only) |
| `psram_stack` | `bool` | `false` | Allocate the source task stack in PSRAM (ESP-IDF only) |
| `name_adjustable` | `bool` | `false` | Lets servers name the input with `set_name` (roles/source/v1.md "Input name"). The source must keep the name across reboots, so the command is offered only while a persistence provider is set. The name is then persisted under `persistence_keys::SOURCE_NAME`. A `start()` whose persistence provider differs from the previous `start()`'s reads the name stored there, or stores the current name in a provider that holds none; a `start()` with the same provider as the previous one keeps the current name, also when its write was rejected; a name `update_name()` sets while the client is stopped wins over the stored one. It is reported in `client/state`; `SourceRoleListener::on_input_name_changed()` reports a server's change after the attempt to persist it, and of the names servers set between two `loop()` calls only the last is written, `stop()` writing one still pending, as does destroying a running client, which reports it to no listener. The command is offered only where the source role is active, and a client that holds a pairing record offers it only to paired servers; a `set_name` is taken only from a connection whose latest `client/state` listed it and that is still offered it, and any other is ignored unread. A taken one closes the connection on a name over 64 bytes, and is ignored when the name is not UTF-8 or holds a control character other than `\b`, `\f`, `\n`, `\r` and `\t`; `update_name()` refuses such a name, and a stored one loads as absent. Off, the source reports only a name `update_name()` sets, and `SOURCE_NAME` is never read or written. |

The capture buffer and an encoder's chunk scratch are allocated by the first `start()` and kept until the client is destroyed, since the capture thread may write at any time; the FLAC encoder itself is created by `add_source()`. The chunk buffer, which holds a few chunks for the protocol task to send, lives from each `start()` to its `stop()`.

---

## Enums Reference

### SendspinPairAbortReason

| Value | Description |
|---|---|
| `ATTEMPT_TIMEOUT` | Pairing timed out waiting for the next step |
| `CONCURRENT_ATTEMPT` | The server rejected pairing because another pairing is in progress |
| `METHOD_NOT_SUPPORTED` | The proposed pairing method is not supported by the client |
| `PAIRING_CODE_MISMATCH` | The pairing code entered does not match the one this client emitted |
| `USER_CANCELLED` | The pairing was cancelled by the user: by the server, or locally by `cancel_pairing_window()` while an attempt was waiting for the gesture |
| `UNKNOWN` | Unrecognized abort reason from the server, or a client-local protocol error (which also closes the connection) |

Delivered via `SendspinClientListener::on_pairing_aborted`. An activation naming a pairing
method or format the client does not offer is answered with a `pair/abort` carrying
`method_not_supported` and no listener callback at all; the connection stays open.

### SendspinPairingCodeChannel

| Value | Description |
|---|---|
| `DISPLAY` | The code is shown on a display |
| `SPEAKER` | The code is spoken, not tone-encoded |

Listed in `SendspinClientConfig::pairing_code_out_channels` and advertised as the
`dynamic_pairing_code` descriptor's `out_channels`.

### SendspinPairingCodeFormat

| Value | Description |
|---|---|
| `DIGITS` | Six decimal digits the operator types into the server |
| `QR_CODE` | A pairing token the operator scans from a rendered QR code |

Listed in `SendspinClientConfig::pairing_code_formats` and advertised as the
`dynamic_pairing_code` descriptor's `formats`; the server picks one of them and the chosen
format arrives as the `format` argument of `on_pairing_code`.

### SendspinCodecFormat

| Value | Description |
|---|---|
| `FLAC` | FLAC lossless audio; decodable by the player role and encodable by the source role |
| `OPUS` | Opus lossy audio; decodable, and encodable by the source role, only in a build with `SENDSPIN_ENABLE_OPUS` |
| `PCM` | Raw PCM audio |
| `UNSUPPORTED` | Unsupported codec |

### SendspinControllerCommand

| Value | Description |
|---|---|
| `PLAY` | Start playback |
| `PAUSE` | Pause playback |
| `STOP` | Stop playback |
| `NEXT` | Skip to next track |
| `PREVIOUS` | Skip to previous track |
| `VOLUME` | Set volume (pass value via the `volume` field) |
| `MUTE` | Set mute state (pass value via the `muted` field) |
| `REPEAT_OFF` | Disable repeat |
| `REPEAT_ONE` | Repeat current track |
| `REPEAT_ALL` | Repeat all tracks |
| `SHUFFLE` | Enable shuffle |
| `UNSHUFFLE` | Disable shuffle |
| `SWITCH` | Switch source |
| `SEEK` | Seek to an absolute position (pass value via the `position_ms` field) |
| `SEEK_RELATIVE` | Seek by a signed offset from the current position (pass value via the `offset_ms` field) |

### SendspinPlayerCommand

| Value | Description |
|---|---|
| `VOLUME` | Volume adjustment from the server |
| `MUTE` | Mute state change from the server |
| `SET_OUTPUT_DELAY` | Output delay adjustment from the server |
| `SET_MULTICHANNEL_GROUP` | Multichannel group set or removed by the server |

These represent commands the server can send to the player. The player advertises which commands it supports. `VOLUME` and `MUTE` are advertised unless disabled with `player.set_volume_adjustable(false)` / `player.set_mute_adjustable(false)`; enable `SET_OUTPUT_DELAY` with `player.set_output_delay_adjustable(true)`, and `SET_MULTICHANNEL_GROUP` with `PlayerRoleConfig::multichannel_group_adjustable`, offered only while a persistence provider is set. An unpaired session is offered neither while the client holds a pairing record.

### SendspinGoodbyeReason

| Value | Description |
|---|---|
| `ANOTHER_SERVER` | Disconnecting to connect to another server |
| `SHUTDOWN` | Device is shutting down |
| `RESTART` | Device is restarting |
| `USER_REQUEST` | User requested disconnect |
| `UNAUTHORIZED` | Server declared activities or roles the session does not permit, or its pairing record was revoked |
| `PAIRING_REQUIRED` | Server requested playback but the client requires pairing first |
| `CONCURRENT_ATTEMPT` | Incoming connection rejected because another is already admitted. Distinct from the same-named `SendspinPairAbortReason`, which is specific to pairing |
| `UNPAIRED` | Server unpaired this device via `server/unpair` |

### SendspinPlaybackState

| Value | Description |
|---|---|
| `PLAYING` | Audio is playing |
| `STOPPED` | Audio is stopped |

### SendspinRepeatMode

| Value | Description |
|---|---|
| `OFF` | Repeat disabled |
| `ONE` | Repeat current track |
| `ALL` | Repeat all tracks |

### SendspinImageFormat

| Value | Description |
|---|---|
| `JPEG` | JPEG image |
| `PNG` | PNG image |

### SendspinImageSource

| Value | Description |
|---|---|
| `ALBUM` | Album artwork |
| `ARTIST` | Artist image |
| `NONE` | No image source |

### VisualizerDataType

| Value | Description |
|---|---|
| `BEAT` | Musical beat events from tempo/beat tracking |
| `LOUDNESS` | Overall loudness level |
| `F_PEAK` | Dominant frequency and its amplitude |
| `SPECTRUM` | Full frequency spectrum bins |
| `PEAK` | Energy onset (transient) events |

### VisualizerSpectrumScale

| Value | Description |
|---|---|
| `MEL` | Mel scale (perceptual) |
| `LOG` | Logarithmic scale |
| `LIN` | Linear scale |

### SourceSignal

| Value | Description |
|---|---|
| `PRESENT` | Audio signal detected on the capture input |
| `ABSENT` | No audio signal on the capture input |

Reported with `SourceRole::set_signal()`, and `ABSENT` until it is first called.

### LogLevel

| Value | Description |
|---|---|
| `NONE` | No logging |
| `ERROR` | Errors only |
| `WARN` | Warnings and above |
| `INFO` | Informational and above (default) |
| `DEBUG` | Debug and above |
| `VERBOSE` | All messages |

Set with `SendspinClient::set_log_level()`. Only affects host builds; ESP-IDF builds use the ESP log level system.

### MemoryLocation

| Value | Description |
|---|---|
| `PREFER_EXTERNAL` | Prefer SPIRAM, fall back to internal RAM (ESP-IDF only) |
| `PREFER_INTERNAL` | Prefer internal RAM, fall back to SPIRAM (ESP-IDF only) |

Used by `SendspinClientConfig::inbound_ring_location` to control where the shared inbound ring and the per-connection fallback buffers are allocated, by `SendspinClientConfig::noise_buffer_location` to control where the Noise transport's fragment reassembly and send buffers are allocated, by `PlayerRoleConfig::decode_buffer_location` to control where the player's decode transfer buffer is allocated, by `MetadataRoleConfig::buffer_location` to control where the metadata role's text blocks are allocated, and by `SourceRoleConfig::buffer_location` to control where the source's capture and chunk buffers are allocated. Ignored on host platforms (no internal/external distinction).
