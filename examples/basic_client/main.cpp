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

/// @file Host example application for sendspin-cpp.
///
/// Runs a SendspinClient on the host computer, listening for incoming
/// connections from a Sendspin server on the configured port. When built with mDNS
/// support (dns_sd.h available), advertises via mDNS so Sendspin servers
/// can discover and connect automatically; otherwise the user must connect
/// manually with `-u ws://<server-host>:<port>/<path>`.
///
/// Usage: ./basic_client [options] [name]
///   name:  Optional friendly name (default: "Basic Client")
///
/// Options:
///   -u URL    Connect to a WebSocket URL (e.g. ws://192.168.1.10:8928/sendspin)
///   -p PORT   Listen on PORT (default: 8928)
///   -s CODE   Offer the static pairing code CODE (8 digits) instead of the dynamic one
///   -a        Enable unpaired access, so a server can stream without pairing first
///   -F        The server cannot set the volume, which starts at full scale
///   -M        The server cannot set the mute state
///   -l LEVEL  Set log level: none, error, warn, info (default), debug, verbose
///   -v        Verbose logging (same as -l verbose)
///   -q        Quiet logging (same as -l error)
///   -h        Show usage

#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/controller_role.h"
#include "sendspin/metadata_role.h"
#include "sendspin/player_role.h"
#include "sendspin/types.h"
#include "file_persistence_provider.h"
#include "terminal_text.h"
// The audio sink exists to feed the player, so it follows the player's compile gate as well as
// PortAudio's availability.
#if defined(SENDSPIN_HAS_PORTAUDIO) && defined(SENDSPIN_ENABLE_PLAYER)
#define BASIC_CLIENT_HAS_AUDIO_SINK
#endif
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
#include "portaudio_sink.h"
#endif

#ifdef _WIN32
#include "win_getopt.h"
#include <conio.h>  // _kbhit, _getch
#else
#include <getopt.h>
#endif

#ifdef SENDSPIN_HAS_MDNS
// IWYU pragma: begin_keep
// The include-what-you-use checker misattributes arpa/inet.h's htons/ntohs/htonl/ntohl to
// macOS libc++'s private headers when analyzed on a macOS host toolchain; arpa/inet.h is
// still the correct, portable header on both macOS and Linux CI.
#include <arpa/inet.h>
// IWYU pragma: end_keep
#include <dns_sd.h>
#endif

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

using namespace sendspin;

static constexpr uint16_t DEFAULT_SENDSPIN_PORT = SendspinClientConfig::DEFAULT_SERVER_PORT;
static const char* SENDSPIN_PATH = "/sendspin";

// Tracks total audio bytes received (used when PortAudio is unavailable)
#if defined(SENDSPIN_ENABLE_PLAYER) && !defined(BASIC_CLIENT_HAS_AUDIO_SINK)
static size_t null_audio_total_bytes = 0;
#endif

#ifdef SENDSPIN_HAS_MDNS
// Manages mDNS service advertisement via dns_sd.h
class MdnsAdvertiser {
public:
    ~MdnsAdvertiser() {
        stop();
    }

    bool start(const std::string& name, uint16_t port, const std::string& path) {
        // Build TXT record with path and name keys
        TXTRecordRef txt;
        TXTRecordCreate(&txt, 0, nullptr);
        TXTRecordSetValue(&txt, "path", static_cast<uint8_t>(path.size()), path.c_str());
        TXTRecordSetValue(&txt, "name", static_cast<uint8_t>(name.size()), name.c_str());

        DNSServiceErrorType err = DNSServiceRegister(
            &service_ref_,
            0,                    // flags
            0,                    // interface index (0 = all)
            name.c_str(),         // service name
            "_sendspin._tcp",     // service type
            nullptr,              // domain (default)
            nullptr,              // host (default)
            htons(port),          // port (network byte order)
            TXTRecordGetLength(&txt),
            TXTRecordGetBytesPtr(&txt),
            nullptr,              // callback (not needed for simple registration)
            nullptr               // context
        );

        TXTRecordDeallocate(&txt);

        if (err != kDNSServiceErr_NoError) {
            fprintf(stderr, "Failed to register mDNS service: error %d\n", err);
            return false;
        }

        fprintf(stderr, "mDNS: Advertising _sendspin._tcp on port %u (name: %s)\n", port,
                name.c_str());
        return true;
    }

    void stop() {
        if (service_ref_ != nullptr) {
            DNSServiceRefDeallocate(service_ref_);
            service_ref_ = nullptr;
            fprintf(stderr, "mDNS: Service advertisement stopped\n");
        }
    }

private:
    DNSServiceRef service_ref_{nullptr};
};
#endif  // SENDSPIN_HAS_MDNS

static std::atomic<bool> running{true};

/// The pairing-window gesture and its cancellation, relayed from a signal handler: SIGUSR1 opens
/// the window pairing.md "Pairing Window" gates every pairing-code attempt on, SIGUSR2
/// closes it. A headless example has no button to press, and a flag is the one thing a signal
/// handler may safely set. Windows has no SIGUSR1/SIGUSR2, so console keys polled by the main
/// loop stand in for them.
static std::atomic<bool> window_gesture{false};
static std::atomic<bool> window_cancel{false};

static void signal_handler(int /*sig*/) {
    running.store(false);
}

#ifdef _WIN32
static constexpr const char* WINDOW_GESTURE_HOW = "press 'p' in this console";
static constexpr const char* WINDOW_CANCEL_HOW = "'c'";

static void poll_window_keys() {
    while (_kbhit() != 0) {
        const int key = _getch();
        if (key == 'p') {
            window_gesture.store(true);
        } else if (key == 'c') {
            window_cancel.store(true);
        }
    }
}
#else
static constexpr const char* WINDOW_GESTURE_HOW = "send SIGUSR1 to this process";
static constexpr const char* WINDOW_CANCEL_HOW = "SIGUSR2";

static void window_signal_handler(int sig) {
    if (sig == SIGUSR1) {
        window_gesture.store(true);
    } else {
        window_cancel.store(true);
    }
}

static void poll_window_keys() {}
#endif

static void print_usage(const char* prog) {
    fprintf(stderr, "Usage: %s [options] [name]\n", prog);
    fprintf(stderr, "  name          Friendly name (default: \"Basic Client\")\n\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -u URL        Connect to a WebSocket URL (e.g. ws://192.168.1.10:8928/sendspin)\n");
    fprintf(stderr, "  -p PORT       Listen on PORT (default: %u)\n", DEFAULT_SENDSPIN_PORT);
    fprintf(stderr, "  -s CODE       Offer the static pairing code CODE (8 digits) instead of\n");
    fprintf(stderr, "                the dynamic one\n");
    fprintf(stderr, "  -a            Enable unpaired access, so a server can stream without\n");
    fprintf(stderr, "                pairing first\n");
    fprintf(stderr, "  -F            The server cannot set the volume, which starts at full scale\n");
    fprintf(stderr, "  -M            The server cannot set the mute state\n");
    fprintf(stderr, "  -l LEVEL      Log level: none, error, warn, info (default), debug, verbose\n");
    fprintf(stderr, "  -v            Verbose logging (same as -l verbose)\n");
    fprintf(stderr, "  -q            Quiet logging (same as -l error)\n");
    fprintf(stderr, "  -h            Show this help\n\n");
    fprintf(stderr, "Pairing with either code waits for the pairing-window gesture: %s\n",
            WINDOW_GESTURE_HOW);
    fprintf(stderr, "(%s cancels it).\n", WINDOW_CANCEL_HOW);
}

static bool parse_log_level(const char* str, LogLevel& level) {
    if (strcmp(str, "none") == 0) { level = LogLevel::NONE; return true; }
    if (strcmp(str, "error") == 0) { level = LogLevel::ERROR; return true; }
    if (strcmp(str, "warn") == 0) { level = LogLevel::WARN; return true; }
    if (strcmp(str, "info") == 0) { level = LogLevel::INFO; return true; }
    if (strcmp(str, "debug") == 0) { level = LogLevel::DEBUG; return true; }
    if (strcmp(str, "verbose") == 0) { level = LogLevel::VERBOSE; return true; }
    return false;
}

static bool parse_port(const char* str, uint16_t& port) {
    char* end = nullptr;
    unsigned long value = strtoul(str, &end, 10);
    if (*str == '\0' || *end != '\0' || value == 0 || value > 65535UL) {
        return false;
    }
    port = static_cast<uint16_t>(value);
    return true;
}

int main(int argc, char* argv[]) {
    // Set up signal handler for clean shutdown
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
#ifndef _WIN32
    std::signal(SIGUSR1, window_signal_handler);
    std::signal(SIGUSR2, window_signal_handler);
#endif

    // Parse command line options
    LogLevel log_level = LogLevel::INFO;
    std::string connect_url;
    std::string static_pairing_code;
    bool unpaired_access = false;
    bool server_volume = true;
    bool server_mute = true;
    uint16_t server_port = DEFAULT_SENDSPIN_PORT;
    int opt;
    while ((opt = getopt(argc, argv, "u:p:s:aFMl:vqh")) != -1) {
        switch (opt) {
            case 'u':
                connect_url = optarg;
                break;
            case 's':
                static_pairing_code = optarg;
                if (static_pairing_code.size() != 8 ||
                    static_pairing_code.find_first_not_of("0123456789") != std::string::npos) {
                    fprintf(stderr, "Static pairing code must be exactly 8 digits: %s\n", optarg);
                    print_usage(argv[0]);
                    return 1;
                }
                break;
            case 'a':
                unpaired_access = true;
                break;
            case 'F':
                server_volume = false;
                break;
            case 'M':
                server_mute = false;
                break;
            case 'p':
                if (!parse_port(optarg, server_port)) {
                    fprintf(stderr, "Invalid port: %s\n", optarg);
                    print_usage(argv[0]);
                    return 1;
                }
                break;
            case 'l':
                if (!parse_log_level(optarg, log_level)) {
                    fprintf(stderr, "Unknown log level: %s\n", optarg);
                    print_usage(argv[0]);
                    return 1;
                }
                break;
            case 'v':
                log_level = LogLevel::VERBOSE;
                break;
            case 'q':
                log_level = LogLevel::ERROR;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    SendspinClient::set_log_level(log_level);

    // Optional name from remaining arguments
    std::string friendly_name = (optind < argc) ? argv[optind] : "Basic Client";

    // Configure the client
    SendspinClientConfig config;
    // client_id is derived from the static X25519 keypair; do not set it here.
    config.name = friendly_name;
    config.product_name = "sendspin-cpp host example";
    config.manufacturer = "sendspin-cpp";
    config.software_version = "0.1.0";
    config.server_port = server_port;
    if (static_pairing_code.empty()) {
        // The example prints the pairing code to the terminal, so the client can advertise the
        // dynamic_pairing_code method alongside the mandatory pairing_psk one. A terminal is a
        // display but cannot render a QR code, so only the digits format is offered.
        config.pairing_code_out_channels = {SendspinPairingCodeChannel::DISPLAY};
        config.pairing_code_formats = {SendspinPairingCodeFormat::DIGITS};
    } else {
        // A device offers at most one pairing-code method (messaging.md "client/hello"), and one
        // with an out-channel offers the dynamic code, so offering the static one means leaving
        // the out-channel unset. Every static_pairing_code attempt is gesture-gated
        // (pairing.md "Pairing Window"), which SIGUSR1 stands in for here.
        config.static_pairing_code = static_pairing_code;
        config.static_pairing_code_locations = {"device"};
    }

    // Create audio output and client
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
    PortAudioSink audio_sink;
#endif

    // Persist the static keypair (and pairing state) so client_id and pairing records survive
    // restarts. Path: $HOME/.sendspin.json (regenerated if the file is absent).
    const std::string persistence_path = FilePersistenceProvider::default_path(".sendspin.json");
    FilePersistenceProvider persistence_provider(persistence_path);

    SendspinClient client(std::move(config));
    client.set_persistence_provider(&persistence_provider);
    client.set_unpaired_access_enabled(unpaired_access);

    // Add roles
#ifdef SENDSPIN_ENABLE_PLAYER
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
    auto& player = client.add_player(std::move(player_config));
    player.set_output_delay_adjustable(true);
    player.set_volume_adjustable(server_volume);
    player.set_mute_adjustable(server_mute);
    if (!server_volume) {
        player.update_volume(100);
    }
#endif
#ifdef SENDSPIN_ENABLE_CONTROLLER
    // Added for its side effect: the client offers the role and accepts server/state for it.
    (void)client.add_controller();
#endif
#ifdef SENDSPIN_ENABLE_METADATA
    auto& metadata = client.add_metadata();
#endif

    // --- Listener implementations ---

#ifdef SENDSPIN_ENABLE_PLAYER
    struct BasicPlayerListener : PlayerRoleListener {
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
        PortAudioSink& sink;
        explicit BasicPlayerListener(PortAudioSink& s) : sink(s) {}
#endif

        // The sink opens its PortAudio stream in each write's format.
        size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& format,
                               uint32_t timeout_ms) override {
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
            return sink.write(pcm, format, timeout_ms);
#else
            (void)format;
            (void)timeout_ms;
            null_audio_total_bytes += pcm.size();
            return pcm.size();
#endif
        }

        void on_stream_start() override {
            fprintf(stderr, ">>> Stream started\n");
        }

        void on_stream_end() override {
            fprintf(stderr, ">>> Stream ended\n");
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
            sink.clear();
#endif
        }

#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
        void on_volume_changed(uint8_t vol) override { sink.set_volume(vol); }
        void on_mute_changed(bool muted) override { sink.set_muted(muted); }
#endif
    };
#endif

#ifdef SENDSPIN_ENABLE_METADATA
    struct BasicMetadataListener : MetadataRoleListener {
        explicit BasicMetadataListener(const SendspinClient& c) : client(c) {}
        const SendspinClient& client;

        void on_track_metadata(const TrackMetadata& md) override {
            // Nothing a server drives is shown during the pairing out-channel hold. The text is the
            // server's, so it is escaped before it reaches the terminal (terminal_text.h).
            if (md.title.has_value() && !this->client.is_output_held()) {
                const std::string artist =
                    sendspin_examples::escape_for_terminal(md.artist.value_or("Unknown"));
                const std::string title = sendspin_examples::escape_for_terminal(*md.title);
                fprintf(stderr, ">>> Metadata: %s - %s\n", artist.c_str(), title.c_str());
            }
        }
    };
#endif

    struct BasicClientListener : SendspinClientListener {
        void on_time_sync_updated(float error) override {
            if (SendspinClient::get_log_level() >= LogLevel::DEBUG) {
                fprintf(stderr, ">>> Time sync error: %.1f us\n", error);
            }
        }

        // Every server string is escaped before it reaches the terminal (terminal_text.h).
        void on_pairing_attempt(std::string_view server_id) override {
            fprintf(stderr, ">>> Pairing started with server: %s\n",
                    sendspin_examples::escape_for_terminal(server_id).c_str());
        }

        void on_paired(std::string_view server_id) override {
            fprintf(stderr, ">>> Pairing succeeded with server: %s\n",
                    sendspin_examples::escape_for_terminal(server_id).c_str());
            fprintf(stderr, "    Long-term record stored. Future connections from this server\n");
            fprintf(stderr, "    will be paired sessions.\n");
        }

        void on_pairing_aborted(std::string_view server_id,
                                SendspinPairAbortReason reason) override {
            fprintf(stderr, ">>> Pairing failed with server: %s (reason %d)\n",
                    sendspin_examples::escape_for_terminal(server_id).c_str(),
                    static_cast<int>(reason));
        }

        void on_pairing_code(std::string_view code, SendspinPairingCodeFormat format) override {
            if (format == SendspinPairingCodeFormat::QR_CODE) {
                // This example never offers qr_code (a terminal cannot render one), so a server
                // can only select digits.
                fprintf(stderr, "\n>>> Pairing token: %.*s\n", static_cast<int>(code.size()),
                        code.data());
                fprintf(stderr, "    Scan or paste this into the server to finish pairing.\n\n");
                return;
            }
            // pairing.md "Pairing Code Presentation" asks for a 3-3 grouping; the separator is
            // presentation only and never part of the code the operator types.
            const std::string_view first = code.substr(0, 3);
            const std::string_view second = code.substr(3);
            fprintf(stderr, "\n>>> Pairing code: %.*s-%.*s\n", static_cast<int>(first.size()),
                    first.data(), static_cast<int>(second.size()), second.data());
            fprintf(stderr, "    Enter this code on the server to finish pairing.\n\n");
        }

        void on_clear_pairing_code() override {
            fprintf(stderr, ">>> Pairing code withdrawn\n");
        }

        void on_open_pairing_window() override {
            fprintf(stderr,
                    "\n>>> Pairing window gesture required: %s to allow the attempt (%s "
                    "cancels it).\n\n",
                    WINDOW_GESTURE_HOW, WINDOW_CANCEL_HOW);
        }

        void on_close_pairing_window() override {
            fprintf(stderr, ">>> Pairing window prompt dismissed\n");
        }

        void on_hold_output() override {
            fprintf(stderr, ">>> Output held for pairing (audio silenced)\n");
        }

        void on_release_output() override {
            fprintf(stderr, ">>> Output resumed\n");
        }
    };

    struct HostNetworkProvider : SendspinNetworkProvider {
        bool is_network_ready() override { return true; }
    };

#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
    BasicPlayerListener player_listener(audio_sink);
    audio_sink.on_frames_played = [&player](uint32_t frames, int64_t timestamp) {
        player.notify_audio_played(frames, timestamp);
    };
#elif defined(SENDSPIN_ENABLE_PLAYER)
    BasicPlayerListener player_listener;
#endif
#ifdef SENDSPIN_ENABLE_METADATA
    BasicMetadataListener metadata_listener(client);
#endif
    BasicClientListener client_listener;
    HostNetworkProvider network_provider;

#ifdef SENDSPIN_ENABLE_PLAYER
    player.set_listener(&player_listener);
#endif
#ifdef SENDSPIN_ENABLE_METADATA
    metadata.set_listener(&metadata_listener);
#endif
    client.set_listener(&client_listener);
    client.set_network_provider(&network_provider);

    // Start the server
    fprintf(stderr, "Starting Sendspin basic client on port %u...\n", server_port);

    if (!client.start()) {
        fprintf(stderr, "Failed to start server\n");
        return 1;
    }

    // client_id is base64url(static X25519 public key), 43 chars.
    // The server uses this to identify the client. The keypair is persisted in
    // ~/.sendspin.json and regenerated only if the file is absent.
    fprintf(stderr, "client_id: %s\n", client.client_id().c_str());
    fprintf(stderr, "Persistence: %s\n", persistence_path.c_str());

    // The pairing token carries the client_id and the Pairing PSK together. Paste it into a
    // server that asks for one to pair via the pairing_psk method; pairing with a code instead
    // needs nothing from here (the code is printed when the server starts that flow).
    const auto token = client.client_pairing_token();
    if (token.has_value()) {
        fprintf(stderr, "Pairing token: %.*s\n", static_cast<int>(token->size()), token->data());
    }

#ifdef SENDSPIN_HAS_MDNS
    MdnsAdvertiser mdns;
    if (!mdns.start(friendly_name, server_port, SENDSPIN_PATH)) {
        fprintf(stderr, "Warning: mDNS advertisement failed, server still running\n");
        fprintf(stderr, "Connect manually to ws://<this-host>:%u%s\n", server_port,
                SENDSPIN_PATH);
    }
#else
    fprintf(stderr,
            "mDNS advertisement not compiled in. Either restart with "
            "-u ws://<server-host>:<port>/<path> to dial a server, or tell a server "
            "to connect to ws://<this-host>:%u%s.\n",
            server_port, SENDSPIN_PATH);
#endif

    // Auto-connect if a URL was provided via -u
    if (!connect_url.empty()) {
        fprintf(stderr, "Connecting to %s...\n", connect_url.c_str());
        client.connect_to(std::move(connect_url));
    }

    fprintf(stderr, "Press Ctrl+C to stop.\n\n");

    // Main loop
    int tick = 0;
    std::optional<bool> reported_paired;
    while (running.load()) {
        poll_window_keys();
        if (window_gesture.exchange(false)) {
            fprintf(stderr, ">>> Pairing window gesture received\n");
            client.confirm_pairing_window();
        }
        if (window_cancel.exchange(false)) {
            fprintf(stderr, ">>> Pairing window cancelled\n");
            client.cancel_pairing_window();
        }
        client.loop();
        // Read before is_connected() (see SendspinClient::is_paired()).
        const bool paired = client.is_paired();
        if (client.is_connected()) {
            if (reported_paired != paired) {
                reported_paired = paired;
                fprintf(stderr, ">>> Session: %s\n", paired ? "paired" : "unpaired");
            }
        } else {
            reported_paired.reset();
        }
#ifdef BASIC_CLIENT_HAS_AUDIO_SINK
        // Sync audio sink volume periodically (catches all volume change sources)
        if (++tick % 25 == 0) {
            audio_sink.set_volume(player.get_volume());
            audio_sink.set_muted(player.get_muted());
        }
#else
        ++tick;
#endif
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    fprintf(stderr, "\nShutting down...\n");
#ifdef SENDSPIN_HAS_MDNS
    mdns.stop();
#endif
    client.stop();

#if defined(SENDSPIN_ENABLE_PLAYER) && !defined(BASIC_CLIENT_HAS_AUDIO_SINK)
    fprintf(stderr, "Total audio bytes received: %zu\n", null_audio_total_bytes);
#endif
    return 0;
}
