# sendspin-cpp

[![CI](https://github.com/Sendspin/sendspin-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/Sendspin/sendspin-cpp/actions/workflows/ci.yml)
[![Component Registry](https://components.espressif.com/components/sendspin/sendspin-cpp/badge.svg)](https://components.espressif.com/components/sendspin/sendspin-cpp)

Standalone C++ library implementing the [Sendspin synchronized audio streaming protocol](https://www.sendspin-audio.com/). Builds on ESP-IDF (ESP32), Zephyr and host platforms (macOS/Linux). Designed to be consumed by ESPHome but has no ESPHome dependencies.

[![A project from the Open Home Foundation](https://www.openhomefoundation.org/badges/ohf-project.png)](https://www.openhomefoundation.org/)

## Features

- Modular Sendspin role composition: artwork, color, controller, metadata, player, source, and visualizer
- WebSocket client and server support
- Mandatory Noise KKpsk2 encryption on every connection, with Pairing PSK token and pairing code pairing
- Decodes FLAC and PCM and streams captured audio as FLAC or PCM, plus Opus decode and encode when built with `SENDSPIN_ENABLE_OPUS` (the default)
- Cross-platform: ESP-IDF (ESP32), Zephyr (outbound client, PCM/FLAC), and host (macOS/Linux)

## Documentation

- **[Integration Guide](docs/integration-guide.md)** -- How to integrate sendspin-cpp into your application, including required callbacks, role composition, and platform setup
- **[Internals](docs/internals.md)** -- Internal architecture, threading model, and inter-class communication
- **[Playback Sync](docs/playback-sync.md)** -- Clock synchronization and how decoded audio is aligned to server timestamps

## Build

### Host (macOS/Linux)

```bash
cmake -B build
cmake --build build
```

Dependencies (fetched automatically via CMake FetchContent): ArduinoJson, noise-c, IXWebSocket, micro-flac for the player or source role, and micro-opus for the player or source role when `SENDSPIN_ENABLE_OPUS` is on.

### ESP-IDF

Available on the [ESP-IDF Component Registry](https://components.espressif.com/components/sendspin/sendspin-cpp). Add to your project's `idf_component.yml`:

```yaml
dependencies:
  sendspin/sendspin-cpp: ">=0.1.2"
```

Requires ESP-IDF v5.5.5 or later on the v5.5 line, or v6.0.2 or later.

### Zephyr

Add sendspin-cpp to your west manifest with `import: true`, run `west update`,
and enable `CONFIG_SENDSPIN`. See the [Zephyr integration guide](docs/zephyr.md)
for the manifest, configuration, supported features and build commands.

## Examples

- **`examples/basic_client/`** -- Standalone host example with PortAudio audio output
- **`examples/tui_client/`** -- Terminal UI host example with PortAudio audio output
- **`examples/source_client/`** -- Host example streaming the default PortAudio input to the server (source role)

- **`examples/zephyr_client/`** -- Zephyr controller/metadata client using native networking

## License

Apache 2.0
