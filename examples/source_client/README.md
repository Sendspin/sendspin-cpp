# Source Client Example

Runs the sendspin-cpp client with the source role on a host computer (macOS/Linux), capturing the default PortAudio input device and streaming it to a Sendspin server. The server gates streaming: audio flows from its start command until its stop. When built with mDNS support, it advertises via mDNS so Sendspin servers discover and connect automatically; otherwise connect to a server manually with `-u ws://<server-host>:<port>/<path>`.

## Build

From the repository root:

```sh
cmake -B build
cmake --build build
```

The binary is at `build/examples/source_client/source_client`.

PortAudio is required (the example is skipped without it):

```sh
brew install portaudio               # macOS
sudo apt install portaudio19-dev    # Debian/Ubuntu
```

The example builds only when the source role is enabled (`SENDSPIN_ENABLE_SOURCE`, on by default). `-o` needs `SENDSPIN_ENABLE_OPUS` (also on by default).

### Linux prerequisites

mDNS service advertisement is optional. Install Avahi's Bonjour-compatible headers to enable it:

```sh
sudo apt install libavahi-compat-libdnssd-dev
```

macOS has mDNS support built in; no extra dependencies needed.

## Run

```sh
./build/examples/source_client/source_client              # default name "Source Client"
./build/examples/source_client/source_client "Line In"    # custom name
./build/examples/source_client/source_client -f           # stream FLAC instead of PCM
./build/examples/source_client/source_client -o           # stream Opus instead of PCM
./build/examples/source_client/source_client -p 8930      # listen on a custom port
./build/examples/source_client/source_client -s -50       # report line sense at -50 dBFS
```

The client listens on port 8928 by default. When mDNS is enabled it advertises `_sendspin._tcp` with the configured port so Sendspin servers on the local network discover and connect automatically; otherwise tell the server to connect with `ws://<this-host>:8928/sendspin`, replacing `8928` if you passed `-p`.

Audio is captured at 48 kHz / 16-bit from the default input device (mono or stereo, following the device), in 20 ms chunks. Chunks are raw PCM by default; with `-f` they are FLAC-encoded and with `-o` Opus-encoded, each when the server accepts that codec. Otherwise Opus falls back to FLAC, and FLAC to PCM.

Press Ctrl+C to stop.

## Line sense

With `-s DBFS` the client reports line sense from the input's RMS level: present after 100 ms at or above the threshold, absent after 2 s below. The server may use it to decide when to start the stream. Pick a threshold a little above the input's noise floor. Capture then runs from startup, so a microphone's in-use indicator stays on.

## Pairing

Unpaired access stays off, so only a server this client has paired with can start the stream. On startup the example prints its pairing token; paste it into a server that asks for one, or start pairing from the server, send the process `SIGUSR1` (the stand-in for the device's pairing-window gesture; `SIGUSR2` cancels it), and enter the code the example prints. The keypair and pairing records persist in `~/.sendspin-source.json`, separate from the basic client's.
