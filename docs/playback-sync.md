# Playback Sync

This document explains how the library keeps audio in time with the server: estimating the server's clock, and aligning decoded audio to it before it reaches the sink. Which thread owns what, and how the sync task coordinates with the main loop, is in `docs/internals.md`. Tuning constants are named here, not quoted; look their values up at the declarations.

## Clock Synchronization

Each connection owns one `SendspinTimeFilter` (`src/time_filter.h`), created once when the connection is set up and never replaced, and one `SendspinTimeBurst`. Only that connection's own measurements feed its filter: the protocol task hands a `server/time` reply to the burst of the connection it arrived on, and only when it answers that connection's `client/time` in flight. The role threads convert through a copy of the primary admitted connection's filter transform (`docs/internals.md`, "Time Filter Slot").

`SendspinTimeBurst` (`src/time_burst.h`) collects measurements in NTP-style bursts: `time_burst_size` `client/time` exchanges whose lowest-round-trip measurement goes to the filter, at a normal cadence of one burst every `time_burst_interval_ms` (both in `SendspinClientConfig`; messaging.md "Clock Synchronization" bounds the size and the spacing). Each message waits for its reply at most a share of the time left before the next burst, then the next is sent. Only a valid burst feeds the filter: a reply that does not arrive within its wait, or a message the connection does not send, ends the burst with no measurement, and the next burst then starts early, after `SendspinTimeBurst`'s retry delay, so a lost reply delays the first clock sync, which the first `client/state` waits for, by far less than an interval. The protocol task runs each admitted connection's burst while that connection is operational, and high-performance networking is held for its duration so the round trips are not inflated by power saving: the burst sends its first `client/time` only once the main loop has delivered the request to the listener (`docs/internals.md`, "One Main Loop Drain").

Each `client/time` round trip is timed from the socket write, not from the time the message carries: `SendspinConnection::send_time_message()` hands `NoiseTransport::send_staged_json()` a hook that the transport runs immediately before writing the message's frame, and the echoed `client_transmitted` only identifies the frame a `server/time` answers (`SendspinConnection::claim_time_frame()`). Recording the write time before the write, never after it, keeps every scheduling delay on the side that lengthens the measured round trip, which `max_error` reports and the burst's lowest-round-trip selection discards.

The filter is a two-state `[offset, drift]` Kalman filter, tuned by the constants in `src/time_filter.cpp`. Drift is estimated from the second measurement on, but applied to time conversions only once it is statistically significant (`DRIFT_SIGNIFICANCE_THRESHOLD_SQUARED`). Once `MIN_SAMPLES_FOR_FORGETTING` measurements have accumulated, a residual larger than `ADAPTIVE_CUTOFF` times the measurement's round-trip error inflates the covariances, so the filter recovers quickly from a step change in the server's clock. The protocol task alone updates and reads it; the sync task and the visualizer drain thread convert timestamps through the copy of its transform it publishes.

The filter's first measurement gates playback: the sync task decodes no audio until the clock is synced. It also gates the connection's initial `client/state`, whatever roles are active (`SendspinClient::publish_client_state()`).

## Sync Task

The sync task (`SyncTask::thread_entry()`, `src/sync_task.cpp`) turns encoded chunks into PCM that plays at the server's timestamps. Its input is an `InboundItemList` of inbound ring items the protocol task appends to: each audio chunk is decoded in place from the ring item it was received and decrypted into, with its server timestamp read from plaintext bytes 1 to 8, and the item goes back to the ring once decoded. A chunk that decodes to more than `DECODE_BUFFER_BYTES` is decoded and written piece by piece through one fixed buffer (`docs/internals.md`, "Memory"), and keeps its item until the last piece is decoded. The codec header a `stream/start` carries and the marker a `stream/clear` leaves are small items the protocol task writes into the ring itself; each codec header is numbered with its stream's ordinal (`InboundItemHeader::serial`). It runs a two-level state machine: an outer loop per stream, and an inner loop per piece of a chunk.

### Outer Loop

```api
┌──────────────────────────────────────────────────────────┐
│                    COMMAND_STOP?                         │
│                    ┌─── yes ──→ exit thread              │
│                    │                                     │
│  ┌─────────────────┴──────────────────┐                  │
│  │           IDLE STATE               │                  │
│  │  • Clear TASK_RUNNING and the      │                  │
│  │    stream COMMAND flags            │                  │
│  │  • Set TASK_IDLE                   │                  │
│  │  • Leaving a stream: note sync     │                  │
│  │    idle to the main loop's inbox   │                  │
│  │  • Reset context + progress slot   │                  │
│  │  • Wait for the codec header of a  │◄──┐              │
│  │    stream not yet ended (wake),    │   │              │
│  │    starting from one ACTIVE kept;  │   │              │
│  │    an acknowledgement with no      │   │              │
│  │    header pending is stale: loop   │   │              │
│  │    back                            │   │              │
│  └────────────┬───────────────────────┘   │              │
│               │ got header                │              │
│               ▼                           │              │
│  ┌────────────────────────────────────┐   │              │
│  │     WAIT FOR CLIENT ACK            │   │              │
│  │  • Wait until the acknowledged     │   │              │
│  │    ordinal reaches the header's;   │   │              │
│  │    an earlier one is stale: note   │   │              │
│  │    sync idle and keep waiting      │   │              │
│  │  • CLEAR: discard up to the        │   │              │
│  │    marker, keep the header         │   │              │
│  │  • If END arrives, return the      │───┘              │
│  │    header to the ring, loop back   │                  │
│  └────────────┬───────────────────────┘                  │
│               │ acknowledged                             │
│               ▼                                          │
│  ┌────────────────────────────────────┐                  │
│  │         ACTIVE STATE               │                  │
│  │  • Clear TASK_IDLE, COMMAND_START  │                  │
│  │  • Drain stale playback progress   │                  │
│  │  • Set TASK_RUNNING                │                  │
│  │  • Decode initial codec header     │                  │
│  │  • Run inner state machine loop    │                  │
│  └────────────┬───────────────────────┘                  │
│               │ STOP/END or the next stream's header     │
│               ▼                                          │
│  ┌────────────────────────────────────┐                  │
│  │  Return the held ring item         │──────→ loop back │
│  └────────────────────────────────────┘                  │
└──────────────────────────────────────────────────────────┘
```

The WAIT FOR CLIENT ACK step is the sync task's half of the stream end/start handshake with the main loop (`docs/internals.md`, "Stream End and Start"). The main loop acknowledges a stream by its ordinal (`SyncTask::signal_stream_start()`, with `COMMAND_START` as the wake), and the task starts a header only on an acknowledgement that has reached the header's ordinal. An acknowledgement for an earlier stream belongs to a stream the task already left (stream events the main loop drained together): with a later header held, the task notes idle and keeps waiting; with no header pending, it loops back through IDLE, which notes the same. Either way the main loop's held STREAM_END for that stream is released, and the next stream waits for its own start. A `stream/end` records the ordinal it ended (`SyncTask::signal_stream_end()`), so a header of an ended stream that the task takes only after that end is discarded rather than started. The same ordinal settles a header the task takes while ACTIVE: once the active stream's ordinal has ended, the header belongs to the next stream, so the task keeps it (`SyncContext::next_header`) instead of decoding it into the ended one, leaves, and IDLE starts from it.

### Inner Loop

```api
INITIAL_SYNC ──→ LOAD_CHUNK ──→ SYNCHRONIZE_AUDIO ──→ TRANSFER_AUDIO
     │                ▲               │  ▲                    │
     │                │               │  └────────────────────┤ (silence sent, chunk held back)
     │                └───────────────┴───────────────────────┘
     │                 (cycle per piece of a chunk)
     └──→ LOAD_CHUNK (once first playback progress callback confirms frames were consumed)

COMMAND_STREAM_CLEAR from any state → discard up to the clear marker → INITIAL_SYNC
COMMAND_STREAM_CUT in the inner loop → a loaded chunk starting at or after the cut is dropped → LOAD_CHUNK
LOAD_CHUNK ──→ TRANSFER_AUDIO for the later pieces of a chunk already synced
```

- **INITIAL_SYNC** primes the audio pipeline with `INITIAL_SYNC_PRIMING_MS` of silence, then adds `extra_startup_silence_ms` (`PlayerRoleConfig`) of lead once the sink confirms it is consuming, so the decoder starts with slack ahead of the sink.
- **LOAD_CHUNK** decodes the next piece of a chunk partly decoded. With none, it takes the next encoded chunk once the clock is synced and decodes its first piece; a chunk later than its own length behind the playtime estimate, and than `HARD_SYNC_STEADY_THRESHOLD_US`, is discarded undecoded, since SYNCHRONIZE_AUDIO would drop every frame it decoded to. That length is predicted from the previous chunk of the stream, or `MAX_AUDIO_CHUNK_MS` until one has decoded; chunks within a stream are nearly the same length, and a wrong prediction costs at most the one decode it was spent on. A chunk less late than its own length keeps a playable remainder and is decoded, so that at most its late prefix is dropped. A chunk shorter than `HARD_SYNC_STEADY_THRESHOLD_US` can be later than its own length and still be decoded: in steady state soft sync keeps it whole, and otherwise all of it is dropped. A chunk that fails to decode is dropped from the failing piece on; the pieces before it were already written. While aligning (at stream start or after a seek) it feeds silence on an empty item list (`UNDERFLOW_SILENCE_KEEPALIVE_MS` at a time, in `src/sync_task.cpp`) to keep the sink fed, and what is left of that when a chunk arrives is dropped; outside alignment an empty list is left empty, so a stream winding down does not pile silence into the sink.
- **SYNCHRONIZE_AUDIO** compares the chunk's playback time, converted to the client clock and adjusted for the output delay and `fixed_delay_us`, with the time the next written audio will actually play. An error beyond `HARD_SYNC_THRESHOLD_US`, or `HARD_SYNC_STEADY_THRESHOLD_US` in steady state, is corrected at once (a hard sync): silence is inserted when the audio is early, at most `UNDERFLOW_SILENCE_KEEPALIVE_MS` of it before the error is measured again, and late audio is dropped. An output opened anew for a seek plays later than the estimate from before it has it, and its reports show that only while the silence is being written: written all at once, that silence would end too late, and the audio after it would lose its beginning. Playback is in steady state once `STEADY_STATE_AFTER_US` of audio has been written since a stream start, a seek, an underrun, a chunk skipped or failing to decode, a hard sync, or a change of the output delay or of the sink's latency: a jump is then heard, while before it the error is better closed at once. A time filter update that moves the error is not counted, though roles/player/v1.md "Correction quality" would allow it: soft sync takes that error too. A smaller error beyond a frame's duration plus `DEAD_BAND_MARGIN_US` (`src/correction_rate.cpp`) is corrected gradually (a soft sync, see [Soft Sync](#soft-sync)); one inside that dead zone is not closed, only the drift made up for. The error is judged once per chunk: once any of its audio is released to the sink, its later pieces follow, still soft-synced, unless the sink has run dry since, and until then each piece is judged at its own time within the chunk, so a late chunk loses whole pieces up to the first it can still play. From stream start or a seek, and after any hard sync, the tighter `HARD_SYNC_SETTLE_THRESHOLD_US` applies until the error settles, and a hard sync outside alignment past `HARD_SYNC_THRESHOLD_US` is logged as a loss of sync. The hard sync thresholds are in `src/sync_task.cpp`.
- **TRANSFER_AUDIO** writes the PCM through `on_audio_output`. When a hard sync inserted silence, it writes that first and then returns to SYNCHRONIZE_AUDIO to re-check the audio it held back.

A `stream/clear` (a seek) keeps the stream ACTIVE: the inner loop drops the chunk in hand, decoded or not, and discards the encoded audio up to the clear marker the protocol task appended, keeps the decoder, playtime accounting and any codec header queued ahead of the marker, and re-enters INITIAL_SYNC, which resumes priming only if it had not finished and otherwise passes straight to LOAD_CHUNK. The next chunk then re-aligns under the alignment rules above. A clear that reaches the task in WAIT FOR CLIENT ACK discards the same way and keeps the held header, so the stream still starts on its acknowledgement.

A `stream/clear` with `from_timestamp` replaces only the audio from that time on and leaves alignment alone: the protocol task has already returned the listed chunks from the cut on, and the inner loop drops what is left of the chunk it took before the clear, decoded or not, only if that chunk starts at or after the cut, then loads the next one. The kept audio plays on, and the replacement chunk, timestamped from the cut, lines up with where it ends. If the sink already took audio from past the cut, that audio plays and the next chunk's hard sync drops the start of the replacement up to where it ends, as roles/player/v1.md "stream/clear player" requires: the first chunk decoded at or after the cut is aligned against `HARD_SYNC_SETTLE_THRESHOLD_US`, so only an overlap within it is left to soft sync; an overlap past `HARD_SYNC_THRESHOLD_US` outside alignment is logged as a loss of sync, a sign that `required_lead_time_ms` does not cover the sink's buffer.

### Playback Progress

The "will actually play" estimate is fed back from the audio sink. The consumer calls `notify_audio_played()` from its audio thread as frames are consumed; that merges into the sync task's playback-progress `ShadowSlot` (frame counts summed, latest finish timestamp kept), which the inner loop takes on every iteration, with only a brief lock on either side. One report gives the finish timestamp plus the duration of the frames still buffered in the sink, each at the sample rate it was written at (`QueuedAudio`), which carries whatever jitter the sink's position has: milliseconds for one that moves in ticks. `SinkClock` (`src/sink_clock.h`) averages it out with a Kalman filter over the sink's offset from the client clock and its drift. Only the sink's side is filtered, since the time filter already smooths the server's: a change there is acted on at once. An error the sink's reports carry on average passes for output delay and stays. A sink that runs dry reports nothing while it plays its own silence, so an estimate trailing the current time by more than `HARD_SYNC_THRESHOLD_US` is moved up to the current time before the error is measured.

The filter starts over from the next report, keeping the drift, when a stream starts and when the sink runs dry. A report further off than `MAX_REPORT_ERROR_US` is ignored unless the ones after it agree for `OUTLIER_RUN_US`, as they do when the sink's latency changed. It is taken at once when it is off by more than jitter can be (`MAX_JITTER_US`), and for `OUTLIER_RUN_US` after starting over, since a sink's first reports can be off.

### Soft Sync

Soft sync inserts or drops frames at a rate `CorrectionRate` (`src/correction_rate.h`) sets: the opposite of the drift, plus a speed that closes the error beyond the dead zone. The drift is the sink's against the client clock (`SinkClock`) plus the server's against it (the time filter). A sink clocked from the crystal the client clock runs on, as ESP32 I2S is, has none of its own, so all of it is the server's. Making it up directly means no error has to build up first; until the time filter applies its drift (`DRIFT_SIGNIFICANCE_THRESHOLD_SQUARED`), an error of 2 / `CLOSING_FREQUENCY` seconds times the drift past the dead zone does.

The closing speed eases in and out, as a critically damped pull with `CLOSING_FREQUENCY`: a correction that starts at full speed is heard as a step in pitch, however smooth the audio. The comment at that constant says how fast that gets. An error short of a hard sync is closed this way; the steady-state threshold is about the largest that is back within 1 ms in the 10 s roles/player/v1.md "Correction quality" gives. The speed limit there would allow a larger one, but only at a speed heard as a change of pitch. A hard sync drops what is left of it, and when the error itself jumps, the speed is held to what closes the new one without overshooting.

The frames due add up across pieces and chunks, and whole ones are corrected in the piece they fall due in (`SyncTask::adjust_length()`). Each takes an equal share of the piece, all of it when it is alone, and fades over that share from every frame to its neighbor, so no single step is heard as a tick. A piece with none due passes through unchanged.
