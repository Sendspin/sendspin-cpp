# Sendspin-cpp Internals

This document maps how the library's parts work together: which threads exist, how state crosses between them, the order of one protocol-task tick and one `loop()` drain, where memory comes from, and the invariants that span several files. It covers only facts that span files. Why a single function or member behaves as it does is documented at that function or member, and the protocol itself is specified by the Sendspin spec, cited here by section. The design rules new code must follow are in `docs/conventions.md`. How the library keeps audio in time with the server (clock sync and the sync task's alignment) is in `docs/playback-sync.md`.

## Code Organization

Each role class uses the pimpl pattern. The public header (`include/sendspin/<role>_role.h`) exposes the protocol types, the listener interface, and a thin role class holding `std::unique_ptr<Impl> impl_`; all private state and thread management live in `src/<role>_role_impl.h` and the role's `.cpp`. `SendspinClient` is a `friend` of each role class so it can dispatch into `impl_`. Internal references below use the `Impl` qualification (e.g. `PlayerRole::Impl::drain_events()`).

Roles are disabled at build time through two cooperating mechanisms. `cmake/sources.cmake` keeps a source list per role, so a disabled role's translation units are never compiled and its dependencies are never required; `#ifdef SENDSPIN_ENABLE_<ROLE>` guards in `include/sendspin/client.h`, `src/client.cpp` and `src/client_dispatch.cpp` (the protocol task's tick and message dispatch) remove the members, accessors, and dispatch branches that must name the role's type. The split exists because CMake cannot gate individual declarations, and `#ifdef` around whole files would still put the codec headers on the include path. On ESP-IDF the codec dependencies are gated by `idf_component.yml`'s Kconfig rules alone, because ESP-IDF collects `REQUIRES` before `sdkconfig` is loaded. Opus is a third gate, inside the player and source roles: `SENDSPIN_ENABLE_OPUS` (a CMake option on host, on ESP-IDF a Kconfig entry that depends on the player or the source role, on by default) decides whether micro-opus is fetched, required and linked. The source's Opus encoder (`src/source_encoder_opus.cpp`) is a source list of its own (`SENDSPIN_SOURCE_OPUS_SOURCES`). The decoder shares its translation unit with FLAC and PCM, so `src/decoder.h` and `src/decoder.cpp` guard its Opus include, state and branches, and `src/player_role.cpp` derives one constexpr from the macro to refuse opus formats; `src/source_role.cpp` likewise derives one to refuse an `OPUS` `SourceRoleConfig`, and `src/source_task.cpp` guards the encoder's construction. No other file under `src/` references the macro. The plaintext message trace (`SendspinClientConfig::message_trace`) is a fourth gate, `SENDSPIN_ENABLE_MESSAGE_TRACE`: a host-only CMake option, off by default, with no Kconfig entry. Each connection owns a `MessageTracer` (`src/message_trace.h`) that the protocol task calls when a cleartext text frame is received or sent, when a transport message is decrypted and reassembled, and as each frame is encrypted (`NoiseTransport::encrypt_in_place()`, which every encrypted send goes through).

Adding a role therefore means: a `SENDSPIN_<ROLE>_SOURCES` list in `cmake/sources.cmake`, the guarded member, accessor, and dispatch branches in `client.h`, `client.cpp` and `client_dispatch.cpp`, and any heavy dependency kept behind the role's private headers. A role-private header such as `src/decoder.h`, which pulls in the codec headers, may only be reached from the role's own sources or a guarded include in `client.cpp` or `client_dispatch.cpp`; public role headers stay codec-free because core files such as `src/protocol_messages.h` include them unconditionally.

## Thread Model

Listener callbacks fire on the caller's main loop unless noted otherwise. Connection state belongs to the protocol task.

| Thread | Name | Created by | Purpose |
|--------|------|-----------|---------|
| **Main loop** | (caller's) | User code | Drives `SendspinClient::loop()`, which polls the network provider and drains the Inbox (and while stopped only frees parked outbound attempts): every role event, listener callback, high-performance request, persistence-provider write and network-provider call runs here. Calls `start()`/`stop()`. |
| **Protocol task** | `SsProto` | `ProtocolTask::start()`, from `SendspinClient::start()` | Owns every connection and the `ConnectionManager` slots: decrypt, Noise reassembly and handshakes, hello, activation, admission and role ownership, pairing, JSON and binary dispatch, time bursts, watchdogs, every send, and the consumer requests in its command queue and request slot. Every JSON document it parses or builds is allocated from the client's JSON arena (`SendspinArenaAllocator`, `src/platform/json_arena.h`), which no other thread touches (a controller command crosses the queue as its struct and is formatted here). `process_inbound()` resets it before each inbound message, the Noise handshake frames included, since ArduinoJson does not free a document in LIFO order and a parse strands its first key below its variant pool. The arena holds one document at a time: every parse on the task (the message dispatch, the Noise handshake frames, a msg1 payload) goes through `ParsedJsonMessage`, which copies the fields out and releases the document before anything acts on them, so the reply a handler builds never shares the arena with the parse that triggered it. Ticks on a wake or at its next deadline (`SendspinClient::protocol_tick()`, see [The Protocol Task's Tick](#the-protocol-tasks-tick)). Runs no single-precision float of its own, with one exposure: ArduinoJson's `parseNumber()` converts a JSON number with a fraction or an exponent through `float` even with `ARDUINOJSON_USE_DOUBLE`, and on ESP-IDF a task's first FPU instruction pins it to its current core for good (ESP-IDF's FreeRTOS notes on floating point). An integer field may be written that way (`integer_from_wire()`). A parse filter skips unknown fields without converting them, but cannot help for a field the library keeps, so a peer that sends such a number there pins the task; the library adds no core pinning of its own. |
| **Sync task** | `SsSync` | `SyncTask::start()` | Decodes audio, aligns it to server timestamps (`docs/playback-sync.md`), writes PCM via `on_audio_output`, and notes its return to idle to the main loop through the Inbox. |
| **Visualizer drain** | `SsVis` | `VisualizerRole::Impl::start()` | Delivers visualization frames from its item list at their playback time. |
| **Source task** | `SsSrc` | `SourceTask::start()`, from `SourceRole::Impl::start()` | Takes the capture thread's writes from the capture ring, assembles each chunk, encodes it into an outbound ring item and wakes the protocol task, which sends it (see [Source Streaming Pipeline](#source-streaming-pipeline)). Touches no connection and takes only its rings' and event flags' own leaf locks. |
| **Artwork decode** | `SsArt` | `ArtworkRole::Impl::start()` | Takes each image's announce, parts and discard markers from its item list, copies each part into the channel's assembly buffer and returns its item at once, parks a completed image there while the channel's gate holds an un-acked delivery, calls `on_image_decode()` for completed images, and hands the display deadline to the main loop. |
| **Transport** | (library-internal) | IXWebSocket (host); esp_http_server for inbound and esp_websocket_client for outbound connections (ESP) | WebSocket I/O only: receives each complete message into the shared inbound ring or the connection's fallback buffer, writes the frames it is handed (the ESP server's httpd worker returning each lent outbound item once written), reports a close, delivers an upgraded inbound connection to the command queue, and wakes the protocol task. An outbound transport released while still connecting runs on until its attempt ends, its connection parked in `ConnectionManager`'s reaping list (see [Slots](#slots)). |

On ESP-IDF, `platform_configure_thread()` sets each thread's stack size, priority, and name before the `std::thread` is constructed; priorities come from the client and role configs in `config.h`. On host it is a no-op.

The receive transports and the protocol task run above a consumer's main loop and are not pinned to a core. A burst of inbound audio (a stream start, or the backlog a receive stall leaves) keeps them busy without blocking until it is worked off, which on a slow chip takes seconds. So each paces itself with a `YieldPacer` (`yield_window.h`): once it has been busy for `YIELD_MIN_BUSY_US` without finding its input empty (a transport receiving frames back to back, the protocol task taking ring items without draining the ring), it keeps its work out of the yield window that ends every `YIELD_WINDOW_PERIOD_US`, sleeping instead of starting a unit (a frame, a ring item) that would start in or run into it. The window falls at the same place in every period, so they leave the CPU together, and a paused receive also holds back the server's sends (on ESP the httpd task serves every inbound session, so its pause holds back all of them). Steady playback never stays busy that long, so audio arriving at its own pace is never held back. The sync task does not pace itself, so audio that will play is never delayed. On host (`PLATFORM_YIELD_WINDOWS` false) the pacers never call for a pause, so a pass ends only at its item bound or an empty ring.

The role threads share one lifecycle shape. `start()` clears every event flag and spawns the thread, so a restart inherits nothing from the previous run. The thread blocks on its item list, and a command wakes that wait at once: the sync task's through its own `EventFlags` and `wake_receiver()`, the visualizer's and artwork's through `InboundItemList::signal()`, since their command bits live on the list's flags. `stop()` sets `COMMAND_STOP`, wakes the take, joins, and only then returns the list's items to the ring, since after the join it is the sole consumer. The source task blocks on its capture ring instead, which `stop()` wakes with `OutboundRing::wake_consumer()`; it holds no inbound item, and its `stop()` destroys its outbound ring after the join. `PlayerRole::Impl`'s destructor resets the sync task before anything else, so the thread is joined before any state the audio callbacks reference is destroyed. The protocol task has the same shape, with one difference: `ProtocolTask::stop()` lets the thread run one final tick before the join, so the commands queued and the requests posted before the stop are acted on.

## Cross-Thread State

The primitives other than the Inbox and the inbound and outbound rings live in `src/platform/`, with FreeRTOS implementations on ESP and `std::mutex`/condition-variable implementations on host. `docs/conventions.md` ("Threading and cross-thread state") says which to use when. Every channel between two threads:

| Channel | Producer | Consumer |
|---------|----------|----------|
| `InboundRing` (`src/inbound_ring.h`, see [The Inbound Ring](#the-inbound-ring)) | Transport threads, each admitted connection's messages; the protocol task, the items it writes itself (codec headers, artwork announces, markers, copied chunks and parts) | The protocol task, in arrival order; an item handed to a role is returned by that role's consumer thread |
| `OutboundRing` (`src/outbound_ring.h`) | One producer thread per ring, each binary message it writes for a connection: the source task's chunks | The protocol task, in order, which encrypts each in place and lends its item to the connection's transport (see [Transport](#transport)); the transport returns it once the frame is written, the ESP server from its httpd worker |
| The source's capture ring (`SourceTask::capture_ring_`, an `OutboundRing` that lends nothing) | The consumer's capture thread (`SourceRole::write_audio()`), each write stamped with its capture time and stream generation | The source task, which copies each write into chunks and returns it at once |
| The player's `InboundConsumer` (`SyncTask::inbound_`) | Protocol task, appending the items it charges to the player's quota | Sync task, which takes and returns them; the protocol task recalls a torn-down stream's in the role's `cleanup()`, and the main loop the rest once the thread is joined |
| The visualizer's `InboundConsumer` (`DrainTask::inbound`) | Protocol task, against the visualizer's quota | Visualizer drain thread, likewise |
| The artwork role's `InboundConsumer` (`DrainTask::inbound`) | Protocol task: each image's announce, its parts (against the artwork quota) and the markers that discard a channel's pending image, in message order | Artwork decode thread, likewise; it returns each item as soon as it has copied it out |
| `InboundGate`, one per connection | The connection's transport: the fallback message in flight, the count of ring items not yet taken, the out-of-band close | The protocol task, which takes and consumes them and detaches the gate; the connection manager detaches it when the connection leaves it, from any thread |
| `ProtocolTask` command queue (`ProtocolCommand`) | Transport threads (accepts of upgraded inbound connections, in slots reserved per socket); any thread (controller commands, in `CONSUMER_COMMAND_BURST` slots, the push past them refused, each stamped with the controller's teardown generation it was validated under and dropped by the task if a teardown has moved it on since) | The protocol task; at `stop()`, the joining thread for what the final tick left |
| `ProtocolTask` state slot (`publish_state()`) | Main loop (`SendspinClient::publish_state()` and `start()`), latest-wins `client/state` | The protocol task |
| `ProtocolTask` request slot (`post_requests()`, `LifecycleRequests`) | Any thread, latest-wins and never refused: `connect_to()` (the latest URL), `disconnect()` (the latest reason, and it drops a waiting `connect_to()`), `leave()`, the pairing-window gestures (the later of a confirm and a cancel), unpaired-access changes | The protocol task; at `stop()`, the joining thread for what the final tick left |
| Role command bits (the sync task's `EventFlags`; the visualizer's and artwork's on their item list's flags, through `InboundItemList::signal()`) | The protocol task, or the main loop in `stop()` (`COMMAND_STOP`, `COMMAND_STREAM_END`, ...); the main loop (the player's `COMMAND_START`, the visualizer's `COMMAND_ACK`, which the protocol task also signals for a stream event the full inbox ring dropped) | The role's thread |
| Sync-task stream ordinals (`SyncTask::started_ordinal_`, `ended_ordinal_`) | The main loop's start acknowledgement; the protocol task's stream end | Sync task (see [Stream End and Start](#stream-end-and-start)) |
| Visualizer lifecycle ordinals (`VisualizerRole::Impl::boundary_ordinal`, `acked_ordinal`) | The protocol task's boundaries, and the trail an updating stream/start pulls `boundary_ordinal` up to; the main loop's acknowledgement of each stream event it fired or found `held_events` full for, of each replaced stream/start up to its trail, and the protocol task's of one the full inbox ring dropped | Visualizer drain thread, and the main loop for a teardown's owed end (see [Visualizer Stream Events](#visualizer-stream-events)) |
| Sync-task status bits (`TASK_RUNNING`, `TASK_IDLE`, `TASK_STOPPED` in its `EventFlags`) | Sync task | Main loop (`is_running()` gates a held STREAM_END), and the thread in `start()` waiting for IDLE |
| Artwork `SlotGate`s (`DrainTask::slot_gates`, under `slot_mutex`) | Artwork decode thread (arms a gate, parks a complete image); main loop (presents, acks) | Each other |
| `ShadowSlot` (sync-task playback progress) | The consumer's audio thread (`notify_audio_played()`) | Sync task |
| `Inbox` (`src/inbox.h`, see [Inbox](#inbox)) | Protocol task, sync task, artwork decode thread | Main loop |
| `ConnectionManager` published state (each admitted slot's clock) | Protocol task (`refresh_published_state()`) | Any thread (`clock()`) |
| `RecordStore` | Protocol task (resolves and changes records) | Main loop (writes them to the provider) |

Plain atomics carry the rest: the `connected_`, `paired_` and `output_held_` flags on `ConnectionManager`; the admission flag `accepting_` on `ProtocolTask`, written on the main loop under the queue lock; the unpaired-access setting, the lifecycle state, the network provider's last answer (`network_ready_`, written by the main loop's poll and read by the protocol task before it starts the WebSocket server) and the high-performance grant count (`high_performance_granted_`, see [One Main Loop Drain](#one-main-loop-drain)) on `SendspinClient`; and each role's teardown generation (`cleanup_generation`), written by the protocol task and read by the main loop and the role's thread. The role- and connection-local atomics (a connection's last-arrival stamp, upgrade flag and time-frame write time; artwork's `stream_active` and slot epochs, the visualizer's lifecycle ordinals, the player's output delay, the controller's supported commands, the source's stream gate and codec, the source task's overflow generation) each state their writer and reader at their declaration.

### Locks

Every library lock is a leaf: it is held only to copy or update its own state, never across a call that takes another library lock, a send, a listener or the persistence provider, so no two library locks are ever held at once and there is no lock order. The locks are the Inbox's `mutex_`; the inbound ring's own and each outbound ring's, the source's capture ring included (`SharedRingBuffer::mtx_` on host, the FreeRTOS ring's internal lock on ESP); each `InboundItemList::mutex_`; `ProtocolTask::command_mutex_` (the command queue, the state slot and the request slot); `ConnectionManager::published_mutex_`; `RecordStore::mutex_`; the artwork role's `DrainTask::slot_mutex` (its ack gates, between the decode thread and the main loop); each `ShadowSlot::mutex_`; the ESP server's `SendspinWsServer::pending_mutex_`; and, on host, the mutex inside `EventFlags`. Connection state has no lock at all: only the protocol task touches it, except the transport's own atomics, which state their writer and reader at their declaration.

### The Inbound Ring

One `InboundRing` serves every admitted connection, created by `start()` whatever roles are enabled. A transport receives each complete message of an admitted connection straight into an item it acquires; the protocol task decrypts it in place and either dispatches it and returns the item at once (JSON, time replies, an artwork announce or cancel) or hands the item itself to a role's consumer thread through that role's item list (a player audio chunk, a visualizer frame, an artwork image part), which returns it when done. An unadmitted connection never writes the ring: it delivers one message at a time through its fallback buffer (`InboundGate`), so an unauthenticated peer cannot pin ring space.

Space is reclaimed in ring order, so everything received while the oldest held item is out stays allocated until it returns. Each holder's outstanding items, except a player chunk whose decoding has started, are charged to its own `InboundQuota` on the protocol task, all but the codec headers, artwork announces and stream markers the task writes itself: a role over its quota has the new item dropped and returned with a warning, and the other holders keep flowing. A `stream/clear` or `stream/end` releases the player's listed items from its quota at once, leaving them for the sync task to discard. A `stream/clear` with `from_timestamp` instead unlinks and returns the listed items from its cut on at once (`InboundItemList::discard_from()`), so only their charges go. `derive_inbound_ring_bytes()` (`src/inbound_ring.h`) sizes the ring from the quotas, the pass-through traffic that arrives during the longest hold (state JSON, time-burst replies, and visualizer frames behind held audio), the artwork images that window carries, and a baseline every configuration pays of two of the longest messages the enabled roles need in one item, which is also its floor: a JSON message (`INBOUND_JSON_MESSAGE_BYTES`), the longest chunk the player's and the visualizer's advertised buffers allow, or a maximal Noise frame with artwork. A message longer than the ring takes (`InboundRing::max_message_bytes()`) goes through the connection's fallback buffer, in order behind the ring items the connection wrote before it. The buffer each stream role advertises is capped at the ring's largest item (see `PlayerRole::Impl::advertised_buffer_capacity()`).

The same ordering bounds the control traffic. Everything an admitted connection receives goes through the ring, the control messages (`stream/end`, `server/activate`, the pairing messages) and the `server/time` replies included, and while the oldest audio chunk or visualizer frame a role holds, or an artwork part waiting for the decode thread to copy it, is out, they have only the pass-through allowance the derivation budgets for that hold: the state JSON at `INBOUND_STATE_BYTES_PER_SECOND` and the time bursts at the configured cadence. Once it is used up (a sync task stalled in `on_audio_output()`, a server far over the buffer it was advertised, a visualizer stream sparser than its `rate_max`, control traffic well above that rate, or time bursts brought forward after lost replies on a link that keeps losing one in every few bursts, up to about twice the configured cadence), a message finds no room within `INBOUND_ACQUIRE_TIMEOUT_MS` and the transport closes the connection at once, on host and ESP alike, with the warning `No inbound ring space for a <len>-byte message within <timeout> ms: ring pinned behind held items (<held> bytes held); closing the connection` (`SendspinConnection::route_inbound_message()`). A message routed to the fallback buffer closes it the same way when the previous one is still unconsumed after the same bound (`Fallback buffer still holds the previous message after <timeout> ms; closing the connection for a <len>-byte message`, `SendspinConnection::route_to_fallback()`). Neither message can be dropped and the connection kept: the Noise receive nonce counts every frame, so a frame never decrypted leaves the connection unable to authenticate the next one. The protocol task reports the loss once, as for any transport close.

### Inbox

The Inbox is a single-mutex mailbox with a lock-free dirty-topic bitmask. It offers two endpoint styles: a fixed-capacity event ring for ordered lifecycle events, and `InboxSlot<T>` latest-value slots for state, each owning one `INBOX_TOPIC_*` bit. The main loop calls `poll()` to read the bitmask without locking and only locks to drain topics whose bit is set; a bit set after the snapshot stays set, so the next drain sees it. It is the only way work reaches the main loop: `loop()` polls the network provider and runs `drain_inbox()`, nothing else (while stopped it only frees parked outbound attempts), and while running, the only library state it reads outside the Inbox to find work is each role's teardown generation, loaded once per drain for the catch-up that heads it (see [One Main Loop Drain](#one-main-loop-drain)).

Every role state slot is a `GenerationSlot<T>`, except the metadata and color roles', whose state applies at its server-clock timestamp: theirs is a `ScheduledStateSlot` (`src/scheduled_state_slot.h`), which also keeps the pending state a drain left waiting, so their drains peek at it and commit rather than take it. Both kinds follow one rule: each payload carries the stamp its producer passes, the role's teardown generation it was admitted under, and the slot keeps the newest generation's content; it is the same stamp the role's ring events carry (see [Cleanup](#cleanup)). The player's `sync_idle_slot` is a plain `InboxSlot`: it carries no state, only the wake. Its `multichannel_group_slot` is plain too: a group the player took from a server is kept even when a teardown follows, and so is the name in the source's `name_slot`. The visualizer's `passed_slot` and `start_slot` are plain too: the boundary the first carries is the drain thread's report, not state a teardown discards, and the second's notice fires only at its own STREAM_START, whose stamp the drain checks.

| Endpoint | Topic bit | Producer |
|----------|-----------|----------|
| Event ring | `INBOX_TOPIC_EVENTS` | Protocol task (the player's, visualizer's and source's stream events) |
| `SendspinClient::EventState::time_sync_slot` | `INBOX_TOPIC_TIME` | Protocol task (the primary connection's completed time burst) |
| `SendspinClient::EventState::group_slot` | `INBOX_TOPIC_GROUP` | Protocol task (`group/update` from the primary connection) |
| `SendspinClient::EventState::persist_slot` | `INBOX_TOPIC_PERSIST` | Protocol task (`server/pair-finalize`, an unpair, a playback activate, a last-played change); main loop (`start()`) |
| `SendspinClient::EventState::pairing_slot` | `INBOX_TOPIC_PAIRING` | Protocol task (pairing notes); main loop (`stop()`'s dismissals) |
| `SendspinClient::EventState::high_performance_slot` | `INBOX_TOPIC_HIGH_PERFORMANCE` | Protocol task (time-burst acquires and releases, counted separately) |
| `SendspinClient::EventState::server_slot` | `INBOX_TOPIC_SERVER` | Protocol task (the primary connection's server information, or none, each time the primary changes) |
| `SendspinClient::EventState::name_slot` | `INBOX_TOPIC_CLIENT_NAME` | Protocol task (a `set_name` the client takes) |
| `ControllerRole::Impl::EventState::slot` (generation-stamped) | `INBOX_TOPIC_CONTROLLER` | Protocol task |
| `MetadataRole::Impl::EventState::slot` (scheduled, generation-stamped) | `INBOX_TOPIC_METADATA` | Protocol task |
| `ColorRole::Impl::EventState::slot` (scheduled, generation-stamped) | `INBOX_TOPIC_COLOR` | Protocol task |
| `PlayerRole::Impl::EventState::stream_params_slot` (generation-stamped) | `INBOX_TOPIC_PLAYER_STREAM_PARAMS` | Protocol task |
| `PlayerRole::Impl::EventState::command_slot` (generation-stamped) | `INBOX_TOPIC_PLAYER_COMMAND` | Protocol task |
| `PlayerRole::Impl::EventState::sync_idle_slot` | `INBOX_TOPIC_PLAYER_SYNC_IDLE` | Sync task (returned to idle from a stream) |
| `PlayerRole::Impl::EventState::multichannel_group_slot` | `INBOX_TOPIC_PLAYER_MULTICHANNEL_GROUP` | Protocol task (a `set_multichannel_group` the player takes, filled in place) |
| `SourceRole::Impl::name_slot` | `INBOX_TOPIC_SOURCE_NAME` | Protocol task (a source `set_name` the client takes) |
| `VisualizerRole::Impl::EventState::start_slot` | `INBOX_TOPIC_VISUALIZER_START` | Protocol task (the latest `stream/start`'s admitted stream) |
| `VisualizerRole::Impl::EventState::passed_slot` | `INBOX_TOPIC_VISUALIZER_PASSED` | Visualizer drain thread (passed a boundary) |
| `ArtworkRole::Impl::EventState::display_slot` (generation-stamped) | `INBOX_TOPIC_ARTWORK_DISPLAY` | Artwork decode thread; protocol task (a stream end, which a drain delivers before the displays taken with it) |

## The Protocol Task's Tick

`SendspinClient::protocol_tick()` runs whenever the task is woken (a command, a state snapshot, a lifecycle request, an inbound ring item, a transport close, a new pending upgrade, a source chunk) and when its own next deadline passes. Each tick runs these steps in order:

```api
1. The lifecycle requests posted since the last tick (apply_lifecycle_requests()): an
   unpaired-access change, the pairing-window gesture, leave, disconnect, then connect_to, all
   dropped once admission is closed (a connect_to and a disconnect resolve by call order: one
   posted after a disconnect is kept and applied after it, one before it is dropped); then the
   commands, in queue order (handle_command()): accepts into the nursery, or refused once
   admission is closed; controller commands, dropped once admission is closed or when a teardown
   has moved the controller's generation past the stamp the command was validated under. Requests
   go before the commands queued in the same window, so a send queued before a disconnect finds
   its connection dropped, while an accept queued before it still enters the nursery: a
   disconnect addresses the connections it finds, not a newcomer
2. Once admission is closed: the shutdown pass (ConnectionManager::shutdown()), after the
   source's client-stream/end
3. The newest client/state snapshot, sent to every admitted connection whose clock has a
   measurement (step 8 sends it to the others with their first); its availability gates player
   audio in step 5 and source starts, and an unavailable one first ends the source's input
   stream
4. client/init on outbound connections whose WebSocket upgrade completed
5. The receive pass over a snapshot of the managed connections: each connection's message
   pending in its fallback buffer once the ring items it wrote before it are taken, then up to
   MAX_ITEMS_PER_TICK ring items in arrival order; during a burst the pass also ends where the
   protocol task's YieldPacer would sleep
6. Losses: a connection whose gate is detached (by a close of the receive path, a failed send
   or a release) or whose close is ready is dropped (ConnectionManager::on_connection_lost()); a
   fallback message the ring items just taken held back makes the tick run again at once
7. ConnectionManager::tick(): the nursery's hello sends, the promotion of operational nursery
   connections, the establish reap; the admitted connections' liveness, re-prove and
   pairing-attempt watchdogs; the pairing window's expiry, then the out-channel hold
   (refresh_output_hold()); the reap of released outbound
   connections whose transport closed or opened, or whose deadline passed; the platform server's
   upgrade reap; the WebSocket server start once the main loop has found the network ready
8. ConnectionManager::run_time_sync(): each admitted, operational connection's time burst, and
   the client/state that waited for its first measurement. While step 5 left messages unread (in
   the ring or a fallback buffer), a burst keeps waiting for the reply its deadline would give up
   on, since the tick runs again at once to read them; the next burst's start still ends it
9. The source (SourceRole::Impl::send_chunks()): an authorized opening the tick made possible
   (a first measurement, an activation ending a quiet window), then up to
   OUTBOUND_RING_ITEM_COUNT chunks from its outbound ring, each sent or returned unsent
10. Losses from the sends of steps 7 to 9: a connection a failed send detached is dropped, as in
    step 6, before anything is published
11. ConnectionManager::refresh_published_state(): the published state (each admitted slot's
    clock, the primary's server information) and the paired flag; then publish_connected(), the
    connected flag other threads read, raised only here, after every handler of the tick, so is_connected() never reads true
    before the tick's whole effect (the published slots and the events it queued for the
    drain); a loss lowers it at once. A pass step 5 ended early then sleeps out the yield window
    the YieldPacer called for, before the tick returns
```

The tick returns the milliseconds until the earliest of its timers: a nursery entry's establish deadline, an admitted connection's liveness, re-prove or pairing-attempt deadline, the pairing window, a released outbound connection's reaping deadline, a pending upgrade on the ESP server, the WebSocket server retry, and each time burst's next send, the end of its message's wait, or its next burst's start. With none pending it returns `ProtocolTask::NO_DEADLINE` and the task waits for a wake alone; a receive pass stopped by its item bound or its YieldPacer, or one that freed a held-back fallback message, returns 0 and runs again at once, after the pacer's sleep (at most `YIELD_WINDOW_LENGTH_US + YIELD_MAX_UNIT_US`, plus up to a tick of rounding) when it called for one. No timer is periodic, the network included: the main loop polls the provider and wakes the task when it comes up. So an idle admitted connection wakes the task for its time bursts (one deadline per `time_burst_interval_ms`, then one wake per reply) and its inbound traffic. Every handler a message reaches runs inside step 5, so an activation is applied, and a nursery connection that it makes operational admitted, before the connection's next message is parsed.

## One Main Loop Drain

While the client is stopped, `SendspinClient::loop()` only frees the outbound attempts `stop()` left parked (`ConnectionManager::reap_finished()`). While started, each call polls the network provider (`poll_network_provider()`, which wakes the protocol task when the network comes up) and then runs `drain_inbox()`, which `stop()` also calls once so teardown callbacks are delivered synchronously:

```api
1. The server information server_slot carries, into the copy server_information() views; then
   each role catches up to its current teardown generation (catch_up_teardown()): one acquire
   load per role
2. The high-performance requests: every acquire, the grant for them, then every release
3. The time-sync report: on_time_sync_updated()
4. The inbox event ring; each event's role first catches up on the teardown the event is
   stamped with (catch_up_teardown()), then a current event goes to its role's handler (the
   player's and the visualizer's hold it for their role drain in step 7)
5. Take the pairing notes, then perform the provider writes owed since the last
   drain (flush_pending_persistence(), which polls for itself)
6. Dispatch the notes taken in step 5 in queue order, skipping a code or window dismissal, or a
   window prompt, that repeats the last note delivered for its prompt
7. Role drains: each role's impl_->drain_events(), gated on impl_->needs_drain(slot_bits)
8. Drain name_slot: a name the client does not already have is persisted, published in the
   next client/state snapshot and reported to on_name_changed
9. Drain group_slot: merge the delta into the group state, fire on_group_state
```

Step 1 runs the main-loop half of every teardown that ran before the drain, and delivers its clear. A teardown that lands later in the drain waits for the role's next catch-up: in this drain, from a current stream event of the role or from its role drain when that runs (the visualizer's does not catch up), or else step 1 of the next `loop()`. The steps gate on two `poll()` snapshots: one before the ring drain (steps 2 to 4) and one after it (steps 6 to 9), which catches bits set while the ring was draining. Provider writes run after the notes are taken and before they are dispatched, so `on_paired` finds the record committed: the protocol task requests the write before it queues the note. Pairing notes follow step 1, so a role's clear can be delivered ahead of a note queued before it: the two never describe the same listener state, and the one ordering between them that matters, the provider write ahead of `on_paired`, is step 5. Roles whose pending work waits on a deadline rather than on a new message (the metadata and color roles' pending state, artwork's held displays) add a carry-over term to `needs_drain()`, since no inbox bit tracks that wait; the metadata and color roles test their main loop's copy of the pending deadline (`ScheduledStateSlot::pending_at()`), so no tick takes the Inbox mutex while a state waits; the player's STREAM_END held for the sync task waits instead for `sync_idle_slot`, which the sync task writes each time it returns to idle from a stream, and the visualizer's held STREAM_END or STREAM_CLEAR for `passed_slot`, which its drain thread writes each time it passes a boundary.

The high-performance hold is a ref-counted request, surfaced to the consumer through `on_request_high_performance()` / `on_release_high_performance()`, for the platform to keep networking responsive (e.g. disable WiFi power saving) during time sync and playback. A time burst requests it through `high_performance_slot` when it comes due, and sends its first time frame only once the main loop has granted that request: step 2 calls the listener for every acquire it took, then adds them to `SendspinClient::high_performance_granted_` and wakes the protocol task, which compares the burst's ticket against that count (`high_performance_granted()`). Acquires and releases are counted separately, so an acquire and a release queued inside one stalled tick (a connection dropped before its grant) still reach the listener as a request followed by its release. The hold is released once no burst runs; a burst the next one ends passes the hold to it. Releases wait for nothing. The player holds the same ref count from its drained STREAM_START to its STREAM_END on the main loop, and the source from its drained STREAMING_STARTED to its STREAMING_STOPPED (or the teardown that owes it).

Every role drain in step 7 but the visualizer's and the source's has the same head: it takes (metadata and color: peeks at) its slot first, catches the role up on its current teardown generation (`catch_up_teardown()`), then applies the payload only if its stamp is still the current generation, dropping a stale one with a debug log. Controller, metadata, and color then fire their state callback. Metadata and color leave their states in the slot until `drain_scheduled_state()` (`src/scheduled_state_slot.h`) decides them, which it does with no lock held, since a deadline reads the client clock behind a lock of its own. Artwork clears every channel for a stream end its slot carries, folds the displays into its holds and fires `on_image_display()` when each deadline passes. The player's drain is the main loop's half of the stream end/start handshake (see [Stream End and Start](#stream-end-and-start)), and the visualizer's the main loop's half of its own (see [Visualizer Stream Events](#visualizer-stream-events)): it skips a held event a teardown has overtaken and leaves the catch-up to the role's next one. The source's drain only takes its `name_slot`, which carries no teardown stamp; its stream is driven entirely by its ring events and by its teardown catch-up.

## Ordering Guarantees

### Protocol Task to Main Loop

Protocol-task work bound for the main loop crosses through the Inbox only, and is delivered in the fixed drain order above. A transport close reaches the protocol task out of band: the transport marks its connection's `InboundGate` closed and wakes the task, and the task drops the connection once nothing it received is left untaken, so the messages before a close are dispatched before it. An upgraded inbound connection reaches the task as an accept in the command queue. Connection state is settled on the protocol task before any role event it produces is queued, and role events fire in FIFO order per role.

### Stream End and Start

`stream/end` followed by `stream/start` crosses three threads, and a two-way handshake keeps them in order. Every `stream/start` the player serves gets the next stream ordinal (`PlayerRole::Impl::stream_ordinal`), which numbers both its codec header item and its STREAM_START event:

1. On `stream/end` the protocol task signals the sync task `COMMAND_STREAM_END` with the ordinal of the latest stream it started (`signal_stream_end()`), then pushes STREAM_END as a `PLAYER_STREAM` event onto the inbox ring; on `stream/start` it appends the numbered codec header to the sync task's item list, then pushes the STREAM_START carrying the same ordinal.
2. The sync task finishes the stream and returns to IDLE, clearing `TASK_RUNNING`. A codec header numbered no later than the ended ordinal is discarded when the sync task takes it, so a header whose end overtook it is never started; a later header it takes while the ended stream is still ACTIVE is kept for IDLE rather than decoded into that stream.
3. The main loop moves the ring events into `awaiting_sync_idle_events`. It holds STREAM_END, and everything behind it, until `SyncTask::is_running()` reads false, then fires `on_stream_end()`. While it holds, the drain runs again only when the sync task writes `sync_idle_slot` on its way back to idle.
4. The main loop fires `on_stream_start()` and acknowledges the event's ordinal (`signal_stream_start()`, which sets `COMMAND_START` as the wake).
5. The sync task, which has been holding the codec header since it took it (WAIT FOR CLIENT ACK in `docs/playback-sync.md`), goes ACTIVE once the acknowledged ordinal reaches the header's.

Stream events the main loop drains together still end each stream before the next starts, however the sync task interleaved with them: every codec header the task takes is either discarded (its stream ended), held for its own acknowledgement, or decoded into the stream still active, which is only ever its own stream or one it changes the format of. An acknowledgement for an earlier stream than the header the sync task holds, or one that finds no header pending (the task took that stream's header, met its end and returned it), is stale: the sync task notes idle for it, which releases the STREAM_END the main loop holds behind that start, and the held header waits for its own acknowledgement.

Each `on_audio_output()` write takes its format from the sync task's own decoded stream info (`SyncTask::write_to_sink()`), not from the params the main loop applies at STREAM_START, which can be ahead of the audio being written.

Signalling before pushing is what lets the `is_running()` gate in step 3 release only an end the sync task has already been told to honour. Step 5's wait is what makes step 3 safe: without it the sync task could pass through IDLE and back to ACTIVE before the main loop ever observed it not running, and the held STREAM_END would wait forever. `stream/clear` does not use this path; it signals the sync task directly and appends a marker item to its list, and the sync task discards up to the marker without leaving the stream, keeping its codec header: ACTIVE, or still in WAIT FOR CLIENT ACK. A `stream/clear` with `from_timestamp` appends no marker: the protocol task returns the listed chunks from the cut on itself and sets `COMMAND_STREAM_CUT`, and the sync task judges only the chunk it took before the clear, against the earliest cut made since it took that chunk (`InboundItemList::cut_since_take()`); a cut made earlier already reached the chunk on the list.

The hold in step 3, and step 4, run in `PlayerRole::Impl::drain_events()`, which first applies any current server command (volume, mute, output delay), then walks `awaiting_sync_idle_events`:

```api
PLAYER_STREAM ring events → on_stream_ring_event() → awaiting_sync_idle_events
                       │
                       ▼
         For each event in order:
           ├─ STREAM_END:
           │    Sync task still running → wait for next tick
           │    Sync task idle → fire on_stream_end() if a stream is open, continue
           │
           └─ STREAM_START:
                Take stream_params_slot only if stamped with the START's generation
                Mark stream active, fire on_stream_start()
                Acknowledge the event's ordinal to the sync task
```

### Visualizer Stream Events

The visualizer's stream callbacks fire on the main loop and its frame callbacks on its drain thread, and a two-way handshake orders them the way the player's handshake orders `on_stream_start()` and `on_stream_end()` against `on_audio_output()`. The protocol task numbers every stream event it queues for the visualizer, `stream/start` (whether it starts a stream or updates the running one), `stream/end` and `stream/clear`, and each teardown, with the next lifecycle ordinal (`VisualizerRole::Impl::lifecycle_ordinal`), and stamps each frame with the ordinal current when it arrives (`InboundItemHeader::serial`). A start with no stream running, an end, a clear and a teardown are boundaries: the protocol task stores the boundary's ordinal (`boundary_ordinal`) before it queues the event, and a frame stamped before it is stale. A `stream/clear` with `from_timestamp` is no stream event and takes no ordinal: the protocol task returns the listed frames from its cut on and sets `COMMAND_CUT`, and the drain thread drops the frame it holds when that frame is at or after `cut_since_take()`.

1. The protocol task moves the boundary, recalls the listed frames and wakes the drain thread (`COMMAND_BOUNDARY`), then pushes the event, carrying its ordinal. A STREAM_START first writes its admitted stream, numbered with its ordinal, into `start_slot`, which keeps only the latest start's. An updating start keeps the frames (roles/visualizer/v1.md "Server -> Client: stream/start visualizer object") and moves only the ordinal on. Through a long run of updates, `boundary_ordinal` and the main loop's copy of the drain thread's report (`drain_passed`) trail the ordinals they are compared with by at most `ORDINAL_TRAIL` (`src/visualizer_role.cpp`), which keeps the ordinal comparisons in range.
2. The drain thread reports the latest boundary it has loaded (`passed_slot`) each time it moves on, only from outside a frame callback, before each wait: every staleness check after the report loads that boundary or a later one, so no frame stamped before it is delivered from then on.
3. The main loop moves the ring events into `held_events`. It holds a STREAM_END or STREAM_CLEAR, and everything behind it, until the drain thread has reported its boundary, or the thread is joined; while it holds, the drain runs again only when `passed_slot` is written. It skips an event a teardown has overtaken since (`event_is_current()`).
4. The main loop fires a STREAM_START's `on_visualizer_stream_started()` when `start_slot` holds its notice, or a STREAM_END's or STREAM_CLEAR's callback, then acknowledges the event (`acked_ordinal`, with `COMMAND_ACK` as the wake). A STREAM_START whose notice a later start replaced fires nothing: the later start's acknowledgement, after its newer notice, releases its frames. It acknowledges only the frames stamped more than `ORDINAL_TRAIL` ordinals before it, already stale, which keeps `acked_ordinal` in range through a run of such starts. A clear fired behind such a start, ahead of a replacing start queued after it, acknowledges through the ordinal before its own (`start_owed`, see `acknowledged_through()`), so the clear's frames, received under the replaced configuration, wait for the replacing start's notice. An end acknowledges through the ordinal before its own (`acknowledged_through()`), which releases no frame and keeps `acked_ordinal` near the live ordinal.
5. The drain thread holds a frame until the acknowledged ordinal reaches the frame's stamp (`is_acknowledged()`), so a frame follows every event queued before it arrived. The frame keeps its ring item while it waits, as it does for its delivery time, and waits no longer than its lag bound: a frame still unacknowledged then is dropped as late.

An event the full inbox ring drops (`enqueue_stream_event()`), or one that finds `held_events` full (`on_stream_ring_event()`), never fires and is acknowledged where it is dropped, so its frames flow, ordered against nothing. `acknowledge()` moves `acked_ordinal` only forward, so the protocol task's acknowledgement of a dropped event survives the main loop's of the earlier events it fires after it.

A teardown's main-loop half replaces the events it overtook with the end it owes, numbered with the boundary it reads then (`complete_teardown()`): the teardown's own, which `cleanup()` stores before it moves the generation on, or a later one, which only holds the end longer. Neither side waits on the other with no bound: the main loop never blocks, deferring a held event to the drain the next report runs, and the drain thread waits for an acknowledgement no longer than the frame's lag bound, reporting the boundary it has passed before every wait, so an end or clear the main loop holds is released whatever the drain thread waits for. `stop()` joins the drain thread first (its `COMMAND_STOP` ends any wait), and a joined thread holds nothing.

```api
VISUALIZER_STREAM ring events → on_stream_ring_event() → held_events
                       │
                       ▼
         For each event in order (drain_events()):
           ├─ Overtaken by a teardown → skip, continue
           ├─ STREAM_END / STREAM_CLEAR:
           │    Drain thread running and not past its boundary → wait for passed_slot
           │    Otherwise → fire on_visualizer_stream_end() / on_visualizer_stream_clear(),
           │                acknowledge it (a clear owed a later start's notice: the ordinal
           │                before its own), continue
           │
           └─ STREAM_START:
                start_slot holds a later start's notice → skip, continue
                Otherwise → fire on_visualizer_stream_started(), then on_visualizer_stream_start()
                            acknowledge its ordinal to the drain thread
```

### Source Stream Start and End

The source's input stream needs no handshake across threads: every step of its lifecycle runs on the protocol task, the thread that also sends its chunks (see [Source Streaming Pipeline](#source-streaming-pipeline)).

1. A `server/command` start authorizes one opening on the connection it arrived on. The opening sends `client-stream/start`, moves the stream generation on, opens the stream gate and pushes STREAMING_STARTED, at the command or in tick step 9 of a later tick, once that connection is time-synced and outside a re-handshake's quiet window. A start is ignored when the adopted `client/state` snapshot reports the client unavailable or the connection lacks `'playback'`, and (with one warning) when the role is not running: its config was rejected, or it was added after `start()`. On a connection whose server sent a stop with `unsupported_format`, an opening announces a format within the set every server accepts, an Opus role announcing FLAC, and one whose capture format is outside that set is declined at that point instead: the authorization clears and `client-stream/end` goes out with no stream opened (`SourceRole::Impl::choose_codec()`).
2. A stop, the role's removal, an activation dropping `'playback'` (after its role removals), an unavailable `client/state` snapshot (in step 3, ahead of the `client/state` it sends) and the shutdown pass (in step 2, ahead of the goodbye, outside a quiet window) close the gate, send `client-stream/end` and push STREAMING_STOPPED (`SourceRole::Impl::end_stream()`). A chunk of the closed generation that step 9 takes later is returned unsent, so the end follows the last chunk sent by construction.
3. Inside a re-handshake's quiet window the close owes its end instead. `ConnectionManager::on_server_activate()` calls `SendspinClient::on_activation_applied()` right after it applies the activation that ends the window, so the owed end goes out ahead of the activation's role removals and its `client/state`, and ahead of a new opening, which step 9 of the same tick makes at the earliest. The shutdown pass never repays an owed end: the goodbye and the close follow at once and `cleanup()` clears the debt, so the goodbye alone ends the stream.
4. A lost connection closes the gate without a message in the role's `cleanup()`, and the next connection needs its own start (roles/source/v1.md "Default streaming behavior").

The main loop delivers the events in ring order, `streaming_active` pairing `on_streaming_started()` with `on_streaming_stopped()`; a teardown's main-loop half delivers the stop a torn-down open stream owes.

### Cleanup

When a connection leaves the admitted array, `detach_inbound()` runs first. It detaches the connection's `InboundGate`: its transport drops what it receives from then on, and the protocol task checks the flag before processing each of the connection's messages. Every handler runs on the protocol task, so none of the connection's messages is mid-dispatch while it is dropped. Items a stream role holds for the torn-down stream go back to the ring in the role's own teardown, below.

`cleanup_connection_state()` then tears down the roles no remaining admitted connection owns, on the protocol task. When that is every role it also resets the inbox ring and the group and time-sync slots, and drops the pending pairing notes other than the outcome of an attempt, or the dismissal of a prompt, whose start an earlier drain delivered, a completed pairing's start and success, and the output hold's notes. A drop queues its own notes ahead of the teardown. Each role's teardown is split in two halves, with a `TeardownTracker` (`src/teardown_tracker.h`) on each role recording which teardowns the main loop has caught up with:

- The protocol-task half, the role's `cleanup()`, bumps its `cleanup_generation`, resets its Inbox slots and signals its thread. Everything the role queues from then on, events and slot payloads alike, carries the new generation. A teardown runs on the protocol task between two handlers, or from `stop()` once that task is joined, so a role handler loads the generation once at entry, runs whole under it and does not check it: the stamp is for the main loop and the role threads, which take what the handler queued on either side of a later teardown.
- The main-loop half, the role's `complete_teardown()`, resets what only the main loop touches (the player's held stream events and playback high-performance hold, the controller, metadata and color state, artwork's held displays) and delivers the role's clear: the controller, metadata and color clear callbacks, artwork's `on_image_clear()` for every channel, the visualizer's STREAM_END, which it queues in `held_events` for the drain to fire once the drain thread has passed the teardown's boundary, and the player's STREAM_END, which it queues in `awaiting_sync_idle_events` for the drain to fire once the sync task reads idle. `catch_up_teardown()` runs it once per teardown generation: at the head of every drain, from the event drain before the main loop acts on an event stamped with a newer generation, and from each role drain but the visualizer's before it applies a slot payload. A role drain takes (metadata and color: peeks at) its slot first and only then catches up to the role's current generation, so a payload the next connection wrote right after the teardown is applied after the clear, never wiped by it, and a payload from the torn-down connection, stamped with the older generation, is dropped instead of applied after its clear. The controller's supported-commands mask carries the same stamp, so `send_command()` reads a torn-down connection's mask as empty, and the command it queues carries the stamp it passed under, so a teardown between the check and the protocol task's drain drops the command there.

The source's `cleanup()` closes the stream gate without a message and clears the authorization; it recalls nothing, since the source holds no inbound ring item. The player's, the visualizer's and the artwork role's `cleanup()` also return what the sync task, the visualizer drain thread or the artwork decode thread has not taken, right after the generation bump and on the thread that hands the items over (`InboundConsumer::recall()`), so every item recalled carries an older stamp; a consumer that takes such an item between the bump and the recall returns it, by its stamp, without acting on it. The visualizer's `cleanup()` also moves its boundary on (see [Visualizer Stream Events](#visualizer-stream-events)), so its drain thread returns a frame it holds. The artwork decode thread, woken by its `cleanup()`, also drops the images it assembles or parks once it sees the generation move on. A role removed by a `server/activate` takes the same path. In `stop()` the role threads are joined and their lists returned and unbound (`InboundConsumer::unbind()`) before the main loop runs the roles' `cleanup()`, whose recall then finds no ring bound.

### Callbacks During Dispatch

No listener, role or provider callback calls `loop()`, `start()` or `stop()` (`client.h`), and the requests a callback may make (`connect_to()`, `disconnect()`, a controller command, ...) are queued or posted to the protocol task. So no drain runs beneath another, and no role's main-loop half runs while one of its callbacks is on the stack: each drain delivers everything it took. A teardown the protocol task runs during a callback is caught up, through the stamps described under [Cleanup](#cleanup), the next time a drain reaches that role, later in the same drain or in the next one, always after the callback returns. A payload a drain takes after one of its callbacks has run is taken only under its own stamp, so one a later teardown's next connection wrote meanwhile stays pending: the player takes its stream parameters with the STREAM_START's stamp (`GenerationSlot::take_stamped()`).

## Message Flow

### Receive Path

Encryption is mandatory, so every application message arrives as a binary Noise frame and is routed by the first byte of its decrypted plaintext. Text frames carry only the pre-transport handshake.

```api
Transport thread (IXWebSocket / esp_http_server / esp_websocket_client)
  │
  ├─ A chunk that does not fit its frame closes the connection unwritten (ESP client,
  │  WsFrameChunks)
  ├─ An empty message closes the connection, admitted or not
  ├─ Admitted connection: receives the message straight into an InboundRing item
  │  (waits up to INBOUND_ACQUIRE_TIMEOUT_MS for room, else closes the connection with a
  │  warning: see The Inbound Ring); a message longer than the ring takes
  │  (InboundRing::max_message_bytes()) goes to the fallback buffer, waiting the same bound
  │  for the previous one to be consumed, else closing the connection the same way; a
  │  detached connection's messages are dropped (the ESP server drains each frame into a
  │  discard buffer sized to the longest message a conforming server sends,
  │  InboundRing::largest_message_bytes(), and closes on a longer one)
  ├─ Unadmitted connection: receives into its fallback buffer and publishes it as the one
  │  pending message (waits up to InboundGate::WRITABLE_WAIT_MS for the previous one, else
  │  closes); a message over InboundGate::PRE_ADMISSION_MESSAGE_BYTES closes
  ├─ A message split across WebSocket frames is assembled in the fallback buffer, then copied
  │  into a ring item (admitted) or published (unadmitted)
  └─ wakes the protocol task
         │
Protocol task: SendspinClient::protocol_tick()
  ├─ per connection: its pending fallback message, once its earlier ring items are taken
  └─ ring items in arrival order
     → both through SendspinClient::process_inbound() → SendspinConnection::process_inbound_message()
     ├─ detached connection → dropped (teardown guard)
     ├─ Text frame → handshake driver only (server/init, noise/handshake)
     └─ Binary frame → Noise transport active?
        ├─ no  → refused
        └─ yes → decrypt in place, reassemble Noise-level fragments (copied); an AEAD
                 failure, an empty plaintext or a malformed fragment sequence closes silently
                 └─ SendspinClient::process_inbound() dispatches on the plaintext type byte:
                    ├─ MSG_TYPE_JSON_BODY → SendspinClient::process_json_message(), which closes
                    │  silently on a malformed body
                    └─ other → SendspinClient::process_binary_message(), which hands
                       a player, visualizer or artwork part message over in its ring item
```

### Dispatch (protocol task)

Role-bound traffic reaches a role only from the admitted connection that owns it (`ConnectionManager::owns_role()`); ownership implies the role is active on that connection. The player and visualizer streams and the source's start also need the connection to declare `'playback'` (`carries_playback()` in `src/client_dispatch.cpp`); the artwork stream does not. Establishment and pairing traffic is handled for any managed connection (see [Handshake and Admission](#handshake-and-admission)).

A field value outside the fixed range or length limit its definition gives, in a message or role section the client parses, closes the connection through `ConnectionManager::close_on_malformed_message()`, with nothing in its message applied (messaging.md "Out-of-range values"). The parsers report it as `ParseOutcome::REJECTED`; a section for a role the connection does not own is not parsed, and one whose command the client does not offer is ignored whatever its values.

| Message | Action on the protocol task |
|---------|------------------------------|
| `server/hello` | Records server info and the codecs its source@v1 support object lists on the connection, and sets `server_hello_received_` |
| `server/activate` | `ConnectionManager::on_server_activate()`: admissibility and pairing-method checks, what the roles owed until the activation (`SendspinClient::on_activation_applied()`), role ownership and removals, the end of the streams the kept roles still run when it drops `'playback'` (`SendspinClient::end_playback_streams()`), a `client/state` when the active roles or the commands the connection is offered changed (`SendspinClient::listing_stale()`), and admission of a nursery connection the activation makes operational |
| `server/time` | Claims the connection's `client/time` frame in flight, dropping a reply that answers none, and feeds the measurement to the connection's own time burst |
| `server/state` | Writes the controller and color slots; the metadata role copies its kept text into its slot place (`MetadataRole::Impl::handle_server_state()`, see [Memory](#memory)). |
| `server/command` | Writes a `set_name` to `name_slot` when the connection takes it (`SendspinClient::takes_set_name()`), ignoring the client object unread otherwise; merges the one value a player command names into the player's `command_slot`, when the last `client/state` sent to the connection listed the command (`AdmittedEntry::player_commands_listed`; `set_output_delay` and `set_multichannel_group` also only while `SendspinClient::withholds_paired_only_commands()` is false), ignoring the player object otherwise; a `set_multichannel_group` fills `multichannel_group_slot` from the document in place instead (`PlayerRole::Impl::handle_set_multichannel_group()`), once `check_multichannel_group()` passed it; the source object starts or ends the input stream (see [Source Stream Start and End](#source-stream-start-and-end)), or, for a `set_name` the connection takes (`SendspinClient::takes_source_name()`), writes the source's `name_slot`. The group and the input name are handed over only once nothing in the message is a protocol error |
| `group/update` | Merges into `group_slot`, from the primary admitted connection only; a `group_id` that is absent or not 43 base64url characters closes the connection, whichever connection sent it (`group_id_from_wire()`) |
| `stream/start` | Player writes the codec header, numbered with the stream's ordinal, into an item it acquires from the inbound ring (a bounded wait) and appends it to the sync task's list, then writes its params slot and pushes STREAM_START; visualizer records the negotiated types, spectrum bin count and downbeat tracking, moves its boundary on for a new stream (below), writes the admitted stream to its start slot and pushes STREAM_START; one that updates the running stream keeps the listed and held frames (roles/visualizer/v1.md "Server -> Client: stream/start visualizer object"); artwork marks its stream active, discards the pending image of each channel whose configuration changed, and appends a marker naming those channels to its decode thread's list. A malformed `stream/start` (`ParseOutcome::IGNORED`) ends the stream of each role whose section it carried, as a `stream/end` naming them does |
| `stream/end` | Pushes a STREAM_END event for the player and the visualizer and writes the artwork role's to its display slot, signals the sync task with the ordinal the stream ended and releases its listed audio from the player's quota, recalls the visualizer's listed frames and moves its boundary on (`VisualizerRole::Impl::move_boundary()`, `recall_frames()`; every stream command but an updating `stream/start` and a `stream/clear` with `from_timestamp`, and `cleanup()`, do both, and the drain thread returns the frame it holds; see [Visualizer Stream Events](#visualizer-stream-events)), and appends a marker for every channel to the artwork decode thread's list |
| `stream/clear` | Visualizer moves its boundary on (see `stream/end`) and pushes STREAM_CLEAR; player signals the sync task, releases its listed audio from the player's quota and appends a clear marker to its list. With `from_timestamp`, each returns its listed items from the cut on and signals its consumer thread, which judges the item it holds; no event is pushed |
| Pairing messages, `pair/abort`, `server/unpair` | The pairing state machine and record revocation in `ConnectionManager`; once a record is removed, each admitted connection whose listed commands are no longer those it is offered gets a new `client/state` (`SendspinClient::note_records_changed()`), and the connection that sent `server/unpair` is closed |
| `server/pair-finalize` | Commits the pending record to `RecordStore` in RAM and queues the provider write, then resends `client/state` to each admitted connection whose listed commands are no longer those it is offered (`SendspinClient::note_records_changed()`) |
| Player audio (binary) | `PlayerRole::Impl::handle_binary()` has a message too short for its header close the connection, ahead of every discard. A chunk is discarded while the adopted client/state snapshot reports the client unavailable (`SendspinClient::adopted_state_available()`), so the gate flips with the `client/state` the tick sends, or while the connection lacks `'playback'`; otherwise the handler charges its ring item to the player's quota and appends it to the sync task's list (a reassembled chunk is first copied into an item); over quota, it is dropped with a throttled warning |
| Artwork (binary) | `ArtworkRole::Impl::handle_binary()` checks the transfer sequence and hands the decode thread an announce item, then each part in its ring item, charged to the artwork quota (a reassembled part is first copied into an item); a cancel, a refused image or a part dropped over quota hands a marker that discards the channel's pending image instead |
| Visualizer (binary) | A reserved type (21-23) is ignored in dispatch. `VisualizerRole::Impl::handle_binary()` has a message too short for its timestamp close the connection, ahead of every discard (a frame outside a stream, which every frame on a connection without `'playback'` is), and hands the frame's ring item, stamped with the lifecycle ordinal (see [Visualizer Stream Events](#visualizer-stream-events)), to the drain thread the same way, against the visualizer's quota. It fits each frame to the stream it arrived under, so the drain thread decodes with no configuration: a spectrum frame short of the negotiated bin count is dropped and one longer is cut to it, and a beat frame's downbeat bit is cleared unless the stream tracks downbeats |

## Source Streaming Pipeline

The source role is the player's inverse: audio flows from the consumer's capture thread through the source task to the protocol task, which sends it. Every hand-off is a ring item, so no thread waits for another and none holds a lock while it works.

### Capture

`SourceRole::write_audio()` copies each write into one item of the capture ring (`SourceTask::capture_ring_`), without waiting or allocating, stamped with its first sample's capture time and the stream generation it read from the stream gate (`SourceRole::Impl::stream_gate`). It accepts audio only while the gate is open, and only whole frames that fit one capture item. A full ring refuses the write and records the overflow against its generation; a write longer than any item is refused without one, keeping the queued audio. The capture ring is created by the role's first start and kept until the role is destroyed, since the capture thread may write at any time; the gate keeps it unused while no stream is open.

### Source task

The source task takes the capture items and copies them, across item boundaries, into one chunk of `chunk_duration_ms` at a time: into the encoder's `input_buffer()` when it has one, otherwise straight behind the chunk header (`SOURCE_CHUNK_HEADER_SIZE`) of the outbound ring item it acquired for the chunk. A chunk is anchored on its own first sample (`source_entry_anchor_us()`). A full chunk is encoded through the `SourceEncoder` seam into the item, its header records the anchor less the encoder's lookahead, the generation and the message length, and the item is completed and the protocol task woken; a failed encode completes it empty, which the protocol task returns unsent. Every outbound item is reserved at the largest payload (`OutboundRing`, "Item sizes"): the PCM chunk, or for a `FLAC` or `OPUS` config the larger of that and the largest output of its encoders (`FlacSourceEncoder::max_payload_bytes()`, `OpusSourceEncoder::MAX_PACKET_BYTES`), since an `OPUS` role streams FLAC to a server that does not list opus, and either streams PCM to one that lists neither.

The encoder is chosen per stream, from the codec `SourceRole::Impl::choose_codec()` stored for the generation before the gate opened it, and reset at the stream's first chunk. A FLAC stream encodes each chunk into one FLAC frame, its block the chunk (`FlacSourceEncoder`), and `client-stream/start` carries the `fLaC` marker and STREAMINFO block the encoder built at construction as its `codec_header` (`SourceTask::codec_header()`). An Opus stream encodes each chunk into one CELT-only packet (`OpusSourceEncoder`). Before the first chunk of a run's first Opus stream, the task encodes one silent frame (`SourceEncoder::warm_up()`), so micro-opus allocates the thread's pseudostack there rather than inside a chunk's encode, and a run that never streams Opus never allocates it.

A capture item of a generation the gate no longer admits is returned unread, and a chunk whose generation changes part-way is completed empty, so no audio crosses from one stream into the next. When a send stall fills the outbound ring, the task holds its capture item and retries every chunk duration, checking the stop bit and the gate between waits, while the backlog builds in the capture ring. If that ring overflows, the task drops the backlog and the chunk in progress and resumes from live capture (roles/source/v1.md "Source Audio Chunks (Binary)"). The partial chunk in progress when the task stops is completed empty.

### Protocol task

Tick step 9 (`SourceRole::Impl::send_chunks()`) takes the completed chunks and sends each whose generation is the open stream's, on the stream's connection while that connection owns the role and is operational. It writes the type byte and the big-endian server time of the header's capture time, mapped through that connection's own time filter as the chunk is sent, then lends the item to `SendspinConnection::send_app_binary_lent()`. Anything else (a closed stream's chunk, an empty one, one inside a re-handshake's quiet window, where the stream persists but nothing may be sent) is returned unsent. A send that fails after its encrypt closes the connection, which step 10 drops; the stream closes with it, as for any lost connection.

The outbound ring is created by the role's start and destroyed by its `stop()`, after the source task is joined. That order is what keeps every lent item inside it (`OutboundRing`, "Lifetime"): `SendspinClient::stop()` joins the protocol task and stops the server, which returns every item httpd still held, before it stops the role threads.

## Noise Encryption

Every connection is encrypted with Noise KKpsk2; the library is always the responder.

### Handshake

```api
Client -> Server: client/init   (client_id, version, cipher suite)
Server -> Client: server/init   (server_id, cipher suite)
Server -> Client: noise/handshake msg1 (Noise KKpsk2 initiator message)
Client -> Server: noise/handshake msg2 (Noise KKpsk2 responder message)
-- transport active from here --
Server -> Client: server/hello  (encrypted, server name, source codec set)
Client -> Server: client/hello  (encrypted, device info, pair_methods)
Server -> Client: server/activate (encrypted, activities, active_roles)
```

`ConnectionManager` sends `client/init` once the WebSocket upgrade completes: when the accept is taken for an inbound connection, on the next tick for an outbound one. msg1 names the PSK to use by `psk_id` and category, and `RecordStore::resolve_by_psk_id()` resolves it on the protocol task (connection.md "Pre-Shared Key"):

- `lt`: a long-term record from a completed pairing, bound to its `server_id`
- `pr`: the Pairing PSK, from the config, persistence, or generated at first start
- `sn`: the published Sentinel PSK, which authenticates nothing

A lookup miss in the initial handshake completes with the Sentinel PSK (connection.md "Sentinel Fallback"); a miss during a re-handshake fails it. The resolved category is stored on the connection. It decides which activations the connection may be admitted with (`src/admission.h`, messaging.md "server/activate") and, while the connection is the primary admitted one, what `SendspinClient::is_paired()` reports (a flag `refresh_published_state()` writes each tick).

### Transport

Once active, each Noise frame carries `[type byte][payload]` in one binary WebSocket frame. A server message too large for one frame arrives split into `MSG_TYPE_FRAGMENT` frames (messaging.md "Fragmentation") and is reassembled; the client's own messages always fit one frame (a larger one is refused). `MSG_TYPE_JSON_BODY` marks JSON, and every other type is a binary role message.

A send that fails from the encrypt on leaves the peer unable to authenticate any later frame: `NoiseTransport` refuses every later send before its encrypt (`is_send_desynced()`), and the connection closes itself without a goodbye (`SendspinConnection::settle_noise_send()`). The detached gate is the loss report: the tick drops the connection in step 6 for a send of steps 1 to 5 and in step 10 for one of steps 7 to 9. A send refused before its encrypt spends nothing and leaves the connection up. A release detaches the gate before its goodbye, so a failed goodbye closes nothing twice. The ESP server writes on its httpd worker after the send returns, so a write that fails there closes the connection from the worker, reported through `close_callback`.

Every JSON message the client sends is serialized straight into the transport's send buffer (`NoiseTransport::stage_json()`) and encrypted there in place, or before the handshake sent from there as a cleartext text frame (`SendspinConnection::send_json()`); its text is never built on the heap. `client/time` is formatted into the same buffer, and the re-handshake's msg2 is staged there before `send_msg2_and_swap()`. `client/init` alone goes out from the copy the handshake keeps for its prologue. None is ever fragmented: a JSON message longer than one frame, or a document that overflowed its allocator, is refused before the encrypt.

A binary message a producer writes into an `OutboundRing` item is sent without a copy (`SendspinConnection::send_app_binary_lent()`): the protocol task encrypts it in place and lends the item to the transport. Ownership on every path is `OutboundRing`'s ("Lending"); the ESP server queues a header-only block from its lent pool to the httpd worker, which writes the frame and returns the item from its own thread. httpd drops work queued after its shutdown without running it, so `SendspinWsServer::stop()` returns the item of every lent block still claimed once `httpd_stop()` succeeds (`SendspinServerConnection::reclaim_discarded_sends()`); a ring's owner therefore stops the server before it destroys the ring.

The server may start a new handshake inside the transport at any time (connection.md "Re-handshake"). The connection swaps its `NoiseSession` once msg2 is written, then goes non-operational until the next `server/activate`; until then the client sends no application message, and a watchdog drops a connection that is never re-activated.

### Pairing

A `server/activate` declaring the `pairing` activity enters pairing on the protocol task, alongside any playback (pairing.md "Entering and leaving pairing"). For the Pairing PSK method:

```api
Server -> Client: server/activate (activities=["pairing"], method=pairing_psk)
Client -> Server: client/pair-init
Client -> Server: client/pair-finalize (long-term PSK)
Server -> Client: server/pair-finalize
Server -> Client: noise/handshake msg1 (re-keying onto the new long-term PSK)
Client -> Server: noise/handshake msg2
Server -> Client: server/activate (normal operational flow)
```

The new long-term record must resolve for the re-handshake that immediately follows, so the `server/pair-finalize` handler commits it to `RecordStore` in RAM on the protocol task. The persistence provider is main-loop-only, so the durable write is staged through `persist_slot` and performed by the next drain's `flush_pending_persistence()`, or by the client destructor if it comes first, before `on_paired` fires. Every other change to persisted state (an unpair, a playback handoff, the last-played server) takes the same route: the RAM half runs on the protocol task where the change is decided, and the provider write is left to `flush_pending_persistence()` on the main loop, so a slow flash commit never stalls connection work. The pairing-code methods (CPace) run their state machines in `ConnectionManager` on the protocol task too.

The pairing window and the out-channel hold are client-wide, not per connection: `ConnectionManager` keeps one window, and the hold covers a gated attempt on any admitted connection, so a hold opened for one connection's attempt silences another connection's player. The protocol task writes the hold to `output_held_`, which the sync task and the visualizer drain thread read, and to the main loop as pairing notes, which a teardown never drops since the window outlives the connection.

## Connection Lifecycle

### Slots

Every slot belongs to the protocol task; nothing else reads or writes it, except `reaping_`, which the main loop takes over while the client is stopped (`finish_stop()` and `loop()`).

| Slot | Purpose |
|------|---------|
| `admitted_` | The admitted connections, `MAX_ADMITTED` entries (one today), each with the roles it owns (`AdmittedEntry`) |
| `nursery_` | Unproven connections (inbound or outbound) awaiting establishment, bounded by `MAX_NURSERY_ENTRIES` |
| `reaping_` | Released outbound connections whose transport may still be connecting, bounded by `REAPING_CAPACITY` (`ReapEntry`) |
| `closing_` | Connections the shutdown pass took out of the slots and closed, kept for `finish_stop()` to release, bounded by `MAX_OPEN_CONNECTIONS` |

All hold `std::shared_ptr<SendspinConnection>`. On the ESP server path these are observers; see [Server Connection Ownership (ESP)](#server-connection-ownership-esp). The other holders of a connection reference are the protocol task's per-tick snapshot (`snapshot_connections()`), an accept waiting in the command queue, and the ESP platform server (the httpd session slot, the owner on ESP). No reference leaves the protocol task for a consumer or role thread: what they read about the connection goes through the published slots.

An outbound connection's destructor joins its transport, which for one still connecting waits out the rest of the connect. So the protocol task never drops a released outbound attempt still connecting itself: every release of one (a `disconnect()`, a `connect_to()` replacing the pending attempt, the establish reap, a displaced or lost connection that never opened) closes its transport without blocking, which leaves the attempt to end on its own (`close_transport_now()` on each platform says why), and parks it in `reaping_`. The reap pass in the tick drops it once its inbound gate reports the transport closed or its upgrade completes, when the join is short, or at its deadline (`SendspinClientConnection::CONNECT_TIMEOUT_MS` after the release); a release that finds the list full drops the entry parked longest instead, and in those two cases the join is bounded by what remains of the connect. On ESP that includes the DNS lookup, which `CONNECT_TIMEOUT_MS` does not cover: lwIP's resolver gives up on a server after 7 s and tries each configured one (`CONFIG_LWIP_DNS_MAX_SERVERS`, 3 by default), so a drop at the deadline can hold the protocol task for up to about 21 s behind a stalled lookup. A connection whose upgrade had completed is released in place: the protocol task pays its destructor's stop of an open transport, on ESP up to the websocket task's one-second read poll on an idle socket, and a goodbye release has already stopped it synchronously, usually at once since the peer closes on the goodbye. The shutdown pass parks a nursery attempt still connecting the same way, into a spare entry beyond `REAPING_CAPACITY` so it evicts nothing unless an attempt left over from the previous run still holds the spare, and from then until the next `start()` the reap pass drops nothing at its deadline, so `stop()` does not start a join of an attempt still connecting: `finish_stop()` closes what is parked and drops only the entries whose transport has closed, and `loop()` drops the rest while the client stays stopped, once each closes or opens (one opened entry per call: on ESP an attempt that opens after its release stays open until its destructor stops it). A restart's reap pass takes over what is left, deadlines included, and the client's destructor joins whatever remains. A join the task had already begun when `stop()` closed admission (a deadline drop or an eviction in an ordinary release) still runs to its end before the final tick.

Every role this client drives has at most one owner among the admitted connections. Ownership gates role dispatch, the routing of role messages (controller commands) and the role objects of each connection's `client/state`. A connection owns the roles it activates that no other admitted connection owns (`claimable_roles()`); arbitration runs only when a newcomer wants a role an admitted connection owns, or when no slot is free (`admission_conflicts()`). The primary admitted connection, the owner of the player or else the first admitted one, is the one whose clock, server information and group the client reports. With one slot every role is owned by the one admitted connection; raising `MAX_ADMITTED` admits connections that share the roles between them.

### Handshake and Admission

1. An inbound connection is delivered by the platform server once its WebSocket upgrade completes, as an accept in the command queue; the protocol task takes it into the nursery and sends `client/init`. An outbound connection enters the nursery from `connect_to()` and sends `client/init` once its upgrade completes. The rest of the Noise handshake runs on the protocol task as messages arrive.
2. Once `server/hello` arrives, the nursery scan sends `client/hello` (messaging.md "Client -> Server: client/hello").
3. The connection is operational once both hellos are exchanged and its first `server/activate` arrives, in either order relative to the hellos. That activate is checked for admissibility against the connection's PSK category and the roles `client/hello` lists (`SendspinClient::listed_roles()`) when it is processed, and a rejected one closes the connection.
4. The activation handler admits a connection the activation makes operational before it returns (the nursery scan covers a hello that completes after the activation), arbitrating against the admitted connections it conflicts with, mainly by highest activity (playback over pairing over none); `should_admit_connection()` in `src/admission.h` has the full rules.
5. A losing newcomer is released with a goodbye; a displaced incumbent is dropped, and the roles no remaining connection owns are torn down.

Because the activation is applied before the connection's next message is parsed, the role traffic a server sends right behind its `server/activate` finds the connection admitted and owning its roles. The first `client/state` opens the server's binary traffic for the roles, so it is never sent to a connection that is not admitted yet. It waits for the clock's first measurement, and step 8 of [the tick](#the-protocol-tasks-tick) sends it.

A later `server/activate` can remove roles. Each removed role runs the same `cleanup()` a lost connection runs, but the inbox ring is not reset, since the roles that stay active keep their queued events; the `cleanup_generation` stamp drops the removed role's stale ones instead. Nothing is restarted when an activation adds the role back: its role thread never stopped, so it returns through the `client/state` that activation publishes and, for a stream role, the next `stream/start`.

### Time Filter Slot

Each connection's `SendspinTimeFilter` is a member of the connection, used on the protocol task only: its burst feeds it, and the source's chunks are converted the other way there, through the stream connection's own filter. Role threads convert server timestamps through `SendspinClient::is_time_synced()` and `get_client_time()`: the sync task per chunk, the visualizer drain thread per frame. The sync task also takes the server's drift per chunk, through `server_drift_ppm()`. All three read the primary admitted connection's clock through `ConnectionManager::clock()`: a `TimeTransform`, the filter's offset and drift as of its latest measurement, copied out of `published_` under the leaf `published_mutex_`, so a reader never waits on the protocol task and shares nothing with the connection, whose destructor can join a transport thread. `refresh_published_state()` (tick step 11) takes each admitted slot's transform and writes them, with the primary's slot, whenever one changed: a measurement, a new connection in the slot or a new primary.

Each getter reads the slot once, so a caller that checks `is_time_synced()` and then calls `get_client_time()` can see two different connections across a server handoff. A drop or handoff commands the stream to end before it changes the slot, so the sync task leaves the stream before transferring such a chunk; the shutdown pass empties the slot before the role threads stop, and the 0 an empty slot returns reads as late.

### Client Start and Stop

`SendspinClient::start()` validates the pairing config, validates the application roles in `config_` and normalizes their support objects, creates the `RecordStore` and identity, loads persisted state, creates the inbound ring whatever roles are enabled, since every admitted connection receives into it, the time replies included (see [The Inbound Ring](#the-inbound-ring)), starts the threaded roles with it (the source task, which needs no inbound ring, with the protocol task to wake), builds a trial `client/hello` and fails if the longest one a connection could send is over the size cap, publishes the first `client/state` snapshot, opens `ConnectionManager` for admission (starting the WebSocket server at once when the network provider, polled here on the main loop, already reports ready; otherwise the protocol task starts it once a `loop()` finds the network ready and wakes it; with `accept_inbound_connections` off, no server starts), and starts the protocol task. An accept the server delivers before the task starts waits in the command queue.

`SendspinClient::stop()` is synchronous and ordered so that every producer is gone before any state is reset:

```api
0. lifecycle_ = STOPPING (loop() becomes a no-op, and every request that queues a command or
   posts a request is ignored, from another thread or from a callback fired below)
1. Signal the visualizer and artwork threads to stop, without joining. The player is not
   signalled yet: it keeps returning the ring items it plays, so a transport waiting for ring
   space is not parked behind a stopped consumer
2. ConnectionManager::close_admission(), which closes admission under the queue lock
   (ProtocolTask::close_accepts()): a delivery from here on is refused at its push, on the
   delivering thread, and its transport closes it without a goodbye
3. ProtocolTask::stop(): the final tick acts on the commands queued and the requests posted so
   far (an accept already queued is refused) and runs the shutdown pass (end an open source
   stream, snapshot the pairing-UI flags, detach every connection, send those past their Noise
   handshake a shutdown goodbye, close each, park an outbound attempt still connecting), then the
   join
4. ConnectionManager::finish_stop(): close every released outbound connection still parked for
   reaping, stop the ws_server (joining its transport threads), release the connections the
   shutdown pass kept and the parked ones whose transport has closed (an attempt still
   connecting stays parked); then drop any command still queued and any request still posted
5. Join all role threads; each then returns its items to the ring, and the emptied inbound ring
   is released; the source destroys its outbound ring, every item back since step 4
6. Queue the pairing-UI dismissals the step 3 snapshot calls for, and behind them the release
   of an output hold the shutdown pass ended, then cleanup_connection_state() for every role
   (the protocol-task halves run here, on the main loop)
7. drain_inbox() runs each role's main-loop half (its clear; the player's on_stream_end(), the
   source's on_streaming_stopped()), the high-performance releases the shutdown pass queued,
   the owed provider writes, and the pairing notes step 6 queued, each exactly once: a dismissal step 6 queues beside one an
   earlier drop left pending is a coalesced note type, delivered once
8. lifecycle_ = STOPPED
```

The library's last reference to a connection is therefore dropped on the protocol task, or on the main loop in step 4 once the task is joined (for an outbound attempt `stop()` left parked: by a later `loop()`, the next run's protocol task or the client destructor), never on a role thread. An ESP inbound connection, owned by its httpd session, is destroyed by its transport when the session is freed, and a host connection the client refused at delivery by its transport's open handler once the delivery has returned (see [Server Connection Ownership (ESP)](#server-connection-ownership-esp)). The client destructor performs steps 1 to 5 (the transport teardown, the role threads' join and the inbound ring's release), storing a client name, multichannel group or input name a server set since the last drain once the protocol task is joined, then drops the high-performance requests no drain applied (they were never granted, so the listener never heard them) and releases the holds the main loop applied, its only listener call; it dispatches no teardown or clear callback, and performs the provider writes still owed once the connection manager is gone. A role thread's callback can run until step 5 joins it, so listeners must outlive the client.

On the ESP server, each shutdown-pass `disconnect()` posts up to two messages to httpd's control socket (the queued goodbye, if one is sent, and the close), so a stop with many peers posts a burst there that lwIP's UDP receive mailbox must hold; a stop with `server_max_connections` peers is on the on-device checklist.

### Server Connection Ownership (ESP)

On ESP, a `SendspinServerConnection`'s lifetime belongs to its httpd session rather than to `ConnectionManager`:

1. `SendspinWsServer::open_callback` creates the `shared_ptr` and stores a copy in a free entry of the server's session slots (`sessions_`, `MAX_SESSIONS` entries, the cap on httpd's `max_open_sockets`), set as the session context with a `free_fn` that resets it. That copy is the authoritative reference. A session that finds no free slot, or no memory for the connection, is refused before anything else is created; the first cannot happen, since httpd frees a session's slot before it marks the session free.
2. Once the upgrade completes, `ConnectionManager::on_new_connection()` receives the same `shared_ptr` on the httpd task and queues it as an accept; the protocol task's nursery entry keeps a copy as an observer. A refused accept (a full command queue, or admission closed) makes the server close the session, whose slot still owns the connection, so the refusal never destroys it on the httpd task.
3. The WebSocket handler looks the connection up through the session context each time it runs. Queued send workers capture a `weak_ptr` and lock it when they run, rather than a socket number, which httpd can reuse for a different session after the original closes.
4. On close, httpd calls `close_fn`, which marks the connection's inbound gate closed and wakes the protocol task; the task drops its observer once the messages the session delivered before closing are processed. httpd calls `free_fn` right after `close_fn` returns, whatever work is still queued for the session, which is why queued send workers hold a `weak_ptr` (step 3).

On host, IXWebSocket callbacks hold a `weak_ptr` to the connection the manager accepted and lock it per message, so this scheme is not needed. A connection the client refuses at delivery is closed and released by the open handler once the delivery has returned, so the refusal does not destroy it inside the delivery either; holding it until the socket's Close would only add a reference cycle through the WebSocket's own callback, since its destructor is trivial and the IX server owns the WebSocket.

## Memory

The library allocates from heaps that fail differently. `operator new`, behind every `std::string`, `std::vector` and `std::make_shared` and any `std::function` whose capture outgrows its small buffer, draws on ESPHome only on internal RAM and aborts when it fails. The `platform_malloc` family (`src/platform/memory.h`, behind `PlatformBuffer` and the JSON arena's overflow) places each block by its `MemoryLocation`, and noise-c allocates its handshake, cipher and hash states with `calloc`; both report a failure, which the caller turns into a refused or closed connection or a dropped message. The exceptions are hashing a PSK into its `psk_id`, which aborts when noise-c cannot allocate the hash state, but only while `start()` loads the record store (`psk_id_for()` on a `std::array`), and deriving `SENTINEL_PSK` the same way at static initialization; a pairing that cannot hash its new PSK fails instead. Construction, `add_*()` and `start()` use any of them. After `start()`, the per-connection and per-message buffers come from the `platform_malloc` family: the connection object of an ESP accept and of every `connect_to()`, with its `shared_ptr` control block (`make_connection_in_block()`: `std::allocate_shared()` into a block reserved first, so a failure refuses the session or the connect), the JSON arena's overflow, the handshake's prologue and msg1 buffers, the fallback buffer, the Noise transport's reassembly and send buffers, and on ESP a send that does not fit the `FixedBlockPool`. The sync task's decode buffer comes from the same family, one size for every codec (`DECODE_BUFFER_CAPACITY`), allocated once as its thread starts, where a failure fails `start()`. On first use the task allocates the FLAC decoder, in a `PlatformBuffer` from the first FLAC header and kept for later ones, where a failure fails the header and the stream's chunks are discarded unplayed. micro-opus allocates its decoder state at the first Opus packet, placed by its own Kconfig, reallocates it only for more channels, and allocates its working memory once per thread; a failure of either ends the stream the same way. micro-flac allocates the rest of its state with `FLAC_MALLOC`, which fails the same way, its sample buffers again only for a stream with larger blocks or more channels than any before it; its own `operator new` allocations, an Ogg demuxer and stored metadata blocks, never run on the `fLaC` and last-STREAMINFO `codec_header` the parser hands on. The visualizer's spectrum bins are reserved by `start()` for the configured `n_disp_bins` when the configuration requests the spectrum type, and a stream serving another bin count drops its spectrum frames, so the drain thread never grows them. `connect_to()` takes its URL by value and moves it through the request slot into the transport, so the library copies none of it. The host transport, whose IXWebSocket API copies each frame into a `std::string` and which makes a host accept's connection object with `std::make_shared`, and the host-only message trace sit outside this model: ESP replaces the first with esp_http_server and esp_websocket_client and builds without the second.

Bounded values stay inline: the ids and names a connection holds (`IdText`, `ServerName`), the client's own name (`FriendlyName`, in `EventState`, `name_slot` and the `client/state` snapshot), the player's multichannel group (`MultichannelGroupState`, in the player's `Impl`, its slot and the snapshot, with the speaker views `multichannel_group()` hands out; `on_multichannel_group_changed()` views a copy the role keeps), the source's input name (`FriendlyName`, in the source's `Impl`, its `name_slot` and the snapshot; `on_input_name_changed()` views the drain's copy, taken from the slot onto the main loop's stack), activity, player and controller command, visualizer type and source codec sets (`EnumSet`), role sets, `stream/start`'s artwork channels (`InlineVector`) and its player's FLAC codec header, decoded as it is parsed (`FlacCodecHeader`), the protocol task's slot tables and the ESP server's session slots and pending upgrades (`InlineVector`, `std::array`), each connection's `NoiseSession`, which owns the noise-c handshake and cipher states, and `NoiseHandshake`, a pairing attempt's CPace state, its PRS and the code it emits (`InlineText`), and the pairing records (`PairingRecord`, its ids `IdText`): the one a pairing holds pending on its connection and those the record store holds, reserved for `max_pairing_records` when `start()` builds the store. The store's mutators mark the slots a flush owes in a bitset, and the flush encodes one write at a time into a buffer on the main loop's stack. The client/state snapshot is held in three places for the client's life: the main loop builds it in place in `EventState`, since it is too large for that stack once it carries a multichannel group, `ProtocolTask::publish_state()` copies it into the task's slot, and the protocol task takes it from there straight into its adopted copy (`TaskState::client_state`). The player encodes and reads its stored group blob in a buffer its `Impl` holds. CPace hashes each length-value piece of its transcript as it encodes it rather than building the transcript first. The pairing notes for the main loop trade two buffers reserved at construction between the slot and the drain (`InboxSlot::exchange()`). Role sets take two shapes: ownership, admission and `client/state` intersect and complement them, so `ActiveRoles` and the admitted slots hold `uint16_t` role masks (`role_mask_bit()`, `ALL_ROLES_MASK`), while the roles a `stream/start`, `stream/end` or `stream/clear` covers are only filled and looked up, so they are an `EnumSet<SendspinRole>`. `client/state`'s artwork channels and visualizer types view the role's configuration, fixed from `add_*()`, which may be called only while the client is stopped (`client.h` "Role registration"), and `client/hello`'s application roles view the client's configuration as `start()` normalized it. The main loop keeps its own `PublishedServer` copy of the server information, taken from `server_slot` when the primary changes, which `server_information()` views. The pairing callbacks view the note being dispatched. The main loop lists the controller's `supported_commands` from its set into a public vector the role reserves for every member when it is built. `group/update`'s `group_id` and `group_name` are parsed into `GroupUpdatePayload` (`IdText`, `ServerName`), and the main loop merges each payload into the client's group state, a `GroupUpdatePayload` it keeps, which `group_state()` views, as `on_group_state()` views the payload.

A metadata state's text, only the fields `MetadataRoleConfig` keeps, each within its cap (`MAX_METADATA_TEXT_BYTES`, `MAX_METADATA_URL_BYTES`), is copied into a text block as it arrives, which `on_track_metadata()` views. `start()` allocates `METADATA_TEXT_BLOCKS` blocks from the `platform_malloc` family (`MetadataRoleConfig::buffer_location`; a failure fails the start, logged) and keeps them for the role's life. Each place a state can be names its block by index (`MetadataStateBuffer`): the slot's oldest and newest places (`ScheduledStateSlot`) and the main loop's current state, the one last delivered. A delivery swaps the delivered place with the current state under the Inbox mutex, so each block always has one place. `METADATA_TEXT_BLOCKS` is the fewest that keep every state the role must: the delivered state the main loop's callback is viewing, the pending one, and room for an arrival meanwhile, since the protocol task does not wait for the main loop. The protocol task copies the kept text from the parsed document into its place's block inside `ParsedJsonMessage::extract()`, the only window the document is alive, under the Inbox mutex (`MetadataRole::Impl::fill_place()`).

`operator new` runs after `start()` at these places:

| What | When |
|------|------|
| The pairing notes for the main loop beyond the room both of their buffers keep | A batch of more than `PAIRING_NOTE_CAPACITY` notes between two drains, on the protocol task; the grown room is kept |
| The player's stream events held for the sync task's idle | Events beyond the list's kept capacity, on the main loop |

The `std::function`s built after `start()` allocate nothing because each capture is one pointer, which fits both standard libraries' small buffer: the Noise transport's frame sinks, set as each connection is constructed; the frame write hook a time send builds, which ESP copies into each send; and the handshake's send function, built for each handshake frame. A change to one of these captures is checked against that buffer, since a callable that does not fit it allocates on every copy.
