# `marbhttp-h2` — Technical Reference

`marbhttp-h2` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/2 (RFC 9113), HPACK (RFC 7541), `h2c` upgrade, Extended CONNECT (RFC 8441), RFC 8470 Early-Data, Extensible Priorities (RFC 9218), Capsule Protocol (RFC 9297), and WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`) sans-IO codec and connection state machine with zero default external runtime dependencies beyond `marbhttp-header-secure` (plus an opt-in `tokio-async` driver & client pool with vectored zero-copy sends, bounded backpressure, and extended async protocol APIs).

- **Crate root**: `marbhttp-h2/src/lib.rs` (audited at `HEAD` `4a204342`, post-PR `#1113`)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false, features = ["alloc", "proto-h2-h3"]`); optional `tokio` (`#[cfg(feature = "tokio-async")]`, also enabling `marbhttp-header-secure/pool`).
- **Features**: `default = ["std"]`, `alloc = []`, `std = ["alloc", "marbhttp-header-secure/std"]`, `tokio-async = ["std", "dep:tokio", "marbhttp-header-secure/pool"]`.

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`16` source files, `14,086` LOC at `HEAD` `4a204342` — `0` Omitted)

```text
marbhttp-h2/
├── marbhttp-h2/Cargo.toml (28L)
├── marbhttp-h2/LICENSE-APACHE (201L) / marbhttp-h2/LICENSE-MIT (19L)
├── marbhttp-h2/README.md (185L)
├── marbhttp-h2/examples/h2_roundtrip.rs (64L)
├── src/
│   ├── marbhttp-h2/src/lib.rs             (317 lines) # ErrorCode, ErrorScope, StreamErrorContext, huffman, validate, RFC 8470 early_data, H2* aliases, tokio_async re-exports
│   ├── marbhttp-h2/src/frame.rs           (915 lines) # RFC 9113 9-byte frame codec, FrameSegments (IoSlice), batch encode/decode, capsules
│   ├── hpack/                           (2,359 LOC)
│   │   ├── marbhttp-h2/src/hpack/mod.rs   (200 lines) # 61-entry RFC 7541 STATIC_TABLE, STATIC_NAME_HASH, prefixed int & proto_shared re-exports
│   │   ├── marbhttp-h2/src/hpack/table.rs (342 lines) # DynamicTable, HeaderBlockScratch, zero-alloc Cookie crumbling/recombination
│   │   ├── marbhttp-h2/src/hpack/decode.rs(950 lines) # HpackDecoder, HpackStreamState, incremental CONTINUATION
│   │   └── marbhttp-h2/src/hpack/encode.rs(867 lines) # HpackEncoder, transactional tx log, batch encode, single-pass StageBuf sinks
│   ├── conn/                            (3,950 LOC)
│   │   ├── marbhttp-h2/src/conn/mod.rs   (1,523 lines) # H2Connection, H2Config (new/strict/secure), H2Role, StreamState, H2Event, ColdQueues
│   │   ├── marbhttp-h2/src/conn/inbound.rs(1,206 lines) # feed_preface, feed_frame, feed_frame_into, feed_capsule_data, CONTINUATION
│   │   ├── marbhttp-h2/src/conn/outbound.rs(834 lines) # send_request/response/trailers/data/vectored/ping/goaway/rst/too_early/capsule/webtransport
│   │   └── marbhttp-h2/src/conn/settings.rs(387 lines) # RemoteSettingsState, local settings collection, SETTINGS ACK tracking
│   ├── marbhttp-h2/src/sched.rs         (1,314 lines) # PriorityScheduler delegating to proto_shared::SlabPriorityScheduler<u32>, 4-slot inline StreamTable
│   ├── marbhttp-h2/src/lifecycle.rs       (642 lines) # Graceful GOAWAY, BDP ping/window auto-tuning, timers, rapid-reset token bucket
│   ├── marbhttp-h2/src/outbound.rs        (161 lines) # OutboundPriority, H2OutboundValidator, HEADERS/CONTINUATION frame writer
│   ├── marbhttp-h2/src/h2c.rs             (839 lines) # CleartextProtocol detection, HTTP2-Settings base64url, h2c upgrade parser
│   ├── marbhttp-h2/src/webtransport.rs    (687 lines) # WebTransport over HTTP/2 sessions, WtCapsule, delegates handshake/origin/constants to header-secure::webtransport
│   └── marbhttp-h2/src/tokio_async.rs   (2,902 lines) # #[cfg(feature = "tokio-async")] TokioH2Driver<IO> (vectored zero-copy sends, bounded backpressure, extended async protocol API, zero-port origin guard), TokioH2ClientPool<C>
└── tests/ (21 files — complete index)
    ├── suite/ (15 files):
    │   marbhttp-h2/tests/suite/main.rs (2,568L), marbhttp-h2/tests/suite/common.rs (496L),
    │   marbhttp-h2/tests/suite/api_gaps.rs (438L), marbhttp-h2/tests/suite/capsule.rs, marbhttp-h2/tests/suite/conn.rs (1,930L),
    │   marbhttp-h2/tests/suite/extensions.rs, marbhttp-h2/tests/suite/h2c.rs (824L), marbhttp-h2/tests/suite/hardening_and_rfc.rs,
    │   marbhttp-h2/tests/suite/hpack.rs (2,600L), marbhttp-h2/tests/suite/lifecycle.rs (273L), marbhttp-h2/tests/suite/parity.rs (832L),
    │   marbhttp-h2/tests/suite/sched.rs, marbhttp-h2/tests/suite/server_push.rs (555L),
    │   marbhttp-h2/tests/suite/tokio_async.rs (317L), marbhttp-h2/tests/suite/webtransport.rs (1,138L)
    ├── marbhttp-h2/tests/h2_split_server_drop_goaway.rs (791L)
    ├── marbhttp-h2/tests/hpack_stale_span_regression.rs (160L)
    ├── marbhttp-h2/tests/security_read_buffer_bounds.rs (211L)
    ├── marbhttp-h2/tests/wave122b_async.rs (825L)
    ├── marbhttp-h2/tests/wave124e2_async_coverage.rs (639L)
    └── marbhttp-h2/tests/wave127e_vectored_backpressure_api.rs (369L)
```

### Cross-Crate Reuse with `marbhttp-header-secure`

```text
marbhttp-header-secure
  ├── binary_http::{validate_*, OutboundHeaderValidator, StageBuf, IntMap}     ──► marbhttp-h2::validate, outbound, hpack & webtransport
  ├── huffman::{huffman_encode*, huffman_decode*}                              ──► marbhttp-h2::huffman & hpack
  ├── codec::{prefixed_int, capsule, varint, IndexingMode}                     ──► marbhttp-h2::hpack, frame & webtransport
  ├── origin::encode_payload_into & priority::ExtensiblePriority               ──► marbhttp-h2::conn & sched
  ├── proto_shared::{SlabPriorityScheduler, SchedState, UrgencyBuckets,        ──► marbhttp-h2::sched, hpack & conn
  │                  CursorBuf, SeededDirectDir, Lru4SectionArena, ValWireTable,
  │                  for_each_header_map_entry, with_header_map_stack}
  ├── arena::{FieldBlock, KeyValTable}                                         ──► marbhttp-h2::hpack::table & conn
  ├── webtransport::{encode_wt_*, negotiate_wt_protocol, OriginPolicy,         ──► marbhttp-h2::webtransport
  │                  advance_flow_counter, WebTransportSessionState, constants}
  ├── early_data::{EarlyData*, TooEarlyReason, TOO_EARLY_H2_H3_HEADERS}        ──► marbhttp-h2::lib & conn::outbound
  ├── pool::{MuxClientPoolCore, MuxLiveness, MuxPollStep, MuxConnId, PoolKey}  ──► marbhttp-h2::tokio_async::TokioH2ClientPool
  └── base64::{encode_url_nopad*, decode_url_nopad*}, HeaderMap (_is_h2_h3_connection_clean), ByteSink ──► marbhttp-h2::h2c & conn
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (`marbhttp-h2/src/lib.rs:1-316`) — Errors, Huffman, Validation Bridge, RFC 8470 Early-Data & Crate-Root Exports
- **`pub mod error` (`lib.rs:54-155`)**: `ErrorScope` (`lib.rs:60`), `StreamErrorContext` (`lib.rs:69`), `ErrorCode` (`lib.rs:73`, RFC 9113 §7 `NO_ERROR`..`HTTP_1_1_REQUIRED`), and `H2Error` (`lib.rs:86`) with `error_code`/`h2_error_code`/`scope`/`is_connection_error`/`is_stream_error`/`is_local_error`.
- **`pub mod huffman` (`lib.rs:173-204`)**: Thin wrapper over `marbhttp_header_secure::huffman` (`huffman_encode*`, `huffman_decode<S: ByteSink + ?Sized>` at `lib.rs:186`).
- **`pub mod validate` (`lib.rs:205-267`)**: Delegates HTTP/2 semantic validation (`validate_h2_request` at `lib.rs:231`, `validate_h2_response`/`validate_h2_trailers` at `lib.rs:228`, `validate_h2_trailers_allowlist` at `lib.rs:238`, `validate_h2_trailers_with_allowlist` at `lib.rs:243`) to `marbhttp_header_secure::binary_http`, and exposes `evaluate_h2_early_data` (`lib.rs:250`) for fail-closed RFC 8470 0-RTT request evaluation.
- **Crate-Root Re-Exports (`lib.rs:268-316`)**:
  - Re-exports core types from `conn` (`lib.rs:268`), `error` (`lib.rs:269`), `frame` (`lib.rs:270-274`), `h2c` (`lib.rs:275-278`), `hpack` (`lib.rs:279`), `huffman` (`lib.rs:280`), `marbhttp_header_secure::early_data` (`lib.rs:281-284`, including `TOO_EARLY_H2_H3_HEADERS` and `TOO_EARLY_STATUS`), `marbhttp_header_secure` core types (`lib.rs:285-288`), `validate` (`lib.rs:289-291`), and `webtransport` (`lib.rs:300-304`).
  - Under `#[cfg(feature = "tokio-async")]` (`lib.rs:293-298`), exports `pub mod tokio_async` and all 12 async types: `TokioH2ClientPool`, `TokioH2Connection`, `TokioH2Driver`, `TokioH2Error`, `TokioH2Event`, `TokioH2Handle`, `TokioH2PoolError`, `TokioH2RecvStream`, `TokioH2SendStream`, `TokioH2ServerAccept`, `TokioH2ServerRequest`, and `TokioH2Stream`.
  - Cross-crate disambiguation aliases (`lib.rs:306-316`): `H2ErrorCode`, `H2ErrorScope`, `H2Framing`, `H2Frame<'a>`, `H2FrameHeader`, `H2FrameType`, `H2Priority`, `H2PriorityScheduler`, `H2Setting`, `H2SettingId`, `H2SettingsIter<'a>`, `H2OriginIter<'a>`, `H2Capsule<'a>`, and `H2CapsuleReader`.

### 2. `src/frame.rs` (`marbhttp-h2/src/frame.rs:1-915`) — RFC 9113 Frame Codec, Vectored `IoSlice` & Batching
- **Types & Constants**: `FrameType`, `FrameFlags`, `FrameHeader`, `PrioritySpec` / `StreamPriority`, `SettingId`, `Setting`, `Frame<'a>`, `SettingsIter<'a>`, `OriginIter<'a>`, `CLIENT_PREFACE`, `FRAME_HEADER_LEN`, `MIN_MAX_FRAME_SIZE`, `MAX_MAX_FRAME_SIZE`, `MAX_WINDOW_SIZE`, `DEFAULT_INITIAL_WINDOW_SIZE`, `CAPSULE_TYPE_DATAGRAM`.
- **Single-Frame & Capsule Functions**: `verify_preface`, `write_client_preface`, `parse_frame`, `encode_frame`, `encode_settings`, `encode_capsule`, `decode_capsule` (via `CapsuleReader`). Enforces stream-0 vs non-zero-stream framing rules and `SETTINGS_MAX_FRAME_SIZE` bounds.
- **Zero-Copy Vectored & Batch APIs**:
  - `FrameSegments<'a>`: Stack-allocated 9-byte header + borrowed payload segments with `encode_data_segments`, `encode_headers_segments`, `as_io_slices` (`std::io::IoSlice`), and `write_vectored_all` avoiding payload copies into a staging buffer.
  - `encode_frames_batch` & `decode_frames_batch`: High-throughput multi-frame encode/decode loops reducing per-frame overhead.

### 3. `src/hpack/` (`4` files, `2,339` LOC) — RFC 7541 HPACK Codec
- **`hpack/mod.rs` (`marbhttp-h2/src/hpack/mod.rs:1-200`)**: 61-entry `STATIC_TABLE`, compile-time `STATIC_NAME_HASH` table, `decode_int`/`encode_int`/`encode_int_into` delegating to `marbhttp_header_secure::codec::prefixed_int`, and shared header-cache/hash primitives delegated to `marbhttp_header_secure::proto_shared`.
- **`hpack/table.rs` (`marbhttp-h2/src/hpack/table.rs:1-342`)**:
  - `DynamicTable` (`new`, `set_max_size`, `insert`, `get`) enforcing RFC 7541 §4.1 32-byte per-entry overhead (`HPACK_ENTRY_OVERHEAD = 32`) and FIFO eviction.
  - `HeaderBlockScratch`: Reusable arena-backed decode scratch buffer (`populate_header_map`, `to_header_map`, zero-alloc Cookie crumbling & recombination per RFC 9113 §8.2.3, `is_never_indexed`, `validation_provenance`).
- **`hpack/decode.rs` (`marbhttp-h2/src/hpack/decode.rs:1-930`)**:
  - `HpackDecoder` (`new`, `with_seed`, `set_protocol_max_table_size`, `decode_into`, `decode_for_conn`, `decode_stream_fragment`, `finish_stream`).
  - Enforces RFC 7541 §4.2 dynamic table size updates only at the start of a header block, rejects integer overflow, invalid indices, and oversized decoded header lists.
- **`hpack/encode.rs` (`marbhttp-h2/src/hpack/encode.rs:1-867`)**:
  - `HpackEncoder` (`new`, `with_seed`, `set_use_huffman`, `set_max_table_size`, `encode_into`, `encode_into_sink`, `encode_header_with_mode*`, `encode_never_indexed*`, `encode_header_map*`).
  - Uses zero-copy `HeaderMap` integration (`HeaderMap::_is_h2_h3_connection_clean` at `marbhttp-header-secure/src/header_map.rs:1021` and `proto_shared::{for_each_header_map_entry, with_header_map_stack}`), automatically never-indexes sensitive headers, avoids polluting the dynamic table with volatile headers, and uses transactional pending logs so failed sink writes never corrupt encoder dynamic table state. Total HPACK `decode.rs` + `encode.rs` = `1,797` LOC (`2,339` LOC across all 4 `hpack/` files).

### 4. `src/conn/` (`4` files, `3,929` LOC) — `H2Connection` State Machine
- **`conn/mod.rs` (`marbhttp-h2/src/conn/mod.rs:1-1516`)**:
  - `H2Role` (`Server` / `Client`), `H2PaddingPolicy`, `H2Config` (`new`, `strict`, `secure` — fail-closed hardened preset), `StreamState` (`Idle`, `ReservedLocal`, `ReservedRemote`, `Open`, `HalfClosedLocal`, `HalfClosedRemote`, `Closed`), `H2Event<'a>`, `FeedOutcome<'a>`, `FeedError`, `BatchFeedError`, `H2ConnectionStats`, `ActiveStreams<'a>`, `RemoteExtensionSettings<'a>`.
  - `H2Connection`: Sans-IO connection state machine (`new`, `with_seed`, `new_client`, `with_role`, `effective_max_send_frame_size`, `ColdQueues`).
- **`conn/inbound.rs` (`marbhttp-h2/src/conn/inbound.rs:1-1205`)**:
  - `feed_preface`, `feed_frame`, `feed_frame_with_consumed`, `feed_frame_into`, `feed_capsule_data`, `drain_pending_into`.
  - Enforces strict `CONTINUATION` interleaving ban (no other frame types or stream IDs while a header block is in flight), stream state transitions, `CONTENT-LENGTH` body-byte accounting, and `PRIORITY_UPDATE` length caps.
- **`conn/outbound.rs` (`marbhttp-h2/src/conn/outbound.rs:1-829`)**:
  - `write_client_preface` (`L35`), `send_request` (`L41`), `send_request_head` (`L45`), `send_extended_connect_head` (`L50`), `send_push_promise` (`L61`), `send_informational_response` (`L91`), `send_response` (`L95`), `send_too_early` (`L99`, RFC 8470 `425 Too Early`), `send_response_head` (`L103`), `send_trailers` (`L118`), `send_trailers_map` (`L146`), `send_ping` (`L150`), `send_window_update` (`L197`), `send_rst_stream` (`L202`), `send_goaway` (`L207`), `send_priority_update` (`L238`), `send_push_priority_update` (`L242`), `send_altsvc` (`L252`), `send_origin` (`L263`), `send_extension_frame` (`L279`), `send_data` (`L546`), `send_data_partial` (`L567`), `send_data_vectored` (`L644`), `send_data_batch` (`L652`), `send_data_vectored_partial` (`L666`), `send_data_segments*` (`L711-783`), `send_capsule` (`L774`), `send_webtransport_request` (`L811`), `accept_webtransport_request` (`L818`), and `send_wt_capsule` (`L823`).
- **`conn/settings.rs` (`marbhttp-h2/src/conn/settings.rs:1-379`)**:
  - `RemoteSettingsState`, `send_settings`, `send_settings_ack`, `send_local_settings`, `send_local_settings_with_extensions`. Enforces unacked SETTINGS queue and entry-count caps.

### 5. `src/sched.rs` (`marbhttp-h2/src/sched.rs:1-1291`) — `StreamTable` & RFC 9218 `PriorityScheduler`
- **`StreamTable` (`sched.rs:571`)**: Hybrid 4-slot inline (`INLINE_SLOTS = 4` at `sched.rs:15`, `FULL_INLINE_MASK` at `sched.rs:16`) + overflow keyed/sorted table storing compact `StreamEntry` records (send/recv windows, `BodyTracker`, stream flags) without heap allocation for low-concurrency connections.
- **`PriorityScheduler` (`sched.rs:104`)**: Delegates its O(1) RFC 9218 urgency (`0..=7`) + incremental round-robin queues directly to `marbhttp_header_secure::proto_shared::SlabPriorityScheduler<u32>` (`marbhttp-header-secure/src/proto_shared.rs:102`, using `SchedState::{Free, Active, Blocked}` at `proto_shared.rs:85` and `UrgencyBuckets` at `proto_shared.rs:13`), eliminating duplicated slab scheduling code. Exposes `on_stream_blocked` (`L142`), `on_window_update` (`L146`), `next_stream` (`L186`), and `next_streams_batch` (`L224`).

### 6. `src/lifecycle.rs` (`marbhttp-h2/src/lifecycle.rs:1-640`) — Flow Control, Timers & DoS Mitigations
- **Rapid-Reset (CVE-2023-44487) & Flood Mitigations**: Token-bucket RST rate limiter, tiny-DATA-frame overhead budget mitigating empty/1-byte DATA frame floods, and bounds on unacked SETTINGS, PING/CONTROL frames, and pending EOF capsules.
- **Graceful Shutdown & Timers**: `begin_graceful_shutdown` (`L143`, 2-phase GOAWAY with `2^31-1` then last-processed stream ID), `finish_graceful_shutdown` (`L161`), `next_timeout_us` (`L182`), `record_activity` (`L190`), `poll_timers` (`L209`).
- **Flow Control & BDP Auto-Tuning**: `set_stream_recv_window_target` (`L401`), `set_stream_recv_window_size` (`L415`), `set_conn_recv_window_target` (`L471`), `send_bdp_ping` (`L495`), `on_bdp_ping_ack` (`L544`), `replenish_recv_window` (`L548`), `release_capacity` (`L555`), `flush_window_updates` (`L560`).

### 7. `src/outbound.rs` (`marbhttp-h2/src/outbound.rs:1-161`) — Outbound Header Validation & Fragmentation
- `OutboundPriority`, `H2OutboundValidator` (wraps `marbhttp_header_secure::binary_http::OutboundHeaderValidator`), `write_header_frames`, `write_push_promise_frames` (auto-splits oversized header blocks into `HEADERS` + `CONTINUATION` frames respecting peer `MAX_FRAME_SIZE`).

### 8. `src/h2c.rs` (`marbhttp-h2/src/h2c.rs:1-790`) — Cleartext HTTP/2 Upgrade (`h2c`)
- `H2C_UPGRADE_RESPONSE` (`L36`), `CleartextProtocol` (`L41`), and `detect_cleartext_protocol` (`L74`): Distinguishes HTTP/2 prior-knowledge preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) from HTTP/1.x requests.
- `HTTP2-Settings` base64url no-pad codec: `decode_base64url_no_pad_into` (`L88`), `decode_base64url_no_pad` (`L93`), `encode_base64url_no_pad_into` (`L98`), `encode_base64url_no_pad` (`L102`), `encode_http2_settings` (`L107`), `encode_config_http2_settings` (`L126`), `decode_http2_settings_into` (`L136`), `decode_http2_settings` (`L160`), and `validate_h2c_upgrade_response` (`L757`).

### 9. `src/webtransport.rs` (`marbhttp-h2/src/webtransport.rs:1-678`) — WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`)
- **Delegation to `marbhttp-header-secure::webtransport` (`webtransport.rs:33-47`)**: Re-exports canonical WebTransport capsule type constants (`CAPSULE_TYPE_WT_*`), Extended CONNECT header builders (`webtransport_request_headers*`, `webtransport_response_headers*`), stream-ID helpers (`wt_stream_dir`, `wt_stream_is_bidi`, `wt_stream_is_client`), `OriginPolicy`, `check_same_origin`, `WebTransportRequest`, `WebTransportSessionState`, and `WebTransportStreamDir`, and uses `advance_flow_counter` (`webtransport.rs:45`) for monotonic credit advancement while implementing H2-specific session & per-stream flow control directly in `WebTransportSession` (`webtransport.rs:330`).
- **Capsule Codec & Session**: `encode_wt_available_protocols` (`L62`), `encode_wt_protocol` (`L66`), `parse_wt_available_protocols` (`L70`), `decode_wt_protocol` (`L74`), `negotiate_wt_protocol` (`L78`), `parse_webtransport_request` (`L87`), `WtCapsule<'a>` (`L114`), `decode_wt_capsule` (`L173`), `decode_wt_capsule_wire` (`L210`), `encode_wt_capsule` (`L252`), `WebTransportConfig` (`L267`), and `WebTransportSession` (`L330`: `open_stream` `L487`, `on_capsule` `L532`, `feed_h2_capsule` `L588`, `send_stream_capsule` `L610`, `send_reset_stream_capsule` `L626`, `send_stop_sending_capsule` `L636`, `grant_max_data` `L644`, `grant_max_stream_data` `L649`, `grant_max_streams` `L657`, `send_datagram_capsule` `L663`, `send_drain_session` `L669`, `send_close_session` `L674`).

### 10. `src/tokio_async.rs` (`marbhttp-h2/src/tokio_async.rs:1-1869`, `#[cfg(feature = "tokio-async")]`) — Async Tokio Driver, Split Handles & Client Pool
- **`TokioH2Driver<IO>` (`tokio_async.rs:346`)**: Async Tokio `AsyncRead + AsyncWrite` driver wrapping `H2Connection` (`TokioH2Error` at `L60`, `TokioH2Event` at `L97`, `TokioH2Stream` at `L239`) with preface/SETTINGS handshake, timer polling, keepalive (`with_keepalive` at `L415`), bounded split capacities (`with_split_capacities` at `L377`), and split driver/handle modes: `split` (`L402`) -> `(TokioH2Handle, TokioH2Connection<IO>)` and `split_server` (`L408`) -> `(TokioH2Handle, TokioH2ServerAccept, TokioH2Connection<IO>)`.
- **Split Async Handles (`tokio_async.rs:942-1124`)**: `TokioH2ServerRequest` (`L942`), `TokioH2ServerAccept` (`L956`), `TokioH2Handle` (`L968`, `is_alive` at `L976`), `TokioH2SendStream` (`L1027`), `TokioH2RecvStream` (`L1082`), and `TokioH2Connection<IO>` (`L1124`).
- **`TokioH2ClientPool<C>` (`tokio_async.rs:1747`)**: Multiplexed async HTTP/2 client connection pool (`TokioH2PoolError<E>` at `L1699`) delegating connection lifecycle, `MuxLiveness` draining/eviction, RFC 7838 `Alt-Svc` discovery, and bounded RFC 8336 `ORIGIN` coalescing directly to `marbhttp_header_secure::pool::MuxClientPoolCore<C>` (`tokio_async.rs:30, 1722, 1763`).

---

## Bloat & Duplication Audit
- **Shared primitives**: Huffman coding, prefixed integers, capsules, RFC 9218 `SlabPriorityScheduler<u32>`, shared header-section/value-wire caches (`proto_shared.rs`), WebTransport handshake/origin/constant helpers (`webtransport.rs`), ORIGIN encoding, RFC 8470 Early-Data policy, HTTP semantic validation, and `MuxClientPoolCore` multiplexed pooling all delegate directly to `marbhttp-header-secure`.
- **Compaction (`HEAD` `640119ef`)**: Total `marbhttp-h2/src` LOC compacted to **`12,928`** across `16` files (including the expanded `1,869`-line split-handle `tokio_async.rs`; HPACK `hpack/` = **`2,339`** LOC total, `decode.rs` + `encode.rs` = `1,797` LOC).
- **Test organization**: `20` test/example files (`tests/suite/` `15` files + `h2_split_server_drop_goaway.rs`, `security_read_buffer_bounds.rs`, `wave122b_async.rs`, `wave124e2_async_coverage.rs`, and `examples/h2_roundtrip.rs`), with zero default external runtime dependencies.
