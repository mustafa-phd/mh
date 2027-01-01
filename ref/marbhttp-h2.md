# `marbhttp-h2` — Technical Reference

`marbhttp-h2` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/2 (RFC 9113), HPACK (RFC 7541), `h2c` upgrade, Extended CONNECT (RFC 8441), RFC 8470 Early-Data, Extensible Priorities (RFC 9218), Capsule Protocol (RFC 9297), and WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`) sans-IO codec and connection state machine with zero default external runtime dependencies beyond `marbhttp-header-secure` (plus an opt-in `tokio-async` driver & client pool).

- **Crate root**: `marbhttp-h2/src/lib.rs` (audited at `HEAD` `72b1327a`)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false, features = ["alloc"]`); optional `tokio` (`#[cfg(feature = "tokio-async")]`).
- **Features**: `default = ["std"]`, `alloc`, `std`, `tokio-async` (`["std", "dep:tokio"]`).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (16 source files, 13,410 LOC at `HEAD` `72b1327a`)

```text
marbhttp-h2/
├── Cargo.toml
├── examples/h2_roundtrip.rs
├── src/
│   ├── lib.rs            (322 lines) # ErrorCode, ErrorScope, StreamErrorContext, huffman, validate, RFC 8470 early_data, proxy_status re-exports
│   ├── frame.rs        (1,073 lines) # RFC 9113 9-byte frame codec, FrameSegments (IoSlice), batch encode/decode, capsules
│   ├── hpack/
│   │   ├── mod.rs        (280 lines) # 61-entry RFC 7541 STATIC_TABLE, STATIC_NAME_HASH, prefixed int & proto_shared re-exports
│   │   ├── table.rs      (413 lines) # DynamicTable, HeaderBlockScratch, zero-alloc Cookie crumbling/recombination
│   │   ├── decode.rs   (1,098 lines) # HpackDecoder, HpackStreamState, incremental CONTINUATION
│   │   └── encode.rs   (1,201 lines) # HpackEncoder, transactional tx log, batch encode
│   ├── conn/
│   │   ├── mod.rs      (1,795 lines) # H2Connection, H2Config (new/strict/secure), H2Role, StreamState, H2Event, ColdQueues
│   │   ├── inbound.rs  (1,249 lines) # feed_preface, feed_frame, feed_frame_into, feed_capsule_data, CONTINUATION
│   │   ├── outbound.rs   (931 lines) # send_request/response/trailers/data/vectored/ping/goaway/rst/too_early/capsule
│   │   └── settings.rs   (441 lines) # RemoteSettingsState, local settings collection, SETTINGS ACK tracking
│   ├── sched.rs        (1,406 lines) # PriorityScheduler delegating to proto_shared::SlabPriorityScheduler<u32>, 4-slot inline StreamTable
│   ├── lifecycle.rs      (701 lines) # Graceful GOAWAY, BDP ping/window auto-tuning, timers, rapid-reset token bucket
│   ├── outbound.rs       (171 lines) # OutboundPriority, H2OutboundValidator, HEADERS/CONTINUATION frame writer
│   ├── h2c.rs            (822 lines) # CleartextProtocol detection, HTTP2-Settings base64url, h2c upgrade parser
│   ├── webtransport.rs   (774 lines) # WebTransport over HTTP/2 sessions, WtCapsule, delegates handshake/flow-control/origin to header-secure::webtransport
│   └── tokio_async.rs    (733 lines) # #[cfg(feature = "tokio-async")] TokioH2Driver<IO>, TokioH2Stream, TokioH2ClientPool<C>
└── tests/
    ├── suite/ (15 files: main.rs, common.rs + 13 modules incl. tokio_async.rs)
    └── wave122b_async.rs             # TokioH2ClientPool & Wave 122-B async integration tests
```

### Cross-Crate Reuse with `marbhttp-header-secure`

```text
marbhttp-header-secure
  ├── binary_http::validate_{request,response,trailers,OutboundHeaderValidator} ──► marbhttp-h2::validate & outbound
  ├── huffman::{huffman_encode*, huffman_decode*}                              ──► marbhttp-h2::huffman & hpack
  ├── codec::{prefixed_int, capsule, IndexingMode}                             ──► marbhttp-h2::hpack, frame & webtransport
  ├── origin::{encode_payload_into} & priority::ExtensiblePriority             ──► marbhttp-h2::conn & sched
  ├── proto_shared::{SlabPriorityScheduler, SchedState, UrgencyBuckets,        ──► marbhttp-h2::sched, hpack & conn
  │                  CursorBuf, SeededDirectDir, Lru4SectionArena, ValWireTable,
  │                  for_each_header_map_entry, with_header_map_stack}
  ├── arena::{FieldBlock, KeyValTable}                                         ──► marbhttp-h2::hpack::table & conn
  ├── webtransport::{encode_wt_*, negotiate_wt_protocol, OriginPolicy,         ──► marbhttp-h2::webtransport
  │                  WtFlowControlState, WebTransportSessionState, ...}
  ├── proxy_status::{ProxyStatusEntry, ProxyErrorType, encode/parse_proxy_status} ─► RFC 9209 proxy error signaling
  ├── pool::{ConnectionPool, MuxConnId, PoolKey, PoolConfig}                   ──► marbhttp-h2::tokio_async::TokioH2ClientPool
  └── base64::{encode_url_nopad*, decode_url_nopad*}, HeaderMap (_is_h2_h3_connection_clean), ByteSink ──► marbhttp-h2::h2c & conn
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (322 lines) — Errors, Huffman, Validation Bridge & RFC 8470 Early-Data
- **`pub mod error`**: `ErrorCode` (RFC 9113 §7 `NO_ERROR`..`HTTP_1_1_REQUIRED`), `ErrorScope` (`Connection` vs `Stream`), `StreamErrorContext`.
- **`pub mod huffman`**: Thin wrapper over `marbhttp_header_secure::huffman` (`huffman_decode<S: ByteSink + ?Sized>`).
- **`pub mod validate`**: Delegates HTTP/2 semantic validation (`validate_h2_request`, `validate_h2_trailers_allowlist`, `validate_h2_trailers_with_allowlist`) to `marbhttp_header_secure::binary_http`.
- **RFC 8470 Early-Data**: Re-exports `marbhttp_header_secure::early_data::{EarlyData, EarlyDataDecision, EarlyDataError, EarlyDataPolicy, EARLY_DATA_HEADER_NAME, TOO_EARLY_STATUS}` and provides `evaluate_h2_early_data` for fail-closed 0-RTT request evaluation.
- **RFC 9209 `Proxy-Status`**: Compatible with `marbhttp_header_secure::proxy_status` (`ProxyStatusEntry`, `encode_proxy_status`, `parse_proxy_status`) for proxy error signaling over HTTP/2 response headers.

### 2. `src/frame.rs` (1,073 lines) — RFC 9113 Frame Codec, Vectored `IoSlice` & Batching
- **Types**: `FrameType`, `FrameFlags`, `FrameHeader`, `PrioritySpec` / `StreamPriority`, `SettingId`, `Setting`, `Frame<'a>`, `SettingsIter<'a>`, `OriginIter<'a>`.
- **Constants**: `STREAM_ID_MASK` (`0x7FFF_FFFF`), `STREAM_FRAME_MASK`, `CONN_FRAME_MASK`.
- **Single-Frame & Capsule Functions**: `verify_preface`, `write_client_preface`, `parse_frame`, `encode_frame`, `encode_settings`, `decode_capsule` (via `define_capsule_reader!`). Enforces stream-0 vs non-zero-stream framing rules and `SETTINGS_MAX_FRAME_SIZE` bounds.
- **Zero-Copy Vectored & Batch APIs**:
  - `FrameSegments<'a>`: Stack-allocated 9-byte header + borrowed payload segments with `encode_data_segments`, `encode_headers_segments`, `as_io_slices` (`std::io::IoSlice`), and `write_vectored_all` avoiding payload copies into a staging buffer.
  - `encode_frames_batch` & `decode_frames_batch`: High-throughput multi-frame encode/decode loops reducing per-frame overhead.

### 3. `src/hpack/` (4 files, 2,992 lines) — RFC 7541 HPACK Codec
- **`hpack/mod.rs` (280 lines)**: 61-entry `STATIC_TABLE` (`STATIC_RAW`), compile-time `STATIC_NAME_HASH` table, `decode_int`/`encode_int`/`encode_int_into` delegating to `marbhttp_header_secure::codec::prefixed_int`, and shared header-cache/hash primitives delegated to `marbhttp_header_secure::proto_shared`.
- **`hpack/table.rs` (413 lines)**:
  - `DynamicTable` (`new`, `set_max_size`, `insert`, `get`) enforcing RFC 7541 §4.1 32-byte per-entry overhead and FIFO eviction.
  - `HeaderBlockScratch`: Reusable arena-backed decode scratch buffer (`populate_header_map`, `to_header_map`, zero-alloc cookie crumbling & recombination per RFC 9113 §8.2.3, `is_never_indexed`, `validation_provenance`).
- **`hpack/decode.rs` (1,098 lines)**:
  - `HpackDecoder` (`new`, `with_seed`, `set_protocol_max_table_size`, `decode_into`, `decode_for_conn`, `decode_stream_fragment`, `finish_stream`).
  - Enforces RFC 7541 §4.2 dynamic table size updates only at the start of a header block, rejects integer overflow, invalid indices, and oversized decoded header lists (`BLOCK_WIRE_MAX`, `BLOCK_DEC_MAX`). Total HPACK codec LOC (`decode.rs` + `encode.rs` = `2,299`L) stays well below `ls-hpack`.
- **`hpack/encode.rs` (1,201 lines)**:
  - `HpackEncoder` (`new`, `with_seed`, `set_use_huffman`, `set_max_table_size`, `encode_into`, `encode_into_sink`, `encode_header_with_mode*`, `encode_never_indexed*`, `encode_header_map*`).
  - Uses zero-copy `HeaderMap` integration (`HeaderMap::_is_h2_h3_connection_clean` at `marbhttp-header-secure/src/header_map.rs:931` and `proto_shared::{for_each_header_map_entry, with_header_map_stack}`), automatically never-indexes sensitive headers (`SENSITIVE_STATIC_MASK`), avoids polluting the dynamic table with high-entropy headers (`VOLATILE_STATIC_MASK`), and uses transactional `TxPendingLog` so failed sink writes never corrupt encoder dynamic table state.

### 4. `src/conn/` (4 files, 4,416 lines) — `H2Connection` State Machine
- **`conn/mod.rs` (1,795 lines)**:
  - `H2Role` (`Server` / `Client`), `H2PaddingPolicy`, `H2Config` (`new`, `strict`, `secure` — fail-closed hardened preset), `StreamState` (`Idle`, `ReservedLocal`, `ReservedRemote`, `Open`, `HalfClosedLocal`, `HalfClosedRemote`, `Closed`), `H2Event<'a>`, `FeedOutcome<'a>`, `FeedError`, `H2ConnectionStats`, `ActiveStreams<'a>`, `RemoteExtensionSettings<'a>`.
  - `H2Connection`: Sans-IO connection state machine (`new`, `with_seed`, `new_client`, `with_role`, `effective_max_send_frame_size`, `ColdQueues`).
- **`conn/inbound.rs` (1,249 lines)**:
  - `feed_preface`, `feed_frame`, `feed_frame_with_consumed`, `feed_frame_into`, `feed_capsule_data`, `drain_pending_into`.
  - Enforces strict `CONTINUATION` interleaving ban (no other frame types or stream IDs while a header block is in flight), stream state transitions, `CONTENT-LENGTH` body-byte accounting, and `PRIORITY_UPDATE` length caps (`MAX_PRIORITY_FIELD_VALUE_LEN`).
- **`conn/outbound.rs` (931 lines)**:
  - `write_client_preface`, `send_request`, `send_request_head`, `send_extended_connect_head`, `send_push_promise`, `send_informational_response`, `send_response`, `send_response_head`, `send_too_early` (`conn/outbound.rs:112`, RFC 8470 `425 Too Early`), `send_trailers`, `send_trailers_map`, `send_data`, `send_data_partial`, `send_data_vectored`, `send_data_vectored_partial`, `send_ping`, `send_window_update`, `send_rst_stream`, `send_goaway`, `send_priority_update`, `send_push_priority_update`, `send_altsvc`, `send_origin`, `send_extension_frame`, `send_capsule`.
- **`conn/settings.rs` (441 lines)**:
  - `RemoteSettingsState`, `send_settings`, `send_settings_ack`, `send_local_settings`, `send_local_settings_with_extensions`. Enforces `MAX_PENDING_LOCAL_SETTINGS` and `MAX_SETTINGS_ENTRIES_LIMIT` to bound unacked SETTINGS flood memory.

### 5. `src/sched.rs` (1,406 lines) — `StreamTable` & RFC 9218 `PriorityScheduler`
- **`StreamTable`**: Hybrid 4-slot inline (`INLINE_SLOTS = 4`, `FULL_INLINE_MASK`) + overflow keyed hash table storing compact `StreamEntry` records (flags `FLAG_HEADERS_RECV`, `FLAG_LOCAL_HDRS_SENT`, `FLAG_WRITABLE_LINKED`, `FLAG_DATA_READY`, `FLAG_EXT_CONNECT`, `FLAG_PUSHED`, send/recv windows, `BodyTracker`) without heap allocation for low-concurrency connections.
- **`PriorityScheduler` (`sched.rs:111`)**: Delegates its O(1) RFC 9218 urgency (`0..=7`) + incremental round-robin queues directly to `marbhttp_header_secure::proto_shared::SlabPriorityScheduler<u32>` (`marbhttp-header-secure/src/proto_shared.rs:146`, using `SchedState::{Free, Active, Blocked}` at `proto_shared.rs:124–140` and `UrgencyBuckets` at `proto_shared.rs:25`), eliminating duplicated slab scheduling code.

### 6. `src/lifecycle.rs` (701 lines) — Flow Control, Timers & DoS Mitigations
- **Rapid-Reset (CVE-2023-44487) & Flood Mitigations**:
  - Token-bucket RST rate limiter (`refill_rst_bucket`, `record_rst_event`, `RST_DECAY_CLEAN_STREAMS`).
  - Tiny-DATA-frame overhead budget (`DATA_FRAME_OVERHEAD_THRESHOLD`, `DEFAULT_MIN_DATA_FRAME_BUDGET`, `effective_data_frame_budget`, `replenish_data_frame_overhead`) mitigating empty/1-byte DATA frame floods.
  - Bounds on unacked SETTINGS, PING/CONTROL frames, and pending EOF capsules (`MAX_PENDING_EOF_CAPSULES`).
- **Graceful Shutdown & Timers**: `begin_graceful_shutdown` (2-phase GOAWAY with `2^31-1` then last-processed stream ID), `finish_graceful_shutdown`, `next_timeout_us`, `record_activity`, `poll_timers`.
- **Flow Control & BDP Auto-Tuning**: `BdpState` (`send_bdp_ping`, `on_bdp_ping_ack`), `set_stream_recv_window_target`, `set_conn_recv_window_target`, `replenish_recv_window`, `release_capacity`, `flush_window_updates`.

### 7. `src/outbound.rs` (171 lines) — Outbound Header Validation & Fragmentation
- `OutboundPriority`, `H2OutboundValidator` (wraps `marbhttp_header_secure::binary_http::OutboundHeaderValidator`), `write_header_frames`, `write_push_promise_frames` (auto-splits oversized header blocks into `HEADERS` + `CONTINUATION` frames respecting peer `MAX_FRAME_SIZE`).

### 8. `src/h2c.rs` (822 lines) — Cleartext HTTP/2 Upgrade (`h2c`)
- `CleartextProtocol` & `detect_cleartext_protocol`: Distinguishes HTTP/2 prior-knowledge preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) from HTTP/1.x requests.
- `HTTP2-Settings` base64url no-pad codec (`encode_http2_settings`, `encode_config_http2_settings`, `decode_http2_settings`, `decode_http2_settings_into`).
- `H2C_UPGRADE_RESPONSE`, `precheck_h2c_upgrade`, `parse_h2c_upgrade_into_scratch`, `validate_h2c_upgrade_response`.

### 9. `src/webtransport.rs` (774 lines) — WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`)
- **Delegation to `marbhttp-header-secure::webtransport`**: Re-uses canonical WebTransport capsule type constants, Extended CONNECT header builders, subprotocol negotiation (`negotiate_wt_protocol`), `OriginPolicy` validation, `WebTransportSessionState`, and `WtFlowControlState` directly from `marbhttp-header-secure/src/webtransport.rs` (`591`L).
- **Capsule Codec & Session**: `WtCapsule`, `encode_wt_capsule`, `decode_wt_capsule`, `WebTransportConfig`, `parse_webtransport_request`, `WebTransportSession` (`send_stream_capsule`, `send_drain_session`, `send_close_session`) managing bidirectional/unidirectional sub-streams, sub-stream state reclamation on close/reset, `wt_max_sessions` gating, per-stream and session-level credit flow control, and graceful session drain/close over HTTP/2 Extended CONNECT streams.

### 10. `src/tokio_async.rs` (733 lines, `#[cfg(feature = "tokio-async")]`) — Async Tokio Driver & Client Pool
- **`TokioH2Driver<IO>` (`tokio_async.rs:244`)**: Async Tokio `AsyncRead + AsyncWrite` driver wrapping `H2Connection` with automatic preface/SETTINGS handshake, timer polling (`next_timeout_us` / `poll_timers`), vectored flush, and event delivery (`TokioH2Event` at `tokio_async.rs:69`, `TokioH2Stream` at `tokio_async.rs:211`, `TokioH2Error` at `tokio_async.rs:29`).
- **`TokioH2ClientPool<C>` (`tokio_async.rs:617`)**: Multiplexed async HTTP/2 client connection pool (`TokioH2PoolError<E>` at `tokio_async.rs:568`) integrating `marbhttp-header-secure::pool` for per-origin connection reuse, bounded RFC 8336 `ORIGIN` coalescing, and concurrent stream acquisition (verified by `tests/wave122b_async.rs`).

---

## Bloat & Duplication Audit
- **Shared primitives (Wave 122-B)**: Huffman coding, prefixed integers, capsules, RFC 9218 `SlabPriorityScheduler<u32>`, shared header-section/value-wire caches (`proto_shared.rs`), WebTransport handshake/flow-control/origin helpers (`webtransport.rs`), ORIGIN encoding, RFC 8470 Early-Data policy, RFC 9209 `Proxy-Status`, and HTTP semantic validation all delegate directly to `marbhttp-header-secure`.
- **Compaction**: Total `marbhttp-h2` LOC sits at `13,410` across `16` files (including the opt-in `tokio_async.rs` driver & client pool; HPACK `decode.rs` + `encode.rs` = `2,299`L, well below `ls-hpack`).
- **Test organization**: Integration tests live under `tests/suite/` (`15` files including `tokio_async.rs`) plus `tests/wave122b_async.rs`, with zero default external runtime dependencies.
