# `marbhttp-h2` — Technical Reference

`marbhttp-h2` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/2 (RFC 9113), HPACK (RFC 7541), `h2c` upgrade, Extended CONNECT (RFC 8441), Extensible Priorities (RFC 9218), and Capsule Protocol (RFC 9297) sans-IO codec and connection state machine with zero external runtime dependencies beyond `marbhttp-header-secure`.

- **Crate root**: `marbhttp-h2/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false, features = ["alloc"]`).
- **Features**: `default = ["std"]`, `alloc`, `std`.

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree

```text
marbhttp-h2/
├── Cargo.toml
├── examples/h2_roundtrip.rs
├── src/
│   ├── lib.rs            (260 lines) # ErrorCode, ErrorScope, StreamErrorContext, huffman, validate, module tree
│   ├── frame.rs          (730 lines) # RFC 9113 9-byte frame header/payload codec, SettingsIter, OriginIter, capsules
│   ├── hpack/
│   │   ├── mod.rs        (443 lines) # 61-entry RFC 7541 STATIC_TABLE, STATIC_NAME_HASH, prefixed int re-exports
│   │   ├── table.rs      (490 lines) # DynamicTable, HeaderBlockScratch, zero-alloc Cookie crumbling/recombination
│   │   ├── decode.rs   (2,055 lines) # HpackDecoder, HpackStreamState, incremental CONTINUATION + block cache
│   │   └── encode.rs   (3,005 lines) # HpackEncoder, mru4 HPACK splice, outbound wire cache, deferred tx log
│   ├── conn/
│   │   ├── mod.rs      (1,724 lines) # H2Connection, H2Config, H2Role, StreamState, H2Event, FeedOutcome, ColdQueues
│   │   ├── inbound.rs  (1,211 lines) # feed_preface, feed_frame, feed_frame_into, feed_capsule_data, CONTINUATION
│   │   ├── outbound.rs (1,063 lines) # send_request/response/trailers/data/vectored/ping/goaway/rst/priority/capsule
│   │   └── settings.rs   (470 lines) # RemoteSettingsState, local settings collection, SETTINGS ACK tracking
│   ├── sched.rs        (1,252 lines) # PriorityScheduler (RFC 9218), 4-slot inline StreamTable, StreamEntry
│   ├── lifecycle.rs      (720 lines) # Graceful GOAWAY, BDP ping/window auto-tuning, timers, rapid-reset token bucket
│   ├── outbound.rs       (200 lines) # OutboundPriority, H2OutboundValidator, HEADERS/CONTINUATION frame writer
│   └── h2c.rs            (952 lines) # CleartextProtocol detection, HTTP2-Settings base64url, h2c upgrade parser
└── tests/suite/
```

### Cross-Crate Reuse with `marbhttp-header-secure`

```text
marbhttp-header-secure
  ├── binary_http::validate_{request,response,trailers,OutboundHeaderValidator} ──► marbhttp-h2::validate & outbound
  ├── huffman::{huffman_encode*, huffman_decode*}                              ──► marbhttp-h2::huffman & hpack
  ├── codec::{prefixed_int, capsule, IndexingMode}                             ──► marbhttp-h2::hpack & frame
  ├── origin::{encode_payload_into} & priority::ExtensiblePriority             ──► marbhttp-h2::conn & sched
  ├── base64::{encode_url_nopad*, decode_url_nopad*}                           ──► marbhttp-h2::h2c
  └── arena::FieldBlock, HeaderMap, RequestHead, ResponseHead, ByteSink        ──► marbhttp-h2::hpack::table & conn
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (260 lines) — Errors, Huffman & Validation Bridge
- **`pub mod error`**: `ErrorCode` (RFC 9113 §7 `NO_ERROR`..`HTTP_1_1_REQUIRED`), `ErrorScope` (`Connection` vs `Stream`), `StreamErrorContext`.
- **`pub mod huffman`**: Thin wrapper over `marbhttp_header_secure::huffman` (`huffman_decode<S: ByteSink + ?Sized>`).
- **`pub mod validate`**: Delegates HTTP/2 semantic validation (`validate_h2_request`, `validate_h2_trailers_allowlist`, `validate_h2_trailers_with_allowlist`) to `marbhttp_header_secure::binary_http`.

### 2. `src/frame.rs` (730 lines) — RFC 9113 Frame Codec
- **Types**: `FrameType`, `FrameFlags`, `FrameHeader`, `PrioritySpec` / `StreamPriority`, `SettingId`, `Setting`, `Frame<'a>`, `SettingsIter<'a>`, `OriginIter<'a>`.
- **Constants**: `STREAM_ID_MASK` (`0x7FFF_FFFF`), `STREAM_FRAME_MASK`, `CONN_FRAME_MASK`.
- **Functions**: `verify_preface`, `write_client_preface`, `parse_frame`, `encode_frame`, `encode_settings`, `decode_capsule` (via `define_capsule_reader!`). Enforces stream-0 vs non-zero-stream framing rules and `SETTINGS_MAX_FRAME_SIZE` bounds.

### 3. `src/hpack/` (4 files, 5,993 lines) — RFC 7541 HPACK Codec
- **`hpack/mod.rs` (443 lines)**: 61-entry `STATIC_TABLE` (`STATIC_RAW`), compile-time `STATIC_NAME_HASH` table, and `decode_int`/`encode_int`/`encode_int_into` delegating to `marbhttp_header_secure::codec::prefixed_int`.
- **`hpack/table.rs` (490 lines)**:
  - `DynamicTable` (`new`, `set_max_size`, `insert`, `get`) enforcing RFC 7541 §4.1 32-byte per-entry overhead and FIFO eviction.
  - `HeaderBlockScratch`: Reusable arena-backed decode scratch buffer (`populate_header_map`, `to_header_map`, zero-alloc cookie crumbling & recombination per RFC 9113 §8.2.3 (PR `#783`), `is_never_indexed`, `validation_provenance`).
- **`hpack/decode.rs` (2,055 lines)**:
  - `HpackDecoder` (`new`, `with_seed`, `set_protocol_max_table_size`, `decode_into`, `decode_for_conn`, `decode_stream_fragment`, `finish_stream`).
  - Enforces RFC 7541 §4.2 dynamic table size updates only at the start of a header block, rejects integer overflow, invalid indices, and oversized decoded header lists (`BLOCK_WIRE_MAX`, `BLOCK_DEC_MAX`).
- **`hpack/encode.rs` (3,005 lines)**:
  - `HpackEncoder` (`new`, `with_seed`, `set_use_huffman`, `set_max_table_size`, `encode_into`, `encode_into_sink`, `encode_header_with_mode*`, `encode_never_indexed*`, `encode_header_map*`).
  - Implements `mru4` HPACK wire-cache splicing and trimmed cache footprint (PR `#783`), automatically never-indexes sensitive headers (`SENSITIVE_STATIC_MASK`, e.g., `authorization`, `cookie`, `set-cookie`), and avoids polluting the dynamic table with high-entropy headers (`VOLATILE_STATIC_MASK`). Uses transactional `TxPendingLog` so failed sink writes never corrupt encoder dynamic table state.

### 4. `src/conn/` (4 files, 4,468 lines) — `H2Connection` State Machine
- **`conn/mod.rs` (1,724 lines)**:
  - `H2Role` (`Server` / `Client`), `H2PaddingPolicy`, `H2Config` (`new`, `strict`), `StreamState` (`Idle`, `ReservedLocal`, `ReservedRemote`, `Open`, `HalfClosedLocal`, `HalfClosedRemote`, `Closed`), `H2Event<'a>`, `FeedOutcome<'a>`, `FeedError`, `H2ConnectionStats`, `ActiveStreams<'a>`, `RemoteExtensionSettings<'a>`.
  - `H2Connection`: Sans-IO connection state machine (`new`, `with_seed`, `new_client`, `with_role`, `effective_max_send_frame_size`, `ColdQueues`).
- **`conn/inbound.rs` (1,211 lines)**:
  - `feed_preface`, `feed_frame`, `feed_frame_with_consumed`, `feed_frame_into`, `feed_capsule_data`, `drain_pending_into`.
  - Enforces strict `CONTINUATION` interleaving ban (no other frame types or stream IDs while a header block is in flight), stream state transitions, `CONTENT-LENGTH` body-byte accounting, and `PRIORITY_UPDATE` length caps (`MAX_PRIORITY_FIELD_VALUE_LEN`).
- **`conn/outbound.rs` (1,063 lines)**:
  - `write_client_preface`, `send_request`, `send_request_head`, `send_extended_connect_head`, `send_push_promise`, `send_informational_response`, `send_response`, `send_response_head`, `send_trailers`, `send_trailers_map`, `send_data`, `send_data_partial`, `send_data_vectored`, `send_data_vectored_partial`, `send_ping`, `send_window_update`, `send_rst_stream`, `send_goaway`, `send_priority_update`, `send_push_priority_update`, `send_altsvc`, `send_origin`, `send_extension_frame`, `send_capsule`.
- **`conn/settings.rs` (470 lines)**:
  - `RemoteSettingsState`, `send_settings`, `send_settings_ack`, `send_local_settings`, `send_local_settings_with_extensions`. Enforces `MAX_PENDING_LOCAL_SETTINGS` and `MAX_SETTINGS_ENTRIES_LIMIT` to bound unacked SETTINGS flood memory.

### 5. `src/sched.rs` (1,252 lines) — `StreamTable` & RFC 9218 `PriorityScheduler`
- **`StreamTable`**: Hybrid 4-slot inline (`INLINE_SLOTS = 4`, `FULL_INLINE_MASK`, PR `#783`) + overflow keyed hash table storing compact `StreamEntry` records (flags `FLAG_HEADERS_RECV`, `FLAG_LOCAL_HDRS_SENT`, `FLAG_WRITABLE_LINKED`, `FLAG_DATA_READY`, `FLAG_EXT_CONNECT`, `FLAG_PUSHED`, send/recv windows, `BodyTracker`) without heap allocation for low-concurrency connections.
- **`PriorityScheduler`**: O(1) RFC 9218 urgency (`0..=7`) + incremental round-robin scheduler (`push`, `remove`, `reprioritize`, `on_stream_blocked`, `on_window_update`, `next_stream`).

### 6. `src/lifecycle.rs` (720 lines) — Flow Control, Timers & DoS Mitigations
- **Rapid-Reset (CVE-2023-44487) & Flood Mitigations**:
  - Token-bucket RST rate limiter (`refill_rst_bucket`, `record_rst_event`, `RST_DECAY_CLEAN_STREAMS`).
  - Tiny-DATA-frame overhead budget (`DATA_FRAME_OVERHEAD_THRESHOLD`, `DEFAULT_MIN_DATA_FRAME_BUDGET`, `effective_data_frame_budget`, `replenish_data_frame_overhead`) mitigating empty/1-byte DATA frame floods.
  - Bounds on unacked SETTINGS, PING/CONTROL frames, and pending EOF capsules (`MAX_PENDING_EOF_CAPSULES`).
- **Graceful Shutdown & Timers**: `begin_graceful_shutdown` (2-phase GOAWAY with `2^31-1` then last-processed stream ID), `finish_graceful_shutdown`, `next_timeout_us`, `record_activity`, `poll_timers`.
- **Flow Control & BDP Auto-Tuning**: `BdpState` (`send_bdp_ping`, `on_bdp_ping_ack`), `set_stream_recv_window_target`, `set_conn_recv_window_target`, `replenish_recv_window`, `release_capacity`, `flush_window_updates`.

### 7. `src/outbound.rs` (200 lines) — Outbound Header Validation & Fragmentation
- `OutboundPriority`, `H2OutboundValidator` (wraps `marbhttp_header_secure::binary_http::OutboundHeaderValidator`), `write_header_frames`, `write_push_promise_frames` (auto-splits oversized header blocks into `HEADERS` + `CONTINUATION` frames respecting peer `MAX_FRAME_SIZE`).

### 8. `src/h2c.rs` (952 lines) — Cleartext HTTP/2 Upgrade (`h2c`)
- `CleartextProtocol` & `detect_cleartext_protocol`: Distinguishes HTTP/2 prior-knowledge preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) from HTTP/1.x requests.
- `HTTP2-Settings` base64url no-pad codec (`encode_http2_settings`, `encode_config_http2_settings`, `decode_http2_settings`, `decode_http2_settings_into`).
- `H2C_UPGRADE_RESPONSE`, `precheck_h2c_upgrade`, `parse_h2c_upgrade_into_scratch`, `validate_h2c_upgrade_response`.
