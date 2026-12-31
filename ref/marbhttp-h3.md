# `marbhttp-h3` — Technical Reference

`marbhttp-h3` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/3 (RFC 9114), QPACK (RFC 9204), MASQUE (`CONNECT-UDP` RFC 9298 / `CONNECT-IP` RFC 9484 + ICMP), WebTransport, qlog, and QUIC lifecycle state-machine crate with zero default external dependencies and opt-in adapters for `quinn-proto`, `quinn` (async Tokio), and `tokio-quiche`.

- **Crate root**: `marbhttp-h3/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`alloc`); optional `quinn-proto`, `quinn` + `tokio` + `bytes`, `tokio-quiche`.
- **Features**: `default = ["std"]`, `alloc`, `std`, `quinn-proto`, `quinn-proto-ring`, `quinn`, `tokio-quiche`.

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (11 source modules, 24,907 LOC)

```text
marbhttp-h3/
├── Cargo.toml
├── examples/h3_roundtrip.rs
├── src/
│   ├── lib.rs          (1,404 lines) # H3ErrorCode, QuicTransportErrorCode, varint, frame (H3Frame/Capsule/IoSlice), early_data
│   ├── qpack.rs        (3,413 lines) # RFC 9204 99-entry static table, QpackDynamicTable, QpackDecoder (compacted)
│   ├── qpack_enc.rs    (3,386 lines) # QpackEncoder, blocked-stream & section-ack tracking (compacted)
│   ├── conn_state.rs   (2,076 lines) # Per-stream/push/WebTransport flow-control & blocked-stream state tables
│   ├── conn.rs         (4,290 lines) # H3Connection sans-IO state machine (control, QPACK, request, push, WT, datagrams, 0-RTT)
│   ├── quic.rs         (1,126 lines) # QUIC v1/v2 headers, CONNECTION_CLOSE, 0-RTT, QuicLifecycle, GSO/GRO batching
│   ├── masque.rs       (1,722 lines) # RFC 9298 CONNECT-UDP, RFC 9484 CONNECT-IP capsules/templates, IPv4/IPv6/ICMP helpers
│   ├── webtransport.rs   (300 lines) # WebTransport draft-15 Extended CONNECT headers, OriginPolicy & H3OriginPolicy
│   ├── qlog.rs           (333 lines) # H3ConnectionStats, H3QlogEvent, H3QlogObserver, RFC 7464 JSON-seq collector
│   ├── transport.rs    (4,442 lines) # QuicTransport trait, H3TransportDriver (GSO/GRO wired), QuinnProtoTransport & TokioQuicheTransport
│   └── quinn_async.rs  (2,415 lines) # #[cfg(feature = "quinn")] async QuinnH3Connection (0-RTT wired), Bidi/Send/Recv, WT, Capsules
└── tests/
    ├── integration.rs                # Consolidated integration test binary (PR #818)
    ├── cases/ (9 case modules)       # conformance_and_parity, conn, ext_uni_qlog_stats, masque, perf_and_compaction,
    │                                 # push_wt_capsules, qpack, quinn_async, transport
    └── common/
```

### Layered Architecture

```text
  Application / Async Tokio (quinn_async.rs)  OR  Sans-IO Driver (transport.rs: H3TransportDriver)
                                      │
                                      ▼
                     H3Connection (conn.rs + conn_state.rs)
           ┌──────────────────────────┼──────────────────────────┐
           ▼                          ▼                          ▼
   QPACK (qpack.rs,           Framing & Varint           Extensions & Lifecycle
     qpack_enc.rs)              (lib.rs)              (quic.rs, masque.rs, webtransport.rs, qlog.rs)
           └──────────────────────────┴──────────────────────────┘
                                      │
                                      ▼
  marbhttp-header-secure (binary_http, huffman, codec::{varint, prefixed_int, capsule}, early_data, HeaderMap, ByteSink)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,404 lines) — Errors, QUIC Varints, Vectored HTTP/3 Framing & RFC 8470 Re-Exports
- **`pub mod error`**:
  - `H3ErrorCode` (RFC 9114 §8.1 `H3_NO_ERROR`..`H3_VERSION_FALLBACK` + QPACK `0x200..0x202`), `is_retryable_request_error`, `requires_version_fallback`.
  - `QuicTransportErrorCode`, `H3ErrorScope`.
  - WebTransport error mapping: `WT_ERROR_FIRST`, `WT_ERROR_LAST`, `wt_error_to_h3`, `h3_error_to_wt`.
- **`pub mod varint`**: `decode_varint`, `decode_varint_minimal`, `encode_varint`, `encode_varint_into`, `encode_varint_vec` delegating to `marbhttp_header_secure::codec::varint` (RFC 9000 §16 62-bit varints). `MAX_CLIENT_BIDI_STREAM_ID`.
- **`pub mod frame`**:
  - `H3FrameType` (`DATA`, `HEADERS`, `CANCEL_PUSH`, `SETTINGS`, `PUSH_PROMISE`, `GOAWAY`, `MAX_PUSH_ID`, `PRIORITY_UPDATE`, `ORIGIN`, etc.), `H3SettingId`, `UniStreamType` (`Control = 0x00`, `Push = 0x01`, `QpackEncoder = 0x02`, `QpackDecoder = 0x03`, plus `UNI_STREAM_WEBTRANSPORT`, `BIDI_STREAM_WEBTRANSPORT`).
  - `H3FrameHeader`, `H3Setting`, `H3Priority`, `H3Frame<'a>`, `H3SettingsIter<'a>`, `H3OriginIter<'a>`, `is_reserved_h2` (rejects HTTP/2-only frame types/settings per RFC 9114 §7.2.8).
  - **Vectored `IoSlice` Framing (PR `#805`)**: `as_io_slices` and `write_h3_data_vectored` emit varint frame headers + borrowed payload slices directly via `std::io::IoSlice` without staging-buffer copies.
  - RFC 9297 & WebTransport `Capsule<'a>` + `CAPSULE_TYPE_*` constants (`DATAGRAM`, `CLOSE_WEBTRANSPORT_SESSION`, `DRAIN_WEBTRANSPORT_SESSION`, `WT_MAX_DATA`, `WT_MAX_STREAMS_BIDI/UNI`, `WT_DATA_BLOCKED`, `WT_STREAMS_BLOCKED_BIDI/UNI`, `MAX_WEBTRANSPORT_CLOSE_MSG_LEN`).
- **RFC 8470 Early-Data Re-Exports**: Re-exports `marbhttp_header_secure::early_data` policy types for cohesive 0-RTT request handling.

### 2. `src/qpack.rs` (3,413 lines) & `src/qpack_enc.rs` (3,386 lines) — RFC 9204 QPACK
- **`qpack.rs` (Decoder & Tables)**:
  - Compact 99-entry RFC 9204 static table (`STATIC_RAW`, `STATIC_BLOB_CONST`, `QPACK_STATIC_LEN = 99`, `static_entry`, `static_lookup`, `static_exact_lookup_hashed`).
  - `QpackDynamicTable` (`QPACK_ENTRY_OVERHEAD = 32`, `DEFAULT_QPACK_TABLE_CAPACITY`, absolute/relative/post-base indexing, reference-count tracking `REF_COUNT_MASK` preventing eviction of unacknowledged entries).
  - `QpackScratch` (`buffer`, `headers`, `static_masks`, `validation_provenance`, `populate_header_map`, `to_header_map`, `is_never_indexed`).
  - `QpackDecoder`: Processes encoder stream instructions (`SetDynamicTableCapacity`, `InsertWithNameReference`, `InsertWithLiteralName`, `Duplicate`), decodes field sections using a **4-way 64-set associative field cache** (`FIELD_SETS = 64`, `FIELD_WAYS = 4`, PR `#809`), manages blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`), and emits decoder stream instructions (`SectionAcknowledgement`, `StreamCancellation`, `InsertCountIncrement`).
- **`qpack_enc.rs` (Encoder)**:
  - `QpackEncoder` (`new`, `with_seed`, `set_max_table_capacity`, `set_peer_max_table_capacity`, `set_max_blocked_streams`, `set_max_tracked_sections`, `duplicate`, `apply_decoder_instruction`, `feed_decoder_stream`, `encode_field_section*`).
  - Tracks `known_received_count`, `unacked_section_count`, and `potentially_blocked_stream_count` (`DEFAULT_MAX_TRACKED_SECTIONS`, `MAX_TRACKED_SECTIONS_PER_STREAM`), plus **4-way associative wire caches** tuned in PR `#809`: value-wire cache (`VAL_WIRE_SETS = 64`, `VAL_WIRE_WAYS = 4`), encoded-section cache (`ENC_SEC_SETS = 4`, `ENC_SEC_WAYS = 4`), dynamic encoded-section cache (`DYN_ENC_SEC_SETS = 4`, `DYN_ENC_SEC_WAYS = 4`), and literal cache (`LIT_CACHE_SLOTS = 32`, `TPL_VAR_NO_DYN_EXACT`).

### 3. `src/conn_state.rs` (2,076 lines) & `src/conn.rs` (4,290 lines) — `H3Connection` State Machine
- **Critical Unidirectional Streams & Stream Ownership**:
  - Enforces single peer Control stream (`0x00`), QPACK Encoder stream (`0x02`), and QPACK Decoder stream (`0x03`): duplicate critical stream -> `H3_STREAM_CREATION_ERROR`; closure of critical stream -> `H3_CLOSED_CRITICAL_STREAM`; first frame on control stream must be `SETTINGS` (`H3_MISSING_SETTINGS`).
  - Distinguishes client/server bidi & uni stream IDs (`id & 0x3`), tracks `FAST_STREAMS` inline + overflow map (`ExtConnState`), push streams (`PushStreamState`, `BlockedPushMeta`), and `BlockedQueue<T>` for QPACK-blocked sections.
- **WebTransport Flow Control & Lifecycle (`conn_state.rs`, `conn.rs`)**:
  - `WtFlowControlState` (`WT_FC_DATA`, `WT_FC_BIDI`, `WT_FC_UNI`, `WT_ST_ACTIVE`, `WT_ST_PENDING_CLIENT/SERVER`, `WT_ST_DRAINING`).
  - Hardens WebTransport draft-15 capsule invariants, session/stream cleanup on close/reset (PRs `#830`, `#837`), RFC 9297 datagram payload/session/credit bounds, and `max_concurrent_streams == 0` rejection on the first stream.
  - Bounds buffered WebTransport streams arriving before their `CONNECT` session completes (`WT_BUFFERED_STREAM_REJECTED`, `WT_SESSION_GONE`), and provides `drain_webtransport_session` / `close_webtransport_session`.
- **`H3Connection` (`conn.rs`)**:
  - `H3Role` (`Server` / `Client`), `H3Config` (`strict`, `with_enable_webtransport`, `with_wt_enabled`), `GoAwayStreamDisposition`, `H3Event<'a>`.
  - Handles control frames (`SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`, `CANCEL_PUSH`, `PRIORITY_UPDATE`, `ORIGIN`), request/response/trailer `HEADERS` + `DATA` streams, `HTTP/3 Datagrams` (RFC 9297), RFC 8470 early-data evaluation (`early_data_request`, `evaluate_early_data`), custom extension unidirectional streams, and DoS/concurrency caps (max concurrent streams, max blocked streams, bounded QPACK decoder instruction buffer `push_decoder_inst_bounded`).

### 4. `src/quic.rs` (1,126 lines) — QUIC Wire Primitives, Lifecycle & GSO/GRO Batching
- **Constants**: `QUIC_VERSION_1`, `QUIC_VERSION_2`, `MIN_INITIAL_DATAGRAM_LEN` (`1200`), `ANTI_AMPLIFICATION_FACTOR` (`3`), `RETRY_INTEGRITY_TAG_LEN` (`16`), `STATELESS_RESET_TOKEN_LEN` (`16`), `MAX_CID_LEN` (`20`), `ALPN_H3` (`b"h3"`), `EARLY_DATA_HEADER`, `STATUS_TOO_EARLY` (`425`), `DEFAULT_GSO_MAX_SEGMENTS` (`64`).
- **Packet & Lifecycle**: `QuicPacketHeader`, `parse_quic_packet_header`, `encode_quic_packet_header`, `detect_stateless_reset`, `ConnectionCloseFrame` (`parse_connection_close`, `encode_connection_close`), `is_safe_zero_rtt_method`, `QuicLifecycle` (tracks `EncryptionLevel`, `ZeroRttPolicy`, `alpn_h3_negotiated`, `handshake_confirmed`, `remaining_amplification_budget`, `key_phase`/`key_updates`, `migrations_completed`, `check_method_allowed_at_level`).
- **QUIC GSO/GRO Batching & Coalesced Packets**: `QuicGsoBatcher`, `QuicGsoSegment<'a>`, `QuicGsoPushOutcome` for Linux `UDP_SEGMENT` outbound batching; `QuicGroIter<'a>` & `split_gro_datagrams` for `UDP_GRO` inbound splitting; `CoalescedQuicPacket<'a>`, `CoalescedQuicPacketIter<'a>`, and `iter_coalesced_quic_packets` for RFC 9000 §12.2 coalesced packets.

### 5. `src/masque.rs` (1,722 lines) — MASQUE (`CONNECT-UDP` & `CONNECT-IP`)
- **HTTP Datagrams**: `MASQUE_CONTEXT_ID_ZERO`, `decode_masque_datagram`, `encode_masque_datagram`, `decode_h3_masque_datagram`, `encode_h3_masque_datagram`, `masque_max_datagram_payload_size`.
- **RFC 9298 `CONNECT-UDP`**: `PROTOCOL_CONNECT_UDP`, `ConnectUdpTarget`, `expand_connect_udp_template`, `parse_connect_udp_template`, `parse_connect_udp_request`, `connect_udp_request_headers`.
- **RFC 9484 `CONNECT-IP` & ICMP**: `PROTOCOL_CONNECT_IP`, `CAPSULE_TYPE_ADDRESS_ASSIGN`, `CAPSULE_TYPE_ADDRESS_REQUEST`, `CAPSULE_TYPE_ROUTE_ADVERTISEMENT`, `MAX_MASQUE_IP_ENTRIES`, `AssignedAddress`, `RequestedAddress`, `IpAddressRange`, `IpCapsule`, `decode_ip_capsule`, `encode_address_assign/request`, `encode_route_advertisement`, `IpPacketInfo`, `ipv4_checksum`, ICMPv4/ICMPv6 generation constants (`ICMPV4_TYPE_DEST_UNREACHABLE`, `ICMPV6_TYPE_PACKET_TOO_BIG`, etc.).

### 6. `src/webtransport.rs` (300 lines) — WebTransport Draft-15 Negotiation
- Constants: `PROTOCOL_WEBTRANSPORT`, `WT_AVAILABLE_PROTOCOLS_HEADER`, `WT_PROTOCOL_HEADER`, `ORIGIN_HEADER`.
- Helpers: `encode_wt_available_protocols`, `parse_wt_available_protocols`, `encode_wt_protocol`, `decode_wt_protocol`, `negotiate_wt_protocol`, `webtransport_request_headers*`, `webtransport_response_headers*`, `OriginPolicy`, `H3OriginPolicy` (owned connection-level policy), `check_same_origin`, `WebTransportRequest`, `parse_webtransport_request`.

### 7. `src/qlog.rs` (333 lines) — Observability & qlog JSON-seq
- `H3ConnectionStats` (`HotStats` + `ColdStats`), `H3QlogOwner`, `H3QlogEvent` (`event_name`, `write_json_seq`, `to_json_seq`), `H3QlogObserver` trait, `write_qlog_json_seq_header`, `H3QlogJsonSeqCollector`.

### 8. `src/transport.rs` (4,442 lines) & `src/quinn_async.rs` (2,415 lines) — QUIC Transport Adapters
- **`transport.rs`**:
  - `QuicTransport` trait & `TransportEvent<'a>`.
  - `H3TransportDriver`: Sans-IO bridge owning `H3Connection`, per-stream pending write queues, coalescing (`SMALL_COALESCE_LIMIT`), priority updates, WebTransport buffered stream draining (`drain_buffered_webtransport_streams`, `close_webtransport_session`), and `process_event` / `flush_pending` / `on_stream_writable`.
  - **GSO/GRO Datagram Batching (PR `#851`)**: Wires `QuicGsoBatcher` and `QuicGroIter` directly into `QuinnProtoTransport` (`queue_gso_packet` at `transport.rs:3673`, `flush_gso_batch` at `transport.rs:3695`, `process_gro_datagrams` at `transport.rs:3703`) and `TokioQuicheTransport` (`poll_transmit_gso` at `transport.rs:4150`, `handle_gro_datagrams` at `transport.rs:4157`).
  - Feature-gated concrete transports: `QuinnProtoTransport` (`#[cfg(feature = "quinn-proto")]`, with `quinn-proto-ring` ALPN extraction) and `TokioQuicheTransport` (`#[cfg(feature = "tokio-quiche")]`).
- **`quinn_async.rs`** (`#[cfg(feature = "quinn")]`, expanded in PRs `#809`, `#851`):
  - `QuinnH3Connection`: `new_server`, `new_client`, `with_seed`, `open_control_streams`, `accept_uni`, `drive_control_stream`, `drive_qpack_encoder_stream`, `drive_qpack_decoder_stream`, `drive_uni_streams` (with uni-stream DoS bounds), `open_request_stream`, `accept_request_stream`, `send_datagram`, `recv_datagram`, `send_goaway`, `begin_graceful_shutdown`, `finish_graceful_shutdown`, `send_priority_update`, `send_origin`.
  - **Quinn 0-RTT & RFC 8470 Early-Data (PR `#851`)**: `from_0rtt` (`quinn_async.rs:1041`), `accept_0rtt` (`quinn_async.rs:1060`), `connect_0rtt` (`quinn_async.rs:1065`), `confirm_0rtt` (`quinn_async.rs:1070`), `is_in_early_data` (`quinn_async.rs:1082`), plus per-stream `is_early_data` (`quinn_async.rs:1762`), `send_too_early` (`quinn_async.rs:1807`), `reject_if_too_early` (`quinn_async.rs:1813`), and `evaluate_early_data` for fail-closed `425 Too Early` enforcement.
  - **Async WebTransport**: `drain_webtransport_session`, `close_webtransport_session`.
  - Split request & WebTransport/Capsule streams: `QuinnH3BidiStream`, `QuinnH3SendStream`, `QuinnH3RecvStream`, `QuinnH3Capsule`, `QuinnH3WebTransportUniStream`, `QuinnH3WebTransportUniSendStream`, `QuinnH3WebTransportBidiStream`, `QuinnH3RequestHeaders`, `QuinnH3ResponseHeaders`, `QuinnH3StreamFrame`, `QuinnH3UniStream`, `QuinnH3Error`.

---

## Bloat & Duplication Audit
- **Waves 105–106 compaction (`#825`, `#830`, `#834`, `#837`, `#851`, `#855`)**: Reduced total `marbhttp-h3` LOC from `26,578` to `24,907` (`-1,671` LOC) across `qpack.rs`, `qpack_enc.rs`, `transport.rs`, `webtransport.rs`, and `masque.rs` while wiring GSO/GRO batching, Quinn 0-RTT, and WebTransport draft-15 invariants.
- **4-way QPACK cache sizing**: PR `#809` switched `qpack.rs` (`FIELD_SETS=64, FIELD_WAYS=4`) and `qpack_enc.rs` (`VAL_WIRE_SETS=64, VAL_WIRE_WAYS=4`, `ENC_SEC_SETS=4, ENC_SEC_WAYS=4`, `DYN_ENC_SEC_SETS=4, DYN_ENC_SEC_WAYS=4`) to 4-way associativity, improving varied-workload hit rates while keeping stack/heap footprint compact.
- **Consolidated tests**: PR `#818` merged 9 integration test binaries into `tests/integration.rs` + `tests/cases/*.rs`.
- **Zero default external deps**: Default `std` and `no_std + alloc` builds depend solely on `marbhttp-header-secure`; `quinn`, `quinn-proto`, and `tokio-quiche` remain strictly opt-in.
