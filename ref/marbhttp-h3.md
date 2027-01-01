# `marbhttp-h3` — Technical Reference

`marbhttp-h3` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/3 (RFC 9114), QPACK (RFC 9204), QUIC Compatible Version Negotiation (RFC 9368), MASQUE (`CONNECT-UDP` RFC 9298 / `CONNECT-IP` RFC 9484 + ICMP / RFC 9209 `Proxy-Status`), WebTransport, qlog, and QUIC lifecycle state-machine crate with zero default external dependencies and opt-in adapters for `quinn-proto`, `quinn` (async Tokio + `QuinnH3ClientPool`), and `tokio-quiche`.

- **Crate root**: `marbhttp-h3/src/lib.rs` (audited at `HEAD` `72b1327a`)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`alloc`); optional `quinn-proto`, `quinn` + `tokio` + `bytes`, `tokio-quiche`.
- **Features**: `default = ["std"]`, `alloc`, `std`, `quinn-proto`, `quinn-proto-ring`, `quinn`, `tokio-quiche`.

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (11 source modules, 20,522 LOC at `HEAD` `72b1327a` — `< 20,590` target)

```text
marbhttp-h3/
├── Cargo.toml                        # [package.metadata.docs.rs] features = ["std", "quinn-proto", "quinn-proto-ring", "quinn"]
├── examples/h3_roundtrip.rs
├── src/
│   ├── lib.rs          (1,485 lines) # H3ErrorCode, QuicTransportErrorCode, varint, frame (H3Frame/Capsule/IoSlice), early_data, proto_shared delegation
│   ├── qpack.rs        (2,710 lines) # RFC 9204 99-entry static table, QpackDynamicTable, QpackDecoder (qpack+qpack_enc = 5,104 < 6,000 LOC)
│   ├── qpack_enc.rs    (2,394 lines) # QpackEncoder, blocked-stream & section-ack tracking (delegating caches to header-secure::proto_shared)
│   ├── conn_state.rs   (1,204 lines) # Per-stream/push/WebTransport state & H3PriorityScheduler -> proto_shared::SlabPriorityScheduler<u64>
│   ├── conn.rs         (3,424 lines) # H3Connection sans-IO state machine (control, QPACK, request, push, WT, datagrams, 0-RTT)
│   ├── quic.rs         (1,276 lines) # QUIC v1/v2 headers, RFC 9368 Compatible Version Negotiation, CONNECTION_CLOSE, 0-RTT, QuicLifecycle, GSO/GRO
│   ├── masque.rs         (537 lines) # RFC 9298 CONNECT-UDP, RFC 9484 CONNECT-IP, delegating IP/ICMP & RFC 9209 Proxy-Status to header-secure
│   ├── webtransport.rs   (121 lines) # Thin wrapper delegating to marbhttp-header-secure::webtransport + H3OriginPolicy
│   ├── qlog.rs           (312 lines) # H3ConnectionStats, H3QlogEvent, H3QlogObserver, RFC 7464 JSON-seq collector
│   ├── transport.rs    (3,964 lines) # QuicTransport trait, H3TransportDriver (GSO/GRO/ECN wired), QuinnProtoTransport & TokioQuicheTransport
│   └── quinn_async.rs  (3,095 lines) # #[cfg(feature = "quinn")] cancellation-safe QuinnH3Connection (0-RTT), Bidi/Send/Recv, Masque/WT, QuinnH3ClientPool
└── tests/
    ├── integration.rs                # Consolidated integration test binary
    ├── cases/ (10 case modules)      # conformance_and_parity, conn, ext_uni_qlog_stats, masque, perf_and_compaction,
    │                                 # push_wt_capsules, qpack, quinn_async, transport, wave122b
    └── common/ (9 files)             # mod, core, mock_transport, qpack_pair, quiche_loopback, quinn_loopback,
                                      # quinn_proto_loopback, test_cert, wt
```

### Layered Architecture

```text
  Application / Async Tokio (quinn_async.rs: QuinnH3Connection, QuinnH3ClientPool)
                            OR  Sans-IO Driver (transport.rs: H3TransportDriver)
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
  marbhttp-header-secure (binary_http, huffman, codec::{varint, prefixed_int, capsule}, proto_shared,
                          webtransport, masque_ip, proxy_status, early_data, pool, HeaderMap, ByteSink)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,485 lines) — Errors, QUIC Varints, Vectored HTTP/3 Framing & RFC 8470 Re-Exports
- **`pub mod error`**:
  - `H3ErrorCode` (RFC 9114 §8.1 `H3_NO_ERROR`..`H3_VERSION_FALLBACK` + QPACK `0x200..0x202`), `is_retryable_request_error`, `requires_version_fallback`.
  - `QuicTransportErrorCode`, `H3ErrorScope`.
  - WebTransport error mapping: `WT_ERROR_FIRST`, `WT_ERROR_LAST`, `wt_error_to_h3`, `h3_error_to_wt`.
- **`pub mod varint`**: `decode_varint`, `decode_varint_minimal`, `encode_varint`, `encode_varint_into`, `encode_varint_vec` delegating to `marbhttp_header_secure::codec::varint` (RFC 9000 §16 62-bit varints). `MAX_CLIENT_BIDI_STREAM_ID`.
- **`pub mod frame`**:
  - `H3FrameType` (`DATA`, `HEADERS`, `CANCEL_PUSH`, `SETTINGS`, `PUSH_PROMISE`, `GOAWAY`, `MAX_PUSH_ID`, `PRIORITY_UPDATE`, `ORIGIN`, etc.), `H3SettingId`, `UniStreamType` (`Control = 0x00`, `Push = 0x01`, `QpackEncoder = 0x02`, `QpackDecoder = 0x03`, plus `UNI_STREAM_WEBTRANSPORT`, `BIDI_STREAM_WEBTRANSPORT`).
  - `H3FrameHeader`, `H3Setting`, `H3Priority`, `H3Frame<'a>`, `H3SettingsIter<'a>`, `H3OriginIter<'a>`, `is_reserved_h2` (rejects HTTP/2-only frame types/settings per RFC 9114 §7.2.8).
  - **Vectored `IoSlice` Framing**: `as_io_slices` and `write_h3_data_vectored` emit varint frame headers + borrowed payload slices directly via `std::io::IoSlice` without staging-buffer copies.
  - RFC 9297 & WebTransport `Capsule<'a>` + `CAPSULE_TYPE_*` constants (`DATAGRAM`, `CLOSE_WEBTRANSPORT_SESSION`, `DRAIN_WEBTRANSPORT_SESSION`, `WT_MAX_DATA`, `WT_MAX_STREAMS_BIDI/UNI`, `WT_DATA_BLOCKED`, `WT_STREAMS_BLOCKED_BIDI/UNI`, `MAX_WEBTRANSPORT_CLOSE_MSG_LEN`).
- **Shared Primitives**: Imports `swar_match_u16x4`, `swar_set_u16x4`, and `eq_diff_eqlen` directly from `marbhttp_header_secure::proto_shared` (`lib.rs:65`).
- **RFC 8470 Early-Data Re-Exports**: Re-exports `marbhttp_header_secure::early_data` policy types for cohesive 0-RTT request handling.

### 2. `src/qpack.rs` (2,710 lines) & `src/qpack_enc.rs` (2,394 lines) — RFC 9204 QPACK (`5,104` LOC `< 6,000`)
- **`qpack.rs` (Decoder & Tables)**:
  - Compact 99-entry RFC 9204 static table (`STATIC_RAW`, `STATIC_BLOB_CONST`, `QPACK_STATIC_LEN = 99`, `static_entry`, `static_lookup`, `static_exact_lookup_hashed`).
  - `QpackDynamicTable` (`QPACK_ENTRY_OVERHEAD = 32`, `DEFAULT_QPACK_TABLE_CAPACITY`, absolute/relative/post-base indexing, reference-count tracking `REF_COUNT_MASK` preventing eviction of unacknowledged entries).
  - `QpackScratch` (`buffer`, `headers`, `static_masks`, `validation_provenance`, `populate_header_map`, `to_header_map`, `is_never_indexed`).
  - `QpackDecoder`: Processes encoder stream instructions (`SetDynamicTableCapacity`, `InsertWithNameReference`, `InsertWithLiteralName`, `Duplicate`), decodes field sections using shared `Lru4SectionArena` 4-way 64-set associative caches (`marbhttp_header_secure::proto_shared`), manages blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`), and emits decoder stream instructions (`SectionAcknowledgement`, `StreamCancellation`, `InsertCountIncrement`).
- **`qpack_enc.rs` (Encoder)**:
  - `QpackEncoder` (`new`, `with_seed`, `set_max_table_capacity`, `set_peer_max_table_capacity`, `set_max_blocked_streams`, `set_max_tracked_sections`, `duplicate`, `apply_decoder_instruction`, `feed_decoder_stream`, `encode_field_section*`).
  - Delegates `ValWireTable`, `EncSecSlot`, `SecKv`, `TemplateSet`, and `HeaderMap` stack iteration (`with_header_map_stack`, `HeaderMap::_is_h2_h3_connection_clean`) directly to `marbhttp_header_secure::proto_shared`, cutting `qpack_enc.rs` by `443` LOC while keeping 4-way associative wire caches intact.

### 3. `src/conn_state.rs` (1,204 lines) & `src/conn.rs` (3,424 lines) — `H3Connection` State Machine
- **Critical Unidirectional Streams & Stream Ownership**:
  - Enforces single peer Control stream (`0x00`), QPACK Encoder stream (`0x02`), and QPACK Decoder stream (`0x03`): duplicate critical stream -> `H3_STREAM_CREATION_ERROR`; closure of critical stream -> `H3_CLOSED_CRITICAL_STREAM`; first frame on control stream must be `SETTINGS` (`H3_MISSING_SETTINGS`).
  - Distinguishes client/server bidi & uni stream IDs (`id & 0x3`), tracks `FAST_STREAMS` inline + overflow map (`ExtConnState`), push streams (`PushStreamState`, `BlockedPushMeta`), and delegates `BlockedQueue<T>`, `CursorBuf`, `SeededDirectDir`, and `InactiveLruTable` to `marbhttp_header_secure::proto_shared`.
  - **`H3PriorityScheduler` (`conn_state.rs:1154`)**: Delegates RFC 9218 scheduling directly to `marbhttp_header_secure::proto_shared::SlabPriorityScheduler<u64>`, matching `marbhttp-h2::sched::PriorityScheduler`.
- **WebTransport Flow Control & Lifecycle (`conn_state.rs`, `conn.rs`)**:
  - Delegates `WtFlowControlState` (`WT_FC_DATA`, `WT_FC_BIDI`, `WT_FC_UNI`) to `marbhttp_header_secure::webtransport::WtFlowControlState` (`marbhttp-header-secure/src/webtransport.rs:418`).
  - Hardens WebTransport draft-15 capsule invariants, session/stream cleanup on close/reset, RFC 9297 datagram payload/session/credit bounds, WebTransport stream/buffer bounds, and `max_concurrent_streams == 0` rejection on the first stream.
  - Bounds buffered WebTransport streams arriving before their `CONNECT` session completes, and provides `drain_webtransport_session` / `close_webtransport_session`.
- **`H3Connection` (`conn.rs`)**:
  - `H3Role` (`Server` / `Client`), `H3Config` (`strict`, `with_enable_webtransport`, `with_wt_enabled`), `GoAwayStreamDisposition`, `H3Event<'a>`.
  - Handles control frames (`SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`, `CANCEL_PUSH`, `PRIORITY_UPDATE`, `ORIGIN`), request/response/trailer `HEADERS` + `DATA` streams, `HTTP/3 Datagrams` (RFC 9297), RFC 8470 early-data evaluation (`early_data_request`, `evaluate_early_data`), custom extension unidirectional streams, and DoS/concurrency caps.

### 4. `src/quic.rs` (1,276 lines) — QUIC Wire Primitives, RFC 9368 Version Negotiation, Lifecycle & GSO/GRO Batching
- **Constants**: `QUIC_VERSION_1` (`quic.rs:17`), `QUIC_VERSION_2` (`quic.rs:19`), `MIN_INITIAL_DATAGRAM_LEN` (`1200`), `ANTI_AMPLIFICATION_FACTOR` (`3`), `RETRY_INTEGRITY_TAG_LEN` (`16`), `STATELESS_RESET_TOKEN_LEN` (`16`), `MAX_CID_LEN` (`20`), `ALPN_H3` (`b"h3"`), `EARLY_DATA_HEADER`, `STATUS_TOO_EARLY` (`425`), `DEFAULT_GSO_MAX_SEGMENTS` (`64`).
- **Packet & Lifecycle**: `QuicPacketHeader`, `parse_quic_packet_header`, `encode_quic_packet_header`, `detect_stateless_reset`, `ConnectionCloseFrame` (`parse_connection_close`, `encode_connection_close`), `is_safe_zero_rtt_method`, `QuicLifecycle` (tracks `EncryptionLevel`, `ZeroRttPolicy`, `alpn_h3_negotiated`, `handshake_confirmed`, `remaining_amplification_budget`, `key_phase`/`key_updates`, `migrations_completed`, `check_method_allowed_at_level`).
- **QUIC GSO/GRO Batching & Coalesced Packets**: `QuicGsoSegment<'a>` (`quic.rs:821`), `QuicGsoPushOutcome` (`quic.rs:837`), `QuicGsoBatcher` (`quic.rs:848`, with `try_push` at `quic.rs:914` and ECN-aware `try_push_with_ecn` at `quic.rs:941`) for Linux `UDP_SEGMENT` outbound batching; `QuicGroIter<'a>` (`quic.rs:1066`) & `split_gro_datagrams` (`quic.rs:1099`) for `UDP_GRO` inbound splitting; `CoalescedQuicPacket<'a>` (`quic.rs:1104`), `CoalescedQuicPacketIter<'a>` (`quic.rs:1112`), and `iter_coalesced_quic_packets` (`quic.rs:1162`) for RFC 9000 §12.2 coalesced packets.
- **RFC 9368 QUIC Compatible Version Negotiation (`quic.rs:1169–1276`, Wave 122-B)**:
  - `is_grease_quic_version` (`quic.rs:1169`), `is_compatible_quic_version` (`quic.rs:1174`, QUIC v1 <-> v2 compatibility), `VersionInformation<'a>` (`quic.rs:1179`, `other_version_count`, `other_versions_iter`, `contains_other_version`).
  - `decode_version_information` (`quic.rs:1205`) & `encode_version_information` (`quic.rs:1218`) for the RFC 9368 `version_information` transport parameter (`0x11`).
  - `select_compatible_version` (`quic.rs:1237`), `validate_server_version_information` (`quic.rs:1250`), and `encode_version_negotiation_packet` (`quic.rs:1263`).

### 5. `src/masque.rs` (537 lines) — MASQUE (`CONNECT-UDP`, `CONNECT-IP`) & RFC 9209 `Proxy-Status`
- **HTTP Datagrams (`masque.rs:28–115`)**: `MASQUE_CONTEXT_ID_ZERO`, `decode_masque_datagram`, `encode_masque_datagram`, `decode_h3_masque_datagram`, `encode_h3_masque_datagram`, `masque_max_datagram_payload_size`.
- **RFC 9298 `CONNECT-UDP` (`masque.rs:325–340`)**: `PROTOCOL_CONNECT_UDP`, `ConnectUdpTarget`, `expand_connect_udp_template`, `parse_connect_udp_template`, `parse_connect_udp_request`, `connect_udp_request_headers`.
- **RFC 9484 `CONNECT-IP` & ICMP (`masque.rs:117–365`, `423`)**: Re-exports IP packet & ICMPv4/ICMPv6 validation/construction (`AssignedAddress`, `IpAddressRange`, `IpPacketInfo`, `ipv4_checksum`, `icmpv6_checksum`, `build_icmpv4_error`, `build_icmpv6_error`, `validate_ip_packet`, `decrement_ip_ttl`) from `marbhttp_header_secure::masque_ip` (`797`L), adding `RequestedAddress`, `IpCapsule`, `decode_ip_capsule`, `encode_address_assign/request`, `encode_route_advertisement`, `ConnectIpSession` (`masque.rs:423`).
- **RFC 9209 `Proxy-Status` Delegation (`masque.rs:380–410`)**: Re-exports `ProxyStatusEntry`, `ProxyErrorType`, `ProxyId`, and DoS bounds (`MAX_PROXY_STATUS_ENTRIES = 64`, `MAX_PROXY_STATUS_HEADER_LEN = 8192`, `MAX_PROXY_STATUS_PARAMS = 16`, `MAX_PROXY_STATUS_PARAM_LEN = 1024`) from `marbhttp_header_secure::proxy_status` (`772`L), providing `encode_proxy_status_entry` (`masque.rs:389`), `encode_proxy_status` (`masque.rs:394`), `parse_proxy_status` (`masque.rs:399`), `masque_error_response_headers` (`masque.rs:404`), and `encode_masque_error_response` (`masque.rs:409`).

### 6. `src/webtransport.rs` (121 lines) — WebTransport Draft-15 Negotiation
- Re-exports canonical WebTransport constants, subprotocol negotiation, Extended CONNECT header builders, `OriginPolicy`, `check_same_origin`, and `WebTransportRequest` from `marbhttp_header_secure::webtransport`, adding `H3OriginPolicy` (owned connection-level policy) and `parse_webtransport_request`.

### 7. `src/qlog.rs` (312 lines) — Observability & qlog JSON-seq
- `H3ConnectionStats` (`HotStats` + `ColdStats`), `H3QlogOwner`, `H3QlogEvent` (`event_name`, `write_json_seq`, `to_json_seq`), `H3QlogObserver` trait, `write_qlog_json_seq_header`, `H3QlogJsonSeqCollector`.

### 8. `src/transport.rs` (3,964 lines) & `src/quinn_async.rs` (3,095 lines) — QUIC Transport Adapters & Client Pool
- **`transport.rs`**:
  - `QuicTransport` trait & `TransportEvent<'a>`.
  - `H3TransportDriver`: Sans-IO bridge owning `H3Connection`, per-stream pending write queues, coalescing (`SMALL_COALESCE_LIMIT`), priority updates, `send_too_early_response` (`transport.rs:2457`), WebTransport buffered stream draining (`drain_buffered_webtransport_streams`, `close_webtransport_session`), and `process_event` / `flush_pending` / `on_stream_writable`.
  - **GSO/GRO & ECN Datagram Batching**: Wires `QuicGsoBatcher` and `QuicGroIter` directly into `H3TransportDriver` (`queue_gso_packet_with_ecn` at `transport.rs:3223`, `flush_gso_batch` at `transport.rs:3277`, `process_gro_datagrams` at `transport.rs:3298`), `handle_gro_datagrams` (`transport.rs:3467`), and `QuinnProtoTransport` (`poll_transmit_gso` at `transport.rs:3726`) + `TokioQuicheTransport`.
  - Feature-gated concrete transports: `QuinnProtoTransport` (`#[cfg(feature = "quinn-proto")]`, with `quinn-proto-ring` ALPN extraction) and `TokioQuicheTransport` (`#[cfg(feature = "tokio-quiche")]`).
- **`quinn_async.rs`** (`#[cfg(feature = "quinn")]`):
  - **`QuinnH3Connection` (`quinn_async.rs:1167`)**: Cancellation-safe async HTTP/3 over Quinn (`new_server`, `new_client`, `with_seed`, `open_control_streams`, `accept_uni`, `drive_control_stream`, `drive_qpack_encoder_stream`, `drive_qpack_decoder_stream`, `drive_uni_streams`, `open_request_stream`, `accept_request_stream`, `send_datagram`, `recv_datagram`, `send_goaway`, `begin_graceful_shutdown`, `finish_graceful_shutdown`, `send_priority_update`, `send_origin`).
  - **Quinn 0-RTT & RFC 8470 Early-Data**: `from_0rtt` (`quinn_async.rs:1191`), `accept_0rtt` (`quinn_async.rs:1196`), `connect_0rtt` (`quinn_async.rs:1198`), `from_0rtt_with_settings` (`quinn_async.rs:1252`), `connect_0rtt_with_cache` (`quinn_async.rs:1266`), `confirm_0rtt` (`quinn_async.rs:1285`), `is_in_early_data` (`quinn_async.rs:1320`), plus per-stream `send_too_early` (`quinn_async.rs:2072`, `2389`) and `reject_if_too_early` (`quinn_async.rs:2091`) for fail-closed `425 Too Early` enforcement.
  - **Streams, MASQUE Tunnel & WebTransport Session**: `QuinnH3Headers` (`quinn_async.rs:172`), `QuinnH3RequestHeaders` (`quinn_async.rs:204`), `QuinnH3ResponseHeaders` (`quinn_async.rs:245`), `QuinnH3BidiStream` (`quinn_async.rs:2028`), `QuinnH3SendStream` (`quinn_async.rs:2231`, vectored FIN-safe writes), `QuinnH3RecvStream` (`quinn_async.rs:2474`), `QuinnH3MasqueTunnel` (`quinn_async.rs:2808`), and `QuinnH3WebTransportSession` (`quinn_async.rs:2884`).
  - **`QuinnH3ClientPool` (`quinn_async.rs:2985`, Wave 122-B)**: Multiplexed async HTTP/3 client connection pool backed by `marbhttp-header-secure::pool` with per-origin connection reuse, RFC 9412 `ORIGIN` coalescing, and concurrent request stream acquisition (verified by `tests/cases/wave122b.rs`).

---

## Bloat & Duplication Audit
- **Wave 122-B & PR `#975`/`#978` compaction**: Reduced total `marbhttp-h3/src/*.rs` LOC to **`20,522`** across `11` modules (strictly below the `20,590` LOC target):
  - `qpack.rs` (`2,710`L) + `qpack_enc.rs` (`2,394`L) = **`5,104` LOC** (`< 6,000` target) by sharing `Lru4SectionArena`, `ValWireTable`, `EncSecSlot`, `TemplateSet`, and `HeaderMap` iteration in `marbhttp-header-secure/src/proto_shared.rs`.
  - `conn_state.rs` compacted to **`1,204` LOC** by delegating `SlabPriorityScheduler<u64>`, `BlockedQueue`, `CursorBuf`, `SeededDirectDir`, and `WtFlowControlState` to `marbhttp-header-secure/{proto_shared, webtransport}`.
  - `masque.rs` compacted to **`537` LOC** (down from `1,503`L) by extracting IP/ICMP helpers to `marbhttp-header-secure/src/masque_ip.rs` and RFC 9209 `Proxy-Status` to `marbhttp-header-secure/src/proxy_status.rs`.
- **Consolidated tests & docs.rs**: `tests/integration.rs` consolidates all `10` `tests/cases/*.rs` modules (including `wave122b.rs`) + `9` `tests/common/*.rs` helpers. `[package.metadata.docs.rs]` enables `features = ["std", "quinn-proto", "quinn-proto-ring", "quinn"]`.
- **Zero default external deps**: Default `std` and `no_std + alloc` builds depend solely on `marbhttp-header-secure`; `quinn`, `quinn-proto`, and `tokio-quiche` remain strictly opt-in.
