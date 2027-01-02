# `marbhttp-h3` — Technical Reference

`marbhttp-h3` is a pure-safe (`#![forbid(unsafe_code)]`), `no_std + alloc` HTTP/3 (RFC 9114), QPACK (RFC 9204), QUIC Compatible Version Negotiation (RFC 9368), MASQUE (`CONNECT-UDP` RFC 9298 / `CONNECT-IP` RFC 9484 + ICMP / RFC 9209 `Proxy-Status`), WebTransport, qlog, and QUIC lifecycle state-machine crate with zero default external dependencies and opt-in adapters for `quinn-proto`, `quinn` (async Tokio + `QuinnH3ClientPool` + `ZeroRttSettingsCache`), and `tokio-quiche`.

- **Crate root**: `marbhttp-h3/src/lib.rs` (audited at `HEAD` `4a204342`, post-PR `#1113`; includes Wave 126-C P1/P2, async driver & perf fixes)
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: `marbhttp-header-secure` (`default-features = false, features = ["alloc", "proto-h2-h3"]`); optional `quinn-proto`, `quinn` + `tokio` + `bytes` (+ `marbhttp-header-secure/pool`), `tokio-quiche`.
- **Features**: `default = ["std"]`, `alloc = []`, `std = ["alloc", "marbhttp-header-secure/std"]`, `quinn-proto`, `quinn-proto-ring`, `quinn`, `tokio-quiche`.

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`11` source modules, `19,531` LOC at `HEAD` `4a204342` — `0` Omitted)

```text
marbhttp-h3/
├── marbhttp-h3/Cargo.toml (59L)      # [package.metadata.docs.rs] features = ["std", "quinn-proto", "quinn-proto-ring", "quinn"]
├── marbhttp-h3/LICENSE-APACHE (201L) / marbhttp-h3/LICENSE-MIT (19L)
├── marbhttp-h3/README.md (161L)
├── marbhttp-h3/examples/h3_roundtrip.rs (87L)
├── src/
│   ├── marbhttp-h3/src/lib.rs          (1,397 lines) # H3ErrorCode, QuicTransportErrorCode, varint, frame (H3Frame/Capsule/IoSlice), huffman, validate, early_data, crate-root re-exports
│   ├── marbhttp-h3/src/qpack.rs        (2,566 lines) # RFC 9204 99-entry static table, QpackDynamicTable, QpackScratch, QpackDecoder (qpack+qpack_enc = 4,899 LOC)
│   ├── marbhttp-h3/src/qpack_enc.rs    (2,333 lines) # QpackEncoder, single-pass StageBuf sinks, blocked-stream & section-ack tracking (caches in header-secure::proto_shared)
│   ├── marbhttp-h3/src/conn_state.rs   (1,046 lines) # Per-stream/push/WebTransport state, WtFlowControlState, H3PriorityScheduler -> proto_shared::SlabPriorityScheduler<u64>
│   ├── marbhttp-h3/src/conn.rs         (2,948 lines) # H3Connection sans-IO state machine (control, QPACK, request, push, WT, datagrams, 0-RTT)
│   ├── marbhttp-h3/src/quic.rs         (1,142 lines) # QUIC v1/v2 headers, RFC 9368 Compatible Version Negotiation, CONNECTION_CLOSE, 0-RTT, QuicLifecycle, GSO/GRO
│   ├── marbhttp-h3/src/masque.rs         (865 lines) # RFC 9298 CONNECT-UDP, RFC 9484 CONNECT-IP (O(log N) ConnectIpSession), IP/ICMP & RFC 9209 Proxy-Status delegation, StageBuf
│   ├── marbhttp-h3/src/webtransport.rs   (127 lines) # Thin wrapper delegating to marbhttp-header-secure::webtransport + H3OriginPolicy
│   ├── marbhttp-h3/src/qlog.rs           (266 lines) # H3ConnectionStats, H3QlogEvent, H3QlogObserver, RFC 7464 JSON-seq collector
│   ├── marbhttp-h3/src/transport.rs    (3,536 lines) # QuicTransport trait, H3TransportDriver (GSO/GRO/ECN wired), QuinnProtoTransport & TokioQuicheTransport
│   └── marbhttp-h3/src/quinn_async.rs  (3,305 lines) # #[cfg(feature = "quinn")] ZeroRttSettingsCache, QuinnH3Connection (0-RTT), Bidi/Send/Recv, Masque/WT, QuinnH3ClientPool (MuxClientPoolCore)
└── tests/ (22 files — complete index)
    ├── marbhttp-h3/tests/integration.rs (45L)
    ├── cases/ (12 case modules):
    │   marbhttp-h3/tests/cases/conformance_and_parity.rs (485L), marbhttp-h3/tests/cases/conn.rs,
    │   marbhttp-h3/tests/cases/ext_uni_qlog_stats.rs (460L), marbhttp-h3/tests/cases/masque.rs (1,008L),
    │   marbhttp-h3/tests/cases/p1_p2_insights.rs (927L), marbhttp-h3/tests/cases/perf_and_compaction.rs (142L),
    │   marbhttp-h3/tests/cases/push_wt_capsules.rs, marbhttp-h3/tests/cases/qpack.rs,
    │   marbhttp-h3/tests/cases/quinn_async.rs (2,899L), marbhttp-h3/tests/cases/transport.rs (3,246L),
    │   marbhttp-h3/tests/cases/wave122b.rs, marbhttp-h3/tests/cases/wave124_h3.rs (348L)
    └── common/ (9 files):
        marbhttp-h3/tests/common/mod.rs (28L), marbhttp-h3/tests/common/core.rs (139L),
        marbhttp-h3/tests/common/mock_transport.rs (270L), marbhttp-h3/tests/common/qpack_pair.rs (53L),
        marbhttp-h3/tests/common/quiche_loopback.rs (220L), marbhttp-h3/tests/common/quinn_loopback.rs (251L),
        marbhttp-h3/tests/common/quinn_proto_loopback.rs (391L), marbhttp-h3/tests/common/test_cert.rs (19L),
        marbhttp-h3/tests/common/wt.rs (67L)
```

### Layered Architecture

```text
  Application / Async Tokio (quinn_async.rs: QuinnH3Connection, ZeroRttSettingsCache, QuinnH3ClientPool -> MuxClientPoolCore)
                             OR  Sans-IO Driver (transport.rs: H3TransportDriver)
                                       │
                                       ▼
                      H3Connection (conn.rs + conn_state.rs)
            ┌──────────────────────────┼──────────────────────────┐
            ▼                          ▼                          ▼
    QPACK (qpack.rs,           Framing & Varint           Extensions & Lifecycle
      qpack_enc.rs + StageBuf)   (lib.rs)              (quic.rs, masque.rs, webtransport.rs, qlog.rs)
            └──────────────────────────┴──────────────────────────┘
                                       │
                                       ▼
   marbhttp-header-secure (binary_http::{validate_*, StageBuf, IntMap}, huffman, codec::{varint, prefixed_int, capsule},
                           proto_shared, webtransport, masque_ip, proxy_status, early_data, pool::{MuxClientPoolCore, MuxLiveness},
                           HeaderMap, ByteSink)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (`marbhttp-h3/src/lib.rs:1-1389`) — Errors, QUIC Varints, Vectored HTTP/3 Framing, Validation & Crate-Root Exports
- **`pub mod error` (`lib.rs:116-245`)**:
  - `H3ErrorCode` (`L121`, RFC 9114 §8.1 `H3_NO_ERROR`..`H3_VERSION_FALLBACK` + QPACK `0x200..0x202`), `is_retryable_request_error` (`L147`), `requires_version_fallback` (`L152`).
  - `QuicTransportErrorCode` (`L158`), `H3ErrorScope` (`L201`), `H3Error` (`L212`).
  - WebTransport error mapping: `WT_ERROR_FIRST` (`L182`), `WT_ERROR_LAST` (`L184`), `wt_error_to_h3` (`L187`), `h3_error_to_wt` (`L193`).
- **`pub mod varint`**: `decode_varint`, `decode_varint_minimal`, `encode_varint`, `encode_varint_into`, `encode_varint_vec` delegating to `marbhttp_header_secure::codec::varint` (RFC 9000 §16 62-bit varints).
- **`pub mod frame`**:
  - `H3FrameType` (`DATA`, `HEADERS`, `CANCEL_PUSH`, `SETTINGS`, `PUSH_PROMISE`, `GOAWAY`, `MAX_PUSH_ID`, `PRIORITY_UPDATE`, `ORIGIN`, etc.), `H3SettingId`, `UniStreamType` (`Control = 0x00`, `Push = 0x01`, `QpackEncoder = 0x02`, `QpackDecoder = 0x03`, plus WebTransport uni/bidi constants), `H3FrameHeader`, `H3Setting`, `H3Priority`, `H3Frame<'a>`, `H3SettingsIter<'a>`, `H3OriginIter<'a>`, `is_reserved_h2`.
  - **Vectored `IoSlice` Framing**: `as_io_slices` (`lib.rs:914`) and `write_h3_data_vectored` (`lib.rs:964`) emit varint frame headers + borrowed payload slices directly via `std::io::IoSlice` without staging-buffer copies.
  - RFC 9297 & WebTransport `Capsule<'a>` (`lib.rs:497`) + `CAPSULE_TYPE_*` constants (`MAX_WEBTRANSPORT_CLOSE_MSG_LEN = 1024` at `lib.rs:491`).
- **`pub mod huffman` (`lib.rs:1279-1296`) & `pub mod validate` (`lib.rs:1308-1355`)**: Thin Huffman wrapper and HTTP/3 request/response/trailer semantic validators (`validate_h3_request` `L1337`, `validate_h3_response_with_priority` `L1347`, `validate_h3_trailers_allowlist` `L1351`).
- **Shared Primitives & Crate-Root Exports (`lib.rs:70`, `lib.rs:1356-1389`)**:
  - Imports `swar_match_u16x4`, `swar_set_u16x4`, and `eq_diff_eqlen` from `marbhttp_header_secure::proto_shared` (`lib.rs:70`).
  - Re-exports `conn`, `conn_state::{H3PriorityScheduler, WtFlowControlState}`, `error`, `frame::*`, `huffman`, `marbhttp_header_secure::early_data` (`lib.rs:1361-1364`), `masque::*`, `qlog::*`, `qpack::*`, `quic::*`, `transport::{H3TransportDriver, QuicTransport, TransportEvent}` (+ feature-gated `QuinnProtoTransport` / `TokioQuicheTransport`), `validate`, `varint::*`, `webtransport::*`, and under `#[cfg(feature = "quinn")]` (`lib.rs:1370-1375`) exports `QuinnH3Connection`, `QuinnH3BidiStream`, `QuinnH3SendStream`, `QuinnH3RecvStream`, `QuinnH3MasqueTunnel`, `QuinnH3WebTransportSession`, `ZeroRttSettingsCache`, and `QuinnH3ClientPool` (via `quinn_async`), plus `H3Framing`, `H3Capsule<'a>`, and `H3CapsuleReader` aliases (`lib.rs:1384-1389`).

### 2. `src/qpack.rs` (`marbhttp-h3/src/qpack.rs:1-2555`) & `src/qpack_enc.rs` (`marbhttp-h3/src/qpack_enc.rs:1-2350`) — RFC 9204 QPACK (`4,905` LOC)
- **`qpack.rs` (Decoder & Tables)**:
  - Compact 99-entry RFC 9204 static table, `QpackScratch` (`qpack.rs:459`), `QpackDynamicTable` (`qpack.rs:752`, `QPACK_ENTRY_OVERHEAD = 32`, absolute/relative/post-base indexing, reference-count tracking preventing eviction of unacknowledged entries), and `QpackDecoder` (`qpack.rs:1341`, using shared `Lru4SectionArena` 4-way 64-set associative caches from `marbhttp_header_secure::proto_shared`, managing `SETTINGS_QPACK_BLOCKED_STREAMS` and decoder stream instructions).
- **`qpack_enc.rs` (Encoder & Single-Pass `StageBuf` Sinks)**:
  - `QpackEncoder` (`qpack_enc.rs:729`) delegates `ValWireTable`, `EncSecSlot`, `SecKv`, `TemplateSet`, and `HeaderMap` stack iteration (`with_header_map_stack`, `HeaderMap::_is_h2_h3_connection_clean` at `marbhttp-header-secure/src/header_map.rs:1021`) directly to `marbhttp_header_secure::proto_shared`.
  - Uses single-pass `StageBuf` staging sinks (`qpack_enc.rs:133-134, 154-155, 608, 614, 1926, 2260, 2311`) from `marbhttp_header_secure::binary_http::StageBuf` to reserve prefix space and serialize field sections and encoder-stream instructions without redundant passes or intermediate copies.

### 3. `src/conn_state.rs` (`marbhttp-h3/src/conn_state.rs:1-1028`) & `src/conn.rs` (`marbhttp-h3/src/conn.rs:1-2934`) — `H3Connection` State Machine
- **Critical Unidirectional Streams, `H3PriorityScheduler` & `WtFlowControlState`**:
  - Enforces single peer Control (`0x00`), QPACK Encoder (`0x02`), and QPACK Decoder (`0x03`) streams, initial `SETTINGS` first (`H3_MISSING_SETTINGS`), and stream-ID ownership (`id & 0x3`).
  - **`H3PriorityScheduler` (`conn_state.rs:986`)**: Delegates RFC 9218 scheduling directly to `marbhttp_header_secure::proto_shared::SlabPriorityScheduler<u64>` (`marbhttp-header-secure/src/proto_shared.rs:102`).
  - **`WtFlowControlState` (`conn_state.rs:16, 118`)**: Re-exports and stores `marbhttp_header_secure::webtransport::WtFlowControlState` (`marbhttp-header-secure/src/webtransport.rs:293`) per active WebTransport session (`conn.rs:593, 710, 837, 1342`).
- **`H3Connection` (`conn.rs:426`)**: `H3Role` (`conn.rs:39`), `H3Event<'a>` (`conn.rs:174`), `H3Config`, `GoAwayStreamDisposition`, control frames (`SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`, `CANCEL_PUSH`, `PRIORITY_UPDATE`, `ORIGIN`), request/response/trailer streams, RFC 9297 HTTP/3 Datagrams, RFC 8470 early-data evaluation, WebTransport draft-15 session/stream lifecycle, and DoS caps.

### 4. `src/quic.rs` (`marbhttp-h3/src/quic.rs:1-1142`) — QUIC Wire Primitives, RFC 9368 Version Negotiation, Lifecycle & GSO/GRO Batching
- **Constants & Lifecycle**: `QUIC_VERSION_1` (`quic.rs:17`), `QUIC_VERSION_2` (`quic.rs:19`), `MIN_INITIAL_DATAGRAM_LEN` (`1200`), `ANTI_AMPLIFICATION_FACTOR` (`3`), `QuicPacketHeader`, `ConnectionCloseFrame`, `QuicLifecycle`.
- **QUIC GSO/GRO Batching & Coalesced Packets**: `QuicGsoSegment<'a>` (`quic.rs:711`), `QuicGsoPushOutcome` (`quic.rs:728`), `QuicGsoBatcher` (`quic.rs:738`, with `try_push` at `quic.rs:816` and ECN-aware `try_push_with_ecn` at `quic.rs:842`); `QuicGroIter<'a>` (`quic.rs:944`) & `split_gro_datagrams` (`quic.rs:975`); `CoalescedQuicPacket<'a>` (`quic.rs:980`), `CoalescedQuicPacketIter<'a>` (`quic.rs:988`), and `iter_coalesced_quic_packets` (`quic.rs:1033`).
- **RFC 9368 QUIC Compatible Version Negotiation (`quic.rs:1046-1142`)**:
  - `is_grease_quic_version` (`quic.rs:1046`), `is_compatible_quic_version` (`quic.rs:1051`), `VersionInformation<'a>` (`quic.rs:1060`), `decode_version_information` (`quic.rs:1078`), `encode_version_information` (`quic.rs:1086`), `select_compatible_version` (`quic.rs:1100`), `validate_server_version_information` (`quic.rs:1111`), and `encode_version_negotiation_packet` (`quic.rs:1128`).

### 5. `src/masque.rs` (`marbhttp-h3/src/masque.rs:1-698`) — MASQUE (`CONNECT-UDP`, `CONNECT-IP`), O(log N) `ConnectIpSession` & RFC 9209 `Proxy-Status`
- **HTTP Datagrams & Constants (`masque.rs:30-38`)**: `MASQUE_CONTEXT_ID_ZERO` (`L30`), `CAPSULE_TYPE_ADDRESS_ASSIGN`/`REQUEST`/`ROUTE_ADVERTISEMENT` (`L32-36`), `MAX_MASQUE_IP_ENTRIES = 8192` (`L38`), `decode_masque_datagram`/`encode_masque_datagram`, `decode_h3_masque_datagram`/`encode_h3_masque_datagram`.
- **RFC 9298 `CONNECT-UDP` & RFC 9484 `CONNECT-IP` Delegation (`masque.rs:125, 318-330`)**: Re-exports IP/ICMP types and helpers from `marbhttp_header_secure::masque_ip` (`720` LOC), adding `IpCapsule<'a>` (`masque.rs:143`) and single-pass `StageBuf` wire encoding (`encode_masque_wire` at `masque.rs:694-695`).
- **O(log N) `ConnectIpSession` (`masque.rs:441-612`)**: Uses sorted merged interval indices `AssignedIpIndex` (`masque.rs:460`) and `ProtoRangeSet<T>` (`masque.rs:490`) / `RouteIpIndex` backed by `partition_point` (`masque.rs:441-444`) inside `ConnectIpSession` (`masque.rs:553`, `assign_address` at `L602`, `apply_capsule` at `L611`) so per-packet IP/route membership checks scale in O(log N) instead of linear scans.
- **RFC 9209 `Proxy-Status` Delegation (`masque.rs:23, 332-342, 376-387`)**: Re-exports `ProxyStatusEntry`, `ProxyErrorType`, `ProxyId`, SWAR scanner helpers (`swar_bad_qstr`, `parse_proxy_status_fast` at `masque.rs:23`), and DoS bounds from `marbhttp_header_secure::proxy_status` (`612` LOC), exposing `encode_proxy_status_entry` (`L332`), `encode_proxy_status` (`L335`), `parse_proxy_status` (`L338`), `encode_masque_error_response` (`L341`), and `masque_error_response_headers` (`L386`).

### 6. `src/webtransport.rs` (`marbhttp-h3/src/webtransport.rs:1-127`) & `src/qlog.rs` (`marbhttp-h3/src/qlog.rs:1-266`)
- **`webtransport.rs`**: Re-exports canonical WebTransport constants, subprotocol negotiation, Extended CONNECT header builders, `OriginPolicy`, `check_same_origin`, and `WebTransportRequest` from `marbhttp_header_secure::webtransport`, adding `H3OriginPolicy` (`webtransport.rs:72`) and `parse_webtransport_request`.
- **`qlog.rs`**: `H3ConnectionStats` (`qlog.rs:30`), `H3QlogEvent` (`qlog.rs:78`), `H3QlogObserver` (`qlog.rs:106`), and RFC 7464 JSON-seq collector.

### 7. `src/transport.rs` (`marbhttp-h3/src/transport.rs:1-3475`) & `src/quinn_async.rs` (`marbhttp-h3/src/quinn_async.rs:1-3025`) — QUIC Transport Adapters, `ZeroRttSettingsCache` & Client Pool
- **`transport.rs`**:
  - `QuicTransport` (`L256`), `H3TransportDriver` (`L569`), `send_too_early_response` (`L2112`), GSO/GRO/ECN wiring (`queue_gso_packet_with_ecn` `L2877`, `flush_gso_batch` `L2917`, `process_gro_datagrams` `L2926`, `handle_gro_datagrams` `L2981`), `TokioQuicheTransport` (`L3099`), and `QuinnProtoTransport` (`L3269`, `poll_transmit_gso` `L3304`).
- **`quinn_async.rs` (`#[cfg(feature = "quinn")]`)**:
  - **`ZeroRttSettingsCache` (`quinn_async.rs:707`)**: Origin-keyed TTL-bounded cache (with persistence callback support at `L721`) storing remembered `PeerSettings` for 0-RTT resumption, integrated into `QuinnH3Connection` (`L828`) and `QuinnH3ClientPool` (`L2906`).
  - **`QuinnH3Connection` (`quinn_async.rs:1130`)**: Cancellation-safe async HTTP/3 over Quinn with 0-RTT lifecycle (`from_0rtt` `L1154`, `from_0rtt_with_settings` `L1162`, `accept_0rtt` `L1176`, `connect_0rtt` `L1178`, `connect_0rtt_with_cache` `L1181`, `confirm_0rtt` `L1264`, `is_in_early_data` `L1276`) and per-stream `425 Too Early` enforcement (`send_too_early` `L2012, L2269`, `reject_if_too_early` `L2032`).
  - **Streams, MASQUE Tunnel & WebTransport Session**: `QuinnH3Headers` (`L195`), `QuinnH3RequestHeaders` (`L216`), `QuinnH3ResponseHeaders` (`L252`), `QuinnH3BidiStream` (`L1964`), `QuinnH3SendStream` (`L2138`, using single-pass `StageBuf` at `L2187`), `QuinnH3RecvStream` (`L2551`), `QuinnH3MasqueTunnel` (`L2726`, owning `Option<ConnectIpSession>` at `L2731`), and `QuinnH3WebTransportSession` (`L2783`).
  - **`QuinnH3ClientPool` (`quinn_async.rs:2924`)**: Multiplexed async HTTP/3 client pool (`QuinnH3PoolError<E>` at `L2882`) delegating connection reuse, `MuxLiveness` draining/eviction, RFC 7838 `Alt-Svc` discovery, and bounded RFC 9412 `ORIGIN` coalescing to `marbhttp_header_secure::pool::MuxClientPoolCore<QuinnH3Connection>` (`quinn_async.rs:32, 2905`) alongside `ZeroRttSettingsCache` (`L2906`).

---

## Bloat & Duplication Audit
- **Compaction (`HEAD` `640119ef`)**: Total `marbhttp-h3/src/*.rs` LOC reduced to **`18,989`** across `11` modules (down from `20,522`):
  - `qpack.rs` (`2,555`L) + `qpack_enc.rs` (`2,350`L) = **`4,905` LOC** via shared `Lru4SectionArena`, `ValWireTable`, `EncSecSlot`, `TemplateSet`, `HeaderMap` stack iteration, and single-pass `StageBuf` sinks.
  - `conn_state.rs` compacted to **`1,028` LOC** (`SlabPriorityScheduler<u64>` & `WtFlowControlState` delegated to `marbhttp-header-secure`).
  - `QuinnH3ClientPool` delegates its core state machine to `marbhttp_header_secure::pool::MuxClientPoolCore` (shared 1:1 with `marbhttp-h2::TokioH2ClientPool`), and `ConnectIpSession` achieves O(log N) IP/route checks via sorted merged intervals.
- **Consolidated tests & docs.rs**: `tests/integration.rs` consolidates all `12` `tests/cases/*.rs` modules (including `p1_p2_insights.rs`, `wave122b.rs`, `wave124_h3.rs`) + `9` `tests/common/*.rs` helpers. `[package.metadata.docs.rs]` enables `features = ["std", "quinn-proto", "quinn-proto-ring", "quinn"]`.
- **Zero default external deps**: Default `std` and `no_std + alloc` builds depend solely on `marbhttp-header-secure`; `quinn`, `quinn-proto`, and `tokio-quiche` remain strictly opt-in.
