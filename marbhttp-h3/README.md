# `marbhttp-h3`

Zero-external-runtime-dependency, `#![no_std]` (+ `alloc`), `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` HTTP/3 (RFC 9114) framing, QPACK (RFC 9204), Extended CONNECT (RFC 9220), and QUIC packet-header & encryption-level state-machine crate with optional `tokio-quiche`, pure-Rust `quinn-proto`, and async `quinn` transport adapters (not a full standalone QUIC transport/TLS stack), integrated with `marbhttp-header-secure`.

## Architecture

- **`varint`**: RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) decoder (standard + minimal-length) and encoder.
- **`quic`**: Full QUIC Long Header (`Initial`, `0-RTT`, `Handshake`, `Retry`, `VersionNegotiation`) and Short Header (`1-RTT`) codecs, RFC 9368 Compatible Version Negotiation (`QuicVersionInfo`, `negotiate_compatible_version`, `parse_version_info`, `encode_version_info`), `StatelessReset` detector, `CONNECTION_CLOSE` (`0x1c`/`0x1d`) codec, RFC 8470 `Early-Data: 1` / `425 Too Early` helpers (`EARLY_DATA_HEADER`, `STATUS_TOO_EARLY`, `has_early_data_header`), Linux UDP GSO/GRO datagram batching (`QuicGsoBatcher`, `QuicGroIter`, `split_gro_datagrams`), coalesced QUIC packet iteration (`iter_coalesced_quic_packets`), and `QuicLifecycle` state machine (1200B client Initial check, verified-token 3x anti-amplification budget, `h3` ALPN negotiation, `0-RTT` replay guard, key-phase tracking, and connection migration hooks).
- **`frame`**: RFC 9114 HTTP/3 frame header & typed frame codec (`parse_h3_frame`, `encode_h3_frame`, plus `IoSlice` vectored framing), `SETTINGS` iterator (`H3SettingsIter`, `encode_h3_settings`), RFC 9412 `ORIGIN` (`H3OriginIter`, `encode_h3_origin`), RFC 9218 `PRIORITY_UPDATE` (`H3Priority`, `H3Frame::PriorityUpdateRequest`, `H3Frame::PriorityUpdatePush`), RFC 9297 HTTP/3 Datagrams (`decode_h3_datagram`, `encode_h3_datagram`) & Capsules (`Capsule`/`H3Capsule`, `CapsuleReader`/`H3CapsuleReader`, `decode_capsule`, `encode_capsule`), unidirectional stream types (`UniStreamType`), and strict rejection of reserved HTTP/2 frame/setting IDs. All wire encoders accept `ByteSink` (re-exported alongside `SliceSink`, `SinkOverflow`, `ExtensiblePriority`, `Header`, `HeaderMap`, `RequestHead`, `ResponseHead`, `is_forbidden_trailer_name`, `Span`, `SecureConfig`, `SecureError`, and `H3Framing`).
- **`masque`**: RFC 9298 (CONNECT-UDP) and RFC 9484 (CONNECT-IP) MASQUE datagram codecs (`decode_masque_datagram`, `encode_masque_datagram`, `decode_h3_masque_datagram`, `encode_h3_masque_datagram`, `masque_max_datagram_payload_size`), zero-copy IP-proxying capsule codecs (`IpCapsule`, `AssignedAddress`, `RequestedAddress`, `IpAddressRange`, `decode_ip_capsule`, `decode_ip_capsule_raw`, `encode_address_assign`, `encode_address_request`, `encode_route_advertisement`), RFC 9484 IPv4/IPv6 packet validation, TTL/Hop-Limit decrement, and ICMPv4/ICMPv6 error builders & anti-spoofing validation (`validate_ip_packet`, `decrement_ip_ttl`, `Icmpv4Error`, `Icmpv6Error`, `build_icmpv4_error`, `build_icmpv4_time_exceeded`, `build_icmpv4_fragmentation_needed`, `build_icmpv4_dest_unreachable`, `build_icmpv6_error`, `build_icmpv6_time_exceeded`, `build_icmpv6_packet_too_big`, `build_icmpv6_dest_unreachable`, `parse_icmp_error_packet`, `validate_tunneled_icmp_error`), and RFC 6570 URI-template expansion & parsing (`ConnectUdpTarget`, `expand_connect_udp_template`, `parse_connect_udp_template`, `parse_connect_udp_request`, `connect_udp_request_headers`, `connect_ip_request_headers`, `masque_response_headers`).
- **`qlog`**: Compact 64-bit connection statistics snapshots (`H3ConnectionStats` via `H3Connection::stats` / `H3TransportDriver::stats`) and opt-in structured IETF `http3-16` qlog observer hooks (`H3QlogEvent`, `H3QlogObserver`, `H3QlogOwner` via `set_qlog_observer`, zero hot-path overhead when detached).
- **`qpack` & `huffman`**: Complete 99-entry RFC 9204 Appendix A static table, contiguous flat-arena dynamic table with 4-way associative lookup caches and capacity/blocked-stream bounds, encoder/decoder stream instruction codecs, 13-bit 2-symbol Huffman codec, zero-per-header-alloc `QpackScratch`, `ByteSink` parity across both field-section and QPACK encoder-stream outputs (`QpackEncoder::encode_field_section*_into_sinks`, `encode_header_map`, `encode_header_map_into_sinks`, and `H3Connection::send_headers_into_sinks` / `send_trailers_into_sinks` / `send_trailers_map` / `send_trailers_map_into_sinks` with transactional rollback on `SinkOverflow`), and `no_std` HashDoS seeding (`QpackDynamicTable::with_seed`, `QpackDecoder::with_seed`, `QpackEncoder::with_seed`).
- **`validate` & `conn`**: End-to-end integration with `marbhttp-header-secure` (`SecureConfig`, CWE-444/CWE-113 smuggling protection, `validate_h3_request`, `validate_h3_response`, `validate_h3_trailers`, `validate_h3_trailers_allowlist`) and HTTP/1.1 wire bridge (`write_http1` / `to_verified_http1`), supporting:
  - **Server & client roles + `no_std` HashDoS seeding** (`H3Role::Server` via `H3Connection::new` / `new_established` / `with_seed` / `with_seed_established`, and `H3Role::Client` via `H3Connection::new_client` / `new_client_established` / `new_client_with_seed` / `new_client_with_seed_established`, with `H3Config::strict()` and `peer_settings_received()`).
  - **`1xx` informational responses** (`H3Event::InformationalResponse` followed by final `H3Event::Response` on client streams).
  - **Extended CONNECT (RFC 9220) & WebTransport (legacy & draft-15)**: opt-in via `H3Config::new().with_enable_connect_protocol(true)` / `with_enable_webtransport(true)` / `with_wt_enabled(true)` / `with_wt_max_sessions(n)` / `with_wt_initial_max_data(n)` / `with_wt_initial_max_streams_uni(n)` / `with_wt_initial_max_streams_bidi(n)`, advertising `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`) and WebTransport draft-15 settings (`SETTINGS_WT_ENABLED`, `SETTINGS_WT_MAX_SESSIONS`, `SETTINGS_WT_INITIAL_MAX_DATA`, `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI`, `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` inspected via `peer_wt_*` / `remote_wt_*`), O(1) session flow control (`WtFlowControlState`), unidirectional/bidirectional WebTransport stream headers (`UniStreamType::WebTransport`, `encode_webtransport_uni_header` / `decode_webtransport_uni_header`, `encode_webtransport_bidi_header` / `decode_webtransport_bidi_header`), and session datagrams/capsules (`Capsule`, `CapsuleReader`, `decode_capsule`, `encode_capsule`).
  - **Server Push (RFC 9114 §4.6)**: `PUSH_PROMISE` / `MAX_PUSH_ID` / `CANCEL_PUSH` frame handling (`H3Event::{PushPromise, MaxPushId, CancelPush}`), push stream validation (`UniStreamType::Push`), outbound driver helpers (`send_push_promise`, `send_max_push_id`, `send_cancel_push`, `open_push_stream`, `send_push_data`), and bounded push ID tracking (`BoundedIdSet` + sequential watermark compaction).
  - **Extensible Priorities (RFC 9218), Datagrams (RFC 9297), `ORIGIN` (RFC 9412), two-phase `GOAWAY` (RFC 9114 §5.2), & Opt-in Extension Frames / Unidirectional Streams**: `encode_priority_update` / `stream_priority` plus the public sans-IO O(1) `H3PriorityScheduler`, `feed_datagram`, `send_origin` / `encode_origin` (`H3Event::Origin`), `encode_graceful_goaway_initial` / `encode_graceful_goaway_final`, opt-in custom HTTP/3 extension frames (`register_extension_frame_type`, `unregister_extension_frame_type`, `encode_extension_frame`, `H3Event::ExtensionFrame`), and opt-in custom HTTP/3 unidirectional streams (`register_extension_uni_stream_type`, `unregister_extension_uni_stream_type`, `encode_extension_uni_stream_header`, `feed_extension_uni_stream`, `H3Event::ExtensionUniStreamOpen`, `H3Event::ExtensionUniStreamData`).
  - Strict post-trailer and `content-length` / `max_body` enforcement, QPACK blocked-stream queueing (`poll_unblocked`), and leak-free concurrent stream tracking.
- **`transport`**: Zero-dependency `QuicTransport` trait and `H3TransportDriver` (`H3TransportDriver::new` / `with_seed`) adapter with bounded unidirectional stream tracking, fragmented frame/instruction reassembly, automatic QPACK decoder-stream flushing, GSO/GRO datagram batching wired on `QuinnProtoTransport` (`queue_gso_packet`, `flush_gso_batch`, `process_gro_datagrams`) and `TokioQuicheTransport` (`poll_transmit_gso`, `handle_gro_datagrams`), and high-level `send_request` / `send_response` / `send_headers` / `send_data` / `send_data_partial` / `send_trailers` / `send_goaway` / `send_graceful_goaway_initial` / `send_graceful_goaway_final` / `send_priority_update` / `send_origin` / `send_max_push_id` / `send_cancel_push` / `send_control_extension_frame` / `send_extension_frame` / `open_extension_uni_stream` / `send_extension_uni_data` / `finish_extension_uni_stream` / `send_push_promise` / `open_push_stream` / `send_push_data` / `send_datagram` / `send_capsule` / `open_webtransport_uni_stream` / `send_webtransport_uni_data` / `open_webtransport_bidi_stream` / `send_webtransport_bidi_data` / `close_webtransport_session` / `reset_stream` helpers.

## Features

- `default = ["std"]`
- `alloc`: Explicit `alloc` feature flag for parity with `marbhttp-h2`, `marbhttp-header`, and `marbhttp-body` (`marbhttp-h3` always requires `alloc` even with `--no-default-features`).
- `std`: Enables `alloc` and `marbhttp-header-secure/std`.
- `tokio-quiche`: Opt-in `TokioQuicheTransport` adapter wrapping `&mut tokio_quiche::quic::QuicheConnection` (enables `std`; requires BoringSSL build tools `cmake`, `clang`, `perl`, `go`).
- `quinn-proto`: Opt-in pure-Rust sans-IO `QuinnProtoTransport` adapter (and `QuinnProtoError`) wrapping `&mut quinn_proto::Connection` (enables `std`; no C/C++ or TLS crypto crate dependencies).
- `quinn-proto-ring`: Enables `quinn-proto` plus `quinn-proto/rustls-ring` for automatic `quinn_proto::crypto::rustls::HandshakeData` ALPN extraction.
- `quinn`: Opt-in async `quinn` adapter (`QuinnH3Connection`, `QuinnH3ClientPool`, `QuinnH3BidiStream`, `QuinnH3SendStream`, `QuinnH3RecvStream` in `quinn_async`) wrapping `quinn::Connection` with `tokio` and `rustls-ring` (enables `std`; zero C/C++ or BoringSSL dependencies).

## Quickstart

### 1-RTT Server: Control `SETTINGS` + Request `HEADERS` + `DATA`

```rust
use marbhttp_h3::*;

let mut conn = H3Connection::new_established(H3Config::new());
let mut ctrl = Vec::new();
UniStreamType::Control.encode(&mut ctrl).unwrap();
encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut ctrl).unwrap();
let (ty, n0) = conn.open_uni_stream(2, &ctrl).unwrap();
assert_eq!(ty, UniStreamType::Control);
assert!(matches!(conn.feed_control_frame(&ctrl[n0..]).unwrap().0, H3Event::Settings(_)));

let (mut enc, mut fs, mut wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut fs, None);
encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire).unwrap();
encode_h3_frame(&H3Frame::Data { payload: b"hello" }, &mut wire).unwrap();

let (H3Event::RequestHeaders { stream_id, head, fin, .. }, n1) = conn.feed_request_frame(0, &wire, true).unwrap() else { unreachable!() };
assert_eq!((stream_id, fin, head.content_length, head.method(conn.header_scratch())), (0, false, Some(5), b"POST".as_slice()));
let (H3Event::Data { data, fin, .. }, _) = conn.feed_request_frame(0, &wire[n1..], true).unwrap() else { unreachable!() };
assert_eq!((data, fin), (b"hello".as_slice(), true));
```

### Client & Server: `1xx` Responses, RFC 9220 Extended CONNECT, & `H3TransportDriver`

```rust
use marbhttp_h3::*;

#[derive(Default)]
struct BufTransport { bidi: Vec<(u64, Vec<u8>, bool)>, uni: Vec<(u64, Vec<u8>)> }
impl QuicTransport for BufTransport {
    type Error = ();
    fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, ()> { self.uni.push((id, data.to_vec())); Ok(data.len()) }
    fn send_bidi_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<usize, ()> { self.bidi.push((id, data.to_vec(), fin)); Ok(data.len()) }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> { Ok(()) }
}

let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true)));
let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true)));
let (mut str_tr, mut ctr_tr) = (BufTransport::default(), BufTransport::default());

// Server advertises RFC 9220 SETTINGS_ENABLE_CONNECT_PROTOCOL on Control stream 3
sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
let (ctrl_id, ctrl_bytes) = str_tr.uni.remove(0);
cdrv.process_event(&mut ctr_tr, TransportEvent::UniStreamData { stream_id: ctrl_id, data: &ctrl_bytes, fin: false }, |_, _| {}).unwrap();
assert!(cdrv.connection().peer_settings().enable_connect_protocol);

// Client sends Extended CONNECT on bidi stream 0; server validates :protocol and sends 103 + 200
cdrv.send_request(&mut ctr_tr, 0, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session")], None, false).unwrap();
let (sid, req_bytes, fin) = ctr_tr.bidi.remove(0);
let mut proto = Vec::new();
sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_bytes, fin }, |ev, c| {
    if let H3Event::RequestHeaders { head, .. } = ev { proto.extend_from_slice(head.protocol(c.header_scratch()).unwrap()); }
}).unwrap();
assert_eq!(proto, b"webtransport");

sdrv.send_headers(&mut str_tr, sid, &[(b":status", b"103"), (b"link", b"</a.js>; rel=preload")], false).unwrap();
sdrv.send_response(&mut str_tr, sid, &[(b":status", b"200")], None, false).unwrap();
let mut statuses = Vec::new();
for (id, bytes, f) in str_tr.bidi.drain(..) {
    cdrv.process_event(&mut ctr_tr, TransportEvent::BidiStreamData { stream_id: id, data: &bytes, fin: f }, |ev, _| match ev {
        H3Event::InformationalResponse { head, .. } | H3Event::Response { head, .. } => statuses.push(head.status),
        _ => {}
    }).unwrap();
}
assert_eq!(statuses, [103, 200]);
```

## Integrating with `tokio-quiche` or `quinn-proto`

`marbhttp-h3` ships with zero third-party runtime dependencies by default so it compiles offline and in `#![no_std]` environments.

`H3TransportDriver::process_event` enforces RFC 9114 error propagation automatically:
- Connection-scoped `H3Error`s call `QuicTransport::close_connection` with the matching `H3ErrorCode` before returning `Err(err)`.
- Stream-scoped `H3Error`s on bidirectional streams clean up stream state and call `QuicTransport::reset_stream` and `QuicTransport::stop_sending` with the matching `H3ErrorCode`.
- QPACK decoder stream write failures during `process_event`, `reset_stream`, `stop_sending_bidi_stream`, or `flush_pending` close the QUIC connection with `H3ErrorCode::ClosedCriticalStream` and return `Err(H3Error::ClosedCriticalStream)` on stream-level failures (RFC 9114 §6.2.1 / RFC 9204 §4.2), or return `Err(H3Error::ConnectionClosed)` on connection-level write failures, instead of being silently dropped.

To plug directly into `tokio-quiche` in an environment with BoringSSL build tools (`cmake`, `clang`, `perl`, `go`), enable the opt-in `tokio-quiche` feature:

```toml
[dependencies]
marbhttp-h3 = { version = "0.1", features = ["tokio-quiche"] }
```

Then wrap your `&mut tokio_quiche::quic::QuicheConnection` in `TokioQuicheTransport::new(qconn)` (re-exported at the crate root and `marbhttp_h3::transport::TokioQuicheTransport`):

1. Wrap your `H3Connection` in `H3TransportDriver::new(conn)`.
2. In your `ApplicationOverQuic::process_reads`, call `TokioQuicheTransport::new(qconn).poll_readable(&mut driver, &mut scratch, |ev, conn| { ... })` for O(1) unidirectional/bidirectional stream dispatch, and `poll_writable(&mut driver, |ev, conn| { ... })` in your write readiness path to wake stalled streams and flush backpressured queues.
3. Emit requests/responses via `driver.send_request(&mut TokioQuicheTransport::new(qconn), ...)` / `send_response` and flush backpressured writes via `driver.flush_pending(&mut TokioQuicheTransport::new(qconn))`.

For a pure-Rust sans-IO QUIC transport with no C/C++ toolchain dependencies, enable `features = ["quinn-proto"]` and wrap `&mut quinn_proto::Connection` in `QuinnProtoTransport::new(conn, now)` (or `QuinnProtoTransport::with_seed(conn, now, seed)` for deterministic HashDoS seeding; `marbhttp_h3::transport::QuinnProtoTransport`).

For an ergonomic async `tokio` + `quinn` integration with no C/C++ toolchain dependencies, enable `features = ["quinn"]`:

```toml
[dependencies]
marbhttp-h3 = { version = "0.1", features = ["quinn"] }
```

Then wrap an established `quinn::Connection` with `QuinnH3Connection::new_server(conn, H3Config::new())` or `QuinnH3Connection::new_client(conn, H3Config::new())` (re-exported at the crate root and `marbhttp_h3::quinn_async`):

1. Call `h3.open_control_streams().await?` to open the local Control and QPACK encoder/decoder unidirectional streams and send initial `SETTINGS`.
2. Spawn `h3.drive_uni_streams()` (or manually drive `h3.accept_uni().await?`) to process peer Control/QPACK streams and enforce RFC 9114 §6.2.1 critical stream closure rules.
3. Open or accept bidirectional request streams via `h3.open_request_stream().await?` / `h3.accept_request_stream().await?`, exchange frames via `send_request` / `send_response` / `send_data` / `send_trailers` / `recv_frame`, handle Quinn 0-RTT & RFC 8470 early-data via `from_0rtt` / `accept_0rtt` / `connect_0rtt` / `confirm_0rtt` / `is_in_early_data` / `evaluate_early_data` / `send_too_early` / `reject_if_too_early`, exchange RFC 9297 HTTP/3 datagrams via `send_datagram` / `recv_datagram`, drain/close async WebTransport sessions, and shut down gracefully via `begin_graceful_shutdown` / `finish_graceful_shutdown` / `close`.

## Verification

Integration suites are consolidated via `tests/integration.rs` across `tests/cases/conn.rs`, `tests/cases/conformance_and_parity.rs`, `tests/cases/ext_uni_qlog_stats.rs`, `tests/cases/masque.rs`, `tests/cases/perf_and_compaction.rs`, `tests/cases/push_wt_capsules.rs`, `tests/cases/qpack.rs`, `tests/cases/quinn_async.rs`, and `tests/cases/transport.rs`:

```bash
cargo test -p marbhttp-h3
cargo test --no-default-features -p marbhttp-h3
cargo test --no-default-features --features alloc -p marbhttp-h3
cargo test --features quinn-proto -p marbhttp-h3
cargo test --features quinn-proto-ring -p marbhttp-h3
cargo test --features quinn -p marbhttp-h3
cargo test --features tokio-quiche -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn
RUSTFLAGS="-C target-cpu=native" cargo test --release -p marbhttp-h3
# Live QUIC+TLS 1.3 HTTP/3 loopback & server harness (via bench --features h3-quic):
cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
