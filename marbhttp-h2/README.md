# marbhttp-h2

`no_std`-capable (`alloc`) HTTP/2 (RFC 9113), HPACK (RFC 7541), and Extended
CONNECT (RFC 8441) codec with zero external runtime dependencies, integrated
with `marbhttp-header-secure`.

## Architecture

- `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` (Cargo features: `default = ["std"]`, `alloc`, `std`, and opt-in `tokio-async`; `alloc` is also always enabled in `--no-default-features` mode)
- Zero third-party runtime dependencies by default (depends only on `marbhttp-header-secure`; optional `tokio` behind `tokio-async`), MSRV 1.89
- **`frame`**: Zero-copy RFC 9113 frame parser/encoder (`parse_frame`,
  `encode_frame`, `encode_settings`, `SettingsIter`, `CLIENT_PREFACE`), plus
  `FrameSegments` vectored `IoSlice` framing and batch frame encode/decode APIs.
- **`hpack` & `huffman`**: O(1) indexed HPACK encoder (`HpackEncoder`,
  `IndexingMode`, `encode_int` / `encode_int_into`), flat-arena `HeaderBlockScratch`
  decoder (`HpackDecoder`), and 13-bit 2-symbol static Huffman codec (`huffman_encode` /
  `huffman_encode_into` / `ByteSink`-generic `huffman_decode`).
- **`validate`**: Strict `marbhttp-header-secure`-aligned HTTP/2 request,
  response, and trailer validation (`validate_h2_request`, `validate_h2_response`,
  `validate_h2_trailers`, `validate_h2_trailers_allowlist`,
  `validate_h2_trailers_with_allowlist` with precompiled O(1) `TrailerAllowlist`) and HTTP/1.1 wire translation (`write_http1`,
  `to_verified_http1`), including RFC 3986 `:path` checks, underscore-obscured
  security header rejection, `CONNECT` port enforcement, RFC 8441 `:protocol`
  validation, and RFC 9113 §8.2.3 `cookie` folding.
- **`conn`**: Hardened bidirectional connection state machine (`H2Connection`,
  including `H2Config::secure()` preset)
  supporting both **`H2Role::Server`** (`H2Connection::new`) and
  **`H2Role::Client`** (`H2Connection::new_client` / `with_role`):
  - Full client/server outbound framing (`write_client_preface`, `send_request`,
    `send_push_promise`, `send_push_promise_with_modes`, `send_informational_response`,
    `send_response`, `send_too_early`, `send_data`, `send_data_partial`, `send_trailers`,
    `send_trailers_map` / `encode_trailers_map`, `send_local_settings`,
    `send_settings_ack`, `send_window_update`, `send_ping`, `send_rst_stream`,
    `send_goaway`, `send_priority_update`, `send_push_priority_update`, `send_altsvc`, `send_origin`) generic
    over `ByteSink` (re-exported alongside `SliceSink` for fixed-buffer encoding),
    with automatic `CONTINUATION` splitting when header blocks exceed
    `max_frame_size`, declarative RFC 9113 §10.7 outbound padding
    (`H2PaddingPolicy::{Disabled, Fixed, BlockAlign, RandomRange}` via
    `H2Config::with_outbound_padding`), plus `feed_frame_into` (auto-emitting
    `SETTINGS`/`PING` ACKs) and `H2Event::{stream_id, is_end_stream}` helpers.
  - **Opt-in HTTP/2 Server Push (RFC 9113 §8.4)**: disabled by default for security
    (`H2Config::enable_push = false`, advertising `SETTINGS_ENABLE_PUSH = 0` on clients);
    opt in via `H2Config::new().with_enable_push(true)` to emit `PUSH_PROMISE` frames
    (`send_push_promise`, `send_push_promise_with_modes`) with strict `GET`/`HEAD` &
    bodyless validation and receive `H2Event::PushPromise` on clients
    (`local_enable_push`, `peer_enable_push`, `is_pushed_stream`).
  - **Extensions (`ALTSVC` RFC 7838, `ORIGIN` RFC 8336, Extensible Priorities RFC 9218, Custom Frames/Settings, & RFC 9297 Capsules)**:
    `Frame::{AltSvc, Origin, PriorityUpdate}`, `H2Event::{AltSvc, Origin, ExtensionFrame, Capsule}`,
    `send_altsvc`, `send_origin`, `send_priority_update`, `send_push_priority_update`, `send_extension_frame`,
    `register_extension_frame_type`, `unregister_extension_frame_type`, `RemoteExtensionSettings`, `StreamPriority`
    (including outbound request `Priority` parsing and RFC 9218 response `Priority` merging),
    RFC 9297 HTTP Capsules (`Capsule`/`H2Capsule`, `CapsuleReader`/`H2CapsuleReader`,
    `decode_capsule`, `encode_capsule`, `send_capsule`), and
    the RFC 9218 `PriorityScheduler` (`H2PriorityScheduler`, `PriorityScheduler::with_seed`,
    `push`, `remove`, `reprioritize`, `on_stream_blocked`, `on_window_update`,
    `next_stream`) for urgency-bucketed, incremental round-robin stream scheduling.
  - **Lifecycle hardening, BDP auto-tuning, & `no_std` HashDoS seeding**:
    `H2Connection::with_seed` / `new_client_with_seed` / `with_role_and_seed` /
    `from_h2c_upgrade_with_seed` (propagating CSPRNG seeds into HPACK tables,
    stream maps, cold queues, and deterministic connection-age jitter),
    server `PING` strike limits (`keep_alive_max_ping_strikes`, `H2Error::PingStrikeLimitExceeded`),
    connection rotation (`max_connection_age_us`, `max_connection_age_jitter_pct`,
    `max_connection_age_grace_us`, `max_connection_idle_us`, `H2Error::ConnectionAgeGraceExpired`),
    keep-alive probes (`keep_alive_interval_us`, `keep_alive_timeout_us`), and
    RTT-gated PING-RTT BDP auto-tuning (`send_bdp_ping`, `on_bdp_ping_ack`, `last_rtt_us`, `smoothed_rtt_us`).
  - **Connection & error inspection**: `ActiveStreams`, `H2ConnectionStats` (`stats()`), `FeedOutcome`, `FeedError`,
    `StreamErrorContext`, and `BoundedVecSink` (re-exported alongside `ByteSink`
    and `SliceSink`).
  - **Two-phase graceful `GOAWAY` (RFC 9113 §6.8)**: `begin_graceful_shutdown`
    (emits initial `GOAWAY(2^31 - 1)` + `PING`), `finish_graceful_shutdown`
    (emits final `GOAWAY(last_remote_stream_id)`), and `is_drained()`.
  - **RFC 9113 §5.4 error scoping**: `ErrorScope` (`Connection`, `Stream`, and
    `Local` for local/transient operational errors such as `Incomplete` or
    `BufferTooSmall`), `H2Error::scope()`, and `H2Error::is_stream_error()`
    distinguish `RST_STREAM` errors from connection-terminating `GOAWAY` errors
    and local errors.
  - **`1xx` informational responses** (`send_informational_response` on server,
    `H2Event::InformationalResponse` on client) without prematurely closing
    streams or consuming final response state.
  - **RFC 8470 Early-Data (0-RTT)**: re-exports `EarlyData`, `EarlyDataDecision`,
    `EarlyDataError`, `EarlyDataPolicy`, `EARLY_DATA_HEADER_NAME`, and `TOO_EARLY_STATUS`
    from `marbhttp-header-secure`, paired with `evaluate_h2_early_data` and
    `H2Connection::send_too_early` (`425 Too Early`).
  - **Extended CONNECT (RFC 8441)**: opt-in via
    `H2Config::new().with_enable_connect_protocol(true)` advertising
    `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`) and enforcing `:protocol`
    bootstrap rules on both endpoints.
  - Receive window replenishment (`replenish_recv_window`), `CONTINUATION` /
    Rapid Reset (CVE-2023-44487) / control-frame & empty-`DATA` flood guards,
    bounded RFC 9113 §5.1 local-reset stream grace tracking (`max_local_reset_streams`),
    per-frame `SETTINGS` / `HTTP2-Settings` parameter limits (`max_settings_entries`),
    and leak-free rejected-stream handling.
- **`webtransport`**: `draft-ietf-webtrans-http2` WebTransport over HTTP/2 session,
  stream (with closed/reset sub-stream reclamation), capsule, and flow-control state machine.
- **`tokio_async` (opt-in `feature = "tokio-async"`)**: Async `tokio::io::{AsyncRead, AsyncWrite}` HTTP/2 transport driver (`TokioH2Driver`) and pooled client connection manager (`TokioH2ClientPool`).
- **`h2c`**: Cleartext `h2c` prior-knowledge detection (`detect_cleartext_protocol`),
  `ByteSink`-generic `encode_base64url_no_pad_into` / `decode_base64url_no_pad` /
  `decode_base64url_no_pad_into` / `encode_http2_settings` /
  `encode_config_http2_settings` / `decode_http2_settings` /
  `decode_http2_settings_into`,
  and hardened HTTP/1.1 `Upgrade: h2c` handling (`H2Connection::from_h2c_upgrade`,
  `H2Connection::from_h2c_upgrade_into`, `H2Connection::from_h2c_upgrade_with_seed`,
  `H2Connection::from_client_h2c_upgrade`, `H2Connection::from_client_h2c_upgrade_into`,
  `H2Connection::from_client_h2c_upgrade_response_into`,
  `H2Connection::from_client_h2c_upgrade_with_seed`, `validate_h2c_upgrade_response`) that rejects body-bearing upgrades
  (CWE-444) and safely translates absolute-form targets without promoting query
  strings into `:path`.

## Quickstart

### Server: Request `HEADERS` + `DATA` Verification

```rust
use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, H2Event, HpackEncoder, CLIENT_PREFACE};

let (mut enc, mut block, mut wire) = (HpackEncoder::default(), Vec::new(), CLIENT_PREFACE.to_vec());
enc.encode_into(
    &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")],
    &mut block,
);
encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut wire).unwrap();

let mut conn = H2Connection::new(H2Config::new());
let pos = conn.feed_preface(&wire).unwrap();
let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = conn.feed_frame(&wire[pos..]).unwrap() else { unreachable!() };
assert_eq!((stream_id, end_stream, head.content_length), (1, false, Some(5)));
let (H2Event::Data { data, end_stream, .. }, _) = conn.feed_frame(&wire[pos + n..]).unwrap() else { unreachable!() };
assert_eq!((data, end_stream), (b"hello".as_slice(), true));
```

### Client & Server: `1xx` Informational Responses & RFC 8441 Extended CONNECT

```rust
use marbhttp_h2::{H2Config, H2Connection, H2Event};

let mut server = H2Connection::new(H2Config::new().with_enable_connect_protocol(true));
let mut client = H2Connection::new_client(H2Config::new());

let (mut s2c, mut c2s) = (Vec::new(), Vec::new());
server.send_local_settings(&mut s2c).unwrap();
let (H2Event::Settings { ack: false }, _) = client.feed_frame(&s2c).unwrap() else { unreachable!() };

client.write_client_preface(&mut c2s).unwrap();
let sid = client.send_request(
    &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example.com"),
        (b":path", b"/chat"),
    ],
    false,
    &mut c2s,
).unwrap();

let pos = server.feed_preface(&c2s).unwrap();
let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = server.feed_frame(&c2s[pos..]).unwrap() else { unreachable!() };
assert_eq!((stream_id, end_stream, head.protocol(server.header_scratch())), (sid, false, Some(b"websocket".as_slice())));

s2c.clear();
server.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], &mut s2c).unwrap();
server.send_response(sid, &[(b":status", b"200")], false, &mut s2c).unwrap();

let (H2Event::InformationalResponse { head: info, .. }, n) = client.feed_frame(&s2c).unwrap() else { unreachable!() };
let (H2Event::Response { head: resp, end_stream, .. }, _) = client.feed_frame(&s2c[n..]).unwrap() else { unreachable!() };
assert_eq!((info.status, resp.status, end_stream), (103, 200, false));
```

## Tests

Integration suites live in `tests/suite/api_gaps.rs`, `tests/suite/capsule.rs`,
`tests/suite/conn.rs`, `tests/suite/extensions.rs`, `tests/suite/h2c.rs`,
`tests/suite/hardening_and_rfc.rs`, `tests/suite/hpack.rs`, `tests/suite/lifecycle.rs`,
`tests/suite/parity.rs`, `tests/suite/sched.rs`, `tests/suite/server_push.rs`,
`tests/suite/webtransport.rs`, and `tests/suite/main.rs` (run
`cargo test -p marbhttp-h2`,
`cargo test -p marbhttp-h2 --features tokio-async`,
`cargo test --no-default-features --features alloc -p marbhttp-h2`, and
`cargo test --no-default-features -p marbhttp-h2`).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option.
