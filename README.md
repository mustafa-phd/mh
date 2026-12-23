# marbhttp (`mh`)

High-performance, zero-dependency HTTP/1.x, HTTP/2, and HTTP/3 parsing, security validation, and body decoding workspace in Rust.

- **MSRV**: Rust 1.89 (AVX-512 intrinsics in `marbhttp-header` stabilized in 1.89)
- **`no_std`**: all 6 library crates support `--no-default-features` (`no_std`)
- **Zero third-party runtime dependencies** across all 6 library crates
- **`#![forbid(unsafe_code)]`** in `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`

## Workspace Crates

| Crate | Role |
|---|---|
| `marbhttp-header` | HTTP/1.x head parser with SIMD tiers (AVX2, AVX-512, NEON, scalar), strict + span APIs, and `Range` parser. |
| `marbhttp-header-secure` | Standalone secure HTTP/1.x head validation (framing, `Host`, request-target, `tchar`, limits). Zero dependencies. |
| `marbhttp-body` | Zero-copy Content-Length and chunked body decoder tightly coupled to `marbhttp-header` spans. |
| `marbhttp-body-secure` | Secure Content-Length, chunked, and trailer body decoder driven by `marbhttp-header-secure` outcomes. |
| `marbhttp-h2` | Zero-dependency, `no_std`, `#![forbid(unsafe_code)]` HTTP/2 (RFC 9113), HPACK (RFC 7541), client/server roles, `1xx` informational responses, Extended CONNECT (RFC 8441), and `h2c` upgrade codec. |
| `marbhttp-h3` | Zero-dependency, `no_std`, `#![forbid(unsafe_code)]` HTTP/3 (RFC 9114), QPACK (RFC 9204), client/server roles, `1xx` informational responses, Extended CONNECT (RFC 9220), QUIC packet/lifecycle (RFC 9000/9001), and `QuicTransport` / `H3TransportDriver`. |
| `bench` | Workspace benchmark harnesses, differential fuzzers (`difffuzz`, `sec_diff`), and competitor comparisons (not a published library crate). |

See each crate's `README.md` for API details and security contracts.

## Quickstart

Add the crates you need (add `default-features = false` for `no_std`):

```toml
[dependencies]
# HTTP/1.1 (pair marbhttp-header with marbhttp-body-secure for untrusted traffic)
marbhttp-header = "0.1"
marbhttp-body-secure = "0.1"
# Optional HTTP/1.1: marbhttp-header-secure = "0.1", marbhttp-body = "0.1"
# HTTP/2 & HTTP/3:
marbhttp-h2 = "0.1"
marbhttp-h3 = "0.1"
```

### HTTP/1.1: Secure Request Head + Chunked Body Decode

```rust
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, Step};
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};

let wire = b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
let mut req = Request::default();
let SecureStatus::Complete(outcome) = parse_request_secure_default(wire, &mut req)? else {
    return Ok(()); // read more bytes
};
assert!(outcome.should_keep_alive());

let body_wire = &wire[outcome.consumed..];
let mut dec = SecureBodyDecoder::from_secure_outcome(
    &outcome,
    SecureBodyConfig::new().with_max_body(1 << 20),
)?;
let Step::Data { data, consumed } = dec.step(body_wire)? else { unreachable!() };
assert_eq!(data, b"hello");
let Step::End { trailers, .. } = dec.step(&body_wire[consumed..])? else { unreachable!() };
assert_eq!(trailers, b"X-Digest: sha256\r\n");
```

### HTTP/2: Client/Server Role, `1xx`, & Extended CONNECT (RFC 8441)

```rust
use marbhttp_h2::{H2Config, H2Connection, H2Event};

let mut server = H2Connection::new(H2Config::new().with_enable_connect_protocol(true));
let mut client = H2Connection::new_client(H2Config::new());

// Exchange server SETTINGS advertising RFC 8441 Extended CONNECT
let (mut s2c, mut c2s) = (Vec::new(), Vec::new());
server.send_local_settings(&mut s2c).unwrap();
let (H2Event::Settings { ack: false }, _) = client.feed_frame(&s2c).unwrap() else { unreachable!() };

// Client sends preface + Extended CONNECT request
client.write_client_preface(&mut c2s).unwrap();
let stream_id = client.send_request(
    &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/chat")],
    false,
    &mut c2s,
).unwrap();

// Server receives request, then emits 103 Early Hints + 200 OK
let pos = server.feed_preface(&c2s).unwrap();
let (H2Event::RequestHeaders { head, .. }, _) = server.feed_frame(&c2s[pos..]).unwrap() else { unreachable!() };
assert_eq!(head.protocol(server.header_scratch()), Some(b"websocket".as_slice()));

s2c.clear();
server.send_informational_response(stream_id, &[(b":status", b"103"), (b"link", b"</app.js>; rel=preload")], &mut s2c).unwrap();
server.send_response(stream_id, &[(b":status", b"200")], false, &mut s2c).unwrap();
let (H2Event::InformationalResponse { head: info, .. }, n) = client.feed_frame(&s2c).unwrap() else { unreachable!() };
let (H2Event::Response { head: resp, .. }, _) = client.feed_frame(&s2c[n..]).unwrap() else { unreachable!() };
assert_eq!((info.status, resp.status), (103, 200));
```

### HTTP/3: QPACK, 1-RTT Request + `DATA`, & QUIC Transport Driver

```rust
use marbhttp_h3::*;

let mut conn = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true));
let mut ctrl = Vec::new();
UniStreamType::Control.encode(&mut ctrl).unwrap();
encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut ctrl).unwrap();
let (UniStreamType::Control, n0) = conn.open_uni_stream(2, &ctrl).unwrap() else { unreachable!() };
assert!(matches!(conn.feed_control_frame(&ctrl[n0..]).unwrap().0, H3Event::Settings(_)));

let (mut enc, mut fs, mut wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut fs, None);
encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire).unwrap();
encode_h3_frame(&H3Frame::Data { payload: b"hello" }, &mut wire).unwrap();

let (H3Event::RequestHeaders { head, fin, .. }, n1) = conn.feed_request_frame(0, &wire, true).unwrap() else { unreachable!() };
assert_eq!((fin, head.content_length, head.method(conn.header_scratch())), (false, Some(5), b"POST".as_slice()));
let (H3Event::Data { data, fin, .. }, _) = conn.feed_request_frame(0, &wire[n1..], true).unwrap() else { unreachable!() };
assert_eq!((data, fin), (b"hello".as_slice(), true));
```

## Crate & Mode Decision Table

| Scenario | Crate(s) | Entry Point(s) | Security / Notes |
|---|---|---|---|
| **Untrusted requests or responses** (default choice) | `marbhttp-header` (+ `marbhttp-body-secure`) | `span::parse_request_secure*`, `span::parse_response_secure*`, `SecureBodyDecoder::from_secure_outcome` | Full syntax + RFC 9112 framing, `Host`, target, `ConnectionSignals`, limits, and trailer policy. |
| **Standalone secure validation** over existing spans | `marbhttp-header-secure` | `validate_request_headers_strict`, `validate_response_headers`, `SecureConfig::new().with_*()` | Zero dependencies; reuse when you already have `Span` headers. |
| **Trusted full head parsing** (syntax-only) | `marbhttp-header` (+ `marbhttp-body`) | `span::parse_request`, `span::parse_response`, `BodyDecoder`, `decode_chunked_in_place`, `TrailerIter` | SIMD/SWAR full parse (`RequestN<N>` / `ResponseN<N>`); no framing security policy. |
| **Lenient upstream responses** (opt-in syntax quirks) | `marbhttp-header` | `span::parse_response_with_config` with `SpanConfig::new().with_*()` | Default strict SIMD fast path; opt-in leniency only when enabled. |
| **Fragmented / streaming head reads** | `marbhttp-header` | `span::parse_request_resume`, `span::parse_request_secure_default_resume` (+ `ParseCursor`) | Resumable Normal or Secure parsing without rescanning completed lines. |
| **Head-only + 1–2 on-demand headers** (trusted) | `marbhttp-header` | `lazy::parse_head`, `lazy::get_header_checked` | Skips upfront header parsing; never use raw `get_header` for security framing. |
| **Drop-in strict `httparse`-style API** | `marbhttp-header` | `Request::parse`, `Response::parse`, `ParserConfig::parse_request` | Familiar `&str`/`&[u8]` `Header` slices and `Status::Partial` semantics. |
| **HTTP `Range` header parsing** | `marbhttp-header` | `range::parse_byte_ranges_into`, `range::resolve_byte_ranges` | Zero-allocation `no_std` RFC 9110 §14.1.2 byte-range parser. |
| **HTTP/2 server & client, HPACK, `1xx`, RFC 8441, `h2c`** | `marbhttp-h2` | `H2Connection::new` / `new_client`, `send_request` / `send_informational_response` / `send_response`, `HpackDecoder`, `validate_h2_request` | `no_std`, `#![forbid(unsafe_code)]`, RFC 9113 / RFC 7541 / RFC 8441 codec + DoS guards + `marbhttp-header-secure` validation. |
| **HTTP/3 server & client, QPACK, `1xx`, RFC 9220, QUIC driver** | `marbhttp-h3` | `H3Connection::new_established` / `new_client_established`, `H3TransportDriver`, `QuicTransport`, `QpackDecoder`, `QuicLifecycle` | `no_std`, `#![forbid(unsafe_code)]`, RFC 9114 / RFC 9204 / RFC 9220 / RFC 9000 codec + zero-dep transport adapter. |

## Local Verification & Benchmarks

```bash
# Enable versioned repository Git hooks once per clone
# (.githooks/pre-commit runs workspace + fuzz fmt, 6-crate no_std check, and workspace + fuzz Clippy;
#  .githooks/pre-push runs release tests, doc-tests, 6-crate no_std unit tests,
#  bench/competitors_ext offline tests, and fuzz rustfmt + check)
git config core.hooksPath .githooks

# Verify rustfmt formatting across all workspace crates and fuzz targets
cargo fmt --all -- --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs

# Run full workspace test suite in release mode
cargo test --release --workspace

# Run compiler-verified rustdoc doc-tests and warning-free rustdoc builds
cargo test --workspace --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Verify no_std compilation and unit tests across all 6 library crates
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3

# Run Clippy with zero warnings across all workspace crates, targets, and fuzz crate
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings

# Run differential fuzzers & security parity checks
cargo run --release --bin difffuzz -p bench
cargo run --release --bin sec_diff -p bench

# Run benchmarks
cargo run --release --bin competitors -p bench
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench
cargo run --release --bin h2bench -p bench
cargo run --release --bin h3bench -p bench

# Save and compare local JSON baselines (exits 0 on pass, 1 on regression, 2 on error)
cargo run --release --bin competitors -p bench -- --save-baseline /tmp/competitors.json
cargo run --release --bin competitors -p bench -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin allbench -p bench -- --save-baseline /tmp/allbench.json
cargo run --release --bin allbench -p bench -- --compare-baseline /tmp/allbench.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin bodybench -p bench -- --save-baseline /tmp/bodybench.json
cargo run --release --bin bodybench -p bench -- --compare-baseline /tmp/bodybench.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin h2bench -p bench -- --save-baseline /tmp/h2bench.json
cargo run --release --bin h2bench -p bench -- --compare-baseline /tmp/h2bench.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin h3bench -p bench -- --save-baseline /tmp/h3bench.json
cargo run --release --bin h3bench -p bench -- --compare-baseline /tmp/h3bench.json --max-regression-pct 5.0 --min-delta-ns 1.5
```
