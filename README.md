# marbhttp (`mh`)

High-performance, zero-dependency HTTP/1.x, HTTP/2, and HTTP/3 parsing, security validation, and body decoding workspace in Rust.

- **MSRV**: Rust 1.89 (AVX-512 intrinsics in `marbhttp-header` stabilized in 1.89)
- **`no_std`**: all 6 library crates support `--no-default-features` (`no_std`: pure alloc-free for the 4 HTTP/1.x crates; `no_std` + `alloc` for `marbhttp-h2` and `marbhttp-h3`)
- **Zero third-party runtime dependencies** across all 6 library crates (optional `tokio-async` in `marbhttp-h2` and optional `tokio-quiche`, `quinn-proto`, and `quinn` features in `marbhttp-h3` are opt-in and off by default)
- **`#![forbid(unsafe_code)]`** in `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`

## Workspace Crates

| Crate | Role |
|---|---|
| `marbhttp-header` | HTTP/1.x head parser with modular SIMD tiers (`src/simd.rs` + 7 `src/simd/*` submodules: SSE4.2, AVX2, AVX-512 priority dispatch, NEON single-pass, SWAR) and `unsafe` isolated strictly to `src/simd.rs` and `src/simd/*` (`InitBuf`, `#[forbid(unsafe_code)]` on all non-SIMD modules), strict + span + pipelined batch (`span::parse_requests_batch`, `span::parse_responses_batch`, `lazy::parse_heads_batch`) parsing APIs, multi-value header lookup (`span::Request::get_all`/`headers_all`), O(1) `KnownHeader`/`HeaderIndex`, zero-copy `uri` parsing, **34** Kani bounded-verification harnesses (`kani_proofs`), and re-exports from `marbhttp-header-secure` including RFC 9111 HTTP cache policy (`cache`: `CacheOptions`, `CacheRequest`, `CacheResponse`, `alloc` `CachePolicy`/`RevalidationResult`), conditional/Cache-Control (`cond`), `media` (`Accept`/`AcceptEncoding`/`AcceptLanguage`/`ContentEncoding`/`MediaType`), RFC 9110 `Range` / `Content-Range` / `If-Range` (`range`), `TypedHeader`, `HeaderMap` / `HeaderMap::with_seed` (`alloc`/`std`), `RequestHead`/`ResponseHead`/`sanitize_hop_by_hop` (`alloc`/`std`), HSTS (`parse_hsts`/`StrictTransportSecurity`), `content_disposition`, `auth`, `browser_sec`, `cookie`, `cors`, `csp`, `altsvc`, `digest`, `forwarded`, `link`, `trace_context`, `websocket`, and `sfv`/`ExtensiblePriority`. Zero external runtime dependencies (depends only on `marbhttp-header-secure`). |
| `marbhttp-header-secure` | Standalone secure HTTP/1.x head validation (framing, `Host`, request-target, `tchar`, limits), outbound `http1_encode` (including `std` `IoSlice` vectored head+body writers `write_vectored_head_and_body`, `write_http1_request_vectored*`, `write_http1_response_vectored*`, `write_http1_*_map_vectored*`), RFC 9111/9213 `cache` decision engine, RFC 9110/9111 `cond` & `media` codecs, zero-copy `uri`/`UriBuilder`, `range` (`ContentRange`/`ResolvedByteRange`), typed headers (`TypedHeader`/`CombinableTypedHeader`/`TypedHeaderName`/`TypedInsertError`), `cookie` (`CookieIter`/`SetCookie` + `alloc` RFC 6265/6265bis client `CookieJar`), `browser_sec` (Helmet-style browser security header defaults & codecs), `csp`, `altsvc`, `cdn_cache` (RFC 9213/9211 + `No-Vary-Search`), `digest` (RFC 9530 + `Unencoded-Digest`), `client_cert` (RFC 9440 `Client-Cert`/`Client-Cert-Chain`), `transcode` (RFC 9110/9111 `no-transform`, ETag weakening, `Range` stripping & `Accept-Encoding` negotiation), `proxy_status` (RFC 9209 `Proxy-Status`), `masque_ip` (RFC 9484 CONNECT-IP capsules & ICMP), `ohttp` (RFC 9458 Oblivious HTTP framing & HPKE parameters), `proto_shared` (shared H2/H3/WT framing, validation & origin helpers), `trace_context`, `origin`, `link`, `websocket`, `webtransport` (shared Extended CONNECT, subprotocol negotiation, capsules & Origin validation), `content_disposition` (`ContentDisposition`, RFC 6266/8187), HSTS (`parse_hsts`/`StrictTransportSecurity`, RFC 6797), `compression_dict` (RFC 9842 Compression Dictionary Transport), `early_data` (RFC 8470 `Early-Data` / `425 Too Early`), `pool` (sans-IO `ConnectionPool` with bounded RFC 8336/9412 ORIGIN coalescing), `http_sig` & `sig_crypto` (RFC 9421 HTTP Message Signatures + pure-Rust SHA-256/512, HMAC-SHA256/512 & Ed25519), `RequestHead`/`ResponseHead`/`sanitize_hop_by_hop` (`alloc`/`std`), `HeaderMap` / `HeaderMap::with_seed` + `HeaderMap::entry` + `_is_h2_h3_connection_clean` (`alloc`/`std`), `arena::SlabPriorityScheduler` (shared H2/H3 RFC 9218 scheduler), `auth`, `cors`, `forwarded`, `sfv`/`ExtensiblePriority`, and `KnownHeader`/`HeaderIndex`, plus shared `ByteSink`/`SliceSink` (`alloc` `BoundedVecSink`) and binary HTTP codec primitives. Zero dependencies. |
| `marbhttp-body` | Standalone, zero-third-party-dependency (depends only on `marbhttp-header-secure`), zero-copy `BodyDecoder` for Content-Length, chunked (with cumulative extension/trailer budgets and split chunked decoding), and close-delimited bodies, composable `body` trait layer (`Body`, `BodyFrame`, `SizeHint`, `Empty`, `Full`, `Limited`, `MapFrame`, `MapErr`, `Either`, `Chain`, `Fuse`, `InspectFrame`, `InspectErr`, `IterBody`, `MergeTrailers`, `WithTrailers`, `RangeBody`, plus `alloc` `BoxBody`/`LocalBoxBody`/`SyncBoxBody`/`Collect` and `std` `Channel`/`Sender`/`ReadBody`/`BodyStreamReader`), `multipart` (`MultipartDecoder`/`MultipartEncoder`/`MultipartFieldRules`/`ContentDisposition`, `alloc` `MultipartConstraints`/`collect_multipart_bounded_with_rules`/`MultipartBodyBuilder`, `std` `MultipartReader`/`MultipartWriter` with vectored `IoSlice` writes/`RandomBoundaryEncoder`), `form` (`FormDecoder`/`FormEncoder`, `std` `FormReader`/`FormWriter`), `sse` (`SseDecoder`/`SseEncoder`, `std` `SseReader`/`SseWriter` with `write_event_vectored`), `ndjson` (`NdjsonDecoder`/`NdjsonEncoder`, `std` `NdjsonReader`/`NdjsonWriter` with `write_record`/`write_records_vectored`), feature-gated `codec` (`default = ["std", "deflate", "brotli", "zstd"]`; `DecompressionGuard`, `deflate` `DeflateDecoder`/`DeflateEncoder`/`ZlibDecoder`/`ZlibEncoder`/`GzipDecoder`/`GzipEncoder` with RFC 1952 `GzipHeader`/`GzipHeaderBuilder`, `brotli` RFC 7932 `BrotliDecoder`/`BrotliEncoder` & RFC 9842 `dcb`, `zstd` RFC 8878 `ZstdDecoder`/`ZstdEncoder` & RFC 9842 `dcz`, `ContentEncodingDecoder`/`ContentEncodingEncoder`, `std` `CodecReader` & lazy stack-staged `CodecWriter`), `transcode` (`AcceptEncoding` with zero-cost `from_inner`/`as_inner`/`into_inner`/`From` interop, `ContentTranscoder`/`TranscodeBody`/`TranscodePolicy`), outbound `BodyEncoder`/`ChunkedEncoder`/`ClEncoder` (with `IoSlice` vectored framing), `alloc` `CollectedBody`, and `std` `BodyReader`/`BodyWriter` (with vectored I/O and `BodyWriter::write_body`). |
| `marbhttp-body-secure` | Secure Content-Length, chunked, and trailer body decoder/encoder (`SecureBodyDecoder`, `CompactSecureChunkedEncoder`/`CompactSecureBodyEncoder`, `std` `CompactSecureBodyWriter`, `SecureBodyEncoder`, `TrailerAllowlist`) driven by `marbhttp-header-secure` outcomes, re-exported `body` trait layer (`Body`, `Chain`, `Fuse`, `InspectFrame`, `InspectErr`, `IterBody`, `MergeTrailers`, `WithTrailers`, `MapErr`, `Either`, `Limited`, `alloc` `BoxBody`/`LocalBoxBody`/`SyncBoxBody`, and root `std` `Channel`/`Sender`/`ReadBody`/`BodyStreamReader`), `SecureMultipartDecoder`/`SecureMultipartEncoder` (with `multipart::MultipartFieldRules`, `alloc` `MultipartConstraints`/`collect_multipart_bounded_with_rules`/`SecureMultipartBodyBuilder`, `std` `SecureMultipartReader`/`SecureMultipartWriter` with vectored `IoSlice` writes/`RandomBoundaryEncoder`), `SecureFormDecoder`/`SecureFormEncoder` (`std` `SecureFormReader`/`SecureFormWriter`), `SecureSseDecoder`/`SecureSseEncoder` (`std` `SecureSseReader`/`SecureSseWriter` with `write_event_vectored`), `SecureNdjsonConfig`/`SecureNdjsonEncoder` (`std` `SecureNdjsonWriter` with `write_record`/`write_records_vectored`), `SecureDecompressionConfig` (`codec::DecompressionGuard` with Zstd/Brotli window & encoding-stack depth bounds; independent `deflate`/`brotli`/`zstd` codec feature flags), `SecureTranscodeConfig`/`SecureContentTranscoder`, `timeout` (`BodyTimeoutGuard`/`TimeoutBody`/`SecureTimeoutConfig`, `std` `TimeoutReader`/`StdMonotonicClock`), `alloc` `CollectedBody`, and `std` `SecureBodyReader`/`SecureBodyWriter` (with `write_body`). Zero external runtime dependencies (depends only on `marbhttp-body` and `marbhttp-header-secure`). |
| `marbhttp-h2` | Zero external runtime dependencies by default (depends only on `marbhttp-header-secure`; opt-in `tokio-async` feature for `TokioH2Driver` & `TokioH2ClientPool`), `no_std` (+ `alloc` feature parity), `#![forbid(unsafe_code)]` HTTP/2 (RFC 9113) `H2Connection` & HPACK (`HpackDecoder`/`HpackEncoder`, RFC 7541), `H2Config::secure()`, client/server roles, opt-in Server Push (RFC 9113 §8.4, disabled by default), `1xx` informational responses, Extended CONNECT (RFC 8441), RFC 8470 `Early-Data` (`evaluate_h2_early_data`, `send_too_early`), WebTransport over HTTP/2 (`webtransport`, `draft-ietf-webtrans-http2`, with stream reclamation), Capsules (RFC 9297), extension frames, `FrameSegments` vectored `IoSlice` & batch frame encode/decode, `ALTSVC` (RFC 7838), `ORIGIN` (RFC 8336), `PRIORITY_UPDATE` & O(1) `PriorityScheduler` (RFC 9218), PING keepalive strike, connection rotation, & local-reset stream grace guards (`max_local_reset_streams`), `send_trailers_map` / `encode_trailers_map`, `feed_frame_into`, two-phase `GOAWAY`, `ErrorScope`, `ByteSink`/`SliceSink`, and `h2c` upgrade codec. |
| `marbhttp-h3` | Zero external runtime dependencies by default (depends only on `marbhttp-header-secure`; optional `quinn-proto`, `quinn-proto-ring`, `quinn`, and `tokio-quiche` features for `QuinnProtoTransport`, async `QuinnH3Connection` / `QuinnH3ClientPool`, and `TokioQuicheTransport`), `no_std` (+ `alloc`), `#![forbid(unsafe_code)]` HTTP/3 (RFC 9114) `H3Connection`, QPACK (`QpackDecoder`/`QpackEncoder`, RFC 9204, 4-way caches), `IoSlice` vectored framing, RFC 8470 `Early-Data` / `425 Too Early` + Quinn 0-RTT (`from_0rtt`/`accept_0rtt`/`connect_0rtt`/`confirm_0rtt`/`send_too_early`), Server Push (`PUSH_PROMISE`/`MAX_PUSH_ID`/`CANCEL_PUSH`), `PRIORITY_UPDATE` (RFC 9218), Extended CONNECT (RFC 9220), MASQUE (`connect-udp` RFC 9298, `connect-ip` RFC 9484 including ICMP & RFC 9209 `Proxy-Status` bounds), Datagrams & Capsules (RFC 9297), WebTransport (draft-15 settings, streams & capsule invariants), custom extension unidirectional streams (`register_extension_uni_stream_type`), `ORIGIN` (RFC 9412), observability (`H3ConnectionStats`, `H3QlogObserver`), QUIC packet/lifecycle, RFC 9368 Compatible Version Negotiation & GSO/GRO datagram batching (RFC 9000/9001/9368), `ByteSink`/`SliceSink`, and `QuicTransport` / `H3TransportDriver`. |
| `bench` | Workspace benchmark & E2E harnesses (`competitors`, `allbench`, `framingbench`, `bodybench`, `h2bench`, `h3bench`, `e2e_bench` including Pingora 0.9 E2E), non-blocking O(1) epoll `httpbin_mh` server + 505-route parity harness, RFC conformance (`rfc_conformance` with structured RFC/CWE/OWASP ASVS 5.0/NIST SP 800-53/SSDF/ISO 29119 `--json` reporting & live UDP H3/WT tests, plus `24` synchronized official upstream corpora across `23` pinned fetches via `bench/verify/fetch_official_corpora.sh`), differential & unified stateful fuzzers (`difffuzz`, `sec_diff`, `fuzz_all`, `stateful_fuzz`; paired with `9` workspace libFuzzer targets in `fuzz/` + `1` in `marbhttp-header/fuzz/`), **70** Kani harnesses (`kani_proofs`, **104** total workspace-wide), **48** Rattle differential parity tests covering **847/847 (100%)** `#[total]` kernels (`rattle_differential`), protocol harness (`proto_harness` with live QUIC+TLS 1.3 HTTP/3 server via `--features h3-quic --h3-quic-server`), `ByteSink` `.text` monomorphization check (`bytesink_1sink`/`bytesink_3sinks`, `bench/verify/check_bytesink_bloat.sh`), security verification runner (`bench/verify/run_security_verify.sh`), and competitor comparisons (not a published library crate). |

See [SECURITY.md](SECURITY.md) for the workspace security architecture and each crate's `README.md` for API details and security contracts.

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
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
    Ok(())
}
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
| **Untrusted requests or responses** (default choice) | `marbhttp-header` (+ `marbhttp-body-secure`) | `span::parse_request_secure*`, `span::parse_response_secure*`, `SecureBodyDecoder::from_secure_outcome` | Full syntax + RFC 9112 framing (`1xx`/`204` reject CL/TE; `304` rejects TE and allows CL as representation metadata with `NoBody` framing), `Host`, target, `ConnectionSignals`, limits, and trailer policy. |
| **Standalone secure validation & typed headers** | `marbhttp-header-secure` | `validate_request_headers_strict`, `validate_response_headers`, `SecureConfig::new().with_*()`, `HeaderMap` / `HeaderMap::entry`, `content_disposition::ContentDisposition`, `cookie::SetCookie` | Zero dependencies; `HeaderMap` (`alloc`/`std`) with in-place `Entry` API, RFC 6266/8187 `Content-Disposition`, RFC 6265/6265bis `Cookie`/`Set-Cookie`, and `Span` header validation. |
| **Trusted full head parsing & multi-value lookup** (syntax-only) | `marbhttp-header` (+ `marbhttp-body`) | `span::parse_request`, `span::parse_response`, `span::Request::get_all` / `headers_all`, `BodyDecoder`, `decode_chunked_in_place`, `TrailerIter` | SIMD/SWAR full parse (`RequestN<N>` / `ResponseN<N>`); no framing security policy. |
| **Multipart, form, and SSE body streams** | `marbhttp-body-secure` (or `marbhttp-body`) | `SecureMultipartDecoder`, `SecureFormDecoder`, `SecureSseDecoder` (or `MultipartDecoder`, `FormDecoder`, `SseDecoder`) | Bounded streaming decoders/encoders for `multipart/form-data`, `application/x-www-form-urlencoded`, and WHATWG Server-Sent Events (`text/event-stream`). |
| **Outbound HTTP/1.1 body encoding** | `marbhttp-body` | `BodyEncoder`, `ChunkedEncoder`, `ClEncoder`, `encode_chunk`, `ByteSink` / `SliceSink` | Allocation-free `no_std` chunked and Content-Length wire encoders with trailer support. |
| **Lenient upstream responses** (opt-in syntax quirks) | `marbhttp-header` | `span::parse_response_with_config` with `SpanConfig::new().with_*()` | Default strict SIMD fast path; opt-in leniency only when enabled. |
| **Fragmented / streaming head reads** | `marbhttp-header` | `span::parse_request_resume`, `span::parse_request_secure_default_resume` (+ `ParseCursor`) | Resumable Normal or Secure parsing without rescanning completed lines. |
| **Head-only + 1–2 on-demand headers** (trusted) | `marbhttp-header` | `lazy::parse_head`, `lazy::get_header_checked` | Skips upfront header parsing; never use raw `get_header` for security framing. |
| **Drop-in strict `httparse`-style API** | `marbhttp-header` | `Request::parse`, `Response::parse`, `ParserConfig::parse_request` | Familiar `&str`/`&[u8]` `Header` slices and `Status::Partial` semantics. |
| **HTTP `Range` / `Content-Range` / `If-Range` parsing** | `marbhttp-header` | `range::parse_byte_ranges_into`, `range::resolve_byte_ranges_coalesced`, `range::parse_content_range`, `range::parse_if_range` | Zero-allocation `no_std` RFC 9110 §13.1.5 / §14.1.2 / §14.4 range parsers & formatters. |
| **HTTP/2 server & client, HPACK, opt-in Server Push, `1xx`, RFC 7838/8336/8441/9218, `h2c`** | `marbhttp-h2` | `H2Connection::new` / `new_client` / `with_seed`, `feed_frame_into`, `send_request` / `send_response` / `send_push_promise`, `send_altsvc`, `send_origin`, `send_priority_update`, `begin_graceful_shutdown` / `finish_graceful_shutdown`, `H2Error::scope`, `ByteSink` / `SliceSink` | `no_std` (+ `alloc`), `#![forbid(unsafe_code)]`, RFC 9113 / 7541 / 7838 / 8336 / 8441 / 9218 codec + opt-in Server Push (`enable_push = false` by default) + DoS guards + `marbhttp-header-secure` validation. |
| **HTTP/3 server & client, QPACK, Server Push, WebTransport, RFC 9218/9220/9297/9412, QUIC driver** | `marbhttp-h3` | `H3Connection::{new_established, new_client_established, send_origin, encode_priority_update, encode_graceful_goaway_initial}`, `H3Config::strict`, `H3TransportDriver`, `QuicTransport`, `encode_h3_datagram`, `ByteSink` / `SliceSink` | `no_std` (+ `alloc`), `#![forbid(unsafe_code)]`, RFC 9000 / 9114 / 9204 / 9218 / 9220 / 9297 / 9412 codec + Server Push + WebTransport + `marbhttp-header-secure` validation + zero-dep transport adapter. |

## Runnable Examples

Each protocol crate includes a self-contained runnable example:

```bash
cargo run --example parse_request -p marbhttp-header
cargo run --example validate_request -p marbhttp-header-secure
cargo run --example chunked_roundtrip -p marbhttp-body
cargo run --example secure_chunked -p marbhttp-body-secure
cargo run --example h2_roundtrip -p marbhttp-h2
cargo run --example h3_roundtrip -p marbhttp-h3
```

## Local Verification & Benchmarks

`.githooks/pre-commit` enforces blocking structural guardrails via `scripts/verify_guardrails.sh` alongside `no_std` (`--no-default-features`), `#![forbid(unsafe_code)]`, rustfmt, and Clippy checks:

- **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` in `marbhttp-*` or `bench`.
- **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across any of the 6 `marbhttp-*` library crates.
- **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`, and zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited cold/infallible sites.
- **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, or `axiom` (`"axioms"`) in any `.antt`, `.rt`, Bazel, `antt-project.json`, or `verification/` script file.

```bash
# Enable versioned repository Git hooks once per clone
# (.githooks/pre-commit runs the fast local gate: `scripts/verify_guardrails.sh --skip-rattle-diff --skip-offline-tests`,
#  workspace rustfmt check, and workspace Clippy;
#  .githooks/pre-push runs the full gate: `scripts/verify_guardrails.sh` (including Rattle differential + offline tests +
#  `ref/` standards), locked workspace + fuzz metadata, tracked `.rs` + fuzz fmt, split no_std/alloc/feature Clippy & tests,
#  debug + release tests, rfc_conformance, sec_diff, difffuzz, fuzz_all, proto_harness --self-test, warning-free rustdoc,
#  all 5 x86_64 SIMD tiers, `scripts/miri_verify.sh --check-targets`, optional Miri / tokio-quiche / AnTT / Rattle Bazel,
#  shell syntax checks, bench/competitors_ext offline tests, and locked fuzz fmt + check + Clippy)
git config core.hooksPath .githooks

# Run static structural, strict-provenance-zero, and panic-freedom guardrails
bash scripts/verify_guardrails.sh --strict-provenance-zero

# Run Rattle differential verification (847/847 #[total] kernels across 48 tests)
cargo test --release -p bench --test rattle_differential

# Verify locked Cargo metadata across workspace and fuzz crate
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null

# Verify rustfmt formatting across all workspace crates, tracked `.rs` files, and fuzz targets
cargo fmt --all -- --check
git ls-files --cached --others --exclude-standard '*.rs' | grep -v '^bench/competitors_ext/' | xargs rustfmt --config-path rustfmt.toml --edition 2024 --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs

# Run primary fast debug test entry point (workspace --lib --tests --bins + parallel per-crate doctests, <3s warm; shared by .githooks/pre-push and bench/verify/run_security_verify.sh) and release workspace suite
bash scripts/test_debug_fast.sh
cargo test --release --workspace --lib --tests --bins

# Run RFC conformance, differential fuzzing, smuggling parity, deterministic fuzzer, and protocol/QUIC harness checks
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test
# Optional live QUIC+TLS 1.3 HTTP/3 server & httpbin_mh E2E server:
# cargo run --release -p bench --features h3-quic --bin proto_harness -- --h3-quic-server 127.0.0.1:18443
# BIND=127.0.0.1:8080 cargo run --release -p bench --bin httpbin_mh

# Optional: fetch pinned official upstream corpora and run rfc_conformance against them
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora

# Build warning-free rustdoc across default, no_std, alloc, and pure-Rust H3 Quinn feature matrices
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn

# Verify no_std Clippy, unit tests, doctests, single-codec builds, alloc feature, H2 tokio-async, bench --all-features, and pure-Rust H3 Quinn adapters
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3 --lib --tests -- -D warnings
cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3
bash scripts/test_debug_fast.sh --doc-only --no-default-features
cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features --features deflate --lib --tests -p marbhttp-body
cargo test --no-default-features --features brotli --lib --tests -p marbhttp-body
cargo test --no-default-features --features zstd --lib --tests -p marbhttp-body
cargo test --no-default-features --features deflate --lib --tests -p marbhttp-body-secure
cargo test --no-default-features --features brotli --lib --tests -p marbhttp-body-secure
cargo test --no-default-features --features zstd --lib --tests -p marbhttp-body-secure
cargo clippy --no-deps -p marbhttp-h2 --features tokio-async --all-targets -- -D warnings
cargo test -p marbhttp-h2 --features tokio-async --lib --tests
cargo clippy --no-deps -p bench --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn --all-targets -- -D warnings
cargo test -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn --lib --tests

# Verify all 5 x86_64 SIMD tiers (scalar, x86-64-v2, x86-64-v3, non-BMI AVX2, AVX-512) + simd-tier-override
RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-scalar
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v2
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v3
RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-avx2-nobmi
RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2" cargo check -p marbhttp-header --all-targets --target-dir target/simd-avx512
RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --features simd-tier-override --tests --target-dir target/simd-override

# Verify Miri target resolution, shell syntax, standalone competitor rustfmt, and offline competitor harness & report tests
bash scripts/miri_verify.sh --check-targets
sh -n .githooks/pre-commit .githooks/pre-push
bash -n scripts/*.sh bench/verify/*.sh bench/competitors_ext/*.sh verification/antt/*.sh verification/rattle/*.sh
for s in bench/competitors_ext/test_*.sh; do bash "$s"; done
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
for f in $(git ls-files --cached --others --exclude-standard 'bench/competitors_ext/*.rs' 'bench/competitors_ext/**/*.rs'); do rustfmt --config-path rustfmt.toml --edition 2024 < "$f" | diff -u "$f" -; done

# Run Clippy with zero warnings across workspace, optional features, HTTP/3, and fuzz crate
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings

# Optional tool-gated HTTP/3 `tokio-quiche` transport-adapter Clippy & tests (requires cmake, clang, perl, and go)
cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings
cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests

# Optional nightly sanitizers & Miri (requires nightly toolchain + miri/rust-src components)
ASAN_OPTIONS=detect_leaks=0 RUSTFLAGS="-Zsanitizer=address -C target-cpu=native" cargo +nightly test --workspace
bash scripts/miri_verify.sh --quick

# Run microbenchmarks & E2E loopback benchmarks
cargo run --release --bin competitors -p bench
cargo run --release --bin allbench -p bench
cargo run --release --bin framingbench -p bench
cargo run --release --bin bodybench -p bench
cargo run --release --bin h2bench -p bench
cargo run --release --bin h3bench -p bench
cargo run --release --bin e2e_bench -p bench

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

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
