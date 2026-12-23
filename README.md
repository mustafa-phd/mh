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
| `marbhttp-h2` | Zero-dependency, `no_std`, `#![forbid(unsafe_code)]` HTTP/2 (RFC 9113), HPACK (RFC 7541), and h2c upgrade codec. |
| `marbhttp-h3` | Zero-dependency, `no_std`, `#![forbid(unsafe_code)]` HTTP/3 (RFC 9114), QPACK (RFC 9204), and QUIC packet/lifecycle codec. |
| `bench` | Workspace benchmark harnesses, differential fuzzers, and competitor comparisons (not a published library crate). |

See each crate's `README.md` for API details and security contracts.

## Quickstart

Add the crates you need (for untrusted traffic, pair `marbhttp-header` with `marbhttp-body-secure`; add `default-features = false` for `no_std`):

```toml
[dependencies]
marbhttp-header = "0.1"
marbhttp-body-secure = "0.1"
# Optional: marbhttp-header-secure = "0.1" (standalone validator), marbhttp-body = "0.1" (trusted syntax-level body decoder)
```

End-to-end secure request head + chunked body decode:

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
| **HTTP/2 frames, HPACK & h2c upgrade** | `marbhttp-h2` | `parse_frame`, `HpackDecoder`, `H2Connection`, `validate_h2_request` | `no_std`, `#![forbid(unsafe_code)]`, RFC 9113 / RFC 7541 codec + secure header validation. |
| **HTTP/3 frames, QPACK & QUIC headers** | `marbhttp-h3` | `parse_h3_frame`, `QpackDecoder`, `H3Connection`, `QuicLifecycle` | `no_std`, `#![forbid(unsafe_code)]`, RFC 9114 / RFC 9204 / RFC 9000 codec + transport adapter. |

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

# Run compiler-verified rustdoc doc-tests across all 6 library crates
cargo test --workspace --doc

# Verify no_std compilation and unit tests across all 6 library crates
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3

# Run Clippy with zero warnings across all workspace crates, targets, and fuzz crate
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings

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
