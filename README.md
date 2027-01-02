# marbhttp (`mh`)

High-performance, zero-dependency HTTP/1.x, HTTP/2, and HTTP/3 parsing, security validation, and body decoding
workspace in Rust (`112` library `src/*.rs` files / `123,712` LOC across `6` library crates; `305` tracked `*.rs`
files / `266,795` LOC total at `HEAD` `fb9fb223`).

- **MSRV**: Rust 1.89 (AVX-512 intrinsics in `marbhttp-header` stabilized in 1.89)
- **`no_std`**: all 6 library crates support `--no-default-features` (`no_std`: pure alloc-free for the 4 HTTP/1.x
  crates; `no_std` + `alloc` for `marbhttp-h2` and `marbhttp-h3`)
- **Zero third-party runtime dependencies** across all 6 library crates (optional `tokio-async` in `marbhttp-h2`
  and optional `tokio-quiche`, `quinn-proto`, `quinn-proto-ring`, and `quinn` features in `marbhttp-h3` are opt-in
  and off by default)
- **`#![forbid(unsafe_code)]`** in `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`,
  `marbhttp-h2`, and `marbhttp-h3`

## Workspace Crates

| Crate | `src/` LOC | Role & Key Features |
|---|---:|---|
| `marbhttp-header` | `10,771` (`15` files) | HTTP/1.x parser (`Request`/`Response`, `span`, `lazy`, batch), modular SIMD (`safe_plan` + 7 `simd/*`), `InitBuf`/`RestoreGuard`, `40` Kani proofs, `9,530` non-Kani LOC |
| `marbhttp-header-secure` | `48,024` (`52` files) | Zero-dep `#![forbid(unsafe_code)]` foundation: RFC 9110/9112 framing, `HeaderMap`, `http1_encode`, `cache`/`cond`/`media`/`uri`/`range`/`sig_crypto`/WT/MASQUE/OHTTP |
| `marbhttp-body` | `30,266` (`12` files) | HTTP/1.1 framing (`Content-Length`/chunked/close), `Body` trait, vectored `multipart`/`form`/`sse`/`ndjson`, `deflate`/`brotli`/`zstd` + `dcb`/`dcz`, `transcode`, `digest` |
| `marbhttp-body-secure` | `2,734` (`6` files) | Fail-closed wrappers over `marbhttp-body` (bomb/ratio/window/depth guards with independent `deflate`/`brotli`/`zstd` flags, `BodyTimeoutGuard`, constant-time `digest`) |
| `marbhttp-h2` | `12,928` (`16` files) | Pure-safe `no_std`+`alloc` HTTP/2 (RFC 9113), HPACK (`2,339` LOC), `FrameSegments`, Early-Data, WT, `PRIORITY_UPDATE`, `h2c`, opt-in `tokio-async` |
| `marbhttp-h3` | `18,989` (`11` files) | Pure-safe `no_std`+`alloc` HTTP/3 (RFC 9114), QPACK (`4,905` LOC), Early-Data/0-RTT, MASQUE, WT, RFC 9368 CVN, GSO/GRO, opt-in `quinn*`/`tokio-quiche` |
| `bench` | `publish = false` | `13` bins (`allbench`, `rfc_conformance` w/ `27` corpora, `httpbin_mh`, `proto_harness`), `96` Kani (`136` total), `220` Rattle diff tests (`2,689/2,689` kernels) |

`marbhttp-header-secure` feature flags: `default = ["std", "proto-h2-h3", "crypto", "extensions", "pool"]`, with
decoupled `alloc = []`, `std = ["alloc"]`, `proto-h2-h3 = []`, `crypto = []`, `extensions = []`, and
`pool = ["proto-h2-h3"]`. Formal verification (`verification/`): `2,867` AnTT specs, `2,689` `#[total]` kernels,
`4,758` verified Rust citations, and `52.36%` `dedup_exec` (`61,783 / 117,995` LOC), paired with `10` libFuzzer
targets (`9` in `fuzz/` + `1` in `marbhttp-header/fuzz/`).

See [SECURITY.md](SECURITY.md) for the workspace security architecture,
[TECH_AND_STANDARDS.md](TECH_AND_STANDARDS.md) for the complete inventory of technologies, standards,
verification tools, corpora, and competitors, [ref/README.md](ref/README.md) for the complete technical
reference suite, and each crate's `README.md` for API details and security contracts.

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

| Scenario | Crate(s) | Entry Point(s) | Notes |
|---|---|---|---|
| **Untrusted HTTP/1.x** (default) | `marbhttp-header` + `body-secure` | `parse_request_secure*`, `SecureBodyDecoder` | RFC 9112 framing, `Host`, target, limits, trailer policy |
| **Standalone validation & headers** | `marbhttp-header-secure` | `validate_*`, `SecureConfig`, `HeaderMap` | Zero deps; decoupled `alloc = []` + modular features |
| **Trusted syntax-only parse** | `marbhttp-header` + `body` | `span::parse_request`, `BodyDecoder` | SIMD/SWAR full parse; no framing security policy |
| **Multipart, form, SSE streams** | `marbhttp-body-secure` / `body` | `SecureMultipartDecoder`, `SecureSseDecoder` | Bounded streaming decoders & vectored encoders |
| **Outbound HTTP/1.1 body encode** | `marbhttp-body` | `BodyEncoder`, `ChunkedEncoder`, `ByteSink` | Allocation-free `no_std` chunked/CL wire encoders |
| **Lenient upstream responses** | `marbhttp-header` | `span::parse_response_with_config` | Strict SIMD default; opt-in `SpanConfig` leniency |
| **Fragmented head reads** | `marbhttp-header` | `parse_request*_resume` + `ParseCursor` | Resumable Normal or Secure parse without rescanning |
| **Head-only + on-demand lookup** | `marbhttp-header` | `lazy::parse_head`, `get_header_checked` | Skips upfront parse; use `_checked` for security |
| **Drop-in `httparse`-style API** | `marbhttp-header` | `Request::parse`, `Response::parse` | `&str`/`&[u8]` `Header` slices & `Status::Partial` |
| **HTTP `Range` / `Content-Range`** | `marbhttp-header` | `range::parse_byte_ranges_into`, `resolve_*` | Zero-alloc `no_std` RFC 9110 §14 range codecs |
| **HTTP/2 server/client & `h2c`** | `marbhttp-h2` | `H2Connection`, `PriorityScheduler` | `no_std`+`alloc`, RFC 9113/7541/8441/9218, DoS guards |
| **HTTP/3 server/client & QUIC** | `marbhttp-h3` | `H3Connection`, `H3TransportDriver` | `no_std`+`alloc`, RFC 9000/9114/9204/9220/9297/9412 |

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

`.githooks/pre-commit` enforces blocking structural guardrails via `mh_check_standards_docs pre-commit` and
`bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` alongside `no_std`
(`--no-default-features`), `#![forbid(unsafe_code)]`, rustfmt, and Clippy feature-matrix checks:

- **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` in `marbhttp-*` or `bench`.
- **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across the 6 library crates.
- **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`, and
  zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited sites.
- **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, or `axiom`
  (`"axioms"`) in any `.antt`, `.rt`, Bazel, `antt-project.json`, or `verification/` script file.

```bash
# Enable versioned repository Git hooks once per clone:
# - `.githooks/pre-commit` runs `mh_check_standards_docs pre-commit` and
#   `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`
#   (static/formal/Kani/standards guardrails, rattle_differential, lockfiles, rustfmt, and Clippy matrix).
# - `.githooks/pre-push` runs the full release/debug, conformance, fuzz, rustdoc, no_std/alloc/codec,
#   5-tier SIMD, aarch64, Miri, optional Kani/tokio-quiche, competitor, and fuzz-crate verification suite.
git config core.hooksPath .githooks

# Run static structural, strict-provenance-zero, and formal/Kani guardrails
bash scripts/verify_guardrails.sh --strict-provenance-zero

# Run Rattle differential verification (220/220 tests covering 2,689/2,689 #[total] kernels)
cargo test --release -p bench --test rattle_differential

# Verify locked Cargo metadata across workspace and both fuzz crates
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null

# Verify rustfmt formatting across all workspace crates, tracked `.rs` files, and fuzz targets
cargo fmt --all -- --check
git ls-files --cached --others --exclude-standard '*.rs' | grep -v '^bench/competitors_ext/' | xargs rustfmt --config-path rustfmt.toml --edition 2024 --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
rustfmt --config-path rustfmt.toml --edition 2024 --check fuzz/fuzz_targets/*.rs

# Run fast debug tests (+ parallel doctests, <3s warm) and release workspace suite
bash scripts/test_debug_fast.sh
cargo test --release --workspace --lib --tests --bins

# Run RFC conformance, differential fuzzing, smuggling parity, deterministic fuzzer, and QUIC harness
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test

# Optional: fetch pinned official upstream corpora (27 synchronized corpora) and run rfc_conformance
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora

# Build warning-free rustdoc across default, no_std, alloc, and pure-Rust H3 Quinn feature matrices
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn

# Verify no_std Clippy, unit tests, doctests, single-codec builds, alloc, H2 tokio-async, and H3 Quinn
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --lib --tests -- -D warnings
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

# Verify Miri target resolution, shell syntax, standalone competitor rustfmt, and offline competitor tests
bash scripts/miri_verify.sh --check-targets
sh -n .githooks/pre-commit .githooks/pre-push scripts/_compliance_common.sh
bash -n scripts/*.sh bench/verify/*.sh bench/competitors_ext/*.sh verification/antt/*.sh verification/rattle/*.sh
for s in bench/competitors_ext/test_*.sh; do bash "$s"; done
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
for f in $(git ls-files --cached --others --exclude-standard 'bench/competitors_ext/*.rs' 'bench/competitors_ext/**/*.rs'); do rustfmt --config-path rustfmt.toml --edition 2024 < "$f" | diff -u "$f" -; done

# Run Clippy with zero warnings across workspace, optional features, HTTP/3, and both fuzz crates
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir target/root-fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir target/root-fuzz --all-targets -- -D warnings

# Optional tool-gated HTTP/3 `tokio-quiche` Clippy & tests (requires cmake, clang, perl, go)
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
