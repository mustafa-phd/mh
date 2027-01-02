# Security Certifications, CWEs, Cryptographic Hygiene & Testing Standards

Code-grounded mapping of **OWASP ASVS 5.0**, **OWASP API Security Top 10**, **CWE Top-25 & HTTP-specific CWEs (`CWE-20`, `CWE-113`, `CWE-208`, `CWE-400`, `CWE-409`, `CWE-444`, `CWE-770`)**, **NIST SP 800-53 Rev. 5 / SSDF (SP 800-218 v1.1)**, **FIPS 140-3** cryptographic & constant-time boundaries, and **ISO/IEC/IEEE 29119** software testing standards to exact `marbhttp-*` invariants, formal proofs (`Kani`, `Miri`, Stage 1 `AnTT`, Stage 2 `Rattle`), and automated verification gates. See [`compliance-traceability.md`](./compliance-traceability.md) for the machine-readable compliance JSON schema.

---

## 1. Threat-Model Boundary (Mandatory Entry Points)

`mustafa-phd/mh` separates **syntax-only** parsing from **untrusted-traffic security enforcement** (see `SECURITY.md`):

| Layer | Untrusted-Traffic Entry Point (MUST use on network boundaries) | Syntax-Only / Trusted Entry Point (NEVER use alone on untrusted input) |
|---|---|---|
| HTTP/1.x Head | `marbhttp_header::span::parse_request_secure*`, `parse_response_secure*`, or `marbhttp_header_secure::{validate_request_headers_strict, validate_response_headers}` | `marbhttp_header::span::parse_request`, `lazy::parse_head` |
| HTTP/1.x Body & Trailers | `marbhttp_body_secure::{SecureBodyDecoder, SecureMultipartDecoder, SecureFormDecoder, SecureSseDecoder, SecureDecompressionConfig, SecureTranscodeConfig, BodyTimeoutGuard, DigestVerifier}` | `marbhttp_body::{BodyDecoder, MultipartDecoder, FormDecoder, SseDecoder}` |
| HTTP/2 | `marbhttp_h2::{H2Connection, H2Connection::with_seed, H2Config::secure, HpackDecoder, PriorityScheduler}` | Raw `parse_frame` without `H2Connection` state machine |
| HTTP/3 & QUIC | `marbhttp_h3::{H3Connection, H3Connection::with_seed_established, H3Config::strict, QpackDecoder, H3TransportDriver}` | Raw `parse_h3_frame` without `H3Connection` state machine |

---

## 2. CWE Threat Mapping

### 2.1 CWE-444: Inconsistent Interpretation of HTTP Requests/Responses (HTTP Request/Response Smuggling)

| Attack Vector | `marbhttp-*` Enforcement & Exact Symbols | Formal & Differential Verification |
|---|---|---|
| **CL.TE / TE.CL / TE.TE desync** | `marbhttp-header-secure/src/validate.rs` rejects any message containing both `Content-Length` and `Transfer-Encoding`, rejects duplicate differing `Content-Length`, rejects `Transfer-Encoding` where `chunked` is not the final coding, and rejects `obs-fold` continuation lines. | `verification/antt/src/AntiSmuggling.antt`, `verification/rattle/anti_smuggling_contracts/src/lib.rt` (`validate_cl_te_exclusive`, `validate_te_final_chunked`, `validate_te_list_summary`), `bench/src/kani_proofs.rs` (`kani_anti_smuggling_framing_state_bounds`, `kani_te_list_and_obs_fold_rejection`), `bench/src/bin/sec_diff.rs`, `narfindustries/http-garden` corpus in `rfc_conformance`. |
| **Bare CR / Bare LF / Whitespace before `:`** | Strict RFC 9112 CRLF enforcement in `marbhttp-header/src/span.rs` & `marbhttp-header-secure/src/validate.rs`; rejects `name : value` and bare `\r`/`\n` in request-line, header names, and values. | `bench/src/bin/rfc_conformance.rs` (`bare_lf_req_line`, `bare_cr_req_line`, `bare_cr_in_val`, `obs_fold_sp`, `obs_fold_htab`), `bench/src/bin/difffuzz.rs`. |
| **Status-code body smuggling (`1xx`, `204`, `304`)** | `marbhttp-header-secure/src/validate.rs` rejects `CL`/`TE` on `1xx`/`204`, rejects `TE` on `304`, and forces `NoBody` framing on `304` while preserving `CL` as representation metadata. | `verification/rattle/anti_smuggling_contracts/src/lib.rt` (`validate_response_status_body`). |
| **Host / Authority / Target confusion** | Requires single valid `Host` in HTTP/1.1 requests; `marbhttp-header-secure/src/uri.rs` rejects backslash confusion (`http://evil.com\@good.com/`), double `@`, NUL/`%00`, port overflow (`> 65535`), and path traversal above root (`normalize_path`). | `verification/rattle/uri_range_contracts/src/lib.rt`, `bench/src/kani_proofs.rs` (`kani_uri_builder_resolver_and_encoding_bounds`), `wpt-url/urltestdata.json`. |
| **H2 / H3 → H1 downgrade smuggling** | `marbhttp-h2` (`validate_h2_request`/`validate_h2_response`) and `marbhttp-h3` (`validate_h3_request`/`validate_h3_response`) reject uppercase field names, connection-specific headers (`connection`, `transfer-encoding`, `upgrade`, non-`trailers` `te`), invalid `:authority`/`Host` mismatches, and CRLF/NUL inside HPACK/QPACK decoded values. | `bench/src/bin/rfc_conformance.rs` (`run_rfc9113_h2spec_hpack`, `run_rfc9114_h3spec_qpack`), `bench/src/bin/sec_diff.rs`. |
| **Chunked body & trailer smuggling** | `marbhttp-body-secure/src/lib.rs` (`SecureBodyDecoder`, `TrailerAllowlist`) rejects forbidden RFC 9110 §6.5.1 trailers, invalid chunk extensions, hex size overflow, and split-boundary discrepancies. | `verification/rattle/chunked_body_contracts/src/lib.rt`, `bench/src/kani_proofs.rs` (`kani_chunk_size_hex_overflow_boundary`, `kani_chunk_ext_validation_bounds`, `kani_secure_chunked_state_and_split_equiv`). |

### 2.2 CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers (HTTP Response Splitting / Header Injection)

| Attack Vector | `marbhttp-*` Enforcement & Exact Symbols | Verification |
|---|---|---|
| **Outbound header / map insertion** | `marbhttp-header-secure/src/{header_map.rs, typed.rs, http1_encode.rs}` validates header names (`tchar`) and values (no `\r`, `\n`, `\0`, or invalid CTLs) atomically on insertion (`HeaderMap`, `HeaderMap::entry`, `TypedHeader`). | `bench/src/kani_proofs.rs` (`kani_header_map_bounds`, `kani_typed_header_bounds`), `sec_diff`. |
| **Cookie / Content-Disposition / Redirect / CORS / CSP injection** | `marbhttp-header-secure/src/{cookie.rs, content_disposition.rs, redirect.rs, cors.rs, csp.rs, browser_sec.rs}` rejects CTLs/CRLF in `Set-Cookie`, `Content-Disposition` filenames, redirect targets, and security header values. | `verification/antt/src/{CookieBinaryHttpArena.antt, WebSecurityCache.antt}`, `bench/src/kani_proofs.rs` (`kani_browser_sec_and_cookie_jar_bounds`, `kani_websocket_browser_sec_and_cors_policy_bounds`, `kani_wave90_94_redirect_cdn_baggage_digest_bounds`). |
| **Hop-by-hop header smuggling** | `marbhttp-header-secure/src/head.rs::sanitize_hop_by_hop` strips RFC 9110 §7.6.1 hop-by-hop headers and headers nominated in `Connection` before forwarding. | Unit/integration tests in `marbhttp-header-secure/tests/` + `sec_diff`. |

### 2.3 CWE-400, CWE-409 & CWE-770: Uncontrolled Resource Consumption (Decompression Bombs, HashDoS, Rapid Reset, Slowloris)

| DoS Class (CWE) | `marbhttp-*` Defense & Exact Symbols | Formal & Dynamic Verification |
|---|---|---|
| **Decompression Bombs (`CWE-409`)** (Gzip / Deflate / Zlib / Brotli / Zstd) | `marbhttp-body/src/codec.rs::DecompressionGuard` & `marbhttp-body-secure/src/lib.rs::{SecureDecompressionConfig, SecureTranscodeConfig, SecureContentTranscoder}` enforce absolute output byte caps, max expansion ratio, Zstd/Brotli sliding-window caps (`DEFAULT_MAX_ZSTD_WINDOW_BYTES`, `DEFAULT_MAX_BROTLI_WINDOW_BYTES`), Gzip header caps, and content-encoding stack depth bounds. | `verification/antt/src/BodyDecompression.antt`, `verification/rattle/body_decompression_contracts/src/lib.rt`, `marbhttp-body-secure/tests/cases/{decompression_policy.rs, secure_transcode.rs}`, `bench/src/kani_proofs.rs` (`kani_decompression_guard_bounds`, `kani_zstd_decoder_header_and_window_bounds`, `kani_content_encoding_decoder_bounds`). |
| **HashDoS (`CWE-400` / `CWE-770`)** | Keyed hashing (`KeyValTable<V>` in `marbhttp-header-secure/src/arena.rs`) with OS-derived `RandomState` under `std` and explicit CSPRNG `with_seed(seed: u64)` constructors under `no_std` across `HeaderMap::with_seed`, `MultipartConstraints::with_seed`, `H2Connection::with_seed`, `HpackDecoder::with_seed`, `HpackEncoder::with_seed`, `PriorityScheduler::with_seed`, `H3Connection::with_seed`, `QpackDecoder::with_seed`, and `QpackEncoder::with_seed`. | `scripts/verify_guardrails.sh`, `no_std` + `alloc` test matrices. |
| **HTTP/2 Rapid Reset (`CVE-2023-44487`, `CWE-400`) & Control/CONTINUATION Floods** | `marbhttp-h2/src/conn/` & `lifecycle.rs` enforce configurable limits on `RST_STREAM` rate (`max_local_reset_streams`, token-bucket peer reset tracking), `CONTINUATION` frame counts, control-frame floods, PING keepalive strike timeouts, max concurrent streams, and header list size. | `verification/antt/src/Http2StateMachine.antt`, `verification/rattle/http2_contracts/src/lib.rt` (`record_peer_reset_count`, `h2_stream_cap_admit`), `bench/src/kani_proofs.rs` (`kani_h2_ping_strikes_and_extensions_bounds`), `bench/src/bin/h2bench.rs` (`STRESS_RESET_ITERS`). |
| **HTTP/3 / QPACK / QUIC Amplification & Blocked-Stream Exhaustion (`CWE-400` / `CWE-770`)** | `marbhttp-h3/src/{conn.rs, qpack.rs, quic.rs, quinn_async.rs}` enforces QUIC Initial 1200-byte minimum, 3x anti-amplification budget, `max_concurrent_streams == 0` rejection, QPACK dynamic table capacity & `qpack_blocked_streams` caps, uni-stream DoS caps, and bounded WT/datagram sizes. | `verification/antt/src/{Http3Quic.antt, H3TransportQuic.antt}`, `verification/rattle/http3_quic_contracts/src/lib.rt`, `marbhttp-h3/tests/cases/{conn.rs, push_wt_capsules.rs, quinn_async.rs}`, `bench/src/kani_proofs.rs` (`kani_stateful_qpack_bounds`, `kani_adversarial_hpack_qpack_wire_bounds`). |
| **Chunk-Extension / Trailer / Multipart / Header-Count Exhaustion (`CWE-400`)** | `SecureConfig` header count & total byte caps; `SecureBodyConfig` cumulative chunk-extension (`with_max_total_ext_bytes`) and trailer byte budgets (`with_max_total_trailer_bytes`); `MultipartConstraints` per-field count/size/allowlist bounds. | `verification/rattle/{chunked_body_contracts, multipart_contracts}/src/lib.rt`, `bench/src/kani_proofs.rs` (`kani_header_span_max_total_no_overflow`, `kani_body_combinators_and_multipart_bounds`). |
| **Slow-Body / Slowloris DoS (`CWE-400`)** | `marbhttp-body-secure/src/timeout.rs` (`BodyTimeoutGuard`, `TimeoutBody`, `SecureTimeoutConfig`, `std` `TimeoutReader` / `StdMonotonicClock`) enforces minimum byte throughput and total/idle deadlines. | `verification/antt/src/DigestTimeoutStreaming.antt`, `verification/rattle/digest_timeout_streaming_contracts/src/lib.rt`, `bench/src/kani_proofs.rs` (`kani_body_timeout_guard_bounds`). |
| **Panic / Crash DoS on Malformed Wire Input (`CWE-20` / `CWE-755`)** | `scripts/verify_guardrails.sh` enforces 0 `.unwrap()`, `todo!(`, `unimplemented!(` in `marbhttp-*/src/` and 0 `.expect(`, `panic!(`, `unreachable!(` across all audited hot parser/decoder/encoder files. | `scripts/verify_guardrails.sh`, `bench/src/bin/{difffuzz.rs, fuzz_all.rs}`, `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs`. |

### 2.4 CWE-20 (Improper Input Validation) & CWE-208 (Observable Timing Discrepancy)

| CWE | `marbhttp-*` Defense & Exact Symbols | Verification |
|---|---|---|
| **CWE-20 — Improper Input Validation** | Strict ABNF/RFC grammar validation across all untrusted entry points: `validate_request_headers_strict`, `validate_response_headers`, `uri::parse_target_bytes` + `normalize_path` (rejects `%00`, path traversal, port overflow, userinfo confusion), `parse_set_cookie_strict`, `http_sig` single-pass parse validation, `binary_http::validate_{request,response,trailers}`, and `SecureBodyDecoder`. | `bench/src/bin/{rfc_conformance.rs, sec_diff.rs, difffuzz.rs, fuzz_all.rs}`, `verification/rattle/{uri_range_contracts, header_secure_auth_sig_contracts, web_security_cache_contracts}/src/lib.rt`, `bench/src/kani_proofs.rs` + `marbhttp-header/src/kani_proofs.rs`. |
| **CWE-208 — Observable Timing Discrepancy** | `marbhttp-body-secure/src/digest.rs::constant_time_eq` (bitwise XOR accumulator for RFC 9530 SHA-256/SHA-512 verification), `marbhttp-header-secure/src/sig_crypto.rs` (constant-time HMAC/Ed25519 verification), and `marbhttp-header-secure/src/base64.rs` (`ct_val`, `ct_enc`, `decode_standard_ct` constant-time Base64 for Basic auth & secrets). | `marbhttp-body-secure/tests/cases/digest_verify.rs`, `verification/rattle/digest_timeout_streaming_contracts/src/lib.rt` (`constant_time_eq_slice`), `marbhttp-header-secure/tests/cases/cors_forwarded_auth.rs`. |

---

## 3. OWASP ASVS & OWASP API Security Top 10 Mapping

### 3.1 OWASP ASVS 5.0 Protocol-Layer Controls

| ASVS 5.0 Control | Requirement Summary | `marbhttp-*` Mechanism | Scope Boundary |
|---|---|---|---|
| **`V1.2.6` / `V4.2.1` / `V4.2.2` — Output Encoding & HTTP Message Framing** | Neutralize CRLF/header injection, reject `CL`/`TE` smuggling & `obs-fold`, validate structured fields, integrity digests, and RFC 9421 signatures | `marbhttp-header-secure/src/{validate.rs, header_map.rs, http1_encode.rs, priority.rs, digest.rs, http_sig.rs}`, `marbhttp-body-secure/src/{lib.rs, digest.rs}` | Application schema validation (JSON/SQL/business rules) sits above `marbhttp-*`. |
| **`V2.2.1` — Strict Input Validation** | Reject malformed HTTP requests, duplicate/conflicting framing headers, path traversal, and disallowed media types | `marbhttp-header-secure/src/{validate.rs, uri.rs, media.rs}` (with `media` re-exported by `marbhttp-header/src/media.rs`), `marbhttp-body-secure/src/{lib.rs, multipart.rs, form.rs}` | Application-level semantic validation sits above `marbhttp-*`. |
| **`V3.3.1` / `V3.3.2` — Cookie-Based Session Security** | Enforce `Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-` cookie prefix invariants, and `Partitioned` (CHIPS) | `marbhttp-header-secure/src/cookie.rs` (`SetCookie`, `CookieJar`) | Session token generation/rotation is application-layer. |
| **`V3.4.1` / `V3.4.2` / `V4.1.1` — Browser Security, CORS & MIME Hygiene** | Enforce HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Cross-Origin-*`, CORS allowlist validation, and strict RFC 9110 media-type parsing | `marbhttp-header-secure/src/{hsts.rs, csp.rs, browser_sec.rs, cors.rs, origin.rs, media.rs}` (with `media` re-exported by `marbhttp-header/src/media.rs`) | Policy choices (e.g., CSP directives) are configured by the application; codecs guarantee syntactically valid, injection-free serialization. |
| **`V11.4.1` / `V11.5.1` — Cryptographic Integrity & Signature Verification** | Constant-time SHA-256/512 digest verification (RFC 9530) and pure-Rust HMAC-SHA256/512 + Ed25519 signing/verification (RFC 9421) | `marbhttp-header-secure/src/{sig_crypto.rs, http_sig.rs, digest.rs}`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs` | RSA-PSS / ECDSA / JWT / OAuth2 verification remain delegated to caller crypto backends. |
| **`V13.4.1` / `V14.2.2` — SSRF-Resistant URI Parsing & Cache Privacy** | Strict RFC 3986 URI/authority parsing, redirect header stripping, and RFC 9111 / RFC 9213 shared-cache freshness/privacy directives | `marbhttp-header-secure/src/{uri.rs, redirect.rs, cdn_cache.rs, cache.rs}` (with `cache` re-exported by `marbhttp-header/src/cache.rs`) | Egress CIDR blocklists and DNS rebinding checks belong in the HTTP client/resolver. |
| **`V15.2.3` / `V15.3.1` — Memory Safety, Panic-Freedom & DoS Bounds** | Bound request head size, header count, body length, decompression expansion, concurrent H2/H3 streams, slow-body timeouts, and enforce `#![forbid(unsafe_code)]` + Miri/Kani/AnTT/Rattle verification | `SecureConfig`, `SecureBodyConfig`, `SecureDecompressionConfig`, `SecureTimeoutConfig`, `H2Config`, `H3Config`, `scripts/verify_guardrails.sh`, `scripts/miri_verify.sh` | Network-layer rate limiting / IP bans sit in the server/edge layer. |

### 3.2 OWASP API Security Top 10 (2023) — Protocol-Layer Coverage

| Risk | Protocol-Layer Mitigation in `mustafa-phd/mh` | Out-of-Scope (Application Layer) |
|---|---|---|
| **API4:2023 — Unrestricted Resource Consumption** | Bounded head/body/chunk-ext/trailer/multipart/SSE/NDJSON/decompression/H2-stream/H3-QPACK limits + `BodyTimeoutGuard` (`marbhttp-header-secure`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`). | Per-tenant quotas, billing, database query caps. |
| **API7:2023 — Server Side Request Forgery (SSRF)** | Strict RFC 3986 URI/authority parsing (`uri.rs`), rejecting backslash/userinfo confusion and port overflow, plus redirect validation (`redirect.rs`). | Egress IP CIDR blocklists (RFC 1918 / link-local / IMDS) and DNS rebinding checks belong in the HTTP client/resolver. |
| **API8:2023 — Security Misconfiguration** | Secure-by-default `browser_sec` defaults, `H2Config` disabling Server Push by default (`enable_push = false`), strict `cors.rs` origin checks, `sanitize_hop_by_hop`, `ZeroRttPolicy` rejecting unsafe 0-RTT methods with `425 Too Early`. | Deployment TLS cipher configuration, cloud IAM, debug endpoints. |
| **API2:2023 / API3:2023 / API9:2023** | `auth.rs` zeroizing credential scratch buffers (`ZeroizeBuf`), `http_sig.rs` RFC 9421 canonicalization, `digest.rs` constant-time digest verification. | AuthN/AuthZ logic, object-level access control (BOLA/BOPLA), API inventory. |

---

## 4. NIST SP 800-53 / SSDF (SP 800-218) & FIPS 140-3 Controls

### 4.1 NIST SP 800-53 Rev. 5 & NIST SSDF (SP 800-218) Alignment

| Framework Control | Requirement | Concrete `mustafa-phd/mh` Enforcement |
|---|---|---|
| **NIST SP 800-53 `SI-10`** (Information Input Validation) | Validate syntax and semantics of all protocol inputs before processing | `marbhttp-header-secure/src/{validate.rs, uri.rs, binary_http.rs}`, `marbhttp-body-secure/src/lib.rs`, `rfc_conformance`, `sec_diff`, `difffuzz` |
| **NIST SP 800-53 `SC-5`** (Denial-of-Service Protection) | Bound memory, CPU, stream concurrency, decompression ratios, and slow-read rates | `SecureConfig`, `SecureBodyConfig`, `SecureDecompressionConfig`, `BodyTimeoutGuard`, `H2Config` (rapid-reset & control-frame limits), `H3Config` (anti-amplification & blocked-stream caps) |
| **NIST SP 800-53 `SI-16` / `SC-13`** (Memory Protection & Cryptographic Protection) | Eliminate memory-safety UB and isolate cryptographic boundaries | `#![forbid(unsafe_code)]` on 5/6 crates, Miri `-Zmiri-strict-provenance` on `marbhttp-header`, zero-dep FIPS 180-4 SHA-256/512, delegated TLS/QUIC AEAD |
| **NIST SSDF `PW.4` / `PW.6` / `PW.7` / `PW.8`** (Zero-Dep Supply Chain, Compiler Hardening, Code Review & Automated Testing) | Minimize third-party attack surface, enforce compiler/linter gates, and automate fuzzing & formal verification | Zero external runtime deps on all 6 library crates; locked `Cargo.lock` (`cargo metadata --locked`); `.githooks/pre-commit` & `.githooks/pre-push` running `-D warnings` Clippy/rustdoc, `verify_guardrails.sh`, `miri_verify.sh`, `kani_proofs`, `rattle_differential`, `difffuzz`, `fuzz_all` |

### 4.2 FIPS 140-3 Cryptographic, RNG & Side-Channel Boundaries

`mustafa-phd/mh` maintains **zero third-party runtime dependencies** across all 6 library crates. Its cryptographic and RNG posture follows strict separation of concerns:

1. **Keyed Hash Seeding & `no_std` CSPRNG Contract (NIST SP 800-90A/B/C)**:
   - Under `std`, hash tables (`HeaderMap`, `MultipartConstraints`, `H2Connection`, `HpackDecoder`/`HpackEncoder`, `PriorityScheduler`, `H3Connection`, `QpackDecoder`/`QpackEncoder`) draw per-instance seeds from `std::collections::hash_map::RandomState` (OS-seeded SipHash).
   - Under `no_std` + `alloc` (where no OS RNG is available), **untrusted deployments MUST pass a hardware/OS CSPRNG-derived 64-bit seed** via the `with_seed(seed: u64)` constructors (documented across `marbhttp-header-secure/src/header_map.rs`, `marbhttp-body/src/multipart.rs`, `marbhttp-h2/src/conn/mod.rs`, `marbhttp-h3/src/conn.rs`).
   - **Multipart boundary entropy**: `RandomBoundaryEncoder` (`marbhttp-body/src/multipart.rs`) derives a 60-hex-char boundary from `RandomState` (128-bit SipHash entropy) by default, and provides `from_random_bytes` for callers supplying full 240-bit FIPS/CSPRNG entropy.
2. **Constant-Time Comparison (FIPS 140-3 / Timing Side-Channel Hygiene)**:
   - `marbhttp-body-secure/src/digest.rs::constant_time_eq(a: &[u8], b: &[u8]) -> bool` performs constant-time byte-slice comparison for RFC 9530 `Content-Digest` / `Repr-Digest` verification (`DigestVerifier`, `VerifyDigestBody`).
   - **Gap / Audit Note**: Any future credential/token/HMAC comparison helpers added to `marbhttp-header-secure/src/auth.rs` MUST reuse a constant-time equality primitive rather than `==` on slices.
3. **Memory Zeroization**:
   - `marbhttp-header-secure/src/auth.rs` defines `zeroize_bytes(buf: &mut [u8])` and RAII `ZeroizeBuf<const N: usize>` (with `Drop` zeroization) to scrub Basic-auth credential scratch buffers before stack/slice release.
   - Because `marbhttp-header-secure` enforces `#![forbid(unsafe_code)]`, `zeroize_bytes` cannot call `core::ptr::write_volatile`; deployments requiring FIPS 140-3 zeroization certification against aggressive compiler dead-store elimination should pair `marbhttp-*` with a dedicated audited crypto/zeroization crate at the application boundary.
4. **Pure-Rust FIPS-Approved Hash Algorithms, Built-In RFC 9421 Crypto & Delegated TLS/QUIC AEAD**:
   - `marbhttp-body/src/digest.rs` implements SHA-256 and SHA-512 (FIPS 180-4) for RFC 9530 digest fields and RFC 9842 dictionary SHA-256 verification.
   - `marbhttp-header-secure/src/sig_crypto.rs` provides pure-Rust `#![forbid(unsafe_code)]` HMAC-SHA256/SHA-512 and Ed25519 signing/verification for RFC 9421 HTTP Message Signatures (zero external dependencies).
   - TLS 1.3 / QUIC AEAD (RFC 9001) and FIPS-certified asymmetric modules (RSA-PSS/ECDSA) remain delegated to external modules (`ring` / `aws-lc-rs` / BoringSSL via optional `quinn-proto-ring`, `quinn`, `tokio-quiche` adapters, or caller-supplied RFC 9421 signers).

---

## 5. ISO/IEC/IEEE 29119 Software Testing Standards Mapping

`mustafa-phd/mh` maps ISO/IEC/IEEE 29119-2 (test processes) and 29119-4 (test design techniques) onto concrete, non-bypassable local verification gates:

| ISO/IEC/IEEE 29119 Technique / Gate | Exact Repository Artifact & Command | Verified Current Scope |
|---|---|---|
| **Static Analysis & Policy Guardrails** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--feature-matrix] [--json \| --report-json <path>]` | Scans all `296` workspace Rust files (`112` library `src/` files), `118` verification files (`18` Rattle crates, `2,689` `#[total]` kernels / `2,039` slice+loop / `120,503` fn LOC across `7` domains, honest `dedup_exec = 61,783 / 118,446 = 52.16%` across `7/7` domains `>= 51.1%`, `4,758` Rust symbol citations verified), `136` Kani harnesses (`96` in `bench/src/kani_proofs.rs` + `40` in `marbhttp-header/src/kani_proofs.rs`), `5` standards docs, `27` synchronized official corpora, and `80` aarch64 `cfg` blocks & `6` NEON fns; enforces `0` raw ptr-to-int casts, `0` forbidden attributes, `0` inline `#[cfg(test)]` in `src/`, `0` banned/hot-path panic ops, `0` formal proof shortcuts/holes, and hollow-run refusal on Kani/Rattle/offline self-tests. |
| **Specification-Based / Conformance Testing (29119-4 §5.2)** | `cargo run --release -p bench --bin rfc_conformance [-- --corpora-dir <dir> --strict --json]` & `bench/verify/run_security_verify.sh [--json \| --report-json <path>]` | Built-in RFC 9110/9111/9112/9113/9114/9204/9209/9218/9297/9368/9458/9651/3986 suite (`350/350` checks) + loopback TCP H1/h2c + live UDP H3/WT & live QUIC+TLS 1.3 HTTP/3 (`proto_harness --features h3-quic`) + `httpbin_mh` parity server + all `26` pinned fetches / `27` synchronized official upstream corpora (`bench/verify/fetch_official_corpora.sh`), with truthful machine-readable JSON compliance traceability across RFCs, CWEs, OWASP ASVS 5.0, NIST SP 800-53 / SSDF, and ISO 29119. |
| **Differential & Equivalence Partitioning Testing** | `cargo run --release -p bench --bin sec_diff` & `cargo test --release -p bench --test rattle_differential` | Monotonicity & smuggling parity across H1/H2/H3/URI/Range/HeaderMap + direct `bench/build.rs` executable parity between all `18` Stage 2 Rattle crates (`2,689` kernels / `2,174` unique) and live Rust crates across `220/220` differential tests. |
| **Experience-Based / Structure-Aware Fuzzing** | `difffuzz --iters 2000`, `fuzz_all --iters 500`, `fuzz/` (`9` targets) & `marbhttp-header/fuzz/` (`1` target = `10` total libFuzzer targets), `proto_harness --self-test` | Seeded byte/token/ABNF-grammar mutation across 10 oracle modes + stateful H2/H3/QUIC/WT fuzzing (`bench/src/stateful_fuzz.rs`) + continuous libFuzzer + Valgrind leak/UB checks in `bench/verify/run_security_verify.sh`. |
| **Memory-Safety & Undefined Behavior Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Runs `cargo +nightly miri` with `-Zmiri-strict-provenance` across `marbhttp-header` scalar/SWAR + AVX2 `unsafe` paths and `no_std` suites of all 5 `#![forbid(unsafe_code)]` crates; refuses 0-test hollow runs. |
| **Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs`, `96` harnesses) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs`, `40` harnesses incl. NEON & AVX-512) + CBMC on `bench/verify/c_abi_oracle.c` | `136` audited Kani proof harnesses (`bench` harnesses also replayed in standard Rust via `fuzz_all`, with hollow-run refusal in `verify_guardrails.sh`) + C11 wire-invariant CBMC harnesses (`cbmc_harness_quic_varint`, `cbmc_harness_h1_request_head`). |
| **Formal Deductive Verification (Staged AnTT & Rattle)** | `antt check --no-cache verification/antt/src` (Stage 1); `bazel build //...` & `bash verification/rattle/proofs.sh` (Stage 2) | `21` Stage 1 `.antt` modules (`5,723` LOC, `416` `pub` theorems/defs) + `54` Stage 2 `.antt` spec/proof files (`29,606` LOC, `177` `pub` declarations) and `18` Stage 2 `.rt` contract crates (`2,867` admitted specs, `2,689` verified `#[total]` kernels / `2,174` unique / `202` `&mut [u8]` / `2,039` slice+loop, `133,899` `.rt` LOC, `4,364` live HEAD citations via `verify_live_diff.py`), with 0 axioms/holes enforced by `verify_guardrails.sh`. |
| **Portability & Hardware-Tier Matrix Testing** | `.githooks/pre-commit` & `.githooks/pre-push` | Split `no_std`, `no_std + alloc`, `--all-features`, `marbhttp-h3` Quinn/tokio-quiche adapters, and all 5 x86-64 SIMD tiers (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, `avx512`). |
