# Security Policy (`marbhttp` / `mh`)

This document summarizes the workspace-wide security architecture, safe-usage boundaries, and verification gates across all six `marbhttp-*` library crates. For the in-depth HTTP/1.x head parser threat model and mode comparison, see [`marbhttp-header/SECURITY.md`](marbhttp-header/SECURITY.md).

## Memory Safety & `no_std` Guarantees

- **`#![forbid(unsafe_code)]`**: enforced on `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`.
- **`marbhttp-header`**: restricts `unsafe` to SIMD and slice fast paths with `#![deny(unsafe_op_in_unsafe_fn)]`, verified across all 5 x86_64 SIMD tiers (`scalar`, `x86-64-v2`, `x86-64-v3`, non-BMI `avx2`, and `avx512`) and Miri.
- **Zero third-party runtime dependencies**: all 6 library crates have zero external runtime dependencies (optional `marbhttp-h3` features `tokio-quiche` and `quinn-proto` are opt-in and off by default).
- **Alloc-free `no_std` core**: `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure` compile and pass Clippy with `--no-default-features` without `alloc`. `marbhttp-h2` and `marbhttp-h3` support `no_std` + `alloc`.

## Security Boundaries by Crate

Always choose the secure entry points when processing untrusted network traffic:

| Surface | Recommended for Untrusted Traffic | Notes & Invariants |
|---|---|---|
| **HTTP/1.x request/response heads** | `marbhttp_header::span::parse_request_secure*`, `parse_response_secure*`, or standalone `marbhttp_header_secure::{validate_request_headers_strict, validate_response_headers}` | Enforces RFC 9112 framing (CL+TE rejection, duplicate CL/TE/Host rejection, strict `Host` & request-target validation, `1xx`/`204`/`304` rules, `tchar`/underscore policy, and configurable `SecureConfig` limits). Syntax-only `span::parse_request` and head-only `lazy::parse_head` do **not** enforce framing security. |
| **Typed headers & maps** | `marbhttp_header_secure::{HeaderMap, HeaderMap::with_seed, TypedHeader, range::ContentRange, sanitize_hop_by_hop, parse_hsts, content_disposition::ContentDisposition, cookie::SetCookie, uri::normalize_path}` | `HeaderMap` (including `HeaderMap::entry`) and `TypedHeader` validate names and values atomically on insertion and support explicit CSPRNG seeding via `HeaderMap::with_seed` on `no_std` targets without ASLR; `range::ContentRange` validates RFC 9110 §14.4 byte-range bounds; `sanitize_hop_by_hop` strips RFC 9110 §7.6.1 hop-by-hop headers; `parse_hsts` / `StrictTransportSecurity` validates RFC 6797 HSTS directives; `ContentDisposition` validates RFC 6266/8187 parameters and rejects control characters; `SetCookie` enforces RFC 6265bis `__Secure-`/`__Host-` and `SameSite=None; Secure` invariants; `uri::normalize_path` rejects NUL, `%00`, and path traversal above root. |
| **HTTP/1.x bodies & trailers** | `marbhttp_body_secure::{SecureBodyDecoder, CompactSecureChunkedEncoder, CompactSecureBodyEncoder, CompactSecureBodyWriter, SecureBodyEncoder, TrailerAllowlist, SecureMultipartDecoder, MultipartConstraints, RandomBoundaryEncoder, SecureFormDecoder, SecureSseDecoder, SecureDecompressionConfig}` | Enforces RFC 9110 §6.5.1 forbidden trailer checks, underscore policy, cumulative chunk-extension and trailer byte budgets, optional O(1) `TrailerAllowlist` enforcement, per-field `MultipartConstraints` (`alloc`, with `with_seed` on `no_std`) and CSPRNG multipart boundaries (`std` `RandomBoundaryEncoder`), plus decompression-bomb guards (`SecureDecompressionConfig` / `codec::DecompressionGuard`). `marbhttp-body` (`BodyDecoder`, `MultipartDecoder`, `FormDecoder`, `SseDecoder`, `Body` trait adapters) is syntax-only and should be paired with `marbhttp-body-secure` on untrusted peers. |
| **HTTP/2 & HPACK** | `marbhttp_h2::{H2Connection, H2Connection::with_seed, H2Config, HpackDecoder, HpackEncoder, PriorityScheduler}` | Integrates `marbhttp-header-secure` validation, disables HTTP/2 Server Push by default (`enable_push = false`, advertising `SETTINGS_ENABLE_PUSH = 0` on clients; opt-in via `with_enable_push(true)`), supports explicit `no_std` CSPRNG seeding (`with_seed`), separates `ErrorScope::Connection` vs `ErrorScope::Stream`, provides bounded RFC 9218 `PriorityScheduler`, and enforces configurable limits on `CONTINUATION` frames, `RST_STREAM` rate (Rapid Reset), control-frame floods, PING keepalive strike timeouts & connection rotation, concurrent streams, header list size, and HPACK dynamic table / Huffman expansion. |
| **HTTP/3, QPACK & QUIC** | `marbhttp_h3::{H3Connection, H3Config, H3TransportDriver, QpackDecoder, QpackEncoder}` | Integrates `marbhttp-header-secure` validation, enforces RFC 9114 critical-stream, Server Push (`MAX_PUSH_ID`/`CANCEL_PUSH`/`PUSH_PROMISE`), and reserved HTTP/2 frame rules, QPACK dynamic table capacity and blocked-stream limits, 0-RTT unsafe-method replay rejection, QUIC Initial 1200-byte minimum / 3x anti-amplification checks, and bounded MASQUE (`connect-udp`/`connect-ip`), WebTransport (draft-15 settings & streams), capsule, and datagram decoding. |

## Security & Conformance Verification

Run the built-in RFC conformance, smuggling differential, grammar fuzzing, and security verification suites locally:

```bash
# Built-in RFC conformance, smuggling/desync differential corpus, ABNF fuzzer, and protocol harness
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --bin proto_harness -- --self-test

# Fetch pinned official upstream corpora (HPACK, Structured Fields, WPT URL, QIFS, HTTP Garden, llhttp, WPT SSE, h3spec)
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora

# Full local security, fuzzing, conformance, and formal verification runner
bench/verify/run_security_verify.sh
```

## Reporting a Vulnerability

If you discover a security vulnerability (such as request smuggling, parser desync, panics/DoS on crafted wire input, or memory safety issues in `marbhttp-header` SIMD paths), please report it privately via GitHub Security Advisories on `mustafa-phd/mh` rather than opening a public issue. Include a minimal reproducing byte sequence or test case, the affected crate and API mode, and the expected vs. observed behavior.
