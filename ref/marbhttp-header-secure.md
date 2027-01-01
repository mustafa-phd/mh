# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, connection-pool, scheduling, cryptographic, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (`45` source modules, `41,367` LOC at `HEAD` `fba85d9`; `+34` doc-comment lines in this sync for runnable doctests in `base64.rs`, `sig_crypto.rs`, and `webtransport.rs`).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).
- **Provenance**: `0` pointer-to-integer casts across the entire crate and workspace (`verify_guardrails.sh --strict-provenance-zero` = `0`).

Because the crate spans **45 modules**, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with strict fail-closed defaults, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock`/`SlabPriorityScheduler<K>` (`header_map.rs`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **31 Security, Extension, Pool, Crypto, WebTransport & Wire-Codec Modules**: `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust SHA-256/512, HMAC-SHA256/512 & Ed25519, shared with `marbhttp-body::digest`), `digest.rs` (RFC 9530 + `Unencoded-Digest`), `forwarded.rs` (RFC 7239 + CIDR), `client_cert.rs` (RFC 9440 `Client-Cert` / `Client-Cert-Chain`), `transcode.rs` (RFC 9110/9111 `no-transform`, ETag weakening, Range stripping & full `Accept-Encoding` negotiation), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211 + `No-Vary-Search`), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>` & `MuxConnectionPool<T>` with bounded RFC 8336/9412 ORIGIN coalescing), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `webtransport.rs` (shared WebTransport Extended CONNECT, subprotocol negotiation, capsule constants & Origin validation), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar
  │     └──► marbhttp-header (SIMD fused secure parsing & validation; unsafe isolated to simd.rs)
  ├── ByteSink, SliceSink, BoundedVecSink, StageSink, DynSinkRef, write_atomic,
  │   TrailerAllowlist, KnownHeader, sig_crypto::{Sha256, Sha512}
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding, digests & trailer allowlists)
  ├── binary_http, huffman, codec::{prefixed_int, varint, capsule}, origin, priority::ExtensiblePriority,
  │   early_data, base64, webtransport, arena::{FieldBlock, KeyValTable, SlabPriorityScheduler, SchedState},
  │   HeaderMap, RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/8470/9218/9297) & marbhttp-h3 (RFC 9114/9204/9220/9297/8470)
  └── All 31 typed security/extension/pool/crypto/WebTransport codecs (auth, cookie, cors, csp, browser_sec,
      http_sig, sig_crypto, client_cert, transcode, compression_dict, early_data, pool, sfv, webtransport, ...)
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 45-Module Inventory (`marbhttp-header-secure/src/`)

| Group | Modules (exact `HEAD` `fba85d9` LOC) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,027), `types.rs` (306), `validate.rs` (1,504), `known_header.rs` (417) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Scheduling, Sinks & Encoding (10)** | `arena.rs` (2,662), `header_map.rs` (2,118), `head.rs` (567), `extensions.rs` (408), `sink.rs` (828), `typed.rs` (469), `uri.rs` (2,823), `http1_encode.rs` (692), `trailer_allowlist.rs` (387), `range.rs` (256) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (945), `cookie.rs` (2,728), `cors.rs` (1,579), `csp.rs` (768), `browser_sec.rs` (678), `hsts.rs` (227), `redirect.rs` (330) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto, Proxies & Transcode (6)** | `http_sig.rs` (1,214), `sig_crypto.rs` (961), `digest.rs` (418), `forwarded.rs` (1,125), `client_cert.rs` (251), `transcode.rs` (1,077) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context.rs` (384), `baggage.rs` (409), `server_timing.rs` (462), `cdn_cache.rs` (886), `altsvc.rs` (947), `link.rs` (430), `content_disposition.rs` (512), `compression_dict.rs` (275), `early_data.rs` (297), `pool.rs` (1,675) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades, WebTransport & Origins (4)** | `priority.rs` (1,497), `websocket.rs` (831), `webtransport.rs` (306), `origin.rs` (125) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared Wire Codecs (4)** | `binary_http.rs` (2,114), `codec.rs` (1,017), `base64.rs` (433), `huffman.rs` (1,002) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Architectural Consolidations & Hardening (PRs `#777`–`#916`)

### 1. Shared `SlabPriorityScheduler<K>` in `src/arena.rs` (PR `#911`)
- **Location**: `marbhttp-header-secure/src/arena.rs:1825–1841` (`SchedState`, `SlabPriorityScheduler<K: Copy + Eq + Into<u64>>`).
- **Role**: Single canonical slab-backed RFC 9218 Extensible Priority scheduler shared by both `marbhttp-h2/src/sched.rs::PriorityScheduler` (`K = u32` stream IDs) and `marbhttp-h3/src/conn_state.rs::H3PriorityScheduler` (`K = u64` QUIC stream IDs).
- **Invariants**:
  - `SchedState` encodes slot lifecycle (`Free = 0`, `Active = 1`, `Blocked = 2`), replacing the legacy duplicated `SCHED_FREE` constants in `marbhttp-h2/src/sched.rs`.
  - Uses O(1) per-urgency (`0..=7`) intrusive circular doubly-linked lists with `u32` slab indices and an `IntMap` lookup table (`arena.rs:1031`), guaranteeing bounded memory and zero per-pop allocations.
  - Formally mirrored by `verification/rattle/http2_contracts/src/lib.rt` (`sched_slot_transition`, `sched_pop_invariants`).

### 2. Shared WebTransport Module (`src/webtransport.rs`, 45th Module)
- **Location**: `marbhttp-header-secure/src/webtransport.rs` (`306` LOC at `HEAD`; `317` LOC with doctests).
- **Role**: Consolidates WebTransport over HTTP/2 and HTTP/3 protocol helpers so `marbhttp-h2/src/webtransport.rs` (`835`L) and `marbhttp-h3/src/webtransport.rs` (`112`L -> `121`L) share one canonical implementation:
  - Constants (`webtransport.rs:30–68`): `PROTOCOL_WEBTRANSPORT`, `WT_AVAILABLE_PROTOCOLS_HEADER`, `WT_PROTOCOL_HEADER`, `ORIGIN_HEADER`, `WT_CLOSE_MESSAGE_MAX_LEN` (`1,024`), `WT_MAX_STREAMS_LIMIT` (`1 << 60`), and all 14 RFC/draft WebTransport capsule type IDs (`CAPSULE_TYPE_WT_RESET_STREAM` through `CAPSULE_TYPE_WT_DRAIN_SESSION`).
  - Subprotocol negotiation (`webtransport.rs:110–192`): `encode_wt_available_protocols`, `encode_wt_protocol`, `for_each_wt_protocol_raw`, `parse_wt_available_protocols`, `decode_wt_protocol`, `negotiate_wt_protocol`.
  - Extended CONNECT header builders (`webtransport.rs:194–217`): `webtransport_request_headers`, `webtransport_request_headers_with_protocols`, `webtransport_response_headers`, `webtransport_response_headers_with_protocol`.
  - Origin validation (`webtransport.rs:218–317`): `origins_match_tuple`, `check_same_origin`, `OriginPolicy`, `WebTransportRequest`, `validate_origin_same_origin`, `validate_origin_allowlist`, `validate_origin_policy`.

### 3. Connection Pool & Bounded RFC 8336 / 9412 ORIGIN Coalescing (`src/pool.rs`, PR `#910`)
- **Location**: `marbhttp-header-secure/src/pool.rs` (`1,675` LOC).
- **Role**: Sans-IO per-origin `ConnectionPool<T>` (HTTP/1.1 keep-alive with LIFO/FIFO `ReuseOrder`, `DialOutcome` in-flight dial deduplication, idle TTL eviction, and graceful draining) plus multiplexed HTTP/2 & HTTP/3 connection pooling (`MuxConnId`, `MuxConnState`, `MuxAcquireOutcome`, `MuxReleaseOutcome`, `MuxPoolStats`, `AltSvcPoolDecision`).
- **Hardening (PR `#910`)**: Bounds RFC 8336 / RFC 9412 `ORIGIN`-frame connection coalescing maps via `PoolConfig::max_coalesced_origins_per_conn` (default `64`, `pool.rs:355`) and `PoolConfig::max_total_coalesced_origins` (default `1,024`, `pool.rs:357`), preventing unbounded memory growth from adversarial `ORIGIN` frames while preserving strict security/proxy context isolation (`PoolKey` / `PoolKeyRef`).

### 4. Content Transcoding & Negotiation (`src/transcode.rs`, 1,077 LOC)
- **Location**: `marbhttp-header-secure/src/transcode.rs`.
- **Role**: Combines RFC 9110 §8.8.3/§14 & RFC 9111 §5.2 `no-transform` guards (`has_no_transform`, `allows_transcode`), ETag weakening (`weaken_etag`, `weaken_etag_header`), and `Range` stripping (`strip_range_for_transcode`, `apply_response_transcode`) with full content-encoding transcoding negotiation (`TranscodeEncoding`, `TranscodePolicy`, `TranscodeRequest`, `TranscodeAction`, `TranscodePlan`, `AcceptEncoding`, `parse_qvalue`, `is_compressible_content_type`, `negotiate_transcoding`, `negotiate_transcoding_headers`).

### 5. Canonical Shared Crypto, Sinks, LUTs & Lowercase Helpers
- **Pure-Rust `sig_crypto.rs` (`961` LOC)**: Provides constant-time `ct_eq`, streaming `Sha256` / `Sha512`, `hmac_sha256` / `hmac_sha512`, and RFC 8032 Ed25519. `marbhttp-body/src/digest.rs` delegates its SHA-256/SHA-512 digest computation directly to `marbhttp-header-secure::sig_crypto`, eliminating duplicate hash compression loops.
- **Unified `ByteSink` & Staging (`sink.rs`, `828` LOC)**: `ByteSink`, `SliceSink`, `BoundedVecSink`, `OffsetVecSink`, `StackSpillBuf<N>`, `StageSink`, `DynSinkRef<'a, S>` (`as_dyn_sink`), and `write_atomic` keep all encoders zero-alloc and prevent monomorphization `.text` bloat (gated by `bench/verify/check_bytesink_bloat.sh`).
- **Fail-Closed `SecureConfig` Defaults (`types.rs:282–293`, PR `#819`)**: `max_leading_empty_lines = 0`, `allow_leading_empty_crlf = false`, `allow_missing_reason_sp = false` by default.
- **Strict `unsafe` Boundary with `marbhttp-header` (PR `#915`)**: `marbhttp-header-secure` is `#![forbid(unsafe_code)]` end-to-end; downstream `marbhttp-header` enforces `#[forbid(unsafe_code)]` across its non-SIMD modules (`lib.rs`, `span.rs`, `scalar.rs`, `lazy.rs`, `cache.rs`, `media.rs`) and isolates all `unsafe` strictly to `marbhttp-header/src/simd.rs` (wrapping uninitialized header slice access in `InitBuf<'_, T>`).

---

## Part 3: Safety, Provenance & Hygiene Audit

### Guardrails & Invariants
| Check | Status at `HEAD` (`fba85d9`) | Mechanism |
|---|---|---|
| `unsafe` blocks in `marbhttp-header-secure/src/` | **`0`** (`#![forbid(unsafe_code)]`) | Compiler-enforced crate attribute (`marbhttp-header-secure/src/lib.rs`) |
| Pointer-to-integer casts in `marbhttp-header-secure/src/` | **`0`** (legacy `lib.rs` cast eliminated) | `scripts/verify_guardrails.sh --strict-provenance-zero` |
| External runtime dependencies | **`0`** | `marbhttp-header-secure/Cargo.toml` |
| Public modules with runnable doctests | **100%** (including `base64.rs`, `sig_crypto.rs`, `webtransport.rs`) | `cargo test --doc -p marbhttp-header-secure` |
| Rustdoc warnings (`-D warnings`) | **`0`** | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-header-secure` |
| Integration test suite | **19** case modules consolidated under `tests/integration.rs` + `tests/cases/*` | `cargo test -p marbhttp-header-secure` |

### Feature Matrix (`marbhttp-header-secure/Cargo.toml`)
| Feature | Enables | Target Environment |
|---|---|---|
| `--no-default-features` | Core-only (`#![no_std]`), zero allocation, all parsers/validators, `ByteSink`/`SliceSink`/`StageSink`, `KnownHeader`, `sig_crypto`, `huffman`, `base64`, `codec`, `webtransport` constants & header validation | Embedded / kernel / bare-metal / Wasm |
| `alloc` | `HeaderMap`, `FieldBlock`, `KeyValTable<V>`, `SlabPriorityScheduler<K>`, `RequestHead`/`ResponseHead`, `Extensions`, `BoundedVecSink`/`OffsetVecSink`, `ConnectionPool<T>` / `MuxConnectionPool<T>`, `CookieJar`, `binary_http` owned encoders | `no_std` + allocator environments |
| `std` (default) | `alloc` + `std::error::Error` impls, `std::io::Write` sink adapters, `SystemTime` helpers | Standard servers, proxies, and clients |

### `unsafe` Isolation Boundary (`marbhttp-header-secure` vs `marbhttp-header`)
- **`marbhttp-header-secure`** is `#![forbid(unsafe_code)]` across all 45 modules (`41,367` LOC), providing the safe validation, framing, SWAR byte-scanning, arena, pool, and crypto primitives.
- **`marbhttp-header`** enforces `#[forbid(unsafe_code)]` on every non-SIMD module (`lib.rs`, `span.rs`, `scalar.rs`, `lazy.rs`, `cache.rs`, `media.rs`) and isolates all `unsafe` strictly to `marbhttp-header/src/simd.rs` (wrapping `MaybeUninit<T>` header slice writes in `InitBuf<'_, T>` as landed in PR `#915`).
- This split keeps the security-critical HTTP/1.1 anti-smuggling state machine (`validate.rs`), `HeaderMap` (`header_map.rs`), `SlabPriorityScheduler<K>` (`arena.rs`), and crypto (`sig_crypto.rs`) 100% free of `unsafe` while preserving AVX2/SSE4.2/NEON SIMD throughput in `marbhttp-header/src/simd.rs`.

### Key Cross-Crate Entry Points & Line Anchors (`HEAD` `fba85d9`)
| File | Key Symbols & Anchors | Purpose |
|---|---|---|
| `marbhttp-header-secure/src/lib.rs` | Crate root, re-exports, `Span`, `Header`, `HeadMeta`, `FusedScan` | Public API facade and SWAR-accelerated scanning helpers |
| `marbhttp-header-secure/src/types.rs` | `SecureConfig` (`types.rs:282–293`), `SecureError`, `FramingState` | Fail-closed framing defaults (`max_leading_empty_lines = 0`, `allow_leading_empty_crlf = false`, `allow_missing_reason_sp = false`) |
| `marbhttp-header-secure/src/validate.rs` | Request/response RFC 9110/9112 framing & smuggling validator | Rejects `CL+TE`, conflicting `CL`, obs-fold, bare CR/LF, invalid TE/chunked, invalid Host/authority |
| `marbhttp-header-secure/src/arena.rs` | `IntMap` (`arena.rs:1031`), `SchedState` & `SlabPriorityScheduler<K>` (`arena.rs:1825–1841`) | Shared O(1) RFC 9218 priority scheduler for `marbhttp-h2` (`u32`) and `marbhttp-h3` (`u64`) |
| `marbhttp-header-secure/src/pool.rs` | `PoolConfig::max_coalesced_origins_per_conn` (`pool.rs:355`), `max_total_coalesced_origins` (`pool.rs:357`) | Bounded RFC 8336/9412 ORIGIN coalescing + HTTP/1.1 & mux connection pools (PR `#910`) |
| `marbhttp-header-secure/src/transcode.rs` | `has_no_transform`, `weaken_etag`, `strip_range_for_transcode`, `negotiate_transcoding` | RFC 9110/9111 `no-transform` safety and `Accept-Encoding` transcoding negotiation |
| `marbhttp-header-secure/src/webtransport.rs` | `PROTOCOL_WEBTRANSPORT` (`webtransport.rs:30`), `encode_wt_available_protocols`, `validate_origin_policy` | Canonical WebTransport Extended CONNECT, subprotocol, capsule & Origin helpers for H2 & H3 |
| `marbhttp-header-secure/src/sig_crypto.rs` | `ct_eq`, `Sha256`, `Sha512`, `hmac_sha256`, `hmac_sha512`, Ed25519 | Pure-Rust zero-dep cryptography shared with `marbhttp-body/src/digest.rs` |

### RFC & Security Contract Coverage Summary
| Domain | Primary Modules | Standards & Security Controls |
|---|---|---|
| HTTP/1.1 Framing & Smuggling | `validate.rs`, `types.rs`, `http1_encode.rs` | RFC 9110 / RFC 9112 (`CL+TE`, conflicting `CL`, obs-fold, bare CR/LF, chunked TE, CRLF injection) |
| Header Storage & Scheduling | `header_map.rs`, `arena.rs`, `head.rs`, `known_header.rs` | DoS-bounded `HeaderMap`, `KeyValTable<V>`, `FieldBlock`, O(1) RFC 9218 `SlabPriorityScheduler<K>` |
| Auth, Cookies & Browser Isolation | `auth.rs`, `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs` | RFC 9110 / RFC 6265bis / Fetch CORS / CSP3 / HSTS / `ZeroizeBuf` secret scrubbing |
| Integrity, Signatures & Proxies | `http_sig.rs`, `sig_crypto.rs`, `digest.rs`, `forwarded.rs`, `client_cert.rs` | RFC 9421 HTTP Message Signatures, RFC 8032 Ed25519, RFC 9530 Digest + `Unencoded-Digest`, RFC 7239, RFC 9440 |
| Caching, Negotiation & Transcoding | `cdn_cache.rs`, `transcode.rs`, `compression_dict.rs`, `altsvc.rs`, `early_data.rs`, `link.rs`, `content_disposition.rs` | RFC 9111 / RFC 9213 / RFC 9211 / `No-Vary-Search`, RFC 9842, RFC 7838, RFC 8470, RFC 8288, RFC 6266/8187 |
| Connection Pooling & Coalescing | `pool.rs`, `origin.rs` | Sans-IO HTTP/1.1 & mux pooling with bounded RFC 8336 / RFC 9412 `ORIGIN` coalescing (PR `#910`) |
| Shared Binary & Streaming Codecs | `binary_http.rs`, `codec.rs`, `base64.rs`, `huffman.rs`, `priority.rs`, `websocket.rs`, `webtransport.rs` | RFC 9292, RFC 9000 varint, RFC 9297 capsules, RFC 9651 SFV, RFC 9218, RFC 6455, WebTransport Extended CONNECT |
| Observability & Zero-Alloc Sinks | `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `sink.rs`, `extensions.rs`, `typed.rs`, `uri.rs`, `range.rs`, `trailer_allowlist.rs` | W3C Trace Context / Baggage / Server-Timing, RFC 3986 URI, `ByteSink` / `StageSink` / `DynSinkRef` |

### Integration Test Suite Inventory (`marbhttp-header-secure/tests/cases/`, 19 Modules)
All integration tests compile into a single `marbhttp-header-secure/tests/integration.rs` harness organized by domain (consolidated in PR `#916`, replacing legacy `wave100_rfc_and_perf.rs` and `wave101_early_data_altsvc_pool.rs`):
- **Core Framing, Map, URI & Sinks**: `compact_framing_validator.rs`, `foundations_q01.rs`, `header_map_and_sfv.rs`, `header_map_retain.rs`, `hot_paths_and_avx2.rs`, `shared_primitives.rs`, `suite.rs`, `uri_cookie_sink.rs`.
- **Security & Browser Codecs**: `browser_sec_and_cors.rs`, `cookie_jar.rs`, `cors_forwarded_auth.rs`, `csp_and_codecs.rs`, `security_and_unwind_regressions.rs`.
- **Pool, Transcoding, RFC Hardening & Parity**: `pool.rs`, `transcode.rs`, `hardening_perf_rfcs.rs`, `parity_codecs.rs`, `competitor_parity.rs`, `coverage_and_contracts.rs`.

### Line-Level Audit & Bloat Notes
- **Zero-provenance-violation hygiene**: Earlier waves carried 1 audited legacy pointer-to-integer cast in `lib.rs` for `no_std` fallback seed mixing; that cast has been completely removed (`total_ptr_to_int_casts = 0` workspace-wide).
- **Zero-panic hot paths**: `Span::get` uses `checked_add`, `Span::as_range` uses `saturating_add`, and all wire parsers return typed `Result<_, Err>` enums without `unwrap`/`expect`/`panic!`. Only 1 audited cold panic site remains in `extensions.rs`, capped by `scripts/verify_guardrails.sh`.
- **Module size & navigability**: The largest modules are `uri.rs` (`2,823` LOC), `cookie.rs` (`2,728` LOC), `arena.rs` (`2,662` LOC), `header_map.rs` (`2,118` LOC), `binary_http.rs` (`2,114` LOC), and `lib.rs` (`2,027` LOC). Splitting `CookieJar` (`alloc`) from core `no_std` cookie parsing in `cookie.rs` and `SlabPriorityScheduler` into a dedicated submodule of `arena.rs` remain clean future readability candidates without changing any public API.
- **Test consolidation**: Grouping all 19 topic modules under `marbhttp-header-secure/tests/integration.rs` eliminates per-test binary link overhead while preserving domain-scoped test organization.
- **Companion deep dives**: For exhaustive symbol-by-symbol tables and line rationale across all 45 modules, see [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) (14 core modules) and [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) (31 security, extension, pool, crypto, WebTransport, and wire-codec modules).
- **Verification cross-links**: Formal Rattle contracts for `marbhttp-header-secure` are cataloged in [`ref/verification.md`](./verification.md), and standards compliance / corpora mappings are maintained in [`ref/standards/README.md`](./standards/README.md).

### Quick Verification Commands
```bash
cargo test -p marbhttp-header-secure --all-features
cargo test --doc -p marbhttp-header-secure
cargo check -p marbhttp-header-secure --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-header-secure
```


