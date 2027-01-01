# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, HTTP caching, content negotiation, connection-pool, scheduling, cryptographic, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (**48** source modules, **49,525** LOC at `HEAD` `0bdc985`).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).
- **Provenance**: `0` pointer-to-integer casts across the entire crate and workspace (`verify_guardrails.sh --strict-provenance-zero` = `0`).

Because the crate spans **48 modules**, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with strict fail-closed defaults, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock`/`SlabPriorityScheduler<K>` (`header_map.rs`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe + `IoSlice`-vectored `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **34 Security, Caching, Negotiation, Extension, Pool, Crypto, WebTransport & Wire-Codec Modules**: `cache.rs` (RFC 9111 HTTP caching), `cond.rs` (RFC 9110 HTTP dates, ETags, preconditions, `Cache-Control`), `media.rs` (RFC 9110 `MediaType`, `Accept*`, `Content-Encoding` negotiation), `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust SHA-256/512, HMAC-SHA256/512 & hardened RFC 8032 Ed25519), `digest.rs` (RFC 9530 + `Unencoded-Digest`), `forwarded.rs` (RFC 7239 + CIDR), `client_cert.rs` (RFC 9440 `Client-Cert` / `Client-Cert-Chain`), `transcode.rs` (RFC 9110/9111 `no-transform`, ETag weakening, Range stripping & `Accept-Encoding` negotiation), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211 + `No-Vary-Search`), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>` & `MuxConnectionPool<T>` with bounded RFC 8336/9412 ORIGIN coalescing), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `webtransport.rs` (shared WebTransport Extended CONNECT, subprotocol negotiation, capsule constants & Origin validation), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar,
  │   cache, cond, media, range, uri, content_disposition
  │     └──► marbhttp-header (SIMD fused secure parsing & validation; unsafe isolated to simd.rs)
  ├── ByteSink, SliceSink, BoundedVecSink, StageSink, DynSinkRef, write_atomic,
  │   TrailerAllowlist, KnownHeader, sig_crypto::{Sha256, Sha512}
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding, digests & trailer allowlists)
  ├── binary_http, huffman, codec::{prefixed_int, varint, capsule}, origin, priority::ExtensiblePriority,
  │   early_data, base64, webtransport, arena::{FieldBlock, KeyValTable, SlabPriorityScheduler, SchedState},
  │   HeaderMap, RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/8470/9218/9297) & marbhttp-h3 (RFC 9114/9204/9220/9297/8470)
  └── All 34 typed security/caching/extension/pool/crypto/WebTransport codecs
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 48-Module Inventory (`marbhttp-header-secure/src/`, `HEAD` `0bdc985`)

| Group | Modules (exact `HEAD` `0bdc985` LOC) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,359), `types.rs` (336), `validate.rs` (1,493), `known_header.rs` (424) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Scheduling, Sinks & Encoding (10)** | `arena.rs` (2,701), `header_map.rs` (2,137), `head.rs` (596), `extensions.rs` (408), `sink.rs` (828), `typed.rs` (469), `uri.rs` (3,213), `http1_encode.rs` (747), `trailer_allowlist.rs` (387), `range.rs` (652) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Caching, Conditionals & Media Negotiation (3)** | `cache.rs` (2,149), `cond.rs` (696), `media.rs` (2,194) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (959), `cookie.rs` (2,700), `cors.rs` (1,595), `csp.rs` (772), `browser_sec.rs` (728), `hsts.rs` (227), `redirect.rs` (335) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto, Proxies & Transcode (6)** | `http_sig.rs` (1,232), `sig_crypto.rs` (1,213), `digest.rs` (418), `forwarded.rs` (1,135), `client_cert.rs` (251), `transcode.rs` (950) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context.rs` (366), `baggage.rs` (366), `server_timing.rs` (528), `cdn_cache.rs` (1,019), `altsvc.rs` (1,034), `link.rs` (430), `content_disposition.rs` (657), `compression_dict.rs` (738), `early_data.rs` (298), `pool.rs` (2,000) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades, WebTransport & Origins (4)** | `priority.rs` (1,799), `websocket.rs` (888), `webtransport.rs` (333), `origin.rs` (140) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared Wire Codecs (4)** | `binary_http.rs` (2,155), `codec.rs` (1,016), `base64.rs` (445), `huffman.rs` (1,009) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Architectural Consolidations & Hardening

### 1. Shared `SlabPriorityScheduler<K>` in `src/arena.rs`
- **Location**: `marbhttp-header-secure/src/arena.rs:1864–1880` (`SchedState`, `SlabPriorityScheduler<K: Copy + Eq + Into<u64>>`).
- **Role**: Single canonical slab-backed RFC 9218 Extensible Priority scheduler shared by both `marbhttp-h2/src/sched.rs::PriorityScheduler` (`K = u32` stream IDs) and `marbhttp-h3/src/conn_state.rs::H3PriorityScheduler` (`K = u64` QUIC stream IDs).
- **Invariants**:
  - `SchedState` (`arena.rs:1864`) encodes slot lifecycle (`Free = 0`, `Active = 1`, `Blocked = 2`).
  - Uses O(1) per-urgency (`0..=7`) intrusive circular doubly-linked lists with `u32` slab indices and a unified `KeyValTable<V>` (`arena.rs:1001`) lookup table, guaranteeing bounded memory and zero per-pop allocations.

### 2. HTTP/1.1 Vectored Head + Body Encoding (`src/http1_encode.rs:588–746`)
- **Location**: `marbhttp-header-secure/src/http1_encode.rs:588–746` (`std` feature).
- **Role**: Encodes validated HTTP/1.1 request/response heads into a stack `SliceSink` (falling back to heap `Vec` only when oversized) and emits the head together with caller-supplied `&[IoSlice<'_>]` body buffers via `Write::write_vectored` (`write_vectored_head_and_body`, `write_http1_request_vectored*`, `write_http1_response_vectored*`, `write_http1_request_map_vectored*`, `write_http1_response_map_vectored*`, `Http1WriteError`).

### 3. Shared WebTransport Module (`src/webtransport.rs`, 333 LOC)
- **Location**: `marbhttp-header-secure/src/webtransport.rs`.
- **Role**: Consolidates WebTransport over HTTP/2 and HTTP/3 protocol helpers so `marbhttp-h2/src/webtransport.rs` and `marbhttp-h3/src/webtransport.rs` share one canonical implementation:
  - Constants (`webtransport.rs:30`): `PROTOCOL_WEBTRANSPORT`, `WT_AVAILABLE_PROTOCOLS_HEADER`, `WT_PROTOCOL_HEADER`, `ORIGIN_HEADER`, `WT_CLOSE_MESSAGE_MAX_LEN` (`1,024`), `WT_MAX_STREAMS_LIMIT` (`1 << 60`), and all 14 WebTransport capsule type IDs.
  - Subprotocol negotiation (`webtransport.rs:111`): `encode_wt_available_protocols`, `encode_wt_protocol`, `for_each_wt_protocol_raw`, `parse_wt_available_protocols`, `decode_wt_protocol`, `negotiate_wt_protocol`.
  - Extended CONNECT header builders and Origin validation (`webtransport.rs:219`): `origins_match_tuple`, `check_same_origin`, `OriginPolicy`, `WebTransportRequest`, `validate_origin_same_origin`, `validate_origin_allowlist`, `validate_origin_policy`.

### 4. Connection Pool & Bounded RFC 8336 / 9412 ORIGIN Coalescing (`src/pool.rs`, 2,000 LOC)
- **Location**: `marbhttp-header-secure/src/pool.rs`.
- **Role**: Sans-IO per-origin `ConnectionPool<T>` (`pool.rs:634`) plus multiplexed HTTP/2 & HTTP/3 connection pooling.
- **Hardening**: Bounds RFC 8336 / RFC 9412 `ORIGIN`-frame connection coalescing maps via `PoolConfig::max_coalesced_origins_per_conn` (`pool.rs:295`, default `64`) and `PoolConfig::max_total_coalesced_origins` (`pool.rs:297`, default `1,024`).

### 5. Canonical Shared Crypto, Sinks, Caching & Hardening (PR `#956`)
- **Pure-Rust `sig_crypto.rs` (`1,213` LOC)**: Constant-time `ct_eq` (`sig_crypto.rs:26`), streaming `Sha256` / `Sha512`, `hmac_sha256` / `hmac_sha512`, and hardened RFC 8032 Ed25519 (`ed25519_verify` at `sig_crypto.rs:1190`). `marbhttp-body/src/digest.rs` delegates SHA-256/512 directly to `sig_crypto`.
- **Consolidated `cache.rs` (`2,149`L), `cond.rs` (`696`L), `media.rs` (`2,194`L)**: Pure-safe RFC 9111 caching, HTTP-date/ETag/precondition evaluation, and media-type negotiation live here and are re-exported by `marbhttp-header`.
- **Unified `ByteSink` & Staging (`sink.rs`, `828` LOC)**: `ByteSink` (`sink.rs:20`), `SinkOverflow` (`sink.rs:7`), `SliceSink`, `BoundedVecSink`, `OffsetVecSink`, `StackSpillBuf<N>`, `StageSink`, `DynSinkRef<'a, S>`, and `write_atomic` (`sink.rs:492`).
- **Fail-Closed `SecureConfig` Defaults (`types.rs:307`)**: `max_leading_empty_lines = 0`, `allow_leading_empty_crlf = false`, `allow_missing_reason_sp = false` by default.

---

## Part 3: Safety, Provenance & Hygiene Audit

### Guardrails & Invariants
| Check | Status at `HEAD` (`0bdc985`) | Mechanism |
|---|---|---|
| `unsafe` blocks in `marbhttp-header-secure/src/` | **`0`** (`#![forbid(unsafe_code)]`) | Compiler-enforced crate attribute (`marbhttp-header-secure/src/lib.rs`) |
| Pointer-to-integer casts in `marbhttp-header-secure/src/` | **`0`** | `scripts/verify_guardrails.sh --strict-provenance-zero` |
| External runtime dependencies | **`0`** | `marbhttp-header-secure/Cargo.toml` |
| Public modules with runnable doctests | **100%** | `cargo test --doc -p marbhttp-header-secure` |
| Rustdoc warnings (`-D warnings`) | **`0`** | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-header-secure` |
| Examples & integration test suite | `examples/validate_request.rs` + **19** case modules + **4** `tests/common/*` helpers under `tests/integration.rs` | `cargo test -p marbhttp-header-secure` |

### Feature Matrix (`marbhttp-header-secure/Cargo.toml`)
| Feature | Enables | Target Environment |
|---|---|---|
| `--no-default-features` | Core-only (`#![no_std]`), zero allocation, all parsers/validators, `ByteSink`/`SliceSink`/`StageSink`, `KnownHeader`, `cache::CachePolicyMeta`, `cond`, `media`, `sig_crypto`, `huffman`, `base64`, `codec`, `webtransport` | Embedded / kernel / bare-metal / Wasm |
| `alloc` | `HeaderMap`, `FieldBlock`, `KeyValTable<V>`, `SlabPriorityScheduler<K>`, `RequestHead`/`ResponseHead`, `Extensions`, `BoundedVecSink`/`OffsetVecSink`, `ConnectionPool<T>`, `CookieJar`, `cache::CachePolicy`, `binary_http` owned encoders | `no_std` + allocator environments |
| `std` (default) | `alloc` + `std::error::Error` impls, `std::io::Write` sink adapters, `http1_encode` `IoSlice` vectored writers, `SystemTime` helpers | Standard servers, proxies, and clients |

### Key Cross-Crate Entry Points & Line Anchors (`HEAD` `0bdc985`)
| File | Key Symbols & Anchors | Purpose |
|---|---|---|
| `marbhttp-header-secure/src/lib.rs` | `_swar` (`lib.rs:322`), `INTMAP_SEED` (`lib.rs:339`), `SEC_LEN_MASK_REQ` (`lib.rs:605`), `CHAR_FLAGS_CONST` (`lib.rs:856`), `TE_TOKEN_CHARS` (`lib.rs:1198`) | Public API facade, SWAR helpers & shared `.rodata` LUTs |
| `marbhttp-header-secure/src/types.rs` | `SecureConfig` (`types.rs:6`), `HeadMeta` (`types.rs:32`), `Span` (`types.rs:59`), `ResponseFraming` (`types.rs:97`), `ConnectionSignals` (`types.rs:104`), `max_leading_empty_lines = 0` (`types.rs:307`) | Fail-closed framing defaults & error taxonomy |
| `marbhttp-header-secure/src/validate.rs` | `FusedScan` (`validate.rs:13`), `FramingState` (`validate.rs:91`), `validate_response_headers` (`validate.rs:1248`), `validate_request_headers_strict` (`validate.rs:1265`) | RFC 9110/9112 anti-smuggling validator |
| `marbhttp-header-secure/src/arena.rs` | `FieldBlock` (`arena.rs:48`), `KeyValTable<V>` (`arena.rs:1001`), `SchedState` (`arena.rs:1864`), `SlabPriorityScheduler<K>` (`arena.rs:1880`) | Byte arena, keyed hash table & shared O(1) RFC 9218 priority scheduler |
| `marbhttp-header-secure/src/http1_encode.rs` | `encode_http1_request_head` (`http1_encode.rs:388`), `write_vectored_head_and_body` (`http1_encode.rs:588`), `write_http1_request_vectored` (`http1_encode.rs:691`), `write_http1_response_vectored` (`http1_encode.rs:704`) | Injection-safe HTTP/1.1 head & vectored `IoSlice` head+body encoding |
| `marbhttp-header-secure/src/pool.rs` | `max_coalesced_origins_per_conn` (`pool.rs:295`), `max_total_coalesced_origins` (`pool.rs:297`), `ConnectionPool<T>` (`pool.rs:634`) | Bounded RFC 8336/9412 ORIGIN coalescing + HTTP/1.1 & mux pools |
| `marbhttp-header-secure/src/webtransport.rs` | `PROTOCOL_WEBTRANSPORT` (`webtransport.rs:30`), `encode_wt_available_protocols` (`webtransport.rs:111`), `origins_match_tuple` (`webtransport.rs:219`) | Canonical WebTransport handshake, capsule & Origin helpers for H2 & H3 |
| `marbhttp-header-secure/src/sig_crypto.rs` | `ct_eq` (`sig_crypto.rs:26`), `ed25519_verify` (`sig_crypto.rs:1190`) | Pure-Rust constant-time SHA-256/512, HMAC & Ed25519 |

### Integration Test Suite & Example Inventory
- **Example**: `marbhttp-header-secure/examples/validate_request.rs`.
- **Harness & Shared Helpers (`tests/`)**: `tests/integration.rs`, `tests/common/{mod.rs, counting_sink.rs, no_claim.rs, vectored_writer.rs}`.
- **19 Case Modules (`tests/cases/`)**:
  - **Core Framing, Map, URI & Sinks**: `compact_framing_validator.rs`, `foundations_q01.rs`, `header_map_and_sfv.rs`, `header_map_retain.rs`, `hot_paths_and_avx2.rs`, `shared_primitives.rs`, `suite.rs`, `uri_cookie_sink.rs`.
  - **Security & Browser Codecs**: `browser_sec_and_cors.rs`, `cookie_jar.rs`, `cors_forwarded_auth.rs`, `csp_and_codecs.rs`, `security_and_unwind_regressions.rs`.
  - **Pool, Transcoding, RFC Hardening & Parity**: `pool.rs`, `transcode.rs`, `hardening_perf_rfcs.rs`, `parity_codecs.rs`, `competitor_parity.rs`, `coverage_and_contracts.rs`.

### Line-Level Audit & Bloat / Hotspot Map
- **Largest modules (`HEAD` `0bdc985`)**: `uri.rs` (`3,213` LOC), `arena.rs` (`2,701` LOC), `cookie.rs` (`2,700` LOC), `lib.rs` (`2,359` LOC), `media.rs` (`2,194` LOC), `binary_http.rs` (`2,155` LOC), `cache.rs` (`2,149` LOC), `header_map.rs` (`2,137` LOC), and `pool.rs` (`2,000` LOC).
- **Zero-provenance-violation hygiene**: `0` pointer-to-integer casts across all 48 modules (`verify_guardrails.sh --strict-provenance-zero`).
- **Zero-panic hot paths**: Only 1 audited cold panic site in `extensions.rs`, capped by `scripts/verify_guardrails.sh`.
- **Simplification candidates**: Splitting `CookieJar` (`alloc`) from core `no_std` cookie parsing in `cookie.rs` and `SlabPriorityScheduler` into a dedicated submodule of `arena.rs` remain clean future readability candidates without changing any public API.
- **Companion deep dives**: See [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) (14 core modules) and [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) (34 security, caching, negotiation, extension, pool, crypto, WebTransport, and wire-codec modules).
