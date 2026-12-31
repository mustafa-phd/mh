# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (`42` source modules, `40,501` LOC).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).

Because the crate spans 42 modules, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with PR `#819` strict defaults, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock` (`header_map.rs`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **28 Security, Extension, Pool, Crypto & Wire-Codec Modules**: `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust HMAC-SHA256/512 & Ed25519), `digest.rs` (RFC 9530), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>`), `forwarded.rs` (RFC 7239 + CIDR), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar
  │     └──► marbhttp-header (SIMD fused secure parsing & validation)
  ├── ByteSink, SliceSink, BoundedVecSink, StageSink, DynSinkRef, write_atomic, TrailerAllowlist, KnownHeader
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding & trailer allowlists)
  ├── binary_http, huffman, codec::{prefixed_int, varint, capsule}, origin, priority::ExtensiblePriority,
  │   early_data, base64, arena::{FieldBlock, KeyValTable}, HeaderMap, RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/9218/9297) & marbhttp-h3 (RFC 9114/9204/9220/9297/8470)
  └── All 28 typed security/extension/pool/crypto codecs (auth, cookie, cors, csp, browser_sec, http_sig, sig_crypto, compression_dict, early_data, pool, sfv, ...)
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 42-Module Inventory (`marbhttp-header-secure/src/`)

| Group | Modules (exact LOC on `main`) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,079), `types.rs` (306), `validate.rs` (1,514), `known_header.rs` (417) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Sinks & Encoding (10)** | `arena.rs` (2,707), `header_map.rs` (2,100), `head.rs` (472), `extensions.rs` (408), `sink.rs` (705), `typed.rs` (521), `uri.rs` (3,148), `http1_encode.rs` (582), `trailer_allowlist.rs` (428), `range.rs` (256) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (978), `cookie.rs` (3,205), `cors.rs` (1,689), `csp.rs` (869), `browser_sec.rs` (790), `hsts.rs` (227), `redirect.rs` (354) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto & Proxies (4)** | `http_sig.rs` (1,418), `sig_crypto.rs` (962), `digest.rs` (499), `forwarded.rs` (1,286) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context.rs` (468), `baggage.rs` (508), `server_timing.rs` (592), `cdn_cache.rs` (738), `altsvc.rs` (794), `link.rs` (433), `content_disposition.rs` (639), `compression_dict.rs` (373), `early_data.rs` (381), `pool.rs` (399) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades & Origins (3)** | `priority.rs` (1,350), `websocket.rs` (901), `origin.rs` (148) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared Wire Codecs (4)** | `binary_http.rs` (2,228), `codec.rs` (1,121), `base64.rs` (451), `huffman.rs` (1,057) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Recent Hardening & Architectural Consolidations (PRs `#777`–`#819`)

1. **Fail-Closed `SecureConfig` Defaults (PR `#819`)**:
   - `max_leading_empty_lines` now defaults to **`0`** (previously `1`), and both `allow_leading_empty_crlf` (`false`) and `allow_missing_reason_sp` (`false`) are strictly opt-in via `SecureConfig::with_allow_leading_empty_crlf(true)` / `with_allow_missing_reason_sp(true)`.
2. **Shared Static `.rodata` LUTs, `StageSink` Batching & O(1) Dispatch (PRs `#807`, `#810`)**:
   - `sink.rs` adds `StageSink` stack-buffered batching to minimize virtual `ByteSink` dispatch overhead across encoders.
   - `browser_sec.rs` uses O(1) `SecFetchDest` dispatch; `websocket.rs` adds O(1) subprotocol negotiation; `cookie.rs` and `huffman.rs` share compact static `.rodata` LUTs with improved inline hygiene.
3. **New Protocol Capabilities (`compression_dict`, `early_data`, `pool`, `sig_crypto`)**:
   - RFC 9842 HTTP negotiation headers (`compression_dict.rs`), RFC 8470 0-RTT early-data policy (`early_data.rs`, shared with `marbhttp-h3`), sans-IO `ConnectionPool<T>` (`pool.rs`), and zero-dep pure-Rust HMAC-SHA256/512 + Ed25519 signing/verification (`sig_crypto.rs`).
4. **Unified Keyed Hash Table & Sinks (`KeyValTable<V>`, `StackSpillBuf`, `OffsetVecSink`)**:
   - Consolidates open-addressed keyed hash tables across `HeaderMap`, `Extensions`, `CookieJar`, and `arena::IntMap` with OS-seeded `RandomState` (`std`) and explicit `with_seed(u64)` (`no_std + alloc`) HashDoS resistance.
   - `DynSinkRef<'a, S>` / `as_dyn_sink` minimizes monomorphization `.text` bloat across `ByteSink` encoders (gated by `bench/verify/check_bytesink_bloat.sh`).

### Bloat & Hygiene Audit
- `marbhttp-header-secure/src/` contains 1 audited legacy pointer-to-integer cast (`lib.rs`, address-only fallback seed mixing in `no_std` mode) and 1 audited cold panic site (`extensions.rs`), both capped by `scripts/verify_guardrails.sh`.
- `cookie.rs` (`3,205` LOC) and `uri.rs` (`3,148` LOC) are the largest modules in the crate; splitting `CookieJar` (`alloc`) from core `no_std` cookie parsing would improve navigability.
- All 23 integration test files are consolidated under `marbhttp-header-secure/tests/integration.rs` + `tests/cases/*` (PR `#818`).
