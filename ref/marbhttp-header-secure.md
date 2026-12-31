# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (`44` source modules, `39,373` LOC).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).

Because the crate spans 44 modules, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs` with PR `#819` strict defaults, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock` (`header_map.rs`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **30 Security, Extension, Pool, Crypto & Wire-Codec Modules**: `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `sig_crypto.rs` (pure-Rust HMAC-SHA256/512 & Ed25519), `digest.rs` (RFC 9530 + `Unencoded-Digest`), `forwarded.rs` (RFC 7239 + CIDR), `client_cert.rs` (RFC 9440 `Client-Cert` / `Client-Cert-Chain`), `transcode.rs` (RFC 9110/9111 `no-transform`, ETag weakening & Range stripping), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211 + `No-Vary-Search`), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `compression_dict.rs` (RFC 9842), `early_data.rs` (RFC 8470), `pool.rs` (sans-IO `ConnectionPool<T>`), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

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
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/8470/9218/9297) & marbhttp-h3 (RFC 9114/9204/9220/9297/8470)
  └── All 30 typed security/extension/pool/crypto codecs (auth, cookie, cors, csp, browser_sec, http_sig, sig_crypto,
      client_cert, transcode, compression_dict, early_data, pool, sfv, ...)
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 44-Module Inventory (`marbhttp-header-secure/src/`)

| Group | Modules (exact LOC on `main`) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,046), `types.rs` (306), `validate.rs` (1,500), `known_header.rs` (417) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Sinks & Encoding (10)** | `arena.rs` (2,714), `header_map.rs` (2,107), `head.rs` (472), `extensions.rs` (408), `sink.rs` (776), `typed.rs` (522), `uri.rs` (3,008), `http1_encode.rs` (559), `trailer_allowlist.rs` (428), `range.rs` (256) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (945), `cookie.rs` (2,947), `cors.rs` (1,613), `csp.rs` (855), `browser_sec.rs` (748), `hsts.rs` (227), `redirect.rs` (349) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures, Crypto, Proxies & Transcode (6)** | `http_sig.rs` (1,298), `sig_crypto.rs` (883), `digest.rs` (462), `forwarded.rs` (1,045), `client_cert.rs` (253), `transcode.rs` (251) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching, Dicts, 0-RTT & Pool (10)** | `trace_context.rs` (443), `baggage.rs` (449), `server_timing.rs` (526), `cdn_cache.rs` (785), `altsvc.rs` (772), `link.rs` (430), `content_disposition.rs` (520), `compression_dict.rs` (282), `early_data.rs` (335), `pool.rs` (381) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades & Origins (3)** | `priority.rs` (1,429), `websocket.rs` (831), `origin.rs` (148) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared Wire Codecs (4)** | `binary_http.rs` (2,117), `codec.rs` (1,035), `base64.rs` (451), `huffman.rs` (1,044) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Recent Hardening & Architectural Consolidations (PRs `#777`–`#854`)

1. **Fail-Closed `SecureConfig` Defaults (PR `#819`)**:
   - `max_leading_empty_lines` defaults to **`0`**, and both `allow_leading_empty_crlf` (`false`) and `allow_missing_reason_sp` (`false`) are strictly opt-in via `SecureConfig::with_allow_leading_empty_crlf(true)` / `with_allow_missing_reason_sp(true)`.
2. **New RFC Protocol Additions (`client_cert`, `transcode`, `No-Vary-Search`, `Unencoded-Digest`, Waves 105–106)**:
   - `client_cert.rs` (`253`L): RFC 9440 `Client-Cert` and `Client-Cert-Chain` Structured Field Values parsers & encoders.
   - `transcode.rs` (`251`L): RFC 9110 §8.8.3/§14 & RFC 9111 §5.2.1.6/§5.2.2.6 `no-transform` checks, ETag weakening, and `Range` stripping for content transcoding proxies.
   - `cdn_cache.rs` (`785`L): Adds RFC `No-Vary-Search` (`NoVarySearch`, `NoVarySearchParams`, `NoVarySearchStringIter`).
   - `digest.rs` (`462`L): Adds `Unencoded-Digest` (`UnencodedDigest`), `Want-Unencoded-Digest` (`WantUnencodedDigest`), and `is_deprecated_algorithm`.
3. **Waves 105–106 Compaction (`#826`, `#832`, `#836`, `#841`, `#849`, `#854`)**:
   - Reduced total crate LOC from `40,501` to `39,373` (`-1,128` LOC net even after adding `client_cert.rs` and `transcode.rs`) by deduplicating SFV/codec/crypto/cookie/URI helpers and tightening shared LUTs.
4. **Shared Static `.rodata` LUTs, `StageSink` Batching & O(1) Dispatch (PRs `#807`, `#810`)**:
   - `sink.rs` adds `StageSink` stack-buffered batching to minimize virtual `ByteSink` dispatch overhead across encoders.
   - `browser_sec.rs` uses O(1) `SecFetchDest` dispatch; `websocket.rs` adds O(1) subprotocol negotiation; `cookie.rs` and `huffman.rs` share compact static `.rodata` LUTs with improved inline hygiene.
5. **Unified Keyed Hash Table & Sinks (`KeyValTable<V>`, `StackSpillBuf`, `OffsetVecSink`)**:
   - Consolidates open-addressed keyed hash tables across `HeaderMap`, `Extensions`, `CookieJar`, and `arena::IntMap` with OS-seeded `RandomState` (`std`) and explicit `with_seed(u64)` (`no_std + alloc`) HashDoS resistance.
   - `DynSinkRef<'a, S>` / `as_dyn_sink` minimizes monomorphization `.text` bloat across `ByteSink` encoders (gated by `bench/verify/check_bytesink_bloat.sh`).

### Bloat & Hygiene Audit
- `marbhttp-header-secure/src/` contains 1 audited legacy pointer-to-integer cast (`lib.rs`, address-only fallback seed mixing in `no_std` mode) and 1 audited cold panic site (`extensions.rs`), both capped by `scripts/verify_guardrails.sh`.
- `uri.rs` (`3,008` LOC) and `cookie.rs` (`2,947` LOC) are the largest modules in the crate; splitting `CookieJar` (`alloc`) from core `no_std` cookie parsing would improve navigability.
- All 23 integration test files are consolidated under `marbhttp-header-secure/tests/integration.rs` + `tests/cases/*` (PR `#818`).
