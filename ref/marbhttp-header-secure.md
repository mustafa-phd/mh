# `marbhttp-header-secure` — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security, header storage, and RFC wire-codec foundation shared by all other crates in `mustafa-phd/mh` (`38` source modules, `37,251` LOC).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).

Because the crate spans 38 modules, detailed file-by-file symbol and line-level documentation is split into two companion documents:
- **[`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md)** — **14 Core Modules**: RFC 9110/9112 anti-smuggling & framing validation (`validate.rs`, `types.rs`, `lib.rs`), O(1) header dispatch (`known_header.rs`), `HeaderMap` + `KeyValTable<V>`/`FieldBlock` (`header_map.rs`, `arena.rs`), `RequestHead`/`ResponseHead` (`head.rs`), `Extensions` (`extensions.rs`), `ByteSink`/`StackSpillBuf`/`OffsetVecSink` (`sink.rs`), `TypedHeader` (`typed.rs`), RFC 3986 `uri.rs`, injection-safe `http1_encode.rs`, `trailer_allowlist.rs`, and `range.rs`.
- **[`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)** — **24 Security, Extension & Wire-Codec Modules**: `auth.rs` (with `ZeroizeBuf`), `cookie.rs`, `cors.rs`, `csp.rs`, `browser_sec.rs`, `hsts.rs`, `redirect.rs`, `http_sig.rs` (RFC 9421), `digest.rs` (RFC 9530), `forwarded.rs` (RFC 7239 + CIDR), `trace_context.rs`, `baggage.rs`, `server_timing.rs`, `cdn_cache.rs` (RFC 9213/9211), `altsvc.rs` (RFC 7838), `link.rs` (RFC 8288), `content_disposition.rs` (RFC 6266/8187), `priority.rs` (RFC 9218 + RFC 9651 `sfv`), `websocket.rs` (RFC 6455), `origin.rs` (RFC 8336/9412), `binary_http.rs`, `codec.rs` (`prefixed_int`/`varint`/`capsule`), `base64.rs`, and `huffman.rs`.

---

## Part 1: Architecture & Cross-Crate Communication

### Shared Primitives Exported to Downstream Crates

```text
marbhttp-header-secure (0 external deps, #![forbid(unsafe_code)], core-only or +alloc/+std)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, FusedScan, _swar
  │     └──► marbhttp-header (SIMD fused secure parsing & validation)
  ├── ByteSink, SliceSink, BoundedVecSink, DynSinkRef, write_atomic, TrailerAllowlist, KnownHeader
  │     └──► marbhttp-body & marbhttp-body-secure (zero-alloc encoding & trailer allowlists)
  ├── binary_http, huffman, codec::{prefixed_int, varint, capsule}, origin, priority::ExtensiblePriority,
  │   base64, arena::{FieldBlock, KeyValTable}, HeaderMap, RequestHead, ResponseHead, Extensions
  │     └──► marbhttp-h2 (RFC 9113/7541/8441/9218/9297) & marbhttp-h3 (RFC 9114/9204/9220/9297)
  └── All 24 typed security/extension codecs (auth, cookie, cors, csp, browser_sec, http_sig, sfv, ...)
        └──► Re-exported by marbhttp-header and exercised by bench/ (httpbin_mh, rfc_conformance, sec_diff)
```

### Complete 38-Module Inventory (`marbhttp-header-secure/src/`)

| Group | Modules (LOC on `main`) | Companion Reference |
|---|---|---|
| **Core Framing, Validation & Dispatch (4)** | `lib.rs` (2,012), `types.rs` (304), `validate.rs` (1,471), `known_header.rs` (417) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Core Storage, Sinks & Encoding (10)** | `arena.rs` (2,707), `header_map.rs` (2,100), `head.rs` (472), `extensions.rs` (408), `sink.rs` (617), `typed.rs` (521), `uri.rs` (3,148), `http1_encode.rs` (547), `trailer_allowlist.rs` (428), `range.rs` (256) | [`marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) |
| **Auth, Cookies & Browser Security (7)** | `auth.rs` (978), `cookie.rs` (3,170), `cors.rs` (1,689), `csp.rs` (869), `browser_sec.rs` (763), `hsts.rs` (227), `redirect.rs` (327) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Integrity, Signatures & Proxies (3)** | `http_sig.rs` (1,283), `digest.rs` (442), `forwarded.rs` (1,286) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Observability, Caching & Links (7)** | `trace_context.rs` (468), `baggage.rs` (508), `server_timing.rs` (566), `cdn_cache.rs` (691), `altsvc.rs` (355), `link.rs` (433), `content_disposition.rs` (632) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Priorities, Upgrades & Origins (3)** | `priority.rs` (1,350), `websocket.rs` (811), `origin.rs` (148) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |
| **Binary HTTP & Shared Wire Codecs (4)** | `binary_http.rs` (2,230), `codec.rs` (1,121), `base64.rs` (451), `huffman.rs` (1,045) | [`marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) |

---

## Part 2: Recent Architectural Consolidations (PRs `#777`, `#779`, `#786`)

1. **Unified Keyed Hash Table (`KeyValTable<V>` in `src/arena.rs:1031`)**:
   - Consolidates open-addressed keyed hash tables across `HeaderMap` (`KeyValTable<(u32, u32)>`), `Extensions` (`KeyValTable<ExtSlot>`), `CookieJar` (`KeyValTable<DomainChain>`, `KeyValTable<u16>`, `KeyValTable<u32>`), and `arena::IntMap` (`KeyValTable<u32>`), eliminating duplicated probing/rehash logic while preserving OS-seeded `RandomState` (`std`) and explicit `with_seed(u64)` (`no_std + alloc`) HashDoS resistance.
2. **Consolidated Sink & Spill Buffers (`src/sink.rs`)**:
   - **`StackSpillBuf<const N: usize>`** (`sink.rs:327`): Inline fixed-stack buffer that spills to `Vec<u8>` on overflow and implements `ByteSink`; reused by `head.rs` (`SmallBytes<N>`) and `codec.rs` (`StageBufN<N>`).
   - **`OffsetVecSink<'a>`** (`sink.rs:282`): `ByteSink` adapter writing directly into a shared backing `Vec<u8>` relative to a `base` offset (`HeaderMap` typed-header encoding without intermediate allocations).
   - **`DynSinkRef<'a, S>` / `as_dyn_sink`** (`sink.rs:505–515`): Minimizes monomorphization `.text` bloat across `ByteSink` encoders (gated by `bench/verify/check_bytesink_bloat.sh`).
3. **Single-Pass Encoders & `.rodata`/Macro Hygiene (PR `#786`)**:
   - Single-pass direct-to-`ByteSink` encoders across `browser_sec.rs`, `content_disposition.rs`, `cors.rs`, `forwarded.rs`, and `origin.rs`, eliminating redundant pre-validation or double-pass formatting while maintaining atomic rollback via `write_atomic`.
   - Compact `.rodata` tables and cleaned-up Huffman decode tables (`huffman.rs`, removing unreachable fast paths in PR `#779`).
4. **Credential Zeroization & RFC 9421 Hardening (PRs `#777`, `#779`)**:
   - `auth.rs` scrubs Basic authentication bridge buffers using `zeroize_bytes` / RAII `ZeroizeBuf<const N: usize>`.
   - `http_sig.rs` enforces single-pass parse validation, invalidates stale `raw_params` on mutation, and optimizes §2.5 signature-base canonicalization.
   - `header_map.rs` optimizes prevalidated ingestion from H2/H3 decoded spans (`_push_prevalidated`, `_extend_from_prevalidated_spans`, `_populate_from_decoded_spans`).
