# `marbhttp-header-secure` (Core 14 Modules) — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security and protocol foundation shared by all other crates in `mustafa-phd/mh`. See [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) for the crate-wide overview (`52` modules, `48,773` LOC at `HEAD` `4a204342`, post-PR `#1113`). This document covers its **14 core modules** (strict RFC 9110/9112 head validation, anti-smuggling, `seed_intmap_entropy`, O(1) header dispatch, `HeaderMap` with zero-copy H2/H3 cleanliness bitmask & `arena`, `RequestHead`/`ResponseHead`, `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink`, `TypedHeader`, `uri`, `http1_encode` with `IoSlice` vectored I/O, `trailer_allowlist`, and `range`). For the remaining **38** security, caching, negotiation, extension, pool, crypto, OHTTP, MASQUE, Proxy-Status, WebSocket, WebTransport, and shared H2/H3 codec modules (including `proto_shared.rs`), see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std", "proto-h2-h3", "crypto", "extensions", "pool"]`, `alloc`, `std` (`["alloc"]`).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Core 14 Module Inventory (`HEAD` `4a204342`)

| # | File | Lines | Feature Gate | Responsibility |
|---|---|---:|---|---|
| 1 | `src/lib.rs` | 2,316 | core | Root re-exports, `_swar` bit-parallel helpers, `seed_intmap_entropy`, shared static `.rodata` `CHAR_FLAGS` / `TE_TOKEN_CHARS` LUTs, shared macros (`ensure!`, `bail_if!`, `define_capsule_reader!`), `parse_content_length`, `host_valid`, `te_chunked`, `trim_ows`, `value_control_free` |
| 2 | `src/types.rs` | 274 | core | `Span`, `Header`, `HeadMeta`, `SecureConfig` (strict fail-closed defaults), `SecureError`, `SecureMetadata`, `SecureOutcome`, `SecureResponseOutcome`, `ResponseFraming`, `ConnectionSignals`, `ParseError` |
| 3 | `src/validate.rs` | 2,040 | core | `FramingState`, `FusedScan`, `validate_request_headers_strict`, `validate_response_headers`, `validate_preparsed_*`, `validate_method`, `is_forbidden_trailer_*`, `matches_obfuscated_header` |
| 4 | `src/known_header.rs` | 367 | core | 70-variant `KnownHeader`, compile-time PHF `classify_known_header`, stack-allocated `HeaderIndex`, hop-by-hop & protected forwarding classification |
| 5 | `src/header_map.rs` | 1,974 | `alloc` | Keyed hash-flood-resistant `HeaderMap` (backed by `KeyValTable<(u32, u32)>`), `HeaderKey`, `Entry`/`OccupiedEntry`/`VacantEntry`, indexing/sensitive flags, `_is_h2_h3_connection_clean` O(1) bitmask check, iterators |
| 6 | `src/arena.rs` | 1,606 | `alloc` | Compact inline-or-heap byte arena (`FieldBlock`, `ArenaEntry`, `FieldBlockInlineParts`, unified `KeyValTable<V>` & `IntMap`); `SlabPriorityScheduler<K>` in `proto_shared.rs` |
| 7 | `src/head.rs` | 491 | `alloc` | `RequestHead`, `ResponseHead` (using `sink::StackSpillBuf`), `sanitize_hop_by_hop`, typed-header & `Extensions` accessors |
| 8 | `src/extensions.rs` | 354 | `alloc` | Type-erased `Extensions` map (`SMALL_CAP` inline fast path + `KeyValTable<ExtSlot>` keyed lookup) |
| 9 | `src/sink.rs` | 915 | core (+`alloc`) | `ByteSink`, `SliceSink`, `BoundedVecSink`, `OffsetVecSink`, `StackSpillBuf<N>`, `StageSink`, `SinkOverflow`, `DynSinkRef`, `write_atomic`, percent-encoding helper |
| 10 | `src/typed.rs` | 407 | core | `TypedHeader`, `CombinableTypedHeader`, `TypedHeaderName`, `TypedInsertError`, `decode_combined`, standard typed headers (`Host`, `ContentLength`, `TransferEncoding`, `Connection`, etc.) |
| 11 | `src/uri.rs` | 2,873 | core (+`alloc`) | RFC 3986 target/authority/host/IPv4/IPv6/port/path/query parser, percent-decoding (`Decoded`), path normalization (`MAX_NORMALIZE_DEPTH`), `UriBuilder` |
| 12 | `src/http1_encode.rs` | 636 | core (+`alloc`/`std`) | Safe HTTP/1.1 head encoder (`encode_http1_*`), `canonical_reason`, CRLF-injection prevention, plus `std` `IoSlice` vectored head+body writers (`write_http1_*_vectored*`, `write_vectored_head_and_body`, `Http1WriteError`) |
| 13 | `src/trailer_allowlist.rs` | 345 | core | `TrailerAllowlist` (`MAX_CUSTOM_ALLOWLIST`), `KnownHeader` bitmask + inline custom hash slots, `from_trailer_header` |
| 14 | `src/range.rs` | 597 | core | `ByteRangeSpec`, `ContentRange`, `ResolvedByteRange`, `RangeError`, `parse_range_header`, `parse_byte_ranges_into`, `parse_content_range`, `format_content_range`, SWAR decimal helpers |

### Cross-Crate Consumers of Core Primitives

```text
marbhttp-header-secure (core)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, _swar ──► marbhttp-header
  ├── ByteSink, SliceSink, BoundedVecSink, TrailerAllowlist, KnownHeader     ──► marbhttp-body, marbhttp-body-secure
  ├── HeaderMap (_is_h2_h3_connection_clean), FieldBlock, KnownHeader, Extensions, RequestHead ──► marbhttp-h2, marbhttp-h3
  └── ResponseFraming, is_forbidden_trailer_*, sanitize_hop_by_hop           ──► all protocol crates
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (2,365 lines) — Root, `_swar`, & Character LUTs
- **`pub mod _swar`** (`lib.rs:328`, `#[doc(hidden)]`): Portable 64-bit SWAR primitives (`pack8`, `word_has_mask`, `eq_ascii_4`, `eq_ascii_8`, `eq_ascii_ci`, `skip_ows`, `skip_ows_sep`, `scan_token_end`, `scan_quoted_end`, `finish_short_secure_headers`).
- **Hash Seeding (`no_std` vs `std`)**: Under `std`, keyed tables seed from `std::collections::hash_map::RandomState`. Under `no_std + alloc`, `INTMAP_SEED` (`lib.rs:345`) mixes an atomic counter; embedded callers without ASLR should use `HeaderMap::with_seed`.
- **Character & Token LUTs**:
  - `HEX_LOWER` (`lib.rs:430`), `HEX_UPPER`, `P10`.
  - `SEC_LEN_MASK_REQ: u64` (`lib.rs:611`) & `SEC_LEN_MASK_RESP`: O(1) length-bitmask fast filter of header-name lengths that could match any security-critical framing/routing header.
  - `CHAR_FLAGS_CONST` (`lib.rs:862`): Single-byte bitmask table classifying `tchar`, `vchar`, `pchar`, `unreserved`, `sub-delims`, `ows`, `hex`, `digit`.
  - `TE_TOKEN_CHARS` (`lib.rs:1204`): Valid `Transfer-Encoding` token characters.
- **Shared Macros**: `ensure!`, `bail_if!`, `doc_struct!`, `doc_enum!`, `doc_struct_enum!`, `pub_consts!`, `impl_default!`, `pub_getters!`, `define_capsule_reader!` (reused by `marbhttp-h2` and `marbhttp-h3`).

### 2. `src/types.rs` (336 lines) — Core Data Types, Limits & Error Taxonomy
- **`SecureConfig`** (`types.rs:6`) & **`SecureError`** (`types.rs:23`): Fail-closed config struct and exhaustive error enum.
- **`HeadMeta`** (`types.rs:32`): Compact parser-to-validator handoff (`known_method: 0..=9`, `strict_crlf: bool`, `leading_empty_lines: u16`).
- **Wire Spans**: `#[repr(C)] pub struct Span { pub off: u32, pub len: u32 }` (`types.rs:59`, 8 bytes) and `#[repr(C)] pub struct Header { pub name: Span, pub value: Span }` (16 bytes). `Span::get` uses `checked_add`; `Span::as_range` uses `saturating_add` (panic-free).
- **`ResponseFraming`** (`types.rs:97`): `NoBody | ContentLength(u64) | Chunked | CloseDelimited` determined by `is_no_body_response` (`HEAD`, `1xx`, `204`, `304`, `2xx CONNECT`).
- **`ConnectionSignals(u8)`** (`types.rs:104`): 3-bit bitfield (`keep-alive = 1`, `close = 2`, `upgrade = 4`) with `persists(version)`.
- **`SecureConfig` Fail-Closed Defaults** (`types.rs:307`):
  - `max_head = 65_536`, `max_headers = 48`, `max_name = 256`, `max_value = 65_536`, `strict_no_underscores = true`, `allow_te_list = false`, `strict_crlf = true`, `max_leading_empty_lines = 0` (`types.rs:307`), `allow_leading_empty_crlf = false`, `allow_missing_reason_sp = false`, `max_content_length = i64::MAX as u64`, `allow_any_method = false`, `max_target = 65_536`, `allow_browser_target = false`, `allow_extended_connect = false`, `require_authority_or_host = false`.

### 3. `src/validate.rs` (1,493 lines) — Anti-Smuggling & Framing Validation
- **`FusedScan`** (`validate.rs:13`): Zero-copy fast-path accumulator populated during SIMD header scanning to avoid re-scanning non-security headers.
- **`FramingState`** (`validate.rs:91`): Incremental bitflag state machine enforcing RFC 9110/9112 request/response framing invariants: rejects CL+TE, duplicate `Content-Length`, duplicate/invalid `Transfer-Encoding`, missing/duplicate/mismatched `Host`, `Connection` nominating framing headers, unexpected body on `1xx`/`204`/`304`/`2xx CONNECT`, and obfuscated framing/connection/trailer names (`matches_obfuscated_header`).
- **Public entry points**: `validate_response_headers` (`validate.rs:1248`), `validate_request_headers_strict` (`validate.rs:1265`), `validate_preparsed_request_headers`, `validate_preparsed_response_headers`, `validate_method`, `is_forbidden_trailer_name`, `is_forbidden_trailer_known`.

### 4. `src/known_header.rs` (424 lines) — O(1) Header Dispatch & `HeaderIndex`
- **`KnownHeader`** (`known_header.rs:13`, `#[repr(u8)]`): Exactly **70** standard HTTP/1.x, CORS, caching, forwarding, and WebSocket headers packed into a single contiguous `.rodata` string (`KNOWN_NAMES_FLAT`) with `(u16, u8)` spans.
- **`HeaderIndex`** (`known_header.rs:87`): Stack-allocated, `Copy` (`79`-byte) index (`slots: [u8; 70]`, `multi_lo: u64`, `multi_hi: u8`).
- **`classify_known_header`** (`known_header.rs:164`): O(1) case-insensitive classifier using a compile-time perfect hash table.
- **Hop-by-hop & forwarding helpers**: `HOP_BY_HOP_KNOWN_MASK` (`known_header.rs:210`), `is_hop_by_hop_known`, `is_hop_by_hop_header`, `is_protected_forwarding_header`, `is_protected_connection_target`.

### 5. `src/header_map.rs` (2,269 lines, `alloc`) — Keyed `HeaderMap`
- **`HeaderKey` trait** (`header_map.rs:34`): Implemented for `KnownHeader`, `&[u8]`, `&str`, etc., enabling zero-allocation O(1) lookup for known headers and keyed-hash lookup for custom headers.
- **`HeaderMap`** (`header_map.rs:198`): Preserves insertion order, tracks per-entry `SENSITIVE_BIT` (never-index flag for HPACK/QPACK), backed by `arena::FieldBlock` + unified `KeyValTable<(u32, u32)>` (`with_seed` / `with_capacity_and_seed`) and `OffsetVecSink`.
- **Zero-Copy H2/H3 Fast-Path (`header_map.rs:931`)**: `_is_h2_h3_connection_clean(&self) -> bool` uses precomputed known-header bitmasks to confirm in O(1) that no forbidden HTTP/1.1 connection-specific headers (`connection`, `transfer-encoding`, `upgrade`, `te`, `keep-alive`, `proxy-connection`) are present, pairing with `proto_shared::{for_each_header_map_entry, with_header_map_stack}` in `marbhttp-h2` and `marbhttp-h3`.

### 6. `src/arena.rs` (1,816 lines, `alloc`) — Compact Byte Arena & `KeyValTable<V>`
- **`FieldBlockInlineParts`** (`arena.rs:17`) & **`FieldBlock`** (`arena.rs:48`): Hybrid inline-buffer / heap-`Vec<u8>` storage for `(name, value)` pairs + per-entry metadata (`ArenaEntry<M>`) and validation provenance/static masks.
- **Unified `KeyValTable<V>`** (`arena.rs:942`): Pure-safe keyed open-addressed hash table shared across `HeaderMap`, `Extensions`, `CookieJar`, and `IntMap` (HPACK/QPACK dynamic tables).
- **Cleanup note**: `SchedState` and `SlabPriorityScheduler<K>` were extracted from `arena.rs` into `proto_shared.rs:124–146` in Wave 122-B (`-885` LOC in `arena.rs`).

### 7. `src/head.rs` (603 lines, `alloc`) — `RequestHead` & `ResponseHead`
- **`RequestHead`** & **`ResponseHead`**: Owned HTTP message head combining method/target (or status/reason, backed by `sink::StackSpillBuf<N>`), HTTP version, `HeaderMap`, and `Extensions`, plus RFC 9110 §7.6.1 `sanitize_hop_by_hop`.

### 8. `src/extensions.rs` (420 lines, `alloc`) — Type-Map `Extensions`
- **`Extensions`**: `Clone + Send + Sync + 'static` type-keyed extension map with inline small-buffer optimization (`SMALL_CAP`) before spilling to `KeyValTable<ExtSlot>` (`with_seed`).

### 9. `src/sink.rs` (828 lines) — Zero-Alloc `ByteSink`, `StageSink`, `StackSpillBuf` & `OffsetVecSink`
- **`SinkOverflow`** (`sink.rs:7`): Zero-sized overflow error returned when a fixed or bounded buffer is full.
- **`ByteSink` trait** (`sink.rs:20`): Unified write sink implemented for `SliceSink<'a>`, `BoundedVecSink<'a>` (`alloc`), `Vec<u8>` (`alloc`), `OffsetVecSink<'a>`, `StackSpillBuf<const N: usize>`, `StageSink`, and `DynSinkRef<'a, S>` (`as_dyn_sink`).
- **`write_atomic`** (`sink.rs:492`): Rolls back partial writes via `truncate(start)` if an encoder closure fails mid-write.

### 10. `src/typed.rs` (469 lines) — `TypedHeader` & Standard Typed Headers
- **`TypedHeader<'a>`** (`typed.rs:78`), **`CombinableTypedHeader<'a>`** (`typed.rs:91`), & **`decode_combined`** (`typed.rs:97`): Traits binding header types to `TypedHeaderName` with `decode` and `encode<S: ByteSink + ?Sized>`.
- **Built-in typed headers**: `Host`, `ContentLength`, `TransferEncoding`, `Connection`, `LastModified`, `Expires`, `IfModifiedSince`, `IfUnmodifiedSince`, `ProxyAuthorization`, `AccessControlAllowCredentials`, `AccessControlMaxAge`, `AccessControlExposeHeaders`, `AcceptRanges`, `Location`, `Referer`, `UserAgent`, `Server`, `MaxForwards`.

### 11. `src/uri.rs` (3,216 lines) — RFC 3986 URI, Authority & Path Normalization
- **Fast validation & zero-copy parsers**: `parse_authority`, `parse_authority_bytes`, `parse_target`, `parse_target_with_browser`, `parse_target_bytes`, `parse_path_and_query`, `QueryIter`.
- **Percent-decoding, resolution & normalization**: `Decoded<'a>`, dot-segment removal bounded by `MAX_NORMALIZE_DEPTH`, `resolve_reference*`, `UriBuilder`, and `SinkQueryBuilder` (`QueryBuilder`).

### 12. `src/http1_encode.rs` (747 lines) — Injection-Safe HTTP/1.1 & Vectored `IoSlice` Encoder
- **Head encoders**: `canonical_reason`, `encode_http1_request_head` (`http1_encode.rs:388`), `encode_http1_request_head_version`, `encode_http1_response_head`, `encode_http1_response_head_version`, plus `*_map` / `*_map_version` (`alloc`) variants taking `HeaderMap`. Strictly rejects CR/LF/NUL (`Http1EncodeError`).
- **Vectored `IoSlice` head + body writers (`std`, `http1_encode.rs:588–746`)**: `write_vectored_head_and_body` (`http1_encode.rs:588`), `write_http1_request_vectored` (`http1_encode.rs:691`), `write_http1_request_vectored_version`, `write_http1_response_vectored` (`http1_encode.rs:704`), `write_http1_response_vectored_version`, `write_http1_request_map_vectored*`, `write_http1_response_map_vectored*`, and `Http1WriteError`.

### 13. `src/trailer_allowlist.rs` (387 lines) — RFC 9110 §6.5.1 Trailer Allowlist
- **`TrailerAllowlist<'a>`** (`trailer_allowlist.rs:90`): Zero-allocation allowlist combining a `KnownHeader` bitmask with inline custom hash slots (`empty`, `with_known`, `from_slice`, `try_from_slice`, `from_trailer_header`, `extend_from_trailer_header`). Explicitly rejects forbidden framing/routing/auth trailer names.

### 14. `src/range.rs` (652 lines) — RFC 9110 §14 `Range` & `Content-Range`
- **`ResolvedByteRange`** (`range.rs:22`), **`ContentRange`** (`range.rs:51`), **`ByteRangeSpec`** (`range.rs:255`), **`RangeError`**, **`IfRange`**.
- **Functions**: `parse_range_header` (`range.rs:513`), `parse_byte_ranges_into`, `resolve_byte_ranges`, `coalesce_byte_ranges`, `resolve_byte_ranges_coalesced`, `parse_content_range`, `format_content_range`, `format_unsatisfied_content_range`, `parse_if_range`, plus `_swar_dec4_le` / `_swar_dec8_le` reused by `marbhttp-header::range`.
