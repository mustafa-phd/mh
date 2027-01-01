# `marbhttp-header-secure` (Core 14 Modules) — Technical Reference

`marbhttp-header-secure` is the zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-capable security and protocol foundation shared by all other crates in `mustafa-phd/mh`. See [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) for the crate-wide overview. This document covers its **14 core modules** (strict RFC 9110/9112 head validation, anti-smuggling, O(1) header dispatch, `HeaderMap`/arena/`SlabPriorityScheduler`, `RequestHead`/`ResponseHead`, `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink`, `TypedHeader`, `uri`, `http1_encode`, `trailer_allowlist`, and `range`). For the remaining **31** security, extension, pool, crypto, WebTransport, and codec modules, see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md).

- **Crate root**: `marbhttp-header-secure/src/lib.rs`
- **Safety & Attributes**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`
- **Dependencies**: **Zero** external runtime dependencies.
- **Features**: `default = ["std"]`, `alloc`, `std` (`["alloc"]`).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Core 14 Module Inventory (`HEAD` `fba85d9`)

| # | File | Lines | Feature Gate | Responsibility |
|---|---|---|---|---|
| 1 | `src/lib.rs` | 2,027 | core | Root re-exports, `_swar` bit-parallel helpers, shared static `.rodata` `CHAR_FLAGS` / `TE_TOKEN_CHARS` LUTs, shared macros (`ensure!`, `bail_if!`, `define_capsule_reader!`), `parse_content_length`, `host_valid`, `te_chunked`, `trim_ows`, `value_control_free` |
| 2 | `src/types.rs` | 306 | core | `Span`, `Header`, `HeadMeta`, `SecureConfig` (PR `#819` strict defaults), `SecureError`, `SecureMetadata`, `SecureOutcome`, `SecureResponseOutcome`, `ResponseFraming`, `ConnectionSignals`, `ParseError` |
| 3 | `src/validate.rs` | 1,504 | core | `FramingState`, `FusedScan`, `validate_request_headers_strict`, `validate_response_headers`, `validate_preparsed_*`, `validate_method`, `is_forbidden_trailer_*`, `matches_obfuscated_header` |
| 4 | `src/known_header.rs` | 417 | core | 70-variant `KnownHeader`, compile-time PHF `classify_known_header`, stack-allocated `HeaderIndex`, hop-by-hop & protected forwarding classification |
| 5 | `src/header_map.rs` | 2,118 | `alloc` | Keyed hash-flood-resistant `HeaderMap` (backed by `KeyValTable<(u32, u32)>`), `HeaderKey`, `Entry`/`OccupiedEntry`/`VacantEntry`, indexing/sensitive flags, iterators |
| 6 | `src/arena.rs` | 2,662 | `alloc` | Compact inline-or-heap byte arena (`FieldBlock`, `ArenaEntry`, `FieldBlockInlineParts`, unified `KeyValTable<V>` & `IntMap`), plus shared `SlabPriorityScheduler<K>` & `SchedState` (PR `#911`, L1825–1841) backing H2/H3 RFC 9218 scheduling |
| 7 | `src/head.rs` | 567 | `alloc` | `RequestHead`, `ResponseHead` (using `sink::StackSpillBuf`), `sanitize_hop_by_hop`, typed-header & `Extensions` accessors |
| 8 | `src/extensions.rs` | 408 | `alloc` | Type-erased `Extensions` map (`SMALL_CAP` inline fast path + `KeyValTable<ExtSlot>` keyed lookup) |
| 9 | `src/sink.rs` | 828 | core (+`alloc`) | `ByteSink`, `SliceSink`, `BoundedVecSink`, `OffsetVecSink`, `StackSpillBuf<N>`, `StageSink`, `SinkOverflow`, `DynSinkRef`, `write_atomic`, percent-encoding helper |
| 10 | `src/typed.rs` | 469 | core | `TypedHeader`, `CombinableTypedHeader`, `TypedHeaderName`, `TypedInsertError`, `decode_combined`, standard typed headers (`Host`, `ContentLength`, `TransferEncoding`, `Connection`, etc.) |
| 11 | `src/uri.rs` | 2,823 | core (+`alloc`) | RFC 3986 target/authority/host/IPv4/IPv6/port/path/query parser, percent-decoding (`Decoded`), path normalization (`MAX_NORMALIZE_DEPTH`), `UriBuilder` |
| 12 | `src/http1_encode.rs` | 692 | core (+`alloc`) | Safe HTTP/1.1 head encoder (`encode_http1_*`), `canonical_reason`, CRLF-injection prevention, `H1Stage` stack staging buffer |
| 13 | `src/trailer_allowlist.rs` | 387 | core | `TrailerAllowlist` (`MAX_CUSTOM_ALLOWLIST`), `KnownHeader` bitmask + inline custom hash slots, `from_trailer_header` |
| 14 | `src/range.rs` | 256 | core | `ContentRange`, `ResolvedByteRange`, `RangeError`, `parse_content_range`, `format_content_range`, SWAR decimal helpers |

### Cross-Crate Consumers of Core Primitives

```text
marbhttp-header-secure (core)
  ├── Span, Header, HeadMeta, SecureConfig, SecureError, FramingState, _swar ──► marbhttp-header
  ├── ByteSink, SliceSink, BoundedVecSink, TrailerAllowlist, KnownHeader     ──► marbhttp-body, marbhttp-body-secure
  ├── HeaderMap, FieldBlock (arena), KnownHeader, Extensions, RequestHead    ──► marbhttp-h2, marbhttp-h3
  └── ResponseFraming, is_forbidden_trailer_*, sanitize_hop_by_hop           ──► all protocol crates
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (2,027 lines) — Root, `_swar`, & Character LUTs
- **Character & Token LUTs**:
  - `CHAR_FLAGS_CONST` / `CHAR_FLAGS: [u16; 256]` (`lib.rs:775–777`): Single-byte bitmask table classifying `tchar`, `vchar`, `pchar`, `unreserved`, `sub-delims`, `ows`, `hex`, `digit`, etc., enabling branchless validation across all crates.
  - `TE_TOKEN_CHARS` / `TE_TOKEN_CHARS_STATIC` (`lib.rs:1099–1110`): Valid `Transfer-Encoding` token characters.
  - `HEX_LOWER`, `HEX_UPPER`, `HEX_UPPER_STATIC` (`lib.rs:363–367`), `P10: [u64; ...]`.
- **Length-Bitmask Fast Filter**: `SEC_LEN_MASK_REQ: u64` and `SEC_LEN_MASK_RESP: u64` (`lib.rs:524–526`) — bitmask of header-name lengths that could match any security-critical framing/routing header, allowing `validate.rs` and `marbhttp-header/src/simd.rs` to skip irrelevant headers in O(1).
- **`pub mod _swar`** (`lib.rs:267+`, `#[doc(hidden)]`): Portable 64-bit SWAR primitives (`pack8`, `word_has_mask`, `eq_ascii_4`, `eq_ascii_8`, `eq_ascii_ci`, `skip_ows`, `skip_ows_sep`, `scan_token_end`, `scan_quoted_end`, `finish_short_secure_headers`).
- **Hash Seeding (`no_std` vs `std`)**: Under `std`, keyed tables seed from `std::collections::hash_map::RandomState`. Under `no_std + alloc`, `INTMAP_SEED` + `INTMAP_COUNTER` (`lib.rs:284–285`) mix stack/static addresses with an atomic counter; embedded callers without ASLR should use `HeaderMap::with_seed`.
- **Shared Macros**: `ensure!`, `bail_if!`, `doc_struct!`, `doc_enum!`, `doc_struct_enum!`, `pub_consts!`, `impl_default!`, `pub_getters!`, `define_capsule_reader!` (reused by `marbhttp-h2` and `marbhttp-h3`).

### 2. `src/types.rs` (306 lines) — Core Data Types, Limits & Error Taxonomy
- **Wire Spans**: `#[repr(C)] pub struct Span { pub off: u32, pub len: u32 }` (8 bytes) and `#[repr(C)] pub struct Header { pub name: Span, pub value: Span }` (16 bytes). `Span::get` uses `checked_add`; `Span::as_range` uses `saturating_add` (panic-free).
- **`HeadMeta`** (`types.rs:18–43`): Compact parser-to-validator handoff (`known_method: 0..=9`, `strict_crlf: bool`, `leading_empty_lines: u16`).
- **`ConnectionSignals(u8)`** (`types.rs:87–135`): 3-bit bitfield (`keep-alive = 1`, `close = 2`, `upgrade = 4`) with `persists(version)`.
- **`ResponseFraming`** (`types.rs:79–83`): `NoBody | ContentLength(u64) | Chunked | CloseDelimited` determined by `is_no_body_response` (`HEAD`, `1xx`, `204`, `304`, `2xx CONNECT`).
- **`SecureConfig` Fail-Closed Defaults** (`types.rs:282–293`, hardened in PR `#819`):

| Field | Default | Security Role |
|---|---|---|
| `max_head` | `65_536` (64 KiB) | Bounds total head bytes |
| `max_headers` | `48` | Bounds header count |
| `max_name` / `max_value` | `256` / `65_536` | Bounds individual header name/value |
| `strict_no_underscores` | `true` | Blocks CGI/proxy header-name confusion (`X_Forwarded_For`) |
| `allow_te_list` | `false` | Rejects multi-coding TE chains unless explicitly enabled |
| `strict_crlf` | `true` | Rejects bare `\n` / `\r` smuggling |
| `max_leading_empty_lines` | `0` | Fail-closed by default (PR `#819`); opt in via `with_allow_leading_empty_crlf(true)` or non-zero cap |
| `allow_leading_empty_crlf` | `false` | Opt-in RFC 9112 §2.2 single leading empty CRLF tolerance (PR `#819`) |
| `allow_missing_reason_sp` | `false` | Opt-in RFC 9112 §4 status-line without SP after 3-digit code (PR `#819`) |
| `max_content_length` | `i64::MAX as u64` | Bounds body length against overflow |
| `allow_any_method` | `false` | Restricts to the 9 standard RFC 9110/5789 methods |
| `max_target` | `65_536` | Bounds request-target length |
| `allow_browser_target` | `false` | Strict RFC 3986 request-target |
| `allow_extended_connect` | `false` | RFC 8441/9220 `:protocol` opt-in for H2/H3 |
| `require_authority_or_host` | `false` | Enforces `:authority` or `host` in binary HTTP |

- **`SecureError` Taxonomy** (`types.rs:294–306`): `Parse(ParseError)`, `TooLarge`, `DuplicateContentLength`, `DuplicateTransferEncoding`, `ContentLengthAndTransferEncoding`, `DuplicateHost`, `MissingHost`, `UnknownMethod`, `MalformedMethod`, `HostAuthorityMismatch`, `UnderscoreInHeaderName`, `MalformedContentLength`, `ContentLengthTooLarge`, `MalformedTransferEncoding`, `MalformedHost`, `MalformedRequestTarget`, `MalformedHeaderName`, `MalformedHeaderValue`, `BareLineEnding`, `UnexpectedBody`, `TooManyLeadingEmptyLines`, `ConnectionListsFramingHeader`, `TargetTooLarge`.

### 3. `src/validate.rs` (1,504 lines) — Anti-Smuggling & Framing Validation
- **`FramingState`** (`validate.rs:91+`): Incremental bitflag state machine (`FS_RESP`, `FS_NO_US`, `FS_TE_LIST`, `FS_BR`, `FS_CRLF`, `FS_CL`, `FS_TE`, `FS_HOST`, `FS_CHUNK`, `FS_H2`, `FS_H2C`, `FS_UPG`, etc.) enforcing RFC 9110/9112 request/response framing invariants:
  - Rejects **CL + TE** simultaneously (`ContentLengthAndTransferEncoding`).
  - Rejects **duplicate `Content-Length`** (even identical values unless strictly single) and **duplicate `Transfer-Encoding`** (unless `allow_te_list` is enabled and ends in a single `chunked`).
  - Rejects **missing or duplicate `Host`** on HTTP/1.1 requests and verifies `Host` matches absolute-form request-target authority (`HostAuthorityMismatch`).
  - Rejects **`Connection` header listing protected framing headers** (`ConnectionListsFramingHeader`).
  - Rejects **unexpected body framing** on `1xx`/`204`/`304`/`2xx CONNECT` responses (`UnexpectedBody`).
  - Detects **obfuscated framing/connection/trailer names** (`matches_obfuscated_header`, `OBF_CONN`, `OBF_FRAMING`, `OBF_TRAILER`).
- **`FusedScan`** (`validate.rs:13–89`): Zero-copy fast-path accumulator populated during SIMD header scanning (`_scan_fused_masked`, `_scan_fused_fast`, `_seed_fused`) to avoid re-scanning non-security headers.
- **Public entry points**: `validate_request_headers_strict`, `validate_response_headers`, `validate_preparsed_request_headers`, `validate_preparsed_response_headers`, `validate_method`, `is_forbidden_trailer_name`, `is_forbidden_trailer_known`.

### 4. `src/known_header.rs` (417 lines) — O(1) Header Dispatch & `HeaderIndex`
- **`KnownHeader`** (`known_header.rs:13–67`, `#[repr(u8)]`): Exactly **70** standard HTTP/1.x, CORS, caching, forwarding, and WebSocket headers packed into a single contiguous `.rodata` string (`KNOWN_NAMES_FLAT`) with `(u16, u8)` offset/length spans (`KNOWN_NAME_SPANS`).
- **`classify_known_header`** (`known_header.rs:158`): O(1) case-insensitive classifier using a compile-time perfect hash table (`KNOWN_TABLE_STATIC`, `PHF_MUL = 0x9e37_9679`) verified by `eq_ascii_ci_fast`.
- **`HeaderIndex`** (`known_header.rs:81–85`): Stack-allocated, `Copy` (`79`-byte) index (`slots: [u8; 70]`, `multi_lo: u64`, `multi_hi: u8`, `INDEX_EMPTY = 0xFF`, `INDEX_OVERFLOW = 0xFE`). Supports `get`, `get_span`, `get_all` (`IndexedHeaderValuesIter`), `typed_get`, `typed_try_get`, `typed_get_all`, `typed_get_combined`.
- **Hop-by-hop & forwarding helpers**: `HOP_BY_HOP_KNOWN_MASK: u64`, `is_hop_by_hop_known`, `is_hop_by_hop_header`, `is_protected_forwarding_header`, `is_protected_connection_target`.

### 5. `src/header_map.rs` (2,118 lines, `alloc`) — Keyed `HeaderMap`
- **`HeaderKey` trait** (`header_map.rs:28`): Implemented for `KnownHeader`, `&[u8]`, `&str`, etc., enabling zero-allocation O(1) lookup for known headers and keyed-hash lookup for custom headers.
- **`HeaderMap`** (`header_map.rs:182`): Preserves insertion order (`ORDER_NONE`, `SLOT_NONE`), tracks per-entry `SENSITIVE_BIT` (never-index flag for HPACK/QPACK) and `HEAD_BIT` + `KNOWN_MASK` (`KNOWN_NONE`), backed by `arena::FieldBlock` + unified `KeyValTable<(u32, u32)>` (`with_seed` / `with_capacity_and_seed`) and `OffsetVecSink` for zero-temp typed-header encoding.
- **Entry & iteration API**: `Entry` (`OccupiedEntry` / `VacantEntry`), `HeaderMapIter`, `HeaderMapFlagsIter`, `HeaderMapIndexingIter`, `HeaderMapOutboundIter`, `HeaderMapValues`, `HeaderMapStrValues`, `HeaderMapAllValues`, `HeaderMapKeys`, `HeaderMapDrain`, `HeaderMapIntoIter`, plus prevalidated fast-ingest helpers (`_push_prevalidated`, `_extend_from_prevalidated_spans`, `_populate_from_decoded_spans`) used by H2/H3 decoders.

### 6. `src/arena.rs` (2,662 lines, `alloc`) — Compact Byte Arena, `KeyValTable<V>` & `SlabPriorityScheduler<K>`
- **`FieldBlock`** (`arena.rs:48`): Hybrid inline-buffer / heap-`Vec<u8>` storage for `(name, value)` pairs + per-entry metadata (`ArenaEntry<M>`) and validation provenance/static masks (`static_masks`, `validation_provenance`, `is_never_indexed`).
- **Zero-copy fast paths**: `inline_parts_mut`, `try_inline_parts_mut`, `promote_inline_to_heap`, `push_packed_pair`, `push_packed_pair_indexed`, `push_packed_pair_padded`.
- **Unified `KeyValTable<V>` (`arena.rs:1031`, `INTMAP_EMPTY`)**: Pure-safe keyed open-addressed hash table shared across `HeaderMap`, `Extensions`, `CookieJar`, and `IntMap` (HPACK/QPACK dynamic tables), consolidating probing and rehashing logic into one implementation (PR `#786`).
- **Shared `SlabPriorityScheduler<K>` & `SchedState` (`arena.rs:1825–1841`, PR `#911`)**: O(1) slab-backed RFC 9218 Extensible Priority scheduler (`Free = 0`, `Active = 1`, `Blocked = 2`) with 8 urgency queues (`0..=7`) and `IntMap` stream lookup, shared by `marbhttp-h2/src/sched.rs::PriorityScheduler` (`K = u32`) and `marbhttp-h3/src/conn_state.rs::H3PriorityScheduler` (`K = u64`).

### 7. `src/head.rs` (567 lines, `alloc`) — `RequestHead` & `ResponseHead`
- **`RequestHead`** & **`ResponseHead`**: Owned HTTP message head combining method/target (or status/reason, backed by `sink::StackSpillBuf<N>`), HTTP version, `HeaderMap`, and `Extensions`.
- **Unified builder/accessor surface**: `header`, `append_header`, `sensitive_header`, `typed_header`, `get_header`, `get_header_str`, `get_all_headers`, `typed_get`, `typed_get_combined`, `extension`.
- **`sanitize_hop_by_hop`**: Strips all RFC 9110 §7.6.1 hop-by-hop headers (`OTHER_HOP`) plus every header nominated in `Connection` (while protecting forwarding/framing targets).

### 8. `src/extensions.rs` (408 lines, `alloc`) — Type-Map `Extensions`
- **`Extensions`**: `Clone + Send + Sync + 'static` type-keyed extension map with inline small-buffer optimization (`SMALL_CAP`) before spilling to `KeyValTable<ExtSlot>` (`with_seed`).

### 9. `src/sink.rs` (828 lines) — Zero-Alloc `ByteSink`, `StageSink`, `StackSpillBuf` & `OffsetVecSink`
- **`ByteSink` trait** (`sink.rs:20`): Unified write sink (`try_push`, `try_extend_from_slice`, `len`, `truncate`) implemented for `SliceSink<'a>`, `BoundedVecSink<'a>` (`alloc`), `Vec<u8>` (`alloc`), `OffsetVecSink<'a>` (writes relative to a `base` offset in a backing `Vec<u8>`), `StackSpillBuf<const N: usize>` (inline stack buffer spilling to heap `Vec<u8>`), `StageSink` (PR `#807` stack-buffered batching sink reducing virtual call overhead), and `DynSinkRef<'a, S>` (`as_dyn_sink`).
- **`SinkOverflow`** (`sink.rs:7`): Zero-sized overflow error returned when a fixed or bounded buffer is full.
- **`write_atomic`** (`sink.rs:492`): Rolls back partial writes via `truncate(start)` if an encoder closure fails mid-write, guaranteeing atomic encoding without extra scratch buffers.

### 10. `src/typed.rs` (469 lines) — `TypedHeader` & Standard Typed Headers
- **`TypedHeader<'a>`** (`typed.rs:79`) & **`CombinableTypedHeader<'a>`** (`typed.rs:92`): Traits binding header types to `TypedHeaderName` (`Known(KnownHeader)` or custom `&'static [u8]`) with `decode` and `encode<S: ByteSink + ?Sized>`.
- **`decode_combined`** (`typed.rs:98`): Combines up to `MAX_COMBINED_LINES` repeated header lines.
- **Built-in typed headers**: `Host` (`.authority()`), `ContentLength`, `TransferEncoding`, `Connection`, `LastModified`, `Expires`, `IfModifiedSince`, `IfUnmodifiedSince`, `ProxyAuthorization`, `AccessControlAllowCredentials`, `AccessControlMaxAge`, `AccessControlExposeHeaders`, `AcceptRanges`, `Location`, `Referer`, `UserAgent`, `Server`, `MaxForwards`.

### 11. `src/uri.rs` (2,823 lines) — RFC 3986 URI, Authority & Path Normalization
- **Fast validation primitives**: `swar_bad_path_fast8`, `_swar_bad_pchar8`, `parse_port_u16`, `_fast_canonical_ipv4`, `is_bare_ipv6`, `host_valid_impl`, `origin_target_fast`, `validate_target`.
- **Zero-copy parsers**: `parse_authority`, `parse_authority_bytes`, `parse_target`, `parse_target_with_browser`, `parse_target_bytes`, `parse_path_and_query`, `QueryIter`.
- **Percent-decoding & normalization**: `Decoded<'a>` (borrowed when no `%` escapes exist, owned otherwise), dot-segment removal bounded by `MAX_NORMALIZE_DEPTH`, `ENCODE_SAFE_MASK`, and `UriBuilder` for safe URI construction.

### 12. `src/http1_encode.rs` (692 lines) — Injection-Safe HTTP/1.1 Encoder
- **`canonical_reason(u16)`**: Standard RFC 9110 status reason phrases.
- **`H1Stage<'a, S>`** (`http1_encode.rs:195`, `H1_STAGE_CAP`): Stack staging buffer reducing virtual/sink write calls.
- **Encoders**: `encode_http1_request_head`, `encode_http1_request_head_version`, `encode_http1_response_head`, `encode_http1_response_head_version`, plus `*_map` / `*_map_version` (`alloc`) variants taking `HeaderMap`. Strictly rejects CR/LF/NUL in method, target, reason, header names, and values (`Http1EncodeError`).

### 13. `src/trailer_allowlist.rs` (387 lines) — RFC 9110 §6.5.1 Trailer Allowlist
- **`TrailerAllowlist<'a>`** (`trailer_allowlist.rs:103`): Zero-allocation allowlist combining a `KnownHeader` bitmask with up to `MAX_CUSTOM_ALLOWLIST` custom names (`ALLOWLIST_INLINE_MAX` / `ALLOWLIST_SLOTS` open-addressed inline slots with `DEFAULT_ALLOWLIST_SEED` or custom seed).
- **Constructors**: `empty`, `with_known`, `from_slice`, `try_from_slice`, `from_trailer_header`, `extend_from_trailer_header`. Explicitly rejects forbidden framing/routing/auth trailer names.

### 14. `src/range.rs` (256 lines) — `Content-Range` & Resolved Byte Ranges
- **`ResolvedByteRange`** (`range.rs:22`), **`ContentRange`** (`range.rs:51`: `bytes` / `unsatisfied`), **`RangeError`**.
- **Functions**: `parse_content_range`, `format_content_range`, `format_unsatisfied_content_range`, plus `_swar_dec8_le` / `_parse_digits` reused by `marbhttp-header::range`.
