# `marbhttp-header` — Technical Reference

`marbhttp-header` is a `no_std`-capable, zero-copy, SIMD-accelerated HTTP/1.x head parser (`httparse`-compatible + offset-based `span` + on-demand `lazy` APIs), paired with RFC 9111 HTTP caching (`cache`), content negotiation & media types (`media`), byte ranges (`range`), conditional requests & HTTP dates (`cond`), `Content-Disposition`, and URI parsing (`uri`).

- **Crate root**: `marbhttp-header/src/lib.rs`
- **Safety**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![deny(unsafe_op_in_unsafe_fn)]`, `#![deny(missing_docs)]` (the **only** workspace library crate containing `unsafe`, isolated to SIMD kernels, uninitialized slice initialization, and validated ASCII `&str` conversion).
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only. Zero external runtime crates.
- **Features**: `default = ["std"]`, `alloc` (`marbhttp-header-secure/alloc`), `std` (`alloc`, `marbhttp-header-secure/std`), `simd-tier-override` (enables `__set_simd_tier_cap` for runtime tier testing).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree

```text
marbhttp-header/
├── Cargo.toml                 # edition 2024, MSRV 1.89 (AVX-512 intrinsics stabilized in 1.89)
├── README.md / SECURITY.md / VERIFICATION.md
├── docs/security-audit.md
├── examples/parse_request.rs
├── src/
│   ├── lib.rs   (2,054 lines) # Crate root, Request/Response compat API, ParserConfig, Method, StatusCode,
│   │                          # Allow, parse_chunk_size, inline mods: range, cond, content_disposition, uri
│   ├── span.rs  (2,132 lines) # Offset-based zero-copy parser, RequestN/ResponseN, ParseCursor, SpanConfig,
│   │                          # fused secure parsing, diagnostic module, define_msg_pipeline! macro
│   ├── simd.rs  (5,662 lines) # AVX-512 / AVX2+BMI (single-mask CTL core) / SSE4.2 / SSE2 / NEON / SWAR kernels
│   ├── lazy.rs    (216 lines) # On-demand LazyHead parser, get_header/get_header_checked, HeaderIndex builders
│   ├── cache.rs (2,014 lines) # RFC 9111 HTTP cache policy evaluator (CachePolicyMeta + alloc CachePolicy)
│   └── media.rs (2,086 lines) # ContentCoding, AcceptEncoding, MediaType, Accept/AcceptLanguage negotiation
├── fuzz/
│   ├── Cargo.toml / Cargo.lock
│   └── fuzz_targets/fuzz_all.rs
└── tests/ (12 integration test files + common/)
```

### Module Hierarchy & Re-exports

```text
marbhttp_header
├── pub mod span         (span.rs)  ──► pub mod diagnostic
├── pub mod lazy         (lazy.rs)
├── pub mod cache        (cache.rs)
├── pub mod media        (media.rs)
├── mod simd             (simd.rs)  [crate-private SIMD/SWAR backend]
├── pub mod range        (inline in lib.rs:635–1055)
├── pub mod cond         (inline in lib.rs:1056–1686)
├── pub mod content_disposition (inline in lib.rs:1687–1822)
├── pub mod uri          (inline in lib.rs:1823–2055; wraps marbhttp_header_secure::uri + SIMD fast paths)
└── Re-exports from marbhttp_header_secure:
    altsvc, auth, browser_sec, cdn_cache, cookie, cors, csp, digest, forwarded, link, sfv,
    trace_context, websocket, ByteSink, SliceSink, SinkOverflow, HeaderIndex, KnownHeader,
    TypedHeader, CombinableTypedHeader, encode_http1_*, validate_* (in span),
    and (cfg(feature="alloc")) HeaderMap, RequestHead, ResponseHead, Extensions, BoundedVecSink, sanitize_hop_by_hop
```

### Cross-Crate & Internal Dataflow

```text
raw &[u8] ──► lib.rs (Request/Response) ──► simd.rs (parse_compat_in_place / native AVX2)
          ──► span.rs (RequestN/ResponseN) ──► simd.rs (dispatch_parse / dispatch_parse_fused)
                                           ──► marbhttp_header_secure::validate (FramingState, SecureConfig)
          ──► lazy.rs (LazyHead)           ──► simd.rs (parse_lazy_head, get_header_fast, build_header_index_simd)
                                           ──► marbhttp_header_secure::HeaderIndex
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (2,055 lines) — Compat API, Core Types & Inline Codecs

#### Top-Level Types & Functions
- **`Error`** (`lib.rs:103`): Compatibility syntax error enum (`HeaderName`, `HeaderValue`, `NewLine`, `Status`, `Token`, `TooManyHeaders`, `Version`).
- **`Method`** (`lib.rs:104–119`): Standard RFC 9110/5789 enum (`Get`, `Head`, `Post`, `Put`, `Delete`, `Connect`, `Options`, `Trace`, `Patch`) with `from_bytes`, `as_str`, `as_bytes`, `is_safe`, `is_idempotent`, and conversions to `RequestMethod` / `cors::CorsMethod`.
- **`StatusCode(u16)`** (`lib.rs:358–432`): Validated `100..=599` status code wrapper with `canonical_reason` delegation to `marbhttp_header_secure`.
- **`Allow<'a>`** (`lib.rs:289–355`): Zero-copy `Allow` header token-list parser, iterator, and `ByteSink` encoder (`parse_allow`, `encode_allow`, `format_allow_into`).
- **`Status<T>` & `Result<T>`** (`lib.rs:441–468`): `Complete(T) | Partial` result convention matching `httparse`.
- **`ParserConfig`** (`lib.rs:492–511`): Opt-in leniency flags (`allow_spaces_after_header_name_in_responses`, `allow_obsolete_multiline_headers_in_responses`, `allow_multiple_spaces_in_request_line_delimiters`, `allow_multiple_spaces_in_response_status_delimiters`, `allow_space_before_first_header_name`, `ignore_invalid_headers_in_responses`, `ignore_invalid_headers_in_requests`).
- **`Request<'headers, 'buf>` & `Response<'headers, 'buf>`** (`lib.rs:512–567`): Generated by `def_strict_msg!`. Try native SIMD fast path first (`try_parse_request_compat_native` / `try_parse_response_compat_native`), then `dispatch_req_compat` / `dispatch_resp_compat`, falling back to cold `scalar_req_line` / `scalar_resp_line` + `scalar_headers` for lenient configs or inputs exceeding `simd::MAX_TOTAL` (`1 MiB`).
- **`Header<'a>` & `EMPTY_HEADER`** (`lib.rs:570–588`): `{ name: &'a str, value: &'a [u8] }`.
- **`parse_headers`** (`lib.rs:600`), **`parse_chunk_size`** (`lib.rs:619`), **`parse_chunk_size_with_max_ext`** (`lib.rs:623`).
- **`__set_simd_tier_cap`** (`lib.rs:61`, `#[cfg(feature = "simd-tier-override")]`): Runtime hook to force lower SIMD tiers in tests.

#### Inline Submodules in `src/lib.rs`
- **`pub mod range`** (`lib.rs:635–1055`): RFC 9110 §14 `Range` header parser (`ByteRangeSpec`, `RangeHeader`, `parse_range`, `resolve_ranges`), SWAR decimal parsers (`swar_dec4_le`, `swar_dec8_le`) plus x86-64 SIMD fast path (`simd::parse_byte_ranges_fast_x86`), re-exporting `ContentRange`, `ResolvedByteRange`, `RangeError`, `parse_content_range`, `format_content_range` from `marbhttp_header_secure::range`.
- **`pub mod cond`** (`lib.rs:1056–1686`): RFC 9110 §5.6.7 HTTP-date (`HttpDate`, IMF-fixdate / RFC 850 / asctime parsing & formatting), `EntityTag` / `ETag` (weak/strong comparison, SIMD `find_etag_stop`), `If-Match` / `If-None-Match`, `If-Range`, `CacheControl` directives (`CC_FLAG_BYTES`/`CC_FLAG_OFFS` packed lookup table), and RFC 9110 §13.2.2 precondition evaluator.
- **`pub mod content_disposition`** (`lib.rs:1687–1822`): Re-exports and typed-header integration over `marbhttp_header_secure::content_disposition`.
- **`pub mod uri`** (`lib.rs:1823–2055`): Wraps `marbhttp_header_secure::uri` with SIMD-accelerated `parse_target`, `parse_target_with_browser`, and `parse_path_and_query` delegating to `simd::scan_uri_pq_fast` and `simd::scan_abs_http_uri_fast`.

---

### 2. `src/span.rs` (2,039 lines) — Zero-Copy Offset Parser & Secure Pipeline

- **Core types** (re-exported from `marbhttp_header_secure`): `Span { off: u32, len: u32 }`, `Header { name: Span, value: Span }`, `HeadMeta`, `SecureConfig`, `SecureError`, `SecureStatus`, `SecureOutcome`, `SecureResponseStatus`, `SecureResponseOutcome`.
- **Inline fixed-capacity containers**: `RequestHead`, `ResponseHead`, `RequestN<const N: usize>`, `ResponseN<const N: usize>` (default `MAX_HEADERS = 48`).
- **`ParseCursor`** (`span.rs:211–248`): Incremental/resumable parsing state (`offset`, `count`, `scan`, `aux`, `sec_mask`, `phase`, `flags` with bitmasks `CUR_NON_CRLF = 1`, `CUR_US = 2`, `CUR_KNOWN_METHOD = 4`, `CUR_PATH_OK = 8`, `CUR_LONG_NAME = 16`). Avoids rescanning completed lines across fragmented socket reads.
- **`SpanConfig`** (`span.rs:327`): Leniency configuration mirroring `ParserConfig`.
- **`pub mod diagnostic`** (`span.rs:370–680`): `SyntaxDiagnostic`, `DiagOutcome`, `HeaderSink` trait, and scalar reference parsers (`scalar_req_line`, `scalar_resp_line`, `scalar_headers`, `version`). Used as the cold fallback when leniency flags are set or buffers exceed `MAX_TOTAL`.
- **Fast method & status recognition**:
  - `M4_GET`, `M4_PUT`, `M4_POST`, `M4_HEAD`, `M4_DELE`, `M4_PATC`, `M4_TRAC`, `M4_OPTI`, `M4_CONN` + `match_known_method_u64` (`span.rs:1036–1046`) — single unaligned 8-byte little-endian load for O(1) method dispatch.
  - `parse_status_code_3` (`span.rs:1227`) — branchless 3-ASCII-digit validation.
- **`define_msg_pipeline!`** (`span.rs:1850–2037`): Generates the symmetric request & response API families:
  - Unvalidated: `parse_request`, `parse_request_with_headers`, `parse_request_with_uninit_headers`, `parse_request_resume`, `parse_request_resume_with_headers`, plus `*_with_config` variants (and `parse_response*` counterparts).
  - Security-validated (fused SIMD parse + `marbhttp_header_secure` validation): `parse_request_secure`, `parse_request_secure_with_headers`, `parse_request_secure_with_uninit_headers`, `parse_request_secure_default`, `parse_request_secure_resume`, `parse_request_secure_resume_with_headers`, `parse_request_secure_default_resume` (and `parse_response_secure*` counterparts).
  - Short-buffer fast path (`16..=80` bytes on `x86_64`): invokes `simd::parse_request_short_fast` / `simd::parse_response_short_fast` and `marbhttp_header_secure::_swar::finish_short_secure_headers` when security-relevant headers are flagged.
- **Iterators & helpers**: `HeadersIter`, `HeaderValuesIter`, `get_header_in`, `get_headers_in`, `is_hop_by_hop_header`, `is_connection_option`, `is_protected_forwarding_header`.

---

### 3. `src/simd.rs` (5,662 lines) — Multi-Tier SIMD & SWAR Backend

#### Constants & Lookup Tables
| Symbol | Location | Purpose |
|---|---|---|
| `MAX_TOTAL` | `simd.rs:16` | `1_048_576` (1 MiB) upper bound for SIMD fast-path head parsing (prevents `u32` span overflow & DoS) |
| `TCHAR_A`, `TCHAR_A_NO_US`, `TCHAR_B` | `simd.rs:18–22` | 16-byte nibble-shuffle (`pshufb`/`vqtbl1q_u8`) LUTs classifying RFC 9110 `tchar` (with and without underscore `_` for header-name smuggling detection) |
| `FUSED_ERR_BIT`, `FUSED_SEC_MASK_BIT`, `FUSED_END_MASK`, `FUSED_US_SHIFT`, `FUSED_CRLF_SHIFT` | `simd.rs:614–620` | Bit-packed return word encoding `(end_offset, underscore_idx, path_ok, HeadMeta)` in a single `u64` register |
| `FEAT_SSE42`, `FEAT_AVX2`, `FEAT_AVX512`, `SIMD_TIER_CAP`, `CACHED` | `simd.rs:1074–1090` | Cached runtime CPU feature bitmask (`is_x86_feature_detected!` under `std`, compile-time `target_feature` under `no_std`) |
| `SHORT_OK_BIT`, `SHORT_PARTIAL_BIT` | `simd.rs:1182–1184` | Bit-packed return word for `16..=80`-byte short request/response fast paths |
| `PCHAR_LO_T`, `HOST_LO_T`, `HEX_COL_LO_T` | `simd.rs:5030, 5183, 5185` | 16-byte nibble LUTs for SIMD RFC 3986 path/query (`scan_uri_pq_fast`) and absolute-URI host/IPv6 (`scan_abs_http_uri_fast`) scanning |

#### Tier Dispatch Hierarchy
Compile-time `target_feature` gates eliminate runtime branches when built with `-C target-cpu=native` (or `x86-64-v2`/`x86-64-v3`), while default x86-64 builds cache CPUID in `CACHED: AtomicU8`:
1. **x86-64 AVX-512** (`avx512f` + `avx512bw` + `avx512vl` + `avx2` + `bmi1` + `bmi2`): 64-byte masked vector loads/compares (`_mm512_cmpeq_epu8_mask`, etc. — reason for MSRV 1.89).
2. **x86-64 / x86 AVX2 + BMI1 + BMI2**: 32-byte (`__m256i`) and unrolled 64-byte (`HeaderIndexAvx2_64`) header block, request-line, reason-phrase, lazy-head, and URI scanners.
3. **x86-64 / x86 SSE4.2 (implies SSSE3)**: 16-byte `pshufb` LUT validation.
4. **x86-64 SSE2 baseline**: 16-byte baseline loads (`load16_sse2`, `host_valid_fast_sse2`, `build_header_index_sse2`, `has_folded_line_sse2`).
5. **AArch64 NEON**: 16-byte `vqtbl1q_u8` / `vceqq_u8` kernels.
6. **Portable SWAR / scalar**: 8-byte `u64` bit-hacks (`path_stop_mask`, `find_etag_stop`, `marbhttp_header_secure::_swar`).

#### `unsafe` Safety Invariants (225 `unsafe` occurrences in `simd.rs`, 9 in `span.rs`, 5 in `lib.rs`)
Every `unsafe` block is guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, verified under Miri with `-Zmiri-strict-provenance` (PR `#784`), and adheres to four invariants:
1. **Target-feature soundness**: Functions with `#[target_feature(enable = "...")]` are only called after compile-time `#[cfg(target_feature = "...")]` or runtime `feature_bits()` verification (`def_avx2_fn!`, `def_sse42_fn!`, `simd_cfg_dispatch!`).
2. **In-bounds vector loads & strict provenance**: Every `_mm_loadu_si128` / `_mm256_loadu_si256` / `_mm512_loadu_si512` is preceded by explicit remaining-length checks (`off + 16/32/64 <= len`), with scalar/SWAR tail loops handling the final bytes and `.addr()` used where pointer addresses are inspected. No out-of-bounds page-crossing loads (PR `#772`, `#784`).
3. **Single-mask CTL core & deduplicated scanners (PR `#784`)**: Secure AVX2 request/response header scanning routes through a unified single-mask CTL/delimiter core (`simd.rs`), eliminating duplicated scanner loops across normal vs secure tiers while preserving identical rejection semantics.
4. **In-place `Header` expansion (`parse_compat_in_place`) & Validated UTF-8/ASCII**: Compile-time `const { assert!(size_of::<crate::Header>() >= size_of::<span::Header>() && align_of::<crate::Header>() >= align_of::<span::Header>()) }` expands `span::Header` (`16` bytes) into `crate::Header<'b>` (`32` bytes on 64-bit) **backwards** from `count - 1` down to `0`; `ascii_str_unchecked` / `span_str_unchecked` are only invoked after SIMD/SWAR proved every byte in the span is ASCII (`<= 0x7e`).

---

### 4. `src/lazy.rs` (217 lines) — On-Demand Lazy Head Parser

- **`LazyHead`** (`lazy.rs:17–28`): `{ method: Span, path: Span, version: u8, headers_start: u32, headers_end: u32 }`.
- **`parse_head`** (`lazy.rs:42`): Parses only the request line and locates the `\r\n\r\n` terminator without eagerly parsing header lines (bit-packed `(w0, w1)` return on non-native tiers; `parse_lazy_head_native` on AVX2+BMI).
- **On-demand lookup**:
  - `get_header` (`lazy.rs:72`): Fast unvalidated ASCII case-insensitive scan (`first_line_match_fast` -> `get_header_fast`).
  - `get_header_checked` (`lazy.rs:83`): Validates **every** header in the block via `simd::checked_lookup` before returning the match (required for security decisions).
  - `get_all` (`lazy.rs:145`) -> `LazyHeaderValuesIter` (batches up to 8 `Span`s per SIMD scan via `next_header_matches_batch`).
  - `has_folded_line` (`lazy.rs:67`): Detects `obs-fold` via `simd::has_folded_line_simd`.
- **O(1) `HeaderIndex` bridge**: `build_header_index`, `index_headers`, `index_headers_into`, plus `LazyHead::{header_index, index_headers, index_headers_into, get_indexed, get_indexed_span, get_all_indexed}`.

---

### 5. `src/cache.rs` (2,014 lines) — RFC 9111 HTTP Caching

- **Two-tier `no_std` / `alloc` design**:
  - `CachePolicyMeta` (`cache.rs:1060`, core-only): Evaluates storability, `calculate_age`, `calculate_freshness_lifetime` (explicit `s-maxage`/`max-age`/`Expires` + heuristic `10%` of `Date - Last-Modified`), `stale`, `time_to_live`, `is_immutable`, `stale_while_revalidate`, `stale_if_error`, `satisfies_freshness`.
  - `CachePolicy` (`cache.rs:1597`, `#[cfg(feature = "alloc")]`): Owns stored `ETag`, `Vary` header snapshots, and supports `matches_request` (`vary_matches`), `satisfies_without_revalidation`, `satisfies_on_error`, `revalidation_headers` (`RevalidationHeaders` -> `If-None-Match` / `If-Modified-Since`), and `revalidated_policy` / `revalidated_policy_at` -> `RevalidationResult`.
- **Inputs/Config**: `CacheOptions` (shared vs private cache, heuristic fraction, `max_stored_bytes`), `CacheRequest`, `CacheResponse`, `ExpiresHeader`.

---

### 6. `src/media.rs` (2,086 lines) — Content Negotiation & Media Types

- **`ContentCoding` & `AcceptEncoding`** (`media.rs:26–203`): Bitmask/q-value parser and `ByteSink` encoder for `gzip`, `deflate`, `br`, `zstd`, `identity`, `*` (`CODING_BYTES`/`CODING_OFFS` compact table).
- **`ContentEncoding<'a>`** (`media.rs:1841–1901`): Zero-copy `Content-Encoding` token list parser, iterator, and encoder.
- **`MediaType<'a>` & `MediaParamsIter<'a>`** (`media.rs:266–529`): Zero-copy RFC 9110 §8.3.1 media type parser (`parse_media_type`, `charset`, `boundary`, `param`, `param_unescaped`, `unescape_quoted_param`, `encode`, `format_into`) plus `MediaTypeBuilder` (`media.rs:1996`).
- **Content negotiation**: `MediaRange<'a>`, `LanguageRange<'a>`, `Accept<'a>`, `AcceptLanguage<'a>`, and pre-indexed `OfferedMedia<'a>` / `OfferedLanguages<'a>` for O(1)-bucketed `negotiate_offered` without per-request allocations.

---

### Audit & Maintenance Notes
- `simd.rs` (5,662 lines) concentrates all 6 ISA tiers (AVX-512, AVX2+BMI, SSE4.2, SSE2, NEON, SWAR) in a single file; macro-generated tier kernels and the PR `#784` unified single-mask CTL core keep behavior aligned across tiers, verified by `tests/simd_parity.rs` and `tests/simd_cliffs_regression.rs` across all 5 x86-64 target feature combinations in `.githooks/pre-push`.
- `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs` is maintained as a standalone Cargo package (locked `Cargo.lock`) and checked by `.githooks/pre-commit` and `.githooks/pre-push`.
