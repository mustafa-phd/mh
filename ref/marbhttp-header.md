# `marbhttp-header` — Technical Reference

`marbhttp-header` is a `no_std`-capable, zero-copy, SIMD-accelerated HTTP/1.x head parser (`httparse`-compatible + offset-based `span` + on-demand `lazy` APIs), paired with RFC 9111 HTTP caching (`cache`), content negotiation & media types (`media`), byte ranges (`range`), conditional requests & HTTP dates (`cond`), `Content-Disposition`, and URI parsing (`uri`).

- **Crate root**: `marbhttp-header/src/lib.rs`
- **Safety**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![deny(unsafe_op_in_unsafe_fn)]`, `#![deny(missing_docs)]` (the **only** workspace library crate containing `unsafe`, isolated to SIMD kernels, uninitialized slice initialization, and validated ASCII `&str` conversion).
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only. Zero external runtime crates.
- **Features**: `default = ["std"]`, `alloc` (enables `marbhttp-header-secure`'s `alloc`), `std` (`alloc`, enables `marbhttp-header-secure`'s `std`), `simd-tier-override` (enables `__set_simd_tier_cap` for runtime tier testing).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree

```text
marbhttp-header/
├── Cargo.toml                 # edition 2024, MSRV 1.89 (AVX-512 intrinsics stabilized in 1.89)
├── README.md / SECURITY.md / VERIFICATION.md
├── docs/security-audit.md
├── examples/parse_request.rs
├── src/ (8 files, 16,585 LOC)
│   ├── lib.rs        (2,075 lines) # Crate root, Request/Response compat API, ParserConfig, Method, StatusCode,
│   │                               # Allow, parse_chunk_size, inline mods: range, cond, content_disposition, uri
│   ├── span.rs       (2,213 lines) # Offset-based zero-copy parser, RequestN/ResponseN, ParseCursor, SpanConfig,
│   │                               # fused secure parsing, pipelined batch parse APIs (PRs #814, #844), diagnostic mod
│   ├── simd.rs       (6,722 lines) # AVX-512 priority dispatch (PR #839) / AVX2+BMI (native fused secure kernel) /
│   │                               # SSE4.2 / SSE2 / NEON single-pass (PR #844) / SWAR kernels
│   ├── scalar.rs       (882 lines) # Portable SWAR & scalar header/path/EOL/ETag/token/quoted-string scanners,
│   │                               # bit-packed fused/lazy/compat result codecs, HeaderIndex SWAR builder
│   ├── lazy.rs         (244 lines) # On-demand LazyHead parser, parse_heads_batch, get_header/get_header_checked, HeaderIndex
│   ├── cache.rs      (2,047 lines) # RFC 9111 HTTP cache policy evaluator (CachePolicyMeta + alloc CachePolicy, single-pass Vary)
│   ├── media.rs      (2,099 lines) # ContentCoding, AcceptEncoding, MediaType, Accept/AcceptLanguage negotiation
│   └── kani_proofs.rs  (303 lines) # 9 #[cfg(kani)] bounded proofs for range SIMD shifts & AVX2 pointer/window/align32 bounds
├── fuzz/
│   ├── Cargo.toml / Cargo.lock
│   └── fuzz_targets/ (5 targets)   # fuzz_all.rs, fuzz_stateful_h2.rs, fuzz_stateful_h3.rs, fuzz_stateful_quic.rs, fuzz_stateful_wt.rs
└── tests/
    ├── integration.rs              # Consolidated integration test binary (PR #818)
    ├── common/ (mod.rs, tiers.rs)
    └── cases/ (14 test modules: api_and_perf, avx2_uri_range_security_parity, batch_and_simd_opt, builders,
                cache_policy, cache_policy_alloc, content_and_preconditions, fused_secure_and_errors_parity,
                hot_path_opt_tests, parsers_uri_resume, perf_security_opt, simd_cliffs_regression, simd_parity, suite)
```

### Module Hierarchy & Re-exports

```text
marbhttp_header
├── pub mod span         (span.rs)  ──► pub mod diagnostic
├── pub mod lazy         (lazy.rs)
├── pub mod cache        (cache.rs)
├── pub mod media        (media.rs)
├── mod simd             (simd.rs)        [crate-private SIMD backend]
├── mod scalar           (scalar.rs)      [crate-private SWAR & scalar core]
├── #[cfg(kani)] mod kani_proofs (kani_proofs.rs, included inside simd.rs)
├── pub mod range        (inline in lib.rs:654–1075)
├── pub mod cond         (inline in lib.rs:1076–1706)
├── pub mod content_disposition (inline in lib.rs:1707–1843)
├── pub mod uri          (inline in lib.rs:1844–2075; wraps marbhttp_header_secure::uri + SIMD fast paths)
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

### 1. `src/lib.rs` (2,075 lines) — Compat API, Core Types & Inline Codecs

#### Top-Level Types & Functions
- **`Error`** (`lib.rs:125`): Compatibility syntax error enum (`HeaderName`, `HeaderValue`, `NewLine`, `Status`, `Token`, `TooManyHeaders`, `Version`).
- **`Method`** (`lib.rs:126–141`): Standard RFC 9110/5789 enum (`Get`, `Head`, `Post`, `Put`, `Delete`, `Connect`, `Options`, `Trace`, `Patch`) with `from_bytes`, `as_str`, `as_bytes`, `is_safe`, `is_idempotent`, and conversions to `RequestMethod` / `cors::CorsMethod`.
- **`StatusCode(u16)`** (`lib.rs:380–454`): Validated `100..=599` status code wrapper with `canonical_reason` delegation to `marbhttp_header_secure`.
- **`Allow<'a>`** (`lib.rs:311–377`): Zero-copy `Allow` header token-list parser, iterator, and `ByteSink` encoder (`parse_allow`, `encode_allow`, `format_allow_into`).
- **`Status<T>` & `Result<T>`** (`lib.rs:466–493`): `Complete(T) | Partial` result convention matching `httparse`.
- **`ParserConfig`** (`lib.rs:516–535`): Opt-in leniency flags (`allow_spaces_after_header_name_in_responses`, `allow_obsolete_multiline_headers_in_responses`, `allow_multiple_spaces_in_request_line_delimiters`, `allow_multiple_spaces_in_response_status_delimiters`, `allow_space_before_first_header_name`, `ignore_invalid_headers_in_responses`, `ignore_invalid_headers_in_requests`).
- **`Request<'headers, 'buf>` & `Response<'headers, 'buf>`** (`lib.rs:536–586`): Generated by `def_strict_msg!`. Try native SIMD fast path first (`try_parse_request_compat_native` / `try_parse_response_compat_native`), then `dispatch_req_compat` / `dispatch_resp_compat`, falling back to cold `scalar_req_line` / `scalar_resp_line` + `scalar_headers` for lenient configs or inputs exceeding `simd::MAX_TOTAL` (`1 MiB`).
- **`Header<'a>` & `EMPTY_HEADER`** (`lib.rs:587–605`): `{ name: &'a str, value: &'a [u8] }`.
- **`parse_headers`** (`lib.rs:618`), **`parse_chunk_size`** (`lib.rs:637`), **`parse_chunk_size_with_max_ext`** (`lib.rs:641`).
- **`__set_simd_tier_cap`** (`lib.rs:62`, `#[cfg(feature = "simd-tier-override")]`): Runtime hook to force lower SIMD tiers in tests.

#### Inline Submodules in `src/lib.rs`
- **`pub mod range`** (`lib.rs:654–1075`): RFC 9110 §14 `Range` header parser (`ByteRangeSpec`, `RangeHeader`, `parse_range`, `resolve_ranges`), SWAR decimal parsers (`swar_dec4_le`, `swar_dec8_le`) plus x86-64 SIMD fast path (`simd::parse_byte_ranges_fast_x86`), re-exporting `ContentRange`, `ResolvedByteRange`, `RangeError`, `parse_content_range`, `format_content_range` from `marbhttp_header_secure::range`.
- **`pub mod cond`** (`lib.rs:1076–1706`): RFC 9110 §5.6.7 HTTP-date (`HttpDate`, IMF-fixdate / RFC 850 / asctime parsing & formatting), `EntityTag` / `ETag` (weak/strong comparison, SIMD `find_etag_stop`), `If-Match` / `If-None-Match`, `If-Range`, `CacheControl` directives (`CC_FLAG_BYTES`/`CC_FLAG_OFFS` packed lookup table), and RFC 9110 §13.2.2 precondition evaluator.
- **`pub mod content_disposition`** (`lib.rs:1707–1843`): Re-exports and typed-header integration over `marbhttp_header_secure::content_disposition`.
- **`pub mod uri`** (`lib.rs:1844–2075`): Wraps `marbhttp_header_secure::uri` with SIMD-accelerated `parse_target`, `parse_target_with_browser`, and `parse_path_and_query` delegating to `simd::scan_uri_pq_fast` and `simd::scan_abs_http_uri_fast`.

---

### 2. `src/span.rs` (2,213 lines) — Zero-Copy Offset Parser & Secure Pipeline

- **Core types** (re-exported from `marbhttp-header-secure`): `Span { off: u32, len: u32 }`, `Header { name: Span, value: Span }`, `HeadMeta`, `SecureConfig`, `SecureError`, `SecureStatus`, `SecureOutcome`, `SecureResponseStatus`, `SecureResponseOutcome`.
- **Inline fixed-capacity containers**: `RequestHead`, `ResponseHead`, `RequestN<const N: usize>`, `ResponseN<const N: usize>` (default `MAX_HEADERS = 48`).
- **`ParseCursor`** (`span.rs:212–249`): Incremental/resumable parsing state (`offset`, `count`, `scan`, `aux`, `sec_mask`, `phase`, `flags` with bitmasks `CUR_NON_CRLF = 1`, `CUR_US = 2`, `CUR_KNOWN_METHOD = 4`, `CUR_PATH_OK = 8`, `CUR_LONG_NAME = 16`). Avoids rescanning completed lines across fragmented socket reads.
- **`SpanConfig`** (`span.rs:322`): Leniency configuration mirroring `ParserConfig`.
- **`pub mod diagnostic`** (`span.rs:360–680`): `SyntaxDiagnostic`, `DiagOutcome`, `HeaderSink` trait, and scalar reference parsers (`scalar_req_line`, `scalar_resp_line`, `scalar_headers`, `version`). Used as the cold fallback when leniency flags are set or buffers exceed `MAX_TOTAL`.
- **Fast method & status recognition**:
  - `M4_GET`, `M4_PUT`, `M4_POST`, `M4_HEAD`, `M4_DELE`, `M4_PATC`, `M4_TRAC`, `M4_OPTI`, `M4_CONN` + `match_known_method_u64` (`span.rs:1036`) — single unaligned 8-byte little-endian load for O(1) method dispatch.
  - `parse_status_code_3` (`span.rs:1217`) — branchless 3-ASCII-digit validation.
- **Pipelined Batch APIs**: `parse_requests_batch` (`span.rs:1938`) and `parse_responses_batch` (`span.rs:1944`) parse pipelined HTTP/1.1 buffers in a single call with amortized SIMD dispatch overhead (PRs `#814`, `#844`).
- **`define_msg_pipeline!`** (`span.rs:1947–2135`): Generates the symmetric request & response API families:
  - Unvalidated: `parse_request`, `parse_request_with_headers`, `parse_request_with_uninit_headers`, `parse_request_resume`, `parse_request_resume_with_headers`, plus `*_with_config` variants (and `parse_response*` counterparts).
  - Security-validated (fused SIMD parse + `marbhttp_header_secure` validation): `parse_request_secure`, `parse_request_secure_with_headers`, `parse_request_secure_with_uninit_headers`, `parse_request_secure_default`, `parse_request_secure_resume`, `parse_request_secure_resume_with_headers`, `parse_request_secure_default_resume` (and `parse_response_secure*` counterparts).
  - Short-buffer fast path (`16..=80` bytes on `x86_64`): invokes `simd::parse_request_short_fast` / `simd::parse_response_short_fast` and `marbhttp_header_secure::_swar::finish_short_secure_headers` when security-relevant headers are flagged.
- **Iterators & helpers**: `HeadersIter`, `HeaderValuesIter`, `get_header_in`, `get_headers_in`, `is_hop_by_hop_header`, `is_connection_option`, `is_protected_forwarding_header`.

---

### 3. `src/simd.rs` (6,722 lines) — Multi-Tier SIMD Backend (AVX-512 / AVX2 / SSE4.2 / SSE2 / NEON)

#### Constants & Lookup Tables
| Symbol | Location | Purpose |
|---|---|---|
| `MAX_TOTAL` | `scalar.rs:11` (re-exported in `simd.rs`) | `1_048_576` (1 MiB) upper bound for SIMD fast-path head parsing (prevents `u32` span overflow & DoS) |
| `TCHAR_A`, `TCHAR_A_NO_US`, `TCHAR_B` | `simd.rs` | 16-byte nibble-shuffle (`pshufb`/`vqtbl1q_u8`) LUTs classifying RFC 9110 `tchar` (with and without underscore `_` for header-name smuggling detection) |
| `FUSED_ERR_BIT`, `FUSED_SEC_MASK_BIT`, `FUSED_END_MASK`, `FUSED_US_SHIFT`, `FUSED_CRLF_SHIFT` | `scalar.rs:31–37` | Bit-packed return word encoding `(end_offset, underscore_idx, path_ok, HeadMeta)` in a single `u64` register |
| `FEAT_SSE42`, `FEAT_AVX2`, `FEAT_AVX512`, `SIMD_TIER_CAP`, `CACHED` | `simd.rs` | Cached runtime CPU feature bitmask (`is_x86_feature_detected!` under `std`, compile-time `target_feature` under `no_std`) |
| `SHORT_OK_BIT`, `SHORT_PARTIAL_BIT` | `scalar.rs:66–68` | Bit-packed return word for `16..=80`-byte short request/response fast paths |
| `PCHAR_LO_T`, `HOST_LO_T`, `HEX_COL_LO_T` | `simd.rs` | 16-byte nibble LUTs for SIMD RFC 3986 path/query (`scan_uri_pq_fast`) and absolute-URI host/IPv6 (`scan_abs_http_uri_fast`) scanning |

#### Tier Dispatch Hierarchy
Compile-time `target_feature` gates eliminate runtime branches when built with `-C target-cpu=native` (or `x86-64-v2`/`x86-64-v3`), while default x86-64 builds cache CPUID in `CACHED: AtomicU8`:
1. **x86-64 AVX-512** (`avx512f` + `avx512bw` + `avx512vl` + `avx2` + `bmi1` + `bmi2`): 64-byte masked vector loads/compares (`_mm512_cmpeq_epu8_mask`, etc. — reason for MSRV 1.89; AVX-512 priority dispatch via `dispatch_avx512!` added in PR `#839`).
2. **x86-64 / x86 AVX2 + BMI1 + BMI2**: 32-byte (`__m256i`) and unrolled 64-byte (`HeaderIndexAvx2_64`) header block, native AVX2 fused secure kernel (PR `#806`), request-line, reason-phrase, lazy-head, range, and URI scanners (PRs `#814`, `#844`).
3. **x86-64 / x86 SSE4.2 (implies SSSE3)**: 16-byte `pshufb` LUT validation.
4. **x86-64 SSE2 baseline**: 16-byte baseline loads (`load16_ptr`, `host_valid_fast_sse2`, `build_header_index_sse2`, `has_folded_line_sse2`, `load_range_masks_sse2`).
5. **AArch64 NEON**: 16-byte `vqtbl1q_u8` / `vceqq_u8` kernels with single-pass NEON scanning (PRs `#806`, `#814`, `#844`).
6. **Portable SWAR / scalar** (`src/scalar.rs`): 8-byte `u64` bit-hacks (`path_stop_mask`, `find_etag_stop`, `swar_name_scan`, `swar_value_scan`, `swar_parse_headers_partial`, `build_header_index_swar`).

#### `unsafe` Hardening, Deduplicated Range SIMD & Shift Guards (PRs `#817`, `#839`, `#844`)
Every `unsafe` block is guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, verified under Miri with `-Zmiri-strict-provenance` (`STRICT_PROVENANCE=1`, 0 ptr-to-int casts in `marbhttp-header/src/`), and backed by 9 Kani proofs in `src/kani_proofs.rs`:
1. **Target-feature soundness**: Functions with `#[target_feature(enable = "...")]` are only called after compile-time `#[cfg(target_feature = "...")]` or runtime `feature_bits()` verification (`def_avx2_fn!`, `def_sse42_fn!`, `dispatch_avx512!`, `simd_cfg_dispatch!`).
2. **Consolidated safe-offset helpers & shift guards (PR `#817`)**:
   - Pointer loads route through audited helpers (`load16_ptr`, `read_unaligned_ptr`, `uninit_headers_from_raw`, `write_header_len`, `write_header_at`).
   - Range SIMD parsing is deduplicated across SSE2 and AVX2 (`load_range_masks_sse2`, `load_range_masks_avx2`, `parse_byte_ranges_x86_body!`), with explicit shift-bound helpers (`range_tail_shift`, `range_pair_shift`, `shift_range_tail`, `merge_range_pair`, `range_dec_shift32`, `range_dec_shift64`, `range_ows_span_clean`) guaranteeing all shifts stay strictly `< 32` / `< 64`.
   - Native AVX2 CTL-first tail planning uses explicit total/offset window structs (`Avx2CtlTailPlan` via `avx2_ctl_tail_plan`, and `hdr_tail_window`) proven in-bounds by Kani.
3. **Single-mask CTL core & native AVX2 fused secure kernel (PRs `#784`, `#806`)**: Secure AVX2 request/response header scanning routes through a unified single-mask CTL/delimiter core, eliminating duplicated scanner loops across normal vs secure tiers while preserving identical rejection semantics.
4. **In-place `Header` expansion (`parse_compat_in_place`) & Validated UTF-8/ASCII**: Compile-time `const { assert!(size_of::<crate::Header>() >= size_of::<span::Header>() && align_of::<crate::Header>() >= align_of::<span::Header>()) }` expands `span::Header` (`16` bytes) into `crate::Header<'b>` (`32` bytes on 64-bit) **backwards** from `count - 1` down to `0`; `ascii_str_unchecked` / `span_str_unchecked` are only invoked after SIMD/SWAR proved every byte in the span is ASCII (`<= 0x7e`).

---

### 4. `src/scalar.rs` (882 lines) — Portable SWAR & Scalar Core
- **Bit-packed result codecs** (`scalar.rs:31–103`): `pack_fused`, `pack_fused_err`, `unpack_fused`, `unpack_fused_err`, `unpack_parse_res`, `unpack_parse_res_ascii`, `pack_compat_err`, `pack_lazy_head_ok`, `pack_lazy_head_err`.
- **SWAR & scalar scanners** (`scalar.rs:115–443`): `path_stop_mask`, `path_scan_swar_tail`, `ascii_or_empty`, `eq_ci`, `fold_byte`, `find_etag_stop`, `scan_token_end`, `scan_quoted_string_end`, `is_ows_trim`, `trim_ows`, `consume_eol`, `swar_name_scan`, `swar_value_scan`, `swar_parse_headers_partial`, `for_each_checked_header_swar`, `swar_eol_mask`, `pack_swar_bits`, `blank_search_scalar_tail`, `advance_eol_idx`, `record_known_header_slot`, `build_header_index_swar`, `parse_header_block_swar`.
- **Rationale**: Keeps all portable, zero-`unsafe` SWAR/scalar logic cleanly separated from ISA-specific intrinsics in `simd.rs` so Miri (`-Zmiri-strict-provenance`) and `no_std` scalar tiers exercise the exact same tail/fallback core.

---

### 5. `src/kani_proofs.rs` (303 lines, `#[cfg(kani)]`, PR `#817`+) — Bounded SIMD Shift & Pointer-Bounds Proofs
Included inside `simd.rs` under `#[cfg(kani)]`, declaring **9** `#[kani::proof]` harnesses on `x86_64` (bringing total workspace Kani proofs to **74** alongside `65` in `bench/src/kani_proofs.rs`):
1. `kani_range_tail_shift_and_window_bounds` (`kani_proofs.rs:23`) — proves `range_tail_shift` / `shift_range_tail` stay `< 32` and within `[0..len)` for 16B SSE2 and 32B AVX2.
2. `kani_range_pair_shift_and_window_bounds` (`kani_proofs.rs:53`) — proves `range_pair_shift` / `merge_range_pair` stay in `1..64` and both overlapping loads stay within `[base..base + rem]`.
3. `kani_range_dec_shift_and_backward_read_bounds` (`kani_proofs.rs:87`) — proves `range_dec_shift32`, `range_dec_shift64`, and backward SWAR decimal reads stay strictly in-bounds.
4. `kani_range_ows_span_and_chunk_shifts_in_bounds` (`kani_proofs.rs:131`) — proves `range_ows_span_clean` and chunk separator bitmasks never overflow a 64-bit shift.
5. `kani_avx2_ctl_main_loop_pointer_bounds` (`kani_proofs.rs:159`) — proves all 32B/16B/4B/2B unaligned loads in the native AVX2 CTL-first main loop stay strictly within `0..total`.
6. `kani_avx2_ctl_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:199`) — proves `avx2_ctl_tail_plan` (`Full64`, `Tail32`, `Overlap64`) offsets and shifts stay strictly in-bounds.
7. `kani_hdr_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:230`) — proves `hdr_tail_window` 16B loads stay within `0..total` with shift `< 16`.
8. `kani_avx2_native_short_and_med_bounds` (`kani_proofs.rs:246`) — proves pointer and shift bounds for native AVX2 short (`rem <= 64`) and medium (`68..=96`) request fast paths.
9. `kani_avx2_blank_search_align32_bounds` (`kani_proofs.rs:291`) — proves aligned 32-byte AVX2 blank-line search loop bounds stay strictly within `[0..len)` without over-reading past the buffer.

---

### 6. `src/lazy.rs` (244 lines) — On-Demand Lazy Head Parser

- **`LazyHead`** (`lazy.rs:18–29`): `{ method: Span, path: Span, version: u8, headers_start: u32, headers_end: u32 }`.
- **`parse_head`** (`lazy.rs:50`) & **`parse_heads_batch`** (`lazy.rs:91`): Parses only the request line and locates the `\r\n\r\n` terminator without eagerly parsing header lines (bit-packed `(w0, w1)` return on non-native tiers; `parse_lazy_head_native` on AVX2+BMI; `parse_heads_batch` parses pipelined heads in one pass).
- **On-demand lookup**:
  - `get_header` (`lazy.rs:100`): Fast unvalidated ASCII case-insensitive scan (`first_line_match_fast` -> `get_header_fast`).
  - `get_header_checked` (`lazy.rs:111`): Validates **every** header in the block via `simd::checked_lookup` before returning the match (required for security decisions).
  - `get_all` (`lazy.rs:173`) -> `LazyHeaderValuesIter` (batches up to 8 `Span`s per SIMD scan via `next_header_matches_batch`).
  - `has_folded_line` (`lazy.rs:95`): Detects `obs-fold` via `simd::has_folded_line_simd`.
- **O(1) `HeaderIndex` bridge**: `build_header_index`, `index_headers`, `index_headers_into`, plus `LazyHead::{header_index, index_headers, index_headers_into, get_indexed, get_indexed_span, get_all_indexed}`.

---

### 7. `src/cache.rs` (2,047 lines) — RFC 9111 HTTP Caching

- **Two-tier `no_std` / `alloc` design**:
  - `CachePolicyMeta` (`cache.rs:1093`, core-only): Evaluates storability, `calculate_age`, `calculate_freshness_lifetime` (explicit `s-maxage`/`max-age`/`Expires` + heuristic `10%` of `Date - Last-Modified`), `stale`, `time_to_live`, `is_immutable`, `stale_while_revalidate`, `stale_if_error`, `satisfies_freshness`.
  - `CachePolicy` (`cache.rs:1630`, `#[cfg(feature = "alloc")]`): Owns stored `ETag`, single-pass `Vary` header snapshots (PR `#844`), and supports `matches_request` (`vary_matches`), `satisfies_without_revalidation`, `satisfies_on_error`, `revalidation_headers` (`RevalidationHeaders` -> `If-None-Match` / `If-Modified-Since`), and `revalidated_policy` / `revalidated_policy_at` -> `RevalidationResult`.
- **Inputs/Config**: `CacheOptions` (shared vs private cache, heuristic fraction, `max_stored_bytes`), `CacheRequest`, `CacheResponse`, `ExpiresHeader`.

---

### 8. `src/media.rs` (2,099 lines) — Content Negotiation & Media Types

- **`ContentCoding` & `AcceptEncoding`** (`media.rs:27–204`): Bitmask/q-value parser and `ByteSink` encoder for `gzip`, `deflate`, `br`, `zstd`, `identity`, `*` (`CODING_BYTES`/`CODING_OFFS` compact table).
- **`ContentEncoding<'a>`** (`media.rs:1854–1914`): Zero-copy `Content-Encoding` token list parser, iterator, and encoder.
- **`MediaType<'a>` & `MediaParamsIter<'a>`** (`media.rs:266–529`): Zero-copy RFC 9110 §8.3.1 media type parser (`parse_media_type`, `charset`, `boundary`, `param`, `param_unescaped`, `unescape_quoted_param`, `encode`, `format_into`) plus `MediaTypeBuilder` (`media.rs:2009`).
- **Content negotiation**: `MediaRange<'a>`, `LanguageRange<'a>`, `Accept<'a>`, `AcceptLanguage<'a>`, and pre-indexed `OfferedMedia<'a>` / `OfferedLanguages<'a>` for O(1)-bucketed `negotiate_offered` without per-request allocations.

---

### Bloat, Redundancy & Maintenance Audit
- `simd.rs` (`6,722` lines) concentrates all 5 hardware ISA tiers (AVX-512, AVX2+BMI, SSE4.2, SSE2, NEON) in one file; extracting `scalar.rs` (`882` lines), deduplicating range SIMD (`parse_byte_ranges_x86_body!`, PR `#817`), and unifying the AVX2 single-mask CTL core (PR `#784`) substantially reduced duplication, verified by `tests/cases/simd_parity.rs` and `tests/cases/simd_cliffs_regression.rs` across all 5 x86-64 target feature combinations in `.githooks/pre-push`.
- **Remaining simplification candidate**: Splitting `simd.rs` into per-ISA submodules (`simd/avx512.rs`, `simd/avx2.rs`, `simd/sse.rs`, `simd/neon.rs`, `simd/range.rs`) would improve readability and compile locality without altering generated assembly.
- `marbhttp-header/fuzz/fuzz_targets/` hosts 5 libFuzzer targets (`fuzz_all.rs`, `fuzz_stateful_h2.rs`, `fuzz_stateful_h3.rs`, `fuzz_stateful_quic.rs`, `fuzz_stateful_wt.rs`) in a standalone Cargo package (locked `Cargo.lock`) verified by `.githooks/pre-push` and `scripts/verify_guardrails.sh`.
