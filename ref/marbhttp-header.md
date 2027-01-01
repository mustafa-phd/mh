# `marbhttp-header` — Technical Reference

`marbhttp-header` is a `no_std`-capable, zero-copy, SIMD-accelerated HTTP/1.x head parser (`httparse`-compatible + offset-based `span` + on-demand `lazy` APIs), paired with SIMD-accelerated RFC 9110 `range` and RFC 3986 `uri` fast paths plus thin re-exports of `marbhttp-header-secure`'s RFC 9111 `cache`, `media`, `cond`, `content_disposition`, and typed security header suites (`8` source files, `12,307` LOC at `HEAD` `0bdc985`).

- **Crate root**: `marbhttp-header/src/lib.rs`
- **Safety**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![deny(unsafe_op_in_unsafe_fn)]`, `#![deny(missing_docs)]` (the **only** workspace library crate containing `unsafe`, isolated exclusively to `src/simd.rs` via `InitBuf<'_, T>`, while all non-SIMD modules and `lib.rs` APIs enforce `#[forbid(unsafe_code)]`).
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only. Zero external runtime crates.
- **Features**: `default = ["std"]`, `alloc` (enables `marbhttp-header-secure/alloc`), `std` (`alloc`, enables `marbhttp-header-secure/std`), `simd-tier-override` (enables `__set_simd_tier_cap` for runtime tier testing).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree

```text
marbhttp-header/
├── Cargo.toml                 # edition 2024, MSRV 1.89 (AVX-512 intrinsics stabilized in 1.89)
├── README.md / SECURITY.md / VERIFICATION.md
├── docs/security-audit.md
├── examples/parse_request.rs
├── src/ (8 files, 12,307 LOC at HEAD 0bdc985)
│   ├── lib.rs        (1,053 lines) # Crate root, Request/Response compat API, ParserConfig, Method, StatusCode,
│   │                               # Allow, parse_chunk_size, inline SIMD wrappers: range & uri (#[forbid(unsafe_code)])
│   ├── span.rs       (2,543 lines) # Offset-based zero-copy parser, RequestN/ResponseN, ParseCursor, SpanConfig,
│   │                               # fused secure parsing, pipelined batch parse APIs, diagnostic mod (#[forbid(unsafe_code)])
│   ├── simd.rs       (6,917 lines) # Consolidated AVX-512 / AVX2+BMI / SSE4.2 / SSE2 / NEON kernels,
│   │                               # InitBuf<'_, T> unsafe isolation boundary, ISA parity kernels (PR #958)
│   ├── scalar.rs       (759 lines) # Portable SWAR & scalar header/path/EOL/ETag/token/quoted-string scanners,
│   │                               # bit-packed fused/lazy/compat result codecs, HeaderIndex SWAR builder
│   ├── lazy.rs         (198 lines) # On-demand LazyHead parser, parse_heads_batch*, get_header/get_header_checked, HeaderIndex
│   ├── cache.rs          (5 lines) # Thin re-export of marbhttp_header_secure::cache::* (#[forbid(unsafe_code)])
│   ├── media.rs          (8 lines) # Thin re-export of marbhttp_header_secure::media::* (#[forbid(unsafe_code)])
│   └── kani_proofs.rs  (824 lines) # 27 #[cfg(kani)] bounded proofs (20 SIMD shift/window + 7 direct-unsafe proofs, PR #958)
├── fuzz/
│   ├── Cargo.toml / Cargo.lock
│   └── fuzz_targets/
│       └── fuzz_all.rs             # Standalone libFuzzer target (root workspace hosts 9 additional targets in fuzz/)
└── tests/
    ├── integration.rs              # Consolidated integration test binary
    ├── common/ (mod.rs, tiers.rs)  # Shared SIMD tier-override & parity helpers
    └── cases/ (15 test modules)    # api_and_perf.rs, avx2_uri_range_security_parity.rs, batch_and_simd_opt.rs,
                                    # builders.rs, cache_policy.rs, cache_policy_alloc.rs, content_and_preconditions.rs,
                                    # fused_secure_and_errors_parity.rs, hot_path_opt_tests.rs, parsers_uri_resume.rs,
                                    # perf_security_opt.rs, safety_simd_perf_regression.rs, simd_cliffs_regression.rs,
                                    # simd_parity.rs, suite.rs
```

### Module Hierarchy & Re-exports

```text
marbhttp_header
├── pub mod span         (span.rs)  ──► pub mod diagnostic        [#[forbid(unsafe_code)]]
├── pub mod lazy         (lazy.rs)                                [#[forbid(unsafe_code)]]
├── pub mod cache        (cache.rs -> marbhttp_header_secure::cache::*) [#[forbid(unsafe_code)]]
├── pub mod media        (media.rs -> marbhttp_header_secure::media::*) [#[forbid(unsafe_code)]]
├── mod simd             (simd.rs)                                [sole unsafe boundary; InitBuf<'_, T>]
├── mod scalar           (scalar.rs)                              [#[forbid(unsafe_code)]]
├── #[cfg(kani)] mod kani_proofs (kani_proofs.rs, included inside simd.rs; 27 #[kani::proof] harnesses)
├── pub mod range        (inline in lib.rs:953–974; wraps marbhttp_header_secure::range + SIMD fast paths) [#[forbid(unsafe_code)]]
├── pub mod uri          (inline in lib.rs:995–1053; wraps marbhttp_header_secure::uri + SIMD fast paths)  [#[forbid(unsafe_code)]]
└── Re-exports from marbhttp_header_secure (lib.rs:50–62):
    altsvc, auth, browser_sec, cdn_cache, cond, content_disposition, cookie, cors, csp, digest, forwarded, link, sfv,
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
          ──► lib.rs::{range, uri}         ──► simd.rs (parse_byte_ranges_fast_{x86,neon}, scan_uri_pq_fast, scan_abs_http_uri_fast)
                                           ──► marbhttp_header_secure::{range, uri} (fallback & canonical codecs)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,053 lines) — Compat API, Core Types & SIMD Submodule Wrappers

#### Top-Level Types & Functions
- **`__set_simd_tier_cap`** (`lib.rs:69`, `#[cfg(feature = "simd-tier-override")]`): Runtime hook to force lower SIMD tiers in parity tests (`tests/common/tiers.rs`, `tests/cases/simd_parity.rs`).
- **`Error`** (`lib.rs:163`): Compatibility syntax error enum (`HeaderName`, `HeaderValue`, `NewLine`, `Status`, `Token`, `TooManyHeaders`, `Version`).
- **`Method`** (`lib.rs:178`): Standard RFC 9110/5789 enum (`Get`, `Head`, `Post`, `Put`, `Delete`, `Connect`, `Options`, `Trace`, `Patch`) with `from_bytes`, `as_str`, `as_bytes`, `is_safe`, `is_idempotent`, and conversions to `RequestMethod` / `cors::CorsMethod`.
- **`Allow<'a>`** (`lib.rs:366–415`): Zero-copy `Allow` header token-list parser, iterator, and `ByteSink` encoder (`parse_allow` at `lib.rs:400`, `encode_allow` at `lib.rs:410`, `format_allow_into` at `lib.rs:415`).
- **`StatusCode(u16)`** (`lib.rs:420`): Validated `100..=599` status code wrapper with `canonical_reason` delegation to `marbhttp_header_secure`.
- **`InvalidChunkSize`**, **`Result<T>`**, & **`Status<T>`** (`lib.rs:584–595`): `Complete(T) | Partial` result convention matching `httparse`.
- **`ParserConfig`** (`lib.rs:649`): Opt-in leniency flags (`allow_spaces_after_header_name_in_responses`, `allow_obsolete_multiline_headers_in_responses`, `allow_multiple_spaces_in_request_line_delimiters`, `allow_multiple_spaces_in_response_status_delimiters`, `allow_space_before_first_header_name`, `ignore_invalid_headers_in_responses`, `ignore_invalid_headers_in_requests`).
- **`Request<'headers, 'buf>` & `Response<'headers, 'buf>`** (`lib.rs:837–875`): Generated by `def_strict_msg!`. Try native SIMD fast path first, then `dispatch_req_compat` / `dispatch_resp_compat`, falling back to cold `scalar_req_line` / `scalar_resp_line` + `scalar_headers` for lenient configs or inputs exceeding `simd::MAX_TOTAL` (`1 MiB`).
- **`Header<'a>` & `EMPTY_HEADER`** (`lib.rs:882–900`): `{ name: &'a str, value: &'a [u8] }`.
- **`parse_headers`** (`lib.rs:915`), **`parse_chunk_size`** (`lib.rs:934`), **`parse_chunk_size_with_max_ext`** (`lib.rs:938`).

#### Inline SIMD Wrapper Submodules in `src/lib.rs` (`#[forbid(unsafe_code)]`)
- **`pub mod range`** (`lib.rs:953–974`): Re-exports RFC 9110 §14 codecs from `marbhttp_header_secure::range` and accelerates `parse_byte_ranges_into` (`lib.rs:963`) via `simd::parse_byte_ranges_fast_x86` (`x86_64`) and `simd::parse_byte_ranges_fast_neon` (`aarch64`), falling back to `marbhttp_header_secure::range::_parse_byte_ranges_slow`.
- **`pub mod uri`** (`lib.rs:995–1053`): Re-exports RFC 3986 codecs from `marbhttp_header_secure::uri` and accelerates `parse_target`, `parse_target_with_browser`, and `parse_target_bytes` (`lib.rs:1036–1052`) via `simd::scan_uri_pq_fast` (`len > 32` origin-form) and `simd::scan_abs_http_uri_fast` (`len >= 64` absolute-form).
- **Re-exported `cond` & `content_disposition`** (`lib.rs:51`): Canonical implementations live in `marbhttp-header-secure/src/{cond.rs, content_disposition.rs}` and are re-exported directly at the `marbhttp-header` crate root.

---

### 2. `src/span.rs` (2,543 lines) — Zero-Copy Offset Parser & Secure Pipeline

- **Core types** (re-exported from `marbhttp-header-secure`): `Span { off: u32, len: u32 }`, `Header { name: Span, value: Span }`, `HeadMeta`, `SecureConfig`, `SecureError`, `SecureStatus`, `SecureOutcome`, `SecureResponseStatus`, `SecureResponseOutcome`.
- **Inline fixed-capacity containers**: `RequestHead`, `ResponseHead`, `RequestN<const N: usize>`, `ResponseN<const N: usize>` (default `MAX_HEADERS = 48`).
- **`ParseCursor`** (`span.rs:377`): Incremental/resumable parsing state avoiding rescanning completed lines across fragmented socket reads.
- **`SpanConfig`** (`span.rs:491`): Leniency configuration mirroring `ParserConfig` plus `allow_relaxed_header_values`.
- **`pub mod diagnostic`** (`span.rs:596`): `SyntaxDiagnostic`, `DiagOutcome`, `HeaderSink` trait, and scalar reference parsers (`scalar_req_line`, `scalar_resp_line`, `scalar_headers`, `version`). Used as the cold fallback when leniency flags are set or buffers exceed `MAX_TOTAL`.
- **Fast method & status recognition**:
  - `match_known_method_u64` (`span.rs:1292`) — single unaligned 8-byte little-endian load for O(1) method dispatch.
  - `parse_status_code_3` (`span.rs:1473`) — branchless 3-ASCII-digit validation.
- **Pipelined Batch APIs**: `parse_requests_batch` (`span.rs:2160`) and `parse_responses_batch` (`span.rs:2168`) parse pipelined HTTP/1.1 buffers in a single call with amortized SIMD dispatch overhead.
- **`define_msg_pipeline!`** (`span.rs:2269`): Generates the symmetric request & response API families:
  - Unvalidated: `parse_request`, `parse_request_with_headers`, `parse_request_with_uninit_headers`, `parse_request_resume`, `parse_request_resume_with_headers`, plus `*_with_config` variants (and `parse_response*` counterparts).
  - Security-validated (fused SIMD parse + `marbhttp_header_secure` validation): `parse_request_secure`, `parse_request_secure_with_headers`, `parse_request_secure_with_uninit_headers`, `parse_request_secure_default`, `parse_request_secure_resume`, `parse_request_secure_resume_with_headers`, `parse_request_secure_default_resume` (and `parse_response_secure*` counterparts).
  - Short-buffer fast path (`16..=80` bytes on `x86_64`): invokes short request/response SIMD paths and `marbhttp_header_secure::_swar::finish_short_secure_headers` when security-relevant headers are flagged.
- **Iterators & helpers**: `HeadersIter`, `HeaderValuesIter`, `get_header_in`, `get_headers_in`, `is_hop_by_hop_header`, `is_connection_option`, `is_protected_forwarding_header`.

---

### 3. `src/simd.rs` (6,917 lines) — Multi-Tier SIMD Backend & Sole `unsafe` Boundary

#### Constants & Lookup Tables
| Symbol | Location | Purpose |
|---|---|---|
| `MAX_TOTAL` | `scalar.rs:11` (re-exported in `simd.rs`) | `1_048_576` (1 MiB) upper bound for SIMD fast-path head parsing (prevents `u32` span overflow & DoS) |
| `TCHAR_A`, `TCHAR_A_NO_US`, `TCHAR_B` | `simd.rs:64` (`SIMD_LUTS`) | 16-byte nibble-shuffle (`pshufb`/`vqtbl1q_u8`) LUTs classifying RFC 9110 `tchar` (with and without underscore `_` for header-name smuggling detection) |
| `PCHAR_LO_T`, `HOST_LO_T`, `HEX_COL_LO_T` | `simd.rs:70` (`SIMD_LUTS`) | 16-byte nibble LUTs for SIMD RFC 3986 path/query (`scan_uri_pq_fast` at `simd.rs:6555`) and absolute-URI host/IPv6 (`scan_abs_http_uri_fast` at `simd.rs:6899`) scanning |
| `InitBuf<'a, T>` | `simd.rs:138` | Safe-caller wrapper encapsulating `MaybeUninit<T>` header-slice initialization strictly inside `simd.rs` |
| `FUSED_ERR_BIT`, `FUSED_FALLBACK_ERR` | `scalar.rs:31–33` | Bit-packed return word encoding `(end_offset, underscore_idx, path_ok, HeadMeta)` in a single `u64` register |
| `FEAT_SSE42`, `FEAT_AVX2`, `FEAT_AVX512` | `simd.rs:698` | Cached runtime CPU feature bitmask (`is_x86_feature_detected!` under `std`, compile-time `target_feature` / CPUID under `no_std`) |

#### Tier Dispatch Hierarchy
Compile-time `target_feature` gates eliminate runtime branches when built with `-C target-cpu=native` (or `x86-64-v2`/`x86-64-v3`), while default x86-64 builds cache CPUID in a static `AtomicU8`:
1. **x86-64 AVX-512** (`avx512f` + `avx512bw` + `avx512vl` + `avx2` + `bmi1` + `bmi2`): 64-byte masked vector loads/compares (`_mm512_cmpeq_epu8_mask`, `_mm512_maskz_loadu_epi8` — reason for MSRV 1.89).
2. **x86-64 / x86 AVX2 + BMI1 + BMI2**: 32-byte (`__m256i`) and unrolled 64-byte (`HeaderIndexAvx2_64`) header block, native AVX2 fused secure kernel, request-line, reason-phrase, lazy-head, range (`parse_byte_ranges_fast_x86` at `simd.rs:1241`), and URI scanners.
3. **x86-64 / x86 SSE4.2 (implies SSSE3)**: 16-byte `pshufb` LUT validation.
4. **x86-64 SSE2 baseline**: 16-byte baseline loads (`load16_ptr`, `host_valid_fast_sse2`, `build_header_index_sse2`, `has_folded_line_sse2`, `load_range_masks_sse2`).
5. **AArch64 NEON**: 16-byte `vqtbl1q_u8` / `vceqq_u8` kernels with single-pass NEON scanning (`79` `aarch64` `cfg` blocks & `8` NEON fns audited by `verify_guardrails.sh`, with full ISA parity verified in PR `#958`).
6. **Portable SWAR / scalar** (`src/scalar.rs`): 8-byte `u64` bit-hacks (`path_stop_mask`, `build_header_index_swar`, `parse_header_block_swar`).

#### `unsafe` Hardening, `InitBuf` Isolation & Direct-Unsafe Kani Proofs (PR `#958`)
Every `unsafe` block is isolated strictly to `src/simd.rs`, guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, verified under Miri with `-Zmiri-strict-provenance` (`0` raw ptr-to-int casts workspace-wide), and backed by **27** Kani proofs in `src/kani_proofs.rs`:
1. **`InitBuf<'_, T>` unsafe isolation** (`simd.rs:138`, `dispatch_parse` at `simd.rs:2793`, `dispatch_parse_fused` at `simd.rs:4187`): Encapsulates all `MaybeUninit` header-slice casting and initialization inside `simd.rs` so `span.rs` and `lib.rs` remain `#[forbid(unsafe_code)]`.
2. **In-place `Header` expansion** (`parse_compat_in_place` at `simd.rs:281`): Expands `span::Header` (`16` bytes) into `crate::Header<'b>` (`32` bytes on 64-bit) **backwards** from `count - 1` down to `0`; `ascii_str_unchecked` / `span_str_unchecked` are only invoked after SIMD/SWAR proved every byte in the span is ASCII (`<= 0x7e`).
3. **Range & URI SIMD parity** (`parse_byte_ranges_fast_x86` at `simd.rs:1241`, `scan_uri_pq_fast` at `simd.rs:6555`, `scan_abs_http_uri_fast` at `simd.rs:6899`): Verified for identical accept/reject/offset verdicts across AVX-512, AVX2, non-BMI AVX2, SSE4.2, NEON, and SWAR in `tests/cases/simd_parity.rs` and `tests/cases/safety_simd_perf_regression.rs`.

---

### 4. `src/scalar.rs` (759 lines) — Portable SWAR & Scalar Core
- **Bit-packed result codecs** (`scalar.rs:11–68`): `MAX_TOTAL` (`scalar.rs:11`), `FUSED_ERR_BIT` (`scalar.rs:31`), `FUSED_FALLBACK_ERR` (`scalar.rs:33`), `pack_fused` (`scalar.rs:40`), `pack_fused_err` (`scalar.rs:44`), and compat/lazy packers.
- **SWAR & scalar scanners** (`scalar.rs:85–515`): `path_stop_mask` (`scalar.rs:85`), `build_header_index_swar` (`scalar.rs:498`), `parse_header_block_swar` (`scalar.rs:515`), plus portable header/value/EOL/token/quoted-string scanners.
- **Rationale**: Keeps all portable `#[forbid(unsafe_code)]` SWAR/scalar logic cleanly separated from ISA-specific intrinsics in `simd.rs` so Miri (`-Zmiri-strict-provenance`) and `no_std` scalar tiers exercise the exact same tail/fallback core.

---

### 5. `src/kani_proofs.rs` (824 lines, `#[cfg(kani)]`) — 27 Bounded SIMD & Direct-Unsafe Proofs
Included inside `simd.rs` under `#[cfg(kani)]`, declaring **27** `#[kani::proof]` harnesses (bringing total audited workspace Kani harnesses to **96** alongside `69` in `bench/src/kani_proofs.rs`):
1. `kani_range_tail_shift_and_window_bounds` (`kani_proofs.rs:38`) — SSE2/AVX2 range tail shift `< 32` and window bounds.
2. `kani_range_pair_shift_and_window_bounds` (`kani_proofs.rs:68`) — range pair shift in `1..64` and overlapping load bounds.
3. `kani_range_dec_shift_and_backward_read_bounds` (`kani_proofs.rs:102`) — `range_dec_shift32`/`64` and backward SWAR decimal read bounds.
4. `kani_range_ows_span_and_chunk_shifts_in_bounds` (`kani_proofs.rs:146`) — `range_ows_span_clean` and 64-bit chunk separator shifts.
5. `kani_avx2_ctl_main_loop_pointer_bounds` (`kani_proofs.rs:176`) — native AVX2 CTL-first main loop 32B/16B/4B/2B load bounds.
6. `kani_avx2_ctl_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:221`) — `avx2_ctl_tail_plan` (`Full64`, `Tail32`, `Overlap64`) bounds.
7. `kani_hdr_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:252`) — `hdr_tail_window` 16B load and shift `< 16` bounds.
8. `kani_hdr_tail_window_32_pointer_and_shift_bounds` (`kani_proofs.rs:268`) — 32B header tail window load and shift bounds.
9. `kani_avx2_native_short_and_med_bounds` (`kani_proofs.rs:284`) — native AVX2 short (`rem <= 64`) and medium (`68..=96`) request fast paths.
10. `kani_avx2_blank_search_align32_bounds` (`kani_proofs.rs:342`) — aligned 32-byte AVX2 blank-line search loop bounds.
11. `kani_pack_secure_req_native_roundtrip` (`kani_proofs.rs:360`) — bit-packed native secure request return-word roundtrip.
12. `kani_pack_secure_resp_native_roundtrip` (`kani_proofs.rs:390`) — bit-packed native secure response return-word roundtrip.
13. `kani_range_single_avx2_shift_and_window_bounds` (`kani_proofs.rs:419`) — single-window AVX2 byte-range shift & pointer bounds.
14. `kani_neon_range_classify_and_window_bounds` (`kani_proofs.rs:444`) — AArch64 NEON range classifier window and mask bounds.
15. `kani_neon_header_index_window_and_shift_bounds` (`kani_proofs.rs:485`) — AArch64 NEON `HeaderIndex` 16B window and shift bounds.
16. `kani_neon_scan_abs_http_window_and_shift_bounds` (`kani_proofs.rs:507`) — AArch64 NEON absolute-HTTP URI scanner window and shift bounds.
17. `kani_avx512_path_scan_and_nibble_lut_bounds` (`kani_proofs.rs:554`) — AVX-512 64B path scanner and nibble-LUT bounds.
18. `kani_avx512_scan_uri_pq_window_and_pct_bounds` (`kani_proofs.rs:586`) — AVX-512 URI path/query and percent-escape scanner window bounds.
19. `kani_avx512_header_index_window_and_shift_bounds` (`kani_proofs.rs:611`) — AVX-512 `HeaderIndex` 64B window and shift bounds.
20. `kani_avx2_aligned_buffer_cap_bounds` (`kani_proofs.rs:630`) — AVX2 aligned buffer cap bounds.
21. `kani_direct_finish_hdr_fast_bounds` (`kani_proofs.rs:659`, PR `#958`) — direct-unsafe proof for `finish_hdr_fast`.
22. `kani_direct_parse_http1_ver_crlf_bounds` (`kani_proofs.rs:696`, PR `#958`) — direct-unsafe proof for `parse_http1_ver_crlf`.
23. `kani_direct_check_pct_mask_ptr_bounds` (`kani_proofs.rs:719`, PR `#958`) — direct-unsafe proof for `check_pct_mask_ptr`.
24. `kani_direct_finish_extract_value_mask_bounds` (`kani_proofs.rs:741`, PR `#958`) — direct-unsafe proof for `finish_extract_value_mask`.
25. `kani_direct_classify_abs_short_host_bounds` (`kani_proofs.rs:762`, PR `#958`) — direct-unsafe proof for `classify_abs_short_host`.
26. `kani_direct_dec_range_u64_and_spec_bounds` (`kani_proofs.rs:790`, PR `#958`) — direct-unsafe proof for `dec_range_u64` and range spec writes.
27. `kani_direct_uninit_headers_from_raw_bounds` (`kani_proofs.rs:814`, PR `#958`) — direct-unsafe proof for `uninit_headers_from_raw`.

---

### 6. `src/lazy.rs` (198 lines) — On-Demand Lazy Head Parser

- **`LazyHead`** (`lazy.rs:18`): `{ method: Span, path: Span, version: u8, headers_start: u32, headers_end: u32 }`.
- **`parse_head`** (`lazy.rs:32`), **`parse_heads_batch`** (`lazy.rs:39`), & **`parse_heads_batch_with_offsets`** (`lazy.rs:45`): Parses only the request line and locates `\r\n\r\n` without eagerly parsing header lines.
- **On-demand lookup**:
  - `has_folded_line` (`lazy.rs:49`): Detects `obs-fold` via `simd::has_folded_line_simd`.
  - `get_header` (`lazy.rs:54`): Fast unvalidated ASCII case-insensitive scan.
  - `get_header_checked` (`lazy.rs:65`): Validates **every** header in the block via `simd::checked_lookup` before returning the match.
  - `LazyHeaderValuesIter` (`lazy.rs:76`) & `get_all` (`lazy.rs:127`): Batches up to 8 `Span`s per SIMD scan.
- **O(1) `HeaderIndex` bridge**: `build_header_index` (`lazy.rs:135`), `index_headers_into` (`lazy.rs:155`), and `index_headers` (`lazy.rs:161`).

---

### 7. `src/cache.rs` (5 lines) & `src/media.rs` (8 lines) — Thin Re-Exports
- `src/cache.rs:4` re-exports `marbhttp_header_secure::cache::*` (canonical RFC 9111 cache engine now lives in `marbhttp-header-secure/src/cache.rs`, `2,149` LOC; see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).
- `src/media.rs:4` re-exports `marbhttp_header_secure::media::*` (canonical RFC 9110 content negotiation & media types now live in `marbhttp-header-secure/src/media.rs`, `2,194` LOC; see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).

---

### Bloat, Redundancy & Hotspot Map
- **SIMD tier concentration (`src/simd.rs`, `6,917` lines = 56.2% of crate LOC)**: Isolating all 5 hardware ISA tiers (AVX-512, AVX2+BMI, SSE4.2, SSE2, NEON) and `InitBuf<'_, T>` into a single file keeps all other modules `#[forbid(unsafe_code)]` and keeps `marbhttp-header/src/` at `12,307` LOC total (down from `16,721` LOC after moving `cache`/`media`/`cond` into `marbhttp-header-secure`). Splitting `simd.rs` into per-ISA submodules (`simd/{avx512,avx2,sse,neon,range}.rs`) remains a clean readability/compile-locality candidate without changing generated assembly.
- **Span pipeline (`src/span.rs`, `2,543` lines)**: Second-largest hotspot due to `define_msg_pipeline!` (`span.rs:2269`) expanding symmetric request/response normal/secure/resume/batch APIs and `diagnostic` (`span.rs:596`) scalar fallback.
- **Kani proofs (`src/kani_proofs.rs`, `824` lines)**: 27 bounded proofs (including 7 direct-unsafe proofs added in PR `#958`) compiled only under `#[cfg(kani)]` (zero release binary overhead).
- **Fuzz & tests**: `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs` (`1` target) and `tests/integration.rs` consolidating all `15` `tests/cases/*.rs` modules + `tests/common/{mod.rs, tiers.rs}` keep link overhead minimal.
