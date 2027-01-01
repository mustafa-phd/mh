# `marbhttp-header` — Technical Reference

`marbhttp-header` is a `no_std`-capable, zero-copy, SIMD-accelerated HTTP/1.x head parser (`httparse`-compatible + offset-based `span` + on-demand `lazy` APIs), paired with SIMD-accelerated RFC 9110 `range` and RFC 3986 `uri` fast paths plus thin re-exports of `marbhttp-header-secure`'s RFC 9111 `cache`, `media`, `cond`, `content_disposition`, and typed security header suites (`15` source files, `13,890` LOC at `HEAD` `72b1327a`).

- **Crate root**: `marbhttp-header/src/lib.rs`
- **Safety**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![deny(unsafe_op_in_unsafe_fn)]`, `#![deny(missing_docs)]` (the **only** workspace library crate containing `unsafe`, isolated exclusively to `src/simd.rs` + `src/simd/*.rs` via `InitBuf<'_, T>`, while all non-SIMD modules and `lib.rs` APIs enforce `#[forbid(unsafe_code)]`).
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only. Zero external runtime crates.
- **Features**: `default = ["std"]`, `alloc` (enables `marbhttp-header-secure/alloc`), `std` (`alloc`, enables `marbhttp-header-secure/std`), `simd-tier-override` (enables `__set_simd_tier_cap` for runtime tier testing).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`15` source files, `13,890` LOC at `HEAD` `72b1327a`)

```text
marbhttp-header/
├── Cargo.toml                 # edition 2024, MSRV 1.89 (AVX-512 intrinsics stabilized in 1.89)
├── README.md / SECURITY.md / VERIFICATION.md
├── docs/security-audit.md
├── examples/parse_request.rs
├── src/ (15 files, 13,890 LOC at HEAD 72b1327a)
│   ├── lib.rs          (1,054 lines) # Crate root, Request/Response compat API, ParserConfig, Method, StatusCode,
│   │                                 # Allow, parse_chunk_size, inline SIMD wrappers: range & uri (#[forbid(unsafe_code)])
│   ├── span.rs         (2,594 lines) # Offset-based zero-copy parser, RequestN/ResponseN, ParseCursor, SpanConfig,
│   │                                 # fused secure parsing, pipelined batch parse APIs, diagnostic mod (#[forbid(unsafe_code)])
│   ├── simd.rs           (490 lines) # Modular SIMD root: InitBuf<'_, T> unsafe boundary, SIMD_LUTS, shared helpers,
│   │                                 # and 7 ISA/domain submodule declarations + #[cfg(kani)] mod kani_proofs
│   ├── simd/                         # 7 modular SIMD submodules (7,814 LOC combined; 8,304 LOC with simd.rs)
│   │   ├── dispatch.rs (1,209 lines) # Runtime CPUID cache (FEAT_SSE42/AVX2/AVX512), tier dispatch, compat/fused/resume entry points
│   │   ├── sse.rs        (346 lines) # x86/x86-64 SSE2 & SSE4.2 (16-byte pshufb LUT) scanners & header indexers
│   │   ├── avx2.rs     (1,872 lines) # x86-64 AVX2 + BMI1/BMI2 & non-BMI AVX2 32B/64B native & fused secure kernels
│   │   ├── avx512.rs     (472 lines) # x86-64 AVX-512 (avx512f/bw/vl) 64-byte masked vector loads & scanners
│   │   ├── neon.rs       (514 lines) # AArch64 NEON 16-byte vqtbl1q_u8 / vceqq_u8 single-pass scanners
│   │   ├── uri_range.rs(1,804 lines) # SIMD RFC 9110 byte-range & RFC 3986 path/query/abs-HTTP URI scanners (x86 + NEON)
│   │   └── lazy_scan.rs(1,602 lines) # SIMD lazy head, folded-line, checked lookup, and HeaderIndex builders
│   ├── scalar.rs         (759 lines) # Portable SWAR & scalar header/path/EOL/ETag/token/quoted-string scanners,
│   │                                 # bit-packed fused/lazy/compat result codecs, HeaderIndex SWAR builder
│   ├── lazy.rs           (198 lines) # On-demand LazyHead parser, parse_heads_batch*, get_header/get_header_checked, HeaderIndex
│   ├── cache.rs           (12 lines) # Thin re-export of marbhttp_header_secure::cache::* (#[forbid(unsafe_code)])
│   ├── media.rs           (18 lines) # Thin re-export of marbhttp_header_secure::media::* (#[forbid(unsafe_code)])
│   └── kani_proofs.rs    (946 lines) # 34 #[cfg(kani)] bounded proofs (20 SIMD shift/window + 14 direct-unsafe proofs)
├── fuzz/
│   ├── Cargo.toml / Cargo.lock
│   └── fuzz_targets/
│       └── fuzz_all.rs               # Standalone libFuzzer target (root workspace hosts 9 additional targets in fuzz/)
└── tests/
    ├── integration.rs                # Consolidated integration test binary
    ├── common/ (mod.rs, tiers.rs)    # Shared SIMD tier-override & parity helpers
    └── cases/ (16 test modules)      # api_and_perf.rs, avx2_uri_range_security_parity.rs, batch_and_simd_opt.rs,
                                      # builders.rs, cache_policy.rs, cache_policy_alloc.rs, content_and_preconditions.rs,
                                      # fused_secure_and_errors_parity.rs, hot_path_opt_tests.rs, parsers_uri_resume.rs,
                                      # perf_security_opt.rs, safety_simd_perf_regression.rs, simd_cliffs_regression.rs,
                                      # simd_parity.rs, simd_perf_parity_new.rs, suite.rs
```

### Module Hierarchy & Re-exports

```text
marbhttp_header
├── pub mod span         (span.rs)  ──► pub mod diagnostic        [#[forbid(unsafe_code)]]
├── pub mod lazy         (lazy.rs)                                [#[forbid(unsafe_code)]]
├── pub mod cache        (cache.rs -> marbhttp_header_secure::cache::*) [#[forbid(unsafe_code)]]
├── pub mod media        (media.rs -> marbhttp_header_secure::media::*) [#[forbid(unsafe_code)]]
├── mod simd             (simd.rs + 7 submodules in simd/)        [sole unsafe boundary; InitBuf<'_, T>]
│   ├── mod dispatch     (simd/dispatch.rs)
│   ├── mod sse          (simd/sse.rs)
│   ├── mod uri_range    (simd/uri_range.rs)
│   ├── mod avx2         (simd/avx2.rs)
│   ├── mod avx512       (simd/avx512.rs)
│   ├── mod lazy_scan    (simd/lazy_scan.rs)
│   ├── mod neon         (simd/neon.rs)
│   └── #[cfg(kani)] mod kani_proofs (kani_proofs.rs; 34 #[kani::proof] harnesses)
├── mod scalar           (scalar.rs)                              [#[forbid(unsafe_code)]]
├── pub mod range        (inline in lib.rs:954–975; wraps marbhttp_header_secure::range + SIMD fast paths) [#[forbid(unsafe_code)]]
├── pub mod uri          (inline in lib.rs:996–1054; wraps marbhttp_header_secure::uri + SIMD fast paths)  [#[forbid(unsafe_code)]]
└── Re-exports from marbhttp_header_secure (lib.rs:50–62):
    altsvc, auth, browser_sec, cdn_cache, cond, content_disposition, cookie, cors, csp, digest, forwarded, link, sfv,
    trace_context, websocket, ByteSink, SliceSink, SinkOverflow, HeaderIndex, KnownHeader,
    TypedHeader, CombinableTypedHeader, encode_http1_*, validate_* (in span),
    and (cfg(feature="alloc")) HeaderMap, RequestHead, ResponseHead, Extensions, BoundedVecSink, sanitize_hop_by_hop
```

### Cross-Crate & Internal Dataflow

```text
raw &[u8] ──► lib.rs (Request/Response) ──► simd/dispatch.rs (dispatch_parse_compat / native AVX2)
          ──► span.rs (RequestN/ResponseN) ──► simd/dispatch.rs (dispatch_parse / dispatch_parse_fused)
                                           ──► marbhttp_header_secure::validate (FramingState, SecureConfig)
          ──► lazy.rs (LazyHead)           ──► simd/lazy_scan.rs (parse_lazy_head, get_header_fast, build_header_index_simd)
                                           ──► marbhttp_header_secure::HeaderIndex
          ──► lib.rs::{range, uri}         ──► simd/uri_range.rs (parse_byte_ranges_fast_{x86,neon}, scan_uri_pq_fast, scan_abs_http_uri_fast)
                                           ──► marbhttp_header_secure::{range, uri} (fallback & canonical codecs)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (1,054 lines) — Compat API, Core Types & SIMD Submodule Wrappers

#### Top-Level Types & Functions
- **`__set_simd_tier_cap`** (`lib.rs:69`, `#[cfg(feature = "simd-tier-override")]`): Runtime hook to force lower SIMD tiers in parity tests (`tests/common/tiers.rs`, `tests/cases/simd_parity.rs`, `tests/cases/simd_perf_parity_new.rs`).
- **`Error`** (`lib.rs:163`): Compatibility syntax error enum (`HeaderName`, `HeaderValue`, `NewLine`, `Status`, `Token`, `TooManyHeaders`, `Version`).
- **`Method`** (`lib.rs:178`): Standard RFC 9110/5789 enum (`Get`, `Head`, `Post`, `Put`, `Delete`, `Connect`, `Options`, `Trace`, `Patch`) with `from_bytes`, `as_str`, `as_bytes`, `is_safe`, `is_idempotent`, and conversions to `RequestMethod` / `cors::CorsMethod`.
- **`Allow<'a>`** (`lib.rs:366–415`): Zero-copy `Allow` header token-list parser, iterator, and `ByteSink` encoder (`parse_allow`, `encode_allow`, `format_allow_into`).
- **`StatusCode(u16)`** (`lib.rs:420`): Validated `100..=599` status code wrapper with `canonical_reason` delegation to `marbhttp_header_secure`.
- **`InvalidChunkSize`**, **`Result<T>`**, & **`Status<T>`** (`lib.rs:584–595`): `Complete(T) | Partial` result convention matching `httparse`.
- **`ParserConfig`** (`lib.rs:650`): Opt-in leniency flags (`allow_spaces_after_header_name_in_responses`, `allow_obsolete_multiline_headers_in_responses`, `allow_multiple_spaces_in_request_line_delimiters`, `allow_multiple_spaces_in_response_status_delimiters`, `allow_space_before_first_header_name`, `ignore_invalid_headers_in_responses`, `ignore_invalid_headers_in_requests`).
- **`Request<'headers, 'buf>` & `Response<'headers, 'buf>`**: Generated by `def_strict_msg!`. Try native SIMD fast path first, then `dispatch_parse_compat` / `dispatch_parse_response_compat`, falling back to cold `scalar_req_line` / `scalar_resp_line` + `scalar_headers` for lenient configs or inputs exceeding `simd::MAX_TOTAL` (`1 MiB`).
- **`Header<'a>` & `EMPTY_HEADER`**: `{ name: &'a str, value: &'a [u8] }`.
- **`parse_headers`**, **`parse_chunk_size`**, **`parse_chunk_size_with_max_ext`**.

#### Inline SIMD Wrapper Submodules in `src/lib.rs` (`#[forbid(unsafe_code)]`)
- **`pub mod range`** (`lib.rs:954–975`): Re-exports RFC 9110 §14 codecs from `marbhttp_header_secure::range` and accelerates `parse_byte_ranges_into` via `simd::uri_range::parse_byte_ranges_fast_x86` (`x86_64`) and `simd::uri_range::parse_byte_ranges_fast_neon` (`aarch64`), falling back to `marbhttp_header_secure::range::_parse_byte_ranges_slow`.
- **`pub mod uri`** (`lib.rs:996–1054`): Re-exports RFC 3986 codecs from `marbhttp_header_secure::uri` and accelerates `parse_target`, `parse_target_with_browser`, and `parse_target_bytes` via `simd::uri_range::scan_uri_pq_fast` (`len > 32` origin-form) and `simd::uri_range::scan_abs_http_uri_fast` (`len >= 64` absolute-form).
- **Re-exported `cond` & `content_disposition`** (`lib.rs:51`): Canonical implementations live in `marbhttp-header-secure/src/{cond.rs, content_disposition.rs}` and are re-exported directly at the `marbhttp-header` crate root.

---

### 2. `src/span.rs` (2,594 lines) — Zero-Copy Offset Parser & Secure Pipeline

- **Core types** (re-exported from `marbhttp-header-secure`): `Span { off: u32, len: u32 }`, `Header { name: Span, value: Span }`, `HeadMeta`, `SecureConfig`, `SecureError`, `SecureStatus`, `SecureOutcome`, `SecureResponseStatus`, `SecureResponseOutcome`.
- **Inline fixed-capacity containers**: `RequestHead`, `ResponseHead`, `RequestN<const N: usize>`, `ResponseN<const N: usize>` (default `MAX_HEADERS = 48`).
- **`ParseCursor`** (`span.rs:377`): Incremental/resumable parsing state avoiding rescanning completed lines across fragmented socket reads.
- **`SpanConfig`** (`span.rs:491`): Leniency configuration mirroring `ParserConfig` plus `allow_relaxed_header_values`.
- **`pub mod diagnostic`** (`span.rs:596`): `SyntaxDiagnostic`, `DiagOutcome`, `HeaderSink` trait, and scalar reference parsers (`scalar_req_line`, `scalar_resp_line`, `scalar_headers`, `version`). Used as the cold fallback when leniency flags are set or buffers exceed `MAX_TOTAL`.
- **Fast method & status recognition**:
  - `match_known_method_u64` (`span.rs:1292`) — single unaligned 8-byte little-endian load for O(1) method dispatch.
  - `parse_status_code_3` (`span.rs:1473`) — branchless 3-ASCII-digit validation.
- **Pipelined Batch APIs**: `parse_requests_batch` and `parse_responses_batch` parse pipelined HTTP/1.1 buffers in a single call with amortized SIMD dispatch overhead.
- **`define_msg_pipeline!`** (`span.rs:2317`): Generates the symmetric request & response API families:
  - Unvalidated: `parse_request`, `parse_request_with_headers`, `parse_request_with_uninit_headers`, `parse_request_resume`, `parse_request_resume_with_headers`, plus `*_with_config` variants (and `parse_response*` counterparts).
  - Security-validated (fused SIMD parse + `marbhttp_header_secure` validation): `parse_request_secure`, `parse_request_secure_with_headers`, `parse_request_secure_with_uninit_headers`, `parse_request_secure_default`, `parse_request_secure_resume`, `parse_request_secure_resume_with_headers`, `parse_request_secure_default_resume` (and `parse_response_secure*` counterparts).
  - Short-buffer fast path (`16..=80` bytes on `x86_64`): invokes short request/response SIMD paths and `marbhttp_header_secure::_swar::finish_short_secure_headers` when security-relevant headers are flagged.
- **Iterators & helpers**: `HeadersIter`, `HeaderValuesIter`, `get_header_in`, `get_headers_in`, `is_hop_by_hop_header`, `is_connection_option`, `is_protected_forwarding_header`.

---

### 3. `src/simd.rs` (490 lines) + `src/simd/*.rs` (7 submodules, 7,814 lines) — Modular Multi-Tier SIMD Backend & Sole `unsafe` Boundary

#### Modular Submodule Layout (`simd.rs` + `simd/*.rs` = `8,304` LOC)
| File | LOC | Key Symbols & Anchors | Purpose |
|---|---:|---|---|
| `src/simd.rs` | 490 | `InitBuf<'a, T>` (`simd.rs:138`), `mod dispatch` (`simd.rs:324`), `mod sse` (`simd.rs:440`), `mod uri_range` (`simd.rs:442`), `mod avx2` (`simd.rs:444`), `mod avx512` (`simd.rs:446`), `mod lazy_scan` (`simd.rs:447`), `mod neon` (`simd.rs:449`), `mod kani_proofs` (`simd.rs:490`) | Sole `unsafe` root, `InitBuf<'_, T>` safe-caller isolation wrapper, shared nibble LUTs (`SIMD_LUTS`: `TCHAR_A`, `TCHAR_A_NO_US`, `TCHAR_B`, `PCHAR_LO_T`, `HOST_LO_T`, `HEX_COL_LO_T`), and submodule glue |
| `src/simd/dispatch.rs` | 1,209 | `FEAT_SSE42` (`dispatch.rs:337`), `dispatch_parse` (`dispatch.rs:897`), `dispatch_parse_compat` (`dispatch.rs:918`), `dispatch_parse_response_compat` (`dispatch.rs:953`), `dispatch_parse_response` (`dispatch.rs:974`), `dispatch_parse_fused` (`dispatch.rs:1066`), `dispatch_parse_response_fused` (`dispatch.rs:1085`), `dispatch_parse_headers_resume` (`dispatch.rs:1190`) | Runtime CPUID cache (`AtomicU8`), compile-time `target_feature` fast-path routing, compat in-place `Header` expansion, fused secure & resumable dispatch |
| `src/simd/sse.rs` | 346 | SSE2 / SSE4.2 16-byte `pshufb` LUT validators and header scanners | Baseline x86/x86-64 16-byte SIMD tier |
| `src/simd/avx2.rs` | 1,872 | AVX2 + BMI1/BMI2 & non-BMI AVX2 32B/64B native request/response & fused secure kernels | Primary x86-64-v3 high-throughput header/line/fused-security tier |
| `src/simd/avx512.rs` | 472 | AVX-512 (`avx512f`+`bw`+`vl`) 64-byte masked vector loads (`_mm512_maskz_loadu_epi8`, `_mm512_cmpeq_epi8_mask`) | 64-byte x86-64-v4 tier (reason for MSRV 1.89) |
| `src/simd/neon.rs` | 514 | AArch64 NEON 16-byte `vqtbl1q_u8` / `vceqq_u8` single-pass scanners | AArch64 SIMD tier (`101` `aarch64` `cfg` blocks & `8` NEON fns audited across `marbhttp-header/src/`) |
| `src/simd/uri_range.rs` | 1,804 | `parse_byte_ranges_fast_x86` (`uri_range.rs:361`), `parse_byte_ranges_fast_neon` (`uri_range.rs:422`), `scan_uri_pq_fast` (`uri_range.rs:1230`), `scan_abs_http_uri_fast` (`uri_range.rs:1754`) | SIMD RFC 9110 `Range` and RFC 3986 URI path/query/abs-HTTP scanners across x86-64 & AArch64 |
| `src/simd/lazy_scan.rs` | 1,602 | `parse_lazy_head`, `has_folded_line_simd`, `get_header_fast`, `checked_lookup`, `build_header_index_simd` | SIMD on-demand lazy head, folded-line detection, checked lookup, and `HeaderIndex` builders |

#### Tier Dispatch Hierarchy
Compile-time `target_feature` gates eliminate runtime branches when built with `-C target-cpu=native` (or `x86-64-v2`/`x86-64-v3`), while default x86-64 builds cache CPUID in a static `AtomicU8` (`simd/dispatch.rs:337`):
1. **x86-64 AVX-512** (`avx512f` + `avx512bw` + `avx512vl` + `avx2` + `bmi1` + `bmi2`): 64-byte masked vector loads/compares (`simd/avx512.rs`).
2. **x86-64 / x86 AVX2 + BMI1 + BMI2** (and non-BMI AVX2): 32-byte (`__m256i`) and unrolled 64-byte native, fused secure, request-line, reason-phrase, lazy-head, range, and URI scanners (`simd/avx2.rs`, `simd/uri_range.rs`, `simd/lazy_scan.rs`).
3. **x86-64 / x86 SSE4.2 (implies SSSE3)** & **SSE2 baseline**: 16-byte `pshufb` LUT validation and baseline 16B loads (`simd/sse.rs`).
4. **AArch64 NEON**: 16-byte `vqtbl1q_u8` / `vceqq_u8` single-pass scanning (`simd/neon.rs`, `simd/uri_range.rs`, `simd/lazy_scan.rs`; `101` `aarch64` `cfg` blocks & `8` NEON fns audited by `verify_guardrails.sh`).
5. **Portable SWAR / scalar** (`src/scalar.rs`): 8-byte `u64` bit-hacks (`path_stop_mask`, `build_header_index_swar`, `parse_header_block_swar`).

#### `unsafe` Hardening, `InitBuf` Isolation & Direct-Unsafe Kani Proofs
Every `unsafe` block is isolated strictly to `src/simd.rs` and `src/simd/*.rs`, guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, verified under Miri with `-Zmiri-strict-provenance` (`0` raw ptr-to-int casts workspace-wide), and backed by **34** Kani proofs in `src/kani_proofs.rs`:
1. **`InitBuf<'_, T>` unsafe isolation** (`simd.rs:138`, `simd/dispatch.rs:897`, `simd/dispatch.rs:1066`): Encapsulates all `MaybeUninit` header-slice casting and initialization inside `simd` so `span.rs` and `lib.rs` remain `#[forbid(unsafe_code)]`.
2. **In-place `Header` expansion** (`simd/dispatch.rs:918`, `953`): Expands `span::Header` (`16` bytes) into `crate::Header<'b>` (`32` bytes on 64-bit) **backwards** from `count - 1` down to `0`; `ascii_str_unchecked` / `span_str_unchecked` are only invoked after SIMD/SWAR proved every byte in the span is ASCII (`<= 0x7e`).
3. **Range & URI SIMD parity** (`simd/uri_range.rs:361`, `422`, `1230`, `1754`): Verified for identical accept/reject/offset verdicts across AVX-512, AVX2, non-BMI AVX2, SSE4.2, NEON, and SWAR in `tests/cases/simd_parity.rs`, `tests/cases/simd_perf_parity_new.rs`, and `tests/cases/safety_simd_perf_regression.rs`.

---

### 4. `src/scalar.rs` (759 lines) — Portable SWAR & Scalar Core
- **Bit-packed result codecs** (`scalar.rs:11–68`): `MAX_TOTAL` (`scalar.rs:11`), `FUSED_ERR_BIT` (`scalar.rs:31`), `FUSED_FALLBACK_ERR` (`scalar.rs:33`), `pack_fused` (`scalar.rs:40`), `pack_fused_err` (`scalar.rs:44`), and compat/lazy packers.
- **SWAR & scalar scanners** (`scalar.rs:85–515`): `path_stop_mask` (`scalar.rs:85`), `build_header_index_swar` (`scalar.rs:498`), `parse_header_block_swar` (`scalar.rs:515`), plus portable header/value/EOL/token/quoted-string scanners.
- **Rationale**: Keeps all portable `#[forbid(unsafe_code)]` SWAR/scalar logic cleanly separated from ISA-specific intrinsics in `simd/` so Miri (`-Zmiri-strict-provenance`) and `no_std` scalar tiers exercise the exact same tail/fallback core.

---

### 5. `src/kani_proofs.rs` (946 lines, `#[cfg(kani)]`) — 34 Bounded SIMD & Direct-Unsafe Proofs
Included inside `simd.rs` (`simd.rs:490`) under `#[cfg(kani)]`, declaring **34** `#[kani::proof]` harnesses (bringing total audited workspace Kani harnesses to **104** alongside **70** in `bench/src/kani_proofs.rs`):
1. `kani_range_tail_shift_and_window_bounds` (`kani_proofs.rs:41`) — SSE2/AVX2 range tail shift `< 32` and window bounds.
2. `kani_range_pair_shift_and_window_bounds` (`kani_proofs.rs:71`) — range pair shift in `1..64` and overlapping load bounds.
3. `kani_range_dec_shift_and_backward_read_bounds` (`kani_proofs.rs:105`) — `range_dec_shift32`/`64` and backward SWAR decimal read bounds.
4. `kani_range_ows_span_and_chunk_shifts_in_bounds` (`kani_proofs.rs:149`) — `range_ows_span_clean` and 64-bit chunk separator shifts.
5. `kani_avx2_ctl_main_loop_pointer_bounds` (`kani_proofs.rs:179`) — native AVX2 CTL-first main loop 32B/16B/4B/2B load bounds.
6. `kani_avx2_ctl_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:224`) — `avx2_ctl_tail_plan` (`Full64`, `Tail32`, `Overlap64`) bounds.
7. `kani_hdr_tail_window_pointer_and_shift_bounds` (`kani_proofs.rs:255`) — `hdr_tail_window` 16B load and shift `< 16` bounds.
8. `kani_hdr_tail_window_32_pointer_and_shift_bounds` (`kani_proofs.rs:271`) — 32B header tail window load and shift bounds.
9. `kani_avx2_native_short_and_med_bounds` (`kani_proofs.rs:287`) — native AVX2 short (`rem <= 64`) and medium (`68..=96`) request fast paths.
10. `kani_avx2_blank_search_align32_bounds` (`kani_proofs.rs:345`) — aligned 32-byte AVX2 blank-line search loop bounds.
11. `kani_pack_secure_req_native_roundtrip` (`kani_proofs.rs:363`) — bit-packed native secure request return-word roundtrip.
12. `kani_pack_secure_resp_native_roundtrip` (`kani_proofs.rs:393`) — bit-packed native secure response return-word roundtrip.
13. `kani_range_single_avx2_shift_and_window_bounds` (`kani_proofs.rs:422`) — single-window AVX2 byte-range shift & pointer bounds.
14. `kani_neon_range_classify_and_window_bounds` (`kani_proofs.rs:447`) — AArch64 NEON range classifier window and mask bounds.
15. `kani_neon_header_index_window_and_shift_bounds` (`kani_proofs.rs:488`) — AArch64 NEON `HeaderIndex` 16B window and shift bounds.
16. `kani_neon_scan_abs_http_window_and_shift_bounds` (`kani_proofs.rs:510`) — AArch64 NEON absolute-HTTP URI scanner window and shift bounds.
17. `kani_avx512_path_scan_and_nibble_lut_bounds` (`kani_proofs.rs:557`) — AVX-512 64B path scanner and nibble-LUT bounds.
18. `kani_avx512_scan_uri_pq_window_and_pct_bounds` (`kani_proofs.rs:589`) — AVX-512 URI path/query and percent-escape scanner window bounds.
19. `kani_avx512_header_index_window_and_shift_bounds` (`kani_proofs.rs:614`) — AVX-512 `HeaderIndex` 64B window and shift bounds.
20. `kani_avx2_aligned_buffer_cap_bounds` (`kani_proofs.rs:633`) — AVX2 aligned buffer cap bounds.
21. `kani_direct_finish_hdr_fast_bounds` (`kani_proofs.rs:662`) — direct-unsafe proof for `finish_hdr_fast`.
22. `kani_direct_parse_http1_ver_crlf_bounds` (`kani_proofs.rs:699`) — direct-unsafe proof for `parse_http1_ver_crlf`.
23. `kani_direct_check_pct_mask_ptr_bounds` (`kani_proofs.rs:722`) — direct-unsafe proof for `check_pct_mask_ptr`.
24. `kani_direct_finish_extract_value_mask_bounds` (`kani_proofs.rs:744`) — direct-unsafe proof for `finish_extract_value_mask`.
25. `kani_direct_classify_abs_short_host_bounds` (`kani_proofs.rs:765`) — direct-unsafe proof for `classify_abs_short_host`.
26. `kani_direct_dec_range_u64_and_spec_bounds` (`kani_proofs.rs:793`) — direct-unsafe proof for `dec_range_u64` and range spec writes.
27. `kani_direct_uninit_headers_from_raw_bounds` (`kani_proofs.rs:817`) — direct-unsafe proof for `uninit_headers_from_raw`.
28. `kani_direct_parse_get_root_line_bounds` (`kani_proofs.rs:832`) — direct-unsafe proof for fast `GET /` line parser.
29. `kani_direct_parse_req_method_slow_bounds` (`kani_proofs.rs:846`) — direct-unsafe proof for slow request method scanner.
30. `kani_direct_host_valid_simple_masks_bounds` (`kani_proofs.rs:860`) — direct-unsafe proof for simple host validation masks.
31. `kani_direct_write_header_and_assume_init_bounds` (`kani_proofs.rs:880`) — direct-unsafe proof for `InitBuf` header write + `assume_init`.
32. `kani_direct_trim_ows_fast_bounds` (`kani_proofs.rs:904`) — direct-unsafe proof for fast OWS trimming.
33. `kani_direct_has_folded_line_bounds` (`kani_proofs.rs:917`) — direct-unsafe proof for SIMD `obs-fold` detection.
34. `kani_direct_extract_value_span_bounds` (`kani_proofs.rs:936`) — direct-unsafe proof for SIMD header value span extraction.

---

### 6. `src/lazy.rs` (198 lines) — On-Demand Lazy Head Parser

- **`LazyHead`** (`lazy.rs:18`): `{ method: Span, path: Span, version: u8, headers_start: u32, headers_end: u32 }`.
- **`parse_head`** (`lazy.rs:32`), **`parse_heads_batch`** (`lazy.rs:39`), & **`parse_heads_batch_with_offsets`** (`lazy.rs:45`): Parses only the request line and locates `\r\n\r\n` without eagerly parsing header lines.
- **On-demand lookup**:
  - `has_folded_line` (`lazy.rs:49`): Detects `obs-fold` via `simd::lazy_scan::has_folded_line_simd`.
  - `get_header` (`lazy.rs:54`): Fast unvalidated ASCII case-insensitive scan.
  - `get_header_checked` (`lazy.rs:65`): Validates **every** header in the block via `simd::lazy_scan::checked_lookup` before returning the match.
  - `LazyHeaderValuesIter` (`lazy.rs:76`) & `get_all` (`lazy.rs:127`): Batches up to 8 `Span`s per SIMD scan.
- **O(1) `HeaderIndex` bridge**: `build_header_index` (`lazy.rs:135`), `index_headers_into` (`lazy.rs:155`), and `index_headers` (`lazy.rs:161`).

---

### 7. `src/cache.rs` (12 lines) & `src/media.rs` (18 lines) — Thin Re-Exports
- `src/cache.rs` re-exports `marbhttp_header_secure::cache::*` (canonical RFC 9111 cache engine lives in `marbhttp-header-secure/src/cache.rs`, `2,159` LOC; see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).
- `src/media.rs` re-exports `marbhttp_header_secure::media::*` (canonical RFC 9110 content negotiation & media types live in `marbhttp-header-secure/src/media.rs`, `2,194` LOC; see [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).

---

### Bloat, Redundancy & Hotspot Map
- **Modular SIMD architecture (`src/simd.rs` `490`L + 7 submodules in `src/simd/` = `8,304` LOC)**: Replaced the earlier `6,917`-line `simd.rs` monolith with clean per-ISA/domain submodules (`dispatch.rs`, `sse.rs`, `avx2.rs`, `avx512.rs`, `neon.rs`, `uri_range.rs`, `lazy_scan.rs`) while keeping all other modules `#[forbid(unsafe_code)]` and `InitBuf<'_, T>` isolated to `simd.rs`.
- **Span pipeline (`src/span.rs`, `2,594` lines)**: Second-largest module due to `define_msg_pipeline!` (`span.rs:2317`) expanding symmetric request/response normal/secure/resume/batch APIs and `diagnostic` (`span.rs:596`) scalar fallback.
- **Kani proofs (`src/kani_proofs.rs`, `946` lines)**: **34** bounded proofs (including 14 direct-unsafe proofs) compiled only under `#[cfg(kani)]` (zero release binary overhead).
- **Fuzz & tests**: `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs` (`1` target) and `tests/integration.rs` consolidating all `16` `tests/cases/*.rs` modules (including `simd_perf_parity_new.rs`) + `tests/common/{mod.rs, tiers.rs}`.
