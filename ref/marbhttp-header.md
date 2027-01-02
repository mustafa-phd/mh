# `marbhttp-header` — Technical Reference

`marbhttp-header` is a `no_std`-capable, zero-copy, SIMD-accelerated HTTP/1.x head parser (`httparse`-compatible
+ offset-based `span` + on-demand `lazy` APIs), paired with SIMD-accelerated RFC 9110 `range` and RFC 3986 `uri`
fast paths plus thin re-exports of `marbhttp-header-secure`'s RFC 9111 `cache`, `media`, `cond`,
`content_disposition`, and typed security header suites (`15` source files, `10,907` total LOC / `9,665` non-Kani
LOC at `HEAD` `4a204342`, post-PR `#1113`).

- **Crate root**: `marbhttp-header/src/lib.rs`
- **Safety**: `#![cfg_attr(not(feature = "std"), no_std)]`, `#![deny(unsafe_op_in_unsafe_fn)]`,
  `#![deny(missing_docs)]` (the **only** workspace library crate containing `unsafe`, isolated exclusively to
  `src/simd.rs` + `src/simd/*.rs` via `InitBuf<'_, T>` and `#[forbid(unsafe_code)] mod safe_plan`, while all
  non-SIMD modules and safe `lib.rs` APIs enforce `#[forbid(unsafe_code)]`).
- **Dependencies**: `marbhttp-header-secure` (`default-features = false`) only. Zero external runtime crates.
- **Features**: `default = ["std"]`, `alloc` (enables `marbhttp-header-secure/alloc`), `std` (`alloc`, enables
  `marbhttp-header-secure/std`), `simd-tier-override` (enables `__set_simd_tier_cap` and
  `__test_parse_compat_in_place_{restore,unwind}` for runtime tier and unwind-guard testing).

---

## Part 1: Structure, Module Hierarchy & Cross-Crate Communication

### Directory & File Tree (`15` source files, `10,907` LOC / `9,665` non-Kani LOC at `HEAD` `4a204342` — `0` Omitted)

```text
marbhttp-header/
├── marbhttp-header/Cargo.toml                    # edition 2024, MSRV 1.89 (AVX-512 intrinsics stabilized in 1.89)
├── marbhttp-header/LICENSE-APACHE (201L) / marbhttp-header/LICENSE-MIT (21L)
├── marbhttp-header/README.md (435L) / marbhttp-header/SECURITY.md (506L) / marbhttp-header/VERIFICATION.md (154L)
├── marbhttp-header/docs/security-audit.md (347L)
├── marbhttp-header/examples/parse_request.rs (46L)
├── src/ (15 files, 10,907 total LOC / 9,665 non-Kani LOC at HEAD 4a204342)
│   ├── marbhttp-header/src/lib.rs            (874 lines) # Crate root, Request/Response compat API, ParserConfig, Method, StatusCode, Allow, parse_chunk_size*, range & uri
│   ├── marbhttp-header/src/span.rs         (2,026 lines) # Offset-based zero-copy parser, RequestN/ResponseN, ParseCursor, SpanConfig, fused secure, pipelined batch, diagnostic
│   ├── marbhttp-header/src/simd.rs           (923 lines) # Modular SIMD root: InitBuf<'_, T>, HeaderOut, parse_compat_in_place + RestoreGuard, SIMD_LUTS, safe_plan, 7 simd/* mods
│   ├── src/simd/                                         # 7 modular SIMD submodules (5,084 LOC combined; 6,007 LOC with simd.rs)
│   │   ├── marbhttp-header/src/simd/dispatch.rs (1,008L) # Runtime CPUID/AUXV cache (FEAT_SSE42/AVX2/AVX512/FEAT_SVE2, allow_sve2_fast), BatchSlots, compat/fused/resume dispatch
│   │   ├── marbhttp-header/src/simd/sse.rs        (260L) # x86/x86-64 SSE2 & SSE4.2 (16B pshufb LUT) header/value scanners & lazy batch
│   │   ├── marbhttp-header/src/simd/avx2.rs     (1,314L) # x86-64 AVX2 + BMI1/BMI2 & non-BMI AVX2 32B/64B native & fused secure CTL kernels
│   │   ├── marbhttp-header/src/simd/avx512.rs     (210L) # x86-64 AVX-512F/BW/VL 64B masked loads & CTL/lazy/batch kernels
│   │   ├── marbhttp-header/src/simd/neon.rs       (395L) # AArch64 NEON + SVE2 dispatch tier (`parse_request_sve2`, `88` aarch64 cfg blocks, `6` NEON fns)
│   │   ├── marbhttp-header/src/simd/uri_range.rs(1,052L) # SIMD RFC 9110 byte-range, path, reason, host, and RFC 3986 URI scanners (x86 + NEON)
│   │   └── marbhttp-header/src/simd/lazy_scan.rs  (845L) # Generic SimdBlock trait, blank-line search, folded-line, checked lookup & HeaderIndex
│   ├── marbhttp-header/src/scalar.rs         (541 lines) # Portable SWAR & scalar header/path/EOL/lookup/URI helpers, bit-packed result codecs
│   ├── marbhttp-header/src/lazy.rs           (187 lines) # On-demand LazyHead parser, parse_heads_batch*, get_header[_checked], HeaderIndex
│   ├── marbhttp-header/src/cache.rs           (12 lines) # Thin re-export of marbhttp_header_secure::cache::* (#![forbid(unsafe_code)])
│   ├── marbhttp-header/src/media.rs           (18 lines) # Thin re-export of marbhttp_header_secure::media::* (#![forbid(unsafe_code)])
│   └── marbhttp-header/src/kani_proofs.rs  (1,242 lines) # 40 #[cfg(kani)] bounded proofs (SIMD windows, direct-unsafe, batch uninit, unwind guard)
├── fuzz/
│   ├── marbhttp-header/fuzz/Cargo.toml (24L) / marbhttp-header/fuzz/Cargo.lock (457L)
│   └── marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs (25L) # Standalone libFuzzer target (root workspace hosts 11 additional targets in fuzz/)
└── tests/ (23 files — complete index)
    ├── marbhttp-header/tests/integration.rs (44L), marbhttp-header/tests/common/mod.rs (19L), marbhttp-header/tests/common/tiers.rs (377L)
    └── cases/ (20 test modules):
        marbhttp-header/tests/cases/api_and_perf.rs (1,475L), marbhttp-header/tests/cases/avx2_uri_range_security_parity.rs (719L),
        marbhttp-header/tests/cases/batch_and_simd_opt.rs (373L), marbhttp-header/tests/cases/builders.rs (241L),
        marbhttp-header/tests/cases/cache_policy.rs (621L), marbhttp-header/tests/cases/cache_policy_alloc.rs (121L),
        marbhttp-header/tests/cases/content_and_preconditions.rs, marbhttp-header/tests/cases/fused_secure_and_errors_parity.rs (602L),
        marbhttp-header/tests/cases/hot_path_opt_tests.rs (319L), marbhttp-header/tests/cases/parsers_uri_resume.rs (871L),
        marbhttp-header/tests/cases/perf_security_opt.rs (176L), marbhttp-header/tests/cases/safety_simd_perf_regression.rs (201L),
        marbhttp-header/tests/cases/simd_cliffs_regression.rs (539L), marbhttp-header/tests/cases/simd_parity.rs (1,265L),
        marbhttp-header/tests/cases/simd_perf_parity_new.rs (221L), marbhttp-header/tests/cases/simd_safety_and_perf_regressions.rs (633L),
        marbhttp-header/tests/cases/simd_tier_parity_and_bailout.rs (276L), marbhttp-header/tests/cases/single_pass_bailout.rs (98L),
        marbhttp-header/tests/cases/soundness_and_batch_uninit.rs (274L), marbhttp-header/tests/cases/suite.rs (2,347L)
```

### Module Hierarchy & Re-exports

```text
marbhttp_header
├── pub mod span         (span.rs)  ──► pub mod diagnostic        [#!forbid(unsafe_code)]
├── pub mod lazy         (lazy.rs)                                [#!forbid(unsafe_code)]
├── pub mod cache        (cache.rs -> marbhttp_header_secure::cache::*) [#!forbid(unsafe_code)]
├── pub mod media        (media.rs -> marbhttp_header_secure::media::*) [#!forbid(unsafe_code)]
├── mod simd             (simd.rs + 7 submodules in simd/)        [sole unsafe boundary; InitBuf<'_, T>]
│   ├── mod safe_plan    (inline in simd.rs:366-882)              [#[forbid(unsafe_code)]]
│   ├── mod dispatch     (simd/dispatch.rs)
│   ├── mod sse          (simd/sse.rs)
│   ├── mod uri_range    (simd/uri_range.rs)
│   ├── mod avx2         (simd/avx2.rs)
│   ├── mod avx512       (simd/avx512.rs)
│   ├── mod lazy_scan    (simd/lazy_scan.rs)
│   ├── mod neon         (simd/neon.rs)
│   └── #[cfg(kani)] mod kani_proofs (kani_proofs.rs; 40 #[kani::proof] harnesses)
├── mod scalar           (scalar.rs)                              [#![forbid(unsafe_code)]]
├── pub mod range        (inline in lib.rs:777-794; wraps marbhttp_header_secure::range + SIMD fast path)
├── pub mod uri          (inline in lib.rs:815-866; wraps marbhttp_header_secure::uri + SIMD fast paths)
└── Re-exports from marbhttp_header_secure (lib.rs:50-62):
    altsvc, auth, browser_sec, cdn_cache, cond, content_disposition, cookie, cors, csp, digest,
    forwarded, link, sfv, trace_context, websocket, ByteSink, SliceSink, SinkOverflow, HeaderIndex,
    KnownHeader, TypedHeader, CombinableTypedHeader, encode_http1_*, validate_* (via span),
    and (cfg(feature = "alloc")) HeaderMap, RequestHead, ResponseHead, Extensions, BoundedVecSink,
    sanitize_hop_by_hop
```

### Cross-Crate & Internal Dataflow

```text
raw &[u8] ──► lib.rs (Request/Response) ──► simd/dispatch.rs (dispatch_parse_compat / native AVX2/AVX-512)
          ──► span.rs (RequestN/ResponseN) ──► simd/dispatch.rs (dispatch_parse / dispatch_parse_fused)
                                           ──► marbhttp_header_secure::validate (FramingState, SecureConfig)
          ──► lazy.rs (LazyHead)           ──► simd/lazy_scan.rs (parse_lazy_head, get_header_fast, build_header_index_simd)
                                           ──► marbhttp_header_secure::HeaderIndex
          ──► lib.rs::{range, uri}         ──► simd/uri_range.rs (parse_byte_ranges_fast, scan_uri_pq_fast, scan_abs_http_uri_fast)
                                           ──► marbhttp_header_secure::{range, uri} (fallback & canonical codecs)
```

---

## Part 2: Module-by-Module Deep Reference

### 1. `src/lib.rs` (868 lines) — Compat API, Core Types & SIMD Submodule Wrappers

#### Top-Level Types & Functions
- **Re-exports** (`marbhttp-header/src/lib.rs:50-64`): Re-exports `marbhttp_header_secure` security/header modules
  (`altsvc`, `auth`, `browser_sec`, `cdn_cache`, `cond`, `content_disposition`, `cookie`, `cors`, `csp`, `digest`,
  `forwarded`, `link`, `sfv`, `trace_context`, `websocket`), core traits/sinks, `alloc` `HeaderMap`/`RequestHead`/
  `ResponseHead`/`Extensions`/`BoundedVecSink`, and `span::{is_connection_option, is_hop_by_hop_header,
  is_protected_forwarding_header}`.
- **Tier-override & unwind test hooks** (`#[cfg(feature = "simd-tier-override")]`):
  `__set_simd_tier_cap` (`marbhttp-header/src/lib.rs:69`),
  `__test_parse_compat_in_place_restore` (`marbhttp-header/src/lib.rs:74`), and
  `__test_parse_compat_in_place_unwind` (`marbhttp-header/src/lib.rs:85`) drive runtime SIMD tier parity and
  `RestoreGuard` unwind soundness tests.
- **`Error`** (`marbhttp-header/src/lib.rs:153-156`): Compatibility syntax error enum generated by `def_err_enum!`
  (`HeaderName`, `HeaderValue`, `NewLine`, `Status`, `Token`, `TooManyHeaders`, `Version`).
- **`Method`** (`marbhttp-header/src/lib.rs:157-206`): Standard RFC 9110/5789 enum (`Get`, `Head`, `Post`, `Put`,
  `Delete`, `Connect`, `Options`, `Trace`, `Patch`) with `from_bytes`, `as_str`, `as_bytes`, `is_safe`,
  `is_idempotent`, `FromStr`/`TryFrom`, and conversions to `RequestMethod` / `cors::CorsMethod`.
- **`Allow<'a>` & `AllowIter<'a>`** (`marbhttp-header/src/lib.rs:289-373`): Zero-copy `Allow` header token-list
  parser, iterator, `TypedHeader` impl, and `ByteSink` encoder (`parse_allow`, `encode_allow`,
  `format_allow_into`) delegating to `marbhttp_header_secure::_token_list`.
- **`StatusCode(u16)`** (`marbhttp-header/src/lib.rs:376-486`): Validated `100..=599` status code wrapper with
  category predicates, IANA constants, and `canonical_reason` delegation to `marbhttp_header_secure`.
- **`InvalidChunkSize`**, **`Result<T>`**, & **`Status<T>`** (`marbhttp-header/src/lib.rs:489-523`):
  `Complete(T) | Partial` result convention matching `httparse`.
- **`ParserConfig`** (`marbhttp-header/src/lib.rs:541-594`): Generated via `for_each_compat_leniency_flag!` with
  7 opt-in leniency flags and `parse_request*`/`parse_response*` methods (`#[forbid(unsafe_code)]`).
- **`Request<'headers, 'buf>` & `Response<'headers, 'buf>`** (`marbhttp-header/src/lib.rs:595-707`): Generated by
  `def_strict_msg!`. Try native SIMD fast path first (`try_parse_*_compat_native`), then
  `dispatch_parse_compat` / `dispatch_parse_response_compat`, falling back to cold `scalar_req_line` /
  `scalar_resp_line` + `scalar_headers` for lenient configs or inputs exceeding `simd::MAX_TOTAL` (`1 MiB`).
- **`Header<'a>` & `EMPTY_HEADER`** (`marbhttp-header/src/lib.rs:710-728`): `{ name: &'a str, value: &'a [u8] }`.
- **`parse_headers`** (`marbhttp-header/src/lib.rs:743`), **`parse_chunk_size`** (`marbhttp-header/src/lib.rs:758`),
  & **`parse_chunk_size_with_max_ext`** (`marbhttp-header/src/lib.rs:762`).

#### Inline SIMD Wrapper Submodules in `src/lib.rs` (`#[forbid(unsafe_code)]`)
- **`pub mod range`** (`marbhttp-header/src/lib.rs:777-794`): Re-exports RFC 9110 §14 codecs from
  `marbhttp_header_secure::range` and accelerates `parse_byte_ranges_into` (`input.len() >= 16` with `bytes=`
  prefix) via `simd::parse_byte_ranges_fast` (`x86_64`/`aarch64`), falling back to
  `marbhttp_header_secure::range::_parse_byte_ranges_slow`.
- **`pub mod uri`** (`marbhttp-header/src/lib.rs:815-866`): Re-exports RFC 3986 codecs from
  `marbhttp_header_secure::uri` and accelerates `parse_target`, `parse_target_with_browser`, and
  `parse_target_bytes`: `len < 16` uses `_parse_target_fast_direct`, `len >= 16` starting with `/` uses
  `simd::scan_uri_pq_fast`, and other targets use `simd::scan_abs_http_uri_fast` before falling back to
  `marbhttp_header_secure::uri::_parse_target_slow`.
- **Re-exported `cond` & `content_disposition`** (`marbhttp-header/src/lib.rs:51`): Canonical implementations live
  in `marbhttp-header-secure/src/{cond.rs, content_disposition.rs}` and are re-exported at the crate root.

---

### 2. `src/span.rs` (1,952 lines) — Zero-Copy Offset Parser & Secure Pipeline

- **Core types** (re-exported from `marbhttp-header-secure`): `Span { off: u32, len: u32 }`,
  `Header { name: Span, value: Span }`, `HeadMeta`, `SecureConfig`, `SecureError`, `SecureStatus`,
  `SecureOutcome`, `SecureResponseStatus`, `SecureResponseOutcome`.
- **Inline fixed-capacity containers** (`marbhttp-header/src/span.rs:42-185`): `InlineMsg` trait (`span.rs:43`)
  and `def_msg_types!` (`span.rs:61`) generate `RequestHead`, `ResponseHead`, `RequestN<const N: usize>`, and
  `ResponseN<const N: usize>` (default `MAX_HEADERS = 48`).
- **Iterators & helpers**: `is_connection_option` (`marbhttp-header/src/span.rs:220`), `HeadersIter`
  (`marbhttp-header/src/span.rs:235`), `HeaderValuesIter` (`marbhttp-header/src/span.rs:272`),
  `get_headers_in` (`marbhttp-header/src/span.rs:314`), `get_header_in` (`marbhttp-header/src/span.rs:368`).
- **`ParseCursor`** (`marbhttp-header/src/span.rs:326-365`): Incremental/resumable parsing state avoiding
  rescanning completed lines across fragmented socket reads (`CUR_NON_CRLF`, `CUR_US`, `CUR_KNOWN_METHOD`,
  `CUR_PATH_OK`, `CUR_LONG_NAME` at `span.rs:319-323`).
- **`SpanConfig`** (`marbhttp-header/src/span.rs:439-509`): Leniency configuration mirroring `ParserConfig` plus
  `allow_relaxed_header_values`.
- **`pub mod diagnostic`** (`marbhttp-header/src/span.rs:527-788`): `SyntaxDiagnostic`, `DiagOutcome`,
  `HeaderSink` trait, and scalar reference parsers (`scalar_req_line`, `scalar_resp_line` at `span.rs:671`,
  `scalar_headers` at `span.rs:741`). Used as the cold fallback when leniency flags are set or buffers exceed
  `MAX_TOTAL`.
- **Fast method & status recognition**:
  - `match_known_method_u64` (`marbhttp-header/src/span.rs:1071`) — single 8-byte little-endian load for O(1)
    method dispatch.
  - `parse_status_code_3` (`marbhttp-header/src/span.rs:1188`) — branchless 3-ASCII-digit validation.
- **Fused secure completion** (`marbhttp-header/src/span.rs:1300-1673`): `finish_secure_req_native_packed`
  (`span.rs:1592`), `finish_secure_resp_native_packed` (`span.rs:1622`), and `secure_complete_core`
  (`span.rs:1642`) bridge SIMD security bitmasks (`sec_mask`) into `marbhttp_header_secure::FramingState`.
- **Pipelined Batch APIs** (`marbhttp-header/src/span.rs:1684-1726`): `def_batch_fns!` generates
  `parse_requests_batch*`, `parse_responses_batch*`, `parse_requests_secure_batch*`, and
  `parse_responses_secure_batch*` with hoisted SIMD dispatch.
- **`define_msg_pipeline!`** (`marbhttp-header/src/span.rs:1742-1938`): Generates the symmetric request & response
  API families (unvalidated, uninit, resumable, config-lenient, and fused secure), followed by
  `verify_http1_request_head` (`marbhttp-header/src/span.rs:1939`).

---

### 3. `src/simd.rs` (940 lines) + `src/simd/*.rs` (7 submodules, 5,012 lines) — Modular Multi-Tier SIMD Backend

#### Modular Submodule Layout (`simd.rs` + `simd/*.rs` = `5,952` LOC)
| File | LOC | Primary Role |
|---|---:|---|
| `src/simd.rs` | 940 | Sole `unsafe` root, `InitBuf<'_, T>`, `RestoreGuard`, `SIMD_LUTS`, `#[forbid(unsafe_code)] mod safe_plan`, submodule glue |
| `src/simd/dispatch.rs` | 997 | Runtime CPUID cache (`AtomicU8`), `target_feature` routing, `BatchSlots` uninit batching, compat/fused/resume dispatch |
| `src/simd/sse.rs` | 260 | Baseline x86/x86-64 SSE2 & SSE4.2 16B `pshufb` LUT header/value scanners & lazy batch |
| `src/simd/avx2.rs` | 1,286 | Primary x86-64-v3 AVX2+BMI1/2 & non-BMI AVX2 32B/64B native & fused secure CTL kernels |
| `src/simd/avx512.rs` | 210 | 64B masked AVX-512F/BW/VL x86-64-v4 tier (reason for MSRV 1.89) |
| `src/simd/neon.rs` | 375 | AArch64 NEON/SVE2 16B `vqtbl1q_u8`/`vceqq_u8` CTL & lazy scanners (`87` `aarch64` `cfg` blocks, `6` NEON fns) |
| `src/simd/uri_range.rs` | 1,043 | Deduplicated SIMD RFC 9110 `Range`, path, reason, host, and RFC 3986 URI scanners (x86-64 & AArch64) |
| `src/simd/lazy_scan.rs` | 841 | Generic `SimdBlock` lazy head, blank-line search, folded-line, checked lookup & `HeaderIndex` builders |

Key verified symbol anchors across `simd.rs` and `simd/*.rs`:
- `src/simd.rs`: `SIMD_LUTS` (`simd.rs:35`), `InitBuf<'a, T>` (`simd.rs:93`), `HeaderOut` (`simd.rs:185`),
  `parse_compat_in_place` (`simd.rs:214`), `mod dispatch` (`simd.rs:284`), `#[forbid(unsafe_code)] mod safe_plan`
  (`simd.rs:366-882`), submodules (`simd.rs:900-909`), `mod kani_proofs` (`simd.rs:940`).
- `src/simd/dispatch.rs`: `FEAT_SSE42` (`dispatch.rs:277`), `feat_cache` (`dispatch.rs:338`), `BatchSlots`
  (`dispatch.rs:602`), `dispatch_parse` (`dispatch.rs:818`), `def_dispatch_compat!` (`dispatch.rs:834`),
  `dispatch_parse_response` (`dispatch.rs:874`), `dispatch_parse_fused` (`dispatch.rs:911`),
  `dispatch_parse_response_fused` (`dispatch.rs:915`), `dispatch_parse_headers_resume` (`dispatch.rs:978`).
- `src/simd/sse.rs`: `ValEol` (`sse.rs:21`), `check_val_eol` (`sse.rs:32`), `trim_ows_fast` (`sse.rs:70`),
  `sse42_parse_headers_into` (`sse.rs:92`), `parse_header_block_sse42` (`sse.rs:179`), `checked_lookup_sse42`
  (`sse.rs:212`), `parse_lazy_heads_batch_sse42` (`sse.rs:253`).
- `src/simd/avx2.rs`: `parse_http1_ver_crlf` (`avx2.rs:10`), `scan_path_stop_avx2` (`avx2.rs:25`), `x86_64_ctl`
  (`avx2.rs:493`), `finish_hdr_fast` (`avx2.rs:518`), `parse_headers_avx2_ctl_core` (`avx2.rs:553`), `avx2_only`
  (`avx2.rs:758`), `host_valid_simple_masks` (`avx2.rs:798`).
- `src/simd/avx512.rs`: `avx512_only` (`avx512.rs:7`), `parse_headers_avx512_ctl_core` (`avx512.rs:18`),
  `parse_request_native_avx512_mode` (`avx512.rs:106`), `parse_request_secure_native_avx512_mode`
  (`avx512.rs:125`), `parse_lazy_head_avx512_core` (`avx512.rs:157`), `define_tier_pair!` (`avx512.rs:195`).
- `src/simd/neon.rs`: `parse_request_line_neon` (`neon.rs:6`), `NeonHdrConsts` (`neon.rs:40`),
  `parse_headers_neon_ctl_core` (`neon.rs:109`), `neon_parse_headers_into` (`neon.rs:174`), `neon_nibble_mask`
  (`neon.rs:237`), `parse_lazy_head_neon_core` (`neon.rs:250`), `parse_headers_compat_native_neon` (`neon.rs:337`).
- `src/simd/uri_range.rs`: `parse_byte_ranges_fast` (`uri_range.rs:255`), `path_scan_inner` (`uri_range.rs:336`),
  `scan_reason_fast` (`uri_range.rs:427`), `host_valid_fast` (`uri_range.rs:598`), `scan_uri_pq_fast`
  (`uri_range.rs:745`), `classify_abs_short_host` (`uri_range.rs:849`), `scan_abs_http_uri_fast`
  (`uri_range.rs:1033`).
- `src/simd/lazy_scan.rs`: `checked_lookup` (`lazy_scan.rs:26`), `SimdBlock` (`lazy_scan.rs:39`),
  `blank_search_tier` (`lazy_scan.rs:104`), `get_header_tier` (`lazy_scan.rs:158`), `parse_lazy_head`
  (`lazy_scan.rs:398`), `build_header_index_simd` (`lazy_scan.rs:474`), `has_folded_line_simd`
  (`lazy_scan.rs:546`), `next_header_matches_batch` (`lazy_scan.rs:818`).

#### Tier Dispatch Hierarchy
Compile-time `target_feature` gates eliminate runtime branches when built with `-C target-cpu=native` (or
`x86-64-v2`/`x86-64-v3`), while default x86-64 builds cache CPUID in `CACHED_FEATURES: AtomicU8`
(`marbhttp-header/src/simd/dispatch.rs:338-360`):
1. **x86-64 AVX-512** (`avx512f` + `avx512bw` + `avx512vl` + `avx2` + `bmi1` + `bmi2`): 64-byte masked vector
   loads/compares (`simd/avx512.rs`).
2. **x86-64 / x86 AVX2 + BMI1 + BMI2** (and non-BMI AVX2): 32-byte (`__m256i`) and unrolled 64-byte native, fused
   secure, request-line, reason-phrase, lazy-head, range, and URI scanners (`simd/avx2.rs`, `simd/uri_range.rs`,
   `simd/lazy_scan.rs`).
3. **x86-64 / x86 SSE4.2 (implies SSSE3)** & **SSE2 baseline**: 16-byte `pshufb` LUT validation and baseline 16B
   loads (`simd/sse.rs`).
4. **AArch64 NEON / SVE2**: 16-byte `vqtbl1q_u8` / `vceqq_u8` CTL and lazy scanning (`simd/neon.rs`,
   `simd/uri_range.rs`, `simd/lazy_scan.rs`; `87` `aarch64` `cfg` blocks & `6` NEON fns audited by
   `verify_guardrails.sh`).
5. **Portable SWAR / scalar** (`src/scalar.rs`): 8-byte `u64` bit-hacks (`path_stop_mask`, `parse_headers_with`,
   `build_header_index_swar`, `parse_header_block_swar`).

#### `unsafe` Hardening, `InitBuf` Isolation & `RestoreGuard`
Every `unsafe` block is isolated strictly to `src/simd.rs` (outside `#[forbid(unsafe_code)] mod safe_plan`) and
`src/simd/*.rs`, guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, verified under Miri with
`-Zmiri-strict-provenance` (`0` raw ptr-to-int casts workspace-wide), and backed by **40** Kani proofs in
`src/kani_proofs.rs`:
1. **`InitBuf<'_, T>` unsafe isolation** (`marbhttp-header/src/simd.rs:93-158`): Encapsulates all `MaybeUninit`
   header-slice casting and initialization inside `simd` so `span.rs` and `lib.rs` remain `#[forbid(unsafe_code)]`.
2. **In-place `Header` expansion + `RestoreGuard`** (`marbhttp-header/src/simd.rs:214-256`): Expands `span::Header`
   (`16` bytes) into `crate::Header<'b>` (`32` bytes on 64-bit) **backwards** from `count - 1` down to `0`, with a
   `Drop`-based `RestoreGuard` that restores `EMPTY_HEADER` on error or panic unwind when `RESTORE_ON_ERR = true`.
3. **`BatchSlots` uninit batching** (`marbhttp-header/src/simd/dispatch.rs:602-668`): Safely commits per-slot
   `RequestHead`/`ResponseHead` headers and clears stale tails in pipelined batch calls.
4. **Range & URI SIMD parity** (`marbhttp-header/src/simd/uri_range.rs:255`, `745`, `1033`): Verified for identical
   accept/reject/offset verdicts across AVX-512, AVX2, non-BMI AVX2, SSE4.2, NEON, and SWAR in `tests/cases/`.

---

### 4. `src/scalar.rs` (541 lines) — Portable SWAR & Scalar Core
- **Bit-packed result codecs** (`marbhttp-header/src/scalar.rs:10-57`): `MAX_TOTAL` (`scalar.rs:10`),
  `get_le_u16/32/64` (`scalar.rs:25`), `FUSED_ERR_BIT` (`scalar.rs:27`), `FUSED_SEC_MASK_BIT` (`scalar.rs:28`),
  `FUSED_FALLBACK_ERR` (`scalar.rs:29`), `pack_fused` (`scalar.rs:35`), `pack_fused_err` (`scalar.rs:39`),
  `unpack_fused` (`scalar.rs:47`), and `unpack_parse_res*` (`scalar.rs:51-57`).
- **SWAR & scalar scanners** (`marbhttp-header/src/scalar.rs:60-485`): `path_stop_mask` (`scalar.rs:60`),
  `path_scan_swar_tail` (`scalar.rs:69`), `parse_headers_with` (`scalar.rs:175`), `swar_value_scan_inner`
  (`scalar.rs:281`), `swar_parse_headers_partial` (`scalar.rs:336`), `build_header_index_swar` (`scalar.rs:395`),
  `parse_header_block_swar` (`scalar.rs:410`), and scalar lookup helpers (`scalar.rs:425-485`).
- **Host, IPv6, port & URI grammar helpers** (`marbhttp-header/src/scalar.rs:489-541`): `port_valid_fast`,
  `host_valid_cold`, `is_ascii_hex_pair`, `make_uri_pq`, `parse_http_scheme_len`, `ipv6_struct_valid`,
  `parse_abs_port_after_host`, `build_abs_target`.
- **Rationale**: Keeps all portable `#![forbid(unsafe_code)]` SWAR/scalar logic cleanly separated from ISA
  intrinsics in `simd/` so Miri (`-Zmiri-strict-provenance`) and `no_std` scalar tiers exercise the exact same core.

---

### 5. `src/kani_proofs.rs` (1,241 lines, `#[cfg(kani)]`) — 40 Bounded SIMD & Direct-Unsafe Proofs
Included inside `simd.rs` (`marbhttp-header/src/simd.rs:940`) under `#[cfg(kani)]`, declaring **40**
`#[kani::proof]` harnesses (bringing total audited workspace Kani harnesses to **136** alongside **96** in
`bench/src/kani_proofs.rs`):
1. `kani_range_tail_shift_and_window_bounds` (`marbhttp-header/src/kani_proofs.rs:41`)
2. `kani_range_pair_shift_and_window_bounds` (`marbhttp-header/src/kani_proofs.rs:71`)
3. `kani_range_dec_shift_and_backward_read_bounds` (`marbhttp-header/src/kani_proofs.rs:105`)
4. `kani_range_ows_span_and_chunk_shifts_in_bounds` (`marbhttp-header/src/kani_proofs.rs:149`)
5. `kani_avx2_ctl_main_loop_pointer_bounds` (`marbhttp-header/src/kani_proofs.rs:179`)
6. `kani_avx2_ctl_tail_window_pointer_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:224`)
7. `kani_hdr_tail_window_pointer_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:255`)
8. `kani_hdr_tail_window_32_pointer_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:271`)
9. `kani_avx2_native_short_and_med_bounds` (`marbhttp-header/src/kani_proofs.rs:287`)
10. `kani_avx2_blank_search_align32_bounds` (`marbhttp-header/src/kani_proofs.rs:345`)
11. `kani_pack_secure_req_native_roundtrip` (`marbhttp-header/src/kani_proofs.rs:363`)
12. `kani_pack_secure_resp_native_roundtrip` (`marbhttp-header/src/kani_proofs.rs:393`)
13. `kani_range_single_avx2_shift_and_window_bounds` (`marbhttp-header/src/kani_proofs.rs:422`)
14. `kani_neon_range_classify_and_window_bounds` (`marbhttp-header/src/kani_proofs.rs:447`)
15. `kani_neon_header_index_window_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:488`)
16. `kani_neon_scan_abs_http_window_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:510`)
17. `kani_avx512_path_scan_and_nibble_lut_bounds` (`marbhttp-header/src/kani_proofs.rs:557`)
18. `kani_avx512_scan_uri_pq_window_and_pct_bounds` (`marbhttp-header/src/kani_proofs.rs:589`)
19. `kani_avx512_header_index_window_and_shift_bounds` (`marbhttp-header/src/kani_proofs.rs:614`)
20. `kani_avx2_aligned_buffer_cap_bounds` (`marbhttp-header/src/kani_proofs.rs:633`)
21. `kani_direct_finish_hdr_fast_bounds` (`marbhttp-header/src/kani_proofs.rs:662`)
22. `kani_direct_parse_http1_ver_crlf_bounds` (`marbhttp-header/src/kani_proofs.rs:699`)
23. `kani_direct_check_pct_mask_ptr_bounds` (`marbhttp-header/src/kani_proofs.rs:722`)
24. `kani_direct_finish_extract_value_mask_bounds` (`marbhttp-header/src/kani_proofs.rs:743`)
25. `kani_direct_classify_abs_short_host_bounds` (`marbhttp-header/src/kani_proofs.rs:763`)
26. `kani_direct_dec_range_u64_and_spec_bounds` (`marbhttp-header/src/kani_proofs.rs:787`)
27. `kani_direct_uninit_headers_from_raw_bounds` (`marbhttp-header/src/kani_proofs.rs:832`)
28. `kani_direct_parse_get_root_line_bounds` (`marbhttp-header/src/kani_proofs.rs:847`)
29. `kani_direct_parse_req_method_slow_bounds` (`marbhttp-header/src/kani_proofs.rs:861`)
30. `kani_direct_host_valid_simple_masks_bounds` (`marbhttp-header/src/kani_proofs.rs:873`)
31. `kani_direct_write_header_and_assume_init_bounds` (`marbhttp-header/src/kani_proofs.rs:894`)
32. `kani_direct_trim_ows_fast_bounds` (`marbhttp-header/src/kani_proofs.rs:938`)
33. `kani_direct_has_folded_line_bounds` (`marbhttp-header/src/kani_proofs.rs:952`)
34. `kani_direct_extract_value_span_bounds` (`marbhttp-header/src/kani_proofs.rs:974`)
35. `kani_avx512_ctl_main_end_masked_tail_bounds` (`marbhttp-header/src/kani_proofs.rs:989`)
36. `kani_blank_search_full_stride_bounds` (`marbhttp-header/src/kani_proofs.rs:1065`)
37. `kani_direct_simd_block_tiers_equivalence` (`marbhttp-header/src/kani_proofs.rs:1091`)
38. `kani_direct_host_valid_from_masks_bounds` (`marbhttp-header/src/kani_proofs.rs:1131`)
39. `kani_batch_slot_uninit_initializes_all_fields_and_tail` (`marbhttp-header/src/kani_proofs.rs:1151`)
40. `kani_parse_compat_in_place_unwind_guard_restores` (`marbhttp-header/src/kani_proofs.rs:1217`)

---

### 6. `src/lazy.rs` (187 lines) — On-Demand Lazy Head Parser

- **`LazyHead`** (`marbhttp-header/src/lazy.rs:18-29`):
  `{ method: Span, path: Span, version: u8, headers_start: u32, headers_end: u32 }`.
- **`parse_head`** (`marbhttp-header/src/lazy.rs:32`), **`parse_heads_batch`** (`marbhttp-header/src/lazy.rs:38`),
  & **`parse_heads_batch_with_offsets`** (`marbhttp-header/src/lazy.rs:44`): Parses only the request line and
  locates `\r\n\r\n` without eagerly parsing header lines.
- **On-demand lookup**:
  - `has_folded_line` (`marbhttp-header/src/lazy.rs:48`): Detects `obs-fold` via `simd::has_folded_line_simd`.
  - `get_header` (`marbhttp-header/src/lazy.rs:53`): Fast unvalidated ASCII case-insensitive scan.
  - `get_header_checked` (`marbhttp-header/src/lazy.rs:61`): Validates **every** header in the block via
    `simd::checked_lookup` before returning the match.
  - `LazyHeaderValuesIter` (`marbhttp-header/src/lazy.rs:72`) & `get_all` (`marbhttp-header/src/lazy.rs:123`):
    Batches up to 8 `Span`s per SIMD scan via `simd::next_header_matches_batch`.
- **O(1) `HeaderIndex` bridge**: `build_header_index` (`marbhttp-header/src/lazy.rs:131`), `index_headers_into`
  (`marbhttp-header/src/lazy.rs:144`), and `index_headers` (`marbhttp-header/src/lazy.rs:150`).

---

### 7. `src/cache.rs` (12 lines) & `src/media.rs` (18 lines) — Thin Re-Exports
- `src/cache.rs` (`marbhttp-header/src/cache.rs:1-12`) re-exports `marbhttp_header_secure::cache::*` (canonical
  RFC 9111 cache engine lives in `marbhttp-header-secure/src/cache.rs`, `1,583` LOC; see
  [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).
- `src/media.rs` (`marbhttp-header/src/media.rs:1-18`) re-exports `marbhttp_header_secure::media::*` (canonical
  RFC 9110 content negotiation & media types live in `marbhttp-header-secure/src/media.rs`, `1,887` LOC; see
  [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md)).

---

### Bloat, Redundancy & Consolidation Status (Post-PR `#1082`)
- **Deduplicated SIMD & `safe_plan` (`src/simd.rs` `940`L + 7 submodules = `5,952` LOC)**: Wave 124-C6 (`#1082`)
  reduced `marbhttp-header/src/` from `13,890` to `10,771` LOC (`9,530` non-Kani LOC) by unifying `SimdBlock` in
  `simd/lazy_scan.rs` (`841`L), deduplicating x86/NEON URI/Range scanners in `simd/uri_range.rs` (`1,043`L),
  trimming `simd/avx512.rs` (`210`L) and `simd/sse.rs` (`260`L), and isolating pure-safe planning logic in
  `#[forbid(unsafe_code)] mod safe_plan` (`simd.rs:366-882`).
- **Span & scalar consolidation (`src/span.rs` `1,952`L, `src/scalar.rs` `541`L)**: Consolidated via
  `InlineMsg`/`def_msg_types!` (`span.rs:43-185`), `def_batch_fns!` (`span.rs:1684`), and `define_msg_pipeline!`
  (`span.rs:1742`).
- **Kani proofs (`src/kani_proofs.rs`, `1,241`L)**: **40** bounded proofs compiled only under `#[cfg(kani)]`
  (zero release binary overhead).
- **Fuzz & tests**: `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs` (`1` target) and `tests/integration.rs`
  consolidating all **20** `tests/cases/*.rs` modules + `tests/common/{mod.rs, tiers.rs}` (`23` files total).
