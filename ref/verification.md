# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` at `origin/main` (`640119ef`) is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** across **121** tracked files in `verification/` (`118` scanned by `scripts/verify_guardrails.sh`, excluding `verification/rattle/README.md`, `verify_stage2.py`, and `verify_live_diff.py`):

- **Stage 1 — Standalone AnTT (`verification/antt/`, `23` files)**: `21` `.antt` modules (`5,723` LOC, `416` `pub` theorems/declarations) + `antt-project.json` (`4` L) + `setup_antt.sh` (`104` L).
- **Stage 2 — Cached Rattle Bazel Sidecar (`verification/rattle/`, `98` files)**: `18` executable `.rt` contract crates (`133,899` `.rt` LOC, **`2,867`** admitted specs / `3,118` `.rt` bindings, **`2,689`** kernels [`2,174` unique, `202` `&mut [u8]` slice-mutating kernels, `2,039` slice+loop kernels], `120,503 / 118,446` fn LOC = `101.74%`, `90,400 / 118,446` exec body = `76.32%`, **`61,783 / 118,446 = 52.16%`** honest `dedup_exec` across **7/7 domains `>= 51.1%`**, **`4,364`** live HEAD file/symbol/line citations verified by `verify_live_diff.py` & `4,758` Rust symbol citations verified by `verify_guardrails.sh`), `54` Stage 2 `.antt` spec/proof files (`29,606` LOC, `177` `pub` declarations -> **`593`** combined `pub` AnTT declarations across **`75`** `.antt` files / `35,329` LOC), `18` per-crate `BUILD.bazel` files (`6` L each), plus `8` root files (`BUILD.bazel` `40`L, `MODULE.bazel` `15`L, `README.md` `46`L, `proofs.sh` `46`L, `setup_rattle.sh` `131`L, `verify_live_diff.py` `2,477`L, `verify_stage2.py` `766`L, `verify_stage2.sh` `8`L).
- **Coupled Rust Differential & Kani Harnesses**: `bench/build.rs:1-1686`, `bench/tests/rattle_differential.rs:1-10286` (**`220/220`** `#[test]` suites covering all `18` crates against live `marbhttp-*`), `bench/src/kani_proofs.rs:1-3119` (**`96`** `kani_harness!` harnesses), and `marbhttp-header/src/kani_proofs.rs:1-1241` (**`40`** `#[kani::proof]` harnesses -> **`136`** total audited Kani harnesses).

---

## Part 1: Two-Stage Formal Architecture, Complete File Inventory (`121` Tracked Files — `0` Omitted)

```text
verification/                                            # 121 tracked files total (0 omitted)
├── antt/                                                # Stage 1: Standalone AnTT (23 files)
│   ├── antt-project.json                     (4 lines)  # verification/antt/antt-project.json:1-4 — {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                       (104 lines)  # verification/antt/setup_antt.sh:1-104 — Locates/builds standalone `antt` CLI
│   └── src/                                 (21 files)  # 21 .antt modules (5,723 LOC, 416 pub decls) — itemized in Part 2
└── rattle/                                              # Stage 2: Rattle Bazel sidecar (98 files)
    ├── MODULE.bazel                         (15 lines)  # verification/rattle/MODULE.bazel:1-15 — Bazel module manifest & local Rattle override
    ├── BUILD.bazel                          (40 lines)  # verification/rattle/BUILD.bazel:1-40 — `:all_contracts` wiring all 18 crates
    ├── README.md                            (46 lines)  # verification/rattle/README.md:1-46 — Bootstrap & Bazel usage guide
    ├── proofs.sh                            (46 lines)  # verification/rattle/proofs.sh:1-46 — Strict fail-closed Stage 2 AnTT/Rattle entrypoint
    ├── setup_rattle.sh                     (131 lines)  # verification/rattle/setup_rattle.sh:1-131 — Imports pre-built x86-64 Rattle archive/checkout
    ├── verify_live_diff.py               (2,477 lines)  # verification/rattle/verify_live_diff.py:1-2477 — Active requires/ensures Rust assert runner + 4,364 HEAD citation auditor
    ├── verify_stage2.py                    (766 lines)  # verification/rattle/verify_stage2.py:1-766 — Stage 2 specs/Invariants/Lib.antt + dedup_exec metrics auditor
    ├── verify_stage2.sh                      (8 lines)  # verification/rattle/verify_stage2.sh:1-8 — Runs verify_stage2.py + verify_live_diff.py
    └── <18 contract subpackages>/           (90 files)  # 18 x 5 = 90 files (BUILD.bazel, src/lib.rt, specs/Lib.antt, proofs/{Invariants,Lib}.antt) — itemized in Part 3
```

### Direct `.rt` -> Rust Differential Translation & Active Contract Checking
- **`bench/build.rs:1-1686`**: Directly translates every `verification/rattle/*/src/lib.rt` into callable Rust modules in `$OUT_DIR/rattle_models.rs` (stripping `#![targets(...)]`, `#[total]`, `ghost { ... }`, `requires`, and `ensures` blocks), eliminating hand-copied Rust mirrors.
- **`bench/tests/rattle_differential.rs:1-10286`**: Executes **`220/220`** `#[test]` differential suites verifying all **18** Rattle contract crates against live `marbhttp-*` Rust crates (invoked automatically by `scripts/verify_guardrails.sh`).
- **`verification/rattle/verify_live_diff.py:1-2477`**: Translates Rattle `requires` / `ensures` clauses into active Rust `assert!(...)` checks, executes 1:1 differential tests across all 7 domains, and audits all **`4,364`** live `marbhttp-*` file/symbol/line anchors at HEAD (`--citations-only`).
- **`bench/src/kani_proofs.rs:1-3119`**: Declares **`96`** `kani_harness!` bounded model-checking proofs (also replayed in standard Rust via `bench/src/bin/fuzz_all.rs` + `kani_proof_helpers_smoke_test`).
- **`marbhttp-header/src/kani_proofs.rs:1-1241`**: Declares **`40`** `#[kani::proof]` harnesses verifying SIMD/SWAR/NEON/AVX-512 header parsing bounds and `InitBuf` invariants directly inside `marbhttp-header` (`96 + 40 = 136` total audited Kani harnesses).

### Live 7-Domain Rattle Coverage Breakdown (`verify_stage2.py` & `scripts/verify_guardrails.sh:1557-1655`)

| # | Coverage Domain | Verified `.rt` Crates | Admitted Specs | Fn LOC / Rust LOC (%) | Honest `dedup_exec` (% Rust, floor `50.0%`) | Slice+Loop / `&mut [u8]` |
|---|---|---|---|---|---|---|
| 1 | `zstd_brotli_deflate` | `body_codecs_lz77_contracts`, `body_decompression_contracts` | `374` | `18,921 / 20,289` (`93.3%`) | `10,358` (`51.1%`) | `314` / `24` |
| 2 | `uri_range` | `uri_range_contracts` | `111` | `5,174 / 5,165` (`100.2%`) | `2,727` (`52.8%`) | `87` / `6` |
| 3 | `qpack_hpack_huffman` | `header_compression_contracts` | `280` | `8,837 / 8,047` (`109.8%`) | `4,273` (`53.1%`) | `187` / `10` |
| 4 | `quic_h3` | `h3_transport_quic_contracts`, `http3_quic_contracts` | `461` | `17,557 / 15,932` (`110.2%`) | `8,519` (`53.5%`) | `304` / `50` |
| 5 | `multipart` | `multipart_contracts` | `181` | `5,955 / 5,904` (`100.9%`) | `3,091` (`52.4%`) | `113` / `6` |
| 6 | `cookie_auth_http_sig` | `cookie_binary_http_arena_contracts`, `header_secure_auth_sig_contracts` | `285` | `12,402 / 12,011` (`103.3%`) | `6,368` (`53.0%`) | `194` / `26` |
| 7 | `chunked_http1_http2` | `anti_smuggling_contracts`, `chunked_body_contracts`, `digest_timeout_streaming_contracts`, `header_contracts`, `http1_framing_contracts`, `http2_contracts`, `http2_h3_wave92_contracts`, `simd_header_contracts`, `web_security_cache_contracts` | `1,175` | `51,657 / 51,098` (`101.1%`) | `26,447` (`51.8%`) | `840` / `80` |
| | **Total (7 Domains / 18 Crates)** | **All 18 Stage 2 crates (`2,689` kernels / `2,174` unique)** | **`2,867`** | **`120,503 / 118,446` (`101.74%`)** | **`61,783 / 118,446` (`52.16%`, 7/7 `>= 51.1%`)** | **`2,039` / `202`** |

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh` (`296` Rust files / `112` library `src/` files, `118` verification files, `18` Rattle crates, `2,689` kernels / `2,039` slice+loop / `120,503` fn LOC, `dedup_exec >= 61,000` global ratchet & `>= 50.0%` per-domain floor, `4,758` Rust symbol citations verified, `136` audited Kani harnesses, `5` standards docs, `27` synchronized official corpora, `80` aarch64 `cfg` blocks & `6` NEON fns, `0` raw ptr-to-int casts):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax & live Rust symbol citations**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses, and every `marbhttp-*/src/*.rs::Symbol` citation across `verification/` resolves against live HEAD (`4,758/4,758` in `verify_guardrails.sh`; `4,364/4,364` file/symbol/line anchors in `verify_live_diff.py`).
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs` (`220/220` tests).

---

## Part 2: Stage 1 — Standalone AnTT Proof Modules (`verification/antt/src/`, `21` Files)

Run via: `antt check --no-cache verification/antt/src` (project `mh_verify` in `verification/antt/antt-project.json:1-4`; `21` modules, `5,723` LOC, `416` `pub` theorems/declarations):

| # | Exact File & Line Range | `pub` Decls | Cited Rust Source Modules & Scope |
|---|---|---|---|
| 1 | `verification/antt/src/Lib.antt:1-24` | 20 | Root aggregator importing `Prelude` and all 19 domain proof modules |
| 2 | `verification/antt/src/Prelude.antt:1-83` | 8 | Shared deduplicated AnTT arithmetic, ordering, and boolean lemmas |
| 3 | `verification/antt/src/AntiSmuggling.antt:1-571` | 37 | `marbhttp-header-secure/src/{lib.rs, types.rs, validate.rs}` |
| 4 | `verification/antt/src/Http1Framing.antt:1-157` | 13 | `marbhttp-header-secure/src/{types.rs, validate.rs}` |
| 5 | `verification/antt/src/HeaderScalar.antt:1-179` | 17 | `marbhttp-header/src/{lib.rs, scalar.rs, span.rs, simd.rs}`, `marbhttp-header-secure/src/types.rs` |
| 6 | `verification/antt/src/HeaderSimd.antt:1-249` | 16 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 7 | `verification/antt/src/SimdHeaderBounds.antt:1-860` | 46 | `marbhttp-header/src/{simd.rs, span.rs}` (AVX-512, AVX2, SSE2, NEON, range & `InitBuf` SIMD bounds proofs) |
| 8 | `verification/antt/src/UriRangeParsers.antt:1-273` | 19 | `marbhttp-header-secure/src/{uri.rs, range.rs}`, `marbhttp-header/src/lib.rs` |
| 9 | `verification/antt/src/HeaderSecureAuthSig.antt:1-180` | 13 | `marbhttp-header-secure/src/{auth.rs, cookie.rs, forwarded.rs, http_sig.rs, sig_crypto.rs}` |
| 10 | `verification/antt/src/CookieBinaryHttpArena.antt:1-180` | 13 | `marbhttp-header-secure/src/{cookie.rs, binary_http.rs, arena.rs}` |
| 11 | `verification/antt/src/WebSecurityCache.antt:1-180` | 12 | `marbhttp-header-secure/src/{cors.rs, csp.rs, redirect.rs, cache.rs}` |
| 12 | `verification/antt/src/ChunkedBody.antt:1-505` | 27 | `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-header-secure/src/lib.rs` |
| 13 | `verification/antt/src/MultipartFraming.antt:1-277` | 17 | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| 14 | `verification/antt/src/BodyDecompression.antt:1-248` | 21 | `marbhttp-body/src/{codec.rs, io.rs, zstd.rs}`, `marbhttp-body-secure/src/lib.rs` |
| 15 | `verification/antt/src/BodyCodecsLz77.antt:1-179` | 13 | `marbhttp-body/src/{brotli.rs, codec.rs, multipart.rs, zstd.rs}` |
| 16 | `verification/antt/src/DigestTimeoutStreaming.antt:1-174` | 15 | `marbhttp-body-secure/src/{digest.rs, form.rs, sse.rs, timeout.rs}` |
| 17 | `verification/antt/src/HeaderCompression.antt:1-376` | 31 | `marbhttp-h2/src/hpack/table.rs`, `marbhttp-h3/src/qpack.rs`, `marbhttp-header-secure/src/{arena.rs, codec.rs}` |
| 18 | `verification/antt/src/Http2StateMachine.antt:1-344` | 29 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, h2c.rs, hpack/decode.rs}` |
| 19 | `verification/antt/src/Http3Quic.antt:1-264` | 20 | `marbhttp-h3/src/{conn.rs, conn_state.rs, masque.rs, quic.rs}` |
| 20 | `verification/antt/src/H3TransportQuic.antt:1-183` | 11 | `marbhttp-h3/src/{transport.rs, quic.rs, qpack.rs}`, `marbhttp-h2/src/hpack/table.rs` |
| 21 | `verification/antt/src/Http2H3Wave92StateMachines.antt:1-237` | 18 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, hpack/decode.rs}` + H3 state machines |

---

## Part 3: Stage 2 — Rattle Contract Crates (`verification/rattle/`, `18` Crates / `90` Package Files)

All **18** crates (**`2,689`** verified kernels / **`2,174`** unique / **`202`** `&mut [u8]` / **`2,039`** slice+loop, `133,899` `.rt` LOC; each with `BUILD.bazel` (`6` L), `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt` — `54` Stage 2 `.antt` files totaling `29,606` LOC and `177` `pub` declarations) are wired in `verification/rattle/BUILD.bazel:1-40` (`:all_contracts`) and verified by `bench/tests/rattle_differential.rs:1-10286` (**`220/220`** tests):

| # | Rattle Crate (`verification/rattle/<crate>/`) | `src/lib.rt` Lines / Kernels | `BUILD` / `specs/Lib` / `proofs/Invariants` / `proofs/Lib` Lines |
|---|---|---|---|
| 1 | `anti_smuggling_contracts` | `1-4559` / `84` | `6` / `353` / `603` / `55` |
| 2 | `body_codecs_lz77_contracts` | `1-14221` / `261` | `6` / `576` / `2,364` / `56` |
| 3 | `body_decompression_contracts` | `1-6739` / `130` | `6` / `581` / `938` / `46` |
| 4 | `chunked_body_contracts` | `1-7369` / `136` | `6` / `452` / `1,066` / `48` |
| 5 | `cookie_binary_http_arena_contracts` | `1-4938` / `96` | `6` / `352` / `650` / `74` |
| 6 | `digest_timeout_streaming_contracts` | `1-4696` / `97` | `6` / `371` / `650` / `76` |
| 7 | `h3_transport_quic_contracts` | `1-10099` / `222` | `6` / `694` / `1,205` / `45` |
| 8 | `header_compression_contracts` | `1-10060` / `255` | `6` / `876` / `1,577` / `175` |
| 9 | `header_contracts` | `1-5151` / `102` | `6` / `376` / `644` / `58` |
| 10 | `header_secure_auth_sig_contracts` | `1-8886` / `188` | `6` / `576` / `1,433` / `418` |
| 11 | `http1_framing_contracts` | `1-8202` / `145` | `6` / `457` / `1,124` / `43` |
| 12 | `http2_contracts` | `1-10891` / `195` | `6` / `640` / `1,214` / `47` |
| 13 | `http2_h3_wave92_contracts` | `1-5296` / `102` | `6` / `388` / `558` / `35` |
| 14 | `http3_quic_contracts` | `1-9541` / `202` | `6` / `750` / `1,276` / `58` |
| 15 | `multipart_contracts` | `1-6672` / `148` | `6` / `592` / `1,091` / `64` |
| 16 | `simd_header_contracts` | `1-5584` / `124` | `6` / `413` / `711` / `58` |
| 17 | `uri_range_contracts` | `1-5719` / `104` | `6` / `358` / `998` / `50` |
| 18 | `web_security_cache_contracts` | `1-5276` / `98` | `6` / `444` / `773` / `76` |

---

## Part 4: Complementary Dynamic & Static Verification Gates (`HEAD` `640119ef`)

| Gate | Script / Command | Live Verified Scope (`640119ef`) |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--feature-matrix] [--require-formal] [--json \| --report-json <path>]` | Scans `296` Rust files (`112` library `src/`), `118` verification files (`18` Rattle crates, `2,689` kernels / `2,039` slice+loop / `120,503` fn LOC, `dedup_exec = 61,783 / 118,446 = 52.16%` across 7/7 domains `>= 51.1%`, `4,758` Rust symbol citations verified), `136` audited Kani harnesses (`96` `bench` + `40` `marbhttp-header`), `5` standards docs, `27` synchronized official corpora, `80` aarch64 `cfg` blocks & `6` NEON fns; enforces `0` raw ptr-to-int casts, `0` forbidden attributes, `0` inline `#[cfg(test)]`, panic-freedom, `0` proof shortcuts/holes |
| **Stage 2 AnTT & Active Contract Diff** | `bash verification/rattle/proofs.sh [--require-antt] [--skip-live-diff]` & `bash verification/rattle/verify_stage2.sh` | Runs `verify_stage2.py:1-766` (`18/18` crates clean, `2,867` specs, `2,689` kernels / `2,174` unique / `202` `&mut [u8]`) and `verify_live_diff.py:1-2477` (`4,364` live HEAD citations + active `requires`/`ensures` Rust assertions) |
| **Miri Strict-Provenance UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR + AVX2 `unsafe` soundness in `marbhttp-header` with `-Zmiri-strict-provenance` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs:1-3119`, **`96`** harnesses) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs:1-1241`, **`40`** harnesses incl. NEON, AVX-512 & `InitBuf`) | **`136`** audited Kani harnesses over SIMD/SWAR/NEON/AVX-512 header bounds, untrusted-input parsers, anti-smuggling, H2/H3, MASQUE/WT, and codec invariants (`bench` harnesses also replayed via `bench --bin fuzz_all`) |
| **Unified Stateful Fuzzers** | `cargo run --release -p bench --bin fuzz_all -- --iters 500` & `fuzz/` (`9` targets) + `marbhttp-header/fuzz/` (`1` target = `10` libFuzzer targets total; see `ref/fuzz.md`) | Unified `bench/src/stateful_fuzz.rs:1-1895` driving `fuzz_all`, `fuzz_stateful_h2`, `fuzz_stateful_h3`, `fuzz_stateful_quic`, and `fuzz_stateful_wt` across both standalone fuzz crates |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` `.rt` crates directly via `bench/build.rs:1-1686` and verifies **`220/220`** differential tests against live `marbhttp-*` Rust crates (`bench/tests/rattle_differential.rs:1-10286`) |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check, `simd-tier-override`) | Guarantees identical parse results across all SIMD/SWAR code paths |
