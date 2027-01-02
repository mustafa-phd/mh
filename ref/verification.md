# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` at `origin/main` (`4a204342`, post-PR `#1113`) is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** across **123** tracked files in `verification/` (`118` scanned by `scripts/verify_guardrails.sh`, excluding `verification/rattle/README.md`, `antt_contracts_to_rust.py`, `live_diff_expanded.rs`, `verify_stage2.py`, and `verify_live_diff.py`):

- **Stage 1 — Standalone AnTT (`verification/antt/`, `23` files)**: `21` `.antt` modules (`5,723` LOC, `416` `pub` theorems/declarations) + `antt-project.json` (`4` L) + `setup_antt.sh` (`104` L).
- **Stage 2 — Cached Rattle Bazel Sidecar (`verification/rattle/`, `100` files)**: `18` executable `.rt` contract crates (`140,146` `.rt` LOC, **`3,020`** admitted specs / `3,271` `.rt` bindings, **`2,842`** kernels [`2,235` unique, `321` `&mut [u8]` slice-mutating kernels, `2,186` slice+loop kernels], `126,131 / 121,251` fn LOC = `104.02%`, `94,327 / 121,251` exec body = `77.79%`, **`65,456 / 121,251 = 53.98%`** honest `dedup_exec` across **7/7 domains `>= 53.1%`**, **`4,496`** live HEAD file/symbol/line citations verified by `verify_live_diff.py` & **`4,940`** Rust symbol citations verified by `verify_guardrails.sh`), `54` Stage 2 `.antt` spec/proof files (`30,745` LOC, `177` `pub` declarations -> **`593`** combined `pub` AnTT declarations across **`75`** `.antt` files / `36,468` LOC), `18` per-crate `BUILD.bazel` files (`6` L each), plus `10` root files (`BUILD.bazel` `40`L, `MODULE.bazel` `15`L, `README.md` `46`L, `antt_contracts_to_rust.py` `1,479`L, `live_diff_expanded.rs` `583`L, `proofs.sh` `46`L, `setup_rattle.sh` `131`L, `verify_live_diff.py` `2,371`L, `verify_stage2.py` `928`L, `verify_stage2.sh` `8`L).
- **Coupled Rust Differential & Kani Harnesses**: `bench/build.rs:1-1835`, `bench/tests/rattle_differential.rs:1-10811` (**`244/244`** `#[test]` suites covering all `18` crates against live `marbhttp-*`), `bench/src/kani_proofs.rs:1-3330` (**`102`** `kani_harness!` harnesses), and `marbhttp-header/src/kani_proofs.rs:1-1242` (**`40`** `#[kani::proof]` harnesses -> **`142`** total audited Kani harnesses).

---

## Part 1: Two-Stage Formal Architecture, Complete File Inventory (`123` Tracked Files — `0` Omitted)

```text
verification/                                            # 123 tracked files total (0 omitted)
├── antt/                                                # Stage 1: Standalone AnTT (23 files)
│   ├── antt-project.json                     (4 lines)  # verification/antt/antt-project.json:1-4 — {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                       (104 lines)  # verification/antt/setup_antt.sh:1-104 — Locates/builds standalone `antt` CLI
│   └── src/                                 (21 files)  # 21 .antt modules (5,723 LOC, 416 pub decls) — itemized in Part 2
└── rattle/                                              # Stage 2: Rattle Bazel sidecar (100 files)
    ├── MODULE.bazel                         (15 lines)  # verification/rattle/MODULE.bazel:1-15 — Bazel module manifest & local Rattle override
    ├── BUILD.bazel                          (40 lines)  # verification/rattle/BUILD.bazel:1-40 — `:all_contracts` wiring all 18 crates
    ├── README.md                            (46 lines)  # verification/rattle/README.md:1-46 — Bootstrap & Bazel usage guide
    ├── antt_contracts_to_rust.py         (1,479 lines)  # verification/rattle/antt_contracts_to_rust.py:1-1479 — Translates AnTT requires/ensures contracts to active Rust assertions
    ├── live_diff_expanded.rs               (583 lines)  # verification/rattle/live_diff_expanded.rs:1-583 — Expanded live differential contract assertion harness
    ├── proofs.sh                            (46 lines)  # verification/rattle/proofs.sh:1-46 — Strict fail-closed Stage 2 AnTT/Rattle entrypoint
    ├── setup_rattle.sh                     (131 lines)  # verification/rattle/setup_rattle.sh:1-131 — Imports pre-built x86-64 Rattle archive/checkout
    ├── verify_live_diff.py               (2,371 lines)  # verification/rattle/verify_live_diff.py:1-2371 — 9,344/9,344 active live diff contracts + 4,496 HEAD citation auditor
    ├── verify_stage2.py                    (928 lines)  # verification/rattle/verify_stage2.py:1-928 — Stage 2 specs/Invariants/Lib.antt + dedup_exec metrics auditor
    ├── verify_stage2.sh                      (8 lines)  # verification/rattle/verify_stage2.sh:1-8 — Runs verify_stage2.py + verify_live_diff.py
    └── <18 contract subpackages>/           (90 files)  # 18 x 5 = 90 files (BUILD.bazel, src/lib.rt, specs/Lib.antt, proofs/{Invariants,Lib}.antt) — itemized in Part 3
```

### Direct `.rt` -> Rust Differential Translation & Active Contract Checking
- **`bench/build.rs:1-1835`**: Directly translates every `verification/rattle/*/src/lib.rt` into callable Rust modules in `$OUT_DIR/rattle_models.rs` (stripping `#![targets(...)]`, `#[total]`, `ghost { ... }`, `requires`, and `ensures` blocks), eliminating hand-copied Rust mirrors.
- **`bench/tests/rattle_differential.rs:1-10811`**: Executes **`244/244`** `#[test]` differential suites verifying all **18** Rattle contract crates against live `marbhttp-*` Rust crates (invoked automatically by `scripts/verify_guardrails.sh`).
- **`verification/rattle/antt_contracts_to_rust.py:1-1479`** + **`verification/rattle/live_diff_expanded.rs:1-583`** + **`verification/rattle/verify_live_diff.py:1-2371`**: Translates Rattle/AnTT `requires` / `ensures` clauses into active Rust `assert!(...)` checks, executes **`9,344/9,344`** active live differential contracts across all 7 domains (`0` skipped), and audits all **`4,496`** live `marbhttp-*` file/symbol/line anchors at HEAD (`--citations-only`).
- **`bench/src/kani_proofs.rs:1-3330`**: Declares **`102`** `kani_harness!` bounded model-checking proofs (also replayed in standard Rust via `bench/src/bin/fuzz_all.rs` + `kani_proof_helpers_smoke_test`).
- **`marbhttp-header/src/kani_proofs.rs:1-1242`**: Declares **`40`** `#[kani::proof]` harnesses verifying SIMD/SWAR/NEON/AVX-512 header parsing bounds and `InitBuf` invariants directly inside `marbhttp-header` (`102 + 40 = 142` total audited Kani harnesses).

### Live 7-Domain Rattle Coverage Breakdown (`verify_stage2.py` & `scripts/verify_guardrails.sh`)

| # | Coverage Domain | Verified `.rt` Crates | Admitted Specs | Fn LOC / Rust LOC (%) | Honest `dedup_exec` (% Rust, floor `50.0%`) | Slice+Loop / `&mut [u8]` |
|---|---|---|---|---|---|---|
| 1 | `zstd_brotli_deflate` | `body_codecs_lz77_contracts`, `body_decompression_contracts` | `432` | `20,285 / 20,964` (`96.8%`) | `11,174` (`53.3%`) | `372` / `54` |
| 2 | `uri_range` | `uri_range_contracts` | `116` | `5,488 / 5,109` (`107.4%`) | `2,962` (`58.0%`) | `92` / `11` |
| 3 | `qpack_hpack_huffman` | `header_compression_contracts` | `287` | `9,184 / 8,061` (`113.9%`) | `4,515` (`56.0%`) | `194` / `17` |
| 4 | `quic_h3` | `h3_transport_quic_contracts`, `http3_quic_contracts` | `472` | `17,979 / 16,474` (`109.1%`) | `8,780` (`53.3%`) | `313` / `61` |
| 5 | `multipart` | `multipart_contracts` | `188` | `6,272 / 5,904` (`106.2%`) | `3,324` (`56.3%`) | `120` / `13` |
| 6 | `cookie_auth_http_sig` | `cookie_binary_http_arena_contracts`, `header_secure_auth_sig_contracts` | `295` | `12,913 / 12,044` (`107.2%`) | `6,699` (`55.6%`) | `204` / `36` |
| 7 | `chunked_http1_http2` | `anti_smuggling_contracts`, `chunked_body_contracts`, `digest_timeout_streaming_contracts`, `header_contracts`, `http1_framing_contracts`, `http2_contracts`, `http2_h3_wave92_contracts`, `simd_header_contracts`, `web_security_cache_contracts` | `1,230` | `54,010 / 52,695` (`102.5%`) | `28,002` (`53.1%`) | `891` / `129` |
| | **Total (7 Domains / 18 Crates)** | **All 18 Stage 2 crates (`2,842` kernels / `2,235` unique)** | **`3,020`** | **`126,131 / 121,251` (`104.02%`)** | **`65,456 / 121,251` (`53.98%`, 7/7 `>= 53.1%`)** | **`2,186` / `321`** |

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh` (`300` Rust files / `112` library `src/` files, `118` verification files, `18` Rattle crates, `2,842` kernels / `2,186` slice+loop / `126,131` fn LOC, `dedup_exec >= 61,000` global ratchet & `>= 50.0%` per-domain floor, `4,940` Rust symbol citations verified, `142` audited Kani harnesses, `5` standards docs + `TECH_AND_STANDARDS.md`, `35` synchronized official corpora, `88` aarch64 `cfg` blocks & `6` NEON fns, `0` raw ptr-to-int casts):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax & live Rust symbol citations**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses, and every `marbhttp-*/src/*.rs::Symbol` citation across `verification/` resolves against live HEAD (`4,940/4,940` in `verify_guardrails.sh`; `4,496/4,496` file/symbol/line anchors in `verify_live_diff.py`).
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs` (`244/244` tests).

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

All **18** crates (**`2,842`** verified kernels / **`2,235`** unique / **`321`** `&mut [u8]` / **`2,186`** slice+loop, `140,146` `.rt` LOC; each with `BUILD.bazel` (`6` L), `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt` — `54` Stage 2 `.antt` files totaling `30,745` LOC and `177` `pub` declarations) are wired in `verification/rattle/BUILD.bazel:1-40` (`:all_contracts`) and verified by `bench/tests/rattle_differential.rs:1-10811` (**`244/244`** tests):

| # | Rattle Crate (`verification/rattle/<crate>/`) | `src/lib.rt` Lines / Kernels | Explicit Package Files (`BUILD.bazel` / `specs/Lib.antt` / `proofs/Invariants.antt` / `proofs/Lib.antt`) |
|---|---|---|---|
| 1 | `anti_smuggling_contracts` | `verification/rattle/anti_smuggling_contracts/src/lib.rt:1-4720` (`86`k) | `verification/rattle/anti_smuggling_contracts/BUILD.bazel` (`6`L), `verification/rattle/anti_smuggling_contracts/specs/Lib.antt` (`369`L), `verification/rattle/anti_smuggling_contracts/proofs/Invariants.antt` (`644`L), `verification/rattle/anti_smuggling_contracts/proofs/Lib.antt` (`55`L) |
| 2 | `body_codecs_lz77_contracts` | `verification/rattle/body_codecs_lz77_contracts/src/lib.rt:1-14640` (`271`k) | `verification/rattle/body_codecs_lz77_contracts/BUILD.bazel` (`6`L), `verification/rattle/body_codecs_lz77_contracts/specs/Lib.antt` (`679`L), `verification/rattle/body_codecs_lz77_contracts/proofs/Invariants.antt` (`2,122`L), `verification/rattle/body_codecs_lz77_contracts/proofs/Lib.antt` (`56`L) |
| 3 | `body_decompression_contracts` | `verification/rattle/body_decompression_contracts/src/lib.rt:1-7849` (`138`k) | `verification/rattle/body_decompression_contracts/BUILD.bazel` (`6`L), `verification/rattle/body_decompression_contracts/specs/Lib.antt` (`653`L), `verification/rattle/body_decompression_contracts/proofs/Invariants.antt` (`1,134`L), `verification/rattle/body_decompression_contracts/proofs/Lib.antt` (`46`L) |
| 4 | `chunked_body_contracts` | `verification/rattle/chunked_body_contracts/src/lib.rt:1-7646` (`133`k) | `verification/rattle/chunked_body_contracts/BUILD.bazel` (`6`L), `verification/rattle/chunked_body_contracts/specs/Lib.antt` (`468`L), `verification/rattle/chunked_body_contracts/proofs/Invariants.antt` (`1,117`L), `verification/rattle/chunked_body_contracts/proofs/Lib.antt` (`48`L) |
| 5 | `cookie_binary_http_arena_contracts` | `verification/rattle/cookie_binary_http_arena_contracts/src/lib.rt:1-5248` (`101`k) | `verification/rattle/cookie_binary_http_arena_contracts/BUILD.bazel` (`6`L), `verification/rattle/cookie_binary_http_arena_contracts/specs/Lib.antt` (`368`L), `verification/rattle/cookie_binary_http_arena_contracts/proofs/Invariants.antt` (`697`L), `verification/rattle/cookie_binary_http_arena_contracts/proofs/Lib.antt` (`74`L) |
| 6 | `digest_timeout_streaming_contracts` | `verification/rattle/digest_timeout_streaming_contracts/src/lib.rt:1-4951` (`94`k) | `verification/rattle/digest_timeout_streaming_contracts/BUILD.bazel` (`6`L), `verification/rattle/digest_timeout_streaming_contracts/specs/Lib.antt` (`387`L), `verification/rattle/digest_timeout_streaming_contracts/proofs/Invariants.antt` (`699`L), `verification/rattle/digest_timeout_streaming_contracts/proofs/Lib.antt` (`76`L) |
| 7 | `h3_transport_quic_contracts` | `verification/rattle/h3_transport_quic_contracts/src/lib.rt:1-10365` (`228`k) | `verification/rattle/h3_transport_quic_contracts/BUILD.bazel` (`6`L), `verification/rattle/h3_transport_quic_contracts/specs/Lib.antt` (`713`L), `verification/rattle/h3_transport_quic_contracts/proofs/Invariants.antt` (`1,237`L), `verification/rattle/h3_transport_quic_contracts/proofs/Lib.antt` (`45`L) |
| 8 | `header_compression_contracts` | `verification/rattle/header_compression_contracts/src/lib.rt:1-10441` (`262`k) | `verification/rattle/header_compression_contracts/BUILD.bazel` (`6`L), `verification/rattle/header_compression_contracts/specs/Lib.antt` (`898`L), `verification/rattle/header_compression_contracts/proofs/Invariants.antt` (`1,638`L), `verification/rattle/header_compression_contracts/proofs/Lib.antt` (`175`L) |
| 9 | `header_contracts` | `verification/rattle/header_contracts/src/lib.rt:1-5291` (`100`k) | `verification/rattle/header_contracts/BUILD.bazel` (`6`L), `verification/rattle/header_contracts/specs/Lib.antt` (`389`L), `verification/rattle/header_contracts/proofs/Invariants.antt` (`676`L), `verification/rattle/header_contracts/proofs/Lib.antt` (`58`L) |
| 10 | `header_secure_auth_sig_contracts` | `verification/rattle/header_secure_auth_sig_contracts/src/lib.rt:1-9139` (`193`k) | `verification/rattle/header_secure_auth_sig_contracts/BUILD.bazel` (`6`L), `verification/rattle/header_secure_auth_sig_contracts/specs/Lib.antt` (`592`L), `verification/rattle/header_secure_auth_sig_contracts/proofs/Invariants.antt` (`1,460`L), `verification/rattle/header_secure_auth_sig_contracts/proofs/Lib.antt` (`418`L) |
| 11 | `http1_framing_contracts` | `verification/rattle/http1_framing_contracts/src/lib.rt:1-8730` (`146`k) | `verification/rattle/http1_framing_contracts/BUILD.bazel` (`6`L), `verification/rattle/http1_framing_contracts/specs/Lib.antt` (`488`L), `verification/rattle/http1_framing_contracts/proofs/Invariants.antt` (`1,214`L), `verification/rattle/http1_framing_contracts/proofs/Lib.antt` (`43`L) |
| 12 | `http2_contracts` | `verification/rattle/http2_contracts/src/lib.rt:1-11519` (`196`k) | `verification/rattle/http2_contracts/BUILD.bazel` (`6`L), `verification/rattle/http2_contracts/specs/Lib.antt` (`680`L), `verification/rattle/http2_contracts/proofs/Invariants.antt` (`1,285`L), `verification/rattle/http2_contracts/proofs/Lib.antt` (`47`L) |
| 13 | `http2_h3_wave92_contracts` | `verification/rattle/http2_h3_wave92_contracts/src/lib.rt:1-5491` (`100`k) | `verification/rattle/http2_h3_wave92_contracts/BUILD.bazel` (`6`L), `verification/rattle/http2_h3_wave92_contracts/specs/Lib.antt` (`401`L), `verification/rattle/http2_h3_wave92_contracts/proofs/Invariants.antt` (`592`L), `verification/rattle/http2_h3_wave92_contracts/proofs/Lib.antt` (`35`L) |
| 14 | `http3_quic_contracts` | `verification/rattle/http3_quic_contracts/src/lib.rt:1-9755` (`207`k) | `verification/rattle/http3_quic_contracts/BUILD.bazel` (`6`L), `verification/rattle/http3_quic_contracts/specs/Lib.antt` (`766`L), `verification/rattle/http3_quic_contracts/proofs/Invariants.antt` (`1,310`L), `verification/rattle/http3_quic_contracts/proofs/Lib.antt` (`58`L) |
| 15 | `multipart_contracts` | `verification/rattle/multipart_contracts/src/lib.rt:1-7024` (`155`k) | `verification/rattle/multipart_contracts/BUILD.bazel` (`6`L), `verification/rattle/multipart_contracts/specs/Lib.antt` (`614`L), `verification/rattle/multipart_contracts/proofs/Invariants.antt` (`1,136`L), `verification/rattle/multipart_contracts/proofs/Lib.antt` (`64`L) |
| 16 | `simd_header_contracts` | `verification/rattle/simd_header_contracts/src/lib.rt:1-5728` (`120`k) | `verification/rattle/simd_header_contracts/BUILD.bazel` (`6`L), `verification/rattle/simd_header_contracts/specs/Lib.antt` (`426`L), `verification/rattle/simd_header_contracts/proofs/Invariants.antt` (`746`L), `verification/rattle/simd_header_contracts/proofs/Lib.antt` (`58`L) |
| 17 | `uri_range_contracts` | `verification/rattle/uri_range_contracts/src/lib.rt:1-6058` (`107`k) | `verification/rattle/uri_range_contracts/BUILD.bazel` (`6`L), `verification/rattle/uri_range_contracts/specs/Lib.antt` (`374`L), `verification/rattle/uri_range_contracts/proofs/Invariants.antt` (`1,010`L), `verification/rattle/uri_range_contracts/proofs/Lib.antt` (`50`L) |
| 18 | `web_security_cache_contracts` | `verification/rattle/web_security_cache_contracts/src/lib.rt:1-5551` (`96`k) | `verification/rattle/web_security_cache_contracts/BUILD.bazel` (`6`L), `verification/rattle/web_security_cache_contracts/specs/Lib.antt` (`460`L), `verification/rattle/web_security_cache_contracts/proofs/Invariants.antt` (`821`L), `verification/rattle/web_security_cache_contracts/proofs/Lib.antt` (`76`L) |

---

## Part 4: Complementary Dynamic & Static Verification Gates (`HEAD` `4a204342`)

| Gate | Script / Command | Live Verified Scope (`4a204342`) |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--feature-matrix] [--require-formal] [--json \| --report-json <path>]` | Scans `300` Rust files (`112` library `src/`), `118` verification files (`18` Rattle crates, `2,842` kernels / `2,186` slice+loop / `126,131` fn LOC, `dedup_exec = 65,456 / 121,251 = 53.98%` across 7/7 domains `>= 53.1%`, `4,940` Rust symbol citations verified), `142` audited Kani harnesses (`102` `bench` + `40` `marbhttp-header`), `5` standards docs + `TECH_AND_STANDARDS.md`, `35` synchronized official corpora, `88` aarch64 `cfg` blocks & `6` NEON fns; enforces `0` raw ptr-to-int casts, `0` forbidden attributes, `0` inline `#[cfg(test)]`, panic-freedom, `0` proof shortcuts/holes |
| **Stage 2 AnTT & Active Contract Diff** | `bash verification/rattle/proofs.sh [--require-antt] [--skip-live-diff]` & `bash verification/rattle/verify_stage2.sh` | Runs `verify_stage2.py:1-928` (`18/18` crates clean, `3,020` specs, `2,842` kernels / `2,235` unique / `321` `&mut [u8]`) and `verify_live_diff.py:1-2371` (`4,496` live HEAD citations + `9,344/9,344` active `requires`/`ensures` Rust assertions via `antt_contracts_to_rust.py`) |
| **Miri Strict-Provenance UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR + AVX2 `unsafe` soundness in `marbhttp-header` with `-Zmiri-strict-provenance` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs:1-3330`, **`102`** harnesses) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs:1-1242`, **`40`** harnesses incl. NEON, AVX-512 & `InitBuf`) | **`142`** audited Kani harnesses over SIMD/SWAR/NEON/AVX-512 header bounds, untrusted-input parsers, anti-smuggling, H2/H3, MASQUE/WT, and codec invariants (`bench` harnesses also replayed via `bench --bin fuzz_all`) |
| **Unified Stateful Fuzzers** | `cargo run --release -p bench --bin fuzz_all -- --iters 500` & `fuzz/` (`11` targets) + `marbhttp-header/fuzz/` (`1` target = `12` libFuzzer targets total; see `ref/fuzz.md`) | Unified `bench/src/stateful_fuzz.rs:1-1895` + `fuzz/src/wire_stateful.rs:1-343` + `fuzz/src/mutators.rs:1-678` + `132` deterministic corpus seeds |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` `.rt` crates directly via `bench/build.rs:1-1835` and verifies **`244/244`** differential tests against live `marbhttp-*` Rust crates (`bench/tests/rattle_differential.rs:1-10811`) |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check, `simd-tier-override`) | Guarantees identical parse results across all SIMD/SWAR code paths |
