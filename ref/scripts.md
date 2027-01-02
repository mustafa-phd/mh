# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational and line-cited reference for all **8** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh` at `origin/main` (`4a204342`, post-PR `#1113`), plus cross-references to `bench/verify/run_security_verify.sh` (`2,695` lines). Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory (10 Tracked Files)

```text
scripts/
├── _bench_gate_common.sh       (218 lines) # scripts/_bench_gate_common.sh:1-218  — Shared CLI, allowlist, httpbin workload & native RUSTFLAGS helpers
├── _compliance_common.sh       (527 lines) # scripts/_compliance_common.sh:1-527  — Shared POSIX-sh fast-linker, compliance, corpora, httpbin/go-httpbin, Kani, aarch64 & bloat helpers
├── miri_verify.sh              (483 lines) # scripts/miri_verify.sh:1-483         — Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh           (632 lines) # scripts/perf_stat_gate.sh:1-632      — Linux perf stat hardware PMU counter regression gate (+ e2e_bench & httpbin_mh)
├── pgo_bolt_gate.sh            (642 lines) # scripts/pgo_bolt_gate.sh:1-642       — Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate
├── run_no_std_tests.sh          (93 lines) # scripts/run_no_std_tests.sh:1-93     — Split no_std, no_std+alloc, isolated/pairwise codec/feature slices & no_std doctests
├── test_debug_fast.sh          (490 lines) # scripts/test_debug_fast.sh:1-490     — Non-contending debug build + LPT parallel tests + cached parallel doctests
└── verify_guardrails.sh      (2,245 lines) # scripts/verify_guardrails.sh:1-2245  — Static guardrails, formal audit, Kani, 5 standards docs + TECH_AND_STANDARDS.md, 35 corpora, aarch64 & --json

.githooks/
├── pre-commit                   (11 lines) # .githooks/pre-commit:1-11            — Standards check + verify_guardrails.sh --pre-commit --strict-provenance
└── pre-push                    (169 lines) # .githooks/pre-push:1-169             — Full local CI (metadata, tests, single-codec, tokio-async, bench clippy, conformance, httpbin, bloat, fuzz, doc, no_std, SIMD+override, aarch64, Miri, Kani, competitor rustfmt)
```

---

## Part 2: Scripts Reference (`scripts/`, Line-Cited)

### 1. `scripts/verify_guardrails.sh` (`scripts/verify_guardrails.sh:1-2245`)
Automated static guardrail, formal-verification, and machine-readable compliance JSON gate invoked by both `.githooks/pre-commit` (with `--pre-commit`) and `.githooks/pre-push`.

- **CLI, Fast Linker & Compliance JSON Infrastructure**:
  - `log_msg`, `usage`, `record_check`, `emit_compliance_report`, and `cleanup_and_report`: Emits schema v1 compliance JSON (`--json` / `--report-json <path>`) with `compliance_metadata` (`framework_versions` OWASP ASVS `5.0` / NIST SP 800-53 `Rev. 5` / NIST SSDF `SP 800-218 v1.1` / `iso_29119` + `check_totals`), truthful `compliance_summary` (only verified `pass` checks populate top-level arrays; skipped/failed checks go exclusively to `by_status.skipped` / `by_status.failed` with `control_status` precedence `failed > skipped > verified`), `tech_standards_symbols_verified`, and genuine OWASP ASVS 5.0 IDs.
  - Invokes `mh_enable_fast_linker` before running `--feature-matrix` / pre-commit cargo subcommands so `mold`/`lld` is auto-enabled whenever installed without clobbering user `RUSTFLAGS`.
- **Static & Formal Enforcement Phases**:
  1. **Forbidden attributes**: Scans all `300` workspace Rust files for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Inline `#[cfg(*test*)]`, panic-freedom & strict-provenance**: Scans all `112` library `src/` files for zero inline `#[cfg(*test*)]`, zero `.unwrap()` / `todo!(` / `unimplemented!(`, zero hot-path/unaudited `.expect(` / `panic!(` / `unreachable!(`, and `0` raw ptr-to-int casts (`STRICT_PROVENANCE=1` by default; `--strict-provenance-zero` rejects legacy sites too).
  3. **Formal proof-shortcut & hole sweep**: Scans all `118` verification files for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  4. **Staged Rattle crate wiring & AnTT contract syntax**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, and use valid AnTT contract operators.
  5. **Rust symbol-citation drift sweep**: Verifies all `4,940` `marbhttp-*/src/*.rs::Symbol` citations across `verification/` resolve against live Rust source.
  6. **Static Kani harness audit**: Audits all `142` Kani harnesses (`102` in `bench/src/kani_proofs.rs` + `40` in `marbhttp-header/src/kani_proofs.rs`) for zero `kani::assume(false)`, vacuous `kani::assert(true)`, or empty stubs.
  7. **5-Document standards & `TECH_AND_STANDARDS.md` guardrail**: Enforces all **5** required docs under `ref/standards/` (`664` path refs, `12` symbols, `106` test targets verified) AND `TECH_AND_STANDARDS.md` (`676` path refs, `129` Rust symbols verified, `0` lines `> 220` chars, unambiguous `**Used**` / `**Not Used**` table statuses, and live count parity for `18` Rattle crates, `3,020` specs, `2,842` kernels, `244/244` `rattle_differential`, `142` Kani harnesses, `12` libFuzzer targets / `132` seeds, `35` corpora, `go-httpbin` `**Used**`, and ARM SVE2 `**Used**`).
  8. **Official corpora synchronization**: Verifies 1:1 parity between `bench/verify/fetch_official_corpora.sh` (`34` pinned fetches, expanding `wpt-cookies-cors` into `wpt-cookies` + `wpt-cors`) and `bench/src/bin/rfc_conformance.rs::run_official_corpora` (**`35` official corpora synchronized**).
  9. **`aarch64` NEON `cfg` sweep**: Verifies `88` `aarch64` `cfg` blocks and `6` NEON functions across `marbhttp-header/src/`.
  10. **Per-domain Rattle coverage tracker & non-regression ratchets**: Measures `2,842` `#[total]` kernels / `2,186` slice+loop / `126,131` fn LOC across `7` domains, and enforces the honest `dedup_exec` ratchets (global `dedup_exec >= 61,000` [currently `65,456 / 121,251 = 53.98%`] and per-domain floor `>= 50.0%` across all 7 domains [currently `7/7 >= 53.1%`]).
- **Dynamic Formal, Differential & Cross-Arch Gates**:
  - **6a. Stage 1 AnTT**, **6b. Stage 2 Rattle Bazel**, **6c. Rattle differential parity (`244/244` tests, skipped with `--skip-rattle-diff`)**, **6d. Local Kani (hollow-run refusal)**, **6e. Offline self-tests (skipped with `--skip-offline-tests`)**, **6f. `aarch64` cross-compile & QEMU NEON test visibility (skipped with `--skip-aarch64`)**, **`--pre-commit`**, and **`--feature-matrix`**.

### 2. `scripts/_compliance_common.sh` (`scripts/_compliance_common.sh:1-527`)
Shared POSIX-`sh` helper library sourced by `.githooks/pre-commit`, `.githooks/pre-push`, `scripts/verify_guardrails.sh`, `scripts/run_no_std_tests.sh`, `scripts/test_debug_fast.sh`, and `bench/verify/run_security_verify.sh`:
- **Fast Linker & Workspace Package Matrices**:
  - `mh_enable_fast_linker`: Auto-enables `mold` or `lld` (`-C link-arg=-fuse-ld=...`) via `RUSTFLAGS` when available on Linux/x86-64 without overwriting existing caller flags or `-fuse-ld=` overrides.
  - Shared package/feature lists (`MH_H1_PKGS`, `MH_H23_PKGS`, `MH_ALL_LIB_PKGS`, `MH_BODY_CODEC_FEATURES`, `MH_HEADER_SECURE_ISOLATED_FEATURES`, `MH_HEADER_SECURE_PAIRWISE_FEATURES`, `MH_H3_SLICE_FEATURES`) ensuring `.githooks/pre-push`, `scripts/run_no_std_tests.sh`, `scripts/verify_guardrails.sh`, and `bench/verify/run_security_verify.sh` test the exact same `no_std`/feature matrices.
- **Lockfiles, Standards Docs & Corpora**:
  - `mh_check_lockfiles`: Locked `cargo metadata --locked --format-version 1` across root workspace, `fuzz/`, and `marbhttp-header/fuzz/`.
  - `mh_check_standards_docs`: Verifies all **5** required `ref/standards/*.md` files exist and are non-empty.
  - `mh_resolve_h2spec_bin`, `mh_has_h2spec`, `mh_resolve_cached_corpora_dir`: Probes `H2SPEC_BIN`/`H2SPEC_DIR`/`PATH` and `MH_CORPORA_DIR` / `$XDG_CACHE_HOME/mh_corpora` / `/tmp/mh_corpora`.
  - `mh_run_rfc_conformance`: Runs `rfc_conformance` with cached corpora (and `--strict` when `STRICT_CONFORMANCE=1` or `h2spec` is present).
- **`httpbin_mh` & `go-httpbin` Differential Parity + Code-Size Bloat Gate**:
  - `mh_run_httpbin_test_suite`, `mh_run_httpbin_judge_suite`, `mh_run_httpbin_python_and_judge_tests`, and `go-httpbin` side-by-side differential helper: Runs `bench/rattle-benchmark/test_httpbin.py` and differential `judge.py` against live `httpbin_mh` (and `go-httpbin` when built/configured).
  - `mh_run_httpbin_mh_tests` & `mh_run_bytesink_bloat_gate`: Runs `httpbin_mh_smoke` + `httpbin_mh_parity` + Python/judge parity, and `bench/verify/check_bytesink_bloat.sh`.
- **Formal Tooling & Cross-Arch Probes**:
  - `mh_resolve_antt_bin`, `mh_resolve_rattle_module_dir`, `mh_resolve_bazel_bin`, `mh_list_kani_packages`, `mh_kani_count_verified`, `mh_has_aarch64_target`, `mh_resolve_qemu_aarch64_bin`, `mh_has_aarch64_linker`.

### 3. `scripts/run_no_std_tests.sh` (`scripts/run_no_std_tests.sh:1-93`)
Dedicated split `no_std`, `no_std + alloc`, and isolated/pairwise feature-slice verification runner (replaces duplicated inline loops across `.githooks/pre-push` and manual local runs):
- `usage` (`scripts/run_no_std_tests.sh:13-34`): Supports `--check-only` (fast `cargo check` compile-only mode) and `--skip-doc`.
- Invokes `mh_enable_fast_linker` (`L58`) and defines `run_cargo` (`L60-66`).
- **4-Step Matrix (`L68-96`)**:
  1. Pure `--no-default-features` split between HTTP/1.x (`$MH_H1_PKGS`: `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`) and HTTP/2+3 (`$MH_H23_PKGS`: `marbhttp-h2`, `marbhttp-h3`) so `alloc` never unifies across workspace crates (`L68-72`).
  2. `--no-default-features --features alloc` across all 6 library crates (`$MH_ALL_LIB_PKGS`, `L74-76`).
  3. Isolated single-codec `no_std` builds/tests (`deflate`, `brotli`, `zstd`) for both `marbhttp-body` and `marbhttp-body-secure` (`L79-82`), isolated & pairwise `marbhttp-header-secure` feature checks (`proto-h2-h3`, `crypto`, `extensions`, `pool`, `L83-85`), and `marbhttp-h3` feature slices (`$MH_H3_SLICE_FEATURES`, `L86-88`).
  4. Parallel `--no-default-features` doctests via `bash scripts/test_debug_fast.sh --doc-only --no-default-features` (`L90-95`).

### 4. `scripts/test_debug_fast.sh` (`scripts/test_debug_fast.sh:1-490`)
Primary fast local debug test runner shared by `.githooks/pre-push`, `scripts/run_no_std_tests.sh`, and `bench/verify/run_security_verify.sh`:
- `usage` (`scripts/test_debug_fast.sh:14-34`), `set_feature_mode` (`scripts/test_debug_fast.sh:35-49`), `mh_enable_fast_linker` (`scripts/test_debug_fast.sh:82`).
- Single non-contending `cargo test --no-run --message-format=json` build, LPT-scheduled parallel test execution (`--test-threads=1`), and content-hashed parallel merged `rustdoc --test` across all 6 library crates.
- Preserves caller-supplied `RUSTDOCFLAGS` when appending rustdoc flags (`scripts/test_debug_fast.sh:161, 207`).
- Supports `--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`.

### 5. `scripts/miri_verify.sh` (`scripts/miri_verify.sh:1-483`)
Miri undefined-behavior and strict-provenance verification script:
- `usage` (`scripts/miri_verify.sh:10-40`), `run_miri` (`scripts/miri_verify.sh:93-170`): Enforces `-Zmiri-strict-provenance` by default (`STRICT_PROVENANCE=1`), fails non-zero if any invocation executes `0` tests, and supports `--quick`, `--full`, and `--check-targets` (validates every Miri target resolves via stable `cargo test --list`).

### 6. `scripts/_bench_gate_common.sh` (`scripts/_bench_gate_common.sh:1-218`)
Shared Bash helper sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`:
- `gate_require_val`, `gate_require_pos_int`, `gate_require_nonneg_float`, `gate_parse_bins` (validating `--bins` CSV against the supported hot-benchmark allowlist including `e2e_bench` and `httpbin_mh`), `gate_bench_feature_args`, `gate_run_httpbin_workload` (drives loopback `httpbin_mh` training/PMU traffic), and `gate_native_rustflags`.

### 7. `scripts/perf_stat_gate.sh` (`scripts/perf_stat_gate.sh:1-632`)
Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`):
- `log_msg`, `usage`, `analyze_perf_results`, `run_self_test`, `degrade_or_fail`.
- Supports `--bins <csv>` (including `e2e_bench` and `httpbin_mh` via `_bench_gate_common.sh`), `--iters <N>`, `--save-baseline` / `--compare-baseline`, `--strict`, `--check` / `--dry-run`, `--self-test` (exercised offline by `verify_guardrails.sh`), and `--json`.
- Gracefully degrades in virtualized containers where hardware PMU counters are unavailable unless `--strict` is passed.

### 8. `scripts/pgo_bolt_gate.sh` (`scripts/pgo_bolt_gate.sh:1-642`)
Multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` (`-reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`) regression gate:
- `log_msg`, `usage`, `compare_pgo_results`, `run_self_test`, `resolve_llvm_profdata`.
- Supports `--bins <csv>`, `--max-regression-pct <float>` (default `5.0%`), `--min-delta-ns <float>` (default `1.5 ns`), `--strict`, `--check` / `--dry-run`, `--self-test` (exercised offline by `verify_guardrails.sh`), and `--json`.

---

## Part 3: Versioned Git Hooks (`.githooks/`, Line-Cited)

### 1. `.githooks/pre-commit` (POSIX `sh`, `.githooks/pre-commit:1-11`)
- Sources `scripts/_compliance_common.sh` (`.githooks/pre-commit:7-8`), runs `mh_check_standards_docs pre-commit` (`.githooks/pre-commit:10`), and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` (`.githooks/pre-commit:11`), which runs static guardrails, locked metadata (workspace + both fuzz crates), `rustfmt`, and split `no_std` / `alloc` / workspace / fuzz Clippy (`-D warnings`).

### 2. `.githooks/pre-push` (POSIX `sh`, `.githooks/pre-push:1-169`)
Comprehensive local CI orchestrated via `run_step`:
- **Fast Linker & `RUSTDOCFLAGS` Preservation**: Calls `mh_enable_fast_linker` and constructs `DOC_FLAGS="${RUSTDOCFLAGS:+${RUSTDOCFLAGS} }-D warnings"` so caller-provided `RUSTDOCFLAGS` are preserved rather than overwritten.
- **Helper Functions**: `check_lockfile`, `check_standards_compliance` (running `verify_guardrails.sh --strict-provenance --skip-aarch64`), `check_rustfmt_fuzz`, `check_rustfmt_competitors` (standalone `rustfmt --config-path rustfmt.toml --edition 2024` diff check over `bench/competitors_ext/**/*.rs`), `check_build_fuzz`, `check_clippy_fuzz`.
- **Gate Sequence**:
  - `check_lockfile`, `check_standards_compliance`, `scripts/test_debug_fast.sh`, release `--workspace --lib --tests --bins`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`.
  - 5-matrix `env RUSTDOCFLAGS="$DOC_FLAGS" cargo doc` (workspace, H1 `no_std`, H2/H3 `no_std`, all-lib `alloc`, and `marbhttp-h3` Quinn features).
  - Split `no_std`, `alloc`, and isolated single-codec (`deflate`/`brotli`/`zstd`) tests for `marbhttp-body` and `marbhttp-body-secure`, `marbhttp-h2 --features tokio-async` Clippy + tests, `bench --all-features` Clippy, and unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests.
  - 5-tier x86-64 SIMD matrix + `simd-tier-override` tests and `aarch64` cross-check / QEMU NEON tests (strict when `STRICT_AARCH64=1`).
  - `miri_verify.sh --check-targets` (+ optional `--quick`), optional `verify_guardrails.sh --verify-kani`, optional `marbhttp-h3 --features tokio-quiche`, offline competitor tests (`bench/competitors_ext/test_*.sh` + `test_merge_report.py`), `check_rustfmt_competitors`, and locked fuzz fmt/check/Clippy across both `fuzz/` and `marbhttp-header/fuzz/`.

---

## Part 4: Cross-Reference — `bench/verify/run_security_verify.sh` (`bench/verify/run_security_verify.sh:1-2695`)

While tracked under `bench/verify/` (see `ref/bench.md`), `bench/verify/run_security_verify.sh` shares `scripts/_compliance_common.sh` (`mh_enable_fast_linker`) and mirrors/extends the script gates:
- **Self-Test Coverage**: Verifies `mh_enable_fast_linker` and `RUSTDOCFLAGS` preservation alongside compliance JSON schema truthfulness and oracle gating (`--self-test`).
- **H1 Wire-Conformance Oracle & `go-httpbin`**: Includes `run_h1_wire_conformance_oracle` and side-by-side `go-httpbin` differential parity checks against `httpbin_mh`.
- **Feature, Single-Codec & `simd-tier-override` Matrices**: Runs `simd-tier-override` and single-codec (`deflate`/`brotli`/`zstd`) checks in addition to full `no_std`/`alloc` and `tokio-async`/`quinn` matrices.
- **Native / Cross-Check / QEMU `aarch64` NEON Matrix**: Executes native `aarch64` NEON tests on ARM64 hosts, or cross-compiles and runs `marbhttp-header` NEON tests under `qemu-aarch64` on x86-64 hosts (recording truthful `pass`/`skip`/`fail` status in `--json` / `--report-json`).

---

## Part 5: Quick-Reference Invocation Matrix & Environment Variables

| Task / Gate | Command | Key Environment Controls |
|---|---|---|
| **Static Guardrails + Differential + Offline Self-Tests** | `bash scripts/verify_guardrails.sh --skip-formal --skip-aarch64` | `STRICT_PROVENANCE=1` (default), `--strict-provenance-zero`, `--json` / `--report-json <path>` |
| **Fast Static-Only Guardrails** | `bash scripts/verify_guardrails.sh --skip-formal --skip-aarch64 --skip-rattle-diff --skip-offline-tests` | Runs all 10 static Python/bash sweeps in ~20s |
| **Split `no_std` / `alloc` / Single-Codec Matrix** | `bash scripts/run_no_std_tests.sh [--check-only] [--skip-doc]` | Auto-enables `mold`/`lld` via `mh_enable_fast_linker` (unless `RUSTFLAGS` already sets `-fuse-ld=` or `linker=`) |
| **Fast Debug Tests + Cached Doctests** | `bash scripts/test_debug_fast.sh [--doc-only \| --no-default-features \| --alloc \| --all-features]` | Preserves caller `RUSTDOCFLAGS` when appending rustdoc options |
| **Miri Strict-Provenance Audit** | `bash scripts/miri_verify.sh --check-targets` (or `--quick` / `--full`) | `STRICT_PROVENANCE=1` (default; passes `-Zmiri-strict-provenance`) |
| **Full Local Pre-Push CI** | `sh .githooks/pre-push` | `STRICT_CONFORMANCE=1`, `STRICT_HTTPBIN_DIFF=0` (opt-out), `STRICT_AARCH64=1`, `STRICT_KANI=1`, `MH_CORPORA_DIR`, `H2SPEC_BIN` |
| **Hardware PMU & PGO/BOLT Gates** | `bash scripts/perf_stat_gate.sh --self-test && bash scripts/pgo_bolt_gate.sh --self-test` | `--bins <csv>`, `--save-baseline`, `--compare-baseline`, `--strict`, `--json` |

---

## Part 6: Maintenance & Shell-Safety Guardrails

1. **Automated Syntax Sweep (`scripts/verify_guardrails.sh:1861-1871`)**: Every run of `verify_guardrails.sh` (unless `--skip-offline-tests`) validates POSIX `sh -n` on `.githooks/pre-commit`, `.githooks/pre-push`, and `scripts/_compliance_common.sh`, plus `bash -n` on every `*.sh` script under `scripts/`, `bench/competitors_ext/`, `bench/verify/`, `bench/rattle-benchmark/tools/`, `verification/antt/`, and `verification/rattle/`.
2. **Non-Destructive Linker & Rustdoc Flag Propagation**:
   - `mh_enable_fast_linker` (`scripts/_compliance_common.sh:16-29`) is a no-op outside Linux or when `RUSTFLAGS` already specifies `-fuse-ld=` / `linker=`.
   - `.githooks/pre-push:16` and `scripts/test_debug_fast.sh:161, 207` append `-D warnings` to existing `RUSTDOCFLAGS` rather than overwriting caller-supplied flags (verified by `bench/verify/run_security_verify.sh:1665-1679`).
3. **Single Source of Truth for `no_std` Matrices**: All crate/feature lists (`MH_H1_PKGS`, `MH_H23_PKGS`, `MH_ALL_LIB_PKGS`, `MH_BODY_CODEC_FEATURES`, `MH_HEADER_SECURE_ISOLATED_FEATURES`, `MH_HEADER_SECURE_PAIRWISE_FEATURES`, `MH_H3_SLICE_FEATURES`) live in `scripts/_compliance_common.sh` so `.githooks/pre-push`, `scripts/run_no_std_tests.sh`, `scripts/verify_guardrails.sh`, and `bench/verify/run_security_verify.sh` stay in lockstep.


