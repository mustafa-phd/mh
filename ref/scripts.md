# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational and line-cited reference for all **8** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh` at `origin/main` (`640119ef`), plus cross-references to `bench/verify/run_security_verify.sh` (`2,512` lines). Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory (10 Tracked Files)

```text
scripts/
├── _bench_gate_common.sh       (209 lines) # scripts/_bench_gate_common.sh:1-209  — Shared CLI, allowlist, httpbin workload & native RUSTFLAGS helpers
├── _compliance_common.sh       (451 lines) # scripts/_compliance_common.sh:1-451  — Shared POSIX-sh fast-linker, compliance, corpora, httpbin, Kani, aarch64 & bloat helpers
├── miri_verify.sh              (483 lines) # scripts/miri_verify.sh:1-483         — Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh           (632 lines) # scripts/perf_stat_gate.sh:1-632      — Linux perf stat hardware PMU counter regression gate (+ e2e_bench & httpbin_mh)
├── pgo_bolt_gate.sh            (618 lines) # scripts/pgo_bolt_gate.sh:1-618       — Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate
├── run_no_std_tests.sh          (97 lines) # scripts/run_no_std_tests.sh:1-97     — Split no_std, no_std+alloc, isolated/pairwise codec/feature slices & no_std doctests
├── test_debug_fast.sh          (490 lines) # scripts/test_debug_fast.sh:1-490     — Non-contending debug build + LPT parallel tests + cached parallel doctests
└── verify_guardrails.sh      (2,039 lines) # scripts/verify_guardrails.sh:1-2039  — Static guardrails, formal audit, Kani, 5 standards docs, 27 corpora, aarch64 & --json

.githooks/
├── pre-commit                   (11 lines) # .githooks/pre-commit:1-11            — Standards check + verify_guardrails.sh --pre-commit --strict-provenance
└── pre-push                    (196 lines) # .githooks/pre-push:1-196             — Full local CI (metadata, tests, single-codec, tokio-async, bench clippy, conformance, httpbin, bloat, fuzz, doc, no_std, SIMD+override, aarch64, Miri, Kani, competitor rustfmt)
```

---

## Part 2: Scripts Reference (`scripts/`, Line-Cited)

### 1. `scripts/verify_guardrails.sh` (`scripts/verify_guardrails.sh:1-2039`)
Automated static guardrail, formal-verification, and machine-readable compliance JSON gate invoked by both `.githooks/pre-commit` (with `--pre-commit`) and `.githooks/pre-push`.

- **CLI, Fast Linker & Compliance JSON Infrastructure**:
  - `log_msg` (`scripts/verify_guardrails.sh:25-31`), `usage` (`scripts/verify_guardrails.sh:33-112`), `record_check` (`scripts/verify_guardrails.sh:226-243`).
  - `emit_compliance_report` (`scripts/verify_guardrails.sh:244-462`) & `cleanup_and_report` (`scripts/verify_guardrails.sh:463-470`): Emits schema v1 compliance JSON (`--json` / `--report-json <path>`) with `compliance_metadata` (`framework_versions` OWASP ASVS `5.0` / NIST SP 800-53 `Rev. 5` / NIST SSDF `SP 800-218 v1.1` / `iso_29119` + `check_totals`), truthful `compliance_summary` (only verified `pass` checks populate top-level arrays; skipped/failed checks go exclusively to `by_status.skipped` / `by_status.failed` with `control_status` precedence `failed > skipped > verified`), and genuine OWASP ASVS 5.0 IDs.
  - Invokes `mh_enable_fast_linker` (`scripts/verify_guardrails.sh:2001`) before running `--feature-matrix` / pre-commit cargo subcommands so `mold`/`lld` is auto-enabled whenever installed without clobbering user `RUSTFLAGS`.
- **Static & Formal Enforcement Phases (`scripts/verify_guardrails.sh:668-1712`)**:
  1. **Forbidden attributes (`scripts/verify_guardrails.sh:668-680`)**: Scans all `296` workspace Rust files for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Inline `#[cfg(*test*)]`, panic-freedom & strict-provenance (`scripts/verify_guardrails.sh:681-760`)**: Scans all `112` library `src/` files for zero inline `#[cfg(*test*)]`, zero `.unwrap()` / `todo!(` / `unimplemented!(`, zero hot-path/unaudited `.expect(` / `panic!(` / `unreachable!(`, and `0` raw ptr-to-int casts (`STRICT_PROVENANCE=1` by default; `--strict-provenance-zero` rejects legacy sites too).
  3. **Formal proof-shortcut & hole sweep (`scripts/verify_guardrails.sh:761-807`)**: Scans all `118` verification files for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  4. **Staged Rattle crate wiring & AnTT contract syntax (`scripts/verify_guardrails.sh:808-845`)**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, and use valid AnTT contract operators.
  5. **Rust symbol-citation drift sweep (`scripts/verify_guardrails.sh:846-958`)**: Verifies all `4,758` `marbhttp-*/src/*.rs::Symbol` citations across `verification/` resolve against live Rust source.
  6. **Static Kani harness audit (`scripts/verify_guardrails.sh:959-1019`)**: Audits all `136` Kani harnesses (`96` in `bench/src/kani_proofs.rs` + `40` in `marbhttp-header/src/kani_proofs.rs`) for zero `kani::assume(false)`, vacuous `kani::assert(true)`, or empty stubs.
  7. **5-Document standards guardrail (`scripts/verify_guardrails.sh:1020-1141`)**: Enforces all **5** required docs under `ref/standards/` (`README.md`, `certifications-and-security.md`, `compliance-traceability.md`, `perf-and-simd-tech.md`, `test-suites-and-corpora.md`) exist and are non-empty, and verifies every backticked file/brace/symbol ref and cited `cargo test -p <crate> --test <target>` target resolves on disk.
  8. **Official corpora synchronization (`scripts/verify_guardrails.sh:1142-1176`)**: Verifies 1:1 parity between `bench/verify/fetch_official_corpora.sh` (`26` pinned fetches, expanding `wpt-cookies-cors` into `wpt-cookies` + `wpt-cors`) and `bench/src/bin/rfc_conformance.rs::run_official_corpora` (**`27` official corpora synchronized**).
  9. **`aarch64` NEON `cfg` sweep (`scripts/verify_guardrails.sh:1177-1234`)**: Verifies `80` `aarch64` `cfg` blocks and `6` NEON functions across `marbhttp-header/src/`.
  10. **Per-domain Rattle coverage tracker & non-regression ratchets (`scripts/verify_guardrails.sh:1235-1712`)**: Measures `2,689` `#[total]` kernels / `2,039` slice+loop / `120,503` fn LOC across `7` domains, and enforces the honest `dedup_exec` ratchets (`scripts/verify_guardrails.sh:1611-1635`: global `dedup_exec >= 61,000` [currently `61,783 / 118,446 = 52.16%`] and per-domain floor `>= 50.0%` across all 7 domains [currently `7/7 >= 51.1%`]).
- **Dynamic Formal, Differential & Cross-Arch Gates (`scripts/verify_guardrails.sh:1713-2039`)**:
  - `resolve_antt_bin` (`L1713-1716`), `resolve_rattle_module_dir` (`L1717-1720`), `run_cmd_logged` (`L1721-1728`).
  - **6a. Stage 1 AnTT (`L1729-1753`)**, **6b. Stage 2 Rattle Bazel (`L1754-1784`)**, **6c. Rattle differential parity (`L1785-1801`, `220/220` tests, skipped with `--skip-rattle-diff`)**, **6d. Local Kani (`L1802-1830`, hollow-run refusal)**, **6e. Offline self-tests (`L1831-1897`, skipped with `--skip-offline-tests`)**, **6f. `aarch64` cross-compile & QEMU NEON test visibility (`L1898-1964`, skipped with `--skip-aarch64`)**, **`--pre-commit` (`L1965-1999`)**, and **`--feature-matrix` (`L2000-2039`)**.

### 2. `scripts/_compliance_common.sh` (`scripts/_compliance_common.sh:1-451`)
Shared POSIX-`sh` helper library sourced by `.githooks/pre-commit`, `.githooks/pre-push`, `scripts/verify_guardrails.sh`, `scripts/run_no_std_tests.sh`, `scripts/test_debug_fast.sh`, and `bench/verify/run_security_verify.sh`:
- **Fast Linker & Workspace Package Matrices**:
  - `mh_enable_fast_linker` (`scripts/_compliance_common.sh:16-29`): Auto-enables `mold` or `lld` (`-C link-arg=-fuse-ld=...`) via `RUSTFLAGS` when available on Linux/x86-64 without overwriting existing caller flags or `-fuse-ld=` overrides.
  - Shared package/feature lists (`MH_H1_PKGS`, `MH_H23_PKGS`, `MH_ALL_LIB_PKGS`, `MH_BODY_CODEC_FEATURES`, `MH_HEADER_SECURE_ISOLATED_FEATURES`, `MH_HEADER_SECURE_PAIRWISE_FEATURES`, `MH_H3_SLICE_FEATURES`) ensuring `.githooks/pre-push`, `scripts/run_no_std_tests.sh`, `scripts/verify_guardrails.sh`, and `bench/verify/run_security_verify.sh` test the exact same `no_std`/feature matrices.
- **Lockfiles, Standards Docs & Corpora**:
  - `mh_check_lockfiles` (`L30-42`): Locked `cargo metadata --locked --format-version 1` across root workspace, `fuzz/`, and `marbhttp-header/fuzz/`.
  - `mh_check_standards_docs` (`L43-58`): Verifies all **5** required `ref/standards/*.md` files exist and are non-empty.
  - `mh_resolve_h2spec_bin` (`L59-74`), `mh_has_h2spec` (`L75-78`), `mh_resolve_cached_corpora_dir` (`L79-107`): Probes `H2SPEC_BIN`/`H2SPEC_DIR`/`PATH` and `MH_CORPORA_DIR` / `$XDG_CACHE_HOME/mh_corpora` / `/tmp/mh_corpora`.
  - `mh_run_rfc_conformance` (`L108-137`): Runs `rfc_conformance` with cached corpora (and `--strict` when `STRICT_CONFORMANCE=1` or `h2spec` is present).
- **`httpbin_mh` Differential Parity & Code-Size Bloat Gate**:
  - `mh_run_httpbin_test_suite` (`L138-178`), `mh_run_httpbin_judge_suite` (`L179-263`), `mh_run_httpbin_python_and_judge_tests` (`L264-350`): Runs `bench/rattle-benchmark/test_httpbin.py` and differential `judge.py` against live `httpbin_mh` (strict non-skip by default when `python3` is available; `STRICT_HTTPBIN_DIFF=0` opts out explicitly).
  - `mh_run_httpbin_mh_tests` (`L351-357`) & `mh_run_bytesink_bloat_gate` (`L358-363`): Runs `httpbin_mh_smoke` + `httpbin_mh_parity` + Python/judge parity, and `bench/verify/check_bytesink_bloat.sh`.
- **Formal Tooling & Cross-Arch Probes**:
  - `mh_resolve_antt_bin` (`L364-385`), `mh_resolve_rattle_module_dir` (`L386-398`), `mh_resolve_bazel_bin` (`L399-410`), `mh_list_kani_packages` (`L411-423`), `mh_kani_count_verified` (`L424-432`), `mh_has_aarch64_target` (`L433-436`), `mh_resolve_qemu_aarch64_bin` (`L437-448`), `mh_has_aarch64_linker` (`L449-451`).

### 3. `scripts/run_no_std_tests.sh` (`scripts/run_no_std_tests.sh:1-97`)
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

### 6. `scripts/_bench_gate_common.sh` (`scripts/_bench_gate_common.sh:1-209`)
Shared Bash helper sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`:
- `gate_require_val` (`L8-17`), `gate_require_pos_int` (`L18-27`), `gate_require_nonneg_float` (`L28-39`), `gate_parse_bins` (`L40-62`, validating `--bins` CSV against the supported hot-benchmark allowlist including `e2e_bench` and `httpbin_mh`), `gate_bench_feature_args` (`L63-78`), `gate_run_httpbin_workload` (`L79-194`, drives loopback `httpbin_mh` training/PMU traffic), and `gate_native_rustflags` (`L195-209`).

### 7. `scripts/perf_stat_gate.sh` (`scripts/perf_stat_gate.sh:1-632`)
Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`):
- `log_msg` (`scripts/perf_stat_gate.sh:25-31`), `usage` (`scripts/perf_stat_gate.sh:33-92`), `analyze_perf_results` (`scripts/perf_stat_gate.sh:194-395`), `run_self_test` (`scripts/perf_stat_gate.sh:397-524`), `degrade_or_fail` (`scripts/perf_stat_gate.sh:526-540`).
- Supports `--bins <csv>` (including `e2e_bench` and `httpbin_mh` via `_bench_gate_common.sh`), `--iters <N>`, `--save-baseline` / `--compare-baseline`, `--strict`, `--check` / `--dry-run`, `--self-test` (exercised offline by `verify_guardrails.sh`), and `--json`.
- Gracefully degrades in virtualized containers where hardware PMU counters are unavailable unless `--strict` is passed.

### 8. `scripts/pgo_bolt_gate.sh` (`scripts/pgo_bolt_gate.sh:1-618`)
Multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` (`-reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`) regression gate:
- `log_msg` (`scripts/pgo_bolt_gate.sh:22-28`), `usage` (`scripts/pgo_bolt_gate.sh:30-94`), `compare_pgo_results` (`scripts/pgo_bolt_gate.sh:161-275`), `run_self_test` (`scripts/pgo_bolt_gate.sh:277-387`), `resolve_llvm_profdata` (`scripts/pgo_bolt_gate.sh:389-410`).
- Supports `--bins <csv>`, `--max-regression-pct <float>` (default `5.0%`), `--min-delta-ns <float>` (default `1.5 ns`), `--strict`, `--check` / `--dry-run`, `--self-test` (exercised offline by `verify_guardrails.sh`), and `--json`.

---

## Part 3: Versioned Git Hooks (`.githooks/`, Line-Cited)

### 1. `.githooks/pre-commit` (POSIX `sh`, `.githooks/pre-commit:1-11`)
- Sources `scripts/_compliance_common.sh` (`.githooks/pre-commit:7-8`), runs `mh_check_standards_docs pre-commit` (`.githooks/pre-commit:10`), and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` (`.githooks/pre-commit:11`), which runs static guardrails, locked metadata (workspace + both fuzz crates), `rustfmt`, and split `no_std` / `alloc` / workspace / fuzz Clippy (`-D warnings`).

### 2. `.githooks/pre-push` (POSIX `sh`, `.githooks/pre-push:1-196`)
Comprehensive local CI orchestrated via `run_step` (`.githooks/pre-push:18-31`):
- **Fast Linker & `RUSTDOCFLAGS` Preservation**: Calls `mh_enable_fast_linker` (`.githooks/pre-push:15`) and constructs `DOC_FLAGS="${RUSTDOCFLAGS:+${RUSTDOCFLAGS} }-D warnings"` (`.githooks/pre-push:16`) so caller-provided `RUSTDOCFLAGS` are preserved rather than overwritten.
- **Helper Functions**: `check_lockfile` (`L33-36`), `check_standards_compliance` (`L37-41`, running `verify_guardrails.sh --strict-provenance --skip-aarch64`), `check_rustfmt_fuzz` (`L42-46`), `check_rustfmt_competitors` (`L47-63`, standalone `rustfmt --config-path rustfmt.toml --edition 2024` diff check over `bench/competitors_ext/**/*.rs`), `check_build_fuzz` (`L64-68`), `check_clippy_fuzz` (`L69-72`).
- **Gate Sequence (`L74-196`)**:
  - `check_lockfile`, `check_standards_compliance`, `scripts/test_debug_fast.sh`, release `--workspace --lib --tests --bins`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`.
  - 5-matrix `env RUSTDOCFLAGS="$DOC_FLAGS" cargo doc` (`L85-89`: workspace, H1 `no_std`, H2/H3 `no_std`, all-lib `alloc`, and `marbhttp-h3` Quinn features).
  - Split `no_std`, `alloc`, and isolated single-codec (`deflate`/`brotli`/`zstd`) tests for `marbhttp-body` and `marbhttp-body-secure`, `marbhttp-h2 --features tokio-async` Clippy + tests, `bench --all-features` Clippy, and unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests (`L90-99`).
  - 5-tier x86-64 SIMD matrix + `simd-tier-override` tests (`L100-118`) and `aarch64` cross-check / QEMU NEON tests (`L119-159`, strict when `STRICT_AARCH64=1`).
  - `miri_verify.sh --check-targets` (+ optional `--quick`, `L160-163`), optional `verify_guardrails.sh --verify-kani` (`L164-168`), optional `marbhttp-h3 --features tokio-quiche` (`L169-180`), offline competitor tests (`bench/competitors_ext/test_*.sh` + `test_merge_report.py`, `L181-193`), `check_rustfmt_competitors` (`L194`), and locked fuzz fmt/check/Clippy across both `fuzz/` and `marbhttp-header/fuzz/` (`L195-196`).

---

## Part 4: Cross-Reference — `bench/verify/run_security_verify.sh` (`bench/verify/run_security_verify.sh:1-2512`)

While tracked under `bench/verify/` (see `ref/bench.md`), `bench/verify/run_security_verify.sh` shares `scripts/_compliance_common.sh` (`mh_enable_fast_linker` at `bench/verify/run_security_verify.sh:11`) and mirrors/extends the script gates:
- **Self-Test Coverage (`bench/verify/run_security_verify.sh:1665-1679`)**: Verifies `mh_enable_fast_linker` and `RUSTDOCFLAGS` preservation alongside compliance JSON schema truthfulness and oracle gating (`--self-test`).
- **Feature, Single-Codec & `simd-tier-override` Matrices (`bench/verify/run_security_verify.sh:1816-1828`)**: Runs `simd-tier-override` and single-codec (`deflate`/`brotli`/`zstd`) checks in addition to full `no_std`/`alloc` and `tokio-async`/`quinn` matrices.
- **Native / Cross-Check / QEMU `aarch64` NEON Matrix (`bench/verify/run_security_verify.sh:1829-1870`)**: Executes native `aarch64` NEON tests on ARM64 hosts, or cross-compiles and runs `marbhttp-header` NEON tests under `qemu-aarch64` on x86-64 hosts (recording truthful `pass`/`skip`/`fail` status in `--json` / `--report-json`).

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


