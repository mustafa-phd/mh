# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational and line-cited reference for all **7** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh` at `origin/main` (`72b1327a`). Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory (9 Tracked Files)

```text
scripts/
├── _bench_gate_common.sh       (78 lines) # scripts/_bench_gate_common.sh:1-78   — Shared CLI, allowlist & native RUSTFLAGS helpers
├── _compliance_common.sh      (318 lines) # scripts/_compliance_common.sh:1-318  — Shared POSIX-sh compliance, corpora, httpbin & bloat helpers
├── verify_guardrails.sh     (1,647 lines) # scripts/verify_guardrails.sh:1-1647  — Static guardrails, formal audit, Kani, 5 standards docs, 24 corpora, aarch64 & --json
├── test_debug_fast.sh         (459 lines) # scripts/test_debug_fast.sh:1-459     — Non-contending debug build + LPT parallel tests + cached parallel doctests
├── miri_verify.sh             (483 lines) # scripts/miri_verify.sh:1-483         — Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh          (608 lines) # scripts/perf_stat_gate.sh:1-608      — Linux perf stat hardware PMU counter regression gate (+ e2e_bench)
└── pgo_bolt_gate.sh           (562 lines) # scripts/pgo_bolt_gate.sh:1-562       — Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate

.githooks/
├── pre-commit                   (9 lines) # .githooks/pre-commit:1-9             — Standards check + verify_guardrails.sh --pre-commit --strict-provenance
└── pre-push                   (194 lines) # .githooks/pre-push:1-194             — Full local CI (metadata, tests, single-codec, tokio-async, bench clippy, conformance, httpbin, bloat, fuzz, doc, no_std, SIMD+override, Miri, Kani, competitor rustfmt)
```

---

## Part 2: Scripts Reference (`scripts/`, Line-Cited)

### 1. `scripts/verify_guardrails.sh` (`scripts/verify_guardrails.sh:1-1647`)
Automated static guardrail, formal-verification, and machine-readable compliance JSON gate invoked by both `.githooks/pre-commit` (with `--pre-commit`) and `.githooks/pre-push`.

- **CLI & Compliance JSON Infrastructure**:
  - `log_msg` (`scripts/verify_guardrails.sh:19-25`), `usage` (`scripts/verify_guardrails.sh:27-105`), `record_check` (`scripts/verify_guardrails.sh:189-206`).
  - `emit_compliance_report` (`scripts/verify_guardrails.sh:208-425`) & `cleanup_and_report` (`scripts/verify_guardrails.sh:427-434`): Emits schema v1 compliance JSON (`--json` / `--report-json <path>`) with `compliance_metadata` (`framework_versions` OWASP ASVS `5.0` / NIST SP 800-53 `Rev. 5` / NIST SSDF `SP 800-218 v1.1` / `iso_29119` + `check_totals`), truthful `compliance_summary` (only verified `pass` checks populate top-level arrays; skipped/failed checks go exclusively to `by_status.skipped` / `by_status.failed` with `control_status` precedence), and genuine OWASP ASVS 5.0 IDs.
- **Static & Formal Enforcement Phases (`scripts/verify_guardrails.sh:436-1310`)**:
  1. **Forbidden attributes (`scripts/verify_guardrails.sh:586-606`)**: Scans all `283` workspace Rust files for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Inline `#[cfg(*test*)]` & panic-freedom & strict-provenance**: Scans all `112` library `src/` files for zero inline `#[cfg(*test*)]`, zero `.unwrap()`/`todo!(`/ `unimplemented!(`, zero hot-path/unaudited `.expect(`/ `panic!(`/ `unreachable!(`, and `0` raw ptr-to-int casts (`STRICT_PROVENANCE=1` by default; `--strict-provenance-zero` rejects legacy sites too).
  3. **Formal proof-shortcut & hole sweep**: Scans all `116` verification files for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  4. **Staged Rattle crate wiring & AnTT contract syntax**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, and use valid AnTT contract operators.
  5. **Rust symbol-citation drift sweep**: Verifies all `1,153` `marbhttp-*/src/*.rs::Symbol` citations across `verification/` resolve against live Rust source.
  6. **Static Kani harness audit**: Audits all `104` Kani harnesses (`70` in `bench/src/kani_proofs.rs` + `34` in `marbhttp-header/src/kani_proofs.rs`) for zero `kani::assume(false)`, vacuous `kani::assert(true)`, or empty stubs.
  7. **5-Document standards guardrail (`scripts/verify_guardrails.sh:856-976`)**: Enforces all **5** required docs under `ref/standards/` (`README.md`, `certifications-and-security.md`, `compliance-traceability.md`, `perf-and-simd-tech.md`, `test-suites-and-corpora.md`) exist and are non-empty, and verifies all backticked file/brace/symbol refs and cited `cargo test -p <crate> --test <target>` targets resolve on disk.
  8. **Official corpora synchronization (`scripts/verify_guardrails.sh:977-1012`)**: Verifies 1:1 parity between `bench/verify/fetch_official_corpora.sh` (`23` pinned fetches) and `bench/src/bin/rfc_conformance.rs::run_official_corpora` (`24` official corpora synchronized).
  9. **`aarch64` NEON `cfg` sweep**: Verifies `101` `aarch64` `cfg` blocks and `8` NEON functions across `marbhttp-header/src/`.
  10. **Per-domain Rattle coverage tracker**: Measures `847` `#[total]` kernels / `246` slice+loop / `16,567` fn LOC across `7` domains (`16,567/69,404 = 23.87%`) with non-regression baseline ratchets.
- **Dynamic Formal, Differential & Cross-Arch Gates (`scripts/verify_guardrails.sh:1312-1647`)**:
  - `resolve_antt_bin` (`L1312-1332`), `resolve_rattle_module_dir` (`L1333-1345`), `run_cmd_logged` (`L1346-1353`).
  - Stage 1 AnTT, Stage 2 Rattle Bazel, Rattle differential parity (skipped with `--skip-rattle-diff`), local Kani, offline self-tests (skipped with `--skip-offline-tests`), `aarch64` cross-compile & QEMU NEON test visibility, and `--pre-commit` / `--feature-matrix` gates.

### 2. `scripts/_compliance_common.sh` (`scripts/_compliance_common.sh:1-318`)
Shared POSIX-`sh` compliance helper sourced by `.githooks/pre-commit` and `.githooks/pre-push`:
- `mh_check_standards_docs` (`scripts/_compliance_common.sh:5-36`): Verifies all **5** required `ref/standards/*.md` files exist and are non-empty.
- `mh_has_h2spec` (`scripts/_compliance_common.sh:37-40`) & `mh_resolve_cached_corpora_dir` (`scripts/_compliance_common.sh:41-69`): Probes `H2SPEC_BIN`/`H2SPEC_DIR`/`PATH` and `MH_CORPORA_DIR` / `$XDG_CACHE_HOME/mh_corpora` / `/tmp/mh_corpora`.
- `mh_run_rfc_conformance` (`scripts/_compliance_common.sh:70-221`): Runs `rfc_conformance` with cached corpora (and `--strict` when `STRICT_CONFORMANCE=1` or `h2spec` is present).
- `mh_run_httpbin_python_and_judge_tests` (`scripts/_compliance_common.sh:222-306`): Runs `bench/rattle-benchmark/test_httpbin.py` and differential `judge.py` against live `httpbin_mh` (strict non-skip by default when `python3` is available; `STRICT_HTTPBIN_DIFF=0` opts out explicitly).
- `mh_run_httpbin_mh_tests` (`scripts/_compliance_common.sh:307-313`) & `mh_run_bytesink_bloat_gate` (`scripts/_compliance_common.sh:314-318`): Runs `httpbin_mh_smoke` + `httpbin_mh_parity` + Python/judge parity, and `bench/verify/check_bytesink_bloat.sh`.

### 3. `scripts/test_debug_fast.sh` (`scripts/test_debug_fast.sh:1-459`)
Primary fast local debug test runner shared by `.githooks/pre-push` and `bench/verify/run_security_verify.sh`:
- `usage` (`scripts/test_debug_fast.sh:11-31`), `set_feature_mode` (`scripts/test_debug_fast.sh:32-46`), single non-contending `cargo test --no-run --message-format=json` build, LPT-scheduled parallel test execution (`--test-threads=1`), and content-hashed parallel merged `rustdoc --test` across all 6 library crates.
- Supports `--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`.

### 4. `scripts/miri_verify.sh` (`scripts/miri_verify.sh:1-483`)
Miri undefined-behavior and strict-provenance verification script:
- `usage` (`scripts/miri_verify.sh:10-40`), `run_miri` (`scripts/miri_verify.sh:93-170`): Enforces `-Zmiri-strict-provenance` by default (`STRICT_PROVENANCE=1`), fails non-zero if any invocation executes `0` tests, and supports `--quick`, `--full`, and `--check-targets` (validates every Miri target resolves via stable `cargo test --list`).

### 5. `scripts/_bench_gate_common.sh` (`scripts/_bench_gate_common.sh:1-78`)
Shared Bash helper sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`:
- `gate_require_val` (`L8-17`), `gate_require_pos_int` (`L18-27`), `gate_require_nonneg_float` (`L28-39`), `gate_parse_bins` (`L40-63`, validating `--bins` CSV against the supported hot-benchmark allowlist including `e2e_bench`), and `gate_native_rustflags` (`L64-78`).

### 6. `scripts/perf_stat_gate.sh` (`scripts/perf_stat_gate.sh:1-608`)
Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`):
- Supports `--bins <csv>`, `--iters <N>`, `--save-baseline`/`--compare-baseline`, `--strict`, `--check`/`--dry-run`, `--self-test`, `--json`.

### 7. `scripts/pgo_bolt_gate.sh` (`scripts/pgo_bolt_gate.sh:1-562`)
Multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` (`-reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`) regression gate.

---

## Part 3: Versioned Git Hooks (`.githooks/`, Line-Cited)

### 1. `.githooks/pre-commit` (POSIX `sh`, `.githooks/pre-commit:1-9`)
- Sources `scripts/_compliance_common.sh` (`.githooks/pre-commit:5-6`), runs `mh_check_standards_docs pre-commit` (`.githooks/pre-commit:7`), and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` (`.githooks/pre-commit:9`), which runs static guardrails, locked metadata (workspace + both fuzz crates), `rustfmt`, and split `no_std` / `alloc` / workspace / fuzz Clippy (`-D warnings`).

### 2. `.githooks/pre-push` (POSIX `sh`, `.githooks/pre-push:1-194`)
Comprehensive local CI orchestrated via `run_step` (`.githooks/pre-push:13-26`):
- Helper functions: `check_lockfile` (`L28-32`), `check_standards_compliance` (`L34-37`), `check_rustfmt_fuzz` (`L39-42`), `check_rustfmt_competitors` (`L44-54`, standalone `rustfmt --config-path rustfmt.toml --edition 2024` diff check over `bench/competitors_ext/**/*.rs`), `check_build_fuzz` (`L56-59`), `check_clippy_fuzz` (`L61-64`).
- Gate sequence (`L66-194`): `check_lockfile`, `check_standards_compliance`, `scripts/test_debug_fast.sh`, release `--workspace --lib --tests --bins`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`, 5-matrix `RUSTDOCFLAGS="-D warnings" cargo doc`, `no_std` & `alloc` tests, single-codec `no_std` tests (`--no-default-features --features deflate|brotli|zstd`) for both `marbhttp-body` (`L86-88`) and `marbhttp-body-secure` (`L89-91`), `marbhttp-h2 --features tokio-async` Clippy + tests (`L92-93`), `bench --all-features` Clippy (`L94`), unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests (`L95-96`), 5-tier x86-64 SIMD matrix + `simd-tier-override` tests (`L97-110`), `aarch64` cross-check / QEMU NEON tests (`L111-154`), `miri_verify.sh --check-targets` (+ optional `--quick`, `L155-158`), optional `cargo kani -p bench` / `marbhttp-header` (`L159-166`), optional `tokio-quiche` (`L167-178`), offline competitor tests (`bench/competitors_ext/test_*.sh` + `test_merge_report.py`, `L179-190`), `check_rustfmt_competitors` (`L191`), and locked fuzz fmt/check/Clippy across both `fuzz/` and `marbhttp-header/fuzz/` (`L192-194`).
