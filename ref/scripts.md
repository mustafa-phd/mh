# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational and line-cited reference for all **7** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh` at `origin/main` (`4c3ea97`). Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory (9 Tracked Files)

```text
scripts/
├── _bench_gate_common.sh       (78 lines) # scripts/_bench_gate_common.sh:1-78   — Shared CLI, allowlist & native RUSTFLAGS helpers
├── _compliance_common.sh      (286 lines) # scripts/_compliance_common.sh:1-286  — Shared POSIX-sh compliance, corpora, httpbin & bloat helpers
├── verify_guardrails.sh     (1,573 lines) # scripts/verify_guardrails.sh:1-1573  — Static guardrails, formal audit, Kani, 5 standards docs, 13 corpora, aarch64 & --json
├── test_debug_fast.sh         (445 lines) # scripts/test_debug_fast.sh:1-445     — Non-contending debug build + LPT parallel tests + cached parallel doctests
├── miri_verify.sh             (472 lines) # scripts/miri_verify.sh:1-472         — Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh          (591 lines) # scripts/perf_stat_gate.sh:1-591      — Linux perf stat hardware PMU counter regression gate (+ e2e_bench)
└── pgo_bolt_gate.sh           (532 lines) # scripts/pgo_bolt_gate.sh:1-532       — Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate

.githooks/
├── pre-commit                   (9 lines) # .githooks/pre-commit:1-9             — Standards check + verify_guardrails.sh --pre-commit --strict-provenance
└── pre-push                   (170 lines) # .githooks/pre-push:1-170             — Full local CI (metadata, tests, conformance, httpbin, bloat, fuzz, doc, no_std, SIMD, Miri, Kani)
```

---

## Part 2: Scripts Reference (`scripts/`, Line-Cited)

### 1. `scripts/verify_guardrails.sh` (`scripts/verify_guardrails.sh:1-1573`)
Automated static guardrail, formal-verification, and machine-readable compliance JSON gate invoked by both `.githooks/pre-commit` (with `--pre-commit`) and `.githooks/pre-push`.

- **CLI & Compliance JSON Infrastructure**:
  - `log_msg` (`scripts/verify_guardrails.sh:19-25`), `usage` (`scripts/verify_guardrails.sh:27-105`), `record_check` (`scripts/verify_guardrails.sh:189-205`).
  - `emit_compliance_report` (`scripts/verify_guardrails.sh:207-393`) & `cleanup_and_report` (`scripts/verify_guardrails.sh:395-402`): Emits schema v1 compliance JSON (`--json` / `--report-json <path>`) with `compliance_metadata` (`framework_versions` OWASP ASVS `5.0` / NIST SP 800-53 `Rev. 5` / NIST SSDF `SP 800-218 v1.1` + `check_totals`), truthful `compliance_summary` (only verified `pass` checks populate top-level arrays; skipped/failed checks go exclusively to `by_status.skipped` / `by_status.failed`), and genuine OWASP ASVS 5.0 IDs.
- **Static & Formal Enforcement Phases (`scripts/verify_guardrails.sh:404-1278`)**:
  1. **Forbidden attributes (`scripts/verify_guardrails.sh:554-574`)**: Scans all `266` workspace Rust files for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Inline `#[cfg(*test*)]` & panic-freedom & strict-provenance (`scripts/verify_guardrails.sh:575-646`)**: Scans all `101` library `src/` files for zero inline `#[cfg(*test*)]`, zero `.unwrap()`/`todo!(`/ `unimplemented!(`, zero hot-path/unaudited `.expect(`/ `panic!(`/ `unreachable!(`, and `0` raw ptr-to-int casts (`STRICT_PROVENANCE=1` by default; `--strict-provenance-zero` rejects legacy sites too).
  3. **Formal proof-shortcut & hole sweep (`scripts/verify_guardrails.sh:647-693`)**: Scans all `116` verification files for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  4. **Staged Rattle crate wiring & AnTT contract syntax (`scripts/verify_guardrails.sh:694-731`)**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, and use valid AnTT contract operators.
  5. **Rust symbol-citation drift sweep (`scripts/verify_guardrails.sh:732-776`)**: Verifies all `1,153` `marbhttp-*/src/*.rs::Symbol` citations across `verification/` resolve against live Rust source.
  6. **Static Kani harness audit (`scripts/verify_guardrails.sh:777-823`)**: Audits all `89` Kani harnesses (`69` in `bench/src/kani_proofs.rs` + `20` in `marbhttp-header/src/kani_proofs.rs`) for zero `kani::assume(false)`, vacuous `kani::assert(true)`, or empty stubs.
  7. **5-Document standards guardrail (`scripts/verify_guardrails.sh:824-944`)**: Enforces all **5** required docs under `ref/standards/` (`README.md`, `certifications-and-security.md`, `compliance-traceability.md`, `perf-and-simd-tech.md`, `test-suites-and-corpora.md`) exist and are non-empty, and verifies all backticked file/brace/symbol refs and cited `cargo test -p <crate> --test <target>` targets resolve on disk.
  8. **Official corpora synchronization (`scripts/verify_guardrails.sh:945-978`)**: Verifies 1:1 parity between `bench/verify/fetch_official_corpora.sh` and `bench/src/bin/rfc_conformance.rs::run_official_corpora` (`13` official corpora synchronized).
  9. **`aarch64` NEON `cfg` sweep (`scripts/verify_guardrails.sh:979-1036`)**: Verifies `73` `aarch64` `cfg` blocks and `8` NEON functions across `marbhttp-header/src/`.
  10. **Per-domain Rattle coverage tracker (`scripts/verify_guardrails.sh:1037-1160`)**: Measures `847` `#[total]` kernels / `246` slice+loop / `16,567` fn LOC across `7` domains (`16,567/69,404 = 23.87%`) with non-regression baseline ratchets.
- **Dynamic Formal, Differential & Cross-Arch Gates (`scripts/verify_guardrails.sh:1279-1573`)**:
  - `resolve_antt_bin` (`L1279-1299`), `resolve_rattle_module_dir` (`L1300-1312`), `run_cmd_logged` (`L1313-1320`).
  - Stage 1 AnTT (`L1321-1343`), Stage 2 Rattle Bazel (`L1344-1377`), Rattle differential parity (`L1378-1394`, skipped with `--skip-rattle-diff`), local Kani (`L1395-1410`), offline self-tests (`L1411-1465`, skipped with `--skip-offline-tests`), `aarch64` cross-compile & QEMU NEON test visibility (`L1466-1525`), and `--pre-commit` / `--feature-matrix` gates (`L1526-1573`).

### 2. `scripts/_compliance_common.sh` (`scripts/_compliance_common.sh:1-286`)
Shared POSIX-`sh` compliance helper sourced by `.githooks/pre-commit` and `.githooks/pre-push`:
- `mh_check_standards_docs` (`scripts/_compliance_common.sh:5-19`): Verifies all **5** required `ref/standards/*.md` files exist and are non-empty.
- `mh_has_h2spec` (`scripts/_compliance_common.sh:20-29`) & `mh_resolve_cached_corpora_dir` (`scripts/_compliance_common.sh:30-58`): Probes `H2SPEC_BIN`/`H2SPEC_DIR`/`PATH` and `MH_CORPORA_DIR` / `$XDG_CACHE_HOME/mh_corpora` / `/tmp/mh_corpora`.
- `mh_run_rfc_conformance` (`scripts/_compliance_common.sh:59-88`): Runs `rfc_conformance` with cached corpora (and `--strict` when `STRICT_CONFORMANCE=1` or `h2spec` is present).
- `mh_run_httpbin_python_and_judge_tests` (`scripts/_compliance_common.sh:89-273`): Runs `bench/rattle-benchmark/test_httpbin.py` and differential `judge.py` against live `httpbin_mh` (strict non-skip by default when `python3` is available; `STRICT_HTTPBIN_DIFF=0` opts out explicitly).
- `mh_run_httpbin_mh_tests` (`scripts/_compliance_common.sh:274-280`) & `mh_run_bytesink_bloat_gate` (`scripts/_compliance_common.sh:281-286`): Runs `httpbin_mh_smoke` + `httpbin_mh_parity` + Python/judge parity, and `bench/verify/check_bytesink_bloat.sh`.

### 3. `scripts/test_debug_fast.sh` (`scripts/test_debug_fast.sh:1-445`)
Primary fast local debug test runner shared by `.githooks/pre-push` and `bench/verify/run_security_verify.sh`:
- `usage` (`scripts/test_debug_fast.sh:11-31`), `set_feature_mode` (`scripts/test_debug_fast.sh:32-46`), single non-contending `cargo test --no-run --message-format=json` build, LPT-scheduled parallel test execution (`--test-threads=1`), and content-hashed parallel merged `rustdoc --test` across all 6 library crates.
- Supports `--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`.

### 4. `scripts/miri_verify.sh` (`scripts/miri_verify.sh:1-472`)
Miri undefined-behavior and strict-provenance verification script:
- `usage` (`scripts/miri_verify.sh:10-40`), `run_miri` (`scripts/miri_verify.sh:93-170`): Enforces `-Zmiri-strict-provenance` by default (`STRICT_PROVENANCE=1`), fails non-zero if any invocation executes `0` tests, and supports `--quick`, `--full`, and `--check-targets` (validates every Miri target resolves via stable `cargo test --list`).

### 5. `scripts/_bench_gate_common.sh` (`scripts/_bench_gate_common.sh:1-78`)
Shared Bash helper sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`:
- `gate_require_val` (`L8-17`), `gate_require_pos_int` (`L18-27`), `gate_require_nonneg_float` (`L28-39`), `gate_parse_bins` (`L40-63`, validating `--bins` CSV against the supported hot-benchmark allowlist including `e2e_bench`), and `gate_native_rustflags` (`L64-78`).

### 6. `scripts/perf_stat_gate.sh` (`scripts/perf_stat_gate.sh:1-591`)
Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`):
- `log_msg` (`L25-32`), `usage` (`L33-70`), `analyze_perf_results` (`L193-379`), `run_self_test` (`L380-492`, invoked by `verify_guardrails.sh`), and `degrade_or_fail` (`L493-520`).
- Supports `--bins <csv>`, `--iters <N>`, `--save-baseline`/`--compare-baseline`, `--strict`, `--check`/`--dry-run`, `--self-test`, `--json`.

### 7. `scripts/pgo_bolt_gate.sh` (`scripts/pgo_bolt_gate.sh:1-532`)
Multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` (`-reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`) regression gate:
- `log_msg` (`L22-29`), `usage` (`L30-75`), `compare_pgo_results` (`L161-276`), `run_self_test` (`L277-364`, invoked by `verify_guardrails.sh`), and `resolve_llvm_profdata` (`L365-395`).

---

## Part 3: Versioned Git Hooks (`.githooks/`, Line-Cited)

### 1. `.githooks/pre-commit` (POSIX `sh`, `.githooks/pre-commit:1-9`)
- Sources `scripts/_compliance_common.sh` (`.githooks/pre-commit:5-6`), runs `mh_check_standards_docs pre-commit` (`.githooks/pre-commit:7`), and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` (`.githooks/pre-commit:9`), which runs static guardrails, locked metadata (workspace + both fuzz crates), `rustfmt`, and split `no_std` / `alloc` / workspace / fuzz Clippy (`-D warnings`).

### 2. `.githooks/pre-push` (POSIX `sh`, `.githooks/pre-push:1-170`)
Comprehensive local CI orchestrated via `run_step` (`.githooks/pre-push:13-27`):
- Helper functions: `check_lockfile` (`L28-33`), `check_standards_compliance` (`L34-38`), `check_rustfmt_fuzz` (`L39-43`), `check_build_fuzz` (`L44-48`), `check_clippy_fuzz` (`L49-53`).
- Gate sequence (`L55-170`): `check_standards_compliance`, locked metadata (root + both fuzz crates), `scripts/verify_guardrails.sh --strict-provenance`, `scripts/test_debug_fast.sh`, release `--workspace --lib --tests --bins`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`, 5-matrix `RUSTDOCFLAGS="-D warnings" cargo doc`, `no_std` & `alloc` tests, unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests, 5-tier x86-64 SIMD matrix, `miri_verify.sh --check-targets` (+ optional `--quick`), optional `cargo kani -p bench` / `marbhttp-header`, optional `tokio-quiche`, shell syntax checks (`sh -n` / `bash -n`), offline competitor tests (`bench/competitors_ext/test_*.sh` + `test_merge_report.py`), and locked fuzz fmt/check/Clippy across both `fuzz/` and `marbhttp-header/fuzz/`.
