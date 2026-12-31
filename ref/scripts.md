# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational reference for all **7** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh`. Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory

```text
scripts/
├── _bench_gate_common.sh     (57 lines)  # Shared CLI & benchmark allowlist validation helpers
├── _compliance_common.sh     (99 lines)  # Shared POSIX-sh compliance helpers (standards docs, corpora, httpbin_mh, bloat gate)
├── verify_guardrails.sh     (982 lines)  # Static guardrails, formal proof audit, Kani, standards docs, Rattle diff & --pre-commit gate
├── test_debug_fast.sh       (432 lines)  # Non-contending debug build + LPT parallel tests + cached parallel doctests
├── miri_verify.sh           (451 lines)  # Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh        (431 lines)  # Linux perf stat hardware PMU counter regression gate
└── pgo_bolt_gate.sh         (402 lines)  # Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate

.githooks/
├── pre-commit                (15 lines)  # Standards doc check + `verify_guardrails.sh --pre-commit --strict-provenance` + root fuzz/ gate
└── pre-push                 (115 lines)  # Full test, conformance, httpbin_mh, bloat, fuzz, doc, no_std, SIMD, Miri, Kani & shell gate
```

---

## Part 2: Scripts Reference (`scripts/`)

### 1. `scripts/verify_guardrails.sh`
Automated static guardrail and formal-verification gate invoked by both `.githooks/pre-commit` (with `--pre-commit`) and `.githooks/pre-push`.

- **9 Enforcement Phases**:
  1. **Zero forbidden attributes**: Scans all `marbhttp-*` and `bench` Rust files (`264` files on `main`) for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Zero inline `#[cfg(*test*)]` in library `src/`**: Ensures all `96` library `src/` files keep unit/integration tests in `tests/`.
  3. **Panic-freedom sweep in `marbhttp-*/src/`**: Zero `.unwrap()`, `todo!(`, or `unimplemented!(` anywhere in library `src/`; zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited cold/infallible sites (`marbhttp-header/src/lib.rs:1`, `marbhttp-header-secure/src/extensions.rs:1`).
  4. **Strict-provenance pointer-cast audit (`STRICT_PROVENANCE=1` by default, PR `#804`)**: Enforces 0 raw pointer-to-integer casts in `marbhttp-header/src/` and all non-audited library files, and caps audited legacy address-only sites in `#![forbid(unsafe_code)]` crates at `11` total (`.addr()` is preferred). Use `--strict-provenance-zero` to reject audited legacy sites too, or `--no-strict-provenance` / `STRICT_PROVENANCE=0` for audit-only mode.
  5. **Formal proof-shortcut & hole sweep**: Scans all `116` verification files (`.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, `verification/**/*.sh`) for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  6. **Staged Rattle crate wiring & AnTT contract syntax**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel` (`rattle_library(`), `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, use valid AnTT operators (no `==>`, `==`, `!=`, `<=`, `>=` in `requires`/`ensures`), and verifies all `648` Rust `::<Symbol>` citations resolve.
  7. **Static Kani harness audit**: Verifies `bench/src/kani_proofs.rs` is wired into `bench/src/lib.rs`, declares non-zero harnesses (`65` audited in `bench/src/kani_proofs.rs`; `marbhttp-header/src/kani_proofs.rs` adds `9` more SIMD bounds harnesses for `74` total), and contains zero `kani::assume(false)`, vacuous `kani::assert(true)`, or empty stubs.
  8. **Standards documentation guardrail (`ref/standards/`, PRs `#824`, `#840`)**: Verifies all `4` required standards docs exist and are non-empty, all `477` backticked file/brace/symbol references resolve on disk, and all `97` cited `cargo test -p <crate> --test <target>` integration targets exist.
  9. **Executable differential, offline self-tests & formal toolchain checks**: Runs `cargo test -p bench --test rattle_differential` by default, plus offline self-tests (`kani_proof_helpers_smoke_test`, `perf_stat_gate.sh --self-test`, `pgo_bolt_gate.sh --self-test`, and `rfc_conformance` unit tests), plus automatic/required `antt check --no-cache verification/antt/src`, Rattle `bazel build //...`, and `cargo kani -p bench`.
- **Key CLI Options & Env Vars**:
  - `--pre-commit`: Run full pre-commit gates (static guardrails + locked metadata + rustfmt + split `no_std`/`alloc`/workspace/fuzz Clippy; invoked by `.githooks/pre-commit`).
  - `--strict-provenance` (default `STRICT_PROVENANCE=1`), `--strict-provenance-zero` (fail on audited legacy sites too), `--no-strict-provenance` (`STRICT_PROVENANCE=0`).
  - `--verify-antt`, `--verify-rattle`, `--verify-kani` (or `STRICT_KANI=1`), `--require-formal`: Fail hard if the respective formal toolchain is missing or fails.
  - `--feature-matrix`: Run additional `--no-default-features`, `--features alloc`, `--all-features`, and x86-64 `+avx2,+bmi1,+bmi2` checks.
  - `--skip-rattle-diff`: Skip `cargo test -p bench --test rattle_differential`.
  - `--skip-offline-tests`: Skip offline Kani/perf/PGO/`rfc_conformance` self-tests.
  - `--json` / `--report-json <path>`: Emit structured machine-readable JSON compliance evidence (schema v1) to stdout or `<path>`.

### 2. `scripts/test_debug_fast.sh`
Primary fast local debug test runner shared by `.githooks/pre-push` and `bench/verify/run_security_verify.sh`.

- **Architecture**:
  1. Single non-contending Cargo build (`cargo test --no-run --message-format=json`) avoiding Cargo lock contention.
  2. Longest-processing-time-first (LPT) parallel execution of compiled test binaries with `--test-threads=1` per binary to avoid vCPU oversubscription.
  3. Content-hashed parallel merged `rustdoc --test` across all 6 `marbhttp-*` library crates.
- **CLI Options**:
  - `--doc-only`: Run only parallel per-crate doctests across the 6 library crates.
  - `--no-default-features`: Split `no_std` HTTP/1.x (alloc-free) vs HTTP/2 & HTTP/3 (`no_std + alloc`).
  - `--alloc`: Test HTTP/1.x + `marbhttp-h3` with `--no-default-features --features alloc`.
  - `--all-features`: Test HTTP/1.x + H2 with `--all-features` and `marbhttp-h3` with `--features std,quinn-proto,quinn-proto-ring,quinn`.
  - `--no-cache`: Bypass content-addressed doctest cache.

### 3. `scripts/miri_verify.sh`
Miri undefined-behavior and strict-provenance verification script (`451` lines).

- **Guarantees**:
  - Enforces `-Zmiri-strict-provenance` by default (`STRICT_PROVENANCE=1`; set `STRICT_PROVENANCE=0` only for local debugging, PR `#804`).
  - Never silently discards errors and fails non-zero if any Miri invocation executes `0` tests.
  - Uses consolidated `integration` test targets (`tests/integration.rs`, PR `#818`).
- **CLI Modes**:
  - `--quick`: Expanded scalar/SWAR coverage in `marbhttp-header` plus representative `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` crates (run by `.githooks/pre-push` when nightly Miri is installed).
  - `--full` (default): Expanded scalar/SWAR coverage in `marbhttp-header` plus full `no_std` test suites across all 5 unsafe-free crates (run by `bench/verify/run_security_verify.sh`).
  - `--check-targets`: Validates every quick and full Miri target resolves and matches at least one test via stable `cargo test --list` (no nightly toolchain required; unconditional in `.githooks/pre-push`).

### 4. `scripts/_compliance_common.sh`
Shared POSIX-`sh` compliance helper (`99` lines, added in PR `#840`) sourced by `.githooks/pre-commit`, `.githooks/pre-push`, and local verification scripts:
- `mh_check_standards_docs`: Verifies all 4 required `ref/standards/*.md` files exist and are non-empty.
- `mh_has_h2spec` / `mh_resolve_cached_corpora_dir`: Probes `H2SPEC_BIN`/`H2SPEC_DIR`/`PATH` and `MH_CORPORA_DIR` / `$XDG_CACHE_HOME/mh_corpora` / `/tmp/mh_corpora`.
- `mh_run_rfc_conformance`: Runs `rfc_conformance` with cached corpora (and `--strict` when `STRICT_CONFORMANCE=1` or `h2spec` is present).
- `mh_run_httpbin_mh_tests`: Runs `cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity`.
- `mh_run_bytesink_bloat_gate`: Runs `bash bench/verify/check_bytesink_bloat.sh`.

### 5. `scripts/_bench_gate_common.sh`
Shared Bash helper (`57` lines) sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`.
- Defines `DEFAULT_BINS="allbench,bodybench,h2bench,h3bench"`, `gate_require_val`, and `gate_parse_bins` (validating `--bins` CSV arguments against the supported hot-benchmark allowlist and exiting `2` on invalid input).

### 6. `scripts/perf_stat_gate.sh`
Local Linux `perf stat` hardware PMU counter regression gate (`431` lines) across `allbench`, `bodybench`, `h2bench`, and `h3bench` using deterministic fixed-iteration workloads (`--iters N`).
- **Events Collected**: `cycles`, `instructions`, derived `IPC` (`instructions / cycles`), `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses` (raw + normalized per-op).
- **Key CLI Options**:
  - `--bins <csv>`: Subset of `allbench,bodybench,h2bench,h3bench`.
  - `--iters <N>`: Fixed iterations per workload passed to each binary (default `10000`).
  - `--save-baseline <path>` / `--compare-baseline <path>`: Deterministic JSON baseline capture and regression check (exit `1` on regression).
  - `--max-cycles-regression-pct <f>` (default `5.0`), `--max-miss-regression-pct <f>` (default `10.0`), `--min-ipc-drop-pct <f>` (default `5.0`), `--repeat <n>` (default `1`).
  - `--strict`: Fail non-zero if `perf` or PMU counters are unavailable (default: degrade gracefully with diagnostic and exit `0`).
  - `--check`, `--dry-run`: Probe `perf` / PMU availability and validate targets without building.
  - `--self-test`: Run offline deterministic parser/comparison self-tests (invoked by `verify_guardrails.sh`).
  - `--json`: Emit structured JSON report.

### 7. `scripts/pgo_bolt_gate.sh`
Isolated multi-stage Profile-Guided Optimization (PGO) and optional post-link BOLT (`llvm-bolt`) build and latency comparison pipeline (`402` lines).
- **7 Stages**:
  1. Build baseline `--release` binaries and capture JSON timings.
  2. Build `-Cprofile-generate` instrumented binaries into isolated `--workdir` (default `target/pgo-bolt`).
  3. Execute training workloads across selected H1/H2/H3/body benchmarks.
  4. Merge `.profraw` profiles with `llvm-profdata merge`.
  5. Build `-Cprofile-use` PGO binaries (with `-Clink-arg=-Wl,--emit-relocs` when BOLT is enabled).
  6. Optionally profile with `perf record` + `perf2bolt` and optimize with `llvm-bolt -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`.
  7. Compare PGO/BOLT latency against baseline and fail on regressions exceeding `--max-regression-pct` (default `5.0%`) and `--min-delta-ns` (default `1.5 ns`).
- **Key CLI Options**: `--bins <csv>`, `--workdir <dir>`, `--bolt` / `--no-bolt`, `--out-json <path>`, `--max-regression-pct <f>`, `--min-delta-ns <f>`, `--strict`, `--strict-bolt`, `--check` / `--dry-run`, `--self-test`, `--json`.

---

## Part 3: Versioned Git Hooks (`.githooks/`)

### 1. `.githooks/pre-commit` (POSIX `sh`, 15 Lines)
Sources `scripts/_compliance_common.sh`, runs `mh_check_standards_docs pre-commit`, delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`, and checks root `fuzz/Cargo.toml` locked metadata, `rustfmt`, and Clippy (`-D warnings`). Core `verify_guardrails.sh --pre-commit` executes:
1. All static guardrails, standards-doc checks, Rattle differential parity, and offline self-tests.
2. Locked `cargo metadata --locked --format-version 1` for root workspace and `marbhttp-header/fuzz/Cargo.toml`.
3. `cargo fmt --all -- --check`, tracked `.rs` rustfmt (`edition 2024`, excluding `bench/competitors_ext/`), and `marbhttp-header/fuzz/fuzz_targets/*.rs` rustfmt.
4. Split `no_std` (`--no-default-features --lib --tests`), `no_std + alloc` (`--no-default-features --features alloc --lib --tests`), workspace `--all-targets`, `--all-features` (HTTP/1.x + H2), `marbhttp-h3 --features std`, and locked fuzz Clippy (`-D warnings`).

### 2. `.githooks/pre-push` (POSIX `sh`, 115 Lines — Comprehensive Local CI)
Runs all required verification gates before push:
- **Metadata & Compliance**: Locked `cargo metadata` (root workspace, `marbhttp-header/fuzz`, and root `fuzz/`), `mh_check_standards_docs`, and `scripts/verify_guardrails.sh --strict-provenance`.
- **Tests, Conformance, Parity & Bloat Gates**: `scripts/test_debug_fast.sh` (debug workspace + parallel doctests), release `--workspace --lib --tests --bins`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`.
- **Rustdoc (`RUSTDOCFLAGS="-D warnings"`)**: 5 configurations — default workspace, HTTP/1.x `no_std`, H2/H3 `no_std`, HTTP/1.x + H3 `no_std + alloc`, and `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn`.
- **`no_std` & Optional Feature Tests**: HTTP/1.x `no_std`, H2/H3 `no_std`, `test_debug_fast.sh --doc-only --no-default-features`, HTTP/1.x + H3 `alloc`, and unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests.
- **5-Tier x86-64 SIMD Matrix** (on `x86_64`/`amd64`): `scalar` (`-sse4.2,-avx2`), `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, and `AVX-512` `cargo check` (`+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2`) using isolated `--target-dir`s.
- **Miri, Kani & `tokio-quiche`**: Unconditional `miri_verify.sh --check-targets`; automatic `miri_verify.sh --quick` with `-Zmiri-strict-provenance` if nightly Miri is installed; automatic `cargo kani -p bench` if `cargo-kani` is installed (or enforced via `STRICT_KANI=1`); automatic `marbhttp-h3 --features tokio-quiche` Clippy + tests if `cmake`, `clang`, `perl`, and `go` are installed.
- **Competitor Offline Tests & Both Fuzz Crates**: All `bench/competitors_ext/test_*.sh`, `python3 -B -m unittest bench/competitors_ext/test_merge_report.py`, and locked rustfmt + `cargo check` + `cargo clippy` across both `marbhttp-header/fuzz/` and root `fuzz/`.
