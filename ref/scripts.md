# `scripts/` & `.githooks/` — Verification Scripts & Git Hooks Reference

Complete operational reference for all **6** shell scripts under `scripts/` and both versioned Git hooks under `.githooks/` in `mustafa-phd/mh`. Heavy verification is intentionally executed locally via these scripts and hooks rather than GitHub Actions (`.github/workflows/instant-merge.yml` is lightweight auto-merge only).

Enable the versioned hooks once per clone:
```bash
git config core.hooksPath .githooks
```

---

## Part 1: Directory Inventory

```text
scripts/
├── _bench_gate_common.sh     (39 lines)  # Shared CLI & benchmark allowlist validation helpers
├── verify_guardrails.sh     (650+ lines) # Static guardrails, formal proof audit, Kani & Rattle differential gate
├── test_debug_fast.sh       (432 lines)  # Non-contending debug build + LPT parallel tests + cached parallel doctests
├── miri_verify.sh           (422 lines)  # Strict-provenance Miri UB verification (--quick / --full / --check-targets)
├── perf_stat_gate.sh        (306 lines)  # Linux perf stat hardware PMU counter regression gate
└── pgo_bolt_gate.sh         (343 lines)  # Multi-stage PGO (-Cprofile-generate/use) + optional llvm-bolt gate

.githooks/
├── pre-commit                (37 lines)  # Fast blocking static, metadata, fmt, and split Clippy checks
└── pre-push                 (118 lines)  # Full test, conformance, fuzz, doc, no_std, SIMD, Miri, Kani & shell gate
```

---

## Part 2: Scripts Reference (`scripts/`)

### 1. `scripts/verify_guardrails.sh`
Automated static guardrail and formal-verification gate invoked by both `.githooks/pre-commit` and `.githooks/pre-push`.

- **8 Enforcement Phases**:
  1. **Zero forbidden attributes**: Scans all `marbhttp-*` and `bench` Rust files (`226` files on `main`) for `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]`.
  2. **Zero inline `#[cfg(*test*)]` in library `src/`**: Ensures all `86` library `src/` files keep unit/integration tests in `tests/`.
  3. **Panic-freedom sweep in `marbhttp-*/src/`**: Zero `.unwrap()`, `todo!(`, or `unimplemented!(` anywhere in library `src/`; zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited cold/infallible sites.
  4. **Strict-provenance pointer-cast audit**: Audits raw pointer-to-integer casts (`as usize` on pointers; `.addr()` is allowed). Reports audited count (`11` on `main`) by default; fails non-zero when `--strict-provenance` or `STRICT_PROVENANCE=1` is set.
  5. **Formal proof-shortcut & hole sweep**: Scans all `116` verification files (`.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, `verification/**/*.sh`) for `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, and open AnTT holes (`?` / `?name`).
  6. **Staged Rattle crate wiring & AnTT contract syntax**: Verifies all `18` crates under `verification/rattle/` have `BUILD.bazel` (`rattle_library(`), `proofs/Lib.antt`, are listed in `verification/rattle/BUILD.bazel`, use valid AnTT operators (no `==>`, `==`, `!=`, `<=`, `>=` in `requires`/`ensures`), and verifies all `437` Rust `::<Symbol>` citations resolve.
  7. **Static Kani harness audit**: Verifies `bench/src/kani_proofs.rs` is wired into `bench/src/lib.rs`, declares non-zero harnesses (`55` audited), and contains zero `kani::assume(false)` or empty stubs.
  8. **Executable differential & formal toolchain checks**: Runs `cargo test -p bench --test rattle_differential` (13 test groups), plus optional/required `antt check --no-cache verification/antt/src`, Rattle `bazel build //...`, and `cargo kani -p bench`.
- **Key CLI Options & Env Vars**:
  - `--strict-provenance` (or `STRICT_PROVENANCE=1`): Fail if any raw pointer-to-integer cast exists in `marbhttp-*/src/`.
  - `--verify-antt`, `--verify-rattle`, `--verify-kani` (or `STRICT_KANI=1`), `--require-formal`: Fail hard if the respective formal toolchain is missing or fails.
  - `--feature-matrix`: Run additional feature-combination compilation checks.
  - `--skip-rattle-diff`: Skip running `cargo test -p bench --test rattle_differential` when only static checks are needed.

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
Miri undefined-behavior and strict-provenance verification script.

- **Guarantees**:
  - Enforces `-Zmiri-strict-provenance` by default.
  - Never silently discards errors and fails non-zero if any Miri invocation executes `0` tests.
- **CLI Modes**:
  - `--quick`: Expanded scalar/SWAR coverage in `marbhttp-header` plus representative `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` crates (run by `.githooks/pre-push` when nightly Miri is installed).
  - `--full` (default): Expanded scalar/SWAR coverage in `marbhttp-header` plus full `no_std` test suites across all 5 unsafe-free crates (run by `bench/verify/run_security_verify.sh`).
  - `--check-targets`: Validates every quick and full Miri target resolves and matches at least one test via stable `cargo test --list` (no nightly toolchain required; unconditional in `.githooks/pre-push`).

### 4. `scripts/_bench_gate_common.sh`
Shared Bash helper sourced by `scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`.
- Defines `DEFAULT_BINS="allbench,bodybench,h2bench,h3bench"`, `gate_require_val`, and `gate_parse_bins` (validating `--bins` CSV arguments against the supported hot-benchmark allowlist and exiting `2` on invalid input).

### 5. `scripts/perf_stat_gate.sh`
Local Linux `perf stat` hardware PMU counter regression gate across `allbench`, `bodybench`, `h2bench`, and `h3bench`.
- **Events Collected**: `cycles`, `instructions`, derived `IPC` (`instructions / cycles`), `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`.
- **Key CLI Options**:
  - `--bins <csv>`: Subset of `allbench,bodybench,h2bench,h3bench`.
  - `--save-baseline <path>` / `--compare-baseline <path>`: Deterministic JSON baseline capture and regression check (exit `1` on regression).
  - `--max-cycles-regression-pct <f>` (default `5.0`), `--max-miss-regression-pct <f>` (default `10.0`), `--min-ipc-drop-pct <f>` (default `5.0`), `--repeat <n>`, `--strict`, `--check-only`.
- Gracefully skips when Linux `perf` or PMU counters are unavailable in virtualized containers unless `--strict` is passed.

### 6. `scripts/pgo_bolt_gate.sh`
Isolated multi-stage Profile-Guided Optimization (PGO) and optional post-link BOLT (`llvm-bolt`) build and latency comparison pipeline.
- **7 Stages**:
  1. Build baseline `--release` binaries and capture JSON timings.
  2. Build `-Cprofile-generate` instrumented binaries into isolated `--workdir` (default `target/pgo-bolt`).
  3. Execute training workloads across selected H1/H2/H3/body benchmarks.
  4. Merge `.profraw` profiles with `llvm-profdata merge`.
  5. Build `-Cprofile-use` PGO binaries (with `-Clink-arg=-Wl,--emit-relocs` when BOLT is enabled).
  6. Optionally profile with `perf record` + `perf2bolt` and optimize with `llvm-bolt -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions`.
  7. Compare PGO/BOLT latency against baseline and fail on regressions exceeding `--max-regression-pct` (default `5.0%`) and `--min-delta-ns` (default `1.5 ns`).
- **Key CLI Options**: `--bins <csv>`, `--workdir <dir>`, `--bolt` / `--no-bolt`, `--strict`, `--strict-bolt`, `--check-only`, `--out-json <path>`, `--max-regression-pct <f>`, `--min-delta-ns <f>`.

---

## Part 3: Versioned Git Hooks (`.githooks/`)

### 1. `.githooks/pre-commit` (POSIX `sh`, 12 Blocking Steps)
1. `bash scripts/verify_guardrails.sh`
2. Locked `cargo metadata --locked --format-version 1` for root workspace and `marbhttp-header/fuzz/Cargo.toml`
3. `cargo fmt --all -- --check`
4. `check_rustfmt_tracked`: `rustfmt --config-path rustfmt.toml --edition 2024 --check` on all tracked/untracked `.rs` files (excluding `bench/competitors_ext/`)
5. `rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs`
6. Split `no_std` Clippy (`-D warnings`): HTTP/1.x 4 crates (`--no-default-features --lib --tests`)
7. Split `no_std + alloc` Clippy (`-D warnings`): HTTP/1.x 4 crates (`--no-default-features --features alloc --lib --tests`)
8. Split `no_std` Clippy (`-D warnings`): `marbhttp-h2` & `marbhttp-h3` (`--no-default-features --lib --tests`)
9. Workspace Clippy (`--no-deps --workspace --all-targets -- -D warnings`)
10. `--all-features` Clippy on HTTP/1.x + H2 (`--all-targets -- -D warnings`)
11. `marbhttp-h3 --features std` Clippy (`--all-targets -- -D warnings`)
12. `marbhttp-header/fuzz/Cargo.toml` locked Clippy (`--target-dir target/fuzz --all-targets -- -D warnings`)

### 2. `.githooks/pre-push` (POSIX `sh`, Comprehensive Local CI)
Runs all required verification gates before push:
- **Metadata & Tests**: Locked `cargo metadata`, debug `--workspace --lib --tests --bins`, `test_debug_fast.sh --doc-only`, release `--workspace --lib --tests --bins`.
- **Conformance & Differential/Fuzz Harnesses**: `rfc_conformance`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`.
- **Rustdoc (`RUSTDOCFLAGS="-D warnings"`)**: 5 configurations — default workspace, HTTP/1.x `no_std`, H2/H3 `no_std`, HTTP/1.x + H3 `no_std + alloc`, and `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn`.
- **`no_std` & Optional Feature Tests**: HTTP/1.x `no_std`, H2/H3 `no_std`, `test_debug_fast.sh --doc-only --no-default-features`, HTTP/1.x + H3 `alloc`, and unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests.
- **5-Tier x86-64 SIMD Matrix** (on `x86_64`/`amd64`): `scalar` (`-sse4.2,-avx2`), `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, and `AVX-512` `cargo check` (`+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2`) using isolated `--target-dir`s.
- **Miri, Kani & `tokio-quiche`**: Unconditional `miri_verify.sh --check-targets`; automatic `miri_verify.sh --quick` with `-Zmiri-strict-provenance` if nightly Miri is installed; automatic `cargo kani -p bench` if `cargo-kani` is installed (or enforced via `STRICT_KANI=1`); automatic `marbhttp-h3 --features tokio-quiche` Clippy + tests if `cmake`, `clang`, `perl`, and `go` are installed.
- **Guardrails, Shell Syntax, Competitor Offline Tests & Fuzz**: `verify_guardrails.sh`, `sh -n` on `.githooks/*`, `bash -n` on `scripts/*.sh`, `bench/verify/*.sh`, `bench/competitors_ext/*.sh`, `verification/{antt,rattle}/*.sh`, all `bench/competitors_ext/test_*.sh`, `python3 -B -m unittest bench/competitors_ext/test_merge_report.py`, and locked fuzz rustfmt + `cargo check` + `cargo clippy`.
