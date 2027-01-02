# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh` (`HEAD` `4a204342`, post-PR
`#1113`; `112` library `src/*.rs` files / `127,153` LOC across `6` crates; `316` tracked `*.rs` files /
`278,109` LOC total).

## Invariants to Preserve

- **Exact crate layout**: keep the 7 workspace members (`marbhttp-header`, `marbhttp-header-secure`,
  `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 6 `marbhttp-*` library crates (optional `tokio-async` in
  `marbhttp-h2` and optional QUIC transport adapters in `marbhttp-h3` are opt-in and off by default).
- **`no_std` & modular feature compatibility**: all 6 library crates must continue to compile with
  `--no-default-features` and `--no-default-features --features alloc`. Preserve `marbhttp-header-secure`'s
  decoupled `alloc = []` feature and modular `proto-h2-h3`, `crypto`, `extensions`, and `pool = ["proto-h2-h3"]`
  features (`default = ["std", "proto-h2-h3", "crypto", "extensions", "pool"]`), plus independent
  `deflate`/`brotli`/`zstd` codec flags in `marbhttp-body` and `marbhttp-body-secure`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`,
  `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`, keep `unsafe` in `marbhttp-header` isolated strictly
  to `src/simd.rs` + `src/simd/*.rs` (`InitBuf`, `RestoreGuard`, `#[forbid(unsafe_code)] mod safe_plan`), keep
  `0` raw pointer-to-integer casts (`--strict-provenance-zero`), and keep MSRV at Rust 1.89.
- **Structural guardrails** (blocking in `.githooks/pre-commit` via `scripts/verify_guardrails.sh`):
  - **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` (inner or outer) in
    `marbhttp-*` or `bench`.
  - **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across any of the 6
    `marbhttp-*` library crates (keep tests in `tests/`).
  - **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`,
    and zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited
    cold/infallible sites.
  - **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, or `axiom`
    (`"axioms"`) in any `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, or
    `verification/` script.
- **Formatting & line width**: `rustfmt.toml` enforces Rust edition `2024` and `max_width = 220`.
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify
  `.github/workflows/instant-merge.yml` or add heavy CI jobs).
- **Technology & standards inventory**: keep [`TECH_AND_STANDARDS.md`](TECH_AND_STANDARDS.md) updated whenever
  any technology, SIMD/OS primitive, standard, certification, verification tool, corpus, or competitor is
  adopted or evaluated (with explicit `Used` / `Not Used` status and path or technical rationale).

## Required Local Verification

Enable the versioned repository Git hooks once per clone:

```bash
git config core.hooksPath .githooks
```

- **`.githooks/pre-commit`** (`11` lines): sources `scripts/_compliance_common.sh`, runs
  `mh_check_standards_docs pre-commit`, and delegates to
  `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` — enforcing all static/formal/Kani/
  standards guardrails, `rattle_differential`, locked metadata across workspace + both fuzz crates, workspace +
  tracked + standalone competitor + fuzz `rustfmt`, and full `no_std`/`alloc`/workspace/feature/fuzz Clippy.
- **`.githooks/pre-push`** (`169` lines): runs `mh_check_lockfiles`, `mh_check_standards_docs pre-push` +
  `scripts/verify_guardrails.sh --strict-provenance --skip-aarch64`, `scripts/test_debug_fast.sh`, release workspace
  tests, `rfc_conformance`, `httpbin_mh` smoke & parity tests, `bench/verify/check_bytesink_bloat.sh`, `sec_diff`,
  `difffuzz`, `fuzz_all`, `proto_harness --features h3-quic --self-test`, warning-free `cargo doc` across 5 feature
  matrices, `no_std`/`alloc`/single-codec tests, H2 `tokio-async` + `bench --all-features` + H3 Quinn Clippy &
  tests, all 5 x86-64 SIMD tiers + `simd-tier-override`, `aarch64` cross-check/QEMU NEON tests,
  `scripts/miri_verify.sh`, optional Kani (`STRICT_KANI=1`) & `tokio-quiche`, offline competitor tests +
  `bench/competitors_ext/test_merge_report.py`, and competitor/fuzz `rustfmt` + check + Clippy.

Run all of the following locally before opening or updating a PR (use `bash scripts/test_debug_fast.sh` as the
primary fast debug test entry point — workspace `--lib --tests --bins` plus parallel per-crate doctests in under
3s warm):

```bash
bash scripts/verify_guardrails.sh --strict-provenance-zero
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo fmt --all -- --check
git ls-files --cached --others --exclude-standard '*.rs' | grep -v '^bench/competitors_ext/' | xargs rustfmt --config-path rustfmt.toml --edition 2024 --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
rustfmt --config-path rustfmt.toml --edition 2024 --check fuzz/fuzz_targets/*.rs
bash scripts/test_debug_fast.sh
cargo test --release --workspace --lib --tests --bins
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3 --lib --tests -- -D warnings
cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3
bash scripts/test_debug_fast.sh --doc-only --no-default-features
cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features --features deflate --lib --tests -p marbhttp-body
cargo test --no-default-features --features brotli --lib --tests -p marbhttp-body
cargo test --no-default-features --features zstd --lib --tests -p marbhttp-body
cargo test --no-default-features --features deflate --lib --tests -p marbhttp-body-secure
cargo test --no-default-features --features brotli --lib --tests -p marbhttp-body-secure
cargo test --no-default-features --features zstd --lib --tests -p marbhttp-body-secure
cargo clippy --no-deps -p marbhttp-h2 --features tokio-async --all-targets -- -D warnings
cargo test -p marbhttp-h2 --features tokio-async --lib --tests
cargo clippy --no-deps -p bench --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn --all-targets -- -D warnings
cargo test -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn --lib --tests
RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-scalar
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v2
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v3
RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-avx2-nobmi
RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2" cargo check -p marbhttp-header --all-targets --target-dir target/simd-avx512
RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --features simd-tier-override --tests --target-dir target/simd-override
bash scripts/miri_verify.sh --check-targets
sh -n .githooks/pre-commit .githooks/pre-push scripts/_compliance_common.sh
bash -n scripts/*.sh bench/verify/*.sh bench/competitors_ext/*.sh verification/antt/*.sh verification/rattle/*.sh
for s in bench/competitors_ext/test_*.sh; do bash "$s"; done
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
for f in $(git ls-files --cached --others --exclude-standard 'bench/competitors_ext/*.rs' 'bench/competitors_ext/**/*.rs'); do rustfmt --config-path rustfmt.toml --edition 2024 < "$f" | diff -u "$f" -; done
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir target/root-fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir target/root-fuzz --all-targets -- -D warnings
```

Optional pre-push checks (run automatically by `.githooks/pre-push` when the required tools are installed):

```bash
# Requires cmake, clang, perl, and go (BoringSSL build tools)
cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings
cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests
# Requires nightly toolchain with miri and rust-src components
bash scripts/miri_verify.sh --quick
# Requires cargo-kani (`142` total harnesses: `102` bench + `40` marbhttp-header; set `STRICT_KANI=1`)
cargo kani -p bench
cargo kani -p marbhttp-header
# Or via guardrails:
bash scripts/verify_guardrails.sh --verify-kani
# Requires standalone `antt` binary on PATH (see Formal Verification below)
antt check --no-cache verification/antt/src
```

## Formal Verification (Staged AnTT & Rattle)

Formal verification is intentionally decoupled from the 7-crate Cargo workspace and staged into two phases
(`123` tracked files in `verification/`, `118` scanned; `18` Rattle crates, `3,020` AnTT specs, `2,842`
`#[total]` kernels / `2,186` slice+loop, `4,940` verified Rust symbol citations, `65,456 / 121,251 = 53.98%`
`dedup_exec` >= `50%` per-domain ratchet, `9,344/9,344` live diff contracts via `antt_contracts_to_rust.py`, and
`244/244` `rattle_differential` tests):

- **Stage 1 — Standalone AnTT (`verification/antt/`)**: Build or locate the standalone `antt` CLI from
  `anthropics/rattle` (`antt/` crate) and verify all `21` `.antt` protocol models with zero open goals:
  ```bash
  bash verification/antt/setup_antt.sh
  antt check --no-cache verification/antt/src
  ```
- **Stage 2 — Cached Rattle Bazel Sidecar (`verification/rattle/`)**: Import a pre-built x86-64 Linux Rattle
  bootstrap artifact outside the git tree and compile/verify all `18` `.rt` crates with Bazelisk:
  ```bash
  bash verification/rattle/setup_rattle.sh --archive /path/to/rattle-x86_64-linux-bootstrap.tar.zst
  # Or point to an existing bootstrapped Rattle checkout:
  bash verification/rattle/setup_rattle.sh --rattle-dir /path/to/rattle
  ```
- **Rattle-vs-Rust differential test**:
  ```bash
  cargo test --release -p bench --test rattle_differential
  ```
- **Proof-shortcut prohibition**: `scripts/verify_guardrails.sh` (invoked by `.githooks/pre-commit`) strictly
  bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, and `axiom` (`"axioms"`) across all `.antt`,
  `.rt`, Bazel, `antt-project.json`, and `verification/` script files. Every `.rt` function must carry complete
  `requires` and `ensures` contracts.
- **Specification-drift prevention**: Every Stage 1 `.antt` theorem must cite its corresponding Rust module path
  and every `marbhttp-*/src/*.rs::Symbol` citation is verified live against HEAD.
- **Promotion gate**: Stage 1 `.antt` files are formal models only. Never claim Rust or `.rt` code parity, or
  mark a Rattle rewrite complete, until Stage 2 compiles the `.rt` implementation and passes full AnTT proof
  verification via `bazel build` with exit code `0`.

Optional official upstream corpora verification (downloads all `34` pinned fetches / `35` synchronized official
corpora — including `http2jp/hpack-test-case`, `httpwg/structured-field-tests`, WPT `urltestdata.json` /
`eventsource` / `cookies` / `cors` / `csp` / `fetch` / `websockets` / `compression-dictionary` / `urlpattern` /
`nosniff` / `content-length` / `content-type` / `stale-while-revalidate` / `content-disposition`, `qpackers/qifs`,
`narfindustries/http-garden`, `nodejs/llhttp`, `http-tests/cache-tests`, `kazu-yamamoto/h3spec`, RFC 9458 OHTTP,
RFC 9368 QUIC CVN, and RFC 9209 Proxy-Status — into a local cache without dirtying the git tree):

```bash
bash bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora
```

For performance-sensitive changes in `marbhttp-*`, save a local baseline before editing and compare after editing
using `competitors`, `allbench`, `bodybench`, `h2bench`, or `h3bench` (exit code `0` = pass, `1` = regression,
`2` = invalid args or baseline):

```bash
cargo run --release --bin competitors -p bench -- --save-baseline /tmp/competitors.json
cargo run --release --bin competitors -p bench -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin allbench -p bench -- --save-baseline /tmp/allbench.json
cargo run --release --bin allbench -p bench -- --compare-baseline /tmp/allbench.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin bodybench -p bench -- --save-baseline /tmp/bodybench.json
cargo run --release --bin bodybench -p bench -- --compare-baseline /tmp/bodybench.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin h2bench -p bench -- --save-baseline /tmp/h2bench.json
cargo run --release --bin h2bench -p bench -- --compare-baseline /tmp/h2bench.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin h3bench -p bench -- --save-baseline /tmp/h3bench.json
cargo run --release --bin h3bench -p bench -- --compare-baseline /tmp/h3bench.json --max-regression-pct 5.0 --min-delta-ns 1.5
```
