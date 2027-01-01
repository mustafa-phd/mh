# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh`.

## Invariants to Preserve

- **Exact crate layout**: keep the 7 workspace members (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 6 `marbhttp-*` library crates (optional `tokio-async` in `marbhttp-h2` and optional QUIC transport adapters in `marbhttp-h3` are opt-in and off by default).
- **`no_std` compatibility**: all 6 library crates must continue to compile with `--no-default-features`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`, and keep MSRV at Rust 1.89.
- **Structural guardrails** (blocking in `.githooks/pre-commit` via `scripts/verify_guardrails.sh`):
  - **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` (inner or outer) in `marbhttp-*` or `bench`.
  - **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across any of the 6 `marbhttp-*` library crates (keep tests in `tests/`).
  - **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`, and zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited cold/infallible sites.
  - **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, or `axiom` (`"axioms"`) in any `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, or `verification/` script.
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify `.github/workflows/instant-merge.yml` or add heavy CI jobs).

## Required Local Verification

Enable the versioned repository Git hooks once per clone (`.githooks/pre-commit` enforces the structural guardrails via `scripts/verify_guardrails.sh`—zero forbidden attributes, zero inline `#[cfg(test)]` in `marbhttp-*/src`, library `src/` panic-freedom, and zero formal proof shortcuts—plus locked workspace + fuzz metadata, workspace + tracked `.rs` (`check_rustfmt_tracked`) + fuzz formatting, split `no_std` `--lib --tests` Clippy across alloc-free HTTP/1.x, `--no-default-features --features alloc` across all 4 HTTP/1.x crates, and `alloc` HTTP/2 & HTTP/3 crates, and workspace + optional-feature + HTTP/3 (`std`) + fuzz Clippy; `.githooks/pre-push` runs debug workspace tests + parallel per-crate doctests, release `--lib --tests --bins` tests, `rfc_conformance`, `httpbin_mh` smoke/parity tests, `check_bytesink_bloat.sh`, `sec_diff`, `difffuzz`, `fuzz_all`, `proto_harness --self-test`, warning-free default + split `no_std`, `alloc` (HTTP/1.x + `marbhttp-h2`/`marbhttp-h3`), and `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` rustdoc checks, split `no_std` unit + parallel doc tests, `alloc` tests, single-codec `no_std` tests (`deflate`/`brotli`/`zstd`) for both `marbhttp-body` and `marbhttp-body-secure`, `marbhttp-h2 --features tokio-async` Clippy + tests, `bench --all-features` Clippy, unconditional `marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests, all 5 x86_64 SIMD tiers including non-BMI AVX2, AVX-512, and `simd-tier-override`, `aarch64` cross-check/QEMU NEON tests, `scripts/miri_verify.sh --check-targets`, optional Miri (`--quick`), optional Kani (`cargo kani -p bench` / `marbhttp-header`), optional tool-gated `marbhttp-h3 --features tokio-quiche` Clippy + tests when `cmake`/`clang`/`perl`/`go` are installed, optional `antt` and Rattle Bazel checks, offline competitor tests + `test_merge_report.py`, standalone competitor `rustfmt` (`bench/competitors_ext/**/*.rs`), and locked fuzz fmt + check + Clippy):

```bash
git config core.hooksPath .githooks
```

Run all of the following locally before opening or updating a PR (use `bash scripts/test_debug_fast.sh` as the primary fast debug test entry point—it runs workspace `--lib --tests --bins` plus parallel per-crate doctests in under 3s warm, and is shared by `.githooks/pre-push` and `bench/verify/run_security_verify.sh`):

```bash
bash scripts/verify_guardrails.sh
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
cargo run --release -p bench --bin proto_harness -- --self-test
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p marbhttp-h3 --features std,quinn-proto,quinn-proto-ring,quinn
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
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
sh -n .githooks/pre-commit .githooks/pre-push
bash -n scripts/*.sh bench/verify/*.sh bench/competitors_ext/*.sh verification/antt/*.sh verification/rattle/*.sh
for s in bench/competitors_ext/test_*.sh; do bash "$s"; done
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
for f in $(git ls-files --cached --others --exclude-standard 'bench/competitors_ext/*.rs' 'bench/competitors_ext/**/*.rs'); do rustfmt --config-path rustfmt.toml --edition 2024 < "$f" | diff -u "$f" -; done
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
```

Optional pre-push checks (run automatically by `.githooks/pre-push` when the required tools are installed):

```bash
# Requires cmake, clang, perl, and go (BoringSSL build tools)
cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings
cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests
# Requires nightly toolchain with miri and rust-src components
bash scripts/miri_verify.sh --quick
# Requires cargo-kani (`cargo install --locked kani-verifier && cargo kani setup`, or `STRICT_KANI=1`)
cargo kani -p bench
cargo kani -p marbhttp-header
# Or via guardrails:
bash scripts/verify_guardrails.sh --verify-kani
# Requires standalone `antt` binary on PATH (see Formal Verification below)
antt check --no-cache verification/antt/src
```

## Formal Verification (Staged AnTT & Rattle)

Formal verification is intentionally decoupled from the 7-crate Cargo workspace and staged into two phases so engineers can prove protocol invariants immediately without waiting for a 4–6 hour from-source Rattle compiler bootstrap:

- **Stage 1 — Standalone AnTT (`verification/antt/`)**: Build or locate the standalone `antt` CLI from `anthropics/rattle` (`antt/` crate) and verify all `.antt` protocol models with zero open goals:
  ```bash
  bash verification/antt/setup_antt.sh
  antt check --no-cache verification/antt/src
  ```
- **Stage 2 — Cached Rattle Bazel Sidecar (`verification/rattle/`)**: Import a pre-built x86-64 Linux Rattle bootstrap artifact outside the git tree and compile/verify `.rt` targets with Bazelisk:
  ```bash
  bash verification/rattle/setup_rattle.sh --archive /path/to/rattle-x86_64-linux-bootstrap.tar.zst
  # Or point to an existing bootstrapped Rattle checkout:
  bash verification/rattle/setup_rattle.sh --rattle-dir /path/to/rattle
  ```
- **Proof-shortcut prohibition**: `scripts/verify_guardrails.sh` (invoked by `.githooks/pre-commit`) strictly bans `unproved`, `proved = False`, `--unproved`, and `axiom` (`"axioms"`) across all `.antt`, `.rt`, Bazel, `antt-project.json`, and `verification/` script files. Every `.rt` function must carry complete `requires` and `ensures` contracts.
- **Specification-drift prevention**: Every Stage 1 `.antt` theorem must cite its corresponding Rust module path and track open Stage 2 `.rt` binding items.
- **Promotion gate**: Stage 1 `.antt` files are formal models only. Never claim Rust or `.rt` code parity, or mark a Rattle rewrite complete, until Stage 2 compiles the `.rt` implementation and passes full AnTT proof verification via `bazel build` with exit code `0`.

Optional official upstream corpora verification (downloads all `23` pinned fetches / `24` synchronized official corpora — including `http2jp/hpack-test-case`, `httpwg/structured-field-tests`, WPT `urltestdata.json` / `eventsource` / `cookies` / `cors` / `csp` / `fetch`, `qpackers/qifs`, `narfindustries/http-garden`, `nodejs/llhttp`, `http-tests/cache-tests`, `kazu-yamamoto/h3spec`, RFC 9458 OHTTP, and more — into a local cache without dirtying the git tree):

```bash
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora
```

For performance-sensitive changes in `marbhttp-*`, save a local baseline before editing and compare after editing using `competitors`, `allbench`, `bodybench`, `h2bench`, or `h3bench` (exit code `0` = pass, `1` = regression, `2` = invalid args or baseline):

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
