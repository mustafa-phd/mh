# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh`.

## Invariants to Preserve

- **Exact crate layout**: keep the 7 workspace members (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 6 `marbhttp-*` library crates.
- **`no_std` compatibility**: all 6 library crates must continue to compile with `--no-default-features`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`, and keep MSRV at Rust 1.89.
- **Structural guardrails** (blocking in `.githooks/pre-commit`):
  - **Production file-count cap**: at most 16 `.rs` files across `marbhttp-*/src`.
  - **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` (inner or outer) in `marbhttp-*` or `bench`.
  - **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across any of the 6 `marbhttp-*` library crates (keep tests in `tests/`).
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify `.github/workflows/instant-merge.yml` or add heavy CI jobs).

## Required Local Verification

Enable the versioned repository Git hooks once per clone (`.githooks/pre-commit` enforces the 3 structural guardrails—≤16 `marbhttp-*/src` `.rs` files, zero forbidden attributes, and zero inline `#[cfg(test)]` in `marbhttp-*/src`—plus workspace + fuzz formatting, 6-crate `no_std` check, and workspace + fuzz Clippy; `.githooks/pre-push` runs release tests, doc-tests, warning-free rustdoc, `no_std` tests, shell syntax checks, offline competitor tests, and fuzz check):

```bash
git config core.hooksPath .githooks
```

Run all of the following locally before opening or updating a PR:

```bash
cargo fmt --all -- --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
cargo test --release --workspace
cargo test --workspace --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo check --no-default-features -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features -p marbhttp-h2 -p marbhttp-h3
sh -n .githooks/pre-commit .githooks/pre-push
bash -n bench/competitors_ext/common.sh bench/competitors_ext/run_all.sh bench/competitors_ext/run_h2_h3.sh bench/competitors_ext/test_llhttp_sha256.sh bench/competitors_ext/test_picohttpparser_avx2_pin.sh bench/competitors_ext/test_h2_h3_competitors.sh
bash bench/competitors_ext/test_llhttp_sha256.sh
bash bench/competitors_ext/test_picohttpparser_avx2_pin.sh
bash bench/competitors_ext/test_h2_h3_competitors.sh
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets
cargo clippy --no-deps --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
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
