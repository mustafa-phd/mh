# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh`.

## Invariants to Preserve

- **Exact crate layout**: keep the 7 workspace members (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 6 `marbhttp-*` library crates.
- **`no_std` compatibility**: all 6 library crates must continue to compile with `--no-default-features`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`, and keep MSRV at Rust 1.89.
- **Structural guardrails** (blocking in `.githooks/pre-commit`):
  - **Zero forbidden attributes**: no `#[allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` (inner or outer) in `marbhttp-*` or `bench`.
  - **Zero inline `#[cfg(test)]` modules**: no inline `#[cfg(*test*)]` blocks in `src/` across any of the 6 `marbhttp-*` library crates (keep tests in `tests/`).
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify `.github/workflows/instant-merge.yml` or add heavy CI jobs).

## Required Local Verification

Enable the versioned repository Git hooks once per clone (`.githooks/pre-commit` enforces the structural guardrails—zero forbidden attributes and zero inline `#[cfg(test)]` in `marbhttp-*/src`—plus locked workspace + fuzz metadata, workspace + fuzz formatting, split `no_std` Clippy across alloc-free HTTP/1.x and `alloc` HTTP/2 & HTTP/3 crates, and workspace + optional-feature + HTTP/3 + fuzz Clippy; `.githooks/pre-push` runs debug workspace tests + doctests, release tests, `rfc_conformance`, `sec_diff`, `difffuzz`, `proto_harness --self-test`, warning-free rustdoc, split `no_std` unit + doc tests, `alloc` tests, all 5 x86_64 SIMD tiers including non-BMI AVX2 and AVX-512, optional Miri, shell syntax checks, offline competitor tests, and locked fuzz fmt + check):

```bash
git config core.hooksPath .githooks
```

Run all of the following locally before opening or updating a PR:

```bash
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo fmt --all -- --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
cargo test --workspace --lib --tests --bins
cargo test --workspace --doc
cargo test --release --workspace
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin proto_harness -- --self-test
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib -- -D warnings
cargo clippy --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3 --lib -- -D warnings
cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features --doc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features --doc -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-scalar
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v2
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v3
RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-avx2-nobmi
RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx2" cargo check -p marbhttp-header --all-targets --target-dir target/simd-avx512
sh -n .githooks/pre-commit .githooks/pre-push
bash -n bench/verify/run_security_verify.sh bench/verify/fetch_official_corpora.sh bench/competitors_ext/common.sh bench/competitors_ext/run_all.sh bench/competitors_ext/run_h2_h3.sh bench/competitors_ext/test_llhttp_sha256.sh bench/competitors_ext/test_picohttpparser_avx2_pin.sh bench/competitors_ext/test_h2_h3_competitors.sh
bash bench/competitors_ext/test_llhttp_sha256.sh
bash bench/competitors_ext/test_picohttpparser_avx2_pin.sh
bash bench/competitors_ext/test_h2_h3_competitors.sh
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
```

Optional official upstream corpora verification (downloads pinned `http2jp/hpack-test-case`, `httpwg/structured-field-tests`, WPT `urltestdata.json`, `qpackers/qifs`, `narfindustries/http-garden`, `nodejs/llhttp`, WPT `eventsource`, and `kazu-yamamoto/h3spec` into a local cache without dirtying the git tree):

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
