# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh`.

## Invariants to Preserve

- **Exact crate layout**: keep the 5 workspace members (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 4 `marbhttp-*` library crates.
- **`no_std` compatibility**: all 4 library crates must continue to compile with `--no-default-features`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure`, and keep MSRV at Rust 1.89.
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify `.github/workflows/instant-merge.yml` or add heavy CI jobs).

## Required Local Verification

Enable the versioned repository Git hooks once per clone (`.githooks/pre-commit` runs formatting, `no_std` check, and Clippy; `.githooks/pre-push` runs release tests and doc-tests):

```bash
git config core.hooksPath .githooks
```

Run all of the following locally before opening or updating a PR:

```bash
cargo fmt --all -- --check
cargo test --release --workspace
cargo test --workspace --doc
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo clippy --no-deps --workspace --all-targets -- -D warnings
```

For performance-sensitive changes in `marbhttp-*`, save a local baseline before editing and compare after editing using `competitors`, `allbench`, or `bodybench` (exit code `0` = pass, `1` = regression, `2` = invalid args or baseline):

```bash
cargo run --release --bin competitors -p bench -- --save-baseline /tmp/competitors.json
cargo run --release --bin competitors -p bench -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin allbench -p bench -- --save-baseline /tmp/allbench.json
cargo run --release --bin allbench -p bench -- --compare-baseline /tmp/allbench.json --max-regression-pct 5.0 --min-delta-ns 1.5

cargo run --release --bin bodybench -p bench -- --save-baseline /tmp/bodybench.json
cargo run --release --bin bodybench -p bench -- --compare-baseline /tmp/bodybench.json --max-regression-pct 5.0 --min-delta-ns 1.5
```
