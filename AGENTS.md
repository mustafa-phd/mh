# AGENTS.md

Guardrails for contributors and automated coding agents working in `mustafa-phd/mh`.

## Invariants to Preserve

- **Exact crate layout**: keep the 5 workspace members (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `bench`) unchanged.
- **Zero third-party runtime dependencies** on the 4 `marbhttp-*` library crates.
- **`no_std` compatibility**: all 4 library crates must continue to compile with `--no-default-features`.
- **Safety & MSRV**: preserve `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure`, and keep MSRV at Rust 1.89.
- **Lightweight workflows**: keep `.github/workflows/` lightweight auto-merge only (do not modify `.github/workflows/instant-merge.yml` or add heavy CI jobs).

## Required Local Verification

Run all of the following locally before opening or updating a PR:

```bash
cargo test --release --workspace
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --all-targets -- -D warnings
```

For performance-sensitive changes in `marbhttp-*`, also run the relevant benchmark binaries in `bench` (`competitors`, `allbench`, `bodybench`) to confirm no regression.
