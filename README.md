# marbhttp (`mh`)

High-performance, zero-dependency HTTP/1.x head parsing, security validation, and body decoding workspace in Rust.

- **MSRV**: Rust 1.89 (AVX-512 intrinsics in `marbhttp-header` stabilized in 1.89)
- **`no_std`**: all 4 library crates support `--no-default-features` (`no_std`)
- **Zero third-party runtime dependencies** across all 4 library crates
- **`#![forbid(unsafe_code)]`** in `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure`

## Workspace Crates

| Crate | Role |
|---|---|
| `marbhttp-header` | HTTP/1.x head parser with SIMD tiers (AVX2, AVX-512, NEON, scalar) and strict + span APIs. |
| `marbhttp-header-secure` | Standalone secure HTTP/1.x head validation (framing, `Host`, request-target, `tchar`, limits). Zero dependencies. |
| `marbhttp-body` | Zero-copy Content-Length and chunked body decoder tightly coupled to `marbhttp-header` spans. |
| `marbhttp-body-secure` | Secure Content-Length, chunked, and trailer body decoder driven by `marbhttp-header-secure` outcomes. |
| `bench` | Workspace benchmark harnesses and competitor comparisons (not a published library crate). |

See each crate's `README.md` for API details and security contracts.

## Local Verification & Benchmarks

```bash
# Run full workspace test suite in release mode
cargo test --release --workspace

# Verify no_std compilation and unit tests across all 4 library crates
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure

# Run Clippy with zero warnings across all workspace crates and targets
cargo clippy --no-deps --workspace --all-targets -- -D warnings

# Run benchmarks
cargo run --release --bin competitors -p bench
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench

# Save and compare local JSON baselines (exits 0 on pass, 1 on regression, 2 on error)
cargo run --release --bin competitors -p bench -- --save-baseline /tmp/competitors.json
cargo run --release --bin competitors -p bench -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin allbench -p bench -- --save-baseline /tmp/allbench.json
cargo run --release --bin allbench -p bench -- --compare-baseline /tmp/allbench.json --max-regression-pct 5.0 --min-delta-ns 1.5
cargo run --release --bin bodybench -p bench -- --save-baseline /tmp/bodybench.json
cargo run --release --bin bodybench -p bench -- --compare-baseline /tmp/bodybench.json --max-regression-pct 5.0 --min-delta-ns 1.5
```
