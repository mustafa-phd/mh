# Verification

Workspace crates: `marbhttp-header` (`RequestN<N>`, `Request = RequestN<48>`, `ResponseN<N>`, `Response = ResponseN<48>`), `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3` (plus `bench` harnesses and `marbhttp-header/fuzz`).
Baseline toolchains: stable rustc 1.89+ (MSRV) / 1.100.1, nightly rustc for Miri/ASan.
Zero memory errors and zero UB in every run below. No run reported
an AddressSanitizer error, a Miri UB error, or a test failure.

## Workspace Verification Matrix

| Crate | `no_std` (`--no-default-features`) | `clippy -D warnings` | `rustdoc` (`--doc` & `-D warnings`) | Miri (scalar/safe) | Differential / Fuzz / Bench |
|---|---|---|---|---|---|
| `marbhttp-header` | `check` + `test` | `--no-deps --all-targets` | `--doc` + `cargo doc` | Scalar/SWAR unit & integration filters below | `difffuzz`, `sec_diff`, `competitors`, `allbench` |
| `marbhttp-header-secure` | `check` + `test` (`#![forbid(unsafe_code)]`) | `--no-deps --all-targets` | `--doc` + `cargo doc` | Full crate (`cargo +nightly miri test -p marbhttp-header-secure`) | `sec_diff`, `competitors`, `allbench` |
| `marbhttp-body` | `check` + `test` (`#![forbid(unsafe_code)]`) | `--no-deps --all-targets` | `--doc` + `cargo doc` | Full crate (`cargo +nightly miri test -p marbhttp-body`) | `bodybench`, `competitors` |
| `marbhttp-body-secure` | `check` + `test` (`#![forbid(unsafe_code)]`) | `--no-deps --all-targets` | `--doc` + `cargo doc` | Full crate (`cargo +nightly miri test -p marbhttp-body-secure`) | `bodybench`, `competitors` |
| `marbhttp-h2` | `check` + `test` (`#![forbid(unsafe_code)]`) | `--no-deps --all-targets` | `--doc` + `cargo doc` | Full crate (`cargo +nightly miri test -p marbhttp-h2`) | `h2bench` |
| `marbhttp-h3` | `check` + `test` (`#![forbid(unsafe_code)]`) | `--no-deps --all-targets` | `--doc` + `cargo doc` | Full crate (`cargo +nightly miri test -p marbhttp-h3`) | `h3bench` |

## Normal tests + differential fuzz + security parity

- `cargo test --release --workspace` and `cargo test --workspace` (debug),
  `cargo test --workspace --doc`, and `--no-default-features` across all 6 library crates.
- `cargo run --release --bin difffuzz -p bench` (Normal vs reference oracle, 20000 random inputs):
  total=20000 agree=20000 unknown_diff=0.
- `cargo run --release --bin sec_diff -p bench` (fused Secure path vs standalone `marbhttp-header-secure` parity).
- `cargo run --release --bin h2bench -p bench` and `cargo run --release --bin h3bench -p bench`
  (HTTP/2 HPACK/frame/connection and HTTP/3 QPACK/frame/QUIC/connection benchmarks with `--save-baseline` / `--compare-baseline` regression gating).

## AddressSanitizer (native SIMD tiers, tail loads)

- `ASAN_OPTIONS=detect_leaks=0 RUSTFLAGS="-Zsanitizer=address -C target-cpu=native" cargo +nightly test --workspace`
  (debug, nightly):
  0 failed, 0 sanitizer reports across all 6 library crates.
- `difffuzz` under the same ASan flags: 20000/0, 0 sanitizer reports.
- Tail coverage: the boundary test parses exact-size (`to_vec()`,
  capacity == length) prefixes at 0, 1, 15, 16, 17, 31, 32, 33, 63,
  64, 65, 95, 96, 97, 127, 128, 129 through dispatch, scalar (SWAR),
  and secure paths; any read past the buffer end would hit the
  ASan redzone. None did.

## Miri (scalar/SWAR paths; SIMD tiers are Miri-incompatible)

Miri does not support AVX512/AVX2/SSE2/NEON intrinsics, so the SIMD
tiers in `marbhttp-header` cannot run under it; they are covered by ASan above (native).
Under Miri, feature detection returns false, so dispatch falls back
to the scalar/SWAR path, which is what these runs exercise. The other 5
library crates (`marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`,
`marbhttp-h2`, and `marbhttp-h3`) are `#![forbid(unsafe_code)]` and run their
full suites under Miri:

- `scripts/miri_verify.sh` (or `scripts/miri_verify.sh --quick` as run by `.githooks/pre-push`, plus `scripts/miri_verify.sh --check-targets` for stable target validation without nightly)
- `cargo +nightly miri test -p marbhttp-header-secure`
- `cargo +nightly miri test -p marbhttp-header --test suite -- span_syntax_methods_and_stale_reset`
  (generic caps, stale reset, syntax methods, and tchar checks)
- `cargo +nightly miri test -p marbhttp-header --test suite -- span_resume_request_response_and_headers`
  (resumable request/response parsing, cursor bounds, and headers, scalar path)
- `cargo +nightly miri test -p marbhttp-header --test suite -- request_response_and_config_matrix`
  (strict request + response whitespace and config tests, scalar path)
- `cargo +nightly miri test -p marbhttp-body`
- `cargo +nightly miri test -p marbhttp-body-secure`
- `cargo +nightly miri test -p marbhttp-h2`
- `cargo +nightly miri test -p marbhttp-h3`

## HTTP Garden: not run (no Docker on this machine)

`docker` is not installed here, and HTTP Garden needs Docker plus a
server harness. Substitute, run under both Miri and ASan: the secure
suite's standard request-smuggling vectors (duplicate Content-Length,
duplicate Transfer-Encoding, CL+TE, bare LF/CR, TE on HTTP/1.0,
non-chunked TE, underscore and obscured security names, Host
confusion, forged version, invalid UTF-8 target) — all rejected, 0
errors. A Garden run remains open work for a machine with Docker.

## Scope notes

- ASan ran with leak detection off: leaks are not UB, and Rust test
  binaries intentionally leak (statics, harness). The checked classes
  are out-of-bounds access, use-after-free, double-free, and overflow.
- ASan redzones catch reads past the allocation; reads inside a Vec's
  spare capacity are not flagged. The boundary and fuzz inputs are
  exact-size, so this gap does not apply to the tail proof above.
- Kani was not run in this round (not part of this order).

## Reproduce

Matches `.githooks/pre-commit` and `.githooks/pre-push`:

```bash
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo fmt --all -- --check
git ls-files --cached --others --exclude-standard '*.rs' | grep -v '^bench/competitors_ext/' | xargs rustfmt --config-path rustfmt.toml --edition 2024 --check
rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
bash scripts/test_debug_fast.sh
cargo test --release --workspace --lib --tests --bins
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --bin proto_harness -- --self-test
cargo check --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo check --no-default-features -p marbhttp-h2 -p marbhttp-h3
cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3
bash scripts/test_debug_fast.sh --doc-only --no-default-features
cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-scalar
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v2
RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir target/simd-v3
RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir target/simd-avx2-nobmi
RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2" cargo check -p marbhttp-header --all-targets --target-dir target/simd-avx512
bash scripts/miri_verify.sh --check-targets
sh -n .githooks/pre-commit .githooks/pre-push
bash -n scripts/miri_verify.sh scripts/test_debug_fast.sh bench/verify/check_bytesink_bloat.sh bench/verify/run_security_verify.sh bench/verify/fetch_official_corpora.sh bench/competitors_ext/common.sh bench/competitors_ext/run_all.sh bench/competitors_ext/run_h2_h3.sh bench/competitors_ext/test_llhttp_sha256.sh bench/competitors_ext/test_picohttpparser_avx2_pin.sh bench/competitors_ext/test_h2_h3_competitors.sh
bash bench/competitors_ext/test_llhttp_sha256.sh
bash bench/competitors_ext/test_picohttpparser_avx2_pin.sh
bash bench/competitors_ext/test_h2_h3_competitors.sh
python3 -B -m unittest bench/competitors_ext/test_merge_report.py
# Split no_std Clippy so H2/H3 `alloc` does not unify onto alloc-free HTTP/1.x crates
cargo clippy --no-deps --no-default-features -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features --features alloc -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --lib --tests -- -D warnings
cargo clippy --no-deps --no-default-features -p marbhttp-h2 -p marbhttp-h3 --lib --tests -- -D warnings
cargo clippy --no-deps --workspace --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --all-features --all-targets -- -D warnings
cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
```

- Optional HTTP/3 transport-adapter Clippy & tests (`quinn-proto` is pure Rust; `tokio-quiche` is run automatically by `.githooks/pre-push` when `cmake`, `clang`, `perl`, and `go` are installed): `cargo clippy --no-deps -p marbhttp-h3 --features quinn-proto --all-targets -- -D warnings`, `cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings`, and `cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests`

- Differential & security parity: `cargo run --release --bin difffuzz -p bench` and `cargo run --release --bin sec_diff -p bench`
- HTTP/2 & HTTP/3 benchmarks: `cargo run --release --bin h2bench -p bench` and `cargo run --release --bin h3bench -p bench`
- ASan (nightly): `ASAN_OPTIONS=detect_leaks=0 RUSTFLAGS="-Zsanitizer=address -C target-cpu=native" cargo +nightly test -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3`
- Miri (nightly, needs `miri` and `rust-src` components): `scripts/miri_verify.sh` (or per-crate `cargo +nightly miri test -p marbhttp-header-secure`, `cargo +nightly miri test -p marbhttp-body`, `cargo +nightly miri test -p marbhttp-body-secure`, `cargo +nightly miri test -p marbhttp-h2`, `cargo +nightly miri test -p marbhttp-h3`, and the `marbhttp-header --test suite` filters above).
