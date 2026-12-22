# Verification (2026-10-27)

Tree: generic header cap (`FastRequestN<N>`, `FastRequest = FastRequestN<48>`).
Toolchains: stable rustc 1.99.0, nightly rustc 1.101.0 (2026-09-30) for Miri/ASan.
Zero memory errors and zero UB in every run below. No run reported
an AddressSanitizer error, a Miri UB error, or a test failure.

## Normal tests + differential fuzz

- `cargo test --release` and `cargo test` (debug), all four crates:
  marbhttp-header 172 + 263, marbhttp-header-secure 38,
  marbhttp-body 19, marbhttp-body-secure 17 = 509 passed, 0 failed.
- `difffuzz` (Normal vs reference oracle, 20000 random inputs):
  total=20000 agree=20000 unknown_diff=0.

## AddressSanitizer (native SIMD tiers, tail loads)

- `RUSTFLAGS="-Zsanitizer=address -C target-cpu=native" cargo test`
  (debug, nightly, `ASAN_OPTIONS=detect_leaks=0`):
  same 489 tests, 0 failed, 0 sanitizer reports.
- `difffuzz` under the same ASan flags: 20000/0, 0 sanitizer reports.
- Tail coverage: the boundary test parses exact-size (`to_vec()`,
  capacity == length) prefixes at 0, 1, 15, 16, 17, 31, 32, 33, 63,
  64, 65, 95, 96, 97, 127, 128, 129 through dispatch, scalar (SWAR),
  and secure paths; any read past the buffer end would hit the
  ASan redzone. None did.

## Miri (scalar/SWAR paths; SIMD tiers are Miri-incompatible)

Miri does not support AVX512/AVX2/SSE2/NEON intrinsics, so the SIMD
tiers cannot run under it; they are covered by ASan above (native).
Under Miri, feature detection returns false, so dispatch falls back
to the scalar/SWAR path, which is what these runs exercise.

- `cargo miri test -p marbhttp-header-secure`: 29 passed, 0 failed.
- `cargo miri test -p marbhttp-header fast_generic_cap_tests`: 9 passed.
- `cargo miri test -p marbhttp-header fast_boundary_tests`: 1 passed.
- `cargo miri test -p marbhttp-header whitespace` (strict request +
  response whitespace tests, scalar path): 12 passed.
- Total Miri: 51 passed, 0 UB errors.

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

- Normal: `RUSTFLAGS="-C target-cpu=native" cargo test --release -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure`
- ASan (nightly): `RUSTFLAGS="-Zsanitizer=address -C target-cpu=native" cargo test -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure` with `ASAN_OPTIONS=detect_leaks=0`
- Miri (nightly, needs the `rust-src` component): `cargo miri test --release -p marbhttp-header-secure`, then the three header filters above.
