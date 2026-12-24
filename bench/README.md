# `bench` — marbhttp Benchmark Suite

Workspace benchmark binaries for `marbhttp` (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`).

## Built-in Rust Benchmarks

```bash
# Head-to-head against published Rust competitors (httparse, ntex-httparse, http-range-header)
cargo run --release --bin competitors -p bench

# Additional internal benches
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench
cargo run --release --bin h2bench -p bench -- --json
cargo run --release --bin h3bench -p bench -- --tsv
```

`competitors` also supports:
- `--export-payloads <dir>`: writes the exact 8 HTTP/1.x request head payloads (`head_*.bin`), 2 trailer-free chunked payloads (`chunk_small.bin`, `chunk_large.bin`), and `manifest.tsv` to `<dir>`.
- `--tsv`: emits structured TSV rows instead of Markdown tables.

`h2bench` and `h3bench` both support `--tsv`, `--json`, `--export-payloads <dir>`, `--save-baseline <path>`, `--compare-baseline <path>`, `--max-regression-pct <f64>`, `--min-delta-ns <f64>`, and `--gate-all` regression gating, using the same 30ms warmup + 5 rounds x 60ms (64-call inner batching) methodology as external harnesses.

## Opt-in Multi-Language Competitor Runner (`bench/competitors_ext/`)

To benchmark `marbhttp` against all 10 elite HTTP/1.x parsers tracked in `مصادر.txt` (`httparse`, `ntex-httparse`, `http-range-header`, `picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`, `uWebSockets`, `hparse`, and `faf`) as well as pinned HTTP/2 (`nghttp2`, `ls-hpack`, `h2o`, `hyperium-h2`, `ntex-h2`, `xitca-web` from `مصادر2.txt`) and HTTP/3/QUIC (`nghttp3`, `ls-qpack`, `quiche`, `hyperium-h3`, `h2o-h3`, `quicly`, `ngtcp2`, `lsquic`, `quinn`, `s2n-quic` from `مصادر3.txt`) competitors without adding native build dependencies to Cargo:

- **HTTP/2 (`run_h2_h3.sh --protocol h2`)**: HPACK decoding (`hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`), HPACK encoding (`hpack_encode_literal_huffman`, `hpack_encode_warm_dyn`), HPACK + RFC 9113 request validation (`hpack_validate`), frame & 9-byte frame-header decoding/encoding (`h2-frame-decode`, `frame_header_decode`, `frame_header_encode`), and end-to-end session parsing (`e2e_h2_conn`, `h2_stress_multistream`).
- **HTTP/3 (`run_h2_h3.sh --protocol h3`)**: QPACK decoding (`qpack_req_secure_raw`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`), QPACK encoding (`qpack_encode_literal_huffman`, `qpack_encode_warm_dyn`), QPACK + RFC 9114 request validation (`marb-h3-qpack-req-secure`, `qpack_validate`), frame & frame-header decoding (`marb-h3-frame-data-large`, `h3_frame_header_decode`), multi-width QUIC varint & packet-header parsing (`quic_varint_decode`, `quic_initial_header_decode`, `quic_short_header_decode`), and end-to-end connection parsing (`e2e_h3_conn`, `h3_stress_multistream`).

### Fairness & Parity Notes
- **Native CPU parity**: Both `run_all.sh` (HTTP/1.x `competitors` + `faf`) and `run_h2_h3.sh` (`h2bench`, `h3bench`, and standalone Rust competitors) compile Rust binaries with `-C target-cpu=native` in isolated `CARGO_TARGET_DIR`s (with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`) to match C/C++/Zig competitors compiled with `-O3 -march=native` / `-OReleaseFast -mcpu=native`.
- **Range request vs. value separation**: `competitors` and `merge_report.py` report 134B full-request Range parsing (`range-req`, `marb-norm+range` 1.00x baseline vs `marb-lazy+range` and `httparse+range`) separately from 31B header-value-only Range parsing (`range-val`, `marb-range` 1.00x baseline vs `http-range-header`).
- **Pure codec vs. validated rows**: `hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`, `hpack_encode_*`, `qpack_req_secure_raw`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`, and `qpack_encode_*` measure pure codec throughput across `marbhttp` and external competitors (`kind = "h2"` / `"h3"`). Validated rows (`hpack_validate`, `qpack_validate`, `marb-h3-qpack-req-secure`) are exported as `"h2-validate"` / `"h3-validate"` so only RFC 9113/9114 validating harnesses (`marb-h2`, `nghttp2`, `hyperium-h2`, `ntex-h2`, `xitca-web` for H2; `marb-h3` and `h2o-h3` for H3) are compared head-to-head.
- **Frame decoding vs. session APIs**: On `h2-frame-decode` and `frame_header_encode`, `marb-h2`, `h2o`, `hyperium-h2`, `ntex-h2`, and `xitca-web` run stateless frame-level APIs (`nghttp2` is excluded from stateless `h2-frame-decode` and runs `e2e_h2_conn` and `h2_stress_multistream` with matching 256/64-iteration connection-reset cadences). Similarly, on `marb-h3-frame-data-large`, `marb-h3`, `quiche`, `hyperium-h3`, and `h2o-h3` (`h2o_http3_read_frame`) run stateless frame demuxing, whereas `nghttp3` (`nghttp3_conn_read_stream2`) is restricted to `e2e_h3_conn`.
- **Stateless-only & offline skips**: `quiche` (`skipped:no_dynamic_table`), `hyperium-h3` (`skipped:stateless_only`), and `h2o` (`skipped:framed_request_only`) explicitly mark unsupported rows. Under `--offline`, missing cached sources or Cargo dependencies emit structured `skipped:offline_cache_missing` rows without performing network access.

```bash
# Full HTTP/1.x run (fetches pinned sources into gitignored target/competitors-cache/)
./bench/competitors_ext/run_all.sh

# Filter to a subset of external competitors
./bench/competitors_ext/run_all.sh --only picohttpparser,picohttpparser-avx2,llhttp

# Reuse cached sources completely offline after an initial fetch
./bench/competitors_ext/run_all.sh --offline

# HTTP/2 and HTTP/3 head-to-head runner
./bench/competitors_ext/run_h2_h3.sh --protocol all --offline
```

### Toolchain Notes
- **C harnesses** (`picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`): requires `gcc` or `clang` (`-O3 -march=native`). `llhttp` uses its pinned pre-generated C release archive (no Node.js required).
- **C++20 harness** (`uWebSockets`): requires `g++` or `clang++` with `-std=c++20`.
- **Zig harness** (`hparse`): `nikneym/hparse` is implemented in Zig; requires `zig` (`>= 0.15`). If `zig` is not installed, `run_all.sh` logs a clear diagnostic and skips `hparse` while running all other competitors.
- **Rust harness** (`faf`): standalone crate excluded from the root Cargo workspace, built inside `target/competitors-cache/` using the sparse-checked-out `frameworks/Rust/faf` + `errantmind/faf` SSE4.2 parser.
- All fetched sources, build outputs, and intermediate TSVs stay inside gitignored `target/competitors-cache/` so `git status` remains clean.

## RFC Conformance, Smuggling/Differential Fuzzing & Local Security Verification

`bench` includes deterministic RFC conformance, HTTP smuggling/desync differential verification, and grammar-aware differential fuzzing binaries that exercise all 6 `marbhttp-*` crates without modifying library dependencies:

```bash
# Deterministic RFC 9110/9111/9112/9113/9114/3986/9651 conformance suite
# (h1spec/Http11Probe, h2spec + RFC 7541 hpack-test-case, h3spec + QPACK/QUIC varints,
#  URI/authority differential edge cases, RFC 9651/9218 Priority & Cache-Control)
cargo run --release -p bench --bin rfc_conformance

# Smuggling/desync differential corpus
# (HTTP Garden, PortSwigger CL.TE/TE.CL/TE.TE/H2.CL/H2.TE/CRLF, FRAMESHIFTER,
#  T-Reqs/HDiff, h2csmuggler, http-desync-guardian, QuicDrawH3/QUIC-Fuzz)
cargo run --release -p bench --bin sec_diff

# ABNF grammar-aware structured differential fuzzer across all parsers & codecs
cargo run --release -p bench --bin difffuzz -- --iters 5000

# All-in-one local verification runner (runs tests, rfc_conformance, sec_diff, difffuzz,
# and auto-detects Miri, libFuzzer+ASan/UBSan, and Kani)
bash bench/verify/run_security_verify.sh
```

### Optional Local UB / Sanitizer / Formal Verification Invocations

- **Miri (Undefined Behavior check on pure-safe / `no_std` scalar paths)**:
  ```bash
  rustup toolchain install nightly --component miri
  for pkg in marbhttp-header-secure marbhttp-body marbhttp-body-secure marbhttp-h2 marbhttp-h3; do
      cargo +nightly miri test --no-default-features --lib -p "$pkg"
  done
  ```
- **libFuzzer + ASan/UBSan**:
  ```bash
  rustup toolchain install nightly
  cargo install cargo-fuzz
  RUSTFLAGS="-Zsanitizer=address,undefined" \
      cargo +nightly fuzz run --fuzz-dir marbhttp-header/fuzz fuzz_all -- -max_total_time=60
  ```
- **Kani (bounded model checking / formal verification)**:
  ```bash
  cargo install --locked kani-verifier && cargo kani setup
  cargo kani -p marbhttp-header-secure
  ```

