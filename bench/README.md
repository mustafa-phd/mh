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

To benchmark `marbhttp` against all 10 elite HTTP/1.x parsers tracked in `مصادر.txt` (`httparse`, `ntex-httparse`, `http-range-header`, `picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`, `uWebSockets`, `hparse`, and `faf`) as well as pinned HTTP/2 (`nghttp2`, `ls-hpack`, `h2o`, `hyperium-h2` from `مصادر2.txt`) and HTTP/3 (`nghttp3`, `ls-qpack`, `quiche`, `hyperium-h3` from `مصادر3.txt`) competitors without adding native build dependencies to Cargo:

- **HTTP/2 (`run_h2_h3.sh --protocol h2`)**: HPACK decoding (`hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`), HPACK encoding (`hpack_encode_literal_huffman`, `hpack_encode_warm_dyn`), HPACK + RFC 9113 request validation (`hpack_validate`), frame & 9-byte frame-header decoding (`h2-frame-decode`, `frame_header_decode`), and end-to-end session parsing (`e2e_h2_conn`, `h2_stress_multistream`).
- **HTTP/3 (`run_h2_h3.sh --protocol h3`)**: QPACK decoding (`marb-h3-qpack-req-secure`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`), QPACK encoding (`qpack_encode_literal_huffman`, `qpack_encode_warm_dyn`), QPACK + RFC 9114 request validation (`qpack_validate`), frame & frame-header decoding (`marb-h3-frame-data-large`, `h3_frame_header_decode`), QUIC varint & packet-header parsing (`quic_varint_decode`, `quic_initial_header_decode`, `quic_short_header_decode`), and end-to-end connection parsing (`e2e_h3_conn`).

### H2/H3 Fairness & Parity Notes
- **Native CPU parity**: `run_h2_h3.sh` builds `h2bench`, `h3bench`, and standalone Rust competitors with `-C target-cpu=native` to match C competitors compiled with `-O3 -march=native`.
- **Pure codec vs. validated rows**: `hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`, `hpack_encode_*`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`, and `qpack_encode_*` measure pure codec throughput across `marbhttp` and external competitors. `hpack_validate`, `qpack_validate`, and `marb-h3-qpack-req-secure` additionally run `marbhttp-header-secure` RFC 9113/9114 request validation (note: `hpack_validate` and `qpack_validate` are `marbhttp`-only rows not exported to external codec harnesses, while `marb-h3-qpack-req-secure` exports the 12-header QPACK block so external QPACK decoders can be timed on the same wire bytes).
- **Frame decoding vs. session APIs**: On `h2-frame-decode`, `marb-h2`, `h2o`, and `hyperium-h2` run stateless frame-level decoding (`HEADERS`+`DATA`+`SETTINGS`+`WINDOW_UPDATE` without HPACK inflation), whereas `nghttp2` exposes no standalone frame-only API and therefore runs `nghttp2_session_mem_recv2` (including HPACK inflation and session state). Similarly, on `marb-h3-frame-data-large`, `marb-h3`, `quiche`, and `hyperium-h3` run stateless frame demuxing (including GREASE frames), whereas `nghttp3` feeds `nghttp3_conn_read_stream2`.
- **Stateless-only & offline skips**: `quiche` (`skipped:no_dynamic_table`) and `hyperium-h3` (`skipped:stateless_only`) explicitly mark unsupported dynamic-table QPACK rows. Under `--offline`, missing cached sources or Cargo dependencies emit structured `skipped:offline_cache_missing` rows without performing network access.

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
