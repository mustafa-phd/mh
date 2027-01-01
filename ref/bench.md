# `bench` — Technical Reference

`bench/` (`publish = false`, **130** tracked files at `origin/main` `4c3ea97`) is the workspace benchmarking, competitor comparison, RFC conformance, differential security fuzzing, loopback harness, `httpbin_mh` parity server, and Kani bounded model-checking crate for `mustafa-phd/mh`.

- **Crate manifest**: `bench/Cargo.toml:1-43` (feature `h3-quic = ["marbhttp-h3/quinn", "dep:quinn", "dep:tokio"]` at `bench/Cargo.toml:18-22` — **zero `rcgen` dependency**; self-signed TLS 1.3 certificates are generated via pure-Rust DER in `bench/src/loopback.rs::quic_tls`).
- **Crate root**: `bench/src/lib.rs:1-1539`.
- **Dependencies**: All 6 `marbhttp-*` workspace crates plus competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `pest_derive`, `chumsky`) and optional `quinn` (`0.11`, `runtime-tokio`, `rustls-ring`) + `tokio` (`1`) behind `h3-quic`.

---

## Part 1: Complete Tracked File Inventory (130 Files)

### 1.1 Crate Root, Build Script, Examples & Integration Tests (8 Files)

| Exact Relative Path | Lines | Purpose & Key Symbols |
|---|---|---|
| `bench/Cargo.toml:1-43` | 43 | `publish = false`, `h3-quic` feature (`marbhttp-h3/quinn`, `dep:quinn`, `dep:tokio` — no `rcgen`), `unexpected_cfgs` `check-cfg=['cfg(kani)']` (`L42-43`) |
| `bench/README.md:1-135` | 135 | Benchmark & conformance runner usage guide |
| `bench/build.rs:1-707` | 707 | Translates all 18 `verification/rattle/*/src/lib.rt` crates directly into `$OUT_DIR/rattle_models.rs` |
| `bench/examples/bytesink_1sink.rs:1-7` | 7 | Single-sink `ByteSink` baseline binary-size probe |
| `bench/examples/bytesink_3sinks.rs:1-20` | 20 | Multi-sink `ByteSink` monomorphization bloat probe |
| `bench/tests/httpbin_mh_smoke.rs:1-342` | 342 | End-to-end smoke integration tests for `httpbin_mh` routes & semantics |
| `bench/tests/httpbin_mh_parity.rs:1-1395` | 1,395 | Comprehensive `httpbin` upstream parity (`505+505` corpus parity & p95/PSS reporting) |
| `bench/tests/rattle_differential.rs:1-5155` | 5,155 | Differential parity suite: all `18` Stage 2 Rattle crates (`847/847` kernels, `48` `#[test]` suites) vs live `marbhttp-*` |

### 1.2 Library Modules & `httpbin_mh` Server (`bench/src/`, 28 Files)

| Exact Relative Path | Lines | Purpose & Line-Level Breakdown |
|---|---|---|
| `bench/src/lib.rs:1-1539` | 1,539 | Shared harness core: `rattle_models` (`L21`), `zstd_fixtures` (`L26`), `run_codec_all`/`encode_codec_vec` (`L173-188`), `TimingSpec`/`BaselineGate`/`TableRunner` (`L278-348`), CLI flag parsers (`L480-600`), shared JSON serializer/parser (`format_json`, `push_json_str`, `JVal`, `write_json_str_array`, `parse_json_value`/`parse_json_bytes`, `L766-1008`), hex & base64 helpers (`L1011-1054`), and `proc_metrics` re-export (`L1071-1079`) |
| `bench/src/diff_oracle.rs:1-4592` | 4,592 | Differential security oracle across 10 modes (`Request`, `Response`, `Chunked`, `Body`, `URI`, `Range`, `Cond`, `HeaderMap`, `H2`, `H3`) |
| `bench/src/loopback.rs:1-1112` | 1,112 | Deterministic loopback HTTP/1.1, h2c, UDP H3/WebTransport, `HttpbinLoopback`/`HttpbinTestServer` (`L50-136`), `MemQuicTransport` (`L269-315`), and pure-Rust DER `quic_tls` (`build_server_config`, `build_pinned_client_config`, `build_interop_client_config`, zero `rcgen`) |
| `bench/src/timing.rs:1-96` | 96 | Standardized `EXT_WARMUP`, `EXT_ROUND`, `EXT_ROUNDS`, `EXT_BATCH`, `TSV_HEADER`, `print_tsv_row` |
| `bench/src/parser_competitors.rs:1-486` | 486 | `nom`, `winnow`, `pest` (`http1_request.pest`), `chumsky` HTTP/1.1, URI & Range competitor parsers |
| `bench/src/http1_request.pest:1-41` | 41 | Pest PEG grammar for HTTP/1.1 competitor benchmark |
| `bench/src/bytesink_mono.rs:1-143` | 143 | `ByteSink` code-size / monomorphization measurement helpers |
| `bench/src/kani_proofs.rs:1-2190` | 2,190 | `69` `kani_harness!` bounded model-checking proofs + non-Kani `fuzz_all` replay hooks + `kani_proof_helpers_smoke_test` |
| `bench/src/stateful_fuzz.rs:1-1498` | 1,498 | Unified stateful H2/H3/QUIC/WebTransport fuzzer (shared with `fuzz/fuzz_targets/fuzz_stateful_*.rs` & `fuzz_all`) |
| `bench/src/httpbin_mh/mod.rs:1-2239` | 2,239 | Non-blocking `httpbin_mh` HTTP/1.1 server: O(1) epoll slab, `SO_REUSEPORT`, `ConnState`, date cache, cached `/bytes`, non-spinning `/drip` |
| `bench/src/httpbin_mh/handlers.rs:1-2456` | 2,456 | Route dispatch (`/get`, `/post`, `/headers`, `/gzip`, `/brotli`, `/zstd`, `/cookies`, `/cache`, etc.) |
| `bench/src/httpbin_mh/parity.rs:1-1063` | 1,063 | Extended `httpbin` parity routes, auth/redirect/stream/drip/status edge cases |
| `bench/src/httpbin_mh/json.rs:1-850` | 850 | Zero-dep deterministic JSON serializer for `httpbin_mh` responses |
| `bench/src/httpbin_mh/kqueue.rs:1-456` | 456 | BSD/macOS `kqueue` non-blocking event-loop backend for `httpbin_mh` |
| `bench/src/httpbin_mh/mt19937.rs:1-307` | 307 | Python-compatible MT19937 PRNG for deterministic `/bytes` & `/stream-bytes` parity |
| `bench/src/httpbin_mh/assets.rs:1-30` | 30 | Embedded static asset registry for `/html`, `/xml`, `/json`, `/image/*`, `/robots.txt`, `/spec.json` |
| `bench/src/httpbin_mh/assets/*` (12 files) | 4,578 tot | Static fixtures: `forms_post.html` (29), `index_swagger.html` (210), `jackal.jpg` (168), `legacy.html` (409), `moby.html` (14), `pig_icon.png` (37), `sample.json` (21), `sample.xml` (24), `spec.json` (3,332), `svg_logo.svg` (259), `utf8_demo.txt` (220), `wolf_1.webp` (63) |

### 1.3 Binaries (`bench/src/bin/`, 13 Files)

| Exact Relative Path | Lines | Focus & Key Capabilities |
|---|---|---|
| `bench/src/bin/allbench.rs:1-22` | 22 | Core HTTP/1.1 head parsing comparison (`marb` normal/secure/lazy/lazy_host/checked vs `httparse`, `ALL_SPEC`) |
| `bench/src/bin/competitors.rs:1-169` | 169 | Full Rust parser shootout (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky`; TSV + manifest export) |
| `bench/src/bin/bodybench.rs:1-265` | 265 | Body framing (`ClDecoder`, `ChunkedDecoder`, `InPlaceChunkedDecoder`, `CloseDelimitedDecoder`, `BodyDecoder`, secure chunked) & codecs (`Deflate`/`Zlib`/`Gzip`/`Brotli`/`Zstd`) |
| `bench/src/bin/framingbench.rs:1-389` | 389 | Vectored `IoSlice` & framing/checked-lookup microbenchmarks across HTTP/1.x, HTTP/2, and HTTP/3 |
| `bench/src/bin/h2bench.rs:1-409` | 409 | HTTP/2 framing, HPACK encode/decode, `validate_h2_request`, `H2Connection`, `STRESS_RESET_ITERS`, `VARIED_N` |
| `bench/src/bin/h3bench.rs:1-248` | 248 | HTTP/3 framing, QPACK encode/decode, QUIC varint/packet header, `H3Connection` & `H3TransportDriver` |
| `bench/src/bin/e2e_bench.rs:1-1486` | 1,486 | End-to-end loopback HTTP/1.1, HTTP/2, HTTP/3/QUIC & Pingora 0.9 throughput/tail-latency benchmark (supports `--save-baseline`/`--compare-baseline` & PMU gates) |
| `bench/src/bin/httpbin_mh.rs:1-7` | 7 | Full-parity `httpbin` HTTP/1.1 server binary (`BIND`, default `127.0.0.1:8080`) |
| `bench/src/bin/rfc_conformance.rs:1-2871` | 2,871 | Built-in RFC 9110/9111/9112/9113/9114/3986/9421/9530/9651 suites + all `13` synchronized official upstream corpora (`L768-2613`) + loopback TCP H1/h2c + live UDP H3/WT + truthful `--json` compliance reporting (`L52-217`) |
| `bench/src/bin/sec_diff.rs:1-324` | 324 | Differential security oracle (request/response/body/H2/H3/URI/Range/HeaderMap/cond monotonicity & smuggling) |
| `bench/src/bin/difffuzz.rs:1-399` | 399 | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` |
| `bench/src/bin/fuzz_all.rs:1-129` | 129 | Delegates token-aware & stateful H2/H3/QUIC/WT fuzzing to `bench::stateful_fuzz` + replays all `69` `bench::kani_proofs` harnesses |
| `bench/src/bin/proto_harness.rs:1-934` | 934 | `--self-test`, `--stdin`, `--tcp-server`, `--h2-tcp-server` (`h2spec`), `--h3-udp-server`, `--h3-quic-server`/`--h3-quic-client`/`--quic-interop-endpoint` (`L474-798`, behind `--features h3-quic`), `--emit-qlog`, `--emit-h3i-qlog`, `--dump-grammar-seeds` |

### 1.4 Verification Scripts, Rattle Benchmark & External Competitor Harnesses (81 Files)

- **`bench/verify/` (5 files)**:
  - `bench/verify/run_security_verify.sh:1-1697` — End-to-end local security, conformance, `h2spec`/`h3spec`/`h3i`/`quic-interop-runner`/`ls-qpack` (`interop-decode`), Miri, Kani, Valgrind, CBMC, AnTT, `--self-test`, and truthful RFC/CWE/OWASP ASVS 5.0/NIST/ISO 29119 `--json` reporting (`L226-349`).
  - `bench/verify/fetch_official_corpora.sh:1-420` — Downloads and cryptographically verifies all `12` pinned upstream corpora (`13` suites) into user-owned cache (`L368-409`).
  - `bench/verify/check_bytesink_bloat.sh:1-120` — Verifies `ByteSink` monomorphization `.text` size limits (`bytesink_1sink` vs `bytesink_3sinks`).
  - `bench/verify/c_abi_oracle.c:1-218` — C11 wire-invariant & CBMC oracle (`cbmc_harness_quic_varint`, `cbmc_harness_h1_request_head`).
  - `bench/verify/http_grammar.abnf:1-87` — RFC 9110/9112 ABNF grammar reference.
- **`bench/rattle-benchmark/` (13 files)**:
  - `LICENSE` (41), `README.md` (98), `corpus.jsonl` (505), `corpus-holdout.jsonl` (505), `test_httpbin.py` (1,725), `tools/{bench.py (509), builds.py (245), judge.py (293), proofs.sh (159), results.py (106), run_tests.py (75), tail.py (207), test_tools.py (367)}`.
- **`bench/competitors_ext/` (63 files)**:
  - **Root runners & manifests (7)**: `common.sh` (215), `sources.json` (331), `merge_report.py` (446), `run_all.sh` (227), `run_codecs.sh` (205), `run_e2e.sh` (446), `run_h2_h3.sh` (816).
  - **Offline test scripts (7, run by `.githooks/pre-push`)**: `test_codecs_harness.sh` (336), `test_e2e_harness.sh` (348), `test_h2_h3_competitors.sh` (648), `test_hparse_timing_contract.sh` (119), `test_llhttp_sha256.sh` (89), `test_picohttpparser_avx2_pin.sh` (109), `test_merge_report.py` (450).
  - **Shared competitor helpers (`bench/competitors_ext/common/`, 6)**: `bench_common.h` (412), `e2e_common.rs` (343), `h2_harness.rs` (169), `h3_harness.rs` (60), `lsxpack_common.h` (33), `proc_metrics.rs` (70).
  - **26 competitor subdirs (43 files)**: `codecs/{Cargo.toml, Cargo.lock, c_brotli_bench.c, src/main.rs}`, `e2e_servers/{Cargo.toml, Cargo.lock, src/h2c.rs, src/main.rs}`, `quiche_e2e/{Cargo.toml, Cargo.lock, src/main.rs}`, `uWebSockets/{bench.cpp, e2e_server.cpp}`, `h2o/bench.c`, `h2o-h3/bench.c`, `h3/bench.c`, `hparse/main.zig`, `llhttp/bench.c`, `ls-hpack/bench.c`, `ls-qpack/bench.c`, `lsquic/bench.c`, `msquic/bench.c`, `nghttp2/bench.c`, `nghttp3/bench.c`, `ngtcp2/bench.c`, `picohttpparser/bench.c`, `quicly/bench.c`, and Rust harnesses (`faf`, `hyperium-h2`, `hyperium-h3`, `ntex-h2`, `quiche`, `quinn`, `s2n-quic`, `xitca-web`, each `Cargo.toml` + `src/main.rs`).

### 1.5 Fuzz Crate Consumers of `bench`
Both standalone libFuzzer crates (`fuzz/` with `9` targets and `marbhttp-header/fuzz/` with `1` target — see `ref/root-and-config.md`) consume `bench::stateful_fuzz` and `bench::diff_oracle` directly without duplicating fuzz driver logic.

---

## Part 2: Methodology & Baseline Gates

- Always compile benchmarks in `--release` with native SIMD enabled:
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo run --release -p bench --bin <bin_name>
  ```
- **Regression gating (`BaselineGate`, `bench/src/lib.rs:313-347`)**: `allbench`, `competitors`, `bodybench`, `framingbench`, `h2bench`, `h3bench`, and `e2e_bench` support `--save-baseline <path>` and `--compare-baseline <path> --max-regression-pct <pct> --min-delta-ns <ns>` (exit codes: `0` = pass, `1` = regression, `2` = invalid CLI args/baseline).
- `bench::timing` (`bench/src/timing.rs:1-96`) standardizes warmup, round duration, round count, batch sizing, and `TSV_HEADER` output so `bench/competitors_ext/merge_report.py` merges external C/C++/Zig/Rust harnesses directly with Rust benchmark rows.

---

## Part 3: Deduplicated Helpers & Remaining Duplication Audit

### Deduplicated Shared Helpers (Verified on `4c3ea97`)
1. **`bench/competitors_ext/common/proc_metrics.rs:1-70`**: Single source of truth for `read_proc_rss_kib`, `read_proc_pss_kib`, and `percentile_us`, included via `#[path = ...]` in `bench/src/lib.rs:1071-1079`, `bench/competitors_ext/common/e2e_common.rs:96-98`, and `bench/competitors_ext/quiche_e2e/src/main.rs:23-25`.
2. **JSON, Hex & Base64 Helpers (`bench/src/lib.rs:766-1054`)**: `format_json`, `push_json_str`, `JVal`, `write_json_str_array`, `parse_json_value`/`parse_json_bytes`, `HEX_LOWER`/`HEX_UPPER`, `encode_hex_lower`/`decode_hex`, and `decode_base64_standard` are shared across `rfc_conformance`, `e2e_bench`, and baseline gates.
3. **Zero-`rcgen` QUIC TLS Helper (`bench/src/loopback.rs::quic_tls`)**: Pure-Rust DER self-signed certificate & `rustls`/`quinn` config builder (`build_server_config`, `build_pinned_client_config`, `build_interop_client_config`) used by `proto_harness.rs` and `e2e_bench.rs` without adding `rcgen` to `bench/Cargo.toml`.
4. **Direct `.rt` Compilation (`bench/build.rs:1-707`)**: Eliminates hand-copied Rust mirrors of all 18 Stage 2 Rattle crates.
5. **ByteSink Monomorphization Gate (`bench/verify/check_bytesink_bloat.sh:1-120`)**: Guards `.text` size growth between `bytesink_1sink` and `bytesink_3sinks`.

### Remaining Genuine Duplication (Flagged for Future Cleanup)
1. **Standalone `httpbin_mh` JSON serializer (`bench/src/httpbin_mh/json.rs:1-850`)**: Maintains a separate response-streaming JSON serializer alongside `bench/src/lib.rs:766-1008`; while specialized for `httpbin_mh` response formatting, string-escaping helpers overlap with `bench::push_json_str`.
2. **Local SHA-256/512 hex helpers (`bench/tests/httpbin_mh_parity.rs:23-35`)**: `hex_sha256` and `hex_sha512` wrap `bench::encode_hex_lower` locally; could be consolidated if more parity tests need digest hex formatting.
3. **External `quiche_e2e` TLS cert generation (`bench/competitors_ext/quiche_e2e/src/main.rs:136`)**: Still depends on `rcgen` inside its isolated external Cargo crate (`bench/competitors_ext/quiche_e2e/Cargo.toml`), whereas workspace `bench` uses pure-Rust DER in `bench/src/loopback.rs::quic_tls`.
