# `bench` — Technical Reference

`bench/` (`publish = false`, **132** tracked files at `origin/main` `640119ef`) is the workspace benchmarking, competitor comparison, RFC conformance, differential security fuzzing, loopback harness, `httpbin_mh` parity server, and Kani bounded model-checking crate for `mustafa-phd/mh`.

- **Crate manifest**: `bench/Cargo.toml:1-49` (feature `h3-quic = ["marbhttp-h3/quinn", "dep:quinn", "dep:tokio"]` — **zero `rcgen` dependency**; self-signed TLS 1.3 certificates are generated via pure-Rust DER in `bench/src/loopback.rs::quic_tls`).
- **Crate root**: `bench/src/lib.rs:1-1759`.
- **Dependencies**: All 6 `marbhttp-*` workspace crates plus competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `pest_derive`, `chumsky`) and optional `quinn` (`0.11`, `runtime-tokio`, `rustls-ring`) + `tokio` (`1`) behind `h3-quic`.

---

## Part 1: Complete Tracked File Inventory (`132` Files at `HEAD` `640119ef`)

### 1.1 Crate Root, Build Script, Examples & Integration Tests (`8` Files)

| Exact Relative Path | Lines | Purpose & Key Symbols |
|---|---|---|
| `bench/Cargo.toml:1-49` | 49 | `publish = false`, `h3-quic` feature (`marbhttp-h3/quinn`, `dep:quinn`, `dep:tokio` — no `rcgen`), `unexpected_cfgs` `check-cfg=['cfg(kani)']` |
| `bench/README.md:1-135` | 135 | Benchmark & conformance runner usage guide |
| `bench/build.rs:1-1686` | 1,686 | Translates all 18 `verification/rattle/*/src/lib.rt` crates directly into `$OUT_DIR/rattle_models.rs` |
| `bench/examples/bytesink_1sink.rs:1-7` | 7 | Single-sink `ByteSink` baseline binary-size probe |
| `bench/examples/bytesink_3sinks.rs:1-20` | 20 | Multi-sink `ByteSink` monomorphization bloat probe |
| `bench/tests/httpbin_mh_smoke.rs:1-342` | 342 | End-to-end smoke integration tests for `httpbin_mh` routes & semantics |
| `bench/tests/httpbin_mh_parity.rs:1-1956` | 1,956 | Comprehensive `httpbin` upstream parity (`505+505` corpus parity & p95/PSS reporting) |
| `bench/tests/rattle_differential.rs:1-10286` | 10,286 | Differential parity suite: all `18` Stage 2 Rattle crates (**`220/220`** `#[test]` suites) vs live `marbhttp-*` |

### 1.2 Library Modules & `httpbin_mh` Server (`bench/src/`, `30` Files)

| Exact Relative Path | Lines | Purpose & Line-Level Breakdown |
|---|---|---|
| `bench/src/lib.rs:1-1759` | 1,759 | Shared harness core: `conn_slab` (`L14`), `rattle_models` (`L22`), `zstd_fixtures` (`L27`), `TimingSpec`/`BaselineGate`/`TableRunner` (`L302-379`), CLI flag parsers (`parse_usize_flag`, `parse_flags`, `parse_baseline_args`, `parse_proto_args`, `L552-643`), `HttpbinCorpusRow` (`L991`), JSON parser (`parse_json_value`/`parse_json_bytes`, `L1162-1169`), `proc_metrics` re-export (`percentile_us`, `read_proc_pss_kib`, `read_proc_rss_kib`, `PeakMemSample`, `PeakProcMemSampler`, `L1232-1234`), `BenchEntry`/`BenchReport`/`BaselineCli` (`L1371-1386`), and `diff_oracle`/`epoll_util`/`loopback` (`L1420-1423`) |
| `bench/src/conn_slab.rs:1-115` | 115 | O(1) connection slab (`ConnSlab<T>` at `L8`) shared by non-blocking server event loops |
| `bench/src/epoll_util.rs:1-270` | 270 | Safe Linux `epoll` wrapper (`EpollEvent` `L55`, `connect_nonblocking` `L78`, `Epoll` `L196`) backing non-blocking TCP/proxy servers |
| `bench/src/diff_oracle.rs:1-4767` | 4,767 | Differential security oracle across 10 `ORACLE_MODES` (`Request`, `Response`, `Chunked`, `Body`, `URI`, `Range`, `Cond`, `HeaderMap`, `H2`, `H3`) |
| `bench/src/loopback.rs:1-1164` | 1,164 | Deterministic loopback HTTP/1.1, `h2c`, UDP H3/WebTransport, `HttpbinLoopback`/`HttpbinTestServer`, `MemQuicTransport`, and pure-Rust DER `quic_tls` (zero `rcgen`) |
| `bench/src/timing.rs:1-182` | 182 | Standardized `EXT_WARMUP`, `EXT_ROUND`, `EXT_ROUNDS`, `EXT_BATCH`, `TSV_HEADER`, `print_tsv_row` |
| `bench/src/parser_competitors.rs:1-902` | 902 | `nom`, `winnow`, `pest` (`http1_request.pest`), `chumsky` HTTP/1.1, URI & Range competitor parsers |
| `bench/src/http1_request.pest:1-45` | 45 | Pest PEG grammar for HTTP/1.1 competitor benchmark |
| `bench/src/bytesink_mono.rs:1-143` | 143 | `ByteSink` code-size / monomorphization measurement helpers |
| `bench/src/kani_proofs.rs:1-3119` | 3,119 | **`96`** `kani_harness!` bounded model-checking proofs + non-Kani `fuzz_all` replay hooks + `kani_proof_helpers_smoke_test` |
| `bench/src/stateful_fuzz.rs:1-1895` | 1,895 | Unified stateful H2/H3/QUIC/WebTransport fuzzer (shared with `fuzz/fuzz_targets/fuzz_stateful_*.rs` & `fuzz_all`) |
| `bench/src/httpbin_mh/mod.rs:1-2008` | 2,008 | Non-blocking `httpbin_mh` HTTP/1.1 server: `ConnState` (`L255`), `ConnStatePool` (`L390`), `CliArgs` (`L474`, `--workers <N>` `1..=32` at `L479-523`), O(1) epoll slab, `SO_REUSEPORT`, `PollFd` (`L1679`), cached `/bytes`, non-spinning `/drip` |
| `bench/src/httpbin_mh/handlers.rs:1-2557` | 2,557 | Route dispatch (`/get`, `/post`, `/headers`, `/gzip`, `/brotli`, `/zstd`, `/cookies`, `/cache`, etc.) |
| `bench/src/httpbin_mh/parity.rs:1-1054` | 1,054 | Extended `httpbin` parity routes, auth/redirect/stream/drip/status edge cases |
| `bench/src/httpbin_mh/json.rs:1-850` | 850 | Zero-dep deterministic JSON serializer for `httpbin_mh` responses |
| `bench/src/httpbin_mh/kqueue.rs:1-461` | 461 | BSD/macOS `kqueue` non-blocking event-loop backend for `httpbin_mh` |
| `bench/src/httpbin_mh/mt19937.rs:1-307` | 307 | Python-compatible MT19937 PRNG for deterministic `/bytes` & `/stream-bytes` parity |
| `bench/src/httpbin_mh/assets.rs:1-48` | 48 | Embedded static asset registry for `/html`, `/xml`, `/json`, `/image/*`, `/robots.txt`, `/spec.json` |
| `bench/src/httpbin_mh/assets/*` (`12` files) | 4,586 tot | Static fixtures: `forms_post.html` (29), `index_swagger.html` (210), `jackal.jpg` (168), `legacy.html` (409), `moby.html` (14), `pig_icon.png` (37), `sample.json` (21), `sample.xml` (24), `spec.json` (3,332), `svg_logo.svg` (259), `utf8_demo.txt` (220), `wolf_1.webp` (63) |

### 1.3 Binaries (`bench/src/bin/`, `13` Files)

| Exact Relative Path | Lines | Focus, CLI Flags & Key Capabilities |
|---|---|---|
| `bench/src/bin/allbench.rs:1-31` | 31 | Core HTTP/1.1 head parsing comparison (`marb` normal/secure/lazy/lazy_host/checked vs `httparse`; supports `BaselineCli` `--save-baseline`/`--compare-baseline`/`--json`/`--iters`) |
| `bench/src/bin/competitors.rs:1-541` | 541 | Full Rust parser shootout (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky`; `ProtoCli`: `--tsv`, `--export-payloads`, `--json`, `--save-baseline`/`--compare-baseline`, `--gate-all`) |
| `bench/src/bin/bodybench.rs:1-528` | 528 | Body framing & codecs (`Deflate`/`Zlib`/`Gzip`/`Brotli`/`Zstd`; supports `BaselineCli`) |
| `bench/src/bin/framingbench.rs:1-414` | 414 | Vectored `IoSlice` & framing/checked-lookup microbenchmarks across HTTP/1.x, HTTP/2, and HTTP/3 (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/h2bench.rs:1-418` | 418 | HTTP/2 framing, HPACK encode/decode, `validate_h2_request`, `H2Connection`, `STRESS_RESET_ITERS` (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/h3bench.rs:1-783` | 783 | HTTP/3 framing, QPACK encode/decode, QUIC varint/packet header, `H3Connection` & `H3TransportDriver` (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/e2e_bench.rs:1-3596` | 3,596 | End-to-end loopback HTTP/1.1, `h1-proxy`, `h2c` (`h2c_multiplexed_get` `L2240`), `h2c-proxy` (`h2c_reverse_proxy_get` `L2260`), HTTP/3/QUIC (`UdpOffloadSocket` `L434`), non-blocking Linux `epoll` TCP + proxy with `write_vectored` (`writev`, `L711, L775`), open-loop `--target-rps`, `--transport auto\|blocking\|epoll`, `--no-udp-offload`, `--rattle-corpus`, `--self-test`, `--json`, `--serve <MODE>` (`L3225-3260`; does **not** take `--save-baseline`/`--compare-baseline`) |
| `bench/src/bin/httpbin_mh.rs:1-21` | 21 | Full-parity `httpbin` HTTP/1.1 server binary (`BIND`, default `127.0.0.1:8080`, CLI `--workers <n>` `1..=32` at `L15`, `-h`/`--help`) |
| `bench/src/bin/rfc_conformance.rs:1-5814` | 5,814 | Built-in RFC 9110/9111/9112/9113/9114/3986/9209/9368/9421/9458/9530/9651 suites (**`350/350`** built-in checks) + all **`27`** synchronized official upstream corpora (`L5257-5310`) + loopback TCP H1/`h2c` (`L1739-1784`) + live UDP H3/WT + truthful `--json` compliance reporting (`--corpora-dir`, `--strict`, `--require-external`, `--json`) |
| `bench/src/bin/sec_diff.rs:1-349` | 349 | Differential security oracle (request/response/body/H2/H3/URI/Range/HeaderMap/cond monotonicity & smuggling) |
| `bench/src/bin/difffuzz.rs:1-416` | 416 | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`--iters <N>`) |
| `bench/src/bin/fuzz_all.rs:1-134` | 134 | Delegates token-aware & stateful H2/H3/QUIC/WT fuzzing to `bench::stateful_fuzz` + replays all `96` `bench::kani_proofs` harnesses (`--iters <N>`) |
| `bench/src/bin/proto_harness.rs:1-1168` | 1,168 | `--self-test`, `--stdin`, `--tcp-server`, `--h2-tcp-server` (`h2c` / `h2spec`, `L31, L650`), `--h3-udp-server`, `--h3-quic-server`/`--h3-quic-client`/`--quic-interop-endpoint` (`--features h3-quic`), `--emit-qlog`, `--emit-h3i-qlog`, `--dump-grammar-seeds` |

### 1.4 Verification Scripts, Rattle Benchmark & External Competitor Harnesses (`81` Files)

- **`bench/verify/` (`5` files)**:
  - `bench/verify/run_security_verify.sh:1-2512` — End-to-end local security, conformance, feature/codec/NEON matrices, `h2spec`/`h3spec`/`h3i`/`quic-interop-runner`/`ls-qpack` (`interop-decode`), Miri, Kani, Valgrind, CBMC, AnTT, `--self-test`, and truthful `--json` reporting.
  - `bench/verify/fetch_official_corpora.sh:1-590` — Downloads and cryptographically verifies all pinned upstream corpora (`27` synchronized suites) into user-owned cache.
  - `bench/verify/check_bytesink_bloat.sh:1-146` — Verifies `ByteSink` monomorphization `.text` size limits (`bytesink_1sink` vs `bytesink_3sinks`).
  - `bench/verify/c_abi_oracle.c:1-218` — C11 wire-invariant & CBMC oracle (`cbmc_harness_quic_varint`, `cbmc_harness_h1_request_head`).
  - `bench/verify/http_grammar.abnf:1-87` — RFC 9110/9112 ABNF grammar reference.
- **`bench/rattle-benchmark/` (`13` files)**:
  - `LICENSE` (41), `README.md` (98), `corpus.jsonl` (505), `corpus-holdout.jsonl` (505), `test_httpbin.py` (1,725), `tools/{bench.py (610, PeakMemorySampler at L420), builds.py (245), judge.py (331), proofs.sh (160), results.py (113), run_tests.py (75), tail.py (236, uses PeakMemorySampler at L134), test_tools.py (522)}`.
- **`bench/competitors_ext/` (`63` files)**:
  - **Root runners & manifests (`7`)**: `common.sh`, `sources.json`, `merge_report.py`, `run_all.sh`, `run_codecs.sh`, `run_e2e.sh`, `run_h2_h3.sh`.
  - **Offline test scripts (`7`, run by `.githooks/pre-push`)**: `test_codecs_harness.sh`, `test_e2e_harness.sh`, `test_h2_h3_competitors.sh`, `test_hparse_timing_contract.sh`, `test_llhttp_sha256.sh`, `test_picohttpparser_avx2_pin.sh`, `test_merge_report.py`.
  - **Shared competitor helpers (`bench/competitors_ext/common/`, `6`)**: `bench_common.h` (412), `e2e_common.rs` (299), `h2_harness.rs` (169), `h3_harness.rs` (60), `lsxpack_common.h` (33), `proc_metrics.rs` (176, `PeakProcMemSampler` at `L108`).
  - **26 competitor subdirs (`43` files)**: `codecs`, `e2e_servers` (incl. `src/h2c.rs`), `quiche_e2e`, `uWebSockets`, `h2o`, `h2o-h3`, `h3`, `hparse`, `llhttp`, `ls-hpack`, `ls-qpack`, `lsquic`, `msquic`, `nghttp2`, `nghttp3`, `ngtcp2`, `picohttpparser`, `quicly`, and Rust harnesses (`faf`, `hyperium-h2`, `hyperium-h3`, `ntex-h2`, `quiche`, `quinn`, `s2n-quic`, `xitca-web`).

### 1.5 Fuzz Crate Consumers of `bench`
Both standalone libFuzzer crates (`fuzz/` with `9` targets and `marbhttp-header/fuzz/` with `1` target — see [`ref/fuzz.md`](./fuzz.md)) consume `bench::stateful_fuzz` and `bench::diff_oracle` directly without duplicating fuzz driver logic.

---

## Part 2: Line-Level Deep Coverage & Methodology

### 2.1 Microbenchmark Regression Gating (`bench/src/lib.rs:302-682`)
- Compile in `--release` with native SIMD enabled: `RUSTFLAGS="-C target-cpu=native" cargo run --release -p bench --bin <bin_name>`.
- **`BaselineGate` (`bench/src/lib.rs:333-347`) & `BaselineCli` (`bench/src/lib.rs:567-613, 1386`)**: Used by `allbench`, `competitors`, `bodybench`, `framingbench`, `h2bench`, and `h3bench` for `--save-baseline <path>`, `--compare-baseline <path> --max-regression-pct <pct> --min-delta-ns <ns>`, `--gate-all`, `--iters <N>`, and `--json` (exit codes: `0` = pass, `1` = regression, `2` = invalid CLI args/baseline).
- **`TimingSpec` & `bench/src/timing.rs:1-182`**: Standardizes warmup, round duration, round count, batch sizing, and `TSV_HEADER` output so `bench/competitors_ext/merge_report.py` merges external C/C++/Zig/Rust harnesses directly with Rust benchmark rows.

### 2.2 Non-Blocking `epoll` Proxy, `writev`, `h2c` & Peak Memory Sampling
- **`bench/src/epoll_util.rs:1-270` & `bench/src/conn_slab.rs:1-115`**: Provides `Epoll` (`epoll_util.rs:196`), `EpollEvent` (`epoll_util.rs:55`), `connect_nonblocking` (`epoll_util.rs:78`), and O(1) `ConnSlab<T>` (`conn_slab.rs:8`).
- **`bench/src/bin/e2e_bench.rs:1-3596`**: Uses `epoll` non-blocking TCP + reverse-proxy loops (`--transport auto|blocking|epoll` at `L3236`, `write_vectored` / `writev` at `L711, L775`), `h2c` multiplexed & reverse-proxy benchmarks (`run_h2c_bench` `L2240`, `run_h2c_reverse_proxy_bench` `L2260`), and isolated server subprocesses (`--serve h1|h1-proxy|h2c|h2c-proxy|h3-quic|h3-quic-udp|httpbin` at `L3241`).
- **Peak Memory Samplers**:
  - Rust: `PeakProcMemSampler` in `bench/competitors_ext/common/proc_metrics.rs:108` (re-exported by `bench/src/lib.rs:1234`, `bench/competitors_ext/common/e2e_common.rs:98, 262`, and `bench/competitors_ext/quiche_e2e/src/main.rs:33, 1199`).
  - Python: `PeakMemorySampler` in `bench/rattle-benchmark/tools/bench.py:420` (used in `bench.py:497, 502`, `tail.py:134`, and tested in `test_tools.py:437-509`).
- **`httpbin_mh` CLI (`bench/src/bin/httpbin_mh.rs:1-21`, `bench/src/httpbin_mh/mod.rs:474-523`)**: Supports `--workers <n>` (`1..=32`, precedence: CLI `--workers` > `HTTPBIN_WORKERS` > `WORKERS` > default) and `-h`/`--help`.

---

## Part 3: Deduplicated Helpers & Remaining Duplication Audit
1. **`bench/competitors_ext/common/proc_metrics.rs:1-176`**: Single source of truth for `read_proc_rss_kib`, `read_proc_pss_kib`, `percentile_us`, `PeakMemSample`, and `PeakProcMemSampler`, included via `#[path = ...]` in `bench/src/lib.rs:1232-1234`, `bench/competitors_ext/common/e2e_common.rs:96-98`, and `bench/competitors_ext/quiche_e2e/src/main.rs:31-33`.
2. **Direct `.rt` Compilation (`bench/build.rs:1-1686`)**: Compiles all 18 Stage 2 Rattle crates directly into `bench::rattle_models`, tested by `220/220` tests in `bench/tests/rattle_differential.rs:1-10286`.
3. **Zero-`rcgen` QUIC TLS Helper (`bench/src/loopback.rs::quic_tls`)**: Pure-Rust DER self-signed certificate & `rustls`/`quinn` config builder used by `proto_harness.rs` and `e2e_bench.rs`.
4. **Remaining duplication**: `bench/src/httpbin_mh/json.rs:1-850` remains a standalone response-streaming JSON serializer alongside `bench/src/lib.rs`, and `bench/competitors_ext/quiche_e2e/Cargo.toml` still uses `rcgen` inside its isolated external Cargo crate.
