# `bench` — Technical Reference

`bench/` (`publish = false`, **132** tracked files at `origin/main` `4a204342`, post-PR `#1113`) is the workspace benchmarking, competitor comparison, RFC conformance, differential security fuzzing, loopback harness, `httpbin_mh` parity server, and Kani bounded model-checking crate for `mustafa-phd/mh`.

- **Crate manifest**: `bench/Cargo.toml:1-49` (feature `h3-quic = ["marbhttp-h3/quinn", "dep:quinn", "dep:tokio"]` — **zero `rcgen` dependency**; self-signed TLS 1.3 certificates are generated via pure-Rust DER in `bench/src/loopback.rs::quic_tls`).
- **Crate root**: `bench/src/lib.rs:1-1891`.
- **Dependencies**: All 6 `marbhttp-*` workspace crates plus competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `pest_derive`, `chumsky`) and optional `quinn` (`0.11`, `runtime-tokio`, `rustls-ring`) + `tokio` (`1`) behind `h3-quic`.

---

## Part 1: Complete Tracked File Inventory (`132` Files at `HEAD` `4a204342` — `0` Omitted)

### 1.1 Crate Root, Build Script, Examples & Integration Tests (`8` Files)

| Exact Relative Path | Lines | Purpose & Key Symbols |
|---|---|---|
| `bench/Cargo.toml:1-49` | 49 | `publish = false`, `h3-quic` feature (`marbhttp-h3/quinn`, `dep:quinn`, `dep:tokio` — no `rcgen`), `unexpected_cfgs` `check-cfg=['cfg(kani)']` |
| `bench/README.md:1-135` | 135 | Benchmark & conformance runner usage guide |
| `bench/build.rs:1-1835` | 1,835 | Translates all 18 `verification/rattle/*/src/lib.rt` crates directly into `$OUT_DIR/rattle_models.rs` |
| `bench/examples/bytesink_1sink.rs:1-7` | 7 | Single-sink `ByteSink` baseline binary-size probe |
| `bench/examples/bytesink_3sinks.rs:1-20` | 20 | Multi-sink `ByteSink` monomorphization bloat probe |
| `bench/tests/httpbin_mh_smoke.rs:1-342` | 342 | End-to-end smoke integration tests for `httpbin_mh` routes & semantics |
| `bench/tests/httpbin_mh_parity.rs:1-1956` | 1,956 | Comprehensive `httpbin` upstream parity (`505+505` corpus parity & p95/PSS reporting) |
| `bench/tests/rattle_differential.rs:1-10811` | 10,811 | Differential parity suite: all `18` Stage 2 Rattle crates (**`244/244`** `#[test]` suites) vs live `marbhttp-*` |

### 1.2 Library Modules & `httpbin_mh` Server (`bench/src/`, `30` Files)

| Exact Relative Path | Lines | Purpose & Line-Level Breakdown |
|---|---|---|
| `bench/src/lib.rs:1-1891` | 1,891 | Shared harness core: `conn_slab`, `rattle_models`, `zstd_fixtures`, `TimingSpec`/`BaselineGate`/`TableRunner`, CLI flag parsers (`parse_usize_flag`, `parse_flags`, `parse_baseline_args`, `parse_proto_args`), `HttpbinCorpusRow`, JSON parser (`parse_json_value`/`parse_json_bytes`), `proc_metrics` re-export (`percentile_us`, `read_proc_pss_kib`, `read_proc_rss_kib`, `PeakMemSample`, `PeakProcMemSampler`), `BenchEntry`/`BenchReport`/`BaselineCli`, and `diff_oracle`/`epoll_util`/`loopback` |
| `bench/src/conn_slab.rs:1-115` | 115 | O(1) connection slab (`ConnSlab<T>` at `L8`) shared by non-blocking server event loops |
| `bench/src/epoll_util.rs:1-270` | 270 | Safe Linux `epoll` wrapper (`EpollEvent` `L55`, `connect_nonblocking` `L78`, `Epoll` `L196`) backing non-blocking TCP/proxy servers |
| `bench/src/diff_oracle.rs:1-4767` | 4,767 | Differential security oracle across 10 `ORACLE_MODES` (`Request`, `Response`, `Chunked`, `Body`, `URI`, `Range`, `Cond`, `HeaderMap`, `H2`, `H3`) |
| `bench/src/loopback.rs:1-1164` | 1,164 | Deterministic loopback HTTP/1.1, `h2c`, UDP H3/WebTransport, `HttpbinLoopback`/`HttpbinTestServer`, `MemQuicTransport`, and pure-Rust DER `quic_tls` (zero `rcgen`) |
| `bench/src/timing.rs:1-182` | 182 | Standardized `EXT_WARMUP`, `EXT_ROUND`, `EXT_ROUNDS`, `EXT_BATCH`, `TSV_HEADER`, `print_tsv_row` |
| `bench/src/parser_competitors.rs:1-902` | 902 | `nom`, `winnow`, `pest` (`http1_request.pest`), `chumsky` HTTP/1.1, URI & Range competitor parsers |
| `bench/src/http1_request.pest:1-45` | 45 | Pest PEG grammar for HTTP/1.1 competitor benchmark |
| `bench/src/bytesink_mono.rs:1-143` | 143 | `ByteSink` code-size / monomorphization measurement helpers |
| `bench/src/kani_proofs.rs:1-3330` | 3,330 | **`102`** `kani_harness!` bounded model-checking proofs + non-Kani `fuzz_all` replay hooks + `kani_proof_helpers_smoke_test` |
| `bench/src/stateful_fuzz.rs:1-1895` | 1,895 | Unified stateful H2/H3/QUIC/WebTransport fuzzer (shared with `fuzz/fuzz_targets/fuzz_stateful_*.rs` & `fuzz_all`) |
| `bench/src/httpbin_mh/mod.rs:1-2008` | 2,008 | Non-blocking `httpbin_mh` HTTP/1.1 server: `ConnState`, `ConnStatePool`, `CliArgs` (`--workers <N>` `1..=32`), O(1) epoll slab, `SO_REUSEPORT`, `PollFd`, cached `/bytes`, non-spinning `/drip` |
| `bench/src/httpbin_mh/handlers.rs:1-2557` | 2,557 | Route dispatch (`/get`, `/post`, `/headers`, `/gzip`, `/brotli`, `/zstd`, `/cookies`, `/cache`, etc.) |
| `bench/src/httpbin_mh/parity.rs:1-1054` | 1,054 | Extended `httpbin` parity routes, auth/redirect/stream/drip/status edge cases |
| `bench/src/httpbin_mh/json.rs:1-850` | 850 | Zero-dep deterministic JSON serializer for `httpbin_mh` responses |
| `bench/src/httpbin_mh/kqueue.rs:1-461` | 461 | BSD/macOS `kqueue` non-blocking event-loop backend for `httpbin_mh` |
| `bench/src/httpbin_mh/mt19937.rs:1-307` | 307 | Python-compatible MT19937 PRNG for deterministic `/bytes` & `/stream-bytes` parity |
| `bench/src/httpbin_mh/assets.rs:1-48` | 48 | Embedded static asset registry for `/html`, `/xml`, `/json`, `/image/*`, `/robots.txt`, `/spec.json` |
| `bench/src/httpbin_mh/assets/*` (`12` files) | 4,586 tot | `bench/src/httpbin_mh/assets/forms_post.html` (`28`L), `bench/src/httpbin_mh/assets/index_swagger.html` (`209`L), `bench/src/httpbin_mh/assets/jackal.jpg` (`167`L), `bench/src/httpbin_mh/assets/legacy.html` (`408`L), `bench/src/httpbin_mh/assets/moby.html` (`13`L), `bench/src/httpbin_mh/assets/pig_icon.png` (`36`L), `bench/src/httpbin_mh/assets/sample.json` (`21`L), `bench/src/httpbin_mh/assets/sample.xml` (`23`L), `bench/src/httpbin_mh/assets/spec.json` (`3,332`L), `bench/src/httpbin_mh/assets/svg_logo.svg` (`259`L), `bench/src/httpbin_mh/assets/utf8_demo.txt` (`219`L), `bench/src/httpbin_mh/assets/wolf_1.webp` (`62`L) |

### 1.3 Binaries (`bench/src/bin/`, `13` Files)

| Exact Relative Path | Lines | Focus, CLI Flags & Key Capabilities |
|---|---|---|
| `bench/src/bin/allbench.rs:1-31` | 31 | Core HTTP/1.1 head parsing comparison (`marb` normal/secure/lazy/lazy_host/checked vs `httparse`; supports `BaselineCli` `--save-baseline`/`--compare-baseline`/`--json`/`--iters`) |
| `bench/src/bin/competitors.rs:1-541` | 541 | Full Rust parser shootout (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky`; `ProtoCli`: `--tsv`, `--export-payloads`, `--json`, `--save-baseline`/`--compare-baseline`, `--gate-all`) |
| `bench/src/bin/bodybench.rs:1-528` | 528 | Body framing & codecs (`Deflate`/`Zlib`/`Gzip`/`Brotli`/`Zstd`; supports `BaselineCli`) |
| `bench/src/bin/framingbench.rs:1-414` | 414 | Vectored `IoSlice` & framing/checked-lookup microbenchmarks across HTTP/1.x, HTTP/2, and HTTP/3 (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/h2bench.rs:1-418` | 418 | HTTP/2 framing, HPACK encode/decode, `validate_h2_request`, `H2Connection`, `STRESS_RESET_ITERS` (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/h3bench.rs:1-783` | 783 | HTTP/3 framing, QPACK encode/decode, QUIC varint/packet header, `H3Connection` & `H3TransportDriver` (`ProtoCli` / `BaselineCli`) |
| `bench/src/bin/e2e_bench.rs:1-4785` | 4,785 | End-to-end loopback HTTP/1.1, `h1-proxy`, `h2c`, `h2c-proxy`, WebSocket (`ws`/`ws-deflate`, RFC 6455/7692), HTTP/3/QUIC (`h3-quic`/`h3-quic-udp`, `UdpOffloadSocket`), non-blocking Linux `epoll` TCP + proxy with `write_vectored` (`writev`), open-loop `--target-rps`, `--transport auto\|blocking\|epoll`, `--no-udp-offload`, `--rattle-corpus`, `--self-test`, `--json`, `--save-baseline`/`--compare-baseline`, `--serve <MODE>` |
| `bench/src/bin/httpbin_mh.rs:1-21` | 21 | Full-parity `httpbin` HTTP/1.1 server binary (`BIND`, default `127.0.0.1:8080`, CLI `--workers <n>` `1..=32` at `L15`, `-h`/`--help`) |
| `bench/src/bin/rfc_conformance.rs:1-6502` | 6,502 | Built-in RFC 9110/9111/9112/9113/9114/3986/9209/9368/9421/9458/9530/9651 suites + all **`35`** synchronized official upstream corpora (`34` pinned fetches) + loopback TCP H1/`h2c` + live UDP H3/WT + truthful `--json` compliance reporting (`--corpora-dir`, `--strict`, `--require-external`, `--json`) |
| `bench/src/bin/sec_diff.rs:1-349` | 349 | Differential security oracle (request/response/body/H2/H3/URI/Range/HeaderMap/cond monotonicity & smuggling) |
| `bench/src/bin/difffuzz.rs:1-416` | 416 | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`--iters <N>`) |
| `bench/src/bin/fuzz_all.rs:1-134` | 134 | Delegates token-aware & stateful H2/H3/QUIC/WT fuzzing to `bench::stateful_fuzz` + replays all `102` `bench::kani_proofs` harnesses (`--iters <N>`) |
| `bench/src/bin/proto_harness.rs:1-1168` | 1,168 | `--self-test`, `--stdin`, `--tcp-server`, `--h2-tcp-server` (`h2c` / `h2spec`), `--h3-udp-server`, `--h3-quic-server`/`--h3-quic-client`/`--quic-interop-endpoint` (`--features h3-quic`), `--emit-qlog`, `--emit-h3i-qlog`, `--dump-grammar-seeds` |

### 1.4 Verification Scripts, Rattle Benchmark & External Competitor Harnesses (`81` Files — `0` Omitted)

- **`bench/verify/` (`5` files)**:
  - `bench/verify/run_security_verify.sh:1-2695` — End-to-end local security, conformance, `run_h1_wire_conformance_oracle`, `go-httpbin` side-by-side differential parity, feature/codec/NEON matrices, `h2spec`/`h3spec`/`h3i`/`quic-interop-runner`/`ls-qpack` (`interop-decode`), Miri, Kani, Valgrind, CBMC, AnTT, `--self-test`, and truthful `--json` reporting.
  - `bench/verify/fetch_official_corpora.sh:1-608` — Downloads and cryptographically verifies all pinned upstream corpora (`34` pinned fetches -> `35` synchronized suites) into user-owned cache.
  - `bench/verify/check_bytesink_bloat.sh:1-146` — Verifies `ByteSink` monomorphization `.text` size limits (`bytesink_1sink` vs `bytesink_3sinks`).
  - `bench/verify/c_abi_oracle.c:1-218` — C11 wire-invariant & CBMC oracle (`cbmc_harness_quic_varint`, `cbmc_harness_h1_request_head`).
  - `bench/verify/http_grammar.abnf:1-87` — RFC 9110/9112 ABNF grammar reference.
- **`bench/rattle-benchmark/` (`13` files)**:
  - `bench/rattle-benchmark/LICENSE` (`41`L), `bench/rattle-benchmark/README.md` (`98`L), `bench/rattle-benchmark/corpus.jsonl` (`505`L), `bench/rattle-benchmark/corpus-holdout.jsonl` (`505`L), `bench/rattle-benchmark/test_httpbin.py` (`1,725`L), `bench/rattle-benchmark/tools/bench.py` (`610`L, `PeakMemorySampler`), `bench/rattle-benchmark/tools/builds.py` (`245`L), `bench/rattle-benchmark/tools/judge.py` (`331`L), `bench/rattle-benchmark/tools/proofs.sh` (`160`L), `bench/rattle-benchmark/tools/results.py` (`113`L), `bench/rattle-benchmark/tools/run_tests.py` (`85`L), `bench/rattle-benchmark/tools/tail.py` (`236`L), `bench/rattle-benchmark/tools/test_tools.py` (`523`L).
- **`bench/competitors_ext/` (`63` files)**:
  - **Root runners & manifests (`7`)**: `bench/competitors_ext/common.sh` (`215`L), `bench/competitors_ext/sources.json`, `bench/competitors_ext/merge_report.py`, `bench/competitors_ext/run_all.sh` (`227`L), `bench/competitors_ext/run_codecs.sh` (`214`L), `bench/competitors_ext/run_e2e.sh` (`563`L; supports `--uwebsockets` live WS E2E and `--quiche` live H3 E2E alongside `hyper`/`actix-web`/`axum`/`h2o`), `bench/competitors_ext/run_h2_h3.sh` (`816`L).
  - **Offline test scripts (`7`, run by `.githooks/pre-push`)**: `bench/competitors_ext/test_codecs_harness.sh` (`336`L), `bench/competitors_ext/test_e2e_harness.sh` (`409`L), `bench/competitors_ext/test_h2_h3_competitors.sh` (`656`L), `bench/competitors_ext/test_hparse_timing_contract.sh` (`119`L), `bench/competitors_ext/test_llhttp_sha256.sh` (`89`L), `bench/competitors_ext/test_picohttpparser_avx2_pin.sh` (`109`L), `bench/competitors_ext/test_merge_report.py`.
  - **Shared competitor helpers (`bench/competitors_ext/common/`, `6`)**: `bench/competitors_ext/common/bench_common.h` (`412`L), `bench/competitors_ext/common/e2e_common.rs` (`299`L), `bench/competitors_ext/common/h2_harness.rs` (`169`L), `bench/competitors_ext/common/h3_harness.rs` (`60`L), `bench/competitors_ext/common/lsxpack_common.h` (`33`L), `bench/competitors_ext/common/proc_metrics.rs` (`176`L, `PeakProcMemSampler`).
  - **26 competitor subdirs (`43` files)**: `bench/competitors_ext/codecs/Cargo.toml` (`27`L), `bench/competitors_ext/codecs/Cargo.lock` (`237`L), `bench/competitors_ext/codecs/c_brotli_bench.c` (`381`L), `bench/competitors_ext/codecs/src/main.rs` (`1,008`L), `bench/competitors_ext/e2e_servers/Cargo.toml` (`28`L), `bench/competitors_ext/e2e_servers/Cargo.lock` (`2,112`L), `bench/competitors_ext/e2e_servers/src/h2c.rs` (`426`L), `bench/competitors_ext/e2e_servers/src/main.rs` (`791`L), `bench/competitors_ext/quiche_e2e/Cargo.toml`, `bench/competitors_ext/quiche_e2e/Cargo.lock` (`689`L), `bench/competitors_ext/quiche_e2e/src/main.rs`, `bench/competitors_ext/uWebSockets/bench.cpp` (`124`L), `bench/competitors_ext/uWebSockets/e2e_server.cpp` (`152`L), `bench/competitors_ext/h2o/bench.c` (`490`L), `bench/competitors_ext/h2o-h3/bench.c` (`180`L), `bench/competitors_ext/h3/bench.c` (`71`L), `bench/competitors_ext/hparse/main.zig` (`193`L), `bench/competitors_ext/llhttp/bench.c` (`170`L), `bench/competitors_ext/ls-hpack/bench.c` (`190`L), `bench/competitors_ext/ls-qpack/bench.c` (`266`L), `bench/competitors_ext/lsquic/bench.c` (`98`L), `bench/competitors_ext/msquic/bench.c` (`103`L), `bench/competitors_ext/nghttp2/bench.c` (`506`L), `bench/competitors_ext/nghttp3/bench.c` (`511`L), `bench/competitors_ext/ngtcp2/bench.c` (`187`L), `bench/competitors_ext/picohttpparser/bench.c` (`93`L), `bench/competitors_ext/quicly/bench.c` (`111`L), `bench/competitors_ext/faf/Cargo.toml` (`15`L), `bench/competitors_ext/faf/src/main.rs` (`45`L), `bench/competitors_ext/hyperium-h2/Cargo.toml` (`17`L), `bench/competitors_ext/hyperium-h2/src/main.rs` (`25`L), `bench/competitors_ext/hyperium-h3/Cargo.toml` (`15`L), `bench/competitors_ext/hyperium-h3/src/main.rs` (`123`L), `bench/competitors_ext/ntex-h2/Cargo.toml` (`19`L), `bench/competitors_ext/ntex-h2/src/main.rs` (`24`L), `bench/competitors_ext/quiche/Cargo.toml` (`14`L), `bench/competitors_ext/quiche/src/main.rs` (`133`L), `bench/competitors_ext/quinn/Cargo.toml` (`15`L), `bench/competitors_ext/quinn/src/main.rs` (`90`L), `bench/competitors_ext/s2n-quic/Cargo.toml` (`15`L), `bench/competitors_ext/s2n-quic/src/main.rs` (`35`L), `bench/competitors_ext/xitca-web/Cargo.toml` (`18`L), `bench/competitors_ext/xitca-web/src/main.rs` (`35`L).

### 1.5 Fuzz Crate Consumers of `bench`
Both standalone libFuzzer crates (`fuzz/` with `11` targets and `marbhttp-header/fuzz/` with `1` target — see [`ref/fuzz.md`](./fuzz.md)) consume `bench::stateful_fuzz` and `bench::diff_oracle` directly without duplicating fuzz driver logic.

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
