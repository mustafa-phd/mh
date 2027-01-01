# `bench` — Technical Reference

`bench/` (`publish = false`) is the workspace benchmarking, competitor comparison, RFC conformance, differential security fuzzing, loopback harness, and Kani bounded model-checking crate for `mustafa-phd/mh`.

- **Crate root**: `bench/src/lib.rs`
- **Dependencies**: All 6 `marbhttp-*` workspace crates plus competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `pest_derive`, `chumsky`).

---

## Part 1: Directory Layout & Component Map

```text
bench/
├── Cargo.toml                 (43 lines) # publish = false, feature `h3-quic` (quinn+rcgen+tokio), check-cfg=['cfg(kani)']
├── build.rs                  (609 lines) # Translates verification/rattle/*/src/lib.rt -> $OUT_DIR/rattle_models.rs
├── examples/
│   ├── bytesink_1sink.rs      (7 lines)  # Single-sink ByteSink baseline binary-size probe
│   └── bytesink_3sinks.rs    (20 lines)  # Multi-sink ByteSink monomorphization bloat probe
├── rattle-benchmark/         (13 files)  # Rattle proof/translation benchmark assets (corpus*.jsonl, tools/{bench,builds,judge,results}.py, proofs.sh)
├── src/
│   ├── lib.rs              (1,464 lines) # Timing harness, BaselineGate, BenchReport, JSON parser, shared test utilities
│   ├── diff_oracle.rs      (4,592 lines) # Differential security oracle (Request/Response/Chunked/Body/URI/Range/Cond/HeaderMap/H2/H3)
│   ├── loopback.rs           (956 lines) # Deterministic loopback HTTP/1.1, h2c, UDP H3 & WebTransport harness helpers
│   ├── timing.rs              (96 lines) # EXT_WARMUP, EXT_ROUND, EXT_ROUNDS, EXT_BATCH, TSV_HEADER, print_tsv_row
│   ├── parser_competitors.rs (486 lines) # nom, winnow, pest (http1_request.pest), chumsky HTTP/1.1, URI & Range parsers
│   ├── bytesink_mono.rs      (143 lines) # ByteSink code-size / monomorphization measurement helpers
│   ├── kani_proofs.rs      (2,190 lines) # 69 #[cfg(kani)] bounded model-checking harnesses + non-Kani fuzz_all replay hooks
│   ├── stateful_fuzz.rs    (1,320 lines) # Unified stateful H2/H3/QUIC/WebTransport fuzzer (shared with libFuzzer targets)
│   ├── http1_request.pest     (41 lines) # Pest grammar for HTTP/1.1 competitor benchmark
│   ├── httpbin_mh/         (6,779 lines) # Full-parity non-blocking marbhttp-backed httpbin HTTP/1.1 server
│   │   ├── mod.rs          (2,110 lines) # O(1) epoll slab, SO_REUSEPORT, ConnState, date cache, cached /bytes, non-spinning /drip
│   │   ├── handlers.rs     (2,470 lines) # Route dispatch (/get, /post, /headers, /gzip, /brotli, /zstd, /cookies, /cache, ...)
│   │   ├── parity.rs       (1,068 lines) # Extended httpbin parity routes, auth/redirect/stream/drip/status edge cases
│   │   ├── json.rs           (794 lines) # Zero-dep deterministic JSON serializer
│   │   ├── mt19937.rs        (307 lines) # Python-compatible MT19937 PRNG for deterministic /bytes & /stream-bytes parity
│   │   └── assets.rs          (30 lines) # Embedded static responses (/html, /xml, /json, /image/*, /robots.txt, /spec.json)
│   └── bin/ (12 binaries)
│       ├── allbench.rs        (22 L)     # Core HTTP/1.1 head parsing comparison (marb normal/secure/lazy vs httparse)
│       ├── competitors.rs    (169 L)     # Full Rust parser competitor suite (httparse, ntex-httparse, nom, winnow, pest, chumsky, http-range-header)
│       ├── bodybench.rs      (265 L)     # Body framing (CL, chunked pull/in-place/secure) & compression (deflate/zlib/gzip/brotli/zstd)
│       ├── h2bench.rs        (409 L)     # HTTP/2 framing, HPACK encode/decode, H2Connection & stress-reset benchmarks
│       ├── h3bench.rs        (248 L)     # HTTP/3 framing, QPACK encode/decode, QUIC varint/packet header, H3TransportDriver benchmarks
│       ├── e2e_bench.rs    (1,121 L)     # End-to-end loopback HTTP/1.1, HTTP/2, HTTP/3/QUIC & Pingora 0.9 E2E benchmark
│       ├── httpbin_mh.rs       (7 L)     # Full-parity httpbin HTTP/1.1 server binary (listens on BIND, default 127.0.0.1:8080)
│       ├── rfc_conformance.rs (2,461 L)  # Built-in + official upstream corpora + live UDP H3/WT + RFC/CWE/OWASP ASVS 5.0/NIST/SSDF JSON report
│       ├── sec_diff.rs       (324 L)     # Differential security oracle (request/response/body/H2/H3/URI/Range/HeaderMap)
│       ├── difffuzz.rs       (399 L)     # Seeded mutation differential fuzzer across all 10 oracle modes
│       ├── fuzz_all.rs       (129 L)     # Delegates stateful H2/H3/QUIC/WT fuzzing to stateful_fuzz.rs + replays all 69 Kani proofs
│       └── proto_harness.rs  (609 L)     # Stdin/loopback TCP (H1 + h2c + httpbin_mh), live UDP & QUIC+TLS 1.3 H3 (--features h3-quic --h3-quic-server), qlog/qvis
├── tests/
│   ├── httpbin_mh_smoke.rs   (342 L)     # End-to-end smoke integration tests for httpbin_mh routes & semantics
│   ├── httpbin_mh_parity.rs (1,164 L)    # Comprehensive httpbin upstream parity (505+505 parity & p95/PSS reporting)
│   └── rattle_differential.rs (3,728 L)  # Differential parity suite: all 18 Stage 2 Rattle crates (711/711 kernels, 31 tests) vs live marbhttp-*
├── verify/
│   ├── run_security_verify.sh (1,120 L)  # End-to-end local security, conformance & RFC/CWE/OWASP ASVS 5.0/NIST/SSDF compliance script
│   ├── fetch_official_corpora.sh (416 L) # Downloads pinned upstream RFC/WPT/cache-tests/HTTP-Garden/llhttp/HPACK/QIFS/h3spec corpora
│   ├── check_bytesink_bloat.sh  (120 L)  # Verifies ByteSink monomorphization binary size limits (1sink vs 3sinks)
│   ├── c_abi_oracle.c           (218 L)  # Reference C ABI oracle helper
│   └── http_grammar.abnf         (87 L)  # RFC 9110/9112 ABNF grammar reference
└── competitors_ext/                      # External C/C++/Rust competitor harnesses & offline test scripts (14 root scripts/files)
    ├── run_all.sh / run_h2_h3.sh / run_codecs.sh / run_e2e.sh / common.sh / sources.json / merge_report.py
    ├── test_h2_h3_competitors.sh / test_codecs_harness.sh / test_e2e_harness.sh
    ├── test_hparse_timing_contract.sh / test_llhttp_sha256.sh / test_picohttpparser_avx2_pin.sh / test_merge_report.py
    └── 26 competitor/harness subdirs (picohttpparser, llhttp, h2o, h2o-h3, hparse, uWebSockets, faf, xitca-web,
        nghttp2, nghttp3, ngtcp2, ls-hpack, ls-qpack, lsquic, msquic, quiche, quicly, quinn, s2n-quic,
        hyperium-h2, hyperium-h3, ntex-h2, h3, codecs, e2e_servers, ...)
```

---

## Part 2: Benchmark Binaries, Methodology & Baseline Gates

### Microbenchmark & End-to-End Binaries (6)

| Binary | Focus | Key Comparisons / Workloads |
|---|---|---|
| `allbench` | HTTP/1.1 head parsing | `marbhttp-header` (`normal`, `secure`, `lazy`, `lazy_host`) vs `httparse` across realistic HTTP request payloads (`ALL_SPEC`: `200ms` rounds) |
| `competitors` | Full Rust parser shootout | `marbhttp-header` / `marbhttp-body` vs `httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky` (HTTP/1.1, chunked, URI, Range); supports TSV output and manifest payload export |
| `bodybench` | Body framing & codecs | `ClDecoder`, `ChunkedDecoder`, `InPlaceChunkedDecoder`, `CloseDelimitedDecoder`, `BodyDecoder`, secure chunked decoders, plus `Deflate`/`Zlib`/`Gzip`/`Brotli`/`Zstd` streaming encoders & decoders |
| `h2bench` | HTTP/2 & HPACK | `parse_frame`, `encode_frame`, `HpackEncoder`/`HpackDecoder`, `validate_h2_request`, `H2Connection` roundtrips, `STRESS_RESET_ITERS`, `VARIED_N` varied request streams |
| `h3bench` | HTTP/3, QPACK & QUIC | `decode_varint`/`encode_varint`, `parse_h3_frame`/`encode_h3_frame`, `parse_quic_packet_header`, `QpackEncoder`/`QpackDecoder`, `validate_h3_request`, `H3Connection` & `H3TransportDriver` |
| `e2e_bench` | End-to-end loopback | Full loopback HTTP/1.1, HTTP/2, HTTP/3/QUIC, and Pingora 0.9 E2E throughput & tail-latency benchmarks (PRs `#803`, `#842`) |

### Methodology & Running Benchmarks
- Always compile benchmarks in `--release` with native SIMD enabled for apples-to-apples CPU measurements:
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo run --release -p bench --bin <bin_name>
  ```
- **Regression gating (`BaselineGate`)**: Benchmark binaries support `--save-baseline <path>` and `--compare-baseline <path> --max-regression-pct <pct> --min-delta-ns <ns>` (exit codes: `0` = pass, `1` = regression detected, `2` = invalid CLI args or baseline file):
  ```bash
  cargo run --release -p bench --bin competitors -- --save-baseline /tmp/competitors.json
  cargo run --release -p bench --bin competitors -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5
  ```
- `bench::timing` standardizes warmup (`EXT_WARMUP`), round duration (`EXT_ROUND`), round count (`EXT_ROUNDS`), batch sizing (`EXT_BATCH`), and `gib_per_sec` / `TSV_HEADER` reporting so external C/Rust harnesses (`bench/competitors_ext/merge_report.py`) merge directly with Rust benchmark rows.

---

## Part 3: Conformance, Parity Server, Security & Differential Harnesses (6 Binaries + 3 Integration Tests)

| Target | Command | What It Verifies |
|---|---|---|
| `httpbin_mh` | `BIND=127.0.0.1:8080 cargo run --release -p bench --bin httpbin_mh` | Full-parity non-blocking `marbhttp`-backed `httpbin` HTTP/1.1 server (O(1) epoll slab, `SO_REUSEPORT`, cached seeded `/bytes`, non-spinning `/drip`, PRs `#822`, `#847`) exercising `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure` across all routes (verified by `bench/tests/httpbin_mh_smoke.rs` and `bench/tests/httpbin_mh_parity.rs` with 505+505 parity & p95/PSS reporting) |
| `rfc_conformance` | `cargo run --release -p bench --bin rfc_conformance [-- --corpora-dir /tmp/mh_corpora --strict --json]` | RFC 9110/9111/9112/9113/9114/7541/9204/9218/9297/9651/6265/3986 conformance + loopback H1 & h2c TCP + live UDP H3/WebTransport conformance + structured RFC/CWE/OWASP ASVS 5.0/NIST SP 800-53/SSDF JSON report output; with `--corpora-dir` (fetched via `bench/verify/fetch_official_corpora.sh`), runs pinned `http2jp/hpack-test-case`, `httpwg/structured-field-tests`, WPT `urltestdata.json`, `http-tests/cache-tests`, `qpackers/qifs`, `narfindustries/http-garden`, `nodejs/llhttp`, WPT `eventsource`, and `kazu-yamamoto/h3spec` |
| `sec_diff` | `cargo run --release -p bench --bin sec_diff` | Monotonicity and differential oracle checks across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, chunked parity, URI invariants, H2/H3 validation, `HeaderMap`, `Range`, and `cond` |
| `difffuzz` | `cargo run --release -p bench --bin difffuzz -- --iters 2000` | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`) |
| `fuzz_all` | `cargo run --release -p bench --bin fuzz_all -- --iters 500` | Token-aware mutation fuzzer + unified stateful H2/H3/QUIC/WebTransport fuzzer (`bench::stateful_fuzz`) + replays all `69` `bench::kani_proofs` invariants in standard Rust builds |
| `proto_harness` | `cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test` | In-memory + loopback TCP (H1, h2c, `httpbin_mh`) + live UDP H3/WT + real QUIC+TLS 1.3 HTTP/3 server (`--features h3-quic --h3-quic-server <addr>`) + qlog JSON-seq emission + external fuzzer `--stdin` / `--tcp-server` / `--h2-tcp-server` (with explicit `h2spec` gating) / `--dump-grammar-seeds` |
| `rattle_differential` | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` staged `.rt` crates (`711` `#[total]` kernels) directly from `verification/rattle/*/src/lib.rt` via `bench/build.rs` (zero hand-copied mirrors) and cross-checks all `711/711` (`100%`) against live `marbhttp-*` Rust crates across `31` differential tests |

### External Competitor Regression Tests (Run by `.githooks/pre-push`)
- Offline shell tests (`bench/competitors_ext/test_*.sh`): verify `h2`/`h3`, `codecs`, and `e2e` competitor harness wiring, `hparse` timing contract, `llhttp` SHA-256 pinning, and `picohttpparser` AVX2 pinning without network access.
- `python3 -B -m unittest bench/competitors_ext/test_merge_report.py`: verifies report merging and regression calculations.

---

## Bloat & Duplication Audit
- **Direct `.rt` compilation**: `bench/build.rs` eliminates hand-copied Rust mirrors of Rattle contracts by translating `verification/rattle/*/src/lib.rt` into `$OUT_DIR/rattle_models.rs`.
- **ByteSink monomorphization gate**: `bench/verify/check_bytesink_bloat.sh` compares `bytesink_1sink` vs `bytesink_3sinks` binary sizes to prevent generic sink code bloat.
- **Unpublished harness isolation**: `bench` (`publish = false`) isolates all competitor dependencies (`httparse`, `nom`, `winnow`, `pest`, `chumsky`, etc.) so the 6 published `marbhttp-*` crates maintain zero default external dependencies.
