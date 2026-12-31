# `bench` — Technical Reference

`bench/` (`publish = false`) is the workspace benchmarking, competitor comparison, RFC conformance, differential security fuzzing, loopback harness, and Kani bounded model-checking crate for `mustafa-phd/mh`.

- **Crate root**: `bench/src/lib.rs`
- **Dependencies**: All 6 `marbhttp-*` workspace crates plus competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `pest_derive`, `chumsky`).

---

## Part 1: Directory Layout & Component Map

```text
bench/
├── Cargo.toml                         # publish = false, unexpected_cfgs check-cfg=['cfg(kani)']
├── build.rs                           # Translates verification/rattle/*/src/lib.rt -> $OUT_DIR/rattle_models.rs (PR #781)
├── examples/bytesink_3sinks.rs        # ByteSink monomorphization bloat probe
├── src/
│   ├── lib.rs           (6,185 lines) # Timing harness, BaselineGate, BenchReport, diff_oracle, loopback H1/H2, JSON parser
│   ├── timing.rs           (82 lines) # EXT_WARMUP, EXT_ROUND, EXT_ROUNDS, EXT_BATCH, TSV_HEADER, print_tsv_row
│   ├── parser_competitors.rs (420 L)  # nom, winnow, pest (http1_request.pest), chumsky HTTP/1.1, URI & Range parsers
│   ├── bytesink_mono.rs   (143 lines) # ByteSink code-size / monomorphization measurement helpers
│   ├── kani_proofs.rs   (1,553 lines) # 55 #[cfg(kani)] bounded model-checking harnesses + non-Kani fuzz_all replay hooks
│   ├── http1_request.pest             # Pest grammar for HTTP/1.1 competitor benchmark
│   ├── httpbin_mh/      (2,795 lines) # Full-parity marbhttp-backed httpbin HTTP/1.1 server implementation (PR #785)
│   │   ├── mod.rs         (350 lines) # ConnState, TCP listener/loop, request body reader, date cache, compression helper
│   │   ├── handlers.rs  (1,701 lines) # Route dispatch (/get, /post, /headers, /gzip, /brotli, /zstd, /cookies, /cache, ...)
│   │   ├── json.rs        (500 lines) # Zero-dep deterministic JSON serializer
│   │   ├── mt19937.rs     (195 lines) # Python-compatible MT19937 PRNG for deterministic /bytes & /stream-bytes parity
│   │   └── assets.rs       (49 lines) # Embedded static responses (/html, /xml, /json, /image/*, /robots.txt, /spec.json)
│   └── bin/ (11 binaries)
│       ├── allbench.rs                # Core HTTP/1.1 head parsing comparison (marb normal/secure/lazy vs httparse)
│       ├── competitors.rs             # Full Rust parser competitor suite (httparse, ntex-httparse, nom, winnow, pest, chumsky, http-range-header)
│       ├── bodybench.rs               # Body framing (CL, chunked pull/in-place/secure) & compression (deflate/zlib/gzip/brotli/zstd)
│       ├── h2bench.rs                 # HTTP/2 framing, HPACK encode/decode, H2Connection & stress-reset benchmarks
│       ├── h3bench.rs                 # HTTP/3 framing, QPACK encode/decode, QUIC varint/packet header, H3TransportDriver benchmarks
│       ├── httpbin_mh.rs              # Full-parity httpbin HTTP/1.1 server binary (listens on BIND, default 127.0.0.1:8080)
│       ├── rfc_conformance.rs         # Built-in + optional official upstream corpora conformance suite
│       ├── sec_diff.rs                # Differential security oracle (request/response/body/H2/H3/URI/Range/HeaderMap)
│       ├── difffuzz.rs                # Seeded mutation differential fuzzer across all 10 oracle modes
│       ├── fuzz_all.rs                # Multi-mode token/byte fuzzer + 55 Kani proof property replay
│       └── proto_harness.rs           # Stdin/loopback TCP (H1 + h2c), qlog/qvis trace emitter, ABNF seed-corpus exporter
├── tests/
│   ├── httpbin_mh_smoke.rs            # End-to-end integration tests for httpbin_mh routes & semantics
│   └── rattle_differential.rs         # Differential parity suite: all 18 Stage 2 Rattle crates vs live marbhttp-* crates
├── verify/
│   ├── run_security_verify.sh         # End-to-end local security & conformance verification script
│   ├── fetch_official_corpora.sh      # Downloads pinned upstream RFC/WPT/HTTP-Garden/llhttp/HPACK/QIFS/h3spec corpora
│   ├── check_bytesink_bloat.sh        # Verifies ByteSink monomorphization binary size limits
│   ├── c_abi_oracle.c                 # Reference C ABI oracle helper
│   └── http_grammar.abnf              # RFC 9110/9112 ABNF grammar reference
└── competitors_ext/                   # External C/C++/Rust competitor harnesses & offline test scripts
    ├── run_all.sh / run_h2_h3.sh / common.sh / sources.json / merge_report.py
    ├── test_h2_h3_competitors.sh / test_hparse_timing_contract.sh / test_llhttp_sha256.sh
    ├── test_picohttpparser_avx2_pin.sh / test_merge_report.py
    └── 21 competitor subdirs (picohttpparser, llhttp, h2o, h2o-h3, hparse, uWebSockets, faf, xitca-web,
        nghttp2, nghttp3, ngtcp2, ls-hpack, ls-qpack, lsquic, msquic, quiche, quicly, quinn, s2n-quic,
        hyperium-h2, hyperium-h3, ntex-h2, h3)
```

---

## Part 2: Benchmark Binaries, Methodology & Baseline Gates

### Microbenchmark Binaries (5)

| Binary | Focus | Key Comparisons / Workloads |
|---|---|---|
| `allbench` | HTTP/1.1 head parsing | `marbhttp-header` (`normal`, `secure`, `lazy`, `lazy_host`) vs `httparse` across realistic HTTP request payloads (`ALL_SPEC`: `200ms` rounds) |
| `competitors` | Full Rust parser shootout | `marbhttp-header` / `marbhttp-body` vs `httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky` (HTTP/1.1, chunked, URI, Range); supports TSV output and manifest payload export |
| `bodybench` | Body framing & codecs | `ClDecoder`, `ChunkedDecoder`, `InPlaceChunkedDecoder`, `CloseDelimitedDecoder`, `BodyDecoder`, secure chunked decoders, plus `Deflate`/`Zlib`/`Gzip`/`Brotli`/`Zstd` streaming encoders & decoders |
| `h2bench` | HTTP/2 & HPACK | `parse_frame`, `encode_frame`, `HpackEncoder`/`HpackDecoder`, `validate_h2_request`, `H2Connection` roundtrips, `STRESS_RESET_ITERS`, `VARIED_N` varied request streams |
| `h3bench` | HTTP/3, QPACK & QUIC | `decode_varint`/`encode_varint`, `parse_h3_frame`/`encode_h3_frame`, `parse_quic_packet_header`, `QpackEncoder`/`QpackDecoder`, `validate_h3_request`, `H3Connection` & `H3TransportDriver` |

### Methodology & Running Benchmarks
- Always compile benchmarks in `--release` with native SIMD enabled for apples-to-apples CPU measurements:
  ```bash
  RUSTFLAGS="-C target-cpu=native" cargo run --release -p bench --bin <bin_name>
  ```
- **Regression gating (`BaselineGate`)**: All 5 benchmark binaries support `--save-baseline <path>` and `--compare-baseline <path> --max-regression-pct <pct> --min-delta-ns <ns>` (exit codes: `0` = pass, `1` = regression detected, `2` = invalid CLI args or baseline file):
  ```bash
  cargo run --release -p bench --bin competitors -- --save-baseline /tmp/competitors.json
  cargo run --release -p bench --bin competitors -- --compare-baseline /tmp/competitors.json --max-regression-pct 5.0 --min-delta-ns 1.5
  ```
- `bench::timing` standardizes warmup (`EXT_WARMUP`), round duration (`EXT_ROUND`), round count (`EXT_ROUNDS`), batch sizing (`EXT_BATCH`), and `gib_per_sec` / `TSV_HEADER` reporting so external C/Rust harnesses (`bench/competitors_ext/merge_report.py`) merge directly with Rust benchmark rows.

---

## Part 3: Conformance, Parity Server, Security & Differential Harnesses (6 Binaries + 2 Integration Tests)

| Target | Command | What It Verifies |
|---|---|---|
| `httpbin_mh` | `BIND=127.0.0.1:8080 cargo run --release -p bench --bin httpbin_mh` | Full-parity `marbhttp`-backed `httpbin` HTTP/1.1 server exercising `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure` across `/get`, `/post`, `/put`, `/patch`, `/delete`, `/anything`, `/headers`, `/ip`, `/user-agent`, `/gzip`, `/deflate`, `/brotli`, `/zstd`, `/cookies*`, `/cache`, `/response-headers`, `/bearer`, `/redirect-to`, `/drip`, `/image*`, `/html`, `/xml`, `/json`, `/uuid`, `/robots.txt`, `/deny`, `/encoding/utf8`, `/forms/post`, `/spec.json` (tested by `bench/tests/httpbin_mh_smoke.rs`) |
| `rfc_conformance` | `cargo run --release -p bench --bin rfc_conformance [-- --corpora-dir /tmp/mh_corpora --strict]` | RFC 9110/9111/9112/9113/9114/7541/9204/9218/9297/9651/6265/3986 conformance + loopback H1 & h2c TCP roundtrips; with `--corpora-dir` (fetched via `bench/verify/fetch_official_corpora.sh`), runs pinned `http2jp/hpack-test-case`, `httpwg/structured-field-tests`, WPT `urltestdata.json`, `qpackers/qifs`, `narfindustries/http-garden`, `nodejs/llhttp`, WPT `eventsource`, and `kazu-yamamoto/h3spec` |
| `sec_diff` | `cargo run --release -p bench --bin sec_diff` | Monotonicity and differential oracle checks across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, chunked parity, URI invariants, H2/H3 validation, `HeaderMap`, `Range`, and `cond` |
| `difffuzz` | `cargo run --release -p bench --bin difffuzz -- --iters 2000` | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`) |
| `fuzz_all` | `cargo run --release -p bench --bin fuzz_all -- --iters 500` | Token-aware mutation fuzzer (`TOKS`: `\r\n`, `\n`, `\0`, `: `, etc.) + replays all `55` `bench::kani_proofs` invariants in standard Rust builds |
| `proto_harness` | `cargo run --release -p bench --bin proto_harness -- --self-test` | In-memory + loopback TCP (H1 & h2c) + qlog JSON-seq emission + external fuzzer `--stdin` / `--tcp-server` / `--h2-tcp-server` (targeted by `h2spec`) / `--dump-grammar-seeds` |
| `rattle_differential` | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` staged `.rt` crates (`210` kernels) directly from `verification/rattle/*/src/lib.rt` via `bench/build.rs` (zero hand-copied mirrors, PR `#781`) and cross-checks them against live `marbhttp-*` Rust crates across `13` test groups |

### External Competitor Regression Tests (Run by `.githooks/pre-push`)
- Offline shell tests (`bench/competitors_ext/test_*.sh`): verify `h2`/`h3` competitor script wiring, `hparse` timing contract, `llhttp` SHA-256 pinning, and `picohttpparser` AVX2 pinning without network access.
- `python3 -B -m unittest bench/competitors_ext/test_merge_report.py`: verifies report merging and regression calculations.
