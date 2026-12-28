# `bench` — marbhttp Benchmark Suite

Workspace benchmark binaries for `marbhttp` (`marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, `marbhttp-h3`).

## Built-in Rust Benchmarks

```bash
# Head-to-head against published Rust HTTP parsers & parser combinators
# (httparse, ntex-httparse, http-range-header, nom, winnow, pest, chumsky)
# Covers HTTP/1.x request head, response head, chunked bodies, Range headers, and URI/authority parsing.
RUSTFLAGS="-C target-cpu=native" cargo run --release --bin competitors -p bench

# Additional internal benches
cargo run --release --bin allbench -p bench
cargo run --release --bin bodybench -p bench
cargo run --release --bin h2bench -p bench -- --json
cargo run --release --bin h3bench -p bench -- --tsv
```

`competitors` benchmarks `marb-normal`, `marb-lazy`, `marb-lazy+Host`, and `marb-secure` directly against both dedicated HTTP parsers (`httparse`, `ntex-httparse`, `http-range-header`) and idiomatic zero-copy Rust parser combinators (`nom`, `winnow`, `pest`, `chumsky` implemented in `bench/src/parser_competitors.rs` + `bench/src/http1_request.pest`) on the exact same 8 HTTP/1.1 request workloads (`tiny`, `small`, `med`, `b430`, `browser`, `pico`, `hdr40`, `big`), RFC 9110 Range headers, and RFC 3986 URI/authority forms. Unit tests in `bench/src/parser_competitors.rs` verify full parity (method, target, version, header count, consumed bytes, malformed-request rejection, Range specs, and URI/authority forms) across all 4 parser combinators.

`competitors` also supports:
- `--export-payloads <dir>`: writes the exact 8 HTTP/1.x request head payloads (`head_*.bin`), 2 trailer-free chunked payloads (`chunk_small.bin`, `chunk_large.bin`), and `manifest.tsv` to `<dir>`.
- `--tsv`: emits structured TSV rows instead of Markdown tables.

`h2bench` and `h3bench` both support `--tsv`, `--json`, `--export-payloads <dir>`, `--save-baseline <path>`, `--compare-baseline <path>`, `--max-regression-pct <f64>`, `--min-delta-ns <f64>`, and `--gate-all` regression gating, using the same 30ms warmup + 5 rounds x 60ms (64-call inner batching) methodology as external harnesses.

## Opt-in Multi-Language Competitor Runner (`bench/competitors_ext/`)

To benchmark `marbhttp` against all 10 elite HTTP/1.x parsers tracked in `مصادر.txt` (`httparse`, `ntex-httparse`, `http-range-header`, `picohttpparser`, `picohttpparser-avx2`, `llhttp`, `h3`, `uWebSockets`, `hparse`, and `faf`) as well as pinned HTTP/2 (`nghttp2`, `ls-hpack`, `h2o`, `hyperium-h2`, `ntex-h2`, `xitca-web` from `مصادر2.txt`) and HTTP/3/QUIC (`nghttp3`, `ls-qpack`, `quiche`, `hyperium-h3`, `h2o-h3`, `quicly`, `ngtcp2`, `lsquic`, `quinn`, `s2n-quic`, `msquic` from `مصادر3.txt`) competitors without adding native build dependencies to Cargo:

- **HTTP/2 (`run_h2_h3.sh --protocol h2`)**: HPACK decoding (`hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`, `hpack_dyn_eviction`), HPACK encoding (`hpack_encode_literal_huffman`, `hpack_encode_warm_dyn`), HPACK + RFC 9113 request validation (`hpack_validate`), frame & 9-byte frame-header decoding/encoding (`h2-frame-decode`, `frame_header_decode`, `frame_header_encode`), and end-to-end session parsing (`e2e_h2_conn`, `h2_stress_multistream`).
- **HTTP/3 (`run_h2_h3.sh --protocol h3`)**: QPACK decoding (`qpack_req_secure_raw`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`), QPACK encoding (`qpack_encode_literal_huffman`, `qpack_encode_warm_dyn`), QPACK + RFC 9114 request validation (`marb-h3-qpack-req-secure`, `qpack_validate`), frame & frame-header decoding (`marb-h3-frame-data-large`, `h3_frame_header_decode`), multi-width QUIC varint & packet-header parsing (`quic_varint_decode`, `quic_initial_header_decode`, `quic_short_header_decode`), and end-to-end connection parsing (`e2e_h3_conn`, `h3_stress_multistream`).

### Fairness & Parity Notes
- **Native CPU parity**: Both `run_all.sh` (HTTP/1.x `competitors` + `faf`) and `run_h2_h3.sh` (`h2bench`, `h3bench`, and standalone Rust competitors) compile Rust binaries with `-C target-cpu=native` in isolated `CARGO_TARGET_DIR`s (with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`) to match C/C++/Zig competitors compiled with `-O3 -march=native` / `-OReleaseFast -mcpu=native`.
- **Range request vs. value separation**: `competitors` and `merge_report.py` report 134B full-request Range parsing (`range-req`, `marb-norm+range` 1.00x baseline vs `marb-lazy+range` and `httparse+range`) separately from 31B header-value-only Range parsing (`range-val`, `marb-range` 1.00x baseline vs `http-range-header`).
- **Pure codec vs. validated rows**: `hpack-decode-req`, `hpack_static`, `hpack_literal_huffman`, `hpack_warm_dyn`, `hpack_dyn_eviction` (warmed with an RFC 7541 256B dynamic table size update), `hpack_encode_*`, `qpack_req_secure_raw`, `qpack_static`, `qpack_literal_huffman`, `qpack_warm_dyn`, and `qpack_encode_*` measure pure codec throughput across `marbhttp` and external competitors (`kind = "h2"` / `"h3"`). Validated rows (`hpack_validate`, `qpack_validate`, `marb-h3-qpack-req-secure`) are exported as `"h2-validate"` / `"h3-validate"` so only RFC 9113/9114 validating harnesses (`marb-h2`, `nghttp2`, `hyperium-h2`, `ntex-h2`, `xitca-web` for H2; `marb-h3` and `h2o-h3` for H3) are compared head-to-head.
- **Frame decoding vs. session APIs**: On `h2-frame-decode` and `frame_header_encode`, `marb-h2`, `h2o`, `hyperium-h2`, `ntex-h2`, and `xitca-web` run stateless frame-level APIs (`nghttp2` is excluded from stateless `h2-frame-decode`). On `e2e_h2_conn` and `h2_stress_multistream`, `marb-h2`, `nghttp2`, `h2o`, `hyperium-h2`, `ntex-h2`, and `xitca-web` all run full connection parsing (frame decode + persistent HPACK + RFC 9113 request validation + stream/window tracking) with matching 256/64-iteration connection-reset cadences; `ls-hpack` explicitly emits `skipped:hpack_codec_only` because it is a pure HPACK codec without framing or stream state. Similarly, on `marb-h3-frame-data-large`, `marb-h3`, `quiche`, `hyperium-h3`, and `h2o-h3` (`h2o_http3_read_frame`) run stateless frame demuxing, whereas `nghttp3` (`nghttp3_conn_read_stream2`) is restricted to `e2e_h3_conn`.
- **Stateless-only, unsupported & deferred skips**: `ls-hpack` (`skipped:hpack_codec_only` on `h2-conn`), `h2o` (`skipped:framed_request_only` on raw `h2-encode`), `quiche` (`skipped:no_dynamic_table`), and `hyperium-h3` (`skipped:stateless_only`) explicitly mark unsupported rows. Wrapper/heavy-toolchain HTTP/2 stacks (`pingora`, `uWebSockets-h2`, `google-quiche`, `proxygen`) are documented in `bench/competitors_ext/sources.json` under `deferred_competitors`. Under `--offline`, missing cached sources or Cargo dependencies emit structured `skipped:offline_cache_missing` rows without performing network access.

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

`bench` includes deterministic RFC conformance, HTTP smuggling/desync differential verification, grammar-aware differential fuzzing, a stateful/loopback/stdin/qlog protocol harness (`proto_harness`), an ABNF grammar specification (`bench/verify/http_grammar.abnf`), and a C11 C-ABI/formal oracle (`bench/verify/c_abi_oracle.c`) — all strictly inside `bench/**` without modifying any `marbhttp-*` library crate:

```bash
# Deterministic RFC 9110/9111/9112/9113/9114/3986/9297/9651 conformance suite
# (default local run reports missing external corpora/h2spec via [SKIP] and exits 0;
#  pass --strict --corpora-dir <path> to fail non-zero if any corpus or h2spec is missing)
cargo run --release -p bench --bin rfc_conformance
cargo run --release -p bench --bin rfc_conformance -- --strict --corpora-dir /tmp/mh_corpora

# Smuggling/desync differential corpus (H1, Cookie/Set-Cookie, MediaType/Accept-Encoding, URI, H2, H3)
cargo run --release -p bench --bin sec_diff

# ABNF grammar-aware structured differential fuzzer across all parsers & codecs
cargo run --release -p bench --bin difffuzz -- --iters 5000

# Lightweight stdin / loopback TCP (H1 & H2) / qlog / ABNF seed-corpus harness
cargo run --release -p bench --bin proto_harness -- --self-test
cargo run --release -p bench --bin proto_harness -- --dump-grammar-seeds /tmp/mh_seeds
cargo run --release -p bench --bin proto_harness -- --emit-qlog /tmp/mh_trace.sqlog

# Fetch official HPACK / QIFS / Structured Fields corpora into /tmp/mh_corpora
bash bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora

# All-in-one local verification runner (runs fast local gates, x86_64 SIMD --tests including
# non-BMI AVX2, proto_harness + C-ABI oracle, live h2spec against proto_harness --h2-tcp-server
# when h2spec is installed, auto-detects optional tools, and prints a [PASS]/[SKIP] summary table)
bash bench/verify/run_security_verify.sh

# ByteSink multi-sink `.text` monomorphization regression check (1 sink `Vec<u8>` vs 3 sinks: `Vec<u8>`, `SliceSink`, `WrapperSink`)
bash bench/verify/check_bytesink_bloat.sh
```

### Full Verification Tooling Matrix (`bench/verify/run_security_verify.sh`)

`bench/verify/run_security_verify.sh` always runs the fast built-in gates (`cargo test --release -p bench`, x86_64 SIMD `--tests` across scalar/`x86-64-v2`/`x86-64-v3`/`+avx2,-bmi1,-bmi2`, `rfc_conformance`, `sec_diff`, `difffuzz --iters 5000`, `proto_harness --self-test`, `bench/verify/c_abi_oracle.c`, and `bench/verify/http_grammar.abnf`), executes `h2spec` live against `proto_harness --h2-tcp-server` when `h2spec` is installed, and automatically detects or provides install guidance for every tool across all 4 verification categories:

#### 1. Coverage-Guided, Grammar & Stateful Fuzzers + Sanitizers
- **libFuzzer (`cargo-fuzz`) + ASan/UBSan (`-Zsanitizer=address,undefined`)**:
  ```bash
  rustup toolchain install nightly && cargo install cargo-fuzz
  RUSTFLAGS="-Zsanitizer=address,undefined" \
      cargo +nightly fuzz run --fuzz-dir marbhttp-header/fuzz fuzz_all -- -max_total_time=60
  ```
- **AFL++ (`cargo-afl` / `afl-fuzz`)**: `cargo install afl` or `apt install afl++` (target `proto_harness --stdin h1`)
- **honggfuzz (`cargo-hfuzz`)**: `cargo install honggfuzz` (target `proto_harness --stdin h1`)
- **LibAFL / LibAFLstar**: custom Rust fuzzers (`LIBAFL_DIR` or `libafl_cc`/`libaflstar` in `PATH`)
- **Grammar mutators** (`bench/verify/http_grammar.abnf` + `proto_harness --dump-grammar-seeds`): **Nautilus** (`NAUTILUS_DIR`), **GrammarMutator** (`GRAMMAR_MUTATOR_DIR`), **Gramatron** (`GRAMATRON_DIR`), **dippy_gram** (`DIPPY_GRAM_DIR`)
- **Stateful & QUIC/HTTP3 fuzzers** (`proto_harness --tcp-server 127.0.0.1:18080`, `--stdin h3`, `--emit-qlog`): **AFLNet** (`AFLNET_DIR`), **StateAFL** (`STATEAFL_DIR`), **NSFuzz** (`NSFUZZ_DIR`), **ChatAFL** (`CHATAFL_DIR`), **ProFuzzBench** (`PROFUZZBENCH_DIR`), **Nyx-Net** (`NYX_NET_DIR`), **LLM-Boofuzz** (`LLM_BOOFUZZ_DIR` / `boofuzz`), **QuicDrawH3** (`QUICDRAWH3_DIR`), **QUIC-Fuzz** (`QUIC_FUZZ_DIR`), **QUIC-Ivy** (`QUIC_IVY_DIR` / `ivy_check`), **QUIC-Tracker** (`QUIC_TRACKER_DIR`), **QUIC Interop** (`QUIC_INTEROP_DIR`), **qlog / qvis** (`QLOG_DIR` / `qvis`)

#### 2. RFC & Conformance Suites (RFC 9110 / 9111 / 9112 / 9113 / 9114 / 9651 / 3986)
- **Built-in**: `rfc_conformance` (deterministic RFC 9110/9111/9112/9113/9114/9651/3986 vectors)
- **HTTP/1.x**: **h1spec** (`H1SPEC_DIR`), **Http11Probe** (`HTTP11PROBE_DIR`)
- **HTTP/2 & HPACK**: **h2spec** (`go install github.com/summerwind/h2spec/cmd/h2spec@latest`), **hpack-test-case** (`HPACK_TEST_CASE_DIR`)
- **HTTP/3, QPACK & QUIC**: **h3spec** (`H3SPEC_DIR`), **h3i** (`cargo install h3i`), **ls-qpack** (`LS_QPACK_DIR` or cached via `run_h2_h3.sh --only ls-qpack`), **quic-go** (`QUIC_GO_DIR`), **tokio-quiche** (`TOKIO_QUICHE_DIR`)
- **Structured Fields**: **structured-field-tests** (`STRUCTURED_FIELD_TESTS_DIR`)

#### 3. Differential & Smuggling Suites
- **Built-in**: `sec_diff` (HTTP/1.x/2/3 & URL smuggling/desync corpus) and `difffuzz` (ABNF grammar-aware differential fuzzer)
- **External differential & desync suites**: **HTTP Garden** (`HTTP_GARDEN_DIR`), **FRAMESHIFTER** (`FRAMESHIFTER_DIR`), **T-Reqs** (`TREQS_DIR`), **HDiff** (`HDIFF_DIR`), **Mecone** (`MECONE_DIR`), **Gudifu** (`GUDIFU_DIR`), **Prism** (`PRISM_DIR`), **HDHUNTER** (`HDHUNTER_DIR`), **Narcissus** (`NARCISSUS_DIR`), **PulseParse** (`PULSEPARSE_DIR`), **URL Parser Diff Fuzzer** (`URL_DIFF_FUZZ_DIR`), **h2csmuggler** (`H2CSMUGGLER_DIR`), **http2smugl** (`HTTP2SMUGL_DIR`), **http2fuzz** (`HTTP2FUZZ_DIR`), **PortSwigger** (`PORTSWIGGER_DIR`), **http-desync-guardian** (`HTTP_DESYNC_GUARDIAN_DIR`), **HTTPWookiee** (`HTTPWOOKIEE_DIR`), **smugglex** (`SMUGGLEX_DIR`), **Smuggler** (`SMUGGLER_DIR`)

#### 4. Rust & Formal / C-ABI Verification Tools
- **Miri (`cargo +nightly miri test`)**:
  ```bash
  rustup toolchain install nightly --component miri rust-src
  ./scripts/miri_verify.sh          # full scalar/SWAR + unsafe-free no_std suites
  ./scripts/miri_verify.sh --quick  # faster subset (also run by .githooks/pre-push)
  ```
- **Kani (`cargo kani -p bench`)**: `cargo install --locked kani-verifier && cargo kani setup && cargo kani -p bench`
- **Rust deductive / specification verifiers**: **Verus** (`VERUS_DIR` / `verus`), **Prusti** (`PRUSTI_DIR` / `cargo-prusti`)
- **Format-verified parser generators / comparison baselines**: **DaeDaLus** (`DAEDALUS_DIR`), **EverParse** (`EVERPARSE_DIR`), **Hammer** (`HAMMER_DIR`), **Nail** (`NAIL_DIR`)
- **C-ABI model checking / symbolic execution / static verification** (`bench/verify/c_abi_oracle.c`): **CBMC** (`cbmc -DCBMC --bounds-check --pointer-check --function cbmc_harness_quic_varint bench/verify/c_abi_oracle.c`), **KLEE** (`klee`), **Frama-C** (`frama-c -wp bench/verify/c_abi_oracle.c`)
