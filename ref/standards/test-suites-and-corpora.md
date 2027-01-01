# Official Upstream Test Suites, Reference Servers & Conformance Corpora

Code-grounded catalog of ready-made official upstream HTTP test suites, reference servers, and fuzz/conformance corpora for `mustafa-phd/mh`.

**Core Principle**: Always adopt and pin official upstream test suites & corpora directly before writing synthetic conformance tests from scratch. All fetched corpora MUST live in a private local cache directory (`$MH_CORPORA_DIR` or `${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora`) and NEVER dirty the git working tree.

---

## 1. Unified Official Test Suites & Oracles Status Matrix

Status legend: **`VERIFIED`** (automated and passing in local workspace/corpora), **`WIRED (HOST-GATED)`** (live runner/adapter wired in `proto_harness` / `run_security_verify.sh`, executed automatically whenever the external binary is installed locally or required via `--strict`), **`PARTIAL`** (subset wired; remaining scope noted).

| Suite / Oracle | Status | Exact Crate / Module / Test Symbols | Exact Local Command |
|---|---|---|---|
| **`h2spec`** (`summerwind/h2spec`) | **`VERIFIED`** | `bench/src/bin/proto_harness.rs` (`--h2-tcp-server`), `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`), `bench/verify/run_security_verify.sh`, `marbhttp-h2` | `cargo run --release -p bench --bin rfc_conformance -- --require-external` (or `bench/verify/run_security_verify.sh --require-h2spec`) |
| **`h3spec`** (`kazu-yamamoto/h3spec`) | **`VERIFIED`** (corpus) / **`WIRED (HOST-GATED)`** (live QUIC) | Static corpus + live UDP H3/WebTransport conformance wired in `bench/src/bin/rfc_conformance.rs` (`run_h3spec_corpus`) + live QUIC+TLS 1.3 HTTP/3 server (`bench/src/bin/proto_harness.rs --features h3-quic --h3-quic-server`) wired in `bench/verify/run_security_verify.sh` | `cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test` & `bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora && cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`h3i`** (`cloudflare/quiche` `h3i` interactive H3 probe) | **`WIRED (HOST-GATED)`** | Wired against `proto_harness --features h3-quic --h3-quic-server` via `proto_harness --emit-h3i-qlog` and `run_h3i_against_server` in `bench/verify/run_security_verify.sh` (verified by `--self-test`) | `bench/verify/run_security_verify.sh` (auto-runs `h3i` with `--verify-peer=false --qlog-input` when installed) |
| **`quic-interop-runner`** (`quic-interop/quic-interop-runner`) | **`WIRED (HOST-GATED)`** | `bench/src/bin/proto_harness.rs` (`--quic-interop-endpoint`, `run_quic_interop_endpoint` behind `--features h3-quic`) + `prepare_quic_interop_adapter` in `bench/verify/run_security_verify.sh` (verified by `--self-test`) | `cargo run --release -p bench --features h3-quic --bin proto_harness -- --quic-interop-endpoint` |
| **`ls-qpack`** (`litespeedtech/ls-qpack` `interop-decode`) | **`WIRED (HOST-GATED)`** | QPACK wire differential oracle resolver (`interop-decode` / `LS_QPACK_ORACLE`) wired in `bench/verify/run_security_verify.sh` (verified by `--self-test`) + `bench/src/bin/rfc_conformance.rs` (`wire_diff_h1_qpack` oracle) | `bench/verify/run_security_verify.sh` (auto-runs `interop-decode` when installed) |
| **`h1spec`** (RFC 9112 live TCP probe) | **`WIRED (HOST-GATED)`** | Built-in RFC 9110/9111/9112 + loopback TCP conformance in `bench/src/bin/rfc_conformance.rs` (`run_rfc9110_9111_9112_h1spec`, `run_loopback_tcp_conformance`) + external `h1spec` oracle hook in `bench/verify/run_security_verify.sh` | `cargo run --release -p bench --bin rfc_conformance` |
| **`httpbin`** (`postmanlabs/httpbin` parity) | **`VERIFIED`** | `bench/src/bin/httpbin_mh.rs`, `bench/src/httpbin_mh/{mod.rs, handlers.rs, parity.rs, json.rs, kqueue.rs, assets.rs, mt19937.rs}`, `bench/tests/{httpbin_mh_smoke.rs, httpbin_mh_parity.rs}`, `scripts/_compliance_common.sh` (`mh_run_httpbin_mh_tests`) | `cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity` |
| **`hpack-test-case`** (`http2jp/hpack-test-case`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_hpack_test_case_corpus`), `marbhttp-h2/src/hpack/{decode.rs, encode.rs, table.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`structured-field-tests`** (`httpwg/structured-field-tests`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_structured_fields_corpus`), `marbhttp-header-secure/src/priority.rs` (`sfv`, `ExtensiblePriority`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`qifs`** (`qpackers/qifs`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_qifs_corpus`), `marbhttp-h3/src/{qpack.rs, qpack_enc.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-url`** (WPT `urltestdata.json`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_url_corpus`), `marbhttp-header-secure/src/uri.rs`, `marbhttp-header/src/lib.rs` (`uri`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`llhttp`** (`nodejs/llhttp` fixtures) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_llhttp_corpus`), `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`http-garden`** (`narfindustries/http-garden`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_http_garden_corpus`), `bench/src/bin/sec_diff.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-eventsource`** (WPT `eventsource/resources/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_eventsource_corpus`), `marbhttp-body/src/sse.rs`, `marbhttp-body-secure/src/sse.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-cookies` & `wpt-cors`** (WPT `cookies/` + `cors/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_cookies_corpus`, `run_wpt_cors_corpus`), `marbhttp-header-secure/src/{cookie.rs, cors.rs, origin.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`cache-tests`** (`http-tests/cache-tests`, RFC 9111) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_cache_tests_corpus`), `marbhttp-header/src/cache.rs`, `marbhttp-header-secure/src/cdn_cache.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-fetch-headers`** (WPT `fetch/api/headers/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_fetch_headers_corpus`), `marbhttp-header-secure/src/{validate.rs, header_map.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-mimesniff`** (WPT `mimesniff/mime-types/resources/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_mimesniff_corpus`), `marbhttp-header/src/media.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`rfc9421` / `rfc9530`** (HTTP Signatures & Digest Fields) | **`VERIFIED`** | `marbhttp-header-secure/src/{http_sig.rs, sig_crypto.rs, digest.rs}`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs`, `marbhttp-header-secure/tests/cases/{hardening_perf_rfcs.rs, shared_primitives.rs}`, `marbhttp-body/tests/cases/digest.rs`, `marbhttp-body-secure/tests/cases/digest_verify.rs` | `cargo test --release -p marbhttp-header-secure --test integration && cargo test --release -p marbhttp-body --test integration && cargo test --release -p marbhttp-body-secure --test integration` |
| **Miri Strict Provenance** (`-Zmiri-strict-provenance`) | **`VERIFIED`** | `scripts/miri_verify.sh`, `marbhttp-header` (`unsafe` scalar/SWAR + AVX2 paths) + all 5 `#![forbid(unsafe_code)]` crates | `bash scripts/miri_verify.sh --check-targets` (and `--quick` / `--full` with nightly Miri) |
| **Kani Bounded Model Checking** | **`VERIFIED`** | `bench/src/kani_proofs.rs` (`70` `kani_harness!` harnesses, replayed via `fuzz_all`) + `marbhttp-header/src/kani_proofs.rs` (`34` `#[kani::proof]` harnesses incl. NEON, AVX-512 & direct-unsafe = `104` total) | `cargo kani -p bench && cargo kani -p marbhttp-header` (or standard Rust replay: `cargo run --release -p bench --bin fuzz_all -- --iters 500`) |
| **Rattle / AnTT Formal Verification** | **`VERIFIED`** (Stage 1 + `847/847` Differential) / **`WIRED (HOST-GATED)`** (Stage 2 Bazel) | `verification/antt/src/` (`21` `.antt` modules, `5,723` LOC, `416` `pub` theorems/defs), `verification/rattle/` (`18` crates, `847` `#[total]` `.rt` kernels / `246` slice+loop, `20,731` `.rt` LOC), `bench/build.rs`, `bench/tests/rattle_differential.rs` (`48` tests, `847/847 = 100%` live coverage) | `bash scripts/verify_guardrails.sh --strict-provenance-zero` / `antt check --no-cache verification/antt/src` / `cargo test --release -p bench --test rattle_differential` |

---

## 2. Already Integrated in `bench/` (Verified Inventory)

### 2.1 Built-in Conformance, Differential & Loopback Binaries (`bench/src/bin/`)

| Binary / Script | Exact File Path | Scope & Verified Coverage |
|---|---|---|
| `rfc_conformance` | `bench/src/bin/rfc_conformance.rs` (`3,684` lines) | Runs built-in RFC 9110/9111/9112/9113/9114/3986/9421/9530/9651 conformance groups, loopback TCP H1 + h2c, live UDP H3/WebTransport conformance, truthful machine-readable JSON compliance traceability (`--json` emitting per-suite `compliance` & `by_status` `compliance_summary` across RFCs, CWEs, OWASP ASVS 5.0, NIST SP 800-53/SSDF, and ISO 29119), plus all `24` synchronized official upstream corpora suites via `--corpora-dir <dir> [--strict]`. |
| `sec_diff` | `bench/src/bin/sec_diff.rs` (`332` lines) | Monotonicity & smuggling differential oracle across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, URI, Range, `HeaderMap`, `cond`, H2, and H3. |
| `difffuzz` | `bench/src/bin/difffuzz.rs` (`407` lines) | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`). |
| `fuzz_all` | `bench/src/bin/fuzz_all.rs` (`129` lines) | Delegates token-aware & stateful H2/H3/QUIC/WebTransport fuzzing to `bench/src/stateful_fuzz.rs` (`1,534` lines) + replays all `70` `bench/src/kani_proofs.rs` harnesses in standard Rust builds. |
| `proto_harness` | `bench/src/bin/proto_harness.rs` (`998` lines) | Exposes `--self-test`, `--stdin`, `--tcp-server` (H1), `--h2-tcp-server` (h2c, with explicit `h2spec` gating), `--h3-udp-server`, `--h3-quic-server` / `--h3-quic-client` / `--quic-interop-endpoint` (live QUIC+TLS 1.3 HTTP/3 via `--features h3-quic` / `QuinnH3Connection`), `--emit-qlog`, `--emit-h3i-qlog`, and `--dump-grammar-seeds`. |
| `run_security_verify.sh` | `bench/verify/run_security_verify.sh` (`2,130` lines) | Orchestrates all built-in gates, `--self-test`, truthful machine-readable JSON compliance reporting (`--json`, `--report-json <path>` with RFC/CWE/OWASP ASVS 5.0/NIST SP 800-53/SSDF/ISO 29119 `compliance_summary` & `control_status`), optional `--fetch-corpora`, `h2spec`, live QUIC+TLS 1.3 HTTP/3 (`proto_harness --features h3-quic --self-test` + `h3spec` / `h3i` / `quic-interop-runner` / `ls-qpack` `interop-decode`), `libFuzzer` + ASan (`10` targets across `fuzz/` & `marbhttp-header/fuzz/`), Valgrind, Miri, Kani, CBMC, and Stage 1 AnTT. |

### 2.2 Twenty-Three Pinned Fetches / Twenty-Four Synchronized Official Upstream Corpora (All Wired)

Fetched and cryptographically verified (pinned commit SHA or SHA-256) by `bench/verify/fetch_official_corpora.sh` (`476` lines), executed by `bench/src/bin/rfc_conformance.rs --corpora-dir <dir> --strict`, and 1:1 synchronized by `scripts/verify_guardrails.sh` (`24 official corpora synchronized`):

| # | Upstream Suite / Corpus | Pinned Ref / SHA-256 in `fetch_official_corpora.sh` | Loader in `bench/src/bin/rfc_conformance.rs` | Target `marbhttp-*` Crates |
|---|---|---|---|---|
| 1 | **`http2jp/hpack-test-case`** (RFC 7541 HPACK wire test vectors) | `8a1406e7d14bfcb6c046021f13cc15cfb162726d` | `run_hpack_test_case_corpus` (L1164) | `marbhttp-h2` (`HpackDecoder`, `HpackEncoder`) |
| 2 | **`httpwg/structured-field-tests`** (RFC 9651 & RFC 9218 Priority) | `d2631437ac370a3a231be9f1d71aa8bfbf91a007` | `run_structured_fields_corpus` (L1530) | `marbhttp-header-secure` (`sfv`, `ExtensiblePriority`), `marbhttp-h2`, `marbhttp-h3` |
| 3 | **WPT `urltestdata.json`** (WHATWG / RFC 3986 URI edge cases) | `a505199f312a5d26a26cc9e79c6d054240ba142b` (SHA-256 `3a3b289969b3...40af3`) | `run_wpt_url_corpus` (L1692) | `marbhttp-header-secure` (`uri`), `marbhttp-header` |
| 4 | **`qpackers/qifs`** (RFC 9204 QPACK interop vectors) | `da52cd936b3e34dac7ac12aa8066fc57676af106` | `run_qifs_corpus` (L1733) | `marbhttp-h3` (`QpackDecoder`, `QpackEncoder`) |
| 5 | **`narfindustries/http-garden`** (Differential request-smuggling corpus) | `b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e` | `run_http_garden_corpus` (L1818) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 6 | **`nodejs/llhttp`** (HTTP/1.1 request & response parser fixtures) | `485eb19ecd469c37e40e3d5ae444415c7c4b2eae` | `run_llhttp_corpus` (L1907) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 7 | **WPT `eventsource/resources/`** (WHATWG Server-Sent Events fixtures) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_eventsource_corpus` (L1935) | `marbhttp-body` (`sse`), `marbhttp-body-secure` (`sse`) |
| 8 | **`kazu-yamamoto/h3spec`** (RFC 9114 / RFC 9204 HTTP/3 conformance vectors) | `45444f7cb9b4bbe7a9a7295144352ab16c3064ed` | `run_h3spec_corpus` (L1948) | `marbhttp-h3` (`H3Connection`, `QpackDecoder`) |
| 9a | **WPT `cookies/`** (`wpt-cookies-cors` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cookies_corpus` (L2068) | `marbhttp-header-secure` (`cookie`) |
| 9b | **WPT `cors/`** (`wpt-cookies-cors` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cors_corpus` (L2250) | `marbhttp-header-secure` (`cors`, `origin`) |
| 10 | **`http-tests/cache-tests`** (RFC 9111 HTTP caching suite) | `39450150029596b5da5bb4a380d91e06c9844faa` (override via `--cache-tests-sha`) | `run_cache_tests_corpus` (L2631) | `marbhttp-header` (`cache`), `marbhttp-header-secure` (`cdn_cache`) |
| 11 | **WPT `fetch/api/headers/`** (`wpt-fetch-headers` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_fetch_headers_corpus` (L2828) | `marbhttp-header-secure` (`validate`, `header_map`) |
| 12 | **WPT `mimesniff/mime-types/resources/`** (`wpt-mimesniff` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_mimesniff_corpus` (L2921) | `marbhttp-header` (`media`) |
| 13 | **WPT `fetch/range/`** (`wpt-range` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_range_corpus` (L2989) | `marbhttp-header-secure` (`range`), `marbhttp-header` (`range`) |
| 14 | **WPT `fetch/http-cache/`** (`wpt-cache` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cache_corpus` (L3035) | `marbhttp-header-secure` (`cache`, `cond`) |
| 15 | **WPT `content-security-policy/`** (`wpt-csp` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_csp_corpus` (L3069) | `marbhttp-header-secure` (`csp`) |
| 16 | **WPT `referrer-policy/`** (`wpt-referrer` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_referrer_corpus` (L3095) | `marbhttp-header-secure` (`browser_sec`) |
| 17 | **`w3c/trace-context`** (`w3c-trace-context` `test/`) | `acab820be9db7b3433668baa5cdd43f57f4c4be0` (sparse checkout) | `run_w3c_trace_context_corpus` (L3141) | `marbhttp-header-secure` (`trace_context`) |
| 18 | **WPT `clear-site-data/`** (`wpt-clear-site-data` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_clear_site_data_corpus` (L3183) | `marbhttp-header-secure` (`browser_sec`) |
| 19 | **WPT `html/cross-origin-opener-policy/`** (`wpt-coop` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_coop_corpus` (L3207) | `marbhttp-header-secure` (`browser_sec`) |
| 20 | **WPT `html/cross-origin-embedder-policy/`** (`wpt-coep` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_coep_corpus` (L3232) | `marbhttp-header-secure` (`browser_sec`) |
| 21 | **WPT `fetch/metadata/`** (`wpt-fetch-metadata` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_fetch_metadata_corpus` (L3257) | `marbhttp-header-secure` (`browser_sec`) |
| 22 | **WPT `permissions-policy/`** (`wpt-permissions-policy` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_permissions_policy_corpus` (L3306) | `marbhttp-header-secure` (`browser_sec`) |
| 23 | **WPT `server-timing/`** (`wpt-server-timing` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_server_timing_corpus` (L3331) | `marbhttp-header-secure` (`server_timing`) |

### 2.3 Live External Conformance & Wire-Interop Runners (Already Wired)

| Tool | Upstream Repository | Current Wiring in `mustafa-phd/mh` |
|---|---|---|
| **`summerwind/h2spec`** | `https://github.com/summerwind/h2spec` | Wired for live TCP execution in both `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`, L1992) and `bench/verify/run_security_verify.sh`: spawns `proto_harness --h2-tcp-server 127.0.0.1:<port>` and runs `h2spec`. Fails hard when `--require-external` / `--require-h2spec` / `--strict` is passed and `h2spec` is missing. |
| **`kazu-yamamoto/h3spec`** | `https://github.com/kazu-yamamoto/h3spec` | Both static corpus vectors (`rfc_conformance.rs::run_h3spec_corpus`) and live QUIC+TLS 1.3 execution against `proto_harness --features h3-quic --h3-quic-server` are wired in `bench/verify/run_security_verify.sh`. |
| **`cloudflare/quiche` `h3i`** | `https://github.com/cloudflare/quiche/tree/master/h3i` | Wired in `bench/verify/run_security_verify.sh` (`run_h3i_against_server`): generates a qlog replay file via `proto_harness --emit-h3i-qlog` and executes `h3i` with `--verify-peer=false --qlog-input` against `proto_harness --h3-quic-server`, failing on non-200 status. |
| **`quic-interop-runner`** | `https://github.com/quic-interop/quic-interop-runner` | Wired via `proto_harness --features h3-quic --quic-interop-endpoint` (`run_quic_interop_endpoint`) and `prepare_quic_interop_adapter` in `bench/verify/run_security_verify.sh`. |
| **`ls-qpack` (`interop-decode`)** | `https://github.com/litespeedtech/ls-qpack` | Wired via `interop-decode` / `LS_QPACK_ORACLE` detection in `bench/verify/run_security_verify.sh` (tested in `--self-test`) alongside built-in QPACK differential coverage in `rfc_conformance.rs`. |

### 2.4 External Competitor & Interop Reference Sources Already Tracked (`bench/competitors_ext/`)

`bench/competitors_ext/` contains harness subdirectories and pinned build/test scripts for **`ls-qpack`**, **`ls-hpack`**, **`h2o`**, **`h2o-h3`**, **`nghttp2`**, **`nghttp3`**, **`ngtcp2`**, **`quiche`**, **`quiche_e2e`**, **`quinn`**, **`llhttp`**, **`picohttpparser`**, **`lsquic`**, **`msquic`**, **`quicly`**, **`s2n-quic`**, **`hyperium-h2`**, **`hyperium-h3`**, **`ntex-h2`**, **`h3`**, **`uWebSockets`**, **`xitca-web`**, **`faf`**, **`hparse`**, **`codecs`**, and **`e2e_servers`**, verified offline by `bench/competitors_ext/test_*.sh` and `bench/competitors_ext/test_merge_report.py`.

---

## 3. Adoption Checklist Status

### Completed Upstream Corpora & Live Runners
- [x] **P1.1 — WPT `cookies/`**: Wired in `bench/verify/fetch_official_corpora.sh` (`wpt-cookies-cors`) and `bench/src/bin/rfc_conformance.rs` (`run_wpt_cookies_corpus`).
- [x] **P1.2 — WPT `cors/`, `fetch/api/headers/`, & `mimesniff/`**: Wired in `bench/verify/fetch_official_corpora.sh` and `bench/src/bin/rfc_conformance.rs` (`run_wpt_cors_corpus`, `run_wpt_fetch_headers_corpus`, `run_wpt_mimesniff_corpus`).
- [x] **P1.3 — `http-tests/cache-tests`, WPT security/cache/range/timing, `w3c/trace-context`, & `http-garden`/`llhttp` strict mode**: All 23 pinned fetches / 24 suites synchronized by `scripts/verify_guardrails.sh` and executed with `--strict`.
- [x] **P2.1 — `bench/src/bin/httpbin_mh.rs` (`postmanlabs/httpbin` parity)**: Full-parity non-blocking `marbhttp`-backed `httpbin` server verified by `bench/tests/httpbin_mh_smoke.rs`, `bench/tests/httpbin_mh_parity.rs`, `test_httpbin.py`, and `judge.py`.
- [x] **P2.2 — Live `h3spec`, `h3i`, `quic-interop-runner`, and `ls-qpack` (`interop-decode`) hooks**: Wired in `bench/src/bin/proto_harness.rs` (`--features h3-quic`) and `bench/verify/run_security_verify.sh` (verified offline by `--self-test`).

### Remaining Optional Cross-Implementation Interop Enhancements
- [ ] **P3.1 — Direct `nghttp2` / `nghttp3` / `quiche` / `h2o` wire-vector cross-check harness**: Reuse pinned sources in `bench/competitors_ext/sources.json` to cross-verify Extended CONNECT, Capsule, and dynamic-table HPACK/QPACK wire streams directly in `bench/`.

---

## 4. Quick-Reference Commands (Already Working Today)

```bash
# 1. Fetch & cryptographically verify all 23 pinned official upstream corpora (24 suites)
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora

# 2. Run built-in RFC conformance + all 24 official corpora suites in strict mode
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict

# 3. Run smuggling differential oracle, grammar diff-fuzzer, and all-API fuzzer
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --bin proto_harness -- --self-test

# 4. Run full local security + conformance + h2spec/h3spec/h3i/QIR/QPACK + Miri + Kani + AnTT suite
bench/verify/run_security_verify.sh --fetch-corpora
```
