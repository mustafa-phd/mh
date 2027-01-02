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
| **`h1spec` & H1 wire oracle** (RFC 9112 live TCP probe) | **`VERIFIED`** (built-in) / **`WIRED (HOST-GATED)`** (`h1spec`) | Built-in RFC 9110/9111/9112 + loopback TCP conformance in `bench/src/bin/rfc_conformance.rs` (`run_rfc9110_9111_9112_h1spec`, `run_loopback_tcp_conformance`) + `run_h1_wire_conformance_oracle` & external `h1spec` oracle hook in `bench/verify/run_security_verify.sh` | `cargo run --release -p bench --bin rfc_conformance` |
| **`httpbin` & `go-httpbin`** (`postmanlabs/httpbin` & `mccutchen/go-httpbin` parity) | **`VERIFIED`** | `bench/src/bin/httpbin_mh.rs`, `bench/src/httpbin_mh/{mod.rs, handlers.rs, parity.rs, json.rs, kqueue.rs, assets.rs, mt19937.rs}`, `bench/tests/{httpbin_mh_smoke.rs, httpbin_mh_parity.rs}`, `scripts/_compliance_common.sh` (`mh_run_httpbin_mh_tests`, `mh_resolve_go_httpbin_bin`, `HTTPBIN_REF_BACKEND=go-httpbin`) | `cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity` |
| **`hpack-test-case`** (`http2jp/hpack-test-case`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_hpack_test_case_corpus`), `marbhttp-h2/src/hpack/{decode.rs, encode.rs, table.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`structured-field-tests`** (`httpwg/structured-field-tests`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_structured_fields_corpus`), `marbhttp-header-secure/src/priority.rs` (`sfv`, `ExtensiblePriority`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`qifs`** (`qpackers/qifs`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_qifs_corpus`), `marbhttp-h3/src/{qpack.rs, qpack_enc.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-url`** (WPT `urltestdata.json`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_url_corpus`), `marbhttp-header-secure/src/uri.rs`, `marbhttp-header/src/lib.rs` (`uri`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`llhttp`** (`nodejs/llhttp` fixtures) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_llhttp_corpus`), `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`http-garden`** (`narfindustries/http-garden`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_http_garden_corpus`), `bench/src/bin/sec_diff.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-eventsource`** (WPT `eventsource/resources/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_eventsource_corpus`), `marbhttp-body/src/sse.rs`, `marbhttp-body-secure/src/sse.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-cookies` & `wpt-cors`** (WPT `cookies/` + `cors/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_cookies_corpus`, `run_wpt_cors_corpus`), `marbhttp-header-secure/src/{cookie.rs, cors.rs, origin.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`cache-tests`** (`http-tests/cache-tests`, RFC 9111) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_cache_tests_corpus`), `marbhttp-header-secure/src/{cache.rs, cdn_cache.rs}` (`cache` re-exported by `marbhttp-header/src/cache.rs`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-fetch-headers`** (WPT `fetch/api/headers/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_fetch_headers_corpus`), `marbhttp-header-secure/src/{validate.rs, header_map.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-mimesniff`** (WPT `mimesniff/mime-types/resources/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_mimesniff_corpus`), `marbhttp-header-secure/src/media.rs` (re-exported by `marbhttp-header/src/media.rs`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`rfc9458-ohttp` / `rfc9368-quic-cvn` / `rfc9209-proxy-status`** | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_rfc9458_ohttp_corpus`, `run_rfc9368_quic_cvn_corpus`, `run_rfc9209_proxy_status_corpus`), `marbhttp-header-secure/src/{ohttp.rs, proxy_status.rs}`, `marbhttp-h3/src/{quic.rs, masque.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`rfc9421` / `rfc9530`** (HTTP Signatures & Digest Fields) | **`VERIFIED`** | `marbhttp-header-secure/src/{http_sig.rs, sig_crypto.rs, digest.rs}`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs`, `marbhttp-header-secure/tests/cases/{hardening_perf_rfcs.rs, shared_primitives.rs}`, `marbhttp-body/tests/cases/digest.rs`, `marbhttp-body-secure/tests/cases/digest_verify.rs` | `cargo test --release -p marbhttp-header-secure --test integration && cargo test --release -p marbhttp-body --test integration && cargo test --release -p marbhttp-body-secure --test integration` |
| **Miri Strict Provenance** (`-Zmiri-strict-provenance`) | **`VERIFIED`** | `scripts/miri_verify.sh`, `marbhttp-header` (`unsafe` scalar/SWAR + AVX2 paths) + all 5 `#![forbid(unsafe_code)]` crates | `bash scripts/miri_verify.sh --check-targets` (and `--quick` / `--full` with nightly Miri) |
| **Kani Bounded Model Checking** | **`VERIFIED`** | `bench/src/kani_proofs.rs` (`102` `kani_harness!` harnesses, replayed via `fuzz_all`) + `marbhttp-header/src/kani_proofs.rs` (`40` `#[kani::proof]` harnesses incl. NEON, AVX-512 & direct-unsafe = `142` total) | `cargo kani -p bench && cargo kani -p marbhttp-header` (or standard Rust replay: `cargo run --release -p bench --bin fuzz_all -- --iters 500`) |
| **Rattle / AnTT Formal Verification** | **`VERIFIED`** (Stage 1 + `244/244` Differential + `9,344/9,344` Live Diff) / **`WIRED (HOST-GATED)`** (Stage 2 Bazel) | `verification/antt/src/` (`21` `.antt` modules, `5,723` LOC, `537` `pub` decls), `verification/rattle/` (`18` crates, `3,020` admitted specs, `2,842` `#[total]` `.rt` kernels / `2,235` unique / `321` `&mut [u8]` / `2,186` slice+loop, `65,456 / 121,251 = 53.98%` honest `dedup_exec`, `antt_contracts_to_rust.py`, `verify_live_diff.py`, `live_diff_expanded.rs`), `bench/build.rs`, `bench/tests/rattle_differential.rs` (`244/244` tests) | `bash scripts/verify_guardrails.sh --strict-provenance-zero` / `antt check --no-cache verification/antt/src` / `cargo test --release -p bench --test rattle_differential` |

---

## 2. Already Integrated in `bench/` (Verified Inventory)

### 2.1 Built-in Conformance, Differential & Loopback Binaries (`bench/src/bin/`)

| Binary / Script | Exact File Path | Scope & Verified Coverage |
|---|---|---|
| `rfc_conformance` | `bench/src/bin/rfc_conformance.rs` (`6,502` lines) | Runs built-in RFC 9110/9111/9112/9113/9114/3986/9209/9368/9421/9458/9530/9651 conformance groups (`350+` checks), loopback TCP H1 + h2c, live UDP H3/WebTransport conformance, truthful machine-readable JSON compliance traceability (`--json` emitting per-suite `compliance` & `by_status` `compliance_summary` across RFCs, CWEs, OWASP ASVS 5.0, NIST SP 800-53/SSDF, and ISO 29119), plus all `35` synchronized official upstream corpora suites via `--corpora-dir <dir> [--strict]`. |
| `sec_diff` | `bench/src/bin/sec_diff.rs` (`349` lines) | Monotonicity & smuggling differential oracle across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, URI, Range, `HeaderMap`, `cond`, H2, and H3. |
| `difffuzz` | `bench/src/bin/difffuzz.rs` (`416` lines) | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`). |
| `fuzz_all` | `bench/src/bin/fuzz_all.rs` (`134` lines) | Delegates token-aware & stateful H2/H3/QUIC/WebTransport fuzzing to `bench/src/stateful_fuzz.rs` (`1,895` lines) + replays all `102` `bench/src/kani_proofs.rs` harnesses in standard Rust builds. |
| `proto_harness` | `bench/src/bin/proto_harness.rs` (`1,168` lines) | Exposes `--self-test`, `--stdin`, `--tcp-server` (H1), `--h2-tcp-server` (h2c, with explicit `h2spec` gating), `--h3-udp-server`, `--h3-quic-server` / `--h3-quic-client` / `--quic-interop-endpoint` (live QUIC+TLS 1.3 HTTP/3 via `--features h3-quic` / `QuinnH3Connection`), `--emit-qlog`, `--emit-h3i-qlog`, and `--dump-grammar-seeds`. |
| `run_security_verify.sh` | `bench/verify/run_security_verify.sh` (`2,695` lines) | Orchestrates all built-in gates, `--self-test`, truthful machine-readable JSON compliance reporting (`--json`, `--report-json <path>`), `run_h1_wire_conformance_oracle`, `go-httpbin` / `httpbin` diff parity, optional `--fetch-corpora`, `h2spec`, live QUIC+TLS 1.3 HTTP/3 (`proto_harness --features h3-quic --self-test` + `h3spec` / `h3i` / `quic-interop-runner` / `ls-qpack` `interop-decode`), `libFuzzer` + ASan (`12` targets across `fuzz/` & `marbhttp-header/fuzz/`), Valgrind, Miri, Kani, CBMC, and Stage 1 AnTT. |

### 2.2 Thirty-Four Pinned Fetches / Thirty-Five Synchronized Official Upstream Corpora (All Wired)

Fetched and cryptographically verified (pinned commit SHA or SHA-256) by `bench/verify/fetch_official_corpora.sh` (`608` lines), executed by `bench/src/bin/rfc_conformance.rs --corpora-dir <dir> --strict`, and 1:1 synchronized by `scripts/verify_guardrails.sh` (`35 official corpora synchronized`):

| # | Upstream Suite / Corpus | Pinned Ref / SHA-256 in `fetch_official_corpora.sh` | Loader in `bench/src/bin/rfc_conformance.rs` | Target `marbhttp-*` Crates |
|---|---|---|---|---|
| 1 | **`http2jp/hpack-test-case`** (RFC 7541 HPACK wire test vectors) | `8a1406e7d14bfcb6c046021f13cc15cfb162726d` | `run_hpack_test_case_corpus` (L2139) | `marbhttp-h2` (`HpackDecoder`, `HpackEncoder`) |
| 2 | **`httpwg/structured-field-tests`** (RFC 9651 & RFC 9218 Priority) | `d2631437ac370a3a231be9f1d71aa8bfbf91a007` | `run_structured_fields_corpus` (L2576) | `marbhttp-header-secure` (`sfv`, `ExtensiblePriority`), `marbhttp-h2`, `marbhttp-h3` |
| 3 | **WPT `urltestdata.json`** (WHATWG / RFC 3986 URI edge cases) | `a505199f312a5d26a26cc9e79c6d054240ba142b` (SHA-256 `3a3b289969b3...40af3`) | `run_wpt_url_corpus` (L2780) | `marbhttp-header-secure` (`uri`), `marbhttp-header` |
| 4 | **`qpackers/qifs`** (RFC 9204 QPACK interop vectors) | `da52cd936b3e34dac7ac12aa8066fc57676af106` | `run_qifs_corpus` (L2898) | `marbhttp-h3` (`QpackDecoder`, `QpackEncoder`) |
| 5 | **`narfindustries/http-garden`** (Differential request-smuggling corpus) | `b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e` | `run_http_garden_corpus` (L3060) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 6 | **`nodejs/llhttp`** (HTTP/1.1 request & response parser fixtures) | `485eb19ecd469c37e40e3d5ae444415c7c4b2eae` | `run_llhttp_corpus` (L3176) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 7 | **WPT `eventsource/resources/`** (WHATWG Server-Sent Events fixtures) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_eventsource_corpus` (L3219) | `marbhttp-body` (`sse`), `marbhttp-body-secure` (`sse`) |
| 8 | **`kazu-yamamoto/h3spec`** (RFC 9114 / RFC 9204 HTTP/3 conformance vectors) | `45444f7cb9b4bbe7a9a7295144352ab16c3064ed` | `run_h3spec_corpus` (L3263) | `marbhttp-h3` (`H3Connection`, `QpackDecoder`) |
| 9a | **WPT `cookies/`** (`wpt-cookies-cors` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cookies_corpus` (L3476) | `marbhttp-header-secure` (`cookie`) |
| 9b | **WPT `cors/`** (`wpt-cookies-cors` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cors_corpus` (L3654) | `marbhttp-header-secure` (`cors`, `origin`) |
| 10 | **`http-tests/cache-tests`** (RFC 9111 HTTP caching suite) | `39450150029596b5da5bb4a380d91e06c9844faa` (override via `--cache-tests-sha`) | `run_cache_tests_corpus` (L4028) | `marbhttp-header-secure` (`cache`, `cdn_cache`), `marbhttp-header` |
| 11 | **WPT `fetch/api/headers/`** (`wpt-fetch-headers` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_fetch_headers_corpus` (L4225) | `marbhttp-header-secure` (`validate`, `header_map`) |
| 12 | **WPT `mimesniff/mime-types/resources/`** (`wpt-mimesniff` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_mimesniff_corpus` (L4319) | `marbhttp-header-secure` (`media`), `marbhttp-header` |
| 13 | **WPT `fetch/range/`** (`wpt-range` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_range_corpus` (L4522) | `marbhttp-header-secure` (`range`), `marbhttp-header` (`range`) |
| 14 | **WPT `fetch/http-cache/`** (`wpt-cache` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_cache_corpus` (L4657) | `marbhttp-header-secure` (`cache`, `cond`) |
| 15 | **WPT `content-security-policy/`** (`wpt-csp` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_csp_corpus` (L4830) | `marbhttp-header-secure` (`csp`) |
| 16 | **WPT `referrer-policy/`** (`wpt-referrer` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_referrer_corpus` (L4844) | `marbhttp-header-secure` (`browser_sec`) |
| 17 | **`w3c/trace-context`** (`w3c-trace-context` `test/`) | `acab820be9db7b3433668baa5cdd43f57f4c4be0` (sparse checkout) | `run_w3c_trace_context_corpus` (L4888) | `marbhttp-header-secure` (`trace_context`) |
| 18 | **WPT `clear-site-data/`** (`wpt-clear-site-data` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_clear_site_data_corpus` (L4950) | `marbhttp-header-secure` (`browser_sec`) |
| 19 | **WPT `html/cross-origin-opener-policy/`** (`wpt-coop` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_coop_corpus` (L4964) | `marbhttp-header-secure` (`browser_sec`) |
| 20 | **WPT `html/cross-origin-embedder-policy/`** (`wpt-coep` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_coep_corpus` (L4985) | `marbhttp-header-secure` (`browser_sec`) |
| 21 | **WPT `fetch/metadata/`** (`wpt-fetch-metadata` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_fetch_metadata_corpus` (L5006) | `marbhttp-header-secure` (`browser_sec`) |
| 22 | **WPT `permissions-policy/`** (`wpt-permissions-policy` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_permissions_policy_corpus` (L5058) | `marbhttp-header-secure` (`browser_sec`) |
| 23 | **WPT `server-timing/`** (`wpt-server-timing` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_server_timing_corpus` | `marbhttp-header-secure` (`server_timing`) |
| 24 | **WPT `websockets/`** (`wpt-websockets` sparse checkout) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_websockets_corpus` (L5642) | `marbhttp-header-secure` (`websocket`), `marbhttp-body` (`ws_deflate`) |
| 25 | **WPT `fetch/compression-dictionary/`** (`wpt-compression-dictionary`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_compression_dictionary_corpus` (L5678) | `marbhttp-header-secure` (`compression_dict`), `marbhttp-body` (`dcb`/`dcz`) |
| 26 | **WPT `urlpattern/resources/`** (`wpt-urlpattern`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_urlpattern_corpus` (L5702) | `marbhttp-header-secure` (`uri`) |
| 27 | **WPT `fetch/nosniff/`** (`wpt-nosniff`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_nosniff_corpus` (L5749) | `marbhttp-header-secure` (`browser_sec`, `media`) |
| 28 | **WPT `fetch/content-length/`** (`wpt-content-length`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_content_length_corpus` (L5767) | `marbhttp-header-secure` (`validate`), `marbhttp-body-secure` |
| 29 | **WPT `fetch/content-type/`** (`wpt-content-type`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_content_type_corpus` (L5790) | `marbhttp-header-secure` (`media`) |
| 30 | **WPT `fetch/stale-while-revalidate/`** (`wpt-stale-while-revalidate`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_stale_while_revalidate_corpus` (L5808) | `marbhttp-header-secure` (`cache`) |
| 31 | **WPT `fetch/content-disposition/`** (`wpt-content-disposition`) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_content_disposition_corpus` (L5826) | `marbhttp-header-secure` (`content_disposition`) |
| 32 | **IETF RFC 9458 (`rfc9458-ohttp`)** (OHTTP Appendix A wire vectors) | SHA-256 `55f13cb7b350...effa99350` (`rfc9458.txt`) | `run_rfc9458_ohttp_corpus` | `marbhttp-header-secure` (`ohttp`) |
| 33 | **IETF RFC 9368 (`rfc9368-quic-cvn`)** (QUIC Compatible Version Negotiation vectors) | SHA-256 `b0d89b1a5d4c...dd5c34122a` (`rfc9368.txt`) | `run_rfc9368_quic_cvn_corpus` | `marbhttp-h3` (`quic`) |
| 34 | **IETF RFC 9209 (`rfc9209-proxy-status`)** (`Proxy-Status` header example vectors) | SHA-256 `f8fad90cdc25...83406f9da1` (`rfc9209.txt`) | `run_rfc9209_proxy_status_corpus` | `marbhttp-header-secure` (`proxy_status`), `marbhttp-h3` (`masque`) |

### 2.3 Live External Conformance & Wire-Interop Runners (Already Wired)

| Tool | Upstream Repository | Current Wiring in `mustafa-phd/mh` |
|---|---|---|
| **`summerwind/h2spec`** | `https://github.com/summerwind/h2spec` | Wired for live TCP execution in both `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`, L3384) and `bench/verify/run_security_verify.sh`: spawns `proto_harness --h2-tcp-server 127.0.0.1:<port>` and runs `h2spec`. Fails hard when `--require-external` / `--require-h2spec` / `--strict` is passed and `h2spec` is missing. |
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
- [x] **P1.3 — `http-tests/cache-tests`, WPT security/cache/range/timing/ws/dict/fetch, `w3c/trace-context`, RFC 9458/9368/9209, & `http-garden`/`llhttp` strict mode**: All `34` pinned fetches / `35` suites synchronized by `scripts/verify_guardrails.sh` and executed with `--strict`.
- [x] **P2.1 — `bench/src/bin/httpbin_mh.rs` (`postmanlabs/httpbin` & `go-httpbin` parity)**: Full-parity non-blocking `marbhttp`-backed `httpbin` server verified by `bench/tests/httpbin_mh_smoke.rs`, `bench/tests/httpbin_mh_parity.rs`, `test_httpbin.py`, and `judge.py` (supporting Python `httpbin` and `go-httpbin` reference backends).
- [x] **P2.2 — Live `h3spec`, `h3i`, `quic-interop-runner`, and `ls-qpack` (`interop-decode`) hooks**: Wired in `bench/src/bin/proto_harness.rs` (`--features h3-quic`) and `bench/verify/run_security_verify.sh` (verified offline by `--self-test`).

### Remaining Optional Cross-Implementation Interop Enhancements
- [ ] **P3.1 — Direct `nghttp2` / `nghttp3` / `quiche` / `h2o` wire-vector cross-check harness**: Reuse pinned sources in `bench/competitors_ext/sources.json` to cross-verify Extended CONNECT, Capsule, and dynamic-table HPACK/QPACK wire streams directly in `bench/`.

---

## 4. Quick-Reference Commands (Already Working Today)

```bash
# 1. Fetch & cryptographically verify all 34 pinned official upstream corpora (35 suites)
bash bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora

# 2. Run built-in RFC conformance + all 35 official corpora suites in strict mode
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict

# 3. Run smuggling differential oracle, grammar diff-fuzzer, and all-API fuzzer
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --bin proto_harness -- --self-test

# 4. Run full local security + conformance + h2spec/h3spec/h3i/QIR/QPACK + Miri + Kani + AnTT suite
bench/verify/run_security_verify.sh --fetch-corpora
```
