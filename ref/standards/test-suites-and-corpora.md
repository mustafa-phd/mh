# Official Upstream Test Suites, Reference Servers & Conformance Corpora

Code-grounded catalog of ready-made official upstream HTTP test suites, reference servers, and fuzz/conformance corpora for `mustafa-phd/mh`.

**Core Principle**: Always adopt and pin official upstream test suites & corpora directly before writing synthetic conformance tests from scratch. All fetched corpora MUST live in a private local cache directory (`$MH_CORPORA_DIR` or `${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora`) and NEVER dirty the git working tree.

---

## 1. Already Integrated in `bench/` (Verified Inventory)

### 1.1 Built-in Conformance, Differential & Loopback Binaries (`bench/src/bin/`)

| Binary / Script | Exact File Path | Scope & Verified Coverage |
|---|---|---|
| `rfc_conformance` | `bench/src/bin/rfc_conformance.rs` (`659` lines) | Runs 5 built-in conformance groups (`run_rfc9110_9111_9112_h1spec`, `run_rfc9113_h2spec_hpack`, `run_rfc9114_h3spec_qpack`, `run_rfc3986_and_rfc9651`, `run_loopback_tcp_conformance` for H1 + h2c) plus 8 pinned official upstream corpora via `--corpora-dir <dir> [--strict]`. |
| `sec_diff` | `bench/src/bin/sec_diff.rs` (`327` lines) | Monotonicity & smuggling differential oracle across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, URI, Range, `HeaderMap`, `cond`, H2, and H3. |
| `difffuzz` | `bench/src/bin/difffuzz.rs` | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`). |
| `fuzz_all` | `bench/src/bin/fuzz_all.rs` | Token-aware mutation fuzzer (`\r\n`, `\n`, `\0`, `: `, etc.) + replays all `55` `bench/src/kani_proofs.rs` harnesses in standard Rust builds. |
| `proto_harness` | `bench/src/bin/proto_harness.rs` (`157` lines) | Exposes `--self-test`, `--stdin`, `--tcp-server` (H1), `--h2-tcp-server` (h2c, targeted by `h2spec`), `--emit-qlog` (qlog/qvis JSON-seq), and `--dump-grammar-seeds`. |
| `run_security_verify.sh` | `bench/verify/run_security_verify.sh` (`602` lines) | Orchestrates all built-in gates, optional `--fetch-corpora`, `h2spec` live execution against `proto_harness --h2-tcp-server`, `libFuzzer` + ASan (`marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs`), Valgrind, Miri (`scripts/miri_verify.sh --full`), Kani (`cargo kani -p bench`), CBMC (`bench/verify/c_abi_oracle.c`), and Stage 1 AnTT (`verify_guardrails.sh --verify-antt`). |

### 1.2 Eight Pinned Official Upstream Corpora (Already Wired)

Fetched and cryptographically verified (pinned commit SHA or SHA-256) by `bench/verify/fetch_official_corpora.sh` and executed by `bench/src/bin/rfc_conformance.rs --corpora-dir <dir> --strict`:

| # | Upstream Suite / Corpus | Pinned Ref / SHA-256 in `fetch_official_corpora.sh` | Loader in `bench/src/bin/rfc_conformance.rs` | Target `marbhttp-*` Crates |
|---|---|---|---|---|
| 1 | **`http2jp/hpack-test-case`** (RFC 7541 HPACK wire test vectors) | `8a1406e7d14bfcb6c046021f13cc15cfb162726d` | `run_hpack_test_case_corpus` (L182) | `marbhttp-h2` (`HpackDecoder`, `HpackEncoder`) |
| 2 | **`httpwg/structured-field-tests`** (RFC 9651 & RFC 9218 Priority) | `d2631437ac370a3a231be9f1d71aa8bfbf91a007` | `run_structured_fields_corpus` (L214) | `marbhttp-header-secure` (`sfv`, `ExtensiblePriority`), `marbhttp-h2`, `marbhttp-h3` |
| 3 | **WPT `urltestdata.json`** (WHATWG / RFC 3986 URI edge cases) | `a505199f312a5d26a26cc9e79c6d054240ba142b` (SHA-256 `3a3b289969b3...40af3`) | `run_wpt_url_corpus` (L233) | `marbhttp-header-secure` (`uri`), `marbhttp-header` |
| 4 | **`qpackers/qifs`** (RFC 9204 QPACK interop vectors) | `da52cd936b3e34dac7ac12aa8066fc57676af106` | `run_qifs_corpus` (L270) | `marbhttp-h3` (`QpackDecoder`, `QpackEncoder`) |
| 5 | **`narfindustries/http-garden`** (Differential request-smuggling corpus) | `b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e` | `run_http_garden_corpus` (L355) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 6 | **`nodejs/llhttp`** (HTTP/1.1 request & response parser fixtures) | `485eb19ecd469c37e40e3d5ae444415c7c4b2eae` | `run_llhttp_corpus` (L443) | `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` |
| 7 | **WPT `eventsource/resources/`** (WHATWG Server-Sent Events fixtures) | `078ddfbdf50e1444e3de9f3f47de93bee84e28c0` (sparse checkout) | `run_wpt_eventsource_corpus` (L471) | `marbhttp-body` (`sse`), `marbhttp-body-secure` (`sse`) |
| 8 | **`kazu-yamamoto/h3spec`** (RFC 9114 / RFC 9204 HTTP/3 conformance vectors) | `45444f7cb9b4bbe7a9a7295144352ab16c3064ed` | `run_h3spec_corpus` (L484) | `marbhttp-h3` (`H3Connection`, `QpackDecoder`) |

### 1.3 Live External Conformance Tool Already Wired

| Tool | Upstream Repository | Current Wiring in `mustafa-phd/mh` |
|---|---|---|
| **`summerwind/h2spec`** | `https://github.com/summerwind/h2spec` | **Wired for live TCP execution** in both `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`, L528) and `bench/verify/run_security_verify.sh` (L420–449): spawns `proto_harness --h2-tcp-server 127.0.0.1:<port>` and runs `h2spec -h 127.0.0.1 -p <port> -o 2`. Fails hard when `--require-h2spec` or `--strict` is passed and `h2spec` is missing. |

### 1.4 External Competitor & Interop Reference Sources Already Tracked (`bench/competitors_ext/`)

`bench/competitors_ext/` already contains harness subdirectories and pinned build/test scripts for **`ls-qpack`**, **`ls-hpack`**, **`h2o`**, **`h2o-h3`**, **`nghttp2`**, **`nghttp3`**, **`ngtcp2`**, **`quiche`**, **`quinn`**, **`llhttp`**, **`picohttpparser`**, **`lsquic`**, **`msquic`**, **`quicly`**, **`s2n-quic`**, **`hyperium-h2`**, **`hyperium-h3`**, **`ntex-h2`**, **`h3`**, **`uWebSockets`**, **`xitca-web`**, **`faf`**, and **`hparse`** — currently used for throughput/latency benchmarking (`run_all.sh`, `run_h2_h3.sh`, `merge_report.py`), NOT yet wired as wire-level differential interop oracles.

---

## 2. Official Upstream Suites NOT Yet Wired (Catalog & Gap Analysis)

| Suite / Corpus | Upstream Source | Current Status in `mh` | What It Adds Over Current Coverage |
|---|---|---|---|
| **`postmanlabs/httpbin`** (`bench/src/bin/httpbin_mh.rs` parity) | `https://github.com/postmanlabs/httpbin` | **Not Yet Wired** (`bench/src/bin/httpbin_mh.rs` does not exist in `bench/src/bin/`) | End-to-end HTTP/1.1 + HTTP/2 + HTTP/3 semantic parity server covering `/get`, `/post`, `/headers`, `/status/:code`, `/redirect/:n`, `/cookies/*`, `/basic-auth/*`, `/bearer`, `/cache`, `/etag/*`, `/gzip`, `/brotli`, `/deflate`, `/range/:n`, `/stream/:n`, `/drip`, `/bytes/:n`, `/response-headers` — lets `curl`, `pytest` (`test_httpbin.py`), and browser clients exercise all 6 `marbhttp-*` crates end-to-end. |
| **WPT `fetch/` & `cors/`** | `https://github.com/web-platform-tests/wpt` (`fetch/`, `cors/`) | **Not Yet Wired** (not in `fetch_official_corpora.sh`) | Official browser-interop CORS preflight, `Access-Control-*`, `Vary: Origin`, credentialed-origin rejection, and Fetch header validation vectors for `marbhttp-header-secure/src/{cors.rs, origin.rs}`. |
| **WPT `cookies/`** | `https://github.com/web-platform-tests/wpt` (`cookies/`) | **Not Yet Wired** (not in `fetch_official_corpora.sh`) | Official RFC 6265 / 6265bis `Set-Cookie`, `SameSite`, `__Host-`/`__Secure-` prefix, `Partitioned` (CHIPS), and `CookieJar` domain/path/expiry test vectors for `marbhttp-header-secure/src/cookie.rs`. |
| **`h1spec` (live TCP runner)** | `h1spec` / RFC 9112 live server probes | **Inventory-only** in `run_security_verify.sh` (L452; static subset in `rfc_conformance::run_rfc9110_9111_9112_h1spec`) | Live wire-level TCP conformance probe against `proto_harness --tcp-server` exercising fragmented writes, pipelining, keep-alive closure, and `100-continue`. |
| **`kazu-yamamoto/h3spec` (live UDP/QUIC runner)** | `https://github.com/kazu-yamamoto/h3spec` | **Corpus vectors wired** in `rfc_conformance`, but **live QUIC/UDP execution** is inventory-only (`run_security_verify.sh` L454) | Live over-the-wire QUIC + HTTP/3 conformance test against `marbhttp-h3` (`quinn` / `tokio-quiche` adapter) catching real transport-stream interactions. |
| **`quic-interop/quic-interop-runner`** | `https://github.com/quic-interop/quic-interop-runner` | **Inventory-only** (`run_security_verify.sh` L411) | Standard IETF QUIC/HTTP3 interoperability matrix (handshake, 0-RTT, retry, key update, HTTP/3 transfer, connection migration, ECN) against reference peers (`quiche`, `ngtcp2`/`nghttp3`, `h2o`, `quinn`, `lsquic`). |
| **`ls-qpack` differential QIFS interop** | `https://github.com/litespeedtech/ls-qpack` | **Cached in `bench/competitors_ext/ls-qpack`** for benchmarks; **not executed as differential conformance oracle** (`run_security_verify.sh` L458–463) | Cross-encoder/cross-decoder QPACK dynamic-table wire interop (`marbhttp-h3` encoder → `ls-qpack` decoder and vice versa) across QIFS stories. |
| **`h2o` / `nghttp2` / `nghttp3` / `quiche` interop vectors** | `bench/competitors_ext/{h2o, nghttp2, nghttp3, quiche}` | **Benchmarked only**; **not wired for differential conformance** | Direct wire-format cross-checking for HPACK/QPACK dynamic tables, H2 `PRIORITY_UPDATE` / Extended CONNECT / Capsules, and H3 frames against production C/Rust implementations. |

---

## 3. Prioritized, Actionable Adoption Checklist

Ordered by **highest defect-detection ROI per engineering effort**, preserving the zero-dirty-tree rule (`fetch_official_corpora.sh` cache + `bench/` harnesses only):

### Priority 1 — Immediate High-ROI Corpora (Pure Offline File Loaders in `rfc_conformance.rs`)
- [ ] **P1.1 — WPT `cookies/`**: Add sparse checkout of `cookies/attributes/` & `cookies/prefix/` from `web-platform-tests/wpt` (pinned SHA) to `bench/verify/fetch_official_corpora.sh`, and add `run_wpt_cookies_corpus` to `bench/src/bin/rfc_conformance.rs` exercising `marbhttp_header_secure::cookie::{parse_set_cookie, CookieJar}`.
- [ ] **P1.2 — WPT `fetch/` & `cors/`**: Add sparse checkout of `cors/resources/` & `fetch/api/headers/` (pinned SHA) to `bench/verify/fetch_official_corpora.sh`, and add `run_wpt_cors_corpus` to `bench/src/bin/rfc_conformance.rs` exercising `marbhttp_header_secure::cors` and `origin`.
- [ ] **P1.3 — `rfc_conformance` `http-garden` / `llhttp` expansion**: Verify all newly added RFC 9112/9110 framing vectors in pinned `narfindustries/http-garden` and `nodejs/llhttp` fixtures run in `--strict` mode with zero silent skips.

### Priority 2 — End-to-End Parity Server & Live Protocol Spec Runners
- [ ] **P2.1 — `bench/src/bin/httpbin_mh.rs` (`postmanlabs/httpbin` parity)**: Implement a lightweight local `httpbin`-compatible test server binary in `bench/src/bin/httpbin_mh.rs` powered by `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure`, `marbhttp-h2`, and (optionally) `marbhttp-h3` (`quinn`), and validate it against upstream `postmanlabs/httpbin` endpoint expectations (`/get`, `/post`, `/headers`, `/status/:code`, `/cookies`, `/redirect/:n`, `/gzip`, `/brotli`, `/deflate`, `/range/:n`, `/etag/:etag`, `/cache`, `/basic-auth`, `/stream/:n`).
- [ ] **P2.2 — Live `h1spec` execution in `run_security_verify.sh`**: Wire `proto_harness --tcp-server` against `h1spec` (matching the existing `h2spec` pattern in `run_security_verify.sh` L420–449) with a `--require-h1spec` / `--strict` gate.
- [ ] **P2.3 — Live `h3spec` UDP/QUIC execution**: Add a `--h3-udp-server` mode to `proto_harness` (gated on `marbhttp-h3/quinn`) and wire `kazu-yamamoto/h3spec` live execution in `run_security_verify.sh`.

### Priority 3 — Cross-Implementation Wire Interop (`ls-qpack`, `nghttp2`, `nghttp3`, `quiche`, `h2o`, `quic-interop-runner`)
- [ ] **P3.1 — `ls-qpack` QIFS differential test**: Reuse the already-pinned `bench/competitors_ext/ls-qpack` build to cross-check `marbhttp-h3::QpackEncoder` output with `ls-qpack` decoder (and `ls-qpack` encoder with `marbhttp-h3::QpackDecoder`) across `qpackers/qifs`.
- [ ] **P3.2 — `nghttp2` / `nghttp3` / `quiche` / `h2o` wire interop vectors**: Add a lightweight interop harness in `bench/` (reusing pinned sources in `bench/competitors_ext/sources.json`) verifying frame + HPACK/QPACK + Extended CONNECT + Capsule wire interoperability.
- [ ] **P3.3 — `quic-interop-runner` endpoint**: Package a minimal `marbhttp-h3` (`quinn` / `tokio-quiche`) client & server entrypoint compatible with `quic-interop-runner` test cases (`handshake`, `transfer`, `http3`, `zerortt`, `retry`, `keyupdate`).

---

## 4. Quick-Reference Commands (Already Working Today)

```bash
# 1. Fetch & cryptographically verify all 8 pinned official upstream corpora
bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora

# 2. Run built-in RFC conformance + all 8 official corpora in strict mode
cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict

# 3. Run smuggling differential oracle, grammar diff-fuzzer, and all-API fuzzer
cargo run --release -p bench --bin sec_diff
cargo run --release -p bench --bin difffuzz -- --iters 2000
cargo run --release -p bench --bin fuzz_all -- --iters 500
cargo run --release -p bench --bin proto_harness -- --self-test

# 4. Run full local security + conformance + h2spec + Miri + Kani + AnTT suite
bench/verify/run_security_verify.sh --fetch-corpora
```
