# Official Upstream Test Suites, Reference Servers & Conformance Corpora

Code-grounded catalog of ready-made official upstream HTTP test suites, reference servers, and fuzz/conformance corpora for `mustafa-phd/mh`.

**Core Principle**: Always adopt and pin official upstream test suites & corpora directly before writing synthetic conformance tests from scratch. All fetched corpora MUST live in a private local cache directory (`$MH_CORPORA_DIR` or `${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora`) and NEVER dirty the git working tree.

---

## 1. Unified Official Test Suites & Oracles Status Matrix

Status legend: **`VERIFIED`** (automated and passing in local workspace/corpora), **`PARTIAL`** (corpus vectors or subset verified; live runner or full matrix pending), **`GAP`** (not yet wired).

| Suite / Oracle | Status | Exact Crate / Module / Test Symbols | Exact Local Command |
|---|---|---|---|
| **`h2spec`** (`summerwind/h2spec`) | **`VERIFIED`** | `bench/src/bin/proto_harness.rs` (`--h2-tcp-server`), `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`), `bench/verify/run_security_verify.sh`, `marbhttp-h2` | `cargo run --release -p bench --bin rfc_conformance -- --require-h2spec` (or `bench/verify/run_security_verify.sh`) |
| **`h3spec`** (`kazu-yamamoto/h3spec`) | **`PARTIAL`** | Static corpus + live UDP H3/WebTransport conformance wired in `bench/src/bin/rfc_conformance.rs` (`run_h3spec_corpus`) + live QUIC+TLS 1.3 HTTP/3 server (`bench/src/bin/proto_harness.rs --features h3-quic --h3-quic-server`) wired in `bench/verify/run_security_verify.sh` (`h3spec` / `h3i` when installed locally) | `cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test` & `bench/verify/fetch_official_corpora.sh --dir /tmp/mh_corpora && cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`h3i`** (`cloudflare/quiche` `h3i` interactive H3 probe) | **`PARTIAL`** | Wired against `proto_harness --features h3-quic --h3-quic-server` in `bench/verify/run_security_verify.sh` when `h3i` is installed locally | `bench/verify/run_security_verify.sh` (auto-runs `h3i` against `--h3-quic-server` when installed) |
| **`h1spec`** (RFC 9112 live TCP probe) | **`PARTIAL`** | Static RFC 9110/9111/9112 subset in `bench/src/bin/rfc_conformance.rs` (`run_rfc9110_9111_9112_h1spec`, `run_loopback_tcp_conformance`); live `h1spec` TCP runner pending | `cargo run --release -p bench --bin rfc_conformance` |
| **`httpbin`** (`postmanlabs/httpbin` parity) | **`VERIFIED`** | `bench/src/bin/httpbin_mh.rs`, `bench/src/httpbin_mh/{mod.rs, handlers.rs, parity.rs, json.rs, assets.rs, mt19937.rs}`, `bench/tests/{httpbin_mh_smoke.rs, httpbin_mh_parity.rs}` (non-blocking epoll/kqueue PR `#803`/`#815`) | `cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity` (server: `BIND=127.0.0.1:8080 cargo run --release -p bench --bin httpbin_mh`) |
| **`hpack-test-case`** (`http2jp/hpack-test-case`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_hpack_test_case_corpus`), `marbhttp-h2/src/hpack/{decode.rs, encode.rs, table.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`structured-field-tests`** (`httpwg/structured-field-tests`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_structured_fields_corpus`), `marbhttp-header-secure/src/priority.rs` (`sfv`, `ExtensiblePriority`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`qifs`** (`qpackers/qifs`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_qifs_corpus`), `marbhttp-h3/src/{qpack.rs, qpack_enc.rs}` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-url`** (WPT `urltestdata.json`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_url_corpus`), `marbhttp-header-secure/src/uri.rs`, `marbhttp-header/src/lib.rs` (`uri`) | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`llhttp`** (`nodejs/llhttp` fixtures) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_llhttp_corpus`), `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body-secure` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`http-garden`** (`narfindustries/http-garden`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_http_garden_corpus`), `bench/src/bin/sec_diff.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`wpt-eventsource`** (WPT `eventsource/resources/`) | **`VERIFIED`** | `bench/src/bin/rfc_conformance.rs` (`run_wpt_eventsource_corpus`), `marbhttp-body/src/sse.rs`, `marbhttp-body-secure/src/sse.rs` | `cargo run --release -p bench --bin rfc_conformance -- --corpora-dir /tmp/mh_corpora --strict` |
| **`rfc9421` / `rfc9530`** (HTTP Signatures & Digest Fields) | **`VERIFIED`** | `marbhttp-header-secure/src/{http_sig.rs, sig_crypto.rs, digest.rs}`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs`, `marbhttp-header-secure/tests/cases/{hardening_perf_rfcs.rs, shared_primitives.rs}`, `marbhttp-body/tests/cases/digest.rs`, `marbhttp-body-secure/tests/cases/digest_verify.rs` | `cargo test --release -p marbhttp-header-secure --test integration && cargo test --release -p marbhttp-body --test integration && cargo test --release -p marbhttp-body-secure --test integration` |
| **HTTP Cache Tests** (RFC 9111 / RFC 9213) | **`VERIFIED`** | `marbhttp-header/src/cache.rs`, `marbhttp-header/tests/cases/{cache_policy.rs, cache_policy_alloc.rs}`, `marbhttp-header-secure/src/cdn_cache.rs` | `cargo test --release -p marbhttp-header --test integration cache_policy` |
| **Miri Strict Provenance** (`-Zmiri-strict-provenance`) | **`VERIFIED`** | `scripts/miri_verify.sh`, `marbhttp-header` (`unsafe` scalar/SWAR + AVX2 paths) + all 5 `#![forbid(unsafe_code)]` crates | `bash scripts/miri_verify.sh --check-targets` (and `--quick` / `--full` with nightly Miri) |
| **Kani Bounded Model Checking** | **`VERIFIED`** | `bench/src/kani_proofs.rs` (`69` `kani_harness!` + macro-generated harnesses, replayed via `fuzz_all`) + `marbhttp-header/src/kani_proofs.rs` (`19` `#[kani::proof]` harnesses incl. NEON & AVX-512) | `cargo kani -p bench && cargo kani -p marbhttp-header` (or standard Rust replay: `cargo run --release -p bench --bin fuzz_all -- --iters 500`) |
| **Rattle / AnTT Formal Verification** | **`VERIFIED`** (Stage 1 + `711/711` Differential) / **`PARTIAL`** (Stage 2 Bazel host-gated) | `verification/antt/src/` (`21` `.antt` modules, `5,723` LOC, `416` `pub` theorems/defs), `verification/rattle/` (`18` crates, `711` `#[total]` `.rt` kernels, `13,566` `.rt` LOC), `bench/build.rs`, `bench/tests/rattle_differential.rs` (`31` tests, `711/711 = 100%` live coverage) | `bash scripts/verify_guardrails.sh --strict-provenance-zero` / `antt check --no-cache verification/antt/src` / `cargo test --release -p bench --test rattle_differential` |

---

## 2. Already Integrated in `bench/` (Verified Inventory)

### 2.1 Built-in Conformance, Differential & Loopback Binaries (`bench/src/bin/`)

| Binary / Script | Exact File Path | Scope & Verified Coverage |
|---|---|---|
| `rfc_conformance` | `bench/src/bin/rfc_conformance.rs` (`2,461` lines) | Runs built-in RFC 9110/9111/9112/9113/9114/3986/9651 conformance groups, loopback TCP H1 + h2c, live UDP H3/WebTransport conformance, machine-readable JSON compliance traceability (`--json` emitting per-suite `compliance` & aggregate `compliance_summary` across RFCs, CWEs, OWASP ASVS 5.0, and NIST SP 800-53/SSDF), plus pinned official upstream corpora via `--corpora-dir <dir> [--strict]`. |
| `sec_diff` | `bench/src/bin/sec_diff.rs` (`324` lines) | Monotonicity & smuggling differential oracle across `RequestOracle`, `ResponseOracle`, `SHARED_REJECT_H1_REQUESTS`, `SHARED_REJECT_CHUNKED`, URI, Range, `HeaderMap`, `cond`, H2, and H3. |
| `difffuzz` | `bench/src/bin/difffuzz.rs` (`399` lines) | Seeded PRNG byte-mutation differential fuzzer across all 10 `ORACLE_MODES` (`REQ`, `RESP`, `CHUNKED`, `BODY`, `URI`, `RANGE`, `COND`, `HMAP`, `H2`, `H3`). |
| `fuzz_all` | `bench/src/bin/fuzz_all.rs` (`129` lines) | Delegates token-aware & stateful H2/H3/QUIC/WebTransport fuzzing to `bench/src/stateful_fuzz.rs` (`1,320` lines) + replays all `bench/src/kani_proofs.rs` harnesses in standard Rust builds. |
| `proto_harness` | `bench/src/bin/proto_harness.rs` (`609` lines) | Exposes `--self-test`, `--stdin`, `--tcp-server` (H1), `--h2-tcp-server` (h2c, with explicit `h2spec` gating), `--h3-udp-server`, `--h3-quic-server` (live QUIC+TLS 1.3 HTTP/3 via `--features h3-quic` / `QuinnH3Connection`), `--emit-qlog` (qlog/qvis JSON-seq), and `--dump-grammar-seeds`. |
| `run_security_verify.sh` | `bench/verify/run_security_verify.sh` (`1,120` lines) | Orchestrates all built-in gates, `--self-test`, machine-readable JSON compliance reporting (`--json`, `--report-json <path>` with RFC/CWE/OWASP ASVS 5.0/NIST SP 800-53/SSDF `compliance_summary`), optional `--fetch-corpora`, `h2spec` live execution against `proto_harness --h2-tcp-server`, live QUIC+TLS 1.3 HTTP/3 (`proto_harness --features h3-quic --self-test` + optional `h3spec`/`h3i` against `--h3-quic-server`), `libFuzzer` + ASan (`10` targets across `fuzz/` & `marbhttp-header/fuzz/`), Valgrind, Miri, Kani, CBMC, and Stage 1 AnTT. |

### 2.2 Eight Pinned Official Upstream Corpora (Already Wired)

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

### 2.3 Live External Conformance Tool Already Wired

| Tool | Upstream Repository | Current Wiring in `mustafa-phd/mh` |
|---|---|---|
| **`summerwind/h2spec`** | `https://github.com/summerwind/h2spec` | **Wired for live TCP execution** in both `bench/src/bin/rfc_conformance.rs` (`run_external_h2spec`, L528) and `bench/verify/run_security_verify.sh` (L420–449): spawns `proto_harness --h2-tcp-server 127.0.0.1:<port>` and runs `h2spec -h 127.0.0.1 -p <port> -o 2`. Fails hard when `--require-h2spec` or `--strict` is passed and `h2spec` is missing. |

### 2.4 External Competitor & Interop Reference Sources Already Tracked (`bench/competitors_ext/`)

`bench/competitors_ext/` already contains harness subdirectories and pinned build/test scripts for **`ls-qpack`**, **`ls-hpack`**, **`h2o`**, **`h2o-h3`**, **`nghttp2`**, **`nghttp3`**, **`ngtcp2`**, **`quiche`**, **`quinn`**, **`llhttp`**, **`picohttpparser`**, **`lsquic`**, **`msquic`**, **`quicly`**, **`s2n-quic`**, **`hyperium-h2`**, **`hyperium-h3`**, **`ntex-h2`**, **`h3`**, **`uWebSockets`**, **`xitca-web`**, **`faf`**, and **`hparse`** — currently used for throughput/latency benchmarking (`run_all.sh`, `run_h2_h3.sh`, `merge_report.py`), NOT yet wired as wire-level differential interop oracles.

---

## 3. Official Upstream Suites NOT Yet Wired (Catalog & Gap Analysis)

| Suite / Corpus | Upstream Source | Current Status in `mh` | What It Adds Over Current Coverage |
|---|---|---|---|
| **WPT `fetch/` & `cors/`** | `https://github.com/web-platform-tests/wpt` (`fetch/`, `cors/`) | **`GAP`** (not in `fetch_official_corpora.sh`) | Official browser-interop CORS preflight, `Access-Control-*`, `Vary: Origin`, credentialed-origin rejection, and Fetch header validation vectors for `marbhttp-header-secure/src/{cors.rs, origin.rs}`. |
| **WPT `cookies/`** | `https://github.com/web-platform-tests/wpt` (`cookies/`) | **`GAP`** (not in `fetch_official_corpora.sh`) | Official RFC 6265 / 6265bis `Set-Cookie`, `SameSite`, `__Host-`/`__Secure-` prefix, `Partitioned` (CHIPS), and `CookieJar` domain/path/expiry test vectors for `marbhttp-header-secure/src/cookie.rs`. |
| **`h1spec` (live TCP runner)** | `h1spec` / RFC 9112 live server probes | **`PARTIAL`** (static subset in `rfc_conformance::run_rfc9110_9111_9112_h1spec`; live runner inventory-only) | Live wire-level TCP conformance probe against `proto_harness --tcp-server` exercising fragmented writes, pipelining, keep-alive closure, and `100-continue`. |
| **`kazu-yamamoto/h3spec` (live UDP/QUIC runner)** | `https://github.com/kazu-yamamoto/h3spec` | **`PARTIAL`** (corpus vectors wired in `rfc_conformance`; live QUIC/UDP execution pending) | Live over-the-wire QUIC + HTTP/3 conformance test against `marbhttp-h3` (`quinn` / `tokio-quiche` adapter) catching real transport-stream interactions. |
| **`h3i`** (`cloudflare/quiche`) | `https://github.com/cloudflare/quiche/tree/master/h3i` | **`GAP`** | Interactive HTTP/3 frame-injection & negative-conformance client for adversarial stream/QPACK/control-frame testing against live `marbhttp-h3` endpoints. |
| **`quic-interop/quic-interop-runner`** | `https://github.com/quic-interop/quic-interop-runner` | **`GAP`** (inventory-only in `run_security_verify.sh`) | Standard IETF QUIC/HTTP3 interoperability matrix (handshake, 0-RTT, retry, key update, HTTP/3 transfer, connection migration, ECN) against reference peers (`quiche`, `ngtcp2`/`nghttp3`, `h2o`, `quinn`, `lsquic`). |
| **`ls-qpack` differential QIFS interop** | `https://github.com/litespeedtech/ls-qpack` | **`GAP`** (cached in `bench/competitors_ext/ls-qpack` for benchmarks only) | Cross-encoder/cross-decoder QPACK dynamic-table wire interop (`marbhttp-h3` encoder -> `ls-qpack` decoder and vice versa) across QIFS stories. |
| **`h2o` / `nghttp2` / `nghttp3` / `quiche` interop vectors** | `bench/competitors_ext/{h2o, nghttp2, nghttp3, quiche}` | **`GAP`** (benchmarked only; not wired for differential conformance) | Direct wire-format cross-checking for HPACK/QPACK dynamic tables, H2 `PRIORITY_UPDATE` / Extended CONNECT / Capsules, and H3 frames against production C/Rust implementations. |

---

## 4. Prioritized, Actionable Adoption Checklist

Ordered by **highest defect-detection ROI per engineering effort**, preserving the zero-dirty-tree rule (`fetch_official_corpora.sh` cache + `bench/` harnesses only):

### Priority 1 — Immediate High-ROI Corpora (Pure Offline File Loaders in `rfc_conformance.rs`)
- [ ] **P1.1 — WPT `cookies/`**: Add sparse checkout of `cookies/attributes/` & `cookies/prefix/` from `web-platform-tests/wpt` (pinned SHA) to `bench/verify/fetch_official_corpora.sh`, and add `run_wpt_cookies_corpus` to `bench/src/bin/rfc_conformance.rs` exercising `marbhttp_header_secure::cookie::{parse_set_cookie, CookieJar}`.
- [ ] **P1.2 — WPT `fetch/` & `cors/`**: Add sparse checkout of `cors/resources/` & `fetch/api/headers/` (pinned SHA) to `bench/verify/fetch_official_corpora.sh`, and add `run_wpt_cors_corpus` to `bench/src/bin/rfc_conformance.rs` exercising `marbhttp_header_secure::cors` and `origin`.
- [ ] **P1.3 — `rfc_conformance` `http-garden` / `llhttp` expansion**: Verify all newly added RFC 9112/9110 framing vectors in pinned `narfindustries/http-garden` and `nodejs/llhttp` fixtures run in `--strict` mode with zero silent skips.

### Priority 2 — End-to-End Parity Server & Live Protocol Spec Runners
- [x] **P2.1 — `bench/src/bin/httpbin_mh.rs` (`postmanlabs/httpbin` parity)**: Implemented full-parity non-blocking `marbhttp`-backed `httpbin` HTTP/1.1 server in `bench/src/bin/httpbin_mh.rs` + `bench/src/httpbin_mh/` (PRs `#785`, `#803`, `#815`), verified by `bench/tests/httpbin_mh_smoke.rs` and `bench/tests/httpbin_mh_parity.rs`.
- [ ] **P2.2 — Live `h1spec` execution in `run_security_verify.sh`**: Wire `proto_harness --tcp-server` against `h1spec` (matching the existing `h2spec` pattern in `run_security_verify.sh`) with a `--require-h1spec` / `--strict` gate.
- [x] **P2.3 — Live external `h3spec` & `h3i` UDP/QUIC execution**: Implemented `--h3-quic-server` (TLS 1.3 + ALPN `h3` via `QuinnH3Connection`) in `bench/src/bin/proto_harness.rs` behind `--features h3-quic`, wired into `bench/verify/run_security_verify.sh` alongside `h3spec` & `h3i` detection and `rfc_conformance` live UDP H3/WT checks.

### Priority 3 — Cross-Implementation Wire Interop (`ls-qpack`, `nghttp2`, `nghttp3`, `quiche`, `h2o`, `quic-interop-runner`)
- [ ] **P3.1 — `ls-qpack` QIFS differential test**: Reuse the already-pinned `bench/competitors_ext/ls-qpack` build to cross-check `marbhttp-h3::QpackEncoder` output with `ls-qpack` decoder (and `ls-qpack` encoder with `marbhttp-h3::QpackDecoder`) across `qpackers/qifs`.
- [ ] **P3.2 — `nghttp2` / `nghttp3` / `quiche` / `h2o` wire interop vectors**: Add a lightweight interop harness in `bench/` (reusing pinned sources in `bench/competitors_ext/sources.json`) verifying frame + HPACK/QPACK + Extended CONNECT + Capsule wire interoperability.
- [ ] **P3.3 — `quic-interop-runner` endpoint**: Package a minimal `marbhttp-h3` (`quinn` / `tokio-quiche`) client & server entrypoint compatible with `quic-interop-runner` test cases (`handshake`, `transfer`, `http3`, `zerortt`, `retry`, `keyupdate`).

---

## 5. Quick-Reference Commands (Already Working Today)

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
