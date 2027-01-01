# `mustafa-phd/mh` (`marbhttp`) — Technical Reference Suite

Master architectural map, crate dependency graph, safety/`no_std` invariants, local verification pipeline, and navigation index for the `mustafa-phd/mh` workspace at `origin/main` (`72b1327a`, `137,220` library `src/*.rs` LOC across `112` files in `6` crates).

---

## 1. Reference Document Index

| Document | Scope | Key Topics |
|---|---|---|
| [`ref/root-and-config.md`](./root-and-config.md) | Root `Cargo.toml`, `rustfmt.toml`, `fuzz/` (`47` files, `9` targets) & `marbhttp-header/fuzz/` (`3` files, `1` target), `.githooks/`, `.github/`, `AGENTS.md`, `SECURITY.md` | 7-member workspace profiles (`lto = "fat"`, `codegen-units = 1`), crate lints & MSRV 1.89, dependency graph, `10` deduplicated libFuzzer targets + `5` dicts + `31` corpus seeds, lightweight `instant-merge.yml` |
| [`ref/marbhttp-header.md`](./marbhttp-header.md) | `marbhttp-header` (`15` files: `8` top-level + `7` `simd/*` submodules, `13,890` LOC) | Zero-copy HTTP/1.x parser (`Request`/`Response`, `span`, `lazy`, `scalar`), modular AVX-512 / AVX2+BMI / SSE4.2 / SSE2 / NEON / SWAR tiers with `InitBuf` `unsafe` isolation (`simd.rs` + `simd/{dispatch,sse,avx2,avx512,neon,uri_range,lazy_scan}.rs`), pipelined batch APIs (`parse_requests_batch`, `parse_responses_batch`, `parse_heads_batch`), `34` Kani bounds & direct-unsafe proofs (`kani_proofs.rs`), `101` aarch64 `cfg` blocks & `8` NEON fns, SIMD `range`/`uri` wrappers, thin `cache`/`media` re-exports, `fuzz/` (`1` target) |
| [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) | `marbhttp-header-secure` (`52` modules, `53,750` LOC — master overview) | Zero-dep `#![forbid(unsafe_code)]` foundation: strict `SecureConfig` defaults (`max_leading_empty_lines = 0`), shared `.rodata` LUTs, `StageSink`/`StackSpillBuf`/`OffsetVecSink`, `KeyValTable<V>`, generic `SlabPriorityScheduler<K>` (`arena.rs`), `IoSlice`-vectored `http1_encode.rs`, canonical `cache`/`cond`/`media`, shared `proto_shared.rs` & `webtransport.rs`, `proxy_status.rs` (RFC 9209), `masque_ip.rs` (RFC 9484), `ohttp.rs` (RFC 9458), `HeaderMap::_is_h2_h3_connection_clean`, bounded ORIGIN coalescing in `pool.rs`, RFC 9842 `compression_dict`, RFC 8470 `early_data`, RFC 9440 `client_cert`, RFC 9110/9111 `transcode`, `cdn_cache` (`No-Vary-Search`), `digest` (`Unencoded-Digest`), hardened `sig_crypto` (SHA-256/512, HMAC, Ed25519), links to [`-core.md`](./marbhttp-header-secure-core.md) & [`-ext.md`](./marbhttp-header-secure-ext.md) |
| [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) | `marbhttp-header-secure` (14 core modules) | Strict RFC 9110/9112 framing & anti-smuggling validation, strict `SecureConfig` defaults, `KnownHeader`/`HeaderIndex` O(1) dispatch, `HeaderMap` (`_is_h2_h3_connection_clean`) + `KeyValTable<V>`/`FieldBlock`/`SlabPriorityScheduler<K>` `arena`, `RequestHead`/`ResponseHead`, `Extensions`, `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink`, `TypedHeader`, `uri`, `IoSlice`-vectored `http1_encode`, `trailer_allowlist`, `range` |
| [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) | `marbhttp-header-secure` (38 security, caching, extension & codec modules) | `cache` (RFC 9111), `cond` (HTTP-date/ETag/preconditions), `media` (RFC 9110 negotiation), `auth` (`ZeroizeBuf`), `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect`, `forwarded`, `http_sig` (RFC 9421), `sig_crypto` (hardened SHA-256/512 + HMAC-SHA256/512 + Ed25519), `digest` (RFC 9530 + `Unencoded-Digest`), `client_cert` (RFC 9440), `transcode` (RFC 9110/9111), `compression_dict` (RFC 9842), `early_data` (RFC 8470), `proxy_status` (RFC 9209), `masque_ip` (RFC 9484), `ohttp` (RFC 9458), `proto_shared` (shared H2/H3/WT helpers), `pool`, `priority`/`sfv`, `altsvc`, `baggage`, `trace_context`, `server_timing`, `cdn_cache` (`No-Vary-Search`), `content_disposition`, `link`, `websocket`, `webtransport`, `binary_http`, `codec`, `base64`, `huffman` |
| [`ref/marbhttp-body.md`](./marbhttp-body.md) | `marbhttp-body` (`12` modules, `32,818` LOC) | Content-Length, chunked (pull/buffered/in-place) & close-delimited framing, feature-gated `deflate`/`brotli`/`zstd` streaming/oneshot `codec` + RFC 9842 `dcb`/`dcz` + lazy stack-staged `CodecWriter`, streaming `transcode` (zero-cost `AcceptEncoding` conversions), vectored `IoSlice` `multipart`/`sse`/`ndjson` writers, `form`, `digest` (`sig_crypto` delegation), `Body` trait + `PullByteSource` & `std::io` adapters |
| [`ref/marbhttp-body-secure.md`](./marbhttp-body-secure.md) | `marbhttp-body-secure` (`6` modules, `2,830` LOC) | Decompression-bomb/ratio/window/depth guards (`SecureDecompressionConfig`) with independent `deflate`/`brotli`/`zstd` codec feature flags, secure streaming transcoding (`SecureContentTranscoder`, `SecureTranscodeBody`), strict chunked/trailer/multipart/form/SSE/NDJSON validation, `BodyTimeoutGuard` slow-body DoS protection, constant-time `digest` verification |
| [`ref/marbhttp-h2.md`](./marbhttp-h2.md) | `marbhttp-h2` (`16` files, `13,410` LOC) | RFC 9113 frame codec + zero-copy `IoSlice` `FrameSegments`, RFC 7541 HPACK (`3,233` LOC across `hpack/`), `H2Connection` + `H2Config::secure()`, opt-in `tokio-async` (`TokioH2Driver`, `TokioH2ClientPool`), RFC 8470 Early-Data, `webtransport` & `proto_shared` delegation to `marbhttp-header-secure`, `PriorityScheduler` backed by `SlabPriorityScheduler<u32>`, 4-slot inline `StreamTable` & `lifecycle`, `h2c`, rapid-reset/DoS mitigations |
| [`ref/marbhttp-h3.md`](./marbhttp-h3.md) | `marbhttp-h3` (`11` modules, `20,522` LOC) | RFC 9114 HTTP/3 framing + vectored `IoSlice`, compacted RFC 9204 QPACK (`5,104` LOC `< 6,000` across `qpack.rs` + `qpack_enc.rs`, 4-way caches), QUIC varints, RFC 9368 Compatible Version Negotiation (`quic.rs`), GSO/GRO batching & coalesced packets (`transport.rs`, `conn_state` using `SlabPriorityScheduler<u64>`, `conn`), Quinn 0-RTT & `QuinnH3ClientPool` (`quinn_async.rs`), `masque` (CONNECT-UDP/IP + ICMP), `webtransport` delegating to `marbhttp-header-secure::webtransport`, `qlog` |
| [`ref/bench.md`](./bench.md) | `bench/` (`130` tracked files: `13` binaries + `diff_oracle.rs` + `loopback.rs` + `httpbin_mh/` + `stateful_fuzz.rs` + `rattle-benchmark/` + `build.rs` + `verify/` + `competitors_ext/`) | Microbenchmarks (`allbench`, `competitors`, `bodybench`, `framingbench`, `h2bench`, `h3bench`, `e2e_bench`), non-blocking epoll/kqueue `httpbin_mh` server + parity suite, conformance/fuzz harnesses (`rfc_conformance` with truthful RFC/CWE/ASVS 5.0/NIST/ISO 29119 JSON compliance & `24` official corpora, `sec_diff`, `difffuzz`, `fuzz_all`, `proto_harness` with live QUIC+TLS 1.3 `--features h3-quic`, zero `rcgen`), `70` bench Kani harnesses, `rattle_differential` (`48` tests, `847/847`), `26` external competitor subdirs |
| [`ref/verification.md`](./verification.md) | `verification/` (`117` tracked files: Stage 1 AnTT + Stage 2 Rattle) | Decoupled formal verification: Stage 1 `21` `.antt` modules (`5,723` LOC, `416` `pub` theorems/defs) + Stage 2 `54` `.antt` spec/proof files (`5,047` LOC, `177` `pub` declarations; `593` total `pub` AnTT declarations), Stage 2 `18` Bazel `.rt` crates / `847` `#[total]` kernels / `246` slice+loop (`20,731` `.rt` LOC, `16,567/69,404 = 23.87%` 7-domain coverage, `1,153` live Rust symbol citations, `847/847 = 100%` differential coverage across `48` tests), `104` total Kani harnesses (`70` bench + `34` header), `10` libFuzzer targets, Miri strict provenance & `0` raw ptr-to-int casts |
| [`ref/scripts.md`](./scripts.md) | `scripts/` (`7` scripts) & `.githooks/` (`2` hooks) | Line-cited CLI, flag, and gate reference for `verify_guardrails.sh` (`1,647` L), `test_debug_fast.sh` (`459` L), `miri_verify.sh` (`483` L), `perf_stat_gate.sh` (`608` L), `pgo_bolt_gate.sh` (`562` L), `_bench_gate_common.sh` (`78` L), `_compliance_common.sh` (`318` L), `.githooks/pre-commit` (`9` L), and `.githooks/pre-push` (`194` L) |
| [`ref/standards/README.md`](./standards/README.md) | `ref/standards/` (`5` standards & audit docs) | Auditable clause-to-code-to-test RFC matrix (incl. RFC 9209/9368/9458), OWASP ASVS 5.0/CWE/NIST SP 800-53/SSDF/FIPS/ISO 29119 security mapping ([`certifications-and-security.md`](./standards/certifications-and-security.md)), machine-readable compliance JSON schema ([`compliance-traceability.md`](./standards/compliance-traceability.md)), all `23` pinned fetches / `24` synchronized corpora & live H3/QUIC/QPACK runners ([`test-suites-and-corpora.md`](./standards/test-suites-and-corpora.md)), SIMD/GSO/PGO/BOLT engineering ([`perf-and-simd-tech.md`](./standards/perf-and-simd-tech.md)) |

---

## 2. Workspace Directory Tree & Members

Root `Cargo.toml` defines exactly **7 workspace members** (`resolver = "2"`, Rust edition `2024`, MSRV `1.89`):

```text
mustafa-phd/mh/
├── Cargo.toml                  # 7-member workspace; release LTO="fat", codegen-units=1
├── Cargo.lock                  # Locked dependency graph (checked by pre-commit/pre-push)
├── rustfmt.toml                # Workspace formatting config (edition 2024, max_width 220)
├── AGENTS.md                   # Contributor & agent invariants + local verification commands
├── README.md / SECURITY.md     # Top-level overview and security policy
├── marbhttp-header-secure/     # Base pure-safe, zero-dep HTTP/1.x security, HeaderMap & RFC codecs
├── marbhttp-header/            # SIMD-accelerated HTTP/1.x head parser + RFC 9111 cache + media/range/cond
│   └── fuzz/                   # Standalone cargo-fuzz crate (excluded from root workspace)
├── marbhttp-body/              # Pure-safe HTTP/1.1 body framing, compression codecs, multipart/SSE/form/NDJSON
├── marbhttp-body-secure/       # Bomb/timeout/smuggling-hardened body wrappers over marbhttp-body
├── marbhttp-h2/                # Pure-safe HTTP/2 (RFC 9113) + HPACK (RFC 7541) + h2c + RFC 9218/9297
├── marbhttp-h3/                # Pure-safe HTTP/3 (RFC 9114) + QPACK (RFC 9204) + MASQUE/WT + optional QUIC adapters
├── bench/                      # publish=false benchmark (13 bins), httpbin_mh, conformance, stateful_fuzz, diff-fuzz & Kani crate
├── fuzz/                       # Standalone root cargo-fuzz crate (9 targets + 5 dicts + 31 corpus seeds; marbhttp-header/fuzz has 1 target = 10 total)
├── ref/                        # Technical reference documentation suite + ref/standards/ (5 compliance & standards docs)
├── scripts/                    # 7 local verification, compliance, Miri, fast-test, PMU & PGO/BOLT scripts
├── verification/               # Decoupled Stage 1 AnTT (21 .antt modules, 5,723 LOC) & Stage 2 Rattle Bazel (18 crates, 847 #[total] kernels, 20,731 .rt LOC)
├── .githooks/                  # Versioned pre-commit & pre-push verification hooks
└── .github/workflows/          # Lightweight instant-merge.yml auto-merge workflow only
```

---

## 3. Exact Crate Dependency Graph

All 6 library crates share **`marbhttp-header-secure`** as the single zero-dependency foundation:

```text
                       ┌───────────────────────────┐
                       │  marbhttp-header-secure   │  (0 external deps, #![forbid(unsafe_code)], no_std)
                       └─────────────┬─────────────┘
         ┌──────────────────┬────────┴────────┬──────────────────┬──────────────────┐
         ▼                  ▼                 ▼                  ▼                  ▼
┌─────────────────┐ ┌──────────────┐ ┌──────────────────┐ ┌─────────────┐ ┌──────────────────┐
│ marbhttp-header │ │marbhttp-body │ │   marbhttp-h2    │ │ marbhttp-h3 │ │                  │
│ (unsafe SIMD)   │ │(forbid unsafe│ │  (forbid unsafe, │ │(forbid unsf,│ │                  │
│                 │ │  no_std)     │ │   no_std+alloc)  │ │no_std+alloc)│ │                  │
└────────┬────────┘ └──────┬───────┘ └────────┬─────────┘ └──────┬──────┘ │                  │
         │                 ▼                  │                  │        │                  │
         │       ┌─────────────────────┐      │         Optional adapters │                  │
         │       │marbhttp-body-secure │      │         (quinn-proto,     │                  │
         │       │(forbid unsafe,no_std)      │          quinn/tokio,     │                  │
         │       └─────────┬───────────┘      │          tokio-quiche)    │                  │
         ▼                 ▼                  ▼                  ▼        ▼                  │
    ┌─────────────────────────────────────────────────────────────────────────┐              │
    │                                 bench                                   │◄─────────────┘
    │  (depends on all 6 marbhttp-* crates + httparse, ntex-httparse,         │
    │   http-range-header, nom, winnow, pest, pest_derive, chumsky)           │
    └─────────────────────────────────────────────────────────────────────────┘
```

### Crate Matrix & Invariants

| Crate | `edition` / MSRV | `#![forbid(unsafe_code)]` | `no_std` (`--no-default-features`) | Runtime External Deps | Feature Flags |
|---|---|---|---|---|---|
| `marbhttp-header-secure` | 2024 / 1.89 | **Yes** | **Yes** (core-only) | **0** | `default = ["std"]`, `alloc`, `std` |
| `marbhttp-header` | 2024 / 1.89 | **No** (`#![deny(unsafe_op_in_unsafe_fn)]`; SIMD/uninit only) | **Yes** (core-only) | **0** (only `marbhttp-header-secure`) | `default = ["std"]`, `alloc`, `std`, `simd-tier-override` |
| `marbhttp-body` | 2024 / 1.89 | **Yes** | **Yes** (core-only) | **0** (only `marbhttp-header-secure`) | `default = ["std", "deflate", "brotli", "zstd"]`, `alloc`, `std`, `deflate`, `brotli`, `zstd` |
| `marbhttp-body-secure` | 2024 / 1.89 | **Yes** | **Yes** (core-only) | **0** (only `marbhttp-body`, `marbhttp-header-secure`) | `default = ["std", "deflate", "brotli", "zstd"]`, `alloc`, `std`, `deflate`, `brotli`, `zstd` |
| `marbhttp-h2` | 2024 / 1.89 | **Yes** | **Yes** (`no_std` + `alloc`) | **0** default; optional `tokio` behind `tokio-async` | `default = ["std"]`, `alloc`, `std`, `tokio-async` |
| `marbhttp-h3` | 2024 / 1.89 | **Yes** | **Yes** (`no_std` + `alloc`) | **0** default; optional `tokio-quiche`, `quinn-proto`, `quinn`, `tokio`, `bytes` | `default = ["std"]`, `alloc`, `std`, `tokio-quiche`, `quinn-proto`, `quinn-proto-ring`, `quinn` |
| `bench` | 2024 / 1.89 | N/A (`publish = false`) | `std` only | Competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky`) | `h3-quic` (optional live QUIC+TLS 1.3 HTTP/3 server via `marbhttp-h3/quinn`) |

### Library `src/*.rs` LOC & Competitor Baseline Comparison (`HEAD` `72b1327a`)

| Crate / Subsystem | `marbhttp` `src/` LOC (Files) | Key Competitor Baseline Comparison | Architectural Notes |
|---|---|---|---|
| `marbhttp-header` | `13,890` (`15` files) | Replaces `httparse` + `http-range-header` with 5 modular SIMD tiers (`simd.rs` + 7 `simd/*` submodules: `AVX-512`/`AVX2`/`SSE4.2`/`NEON`/`SWAR`) + thin re-exports of `cache`/`media` | Sole crate with `unsafe` (`InitBuf` isolated into `simd.rs` + `simd/*`); `34` Kani proofs; `101` aarch64 `cfg` blocks |
| `marbhttp-header-secure` | `53,750` (`52` files) | Zero-dep `#![forbid(unsafe_code)]` foundation covering `http` (`HeaderMap`), `url`/`uri`, `cache`/`cond`/`media`, `cookie`, `sfv`, RFC 9421 + pure-Rust SHA-256/512/HMAC/Ed25519, CORS/CSP/HSTS, `IoSlice` HTTP/1.1 encoder, `ConnectionPool`, shared `SlabPriorityScheduler`, `proto_shared`, `webtransport`, `proxy_status` (RFC 9209), `masque_ip` (RFC 9484), `ohttp` (RFC 9458) | Single source of truth reused by all 5 downstream crates |
| `marbhttp-body` | `32,818` (`12` files) | Pure-safe HTTP/1.1 framing + feature-gated `deflate`/`brotli`/`zstd` + RFC 9842 `dcb`/`dcz` + vectored `IoSlice` Multipart/SSE/NDJSON + `Body` trait + lazy `CodecWriter` + zero-cost `AcceptEncoding` conversions | `PullByteSource` deduplication & `sig_crypto` SHA-256/512 delegation |
| `marbhttp-body-secure` | `2,830` (`6` files) | Policy-parameterized fail-closed wrappers over `marbhttp-body` (bomb, ratio, window, timeout, constant-time digest guards) with independent `deflate`/`brotli`/`zstd` codec feature flags | Zero state-machine duplication |
| `marbhttp-h2` | `13,410` (`16` files) | Full RFC 9113 + HPACK + `h2c` + WebTransport + RFC 9218 + opt-in `tokio-async` (`TokioH2Driver`, `TokioH2ClientPool`) | Delegates `SlabPriorityScheduler<u32>`, `proto_shared` & shared WebTransport helpers to `marbhttp-header-secure` |
| `marbhttp-h3` | `20,522` (`11` files) | Full RFC 9114 + compacted QPACK (`qpack.rs` `2,390` + `qpack_enc.rs` `2,714` = `5,104` LOC) + RFC 9368 QUIC version negotiation + MASQUE + WebTransport + QUIC adapters (`QuinnH3ClientPool`) | Delegates `SlabPriorityScheduler<u64>`, `proto_shared` & `webtransport` to `marbhttp-header-secure` |
| **6-Crate Total** | **`137,220` (`112` files)** | **0 external runtime deps** (opt-in H2 `tokio-async` / H3 QUIC adapters only) | `5/6` crates `#![forbid(unsafe_code)]`; `0` raw ptr-to-int casts (`--strict-provenance-zero`) |

### Shared Test Helper Coverage (`tests/common/**`)

Across the library crates, shared helper modules under `tests/common/` eliminate duplicated test mocks, readers/writers, sinks, and loopback fixtures:
- `marbhttp-header/tests/common/` (`2` files: `mod.rs`, `tiers.rs`) — SIMD tier override and parity helpers.
- `marbhttp-header-secure/tests/common/` (`4` files: `mod.rs`, `counting_sink.rs`, `no_claim.rs`, `vectored_writer.rs`) — `ByteSink` overflow/accounting and vectored writer mocks.
- `marbhttp-body/tests/common/` (`4` files: `mod.rs`, `codec.rs`, `drivers.rs`, `io.rs`) + `tests/mp_common/` (`mod.rs`, `driver.rs`) — fault-injection I/O mocks, codec/form/multipart drivers, and bit-level fixtures.
- `marbhttp-body-secure/tests/common/` (`1` file: `clock.rs`) + `tests/mp_common/mod.rs` — deterministic `BodyClock` mock for `BodyTimeoutGuard` and multipart tests.
- `marbhttp-h3/tests/common/` (`9` files: `mod.rs`, `core.rs`, `mock_transport.rs`, `qpack_pair.rs`, `quiche_loopback.rs`, `quinn_loopback.rs`, `quinn_proto_loopback.rs`, `test_cert.rs`, `wt.rs`) — sans-IO/async QUIC loopback harnesses and QPACK/WebTransport fixtures.

---

## 4. Workspace-Wide Engineering Invariants

Enforced locally by `scripts/verify_guardrails.sh` and `.githooks/pre-commit`:

1. **Zero external runtime dependencies** on the 6 `marbhttp-*` library crates (except opt-in QUIC transport adapters in `marbhttp-h3`).
2. **`#![forbid(unsafe_code)]`** on 5 of the 6 library crates; `marbhttp-header` is the sole crate containing `unsafe` (strictly gated by `#![deny(unsafe_op_in_unsafe_fn)]` and `// SAFETY:` comments, verified under Miri for scalar/SWAR paths and across all 5 x86-64 SIMD tiers).
3. **Full `#![deny(missing_docs)]`** across library crates and warning-free `RUSTDOCFLAGS="-D warnings" cargo doc` across default, `no_std`, `alloc`, and H3 `quinn` feature sets.
4. **Zero forbidden attributes**: no `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` anywhere in `marbhttp-*` or `bench`.
5. **Zero inline `#[cfg(test)]` modules** inside `marbhttp-*/src/` — all unit/integration tests live under each crate's `tests/` directory.
6. **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`, and zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited infallible sites.
7. **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom`/`"axioms"`, or open AnTT holes (`?` / `?name`) in `verification/`.
8. **Shared zero-copy primitives**: `Span` (`off: u32, len: u32`), `Header` (`#[repr(C)]`), `ByteSink`/`SliceSink`/`BoundedVecSink`, `KnownHeader`/`HeaderIndex`, `IndexingMode`, `prefixed_int`, `varint`, `capsule`, `huffman`, and `_swar` are defined once in `marbhttp-header-secure` and reused across `marbhttp-header`, `marbhttp-body`, `marbhttp-h2`, and `marbhttp-h3`.

---

## 5. Local Verification Pipeline (`scripts/`, `.githooks/`, `.github/workflows/`)

See [`ref/scripts.md`](./scripts.md) for full CLI flags, exit codes, and hook stages.

### Scripts (`scripts/`)
- **`scripts/verify_guardrails.sh`**: Static guardrail & formal-verification gate (`283` Rust files, `112` library `src/` files, `116` verification files, `18` Rattle crates / `847` `#[total]` kernels / `246` slice+loop / `16,567` fn LOC, `1,153` verified Rust symbol citations, `104` audited Kani harnesses = `70` bench + `34` header, `5` standards docs, `24` synchronized official corpora, `101` aarch64 `cfg` blocks & `8` NEON fns, `0` raw ptr-to-int casts under `--strict-provenance-zero`):
  1. Forbidden attributes sweep (`#[allow]`, `#[ignore]`, `#[rustfmt::skip]`).
  2. Inline `#[cfg(*test*)]` prohibition in `marbhttp-*/src/`.
  3. Panic-freedom sweep in `marbhttp-*/src/`.
  4. Strict-provenance raw pointer-to-integer cast audit (`STRICT_PROVENANCE=1` by default; `--strict-provenance-zero` / `--no-strict-provenance`).
  5. Formal proof-shortcut & hole sweep across `.antt`, `.rt`, Bazel, and `verification/**/*.sh`.
  6. Staged Rattle crate wiring (`BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, `proofs/Lib.antt`), AnTT contract syntax, and `::<Symbol>` citation sweep.
  7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs`).
  8. Standards documentation guardrail (`ref/standards/`: verifies required docs, backticked file/brace/symbol refs, and cited `cargo test -p <crate> --test <target>` targets).
  9. Rattle-vs-Rust differential test (`cargo test -p bench --test rattle_differential`), offline self-tests, plus optional/required `antt`, Rattle `bazel build //...`, and `cargo kani -p bench`.
- **`scripts/_compliance_common.sh`**: Shared POSIX-`sh` compliance helpers (`mh_check_standards_docs`, `mh_has_h2spec`, `mh_resolve_cached_corpora_dir`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`, `mh_run_bytesink_bloat_gate`) sourced by `.githooks/pre-commit` and `.githooks/pre-push` (PR `#840`).
- **`scripts/test_debug_fast.sh`**: Non-contending debug build (`--no-run --message-format=json`) followed by LPT-scheduled parallel execution of test binaries (`--test-threads=1`) and content-hashed parallel merged `rustdoc --test` across all 6 library crates. Supports `--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`.
- **`scripts/miri_verify.sh`**: Strict-provenance (`-Zmiri-strict-provenance`, default `STRICT_PROVENANCE=1`) Miri undefined-behavior verification (`--quick`, `--full`, `--check-targets`). Never silently skips 0-test runs; `--check-targets` verifies every target list resolves using stable `cargo test --list`.
- **`scripts/perf_stat_gate.sh`**: Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`) across `allbench`, `bodybench`, `h2bench`, `h3bench` (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/pgo_bolt_gate.sh`**: Automated multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` build and latency regression gate (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/_bench_gate_common.sh`**: Shared CLI validation helpers sourced by `perf_stat_gate.sh` and `pgo_bolt_gate.sh`.

### Git Hooks (`.githooks/`, enabled via `git config core.hooksPath .githooks`)
- **`.githooks/pre-commit`** (`9` lines): Sources `scripts/_compliance_common.sh`, checks all 5 `ref/standards/` docs, and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`.
- **`.githooks/pre-push`** (`194` lines): Runs locked metadata (root + both fuzz crates), standards compliance (`verify_guardrails.sh --strict-provenance`), debug workspace tests + parallel doctests, release `--workspace --lib --tests --bins`, `rfc_conformance`, `httpbin_mh` smoke & parity tests, `check_bytesink_bloat.sh`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`, warning-free `cargo doc` (5 feature configs), `no_std` & `alloc` tests, single-codec feature builds (`deflate`, `brotli`, `zstd`) for both `marbhttp-body` and `marbhttp-body-secure`, `marbhttp-h2 --features tokio-async` Clippy + tests, `bench --all-features` Clippy, H3 `std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests, all 5 x86-64 SIMD tiers (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 `cargo check`) + `simd-tier-override` tests, `aarch64` cross-check/QEMU NEON tests, `miri_verify.sh --check-targets` (+ `--quick` with `-Zmiri-strict-provenance` if nightly Miri is installed), optional `cargo kani -p bench` / `marbhttp-header`, optional `tokio-quiche`, offline competitor script tests + `test_merge_report.py`, standalone competitor `rustfmt` check (`bench/competitors_ext/**/*.rs`), and both fuzz crates' rustfmt/check/Clippy.

### GitHub Workflow (`.github/workflows/instant-merge.yml`)
- **Lightweight auto-merge only**: Triggered on `pull_request` (`opened`, `reopened`, `synchronize`, `ready_for_review`) for non-draft same-repo PRs (`timeout-minutes: 3`). Polls PR mergeability state via `gh pr view`, chooses repository merge strategy (`--squash` / `--merge` / `--rebase`), and merges with `--delete-branch --match-head-commit "$HEAD_SHA"` (falling back to `--admin` or `--auto`). Heavy compilation/testing is intentionally executed locally via `.githooks/` rather than GitHub Actions.
