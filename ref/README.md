# `mustafa-phd/mh` (`marbhttp`) — Technical Reference Suite

Master architectural map, crate dependency graph, safety/`no_std` invariants, local verification pipeline, and navigation index for the `mustafa-phd/mh` workspace at `origin/main` (`0eca076`, `130,072` library `src/` LOC across `96` files in `6` crates).

---

## 1. Reference Document Index

| Document | Scope | Key Topics |
|---|---|---|
| [`ref/root-and-config.md`](./root-and-config.md) | Root `Cargo.toml`, `rustfmt.toml`, `fuzz/`, `.githooks/`, `.github/`, `AGENTS.md`, `SECURITY.md` | 7-member workspace profiles (`lto = "fat"`, `codegen-units = 1`), crate lints & MSRV 1.89, dependency graph, root `fuzz/` crate, lightweight `instant-merge.yml` |
| [`ref/marbhttp-header.md`](./marbhttp-header.md) | `marbhttp-header` (`8` modules, `16,585` LOC) | Zero-copy HTTP/1.x parser (`Request`/`Response`, `span`, `lazy`, `scalar`), AVX-512 priority / AVX2+BMI / SSE4.2 / SSE2 / NEON / SWAR tiers, pipelined batch APIs (`parse_requests_batch`, `parse_responses_batch`, `parse_heads_batch`), `9` Kani bounds proofs (`kani_proofs.rs`), `cache` (RFC 9111), `media`, `range`, `cond`, `uri`, `fuzz/` (5 targets) |
| [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) | `marbhttp-header-secure` (`44` modules, `39,373` LOC — master overview) | Zero-dep `#![forbid(unsafe_code)]` foundation: strict `SecureConfig` defaults (`max_leading_empty_lines = 0`), shared `.rodata` LUTs, `StageSink`/`StackSpillBuf`/`OffsetVecSink`, `KeyValTable<V>`, RFC 9842 `compression_dict`, RFC 8470 `early_data`, RFC 9440 `client_cert`, RFC 9110/9111 `transcode`, `cdn_cache` (`No-Vary-Search`), `digest` (`Unencoded-Digest`), `pool` (`ConnectionPool`), `sig_crypto` (HMAC/Ed25519), links to [`-core.md`](./marbhttp-header-secure-core.md) & [`-ext.md`](./marbhttp-header-secure-ext.md) |
| [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) | `marbhttp-header-secure` (14 core modules) | Strict RFC 9110/9112 framing & anti-smuggling validation, strict `SecureConfig` defaults, `KnownHeader`/`HeaderIndex` O(1) dispatch, `HeaderMap` + `KeyValTable<V>`/`FieldBlock` `arena`, `RequestHead`/`ResponseHead`, `Extensions`, `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink`, `TypedHeader`, `uri`, `http1_encode`, `trailer_allowlist`, `range` |
| [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) | `marbhttp-header-secure` (30 security, extension & codec modules) | `auth` (`ZeroizeBuf`), `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `redirect`, `forwarded`, `http_sig` (RFC 9421), `sig_crypto` (HMAC-SHA256/512 + Ed25519), `digest` (RFC 9530 + `Unencoded-Digest`), `client_cert` (RFC 9440), `transcode` (RFC 9110/9111), `compression_dict` (RFC 9842), `early_data` (RFC 8470), `pool`, `priority`/`sfv`, `altsvc`, `baggage`, `trace_context`, `server_timing`, `cdn_cache` (`No-Vary-Search`), `content_disposition`, `link`, `websocket`, `binary_http`, `codec`, `base64`, `huffman` |
| [`ref/marbhttp-body.md`](./marbhttp-body.md) | `marbhttp-body` (`12` modules, `33,060` LOC) | Content-Length, chunked (pull/buffered/in-place) & close-delimited framing, streaming/oneshot `codec` (deflate/zlib/gzip + CRC32 + RFC 9842 `dcb`/`dcz`), RFC 7932 `brotli`, RFC 8878 `zstd`, streaming `transcode` (`TranscodeBody`, `ContentTranscoder`), single-pass UTF-8 `multipart`, `form`, `sse`, `ndjson`, vectored `digest`, `Body` trait & `std::io` adapters |
| [`ref/marbhttp-body-secure.md`](./marbhttp-body-secure.md) | `marbhttp-body-secure` (`6` modules, `2,883` LOC) | Decompression-bomb/ratio/window/depth guards (`SecureDecompressionConfig`), secure streaming transcoding (`SecureContentTranscoder`, `SecureTranscodeBody`), strict chunked/trailer/multipart/form/SSE validation, `BodyTimeoutGuard` slow-body DoS protection, constant-time `digest` verification |
| [`ref/marbhttp-h2.md`](./marbhttp-h2.md) | `marbhttp-h2` (`15` files, `13,264` LOC) | RFC 9113 frame codec + zero-copy `IoSlice` `FrameSegments`, compacted RFC 7541 HPACK encoder/decoder/table (below `ls-hpack` LOC, PRs `#845`/`#853`), `H2Connection` + `H2Config::secure()`, RFC 8470 Early-Data (`evaluate_h2_early_data`, `send_too_early`, PR `#853`), `webtransport` (draft-ietf-webtrans-http2 capsules & `WebTransportSession`), 4-slot inline `StreamTable` & `lifecycle`, flow control, O(1) RFC 9218 `sched`, `h2c`, rapid-reset/DoS mitigations |
| [`ref/marbhttp-h3.md`](./marbhttp-h3.md) | `marbhttp-h3` (`11` modules, `24,907` LOC) | RFC 9114 HTTP/3 framing + vectored `IoSlice`, RFC 9204 QPACK (`qpack`, `qpack_enc`, 4-way caches, compacted in PRs `#851`/`#855`), QUIC varints, GSO/GRO batching & coalesced packets (`quic`, `transport`, `conn_state`, `conn`), Quinn 0-RTT & RFC 8470 early-data (`quinn_async`), `masque` (CONNECT-UDP/IP + ICMP), WebTransport draft-15 (`webtransport`, PR `#837`), `qlog` |
| [`ref/bench.md`](./bench.md) | `bench/` (`12` binaries + `httpbin_mh/` + `stateful_fuzz.rs` + `rattle-benchmark/` + `build.rs` + `verify/` + `competitors_ext/`) | Microbenchmarks (`allbench`, `competitors`, `bodybench`, `h2bench`, `h3bench`, `e2e_bench`), non-blocking epoll `httpbin_mh` server + parity suite, conformance/fuzz harnesses (`rfc_conformance`, `sec_diff`, `difffuzz`, `fuzz_all`, `proto_harness`), `65` bench Kani proofs, `rattle_differential`, `26` external competitor harnesses |
| [`ref/verification.md`](./verification.md) | `verification/` (Stage 1 AnTT + Stage 2 Rattle) | Decoupled formal verification: Stage 1 `21` `.antt` modules (`5,611` LOC, PR `#848`), Stage 2 `18` Bazel `.rt` crates / `359` verified kernels (`7,895` `.rt` LOC, PR `#848`), `74` total Kani harnesses (`65` bench + `9` header), unified stateful fuzzers (`5` libFuzzer targets), direct `bench/build.rs` translation into `rattle_differential`, Miri strict provenance & guardrail gates |
| [`ref/scripts.md`](./scripts.md) | `scripts/` (`7` scripts) & `.githooks/` (`2` hooks) | Complete CLI, flag, and gate reference for `verify_guardrails.sh`, `test_debug_fast.sh`, `miri_verify.sh`, `perf_stat_gate.sh`, `pgo_bolt_gate.sh`, `_bench_gate_common.sh`, `_compliance_common.sh`, `.githooks/pre-commit`, and `.githooks/pre-push` |
| [`ref/standards/README.md`](./standards/README.md) | `ref/standards/` (`4` standards & audit docs) | Auditable clause-to-code-to-test RFC matrix (`477` path refs, `97` test targets verified by guardrails), OWASP ASVS/CWE/NIST/FIPS/ISO 29119 security mapping ([`certifications-and-security.md`](./standards/certifications-and-security.md)), official corpora & oracle status ([`test-suites-and-corpora.md`](./standards/test-suites-and-corpora.md)), SIMD/GSO/PGO/BOLT engineering ([`perf-and-simd-tech.md`](./standards/perf-and-simd-tech.md)) |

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
├── bench/                      # publish=false benchmark, httpbin_mh, conformance, stateful_fuzz, diff-fuzz & Kani crate
├── fuzz/                       # Standalone root cargo-fuzz crate (5 targets: fuzz_all + stateful H2/H3/QUIC/WT)
├── ref/                        # Technical reference documentation suite + ref/standards/ compliance matrices
├── scripts/                    # 7 local verification, compliance, Miri, fast-test, PMU & PGO/BOLT scripts
├── verification/               # Decoupled Stage 1 AnTT (21 .antt modules, 5,611 LOC) & Stage 2 Rattle Bazel (18 crates, 359 kernels)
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
| `marbhttp-body` | 2024 / 1.89 | **Yes** | **Yes** (core-only) | **0** (only `marbhttp-header-secure`) | `default = ["std"]`, `alloc`, `std` |
| `marbhttp-body-secure` | 2024 / 1.89 | **Yes** | **Yes** (core-only) | **0** (only `marbhttp-body`, `marbhttp-header-secure`) | `default = ["std"]`, `alloc`, `std` |
| `marbhttp-h2` | 2024 / 1.89 | **Yes** | **Yes** (`no_std` + `alloc`) | **0** (only `marbhttp-header-secure` w/ `alloc`) | `default = ["std"]`, `alloc`, `std` |
| `marbhttp-h3` | 2024 / 1.89 | **Yes** | **Yes** (`no_std` + `alloc`) | **0** default; optional `tokio-quiche`, `quinn-proto`, `quinn`, `tokio`, `bytes` | `default = ["std"]`, `alloc`, `std`, `tokio-quiche`, `quinn-proto`, `quinn-proto-ring`, `quinn` |
| `bench` | 2024 / 1.89 | N/A (`publish = false`) | `std` only | Competitor parsers (`httparse`, `ntex-httparse`, `http-range-header`, `nom`, `winnow`, `pest`, `chumsky`) | None |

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
- **`scripts/verify_guardrails.sh`**: Static guardrail & formal-verification gate (`264` Rust files, `96` library `src/` files, `116` verification files, `18` Rattle crates, `648` symbol citations, `65` bench Kani harnesses + `9` header Kani harnesses = `74` total, `4` standards docs / `477` path refs / `97` test targets):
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
- **`.githooks/pre-commit`** (`15` lines): Sources `scripts/_compliance_common.sh`, checks `ref/standards/` docs, delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`, and checks root `fuzz/Cargo.toml` locked metadata, `rustfmt`, and Clippy (`-D warnings`).
- **`.githooks/pre-push`** (`115` lines): Runs locked metadata (root + both fuzz crates), standards compliance (`verify_guardrails.sh --strict-provenance`), debug workspace tests + parallel doctests, release `--lib --tests --bins`, `rfc_conformance`, `httpbin_mh` smoke & parity tests, `check_bytesink_bloat.sh`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`, warning-free `cargo doc` (5 feature configs), `no_std` & `alloc` tests, H3 `std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests, all 5 x86-64 SIMD tiers (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 `cargo check`), `miri_verify.sh --check-targets` (+ `--quick` with `-Zmiri-strict-provenance` if nightly Miri is installed), optional `cargo kani -p bench` (`STRICT_KANI=1` to enforce), optional `tokio-quiche`, offline competitor script tests + `test_merge_report.py`, and both fuzz crates' rustfmt/check/Clippy.

### GitHub Workflow (`.github/workflows/instant-merge.yml`)
- **Lightweight auto-merge only**: Triggered on `pull_request` (`opened`, `reopened`, `synchronize`, `ready_for_review`) for non-draft same-repo PRs (`timeout-minutes: 3`). Polls PR mergeability state via `gh pr view`, chooses repository merge strategy (`--squash` / `--merge` / `--rebase`), and merges with `--delete-branch --match-head-commit "$HEAD_SHA"` (falling back to `--admin` or `--auto`). Heavy compilation/testing is intentionally executed locally via `.githooks/` rather than GitHub Actions.
