# `mustafa-phd/mh` (`marbhttp`) — Technical Reference Suite

Master architectural map, crate dependency graph, safety/`no_std` invariants, local verification pipeline, and navigation index for the `mustafa-phd/mh` workspace.

---

## 1. Reference Document Index

| Document | Scope | Key Topics |
|---|---|---|
| [`ref/root-and-config.md`](./root-and-config.md) | Root `Cargo.toml`, `rustfmt.toml`, `.githooks/`, `.github/`, `AGENTS.md`, `SECURITY.md` | 7-member workspace profiles (`lto = "fat"`, `codegen-units = 1`), crate lints & MSRV 1.89, dependency graph, lightweight `instant-merge.yml` |
| [`ref/marbhttp-header.md`](./marbhttp-header.md) | `marbhttp-header` (`8` modules, `15.9K` LOC) | Zero-copy HTTP/1.x parser (`Request`/`Response`, `span`, `lazy`, `scalar`), SIMD tiers (AVX-512/AVX2 native fused kernel/SSE4.2/SSE2/NEON/SWAR), deduplicated range SIMD & shift guards (PR `#817`), `8` Kani bounds proofs (`kani_proofs.rs`), `cache` (RFC 9111), `media`, `range`, `cond`, `uri`, `fuzz/` |
| [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) | `marbhttp-header-secure` (`42` modules, `40.5K` LOC — master overview) | Zero-dep `#![forbid(unsafe_code)]` foundation: PR `#819` strict defaults (`max_leading_empty_lines = 0`), PR `#810` shared `.rodata` LUTs, `StageSink`/`StackSpillBuf`/`OffsetVecSink`, `KeyValTable<V>`, RFC 9842 `compression_dict`, RFC 8470 `early_data`, `pool`, `sig_crypto` (HMAC/Ed25519), links to [`-core.md`](./marbhttp-header-secure-core.md) & [`-ext.md`](./marbhttp-header-secure-ext.md) |
| [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) | `marbhttp-header-secure` (14 core modules) | Strict RFC 9110/9112 framing & anti-smuggling validation, PR `#819` strict defaults, `KnownHeader`/`HeaderIndex` O(1) dispatch, `HeaderMap` + `KeyValTable<V>`/`FieldBlock` `arena`, `RequestHead`/`ResponseHead`, `Extensions`, `ByteSink`/`StageSink`/`StackSpillBuf`/`OffsetVecSink`, `TypedHeader`, `uri`, `http1_encode`, `trailer_allowlist`, `range` |
| [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) | `marbhttp-header-secure` (28 security, extension & codec modules) | `auth` (with `ZeroizeBuf`), `cookie`, `cors`, `csp`, `browser_sec`, `hsts`, `origin`, `redirect`, `forwarded`, `http_sig` (RFC 9421), `sig_crypto` (HMAC-SHA256/512 + Ed25519), `digest`, `compression_dict` (RFC 9842), `early_data` (RFC 8470), `pool`, `priority`/`sfv`, `altsvc`, `baggage`, `trace_context`, `server_timing`, `cdn_cache`, `content_disposition`, `link`, `websocket`, `binary_http`, `codec`, `base64`, `huffman` |
| [`ref/marbhttp-body.md`](./marbhttp-body.md) | `marbhttp-body` (`12` modules, `32.7K` LOC) | Content-Length, chunked (pull/buffered/in-place) & close-delimited framing, streaming/oneshot `codec` (deflate/zlib/gzip + CRC32 + RFC 9842 `dcb`/`dcz`), RFC 7932 `brotli`, RFC 8878 `zstd`, streaming `transcode` (`TranscodeBody`, `ContentTranscoder`, PR `#811`), single-pass UTF-8 `multipart`, `form`, `sse`, `ndjson`, `digest`, `Body` trait & `std::io` adapters |
| [`ref/marbhttp-body-secure.md`](./marbhttp-body-secure.md) | `marbhttp-body-secure` (`6` modules, `2.8K` LOC) | Decompression-bomb/ratio/window/depth guards (`SecureDecompressionConfig`), secure streaming transcoding (`SecureContentTranscoder`, `SecureTranscodeBody`), strict chunked/trailer/multipart/form/SSE validation, `BodyTimeoutGuard` slow-body DoS protection, constant-time `digest` verification |
| [`ref/marbhttp-h2.md`](./marbhttp-h2.md) | `marbhttp-h2` (`15` files, `16.1K` LOC) | RFC 9113 frame codec + zero-copy `IoSlice` `FrameSegments` (PR `#802`), RFC 7541 HPACK encoder/decoder/table (`mru4` splice, zero-alloc cookie crumbling), `H2Connection` + `H2Config::secure()`, `webtransport` (draft-ietf-webtrans-http2 capsules & `WebTransportSession`), 4-slot inline `StreamTable` & `lifecycle`, flow control, RFC 9218 `sched`, `h2c`, rapid-reset/DoS mitigations |
| [`ref/marbhttp-h3.md`](./marbhttp-h3.md) | `marbhttp-h3` (`11` modules, `26.6K` LOC) | RFC 9114 HTTP/3 framing + vectored `IoSlice` (`write_h3_data_vectored`), RFC 9204 QPACK (`qpack`, `qpack_enc`, 4-way varied QPACK caches `FIELD_SETS=64`/`FIELD_WAYS=4`, PR `#809`), QUIC varints, GSO/GRO batching & coalesced packets (`quic`, `conn_state`, `conn`), RFC 8470 early-data helpers, `masque` (CONNECT-UDP/IP + ICMP), `webtransport`, `qlog`, `transport`, async `quinn_async` WT drain/close ergonomics |
| [`ref/bench.md`](./bench.md) | `bench/` (`12` binaries + `httpbin_mh/` + `rattle-benchmark/` + `build.rs` + `verify/` + `competitors_ext/`) | Microbenchmarks (`allbench`, `competitors`, `bodybench`, `h2bench`, `h3bench`, `e2e_bench`), non-blocking epoll `httpbin_mh` server + parity suite, conformance/fuzz harnesses (`rfc_conformance`, `sec_diff`, `difffuzz`, `fuzz_all`, `proto_harness`), `61` bench Kani proofs, `rattle_differential`, `26` external competitor harnesses |
| [`ref/verification.md`](./verification.md) | `verification/` (Stage 1 AnTT + Stage 2 Rattle) | Decoupled formal verification: Stage 1 `21` `.antt` modules (`verification/antt/`), Stage 2 `18` Bazel `.rt` crates / `315` verified kernels (`verification/rattle/`, PR `#816`), `69` total Kani harnesses (`61` bench + `8` header, PR `#817`), direct `bench/build.rs` translation into `rattle_differential`, Miri strict provenance & guardrail gates |
| [`ref/scripts.md`](./scripts.md) | `scripts/` (`6` scripts) & `.githooks/` (`2` hooks) | Complete CLI, flag, and gate reference for `verify_guardrails.sh`, `test_debug_fast.sh`, `miri_verify.sh`, `perf_stat_gate.sh`, `pgo_bolt_gate.sh`, `_bench_gate_common.sh`, `.githooks/pre-commit`, and `.githooks/pre-push` |
| [`ref/standards/README.md`](./standards/README.md) | `ref/standards/` (`4` standards & audit docs) | Auditable clause-to-code-to-test RFC matrix, OWASP ASVS/CWE/NIST/FIPS/ISO 29119 security mapping ([`certifications-and-security.md`](./standards/certifications-and-security.md)), official corpora & oracle status ([`test-suites-and-corpora.md`](./standards/test-suites-and-corpora.md)), SIMD/GSO/PGO/BOLT engineering ([`perf-and-simd-tech.md`](./standards/perf-and-simd-tech.md)) |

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
├── bench/                      # publish=false benchmark, httpbin_mh, conformance, diff-fuzz & Kani proof crate
├── ref/                        # Technical reference documentation suite + ref/standards/ compliance matrices
├── scripts/                    # verify_guardrails.sh, miri_verify.sh, test_debug_fast.sh, perf_stat_gate.sh, pgo_bolt_gate.sh, _bench_gate_common.sh
├── verification/               # Decoupled Stage 1 AnTT (21 .antt modules) & Stage 2 Rattle Bazel (18 crates, 315 kernels)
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
- **`scripts/verify_guardrails.sh`**: Static guardrail & formal-verification gate (`253` Rust files, `94` library `src/` files, `116` verification files, `18` Rattle crates, `575` symbol citations, `61` bench Kani harnesses + `8` header Kani harnesses = `69` total):
  1. Forbidden attributes sweep (`#[allow]`, `#[ignore]`, `#[rustfmt::skip]`).
  2. Inline `#[cfg(*test*)]` prohibition in `marbhttp-*/src/`.
  3. Panic-freedom sweep in `marbhttp-*/src/`.
  4. Strict-provenance raw pointer-to-integer cast audit (`STRICT_PROVENANCE=1` by default, PR `#804`; `--strict-provenance-zero` / `--no-strict-provenance`).
  5. Formal proof-shortcut & hole sweep across `.antt`, `.rt`, Bazel, and `verification/**/*.sh`.
  6. Staged Rattle crate wiring (`BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, `proofs/Lib.antt`), AnTT contract syntax, and `::<Symbol>` citation sweep.
  7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs`).
  8. Rattle-vs-Rust differential test (`cargo test -p bench --test rattle_differential`), offline self-tests, plus optional/required `antt`, Rattle `bazel build //...`, and `cargo kani -p bench`.
- **`scripts/test_debug_fast.sh`**: Non-contending debug build (`--no-run --message-format=json`) followed by LPT-scheduled parallel execution of test binaries (`--test-threads=1`) and content-hashed parallel merged `rustdoc --test` across all 6 library crates. Supports `--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`.
- **`scripts/miri_verify.sh`**: Strict-provenance (`-Zmiri-strict-provenance`, default `STRICT_PROVENANCE=1`) Miri undefined-behavior verification (`--quick`, `--full`, `--check-targets`). Never silently skips 0-test runs; `--check-targets` verifies every target list resolves using stable `cargo test --list`.
- **`scripts/perf_stat_gate.sh`**: Local Linux `perf stat` hardware PMU counter regression gate (`cycles`, `instructions`, `IPC`, `L1-dcache-load-misses`, `branch-misses`, `LLC-load-misses`) across `allbench`, `bodybench`, `h2bench`, `h3bench` (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/pgo_bolt_gate.sh`**: Automated multi-stage PGO (`-Cprofile-generate` -> `llvm-profdata merge` -> `-Cprofile-use`) + optional post-link `llvm-bolt` build and latency regression gate (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/_bench_gate_common.sh`**: Shared CLI validation helpers sourced by `perf_stat_gate.sh` and `pgo_bolt_gate.sh`.

### Git Hooks (`.githooks/`, enabled via `git config core.hooksPath .githooks`)
- **`.githooks/pre-commit`**: 4-line wrapper delegating directly to `bash scripts/verify_guardrails.sh --pre-commit "$@"` (static guardrails, locked `cargo metadata`, rustfmt, and `-D warnings` Clippy across split `no_std`, `alloc`, workspace `--all-targets`, `--all-features`, H3 `std`, and fuzz targets).
- **`.githooks/pre-push`**: Runs locked metadata, debug workspace tests + parallel doctests, release `--lib --tests --bins`, `rfc_conformance`, `sec_diff`, `difffuzz --iters 2000`, `fuzz_all --iters 500`, `proto_harness --self-test`, warning-free `cargo doc` (5 feature configs), `no_std` & `alloc` tests, H3 `std,quinn-proto,quinn-proto-ring,quinn` Clippy + tests, all 5 x86-64 SIMD tiers (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 `cargo check`), `miri_verify.sh --check-targets` (+ `--quick` with `-Zmiri-strict-provenance` if nightly Miri is installed), optional `cargo kani -p bench` (`STRICT_KANI=1` to enforce), optional `tokio-quiche`, `verify_guardrails.sh`, shell syntax checks (`sh -n` / `bash -n`), offline competitor script tests + `test_merge_report.py`, and fuzz check/Clippy.

### GitHub Workflow (`.github/workflows/instant-merge.yml`)
- **Lightweight auto-merge only**: Triggered on `pull_request` (`opened`, `reopened`, `synchronize`, `ready_for_review`) for non-draft same-repo PRs (`timeout-minutes: 3`). Polls PR mergeability state via `gh pr view`, chooses repository merge strategy (`--squash` / `--merge` / `--rebase`), and merges with `--delete-branch --match-head-commit "$HEAD_SHA"` (falling back to `--admin` or `--auto`). Heavy compilation/testing is intentionally executed locally via `.githooks/` rather than GitHub Actions.
