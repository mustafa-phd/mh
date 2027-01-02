# `mustafa-phd/mh` (`marbhttp`) — Technical Reference Suite

Master architectural map, crate dependency graph, safety/`no_std` invariants, local verification pipeline, and
navigation index (`ref/README.md`) for the `mustafa-phd/mh` workspace at `origin/main` (`4a204342`, post-PR `#1113`;
`731` tracked files total; `LIB_SRC_TOTAL`: `112` library `src/*.rs` files / `127,153` LOC across `6` crates;
`ALL_RS_TOTAL`: `316` tracked `*.rs` files / `278,109` LOC).

---

## 1. Reference Document Index

| Document | Scope | Key Topics |
|---|---|---|
| [`ref/README.md`](./README.md) | Master index (`19` `ref/**/*.md` docs) | Workspace topology, crate dependency graph, invariants, local verification pipeline |
| [`ref/root-and-config.md`](./root-and-config.md) | Root `Cargo.toml`, `fuzz/`, `.githooks/`, `.github/` | 7-member workspace, MSRV 1.89, `12` libFuzzer targets (`5` dicts, `132` seeds), `instant-merge.yml` |
| [`ref/marbhttp-header.md`](./marbhttp-header.md) | `marbhttp-header` (`15` files, `10,907` LOC) | Zero-copy HTTP/1.x parser, modular SIMD (`safe_plan` + 7 `simd/*`, SVE2 dispatch), `InitBuf`/`RestoreGuard`, `40` Kani proofs |
| [`ref/marbhttp-header-secure.md`](./marbhttp-header-secure.md) | `header-secure` (`52` files, `48,773` LOC) | Zero-dep `#![forbid(unsafe_code)]`, decoupled `alloc = []`, `proto-h2-h3`/`crypto`/`extensions`/`pool`, `seed_intmap_entropy` |
| [`ref/marbhttp-header-secure-core.md`](./marbhttp-header-secure-core.md) | `header-secure` (`14` core mods) | RFC 9110/9112 framing, `HeaderMap`, `SlabPriorityScheduler<K>`, `ByteSink`, `uri`, `http1_encode`, `range`, `WsCloseHandshake` |
| [`ref/marbhttp-header-secure-ext.md`](./marbhttp-header-secure-ext.md) | `header-secure` (`38` ext) | `cache`/`cond`/`media`, `auth`/`cookie`/`cors`/`csp`, `http_sig`/`sig_crypto`, `proxy_status`/`masque_ip`/`ohttp`, `pool` |
| [`ref/marbhttp-body.md`](./marbhttp-body.md) | `marbhttp-body` (`12` files, `31,060` LOC) | Framing, `deflate`/`brotli`/`zstd` + `dcb`/`dcz` + `ws_deflate`, `transcode`, vectored `multipart`/`sse`/`ndjson`, `Body` trait |
| [`ref/marbhttp-body-secure.md`](./marbhttp-body-secure.md) | `body-secure` (`6` files, `2,796` LOC) | Bomb/ratio/window/depth guards (`deflate`/`brotli`/`zstd`), `SecureContentTranscoder`, `BodyTimeoutGuard` |
| [`ref/marbhttp-h2.md`](./marbhttp-h2.md) | `marbhttp-h2` (`16` files, `14,086` LOC) | RFC 9113, HPACK (`2,359` LOC), `FrameSegments`, vectored zero-copy sends, opt-in `tokio-async`, Early-Data, WT, `h2c` |
| [`ref/marbhttp-h3.md`](./marbhttp-h3.md) | `marbhttp-h3` (`11` files, `19,531` LOC) | RFC 9114, QPACK (`4,899` LOC), QUIC CVN, GSO/GRO, Quinn 0-RTT & `QuinnH3ClientPool`, MASQUE, WT, `qlog` |
| [`ref/bench.md`](./bench.md) | `bench/` (`132` files, `13` bins) | Microbenchmarks, `e2e_bench` (WS/H3/H1/H2), `httpbin_mh` + `go-httpbin`, `rfc_conformance` (`35` corpora), `102` Kani, `244` Rattle diff |
| [`ref/fuzz.md`](./fuzz.md) | `fuzz/` (`154`) & `marbhttp-header/fuzz/` (`3`) | `12` libFuzzer targets (`11` + `1`), `mutators.rs`, `wire_stateful.rs`, `corpus_smoke.rs`, `5` dicts, `132` seeds (`89` RFC seeds) |
| [`ref/verification.md`](./verification.md) | `verification/` (`123` files; `118` scanned) | Stage 1 AnTT (`21` mods) + Stage 2 Rattle (`18` crates, `3,020` specs, `2,842` kernels, `53.98%` `dedup_exec`, `9,344/9,344` live diff) |
| [`ref/scripts.md`](./scripts.md) | `scripts/` (`8`) & `.githooks/` (`2`) | `verify_guardrails.sh`, `test_debug_fast.sh`, `miri_verify.sh`, `run_no_std_tests.sh`, PMU/PGO/BOLT gates, hooks |
| [`ref/standards/README.md`](./standards/README.md) | `ref/standards/` (`5` audit docs) | RFC matrix, OWASP ASVS 5.0/CWE/NIST/ISO 29119, JSON traceability, `35` corpora, SIMD/SVE2/GSO/PGO/BOLT |

Sub-documents under `ref/standards/`: [`certifications-and-security.md`](./standards/certifications-and-security.md),
[`compliance-traceability.md`](./standards/compliance-traceability.md),
[`test-suites-and-corpora.md`](./standards/test-suites-and-corpora.md), and
[`perf-and-simd-tech.md`](./standards/perf-and-simd-tech.md).
See also [`TECH_AND_STANDARDS.md`](../TECH_AND_STANDARDS.md) at the repository root for the unified
`Used` / `Not Used` inventory of all evaluated technologies, RFCs, certifications, fuzzers, corpora, and
competitors.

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
├── TECH_AND_STANDARDS.md       # Unified Used/Not Used inventory (checked by verify_guardrails.sh)
├── marbhttp-header-secure/     # Base pure-safe, zero-dep HTTP/1.x security, HeaderMap & RFC codecs
├── marbhttp-header/            # SIMD-accelerated HTTP/1.x head parser + RFC 9111 cache + media/range/cond
│   └── fuzz/                   # Standalone cargo-fuzz crate (excluded from root workspace; 1 target)
├── marbhttp-body/              # Pure-safe HTTP/1.1 body framing, compression codecs, multipart/SSE/form/NDJSON
├── marbhttp-body-secure/       # Bomb/timeout/smuggling-hardened body wrappers over marbhttp-body
├── marbhttp-h2/                # Pure-safe HTTP/2 (RFC 9113) + HPACK (RFC 7541) + h2c + RFC 9218/9297
├── marbhttp-h3/                # Pure-safe HTTP/3 (RFC 9114) + QPACK (RFC 9204) + MASQUE/WT + QUIC adapters
├── bench/                      # publish=false benchmark (13 bins), httpbin_mh, conformance, fuzz & Kani crate
├── fuzz/                       # Standalone root cargo-fuzz crate (11 targets + 5 dicts + 132 corpus seeds)
├── ref/                        # Technical reference documentation suite (19 docs incl. 5 ref/standards/ docs)
├── scripts/                    # 8 local verification, compliance, Miri, fast-test, no_std, PMU & PGO/BOLT scripts
├── verification/               # Decoupled Stage 1 AnTT (21 .antt, 5,723 LOC) & Stage 2 Rattle (18 crates, 2,842 kernels)
├── .githooks/                  # Versioned pre-commit (11 L) & pre-push (169 L) verification hooks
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

| Crate | MSRV | `forbid(unsafe_code)` | `no_std` (`--no-default-features`) | Runtime External Deps | Feature Flags |
|---|---|---|---|---|---|
| `marbhttp-header-secure` | 1.89 | **Yes** | **Yes** (core) | **0** | `default` (`std`+`proto-h2-h3`+`crypto`+`extensions`+`pool`), `alloc = []`, `std` |
| `marbhttp-header` | 1.89 | **No** (SIMD only) | **Yes** (core) | **0** (`header-secure`) | `default = ["std"]`, `alloc`, `std`, `simd-tier-override` |
| `marbhttp-body` | 1.89 | **Yes** | **Yes** (core) | **0** (`header-secure`) | `default = ["std", "deflate", "brotli", "zstd"]`, `alloc`, `std`, codecs |
| `marbhttp-body-secure` | 1.89 | **Yes** | **Yes** (core) | **0** (`body`, `header-secure`) | `default = ["std", "deflate", "brotli", "zstd"]`, `alloc`, `std`, codecs |
| `marbhttp-h2` | 1.89 | **Yes** | **Yes** (`+alloc`) | **0** default; opt `tokio` | `default = ["std"]`, `alloc`, `std`, `tokio-async` |
| `marbhttp-h3` | 1.89 | **Yes** | **Yes** (`+alloc`) | **0** default; opt QUIC | `default = ["std"]`, `alloc`, `std`, `tokio-quiche`, `quinn-proto*`, `quinn` |
| `bench` | 1.89 | N/A | `std` only | Competitor parsers | `default = []`, `mimalloc`, `h3-quic` |

### Library `src/*.rs` LOC Summary (`HEAD` `4a204342`, post-PR `#1113`)

| Crate / Scope | Files | Exact LOC | Architectural Notes |
|---|---:|---:|---|
| `marbhttp-header` | `15` | `10,907` | `9,665` non-Kani + `1,242` `kani_proofs.rs` (`40` proofs); sole `unsafe` crate; `88` aarch64 `cfg`, `6` NEON fns, SVE2 dispatch |
| `marbhttp-header-secure` | `52` | `48,773` | Zero-dep `#![forbid(unsafe_code)]` foundation; decoupled `alloc = []` + `proto-h2-h3`/`crypto`/`extensions`/`pool` |
| `marbhttp-body` | `12` | `31,060` | HTTP/1.1 framing, `deflate`/`brotli`/`zstd` + `dcb`/`dcz` + `ws_deflate`, vectored Multipart/SSE/NDJSON, `Body`, `sig_crypto` |
| `marbhttp-body-secure` | `6` | `2,796` | Fail-closed wrappers over `marbhttp-body` (bomb, ratio, window, timeout, digest) with independent codec flags |
| `marbhttp-h2` | `16` | `14,086` | RFC 9113 + HPACK (`2,359` LOC) + `h2c` + WT + `tokio-async`; vectored zero-copy sends; delegates `SlabPriorityScheduler<u32>` |
| `marbhttp-h3` | `11` | `19,531` | RFC 9114 + QPACK (`4,899` LOC: `2,566` + `2,333`) + RFC 9368 CVN + MASQUE + WT + `QuinnH3ClientPool` |
| **`LIB_SRC_TOTAL` (6 Crates)** | **`112`** | **`127,153`** | **0 external runtime deps** (opt-in H2/H3 adapters only); `5/6` `#![forbid(unsafe_code)]`; `0` ptr-to-int casts |
| **`ALL_RS_TOTAL` (Tracked `*.rs`)** | **`316`** | **`278,109`** | All library `src/`, `tests/`, `examples/`, `bench/` (`13` bins), `fuzz/` (`12` targets), `competitors_ext/` |

### Shared Test Helper Coverage (`tests/common/**`)

Across the library crates, shared helper modules eliminate duplicated mocks, readers/writers, sinks, and fixtures:
- `marbhttp-header/tests/common/` (`2` files: `mod.rs`, `tiers.rs`) — SIMD tier override and parity helpers.
- `marbhttp-header-secure/tests/common/` (`4` files: `mod.rs`, `counting_sink.rs`, `no_claim.rs`, `vectored_writer.rs`)
  — `ByteSink` overflow/accounting and vectored writer mocks.
- `marbhttp-body/tests/common/` (`4` files: `mod.rs`, `codec.rs`, `drivers.rs`, `io.rs`) +
  `marbhttp-body/tests/mp_common/` (`2` files: `mod.rs`, `driver.rs`) — fault-injection I/O mocks and drivers.
- `marbhttp-body-secure/tests/common/` (`1` file: `clock.rs`) + `marbhttp-body-secure/tests/mp_common/mod.rs` —
  deterministic `BodyClock` mock for `BodyTimeoutGuard` and multipart tests.
- `marbhttp-h3/tests/common/` (`9` files: `mod.rs`, `core.rs`, `mock_transport.rs`, `qpack_pair.rs`,
  `quiche_loopback.rs`, `quinn_loopback.rs`, `quinn_proto_loopback.rs`, `test_cert.rs`, `wt.rs`) — sans-IO/async
  QUIC loopback harnesses and QPACK/WebTransport fixtures.

---

## 4. Workspace-Wide Engineering Invariants

Enforced locally by `scripts/verify_guardrails.sh` and `.githooks/pre-commit`:

1. **Zero external runtime dependencies** on the 6 `marbhttp-*` library crates (except opt-in `tokio-async` in
   `marbhttp-h2` and opt-in QUIC transport adapters in `marbhttp-h3`).
2. **`#![forbid(unsafe_code)]`** on 5 of the 6 library crates; `marbhttp-header` is the sole crate containing
   `unsafe` (strictly gated by `#![deny(unsafe_op_in_unsafe_fn)]`, `// SAFETY:` comments, `InitBuf`, `safe_plan`,
   Miri `-Zmiri-strict-provenance`, and all 5 x86-64 SIMD tiers).
3. **Full `#![deny(missing_docs)]`** across library crates and warning-free `RUSTDOCFLAGS="-D warnings" cargo doc`
   across default, `no_std`, `alloc`, and H3 `quinn` feature sets.
4. **Zero forbidden attributes**: no `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, or `#[rustfmt::skip]` anywhere
   in `marbhttp-*` or `bench`.
5. **Zero inline `#[cfg(test)]` modules** inside `marbhttp-*/src/` — all tests live under each crate's `tests/`.
6. **Panic-freedom in library `src/`**: zero `.unwrap()`, `todo!(`, or `unimplemented!(` in `marbhttp-*/src/`, and
   zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths or outside audited sites.
7. **Zero formal proof shortcuts**: no `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`,
   `axiom`/`"axioms"`, or open AnTT holes (`?` / `?name`) in `verification/`.
8. **Shared zero-copy primitives**: `Span`, `Header`, `ByteSink`/`SliceSink`/`BoundedVecSink`,
   `KnownHeader`/`HeaderIndex`, `IndexingMode`, `prefixed_int`, `varint`, `capsule`, `huffman`, and `_swar` are
   defined once in `marbhttp-header-secure` and reused across all downstream crates.

---

## 5. Local Verification Pipeline (`scripts/`, `.githooks/`, `.github/workflows/`)

See [`ref/scripts.md`](./scripts.md) for full CLI flags, exit codes, and hook stages.

### Scripts (`scripts/`, `8` scripts)
- **`scripts/verify_guardrails.sh`** (`2,245` lines): Static guardrail & formal-verification gate (`300` Rust files
  scanned / `112` library `src/` files, `118` verification files scanned, `18` Rattle crates / `3,020` AnTT specs /
  `2,842` `#[total]` kernels / `2,186` slice+loop / `126,131` fn LOC / `65,456` `dedup_exec` LOC = `53.98%` vs
  `121,251` domain Rust LOC, `4,940` verified Rust symbol citations, `142` audited Kani harnesses = `102` bench +
  `40` header, `5` standards docs with `664` path refs / `12` symbols / `106` test targets, `TECH_AND_STANDARDS.md`
  with `676` path refs / `129` symbols / `0` lines `>220` chars, `35` synchronized official corpora, `88` aarch64
  `cfg` blocks & `6` NEON fns, `0` raw ptr-to-int casts under `--strict-provenance-zero`):
  1. Forbidden attributes sweep (`#[allow]`, `#[ignore]`, `#[rustfmt::skip]`).
  2. Inline `#[cfg(*test*)]` prohibition in `marbhttp-*/src/`.
  3. Panic-freedom sweep in `marbhttp-*/src/`.
  4. Strict-provenance raw pointer-to-integer cast audit (`STRICT_PROVENANCE=1` by default).
  5. Formal proof-shortcut & hole sweep across `.antt`, `.rt`, Bazel, and `verification/**/*.sh`.
  6. Staged Rattle crate wiring (`BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, `proofs/Lib.antt`),
     AnTT contract syntax, 7-domain `dedup_exec` ratchets (`>= 50%`), and `::<Symbol>` citation sweep.
  7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs` + `marbhttp-header/src/kani_proofs.rs`).
  8. Standards documentation & `TECH_AND_STANDARDS.md` guardrail (path, symbol, live count, and `cargo test` target verification).
  9. Rattle-vs-Rust differential test (`cargo test -p bench --test rattle_differential`, `244` tests), offline
     self-tests, `--pre-commit` lockfile/rustfmt/Clippy feature-matrix gates, `--feature-matrix`, plus optional or
     required `antt`, Rattle `bazel build //...`, and `cargo kani`.
- **`scripts/_compliance_common.sh`** (`527` lines): Shared POSIX-`sh` compliance helpers (`mh_enable_fast_linker`,
  `mh_check_lockfiles`, `mh_check_standards_docs`, `mh_run_rfc_conformance`, `mh_run_httpbin_mh_tests`,
  `go-httpbin` differential helper, `mh_run_bytesink_bloat_gate`, `mh_has_aarch64_*`) sourced by `.githooks/` and
  `verify_guardrails.sh`.
- **`scripts/test_debug_fast.sh`** (`490` lines): Non-contending debug build followed by LPT-scheduled parallel
  test execution (`--test-threads=1`) and content-hashed parallel merged `rustdoc --test` across all 6 library
  crates (`--doc-only`, `--no-default-features`, `--alloc`, `--all-features`, `--no-cache`).
- **`scripts/run_no_std_tests.sh`** (`93` lines): Standalone helper executing `no_std` and `alloc` test matrices.
- **`scripts/miri_verify.sh`** (`483` lines): Strict-provenance (`-Zmiri-strict-provenance`) Miri UB verification
  (`--quick`, `--full`, `--check-targets`).
- **`scripts/perf_stat_gate.sh`** (`632` lines): Local Linux `perf stat` hardware PMU counter regression gate
  across `allbench`, `bodybench`, `h2bench`, `h3bench` (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/pgo_bolt_gate.sh`** (`642` lines): Automated multi-stage PGO + optional `llvm-bolt` build and latency
  regression gate (`--check`/`--dry-run`, `--self-test`, `--json`).
- **`scripts/_bench_gate_common.sh`** (`218` lines): Shared CLI/JSON validation helpers for PMU and PGO/BOLT gates.

### Git Hooks (`.githooks/`, enabled via `git config core.hooksPath .githooks`)
- **`.githooks/pre-commit`** (`11` lines): Sources `scripts/_compliance_common.sh`, runs
  `mh_check_standards_docs pre-commit`, and delegates to
  `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"` (which runs static/formal/Kani/standards
  guardrails, `rattle_differential`, lockfile checks, workspace + tracked + competitor + fuzz `rustfmt`, and full
  `no_std`/`alloc`/workspace/feature/fuzz Clippy).
- **`.githooks/pre-push`** (`169` lines): Runs `mh_check_lockfiles`, `mh_check_standards_docs pre-push` +
  `verify_guardrails.sh --strict-provenance --skip-aarch64`, `test_debug_fast.sh`, release workspace tests,
  `rfc_conformance`, `httpbin_mh` tests, `check_bytesink_bloat.sh`, `sec_diff`, `difffuzz --iters 2000`,
  `fuzz_all --iters 500`, `proto_harness --features h3-quic --self-test`, warning-free `cargo doc` (5 matrices),
  `no_std` & `alloc` & single-codec tests, H2 `tokio-async` + `bench --all-features` + H3 Quinn Clippy & tests,
  all 5 x86-64 SIMD tiers + `simd-tier-override`, `aarch64` cross-check/QEMU NEON tests, `miri_verify.sh`,
  optional Kani (`STRICT_KANI=1`) & `tokio-quiche`, offline competitor tests + `test_merge_report.py`, and
  competitor/fuzz `rustfmt` + check + Clippy.

### GitHub Workflow (`.github/workflows/instant-merge.yml`)
- **Lightweight auto-merge only**: Triggered on `pull_request` (`opened`, `reopened`, `synchronize`,
  `ready_for_review`) for non-draft same-repo PRs (`timeout-minutes: 3`). Polls mergeability via `gh pr view` and
  merges with `--delete-branch --match-head-commit "$HEAD_SHA"`. Heavy verification runs locally via `.githooks/`.
