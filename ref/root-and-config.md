# Root Configuration, Workspace Manifest, Tooling & Hooks Reference

Complete technical reference for all root-level configuration files, Cargo profiles, formatting rules, versioned Git hooks, lightweight GitHub workflow, and workspace crate dependency wiring in `mustafa-phd/mh` (`marbhttp`) at `origin/main` (`0eca076`, `130,072` library `src/` LOC across `96` files in `6` crates).

---

## Part 1: Root Directory Inventory & Workspace Topology

### Root File Tree

```text
mustafa-phd/mh/
├── Cargo.toml                         (21 lines)   # 7-member workspace manifest, resolver = "2", dev/test/release profiles
├── Cargo.lock                                      # Locked dependency graph (verified by cargo metadata --locked)
├── rustfmt.toml                        (8 lines)   # Edition 2024 formatting rules (max_width = 220, compressed fn params)
├── .gitignore                                      # Ignores /target, bazel-*, local corpora caches, OS/editor artifacts
├── AGENTS.md                         (128 lines)   # Contributor & coding-agent invariants + required local verification commands
├── README.md                         (280+ lines)  # Top-level workspace overview, quickstart examples, decision table
├── SECURITY.md                                     # Threat model, mandatory untrusted-traffic entry points, disclosure policy
├── LICENSE-APACHE / LICENSE-MIT                    # Dual Apache-2.0 / MIT licensing
├── .githooks/
│   ├── pre-commit                     (15 lines)   # Standards check + verify_guardrails.sh --pre-commit + root fuzz/ gate
│   └── pre-push                      (115 lines)   # Comprehensive local CI (tests, conformance, httpbin_mh, bloat, fuzz, doc, no_std, SIMD, Miri, Kani)
├── .github/workflows/
│   └── instant-merge.yml             (108 lines)   # Lightweight same-repo PR auto-merge workflow only (no heavy CI jobs)
├── marbhttp-header-secure/                         # Core pure-safe, zero-dep HTTP/1.x security, HeaderMap & RFC codecs (44 modules, 39,373 LOC)
├── marbhttp-header/                                # SIMD-accelerated HTTP/1.x parser + cache/media/range/cond/uri + 9 Kani proofs (8 modules, 16,585 LOC)
│   └── fuzz/                                       # Standalone cargo-fuzz crate (excluded from root workspace, own Cargo.lock, 5 targets)
├── marbhttp-body/                                  # Pure-safe HTTP/1.1 body framing, codecs, transcoding, multipart/SSE/form/NDJSON (12 modules, 33,060 LOC)
├── marbhttp-body-secure/                           # Fail-closed body wrappers, bomb/timeout guards, constant-time digest verify (6 modules, 2,883 LOC)
├── marbhttp-h2/                                    # Pure-safe HTTP/2 + HPACK + h2c + WebTransport + Early-Data + IoSlice framing (15 files, 13,264 LOC)
├── marbhttp-h3/                                    # Pure-safe HTTP/3 + QPACK + MASQUE + WebTransport + optional QUIC adapters (11 modules, 24,907 LOC)
├── bench/                                          # publish = false benchmarks, httpbin_mh, conformance, stateful_fuzz, diff-fuzz & 65 Kani proofs
├── fuzz/                                           # Standalone root cargo-fuzz crate (excluded from root workspace, own Cargo.lock, 5 targets)
├── ref/                                            # Technical reference documentation suite + ref/standards/ compliance matrices
├── scripts/                                        # 7 local verification, compliance, Miri, fast-test, PMU & PGO/BOLT scripts
└── verification/                                   # Decoupled Stage 1 AnTT (21 modules, 5,611 LOC) & Stage 2 Rattle Bazel (18 crates, 359 kernels)
```

### Workspace Crate Dependency Graph

All 6 library crates share **`marbhttp-header-secure`** as the single zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]` foundation:

```text
                       ┌───────────────────────────┐
                       │  marbhttp-header-secure   │  (0 external deps, #![forbid(unsafe_code)], core-only no_std)
                       └─────────────┬─────────────┘
         ┌──────────────────┬────────┴────────┬──────────────────┐
         ▼                  ▼                 ▼                  ▼
┌─────────────────┐ ┌──────────────┐ ┌──────────────────┐ ┌──────────────────┐
│ marbhttp-header │ │marbhttp-body │ │   marbhttp-h2    │ │   marbhttp-h3    │
│ (unsafe SIMD +  │ │(forbid unsafe│ │  (forbid unsafe, │ │ (forbid unsafe,  │
│  kani_proofs,   │ │  core no_std)│ │   no_std+alloc)  │ │  no_std+alloc;   │
│  core no_std)   │ │              │ │                  │ │  opt QUIC deps)  │
└────────┬────────┘ └──────┬───────┘ └────────┬─────────┘ └────────┬─────────┘
         │                 ▼                  │                    │
         │       ┌─────────────────────┐      │                    │
         │       │marbhttp-body-secure │      │                    │
         │       │(forbid unsafe,      │      │                    │
         │       │ core no_std)        │      │                    │
         │       └─────────┬───────────┘      │                    │
         ▼                 ▼                  ▼                    ▼
    ┌────────────────────────────────────────────────────────────────────────┐
    │                                 bench                                  │
    │  (publish = false; depends on all 6 marbhttp-* crates + competitor     │
    │   parsers: httparse, ntex-httparse, http-range-header, nom, winnow,    │
    │   pest, pest_derive, chumsky)                                          │
    └────────────────────────────────────────────────────────────────────────┘
```

---

## Part 2: File-by-File Configuration & Rationale

### 1. `Cargo.toml` (Lines 1–22) — Workspace Manifest & Build Profiles

| Section | Lines | Exact Configuration | Engineering Rationale |
|---|---|---|---|
| `[workspace]` | `Cargo.toml:1–3` | `members = ["marbhttp-header", "marbhttp-header-secure", "marbhttp-body", "marbhttp-body-secure", "marbhttp-h2", "marbhttp-h3", "bench"]`, `resolver = "2"` | Locks the exact 7-member workspace invariant; `resolver = "2"` prevents dev/build-dependency features (like `std` in `bench`) from leaking into `no_std` library crate builds. `marbhttp-header/fuzz` is intentionally excluded so `libfuzzer-sys` stays isolated. |
| `[profile.dev]` | `Cargo.toml:5–6` | `debug = "line-tables-only"` | Preserves full backtraces while avoiding heavy DWARF variable info, accelerating debug compile and link times. |
| `[profile.dev.package."*"]` | `Cargo.toml:8–10` | `opt-level = 2`, `debug = false` | Compiles third-party dev/bench dependencies with optimizations once and strips their debug info, keeping `cargo test` fast. |
| `[profile.test]` | `Cargo.toml:12–13` | `debug = 0` | Minimizes test binary link time and disk footprint for `scripts/test_debug_fast.sh`. |
| `[profile.test.package.bench]` | `Cargo.toml:15–16` | `opt-level = 1` | Speeds up `bench` integration tests (`rattle_differential`, `httpbin_mh_parity`, `httpbin_mh_smoke`) in debug test runs. |
| `[profile.release]` | `Cargo.toml:18–20` | `lto = "fat"`, `codegen-units = 1` | Enables full cross-crate inlining between `marbhttp-header-secure` and `marbhttp-header` / `marbhttp-body` / `marbhttp-h2` / `marbhttp-h3` for maximum hot-path throughput. |

### 2. Crate-Level Lints & Safety Attributes
Each library crate enforces strict compile-time safety and documentation lints at its crate root (`src/lib.rs`) and `Cargo.toml`:
- **Edition & MSRV**: `edition = "2024"`, `rust-version = "1.89"` (AVX-512 intrinsics in `marbhttp-header/src/simd.rs` stabilized in Rust 1.89).
- **Memory safety**: `#![forbid(unsafe_code)]` on `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`, `marbhttp-h2`, and `marbhttp-h3`. `marbhttp-header` is the sole crate using `unsafe` (SIMD/uninit fast paths), guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, Miri `-Zmiri-strict-provenance`, and 9 Kani proofs in `marbhttp-header/src/kani_proofs.rs`.
- **Documentation**: `#![deny(missing_docs)]` across all 6 library crates; `RUSTDOCFLAGS="-D warnings"` enforced across 5 feature configurations in `.githooks/pre-push`.
- **Kani `check-cfg`**: `bench/Cargo.toml` and `marbhttp-header/Cargo.toml` declare `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` so `#[cfg(kani)]` harnesses compile warning-free under standard `cargo`.
- **Zero forbidden attributes**: `scripts/verify_guardrails.sh` blocks `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]` anywhere in `marbhttp-*` and `bench`.

### 3. `rustfmt.toml` (Lines 1–9) — Formatting Configuration
- `edition = "2024"`, `style_edition = "2021"`, `max_width = 220`, `use_small_heuristics = "Max"`, `fn_params_layout = "Compressed"`, `merge_derives = true`, `use_field_init_shorthand = true`, `use_try_shorthand = true`.
- Enforced on every commit by `scripts/verify_guardrails.sh --pre-commit` across workspace crates (`cargo fmt --all -- --check`), all tracked/untracked `.rs` files excluding `bench/competitors_ext/`, and `marbhttp-header/fuzz/fuzz_targets/*.rs`.

### 4. `.githooks/` (`pre-commit` & `pre-push`)
Enable once per clone via `git config core.hooksPath .githooks`. See [`ref/scripts.md`](./scripts.md) for the complete stage-by-stage breakdown:
- **`.githooks/pre-commit`** (`pre-commit:1–15`): Sources `scripts/_compliance_common.sh`, verifies `ref/standards/` docs, invokes `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`, and checks root `fuzz/Cargo.toml` locked metadata, `rustfmt`, and Clippy (`-D warnings`).
- **`.githooks/pre-push`** (`pre-push:1–115`): Comprehensive local CI covering locked metadata (workspace + both fuzz crates), standards compliance (`verify_guardrails.sh --strict-provenance`), debug/release tests, parallel doctests, conformance/parity/bloat/fuzz binaries (`rfc_conformance`, `httpbin_mh` smoke & parity, `check_bytesink_bloat.sh`, `sec_diff`, `difffuzz`, `fuzz_all`, `proto_harness`), 5-matrix `RUSTDOCFLAGS="-D warnings" cargo doc`, `no_std` + `alloc` tests, unconditional `marbhttp-h3` `quinn` Clippy + tests, 5 x86-64 SIMD tiers, `miri_verify.sh --check-targets` (+ `--quick` if nightly Miri is installed), optional `cargo kani -p bench` (`STRICT_KANI=1`), optional `tokio-quiche`, offline competitor tests, and both locked fuzz crates' checks.

### 5. `.github/workflows/instant-merge.yml` (Lines 1–109)
- **Trigger**: `pull_request` (`opened`, `reopened`, `synchronize`, `ready_for_review`), same-repository non-draft PRs only (`timeout-minutes: 3`).
- **Behavior**: Polls `gh pr view` for `mergeable` and `mergeStateStatus`, auto-selects repository merge strategy (`--squash` / `--merge` / `--rebase`), and merges with `--delete-branch --match-head-commit "$HEAD_SHA"` (falling back to `--admin` or `--auto`).
- **Policy**: Heavy builds, tests, Clippy, SIMD tiers, Miri, Kani, and formal verification intentionally run locally via `.githooks/` and `scripts/` rather than GitHub Actions.

### 6. Root Governance & Documentation Files
- **`AGENTS.md`** (`129` lines): Canonical invariants (7-member layout, zero external runtime deps, `no_std`, `#![forbid(unsafe_code)]`, MSRV 1.89, structural guardrails, staged AnTT/Rattle rules, baseline benchmark comparison commands).
- **`SECURITY.md`**: Threat model separating syntax-only entry points (`marbhttp_header::span::parse_request`, `lazy::parse_head`, `marbhttp_body::BodyDecoder`) from mandatory untrusted-traffic entry points (`parse_request_secure*`, `SecureBodyDecoder`, `H2Connection`, `H3Connection`).
- **`README.md`**: Top-level workspace crate matrix, runnable quickstart snippets (H1, H2, H3), crate/mode decision table, runnable examples, and local verification command reference.
- **Root scratch/notes files**: `اختبارات.txt`, `مصادر.txt`, `مصادر2.txt`, `مصادر3.txt` — Arabic research notes and test checklists tracked at repo root (non-code).

---

## Part 3: Configuration & Hygiene Audit
- **Consolidation win (PRs `#804`, `#840`)**: Shared compliance helpers live in `scripts/_compliance_common.sh` (sourced by both `.githooks/pre-commit` and `.githooks/pre-push`), and pre-commit delegates core checks into `scripts/verify_guardrails.sh --pre-commit --strict-provenance`, eliminating hook/script drift.
- **Strict provenance default (PR `#804`)**: `STRICT_PROVENANCE=1` is the default in both `scripts/verify_guardrails.sh` and `scripts/miri_verify.sh`, capping audited legacy address-only casts at 11 in `#![forbid(unsafe_code)]` crates and 0 in `marbhttp-header/src/`.
- **Clean separation**: `fuzz/`, `marbhttp-header/fuzz/`, and `verification/` remain cleanly decoupled from the root 7-member Cargo workspace so `cargo metadata --locked` stays minimal and deterministic.
