# Root Configuration, Workspace Manifest, Fuzz Crates, Tooling & Hooks Reference

Complete technical reference for all root-level configuration files, Cargo profiles, formatting rules, standalone `fuzz/` crates (`46` tracked files, `10` live libFuzzer targets), versioned Git hooks, lightweight GitHub workflow, and workspace crate dependency wiring in `mustafa-phd/mh` (`marbhttp`) at `origin/main` (`4c3ea97`, `133,661` library `src/*.rs` LOC across `101` files in `6` crates).

---

## Part 1: Root Directory Inventory & Workspace Topology

### Root File Tree

```text
mustafa-phd/mh/
├── Cargo.toml                         (19 lines)   # Cargo.toml:1-19 — 7-member workspace, resolver = "2", dev/test/release profiles
├── Cargo.lock                                      # Locked dependency graph (verified by cargo metadata --locked)
├── rustfmt.toml                        (8 lines)   # rustfmt.toml:1-8 — Edition 2024 formatting rules (max_width = 220)
├── .gitignore                         (15 lines)   # .gitignore:1-15 — Ignores /target, bazel-*, local corpora caches, OS/editor artifacts
├── AGENTS.md                         (137 lines)   # AGENTS.md:1-137 — Contributor & coding-agent invariants + required local verification commands
├── README.md                         (281 lines)   # README.md:1-281 — Top-level workspace overview, quickstart examples, decision table
├── SECURITY.md                        (46 lines)   # SECURITY.md:1-46 — Threat model, mandatory untrusted-traffic entry points, disclosure policy
├── LICENSE-APACHE / LICENSE-MIT                    # Dual Apache-2.0 / MIT licensing
├── .githooks/
│   ├── pre-commit                      (9 lines)   # .githooks/pre-commit:1-9 — Standards check + verify_guardrails.sh --pre-commit --strict-provenance
│   └── pre-push                      (170 lines)   # .githooks/pre-push:1-170 — Comprehensive local CI
├── .github/workflows/
│   └── instant-merge.yml             (108 lines)   # .github/workflows/instant-merge.yml:1-108 — Lightweight same-repo PR auto-merge only
├── marbhttp-header-secure/                         # Core pure-safe, zero-dep HTTP/1.x security, HeaderMap & RFC codecs (48 files, 48,809 LOC)
├── marbhttp-header/                                # SIMD-accelerated HTTP/1.x parser + cache/media/range/cond/uri + 20 Kani proofs (8 files, 11,733 LOC)
│   └── fuzz/                           (3 files)   # Standalone cargo-fuzz crate (excluded from root workspace, own Cargo.lock, 1 target: fuzz_all)
├── marbhttp-body/                                  # Pure-safe HTTP/1.1 body framing, codecs, transcoding, multipart/SSE/form/NDJSON (12 files, 32,426 LOC)
├── marbhttp-body-secure/                           # Fail-closed body wrappers, bomb/timeout guards, constant-time digest verify (6 files, 2,825 LOC)
├── marbhttp-h2/                                    # Pure-safe HTTP/2 + HPACK + h2c + WebTransport + Early-Data + IoSlice framing (16 files, 13,770 LOC)
├── marbhttp-h3/                                    # Pure-safe HTTP/3 + QPACK + MASQUE + WebTransport + optional QUIC adapters (11 files, 24,098 LOC)
├── bench/                            (130 files)   # publish = false benchmarks (13 bins), httpbin_mh, conformance, stateful_fuzz, diff-fuzz & 69 Kani harnesses
├── fuzz/                              (43 files)   # Standalone root cargo-fuzz crate (excluded from root workspace, own Cargo.lock, 9 targets + 4 dicts + 28 corpus seeds)
├── ref/                                            # Technical reference documentation suite + ref/standards/ (5 compliance & standards docs)
├── scripts/                            (7 files)   # Local verification, compliance, Miri, fast-test, PMU & PGO/BOLT scripts
└── verification/                     (117 files)   # Stage 1 AnTT (21 modules, 5,723 LOC) & Stage 2 Rattle Bazel (18 crates, 847 #[total] kernels, 20,731 .rt LOC)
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
│ 20 kani_proofs, │ │  core no_std)│ │   no_std+alloc)  │ │  no_std+alloc;   │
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
    │   parsers + optional quinn/tokio behind `h3-quic`, zero `rcgen`)       │
    └────────────────────────────────────────────────────────────────────────┘
```

---

## Part 2: File-by-File Configuration & Rationale

### 1. `Cargo.toml` (`Cargo.toml:1-19`) — Workspace Manifest & Build Profiles

| Section | Lines | Exact Configuration | Engineering Rationale |
|---|---|---|---|
| `[workspace]` | `Cargo.toml:1-3` | `members = ["marbhttp-header", "marbhttp-header-secure", "marbhttp-body", "marbhttp-body-secure", "marbhttp-h2", "marbhttp-h3", "bench"]`, `resolver = "2"` | Locks the exact 7-member workspace invariant; `resolver = "2"` prevents dev/build-dependency features from leaking into `no_std` library builds. `fuzz/` and `marbhttp-header/fuzz/` are intentionally excluded so `libfuzzer-sys` stays isolated. |
| `[profile.dev]` | `Cargo.toml:5-6` | `debug = "line-tables-only"` | Preserves full backtraces while avoiding heavy DWARF variable info, accelerating debug compile and link times. |
| `[profile.dev.package."*"]` | `Cargo.toml:8-10` | `opt-level = 2`, `debug = false` | Compiles third-party dev/bench dependencies with optimizations once and strips their debug info. |
| `[profile.test]` | `Cargo.toml:12-13` | `debug = 0` | Minimizes test binary link time and disk footprint for `scripts/test_debug_fast.sh`. |
| `[profile.test.package.bench]` | `Cargo.toml:15-16` | `opt-level = 1` | Speeds up `bench` integration tests (`rattle_differential`, `httpbin_mh_parity`, `httpbin_mh_smoke`) in debug test runs. |
| `[profile.release]` | `Cargo.toml:18-19` | `lto = "fat"`, `codegen-units = 1` | Enables full cross-crate inlining across all 6 library crates for maximum hot-path throughput. |

### 2. Crate-Level Lints & Safety Attributes
- **Edition & MSRV**: `edition = "2024"`, `rust-version = "1.89"` (AVX-512 intrinsics in `marbhttp-header/src/simd.rs` stabilized in Rust 1.89).
- **Memory safety**: `#![forbid(unsafe_code)]` on 5 of 6 library crates. `marbhttp-header` is the sole crate using `unsafe` (SIMD/uninit fast paths), guarded by `#![deny(unsafe_op_in_unsafe_fn)]`, Miri `-Zmiri-strict-provenance`, and `20` Kani proofs in `marbhttp-header/src/kani_proofs.rs:1-644`.
- **Documentation**: `#![deny(missing_docs)]` across all 6 library crates; `RUSTDOCFLAGS="-D warnings"` enforced across 5 feature configurations in `.githooks/pre-push`.
- **Kani `check-cfg`**: `bench/Cargo.toml:42-43` and `marbhttp-header/Cargo.toml` declare `[lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }`.
- **Zero forbidden attributes**: `scripts/verify_guardrails.sh:554-574` blocks `#[allow(...)]`, `#![allow(...)]`, `#[ignore]`, and `#[rustfmt::skip]` anywhere in `marbhttp-*` and `bench`.

### 3. `rustfmt.toml` (`rustfmt.toml:1-8`) — Formatting Configuration
- `edition = "2024"`, `style_edition = "2021"`, `max_width = 220`, `use_small_heuristics = "Max"`, `fn_params_layout = "Compressed"`, `merge_derives = true`, `use_field_init_shorthand = true`, `use_try_shorthand = true`.
- Enforced on every commit by `scripts/verify_guardrails.sh --pre-commit` across workspace crates, all tracked `.rs` files excluding `bench/competitors_ext/`, `marbhttp-header/fuzz/fuzz_targets/*.rs`, and `fuzz/fuzz_targets/*.rs`.

### 4. Standalone Fuzz Crates (`fuzz/` & `marbhttp-header/fuzz/`, 46 Tracked Files, 10 Live Targets)

After PR `#938` deduplicated the libFuzzer targets (removing duplicate `fuzz_all.rs` from `fuzz/` and duplicate `fuzz_stateful_*.rs` from `marbhttp-header/fuzz/`), the workspace maintains exactly **10** distinct libFuzzer targets across **46** tracked files:

| Crate & Manifest | Tracked Files | LibFuzzer Targets (`fuzz_targets/*.rs`) | Dictionaries & Seed Corpora |
|---|---|---|---|
| **`fuzz/`** (`fuzz/Cargo.toml:1-72`, `fuzz/Cargo.lock:1-456`) | **43** | **9 targets**: `fuzz/fuzz_targets/fuzz_body.rs:1-15`, `fuzz/fuzz_targets/fuzz_h2_stateless.rs:1-10`, `fuzz/fuzz_targets/fuzz_h3_stateless.rs:1-10`, `fuzz/fuzz_targets/fuzz_headers.rs:1-15`, `fuzz/fuzz_targets/fuzz_http1.rs:1-15`, `fuzz/fuzz_targets/fuzz_stateful_h2.rs:1-10`, `fuzz/fuzz_targets/fuzz_stateful_h3.rs:1-10`, `fuzz/fuzz_targets/fuzz_stateful_quic.rs:1-10`, `fuzz/fuzz_targets/fuzz_stateful_wt.rs:1-10` | **4 dicts** (`fuzz/dict/codecs.dict:1-16`, `fuzz/dict/http1.dict:1-36`, `fuzz/dict/http2.dict:1-19`, `fuzz/dict/http3.dict:1-22`) + **28 corpus seed files** across 9 per-target directories (`fuzz_body`: 6, `fuzz_h2_stateless`: 4, `fuzz_h3_stateless`: 4, `fuzz_headers`: 6, `fuzz_http1`: 4, `fuzz_stateful_{h2,h3,quic,wt}`: 1 each) |
| **`marbhttp-header/fuzz/`** (`marbhttp-header/fuzz/Cargo.toml:1-24`, `marbhttp-header/fuzz/Cargo.lock:1-456`) | **3** | **1 target**: `marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs:1-13` | Delegates to `bench::stateful_fuzz` / `bench::diff_oracle` |

### 5. `.githooks/` (`pre-commit:1-9` & `pre-push:1-170`) & `.github/workflows/instant-merge.yml` (`1-108`)
- **`.githooks/pre-commit:1-9`**: Sources `scripts/_compliance_common.sh`, runs `mh_check_standards_docs pre-commit` (all 5 standards docs), and delegates to `bash scripts/verify_guardrails.sh --pre-commit --strict-provenance "$@"`.
- **`.githooks/pre-push:1-170`**: Comprehensive local CI orchestrated via `run_step` (see `ref/scripts.md`).
- **`.github/workflows/instant-merge.yml:1-108`**: Lightweight same-repo non-draft PR auto-merge only (`timeout-minutes: 3`); heavy verification intentionally runs locally.

### 6. Root Governance & Documentation Files
- **`AGENTS.md:1-137`**: Canonical invariants (7-member layout, zero external runtime deps, `no_std`, `#![forbid(unsafe_code)]`, MSRV 1.89, structural guardrails, staged AnTT/Rattle rules, baseline benchmark comparison commands).
- **`SECURITY.md:1-46`**: Threat model separating syntax-only entry points from mandatory untrusted-traffic entry points.
- **`README.md:1-281`**: Top-level workspace crate matrix, runnable quickstart snippets (H1, H2, H3), crate/mode decision table, and local verification commands.
- **Root notes files**: `اختبارات.txt`, `مصادر.txt`, `مصادر2.txt`, `مصادر3.txt` — Arabic research notes and test checklists tracked at repo root (non-code).

---

## Part 3: Configuration & Hygiene Audit
- **Shared compliance helpers**: `scripts/_compliance_common.sh:1-286` (sourced by both `.githooks/pre-commit` and `.githooks/pre-push`) enforces all **5** `ref/standards/*.md` docs, `rfc_conformance`, `httpbin_mh` + Python/judge parity, and `check_bytesink_bloat.sh`.
- **Strict provenance zero**: `scripts/verify_guardrails.sh --strict-provenance-zero` passes with **0** raw pointer-to-integer casts across all `101` library `src/` files (`0` unapproved, `0` audited legacy).
- **Clean separation**: `fuzz/` (`9` targets), `marbhttp-header/fuzz/` (`1` target), and `verification/` (`117` files) remain decoupled from the root 7-member Cargo workspace so `cargo metadata --locked` stays minimal and deterministic.
