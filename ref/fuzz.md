# `fuzz/` & `marbhttp-header/fuzz/` — LibFuzzer Suites Technical Reference

`mustafa-phd/mh` maintains **two standalone, lockfile-pinned `cargo-fuzz` / `libFuzzer` crates** outside the main 7-member workspace (**62** tracked files total at `HEAD` `640119ef`: **59** files in `fuzz/` + **3** files in `marbhttp-header/fuzz/`), exposing **10** libFuzzer targets (`9` in `fuzz/` + `1` in `marbhttp-header/fuzz/`). Both crates delegate 100% of their oracle and stateful fuzzing logic to `bench::diff_oracle` and `bench::stateful_fuzz` with zero duplicated parser/driver code.

- **Workspace-wide fuzz crate**: `fuzz/Cargo.toml:1-72` (`edition = "2024"`, `publish = false`, `[package.metadata] cargo-fuzz = true`, locked via `fuzz/Cargo.lock:1-457`).
- **Header-focused fuzz crate**: `marbhttp-header/fuzz/Cargo.toml:1-24` (`publish = false`, `[package.metadata] cargo-fuzz = true`, locked via `marbhttp-header/fuzz/Cargo.lock:1-457`).
- **CI / Hook Verification**: `.githooks/pre-commit`, `.githooks/pre-push`, and `scripts/verify_guardrails.sh` enforce locked metadata (`cargo metadata --locked`), `rustfmt --config-path rustfmt.toml --check`, `cargo check --locked --all-targets`, and `cargo clippy --no-deps --locked --all-targets -- -D warnings` on both fuzz crates; `bench/verify/run_security_verify.sh` drives continuous libFuzzer + ASan runs when `cargo-fuzz` + nightly are installed.

---

## Part 1: Structure, Directory Tree & Cross-Crate Communication

### Directory & File Tree (`62` Tracked Files at `HEAD` `640119ef`)

```text
fuzz/                                                 # 59 tracked files (9 libFuzzer targets, 5 dicts, 43 corpus seeds)
├── Cargo.toml                            (72 lines)  # fuzz/Cargo.toml:1-72 — 9 [[bin]] targets depending on bench + libfuzzer-sys
├── Cargo.lock                           (457 lines)  # fuzz/Cargo.lock:1-457 — Locked dependency graph
├── fuzz_targets/                          (9 files)  # Thin libfuzzer-sys wrappers into bench::diff_oracle & bench::stateful_fuzz
│   ├── fuzz_http1.rs                     (14 lines)  # ORACLE_MODES[0..=1] (HTTP/1.x Request & Response differential oracle)
│   ├── fuzz_headers.rs                   (14 lines)  # ORACLE_MODES[2, 5, 6, 7] (URI, Range, Cond, HeaderMap/SFV/security headers)
│   ├── fuzz_body.rs                      (14 lines)  # ORACLE_MODES[3, 4] (Chunked, Body, codecs, multipart, SSE, dcb/dcz)
│   ├── fuzz_h2_stateless.rs              (10 lines)  # ORACLE_MODES[8] (Stateless HTTP/2 framing & HPACK differential oracle)
│   ├── fuzz_h3_stateless.rs              (10 lines)  # ORACLE_MODES[9] (Stateless HTTP/3 framing, QPACK & capsule oracle)
│   ├── fuzz_stateful_h2.rs               (10 lines)  # bench::stateful_fuzz::fuzz_h2_bytes (H2Connection lifecycle)
│   ├── fuzz_stateful_h3.rs               (10 lines)  # bench::stateful_fuzz::fuzz_h3_bytes (H3Connection + QPACK lifecycle)
│   ├── fuzz_stateful_quic.rs             (10 lines)  # bench::stateful_fuzz::fuzz_quic_bytes (QUIC header/varint/GSO/GRO/CVN)
│   └── fuzz_stateful_wt.rs               (10 lines)  # bench::stateful_fuzz::fuzz_wt_bytes (WebTransport H2/H3 & capsules)
├── dict/                                  (5 files)  # libFuzzer token dictionaries
│   ├── http1.dict                        (36 lines)  # HTTP/1.1 methods, headers, CRLF, smuggling tokens
│   ├── headers.dict                      (87 lines)  # Typed header tokens (RFC 9110/9209/9421/9530/9651/9842, W3C)
│   ├── codecs.dict                       (16 lines)  # Chunked, multipart, SSE, gzip/zlib/zstd/brotli/dcb/dcz magic bytes
│   ├── http2.dict                        (19 lines)  # H2 preface, frame flags, pseudo-headers, HPACK tokens
│   └── http3.dict                        (22 lines)  # H3 frame/uni stream types, QPACK, QUIC varint & capsule tokens
└── corpus/                               (43 files)  # Deterministic seed corpora across all 9 targets
    ├── fuzz_http1/                        (5 seeds)  # get_keepalive, h2c_upgrade, long_mixed_case_header_65b, resp_200, smug_cl_te
    ├── fuzz_headers/                     (15 seeds)  # altsvc_h3, cache_control, cookie_set, cors_preflight, long_mixed_case_and_sfv,
    │                                                 # range_multi, rfc9209_proxy_status, rfc9421_sig, rfc9530_digest, rfc9842_dict,
    │                                                 # sfv_dict, uri_ipv6, w3c_csp_browser_sec, w3c_server_timing, w3c_trace_context
    ├── fuzz_body/                         (7 seeds)  # chunked_trailers, dcb_dcz_edge_cases, gzip_hello, multipart_sse,
    │                                                 # sse_event, zlib_hello, zstd_raw
    ├── fuzz_h2_stateless/                 (5 seeds)  # headers_get, ping, pre_preface_and_oversized_frame, settings_empty, window_update
    ├── fuzz_h3_stateless/                 (5 seeds)  # capsule_dgram, data_frame, headers_qpack_static, qpack_blocked_and_capsule, settings_h3
    ├── fuzz_stateful_h2/                  (2 seeds)  # seed_lifecycle, seed_preface_oversized
    ├── fuzz_stateful_h3/                  (2 seeds)  # seed_lifecycle, seed_qpack_blocked_capsule
    ├── fuzz_stateful_quic/                (1 seed)   # seed_lifecycle
    └── fuzz_stateful_wt/                  (1 seed)   # seed_lifecycle

marbhttp-header/fuzz/                                 # 3 tracked files (1 unified 10-mode libFuzzer target)
├── Cargo.toml                            (24 lines)  # marbhttp-header/fuzz/Cargo.toml:1-24 — fuzz_all [[bin]] depending on bench
├── Cargo.lock                           (457 lines)  # marbhttp-header/fuzz/Cargo.lock:1-457 — Locked dependency graph
└── fuzz_targets/fuzz_all.rs              (25 lines)  # Dispatches all 10 ORACLE_MODES for len <= 1024; FNV-1a routes larger inputs
```

### Cross-Crate Architecture

```text
fuzz/fuzz_targets/*.rs (9 targets) & marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs (1 target)
        │
        ├──► bench/src/diff_oracle.rs::ORACLE_MODES (10 stateless differential security oracles)
        │      └──► marbhttp-header, marbhttp-header-secure, marbhttp-body, marbhttp-body-secure, marbhttp-h2, marbhttp-h3
        │
        └──► bench/src/stateful_fuzz.rs::{fuzz_h2_bytes, fuzz_h3_bytes, fuzz_quic_bytes, fuzz_wt_bytes}
               └──► Stateful H2Connection, H3Connection, QpackDecoder/Encoder, QuicLifecycle/GSO/GRO/CVN, WebTransportSession
```

---

## Part 2: Target-by-Target Line-Level Deep Reference

### 1. Stateless Differential Oracle Targets (`fuzz/fuzz_targets/`, `bench/src/diff_oracle.rs`)
- **`fuzz/fuzz_targets/fuzz_http1.rs:1-14`**: Invokes `ORACLE_MODES[0]` and `ORACLE_MODES[1]` (`MODES: [usize; 2] = [0, 1]` at `L6`), panicking immediately on any differential mismatch or anti-smuggling invariant violation between `marbhttp-header`, `marbhttp-header-secure`, and reference HTTP/1.x parsers. Seeded by `5` files in `fuzz/corpus/fuzz_http1/` and `fuzz/dict/http1.dict:1-36`.
- **`fuzz/fuzz_targets/fuzz_headers.rs:1-14`**: Invokes `ORACLE_MODES[2, 5, 6, 7]` (`MODES: [usize; 4] = [2, 5, 6, 7]` at `L6`), exercising URI, Range, conditional headers, `HeaderMap`, SFV, RFC 9209 `Proxy-Status`, RFC 9421 HTTP Signatures, RFC 9530 Digest, RFC 9842 Compression Dictionaries, and W3C security/telemetry headers. Seeded by `15` files in `fuzz/corpus/fuzz_headers/` and `fuzz/dict/headers.dict:1-87`.
- **`fuzz/fuzz_targets/fuzz_body.rs:1-14`**: Invokes `ORACLE_MODES[3, 4]` (`MODES: [usize; 2] = [3, 4]` at `L6`), covering chunked framing, trailers, decompression guards (`gzip`/`zlib`/`deflate`/`brotli`/`zstd`/`dcb`/`dcz`), multipart, form, and SSE. Seeded by `7` files in `fuzz/corpus/fuzz_body/` and `fuzz/dict/codecs.dict:1-16`.
- **`fuzz/fuzz_targets/fuzz_h2_stateless.rs:1-10`**: Invokes `ORACLE_MODES[8]` (`L7`) over HTTP/2 frame parsing and HPACK decode/encode differential invariants. Seeded by `5` files in `fuzz/corpus/fuzz_h2_stateless/` and `fuzz/dict/http2.dict:1-19`.
- **`fuzz/fuzz_targets/fuzz_h3_stateless.rs:1-10`**: Invokes `ORACLE_MODES[9]` (`L7`) over HTTP/3 frame parsing, QPACK, and capsule differential invariants. Seeded by `5` files in `fuzz/corpus/fuzz_h3_stateless/` and `fuzz/dict/http3.dict:1-22`.

### 2. Stateful Protocol Fuzz Targets (`fuzz/fuzz_targets/`, `bench/src/stateful_fuzz.rs:1-1895`)
- **`fuzz/fuzz_targets/fuzz_stateful_h2.rs:1-10`**: Calls `bench::stateful_fuzz::fuzz_h2_bytes(data)` (`L7`) driving multi-frame `H2Connection` state transitions, `CONTINUATION`, flow control, and rapid-reset bounds.
- **`fuzz/fuzz_targets/fuzz_stateful_h3.rs:1-10`**: Calls `bench::stateful_fuzz::fuzz_h3_bytes(data)` (`L7`) driving `H3Connection` critical streams, QPACK blocked streams, capsules, and datagrams.
- **`fuzz/fuzz_targets/fuzz_stateful_quic.rs:1-10`**: Calls `bench::stateful_fuzz::fuzz_quic_bytes(data)` (`L7`) driving QUIC v1/v2 packet headers, RFC 9368 Compatible Version Negotiation, `QuicLifecycle`, and GSO/GRO batching.
- **`fuzz/fuzz_targets/fuzz_stateful_wt.rs:1-10`**: Calls `bench::stateful_fuzz::fuzz_wt_bytes(data)` (`L7`) driving WebTransport over HTTP/2 and HTTP/3 sessions, capsules, and flow-control credits.

### 3. Unified All-Mode Target (`marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs:1-25`)
- For `data.len() <= 1024` (`L7-12`), runs **all 10** `ORACLE_MODES` exhaustively on every input.
- For `data.len() > 1024` (`L13-23`), hashes the first 64 bytes with FNV-1a (`0x811c_9dc5` / `0x0100_0193`, `L14-18`) to deterministically run HTTP/1.x request/response (`[0, 1]`) plus one selected mode (`L19-23`), keeping large-input throughput high without losing coverage.

---

## Part 3: Local Verification & Bloat Audit
- **Zero driver duplication**: All 10 libFuzzer targets are 10–25 line thin wrappers over `bench::diff_oracle` (`4,767`L) and `bench::stateful_fuzz` (`1,895`L), which are also exercised on every push in standard Rust via `cargo run --release -p bench --bin difffuzz -- --iters 2000` and `cargo run --release -p bench --bin fuzz_all -- --iters 500`.
- **Reproducible lockfile & lint gates**:
  ```bash
  cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
  cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
  cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
  cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
  ```
