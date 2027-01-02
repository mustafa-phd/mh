# `fuzz/` & `marbhttp-header/fuzz/` — LibFuzzer Suites Technical Reference

`mustafa-phd/mh` maintains **two standalone, lockfile-pinned `cargo-fuzz` / `libFuzzer` crates** outside the main 7-member workspace (**157** tracked files total at `HEAD` `4a204342`, post-PR `#1113`: **154** files in `fuzz/` + **3** files in `marbhttp-header/fuzz/`), exposing **12** libFuzzer targets (`11` in `fuzz/` + `1` in `marbhttp-header/fuzz/`), **5** token dictionaries, **132** deterministic corpus seeds (including `89` RFC/edge-case seeds), structure-aware custom mutators (`fuzz/src/mutators.rs`), raw wire-level stateful H2 & WT/H3 drivers (`fuzz/src/wire_stateful.rs`), and an offline seed smoke test (`fuzz/tests/corpus_smoke.rs`).

- **Workspace-wide fuzz crate**: `fuzz/Cargo.toml:1-94` (`edition = "2024"`, `publish = false`, `[package.metadata] cargo-fuzz = true`, locked via `fuzz/Cargo.lock:1-459`).
- **Header-focused fuzz crate**: `marbhttp-header/fuzz/Cargo.toml:1-24` (`publish = false`, `[package.metadata] cargo-fuzz = true`, locked via `marbhttp-header/fuzz/Cargo.lock:1-457`).
- **CI / Hook Verification**: `.githooks/pre-commit`, `.githooks/pre-push`, and `scripts/verify_guardrails.sh` enforce locked metadata (`cargo metadata --locked`), `rustfmt --config-path rustfmt.toml --check`, `cargo check --locked --all-targets`, and `cargo clippy --no-deps --locked --all-targets -- -D warnings` on both fuzz crates; `bench/verify/run_security_verify.sh` drives continuous libFuzzer + ASan runs when `cargo-fuzz` + nightly are installed.

---

## Part 1: Structure, Directory Tree & Cross-Crate Communication

### Directory & File Tree (`157` Tracked Files at `HEAD` `4a204342` — `0` Omitted)

```text
fuzz/                                                  # 154 tracked files (11 libFuzzer targets, 3 src mods, 1 smoke test, 5 dicts, 132 seeds)
├── Cargo.toml                             (94 lines)  # fuzz/Cargo.toml:1-94 — 11 [[bin]] targets + lib + corpus_smoke test
├── Cargo.lock                            (459 lines)  # fuzz/Cargo.lock:1-459 — Locked dependency graph
├── src/                                    (3 files)  # Shared custom mutators & raw wire stateful harnesses
│   ├── lib.rs                              (5 lines)  # fuzz/src/lib.rs:1-5 — Re-exports `mutators` and `wire_stateful`
│   ├── mutators.rs                       (678 lines)  # fuzz/src/mutators.rs:1-678 — Structure-aware HTTP/1, Header, Body, H2, H3, QUIC, WT mutators
│   └── wire_stateful.rs                  (343 lines)  # fuzz/src/wire_stateful.rs:1-343 — Raw-wire stateful H2 & WT/H3 connection/QPACK drivers
├── tests/
│   └── corpus_smoke.rs                   (162 lines)  # fuzz/tests/corpus_smoke.rs:1-162 — Replays all 132 corpus seeds & mutators offline
├── fuzz_targets/                          (11 files)  # libfuzzer-sys targets wired to bench::diff_oracle, bench::stateful_fuzz & wire_stateful
│   ├── fuzz_http1.rs                      (23 lines)  # ORACLE_MODES[0..=1] (HTTP/1.x Request & Response differential oracle + mutator)
│   ├── fuzz_headers.rs                    (23 lines)  # ORACLE_MODES[2, 5, 6, 7] (URI, Range, Cond, HeaderMap/SFV/security headers + mutator)
│   ├── fuzz_body.rs                       (23 lines)  # ORACLE_MODES[3, 4] (Chunked, Body, codecs, ws_deflate, multipart, SSE, dcb/dcz + mutator)
│   ├── fuzz_h2_stateless.rs               (19 lines)  # ORACLE_MODES[8] (Stateless HTTP/2 framing & HPACK differential oracle + mutator)
│   ├── fuzz_h3_stateless.rs               (19 lines)  # ORACLE_MODES[9] (Stateless HTTP/3 framing, QPACK & capsule oracle + mutator)
│   ├── fuzz_stateful_h2.rs                (19 lines)  # bench::stateful_fuzz::fuzz_h2_bytes (H2Connection lifecycle + mutator)
│   ├── fuzz_stateful_h3.rs                (19 lines)  # bench::stateful_fuzz::fuzz_h3_bytes (H3Connection + QPACK lifecycle + mutator)
│   ├── fuzz_stateful_quic.rs              (19 lines)  # bench::stateful_fuzz::fuzz_quic_bytes (QUIC header/varint/GSO/GRO/CVN + mutator)
│   ├── fuzz_stateful_wt.rs                (19 lines)  # bench::stateful_fuzz::fuzz_wt_bytes (WebTransport H2/H3 & capsules + mutator)
│   ├── fuzz_h2_wire_stateful.rs           (21 lines)  # wire_stateful::fuzz_h2_wire_stateful (Raw-wire stateful H2Connection + WT/H2)
│   └── fuzz_wt_h3_wire_stateful.rs        (21 lines)  # wire_stateful::fuzz_wt_h3_wire_stateful (Raw-wire stateful H3 + QPACK + WT/H3)
├── dict/                                   (5 files)  # libFuzzer token dictionaries
│   ├── http1.dict                         (42 lines)  # HTTP/1.1 methods, headers, CRLF, smuggling tokens
│   ├── headers.dict                       (87 lines)  # Typed header tokens (RFC 9110/9209/9421/9530/9651/9842, W3C)
│   ├── codecs.dict                        (23 lines)  # Chunked, multipart, SSE, gzip/zlib/zstd/brotli/dcb/dcz/ws_deflate tokens
│   ├── http2.dict                         (19 lines)  # H2 preface, frame flags, pseudo-headers, HPACK tokens
│   └── http3.dict                         (29 lines)  # H3 frame/uni stream types, QPACK, QUIC varint & capsule tokens
└── corpus/                               (132 files)  # Deterministic seed corpora across all 11 targets (complete index below)

marbhttp-header/fuzz/                                  # 3 tracked files (1 unified 10-mode libFuzzer target)
├── Cargo.toml                             (24 lines)  # marbhttp-header/fuzz/Cargo.toml:1-24 — fuzz_all [[bin]] depending on bench
├── Cargo.lock                            (457 lines)  # marbhttp-header/fuzz/Cargo.lock:1-457 — Locked dependency graph
└── fuzz_targets/fuzz_all.rs               (25 lines)  # Dispatches all 10 ORACLE_MODES for len <= 1024; FNV-1a routes larger inputs
```

### Complete Tracked Corpus Seed Index (`fuzz/corpus/`, `132` Files — `0` Omitted)

- **`fuzz/corpus/fuzz_body/` (`25` seeds)**: `fuzz/corpus/fuzz_body/brotli_hello.bin`, `fuzz/corpus/fuzz_body/chunked_bare_lf.bin`, `fuzz/corpus/fuzz_body/chunked_empty.bin`, `fuzz/corpus/fuzz_body/chunked_extensions.bin`, `fuzz/corpus/fuzz_body/chunked_forbidden_trailer_cl.bin`, `fuzz/corpus/fuzz_body/chunked_forbidden_trailer_te.bin`, `fuzz/corpus/fuzz_body/chunked_overflow_17hex.bin`, `fuzz/corpus/fuzz_body/chunked_trailers.bin`, `fuzz/corpus/fuzz_body/chunked_u64_max.bin`, `fuzz/corpus/fuzz_body/dcb_dcz_edge_cases.bin`, `fuzz/corpus/fuzz_body/deflate_raw_hello.bin`, `fuzz/corpus/fuzz_body/form_urlencoded.bin`, `fuzz/corpus/fuzz_body/gzip_hello.bin`, `fuzz/corpus/fuzz_body/multipart_quoted_boundary.bin`, `fuzz/corpus/fuzz_body/multipart_sse.bin`, `fuzz/corpus/fuzz_body/ndjson_lines.bin`, `fuzz/corpus/fuzz_body/sse_event.bin`, `fuzz/corpus/fuzz_body/websocket_close_1000.bin`, `fuzz/corpus/fuzz_body/websocket_masked_text.bin`, `fuzz/corpus/fuzz_body/websocket_permessage_deflate.bin`, `fuzz/corpus/fuzz_body/zlib_hello.bin`, `fuzz/corpus/fuzz_body/zstd_oversized_window.bin`, `fuzz/corpus/fuzz_body/zstd_raw.bin`, `fuzz/corpus/fuzz_body/zstd_rle.bin`, `fuzz/corpus/fuzz_body/zstd_skippable.bin`.
- **`fuzz/corpus/fuzz_h2_stateless/` (`14` seeds)**: `fuzz/corpus/fuzz_h2_stateless/data_padded.bin`, `fuzz/corpus/fuzz_h2_stateless/extended_connect_wt.bin`, `fuzz/corpus/fuzz_h2_stateless/goaway_debug.bin`, `fuzz/corpus/fuzz_h2_stateless/headers_continuation.bin`, `fuzz/corpus/fuzz_h2_stateless/headers_get.bin`, `fuzz/corpus/fuzz_h2_stateless/hpack_dynamic_table.bin`, `fuzz/corpus/fuzz_h2_stateless/ping.bin`, `fuzz/corpus/fuzz_h2_stateless/pre_preface_and_oversized_frame.bin`, `fuzz/corpus/fuzz_h2_stateless/priority_update_rfc9218.bin`, `fuzz/corpus/fuzz_h2_stateless/push_promise.bin`, `fuzz/corpus/fuzz_h2_stateless/rst_stream_cancel.bin`, `fuzz/corpus/fuzz_h2_stateless/settings_empty.bin`, `fuzz/corpus/fuzz_h2_stateless/window_update.bin`, `fuzz/corpus/fuzz_h2_stateless/window_update_zero.bin`.
- **`fuzz/corpus/fuzz_h2_wire_stateful/` (`5` seeds)**: `fuzz/corpus/fuzz_h2_wire_stateful/adversarial_interleave_overflow.bin`, `fuzz/corpus/fuzz_h2_wire_stateful/client_role_push_response.bin`, `fuzz/corpus/fuzz_h2_wire_stateful/preface_get_data_goaway.bin`, `fuzz/corpus/fuzz_h2_wire_stateful/preseeded_continuation_rst.bin`, `fuzz/corpus/fuzz_h2_wire_stateful/preseeded_wt_h2_capsules.bin`.
- **`fuzz/corpus/fuzz_h3_stateless/` (`13` seeds)**: `fuzz/corpus/fuzz_h3_stateless/capsule_dgram.bin`, `fuzz/corpus/fuzz_h3_stateless/data_frame.bin`, `fuzz/corpus/fuzz_h3_stateless/h3_datagram_qsid.bin`, `fuzz/corpus/fuzz_h3_stateless/h3_goaway_cancel_maxpush.bin`, `fuzz/corpus/fuzz_h3_stateless/h3_priority_update.bin`, `fuzz/corpus/fuzz_h3_stateless/headers_qpack_static.bin`, `fuzz/corpus/fuzz_h3_stateless/qpack_blocked_and_capsule.bin`, `fuzz/corpus/fuzz_h3_stateless/qpack_dec_ack_cancel.bin`, `fuzz/corpus/fuzz_h3_stateless/qpack_enc_insert.bin`, `fuzz/corpus/fuzz_h3_stateless/quic_nonminimal_varint.bin`, `fuzz/corpus/fuzz_h3_stateless/settings_h3.bin`, `fuzz/corpus/fuzz_h3_stateless/wt_capsule_close_drain.bin`, `fuzz/corpus/fuzz_h3_stateless/wt_capsule_stream_fc.bin`.
- **`fuzz/corpus/fuzz_headers/` (`30` seeds)**: `fuzz/corpus/fuzz_headers/altsvc_h3.bin`, `fuzz/corpus/fuzz_headers/auth_basic_bearer_digest.bin`, `fuzz/corpus/fuzz_headers/cache_control.bin`, `fuzz/corpus/fuzz_headers/cache_status_rfc9211.bin`, `fuzz/corpus/fuzz_headers/content_disposition_utf8.bin`, `fuzz/corpus/fuzz_headers/cookie_host_partitioned.bin`, `fuzz/corpus/fuzz_headers/cookie_set.bin`, `fuzz/corpus/fuzz_headers/cors_preflight.bin`, `fuzz/corpus/fuzz_headers/etag_leap_date.bin`, `fuzz/corpus/fuzz_headers/etag_weak_list.bin`, `fuzz/corpus/fuzz_headers/forwarded_ipv6.bin`, `fuzz/corpus/fuzz_headers/hsts_preload.bin`, `fuzz/corpus/fuzz_headers/link_rel_next.bin`, `fuzz/corpus/fuzz_headers/long_mixed_case_and_sfv.bin`, `fuzz/corpus/fuzz_headers/permissions_clear_site.bin`, `fuzz/corpus/fuzz_headers/priority_rfc9218.bin`, `fuzz/corpus/fuzz_headers/range_multi.bin`, `fuzz/corpus/fuzz_headers/range_overflow_boundary.bin`, `fuzz/corpus/fuzz_headers/rfc9209_proxy_status.bin`, `fuzz/corpus/fuzz_headers/rfc9421_sig.bin`, `fuzz/corpus/fuzz_headers/rfc9530_digest.bin`, `fuzz/corpus/fuzz_headers/rfc9842_dict.bin`, `fuzz/corpus/fuzz_headers/sfv_dict.bin`, `fuzz/corpus/fuzz_headers/uri_backslash_authority.bin`, `fuzz/corpus/fuzz_headers/uri_dot_traversal.bin`, `fuzz/corpus/fuzz_headers/uri_ipv6.bin`, `fuzz/corpus/fuzz_headers/w3c_csp_browser_sec.bin`, `fuzz/corpus/fuzz_headers/w3c_server_timing.bin`, `fuzz/corpus/fuzz_headers/w3c_trace_context.bin`, `fuzz/corpus/fuzz_headers/websocket_handshake.bin`.
- **`fuzz/corpus/fuzz_http1/` (`23` seeds)**: `fuzz/corpus/fuzz_http1/absolute_form_proxy.bin`, `fuzz/corpus/fuzz_http1/connect_authority.bin`, `fuzz/corpus/fuzz_http1/get_keepalive.bin`, `fuzz/corpus/fuzz_http1/h2c_upgrade.bin`, `fuzz/corpus/fuzz_http1/long_mixed_case_header_65b.bin`, `fuzz/corpus/fuzz_http1/options_star.bin`, `fuzz/corpus/fuzz_http1/pipelined_two_reqs.bin`, `fuzz/corpus/fuzz_http1/post_chunked_te.bin`, `fuzz/corpus/fuzz_http1/resp_100_continue.bin`, `fuzz/corpus/fuzz_http1/resp_101_websocket.bin`, `fuzz/corpus/fuzz_http1/resp_10_404.bin`, `fuzz/corpus/fuzz_http1/resp_200.bin`, `fuzz/corpus/fuzz_http1/resp_204_no_content.bin`, `fuzz/corpus/fuzz_http1/resp_304_not_modified.bin`, `fuzz/corpus/fuzz_http1/smug_bare_lf.bin`, `fuzz/corpus/fuzz_http1/smug_cl_te.bin`, `fuzz/corpus/fuzz_http1/smug_dup_cl_conflict.bin`, `fuzz/corpus/fuzz_http1/smug_dup_host.bin`, `fuzz/corpus/fuzz_http1/smug_nul_header.bin`, `fuzz/corpus/fuzz_http1/smug_obs_fold.bin`, `fuzz/corpus/fuzz_http1/smug_space_before_colon.bin`, `fuzz/corpus/fuzz_http1/smug_te_cl.bin`, `fuzz/corpus/fuzz_http1/ws_upgrade_req.bin`.
- **`fuzz/corpus/fuzz_stateful_h2/` (`5` seeds)**: `fuzz/corpus/fuzz_stateful_h2/seed_deep_cycle.bin`, `fuzz/corpus/fuzz_stateful_h2/seed_error_recovery.bin`, `fuzz/corpus/fuzz_stateful_h2/seed_flow_control.bin`, `fuzz/corpus/fuzz_stateful_h2/seed_lifecycle.bin`, `fuzz/corpus/fuzz_stateful_h2/seed_preface_oversized.bin`.
- **`fuzz/corpus/fuzz_stateful_h3/` (`5` seeds)**: `fuzz/corpus/fuzz_stateful_h3/seed_deep_cycle.bin`, `fuzz/corpus/fuzz_stateful_h3/seed_error_recovery.bin`, `fuzz/corpus/fuzz_stateful_h3/seed_flow_control.bin`, `fuzz/corpus/fuzz_stateful_h3/seed_lifecycle.bin`, `fuzz/corpus/fuzz_stateful_h3/seed_qpack_blocked_capsule.bin`.
- **`fuzz/corpus/fuzz_stateful_quic/` (`4` seeds)**: `fuzz/corpus/fuzz_stateful_quic/seed_deep_cycle.bin`, `fuzz/corpus/fuzz_stateful_quic/seed_error_recovery.bin`, `fuzz/corpus/fuzz_stateful_quic/seed_flow_control.bin`, `fuzz/corpus/fuzz_stateful_quic/seed_lifecycle.bin`.
- **`fuzz/corpus/fuzz_stateful_wt/` (`4` seeds)**: `fuzz/corpus/fuzz_stateful_wt/seed_deep_cycle.bin`, `fuzz/corpus/fuzz_stateful_wt/seed_error_recovery.bin`, `fuzz/corpus/fuzz_stateful_wt/seed_flow_control.bin`, `fuzz/corpus/fuzz_stateful_wt/seed_lifecycle.bin`.
- **`fuzz/corpus/fuzz_wt_h3_wire_stateful/` (`4` seeds)**: `fuzz/corpus/fuzz_wt_h3_wire_stateful/adversarial_qpack_blocked_reset.bin`, `fuzz/corpus/fuzz_wt_h3_wire_stateful/client_role_responses_dgram.bin`, `fuzz/corpus/fuzz_wt_h3_wire_stateful/full_h3_wt_session.bin`, `fuzz/corpus/fuzz_wt_h3_wire_stateful/raw_uni_streams_handshake.bin`.

### Cross-Crate Architecture

```text
fuzz/fuzz_targets/*.rs (11 targets) & marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs (1 target)
        │
        ├──► fuzz/src/mutators.rs (structure-aware libfuzzer_sys::fuzz_mutator! across all 11 targets)
        │
        ├──► bench/src/diff_oracle.rs::ORACLE_MODES (10 stateless differential security oracles)
        │      └──► marbhttp-header, marbhttp-header-secure, marbhttp-body, marbhttp-body-secure, marbhttp-h2, marbhttp-h3
        │
        ├──► bench/src/stateful_fuzz.rs::{fuzz_h2_bytes, fuzz_h3_bytes, fuzz_quic_bytes, fuzz_wt_bytes}
        │      └──► Stateful H2Connection, H3Connection, QpackDecoder/Encoder, QuicLifecycle/GSO/GRO/CVN, WebTransportSession
        │
        └──► fuzz/src/wire_stateful.rs::{fuzz_h2_wire_stateful, fuzz_wt_h3_wire_stateful}
               └──► Raw-wire H2Connection (preface/frames/WT capsules) & H3Connection + QPACK + WT/H3 drivers
```

---

## Part 2: Target-by-Target Line-Level Deep Reference

### 1. Stateless Differential Oracle Targets (`fuzz/fuzz_targets/`, `bench/src/diff_oracle.rs`)
- **`fuzz/fuzz_targets/fuzz_http1.rs:1-23`**: Invokes `ORACLE_MODES[0..=1]` with custom structure-aware HTTP/1.x mutator (`fuzz/src/mutators.rs`), seeded by `23` files in `fuzz/corpus/fuzz_http1/` and `fuzz/dict/http1.dict:1-42`.
- **`fuzz/fuzz_targets/fuzz_headers.rs:1-23`**: Invokes `ORACLE_MODES[2, 5, 6, 7]` with custom header mutator, seeded by `30` files in `fuzz/corpus/fuzz_headers/` and `fuzz/dict/headers.dict:1-87`.
- **`fuzz/fuzz_targets/fuzz_body.rs:1-23`**: Invokes `ORACLE_MODES[3, 4]` covering chunked framing, trailers, decompression guards (`gzip`/`zlib`/`deflate`/`brotli`/`zstd`/`dcb`/`dcz`/`ws_deflate`), multipart, form, NDJSON, WebSocket, and SSE, seeded by `25` files in `fuzz/corpus/fuzz_body/` and `fuzz/dict/codecs.dict:1-23`.
- **`fuzz/fuzz_targets/fuzz_h2_stateless.rs:1-19`**: Invokes `ORACLE_MODES[8]` with custom H2 mutator, seeded by `14` files in `fuzz/corpus/fuzz_h2_stateless/` and `fuzz/dict/http2.dict:1-19`.
- **`fuzz/fuzz_targets/fuzz_h3_stateless.rs:1-19`**: Invokes `ORACLE_MODES[9]` with custom H3 mutator, seeded by `13` files in `fuzz/corpus/fuzz_h3_stateless/` and `fuzz/dict/http3.dict:1-29`.

### 2. Stateful Protocol & Raw-Wire Fuzz Targets (`fuzz/fuzz_targets/`, `bench/src/stateful_fuzz.rs`, `fuzz/src/wire_stateful.rs`)
- **`fuzz/fuzz_targets/fuzz_stateful_h2.rs:1-19`**: Calls `bench::stateful_fuzz::fuzz_h2_bytes(data)` (`5` seeds).
- **`fuzz/fuzz_targets/fuzz_stateful_h3.rs:1-19`**: Calls `bench::stateful_fuzz::fuzz_h3_bytes(data)` (`5` seeds).
- **`fuzz/fuzz_targets/fuzz_stateful_quic.rs:1-19`**: Calls `bench::stateful_fuzz::fuzz_quic_bytes(data)` (`4` seeds).
- **`fuzz/fuzz_targets/fuzz_stateful_wt.rs:1-19`**: Calls `bench::stateful_fuzz::fuzz_wt_bytes(data)` (`4` seeds).
- **`fuzz/fuzz_targets/fuzz_h2_wire_stateful.rs:1-21`**: Calls `wire_stateful::fuzz_h2_wire_stateful(data)` (`5` seeds) driving raw-wire HTTP/2 frames, `CONTINUATION`, flow control, and WebTransport-over-H2 capsules.
- **`fuzz/fuzz_targets/fuzz_wt_h3_wire_stateful.rs:1-21`**: Calls `wire_stateful::fuzz_wt_h3_wire_stateful(data)` (`4` seeds) driving raw-wire HTTP/3 uni/bidi streams, QPACK encoder/decoder streams, datagrams, and WebTransport-over-H3 capsules.

### 3. Unified All-Mode Target (`marbhttp-header/fuzz/fuzz_targets/fuzz_all.rs:1-25`)
- For `data.len() <= 1024` (`L7-12`), runs **all 10** `ORACLE_MODES` exhaustively on every input.
- For `data.len() > 1024` (`L13-23`), hashes the first 64 bytes with FNV-1a (`0x811c_9dc5` / `0x0100_0193`, `L14-18`) to deterministically run HTTP/1.x request/response (`[0, 1]`) plus one selected mode (`L19-23`).

---

## Part 3: Local Verification & Bloat Audit
- **Offline corpus smoke test**: `fuzz/tests/corpus_smoke.rs:1-162` replays all `132` tracked seeds and custom mutators deterministically under standard `cargo test --manifest-path fuzz/Cargo.toml --locked`.
- **Reproducible lockfile & lint gates**:
  ```bash
  cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
  cargo check --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --target-dir target/fuzz --all-targets
  cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
  cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir target/fuzz --all-targets -- -D warnings
  ```
