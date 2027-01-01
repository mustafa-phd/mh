# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** so engineers can prove protocol invariants immediately via standalone AnTT (Stage 1: `21` `.antt` modules, `5,723` LOC, `416` `pub` theorems/declarations; plus `54` Stage 2 `.antt` spec/proof files with `177` `pub` declarations -> `593` total `pub` AnTT declarations across `75` `.antt` files) and compile/verify executable `.rt` contract libraries via a cached Rattle Bazel sidecar (Stage 2: `18` contract crates, `13,566` `.rt` LOC, `711` verified `#[total]` kernels — expanded by `+126` kernels in PR `#899` and `+123` kernels in PR `#908`, with `711/711 = 100%` live Rust differential coverage across `31` tests in `bench/tests/rattle_differential.rs` wired in PR `#912`).

---

## Part 1: Two-Stage Formal Architecture & Verification Gates

```text
verification/
├── antt/                                    # Stage 1: Standalone AnTT formal models (21 .antt files, 5,723 LOC, 416 pub decls)
│   ├── antt-project.json                    # {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                        # Builds/locates standalone `antt` CLI
│   └── src/                                 # Shared Prelude.antt + 19 domain proof modules + Lib.antt root aggregator
└── rattle/                                  # Stage 2: Cached Rattle Bazel sidecar (18 .rt crates, 711 #[total] kernels, 13,566 .rt LOC)
    ├── MODULE.bazel / BUILD.bazel           # `//...:all_contracts` filegroup wiring all 18 crates
    ├── README.md / setup_rattle.sh          # Pre-built x86-64 Linux Rattle bootstrap import script
    └── <18 contract subpackages>/           # 54 .antt files (18x specs/Lib.antt + proofs/Invariants.antt + proofs/Lib.antt)
        ├── BUILD.bazel                      # rattle_library(...) target
        ├── src/lib.rt                       # Executable Rattle #[total] contracts with requires/ensures
        ├── specs/Lib.antt                   # AnTT specification module
        └── proofs/{Invariants.antt,Lib.antt}# Complete zero-hole AnTT invariant & contract proofs
```

### Direct `.rt` -> Rust Differential Translation (100% Live Coverage, Zero Drift)
`bench/build.rs` (`609` lines) directly translates every `verification/rattle/*/src/lib.rt` into callable Rust modules in `$OUT_DIR/rattle_models.rs` (stripping `#![targets(...)]`, `#[total]`, `ghost { ... }`, `requires`, and `ensures` blocks), eliminating hand-copied Rust mirrors. `bench/tests/rattle_differential.rs` (`3,728` lines) executes **31** `#[test]` differential suites verifying **711/711 (100%)** `#[total]` Rattle kernels across all **18** crates against the live `marbhttp-*` Rust implementations (invoked automatically by `scripts/verify_guardrails.sh`).

### Wave 107-2 / 114-G Cross-Crate Deduplication Impact on Formal Citations
- **Unified `SlabPriorityScheduler<K>` (PR `#911`, Wave 114-G)**: HTTP/2 (`marbhttp-h2/src/sched.rs::PriorityScheduler`) and HTTP/3 (`marbhttp-h3/src/conn_state.rs::H3PriorityScheduler`) now both delegate O(1) slab scheduling to `marbhttp-header-secure/src/arena.rs::SlabPriorityScheduler` (`SchedState::{Free, Active, Blocked, PendingRecheck}`), eliminating duplicated slab schedulers; `verification/rattle/http2_contracts/src/lib.rt:323` cites `marbhttp-header-secure/src/arena.rs::SchedState` and `marbhttp-h2/src/sched.rs::PriorityScheduler`.
- **Shared `webtransport` module (PR `#902`, Wave 107-2)**: Shared WebTransport Extended `CONNECT` constants, SFV subprotocol codecs, and RFC 6454 `Origin` validation moved to `marbhttp-header-secure/src/webtransport.rs` (`306` LOC), reused by both `marbhttp-h2/src/webtransport.rs` and `marbhttp-h3/src/webtransport.rs` (`112` LOC).
- **Shared SHA-256 / SHA-512 primitives (PR `#902`, Wave 107-2)**: `marbhttp-body/src/digest.rs` (`680` LOC) delegates core FIPS 180-4 SHA-256/512 compression to `marbhttp-header-secure/src/sig_crypto.rs` (`961` LOC), keeping a single constant-time pure-safe implementation across RFC 9421, RFC 9530, and RFC 9842.

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh --strict-provenance-zero` (`273` Rust files, `97` library `src/` files, `116` verification files, `18` Rattle crates, `1,016` verified Rust `::<Symbol>` citations, `88` audited Kani harnesses = `69` `kani_harness!` in `bench/src/kani_proofs.rs` + `19` `#[kani::proof]` in `marbhttp-header/src/kani_proofs.rs`, `4` standards docs / `492` path refs / `98` test targets, `82` aarch64 `cfg` blocks & `23` NEON fns, `0` raw ptr-to-int casts):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax & live Rust symbol citations**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses, and every `marbhttp-*/src/*.rs::Symbol` citation across `verification/` is verified against the live Rust source (`1,016/1,016` passing, `0` stale).
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs`.

---

## Part 2: Stage 1 — Standalone AnTT Proof Modules (`verification/antt/src/`)

Run via: `antt check --no-cache verification/antt/src` (project `mh_verify` in `verification/antt/antt-project.json`; `21` modules, `5,723` LOC, `416` `pub` theorems/declarations):

| # | AnTT Module (`verification/antt/src/`) | Lines | `pub` Decls | Cited Rust Source Modules |
|---|---|---|---|---|
| 1 | `Lib.antt` | 24 | 20 | Root aggregator importing `Prelude` and all 19 domain proof modules |
| 2 | `Prelude.antt` | 83 | 8 | Shared deduplicated AnTT arithmetic, ordering, and boolean lemmas |
| 3 | `AntiSmuggling.antt` | 571 | 37 | `marbhttp-header-secure/src/{lib.rs, types.rs, validate.rs}` |
| 4 | `Http1Framing.antt` | 157 | 13 | `marbhttp-header-secure/src/{types.rs, validate.rs}` |
| 5 | `HeaderScalar.antt` | 179 | 17 | `marbhttp-header/src/{lib.rs, scalar.rs, span.rs, simd.rs}`, `marbhttp-header-secure/src/types.rs` |
| 6 | `HeaderSimd.antt` | 249 | 16 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 7 | `SimdHeaderBounds.antt` | 860 | 46 | `marbhttp-header/src/{simd.rs, span.rs}` (AVX-512, AVX2, SSE2, NEON, range & `InitBuf` SIMD bounds proofs) |
| 8 | `UriRangeParsers.antt` | 273 | 19 | `marbhttp-header-secure/src/{uri.rs, range.rs}`, `marbhttp-header/src/lib.rs` |
| 9 | `HeaderSecureAuthSig.antt` | 180 | 13 | `marbhttp-header-secure/src/{auth.rs, cookie.rs, forwarded.rs, http_sig.rs, sig_crypto.rs}` |
| 10 | `CookieBinaryHttpArena.antt` | 180 | 13 | `marbhttp-header-secure/src/{cookie.rs, binary_http.rs, arena.rs}` |
| 11 | `WebSecurityCache.antt` | 180 | 12 | `marbhttp-header-secure/src/{cors.rs, csp.rs, redirect.rs}`, `marbhttp-header/src/cache.rs` |
| 12 | `ChunkedBody.antt` | 505 | 27 | `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-header-secure/src/lib.rs` |
| 13 | `MultipartFraming.antt` | 277 | 17 | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| 14 | `BodyDecompression.antt` | 248 | 21 | `marbhttp-body/src/{codec.rs, io.rs, zstd.rs}`, `marbhttp-body-secure/src/lib.rs` |
| 15 | `BodyCodecsLz77.antt` | 179 | 13 | `marbhttp-body/src/{brotli.rs, codec.rs, multipart.rs, zstd.rs}` |
| 16 | `DigestTimeoutStreaming.antt` | 174 | 15 | `marbhttp-body-secure/src/{digest.rs, form.rs, sse.rs, timeout.rs}` |
| 17 | `HeaderCompression.antt` | 376 | 31 | `marbhttp-h2/src/hpack/table.rs`, `marbhttp-h3/src/qpack.rs`, `marbhttp-header-secure/src/{arena.rs, codec.rs}` |
| 18 | `Http2StateMachine.antt` | 344 | 29 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, h2c.rs, hpack/decode.rs}` |
| 19 | `Http3Quic.antt` | 264 | 20 | `marbhttp-h3/src/{conn.rs, conn_state.rs, masque.rs, quic.rs}` |
| 20 | `H3TransportQuic.antt` | 183 | 11 | `marbhttp-h3/src/{transport.rs, quic.rs, qpack.rs}`, `marbhttp-h2/src/hpack/table.rs` |
| 21 | `Http2H3Wave92StateMachines.antt` | 237 | 18 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, hpack/decode.rs}` + H3 state machines |

---

## Part 3: Stage 2 — Rattle Contract Crates (`verification/rattle/`)

All **18** crates (**711** verified `#[total]` kernels, `13,566` `.rt` LOC, each accompanied by `BUILD.bazel`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt` — `54` Stage 2 `.antt` files with `177` `pub` declarations) are wired in `verification/rattle/BUILD.bazel` (`:all_contracts`) and verified `711/711 (100%)` against live Rust implementations by `bench/tests/rattle_differential.rs` (`31` tests):

| # | Rattle Crate (`verification/rattle/<crate>/`) | `.rt` Lines / `#[total]` Kernels | Spec & Proof Files (`<crate>/...`) | Representative Verified Contract Kernels (`src/lib.rt`) |
|---|---|---|---|---|
| 1 | `anti_smuggling_contracts` | 228 / 13 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `validate_cl_te_exclusive`, `validate_te_final_chunked`, `validate_response_status_body`, `validate_request_host_count`, `validate_te_list_summary`, `should_keep_alive`, `scan_header_value_no_crlf_nul` |
| 2 | `body_codecs_lz77_contracts` | 1,147 / 62 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `zstd_block_size_valid`, `brotli_backref_valid`, `oneshot_lz77_len_guard`, `oneshot_lz77_slot_offset`, `multipart_safe_emit_len`, `zstd_fse_log_valid`, `zstd_huff_bits_valid`, `brotli_window_bits_valid`, `lz77_match_len_bound` |
| 3 | `body_decompression_contracts` | 272 / 17 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `check_decompression_abs_limit`, `decompression_ratio_within_limit`, `ring_history_src_index`, `is_valid_backref_distance`, `push_encoding_layer`, `zstd_window_within_default`, `brotli_window_within_default`, `drain_vec_out_step` |
| 4 | `chunked_body_contracts` | 652 / 34 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `hex_nibble`, `accumulate_chunk_hex`, `is_valid_chunk_ext_qchar`, `overhead_exceeded`, `check_budget_addition`, `parse_chunk_size_slice`, `trailer_count_admit`, `trailer_bytes_admit`, `is_forbidden_trailer_flag` |
| 5 | `cookie_binary_http_arena_contracts` | 418 / 25 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `cookie_may_send`, `bhttp_framing_indicator_valid`, `bhttp_is_valid_informational_status`, `dynamic_arena_admit`, `bhttp_validate_zero_padding`, `parse_http_date_dec2`, `parse_http_date_dec4`, `validate_cookie_av_slice` |
| 6 | `digest_timeout_streaming_contracts` | 417 / 25 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `digest_alg_output_len`, `verify_digest_step`, `timeout_within_deadlines`, `streaming_budget_consume`, `find_line_feed_slice`, `min_throughput_rate_ok`, `timeout_guard_latch_error`, `constant_time_eq_slice` |
| 7 | `h3_transport_quic_contracts` | 1,300 / 66 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `reset_stream_ownership_allowed`, `split_header_consume`, `hpack_dynamic_offset`, `qpack_admit_blocked_stream`, `decode_quic_varint_slice`, `encode_quic_varint_len`, `quic_stream_is_bidi`, `quic_short_header_len` |
| 8 | `header_compression_contracts` | 1,686 / 85 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `prefix_bit_mask`, `prefixed_int_continuation_safe`, `verify_huffman_padding_contract`, `dynamic_entry_size`, `qpack_abs_to_rel`, `qpack_entry_evictable`, `encode_required_insert_count_kernel`, `decode_required_insert_count_kernel` |
| 9 | `header_contracts` | 359 / 25 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `shift_span_offset`, `clamped_tail_offset`, `is_reason_stop_scalar`, `is_path_stop_scalar`, `fold_ascii_byte`, `scan_path_end_scalar` |
| 10 | `header_secure_auth_sig_contracts` | 2,355 / 96 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `validate_ipv4_octet`, `validate_ipv6_group_count`, `validate_content_range_bounds`, `validate_cookie_chips_and_prefixes`, `validate_percent_encoding_slice`, `validate_http_sig_covered_ids`, `base64_decoded_len`, `http_sig_created_expires_valid` |
| 11 | `http1_framing_contracts` | 425 / 26 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `is_no_body_status`, `is_connect_2xx_response`, `select_response_framing`, `keep_alive_from_framing`, `all_content_lengths_equal`, `is_valid_http_status_code`, `decide_request_framing`, `content_length_within_limit` |
| 12 | `http2_contracts` | 474 / 31 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `apply_window_update`, `consume_window`, `record_peer_reset_count`, `intrusive_queue_push_len`, `h2_sched_uses_inline_slots`, `h2_sched_on_window_update_state` (cites `arena.rs::SchedState` & `sched.rs::PriorityScheduler`), `h2_sched_pack_priority_bits`, `h2_stream_cap_admit` |
| 13 | `http2_h3_wave92_contracts` | 489 / 30 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `hpack_stream_finish_ok`, `hpack_stream_account_entry`, `qpack_dyn_index_next_sets`, `stalled_swap_remove_len`, `h3_data_chunk_size`, `effective_goaway_min_id`, `h2_track_min_table_size`, `h3_goaway_stream_disposition` |
| 14 | `http3_quic_contracts` | 830 / 44 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `accept_critical_uni_stream`, `validate_goaway_monotonic`, `wt_consume_credit`, `prefix_reassembly_append`, `masque_quarter_stream_id`, `is_valid_masque_prefix_len`, `h3_max_concurrent_streams_admit`, `wt_session_cap_admit` |
| 15 | `multipart_contracts` | 1,138 / 50 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `is_valid_boundary_meta`, `effective_field_body_limit`, `check_multipart_body_chunk`, `check_secure_part_header_policy`, `is_bchar`, `multipart_needle_len`, `multipart_transport_pad_valid`, `validate_boundary_slice` |
| 16 | `simd_header_contracts` | 710 / 41 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `simd_window_in_bounds`, `avx2_short_tail_shift`, `avx2_med_tail_rem`, `avx2_long_loop_step`, `bitmask_next_pos`, `validate_header_line_bounds`, `avx2_range_pair_shift_safe`, `swar_chunk8_in_bounds`, `parse_resume_cursor_valid` |
| 17 | `uri_range_contracts` | 306 / 18 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `validate_uri_port`, `validate_ipv6_authority_bounds`, `validate_authority_no_userinfo`, `dot_segment_pop_depth`, `dot_segment_output_bound`, `resolve_from_to_end`, `resolve_suffix_range_start`, `ranges_should_coalesce` |
| 18 | `web_security_cache_contracts` | 360 / 23 | `specs/Lib.antt`, `proofs/{Invariants,Lib}.antt` | `cors_origin_allowed_with_creds`, `classify_redirect_relation`, `redirect_should_keep_header`, `rfc9111_corrected_age`, `is_csp_wire_byte_allowed`, `validate_csp_wire_slice`, `evaluate_fetch_metadata_policy`, `hsts_max_age_accumulate` |

---

## Part 4: Complementary Dynamic & Static Verification Gates

| Gate | Script / Command | Coverage |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--feature-matrix] [--require-formal] [--json \| --report-json <path>]` | Scans `273` Rust files (`97` library `src/`), `116` verification files (`18` Rattle crates, `711` `#[total]` kernels, `1,016` verified Rust symbol citations), `88` audited Kani harnesses (`69` `kani_harness!` in `bench` + `19` `#[kani::proof]` in `marbhttp-header`), `4` standards docs (`492` path refs, `98` test targets), `82` aarch64 `cfg` blocks & `23` NEON fns; enforces `0` raw ptr-to-int casts (`--strict-provenance-zero`), `0` forbidden attributes, `0` inline `#[cfg(test)]` in `src/`, panic-freedom, `0` proof shortcuts/holes, Rattle Bazel wiring, and runs `rattle_differential` |
| **Miri Strict-Provenance UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR + AVX2 `unsafe` soundness in `marbhttp-header` with `-Zmiri-strict-provenance` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs`, `69` `kani_harness!` + macro-expanded checks) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs`, `19` `#[kani::proof]` harnesses incl. NEON & AVX-512) | `88` audited Kani harnesses over SIMD/SWAR/NEON/AVX-512 header bounds, untrusted-input parsers, anti-smuggling, H2/H3, MASQUE/WT, and codec invariants (`bench` harnesses also replayed via `bench --bin fuzz_all`) |
| **Unified Stateful Fuzzers** | `cargo run --release -p bench --bin fuzz_all -- --iters 500` & `fuzz/` + `marbhttp-header/fuzz/` (`10` libFuzzer targets total) | Unified `bench/src/stateful_fuzz.rs` (`1,320` lines) driving `fuzz_all`, `fuzz_stateful_h2`, `fuzz_stateful_h3`, `fuzz_stateful_quic`, and `fuzz_stateful_wt` across both standalone fuzz crates |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` `.rt` crates (`711` `#[total]` kernels) directly via `bench/build.rs` and verifies `711/711 (100%)` parity against live `marbhttp-*` Rust crates across `31` tests |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check) | Guarantees identical parse results across all SIMD/SWAR code paths |
