# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** so engineers can prove protocol invariants immediately via standalone AnTT (Stage 1: `21` `.antt` modules, `5,611` LOC; expanded in PR `#848`) and compile/verify executable `.rt` contract libraries via a cached Rattle Bazel sidecar (Stage 2: `18` contract crates, `7,895` `.rt` LOC, `359` verified `pub fn` kernels; expanded in PRs `#816` & `#848`).

---

## Part 1: Two-Stage Formal Architecture & Verification Gates

```text
verification/
├── antt/                                    # Stage 1: Standalone AnTT formal models (21 .antt files, 5,611 LOC)
│   ├── antt-project.json                    # {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                        # Builds/locates standalone `antt` CLI
│   └── src/                                 # Shared Prelude.antt + 19 domain proof modules + Lib.antt root aggregator
└── rattle/                                  # Stage 2: Cached Rattle Bazel sidecar (18 .rt contract crates, 359 kernels, 7,895 .rt LOC)
    ├── MODULE.bazel / BUILD.bazel           # `//...:all_contracts` filegroup wiring all 18 crates
    ├── README.md / setup_rattle.sh          # Pre-built x86-64 Linux Rattle bootstrap import script
    └── <18 contract subpackages>/
        ├── BUILD.bazel                      # rattle_library(...) target
        ├── src/lib.rt                       # Executable Rattle contracts with requires/ensures
        ├── specs/Lib.antt                   # AnTT specification module
        └── proofs/{Lib.antt,Invariants.antt}# Complete zero-hole AnTT proofs
```

### Direct `.rt` -> Rust Differential Translation (Zero Drift)
`bench/build.rs` directly translates every `verification/rattle/*/src/lib.rt` into callable Rust modules in `$OUT_DIR/rattle_models.rs` (stripping `#![targets(...)]`, `#[total]`, `ghost { ... }`, `requires`, and `ensures` blocks), eliminating hand-copied Rust mirrors. `bench/tests/rattle_differential.rs` runs **13** differential test groups comparing all **18** Rattle crates (`359` kernels) against the live `marbhttp-*` Rust implementations (automatically invoked by `scripts/verify_guardrails.sh`).

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh` (`264` Rust files, `96` library `src/` files, `116` verification files, `18` Rattle crates, `648` verified Rust `::<Symbol>` citations, `74` total Kani harnesses = `65` in `bench` + `9` in `marbhttp-header`, `4` standards docs / `477` path refs / `97` test targets, `STRICT_PROVENANCE=1` default with `11` audited legacy ptr-to-int casts and `0` unapproved; blocking in `.githooks/pre-commit` and `.githooks/pre-push`):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, a `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses.
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs`.

---

## Part 2: Stage 1 — Standalone AnTT Proof Modules (`verification/antt/src/`)

Run via: `antt check --no-cache verification/antt/src` (project `mh_verify` in `verification/antt/antt-project.json`).

| # | AnTT Module (`verification/antt/src/`) | Lines | Cited Rust Source Modules |
|---|---|---|---|
| 1 | `Lib.antt` | 24 | Root aggregator importing `Prelude` and all 19 domain proof modules |
| 2 | `Prelude.antt` | 83 | Shared deduplicated AnTT arithmetic, ordering, and boolean lemmas |
| 3 | `AntiSmuggling.antt` | 571 | `marbhttp-header-secure/src/{lib.rs, types.rs, validate.rs}` |
| 4 | `Http1Framing.antt` | 157 | `marbhttp-header-secure/src/{types.rs, validate.rs}` |
| 5 | `HeaderScalar.antt` | 179 | `marbhttp-header/src/{lib.rs, scalar.rs, span.rs, simd.rs}`, `marbhttp-header-secure/src/types.rs` |
| 6 | `HeaderSimd.antt` | 249 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 7 | `SimdHeaderBounds.antt` | 755 | `marbhttp-header/src/{simd.rs, span.rs}` (expanded in PR `#848` with AVX2/SSE2/range SIMD bounds proofs) |
| 8 | `UriRangeParsers.antt` | 273 | `marbhttp-header-secure/src/{uri.rs, range.rs}`, `marbhttp-header/src/lib.rs` |
| 9 | `HeaderSecureAuthSig.antt` | 185 | `marbhttp-header-secure/src/{auth.rs, cookie.rs, forwarded.rs, http_sig.rs, sig_crypto.rs}` |
| 10 | `CookieBinaryHttpArena.antt` | 180 | `marbhttp-header-secure/src/{cookie.rs, binary_http.rs, arena.rs}` |
| 11 | `WebSecurityCache.antt` | 180 | `marbhttp-header-secure/src/{cors.rs, csp.rs, redirect.rs}`, `marbhttp-header/src/cache.rs` |
| 12 | `ChunkedBody.antt` | 505 | `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-header-secure/src/lib.rs` |
| 13 | `MultipartFraming.antt` | 277 | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| 14 | `BodyDecompression.antt` | 248 | `marbhttp-body/src/{codec.rs, io.rs, zstd.rs}`, `marbhttp-body-secure/src/lib.rs` |
| 15 | `BodyCodecsLz77.antt` | 179 | `marbhttp-body/src/{brotli.rs, codec.rs, multipart.rs, zstd.rs}` |
| 16 | `DigestTimeoutStreaming.antt` | 174 | `marbhttp-body-secure/src/{digest.rs, form.rs, sse.rs, timeout.rs}` |
| 17 | `HeaderCompression.antt` | 376 | `marbhttp-h2/src/hpack/table.rs`, `marbhttp-h3/src/qpack.rs`, `marbhttp-header-secure/src/{arena.rs, codec.rs}` |
| 18 | `Http2StateMachine.antt` | 344 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, h2c.rs, hpack/decode.rs}` |
| 19 | `Http3Quic.antt` | 264 | `marbhttp-h3/src/{conn.rs, conn_state.rs, masque.rs, quic.rs}` |
| 20 | `H3TransportQuic.antt` | 171 | `marbhttp-h3/src/{transport.rs, quic.rs, qpack.rs}`, `marbhttp-h2/src/hpack/table.rs` |
| 21 | `Http2H3Wave92StateMachines.antt` | 237 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, hpack/decode.rs}` + H3 state machines |

---

## Part 3: Stage 2 — Rattle Contract Crates (`verification/rattle/`)

All **18** crates (**359** verified `pub fn` kernels, `7,895` `.rt` LOC, expanded in PRs `#816` & `#848`) are wired in `verification/rattle/BUILD.bazel` (`:all_contracts`) and cross-checked against live Rust implementations by `bench/tests/rattle_differential.rs`:

| # | Rattle Crate (`verification/rattle/<crate>/`) | `.rt` Lines / Kernels | Representative Verified Contract Kernels (`src/lib.rt`) |
|---|---|---|---|
| 1 | `anti_smuggling_contracts` | 147 / 7 | `validate_cl_te_exclusive`, `validate_te_final_chunked`, `validate_response_status_body`, `validate_request_host_count`, `validate_te_list_summary`, `should_keep_alive`, `scan_header_value_no_crlf_nul` |
| 2 | `body_codecs_lz77_contracts` | 748 / 34 | `zstd_block_size_valid`, `brotli_backref_valid`, `oneshot_lz77_len_guard`, `oneshot_lz77_slot_offset`, `multipart_safe_emit_len`, `find_multipart_dash_dash`, `zstd_fse_log_valid`, `zstd_huff_bits_valid`, `brotli_window_bits_valid`, `lz77_chunked_window_end`, `lz77_match_len_bound` |
| 3 | `body_decompression_contracts` | 171 / 11 | `check_decompression_abs_limit`, `decompression_ratio_within_limit`, `ring_history_src_index`, `is_valid_backref_distance`, `push_encoding_layer`, `validate_decompressed_chunk_stream`, `zstd_window_within_default`, `brotli_window_within_default`, `gzip_header_within_default`, `encoding_depth_within_default`, `drain_vec_out_step` |
| 4 | `chunked_body_contracts` | 381 / 16 | `hex_nibble`, `accumulate_chunk_hex`, `is_valid_chunk_ext_qchar`, `overhead_exceeded`, `check_budget_addition`, `parse_chunk_size_slice`, `chunk_data_slice_in_bounds`, `trailer_count_admit`, `trailer_bytes_admit`, `chunked_body_total_admit`, `is_forbidden_trailer_flag` |
| 5 | `cookie_binary_http_arena_contracts` | 205 / 11 | `cookie_may_send`, `bhttp_framing_indicator_valid`, `bhttp_is_valid_informational_status`, `dynamic_arena_admit`, `bhttp_validate_zero_padding`, `is_valid_cookie_av_byte`, `parse_http_date_dec2`, `parse_http_date_dec4`, `is_valid_http_date_hms`, `cookie_quoted_inner_bounds`, `validate_cookie_av_slice` |
| 6 | `digest_timeout_streaming_contracts` | 193 / 10 | `digest_alg_output_len`, `verify_digest_step`, `timeout_within_deadlines`, `streaming_budget_consume`, `find_line_feed_slice`, `sub_timestamp_elapsed`, `exceeds_duration_limit`, `min_throughput_rate_ok`, `timeout_guard_latch_error`, `constant_time_eq_slice` |
| 7 | `h3_transport_quic_contracts` | 747 / 32 | `reset_stream_ownership_allowed`, `split_header_consume`, `hpack_dynamic_offset`, `qpack_admit_blocked_stream`, `decode_quic_varint_slice`, `encode_quic_varint_len`, `quic_stream_is_bidi`, `quic_stream_is_client_initiated`, `quic_short_header_len`, `quic_stop_sending_bidi_allowed` |
| 8 | `header_compression_contracts` | 1,156 / 49 | `prefix_bit_mask`, `prefixed_int_continuation_safe`, `verify_huffman_padding_contract`, `dynamic_entry_size`, `qpack_abs_to_rel`, `qpack_entry_evictable`, `decode_prefixed_int_slice`, `encode_required_insert_count_kernel`, `decode_required_insert_count_kernel`, `hpack_table_post_insert_size`, `qpack_static_index_valid`, `qpack_max_entries_from_capacity`, `qpack_post_base_to_abs`, `hpack_table_resize_valid` |
| 9 | `header_contracts` | 96 / 6 | `shift_span_offset`, `clamped_tail_offset`, `is_reason_stop_scalar`, `is_path_stop_scalar`, `fold_ascii_byte`, `scan_path_end_scalar` |
| 10 | `header_secure_auth_sig_contracts` | 1,488 / 57 | `validate_ipv4_octet`, `validate_ipv6_group_count`, `validate_content_range_bounds`, `validate_cookie_chips_and_prefixes`, `validate_percent_encoding_slice`, `validate_http_sig_covered_ids`, `is_valid_token68_slice`, `base64_decoded_len`, `basic_encode_stack_zeroize_bound`, `http_sig_created_expires_valid`, `http_sig_canonical_line_fits`, `validate_basic_no_ctl_slice` |
| 11 | `http1_framing_contracts` | 188 / 10 | `is_no_body_status`, `is_connect_2xx_response`, `select_response_framing`, `keep_alive_from_framing`, `all_content_lengths_equal`, `is_valid_http_status_code`, `is_informational_status`, `is_http11_keep_alive_default`, `decide_request_framing`, `content_length_within_limit` |
| 12 | `http2_contracts` | 248 / 14 | `apply_window_update`, `consume_window`, `record_peer_reset_count`, `intrusive_queue_push_len`, `validate_h2c_settings_len`, `apply_window_updates_batch`, `is_valid_h2_stream_id`, `is_valid_h2_max_frame_size`, `is_valid_h2_initial_window_size`, `update_h2_connect_protocol`, `h2_stream_cap_admit` |
| 13 | `http2_h3_wave92_contracts` | 185 / 10 | `hpack_stream_finish_ok`, `hpack_stream_account_entry`, `qpack_dyn_index_next_sets`, `stalled_swap_remove_len`, `h3_data_chunk_size`, `effective_goaway_min_id`, `h2_track_min_table_size`, `h2_immutable_bool_setting`, `h3_clamp_varint_u64`, `h3_goaway_stream_disposition` |
| 14 | `http3_quic_contracts` | 503 / 22 | `accept_critical_uni_stream`, `validate_goaway_monotonic`, `wt_consume_credit`, `prefix_reassembly_append`, `masque_quarter_stream_id`, `is_valid_masque_prefix_len`, `validate_goaway_sequence`, `h3_max_concurrent_streams_admit`, `wt_session_cap_admit`, `h3_datagram_payload_fits`, `h3_field_section_size_admit` |
| 15 | `multipart_contracts` | 608 / 23 | `is_valid_boundary_meta`, `effective_field_body_limit`, `check_multipart_body_chunk`, `check_secure_part_header_policy`, `is_bchar`, `multipart_needle_len`, `multipart_transport_pad_valid`, `validate_boundary_slice` |
| 16 | `simd_header_contracts` | 377 / 21 | `simd_window_in_bounds`, `avx2_short_tail_shift`, `avx2_med_tail_rem`, `avx2_long_loop_step`, `bitmask_next_pos`, `validate_header_line_bounds`, `avx2_short_header_mask_shift_safe`, `avx2_med_header_loads_in_bounds`, `avx2_range_pair_shift_safe`, `consume_eol_advance`, `trim_ows_bounds`, `host_dot_label_len_ok`, `swar_chunk8_in_bounds`, `parse_resume_cursor_valid` |
| 17 | `uri_range_contracts` | 245 / 14 | `validate_uri_port`, `validate_ipv6_authority_bounds`, `validate_authority_no_userinfo`, `dot_segment_pop_depth`, `dot_segment_output_bound`, `resolve_from_to_end`, `resolve_suffix_range_start`, `check_range_coalesce_overlap`, `parse_port_slice`, `resolve_open_ended_range`, `resolved_range_len`, `ranges_should_coalesce`, `format_content_range_fits` |
| 18 | `web_security_cache_contracts` | 209 / 12 | `cors_origin_allowed_with_creds`, `classify_redirect_relation`, `redirect_should_keep_header`, `rfc9111_corrected_age`, `is_csp_wire_byte_allowed`, `validate_csp_wire_slice`, `evaluate_fetch_metadata_policy`, `is_csp_ws_byte`, `is_csp_directive_name_byte`, `cors_origin_tab_slot_ok`, `hsts_max_age_accumulate`, `validate_csp_directive_name_slice` |

---

## Part 4: Complementary Dynamic & Static Verification Gates

| Gate | Script / Command | Coverage |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--no-strict-provenance] [--feature-matrix] [--require-formal]` | Scans `264` Rust files (`96` library `src/`), `116` verification files (`18` Rattle crates, `648` Rust symbol citations), `74` total Kani harnesses (`65` bench + `9` header), `4` standards docs (`477` path refs, `97` test targets); enforces `STRICT_PROVENANCE=1` default (`11` audited legacy ptr-to-int casts, `0` unapproved), 0 forbidden attributes, 0 inline `#[cfg(test)]` in `src/`, panic-freedom, 0 proof shortcuts/holes, Rattle Bazel wiring, and runs `rattle_differential` |
| **Miri Strict-Provenance UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR `unsafe` soundness in `marbhttp-header` with `-Zmiri-strict-provenance` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs`, `65` harnesses, PR `#846`) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs`, `9` harnesses) | `74` total audited bounded proofs over SIMD/SWAR header bounds, untrusted-input parsers, anti-smuggling, H2/H3, MASQUE/WT, and codec invariants (`bench` harnesses also replayed via `bench --bin fuzz_all`) |
| **Unified Stateful Fuzzers** | `cargo run --release -p bench --bin fuzz_all -- --iters 500` & `fuzz/` / `marbhttp-header/fuzz/` (`5` libFuzzer targets) | Unified `bench/src/stateful_fuzz.rs` (`1,189` lines, PRs `#833`, `#842`) driving `fuzz_all`, `fuzz_stateful_h2`, `fuzz_stateful_h3`, `fuzz_stateful_quic`, and `fuzz_stateful_wt` across both standalone fuzz crates |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` `.rt` crates (`359` kernels) directly via `bench/build.rs` and verifies parity against live `marbhttp-*` Rust crates across `13` test groups |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check) | Guarantees identical parse results across all SIMD/SWAR code paths |
