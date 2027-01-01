# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` at `origin/main` (`72b1327a`) is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** across **117** tracked files in `verification/` (`116` scanned by `scripts/verify_guardrails.sh`, excluding `verification/rattle/README.md`):

- **Stage 1 — Standalone AnTT (`verification/antt/`)**: `21` `.antt` modules (`5,723` LOC, `416` `pub` theorems/declarations) + `antt-project.json` (`4` L) + `setup_antt.sh` (`104` L).
- **Stage 2 — Cached Rattle Bazel Sidecar (`verification/rattle/`)**: `18` executable `.rt` contract crates (`20,731` `.rt` LOC, `847` `#[total]` kernels / `246` slice+loop kernels / `16,567` fn LOC across `7` domains = `23.87%` live domain coverage `16,567/69,404`, `1,153` live Rust `::<Symbol>` citations verified), `54` Stage 2 `.antt` spec/proof files (`5,047` LOC, `177` `pub` declarations -> **`593`** combined `pub` AnTT declarations across **`75`** `.antt` files / `10,770` LOC), `18` per-crate `BUILD.bazel` files (`6` L each), plus root `BUILD.bazel` (`40` L), `MODULE.bazel` (`15` L), `README.md` (`44` L), and `setup_rattle.sh` (`131` L).
- **Coupled Rust Differential & Kani Harnesses**: `bench/build.rs` (`707` L), `bench/tests/rattle_differential.rs` (`5,155` L, `48` `#[test]` suites covering `847/847 = 100%` live kernels), `bench/src/kani_proofs.rs` (`2,252` L, `70` `kani_harness!` harnesses), and `marbhttp-header/src/kani_proofs.rs` (`946` L, `34` `#[kani::proof]` harnesses -> **`104`** total audited Kani harnesses).

---

## Part 1: Two-Stage Formal Architecture, Manifests & Tooling (24 Non-Source Files)

```text
verification/                                          # 117 tracked files total
├── antt/                                              # Stage 1: Standalone AnTT (23 files)
│   ├── antt-project.json                  (4 lines)   # verification/antt/antt-project.json:1-4 — {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                    (104 lines)   # verification/antt/setup_antt.sh:1-104 — Locates/builds standalone `antt` CLI
│   └── src/                                           # 21 .antt modules (5,723 LOC, 416 pub decls)
└── rattle/                                            # Stage 2: Rattle Bazel sidecar (94 files)
    ├── MODULE.bazel                      (15 lines)   # verification/rattle/MODULE.bazel:1-15 — Bazel module manifest & local Rattle override
    ├── BUILD.bazel                       (40 lines)   # verification/rattle/BUILD.bazel:1-40 — `:all_contracts` wiring all 18 crates
    ├── README.md                         (44 lines)   # verification/rattle/README.md:1-44 — Bootstrap & Bazel usage guide
    ├── setup_rattle.sh                  (131 lines)   # verification/rattle/setup_rattle.sh:1-131 — Imports pre-built x86-64 Rattle archive/checkout
    └── <18 contract subpackages>/                     # 18 x 5 = 90 files (BUILD.bazel, src/lib.rt, specs/Lib.antt, proofs/{Invariants,Lib}.antt)
        ├── BUILD.bazel                    (6 lines)   # rattle_library(...) target per crate
        ├── src/lib.rt                (20,731 LOC tot) # 847 #[total] kernels (246 slice+loop, 16,567 fn LOC)
        ├── specs/Lib.antt                             # Stage 2 AnTT specification module
        └── proofs/{Invariants.antt, Lib.antt}         # Complete zero-hole Stage 2 AnTT invariant & contract proofs
```

### Direct `.rt` -> Rust Differential Translation (100% Live Kernel Coverage, Zero Drift)
- **`bench/build.rs` (`bench/build.rs:1-707`)**: Directly translates every `verification/rattle/*/src/lib.rt` into callable Rust modules in `$OUT_DIR/rattle_models.rs` (stripping `#![targets(...)]`, `#[total]`, `ghost { ... }`, `requires`, and `ensures` blocks), eliminating hand-copied Rust mirrors.
- **`bench/tests/rattle_differential.rs` (`bench/tests/rattle_differential.rs:1-5155`)**: Executes **48** `#[test]` differential suites verifying **847/847 (100%)** `#[total]` Rattle kernels across all **18** crates against live `marbhttp-*` Rust crates (invoked automatically by `scripts/verify_guardrails.sh`).
- **`bench/src/kani_proofs.rs` (`bench/src/kani_proofs.rs:1-2252`)**: Declares **70** `kani_harness!` bounded model-checking proofs (also replayed in standard Rust via `bench/src/bin/fuzz_all.rs` + `kani_proof_helpers_smoke_test`).
- **`marbhttp-header/src/kani_proofs.rs` (`marbhttp-header/src/kani_proofs.rs:1-946`)**: Declares **34** `#[kani::proof]` harnesses verifying SIMD/SWAR/NEON/AVX-512 header parsing bounds and `InitBuf` invariants directly inside `marbhttp-header`.

### Live 7-Domain Rattle Coverage Breakdown (`scripts/verify_guardrails.sh:1037-1160`)

| # | Coverage Domain | Verified `.rt` Crates | Fn LOC / Rust Code LOC | Coverage % | Slice+Loop Kernels |
|---|---|---|---|---|---|
| 1 | `zstd_brotli_deflate` | `body_codecs_lz77_contracts`, `body_decompression_contracts` | `2,964 / 18,939` | `15.7%` | `54` |
| 2 | `uri_range` | `uri_range_contracts` | `1,363 / 4,506` | `30.2%` | `25` |
| 3 | `qpack_hpack_huffman` | `header_compression_contracts` | `2,407 / 9,438` | `25.5%` | `43` |
| 4 | `quic_h3` | `h3_transport_quic_contracts`, `http3_quic_contracts` | `1,990 / 7,780` | `25.6%` | `24` |
| 5 | `multipart` | `multipart_contracts` | `1,213 / 5,432` | `22.3%` | `21` |
| 6 | `cookie_auth_http_sig` | `cookie_binary_http_arena_contracts`, `header_secure_auth_sig_contracts` | `2,653 / 8,050` | `33.0%` | `42` |
| 7 | `chunked_http1_http2` | `anti_smuggling_contracts`, `chunked_body_contracts`, `digest_timeout_streaming_contracts`, `header_contracts`, `http1_framing_contracts`, `http2_contracts`, `http2_h3_wave92_contracts`, `simd_header_contracts`, `web_security_cache_contracts` | `3,977 / 15,259` | `26.1%` | `37` |
| | **Total (7 Domains / 18 Crates)** | **All 18 Stage 2 crates (`847` `#[total]` kernels)** | **`16,567 / 69,404`** | **`23.87%`** | **`246`** |

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh` (`283` Rust files / `112` library `src/` files, `116` verification files, `18` Rattle crates, `847` kernels / `246` slice+loop / `16,567` fn LOC, `1,153` live Rust `::<Symbol>` citations verified, `104` audited Kani harnesses, `5` standards docs, `24` synchronized official corpora, `101` aarch64 `cfg` blocks & `8` NEON fns, `0` raw ptr-to-int casts):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax & live Rust symbol citations**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses, and every `marbhttp-*/src/*.rs::Symbol` citation across `verification/` is verified against the live Rust source (`1,153/1,153` passing, `0` stale).
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs`.

---

## Part 2: Stage 1 — Standalone AnTT Proof Modules (`verification/antt/src/`, 21 Files)

Run via: `antt check --no-cache verification/antt/src` (project `mh_verify` in `verification/antt/antt-project.json:1-4`; `21` modules, `5,723` LOC, `416` `pub` theorems/declarations):

| # | Exact File & Line Range | `pub` Decls | Cited Rust Source Modules & Scope |
|---|---|---|---|
| 1 | `verification/antt/src/Lib.antt:1-24` | 20 | Root aggregator importing `Prelude` and all 19 domain proof modules |
| 2 | `verification/antt/src/Prelude.antt:1-83` | 8 | Shared deduplicated AnTT arithmetic, ordering, and boolean lemmas |
| 3 | `verification/antt/src/AntiSmuggling.antt:1-571` | 37 | `marbhttp-header-secure/src/{lib.rs, types.rs, validate.rs}` |
| 4 | `verification/antt/src/Http1Framing.antt:1-157` | 13 | `marbhttp-header-secure/src/{types.rs, validate.rs}` |
| 5 | `verification/antt/src/HeaderScalar.antt:1-179` | 17 | `marbhttp-header/src/{lib.rs, scalar.rs, span.rs, simd.rs}`, `marbhttp-header-secure/src/types.rs` |
| 6 | `verification/antt/src/HeaderSimd.antt:1-249` | 16 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 7 | `verification/antt/src/SimdHeaderBounds.antt:1-860` | 46 | `marbhttp-header/src/{simd.rs, span.rs}` (AVX-512, AVX2, SSE2, NEON, range & `InitBuf` SIMD bounds proofs) |
| 8 | `verification/antt/src/UriRangeParsers.antt:1-273` | 19 | `marbhttp-header-secure/src/{uri.rs, range.rs}`, `marbhttp-header/src/lib.rs` |
| 9 | `verification/antt/src/HeaderSecureAuthSig.antt:1-180` | 13 | `marbhttp-header-secure/src/{auth.rs, cookie.rs, forwarded.rs, http_sig.rs, sig_crypto.rs}` |
| 10 | `verification/antt/src/CookieBinaryHttpArena.antt:1-180` | 13 | `marbhttp-header-secure/src/{cookie.rs, binary_http.rs, arena.rs}` |
| 11 | `verification/antt/src/WebSecurityCache.antt:1-180` | 12 | `marbhttp-header-secure/src/{cors.rs, csp.rs, redirect.rs}`, `marbhttp-header/src/cache.rs` |
| 12 | `verification/antt/src/ChunkedBody.antt:1-505` | 27 | `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-header-secure/src/lib.rs` |
| 13 | `verification/antt/src/MultipartFraming.antt:1-277` | 17 | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| 14 | `verification/antt/src/BodyDecompression.antt:1-248` | 21 | `marbhttp-body/src/{codec.rs, io.rs, zstd.rs}`, `marbhttp-body-secure/src/lib.rs` |
| 15 | `verification/antt/src/BodyCodecsLz77.antt:1-179` | 13 | `marbhttp-body/src/{brotli.rs, codec.rs, multipart.rs, zstd.rs}` |
| 16 | `verification/antt/src/DigestTimeoutStreaming.antt:1-174` | 15 | `marbhttp-body-secure/src/{digest.rs, form.rs, sse.rs, timeout.rs}` |
| 17 | `verification/antt/src/HeaderCompression.antt:1-376` | 31 | `marbhttp-h2/src/hpack/table.rs`, `marbhttp-h3/src/qpack.rs`, `marbhttp-header-secure/src/{arena.rs, codec.rs}` |
| 18 | `verification/antt/src/Http2StateMachine.antt:1-344` | 29 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, h2c.rs, hpack/decode.rs}` |
| 19 | `verification/antt/src/Http3Quic.antt:1-264` | 20 | `marbhttp-h3/src/{conn.rs, conn_state.rs, masque.rs, quic.rs}` |
| 20 | `verification/antt/src/H3TransportQuic.antt:1-183` | 11 | `marbhttp-h3/src/{transport.rs, quic.rs, qpack.rs}`, `marbhttp-h2/src/hpack/table.rs` |
| 21 | `verification/antt/src/Http2H3Wave92StateMachines.antt:1-237` | 18 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, hpack/decode.rs}` + H3 state machines |

---

## Part 3: Stage 2 — Rattle Contract Crates (`verification/rattle/`, 18 Crates / 90 Package Files)

All **18** crates (**847** verified `#[total]` kernels / **246** slice+loop kernels, `20,731` `.rt` LOC; each with `BUILD.bazel` (`6` L), `specs/Lib.antt`, `proofs/Invariants.antt`, and `proofs/Lib.antt` — `54` Stage 2 `.antt` files totaling `5,047` LOC and `177` `pub` declarations) are wired in `verification/rattle/BUILD.bazel:1-40` (`:all_contracts`) and verified `847/847 (100%)` against live Rust crates by `bench/tests/rattle_differential.rs:1-5155` (`48` tests):

| # | Rattle Crate (`verification/rattle/<crate>/`) | `src/lib.rt` Lines / `#[total]` Kernels | `BUILD` / `specs/Lib` / `proofs/Invariants` / `proofs/Lib` Lines | Representative Verified Contract Kernels (`src/lib.rt`) |
|---|---|---|---|---|
| 1 | `anti_smuggling_contracts` | `1-229` / `13` | `6` / `14` / `19` / `55` | `validate_cl_te_exclusive`, `validate_te_final_chunked`, `validate_response_status_body`, `validate_request_host_count`, `validate_te_list_summary`, `should_keep_alive`, `scan_header_value_no_crlf_nul` |
| 2 | `body_codecs_lz77_contracts` | `1-2948` / `99` | `6` / `12` / `552` / `56` | `zstd_block_size_valid`, `brotli_backref_valid`, `oneshot_lz77_len_guard`, `oneshot_lz77_slot_offset`, `multipart_safe_emit_len`, `zstd_fse_log_valid`, `zstd_huff_bits_valid`, `brotli_window_bits_valid`, `lz77_match_len_bound` |
| 3 | `body_decompression_contracts` | `1-672` / `27` | `6` / `10` / `130` / `46` | `check_decompression_abs_limit`, `decompression_ratio_within_limit`, `ring_history_src_index`, `is_valid_backref_distance`, `push_encoding_layer`, `zstd_window_within_default`, `brotli_window_within_default`, `drain_vec_out_step` |
| 4 | `chunked_body_contracts` | `1-980` / `38` | `6` / `20` / `131` / `48` | `hex_nibble`, `accumulate_chunk_hex`, `is_valid_chunk_ext_qchar`, `overhead_exceeded`, `check_budget_addition`, `parse_chunk_size_slice`, `trailer_count_admit`, `trailer_bytes_admit`, `is_forbidden_trailer_flag` |
| 5 | `cookie_binary_http_arena_contracts` | `1-637` / `29` | `6` / `17` / `91` / `74` | `cookie_may_send`, `bhttp_framing_indicator_valid`, `bhttp_is_valid_informational_status`, `dynamic_arena_admit`, `bhttp_validate_zero_padding`, `parse_http_date_dec2`, `parse_http_date_dec4`, `validate_cookie_av_slice` |
| 6 | `digest_timeout_streaming_contracts` | `1-417` / `25` | `6` / `16` / `33` / `76` | `digest_alg_output_len`, `verify_digest_step`, `timeout_within_deadlines`, `streaming_budget_consume`, `find_line_feed_slice`, `min_throughput_rate_ok`, `timeout_guard_latch_error`, `constant_time_eq_slice` |
| 7 | `h3_transport_quic_contracts` | `1-1562` / `72` | `6` / `23` / `148` / `45` | `reset_stream_ownership_allowed`, `split_header_consume`, `hpack_dynamic_offset`, `qpack_admit_blocked_stream`, `decode_quic_varint_slice`, `encode_quic_varint_len`, `quic_stream_is_bidi`, `quic_short_header_len` |
| 8 | `header_compression_contracts` | `1-2969` / `111` | `6` / `41` / `495` / `175` | `prefix_bit_mask`, `prefixed_int_continuation_safe`, `verify_huffman_padding_contract`, `dynamic_entry_size`, `qpack_abs_to_rel`, `qpack_entry_evictable`, `encode_required_insert_count_kernel`, `decode_required_insert_count_kernel` |
| 9 | `header_contracts` | `1-369` / `25` | `6` / `14` / `18` / `58` | `shift_span_offset`, `clamped_tail_offset`, `is_reason_stop_scalar`, `is_path_stop_scalar`, `fold_ascii_byte`, `scan_path_end_scalar` |
| 10 | `header_secure_auth_sig_contracts` | `1-2615` / `98` | `6` / `172` / `472` / `418` | `validate_ipv4_octet`, `validate_ipv6_group_count`, `validate_content_range_bounds`, `validate_cookie_chips_and_prefixes`, `validate_percent_encoding_slice`, `validate_http_sig_covered_ids`, `base64_decoded_len`, `http_sig_created_expires_valid` |
| 11 | `http1_framing_contracts` | `1-663` / `30` | `6` / `9` / `62` / `43` | `is_no_body_status`, `is_connect_2xx_response`, `select_response_framing`, `keep_alive_from_framing`, `all_content_lengths_equal`, `is_valid_http_status_code`, `decide_request_framing`, `content_length_within_limit` |
| 12 | `http2_contracts` | `1-846` / `38` | `6` / `9` / `107` / `47` | `apply_window_update`, `consume_window`, `record_peer_reset_count`, `intrusive_queue_push_len`, `h2_sched_uses_inline_slots`, `h2_sched_on_window_update_state` (cites `arena.rs::SchedState` & `sched.rs::PriorityScheduler`), `h2_sched_pack_priority_bits`, `h2_stream_cap_admit` |
| 13 | `http2_h3_wave92_contracts` | `1-481` / `29` | `6` / `5` / `18` / `35` | `hpack_stream_finish_ok`, `hpack_stream_account_entry`, `qpack_dyn_index_next_sets`, `stalled_swap_remove_len`, `h3_data_chunk_size`, `effective_goaway_min_id`, `h2_track_min_table_size`, `h3_goaway_stream_disposition` |
| 14 | `http3_quic_contracts` | `1-1006` / `47` | `6` / `11` / `176` / `58` | `accept_critical_uni_stream`, `validate_goaway_monotonic`, `wt_consume_credit`, `prefix_reassembly_append`, `masque_quarter_stream_id`, `is_valid_masque_prefix_len`, `h3_max_concurrent_streams_admit`, `wt_session_cap_admit` |
| 15 | `multipart_contracts` | `1-1481` / `56` | `6` / `31` / `250` / `64` | `is_valid_boundary_meta`, `effective_field_body_limit`, `check_multipart_body_chunk`, `check_secure_part_header_policy`, `is_bchar`, `multipart_needle_len`, `multipart_transport_pad_valid`, `validate_boundary_slice` |
| 16 | `simd_header_contracts` | `1-901` / `45` | `6` / `14` / `61` / `58` | `simd_window_in_bounds`, `avx2_short_tail_shift`, `avx2_med_tail_rem`, `avx2_long_loop_step`, `bitmask_next_pos`, `validate_header_line_bounds`, `avx2_range_pair_shift_safe`, `swar_chunk8_in_bounds`, `parse_resume_cursor_valid` |
| 17 | `uri_range_contracts` | `1-1593` / `42` | `6` / `13` / `314` / `50` | `validate_uri_port`, `validate_ipv6_authority_bounds`, `validate_authority_no_userinfo`, `dot_segment_pop_depth`, `dot_segment_output_bound`, `resolve_from_to_end`, `resolve_suffix_range_start`, `ranges_should_coalesce` |
| 18 | `web_security_cache_contracts` | `1-362` / `23` | `6` / `21` / `36` / `76` | `cors_origin_allowed_with_creds`, `classify_redirect_relation`, `redirect_should_keep_header`, `rfc9111_corrected_age`, `is_csp_wire_byte_allowed`, `validate_csp_wire_slice`, `evaluate_fetch_metadata_policy`, `hsts_max_age_accumulate` |

---

## Part 4: Duplicate-Contract Audit & State-Model Notes

1. **Zero duplicate `#[total]` kernel names across all 18 Stage 2 crates**: Verified programmatically across all `847` `#[total]` functions in `verification/rattle/*/src/lib.rt` (`0` name collisions).
2. **Intentional pure-value state-model abstraction**: Rattle `.rt` kernels model stateful Rust protocol engines (`H2Connection`, `H3Connection`, `QpackDecoder`, `BodyDecoder`, `MultipartDecoder`, `SlabPriorityScheduler`) as pure, allocation-free, total state-transition functions over scalar/slice inputs (`u8`/`u32`/`u64`/`&[u8]`) so AnTT can prove termination and bounds without heap modeling; `bench/tests/rattle_differential.rs` bridges the pure state-transition outputs directly against the live stateful Rust structs.
3. **Cross-crate deduplication alignment**:
   - `SlabPriorityScheduler<K>` (`marbhttp-header-secure/src/arena.rs`) is shared by both `marbhttp-h2/src/sched.rs::PriorityScheduler` and `marbhttp-h3/src/conn_state.rs::H3PriorityScheduler`; `verification/rattle/http2_contracts/src/lib.rt` cites both `arena.rs::SchedState` and `sched.rs::PriorityScheduler`.
   - Shared WebTransport helpers (`marbhttp-header-secure/src/webtransport.rs`, `591` L), shared H2/H3 protocol helpers (`marbhttp-header-secure/src/proto_shared.rs`, `2,068` L), and shared SHA-256/512 primitives (`marbhttp-header-secure/src/sig_crypto.rs`, `1,116` L, delegated by `marbhttp-body/src/digest.rs`, `680` L) keep formal symbol citations single-sourced.

---

## Part 5: Complementary Dynamic & Static Verification Gates

| Gate | Script / Command | Live Verified Scope (`72b1327a`) |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--pre-commit] [--strict-provenance-zero] [--feature-matrix] [--require-formal] [--json \| --report-json <path>]` | Scans `283` Rust files (`112` library `src/`), `116` verification files (`18` Rattle crates, `847` `#[total]` kernels / `246` slice+loop / `16,567` fn LOC, `1,153` verified Rust symbol citations), `104` audited Kani harnesses (`70` `bench` + `34` `marbhttp-header`), `5` standards docs, `24` synchronized official corpora, `101` aarch64 `cfg` blocks & `8` NEON fns; enforces `0` raw ptr-to-int casts, `0` forbidden attributes, `0` inline `#[cfg(test)]`, panic-freedom, `0` proof shortcuts/holes |
| **Miri Strict-Provenance UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR + AVX2 `unsafe` soundness in `marbhttp-header` with `-Zmiri-strict-provenance` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `cargo kani -p bench` (`bench/src/kani_proofs.rs:1-2252`, `70` harnesses) & `cargo kani -p marbhttp-header` (`marbhttp-header/src/kani_proofs.rs:1-946`, `34` harnesses incl. NEON, AVX-512 & `InitBuf`) | `104` audited Kani harnesses over SIMD/SWAR/NEON/AVX-512 header bounds, untrusted-input parsers, anti-smuggling, H2/H3, MASQUE/WT, and codec invariants (`bench` harnesses also replayed via `bench --bin fuzz_all`) |
| **Unified Stateful Fuzzers** | `cargo run --release -p bench --bin fuzz_all -- --iters 500` & `fuzz/` (`9` targets) + `marbhttp-header/fuzz/` (`1` target = `10` libFuzzer targets total) | Unified `bench/src/stateful_fuzz.rs:1-1534` driving `fuzz_all`, `fuzz_stateful_h2`, `fuzz_stateful_h3`, `fuzz_stateful_quic`, and `fuzz_stateful_wt` across both standalone fuzz crates |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Compiles all `18` `.rt` crates (`847` `#[total]` kernels) directly via `bench/build.rs:1-707` and verifies `847/847 (100%)` parity against live `marbhttp-*` Rust crates across `48` tests (`bench/tests/rattle_differential.rs:1-5155`) |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check) | Guarantees identical parse results across all SIMD/SWAR code paths |
