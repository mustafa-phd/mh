# `verification/` — Formal Verification & Guardrail Reference

Formal verification in `mustafa-phd/mh` is intentionally decoupled from the 7-crate Cargo workspace and staged into **two phases** so engineers can prove protocol invariants immediately via standalone AnTT (Stage 1) and compile/verify executable `.rt` contract libraries via a cached Rattle Bazel sidecar (Stage 2).

---

## Part 1: Two-Stage Formal Architecture & Verification Gates

```text
verification/
├── antt/                                    # Stage 1: Standalone AnTT formal models (20 .antt files)
│   ├── antt-project.json                    # {"name": "mh_verify", "native-extensions": ["nat"]}
│   ├── setup_antt.sh                        # Builds/locates standalone `antt` CLI
│   └── src/                                 # 19 domain proof modules + Lib.antt root aggregator
└── rattle/                                  # Stage 2: Cached Rattle Bazel sidecar (13 .rt contract crates)
    ├── MODULE.bazel / BUILD.bazel           # `//...:all_contracts` filegroup wiring all 13 crates
    ├── README.md / setup_rattle.sh          # Pre-built x86-64 Linux Rattle bootstrap import script
    └── <13 contract subpackages>/
        ├── BUILD.bazel                      # rattle_library(...) target
        ├── src/lib.rt                       # Executable Rattle contracts with requires/ensures
        ├── specs/Lib.antt                   # AnTT specification module
        └── proofs/{Lib.antt,Invariants.antt}# Complete zero-hole AnTT proofs
```

### Mandatory Promotion & Anti-Shortcut Rules
Enforced by `scripts/verify_guardrails.sh` (blocking in `.githooks/pre-commit` and `.githooks/pre-push`):
1. **Zero proof shortcuts or holes**: Strictly bans `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`), and open AnTT holes (`?` / `?name`) across all `.antt`, `.rt`, `BUILD.bazel`, `MODULE.bazel`, `*.bzl`, `antt-project.json`, and `verification/**/*.sh`.
2. **Staged Rattle crate wiring**: Every `.rt` crate under `verification/rattle/` must have its own `BUILD.bazel` with `rattle_library(`, a `proofs/Lib.antt`, and be listed in `verification/rattle/BUILD.bazel`.
3. **AnTT contract syntax**: Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses.
4. **Promotion gate**: Stage 1 `.antt` files are formal models only; Rust/`.rt` parity is only claimed after Stage 2 compiles and proves `.rt` via `bazel build //...` with exit code `0` and matches live Rust behavior in `bench/tests/rattle_differential.rs`.

---

## Part 2: Stage 1 — Standalone AnTT Proof Modules (`verification/antt/src/`)

Run via: `antt check --no-cache verification/antt/src` (project `mh_verify` in `verification/antt/antt-project.json`).

| # | AnTT Module (`verification/antt/src/`) | Lines | Cited Rust Source Modules |
|---|---|---|---|
| 1 | `Lib.antt` | 23 | Root aggregator importing all domain proof modules |
| 2 | `AntiSmuggling.antt` | 606 | `marbhttp-header-secure/src/{lib.rs, types.rs, validate.rs}` |
| 3 | `Http1Framing.antt` | 191 | `marbhttp-header-secure/src/{types.rs, validate.rs}` |
| 4 | `HeaderScalar.antt` | 185 | `marbhttp-header/src/{lib.rs, span.rs, simd.rs}`, `marbhttp-header-secure/src/types.rs` |
| 5 | `HeaderSimd.antt` | 301 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 6 | `SimdHeaderBounds.antt` | 399 | `marbhttp-header/src/{simd.rs, span.rs}` |
| 7 | `UriRangeParsers.antt` | 304 | `marbhttp-header-secure/src/{uri.rs, range.rs}`, `marbhttp-header/src/lib.rs` |
| 8 | `HeaderSecureAuthSig.antt` | 140 | `marbhttp-header-secure/src/{auth.rs, cookie.rs, forwarded.rs, http_sig.rs}` |
| 9 | `CookieBinaryHttpArena.antt` | 207 | `marbhttp-header-secure/src/{cookie.rs, binary_http.rs, arena.rs}` |
| 10 | `WebSecurityCache.antt` | 207 | `marbhttp-header-secure/src/{cors.rs, csp.rs, redirect.rs}`, `marbhttp-header/src/cache.rs` |
| 11 | `ChunkedBody.antt` | 544 | `marbhttp-body/src/lib.rs`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-header-secure/src/lib.rs` |
| 12 | `MultipartFraming.antt` | 280 | `marbhttp-body/src/multipart.rs`, `marbhttp-body-secure/src/multipart.rs` |
| 13 | `BodyDecompression.antt` | 274 | `marbhttp-body/src/{codec.rs, io.rs, zstd.rs}`, `marbhttp-body-secure/src/lib.rs` |
| 14 | `BodyCodecsLz77.antt` | 124 | `marbhttp-body/src/{brotli.rs, codec.rs, multipart.rs, zstd.rs}` |
| 15 | `DigestTimeoutStreaming.antt` | 208 | `marbhttp-body-secure/src/{digest.rs, form.rs, sse.rs, timeout.rs}` |
| 16 | `HeaderCompression.antt` | 384 | `marbhttp-h2/src/hpack/table.rs`, `marbhttp-h3/src/qpack.rs`, `marbhttp-header-secure/src/{arena.rs, codec.rs}` |
| 17 | `Http2StateMachine.antt` | 375 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, h2c.rs, hpack/decode.rs}` |
| 18 | `Http3Quic.antt` | 290 | `marbhttp-h3/src/{conn.rs, conn_state.rs, masque.rs, quic.rs}` |
| 19 | `H3TransportQuic.antt` | 144 | `marbhttp-h3/src/{transport.rs, quic.rs, qpack.rs}`, `marbhttp-h2/src/hpack/table.rs` |
| 20 | `Http2H3Wave92StateMachines.antt` | 268 | `marbhttp-h2/src/{conn/mod.rs, conn/inbound.rs, hpack/decode.rs}` + H3 state machines |

---

## Part 3: Stage 2 — Rattle Contract Crates (`verification/rattle/`)

All **13** crates are wired in `verification/rattle/BUILD.bazel` (`:all_contracts`) and cross-checked against live Rust implementations by `bench/tests/rattle_differential.rs`:

| # | Rattle Crate (`verification/rattle/<crate>/`) | `.rt` Lines / Fns | Key Verified Contract Functions (`src/lib.rt`) |
|---|---|---|---|
| 1 | `anti_smuggling_contracts` | 147 / 7 | `validate_cl_te_exclusive`, `validate_te_final_chunked`, `validate_response_status_body`, `validate_request_host_count`, `validate_te_list_summary`, `should_keep_alive` |
| 2 | `header_contracts` | 96 / 6 | `shift_span_offset`, `clamped_tail_offset`, `is_reason_stop_scalar`, `is_path_stop_scalar`, `fold_ascii_byte`, `scan_path_end_scalar` |
| 3 | `simd_header_contracts` | 184 / 9 | `simd_window_in_bounds`, `avx2_short_tail_shift`, `avx2_med_tail_rem`, `avx2_long_loop_step`, `bitmask_next_pos`, `validate_header_line_bounds` |
| 4 | `uri_range_contracts` | 189 / 10 | `validate_uri_port`, `validate_ipv6_authority_bounds`, `validate_authority_no_userinfo`, `dot_segment_pop_depth`, `dot_segment_output_bound`, `resolve_from_to_end` |
| 5 | `header_secure_auth_sig_contracts` | 150 / 7 | `validate_ipv4_octet`, `validate_ipv6_group_count`, `validate_content_range_bounds`, `validate_cookie_chips_and_prefixes`, `is_ascii_hex_byte`, `validate_percent_encoding_slice` |
| 6 | `chunked_body_contracts` | 115 / 6 | `hex_nibble`, `accumulate_chunk_hex`, `is_valid_chunk_ext_qchar`, `overhead_exceeded`, `check_budget_addition`, `parse_chunk_size_slice` |
| 7 | `multipart_contracts` | 118 / 5 | `is_valid_boundary_meta`, `effective_field_body_limit`, `check_multipart_body_chunk`, `check_secure_part_header_policy`, `validate_boundary_slice` |
| 8 | `body_decompression_contracts` | 117 / 6 | `check_decompression_abs_limit`, `decompression_ratio_within_limit`, `ring_history_src_index`, `is_valid_backref_distance`, `push_encoding_layer`, `validate_decompressed_chunk_stream` |
| 9 | `body_codecs_lz77_contracts` | 112 / 6 | `zstd_block_size_valid`, `brotli_backref_valid`, `oneshot_lz77_len_guard`, `oneshot_lz77_slot_offset`, `multipart_safe_emit_len`, `find_multipart_dash_dash` |
| 10 | `header_compression_contracts` | 132 / 7 | `prefix_bit_mask`, `prefixed_int_continuation_safe`, `verify_huffman_padding_contract`, `dynamic_entry_size`, `qpack_abs_to_rel`, `qpack_entry_evictable` |
| 11 | `http2_contracts` | 102 / 6 | `apply_window_update`, `consume_window`, `record_peer_reset_count`, `intrusive_queue_push_len`, `validate_h2c_settings_len`, `apply_window_updates_batch` |
| 12 | `http3_quic_contracts` | 119 / 7 | `accept_critical_uni_stream`, `validate_goaway_monotonic`, `wt_consume_credit`, `prefix_reassembly_append`, `masque_quarter_stream_id`, `is_valid_masque_prefix_len` |
| 13 | `h3_transport_quic_contracts` | 146 / 5 | `reset_stream_ownership_allowed`, `split_header_consume`, `hpack_dynamic_offset`, `qpack_admit_blocked_stream`, `decode_quic_varint_slice` |

---

## Part 4: Complementary Dynamic & Static Verification Gates

| Gate | Script / Command | Coverage |
|---|---|---|
| **Static Guardrails & Formal Sweep** | `bash scripts/verify_guardrails.sh [--feature-matrix] [--require-formal]` | Forbidden attributes, zero inline `#[cfg(test)]` in `src/`, panic-freedom in `marbhttp-*/src/`, zero proof shortcuts/holes, Rattle Bazel wiring, optional `antt` + `bazel build //...` |
| **Miri UB Verification** | `bash scripts/miri_verify.sh [--check-targets \| --quick \| --full]` | Scalar/SWAR `unsafe` soundness in `marbhttp-header` + `no_std` integration suites across all 5 `#![forbid(unsafe_code)]` library crates |
| **Kani Bounded Model Checking** | `bench/src/kani_proofs.rs` (also replayed via `bench --bin fuzz_all`) | Bounded proofs over parser, framing, and codec invariants |
| **Rattle-vs-Rust Differential Parity** | `cargo test --release -p bench --test rattle_differential` | Verifies all 13 Rattle contract kernels match live `marbhttp-*` Rust crates on edge cases and PRNG inputs |
| **5-Tier x86-64 SIMD Parity** | `.githooks/pre-push` (`scalar`, `x86-64-v2`, `x86-64-v3`, `+avx2,-bmi1,-bmi2`, AVX-512 check) | Guarantees identical parse results across all SIMD/SWAR code paths |
