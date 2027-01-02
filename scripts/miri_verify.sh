#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="full"
STRICT_PROVENANCE="${STRICT_PROVENANCE:-1}"

usage() {
    cat <<'EOF'
Usage: scripts/miri_verify.sh [--quick | --full | --check-targets]

Runs Miri undefined-behavior verification across the marbhttp workspace crates
with strict pointer provenance (-Zmiri-strict-provenance) enforced by default
(set STRICT_PROVENANCE=0 to disable for debugging).
Never silently discards errors and fails if any Miri invocation executes 0 tests.

Options:
  --quick          Run expanded scalar/SWAR coverage in marbhttp-header plus representative
                   no_std integration suites across the unsafe-free crates (used by pre-push).
  --full           Run expanded scalar/SWAR coverage in marbhttp-header plus full no_std
                   test suites across all 5 unsafe-free library crates (default).
  --check-targets  Validate that every quick and full Miri target resolves and matches at least
                   one test using stable `cargo test --list` (no nightly/Miri required).
  -h, --help
                   Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --quick)
            MODE="quick"
            shift
            ;;
        --full)
            MODE="full"
            shift
            ;;
        --check-targets)
            MODE="check-targets"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[miri] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$STRICT_PROVENANCE" in
    1)
        case " ${MIRIFLAGS:-} " in
            *" -Zmiri-strict-provenance "*) ;;
            *) MIRIFLAGS="${MIRIFLAGS:+${MIRIFLAGS} }-Zmiri-strict-provenance" ;;
        esac
        export MIRIFLAGS
        ;;
    0)
        ;;
    *)
        printf '[miri] ERROR: STRICT_PROVENANCE must be 0 or 1 (got: %s)\n' "$STRICT_PROVENANCE" >&2
        exit 2
        ;;
esac

if [ "$MODE" != "check-targets" ]; then
    if ! rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
        printf '[miri] ERROR: nightly toolchain is not installed (run: rustup toolchain install nightly --component miri rust-src)\n' >&2
        exit 1
    fi

    if ! cargo +nightly miri --version >/dev/null 2>&1; then
        printf '[miri] ERROR: cargo-miri is not installed for nightly (run: rustup component add --toolchain nightly miri rust-src)\n' >&2
        exit 1
    fi

    if [ "$STRICT_PROVENANCE" = "1" ]; then
        printf '[miri] Enforcing strict provenance: MIRIFLAGS="%s"\n' "${MIRIFLAGS:-}"
    else
        printf '[miri] Strict provenance disabled via STRICT_PROVENANCE=0: MIRIFLAGS="%s"\n' "${MIRIFLAGS:-}"
    fi
fi

TOTAL_PASSED=0

run_miri() {
    label="$1"
    shift
    if [ "$MODE" = "check-targets" ]; then
        has_sep=0
        for arg in "$@"; do
            if [ "$arg" = "--" ]; then
                has_sep=1
                break
            fi
        done
        if [ "$has_sep" -eq 1 ]; then
            list_args=("$@" --list)
        else
            list_args=("$@" -- --list)
        fi
        printf '[miri] check-targets %s: cargo test %s\n' "$label" "${list_args[*]}"
        out="$(cargo test "${list_args[@]}")"
        matched="$(printf '%s\n' "$out" | grep -cE ': test$' || true)"
        if [ "$matched" -le 0 ]; then
            printf '[miri] ERROR: %s matched 0 tests; refusing hollow target\n' "$label" >&2
            exit 1
        fi
        if [ "$has_sep" -eq 1 ]; then
            in_filters=0
            skip_next=0
            for arg in "$@"; do
                if [ "$in_filters" -eq 0 ]; then
                    [ "$arg" = "--" ] && in_filters=1
                    continue
                fi
                if [ "$skip_next" -eq 1 ]; then
                    skip_next=0
                    continue
                fi
                if [ "$arg" = "--skip" ]; then
                    skip_next=1
                    continue
                fi
                case "$arg" in
                    -*) continue ;;
                esac
                if ! printf '%s\n' "$out" | grep -qF -- "$arg"; then
                    printf '[miri] ERROR: %s filter '\''%s'\'' matched 0 tests; refusing stale filter\n' "$label" "$arg" >&2
                    exit 1
                fi
            done
        fi
        printf '[miri] check-targets %s: %d test(s) matched\n' "$label" "$matched"
        TOTAL_PASSED=$((TOTAL_PASSED + matched))
        return
    fi

    printf '[miri] %s: cargo +nightly miri test %s\n' "$label" "$*"
    out="$(cargo +nightly miri test "$@")"
    printf '%s\n' "$out"
    passed="$(printf '%s\n' "$out" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
    if [ "$passed" -le 0 ]; then
        printf '[miri] ERROR: %s executed 0 tests; refusing hollow pass\n' "$label" >&2
        exit 1
    fi
    TOTAL_PASSED=$((TOTAL_PASSED + passed))
}

# marbhttp-header: Miri disables runtime SIMD detection and exercises the scalar/SWAR paths.
for filter in \
    request_response_and_config_matrix \
    span_syntax_methods_and_stale_reset \
    span_resume_request_response_and_headers \
    span_secure_request_rules_hosts_limits_and_precedence \
    range_matrix \
    lazy_parse_head_get_header_folded_and_checked \
    cond_http_date_etag_cache_control_and_non_digit_edges \
    uri_fast_path_rfc3986_equivalence_and_edge_cases
do
    run_miri "marbhttp-header/suite::$filter" --no-default-features -p marbhttp-header --test integration -- "suite::$filter"
done

run_miri "marbhttp-header/api_symmetry" --no-default-features -p marbhttp-header --test integration -- api_and_perf::api_symmetry
run_miri "marbhttp-header/content_negotiation_guards" --no-default-features -p marbhttp-header --test integration -- content_and_preconditions::content_negotiation

if [ "$MODE" = "quick" ] || [ "$MODE" = "check-targets" ]; then
    run_miri "marbhttp-header/avx2_uri_range_security_parity_quick" --no-default-features -p marbhttp-header --test integration -- \
        avx2_uri_range_security_parity::avx2_native_malformed_edge_cases_and_truncations \
        avx2_uri_range_security_parity::uri_authority_ipv6_zone_id_and_ssrf_ambiguity_matrix \
        avx2_uri_range_security_parity::byte_range_suffix_resolution_and_overlap_coalescing_caps
    run_miri "marbhttp-header/builders_quick" --no-default-features -p marbhttp-header --test integration -- \
        builders::query_builder_roundtrip_and_encoding \
        builders::media_type_builder_roundtrip_quoting_and_rejection
    run_miri "marbhttp-header/cache_policy_quick" --no-default-features -p marbhttp-header --test integration -- \
        cache_policy::no_std_core_status_and_method_helpers \
        cache_policy::no_std_core_age_and_freshness_calculation \
        cache_policy::no_std_core_vary_matches_and_meta
    run_miri "marbhttp-header/cache_policy_alloc_quick" -p marbhttp-header --test integration -- cache_policy_alloc::alloc_checks::cache_policy_allocation_budgets
    run_miri "marbhttp-header/hot_path_opt_no_std_quick" --no-default-features -p marbhttp-header --test integration -- \
        hot_path_opt_tests::uri_port_split_abs_target_and_etag_trim \
        hot_path_opt_tests::cache_control_canonical_order_and_vary_staging
    run_miri "marbhttp-header/hot_path_opt_quick" --no-default-features --features alloc -p marbhttp-header --test integration -- \
        hot_path_opt_tests::accept_8_range_cache_and_negotiate_tiers \
        hot_path_opt_tests::accept_encoding_and_media_type_staged_encoders
    run_miri "marbhttp-header/parsers_uri_resume" --no-default-features -p marbhttp-header --test integration -- parsers_uri_resume::avx2_compaction_guards::uri_path_helpers_short_and_simd_lengths
    run_miri "marbhttp-header/perf_security_opt_quick" --no-default-features -p marbhttp-header --test integration -- \
        perf_security_opt::media_buckets_use_randomized_per_table_seeds
    run_miri "marbhttp-header/simd_cliffs_regression_quick" --no-default-features -p marbhttp-header --test integration -- \
        simd_cliffs_regression::header_block_bailout_resumption_preserves_headers_and_index \
        simd_cliffs_regression::range_wide_digits_open_suffix_short_and_ows \
        simd_cliffs_regression::uri_abs_http_31_to_42_trailing_dot_and_edge_endings_no_oob \
        simd_cliffs_regression::uri_percent_encoding_origin_and_absolute_all_boundaries \
        simd_cliffs_regression::uri_short_and_long_host_absolute_and_ports
    run_miri "marbhttp-header/simd_parity_quick" --no-default-features -p marbhttp-header --test integration -- \
        simd_parity::simd_tier_parity_uri_and_range_boundaries \
        simd_parity::underscore_headers_strict_rejected_and_lenient_accepted_all_positions
    run_miri "marbhttp-header/simd_tier_override_quick" --no-default-features --features simd-tier-override -p marbhttp-header --test integration -- \
        simd_parity::simd_tier_parity_uri_and_range_boundaries
    run_miri "marbhttp-header/std_quick" -p marbhttp-header --test integration -- content_and_preconditions::precondition_caching::http_date_system_time_roundtrips
    run_miri "marbhttp-header-secure/consistency" --no-default-features --features proto-h2-h3 -p marbhttp-header-secure --test integration -- suite::consistency
    run_miri "marbhttp-header-secure/competitor_parity_quick" --no-default-features -p marbhttp-header-secure --test integration -- \
        competitor_parity::multi_cookie_iter_and_find_no_std \
        competitor_parity::http_date_parsing_and_formatting
    run_miri "marbhttp-header-secure/cookie_jar_quick" --no-default-features --features alloc -p marbhttp-header-secure --test integration -- \
        cookie_jar::cookie_jar_rfc6265_storage_replacement_and_sorting \
        cookie_jar::cookie_jar_security_prefixes_ip_literals_psl_and_flags \
        cookie_jar::cookie_jar_rfc6265bis_samesite_request_context_filtering \
        cookie_jar::cookie_jar_chips_partition_key_isolation_and_lifecycle
    run_miri "marbhttp-header-secure/csp_and_codecs_quick" --no-default-features --features proto-h2-h3,extensions -p marbhttp-header-secure --test integration -- \
        csp_and_codecs::csp_directive_classification_and_parsing \
        csp_and_codecs::altsvc_rfc7838_parse_encode_and_typed_header
    run_miri "marbhttp-header-secure/foundations_q01_quick" --no-default-features -p marbhttp-header-secure --test integration -- \
        foundations_q01::core_size_and_count_invariants \
        foundations_q01::rodata_dedup_const_and_runtime_parity
    run_miri "marbhttp-header-secure/alloc_header_map" --no-default-features --features alloc,proto-h2-h3,crypto,extensions,pool -p marbhttp-header-secure --test integration -- header_map_and_sfv::header_map
    run_miri "marbhttp-header-secure/header_map_retain_quick" --no-default-features --features alloc -p marbhttp-header-secure --test integration -- \
        header_map_retain::retain_single_survivor_known_and_custom_without_compaction \
        header_map_retain::retain_clears_security_header_masks_and_known_bits
    run_miri "marbhttp-header-secure/hot_paths_and_avx2_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        hot_paths_and_avx2::avx2_header_value_boundaries_all_positions \
        hot_paths_and_avx2::trailer_allowlist_empty_small_and_large \
        hot_paths_and_avx2::websocket_encoders_slice_overflow_and_round_trip
    run_miri "marbhttp-header-secure/security_and_unwind_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        security_and_unwind_regressions::cors_wildcard_rejects_authorization_and_o1_preflight \
        security_and_unwind_regressions::referrer_policy_o1_dispatch_all_variants
    run_miri "marbhttp-header-secure/shared_primitives_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        shared_primitives::swar_eq_ascii_ci_no_delim_all_lengths \
        shared_primitives::static_luts_match_const_definitions \
        shared_primitives::word_has_mask_is_borrow_free_for_all_adjacent_xor1_pairs \
        shared_primitives::swar_bad_alnum_and_token_name_reject_comma_after_hyphen
    run_miri "marbhttp-header-secure/link_cookie_cors_quick" --no-default-features --features alloc,proto-h2-h3,crypto,extensions,pool -p marbhttp-header-secure --test integration -- \
        header_map_and_sfv::link_cookie_cors_nostd::rfc8288_link_nostd_parse_encode_roundtrip_and_non_ascii_reject \
        header_map_and_sfv::link_header_map_parity::rfc8288_link_typed_header_integration \
        header_map_and_sfv::link_cookie_cors_nostd::cookie_nostd_builders_and_get_lookup \
        header_map_and_sfv::link_header_map_parity::cors_policy_expose_headers_apply_to_headers_and_large_allowlist \
        header_map_and_sfv::link_header_map_parity::core_typed_headers_and_credentials_encode_roundtrips
    run_miri "marbhttp-header-secure/compact_framing" --no-default-features -p marbhttp-header-secure --test integration -- compact_framing_validator::hop_by_hop_and_protected_target_predicates_nostd
    run_miri "marbhttp-header-secure/cors_forwarded_auth" --no-default-features --features extensions -p marbhttp-header-secure --test integration -- \
        cors_forwarded_auth::cors_origin_and_all_access_control_headers \
        cors_forwarded_auth::forwarded_cidr_primitives_and_multi_header_resolution
    run_miri "marbhttp-header-secure/cors_pna_vary_alloc" --no-default-features --features alloc,proto-h2-h3,extensions -p marbhttp-header-secure --test integration -- \
        cors_forwarded_auth::cors_private_network_access_preflight_policy_and_compiled \
        cors_forwarded_auth::cors_pna_header_emission_and_canonical_vary_merging \
        cors_forwarded_auth::forwarded_multi_header_resolution_from_header_map_get_all
    run_miri "marbhttp-header-secure/browser_sec_and_cors" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        browser_sec_and_cors::browser_security_headers_round_trip_and_errors \
        browser_sec_and_cors::fetch_metadata_csrf_resource_isolation_policy \
        browser_sec_and_cors::cors_policy_actual_and_preflight_evaluation
    run_miri "marbhttp-header-secure/coverage_and_contracts_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        coverage_and_contracts::base64_url_nopad_and_csp_token_boundaries \
        coverage_and_contracts::cidr_ipv4_ipv6_and_ip_cidr_methods \
        coverage_and_contracts::untested_error_variants_altsvc_digest_trace_context
    run_miri "marbhttp-header-secure/parity_codecs_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        parity_codecs::redirect_origin_classification_and_downgrade_no_std \
        parity_codecs::rfc9213_cdn_cache_control_and_rfc9211_cache_status_no_std \
        parity_codecs::w3c_baggage_parse_validate_and_encode_no_std
    run_miri "marbhttp-header-secure/hardening_perf_rfcs_quick" --no-default-features --features proto-h2-h3,crypto,extensions -p marbhttp-header-secure --test integration -- \
        hardening_perf_rfcs::http_sig_rfc9421_parse_encode_and_signature_base \
        hardening_perf_rfcs::http_sig_rejects_crlf_injection_in_resolved_values \
        hardening_perf_rfcs::rfc9842_compression_dictionary_headers \
        hardening_perf_rfcs::early_data_header_parse_encode_and_typed_header \
        hardening_perf_rfcs::early_data_policy_rfc8470_semantics_and_425_helpers \
        transcode::transcode_csp_redirect_compression_client_cert_base64
    run_miri "marbhttp-header-secure/uri_cookie_sink" --no-default-features --features alloc,proto-h2-h3,extensions -p marbhttp-header-secure --test integration -- uri_cookie_sink::uri_percent_decode_fast_and_slow_paths
    run_miri "marbhttp-body/body_trait" --no-default-features -p marbhttp-body --test integration -- body_trait::
    run_miri "marbhttp-body/chunked_quick" --no-default-features -p marbhttp-body --test integration -- chunked::chunked_long_hex_overhead_and_short_trailer_guards::chunked_long_hex_varied_sizes_and_split_reads
    run_miri "marbhttp-body/competitor_parity_quick" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --test integration -- \
        competitor_parity::content_encoding_token_parsing_no_std
    run_miri "marbhttp-body/gzip_zstd_brotli_quick" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --test integration -- \
        gzip_zstd_brotli::alloc_tests::gzip_header_metadata_roundtrip_all_fields_and_1byte_streaming \
        gzip_zstd_brotli::alloc_tests::zstd_encoder_all_levels_payload_types_and_chunked_streaming \
        gzip_zstd_brotli::alloc_tests::zstd_encoder_content_size_sync_flush_reset_and_stacked \
        gzip_zstd_brotli::alloc_tests::brotli_encoder_all_levels_window_bounds_trailing_and_stacked \
        gzip_zstd_brotli::alloc_tests::zstd_and_brotli_encoder_o1_table_buckets_and_levels
    run_miri "marbhttp-body/multipart_quick" --no-default-features -p marbhttp-body --test integration -- multipart::form_data_roundtrip_and_arbitrary_splits
    run_miri "marbhttp-body/sse_form_quick" --no-default-features -p marbhttp-body --test integration -- \
        sse_form::form_decoder_whatwg_strict_lenient_caps_iter_and_encoder_roundtrip \
        sse_form::sse_decoder_encoder_whatwg_limits_atomicity_and_hash_derives
    run_miri "marbhttp-body/streaming_codecs_quick" --no-default-features -p marbhttp-body --test integration -- \
        streaming_codecs::crc32_adler32_identity_codec_and_decompression_guard_no_std \
        streaming_codecs::ndjson_and_json_seq_no_std_streaming_bom_and_all_errors
    run_miri "marbhttp-body/streaming_codecs_alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --test integration -- \
        streaming_codecs::crc32_adler32_identity_codec_and_decompression_guard_no_std \
        streaming_codecs::alloc_tests::deflate_zlib_gzip_reference_vectors_headers_trailing_and_zero_out_slice \
        streaming_codecs::alloc_tests::gzip_bombs_header_dos_multimember_and_codec_body_trailers_and_trailing \
        streaming_codecs::alloc_tests::multipart_constraints_256_rules_and_body_builder_roundtrips \
        streaming_codecs::alloc_tests::streaming_encoders_all_levels_dynamic_huffman_stored_fallback_and_crc32_lengths
    run_miri "marbhttp-body/streaming_codecs_std" -p marbhttp-body --test integration -- \
        streaming_codecs::std_tests::form_sse_and_ndjson_std_reader_writer_roundtrips \
        streaming_codecs::std_tests::codec_reader_writer_bombs_stalled_cap_multimember_and_trailing_bytes
    run_miri "marbhttp-body/zstd_conformance_quick" --no-default-features -p marbhttp-body --test integration -- \
        zstd_conformance::zstd_content_encoding_and_defaults_no_std
    run_miri "marbhttp-body/zstd_conformance_alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --test integration -- \
        zstd_conformance::zstd_content_encoding_and_defaults_no_std \
        zstd_conformance::alloc_zstd_tests::raw_rle_skippable_multiframe_and_1byte_streaming \
        zstd_conformance::alloc_zstd_tests::prealloc_window_rejection_dict_rejection_checksum_trailing_eof_and_latching
    run_miri "marbhttp-body/digest_quick" --no-default-features -p marbhttp-body --test integration -- \
        digest::sha256_fips_180_4_vectors_and_streaming \
        digest::sha512_fips_180_4_vectors_and_streaming \
        digest::rfc9530_sfv_formatting_and_want_negotiation_no_std
    run_miri "marbhttp-body/zstd_dict_quick" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --test integration -- \
        zstd_dict::zstd_raw_dictionary_roundtrip_compression_and_reset \
        zstd_dict::zstd_dictionary_bounds_and_validation_errors
    run_miri "marbhttp-body/std_body_trait" -p marbhttp-body --test integration -- body_trait::
    run_miri "marbhttp-body-secure/body_trait" --no-default-features -p marbhttp-body-secure --test integration -- body_trait::
    run_miri "marbhttp-body-secure/decompression_policy_quick" -p marbhttp-body-secure --test integration -- \
        decompression_policy::allowed_encodings_bitmask_and_defaults_no_std \
        decompression_policy::secure_decompression_allowlist_and_gzip_header_cap_alloc
    run_miri "marbhttp-body-secure/digest_verify_quick" --no-default-features -p marbhttp-body-secure --test integration -- \
        digest_verify::constant_time_eq_and_verifier_no_std \
        digest_verify::verify_digest_body_streaming_pass_tamper_and_accessors_no_std \
        digest_verify::verify_digest_body_inner_error_latches_stream_aborted_no_std
    run_miri "marbhttp-body-secure/chunked_quick" --no-default-features -p marbhttp-body-secure --test integration -- chunked::rfc9110_trailer_header_parsing_and_inbound_chunked_allowlisting
    run_miri "marbhttp-body-secure/competitor_parity_quick" -p marbhttp-body-secure --test integration -- \
        competitor_parity::secure_multipart_body_builder_send_and_policy_enforcement \
        competitor_parity::secure_decompression_stacked_encoding_and_bomb_rejection
    run_miri "marbhttp-body-secure/multipart_quick" --no-default-features -p marbhttp-body-secure --test integration -- \
        multipart::secure_multipart_defaults_policies_config_and_encoder_roundtrip \
        multipart::secure_multipart_cd_utf8_rules_random_bytes_and_packing
    run_miri "marbhttp-body-secure/multipart_constraints_alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body-secure --test integration -- \
        multipart::alloc_secure_multipart_collect_constraints_and_content_range
    run_miri "marbhttp-body-secure/multipart_constraints_std" -p marbhttp-body-secure --test integration -- \
        multipart::std_secure_multipart_reader_writer_random_boundary_and_constraints
    run_miri "marbhttp-body-secure/sse_form_quick" --no-default-features -p marbhttp-body-secure --test integration -- \
        sse_form::secure_form_decoder_encoder_policy_precedence_and_packing \
        sse_form::secure_sse_decoder_encoder_policy_limits_and_atomicity
    run_miri "marbhttp-body-secure/streaming_secure_quick" --no-default-features -p marbhttp-body-secure --test integration -- \
        streaming_secure::compiled_allowlist_small_slice_fast_path_and_secure_sse_retry \
        streaming_secure::secure_ndjson_config_defaults_and_utf8_enforcement \
        streaming_secure::body_timeout_guard_and_timeout_body_no_std_and_clock_reads
    run_miri "marbhttp-body-secure/streaming_secure_alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body-secure --test integration -- \
        streaming_secure::compiled_allowlist_small_slice_fast_path_and_secure_sse_retry \
        streaming_secure::secure_ndjson_config_defaults_and_utf8_enforcement \
        streaming_secure::body_timeout_guard_and_timeout_body_no_std_and_clock_reads \
        streaming_secure::secure_multipart_body_builder_reexport_works
    run_miri "marbhttp-body-secure/streaming_secure_std" -p marbhttp-body-secure --test integration -- \
        streaming_secure::std_secure_tests::secure_writers_ndjson_decompression_caps_and_std_timeout_body
    run_miri "marbhttp-body-secure/std_body_trait" -p marbhttp-body-secure --test integration -- body_trait::
    run_miri "marbhttp-h2/sched" --no-default-features -p marbhttp-h2 --test suite -- sched::
    run_miri "marbhttp-h2/conn_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        conn::inbound_2xx_connect_cl_outbound_secure_config_and_bdp_clamp \
        conn::extended_connect_capsule_send_feed_and_reset_cleanup \
        conn::goaway_aborted_streams_and_active_streams_iterator \
        conn::priority_update_field_cap_and_self_dependency_scopes
    run_miri "marbhttp-h2/webtransport_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        webtransport::wt_handshake_subprotocols_and_origin_validation \
        webtransport::wt_session_multiplexing_flow_control_and_anti_dos_over_h2 \
        webtransport::h2_webtransport_settings_negotiation_and_e2e_capsule_routing
    run_miri "marbhttp-h2/capsule_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        capsule::capsule_half_closed_local_eof_complete_and_split
    run_miri "marbhttp-h2/extensions_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        extensions::extension_frame_register_unregister_dispatch_and_send_validation
    run_miri "marbhttp-h2/lifecycle_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        lifecycle::ping_strike_enforcement_active_stream_and_goaway_debug_data
    run_miri "marbhttp-h2/api_gaps_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        api_gaps::split_push_promise_with_continuation_hpack_sync
    run_miri "marbhttp-h2/hpack_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        hpack::dynamic_table_set_max_size_and_decoder_protocol_max_table_size \
        hpack::hpack_decode_mixed_literal_before_dynamic_indexed \
        hpack::hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates \
        hpack::hpack_encoder_dynamic_table_reset_clears_miss_and_cache_state \
        hpack::hpack_inline_provenance_poisoning_blocked_across_static_and_large_blocks \
        hpack::hpack_large_varied_outbound_block_vec_fallback \
        hpack::hpack_opt4_connection_size_and_heap_direct_cache_invariants \
        hpack::hpack_stale_lazy_flags_reset_across_all_decode_paths \
        hpack::hpack_tx_pending_wraparound_clears_real_table_and_rolls_back_atomically \
        hpack::sensitive_headers_never_cached_and_tail_provenance_and_dyn_bloom
    run_miri "marbhttp-h2/hardening_and_rfc_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        hardening_and_rfc::hpack_two_varying_headers_cache_roundtrip_and_path_two_hit_admission \
        hardening_and_rfc::streaming_continuation_compressed_wire_budget_and_split_large_literal
    run_miri "marbhttp-h2/h2c_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        h2c::static_table_single_rodata_buffer_and_fused_h2c_settings
    run_miri "marbhttp-h2/suite_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        rfc7541_c1_to_c6_vectors_and_huffman_limits \
        rfc7838_altsvc_and_rfc8336_origin_frame_codec \
        rfc7838_altsvc_and_rfc8336_origin_conn_apis_and_flood_guards
    run_miri "marbhttp-h2/server_push_quick" --no-default-features -p marbhttp-h2 --test suite -- \
        server_push::server_push_disabled_by_default_for_security \
        server_push::server_push_full_e2e_get_head_info_data_trailers
    run_miri "marbhttp-h3/qpack_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        qpack::qpack_security::p0_provenance_lane_overflow_17_to_24_headers_all_fast_paths \
        qpack::qpack_security::qpack_cache_detects_single_byte_diff_beyond_byte_40 \
        qpack::qpack_security::qpack_decode_inline_spill_preserves_validation_provenance \
        qpack::qpack_security::qpack_multi_slot_alternating_dyn_cache_and_invalidation \
        qpack::qpack_security::qpack_ric_nonzero_rejects_crlf_in_literal_method_and_scheme \
        qpack::qpack_security::qpack_single_pass_encoder_transactional_rollback_and_post_base_roundtrip \
        qpack::security::p0_dyn_name_ref_literal_rejects_smuggled_values_and_path \
        qpack::security::p1b_encoder_backpressure_prevents_unflushed_dynamic_references
    run_miri "marbhttp-h3/conn_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        conn::api_parity::settings_supports_64_unknown_entries_and_rejects_duplicates_and_overflow \
        conn::api_parity::quic_lifecycle_rejects_packet_number_above_max_varint \
        conn::api_parity::public_sans_io_priority_scheduler_rfc9218_ordering_blocking_and_reprioritize \
        conn::api_parity::opt_in_extension_frames_control_request_push_and_reserved_rejection \
        conn::api_parity::goaway_stream_disposition_and_error_retryability_helpers
    run_miri "marbhttp-h3/ext_uni_qlog_stats_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        ext_uni_qlog_stats::extension_uni_stream_registration_validation_and_conn_delivery \
        ext_uni_qlog_stats::connection_stats_and_qlog_observer_end_to_end
    run_miri "marbhttp-h3/perf_and_compaction_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        perf_and_compaction::frame_header_encode_into_slice_parity_and_bounds \
        perf_and_compaction::stream_registry_64_concurrent_streams_parity
    run_miri "marbhttp-h3/transport_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        transport::invalid_response_headers_with_priority_do_not_mutate_stream_priority \
        transport::stream_registry_slow_displaced_and_method_table_lru_and_out_stream_bounded_id_set \
        transport::driver_send_and_receive_extension_frames_control_and_request \
        transport::webtransport_driver_typed_helpers_reject_non_session_and_critical_streams
    run_miri "marbhttp-h3/push_wt_capsules_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        push_wt_capsules::priority_origin::outbound_webtransport_uni_bidi_streams_and_capsules_roundtrip \
        push_wt_capsules::push_wt::push_promise_lifecycle_validation_and_error_guards \
        push_wt_capsules::security_dos_and_uni_isolation::wt_draft15_settings_protocol_capsules_and_flow_control \
        push_wt_capsules::security_dos_and_uni_isolation::webtransport_request_validation_and_origin_policy \
        push_wt_capsules::security_dos_and_uni_isolation::webtransport_typed_driver_helpers
    run_miri "marbhttp-h3/masque_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        masque::masque_datagram_context_id_roundtrip_and_h3_composition \
        masque::masque_connect_ip_capsules_ipv4_ipv6_roundtrip_and_validation \
        masque::masque_end_to_end_connect_udp_and_connect_ip_over_h3_connection \
        masque::masque_proxy_status_codec_and_error_mapping
    run_miri "marbhttp-h3/conformance_and_parity_quick" --no-default-features -p marbhttp-h3 --test integration -- \
        conformance_and_parity::qpack_two_hit_admission_prevents_rotating_header_thrashing \
        conformance_and_parity::masque_rfc9484_address_request_zero_and_route_overlap_and_dot_segments \
        conformance_and_parity::generic_rfc9297_capsule_vs_webtransport_capsule_separation
    # Pure-Rust sans-IO quinn-proto adapter tests (no ring/BoringSSL FFI or OS sockets).
    # Note: `quinn-proto-ring`, `quinn` (rustls-ring + tokio UDP sockets), and `tokio-quiche`
    # (BoringSSL C/asm FFI) cannot execute under Miri due to foreign crypto/socket syscalls;
    # they are verified via native cargo test + clippy gates in pre-push and run_security_verify.sh.
    run_miri "marbhttp-h3/quinn_proto_quick" -p marbhttp-h3 --features quinn-proto --test integration -- \
        transport::quinn_proto_integration::quinn_proto_set_stream_priority_maps_urgency \
        transport::quinn_proto_integration::quinn_proto_gso_and_gro_helpers
    # Pure in-memory bench/tests/* targets (socket-bound httpbin_mh_smoke/httpbin_mh_parity are excluded under Miri isolation).
    run_miri "bench/rattle_differential_quick" -p bench --test rattle_differential -- \
        rattle_models_all_crates_loaded_from_source \
        diff_anti_smuggling_vs_marbhttp_header
fi

if [ "$MODE" = "full" ] || [ "$MODE" = "check-targets" ]; then
    # Cover all marbhttp-header and marbhttp-header-secure no_std, alloc, and std integration suites dynamically,
    # skipping only the two large-buffer/length-sweep tests that are prohibitively slow under Miri.
    run_miri "marbhttp-header/no_std" --no-default-features -p marbhttp-header --lib --tests -- \
        --skip fused_simd_large_head_over_256kib_regression \
        --skip simd_length_sweep_byte_pairs_and_tier_parity
    run_miri "marbhttp-header/simd_tier_override" --no-default-features --features simd-tier-override -p marbhttp-header --test integration -- \
        simd_parity::simd_tier_parity_uri_and_range_boundaries \
        simd_parity::underscore_headers_strict_rejected_and_lenient_accepted_all_positions
    run_miri "marbhttp-header/alloc" --no-default-features --features alloc -p marbhttp-header --lib --tests -- \
        --skip fused_simd_large_head_over_256kib_regression \
        --skip simd_length_sweep_byte_pairs_and_tier_parity
    run_miri "marbhttp-header/std" -p marbhttp-header --lib --tests -- \
        --skip fused_simd_large_head_over_256kib_regression \
        --skip simd_length_sweep_byte_pairs_and_tier_parity
    run_miri "marbhttp-header-secure" --no-default-features -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-header-secure/alloc" --no-default-features --features alloc -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-header-secure/std" -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-body" --no-default-features -p marbhttp-body --lib --tests
    run_miri "marbhttp-body/alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body --lib --tests
    run_miri "marbhttp-body/std" -p marbhttp-body --lib --tests
    run_miri "marbhttp-body-secure" --no-default-features -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-body-secure/alloc" --no-default-features --features alloc,deflate,brotli,zstd -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-body-secure/std" -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-h2" --no-default-features -p marbhttp-h2 --lib --tests
    run_miri "marbhttp-h2/alloc" --no-default-features --features alloc -p marbhttp-h2 --lib --tests
    run_miri "marbhttp-h2/std" -p marbhttp-h2 --lib --tests
    run_miri "marbhttp-h3" --no-default-features -p marbhttp-h3 --lib --tests
    run_miri "marbhttp-h3/alloc" --no-default-features --features alloc -p marbhttp-h3 --lib --tests
    run_miri "marbhttp-h3/std" -p marbhttp-h3 --lib --tests
    # Pure-Rust sans-IO quinn-proto adapter tests (`quinn-proto-ring`, `quinn`, `tokio-quiche` excluded due to C/asm FFI & OS sockets).
    run_miri "marbhttp-h3/quinn_proto" -p marbhttp-h3 --features quinn-proto --test integration -- \
        transport::quinn_proto_integration::
    # Pure in-memory bench/tests/* differential target (socket-bound httpbin_mh_* integration tests excluded under Miri).
    run_miri "bench/rattle_differential" -p bench --test rattle_differential
fi

if [ "$MODE" = "check-targets" ]; then
    printf '[miri] OK: %d test(s) matched across all Miri targets (mode=check-targets).\n' "$TOTAL_PASSED"
else
    printf '[miri] OK: %d test(s) passed under Miri (mode=%s).\n' "$TOTAL_PASSED" "$MODE"
fi
