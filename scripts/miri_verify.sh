#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="full"

usage() {
    cat <<'EOF'
Usage: scripts/miri_verify.sh [--quick | --full | --check-targets]

Runs Miri undefined-behavior verification across the marbhttp workspace crates.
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

if [ "$MODE" != "check-targets" ]; then
    if ! rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
        printf '[miri] ERROR: nightly toolchain is not installed (run: rustup toolchain install nightly --component miri rust-src)\n' >&2
        exit 1
    fi

    if ! cargo +nightly miri --version >/dev/null 2>&1; then
        printf '[miri] ERROR: cargo-miri is not installed for nightly (run: rustup component add --toolchain nightly miri rust-src)\n' >&2
        exit 1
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
    run_miri "marbhttp-header/suite::$filter" --no-default-features -p marbhttp-header --test suite -- "$filter"
done

run_miri "marbhttp-header/api_symmetry" --no-default-features -p marbhttp-header --test api_and_perf -- api_symmetry
run_miri "marbhttp-header/content_negotiation_guards" --no-default-features -p marbhttp-header --test content_and_preconditions -- content_negotiation

if [ "$MODE" = "quick" ] || [ "$MODE" = "check-targets" ]; then
    run_miri "marbhttp-header-secure/consistency" --no-default-features -p marbhttp-header-secure --test suite -- consistency
    run_miri "marbhttp-header-secure/alloc_header_map" --no-default-features --features alloc -p marbhttp-header-secure --test header_map_and_sfv -- header_map
    run_miri "marbhttp-body/body_trait" --no-default-features -p marbhttp-body --test body_trait
    run_miri "marbhttp-body/chunked_quick" --no-default-features -p marbhttp-body --test chunked -- chunked_long_hex_overhead_and_short_trailer_guards::chunked_long_hex_varied_sizes_and_split_reads
    run_miri "marbhttp-body/multipart_quick" --no-default-features -p marbhttp-body --test multipart -- form_data_roundtrip_and_arbitrary_splits
    run_miri "marbhttp-body/std_body_trait" -p marbhttp-body --test body_trait
    run_miri "marbhttp-body-secure/body_trait" --no-default-features -p marbhttp-body-secure --test body_trait
    run_miri "marbhttp-body-secure/chunked_quick" --no-default-features -p marbhttp-body-secure --test chunked -- rfc9110_trailer_header_parsing_and_inbound_chunked_allowlisting
    run_miri "marbhttp-body-secure/multipart_quick" --no-default-features -p marbhttp-body-secure --test multipart -- secure_multipart_encoder_policy_and_roundtrip
    run_miri "marbhttp-body-secure/std_body_trait" -p marbhttp-body-secure --test body_trait
    run_miri "marbhttp-h2/sched" --no-default-features -p marbhttp-h2 --test sched
    run_miri "marbhttp-h3/qpack_quick" --no-default-features -p marbhttp-h3 --test qpack -- \
        qpack_security::qpack_cache_detects_single_byte_diff_beyond_byte_40 \
        qpack_security::qpack_decode_inline_spill_preserves_validation_provenance \
        qpack_security::qpack_single_pass_encoder_transactional_rollback_and_post_base_roundtrip
    run_miri "marbhttp-h3/conn_quick" --no-default-features -p marbhttp-h3 --test conn -- \
        api_parity::settings_supports_64_unknown_entries_and_rejects_duplicates_and_overflow \
        api_parity::quic_lifecycle_rejects_packet_number_above_max_varint
    run_miri "marbhttp-h3/transport_quick" --no-default-features -p marbhttp-h3 --test transport -- \
        invalid_response_headers_with_priority_do_not_mutate_stream_priority \
        stream_registry_slow_displaced_and_method_table_lru_and_out_stream_bounded_id_set
fi

if [ "$MODE" = "full" ] || [ "$MODE" = "check-targets" ]; then
    for filter in \
        chunk_size_utf8_uninit_bytes_and_uri_suite \
        fragmented_resume_and_index_headers_validation \
        fused_secure_headmeta_and_resume_parity \
        lazy_http_and_uri_matrix_and_helpers \
        public_api_compat_over64_robustness_and_chunked_resume \
        range_cond_multi_value_and_rfc_formatter_parity \
        short_fast_secure_host_forged_count_and_resumable_parity \
        short_methods_non200_reasons_and_secure_host_port_ipv4_parity \
        span_header_slice_rejects_inactive_index \
        span_response_diff_layout_fused_and_iter_lookup \
        span_uninit_slice_apis_diagnostics_and_config \
        uri_and_header_index_integration
    do
        run_miri "marbhttp-header/suite::$filter" --no-default-features -p marbhttp-header --test suite -- "$filter"
    done
    run_miri "marbhttp-header/api_and_perf_parity" --no-default-features -p marbhttp-header --test api_and_perf -- perf_and_api_parity
    run_miri "marbhttp-header/api_and_perf_guards" --no-default-features -p marbhttp-header --test api_and_perf -- perf_guards
    run_miri "marbhttp-header/parsers_uri_resume" --no-default-features -p marbhttp-header --test parsers_uri_resume
    run_miri "marbhttp-header/precondition_caching_guards" --no-default-features -p marbhttp-header --test content_and_preconditions -- precondition_caching
    run_miri "marbhttp-header/alloc" --no-default-features --features alloc -p marbhttp-header --test suite -- uri_and_header_index_integration
    run_miri "marbhttp-header-secure" --no-default-features -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-header-secure/alloc" --no-default-features --features alloc -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-header-secure/std" -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-body" --no-default-features -p marbhttp-body --lib --tests
    run_miri "marbhttp-body/alloc" --no-default-features --features alloc -p marbhttp-body --lib --tests
    run_miri "marbhttp-body/std" -p marbhttp-body --lib --tests
    run_miri "marbhttp-body-secure" --no-default-features -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-body-secure/alloc" --no-default-features --features alloc -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-body-secure/std" -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-h2" --no-default-features -p marbhttp-h2 --lib --tests
    run_miri "marbhttp-h3" --no-default-features -p marbhttp-h3 --lib --tests
fi

if [ "$MODE" = "check-targets" ]; then
    printf '[miri] OK: %d test(s) matched across all Miri targets (mode=check-targets).\n' "$TOTAL_PASSED"
else
    printf '[miri] OK: %d test(s) passed under Miri (mode=%s).\n' "$TOTAL_PASSED" "$MODE"
fi
