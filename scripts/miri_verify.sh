#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="full"

usage() {
    cat <<'EOF'
Usage: scripts/miri_verify.sh [--quick | --full]

Runs Miri undefined-behavior verification across the marbhttp workspace crates.
Never silently discards errors and fails if any Miri invocation executes 0 tests.

Options:
  --quick   Run expanded scalar/SWAR coverage in marbhttp-header plus representative
            no_std integration suites across the unsafe-free crates (used by pre-push).
  --full    Run expanded scalar/SWAR coverage in marbhttp-header plus full no_std
            test suites across all 5 unsafe-free library crates (default).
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

if ! rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
    printf '[miri] ERROR: nightly toolchain is not installed (run: rustup toolchain install nightly --component miri rust-src)\n' >&2
    exit 1
fi

if ! cargo +nightly miri --version >/dev/null 2>&1; then
    printf '[miri] ERROR: cargo-miri is not installed for nightly (run: rustup component add --toolchain nightly miri rust-src)\n' >&2
    exit 1
fi

TOTAL_PASSED=0

run_miri() {
    label="$1"
    shift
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

run_miri "marbhttp-header/api_symmetry" --no-default-features -p marbhttp-header --test api_symmetry
run_miri "marbhttp-header/content_negotiation_guards" --no-default-features -p marbhttp-header --test content_negotiation_guards

if [ "$MODE" = "quick" ]; then
    run_miri "marbhttp-header-secure/consistency" --no-default-features -p marbhttp-header-secure --test consistency
    run_miri "marbhttp-body/body_trait" --no-default-features -p marbhttp-body --test body_trait
    run_miri "marbhttp-body-secure/body_trait" --no-default-features -p marbhttp-body-secure --test body_trait
    run_miri "marbhttp-h2/sched" --no-default-features -p marbhttp-h2 --test sched
else
    run_miri "marbhttp-header/parsers_uri_resume" --no-default-features -p marbhttp-header --test parsers_uri_resume
    run_miri "marbhttp-header/precondition_caching_guards" --no-default-features -p marbhttp-header --test precondition_caching_guards
    run_miri "marbhttp-header-secure" --no-default-features -p marbhttp-header-secure --lib --tests
    run_miri "marbhttp-body" --no-default-features -p marbhttp-body --lib --tests
    run_miri "marbhttp-body-secure" --no-default-features -p marbhttp-body-secure --lib --tests
    run_miri "marbhttp-h2" --no-default-features -p marbhttp-h2 --lib --tests
    run_miri "marbhttp-h3" --no-default-features -p marbhttp-h3 --lib --tests
fi

printf '[miri] OK: %d test(s) passed under Miri (mode=%s).\n' "$TOTAL_PASSED" "$MODE"
