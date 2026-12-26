#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

DOC_ONLY=0
NO_DEFAULT_FEATURES=0

usage() {
    cat <<'EOF'
Usage: scripts/test_debug_fast.sh [--doc-only] [--no-default-features]

Runs fast local debug verification:
  1. `cargo test --workspace --lib --tests --bins` (unless `--doc-only` is set)
  2. Parallel per-crate `cargo test -p <crate> --doc` across all 6 library crates

Options:
  --doc-only             Only run parallel per-crate doctests across the 6 library crates.
  --no-default-features  Pass `--no-default-features` to each per-crate `--doc` invocation.
  -h, --help             Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --doc-only)
            DOC_ONLY=1
            shift
            ;;
        --no-default-features)
            NO_DEFAULT_FEATURES=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[test_debug_fast] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

CRATES=(
    marbhttp-header
    marbhttp-header-secure
    marbhttp-body
    marbhttp-body-secure
    marbhttp-h2
    marbhttp-h3
)

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/marbhttp_doctest.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

MAIN_PID=""
MAIN_LOG="${TMP_DIR}/workspace_tests.log"
if [ "$DOC_ONLY" -eq 0 ]; then
    if [ "$NO_DEFAULT_FEATURES" -eq 1 ]; then
        (
            cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure
            cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3
        ) >"$MAIN_LOG" 2>&1 &
    else
        (
            cargo test --workspace --lib --tests --bins
        ) >"$MAIN_LOG" 2>&1 &
    fi
    MAIN_PID="$!"
fi

DOC_FLAGS=()
if [ "$NO_DEFAULT_FEATURES" -eq 1 ]; then
    DOC_FLAGS+=(--no-default-features)
fi

PIDS=()
for crate in "${CRATES[@]}"; do
    log="${TMP_DIR}/${crate}.log"
    (
        cargo test "${DOC_FLAGS[@]}" -p "$crate" --doc >"$log" 2>&1
    ) &
    PIDS+=("$!")
done

FAILED=0
if [ -n "$MAIN_PID" ]; then
    if ! wait "$MAIN_PID"; then
        printf '[test_debug_fast] FAILED workspace --lib --tests --bins:\n' >&2
        cat "$MAIN_LOG" >&2
        FAILED=1
    fi
fi

TOTAL_PASSED=0
for i in "${!CRATES[@]}"; do
    crate="${CRATES[$i]}"
    pid="${PIDS[$i]}"
    log="${TMP_DIR}/${crate}.log"
    if ! wait "$pid"; then
        printf '[test_debug_fast] FAILED doctests for %s:\n' "$crate" >&2
        cat "$log" >&2
        FAILED=1
    else
        passed="$(sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' "$log" | awk '{s+=$1} END {print s+0}')"
        TOTAL_PASSED=$((TOTAL_PASSED + passed))
    fi
done

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi

printf '[test_debug_fast] OK: %d doctest(s) passed in parallel across %d crates (no_default_features=%d).\n' "$TOTAL_PASSED" "${#CRATES[@]}" "$NO_DEFAULT_FEATURES"
