#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helper functions without executing main()
# shellcheck source=bench/competitors_ext/run_h2_h3.sh
source "${SCRIPT_DIR}/run_h2_h3.sh"

# Test 1: sources.json pins valid 40-hex commit SHAs for all H2 & H3 competitors
EXPECTED_H2=(nghttp2 ls-hpack h2o hyperium-h2)
EXPECTED_H3=(nghttp3 ls-qpack quiche hyperium-h3)

for comp in "${EXPECTED_H2[@]}" "${EXPECTED_H3[@]}"; do
    spec="$(load_git_source_spec "${comp}" "${SCRIPT_DIR}/sources.json")"
    IFS=$'\t' read -r url sha <<< "${spec}"
    if [[ ! "${url}" =~ ^https://github\.com/.+\.git$ ]]; then
        fail "sources.json invalid GitHub URL for ${comp}: '${url}'"
    fi
    if [[ ! "${sha}" =~ ^[0-9a-f]{40}$ ]]; then
        fail "sources.json ref for ${comp} must be a pinned 40-hex commit SHA, got '${sha}'"
    fi
    pass "sources.json pins ${comp} to ${sha:0:12}"
done

# Test 2: C harness sources exist and share bench_run_codec_suite
for harness in ls-hpack/bench.c nghttp2/bench.c ls-qpack/bench.c nghttp3/bench.c; do
    if [[ ! -f "${SCRIPT_DIR}/${harness}" ]]; then
        fail "missing expected C harness: ${harness}"
    fi
    if ! grep -q 'bench_run_codec_suite' "${SCRIPT_DIR}/${harness}"; then
        fail "C harness ${harness} must use shared bench_run_codec_suite helper"
    fi
    pass "C harness uses shared runner: ${harness}"
done

CC_BIN="$(detect_c_compiler)"
if [[ -n "${CC_BIN}" ]]; then
    "${CC_BIN}" -fsyntax-only -Wall -Wextra -x c "${SCRIPT_DIR}/common/bench_common.h"
    pass "bench_common.h passes ${CC_BIN} -fsyntax-only -Wall -Wextra"
fi

# Test 3: run_h2_h3.sh --help exits 0 and advertises required flags
help_out="$(bash "${SCRIPT_DIR}/run_h2_h3.sh" --help)"
for flag in --protocol --only --offline --save-baseline --compare-baseline --max-regression-pct --min-delta-ns --gate-all; do
    if [[ "${help_out}" != *"${flag}"* ]]; then
        fail "run_h2_h3.sh --help missing flag '${flag}'"
    fi
done
pass "run_h2_h3.sh --help documents all CLI flags"

# Test 4: CLI validation fails closed with exit code 2
assert_cmd_fails "unknown flag was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --does-not-exist
pass "run_h2_h3.sh rejects unknown flag"

assert_cmd_fails "invalid --protocol was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --protocol http9
pass "run_h2_h3.sh rejects invalid --protocol"

assert_cmd_fails "unknown --only competitor was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --only nonexistent-h2
pass "run_h2_h3.sh rejects unknown --only competitor"

assert_cmd_fails "missing --compare-baseline value was unexpectedly accepted" bash "${SCRIPT_DIR}/run_h2_h3.sh" --compare-baseline
pass "run_h2_h3.sh rejects --compare-baseline without path"

echo "All ${pass_count} H2/H3 competitor offline tests passed."
