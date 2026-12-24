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

# Test 2: C and Rust harness sources exist and cover codec + frame benchmarks
for harness in ls-hpack/bench.c nghttp2/bench.c h2o/bench.c ls-qpack/bench.c nghttp3/bench.c; do
    if [[ ! -f "${SCRIPT_DIR}/${harness}" ]]; then
        fail "missing expected C harness: ${harness}"
    fi
    if ! grep -q 'bench_run_codec_suite_loaded' "${SCRIPT_DIR}/${harness}"; then
        fail "C harness ${harness} must use shared bench_run_codec_suite_loaded helper"
    fi
    pass "C harness uses shared runner: ${harness}"
done

for harness in nghttp2/bench.c h2o/bench.c nghttp3/bench.c; do
    if ! grep -q 'bench_run_named_payload_loaded' "${SCRIPT_DIR}/${harness}"; then
        fail "C harness ${harness} must benchmark frame payload via bench_run_named_payload_loaded"
    fi
    pass "C harness includes frame benchmark: ${harness}"
done

if grep -qE 'bench_run_(named_payload|codec_suite)\s*\(' "${SCRIPT_DIR}/common/bench_common.h"; then
    fail "bench_common.h must not retain dead bench_run_named_payload or bench_run_codec_suite wrappers"
fi
if ! grep -q 'bench_parse_kv_headers' "${SCRIPT_DIR}/common/bench_common.h"; then
    fail "bench_common.h must provide bench_parse_kv_headers helper"
fi
pass "bench_common.h removes dead wrappers and provides bench_parse_kv_headers"

for harness in nghttp2/bench.c ls-hpack/bench.c h2o/bench.c hyperium-h2/src/main.rs; do
    if ! grep -q 'h2-encode' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must benchmark h2-encode HPACK encoding payloads"
    fi
done
for harness in nghttp3/bench.c ls-qpack/bench.c quiche/src/main.rs hyperium-h3/src/main.rs; do
    if ! grep -q 'h3-encode' "${SCRIPT_DIR}/${harness}"; then
        fail "H3 harness ${harness} must benchmark h3-encode QPACK encoding payloads"
    fi
done
for harness in h2o/bench.c hyperium-h2/src/main.rs; do
    if ! grep -q 'frame_header_decode' "${SCRIPT_DIR}/${harness}"; then
        fail "H2 harness ${harness} must benchmark 9-byte frame_header_decode"
    fi
done
if ! grep -q 'quic_initial_header_decode' "${SCRIPT_DIR}/quiche/src/main.rs" || ! grep -q 'quic_short_header_decode' "${SCRIPT_DIR}/quiche/src/main.rs"; then
    fail "quiche harness must benchmark quic_initial_header_decode and quic_short_header_decode"
fi
pass "H2/H3 harnesses cover encode, frame header, and QUIC header rows"

for comp in quiche hyperium-h3 hyperium-h2; do
    if [[ ! -f "${SCRIPT_DIR}/${comp}/Cargo.toml" || ! -f "${SCRIPT_DIR}/${comp}/src/main.rs" ]]; then
        fail "missing standalone Rust harness files for ${comp}"
    fi
    pass "Rust standalone harness present: ${comp}"
done

CC_BIN="$(detect_c_compiler)"
if [[ -n "${CC_BIN}" ]]; then
    "${CC_BIN}" -fsyntax-only -Wall -Wextra -x c "${SCRIPT_DIR}/common/bench_common.h"
    pass "bench_common.h passes ${CC_BIN} -fsyntax-only -Wall -Wextra"
fi

# Test 2b: convert_marb_proto_json uses exact manifest wire_bytes (no float approximation)
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT
cat > "${tmp_dir}/manifest.tsv" <<'EOF'
kind	name	filename	wire_bytes	expected_count
h3-frame	marb-h3-frame-data-large	h3_frame_data_large.bin	65780	7
EOF
cat > "${tmp_dir}/h3.json" <<'EOF'
{"suite":"h3bench","results":[{"key":"marb-h3-frame-data-large","payload_bytes":65780,"ns_per_iter":46.4,"gib_s":1319.26,"role":"candidate"},{"key":"quic_varint_decode","payload_bytes":4,"ns_per_iter":4.3,"gib_s":0.87,"role":"candidate"}]}
EOF
convert_marb_proto_json "h3" "marb-h3" "${tmp_dir}/h3.json" "${tmp_dir}/manifest.tsv" "${tmp_dir}/out.tsv"
if ! grep -q $'^h3\tmarb-h3-frame-data-large\tmarb-h3\t65780\t' "${tmp_dir}/out.tsv"; then
    fail "convert_marb_proto_json did not preserve exact manifest wire_bytes 65780"
fi
if ! grep -q $'^h3\tquic_varint_decode\tmarb-h3\t4\t' "${tmp_dir}/out.tsv"; then
    fail "convert_marb_proto_json did not fall back to exact JSON payload_bytes 4"
fi
pass "convert_marb_proto_json preserves exact wire_bytes from manifest and JSON"

# Test 2c: run_h2_h3.sh builds marb h2bench/h3bench with -C target-cpu=native parity
if ! grep -q 'target-cpu=native' "${SCRIPT_DIR}/run_h2_h3.sh"; then
    fail "run_h2_h3.sh must compile marb baselines with -C target-cpu=native"
fi
pass "run_h2_h3.sh compiles marb baselines with -C target-cpu=native"

# Test 2d: skip_h2_h3 emits well-formed 8-column skipped TSV rows
skip_h2_h3 "h3" "quiche" "offline_cache_missing" "test skip" "${tmp_dir}/skip.tsv" 2>/dev/null
if ! grep -q $'^h3\tmarb-h3-frame-data-large\tquiche\t0\t0.000\t0.0000\t0.0000\tskipped:offline_cache_missing$' "${tmp_dir}/skip.tsv"; then
    fail "skip_h2_h3 did not emit expected skipped TSV row"
fi
pass "skip_h2_h3 emits structured skipped TSV rows"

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
