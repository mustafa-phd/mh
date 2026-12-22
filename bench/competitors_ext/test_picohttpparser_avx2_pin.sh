#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helper functions from run_all.sh without executing main()
# shellcheck source=bench/competitors_ext/run_all.sh
source "${SCRIPT_DIR}/run_all.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

EXPECTED_AVX2_REF="a5a7cb7f3bb84ddc4c9bcb3be5a3526701ba7710"
EXPECTED_AVX2_URL="https://github.com/vkrasnov/picohttpparser.git"

pass_count=0

pass() {
    echo "[PASS] $1"
    pass_count=$((pass_count + 1))
}

fail() {
    echo "[FAIL] $1" >&2
    exit 1
}

# Test 1: sources.json pins picohttpparser-avx2 to the expected refs/heads/avx2 commit
avx2_spec="$(load_git_source_spec "picohttpparser-avx2" "${SCRIPT_DIR}/sources.json")"
IFS=$'\t' read -r avx2_url avx2_ref <<< "${avx2_spec}"
if [[ "${avx2_url}" != "${EXPECTED_AVX2_URL}" || "${avx2_ref}" != "${EXPECTED_AVX2_REF}" ]]; then
    fail "sources.json mismatch for picohttpparser-avx2: got url='${avx2_url}' ref='${avx2_ref}', expected url='${EXPECTED_AVX2_URL}' ref='${EXPECTED_AVX2_REF}'"
fi
pass "sources.json pins picohttpparser-avx2 to ${EXPECTED_AVX2_REF}"

# Test 2: load_git_source_spec fails closed when entry is missing or incomplete
BAD_SOURCES="${TMP_ROOT}/bad_sources.json"
cat > "${BAD_SOURCES}" <<'JSON'
{"competitors":[{"name":"picohttpparser-avx2","url":"https://example.invalid/repo.git"}]}
JSON
set +e
err_out="$(load_git_source_spec "picohttpparser-avx2" "${BAD_SOURCES}" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "sources.json missing ref was unexpectedly accepted"
fi
pass "load_git_source_spec rejects entry missing ref"

set +e
err_out="$(load_git_source_spec "nonexistent-competitor" "${SCRIPT_DIR}/sources.json" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "missing competitor entry was unexpectedly accepted"
fi
pass "load_git_source_spec rejects unknown competitor name"

# Test 3: verify_picohttpparser_avx2_source rejects missing file
set +e
err_out="$(verify_picohttpparser_avx2_source "${TMP_ROOT}/does_not_exist.c" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "missing source file was unexpectedly accepted"
fi
pass "verify_picohttpparser_avx2_source rejects missing file"

# Test 4: verify_picohttpparser_avx2_source rejects scalar source (no __AVX2__ or _mm256_)
SCALAR_SRC="${TMP_ROOT}/scalar.c"
cat > "${SCALAR_SRC}" <<'C'
#ifdef __SSE4_2__
#include <x86intrin.h>
#endif
int phr_parse_request(void) { return 0; }
C
set +e
err_out="$(verify_picohttpparser_avx2_source "${SCALAR_SRC}" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "scalar source without __AVX2__ or _mm256_ was unexpectedly accepted"
fi
pass "verify_picohttpparser_avx2_source rejects scalar source"

# Test 5: verify_picohttpparser_avx2_source rejects source with __AVX2__ but no _mm256_
NO_INTRINSICS_SRC="${TMP_ROOT}/no_intrinsics.c"
cat > "${NO_INTRINSICS_SRC}" <<'C'
#ifdef __AVX2__
int phr_parse_request(void) { return 0; }
#endif
C
set +e
err_out="$(verify_picohttpparser_avx2_source "${NO_INTRINSICS_SRC}" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "source without _mm256_ intrinsics was unexpectedly accepted"
fi
pass "verify_picohttpparser_avx2_source rejects source without _mm256_ intrinsics"

# Test 6: verify_picohttpparser_avx2_source rejects source with _mm256_ but no __AVX2__
NO_MACRO_SRC="${TMP_ROOT}/no_macro.c"
cat > "${NO_MACRO_SRC}" <<'C'
#include <immintrin.h>
void scan(const void *p) { (void)_mm256_loadu_si256(p); }
C
set +e
err_out="$(verify_picohttpparser_avx2_source "${NO_MACRO_SRC}" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "source without __AVX2__ guard was unexpectedly accepted"
fi
pass "verify_picohttpparser_avx2_source rejects source without __AVX2__ guard"

# Test 7: verify_picohttpparser_avx2_source accepts mock AVX2 source
AVX2_SRC="${TMP_ROOT}/avx2.c"
cat > "${AVX2_SRC}" <<'C'
#ifdef __AVX2__
#include <immintrin.h>
void scan(const void *p) { (void)_mm256_loadu_si256(p); }
#endif
C
verify_picohttpparser_avx2_source "${AVX2_SRC}"
pass "verify_picohttpparser_avx2_source accepts valid AVX2 source"

# Test 8: compiler_supports_avx2 detects __AVX2__ macro cleanly
MOCK_CC_AVX2="${TMP_ROOT}/cc_avx2.sh"
cat > "${MOCK_CC_AVX2}" <<'SH'
#!/usr/bin/env bash
printf '#define __x86_64__ 1\n#define __AVX2__ 1\n'
SH
chmod +x "${MOCK_CC_AVX2}"
if ! compiler_supports_avx2 "${MOCK_CC_AVX2}"; then
    fail "compiler_supports_avx2 failed to detect __AVX2__"
fi
pass "compiler_supports_avx2 detects __AVX2__ support"

MOCK_CC_NO_AVX2="${TMP_ROOT}/cc_no_avx2.sh"
cat > "${MOCK_CC_NO_AVX2}" <<'SH'
#!/usr/bin/env bash
printf '#define __aarch64__ 1\n'
SH
chmod +x "${MOCK_CC_NO_AVX2}"
if compiler_supports_avx2 "${MOCK_CC_NO_AVX2}"; then
    fail "compiler_supports_avx2 unexpectedly reported AVX2 on non-AVX2 compiler"
fi
pass "compiler_supports_avx2 rejects non-AVX2 compiler"

echo "All ${pass_count} picohttpparser-avx2 pin & verification offline tests passed."
