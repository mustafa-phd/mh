#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helper functions from run_all.sh without executing main()
# shellcheck source=bench/competitors_ext/run_all.sh
source "${SCRIPT_DIR}/run_all.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

pass_count=0

pass() {
    echo "[PASS] $1"
    pass_count=$((pass_count + 1))
}

fail() {
    echo "[FAIL] $1" >&2
    exit 1
}

# Test 1: sources.json has a valid 64-hex sha256 pinned for llhttp
ll_spec="$(load_llhttp_source_spec "${SCRIPT_DIR}/sources.json")"
IFS=$'\t' read -r ll_url ll_ref ll_sha256 <<< "${ll_spec}"
if [[ -z "${ll_url}" || -z "${ll_ref}" || ! "${ll_sha256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    fail "sources.json missing valid url/ref/sha256 for llhttp (got url='${ll_url}' ref='${ll_ref}' sha256='${ll_sha256}')"
fi
pass "sources.json pins valid 64-hex sha256 for llhttp (${ll_ref})"

# Test 1b: sources.json missing sha256 fails closed
BAD_SOURCES="${TMP_ROOT}/bad_sources.json"
cat > "${BAD_SOURCES}" <<'JSON'
{"competitors":[{"name":"llhttp","url":"https://example.invalid/llhttp.tar.gz","ref":"release/v9.5.0"}]}
JSON
set +e
err_out="$(load_llhttp_source_spec "${BAD_SOURCES}" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "sources.json without sha256 was unexpectedly accepted"
fi
pass "sources.json missing sha256 fails closed"

# Build a mock llhttp tarball offline
MOCK_SRC="${TMP_ROOT}/mock_src"
mkdir -p "${MOCK_SRC}/llhttp-release-v9.5.0/src" "${MOCK_SRC}/llhttp-release-v9.5.0/include"
printf '/* mock llhttp */\n' > "${MOCK_SRC}/llhttp-release-v9.5.0/src/llhttp.c"
printf '/* mock header */\n' > "${MOCK_SRC}/llhttp-release-v9.5.0/include/llhttp.h"

VALID_TAR="${TMP_ROOT}/llhttp-valid.tar.gz"
tar -czf "${VALID_TAR}" -C "${MOCK_SRC}" llhttp-release-v9.5.0

if command -v sha256sum >/dev/null 2>&1; then
    VALID_SHA256="$(sha256sum "${VALID_TAR}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
    VALID_SHA256="$(shasum -a 256 "${VALID_TAR}" | awk '{print tolower($1)}')"
else
    fail "neither sha256sum nor shasum found in PATH"
fi

# Test 2: Valid archive with matching SHA-256 extracts cleanly
DEST_OK="${TMP_ROOT}/dest_ok"
extract_llhttp_tarball "${VALID_TAR}" "${VALID_SHA256}" "${DEST_OK}" "release/v9.5.0"
if [[ ! -f "${DEST_OK}/src/llhttp.c" ]] || [[ ! -f "${DEST_OK}/.pinned_ref" ]]; then
    fail "expected valid archive to extract into ${DEST_OK}"
fi
if [[ "$(cat "${DEST_OK}/.pinned_ref")" != "release/v9.5.0:${VALID_SHA256}" ]]; then
    fail "unexpected .pinned_ref content: $(cat "${DEST_OK}/.pinned_ref")"
fi
pass "valid archive with matching SHA-256 extracts cleanly"

# Test 3: Tampered archive is rejected BEFORE extraction
TAMPERED_TAR="${TMP_ROOT}/llhttp-tampered.tar.gz"
cp "${VALID_TAR}" "${TAMPERED_TAR}"
printf '\x00' >> "${TAMPERED_TAR}"

DEST_BAD="${TMP_ROOT}/dest_bad"
set +e
err_out="$(extract_llhttp_tarball "${TAMPERED_TAR}" "${VALID_SHA256}" "${DEST_BAD}" "release/v9.5.0" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "tampered archive was unexpectedly accepted"
fi
if [[ -e "${DEST_BAD}" ]]; then
    fail "tampered archive must not create or populate destination directory ${DEST_BAD}"
fi
if [[ "${err_out}" != *"SHA-256 mismatch"* ]]; then
    fail "expected clear SHA-256 mismatch error message, got: ${err_out}"
fi
pass "tampered archive rejected before extraction with clear error"

# Test 4: Missing/empty SHA-256 fails closed BEFORE extraction
DEST_MISSING="${TMP_ROOT}/dest_missing"
set +e
err_out="$(extract_llhttp_tarball "${VALID_TAR}" "" "${DEST_MISSING}" "release/v9.5.0" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "empty SHA-256 was unexpectedly accepted"
fi
if [[ -e "${DEST_MISSING}" ]]; then
    fail "missing SHA-256 must not create destination directory ${DEST_MISSING}"
fi
if [[ "${err_out}" != *"missing"* ]]; then
    fail "expected clear missing-digest error message, got: ${err_out}"
fi
pass "missing SHA-256 rejected before extraction"

# Test 5: Malformed SHA-256 fails closed BEFORE extraction
DEST_MALFORMED="${TMP_ROOT}/dest_malformed"
set +e
err_out="$(extract_llhttp_tarball "${VALID_TAR}" "not-a-valid-sha256" "${DEST_MALFORMED}" "release/v9.5.0" 2>&1)"
rc=$?
set -e
if [[ ${rc} -eq 0 ]]; then
    fail "malformed SHA-256 was unexpectedly accepted"
fi
if [[ -e "${DEST_MALFORMED}" ]]; then
    fail "malformed SHA-256 must not create destination directory ${DEST_MALFORMED}"
fi
pass "malformed SHA-256 rejected before extraction"

echo "All ${pass_count} llhttp SHA-256 offline tests passed."
