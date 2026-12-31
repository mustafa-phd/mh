#!/usr/bin/env bash
# Shared helper functions for bench/competitors_ext/run_*.sh and offline tests.

native_rustflags() {
    local base="${1:-}"
    case " ${base} " in
        *"target-cpu="*|*"target-feature="*)
            printf '%s' "${base}"
            ;;
        *)
            if [[ -n "${base}" ]]; then
                printf '%s -C target-cpu=native' "${base}"
            else
                printf '%s' "-C target-cpu=native"
            fi
            ;;
    esac
}

normalize_sha256() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file_path}" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file_path}" | awk '{print tolower($1)}'
    else
        echo "[error] SHA-256 verification failed: neither 'sha256sum' nor 'shasum' found in PATH" >&2
        return 1
    fi
}

verify_sha256() {
    local file_path="$1" expected_sha256="$2"
    if [[ -z "${expected_sha256}" ]]; then
        echo "[error] SHA-256 verification failed: missing expected sha256 digest for '${file_path}'" >&2
        return 1
    fi
    if [[ ! "${expected_sha256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "[error] SHA-256 verification failed: malformed expected sha256 digest '${expected_sha256}'" >&2
        return 1
    fi
    if [[ ! -f "${file_path}" ]]; then
        echo "[error] SHA-256 verification failed: archive '${file_path}' not found" >&2
        return 1
    fi
    local actual_sha256 expected_lower
    actual_sha256="$(compute_sha256 "${file_path}")" || return 1
    expected_lower="$(normalize_sha256 "${expected_sha256}")"
    if [[ "${actual_sha256}" != "${expected_lower}" ]]; then
        echo "[error] SHA-256 mismatch for '${file_path}': expected ${expected_lower}, got ${actual_sha256}" >&2
        return 1
    fi
}

load_source_spec() {
    local comp_name="$1" fields_csv="$2" sources_file="${3:-${SCRIPT_DIR}/sources.json}"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    [[ -n "${py_bin}" ]] || { echo "[error] 'python3' not found in PATH; cannot read ${sources_file}" >&2; return 1; }
    "${py_bin}" - "${comp_name}" "${fields_csv}" "${sources_file}" <<'PY'
import json, sys
comp_name, fields_csv, path = sys.argv[1:4]
fields = [f for f in fields_csv.split(",") if f]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
for comp in data.get("competitors", []):
    if comp.get("name") == comp_name:
        values = [comp.get(f) or "" for f in fields]
        if not all(values):
            sys.stderr.write(f"[error] {comp_name} entry in {path} is missing required {'/'.join(fields)} fields\n")
            sys.exit(1)
        print("\t".join(values))
        sys.exit(0)
sys.stderr.write(f"[error] {comp_name} entry not found in {path}\n")
sys.exit(1)
PY
}

load_llhttp_source_spec() { load_source_spec "llhttp" "url,ref,sha256" "${1:-${SCRIPT_DIR}/sources.json}"; }
load_git_source_spec() { load_source_spec "$1" "url,ref" "${2:-${SCRIPT_DIR}/sources.json}"; }

verify_picohttpparser_avx2_source() {
    local src_file="$1"
    [[ -f "${src_file}" ]] || { echo "[error] picohttpparser-avx2 verification failed: source file '${src_file}' not found" >&2; return 1; }
    grep -q '__AVX2__' "${src_file}" || { echo "[error] picohttpparser-avx2 verification failed: '${src_file}' does not reference __AVX2__" >&2; return 1; }
    grep -q '_mm256_' "${src_file}" || { echo "[error] picohttpparser-avx2 verification failed: '${src_file}' does not contain _mm256_ intrinsics" >&2; return 1; }
}

compiler_supports_avx2() {
    local defines
    defines="$("$1" -march=native -dM -E - < /dev/null 2>/dev/null)" || return 1
    grep -q '#define __AVX2__' <<< "${defines}"
}

extract_llhttp_tarball() {
    local archive_path="$1" expected_sha256="$2" dest="$3" tag="$4"
    verify_sha256 "${archive_path}" "${expected_sha256}" || return 1
    local expected_lower extract_tmp="${dest}.extract.tmp.$$"
    expected_lower="$(normalize_sha256 "${expected_sha256}")"
    rm -rf "${extract_tmp}"
    mkdir -p "${extract_tmp}" || return 1
    if ! tar -xzf "${archive_path}" -C "${extract_tmp}"; then
        rm -rf "${extract_tmp}"
        echo "[error] failed to extract verified llhttp archive '${archive_path}'" >&2
        return 1
    fi
    local extracted_dirs=("${extract_tmp}"/llhttp-*)
    if [[ ${#extracted_dirs[@]} -ne 1 ]] || [[ ! -d "${extracted_dirs[0]}" ]]; then
        rm -rf "${extract_tmp}"
        echo "[error] unexpected directory layout inside llhttp archive '${archive_path}'" >&2
        return 1
    fi
    rm -rf "${dest}"
    mv "${extracted_dirs[0]}" "${dest}" || { rm -rf "${extract_tmp}"; return 1; }
    rmdir "${extract_tmp}" || return 1
    echo "${tag}:${expected_lower}" > "${dest}/.pinned_ref"
}

detect_c_compiler() {
    if [[ -n "${CC:-}" ]]; then printf '%s' "${CC}"
    elif command -v gcc >/dev/null 2>&1; then printf 'gcc'
    elif command -v clang >/dev/null 2>&1; then printf 'clang'
    fi
}

detect_cxx_compiler() {
    if [[ -n "${CXX:-}" ]]; then printf '%s' "${CXX}"
    elif command -v g++ >/dev/null 2>&1; then printf 'g++'
    elif command -v clang++ >/dev/null 2>&1; then printf 'clang++'
    fi
}

require_base_tools() {
    CARGO_BIN="$(command -v cargo || true)"
    PYTHON_BIN="$(command -v python3 || true)"
    [[ -n "${CARGO_BIN}" ]] || { echo "error: 'cargo' not found in PATH" >&2; exit 1; }
    [[ -n "${PYTHON_BIN}" ]] || { echo "error: 'python3' not found in PATH (required to merge TSV report)" >&2; exit 1; }
}

# Parse baseline/gating and common runner flags shared between run_all.sh and run_h2_h3.sh.
# On match, updates MERGE_ARGS / OFFLINE / ONLY_CSV, sets CONSUMED_SHIFT (1 or 2), and returns 0.
consume_merge_flag() {
    CONSUMED_SHIFT=0
    case "$1" in
        --save-baseline|--compare-baseline|--max-regression-pct|--min-delta-ns)
            [[ $# -ge 2 && -n "$2" ]] || { echo "error: $1 requires a value" >&2; exit 2; }
            MERGE_ARGS+=("$1" "$2"); CONSUMED_SHIFT=2; return 0 ;;
        --save-baseline=*|--compare-baseline=*|--max-regression-pct=*|--min-delta-ns=*)
            local flag_name="${1%%=*}" flag_val="${1#*=}"
            [[ -n "${flag_val}" ]] || { echo "error: ${flag_name} requires a value" >&2; exit 2; }
            MERGE_ARGS+=("${flag_name}" "${flag_val}"); CONSUMED_SHIFT=1; return 0 ;;
        --gate-all)
            MERGE_ARGS+=("--gate-all"); CONSUMED_SHIFT=1; return 0 ;;
        --only)
            [[ $# -ge 2 && -n "$2" ]] || { echo "error: --only requires a comma-separated list" >&2; exit 2; }
            ONLY_CSV="$2"; CONSUMED_SHIFT=2; return 0 ;;
        --only=*)
            local only_val="${1#*=}"
            [[ -n "${only_val}" ]] || { echo "error: --only requires a comma-separated list" >&2; exit 2; }
            ONLY_CSV="${only_val}"; CONSUMED_SHIFT=1; return 0 ;;
        --offline)
            OFFLINE=1; CONSUMED_SHIFT=1; return 0 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            return 1 ;;
    esac
}

validate_competitor_list() {
    local selected=()
    while [[ $# -gt 0 && "$1" != "--" ]]; do selected+=("$1"); shift; done
    shift # skip "--"
    local known=("$@") comp k valid
    for comp in "${selected[@]}"; do
        valid=0
        for k in "${known[@]}"; do
            [[ "${comp}" == "${k}" ]] && { valid=1; break; }
        done
        [[ ${valid} -eq 1 ]] || { echo "error: unknown competitor '${comp}' (valid: ${known[*]})" >&2; exit 2; }
    done
}

# Fetch a pinned git commit into ${SRC_DIR}/${name}.
# Returns 0 on success, 2 if --offline and cache is missing/mismatched, 3 if git is missing.
fetch_git_pinned() {
    local name="$1" url="$2" sha="$3" dest="${SRC_DIR}/$1"
    if [[ -f "${dest}/.pinned_ref" ]] && [[ "$(cat "${dest}/.pinned_ref")" == "${sha}" ]]; then return 0; fi
    [[ ${OFFLINE:-0} -eq 1 ]] && return 2
    command -v git >/dev/null 2>&1 || return 3
    echo "[fetch] ${name} @ ${sha:0:12}..." >&2
    rm -rf "${dest}" && mkdir -p "${dest}"
    git -C "${dest}" init -q
    git -C "${dest}" remote add origin "${url}"
    git -C "${dest}" fetch --depth 1 -q origin "${sha}"
    git -C "${dest}" checkout -q FETCH_HEAD
    echo "${sha}" > "${dest}/.pinned_ref"
}

fetch_git_from_sources() {
    local comp_name="$1" dest_name="${2:-$1}" spec url sha
    spec="$(load_git_source_spec "${comp_name}" "${SCRIPT_DIR}/sources.json")" || return 1
    IFS=$'\t' read -r url sha <<< "${spec}"
    fetch_git_pinned "${dest_name}" "${url}" "${sha}"
}

run_merge_report() {
    local merge_rc=0
    "${PYTHON_BIN}" -B "${SCRIPT_DIR}/merge_report.py" "${MERGE_ARGS[@]}" "${RESULT_DIR}"/*.tsv || merge_rc=$?
    return "${merge_rc}"
}

# Shared offline shell test helpers.
pass_count=0
LAST_ERR_OUT=""
pass() { echo "[PASS] $1"; pass_count=$((pass_count + 1)); }
fail() { echo "[FAIL] $1" >&2; exit 1; }
assert_cmd_fails() {
    local fail_msg="$1" rc=0; shift
    set +e; LAST_ERR_OUT="$("$@" 2>&1)"; rc=$?; set -e
    [[ ${rc} -ne 0 ]] || fail "${fail_msg}"
}
