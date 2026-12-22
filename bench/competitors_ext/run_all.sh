#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/target/competitors-cache"
PAYLOAD_DIR="${CACHE_DIR}/payloads"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
RESULT_DIR="${CACHE_DIR}/results"

ALL_EXTERNAL=(picohttpparser picohttpparser-avx2 llhttp h3 uWebSockets hparse faf)
SELECTED_EXTERNAL=("${ALL_EXTERNAL[@]}")
OFFLINE=0

usage() {
    cat <<'EOF'
Usage: bench/competitors_ext/run_all.sh [OPTIONS]

Benchmarks marbhttp head-to-head against all 10 elite HTTP parsers in مصادر.txt
using byte-for-byte identical exported payloads. All fetched sources and build
artifacts are stored under gitignored target/competitors-cache/.

Options:
  --only <csv>   Comma-separated subset of external competitors to build and run.
                 Valid names: picohttpparser,picohttpparser-avx2,llhttp,h3,uWebSockets,hparse,faf
  --offline      Reuse previously fetched sources in target/competitors-cache/src/
                 without performing any network operations.
  -h, --help     Show this help message.
EOF
}

# Helper: verify SHA-256 digest of a downloaded archive before extraction.
# Fails closed if the expected digest is missing/malformed, no hash tool is
# available, or the actual digest does not match.
verify_sha256() {
    local file_path="$1"
    local expected_sha256="$2"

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

    local actual_sha256=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual_sha256="$(sha256sum "${file_path}" | awk '{print tolower($1)}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual_sha256="$(shasum -a 256 "${file_path}" | awk '{print tolower($1)}')"
    else
        echo "[error] SHA-256 verification failed: neither 'sha256sum' nor 'shasum' found in PATH" >&2
        return 1
    fi

    local expected_lower
    expected_lower="$(printf '%s' "${expected_sha256}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${actual_sha256}" != "${expected_lower}" ]]; then
        echo "[error] SHA-256 mismatch for '${file_path}': expected ${expected_lower}, got ${actual_sha256}" >&2
        return 1
    fi
}

# Helper: load pinned llhttp url, ref, and sha256 from sources.json (TSV: url\tref\tsha256)
load_llhttp_source_spec() {
    local sources_file="${1:-${SCRIPT_DIR}/sources.json}"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    if [[ -z "${py_bin}" ]]; then
        echo "[error] 'python3' not found in PATH; cannot read ${sources_file}" >&2
        return 1
    fi
    "${py_bin}" - "${sources_file}" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

for comp in data.get("competitors", []):
    if comp.get("name") == "llhttp":
        url = comp.get("url") or ""
        ref = comp.get("ref") or ""
        sha256 = comp.get("sha256") or ""
        if not url or not ref or not sha256:
            sys.stderr.write(
                f"[error] llhttp entry in {path} is missing required url/ref/sha256 fields\n"
            )
            sys.exit(1)
        print(f"{url}\t{ref}\t{sha256}")
        sys.exit(0)

sys.stderr.write(f"[error] llhttp entry not found in {path}\n")
sys.exit(1)
PY
}

# Helper: load pinned git url and ref for a competitor from sources.json (TSV: url\tref)
load_git_source_spec() {
    local comp_name="$1"
    local sources_file="${2:-${SCRIPT_DIR}/sources.json}"
    local py_bin="${PYTHON_BIN:-$(command -v python3 || true)}"
    if [[ -z "${py_bin}" ]]; then
        echo "[error] 'python3' not found in PATH; cannot read ${sources_file}" >&2
        return 1
    fi
    "${py_bin}" - "${comp_name}" "${sources_file}" <<'PY'
import json
import sys

comp_name = sys.argv[1]
path = sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

for comp in data.get("competitors", []):
    if comp.get("name") == comp_name:
        url = comp.get("url") or ""
        ref = comp.get("ref") or ""
        if not url or not ref:
            sys.stderr.write(
                f"[error] {comp_name} entry in {path} is missing required url/ref fields\n"
            )
            sys.exit(1)
        print(f"{url}\t{ref}")
        sys.exit(0)

sys.stderr.write(f"[error] {comp_name} entry not found in {path}\n")
sys.exit(1)
PY
}

# Helper: verify picohttpparser-avx2 source contains __AVX2__ guards and _mm256_ intrinsics.
verify_picohttpparser_avx2_source() {
    local src_file="$1"
    if [[ ! -f "${src_file}" ]]; then
        echo "[error] picohttpparser-avx2 verification failed: source file '${src_file}' not found" >&2
        return 1
    fi
    if ! grep -q '__AVX2__' "${src_file}"; then
        echo "[error] picohttpparser-avx2 verification failed: '${src_file}' does not reference __AVX2__" >&2
        return 1
    fi
    if ! grep -q '_mm256_' "${src_file}"; then
        echo "[error] picohttpparser-avx2 verification failed: '${src_file}' does not contain _mm256_ intrinsics" >&2
        return 1
    fi
}

# Helper: check whether the C compiler defines __AVX2__ under -march=native on this host CPU.
compiler_supports_avx2() {
    local cc_bin="$1"
    local defines=""
    defines="$("${cc_bin}" -march=native -dM -E - < /dev/null 2>/dev/null)" || return 1
    grep -q '#define __AVX2__' <<< "${defines}"
}

# Helper: verify SHA-256 of an llhttp release tarball BEFORE extracting it to dest.
extract_llhttp_tarball() {
    local archive_path="$1"
    local expected_sha256="$2"
    local dest="$3"
    local tag="$4"

    verify_sha256 "${archive_path}" "${expected_sha256}" || return 1

    local expected_lower
    expected_lower="$(printf '%s' "${expected_sha256}" | tr '[:upper:]' '[:lower:]')"
    local extract_tmp="${dest}.extract.tmp.$$"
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

main() {
while [[ $# -gt 0 ]]; do
    case "$1" in
        --only)
            if [[ $# -lt 2 ]]; then
                echo "error: --only requires a comma-separated list" >&2
                exit 2
            fi
            IFS=',' read -r -a SELECTED_EXTERNAL <<< "$2"
            shift 2
            ;;
        --offline)
            OFFLINE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Validate --only names
for comp in "${SELECTED_EXTERNAL[@]}"; do
    valid=0
    for known in "${ALL_EXTERNAL[@]}"; do
        if [[ "$comp" == "$known" ]]; then
            valid=1
            break
        fi
    done
    if [[ $valid -eq 0 ]]; then
        echo "error: unknown competitor '$comp' (valid: ${ALL_EXTERNAL[*]})" >&2
        exit 2
    fi
done

# Detect compilers and tools
CC_BIN="${CC:-}"
if [[ -z "$CC_BIN" ]]; then
    if command -v gcc >/dev/null 2>&1; then
        CC_BIN="gcc"
    elif command -v clang >/dev/null 2>&1; then
        CC_BIN="clang"
    fi
fi

CXX_BIN="${CXX:-}"
if [[ -z "$CXX_BIN" ]]; then
    if command -v g++ >/dev/null 2>&1; then
        CXX_BIN="g++"
    elif command -v clang++ >/dev/null 2>&1; then
        CXX_BIN="clang++"
    fi
fi

ZIG_BIN="$(command -v zig || true)"
CARGO_BIN="$(command -v cargo || true)"
PYTHON_BIN="$(command -v python3 || true)"

if [[ -z "$CARGO_BIN" ]]; then
    echo "error: 'cargo' not found in PATH" >&2
    exit 1
fi
if [[ -z "$PYTHON_BIN" ]]; then
    echo "error: 'python3' not found in PATH (required to merge TSV report)" >&2
    exit 1
fi

mkdir -p "$PAYLOAD_DIR" "$SRC_DIR" "$BUILD_DIR" "$RESULT_DIR"
rm -f "$RESULT_DIR"/*.tsv

# Step 1: Build workspace `competitors` binary and export byte-identical payloads
echo "[step] Building bench/competitors and exporting payloads to ${PAYLOAD_DIR}..." >&2
if [[ $OFFLINE -eq 1 ]]; then
    cargo build --release --offline --bin competitors -p bench --manifest-path "${REPO_ROOT}/Cargo.toml" >&2
else
    cargo build --release --bin competitors -p bench --manifest-path "${REPO_ROOT}/Cargo.toml" >&2
fi
COMPETITORS_BIN="${REPO_ROOT}/target/release/competitors"
"${COMPETITORS_BIN}" --export-payloads "${PAYLOAD_DIR}"

# Step 2: Run Rust baseline (`marbhttp` + `httparse` + `ntex-httparse` + `http-range-header`)
echo "[step] Running Rust baseline (marbhttp, httparse, ntex-httparse, http-range-header)..." >&2
"${COMPETITORS_BIN}" --tsv > "${RESULT_DIR}/00_rust_baseline.tsv"

# Helper: emit skipped TSV for a competitor across all head payloads
emit_competitor_skipped() {
    local parser="$1"
    local reason="$2"
    local out_tsv="$3"
    {
        echo -e "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus"
        tail -n +2 "${PAYLOAD_DIR}/manifest.tsv" | while IFS=$'\t' read -r kind name _fname wire_bytes _exp; do
            if [[ "$kind" == "head" ]]; then
                echo -e "head\t${name}\t${parser}\t${wire_bytes}\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            fi
        done
    } > "${out_tsv}"
}

# Helper: fetch pinned git repo
fetch_git_pinned() {
    local name="$1"
    local url="$2"
    local sha="$3"
    local dest="${SRC_DIR}/${name}"

    if [[ -f "${dest}/.pinned_ref" ]] && [[ "$(cat "${dest}/.pinned_ref")" == "$sha" ]]; then
        return 0
    fi
    if [[ $OFFLINE -eq 1 ]]; then
        echo "[error] --offline specified, but cached source for '${name}' at ${dest} is missing or mismatched." >&2
        return 1
    fi
    if ! command -v git >/dev/null 2>&1; then
        echo "[error] 'git' not found in PATH; cannot fetch ${name}" >&2
        return 1
    fi
    echo "[fetch] ${name} @ ${sha:0:12}..." >&2
    rm -rf "${dest}"
    mkdir -p "${dest}"
    git -C "${dest}" init -q
    git -C "${dest}" remote add origin "${url}"
    git -C "${dest}" fetch --depth 1 -q origin "${sha}"
    git -C "${dest}" checkout -q FETCH_HEAD
    echo "${sha}" > "${dest}/.pinned_ref"
}

# Helper: fetch llhttp pre-generated C release tarball
fetch_llhttp() {
    local spec=""
    spec="$(load_llhttp_source_spec "${SCRIPT_DIR}/sources.json")" || return 1
    local url=""
    local tag=""
    local expected_sha256=""
    IFS=$'\t' read -r url tag expected_sha256 <<< "${spec}"
    local expected_lower
    expected_lower="$(printf '%s' "${expected_sha256}" | tr '[:upper:]' '[:lower:]')"
    local pinned_marker="${tag}:${expected_lower}"
    local dest="${SRC_DIR}/llhttp"

    if [[ -f "${dest}/.pinned_ref" ]] && [[ "$(cat "${dest}/.pinned_ref")" == "${pinned_marker}" ]]; then
        return 0
    fi
    if [[ $OFFLINE -eq 1 ]]; then
        echo "[error] --offline specified, but cached source for 'llhttp' at ${dest} is missing or mismatched." >&2
        return 1
    fi
    if ! command -v curl >/dev/null 2>&1; then
        echo "[error] 'curl' not found in PATH; cannot fetch llhttp release archive" >&2
        return 1
    fi
    echo "[fetch] llhttp pre-generated C archive (${tag}, sha256=${expected_lower:0:12}...)..." >&2
    local dl_tmp="${SRC_DIR}/llhttp.download.tmp.$$"
    local archive_path="${dl_tmp}/llhttp.tar.gz"
    rm -rf "${dl_tmp}"
    mkdir -p "${dl_tmp}"

    if ! curl -fsSL "${url}" -o "${archive_path}"; then
        rm -rf "${dl_tmp}"
        echo "[error] failed to download llhttp release archive from ${url}" >&2
        return 1
    fi
    if ! extract_llhttp_tarball "${archive_path}" "${expected_lower}" "${dest}" "${tag}"; then
        rm -rf "${dl_tmp}"
        return 1
    fi
    rm -rf "${dl_tmp}"
}

# Helper: fetch pinned errantmind/faf source
fetch_faf() {
    local lib_sha="2b1456d3fb492811c173c1c467f656df543ffdc6"
    fetch_git_pinned "faf-lib" "https://github.com/errantmind/faf.git" "${lib_sha}"
}

# Step 3: Fetch, build, verify parity, and run each selected external competitor
for comp in "${SELECTED_EXTERNAL[@]}"; do
    out_tsv="${RESULT_DIR}/10_${comp}.tsv"
    case "$comp" in
        picohttpparser)
            if [[ -z "$CC_BIN" ]]; then
                echo "[skip] picohttpparser: no C compiler (gcc/clang) found in PATH" >&2
                emit_competitor_skipped "picohttpparser" "missing_c_compiler" "${out_tsv}"
                continue
            fi
            fetch_git_pinned "picohttpparser" "https://github.com/h2o/picohttpparser.git" "dd573d8fa9264c646a400e96ce9f07dea6f156e4"
            echo "[build] picohttpparser (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -Wall -Wextra \
                -I"${SCRIPT_DIR}/common" \
                -I"${SRC_DIR}/picohttpparser" \
                "${SCRIPT_DIR}/picohttpparser/bench.c" \
                "${SRC_DIR}/picohttpparser/picohttpparser.c" \
                -o "${BUILD_DIR}/picohttpparser_bench"
            echo "[run]   picohttpparser..." >&2
            "${BUILD_DIR}/picohttpparser_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        picohttpparser-avx2)
            if [[ -z "$CC_BIN" ]]; then
                echo "[skip] picohttpparser-avx2: no C compiler (gcc/clang) found in PATH" >&2
                emit_competitor_skipped "picohttpparser-avx2" "missing_c_compiler" "${out_tsv}"
                continue
            fi
            if ! compiler_supports_avx2 "${CC_BIN}"; then
                echo "[skip] picohttpparser-avx2: host CPU/compiler (${CC_BIN} -march=native) does not define __AVX2__" >&2
                emit_competitor_skipped "picohttpparser-avx2" "missing_avx2_cpu" "${out_tsv}"
                continue
            fi
            avx2_spec="$(load_git_source_spec "picohttpparser-avx2" "${SCRIPT_DIR}/sources.json")"
            IFS=$'\t' read -r avx2_url avx2_ref <<< "${avx2_spec}"
            fetch_git_pinned "picohttpparser-avx2" "${avx2_url}" "${avx2_ref}"
            verify_picohttpparser_avx2_source "${SRC_DIR}/picohttpparser-avx2/picohttpparser.c"
            echo "[build] picohttpparser-avx2 (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native -Wall -Wextra -Wno-unused-function -Wno-sign-compare -Wno-array-bounds \
                '-DPICO_PARSER_NAME="picohttpparser-avx2"' \
                -I"${SCRIPT_DIR}/common" \
                -I"${SRC_DIR}/picohttpparser-avx2" \
                "${SCRIPT_DIR}/picohttpparser/bench.c" \
                "${SRC_DIR}/picohttpparser-avx2/picohttpparser.c" \
                -o "${BUILD_DIR}/picohttpparser_avx2_bench"
            echo "[run]   picohttpparser-avx2..." >&2
            "${BUILD_DIR}/picohttpparser_avx2_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        llhttp)
            if [[ -z "$CC_BIN" ]]; then
                echo "[skip] llhttp: no C compiler (gcc/clang) found in PATH" >&2
                emit_competitor_skipped "llhttp" "missing_c_compiler" "${out_tsv}"
                continue
            fi
            fetch_llhttp
            echo "[build] llhttp (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native \
                -I"${SCRIPT_DIR}/common" \
                -I"${SRC_DIR}/llhttp/include" \
                "${SCRIPT_DIR}/llhttp/bench.c" \
                "${SRC_DIR}/llhttp/src/llhttp.c" \
                "${SRC_DIR}/llhttp/src/http.c" \
                "${SRC_DIR}/llhttp/src/api.c" \
                -o "${BUILD_DIR}/llhttp_bench"
            echo "[run]   llhttp (head + chunked)..." >&2
            "${BUILD_DIR}/llhttp_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        h3)
            if [[ -z "$CC_BIN" ]]; then
                echo "[skip] h3: no C compiler (gcc/clang) found in PATH" >&2
                emit_competitor_skipped "h3" "missing_c_compiler" "${out_tsv}"
                continue
            fi
            fetch_git_pinned "h3" "https://github.com/c9s/h3.git" "09b9cafa554163b51ec37f0b6ef6d7f7d5705760"
            echo "[build] h3 (${CC_BIN} -O3 -march=native)..." >&2
            "${CC_BIN}" -O3 -march=native \
                -I"${SCRIPT_DIR}/common" \
                -I"${SRC_DIR}/h3/include" \
                -I"${SRC_DIR}/h3/src" \
                "${SCRIPT_DIR}/h3/bench.c" \
                "${SRC_DIR}/h3/src/request_header.c" \
                "${SRC_DIR}/h3/src/scanner.c" \
                -o "${BUILD_DIR}/h3_bench"
            echo "[run]   h3..." >&2
            "${BUILD_DIR}/h3_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        uWebSockets)
            if [[ -z "$CXX_BIN" ]]; then
                echo "[skip] uWebSockets: no C++20 compiler (g++/clang++) found in PATH" >&2
                emit_competitor_skipped "uWebSockets" "missing_cpp20_compiler" "${out_tsv}"
                continue
            fi
            fetch_git_pinned "uWebSockets" "https://github.com/uNetworking/uWebSockets.git" "05e6c8b55b4d28293cf23570f0f61318f8600560"
            echo "[build] uWebSockets (${CXX_BIN} -std=c++20 -O3 -march=native)..." >&2
            "${CXX_BIN}" -std=c++20 -O3 -march=native \
                -I"${SCRIPT_DIR}/common" \
                -I"${SRC_DIR}/uWebSockets/src" \
                "${SCRIPT_DIR}/uWebSockets/bench.cpp" \
                -o "${BUILD_DIR}/uwebsockets_bench"
            echo "[run]   uWebSockets..." >&2
            "${BUILD_DIR}/uwebsockets_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        hparse)
            if [[ -z "$ZIG_BIN" ]]; then
                echo "[skip] hparse: 'zig' compiler not found in PATH (nikneym/hparse is written in Zig >= 0.15)" >&2
                emit_competitor_skipped "hparse" "missing_zig_compiler" "${out_tsv}"
                continue
            fi
            fetch_git_pinned "hparse" "https://github.com/nikneym/hparse.git" "4fb3d836e804eab0469bb128f521ad00b1085731"
            echo "[build] hparse (zig build-exe -OReleaseFast -mcpu=native)..." >&2
            "${ZIG_BIN}" build-exe \
                -OReleaseFast \
                -mcpu=native \
                --dep hparse \
                -Mroot="${SCRIPT_DIR}/hparse/main.zig" \
                -Mhparse="${SRC_DIR}/hparse/src/root.zig" \
                -femit-bin="${BUILD_DIR}/hparse_bench"
            echo "[run]   hparse..." >&2
            "${BUILD_DIR}/hparse_bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;

        faf)
            fetch_faf
            echo "[build] faf (standalone Rust crate in ${BUILD_DIR}/faf-proj)..." >&2
            FAF_PROJ="${BUILD_DIR}/faf-proj"
            rm -rf "${FAF_PROJ}"
            mkdir -p "${FAF_PROJ}/src"
            cp "${SCRIPT_DIR}/faf/Cargo.toml" "${FAF_PROJ}/Cargo.toml"
            cp "${SCRIPT_DIR}/faf/src/main.rs" "${FAF_PROJ}/src/main.rs"
            # Generate stable-Rust-compatible faf_parser.rs directly from fetched errantmind/faf source
            "${PYTHON_BIN}" - "${SRC_DIR}/faf-lib/src/http_request_path.rs" "${FAF_PROJ}/src/faf_parser.rs" <<'PY'
import sys
src_path, dst_path = sys.argv[1], sys.argv[2]
with open(src_path, "r", encoding="utf-8") as fh:
    code = fh.read()
shim = (
    "#[inline(always)] fn likely(b: bool) -> bool { b }\n"
    "#[inline(always)] fn unlikely(b: bool) -> bool { b }\n"
)
code = code.replace("use core::intrinsics::{likely, unlikely};", shim)
with open(dst_path, "w", encoding="utf-8") as fh:
    fh.write(code)
PY
            CARGO_TARGET_DIR="${BUILD_DIR}/faf-target" \
            RUSTFLAGS="-C target-cpu=native" \
                cargo build --release --offline --manifest-path "${FAF_PROJ}/Cargo.toml" >&2
            echo "[run]   faf..." >&2
            "${BUILD_DIR}/faf-target/release/faf-bench" "${PAYLOAD_DIR}" > "${out_tsv}"
            ;;
    esac
done

# Step 4: Merge all TSV results into unified Markdown comparison report
echo "[step] Generating unified Markdown comparison report..." >&2
"${PYTHON_BIN}" "${SCRIPT_DIR}/merge_report.py" "${RESULT_DIR}"/*.tsv
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
