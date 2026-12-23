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
  --only <csv>                Comma-separated subset of external competitors to build and run.
                              Valid names: picohttpparser,picohttpparser-avx2,llhttp,h3,uWebSockets,hparse,faf
  --offline                   Reuse previously fetched sources in target/competitors-cache/src/
                              without performing any network operations.
  --save-baseline <path>      Write deterministic JSON baseline snapshot to <path>.
  --compare-baseline <path>   Compare current run against baseline JSON at <path>.
  --max-regression-pct <f64>  Max allowed % slowdown before failing (default: 5.0).
  --min-delta-ns <f64>        Min absolute ns slowdown floor before failing (default: 1.5).
  --gate-all                  Also gate external competitor reference rows against thresholds.
  -h, --help                  Show this help message.
EOF
}

# shellcheck source=bench/competitors_ext/common.sh
source "${SCRIPT_DIR}/common.sh"

main() {
local MERGE_ARGS=()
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
        --save-baseline|--compare-baseline|--max-regression-pct|--min-delta-ns)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: $1 requires a value" >&2
                exit 2
            fi
            MERGE_ARGS+=("$1" "$2")
            shift 2
            ;;
        --save-baseline=*|--compare-baseline=*|--max-regression-pct=*|--min-delta-ns=*)
            local flag_name="${1%%=*}"
            local flag_val="${1#*=}"
            if [[ -z "${flag_val}" ]]; then
                echo "error: ${flag_name} requires a value" >&2
                exit 2
            fi
            MERGE_ARGS+=("${flag_name}" "${flag_val}")
            shift
            ;;
        --gate-all)
            MERGE_ARGS+=("--gate-all")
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

# Helper: log a skip message and emit a skipped TSV for a competitor
skip_competitor() {
    local parser="$1"
    local reason="$2"
    local message="$3"
    local out_tsv="$4"
    echo "[skip] ${parser}: ${message}" >&2
    emit_competitor_skipped "${parser}" "${reason}" "${out_tsv}"
}

# Helper: require a compiler binary or skip the competitor
require_compiler() {
    local bin="$1"
    local parser="$2"
    local reason="$3"
    local message="$4"
    local out_tsv="$5"
    if [[ -z "${bin}" ]]; then
        skip_competitor "${parser}" "${reason}" "${message}" "${out_tsv}"
        return 1
    fi
}

require_c_compiler() {
    require_compiler "${CC_BIN}" "$1" "missing_c_compiler" "no C compiler (gcc/clang) found in PATH" "$2"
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
    expected_lower="$(normalize_sha256 "${expected_sha256}")"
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

# Helper: fetch a pinned git competitor directly from sources.json
fetch_git_from_sources() {
    local comp_name="$1"
    local dest_name="${2:-${comp_name}}"
    local spec=""
    spec="$(load_git_source_spec "${comp_name}" "${SCRIPT_DIR}/sources.json")" || return 1
    local url=""
    local sha=""
    IFS=$'\t' read -r url sha <<< "${spec}"
    fetch_git_pinned "${dest_name}" "${url}" "${sha}"
}

# Step 3: Fetch, build, verify parity, and run each selected external competitor
for comp in "${SELECTED_EXTERNAL[@]}"; do
    out_tsv="${RESULT_DIR}/10_${comp}.tsv"
    case "$comp" in
        picohttpparser)
            require_c_compiler "picohttpparser" "${out_tsv}" || continue
            fetch_git_from_sources "picohttpparser"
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
            require_c_compiler "picohttpparser-avx2" "${out_tsv}" || continue
            if ! compiler_supports_avx2 "${CC_BIN}"; then
                skip_competitor "picohttpparser-avx2" "missing_avx2_cpu" \
                    "host CPU/compiler (${CC_BIN} -march=native) does not define __AVX2__" "${out_tsv}"
                continue
            fi
            fetch_git_from_sources "picohttpparser-avx2"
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
            require_c_compiler "llhttp" "${out_tsv}" || continue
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
            require_c_compiler "h3" "${out_tsv}" || continue
            fetch_git_from_sources "h3"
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
            require_compiler "${CXX_BIN}" "uWebSockets" "missing_cpp20_compiler" \
                "no C++20 compiler (g++/clang++) found in PATH" "${out_tsv}" || continue
            fetch_git_from_sources "uWebSockets"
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
            require_compiler "${ZIG_BIN}" "hparse" "missing_zig_compiler" \
                "'zig' compiler not found in PATH (nikneym/hparse is written in Zig >= 0.15)" "${out_tsv}" || continue
            fetch_git_from_sources "hparse"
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
            fetch_git_from_sources "faf" "faf-lib"
            echo "[build] faf (standalone Rust crate in ${BUILD_DIR}/faf-proj)..." >&2
            FAF_PROJ="${BUILD_DIR}/faf-proj"
            rm -rf "${FAF_PROJ}"
            mkdir -p "${FAF_PROJ}/src"
            cp "${SCRIPT_DIR}/faf/Cargo.toml" "${FAF_PROJ}/Cargo.toml"
            cp "${SCRIPT_DIR}/faf/src/main.rs" "${FAF_PROJ}/src/main.rs"
            cp "${SCRIPT_DIR}/../src/timing.rs" "${FAF_PROJ}/src/timing.rs"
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
code = "#![allow(dead_code, clippy::missing_safety_doc)]\n" + code.replace(
    "use core::intrinsics::{likely, unlikely};", shim
)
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
local merge_rc=0
"${PYTHON_BIN}" "${SCRIPT_DIR}/merge_report.py" "${MERGE_ARGS[@]}" "${RESULT_DIR}"/*.tsv || merge_rc=$?
exit "${merge_rc}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
