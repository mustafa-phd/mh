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
local CONSUMED_SHIFT=0
while [[ $# -gt 0 ]]; do
    if consume_merge_flag "$@"; then
        shift "${CONSUMED_SHIFT}"
        continue
    fi
    case "$1" in
        --only)
            if [[ $# -lt 2 || -z "$2" ]]; then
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

validate_competitor_list "${SELECTED_EXTERNAL[@]}" -- "${ALL_EXTERNAL[@]}"

CC_BIN="$(detect_c_compiler)"
CXX_BIN="$(detect_cxx_compiler)"
ZIG_BIN="$(command -v zig || true)"
require_base_tools

mkdir -p "$PAYLOAD_DIR" "$SRC_DIR" "$BUILD_DIR" "$RESULT_DIR"
rm -f "$RESULT_DIR"/*.tsv

# Step 1: Build workspace `competitors` binary and export byte-identical payloads
echo "[step] Building bench/competitors and exporting payloads to ${PAYLOAD_DIR}..." >&2
local CARGO_FLAGS=(--release --bin competitors -p bench --manifest-path "${REPO_ROOT}/Cargo.toml")
if [[ $OFFLINE -eq 1 ]]; then
    CARGO_FLAGS+=(--offline)
fi
cargo build "${CARGO_FLAGS[@]}" >&2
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

skip_competitor() {
    local parser="$1"
    local reason="$2"
    local message="$3"
    local out_tsv="$4"
    echo "[skip] ${parser}: ${message}" >&2
    emit_competitor_skipped "${parser}" "${reason}" "${out_tsv}"
}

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

fetch_git_required() {
    local comp_name="$1"
    local dest_name="${2:-${comp_name}}"
    local rc=0
    fetch_git_from_sources "${comp_name}" "${dest_name}" || rc=$?
    if [[ ${rc} -eq 2 ]]; then
        echo "[error] --offline specified, but cached source for '${dest_name}' at ${SRC_DIR}/${dest_name} is missing or mismatched." >&2
        return 1
    elif [[ ${rc} -eq 3 ]]; then
        echo "[error] 'git' not found in PATH; cannot fetch ${dest_name}" >&2
        return 1
    fi
    return "${rc}"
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

# Step 3: Fetch, build, verify parity, and run each selected external competitor
for comp in "${SELECTED_EXTERNAL[@]}"; do
    out_tsv="${RESULT_DIR}/10_${comp}.tsv"
    case "$comp" in
        picohttpparser)
            require_c_compiler "picohttpparser" "${out_tsv}" || continue
            fetch_git_required "picohttpparser"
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
            fetch_git_required "picohttpparser-avx2"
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
            fetch_git_required "h3"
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
            fetch_git_required "uWebSockets"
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
            fetch_git_required "hparse"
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
            fetch_git_required "faf" "faf-lib"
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
run_merge_report || merge_rc=$?
exit "${merge_rc}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
