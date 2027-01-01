#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CODECS_DIR="${SCRIPT_DIR}/codecs"

usage() {
    cat <<'EOF'
Usage: run_codecs.sh [OPTIONS]

Benchmarks marbhttp-body compression codecs (Deflate, Zlib, Gzip, Zstd, Brotli)
across oneshot and streaming chunked workloads against external Rust/C codec
libraries (flate2/zlib-ng, zstd, brotli, in-process C libbrotli) with optional
mimalloc global allocator and baseline regression gating.

Options:
  --iters <N>                 Iterations per codec/size pair (default: 100)
  --corpus <TYPE>             Payload corpus: json (default), web (HTML/CSS/JS/JSON), or mixed (HTTP wire + web + JSON)
  --mode <MODE>               Workload mode: oneshot (default), streaming, or all
  --chunk-size <N>            Chunk size in bytes for streaming mode (default: 1024)
  --sizes <CSV>               Comma-separated payload sizes in bytes (default: 4096,65536)
  --features <LIST>           Cargo features (e.g. all-competitors, flate2-zlib-ng,zstd-ext,brotli-ext)
  --c-zlib-ng                 Enable C zlib-ng competitor baseline (flate2-zlib-ng feature)
  --c-brotli                  Run in-process C libbrotli baseline (zero subprocess/disk I/O per iteration)
  --mimalloc                  Enable optional mimalloc global allocator feature
  --save-baseline <FILE>      Save JSON results to <FILE> for future regression gating
  --compare-baseline <FILE>   Compare against baseline JSON (exit 1 on regression)
  --max-regression-pct <PCT>  Regression percentage threshold (default: 10.0)
  --min-delta-ns <NS>         Minimum ns/iter delta threshold (default: 50.0)
  --json                      Emit JSON output
  --tsv                       Emit TSV output
  --self-test                 Fast deterministic smoke run
  -h, --help                  Show this help message
EOF
}

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"

run_c_brotli_inproc() {
    local target_dir="$1"
    local rustflags="$2"
    local corpus="$3"
    local c_iters="$4"
    local mode="$5"
    local chunk_size="$6"
    local sizes="$7"

    local c_bin="${C_BROTLI_BIN:-${target_dir}/c_brotli_bench}"
    if [[ ! -x "${c_bin}" ]]; then
        local cc_bin=""
        if [[ -n "${CC:-}" ]]; then cc_bin="${CC}"
        elif command -v gcc >/dev/null 2>&1; then cc_bin="gcc"
        elif command -v clang >/dev/null 2>&1; then cc_bin="clang"
        fi
        if [[ -z "${cc_bin}" ]]; then
            echo "[SKIP] in-process C libbrotli unavailable (no C compiler found)" >&2
            return 0
        fi
        local cflags="" libs="-lbrotlienc -lbrotlidec"
        if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libbrotlienc libbrotlidec 2>/dev/null; then
            cflags="$(pkg-config --cflags libbrotlienc libbrotlidec)"
            libs="$(pkg-config --libs libbrotlienc libbrotlidec)"
        fi
        mkdir -p "${target_dir}"
        # shellcheck disable=SC2086
        if ! "${cc_bin}" -std=c11 -O3 -march=native ${cflags} \
            "${CODECS_DIR}/c_brotli_bench.c" ${libs} -o "${c_bin}" 2>/dev/null; then
            echo "[SKIP] in-process C libbrotli headers/libraries not installed (install: apt install libbrotli-dev)" >&2
            return 0
        fi
    fi

    (
        local tmp_dir
        tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/c_brotli_bench.XXXXXX")"
        trap 'rm -rf "${tmp_dir}"' EXIT

        local dump_args=(--corpus "${corpus}" --dump-corpus "${tmp_dir}")
        [[ -n "${sizes}" ]] && dump_args+=(--sizes "${sizes}")
        local bin_path="${target_dir}/release/codecs-ext-bench"
        if [[ -x "${bin_path}" ]]; then
            "${bin_path}" "${dump_args[@]}" >/dev/null
        else
            (cd "${CODECS_DIR}" && CARGO_TARGET_DIR="${target_dir}" RUSTFLAGS="${rustflags}" cargo run --release -- "${dump_args[@]}" >/dev/null)
        fi

        local bench_args=(--corpus-dir "${tmp_dir}" --iters "${c_iters}")
        [[ -n "${mode}" ]] && bench_args+=(--mode "${mode}")
        [[ -n "${chunk_size}" ]] && bench_args+=(--chunk-size "${chunk_size}")
        [[ -n "${sizes}" ]] && bench_args+=(--sizes "${sizes}")
        "${c_bin}" "${bench_args[@]}" 1>&2
    )
}

run_codecs_main() {
    local iters="100"
    local iters_set="0"
    local corpus="json"
    local mode=""
    local chunk_size=""
    local sizes=""
    local features=""
    local mimalloc="0"
    local c_zlib_ng="0"
    local c_brotli="0"
    local out_flag=""
    local self_test_flag=""
    local save_baseline=""
    local compare_baseline=""
    local max_regression_pct=""
    local min_delta_ns=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; iters_set="1"; shift 2 ;;
            --iters=*) iters="${1#--iters=}"; iters_set="1"; shift ;;
            --corpus) corpus="${2:?missing value for --corpus}"; shift 2 ;;
            --corpus=*) corpus="${1#--corpus=}"; shift ;;
            --mode) mode="${2:?missing value for --mode}"; shift 2 ;;
            --mode=*) mode="${1#--mode=}"; shift ;;
            --chunk-size) chunk_size="${2:?missing value for --chunk-size}"; shift 2 ;;
            --chunk-size=*) chunk_size="${1#--chunk-size=}"; shift ;;
            --sizes) sizes="${2:?missing value for --sizes}"; shift 2 ;;
            --sizes=*) sizes="${1#--sizes=}"; shift ;;
            --features) features="${2:?missing value for --features}"; shift 2 ;;
            --features=*) features="${1#--features=}"; shift ;;
            --c-zlib-ng) c_zlib_ng="1"; shift ;;
            --c-brotli) c_brotli="1"; shift ;;
            --mimalloc) mimalloc="1"; shift ;;
            --save-baseline) save_baseline="${2:?missing value for --save-baseline}"; shift 2 ;;
            --save-baseline=*) save_baseline="${1#--save-baseline=}"; shift ;;
            --compare-baseline) compare_baseline="${2:?missing value for --compare-baseline}"; shift 2 ;;
            --compare-baseline=*) compare_baseline="${1#--compare-baseline=}"; shift ;;
            --max-regression-pct) max_regression_pct="${2:?missing value for --max-regression-pct}"; shift 2 ;;
            --max-regression-pct=*) max_regression_pct="${1#--max-regression-pct=}"; shift ;;
            --min-delta-ns) min_delta_ns="${2:?missing value for --min-delta-ns}"; shift 2 ;;
            --min-delta-ns=*) min_delta_ns="${1#--min-delta-ns=}"; shift ;;
            --json) out_flag="--json"; shift ;;
            --tsv) out_flag="--tsv"; shift ;;
            --self-test) self_test_flag="--self-test"; shift ;;
            -h|--help) usage; return 0 ;;
            *) echo "Unknown option: $1" >&2; return 2 ;;
        esac
    done

    if [[ "${c_zlib_ng}" == "1" ]]; then
        if [[ -n "${features}" ]]; then
            features="${features},flate2-zlib-ng"
        else
            features="flate2-zlib-ng"
        fi
    fi

    if [[ "${mimalloc}" == "1" ]]; then
        if [[ -n "${features}" ]]; then
            features="${features},mimalloc"
        else
            features="mimalloc"
        fi
    fi

    local rustflags
    rustflags="$(gate_native_rustflags "${RUSTFLAGS:-}")"
    local target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target/competitors_ext_codecs}"

    local c_brotli_tmp=""
    cleanup_c_brotli_tmp() {
        if [[ -n "${c_brotli_tmp:-}" ]]; then
            rm -rf "${c_brotli_tmp}"
        fi
    }
    trap cleanup_c_brotli_tmp EXIT INT TERM
    if [[ "${c_brotli}" == "1" ]]; then
        local c_iters="${iters}"
        if [[ -n "${self_test_flag}" && "${iters_set}" == "0" ]]; then
            c_iters="4"
        fi
        c_brotli_tmp="$(mktemp "${TMPDIR:-/tmp}/c_brotli_rows.XXXXXX")"
        run_c_brotli_inproc "${target_dir}" "${rustflags}" "${corpus}" "${c_iters}" "${mode}" "${chunk_size}" "${sizes}" 2>"${c_brotli_tmp}"
        cat "${c_brotli_tmp}" >&2
    fi

    local cargo_args=(run --release)
    [[ -n "${features}" ]] && cargo_args+=(--features "${features}")
    cargo_args+=(--)
    if [[ -z "${self_test_flag}" || "${iters_set}" == "1" ]]; then
        cargo_args+=(--iters "${iters}")
    fi
    cargo_args+=(--corpus "${corpus}")
    [[ -n "${mode}" ]] && cargo_args+=(--mode "${mode}")
    [[ -n "${chunk_size}" ]] && cargo_args+=(--chunk-size "${chunk_size}")
    [[ -n "${sizes}" ]] && cargo_args+=(--sizes "${sizes}")
    [[ -n "${c_brotli_tmp}" && -s "${c_brotli_tmp}" ]] && cargo_args+=(--c-brotli-file "${c_brotli_tmp}")
    [[ -n "${save_baseline}" ]] && cargo_args+=(--save-baseline "${save_baseline}")
    [[ -n "${compare_baseline}" ]] && cargo_args+=(--compare-baseline "${compare_baseline}")
    [[ -n "${max_regression_pct}" ]] && cargo_args+=(--max-regression-pct "${max_regression_pct}")
    [[ -n "${min_delta_ns}" ]] && cargo_args+=(--min-delta-ns "${min_delta_ns}")
    [[ -n "${out_flag}" ]] && cargo_args+=("${out_flag}")
    [[ -n "${self_test_flag}" ]] && cargo_args+=("${self_test_flag}")

    local rc=0
    (cd "${CODECS_DIR}" && CARGO_TARGET_DIR="${target_dir}" RUSTFLAGS="${rustflags}" cargo "${cargo_args[@]}") || rc=$?
    if [[ -n "${c_brotli_tmp}" ]]; then
        rm -rf "${c_brotli_tmp}"
        c_brotli_tmp=""
    fi
    return "${rc}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_codecs_main "$@"
fi
