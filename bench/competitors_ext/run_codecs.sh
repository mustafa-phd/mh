#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CODECS_DIR="${SCRIPT_DIR}/codecs"

usage() {
    cat <<'EOF'
Usage: run_codecs.sh [OPTIONS]

Benchmarks marbhttp-body compression codecs (Deflate, Zlib, Gzip, Zstd, Brotli)
at 4 KiB and 64 KiB encode/decode against external Rust/C codec libraries
(flate2/zlib-ng, zstd, brotli) with optional mimalloc global allocator.

Options:
  --iters <N>         Iterations per codec/size pair (default: 100)
  --features <LIST>   Cargo features (e.g. all-competitors, flate2-zlib-ng,zstd-ext,brotli-ext)
  --mimalloc          Enable optional mimalloc global allocator feature
  --json              Emit JSON output
  --tsv               Emit TSV output
  --self-test         Fast deterministic smoke run
  -h, --help          Show this help message
EOF
}

run_codecs_main() {
    local iters="100"
    local features=""
    local mimalloc="0"
    local out_flag=""
    local self_test_flag=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; shift 2 ;;
            --features) features="${2:?missing value for --features}"; shift 2 ;;
            --mimalloc) mimalloc="1"; shift ;;
            --json) out_flag="--json"; shift ;;
            --tsv) out_flag="--tsv"; shift ;;
            --self-test) self_test_flag="--self-test"; shift ;;
            -h|--help) usage; return 0 ;;
            *) echo "Unknown option: $1" >&2; return 2 ;;
        esac
    done

    if [[ "${mimalloc}" == "1" ]]; then
        if [[ -n "${features}" ]]; then
            features="${features},mimalloc"
        else
            features="mimalloc"
        fi
    fi

    local cargo_args=(run --release)
    [[ -n "${features}" ]] && cargo_args+=(--features "${features}")
    cargo_args+=(-- --iters "${iters}")
    [[ -n "${out_flag}" ]] && cargo_args+=("${out_flag}")
    [[ -n "${self_test_flag}" ]] && cargo_args+=("${self_test_flag}")

    (cd "${CODECS_DIR}" && cargo "${cargo_args[@]}")
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_codecs_main "$@"
fi
