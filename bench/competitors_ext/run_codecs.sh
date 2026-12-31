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
  --corpus <TYPE>     Payload corpus: json (default) or web (mixed HTML/CSS/JS/JSON)
  --features <LIST>   Cargo features (e.g. all-competitors, flate2-zlib-ng,zstd-ext,brotli-ext)
  --c-zlib-ng         Enable C zlib-ng competitor baseline (flate2-zlib-ng feature)
  --c-brotli          Run optional C google/brotli CLI baseline if `brotli` is installed
  --mimalloc          Enable optional mimalloc global allocator feature
  --json              Emit JSON output
  --tsv               Emit TSV output
  --self-test         Fast deterministic smoke run
  -h, --help          Show this help message
EOF
}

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

run_codecs_main() {
    local iters="100"
    local corpus="json"
    local features=""
    local mimalloc="0"
    local c_zlib_ng="0"
    local c_brotli="0"
    local out_flag=""
    local self_test_flag=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; shift 2 ;;
            --corpus) corpus="${2:?missing value for --corpus}"; shift 2 ;;
            --features) features="${2:?missing value for --features}"; shift 2 ;;
            --c-zlib-ng) c_zlib_ng="1"; shift ;;
            --c-brotli) c_brotli="1"; shift ;;
            --mimalloc) mimalloc="1"; shift ;;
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

    local cargo_args=(run --release)
    [[ -n "${features}" ]] && cargo_args+=(--features "${features}")
    cargo_args+=(-- --iters "${iters}" --corpus "${corpus}")
    [[ -n "${out_flag}" ]] && cargo_args+=("${out_flag}")
    [[ -n "${self_test_flag}" ]] && cargo_args+=("${self_test_flag}")

    local rustflags
    rustflags="$(native_rustflags "${RUSTFLAGS:-}")"
    (cd "${CODECS_DIR}" && RUSTFLAGS="${rustflags}" cargo "${cargo_args[@]}")

    if [[ "${c_brotli}" == "1" ]]; then
        if command -v brotli >/dev/null 2>&1; then
            echo "[c-brotli] google/brotli CLI detected: $(command -v brotli) ($(brotli --version 2>&1 | head -n 1))" >&2
        else
            echo "[SKIP] google/brotli CLI not installed (install: apt install brotli)" >&2
        fi
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_codecs_main "$@"
fi
