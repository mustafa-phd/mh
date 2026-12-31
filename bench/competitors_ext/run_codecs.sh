#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CODECS_DIR="${SCRIPT_DIR}/codecs"

usage() {
    cat <<'EOF'
Usage: run_codecs.sh [OPTIONS]

Benchmarks marbhttp-body compression codecs (Deflate, Zlib, Gzip, Zstd, Brotli)
at 4 KiB and 64 KiB encode/decode against external Rust/C codec libraries
(flate2/zlib-ng, zstd, brotli) with optional mimalloc global allocator.

Options:
  --iters <N>         Iterations per codec/size pair (default: 100)
  --corpus <TYPE>     Payload corpus: json (default), web (HTML/CSS/JS/JSON), or mixed (HTTP wire + web + JSON)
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

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"

run_c_brotli_cli() {
    local target_dir="$1"
    local rustflags="$2"
    local corpus="$3"
    local c_iters="$4"

    if ! command -v brotli >/dev/null 2>&1; then
        echo "[SKIP] google/brotli CLI not installed (install: apt install brotli)" >&2
        return 0
    fi

    local brotli_bin
    brotli_bin="$(command -v brotli)"
    local brotli_ver
    brotli_ver="$(brotli --version 2>&1 | head -n 1 || true)"
    echo "[c-brotli] google/brotli CLI detected: ${brotli_bin} (${brotli_ver}); note: CLI timings reflect external brotli process execution rather than in-process FFI" >&2

    (
        local tmp_dir
        tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/c_brotli_bench.XXXXXX")"
        trap 'rm -rf "${tmp_dir}"' EXIT

        local bin_path="${target_dir}/release/codecs-ext-bench"
        if [[ -x "${bin_path}" ]]; then
            "${bin_path}" --corpus "${corpus}" --dump-corpus "${tmp_dir}"
        else
            (cd "${CODECS_DIR}" && CARGO_TARGET_DIR="${target_dir}" RUSTFLAGS="${rustflags}" cargo run --release -- --corpus "${corpus}" --dump-corpus "${tmp_dir}")
        fi

        python3 -B - "${brotli_bin}" "${tmp_dir}" "${c_iters}" <<'PY' >&2
import os
import subprocess
import sys
import time

brotli_bin, tmp_dir, iters_str = sys.argv[1], sys.argv[2], sys.argv[3]
iters = max(1, int(iters_str))

for size in (4096, 65536):
    in_path = os.path.join(tmp_dir, f"payload_{size}.bin")
    br_path = os.path.join(tmp_dir, f"payload_{size}.br")
    dec_path = os.path.join(tmp_dir, f"payload_{size}.dec")
    with open(in_path, "rb") as f:
        raw = f.read()

    # Warm-up encode & decode + roundtrip verification
    subprocess.run([brotli_bin, "-q", "4", "-f", "-o", br_path, in_path], check=True)
    subprocess.run([brotli_bin, "-d", "-f", "-o", dec_path, br_path], check=True)
    with open(dec_path, "rb") as f:
        if f.read() != raw:
            raise RuntimeError(f"c-brotli roundtrip mismatch for size={size}")
    comp_size = os.path.getsize(br_path)
    ratio = comp_size / max(len(raw), 1)

    t0 = time.perf_counter_ns()
    for _ in range(iters):
        subprocess.run([brotli_bin, "-q", "4", "-f", "-o", br_path, in_path], check=True)
    enc_ns = max(1.0, (time.perf_counter_ns() - t0) / iters)
    enc_mib = (len(raw) / (1024.0 * 1024.0)) / (enc_ns / 1_000_000_000.0)

    t0 = time.perf_counter_ns()
    for _ in range(iters):
        subprocess.run([brotli_bin, "-d", "-f", "-o", dec_path, br_path], check=True)
    dec_ns = max(1.0, (time.perf_counter_ns() - t0) / iters)
    dec_mib = (len(raw) / (1024.0 * 1024.0)) / (dec_ns / 1_000_000_000.0)

    print(f"[c-brotli] brotli c-brotli-cli encode size={len(raw)} comp={comp_size} ratio={ratio:.4f} ns/iter={enc_ns:.1f} MiB/s={enc_mib:.2f}")
    print(f"[c-brotli] brotli c-brotli-cli decode size={len(raw)} comp={comp_size} ratio={ratio:.4f} ns/iter={dec_ns:.1f} MiB/s={dec_mib:.2f}")
PY
    )
}

run_codecs_main() {
    local iters="100"
    local iters_set="0"
    local corpus="json"
    local features=""
    local mimalloc="0"
    local c_zlib_ng="0"
    local c_brotli="0"
    local out_flag=""
    local self_test_flag=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; iters_set="1"; shift 2 ;;
            --iters=*) iters="${1#--iters=}"; iters_set="1"; shift ;;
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
    cargo_args+=(--)
    if [[ -z "${self_test_flag}" || "${iters_set}" == "1" ]]; then
        cargo_args+=(--iters "${iters}")
    fi
    cargo_args+=(--corpus "${corpus}")
    [[ -n "${out_flag}" ]] && cargo_args+=("${out_flag}")
    [[ -n "${self_test_flag}" ]] && cargo_args+=("${self_test_flag}")

    local rustflags
    rustflags="$(gate_native_rustflags "${RUSTFLAGS:-}")"
    local target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target/competitors_ext_codecs}"
    (cd "${CODECS_DIR}" && CARGO_TARGET_DIR="${target_dir}" RUSTFLAGS="${rustflags}" cargo "${cargo_args[@]}")

    if [[ "${c_brotli}" == "1" ]]; then
        local c_iters="${iters}"
        if [[ -n "${self_test_flag}" && "${iters_set}" == "0" ]]; then
            c_iters="4"
        fi
        run_c_brotli_cli "${target_dir}" "${rustflags}" "${corpus}" "${c_iters}"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_codecs_main "$@"
fi
