#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_EXT_DIR="${SCRIPT_DIR}/e2e_servers"
CACHE_DIR="${COMPETITORS_CACHE_DIR:-${REPO_ROOT}/target/competitors_ext_cache}"

usage() {
    cat <<'EOF'
Usage: run_e2e.sh [OPTIONS]

Runs end-to-end loopback benchmarks for marbhttp (bench::e2e_bench) and optional
external server stacks (axum, xitca-web, pingora, pingora-proxy, uWebSockets,
quiche) under bench/competitors_ext/.

Options:
  --iters <N>         Requests per worker (default: 200)
  --warmup <N>        Unmeasured warmup requests per worker (forwarded when specified)
  --concurrency <N>   Concurrent workers (default: 4)
  --target-rps <N>    Enable open-loop pacing at positive target RPS (forwarded to e2e_bench & e2e_servers)
  --features <LIST>   Comma-separated Cargo features for e2e_servers (e.g. axum,xitca-web,pingora)
  --rattle-benchmark  Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh
  --uwebsockets       Run live C++ uWebSockets HTTP/1.1 E2E server benchmark if built/present
  --quiche            Run live Cloudflare quiche QUIC/HTTP/3 E2E server benchmark if built/present
  --offline           Do not fetch or build missing external C/C++/BoringSSL servers
  --json              Emit JSON output
  --self-test         Run fast deterministic self-test
  -h, --help          Show this help message
EOF
}

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"

run_uwebsockets_e2e() {
    local iters="$1" warmup="$2" concurrency="$3" target_rps="$4" json_flag="$5" offline="$6" rustflags="$7"
    local uws_bin="${UWS_E2E_BIN:-${CACHE_DIR}/bin/uws_e2e_server}"

    if [[ ! -x "${uws_bin}" ]]; then
        if [[ "${offline}" -eq 1 ]]; then
            echo "[SKIP] uWebSockets live E2E server unavailable (offline mode; set UWS_E2E_BIN or build ${uws_bin}); refusing to substitute parser microbench" >&2
            return 0
        fi
        local cxx=""
        if [[ -n "${CXX:-}" ]]; then cxx="${CXX}"
        elif command -v g++ >/dev/null 2>&1; then cxx="g++"
        elif command -v clang++ >/dev/null 2>&1; then cxx="clang++"
        fi
        local uws_src="${CACHE_DIR}/src/uWebSockets"
        local usockets_lib="${uws_src}/uSockets/uSockets.a"
        if [[ -z "${cxx}" || ! -f "${uws_src}/src/App.h" || ! -f "${usockets_lib}" ]]; then
            echo "[SKIP] uWebSockets live E2E server unavailable (missing C++20 compiler or cached uWebSockets/uSockets build under ${uws_src}); refusing to substitute parser microbench" >&2
            return 0
        fi
        mkdir -p "$(dirname "${uws_bin}")"
        if ! "${cxx}" -std=c++20 -O3 -march=native -DUWS_NO_ZLIB \
            -I"${uws_src}/src" -I"${uws_src}/uSockets/src" \
            "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" "${usockets_lib}" -lz -lpthread \
            -o "${uws_bin}" 2>/dev/null; then
            echo "[SKIP] uWebSockets live E2E server build failed; refusing to substitute parser microbench" >&2
            return 0
        fi
    fi

    local ready_fifo
    ready_fifo="$(mktemp -u "${TMPDIR:-/tmp}/uws_ready.XXXXXX")"
    mkfifo "${ready_fifo}"
    "${uws_bin}" > "${ready_fifo}" &
    local srv_pid=$!
    local ready_line=""
    if ! IFS= read -r -t 10 ready_line < "${ready_fifo}"; then
        kill "${srv_pid}" 2>/dev/null || true
        wait "${srv_pid}" 2>/dev/null || true
        rm -f "${ready_fifo}"
        echo "[SKIP] uWebSockets live E2E server timed out waiting for READY line" >&2
        return 0
    fi
    rm -f "${ready_fifo}"

    local addr="${ready_line#READY }"
    if [[ "${addr}" == "${ready_line}" || -z "${addr}" ]]; then
        kill "${srv_pid}" 2>/dev/null || true
        wait "${srv_pid}" 2>/dev/null || true
        echo "[SKIP] uWebSockets live E2E server emitted invalid READY line: '${ready_line}'" >&2
        return 0
    fi

    local client_args=(--bench-addr "${addr}" --stack-name uwebsockets --server-pid "${srv_pid}" --iters "${iters}" --concurrency "${concurrency}")
    [[ -n "${warmup}" ]] && client_args+=(--warmup "${warmup}")
    [[ -n "${target_rps}" ]] && client_args+=(--target-rps "${target_rps}")
    [[ -n "${json_flag}" ]] && client_args+=("${json_flag}")

    local rc=0
    if [[ -n "${E2E_SERVERS_BIN:-}" && -x "${E2E_SERVERS_BIN}" ]]; then
        "${E2E_SERVERS_BIN}" "${client_args[@]}" || rc=$?
    else
        (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run --release -- "${client_args[@]}") || rc=$?
    fi
    kill "${srv_pid}" 2>/dev/null || true
    wait "${srv_pid}" 2>/dev/null || true
    return "${rc}"
}

run_quiche_e2e() {
    local iters="$1" warmup="$2" concurrency="$3" target_rps="$4" json_flag="$5" offline="$6"
    local quiche_bin="${QUICHE_E2E_BIN:-${CACHE_DIR}/bin/quiche_e2e_bench}"

    if [[ ! -x "${quiche_bin}" ]]; then
        local reason="binary not built at ${quiche_bin}"
        if [[ "${offline}" -eq 1 ]]; then
            reason="offline mode and ${quiche_bin} not cached"
        elif ! command -v cmake >/dev/null 2>&1 || ! command -v go >/dev/null 2>&1; then
            reason="missing BoringSSL build toolchain (cmake/go required for live quiche QUIC/H3 server)"
        fi
        echo "[SKIP] quiche live HTTP/3 E2E server unavailable (${reason}; set QUICHE_E2E_BIN to run live QUIC/H3 E2E); refusing to substitute frame/QPACK parser microbench" >&2
        return 0
    fi

    local q_args=(--iters "${iters}" --concurrency "${concurrency}")
    [[ -n "${warmup}" ]] && q_args+=(--warmup "${warmup}")
    [[ -n "${target_rps}" ]] && q_args+=(--target-rps "${target_rps}")
    [[ -n "${json_flag}" ]] && q_args+=("${json_flag}")
    "${quiche_bin}" "${q_args[@]}"
}

run_e2e_main() {
    local iters="200"
    local iters_set="0"
    local warmup=""
    local warmup_set="0"
    local concurrency="4"
    local concurrency_set="0"
    local target_rps=""
    local features=""
    local json_flag=""
    local self_test_flag=""
    local rattle_flag=""
    local run_uws=0
    local run_quiche=0
    local offline=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; iters_set="1"; shift 2 ;;
            --iters=*) iters="${1#--iters=}"; iters_set="1"; shift ;;
            --warmup) warmup="${2:?missing value for --warmup}"; warmup_set="1"; shift 2 ;;
            --warmup=*) warmup="${1#--warmup=}"; warmup_set="1"; shift ;;
            --concurrency) concurrency="${2:?missing value for --concurrency}"; concurrency_set="1"; shift 2 ;;
            --concurrency=*) concurrency="${1#--concurrency=}"; concurrency_set="1"; shift ;;
            --target-rps)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "error: --target-rps requires a positive integer" >&2
                    return 2
                fi
                target_rps="$2"
                shift 2
                ;;
            --target-rps=*)
                target_rps="${1#--target-rps=}"
                shift
                ;;
            --features) features="${2:?missing value for --features}"; shift 2 ;;
            --rattle-benchmark) rattle_flag="--rattle-corpus"; shift ;;
            --uwebsockets) run_uws=1; shift ;;
            --quiche) run_quiche=1; shift ;;
            --offline) offline=1; shift ;;
            --json) json_flag="--json"; shift ;;
            --self-test) self_test_flag="--self-test"; shift ;;
            -h|--help) usage; return 0 ;;
            *) echo "Unknown option: $1" >&2; return 2 ;;
        esac
    done

    if [[ -n "${target_rps}" && ! "${target_rps}" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: --target-rps must be a positive integer, got '${target_rps}'" >&2
        return 2
    fi
    if [[ "${warmup_set}" == "1" && ! "${warmup}" =~ ^[0-9]+$ ]]; then
        echo "error: --warmup must be a non-negative integer, got '${warmup}'" >&2
        return 2
    fi

    local mh_args=()
    if [[ -z "${self_test_flag}" || "${iters_set}" == "1" ]]; then
        mh_args+=(--iters "${iters}")
    fi
    if [[ "${warmup_set}" == "1" ]]; then
        mh_args+=(--warmup "${warmup}")
    fi
    if [[ -z "${self_test_flag}" || "${concurrency_set}" == "1" ]]; then
        mh_args+=(--concurrency "${concurrency}")
    fi
    [[ -n "${target_rps}" ]] && mh_args+=(--target-rps "${target_rps}")
    [[ -n "${json_flag}" ]] && mh_args+=("${json_flag}")
    [[ -n "${self_test_flag}" ]] && mh_args+=("${self_test_flag}")
    [[ -n "${rattle_flag}" ]] && mh_args+=("${rattle_flag}")

    local rustflags
    rustflags="$(gate_native_rustflags "${RUSTFLAGS:-}")"

    (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run --release -p bench --bin e2e_bench -- "${mh_args[@]}")

    local ext_iters="${iters}"
    local ext_concurrency="${concurrency}"
    if [[ -n "${self_test_flag}" && "${iters_set}" == "0" ]]; then
        ext_iters="32"
    fi
    if [[ -n "${self_test_flag}" && "${concurrency_set}" == "0" ]]; then
        ext_concurrency="2"
    fi

    if [[ -n "${features}" ]]; then
        local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
        [[ "${warmup_set}" == "1" ]] && ext_args+=(--warmup "${warmup}")
        [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
        [[ -n "${json_flag}" ]] && ext_args+=("${json_flag}")
        (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run --release --features "${features}" -- "${ext_args[@]}")
    fi

    if [[ "${run_uws}" -eq 1 ]]; then
        run_uwebsockets_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}" "${rustflags}"
    fi

    if [[ "${run_quiche}" -eq 1 ]]; then
        run_quiche_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_e2e_main "$@"
fi
