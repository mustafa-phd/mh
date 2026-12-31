#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_EXT_DIR="${SCRIPT_DIR}/e2e_servers"

usage() {
    cat <<'EOF'
Usage: run_e2e.sh [OPTIONS]

Runs end-to-end loopback benchmarks for marbhttp (bench::e2e_bench) and optional
external server stacks (axum, xitca-web, pingora, uWebSockets, quiche) under
bench/competitors_ext/.

Options:
  --iters <N>         Requests per worker (default: 200)
  --concurrency <N>   Concurrent workers (default: 4)
  --target-rps <N>    Enable open-loop pacing at positive target RPS (forwarded to e2e_bench & e2e_servers)
  --features <LIST>   Comma-separated Cargo features for e2e_servers (e.g. axum,xitca-web,pingora)
  --rattle-benchmark  Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh
  --uwebsockets       Also run C++ uWebSockets benchmark if cached/installed
  --quiche            Also run Cloudflare quiche H3/QPACK benchmark via run_h2_h3.sh
  --json              Emit JSON output
  --self-test         Run fast deterministic self-test
  -h, --help          Show this help message
EOF
}

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"

run_e2e_main() {
    local iters="200"
    local iters_set="0"
    local concurrency="4"
    local concurrency_set="0"
    local target_rps=""
    local features=""
    local json_flag=""
    local self_test_flag=""
    local rattle_flag=""
    local run_uws=0
    local run_quiche=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; iters_set="1"; shift 2 ;;
            --iters=*) iters="${1#--iters=}"; iters_set="1"; shift ;;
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

    local mh_args=()
    if [[ -z "${self_test_flag}" || "${iters_set}" == "1" ]]; then
        mh_args+=(--iters "${iters}")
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

    if [[ -n "${features}" ]]; then
        local ext_iters="${iters}"
        local ext_concurrency="${concurrency}"
        if [[ -n "${self_test_flag}" && "${iters_set}" == "0" ]]; then
            ext_iters="32"
        fi
        if [[ -n "${self_test_flag}" && "${concurrency_set}" == "0" ]]; then
            ext_concurrency="2"
        fi
        local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
        [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
        [[ -n "${json_flag}" ]] && ext_args+=("${json_flag}")
        (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run --release --features "${features}" -- "${ext_args[@]}")
    fi

    if [[ "${run_uws}" -eq 1 ]]; then
        if [[ -x "${SCRIPT_DIR}/run_all.sh" ]]; then
            bash "${SCRIPT_DIR}/run_all.sh" --only uWebSockets
        else
            echo "[SKIP] uWebSockets runner not available" >&2
        fi
    fi

    if [[ "${run_quiche}" -eq 1 ]]; then
        if [[ -x "${SCRIPT_DIR}/run_h2_h3.sh" ]]; then
            bash "${SCRIPT_DIR}/run_h2_h3.sh" --only quiche
        else
            echo "[SKIP] quiche runner not available" >&2
        fi
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_e2e_main "$@"
fi
