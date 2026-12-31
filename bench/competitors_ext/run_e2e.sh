#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_EXT_DIR="${SCRIPT_DIR}/e2e_servers"

usage() {
    cat <<'EOF'
Usage: run_e2e.sh [OPTIONS]

Runs end-to-end loopback benchmarks for marbhttp (bench::e2e_bench) and optional
external server stacks (axum, xitca-web, pingora) under bench/competitors_ext/e2e_servers/.

Options:
  --iters <N>         Requests per worker (default: 200)
  --concurrency <N>   Concurrent workers (default: 4)
  --features <LIST>   Comma-separated Cargo features for e2e_servers (e.g. axum,xitca-web,pingora)
  --json              Emit JSON output
  --self-test         Run fast deterministic self-test
  -h, --help          Show this help message
EOF
}

run_e2e_main() {
    local iters="200"
    local concurrency="4"
    local features=""
    local json_flag=""
    local self_test_flag=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; shift 2 ;;
            --concurrency) concurrency="${2:?missing value for --concurrency}"; shift 2 ;;
            --features) features="${2:?missing value for --features}"; shift 2 ;;
            --json) json_flag="--json"; shift ;;
            --self-test) self_test_flag="--self-test"; shift ;;
            -h|--help) usage; return 0 ;;
            *) echo "Unknown option: $1" >&2; return 2 ;;
        esac
    done

    local mh_args=(--iters "${iters}" --concurrency "${concurrency}")
    [[ -n "${json_flag}" ]] && mh_args+=("${json_flag}")
    [[ -n "${self_test_flag}" ]] && mh_args+=("${self_test_flag}")

    (cd "${REPO_ROOT}" && cargo run --release -p bench --bin e2e_bench -- "${mh_args[@]}")

    if [[ -n "${features}" ]]; then
        local ext_args=(--iters "${iters}" --concurrency "${concurrency}")
        [[ -n "${json_flag}" ]] && ext_args+=("${json_flag}")
        (cd "${E2E_EXT_DIR}" && cargo run --release --features "${features}" -- "${ext_args[@]}")
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_e2e_main "$@"
fi
