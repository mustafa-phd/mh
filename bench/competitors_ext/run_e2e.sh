#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_EXT_DIR="${SCRIPT_DIR}/e2e_servers"
CACHE_DIR="${COMPETITORS_CACHE_DIR:-${REPO_ROOT}/target/competitors_ext_cache}"

usage() {
    cat <<'EOF'
Usage: run_e2e.sh [OPTIONS]

Runs live end-to-end loopback benchmarks:
  - Always runs marbhttp's live loopback suites via bench::e2e_bench
    (HTTP/1.1 keep-alive, HTTP/2 h2c multiplexed, QUIC/H3 UDP frame roundtrip,
    and httpbin_mh).
  - Optionally runs live Rust competitor servers via --features
    (axum, xitca-web, pingora + pingora-proxy upstream forwarding).
  - Optionally runs live external C++/BoringSSL servers (--uwebsockets, --quiche)
    when their pre-built binaries or build toolchains are available; otherwise
    emits a [SKIP] diagnostic to stderr without substituting parser microbenchmarks.

Options:
  --iters <N>         Requests per worker (default: 200; 32 with --self-test unless overridden)
  --warmup <N>        Unmeasured warmup requests per worker (forwarded when specified)
  --concurrency <N>   Concurrent workers (default: 4; 2 with --self-test unless overridden)
  --target-rps <N>    Enable open-loop pacing at positive target RPS (forwarded to e2e_bench & e2e_servers)
  --features <LIST>   Comma-separated Cargo features for e2e_servers (e.g. axum,xitca-web,pingora)
  --rattle-benchmark  Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh
  --uwebsockets       Run live C++ uWebSockets HTTP/1.1 E2E server benchmark (skips if unavailable)
  --quiche            Run live Cloudflare quiche QUIC/HTTP/3 E2E server benchmark (skips if unavailable)
  --offline           Do not fetch or build missing external C/C++/BoringSSL servers
  --json              Emit a single valid JSON document to stdout (merges multi-runner outputs into {"schema_version":1,"runs":[...]})
  --self-test         Run fast deterministic self-test
  -h, --help          Show this help message
EOF
}

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"

run_uwebsockets_e2e() {
    local iters="$1" warmup="$2" concurrency="$3" target_rps="$4" json_flag="$5" offline="$6" rustflags="$7"
    local uws_bin="${UWS_E2E_BIN:-}"
    if [[ -z "${uws_bin}" ]]; then
        for cand in \
            "${CACHE_DIR}/bin/uws_e2e_server" \
            "${REPO_ROOT}/target/competitors-cache/bin/uws_e2e_server"; do
            if [[ -x "${cand}" ]]; then
                uws_bin="${cand}"
                break
            fi
        done
    fi
    [[ -z "${uws_bin}" ]] && uws_bin="${CACHE_DIR}/bin/uws_e2e_server"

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
        local uws_src=""
        for src_cand in \
            "${CACHE_DIR}/src/uWebSockets" \
            "${REPO_ROOT}/target/competitors-cache/src/uWebSockets"; do
            if [[ -f "${src_cand}/src/App.h" ]]; then
                uws_src="${src_cand}"
                break
            fi
        done
        if [[ -z "${uws_src}" && -n "${cxx}" ]] && command -v git >/dev/null 2>&1; then
            uws_src="${CACHE_DIR}/src/uWebSockets"
            mkdir -p "$(dirname "${uws_src}")"
            if ! git clone --depth 1 --recurse-submodules https://github.com/uNetworking/uWebSockets.git "${uws_src}" >&2; then
                rm -rf "${uws_src}"
                uws_src=""
            fi
        fi
        local usockets_lib="${uws_src:+${uws_src}/uSockets/uSockets.a}"
        if [[ -n "${uws_src}" && ! -f "${usockets_lib}" && -d "${uws_src}/uSockets" ]] && command -v make >/dev/null 2>&1; then
            make -C "${uws_src}/uSockets" WITH_LIBUV=0 WITH_OPENSSL=0 >&2 || true
        fi
        if [[ -z "${cxx}" || -z "${uws_src}" || ! -f "${uws_src}/src/App.h" || ! -f "${usockets_lib}" ]]; then
            echo "[SKIP] uWebSockets live E2E server unavailable (missing C++20 compiler or cached uWebSockets/uSockets build under ${uws_src:-${CACHE_DIR}/src/uWebSockets}); refusing to substitute parser microbench" >&2
            return 0
        fi
        mkdir -p "$(dirname "${uws_bin}")"
        local build_err=""
        if ! build_err="$("${cxx}" -std=c++20 -O3 -march=native -DUWS_NO_ZLIB \
            -I"${uws_src}/src" -I"${uws_src}/uSockets/src" \
            "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" "${usockets_lib}" -lz -lpthread \
            -o "${uws_bin}" 2>&1)"; then
            echo "[SKIP] uWebSockets live E2E server build failed (${build_err%%$'\n'*}); refusing to substitute parser microbench" >&2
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
    local quiche_bin="${QUICHE_E2E_BIN:-}"
    if [[ -z "${quiche_bin}" ]]; then
        for cand in \
            "${CACHE_DIR}/bin/quiche_e2e_bench" \
            "${REPO_ROOT}/target/competitors-h2-h3-cache/build/quiche_e2e_bench" \
            "${REPO_ROOT}/target/competitors-cache/bin/quiche_e2e_bench"; do
            if [[ -x "${cand}" ]]; then
                quiche_bin="${cand}"
                break
            fi
        done
    fi
    if [[ -z "${quiche_bin}" ]] && command -v quiche_e2e_bench >/dev/null 2>&1; then
        quiche_bin="$(command -v quiche_e2e_bench)"
    fi
    [[ -z "${quiche_bin}" ]] && quiche_bin="${CACHE_DIR}/bin/quiche_e2e_bench"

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
            --features=*) features="${1#--features=}"; shift ;;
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

    local ext_iters="${iters}"
    local ext_concurrency="${concurrency}"
    if [[ -n "${self_test_flag}" && "${iters_set}" == "0" ]]; then
        ext_iters="32"
    fi
    if [[ -n "${self_test_flag}" && "${concurrency_set}" == "0" ]]; then
        ext_concurrency="2"
    fi

    if [[ -z "${json_flag}" ]]; then
        (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run --release -p bench --bin e2e_bench -- "${mh_args[@]}")

        if [[ -n "${features}" ]]; then
            local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
            [[ "${warmup_set}" == "1" ]] && ext_args+=(--warmup "${warmup}")
            [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
            (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run --release --features "${features}" -- "${ext_args[@]}")
        fi

        if [[ "${run_uws}" -eq 1 ]]; then
            run_uwebsockets_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "" "${offline}" "${rustflags}"
        fi

        if [[ "${run_quiche}" -eq 1 ]]; then
            run_quiche_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "" "${offline}"
        fi
        return 0
    fi

    local json_tmp_dir
    json_tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/run_e2e_json.XXXXXX")"
    local json_parts=()
    local rc=0

    local mh_out="${json_tmp_dir}/01_e2e_bench.json"
    (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run --release -p bench --bin e2e_bench -- "${mh_args[@]}") > "${mh_out}" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        rm -rf "${json_tmp_dir}"
        return "${rc}"
    fi
    json_parts+=("${mh_out}")

    if [[ -n "${features}" ]]; then
        local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
        [[ "${warmup_set}" == "1" ]] && ext_args+=(--warmup "${warmup}")
        [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
        ext_args+=("${json_flag}")
        local ext_out="${json_tmp_dir}/02_e2e_servers.json"
        (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run --release --features "${features}" -- "${ext_args[@]}") > "${ext_out}" || rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            rm -rf "${json_tmp_dir}"
            return "${rc}"
        fi
        json_parts+=("${ext_out}")
    fi

    if [[ "${run_uws}" -eq 1 ]]; then
        local uws_out="${json_tmp_dir}/03_uwebsockets.json"
        run_uwebsockets_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}" "${rustflags}" > "${uws_out}" || rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            rm -rf "${json_tmp_dir}"
            return "${rc}"
        fi
        json_parts+=("${uws_out}")
    fi

    if [[ "${run_quiche}" -eq 1 ]]; then
        local quiche_out="${json_tmp_dir}/04_quiche.json"
        run_quiche_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}" > "${quiche_out}" || rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            rm -rf "${json_tmp_dir}"
            return "${rc}"
        fi
        json_parts+=("${quiche_out}")
    fi

    python3 -B - "${json_parts[@]}" <<'PY' || rc=$?
import json, sys

docs = []
for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read().strip()
    if not raw:
        continue
    docs.append(json.loads(raw))

if len(docs) == 1:
    print(json.dumps(docs[0]))
else:
    print(json.dumps({"schema_version": 1, "runs": docs}))
PY
    rm -rf "${json_tmp_dir}"
    return "${rc}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_e2e_main "$@"
fi
