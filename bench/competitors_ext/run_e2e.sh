#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
E2E_EXT_DIR="${SCRIPT_DIR}/e2e_servers"
QUICHE_E2E_DIR="${SCRIPT_DIR}/quiche_e2e"
CACHE_DIR="${COMPETITORS_CACHE_DIR:-${REPO_ROOT}/target/competitors_ext_cache}"

usage() {
    cat <<'EOF'
Usage: run_e2e.sh [OPTIONS]

Runs live end-to-end loopback benchmarks:
  - Always runs marbhttp's live loopback suites via bench::e2e_bench (--features h3-quic)
    (HTTP/1.1 keep-alive, HTTP/1.1 reverse-proxy, HTTP/2 h2c multiplexed,
    live encrypted QUIC + TLS 1.3 HTTP/3, and httpbin_mh).
  - Optionally runs live Rust competitor servers via --features
    (axum, xitca-web, pingora + real pingora-proxy ProxyHttp upstream forwarding)
    across HTTP/1.1 and/or HTTP/2 (--protocol h1|h2c|all).
  - Optionally runs live external C++/BoringSSL servers (--uwebsockets, --quiche)
    when their pre-built binaries or build toolchains are available; otherwise
    emits a [SKIP] diagnostic to stderr without substituting parser microbenchmarks.

Options:
  --iters <N>          Requests per worker (default: 200; 32 with --self-test unless overridden)
  --warmup <N>         Unmeasured warmup requests per worker (forwarded when specified)
  --concurrency <N>    Concurrent workers (default: 4; 2 with --self-test unless overridden)
  --h2-in-flight <N>   Max concurrent HTTP/2 (and default HTTP/3) streams per worker (forwarded to e2e_bench, e2e_servers & quiche)
  --h3-in-flight <N>   Max concurrent HTTP/3 streams per worker (forwarded to e2e_bench & quiche; overrides --h2-in-flight)
  --workload <LIST>    Comma-separated workloads for e2e_bench, uWebSockets & quiche: all|h3-1rtt|h3-0rtt|h3-dgram|wt|ws|ws-deflate
  --server-threads <N> Server worker threads (forwarded to e2e_bench, e2e_servers & uWebSockets)
  --protocol <MODE>    Protocol suite for e2e_servers: h1, h2c, or all (default: h1)
  --target-rps <N>     Enable open-loop pacing at positive target RPS (forwarded to e2e_bench & e2e_servers)
  --features <LIST>    Comma-separated Cargo features for e2e_servers (e.g. axum,xitca-web,pingora)
  --rattle-benchmark   Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh
  --httpbin-head-to-head  Run head-to-head httpbin_mh vs external rattle-benchmark ports (rust-axum, go, rattle)
  --httpbin-variants <LIST>  Comma-separated variants for --httpbin-head-to-head (default: httpbin_mh,rust-axum,go)
  --httpbin-suites <LIST>    Comma-separated suites for --httpbin-head-to-head: bench,tail,builds (default: bench,tail)
  --httpbin-competitors-dir <DIR>  Pre-fetched rattle-benchmark competitors dir (overrides $RATTLE_BENCHMARK_COMPETITORS_DIR)
  --uwebsockets        Run live pinned C++ uWebSockets HTTP/1.1 + WebSocket/permessage-deflate E2E benchmark (skips if unavailable)
  --quiche             Run live Cloudflare quiche QUIC + TLS 1.3 HTTP/3 E2E server benchmark (skips if unavailable)
  --save-baseline <P>  Save e2e_bench results to JSON baseline file
  --baseline <P>       Compare e2e_bench results against JSON baseline file (alias: --compare-baseline)
  --max-regression-pct <F>  Regression gate threshold % for e2e_bench (default: 5.0)
  --min-delta-ns <F>   Minimum ns/iter delta to trigger e2e_bench regression gate (default: 1.5)
  --gate-all           Gate all e2e_bench benchmarks (default: core)
  --offline            Do not fetch or build missing external C/C++/BoringSSL servers
  --json               Emit a single valid JSON document to stdout (merges multi-runner outputs into {"schema_version":1,"runs":[...]})
  --self-test          Run fast deterministic self-test
  -h, --help           Show this help message
EOF
}

# shellcheck source=scripts/_bench_gate_common.sh
source "${REPO_ROOT}/scripts/_bench_gate_common.sh"
# shellcheck source=bench/competitors_ext/common.sh
source "${SCRIPT_DIR}/common.sh"

cleanup_server_pid() {
    local pid="$1"
    [[ -n "${pid}" ]] || return 0
    if kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
        for _ in 1 2 3 4 5; do
            kill -0 "${pid}" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "${pid}" 2>/dev/null; then
            kill -KILL "${pid}" 2>/dev/null || true
        fi
    fi
    wait "${pid}" 2>/dev/null || true
}

run_uwebsockets_e2e() {
    local iters="$1" warmup="$2" concurrency="$3" target_rps="$4" json_flag="$5" offline="$6" rustflags="$7" server_threads="${8:-}" workload="${9:-}"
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
        local uws_spec="" uws_url="" uws_sha=""
        if uws_spec="$(load_git_source_spec "uWebSockets" "${SCRIPT_DIR}/sources.json" 2>/dev/null)"; then
            IFS=$'\t' read -r uws_url uws_sha <<< "${uws_spec}"
        fi
        local uws_src=""
        for src_cand in \
            "${CACHE_DIR}/src/uWebSockets" \
            "${REPO_ROOT}/target/competitors-cache/src/uWebSockets"; do
            if [[ -f "${src_cand}/src/App.h" && -n "${uws_sha}" && -f "${src_cand}/.pinned_ref" && "$(cat "${src_cand}/.pinned_ref")" == "${uws_sha}" ]]; then
                uws_src="${src_cand}"
                break
            fi
        done
        if [[ -z "${uws_src}" && -n "${cxx}" && -n "${uws_url}" && "${uws_sha}" =~ ^[0-9a-f]{40}$ ]] && command -v git >/dev/null 2>&1; then
            uws_src="${CACHE_DIR}/src/uWebSockets"
            rm -rf "${uws_src}"
            mkdir -p "${uws_src}"
            if git -C "${uws_src}" init -q \
                && git -C "${uws_src}" remote add origin "${uws_url}" \
                && git -C "${uws_src}" fetch --depth 1 -q origin "${uws_sha}" \
                && git -C "${uws_src}" checkout -q FETCH_HEAD \
                && git -C "${uws_src}" submodule update --init --depth 1 -q; then
                echo "${uws_sha}" > "${uws_src}/.pinned_ref"
            else
                rm -rf "${uws_src}"
                uws_src=""
            fi
        fi
        local usockets_lib="${uws_src:+${uws_src}/uSockets/uSockets.a}"
        if [[ -n "${uws_src}" && ! -f "${usockets_lib}" && -d "${uws_src}/uSockets" ]] && command -v make >/dev/null 2>&1; then
            make -C "${uws_src}/uSockets" WITH_LIBUV=0 WITH_OPENSSL=0 >&2 || true
        fi
        if [[ -z "${cxx}" || -z "${uws_src}" || ! -f "${uws_src}/src/App.h" || ! -f "${usockets_lib}" ]]; then
            echo "[SKIP] uWebSockets live E2E server unavailable (missing C++20 compiler or pinned uWebSockets@${uws_sha:0:12}" \
                "build under ${uws_src:-${CACHE_DIR}/src/uWebSockets}); refusing to substitute parser microbench" >&2
            return 0
        fi
        mkdir -p "$(dirname "${uws_bin}")"
        local arch_flags=()
        if "${cxx}" -march=native -x c++ -fsyntax-only - </dev/null >/dev/null 2>&1; then
            arch_flags=(-march=native)
        fi
        local build_err=""
        if ! build_err="$("${cxx}" -std=c++20 -O3 "${arch_flags[@]}" \
            -I"${uws_src}/src" -I"${uws_src}/uSockets/src" \
            "${SCRIPT_DIR}/uWebSockets/e2e_server.cpp" "${usockets_lib}" -lz -lpthread \
            -o "${uws_bin}" 2>&1)"; then
            echo "[SKIP] uWebSockets live E2E server build failed (${build_err%%$'\n'*}); refusing to substitute parser microbench" >&2
            return 0
        fi
    fi

    (
        local ready_file=""
        local srv_pid=""
        cleanup_uws_subshell() {
            if [[ -n "${srv_pid}" ]]; then
                cleanup_server_pid "${srv_pid}"
                srv_pid=""
            fi
            if [[ -n "${ready_file}" ]]; then
                rm -f "${ready_file}"
                ready_file=""
            fi
        }
        trap cleanup_uws_subshell EXIT INT TERM

        ready_file="$(mktemp "${TMPDIR:-/tmp}/uws_ready.XXXXXX")"
        local uws_srv_args=()
        [[ -n "${server_threads}" ]] && uws_srv_args+=(--server-threads "${server_threads}")
        "${uws_bin}" "${uws_srv_args[@]}" > "${ready_file}" &
        srv_pid=$!
        local ready_line=""
        local ready_timeout_ms="${UWS_READY_TIMEOUT_MS:-10000}"
        local elapsed_ms=0
        while (( elapsed_ms < ready_timeout_ms )); do
            if [[ -s "${ready_file}" ]]; then
                IFS= read -r ready_line < "${ready_file}" || true
                if [[ -n "${ready_line}" ]]; then
                    break
                fi
            fi
            if ! kill -0 "${srv_pid}" 2>/dev/null; then
                break
            fi
            sleep 0.05
            elapsed_ms=$((elapsed_ms + 50))
        done
        rm -f "${ready_file}"
        ready_file=""

        if [[ -z "${ready_line}" ]]; then
            echo "[SKIP] uWebSockets live E2E server timed out waiting for READY line" >&2
            exit 0
        fi

        local addr="${ready_line#READY }"
        if [[ "${addr}" == "${ready_line}" || -z "${addr}" ]]; then
            echo "[SKIP] uWebSockets live E2E server emitted invalid READY line: '${ready_line}'" >&2
            exit 0
        fi

        local run_http=1
        local run_ws=1
        if [[ -n "${workload}" ]]; then
            run_http=0
            run_ws=0
            local _item=""
            IFS=',' read -r -a _uws_wl_items <<< "${workload}"
            for _item in "${_uws_wl_items[@]}"; do
                case "${_item}" in
                    all) run_http=1; run_ws=1 ;;
                    ws|websocket|ws-deflate|permessage-deflate) run_ws=1 ;;
                    *) run_http=1 ;;
                esac
            done
        fi

        local rc=0
        local cargo_offline_args=()
        [[ "${offline}" -eq 1 ]] && cargo_offline_args=(--offline)

        if [[ "${run_http}" -eq 1 ]]; then
            local client_args=(--bench-addr "${addr}" --stack-name uwebsockets --server-pid "${srv_pid}" --iters "${iters}" --concurrency "${concurrency}")
            [[ -n "${warmup}" ]] && client_args+=(--warmup "${warmup}")
            [[ -n "${target_rps}" ]] && client_args+=(--target-rps "${target_rps}")
            [[ -n "${json_flag}" ]] && client_args+=("${json_flag}")
            if [[ -n "${E2E_SERVERS_BIN:-}" && -x "${E2E_SERVERS_BIN}" ]]; then
                "${E2E_SERVERS_BIN}" "${client_args[@]}" || rc=$?
            else
                (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release -- "${client_args[@]}") || rc=$?
            fi
        fi

        if [[ "${rc}" -eq 0 && "${run_ws}" -eq 1 ]]; then
            local ws_args=(--bench-ws-addr "${addr}" --stack-name uwebsockets --server-pid "${srv_pid}" --iters "${iters}" --concurrency "${concurrency}")
            [[ -n "${warmup}" ]] && ws_args+=(--warmup "${warmup}")
            [[ -n "${workload}" ]] && ws_args+=(--workload "${workload}")
            [[ -n "${target_rps}" ]] && ws_args+=(--target-rps "${target_rps}")
            [[ -n "${json_flag}" ]] && ws_args+=("${json_flag}")
            if [[ -n "${E2E_BENCH_BIN:-}" && -x "${E2E_BENCH_BIN}" ]]; then
                "${E2E_BENCH_BIN}" "${ws_args[@]}" || rc=$?
            else
                (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release -p bench --bin e2e_bench -- "${ws_args[@]}") || rc=$?
            fi
        fi
        exit "${rc}"
    )
}

run_quiche_e2e() {
    local iters="$1" warmup="$2" concurrency="$3" target_rps="$4" json_flag="$5" offline="$6" rustflags="${7:-}" h3_in_flight="${8:-}" workload="${9:-}"
    local quiche_workload=""
    if [[ -n "${workload}" ]]; then
        local _q_items=()
        local _q_kept=()
        local _q_item=""
        IFS=',' read -r -a _q_items <<< "${workload}"
        for _q_item in "${_q_items[@]}"; do
            case "${_q_item}" in
                ws|websocket|ws-deflate|permessage-deflate) ;;
                *) _q_kept+=("${_q_item}") ;;
            esac
        done
        if [[ "${#_q_kept[@]}" -eq 0 ]]; then
            echo "[SKIP] quiche live HTTP/3 E2E skipped (requested --workload '${workload}' contains only WebSocket workloads unsupported by quiche_e2e_bench)" >&2
            return 0
        fi
        quiche_workload="$(IFS=','; printf '%s' "${_q_kept[*]}")"
    fi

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
        if [[ "${offline}" -eq 1 ]]; then
            echo "[SKIP] quiche live HTTP/3 E2E server unavailable (offline mode and ${quiche_bin} not cached; set QUICHE_E2E_BIN to run live QUIC/H3 E2E); refusing to substitute frame/QPACK parser microbench" >&2
            return 0
        fi
        local missing_deps=()
        command -v cmake >/dev/null 2>&1 || missing_deps+=("cmake")
        command -v go >/dev/null 2>&1 || missing_deps+=("go")
        command -v perl >/dev/null 2>&1 || missing_deps+=("perl")
        if ! command -v clang >/dev/null 2>&1 && ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
            missing_deps+=("clang/cc")
        fi
        if [[ ${#missing_deps[@]} -gt 0 ]]; then
            echo "[SKIP] quiche live HTTP/3 E2E server unavailable (missing BoringSSL build toolchain: ${missing_deps[*]};" \
                "set QUICHE_E2E_BIN to run live QUIC/H3 E2E); refusing to substitute frame/QPACK parser microbench" >&2
            return 0
        fi
        if [[ ! -f "${QUICHE_E2E_DIR}/Cargo.toml" ]]; then
            echo "[SKIP] quiche live HTTP/3 E2E server unavailable (missing ${QUICHE_E2E_DIR}/Cargo.toml); refusing to substitute frame/QPACK parser microbench" >&2
            return 0
        fi
        local q_target="${CACHE_DIR}/quiche_e2e_target"
        mkdir -p "$(dirname "${quiche_bin}")" "${q_target}"
        local q_build_err=""
        if ! q_build_err="$(cd "${QUICHE_E2E_DIR}" && RUSTFLAGS="${rustflags}" cargo build --release --target-dir "${q_target}" 2>&1)"; then
            echo "[SKIP] quiche live HTTP/3 E2E server build failed (${q_build_err%%$'\n'*}); refusing to substitute frame/QPACK parser microbench" >&2
            return 0
        fi
        cp "${q_target}/release/quiche_e2e_bench" "${quiche_bin}"
        chmod +x "${quiche_bin}"
    fi

    local q_args=(--iters "${iters}" --concurrency "${concurrency}")
    [[ -n "${warmup}" ]] && q_args+=(--warmup "${warmup}")
    [[ -n "${h3_in_flight}" ]] && q_args+=(--h3-in-flight "${h3_in_flight}")
    [[ -n "${quiche_workload}" ]] && q_args+=(--workload "${quiche_workload}")
    [[ -n "${target_rps}" ]] && q_args+=(--target-rps "${target_rps}")
    [[ -n "${json_flag}" ]] && q_args+=("${json_flag}")
    "${quiche_bin}" "${q_args[@]}"
}

run_httpbin_head_to_head() {
    local variants_csv="$1" suites_csv="$2" comp_dir_arg="$3" json_flag="$4" offline="$5" rustflags="$6" self_test_flag="$7"

    if [[ -n "${HTTPBIN_H2H_RUNNER:-}" && -x "${HTTPBIN_H2H_RUNNER}" ]]; then
        local stub_args=(--variants "${variants_csv}" --suites "${suites_csv}")
        [[ -n "${comp_dir_arg}" ]] && stub_args+=(--competitors-dir "${comp_dir_arg}")
        [[ -n "${json_flag}" ]] && stub_args+=("${json_flag}")
        [[ -n "${self_test_flag}" ]] && stub_args+=("${self_test_flag}")
        "${HTTPBIN_H2H_RUNNER}" "${stub_args[@]}"
        return $?
    fi

    local rb_spec="" rb_url="" rb_sha=""
    if rb_spec="$(load_git_source_spec "rattle-benchmark" "${SCRIPT_DIR}/sources.json" 2>/dev/null)"; then
        IFS=$'\t' read -r rb_url rb_sha <<< "${rb_spec}"
    fi

    local comp_root="${comp_dir_arg:-${RATTLE_BENCHMARK_COMPETITORS_DIR:-}}"
    if [[ -z "${comp_root}" ]]; then
        local cached_rb="${CACHE_DIR}/src/rattle-benchmark"
        if [[ -d "${cached_rb}" && -n "${rb_sha}" && -f "${cached_rb}/.pinned_ref" && "$(cat "${cached_rb}/.pinned_ref")" == "${rb_sha}" ]]; then
            comp_root="${cached_rb}"
        elif [[ "${offline}" -eq 1 ]]; then
            echo "[SKIP] httpbin head-to-head benchmark unavailable (offline mode; set RATTLE_BENCHMARK_COMPETITORS_DIR or pre-populate ${cached_rb})" >&2
            return 0
        elif [[ -n "${rb_url}" && "${rb_sha}" =~ ^[0-9a-f]{40}$ ]] && command -v git >/dev/null 2>&1; then
            rm -rf "${cached_rb}"
            mkdir -p "${cached_rb}"
            if git -C "${cached_rb}" init -q \
                && git -C "${cached_rb}" remote add origin "${rb_url}" \
                && git -C "${cached_rb}" fetch --depth 1 -q origin "${rb_sha}" \
                && git -C "${cached_rb}" checkout -q FETCH_HEAD; then
                echo "${rb_sha}" > "${cached_rb}/.pinned_ref"
                comp_root="${cached_rb}"
            else
                rm -rf "${cached_rb}"
            fi
        fi
    fi

    if [[ -z "${comp_root}" || ! -d "${comp_root}" ]]; then
        echo "[SKIP] httpbin head-to-head benchmark unavailable (missing pinned rattle-benchmark@${rb_sha:0:12} checkout under ${CACHE_DIR}/src/rattle-benchmark)" >&2
        return 0
    fi

    # Resolve nested subdirectory if upstream repository places httpbin ports under a subfolder.
    if [[ ! -d "${comp_root}/httpbin-go" && ! -d "${comp_root}/httpbin-rs-axum" ]]; then
        for sub in "${comp_root}/rattle-benchmark" "${comp_root}/httpbin"; do
            if [[ -d "${sub}/httpbin-go" || -d "${sub}/httpbin-rs-axum" ]]; then
                comp_root="${sub}"
                break
            fi
        done
    fi

    local tools_dir="${REPO_ROOT}/bench/rattle-benchmark/tools"
    local cargo_offline_args=()
    [[ "${offline}" -eq 1 ]] && cargo_offline_args=(--offline)

    # Ensure httpbin_mh release binary exists when requested.
    local mh_bin="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/release/httpbin_mh"
    if [[ ",${variants_csv}," == *,httpbin_mh,* && ! -x "${mh_bin}" ]]; then
        if [[ "${offline}" -eq 1 ]]; then
            echo "[SKIP] httpbin head-to-head benchmark unavailable (offline mode and ${mh_bin} not built)" >&2
            return 0
        fi
        (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo build "${cargo_offline_args[@]}" --release -p bench --bin httpbin_mh >&2) || {
            echo "[SKIP] httpbin head-to-head benchmark unavailable (failed to build httpbin_mh)" >&2
            return 0
        }
    fi

    local IFS_SAVE="${IFS}"
    local req_variants=()
    IFS=',' read -r -a req_variants <<< "${variants_csv}"
    local ready_variants=()
    local v=""
    for v in "${req_variants[@]}"; do
        [[ -n "${v}" ]] || continue
        case "${v}" in
            httpbin_mh|httpbin_mh-mi)
                [[ -x "${mh_bin}" ]] && ready_variants+=("${v}")
                ;;
            rust-axum|rust-axum-mi)
                local axum_bin="${comp_root}/httpbin-rs-axum/target/release/httpbin-rs-axum"
                if [[ ! -x "${axum_bin}" && "${offline}" -eq 0 && -f "${comp_root}/httpbin-rs-axum/Cargo.toml" ]]; then
                    (cd "${comp_root}/httpbin-rs-axum" && RUSTFLAGS="${rustflags}" cargo build --release >&2) || true
                fi
                if [[ -x "${axum_bin}" ]]; then
                    ready_variants+=("${v}")
                else
                    echo "[SKIP] httpbin head-to-head variant '${v}' unavailable (${axum_bin} missing)" >&2
                fi
                ;;
            go|go-gogc)
                local go_bin="${comp_root}/httpbin-go/httpbin-go"
                if [[ ! -x "${go_bin}" && "${offline}" -eq 0 && -d "${comp_root}/httpbin-go" ]] && command -v go >/dev/null 2>&1; then
                    (cd "${comp_root}/httpbin-go" && go build -o "${go_bin}" . >&2) || true
                fi
                if [[ -x "${go_bin}" ]]; then
                    ready_variants+=("${v}")
                else
                    echo "[SKIP] httpbin head-to-head variant '${v}' unavailable (${go_bin} missing)" >&2
                fi
                ;;
            rattle)
                local rattle_bin="${comp_root}/httpbin-rattle/httpbin-rattle"
                if [[ -x "${rattle_bin}" ]]; then
                    ready_variants+=("${v}")
                else
                    echo "[SKIP] httpbin head-to-head variant 'rattle' unavailable (${rattle_bin} missing)" >&2
                fi
                ;;
            *)
                ready_variants+=("${v}")
                ;;
        esac
    done
    IFS="${IFS_SAVE}"

    if [[ "${#ready_variants[@]}" -eq 0 ]]; then
        echo "[SKIP] httpbin head-to-head benchmark unavailable (no requested variants built)" >&2
        return 0
    fi

    local h2h_tmp
    h2h_tmp="$(mktemp -d "${TMPDIR:-/tmp}/httpbin_h2h.XXXXXX")"
    trap 'rm -rf "${h2h_tmp:-}"' RETURN

    local suites_arr=()
    IFS=',' read -r -a suites_arr <<< "${suites_csv}"
    local h2h_outputs=()
    local suite=""
    local rounds=3 duration=10 rate=1000
    if [[ -n "${self_test_flag}" ]]; then
        rounds=1; duration=2; rate=100
    fi

    for suite in "${suites_arr[@]}"; do
        case "${suite}" in
            bench|tail)
                if ! command -v oha >/dev/null 2>&1; then
                    echo "[SKIP] httpbin head-to-head suite '${suite}' unavailable (missing 'oha' load generator)" >&2
                    continue
                fi
                local out_file="${h2h_tmp}/${suite}.json"
                if [[ "${suite}" == "bench" ]]; then
                    python3 -B "${tools_dir}/bench.py" \
                        --competitors-dir "${comp_root}" \
                        --variants "${ready_variants[@]}" \
                        --rounds "${rounds}" --duration "${duration}" --rate "${rate}" \
                        --out "${out_file}" >&2 || return $?
                else
                    python3 -B "${tools_dir}/tail.py" \
                        --competitors-dir "${comp_root}" \
                        --variants "${ready_variants[@]}" \
                        --rounds "${rounds}" --duration "${duration}" --rate "${rate}" \
                        --out "${out_file}" >&2 || return $?
                fi
                [[ -s "${out_file}" ]] && h2h_outputs+=("${suite}:${out_file}")
                ;;
            builds)
                local out_file="${h2h_tmp}/builds.json"
                python3 -B "${tools_dir}/builds.py" \
                    --competitors-dir "${comp_root}" \
                    --variants "${ready_variants[@]}" \
                    --rounds "${rounds}" --slow-rounds "${rounds}" \
                    --out "${out_file}" >&2 || return $?
                [[ -s "${out_file}" ]] && h2h_outputs+=("builds:${out_file}")
                ;;
        esac
    done

    if [[ "${#h2h_outputs[@]}" -eq 0 ]]; then
        return 0
    fi

    if [[ -n "${json_flag}" ]]; then
        python3 -B - "${comp_root}" "${h2h_outputs[@]}" <<'PY'
import json, sys
comp_root = sys.argv[1]
suites = {}
for item in sys.argv[2:]:
    name, path = item.split(":", 1)
    with open(path, "r", encoding="utf-8") as fh:
        suites[name] = json.load(fh)
print(json.dumps({
    "schema_version": 1,
    "stack": "httpbin-head-to-head",
    "competitors_dir": comp_root,
    "suites": suites,
}))
PY
    else
        echo "[httpbin-head-to-head] Completed suites (${suites_csv}) for variants: ${ready_variants[*]}"
    fi
}

run_e2e_main() {
    local iters="200"
    local iters_set="0"
    local warmup=""
    local warmup_set="0"
    local concurrency="4"
    local concurrency_set="0"
    local h2_in_flight=""
    local h3_in_flight=""
    local workload=""
    local server_threads=""
    local protocol=""
    local target_rps=""
    local features=""
    local json_flag=""
    local self_test_flag=""
    local rattle_flag=""
    local run_httpbin_h2h=0
    local httpbin_variants="httpbin_mh,rust-axum,go"
    local httpbin_suites="bench,tail"
    local httpbin_competitors_dir=""
    local run_uws=0
    local run_quiche=0
    local offline=0
    local save_baseline=""
    local compare_baseline=""
    local max_regression_pct=""
    local min_delta_ns=""
    local gate_all_flag=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iters) iters="${2:?missing value for --iters}"; iters_set="1"; shift 2 ;;
            --iters=*) iters="${1#--iters=}"; iters_set="1"; shift ;;
            --warmup) warmup="${2:?missing value for --warmup}"; warmup_set="1"; shift 2 ;;
            --warmup=*) warmup="${1#--warmup=}"; warmup_set="1"; shift ;;
            --concurrency) concurrency="${2:?missing value for --concurrency}"; concurrency_set="1"; shift 2 ;;
            --concurrency=*) concurrency="${1#--concurrency=}"; concurrency_set="1"; shift ;;
            --h2-in-flight) h2_in_flight="${2:?missing value for --h2-in-flight}"; shift 2 ;;
            --h2-in-flight=*) h2_in_flight="${1#--h2-in-flight=}"; shift ;;
            --h3-in-flight) h3_in_flight="${2:?missing value for --h3-in-flight}"; shift 2 ;;
            --h3-in-flight=*) h3_in_flight="${1#--h3-in-flight=}"; shift ;;
            --workload) workload="${2:?missing value for --workload}"; shift 2 ;;
            --workload=*) workload="${1#--workload=}"; shift ;;
            --server-threads) server_threads="${2:?missing value for --server-threads}"; shift 2 ;;
            --server-threads=*) server_threads="${1#--server-threads=}"; shift ;;
            --protocol) protocol="${2:?missing value for --protocol}"; shift 2 ;;
            --protocol=*) protocol="${1#--protocol=}"; shift ;;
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
            --httpbin-head-to-head) run_httpbin_h2h=1; shift ;;
            --httpbin-variants) httpbin_variants="${2:?missing value for --httpbin-variants}"; shift 2 ;;
            --httpbin-variants=*) httpbin_variants="${1#--httpbin-variants=}"; shift ;;
            --httpbin-suites) httpbin_suites="${2:?missing value for --httpbin-suites}"; shift 2 ;;
            --httpbin-suites=*) httpbin_suites="${1#--httpbin-suites=}"; shift ;;
            --httpbin-competitors-dir) httpbin_competitors_dir="${2:?missing value for --httpbin-competitors-dir}"; shift 2 ;;
            --httpbin-competitors-dir=*) httpbin_competitors_dir="${1#--httpbin-competitors-dir=}"; shift ;;
            --uwebsockets) run_uws=1; shift ;;
            --quiche) run_quiche=1; shift ;;
            --save-baseline) save_baseline="${2:?missing value for --save-baseline}"; shift 2 ;;
            --save-baseline=*) save_baseline="${1#--save-baseline=}"; shift ;;
            --baseline|--compare-baseline) compare_baseline="${2:?missing value for $1}"; shift 2 ;;
            --baseline=*) compare_baseline="${1#--baseline=}"; shift ;;
            --compare-baseline=*) compare_baseline="${1#--compare-baseline=}"; shift ;;
            --max-regression-pct) max_regression_pct="${2:?missing value for --max-regression-pct}"; shift 2 ;;
            --max-regression-pct=*) max_regression_pct="${1#--max-regression-pct=}"; shift ;;
            --min-delta-ns) min_delta_ns="${2:?missing value for --min-delta-ns}"; shift 2 ;;
            --min-delta-ns=*) min_delta_ns="${1#--min-delta-ns=}"; shift ;;
            --gate-all) gate_all_flag="--gate-all"; shift ;;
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
    if [[ -n "${h2_in_flight}" && ! "${h2_in_flight}" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: --h2-in-flight must be a positive integer, got '${h2_in_flight}'" >&2
        return 2
    fi
    if [[ -n "${h3_in_flight}" && ! "${h3_in_flight}" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: --h3-in-flight must be a positive integer, got '${h3_in_flight}'" >&2
        return 2
    fi
    if [[ -n "${workload}" ]]; then
        local _wl_item=""
        IFS=',' read -r -a _wl_items <<< "${workload}"
        for _wl_item in "${_wl_items[@]}"; do
            case "${_wl_item}" in
                all|h3-1rtt|h3|h3-0rtt|0rtt|h3-dgram|dgram|wt|webtransport|ws|websocket|ws-deflate|permessage-deflate) ;;
                *)
                    echo "error: --workload contains unknown item '${_wl_item}' (expected all|h3-1rtt|h3-0rtt|h3-dgram|wt|ws|ws-deflate)" >&2
                    return 2
                    ;;
            esac
        done
    fi
    local quiche_in_flight="${h3_in_flight:-${h2_in_flight}}"
    if [[ -n "${server_threads}" && ! "${server_threads}" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: --server-threads must be a positive integer, got '${server_threads}'" >&2
        return 2
    fi
    if [[ -n "${protocol}" && "${protocol}" != "h1" && "${protocol}" != "h2c" && "${protocol}" != "all" ]]; then
        echo "error: --protocol must be one of h1, h2c, all; got '${protocol}'" >&2
        return 2
    fi
    if [[ "${run_httpbin_h2h}" -eq 1 ]]; then
        local _hb_suite=""
        IFS=',' read -r -a _hb_suites <<< "${httpbin_suites}"
        for _hb_suite in "${_hb_suites[@]}"; do
            case "${_hb_suite}" in
                bench|tail|builds) ;;
                *)
                    echo "error: --httpbin-suites contains unknown suite '${_hb_suite}' (expected bench|tail|builds)" >&2
                    return 2
                    ;;
            esac
        done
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
    [[ -n "${h2_in_flight}" ]] && mh_args+=(--h2-in-flight "${h2_in_flight}")
    [[ -n "${h3_in_flight}" ]] && mh_args+=(--h3-in-flight "${h3_in_flight}")
    [[ -n "${workload}" ]] && mh_args+=(--workload "${workload}")
    [[ -n "${server_threads}" ]] && mh_args+=(--server-threads "${server_threads}")
    [[ -n "${target_rps}" ]] && mh_args+=(--target-rps "${target_rps}")
    [[ -n "${json_flag}" ]] && mh_args+=("${json_flag}")
    [[ -n "${self_test_flag}" ]] && mh_args+=("${self_test_flag}")
    [[ -n "${rattle_flag}" ]] && mh_args+=("${rattle_flag}")
    [[ -n "${save_baseline}" ]] && mh_args+=(--save-baseline "${save_baseline}")
    [[ -n "${compare_baseline}" ]] && mh_args+=(--baseline "${compare_baseline}")
    [[ -n "${max_regression_pct}" ]] && mh_args+=(--max-regression-pct "${max_regression_pct}")
    [[ -n "${min_delta_ns}" ]] && mh_args+=(--min-delta-ns "${min_delta_ns}")
    [[ -n "${gate_all_flag}" ]] && mh_args+=("${gate_all_flag}")

    local cargo_offline_args=()
    [[ "${offline}" -eq 1 ]] && cargo_offline_args=(--offline)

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
        (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release -p bench --features h3-quic --bin e2e_bench -- "${mh_args[@]}")

        if [[ -n "${features}" ]]; then
            local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
            [[ "${warmup_set}" == "1" ]] && ext_args+=(--warmup "${warmup}")
            [[ -n "${h2_in_flight}" ]] && ext_args+=(--h2-in-flight "${h2_in_flight}")
            [[ -n "${server_threads}" ]] && ext_args+=(--server-threads "${server_threads}")
            [[ -n "${protocol}" ]] && ext_args+=(--protocol "${protocol}")
            [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
            (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release --features "${features}" -- "${ext_args[@]}")
        fi

        if [[ "${run_uws}" -eq 1 ]]; then
            run_uwebsockets_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "" "${offline}" "${rustflags}" "${server_threads}" "${workload}"
        fi

        if [[ "${run_quiche}" -eq 1 ]]; then
            run_quiche_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "" "${offline}" "${rustflags}" "${quiche_in_flight}" "${workload}"
        fi

        if [[ "${run_httpbin_h2h}" -eq 1 ]]; then
            run_httpbin_head_to_head "${httpbin_variants}" "${httpbin_suites}" "${httpbin_competitors_dir}" "" "${offline}" "${rustflags}" "${self_test_flag}"
        fi
        return 0
    fi

    (
        local json_tmp_dir
        json_tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/run_e2e_json.XXXXXX")"
        trap 'rm -rf "${json_tmp_dir}"' EXIT INT TERM
        local json_parts=()
        local rc=0

        local mh_out="${json_tmp_dir}/01_e2e_bench.json"
        (cd "${REPO_ROOT}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release -p bench --features h3-quic --bin e2e_bench -- "${mh_args[@]}") > "${mh_out}" || rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            exit "${rc}"
        fi
        json_parts+=("${mh_out}")

        if [[ -n "${features}" ]]; then
            local ext_args=(--iters "${ext_iters}" --concurrency "${ext_concurrency}")
            [[ "${warmup_set}" == "1" ]] && ext_args+=(--warmup "${warmup}")
            [[ -n "${h2_in_flight}" ]] && ext_args+=(--h2-in-flight "${h2_in_flight}")
            [[ -n "${server_threads}" ]] && ext_args+=(--server-threads "${server_threads}")
            [[ -n "${protocol}" ]] && ext_args+=(--protocol "${protocol}")
            [[ -n "${target_rps}" ]] && ext_args+=(--target-rps "${target_rps}")
            ext_args+=("${json_flag}")
            local ext_out="${json_tmp_dir}/02_e2e_servers.json"
            (cd "${E2E_EXT_DIR}" && RUSTFLAGS="${rustflags}" cargo run "${cargo_offline_args[@]}" --release --features "${features}" -- "${ext_args[@]}") > "${ext_out}" || rc=$?
            if [[ "${rc}" -ne 0 ]]; then
                exit "${rc}"
            fi
            json_parts+=("${ext_out}")
        fi

        if [[ "${run_uws}" -eq 1 ]]; then
            local uws_out="${json_tmp_dir}/03_uwebsockets.json"
            run_uwebsockets_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}" "${rustflags}" "${server_threads}" "${workload}" > "${uws_out}" || rc=$?
            if [[ "${rc}" -ne 0 ]]; then
                exit "${rc}"
            fi
            json_parts+=("${uws_out}")
        fi

        if [[ "${run_quiche}" -eq 1 ]]; then
            local quiche_out="${json_tmp_dir}/04_quiche.json"
            run_quiche_e2e "${ext_iters}" "${warmup}" "${ext_concurrency}" "${target_rps}" "${json_flag}" "${offline}" "${rustflags}" "${quiche_in_flight}" "${workload}" > "${quiche_out}" || rc=$?
            if [[ "${rc}" -ne 0 ]]; then
                exit "${rc}"
            fi
            json_parts+=("${quiche_out}")
        fi

        if [[ "${run_httpbin_h2h}" -eq 1 ]]; then
            local h2h_out="${json_tmp_dir}/05_httpbin_h2h.json"
            run_httpbin_head_to_head "${httpbin_variants}" "${httpbin_suites}" "${httpbin_competitors_dir}" "${json_flag}" "${offline}" "${rustflags}" "${self_test_flag}" > "${h2h_out}" || rc=$?
            if [[ "${rc}" -ne 0 ]]; then
                exit "${rc}"
            fi
            json_parts+=("${h2h_out}")
        fi

        python3 -B - "${json_parts[@]}" <<'PY' || rc=$?
import json, sys

docs = []
dec = json.JSONDecoder()
for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read().strip()
    if not raw:
        continue
    idx = 0
    n = len(raw)
    while idx < n:
        while idx < n and raw[idx].isspace():
            idx += 1
        if idx >= n:
            break
        obj, idx = dec.raw_decode(raw, idx)
        docs.append(obj)

print(json.dumps({"schema_version": 1, "runs": docs}))
PY
        exit "${rc}"
    )
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_e2e_main "$@"
fi
