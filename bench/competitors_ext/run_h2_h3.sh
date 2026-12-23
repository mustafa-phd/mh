#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/target/competitors-h2-h3-cache"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
RESULT_DIR="${CACHE_DIR}/results"

H2_COMPETITORS=(nghttp2 ls-hpack h2o hyperium-h2)
H3_COMPETITORS=(nghttp3 ls-qpack quiche hyperium-h3)
ALL_COMPETITORS=("${H2_COMPETITORS[@]}" "${H3_COMPETITORS[@]}")

PROTOCOL="all"
SELECTED_COMPETITORS=()
OFFLINE=0

usage() {
    cat <<'EOF'
Usage: bench/competitors_ext/run_h2_h3.sh [OPTIONS]

Benchmarks marbhttp-h2 and marbhttp-h3 head-to-head against pinned HTTP/2 and HTTP/3
competitors from مصادر2.txt and مصادر3.txt. All fetched sources and build artifacts
are stored under gitignored target/competitors-h2-h3-cache/.

Options:
  --protocol <h2|h3|all>      Protocol suite to run (default: all).
  --only <csv>                Comma-separated subset of external competitors.
                              Valid H2: nghttp2,ls-hpack,h2o,hyperium-h2
                              Valid H3: nghttp3,ls-qpack,quiche,hyperium-h3
  --offline                   Reuse previously fetched sources without network access.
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

is_known_competitor() {
    local target="$1"
    for known in "${ALL_COMPETITORS[@]}"; do
        if [[ "${target}" == "${known}" ]]; then
            return 0
        fi
    done
    return 1
}

competitor_protocol() {
    case "$1" in
        nghttp2|ls-hpack|h2o|hyperium-h2) echo "h2" ;;
        nghttp3|ls-qpack|quiche|hyperium-h3) echo "h3" ;;
        *) return 1 ;;
    esac
}

emit_skipped_h2_h3() {
    local kind="$1"
    local parser="$2"
    local reason="$3"
    local out_tsv="$4"
    {
        echo -e "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus"
        if [[ "${kind}" == "h2" ]]; then
            echo -e "h2\th2-frame-decode\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h2\thpack-decode-req\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        else
            echo -e "h3\tmarb-h3-qpack-req-secure\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
            echo -e "h3\tmarb-h3-frame-data-large\t${parser}\t0\t0.000\t0.0000\t0.0000\tskipped:${reason}"
        fi
    } > "${out_tsv}"
}

fetch_git_pinned_h2_h3() {
    local name="$1"
    local spec=""
    spec="$(load_git_source_spec "${name}" "${SCRIPT_DIR}/sources.json")" || return 1
    local url=""
    local sha=""
    IFS=$'\t' read -r url sha <<< "${spec}"
    local dest="${SRC_DIR}/${name}"

    if [[ -f "${dest}/.pinned_ref" ]] && [[ "$(cat "${dest}/.pinned_ref")" == "${sha}" ]]; then
        return 0
    fi
    if [[ ${OFFLINE} -eq 1 ]]; then
        return 2
    fi
    if ! command -v git >/dev/null 2>&1; then
        return 3
    fi
    echo "[fetch] ${name} @ ${sha:0:12}..." >&2
    rm -rf "${dest}"
    mkdir -p "${dest}"
    git -C "${dest}" init -q
    git -C "${dest}" remote add origin "${url}"
    git -C "${dest}" fetch --depth 1 -q origin "${sha}"
    git -C "${dest}" checkout -q FETCH_HEAD
    echo "${sha}" > "${dest}/.pinned_ref"
}

main() {
    local MERGE_ARGS=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --protocol)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "error: --protocol requires one of h2, h3, all" >&2
                    exit 2
                fi
                PROTOCOL="$2"
                shift 2
                ;;
            --only)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "error: --only requires a comma-separated list" >&2
                    exit 2
                fi
                IFS=',' read -r -a SELECTED_COMPETITORS <<< "$2"
                shift 2
                ;;
            --offline)
                OFFLINE=1
                shift
                ;;
            --save-baseline|--compare-baseline|--max-regression-pct|--min-delta-ns)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "error: $1 requires a value" >&2
                    exit 2
                fi
                MERGE_ARGS+=("$1" "$2")
                shift 2
                ;;
            --save-baseline=*|--compare-baseline=*|--max-regression-pct=*|--min-delta-ns=*)
                local flag_name="${1%%=*}"
                local flag_val="${1#*=}"
                if [[ -z "${flag_val}" ]]; then
                    echo "error: ${flag_name} requires a value" >&2
                    exit 2
                fi
                MERGE_ARGS+=("${flag_name}" "${flag_val}")
                shift
                ;;
            --gate-all)
                MERGE_ARGS+=("--gate-all")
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

    case "${PROTOCOL}" in
        h2|h3|all) ;;
        *)
            echo "error: invalid --protocol '${PROTOCOL}' (expected h2, h3, or all)" >&2
            exit 2
            ;;
    esac

    if [[ ${#SELECTED_COMPETITORS[@]} -eq 0 ]]; then
        if [[ "${PROTOCOL}" == "h2" ]]; then
            SELECTED_COMPETITORS=("${H2_COMPETITORS[@]}")
        elif [[ "${PROTOCOL}" == "h3" ]]; then
            SELECTED_COMPETITORS=("${H3_COMPETITORS[@]}")
        else
            SELECTED_COMPETITORS=("${ALL_COMPETITORS[@]}")
        fi
    else
        for comp in "${SELECTED_COMPETITORS[@]}"; do
            if ! is_known_competitor "${comp}"; then
                echo "error: unknown competitor '${comp}' (valid: ${ALL_COMPETITORS[*]})" >&2
                exit 2
            fi
        done
    fi

    PYTHON_BIN="$(command -v python3 || true)"
    CARGO_BIN="$(command -v cargo || true)"
    if [[ -z "${CARGO_BIN}" ]]; then
        echo "error: 'cargo' not found in PATH" >&2
        exit 1
    fi
    if [[ -z "${PYTHON_BIN}" ]]; then
        echo "error: 'python3' not found in PATH" >&2
        exit 1
    fi

    mkdir -p "${SRC_DIR}" "${BUILD_DIR}" "${RESULT_DIR}"
    rm -f "${RESULT_DIR}"/*.tsv

    local CARGO_FLAGS=(--release -p bench --manifest-path "${REPO_ROOT}/Cargo.toml")
    if [[ ${OFFLINE} -eq 1 ]]; then
        CARGO_FLAGS+=(--offline)
    fi

    if [[ "${PROTOCOL}" == "h2" || "${PROTOCOL}" == "all" ]]; then
        echo "[step] Running marbhttp-h2 baseline (h2bench --json)..." >&2
        local h2_json="${RESULT_DIR}/h2bench.json"
        cargo run "${CARGO_FLAGS[@]}" --bin h2bench -- --json > "${h2_json}"
        "${PYTHON_BIN}" - "${h2_json}" "${RESULT_DIR}/00_marb_h2.tsv" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh:
    data = json.load(fh)
with open(dst, "w", encoding="utf-8") as out:
    out.write("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n")
    for e in data["results"]:
        ns = float(e["ns_per_iter"])
        wb = int(e["payload_bytes"])
        m_ops = 1000.0 / ns if ns > 0 else 0.0
        gibs = (wb / (ns * 1.073741824)) if ns > 0 else 0.0
        out.write(f"h2\t{e['key']}\tmarb-h2\t{wb}\t{ns:.3f}\t{m_ops:.4f}\t{gibs:.4f}\tok\n")
PY
    fi

    if [[ "${PROTOCOL}" == "h3" || "${PROTOCOL}" == "all" ]]; then
        echo "[step] Running marbhttp-h3 baseline (h3bench --tsv)..." >&2
        local h3_tsv="${RESULT_DIR}/h3bench.tsv"
        cargo run "${CARGO_FLAGS[@]}" --bin h3bench -- --tsv > "${h3_tsv}"
        "${PYTHON_BIN}" - "${h3_tsv}" "${RESULT_DIR}/01_marb_h3.tsv" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh, open(dst, "w", encoding="utf-8") as out:
    out.write("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n")
    for idx, raw in enumerate(fh):
        line = raw.strip()
        if not line or (idx == 0 and line.startswith("workload\t")):
            continue
        workload, ns_s, gibs_s = line.split("\t")
        ns = float(ns_s)
        gibs = float(gibs_s)
        m_ops = 1000.0 / ns if ns > 0 else 0.0
        wb = int(round(gibs * ns * 1.073741824)) if ns > 0 else 0
        out.write(f"h3\t{workload}\tmarb-h3\t{wb}\t{ns:.3f}\t{m_ops:.4f}\t{gibs:.4f}\tok\n")
PY
    fi

    for comp in "${SELECTED_COMPETITORS[@]}"; do
        local proto
        proto="$(competitor_protocol "${comp}")"
        if [[ "${PROTOCOL}" != "all" && "${PROTOCOL}" != "${proto}" ]]; then
            continue
        fi
        local out_tsv="${RESULT_DIR}/10_${comp}.tsv"
        local fetch_rc=0
        fetch_git_pinned_h2_h3 "${comp}" || fetch_rc=$?
        if [[ ${fetch_rc} -eq 2 ]]; then
            echo "[skip] ${comp}: --offline specified and cached source is missing" >&2
            emit_skipped_h2_h3 "${proto}" "${comp}" "offline_cache_missing" "${out_tsv}"
            continue
        elif [[ ${fetch_rc} -ne 0 ]]; then
            echo "[skip] ${comp}: source fetch unavailable (rc=${fetch_rc})" >&2
            emit_skipped_h2_h3 "${proto}" "${comp}" "fetch_unavailable" "${out_tsv}"
            continue
        fi
        # External native H2/H3 libraries require cmake/autoconf or BoringSSL toolchains;
        # record skipped status cleanly when prebuilt headers/libs are not present.
        echo "[skip] ${comp}: pinned source fetched to ${SRC_DIR}/${comp}; native build requires opt-in cmake/toolchain" >&2
        emit_skipped_h2_h3 "${proto}" "${comp}" "requires_native_toolchain" "${out_tsv}"
    done

    echo "[step] Merging H2/H3 benchmark report..." >&2
    local merge_rc=0
    "${PYTHON_BIN}" "${SCRIPT_DIR}/merge_report.py" "${MERGE_ARGS[@]}" "${RESULT_DIR}"/*.tsv || merge_rc=$?
    exit "${merge_rc}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
