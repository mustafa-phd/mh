#!/usr/bin/env bash
set -euo pipefail
# Build times and verification checks of AnTT (Stage 1) and Rattle (Stage 2)
# formal proofs (defaults to repo-relative verification/rattle and
# //:all_contracts; override via PROOF_DIR, PROOF_TARGET, and RATTLE_DIR).
# Copies PROOF_DIR into an isolated temporary workspace so the repository
# working tree is never mutated in place.
#
# For mustafa-phd/mh's own formal verification proofs, see:
#   antt check --no-cache verification/antt/src
#   bash verification/rattle/setup_rattle.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
ANTT_DIR="${ANTT_DIR:-${REPO_ROOT}/verification/antt/src}"
PROOF_DIR="${PROOF_DIR:-${REPO_ROOT}/verification/rattle}"
PROOF_TARGET="${PROOF_TARGET:-//:all_contracts}"
ROUNDS="${ROUNDS:-3}"
ALLOW_UNPROVED="${ALLOW_UNPROVED:-0}"
REQUIRE_ANTT="${REQUIRE_ANTT:-0}"
EXTRA_BAZEL_FLAGS="${EXTRA_BAZEL_FLAGS:-}"

# Guardrail: verified proof runs must never silently bypass proofs via --unproved
# unless explicitly opted in with ALLOW_UNPROVED=1.
for arg in "$@" ${EXTRA_BAZEL_FLAGS}; do
    case "${arg}" in
        --unproved|*--unproved*)
            if [[ "${ALLOW_UNPROVED}" != "1" ]]; then
                echo "error: refusing to bypass proofs with --unproved (set ALLOW_UNPROVED=1 to explicitly opt in)" >&2
                exit 2
            fi
            ;;
    esac
done

if [[ ! -d "${PROOF_DIR}" ]]; then
    echo "error: PROOF_DIR not found: ${PROOF_DIR}" >&2
    exit 1
fi

# Stage 1: run standalone AnTT protocol model verification when `antt` is available
# (or fail non-zero when REQUIRE_ANTT=1).
ANTT_BIN="${ANTT_BIN:-}"
if [[ -z "${ANTT_BIN}" ]]; then
    if command -v antt >/dev/null 2>&1; then
        ANTT_BIN="$(command -v antt)"
    elif [[ -x "${HOME}/.local/bin/antt" ]]; then
        ANTT_BIN="${HOME}/.local/bin/antt"
    fi
fi

if [[ -d "${ANTT_DIR}" ]]; then
    if [[ -n "${ANTT_BIN}" && -x "${ANTT_BIN}" ]]; then
        antt_log="$(mktemp "${TMPDIR:-/tmp}/mh-antt-check.XXXXXX.log")"
        antt_start_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
        antt_code=0
        "${ANTT_BIN}" check --no-cache "${ANTT_DIR}" >"${antt_log}" 2>&1 || antt_code=$?
        antt_end_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
        antt_secs="$(python3 -B -c 'import sys; print(f"{(int(sys.argv[2]) - int(sys.argv[1])) / 1e9:.4f}")' "${antt_start_ns}" "${antt_end_ns}")"
        printf '{"stage": "antt", "target": "%s", "exit": %s, "seconds": %s}\n' "${ANTT_DIR}" "${antt_code}" "${antt_secs}"
        if [[ "${antt_code}" -ne 0 ]]; then
            echo "error: Stage 1 AnTT check failed (exit ${antt_code}) for ${ANTT_DIR}:" >&2
            tail -n 120 "${antt_log}" >&2 || true
            rm -f "${antt_log}"
            exit "${antt_code}"
        fi
        rm -f "${antt_log}"
    elif [[ "${REQUIRE_ANTT}" == "1" ]]; then
        echo "error: Stage 1 AnTT check required (REQUIRE_ANTT=1) but antt binary not found (set ANTT_BIN or install antt)" >&2
        exit 1
    else
        echo "note: skipping Stage 1 AnTT check (antt binary not found; set ANTT_BIN or REQUIRE_ANTT=1)" >&2
    fi
fi

# Resolve Stage 2 Rattle module path for --override_module=rattle=...
resolve_rattle_module_dir() {
    local cand="$1"
    if [[ -f "${cand}/MODULE.bazel" && -x "${cand}/build/rattle" ]]; then
        printf '%s\n' "${cand}"
        return 0
    fi
    if [[ -f "${cand}/rattle/MODULE.bazel" && -x "${cand}/rattle/build/rattle" ]]; then
        printf '%s\n' "${cand}/rattle"
        return 0
    fi
    return 1
}

RATTLE_CANDIDATE="${RATTLE_DIR:-${MH_RATTLE_DIR:-}}"
RATTLE_MODULE_DIR=""
if [[ -n "${RATTLE_CANDIDATE}" ]]; then
    if ! RATTLE_MODULE_DIR="$(resolve_rattle_module_dir "${RATTLE_CANDIDATE}")"; then
        echo "error: RATTLE_DIR does not contain a bootstrapped Rattle module (MODULE.bazel + build/rattle): ${RATTLE_CANDIDATE}" >&2
        exit 1
    fi
else
    for default_cand in \
        "${XDG_CACHE_HOME:-${HOME}/.cache}/mh-rattle" \
        "${REPO_ROOT}/../rattle" \
        "/opt/rattle"
    do
        if [[ -d "${default_cand}" ]] && RATTLE_MODULE_DIR="$(resolve_rattle_module_dir "${default_cand}")"; then
            break
        fi
    done
fi

if [[ -z "${RATTLE_MODULE_DIR}" ]]; then
    echo "error: pre-built Rattle module not found. Set RATTLE_DIR (or MH_RATTLE_DIR) to a bootstrapped Rattle checkout containing MODULE.bazel and build/rattle, or run: bash verification/rattle/setup_rattle.sh" >&2
    exit 1
fi

BAZEL_BIN=""
if command -v bazelisk >/dev/null 2>&1; then
    BAZEL_BIN="$(command -v bazelisk)"
elif command -v bazel >/dev/null 2>&1; then
    BAZEL_BIN="$(command -v bazel)"
else
    echo "error: bazelisk (or bazel) not found on PATH" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh-proofs-bench.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT
cp -R "${PROOF_DIR}/." "${WORK_DIR}/"
cd "${WORK_DIR}"

BAZEL_ARGS=("--override_module=rattle=${RATTLE_MODULE_DIR}")
if [[ -n "${EXTRA_BAZEL_FLAGS}" ]]; then
    # shellcheck disable=SC2206
    BAZEL_ARGS+=(${EXTRA_BAZEL_FLAGS})
fi
if [[ "$#" -gt 0 ]]; then
    BAZEL_ARGS+=("$@")
fi

PROOF_MARKER="${PROOF_MARKER:-${REPO_ROOT}/target/rattle-verified-proofs}"
PROOF_LOG_DIR="${PROOF_LOG_DIR:-}"
if [[ -n "${PROOF_LOG_DIR}" ]]; then
    mkdir -p "${PROOF_LOG_DIR}"
fi

failed_rounds=0
for round in $(seq 1 "${ROUNDS}"); do
    "${BAZEL_BIN}" clean >/dev/null 2>&1 || true
    log_file="${PROOF_LOG_DIR:+${PROOF_LOG_DIR}/proof-round-${round}.log}"
    log_file="${log_file:-${WORK_DIR}/proof-round-${round}.log}"
    start_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
    code=0
    "${BAZEL_BIN}" build "${BAZEL_ARGS[@]}" "${PROOF_TARGET}" >"${log_file}" 2>&1 || code=$?
    end_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
    secs="$(python3 -B -c 'import sys; print(f"{(int(sys.argv[2]) - int(sys.argv[1])) / 1e9:.4f}")' "${start_ns}" "${end_ns}")"
    printf '{"round": %s, "target": "%s", "exit": %s, "seconds": %s}\n' "${round}" "${PROOF_TARGET}" "${code}" "${secs}"
    if [[ "${code}" -ne 0 ]]; then
        echo "error: Stage 2 proof round ${round} failed (exit ${code}) for ${PROOF_TARGET}:" >&2
        tail -n 120 "${log_file}" >&2 || true
        failed_rounds=$((failed_rounds + 1))
    fi
done

if [[ "${failed_rounds}" -ne 0 ]]; then
    echo "error: ${failed_rounds}/${ROUNDS} proof round(s) failed for ${PROOF_TARGET}" >&2
    exit 1
fi

if [[ "${ALLOW_UNPROVED}" != "1" ]]; then
    sources_sha256="$(python3 -B - "${PROOF_DIR}" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
h = hashlib.sha256()
for p in sorted(root.rglob("*")):
    if p.is_file() and (p.suffix in (".rt", ".antt") or p.name in ("BUILD.bazel", "MODULE.bazel")):
        rel = p.relative_to(root).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
print(h.hexdigest())
PY
)"
    git_head="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || printf 'unknown')"
    marker_payload="verified target=${PROOF_TARGET} rounds=${ROUNDS} sources_sha256=${sources_sha256} git_head=${git_head} timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    mkdir -p "$(dirname "${PROOF_MARKER}")"
    printf '%s\n' "${marker_payload}" >"${PROOF_MARKER}"
    if [[ -d "${REPO_ROOT}/bench/rattle-benchmark/httpbin-rattle" ]]; then
        printf '%s\n' "${marker_payload}" >"${REPO_ROOT}/bench/rattle-benchmark/httpbin-rattle/.verified-proofs"
    fi
fi
