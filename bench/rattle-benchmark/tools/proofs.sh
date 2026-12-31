#!/usr/bin/env bash
set -euo pipefail
# Build times of Rattle verification proofs (defaults to repo-relative
# verification/rattle and //:all_contracts; override via PROOF_DIR and
# PROOF_TARGET). Copies PROOF_DIR into an isolated temporary workspace so the
# repository working tree is never mutated in place.
#
# For mustafa-phd/mh's own formal verification proofs, see:
#   antt check --no-cache verification/antt/src
#   bash verification/rattle/setup_rattle.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
PROOF_DIR="${PROOF_DIR:-${REPO_ROOT}/verification/rattle}"
PROOF_TARGET="${PROOF_TARGET:-//:all_contracts}"
ROUNDS="${ROUNDS:-3}"

if [[ ! -d "${PROOF_DIR}" ]]; then
    echo "error: PROOF_DIR not found: ${PROOF_DIR}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh-proofs-bench.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT
cp -R "${PROOF_DIR}/." "${WORK_DIR}/"
cd "${WORK_DIR}"

bazel build "${PROOF_TARGET}" >/dev/null 2>&1
for round in $(seq 1 "${ROUNDS}"); do
    log_file="${WORK_DIR}/proof-round-${round}.log"
    start_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
    code=0
    bazel build --nocache_test_results "${PROOF_TARGET}" >"${log_file}" 2>&1 || code=$?
    end_ns="$(python3 -B -c 'import time; print(time.perf_counter_ns())')"
    secs="$(python3 -B -c 'import sys; print(f"{(int(sys.argv[2]) - int(sys.argv[1])) / 1e9:.4f}")' "${start_ns}" "${end_ns}")"
    printf '{"round": %s, "target": "%s", "exit": %s, "seconds": %s}\n' "${round}" "${PROOF_TARGET}" "${code}" "${secs}"
done
