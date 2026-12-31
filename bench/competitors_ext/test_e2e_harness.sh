#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="${SCRIPT_DIR}/e2e_servers"

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# 1. Verify standalone workspace isolation and required competitor feature flags
[[ -f "${E2E_DIR}/Cargo.toml" ]] || fail "missing ${E2E_DIR}/Cargo.toml"
[[ -f "${E2E_DIR}/src/main.rs" ]] || fail "missing ${E2E_DIR}/src/main.rs"
[[ -f "${SCRIPT_DIR}/run_e2e.sh" ]] || fail "missing ${SCRIPT_DIR}/run_e2e.sh"

grep -q '^\[workspace\]' "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml must declare [workspace]"
for feat in axum xitca-web pingora; do
    grep -q "^${feat} = " "${E2E_DIR}/Cargo.toml" || fail "e2e_servers/Cargo.toml missing feature: ${feat}"
    grep -q "feature = \"${feat}\"" "${E2E_DIR}/src/main.rs" || fail "e2e_servers/src/main.rs missing cfg for: ${feat}"
done
pass "e2e_servers standalone crate declares [workspace] and axum/xitca-web/pingora features"

# 2. Verify zero forbidden lint/test-suppression attributes
if grep -rnE '#!?\[(allow|ignore|rustfmt::skip)' "${E2E_DIR}/src"; then
    fail "forbidden attribute found in ${E2E_DIR}/src"
fi
pass "e2e_servers has zero forbidden attributes"

# 3. Verify run_e2e.sh syntax and --help output
bash -n "${SCRIPT_DIR}/run_e2e.sh" || fail "bash -n failed for run_e2e.sh"
bash "${SCRIPT_DIR}/run_e2e.sh" --help | grep -q 'e2e_bench' || fail "run_e2e.sh --help missing e2e_bench"
pass "run_e2e.sh syntax and --help verified"

# 4. Offline compile and smoke run of default std-tcp-baseline target (zero external crates needed)
TMP_BIN="$(mktemp /tmp/e2e_servers_ext_XXXXXX)"
trap 'rm -f "${TMP_BIN}"' EXIT
rustc --edition 2024 -O "${E2E_DIR}/src/main.rs" -o "${TMP_BIN}" || fail "rustc offline compile failed for e2e_servers/src/main.rs"
"${TMP_BIN}" --iters 4 --concurrency 2 --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert len(doc["stacks"]) == 1
s = doc["stacks"][0]
assert s["stack"] == "std-tcp-baseline"
assert s["requests"] == 8
assert s["rps"] > 0
' || fail "e2e_servers offline smoke run failed"
pass "e2e_servers offline build & JSON output verified"
