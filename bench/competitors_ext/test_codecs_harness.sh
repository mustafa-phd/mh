#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CODECS_DIR="${SCRIPT_DIR}/codecs"

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# 1. Verify standalone workspace isolation, marbhttp-body path dep, and competitor/allocator features
[[ -f "${CODECS_DIR}/Cargo.toml" ]] || fail "missing ${CODECS_DIR}/Cargo.toml"
[[ -f "${CODECS_DIR}/src/main.rs" ]] || fail "missing ${CODECS_DIR}/src/main.rs"
[[ -f "${SCRIPT_DIR}/run_codecs.sh" ]] || fail "missing ${SCRIPT_DIR}/run_codecs.sh"

grep -q '^\[workspace\]' "${CODECS_DIR}/Cargo.toml" || fail "codecs/Cargo.toml must declare [workspace]"
grep -q 'marbhttp-body = { path = "../../../marbhttp-body" }' "${CODECS_DIR}/Cargo.toml" || fail "codecs/Cargo.toml missing marbhttp-body path dep"
for feat in flate2-rust flate2-zlib-ng zstd-ext brotli-ext mimalloc all-competitors; do
    grep -q "^${feat} = " "${CODECS_DIR}/Cargo.toml" || fail "codecs/Cargo.toml missing feature: ${feat}"
done
pass "codecs standalone crate declares [workspace], marbhttp-body dep, and competitor + mimalloc features"

# 2. Verify zero forbidden lint/test-suppression attributes
if grep -rnE '#!?\[(allow|ignore|rustfmt::skip)' "${CODECS_DIR}/src"; then
    fail "forbidden attribute found in ${CODECS_DIR}/src"
fi
pass "codecs harness has zero forbidden attributes"

# 3. Verify run_codecs.sh syntax, --help output, and shared gate_native_rustflags() SIMD contract
bash -n "${REPO_ROOT}/scripts/_bench_gate_common.sh" "${SCRIPT_DIR}/common.sh" "${SCRIPT_DIR}/run_codecs.sh" || fail "bash -n failed for gate/common/run_codecs.sh"
grep -q '_bench_gate_common\.sh' "${SCRIPT_DIR}/run_codecs.sh" || fail "run_codecs.sh must source scripts/_bench_gate_common.sh"
grep -q 'gate_native_rustflags' "${SCRIPT_DIR}/run_codecs.sh" || fail "run_codecs.sh must reuse gate_native_rustflags"
help_out="$(bash "${SCRIPT_DIR}/run_codecs.sh" --help)"
for token in mimalloc --corpus --c-zlib-ng --c-brotli; do
    echo "${help_out}" | grep -q -- "${token}" || fail "run_codecs.sh --help missing ${token}"
done
(
    source "${SCRIPT_DIR}/run_codecs.sh"
    [[ "$(gate_native_rustflags "")" == "-C target-cpu=native" ]] || fail "gate_native_rustflags('') mismatch"
    [[ "$(gate_native_rustflags "-D warnings")" == "-D warnings -C target-cpu=native" ]] || fail "gate_native_rustflags('-D warnings') mismatch"
    [[ "$(gate_native_rustflags "-C target-cpu=x86-64-v3")" == "-C target-cpu=x86-64-v3" ]] || fail "gate_native_rustflags target-cpu override mismatch"
    [[ "$(gate_native_rustflags "-C target-feature=+avx2")" == "-C target-feature=+avx2" ]] || fail "gate_native_rustflags target-feature override mismatch"
) || fail "run_codecs.sh gate_native_rustflags contract check failed"
pass "run_codecs.sh syntax, --help, and gate_native_rustflags() verified"

# 4. Offline stub-cargo RUSTFLAGS propagation test for run_codecs.sh
TMP_WORK="$(mktemp -d /tmp/codecs_harness_test_XXXXXX)"
TMP_BIN="${TMP_WORK}/codecs_ext_bench"
cleanup_all() { rm -rf "${TMP_WORK}"; }
trap cleanup_all EXIT

mkdir -p "${TMP_WORK}/bin"
cat > "${TMP_WORK}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\t%s\t%s\n' "$PWD" "${RUSTFLAGS:-}" "$*" >> "${STUB_CARGO_LOG}"
EOF
chmod +x "${TMP_WORK}/bin/cargo"

check_codecs_rustflags() {
    local in_rf="$1" expected_rf="$2"
    local log_file="${TMP_WORK}/cargo.log"
    : > "${log_file}"
    STUB_CARGO_LOG="${log_file}" PATH="${TMP_WORK}/bin:${PATH}" RUSTFLAGS="${in_rf}" \
        bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --self-test --json >/dev/null
    local line_count
    line_count="$(wc -l < "${log_file}" | tr -d '[:space:]')"
    [[ "${line_count}" == "1" ]] || fail "expected 1 stub cargo call for run_codecs.sh, got ${line_count}"
    local line1
    line1="$(sed -n '1p' "${log_file}")"
    [[ "${line1}" == "${CODECS_DIR}"$'\t'"${expected_rf}"$'\t'*"run --release -- --iters 2 --corpus json --json --self-test" ]] || fail "run_codecs.sh RUSTFLAGS mismatch: got '${line1}', expected '${expected_rf}'"
}

check_codecs_rustflags "" "-C target-cpu=native"
check_codecs_rustflags "-D warnings" "-D warnings -C target-cpu=native"
check_codecs_rustflags "-C target-cpu=x86-64-v3" "-C target-cpu=x86-64-v3"
check_codecs_rustflags "-C target-feature=+avx2" "-C target-feature=+avx2"
pass "run_codecs.sh offline stub-cargo RUSTFLAGS propagation verified"

# 5. Offline compile and smoke run against local marbhttp-body crate (zero crates.io access needed)
BUILD_META="$(cd "${REPO_ROOT}" && cargo build --offline -p marbhttp-body --message-format=json 2>/dev/null | python3 -B -c '
import json, os, sys
rlib = ""
dirs = []
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") != "compiler-artifact":
        continue
    for f in msg.get("filenames", []):
        if f.endswith(".rlib"):
            d = os.path.dirname(f)
            if d not in dirs:
                dirs.append(d)
            if msg.get("target", {}).get("name") in ("marbhttp_body", "marbhttp-body"):
                rlib = f
print(rlib)
for d in dirs:
    print(d)
')"
MARB_RLIB="$(echo "${BUILD_META}" | head -n 1)"
[[ -n "${MARB_RLIB}" && -f "${MARB_RLIB}" ]] || fail "could not locate compiled libmarbhttp_body rlib"

LINK_ARGS=()
while IFS= read -r dir; do
    [[ -n "${dir}" ]] && LINK_ARGS+=(-L "dependency=${dir}")
done < <(echo "${BUILD_META}" | tail -n +2)

rustc --edition 2024 -O "${CODECS_DIR}/src/main.rs" \
    --extern "marbhttp_body=${MARB_RLIB}" \
    "${LINK_ARGS[@]}" \
    -o "${TMP_BIN}" || fail "rustc offline compile failed for codecs/src/main.rs"

"${TMP_BIN}" --self-test --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert doc["allocator"] == "system"
rows = doc["results"]
assert len(rows) == 20, f"expected 20 rows (5 codecs x 2 dirs x 2 sizes), got {len(rows)}"
codecs = {r["codec"] for r in rows}
assert codecs == {"deflate", "zlib", "gzip", "zstd", "brotli"}, codecs
sizes = {r["size_bytes"] for r in rows}
assert sizes == {4096, 65536}, sizes
for r in rows:
    assert r["compressed_bytes"] > 0
    assert r["mib_per_s"] > 0
' || fail "codecs offline JSON smoke run failed"

"${TMP_BIN}" --self-test --tsv | python3 -B -c '
import sys
lines = [l.strip() for l in sys.stdin if l.strip()]
assert len(lines) == 21, f"expected header + 20 TSV rows, got {len(lines)}"
assert lines[0].startswith("allocator\tcodec\tengine\t")
' || fail "codecs offline TSV smoke run failed"

"${TMP_BIN}" --self-test --corpus web --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert doc["corpus"] == "web"
assert len(doc["results"]) == 20
' || fail "codecs offline web corpus JSON smoke run failed"

"${TMP_BIN}" --self-test --corpus mixed --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert doc["corpus"] == "mixed"
assert len(doc["results"]) == 20
' || fail "codecs offline mixed corpus JSON smoke run failed"

pass "codecs offline build & 20-row JSON/TSV + web/mixed multi-block corpus smoke run verified"
