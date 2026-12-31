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
grep -q '^all-competitors = \["flate2-zlib-ng", "zstd-ext", "brotli-ext"\]' "${CODECS_DIR}/Cargo.toml" || fail "all-competitors must wire flate2-zlib-ng, zstd-ext, brotli-ext"
grep -q '^flate2-rust = \["dep:flate2", "flate2/rust_backend"\]' "${CODECS_DIR}/Cargo.toml" || fail "flate2-rust must explicitly enable flate2/rust_backend"
if grep -q '^flate2 = .*rust_backend' "${CODECS_DIR}/Cargo.toml"; then
    fail "base flate2 dependency must not hardcode rust_backend"
fi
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
for token in mimalloc --corpus mixed --c-zlib-ng --c-brotli; do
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
printf '%s\t%s\t%s\t%s\n' "$PWD" "${CARGO_TARGET_DIR:-}" "${RUSTFLAGS:-}" "$*" >> "${STUB_CARGO_LOG}"
prev=""
for arg in "$@"; do
    if [[ "${prev}" == "--dump-corpus" ]]; then
        mkdir -p "${arg}"
        python3 -B -c 'import os, sys; d=sys.argv[1]; open(os.path.join(d,"payload_4096.bin"),"wb").write(b"A"*4096); open(os.path.join(d,"payload_65536.bin"),"wb").write(b"B"*65536)' "${arg}"
    fi
    prev="${arg}"
done
EOF
chmod +x "${TMP_WORK}/bin/cargo"

check_codecs_rustflags() {
    local in_rf="$1" expected_rf="$2" in_td="${3:-}" expected_td="$4"
    local log_file="${TMP_WORK}/cargo.log"
    : > "${log_file}"
    STUB_CARGO_LOG="${log_file}" PATH="${TMP_WORK}/bin:${PATH}" CARGO_TARGET_DIR="${in_td}" RUSTFLAGS="${in_rf}" \
        bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --self-test --json >/dev/null
    local line_count
    line_count="$(wc -l < "${log_file}" | tr -d '[:space:]')"
    [[ "${line_count}" == "1" ]] || fail "expected 1 stub cargo call for run_codecs.sh, got ${line_count}"
    local line1
    line1="$(sed -n '1p' "${log_file}")"
    [[ "${line1}" == "${CODECS_DIR}"$'\t'"${expected_td}"$'\t'"${expected_rf}"$'\t'*"run --release -- --iters 2 --corpus json --json --self-test" ]] || fail "run_codecs.sh RUSTFLAGS/CARGO_TARGET_DIR mismatch: got '${line1}', expected td='${expected_td}' rf='${expected_rf}'"
}

DEFAULT_CODECS_TD="${REPO_ROOT}/target/competitors_ext_codecs"
check_codecs_rustflags "" "-C target-cpu=native" "" "${DEFAULT_CODECS_TD}"
check_codecs_rustflags "-D warnings" "-D warnings -C target-cpu=native" "" "${DEFAULT_CODECS_TD}"
check_codecs_rustflags "-C target-cpu=x86-64-v3" "-C target-cpu=x86-64-v3" "${TMP_WORK}/custom_td" "${TMP_WORK}/custom_td"
check_codecs_rustflags "-C target-feature=+avx2" "-C target-feature=+avx2" "" "${DEFAULT_CODECS_TD}"
pass "run_codecs.sh offline stub-cargo RUSTFLAGS and CARGO_TARGET_DIR propagation verified"

# 4b. Offline --c-brotli stub execution and missing-binary [SKIP] checks
cat > "${TMP_WORK}/bin/brotli" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    echo "brotli 1.1.0-stub"
    exit 0
fi
out=""
in_file=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -q) shift 2 ;;
        -f|-d) shift ;;
        *) in_file="$1"; shift ;;
    esac
done
cp "${in_file}" "${out}"
EOF
chmod +x "${TMP_WORK}/bin/brotli"

c_brotli_log="${TMP_WORK}/c_brotli_cargo.log"
: > "${c_brotli_log}"
c_brotli_err="$(STUB_CARGO_LOG="${c_brotli_log}" PATH="${TMP_WORK}/bin:${PATH}" CARGO_TARGET_DIR="${TMP_WORK}/stub_td" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --corpus mixed --c-brotli 2>&1 >/dev/null)"
echo "${c_brotli_err}" | grep -q 'external brotli process execution' || fail "--c-brotli output missing process-execution note"
echo "${c_brotli_err}" | grep -q '\[c-brotli\] brotli c-brotli-cli encode size=4096 ' || fail "--c-brotli missing 4096 encode timing"
echo "${c_brotli_err}" | grep -q '\[c-brotli\] brotli c-brotli-cli decode size=65536 ' || fail "--c-brotli missing 65536 decode timing"

mkdir -p "${TMP_WORK}/no_brotli_bin"
ln -sf "${TMP_WORK}/bin/cargo" "${TMP_WORK}/no_brotli_bin/cargo"
for cmd in bash cat cmp cp date dirname env head mkdir mktemp printf python3 rm sed sh tr wc; do
    cmd_path="$(command -v "${cmd}" || true)"
    [[ -n "${cmd_path}" ]] && ln -sf "${cmd_path}" "${TMP_WORK}/no_brotli_bin/${cmd}"
done
skip_err="$(STUB_CARGO_LOG="${c_brotli_log}" PATH="${TMP_WORK}/no_brotli_bin" CARGO_TARGET_DIR="${TMP_WORK}/stub_td" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --c-brotli 2>&1 >/dev/null)"
echo "${skip_err}" | grep -q '\[SKIP\] google/brotli CLI not installed' || fail "--c-brotli missing-binary [SKIP] not emitted"
pass "run_codecs.sh --c-brotli stub encode/decode timing and missing-binary [SKIP] verified"

# 4c. Verify --self-test without explicit --iters omits full-run default --iters 100
st_codecs_log="${TMP_WORK}/selftest_codecs.log"
: > "${st_codecs_log}"
STUB_CARGO_LOG="${st_codecs_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --self-test --json >/dev/null
st_codecs_line="$(sed -n '1p' "${st_codecs_log}")"
[[ "${st_codecs_line}" == *"run --release -- --corpus json --json --self-test" ]] || fail "run_codecs.sh --self-test must not forward default --iters 100: ${st_codecs_line}"
[[ "${st_codecs_line}" != *"--iters"* ]] || fail "run_codecs.sh --self-test unexpectedly forwarded --iters: ${st_codecs_line}"

: > "${st_codecs_log}"
STUB_CARGO_LOG="${st_codecs_log}" PATH="${TMP_WORK}/bin:${PATH}" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --json >/dev/null
full_codecs_line="$(sed -n '1p' "${st_codecs_log}")"
[[ "${full_codecs_line}" == *"run --release -- --iters 100 --corpus json --json" ]] || fail "run_codecs.sh full-run default --iters 100 mismatch: ${full_codecs_line}"
pass "run_codecs.sh --self-test fast-iteration default contract verified"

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

"${TMP_BIN}" --corpus mixed --dump-corpus "${TMP_WORK}/dumped" || fail "codecs --dump-corpus failed"
[[ "$(wc -c < "${TMP_WORK}/dumped/payload_4096.bin" | tr -d '[:space:]')" == "4096" ]] || fail "--dump-corpus payload_4096.bin size mismatch"
[[ "$(wc -c < "${TMP_WORK}/dumped/payload_65536.bin" | tr -d '[:space:]')" == "65536" ]] || fail "--dump-corpus payload_65536.bin size mismatch"

pass "codecs offline build & 20-row JSON/TSV + web/mixed multi-block corpus + --dump-corpus smoke run verified"
