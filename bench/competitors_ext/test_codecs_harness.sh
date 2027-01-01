#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CODECS_DIR="${SCRIPT_DIR}/codecs"

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# 1. Verify standalone workspace isolation, marbhttp-body path dep, and competitor/allocator features
[[ -f "${CODECS_DIR}/Cargo.toml" ]] || fail "missing ${CODECS_DIR}/Cargo.toml"
[[ -f "${CODECS_DIR}/Cargo.lock" ]] || fail "missing pinned ${CODECS_DIR}/Cargo.lock"
[[ -f "${CODECS_DIR}/src/main.rs" ]] || fail "missing ${CODECS_DIR}/src/main.rs"
[[ -f "${CODECS_DIR}/c_brotli_bench.c" ]] || fail "missing in-process ${CODECS_DIR}/c_brotli_bench.c"
[[ -f "${SCRIPT_DIR}/run_codecs.sh" ]] || fail "missing ${SCRIPT_DIR}/run_codecs.sh"
if grep -q 'subprocess\.run' "${SCRIPT_DIR}/run_codecs.sh"; then
    fail "run_codecs.sh must not invoke subprocess brotli CLI"
fi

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
for token in mimalloc --corpus mixed --c-zlib-ng --c-brotli --mode --chunk-size --save-baseline --compare-baseline; do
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

# 4b. Offline --c-brotli in-process execution and missing-toolchain [SKIP] checks
c_brotli_log="${TMP_WORK}/c_brotli_cargo.log"
: > "${c_brotli_log}"
if command -v gcc >/dev/null 2>&1 && pkg-config --exists libbrotlienc libbrotlidec 2>/dev/null; then
    c_brotli_err="$(STUB_CARGO_LOG="${c_brotli_log}" PATH="${TMP_WORK}/bin:${PATH}" CARGO_TARGET_DIR="${TMP_WORK}/stub_td" \
        bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --corpus mixed --mode all --c-brotli 2>&1 >/dev/null)"
    echo "${c_brotli_err}" | grep -q 'in-process libbrotli' || fail "--c-brotli output missing in-process libbrotli header: ${c_brotli_err}"
    echo "${c_brotli_err}" | grep -q '\[c-brotli\] brotli c-libbrotli oneshot encode size=4096 ' || fail "--c-brotli missing 4096 oneshot encode timing"
    echo "${c_brotli_err}" | grep -q '\[c-brotli\] brotli c-libbrotli streaming decode size=65536 ' || fail "--c-brotli missing 65536 streaming decode timing"
else
    cat > "${TMP_WORK}/bin/stub_c_brotli" <<'EOF'
#!/usr/bin/env bash
echo "[c-brotli] in-process libbrotli 1.1.0-stub (reused arena/state, zero subprocess/disk I/O)" >&2
echo "[c-brotli] brotli c-libbrotli oneshot encode size=4096 comp=1024 ratio=0.2500 ns/iter=100.0 MiB/s=39.06" >&2
echo "[c-brotli] brotli c-libbrotli streaming decode size=65536 comp=16384 ratio=0.2500 ns/iter=200.0 MiB/s=312.50" >&2
EOF
    chmod +x "${TMP_WORK}/bin/stub_c_brotli"
    c_brotli_err="$(STUB_CARGO_LOG="${c_brotli_log}" PATH="${TMP_WORK}/bin:${PATH}" CARGO_TARGET_DIR="${TMP_WORK}/stub_td" \
        C_BROTLI_BIN="${TMP_WORK}/bin/stub_c_brotli" \
        bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --corpus mixed --mode all --c-brotli 2>&1 >/dev/null)"
    echo "${c_brotli_err}" | grep -q 'in-process libbrotli' || fail "--c-brotli stub output missing in-process header"
fi

mkdir -p "${TMP_WORK}/no_cc_bin"
ln -sf "${TMP_WORK}/bin/cargo" "${TMP_WORK}/no_cc_bin/cargo"
for cmd in bash cat cmp cp date dirname env head mkdir mktemp printf python3 rm sed sh tr wc; do
    cmd_path="$(command -v "${cmd}" || true)"
    [[ -n "${cmd_path}" ]] && ln -sf "${cmd_path}" "${TMP_WORK}/no_cc_bin/${cmd}"
done
skip_err="$(STUB_CARGO_LOG="${c_brotli_log}" PATH="${TMP_WORK}/no_cc_bin" CARGO_TARGET_DIR="${TMP_WORK}/stub_td_nocc" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --c-brotli 2>&1 >/dev/null)"
echo "${skip_err}" | grep -q '\[SKIP\] in-process C libbrotli unavailable' || fail "--c-brotli missing-compiler [SKIP] not emitted: ${skip_err}"
pass "run_codecs.sh --c-brotli in-process encode/decode timing and missing-toolchain [SKIP] verified"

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

# 6. Verify streaming chunked workloads, custom sizes, and baseline regression gate
"${TMP_BIN}" --self-test --corpus web --mode all --chunk-size 1024 --sizes 4096,16384 --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["mode"] == "all" and doc["chunk_size"] == 1024
rows = doc["results"]
assert len(rows) == 40, f"expected 40 rows (5 codecs x 2 modes x 2 dirs x 2 sizes), got {len(rows)}"
modes = {r["mode"] for r in rows}
assert modes == {"oneshot", "streaming"}, modes
sizes = {r["size_bytes"] for r in rows}
assert sizes == {4096, 16384}, sizes
' || fail "codecs streaming + custom sizes smoke run failed"

BASE_JSON="${TMP_WORK}/codecs_baseline.json"
"${TMP_BIN}" --self-test --corpus web --mode streaming --save-baseline "${BASE_JSON}" --json >/dev/null || fail "codecs --save-baseline failed"
"${TMP_BIN}" --self-test --corpus web --mode streaming --compare-baseline "${BASE_JSON}" --max-regression-pct 500.0 --min-delta-ns 1000000.0 --json >/dev/null || fail "codecs --compare-baseline pass gate failed"

python3 -B - "${BASE_JSON}" "${TMP_WORK}/codecs_regressed.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for r in doc["results"]:
    r["ns_per_iter"] = 1.0
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(doc, fh, separators=(",", ":"))
PY
reg_rc=0
"${TMP_BIN}" --self-test --corpus web --mode streaming --compare-baseline "${TMP_WORK}/codecs_regressed.json" --max-regression-pct 1.0 --min-delta-ns 1.0 --json >/dev/null 2>&1 || reg_rc=$?
[[ "${reg_rc}" -eq 1 ]] || fail "codecs --compare-baseline expected exit 1 on regression, got ${reg_rc}"

# Verify zero-overlap baseline exits non-zero (must not silently pass with exit 0)
cat > "${TMP_WORK}/codecs_disjoint.json" <<'EOF'
{"schema_version":1,"results":[{"codec":"gzip","engine":"marbhttp-body","mode":"oneshot","direction":"encode","size_bytes":12345,"ns_per_iter":100.0}]}
EOF
zero_rc=0
"${TMP_BIN}" --self-test --corpus web --mode streaming --compare-baseline "${TMP_WORK}/codecs_disjoint.json" --max-regression-pct 1.0 --min-delta-ns 1.0 --json >/dev/null 2>&1 || zero_rc=$?
[[ "${zero_rc}" -ne 0 ]] || fail "codecs --compare-baseline expected non-zero exit on zero-overlap baseline, got 0"

# Verify external competitor regression does NOT fail gate while marbhttp rows pass
python3 -B - "${BASE_JSON}" "${TMP_WORK}/codecs_ext_only_reg.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
doc["results"].append({"codec": "zstd", "engine": "zstd-c", "mode": "streaming", "direction": "encode", "size_bytes": 4096, "ns_per_iter": 0.1})
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(doc, fh, separators=(",", ":"))
PY
"${TMP_BIN}" --self-test --corpus web --mode streaming --compare-baseline "${TMP_WORK}/codecs_ext_only_reg.json" --max-regression-pct 500.0 --min-delta-ns 1000000.0 --json >/dev/null || fail "codecs --compare-baseline must not fail on external competitor rows"

# Verify --json + --c-brotli keeps stdout strictly valid JSON (C brotli isolated to stderr)
cat > "${TMP_WORK}/bin/stub_c_brotli_stdout" <<'EOF'
#!/usr/bin/env bash
echo "[c-brotli] stray stdout line must be redirected to stderr"
echo "[c-brotli] stderr timing line" >&2
EOF
chmod +x "${TMP_WORK}/bin/stub_c_brotli_stdout"
cat > "${TMP_WORK}/bin/cargo_json" <<'EOF'
#!/usr/bin/env bash
prev=""
for arg in "$@"; do
    if [[ "${prev}" == "--dump-corpus" ]]; then
        mkdir -p "${arg}"
        echo "noisy dump stdout"
        exit 0
    fi
    prev="${arg}"
done
echo '{"schema_version":1,"results":[]}'
EOF
chmod +x "${TMP_WORK}/bin/cargo_json"
mkdir -p "${TMP_WORK}/json_bin"
ln -sf "${TMP_WORK}/bin/cargo_json" "${TMP_WORK}/json_bin/cargo"
json_out="$(PATH="${TMP_WORK}/json_bin:${PATH}" CARGO_TARGET_DIR="${TMP_WORK}/stub_td_json" \
    C_BROTLI_BIN="${TMP_WORK}/bin/stub_c_brotli_stdout" \
    bash "${SCRIPT_DIR}/run_codecs.sh" --iters 2 --json --c-brotli 2>/dev/null)"
echo "${json_out}" | python3 -B -c 'import json, sys; d = json.load(sys.stdin); assert d["schema_version"] == 1' || fail "run_codecs.sh --json --c-brotli polluted stdout: ${json_out}"

# 7. Verify pretty-printed JSON baseline parsing, --flag=value CLI, zero-iter rejection, and C Brotli baseline inclusion
PRETTY_BASE="${TMP_WORK}/codecs_pretty_baseline.json"
python3 -B - "${BASE_JSON}" "${PRETTY_BASE}" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
PY
"${TMP_BIN}" --self-test --corpus=web --mode=streaming --compare-baseline="${PRETTY_BASE}" --max-regression-pct=500.0 --min-delta-ns=1000000.0 --json >/dev/null || fail "codecs pretty-printed baseline or --flag=value failed"

zero_iters_rc=0
"${TMP_BIN}" --iters 0 --json >/dev/null 2>&1 || zero_iters_rc=$?
[[ "${zero_iters_rc}" -eq 2 ]] || fail "codecs --iters 0 expected exit 2, got ${zero_iters_rc}"

zero_iters_eq_rc=0
"${TMP_BIN}" --iters=0 --json >/dev/null 2>&1 || zero_iters_eq_rc=$?
[[ "${zero_iters_eq_rc}" -eq 2 ]] || fail "codecs --iters=0 expected exit 2, got ${zero_iters_eq_rc}"

CB_ROWS_LOG="${TMP_WORK}/cb_rows.log"
cat > "${CB_ROWS_LOG}" <<'EOF'
[c-brotli] in-process libbrotli 1.1.0 (reused arena/state)
[c-brotli] brotli c-libbrotli streaming encode size=4096 comp=1024 ratio=0.2500 ns/iter=1500.0 MiB/s=2604.17
[c-brotli] brotli c-libbrotli streaming decode size=4096 comp=1024 ratio=0.2500 ns/iter=900.0 MiB/s=4340.28
EOF
CB_BASE="${TMP_WORK}/codecs_cb_baseline.json"
"${TMP_BIN}" --self-test --corpus=web --mode=streaming --sizes=4096 --c-brotli-file="${CB_ROWS_LOG}" --save-baseline="${CB_BASE}" --json | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
cb = [r for r in doc["results"] if r["engine"] == "c-libbrotli"]
assert len(cb) == 2, f"expected 2 c-libbrotli rows, got {len(cb)}"
assert {r["direction"] for r in cb} == {"encode", "decode"}
' || fail "codecs --c-brotli-file rows missing from JSON output"
"${TMP_BIN}" --self-test --corpus=web --mode=streaming --sizes=4096 --c-brotli-file="${CB_ROWS_LOG}" --compare-baseline="${CB_BASE}" --max-regression-pct=500.0 --min-delta-ns=1000000.0 --json >/dev/null || fail "codecs --c-brotli-file baseline compare failed"

pass "codecs offline build & 20-row JSON/TSV + web/mixed/streaming corpus + pretty-JSON/flag=val/zero-iter/c-brotli/regression gates verified"
