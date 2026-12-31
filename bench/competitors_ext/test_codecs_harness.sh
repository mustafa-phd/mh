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

# 3. Verify run_codecs.sh syntax, --help output, and shared native_rustflags() SIMD contract
bash -n "${SCRIPT_DIR}/common.sh" "${SCRIPT_DIR}/run_codecs.sh" || fail "bash -n failed for common.sh/run_codecs.sh"
help_out="$(bash "${SCRIPT_DIR}/run_codecs.sh" --help)"
for token in mimalloc --corpus --c-zlib-ng --c-brotli; do
    echo "${help_out}" | grep -q -- "${token}" || fail "run_codecs.sh --help missing ${token}"
done
(
    source "${SCRIPT_DIR}/run_codecs.sh"
    [[ "$(native_rustflags "")" == "-C target-cpu=native" ]] || fail "native_rustflags('') mismatch"
    [[ "$(native_rustflags "-D warnings")" == "-D warnings -C target-cpu=native" ]] || fail "native_rustflags('-D warnings') mismatch"
    [[ "$(native_rustflags "-C target-cpu=x86-64-v3")" == "-C target-cpu=x86-64-v3" ]] || fail "native_rustflags target-cpu override mismatch"
    [[ "$(native_rustflags "-C target-feature=+avx2")" == "-C target-feature=+avx2" ]] || fail "native_rustflags target-feature override mismatch"
) || fail "run_codecs.sh native_rustflags contract check failed"
pass "run_codecs.sh syntax, --help, and native_rustflags() verified"

# 4. Offline compile and smoke run against local marbhttp-body crate (zero crates.io access needed)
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

TMP_BIN="$(mktemp /tmp/codecs_ext_bench_XXXXXX)"
trap 'rm -f "${TMP_BIN}"' EXIT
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

pass "codecs offline build & 20-row JSON/TSV + web corpus smoke run verified"
