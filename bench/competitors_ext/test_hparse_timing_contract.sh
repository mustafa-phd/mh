#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HPARSE_MAIN="${SCRIPT_DIR}/hparse/main.zig"

# shellcheck source=bench/competitors_ext/common.sh
source "${SCRIPT_DIR}/common.sh"

# Test 1: hparse/main.zig exists
if [[ ! -f "${HPARSE_MAIN}" ]]; then
    fail "missing hparse harness file: ${HPARSE_MAIN}"
fi
pass "hparse/main.zig exists"

# Test 2: P25 lower quartile selection (samples[ROUNDS / 4]), not P50 (samples[ROUNDS / 2])
if ! grep -Fq 'samples[ROUNDS / 4]' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig does not report P25 lower quartile (samples[ROUNDS / 4])"
fi
if grep -Fq 'samples[ROUNDS / 2]' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig still references P50 median (samples[ROUNDS / 2])"
fi
pass "hparse/main.zig reports P25 lower quartile (samples[ROUNDS / 4])"

# Test 3: Post-warmup expected capture and non-zero parity guard
if ! grep -Fq 'const expected = parseOnce(p.buf);' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig does not capture expected = parseOnce(p.buf) before timing"
fi
if ! grep -Fq 'if (expected == 0)' "${HPARSE_MAIN}" || ! grep -Fq 'PARITY FAIL [hparse] during timing init' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig missing expected == 0 PARITY FAIL [hparse] guard"
fi
pass "hparse/main.zig captures expected and guards against expected == 0"

# Test 4: Adaptive eff_batch calibration (ROUND_NS / 128, zero-clamped cal_dt, 1024 cap)
if ! grep -Fq 'var eff_batch: usize = BATCH;' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig does not initialize eff_batch from BATCH"
fi
if ! grep -Fq 'ROUND_NS / 128' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig missing ROUND_NS / 128 calibration target"
fi
if ! grep -Eq 'if \(cal_dt > 0\) cal_dt else 1|@max\(cal_dt,' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig does not clamp cal_dt to at least 1 ns before division"
fi
if ! grep -Fq 'scale > 1024' "${HPARSE_MAIN}" || ! grep -Fq 'scale = 1024' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig missing 1024 scale cap on eff_batch calibration"
fi
if ! grep -Fq 'std.mem.doNotOptimizeAway(cal_acc);' "${HPARSE_MAIN}"; then
    fail "hparse/main.zig missing std.mem.doNotOptimizeAway on calibration accumulator"
fi
pass "hparse/main.zig calibrates eff_batch against ROUND_NS / 128 with 1024 cap"

# Test 5: Round loop uses eff_batch, verifies per-round parity with wrapping multiply,
# and reuses elapsed_ns without a trailing timer.read()
python3 -B - "${HPARSE_MAIN}" <<'PY' || fail "hparse/main.zig round loop contract check failed"
import re
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    src = fh.read()

m = re.search(
    r"for \(&samples\) \|\*sample\| \{(.*?)\n        \}\n\n        std\.mem\.sort",
    src,
    re.S,
)
if not m:
    sys.stderr.write("[error] could not locate round loop block in hparse/main.zig\n")
    sys.exit(1)

round_block = m.group(1)

if "while (b < eff_batch)" not in round_block:
    sys.stderr.write("[error] round loop does not iterate over eff_batch\n")
    sys.exit(1)
if "while (b < BATCH)" in round_block or "iters += BATCH" in round_block:
    sys.stderr.write("[error] round loop still uses fixed BATCH instead of eff_batch\n")
    sys.exit(1)
if "eff_batch" not in round_block or "iters +=" not in round_block:
    sys.stderr.write("[error] round loop does not increment iters by eff_batch\n")
    sys.exit(1)

timer_reads = re.findall(r"\btimer\.read\s*\(\s*\)", round_block)
if len(timer_reads) != 1:
    sys.stderr.write(
        f"[error] expected exactly 1 timer.read() in round loop, found {len(timer_reads)}\n"
    )
    sys.exit(1)

if "elapsed_ns = timer.read();" not in round_block or "if (elapsed_ns >= ROUND_NS) break;" not in round_block:
    sys.stderr.write("[error] round loop must capture elapsed_ns = timer.read() and break on elapsed_ns >= ROUND_NS\n")
    sys.exit(1)

after_opt = round_block.split("std.mem.doNotOptimizeAway(acc);", 1)
if len(after_opt) != 2:
    sys.stderr.write("[error] round loop missing std.mem.doNotOptimizeAway(acc)\n")
    sys.exit(1)
if "timer.read()" in after_opt[1]:
    sys.stderr.write("[error] trailing timer.read() found after round loop\n")
    sys.exit(1)

if "expected *% @as(usize, @truncate(iters))" not in after_opt[1]:
    sys.stderr.write("[error] round loop missing wrapping per-round parity check (expected *% @as(usize, @truncate(iters)))\n")
    sys.exit(1)
if "PARITY FAIL [hparse] during timing" not in after_opt[1] or "std.process.exit(1)" not in after_opt[1]:
    sys.stderr.write("[error] round loop missing PARITY FAIL [hparse] exit on accumulator mismatch\n")
    sys.exit(1)
PY
pass "hparse/main.zig round loop uses eff_batch, checks per-round parity, and avoids trailing timer.read()"

# Test 6: Optional Zig AST syntax check when zig is installed in PATH
if command -v zig >/dev/null 2>&1; then
    zig ast-check "${HPARSE_MAIN}" || fail "zig ast-check failed on ${HPARSE_MAIN}"
    pass "zig ast-check passed on bench/competitors_ext/hparse/main.zig"
else
    echo "[SKIP] zig not found in PATH; skipping zig ast-check"
fi

echo "All ${pass_count} hparse timing contract offline tests passed."
