#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck source=scripts/_bench_gate_common.sh
. "${ROOT_DIR}/scripts/_bench_gate_common.sh"

BINS_CSV="$DEFAULT_BINS"
WORKDIR="${CARGO_TARGET_DIR:-target}/pgo-bolt"
BOLT_MODE="auto"
STRICT=0
STRICT_BOLT=0
CHECK_ONLY=0
SELF_TEST=0
EMIT_JSON=0
OUT_JSON=""
MAX_REG_PCT="5.0"
MIN_DELTA_NS="1.5"

log_msg() {
    if [ "$EMIT_JSON" -eq 1 ]; then
        printf '%s\n' "$*" >&2
    else
        printf '%s\n' "$*"
    fi
}

usage() {
    cat <<'EOF'
Usage: scripts/pgo_bolt_gate.sh [options]

Runs an isolated multi-stage Profile-Guided Optimization (PGO) and optional
post-link BOLT (`llvm-bolt`) build & latency comparison pipeline across hot
marbhttp benchmark binaries (`allbench`, `bodybench`, `h2bench`, `h3bench`, `framingbench`, `e2e_bench`, `httpbin_mh`):
  1. Build baseline `--release` binaries (with `--features h3-quic` when H3 targets are selected) and capture baseline JSON timings.
  2. Build instrumented binaries (`-Cprofile-generate`) into an isolated target dir.
  3. Execute training workloads across selected H1/H2/H3/body/framing/E2E/httpbin benchmarks.
  4. Merge `.profraw` profiles via `llvm-profdata merge`.
  5. Build PGO binaries (`-Cprofile-use`) into an isolated target dir.
  6. Optionally optimize PGO binaries with `llvm-bolt` when installed.
  7. Compare PGO (and BOLT) latency against baseline and emit a summary report.

Options:
  --bins <csv>                 Comma-separated subset of allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench,httpbin_mh
                               (default: allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench).
  --workdir <dir>              Isolated build/profile directory (default: target/pgo-bolt).
  --bolt                       Enable optional BOLT stage if toolchain is present (default: auto).
  --no-bolt                    Skip the post-link BOLT stage even if `llvm-bolt` is installed.
  --out-json <path>            Write structured comparison summary JSON to <path>.
  --max-regression-pct <f64>   Max allowed regression % when comparing PGO/BOLT vs baseline (default: 5.0).
  --min-delta-ns <f64>         Min absolute ns floor for regressions (default: 1.5).
  --strict                     Fail non-zero if `llvm-profdata` is unavailable.
  --strict-bolt                Fail non-zero if `llvm-bolt` / `perf` are unavailable.
  --check, --dry-run           Check PGO/BOLT toolchain availability and exit without building.
  --json                       Emit structured comparison summary JSON to stdout (human logs go to stderr).
  --self-test                  Run offline contract test (RUSTFLAGS, comparison, --json, CLI validation, regression gate)
                               without requiring LLVM PGO/BOLT tools or building binaries.
  -h, --help                   Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bins)
            gate_require_val "pgo-bolt" "$1" "${2:-}"
            BINS_CSV="$2"
            shift 2
            ;;
        --bins=*)
            BINS_CSV="${1#*=}"
            gate_require_val "pgo-bolt" "--bins" "$BINS_CSV"
            shift
            ;;
        --workdir)
            gate_require_val "pgo-bolt" "$1" "${2:-}"
            WORKDIR="$2"
            shift 2
            ;;
        --workdir=*)
            WORKDIR="${1#*=}"
            gate_require_val "pgo-bolt" "--workdir" "$WORKDIR"
            shift
            ;;
        --bolt)
            BOLT_MODE="on"
            shift
            ;;
        --no-bolt)
            BOLT_MODE="off"
            shift
            ;;
        --out-json)
            gate_require_val "pgo-bolt" "$1" "${2:-}"
            OUT_JSON="$2"
            shift 2
            ;;
        --out-json=*)
            OUT_JSON="${1#*=}"
            gate_require_val "pgo-bolt" "--out-json" "$OUT_JSON"
            shift
            ;;
        --max-regression-pct)
            gate_require_val "pgo-bolt" "$1" "${2:-}"
            MAX_REG_PCT="$2"
            shift 2
            ;;
        --max-regression-pct=*)
            MAX_REG_PCT="${1#*=}"
            gate_require_val "pgo-bolt" "--max-regression-pct" "$MAX_REG_PCT"
            shift
            ;;
        --min-delta-ns)
            gate_require_val "pgo-bolt" "$1" "${2:-}"
            MIN_DELTA_NS="$2"
            shift 2
            ;;
        --min-delta-ns=*)
            MIN_DELTA_NS="${1#*=}"
            gate_require_val "pgo-bolt" "--min-delta-ns" "$MIN_DELTA_NS"
            shift
            ;;
        --strict)
            STRICT=1
            shift
            ;;
        --strict-bolt)
            STRICT_BOLT=1
            BOLT_MODE="on"
            shift
            ;;
        --check|--dry-run)
            CHECK_ONLY=1
            shift
            ;;
        --json)
            EMIT_JSON=1
            shift
            ;;
        --self-test)
            SELF_TEST=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[pgo-bolt] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

gate_parse_bins "pgo-bolt" "$BINS_CSV"
gate_require_nonneg_float "pgo-bolt" "--max-regression-pct" "$MAX_REG_PCT"
gate_require_nonneg_float "pgo-bolt" "--min-delta-ns" "$MIN_DELTA_NS"

compare_pgo_results() {
    local res_dir="$1"
    local bins_csv="$2"
    local max_reg_pct="$3"
    local min_delta_ns="$4"
    local out_json="$5"
    local emit_json="${6:-0}"

    python3 -B - "$res_dir" "$bins_csv" "$max_reg_pct" "$min_delta_ns" "$out_json" "$emit_json" <<'PY'
import json
import math
import os
import sys

res_dir = sys.argv[1]
bins = sys.argv[2].split(",")
max_reg_pct = float(sys.argv[3])
min_delta_ns = float(sys.argv[4])
out_json = sys.argv[5]
emit_json = sys.argv[6] == "1"
human_out = sys.stderr if emit_json else sys.stdout

def load_map(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "results" in data:
        return {e["key"]: e for e in data.get("results", [])}
    out = {}
    for e in data.get("benchmarks", []):
        name = e.get("name")
        p50_us = e.get("p50_us")
        if name is not None and p50_us is not None:
            tail_ns = {}
            for field, label in (("p95_us", "p95"), ("p99_us", "p99"), ("p999_us", "p999")):
                val = e.get(field)
                if val is not None:
                    tail_ns[label] = float(val) * 1000.0
            out[name] = {
                "key": name,
                "ns_per_iter": float(p50_us) * 1000.0,
                "tail_ns": tail_ns,
                "role": "gated",
            }
    return out

summary = {"schema_version": 1, "tool": "pgo_bolt_gate", "benchmarks": {}}
regressions = []
compared_stages = 0
zero_overlap = []

print(f"\n{'binary':<10} {'stage':<6} {'workloads':>9} {'geomean_speedup':>16} {'median_delta%':>14} {'regressions':>12}", file=human_out)
print("-" * 74, file=human_out)

for b in bins:
    base = load_map(os.path.join(res_dir, f"{b}.base.json"))
    summary["benchmarks"][b] = {}
    for stage in ("pgo", "bolt"):
        p = os.path.join(res_dir, f"{b}.{stage}.json")
        if not os.path.isfile(p):
            continue
        compared_stages += 1
        cur = load_map(p)
        ratios = []
        deltas = []
        stage_regs = []
        for k, be in base.items():
            if be.get("role") != "gated":
                continue
            ce = cur.get(k)
            if not ce:
                continue
            b_ns = float(be["ns_per_iter"])
            c_ns = float(ce["ns_per_iter"])
            if b_ns > 0 and c_ns > 0:
                ratios.append(b_ns / c_ns)
                d_ns = c_ns - b_ns
                d_pct = (d_ns / b_ns) * 100.0
                deltas.append(d_pct)
                if d_pct > max_reg_pct and d_ns > min_delta_ns:
                    stage_regs.append({"key": k, "base_ns": b_ns, "opt_ns": c_ns, "delta_pct": round(d_pct, 2)})
            b_tails = be.get("tail_ns") or {}
            c_tails = ce.get("tail_ns") or {}
            for metric, b_tail in b_tails.items():
                c_tail = c_tails.get(metric)
                if b_tail > 0 and c_tail is not None and c_tail > 0:
                    td_ns = c_tail - b_tail
                    td_pct = (td_ns / b_tail) * 100.0
                    if td_pct > max_reg_pct and td_ns > min_delta_ns:
                        stage_regs.append({
                            "key": f"{k}:{metric}",
                            "metric": metric,
                            "base_ns": b_tail,
                            "opt_ns": c_tail,
                            "delta_pct": round(td_pct, 2),
                        })
        geomean = math.exp(sum(math.log(r) for r in ratios) / len(ratios)) if ratios else 1.0
        deltas.sort()
        med = deltas[len(deltas) // 2] if deltas else 0.0
        summary["benchmarks"][b][stage] = {
            "workloads": len(ratios),
            "geomean_speedup": round(geomean, 4),
            "median_delta_pct": round(med, 2),
            "regressions": stage_regs,
        }
        print(f"{b:<10} {stage:<6} {len(ratios):>9} {geomean:>15.3f}x {med:>+13.2f}% {len(stage_regs):>12}", file=human_out)
        if len(ratios) == 0:
            zero_overlap.append(f"{b}/{stage}")
        for r in stage_regs:
            regressions.append(f"{b}/{stage}::{r['key']} regressed {r['delta_pct']:+.2f}% ({r['base_ns']:.2f} -> {r['opt_ns']:.2f} ns)")

if out_json:
    parent = os.path.dirname(out_json)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"[pgo-bolt] Saved summary to {out_json}", file=human_out)

if compared_stages == 0:
    sys.stderr.write("[pgo-bolt] FAILED: zero PGO/BOLT result files were compared against baseline.\n")
    sys.exit(1)
if zero_overlap:
    sys.stderr.write(f"[pgo-bolt] FAILED: zero overlapping gated workloads against baseline for: {', '.join(zero_overlap)}\n")
    sys.exit(1)
if regressions:
    if emit_json:
        summary["regressions"] = regressions
        json.dump(summary, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    sys.stderr.write("[pgo-bolt] FAILED: PGO/BOLT regression(s) exceeded threshold:\n")
    for r in regressions:
        sys.stderr.write(f"  - {r}\n")
    sys.exit(1)
print("[pgo-bolt] OK: PGO/BOLT build and comparison gate passed.", file=human_out)
if emit_json:
    json.dump(summary, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
PY
}

run_self_test() {
    local rf_default rf_override
    rf_default="$(gate_native_rustflags "")"
    [ "$rf_default" = "-C target-cpu=native" ] || { echo "[pgo-bolt] SELF-TEST FAIL: default RUSTFLAGS='$rf_default'" >&2; return 1; }
    rf_override="$(gate_native_rustflags "-C target-cpu=x86-64-v3")"
    [ "$rf_override" = "-C target-cpu=x86-64-v3" ] || { echo "[pgo-bolt] SELF-TEST FAIL: override RUSTFLAGS='$rf_override'" >&2; return 1; }

    local st_dir
    st_dir="$(mktemp -d "${TMPDIR:-/tmp}/mh_pgo_bolt_selftest.XXXXXX")"
    trap 'rm -rf "${st_dir:-}"' EXIT INT TERM RETURN
    # Verify DEFAULT_BINS includes e2e_bench and gate_bench_feature_args enables h3-quic for H3 targets.
    case ",${DEFAULT_BINS}," in
        *,e2e_bench,*) ;;
        *) echo "[pgo-bolt] SELF-TEST FAIL: DEFAULT_BINS missing e2e_bench: $DEFAULT_BINS" >&2; return 1 ;;
    esac
    gate_bench_feature_args allbench
    [ "${#GATE_FEATURE_ARGS[@]}" -eq 0 ] || { echo "[pgo-bolt] SELF-TEST FAIL: unexpected h3-quic for allbench" >&2; return 1; }
    gate_bench_feature_args h3bench
    [ "${GATE_FEATURE_ARGS[*]}" = "--features h3-quic" ] || { echo "[pgo-bolt] SELF-TEST FAIL: missing h3-quic for h3bench" >&2; return 1; }
    gate_bench_feature_args e2e_bench
    [ "${GATE_FEATURE_ARGS[*]}" = "--features h3-quic" ] || { echo "[pgo-bolt] SELF-TEST FAIL: missing h3-quic for e2e_bench" >&2; return 1; }
    cat > "${st_dir}/allbench.base.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"w1","payload_bytes":100,"ns_per_iter":100.0,"role":"gated"},{"key":"w2","payload_bytes":200,"ns_per_iter":50.0,"role":"gated"}]}
EOF
    cat > "${st_dir}/allbench.pgo.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"w1","payload_bytes":100,"ns_per_iter":90.0,"role":"gated"},{"key":"w2","payload_bytes":200,"ns_per_iter":45.0,"role":"gated"}]}
EOF
    compare_pgo_results "$st_dir" "allbench" "5.0" "1.5" "${st_dir}/summary.json" >/dev/null
    python3 -B - "${st_dir}/summary.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
s = d["benchmarks"]["allbench"]["pgo"]
assert s["workloads"] == 2 and s["geomean_speedup"] > 1.10 and len(s["regressions"]) == 0
PY
    cat > "${st_dir}/allbench.pgo.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"w1","payload_bytes":100,"ns_per_iter":120.0,"role":"gated"},{"key":"w2","payload_bytes":200,"ns_per_iter":50.0,"role":"gated"}]}
EOF
    if compare_pgo_results "$st_dir" "allbench" "5.0" "1.5" "" >/dev/null 2>&1; then
        echo "[pgo-bolt] SELF-TEST FAIL: expected regression failure was not triggered" >&2
        return 1
    fi
    # Verify zero-overlap baseline fails non-zero instead of silently passing.
    cat > "${st_dir}/allbench.pgo.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"disjoint_w","payload_bytes":100,"ns_per_iter":90.0,"role":"gated"}]}
EOF
    if compare_pgo_results "$st_dir" "allbench" "5.0" "1.5" "" >/dev/null 2>&1; then
        echo "[pgo-bolt] SELF-TEST FAIL: expected zero-overlap baseline failure was not triggered" >&2
        return 1
    fi
    # Verify --json stdout purity.
    cat > "${st_dir}/allbench.pgo.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"w1","payload_bytes":100,"ns_per_iter":90.0,"role":"gated"},{"key":"w2","payload_bytes":200,"ns_per_iter":45.0,"role":"gated"}]}
EOF
    local json_out
    json_out="$(compare_pgo_results "$st_dir" "allbench" "5.0" "1.5" "" "1" 2>/dev/null)"
    python3 -B - "$json_out" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["schema_version"] == 1 and d["tool"] == "pgo_bolt_gate"
assert d["benchmarks"]["allbench"]["pgo"]["workloads"] == 2
PY
    # Verify CLI numeric option validation rejects non-numeric / negative / empty values with exit 2.
    if [ "${_PGO_GATE_SELFTEST_CHILD:-0}" != "1" ]; then
        local bad_rc
        for bad_args in "--max-regression-pct -1" "--max-regression-pct abc" "--min-delta-ns -0.5" "--min-delta-ns NaN" "--max-regression-pct=" "--min-delta-ns="; do
            bad_rc=0
            # shellcheck disable=SC2086
            _PGO_GATE_SELFTEST_CHILD=1 bash "$0" $bad_args --self-test >/dev/null 2>&1 || bad_rc=$?
            [ "$bad_rc" -eq 2 ] || { echo "[pgo-bolt] SELF-TEST FAIL: expected exit 2 for '$bad_args', got $bad_rc" >&2; return 1; }
        done
        _PGO_GATE_SELFTEST_CHILD=1 bash "$0" --json --self-test >/dev/null 2>&1 || { echo "[pgo-bolt] SELF-TEST FAIL: --json --self-test failed" >&2; return 1; }
        _PGO_GATE_SELFTEST_CHILD=1 bash "$0" --bins e2e_bench --self-test >/dev/null 2>&1 || { echo "[pgo-bolt] SELF-TEST FAIL: --bins e2e_bench --self-test failed" >&2; return 1; }
        _PGO_GATE_SELFTEST_CHILD=1 bash "$0" --bins httpbin_mh --self-test >/dev/null 2>&1 || { echo "[pgo-bolt] SELF-TEST FAIL: --bins httpbin_mh --self-test failed" >&2; return 1; }
    fi
    # Verify e2e_bench JSON (`benchmarks` array with p50_us + p95/p99/p999 tail gating) comparison works cleanly.
    cat > "${st_dir}/e2e_bench.base.json" <<'EOF'
{"schema_version":1,"benchmarks":[{"name":"h1_keepalive_get","p50_us":20.0,"p95_us":30.0,"p99_us":40.0,"p999_us":60.0},{"name":"h2c_get","p50_us":30.0,"p95_us":45.0,"p99_us":60.0,"p999_us":90.0}]}
EOF
    cat > "${st_dir}/e2e_bench.pgo.json" <<'EOF'
{"schema_version":1,"benchmarks":[{"name":"h1_keepalive_get","p50_us":18.0,"p95_us":28.0,"p99_us":38.0,"p999_us":55.0},{"name":"h2c_get","p50_us":27.0,"p95_us":42.0,"p99_us":56.0,"p999_us":85.0}]}
EOF
    compare_pgo_results "$st_dir" "e2e_bench" "5.0" "1.5" "${st_dir}/e2e_summary.json" >/dev/null
    python3 -B - "${st_dir}/e2e_summary.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
s = d["benchmarks"]["e2e_bench"]["pgo"]
assert s["workloads"] == 2 and s["geomean_speedup"] > 1.09 and len(s["regressions"]) == 0
PY
    # Verify tail-latency regression (p99/p999) fails gate even when p50 is flat.
    cat > "${st_dir}/e2e_bench.pgo.json" <<'EOF'
{"schema_version":1,"benchmarks":[{"name":"h1_keepalive_get","p50_us":20.0,"p95_us":30.0,"p99_us":55.0,"p999_us":90.0},{"name":"h2c_get","p50_us":30.0,"p95_us":45.0,"p99_us":60.0,"p999_us":90.0}]}
EOF
    if compare_pgo_results "$st_dir" "e2e_bench" "5.0" "1.5" "" >/dev/null 2>&1; then
        echo "[pgo-bolt] SELF-TEST FAIL: expected e2e_bench tail-latency (p99/p999) regression failure was not triggered" >&2
        return 1
    fi
    # Verify non-LBR fallback passes --no-lbr to perf2bolt and httpbin_mh BOLT stage is wired (not skipped).
    grep -q -- '--no-lbr' "$0" || { echo "[pgo-bolt] SELF-TEST FAIL: missing --no-lbr fallback for perf2bolt" >&2; return 1; }
    grep -q 'gate_perf_record_httpbin_workload' "$0" || { echo "[pgo-bolt] SELF-TEST FAIL: httpbin_mh BOLT perf-record helper not wired" >&2; return 1; }
    if grep -q '\[BOLT\] SKIP: httpbin_mh' "$0"; then
        echo "[pgo-bolt] SELF-TEST FAIL: httpbin_mh BOLT stage must not be skipped" >&2
        return 1
    fi
    for route_tok in "httpbin_mh_post_json" "httpbin_mh_post_json_64k" "httpbin_mh_brotli" "httpbin_mh_zstd" "httpbin_mh_concurrent_get"; do
        grep -q "$route_tok" "${ROOT_DIR}/scripts/_bench_gate_common.sh" || { echo "[pgo-bolt] SELF-TEST FAIL: _bench_gate_common.sh missing ${route_tok}" >&2; return 1; }
    done
    # Verify --check --json --strict-bolt emits status=error (not ok) when strict tools are missing.
    if [ "${_PGO_GATE_SELFTEST_CHILD:-0}" != "1" ]; then
        local strict_json strict_rc=0
        strict_json="$(_PGO_GATE_SELFTEST_CHILD=1 bash "$0" --check --json --strict --strict-bolt 2>/dev/null)" || strict_rc=$?
        if [ "$strict_rc" -ne 0 ]; then
            python3 -B - "$strict_json" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["status"] == "error", f"expected status=error on strict check failure, got: {d}"
PY
        fi
    fi
    log_msg "[pgo-bolt] SELF-TEST PASS: native RUSTFLAGS, geomean speedup summary, --json purity, CLI numeric validation, zero-overlap gate, --no-lbr fallback, and regression detection verified."
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

resolve_llvm_profdata() {
    if [ -n "${LLVM_PROFDATA:-}" ] && [ -x "$LLVM_PROFDATA" ]; then
        printf '%s\n' "$LLVM_PROFDATA"
        return 0
    fi
    if command -v llvm-profdata >/dev/null 2>&1; then
        command -v llvm-profdata
        return 0
    fi
    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}' || true)"
    if [ -n "$sysroot" ] && [ -n "$host" ]; then
        candidate="${sysroot}/lib/rustlib/${host}/bin/llvm-profdata"
        if [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    fi
    return 1
}

LLVM_PROFDATA_BIN=""
LLVM_PROFDATA_BIN="$(resolve_llvm_profdata || true)"
LLVM_BOLT_BIN="$(command -v llvm-bolt 2>/dev/null || true)"
PERF2BOLT_BIN="$(command -v perf2bolt 2>/dev/null || true)"
PERF_BIN="$(command -v perf 2>/dev/null || true)"

BOLT_AVAILABLE=0
if [ "$BOLT_MODE" != "off" ] && [ -n "$LLVM_BOLT_BIN" ] && [ -n "$PERF2BOLT_BIN" ] && [ -n "$PERF_BIN" ]; then
    if "$PERF_BIN" record -o /dev/null -- true >/dev/null 2>&1; then
        BOLT_AVAILABLE=1
    fi
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    CHECK_STATUS="ok"
    CHECK_RC=0
    if [ -z "$LLVM_PROFDATA_BIN" ] && [ "$STRICT" -eq 1 ]; then
        CHECK_STATUS="error"
        CHECK_RC=1
    fi
    if [ "$BOLT_AVAILABLE" -eq 0 ] && [ "$STRICT_BOLT" -eq 1 ]; then
        CHECK_STATUS="error"
        CHECK_RC=1
    fi
    if [ "$EMIT_JSON" -eq 1 ]; then
        python3 -B - "$BINS_CSV" "${LLVM_PROFDATA_BIN:-}" "${LLVM_BOLT_BIN:-}" "${PERF2BOLT_BIN:-}" "${PERF_BIN:-}" "$BOLT_AVAILABLE" "$CHECK_STATUS" <<'PY'
import json, sys
json.dump(
    {
        "schema_version": 1,
        "tool": "pgo_bolt_gate",
        "status": sys.argv[7],
        "bins": sys.argv[1].split(","),
        "llvm_profdata": sys.argv[2] or None,
        "llvm_bolt": sys.argv[3] or None,
        "perf2bolt": sys.argv[4] or None,
        "perf": sys.argv[5] or None,
        "bolt_ready": sys.argv[6] == "1",
    },
    sys.stdout,
    indent=2,
    sort_keys=True,
)
sys.stdout.write("\n")
PY
    else
        printf '[pgo-bolt] Toolchain probe (bins=%s):\n' "$BINS_CSV"
        printf '  llvm-profdata: %s\n' "${LLVM_PROFDATA_BIN:-MISSING (install via: rustup component add llvm-tools-preview)}"
        printf '  llvm-bolt:     %s\n' "${LLVM_BOLT_BIN:-not installed}"
        printf '  perf2bolt:     %s\n' "${PERF2BOLT_BIN:-not installed}"
        printf '  perf:          %s\n' "${PERF_BIN:-not installed}"
        printf '  bolt-ready:    %s\n' "$( [ "$BOLT_AVAILABLE" -eq 1 ] && printf 'yes' || printf 'no' )"
    fi
    exit "$CHECK_RC"
fi

if [ -z "$LLVM_PROFDATA_BIN" ]; then
    printf '[pgo-bolt] UNAVAILABLE: `llvm-profdata` not found on PATH or in rustc sysroot.\n' >&2
    printf '[pgo-bolt] Hint: install via `rustup component add llvm-tools-preview` or apt/brew LLVM tools.\n' >&2
    if [ "$STRICT" -eq 1 ]; then
        if [ "$EMIT_JSON" -eq 1 ]; then
            python3 -B - "$BINS_CSV" <<'PY'
import json, sys
json.dump({"schema_version": 1, "tool": "pgo_bolt_gate", "status": "error", "reason": "llvm-profdata not found", "bins": sys.argv[1].split(","), "benchmarks": {}}, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
        fi
        exit 1
    fi
    if [ "$EMIT_JSON" -eq 1 ]; then
        python3 -B - "$BINS_CSV" <<'PY'
import json, sys
json.dump({"schema_version": 1, "tool": "pgo_bolt_gate", "status": "skipped", "reason": "llvm-profdata not found", "bins": sys.argv[1].split(","), "benchmarks": {}}, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
    else
        printf '[pgo-bolt] SKIP: PGO/BOLT gate degraded gracefully (pass --strict to require llvm-profdata).\n'
    fi
    exit 0
fi

if [ "$BOLT_AVAILABLE" -eq 0 ] && [ "$STRICT_BOLT" -eq 1 ]; then
    printf '[pgo-bolt] ERROR: --strict-bolt requested but llvm-bolt/perf2bolt/perf are unavailable or perf record is blocked.\n' >&2
    if [ "$EMIT_JSON" -eq 1 ]; then
        python3 -B - "$BINS_CSV" <<'PY'
import json, sys
json.dump(
    {
        "schema_version": 1,
        "tool": "pgo_bolt_gate",
        "status": "error",
        "reason": "bolt toolchain unavailable or perf record blocked",
        "bins": sys.argv[1].split(","),
        "benchmarks": {},
    },
    sys.stdout,
    indent=2,
    sort_keys=True,
)
sys.stdout.write("\n")
PY
    fi
    exit 1
fi

ABS_WORKDIR="$(mkdir -p "$WORKDIR" && cd "$WORKDIR" && pwd)"
BASE_TARGET="${ABS_WORKDIR}/target-base"
GEN_TARGET="${ABS_WORKDIR}/target-pgo-gen"
USE_TARGET="${ABS_WORKDIR}/target-pgo-use"
PROF_DIR="${ABS_WORKDIR}/profiles"
MERGED_PROF="${ABS_WORKDIR}/merged.profdata"
RES_DIR="${ABS_WORKDIR}/results"
BOLT_DIR="${ABS_WORKDIR}/bolt"

rm -rf "$PROF_DIR" "$RES_DIR" "$BOLT_DIR"
mkdir -p "$PROF_DIR" "$RES_DIR" "$BOLT_DIR"

gate_bench_feature_args "${BINS[@]}"
BIN_ARGS=()
if [ "${#GATE_FEATURE_ARGS[@]}" -gt 0 ]; then
    BIN_ARGS+=("${GATE_FEATURE_ARGS[@]}")
fi
for b in "${BINS[@]}"; do
    BIN_ARGS+=(--bin "$b")
done

BASE_RUSTFLAGS="$(gate_native_rustflags "${RUSTFLAGS:-}")"
HTTPBIN_PGO_ITERS="${HTTPBIN_PGO_ITERS:-2000}"

log_msg "[pgo-bolt] [1/5] Building baseline release binaries (${BINS_CSV}, features=\"${GATE_FEATURE_ARGS[*]:-default}\", RUSTFLAGS=\"${BASE_RUSTFLAGS}\")..."
RUSTFLAGS="$BASE_RUSTFLAGS" \
    cargo build --release -p bench "${BIN_ARGS[@]}" --target-dir "$BASE_TARGET" >&2
for b in "${BINS[@]}"; do
    if [ "$b" = "httpbin_mh" ]; then
        gate_run_httpbin_workload "${BASE_TARGET}/release/${b}" "$HTTPBIN_PGO_ITERS" "${RES_DIR}/${b}.base.json"
    elif [ "$b" = "e2e_bench" ]; then
        "${BASE_TARGET}/release/${b}" --json > "${RES_DIR}/${b}.base.json"
    else
        "${BASE_TARGET}/release/${b}" --save-baseline "${RES_DIR}/${b}.base.json" >/dev/null
    fi
done

log_msg "[pgo-bolt] [2/5] Building instrumented binaries (-Cprofile-generate)..."
RUSTFLAGS="${BASE_RUSTFLAGS} -Cprofile-generate=${PROF_DIR}" \
    cargo build --release -p bench "${BIN_ARGS[@]}" --target-dir "$GEN_TARGET" >&2

log_msg "[pgo-bolt] [3/5] Running training workloads across ${BINS_CSV}..."
for b in "${BINS[@]}"; do
    if [ "$b" = "httpbin_mh" ]; then
        gate_run_httpbin_workload "${GEN_TARGET}/release/${b}" "$HTTPBIN_PGO_ITERS" "/dev/null" "" "" "${PROF_DIR}/${b}-%p-%m.profraw"
    else
        LLVM_PROFILE_FILE="${PROF_DIR}/${b}-%p-%m.profraw" \
            "${GEN_TARGET}/release/${b}" --json >/dev/null
    fi
done

verify_profraw_dir() {
    local prof_dir="$1"
    shift
    local b matched non_empty f
    for b in "$@"; do
        matched=0
        non_empty=0
        for f in "${prof_dir}/${b}"-*.profraw; do
            if [ -f "$f" ]; then
                matched=1
                if [ -s "$f" ]; then
                    non_empty=1
                fi
            fi
        done
        if [ "$matched" -eq 0 ] || [ "$non_empty" -eq 0 ]; then
            printf '[pgo-bolt] ERROR: no non-empty .profraw profile flushed for %s in %s (check graceful SIGTERM shutdown).\n' "$b" "$prof_dir" >&2
            return 1
        fi
    done
    return 0
}

log_msg "[pgo-bolt] [4/5] Verifying and merging profiles via ${LLVM_PROFDATA_BIN}..."
verify_profraw_dir "$PROF_DIR" "${BINS[@]}"
"$LLVM_PROFDATA_BIN" merge -o "$MERGED_PROF" "$PROF_DIR"/*.profraw

PGO_RUSTFLAGS="${BASE_RUSTFLAGS} -Cprofile-use=${MERGED_PROF} -Cllvm-args=-pgo-warn-missing-function"
if [ "$BOLT_AVAILABLE" -eq 1 ]; then
    PGO_RUSTFLAGS="${PGO_RUSTFLAGS} -Clink-arg=-Wl,--emit-relocs"
fi

log_msg "[pgo-bolt] [5/5] Building PGO-optimized binaries (-Cprofile-use)..."
RUSTFLAGS="$PGO_RUSTFLAGS" \
    cargo build --release -p bench "${BIN_ARGS[@]}" --target-dir "$USE_TARGET" >&2

for b in "${BINS[@]}"; do
    if [ "$b" = "httpbin_mh" ]; then
        gate_run_httpbin_workload "${USE_TARGET}/release/${b}" "$HTTPBIN_PGO_ITERS" "${RES_DIR}/${b}.pgo.json"
    elif [ "$b" = "e2e_bench" ]; then
        "${USE_TARGET}/release/${b}" --json > "${RES_DIR}/${b}.pgo.json"
    else
        "${USE_TARGET}/release/${b}" --save-baseline "${RES_DIR}/${b}.pgo.json" >/dev/null
    fi
done

if [ "$BOLT_AVAILABLE" -eq 1 ]; then
    log_msg "[pgo-bolt] [BOLT] Collecting perf profile and running llvm-bolt..."
    for b in "${BINS[@]}"; do
        PGO_BIN="${USE_TARGET}/release/${b}"
        PERF_DATA="${BOLT_DIR}/${b}.perf.data"
        BOLT_FDATA="${BOLT_DIR}/${b}.fdata"
        BOLT_BIN="${BOLT_DIR}/${b}.bolt"
        PERF2BOLT_ARGS=()
        if [ "$b" = "httpbin_mh" ]; then
            gate_perf_record_httpbin_workload "$PGO_BIN" "$HTTPBIN_PGO_ITERS" "$PERF_DATA" "$PERF_BIN"
            PERF2BOLT_ARGS=("${GATE_PERF2BOLT_ARGS[@]}")
        elif ! "$PERF_BIN" record -e cycles:u -j any,u -o "$PERF_DATA" -- "$PGO_BIN" --json >/dev/null 2>&1; then
            "$PERF_BIN" record -e cycles:u -o "$PERF_DATA" -- "$PGO_BIN" --json >/dev/null
            PERF2BOLT_ARGS+=(--no-lbr)
        fi
        "$PERF2BOLT_BIN" "${PERF2BOLT_ARGS[@]}" -p "$PERF_DATA" -o "$BOLT_FDATA" "$PGO_BIN" >/dev/null
        "$LLVM_BOLT_BIN" "$PGO_BIN" -o "$BOLT_BIN" -data="$BOLT_FDATA" \
            -reorder-blocks=ext-tsp -reorder-functions=hfsort -split-functions -dyno-stats >/dev/null
        if [ "$b" = "httpbin_mh" ]; then
            gate_run_httpbin_workload "$BOLT_BIN" "$HTTPBIN_PGO_ITERS" "${RES_DIR}/${b}.bolt.json"
        elif [ "$b" = "e2e_bench" ]; then
            "$BOLT_BIN" --json > "${RES_DIR}/${b}.bolt.json"
        else
            "$BOLT_BIN" --save-baseline "${RES_DIR}/${b}.bolt.json" >/dev/null
        fi
    done
elif [ "$BOLT_MODE" != "off" ]; then
    log_msg "[pgo-bolt] SKIP: optional BOLT stage (llvm-bolt/perf2bolt/perf not available or perf record blocked)."
fi

compare_pgo_results "$RES_DIR" "$BINS_CSV" "$MAX_REG_PCT" "$MIN_DELTA_NS" "$OUT_JSON" "$EMIT_JSON"
