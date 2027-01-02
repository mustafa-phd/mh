#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck source=scripts/_bench_gate_common.sh
. "${ROOT_DIR}/scripts/_bench_gate_common.sh"

BINS_CSV="$DEFAULT_BINS"
SAVE_BASELINE=""
COMPARE_BASELINE=""
MAX_CYCLES_REG_PCT="5.0"
MAX_MISS_REG_PCT="10.0"
MIN_IPC_DROP_PCT="5.0"
REPEAT=1
ITERS=10000
STRICT=0
CHECK_ONLY=0
SELF_TEST=0
EMIT_JSON=0
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
EVENTS="cycles,instructions,L1-dcache-load-misses,branch-misses,LLC-load-misses"

log_msg() {
    if [ "$EMIT_JSON" -eq 1 ]; then
        printf '%s\n' "$*" >&2
    else
        printf '%s\n' "$*"
    fi
}

usage() {
    cat <<'EOF'
Usage: scripts/perf_stat_gate.sh [options]

Runs local Linux `perf stat` hardware-counter regression checks across hot
marbhttp benchmark binaries (`allbench`, `bodybench`, `h2bench`, `h3bench`, `framingbench`, `e2e_bench`, `httpbin_mh`)
using deterministic fixed-iteration workloads (`--iters N`) and normalizes
counters per operation (`cycles_per_op`, `instructions_per_op`, misses/op).

Builds with `-C target-cpu=native` unless `RUSTFLAGS` already specifies
`target-cpu=` or `target-feature=`, and enables `--features h3-quic`
automatically whenever `h3bench` or `e2e_bench` is selected.

Counters collected:
  cycles, instructions, derived IPC (instructions / cycles),
  L1-dcache-load-misses, branch-misses, LLC-load-misses (raw + per-op)

Options:
  --bins <csv>                      Comma-separated subset of allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench,httpbin_mh
                                    (default: allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench).
  --iters <N>                       Fixed iterations per workload passed to each binary (default: 10000).
  --save-baseline <path>            Write measured hardware counters as deterministic JSON.
  --compare-baseline <path>         Compare measured per-op counters against JSON baseline at <path>.
                                    Exits 1 on regression beyond thresholds.
  --max-cycles-regression-pct <f>   Max allowed cycles/op increase % (default: 5.0).
  --max-miss-regression-pct <f>     Max allowed cache/branch miss/op increase % (default: 10.0).
  --min-ipc-drop-pct <f>            Max allowed IPC drop % (default: 5.0).
  --repeat <N>                      Number of `perf stat -r` repetitions per binary (default: 1).
  --strict                          Fail non-zero if `perf` or PMU counters are unavailable
                                    (default: degrade gracefully with diagnostic and exit 0).
  --check, --dry-run                Probe `perf` / PMU availability and validate targets only.
  --json                            Emit machine-readable JSON report to stdout (human logs go to stderr).
  --self-test                       Run offline contract test (RUSTFLAGS, CSV parsing, hybrid CPU summing,
                                    per-op normalization, --json output, CLI validation, and regression detection)
                                    without requiring `perf` or building binaries.
  -h, --help                        Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bins)
            gate_require_val "perf-stat" "$1" "${2:-}"
            BINS_CSV="$2"
            shift 2
            ;;
        --bins=*)
            BINS_CSV="${1#*=}"
            gate_require_val "perf-stat" "--bins" "$BINS_CSV"
            shift
            ;;
        --iters)
            gate_require_val "perf-stat" "$1" "${2:-}"
            ITERS="$2"
            shift 2
            ;;
        --iters=*)
            ITERS="${1#*=}"
            gate_require_val "perf-stat" "--iters" "$ITERS"
            shift
            ;;
        --save-baseline)
            gate_require_val "perf-stat" "$1" "${2:-}"
            SAVE_BASELINE="$2"
            shift 2
            ;;
        --save-baseline=*)
            SAVE_BASELINE="${1#*=}"
            gate_require_val "perf-stat" "--save-baseline" "$SAVE_BASELINE"
            shift
            ;;
        --compare-baseline)
            gate_require_val "perf-stat" "$1" "${2:-}"
            COMPARE_BASELINE="$2"
            shift 2
            ;;
        --compare-baseline=*)
            COMPARE_BASELINE="${1#*=}"
            gate_require_val "perf-stat" "--compare-baseline" "$COMPARE_BASELINE"
            shift
            ;;
        --max-cycles-regression-pct)
            gate_require_val "perf-stat" "$1" "${2:-}"
            MAX_CYCLES_REG_PCT="$2"
            shift 2
            ;;
        --max-cycles-regression-pct=*)
            MAX_CYCLES_REG_PCT="${1#*=}"
            gate_require_val "perf-stat" "--max-cycles-regression-pct" "$MAX_CYCLES_REG_PCT"
            shift
            ;;
        --max-miss-regression-pct)
            gate_require_val "perf-stat" "$1" "${2:-}"
            MAX_MISS_REG_PCT="$2"
            shift 2
            ;;
        --max-miss-regression-pct=*)
            MAX_MISS_REG_PCT="${1#*=}"
            gate_require_val "perf-stat" "--max-miss-regression-pct" "$MAX_MISS_REG_PCT"
            shift
            ;;
        --min-ipc-drop-pct)
            gate_require_val "perf-stat" "$1" "${2:-}"
            MIN_IPC_DROP_PCT="$2"
            shift 2
            ;;
        --min-ipc-drop-pct=*)
            MIN_IPC_DROP_PCT="${1#*=}"
            gate_require_val "perf-stat" "--min-ipc-drop-pct" "$MIN_IPC_DROP_PCT"
            shift
            ;;
        --repeat)
            gate_require_val "perf-stat" "$1" "${2:-}"
            REPEAT="$2"
            shift 2
            ;;
        --repeat=*)
            REPEAT="${1#*=}"
            gate_require_val "perf-stat" "--repeat" "$REPEAT"
            shift
            ;;
        --strict)
            STRICT=1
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
            printf '[perf-stat] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

gate_parse_bins "perf-stat" "$BINS_CSV"
gate_require_pos_int "perf-stat" "--iters" "$ITERS"
gate_require_pos_int "perf-stat" "--repeat" "$REPEAT"
gate_require_nonneg_float "perf-stat" "--max-cycles-regression-pct" "$MAX_CYCLES_REG_PCT"
gate_require_nonneg_float "perf-stat" "--max-miss-regression-pct" "$MAX_MISS_REG_PCT"
gate_require_nonneg_float "perf-stat" "--min-ipc-drop-pct" "$MIN_IPC_DROP_PCT"

if [ -n "$COMPARE_BASELINE" ] && [ ! -f "$COMPARE_BASELINE" ]; then
    printf '[perf-stat] ERROR: baseline file not found: %s\n' "$COMPARE_BASELINE" >&2
    exit 2
fi

analyze_perf_results() {
    local tmp_dir="$1"
    local bins_csv="$2"
    local iters="$3"
    local save_path="$4"
    local compare_path="$5"
    local max_cycles_pct="$6"
    local max_miss_pct="$7"
    local min_ipc_drop_pct="$8"
    local emit_json="${9:-0}"

    python3 -B - "$tmp_dir" "$bins_csv" "$iters" "$save_path" "$compare_path" \
        "$max_cycles_pct" "$max_miss_pct" "$min_ipc_drop_pct" "$emit_json" <<'PY'
import json
import os
import sys

tmp_dir = sys.argv[1]
bins = sys.argv[2].split(",")
iters = int(sys.argv[3])
save_path = sys.argv[4]
compare_path = sys.argv[5]
max_cycles_pct = float(sys.argv[6])
max_miss_pct = float(sys.argv[7])
min_ipc_drop_pct = float(sys.argv[8])
emit_json = sys.argv[9] == "1"
human_out = sys.stderr if emit_json else sys.stdout

def parse_perf_csv(path, workloads, fixed_iters, total_ops):
    metrics = {}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            if len(parts) < 3:
                continue
            val_s, _unit, event = parts[0].strip(), parts[1].strip(), parts[2].strip()
            # Normalize hybrid/qualifier event names like cpu_core/cycles/ or cycles:u
            ev_key = event.split(":")[0]
            if "/" in ev_key:
                ev_key = ev_key.strip("/").split("/")[-1]
            if val_s in ("<not supported>", "<not counted>", ""):
                # On hybrid CPUs (cpu_core + cpu_atom), never overwrite an earlier valid count.
                metrics.setdefault(ev_key, None)
            else:
                try:
                    val = float(val_s)
                except ValueError:
                    metrics.setdefault(ev_key, None)
                else:
                    prev_val = metrics.get(ev_key)
                    metrics[ev_key] = val if prev_val is None else (prev_val + val)
    cycles = metrics.get("cycles")
    instr = metrics.get("instructions")
    ipc = (instr / cycles) if (cycles and instr and cycles > 0) else None
    metrics["ipc"] = ipc
    metrics["workloads"] = workloads
    metrics["iters"] = fixed_iters
    metrics["total_ops"] = total_ops
    for raw_k, per_op_k in [
        ("cycles", "cycles_per_op"),
        ("instructions", "instructions_per_op"),
        ("L1-dcache-load-misses", "l1_dcache_load_misses_per_op"),
        ("branch-misses", "branch_misses_per_op"),
        ("LLC-load-misses", "llc_load_misses_per_op"),
    ]:
        v = metrics.get(raw_k)
        metrics[per_op_k] = (v / total_ops) if (v is not None and total_ops > 0) else None
    return metrics

def load_workloads_and_ops(json_path, fixed_iters):
    if not os.path.isfile(json_path):
        sys.stderr.write(f"[perf-stat] FAILED: benchmark JSON output not found: {json_path}\n")
        sys.exit(1)
    try:
        with open(json_path, "r", encoding="utf-8") as fh:
            raw = fh.read().lstrip()
        if not raw:
            raise ValueError("empty benchmark JSON output")
        # `perf stat -r REPEAT` concatenates REPEAT JSON objects into stdout;
        # decode the first complete JSON document cleanly.
        data, _ = json.JSONDecoder().raw_decode(raw)
        results = data.get("results")
        if results is None:
            results = data.get("benchmarks", [])
        if not isinstance(results, list) or len(results) == 0:
            raise ValueError("benchmark JSON contains zero results")
        workloads = len(results)
        explicit_reqs = [
            int(entry["requests"])
            for entry in results
            if isinstance(entry, dict)
            and isinstance(entry.get("requests"), (int, float))
            and not isinstance(entry.get("requests"), bool)
            and entry["requests"] > 0
        ]
        if len(explicit_reqs) == workloads:
            total_ops = sum(explicit_reqs)
        else:
            conc = data.get("concurrency")
            if isinstance(conc, (int, float)) and not isinstance(conc, bool) and conc > 0:
                total_ops = max(1, workloads) * max(1, fixed_iters) * int(conc)
            else:
                total_ops = max(1, workloads) * max(1, fixed_iters)
        return workloads, total_ops
    except Exception as exc:
        sys.stderr.write(f"[perf-stat] FAILED: could not parse workload count from {json_path}: {exc}\n")
        sys.exit(1)

report = {
    "schema_version": 2,
    "tool": "perf_stat_gate",
    "iters": iters,
    "benchmarks": {},
}

print(f"{'binary':<12} {'ops':>10} {'cyc/op':>10} {'ins/op':>10} {'IPC':>7} {'L1m/op':>10} {'brm/op':>10} {'LLCm/op':>10}", file=human_out)
print("-" * 86, file=human_out)
for b in bins:
    w, ops = load_workloads_and_ops(os.path.join(tmp_dir, f"{b}.json"), iters)
    m = parse_perf_csv(os.path.join(tmp_dir, f"{b}.csv"), w, iters, ops)
    report["benchmarks"][b] = m
    def fmt_num(v, prec=2):
        if v is None:
            return "n/a"
        return f"{v:,.{prec}f}"
    print(
        f"{b:<12} {m['total_ops']:>10} {fmt_num(m.get('cycles_per_op')):>10} "
        f"{fmt_num(m.get('instructions_per_op')):>10} {fmt_num(m.get('ipc')):>7} "
        f"{fmt_num(m.get('l1_dcache_load_misses_per_op'), 4):>10} "
        f"{fmt_num(m.get('branch_misses_per_op'), 4):>10} "
        f"{fmt_num(m.get('llc_load_misses_per_op'), 4):>10}",
        file=human_out,
    )

if save_path:
    parent = os.path.dirname(save_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(save_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"[perf-stat] Saved baseline to {save_path}", file=human_out)

if compare_path:
    with open(compare_path, "r", encoding="utf-8") as fh:
        base = json.load(fh)
    base_benches = base.get("benchmarks", {})
    regressions = []
    compared = 0
    print("\nBaseline comparison (per-op normalized):", file=human_out)
    for b in bins:
        cur = report["benchmarks"][b]
        prev = base_benches.get(b)
        if not prev:
            print(f"  {b}: no baseline entry (skipping)", file=human_out)
            continue
        compared += 1
        def pct(old, new):
            if old is None or new is None or old <= 0:
                return None
            return ((new - old) / old) * 100.0
        def metric_pair(per_op_key, legacy_key):
            if prev.get(per_op_key) is not None and cur.get(per_op_key) is not None:
                return prev.get(per_op_key), cur.get(per_op_key)
            return prev.get(legacy_key), cur.get(legacy_key)
        c_pct = pct(*metric_pair("cycles_per_op", "cycles"))
        i_pct = pct(prev.get("ipc"), cur.get("ipc"))
        l1_pct = pct(*metric_pair("l1_dcache_load_misses_per_op", "L1-dcache-load-misses"))
        br_pct = pct(*metric_pair("branch_misses_per_op", "branch-misses"))
        llc_pct = pct(*metric_pair("llc_load_misses_per_op", "LLC-load-misses"))
        def fdelta(p):
            return "n/a" if p is None else f"{p:+.2f}%"
        print(f"  {b:<12} cyc/op={fdelta(c_pct)} ipc={fdelta(i_pct)} L1/op={fdelta(l1_pct)} br/op={fdelta(br_pct)} LLC/op={fdelta(llc_pct)}", file=human_out)
        if c_pct is not None and c_pct > max_cycles_pct:
            regressions.append(f"{b} cycles/op regressed {c_pct:+.2f}% (> {max_cycles_pct:.2f}%)")
        if i_pct is not None and (-i_pct) > min_ipc_drop_pct:
            regressions.append(f"{b} IPC dropped {i_pct:+.2f}% (> -{min_ipc_drop_pct:.2f}%)")
        for label, delta in [("L1-dcache-load-misses/op", l1_pct), ("branch-misses/op", br_pct), ("LLC-load-misses/op", llc_pct)]:
            if delta is not None and delta > max_miss_pct:
                regressions.append(f"{b} {label} regressed {delta:+.2f}% (> {max_miss_pct:.2f}%)")
    if compared == 0:
        sys.stderr.write(f"[perf-stat] FAILED: zero overlapping benchmarks between current run ({bins}) and baseline ({sorted(base_benches.keys())})\n")
        sys.exit(1)
    if regressions:
        if emit_json:
            report["regressions"] = regressions
            json.dump(report, sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
        sys.stderr.write("[perf-stat] FAILED: hardware counter regression(s) detected:\n")
        for r in regressions:
            sys.stderr.write(f"  - {r}\n")
        sys.exit(1)
    print("[perf-stat] OK: all hardware counters within regression thresholds.", file=human_out)

if emit_json:
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
PY
}

run_self_test() {
    local rf_default rf_override rf_feat
    rf_default="$(gate_native_rustflags "")"
    [ "$rf_default" = "-C target-cpu=native" ] || { echo "[perf-stat] SELF-TEST FAIL: default RUSTFLAGS='$rf_default'" >&2; return 1; }
    rf_override="$(gate_native_rustflags "-C target-cpu=x86-64-v3")"
    [ "$rf_override" = "-C target-cpu=x86-64-v3" ] || { echo "[perf-stat] SELF-TEST FAIL: override RUSTFLAGS='$rf_override'" >&2; return 1; }
    rf_feat="$(gate_native_rustflags "-C target-feature=+avx2")"
    [ "$rf_feat" = "-C target-feature=+avx2" ] || { echo "[perf-stat] SELF-TEST FAIL: target-feature RUSTFLAGS='$rf_feat'" >&2; return 1; }

    local st_dir
    st_dir="$(mktemp -d "${TMPDIR:-/tmp}/mh_perf_stat_selftest.XXXXXX")"
    trap 'rm -rf "${st_dir:-}"' EXIT INT TERM RETURN
    # Verify DEFAULT_BINS includes e2e_bench and gate_bench_feature_args enables h3-quic for H3 targets.
    case ",${DEFAULT_BINS}," in
        *,e2e_bench,*) ;;
        *) echo "[perf-stat] SELF-TEST FAIL: DEFAULT_BINS missing e2e_bench: $DEFAULT_BINS" >&2; return 1 ;;
    esac
    gate_bench_feature_args allbench bodybench
    [ "${#GATE_FEATURE_ARGS[@]}" -eq 0 ] || { echo "[perf-stat] SELF-TEST FAIL: unexpected h3-quic for non-H3 bins" >&2; return 1; }
    gate_bench_feature_args h3bench
    [ "${GATE_FEATURE_ARGS[*]}" = "--features h3-quic" ] || { echo "[perf-stat] SELF-TEST FAIL: missing h3-quic for h3bench" >&2; return 1; }
    gate_bench_feature_args e2e_bench
    [ "${GATE_FEATURE_ARGS[*]}" = "--features h3-quic" ] || { echo "[perf-stat] SELF-TEST FAIL: missing h3-quic for e2e_bench" >&2; return 1; }
    # Simulate `perf stat -r 3` concatenated JSON output and verify workload count is NOT inflated.
    cat > "${st_dir}/allbench.json" <<'EOF'
{"binary":"allbench","schema_version":1,"results":[{"key":"a","payload_bytes":10,"ns_per_iter":10.0,"role":"gated"},{"key":"b","payload_bytes":20,"ns_per_iter":20.0,"role":"gated"}]}
{"binary":"allbench","schema_version":1,"results":[{"key":"a","payload_bytes":10,"ns_per_iter":10.0,"role":"gated"},{"key":"b","payload_bytes":20,"ns_per_iter":20.0,"role":"gated"}]}
{"binary":"allbench","schema_version":1,"results":[{"key":"a","payload_bytes":10,"ns_per_iter":10.0,"role":"gated"},{"key":"b","payload_bytes":20,"ns_per_iter":20.0,"role":"gated"}]}
EOF
    cat > "${st_dir}/allbench.csv" <<'EOF'
2000000,,cycles:u,1000000,100.00
4000000,,instructions:u,1000000,100.00
2000,,L1-dcache-load-misses,1000000,100.00
1000,,branch-misses,1000000,100.00
200,,LLC-load-misses,1000000,100.00
EOF
    analyze_perf_results "$st_dir" "allbench" "1000" "${st_dir}/base.json" "" "5.0" "10.0" "5.0" >/dev/null
    python3 -B - "${st_dir}/base.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
assert d["schema_version"] == 2
b = d["benchmarks"]["allbench"]
assert b["workloads"] == 2 and b["iters"] == 1000 and b["total_ops"] == 2000
assert abs(b["cycles_per_op"] - 1000.0) < 1e-6
assert abs(b["instructions_per_op"] - 2000.0) < 1e-6
assert abs(b["ipc"] - 2.0) < 1e-6
PY
    analyze_perf_results "$st_dir" "allbench" "1000" "" "${st_dir}/base.json" "5.0" "10.0" "5.0" >/dev/null
    # Now inject a 20% cycles/op regression and verify non-zero exit.
    sed 's/^2000000,,cycles:u/2400000,,cycles:u/' "${st_dir}/allbench.csv" > "${st_dir}/allbench.csv.tmp"
    mv "${st_dir}/allbench.csv.tmp" "${st_dir}/allbench.csv"
    if analyze_perf_results "$st_dir" "allbench" "1000" "" "${st_dir}/base.json" "5.0" "10.0" "5.0" >/dev/null 2>&1; then
        echo "[perf-stat] SELF-TEST FAIL: expected regression failure was not triggered" >&2
        return 1
    fi
    # Verify zero-overlap baseline fails non-zero instead of silently passing.
    cat > "${st_dir}/disjoint_base.json" <<'EOF'
{"schema_version":2,"tool":"perf_stat_gate","iters":1000,"benchmarks":{"other_bin":{"cycles_per_op":1000.0}}}
EOF
    if analyze_perf_results "$st_dir" "allbench" "1000" "" "${st_dir}/disjoint_base.json" "5.0" "10.0" "5.0" >/dev/null 2>&1; then
        echo "[perf-stat] SELF-TEST FAIL: expected zero-overlap baseline failure was not triggered" >&2
        return 1
    fi
    # Verify hybrid Intel CPU rows (cpu_core + cpu_atom): sum valid counts and never overwrite with <not counted>.
    cat > "${st_dir}/hybrid.csv" <<'EOF'
1500000,,cpu_core/cycles/,1000000,100.00
<not counted>,,cpu_atom/cycles/,0,100.00
2500000,,cpu_core/instructions/,1000000,100.00
500000,,cpu_atom/instructions/,250000,100.00
<not counted>,,cpu_atom/L1-dcache-load-misses/,0,100.00
1000,,cpu_core/L1-dcache-load-misses/,1000000,100.00
600,,cpu_core/branch-misses/,1000000,100.00
400,,cpu_atom/branch-misses/,250000,100.00
<not supported>,,cpu_core/LLC-load-misses/,0,100.00
<not supported>,,cpu_atom/LLC-load-misses/,0,100.00
EOF
    cp "${st_dir}/allbench.json" "${st_dir}/hybrid.json"
    local json_out
    json_out="$(analyze_perf_results "$st_dir" "hybrid" "1000" "" "" "5.0" "10.0" "5.0" "1" 2>/dev/null)"
    python3 -B - "$json_out" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["schema_version"] == 2 and d["tool"] == "perf_stat_gate"
h = d["benchmarks"]["hybrid"]
assert abs(h["cycles"] - 1500000.0) < 1e-6, f"cpu_atom <not counted> overwrote cpu_core cycles: {h}"
assert abs(h["instructions"] - 3000000.0) < 1e-6, f"hybrid instructions not summed: {h}"
assert abs(h["ipc"] - 2.0) < 1e-6, f"hybrid ipc wrong: {h}"
assert abs(h["L1-dcache-load-misses"] - 1000.0) < 1e-6, f"hybrid L1 misses wrong: {h}"
assert abs(h["branch-misses"] - 1000.0) < 1e-6, f"hybrid branch misses not summed: {h}"
assert h["LLC-load-misses"] is None, f"unsupported counter should be None: {h}"
PY
    # Verify CLI numeric option validation rejects non-numeric / negative / zero values with exit 2.
    if [ "${_PERF_GATE_SELFTEST_CHILD:-0}" != "1" ]; then
        local bad_rc
        for bad_args in "--iters 0" "--repeat 0" "--repeat abc" "--max-cycles-regression-pct -1" "--max-miss-regression-pct nope" "--min-ipc-drop-pct NaN" "--iters="; do
            bad_rc=0
            # shellcheck disable=SC2086
            _PERF_GATE_SELFTEST_CHILD=1 bash "$0" $bad_args --self-test >/dev/null 2>&1 || bad_rc=$?
            [ "$bad_rc" -eq 2 ] || { echo "[perf-stat] SELF-TEST FAIL: expected exit 2 for '$bad_args', got $bad_rc" >&2; return 1; }
        done
        # Verify --json, --bins e2e_bench, and --bins httpbin_mh flags are accepted on CLI.
        _PERF_GATE_SELFTEST_CHILD=1 bash "$0" --json --self-test >/dev/null 2>&1 || { echo "[perf-stat] SELF-TEST FAIL: --json --self-test failed" >&2; return 1; }
        _PERF_GATE_SELFTEST_CHILD=1 bash "$0" --bins e2e_bench --self-test >/dev/null 2>&1 || { echo "[perf-stat] SELF-TEST FAIL: --bins e2e_bench --self-test failed" >&2; return 1; }
        _PERF_GATE_SELFTEST_CHILD=1 bash "$0" --bins httpbin_mh --repeat 3 --self-test >/dev/null 2>&1 || { echo "[perf-stat] SELF-TEST FAIL: --bins httpbin_mh --repeat 3 --self-test failed" >&2; return 1; }
    fi
    # Verify multi-repeat perf CSV averaging (used by httpbin_mh --repeat N).
    cat > "${st_dir}/rep1.csv" <<'EOF'
1000000,,cycles,1000000,100.00
2000000,,instructions,1000000,100.00
<not supported>,,LLC-load-misses,0,100.00
EOF
    cat > "${st_dir}/rep2.csv" <<'EOF'
2000000,,cycles,1000000,100.00
4000000,,instructions,1000000,100.00
<not supported>,,LLC-load-misses,0,100.00
EOF
    gate_average_perf_csvs "${st_dir}/httpbin_mh.csv" "${st_dir}/rep1.csv" "${st_dir}/rep2.csv"
    cp "${st_dir}/allbench.json" "${st_dir}/httpbin_mh.json"
    local avg_json
    avg_json="$(analyze_perf_results "$st_dir" "httpbin_mh" "1000" "" "" "5.0" "10.0" "5.0" "1" 2>/dev/null)"
    python3 -B - "$avg_json" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
h = d["benchmarks"]["httpbin_mh"]
assert abs(h["cycles"] - 1500000.0) < 1e-6, f"averaged cycles mismatch: {h}"
assert abs(h["instructions"] - 3000000.0) < 1e-6, f"averaged instructions mismatch: {h}"
assert h["LLC-load-misses"] is None, f"unsupported counter should remain None: {h}"
PY
    # Verify e2e_bench JSON (`benchmarks` array) workload & concurrent request count extraction works cleanly.
    cat > "${st_dir}/e2e_bench.json" <<'EOF'
{"schema_version":1,"iters":1000,"concurrency":4,"benchmarks":[{"name":"h1_keepalive_get","requests":4000,"p50_us":12.5},{"name":"h2c_get","requests":4000,"p50_us":18.0}]}
EOF
    cp "${st_dir}/allbench.csv" "${st_dir}/e2e_bench.csv"
    analyze_perf_results "$st_dir" "e2e_bench" "1000" "${st_dir}/e2e_base.json" "" "5.0" "10.0" "5.0" >/dev/null
    python3 -B - "${st_dir}/e2e_base.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
b = d["benchmarks"]["e2e_bench"]
assert b["workloads"] == 2 and b["total_ops"] == 8000, f"unexpected concurrent e2e_bench totals: {b}"
PY
    log_msg \
        "[perf-stat] SELF-TEST PASS: native RUSTFLAGS, hybrid CPU summing, --json purity, CLI numeric validation," \
        "concatenated JSON parsing, per-op normalization (schema v2), zero-overlap gate, and regression detection verified."
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

degrade_or_fail() {
    local reason="$1"
    printf '[perf-stat] UNAVAILABLE: %s\n' "$reason" >&2
    if [ "$STRICT" -eq 1 ]; then
        exit 1
    fi
    if [ "$EMIT_JSON" -eq 1 ]; then
        python3 -B - "$reason" "$BINS_CSV" "$ITERS" <<'PY'
import json, sys
json.dump({"schema_version": 2, "tool": "perf_stat_gate", "status": "skipped", "reason": sys.argv[1], "bins": sys.argv[2].split(","), "iters": int(sys.argv[3]), "benchmarks": {}}, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
    else
        printf '[perf-stat] SKIP: hardware counter gate degraded gracefully (pass --strict to require PMU access).\n'
    fi
    exit 0
}

if ! command -v perf >/dev/null 2>&1; then
    degrade_or_fail "'perf' is not installed on PATH (install linux-tools-common / linux-perf on bare-metal/VM Linux)"
fi

PARANOID="unknown"
if [ -r /proc/sys/kernel/perf_event_paranoid ]; then
    PARANOID="$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || printf 'unknown')"
fi

PROBE_OUT=""
PROBE_RC=0
PROBE_OUT="$(perf stat -x , -e cycles,instructions -- true 2>&1)" || PROBE_RC=$?
if [ "$PROBE_RC" -ne 0 ]; then
    degrade_or_fail "perf stat probe failed (rc=$PROBE_RC, perf_event_paranoid=$PARANOID): $(printf '%s' "$PROBE_OUT" | tr '\n' ' ' | cut -c1-240)"
fi
if printf '%s\n' "$PROBE_OUT" | grep -qiE 'permission|Access to performance monitoring'; then
    degrade_or_fail "hardware PMU counters unavailable in this environment (perf_event_paranoid=$PARANOID; try 'sudo sysctl -w kernel.perf_event_paranoid=1' on bare metal)"
fi
if ! python3 -B - "$PROBE_OUT" <<'PY'
import sys
have = set()
for raw in sys.argv[1].splitlines():
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) < 3:
        continue
    ev = parts[2].split(":")[0]
    if "/" in ev:
        ev = ev.strip("/").split("/")[-1]
    try:
        float(parts[0])
        have.add(ev)
    except ValueError:
        pass
sys.exit(0 if ("cycles" in have and "instructions" in have) else 1)
PY
then
    degrade_or_fail "hardware PMU counters unavailable in this environment (perf_event_paranoid=$PARANOID; try 'sudo sysctl -w kernel.perf_event_paranoid=1' on bare metal)"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    if [ "$EMIT_JSON" -eq 1 ]; then
        python3 -B - "$PARANOID" "$BINS_CSV" "$ITERS" <<'PY'
import json, sys
json.dump({"schema_version": 2, "tool": "perf_stat_gate", "status": "ok", "perf_event_paranoid": sys.argv[1], "bins": sys.argv[2].split(","), "iters": int(sys.argv[3])}, sys.stdout, indent=2, sort_keys=True)
sys.stdout.write("\n")
PY
    else
        printf '[perf-stat] OK: perf available (perf_event_paranoid=%s), targets=%s, iters=%s\n' "$PARANOID" "$BINS_CSV" "$ITERS"
    fi
    exit 0
fi

gate_bench_feature_args "${BINS[@]}"
BUILD_ARGS=(build --release -p bench --target-dir "$TARGET_DIR")
if [ "${#GATE_FEATURE_ARGS[@]}" -gt 0 ]; then
    BUILD_ARGS+=("${GATE_FEATURE_ARGS[@]}")
fi
for b in "${BINS[@]}"; do
    BUILD_ARGS+=(--bin "$b")
done
NATIVE_RUSTFLAGS="$(gate_native_rustflags "${RUSTFLAGS:-}")"
log_msg "[perf-stat] Building release benchmark binaries (${BINS_CSV}, features=\"${GATE_FEATURE_ARGS[*]:-default}\", RUSTFLAGS=\"${NATIVE_RUSTFLAGS}\")..."
if [ "$EMIT_JSON" -eq 1 ]; then
    RUSTFLAGS="$NATIVE_RUSTFLAGS" cargo "${BUILD_ARGS[@]}" >&2
else
    RUSTFLAGS="$NATIVE_RUSTFLAGS" cargo "${BUILD_ARGS[@]}"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh_perf_stat.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

for b in "${BINS[@]}"; do
    BIN_PATH="${TARGET_DIR}/release/${b}"
    if [ ! -x "$BIN_PATH" ]; then
        printf '[perf-stat] ERROR: built binary not found: %s\n' "$BIN_PATH" >&2
        exit 1
    fi
    CSV_OUT="${TMP_DIR}/${b}.csv"
    JSON_OUT="${TMP_DIR}/${b}.json"
    log_msg "[perf-stat] Measuring ${b} (iters=${ITERS}, repeat=${REPEAT}, events=${EVENTS})..."
    if [ "$b" = "httpbin_mh" ]; then
        gate_run_httpbin_workload "$BIN_PATH" "$ITERS" "$JSON_OUT" "$CSV_OUT" "$EVENTS" "" "$REPEAT"
    else
        perf stat -r "$REPEAT" -x , -e "$EVENTS" -o "$CSV_OUT" -- "$BIN_PATH" --json --iters "$ITERS" > "$JSON_OUT"
    fi
done

analyze_perf_results "$TMP_DIR" "$BINS_CSV" "$ITERS" "$SAVE_BASELINE" "$COMPARE_BASELINE" \
    "$MAX_CYCLES_REG_PCT" "$MAX_MISS_REG_PCT" "$MIN_IPC_DROP_PCT" "$EMIT_JSON"
