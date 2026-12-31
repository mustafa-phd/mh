#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

DEFAULT_BINS="allbench,bodybench,h2bench,h3bench"
BINS_CSV="$DEFAULT_BINS"
SAVE_BASELINE=""
COMPARE_BASELINE=""
MAX_CYCLES_REG_PCT="5.0"
MAX_MISS_REG_PCT="10.0"
MIN_IPC_DROP_PCT="5.0"
REPEAT=1
STRICT=0
CHECK_ONLY=0
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
EVENTS="cycles,instructions,L1-dcache-load-misses,branch-misses,LLC-load-misses"

usage() {
    cat <<'EOF'
Usage: scripts/perf_stat_gate.sh [options]

Runs local Linux `perf stat` hardware-counter regression checks across hot
marbhttp benchmark binaries (`allbench`, `bodybench`, `h2bench`, `h3bench`).

Counters collected:
  cycles, instructions, derived IPC (instructions / cycles),
  L1-dcache-load-misses, branch-misses, LLC-load-misses

Options:
  --bins <csv>                      Comma-separated subset of allbench,bodybench,h2bench,h3bench
                                    (default: allbench,bodybench,h2bench,h3bench).
  --save-baseline <path>            Write measured hardware counters as deterministic JSON.
  --compare-baseline <path>         Compare measured counters against JSON baseline at <path>.
                                    Exits 1 on regression beyond thresholds.
  --max-cycles-regression-pct <f>   Max allowed cycles increase % (default: 5.0).
  --max-miss-regression-pct <f>     Max allowed cache/branch miss increase % (default: 10.0).
  --min-ipc-drop-pct <f>            Max allowed IPC drop % (default: 5.0).
  --repeat <N>                      Number of `perf stat -r` repetitions per binary (default: 1).
  --strict                          Fail non-zero if `perf` or PMU counters are unavailable
                                    (default: degrade gracefully with diagnostic and exit 0).
  --check, --dry-run                Probe `perf` / PMU availability and validate targets only.
  -h, --help                        Show this help message and exit.
EOF
}

require_val() {
    if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        printf '[perf-stat] ERROR: %s requires a non-empty value\n' "$1" >&2
        exit 2
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bins)
            require_val "$1" "${2:-}"
            BINS_CSV="$2"
            shift 2
            ;;
        --bins=*)
            BINS_CSV="${1#*=}"
            shift
            ;;
        --save-baseline)
            require_val "$1" "${2:-}"
            SAVE_BASELINE="$2"
            shift 2
            ;;
        --save-baseline=*)
            SAVE_BASELINE="${1#*=}"
            shift
            ;;
        --compare-baseline)
            require_val "$1" "${2:-}"
            COMPARE_BASELINE="$2"
            shift 2
            ;;
        --compare-baseline=*)
            COMPARE_BASELINE="${1#*=}"
            shift
            ;;
        --max-cycles-regression-pct)
            require_val "$1" "${2:-}"
            MAX_CYCLES_REG_PCT="$2"
            shift 2
            ;;
        --max-cycles-regression-pct=*)
            MAX_CYCLES_REG_PCT="${1#*=}"
            shift
            ;;
        --max-miss-regression-pct)
            require_val "$1" "${2:-}"
            MAX_MISS_REG_PCT="$2"
            shift 2
            ;;
        --max-miss-regression-pct=*)
            MAX_MISS_REG_PCT="${1#*=}"
            shift
            ;;
        --min-ipc-drop-pct)
            require_val "$1" "${2:-}"
            MIN_IPC_DROP_PCT="$2"
            shift 2
            ;;
        --min-ipc-drop-pct=*)
            MIN_IPC_DROP_PCT="${1#*=}"
            shift
            ;;
        --repeat)
            require_val "$1" "${2:-}"
            REPEAT="$2"
            shift 2
            ;;
        --repeat=*)
            REPEAT="${1#*=}"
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

IFS=',' read -r -a BINS <<< "$BINS_CSV"
if [ "${#BINS[@]}" -eq 0 ]; then
    printf '[perf-stat] ERROR: --bins cannot be empty\n' >&2
    exit 2
fi
for b in "${BINS[@]}"; do
    case "$b" in
        allbench|bodybench|h2bench|h3bench) ;;
        *)
            printf '[perf-stat] ERROR: unsupported benchmark binary: %s (expected one of %s)\n' "$b" "$DEFAULT_BINS" >&2
            exit 2
            ;;
    esac
done

if [ -n "$COMPARE_BASELINE" ] && [ ! -f "$COMPARE_BASELINE" ]; then
    printf '[perf-stat] ERROR: baseline file not found: %s\n' "$COMPARE_BASELINE" >&2
    exit 2
fi

degrade_or_fail() {
    local reason="$1"
    printf '[perf-stat] UNAVAILABLE: %s\n' "$reason" >&2
    if [ "$STRICT" -eq 1 ]; then
        exit 1
    fi
    printf '[perf-stat] SKIP: hardware counter gate degraded gracefully (pass --strict to require PMU access).\n'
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
if printf '%s\n' "$PROBE_OUT" | grep -qiE 'not supported|not counted|permission|Access to performance monitoring'; then
    degrade_or_fail "hardware PMU counters unavailable in this environment (perf_event_paranoid=$PARANOID; try 'sudo sysctl -w kernel.perf_event_paranoid=1' on bare metal)"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    printf '[perf-stat] OK: perf available (perf_event_paranoid=%s), targets=%s\n' "$PARANOID" "$BINS_CSV"
    exit 0
fi

BUILD_ARGS=(build --release -p bench --target-dir "$TARGET_DIR")
for b in "${BINS[@]}"; do
    BUILD_ARGS+=(--bin "$b")
done
printf '[perf-stat] Building release benchmark binaries (%s)...\n' "$BINS_CSV"
cargo "${BUILD_ARGS[@]}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh_perf_stat.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

for b in "${BINS[@]}"; do
    BIN_PATH="${TARGET_DIR}/release/${b}"
    if [ ! -x "$BIN_PATH" ]; then
        printf '[perf-stat] ERROR: built binary not found: %s\n' "$BIN_PATH" >&2
        exit 1
    fi
    CSV_OUT="${TMP_DIR}/${b}.csv"
    printf '[perf-stat] Measuring %s (repeat=%s, events=%s)...\n' "$b" "$REPEAT" "$EVENTS"
    perf stat -r "$REPEAT" -x , -e "$EVENTS" -o "$CSV_OUT" -- "$BIN_PATH" --json >/dev/null
done

python3 -B - "$TMP_DIR" "$BINS_CSV" "$SAVE_BASELINE" "$COMPARE_BASELINE" \
    "$MAX_CYCLES_REG_PCT" "$MAX_MISS_REG_PCT" "$MIN_IPC_DROP_PCT" <<'PY'
import json
import os
import sys

tmp_dir = sys.argv[1]
bins = sys.argv[2].split(",")
save_path = sys.argv[3]
compare_path = sys.argv[4]
max_cycles_pct = float(sys.argv[5])
max_miss_pct = float(sys.argv[6])
min_ipc_drop_pct = float(sys.argv[7])

def parse_perf_csv(path):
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
                metrics[ev_key] = None
            else:
                try:
                    metrics[ev_key] = float(val_s)
                except ValueError:
                    metrics[ev_key] = None
    cycles = metrics.get("cycles")
    instr = metrics.get("instructions")
    ipc = (instr / cycles) if (cycles and instr and cycles > 0) else None
    metrics["ipc"] = ipc
    return metrics

report = {
    "schema_version": 1,
    "tool": "perf_stat_gate",
    "benchmarks": {},
}

print(f"{'binary':<12} {'cycles':>14} {'instructions':>14} {'IPC':>7} {'L1-d-miss':>12} {'br-miss':>12} {'LLC-miss':>12}")
print("-" * 89)
for b in bins:
    m = parse_perf_csv(os.path.join(tmp_dir, f"{b}.csv"))
    report["benchmarks"][b] = m
    def fmt_num(v, prec=0):
        if v is None:
            return "n/a"
        return f"{v:,.{prec}f}" if prec == 0 else f"{v:.{prec}f}"
    print(
        f"{b:<12} {fmt_num(m.get('cycles')):>14} {fmt_num(m.get('instructions')):>14} "
        f"{fmt_num(m.get('ipc'), 2):>7} {fmt_num(m.get('L1-dcache-load-misses')):>12} "
        f"{fmt_num(m.get('branch-misses')):>12} {fmt_num(m.get('LLC-load-misses')):>12}"
    )

if save_path:
    parent = os.path.dirname(save_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(save_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"[perf-stat] Saved baseline to {save_path}")

if compare_path:
    with open(compare_path, "r", encoding="utf-8") as fh:
        base = json.load(fh)
    base_benches = base.get("benchmarks", {})
    regressions = []
    print("\nBaseline comparison:")
    for b in bins:
        cur = report["benchmarks"][b]
        prev = base_benches.get(b)
        if not prev:
            print(f"  {b}: no baseline entry (skipping)")
            continue
        def pct(old, new):
            if old is None or new is None or old <= 0:
                return None
            return ((new - old) / old) * 100.0
        c_pct = pct(prev.get("cycles"), cur.get("cycles"))
        i_pct = pct(prev.get("ipc"), cur.get("ipc"))
        l1_pct = pct(prev.get("L1-dcache-load-misses"), cur.get("L1-dcache-load-misses"))
        br_pct = pct(prev.get("branch-misses"), cur.get("branch-misses"))
        llc_pct = pct(prev.get("LLC-load-misses"), cur.get("LLC-load-misses"))
        def fdelta(p):
            return "n/a" if p is None else f"{p:+.2f}%"
        print(f"  {b:<12} cycles={fdelta(c_pct)} ipc={fdelta(i_pct)} L1={fdelta(l1_pct)} br={fdelta(br_pct)} LLC={fdelta(llc_pct)}")
        if c_pct is not None and c_pct > max_cycles_pct:
            regressions.append(f"{b} cycles regressed {c_pct:+.2f}% (> {max_cycles_pct:.2f}%)")
        if i_pct is not None and (-i_pct) > min_ipc_drop_pct:
            regressions.append(f"{b} IPC dropped {i_pct:+.2f}% (> -{min_ipc_drop_pct:.2f}%)")
        for label, delta in [("L1-dcache-load-misses", l1_pct), ("branch-misses", br_pct), ("LLC-load-misses", llc_pct)]:
            if delta is not None and delta > max_miss_pct:
                regressions.append(f"{b} {label} regressed {delta:+.2f}% (> {max_miss_pct:.2f}%)")
    if regressions:
        sys.stderr.write("[perf-stat] FAILED: hardware counter regression(s) detected:\n")
        for r in regressions:
            sys.stderr.write(f"  - {r}\n")
        sys.exit(1)
    print("[perf-stat] OK: all hardware counters within regression thresholds.")
PY
