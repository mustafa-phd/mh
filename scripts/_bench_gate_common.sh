#!/usr/bin/env bash
# Shared CLI/target validation helpers for benchmark gate scripts
# (`scripts/perf_stat_gate.sh` and `scripts/pgo_bolt_gate.sh`).

DEFAULT_BINS="allbench,bodybench,h2bench,h3bench,framingbench"
SUPPORTED_BINS="allbench,bodybench,h2bench,h3bench,framingbench,e2e_bench"

gate_require_val() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if [ -z "$val" ]; then
        printf '[%s] ERROR: %s requires a non-empty value\n' "$tag" "$opt" >&2
        exit 2
    fi
}

gate_require_pos_int() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if ! [[ "$val" =~ ^[1-9][0-9]*$ ]]; then
        printf '[%s] ERROR: %s expects a positive integer >= 1, got: %s\n' "$tag" "$opt" "$val" >&2
        exit 2
    fi
}

gate_require_nonneg_float() {
    local tag="$1"
    local opt="$2"
    local val="${3:-}"
    if ! [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        printf '[%s] ERROR: %s expects a non-negative finite number, got: %s\n' "$tag" "$opt" "$val" >&2
        exit 2
    fi
}

# Parses comma-separated benchmark binary names into the caller's `BINS` array
# and validates every entry against the supported hot-benchmark allowlist.
gate_parse_bins() {
    local tag="$1"
    local csv="$2"
    IFS=',' read -r -a BINS <<< "$csv"
    if [ "${#BINS[@]}" -eq 0 ]; then
        printf '[%s] ERROR: --bins cannot be empty\n' "$tag" >&2
        exit 2
    fi
    local b
    for b in "${BINS[@]}"; do
        case "$b" in
            allbench|bodybench|h2bench|h3bench|framingbench|e2e_bench) ;;
            *)
                printf '[%s] ERROR: unsupported benchmark binary: %s (expected one of %s)\n' \
                    "$tag" "$b" "$SUPPORTED_BINS" >&2
                exit 2
                ;;
        esac
    done
}

# Ensures `-C target-cpu=native` is enabled for hardware/PGO benchmark builds
# unless the caller already supplied an explicit `target-cpu=` or
# `target-feature=` flag in RUSTFLAGS.
gate_native_rustflags() {
    local base="${1:-}"
    case " $base " in
        *"target-cpu="*|*"target-feature="*)
            printf '%s\n' "$base"
            ;;
        *)
            if [ -n "$base" ]; then
                printf '%s -C target-cpu=native\n' "$base"
            else
                printf '%s\n' "-C target-cpu=native"
            fi
            ;;
    esac
}
