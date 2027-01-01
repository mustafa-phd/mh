#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "$ROOT_DIR"

TARGET_DIR="${MH_BYTESINK_TARGET_DIR:-${CARGO_TARGET_DIR:+${CARGO_TARGET_DIR%/}/bytesink_sz}}"
TARGET_DIR="${TARGET_DIR:-/tmp/mh_bytesink_sz}"
MAX_RATIO="${MH_BYTESINK_MAX_RATIO:-1.35}"
MAX_DELTA_BYTES="${MH_BYTESINK_MAX_DELTA_BYTES:-}"
USE_LTO=0

while [ $# -gt 0 ]; do
    case "$1" in
        --lto)
            USE_LTO=1
            shift
            ;;
        --target-dir)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                echo "error: --target-dir requires a non-empty directory argument" >&2
                exit 2
            fi
            TARGET_DIR="$2"
            shift 2
            ;;
        --target-dir=*)
            TARGET_DIR="${1#--target-dir=}"
            if [ -z "$TARGET_DIR" ]; then
                echo "error: --target-dir requires a non-empty directory argument" >&2
                exit 2
            fi
            shift
            ;;
        --max-ratio)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                echo "error: --max-ratio requires a positive numeric argument" >&2
                exit 2
            fi
            MAX_RATIO="$2"
            shift 2
            ;;
        --max-ratio=*)
            MAX_RATIO="${1#--max-ratio=}"
            shift
            ;;
        --max-delta-bytes)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                echo "error: --max-delta-bytes requires a non-negative integer argument" >&2
                exit 2
            fi
            MAX_DELTA_BYTES="$2"
            shift 2
            ;;
        --max-delta-bytes=*)
            MAX_DELTA_BYTES="${1#--max-delta-bytes=}"
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: bench/verify/check_bytesink_bloat.sh [--lto] [--target-dir <dir>] [--max-ratio <float>] [--max-delta-bytes <int>]

Builds bench examples `bytesink_1sink` (Vec<u8> only) and `bytesink_3sinks`
(Vec<u8>, SliceSink, WrapperSink) in release mode, reports their `.text`
section sizes, byte delta, and ratio, and fails non-zero if the bloat ratio
exceeds `--max-ratio` (default: $MH_BYTESINK_MAX_RATIO or 1.35) or if delta
exceeds `--max-delta-bytes` (when configured).
EOF
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

TARGET_DIR="${TARGET_DIR%/}"
if ! awk -v m="$MAX_RATIO" 'BEGIN { exit !(m + 0 > 0) }'; then
    echo "error: --max-ratio must be a positive number, got '$MAX_RATIO'" >&2
    exit 2
fi
if [ -n "$MAX_DELTA_BYTES" ] && ! awk -v d="$MAX_DELTA_BYTES" 'BEGIN { exit !(d ~ /^[0-9]+$/) }'; then
    echo "error: --max-delta-bytes must be a non-negative integer, got '$MAX_DELTA_BYTES'" >&2
    exit 2
fi

text_bytes() {
    local bin="$1"
    if command -v size >/dev/null 2>&1; then
        size -A "$bin" | awk '$1 == ".text" { print $2; exit }'
    elif command -v readelf >/dev/null 2>&1; then
        readelf -SW "$bin" | awk '
function hex2dec(h,    i, c, v, n) {
    n = 0
    for (i = 1; i <= length(h); i++) {
        c = tolower(substr(h, i, 1))
        v = index("0123456789abcdef", c) - 1
        if (v < 0) return 0
        n = n * 16 + v
    }
    return n
}
$2 == ".text" { printf "%d\n", hex2dec($6); exit }
'
    else
        echo "error: neither 'size' nor 'readelf' is available" >&2
        exit 1
    fi
}

if [ "$USE_LTO" -eq 1 ]; then
    cargo build --release -p bench --target-dir "$TARGET_DIR" --example bytesink_1sink --example bytesink_3sinks
else
    CARGO_PROFILE_RELEASE_LTO=false cargo build --release -p bench --target-dir "$TARGET_DIR" --example bytesink_1sink --example bytesink_3sinks
fi

BIN1="${TARGET_DIR}/release/examples/bytesink_1sink"
BIN3="${TARGET_DIR}/release/examples/bytesink_3sinks"

"$BIN1" >/dev/null
"$BIN3" >/dev/null

T1="$(text_bytes "$BIN1")"
T3="$(text_bytes "$BIN3")"
if [ -z "$T1" ] || [ -z "$T3" ] || [ "$T1" -le 0 ]; then
    echo "error: failed to measure positive .text section size (T1='${T1}', T3='${T3}')" >&2
    exit 1
fi
DELTA=$((T3 - T1))
RATIO="$(awk -v a="$T1" -v b="$T3" 'BEGIN { printf "%.3f", b / a }')"

printf 'bytesink_1sink  .text = %d bytes\n' "$T1"
printf 'bytesink_3sinks .text = %d bytes\n' "$T3"
printf 'delta           .text = %+d bytes (ratio %.3fx, max_ratio=%s)\n' "$DELTA" "$RATIO" "$MAX_RATIO"

if awk -v a="$T1" -v b="$T3" -v max_r="$MAX_RATIO" 'BEGIN { exit !((b / a) > (max_r + 0)) }'; then
    printf 'FAILED: ByteSink monomorphization bloat ratio %.3fx exceeds threshold %sx\n' "$RATIO" "$MAX_RATIO" >&2
    exit 1
fi
if [ -n "$MAX_DELTA_BYTES" ] && [ "$DELTA" -gt "$MAX_DELTA_BYTES" ]; then
    printf 'FAILED: ByteSink monomorphization bloat delta %+d bytes exceeds threshold %d bytes\n' "$DELTA" "$MAX_DELTA_BYTES" >&2
    exit 1
fi
printf 'PASS: ByteSink bloat within threshold (ratio %.3fx <= %sx)\n' "$RATIO" "$MAX_RATIO"
