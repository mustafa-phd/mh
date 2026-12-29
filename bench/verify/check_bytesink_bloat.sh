#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${MH_BYTESINK_TARGET_DIR:-/tmp/mh_bytesink_sz}"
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
        -h|--help)
            cat <<'EOF'
Usage: bench/verify/check_bytesink_bloat.sh [--lto] [--target-dir <dir>]

Builds bench examples `bytesink_1sink` (Vec<u8> only) and `bytesink_3sinks`
(Vec<u8>, SliceSink, WrapperSink) in release mode and reports their `.text`
section sizes, byte delta, and ratio.
EOF
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

text_bytes() {
    local bin="$1"
    if command -v size >/dev/null 2>&1; then
        size -A "$bin" | awk '$1 == ".text" { print $2; exit }'
    elif command -v readelf >/dev/null 2>&1; then
        readelf -SW "$bin" | awk '$2 == ".text" { printf "%d\n", strtonum("0x" $6); exit }'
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
DELTA=$((T3 - T1))
RATIO="$(awk -v a="$T1" -v b="$T3" 'BEGIN { printf "%.3f", (a > 0 ? b / a : 0) }')"

printf 'bytesink_1sink  .text = %d bytes\n' "$T1"
printf 'bytesink_3sinks .text = %d bytes\n' "$T3"
printf 'delta           .text = %+d bytes (ratio %.3fx)\n' "$DELTA" "$RATIO"
