#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

REQUIRE_ANTT=0
SKIP_LIVE_DIFF=0
EXTRA_ARGS=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --require-antt)
            REQUIRE_ANTT=1
            shift
            ;;
        --skip-live-diff)
            SKIP_LIVE_DIFF=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: verification/rattle/proofs.sh [--require-antt] [--skip-live-diff]

Strict fail-closed Stage 2 Rattle/AnTT proof & contract verification entrypoint.
Always runs Stage 2 structural, loop-invariant, decreasing-measure, and
proof-shortcut verification even when standalone `antt` or `rattle` is absent.
EOF
            exit 0
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

if [ "$REQUIRE_ANTT" -eq 1 ]; then
    EXTRA_ARGS+=("--require-antt")
fi

python3 -B verification/rattle/verify_stage2.py --rattle-root verification/rattle "${EXTRA_ARGS[@]}"

if [ "$SKIP_LIVE_DIFF" -eq 0 ]; then
    python3 -B verification/rattle/verify_live_diff.py --repo-root "$ROOT_DIR" --rattle-root "$ROOT_DIR/verification/rattle"
fi
