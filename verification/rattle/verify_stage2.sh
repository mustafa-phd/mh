#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

python3 -B verification/rattle/verify_stage2.py --rattle-root verification/rattle "$@"
python3 -B verification/rattle/verify_live_diff.py --repo-root "$ROOT_DIR" --rattle-root "$ROOT_DIR/verification/rattle"
