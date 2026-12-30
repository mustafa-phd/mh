#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
ANTT_PROJECT_DIR="${ROOT_DIR}/verification/antt"
ANTT_SRC_DIR="${ANTT_PROJECT_DIR}/src"

RATTLE_REPO_URL="${ANTT_REPO_URL:-https://github.com/anthropics/rattle.git}"
WORK_DIR="${ANTT_WORK_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/mh-antt}"
INSTALL_DIR="${ANTT_INSTALL_DIR:-${HOME}/.local/bin}"
CHECK_ONLY=0
FORCE_BUILD=0

usage() {
    cat <<'EOF'
Usage: verification/antt/setup_antt.sh [options]

Stage 1 AnTT proof harness helper for mustafa-phd/mh.
Locates `antt` on PATH (or builds the standalone `antt` binary from
anthropics/rattle's `antt/` crate without running the 4-6 hour Rattle
compiler bootstrap) and runs `antt check` over verification/antt/src.

Options:
  --check-only         Fail if `antt` is not on PATH; do not clone/build.
  --force-build        Rebuild `antt` from source even if already on PATH.
  --work-dir DIR       Checkout/build cache directory (default: ~/.cache/mh-antt).
  --install-dir DIR    Directory to install `antt` binary (default: ~/.local/bin).
  -h, --help           Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        --force-build)
            FORCE_BUILD=1
            shift
            ;;
        --work-dir)
            [ "$#" -ge 2 ] || { printf '[antt] ERROR: --work-dir requires a path\n' >&2; exit 2; }
            WORK_DIR="$2"
            shift 2
            ;;
        --install-dir)
            [ "$#" -ge 2 ] || { printf '[antt] ERROR: --install-dir requires a path\n' >&2; exit 2; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[antt] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

ANTT_BIN=""
if [ "$FORCE_BUILD" -eq 0 ] && command -v antt >/dev/null 2>&1; then
    ANTT_BIN="$(command -v antt)"
elif [ "$FORCE_BUILD" -eq 0 ] && [ -x "${INSTALL_DIR}/antt" ]; then
    ANTT_BIN="${INSTALL_DIR}/antt"
fi

if [ -z "$ANTT_BIN" ]; then
    if [ "$CHECK_ONLY" -eq 1 ]; then
        printf '[antt] ERROR: `antt` not found on PATH or in %s\n' "$INSTALL_DIR" >&2
        exit 1
    fi

    if ! command -v git >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
        printf '[antt] ERROR: git and cargo are required to build standalone `antt`\n' >&2
        exit 1
    fi

    mkdir -p "$WORK_DIR" "$INSTALL_DIR"
    RATTLE_CLONE="${WORK_DIR}/rattle"
    if [ ! -d "${RATTLE_CLONE}/.git" ]; then
        printf '[antt] Cloning %s (shallow) into %s...\n' "$RATTLE_REPO_URL" "$RATTLE_CLONE"
        git clone --depth 1 "$RATTLE_REPO_URL" "$RATTLE_CLONE"
    fi

    printf '[antt] Building standalone `antt` binary from %s/antt...\n' "$RATTLE_CLONE"
    (
        cd "${RATTLE_CLONE}/antt"
        cargo build --release \
            --config profile.release.lto=false \
            --config profile.release.codegen-units=16 \
            -p antt
    )
    install -m 0755 "${RATTLE_CLONE}/antt/target/release/antt" "${INSTALL_DIR}/antt"
    ANTT_BIN="${INSTALL_DIR}/antt"
    printf '[antt] Installed `antt` to %s\n' "$ANTT_BIN"
fi

printf '[antt] Running `%s check --no-cache %s`...\n' "$ANTT_BIN" "$ANTT_SRC_DIR"
"$ANTT_BIN" check --no-cache "$ANTT_SRC_DIR"
printf '[antt] OK: all Stage 1 AnTT proofs verified with 0 errors and 0 open goals.\n'
