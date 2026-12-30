#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
RATTLE_SCAFFOLD_DIR="${ROOT_DIR}/verification/rattle"
CACHE_DIR="${MH_RATTLE_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/mh-rattle}"
ARCHIVE_PATH=""
RATTLE_DIR=""
CHECK_ONLY=0

usage() {
    cat <<'EOF'
Usage: verification/rattle/setup_rattle.sh [options]

Stage 2 Rattle cache-import helper for mustafa-phd/mh.
Consumes a pre-built x86-64 Linux Rattle bootstrap archive or existing local
Rattle checkout (containing `rattle/build/rattle`) without triggering the
4-6 hour from-source bootstrap.

Options:
  --archive PATH      Extract a pre-built Rattle bootstrap tarball (.tar.gz/.tar.zst/.tar.xz)
                      into the local cache directory.
  --rattle-dir PATH   Use an existing local Rattle checkout containing `build/rattle`
                      (or `rattle/build/rattle`).
  --cache-dir DIR     Local cache directory outside the git tree
                      (default: ~/.cache/mh-rattle).
  --check-only        Verify an already-configured cached Rattle toolchain and Bazelisk.
  -h, --help          Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --archive)
            [ "$#" -ge 2 ] || { printf '[rattle] ERROR: --archive requires a path\n' >&2; exit 2; }
            ARCHIVE_PATH="$2"
            shift 2
            ;;
        --rattle-dir)
            [ "$#" -ge 2 ] || { printf '[rattle] ERROR: --rattle-dir requires a path\n' >&2; exit 2; }
            RATTLE_DIR="$2"
            shift 2
            ;;
        --cache-dir)
            [ "$#" -ge 2 ] || { printf '[rattle] ERROR: --cache-dir requires a path\n' >&2; exit 2; }
            CACHE_DIR="$2"
            shift 2
            ;;
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[rattle] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

ARCH="$(uname -m)"
OS="$(uname -s)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    printf '[rattle] ERROR: Rattle requires x86_64 Linux (detected %s %s).\n' "$OS" "$ARCH" >&2
    exit 1
fi

resolve_rattle_module_dir() {
    local candidate="$1"
    if [ -x "${candidate}/build/rattle" ] && [ -f "${candidate}/MODULE.bazel" ]; then
        printf '%s\n' "$candidate"
        return 0
    fi
    if [ -x "${candidate}/rattle/build/rattle" ] && [ -f "${candidate}/rattle/MODULE.bazel" ]; then
        printf '%s\n' "${candidate}/rattle"
        return 0
    fi
    return 1
}

if [ -n "$ARCHIVE_PATH" ]; then
    if [ ! -f "$ARCHIVE_PATH" ]; then
        printf '[rattle] ERROR: bootstrap archive not found: %s\n' "$ARCHIVE_PATH" >&2
        exit 1
    fi
    mkdir -p "$CACHE_DIR"
    printf '[rattle] Extracting cached Rattle bootstrap archive into %s...\n' "$CACHE_DIR"
    tar -xf "$ARCHIVE_PATH" -C "$CACHE_DIR"
    RATTLE_DIR="$CACHE_DIR"
fi

if [ -z "$RATTLE_DIR" ]; then
    if [ -n "${MH_RATTLE_DIR:-}" ]; then
        RATTLE_DIR="$MH_RATTLE_DIR"
    else
        RATTLE_DIR="$CACHE_DIR"
    fi
fi

MODULE_DIR=""
if MODULE_DIR="$(resolve_rattle_module_dir "$RATTLE_DIR")"; then
    printf '[rattle] Found pre-built Rattle compiler: %s/build/rattle\n' "$MODULE_DIR"
else
    if [ "$CHECK_ONLY" -eq 1 ]; then
        printf '[rattle] ERROR: pre-built Rattle compiler not found under %s\n' "$RATTLE_DIR" >&2
        exit 1
    fi
    printf '[rattle] No pre-built Rattle compiler found under %s.\n' "$RATTLE_DIR" >&2
    printf '[rattle] Import a cached x86_64 Linux bootstrap artifact with --archive PATH or --rattle-dir PATH.\n' >&2
    printf '[rattle] This helper intentionally avoids triggering the 4-6 hour from-source bootstrap.\n' >&2
    exit 1
fi

BAZEL_BIN=""
if command -v bazelisk >/dev/null 2>&1; then
    BAZEL_BIN="$(command -v bazelisk)"
elif command -v bazel >/dev/null 2>&1; then
    BAZEL_BIN="$(command -v bazel)"
else
    printf '[rattle] ERROR: bazelisk (or bazel) not found on PATH.\n' >&2
    exit 1
fi

printf '[rattle] Ready for Stage 2 verification with %s.\n' "$BAZEL_BIN"
printf '[rattle] Run verified builds from %s:\n' "$RATTLE_SCAFFOLD_DIR"
printf '  (cd "%s" && "%s" build --override_module=rattle="%s" //...)\n' \
    "$RATTLE_SCAFFOLD_DIR" "$BAZEL_BIN" "$MODULE_DIR"
