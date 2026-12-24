#!/usr/bin/env bash
set -euo pipefail

CORPORA_DIR="${MH_CORPORA_DIR:-/tmp/mh_corpora}"
REFRESH=0

usage() {
    cat <<'EOF'
Usage: bench/verify/fetch_official_corpora.sh [OPTIONS]

Idempotently downloads official upstream HTTP/HPACK/QPACK/Structured-Field/URL/Smuggling
test corpora into a local cache directory (default: $MH_CORPORA_DIR or /tmp/mh_corpora)
without ever dirtying the git working tree.

Fetched corpora:
  1. http2jp/hpack-test-case      (RFC 7541 HPACK wire test vectors)
  2. httpwg/structured-field-tests (RFC 9651 / RFC 9218 Priority structured fields)
  3. WPT urltestdata.json         (WHATWG / RFC 3986 URI/URL edge cases)
  4. qpackers/qifs                (RFC 9204 QPACK interop vectors)
  5. narfindustries/http-garden   (HTTP Garden smuggling & differential vectors)

Options:
  --dir <path>   Destination cache directory (default: $MH_CORPORA_DIR or /tmp/mh_corpora).
  --refresh      Re-fetch corpora even if already cached.
  -h, --help     Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            [[ $# -ge 2 && -n "$2" ]] || { echo "error: --dir requires a non-empty path" >&2; exit 2; }
            CORPORA_DIR="$2"
            shift 2
            ;;
        --dir=*)
            CORPORA_DIR="${1#--dir=}"
            [[ -n "$CORPORA_DIR" ]] || { echo "error: --dir cannot be empty" >&2; exit 2; }
            shift
            ;;
        --refresh)
            REFRESH=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$CORPORA_DIR"

FETCHED=0
CACHED=0
FAILED=0

fetch_git_repo() {
    local name="$1"
    local url="$2"
    local dest="$CORPORA_DIR/$name"

    if [[ "$REFRESH" -eq 1 && -d "$dest" ]]; then
        rm -rf "$dest"
    fi
    if [[ -d "$dest/.git" || ( -d "$dest" && -n "$(ls -A "$dest" 2>/dev/null || true)" ) ]]; then
        printf '[corpora] [CACHED] %s -> %s\n' "$name" "$dest"
        CACHED=$((CACHED + 1))
        return 0
    fi
    if ! command -v git >/dev/null 2>&1; then
        printf '[corpora] [SKIP]   %s (git not installed)\n' "$name" >&2
        FAILED=$((FAILED + 1))
        return 0
    fi
    printf '[corpora] [FETCH]  %s from %s\n' "$name" "$url"
    local tmp_dest="${dest}.tmp.$$"
    rm -rf "$tmp_dest"
    if git clone --depth 1 --quiet "$url" "$tmp_dest" 2>/dev/null; then
        rm -rf "$dest"
        mv "$tmp_dest" "$dest"
        FETCHED=$((FETCHED + 1))
    else
        rm -rf "$tmp_dest"
        printf '[corpora] [WARN]   failed to fetch %s (offline or unreachable)\n' "$name" >&2
        FAILED=$((FAILED + 1))
    fi
}

fetch_file() {
    local name="$1"
    local url="$2"
    local rel_path="$3"
    local dest="$CORPORA_DIR/$rel_path"

    if [[ "$REFRESH" -eq 1 && -f "$dest" ]]; then
        rm -f "$dest"
    fi
    if [[ -s "$dest" ]]; then
        printf '[corpora] [CACHED] %s -> %s\n' "$name" "$dest"
        CACHED=$((CACHED + 1))
        return 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
        printf '[corpora] [SKIP]   %s (curl not installed)\n' "$name" >&2
        FAILED=$((FAILED + 1))
        return 0
    fi
    mkdir -p "$(dirname "$dest")"
    printf '[corpora] [FETCH]  %s from %s\n' "$name" "$url"
    local tmp_dest="${dest}.tmp.$$"
    if curl -fsSL --connect-timeout 10 --max-time 60 "$url" -o "$tmp_dest" 2>/dev/null; then
        mv "$tmp_dest" "$dest"
        FETCHED=$((FETCHED + 1))
    else
        rm -f "$tmp_dest"
        printf '[corpora] [WARN]   failed to fetch %s (offline or unreachable)\n' "$name" >&2
        FAILED=$((FAILED + 1))
    fi
}

fetch_git_repo "hpack-test-case" "https://github.com/http2jp/hpack-test-case.git"
fetch_git_repo "structured-field-tests" "https://github.com/httpwg/structured-field-tests.git"
fetch_file "wpt-urltestdata" "https://raw.githubusercontent.com/web-platform-tests/wpt/master/url/resources/urltestdata.json" "wpt-url/urltestdata.json"
fetch_git_repo "qifs" "https://github.com/qpackers/qifs.git"
fetch_git_repo "http-garden" "https://github.com/narfindustries/http-garden.git"

printf '[corpora] Summary: dir=%s fetched=%d cached=%d failed=%d\n' "$CORPORA_DIR" "$FETCHED" "$CACHED" "$FAILED"
printf '[corpora] Run with: cargo run --release -p bench --bin rfc_conformance -- --corpora-dir %s\n' "$CORPORA_DIR"
