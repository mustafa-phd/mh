#!/usr/bin/env bash
set -euo pipefail

CORPORA_DIR="${MH_CORPORA_DIR:-/tmp/mh_official_corpora}"
FORCE=0
SKIP_H2SPEC=0

H2SPEC_VERSION="v2.6.0"

usage() {
    cat <<'EOF'
Usage: bench/verify/fetch_official_corpora.sh [OPTIONS]

Downloads official upstream HTTP/1.1, HTTP/2, HTTP/3, HPACK, QPACK, Structured
Field Values, WPT URL, and HTTP smuggling/desync test corpora and tools into a
local cache directory (default: /tmp/mh_official_corpora or $MH_CORPORA_DIR) so
git stays clean and every verification run uses authentic upstream test vectors.

Downloaded upstream sources:
  1. https://github.com/http2jp/hpack-test-case          (RFC 7541 HPACK JSON stories)
  2. https://github.com/httpwg/structured-field-tests    (RFC 8941/9651 SFV JSON suite)
  3. https://github.com/web-platform-tests/wpt           (url/resources/urltestdata.json)
  4. https://github.com/qpackers/qifs                    (RFC 9204 QPACK QIF & interop binaries)
  5. https://github.com/summerwind/h2spec                (RFC 7540/9113 HTTP/2 conformance tool)
  6. https://github.com/aws/http-desync-guardian         (HTTP/1.1 smuggling/desync YAML suite)

Options:
  --dir <path>    Destination directory (default: /tmp/mh_official_corpora).
  --force         Re-download even if files already exist.
  --skip-h2spec   Skip downloading/building h2spec.
  -h, --help      Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            [[ $# -ge 2 ]] || { echo "error: --dir requires a path" >&2; exit 2; }
            CORPORA_DIR="$2"
            shift 2
            ;;
        --dir=*)
            CORPORA_DIR="${1#--dir=}"
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        --skip-h2spec)
            SKIP_H2SPEC=1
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

mkdir -p "$CORPORA_DIR" "$CORPORA_DIR/bin" "$CORPORA_DIR/wpt"

clone_repo() {
    local name="$1"
    local url="$2"
    local dest="$CORPORA_DIR/$name"
    if [[ "$FORCE" -eq 1 && -d "$dest" ]]; then
        rm -rf "$dest"
    fi
    if [[ -d "$dest/.git" ]]; then
        printf '[fetch] %s: cached at %s\n' "$name" "$dest"
    else
        printf '[fetch] %s: cloning %s -> %s\n' "$name" "$url" "$dest"
        git clone --depth 1 --quiet "$url" "$dest"
    fi
}

# 1. Official RFC 7541 HPACK test cases
clone_repo "hpack-test-case" "https://github.com/http2jp/hpack-test-case.git"

# 2. Official RFC 8941 / 9651 Structured Field Values test suite
clone_repo "structured-field-tests" "https://github.com/httpwg/structured-field-tests.git"

# 3. Official WHATWG / WPT URL test vectors
WPT_URL="https://raw.githubusercontent.com/web-platform-tests/wpt/master/url/resources/urltestdata.json"
WPT_DEST="$CORPORA_DIR/wpt/urltestdata.json"
if [[ "$FORCE" -eq 1 || ! -s "$WPT_DEST" ]]; then
    printf '[fetch] wpt-url: downloading %s -> %s\n' "$WPT_URL" "$WPT_DEST"
    curl -fsSL "$WPT_URL" -o "$WPT_DEST"
else
    printf '[fetch] wpt-url: cached at %s\n' "$WPT_DEST"
fi

# 4. Official QPACK Offline Interop QIFs & encoded wire streams
clone_repo "qifs" "https://github.com/qpackers/qifs.git"

# 5. Official HTTP smuggling / desync test corpus (AWS HTTP Desync Guardian)
clone_repo "http-desync-guardian" "https://github.com/aws/http-desync-guardian.git"

# 6. Official summerwind/h2spec conformance tool
H2SPEC_BIN="$CORPORA_DIR/bin/h2spec"
if [[ "$SKIP_H2SPEC" -eq 0 ]]; then
    if [[ "$FORCE" -eq 1 || ! -x "$H2SPEC_BIN" ]]; then
        OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
        ARCH="$(uname -m)"
        case "$ARCH" in
            x86_64|amd64) GOARCH="amd64" ;;
            aarch64|arm64) GOARCH="arm64" ;;
            *) GOARCH="$ARCH" ;;
        esac
        ASSET_URL="https://github.com/summerwind/h2spec/releases/download/${H2SPEC_VERSION}/h2spec_${OS}_${GOARCH}.tar.gz"
        TMP_TAR="$(mktemp)"
        if curl -fsSL "$ASSET_URL" -o "$TMP_TAR" 2>/dev/null; then
            printf '[fetch] h2spec: downloaded official release %s\n' "$ASSET_URL"
            tar -xzf "$TMP_TAR" -C "$CORPORA_DIR/bin" h2spec
            chmod +x "$H2SPEC_BIN"
            rm -f "$TMP_TAR"
        elif command -v go >/dev/null 2>&1; then
            rm -f "$TMP_TAR"
            printf '[fetch] h2spec: building from source via go install (github.com/summerwind/h2spec/cmd/h2spec@%s)\n' "$H2SPEC_VERSION"
            GOBIN="$CORPORA_DIR/bin" go install "github.com/summerwind/h2spec/cmd/h2spec@${H2SPEC_VERSION}"
        else
            rm -f "$TMP_TAR"
            echo "error: failed to download $ASSET_URL and go is not installed" >&2
            exit 1
        fi
    else
        printf '[fetch] h2spec: cached at %s\n' "$H2SPEC_BIN"
    fi
fi

# Write reproducibility manifest
MANIFEST="$CORPORA_DIR/MANIFEST.txt"
{
    echo "# marbhttp Official Upstream Test Corpora Manifest"
    echo "corpora_dir=$CORPORA_DIR"
    echo "hpack_test_case_url=https://github.com/http2jp/hpack-test-case"
    echo "hpack_test_case_rev=$(git -C "$CORPORA_DIR/hpack-test-case" rev-parse HEAD)"
    echo "structured_field_tests_url=https://github.com/httpwg/structured-field-tests"
    echo "structured_field_tests_rev=$(git -C "$CORPORA_DIR/structured-field-tests" rev-parse HEAD)"
    echo "wpt_urltestdata_url=$WPT_URL"
    echo "wpt_urltestdata_bytes=$(wc -c < "$WPT_DEST" | tr -d ' ')"
    echo "qifs_url=https://github.com/qpackers/qifs"
    echo "qifs_rev=$(git -C "$CORPORA_DIR/qifs" rev-parse HEAD)"
    echo "http_desync_guardian_url=https://github.com/aws/http-desync-guardian"
    echo "http_desync_guardian_rev=$(git -C "$CORPORA_DIR/http-desync-guardian" rev-parse HEAD)"
    if [[ -x "$H2SPEC_BIN" ]]; then
        echo "h2spec_url=https://github.com/summerwind/h2spec/releases/tag/${H2SPEC_VERSION}"
        echo "h2spec_bin=$H2SPEC_BIN"
    fi
} > "$MANIFEST"

printf '\n[fetch] Official corpora ready in %s\n' "$CORPORA_DIR"
cat "$MANIFEST"
