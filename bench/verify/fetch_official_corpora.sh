#!/usr/bin/env bash
set -euo pipefail

CORPORA_DIR="${MH_CORPORA_DIR:-}"
DEFAULT_CACHE_TESTS_SHA="39450150029596b5da5bb4a380d91e06c9844faa"
CACHE_TESTS_SHA="${MH_CACHE_TESTS_SHA:-$DEFAULT_CACHE_TESTS_SHA}"
REFRESH=0
STAGE_DIR=""
FETCHED=0
CACHED=0
FAILED=0

usage() {
    cat <<'EOF'
Usage: bench/verify/fetch_official_corpora.sh [OPTIONS]

Idempotently downloads all 34 pinned official upstream HTTP/HPACK/QPACK/Structured-Field/
URL/Smuggling/Cookie/CORS/Cache/Fetch/MIME-Sniffing/Range/CSP/Referrer/Trace-Context/
Browser-Security/Server-Timing/WebSocket/Compression-Dictionary/URLPattern/Nosniff/
Content-Length/Content-Type/SWR/Content-Disposition/OHTTP/QUIC-CVN/Proxy-Status test
corpora into a private user-owned local cache directory
(default: $MH_CORPORA_DIR or ${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora)
without ever dirtying the git working tree.

Fetched corpora (34 suites, all pinned to verified commit SHAs / SHA-256 digests):
  1. http2jp/hpack-test-case       (RFC 7541 HPACK wire test vectors)
  2. httpwg/structured-field-tests (RFC 9651 / RFC 9218 Priority structured fields)
  3. WPT urltestdata.json          (WHATWG / RFC 3986 URI/URL edge cases)
  4. qpackers/qifs                 (RFC 9204 QPACK interop vectors)
  5. narfindustries/http-garden    (HTTP Garden smuggling & differential vectors)
  6. nodejs/llhttp                 (HTTP/1.1 request & response parser fixtures)
  7. WPT eventsource/resources     (WHATWG Server-Sent Events test fixtures)
  8. kazu-yamamoto/h3spec          (RFC 9114 / RFC 9204 HTTP/3 conformance vectors)
  9. WPT cookies/ + cors/          (WPT RFC 6265bis Cookie & Fetch CORS fixtures, via wpt-cookies-cors)
 10. http-tests/cache-tests        (RFC 9111 HTTP cache suite; pinned by default, override via --cache-tests-sha)
 11. WPT fetch/api/headers/        (WPT Fetch HTTP header validation fixtures, via wpt-fetch-headers)
 12. WPT mimesniff/mime-types/     (WHATWG MIME Sniffing / RFC 9110 §8.3.1 media-type fixtures, via wpt-mimesniff)
 13. WPT fetch/range/              (RFC 9110 §14 HTTP Range / Content-Range fixtures, via wpt-range)
 14. WPT fetch/http-cache/         (RFC 9111 HTTP Cache fixtures, via wpt-cache)
 15. WPT content-security-policy/  (W3C CSP3 directive/policy fixtures, via wpt-csp)
 16. WPT referrer-policy/          (W3C Referrer-Policy fixtures, via wpt-referrer)
 17. w3c/trace-context             (W3C Trace Context traceparent/tracestate suite, via w3c-trace-context)
 18. WPT clear-site-data/          (W3C Clear-Site-Data header fixtures, via wpt-clear-site-data)
 19. WPT html/cross-origin-opener-policy/   (HTML COOP header fixtures, via wpt-coop)
 20. WPT html/cross-origin-embedder-policy/ (HTML COEP header fixtures, via wpt-coep)
 21. WPT fetch/metadata/           (W3C Fetch Metadata Sec-Fetch-* fixtures, via wpt-fetch-metadata)
 22. WPT permissions-policy/       (W3C Permissions-Policy header fixtures, via wpt-permissions-policy)
 23. WPT server-timing/            (W3C Server-Timing & Timing-Allow-Origin fixtures, via wpt-server-timing)
 24. WPT websockets/               (RFC 6455 / RFC 7692 WebSocket handshake & extension fixtures, via wpt-websockets)
 25. WPT fetch/compression-dictionary/ (RFC 9842 Compression Dictionary Transport fixtures, via wpt-compression-dictionary)
 26. WPT urlpattern/resources/     (WHATWG URLPattern testdata fixtures, via wpt-urlpattern)
 27. WPT fetch/nosniff/            (Fetch X-Content-Type-Options: nosniff fixtures, via wpt-nosniff)
 28. WPT fetch/content-length/     (RFC 9110/9112 Content-Length framing fixtures, via wpt-content-length)
 29. WPT fetch/content-type/       (Fetch Content-Type media-type fixtures, via wpt-content-type)
 30. WPT fetch/stale-while-revalidate/ (RFC 5861 stale-while-revalidate cache fixtures, via wpt-stale-while-revalidate)
 31. WPT fetch/content-disposition/ (RFC 6266 Content-Disposition fixtures, via wpt-content-disposition)
 32. IETF RFC 9458 (OHTTP)         (RFC 9458 Appendix A Oblivious HTTP wire vectors, via rfc9458-ohttp)
 33. IETF RFC 9368 (QUIC CVN)      (RFC 9368 QUIC Compatible Version Negotiation spec vectors, via rfc9368-quic-cvn)
 34. IETF RFC 9209 (Proxy-Status)  (RFC 9209 Proxy-Status header example vectors, via rfc9209-proxy-status)

Note: Built-in offline vectors for RFC 9111 Cache, WPT Cookie/CORS, RFC 9421
HTTP Message Signatures, and RFC 9530 Digest always run inside rfc_conformance
without requiring network access.

Options:
  --dir <path>             Destination cache directory (default: $MH_CORPORA_DIR or ${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora).
  --cache-tests-sha <sha>  Override pinned 40-hex commit SHA for http-tests/cache-tests (or set MH_CACHE_TESTS_SHA).
  --refresh                Re-fetch corpora even if already cached.
  -h, --help               Show this help message and exit.
EOF
}

cleanup_stage() {
    if [[ -n "${STAGE_DIR:-}" && -d "$STAGE_DIR" ]]; then
        rm -rf "$STAGE_DIR"
    fi
}

normalize_hex() {
    printf '%s' "$1" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]'
}

strip_trailing_slashes() {
    local p="$1"
    while [[ "$p" != "/" && "$p" == */ ]]; do
        p="${p%/}"
    done
    printf '%s' "$p"
}

resolve_default_corpora_dir() {
    if [[ -n "${XDG_CACHE_HOME:-}" ]]; then
        printf '%s/mh_corpora' "$(strip_trailing_slashes "$XDG_CACHE_HOME")"
    elif [[ -n "${HOME:-}" ]]; then
        printf '%s/.cache/mh_corpora' "$(strip_trailing_slashes "$HOME")"
    else
        local tmp_dir
        tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/mh_corpora.XXXXXX")"
        chmod 0700 "$tmp_dir"
        printf '%s' "$tmp_dir"
    fi
}

validate_corpora_dir() {
    local dir
    dir="$(strip_trailing_slashes "$1")"
    if [[ -z "$dir" ]]; then
        echo "[corpora] [ERROR] corpora directory path cannot be empty" >&2
        return 1
    fi
    if [[ -L "$dir" ]]; then
        echo "[corpora] [ERROR] corpora directory '$dir' must not be a symlink" >&2
        return 1
    fi
    if [[ -e "$dir" && ! -d "$dir" ]]; then
        echo "[corpora] [ERROR] corpora path '$dir' exists and is not a directory" >&2
        return 1
    fi
    if [[ ! -d "$dir" ]]; then
        mkdir -p -m 0700 "$dir"
    fi
    if [[ -L "$dir" || ! -d "$dir" ]]; then
        echo "[corpora] [ERROR] corpora path '$dir' is not a valid directory" >&2
        return 1
    fi
    if [[ ! -O "$dir" ]]; then
        echo "[corpora] [ERROR] corpora directory '$dir' is not owned by the current user" >&2
        return 1
    fi
    CORPORA_DIR="$dir"
}

init_stage_dir() {
    STAGE_DIR="$(mktemp -d "$CORPORA_DIR/.stage.XXXXXX")"
    chmod 0700 "$STAGE_DIR"
    trap cleanup_stage EXIT
}

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file_path" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file_path" | awk '{print tolower($1)}'
    else
        echo "[corpora] [ERROR] neither 'sha256sum' nor 'shasum' found in PATH" >&2
        return 1
    fi
}

verify_sha256() {
    local file_path="$1"
    local expected_sha256="$2"
    if [[ ! "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "[corpora] [ERROR] malformed expected SHA-256 digest '$expected_sha256'" >&2
        return 1
    fi
    if [[ -L "$file_path" || ! -f "$file_path" ]]; then
        echo "[corpora] [ERROR] expected regular file for SHA-256 verification: '$file_path'" >&2
        return 1
    fi
    local actual_sha256 expected_lower
    actual_sha256="$(compute_sha256 "$file_path")" || return 1
    expected_lower="$(normalize_hex "$expected_sha256")"
    if [[ "$actual_sha256" != "$expected_lower" ]]; then
        echo "[corpora] [ERROR] SHA-256 mismatch for '$file_path': expected ${expected_lower}, got ${actual_sha256}" >&2
        return 1
    fi
}

verify_git_checkout_sha() {
    local repo_dir="$1"
    local expected_sha="$2"
    if [[ -L "$repo_dir" || ! -d "$repo_dir" ]]; then
        echo "[corpora] [ERROR] git checkout '$repo_dir' is missing or is a symlink" >&2
        return 1
    fi
    if [[ -L "$repo_dir/.git" || ! -d "$repo_dir/.git" ]]; then
        echo "[corpora] [ERROR] '$repo_dir' is not a standalone git repository (missing .git directory)" >&2
        return 1
    fi
    local actual_sha
    actual_sha="$(git --git-dir="$repo_dir/.git" --work-tree="$repo_dir" rev-parse --verify HEAD 2>/dev/null || true)"
    actual_sha="$(normalize_hex "$actual_sha")"
    if [[ "$actual_sha" != "$expected_sha" ]]; then
        echo "[corpora] [ERROR] git HEAD mismatch for '$repo_dir': expected ${expected_sha}, got ${actual_sha:-<none>}" >&2
        return 1
    fi
}

fetch_git_repo() {
    local name="$1"
    local url="$2"
    local pinned_sha="$3"
    local sparse_path="${4:-}"
    local dest="$CORPORA_DIR/$name"

    if [[ ! "$pinned_sha" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "[corpora] [ERROR] $name: malformed pinned commit SHA '$pinned_sha'" >&2
        return 1
    fi
    local expected_sha
    expected_sha="$(normalize_hex "$pinned_sha")"

    if [[ "$REFRESH" -eq 1 && ( -e "$dest" || -L "$dest" ) ]]; then
        rm -rf "$dest"
    fi

    if [[ -e "$dest" || -L "$dest" ]]; then
        if [[ -L "$dest" || ! -d "$dest" ]]; then
            echo "[corpora] [ERROR] $name: refusing unsafe cached path '$dest'" >&2
            return 1
        fi
        if ! command -v git >/dev/null 2>&1; then
            echo "[corpora] [ERROR] $name: cannot verify cached git commit without 'git' in PATH" >&2
            return 1
        fi
        if [[ -L "$dest/.pinned_ref" || ! -f "$dest/.pinned_ref" ]]; then
            echo "[corpora] [ERROR] $name: cached directory '$dest' is missing valid .pinned_ref marker (pass --refresh to re-fetch)" >&2
            return 1
        fi
        local marker_sha
        marker_sha="$(normalize_hex "$(cat "$dest/.pinned_ref")")"
        if [[ "$marker_sha" != "$expected_sha" ]]; then
            echo "[corpora] [ERROR] $name: .pinned_ref mismatch in '$dest': expected ${expected_sha}, got ${marker_sha:-<empty>} (pass --refresh to re-fetch)" >&2
            return 1
        fi
        verify_git_checkout_sha "$dest" "$expected_sha" || return 1
        if [[ -n "$sparse_path" ]]; then
            local sp
            for sp in $sparse_path; do
                if [[ ! -d "$dest/$sp" ]]; then
                    echo "[corpora] [ERROR] $name: cached sparse path '$dest/$sp' is missing (pass --refresh to re-fetch)" >&2
                    return 1
                fi
            done
        fi
        printf '[corpora] [CACHED] %s @ %s -> %s\n' "$name" "${expected_sha:0:12}" "$dest"
        CACHED=$((CACHED + 1))
        return 0
    fi

    if ! command -v git >/dev/null 2>&1; then
        printf '[corpora] [SKIP]   %s (git not installed)\n' "$name" >&2
        FAILED=$((FAILED + 1))
        return 0
    fi

    printf '[corpora] [FETCH]  %s @ %s from %s\n' "$name" "${expected_sha:0:12}" "$url"
    local tmp_dest
    tmp_dest="$(mktemp -d "$STAGE_DIR/${name}.XXXXXX")"
    chmod 0700 "$tmp_dest"

    local fetch_ok=0
    if [[ -n "$sparse_path" ]]; then
        if git -C "$tmp_dest" init -q \
            && git -C "$tmp_dest" remote add origin "$url" \
            && git -C "$tmp_dest" config core.sparseCheckout true \
            && printf '%s\n' $sparse_path > "$tmp_dest/.git/info/sparse-checkout" \
            && git -C "$tmp_dest" fetch --depth 1 --filter=blob:none -q origin "$expected_sha" 2>/dev/null \
            && git -C "$tmp_dest" checkout -q FETCH_HEAD 2>/dev/null; then
            fetch_ok=1
        fi
    else
        if git -C "$tmp_dest" init -q \
            && git -C "$tmp_dest" remote add origin "$url" \
            && git -C "$tmp_dest" fetch --depth 1 -q origin "$expected_sha" 2>/dev/null \
            && git -C "$tmp_dest" checkout -q FETCH_HEAD 2>/dev/null; then
            fetch_ok=1
        fi
    fi

    if [[ "$fetch_ok" -eq 1 ]]; then
        if ! verify_git_checkout_sha "$tmp_dest" "$expected_sha"; then
            rm -rf "$tmp_dest"
            return 1
        fi
        printf '%s\n' "$expected_sha" > "$tmp_dest/.pinned_ref"
        mv "$tmp_dest" "$dest"
        FETCHED=$((FETCHED + 1))
    else
        rm -rf "$tmp_dest"
        printf '[corpora] [WARN]   failed to fetch %s @ %s (offline or unreachable)\n' "$name" "${expected_sha:0:12}" >&2
        FAILED=$((FAILED + 1))
    fi
}

fetch_file() {
    local name="$1"
    local url="$2"
    local rel_path="$3"
    local expected_sha256="$4"
    local dest="$CORPORA_DIR/$rel_path"
    local dest_dir
    dest_dir="$(dirname "$dest")"

    if [[ ! "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "[corpora] [ERROR] $name: malformed expected SHA-256 digest '$expected_sha256'" >&2
        return 1
    fi
    local expected_lower
    expected_lower="$(normalize_hex "$expected_sha256")"

    if [[ "$REFRESH" -eq 1 && ( -e "$dest" || -L "$dest" ) ]]; then
        rm -f "$dest"
    fi

    if [[ -e "$dest" || -L "$dest" ]]; then
        if [[ -L "$dest" || ! -f "$dest" ]]; then
            echo "[corpora] [ERROR] $name: refusing unsafe cached file path '$dest'" >&2
            return 1
        fi
        verify_sha256 "$dest" "$expected_lower" || return 1
        printf '[corpora] [CACHED] %s (sha256:%s) -> %s\n' "$name" "${expected_lower:0:12}" "$dest"
        CACHED=$((CACHED + 1))
        return 0
    fi

    if ! command -v curl >/dev/null 2>&1; then
        printf '[corpora] [SKIP]   %s (curl not installed)\n' "$name" >&2
        FAILED=$((FAILED + 1))
        return 0
    fi

    if [[ -L "$dest_dir" ]]; then
        echo "[corpora] [ERROR] $name: destination directory '$dest_dir' must not be a symlink" >&2
        return 1
    fi
    mkdir -p -m 0700 "$dest_dir"

    printf '[corpora] [FETCH]  %s from %s\n' "$name" "$url"
    local tmp_dest
    tmp_dest="$(mktemp "$STAGE_DIR/${name}.XXXXXX")"
    if curl -fsSL --connect-timeout 10 --max-time 60 "$url" -o "$tmp_dest" 2>/dev/null; then
        if ! verify_sha256 "$tmp_dest" "$expected_lower"; then
            rm -f "$tmp_dest"
            return 1
        fi
        mv "$tmp_dest" "$dest"
        FETCHED=$((FETCHED + 1))
    else
        rm -f "$tmp_dest"
        printf '[corpora] [WARN]   failed to fetch %s (offline or unreachable)\n' "$name" >&2
        FAILED=$((FAILED + 1))
    fi
}

WPT_REPO_URL="https://github.com/web-platform-tests/wpt.git"
WPT_PINNED_SHA="078ddfbdf50e1444e3de9f3f47de93bee84e28c0"

materialize_wpt_target() {
    local shared_dir="$1"
    local name="$2"
    local sparse_paths="$3"
    local dest="$CORPORA_DIR/$name"

    if [[ "$REFRESH" -eq 1 && ( -e "$dest" || -L "$dest" ) ]]; then
        rm -rf "$dest"
    fi
    if [[ -e "$dest" || -L "$dest" ]]; then
        if [[ -L "$dest" || ! -d "$dest" ]]; then
            echo "[corpora] [ERROR] $name: refusing unsafe cached path '$dest'" >&2
            return 1
        fi
        if [[ -f "$dest/.pinned_ref" ]] && [[ "$(tr -d '[:space:]' < "$dest/.pinned_ref")" == "$WPT_PINNED_SHA" ]]; then
            printf '[corpora] [CACHED] %s @ %s -> %s\n' "$name" "${WPT_PINNED_SHA:0:12}" "$dest"
            CACHED=$((CACHED + 1))
            return 0
        fi
        if [[ -d "$dest/.git" ]] && verify_git_checkout_sha "$dest" "$WPT_PINNED_SHA" >/dev/null 2>&1; then
            printf '%s\n' "$WPT_PINNED_SHA" > "$dest/.pinned_ref"
            printf '[corpora] [CACHED] %s @ %s -> %s\n' "$name" "${WPT_PINNED_SHA:0:12}" "$dest"
            CACHED=$((CACHED + 1))
            return 0
        fi
        rm -rf "$dest"
    fi

    local tmp_dest
    tmp_dest="$(mktemp -d "$STAGE_DIR/${name}.XXXXXX")"
    local sp src_rel src_path dst_parent
    for sp in $sparse_paths; do
        src_rel="${sp%/}"
        src_path="$shared_dir/$src_rel"
        if [[ ! -d "$src_path" ]]; then
            rm -rf "$tmp_dest"
            echo "[corpora] [ERROR] $name: missing sparse path '$src_rel' in shared WPT checkout" >&2
            return 1
        fi
        dst_parent="$tmp_dest/$(dirname "$src_rel")"
        mkdir -p "$dst_parent"
        cp -R "$src_path" "$dst_parent/"
    done
    printf '%s\n' "$WPT_PINNED_SHA" > "$tmp_dest/.pinned_ref"
    mv "$tmp_dest" "$dest"
    FETCHED=$((FETCHED + 1))
}

fetch_wpt_shared_corpora() {
    local shared_dir="$CORPORA_DIR/_wpt-shared"
    local -a targets=(
        "wpt-eventsource|eventsource/resources/"
        "wpt-cookies-cors|cookies/ cors/"
        "wpt-fetch-headers|fetch/api/headers/"
        "wpt-mimesniff|mimesniff/mime-types/resources/"
        "wpt-range|fetch/range/"
        "wpt-cache|fetch/http-cache/"
        "wpt-csp|content-security-policy/"
        "wpt-referrer|referrer-policy/"
        "wpt-clear-site-data|clear-site-data/"
        "wpt-coop|html/cross-origin-opener-policy/"
        "wpt-coep|html/cross-origin-embedder-policy/"
        "wpt-fetch-metadata|fetch/metadata/"
        "wpt-permissions-policy|permissions-policy/"
        "wpt-server-timing|server-timing/"
        "wpt-websockets|websockets/"
        "wpt-compression-dictionary|fetch/compression-dictionary/"
        "wpt-urlpattern|urlpattern/resources/"
        "wpt-nosniff|fetch/nosniff/"
        "wpt-content-length|fetch/content-length/"
        "wpt-content-type|fetch/content-type/"
        "wpt-stale-while-revalidate|fetch/stale-while-revalidate/"
        "wpt-content-disposition|fetch/content-disposition/"
    )

    local all_cached=1
    local entry name sp dest
    if [[ "$REFRESH" -eq 0 ]]; then
        for entry in "${targets[@]}"; do
            name="${entry%%|*}"
            dest="$CORPORA_DIR/$name"
            if [[ -L "$dest" || ! -d "$dest" ]]; then
                all_cached=0
                break
            fi
            if [[ -f "$dest/.pinned_ref" ]] && [[ "$(tr -d '[:space:]' < "$dest/.pinned_ref")" == "$WPT_PINNED_SHA" ]]; then
                continue
            fi
            if [[ -d "$dest/.git" ]] && verify_git_checkout_sha "$dest" "$WPT_PINNED_SHA" >/dev/null 2>&1; then
                continue
            fi
            all_cached=0
            break
        done
    else
        all_cached=0
    fi

    if [[ "$all_cached" -eq 1 ]]; then
        for entry in "${targets[@]}"; do
            name="${entry%%|*}"
            dest="$CORPORA_DIR/$name"
            printf '[corpora] [CACHED] %s @ %s -> %s\n' "$name" "${WPT_PINNED_SHA:0:12}" "$dest"
            CACHED=$((CACHED + 1))
        done
        return 0
    fi

    if [[ "$REFRESH" -eq 1 && ( -e "$shared_dir" || -L "$shared_dir" ) ]]; then
        rm -rf "$shared_dir"
    fi

    local shared_ready=0
    if [[ -d "$shared_dir/.git" && ! -L "$shared_dir" ]]; then
        if verify_git_checkout_sha "$shared_dir" "$WPT_PINNED_SHA" >/dev/null 2>&1; then
            shared_ready=1
        else
            rm -rf "$shared_dir"
        fi
    fi

    if [[ "$shared_ready" -eq 0 ]]; then
        if ! command -v git >/dev/null 2>&1; then
            printf '[corpora] [SKIP]   wpt-shared (git not installed)\n' >&2
            FAILED=$((FAILED + ${#targets[@]}))
            return 0
        fi
        local -a all_sparse=()
        for entry in "${targets[@]}"; do
            for sp in ${entry#*|}; do
                all_sparse+=("$sp")
            done
        done
        printf '[corpora] [FETCH]  _wpt-shared @ %s (single sparse checkout for %d WPT suites)\n' "${WPT_PINNED_SHA:0:12}" "${#targets[@]}"
        local tmp_shared
        tmp_shared="$(mktemp -d "$STAGE_DIR/_wpt-shared.XXXXXX")"
        if git clone --filter=blob:none --no-checkout --sparse -q "$WPT_REPO_URL" "$tmp_shared" 2>/dev/null \
            && git -C "$tmp_shared" sparse-checkout set --cone "${all_sparse[@]}" 2>/dev/null \
            && git -C "$tmp_shared" fetch --depth 1 --filter=blob:none -q origin "$WPT_PINNED_SHA" 2>/dev/null \
            && git -C "$tmp_shared" checkout -q FETCH_HEAD 2>/dev/null \
            && verify_git_checkout_sha "$tmp_shared" "$WPT_PINNED_SHA"; then
            printf '%s\n' "$WPT_PINNED_SHA" > "$tmp_shared/.pinned_ref"
            mv "$tmp_shared" "$shared_dir"
            shared_ready=1
        else
            rm -rf "$tmp_shared"
            printf '[corpora] [WARN]   failed to fetch _wpt-shared @ %s (offline or unreachable)\n' "${WPT_PINNED_SHA:0:12}" >&2
            FAILED=$((FAILED + ${#targets[@]}))
            return 0
        fi
    fi

    for entry in "${targets[@]}"; do
        name="${entry%%|*}"
        sp="${entry#*|}"
        materialize_wpt_target "$shared_dir" "$name" "$sp"
    done
}

main() {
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
            --cache-tests-sha)
                [[ $# -ge 2 && -n "$2" ]] || { echo "error: --cache-tests-sha requires a 40-hex commit SHA" >&2; exit 2; }
                CACHE_TESTS_SHA="$2"
                shift 2
                ;;
            --cache-tests-sha=*)
                CACHE_TESTS_SHA="${1#--cache-tests-sha=}"
                [[ -n "$CACHE_TESTS_SHA" ]] || { echo "error: --cache-tests-sha cannot be empty" >&2; exit 2; }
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

    if [[ -z "$CORPORA_DIR" ]]; then
        CORPORA_DIR="$(resolve_default_corpora_dir)"
    fi

    validate_corpora_dir "$CORPORA_DIR"
    init_stage_dir

    fetch_git_repo "hpack-test-case" \
        "https://github.com/http2jp/hpack-test-case.git" \
        "8a1406e7d14bfcb6c046021f13cc15cfb162726d"
    fetch_git_repo "structured-field-tests" \
        "https://github.com/httpwg/structured-field-tests.git" \
        "d2631437ac370a3a231be9f1d71aa8bfbf91a007"
    fetch_file "wpt-urltestdata" \
        "https://raw.githubusercontent.com/web-platform-tests/wpt/a505199f312a5d26a26cc9e79c6d054240ba142b/url/resources/urltestdata.json" \
        "wpt-url/urltestdata.json" \
        "3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3"
    fetch_git_repo "qifs" \
        "https://github.com/qpackers/qifs.git" \
        "da52cd936b3e34dac7ac12aa8066fc57676af106"
    fetch_git_repo "http-garden" \
        "https://github.com/narfindustries/http-garden.git" \
        "b417e806c1b15e8ea0b9312f81a91fbdcbc7a83e"
    fetch_git_repo "llhttp" \
        "https://github.com/nodejs/llhttp.git" \
        "485eb19ecd469c37e40e3d5ae444415c7c4b2eae"
    fetch_git_repo "h3spec" \
        "https://github.com/kazu-yamamoto/h3spec.git" \
        "45444f7cb9b4bbe7a9a7295144352ab16c3064ed"
    fetch_git_repo "cache-tests" \
        "https://github.com/http-tests/cache-tests.git" \
        "$CACHE_TESTS_SHA"
    fetch_git_repo "w3c-trace-context" \
        "https://github.com/w3c/trace-context.git" \
        "acab820be9db7b3433668baa5cdd43f57f4c4be0" \
        "test/"
    fetch_wpt_shared_corpora
    fetch_file "rfc9458-ohttp" \
        "https://www.rfc-editor.org/rfc/rfc9458.txt" \
        "rfc9458-ohttp/rfc9458.txt" \
        "55f13cb7b3501e29f9edbbbbd9c8a3e13b84799d609d0e01443f543effa99350"
    fetch_file "rfc9368-quic-cvn" \
        "https://www.rfc-editor.org/rfc/rfc9368.txt" \
        "rfc9368-quic-cvn/rfc9368.txt" \
        "b0d89b1a5d4c5b7dbc35b7e630c57dbe327f518354cf65e99df439dd5c34122a"
    fetch_file "rfc9209-proxy-status" \
        "https://www.rfc-editor.org/rfc/rfc9209.txt" \
        "rfc9209-proxy-status/rfc9209.txt" \
        "f8fad90cdc25954dd7419bd8b5f67620252706dade2f5e08a63f4083406f9da1"

    printf '[corpora] Summary: dir=%s fetched=%d cached=%d failed=%d\n' "$CORPORA_DIR" "$FETCHED" "$CACHED" "$FAILED"
    printf '[corpora] Run with: cargo run --release -p bench --bin rfc_conformance -- --corpora-dir %s\n' "$CORPORA_DIR"
    if [[ "$FAILED" -gt 0 ]]; then
        echo "[corpora] [ERROR] ${FAILED} corpus fetch(es) failed" >&2
        exit 1
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
