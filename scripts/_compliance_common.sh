#!/bin/sh
# Shared POSIX-sh compliance helpers for `.githooks/pre-commit`, `.githooks/pre-push`,
# and local verification scripts. Must remain POSIX `sh` compatible (`sh -n` and `bash -n`).

mh_check_standards_docs() {
    _tag="${1:-compliance}"
    for _doc in \
        ref/standards/README.md \
        ref/standards/certifications-and-security.md \
        ref/standards/perf-and-simd-tech.md \
        ref/standards/test-suites-and-corpora.md
    do
        if [ ! -s "$_doc" ]; then
            printf '[%s] FAILED: required standards compliance doc missing or empty: %s\n' "$_tag" "$_doc" >&2
            return 1
        fi
    done
}

mh_has_h2spec() {
    if [ -n "${H2SPEC_BIN:-}" ] && [ -x "${H2SPEC_BIN}" ]; then
        return 0
    fi
    if [ -n "${H2SPEC_DIR:-}" ] && [ -x "${H2SPEC_DIR}/h2spec" ]; then
        return 0
    fi
    command -v h2spec >/dev/null 2>&1
}

mh_resolve_cached_corpora_dir() {
    _tag="${1:-compliance}"
    if [ -n "${MH_CORPORA_DIR:-}" ]; then
        if [ ! -d "${MH_CORPORA_DIR}" ]; then
            printf '[%s] FAILED: MH_CORPORA_DIR=%s does not exist\n' "$_tag" "${MH_CORPORA_DIR}" >&2
            return 1
        fi
        printf '%s\n' "${MH_CORPORA_DIR}"
        return 0
    fi

    _cache_base=""
    if [ -n "${XDG_CACHE_HOME:-}" ]; then
        _cache_base="${XDG_CACHE_HOME%/}/mh_corpora"
    elif [ -n "${HOME:-}" ]; then
        _cache_base="${HOME%/}/.cache/mh_corpora"
    fi

    for _cand in "$_cache_base" "/tmp/mh_corpora"; do
        if [ -n "$_cand" ] && [ -d "$_cand" ] && [ -n "$(ls -A "$_cand" 2>/dev/null)" ]; then
            printf '%s\n' "$_cand"
            return 0
        fi
    done

    printf '\n'
    return 0
}

mh_run_rfc_conformance() {
    _tag="${1:-compliance}"
    _strict="${STRICT_CONFORMANCE:-0}"
    _corpora_dir="$(mh_resolve_cached_corpora_dir "$_tag")"

    if [ "$_strict" = "1" ]; then
        if [ -z "$_corpora_dir" ]; then
            printf '[%s] FAILED: STRICT_CONFORMANCE=1 requires cached upstream corpora (run `bench/verify/fetch_official_corpora.sh` or set MH_CORPORA_DIR)\n' "$_tag" >&2
            return 1
        fi
        printf '[%s] rfc_conformance (strict + cached corpora: %s)\n' "$_tag" "$_corpora_dir"
        cargo run --release -p bench --bin rfc_conformance -- --corpora-dir "$_corpora_dir" --strict
        return $?
    fi

    if [ -n "$_corpora_dir" ]; then
        if mh_has_h2spec; then
            printf '[%s] rfc_conformance (strict + cached corpora + h2spec: %s)\n' "$_tag" "$_corpora_dir"
            cargo run --release -p bench --bin rfc_conformance -- --corpora-dir "$_corpora_dir" --strict
        else
            printf '[%s] rfc_conformance (cached corpora: %s; set STRICT_CONFORMANCE=1 to require h2spec)\n' "$_tag" "$_corpora_dir"
            cargo run --release -p bench --bin rfc_conformance -- --corpora-dir "$_corpora_dir"
        fi
        return $?
    fi

    printf '[%s] rfc_conformance (built-in suite; run `bench/verify/fetch_official_corpora.sh` or set MH_CORPORA_DIR / STRICT_CONFORMANCE=1 for upstream corpora)\n' "$_tag"
    cargo run --release -p bench --bin rfc_conformance
}

mh_run_httpbin_python_and_judge_tests() {
    _tag="${1:-compliance}"
    _strict="${STRICT_HTTPBIN_DIFF:-0}"
    _httpbin_bin="target/release/httpbin_mh"
    _test_py="bench/rattle-benchmark/test_httpbin.py"
    _judge_py="bench/rattle-benchmark/tools/judge.py"

    if ! command -v python3 >/dev/null 2>&1; then
        if [ "$_strict" = "1" ]; then
            printf '[%s] FAILED: STRICT_HTTPBIN_DIFF=1 requires python3 for test_httpbin.py / judge.py\n' "$_tag" >&2
            return 1
        fi
        printf '[%s] SKIP: test_httpbin.py and judge.py (python3 not found on PATH)\n' "$_tag"
        return 0
    fi

    _built_httpbin=0
    _ensure_fresh_httpbin() {
        if [ "$_built_httpbin" -eq 0 ]; then
            cargo build --release -p bench --bin httpbin_mh
            _built_httpbin=1
        fi
    }

    # 1. Run test_httpbin.py against a live httpbin_mh server when werkzeug + requests are available.
    if [ -f "$_test_py" ] && python3 -B -c 'import werkzeug, requests' >/dev/null 2>&1; then
        _ensure_fresh_httpbin
        _port="${HTTPBIN_MH_CI_PORT:-18191}"
        printf '[%s] test_httpbin.py against live httpbin_mh (127.0.0.1:%s)\n' "$_tag" "$_port"
        BIND="127.0.0.1:${_port}" "$_httpbin_bin" >/dev/null 2>&1 &
        _mh_pid=$!
        _ready=0
        _i=0
        while [ "$_i" -lt 50 ]; do
            if python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${_port}/get', timeout=0.5).read()" >/dev/null 2>&1; then
                _ready=1
                break
            fi
            sleep 0.1
            _i=$((_i + 1))
        done
        if [ "$_ready" -ne 1 ]; then
            kill "$_mh_pid" >/dev/null 2>&1 || true
            wait "$_mh_pid" >/dev/null 2>&1 || true
            printf '[%s] FAILED: httpbin_mh did not start on 127.0.0.1:%s for test_httpbin.py\n' "$_tag" "$_port" >&2
            return 1
        fi
        _rc=0
        HTTPBIN_TEST_TARGET_URL="http://127.0.0.1:${_port}" python3 -B "$_test_py" || _rc=$?
        kill "$_mh_pid" >/dev/null 2>&1 || true
        wait "$_mh_pid" >/dev/null 2>&1 || true
        if [ "$_rc" -ne 0 ]; then
            printf '[%s] FAILED: test_httpbin.py exited with %s\n' "$_tag" "$_rc" >&2
            return "$_rc"
        fi
    else
        if [ "$_strict" = "1" ]; then
            printf '[%s] FAILED: STRICT_HTTPBIN_DIFF=1 requires Python werkzeug + requests for %s\n' "$_tag" "$_test_py" >&2
            return 1
        fi
        printf '[%s] SKIP: %s (missing optional Python deps: werkzeug, requests; set STRICT_HTTPBIN_DIFF=1 to require)\n' "$_tag" "$_test_py"
    fi

    # 2. Run differential judge.py when a reference httpbin server URL (HTTPBIN_REF_URL)
    #    or local httpbin-py venv is available.
    _ref_url="${HTTPBIN_REF_URL:-}"
    _ref_pid=""
    if [ -z "$_ref_url" ] && [ -x "bench/rattle-benchmark/httpbin-py/.venv/bin/gunicorn" ]; then
        _ref_port="${HTTPBIN_REF_CI_PORT:-18192}"
        (cd bench/rattle-benchmark/httpbin-py && .venv/bin/gunicorn -b "127.0.0.1:${_ref_port}" --no-control-socket httpbin:app -k gevent >/dev/null 2>&1) &
        _ref_pid=$!
        _j=0
        while [ "$_j" -lt 50 ]; do
            if python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${_ref_port}/get', timeout=0.5).read()" >/dev/null 2>&1; then
                _ref_url="http://127.0.0.1:${_ref_port}"
                break
            fi
            sleep 0.1
            _j=$((_j + 1))
        done
    fi

    if [ -n "$_ref_url" ] && [ -f "$_judge_py" ]; then
        _ensure_fresh_httpbin
        _port="${HTTPBIN_MH_CI_PORT:-18191}"
        printf '[%s] judge.py differential parity (%s vs http://127.0.0.1:%s)\n' "$_tag" "$_ref_url" "$_port"
        BIND="127.0.0.1:${_port}" "$_httpbin_bin" >/dev/null 2>&1 &
        _mh_pid=$!
        _ready=0
        _i=0
        while [ "$_i" -lt 50 ]; do
            if python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${_port}/get', timeout=0.5).read()" >/dev/null 2>&1; then
                _ready=1
                break
            fi
            sleep 0.1
            _i=$((_i + 1))
        done
        _jrc=0
        if [ "$_ready" -ne 1 ]; then
            printf '[%s] FAILED: httpbin_mh did not start on 127.0.0.1:%s for judge.py\n' "$_tag" "$_port" >&2
            _jrc=1
        else
            python3 -B "$_judge_py" --a "$_ref_url" --b "http://127.0.0.1:${_port}" --label "ci-httpbin_mh" || _jrc=$?
        fi
        kill "$_mh_pid" >/dev/null 2>&1 || true
        wait "$_mh_pid" >/dev/null 2>&1 || true
        if [ -n "$_ref_pid" ]; then
            kill "$_ref_pid" >/dev/null 2>&1 || true
            wait "$_ref_pid" >/dev/null 2>&1 || true
        fi
        if [ "$_jrc" -ne 0 ]; then
            printf '[%s] FAILED: judge.py exited with %s\n' "$_tag" "$_jrc" >&2
            return "$_jrc"
        fi
    else
        if [ -n "$_ref_pid" ]; then
            kill "$_ref_pid" >/dev/null 2>&1 || true
            wait "$_ref_pid" >/dev/null 2>&1 || true
        fi
        if [ "$_strict" = "1" ]; then
            printf '[%s] FAILED: STRICT_HTTPBIN_DIFF=1 requires HTTPBIN_REF_URL or bench/rattle-benchmark/httpbin-py/.venv for %s\n' "$_tag" "$_judge_py" >&2
            return 1
        fi
        printf '[%s] SKIP: %s (no reference httpbin server; set HTTPBIN_REF_URL or install bench/rattle-benchmark/httpbin-py/.venv)\n' "$_tag" "$_judge_py"
    fi
}

mh_run_httpbin_mh_tests() {
    _tag="${1:-compliance}"
    printf '[%s] httpbin_mh smoke & parity tests\n' "$_tag"
    cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity
    mh_run_httpbin_python_and_judge_tests "$_tag"
}

mh_run_bytesink_bloat_gate() {
    _tag="${1:-compliance}"
    printf '[%s] ByteSink .text monomorphization bloat gate\n' "$_tag"
    bash bench/verify/check_bytesink_bloat.sh
}
