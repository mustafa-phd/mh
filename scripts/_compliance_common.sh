#!/bin/sh
# Shared POSIX-sh compliance helpers for `.githooks/pre-commit`, `.githooks/pre-push`,
# and local verification scripts. Must remain POSIX `sh` compatible (`sh -n` and `bash -n`).

# Single source of truth for workspace crate & feature verification matrices.
MH_H1_PKGS="-p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure"
MH_H23_PKGS="-p marbhttp-h2 -p marbhttp-h3"
MH_ALL_LIB_PKGS="${MH_H1_PKGS} ${MH_H23_PKGS}"
MH_ALL_FEATURES_PKGS="${MH_H1_PKGS} -p marbhttp-h2"
MH_H3_QUINN_FEATURES="std,quinn-proto,quinn-proto-ring,quinn"
MH_HEADER_SECURE_ISOLATED_FEATURES="proto-h2-h3 crypto extensions pool std"
MH_HEADER_SECURE_PAIRWISE_FEATURES="proto-h2-h3,crypto proto-h2-h3,extensions crypto,extensions extensions,pool"
MH_BODY_CODEC_FEATURES="std deflate brotli zstd deflate,brotli deflate,zstd brotli,zstd"
MH_H3_SLICE_FEATURES="std quinn-proto quinn-proto-ring quinn"

mh_enable_fast_linker() {
    [ "$(uname -s 2>/dev/null || true)" = "Linux" ] || return 0
    case "${RUSTFLAGS:-}" in
        *"-fuse-ld="*|*"linker="*) return 0 ;;
    esac
    if command -v mold >/dev/null 2>&1; then
        RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-fuse-ld=mold"
        export RUSTFLAGS
    elif command -v ld.lld >/dev/null 2>&1; then
        RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-fuse-ld=lld"
        export RUSTFLAGS
    fi
}

mh_check_lockfiles() {
    _offline_flag=""
    if [ "${1:-}" = "--offline" ] || [ "${CARGO_NET_OFFLINE:-}" = "true" ] || [ "${CARGO_NET_OFFLINE:-}" = "1" ]; then
        _offline_flag="--no-deps"
    fi
    # shellcheck disable=SC2086
    cargo metadata $_offline_flag --locked --format-version 1 >/dev/null || return $?
    # shellcheck disable=SC2086
    cargo metadata $_offline_flag --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null || return $?
    # shellcheck disable=SC2086
    cargo metadata $_offline_flag --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null
}

mh_check_standards_docs() {
    _tag="${1:-compliance}"
    for _doc in \
        ref/standards/README.md \
        ref/standards/certifications-and-security.md \
        ref/standards/compliance-traceability.md \
        ref/standards/perf-and-simd-tech.md \
        ref/standards/test-suites-and-corpora.md
    do
        if [ ! -s "$_doc" ]; then
            printf '[%s] FAILED: required standards compliance doc missing or empty: %s\n' "$_tag" "$_doc" >&2
            return 1
        fi
    done
}

mh_resolve_h2spec_bin() {
    if [ -n "${H2SPEC_BIN:-}" ] && [ -x "${H2SPEC_BIN}" ]; then
        printf '%s\n' "${H2SPEC_BIN}"
        return 0
    fi
    if command -v h2spec >/dev/null 2>&1; then
        command -v h2spec
        return 0
    fi
    if [ -n "${H2SPEC_DIR:-}" ] && [ -x "${H2SPEC_DIR}/h2spec" ]; then
        printf '%s\n' "${H2SPEC_DIR}/h2spec"
        return 0
    fi
    return 1
}

mh_has_h2spec() {
    mh_resolve_h2spec_bin >/dev/null 2>&1
}

mh_resolve_go_httpbin_bin() {
    if [ -n "${GO_HTTPBIN_BIN:-}" ] && [ -x "${GO_HTTPBIN_BIN}" ]; then
        printf '%s\n' "${GO_HTTPBIN_BIN}"
        return 0
    fi
    if command -v go-httpbin >/dev/null 2>&1; then
        command -v go-httpbin
        return 0
    fi
    _gobin="${GOBIN:-${HOME:+${HOME%/}/go/bin}}"
    if [ -n "$_gobin" ] && [ -x "${_gobin}/go-httpbin" ]; then
        printf '%s\n' "${_gobin}/go-httpbin"
        return 0
    fi
    return 1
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
    _corpora_dir="$(mh_resolve_cached_corpora_dir "$_tag")" || return $?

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

mh_run_httpbin_test_suite() {
    _target_url="$1"
    _run_tests_py="bench/rattle-benchmark/tools/run_tests.py"
    _test_py="bench/rattle-benchmark/test_httpbin.py"
    _venv_py="bench/rattle-benchmark/httpbin-py/.venv/bin/python"
    if [ ! -f "$_run_tests_py" ] && [ ! -f "$_test_py" ]; then
        return 2
    fi

    _exec_suite() {
        _py_cmd="$1"
        if [ -f "$_run_tests_py" ]; then
            "$_py_cmd" -B "$_run_tests_py" --target "$_target_url" --label httpbin_mh --no-log --verbose
        else
            HTTPBIN_TEST_TARGET_URL="$_target_url" "$_py_cmd" -B "$_test_py"
        fi
    }

    _has_test_deps() {
        "$1" -B -c 'import requests, werkzeug
try:
    from compression import zstd
except ImportError:
    from backports import zstd' >/dev/null 2>&1
    }

    if [ -n "${HTTPBIN_TEST_PYTHON:-}" ] && [ -x "${HTTPBIN_TEST_PYTHON}" ] && _has_test_deps "${HTTPBIN_TEST_PYTHON}"; then
        _exec_suite "${HTTPBIN_TEST_PYTHON}"
        return $?
    fi
    if [ -x "$_venv_py" ] && _has_test_deps "$_venv_py"; then
        _exec_suite "$_venv_py"
        return $?
    fi
    if command -v python3 >/dev/null 2>&1 && _has_test_deps python3; then
        _exec_suite python3
        return $?
    fi
    if command -v uv >/dev/null 2>&1; then
        if [ -f "$_run_tests_py" ]; then
            uv run --with requests --with werkzeug --with backports.zstd --with brotli python3 -B "$_run_tests_py" --target "$_target_url" --label httpbin_mh --no-log --verbose
        else
            HTTPBIN_TEST_TARGET_URL="$_target_url" uv run --with requests --with werkzeug --with backports.zstd --with brotli python3 -B "$_test_py"
        fi
        return $?
    fi
    return 2
}

mh_run_httpbin_judge_suite() {
    _target_url="$1"
    _label="${2:-httpbin_mh}"
    _judge_py="bench/rattle-benchmark/tools/judge.py"
    _holdout_corpus="bench/rattle-benchmark/corpus-holdout.jsonl"
    _venv_gunicorn="bench/rattle-benchmark/httpbin-py/.venv/bin/gunicorn"
    [ -f "$_judge_py" ] || return 2
    command -v python3 >/dev/null 2>&1 || return 2

    (
        _ref_url="${HTTPBIN_REF_URL:-${MH_REF_HTTPBIN_URL:-}}"
        _ref_pid=""
        _cleanup_ref() {
            if [ -n "$_ref_pid" ]; then
                kill "$_ref_pid" >/dev/null 2>&1 || true
                wait "$_ref_pid" >/dev/null 2>&1 || true
                _ref_pid=""
            fi
        }
        trap '_cleanup_ref' EXIT INT TERM

        if [ -z "$_ref_url" ]; then
            _ref_port="${HTTPBIN_REF_CI_PORT:-$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18192)}"
            _go_httpbin_bin="$(mh_resolve_go_httpbin_bin 2>/dev/null || true)"
            if [ "${HTTPBIN_REF_BACKEND:-}" = "go-httpbin" ] && [ -n "$_go_httpbin_bin" ]; then
                "$_go_httpbin_bin" -host 127.0.0.1 -port "${_ref_port}" >/dev/null 2>&1 &
                _ref_pid=$!
            elif [ -x "$_venv_gunicorn" ]; then
                (cd bench/rattle-benchmark/httpbin-py && exec .venv/bin/gunicorn -b "127.0.0.1:${_ref_port}" --no-control-socket httpbin:app -k gevent >/dev/null 2>&1) &
                _ref_pid=$!
            elif [ -n "$_go_httpbin_bin" ]; then
                "$_go_httpbin_bin" -host 127.0.0.1 -port "${_ref_port}" >/dev/null 2>&1 &
                _ref_pid=$!
            elif command -v uv >/dev/null 2>&1; then
                uv run --with httpbin --with gunicorn --with gevent --with packaging --with 'werkzeug<3' --with 'flask<3' \
                    gunicorn -b "127.0.0.1:${_ref_port}" --no-control-socket httpbin:app -k gevent >/dev/null 2>&1 &
                _ref_pid=$!
            else
                exit 2
            fi
            _j=0
            while [ "$_j" -lt 100 ]; do
                if python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${_ref_port}/get', timeout=0.5).read()" >/dev/null 2>&1; then
                    _ref_url="http://127.0.0.1:${_ref_port}"
                    break
                fi
                if ! kill -0 "$_ref_pid" >/dev/null 2>&1; then
                    break
                fi
                sleep 0.1
                _j=$((_j + 1))
            done
            if [ -z "$_ref_url" ]; then
                exit 2
            fi
        fi
        if [ "${_ref_url%/}" = "${_target_url%/}" ]; then
            printf '[httpbin-judge] ERROR: HTTPBIN_REF_URL (%s) matches target (%s); refusing self-diff\n' "$_ref_url" "$_target_url" >&2
            exit 1
        fi

        _run_judge_once() {
            _corpus_arg="$1"
            _lbl="$2"
            if command -v uv >/dev/null 2>&1 && ! python3 -B -c 'import brotli
try:
    from compression import zstd
except ImportError:
    from backports import zstd' >/dev/null 2>&1; then
                if [ -n "$_corpus_arg" ]; then
                    uv run --with brotli --with backports.zstd python3 -B "$_judge_py" --a "$_ref_url" --b "$_target_url" --label "$_lbl" --corpus "$_corpus_arg" --no-log
                else
                    uv run --with brotli --with backports.zstd python3 -B "$_judge_py" --a "$_ref_url" --b "$_target_url" --label "$_lbl" --no-log
                fi
            else
                if [ -n "$_corpus_arg" ]; then
                    python3 -B "$_judge_py" --a "$_ref_url" --b "$_target_url" --label "$_lbl" --corpus "$_corpus_arg" --no-log
                else
                    python3 -B "$_judge_py" --a "$_ref_url" --b "$_target_url" --label "$_lbl" --no-log
                fi
            fi
        }

        _jrc=0
        _run_judge_once "" "$_label" || _jrc=$?
        if [ "$_jrc" -eq 0 ] && [ -f "$_holdout_corpus" ]; then
            _run_judge_once "$_holdout_corpus" "${_label}-holdout" || _jrc=$?
        fi
        exit "$_jrc"
    )
}

mh_run_httpbin_python_and_judge_tests() {
    _tag="${1:-compliance}"
    _strict="${STRICT_HTTPBIN_DIFF:-1}"
    _target_dir="${CARGO_TARGET_DIR:-target}"
    _httpbin_bin="${_target_dir%/}/release/httpbin_mh"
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

    cargo build --release -p bench --bin httpbin_mh || return $?
    if [ ! -x "$_httpbin_bin" ]; then
        printf '[%s] FAILED: built httpbin_mh binary not found at %s\n' "$_tag" "$_httpbin_bin" >&2
        return 1
    fi

    (
        _port="${HTTPBIN_MH_CI_PORT:-$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18191)}"
        _mh_pid=""
        _cleanup_mh() {
            if [ -n "$_mh_pid" ]; then
                kill "$_mh_pid" >/dev/null 2>&1 || true
                wait "$_mh_pid" >/dev/null 2>&1 || true
                _mh_pid=""
            fi
        }
        trap '_cleanup_mh' EXIT INT TERM

        BIND="127.0.0.1:${_port}" "$_httpbin_bin" >/dev/null 2>&1 &
        _mh_pid=$!
        _ready=0
        _i=0
        while [ "$_i" -lt 50 ]; do
            if python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${_port}/get', timeout=0.5).read()" >/dev/null 2>&1; then
                _ready=1
                break
            fi
            if ! kill -0 "$_mh_pid" >/dev/null 2>&1; then
                break
            fi
            sleep 0.1
            _i=$((_i + 1))
        done
        if [ "$_ready" -ne 1 ]; then
            printf '[%s] FAILED: httpbin_mh did not start on 127.0.0.1:%s\n' "$_tag" "$_port" >&2
            exit 1
        fi

        printf '[%s] test_httpbin.py against live httpbin_mh (127.0.0.1:%s)\n' "$_tag" "$_port"
        _rc=0
        mh_run_httpbin_test_suite "http://127.0.0.1:${_port}" || _rc=$?
        if [ "$_rc" -eq 2 ]; then
            if [ "$_strict" = "1" ]; then
                printf '[%s] FAILED: refusing to skip %s when python3 is available (install requests + werkzeug or uv, or set STRICT_HTTPBIN_DIFF=0 to explicitly opt out)\n' "$_tag" "$_test_py" >&2
                exit 1
            fi
            printf '[%s] SKIP: %s (explicitly opted out via STRICT_HTTPBIN_DIFF=0; missing Python deps: werkzeug, requests, or uv)\n' "$_tag" "$_test_py"
        elif [ "$_rc" -ne 0 ]; then
            printf '[%s] FAILED: test_httpbin.py exited with %s\n' "$_tag" "$_rc" >&2
            exit "$_rc"
        fi

        printf '[%s] judge.py differential parity against live httpbin_mh (127.0.0.1:%s)\n' "$_tag" "$_port"
        _jrc=0
        mh_run_httpbin_judge_suite "http://127.0.0.1:${_port}" "ci-httpbin_mh" || _jrc=$?
        if [ "$_jrc" -eq 2 ]; then
            if [ "$_strict" = "1" ]; then
                printf '[%s] FAILED: refusing to skip %s when python3 is available %s\n' \
                    "$_tag" "$_judge_py" \
                    "(set HTTPBIN_REF_URL, install bench/rattle-benchmark/httpbin-py/.venv, or install uv; set STRICT_HTTPBIN_DIFF=0 to explicitly opt out)" >&2
                exit 1
            fi
            printf '[%s] SKIP: %s (explicitly opted out via STRICT_HTTPBIN_DIFF=0; no reference httpbin server)\n' "$_tag" "$_judge_py"
        elif [ "$_jrc" -ne 0 ]; then
            printf '[%s] FAILED: judge.py exited with %s\n' "$_tag" "$_jrc" >&2
            exit "$_jrc"
        fi
    )
}

mh_run_httpbin_mh_tests() {
    _tag="${1:-compliance}"
    printf '[%s] httpbin_mh smoke & parity tests\n' "$_tag"
    cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity || return $?
    mh_run_httpbin_python_and_judge_tests "$_tag"
}

mh_run_bytesink_bloat_gate() {
    _tag="${1:-compliance}"
    printf '[%s] ByteSink .text monomorphization bloat gate\n' "$_tag"
    bash bench/verify/check_bytesink_bloat.sh
}

mh_resolve_antt_bin() {
    _tag="${1:-compliance}"
    if [ -n "${ANTT_BIN:-}" ]; then
        if [ -x "$ANTT_BIN" ]; then
            printf '%s\n' "$ANTT_BIN"
            return 0
        fi
        printf '[%s] ERROR: ANTT_BIN=%s is not executable\n' "$_tag" "$ANTT_BIN" >&2
        return 2
    fi
    if command -v antt >/dev/null 2>&1; then
        command -v antt
        return 0
    fi
    _local_antt="${ANTT_INSTALL_DIR:-${HOME}/.local/bin}/antt"
    if [ -x "$_local_antt" ]; then
        printf '%s\n' "$_local_antt"
        return 0
    fi
    return 1
}

mh_resolve_rattle_module_dir() {
    _cand="$1"
    if [ -x "${_cand}/build/rattle" ] && [ -f "${_cand}/MODULE.bazel" ]; then
        printf '%s\n' "$_cand"
        return 0
    fi
    if [ -x "${_cand}/rattle/build/rattle" ] && [ -f "${_cand}/rattle/MODULE.bazel" ]; then
        printf '%s\n' "${_cand}/rattle"
        return 0
    fi
    return 1
}

mh_resolve_bazel_bin() {
    if command -v bazelisk >/dev/null 2>&1; then
        command -v bazelisk
        return 0
    fi
    if command -v bazel >/dev/null 2>&1; then
        command -v bazel
        return 0
    fi
    return 1
}

mh_list_kani_packages() {
    _found=""
    for _pkg in bench marbhttp-header marbhttp-header-secure marbhttp-body marbhttp-body-secure marbhttp-h2 marbhttp-h3; do
        if [ "$_pkg" = "bench" ] || [ "$_pkg" = "marbhttp-header" ] \
            || grep -rq 'kani::proof' "${_pkg}/src" 2>/dev/null; then
            _found="${_found:+${_found} }${_pkg}"
        fi
    done
    for _pkg in $_found; do
        printf '%s\n' "$_pkg"
    done
}

mh_kani_count_verified() {
    _kani_out="$1"
    _cnt="$(printf '%s\n' "$_kani_out" | sed -nE 's/^Complete - ([0-9]+) successfully verified harnesses,.*/\1/p' | tail -n 1)"
    if [ -z "$_cnt" ]; then
        _cnt="$(printf '%s\n' "$_kani_out" | grep -c 'VERIFICATION:- SUCCESSFUL' || true)"
    fi
    printf '%s\n' "${_cnt:-0}"
}

mh_has_aarch64_target() {
    command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx 'aarch64-unknown-linux-gnu'
}

mh_resolve_qemu_aarch64_bin() {
    if command -v qemu-aarch64 >/dev/null 2>&1; then
        command -v qemu-aarch64
        return 0
    fi
    if command -v qemu-aarch64-static >/dev/null 2>&1; then
        command -v qemu-aarch64-static
        return 0
    fi
    return 1
}

mh_has_aarch64_linker() {
    command -v aarch64-linux-gnu-gcc >/dev/null 2>&1
}

mh_missing_quiche_build_tools() {
    _missing=""
    for _tool in cmake clang perl go; do
        if ! command -v "$_tool" >/dev/null 2>&1; then
            _missing="${_missing:+${_missing}, }${_tool}"
        fi
    done
    printf '%s\n' "$_missing"
}

mh_check_header_secure_feature_matrix() {
    for _hs_feat in $MH_HEADER_SECURE_ISOLATED_FEATURES $MH_HEADER_SECURE_PAIRWISE_FEATURES; do
        cargo check --no-default-features --features "$_hs_feat" --lib --tests -p marbhttp-header-secure || return $?
    done
}

mh_check_h3_slice_features() {
    for _h3_feat in $MH_H3_SLICE_FEATURES; do
        cargo check --no-default-features --features "$_h3_feat" --lib --tests -p marbhttp-h3 || return $?
    done
}

mh_run_header_simd_matrix() {
    _tag="${1:-compliance}"
    _target_dir="${2:-${CARGO_TARGET_DIR:-target}}"
    _target_dir="${_target_dir%/}"
    case "$(uname -m)" in
        x86_64|amd64)
            printf '[%s] SIMD matrix: x86_64 scalar, v2, v3, avx2-nobmi, avx512, simd-tier-override\n' "$_tag"
            RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir "${_target_dir}/simd-scalar" || return $?
            RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir "${_target_dir}/simd-v2" || return $?
            RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir "${_target_dir}/simd-v3" || return $?
            RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir "${_target_dir}/simd-avx2-nobmi" || return $?
            RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2" cargo check -p marbhttp-header --all-targets --target-dir "${_target_dir}/simd-avx512" || return $?
            RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --features simd-tier-override --tests --target-dir "${_target_dir}/simd-override"
            ;;
        aarch64|arm64)
            printf '[%s] SIMD matrix: aarch64 NEON + simd-tier-override\n' "$_tag"
            RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --tests --target-dir "${_target_dir}/simd-neon" || return $?
            RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --features simd-tier-override --tests --target-dir "${_target_dir}/simd-override"
            ;;
    esac
}
