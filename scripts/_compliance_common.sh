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

mh_run_httpbin_mh_tests() {
    _tag="${1:-compliance}"
    printf '[%s] httpbin_mh smoke & parity tests\n' "$_tag"
    cargo test --release -p bench --test httpbin_mh_smoke --test httpbin_mh_parity
}

mh_run_bytesink_bloat_gate() {
    _tag="${1:-compliance}"
    printf '[%s] ByteSink .text monomorphization bloat gate\n' "$_tag"
    bash bench/verify/check_bytesink_bloat.sh
}
