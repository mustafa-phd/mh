#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck source=scripts/_compliance_common.sh
. "${ROOT_DIR}/scripts/_compliance_common.sh"

CHECK_ONLY=0
SKIP_DOC=0

usage() {
    cat <<'EOF'
Usage: scripts/run_no_std_tests.sh [--check-only] [--skip-doc]

Runs the split workspace no_std, alloc, and single-codec verification matrix
using the shared crate/feature definitions from scripts/_compliance_common.sh:
  1. Pure no_std (`--no-default-features`) split between HTTP/1.x (`marbhttp-header`,
     `marbhttp-header-secure`, `marbhttp-body`, `marbhttp-body-secure`) and HTTP/2+3
     (`marbhttp-h2`, `marbhttp-h3`) so `alloc` features never unify across workspace crates.
  2. `no_std + alloc` (`--no-default-features --features alloc`) across all 6 library crates.
  3. Isolated single-codec `no_std` builds/tests (`deflate`, `brotli`, `zstd`) for
     `marbhttp-body` and `marbhttp-body-secure`, plus isolated `marbhttp-header-secure`
     feature checks (`proto-h2-h3`, `crypto`, `extensions`, `pool`).
  4. Parallel `no_std` doctests via `scripts/test_debug_fast.sh --doc-only --no-default-features`
     (unless `--check-only` or `--skip-doc` is passed).

Options:
  --check-only  Run `cargo check` instead of executing tests (fast compile-only check).
  --skip-doc    Skip `no_std` doctests.
  -h, --help    Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        --skip-doc)
            SKIP_DOC=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[no_std] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

mh_enable_fast_linker

run_cargo() {
    if [ "$CHECK_ONLY" -eq 1 ]; then
        cargo check "$@"
    else
        cargo test "$@"
    fi
}

printf '[no_std] 1/4 pure --no-default-features (HTTP/1.x split from H2/H3)\n'
# shellcheck disable=SC2086
run_cargo --no-default-features --lib --tests $MH_H1_PKGS
# shellcheck disable=SC2086
run_cargo --no-default-features --lib --tests $MH_H23_PKGS

printf '[no_std] 2/4 --no-default-features --features alloc (all 6 library crates)\n'
# shellcheck disable=SC2086
run_cargo --no-default-features --features alloc --lib --tests $MH_ALL_LIB_PKGS

printf '[no_std] 3/4 isolated/pairwise codecs (body + body-secure), header-secure features, and H3 feature slices\n'
for codec_feat in $MH_BODY_CODEC_FEATURES; do
    run_cargo --no-default-features --features "$codec_feat" --lib --tests -p marbhttp-body
    run_cargo --no-default-features --features "$codec_feat" --lib --tests -p marbhttp-body-secure
done
for hs_feat in $MH_HEADER_SECURE_ISOLATED_FEATURES $MH_HEADER_SECURE_PAIRWISE_FEATURES; do
    cargo check --no-default-features --features "$hs_feat" --lib --tests -p marbhttp-header-secure
done
for h3_feat in $MH_H3_SLICE_FEATURES; do
    cargo check --no-default-features --features "$h3_feat" --lib --tests -p marbhttp-h3
done

if [ "$CHECK_ONLY" -eq 0 ] && [ "$SKIP_DOC" -eq 0 ]; then
    printf '[no_std] 4/4 parallel --no-default-features doctests\n'
    bash scripts/test_debug_fast.sh --doc-only --no-default-features
else
    printf '[no_std] 4/4 doctests skipped (--check-only or --skip-doc)\n'
fi

printf '[no_std] OK: all no_std/alloc/single-codec checks passed.\n'
