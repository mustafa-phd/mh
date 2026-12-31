#!/bin/sh
# Shared POSIX-sh helpers for `.githooks/pre-commit` and `.githooks/pre-push`.

HOOK_TAG="${HOOK_TAG:-hook}"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

H1_PKG_FLAGS="-p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure"
H23_PKG_FLAGS="-p marbhttp-h2 -p marbhttp-h3"
H3_QUINN_FEATURES="std,quinn-proto,quinn-proto-ring,quinn"

run_step() {
    printf '[%s] %s\n' "$HOOK_TAG" "$*"
    if ! "$@"; then
        printf '[%s] FAILED: %s\n' "$HOOK_TAG" "$*" >&2
        exit 1
    fi
}

check_lockfile() {
    cargo metadata --locked --format-version 1 >/dev/null
    cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
}

check_rustfmt_fuzz() {
    rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
}

check_clippy_fuzz() {
    cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir "${TARGET_DIR}/fuzz" --all-targets -- -D warnings
}
