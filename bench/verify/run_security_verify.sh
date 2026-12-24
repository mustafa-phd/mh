#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

ITERS=5000
FUZZ_SECS=10
RUN_FUZZ=1

usage() {
    cat <<'EOF'
Usage: bench/verify/run_security_verify.sh [OPTIONS]

Runs the marbhttp RFC conformance, HTTP smuggling/desync differential,
grammar-aware differential fuzzing, and optional local Rust UB/formal
verification checks (Miri, libFuzzer + ASan/UBSan, Kani).

Options:
  --iters <N>       Iteration count for difffuzz (default: 5000).
  --fuzz-secs <N>   Max seconds per libFuzzer target when cargo-fuzz+nightly is installed (default: 10).
  --skip-fuzz       Skip libFuzzer even if cargo-fuzz + nightly are installed.
  -h, --help        Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iters)
            [[ $# -ge 2 ]] || { echo "error: --iters requires a value" >&2; exit 2; }
            ITERS="$2"
            shift 2
            ;;
        --iters=*)
            ITERS="${1#--iters=}"
            shift
            ;;
        --fuzz-secs)
            [[ $# -ge 2 ]] || { echo "error: --fuzz-secs requires a value" >&2; exit 2; }
            FUZZ_SECS="$2"
            shift 2
            ;;
        --fuzz-secs=*)
            FUZZ_SECS="${1#--fuzz-secs=}"
            shift
            ;;
        --skip-fuzz)
            RUN_FUZZ=0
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

step() {
    printf '\n==> [verify] %s\n' "$1"
}

step "Running bench unit & conformance tests (cargo test --release -p bench)"
cargo test --release -p bench

step "Running RFC 9110/9111/9112/9113/9114/3986/9651 conformance suite (rfc_conformance)"
cargo run --release -p bench --bin rfc_conformance

step "Running smuggling/desync differential corpus (sec_diff)"
cargo run --release -p bench --bin sec_diff

step "Running grammar-aware differential fuzzer (difffuzz --iters ${ITERS})"
cargo run --release -p bench --bin difffuzz -- --iters "$ITERS"

step "Checking optional Miri UB verification (pure-safe / no_std scalar paths)"
if rustup toolchain list 2>/dev/null | grep -q '^nightly' && cargo +nightly miri --version >/dev/null 2>&1; then
    for pkg in marbhttp-header-secure marbhttp-body marbhttp-body-secure marbhttp-h2 marbhttp-h3; do
        printf '  [miri] testing %s (--no-default-features --lib)\n' "$pkg"
        cargo +nightly miri test --no-default-features --lib -p "$pkg"
    done
else
    echo "  [SKIP] Miri not installed. Install with: rustup toolchain install nightly --component miri"
fi

step "Checking optional libFuzzer + ASan/UBSan (cargo +nightly fuzz)"
if [[ "$RUN_FUZZ" -eq 0 ]]; then
    echo "  [SKIP] libFuzzer skipped via --skip-fuzz."
elif rustup toolchain list 2>/dev/null | grep -q '^nightly' && cargo +nightly fuzz --version >/dev/null 2>&1; then
    echo "  [fuzz] running fuzz_all for ${FUZZ_SECS}s with ASan+UBSan"
    RUSTFLAGS="-Zsanitizer=address,undefined" \
        cargo +nightly fuzz run --fuzz-dir marbhttp-header/fuzz fuzz_all -- -max_total_time="$FUZZ_SECS"
else
    echo "  [SKIP] cargo-fuzz + nightly not installed. Install with: rustup toolchain install nightly && cargo install cargo-fuzz"
fi

step "Checking optional Kani formal verification (cargo kani)"
if cargo kani --version >/dev/null 2>&1; then
    echo "  [kani] running cargo kani"
    cargo kani
else
    echo "  [SKIP] Kani not installed. Install with: cargo install --locked kani-verifier && cargo kani setup"
fi

printf '\n[verify] All enabled security & conformance verification checks passed.\n'
