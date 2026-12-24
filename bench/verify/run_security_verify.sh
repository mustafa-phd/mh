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

Runs all built-in marbhttp verification suites and auto-detects optional
coverage-guided fuzzers, grammar mutators, stateful/QUIC harnesses,
differential/smuggling tools, RFC test suites, and Rust/C formal verifiers.

Options:
  --iters <N>       Iteration count for difffuzz (default: 5000).
  --fuzz-secs <N>   Max seconds per fuzzer when installed (default: 10).
  --skip-fuzz       Skip external coverage-guided fuzzers even if installed.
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

check_opt_tool() {
    local name="$1" bin="$2" install_hint="$3"
    if command -v "$bin" >/dev/null 2>&1; then
        printf '  [DETECTED] %s (%s)\n' "$name" "$(command -v "$bin")"
    else
        printf '  [SKIP] %s not installed. %s\n' "$name" "$install_hint"
    fi
}

# ---------------------------------------------------------------------------
# 1. Built-in Rust Conformance, Differential, Smuggling, Grammar & Harness Suites
# ---------------------------------------------------------------------------
step "1/7 Running bench unit, combinator parity, and conformance tests (cargo test --release -p bench)"
cargo test --release -p bench

step "2/7 Running deterministic RFC 9110/9111/9112/9113/9114/3986/9651 conformance suite (rfc_conformance)"
cargo run --release -p bench --bin rfc_conformance

step "3/7 Running HTTP smuggling & differential corpus (sec_diff)"
cargo run --release -p bench --bin sec_diff

step "4/7 Running ABNF grammar-aware differential fuzzer (difffuzz --iters ${ITERS})"
cargo run --release -p bench --bin difffuzz -- --iters "$ITERS"

step "5/7 Running stateful/loopback TCP, stdin, grammar-seed, and qlog/qvis harness (proto_harness --self-test)"
cargo run --release -p bench --bin proto_harness -- --self-test

step "6/7 Compiling & running C-ABI / formal grammar reference oracle (bench/verify/c_abi_oracle.c)"
CC_BIN=""
if command -v gcc >/dev/null 2>&1; then
    CC_BIN="gcc"
elif command -v clang >/dev/null 2>&1; then
    CC_BIN="clang"
fi
if [[ -n "$CC_BIN" ]]; then
    ORACLE_BIN="/tmp/marbhttp_c_abi_oracle_$$"
    "$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -o "$ORACLE_BIN" bench/verify/c_abi_oracle.c
    "$ORACLE_BIN"
    rm -f "$ORACLE_BIN"
else
    echo "  [SKIP] No C compiler (gcc/clang) found for c_abi_oracle.c"
fi

# Verify ABNF grammar specification is present and non-empty
if [[ ! -s bench/verify/http_grammar.abnf ]]; then
    echo "error: missing bench/verify/http_grammar.abnf" >&2
    exit 1
fi
echo "  [OK] ABNF grammar spec present: bench/verify/http_grammar.abnf ($(wc -l < bench/verify/http_grammar.abnf) lines)"

# ---------------------------------------------------------------------------
# 7. Auto-detection & execution hooks for all optional external verification tools
# ---------------------------------------------------------------------------
step "7/7 Checking optional external fuzzers, RFC suites, smuggling tools, and formal verifiers"

# 7a. Coverage-guided fuzzers + ASan/UBSan
echo "--- Coverage-Guided Fuzzers + ASan/UBSan ---"
if [[ "$RUN_FUZZ" -eq 0 ]]; then
    echo "  [SKIP] Coverage-guided fuzzers skipped via --skip-fuzz."
else
    if rustup toolchain list 2>/dev/null | grep -q '^nightly' && cargo +nightly fuzz --version >/dev/null 2>&1; then
        echo "  [RUN] libFuzzer (cargo-fuzz) with ASan+UBSan for ${FUZZ_SECS}s"
        RUSTFLAGS="-Zsanitizer=address,undefined" \
            cargo +nightly fuzz run --fuzz-dir marbhttp-header/fuzz fuzz_all -- -max_total_time="$FUZZ_SECS"
    else
        echo "  [SKIP] libFuzzer (cargo-fuzz + nightly) not installed. Install: rustup toolchain install nightly && cargo install cargo-fuzz"
    fi
    check_opt_tool "AFL++ (cargo-afl)" "cargo-afl" "Install: cargo install cargo-afl (see bench/README.md)"
    check_opt_tool "honggfuzz (cargo-hfuzz)" "cargo-hfuzz" "Install: cargo install honggfuzz (see bench/README.md)"
    check_opt_tool "LibAFLstar" "libaflstar" "Install: https://github.com/AFLplusplus/LibAFL (feed bench/verify/http_grammar.abnf + proto_harness --stdin)"
fi

# 7b. Grammar mutators
echo "--- Grammar Mutators (ABNF: bench/verify/http_grammar.abnf) ---"
check_opt_tool "Nautilus" "nautilus" "Use bench/verify/http_grammar.abnf with proto_harness --stdin (see bench/README.md)"
check_opt_tool "GrammarMutator" "grammar_mutator" "Use bench/verify/http_grammar.abnf with AFL++ + proto_harness --stdin (see bench/README.md)"
check_opt_tool "Gramatron" "gramatron" "Use bench/verify/http_grammar.abnf with proto_harness --stdin (see bench/README.md)"
check_opt_tool "dippy_gram" "dippy_gram" "Use bench/verify/http_grammar.abnf with proto_harness --stdin (see bench/README.md)"

# 7c. Stateful / network / QUIC / HTTP/3 fuzzers & interop tools
echo "--- Stateful, Network & QUIC/H3 Harnesses (TCP/qlog: proto_harness) ---"
check_opt_tool "AFLNet" "aflnet" "Run against: cargo run --release -p bench --bin proto_harness -- --tcp-server 127.0.0.1:18080"
check_opt_tool "StateAFL" "stateafl" "Run against: proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "NSFuzz" "nsfuzz" "Run against: proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "ChatAFL" "chatafl" "Run against: proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "ProFuzzBench" "profuzzbench" "Use proto_harness --tcp-server as SUT container target"
check_opt_tool "Nyx-Net" "nyx-net" "Snapshot-fuzz proto_harness --tcp-server"
check_opt_tool "LLM-Boofuzz" "boofuzz" "Point HTTP/1.1 session target at proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "QuicDrawH3" "quicdrawh3" "Feed H3/QPACK corpus into proto_harness --stdin h3"
check_opt_tool "QUIC-Fuzz" "quic-fuzz" "Feed QUIC/H3 frames into proto_harness --stdin h3"
check_opt_tool "QUIC-Ivy" "ivy_check" "Formal QUIC/H3 spec differential check against proto_harness"
check_opt_tool "QUIC-Tracker" "quic-tracker" "QUIC wire trace validation + proto_harness --emit-qlog"
check_opt_tool "QUIC/WebTransport Interop Runner" "quic-interop-runner" "Interop trace verification + proto_harness --emit-qlog"
check_opt_tool "qlog / qvis" "qvis" "Generate trace via: proto_harness --emit-qlog /tmp/marbhttp.sqlog (open in qvis)"

# 7d. Differential & HTTP Smuggling External Suites (built-in vectors already run in sec_diff)
echo "--- Differential & Smuggling External Suites (built-in vectors verified in sec_diff) ---"
check_opt_tool "HTTP Garden" "http-garden" "Register proto_harness --tcp-server as an HTTP Garden origin"
check_opt_tool "FRAMESHIFTER" "frameshifter" "Feed H2 frame sequences into proto_harness --stdin h2"
check_opt_tool "T-Reqs" "treqs" "Point T-Reqs grammar fuzzer at proto_harness --tcp-server"
check_opt_tool "HDiff" "hdiff" "Run differential HTTP/1.1 probe against proto_harness --tcp-server"
check_opt_tool "Mecone" "mecone" "Run HTTP/1.1 parser differential suite against proto_harness --tcp-server"
check_opt_tool "Gudifu" "gudifu" "Run grammar-guided differential fuzzing against proto_harness --stdin h1"
check_opt_tool "Prism" "prism" "Run HTTP desync differential fuzzer against proto_harness --tcp-server"
check_opt_tool "HDHUNTER" "hdhunter" "Run header discrepancy hunter against proto_harness --tcp-server"
check_opt_tool "Narcissus" "narcissus" "Run differential HTTP smuggling probe against proto_harness --tcp-server"
check_opt_tool "PulseParse" "pulseparse" "Run parser discrepancy probe against proto_harness --stdin h1"
check_opt_tool "URL Parser Diff Fuzzer" "url-diff-fuzz" "Feed URL corpus into proto_harness --stdin uri"
check_opt_tool "h2csmuggler" "h2csmuggler" "Test h2c Upgrade smuggling against proto_harness --tcp-server"
check_opt_tool "http2smugl" "http2smugl" "Test H2.CL/H2.TE smuggling vectors via proto_harness --stdin h2"
check_opt_tool "http2fuzz" "http2fuzz" "Fuzz H2 frames via proto_harness --stdin h2"
check_opt_tool "PortSwigger HTTP Request Smuggler" "burpsuite" "Curated CL.TE/TE.CL/TE.TE/H2 vectors verified in sec_diff"
check_opt_tool "http-desync-guardian" "http-desync-guardian" "Desync corpus verified in sec_diff + proto_harness --tcp-server"
check_opt_tool "HTTPWookiee" "httpwookiee" "Test HTTP/1.1 desync payloads against proto_harness --tcp-server"
check_opt_tool "smugglex" "smugglex" "Install: cargo install smugglex; run against proto_harness --tcp-server"
check_opt_tool "Smuggler" "smuggler" "Run smuggler.py against proto_harness --tcp-server"

# 7e. External RFC & Protocol Conformance Suites (built-in suites already run in rfc_conformance)
echo "--- RFC & Protocol Suites (built-in RFC 9110/9111/9112/9113/9114/9651/3986 verified in rfc_conformance) ---"
check_opt_tool "h1spec" "h1spec" "Run against proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "Http11Probe" "http11probe" "Run against proto_harness --tcp-server 127.0.0.1:18080"
check_opt_tool "h2spec" "h2spec" "Install: go install github.com/summerwind/h2spec/cmd/h2spec@latest"
check_opt_tool "h3spec" "h3spec" "Install: https://github.com/kazu-yamamoto/h3spec"
check_opt_tool "h3i (Cloudflare)" "h3i" "Install: cargo install --git https://github.com/cloudflare/quiche h3i"

# 7f. Rust & Formal / C-ABI Verification
echo "--- Rust UB & Formal / C-ABI Verification ---"
if rustup toolchain list 2>/dev/null | grep -q '^nightly' && cargo +nightly miri --version >/dev/null 2>&1; then
    for pkg in marbhttp-header-secure marbhttp-body marbhttp-body-secure marbhttp-h2 marbhttp-h3; do
        printf '  [RUN] Miri testing %s (--no-default-features --lib)\n' "$pkg"
        cargo +nightly miri test --no-default-features --lib -p "$pkg"
    done
else
    echo "  [SKIP] Miri not installed. Install: rustup toolchain install nightly --component miri"
fi

if cargo kani --version >/dev/null 2>&1; then
    echo "  [RUN] Kani (cargo kani)"
    cargo kani
else
    echo "  [SKIP] Kani not installed. Install: cargo install --locked kani-verifier && cargo kani setup"
fi

check_opt_tool "Verus" "verus" "Install: https://github.com/verus-lang/verus"
check_opt_tool "Prusti" "cargo-prusti" "Install: https://github.com/viperproject/prusti-dev"
if command -v cbmc >/dev/null 2>&1; then
    echo "  [RUN] CBMC bounded model check on bench/verify/c_abi_oracle.c"
    cbmc -DCBMC --bounds-check --pointer-check --function cbmc_harness_quic_varint bench/verify/c_abi_oracle.c
else
    echo "  [SKIP] CBMC not installed. Install: apt-get install cbmc (run: cbmc -DCBMC --bounds-check --pointer-check --function cbmc_harness_quic_varint bench/verify/c_abi_oracle.c)"
fi
check_opt_tool "KLEE" "klee" "Install: https://klee-se.org/ (target: bench/verify/c_abi_oracle.c)"
check_opt_tool "Frama-C" "frama-c" "Install: opam install frama-c (run: frama-c -wp bench/verify/c_abi_oracle.c)"
check_opt_tool "DaeDaLus (Galois)" "daedalus" "Install: https://github.com/GaloisInc/daedalus (grammar: bench/verify/http_grammar.abnf)"
check_opt_tool "EverParse" "everparse" "Install: https://github.com/project-everest/everparse (oracle: bench/verify/c_abi_oracle.c)"
check_opt_tool "Hammer" "hammer" "Install: https://github.com/UpstandingHackers/hammer (oracle: bench/verify/c_abi_oracle.c)"
check_opt_tool "Nail" "nail" "Install: https://github.com/jbangert/nail (grammar: bench/verify/http_grammar.abnf)"

printf '\n[verify] All enabled security, conformance, and verification checks passed.\n'
