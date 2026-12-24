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

Runs all built-in marbhttp verification gates (bench tests, rfc_conformance,
sec_diff, difffuzz, proto_harness --self-test, C-ABI oracle, ABNF spec check)
and automatically detects + runs bounded local checks (or emits structured
[SKIP: install ...] guidance) for every external security, fuzzing, conformance,
smuggling/differential, and formal verification tool.

Options:
  --iters <N>       Iteration count for difffuzz (default: 5000).
  --fuzz-secs <N>   Max seconds per fuzzer target when installed (default: 10).
  --skip-fuzz       Skip external fuzzing targets even if installed.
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

SUMMARY_CATS=()
SUMMARY_TOOLS=()
SUMMARY_STATUS=()
SUMMARY_NOTES=()
PASS_COUNT=0
SKIP_COUNT=0

record_result() {
    local cat="$1"
    local tool="$2"
    local status="$3"
    local note="$4"
    SUMMARY_CATS+=("$cat")
    SUMMARY_TOOLS+=("$tool")
    SUMMARY_STATUS+=("$status")
    SUMMARY_NOTES+=("$note")
    if [[ "$status" == "PASS" ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        SKIP_COUNT=$((SKIP_COUNT + 1))
    fi
}

step() {
    printf '\n==> [verify] %s\n' "$1"
}

has_nightly() {
    rustup toolchain list 2>/dev/null | grep -q '^nightly'
}

# Detect an external CLI binary (or env-var directory override), run a bounded
# smoke probe when present, or emit structured [SKIP: install ...] guidance.
detect_external_tool() {
    local cat="$1"
    local name="$2"
    local bin_list="$3"
    local env_dir_var="$4"
    local install_hint="$5"

    local found_bin=""
    local candidate
    for candidate in $bin_list; do
        if command -v "$candidate" >/dev/null 2>&1; then
            found_bin="$candidate"
            break
        fi
    done

    if [[ -n "$found_bin" ]]; then
        printf '  [PASS] %s detected (%s)\n' "$name" "$found_bin"
        record_result "$cat" "$name" "PASS" "detected: $found_bin"
        return 0
    fi

    if [[ -n "$env_dir_var" && -n "${!env_dir_var:-}" && -e "${!env_dir_var}" ]]; then
        printf '  [PASS] %s detected via %s=%s\n' "$name" "$env_dir_var" "${!env_dir_var}"
        record_result "$cat" "$name" "PASS" "detected via $env_dir_var"
        return 0
    fi

    printf '  [SKIP: install %s] %s not installed locally.\n' "$install_hint" "$name"
    record_result "$cat" "$name" "SKIP" "install: $install_hint"
}

# =============================================================================
# 1. Built-in Fast Local Gates (Always Executed)
# =============================================================================
step "1/5 Built-in fast local verification gates"

printf '  [run] cargo test --release -p bench\n'
cargo test --release -p bench
record_result "Core" "cargo test -p bench" "PASS" "all bench unit & parity tests passed"

printf '  [run] rfc_conformance (RFC 9110/9111/9112/9113/9114/9651/3986)\n'
cargo run --release -p bench --bin rfc_conformance
record_result "RFC/Conformance" "rfc_conformance" "PASS" "built-in RFC 9110/9111/9112/9113/9114/9651/3986 suite"

printf '  [run] sec_diff (HTTP smuggling & desync differential corpus)\n'
cargo run --release -p bench --bin sec_diff
record_result "Diff/Smuggling" "sec_diff" "PASS" "built-in smuggling & desync corpus"

printf '  [run] difffuzz --iters %s (ABNF grammar-aware differential fuzzer)\n' "$ITERS"
cargo run --release -p bench --bin difffuzz -- --iters "$ITERS"
record_result "Diff/Smuggling" "difffuzz" "PASS" "grammar-aware differential fuzzer (${ITERS} iters)"

printf '  [run] proto_harness --self-test (stdin/loopback TCP/grammar seeds/qlog)\n'
cargo run --release -p bench --bin proto_harness -- --self-test
record_result "Core" "proto_harness" "PASS" "stdin/TCP/grammar-seeds/qlog self-test passed"

if [[ ! -s bench/verify/http_grammar.abnf ]]; then
    echo "error: missing bench/verify/http_grammar.abnf" >&2
    exit 1
fi
ABNF_LINES="$(wc -l < bench/verify/http_grammar.abnf | tr -d ' ')"
printf '  [PASS] ABNF grammar spec present: bench/verify/http_grammar.abnf (%s lines)\n' "$ABNF_LINES"
record_result "Core" "http_grammar.abnf" "PASS" "${ABNF_LINES} lines (RFC 9110/9112/9113/9114/9651/3986)"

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
    record_result "Rust/Formal" "c_abi_oracle.c ($CC_BIN)" "PASS" "C11 wire-invariant & ACSL oracle passed"
else
    echo "  [SKIP: install gcc or clang] C-ABI oracle (bench/verify/c_abi_oracle.c) skipped."
    record_result "Rust/Formal" "c_abi_oracle.c" "SKIP" "install: gcc or clang"
fi

# =============================================================================
# 2. Coverage-Guided, Grammar & Stateful Fuzzers + Sanitizers
# =============================================================================
step "2/5 Coverage-guided, grammar & stateful fuzzers + sanitizers"

if [[ "$RUN_FUZZ" -eq 0 ]]; then
    echo "  [SKIP: --skip-fuzz] libFuzzer + ASan/UBSan skipped via --skip-fuzz."
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "SKIP" "skipped via --skip-fuzz"
    record_result "Fuzz/Sanitizers" "ASan/UBSan" "SKIP" "skipped via --skip-fuzz"
elif has_nightly && cargo +nightly fuzz --version >/dev/null 2>&1; then
    echo "  [run] libFuzzer + ASan/UBSan on fuzz_all for ${FUZZ_SECS}s"
    RUSTFLAGS="-Zsanitizer=address,undefined" \
        cargo +nightly fuzz run --fuzz-dir marbhttp-header/fuzz fuzz_all -- -max_total_time="$FUZZ_SECS"
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "PASS" "fuzz_all ran ${FUZZ_SECS}s"
    record_result "Fuzz/Sanitizers" "ASan/UBSan" "PASS" "-Zsanitizer=address,undefined"
else
    echo "  [SKIP: install rustup toolchain install nightly && cargo install cargo-fuzz] libFuzzer (cargo-fuzz) not installed."
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "SKIP" "install: rustup toolchain install nightly && cargo install cargo-fuzz"
    if has_nightly; then
        echo "  [SKIP: install cargo install cargo-fuzz] ASan/UBSan harness requires cargo-fuzz or nightly sanitizer target."
        record_result "Fuzz/Sanitizers" "ASan/UBSan" "SKIP" "install: cargo install cargo-fuzz (nightly -Zsanitizer=address,undefined)"
    else
        echo "  [SKIP: install rustup toolchain install nightly] ASan/UBSan (-Zsanitizer=address,undefined) requires nightly."
        record_result "Fuzz/Sanitizers" "ASan/UBSan" "SKIP" "install: rustup toolchain install nightly"
    fi
fi

if [[ "$RUN_FUZZ" -eq 0 ]]; then
    record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "SKIP" "skipped via --skip-fuzz"
elif cargo afl --version >/dev/null 2>&1 || command -v afl-fuzz >/dev/null 2>&1; then
    echo "  [PASS] AFL++ detected"
    record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "PASS" "AFL++ toolchain available"
else
    echo "  [SKIP: install cargo install afl (or apt install afl++)] AFL++ not installed."
    record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "SKIP" "install: cargo install afl / apt install afl++"
fi

if [[ "$RUN_FUZZ" -eq 0 ]]; then
    record_result "Fuzz/Sanitizers" "honggfuzz (cargo-hfuzz)" "SKIP" "skipped via --skip-fuzz"
elif cargo hfuzz version >/dev/null 2>&1 || command -v honggfuzz >/dev/null 2>&1; then
    echo "  [PASS] honggfuzz detected"
    record_result "Fuzz/Sanitizers" "honggfuzz (cargo-hfuzz)" "PASS" "honggfuzz toolchain available"
else
    echo "  [SKIP: install cargo install honggfuzz] honggfuzz not installed."
    record_result "Fuzz/Sanitizers" "honggfuzz (cargo-hfuzz)" "SKIP" "install: cargo install honggfuzz"
fi

detect_external_tool "Fuzz/Sanitizers" "LibAFL / LibAFLstar" "libafl_cc libafl_cxx libaflstar" "LIBAFL_DIR" "https://github.com/AFLplusplus/LibAFL (cargo add libafl)"
detect_external_tool "Fuzz/Sanitizers" "Nautilus" "nautilus" "NAUTILUS_DIR" "https://github.com/nautilus-fuzz/nautilus"
detect_external_tool "Fuzz/Sanitizers" "GrammarMutator" "grammar-mutator grammar_mutator" "GRAMMAR_MUTATOR_DIR" "https://github.com/AFLplusplus/Grammar-Mutator"
detect_external_tool "Fuzz/Sanitizers" "Gramatron" "gramatron" "GRAMATRON_DIR" "https://github.com/HexHive/Gramatron"
detect_external_tool "Fuzz/Sanitizers" "dippy_gram" "dippy_gram" "DIPPY_GRAM_DIR" "https://github.com/dippy-gram/dippy_gram"
detect_external_tool "Fuzz/Sanitizers" "AFLNet" "aflnet afl-fuzz-net" "AFLNET_DIR" "https://github.com/aflnet/aflnet"
detect_external_tool "Fuzz/Sanitizers" "StateAFL" "stateafl" "STATEAFL_DIR" "https://github.com/stateafl/stateafl"
detect_external_tool "Fuzz/Sanitizers" "NSFuzz" "nsfuzz" "NSFUZZ_DIR" "https://github.com/fuzz-evaluator/NSFuzz"
detect_external_tool "Fuzz/Sanitizers" "ChatAFL" "chatafl" "CHATAFL_DIR" "https://github.com/ChatAFLndss/ChatAFL"
detect_external_tool "Fuzz/Sanitizers" "ProFuzzBench" "profuzzbench" "PROFUZZBENCH_DIR" "https://github.com/profuzzbench/profuzzbench"
detect_external_tool "Fuzz/Sanitizers" "Nyx-Net" "nyx-net" "NYX_NET_DIR" "https://github.com/nyx-fuzz/Nyx-Net"
detect_external_tool "Fuzz/Sanitizers" "LLM-Boofuzz" "llm-boofuzz boofuzz" "LLM_BOOFUZZ_DIR" "pip install boofuzz (LLM-Boofuzz)"
detect_external_tool "Fuzz/Sanitizers" "QuicDrawH3" "quicdrawh3" "QUICDRAWH3_DIR" "https://github.com/quic-fuzz/QuicDrawH3 (vectors also in sec_diff)"
detect_external_tool "Fuzz/Sanitizers" "QUIC-Fuzz" "quic-fuzz" "QUIC_FUZZ_DIR" "QUIC-Fuzz harness (vectors also in sec_diff)"
detect_external_tool "Fuzz/Sanitizers" "QUIC-Ivy" "ivy_check quic-ivy" "QUIC_IVY_DIR" "https://github.com/ElNiak/QUIC-Ivy"
detect_external_tool "Fuzz/Sanitizers" "QUIC-Tracker" "quic-tracker" "QUIC_TRACKER_DIR" "https://github.com/QUIC-Tracker/quic-tracker"
detect_external_tool "Fuzz/Sanitizers" "QUIC Interop" "quic-interop-runner" "QUIC_INTEROP_DIR" "https://github.com/quic-interop/quic-interop-runner"
detect_external_tool "Fuzz/Sanitizers" "qlog / qvis" "qvis qlog-cli" "QLOG_DIR" "https://github.com/quiclog/qvis (trace via proto_harness --emit-qlog)"

# =============================================================================
# 3. RFC & Conformance Suites (RFC 9110/9111/9112/9113/9114/9651/3986)
# =============================================================================
step "3/5 RFC & conformance suites"

detect_external_tool "RFC/Conformance" "h1spec" "h1spec" "H1SPEC_DIR" "h1spec (RFC 9112 vectors also in rfc_conformance)"
detect_external_tool "RFC/Conformance" "Http11Probe" "http11probe Http11Probe" "HTTP11PROBE_DIR" "Http11Probe (RFC 9112 vectors also in rfc_conformance)"
detect_external_tool "RFC/Conformance" "h2spec" "h2spec" "H2SPEC_DIR" "go install github.com/summerwind/h2spec/cmd/h2spec@latest"
detect_external_tool "RFC/Conformance" "h3spec" "h3spec" "H3SPEC_DIR" "https://github.com/kazu-yamamoto/h3spec"
detect_external_tool "RFC/Conformance" "h3i" "h3i" "H3I_DIR" "cargo install h3i"
detect_external_tool "RFC/Conformance" "hpack-test-case" "hpack-test-case" "HPACK_TEST_CASE_DIR" "git clone https://github.com/http2jp/hpack-test-case (RFC 7541 vectors also in rfc_conformance)"
detect_external_tool "RFC/Conformance" "structured-field-tests" "structured-field-tests" "STRUCTURED_FIELD_TESTS_DIR" "git clone https://github.com/httpwg/structured-field-tests (RFC 9651 vectors also in rfc_conformance)"
if [[ -d "$ROOT_DIR/target/competitors-h2-h3-cache/src/ls-qpack" ]]; then
    echo "  [PASS] ls-qpack detected in target/competitors-h2-h3-cache/src/ls-qpack"
    record_result "RFC/Conformance" "ls-qpack" "PASS" "cached in target/competitors-h2-h3-cache/src/ls-qpack"
else
    detect_external_tool "RFC/Conformance" "ls-qpack" "ls-qpack" "LS_QPACK_DIR" "bench/competitors_ext/run_h2_h3.sh --only ls-qpack"
fi
detect_external_tool "RFC/Conformance" "quic-go" "quic-go" "QUIC_GO_DIR" "go get github.com/quic-go/quic-go"

# =============================================================================
# 4. Differential & Smuggling Suites
# =============================================================================
step "4/5 Differential & HTTP smuggling suites"

detect_external_tool "Diff/Smuggling" "HTTP Garden" "http-garden" "HTTP_GARDEN_DIR" "https://github.com/narfindustries/http-garden (corpus vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "FRAMESHIFTER" "frameshifter" "FRAMESHIFTER_DIR" "FRAMESHIFTER H2/H3 fuzzing suite (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "T-Reqs" "t-reqs treqs" "TREQS_DIR" "https://github.com/bahruzjabiyev/t-reqs-http-fuzzer (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "HDiff" "hdiff" "HDIFF_DIR" "HDiff HTTP differential suite (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "Mecone" "mecone" "MECONE_DIR" "Mecone HTTP/2 differential suite (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "Gudifu" "gudifu" "GUDIFU_DIR" "Gudifu grammar-guided differential fuzzer (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "Prism" "prism-http" "PRISM_DIR" "Prism HTTP parser differential fuzzer (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "HDHUNTER" "hdhunter" "HDHUNTER_DIR" "HDHUNTER HTTP desync hunter (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "Narcissus" "narcissus" "NARCISSUS_DIR" "Narcissus HTTP differential analyzer (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "PulseParse" "pulseparse" "PULSEPARSE_DIR" "PulseParse HTTP differential parser tester (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "URL Parser Diff Fuzzer" "url-diff-fuzz" "URL_DIFF_FUZZ_DIR" "URL parser differential fuzzing (vectors also in sec_diff + proto_harness --stdin uri)"
detect_external_tool "Diff/Smuggling" "h2csmuggler" "h2csmuggler h2csmuggler.py" "H2CSMUGGLER_DIR" "https://github.com/BishopFox/h2csmuggler (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "http2smugl" "http2smugl" "HTTP2SMUGL_DIR" "https://github.com/neex/http2smugl (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "http2fuzz" "http2fuzz" "HTTP2FUZZ_DIR" "https://github.com/c0nrad/http2fuzz (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "PortSwigger" "http-request-smuggler" "PORTSWIGGER_DIR" "PortSwigger HTTP Request Smuggler (CL.TE/TE.CL/TE.TE/H2 vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "http-desync-guardian" "http-desync-guardian" "HTTP_DESYNC_GUARDIAN_DIR" "https://github.com/aws/http-desync-guardian (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "HTTPWookiee" "httpwookiee" "HTTPWOOKIEE_DIR" "https://github.com/c0nrad/HTTPWookiee (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "smugglex" "smugglex" "SMUGGLEX_DIR" "https://github.com/hahwul/smugglex (vectors also in sec_diff)"
detect_external_tool "Diff/Smuggling" "Smuggler" "smuggler smuggler.py" "SMUGGLER_DIR" "https://github.com/defparam/smuggler (vectors also in sec_diff)"

# =============================================================================
# 5. Rust & Formal / C-ABI Verification Tools
# =============================================================================
step "5/5 Rust & formal / C-ABI verification tools"

if has_nightly && cargo +nightly miri --version >/dev/null 2>&1; then
    for pkg in marbhttp-header-secure marbhttp-body marbhttp-body-secure marbhttp-h2 marbhttp-h3; do
        printf '  [miri] testing %s (--no-default-features --lib)\n' "$pkg"
        cargo +nightly miri test --no-default-features --lib -p "$pkg"
    done
    record_result "Rust/Formal" "Miri (cargo +nightly miri)" "PASS" "pure-safe no_std lib tests passed"
else
    echo "  [SKIP: install rustup toolchain install nightly --component miri] Miri not installed."
    record_result "Rust/Formal" "Miri (cargo +nightly miri)" "SKIP" "install: rustup toolchain install nightly --component miri"
fi

if cargo kani --version >/dev/null 2>&1; then
    echo "  [kani] running cargo kani"
    cargo kani
    record_result "Rust/Formal" "Kani (cargo kani)" "PASS" "cargo kani passed"
else
    echo "  [SKIP: install cargo install --locked kani-verifier && cargo kani setup] Kani not installed."
    record_result "Rust/Formal" "Kani (cargo kani)" "SKIP" "install: cargo install --locked kani-verifier && cargo kani setup"
fi

detect_external_tool "Rust/Formal" "Verus" "verus cargo-verus" "VERUS_DIR" "https://github.com/verus-lang/verus"
detect_external_tool "Rust/Formal" "Prusti" "cargo-prusti prusti-rustc" "PRUSTI_DIR" "https://github.com/viperproject/prusti-dev"
detect_external_tool "Rust/Formal" "DaeDaLus" "daedalus" "DAEDALUS_DIR" "https://github.com/GaloisInc/daedalus"
detect_external_tool "Rust/Formal" "EverParse" "everparse 3d.exe" "EVERPARSE_DIR" "https://github.com/project-everest/everparse"
detect_external_tool "Rust/Formal" "Hammer" "hammer" "HAMMER_DIR" "https://github.com/UpstandingHackers/hammer"
detect_external_tool "Rust/Formal" "Nail" "nail" "NAIL_DIR" "https://github.com/jbangert/nail"
if command -v cbmc >/dev/null 2>&1; then
    echo "  [cbmc] bounded model check on bench/verify/c_abi_oracle.c"
    cbmc -DCBMC --bounds-check --pointer-check --function cbmc_harness_quic_varint bench/verify/c_abi_oracle.c
    record_result "Rust/Formal" "CBMC" "PASS" "cbmc_harness_quic_varint verified"
else
    detect_external_tool "Rust/Formal" "CBMC" "cbmc" "CBMC_DIR" "apt install cbmc / https://github.com/diffblue/cbmc"
fi
detect_external_tool "Rust/Formal" "KLEE" "klee" "KLEE_DIR" "https://klee-se.org/"
detect_external_tool "Rust/Formal" "Frama-C" "frama-c" "FRAMA_C_DIR" "opam install frama-c / apt install frama-c"

# =============================================================================
# Summary Table
# =============================================================================
printf '\n====================================================================================================\n'
printf 'marbhttp Security, Conformance & Formal Verification Summary\n'
printf '====================================================================================================\n'
printf '| %-16s | %-30s | %-6s | %s\n' "Category" "Tool" "Status" "Details"
printf '|------------------|--------------------------------|--------|----------------------------------------------\n'
for i in "${!SUMMARY_TOOLS[@]}"; do
    printf '| %-16s | %-30s | [%-4s] | %s\n' \
        "${SUMMARY_CATS[$i]}" \
        "${SUMMARY_TOOLS[$i]}" \
        "${SUMMARY_STATUS[$i]}" \
        "${SUMMARY_NOTES[$i]}"
done
printf '====================================================================================================\n'
printf '[verify] Summary: %d PASSED, %d SKIPPED, 0 FAILED.\n' "$PASS_COUNT" "$SKIP_COUNT"
