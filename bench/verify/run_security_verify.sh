#!/usr/bin/env bash
set -eu
if (set -o pipefail) 2>/dev/null; then
    set -o pipefail
fi

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"
# shellcheck source=../../scripts/_compliance_common.sh
. "${ROOT_DIR}/scripts/_compliance_common.sh"
mh_enable_fast_linker
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
TARGET_DIR="${TARGET_DIR%/}"
case "$TARGET_DIR" in
    /*) TARGET_DIR_ABS="${TARGET_DIR%/}" ;;
    *) TARGET_DIR_ABS="${ROOT_DIR}/${TARGET_DIR%/}" ;;
esac

ITERS=5000
FUZZ_SECS=10
RUN_FUZZ=1
SHOW_INVENTORY=0
STRICT_MODE=0
REQUIRE_H2SPEC=0
REQUIRE_HTTPBIN_PYTHON="${STRICT_HTTPBIN_DIFF:-1}"
SELF_TEST=0
EMIT_JSON=0
REPORT_JSON_PATH=""
CORPORA_DIR="${MH_CORPORA_DIR:-}"
EXPLICIT_CORPORA_DIR=0
if [ -n "$CORPORA_DIR" ]; then
    EXPLICIT_CORPORA_DIR=1
fi
FETCH_CORPORA=0
ORACLE_TMP_DIR=""
ORACLE_BIN=""
RESULTS_JSONL=""
H1_SRV_PID=""
H2_SRV_PID=""
H3_QUIC_SRV_PID=""
HTTPBIN_SRV_PID=""
HTTPBIN_REF_PID=""
JSON_FD_READY=0
JSON_REPORT_EMITTED=0
CURRENT_STEP="init"
LAST_ERR_LINE=""
LAST_ERR_CMD=""
LAST_RECORDED_STATUS=""

on_err() {
    LAST_ERR_LINE="$1"
    LAST_ERR_CMD="$2"
}

cleanup() {
    rc=$?
    trap - EXIT ERR
    if [ "$rc" -ne 0 ] && [ "${SELF_TEST:-0}" -eq 0 ] && [ "${JSON_REPORT_EMITTED:-0}" -eq 0 ] && { [ "${EMIT_JSON:-0}" -eq 1 ] || [ -n "${REPORT_JSON_PATH:-}" ]; }; then
        if { [ "${FAIL_COUNT:-0}" -eq 0 ] || [ "${LAST_RECORDED_STATUS:-}" != "FAIL" ]; } && [ -n "${RESULTS_JSONL:-}" ]; then
            err_detail="early exit (rc=${rc}"
            if [ -n "${LAST_ERR_LINE:-}" ]; then
                err_detail="${err_detail}, line ${LAST_ERR_LINE}"
            fi
            if [ -n "${LAST_ERR_CMD:-}" ]; then
                err_detail="${err_detail}: ${LAST_ERR_CMD}"
            fi
            err_detail="${err_detail})"
            record_result "Core" "${CURRENT_STEP:-early_exit}" "FAIL" "$err_detail"
        fi
        if [ "${JSON_FD_READY:-0}" -eq 1 ]; then
            emit_json_report "${REPORT_JSON_PATH:-}" "${EMIT_JSON:-0}" "fail" "$rc" >&3 || true
        else
            emit_json_report "${REPORT_JSON_PATH:-}" "${EMIT_JSON:-0}" "fail" "$rc" || true
        fi
        JSON_REPORT_EMITTED=1
    fi
    if [ -n "${H1_SRV_PID:-}" ]; then
        kill "$H1_SRV_PID" 2>/dev/null || true
    fi
    if [ -n "${H2_SRV_PID:-}" ]; then
        kill "$H2_SRV_PID" 2>/dev/null || true
    fi
    if [ -n "${H3_QUIC_SRV_PID:-}" ]; then
        kill "$H3_QUIC_SRV_PID" 2>/dev/null || true
    fi
    if [ -n "${HTTPBIN_SRV_PID:-}" ]; then
        kill "$HTTPBIN_SRV_PID" 2>/dev/null || true
    fi
    if [ -n "${HTTPBIN_REF_PID:-}" ]; then
        kill "$HTTPBIN_REF_PID" 2>/dev/null || true
    fi
    if [ -n "${ORACLE_TMP_DIR:-}" ] && [ -d "$ORACLE_TMP_DIR" ]; then
        rm -rf "$ORACLE_TMP_DIR"
    fi
    if [ -n "${RESULTS_JSONL:-}" ] && [ -f "$RESULTS_JSONL" ]; then
        rm -f "$RESULTS_JSONL"
    fi
    if [ -n "${CRATE_FEATURES_META_CACHE:-}" ] && [ -f "$CRATE_FEATURES_META_CACHE" ]; then
        rm -f "$CRATE_FEATURES_META_CACHE"
    fi
    if [ -n "${H3I_QLOG_TMP:-}" ] && [ -f "$H3I_QLOG_TMP" ]; then
        rm -f "$H3I_QLOG_TMP"
    fi
    if [ -n "${QIR_ADAPTER_DIR:-}" ] && [ -d "$QIR_ADAPTER_DIR" ]; then
        rm -rf "$QIR_ADAPTER_DIR"
    fi
    if [ -n "${QPACK_WORK_DIR:-}" ] && [ -d "$QPACK_WORK_DIR" ]; then
        rm -rf "$QPACK_WORK_DIR"
    fi
    exit "$rc"
}
trap 'on_err "${LINENO:-}" "${BASH_COMMAND:-}"' ERR
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: bench/verify/run_security_verify.sh [OPTIONS]

Runs all built-in marbhttp verification gates (bench tests, rfc_conformance,
sec_diff, difffuzz, fuzz_all, proto_harness --self-test, C-ABI oracle, ABNF
spec check) and executes installed local verification tools (libFuzzer,
Valgrind, h2spec, Miri via scripts/miri_verify.sh --full, Kani, CBMC).

By default, only executed verification checks (and skips for executable gates
not installed locally) are reported. Pass --inventory to also probe optional
unexecuted external security/fuzzing/formal tools.

Options:
  --iters <N>          Iteration count for difffuzz/fuzz_all (default: 5000).
  --fuzz-secs <N>      Max seconds per fuzzer target when installed (default: 10).
  --corpora-dir <dir>  Pass official upstream corpora cache to rfc_conformance (defaults to $MH_CORPORA_DIR or ${XDG_CACHE_HOME:-$HOME/.cache}/mh_corpora if present).
  --fetch-corpora      Fetch/verify pinned official upstream corpora via fetch_official_corpora.sh before running rfc_conformance.
  --skip-fuzz          Skip external fuzzing targets even if installed.
  --strict             Fail non-zero if any executable verification gate (e.g. h2spec, corpora, Miri, Kani, Valgrind, CBMC, tokio-quiche) is skipped.
  --require-h2spec     Fail non-zero if h2spec is not installed locally (instead of skipping).
  --allow-httpbin-skip Allow skipping test_httpbin.py / judge.py when Python deps or reference httpbin are unavailable (ignored under --strict).
  --inventory          Also probe and report unexecuted external tool inventory.
  --json               Emit machine-readable JSON verification & compliance traceability report to stdout.
  --report-json <path> Write machine-readable JSON verification & compliance traceability report to <path>.
  --self-test          Run offline contract checks (strict gating + wire-oracle fallback + compliance JSON + fuzz crate targets) and exit.
  -h, --help           Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --iters)
            [ "$#" -ge 2 ] || { echo "error: --iters requires a value" >&2; exit 2; }
            ITERS="$2"
            shift 2
            ;;
        --iters=*)
            ITERS="${1#--iters=}"
            shift
            ;;
        --fuzz-secs)
            [ "$#" -ge 2 ] || { echo "error: --fuzz-secs requires a value" >&2; exit 2; }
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
        --corpora-dir)
            [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "error: --corpora-dir requires a non-empty path" >&2; exit 2; }
            CORPORA_DIR="$2"
            EXPLICIT_CORPORA_DIR=1
            shift 2
            ;;
        --corpora-dir=*)
            CORPORA_DIR="${1#--corpora-dir=}"
            [ -n "$CORPORA_DIR" ] || { echo "error: --corpora-dir cannot be empty" >&2; exit 2; }
            EXPLICIT_CORPORA_DIR=1
            shift
            ;;
        --fetch-corpora)
            FETCH_CORPORA=1
            shift
            ;;
        --strict)
            STRICT_MODE=1
            REQUIRE_H2SPEC=1
            REQUIRE_HTTPBIN_PYTHON=1
            shift
            ;;
        --require-h2spec)
            REQUIRE_H2SPEC=1
            shift
            ;;
        --allow-httpbin-skip)
            if [ "$STRICT_MODE" -eq 0 ]; then
                REQUIRE_HTTPBIN_PYTHON=0
            fi
            shift
            ;;
        --inventory)
            SHOW_INVENTORY=1
            shift
            ;;
        --json)
            EMIT_JSON=1
            shift
            ;;
        --report-json)
            [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "error: --report-json requires a file path" >&2; exit 2; }
            REPORT_JSON_PATH="$2"
            shift 2
            ;;
        --report-json=*)
            REPORT_JSON_PATH="${1#--report-json=}"
            [ -n "$REPORT_JSON_PATH" ] || { echo "error: --report-json cannot be empty" >&2; exit 2; }
            shift
            ;;
        --self-test)
            SELF_TEST=1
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

SUMMARY_ROWS=""
PASS_COUNT=0
DETECTED_COUNT=0
SKIP_COUNT=0
FAIL_COUNT=0
RESULTS_JSONL="$(mktemp "${TMPDIR:-/tmp}/mh_sec_verify_results.XXXXXX")"

record_result() {
    cat_name="$1"
    tool_name="$2"
    status="$3"
    note="$4"
    LAST_RECORDED_STATUS="$status"
    row="$(printf '| %-16s | %-30s | [%-8s] | %s' "$cat_name" "$tool_name" "$status" "$note")"
    if [ -z "$SUMMARY_ROWS" ]; then
        SUMMARY_ROWS="$row"
    else
        SUMMARY_ROWS="${SUMMARY_ROWS}
${row}"
    fi
    if [ -n "${RESULTS_JSONL:-}" ]; then
        printf '%s\t%s\t%s\t%s\n' "$cat_name" "$tool_name" "$status" "$note" >> "$RESULTS_JSONL"
    fi
    if [ "$status" = "PASS" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
    elif [ "$status" = "DETECTED" ]; then
        DETECTED_COUNT=$((DETECTED_COUNT + 1))
    elif [ "$status" = "FAIL" ]; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
    else
        SKIP_COUNT=$((SKIP_COUNT + 1))
    fi
}

record_missing_wire_oracle() {
    tool_name="$1"
    fallback_note="$2"
    install_hint="$3"
    if [ "$STRICT_MODE" -eq 1 ]; then
        printf '  [SKIP: strict mode requires external %s; install: %s] refusing built-in fallback PASS.\n' "$tool_name" "$install_hint" >&2
        record_result "RFC/Conformance" "$tool_name" "SKIP" "missing external oracle (strict mode refuses built-in fallback; install: ${install_hint})"
    else
        printf '  [SKIP: install %s] external %s not installed (%s).\n' "$install_hint" "$tool_name" "$fallback_note"
        record_result "RFC/Conformance" "$tool_name" "SKIP" "not installed (${fallback_note}; install: ${install_hint})"
    fi
}

emit_json_report() {
    out_path="$1"
    emit_stdout="$2"
    overall_status="${3:-}"
    exit_code="${4:-0}"
    if [ -z "$overall_status" ]; then
        if [ "${FAIL_COUNT:-0}" -gt 0 ] || { [ "${STRICT_MODE:-0}" -eq 1 ] && [ "${SKIP_COUNT:-0}" -gt 0 ]; } || [ "$exit_code" -ne 0 ]; then
            overall_status="fail"
        else
            overall_status="pass"
        fi
    fi
    python3 -B - "$RESULTS_JSONL" "$STRICT_MODE" "$PASS_COUNT" "$DETECTED_COUNT" "$SKIP_COUNT" "$FAIL_COUNT" "$out_path" "$emit_stdout" "$overall_status" "$exit_code" <<'PY'
import datetime
import json
import os
import sys

results_path, strict_s, pass_s, det_s, skip_s, fail_s, out_path, emit_stdout, overall_status, exit_code_s = sys.argv[1:11]

CATEGORY_COMPLIANCE = {
    "Core": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-20", "CWE-400", "CWE-444", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V4.1.1", "V15.3.1"],
        "nist_800_53": ["SI-10", "SC-5", "SI-16"],
        "nist_ssdf": ["PW.4", "PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "RFC/Conformance": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9111 §4.2", "RFC 9112 §6.3", "RFC 9113 §8.2", "RFC 9114 §4.2", "RFC 9204 §4.5", "RFC 9651 §3.3", "RFC 3986 §3.2", "RFC 6265bis §5.4", "RFC 9421 §2.5", "RFC 9530 §2"],
        "cwes": ["CWE-444", "CWE-113", "CWE-20", "CWE-400", "CWE-770"],
        "owasp_asvs_5": ["V2.2.1", "V3.3.1", "V3.4.2", "V4.2.1", "V14.2.2"],
        "nist_800_53": ["SI-10", "SC-5", "CA-2"],
        "nist_ssdf": ["PW.6", "PW.8", "RV.1"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "Diff/Smuggling": {
        "rfcs": ["RFC 9112 §6.3", "RFC 9112 §7.1", "RFC 9113 §8.2", "RFC 9114 §4.2"],
        "cwes": ["CWE-444", "CWE-113", "CWE-20"],
        "owasp_asvs_5": ["V1.2.6", "V2.2.1", "V4.2.1"],
        "nist_800_53": ["SI-10", "SI-7"],
        "nist_ssdf": ["PW.8", "RV.1"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.4"],
    },
    "Fuzz/Sanitizers": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §3", "RFC 9113 §4.1", "RFC 9114 §7.2"],
        "cwes": ["CWE-20", "CWE-119", "CWE-400", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-10", "SI-16", "SC-5"],
        "nist_ssdf": ["PW.7", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3", "ISO/IEC/IEEE 29119-4 §5.4"],
    },
    "Rust/Formal": {
        "rfcs": ["RFC 9000 §16", "RFC 9112 §6.3", "RFC 9113 §6.5", "RFC 9114 §4.1"],
        "cwes": ["CWE-119", "CWE-190", "CWE-444", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-16", "SI-10", "SA-11"],
        "nist_ssdf": ["PW.4", "PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
}

TOOL_COMPLIANCE = {
    "httpbin_mh (live H1 oracle)": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3"],
        "cwes": ["CWE-20", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1"],
        "nist_800_53": ["SI-10"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "test_httpbin.py": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 6265bis §5.4"],
        "cwes": ["CWE-20", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V3.3.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "judge.py (httpbin diff)": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 6265bis §5.4"],
        "cwes": ["CWE-20", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V3.3.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8", "RV.1"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "h2spec": {
        "rfcs": ["RFC 9113 §8.2"],
        "cwes": ["CWE-400", "CWE-444", "CWE-770"],
        "owasp_asvs_5": ["V4.2.1"],
        "nist_800_53": ["SI-10", "SC-5", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "H3 QUIC+TLS (quinn live)": {
        "rfcs": ["RFC 9114 §4.2", "RFC 9204 §4.5"],
        "cwes": ["CWE-400", "CWE-770"],
        "owasp_asvs_5": ["V4.2.1"],
        "nist_800_53": ["SI-10", "SC-5"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "h3spec (live QUIC+TLS)": {
        "rfcs": ["RFC 9114 §4.2", "RFC 9204 §4.5"],
        "cwes": ["CWE-400", "CWE-770"],
        "owasp_asvs_5": ["V4.2.1"],
        "nist_800_53": ["SC-5", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "h3i (live QUIC+TLS)": {
        "rfcs": ["RFC 9114 §4.2"],
        "cwes": ["CWE-400"],
        "owasp_asvs_5": ["V4.2.1"],
        "nist_800_53": ["SC-5", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "quic-interop-runner": {
        "rfcs": ["RFC 9114 §4.2"],
        "cwes": ["CWE-400"],
        "owasp_asvs_5": ["V4.2.1"],
        "nist_800_53": ["CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "h1-wire-conformance (live TCP)": {
        "standards": ["RFC 9110", "RFC 9112"],
        "rfcs": ["RFC 9112 §2.3", "RFC 9112 §3.2", "RFC 9112 §6.3", "RFC 9112 §9.3"],
        "cwes": ["CWE-444", "CWE-113", "CWE-20"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1"],
        "nist_800_53": ["SI-10"],
        "nist_ssdf": ["PW.8"],
    },
    "h1spec (H1 wire diff)": {
        "rfcs": ["RFC 9112 §6.3"],
        "cwes": ["CWE-113", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "h1spec (external H1 wire oracle)": {
        "rfcs": ["RFC 9112 §6.3"],
        "cwes": ["CWE-113", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "ls-qpack (QPACK wire diff)": {
        "rfcs": ["RFC 9204 §4.5"],
        "cwes": ["CWE-20", "CWE-400"],
        "owasp_asvs_5": ["V2.2.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "ls-qpack (external QPACK wire oracle)": {
        "rfcs": ["RFC 9204 §4.5"],
        "cwes": ["CWE-20", "CWE-400"],
        "owasp_asvs_5": ["V2.2.1"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "fuzz crate metadata": {
        "rfcs": [],
        "cwes": ["CWE-20"],
        "owasp_asvs_5": [],
        "nist_800_53": [],
        "nist_ssdf": ["PW.6"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2"],
    },
    "fuzz_all": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §3", "RFC 9113 §4.1", "RFC 9114 §7.2"],
        "cwes": ["CWE-20", "CWE-400", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V15.3.1"],
        "nist_800_53": ["SI-10", "SC-5"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "libFuzzer (cargo-fuzz)": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §3", "RFC 9113 §4.1", "RFC 9114 §7.2"],
        "cwes": ["CWE-119", "CWE-400", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-16", "SC-5"],
        "nist_ssdf": ["PW.7", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.4"],
    },
    "ASan": {
        "rfcs": [],
        "cwes": ["CWE-119"],
        "owasp_asvs_5": ["V15.2.3"],
        "nist_800_53": ["SI-16"],
        "nist_ssdf": ["PW.7"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.4"],
    },
    "Valgrind": {
        "rfcs": [],
        "cwes": ["CWE-119", "CWE-400"],
        "owasp_asvs_5": ["V15.2.3"],
        "nist_800_53": ["SI-16"],
        "nist_ssdf": ["PW.7"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.4"],
    },
    "c_abi_oracle.c": {
        "rfcs": ["RFC 9000 §16", "RFC 9112 §6.3"],
        "cwes": ["CWE-190", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1"],
        "nist_800_53": ["SI-10"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "Miri (cargo +nightly miri)": {
        "rfcs": [],
        "cwes": ["CWE-119", "CWE-190", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "aarch64 NEON cross-check": {
        "rfcs": ["RFC 9112 §3"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "aarch64 NEON tests (QEMU)": {
        "rfcs": ["RFC 9112 §3"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "aarch64 NEON (native)": {
        "rfcs": ["RFC 9112 §3"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
}

FIELDS = ("rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf", "iso_29119")

def empty_compliance():
    return {k: [] for k in FIELDS}

def resolve_tool_compliance(cat, tool):
    if tool in TOOL_COMPLIANCE:
        return TOOL_COMPLIANCE[tool]
    if tool.startswith("c_abi_oracle.c"):
        return TOOL_COMPLIANCE["c_abi_oracle.c"]
    return CATEGORY_COMPLIANCE.get(cat, CATEGORY_COMPLIANCE["Core"])

results = []
control_seen = {k: {} for k in FIELDS}
STATUS_RANK = {"verified": 1, "skipped": 2, "failed": 3}

if os.path.isfile(results_path):
    with open(results_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t", 3)
            if len(parts) != 4:
                continue
            cat, tool, status, note = parts
            comp = resolve_tool_compliance(cat, tool)
            if status == "PASS":
                cstatus = "verified"
            elif status == "FAIL":
                cstatus = "failed"
            else:
                cstatus = "skipped"
            for k in FIELDS:
                for item in comp[k]:
                    prev = control_seen[k].get(item)
                    if prev is None or STATUS_RANK[cstatus] > STATUS_RANK[prev]:
                        control_seen[k][item] = cstatus
            results.append({
                "category": cat,
                "tool": tool,
                "status": status,
                "compliance_status": cstatus,
                "details": note,
                "compliance": comp,
            })

by_status = {
    "verified": empty_compliance(),
    "skipped": empty_compliance(),
    "failed": empty_compliance(),
}
for k in FIELDS:
    for item, cstatus in control_seen[k].items():
        by_status[cstatus][k].append(item)

compliance_summary = {k: list(by_status["verified"][k]) for k in FIELDS}
compliance_summary["by_status"] = by_status
compliance_summary["control_status"] = control_seen

exit_code_int = int(exit_code_s)
fail_int = max(int(fail_s), sum(1 for r in results if r["status"] == "FAIL"))
skip_int = int(skip_s)
if exit_code_int != 0 or fail_int > 0 or (strict_s == "1" and skip_int > 0):
    overall_status = "fail"

report = {
    "schema_version": 1,
    "tool": "bench/verify/run_security_verify.sh",
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "status": overall_status,
    "exit_code": exit_code_int,
    "strict_mode": strict_s == "1",
    "totals": {
        "passed": int(pass_s),
        "detected": int(det_s),
        "skipped": skip_int,
        "failed": fail_int,
    },
    "compliance_summary": compliance_summary,
    "results": results,
}
rendered = json.dumps(report, indent=2) + "\n"
if out_path:
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(rendered)
if emit_stdout == "1":
    sys.stdout.write(rendered)
PY
}
# end emit_json_report

step() {
    CURRENT_STEP="$1"
    printf '\n==> [verify] %s\n' "$1"
}

has_nightly() {
    rustup toolchain list 2>/dev/null | grep -q '^nightly'
}

resolve_h2spec_bin() {
    mh_resolve_h2spec_bin
}

has_h2spec() {
    resolve_h2spec_bin >/dev/null 2>&1
}

should_use_strict_rfc_conformance() {
    [ "$STRICT_MODE" -eq 1 ] || [ "$REQUIRE_H2SPEC" -eq 1 ] || has_h2spec
}

resolve_qpack_oracle_bin() {
    if [ -n "${LS_QPACK_ORACLE:-}" ] && [ -x "${LS_QPACK_ORACLE}" ]; then
        printf '%s\n' "${LS_QPACK_ORACLE}"
        return 0
    fi
    if command -v interop-decode >/dev/null 2>&1; then
        command -v interop-decode
        return 0
    fi
    if [ -n "${LS_QPACK_DIR:-}" ] && [ -x "${LS_QPACK_DIR}/interop-decode" ]; then
        printf '%s\n' "${LS_QPACK_DIR}/interop-decode"
        return 0
    fi
    if command -v qpack-decode >/dev/null 2>&1; then
        command -v qpack-decode
        return 0
    fi
    if [ -n "${LS_QPACK_DIR:-}" ] && [ -x "${LS_QPACK_DIR}/qpack-decode" ]; then
        printf '%s\n' "${LS_QPACK_DIR}/qpack-decode"
        return 0
    fi
    return 1
}

run_h3i_against_server() {
    local h3i_bin="$1"
    local proto_bin="$2"
    local h3_port="$3"
    local qlog_path="$4"
    "$proto_bin" --emit-h3i-qlog "$qlog_path"
    if [ ! -s "$qlog_path" ]; then
        echo "error: failed to generate h3i qlog replay file at $qlog_path" >&2
        return 1
    fi
    if ! grep -q 'qlog_format' "$qlog_path"; then
        echo "error: generated h3i qlog replay file at $qlog_path missing qlog_format header" >&2
        return 1
    fi
    local h3i_out=""
    local h3i_rc=0
    h3i_out="$("$h3i_bin" "example.com:${h3_port}" --connect-to "127.0.0.1:${h3_port}" --verify-peer=false --qlog-input "$qlog_path" 2>&1)" || h3i_rc=$?
    if [ "$h3i_rc" -ne 0 ] \
        || ! printf '%s\n' "$h3i_out" | grep -qE '(:status|status)[^0-9]*200' \
        || printf '%s\n' "$h3i_out" | grep -qE '(:status|status)[^0-9]*(4[0-9]{2}|5[0-9]{2})' \
        || printf '%s\n' "$h3i_out" | grep -qE 'H3_(FRAME_ERROR|GENERAL_PROTOCOL_ERROR|CLOSED_CRITICAL_STREAM|ID_ERROR|SETTINGS_ERROR)|QPACK_DECOMPRESSION_FAILED'; then
        printf '%s\n' "$h3i_out" >&2
        if [ "$h3i_rc" -ne 0 ]; then
            return "$h3i_rc"
        fi
        return 1
    fi
    return 0
}

prepare_quic_interop_adapter() {
    local adapter_dir="$1"
    local proto_bin="$2"
    local image_name="${QUIC_INTEROP_IMAGE:-marbhttp-quic-interop:local}"
    mkdir -p "$adapter_dir"
    if [ -x "$proto_bin" ]; then
        cp "$proto_bin" "$adapter_dir/proto_harness"
        chmod +x "$adapter_dir/proto_harness"
    fi
    cat > "$adapter_dir/run_endpoint.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
BIN="/usr/local/bin/proto_harness"
if [ ! -x "\$BIN" ]; then
    BIN="${proto_bin}"
fi
exec "\$BIN" --quic-interop-endpoint
EOF
    chmod +x "$adapter_dir/run_endpoint.sh"
    cat > "$adapter_dir/Dockerfile" <<'EOF'
FROM debian:bookworm-slim
COPY proto_harness /usr/local/bin/proto_harness
COPY run_endpoint.sh /run_endpoint.sh
RUN chmod +x /usr/local/bin/proto_harness /run_endpoint.sh
ENTRYPOINT ["/run_endpoint.sh"]
EOF
    python3 -B - "$adapter_dir" "$image_name" <<'PY'
import json, os, sys
adapter_dir = os.path.abspath(sys.argv[1])
image_name = sys.argv[2]
impls = {
    "marbhttp": {
        "image": image_name,
        "url": "https://github.com/mustafa-phd/mh",
        "role": "both",
    }
}
with open(os.path.join(adapter_dir, "implementations.json"), "w", encoding="utf-8") as fh:
    json.dump(impls, fh, indent=2)
    fh.write("\n")
PY
    printf '%s\n' "${adapter_dir}/implementations.json"
}

run_quic_interop_runner() {
    local qir_bin="$1"
    local adapter_dir="$2"
    local impls_json="$3"
    local tests_csv="${4:-handshake,http3}"
    local results_json="${adapter_dir}/results.json"
    local logs_dir="${adapter_dir}/logs"
    mkdir -p "$logs_dir"

    local docker_bin="${DOCKER_BIN:-}"
    if [ -z "$docker_bin" ] && command -v docker >/dev/null 2>&1; then
        docker_bin="$(command -v docker)"
    fi
    if [ -z "$docker_bin" ] || [ ! -x "$docker_bin" ]; then
        echo "error: quic-interop-runner requires docker to build the marbhttp endpoint image" >&2
        return 1
    fi
    local image_name
    image_name="$(python3 -B - "$impls_json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(doc.get("marbhttp", {}).get("image", "marbhttp-quic-interop:local"))
PY
)"
    if [ "${QUIC_INTEROP_REBUILD:-0}" = "1" ] || ! "$docker_bin" image inspect "$image_name" >/dev/null 2>&1; then
        "$docker_bin" build -t "$image_name" "$adapter_dir" || return $?
    fi
    if [ "$(cd "$(dirname "$impls_json")" && pwd)/$(basename "$impls_json")" != "$(cd "$adapter_dir" && pwd)/implementations.json" ]; then
        cp "$impls_json" "${adapter_dir}/implementations.json"
    fi

    # Official quic-interop-runner CLI: run from adapter_dir so implementations.json in CWD is loaded
    # without passing any unsupported env vars. `-j <file>` is the JSON results output path,
    # `-l <dir>` is the log directory, `-t` selects test cases, and `-s`/`-c` select server/client names.
    (
        cd "$adapter_dir"
        "$qir_bin" -j "$results_json" -l "$logs_dir" -t "$tests_csv" -s marbhttp -c marbhttp
    ) || return $?
    if [ ! -s "$results_json" ]; then
        echo "error: quic-interop-runner did not produce results JSON at $results_json" >&2
        return 1
    fi
    python3 -B - "$results_json" <<'PY' || return 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
def iter_results(obj):
    if isinstance(obj, list):
        for item in obj:
            yield from iter_results(item)
    elif isinstance(obj, dict):
        if "result" in obj:
            yield obj
        for v in obj.values():
            yield from iter_results(v)
failed = [r for r in iter_results(doc) if str(r.get("result", "")).lower() in ("failed", "fail", "error")]
if failed:
    raise SystemExit(f"quic-interop-runner reported failed test(s): {failed}")
PY
}

run_h1_wire_conformance_oracle() {
    local host="$1"
    local port="$2"
    python3 -B - "$host" "$port" <<'PY'
import socket, sys

host = sys.argv[1]
port = int(sys.argv[2])

def recv_response(sock):
    chunks = []
    total = 0
    while total < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    buf = b"".join(chunks)
    if not buf:
        return None, b""
    head, _, body = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    parts = status_line.split(b" ", 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/1."):
        return -1, body
    try:
        return int(parts[1]), body
    except ValueError:
        return -1, body

def send_once(raw):
    with socket.create_connection((host, port), timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(raw)
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        return recv_response(s)

# 1. Valid GET request
st, body = send_once(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
assert st == 200 and body == b"OK:0", f"expected 200/OK:0 on valid GET, got {st}/{body!r}"

# 2. Valid POST with Content-Length
st, body = send_once(b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
assert st == 200 and body == b"OK:5", f"expected 200/OK:5 on valid Content-Length POST, got {st}/{body!r}"

# 3. Valid POST with Transfer-Encoding: chunked (single and multi-chunk)
st, body = send_once(b"POST /chunked HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
assert st == 200 and body == b"OK:5", f"expected 200/OK:5 on valid chunked POST, got {st}/{body!r}"

st, body = send_once(b"POST /chunked-multi HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nfoo\r\n4\r\nbar!\r\n0\r\n\r\n")
assert st == 200 and body == b"OK:7", f"expected 200/OK:7 on multi-chunk POST, got {st}/{body!r}"

# 4. Negative RFC 9112 smuggling & framing attacks MUST be rejected (4xx/5xx or connection close, never 2xx)
negative_cases = [
    ("cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ("dup_mismatch_cl", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nhello"),
    ("missing_host", b"GET / HTTP/1.1\r\n\r\n"),
    ("nul_in_header", b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bad: a\x00b\r\n\r\n"),
    ("obs_fold_header", b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fold: a\r\n b\r\n\r\n"),
    ("bad_http_version", b"GET / HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n"),
    ("truncated_chunked", b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"),
]
for name, payload in negative_cases:
    st, _ = send_once(payload)
    assert st is None or st >= 400, f"RFC 9112 negative case '{name}' was accepted with status {st}"
PY
}

run_qpack_diff_oracle() {
    local oracle_bin="$1"
    local proto_bin="$2"
    local work_dir="$3"
    mkdir -p "$work_dir"
    local qif_in="${work_dir}/input.qif"
    local qifs_bin="${work_dir}/encoded.qifs"
    local mh_out="${work_dir}/mh_decoded.qif"
    local ext_out="${work_dir}/ext_decoded.qif"
    local bad_qifs="${work_dir}/malformed.qifs"

    cat > "$qif_in" <<'EOF'
:method	GET
:scheme	https
:path	/
:authority	example.com
user-agent	marbhttp-qpack-oracle/1.0
accept-encoding	gzip, deflate, br, zstd
x-custom-token	alpha-beta-gamma-0123456789
x-trace-parent	00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01

:method	POST
:scheme	https
:path	/api/v1/items?filter=active&sort=desc
:authority	example.com
user-agent	marbhttp-qpack-oracle/1.0
content-type	application/json; charset=utf-8
x-custom-token	alpha-beta-gamma-0123456789
x-trace-parent	00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
cookie	session=abc123
cookie	theme=dark; lang=en-US
x-empty	

:method	PUT
:scheme	https
:path	/api/v1/items/42
:authority	example.com
user-agent	marbhttp-qpack-oracle/1.0
x-custom-token	alpha-beta-gamma-0123456789
if-match	"etag-9876543210abcdef"
x-tenant-id	tenant-prod-us-east-1

:status	200
content-type	application/json
cache-control	public, max-age=3600, stale-while-revalidate=60
vary	accept-encoding, origin
x-request-id	req-9f8e7d6c5b4a3210
set-cookie	sid=xyz789; Path=/; HttpOnly; Secure; SameSite=Strict

:status	304
etag	"etag-9876543210abcdef"
cache-control	public, max-age=3600, stale-while-revalidate=60
vary	accept-encoding, origin
x-request-id	req-9f8e7d6c5b4a3210

:status	429
retry-after	120
content-type	application/problem+json
x-ratelimit-remaining	0
x-tenant-id	tenant-prod-us-east-1
EOF

    "$proto_bin" --qpack-encode-qifs < "$qif_in" > "$qifs_bin"
    "$proto_bin" --qpack-decode-qifs < "$qifs_bin" > "$mh_out"

    local oracle_base
    oracle_base="$(basename "$oracle_bin")"
    if [ "$oracle_base" = "interop-decode" ] || [ "$oracle_base" = "qpack-decode" ]; then
        if ! "$oracle_bin" -i "$qifs_bin" -o "$ext_out" 2>/dev/null; then
            "$oracle_bin" < "$qifs_bin" > "$ext_out"
        fi
    else
        "$oracle_bin" < "$qifs_bin" > "$ext_out"
    fi

    python3 -B - "$mh_out" "$ext_out" <<'PY' || return 1
import sys

def parse_qif(path: str):
    blocks = []
    cur = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                if cur:
                    blocks.append(cur)
                    cur = []
                continue
            if line.startswith("#"):
                continue
            if "\t" not in line:
                raise SystemExit(f"malformed QIF line in {path}: {line!r}")
            name, val = line.split("\t", 1)
            cur.append((name.lower(), val))
    if cur:
        blocks.append(cur)
    return blocks

mh_blocks = parse_qif(sys.argv[1])
ext_blocks = parse_qif(sys.argv[2])
if len(mh_blocks) < 6:
    raise SystemExit(f"marbhttp QPACK decoder produced too few header blocks: {len(mh_blocks)} < 6")
if len(ext_blocks) < 6:
    raise SystemExit(f"external QPACK oracle produced too few header blocks: {len(ext_blocks)} < 6")
if mh_blocks != ext_blocks:
    raise SystemExit(f"QPACK differential mismatch:\n  marbhttp={mh_blocks!r}\n  external={ext_blocks!r}")
PY

    # Malformed QIFS rejection checks (truncated 5-byte frame header and truncated payload)
    printf '\x00\x00\x00\x00\x01' > "$bad_qifs"
    if "$proto_bin" --qpack-decode-qifs < "$bad_qifs" >/dev/null 2>&1; then
        echo "error: marbhttp QPACK decoder accepted truncated malformed QIFS frame" >&2
        return 1
    fi
    local bad_qifs_trunc="${work_dir}/malformed_trunc_payload.qifs"
    printf '\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x40\xff' > "$bad_qifs_trunc"
    if "$proto_bin" --qpack-decode-qifs < "$bad_qifs_trunc" >/dev/null 2>&1; then
        echo "error: marbhttp QPACK decoder accepted QIFS frame with truncated payload" >&2
        return 1
    fi
}

resolve_rattle_module_dir() {
    mh_resolve_rattle_module_dir "$1"
}

wait_for_tcp_server() {
    local srv_pid="$1"
    local srv_port="$2"
    local srv_name="$3"
    local max_iters="${4:-100}"
    local i=0
    while [ "$i" -lt "$max_iters" ]; do
        if ! kill -0 "$srv_pid" 2>/dev/null; then
            printf 'error: %s exited before listening on 127.0.0.1:%s\n' "$srv_name" "$srv_port" >&2
            return 1
        fi
        if python3 -B -c "import socket, sys; s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=0.1); s.close()" "$srv_port" 2>/dev/null; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    printf 'error: timed out waiting for %s to listen on 127.0.0.1:%s\n' "$srv_name" "$srv_port" >&2
    return 1
}

wait_for_udp_server() {
    local srv_pid="$1"
    local srv_port="$2"
    local srv_name="$3"
    local max_iters="${4:-100}"
    local i=0
    while [ "$i" -lt "$max_iters" ]; do
        if ! kill -0 "$srv_pid" 2>/dev/null; then
            printf 'error: %s exited before binding UDP 127.0.0.1:%s\n' "$srv_name" "$srv_port" >&2
            return 1
        fi
        if python3 -B -c "import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.bind(('127.0.0.1', int(sys.argv[1])))
except OSError as e:
    sys.exit(0 if e.errno == errno.EADDRINUSE else 1)
finally:
    s.close()
sys.exit(1)" "$srv_port" 2>/dev/null; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    printf 'error: timed out waiting for %s to bind UDP 127.0.0.1:%s\n' "$srv_name" "$srv_port" >&2
    return 1
}

run_httpbin_test_suite() {
    mh_run_httpbin_test_suite "$1"
}

run_httpbin_judge_suite() {
    mh_run_httpbin_judge_suite "$1" "httpbin_mh"
}

resolve_libfuzzer_dict() {
    case "$1" in
        fuzz_all|fuzz_http1)
            printf '%s\n' "${ROOT_DIR}/fuzz/dict/http1.dict"
            ;;
        fuzz_headers)
            printf '%s\n' "${ROOT_DIR}/fuzz/dict/headers.dict"
            ;;
        fuzz_body)
            printf '%s\n' "${ROOT_DIR}/fuzz/dict/codecs.dict"
            ;;
        fuzz_h2_stateless|fuzz_stateful_h2)
            printf '%s\n' "${ROOT_DIR}/fuzz/dict/http2.dict"
            ;;
        fuzz_h3_stateless|fuzz_stateful_h3|fuzz_stateful_quic|fuzz_stateful_wt)
            printf '%s\n' "${ROOT_DIR}/fuzz/dict/http3.dict"
            ;;
        *)
            return 1
            ;;
    esac
}
list_libfuzzer_targets() {
    cat <<'EOF'
marbhttp-header/fuzz fuzz_all
fuzz fuzz_http1
fuzz fuzz_body
fuzz fuzz_headers
fuzz fuzz_h2_stateless
fuzz fuzz_h3_stateless
fuzz fuzz_stateful_h2
fuzz fuzz_stateful_h3
fuzz fuzz_stateful_quic
fuzz fuzz_stateful_wt
EOF
}

list_kani_packages() {
    mh_list_kani_packages
}

CRATE_FEATURES_META_CACHE=""
crate_has_features() {
    local pkg="$1"
    local feat_csv="$2"
    if [ -z "$CRATE_FEATURES_META_CACHE" ] || [ ! -f "$CRATE_FEATURES_META_CACHE" ]; then
        CRATE_FEATURES_META_CACHE="${TMPDIR:-/tmp}/mh_crate_features_$$.json"
        cargo metadata --no-deps --format-version 1 > "$CRATE_FEATURES_META_CACHE"
    fi
    python3 -B - "$CRATE_FEATURES_META_CACHE" "$pkg" "$feat_csv" <<'PY'
import json
import sys

meta_path, pkg, feat_csv = sys.argv[1:4]
wanted = [f.strip() for f in feat_csv.split(",") if f.strip()]
with open(meta_path, "r", encoding="utf-8") as fh:
    meta = json.load(fh)
for p in meta.get("packages", []):
    if p.get("name") == pkg:
        declared = set(p.get("features", {}).keys())
        sys.exit(0 if all(f in declared for f in wanted) else 1)
sys.exit(1)
PY
}

run_self_test() {
    (
        local st_tmp
        st_tmp="$(mktemp -d "${TMPDIR:-/tmp}/mh_sec_verify_selftest.XXXXXX")"
        trap 'rm -rf "$st_tmp"' EXIT INT TERM
        _run_self_test_body "$st_tmp"
    )
}

_run_self_test_body() {
    local st_tmp="$1"
    mkdir -p "$st_tmp/empty_bin" "$st_tmp/with_h2spec"
    cat > "$st_tmp/with_h2spec/h2spec" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod +x "$st_tmp/with_h2spec/h2spec"

    # Non-strict without h2spec must NOT pass --strict
    if (STRICT_MODE=0; REQUIRE_H2SPEC=0; H2SPEC_BIN=""; H2SPEC_DIR=""; PATH="$st_tmp/empty_bin"; should_use_strict_rfc_conformance); then
        echo "error: self-test failed: expected non-strict when STRICT_MODE=0, REQUIRE_H2SPEC=0, and h2spec absent" >&2
        return 1
    fi
    # STRICT_MODE=1 must pass --strict even without h2spec
    if ! (STRICT_MODE=1; REQUIRE_H2SPEC=0; H2SPEC_BIN=""; H2SPEC_DIR=""; PATH="$st_tmp/empty_bin"; should_use_strict_rfc_conformance); then
        echo "error: self-test failed: expected strict when STRICT_MODE=1" >&2
        return 1
    fi
    # REQUIRE_H2SPEC=1 must pass --strict even without h2spec
    if ! (STRICT_MODE=0; REQUIRE_H2SPEC=1; H2SPEC_BIN=""; H2SPEC_DIR=""; PATH="$st_tmp/empty_bin"; should_use_strict_rfc_conformance); then
        echo "error: self-test failed: expected strict when REQUIRE_H2SPEC=1" >&2
        return 1
    fi
    # Installed h2spec must pass --strict even when STRICT_MODE=0
    if ! (STRICT_MODE=0; REQUIRE_H2SPEC=0; H2SPEC_BIN=""; H2SPEC_DIR="$st_tmp/with_h2spec"; PATH="$st_tmp/empty_bin"; should_use_strict_rfc_conformance); then
        echo "error: self-test failed: expected strict when h2spec is present" >&2
        return 1
    fi

    local target_count
    target_count="$(list_libfuzzer_targets | wc -l | tr -d '[:space:]')"
    if [ "$target_count" -ne 10 ]; then
        echo "error: self-test failed: expected 10 libFuzzer targets across both fuzz crates, got $target_count" >&2
        return 1
    fi
    for expected in \
        "marbhttp-header/fuzz fuzz_all" \
        "fuzz fuzz_http1" \
        "fuzz fuzz_body" \
        "fuzz fuzz_headers" \
        "fuzz fuzz_h2_stateless" \
        "fuzz fuzz_h3_stateless" \
        "fuzz fuzz_stateful_h2" \
        "fuzz fuzz_stateful_h3" \
        "fuzz fuzz_stateful_quic" \
        "fuzz fuzz_stateful_wt"; do
        if ! list_libfuzzer_targets | grep -qx "$expected"; then
            echo "error: self-test failed: missing libFuzzer target '$expected'" >&2
            return 1
        fi
    done
    if list_libfuzzer_targets | grep -qx "fuzz fuzz_all"; then
        echo "error: self-test failed: duplicate 'fuzz fuzz_all' target must not be scheduled alongside marbhttp-header/fuzz fuzz_all" >&2
        return 1
    fi

    local kani_pkg_count
    kani_pkg_count="$(list_kani_packages | wc -l | tr -d '[:space:]')"
    if [ "$kani_pkg_count" -ne 2 ]; then
        echo "error: self-test failed: expected 2 Kani packages (bench + marbhttp-header), got $kani_pkg_count" >&2
        return 1
    fi
    for expected_kani in bench marbhttp-header; do
        if ! list_kani_packages | grep -qx "$expected_kani"; then
            echo "error: self-test failed: missing Kani package '$expected_kani'" >&2
            return 1
        fi
    done
    if [ "$(mh_kani_count_verified "Complete - 12 successfully verified harnesses, 0 failures, 12 total.")" -ne 12 ]; then
        echo "error: self-test failed: mh_kani_count_verified failed to parse Complete summary line" >&2
        return 1
    fi
    if [ "$(mh_kani_count_verified "no harnesses ran")" -ne 0 ]; then
        echo "error: self-test failed: mh_kani_count_verified must return 0 on empty output" >&2
        return 1
    fi
    if ! grep -q -- '-Zmiri-strict-provenance' scripts/miri_verify.sh || ! grep -q 'simd_tier_override' scripts/miri_verify.sh; then
        echo "error: self-test failed: scripts/miri_verify.sh missing strict-provenance or simd_tier_override coverage" >&2
        return 1
    fi

    cargo metadata --no-deps --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
    cargo metadata --no-deps --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null

    # Strict mode must never record PASS from built-in fallbacks when external wire oracles are absent,
    # and compliance_summary must never report SKIP/FAIL checks as verified.
    local st_jsonl="$st_tmp/results.jsonl"
    local st_json="$st_tmp/report.json"
    local st_json_mixed="$st_tmp/report_mixed.json"
    (
        STRICT_MODE=1
        PASS_COUNT=0
        DETECTED_COUNT=0
        SKIP_COUNT=0
        FAIL_COUNT=0
        SUMMARY_ROWS=""
        RESULTS_JSONL="$st_jsonl"
        record_missing_wire_oracle "h1spec (external H1 wire oracle)" "built-in H1 diff in rfc_conformance" "h1spec" 2>/dev/null
        record_missing_wire_oracle "ls-qpack (external QPACK wire oracle)" "built-in QPACK diff in rfc_conformance" "interop-decode / LS_QPACK_ORACLE" 2>/dev/null
        record_result "Diff/Smuggling" "synthetic-fail" "FAIL" "intentional failure check for truthful JSON"
        if [ "$PASS_COUNT" -ne 0 ] || [ "$SKIP_COUNT" -ne 2 ] || [ "$FAIL_COUNT" -ne 1 ]; then
            echo "error: self-test failed: expected PASS=0 SKIP=2 FAIL=1, got $PASS_COUNT/$SKIP_COUNT/$FAIL_COUNT" >&2
            exit 1
        fi
        emit_json_report "$st_json" 0
        record_result "Core" "synthetic-pass" "PASS" "verified core check"
        emit_json_report "$st_json_mixed" 0
    ) || return 1

    python3 -B - "$st_json" "$st_json_mixed" <<'PY' || return 1
import json, sys

legacy_403 = {"V5.1.1", "V5.1.3", "V6.2.1", "V6.2.2", "V8.2.1", "V11.1.4", "V12.6.1", "V14.2.1", "V14.4.1", "V14.4.5", "V14.5.1", "V14.5.3"}
fields = ("rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf", "iso_29119")

doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert doc["schema_version"] == 1
assert doc["strict_mode"] is True
assert doc["totals"] == {"passed": 0, "detected": 0, "skipped": 2, "failed": 1}
cs = doc["compliance_summary"]
for k in fields:
    assert cs[k] == [], f"unverified checks must not populate top-level compliance_summary.{k}: {cs[k]}"
    assert len(cs["by_status"]["failed"][k]) >= 1, f"missing failed compliance_summary.{k}"
for k in ("rfcs", "cwes", "nist_800_53"):
    assert len(cs["by_status"]["skipped"][k]) >= 1, f"missing skipped compliance_summary.{k}"
for r in doc["results"]:
    if r["status"] == "SKIP":
        assert r["compliance_status"] == "skipped"
    elif r["status"] == "FAIL":
        assert r["compliance_status"] == "failed"
    assert not (set(r["compliance"]["owasp_asvs_5"]) & legacy_403), f"legacy ASVS 4.0.3 ID found: {r['compliance']['owasp_asvs_5']}"

mixed = json.load(open(sys.argv[2], "r", encoding="utf-8"))
assert mixed["totals"] == {"passed": 1, "detected": 0, "skipped": 2, "failed": 1}
mcs = mixed["compliance_summary"]
for k in fields:
    assert len(mcs[k]) >= 1, f"verified check must populate compliance_summary.{k}"
    assert mcs[k] == mcs["by_status"]["verified"][k]
    assert not (set(mcs[k]) & set(mcs["by_status"]["skipped"][k])), f"skipped control leaked into verified.{k}"
    assert not (set(mcs[k]) & set(mcs["by_status"]["failed"][k])), f"failed control leaked into verified.{k}"
    for cid in mcs[k]:
        assert mcs["control_status"][k][cid] == "verified"
    for cid in mcs["by_status"]["skipped"][k]:
        assert mcs["control_status"][k][cid] == "skipped"
    for cid in mcs["by_status"]["failed"][k]:
        assert mcs["control_status"][k][cid] == "failed"
assert not (set(mcs["owasp_asvs_5"]) & legacy_403), f"legacy ASVS 4.0.3 ID found in summary: {mcs['owasp_asvs_5']}"
PY

    # Verify narrow passing tool in a category NEVER marks skipped controls from another tool in the same category as verified.
    local st_narrow_jsonl="$st_tmp/narrow.jsonl"
    local st_narrow_json="$st_tmp/narrow.json"
    (
        STRICT_MODE=0
        PASS_COUNT=0
        DETECTED_COUNT=0
        SKIP_COUNT=0
        FAIL_COUNT=0
        SUMMARY_ROWS=""
        RESULTS_JSONL="$st_narrow_jsonl"
        record_result "Fuzz/Sanitizers" "fuzz crate metadata" "PASS" "lockfile metadata valid"
        record_result "Fuzz/Sanitizers" "ASan" "SKIP" "nightly not installed"
        record_result "RFC/Conformance" "httpbin_mh (live H1 oracle)" "PASS" "H1 probes passed"
        record_result "RFC/Conformance" "h2spec" "SKIP" "h2spec not installed"
        emit_json_report "$st_narrow_json" 0
    ) || return 1
    python3 -B - "$st_narrow_json" <<'PY' || return 1
import json, sys

doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
cs = doc["compliance_summary"]
assert cs["control_status"]["owasp_asvs_5"].get("V15.2.3") == "skipped", cs["control_status"]["owasp_asvs_5"]
assert "V15.2.3" not in cs["owasp_asvs_5"], "skipped ASan V15.2.3 must not be marked verified by fuzz crate metadata"
assert cs["control_status"]["nist_800_53"].get("SI-16") == "skipped", cs["control_status"]["nist_800_53"]
assert "SI-16" not in cs["nist_800_53"], "skipped ASan SI-16 must not be marked verified"
assert cs["control_status"]["rfcs"].get("RFC 9113 §8.2") == "skipped", cs["control_status"]["rfcs"]
assert "RFC 9113 §8.2" not in cs["rfcs"], "skipped h2spec RFC 9113 must not be marked verified by httpbin_mh"
assert cs["control_status"]["rfcs"].get("RFC 9110 §5.5") == "verified", cs["control_status"]["rfcs"]
PY

    # Verify EXIT/ERR trap writes a valid failure JSON summary on early non-zero exit.
    local st_trap_json="$st_tmp/early_exit.json"
    local st_trap_rc=0
    (
        bash -c '
            set -eu
            RESULTS_JSONL="$(mktemp "${TMPDIR:-/tmp}/mh_trap_test.XXXXXX")"
            REPORT_JSON_PATH="$1"
            EMIT_JSON=0
            SELF_TEST=0
            STRICT_MODE=0
            PASS_COUNT=0
            DETECTED_COUNT=0
            SKIP_COUNT=0
            FAIL_COUNT=0
            SUMMARY_ROWS=""
            JSON_FD_READY=0
            JSON_REPORT_EMITTED=0
            CURRENT_STEP="early-trap-check"
            LAST_ERR_LINE=""
            LAST_ERR_CMD=""
            H1_SRV_PID=""; H2_SRV_PID=""; H3_QUIC_SRV_PID=""; HTTPBIN_SRV_PID=""; HTTPBIN_REF_PID=""; ORACLE_TMP_DIR=""
            eval "$(sed -n "/^on_err()/,/^trap cleanup EXIT/p" bench/verify/run_security_verify.sh)"
            eval "$(sed -n "/^record_result()/,/^}/p" bench/verify/run_security_verify.sh)"
            eval "$(sed -n "/^emit_json_report()/,/^# end emit_json_report/p" bench/verify/run_security_verify.sh)"
            false
        ' _ "$st_trap_json"
    ) >/dev/null 2>&1 || st_trap_rc=$?
    if [ "$st_trap_rc" -eq 0 ] || [ ! -s "$st_trap_json" ]; then
        echo "error: self-test failed: EXIT/ERR trap did not write failure JSON summary on early exit (rc=$st_trap_rc)" >&2
        return 1
    fi
    python3 -B - "$st_trap_json" <<'PY' || return 1
import json, sys

doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert doc["status"] == "fail", f"expected status=fail, got {doc}"
assert doc["exit_code"] != 0, f"expected non-zero exit_code, got {doc}"
assert doc["totals"]["failed"] >= 1, f"expected failed >= 1, got {doc['totals']}"
PY

    # Verify h3i helper passes --verify-peer=false and --qlog-input <file>
    cat > "$st_tmp/mock_proto" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "--emit-h3i-qlog" ]; then
    printf '\x1e{"qlog_format":"JSON-SEQ","qlog_version":"0.4","title":"mock"}\n' > "$2"
    exit 0
elif [ "${1:-}" = "--qpack-encode-qifs" ]; then
    cat
    exit 0
elif [ "${1:-}" = "--qpack-decode-qifs" ]; then
    payload="$(cat)"
    if [ "${#payload}" -lt 12 ] || [ "${#payload}" -eq 13 ]; then
        echo "malformed QIFS frame" >&2
        exit 1
    fi
    printf '%s\n' "$payload"
    exit 0
fi
exit 1
EOF
    cat > "$st_tmp/mock_h3i" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
has_verify_false=0
qlog_file=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --verify-peer=false) has_verify_false=1; shift ;;
        --qlog-input) qlog_file="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ "$has_verify_false" -ne 1 ] || [ -z "$qlog_file" ] || [ ! -s "$qlog_file" ]; then
    echo "missing --verify-peer=false or --qlog-input" >&2
    exit 1
fi
echo '{"name":":status","value":"200"}'
EOF
    chmod +x "$st_tmp/mock_proto" "$st_tmp/mock_h3i"
    run_h3i_against_server "$st_tmp/mock_h3i" "$st_tmp/mock_proto" "18443" "$st_tmp/h3i.sqlog" || {
        echo "error: self-test failed: run_h3i_against_server did not pass --verify-peer=false and --qlog-input" >&2
        return 1
    }
    cat > "$st_tmp/mock_h3i_500" <<'EOF'
#!/usr/bin/env bash
echo '{"name":":status","value":"500"}'
exit 0
EOF
    chmod +x "$st_tmp/mock_h3i_500"
    if run_h3i_against_server "$st_tmp/mock_h3i_500" "$st_tmp/mock_proto" "18443" "$st_tmp/h3i_500.sqlog" 2>/dev/null; then
        echo "error: self-test failed: run_h3i_against_server must exit non-zero when h3i exits 0 with non-200 status" >&2
        return 1
    fi

    # Verify quic-interop-runner adapter generation & CLI flag contract (-j is output results.json)
    local qir_impls
    qir_impls="$(prepare_quic_interop_adapter "$st_tmp/qir_adapter" "$st_tmp/mock_proto")"
    if [ ! -x "$st_tmp/qir_adapter/run_endpoint.sh" ] || [ ! -s "$st_tmp/qir_adapter/Dockerfile" ] || [ ! -s "$qir_impls" ]; then
        echo "error: self-test failed: prepare_quic_interop_adapter did not generate adapter files" >&2
        return 1
    fi
    grep -q -- '--quic-interop-endpoint' "$st_tmp/qir_adapter/run_endpoint.sh" || {
        echo "error: self-test failed: run_endpoint.sh missing --quic-interop-endpoint" >&2
        return 1
    }
    python3 -B - "$qir_impls" <<'PY' || return 1
import json, sys
doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
m = doc.get("marbhttp", {})
assert m.get("image"), f"QIR implementations.json missing image: {doc}"
assert m.get("role") == "both", f"QIR implementations.json bad role: {doc}"
assert m.get("url"), f"QIR implementations.json missing url: {doc}"
assert "endpoint" not in m, f"QIR implementations.json must not use invalid endpoint key: {doc}"
PY
    cat > "$st_tmp/mock_docker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "$st_tmp/docker.log"
if [ "\$1" = "image" ] && [ "\$2" = "inspect" ]; then
    exit 1
fi
if [ "\$1" = "build" ]; then
    exit 0
fi
exit 1
EOF
    chmod +x "$st_tmp/mock_docker"
    cat > "$st_tmp/mock_qir" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ -n "${QUIC_INTEROP_IMPLEMENTATIONS:-}" ]; then
    echo "unsupported QUIC_INTEROP_IMPLEMENTATIONS env var must not be set" >&2
    exit 1
fi
if [ ! -s "implementations.json" ]; then
    echo "implementations.json missing in working directory" >&2
    exit 1
fi
out_json=""
log_dir=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -j) out_json="$2"; shift 2 ;;
        -l) log_dir="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ -z "$out_json" ] || [ "$(basename "$out_json")" = "implementations.json" ] || [ -z "$log_dir" ]; then
    echo "bad QIR flags: -j=$out_json -l=$log_dir" >&2
    exit 1
fi
printf '{"results":[]}\n' > "$out_json"
EOF
    chmod +x "$st_tmp/mock_qir"
    DOCKER_BIN="$st_tmp/mock_docker" run_quic_interop_runner "$st_tmp/mock_qir" "$st_tmp/qir_adapter" "$qir_impls" "handshake,http3" || {
        echo "error: self-test failed: run_quic_interop_runner passed incompatible flags or env vars" >&2
        return 1
    }
    grep -q '^build -t marbhttp-quic-interop:local ' "$st_tmp/docker.log" || {
        echo "error: self-test failed: run_quic_interop_runner did not build missing Docker image" >&2
        return 1
    }
    cat > "$st_tmp/mock_qir_fail" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out_json=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -j) out_json="$2"; shift 2 ;;
        *) shift ;;
    esac
done
printf '{"results":[[{"name":"http3","result":"failed"}]]}\n' > "$out_json"
EOF
    chmod +x "$st_tmp/mock_qir_fail"
    if DOCKER_BIN="$st_tmp/mock_docker" run_quic_interop_runner "$st_tmp/mock_qir_fail" "$st_tmp/qir_adapter" "$qir_impls" "handshake,http3" 2>/dev/null; then
        echo "error: self-test failed: run_quic_interop_runner must fail when results.json reports failed tests" >&2
        return 1
    fi
    # Verify nonexistent h1spec binary lookup is removed and real live H1 wire oracle catches smuggling
    if grep -qE '^[[:space:]]*(if|elif)[[:space:]]+command -v h1spec|^[[:space:]]*H1SPEC_BIN=' bench/verify/run_security_verify.sh; then
        echo "error: self-test failed: run_security_verify.sh must not invoke nonexistent h1spec binary" >&2
        return 1
    fi
    local bad_h1_port
    bad_h1_port="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    python3 -B - "$bad_h1_port" <<'PY' &
import socket, sys
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(16)
srv.settimeout(5.0)
try:
    for _ in range(12):
        conn, _ = srv.accept()
        conn.settimeout(1.0)
        try:
            for _ in range(2):
                data = conn.recv(4096)
                if not data:
                    break
                # Intentionally broken server: returns 200 OK even for CL+TE smuggling!
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except Exception:
            pass
        finally:
            conn.close()
except Exception:
    pass
finally:
    srv.close()
PY
    local bad_h1_pid=$!
    wait_for_tcp_server "$bad_h1_pid" "$bad_h1_port" "broken h1 self-test server"
    if run_h1_wire_conformance_oracle "127.0.0.1" "$bad_h1_port" 2>/dev/null; then
        kill "$bad_h1_pid" 2>/dev/null || true
        wait "$bad_h1_pid" 2>/dev/null || true
        echo "error: self-test failed: run_h1_wire_conformance_oracle must fail against smuggling-accepting server" >&2
        return 1
    fi
    kill "$bad_h1_pid" 2>/dev/null || true
    wait "$bad_h1_pid" 2>/dev/null || true
    # Verify go-httpbin resolver works cleanly in _compliance_common.sh
    mkdir -p "$st_tmp/go_httpbin_dir"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$st_tmp/go_httpbin_dir/go-httpbin"
    chmod +x "$st_tmp/go_httpbin_dir/go-httpbin"
    local resolved_go_hb
    resolved_go_hb="$(GO_HTTPBIN_BIN="$st_tmp/go_httpbin_dir/go-httpbin" sh -c '. scripts/_compliance_common.sh && mh_resolve_go_httpbin_bin')"
    if [ "$resolved_go_hb" != "$st_tmp/go_httpbin_dir/go-httpbin" ]; then
        echo "error: self-test failed: mh_resolve_go_httpbin_bin did not resolve GO_HTTPBIN_BIN" >&2
        return 1
    fi
    # Verify fetch_official_corpora.sh uses a single shared sparse checkout for WPT and parses cleanly
    bash -n bench/verify/fetch_official_corpora.sh || {
        echo "error: self-test failed: fetch_official_corpora.sh syntax error" >&2
        return 1
    }
    grep -q 'fetch_wpt_shared_corpora' bench/verify/fetch_official_corpora.sh || {
        echo "error: self-test failed: fetch_official_corpora.sh missing consolidated WPT sparse checkout" >&2
        return 1
    }

    # Verify QPACK oracle resolver ignores nonexistent ls-qpack/ls-qpack-diff and detects interop-decode
    mkdir -p "$st_tmp/qpack_legacy" "$st_tmp/qpack_real"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$st_tmp/qpack_legacy/ls-qpack"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$st_tmp/qpack_legacy/ls-qpack-diff"
    chmod +x "$st_tmp/qpack_legacy/ls-qpack" "$st_tmp/qpack_legacy/ls-qpack-diff"
    if (LS_QPACK_ORACLE=""; LS_QPACK_DIR=""; PATH="$st_tmp/qpack_legacy"; resolve_qpack_oracle_bin >/dev/null 2>&1); then
        echo "error: self-test failed: resolve_qpack_oracle_bin must not match nonexistent ls-qpack/ls-qpack-diff names" >&2
        return 1
    fi
    cat > "$st_tmp/qpack_real/interop-decode" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
in_f=""; out_f=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) in_f="$2"; shift 2 ;;
        -o) out_f="$2"; shift 2 ;;
        *) shift ;;
    esac
done
cp "$in_f" "$out_f"
EOF
    cat > "$st_tmp/qpack_real/bad-oracle" <<'EOF'
#!/usr/bin/env bash
printf ':status\t500\n'
EOF
    chmod +x "$st_tmp/qpack_real/interop-decode" "$st_tmp/qpack_real/bad-oracle"
    if ! (LS_QPACK_ORACLE=""; LS_QPACK_DIR="$st_tmp/qpack_real"; PATH="$st_tmp/empty_bin"; resolve_qpack_oracle_bin >/dev/null 2>&1); then
        echo "error: self-test failed: resolve_qpack_oracle_bin failed to locate interop-decode" >&2
        return 1
    fi
    run_qpack_diff_oracle "$st_tmp/qpack_real/interop-decode" "$st_tmp/mock_proto" "$st_tmp/qpack_ok" || {
        echo "error: self-test failed: run_qpack_diff_oracle failed on matching oracle" >&2
        return 1
    }
    if run_qpack_diff_oracle "$st_tmp/qpack_real/bad-oracle" "$st_tmp/mock_proto" "$st_tmp/qpack_bad" 2>/dev/null; then
        echo "error: self-test failed: run_qpack_diff_oracle must fail when external oracle output differs" >&2
        return 1
    fi

    # Verify test_httpbin.py and judge.py are NOT silently skipped by default when Python is available.
    if [ "${REQUIRE_HTTPBIN_PYTHON:-0}" -ne 1 ]; then
        echo "error: self-test failed: REQUIRE_HTTPBIN_PYTHON must default to 1" >&2
        return 1
    fi
    mkdir -p "$st_tmp/py_only_bin"
    ln -sf "$(command -v python3)" "$st_tmp/py_only_bin/python3"
    local st_py_rc=0
    (
        HTTPBIN_TEST_PYTHON=""
        PATH="$st_tmp/py_only_bin"
        if "$st_tmp/py_only_bin/python3" -B -c "import requests, werkzeug" >/dev/null 2>&1; then
            exit 2
        fi
        run_httpbin_test_suite "http://127.0.0.1:1"
    ) || st_py_rc=$?
    if [ "$st_py_rc" -ne 2 ]; then
        echo "error: self-test failed: run_httpbin_test_suite expected rc=2 when deps/uv absent, got $st_py_rc" >&2
        return 1
    fi
    local st_judge_rc=0
    (
        HTTPBIN_REF_URL=""
        PATH="$st_tmp/py_only_bin"
        run_httpbin_judge_suite "http://127.0.0.1:1"
    ) || st_judge_rc=$?
    if [ "$st_judge_rc" -ne 2 ]; then
        echo "error: self-test failed: run_httpbin_judge_suite expected rc=2 when ref/uv absent, got $st_judge_rc" >&2
        return 1
    fi
    if ! "$st_tmp/py_only_bin/python3" -B -c "import requests, werkzeug" >/dev/null 2>&1; then
        if (
            unset STRICT_HTTPBIN_DIFF
            HTTPBIN_TEST_PYTHON=""
            HTTPBIN_REF_URL=""
            PATH="$st_tmp/py_only_bin:/bin:/usr/bin"
            . scripts/_compliance_common.sh && mh_run_httpbin_python_and_judge_tests self-test
        ) >/dev/null 2>&1; then
            echo "error: self-test failed: scripts/_compliance_common.sh silently skipped test_httpbin.py / judge.py by default" >&2
            return 1
        fi
    fi

    # Verify Stage 2 Rattle detection and non-silent failure when Rattle is present without Bazel.
    mkdir -p "$st_tmp/mock_rattle/build" "$st_tmp/mock_rattle_nested/rattle/build"
    printf '#!/bin/sh\nexit 0\n' > "$st_tmp/mock_rattle/build/rattle"
    printf 'module(name = "rattle")\n' > "$st_tmp/mock_rattle/MODULE.bazel"
    printf '#!/bin/sh\nexit 0\n' > "$st_tmp/mock_rattle_nested/rattle/build/rattle"
    printf 'module(name = "rattle")\n' > "$st_tmp/mock_rattle_nested/rattle/MODULE.bazel"
    chmod +x "$st_tmp/mock_rattle/build/rattle" "$st_tmp/mock_rattle_nested/rattle/build/rattle"
    [ "$(resolve_rattle_module_dir "$st_tmp/mock_rattle")" = "$st_tmp/mock_rattle" ] || {
        echo "error: self-test failed: resolve_rattle_module_dir failed for direct layout" >&2
        return 1
    }
    [ "$(resolve_rattle_module_dir "$st_tmp/mock_rattle_nested")" = "$st_tmp/mock_rattle_nested/rattle" ] || {
        echo "error: self-test failed: resolve_rattle_module_dir failed for nested layout" >&2
        return 1
    }
    if (MH_RATTLE_DIR="$st_tmp/mock_rattle" PATH="$st_tmp/py_only_bin:/bin:/usr/bin" bash scripts/verify_guardrails.sh --verify-rattle --skip-rattle-diff --skip-offline-tests >/dev/null 2>&1); then
        echo "error: self-test failed: Stage 2 Rattle check must fail non-zero when Rattle is present but bazel is missing" >&2
        return 1
    fi

    # Verify --json stdout purity: progress logs and ASCII summary table must route to stderr, leaving pure JSON on stdout.
    local st_json_stdout
    st_json_stdout="$(
        (
            EMIT_JSON=1
            STRICT_MODE=0
            PASS_COUNT=0
            DETECTED_COUNT=0
            SKIP_COUNT=0
            FAIL_COUNT=0
            SUMMARY_ROWS=""
            RESULTS_JSONL="$st_tmp/json_purity.jsonl"
            exec 3>&1
            exec 1>&2
            step "self-test --json stdout purity"
            echo "  [run] simulated progress log"
            record_result "Core" "json-purity-check" "PASS" "stdout must contain only JSON"
            printf '\n====================================================================================================\n'
            printf '%s\n' "$SUMMARY_ROWS"
            emit_json_report "" 1 >&3
        ) 2>/dev/null
    )"
    printf '%s\n' "$st_json_stdout" | python3 -B -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema_version"] == 1
assert doc["totals"]["passed"] == 1
assert doc["compliance_summary"]["iso_29119"]
' || {
        echo "error: self-test failed: --json stdout was corrupted with non-JSON output" >&2
        return 1
    }

    # Verify .githooks/pre-push run_step does not swallow early command failures inside multi-command POSIX sh functions.
    local st_prepush_test="$st_tmp/test_prepush_run_step.sh"
    python3 -B - ".githooks/pre-push" "$st_prepush_test" <<'PY' || return 1
import re, sys
src = open(sys.argv[1], "r", encoding="utf-8").read()
m = re.search(r"run_step\(\)\s*\{.*?\n\}", src, re.S)
assert m, "run_step() not found in .githooks/pre-push"
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write("#!/bin/sh\nset -eu\n")
    fh.write(m.group(0) + "\n")
    fh.write("multi_cmd_fail_early() {\n    false\n    true\n}\n")
    fh.write("run_step multi_cmd_fail_early\n")
PY
    if /bin/sh "$st_prepush_test" >/dev/null 2>&1; then
        echo "error: self-test failed: .githooks/pre-push run_step swallowed early failure in multi-command function" >&2
        return 1
    fi

    # Verify early-exit tool-specific attribution is preserved when a tool records FAIL before exiting.
    local st_tool_fail_json="$st_tmp/tool_fail.json"
    local st_tool_fail_rc=0
    (
        bash -c '
            set -eu
            RESULTS_JSONL="$(mktemp "${TMPDIR:-/tmp}/mh_tool_fail_test.XXXXXX")"
            REPORT_JSON_PATH="$1"
            EMIT_JSON=0
            SELF_TEST=0
            STRICT_MODE=1
            PASS_COUNT=0
            DETECTED_COUNT=0
            SKIP_COUNT=0
            FAIL_COUNT=0
            SUMMARY_ROWS=""
            JSON_FD_READY=0
            JSON_REPORT_EMITTED=0
            CURRENT_STEP="3/5 RFC & conformance suites"
            LAST_ERR_LINE=""
            LAST_ERR_CMD=""
            H1_SRV_PID=""; H2_SRV_PID=""; H3_QUIC_SRV_PID=""; HTTPBIN_SRV_PID=""; HTTPBIN_REF_PID=""; ORACLE_TMP_DIR=""
            eval "$(sed -n "/^on_err()/,/^trap cleanup EXIT/p" bench/verify/run_security_verify.sh)"
            eval "$(sed -n "/^record_result()/,/^}/p" bench/verify/run_security_verify.sh)"
            eval "$(sed -n "/^emit_json_report()/,/^# end emit_json_report/p" bench/verify/run_security_verify.sh)"
            record_result "RFC/Conformance" "h2spec" "FAIL" "h2spec exited with 1"
            exit 1
        ' _ "$st_tool_fail_json"
    ) >/dev/null 2>&1 || st_tool_fail_rc=$?
    if [ "$st_tool_fail_rc" -eq 0 ] || [ ! -s "$st_tool_fail_json" ]; then
        echo "error: self-test failed: tool-specific early exit did not write failure JSON summary" >&2
        return 1
    fi
    python3 -B - "$st_tool_fail_json" <<'PY' || return 1
import json, sys

doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert doc["status"] == "fail", doc
assert doc["totals"]["failed"] == 1, doc["totals"]
assert len(doc["results"]) == 1, doc["results"]
assert doc["results"][0]["category"] == "RFC/Conformance", doc["results"][0]
assert doc["results"][0]["tool"] == "h2spec", doc["results"][0]
assert doc["results"][0]["status"] == "FAIL", doc["results"][0]
PY

    # Verify missing python3 fails closed under default strict httpbin mode (STRICT_HTTPBIN_DIFF=1)
    # and skips cleanly when explicitly opted out (STRICT_HTTPBIN_DIFF=0).
    if (unset STRICT_HTTPBIN_DIFF; PATH="$st_tmp/empty_bin"; . scripts/_compliance_common.sh && mh_run_httpbin_python_and_judge_tests self-test) >/dev/null 2>&1; then
        echo "error: self-test failed: scripts/_compliance_common.sh did not fail closed when python3 is missing under default STRICT_HTTPBIN_DIFF=1" >&2
        return 1
    fi
    if ! (STRICT_HTTPBIN_DIFF=0; PATH="$st_tmp/empty_bin"; . scripts/_compliance_common.sh && mh_run_httpbin_python_and_judge_tests self-test) >/dev/null 2>&1; then
        echo "error: self-test failed: scripts/_compliance_common.sh did not skip cleanly when python3 is missing under STRICT_HTTPBIN_DIFF=0" >&2
        return 1
    fi

    # Verify bounded TCP/UDP readiness polling fails fast on early process exit and succeeds on live listener.
    (exit 0) &
    local dead_pid=$!
    wait "$dead_pid" 2>/dev/null || true
    if wait_for_tcp_server "$dead_pid" 1 "dead-tcp-server" 5 2>/dev/null; then
        echo "error: self-test failed: wait_for_tcp_server must fail fast when server exits early" >&2
        return 1
    fi
    if wait_for_udp_server "$dead_pid" 1 "dead-udp-server" 5 2>/dev/null; then
        echo "error: self-test failed: wait_for_udp_server must fail fast when server exits early" >&2
        return 1
    fi
    local st_tcp_port st_udp_port st_tcp_pid st_udp_pid
    st_tcp_port="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    python3 -B -c "import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1])))
s.listen(4)
time.sleep(5)" "$st_tcp_port" >/dev/null 2>&1 &
    st_tcp_pid=$!
    if ! wait_for_tcp_server "$st_tcp_pid" "$st_tcp_port" "self-test-tcp" 40; then
        kill "$st_tcp_pid" 2>/dev/null || true
        wait "$st_tcp_pid" 2>/dev/null || true
        echo "error: self-test failed: wait_for_tcp_server failed on live TCP listener" >&2
        return 1
    fi
    kill "$st_tcp_pid" 2>/dev/null || true
    wait "$st_tcp_pid" 2>/dev/null || true

    st_udp_port="$(python3 -B -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    python3 -B -c "import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', int(sys.argv[1])))
time.sleep(5)" "$st_udp_port" >/dev/null 2>&1 &
    st_udp_pid=$!
    if ! wait_for_udp_server "$st_udp_pid" "$st_udp_port" "self-test-udp" 40; then
        kill "$st_udp_pid" 2>/dev/null || true
        wait "$st_udp_pid" 2>/dev/null || true
        echo "error: self-test failed: wait_for_udp_server failed on live UDP listener" >&2
        return 1
    fi
    kill "$st_udp_pid" 2>/dev/null || true
    wait "$st_udp_pid" 2>/dev/null || true

    # Verify crate_has_features handles valid isolated/pairwise features and skips non-existent flags cleanly.
    if ! crate_has_features marbhttp-header-secure "proto-h2-h3,crypto"; then
        echo "error: self-test failed: crate_has_features rejected valid marbhttp-header-secure pairwise features" >&2
        return 1
    fi
    if ! crate_has_features marbhttp-body "deflate,zstd"; then
        echo "error: self-test failed: crate_has_features rejected valid marbhttp-body pairwise features" >&2
        return 1
    fi
    if crate_has_features marbhttp-body "nonexistent-feature-xyz"; then
        echo "error: self-test failed: crate_has_features accepted non-existent marbhttp-body feature" >&2
        return 1
    fi
    if crate_has_features marbhttp-h3 "quinn-proto,nonexistent-feature-xyz"; then
        echo "error: self-test failed: crate_has_features accepted mixed valid+invalid marbhttp-h3 features" >&2
        return 1
    fi
    for req_hs in proto-h2-h3 crypto extensions pool std; do
        case " $MH_HEADER_SECURE_ISOLATED_FEATURES " in
            *" $req_hs "*) ;;
            *) echo "error: self-test failed: MH_HEADER_SECURE_ISOLATED_FEATURES missing '$req_hs'" >&2; return 1 ;;
        esac
    done
    for req_body in std deflate brotli zstd deflate,brotli deflate,zstd brotli,zstd; do
        case " $MH_BODY_CODEC_FEATURES " in
            *" $req_body "*) ;;
            *) echo "error: self-test failed: MH_BODY_CODEC_FEATURES missing '$req_body'" >&2; return 1 ;;
        esac
    done
    for req_h3 in std quinn-proto quinn-proto-ring quinn; do
        case " $MH_H3_SLICE_FEATURES " in
            *" $req_h3 "*) ;;
            *) echo "error: self-test failed: MH_H3_SLICE_FEATURES missing '$req_h3'" >&2; return 1 ;;
        esac
    done
    mkdir -p "$st_tmp/mock_mold" "$st_tmp/mock_lld"
    printf '#!/bin/sh\nexit 0\n' > "$st_tmp/mock_mold/mold"
    printf '#!/bin/sh\nexit 0\n' > "$st_tmp/mock_lld/ld.lld"
    chmod +x "$st_tmp/mock_mold/mold" "$st_tmp/mock_lld/ld.lld"
    if [ "$(uname -s)" = "Linux" ]; then
        local st_fl_mold st_fl_lld st_fl_none st_fl_keep
        st_fl_mold="$(RUSTFLAGS="" PATH="$st_tmp/mock_mold:/bin:/usr/bin" /bin/sh -c '. scripts/_compliance_common.sh && mh_enable_fast_linker && printf "%s" "$RUSTFLAGS"')"
        st_fl_lld="$(RUSTFLAGS="" PATH="$st_tmp/mock_lld:/bin:/usr/bin" /bin/sh -c '. scripts/_compliance_common.sh && mh_enable_fast_linker && printf "%s" "$RUSTFLAGS"')"
        st_fl_none="$(RUSTFLAGS="-D warnings" PATH="$st_tmp/empty_bin" /bin/sh -c '. scripts/_compliance_common.sh && mh_enable_fast_linker && printf "%s" "$RUSTFLAGS"')"
        st_fl_keep="$(RUSTFLAGS="-C link-arg=-fuse-ld=gold" PATH="$st_tmp/mock_mold:/bin:/usr/bin" /bin/sh -c '. scripts/_compliance_common.sh && mh_enable_fast_linker && printf "%s" "$RUSTFLAGS"')"
        case "$st_fl_mold" in *"-fuse-ld=mold"*) ;; *) echo "error: self-test failed: mh_enable_fast_linker did not select mold ($st_fl_mold)" >&2; return 1 ;; esac
        case "$st_fl_lld" in *"-fuse-ld=lld"*) ;; *) echo "error: self-test failed: mh_enable_fast_linker did not select ld.lld ($st_fl_lld)" >&2; return 1 ;; esac
        [ "$st_fl_none" = "-D warnings" ] || { echo "error: self-test failed: mh_enable_fast_linker altered RUSTFLAGS when no fast linker exists ($st_fl_none)" >&2; return 1; }
        [ "$st_fl_keep" = "-C link-arg=-fuse-ld=gold" ] || { echo "error: self-test failed: mh_enable_fast_linker overrode user -fuse-ld= ($st_fl_keep)" >&2; return 1; }
    fi
    grep -q 'doc_cmd = cmd + \["-C", f"codegen-units={cgu}"\] + rustdoc_flags' scripts/test_debug_fast.sh || {
        echo "error: self-test failed: scripts/test_debug_fast.sh must append rustdoc_flags last so user RUSTDOCFLAGS take precedence" >&2
        return 1
    }
    grep -q 'aarch64 NEON cross-check' bench/verify/run_security_verify.sh || {
        echo "error: self-test failed: bench/verify/run_security_verify.sh missing aarch64 NEON cross-check coverage" >&2
        return 1
    }
    rm -f "${CRATE_FEATURES_META_CACHE:-}"

    printf '%s %s\n' \
        "[verify] --self-test PASSED (strict rfc_conformance & wire-oracle gating + truthful compliance JSON + tool-specific early-exit attribution + ISO 29119 + --json stdout purity" \
        "+ h3i/QIR/QPACK oracles + httpbin/judge fail-closed + TCP/UDP readiness polling + feature-matrix discovery + pre-push run_step + 10 libFuzzer targets + 2 Kani packages)"
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

if [ "$EMIT_JSON" -eq 1 ]; then
    exec 3>&1
    exec 1>&2
    JSON_FD_READY=1
fi

# Detect an external CLI binary (or env-var directory override) when --inventory is enabled.
detect_external_tool() {
    [ "$SHOW_INVENTORY" -eq 1 ] || return 0
    cat_name="$1"
    name="$2"
    bin_list="$3"
    env_dir_var="$4"
    install_hint="$5"

    found_bin=""
    for candidate in $bin_list; do
        if command -v "$candidate" >/dev/null 2>&1; then
            found_bin="$candidate"
            break
        fi
    done

    if [ -n "$found_bin" ]; then
        printf '  [DETECTED] %s detected (%s; not executed against marbhttp)\n' "$name" "$found_bin"
        record_result "$cat_name" "$name" "DETECTED" "detected: $found_bin (not executed)"
        return 0
    fi

    env_val=""
    if [ -n "$env_dir_var" ]; then
        eval "env_val=\${${env_dir_var}:-}"
    fi
    if [ -n "$env_val" ] && [ -e "$env_val" ]; then
        printf '  [DETECTED] %s detected via %s=%s (not executed against marbhttp)\n' "$name" "$env_dir_var" "$env_val"
        record_result "$cat_name" "$name" "DETECTED" "detected via $env_dir_var (not executed)"
        return 0
    fi

    printf '  [SKIP: install %s] %s not installed locally.\n' "$install_hint" "$name"
    record_result "$cat_name" "$name" "SKIP" "install: $install_hint"
}

# =============================================================================
# 1. Built-in Fast Local Gates (Always Executed)
# =============================================================================
step "1/5 Built-in fast local verification gates"

printf '  [run] bash scripts/verify_guardrails.sh --skip-formal (forbidden attributes, inline #[cfg(test)], panic-freedom sweep)\n'
bash scripts/verify_guardrails.sh --skip-formal
record_result "Core" "scripts/verify_guardrails.sh" "PASS" "0 forbidden attrs, 0 inline #[cfg(test)], 0 hot-path panic ops"

printf '  [run] bash scripts/test_debug_fast.sh (debug workspace + parallel doctests)\n'
bash scripts/test_debug_fast.sh
record_result "Core" "scripts/test_debug_fast.sh" "PASS" "debug workspace tests + parallel per-crate doctests passed"

printf '  [run] cargo test --release -p bench\n'
cargo test --release -p bench
record_result "Core" "cargo test --release -p bench" "PASS" "all bench release unit/parity tests passed (incl. HTTP/1.1, H2, H3 & body vectored I/O)"

printf '  [run] bash bench/verify/check_bytesink_bloat.sh (ByteSink monomorphization bloat gate)\n'
bash bench/verify/check_bytesink_bloat.sh
record_result "Core" "check_bytesink_bloat.sh" "PASS" "ByteSink .text bloat ratio within threshold"

printf '  [run] pure no_std tests (HTTP/1.x split from marbhttp-h2/marbhttp-h3 so alloc does not unify)\n'
# shellcheck disable=SC2086
cargo test --no-default-features --lib --tests $MH_H1_PKGS
# shellcheck disable=SC2086
cargo test --no-default-features --lib --tests $MH_H23_PKGS
record_result "Core" "pure no_std tests" "PASS" "split --no-default-features HTTP/1.x and H2/H3 tests passed"

printf '  [run] alloc feature tests (marbhttp-header, marbhttp-header-secure, marbhttp-body, marbhttp-body-secure, marbhttp-h2, marbhttp-h3)\n'
# shellcheck disable=SC2086
cargo test --no-default-features --features alloc --lib --tests $MH_ALL_LIB_PKGS
record_result "Core" "alloc feature tests" "PASS" "no_std+alloc suite tests passed (HTTP/1.x + H2 + H3)"

printf '  [run] all-features tests (HTTP/1.x + H2 --all-features, H3 --features %s clippy + tests)\n' "$MH_H3_QUINN_FEATURES"
# shellcheck disable=SC2086
cargo test --all-features --lib --tests $MH_ALL_FEATURES_PKGS
cargo clippy --no-deps -p marbhttp-h3 --features "$MH_H3_QUINN_FEATURES" --all-targets -- -D warnings
cargo test --features "$MH_H3_QUINN_FEATURES" --lib --tests -p marbhttp-h3
record_result "Core" "all-features tests" "PASS" "HTTP/1.x+H2 --all-features and H3 --features ${MH_H3_QUINN_FEATURES} clippy + tests passed"

printf '  [run] simd-tier-override, tokio-async clippy, isolated/pairwise header-secure, body/body-secure codecs & H3 quinn slices\n'
if crate_has_features marbhttp-header "simd-tier-override"; then
    cargo test --no-default-features --features simd-tier-override -p marbhttp-header --tests
fi
if crate_has_features marbhttp-header "alloc,simd-tier-override"; then
    cargo test --no-default-features --features alloc,simd-tier-override -p marbhttp-header --tests
fi
if crate_has_features marbhttp-h2 "tokio-async"; then
    cargo clippy --no-deps -p marbhttp-h2 --features tokio-async --all-targets -- -D warnings
fi
for hs_feat in $MH_HEADER_SECURE_ISOLATED_FEATURES $MH_HEADER_SECURE_PAIRWISE_FEATURES; do
    if crate_has_features marbhttp-header-secure "$hs_feat"; then
        cargo check --no-default-features --features "$hs_feat" -p marbhttp-header-secure --lib --tests
    else
        printf '  [skip-feature] marbhttp-header-secure lacks feature(s): %s\n' "$hs_feat"
    fi
done
cargo check --no-default-features -p marbhttp-header-secure --lib --tests
for codec_feat in $MH_BODY_CODEC_FEATURES; do
    if crate_has_features marbhttp-body "$codec_feat"; then
        cargo test --no-default-features --features "$codec_feat" -p marbhttp-body --lib --tests
    else
        printf '  [skip-feature] marbhttp-body lacks feature(s): %s\n' "$codec_feat"
    fi
    if crate_has_features marbhttp-body-secure "$codec_feat"; then
        cargo clippy --no-deps --no-default-features --features "$codec_feat" -p marbhttp-body-secure --lib --tests -- -D warnings
        cargo test --no-default-features --features "$codec_feat" -p marbhttp-body-secure --lib --tests
    else
        printf '  [skip-feature] marbhttp-body-secure lacks feature(s): %s\n' "$codec_feat"
    fi
done
for h3_feat in $MH_H3_SLICE_FEATURES; do
    if crate_has_features marbhttp-h3 "$h3_feat"; then
        cargo check --no-default-features --features "$h3_feat" -p marbhttp-h3 --lib --tests
    else
        printf '  [skip-feature] marbhttp-h3 lacks feature(s): %s\n' "$h3_feat"
    fi
done
rm -f "${CRATE_FEATURES_META_CACHE:-}"
record_result "Core" "simd-tier-override & single-codec" "PASS" \
    "marbhttp-header simd-tier-override (no_std+alloc), marbhttp-h2 tokio-async clippy, isolated marbhttp-header-secure, body/body-secure std & pairwise codecs, and H3 quinn slice checks passed"

case "$(uname -m)" in
    x86_64|amd64)
        printf '  [run] x86_64 SIMD tier tests (scalar, x86-64-v2, x86-64-v3, avx2-nobmi, avx512)\n'
        RUSTFLAGS="-D warnings -C target-feature=-sse4.2,-avx2" cargo test --release -p marbhttp-header --tests --target-dir "${TARGET_DIR}/simd-scalar"
        RUSTFLAGS="-D warnings -C target-cpu=x86-64-v2" cargo test --release -p marbhttp-header --tests --target-dir "${TARGET_DIR}/simd-v2"
        RUSTFLAGS="-D warnings -C target-cpu=x86-64-v3" cargo test --release -p marbhttp-header --tests --target-dir "${TARGET_DIR}/simd-v3"
        RUSTFLAGS="-D warnings -C target-feature=+avx2,-bmi1,-bmi2" cargo test --release -p marbhttp-header --tests --target-dir "${TARGET_DIR}/simd-avx2-nobmi"
        RUSTFLAGS="-D warnings -C target-feature=+avx512f,+avx512bw,+avx512vl,+avx2,+bmi1,+bmi2" cargo check -p marbhttp-header --all-targets --target-dir "${TARGET_DIR}/simd-avx512"
        record_result "Core" "x86_64 SIMD tiers" "PASS" "scalar, x86-64-v2, x86-64-v3, avx2-nobmi tests + avx512 check passed"
        ;;
    aarch64|arm64)
        printf '  [run] native aarch64 NEON tests (marbhttp-header)\n'
        RUSTFLAGS="-D warnings" cargo test --release -p marbhttp-header --tests --target-dir "${TARGET_DIR}/simd-neon"
        record_result "Core" "aarch64 NEON (native)" "PASS" "native aarch64 NEON cargo test --release -p marbhttp-header --tests passed"
        ;;
esac

case "$(uname -m)" in
    aarch64|arm64) ;;
    *)
        HAS_AARCH64_TARGET=0
        if mh_has_aarch64_target; then
            HAS_AARCH64_TARGET=1
        fi
        if [ "$HAS_AARCH64_TARGET" -eq 1 ]; then
            printf '  [run] aarch64-unknown-linux-gnu NEON cross-compile check (marbhttp-header)\n'
            RUSTFLAGS="-D warnings" cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header \
                --target-dir "${TARGET_DIR}/simd-aarch64"
            record_result "Core" "aarch64 NEON cross-check" "PASS" "cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header passed"
        else
            echo "  [SKIP: rustup target add aarch64-unknown-linux-gnu] aarch64 NEON cross-check skipped."
            record_result "Core" "aarch64 NEON cross-check" "SKIP" "install: rustup target add aarch64-unknown-linux-gnu"
        fi
        QEMU_AARCH64_BIN="$(mh_resolve_qemu_aarch64_bin 2>/dev/null || true)"
        HAS_AARCH64_LINKER=0
        if mh_has_aarch64_linker; then
            HAS_AARCH64_LINKER=1
        fi
        if [ "$HAS_AARCH64_TARGET" -eq 1 ] && [ "$HAS_AARCH64_LINKER" -eq 1 ] && [ -n "$QEMU_AARCH64_BIN" ]; then
            printf '  [run] aarch64 NEON tests via %s (marbhttp-header)\n' "$QEMU_AARCH64_BIN"
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc" \
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$QEMU_AARCH64_BIN" \
            RUSTFLAGS="-D warnings" \
                cargo test --release -p marbhttp-header --tests --target aarch64-unknown-linux-gnu --target-dir "${TARGET_DIR}/simd-aarch64"
            record_result "Core" "aarch64 NEON tests (QEMU)" "PASS" "aarch64 NEON tests passed via ${QEMU_AARCH64_BIN}"
        else
            missing_arm=""
            [ "$HAS_AARCH64_TARGET" -eq 1 ] || missing_arm="${missing_arm:+${missing_arm}, }aarch64-unknown-linux-gnu"
            [ "$HAS_AARCH64_LINKER" -eq 1 ] || missing_arm="${missing_arm:+${missing_arm}, }aarch64-linux-gnu-gcc"
            [ -n "$QEMU_AARCH64_BIN" ] || missing_arm="${missing_arm:+${missing_arm}, }qemu-aarch64"
            printf '  [SKIP: missing %s] aarch64 NEON QEMU tests skipped.\n' "$missing_arm"
            record_result "Core" "aarch64 NEON tests (QEMU)" "SKIP" "missing: ${missing_arm}"
        fi
        ;;
esac

missing_quiche_tools=""
for tool in cmake clang perl go; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        missing_quiche_tools="${missing_quiche_tools:+${missing_quiche_tools}, }${tool}"
    fi
done
if [ -z "$missing_quiche_tools" ]; then
    printf '  [run] marbhttp-h3 --features tokio-quiche (clippy + tests)\n'
    cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings
    cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests
    record_result "Core" "marbhttp-h3 (tokio-quiche)" "PASS" "tokio-quiche clippy + lib/integration tests passed"
else
    printf '  [SKIP: install %s] marbhttp-h3 --features tokio-quiche skipped.\n' "$missing_quiche_tools"
    record_result "Core" "marbhttp-h3 (tokio-quiche)" "SKIP" "missing build tools: ${missing_quiche_tools}"
fi

if [ -z "$CORPORA_DIR" ]; then
    DEFAULT_CORPORA_DIR="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/mh_corpora"
    if [ "$FETCH_CORPORA" -eq 1 ] || [ -d "$DEFAULT_CORPORA_DIR" ]; then
        CORPORA_DIR="$DEFAULT_CORPORA_DIR"
    fi
fi

if [ "$FETCH_CORPORA" -eq 1 ]; then
    printf '  [run] bench/verify/fetch_official_corpora.sh --dir %s\n' "$CORPORA_DIR"
    bash bench/verify/fetch_official_corpora.sh --dir "$CORPORA_DIR"
fi

if [ "$EXPLICIT_CORPORA_DIR" -eq 1 ] && [ ! -d "$CORPORA_DIR" ]; then
    record_result "RFC/Conformance" "official corpora (35 suites)" "FAIL" "configured corpora directory not found: ${CORPORA_DIR}"
    echo "error: configured corpora directory not found: $CORPORA_DIR (refusing false pass)" >&2
    exit 1
fi

if [ -n "$CORPORA_DIR" ] && [ -d "$CORPORA_DIR" ]; then
    if should_use_strict_rfc_conformance; then
        printf '  [run] rfc_conformance --corpora-dir %s --strict (RFC 9110/9111/9112 (h1spec)/9113/9114/9651/3986 + 27 official corpora)\n' "$CORPORA_DIR"
        cargo run --release -p bench --bin rfc_conformance -- --corpora-dir "$CORPORA_DIR" --strict
        record_result "RFC/Conformance" "rfc_conformance" "PASS" "strict built-in RFC/h1spec suite + 27 official corpora (${CORPORA_DIR})"
    else
        printf '  [run] rfc_conformance --corpora-dir %s (RFC 9110/9111/9112 (h1spec)/9113/9114/9651/3986 + 27 official corpora; non-strict without h2spec)\n' "$CORPORA_DIR"
        cargo run --release -p bench --bin rfc_conformance -- --corpora-dir "$CORPORA_DIR"
        record_result "RFC/Conformance" "rfc_conformance" "PASS" "built-in RFC/h1spec suite + 27 official corpora (${CORPORA_DIR}; h2spec optional)"
    fi
else
    printf '  [run] rfc_conformance (RFC 9110/9111/9112 (h1spec)/9113/9114/9651/3986)\n'
    cargo run --release -p bench --bin rfc_conformance
    record_result "RFC/Conformance" "rfc_conformance" "PASS" "built-in RFC 9110/9111/9112 (h1spec)/9113/9114/9651/3986 suite"
    echo "  [SKIP: pass --fetch-corpora or --corpora-dir <dir>] Official 27 upstream corpora not cached."
    record_result "RFC/Conformance" "official corpora (27 suites)" "SKIP" "pass --fetch-corpora or --corpora-dir <dir>"
fi

printf '  [run] sec_diff (HTTP smuggling & desync differential corpus)\n'
cargo run --release -p bench --bin sec_diff
record_result "Diff/Smuggling" "sec_diff" "PASS" "built-in smuggling & desync corpus"

printf '  [run] difffuzz --iters %s (ABNF grammar-aware differential fuzzer)\n' "$ITERS"
cargo run --release -p bench --bin difffuzz -- --iters "$ITERS"
record_result "Diff/Smuggling" "difffuzz" "PASS" "grammar-aware differential fuzzer (${ITERS} iters)"

printf '  [run] fuzz_all --iters %s (all-API deterministic corpus fuzzer)\n' "$ITERS"
cargo run --release -p bench --bin fuzz_all -- --iters "$ITERS"
record_result "Fuzz/Sanitizers" "fuzz_all" "PASS" "all-API deterministic corpus fuzzer (${ITERS} iters)"

printf '  [run] proto_harness --self-test (stdin/loopback TCP H1+h2c+httpbin_mh/UDP H3/grammar seeds/qlog)\n'
cargo run --release -p bench --bin proto_harness -- --self-test
record_result "Core" "proto_harness" "PASS" "stdin/TCP(H1+h2c+httpbin_mh)/UDP-H3/grammar-seeds/qlog self-test passed"

if [ ! -s bench/verify/http_grammar.abnf ]; then
    record_result "Core" "http_grammar.abnf" "FAIL" "missing bench/verify/http_grammar.abnf"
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
if [ -n "$CC_BIN" ]; then
    ORACLE_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/marbhttp_c_abi_oracle.XXXXXX")"
    chmod 0700 "$ORACLE_TMP_DIR"
    ORACLE_BIN="${ORACLE_TMP_DIR}/c_abi_oracle"
    "$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -o "$ORACLE_BIN" bench/verify/c_abi_oracle.c
    "$ORACLE_BIN"
    record_result "Rust/Formal" "c_abi_oracle.c ($CC_BIN)" "PASS" "C11 wire-invariant & ACSL oracle passed"
else
    echo "  [SKIP: install gcc or clang] C-ABI oracle (bench/verify/c_abi_oracle.c) skipped."
    record_result "Rust/Formal" "c_abi_oracle.c" "SKIP" "install: gcc or clang"
fi

# =============================================================================
# 2. Coverage-Guided, Grammar & Stateful Fuzzers + Sanitizers
# =============================================================================
step "2/5 Coverage-guided, grammar & stateful fuzzers + sanitizers"

printf '  [run] fuzz crate lockfile metadata checks (marbhttp-header/fuzz/Cargo.toml + fuzz/Cargo.toml)\n'
cargo metadata --manifest-path marbhttp-header/fuzz/Cargo.toml --locked --format-version 1 >/dev/null
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null
record_result "Fuzz/Sanitizers" "fuzz crate metadata" "PASS" "marbhttp-header/fuzz/Cargo.toml + fuzz/Cargo.toml locked metadata valid"

if [ "$RUN_FUZZ" -eq 0 ]; then
    echo "  [SKIP: --skip-fuzz] libFuzzer + ASan skipped via --skip-fuzz."
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "SKIP" "skipped via --skip-fuzz"
    record_result "Fuzz/Sanitizers" "ASan" "SKIP" "skipped via --skip-fuzz"
elif has_nightly && cargo +nightly fuzz --version >/dev/null 2>&1; then
    list_libfuzzer_targets | while read -r fuzz_dir fuzz_target; do
        dict_path="$(resolve_libfuzzer_dict "$fuzz_target" || true)"
        if [ -n "$dict_path" ] && [ -f "$dict_path" ]; then
            echo "  [run] libFuzzer + ASan on ${fuzz_dir}:${fuzz_target} for ${FUZZ_SECS}s (-dict=${dict_path})"
            cargo +nightly fuzz run --fuzz-dir "$fuzz_dir" "$fuzz_target" -- -dict="$dict_path" -max_total_time="$FUZZ_SECS"
        else
            echo "  [run] libFuzzer + ASan on ${fuzz_dir}:${fuzz_target} for ${FUZZ_SECS}s"
            cargo +nightly fuzz run --fuzz-dir "$fuzz_dir" "$fuzz_target" -- -max_total_time="$FUZZ_SECS"
        fi
    done
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "PASS" "marbhttp-header/fuzz (fuzz_all) + fuzz (5 focused stateless + 4 stateful targets) ran ${FUZZ_SECS}s each"
    record_result "Fuzz/Sanitizers" "ASan" "PASS" "-Zsanitizer=address via cargo-fuzz (both fuzz crates)"
else
    echo "  [SKIP: install rustup toolchain install nightly && cargo install cargo-fuzz] libFuzzer (cargo-fuzz) not installed."
    record_result "Fuzz/Sanitizers" "libFuzzer (cargo-fuzz)" "SKIP" "install: rustup toolchain install nightly && cargo install cargo-fuzz"
    if has_nightly; then
        echo "  [SKIP: install cargo install cargo-fuzz] ASan harness requires cargo-fuzz or nightly sanitizer target."
        record_result "Fuzz/Sanitizers" "ASan" "SKIP" "install: cargo install cargo-fuzz (nightly -Zsanitizer=address)"
    else
        echo "  [SKIP: install rustup toolchain install nightly] ASan (-Zsanitizer=address) requires nightly."
        record_result "Fuzz/Sanitizers" "ASan" "SKIP" "install: rustup toolchain install nightly"
    fi
fi

if command -v valgrind >/dev/null 2>&1; then
    echo "  [run] valgrind --error-exitcode=1 --leak-check=full ${TARGET_DIR}/release/proto_harness --self-test"
    valgrind --error-exitcode=1 --leak-check=full "${TARGET_DIR}/release/proto_harness" --self-test
    if [ -n "$ORACLE_BIN" ] && [ -x "$ORACLE_BIN" ]; then
        echo "  [run] valgrind --error-exitcode=1 --leak-check=full ${ORACLE_BIN}"
        valgrind --error-exitcode=1 --leak-check=full "$ORACLE_BIN"
        record_result "Fuzz/Sanitizers" "Valgrind" "PASS" "proto_harness --self-test + c_abi_oracle (0 leaks, 0 errors)"
    else
        record_result "Fuzz/Sanitizers" "Valgrind" "PASS" "proto_harness --self-test (0 leaks, 0 errors)"
    fi
else
    echo "  [SKIP: install apt install valgrind] Valgrind not installed."
    record_result "Fuzz/Sanitizers" "Valgrind" "SKIP" "install: apt install valgrind"
fi

if [ "$SHOW_INVENTORY" -eq 1 ]; then
    if [ "$RUN_FUZZ" -eq 0 ]; then
        record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "SKIP" "skipped via --skip-fuzz"
    elif cargo afl --version >/dev/null 2>&1 || command -v afl-fuzz >/dev/null 2>&1; then
        echo "  [DETECTED] AFL++ detected (not executed against marbhttp)"
        record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "DETECTED" "AFL++ toolchain available (not executed)"
    else
        echo "  [SKIP: install cargo install afl (or apt install afl++)] AFL++ not installed."
        record_result "Fuzz/Sanitizers" "AFL++ (cargo-afl/afl-fuzz)" "SKIP" "install: cargo install afl / apt install afl++"
    fi

    if [ "$RUN_FUZZ" -eq 0 ]; then
        record_result "Fuzz/Sanitizers" "honggfuzz (cargo-hfuzz)" "SKIP" "skipped via --skip-fuzz"
    elif cargo hfuzz version >/dev/null 2>&1 || command -v honggfuzz >/dev/null 2>&1; then
        echo "  [DETECTED] honggfuzz detected (not executed against marbhttp)"
        record_result "Fuzz/Sanitizers" "honggfuzz (cargo-hfuzz)" "DETECTED" "honggfuzz toolchain available (not executed)"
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
fi

# =============================================================================
# 3. RFC & Conformance Suites (RFC 9110/9111/9112/9113/9114/9651/3986)
# =============================================================================
step "3/5 RFC & conformance suites"

cargo build --release -p bench --bin httpbin_mh >/dev/null
HTTPBIN_PORT="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18084)"
BIND="127.0.0.1:${HTTPBIN_PORT}" "${TARGET_DIR}/release/httpbin_mh" >/dev/null 2>&1 &
HTTPBIN_SRV_PID=$!
wait_for_tcp_server "$HTTPBIN_SRV_PID" "$HTTPBIN_PORT" "httpbin_mh"
printf '  [run] live HTTP/1.1 oracle against httpbin_mh on 127.0.0.1:%s\n' "$HTTPBIN_PORT"
httpbin_rc=0
python3 -B - "$HTTPBIN_PORT" <<'PY' || httpbin_rc=$?
import socket, sys

port = int(sys.argv[1])

def roundtrip(raw: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(raw)
        chunks = []
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)

r1 = roundtrip(b"GET /get?oracle=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r1.startswith(b"HTTP/1.1 200 ") and b'"oracle": "1"' in r1, f"/get failed: {r1[:200]!r}"

r2 = roundtrip(b"GET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
assert r2.startswith(b"HTTP/1.1 204 "), f"/status/204 failed: {r2[:120]!r}"

r3 = roundtrip(b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
hdr, sep, body = r3.partition(b"\r\n\r\n")
assert sep and hdr.lower().startswith(b"http/1.1 200 ") and b"content-encoding: gzip" in hdr.lower() and body[:2] == b"\x1f\x8b", "/gzip failed"

r4 = roundtrip(b"POST /anything HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
assert r4.startswith(b"HTTP/1.1 400 "), f"CL+TE smuggling probe not rejected with 400: {r4[:120]!r}"
PY
httpbin_py_status="SKIP"
httpbin_judge_status="SKIP"
httpbin_py_rc=0
httpbin_judge_rc=0
if [ "$httpbin_rc" -eq 0 ]; then
    printf '  [run] test_httpbin.py compatibility suite against httpbin_mh on 127.0.0.1:%s\n' "$HTTPBIN_PORT"
    run_httpbin_test_suite "http://127.0.0.1:${HTTPBIN_PORT}" || httpbin_py_rc=$?
    if [ "$httpbin_py_rc" -eq 0 ]; then
        httpbin_py_status="PASS"
    elif [ "$httpbin_py_rc" -eq 2 ]; then
        httpbin_py_status="UNAVAILABLE"
    else
        httpbin_py_status="FAIL"
    fi

    printf '  [run] judge.py differential parity suite against httpbin_mh on 127.0.0.1:%s\n' "$HTTPBIN_PORT"
    run_httpbin_judge_suite "http://127.0.0.1:${HTTPBIN_PORT}" || httpbin_judge_rc=$?
    if [ "$httpbin_judge_rc" -eq 0 ]; then
        httpbin_judge_status="PASS"
    elif [ "$httpbin_judge_rc" -eq 2 ]; then
        httpbin_judge_status="UNAVAILABLE"
    else
        httpbin_judge_status="FAIL"
    fi
fi
kill "$HTTPBIN_SRV_PID" 2>/dev/null || true
wait "$HTTPBIN_SRV_PID" 2>/dev/null || true
HTTPBIN_SRV_PID=""
if [ "$httpbin_rc" -ne 0 ]; then
    record_result "RFC/Conformance" "httpbin_mh (live H1 oracle)" "FAIL" "live httpbin_mh HTTP/1.1 oracle failed (exit ${httpbin_rc})"
    echo "error: live httpbin_mh HTTP/1.1 oracle failed (exit $httpbin_rc)" >&2
    exit "$httpbin_rc"
fi
record_result "RFC/Conformance" "httpbin_mh (live H1 oracle)" "PASS" "4/4 live HTTP/1.1 probes passed (/get, /status/204, /gzip, CL+TE 400) on port ${HTTPBIN_PORT}"
if [ "$httpbin_py_status" = "PASS" ]; then
    record_result "RFC/Conformance" "test_httpbin.py" "PASS" "upstream test_httpbin.py suite passed against live httpbin_mh (port ${HTTPBIN_PORT})"
elif [ "$httpbin_py_status" = "FAIL" ]; then
    record_result "RFC/Conformance" "test_httpbin.py" "FAIL" "upstream test_httpbin.py suite failed against live httpbin_mh (exit ${httpbin_py_rc})"
    echo "error: test_httpbin.py failed against live httpbin_mh (exit $httpbin_py_rc)" >&2
    exit "$httpbin_py_rc"
elif [ "$REQUIRE_HTTPBIN_PYTHON" -eq 1 ]; then
    record_result "RFC/Conformance" "test_httpbin.py" "FAIL" "refusing to skip test_httpbin.py (install python3 + requests + werkzeug or uv; pass --allow-httpbin-skip to opt out)"
    echo "error: refusing to skip test_httpbin.py (install python3 + requests + werkzeug or uv, or pass --allow-httpbin-skip)" >&2
    exit 1
else
    echo "  [SKIP: pip install requests werkzeug or install uv] test_httpbin.py skipped (explicitly opted out via --allow-httpbin-skip)."
    record_result "RFC/Conformance" "test_httpbin.py" "SKIP" "install: pip install requests werkzeug or uv (built-in 4/4 live probes passed)"
fi
if [ "$httpbin_judge_status" = "PASS" ]; then
    record_result "RFC/Conformance" "judge.py (httpbin diff)" "PASS" "differential judge.py corpus + holdout parity passed against live httpbin_mh (port ${HTTPBIN_PORT})"
elif [ "$httpbin_judge_status" = "FAIL" ]; then
    record_result "RFC/Conformance" "judge.py (httpbin diff)" "FAIL" "differential judge.py corpus parity failed against live httpbin_mh (exit ${httpbin_judge_rc})"
    echo "error: judge.py failed against live httpbin_mh (exit $httpbin_judge_rc)" >&2
    exit "$httpbin_judge_rc"
elif [ "$REQUIRE_HTTPBIN_PYTHON" -eq 1 ]; then
    record_result "RFC/Conformance" "judge.py (httpbin diff)" "FAIL" "refusing to skip judge.py (install python3 and set HTTPBIN_REF_URL, install httpbin-py/.venv, or install uv; pass --allow-httpbin-skip to opt out)"
    echo "error: refusing to skip judge.py (install python3 and set HTTPBIN_REF_URL, install bench/rattle-benchmark/httpbin-py/.venv, or install uv; pass --allow-httpbin-skip to opt out)" >&2
    exit 1
else
    echo "  [SKIP: set HTTPBIN_REF_URL or install uv] judge.py skipped (explicitly opted out via --allow-httpbin-skip)."
    record_result "RFC/Conformance" "judge.py (httpbin diff)" "SKIP" "set HTTPBIN_REF_URL, install bench/rattle-benchmark/httpbin-py/.venv, or install uv"
fi

H2SPEC_BIN="$(resolve_h2spec_bin || true)"
if [ -n "$H2SPEC_BIN" ]; then
    cargo build --release -p bench --bin proto_harness >/dev/null
    H2_PORT="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18082)"
    "${TARGET_DIR}/release/proto_harness" --h2-tcp-server "127.0.0.1:${H2_PORT}" >/dev/null 2>&1 &
    H2_SRV_PID=$!
    wait_for_tcp_server "$H2_SRV_PID" "$H2_PORT" "proto_harness --h2-tcp-server"
    printf '  [run] h2spec --strict against proto_harness --h2-tcp-server 127.0.0.1:%s\n' "$H2_PORT"
    h2_rc=0
    "$H2SPEC_BIN" --strict -h 127.0.0.1 -p "$H2_PORT" -o 2 || h2_rc=$?
    kill "$H2_SRV_PID" 2>/dev/null || true
    wait "$H2_SRV_PID" 2>/dev/null || true
    H2_SRV_PID=""
    if [ "$h2_rc" -ne 0 ]; then
        record_result "RFC/Conformance" "h2spec" "FAIL" "h2spec --strict failed against proto_harness --h2-tcp-server (exit ${h2_rc})"
        echo "error: h2spec failed (exit $h2_rc)" >&2
        exit "$h2_rc"
    fi
    record_result "RFC/Conformance" "h2spec" "PASS" "executed --strict against proto_harness --h2-tcp-server (port ${H2_PORT})"
elif [ "$REQUIRE_H2SPEC" -eq 1 ]; then
    record_result "RFC/Conformance" "h2spec" "FAIL" "h2spec required (--strict / --require-h2spec) but not found in PATH or \$H2SPEC_DIR"
    echo "error: h2spec is required (--strict / --require-h2spec) but not found in PATH or \$H2SPEC_DIR (install: go install github.com/summerwind/h2spec/cmd/h2spec@latest)" >&2
    exit 1
else
    echo "  [SKIP: install go install github.com/summerwind/h2spec/cmd/h2spec@latest] h2spec not installed locally (pass --require-h2spec or --strict to fail on missing h2spec)."
    record_result "RFC/Conformance" "h2spec" "SKIP" "install: go install github.com/summerwind/h2spec/cmd/h2spec@latest"
fi

# Live QUIC+TLS 1.3 HTTP/3 oracle (always executes quinn loopback self-test + optional h3spec / h3i)
printf '  [run] proto_harness --features h3-quic --self-test (live QUIC+TLS 1.3 HTTP/3 via QuinnH3Connection::new_server)\n'
cargo run --release -p bench --features h3-quic --bin proto_harness -- --self-test
record_result "RFC/Conformance" "H3 QUIC+TLS (quinn live)" "PASS" "live QUIC+TLS 1.3 HTTP/3 GET+POST roundtrip via QuinnH3Connection::new_server"

H3SPEC_BIN=""
if command -v h3spec >/dev/null 2>&1; then
    H3SPEC_BIN="$(command -v h3spec)"
elif [ -n "${H3SPEC_DIR:-}" ] && [ -x "${H3SPEC_DIR}/h3spec" ]; then
    H3SPEC_BIN="${H3SPEC_DIR}/h3spec"
fi
H3I_BIN=""
if command -v h3i >/dev/null 2>&1; then
    H3I_BIN="$(command -v h3i)"
elif [ -n "${H3I_DIR:-}" ] && [ -x "${H3I_DIR}/h3i" ]; then
    H3I_BIN="${H3I_DIR}/h3i"
fi
if [ -n "$H3SPEC_BIN" ] || [ -n "$H3I_BIN" ]; then
    H3_QUIC_PORT="$(python3 -B -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18443)"
    "${TARGET_DIR}/release/proto_harness" --h3-quic-server "127.0.0.1:${H3_QUIC_PORT}" >/dev/null 2>&1 &
    H3_QUIC_SRV_PID=$!
    wait_for_udp_server "$H3_QUIC_SRV_PID" "$H3_QUIC_PORT" "proto_harness --h3-quic-server"
    if [ -n "$H3SPEC_BIN" ]; then
        printf '  [run] h3spec against proto_harness --h3-quic-server 127.0.0.1:%s\n' "$H3_QUIC_PORT"
        h3spec_rc=0
        "$H3SPEC_BIN" 127.0.0.1 "$H3_QUIC_PORT" || h3spec_rc=$?
        if [ "$h3spec_rc" -ne 0 ]; then
            kill "$H3_QUIC_SRV_PID" 2>/dev/null || true
            wait "$H3_QUIC_SRV_PID" 2>/dev/null || true
            H3_QUIC_SRV_PID=""
            record_result "RFC/Conformance" "h3spec (live QUIC+TLS)" "FAIL" "h3spec failed against proto_harness --h3-quic-server (exit ${h3spec_rc})"
            echo "error: h3spec failed (exit $h3spec_rc)" >&2
            exit "$h3spec_rc"
        fi
        record_result "RFC/Conformance" "h3spec (live QUIC+TLS)" "PASS" "executed against proto_harness --h3-quic-server (port ${H3_QUIC_PORT})"
    else
        echo "  [SKIP: install https://github.com/kazu-yamamoto/h3spec] h3spec not installed locally (live quinn QUIC+TLS H3 self-test passed)."
        record_result "RFC/Conformance" "h3spec (live QUIC+TLS)" "SKIP" "install: https://github.com/kazu-yamamoto/h3spec"
    fi
    if [ -n "$H3I_BIN" ]; then
        printf '  [run] h3i against proto_harness --h3-quic-server 127.0.0.1:%s\n' "$H3_QUIC_PORT"
        H3I_QLOG_TMP="$(mktemp "${TMPDIR:-/tmp}/mh_h3i_replay.XXXXXX.sqlog")"
        h3i_rc=0
        run_h3i_against_server "$H3I_BIN" "${TARGET_DIR}/release/proto_harness" "$H3_QUIC_PORT" "$H3I_QLOG_TMP" || h3i_rc=$?
        rm -f "$H3I_QLOG_TMP"
        H3I_QLOG_TMP=""
        if [ "$h3i_rc" -ne 0 ]; then
            kill "$H3_QUIC_SRV_PID" 2>/dev/null || true
            wait "$H3_QUIC_SRV_PID" 2>/dev/null || true
            H3_QUIC_SRV_PID=""
            record_result "RFC/Conformance" "h3i (live QUIC+TLS)" "FAIL" "h3i failed to complete GET / -> 200 against proto_harness (exit ${h3i_rc})"
            echo "error: h3i failed to complete GET / -> 200 against proto_harness (exit $h3i_rc)" >&2
            exit "$h3i_rc"
        fi
        record_result "RFC/Conformance" "h3i (live QUIC+TLS)" "PASS" "GET / -> 200 verified via --verify-peer=false --qlog-input against proto_harness (port ${H3_QUIC_PORT})"
    else
        echo "  [SKIP: cargo install h3i] h3i not installed locally (live quinn QUIC+TLS H3 self-test passed)."
        record_result "RFC/Conformance" "h3i (live QUIC+TLS)" "SKIP" "install: cargo install h3i"
    fi
    kill "$H3_QUIC_SRV_PID" 2>/dev/null || true
    wait "$H3_QUIC_SRV_PID" 2>/dev/null || true
    H3_QUIC_SRV_PID=""
else
    echo "  [SKIP: install h3spec / cargo install h3i] h3spec and h3i not installed locally (live quinn QUIC+TLS H3 self-test passed)."
    record_result "RFC/Conformance" "h3spec (live QUIC+TLS)" "SKIP" "install: https://github.com/kazu-yamamoto/h3spec (live quinn H3 passed)"
    record_result "RFC/Conformance" "h3i (live QUIC+TLS)" "SKIP" "install: cargo install h3i (live quinn H3 passed)"
fi

QUIC_INTEROP_BIN=""
if command -v quic-interop-runner >/dev/null 2>&1; then
    QUIC_INTEROP_BIN="$(command -v quic-interop-runner)"
elif [ -n "${QUIC_INTEROP_DIR:-}" ] && [ -x "${QUIC_INTEROP_DIR}/run.py" ]; then
    QUIC_INTEROP_BIN="${QUIC_INTEROP_DIR}/run.py"
fi
if [ -n "$QUIC_INTEROP_BIN" ]; then
    QIR_ADAPTER_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh_quic_interop.XXXXXX")"
    qir_impls_json="$(prepare_quic_interop_adapter "$QIR_ADAPTER_DIR" "${TARGET_DIR_ABS}/release/proto_harness")"
    printf '  [run] quic-interop-runner (%s) with adapter %s\n' "$QUIC_INTEROP_BIN" "$qir_impls_json"
    qir_rc=0
    run_quic_interop_runner "$QUIC_INTEROP_BIN" "$QIR_ADAPTER_DIR" "$qir_impls_json" "handshake,http3" || qir_rc=$?
    rm -rf "$QIR_ADAPTER_DIR"
    QIR_ADAPTER_DIR=""
    if [ "$qir_rc" -ne 0 ]; then
        record_result "RFC/Conformance" "quic-interop-runner" "FAIL" "quic-interop-runner failed (exit ${qir_rc})"
        echo "error: quic-interop-runner failed (exit $qir_rc)" >&2
        exit "$qir_rc"
    fi
    record_result "RFC/Conformance" "quic-interop-runner" "PASS" "executed handshake,http3 interop suite via ${QUIC_INTEROP_BIN} with proto_harness endpoint adapter"
else
    echo "  [SKIP: install https://github.com/quic-interop/quic-interop-runner] quic-interop-runner not installed locally (live quinn QUIC+TLS H3 self-test passed)."
    record_result "RFC/Conformance" "quic-interop-runner" "SKIP" "install: https://github.com/quic-interop/quic-interop-runner (live quinn H3 passed)"
fi

# Live HTTP/1.1 wire conformance oracle against proto_harness --tcp-server (RFC 9112 keep-alive, chunked, smuggling rejection)
H1_PORT="$(python3 -B -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 18080)"
"${TARGET_DIR}/release/proto_harness" --tcp-server "127.0.0.1:${H1_PORT}" >/dev/null 2>&1 &
H1_SRV_PID=$!
wait_for_tcp_server "$H1_SRV_PID" "$H1_PORT" "proto_harness --tcp-server"
printf '  [run] live HTTP/1.1 wire conformance oracle against proto_harness --tcp-server 127.0.0.1:%s\n' "$H1_PORT"
h1_rc=0
run_h1_wire_conformance_oracle "127.0.0.1" "$H1_PORT" || h1_rc=$?
kill "$H1_SRV_PID" 2>/dev/null || true
wait "$H1_SRV_PID" 2>/dev/null || true
H1_SRV_PID=""
if [ "$h1_rc" -ne 0 ]; then
    record_result "RFC/Conformance" "h1-wire-conformance (live TCP)" "FAIL" "live HTTP/1.1 wire conformance oracle failed against proto_harness --tcp-server (exit ${h1_rc})"
    echo "error: live HTTP/1.1 wire conformance oracle failed (exit $h1_rc)" >&2
    exit "$h1_rc"
fi
record_result "RFC/Conformance" "h1-wire-conformance (live TCP)" "PASS" "executed live RFC 9112 keep-alive/chunked/smuggling oracle against proto_harness --tcp-server (port ${H1_PORT})"

LS_QPACK_ORACLE_BIN="$(resolve_qpack_oracle_bin || true)"
if [ -n "$LS_QPACK_ORACLE_BIN" ]; then
    printf '  [run] QPACK wire differential check (%s vs proto_harness --qpack-decode-qifs)\n' "$LS_QPACK_ORACLE_BIN"
    QPACK_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mh_qpack_diff.XXXXXX")"
    qpack_rc=0
    run_qpack_diff_oracle "$LS_QPACK_ORACLE_BIN" "${TARGET_DIR}/release/proto_harness" "$QPACK_WORK_DIR" || qpack_rc=$?
    rm -rf "$QPACK_WORK_DIR"
    QPACK_WORK_DIR=""
    if [ "$qpack_rc" -ne 0 ]; then
        record_result "RFC/Conformance" "ls-qpack (QPACK wire diff)" "FAIL" "QPACK wire differential oracle failed (exit ${qpack_rc})"
        echo "error: QPACK wire differential oracle failed (exit $qpack_rc)" >&2
        exit "$qpack_rc"
    fi
    record_result "RFC/Conformance" "ls-qpack (QPACK wire diff)" "PASS" "verified QPACK QIFS decoded-header parity via ${LS_QPACK_ORACLE_BIN} vs marbhttp-h3"
else
    record_missing_wire_oracle "ls-qpack (external QPACK wire oracle)" "built-in QPACK dynamic/blocked diff covered by rfc_conformance" "install ls-qpack interop-decode / qpack-decode (or set LS_QPACK_ORACLE)"
fi

if [ "$SHOW_INVENTORY" -eq 1 ]; then
    detect_external_tool "RFC/Conformance" "Http11Probe" "http11probe Http11Probe" "HTTP11PROBE_DIR" "Http11Probe (RFC 9112 vectors also in rfc_conformance)"
    detect_external_tool "RFC/Conformance" "hpack-test-case" "hpack-test-case" "HPACK_TEST_CASE_DIR" "git clone https://github.com/http2jp/hpack-test-case (RFC 7541 vectors also in rfc_conformance)"
    detect_external_tool "RFC/Conformance" "structured-field-tests" "structured-field-tests" \
        "STRUCTURED_FIELD_TESTS_DIR" "git clone https://github.com/httpwg/structured-field-tests (RFC 9651 vectors also in rfc_conformance)"
    detect_external_tool "RFC/Conformance" "quic-go" "quic-go" "QUIC_GO_DIR" "go get github.com/quic-go/quic-go"
    detect_external_tool "RFC/Conformance" "tokio-quiche" "tokio-quiche" "TOKIO_QUICHE_DIR" "https://github.com/cloudflare/quiche/tree/master/tokio-quiche"
fi

# =============================================================================
# 4. Differential & Smuggling Suites (Inventory only)
# =============================================================================
if [ "$SHOW_INVENTORY" -eq 1 ]; then
    step "4/5 Differential & HTTP smuggling suites (inventory)"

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
fi

# =============================================================================
# 5. Rust & Formal / C-ABI Verification Tools
# =============================================================================
step "5/5 Rust & formal / C-ABI verification tools"

if has_nightly && cargo +nightly miri --version >/dev/null 2>&1; then
    echo "  [miri] running STRICT_PROVENANCE=1 bash scripts/miri_verify.sh --full"
    miri_out="$(STRICT_PROVENANCE=1 bash scripts/miri_verify.sh --full)"
    printf '%s\n' "$miri_out"
    miri_passed="$(printf '%s\n' "$miri_out" | sed -nE 's/^\[miri\] OK: ([0-9]+) test\(s\) passed.*/\1/p' | tail -n 1)"
    if [ "${miri_passed:-0}" -le 0 ]; then
        record_result "Rust/Formal" "Miri (cargo +nightly miri)" "FAIL" "scripts/miri_verify.sh --full executed 0 tests"
        echo "error: scripts/miri_verify.sh --full executed 0 tests; refusing hollow PASS" >&2
        exit 1
    fi
    record_result "Rust/Formal" "Miri (cargo +nightly miri)" "PASS" "${miri_passed} tests verified with -Zmiri-strict-provenance via scripts/miri_verify.sh --full"
else
    echo "  [miri] nightly Miri not installed; validating target list via bash scripts/miri_verify.sh --check-targets"
    miri_out="$(bash scripts/miri_verify.sh --check-targets)"
    printf '%s\n' "$miri_out"
    miri_matched="$(printf '%s\n' "$miri_out" | sed -nE 's/^\[miri\] OK: ([0-9]+) test\(s\) matched.*/\1/p' | tail -n 1)"
    if [ "${miri_matched:-0}" -le 0 ]; then
        record_result "Rust/Formal" "Miri (cargo +nightly miri)" "FAIL" "scripts/miri_verify.sh --check-targets matched 0 tests"
        echo "error: scripts/miri_verify.sh --check-targets matched 0 tests; refusing hollow target check" >&2
        exit 1
    fi
    record_result "Rust/Formal" "Miri (cargo +nightly miri)" "SKIP" \
        "nightly miri not installed; ${miri_matched} target(s) validated via --check-targets (install: rustup toolchain install nightly --component miri rust-src)"
fi

if cargo kani --version >/dev/null 2>&1; then
    kani_total=0
    kani_summary=""
    for kani_pkg in $(list_kani_packages); do
        [ -n "$kani_pkg" ] || continue
        echo "  [kani] running cargo kani -p ${kani_pkg}"
        kani_out="$(cargo kani -p "$kani_pkg")"
        printf '%s\n' "$kani_out"
        kani_verified="$(mh_kani_count_verified "$kani_out")"
        if [ "${kani_verified:-0}" -lt 1 ]; then
            record_result "Rust/Formal" "Kani (cargo kani)" "FAIL" "Kani verified 0 proof harnesses in ${kani_pkg}"
            echo "error: Kani verified 0 proof harnesses in ${kani_pkg}; refusing hollow PASS" >&2
            exit 1
        fi
        kani_total=$((kani_total + kani_verified))
        kani_summary="${kani_summary:+${kani_summary}, }${kani_verified} in ${kani_pkg}"
    done
    record_result "Rust/Formal" "Kani (cargo kani)" "PASS" "${kani_total} proof harness(es) verified (${kani_summary})"
else
    echo "  [SKIP: install cargo install --locked kani-verifier && cargo kani setup] Kani not installed."
    record_result "Rust/Formal" "Kani (cargo kani)" "SKIP" "install: cargo install --locked kani-verifier && cargo kani setup"
fi

if command -v cbmc >/dev/null 2>&1; then
    echo "  [cbmc] bounded model check on bench/verify/c_abi_oracle.c (main + cbmc_harness_quic_varint + cbmc_harness_h1_request_head)"
    cbmc --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check \
        --function main bench/verify/c_abi_oracle.c
    cbmc -DCBMC --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check \
        --function cbmc_harness_quic_varint --unwind 10 --unwinding-assertions bench/verify/c_abi_oracle.c
    cbmc -DCBMC --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check \
        --function cbmc_harness_h1_request_head --unwind 34 --unwinding-assertions bench/verify/c_abi_oracle.c
    record_result "Rust/Formal" "CBMC" "PASS" "main + cbmc_harness_quic_varint + cbmc_harness_h1_request_head verified"
else
    echo "  [SKIP: install apt install cbmc] CBMC not installed locally."
    record_result "Rust/Formal" "CBMC" "SKIP" "install: apt install cbmc / https://github.com/diffblue/cbmc"
fi

ANTT_LOCAL_BIN="$(mh_resolve_antt_bin sec-verify 2>/dev/null || true)"
if [ -n "$ANTT_LOCAL_BIN" ] && [ -x "$ANTT_LOCAL_BIN" ]; then
    echo "  [antt] running bash scripts/verify_guardrails.sh --verify-antt --skip-rattle --skip-kani --skip-rattle-diff --skip-offline-tests --skip-aarch64"
    ANTT_BIN="$ANTT_LOCAL_BIN" bash scripts/verify_guardrails.sh --verify-antt --skip-rattle --skip-kani --skip-rattle-diff --skip-offline-tests --skip-aarch64
    record_result "Rust/Formal" "AnTT (Stage 1 proofs)" "PASS" "scripts/verify_guardrails.sh --verify-antt passed (0 errors, 0 open goals)"
else
    echo "  [SKIP: run bash verification/antt/setup_antt.sh] AnTT not installed locally."
    record_result "Rust/Formal" "AnTT (Stage 1 proofs)" "SKIP" "install: bash verification/antt/setup_antt.sh"
fi

RATTLE_CANDIDATE="${MH_RATTLE_DIR:-${MH_RATTLE_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/mh-rattle}}"
RATTLE_LOCAL_DIR="$(resolve_rattle_module_dir "$RATTLE_CANDIDATE" 2>/dev/null || true)"
if [ -n "$RATTLE_LOCAL_DIR" ] || [ -n "${MH_RATTLE_DIR:-}" ]; then
    echo "  [rattle] running bash scripts/verify_guardrails.sh --verify-rattle --skip-antt --skip-kani --skip-rattle-diff --skip-offline-tests --skip-aarch64"
    rattle_rc=0
    MH_RATTLE_DIR="${RATTLE_LOCAL_DIR:-${MH_RATTLE_DIR}}" bash scripts/verify_guardrails.sh --verify-rattle --skip-antt --skip-kani --skip-rattle-diff --skip-offline-tests --skip-aarch64 || rattle_rc=$?
    if [ "$rattle_rc" -ne 0 ]; then
        record_result "Rust/Formal" "Rattle (Stage 2 proofs)" "FAIL" "scripts/verify_guardrails.sh --verify-rattle failed (exit ${rattle_rc})"
        echo "error: Stage 2 Rattle verification failed (exit $rattle_rc)" >&2
        exit "$rattle_rc"
    fi
    record_result "Rust/Formal" "Rattle (Stage 2 proofs)" "PASS" "scripts/verify_guardrails.sh --verify-rattle passed (bazel build //...)"
else
    echo "  [SKIP: run bash verification/rattle/setup_rattle.sh] Rattle (Stage 2) not installed locally."
    record_result "Rust/Formal" "Rattle (Stage 2 proofs)" "SKIP" "install: bash verification/rattle/setup_rattle.sh (requires bazelisk/bazel)"
fi

if [ "$SHOW_INVENTORY" -eq 1 ]; then
    detect_external_tool "Rust/Formal" "Verus" "verus cargo-verus" "VERUS_DIR" "https://github.com/verus-lang/verus"
    detect_external_tool "Rust/Formal" "Prusti" "cargo-prusti prusti-rustc" "PRUSTI_DIR" "https://github.com/viperproject/prusti-dev"
    detect_external_tool "Rust/Formal" "DaeDaLus" "daedalus" "DAEDALUS_DIR" "https://github.com/GaloisInc/daedalus"
    detect_external_tool "Rust/Formal" "EverParse" "everparse 3d.exe" "EVERPARSE_DIR" "https://github.com/project-everest/everparse"
    detect_external_tool "Rust/Formal" "Hammer" "hammer" "HAMMER_DIR" "https://github.com/UpstandingHackers/hammer"
    detect_external_tool "Rust/Formal" "Nail" "nail" "NAIL_DIR" "https://github.com/jbangert/nail"
    detect_external_tool "Rust/Formal" "KLEE" "klee" "KLEE_DIR" "https://klee-se.org/"
    detect_external_tool "Rust/Formal" "Frama-C" "frama-c" "FRAMA_C_DIR" "opam install frama-c / apt install frama-c"
fi

# =============================================================================
# Summary Table
# =============================================================================
printf '\n====================================================================================================\n'
printf 'marbhttp Security, Conformance & Formal Verification Summary\n'
printf '====================================================================================================\n'
printf '| %-16s | %-30s | %-10s | %s\n' "Category" "Tool" "Status" "Details"
printf '|------------------|--------------------------------|------------|----------------------------------------------\n'
printf '%s\n' "$SUMMARY_ROWS"
printf '====================================================================================================\n'
printf '%s | %s\n' \
    'Compliance Traceability: RFC 9110/9111/9112/9113/9114/9204/9651/3986/6265bis/9421/9530 | CWE-20/113/119/190/400/444/755/770 | OWASP ASVS 5.0 V1.2/V2.2/V3.3/V3.4/V4.1/V4.2/V14.2/V15.2/V15.3' \
    'NIST SP 800-53 SI-10/SC-5/SI-16/SA-11 | SSDF PW.4/PW.6/PW.7/PW.8/RV.1 | ISO/IEC/IEEE 29119-2/29119-4'
final_rc=0
final_status="pass"
if [ "$FAIL_COUNT" -gt 0 ] || { [ "$STRICT_MODE" -eq 1 ] && [ "$SKIP_COUNT" -gt 0 ]; }; then
    final_rc=1
    final_status="fail"
fi
if [ "$EMIT_JSON" -eq 1 ] || [ -n "$REPORT_JSON_PATH" ]; then
    if [ "$JSON_FD_READY" -eq 1 ]; then
        emit_json_report "$REPORT_JSON_PATH" "$EMIT_JSON" "$final_status" "$final_rc" >&3
    else
        emit_json_report "$REPORT_JSON_PATH" "$EMIT_JSON" "$final_status" "$final_rc"
    fi
    JSON_REPORT_EMITTED=1
fi
if [ "$STRICT_MODE" -eq 1 ] && [ "$SKIP_COUNT" -gt 0 ]; then
    printf '[verify] FAILED (strict mode): %d PASSED, %d DETECTED, %d SKIPPED (refusing exit 0 with skipped gates).\n' "$PASS_COUNT" "$DETECTED_COUNT" "$SKIP_COUNT" >&2
    exit 1
fi
if [ "$SKIP_COUNT" -gt 0 ]; then
    printf '[verify] Summary (optional mode): %d PASSED, %d DETECTED, %d SKIPPED, 0 FAILED (pass --strict to fail on skips).\n' "$PASS_COUNT" "$DETECTED_COUNT" "$SKIP_COUNT"
else
    printf '[verify] Summary: %d PASSED, %d DETECTED, 0 SKIPPED, 0 FAILED.\n' "$PASS_COUNT" "$DETECTED_COUNT"
fi
