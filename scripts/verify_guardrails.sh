#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"
# shellcheck source=scripts/_compliance_common.sh
. "${ROOT_DIR}/scripts/_compliance_common.sh"

RUN_FEATURE_MATRIX=0
RUN_PRE_COMMIT=0
RUN_ANTT=1
RUN_RATTLE=1
RUN_KANI=1
RUN_RATTLE_DIFF=1
RUN_OFFLINE_TESTS=1
RUN_AARCH64=1
REQUIRE_ANTT=0
REQUIRE_RATTLE=0
STRICT_PROVENANCE="${STRICT_PROVENANCE:-1}"
REQUIRE_KANI="${STRICT_KANI:-0}"
REQUIRE_AARCH64="${STRICT_AARCH64:-0}"
EMIT_JSON=0
REPORT_JSON_PATH=""

log_msg() {
    if [ "$EMIT_JSON" -eq 1 ]; then
        printf '%s\n' "$*" >&2
    else
        printf '%s\n' "$*"
    fi
}

usage() {
    cat <<'EOF'
Usage: scripts/verify_guardrails.sh [options]

Runs automated static guardrails and formal verification checks across the marbhttp workspace:
  1. Zero forbidden attributes (#[allow(...)], #![allow(...)], #[ignore], #[rustfmt::skip])
     across marbhttp-* and bench.
  2. Zero inline #[cfg(*test*)] blocks in marbhttp-*/src/.
  3. Panic-freedom sweep in marbhttp-*/src/:
     - Zero `.unwrap()`, `todo!(`, or `unimplemented!(` anywhere in library src/ (outside comments).
     - Zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths, and
       zero new unapproved occurrences in any library src/ file.
  4. Strict-provenance pointer-cast audit in marbhttp-*/src/ (STRICT_PROVENANCE=1 by default):
     - Enforces 0 raw pointer-to-integer casts across `marbhttp-header/src/` and all non-audited
       library files (and caps audited legacy address-only sites in `#![forbid(unsafe_code)]` crates;
       `.addr()` is preferred). Use --strict-provenance-zero to fail on audited legacy sites too,
       or --no-strict-provenance / STRICT_PROVENANCE=0 for audit-only mode.
  5. Proof-shortcut & hole sweep across `.antt`, `.rt`, `BUILD.bazel`/`MODULE.bazel`/`*.bzl`,
     `antt-project.json`, and `verification/**/*.sh`:
     - Zero `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`),
       or open AnTT holes (`?name` / `?`).
  6. Staged Rattle crate wiring & AnTT contract syntax sweep:
     - Every `.rt` crate under `verification/rattle/` must have a `BUILD.bazel` with
       `rattle_library(` and a `proofs/Lib.antt` file, and be wired in `verification/rattle/BUILD.bazel`.
     - Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses.
  7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs` and
     `marbhttp-header/src/kani_proofs.rs`):
     - Verifies `kani_proofs` is wired into `bench/src/lib.rs` and `marbhttp-header/src/simd.rs`,
       declares non-zero harnesses in each crate, and contains zero `kani::assume(false)`,
       vacuous `kani::assert(true)`, or empty harness stubs.
  8. Formal toolchain, Rattle differential, & offline self-test verification:
     - Runs `cargo test -p bench --test rattle_differential` by default so drift between
       `verification/rattle/*/src/lib.rt` models and `marbhttp-*` Rust crates is caught automatically.
     - Runs offline self-tests by default: Kani smoke test (`kani_proof_helpers_smoke_test`),
       `perf_stat_gate.sh --self-test`, `pgo_bolt_gate.sh --self-test`,
       `bench/verify/run_security_verify.sh --self-test`, and `rfc_conformance` unit tests.
     - Automatically runs `antt check --no-cache verification/antt/src` whenever `antt` is
       configured (`ANTT_BIN`, PATH, or `~/.local/bin/antt`) or `--verify-antt` is passed.
     - Automatically runs Rattle Bazel verification whenever Bazel + pre-built Rattle are
       available (or fails non-zero when `MH_RATTLE_DIR` / `--verify-rattle` is set and broken).
     - Runs `cargo kani -p bench` and `cargo kani -p marbhttp-header` when `--verify-kani` or `STRICT_KANI=1` is set.
  9. `aarch64` NEON static syntax/safety invariants & cross-compile check:
     - Statically verifies `#[cfg(...target_arch = "aarch64"...)]` blocks and `#[target_feature(enable = "neon")]`
       `unsafe fn` safety invariants in `marbhttp-header/src/`.
     - Runs `cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header` with `-D warnings`
       when the `aarch64-unknown-linux-gnu` rustup target is installed, or emits an explicit warning locally.
  10. Static per-domain Rattle coverage tracker & non-regression ratchets:
     - Computes per-domain Rust LOC, Rattle function LOC, coverage %, total kernels, and stateful
       slice-and-loop kernels across all 7 protocol domains (all 18 Rattle crates), enforces
       non-regression baseline ratchets, and emits `rattle_domain_coverage` in `--json` output.

Options:
  --pre-commit             Run full pre-commit gates (guardrails + locked metadata + rustfmt +
                           clippy feature matrix + fuzz clippy; used by `.githooks/pre-commit`).
  --feature-matrix         Also run `--no-default-features`, `--no-default-features --features alloc`
                           (HTTP/1.x + H2 + H3), `--all-features` (HTTP/1.x + H2, plus H3
                           `--features std,quinn-proto,quinn-proto-ring,quinn`) debug tests, and on x86_64 an
                           `+avx2,+bmi1,+bmi2` compile check for header crates.
  --skip-formal            Skip Stage 1 AnTT, Stage 2 Rattle Bazel, and Kani formal checks.
  --skip-antt              Skip Stage 1 AnTT proof check.
  --skip-rattle            Skip Stage 2 Rattle Bazel check.
  --skip-kani              Skip Kani formal verification even if `cargo-kani` is installed.
  --skip-rattle-diff       Skip `cargo test -p bench --test rattle_differential`.
  --skip-offline-tests     Skip offline Kani/perf/PGO/rfc_conformance self-tests.
  --skip-aarch64           Skip aarch64 cross-compile and NEON test checks.
  --strict-provenance      Enforce strict provenance in marbhttp-*/src/ (default: STRICT_PROVENANCE=1).
  --strict-provenance-zero Enforce 0 raw pointer-to-integer casts even in audited legacy files.
  --no-strict-provenance   Downgrade pointer-to-integer cast enforcement to informational reporting.
  --verify-kani            Require `cargo-kani` and run `cargo kani -p bench` and
                           `cargo kani -p marbhttp-header`, failing non-zero if unavailable or
                           if any harness fails (or set STRICT_KANI=1).
  --verify-antt            Require `antt` and fail non-zero if unavailable or if any proof fails.
  --verify-rattle          Require Bazel + pre-built Rattle (`MH_RATTLE_DIR`) and fail non-zero if
                           unavailable or if `bazel build //...` fails.
  --require-formal         Implies `--verify-antt`, `--verify-rattle`, and `--verify-kani`
                           (`REQUIRE_KANI=1`).
  --require-aarch64        Fail non-zero if `aarch64-unknown-linux-gnu` cross-compile or NEON
                           test execution (`qemu-aarch64` + `aarch64-linux-gnu-gcc`) is unavailable
                           (or set STRICT_AARCH64=1).
  --json                   Emit structured machine-readable JSON compliance evidence to stdout
                           (progress messages are routed to stderr).
  --report-json <path>     Write structured machine-readable JSON compliance evidence to <path>
                           alongside normal human-readable output.
  -h, --help               Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --pre-commit)
            RUN_PRE_COMMIT=1
            shift
            ;;
        --feature-matrix)
            RUN_FEATURE_MATRIX=1
            shift
            ;;
        --skip-formal)
            RUN_ANTT=0
            RUN_RATTLE=0
            RUN_KANI=0
            REQUIRE_KANI=0
            shift
            ;;
        --skip-antt)
            RUN_ANTT=0
            shift
            ;;
        --skip-rattle)
            RUN_RATTLE=0
            shift
            ;;
        --skip-kani)
            RUN_KANI=0
            REQUIRE_KANI=0
            shift
            ;;
        --skip-rattle-diff)
            RUN_RATTLE_DIFF=0
            shift
            ;;
        --skip-offline-tests)
            RUN_OFFLINE_TESTS=0
            shift
            ;;
        --skip-aarch64)
            RUN_AARCH64=0
            shift
            ;;
        --strict-provenance)
            STRICT_PROVENANCE=1
            shift
            ;;
        --strict-provenance-zero)
            STRICT_PROVENANCE=zero
            shift
            ;;
        --no-strict-provenance)
            STRICT_PROVENANCE=0
            shift
            ;;
        --verify-kani)
            REQUIRE_KANI=1
            shift
            ;;
        --verify-antt)
            REQUIRE_ANTT=1
            shift
            ;;
        --verify-rattle)
            REQUIRE_RATTLE=1
            shift
            ;;
        --require-formal)
            REQUIRE_ANTT=1
            REQUIRE_RATTLE=1
            REQUIRE_KANI=1
            shift
            ;;
        --require-aarch64)
            REQUIRE_AARCH64=1
            shift
            ;;
        --json)
            EMIT_JSON=1
            shift
            ;;
        --report-json)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf '[guardrails] ERROR: --report-json requires a file path\n' >&2
                exit 2
            fi
            REPORT_JSON_PATH="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[guardrails] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/marbhttp_guardrails.XXXXXX")"
STATIC_JSON="${TMP_DIR}/static.json"
CHECKS_JSONL="${TMP_DIR}/checks.jsonl"
: >"$CHECKS_JSONL"
OVERALL_STATUS="pass"
CURRENT_STEP="static_guardrails"
LAST_ERR_LINE=""
LAST_ERR_CMD=""
LAST_RECORDED_CHECK=""
LAST_RECORDED_STATUS=""

on_err() {
    LAST_ERR_LINE="$1"
    LAST_ERR_CMD="$2"
}

record_check() {
    local name="$1"
    local status="$2"
    local details="$3"
    local passed_tests="${4:-}"
    LAST_RECORDED_CHECK="$name"
    LAST_RECORDED_STATUS="$status"
    python3 -B - "$CHECKS_JSONL" "$name" "$status" "$details" "$passed_tests" <<'PY'
import json
import sys

path, name, status, details, passed_tests = sys.argv[1:6]
entry = {"name": name, "status": status, "details": details}
if passed_tests != "":
    entry["passed_tests"] = int(passed_tests)
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\n")
PY
}

emit_compliance_report() {
    local exit_code="$1"
    if [ "$exit_code" -ne 0 ]; then
        OVERALL_STATUS="fail"
    fi
    if [ "$EMIT_JSON" -eq 1 ] || [ -n "$REPORT_JSON_PATH" ]; then
        local git_commit
        git_commit="$(git rev-parse HEAD 2>/dev/null || printf 'unknown')"
        python3 -B - "$STATIC_JSON" "$CHECKS_JSONL" "$OVERALL_STATUS" "$STRICT_PROVENANCE" "$git_commit" "$EMIT_JSON" "$REPORT_JSON_PATH" "$exit_code" <<'PY'
import datetime
import json
import os
import sys

static_path, checks_path, overall_status, strict_prov, git_commit, emit_stdout, report_path, exit_code_s = sys.argv[1:9]
exit_code = int(exit_code_s)
static_data = {}
if os.path.isfile(static_path):
    with open(static_path, "r", encoding="utf-8") as fh:
        static_data = json.load(fh)

checks = []
if os.path.isfile(checks_path):
    with open(checks_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                checks.append(json.loads(line))

CHECK_COMPLIANCE = {
    "static_guardrails": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-20", "CWE-119", "CWE-444", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1", "V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-10", "SI-16", "SA-11"],
        "nist_ssdf": ["PW.4", "PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "stage1_antt": {
        "rfcs": ["RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-190", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V15.2.3"],
        "nist_800_53": ["SA-11", "SI-10"],
        "nist_ssdf": ["PW.4", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "stage2_rattle_bazel": {
        "rfcs": ["RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-190", "CWE-444", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V15.2.3"],
        "nist_800_53": ["SA-11", "SI-10"],
        "nist_ssdf": ["PW.4", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "rattle_differential": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-20", "CWE-190", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1", "V15.3.1"],
        "nist_800_53": ["SA-11", "SI-10"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "kani_formal": {
        "rfcs": ["RFC 9000 §16", "RFC 9112 §6.3", "RFC 9113 §6.5"],
        "cwes": ["CWE-119", "CWE-190", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SA-11", "SI-16"],
        "nist_ssdf": ["PW.4", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "kani_offline_smoke": {
        "rfcs": ["RFC 9000 §16", "RFC 9112 §6.3"],
        "cwes": ["CWE-190", "CWE-755"],
        "owasp_asvs_5": ["V15.3.1"],
        "nist_800_53": ["SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "perf_pgo_gate_self_tests": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3"],
        "cwes": ["CWE-400", "CWE-444"],
        "owasp_asvs_5": ["V4.2.1", "V15.3.1"],
        "nist_800_53": ["SC-5", "SI-10"],
        "nist_ssdf": ["PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "rfc_conformance_offline_tests": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9111 §4.2", "RFC 9112 §6.3", "RFC 9113 §8.2", "RFC 9114 §4.2", "RFC 9204 §4.5", "RFC 9651 §3.3"],
        "cwes": ["CWE-20", "CWE-113", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1", "V14.2.2"],
        "nist_800_53": ["SI-10", "CA-2"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "rattle_tools_unittest": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3"],
        "cwes": ["CWE-20"],
        "owasp_asvs_5": ["V2.2.1"],
        "nist_800_53": ["SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2"],
    },
    "offline_self_tests": {
        "rfcs": ["RFC 9000 §16", "RFC 9110 §5.5", "RFC 9111 §4.2", "RFC 9112 §6.3", "RFC 9113 §8.2", "RFC 9114 §4.2", "RFC 9204 §4.5", "RFC 9651 §3.3"],
        "cwes": ["CWE-20", "CWE-113", "CWE-190", "CWE-400", "CWE-444", "CWE-755"],
        "owasp_asvs_5": ["V2.2.1", "V4.2.1", "V14.2.2", "V15.3.1"],
        "nist_800_53": ["SA-11", "SC-5", "SI-10", "CA-2"],
        "nist_ssdf": ["PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "aarch64_cross_compile": {
        "rfcs": ["RFC 9112 §3"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "aarch64_neon_tests": {
        "rfcs": ["RFC 9112 §3"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SI-16", "SA-11"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-4 §5.2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "pre_commit_gates": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-20", "CWE-119", "CWE-444"],
        "owasp_asvs_5": ["V2.2.1", "V15.2.3", "V15.3.1"],
        "nist_800_53": ["SA-11", "SI-10"],
        "nist_ssdf": ["PW.6", "PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.3"],
    },
    "feature_matrix": {
        "rfcs": ["RFC 9110 §5.5", "RFC 9112 §6.3", "RFC 9113 §4.1", "RFC 9114 §4.1"],
        "cwes": ["CWE-119", "CWE-755"],
        "owasp_asvs_5": ["V15.2.3", "V15.3.1"],
        "nist_800_53": ["SA-11", "SI-16"],
        "nist_ssdf": ["PW.8"],
        "iso_29119": ["ISO/IEC/IEEE 29119-2", "ISO/IEC/IEEE 29119-4 §5.2"],
    },
}
DEFAULT_COMP = {
    "rfcs": ["RFC 9110"],
    "cwes": ["CWE-20"],
    "owasp_asvs_5": ["V2.2.1"],
    "nist_800_53": ["SI-10"],
    "nist_ssdf": ["PW.8"],
    "iso_29119": ["ISO/IEC/IEEE 29119-2"],
}
COMP_FIELDS = ("rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf", "iso_29119")
STATUS_RANK = {"verified": 1, "skipped": 2, "failed": 3}

def empty_bucket():
    return {k: [] for k in COMP_FIELDS}

control_seen = {k: {} for k in COMP_FIELDS}
check_totals = {"verified": 0, "skipped": 0, "failed": 0}
for chk in checks:
    st = chk.get("status", "skip")
    cstatus = "verified" if st == "pass" else ("failed" if st == "fail" else "skipped")
    chk["compliance_status"] = cstatus
    comp = CHECK_COMPLIANCE.get(chk.get("name", ""), DEFAULT_COMP)
    chk["compliance"] = comp
    check_totals[cstatus] += 1
    for k in COMP_FIELDS:
        for item in comp[k]:
            prev = control_seen[k].get(item)
            if prev is None or STATUS_RANK[cstatus] > STATUS_RANK[prev]:
                control_seen[k][item] = cstatus

by_status = {
    "verified": empty_bucket(),
    "skipped": empty_bucket(),
    "failed": empty_bucket(),
}
for k in COMP_FIELDS:
    for item, cstatus in control_seen[k].items():
        by_status[cstatus][k].append(item)

compliance_summary = {k: list(by_status["verified"][k]) for k in COMP_FIELDS}
compliance_summary["by_status"] = by_status
compliance_summary["control_status"] = control_seen

violations = static_data.get("violations", [])
if exit_code != 0 or check_totals["failed"] > 0 or len(violations) > 0:
    overall_status = "fail"

report = {
    "schema_version": 1,
    "tool": "scripts/verify_guardrails.sh",
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "git_commit": git_commit,
    "status": overall_status,
    "exit_code": exit_code,
    "strict_provenance": strict_prov,
    "compliance_metadata": {
        "framework_versions": {
            "owasp_asvs": "5.0",
            "nist_sp_800_53": "Rev. 5",
            "nist_ssdf": "SP 800-218 v1.1",
            "iso_29119": "ISO/IEC/IEEE 29119-2 / 29119-4",
        },
        "check_totals": check_totals,
    },
    "compliance_summary": compliance_summary,
    "counters": static_data.get("counters", {}),
    "rattle_domain_coverage": static_data.get("rattle_domain_coverage", {}),
    "checks": checks,
    "violations": violations,
}
rendered = json.dumps(report, indent=2) + "\n"
if report_path:
    parent = os.path.dirname(os.path.abspath(report_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(rendered)
if emit_stdout == "1":
    sys.stdout.write(rendered)
PY
    fi
}

cleanup_and_report() {
    local rc=$?
    trap - EXIT ERR
    if [ "$rc" -ne 0 ] && { [ "$LAST_RECORDED_STATUS" != "fail" ] || [ "$LAST_RECORDED_CHECK" != "$CURRENT_STEP" ]; }; then
        local err_detail="aborted with exit ${rc}"
        if [ -n "${LAST_ERR_LINE:-}" ]; then
            err_detail="${err_detail} (line ${LAST_ERR_LINE})"
        fi
        if [ -n "${LAST_ERR_CMD:-}" ]; then
            err_detail="${err_detail}: ${LAST_ERR_CMD}"
        fi
        record_check "${CURRENT_STEP:-early_exit}" "fail" "$err_detail" || true
    fi
    emit_compliance_report "$rc" || true
    rm -rf "$TMP_DIR"
    exit "$rc"
}
trap 'on_err "${LINENO:-}" "${BASH_COMMAND:-}"' ERR
trap cleanup_and_report EXIT

STRICT_PROVENANCE="$STRICT_PROVENANCE" STATIC_JSON="$STATIC_JSON" EMIT_JSON="$EMIT_JSON" python3 -B - <<'PY'
import json
import os
import re
import subprocess
import sys

forbidden_attr_re = re.compile(r'#!?\[(allow\(|ignore(\]| |=|\()|rustfmt::skip\])')
inline_cfg_test_re = re.compile(r'#!?\[cfg\(.*test')
always_banned_panic_re = re.compile(r'\.unwrap\s*\(|\b(?:todo|unimplemented)!\s*[(\[{]')
cold_only_panic_re = re.compile(r'\.expect\s*\(|\b(?:panic|unreachable)!\s*[(\[{]')
proof_shortcut_re = re.compile(r'--unproved\b|\bunproved\b|\bproved\s*=\s*False\b|\baxiom\b|\bsorry\b|\badmit\b')
antt_project_axioms_re = re.compile(r'"axioms"\s*:')
antt_hole_re = re.compile(r'(?<![A-Za-z0-9_])(\?[A-Za-z0-9_]*)(?![A-Za-z0-9_])')
rt_clause_re = re.compile(r'\b(?:requires|ensures)(?:\s+[A-Za-z0-9_]+)?\s*\{([^}]*)\}')
rt_bad_clause_op_re = re.compile(r'==>|==|!=|<=|>=')
ptr_chain = r'(?:\s*\.(?:add|sub|wrapping_add|wrapping_sub|byte_add|byte_sub|offset|wrapping_offset|cast(?:_const|_mut)?(?:::<[^>]*>)?)\s*\([^)]*\))*'
ptr_to_int_re = re.compile(
    r'\.as_(?:mut_)?ptr\s*\(\s*\)' + ptr_chain + r'\s*as\s+(?:usize|isize|u64|u32|u128)\b'
    r'|\b(?:core::)?ptr::from_(?:ref|mut)\s*\([^)]*\)' + ptr_chain + r'\s*as\s+(?:usize|isize|u64|u32|u128)\b'
    r'|\bas\s+\*(?:const|mut)\s+[A-Za-z0-9_:<>\[\]]+\s*\)?\s*as\s+(?:usize|isize|u64|u32|u128)\b'
    r'|\b(?:expose_provenance|expose_addr|with_exposed_provenance|with_exposed_provenance_mut|from_exposed_addr|from_exposed_addr_mut)\s*\('
)
fn_decl_re = re.compile(r'^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*')
raw_ptr_param_re = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\*(?:const|mut)\b')
raw_ptr_let_re = re.compile(
    r'\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:[A-Za-z0-9_.:]+\.as_(?:mut_)?ptr\s*\(\s*\)|(?:core::)?ptr::from_(?:ref|mut)\s*\([^)]*\))(?!\s*\.(?:addr|offset_from|sub_ptr|is_null|read|read_unaligned)\s*\()'
)
kani_assume_false_re = re.compile(r'\bkani::assume\s*\(\s*false\s*\)')
kani_assert_true_re = re.compile(r'\bkani::assert\s*\(\s*true\b')
kani_empty_harness_re = re.compile(r'\bkani_harness!\s*\([^,]+,\s*(?:unwind\s*=\s*\d+\s*,\s*)?(?:buf\s*=\s*\d+\s*,\s*)?(?:\|[A-Za-z0-9_]+\|\s*)?\{\s*\}\s*\)')
kani_empty_fn_re = re.compile(r'#\[(?:cfg_attr\s*\(\s*kani\s*,\s*)?kani::proof(?:\s*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?fn\s+[A-Za-z0-9_]+\s*\(\s*\)\s*\{\s*\}')
kani_harness_decl_re = re.compile(r'\bkani_harness!\s*\(\s*([A-Za-z0-9_]+)\b')
kani_proof_attr_re = re.compile(r'#\[(?:cfg_attr\s*\(\s*kani\s*,\s*)?kani::proof(?:\s*\))?\]')
strict_provenance_mode = os.environ.get("STRICT_PROVENANCE", "1")
static_json_path = os.environ.get("STATIC_JSON", "")
emit_json = os.environ.get("EMIT_JSON", "0") == "1"
out_stream = sys.stderr if emit_json else sys.stdout

# Audited cold/infallible sites in marbhttp-*/src/ (NOT hot parser paths) with explicit
# per-file maximum occurrence caps so no new `.expect(`, `panic!(`, or `unreachable!(` can
# slip into exempted files.
audited_cold_panic_caps = {
    "marbhttp-header/src/lib.rs": 1,
    "marbhttp-header-secure/src/extensions.rs": 1,
}
audited_cold_panic_counts = {k: 0 for k in audited_cold_panic_caps}

# Zero raw pointer-to-integer casts are permitted anywhere in marbhttp-*/src/
# (all sites use Strict Provenance `.addr()`).
audited_legacy_ptr_cast_caps = {}
audited_legacy_ptr_cast_counts = {k: 0 for k in audited_legacy_ptr_cast_caps}

# Hot parser/decoder/encoder paths that must remain 100% free of all panicking ops.
hot_parser_files = {
    "marbhttp-header/src/cache.rs",
    "marbhttp-header/src/kani_proofs.rs",
    "marbhttp-header/src/lazy.rs",
    "marbhttp-header/src/media.rs",
    "marbhttp-header/src/scalar.rs",
    "marbhttp-header/src/simd.rs",
    "marbhttp-header/src/simd/avx2.rs",
    "marbhttp-header/src/simd/avx512.rs",
    "marbhttp-header/src/simd/dispatch.rs",
    "marbhttp-header/src/simd/lazy_scan.rs",
    "marbhttp-header/src/simd/neon.rs",
    "marbhttp-header/src/simd/sse.rs",
    "marbhttp-header/src/simd/uri_range.rs",
    "marbhttp-header/src/span.rs",
    "marbhttp-header-secure/src/altsvc.rs",
    "marbhttp-header-secure/src/arena.rs",
    "marbhttp-header-secure/src/auth.rs",
    "marbhttp-header-secure/src/baggage.rs",
    "marbhttp-header-secure/src/base64.rs",
    "marbhttp-header-secure/src/binary_http.rs",
    "marbhttp-header-secure/src/browser_sec.rs",
    "marbhttp-header-secure/src/cache.rs",
    "marbhttp-header-secure/src/cdn_cache.rs",
    "marbhttp-header-secure/src/client_cert.rs",
    "marbhttp-header-secure/src/codec.rs",
    "marbhttp-header-secure/src/compression_dict.rs",
    "marbhttp-header-secure/src/cond.rs",
    "marbhttp-header-secure/src/content_disposition.rs",
    "marbhttp-header-secure/src/cookie.rs",
    "marbhttp-header-secure/src/cors.rs",
    "marbhttp-header-secure/src/csp.rs",
    "marbhttp-header-secure/src/digest.rs",
    "marbhttp-header-secure/src/early_data.rs",
    "marbhttp-header-secure/src/forwarded.rs",
    "marbhttp-header-secure/src/head.rs",
    "marbhttp-header-secure/src/header_map.rs",
    "marbhttp-header-secure/src/hsts.rs",
    "marbhttp-header-secure/src/http1_encode.rs",
    "marbhttp-header-secure/src/http_sig.rs",
    "marbhttp-header-secure/src/huffman.rs",
    "marbhttp-header-secure/src/known_header.rs",
    "marbhttp-header-secure/src/lib.rs",
    "marbhttp-header-secure/src/link.rs",
    "marbhttp-header-secure/src/masque_ip.rs",
    "marbhttp-header-secure/src/media.rs",
    "marbhttp-header-secure/src/ohttp.rs",
    "marbhttp-header-secure/src/origin.rs",
    "marbhttp-header-secure/src/pool.rs",
    "marbhttp-header-secure/src/priority.rs",
    "marbhttp-header-secure/src/proto_shared.rs",
    "marbhttp-header-secure/src/proxy_status.rs",
    "marbhttp-header-secure/src/range.rs",
    "marbhttp-header-secure/src/redirect.rs",
    "marbhttp-header-secure/src/server_timing.rs",
    "marbhttp-header-secure/src/sig_crypto.rs",
    "marbhttp-header-secure/src/sink.rs",
    "marbhttp-header-secure/src/trace_context.rs",
    "marbhttp-header-secure/src/trailer_allowlist.rs",
    "marbhttp-header-secure/src/transcode.rs",
    "marbhttp-header-secure/src/typed.rs",
    "marbhttp-header-secure/src/types.rs",
    "marbhttp-header-secure/src/uri.rs",
    "marbhttp-header-secure/src/validate.rs",
    "marbhttp-header-secure/src/websocket.rs",
    "marbhttp-header-secure/src/webtransport.rs",
    "marbhttp-body/src/body.rs",
    "marbhttp-body/src/brotli.rs",
    "marbhttp-body/src/codec.rs",
    "marbhttp-body/src/digest.rs",
    "marbhttp-body/src/form.rs",
    "marbhttp-body/src/io.rs",
    "marbhttp-body/src/lib.rs",
    "marbhttp-body/src/multipart.rs",
    "marbhttp-body/src/ndjson.rs",
    "marbhttp-body/src/sse.rs",
    "marbhttp-body/src/transcode.rs",
    "marbhttp-body/src/zstd.rs",
    "marbhttp-body-secure/src/digest.rs",
    "marbhttp-body-secure/src/form.rs",
    "marbhttp-body-secure/src/lib.rs",
    "marbhttp-body-secure/src/multipart.rs",
    "marbhttp-body-secure/src/sse.rs",
    "marbhttp-body-secure/src/timeout.rs",
    "marbhttp-h2/src/conn/inbound.rs",
    "marbhttp-h2/src/conn/mod.rs",
    "marbhttp-h2/src/conn/outbound.rs",
    "marbhttp-h2/src/conn/settings.rs",
    "marbhttp-h2/src/frame.rs",
    "marbhttp-h2/src/h2c.rs",
    "marbhttp-h2/src/hpack/decode.rs",
    "marbhttp-h2/src/hpack/encode.rs",
    "marbhttp-h2/src/hpack/mod.rs",
    "marbhttp-h2/src/hpack/table.rs",
    "marbhttp-h2/src/lib.rs",
    "marbhttp-h2/src/lifecycle.rs",
    "marbhttp-h2/src/outbound.rs",
    "marbhttp-h2/src/sched.rs",
    "marbhttp-h2/src/tokio_async.rs",
    "marbhttp-h2/src/webtransport.rs",
    "marbhttp-h3/src/conn.rs",
    "marbhttp-h3/src/conn_state.rs",
    "marbhttp-h3/src/lib.rs",
    "marbhttp-h3/src/masque.rs",
    "marbhttp-h3/src/qlog.rs",
    "marbhttp-h3/src/qpack.rs",
    "marbhttp-h3/src/qpack_enc.rs",
    "marbhttp-h3/src/quic.rs",
    "marbhttp-h3/src/quinn_async.rs",
    "marbhttp-h3/src/transport.rs",
    "marbhttp-h3/src/webtransport.rs",
}

errors = []
ptr_cast_findings = []
unapproved_ptr_casts = []
audited_legacy_ptr_casts = 0
forbidden_attr_count = 0
inline_cfg_test_count = 0
panic_violation_count = 0
proof_shortcut_count = 0
invalid_rattle_contract_count = 0
files_scanned = 0
lib_src_scanned = 0
verification_files_scanned = 0
rattle_crates_checked = 0
kani_harnesses_audited = 0

# Self-check: ensure every hardcoded file path in guardrail allowlists/hot-lists exists on disk.
for tracked_path in sorted(
    hot_parser_files | set(audited_cold_panic_caps.keys()) | set(audited_legacy_ptr_cast_caps.keys())
):
    if not os.path.isfile(tracked_path):
        errors.append(f"stale-guardrail-path: scripts/verify_guardrails.sh references nonexistent file `{tracked_path}`")

def walk_rs(base_dir):
    for root, dirs, files in os.walk(base_dir):
        dirs[:] = sorted(d for d in dirs if d != "target")
        for fn in sorted(files):
            if fn.endswith(".rs"):
                yield os.path.join(root, fn)

# 1. Forbidden attributes across marbhttp-* and bench
roots = sorted(d for d in os.listdir(".") if (d.startswith("marbhttp-") or d == "bench") and os.path.isdir(d))
for r in roots:
    for path in walk_rs(r):
        files_scanned += 1
        rel = path.replace("\\", "/")
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                code = line.split("//", 1)[0]
                if forbidden_attr_re.search(code):
                    forbidden_attr_count += 1
                    errors.append(f"forbidden-attribute: {rel}:{lineno}: {line.strip()}")

# 2 & 3. Inline #[cfg(test)] and panic-freedom sweep across marbhttp-*/src/
for r in roots:
    if not r.startswith("marbhttp-"):
        continue
    src_root = os.path.join(r, "src")
    if not os.path.isdir(src_root):
        continue
    for path in walk_rs(src_root):
        lib_src_scanned += 1
        rel = path.replace("\\", "/")
        with open(path, "r", encoding="utf-8") as fh:
            file_lines = fh.readlines()
        ptr_vars = set()
        ptr_var_cast_re = None
        for lineno, line in enumerate(file_lines, 1):
            code = line.split("//", 1)[0]
            if fn_decl_re.match(code):
                ptr_vars.clear()
                ptr_var_cast_re = None
            new_ptrs = False
            for pm in raw_ptr_param_re.finditer(code):
                if pm.group(1) not in ptr_vars:
                    ptr_vars.add(pm.group(1))
                    new_ptrs = True
            for lm in raw_ptr_let_re.finditer(code):
                if lm.group(1) not in ptr_vars:
                    ptr_vars.add(lm.group(1))
                    new_ptrs = True
            if ".as_ptr()" in code or ".as_mut_ptr()" in code or ".cast::<" in code:
                tm = re.search(r'\blet\s*\(([^)]+)\)\s*=', code)
                if tm:
                    for ident in re.findall(r'\b([A-Za-z_][A-Za-z0-9_]*)\b', tm.group(1)):
                        if (ident == "ptr" or ident.endswith("ptr") or ident in ("hstart", "hcur", "hend")) and ident not in ptr_vars:
                            ptr_vars.add(ident)
                            new_ptrs = True
            if new_ptrs:
                ptr_var_cast_re = re.compile(
                    r'(?<![A-Za-z0-9_.\]])\b(?:'
                    + "|".join(re.escape(v) for v in sorted(ptr_vars))
                    + r')\b'
                    + ptr_chain
                    + r'\s*as\s+(?:usize|isize|u64|u32|u128)\b'
                )
            if inline_cfg_test_re.search(code):
                inline_cfg_test_count += 1
                errors.append(f"inline-cfg-test: {rel}:{lineno}: {line.strip()}")
            if ptr_to_int_re.search(code) or (ptr_var_cast_re is not None and ptr_var_cast_re.search(code)):
                finding = f"strict-provenance-ptr-cast: {rel}:{lineno}: {line.strip()}"
                ptr_cast_findings.append(finding)
                if strict_provenance_mode == "zero":
                    unapproved_ptr_casts.append(finding)
                elif rel in audited_legacy_ptr_cast_caps:
                    audited_legacy_ptr_cast_counts[rel] += 1
                    audited_legacy_ptr_casts += 1
                    if audited_legacy_ptr_cast_counts[rel] > audited_legacy_ptr_cast_caps[rel]:
                        unapproved_ptr_casts.append(
                            f"strict-provenance-cap-exceeded: {rel}:{lineno}: "
                            f"found {audited_legacy_ptr_cast_counts[rel]} > cap {audited_legacy_ptr_cast_caps[rel]}: {line.strip()}"
                        )
                else:
                    unapproved_ptr_casts.append(finding)
            if always_banned_panic_re.search(code):
                panic_violation_count += 1
                errors.append(f"banned-panic-op: {rel}:{lineno}: {line.strip()}")
            if cold_only_panic_re.search(code):
                if rel in hot_parser_files:
                    panic_violation_count += 1
                    errors.append(f"hot-path-panic-op: {rel}:{lineno}: {line.strip()}")
                elif rel not in audited_cold_panic_caps:
                    panic_violation_count += 1
                    errors.append(f"unaudited-panic-op: {rel}:{lineno}: {line.strip()}")
                else:
                    audited_cold_panic_counts[rel] += 1
                    if audited_cold_panic_counts[rel] > audited_cold_panic_caps[rel]:
                        panic_violation_count += 1
                        errors.append(
                            f"audited-panic-cap-exceeded: {rel}:{lineno}: "
                            f"found {audited_cold_panic_counts[rel]} > cap {audited_cold_panic_caps[rel]}: {line.strip()}"
                        )

# 4. Formal verification proof-shortcut & hole sweep across .antt, .rt, Bazel files, antt-project.json, and verification/ scripts
bazel_names = {"BUILD", "BUILD.bazel", "MODULE.bazel"}
skip_dirs = {".git", "target", "third_party"}
for root, dirs, files in os.walk("."):
    dirs[:] = sorted(
        d for d in dirs
        if d not in skip_dirs and not d.startswith("bazel-")
    )
    rel_root = os.path.relpath(root, ".").replace("\\", "/")
    if rel_root.startswith("bench/competitors_ext"):
        dirs[:] = []
        continue
    for fn in sorted(files):
        rel = os.path.join(rel_root, fn).replace("\\", "/") if rel_root != "." else fn
        is_formal_src = fn.endswith((".antt", ".rt", ".bzl")) or fn in bazel_names
        is_antt_cfg = fn == "antt-project.json"
        is_verif_script = rel.startswith("verification/") and fn.endswith(".sh")
        if not (is_formal_src or is_antt_cfg or is_verif_script):
            continue
        verification_files_scanned += 1
        full_path = os.path.join(root, fn)
        with open(full_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        for lineno, line in enumerate(text.splitlines(), 1):
            if proof_shortcut_re.search(line):
                proof_shortcut_count += 1
                errors.append(f"proof-shortcut: {rel}:{lineno}: {line.strip()}")
            elif is_antt_cfg and antt_project_axioms_re.search(line):
                proof_shortcut_count += 1
                errors.append(f"proof-shortcut-axioms-config: {rel}:{lineno}: {line.strip()}")
            if fn.endswith(".antt"):
                code_only = line.split("--", 1)[0]
                if antt_hole_re.search(code_only):
                    proof_shortcut_count += 1
                    errors.append(f"antt-open-hole: {rel}:{lineno}: {line.strip()}")
        if fn.endswith(".rt"):
            for m in rt_clause_re.finditer(text):
                clause_body = m.group(1)
                bad = rt_bad_clause_op_re.search(clause_body)
                if bad:
                    lineno = text.count("\n", 0, m.start()) + 1
                    invalid_rattle_contract_count += 1
                    errors.append(
                        f"rattle-invalid-contract-syntax: {rel}:{lineno}: "
                        f"found Rust operator `{bad.group(0)}` in AnTT clause `{m.group(0).strip()}`"
                    )

# 5. Staged Rattle crate Bazel, specs/Lib.antt, proofs/Invariants.antt & proofs/Lib.antt wiring sweep
rattle_root = "verification/rattle"
if os.path.isdir(rattle_root):
    root_build_path = os.path.join(rattle_root, "BUILD.bazel")
    root_build_text = ""
    if os.path.isfile(root_build_path):
        with open(root_build_path, "r", encoding="utf-8") as fh:
            root_build_text = fh.read()
    else:
        errors.append("rattle-missing-root-build: verification/rattle/BUILD.bazel not found")
    for entry in sorted(os.listdir(rattle_root)):
        crate_dir = os.path.join(rattle_root, entry)
        lib_rt = os.path.join(crate_dir, "src", "lib.rt")
        if not (os.path.isdir(crate_dir) and os.path.isfile(lib_rt)):
            continue
        rattle_crates_checked += 1
        crate_build = os.path.join(crate_dir, "BUILD.bazel")
        specs_lib = os.path.join(crate_dir, "specs", "Lib.antt")
        invariants_lib = os.path.join(crate_dir, "proofs", "Invariants.antt")
        proofs_lib = os.path.join(crate_dir, "proofs", "Lib.antt")
        if not os.path.isfile(crate_build):
            errors.append(f"rattle-missing-crate-build: {crate_build}")
        else:
            with open(crate_build, "r", encoding="utf-8") as fh:
                btext = fh.read()
            if "rattle_library(" not in btext:
                errors.append(f"rattle-missing-library-rule: {crate_build} does not declare rattle_library(...)")
        if not os.path.isfile(specs_lib):
            errors.append(f"rattle-missing-specs-lib: {specs_lib}")
        if not os.path.isfile(invariants_lib):
            errors.append(f"rattle-missing-invariants-lib: {invariants_lib}")
        if not os.path.isfile(proofs_lib):
            errors.append(f"rattle-missing-proofs-lib: {proofs_lib}")
        if f"//{entry}:{entry}" not in root_build_text:
            errors.append(
                f"rattle-unwired-crate: verification/rattle/BUILD.bazel does not reference //{entry}:{entry}"
            )

# 6. Rust symbol-citation drift sweep across verification/ (.antt and .rt)
rust_cite_re = re.compile(r'(marbhttp-[a-z0-9-]+/src/[A-Za-z0-9_./]+\.rs)(?:::([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*))?')
rust_file_cache = {}
citations_checked = 0

# Generalize declarative item-generating macro extraction so `def_native_mode_pair!`,
# `def_*!`, `define_*!`, `doc_*!`, `pub_*!`, `priv_*!`, `const_*!`, `impl_*!`,
# `delegate_*!`, `declare_*!`, and `framing_wrappers!` are all recognized without
# requiring manual allowlist updates for future macro-generated parser definitions.
macro_decl_re = re.compile(
    r'\b((?:def|define|doc|pub|priv|const|impl|delegate|declare)_[A-Za-z0-9_]*|framing_wrappers|conn_methods)!\s*([({\[] )'.replace(" ", "")
)
macro_close_delim = {"(": ")", "{": "}", "[": "]"}

def iter_macro_bodies(text):
    for m in macro_decl_re.finditer(text):
        name = m.group(1)
        open_ch = m.group(2)
        close_ch = macro_close_delim[open_ch]
        depth = 1
        i = m.end()
        n = len(text)
        in_str = False
        while i < n and depth > 0:
            ch = text[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "/" and i + 1 < n and text[i + 1] == "/":
                    nl = text.find("\n", i + 2)
                    i = n if nl == -1 else nl + 1
                    continue
                elif ch == open_ch:
                    depth += 1
                elif ch == close_ch:
                    depth -= 1
            i += 1
        yield name, text[m.end():i - 1 if depth == 0 else n]

def rust_file_has_symbol(rs_path, sym_leaf):
    text = rust_file_cache.get(rs_path)
    if text is None:
        with open(rs_path, "r", encoding="utf-8") as rfh:
            text = rfh.read()
        rust_file_cache[rs_path] = text
    esc = re.escape(sym_leaf)
    decl_pat = re.compile(
        r'\b(?:fn|struct|enum|trait|type|const|static|mod|macro_rules!)\s+' + esc + r'\b'
        r'|\bpub\s+use\b[^;]*\b' + esc + r'\b'
    )
    if decl_pat.search(text):
        return True
    pub_const_pat = re.compile(r'=>\s*' + esc + r'\s*:')
    getter_pat = re.compile(r'(?:^|[;\n])\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:fn\s+)?' + esc + r'\s*(?:<[^>]*>|\[[^\]]*\])?\s*\(')
    setter_pat = re.compile(r'(?:^|[,\n])\s*(?:#\[[^\]]*\]\s*)*' + esc + r'\s*\(')
    ident_pat = re.compile(r'\b' + esc + r'\b')
    for mname, body in iter_macro_bodies(text):
        if mname == "pub_consts":
            if pub_const_pat.search(body):
                return True
        elif mname in ("pub_getters", "priv_fns", "pub_fns"):
            if getter_pat.search(body):
                return True
        elif mname == "const_setters":
            if setter_pat.search(body):
                return True
        else:
            if ident_pat.search(body):
                return True
    return False

# Temporary symbol-rename aliases for symbols compacted in PR #1039 / PR #1045 / PR #1058 pending
# citation cleanup in verification/rattle/.
# Both old and new names resolve cleanly against the real replacement symbol.
migrated_symbol_aliases = {
    ("marbhttp-header-secure/src/known_header.rs", "KNOWN_PACKED_LEN"): "KNOWN_NAME_OFFSETS",
    ("marbhttp-header-secure/src/known_header.rs", "KNOWN_NAME_SPANS"): "KNOWN_NAME_OFFSETS",
    ("marbhttp-body/src/zstd.rs", "parse_fse_table_with_raw"): "parse_fse_table_into",
    ("marbhttp-h3/src/conn_state.rs", "WT_FC_DATA"): "wt_fc_err",
    ("marbhttp-h3/src/quinn_async.rs", "ingest_capsules"): "ingest_masque_capsules",
}

if os.path.isdir("verification"):
    for root, dirs, files in os.walk("verification"):
        dirs[:] = sorted(d for d in dirs if not d.startswith("bazel-"))
        for fn in sorted(files):
            if not fn.endswith((".antt", ".rt")):
                continue
            full_path = os.path.join(root, fn)
            rel = os.path.relpath(full_path, ".").replace("\\", "/")
            with open(full_path, "r", encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    for m in rust_cite_re.finditer(line):
                        rs_path, sym = m.group(1), m.group(2)
                        citations_checked += 1
                        if not os.path.isfile(rs_path):
                            errors.append(f"stale-rust-file-citation: {rel}:{lineno}: `{rs_path}` does not exist")
                            continue
                        if sym:
                            leaf = sym.split("::")[-1]
                            alias = migrated_symbol_aliases.get((rs_path, leaf))
                            if not rust_file_has_symbol(rs_path, leaf) and not (alias and rust_file_has_symbol(rs_path, alias)):
                                errors.append(
                                    f"stale-rust-symbol-citation: {rel}:{lineno}: `{rs_path}::{sym}` "
                                    f"(leaf `{leaf}`) not found in `{rs_path}`"
                                )

# 7. Static Kani harness wiring & proof-shortcut audit across workspace crates
kani_targets = [
    ("bench/src/kani_proofs.rs", "bench/src/lib.rs", True),
    ("marbhttp-header/src/kani_proofs.rs", "marbhttp-header/src/simd.rs", False),
]
seen_kani_files = {kf for kf, _, _ in kani_targets}
for r in roots:
    src_root = os.path.join(r, "src")
    if not os.path.isdir(src_root):
        continue
    for path in walk_rs(src_root):
        rel = path.replace("\\", "/")
        if rel in seen_kani_files:
            continue
        with open(path, "r", encoding="utf-8") as fh:
            if "kani::proof" in fh.read():
                seen_kani_files.add(rel)
                kani_targets.append((rel, None, False))
for kani_file, parent_mod_file, uses_macro in kani_targets:
    if not os.path.isfile(kani_file):
        errors.append(f"kani-missing-file: {kani_file} not found")
        continue
    if parent_mod_file is not None:
        if not os.path.isfile(parent_mod_file):
            errors.append(f"kani-missing-parent-module: {parent_mod_file} not found")
        else:
            with open(parent_mod_file, "r", encoding="utf-8") as fh:
                parent_text = fh.read()
            if not re.search(r'\b(?:pub\s+)?mod\s+kani_proofs\s*;', parent_text):
                errors.append(f"kani-unwired-module: {parent_mod_file} does not declare `mod kani_proofs;`")
    with open(kani_file, "r", encoding="utf-8") as fh:
        kani_text = fh.read()
    for lineno, line in enumerate(kani_text.splitlines(), 1):
        code = line.split("//", 1)[0]
        if kani_assume_false_re.search(code):
            errors.append(f"kani-proof-shortcut-assume-false: {kani_file}:{lineno}: {line.strip()}")
        if kani_assert_true_re.search(code):
            errors.append(f"kani-proof-shortcut-vacuous-assert: {kani_file}:{lineno}: {line.strip()}")
    for m in kani_empty_harness_re.finditer(kani_text):
        lineno = kani_text.count("\n", 0, m.start()) + 1
        errors.append(f"kani-empty-harness-stub: {kani_file}:{lineno}: {m.group(0).strip()}")
    for m in kani_empty_fn_re.finditer(kani_text):
        lineno = kani_text.count("\n", 0, m.start()) + 1
        errors.append(f"kani-empty-fn-stub: {kani_file}:{lineno}: empty #[kani::proof] function")
    harness_names = kani_harness_decl_re.findall(kani_text)
    proof_attr_count = len(kani_proof_attr_re.findall(kani_text))
    if uses_macro:
        file_harnesses = len(harness_names)
        if file_harnesses == 0 or proof_attr_count == 0:
            errors.append(
                f"kani-zero-harnesses: {kani_file} declares {file_harnesses} kani_harness!() "
                f"and {proof_attr_count} kani::proof attributes"
            )
    else:
        file_harnesses = proof_attr_count
        if file_harnesses == 0:
            errors.append(
                f"kani-zero-harnesses: {kani_file} declares 0 #[kani::proof] harnesses"
            )
    kani_harnesses_audited += file_harnesses

# 8. Standards documentation guardrail (ref/standards/): verify core docs exist,
# backticked source/test/fuzz/bench/script/verification/ref file references (including
# brace-expanded lists and `::symbol`-suffixed paths) resolve on disk, and cited
# `cargo test -p <crate> --test <target>` integration targets exist.
standards_docs_checked = 0
standards_refs_verified = 0
standards_symbols_verified = 0
standards_test_targets_verified = 0
standards_dir = "ref/standards"
if os.path.isdir(standards_dir):
    required_standards_docs = [
        "ref/standards/README.md",
        "ref/standards/certifications-and-security.md",
        "ref/standards/compliance-traceability.md",
        "ref/standards/perf-and-simd-tech.md",
        "ref/standards/test-suites-and-corpora.md",
    ]
    for req_doc in required_standards_docs:
        if not os.path.isfile(req_doc) or os.path.getsize(req_doc) == 0:
            errors.append(f"standards-doc-missing: required doc missing or empty: {req_doc}")
    standards_ref_re = re.compile(
        r'`((?:marbhttp-[a-z0-9-]+/(?:src|tests|fuzz)|bench|scripts|verification|ref)/[A-Za-z0-9_./-]+\.(?:rs|sh|py|c|rt|antt|md|toml|json))(?:::([A-Za-z0-9_:{} ,]+))?`'
    )
    standards_brace_re = re.compile(
        r'`((?:marbhttp-[a-z0-9-]+/(?:src|tests|fuzz)|bench|scripts|verification|ref)/[^`\s]*\{[^`]+\}[^`\s]*)`'
    )
    standards_test_dir_re = re.compile(
        r'`((?:marbhttp-[a-z0-9-]+|bench)/tests/(?:[A-Za-z0-9_./-]+/)?)`'
    )
    cargo_test_cmd_re = re.compile(r'cargo\s+test\b[^\n`;&|]*')
    cargo_pkg_re = re.compile(r'(?:-p|--package)\s+([A-Za-z0-9_-]+)')
    cargo_test_target_re = re.compile(r'--test\s+([A-Za-z0-9_-]+)')

    def is_test_path(p):
        return "/tests/" in p or p.endswith("/tests/") or "/fuzz/" in p

    def verify_standards_rust_symbols(doc_path, rs_path, sym_spec):
        global standards_symbols_verified
        if not (rs_path.endswith(".rs") and os.path.isfile(rs_path) and sym_spec):
            return
        spec = sym_spec.strip()
        if spec.startswith("{") and spec.endswith("}"):
            sym_list = [s.strip() for s in spec[1:-1].split(",") if s.strip()]
        else:
            sym_list = [spec]
        for sym in sym_list:
            leaf = sym.split("::")[-1].strip()
            if not leaf or not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', leaf):
                continue
            standards_symbols_verified += 1
            if not rust_file_has_symbol(rs_path, leaf):
                errors.append(
                    f"standards-doc-stale-rust-symbol: {doc_path} cites `{rs_path}::{sym}` "
                    f"(leaf `{leaf}`) not found in `{rs_path}`"
                )

    for fname in sorted(os.listdir(standards_dir)):
        if not fname.endswith(".md"):
            continue
        doc_path = os.path.join(standards_dir, fname)
        standards_docs_checked += 1
        with open(doc_path, "r", encoding="utf-8") as fh:
            doc_text = fh.read()
        for m in standards_ref_re.finditer(doc_text):
            ref_path, sym_spec = m.group(1), m.group(2)
            standards_refs_verified += 1
            if is_test_path(ref_path):
                standards_test_targets_verified += 1
            if not os.path.exists(ref_path):
                errors.append(f"standards-doc-dead-ref: {doc_path} references missing path `{ref_path}`")
            elif sym_spec:
                verify_standards_rust_symbols(doc_path, ref_path, sym_spec)
        for m in standards_brace_re.finditer(doc_text):
            raw_ref = m.group(1)
            bm = re.match(r'^([^{]*)\{([^}]+)\}(.*)$', raw_ref)
            if not bm:
                continue
            pre, mid, suf = bm.group(1), bm.group(2), bm.group(3)
            if pre.endswith("::"):
                file_part = pre[:-2]
                standards_refs_verified += 1
                if is_test_path(file_part):
                    standards_test_targets_verified += 1
                if not os.path.exists(file_part):
                    errors.append(f"standards-doc-dead-ref: {doc_path} references missing path `{file_part}`")
                else:
                    verify_standards_rust_symbols(doc_path, file_part, "{" + mid + "}")
                continue
            for item in (part.strip() for part in mid.split(",")):
                if not item:
                    continue
                expanded = pre + item + suf
                standards_refs_verified += 1
                if is_test_path(expanded):
                    standards_test_targets_verified += 1
                if not os.path.exists(expanded):
                    errors.append(
                        f"standards-doc-dead-ref: {doc_path} references missing path `{expanded}` (from `{raw_ref}`)"
                    )
        for m in standards_test_dir_re.finditer(doc_text):
            tdir = m.group(1)
            standards_refs_verified += 1
            standards_test_targets_verified += 1
            if not os.path.isdir(tdir):
                errors.append(f"standards-doc-dead-test-dir: {doc_path} references missing test dir `{tdir}`")
        for m in cargo_test_cmd_re.finditer(doc_text):
            cmd_seg = m.group(0)
            pkg_m = cargo_pkg_re.search(cmd_seg)
            if not pkg_m:
                continue
            pkg = pkg_m.group(1)
            for tm in cargo_test_target_re.finditer(cmd_seg):
                target_name = tm.group(1)
                target_rs = os.path.join(pkg, "tests", f"{target_name}.rs")
                target_main = os.path.join(pkg, "tests", target_name, "main.rs")
                standards_test_targets_verified += 1
                if not (os.path.isfile(target_rs) or os.path.isfile(target_main)):
                    errors.append(
                        f"standards-doc-dead-test-target: {doc_path} cites `-p {pkg} --test {target_name}` "
                        f"but neither `{target_rs}` nor `{target_main}` exists"
                    )

# 8b. Official corpora synchronization check (fetch_official_corpora.sh vs rfc_conformance.rs)
corpora_synced_count = 0
fetch_script_path = "bench/verify/fetch_official_corpora.sh"
rfc_conf_path = "bench/src/bin/rfc_conformance.rs"
if os.path.isfile(fetch_script_path) and os.path.isfile(rfc_conf_path):
    with open(fetch_script_path, "r", encoding="utf-8") as fh:
        fetch_text = fh.read()
    with open(rfc_conf_path, "r", encoding="utf-8") as fh:
        rfc_text = fh.read()
    fetched_raw = re.findall(r'^\s*fetch_(?:git_repo|file)\s+"([^"]+)"', fetch_text, re.MULTILINE)
    fetched_raw.extend(re.findall(r'^\s*"([a-z0-9-]+)\|[^"]+"', fetch_text, re.MULTILINE))
    fetched_suites = set()
    for name in fetched_raw:
        if name == "wpt-urltestdata":
            fetched_suites.add("wpt-url")
        elif name == "wpt-cookies-cors":
            fetched_suites.add("wpt-cookies")
            fetched_suites.add("wpt-cors")
        else:
            fetched_suites.add(name)
    m_official = re.search(r'fn\s+run_official_corpora\b.*?\n\}', rfc_text, re.DOTALL)
    consumed_suites = set()
    if m_official:
        consumed_suites = set(re.findall(r'\("([a-z0-9-]+)",\s*(?:dir\.join|wpt_)', m_official.group(0)))
    if not fetched_suites or not consumed_suites:
        errors.append("corpora-sync-parse-error: unable to extract corpora lists from fetch_official_corpora.sh or rfc_conformance.rs")
    else:
        only_fetched = sorted(fetched_suites - consumed_suites)
        only_consumed = sorted(consumed_suites - fetched_suites)
        if only_fetched:
            errors.append(f"corpora-sync-drift: fetched in fetch_official_corpora.sh but unused in rfc_conformance.rs: {only_fetched}")
        if only_consumed:
            errors.append(f"corpora-sync-drift: expected in rfc_conformance.rs but missing from fetch_official_corpora.sh: {only_consumed}")
        corpora_synced_count = len(fetched_suites & consumed_suites)

# 8c. Root TECH_AND_STANDARDS.md inventory guardrail (existence, <=220 char lines, valid backticked repo paths,
# unambiguous Used/Not Used table statuses, and referenced Rust symbol existence)
tech_standards_path = "TECH_AND_STANDARDS.md"
tech_standards_refs_verified = 0
tech_standards_symbols_verified = 0
tech_standards_long_lines = 0
tech_lines = []
if not os.path.isfile(tech_standards_path) or os.path.getsize(tech_standards_path) == 0:
    errors.append("tech-standards-missing: root TECH_AND_STANDARDS.md is missing or empty")
else:
    tech_repo_path_re = re.compile(
        r'`((?:(?:marbhttp-[a-z0-9-]+|bench|scripts|verification|ref|fuzz|\.githooks|\.github)/[^`\s]+|Cargo\.toml|Cargo\.lock|README\.md|TECH_AND_STANDARDS\.md|rustfmt\.toml))(?:\s[^`]*)?`'
    )
    tech_rs_paren_re = re.compile(
        r'`((?:marbhttp-[a-z0-9-]+|bench|fuzz)/[^`\s]*\.rs(?:\}|[^`\s]*))`\s*\(([^)]+)\)'
    )
    tech_sym_tok_re = re.compile(r'`([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)`')

    def expand_brace_paths(raw_ref):
        bm = re.match(r'^([^{]*)\{([^}]+)\}(.*)$', raw_ref)
        if not bm:
            return [raw_ref]
        pre, mid, suf = bm.group(1), bm.group(2), bm.group(3)
        return [pre + part.strip() + suf for part in mid.split(",") if part.strip() and "*" not in part]

    def looks_like_rust_symbol(tok):
        leaf = tok.split("::")[-1]
        if leaf in ("httpbin_mh", "no_std", "x86_64"):
            return False
        if re.match(r'^[A-Z][a-z0-9]+[A-Za-z0-9_]*$', leaf):
            return True
        if re.match(r'^[A-Z][A-Z0-9]*_[A-Z0-9_]+$', leaf):
            return True
        if re.match(r'^[a-z][a-z0-9]*_[a-z0-9_]+$', leaf):
            return True
        return False

    with open(tech_standards_path, "r", encoding="utf-8") as fh:
        tech_lines = fh.read().splitlines()
    for lineno, line in enumerate(tech_lines, 1):
        if len(line) > 220:
            tech_standards_long_lines += 1
            errors.append(f"tech-standards-line-too-long: {tech_standards_path}:{lineno}: line length {len(line)} > 220")
        if line.startswith("|") and not line.startswith("|---") and "| Status |" not in line:
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cols) >= 3:
                status_col = cols[2] if (len(cols) == 4 and re.match(r'^\d+[a-z]?$', cols[0])) else cols[1]
                if status_col not in ("**Used**", "**Not Used**"):
                    errors.append(
                        f"tech-standards-invalid-status: {tech_standards_path}:{lineno}: "
                        f"expected **Used** or **Not Used**, got `{status_col}`"
                    )
        for m in tech_repo_path_re.finditer(line):
            raw_ref = m.group(1)
            if "*" in raw_ref:
                continue
            sym_spec = None
            if "::" in raw_ref:
                raw_ref, sym_spec = raw_ref.split("::", 1)
            for expanded in expand_brace_paths(raw_ref):
                tech_standards_refs_verified += 1
                if not os.path.exists(expanded):
                    errors.append(
                        f"tech-standards-dead-ref: {tech_standards_path}:{lineno}: missing path `{expanded}` (from `{m.group(1)}`)"
                    )
                elif sym_spec and expanded.endswith(".rs"):
                    leaf = sym_spec.split("::")[-1].strip()
                    if leaf and re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', leaf):
                        tech_standards_symbols_verified += 1
                        if not rust_file_has_symbol(expanded, leaf):
                            errors.append(
                                f"tech-standards-stale-rust-symbol: {tech_standards_path}:{lineno}: "
                                f"`{expanded}::{sym_spec}` (leaf `{leaf}`) not found in `{expanded}`"
                            )
        for m in tech_rs_paren_re.finditer(line):
            rs_candidates = [p for p in expand_brace_paths(m.group(1)) if p.endswith(".rs") and os.path.isfile(p)]
            if not rs_candidates:
                continue
            for sm in tech_sym_tok_re.finditer(m.group(2)):
                tok = sm.group(1)
                if not looks_like_rust_symbol(tok):
                    continue
                leaf = tok.split("::")[-1]
                tech_standards_symbols_verified += 1
                if not any(rust_file_has_symbol(rp, leaf) for rp in rs_candidates):
                    errors.append(
                        f"tech-standards-stale-rust-symbol: {tech_standards_path}:{lineno}: "
                        f"symbol `{tok}` (leaf `{leaf}`) not found in {rs_candidates}"
                    )

# 9. aarch64 cfg(target_arch = "aarch64") syntax & safety invariant sweep across marbhttp-header/src/
aarch64_cfg_blocks_checked = 0
aarch64_neon_fns_checked = 0
aarch64_cfg_re = re.compile(r'#\[cfg\([^]]*target_arch\s*=\s*"aarch64"[^]]*\)\]')
aarch64_neon_attr_re = re.compile(r'#\[target_feature\(\s*enable\s*=\s*"neon"\s*\)\]')
transmute_re = re.compile(r'\btransmute\b')
header_src_dir = "marbhttp-header/src"
if os.path.isdir(header_src_dir):
    for path in walk_rs(header_src_dir):
        rel = path.replace("\\", "/")
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        for idx, line in enumerate(lines):
            code = line.split("//", 1)[0]
            if aarch64_cfg_re.search(code):
                aarch64_cfg_blocks_checked += 1
                if code.count("(") != code.count(")"):
                    errors.append(f"aarch64-cfg-unbalanced-parens: {rel}:{idx + 1}: {line.strip()}")
            if aarch64_neon_attr_re.search(code):
                aarch64_neon_fns_checked += 1
                if code.strip().startswith("#[target_feature("):
                    # Look ahead past attributes/blank lines: if a `fn` declaration follows, it must be `unsafe fn`
                    look = idx + 1
                    while look < len(lines) and look <= idx + 10:
                        lcode = lines[look].split("//", 1)[0].strip()
                        if not lcode or lcode.startswith("#["):
                            look += 1
                            continue
                        if re.search(r'\bfn\b', lcode) and not re.search(r'\bunsafe\s+fn\b', lcode):
                            errors.append(
                                f"aarch64-neon-non-unsafe-fn: {rel}:{look + 1}: "
                                f"#[target_feature(enable = \"neon\")] must annotate an `unsafe fn`: {lcode}"
                            )
                        break
            if aarch64_cfg_re.search(code):
                # Scan the following item block (brace-delimited or statement) for transmute/unbalanced braces
                depth = 0
                saw_brace = False
                scan = idx + 1
                while scan < len(lines):
                    scode = lines[scan].split("//", 1)[0]
                    if transmute_re.search(scode):
                        errors.append(f"aarch64-cfg-transmute: {rel}:{scan + 1}: {lines[scan].strip()}")
                    opens = scode.count("{")
                    closes = scode.count("}")
                    if opens > 0:
                        saw_brace = True
                    depth += opens - closes
                    if saw_brace and depth == 0:
                        break
                    if not saw_brace and ";" in scode and not scode.strip().startswith("#["):
                        break
                    scan += 1
                if saw_brace and depth != 0:
                    errors.append(f"aarch64-cfg-unbalanced-braces: {rel}:{idx + 1}: unbalanced braces in aarch64 item")
if aarch64_cfg_blocks_checked == 0:
    errors.append("aarch64-cfg-missing: expected at least one #[cfg(...target_arch = \"aarch64\"...)] block in marbhttp-header/src/")

# 10. Static per-domain Rattle coverage tracker & non-regression baseline ratchets
rattle_domain_specs = [
    (
        "zstd_brotli_deflate",
        [
            "marbhttp-body/src/zstd.rs",
            "marbhttp-body/src/brotli.rs",
            "marbhttp-body/src/codec.rs",
            "marbhttp-body/src/lib.rs",
            "marbhttp-body/src/transcode.rs",
            "marbhttp-header-secure/src/compression_dict.rs",
            "marbhttp-header-secure/src/codec.rs",
        ],
        ["body_codecs_lz77_contracts", "body_decompression_contracts"],
        15400,
        238,
    ),
    (
        "uri_range",
        [
            "marbhttp-header-secure/src/uri.rs",
            "marbhttp-header-secure/src/range.rs",
            "marbhttp-header-secure/src/origin.rs",
            "marbhttp-header-secure/src/redirect.rs",
            "marbhttp-header-secure/src/link.rs",
            "marbhttp-header/src/simd/uri_range.rs",
        ],
        ["uri_range_contracts"],
        4200,
        68,
    ),
    (
        "qpack_hpack_huffman",
        [
            "marbhttp-h3/src/qpack.rs",
            "marbhttp-h3/src/qpack_enc.rs",
            "marbhttp-h2/src/hpack/mod.rs",
            "marbhttp-h2/src/hpack/decode.rs",
            "marbhttp-h2/src/hpack/encode.rs",
            "marbhttp-h2/src/hpack/table.rs",
            "marbhttp-header-secure/src/huffman.rs",
        ],
        ["header_compression_contracts"],
        8050,
        130,
    ),
    (
        "quic_h3",
        [
            "marbhttp-h3/src/quic.rs",
            "marbhttp-h3/src/conn.rs",
            "marbhttp-h3/src/conn_state.rs",
            "marbhttp-h3/src/lib.rs",
            "marbhttp-h3/src/masque.rs",
            "marbhttp-h3/src/qlog.rs",
            "marbhttp-h3/src/quinn_async.rs",
            "marbhttp-h3/src/transport.rs",
            "marbhttp-h3/src/webtransport.rs",
            "marbhttp-header-secure/src/altsvc.rs",
            "marbhttp-header-secure/src/early_data.rs",
            "marbhttp-header-secure/src/masque_ip.rs",
            "marbhttp-header-secure/src/ohttp.rs",
            "marbhttp-header-secure/src/webtransport.rs",
        ],
        ["h3_transport_quic_contracts", "http3_quic_contracts"],
        11800,
        171,
    ),
    (
        "multipart",
        [
            "marbhttp-body/src/multipart.rs",
            "marbhttp-body-secure/src/multipart.rs",
            "marbhttp-body/src/form.rs",
            "marbhttp-body-secure/src/form.rs",
            "marbhttp-header-secure/src/content_disposition.rs",
        ],
        ["multipart_contracts"],
        5100,
        80,
    ),
    (
        "cookie_auth_http_sig",
        [
            "marbhttp-header-secure/src/cookie.rs",
            "marbhttp-header-secure/src/auth.rs",
            "marbhttp-header-secure/src/binary_http.rs",
            "marbhttp-header-secure/src/arena.rs",
            "marbhttp-header-secure/src/base64.rs",
            "marbhttp-header-secure/src/browser_sec.rs",
            "marbhttp-header-secure/src/client_cert.rs",
            "marbhttp-header-secure/src/cors.rs",
            "marbhttp-header-secure/src/csp.rs",
            "marbhttp-header-secure/src/hsts.rs",
            "marbhttp-header-secure/src/http_sig.rs",
            "marbhttp-header-secure/src/sig_crypto.rs",
        ],
        ["cookie_binary_http_arena_contracts", "header_secure_auth_sig_contracts"],
        8500,
        127,
    ),
    (
        "chunked_http1_http2",
        [
            "marbhttp-header/src/lib.rs",
            "marbhttp-header/src/cache.rs",
            "marbhttp-header/src/kani_proofs.rs",
            "marbhttp-header/src/lazy.rs",
            "marbhttp-header/src/media.rs",
            "marbhttp-header/src/scalar.rs",
            "marbhttp-header/src/simd.rs",
            "marbhttp-header/src/simd/avx2.rs",
            "marbhttp-header/src/simd/avx512.rs",
            "marbhttp-header/src/simd/dispatch.rs",
            "marbhttp-header/src/simd/lazy_scan.rs",
            "marbhttp-header/src/simd/neon.rs",
            "marbhttp-header/src/simd/sse.rs",
            "marbhttp-header/src/span.rs",
            "marbhttp-header-secure/src/lib.rs",
            "marbhttp-header-secure/src/baggage.rs",
            "marbhttp-header-secure/src/cache.rs",
            "marbhttp-header-secure/src/cdn_cache.rs",
            "marbhttp-header-secure/src/cond.rs",
            "marbhttp-header-secure/src/digest.rs",
            "marbhttp-header-secure/src/extensions.rs",
            "marbhttp-header-secure/src/forwarded.rs",
            "marbhttp-header-secure/src/head.rs",
            "marbhttp-header-secure/src/header_map.rs",
            "marbhttp-header-secure/src/http1_encode.rs",
            "marbhttp-header-secure/src/known_header.rs",
            "marbhttp-header-secure/src/media.rs",
            "marbhttp-header-secure/src/pool.rs",
            "marbhttp-header-secure/src/priority.rs",
            "marbhttp-header-secure/src/proto_shared.rs",
            "marbhttp-header-secure/src/proxy_status.rs",
            "marbhttp-header-secure/src/server_timing.rs",
            "marbhttp-header-secure/src/sink.rs",
            "marbhttp-header-secure/src/trace_context.rs",
            "marbhttp-header-secure/src/trailer_allowlist.rs",
            "marbhttp-header-secure/src/transcode.rs",
            "marbhttp-header-secure/src/typed.rs",
            "marbhttp-header-secure/src/types.rs",
            "marbhttp-header-secure/src/validate.rs",
            "marbhttp-header-secure/src/websocket.rs",
            "marbhttp-h2/src/lib.rs",
            "marbhttp-h2/src/frame.rs",
            "marbhttp-h2/src/h2c.rs",
            "marbhttp-h2/src/lifecycle.rs",
            "marbhttp-h2/src/outbound.rs",
            "marbhttp-h2/src/sched.rs",
            "marbhttp-h2/src/tokio_async.rs",
            "marbhttp-h2/src/webtransport.rs",
            "marbhttp-h2/src/conn/mod.rs",
            "marbhttp-h2/src/conn/inbound.rs",
            "marbhttp-h2/src/conn/outbound.rs",
            "marbhttp-h2/src/conn/settings.rs",
            "marbhttp-body/src/body.rs",
            "marbhttp-body/src/digest.rs",
            "marbhttp-body/src/io.rs",
            "marbhttp-body/src/ndjson.rs",
            "marbhttp-body/src/sse.rs",
            "marbhttp-body-secure/src/lib.rs",
            "marbhttp-body-secure/src/digest.rs",
            "marbhttp-body-secure/src/sse.rs",
            "marbhttp-body-secure/src/timeout.rs",
        ],
        [
            "anti_smuggling_contracts",
            "chunked_body_contracts",
            "digest_timeout_streaming_contracts",
            "header_contracts",
            "http1_framing_contracts",
            "http2_contracts",
            "http2_h3_wave92_contracts",
            "simd_header_contracts",
            "web_security_cache_contracts",
        ],
        32900,
        456,
    ),
]

rt_fn_decl_re = re.compile(r'^\s*(?:pub\s+)?fn\s+[A-Za-z0-9_]+\s*\(')
rt_slice_param_re = re.compile(r'&(?:mut\s+)?\[')
rt_loop_kw_re = re.compile(r'\b(?:while|for|loop)\b')

def measure_rattle_crate(rt_path):
    with open(rt_path, "r", encoding="utf-8") as rfh:
        lines = rfh.readlines()
    total_kernels = 0
    slice_loop_kernels = 0
    fn_loc = 0
    idx = 0
    n = len(lines)
    while idx < n:
        if rt_fn_decl_re.match(lines[idx]):
            total_kernels += 1
            start = idx
            depth = 0
            saw_open = False
            sig_lines = []
            body_lines = []
            j = idx
            while j < n:
                code = lines[j].split("//", 1)[0]
                if not saw_open:
                    sig_lines.append(code)
                else:
                    body_lines.append(code)
                opens = code.count("{")
                closes = code.count("}")
                if not saw_open:
                    stripped = code.strip()
                    if stripped.startswith(("requires", "ensures")):
                        cdepth = opens - closes
                        while cdepth > 0 and j + 1 < n:
                            j += 1
                            c2 = lines[j].split("//", 1)[0]
                            cdepth += c2.count("{") - c2.count("}")
                        j += 1
                        continue
                    if opens > 0:
                        saw_open = True
                        depth = opens - closes
                        if depth == 0:
                            break
                else:
                    depth += opens - closes
                    if depth <= 0:
                        break
                j += 1
            fn_loc += (j - start + 1)
            if rt_slice_param_re.search(" ".join(sig_lines)) and rt_loop_kw_re.search(" ".join(body_lines)):
                slice_loop_kernels += 1
            idx = j + 1
        else:
            idx += 1
    return fn_loc, total_kernels, slice_loop_kernels

def count_rust_code_loc(rs_paths):
    total = 0
    for rp in rs_paths:
        if not os.path.isfile(rp):
            errors.append(f"rattle-coverage-missing-rust-src: `{rp}` does not exist")
            continue
        with open(rp, "r", encoding="utf-8") as rfh:
            total += sum(1 for ln in rfh if ln.strip() and not ln.strip().startswith("//"))
    return total

rattle_domain_coverage = {}
rattle_total_rust_loc = 0
rattle_total_fn_loc = 0
rattle_total_kernels = 0
rattle_total_slice_loop = 0
mapped_rattle_crates = set()
mapped_rust_src_files = set()
if os.path.isdir(rattle_root):
    for dname, rs_paths, crate_names, min_fn_loc, min_slice_loop in rattle_domain_specs:
        for rp in rs_paths:
            if rp in mapped_rust_src_files:
                errors.append(f"rattle-coverage-duplicate-rust-src: `{rp}` is mapped to multiple domains")
            mapped_rust_src_files.add(rp)
        d_rust_loc = count_rust_code_loc(rs_paths)
        d_fn_loc = 0
        d_kernels = 0
        d_slice_loop = 0
        for cname in crate_names:
            mapped_rattle_crates.add(cname)
            rt_file = os.path.join(rattle_root, cname, "src", "lib.rt")
            if not os.path.isfile(rt_file):
                errors.append(f"rattle-coverage-missing-crate: `{rt_file}` not found for domain `{dname}`")
                continue
            fl, tk, sl = measure_rattle_crate(rt_file)
            d_fn_loc += fl
            d_kernels += tk
            d_slice_loop += sl
        d_pct = round((100.0 * d_fn_loc / d_rust_loc), 2) if d_rust_loc else 0.0
        rattle_domain_coverage[dname] = {
            "rust_loc": d_rust_loc,
            "rattle_fn_loc": d_fn_loc,
            "coverage_pct": d_pct,
            "total_kernels": d_kernels,
            "slice_and_loop_kernels": d_slice_loop,
            "min_fn_loc_ratchet": min_fn_loc,
            "min_slice_and_loop_ratchet": min_slice_loop,
            "crates": crate_names,
        }
        rattle_total_rust_loc += d_rust_loc
        rattle_total_fn_loc += d_fn_loc
        rattle_total_kernels += d_kernels
        rattle_total_slice_loop += d_slice_loop
        if d_fn_loc < min_fn_loc:
            errors.append(
                f"rattle-coverage-fn-loc-regression: domain `{dname}` rattle_fn_loc={d_fn_loc} < baseline {min_fn_loc}"
            )
        if d_slice_loop < min_slice_loop:
            errors.append(
                f"rattle-coverage-slice-loop-regression: domain `{dname}` slice_and_loop_kernels={d_slice_loop} < baseline {min_slice_loop}"
            )
    for entry in sorted(os.listdir(rattle_root)):
        if os.path.isfile(os.path.join(rattle_root, entry, "src", "lib.rt")) and entry not in mapped_rattle_crates:
            errors.append(
                f"rattle-coverage-unmapped-crate: `{entry}` is not mapped to any domain in scripts/verify_guardrails.sh"
            )
    for crate_dir in sorted(os.listdir(".")):
        src_root = os.path.join(crate_dir, "src")
        if not crate_dir.startswith("marbhttp-") or not os.path.isdir(src_root):
            continue
        for root, dirs, files in os.walk(src_root):
            dirs.sort()
            for fname in sorted(files):
                if not fname.endswith(".rs"):
                    continue
                rel = os.path.relpath(os.path.join(root, fname), ".").replace(os.sep, "/")
                if rel not in mapped_rust_src_files:
                    errors.append(
                        f"rattle-coverage-unmapped-rust-src: `{rel}` is not mapped to any domain in scripts/verify_guardrails.sh"
                    )

rattle_antt_specs = 0
rattle_unique_kernels = 0
rattle_mut_slice_kernels = 0
rattle_dedup_exec_loc = 0
if os.path.isdir(rattle_root):
    antt_spec_re = re.compile(r'^\s*abbrev\s+pub\s+')
    for entry in sorted(os.listdir(rattle_root)):
        specs_file = os.path.join(rattle_root, entry, "specs", "Lib.antt")
        if os.path.isfile(specs_file):
            with open(specs_file, "r", encoding="utf-8") as sfh:
                rattle_antt_specs += sum(1 for ln in sfh if antt_spec_re.match(ln))
    if rattle_antt_specs < 2850:
        errors.append(
            f"rattle-antt-specs-regression: rattle_antt_specs={rattle_antt_specs} < PR #1065 baseline 2850"
        )
    if rattle_total_kernels < 2680:
        errors.append(
            f"rattle-total-kernels-regression: rattle_total_kernels={rattle_total_kernels} < PR #1065 baseline 2680"
        )
    if citations_checked < 4350:
        errors.append(
            f"rattle-citations-regression: citations_checked={citations_checked} < PR #1065 baseline 4350"
        )
    stage2_script = os.path.join(rattle_root, "verify_stage2.py")
    if os.path.isfile(stage2_script):
        stage2_proc = subprocess.run(
            [sys.executable, "-B", stage2_script],
            capture_output=True,
            text=True,
            check=False,
        )
        if stage2_proc.returncode != 0:
            err_tail = (stage2_proc.stderr or stage2_proc.stdout).strip().splitlines()
            err_msg = err_tail[-1] if err_tail else f"exit code {stage2_proc.returncode}"
            errors.append(
                f"rattle-stage2-verify-failed: verify_stage2.py exited {stage2_proc.returncode}: {err_msg}"
            )
        stage2_metrics_re = re.compile(
            r"Stage 2 metrics:.*?\bunique=(\d+)\b.*?\bmut_slice=(\d+)\b.*?\bdedup_exec=(\d+)/(\d+)\b"
        )
        stage2_match = stage2_metrics_re.search(stage2_proc.stdout)
        if not stage2_match:
            errors.append(
                "rattle-stage2-metrics-parse-error: unable to parse unique/mut_slice/dedup_exec from verify_stage2.py"
            )
        else:
            rattle_unique_kernels = int(stage2_match.group(1))
            rattle_mut_slice_kernels = int(stage2_match.group(2))
            rattle_dedup_exec_loc = int(stage2_match.group(3))
            if rattle_unique_kernels < 2150:
                errors.append(
                    f"rattle-unique-kernels-regression: unique_kernels={rattle_unique_kernels} < PR #1065 baseline 2150"
                )
            if rattle_mut_slice_kernels < 200:
                errors.append(
                    f"rattle-mut-slice-regression: mut_slice={rattle_mut_slice_kernels} < PR #1065 baseline 200"
                )
            if rattle_dedup_exec_loc < 61000:
                errors.append(
                    f"rattle-dedup-exec-regression: dedup_exec={rattle_dedup_exec_loc} < PR #1065 baseline 61000"
                )
        stage2_domain_re = re.compile(
            r"^\s*\[domain\]\s+([a-z0-9_]+)\b.*?\bdedup_exec=\s*(\d+)\s*\(\s*([0-9]+(?:\.[0-9]+)?)%\s+Rust\)",
            re.MULTILINE,
        )
        stage2_domains = {
            m.group(1): (int(m.group(2)), float(m.group(3)))
            for m in stage2_domain_re.finditer(stage2_proc.stdout)
        }
        for dname in rattle_domain_coverage:
            if dname not in stage2_domains:
                errors.append(
                    f"rattle-domain-dedup-missing: domain `{dname}` missing from verify_stage2.py output"
                )
                continue
            d_dedup_loc, d_dedup_pct = stage2_domains[dname]
            rattle_domain_coverage[dname]["dedup_exec_loc"] = d_dedup_loc
            rattle_domain_coverage[dname]["dedup_exec_pct"] = d_dedup_pct
            rattle_domain_coverage[dname]["min_dedup_exec_pct_ratchet"] = 50.0
            if d_dedup_pct < 50.0:
                errors.append(
                    f"rattle-domain-dedup-exec-regression: domain `{dname}` dedup_exec_pct={d_dedup_pct:.1f}% < PR #1065 floor 50.0%"
                )

# 10b. Live key counts & table status drift checks for TECH_AND_STANDARDS.md
if tech_lines:
    tech_text = "\n".join(tech_lines)

    def find_tech_row(prefix):
        for ln in tech_lines:
            if ln.startswith(prefix):
                return ln
        return None

    fuzz_targets_count = 0
    for fdir in ("fuzz/fuzz_targets", "marbhttp-header/fuzz/fuzz_targets"):
        if os.path.isdir(fdir):
            fuzz_targets_count += sum(1 for fn in os.listdir(fdir) if fn.endswith(".rs"))
    fuzz_seeds_count = 0
    if os.path.isdir("fuzz/corpus"):
        for _, _, fns in os.walk("fuzz/corpus"):
            fuzz_seeds_count += len(fns)
    rattle_diff_tests_count = 0
    if os.path.isfile("bench/tests/rattle_differential.rs"):
        with open("bench/tests/rattle_differential.rs", "r", encoding="utf-8") as rfh:
            rattle_diff_tests_count = len(re.findall(r'#\[test\]', rfh.read()))

    row_rattle = find_tech_row("| Stage 2 Rattle + Bazel")
    if row_rattle:
        for label, val in (
            ("crates", f"`{rattle_crates_checked}`"),
            ("specs", f"`{rattle_antt_specs:,}`"),
            ("kernels", f"`{rattle_total_kernels:,}`"),
        ):
            if val not in row_rattle:
                errors.append(f"tech-standards-count-drift: Stage 2 Rattle row missing live {label} count {val}")
    row_kani = find_tech_row("| Kani Rust Verifier")
    if row_kani and f"`{kani_harnesses_audited}`" not in row_kani:
        errors.append(
            f"tech-standards-count-drift: Kani row missing live harness total `{kani_harnesses_audited}`"
        )
    row_fuzz = find_tech_row("| `libFuzzer` / `cargo-fuzz`")
    if row_fuzz:
        if f"`{fuzz_targets_count}` total" not in row_fuzz:
            errors.append(
                f"tech-standards-count-drift: libFuzzer row missing live target total `{fuzz_targets_count}` total"
            )
        if f"`{fuzz_seeds_count}` seeds" not in row_fuzz:
            errors.append(
                f"tech-standards-count-drift: libFuzzer row missing live seed count `{fuzz_seeds_count}` seeds"
            )
    row_rdiff = find_tech_row("| `rattle_differential`")
    if row_rdiff:
        if f"`{rattle_diff_tests_count}/{rattle_diff_tests_count}`" not in row_rdiff:
            errors.append(
                f"tech-standards-count-drift: rattle_differential row missing live test count `{rattle_diff_tests_count}/{rattle_diff_tests_count}`"
            )
        if f"`{rattle_total_kernels:,}` kernels" not in row_rdiff:
            errors.append(
                f"tech-standards-count-drift: rattle_differential row missing live kernel count `{rattle_total_kernels:,}` kernels"
            )
    row_rfc = find_tech_row("| `rfc_conformance`")
    if row_rfc and f"`{corpora_synced_count}` corpora" not in row_rfc:
        errors.append(
            f"tech-standards-count-drift: rfc_conformance row missing live corpora count `{corpora_synced_count}` corpora"
        )
    m_sec63 = re.search(r'### 6\.3\b.*?(?=\n### 6\.4\b)', tech_text, re.DOTALL)
    if m_sec63:
        sec63_rows = [
            ln for ln in m_sec63.group(0).splitlines()
            if re.match(r'^\|\s*\d+[a-z]?\s*\|', ln)
        ]
        if len(sec63_rows) != corpora_synced_count:
            errors.append(
                f"tech-standards-corpora-table-drift: Section 6.3 lists {len(sec63_rows)} corpora rows != live {corpora_synced_count}"
            )
    if os.path.isfile("scripts/_compliance_common.sh"):
        with open("scripts/_compliance_common.sh", "r", encoding="utf-8") as cfh:
            has_go_httpbin = "mh_resolve_go_httpbin_bin" in cfh.read()
        row_go_httpbin = find_tech_row("| `go-httpbin`")
        if has_go_httpbin and row_go_httpbin and "| **Used** |" not in row_go_httpbin:
            errors.append("tech-standards-status-drift: `go-httpbin` is wired in scripts/_compliance_common.sh but not marked **Used**")
    if os.path.isfile("marbhttp-header/src/simd/dispatch.rs"):
        with open("marbhttp-header/src/simd/dispatch.rs", "r", encoding="utf-8") as dfh:
            has_sve2_tier = "FEAT_SVE2" in dfh.read()
        row_sve2 = find_tech_row("| ARM SVE2")
        if has_sve2_tier and row_sve2 and "| **Used** |" not in row_sve2:
            errors.append("tech-standards-status-drift: ARM SVE2 dispatch tier exists in marbhttp-header/src/simd/dispatch.rs but not marked **Used**")

if strict_provenance_mode in ("1", "zero") and unapproved_ptr_casts:
    errors.extend(unapproved_ptr_casts)

static_payload = {
    "counters": {
        "rust_files_scanned": files_scanned,
        "library_src_files_scanned": lib_src_scanned,
        "verification_files_scanned": verification_files_scanned,
        "rattle_crates_checked": rattle_crates_checked,
        "rattle_antt_specs": rattle_antt_specs,
        "rattle_total_kernels": rattle_total_kernels,
        "rattle_unique_kernels": rattle_unique_kernels,
        "rattle_mut_slice_kernels": rattle_mut_slice_kernels,
        "rattle_dedup_exec_loc": rattle_dedup_exec_loc,
        "rattle_slice_and_loop_kernels": rattle_total_slice_loop,
        "rattle_domain_fn_loc": rattle_total_fn_loc,
        "rattle_domain_rust_loc": rattle_total_rust_loc,
        "rust_symbol_citations_verified": citations_checked,
        "kani_harnesses_audited": kani_harnesses_audited,
        "standards_docs_checked": standards_docs_checked,
        "standards_refs_verified": standards_refs_verified,
        "standards_symbols_verified": standards_symbols_verified,
        "standards_test_targets_verified": standards_test_targets_verified,
        "tech_standards_refs_verified": tech_standards_refs_verified,
        "tech_standards_symbols_verified": tech_standards_symbols_verified,
        "tech_standards_long_lines": tech_standards_long_lines,
        "corpora_synced_count": corpora_synced_count,
        "aarch64_cfg_blocks_checked": aarch64_cfg_blocks_checked,
        "aarch64_neon_fns_checked": aarch64_neon_fns_checked,
        "forbidden_attributes": forbidden_attr_count,
        "inline_cfg_test": inline_cfg_test_count,
        "panic_violations": panic_violation_count,
        "proof_shortcuts": proof_shortcut_count,
        "invalid_rattle_contracts": invalid_rattle_contract_count,
        "unapproved_ptr_to_int_casts": len(unapproved_ptr_casts),
        "audited_legacy_ptr_to_int_casts": audited_legacy_ptr_casts,
        "total_ptr_to_int_casts": len(ptr_cast_findings),
    },
    "rattle_domain_coverage": rattle_domain_coverage,
    "violations": errors,
}
if static_json_path:
    with open(static_json_path, "w", encoding="utf-8") as sfh:
        json.dump(static_payload, sfh)

if errors:
    sys.stderr.write(f"[guardrails] FAILED: {len(errors)} violation(s) found:\n")
    for err in errors:
        sys.stderr.write(f"  {err}\n")
    sys.exit(1)

if audited_legacy_ptr_casts:
    out_stream.write(
        f"[guardrails] INFO: {audited_legacy_ptr_casts} audited legacy ptr-to-int cast(s) in "
        f"#![forbid(unsafe_code)] crates (0 unapproved; pass --strict-provenance-zero to reject legacy sites).\n"
    )

out_stream.write(
    f"[guardrails] OK: {files_scanned} Rust files scanned ({lib_src_scanned} library src files), "
    f"{verification_files_scanned} verification files scanned ({rattle_crates_checked} Rattle crates wired, "
    f"{rattle_total_kernels} kernels / {rattle_total_slice_loop} slice+loop / {rattle_total_fn_loc} fn LOC across {len(rattle_domain_coverage)} domains, "
    f"{citations_checked} Rust symbol citations verified), {kani_harnesses_audited} Kani harnesses audited, "
    f"{standards_docs_checked} standards docs checked ({standards_refs_verified} path refs, {standards_symbols_verified} Rust symbols, {standards_test_targets_verified} test targets verified), "
    f"TECH_AND_STANDARDS.md ({tech_standards_refs_verified} path refs, {tech_standards_symbols_verified} Rust symbols verified, {tech_standards_long_lines} lines >220 chars), "
    f"{corpora_synced_count} official corpora synchronized, "
    f"{aarch64_cfg_blocks_checked} aarch64 cfg blocks & {aarch64_neon_fns_checked} NEON fns verified; "
    f"0 forbidden attributes, 0 inline #[cfg(test)], 0 hot-path/unaudited panic ops, "
    f"0 proof shortcuts/holes, 0 invalid Rattle contracts, "
    f"{len(unapproved_ptr_casts)} unapproved ptr-to-int cast(s) ({audited_legacy_ptr_casts} audited legacy).\n"
)
if rattle_domain_coverage:
    dom_parts = [
        f"{dn}={info['rattle_fn_loc']}/{info['rust_loc']} ({info['coverage_pct']:.1f}%, {info['slice_and_loop_kernels']} slice+loop)"
        for dn, info in rattle_domain_coverage.items()
    ]
    out_stream.write("[guardrails] Rattle domain coverage: " + "; ".join(dom_parts) + ".\n")
PY
record_check "static_guardrails" "pass" "static AST/regex/provenance/formal/Kani sweep passed"

resolve_antt_bin() {
    mh_resolve_antt_bin guardrails
}

resolve_rattle_module_dir() {
    mh_resolve_rattle_module_dir "$1"
}

run_cmd_logged() {
    if [ "$EMIT_JSON" -eq 1 ]; then
        "$@" >&2
    else
        "$@"
    fi
}

# 6a. Stage 1 AnTT proof verification (run whenever configured/available, or mandatory with --verify-antt)
if [ "$RUN_ANTT" -eq 0 ] && [ "$REQUIRE_ANTT" -eq 0 ]; then
    record_check "stage1_antt" "skip" "skipped via --skip-antt/--skip-formal"
elif [ -d verification/antt/src ]; then
    ANTT_FOUND=""
    ANTT_RC=0
    ANTT_FOUND="$(resolve_antt_bin)" || ANTT_RC=$?
    if [ "$ANTT_RC" -eq 2 ]; then
        record_check "stage1_antt" "fail" "ANTT_BIN is not executable"
        exit 1
    elif [ "$ANTT_RC" -eq 0 ] && [ -n "$ANTT_FOUND" ]; then
        log_msg "[guardrails] Running Stage 1 AnTT check (${ANTT_FOUND} check --no-cache verification/antt/src)..."
        run_cmd_logged "$ANTT_FOUND" check --no-cache verification/antt/src
        log_msg "[guardrails] OK: Stage 1 AnTT proofs verified with 0 errors and 0 open goals."
        record_check "stage1_antt" "pass" "Stage 1 AnTT proofs verified with 0 errors and 0 open goals"
    elif [ "$REQUIRE_ANTT" -eq 1 ]; then
        printf '[guardrails] ERROR: --verify-antt requested but `antt` not found on PATH or %s/antt (run bash verification/antt/setup_antt.sh)\n' \
            "${ANTT_INSTALL_DIR:-${HOME}/.local/bin}" >&2
        record_check "stage1_antt" "fail" "antt binary not found"
        exit 1
    else
        record_check "stage1_antt" "skip" "antt binary not installed locally"
    fi
fi

# 6b. Stage 2 Rattle Bazel verification (auto-detected when installed, or mandatory with --verify-rattle / MH_RATTLE_DIR)
if [ "$RUN_RATTLE" -eq 0 ] && [ "$REQUIRE_RATTLE" -eq 0 ]; then
    record_check "stage2_rattle_bazel" "skip" "skipped via --skip-rattle/--skip-formal"
elif [ -f verification/rattle/MODULE.bazel ] && find verification/rattle -name '*.rt' -print -quit 2>/dev/null | grep -q .; then
    RATTLE_EXPLICIT=0
    if [ "$REQUIRE_RATTLE" -eq 1 ] || [ -n "${MH_RATTLE_DIR:-}" ]; then
        RATTLE_EXPLICIT=1
    fi
    RATTLE_CANDIDATE="${MH_RATTLE_DIR:-${MH_RATTLE_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/mh-rattle}}"
    BAZEL_BIN="$(mh_resolve_bazel_bin 2>/dev/null || true)"
    RATTLE_MOD_DIR=""
    RATTLE_MOD_DIR="$(resolve_rattle_module_dir "$RATTLE_CANDIDATE" 2>/dev/null || true)"
    if [ -n "$BAZEL_BIN" ] && [ -n "$RATTLE_MOD_DIR" ]; then
        log_msg "[guardrails] Running Stage 2 Rattle Bazel build (${BAZEL_BIN} build --override_module=rattle=${RATTLE_MOD_DIR} //...)..."
        (cd verification/rattle && run_cmd_logged "$BAZEL_BIN" build --override_module=rattle="$RATTLE_MOD_DIR" //...)
        log_msg "[guardrails] OK: Stage 2 Rattle Bazel verification passed."
        record_check "stage2_rattle_bazel" "pass" "Stage 2 Rattle Bazel build passed"
    elif [ "$RATTLE_EXPLICIT" -eq 1 ]; then
        if [ -z "$BAZEL_BIN" ]; then
            printf '[guardrails] ERROR: Rattle verification requires bazelisk or bazel on PATH.\n' >&2
            record_check "stage2_rattle_bazel" "fail" "bazelisk/bazel not found on PATH"
        else
            printf '[guardrails] ERROR: pre-built Rattle compiler not found under %s (expected build/rattle + MODULE.bazel).\n' "$RATTLE_CANDIDATE" >&2
            record_check "stage2_rattle_bazel" "fail" "pre-built Rattle compiler not found"
        fi
        exit 1
    else
        record_check "stage2_rattle_bazel" "skip" "Bazel or pre-built Rattle not installed locally"
    fi
fi

# 6c. Rattle-vs-Rust differential parity test suite (enabled by default; catches model/crate drift)
if [ "$RUN_RATTLE_DIFF" -eq 1 ] && [ -f bench/tests/rattle_differential.rs ]; then
    log_msg "[guardrails] Running Rattle-vs-Rust differential suite (cargo test -p bench --test rattle_differential)..."
    RATTLE_DIFF_OUT="$(cargo test -p bench --test rattle_differential)"
    log_msg "$RATTLE_DIFF_OUT"
    RATTLE_DIFF_PASSED="$(printf '%s\n' "$RATTLE_DIFF_OUT" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
    if [ "${RATTLE_DIFF_PASSED:-0}" -le 0 ]; then
        printf '[guardrails] ERROR: rattle_differential executed 0 tests; refusing hollow pass.\n' >&2
        record_check "rattle_differential" "fail" "executed 0 tests" 0
        exit 1
    fi
    log_msg "[guardrails] OK: Rattle-vs-Rust differential suite passed (${RATTLE_DIFF_PASSED} test(s))."
    record_check "rattle_differential" "pass" "Rattle-vs-Rust differential parity suite passed" "$RATTLE_DIFF_PASSED"
else
    record_check "rattle_differential" "skip" "skipped via --skip-rattle-diff"
fi

# 6d. Local Kani formal verification (auto-runs when cargo-kani is installed unless --skip-kani/--skip-formal; mandatory with --verify-kani/--require-formal/STRICT_KANI=1)
if [ "$RUN_KANI" -eq 0 ] && [ "$REQUIRE_KANI" -eq 0 ]; then
    record_check "kani_formal" "skip" "skipped via --skip-kani/--skip-formal"
elif cargo kani --version >/dev/null 2>&1; then
    log_msg "[guardrails] Running Kani formal verification across discovered packages ($(mh_list_kani_packages | tr '\n' ' '))..."
    KANI_TOTAL_VERIFIED=0
    KANI_PKG_SUMMARY=""
    for kani_pkg in $(mh_list_kani_packages); do
        KANI_OUT="$(cargo kani -p "$kani_pkg")"
        log_msg "$KANI_OUT"
        KANI_VERIFIED="$(mh_kani_count_verified "$KANI_OUT")"
        if [ "${KANI_VERIFIED:-0}" -lt 1 ]; then
            printf '[guardrails] ERROR: cargo kani -p %s verified 0 proof harnesses; refusing hollow pass.\n' "$kani_pkg" >&2
            record_check "kani_formal" "fail" "cargo kani -p ${kani_pkg} verified 0 proof harnesses" 0
            exit 1
        fi
        KANI_TOTAL_VERIFIED=$((KANI_TOTAL_VERIFIED + KANI_VERIFIED))
        KANI_PKG_SUMMARY="${KANI_PKG_SUMMARY:+${KANI_PKG_SUMMARY}, }${KANI_VERIFIED} in ${kani_pkg}"
    done
    log_msg "[guardrails] OK: Kani verification passed (${KANI_TOTAL_VERIFIED} harness(es): ${KANI_PKG_SUMMARY})."
    record_check "kani_formal" "pass" "cargo kani verified ${KANI_TOTAL_VERIFIED} harness(es) (${KANI_PKG_SUMMARY})" "$KANI_TOTAL_VERIFIED"
elif [ "$REQUIRE_KANI" -eq 1 ]; then
    printf '[guardrails] ERROR: --verify-kani/--require-formal requested but `cargo-kani` is not installed (run: cargo install --locked kani-verifier && cargo kani setup)\n' >&2
    record_check "kani_formal" "fail" "cargo-kani not installed"
    exit 1
else
    record_check "kani_formal" "skip" "cargo-kani not installed locally (pass --verify-kani or set STRICT_KANI=1 to require)"
fi

# 6e. Offline self-tests: Kani smoke test, perf/PGO gate scripts, and rfc_conformance unit tests
if [ "$RUN_OFFLINE_TESTS" -eq 1 ]; then
    log_msg "[guardrails] Running offline Kani harness smoke test (cargo test -p bench --lib kani_proof_helpers_smoke_test)..."
    KANI_SMOKE_OUT="$(cargo test -p bench --lib kani_proof_helpers_smoke_test)"
    log_msg "$KANI_SMOKE_OUT"
    KANI_SMOKE_PASSED="$(printf '%s\n' "$KANI_SMOKE_OUT" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
    if [ "${KANI_SMOKE_PASSED:-0}" -le 0 ]; then
        printf '[guardrails] ERROR: kani_proof_helpers_smoke_test executed 0 tests; refusing hollow pass.\n' >&2
        record_check "kani_offline_smoke" "fail" "executed 0 tests" 0
        exit 1
    fi
    if cargo test -p marbhttp-header --lib -- --list 2>/dev/null | grep -qE 'kani_proof.*: test$'; then
        log_msg "[guardrails] Running marbhttp-header offline Kani proof helper smoke test..."
        HDR_KANI_OUT="$(cargo test -p marbhttp-header --lib kani_proof)"
        log_msg "$HDR_KANI_OUT"
        HDR_KANI_PASSED="$(printf '%s\n' "$HDR_KANI_OUT" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
        if [ "${HDR_KANI_PASSED:-0}" -le 0 ]; then
            printf '[guardrails] ERROR: marbhttp-header kani_proof smoke test executed 0 tests; refusing hollow pass.\n' >&2
            record_check "kani_offline_smoke" "fail" "marbhttp-header kani_proof smoke test executed 0 tests" 0
            exit 1
        fi
        KANI_SMOKE_PASSED=$((KANI_SMOKE_PASSED + HDR_KANI_PASSED))
    fi
    log_msg "[guardrails] OK: Offline Kani smoke test passed (${KANI_SMOKE_PASSED} test(s))."
    record_check "kani_offline_smoke" "pass" "kani_proof_helpers_smoke_test passed" "$KANI_SMOKE_PASSED"

    log_msg "[guardrails] Running offline shell syntax & perf/PGO gate self-tests..."
    run_cmd_logged sh -n .githooks/pre-commit .githooks/pre-push scripts/_compliance_common.sh
    for d in scripts bench/competitors_ext bench/verify bench/rattle-benchmark/tools verification/antt verification/rattle; do
        if [ -d "$d" ]; then
            for s in "$d"/*.sh; do
                [ -f "$s" ] && run_cmd_logged bash -n "$s"
            done
        fi
    done
    if [ -f bench/rattle-benchmark/tools/proofs.sh ]; then
        run_cmd_logged bash -n bench/rattle-benchmark/tools/proofs.sh
    fi
    run_cmd_logged bash scripts/perf_stat_gate.sh --self-test
    run_cmd_logged bash scripts/pgo_bolt_gate.sh --self-test
    run_cmd_logged bash bench/verify/run_security_verify.sh --self-test
    record_check "perf_pgo_gate_self_tests" "pass" "hooks/scripts shell syntax and perf/PGO/security-verify gate --self-test passed"

    log_msg "[guardrails] Running offline rfc_conformance unit self-tests (cargo test -p bench --bin rfc_conformance)..."
    RFC_CONF_OUT="$(cargo test -p bench --bin rfc_conformance)"
    log_msg "$RFC_CONF_OUT"
    RFC_CONF_PASSED="$(printf '%s\n' "$RFC_CONF_OUT" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
    if [ "${RFC_CONF_PASSED:-0}" -le 0 ]; then
        printf '[guardrails] ERROR: rfc_conformance unit tests executed 0 tests; refusing hollow pass.\n' >&2
        record_check "rfc_conformance_offline_tests" "fail" "executed 0 tests" 0
        exit 1
    fi
    log_msg "[guardrails] OK: Offline rfc_conformance unit self-tests passed (${RFC_CONF_PASSED} test(s))."
    record_check "rfc_conformance_offline_tests" "pass" "rfc_conformance offline unit tests passed" "$RFC_CONF_PASSED"

    if command -v python3 >/dev/null 2>&1 && [ -d bench/rattle-benchmark/tools ]; then
        log_msg "[guardrails] Running offline Rattle benchmark tool unit tests (python3 -B -m unittest discover -s bench/rattle-benchmark/tools -p 'test_*.py')..."
        run_cmd_logged python3 -B -m unittest discover -s bench/rattle-benchmark/tools -p 'test_*.py'
        log_msg "[guardrails] OK: Offline Rattle benchmark tool unit tests passed."
        record_check "rattle_tools_unittest" "pass" "bench/rattle-benchmark/tools unittest suite passed"
    else
        record_check "rattle_tools_unittest" "skip" "python3 or bench/rattle-benchmark/tools unavailable"
    fi
else
    record_check "offline_self_tests" "skip" "skipped via --skip-offline-tests"
fi

# 6f. aarch64 cross-compile & NEON test execution visibility (native on aarch64, or cross + qemu-aarch64)
if [ "$RUN_AARCH64" -eq 0 ] && [ "$REQUIRE_AARCH64" -eq 0 ]; then
    record_check "aarch64_cross_compile" "skip" "skipped via --skip-aarch64"
    record_check "aarch64_neon_tests" "skip" "skipped via --skip-aarch64"
else
HOST_ARCH="$(uname -m)"
if [ "$HOST_ARCH" = "aarch64" ] || [ "$HOST_ARCH" = "arm64" ]; then
    log_msg "[guardrails] Running native aarch64 NEON compile & test check for marbhttp-header..."
    RUSTFLAGS="-D warnings" run_cmd_logged cargo check --lib --tests -p marbhttp-header
    record_check "aarch64_cross_compile" "pass" "native aarch64 cargo check --lib --tests -p marbhttp-header passed"
    RUSTFLAGS="-D warnings" run_cmd_logged cargo test --release -p marbhttp-header --tests
    log_msg "[guardrails] OK: native aarch64 NEON tests passed for marbhttp-header."
    record_check "aarch64_neon_tests" "pass" "native aarch64 NEON cargo test --release -p marbhttp-header --tests passed"
else
    HAS_AARCH64_TARGET=0
    if mh_has_aarch64_target; then
        HAS_AARCH64_TARGET=1
    fi
    if [ "$HAS_AARCH64_TARGET" -eq 1 ]; then
        log_msg "[guardrails] Running aarch64-unknown-linux-gnu cross-compile check (cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header)..."
        RUSTFLAGS="-D warnings" run_cmd_logged cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header \
            --target-dir "${CARGO_TARGET_DIR:-target}/guardrails-aarch64"
        log_msg "[guardrails] OK: aarch64-unknown-linux-gnu cross-compile check passed for marbhttp-header (--lib --tests)."
        record_check "aarch64_cross_compile" "pass" "cargo check --lib --tests --target aarch64-unknown-linux-gnu -p marbhttp-header passed"
    else
        diag_cc="aarch64-unknown-linux-gnu target not installed locally (install: rustup target add aarch64-unknown-linux-gnu)"
        if [ "$REQUIRE_AARCH64" -eq 1 ]; then
            printf '[guardrails] ERROR: --require-aarch64: %s\n' "$diag_cc" >&2
            record_check "aarch64_cross_compile" "fail" "$diag_cc"
            exit 1
        fi
        printf '[guardrails] WARNING: aarch64_cross_compile — %s\n' "$diag_cc" >&2
        record_check "aarch64_cross_compile" "skip" "$diag_cc"
    fi

    QEMU_AARCH64_BIN="$(mh_resolve_qemu_aarch64_bin 2>/dev/null || true)"
    HAS_AARCH64_LINKER=0
    if mh_has_aarch64_linker; then
        HAS_AARCH64_LINKER=1
    fi

    if [ "$HAS_AARCH64_TARGET" -eq 1 ] && [ "$HAS_AARCH64_LINKER" -eq 1 ] && [ -n "$QEMU_AARCH64_BIN" ]; then
        log_msg "[guardrails] Running aarch64 NEON test suite via ${QEMU_AARCH64_BIN}..."
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$QEMU_AARCH64_BIN" \
        RUSTFLAGS="-D warnings" \
            run_cmd_logged cargo test --release -p marbhttp-header --tests --target aarch64-unknown-linux-gnu \
            --target-dir "${CARGO_TARGET_DIR:-target}/guardrails-aarch64"
        log_msg "[guardrails] OK: aarch64 NEON tests passed via ${QEMU_AARCH64_BIN}."
        record_check "aarch64_neon_tests" "pass" "aarch64 NEON tests executed and passed via ${QEMU_AARCH64_BIN}"
    else
        missing_arm=""
        [ "$HAS_AARCH64_TARGET" -eq 1 ] || missing_arm="${missing_arm:+${missing_arm}, }rustup target aarch64-unknown-linux-gnu"
        [ "$HAS_AARCH64_LINKER" -eq 1 ] || missing_arm="${missing_arm:+${missing_arm}, }aarch64-linux-gnu-gcc"
        [ -n "$QEMU_AARCH64_BIN" ] || missing_arm="${missing_arm:+${missing_arm}, }qemu-aarch64/qemu-aarch64-static"
        diag_neon="missing prerequisites: ${missing_arm} (install: rustup target add aarch64-unknown-linux-gnu && apt install gcc-aarch64-linux-gnu qemu-user)"
        if [ "$REQUIRE_AARCH64" -eq 1 ]; then
            printf '[guardrails] ERROR: --require-aarch64: aarch64_neon_tests — %s\n' "$diag_neon" >&2
            record_check "aarch64_neon_tests" "fail" "$diag_neon"
            exit 1
        fi
        log_msg "[guardrails] SKIP: aarch64_neon_tests — ${diag_neon}"
        record_check "aarch64_neon_tests" "skip" "$diag_neon"
    fi
fi
fi

if [ "$RUN_PRE_COMMIT" -eq 1 ]; then
    CURRENT_STEP="pre_commit_gates"
    TARGET_DIR="${CARGO_TARGET_DIR:-target}"
    TARGET_DIR="${TARGET_DIR%/}"
    log_msg "[guardrails] Running pre-commit lockfile, rustfmt, and clippy feature-matrix gates..."
    run_cmd_logged mh_check_lockfiles
    run_cmd_logged cargo fmt --all -- --check
    git ls-files --cached --others --exclude-standard '*.rs' | grep -v '^bench/competitors_ext/' | while IFS= read -r f; do
        [ -f "$f" ] && printf '%s\0' "$f"
    done | run_cmd_logged xargs -0 -r rustfmt --config-path rustfmt.toml --edition 2024 --check
    while IFS= read -r comp_rs; do
        [ -f "$comp_rs" ] || continue
        if ! rustfmt --config-path rustfmt.toml --edition 2024 < "$comp_rs" | diff -u "$comp_rs" - >&2; then
            printf '[guardrails] ERROR: rustfmt drift in standalone competitor crate file: %s\n' "$comp_rs" >&2
            exit 1
        fi
    done < <(git ls-files --cached --others --exclude-standard 'bench/competitors_ext/*.rs' 'bench/competitors_ext/**/*.rs')
    run_cmd_logged rustfmt --config-path rustfmt.toml --check marbhttp-header/fuzz/fuzz_targets/*.rs
    run_cmd_logged rustfmt --config-path rustfmt.toml --edition 2024 --check fuzz/fuzz_targets/*.rs
    # shellcheck disable=SC2086
    run_cmd_logged cargo clippy --no-deps --no-default-features $MH_H1_PKGS --lib --tests -- -D warnings
    # shellcheck disable=SC2086
    run_cmd_logged cargo clippy --no-deps --no-default-features --features alloc $MH_ALL_LIB_PKGS --lib --tests -- -D warnings
    # shellcheck disable=SC2086
    run_cmd_logged cargo clippy --no-deps --no-default-features $MH_H23_PKGS --lib --tests -- -D warnings
    run_cmd_logged cargo clippy --no-deps --workspace --all-targets -- -D warnings
    # shellcheck disable=SC2086
    run_cmd_logged cargo clippy --no-deps $MH_ALL_FEATURES_PKGS -p bench --all-features --all-targets -- -D warnings
    run_cmd_logged cargo clippy --no-deps -p marbhttp-h2 --features tokio-async --all-targets -- -D warnings
    run_cmd_logged cargo clippy --no-deps -p marbhttp-h3 --features std --all-targets -- -D warnings
    run_cmd_logged cargo clippy --no-deps --locked --manifest-path marbhttp-header/fuzz/Cargo.toml --target-dir "${TARGET_DIR}/fuzz" --all-targets -- -D warnings
    run_cmd_logged cargo clippy --no-deps --locked --manifest-path fuzz/Cargo.toml --target-dir "${TARGET_DIR}/root-fuzz" --all-targets -- -D warnings
    log_msg "[guardrails] OK: pre-commit lockfile, rustfmt, and clippy feature-matrix gates passed."
    record_check "pre_commit_gates" "pass" "locked metadata, rustfmt (incl. standalone competitors), and clippy feature matrix passed"
fi

if [ "$RUN_FEATURE_MATRIX" -eq 1 ]; then
    CURRENT_STEP="feature_matrix"
    mh_enable_fast_linker
    log_msg "[guardrails] Running feature matrix (--no-default-features, --alloc, --all-features, isolated/pairwise codecs & header-secure, tokio-async, H3 quinn/quiche, simd-tier-override)..."
    run_cmd_logged bash scripts/test_debug_fast.sh --no-default-features
    run_cmd_logged bash scripts/test_debug_fast.sh --alloc
    run_cmd_logged bash scripts/test_debug_fast.sh --all-features
    run_cmd_logged mh_check_header_secure_feature_matrix
    for codec_feat in $MH_BODY_CODEC_FEATURES; do
        run_cmd_logged cargo test --no-default-features --features "$codec_feat" -p marbhttp-body --lib --tests
        run_cmd_logged cargo clippy --no-deps --no-default-features --features "$codec_feat" -p marbhttp-body-secure --lib --tests -- -D warnings
        run_cmd_logged cargo test --no-default-features --features "$codec_feat" -p marbhttp-body-secure --lib --tests
    done
    run_cmd_logged mh_check_h3_slice_features
    run_cmd_logged cargo test --no-default-features --features quinn -p marbhttp-h3 --lib --tests
    missing_quiche_tools="$(mh_missing_quiche_build_tools)"
    if [ -z "$missing_quiche_tools" ]; then
        run_cmd_logged cargo clippy --no-deps -p marbhttp-h3 --features tokio-quiche --all-targets -- -D warnings
        run_cmd_logged cargo test -p marbhttp-h3 --features tokio-quiche --lib --tests
    else
        log_msg "[guardrails] SKIP: marbhttp-h3 --features tokio-quiche (missing: ${missing_quiche_tools})"
    fi
    run_cmd_logged cargo test -p marbhttp-h2 --features tokio-async --lib --tests
    run_cmd_logged cargo clippy --no-deps -p bench --features h3-quic --all-targets -- -D warnings
    run_cmd_logged cargo test --no-default-features --features simd-tier-override -p marbhttp-header --tests
    run_cmd_logged cargo test --no-default-features --features alloc,simd-tier-override -p marbhttp-header --tests
    case "$(uname -m)" in
        x86_64|amd64)
            log_msg "[guardrails] Running x86_64 +avx2,+bmi1,+bmi2 check..."
            RUSTFLAGS="-D warnings -C target-feature=+avx2,+bmi1,+bmi2" \
                run_cmd_logged cargo check -p marbhttp-header -p marbhttp-header-secure --all-targets \
                --target-dir "${CARGO_TARGET_DIR:-target}/guardrails-avx2-bmi"
            ;;
    esac
    log_msg "[guardrails] OK: full feature matrix passed."
    record_check "feature_matrix" "pass" "no_std, alloc, all-features, isolated/pairwise header-secure & body codecs, tokio-async, H3 quinn/quiche, simd-tier-override, and x86_64 avx2+bmi checks passed"
fi
