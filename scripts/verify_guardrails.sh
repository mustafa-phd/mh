#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RUN_FEATURE_MATRIX=0
RUN_RATTLE_DIFF=1
REQUIRE_ANTT=0
REQUIRE_RATTLE=0
STRICT_PROVENANCE="${STRICT_PROVENANCE:-0}"
REQUIRE_KANI="${STRICT_KANI:-0}"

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
  4. Strict-provenance pointer-cast audit in marbhttp-*/src/:
     - Audits raw pointer-to-integer casts (`.as_ptr() as usize`, `as *const _ as usize`, etc.;
       `.addr()` is allowed). Reports count in default mode; fails non-zero with --strict-provenance.
  5. Proof-shortcut & hole sweep across `.antt`, `.rt`, `BUILD.bazel`/`MODULE.bazel`/`*.bzl`,
     `antt-project.json`, and `verification/**/*.sh`:
     - Zero `unproved`, `proved = False`, `--unproved`, `sorry`, `admit`, `axiom` (`"axioms"`),
       or open AnTT holes (`?name` / `?`).
  6. Staged Rattle crate wiring & AnTT contract syntax sweep:
     - Every `.rt` crate under `verification/rattle/` must have a `BUILD.bazel` with
       `rattle_library(` and a `proofs/Lib.antt` file, and be wired in `verification/rattle/BUILD.bazel`.
     - Zero Rust-only operators (`==>`, `==`, `!=`, `<=`, `>=`) inside `.rt` `requires`/`ensures` clauses.
  7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs`):
     - Verifies `kani_proofs` is wired into `bench/src/lib.rs`, declares non-zero harnesses,
       and contains zero `kani::assume(false)` or empty harness stubs.
  8. Formal toolchain & Rattle differential verification:
     - Runs `cargo test -p bench --test rattle_differential` by default so drift between
       `verification/rattle/*/src/lib.rt` models and `marbhttp-*` Rust crates is caught automatically.
     - Automatically runs `antt check --no-cache verification/antt/src` whenever `antt` is
       configured (`ANTT_BIN`, PATH, or `~/.local/bin/antt`) or `--verify-antt` is passed.
     - Automatically runs Rattle Bazel verification whenever Bazel + pre-built Rattle are
       available (or fails non-zero when `MH_RATTLE_DIR` / `--verify-rattle` is set and broken).
     - Runs `cargo kani -p bench` when `--verify-kani` or `STRICT_KANI=1` is set.

Options:
  --feature-matrix     Also run `--no-default-features`, `--no-default-features --features alloc`
                       (HTTP/1.x + H3), `--all-features` (HTTP/1.x + H2, plus H3
                       `--features std,quinn-proto,quinn-proto-ring,quinn`) debug tests, and on x86_64 an
                       `+avx2,+bmi1,+bmi2` compile check for header crates.
  --skip-rattle-diff   Skip `cargo test -p bench --test rattle_differential` (static checks only).
  --strict-provenance  Fail non-zero if any raw pointer-to-integer cast exists in marbhttp-*/src/
                       (or set STRICT_PROVENANCE=1).
  --verify-kani        Require `cargo-kani` and run `cargo kani -p bench`, failing non-zero if
                       unavailable or if any harness fails (or set STRICT_KANI=1).
  --verify-antt        Require `antt` and fail non-zero if unavailable or if any proof fails.
  --verify-rattle      Require Bazel + pre-built Rattle (`MH_RATTLE_DIR`) and fail non-zero if
                       unavailable or if `bazel build //...` fails.
  --require-formal     Implies both `--verify-antt` and `--verify-rattle`.
  -h, --help           Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --feature-matrix)
            RUN_FEATURE_MATRIX=1
            shift
            ;;
        --skip-rattle-diff)
            RUN_RATTLE_DIFF=0
            shift
            ;;
        --strict-provenance)
            STRICT_PROVENANCE=1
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
            shift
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

STRICT_PROVENANCE="$STRICT_PROVENANCE" python3 -B - <<'PY'
import os
import re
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
ptr_to_int_re = re.compile(
    r'\.as_(?:mut_)?ptr\s*\(\s*\)\s*as\s+(?:usize|isize|u64|u32|u128)\b'
    r'|\bas\s+\*(?:const|mut)\b[^;]*\bas\s+(?:usize|isize|u64|u32|u128)\b'
)
kani_assume_false_re = re.compile(r'\bkani::assume\s*\(\s*false\s*\)')
kani_assert_true_re = re.compile(r'\bkani::assert\s*\(\s*true\b')
kani_empty_harness_re = re.compile(r'\bkani_harness!\s*\([^,]+,\s*(?:unwind\s*=\s*\d+\s*,\s*)?(?:buf\s*=\s*\d+\s*,\s*)?(?:\|[A-Za-z0-9_]+\|\s*)?\{\s*\}\s*\)')
kani_empty_fn_re = re.compile(r'#\[(?:cfg_attr\s*\(\s*kani\s*,\s*)?kani::proof(?:\s*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?fn\s+[A-Za-z0-9_]+\s*\(\s*\)\s*\{\s*\}')
kani_harness_decl_re = re.compile(r'\bkani_harness!\s*\(\s*([A-Za-z0-9_]+)\b')
kani_proof_attr_re = re.compile(r'#\[(?:cfg_attr\s*\(\s*kani\s*,\s*)?kani::proof(?:\s*\))?\]')
strict_provenance = os.environ.get("STRICT_PROVENANCE", "0") == "1"

# Audited cold/infallible sites in marbhttp-*/src/ (NOT hot parser paths) with explicit
# per-file maximum occurrence caps so no new `.expect(`, `panic!(`, or `unreachable!(` can
# slip into exempted files.
audited_cold_panic_caps = {
    "marbhttp-header/src/lib.rs": 1,
    "marbhttp-header-secure/src/extensions.rs": 1,
}
audited_cold_panic_counts = {k: 0 for k in audited_cold_panic_caps}

# Hot parser/decoder/encoder paths that must remain 100% free of all panicking ops.
hot_parser_files = {
    "marbhttp-header/src/cache.rs",
    "marbhttp-header/src/lazy.rs",
    "marbhttp-header/src/media.rs",
    "marbhttp-header/src/simd.rs",
    "marbhttp-header/src/span.rs",
    "marbhttp-header-secure/src/altsvc.rs",
    "marbhttp-header-secure/src/arena.rs",
    "marbhttp-header-secure/src/auth.rs",
    "marbhttp-header-secure/src/baggage.rs",
    "marbhttp-header-secure/src/base64.rs",
    "marbhttp-header-secure/src/binary_http.rs",
    "marbhttp-header-secure/src/browser_sec.rs",
    "marbhttp-header-secure/src/cdn_cache.rs",
    "marbhttp-header-secure/src/codec.rs",
    "marbhttp-header-secure/src/content_disposition.rs",
    "marbhttp-header-secure/src/cookie.rs",
    "marbhttp-header-secure/src/cors.rs",
    "marbhttp-header-secure/src/csp.rs",
    "marbhttp-header-secure/src/digest.rs",
    "marbhttp-header-secure/src/forwarded.rs",
    "marbhttp-header-secure/src/head.rs",
    "marbhttp-header-secure/src/header_map.rs",
    "marbhttp-header-secure/src/hsts.rs",
    "marbhttp-header-secure/src/http1_encode.rs",
    "marbhttp-header-secure/src/huffman.rs",
    "marbhttp-header-secure/src/link.rs",
    "marbhttp-header-secure/src/origin.rs",
    "marbhttp-header-secure/src/priority.rs",
    "marbhttp-header-secure/src/range.rs",
    "marbhttp-header-secure/src/redirect.rs",
    "marbhttp-header-secure/src/trace_context.rs",
    "marbhttp-header-secure/src/uri.rs",
    "marbhttp-header-secure/src/validate.rs",
    "marbhttp-header-secure/src/websocket.rs",
    "marbhttp-body/src/brotli.rs",
    "marbhttp-body/src/codec.rs",
    "marbhttp-body/src/digest.rs",
    "marbhttp-body/src/form.rs",
    "marbhttp-body/src/lib.rs",
    "marbhttp-body/src/multipart.rs",
    "marbhttp-body/src/ndjson.rs",
    "marbhttp-body/src/sse.rs",
    "marbhttp-body/src/zstd.rs",
    "marbhttp-body-secure/src/digest.rs",
    "marbhttp-body-secure/src/form.rs",
    "marbhttp-body-secure/src/lib.rs",
    "marbhttp-body-secure/src/multipart.rs",
    "marbhttp-body-secure/src/sse.rs",
    "marbhttp-body-secure/src/timeout.rs",
    "marbhttp-h2/src/conn/inbound.rs",
    "marbhttp-h2/src/conn/outbound.rs",
    "marbhttp-h2/src/conn/settings.rs",
    "marbhttp-h2/src/frame.rs",
    "marbhttp-h2/src/h2c.rs",
    "marbhttp-h2/src/hpack/decode.rs",
    "marbhttp-h2/src/hpack/encode.rs",
    "marbhttp-h2/src/hpack/table.rs",
    "marbhttp-h2/src/outbound.rs",
    "marbhttp-h3/src/conn.rs",
    "marbhttp-h3/src/lib.rs",
    "marbhttp-h3/src/masque.rs",
    "marbhttp-h3/src/qpack.rs",
    "marbhttp-h3/src/qpack_enc.rs",
    "marbhttp-h3/src/quic.rs",
    "marbhttp-h3/src/webtransport.rs",
}

errors = []
ptr_cast_findings = []
files_scanned = 0
lib_src_scanned = 0
verification_files_scanned = 0
rattle_crates_checked = 0
kani_harnesses_audited = 0

# Self-check: ensure every hardcoded file path in guardrail allowlists/hot-lists exists on disk.
for tracked_path in sorted(hot_parser_files | set(audited_cold_panic_caps.keys())):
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
            for lineno, line in enumerate(fh, 1):
                code = line.split("//", 1)[0]
                if inline_cfg_test_re.search(code):
                    errors.append(f"inline-cfg-test: {rel}:{lineno}: {line.strip()}")
                if ptr_to_int_re.search(code):
                    ptr_cast_findings.append(f"strict-provenance-ptr-cast: {rel}:{lineno}: {line.strip()}")
                if always_banned_panic_re.search(code):
                    errors.append(f"banned-panic-op: {rel}:{lineno}: {line.strip()}")
                if cold_only_panic_re.search(code):
                    if rel in hot_parser_files:
                        errors.append(f"hot-path-panic-op: {rel}:{lineno}: {line.strip()}")
                    elif rel not in audited_cold_panic_caps:
                        errors.append(f"unaudited-panic-op: {rel}:{lineno}: {line.strip()}")
                    else:
                        audited_cold_panic_counts[rel] += 1
                        if audited_cold_panic_counts[rel] > audited_cold_panic_caps[rel]:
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
                errors.append(f"proof-shortcut: {rel}:{lineno}: {line.strip()}")
            elif is_antt_cfg and antt_project_axioms_re.search(line):
                errors.append(f"proof-shortcut-axioms-config: {rel}:{lineno}: {line.strip()}")
            if fn.endswith(".antt"):
                code_only = line.split("--", 1)[0]
                if antt_hole_re.search(code_only):
                    errors.append(f"antt-open-hole: {rel}:{lineno}: {line.strip()}")
        if fn.endswith(".rt"):
            for m in rt_clause_re.finditer(text):
                clause_body = m.group(1)
                bad = rt_bad_clause_op_re.search(clause_body)
                if bad:
                    lineno = text.count("\n", 0, m.start()) + 1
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
        r'|\bdef_msg_types!\([^;]*\b' + esc + r'\b'
        r'|\bdoc_struct(?:_enum)?!\([^;]*\b' + esc + r'\b'
        r'|\bdefine_config_builders!\([^{]*\b' + esc + r'\b'
    )
    return bool(decl_pat.search(text))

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
                            if not rust_file_has_symbol(rs_path, leaf):
                                errors.append(
                                    f"stale-rust-symbol-citation: {rel}:{lineno}: `{rs_path}::{sym}` "
                                    f"(leaf `{leaf}`) not found in `{rs_path}`"
                                )

# 7. Static Kani harness wiring & proof-shortcut audit (`bench/src/kani_proofs.rs`)
kani_file = "bench/src/kani_proofs.rs"
bench_lib = "bench/src/lib.rs"
if not os.path.isfile(kani_file):
    errors.append(f"kani-missing-file: {kani_file} not found")
else:
    if os.path.isfile(bench_lib):
        with open(bench_lib, "r", encoding="utf-8") as fh:
            bench_lib_text = fh.read()
        if not re.search(r'\b(?:pub\s+)?mod\s+kani_proofs\s*;', bench_lib_text):
            errors.append(f"kani-unwired-module: {bench_lib} does not declare `mod kani_proofs;`")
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
    kani_harnesses_audited = len(harness_names)
    if kani_harnesses_audited == 0 or proof_attr_count == 0:
        errors.append(
            f"kani-zero-harnesses: {kani_file} declares {kani_harnesses_audited} kani_harness!() "
            f"and {proof_attr_count} kani::proof attributes"
        )

if strict_provenance and ptr_cast_findings:
    errors.extend(ptr_cast_findings)

if errors:
    sys.stderr.write(f"[guardrails] FAILED: {len(errors)} violation(s) found:\n")
    for err in errors:
        sys.stderr.write(f"  {err}\n")
    sys.exit(1)

if ptr_cast_findings:
    print(
        f"[guardrails] INFO: {len(ptr_cast_findings)} raw pointer-to-integer cast(s) audited in marbhttp-*/src/ "
        f"(pass --strict-provenance to enforce 0; prefer .addr())."
    )

print(
    f"[guardrails] OK: {files_scanned} Rust files scanned ({lib_src_scanned} library src files), "
    f"{verification_files_scanned} verification files scanned ({rattle_crates_checked} Rattle crates wired, "
    f"{citations_checked} Rust symbol citations verified), {kani_harnesses_audited} Kani harnesses audited; "
    f"0 forbidden attributes, 0 inline #[cfg(test)], 0 hot-path/unaudited panic ops, "
    f"0 proof shortcuts/holes, 0 invalid Rattle contracts, {len(ptr_cast_findings)} raw ptr-to-int cast(s)."
)
PY

resolve_antt_bin() {
    if [ -n "${ANTT_BIN:-}" ]; then
        if [ -x "$ANTT_BIN" ]; then
            printf '%s\n' "$ANTT_BIN"
            return 0
        fi
        printf '[guardrails] ERROR: ANTT_BIN=%s is not executable\n' "$ANTT_BIN" >&2
        return 2
    fi
    if command -v antt >/dev/null 2>&1; then
        command -v antt
        return 0
    fi
    local local_bin="${ANTT_INSTALL_DIR:-${HOME}/.local/bin}/antt"
    if [ -x "$local_bin" ]; then
        printf '%s\n' "$local_bin"
        return 0
    fi
    return 1
}

resolve_rattle_module_dir() {
    local candidate="$1"
    if [ -x "${candidate}/build/rattle" ] && [ -f "${candidate}/MODULE.bazel" ]; then
        printf '%s\n' "$candidate"
        return 0
    fi
    if [ -x "${candidate}/rattle/build/rattle" ] && [ -f "${candidate}/rattle/MODULE.bazel" ]; then
        printf '%s\n' "${candidate}/rattle"
        return 0
    fi
    return 1
}

# 6a. Stage 1 AnTT proof verification (run whenever configured/available, or mandatory with --verify-antt)
if [ -d verification/antt/src ]; then
    ANTT_FOUND=""
    ANTT_RC=0
    ANTT_FOUND="$(resolve_antt_bin)" || ANTT_RC=$?
    if [ "$ANTT_RC" -eq 2 ]; then
        exit 1
    elif [ "$ANTT_RC" -eq 0 ] && [ -n "$ANTT_FOUND" ]; then
        printf '[guardrails] Running Stage 1 AnTT check (%s check --no-cache verification/antt/src)...\n' "$ANTT_FOUND"
        "$ANTT_FOUND" check --no-cache verification/antt/src
        printf '[guardrails] OK: Stage 1 AnTT proofs verified with 0 errors and 0 open goals.\n'
    elif [ "$REQUIRE_ANTT" -eq 1 ]; then
        printf '[guardrails] ERROR: --verify-antt requested but `antt` not found on PATH or %s/antt (run bash verification/antt/setup_antt.sh)\n' \
            "${ANTT_INSTALL_DIR:-${HOME}/.local/bin}" >&2
        exit 1
    fi
fi

# 6b. Stage 2 Rattle Bazel verification (auto-detected when installed, or mandatory with --verify-rattle / MH_RATTLE_DIR)
if [ -f verification/rattle/MODULE.bazel ] && find verification/rattle -name '*.rt' -print -quit 2>/dev/null | grep -q .; then
    RATTLE_EXPLICIT=0
    if [ "$REQUIRE_RATTLE" -eq 1 ] || [ -n "${MH_RATTLE_DIR:-}" ]; then
        RATTLE_EXPLICIT=1
    fi
    RATTLE_CANDIDATE="${MH_RATTLE_DIR:-${MH_RATTLE_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/mh-rattle}}"
    BAZEL_BIN=""
    if command -v bazelisk >/dev/null 2>&1; then
        BAZEL_BIN="$(command -v bazelisk)"
    elif command -v bazel >/dev/null 2>&1; then
        BAZEL_BIN="$(command -v bazel)"
    fi
    RATTLE_MOD_DIR=""
    RATTLE_MOD_DIR="$(resolve_rattle_module_dir "$RATTLE_CANDIDATE" 2>/dev/null || true)"
    if [ -n "$BAZEL_BIN" ] && [ -n "$RATTLE_MOD_DIR" ]; then
        printf '[guardrails] Running Stage 2 Rattle Bazel build (%s build --override_module=rattle=%s //...)...\n' "$BAZEL_BIN" "$RATTLE_MOD_DIR"
        (cd verification/rattle && "$BAZEL_BIN" build --override_module=rattle="$RATTLE_MOD_DIR" //...)
        printf '[guardrails] OK: Stage 2 Rattle Bazel verification passed.\n'
    elif [ "$RATTLE_EXPLICIT" -eq 1 ]; then
        if [ -z "$BAZEL_BIN" ]; then
            printf '[guardrails] ERROR: Rattle verification requires bazelisk or bazel on PATH.\n' >&2
        else
            printf '[guardrails] ERROR: pre-built Rattle compiler not found under %s (expected build/rattle + MODULE.bazel).\n' "$RATTLE_CANDIDATE" >&2
        fi
        exit 1
    fi
fi

# 6c. Rattle-vs-Rust differential parity test suite (enabled by default; catches model/crate drift)
if [ "$RUN_RATTLE_DIFF" -eq 1 ] && [ -f bench/tests/rattle_differential.rs ]; then
    printf '[guardrails] Running Rattle-vs-Rust differential suite (cargo test -p bench --test rattle_differential)...\n'
    RATTLE_DIFF_OUT="$(cargo test -p bench --test rattle_differential)"
    printf '%s\n' "$RATTLE_DIFF_OUT"
    RATTLE_DIFF_PASSED="$(printf '%s\n' "$RATTLE_DIFF_OUT" | sed -nE 's/^test result: ok\. ([0-9]+) passed;.*/\1/p' | awk '{s+=$1} END {print s+0}')"
    if [ "${RATTLE_DIFF_PASSED:-0}" -le 0 ]; then
        printf '[guardrails] ERROR: rattle_differential executed 0 tests; refusing hollow pass.\n' >&2
        exit 1
    fi
    printf '[guardrails] OK: Rattle-vs-Rust differential suite passed (%d test(s)).\n' "$RATTLE_DIFF_PASSED"
fi

# 6d. Local Kani formal verification (mandatory when --verify-kani or STRICT_KANI=1 is set)
if [ "$REQUIRE_KANI" -eq 1 ]; then
    if ! cargo kani --version >/dev/null 2>&1; then
        printf '[guardrails] ERROR: --verify-kani requested but `cargo-kani` is not installed (run: cargo install --locked kani-verifier && cargo kani setup)\n' >&2
        exit 1
    fi
    printf '[guardrails] Running Kani formal verification (cargo kani -p bench)...\n'
    cargo kani -p bench
    printf '[guardrails] OK: Kani verification passed.\n'
fi

# 6e. Offline shell syntax & contract self-tests for hooks, scripts, and perf/PGO benchmark gates
sh -n .githooks/pre-commit .githooks/pre-push scripts/_hook_common.sh
for d in scripts bench/competitors_ext bench/verify verification/antt verification/rattle; do
    if [ -d "$d" ]; then
        for s in "$d"/*.sh; do
            [ -f "$s" ] && bash -n "$s"
        done
    fi
done
bash scripts/perf_stat_gate.sh --self-test
bash scripts/pgo_bolt_gate.sh --self-test

if [ "$RUN_FEATURE_MATRIX" -eq 1 ]; then
    printf '[guardrails] Running feature matrix (--no-default-features, --alloc, --all-features)...\n'
    bash scripts/test_debug_fast.sh --no-default-features
    bash scripts/test_debug_fast.sh --alloc
    bash scripts/test_debug_fast.sh --all-features
    case "$(uname -m)" in
        x86_64|amd64)
            printf '[guardrails] Running x86_64 +avx2,+bmi1,+bmi2 check...\n'
            RUSTFLAGS="-D warnings -C target-feature=+avx2,+bmi1,+bmi2" \
                cargo check -p marbhttp-header -p marbhttp-header-secure --all-targets \
                --target-dir "${CARGO_TARGET_DIR:-target}/guardrails-avx2-bmi"
            ;;
    esac
    printf '[guardrails] OK: full feature matrix passed.\n'
fi
