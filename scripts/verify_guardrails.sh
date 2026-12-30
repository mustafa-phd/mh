#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RUN_FEATURE_MATRIX=0

usage() {
    cat <<'EOF'
Usage: scripts/verify_guardrails.sh [--feature-matrix]

Runs automated static guardrails across the marbhttp workspace:
  1. Zero forbidden attributes (#[allow(...)], #![allow(...)], #[ignore], #[rustfmt::skip])
     across marbhttp-* and bench.
  2. Zero inline #[cfg(*test*)] blocks in marbhttp-*/src/.
  3. Panic-freedom sweep in marbhttp-*/src/:
     - Zero `.unwrap()`, `todo!(`, or `unimplemented!(` anywhere in library src/ (outside comments).
     - Zero `.expect(`, `panic!(`, or `unreachable!(` in hot parser/decoder/encoder paths, and
       zero new unapproved occurrences in any library src/ file.
  4. Proof-shortcut sweep across `.antt`, `.rt`, `BUILD.bazel`/`MODULE.bazel`/`*.bzl`,
     `antt-project.json`, and `verification/**/*.sh`:
     - Zero `unproved`, `proved = False`, `--unproved`, or `axiom` (`"axioms"`).

Options:
  --feature-matrix  Also run `--no-default-features`, `--no-default-features --features alloc`
                    (HTTP/1.x + H3), and `--all-features` (HTTP/1.x + H2, plus H3
                    `--features std,quinn-proto`) debug tests.
  -h, --help        Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --feature-matrix)
            RUN_FEATURE_MATRIX=1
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

python3 -B - <<'PY'
import os
import re
import sys

forbidden_attr_re = re.compile(r'#!?\[(allow\(|ignore(\]| |=|\()|rustfmt::skip\])')
inline_cfg_test_re = re.compile(r'#!?\[cfg\(.*test')
always_banned_panic_re = re.compile(r'\.unwrap\s*\(|\b(?:todo|unimplemented)!\s*[(\[{]')
cold_only_panic_re = re.compile(r'\.expect\s*\(|\b(?:panic|unreachable)!\s*[(\[{]')
proof_shortcut_re = re.compile(r'--unproved\b|\bunproved\b|\bproved\s*=\s*False\b|\baxiom\b')
antt_project_axioms_re = re.compile(r'"axioms"\s*:')

# Audited cold/infallible sites in marbhttp-*/src/ (NOT hot parser paths).
# Any new `.expect(`, `panic!(`, or `unreachable!(` outside these files fails loudly.
audited_cold_panic_files = {
    "marbhttp-header/src/lib.rs",
    "marbhttp-header-secure/src/extensions.rs",
}

# Hot parser/decoder/encoder paths that must remain 100% free of all panicking ops.
hot_parser_files = {
    "marbhttp-header/src/span.rs",
    "marbhttp-header/src/lazy.rs",
    "marbhttp-header/src/uri.rs",
    "marbhttp-header/src/range.rs",
    "marbhttp-header/src/cond.rs",
    "marbhttp-header/src/media.rs",
    "marbhttp-header-secure/src/huffman.rs",
    "marbhttp-header-secure/src/header_map.rs",
    "marbhttp-header-secure/src/arena.rs",
    "marbhttp-header-secure/src/uri.rs",
    "marbhttp-header-secure/src/sfv.rs",
    "marbhttp-header-secure/src/cookie.rs",
    "marbhttp-header-secure/src/binary_http.rs",
    "marbhttp-body/src/lib.rs",
    "marbhttp-body/src/multipart.rs",
    "marbhttp-body/src/sse.rs",
    "marbhttp-body/src/form.rs",
    "marbhttp-body/src/ndjson.rs",
    "marbhttp-body/src/zstd.rs",
    "marbhttp-body-secure/src/lib.rs",
    "marbhttp-body-secure/src/multipart.rs",
    "marbhttp-body-secure/src/sse.rs",
    "marbhttp-body-secure/src/form.rs",
    "marbhttp-body-secure/src/timeout.rs",
    "marbhttp-h2/src/frame.rs",
    "marbhttp-h2/src/hpack/decode.rs",
    "marbhttp-h2/src/hpack/encode.rs",
    "marbhttp-h2/src/hpack/table.rs",
    "marbhttp-h3/src/lib.rs",
    "marbhttp-h3/src/qpack.rs",
    "marbhttp-h3/src/qpack_enc.rs",
    "marbhttp-h3/src/masque.rs",
}

errors = []
files_scanned = 0
lib_src_scanned = 0
verification_files_scanned = 0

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
                if always_banned_panic_re.search(code):
                    errors.append(f"banned-panic-op: {rel}:{lineno}: {line.strip()}")
                if cold_only_panic_re.search(code):
                    if rel in hot_parser_files:
                        errors.append(f"hot-path-panic-op: {rel}:{lineno}: {line.strip()}")
                    elif rel not in audited_cold_panic_files:
                        errors.append(f"unaudited-panic-op: {rel}:{lineno}: {line.strip()}")

# 4. Formal verification proof-shortcut sweep across .antt, .rt, Bazel files, antt-project.json, and verification/ scripts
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
        with open(os.path.join(root, fn), "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if proof_shortcut_re.search(line):
                    errors.append(f"proof-shortcut: {rel}:{lineno}: {line.strip()}")
                elif is_antt_cfg and antt_project_axioms_re.search(line):
                    errors.append(f"proof-shortcut-axioms-config: {rel}:{lineno}: {line.strip()}")

if errors:
    sys.stderr.write(f"[guardrails] FAILED: {len(errors)} violation(s) found:\n")
    for err in errors:
        sys.stderr.write(f"  {err}\n")
    sys.exit(1)

print(
    f"[guardrails] OK: {files_scanned} Rust files scanned ({lib_src_scanned} library src files), "
    f"{verification_files_scanned} verification files scanned; "
    f"0 forbidden attributes, 0 inline #[cfg(test)], 0 hot-path/unaudited panic ops, 0 proof shortcuts."
)
PY

if [ "$RUN_FEATURE_MATRIX" -eq 1 ]; then
    printf '[guardrails] Running feature matrix (--no-default-features, --alloc, --all-features)...\n'
    bash scripts/test_debug_fast.sh --no-default-features
    bash scripts/test_debug_fast.sh --alloc
    bash scripts/test_debug_fast.sh --all-features
    printf '[guardrails] OK: full feature matrix passed.\n'
fi
