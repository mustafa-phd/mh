#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

DOC_ONLY=0
NO_DEFAULT_FEATURES=0
NO_CACHE=0

usage() {
    cat <<'EOF'
Usage: scripts/test_debug_fast.sh [--doc-only] [--no-default-features] [--no-cache]

Runs fast local debug verification without Cargo build-lock contention:
  1. Single non-contending Cargo build (`--no-run --message-format=json`)
  2. Parallel execution of compiled test binaries (unless `--doc-only` is set)
     and content-hashed parallel `rustdoc --test` across all 6 library crates.

Options:
  --doc-only             Only run parallel per-crate doctests across the 6 library crates.
  --no-default-features  Build and test with `--no-default-features` (split HTTP/1.x vs H2/H3).
  --no-cache             Bypass the content-addressed doctest cache and re-run all doctests.
  -h, --help             Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --doc-only)
            DOC_ONLY=1
            shift
            ;;
        --no-default-features)
            NO_DEFAULT_FEATURES=1
            shift
            ;;
        --no-cache)
            NO_CACHE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[test_debug_fast] ERROR: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
CACHE_DIR="${TARGET_DIR}/debug/.doctest-cache"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/marbhttp_debug_fast.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# Single non-contending Cargo build step emits JSON artifacts so test binaries
# and rustdoc --test invocations can execute in parallel with zero .cargo-lock waits.
if [ "$NO_DEFAULT_FEATURES" -eq 1 ]; then
    H1_JSON="${TMP_DIR}/h1.json"
    H23_JSON="${TMP_DIR}/h23.json"
    if [ "$DOC_ONLY" -eq 1 ]; then
        cargo build --no-default-features --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --message-format=json >"$H1_JSON"
        cargo build --no-default-features --lib -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$H23_JSON"
    else
        cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --no-run --message-format=json >"$H1_JSON"
        cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3 --no-run --message-format=json >"$H23_JSON"
    fi
    JSON_SPECS=("h1:${H1_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure" "h23:${H23_JSON}:marbhttp_h2,marbhttp_h3")
else
    WS_JSON="${TMP_DIR}/ws.json"
    if [ "$DOC_ONLY" -eq 1 ]; then
        cargo build --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$WS_JSON"
    else
        cargo test --workspace --lib --tests --bins --no-run --message-format=json >"$WS_JSON"
    fi
    JSON_SPECS=("ws:${WS_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h2,marbhttp_h3")
fi

python3 -B - "$DOC_ONLY" "$NO_DEFAULT_FEATURES" "$NO_CACHE" "$CACHE_DIR" "${JSON_SPECS[@]}" <<'PY'
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys

doc_only = sys.argv[1] == "1"
no_default_features = int(sys.argv[2])
no_cache = sys.argv[3] == "1"
cache_dir = sys.argv[4]
specs = sys.argv[5:]

os.makedirs(cache_dir, exist_ok=True)
rustdoc_ver = subprocess.check_output(["rustdoc", "--version"], text=True).strip()

def sha256_file(h, path):
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)

def crate_fingerprint(crate_name, src_path, features, marbhttp_libs):
    h = hashlib.sha256()
    h.update(rustdoc_ver.encode("utf-8"))
    h.update(b"\0")
    h.update(crate_name.encode("utf-8"))
    h.update(b"\0")
    for feat in sorted(features):
        h.update(feat.encode("utf-8"))
        h.update(b"\0")
    src_dir = os.path.dirname(src_path)
    crate_root = os.path.dirname(src_dir)
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn.endswith(".rs") or fn.endswith(".md"):
                full = os.path.join(root, fn)
                h.update(os.path.relpath(full, crate_root).encode("utf-8"))
                h.update(b"\0")
                sha256_file(h, full)
    readme = os.path.join(crate_root, "README.md")
    if os.path.isfile(readme):
        h.update(b"README.md\0")
        sha256_file(h, readme)
    for dep_name, (_, dep_rlib, _) in sorted(marbhttp_libs.items()):
        st = os.stat(dep_rlib)
        h.update(f"{dep_name}:{os.path.basename(dep_rlib)}:{st.st_size}:{st.st_mtime_ns}\0".encode("utf-8"))
    return h.hexdigest()

test_bins = []
seen_bins = set()
doctest_jobs = []

for spec in specs:
    group, json_path, crate_csv = spec.split(":", 2)
    target_crates = set(crate_csv.split(","))
    libs = {}
    dep_dirs = set()
    with open(json_path, "r", encoding="utf-8") as fh:
        for line in fh:
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("reason") != "compiler-artifact":
                continue
            target = msg.get("target", {})
            profile = msg.get("profile", {})
            exe = msg.get("executable")
            if not doc_only and exe and profile.get("test"):
                if exe not in seen_bins:
                    seen_bins.add(exe)
                    test_bins.append((target.get("name", os.path.basename(exe)), exe))
            if "lib" in target.get("kind", []) and not profile.get("test"):
                crate_name = target["name"].replace("-", "_")
                if crate_name.startswith("marbhttp_"):
                    for fname in msg.get("filenames", []):
                        if fname.endswith(".rlib"):
                            dep_dirs.add(os.path.dirname(fname))
                            libs[crate_name] = (target["src_path"], fname, msg.get("features", []))
    for crate_name in sorted(target_crates):
        if crate_name not in libs:
            sys.stderr.write(f"[test_debug_fast] ERROR: missing rlib for {crate_name} in group {group}\n")
            sys.exit(1)
        src_path, rlib_path, features = libs[crate_name]
        fp = crate_fingerprint(crate_name, src_path, features, libs)
        cache_file = os.path.join(cache_dir, f"{crate_name}_ndf{no_default_features}.json")
        cmd = [
            "rustdoc",
            "--edition=2024",
            "--crate-type",
            "lib",
            "--crate-name",
            crate_name,
            "--test",
            src_path,
            "--extern",
            f"{crate_name}={rlib_path}",
        ]
        for dep_name, (_, dep_rlib, _) in sorted(libs.items()):
            if dep_name != crate_name:
                cmd.extend(["--extern", f"{dep_name}={dep_rlib}"])
        for d in sorted(dep_dirs):
            cmd.extend(["-L", f"dependency={d}"])
        for feat in features:
            cmd.extend(["--cfg", f'feature="{feat}"'])
        doctest_jobs.append((crate_name, cmd, fp, cache_file))

passed_re = re.compile(r"^test result: ok\. (\d+) passed;", re.MULTILINE)

def run_test_bin(item):
    name, exe = item
    p = subprocess.run([exe, "--quiet"], capture_output=True, text=True)
    return ("test", name, p.returncode, p.stdout, p.stderr, 0, False)

def run_doctest(item):
    name, cmd, fp, cache_file = item
    if not no_cache and os.path.isfile(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                entry = json.load(cf)
            if entry.get("fingerprint") == fp and isinstance(entry.get("passed"), int):
                return ("doc", name, 0, "", "", entry["passed"], True)
        except Exception:
            pass
    p = subprocess.run(cmd, capture_output=True, text=True)
    passed = 0
    if p.returncode == 0:
        for m in passed_re.finditer(p.stdout):
            passed += int(m.group(1))
        tmp_cache = f"{cache_file}.{os.getpid()}.tmp"
        with open(tmp_cache, "w", encoding="utf-8") as cf:
            json.dump({"fingerprint": fp, "passed": passed}, cf)
        os.replace(tmp_cache, cache_file)
    return ("doc", name, p.returncode, p.stdout, p.stderr, passed, False)

workers = max(2, os.cpu_count() or 4)
failed = False
doc_passed = 0
doc_cached = 0

with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    futures = [pool.submit(run_doctest, job) for job in doctest_jobs]
    futures.extend(pool.submit(run_test_bin, item) for item in test_bins)
    for fut in concurrent.futures.as_completed(futures):
        kind, name, rc, stdout, stderr, passed, cached = fut.result()
        if rc != 0:
            failed = True
            sys.stderr.write(f"[test_debug_fast] FAILED {kind} {name} (exit {rc}):\n{stdout}{stderr}\n")
        elif kind == "doc":
            doc_passed += passed
            if cached:
                doc_cached += 1

if failed:
    sys.exit(1)

print(
    f"[test_debug_fast] OK: {doc_passed} doctest(s) passed in parallel across {len(doctest_jobs)} crates "
    f"(cached={doc_cached}, no_default_features={no_default_features})."
)
PY
