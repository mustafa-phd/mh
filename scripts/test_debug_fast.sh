#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

DOC_ONLY=0
FEATURE_MODE="default"
NO_CACHE=0

usage() {
    cat <<'EOF'
Usage: scripts/test_debug_fast.sh [--doc-only] [--no-default-features | --alloc | --all-features] [--no-cache]

Runs fast local debug verification without Cargo build-lock contention:
  1. Single non-contending Cargo build (`--no-run --message-format=json`)
  2. Longest-processing-time-first (LPT) parallel execution of compiled test
     binaries (unless `--doc-only` is set, with `--test-threads=1` to avoid
     vCPU oversubscription) and content-hashed parallel merged `rustdoc --test`
     across all 6 library crates.

Options:
  --doc-only             Only run parallel per-crate doctests across the 6 library crates.
  --no-default-features  Build and test with `--no-default-features` (split HTTP/1.x vs H2/H3).
  --alloc                Build and test HTTP/1.x + H2 + H3 crates with `--no-default-features --features alloc`.
  --all-features         Build and test HTTP/1.x + H2 with `--all-features` and H3 with `--features std,quinn-proto,quinn-proto-ring,quinn`.
  --no-cache             Bypass the content-addressed doctest cache and re-run all doctests.
  -h, --help             Show this help message and exit.
EOF
}

set_feature_mode() {
    if [ "$FEATURE_MODE" != "default" ] && [ "$FEATURE_MODE" != "$1" ]; then
        printf '[test_debug_fast] ERROR: conflicting feature flags: %s vs %s\n' "$FEATURE_MODE" "$1" >&2
        exit 2
    fi
    FEATURE_MODE="$1"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --doc-only)
            DOC_ONLY=1
            shift
            ;;
        --no-default-features)
            set_feature_mode "no_default"
            shift
            ;;
        --alloc)
            set_feature_mode "alloc"
            shift
            ;;
        --all-features)
            set_feature_mode "all_features"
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

if [ "$(uname -s)" = "Linux" ] && [[ "${RUSTFLAGS:-}" != *"-fuse-ld="* ]]; then
    if command -v mold >/dev/null 2>&1; then
        export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-fuse-ld=mold"
    elif command -v ld.lld >/dev/null 2>&1; then
        export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-fuse-ld=lld"
    fi
fi

# Single non-contending Cargo build step emits JSON artifacts so test binaries
# and rustdoc --test invocations can execute in parallel with zero .cargo-lock waits.
case "$FEATURE_MODE" in
    no_default)
        H1_JSON="${TMP_DIR}/h1.json"
        H23_JSON="${TMP_DIR}/h23.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --no-default-features --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --message-format=json >"$H1_JSON"
            cargo build --no-default-features --lib -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$H23_JSON"
        else
            cargo test --no-default-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure --no-run --no-fail-fast --message-format=json >"$H1_JSON"
            cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3 --no-run --no-fail-fast --message-format=json >"$H23_JSON"
        fi
        JSON_SPECS=("h1:${H1_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure" "h23:${H23_JSON}:marbhttp_h2,marbhttp_h3")
        ;;
    alloc)
        ALLOC_JSON="${TMP_DIR}/alloc.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --no-default-features --features alloc --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$ALLOC_JSON"
        else
            cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --no-run --no-fail-fast --message-format=json >"$ALLOC_JSON"
        fi
        JSON_SPECS=("alloc:${ALLOC_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h2,marbhttp_h3")
        ;;
    all_features)
        AF_JSON="${TMP_DIR}/all_features.json"
        H3_JSON="${TMP_DIR}/h3_features.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --all-features --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --message-format=json >"$AF_JSON"
            cargo build --features std,quinn-proto,quinn-proto-ring,quinn --lib -p marbhttp-h3 --message-format=json >"$H3_JSON"
        else
            cargo test --all-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --no-run --no-fail-fast --message-format=json >"$AF_JSON"
            cargo test --features std,quinn-proto,quinn-proto-ring,quinn --lib --tests -p marbhttp-h3 --no-run --no-fail-fast --message-format=json >"$H3_JSON"
        fi
        JSON_SPECS=("af:${AF_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h2" "h3:${H3_JSON}:marbhttp_h3")
        ;;
    default)
        WS_JSON="${TMP_DIR}/ws.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$WS_JSON"
        else
            cargo test --workspace --lib --tests --bins --no-run --no-fail-fast --message-format=json >"$WS_JSON"
        fi
        JSON_SPECS=("ws:${WS_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h2,marbhttp_h3")
        ;;
esac

python3 -B - "$DOC_ONLY" "$FEATURE_MODE" "$NO_CACHE" "$CACHE_DIR" "${JSON_SPECS[@]}" <<'PY'
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

t_start = time.monotonic()
doc_only = sys.argv[1] == "1"
feature_mode = sys.argv[2]
no_cache = sys.argv[3] == "1"
cache_dir = sys.argv[4]
specs = sys.argv[5:]

os.makedirs(cache_dir, exist_ok=True)
rustdoc_ver = subprocess.check_output(["rustdoc", "--version"], text=True).strip()
rustdoc_flags = shlex.split(os.environ.get("RUSTDOCFLAGS", ""))
lld_args = []
if sys.platform.startswith("linux"):
    if shutil.which("mold"):
        lld_args = ["-C", "link-arg=-fuse-ld=mold"]
    elif shutil.which("ld.lld"):
        lld_args = ["-C", "link-arg=-fuse-ld=lld"]
    else:
        try:
            sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
            rustlib_dir = os.path.join(sysroot, "lib", "rustlib")
            if os.path.isdir(rustlib_dir):
                for entry in sorted(os.listdir(rustlib_dir)):
                    gccld = os.path.join(rustlib_dir, entry, "bin", "gcc-ld")
                    if os.path.isfile(os.path.join(gccld, "ld.lld")):
                        lld_args = ["-C", f"link-arg=-B{gccld}", "-C", "link-arg=-fuse-ld=lld"]
                        break
        except Exception:
            lld_args = []
timings_file = os.path.join(cache_dir, "job_timings.json")
prior_timings = {}
try:
    if os.path.isfile(timings_file):
        with open(timings_file, "r", encoding="utf-8") as tf:
            loaded = json.load(tf)
        if isinstance(loaded, dict):
            prior_timings = {str(k): float(v) for k, v in loaded.items() if isinstance(v, (int, float))}
except Exception:
    prior_timings = {}

def sha256_file(h, path):
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)

def crate_fingerprint(crate_name, src_path, features, marbhttp_libs, ext_rlibs):
    h = hashlib.sha256()
    h.update(rustdoc_ver.encode("utf-8"))
    h.update(b"\0")
    h.update(crate_name.encode("utf-8"))
    h.update(b"\0")
    h.update(os.environ.get("RUSTDOCFLAGS", "").encode("utf-8"))
    h.update(b"\0")
    for arg in lld_args:
        h.update(arg.encode("utf-8"))
        h.update(b"\0")
    for feat in sorted(features):
        h.update(feat.encode("utf-8"))
        h.update(b"\0")
    src_dir = os.path.dirname(src_path)
    crate_root = os.path.dirname(src_dir)
    workspace_lock = os.path.join(os.path.dirname(crate_root), "Cargo.lock")
    if os.path.isfile(workspace_lock):
        h.update(b"Cargo.lock\0")
        sha256_file(h, workspace_lock)
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn.endswith(".rs") or fn.endswith(".md"):
                full = os.path.join(root, fn)
                h.update(os.path.relpath(full, crate_root).encode("utf-8"))
                h.update(b"\0")
                sha256_file(h, full)
    manifest = os.path.join(crate_root, "Cargo.toml")
    declared_deps = set()
    if os.path.isfile(manifest):
        h.update(b"Cargo.toml\0")
        sha256_file(h, manifest)
        with open(manifest, "r", encoding="utf-8") as mf:
            manifest_txt = mf.read()
        for dep_name in marbhttp_libs:
            dep_kebab = dep_name.replace("_", "-")
            if dep_name == crate_name or dep_kebab in manifest_txt or dep_name in manifest_txt:
                declared_deps.add(dep_name)
    else:
        declared_deps = set(marbhttp_libs.keys())
    readme = os.path.join(crate_root, "README.md")
    if os.path.isfile(readme):
        h.update(b"README.md\0")
        sha256_file(h, readme)
    for dep_name in sorted(declared_deps):
        _, dep_rlib, _ = marbhttp_libs[dep_name]
        st = os.stat(dep_rlib)
        h.update(f"{dep_name}:{os.path.basename(dep_rlib)}:{st.st_size}:{st.st_mtime_ns}\0".encode("utf-8"))
    for dep_name, dep_rlib in sorted(ext_rlibs.items()):
        if dep_name != crate_name and dep_name not in marbhttp_libs and os.path.isfile(dep_rlib):
            st = os.stat(dep_rlib)
            h.update(f"ext:{dep_name}:{os.path.basename(dep_rlib)}:{st.st_size}:{st.st_mtime_ns}\0".encode("utf-8"))
    return h.hexdigest()

test_bins = []
seen_bins = set()
doctest_jobs = []

for spec in specs:
    group, json_path, crate_csv = spec.split(":", 2)
    target_crates = set(crate_csv.split(","))
    libs = {}
    ext_rlibs = {}
    dup_rlibs = set()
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
                    manifest = msg.get("manifest_path", "")
                    pkg = os.path.basename(os.path.dirname(manifest)) if manifest else ""
                    if not pkg:
                        pkg_id = msg.get("package_id", "")
                        pkg = pkg_id.split("#", 1)[1].split("@", 1)[0] if "#" in pkg_id else pkg_id.split(" ", 1)[0]
                    test_bins.append((pkg, target.get("name", os.path.basename(exe)), exe))
            kinds = target.get("kind", [])
            if ("lib" in kinds or "rlib" in kinds or "proc-macro" in kinds) and not profile.get("test"):
                crate_name = target["name"].replace("-", "_")
                for fname in msg.get("filenames", []):
                    if fname.endswith((".rlib", ".so", ".dylib", ".dll")):
                        dep_dirs.add(os.path.dirname(fname))
                    if fname.endswith(".rlib"):
                        if crate_name.startswith("marbhttp_"):
                            libs[crate_name] = (target["src_path"], fname, msg.get("features", []))
                        elif crate_name in ext_rlibs and ext_rlibs[crate_name] != fname:
                            dup_rlibs.add(crate_name)
                        else:
                            ext_rlibs[crate_name] = fname
    for dup in dup_rlibs:
        ext_rlibs.pop(dup, None)
    for crate_name in sorted(target_crates):
        if crate_name not in libs:
            sys.stderr.write(f"[test_debug_fast] ERROR: missing rlib for {crate_name} in group {group}\n")
            sys.exit(1)
        src_path, rlib_path, features = libs[crate_name]
        cache_file = os.path.join(cache_dir, f"{crate_name}_{feature_mode}.json")
        cmd = [
            "rustdoc",
            "--edition=2024",
            "--crate-type",
            "lib",
            "--crate-name",
            crate_name,
            "--test",
            src_path,
            "-C",
            "debuginfo=0",
            "--extern",
            f"{crate_name}={rlib_path}",
        ]
        cmd.extend(lld_args)
        cmd.extend(rustdoc_flags)
        for dep_name, (_, dep_rlib, _) in sorted(libs.items()):
            if dep_name != crate_name:
                cmd.extend(["--extern", f"{dep_name}={dep_rlib}"])
        for dep_name, dep_rlib in sorted(ext_rlibs.items()):
            if dep_name != crate_name and dep_name not in libs:
                cmd.extend(["--extern", f"{dep_name}={dep_rlib}"])
        for d in sorted(dep_dirs):
            cmd.extend(["-L", f"dependency={d}"])
        for feat in features:
            cmd.extend(["--cfg", f'feature="{feat}"'])
        doctest_jobs.append((crate_name, cmd, src_path, features, libs, ext_rlibs, cache_file))

passed_re = re.compile(r"^test result: ok\. (\d+) passed;", re.MULTILINE)

# Check which doctests hit cache upfront so uncached doctests get LPT priority.
def check_doc_cache(item):
    name, cmd, src_path, features, libs, ext_rlibs, cache_file = item
    if no_cache:
        return (None, None)
    fp = crate_fingerprint(name, src_path, features, libs, ext_rlibs)
    if os.path.isfile(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                entry = json.load(cf)
            if entry.get("fingerprint") == fp and isinstance(entry.get("passed"), int):
                return (fp, entry["passed"])
        except Exception:
            pass
    return (fp, None)

def est_cost(kind, pkg, name, exe=""):
    scoped = f"{pkg}/{name}" if pkg else name
    exe_key = f"{kind}:{pkg}/{os.path.basename(exe)}" if (exe and pkg) else f"{kind}:{os.path.basename(exe) if exe else scoped}"
    if exe_key in prior_timings:
        return prior_timings[exe_key]
    scoped_key = f"{kind}:{scoped}"
    if scoped_key in prior_timings:
        return prior_timings[scoped_key]
    if kind == "doc":
        return {"marbhttp_header_secure": 1.6, "marbhttp_body": 1.3, "marbhttp_h3": 1.1, "marbhttp_h2": 1.1, "marbhttp_header": 1.0, "marbhttp_body_secure": 0.9}.get(name, 1.0)
    cold_costs = {
        ("marbhttp-body", "integration"): 1.2,
        ("marbhttp-header-secure", "integration"): 0.9,
        ("marbhttp-header", "integration"): 0.85,
        ("marbhttp-h3", "integration"): 0.8,
        ("marbhttp-h2", "suite"): 0.75,
        ("marbhttp-body-secure", "integration"): 0.7,
        ("bench", "httpbin_mh_parity"): 0.65,
        ("bench", "rattle_differential"): 0.55,
        ("bench", "fuzz_all"): 0.45,
        ("bench", "sec_diff"): 0.4,
        ("bench", "difffuzz"): 0.4,
        ("bench", "rfc_conformance"): 0.35,
        ("bench", "httpbin_mh_smoke"): 0.3,
        ("bench", "proto_harness"): 0.25,
    }
    if (pkg, name) in cold_costs:
        return cold_costs[(pkg, name)]
    try:
        return min(0.2, os.path.getsize(exe) / 50_000_000.0)
    except OSError:
        return 0.05

cpu_count = max(2, os.cpu_count() or 4)

def run_test_bin(item):
    pkg, name, exe, threads = item
    label = f"{pkg}/{name}" if pkg else name
    ts = time.monotonic()
    p = subprocess.run([exe, "--quiet", f"--test-threads={threads}"], capture_output=True, text=True)
    dt = time.monotonic() - ts
    passed = 0
    if p.returncode == 0:
        for m in passed_re.finditer(p.stdout):
            passed += int(m.group(1))
    exe_tkey = f"{pkg}/{os.path.basename(exe)}" if pkg else os.path.basename(exe)
    return ("test", label, exe_tkey, p.returncode, p.stdout, p.stderr, passed, False, dt)

def run_doctest(item):
    name, cmd, src_path, features, libs, ext_rlibs, cache_file, fp = item
    ts = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True)
    dt = time.monotonic() - ts
    passed = 0
    if p.returncode == 0:
        for m in passed_re.finditer(p.stdout):
            passed += int(m.group(1))
        if fp is None:
            fp = crate_fingerprint(name, src_path, features, libs, ext_rlibs)
        tmp_cache = f"{cache_file}.{os.getpid()}.tmp"
        with open(tmp_cache, "w", encoding="utf-8") as cf:
            json.dump({"fingerprint": fp, "passed": passed}, cf)
        os.replace(tmp_cache, cache_file)
    return ("doc", name, name, p.returncode, p.stdout, p.stderr, passed, False, dt)

failed = False
doc_passed = 0
doc_cached = 0
bin_passed = 0
work = []
uncached_docs = []

if no_cache:
    for job in doctest_jobs:
        uncached_docs.append((job, None))
else:
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(doctest_jobs) or 1, cpu_count)) as fp_pool:
        for job, (fp, cached_n) in zip(doctest_jobs, fp_pool.map(check_doc_cache, doctest_jobs)):
            if cached_n is not None:
                doc_passed += cached_n
                doc_cached += 1
            else:
                uncached_docs.append((job, fp))

cgu = "1" if len(uncached_docs) >= cpu_count else "4"
for (name, cmd, src_path, features, libs, ext_rlibs, cache_file), fp in uncached_docs:
    doc_cmd = cmd + ["-C", f"codegen-units={cgu}"]
    work.append((est_cost("doc", "", name), run_doctest, (name, doc_cmd, src_path, features, libs, ext_rlibs, cache_file, fp)))

for pkg, name, exe in test_bins:
    cost = est_cost("test", pkg, name, exe)
    if len(uncached_docs) == 0 and cost >= 0.25:
        threads = min(cpu_count, 4)
    elif cost >= 0.4:
        threads = 2
    else:
        threads = 1
    work.append((cost, run_test_bin, (pkg, name, exe, threads)))

work.sort(key=lambda w: w[0], reverse=True)
# Overlap rustdoc single-threaded frontend/linking across crates when uncached doctests dominate.
workers = max(cpu_count, min(len(uncached_docs) + 2, cpu_count * 2)) if len(uncached_docs) >= cpu_count else cpu_count
new_timings = dict(prior_timings)

with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    futures = [pool.submit(fn, arg) for _, fn, arg in work]
    for fut in concurrent.futures.as_completed(futures):
        kind, label, tkey, rc, stdout, stderr, passed, cached, dt = fut.result()
        new_timings[f"{kind}:{tkey}"] = round(dt, 4)
        new_timings[f"{kind}:{label}"] = round(dt, 4)
        if rc != 0:
            failed = True
            sys.stderr.write(f"[test_debug_fast] FAILED {kind} {label} (exit {rc}):\n{stdout}{stderr}\n")
        elif kind == "doc":
            doc_passed += passed
        else:
            bin_passed += passed

try:
    tmp_t = f"{timings_file}.{os.getpid()}.tmp"
    with open(tmp_t, "w", encoding="utf-8") as tf:
        json.dump(new_timings, tf)
    os.replace(tmp_t, timings_file)
except Exception:
    pass

if failed:
    sys.exit(1)

elapsed = time.monotonic() - t_start
print(
    f"[test_debug_fast] OK: {bin_passed} unit/integration test(s) across {len(test_bins)} binaries + "
    f"{doc_passed} doctest(s) across {len(doctest_jobs)} crates "
    f"(cached={doc_cached}, mode={feature_mode}, elapsed={elapsed:.2f}s)."
)
PY
