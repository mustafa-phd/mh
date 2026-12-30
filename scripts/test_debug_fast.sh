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
  --alloc                Build and test HTTP/1.x + H3 crates with `--no-default-features --features alloc`.
  --all-features         Build and test HTTP/1.x + H2 with `--all-features` and H3 with `--features std,quinn-proto`.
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
            HDR_JSON="${TMP_DIR}/hdr.json"
            HDR_SEC_JSON="${TMP_DIR}/hdr_sec.json"
            BODY_JSON="${TMP_DIR}/body.json"
            cargo test --no-default-features --lib \
                --test api_and_perf --test avx2_uri_range_security_parity --test builders \
                --test cache_policy --test cache_policy_alloc --test content_and_preconditions \
                --test parsers_uri_resume --test perf_security_opt --test simd_parity --test suite \
                -p marbhttp-header --no-run --message-format=json >"$HDR_JSON"
            cargo test --no-default-features --lib \
                --test browser_sec_and_cors --test compact_framing_validator --test competitor_parity \
                --test cookie_jar --test cors_forwarded_auth --test csp_and_codecs --test foundations_q01 \
                --test header_map_and_sfv --test header_map_retain --test hot_paths_and_avx2 \
                --test parity_codecs --test security_and_unwind_regressions --test shared_primitives --test suite \
                -p marbhttp-header-secure --no-run --message-format=json >"$HDR_SEC_JSON"
            cargo test --no-default-features --lib --tests -p marbhttp-body -p marbhttp-body-secure --no-run --message-format=json >"$BODY_JSON"
            cat "$HDR_JSON" "$HDR_SEC_JSON" "$BODY_JSON" >"$H1_JSON"
            cargo test --no-default-features --lib --tests -p marbhttp-h2 -p marbhttp-h3 --no-run --message-format=json >"$H23_JSON"
        fi
        JSON_SPECS=("h1:${H1_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure" "h23:${H23_JSON}:marbhttp_h2,marbhttp_h3")
        ;;
    alloc)
        ALLOC_JSON="${TMP_DIR}/alloc.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --no-default-features --features alloc --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h3 --message-format=json >"$ALLOC_JSON"
        else
            cargo test --no-default-features --features alloc --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h3 --no-run --message-format=json >"$ALLOC_JSON"
        fi
        JSON_SPECS=("alloc:${ALLOC_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h3")
        ;;
    all_features)
        AF_JSON="${TMP_DIR}/all_features.json"
        H3_JSON="${TMP_DIR}/h3_features.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --all-features --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --message-format=json >"$AF_JSON"
            cargo build --features std,quinn-proto --lib -p marbhttp-h3 --message-format=json >"$H3_JSON"
        else
            cargo test --all-features --lib --tests -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 --no-run --message-format=json >"$AF_JSON"
            cargo test --features std,quinn-proto --lib --tests -p marbhttp-h3 --no-run --message-format=json >"$H3_JSON"
        fi
        JSON_SPECS=("af:${AF_JSON}:marbhttp_header,marbhttp_header_secure,marbhttp_body,marbhttp_body_secure,marbhttp_h2" "h3:${H3_JSON}:marbhttp_h3")
        ;;
    default)
        WS_JSON="${TMP_DIR}/ws.json"
        if [ "$DOC_ONLY" -eq 1 ]; then
            cargo build --lib -p marbhttp-header -p marbhttp-header-secure -p marbhttp-body -p marbhttp-body-secure -p marbhttp-h2 -p marbhttp-h3 --message-format=json >"$WS_JSON"
        else
            cargo test --workspace --lib --tests --bins --no-run --message-format=json >"$WS_JSON"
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
lld_args = []
if sys.platform.startswith("linux"):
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
                    test_bins.append((target.get("name", os.path.basename(exe)), exe))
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
        doctest_jobs.append((crate_name, cmd, src_path, features, libs, cache_file))

passed_re = re.compile(r"^test result: ok\. (\d+) passed;", re.MULTILINE)

# Check which doctests hit cache upfront so uncached doctests get LPT priority.
def check_doc_cache(item):
    name, cmd, src_path, features, libs, cache_file = item
    if no_cache:
        return (None, None)
    fp = crate_fingerprint(name, src_path, features, libs)
    if os.path.isfile(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as cf:
                entry = json.load(cf)
            if entry.get("fingerprint") == fp and isinstance(entry.get("passed"), int):
                return (fp, entry["passed"])
        except Exception:
            pass
    return (fp, None)

def est_cost(kind, name, exe=""):
    key = f"{kind}:{os.path.basename(exe) if exe else name}"
    if key in prior_timings:
        return prior_timings[key]
    fallback = f"{kind}:{name}"
    if fallback in prior_timings:
        return prior_timings[fallback]
    if kind == "doc":
        return {"marbhttp_header_secure": 1.6, "marbhttp_body": 1.3, "marbhttp_h3": 1.1, "marbhttp_h2": 1.1, "marbhttp_header": 1.0, "marbhttp_body_secure": 0.9}.get(name, 1.0)
    cold_costs = {
        "streaming_codecs": 1.0,
        "browser_sec_and_cors": 0.7,
        "suite": 0.5,
        "fuzz_all": 0.45,
        "sec_diff": 0.4,
        "difffuzz": 0.4,
        "chunked": 0.35,
        "gzip_zstd_brotli": 0.25,
        "proto_harness": 0.25,
    }
    if name in cold_costs:
        return cold_costs[name]
    try:
        return min(0.2, os.path.getsize(exe) / 50_000_000.0)
    except OSError:
        return 0.05

cpu_count = max(2, os.cpu_count() or 4)

def run_test_bin(item):
    name, exe, threads = item
    ts = time.monotonic()
    p = subprocess.run([exe, "--quiet", f"--test-threads={threads}"], capture_output=True, text=True)
    dt = time.monotonic() - ts
    passed = 0
    if p.returncode == 0:
        for m in passed_re.finditer(p.stdout):
            passed += int(m.group(1))
    return ("test", name, os.path.basename(exe), p.returncode, p.stdout, p.stderr, passed, False, dt)

def run_doctest(item):
    name, cmd, src_path, features, libs, cache_file, fp = item
    ts = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True)
    dt = time.monotonic() - ts
    passed = 0
    if p.returncode == 0:
        for m in passed_re.finditer(p.stdout):
            passed += int(m.group(1))
        if fp is None:
            fp = crate_fingerprint(name, src_path, features, libs)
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
for (name, cmd, src_path, features, libs, cache_file), fp in uncached_docs:
    doc_cmd = cmd + ["-C", f"codegen-units={cgu}"]
    work.append((est_cost("doc", name), run_doctest, (name, doc_cmd, src_path, features, libs, cache_file, fp)))

for name, exe in test_bins:
    cost = est_cost("test", name, exe)
    if len(uncached_docs) == 0 and cost >= 0.25:
        threads = min(cpu_count, 4)
    elif cost >= 0.4:
        threads = 2
    else:
        threads = 1
    work.append((cost, run_test_bin, (name, exe, threads)))

work.sort(key=lambda w: w[0], reverse=True)
# Overlap rustdoc single-threaded frontend/linking across crates when uncached doctests dominate.
workers = max(cpu_count, min(len(uncached_docs) + 2, cpu_count * 2)) if len(uncached_docs) >= cpu_count else cpu_count
new_timings = dict(prior_timings)

with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    futures = [pool.submit(fn, arg) for _, fn, arg in work]
    for fut in concurrent.futures.as_completed(futures):
        kind, name, tkey, rc, stdout, stderr, passed, cached, dt = fut.result()
        new_timings[f"{kind}:{tkey}"] = round(dt, 4)
        new_timings[f"{kind}:{name}"] = max(new_timings.get(f"{kind}:{name}", 0.0), round(dt, 4))
        if rc != 0:
            failed = True
            sys.stderr.write(f"[test_debug_fast] FAILED {kind} {name} (exit {rc}):\n{stdout}{stderr}\n")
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
