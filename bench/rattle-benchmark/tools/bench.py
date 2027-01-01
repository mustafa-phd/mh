"""Measures httpbin_mh and other httpbin server variants under the same load.

Variants:
  httpbin_mh   mustafa-phd/mh marbhttp-backed Rust server (target/release/httpbin_mh)
  httpbin_mh-mi  same binary as httpbin_mh with mimalloc preloaded
  py-original  the Dockerfile's production config: gunicorn, gevent worker, 1 worker
  py-tuned     same Python code, server tuned: gunicorn, gevent, one worker per core
  rust         port A: the agent ported Python, Werkzeug and gunicorn byte for byte, with a
               hand-written HTTP/1.1 server on tokio (release build)
  rust-cached  port A after one performance round: regexes compiled once instead of per request
  rust-axum    port B: an idiomatic axum rewrite guided by the source and the tests (release)
  go-v2        the Go port as it passed the judge: an idiomatic net/http rewrite with the same brief as port B
  go           the Go port after one performance round: compressors reused with sync.Pool
  go-gogc      same binary as go, with GOGC=400 (the GC runs when the heap grows 400% instead of 100%)
  rattle       the Rattle port, std only (verified `rattle build -O3` by default; pass `--allow-unproved` to opt into `--unproved`)
  rattle-src-rustc     the same source as rattle compiled by rustc, fat LTO, codegen-units 1
  rattle-src-rustc-mi  the same binary with mimalloc preloaded, since Rattle's allocator is modelled on mimalloc
  rust-axum-mi         the same binary as rust-axum with mimalloc preloaded

For each run: start the server, warm it up, then for each workload
  1) closed loop: oha with fixed concurrency for a fixed time -> max throughput
  2) open loop: oha at a fixed request rate every variant can sustain -> latency
     p50/p99 at equal load, and CPU seconds per 1000 requests (CPU time of the
     whole server process tree, measured with psutil, divided by requests)
Memory: sum of RSS (counts shared fork pages more than once) and of physical footprint (`footprint`, what Activity
Monitor shows) of the server's process tree, idle after warm-up and the peak
under load. Runs are interleaved (round-robin over variants) and repeated.

Usage:
  uv run --with psutil python3 bench/rattle-benchmark/tools/bench.py --variants httpbin_mh --rounds 3 --duration 10
  uv run --with psutil python3 bench/rattle-benchmark/tools/bench.py --variants httpbin_mh --dry
Writes bench/rattle-benchmark/results/bench.json (every run kept) and bench/rattle-benchmark/results/bench-log.txt.
"""

import argparse
import ctypes.util
import datetime
import glob
import json
import os
import platform
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
MH = REPO_ROOT / "target" / "release" / "httpbin_mh"
PY = ROOT / "httpbin-py"
RS = ROOT / "httpbin-rs" / "target" / "release" / "httpbin-rs"
RS_PERF = ROOT / "httpbin-rs" / "target-perf" / "release" / "httpbin-rs"
RS_AXUM = ROOT / "httpbin-rs-axum" / "target" / "release" / "httpbin-rs-axum"
GO = ROOT / "httpbin-go" / "httpbin-go"
GO_V2 = ROOT / "httpbin-go-v2.bin"
RATTLE = ROOT / "httpbin-rattle" / "httpbin-rattle"
RATTLE_RUSTC = ROOT / "httpbin-rattle-rustc" / "httpbin-rattle-rustc"
OUT = ROOT / "results" / "bench.json"
LOG = ROOT / "results" / "bench-log.txt"
PORT = 18100
LINUX = platform.system() == "Linux"
TOTAL_CPUS = os.cpu_count() or 1
# On a 16-vCPU Linux machine the server and load generator get separate physical cores
# (vCPU n and n+8 are the two threads of core n). On smaller machines or macOS, no pinning.
SERVER_CPUS = "0-3,8-11" if (LINUX and TOTAL_CPUS >= 16) else None
LOAD_CPUS = "4-7,12-15" if (LINUX and TOTAL_CPUS >= 16) else None
CORES = 8 if (LINUX and TOTAL_CPUS >= 16) else TOTAL_CPUS


def pinned(cpus, cmd):
    return ["taskset", "-c", cpus, *cmd] if cpus else cmd


VARIANTS = {
    "httpbin_mh": [str(MH)],
    "httpbin_mh-mi": [str(MH)],
    "py-original": [str(PY / ".venv/bin/gunicorn"), "-b", f"127.0.0.1:{PORT}", "--no-control-socket",
                    "httpbin:app", "-k", "gevent"],
    "py-tuned": [str(PY / ".venv/bin/gunicorn"), "-b", f"127.0.0.1:{PORT}", "--no-control-socket",
                 "httpbin:app", "-k", "gevent", "-w", str(CORES)],
    "rust": [str(RS)],
    "rust-cached": [str(RS_PERF)],
    "rust-axum": [str(RS_AXUM)],
    "go-v2": [str(GO_V2)],
    "go": [str(GO)],
    "go-gogc": [str(GO)],
    "rust-axum-mi": [str(RS_AXUM)],
    "rattle": [str(RATTLE)],
    "rattle-src-rustc": [str(RATTLE_RUSTC)],
    "rattle-src-rustc-mi": [str(RATTLE_RUSTC)],
}
def detect_mimalloc_lib():
    """Portably locate libmimalloc across architectures and platforms."""
    override = os.environ.get("MIMALLOC_SO", "").strip()
    if override:
        return override if Path(override).is_file() else None
    found = ctypes.util.find_library("mimalloc")
    if found and Path(found).is_file():
        return found
    machine = platform.machine().lower()
    arch_aliases = {
        "x86_64": ["x86_64-linux-gnu"],
        "amd64": ["x86_64-linux-gnu"],
        "aarch64": ["aarch64-linux-gnu"],
        "arm64": ["aarch64-linux-gnu"],
    }.get(machine, [f"{machine}-linux-gnu"])
    search_dirs = [f"/usr/lib/{a}" for a in arch_aliases] + [
        "/usr/lib64",
        "/usr/lib",
        "/usr/local/lib",
        "/opt/homebrew/lib",
    ]
    patterns = (
        ("libmimalloc*.dylib",) if sys.platform == "darwin"
        else ("libmimalloc.so.3", "libmimalloc.so.2", "libmimalloc.so.*", "libmimalloc.so")
    )
    for d in search_dirs:
        for pat in patterns:
            matches = sorted(glob.glob(str(Path(d) / pat)))
            for m in matches:
                if Path(m).is_file():
                    return m
    return found if found else None


def mimalloc_preload_env(lib_path=None):
    """Build preload env dict for mimalloc variants (LD_PRELOAD on Linux, DYLD_INSERT_LIBRARIES on macOS)."""
    lib = detect_mimalloc_lib() if lib_path is None else lib_path
    if not lib:
        return {}
    key = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
    return {key: lib}


MIMALLOC_VARIANTS = {"httpbin_mh-mi", "rust-axum-mi", "rattle-src-rustc-mi"}
VARIANT_ENV = {
    "go-gogc": {"GOGC": "400"},
}


def resolve_variant_env(variant, lib_path=None):
    env = dict(VARIANT_ENV.get(variant, {}))
    if variant in MIMALLOC_VARIANTS:
        preload = mimalloc_preload_env(lib_path)
        if not preload:
            raise RuntimeError(
                f"{variant} requires libmimalloc, but it was not found "
                "(install libmimalloc or set MIMALLOC_SO=/path/to/libmimalloc.so)"
            )
        env.update(preload)
    return env


def compute_proof_sources_sha256(proof_dir=None):
    import hashlib
    root = Path(proof_dir) if proof_dir is not None else (REPO_ROOT / "verification" / "rattle")
    if not root.is_dir():
        return ""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and (p.suffix in (".rt", ".antt") or p.name in ("BUILD.bazel", "MODULE.bazel")):
            rel = p.relative_to(root).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def is_proof_marker_fresh(marker_path, proof_dir=None, binary_path=None):
    marker = Path(marker_path)
    if not marker.is_file():
        return False, f"marker missing: {marker}"
    try:
        text = marker.read_text().strip()
    except OSError as exc:
        return False, f"marker unreadable ({exc}): {marker}"
    if not text.startswith("verified "):
        return False, f"marker malformed (missing 'verified ' prefix): {marker}"
    fields = {}
    for token in text.split()[1:]:
        if "=" in token:
            k, v = token.split("=", 1)
            fields[k] = v
    expected_sha = compute_proof_sources_sha256(proof_dir)
    recorded_sha = fields.get("sources_sha256", "")
    if expected_sha:
        if not recorded_sha:
            return False, f"marker missing sources_sha256 digest: {marker}"
        if recorded_sha != expected_sha:
            return False, f"marker stale (sources_sha256 mismatch: {recorded_sha[:12]} != {expected_sha[:12]}): {marker}"
    marker_mtime = marker.stat().st_mtime
    root = Path(proof_dir) if proof_dir is not None else (REPO_ROOT / "verification" / "rattle")
    if root.is_dir():
        for p in root.rglob("*"):
            if p.is_file() and (p.suffix in (".rt", ".antt") or p.name in ("BUILD.bazel", "MODULE.bazel")):
                if p.stat().st_mtime > marker_mtime:
                    return False, f"marker older than {p.name}: {marker}"
    bin_path = Path(binary_path) if binary_path is not None else RATTLE
    if bin_path.is_file() and bin_path.stat().st_mtime > marker_mtime:
        return False, f"marker older than Rattle binary {bin_path}: {marker}"
    return True, "fresh"


def proof_marker_paths():
    override = os.environ.get("PROOF_MARKER", "").strip()
    paths = []
    if override:
        paths.append(Path(override))
    paths.append(RATTLE.parent / ".verified-proofs")
    paths.append(REPO_ROOT / "target" / "rattle-verified-proofs")
    return paths

# (name, method, path, extra oha args) - a mix of what httpbin is used for
WORKLOADS = [
    ("get", "GET", "/get?a=1&b=dos", []),
    ("post-json", "POST", "/post", ["-T", "application/json", "-d", json.dumps(
        {"user": "ana", "items": [1, 2, 3], "note": "hola mundo", "nested": {"k": True}})]),
    ("headers", "GET", "/headers", ["-H", "X-Custom: valor", "-H", "Accept-Language: es-CO"]),
    ("gzip", "GET", "/gzip", []),
    ("bytes", "GET", "/bytes/4096?seed=42", []),
]


def log(msg):
    line = f"[{datetime.datetime.now().isoformat(timespec='seconds')}] {msg}"
    print(line, flush=True)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a") as f:
        f.write(line + "\n")


def tree(proc):
    try:
        return [proc] + proc.children(recursive=True)
    except psutil.NoSuchProcess:
        return []


def cpu_seconds(proc):
    total = 0.0
    for p in tree(proc):
        try:
            t = p.cpu_times()
            total += t.user + t.system
        except psutil.NoSuchProcess:
            pass
    return total


def footprint_mb(pid):
    if LINUX:  # closest Linux equivalent: PSS, which splits shared pages between the processes that share them
        try:
            m = re.search(r"^Pss:\s+(\d+) kB", Path(f"/proc/{pid}/smaps_rollup").read_text(), re.M)
        except OSError:
            return None
        return int(m.group(1)) / 1024 if m else None
    out = subprocess.run(["footprint", "-p", str(pid)], capture_output=True, text=True).stdout
    m = re.search(r"Footprint:\s+([\d.]+)\s*([KMG]B)", out)
    if not m:
        return None
    v, unit = float(m.group(1)), m.group(2)
    return v / 1024 if unit == "KB" else v * 1024 if unit == "GB" else v


def memory(proc):
    rss = 0.0
    fp = 0.0
    pss = 0.0
    pss_seen = False
    procs = tree(proc)
    for p in procs:
        try:
            rss += p.memory_info().rss / 2**20
            m_fp = footprint_mb(p.pid)
            if m_fp is not None:
                fp += m_fp
                if LINUX:
                    pss += m_fp
                    pss_seen = True
        except psutil.NoSuchProcess:
            pass
    return {
        "rss_mb": round(rss, 2),
        "pss_mb": round(pss, 2) if pss_seen else None,
        "footprint_mb": round(fp, 2),
        "processes": len(procs),
    }


def start(variant):
    # gunicorn reads these from the environment: drop them so only the flags above set the workers
    env = {k: v for k, v in os.environ.items() if k not in ("WEB_CONCURRENCY", "GUNICORN_CMD_ARGS")}
    env["BIND"] = f"127.0.0.1:{PORT}"
    env.update(resolve_variant_env(variant))
    cwd = (
        REPO_ROOT if variant.startswith("httpbin_mh") else
        PY if variant.startswith("py") else
        RS_AXUM.parents[2] if variant.startswith("rust-axum") else
        GO.parent if variant.startswith("go") else
        RATTLE.parent if variant.startswith("rattle") else None
    )
    p = subprocess.Popen(pinned(SERVER_CPUS, VARIANTS[variant]), cwd=cwd, env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    proc = psutil.Process(p.pid)
    for _ in range(100):
        try:
            subprocess.run(["curl", "-sf", "-o", "/dev/null", f"http://127.0.0.1:{PORT}/get"], check=True)
            break
        except subprocess.CalledProcessError:
            time.sleep(0.1)
    else:
        raise RuntimeError(f"{variant} did not start")
    return p, proc


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(timeout=10)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=10)
        except Exception:
            pass


def oha(method, path, extra, duration, concurrency=None, rate=None):
    cmd = ["oha", "--no-tui", "--output-format", "json", "-z", f"{duration}s", "-m", method,
           "-H", "Host: httpbin.test", *extra]
    if rate:
        cmd += ["-q", str(rate), "-c", "64"]
    else:
        cmd += ["-c", str(concurrency)]
    cmd.append(f"http://127.0.0.1:{PORT}{path}")
    done = subprocess.run(pinned(LOAD_CPUS, cmd), capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"oha failed (exit {done.returncode}): {done.stderr.strip()}")
    r = json.loads(done.stdout)
    s = r["summary"]
    pct = r.get("latencyPercentiles", {})
    codes = r.get("statusCodeDistribution", {})
    return {
        "requests": sum(int(v) for v in codes.values()),
        "status_codes": codes,
        "rps": round(s["requestsPerSec"], 1),
        "p50_ms": round(pct.get("p50", 0) * 1000, 3),
        "p95_ms": round(pct.get("p95", 0) * 1000, 3),
        "p99_ms": round(pct.get("p99", 0) * 1000, 3),
        "p999_ms": round(pct.get("p99.9", 0) * 1000, 3),
        "max_ms": round(s.get("slowest", 0) * 1000, 3),
        "success_rate": s["successRate"],
        "errors": r.get("errorDistribution", {}),
    }


def wait_for_quiet(max_load, timeout=600):
    """Waits (up to timeout s) until the 1-minute load average is below max_load."""
    t0 = time.time()
    while os.getloadavg()[0] > max_load and time.time() - t0 < timeout:
        time.sleep(5)
    return round(os.getloadavg()[0], 2)


def version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    except OSError:
        return None


def detect_linux_machine(cpuinfo_text=None):
    """Return CPU model string from /proc/cpuinfo with safe ARM64 Linux fallbacks."""
    if cpuinfo_text is None:
        try:
            cpuinfo_text = Path("/proc/cpuinfo").read_text()
        except OSError:
            cpuinfo_text = ""
    for pattern in (
        r"^model name\s*:\s*(.+)$",
        r"^Model\s*:\s*(.+)$",
        r"^Hardware\s*:\s*(.+)$",
        r"^CPU part\s*:\s*(.+)$",
    ):
        m = re.search(pattern, cpuinfo_text, re.M)
        if m and m.group(1).strip():
            return m.group(1).strip()
    return platform.processor() or platform.machine() or "unknown"


def measure(variant, duration, rate, concurrency):
    p, proc = start(variant)
    try:
        for name, method, path, extra in WORKLOADS:  # warm-up
            oha(method, path, extra, 1, concurrency=8)
        time.sleep(1)
        result = {"variant": variant, "idle": memory(proc), "workloads": {}}
        peak = {"rss_mb": 0.0, "pss_mb": 0.0, "footprint_mb": 0.0}
        for name, method, path, extra in WORKLOADS:
            c0 = cpu_seconds(proc)
            closed = oha(method, path, extra, duration, concurrency=concurrency)
            closed["cpu_s_per_1k"] = round((cpu_seconds(proc) - c0) / max(closed["requests"], 1) * 1000, 4)
            m = memory(proc)
            peak = {k: max(peak[k], m[k] or 0.0) for k in peak}
            c0 = cpu_seconds(proc)
            opened = oha(method, path, extra, duration, rate=rate)
            opened["cpu_s_per_1k"] = round((cpu_seconds(proc) - c0) / max(opened["requests"], 1) * 1000, 4)
            m = memory(proc)
            peak = {k: max(peak[k], m[k] or 0.0) for k in peak}
            result["workloads"][name] = {"closed": closed, "open": opened}
            log(f"{variant:12s} {name:10s} max {closed['rps']:>9} rps | at {rate} rps p50 "
                f"{opened['p50_ms']} ms p95 {opened['p95_ms']} ms p99 {opened['p99_ms']} ms "
                f"cpu/1k {opened['cpu_s_per_1k']} s pss {peak['pss_mb']} MB")
        result["peak"] = peak
        return result
    finally:
        stop(p)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--duration", type=int, default=15)
    ap.add_argument("--rate", type=int, default=400, help="open-loop requests per second")
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--variants", nargs="*", default=["httpbin_mh"])
    ap.add_argument("--max-load", type=float, default=2.5, help="wait for the load average to drop below this")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument(
        "--allow-unproved",
        action="store_true",
        default=os.environ.get("ALLOW_UNPROVED", "") == "1",
        help="explicitly opt in to benchmarking an unproved Rattle binary built with --unproved",
    )
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    if args.dry:
        args.rounds, args.duration, args.rate = 1, 2, 100

    if "rattle" in args.variants and not args.allow_unproved:
        candidates = proof_marker_paths()
        reasons = []
        fresh = False
        for p in candidates:
            ok, reason = is_proof_marker_fresh(p)
            if ok:
                fresh = True
                break
            reasons.append(reason)
        if not fresh:
            raise SystemExit(
                "error: refusing to benchmark `rattle` variant without a fresh verified proof marker "
                f"(checked: {'; '.join(reasons)}); run verified proofs via "
                "`bench/rattle-benchmark/tools/proofs.sh` or pass --allow-unproved (or ALLOW_UNPROVED=1) "
                "to explicitly opt in."
            )

    load = os.getloadavg()
    meta = {
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "machine": (detect_linux_machine() if LINUX
                    else version(["sysctl", "-n", "machdep.cpu.brand_string"])),
        "memory_gb": (os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**30 if LINUX
                      else int(version(["sysctl", "-n", "hw.memsize"]) or 0) // 2**30),
        "rustc": version(["rustc", "-V"]),
        "go": version(["go", "version"]),
        "python": version([str(PY / ".venv/bin/python"), "-V"]),
        "gunicorn": version([str(PY / ".venv/bin/gunicorn"), "--version"]),
        "build_profiles": {
            "httpbin_mh": "cargo build --release -p bench --bin httpbin_mh (marbhttp-header/body zero-dep)",
            "httpbin_mh-mi": "same binary as httpbin_mh, LD_PRELOAD libmimalloc",
            "rust": "opt-level 3, flate2 with system zlib (agent's choice)",
            "rust-cached": "same as rust",
            "rust-axum": "opt-level 3, lto thin, codegen-units 1, flate2 default backend (agent's choice)",
            "go-v2": "go build with default flags (GOGC=100, GOMAXPROCS=cores)",
            "go": "go build with default flags (GOGC=100)", "go-gogc": "same binary as go, env GOGC=400",
            "rattle": (
                "rattle build --unproved -O3, library at O3 (explicit --allow-unproved opt-in)"
                if args.allow_unproved
                else "rattle build -O3, library at O3 (verified)"
            ),
            "rattle-src-rustc": "same source, rustc -C opt-level=3 -C codegen-units=1 -C lto=fat",
            "rattle-src-rustc-mi": "same binary, LD_PRELOAD libmimalloc 3.2.8",
        },
        "order": "rotated every round",
        "macos": platform.mac_ver()[0],
        "platform": platform.platform(),
        "server_cpus": SERVER_CPUS, "load_cpus": LOAD_CPUS,
        "footprint_is": "PSS (smaps_rollup)" if LINUX else "macOS physical footprint",
        "cores": CORES,
        "load_before": [round(x, 2) for x in load],
        "rounds": args.rounds, "duration_s": args.duration, "open_rate_rps": args.rate,
        "closed_concurrency": args.concurrency,
        "variants": {k: " ".join(v).replace(str(REPO_ROOT) + "/", "") for k, v in VARIANTS.items() if k in args.variants},
        "workloads": [w[0] + " " + w[1] + " " + w[2] for w in WORKLOADS],
        "load_generator": version(["oha", "--version"]),
    }
    log(f"start {meta}")
    runs = []
    for r in range(args.rounds):
        # rotate the order every round so no variant always runs first or last
        order = args.variants[r % len(args.variants):] + args.variants[:r % len(args.variants)]
        for v in order:
            load = wait_for_quiet(args.max_load)
            res = measure(v, args.duration, args.rate, args.concurrency)
            res["round"] = r
            res["load_at_start"] = load
            runs.append(res)
    out = {"meta": meta, "runs": runs}
    if not args.dry:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out, indent=2))
        log(f"wrote {args.out}")
    else:
        print(json.dumps(runs[0]["idle"]), json.dumps(runs[0]["peak"]))


if __name__ == "__main__":
    main()
