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
import threading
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


def proof_marker_paths(competitors_dir=None):
    override = os.environ.get("PROOF_MARKER", "").strip()
    paths = []
    if override:
        paths.append(Path(override))
    cdir = resolve_competitors_dir(competitors_dir)
    paths.append(cdir / "httpbin-rattle" / ".verified-proofs")
    if cdir != ROOT:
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


def resolve_mh_bin():
    target_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    base = Path(target_dir) if target_dir else (REPO_ROOT / "target")
    return base / "release" / "httpbin_mh"


def resolve_competitors_dir(cli_dir=None):
    if cli_dir:
        return Path(cli_dir)
    env_dir = os.environ.get("RATTLE_BENCHMARK_COMPETITORS_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return ROOT


def variant_cmd(variant, competitors_dir=None):
    if variant in ("httpbin_mh", "httpbin_mh-mi"):
        return [str(resolve_mh_bin())]
    if variant not in VARIANTS:
        raise SystemExit(f"error: unknown variant '{variant}' (known: {', '.join(sorted(VARIANTS))})")
    cdir = resolve_competitors_dir(competitors_dir)
    if cdir == ROOT:
        return list(VARIANTS[variant])
    py = cdir / "httpbin-py"
    rs = cdir / "httpbin-rs" / "target" / "release" / "httpbin-rs"
    rs_perf = cdir / "httpbin-rs" / "target-perf" / "release" / "httpbin-rs"
    rs_axum = cdir / "httpbin-rs-axum" / "target" / "release" / "httpbin-rs-axum"
    go = cdir / "httpbin-go" / "httpbin-go"
    go_v2 = cdir / "httpbin-go-v2.bin"
    rattle_bin = cdir / "httpbin-rattle" / "httpbin-rattle"
    rattle_rustc = cdir / "httpbin-rattle-rustc" / "httpbin-rattle-rustc"
    ext_variants = {
        "py-original": [str(py / ".venv/bin/gunicorn"), "-b", f"127.0.0.1:{PORT}", "--no-control-socket",
                        "httpbin:app", "-k", "gevent"],
        "py-tuned": [str(py / ".venv/bin/gunicorn"), "-b", f"127.0.0.1:{PORT}", "--no-control-socket",
                     "httpbin:app", "-k", "gevent", "-w", str(CORES)],
        "rust": [str(rs)],
        "rust-cached": [str(rs_perf)],
        "rust-axum": [str(rs_axum)],
        "go-v2": [str(go_v2)],
        "go": [str(go)],
        "go-gogc": [str(go)],
        "rust-axum-mi": [str(rs_axum)],
        "rattle": [str(rattle_bin)],
        "rattle-src-rustc": [str(rattle_rustc)],
        "rattle-src-rustc-mi": [str(rattle_rustc)],
    }
    return list(ext_variants[variant])


def validate_variants(variants, competitors_dir=None):
    if not variants:
        raise SystemExit("error: --variants must specify at least one variant")
    for v in variants:
        cmd = variant_cmd(v, competitors_dir=competitors_dir)
        exe = Path(cmd[0])
        if not exe.is_file():
            raise SystemExit(f"error: variant '{v}' binary not found: {exe}")


def start(variant, competitors_dir=None):
    # gunicorn reads these from the environment: drop them so only the flags above set the workers
    env = {k: v for k, v in os.environ.items() if k not in ("WEB_CONCURRENCY", "GUNICORN_CMD_ARGS")}
    env["BIND"] = f"127.0.0.1:{PORT}"
    env.update(resolve_variant_env(variant))
    cdir = resolve_competitors_dir(competitors_dir)
    cwd = (
        REPO_ROOT if variant.startswith("httpbin_mh") else
        (cdir / "httpbin-py") if variant.startswith("py") else
        (cdir / "httpbin-rs-axum") if variant.startswith("rust-axum") else
        (cdir / "httpbin-go") if variant.startswith("go") else
        (cdir / "httpbin-rattle") if variant.startswith("rattle") else None
    )
    p = subprocess.Popen(pinned(SERVER_CPUS, variant_cmd(variant, competitors_dir=cdir)), cwd=cwd, env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        proc = psutil.Process(p.pid)
        for _ in range(100):
            try:
                subprocess.run(["curl", "-sf", "-o", "/dev/null", f"http://127.0.0.1:{PORT}/get"], check=True, timeout=5)
                break
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                time.sleep(0.1)
        else:
            raise RuntimeError(f"{variant} did not start")
        return p, proc
    except Exception:
        stop(p)
        raise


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


_OHA_LATENCY_CORRECTION = None


def oha_supports_latency_correction():
    global _OHA_LATENCY_CORRECTION
    if _OHA_LATENCY_CORRECTION is None:
        try:
            probe = subprocess.run(["oha", "--help"], capture_output=True, text=True, timeout=5)
            _OHA_LATENCY_CORRECTION = probe.returncode == 0 and "--latency-correction" in (probe.stdout + probe.stderr)
        except (OSError, subprocess.TimeoutExpired):
            _OHA_LATENCY_CORRECTION = False
    return _OHA_LATENCY_CORRECTION


def oha(method, path, extra, duration, concurrency=None, rate=None):
    cmd = ["oha", "--no-tui", "--output-format", "json", "-z", f"{duration}s", "-m", method,
           "-H", "Host: httpbin.test", *extra]
    if rate:
        cmd += ["-q", str(rate), "-c", "64"]
        if oha_supports_latency_correction():
            cmd.append("--latency-correction")
    else:
        cmd += ["-c", str(concurrency)]
    cmd.append(f"http://127.0.0.1:{PORT}{path}")
    run_timeout = max(30, int(duration) + 60)
    done = subprocess.run(pinned(LOAD_CPUS, cmd), capture_output=True, text=True, timeout=run_timeout)
    if done.returncode != 0:
        raise RuntimeError(f"oha failed (exit {done.returncode}): {done.stderr.strip()}")
    r = json.loads(done.stdout)
    s = r["summary"]
    pct = r.get("latencyPercentiles", {})
    codes = r.get("statusCodeDistribution", {})
    errors = r.get("errorDistribution", {})
    requests = sum(int(v) for v in codes.values())
    success_rate = s.get("successRate", 0.0)
    non_2xx = {k: v for k, v in codes.items() if not (200 <= int(k) < 300)}
    if requests == 0 or errors or success_rate < 1.0 or non_2xx:
        raise RuntimeError(
            f"oha HTTP failures on {method} {path}: requests={requests}, "
            f"successRate={success_rate}, non_2xx={non_2xx}, errors={errors}"
        )
    return {
        "requests": requests,
        "status_codes": codes,
        "rps": round(s["requestsPerSec"], 1),
        "p50_ms": round(pct.get("p50", 0) * 1000, 3),
        "p95_ms": round(pct.get("p95", 0) * 1000, 3),
        "p99_ms": round(pct.get("p99", 0) * 1000, 3),
        "p999_ms": round(pct.get("p99.9", 0) * 1000, 3),
        "max_ms": round(s.get("slowest", 0) * 1000, 3),
        "success_rate": success_rate,
        "errors": errors,
    }


def wait_for_quiet(max_load, timeout=600):
    """Waits (up to timeout s) until the 1-minute load average is below max_load."""
    t0 = time.time()
    while os.getloadavg()[0] > max_load and time.time() - t0 < timeout:
        time.sleep(5)
    return round(os.getloadavg()[0], 2)


def version(cmd):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return done.stdout.strip() if done.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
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


def merge_peak_memory(peak, sample):
    """Return element-wise maximum of memory metrics while preserving None PSS on non-Linux."""
    out = dict(peak)
    for k in ("rss_mb", "footprint_mb"):
        val = sample.get(k)
        if val is not None:
            out[k] = max(out.get(k, 0.0) or 0.0, val)
    pss = sample.get("pss_mb")
    if pss is not None:
        cur = out.get("pss_mb")
        out["pss_mb"] = pss if cur is None else max(cur, pss)
    return out


class PeakMemorySampler:
    """Continuously samples process-tree memory in a background thread during active load."""

    def __init__(self, proc, interval_s=0.1, sample_fn=None):
        self._proc = proc
        self._interval_s = interval_s
        self._sample_fn = memory if sample_fn is None else sample_fn
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._peak = {"rss_mb": 0.0, "pss_mb": None, "footprint_mb": 0.0}
        self._samples = 0
        self._thread = None

    def _record(self, sample):
        if not sample:
            return
        with self._lock:
            self._samples += 1
            self._peak = merge_peak_memory(self._peak, sample)

    def _run(self):
        while not self._stop.is_set():
            try:
                self._record(self._sample_fn(self._proc))
            except Exception:
                pass
            if self._stop.wait(self._interval_s):
                break

    def start(self):
        self._stop.clear()
        try:
            self._record(self._sample_fn(self._proc))
        except Exception:
            pass
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=max(1.0, self._interval_s * 5))
            self._thread = None
        try:
            self._record(self._sample_fn(self._proc))
        except Exception:
            pass
        return self.peak()

    def peak(self):
        with self._lock:
            return dict(self._peak)

    @property
    def sample_count(self):
        with self._lock:
            return self._samples

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False


def measure(variant, duration, rate, concurrency, competitors_dir=None):
    p, proc = start(variant, competitors_dir=competitors_dir)
    try:
        for name, method, path, extra in WORKLOADS:  # warm-up
            oha(method, path, extra, 1, concurrency=8)
        time.sleep(1)
        result = {"variant": variant, "idle": memory(proc), "workloads": {}}
        peak = {"rss_mb": 0.0, "pss_mb": None, "footprint_mb": 0.0}
        for name, method, path, extra in WORKLOADS:
            c0 = cpu_seconds(proc)
            with PeakMemorySampler(proc) as sampler:
                closed = oha(method, path, extra, duration, concurrency=concurrency)
            closed["cpu_s_per_1k"] = round((cpu_seconds(proc) - c0) / max(closed["requests"], 1) * 1000, 4)
            peak = merge_peak_memory(peak, sampler.peak())
            c0 = cpu_seconds(proc)
            with PeakMemorySampler(proc) as sampler:
                opened = oha(method, path, extra, duration, rate=rate)
            opened["cpu_s_per_1k"] = round((cpu_seconds(proc) - c0) / max(opened["requests"], 1) * 1000, 4)
            peak = merge_peak_memory(peak, sampler.peak())
            result["workloads"][name] = {"closed": closed, "open": opened}
            pss_disp = peak["pss_mb"] if peak["pss_mb"] is not None else peak["footprint_mb"]
            log(f"{variant:12s} {name:10s} max {closed['rps']:>9} rps | at {rate} rps p50 "
                f"{opened['p50_ms']} ms p95 {opened['p95_ms']} ms p99 {opened['p99_ms']} ms "
                f"cpu/1k {opened['cpu_s_per_1k']} s pss {pss_disp} MB")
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
    ap.add_argument(
        "--competitors-dir",
        default=None,
        help="directory containing external competitor ports (defaults to $RATTLE_BENCHMARK_COMPETITORS_DIR or bench/rattle-benchmark)",
    )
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
    comp_dir = resolve_competitors_dir(args.competitors_dir)
    validate_variants(args.variants, competitors_dir=comp_dir)

    if "rattle" in args.variants and not args.allow_unproved:
        candidates = proof_marker_paths(competitors_dir=comp_dir)
        if not any(p.is_file() for p in candidates):
            raise SystemExit(
                "error: refusing to benchmark `rattle` variant without verified proof marker "
                f"(checked: {', '.join(str(p) for p in candidates)}); run verified proofs via "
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
        "variants": {k: " ".join(variant_cmd(k, competitors_dir=comp_dir)).replace(str(REPO_ROOT) + "/", "") for k in args.variants},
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
            res = measure(v, args.duration, args.rate, args.concurrency, competitors_dir=comp_dir)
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
