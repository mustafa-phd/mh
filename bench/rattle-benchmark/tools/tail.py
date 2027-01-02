"""Tail-latency test: does Go's garbage collector show up in the slowest requests?

Discord moved Read States from Go to Rust because of latency spikes from Go's GC.
This runs each compiled port (including httpbin_mh) under the same sustained open-loop
load on a route that allocates a lot per request (POST /post with a ~64 KB JSON body:
httpbin parses it and echoes it back), and records the latency percentiles, the slowest
request and memory. For Go it also captures GODEBUG=gctrace=1 to count GC cycles
and their stop-the-world pause times during the run.

Usage:
  uv run --with psutil python3 bench/rattle-benchmark/tools/tail.py --variants httpbin_mh --rounds 3 --duration 30 --rate 1000
Writes bench/rattle-benchmark/results/tail.json (every run kept).
"""

import argparse
import datetime
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import psutil

from bench import LINUX, LOAD_CPUS, SERVER_CPUS, PeakMemorySampler, cpu_seconds, footprint_mb, memory, oha_supports_latency_correction, pinned, proof_marker_paths, resolve_competitors_dir, resolve_mh_bin, resolve_variant_env, tree

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
OUT = ROOT / "results" / "tail.json"
PORT = 18110
BINS = {
    "httpbin_mh": (REPO_ROOT / "target/release/httpbin_mh", REPO_ROOT),
    "httpbin_mh-mi": (REPO_ROOT / "target/release/httpbin_mh", REPO_ROOT),
    "rust-cached": (ROOT / "httpbin-rs/target-perf/release/httpbin-rs", None),
    "rust-axum": (ROOT / "httpbin-rs-axum/target/release/httpbin-rs-axum", ROOT / "httpbin-rs-axum"),
    "rust-axum-mi": (ROOT / "httpbin-rs-axum/target/release/httpbin-rs-axum", ROOT / "httpbin-rs-axum"),
    "go-v2": (ROOT / "httpbin-go-v2.bin", ROOT / "httpbin-go"),
    "go": (ROOT / "httpbin-go/httpbin-go", ROOT / "httpbin-go"),
    "go-gogc": (ROOT / "httpbin-go/httpbin-go", ROOT / "httpbin-go"),
    "rattle": (ROOT / "httpbin-rattle/httpbin-rattle", ROOT / "httpbin-rattle"),
    "rattle-src-rustc": (ROOT / "httpbin-rattle-rustc/httpbin-rattle-rustc", ROOT / "httpbin-rattle-rustc"),
    "rattle-src-rustc-mi": (ROOT / "httpbin-rattle-rustc/httpbin-rattle-rustc", ROOT / "httpbin-rattle-rustc"),
}


def resolve_bin(variant, competitors_dir=None):
    if variant in ("httpbin_mh", "httpbin_mh-mi"):
        return resolve_mh_bin(), REPO_ROOT
    if variant not in BINS:
        raise SystemExit(f"error: unknown variant '{variant}' (known: {', '.join(sorted(BINS))})")
    cdir = resolve_competitors_dir(competitors_dir)
    if cdir == ROOT:
        return BINS[variant]
    ext_bins = {
        "rust-cached": (cdir / "httpbin-rs/target-perf/release/httpbin-rs", None),
        "rust-axum": (cdir / "httpbin-rs-axum/target/release/httpbin-rs-axum", cdir / "httpbin-rs-axum"),
        "rust-axum-mi": (cdir / "httpbin-rs-axum/target/release/httpbin-rs-axum", cdir / "httpbin-rs-axum"),
        "go-v2": (cdir / "httpbin-go-v2.bin", cdir / "httpbin-go"),
        "go": (cdir / "httpbin-go/httpbin-go", cdir / "httpbin-go"),
        "go-gogc": (cdir / "httpbin-go/httpbin-go", cdir / "httpbin-go"),
        "rattle": (cdir / "httpbin-rattle/httpbin-rattle", cdir / "httpbin-rattle"),
        "rattle-src-rustc": (cdir / "httpbin-rattle-rustc/httpbin-rattle-rustc", cdir / "httpbin-rattle-rustc"),
        "rattle-src-rustc-mi": (cdir / "httpbin-rattle-rustc/httpbin-rattle-rustc", cdir / "httpbin-rattle-rustc"),
    }
    return ext_bins[variant]


def validate_variants(variants, competitors_dir=None):
    if not variants:
        raise SystemExit("error: --variants must specify at least one variant")
    for v in variants:
        binary, _ = resolve_bin(v, competitors_dir=competitors_dir)
        if not Path(binary).is_file():
            raise SystemExit(f"error: variant '{v}' binary not found: {binary}")

GCTRACE_RE = re.compile(r"gc (\d+) @[\d.]+s \d+%: ([\d.]+)\+([\d.]+)\+([\d.]+) ms clock")


def body(size_kb=64):
    # deterministic payload: a list of small records, like a typical JSON API body
    items = []
    i = 0
    while len(json.dumps(items)) < size_kb * 1024:
        items.append({"id": i, "name": f"item-{i}", "tags": ["a", "b", "c"], "price": i * 1.5, "ok": i % 2 == 0})
        i += 1
    return json.dumps({"items": items})


def oha(path_body, duration, rate):
    cmd = ["oha", "--no-tui", "--output-format", "json", "-z", f"{duration}s", "-m", "POST",
           "-H", "Host: httpbin.test", "-T", "application/json", "-D", path_body,
           "-q", str(rate), "-c", "64"]
    if oha_supports_latency_correction():
        cmd.append("--latency-correction")
    cmd.append(f"http://127.0.0.1:{PORT}/post")
    run_timeout = max(30, int(duration) + 60)
    done = subprocess.run(pinned(LOAD_CPUS, cmd), capture_output=True, text=True, timeout=run_timeout)
    if done.returncode != 0:
        raise RuntimeError(f"oha failed (exit {done.returncode}): {done.stderr.strip()}")
    r = json.loads(done.stdout)
    s, pct = r["summary"], r.get("latencyPercentiles", {})
    codes = r.get("statusCodeDistribution", {})
    errors = r.get("errorDistribution", {})
    requests = sum(int(v) for v in codes.values())
    success_rate = s.get("successRate", 1.0)
    non_2xx = {k: v for k, v in codes.items() if not (200 <= int(k) < 300)}
    if requests == 0 or errors or success_rate < 1.0 or non_2xx:
        raise RuntimeError(
            f"oha HTTP failures on POST /post: requests={requests}, "
            f"successRate={success_rate}, non_2xx={non_2xx}, errors={errors}"
        )
    ms = lambda k: round(pct.get(k, 0) * 1000, 3)
    return {"requests": requests, "status_codes": codes,
            "rps": round(s["requestsPerSec"], 1), "p50_ms": ms("p50"), "p90_ms": ms("p90"),
            "p95_ms": ms("p95"), "p99_ms": ms("p99"), "p999_ms": ms("p99.9"), "p9999_ms": ms("p99.99"),
            "max_ms": round(s.get("slowest", 0) * 1000, 3), "errors": errors}


def run(variant, path_body, duration, rate, competitors_dir=None):
    binary, cwd = resolve_bin(variant, competitors_dir=competitors_dir)
    env = dict(os.environ, BIND=f"127.0.0.1:{PORT}", **resolve_variant_env(variant))
    trace = None
    if variant.startswith("go"):
        env["GODEBUG"] = "gctrace=1"
        trace = tempfile.NamedTemporaryFile("w+", suffix=".gctrace", delete=False)
    p = subprocess.Popen(pinned(SERVER_CPUS, [str(binary)]), cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                         stderr=trace or subprocess.DEVNULL, start_new_session=True)
    try:
        proc = psutil.Process(p.pid)
        for _ in range(100):
            try:
                if subprocess.run(["curl", "-sf", "-o", "/dev/null", f"http://127.0.0.1:{PORT}/get"], timeout=5).returncode == 0:
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError(f"{variant} did not start")
        oha(path_body, 3, max(1, rate // 2))  # warm-up
        mark = trace.tell() if trace else 0
        if trace:
            trace.flush()
            mark = os.path.getsize(trace.name)
        c0 = cpu_seconds(proc)
        with PeakMemorySampler(proc) as sampler:
            res = oha(path_body, duration, rate)
        res["cpu_s_per_1k"] = round((cpu_seconds(proc) - c0) / max(res["requests"], 1) * 1000, 4)
        peak_mem = sampler.peak()
        res["peak_rss_mb"] = peak_mem["rss_mb"]
        res["peak_pss_mb"] = peak_mem["pss_mb"]
        res["peak_footprint_mb"] = peak_mem["footprint_mb"]
        after_mem = memory(proc)
        res["rss_mb_after"] = after_mem["rss_mb"]
        res["pss_mb_after"] = after_mem["pss_mb"]
        if trace:
            trace.flush()
            with open(trace.name) as f:
                f.seek(mark)
                cycles = [m for m in GCTRACE_RE.finditer(f.read())]
            stw = [float(m.group(2)) + float(m.group(4)) for m in cycles]  # sweep term + mark term (stop-the-world)
            res["gc"] = {"cycles": len(cycles), "stw_ms_total": round(sum(stw), 3),
                         "stw_ms_max": round(max(stw), 3) if stw else 0,
                         "concurrent_mark_ms_total": round(sum(float(m.group(3)) for m in cycles), 3)}
        res["variant"] = variant
        return res
    finally:
        try:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait(timeout=10)
        except ProcessLookupError:
            pass
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait(timeout=10)
        finally:
            if trace:
                trace.close()
                try:
                    os.unlink(trace.name)
                except FileNotFoundError:
                    pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--rate", type=int, default=3000)
    ap.add_argument("--size-kb", type=int, default=64)
    ap.add_argument("--variants", nargs="*", default=["httpbin_mh"])
    ap.add_argument(
        "--competitors-dir",
        default=None,
        help="directory containing external competitor ports (defaults to $RATTLE_BENCHMARK_COMPETITORS_DIR or bench/rattle-benchmark)",
    )
    ap.add_argument(
        "--allow-unproved",
        action="store_true",
        default=os.environ.get("ALLOW_UNPROVED", "") == "1",
        help="explicitly opt in to benchmarking an unproved Rattle binary built with --unproved",
    )
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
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
    payload = ROOT / "results" / f"tail-body-{args.size_kb}k.json"
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_text(body(args.size_kb))
    try:
        go_ver = subprocess.run(["go", "version"], capture_output=True, text=True).stdout.strip()
    except OSError:
        go_ver = None
    meta = {"date": datetime.datetime.now().isoformat(timespec="seconds"),
            "go": go_ver,
            "workload": f"POST /post, {payload.stat().st_size} byte JSON body, open loop {args.rate} rps, c=64",
            "size_kb": args.size_kb,
            "rate_rps": args.rate,
            "load_before": [round(x, 2) for x in os.getloadavg()],
            "duration_s": args.duration, "rounds": args.rounds, "order": "rotated every round",
            "server_cpus": SERVER_CPUS, "load_cpus": LOAD_CPUS,
            "go_gc": "defaults (GOGC=100); gctrace stop-the-world = sweep termination + mark termination"}
    runs = []
    for r in range(args.rounds):
        order = args.variants[r % len(args.variants):] + args.variants[:r % len(args.variants)]
        for v in order:
            t0 = time.time()
            while os.getloadavg()[0] > 2.5 and time.time() - t0 < 600:
                time.sleep(5)
            load = round(os.getloadavg()[0], 2)
            res = run(v, str(payload), args.duration, args.rate, competitors_dir=comp_dir)
            res["round"] = r
            res["load_at_start"] = load
            runs.append(res)
            print(json.dumps({k: res.get(k) for k in ("variant", "rps", "p50_ms", "p95_ms", "p99_ms", "p999_ms", "max_ms", "pss_mb_after", "gc")}), flush=True)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"meta": meta, "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
