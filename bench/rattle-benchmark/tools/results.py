"""Medians and ratios behind benchmark figures (supports httpbin_mh and original variants).

Usage:
  python3 bench/rattle-benchmark/tools/results.py --data bench/rattle-benchmark/results
Writes <data>/results.json.
"""
import argparse
import json
from pathlib import Path
from statistics import median


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(Path(__file__).resolve().parent.parent / "results"),
                    help="Directory containing bench.json, tail.json, builds.json, and/or proofs.jsonl")
    args = ap.parse_args()
    data = Path(args.data)

    bench = json.loads((data / "bench.json").read_text()) if (data / "bench.json").exists() else {"runs": []}
    tail = json.loads((data / "tail.json").read_text()) if (data / "tail.json").exists() else {"runs": []}
    builds = json.loads((data / "builds.json").read_text()) if (data / "builds.json").exists() else {"medians": {}}
    proofs = (
        [json.loads(l) for l in (data / "proofs.jsonl").read_text().splitlines() if l.strip()]
        if (data / "proofs.jsonl").exists() else []
    )

    servers, latency = {}, {}
    for name in dict.fromkeys(r["variant"] for r in bench.get("runs", [])):
        runs = [r for r in bench["runs"] if r["variant"] == name]
        med = lambda f: median(f(r) for r in runs)
        idle_pss_vals = [r["idle"]["pss_mb"] for r in runs if r["idle"].get("pss_mb") is not None]
        peak_pss_vals = [r["peak"]["pss_mb"] for r in runs if r.get("peak", {}).get("pss_mb") is not None]
        get_open = [r["workloads"]["get"]["open"] for r in runs if "get" in r.get("workloads", {})]
        entry = {
            "rounds": len(runs),
            "idle_mb": round(med(lambda r: r["idle"]["footprint_mb"]), 2),
            "idle_pss_mb": round(median(idle_pss_vals), 2) if idle_pss_vals else round(med(lambda r: r["idle"]["footprint_mb"]), 2),
            "peak_pss_mb": round(median(peak_pss_vals), 2) if peak_pss_vals else round(med(lambda r: r.get("peak", {}).get("footprint_mb", 0.0)), 2),
            "max_rps": {w: round(med(lambda r: r["workloads"][w]["closed"]["rps"])) for w in runs[0]["workloads"]},
            "rps_range": {w: [round(f(r["workloads"][w]["closed"]["rps"] for r in runs)) for f in (min, max)] for w in runs[0]["workloads"]},
            "cpu_ms_per_request_get_400rps": round(med(lambda r: r["workloads"]["get"]["open"]["cpu_s_per_1k"]), 3),
        }
        if get_open:
            entry["get_open_latency_ms"] = {
                k: round(median(o[k] for o in get_open if k in o), 3)
                for k in ("p50_ms", "p95_ms", "p99_ms", "p999_ms", "max_ms")
                if any(k in o for o in get_open)
            }
        servers[name] = entry
    for name in dict.fromkeys(r["variant"] for r in tail.get("runs", [])):
        runs = [r for r in tail["runs"] if r["variant"] == name]
        lat_keys = [k for k in ("p50_ms", "p95_ms", "p99_ms", "p999_ms", "p9999_ms", "max_ms") if all(k in r for r in runs)]
        lat_entry = {"rounds": len(runs), **{k: round(median(r[k] for r in runs), 2) for k in lat_keys}}
        pss_vals = [r["pss_mb_after"] for r in runs if r.get("pss_mb_after") is not None]
        if pss_vals:
            lat_entry["pss_mb_after"] = round(median(pss_vals), 2)
        latency[name] = lat_entry

    ratios = {}
    rps = lambda v, w="get": servers[v]["max_rps"][w]
    for base in ("httpbin_mh", "rattle"):
        if base in servers:
            workloads = servers[base]["max_rps"]
            for v in servers:
                if v != base:
                    for w in workloads:
                        if w in servers[v]["max_rps"] and rps(v, w):
                            ratios[f"{base}_vs_{v}_{w}"] = round(rps(base, w) / rps(v, w), 3)
    if "rattle-src-rustc" in servers and "rust-axum" in servers:
        for w in servers["rattle-src-rustc"]["max_rps"]:
            if w in servers["rust-axum"]["max_rps"] and rps("rust-axum", w):
                ratios[f"rattle_src_rustc_vs_axum_{w}"] = round(rps("rattle-src-rustc", w) / rps("rust-axum", w), 3)

    out = {
        "servers": servers,
        "tail_64k_1000rps": latency,
        "build_medians_s": builds.get("medians", {}),
        "proofs": proofs,
        "ratios": ratios,
    }
    data.mkdir(parents=True, exist_ok=True)
    (data / "results.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
