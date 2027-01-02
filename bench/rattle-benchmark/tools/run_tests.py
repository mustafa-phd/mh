"""Runs httpbin's own test suite (test_httpbin.py) over HTTP against a server
and logs the pass rate, so it can be compared with the judge's match rate.

Usage:
  python3 bench/rattle-benchmark/tools/run_tests.py --target http://127.0.0.1:18082 --label httpbin_mh
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "results" / "test-runs.jsonl"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="Target server base URL (e.g. http://127.0.0.1:18082)")
    ap.add_argument("--label", default="httpbin_mh", help="Label for logging results")
    ap.add_argument("--python", default=sys.executable, help="Python interpreter with requests and werkzeug installed")
    ap.add_argument("--no-log", action="store_true", help="Do not append summary to results/test-runs.jsonl")
    ap.add_argument("--verbose", action="store_true", help="Print full unittest output on failure")
    ap.add_argument("--allow-zstd-skip", action="store_true", help="Allow test_zstd to skip when Python zstd is unavailable")
    args = ap.parse_args()

    env = dict(os.environ, HTTPBIN_TEST_TARGET_URL=args.target)
    p = subprocess.run(
        [args.python, "-m", "unittest", "-v", "test_httpbin"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )
    out = p.stderr
    m_ran = re.search(r"Ran (\d+) tests", out)
    if not m_ran:
        sys.stderr.write(out)
        sys.exit(p.returncode or 1)
    ran = int(m_ran.group(1))
    skipped = int((re.search(r"skipped=(\d+)", out) or [0, 0])[1])
    failures = int((re.search(r"failures=(\d+)", out) or [0, 0])[1])
    errors = int((re.search(r"errors=(\d+)", out) or [0, 0])[1])
    run = ran - skipped
    passed = run - failures - errors
    failed_names = re.findall(r"^(?:FAIL|ERROR): (\w+)", out, re.M)
    unexpected_skips = []
    for m_skip in re.finditer(r"^(\w+)\s+\([^)]+\)\s+\.\.\.\s+skipped\s+'([^']*)'", out, re.M):
        tname, reason = m_skip.group(1), m_skip.group(2)
        if not args.allow_zstd_skip and (tname == "test_zstd" or "no zstd support" in reason.lower()):
            unexpected_skips.append(f"{tname}: {reason}")
    summary = {
        "label": args.label,
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "tests_run": run,
        "passed": passed,
        "pass_rate": round(passed / run, 4) if run else 0,
        "skipped_local_only": skipped - len(unexpected_skips),
        "unexpected_skips": unexpected_skips,
        "failed": failed_names,
    }
    if not args.no_log:
        RUNS.parent.mkdir(parents=True, exist_ok=True)
        with RUNS.open("a") as f:
            f.write(json.dumps(summary) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "failed"}), "| failed:", len(failed_names))
    if args.verbose and (failed_names or unexpected_skips or run == 0 or p.returncode != 0):
        sys.stderr.write(out)
    if run == 0:
        sys.stderr.write(f"error: zero tests ran (discovered={ran}, skipped={skipped})\n")
        sys.exit(1)
    if unexpected_skips:
        sys.stderr.write(f"error: unexpected skipped test(s) (install backports.zstd or Python 3.14+): {unexpected_skips}\n")
        sys.exit(1)
    ok = p.returncode == 0 and failures == 0 and errors == 0 and not failed_names
    sys.exit(0 if ok else (p.returncode or 1))


if __name__ == "__main__":
    main()
