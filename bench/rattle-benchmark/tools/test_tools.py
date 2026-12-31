"""Unit tests for bench/rattle-benchmark/tools (p95 latency, PSS memory, results aggregation, and judge)."""

import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import judge  # noqa: E402


class TestRattleBenchmarkTools(unittest.TestCase):
    def test_results_aggregates_p95_and_pss(self):
        bench_data = {
            "runs": [
                {
                    "variant": "httpbin_mh",
                    "idle": {"rss_mb": 4.0, "pss_mb": 2.4, "footprint_mb": 2.4, "processes": 1},
                    "peak": {"rss_mb": 8.0, "pss_mb": 5.2, "footprint_mb": 5.2},
                    "workloads": {
                        "get": {
                            "closed": {"rps": 120000.0},
                            "open": {"p50_ms": 0.12, "p95_ms": 0.25, "p99_ms": 0.45, "cpu_s_per_1k": 0.008},
                        },
                        "bytes": {
                            "closed": {"rps": 85000.0},
                            "open": {"p50_ms": 0.18, "p95_ms": 0.35, "p99_ms": 0.60, "cpu_s_per_1k": 0.012},
                        },
                    },
                },
                {
                    "variant": "httpbin_mh",
                    "idle": {"rss_mb": 4.2, "pss_mb": 2.6, "footprint_mb": 2.6, "processes": 1},
                    "peak": {"rss_mb": 8.4, "pss_mb": 5.6, "footprint_mb": 5.6},
                    "workloads": {
                        "get": {
                            "closed": {"rps": 124000.0},
                            "open": {"p50_ms": 0.14, "p95_ms": 0.29, "p99_ms": 0.51, "cpu_s_per_1k": 0.010},
                        },
                        "bytes": {
                            "closed": {"rps": 89000.0},
                            "open": {"p50_ms": 0.20, "p95_ms": 0.39, "p99_ms": 0.64, "cpu_s_per_1k": 0.014},
                        },
                    },
                },
            ]
        }
        tail_data = {
            "runs": [
                {"variant": "httpbin_mh", "p50_ms": 0.8, "p95_ms": 1.4, "p99_ms": 2.1, "p999_ms": 3.5, "pss_mb_after": 6.2},
                {"variant": "httpbin_mh", "p50_ms": 1.0, "p95_ms": 1.6, "p99_ms": 2.5, "p999_ms": 4.1, "pss_mb_after": 6.6},
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "bench.json").write_text(json.dumps(bench_data))
            (d / "tail.json").write_text(json.dumps(tail_data))
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "results.py"), "--data", str(d)],
                capture_output=True,
                text=True,
                check=True,
            )
            out = json.loads(proc.stdout)
            srv = out["servers"]["httpbin_mh"]
            self.assertEqual(srv["rounds"], 2)
            self.assertEqual(srv["idle_pss_mb"], 2.5)
            self.assertEqual(srv["peak_pss_mb"], 5.4)
            self.assertEqual(srv["get_open_latency_ms"]["p95_ms"], 0.27)
            tail = out["tail_64k_1000rps"]["httpbin_mh"]
            self.assertEqual(tail["p95_ms"], 1.5)
            self.assertEqual(tail["pss_mb_after"], 6.4)

    def test_judge_compare_and_decode_body(self):
        item = {"family": "gzip", "path": "/gzip"}
        payload = b'{"gzipped": true}\n'
        ra = {"status": 200, "headers": [("Content-Encoding", "gzip"), ("Content-Type", "application/json")], "body": gzip.compress(payload)}
        rb = {"status": 200, "headers": [("content-encoding", "gzip"), ("content-type", "application/json")], "body": gzip.compress(payload)}
        self.assertEqual(judge.compare(item, ra, rb), [])
        self.assertEqual(judge.decode_body(ra), payload)

        # Detect JSON field diff
        rb_bad = {"status": 200, "headers": [("content-encoding", "gzip"), ("content-type", "application/json")], "body": gzip.compress(b'{"gzipped": false}\n')}
        diffs = judge.compare(item, ra, rb_bad)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["key"], "$.gzipped")
        self.assertEqual(diffs[0]["kind"], "value")

    def test_bench_and_tail_sources_include_p95_and_pss(self):
        bench_src = (TOOLS_DIR / "bench.py").read_text()
        tail_src = (TOOLS_DIR / "tail.py").read_text()
        self.assertIn('"p95_ms"', bench_src)
        self.assertIn('"pss_mb"', bench_src)
        self.assertIn('"p95_ms"', tail_src)
        self.assertIn('"pss_mb_after"', tail_src)


if __name__ == "__main__":
    unittest.main()
