"""Unit tests for bench/rattle-benchmark/tools (tail percentiles, PSS memory, cleanup, builds, proofs, and judge)."""

import gzip
import json
import os
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))
_shadowed_bench = sys.modules.get("bench")
if _shadowed_bench is not None and getattr(_shadowed_bench, "__file__", None) != str(TOOLS_DIR / "bench.py"):
    del sys.modules["bench"]
else:
    _shadowed_bench = None

if "psutil" not in sys.modules:
    stub_psutil = types.ModuleType("psutil")
    stub_psutil.NoSuchProcess = ProcessLookupError
    stub_psutil.Process = mock.MagicMock
    sys.modules["psutil"] = stub_psutil

import bench  # noqa: E402
import builds  # noqa: E402
import judge  # noqa: E402
import tail  # noqa: E402

if _shadowed_bench is not None:
    sys.modules["bench"] = _shadowed_bench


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
                            "open": {"p50_ms": 0.12, "p95_ms": 0.25, "p99_ms": 0.45, "p999_ms": 1.10, "max_ms": 2.40, "cpu_s_per_1k": 0.008},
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
                            "open": {"p50_ms": 0.14, "p95_ms": 0.29, "p99_ms": 0.51, "p999_ms": 1.30, "max_ms": 2.80, "cpu_s_per_1k": 0.010},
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
                {"variant": "httpbin_mh", "p50_ms": 0.8, "p95_ms": 1.4, "p99_ms": 2.1, "p999_ms": 3.5, "p9999_ms": 5.2, "max_ms": 7.4, "pss_mb_after": 6.2},
                {"variant": "httpbin_mh", "p50_ms": 1.0, "p95_ms": 1.6, "p99_ms": 2.5, "p999_ms": 4.1, "p9999_ms": 6.0, "max_ms": 8.6, "pss_mb_after": 6.6},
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
            self.assertEqual(srv["get_open_latency_ms"]["p999_ms"], 1.2)
            self.assertEqual(srv["get_open_latency_ms"]["max_ms"], 2.6)
            self.assertEqual(srv["open_latency_ms"]["get"]["p95_ms"], 0.27)
            self.assertEqual(srv["open_latency_ms"]["bytes"]["p50_ms"], 0.19)
            self.assertEqual(srv["open_latency_ms"]["bytes"]["p95_ms"], 0.37)
            self.assertEqual(srv["open_latency_ms"]["bytes"]["p99_ms"], 0.62)
            self.assertEqual(srv["cpu_ms_per_request_get_400rps"], 0.009)
            self.assertEqual(srv["cpu_ms_per_request"]["bytes"], 0.013)
            tail_out = out["tail_64k_1000rps"]["httpbin_mh"]
            self.assertEqual(tail_out["p95_ms"], 1.5)
            self.assertEqual(tail_out["p9999_ms"], 5.6)
            self.assertEqual(tail_out["max_ms"], 8.0)
            self.assertEqual(tail_out["pss_mb_after"], 6.4)

    def test_results_parameterizes_open_rate_and_all_workloads(self):
        bench_data = {
            "meta": {"open_rate_rps": 1000},
            "runs": [
                {
                    "variant": "httpbin_mh",
                    "idle": {"rss_mb": 4.0, "pss_mb": 2.0, "footprint_mb": 2.0, "processes": 1},
                    "peak": {"rss_mb": 8.0, "pss_mb": 5.0, "footprint_mb": 5.0},
                    "workloads": {
                        "get": {
                            "closed": {"rps": 100000.0},
                            "open": {"p50_ms": 0.10, "p95_ms": 0.20, "p99_ms": 0.40, "cpu_s_per_1k": 0.011},
                        },
                        "post-json": {
                            "closed": {"rps": 75000.0},
                            "open": {"p50_ms": 0.22, "p95_ms": 0.44, "p99_ms": 0.88, "cpu_s_per_1k": 0.019},
                        },
                        "gzip": {
                            "closed": {"rps": 60000.0},
                            "open": {"p50_ms": 0.30, "p95_ms": 0.55, "p99_ms": 0.95, "cpu_s_per_1k": 0.025},
                        },
                    },
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "bench.json").write_text(json.dumps(bench_data))
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "results.py"), "--data", str(d)],
                capture_output=True,
                text=True,
                check=True,
            )
            out = json.loads(proc.stdout)
            srv = out["servers"]["httpbin_mh"]
            self.assertEqual(srv["open_rate_rps"], 1000)
            self.assertIn("cpu_ms_per_request_get_1000rps", srv)
            self.assertEqual(srv["cpu_ms_per_request_get_1000rps"], 0.011)
            self.assertNotIn("cpu_ms_per_request_get_400rps", srv)
            self.assertEqual(set(srv["open_latency_ms"].keys()), {"get", "post-json", "gzip"})
            self.assertEqual(srv["open_latency_ms"]["post-json"]["p95_ms"], 0.44)
            self.assertEqual(srv["open_latency_ms"]["gzip"]["p99_ms"], 0.95)
            self.assertEqual(srv["cpu_ms_per_request"]["gzip"], 0.025)

    def test_bench_detect_linux_machine_arm64_fallbacks(self):
        x86_cpuinfo = "processor\t: 0\nmodel name\t: AMD EPYC 9654\n"
        self.assertEqual(bench.detect_linux_machine(x86_cpuinfo), "AMD EPYC 9654")

        arm64_hw = "processor\t: 0\nBogoMIPS\t: 48.00\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\nHardware\t: AWS Graviton2\n"
        self.assertEqual(bench.detect_linux_machine(arm64_hw), "AWS Graviton2")

        arm64_part_only = "processor\t: 0\nBogoMIPS\t: 100.00\nCPU implementer\t: 0x41\nCPU part\t: 0xd40\n"
        self.assertEqual(bench.detect_linux_machine(arm64_part_only), "0xd40")

        with mock.patch.object(bench.platform, "processor", return_value=""), \
             mock.patch.object(bench.platform, "machine", return_value="aarch64"):
            self.assertEqual(bench.detect_linux_machine(""), "aarch64")

    def test_oha_nonzero_returncode_raises_runtime_error(self):
        failed = subprocess.CompletedProcess(args=["oha"], returncode=1, stdout="", stderr="connection refused")
        with mock.patch.object(bench.subprocess, "run", return_value=failed):
            with self.assertRaises(RuntimeError) as ctx:
                bench.oha("GET", "/get", [], 1, concurrency=1)
            self.assertIn("exit 1", str(ctx.exception))
            self.assertIn("connection refused", str(ctx.exception))
        with mock.patch.object(tail.subprocess, "run", return_value=failed):
            with self.assertRaises(RuntimeError) as ctx:
                tail.oha("/tmp/body.json", 1, 10)
            self.assertIn("exit 1", str(ctx.exception))
            self.assertIn("connection refused", str(ctx.exception))

    def test_tail_startup_timeout_and_sigkill_cleanup(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 424242
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="srv", timeout=10), 0]
        curl_fail = subprocess.CompletedProcess(args=["curl"], returncode=7, stdout="", stderr="")
        kill_calls = []

        def fake_killpg(pid, sig):
            kill_calls.append((pid, sig))

        with mock.patch.object(tail.subprocess, "Popen", return_value=fake_proc), \
             mock.patch.object(tail.psutil, "Process", return_value=mock.MagicMock()), \
             mock.patch.object(tail.subprocess, "run", return_value=curl_fail), \
             mock.patch.object(tail.time, "sleep", return_value=None), \
             mock.patch.object(tail.os, "killpg", side_effect=fake_killpg):
            with self.assertRaises(RuntimeError) as ctx:
                tail.run("httpbin_mh", "/tmp/body.json", 1, 10)
            self.assertIn("did not start", str(ctx.exception))
        self.assertEqual(kill_calls, [(424242, signal.SIGTERM), (424242, signal.SIGKILL)])
        self.assertEqual(fake_proc.wait.call_count, 2)

    def test_builds_paths_unproved_and_native_rustflags(self):
        self.assertEqual(builds.native_rustflags(""), "-C target-cpu=native")
        self.assertEqual(builds.native_rustflags("-D warnings"), "-D warnings -C target-cpu=native")
        self.assertEqual(builds.native_rustflags("-C target-cpu=x86-64-v3"), "-C target-cpu=x86-64-v3")
        self.assertEqual(builds.native_rustflags("", disable_native=True), "")

        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(builds.resolve_rattle_dir(), builds.REPO_ROOT / "verification" / "rattle")
        with mock.patch.dict(os.environ, {"MH_RATTLE_DIR": "/opt/rattle"}, clear=True):
            self.assertEqual(builds.resolve_rattle_dir(), Path("/opt/rattle"))
        self.assertEqual(builds.resolve_rattle_dir("/cli/rattle"), Path("/cli/rattle"))

        default_cmd = builds.rattle("/tmp/out", "/tmp/main.rt", rattle_dir="/opt/rattle")
        self.assertNotIn("--unproved", default_cmd)
        unproved_cmd = builds.rattle("/tmp/out", "/tmp/main.rt", rattle_dir="/opt/rattle", unproved=True)
        self.assertIn("--unproved", unproved_cmd)

        builds_src = (TOOLS_DIR / "builds.py").read_text()
        self.assertNotIn("Path.home()", builds_src)

    def test_proofs_sh_syntax_and_portable_defaults(self):
        proofs_path = TOOLS_DIR / "proofs.sh"
        subprocess.run(["bash", "-n", str(proofs_path)], check=True)
        src = proofs_path.read_text()
        self.assertNotIn("$HOME/proof-demo", src)
        self.assertIn("verification/rattle", src)
        self.assertIn("//:all_contracts", src)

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
        self.assertNotIn("/usr/lib/x86_64-linux-gnu/libmimalloc.so.3", bench_src)
        self.assertNotIn("/usr/lib/x86_64-linux-gnu/libmimalloc.so.3", tail_src)

    def test_mimalloc_detection_portable_and_env_override(self):
        with tempfile.TemporaryDirectory() as td:
            fake_so = Path(td) / "libmimalloc.so.3"
            fake_so.write_bytes(b"")
            with mock.patch.dict(os.environ, {"MIMALLOC_SO": str(fake_so)}, clear=False):
                self.assertEqual(bench.detect_mimalloc_lib(), str(fake_so))
                env = bench.resolve_variant_env("httpbin_mh-mi")
                key = "DYLD_INSERT_LIBRARIES" if sys.platform == "darwin" else "LD_PRELOAD"
                self.assertEqual(env[key], str(fake_so))
            with mock.patch.dict(os.environ, {"MIMALLOC_SO": str(Path(td) / "missing.so")}, clear=False):
                self.assertIsNone(bench.detect_mimalloc_lib())
                with self.assertRaises(RuntimeError):
                    bench.resolve_variant_env("httpbin_mh-mi")

    def test_judge_main_exits_nonzero_on_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            corpus = Path(td) / "corpus.jsonl"
            corpus.write_text(json.dumps({"id": 1, "family": "get", "method": "GET", "path": "/get"}) + "\n")
            ra = {"status": 200, "headers": [], "body": b"ok-a"}
            rb = {"status": 500, "headers": [], "body": b"err-b"}
            with mock.patch.object(sys, "argv", ["judge.py", "--a", "http://a", "--b", "http://b", "--corpus", str(corpus), "--no-log"]), \
                 mock.patch.object(judge, "send", side_effect=[ra, rb]):
                with self.assertRaises(SystemExit) as ctx:
                    judge.main()
                self.assertNotEqual(ctx.exception.code, 0)

    def test_proofs_sh_cleans_before_round_and_writes_marker(self):
        src = (TOOLS_DIR / "proofs.sh").read_text()
        self.assertIn('clean >/dev/null 2>&1', src)
        self.assertIn("PROOF_MARKER", src)
        self.assertIn(".verified-proofs", src)
        self.assertIn("failed_rounds", src)
        self.assertIn('BAZEL_ARGS+=("$@")', src)
        self.assertIn('tail -n 120 "${log_file}"', src)
        self.assertIn("sources_sha256=", src)

    def test_builds_resolve_rattle_bin_missing_raises(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(FileNotFoundError):
                builds.resolve_rattle_bin(td, require_exists=True)
            nested = Path(td) / "rattle" / "build"
            nested.mkdir(parents=True)
            fake_bin = nested / "rattle"
            fake_bin.write_text("#!/bin/sh\nexit 0\n")
            fake_bin.chmod(0o755)
            self.assertEqual(builds.resolve_rattle_bin(td, require_exists=True), fake_bin)

    def test_bench_proof_marker_freshness_checks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proof_dir = root / "rattle"
            (proof_dir / "crate/src").mkdir(parents=True)
            rt = proof_dir / "crate/src/lib.rt"
            rt.write_text("pub fn f() -> u8 { 1 }\n")
            sha = bench.compute_proof_sources_sha256(proof_dir)
            marker = root / "marker"
            marker.write_text(f"verified target=//:all_contracts rounds=1 sources_sha256={sha}\n")
            ok, _ = bench.is_proof_marker_fresh(marker, proof_dir=proof_dir, binary_path=root / "nonexistent-bin")
            self.assertTrue(ok)
            # Mutating a source file must invalidate the marker immediately.
            rt.write_text("pub fn f() -> u8 { 2 }\n")
            ok, reason = bench.is_proof_marker_fresh(marker, proof_dir=proof_dir, binary_path=root / "nonexistent-bin")
            self.assertFalse(ok)
            self.assertIn("mismatch", reason)
            # Marker without digest must also be rejected.
            marker.write_text("verified target=//:all_contracts rounds=1\n")
            ok, reason = bench.is_proof_marker_fresh(marker, proof_dir=proof_dir, binary_path=root / "nonexistent-bin")
            self.assertFalse(ok)
            self.assertIn("missing sources_sha256", reason)


if __name__ == "__main__":
    unittest.main()
