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

    def test_judge_never_matches_identical_transport_errors(self):
        item = {"id": 1, "family": "get", "method": "GET", "path": "/get"}
        err_resp = {"status": -1, "headers": [], "body": b"ConnectionRefusedError()", "error": "ConnectionRefusedError"}
        diffs = judge.compare(item, err_resp, dict(err_resp))
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["part"], "transport")
        self.assertIn("both-error", diffs[0]["kind"])

        with tempfile.TemporaryDirectory() as td:
            corpus = Path(td) / "corpus.jsonl"
            corpus.write_text(json.dumps(item) + "\n")
            with mock.patch.object(sys, "argv", ["judge.py", "--a", "http://a", "--b", "http://b", "--corpus", str(corpus), "--no-log"]), \
                 mock.patch.object(judge, "send", side_effect=[err_resp, dict(err_resp)]):
                with self.assertRaises(SystemExit) as ctx:
                    judge.main()
                self.assertNotEqual(ctx.exception.code, 0)

    def test_builds_exits_nonzero_on_missing_or_unknown_variant(self):
        for bad_args in (["--variants", "nonexistent"], ["--variants"], ["--variants", "rattle"]):
            with mock.patch.object(sys, "argv", ["builds.py", *bad_args]):
                with self.assertRaises(SystemExit) as ctx:
                    builds.main()
                self.assertNotEqual(ctx.exception.code, 0)

    def test_run_tests_exits_nonzero_on_zero_tests_or_nonzero_rc(self):
        import run_tests  # noqa: E402
        for stderr_txt, rc in (
            ("Ran 0 tests in 0.000s\n\nOK\n", 0),
            ("Ran 3 tests in 0.001s\n\nOK (skipped=3)\n", 0),
            ("Ran 2 tests in 0.001s\n\nFAILED (failures=1)\n", 1),
            ("test_zstd (test_httpbin.HttpbinTestCase.test_zstd) ... skipped 'no zstd support in this Python'\nRan 2 tests in 0.001s\n\nOK (skipped=1)\n", 0),
        ):
            fake = subprocess.CompletedProcess(args=["python"], returncode=rc, stdout="", stderr=stderr_txt)
            with mock.patch.object(sys, "argv", ["run_tests.py", "--target", "http://127.0.0.1:1", "--no-log"]), \
                 mock.patch.object(run_tests.subprocess, "run", return_value=fake):
                with self.assertRaises(SystemExit) as ctx:
                    run_tests.main()
                self.assertNotEqual(ctx.exception.code, 0)

    def test_bench_and_tail_cargo_target_dir_missing_variants_and_http_failures(self):
        with mock.patch.dict(os.environ, {"CARGO_TARGET_DIR": "/tmp/custom-target"}, clear=False):
            self.assertEqual(bench.resolve_mh_bin(), Path("/tmp/custom-target/release/httpbin_mh"))
            self.assertEqual(bench.variant_cmd("httpbin_mh"), ["/tmp/custom-target/release/httpbin_mh"])
            self.assertEqual(tail.resolve_bin("httpbin_mh")[0], Path("/tmp/custom-target/release/httpbin_mh"))

        for mod in (bench, tail):
            for bad in ([], ["unknown-variant"]):
                with self.assertRaises(SystemExit) as ctx:
                    mod.validate_variants(bad)
                self.assertNotEqual(ctx.exception.code, 0)

        bad_oha = json.dumps({
            "summary": {"requestsPerSec": 10.0, "successRate": 0.5, "slowest": 0.1},
            "statusCodeDistribution": {"200": 5, "500": 5},
            "errorDistribution": {"Connection reset": 2},
            "latencyPercentiles": {"p50": 0.01, "p95": 0.02, "p99": 0.03},
        })
        ok_proc = subprocess.CompletedProcess(args=["oha"], returncode=0, stdout=bad_oha, stderr="")
        with mock.patch.object(bench.subprocess, "run", return_value=ok_proc):
            with self.assertRaises(RuntimeError):
                bench.oha("GET", "/get", [], 1, concurrency=1)
        with mock.patch.object(tail.subprocess, "run", return_value=ok_proc):
            with self.assertRaises(RuntimeError):
                tail.oha("/tmp/body.json", 1, 10)

    def test_bench_start_cleans_up_subprocess_on_timeout(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 515151
        with mock.patch.object(bench.subprocess, "Popen", return_value=fake_proc), \
             mock.patch.object(bench.psutil, "Process", return_value=mock.MagicMock()), \
             mock.patch.object(bench.subprocess, "run", side_effect=subprocess.CalledProcessError(7, "curl")), \
             mock.patch.object(bench.time, "sleep", return_value=None), \
             mock.patch.object(bench, "stop") as mock_stop:
            with self.assertRaises(RuntimeError):
                bench.start("httpbin_mh")
            mock_stop.assert_called_once_with(fake_proc)

    def test_judge_send_preserves_single_100_continue_response(self):
        import socket
        import threading

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve_once():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 100 Continue\r\nX-Content-Type-Options: nosniff\r\n\r\n")
            conn.close()
            srv.close()

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()
        item = {"id": 319, "family": "status", "method": "GET", "path": "/status/100", "headers": [["Host", "httpbin.test"]], "body": ""}
        resp = judge.send(f"http://127.0.0.1:{port}", item, timeout=5)
        t.join(timeout=5)
        self.assertEqual(resp["status"], 100)
        self.assertNotIn("error", resp)
        self.assertEqual(resp["body"], b"")
        self.assertIn(("X-Content-Type-Options", "nosniff"), resp["headers"])

    def test_oha_passes_latency_correction_and_timeout_when_supported(self):
        good_oha = json.dumps({
            "summary": {"requestsPerSec": 100.0, "successRate": 1.0, "slowest": 0.01},
            "statusCodeDistribution": {"200": 100},
            "errorDistribution": {},
            "latencyPercentiles": {"p50": 0.001, "p90": 0.002, "p95": 0.003, "p99": 0.005, "p99.9": 0.008, "p99.99": 0.009},
        })
        seen_cmds = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append((cmd, kwargs.get("timeout")))
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=good_oha, stderr="")

        with mock.patch.object(bench, "oha_supports_latency_correction", return_value=True), \
             mock.patch.object(bench.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(tail, "oha_supports_latency_correction", return_value=True), \
             mock.patch.object(tail.subprocess, "run", side_effect=fake_run):
            bench.oha("GET", "/get", [], 5, rate=500)
            tail.oha("/tmp/body.json", 5, 500)

        self.assertEqual(len(seen_cmds), 2)
        for cmd, timeout in seen_cmds:
            self.assertIn("--latency-correction", cmd)
            self.assertIsNotNone(timeout)
            self.assertGreaterEqual(timeout, 30)

    def test_judge_refuses_self_diff_same_endpoint(self):
        for a, b in (
            ("http://127.0.0.1:18082", "http://127.0.0.1:18082"),
            ("http://127.0.0.1:18082/", "http://localhost:18082"),
        ):
            with mock.patch.object(sys, "argv", ["judge.py", "--a", a, "--b", b, "--no-log"]):
                with self.assertRaises(SystemExit) as ctx:
                    judge.main()
                self.assertIn("refusing self-diff", str(ctx.exception))

    def test_peak_memory_sampler_captures_transient_in_load_spike(self):
        import time

        in_load = {"active": False}

        def fake_sample(_proc):
            if in_load["active"]:
                return {"rss_mb": 42.5, "pss_mb": 31.0, "footprint_mb": 31.0, "processes": 1}
            return {"rss_mb": 8.0, "pss_mb": 4.0, "footprint_mb": 4.0, "processes": 1}

        with bench.PeakMemorySampler(mock.MagicMock(), interval_s=0.005, sample_fn=fake_sample) as sampler:
            in_load["active"] = True
            time.sleep(0.03)
            in_load["active"] = False
            time.sleep(0.01)

        peak = sampler.peak()
        self.assertGreaterEqual(sampler.sample_count, 3)
        self.assertEqual(peak["rss_mb"], 42.5)
        self.assertEqual(peak["pss_mb"], 31.0)
        self.assertEqual(peak["footprint_mb"], 31.0)

    def test_bench_measure_and_tail_run_sample_peak_memory_during_load(self):
        import threading

        state = {"active": False, "peak_seen": False}
        sampled_in_load = threading.Event()

        def fake_memory(_proc):
            if state["active"]:
                state["peak_seen"] = True
                sampled_in_load.set()
                return {"rss_mb": 64.0, "pss_mb": 48.0, "footprint_mb": 48.0, "processes": 1}
            return {"rss_mb": 10.0, "pss_mb": 6.0, "footprint_mb": 6.0, "processes": 1}

        def fake_bench_oha(method, path, extra, duration, concurrency=None, rate=None):
            sampled_in_load.clear()
            state["active"] = True
            sampled_in_load.wait(timeout=1.0)
            state["active"] = False
            return {"requests": 100, "rps": 1000.0, "p50_ms": 0.1, "p95_ms": 0.2, "p99_ms": 0.3}

        fake_p = mock.MagicMock()
        fake_p.pid = 77777
        fake_proc = mock.MagicMock()
        orig_sampler = bench.PeakMemorySampler

        def fast_sampler(proc, interval_s=0.1, sample_fn=None):
            return orig_sampler(proc, interval_s=0.002, sample_fn=sample_fn)

        with mock.patch.object(bench, "WORKLOADS", [("get", "GET", "/get", [])]), \
             mock.patch.object(bench, "start", return_value=(fake_p, fake_proc)), \
             mock.patch.object(bench, "stop"), \
             mock.patch.object(bench, "memory", side_effect=fake_memory), \
             mock.patch.object(bench, "PeakMemorySampler", side_effect=fast_sampler), \
             mock.patch.object(bench, "cpu_seconds", return_value=0.0), \
             mock.patch.object(bench, "oha", side_effect=fake_bench_oha), \
             mock.patch.object(bench, "log"), \
             mock.patch.object(bench.time, "sleep", return_value=None):
            res = bench.measure("httpbin_mh", 1, 100, 4)

        self.assertTrue(state["peak_seen"])
        self.assertEqual(res["idle"]["pss_mb"], 6.0)
        self.assertEqual(res["peak"]["rss_mb"], 64.0)
        self.assertEqual(res["peak"]["pss_mb"], 48.0)

        state["active"] = False
        state["peak_seen"] = False

        def fake_tail_oha(path_body, duration, rate):
            sampled_in_load.clear()
            state["active"] = True
            sampled_in_load.wait(timeout=1.0)
            state["active"] = False
            return {"requests": 50, "rps": 500.0, "p50_ms": 0.2, "p95_ms": 0.4, "p99_ms": 0.8}

        curl_ok = subprocess.CompletedProcess(args=["curl"], returncode=0, stdout="", stderr="")
        with mock.patch.object(tail.subprocess, "Popen", return_value=fake_p), \
             mock.patch.object(tail.psutil, "Process", return_value=fake_proc), \
             mock.patch.object(tail.subprocess, "run", return_value=curl_ok), \
             mock.patch.object(tail.os, "killpg"), \
             mock.patch.object(tail, "memory", side_effect=fake_memory), \
             mock.patch.object(tail, "PeakMemorySampler", side_effect=lambda proc: orig_sampler(proc, interval_s=0.002, sample_fn=fake_memory)), \
             mock.patch.object(tail, "cpu_seconds", return_value=0.0), \
             mock.patch.object(tail, "oha", side_effect=fake_tail_oha):
            tail_res = tail.run("httpbin_mh", "/tmp/body.json", 1, 100)

        self.assertTrue(state["peak_seen"])
        self.assertEqual(tail_res["peak_rss_mb"], 64.0)
        self.assertEqual(tail_res["peak_pss_mb"], 48.0)
        self.assertEqual(tail_res["rss_mb_after"], 10.0)
        self.assertEqual(tail_res["pss_mb_after"], 6.0)

    def test_competitors_dir_resolution_across_bench_tail_and_builds(self):
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "ext_rattle_bench"
            axum_bin = cdir / "httpbin-rs-axum" / "target" / "release" / "httpbin-rs-axum"
            go_bin = cdir / "httpbin-go" / "httpbin-go"
            rattle_bin = cdir / "httpbin-rattle" / "httpbin-rattle"
            for p in (axum_bin, go_bin, rattle_bin):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"")

            with mock.patch.dict(os.environ, {"RATTLE_BENCHMARK_COMPETITORS_DIR": str(cdir)}, clear=False):
                self.assertEqual(bench.resolve_competitors_dir(), cdir)
                self.assertEqual(builds.resolve_competitors_dir(), cdir)
                self.assertEqual(bench.variant_cmd("rust-axum"), [str(axum_bin)])
                self.assertEqual(bench.variant_cmd("go"), [str(go_bin)])
                self.assertEqual(bench.variant_cmd("rattle"), [str(rattle_bin)])
                self.assertEqual(tail.resolve_bin("rust-axum")[0], axum_bin)
                self.assertEqual(tail.resolve_bin("go")[0], go_bin)
                self.assertEqual(tail.resolve_bin("rattle")[0], rattle_bin)
                bench.validate_variants(["rust-axum", "go", "rattle"])
                tail.validate_variants(["rust-axum", "go", "rattle"])
                markers = bench.proof_marker_paths()
                self.assertEqual(markers[0], cdir / "httpbin-rattle" / ".verified-proofs")

            # Explicit CLI arg overrides env var
            other = Path(td) / "cli_override"
            self.assertEqual(bench.resolve_competitors_dir(str(other)), other)
            self.assertEqual(builds.resolve_competitors_dir(str(other)), other)


if __name__ == "__main__":
    unittest.main()
