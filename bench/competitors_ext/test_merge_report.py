#!/usr/bin/env python3
"""Offline unit tests for merge_report.py and run_all.sh baseline gating."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MERGE_PY = os.path.join(SCRIPT_DIR, "merge_report.py")
RUN_ALL_SH = os.path.join(SCRIPT_DIR, "run_all.sh")

SAMPLE_TSV = "\n".join(
    [
        "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus",
        "head\ttiny\tmarb-normal\t41\t10.000\t100.0000\t3.8184\tok",
        "head\ttiny\thttparse\t41\t20.000\t50.0000\t1.9092\tok",
        "head\ttiny\tpicohttpparser\t41\t15.000\t66.6667\t2.5456\tok",
        "head\ttiny\thparse\t41\t0.000\t0.0000\t0.0000\tskipped:missing_zig_compiler",
        "chunked\tchunk-small\tmarb-body-eager\t561\t80.000\t12.5000\t6.5309\tok",
        "chunked\tchunk-small\tllhttp-chunked\t561\t120.000\t8.3333\t4.3539\tok",
        "range\trange-req\tmarb-norm+range\t134\t40.000\t25.0000\t3.1200\tok",
        "range\trange-req\tmarb-lazy+range\t134\t32.000\t31.2500\t3.9000\tok",
        "range\trange-req\thttparse+range\t134\t80.000\t12.5000\t1.5600\tok",
        "range\trange-val\tmarb-range\t31\t15.000\t66.6667\t1.9247\tok",
        "range\trange-val\thttp-range-header\t31\t30.000\t33.3333\t0.9624\tok",
    ]
) + "\n"


class MergeReportBaselineTests(unittest.TestCase):
    def _write(self, tmpdir, name, content):
        path = os.path.join(tmpdir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def _run_merge(self, *args):
        return subprocess.run(
            [sys.executable, MERGE_PY, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_deterministic_json_export_excludes_skipped_and_classifies_roles(self):
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "in.tsv", SAMPLE_TSV)
            out1 = os.path.join(td, "sub", "base1.json")
            out2 = os.path.join(td, "base2.json")

            r1 = self._run_merge("--save-baseline", out1, tsv)
            r2 = self._run_merge("--save-baseline", out2, tsv)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("# marbhttp Unified Competitor Benchmark", r1.stdout)

            with open(out1, "r", encoding="utf-8") as fh1, open(out2, "r", encoding="utf-8") as fh2:
                raw1, raw2 = fh1.read(), fh2.read()
            self.assertEqual(raw1, raw2)

            data = json.loads(raw1)
            self.assertEqual(data["binary"], "competitors_ext")
            self.assertEqual(data["schema_version"], 1)
            keys = [e["key"] for e in data["results"]]
            # Skipped row (hparse) must be excluded.
            self.assertNotIn("head/tiny/hparse", keys)
            self.assertEqual(
                keys,
                [
                    "head/tiny/marb-normal",
                    "head/tiny/httparse",
                    "head/tiny/picohttpparser",
                    "chunked/chunk-small/marb-body-eager",
                    "chunked/chunk-small/llhttp-chunked",
                    "range/range-req/marb-norm+range",
                    "range/range-req/marb-lazy+range",
                    "range/range-req/httparse+range",
                    "range/range-val/marb-range",
                    "range/range-val/http-range-header",
                ],
            )
            roles = {e["key"]: e["role"] for e in data["results"]}
            self.assertEqual(roles["head/tiny/marb-normal"], "gated")
            self.assertEqual(roles["chunked/chunk-small/marb-body-eager"], "gated")
            self.assertEqual(roles["range/range-req/marb-norm+range"], "gated")
            self.assertEqual(roles["range/range-req/marb-lazy+range"], "gated")
            self.assertEqual(roles["range/range-val/marb-range"], "gated")
            self.assertEqual(roles["head/tiny/httparse"], "reference")
            self.assertEqual(roles["head/tiny/picohttpparser"], "reference")
            self.assertEqual(roles["chunked/chunk-small/llhttp-chunked"], "reference")
            self.assertEqual(roles["range/range-req/httparse+range"], "reference")
            self.assertEqual(roles["range/range-val/http-range-header"], "reference")

    def test_competitor_noise_passes_by_default_and_fails_with_gate_all(self):
        with tempfile.TemporaryDirectory() as td:
            base_tsv = self._write(td, "base.tsv", SAMPLE_TSV)
            baseline_json = os.path.join(td, "baseline.json")
            self.assertEqual(self._run_merge("--save-baseline", baseline_json, base_tsv).returncode, 0)

            # Degrade external competitor (picohttpparser) by +50%, keep marb-* stable.
            noisy_tsv = self._write(
                td,
                "noisy.tsv",
                SAMPLE_TSV.replace(
                    "head\ttiny\tpicohttpparser\t41\t15.000",
                    "head\ttiny\tpicohttpparser\t41\t25.000",
                ),
            )
            res_default = self._run_merge("--compare-baseline", baseline_json, noisy_tsv)
            self.assertEqual(res_default.returncode, 0, res_default.stderr)
            self.assertIn("REF", res_default.stdout)
            self.assertIn("Baseline check PASSED", res_default.stdout)

            res_gate_all = self._run_merge(
                "--compare-baseline", baseline_json, "--gate-all", noisy_tsv
            )
            self.assertEqual(res_gate_all.returncode, 1)
            self.assertIn("REGRESSION", res_gate_all.stdout)
            self.assertIn("head/tiny/picohttpparser", res_gate_all.stdout)
            self.assertIn("Baseline check FAILED", res_gate_all.stdout)

    def test_marb_regression_fails_with_exit_code_1(self):
        with tempfile.TemporaryDirectory() as td:
            base_tsv = self._write(td, "base.tsv", SAMPLE_TSV)
            baseline_json = os.path.join(td, "baseline.json")
            self.assertEqual(self._run_merge("--save-baseline", baseline_json, base_tsv).returncode, 0)

            regressed_tsv = self._write(
                td,
                "regressed.tsv",
                SAMPLE_TSV.replace(
                    "head\ttiny\tmarb-normal\t41\t10.000",
                    "head\ttiny\tmarb-normal\t41\t14.000",
                ),
            )
            res = self._run_merge(
                "--compare-baseline",
                baseline_json,
                "--max-regression-pct",
                "5.0",
                "--min-delta-ns",
                "1.5",
                regressed_tsv,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("REGRESSION", res.stdout)
            self.assertIn("head/tiny/marb-normal", res.stdout)

    def test_legacy_json_without_role_and_schema_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "in.tsv", SAMPLE_TSV)
            legacy_path = self._write(
                td,
                "legacy.json",
                json.dumps(
                    {
                        "binary": "competitors_ext",
                        "schema_version": 1,
                        "results": [
                            {"key": "head/tiny/marb-normal", "payload_bytes": 41, "ns_per_iter": 10.0},
                            {"key": "head/tiny/httparse", "payload_bytes": 41, "ns_per_iter": 10.0},
                        ],
                    }
                ),
            )
            # httparse regressed vs legacy (10 -> 20) but current classifies it as reference -> passes.
            res = self._run_merge("--compare-baseline", legacy_path, tsv)
            self.assertEqual(res.returncode, 0, res.stderr)

            # Schema version mismatch -> exit 2.
            bad_schema = self._write(
                td,
                "bad_schema.json",
                json.dumps({"binary": "competitors_ext", "schema_version": 2, "results": []}),
            )
            self.assertEqual(self._run_merge("--compare-baseline", bad_schema, tsv).returncode, 2)

            # payload_bytes mismatch -> exit 2.
            bad_bytes = self._write(
                td,
                "bad_bytes.json",
                json.dumps(
                    {
                        "binary": "competitors_ext",
                        "schema_version": 1,
                        "results": [
                            {"key": "head/tiny/marb-normal", "payload_bytes": 99, "ns_per_iter": 10.0}
                        ],
                    }
                ),
            )
            self.assertEqual(self._run_merge("--compare-baseline", bad_bytes, tsv).returncode, 2)

            # Reference-only overlap without --gate-all -> exit 2.
            ref_only = self._write(
                td,
                "ref_only.json",
                json.dumps(
                    {
                        "binary": "competitors_ext",
                        "schema_version": 1,
                        "results": [
                            {
                                "key": "head/tiny/httparse",
                                "payload_bytes": 41,
                                "ns_per_iter": 20.0,
                                "role": "reference",
                            }
                        ],
                    }
                ),
            )
            self.assertEqual(self._run_merge("--compare-baseline", ref_only, tsv).returncode, 2)
            self.assertEqual(
                self._run_merge("--compare-baseline", ref_only, "--gate-all", tsv).returncode, 0
            )

            # Invalid threshold CLI flags -> exit 2.
            self.assertEqual(self._run_merge("--max-regression-pct", "-1", tsv).returncode, 2)
            self.assertEqual(self._run_merge("--min-delta-ns", "nan", tsv).returncode, 2)

    def test_run_all_help_and_cli_validation(self):
        help_res = subprocess.run(
            ["bash", RUN_ALL_SH, "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(help_res.returncode, 0)
        for flag in (
            "--save-baseline",
            "--compare-baseline",
            "--max-regression-pct",
            "--min-delta-ns",
            "--gate-all",
        ):
            self.assertIn(flag, help_res.stdout)

        bad_res = subprocess.run(
            ["bash", RUN_ALL_SH, "--save-baseline"], capture_output=True, text=True, check=False
        )
        self.assertEqual(bad_res.returncode, 2)

    def test_run_all_native_codegen_parity(self):
        with open(RUN_ALL_SH, "r", encoding="utf-8") as fh:
            script = fh.read()
        self.assertIn("-C target-cpu=native", script)
        self.assertIn("CARGO_TARGET_DIR=\"${native_target}\"", script)
        self.assertIn("COMPETITORS_BIN=\"${native_target}/release/competitors\"", script)
        self.assertNotIn("COMPETITORS_BIN=\"${REPO_ROOT}/target/release/competitors\"", script)

    def test_split_range_request_and_value_tables(self):
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "range.tsv", SAMPLE_TSV)
            res = self._run_merge(tsv)
            self.assertEqual(res.returncode, 0, res.stderr)
            out = res.stdout

            req_sec = out.split("### Range Request Parsing (134B)", 1)[1].split("### ", 1)[0]
            self.assertIn("vs marb-norm+range", req_sec)
            self.assertIn("| marb-norm+range", req_sec)
            self.assertIn("1.00x (base)", req_sec)
            self.assertIn("| marb-lazy+range", req_sec)
            self.assertIn("0.80x", req_sec)
            self.assertIn("| httparse+range", req_sec)
            self.assertIn("2.00x", req_sec)
            self.assertNotIn("| marb-range", req_sec)
            self.assertNotIn("| http-range-header", req_sec)

            val_sec = out.split("### Range Header Value Parsing (31B)", 1)[1].split("## ", 1)[0]
            self.assertIn("vs marb-range", val_sec)
            self.assertIn("| marb-range", val_sec)
            self.assertIn("1.00x (base)", val_sec)
            self.assertIn("| http-range-header", val_sec)
            self.assertIn("2.00x", val_sec)
            self.assertLess(val_sec.index("| marb-range"), val_sec.index("| http-range-header"))
            self.assertNotIn("| marb-norm+range", val_sec)

    def test_h2_and_h3_merge_and_baseline_gating(self):
        h2_h3_tsv = "\n".join(
            [
                "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus",
                "h2\th2-frame-decode\tmarb-h2\t214\t45.000\t22.2222\t4.4281\tok",
                "h2\th2-frame-decode\tnghttp2\t214\t72.000\t13.8889\t2.7676\tok",
                "h2\thpack-decode-req\tmarb-h2\t128\t110.000\t9.0909\t1.0837\tok",
                "h2\thpack-decode-req\tls-hpack\t128\t140.000\t7.1429\t0.8515\tok",
                "h3\tmarb-h3-qpack-req-secure\tmarb-h3\t180\t160.000\t6.2500\t1.0477\tok",
                "h3\tmarb-h3-qpack-req-secure\tls-qpack\t180\t210.000\t4.7619\t0.7983\tok",
                "h3\tmarb-h3-frame-data-large\tmarb-h3\t65792\t320.000\t3.1250\t191.4787\tok",
                "h3\tmarb-h3-frame-data-large\tnghttp3\t0\t0.000\t0.0000\t0.0000\tskipped:offline_cache_missing",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "h2_h3.tsv", h2_h3_tsv)
            base_json = os.path.join(td, "h2_h3_base.json")
            res = self._run_merge("--save-baseline", base_json, tsv)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("## 4. HTTP/2 Frame & HPACK Decoding", res.stdout)
            self.assertIn("## 5. HTTP/3 Frame & QPACK Decoding", res.stdout)

            with open(base_json, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            keys = [e["key"] for e in data["results"]]
            self.assertIn("h2/h2-frame-decode/marb-h2", keys)
            self.assertIn("h2/hpack-decode-req/marb-h2", keys)
            self.assertIn("h3/marb-h3-qpack-req-secure/marb-h3", keys)
            self.assertIn("h3/marb-h3-frame-data-large/marb-h3", keys)
            self.assertNotIn("h3/marb-h3-frame-data-large/nghttp3", keys)

            roles = {e["key"]: e["role"] for e in data["results"]}
            self.assertEqual(roles["h2/h2-frame-decode/marb-h2"], "gated")
            self.assertEqual(roles["h3/marb-h3-qpack-req-secure/marb-h3"], "gated")
            self.assertEqual(roles["h2/h2-frame-decode/nghttp2"], "reference")
            self.assertEqual(roles["h3/marb-h3-qpack-req-secure/ls-qpack"], "reference")

            regressed = self._write(
                td,
                "regressed.tsv",
                h2_h3_tsv.replace(
                    "h2\th2-frame-decode\tmarb-h2\t214\t45.000",
                    "h2\th2-frame-decode\tmarb-h2\t214\t65.000",
                ),
            )
            cmp_res = self._run_merge("--compare-baseline", base_json, regressed)
            self.assertEqual(cmp_res.returncode, 1)
            self.assertIn("h2/h2-frame-decode/marb-h2", cmp_res.stdout)

    def test_h2_h3_static_and_unlisted_payloads_keep_all_competitors(self):
        tsv_text = "\n".join(
            [
                "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus",
                "h2\thpack_static\tmarb-h2\t6\t20.000\t50.0000\t0.2794\tok",
                "h2\thpack_static\tnghttp2\t6\t40.000\t25.0000\t0.1397\tok",
                "h2\thpack_static\tls-hpack\t6\t35.000\t28.5714\t0.1597\tok",
                "h2\tcustom_extra_h2\tmarb-h2\t32\t50.000\t20.0000\t0.5960\tok",
                "h2\tcustom_extra_h2\tnghttp2\t32\t80.000\t12.5000\t0.3725\tok",
                "h3\tqpack_static\tmarb-h3\t8\t25.000\t40.0000\t0.2980\tok",
                "h3\tqpack_static\tnghttp3\t8\t55.000\t18.1818\t0.1355\tok",
                "h3\tqpack_static\tls-qpack\t8\t45.000\t22.2222\t0.1656\tok",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "static_and_extra.tsv", tsv_text)
            res = self._run_merge(tsv)
            self.assertEqual(res.returncode, 0, res.stderr)
            out = res.stdout

            # Every payload section must show marb baseline AND all external competitors.
            hpack_sec = out.split("### hpack_static (6B)", 1)[1].split("### ", 1)[0]
            self.assertIn("| marb-h2", hpack_sec)
            self.assertIn("| nghttp2", hpack_sec)
            self.assertIn("| ls-hpack", hpack_sec)

            extra_sec = out.split("### custom_extra_h2 (32B)", 1)[1].split("## ", 1)[0]
            self.assertIn("| marb-h2", extra_sec)
            self.assertIn("| nghttp2", extra_sec)

            qpack_sec = out.split("### qpack_static (8B)", 1)[1]
            self.assertIn("| marb-h3", qpack_sec)
            self.assertIn("| nghttp3", qpack_sec)
            self.assertIn("| ls-qpack", qpack_sec)

    def test_h2_h3_parity_payloads_and_wave1_parser_ordering(self):
        tsv_text = "\n".join(
            [
                "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus",
                "h2\thpack_warm_dyn\tmarb-h2\t9\t90.000\t11.1111\t0.0931\tok",
                "h2\thpack_dyn_eviction\tmarb-h2\t120\t740.000\t1.3514\t0.1510\tok",
                "h2\thpack_dyn_eviction\tnghttp2\t120\t1420.000\t0.7042\t0.0787\tok",
                "h2\thpack_validate\tmarb-h2\t124\t600.000\t1.6667\t0.1925\tok",
                "h2\thpack_validate\txitca-web\t124\t950.000\t1.0526\t0.1216\tok",
                "h2\thpack_validate\tntex-h2\t124\t880.000\t1.1364\t0.1312\tok",
                "h2\tframe_header_encode\tmarb-h2\t9\t2.000\t500.0000\t4.1910\tok",
                "h2\tframe_header_encode\th2o\t9\t4.000\t250.0000\t2.0955\tok",
                "h2\te2e_h2_conn\tmarb-h2\t206\t750.000\t1.3333\t0.2558\tok",
                "h2\te2e_h2_conn\tnghttp2\t206\t1930.000\t0.5181\t0.0994\tok",
                "h2\te2e_h2_conn\th2o\t206\t1340.000\t0.7463\t0.1432\tok",
                "h2\te2e_h2_conn\thyperium-h2\t206\t1850.000\t0.5405\t0.1037\tok",
                "h2\te2e_h2_conn\tls-hpack\t206\t0.000\t0.0000\t0.0000\tskipped:hpack_codec_only",
                "h3\tmarb-h3-qpack-req-secure\tmarb-h3\t180\t900.000\t1.1111\t0.1863\tok",
                "h3\tqpack_req_secure_raw\tmarb-h3\t180\t400.000\t2.5000\t0.4191\tok",
                "h3\tqpack_req_secure_raw\th2o-h3\t180\t650.000\t1.5385\t0.2579\tok",
                "h3\tquic_initial_header_decode\tmarb-h3\t1196\t12.000\t83.3333\t2.0179\tok",
                "h3\tquic_initial_header_decode\ts2n-quic\t1196\t30.000\t33.3333\t0.8071\tok",
                "h3\tquic_initial_header_decode\tquinn\t1196\t28.000\t35.7143\t0.8648\tok",
                "h3\tquic_initial_header_decode\tlsquic\t1196\t24.000\t41.6667\t1.0089\tok",
                "h3\tquic_initial_header_decode\tngtcp2\t1196\t22.000\t45.4545\t1.1007\tok",
                "h3\tquic_initial_header_decode\tquicly\t1196\t26.000\t38.4615\t0.9313\tok",
                "h3\th3_stress_multistream\tmarb-h3\t1408\t2500.000\t0.4000\t0.5245\tok",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory() as td:
            tsv = self._write(td, "wave1.tsv", tsv_text)
            base_json = os.path.join(td, "wave1.json")
            res = self._run_merge("--save-baseline", base_json, tsv)
            self.assertEqual(res.returncode, 0, res.stderr)
            out = res.stdout
            self.assertIn("### hpack_dyn_eviction (120B)", out)
            self.assertLess(out.index("### hpack_warm_dyn (9B)"), out.index("### hpack_dyn_eviction (120B)"))
            self.assertLess(out.index("### hpack_dyn_eviction (120B)"), out.index("### hpack_validate (124B)"))
            self.assertIn("### hpack_validate (124B)", out)
            self.assertIn("### frame_header_encode (9B)", out)
            self.assertIn("### e2e_h2_conn (206B)", out)
            self.assertIn("skip: hpack_codec_only", out)
            self.assertIn("### qpack_req_secure_raw (180B)", out)
            self.assertIn("### h3_stress_multistream (1408B)", out)
            self.assertLess(out.index("| ntex-h2"), out.index("| xitca-web"))
            self.assertLess(out.index("### marb-h3-qpack-req-secure (180B)"), out.index("### qpack_req_secure_raw (180B)"))
            quic_sec = out.split("### quic_initial_header_decode (1196B)", 1)[1].split("### ", 1)[0]
            self.assertLess(quic_sec.index("| quicly"), quic_sec.index("| ngtcp2"))
            self.assertLess(quic_sec.index("| ngtcp2"), quic_sec.index("| lsquic"))
            self.assertLess(quic_sec.index("| lsquic"), quic_sec.index("| quinn"))
            self.assertLess(quic_sec.index("| quinn"), quic_sec.index("| s2n-quic"))

    def test_duplicate_ok_rows_take_minimum_ns_and_reject_wire_bytes_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            base_tsv = self._write(td, "base.tsv", SAMPLE_TSV)
            baseline_json = os.path.join(td, "base.json")
            self.assertEqual(self._run_merge("--save-baseline", baseline_json, base_tsv).returncode, 0)

            spiked_tsv = self._write(
                td,
                "spiked.tsv",
                SAMPLE_TSV.replace(
                    "head\ttiny\tmarb-normal\t41\t10.000",
                    "head\ttiny\tmarb-normal\t41\t18.000",
                ),
            )
            confirm_tsv = self._write(
                td,
                "confirm.tsv",
                "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n"
                "head\ttiny\tmarb-normal\t41\t10.200\t98.0392\t3.7435\tok\n",
            )
            res = self._run_merge("--compare-baseline", baseline_json, spiked_tsv, confirm_tsv)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Baseline check PASSED", res.stdout)

            bad_wb_tsv = self._write(
                td,
                "bad_wb.tsv",
                "kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n"
                "head\ttiny\tmarb-normal\t99\t10.200\t98.0392\t3.7435\tok\n",
            )
            bad_res = self._run_merge("--compare-baseline", baseline_json, spiked_tsv, bad_wb_tsv)
            self.assertEqual(bad_res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
