use std::path::PathBuf;
use std::time::Duration;

use bench::diff_oracle::{verify_chunked_parity, verify_h2_invariants, verify_h3_invariants, verify_range_parity, HeaderPairs, HttpMessageOracle, MsgSnapshot, ParseVerdict, RequestOracle, ResponseOracle};
use bench::{
    bench_ns_per_iter, build_http_request_payloads, compare_reports_with_gate_all, finish_benchmark, format_json, items, parse_baseline_args, parse_json, parse_proto_args, BaselineCli, BenchReport, BenchRole,
    ComparisonReport, ComparisonRow, REQ_B430,
};

items! {
    fn assert_oracle<M: HttpMessageOracle>(b: &[u8]) {
        let (st, hp, sp, ParseVerdict::Complete(ns)) = (M::parse_strict(b), M::parse_httparse(b), M::parse_span(b).expect("span"), M::parse_ntex(b)) else { panic!("expected ntex Complete"); };
        assert_eq!((&st, &st), (&hp, &ParseVerdict::Complete(sp.clone())));
        M::matches_ntex(&sp, &ns).and_then(|_| M::verify_lazy(b, &sp)).and_then(|_| M::verify_resume(b, 0)).unwrap();
    }
    fn snap(consumed: usize, version: u8, code: u16, a: &[u8], b: &[u8], headers: HeaderPairs) -> MsgSnapshot { MsgSnapshot { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers } }
    fn mk(bin: &str, es: &[(&str, usize, f64, BenchRole)]) -> BenchReport { let mut r = BenchReport::new(bin); es.iter().for_each(|&(k, b, ns, role)| r.push_with_role(k, b, ns, role)); r }
    fn cmp(b: &BenchReport, c: &BenchReport, all: bool) -> Result<ComparisonReport, String> { compare_reports_with_gate_all(b, c, 5.0, 1.5, all) }
    fn ccli(gate_all: bool) -> BaselineCli { BaselineCli { compare_baseline: Some(PathBuf::from("u.json")), gate_all, ..Default::default() } }
    fn inc(c: &mut usize) -> usize { *c += 1; *c }

    #[test] fn http_oracles_agree_on_standard_messages() {
        assert_oracle::<RequestOracle>(REQ_B430);
        assert_oracle::<ResponseOracle>(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n");
    }
    #[test] fn chunked_oracle_agrees_with_all_decoders() {
        [&b"0\r\n\r\n"[..], b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: abc\r\n\r\n", b"5\r\nhel", b"ZZ\r\n", b"0\r\nContent-Length: 5\r\n\r\n"].iter().for_each(|c| verify_chunked_parity(c).unwrap());
    }
    #[test] fn ntex_matchers_detect_field_mismatches() {
        let rq = snap(27, 1, 0, b"GET", b"/", vec![(b"Host".into(), b"example.com".into())]);
        assert!(RequestOracle::matches_ntex(&rq, &rq).is_ok());
        [MsgSnapshot { consumed: 26, ..rq.clone() }, MsgSnapshot { a: b"POST".into(), ..rq.clone() }, MsgSnapshot { headers: vec![(b"Host".into(), b"evil.com".into())], ..rq.clone() }].iter().for_each(|b| assert!(RequestOracle::matches_ntex(&rq, b).is_err()));
        let rp = snap(30, 1, 200, &[], b"OK", vec![(b"Server".into(), b"mh".into())]);
        assert!(ResponseOracle::matches_ntex(&rp, &rp).is_ok());
        [MsgSnapshot { code: 404, ..rp.clone() }, MsgSnapshot { b: b"Not Found".into(), ..rp.clone() }].iter().for_each(|b| assert!(ResponseOracle::matches_ntex(&rp, b).is_err()));
    }
    #[test] fn payload_lengths_match_spec() {
        assert_eq!(build_http_request_payloads("med", true).iter().map(|(n, b)| (*n, b.len())).collect::<Vec<_>>(), [("tiny", 41), ("small", 68), ("med", 144), ("b430", 430), ("browser", 534), ("pico", 703), ("hdr40", 2197), ("big", 3886)]);
    }
    #[test] fn json_round_trip_roles_and_validation() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let rep = mk("competitors", &[("request/tiny/marb-normal", 41, 12.345, g), ("chunked/quote\"slash\\tab\t", 512, 0.0, rf), ("range/marb-lazy+range", 142, 987.654, g)]);
        let json = format_json(&rep).unwrap();
        let p = parse_json(&json).unwrap();
        assert!(json.contains("\"role\": \"gated\"") && json.contains("\"role\": \"reference\"") && p == rep && format_json(&p).unwrap() == json);
        let leg = parse_json(r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#).unwrap();
        assert!(leg.results.len() == 2 && leg.results.iter().all(|e| e.role == g));
        [
            "", "{}", r#"{"binary":"a","schema_version":2,"results":[]}"#, r#"{"binary":"","schema_version":1,"results":[]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":-1.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0},{"key":"k","payload_bytes":10,"ns_per_iter":2.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0,"role":"other"}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[]} trailing"#,
        ].iter().for_each(|bad| assert!(parse_json(bad).is_err(), "{bad}"));
    }
    #[test] fn comparison_thresholds_missing_keys_and_roles() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let b = mk("allbench", &[("exact", 100, 100.0, g), ("reg", 100, 100.0, g), ("noise", 41, 10.0, g), ("imp", 100, 100.0, g)]);
        let c = mk("allbench", &[("exact", 100, 105.0, g), ("reg", 100, 105.1, g), ("noise", 41, 11.4, g), ("imp", 100, 90.0, g)]);
        let r = cmp(&b, &c, false).unwrap();
        let s = r.format_summary();
        assert!(!r.passed() && r.regressed_rows().len() == 1 && r.regressed_rows()[0].key == "reg" && r.missing_in_baseline.is_empty() && r.missing_in_current.is_empty() && s.contains("reg") && s.contains("REGRESSION") && s.contains("FAILED"));
        let r2 = cmp(&mk("bodybench", &[("shared", 512, 200.0, g), ("rem", 512, 50.0, g)]), &mk("bodybench", &[("shared", 512, 202.0, g), ("new", 1024, 300.0, g)]), false).unwrap();
        assert!(r2.passed() && r2.rows.len() == 1 && r2.missing_in_baseline == ["new"] && r2.missing_in_current == ["rem"]);
        let (rb, rc, rg) = (mk("allbench", &[("m", 41, 10.0, g), ("h", 41, 20.0, rf)]), mk("allbench", &[("m", 41, 10.2, g), ("h", 41, 30.0, rf)]), mk("allbench", &[("m", 41, 20.0, g), ("h", 41, 20.0, rf)]));
        let (rd, ra) = (cmp(&rb, &rc, false).unwrap(), cmp(&rb, &rc, true).unwrap());
        assert!(rd.passed() && rd.gated_count() == 1 && rd.format_summary().contains("REF") && rd.format_summary().contains("Baseline check PASSED"));
        assert!(!ra.passed() && ra.gated_count() == 2 && ra.regressed_rows()[0].key == "h" && ra.format_summary().contains("Baseline check FAILED"));
        assert_eq!((finish_benchmark(&ccli(false), &rc, Some(&rb)), finish_benchmark(&ccli(true), &rc, Some(&rb)), finish_benchmark(&ccli(false), &rg, Some(&rb))), (0, 1, 1));
    }
    #[test] fn comparison_rejects_invalid_and_empty_overlaps() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        assert!(cmp(&BenchReport::new("competitors"), &BenchReport::new("bodybench"), false).is_err());
        let (empty, curr, disj) = (BenchReport::new("allbench"), mk("allbench", &[("a", 41, 10.0, g)]), mk("allbench", &[("b", 41, 10.0, g)]));
        [(&empty, &empty), (&empty, &curr), (&disj, &curr)].iter().for_each(|(b, c)| assert!(cmp(b, c, false).unwrap_err().contains("zero overlapping workloads")));
        assert_eq!((finish_benchmark(&ccli(false), &curr, Some(&empty)), finish_benchmark(&ccli(false), &curr, Some(&disj))), (2, 2));
        let ro = mk("allbench", &[("h", 41, 20.0, rf)]);
        assert!(cmp(&ro, &ro, false).unwrap_err().contains("zero overlapping gated workloads") && cmp(&ro, &ro, true).unwrap().passed());
        let row = ComparisonRow { key: "h".into(), payload_bytes: 41, baseline_ns: 20.0, current_ns: 20.0, delta_ns: 0.0, delta_pct: 0.0, role: rf, regressed: false };
        [vec![], vec![row]].into_iter().for_each(|rows| {
            let d = ComparisonReport { binary: "allbench".into(), max_regression_pct: 5.0, min_delta_ns: 1.5, gate_all: false, rows, missing_in_baseline: vec![], missing_in_current: vec![] };
            let s = d.format_summary();
            assert!(!d.passed() && !s.contains("PASSED") && s.contains("FAILED"));
        });
        let (p1, p2) = (mk("competitors", &[("k", 41, 10.0, g)]), mk("competitors", &[("k", 42, 10.0, g)]));
        let err = cmp(&p1, &p2, false).unwrap_err();
        assert!(err.contains("k") && err.contains("41") && err.contains("42") && finish_benchmark(&ccli(false), &p2, Some(&p1)) == 2);
    }
    #[test] fn cli_arg_parsing_handles_valid_and_invalid_flags() {
        let cli = parse_baseline_args(["--json", "--save-baseline", "/tmp/a.json", "--compare-baseline=/tmp/b.json", "--max-regression-pct", "3.5", "--min-delta-ns=2.0", "--gate-all"]).unwrap();
        assert!(cli.json && cli.gate_all && cli.save_baseline == Some(PathBuf::from("/tmp/a.json")) && cli.compare_baseline == Some(PathBuf::from("/tmp/b.json")) && (cli.max_regression_pct - 3.5).abs() < 1e-12 && (cli.min_delta_ns - 2.0).abs() < 1e-12);
        let bads: &[&[&str]] = &[&["--unknown"], &["--save-baseline"], &["--max-regression-pct", "-1.0"], &["--min-delta-ns", "NaN"], &["--min-delta-ns", "inf"]];
        bads.iter().for_each(|bad| assert!(parse_baseline_args(bad.iter().copied()).is_err()));
    }
    #[test] fn bench_ns_per_iter_warmup_and_batching() {
        let (mut c1, mut c2, mut ex, mut ba, ms2) = (0, 0, 0, 0, Duration::from_millis(2));
        let (ns1, _, ns0, nsb) = (bench_ns_per_iter(ms2, ms2, 3, 16, || inc(&mut c1)), bench_ns_per_iter(ms2, Duration::ZERO, 2, 8, || inc(&mut c2)), bench_ns_per_iter(Duration::ZERO, Duration::ZERO, 3, 16, || inc(&mut ex)), bench_ns_per_iter(Duration::ZERO, ms2, 3, 16, || inc(&mut ba)));
        assert!(ns1.is_finite() && ns1 > 0.0 && c1 >= 48 && c2 > 16 && ns0.is_finite() && ns0 >= 0.0 && ex == 48 && nsb > 0.0 && ba >= 48 && nsb.is_finite() && ba.is_multiple_of(16));
    }
    #[test] #[should_panic(expected = "batch_size and rounds must both be at least 1")] fn bench_ns_per_iter_panics_on_zero_batch_size() { let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 1, 0, || 1); }
    #[test] #[should_panic(expected = "batch_size and rounds must both be at least 1")] fn bench_ns_per_iter_panics_on_zero_rounds() { let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 0, 1, || 1); }
    #[test] fn proto_cli_parses_tsv_export_and_rejects_conflicts() {
        let cli = parse_proto_args(["--tsv", "--export-payloads", "/tmp/p", "--compare-baseline", "/tmp/b.json"]).unwrap();
        assert!(cli.tsv && !cli.base.json && cli.export_payloads == Some(PathBuf::from("/tmp/p")) && cli.base.compare_baseline == Some(PathBuf::from("/tmp/b.json")));
        let cli2 = parse_proto_args(["--export-payloads=/tmp/q", "--json"]).unwrap();
        assert!(cli2.base.json && cli2.export_payloads == Some(PathBuf::from("/tmp/q")));
        [&["--tsv", "--json"][..], &["--export-payloads"], &["--export-payloads="], &["--unknown"]].iter().for_each(|bad| assert!(parse_proto_args(bad.iter().copied()).is_err()));
    }
    #[test] fn range_h2_h3_oracles_pass_on_valid_and_malformed_inputs() {
        [&b"bytes=0-499, 500-999, -200, 9000-"[..], b"bytes=0-0", b"bytes=-0", b"bytes=10-5", b"bytes=0-9, 5-15, 10-20", b"bytes=20000-20005", b"items=0-1", b""].iter().for_each(|b| verify_range_parity(b).unwrap());
        [&b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello"[..], b"\x82\x87\x84\x85\x88\x90", b"\x88\x5f\x10application/json", b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe", b"\x00\x00\x00\x04\x01\x00\x00\x00\x00", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b""].iter().for_each(|b| verify_h2_invariants(b).unwrap());
        [&b"\x00\x05hello"[..], b"\x00\x00\xd1\xd7\xc1", b"\x00\x00\xd9\x5f\x04json", b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1", b"\x02\x00\x80\x81", b"\x04\x02\x06\x40\x40", b"\x40\x40", b"\xff\xff\xff\xff\xff\xff\xff\xff", b""].iter().for_each(|b| verify_h3_invariants(b).unwrap());
        [&b""[..], b"x", b"0123456789abcdef\r\nbody"].iter().for_each(|b| bench::diff_oracle::verify_body_framing_parity(b).unwrap());
    }
    #[test] fn timing_load_manifest_reads_payloads_and_init() {
        let dir = std::env::temp_dir().join(format!("marb_timing_manifest_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        bench::export_manifest_payloads(&dir, &[("h2", "sample", "sample.bin", b"hello", Some(b"init"), 3)]).unwrap();
        let ps = bench::timing::load_manifest(&dir);
        assert_eq!(ps.len(), 1);
        assert_eq!((ps[0].kind.as_str(), ps[0].name.as_str(), ps[0].wire_bytes, ps[0].expected_count, ps[0].raw.as_slice(), ps[0].init.as_deref()), ("h2", "sample", 5, 3, &b"hello"[..], Some(&b"init"[..])));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
