use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_gated_ns_per_iter, build_http_request_payloads, finish_or_exit, init_baseline_cli, items, parse_httparse, parse_marb_lazy, parse_marb_lazy_host, parse_marb_normal, parse_marb_secure,
    timing::{EXT_BATCH, EXT_ROUNDS, EXT_WARMUP},
    BaselineGate, BenchReport, BenchRole, TimingSpec,
};

items! {
    const ALL_SPEC: TimingSpec = TimingSpec::new(EXT_WARMUP, Duration::from_millis(200), EXT_ROUNDS, EXT_BATCH);
    fn run(rep: &mut BenchReport, gate: Option<&BaselineGate>, pr: bool, key: (&str, &str), r: BenchRole, b: &[u8], mut f: impl FnMut(&[u8]) -> usize) {
        let k = format!("{}/{}", key.0, key.1);
        let m = bench_gated_ns_per_iter(gate, &k, r, ALL_SPEC, || f(black_box(b)));
        if pr { println!("{:<10} len={:<5} {m:>7.1}ns", key.1, b.len()); }
        rep.push_with_role(k, b.len(), m, r);
    }
    fn main() {
        let Some((cli, pre)) = init_baseline_cli("allbench") else { return };
        let gate = BaselineGate::from_cli(&cli, pre.as_ref());
        let (pr, mut rep, mut out, g, rf) = (!cli.json, BenchReport::new("allbench"), marbhttp_header::span::Request::default(), BenchRole::Gated, BenchRole::Reference);
        for (l, buf) in &build_http_request_payloads("med150", false) {
            if pr { println!("== {l} len={}", buf.len()); }
            run(&mut rep, gate.as_ref(), pr, (l, "marb-norm"), g, buf, |x| parse_marb_normal(x, &mut out)); run(&mut rep, gate.as_ref(), pr, (l, "marb-secure"), g, buf, |x| parse_marb_secure(x, &mut out));
            run(&mut rep, gate.as_ref(), pr, (l, "marb-lazy"), g, buf, parse_marb_lazy); run(&mut rep, gate.as_ref(), pr, (l, "marb-lazyH"), g, buf, parse_marb_lazy_host); run(&mut rep, gate.as_ref(), pr, (l, "httparse"), rf, buf, parse_httparse);
        }
        finish_or_exit(&cli, &rep, pre.as_ref());
    }
}
