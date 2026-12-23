use std::hint::black_box;
use std::time::Duration;

use bench::{bench_ns_per_iter, build_http_request_payloads, finish_or_exit, init_baseline_cli, parse_httparse, parse_marb_lazy, parse_marb_lazy_host, parse_marb_normal, parse_marb_secure, BenchReport, BenchRole};

macro_rules! items { ($($i:item)*) => {$($i)*}; }

items! {
    fn run(rep: &mut BenchReport, pr: bool, l: &str, n: &str, r: BenchRole, b: &[u8], mut f: impl FnMut(&[u8]) -> usize) {
        let m = bench_ns_per_iter(Duration::from_millis(30), Duration::from_millis(200), 5, 64, || f(black_box(b)));
        if pr { println!("{n:<10} len={:<5} {m:>7.1}ns", b.len()); }
        rep.push_with_role(format!("{l}/{n}"), b.len(), m, r);
    }
    fn main() {
        let Some((cli, pre)) = init_baseline_cli("allbench") else { return };
        let (pr, mut rep, mut out, g, rf) = (!cli.json, BenchReport::new("allbench"), marbhttp_header::span::Request::default(), BenchRole::Gated, BenchRole::Reference);
        for (l, buf) in &build_http_request_payloads("med150", false) {
            if pr { println!("== {l} len={}", buf.len()); }
            run(&mut rep, pr, l, "marb-norm", g, buf, |x| parse_marb_normal(x, &mut out));
            run(&mut rep, pr, l, "marb-secure", g, buf, |x| parse_marb_secure(x, &mut out));
            run(&mut rep, pr, l, "marb-lazy", g, buf, parse_marb_lazy);
            run(&mut rep, pr, l, "marb-lazyH", g, buf, parse_marb_lazy_host);
            run(&mut rep, pr, l, "httparse", rf, buf, parse_httparse);
        }
        finish_or_exit(&cli, &rep, pre.as_ref());
    }
}
