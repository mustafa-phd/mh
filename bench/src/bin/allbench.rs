use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_ns_per_iter, build_http_request_payloads, finish_benchmark, init_baseline_cli,
    parse_httparse, parse_marb_lazy, parse_marb_lazy_host, parse_marb_normal, parse_marb_secure,
    BenchReport, BenchRole,
};

const WARMUP: Duration = Duration::from_millis(30);
const ROUND_DUR: Duration = Duration::from_millis(200);
const ROUNDS: usize = 5;
const BATCH_SIZE: usize = 64;

fn bench_one(
    label: &str,
    name: &str,
    buf: &[u8],
    role: BenchRole,
    print_output: bool,
    report: &mut BenchReport,
    f: &mut dyn FnMut(&[u8]) -> usize,
) {
    let m = bench_ns_per_iter(WARMUP, ROUND_DUR, ROUNDS, BATCH_SIZE, || f(black_box(buf)));
    if print_output {
        println!("{name:<10} len={:<5} {m:>7.1}ns", buf.len());
    }
    report.push_with_role(format!("{label}/{name}"), buf.len(), m, role);
}

fn main() {
    let Some((cli, preloaded_baseline)) = init_baseline_cli("allbench") else {
        return;
    };
    let (print_output, mut report) = (!cli.json, BenchReport::new("allbench"));
    for (label, buf) in &build_http_request_payloads("med150", false) {
        if print_output {
            println!("== {label} len={}", buf.len());
        }
        let (b, mut out) = (buf.as_slice(), marbhttp_header::span::Request::default());
        bench_one(label, "marb-norm", b, BenchRole::Gated, print_output, &mut report, &mut |x| {
            parse_marb_normal(x, &mut out)
        });
        bench_one(label, "marb-secure", b, BenchRole::Gated, print_output, &mut report, &mut |x| {
            parse_marb_secure(x, &mut out)
        });
        bench_one(
            label,
            "marb-lazy",
            b,
            BenchRole::Gated,
            print_output,
            &mut report,
            &mut parse_marb_lazy,
        );
        bench_one(
            label,
            "marb-lazyH",
            b,
            BenchRole::Gated,
            print_output,
            &mut report,
            &mut parse_marb_lazy_host,
        );
        bench_one(
            label,
            "httparse",
            b,
            BenchRole::Reference,
            print_output,
            &mut report,
            &mut parse_httparse,
        );
    }
    let code = finish_benchmark(&cli, &report, preloaded_baseline.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}
