use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_ns_per_iter, build_http_request_payloads, finish_benchmark, init_baseline_cli,
    BenchReport,
};

const WARMUP: Duration = Duration::from_millis(30);
const ROUND_DUR: Duration = Duration::from_millis(200);
const ROUNDS: usize = 5;
const BATCH_SIZE: usize = 64;

fn bench_one(
    label: &str,
    name: &str,
    buf: &[u8],
    print_output: bool,
    report: &mut BenchReport,
    f: &mut dyn FnMut(&[u8]) -> usize,
) -> f64 {
    let m = bench_ns_per_iter(WARMUP, ROUND_DUR, ROUNDS, BATCH_SIZE, || f(black_box(buf)));
    if print_output {
        println!("{:<10} len={:<5} {:>7.1}ns", name, buf.len(), m);
    }
    report.push(format!("{label}/{name}"), buf.len(), m);
    m
}
fn main() {
    let Some((cli, preloaded_baseline)) = init_baseline_cli("allbench") else {
        return;
    };
    let print_output = !cli.json;
    let mut report = BenchReport::new("allbench");

    let inputs = build_http_request_payloads("med150", false);
    for (label, buf) in &inputs {
        if print_output {
            println!("== {} len={}", label, buf.len());
        }
        let b: &[u8] = buf;
        bench_one(label, "marb-norm", b, print_output, &mut report, &mut { let mut o = marbhttp_header::span::Request::default(); move |x| match marbhttp_header::span::parse_request(x, &mut o) { Ok(n) => n + o.count, _ => 0 } });
        bench_one(label, "marb-secure", b, print_output, &mut report, &mut { let mut o = marbhttp_header::span::Request::default(); move |x| match marbhttp_header::span::parse_request_secure_default(x, &mut o) { Ok(marbhttp_header::span::SecureStatus::Complete(o2)) => o2.consumed, _ => 0 } });
        bench_one(label, "marb-lazy", b, print_output, &mut report, &mut |x| { match marbhttp_header::lazy::parse_head(x) { Ok((h, n)) => n + h.headers_end as usize, _ => 0 } });
        bench_one(label, "marb-lazyH", b, print_output, &mut report, &mut |x| { match marbhttp_header::lazy::parse_head(x) { Ok((h, n)) => { let v = marbhttp_header::lazy::get_header(x, &h, b"Host"); n + v.map(|s| s.len as usize).unwrap_or(0) }, _ => 0 } });
        bench_one(label, "httparse", b, print_output, &mut report, &mut |x| { let mut hs = [httparse::EMPTY_HEADER; 64]; let mut r = httparse::Request::new(&mut hs); match r.parse(x) { Ok(httparse::Status::Complete(n)) => n + r.headers.len(), _ => 0 } });
    }
    let code = finish_benchmark(&cli, &report, preloaded_baseline.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}
