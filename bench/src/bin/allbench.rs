use std::hint::black_box;
use std::time::{Duration, Instant};

use bench::{
    baseline_usage_options, finish_benchmark, parse_baseline_args, preload_baseline, BenchReport,
};

fn med(times: &mut [f64]) -> f64 { times.sort_by(|a, b| a.partial_cmp(b).unwrap()); times[times.len() / 2] }
fn bench_one(
    label: &str,
    name: &str,
    buf: &[u8],
    print_output: bool,
    report: &mut BenchReport,
    f: &mut dyn FnMut(&[u8]) -> usize,
) -> f64 {
    let mut times = Vec::new();
    for _ in 0..5 { let mut cnt = 0u64; let s = Instant::now(); while s.elapsed() < Duration::from_millis(200) { black_box(f(black_box(buf))); cnt += 1; } times.push(s.elapsed().as_secs_f64() / cnt as f64 * 1e9); }
    let m = med(&mut times);
    if print_output {
        println!("{:<10} len={:<5} {:>7.1}ns", name, buf.len(), m);
    }
    report.push(format!("{label}/{name}"), buf.len(), m);
    m
}
fn main() {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if cli.help {
        eprintln!("Usage: allbench [OPTIONS]\n\nOptions:\n{}", baseline_usage_options());
        return;
    }
    let preloaded_baseline = preload_baseline(&cli, "allbench").unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    let print_output = !cli.json;
    let mut report = BenchReport::new("allbench");

    let t41: &[u8] = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let t68: &[u8] = b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let t150: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";
    let b430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let mut v684 = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\n".to_vec();
    v684.extend_from_slice(b"X-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n");
    let mut v40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 { v40.extend_from_slice(format!("X-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n", i, i).as_bytes()); }
    v40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    let mut vbig = b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n".to_vec();
    for i in 0..8 { vbig.extend_from_slice(format!("Cookie: c{}={}\r\n", i, "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12)).as_bytes()); }
    vbig.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n");
    let inputs: Vec<(&str, Vec<u8>)> = vec![("tiny", t41.to_vec()), ("small", t68.to_vec()), ("med150", t150.to_vec()), ("b430", b430.to_vec()), ("browser", v684), ("hdr40", v40), ("big", vbig)];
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
