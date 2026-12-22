use std::hint::black_box;
use std::time::{Duration, Instant};
fn bench_one(name: &str, buf: &[u8], is_resp: bool) {
    let mut up_times: Vec<f64> = Vec::new();
    let mut fast_times: Vec<f64> = Vec::new();
    for _round in 0..5 {
        let target = Duration::from_millis(200);
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut count = 0u64;
        let start = Instant::now();
        while start.elapsed() < target {
            let n = if is_resp {
                let mut resp = httparse::Response::new(&mut headers);
                match resp.parse(black_box(buf)) { Ok(httparse::Status::Complete(n)) => n, _ => 0 }
            } else {
                let mut req = httparse::Request::new(&mut headers);
                match req.parse(black_box(buf)) { Ok(httparse::Status::Complete(n)) => n, _ => 0 }
            };
            black_box(n);
            count += 1;
        }
        up_times.push(start.elapsed().as_secs_f64() / count as f64 * 1e9);
        let mut headers = [marbhttp_header::EMPTY_HEADER; 128];
        let mut count = 0u64;
        let start = Instant::now();
        while start.elapsed() < target {
            let n = if is_resp {
                let mut resp = marbhttp_header::Response::new(&mut headers);
                match resp.parse(black_box(buf)) { Ok(marbhttp_header::Status::Complete(n)) => n, _ => 0 }
            } else {
                let mut req = marbhttp_header::Request::new(&mut headers);
                match req.parse(black_box(buf)) { Ok(marbhttp_header::Status::Complete(n)) => n, _ => 0 }
            };
            black_box(n);
            count += 1;
        }
        fast_times.push(start.elapsed().as_secs_f64() / count as f64 * 1e9);
    }
    up_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    fast_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let up = up_times[2];
    let fast = fast_times[2];
    println!("{} len={} upstream={:.1}ns fast={:.1}ns speedup={:.2}x", name, buf.len(), up, fast, up / fast);
}
fn main() {
    let req_short: &[u8] = b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let req_med: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\n\r\n";
    let req_post: &[u8] = b"POST /api/v1/submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 1234\r\nAuthorization: Bearer abcdef123456\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";
    let resp_short: &[u8] = b"HTTP/1.0 200 OK\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Length: 42\r\n\r\n";
    let resp_med: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\n\r\n";
    let mut many = Vec::new();
    many.extend_from_slice(b"GET /x HTTP/1.1\r\n");
    for i in 0..64 { many.extend_from_slice(format!("X-Header-{}: value-number-{}\r\n", i, i).as_bytes()); }
    many.extend_from_slice(b"\r\n");
    let mut long_val = Vec::new();
    long_val.extend_from_slice(b"GET /x HTTP/1.1\r\nHost: example.com\r\nX-Long: ");
    long_val.extend_from_slice(&vec![b'a'; 1024]);
    long_val.extend_from_slice(b"\r\n\r\n");
    let mut long_uri = Vec::new();
    long_uri.extend_from_slice(b"GET /");
    long_uri.extend_from_slice(&vec![b'a'; 512]);
    long_uri.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\n\r\n");
    println!("bench: interleaved, 5 rounds x 200ms, median ns/parse, this VM, release lto");
    bench_one("req_short", req_short, false);
    bench_one("req_med", req_med, false);
    bench_one("req_post", req_post, false);
    bench_one("resp_short", resp_short, true);
    bench_one("resp_med", resp_med, true);
    bench_one("req_many64", &many, false);
    bench_one("req_long_value_1k", &long_val, false);
    bench_one("req_long_uri_512", &long_uri, false);
}
