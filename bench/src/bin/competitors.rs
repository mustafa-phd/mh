use std::hint::black_box;
use std::time::{Duration, Instant};

use bench::{
    baseline_usage_options, finish_benchmark, preload_baseline, BaselineCli, BenchReport,
};
use marbhttp_body::{decode_chunked_with, BodyConfig, ChunkedDecoder, Step};
use marbhttp_body_secure::{
    decode_secure_chunked_with, validate_trailers, SecureBodyConfig, SecureChunkedDecoder,
};
use marbhttp_header_secure::SecureConfig;

const WARMUP: Duration = Duration::from_millis(30);
const ROUND_DUR: Duration = Duration::from_millis(60);
const ROUNDS: usize = 5;

struct BenchResult {
    name: &'static str,
    ns_per_iter: f64,
    m_req_s: f64,
    gib_s: f64,
}

fn median(times: &mut [f64]) -> f64 {
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    times[times.len() / 2]
}

fn run_bench<F: FnMut() -> usize>(name: &'static str, payload_bytes: usize, mut f: F) -> BenchResult {
    let warm_start = Instant::now();
    while warm_start.elapsed() < WARMUP {
        black_box(f());
    }

    let mut samples = [0.0f64; ROUNDS];
    for sample in &mut samples {
        let mut iters = 0u64;
        let mut acc = 0usize;
        let start = Instant::now();
        while start.elapsed() < ROUND_DUR {
            // Batch 64 calls per clock check to amortize Instant::now() overhead on tiny payloads.
            for _ in 0..64 {
                acc = acc.wrapping_add(black_box(f()));
            }
            iters += 64;
        }
        black_box(acc);
        let secs = start.elapsed().as_secs_f64();
        *sample = secs / iters as f64 * 1e9;
    }

    let ns = median(&mut samples);
    let m_req_s = 1e3 / ns;
    let gib_s = (payload_bytes as f64) / (ns * 1e-9) / (1024.0 * 1024.0 * 1024.0);
    BenchResult {
        name,
        ns_per_iter: ns,
        m_req_s,
        gib_s,
    }
}

fn build_http_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let t41: &[u8] = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let t68: &[u8] = b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let t144: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";
    let b430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let b534: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n";
    let pico703: &[u8] = concat!(
        "GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n",
        "Host: www.kittyhell.com\r\n",
        "User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        "Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\n",
        "Accept-Encoding: gzip,deflate\r\n",
        "Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\n",
        "Keep-Alive: 115\r\n",
        "Connection: keep-alive\r\n",
        "Cookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n",
        "\r\n",
    )
    .as_bytes();

    let mut hdr40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 {
        hdr40.extend_from_slice(
            format!(
                "X-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n",
                i, i
            )
            .as_bytes(),
        );
    }
    hdr40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");

    let mut big = b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n".to_vec();
    for i in 0..8 {
        big.extend_from_slice(
            format!(
                "Cookie: c{}={}\r\n",
                i,
                "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12)
            )
            .as_bytes(),
        );
    }
    big.extend_from_slice(
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n",
    );

    vec![
        ("tiny", t41.to_vec()),
        ("small", t68.to_vec()),
        ("med", t144.to_vec()),
        ("b430", b430.to_vec()),
        ("browser", b534.to_vec()),
        ("pico", pico703.to_vec()),
        ("hdr40", hdr40),
        ("big", big),
    ]
}

fn build_response_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let tiny: &[u8] = b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n";
    let small: &[u8] = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Date: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
        "Content-Type: application/json; charset=utf-8\r\n",
        "Content-Length: 128\r\n",
        "Connection: keep-alive\r\n",
        "X-Request-Id: req-0192837465\r\n",
        "\r\n",
    )
    .as_bytes();
    let med: &[u8] = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Date: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
        "Server: marbhttp/0.1\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Connection: keep-alive\r\n",
        "Cache-Control: public, max-age=3600, stale-while-revalidate=60\r\n",
        "ETag: \"v1-abcdef0123456789\"\r\n",
        "Vary: Accept-Encoding, Accept-Language\r\n",
        "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "X-Frame-Options: DENY\r\n",
        "X-Request-Id: 9f8e7d6c5b4a3210\r\n",
        "\r\n",
    )
    .as_bytes();

    let mut large = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Date: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
        "Server: marbhttp/0.1\r\n",
        "Content-Type: application/json; charset=utf-8\r\n",
        "Content-Length: 4096\r\n",
        "Connection: keep-alive\r\n",
    )
    .as_bytes()
    .to_vec();
    for i in 0..30 {
        large.extend_from_slice(
            format!(
                "X-Response-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n",
                i, i
            )
            .as_bytes(),
        );
    }
    large.extend_from_slice(
        b"Set-Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789; Path=/; HttpOnly; Secure\r\n\r\n",
    );

    vec![
        ("resp-tiny", tiny.to_vec()),
        ("resp-small", small.to_vec()),
        ("resp-med", med.to_vec()),
        ("resp-large", large),
    ]
}

const SAMPLE_TRAILERS: &[u8] = concat!(
    "X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n",
    "X-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\n",
    "Server-Timing: db;dur=53, app;dur=47.2\r\n",
)
.as_bytes();

fn build_chunked_payload(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
    let mut v = Vec::new();
    let mut body = 0usize;
    for c in 0..nchunks {
        if c == 0 {
            v.extend_from_slice(format!("{:x};ext=1\r\n", size).as_bytes());
        } else {
            v.extend_from_slice(format!("{:x}\r\n", size).as_bytes());
        }
        for i in 0..size {
            v.push(b'a' + ((i + c) % 26) as u8);
        }
        body += size;
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, body)
}

fn build_chunked_payload_with_trailers(nchunks: usize, size: usize, trailers: &[u8]) -> (Vec<u8>, usize) {
    let (mut v, body) = build_chunked_payload(nchunks, size);
    // Replace terminating "0\r\n\r\n" with "0\r\n<trailers>\r\n".
    v.truncate(v.len() - 2);
    v.extend_from_slice(trailers);
    v.extend_from_slice(b"\r\n");
    (v, body)
}

// --- Head parser entry points ---

#[inline]
fn parse_marb_normal(buf: &[u8], out: &mut marbhttp_header::span::Request) -> usize {
    match marbhttp_header::span::parse_request(buf, out) {
        Ok(n) => n + out.count,
        Err(_) => 0,
    }
}

#[inline]
fn parse_marb_lazy(buf: &[u8]) -> usize {
    match marbhttp_header::lazy::parse_head(buf) {
        Ok((h, n)) => n + h.headers_end as usize,
        Err(_) => 0,
    }
}

#[inline]
fn parse_marb_lazy_host(buf: &[u8]) -> usize {
    match marbhttp_header::lazy::parse_head(buf) {
        Ok((h, n)) => {
            let v = marbhttp_header::lazy::get_header(buf, &h, b"Host");
            n + v.map(|s| s.len as usize).unwrap_or(0)
        }
        Err(_) => 0,
    }
}

#[inline]
fn parse_marb_secure(buf: &[u8], out: &mut marbhttp_header::span::Request) -> usize {
    match marbhttp_header::span::parse_request_secure_default(buf, out) {
        Ok(marbhttp_header::span::SecureStatus::Complete(o)) => o.consumed + o.header_count,
        _ => 0,
    }
}

#[inline]
fn parse_httparse(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n + req.headers.len(),
        _ => 0,
    }
}

#[inline]
fn parse_ntex_httparse(buf: &[u8]) -> usize {
    let mut req = ntex_httparse::Request::default();
    let mut pos = match req.parse(buf) {
        Ok(ntex_httparse::Status::Complete(n)) => n,
        _ => return 0,
    };
    let mut headers = [ntex_httparse::Header::default(); 64];
    let mut count = 0usize;
    loop {
        let mut hdr = ntex_httparse::Header::default();
        match hdr.parse(&buf[pos..]) {
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Header(n))) => {
                if count < headers.len() {
                    headers[count] = hdr;
                    count += 1;
                }
                pos += n;
            }
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Eof(n))) => {
                pos += n;
                break;
            }
            _ => return 0,
        }
    }
    black_box(&headers[..count]);
    pos + count
}

// --- Response head parser entry points ---

#[inline]
fn parse_marb_response(buf: &[u8], out: &mut marbhttp_header::span::Response) -> usize {
    match marbhttp_header::span::parse_response(buf, out) {
        Ok(n) => n + out.count,
        Err(_) => 0,
    }
}

#[inline]
fn parse_marb_response_secure(
    buf: &[u8],
    out: &mut marbhttp_header::span::Response,
    cfg: &SecureConfig,
) -> usize {
    match marbhttp_header::span::parse_response(buf, out) {
        Ok(n) => match marbhttp_header::span::validate_response_headers(
            buf,
            &out.headers,
            out.count,
            cfg,
            out.version,
            Some(out.code),
        ) {
            Ok(meta) => {
                black_box(meta);
                n + out.count
            }
            Err(_) => 0,
        },
        Err(_) => 0,
    }
}

#[inline]
fn parse_httparse_response(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n + resp.headers.len(),
        _ => 0,
    }
}

#[inline]
fn parse_ntex_response(buf: &[u8]) -> usize {
    let mut resp = ntex_httparse::Response::default();
    let mut pos = match resp.parse(buf) {
        Ok(ntex_httparse::Status::Complete(n)) => n,
        _ => return 0,
    };
    let mut headers = [ntex_httparse::Header::default(); 64];
    let mut count = 0usize;
    loop {
        let mut hdr = ntex_httparse::Header::default();
        match hdr.parse(&buf[pos..]) {
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Header(n))) => {
                if count < headers.len() {
                    headers[count] = hdr;
                    count += 1;
                }
                pos += n;
            }
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Eof(n))) => {
                pos += n;
                break;
            }
            _ => return 0,
        }
    }
    black_box(&headers[..count]);
    pos + count
}

// --- Chunked body decoder entry points ---

#[inline]
fn decode_marb_secure_pull(buf: &[u8], sc: SecureBodyConfig) -> usize {
    let mut d = SecureChunkedDecoder::new(sc);
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match d.step(&buf[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                total += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                black_box(trailers);
                debug_assert_eq!(pos, buf.len());
                return total;
            }
            Step::Incomplete { .. } => return 0,
        }
    }
}

#[inline]
fn decode_marb_pull_with_validate_trailers(
    buf: &[u8],
    fc: BodyConfig,
    sc: &SecureBodyConfig,
) -> usize {
    let mut d = ChunkedDecoder::new(fc);
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match d.step(&buf[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                total += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                validate_trailers(trailers, sc).unwrap();
                debug_assert_eq!(pos, buf.len());
                return total;
            }
            Step::Incomplete { .. } => return 0,
        }
    }
}

#[inline]
fn decode_httparse_chunked(buf: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match httparse::parse_chunk_size(&buf[pos..]) {
            Ok(httparse::Status::Complete((consumed, size))) => {
                pos += consumed;
                let size = size as usize;
                if size == 0 {
                    // Consume trailing CRLF (no trailers in these payloads).
                    if buf.get(pos..pos + 2) == Some(b"\r\n") {
                        return total;
                    }
                    return 0;
                }
                if pos + size + 2 > buf.len() {
                    return 0;
                }
                let chunk = &buf[pos..pos + size];
                total += black_box(chunk).len();
                pos += size + 2;
            }
            _ => return 0,
        }
    }
}

#[inline]
fn decode_httparse_chunked_trailers(buf: &[u8]) -> (usize, usize) {
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match httparse::parse_chunk_size(&buf[pos..]) {
            Ok(httparse::Status::Complete((consumed, size))) => {
                pos += consumed;
                let size = size as usize;
                if size == 0 {
                    let mut trailers = [httparse::EMPTY_HEADER; 16];
                    return match httparse::parse_headers(&buf[pos..], &mut trailers) {
                        Ok(httparse::Status::Complete((t_consumed, parsed))) => {
                            pos += t_consumed;
                            black_box(parsed);
                            if pos == buf.len() {
                                (total, parsed.len())
                            } else {
                                (0, 0)
                            }
                        }
                        _ => (0, 0),
                    };
                }
                if pos + size + 2 > buf.len() {
                    return (0, 0);
                }
                let chunk = &buf[pos..pos + size];
                total += black_box(chunk).len();
                pos += size + 2;
            }
            _ => return (0, 0),
        }
    }
}

#[inline]
fn decode_ntex_chunked(buf: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match ntex_httparse::parse_chunk_size(&buf[pos..]) {
            Ok(ntex_httparse::Status::Complete((consumed, size))) => {
                pos += consumed;
                let size = size as usize;
                if size == 0 {
                    if buf.get(pos..pos + 2) == Some(b"\r\n") {
                        return total;
                    }
                    return 0;
                }
                if pos + size + 2 > buf.len() {
                    return 0;
                }
                let chunk = &buf[pos..pos + size];
                total += black_box(chunk).len();
                pos += size + 2;
            }
            _ => return 0,
        }
    }
}

#[inline]
fn decode_ntex_chunked_trailers(buf: &[u8]) -> (usize, usize) {
    let mut pos = 0usize;
    let mut total = 0usize;
    loop {
        match ntex_httparse::parse_chunk_size(&buf[pos..]) {
            Ok(ntex_httparse::Status::Complete((consumed, size))) => {
                pos += consumed;
                let size = size as usize;
                if size == 0 {
                    let mut trailers = [ntex_httparse::Header::default(); 16];
                    let mut count = 0usize;
                    loop {
                        let mut hdr = ntex_httparse::Header::default();
                        match hdr.parse(&buf[pos..]) {
                            Ok(ntex_httparse::Status::Complete(
                                ntex_httparse::HeaderParsed::Header(n),
                            )) => {
                                if count < trailers.len() {
                                    trailers[count] = hdr;
                                    count += 1;
                                }
                                pos += n;
                            }
                            Ok(ntex_httparse::Status::Complete(
                                ntex_httparse::HeaderParsed::Eof(n),
                            )) => {
                                pos += n;
                                black_box(&trailers[..count]);
                                return if pos == buf.len() {
                                    (total, count)
                                } else {
                                    (0, 0)
                                };
                            }
                            _ => return (0, 0),
                        }
                    }
                }
                if pos + size + 2 > buf.len() {
                    return (0, 0);
                }
                let chunk = &buf[pos..pos + size];
                total += black_box(chunk).len();
                pos += size + 2;
            }
            _ => return (0, 0),
        }
    }
}

fn print_table(title: &str, results: &[BenchResult], baseline_ns: f64, baseline_label: &str) {
    println!("\n### {}", title);
    println!(
        "| {:<22} | {:>10} | {:>10} | {:>8} | {:>16} |",
        "Parser", "ns/iter", "M req/s", "GiB/s", format!("vs {}", baseline_label)
    );
    println!(
        "|{:-<24}|{:-<12}|{:-<12}|{:-<10}|{:-<18}|",
        "", "", "", "", ""
    );
    for r in results {
        let ratio = r.ns_per_iter / baseline_ns;
        let ratio_str = if (r.ns_per_iter - baseline_ns).abs() < 1e-9 {
            "1.00x (base)".to_string()
        } else {
            format!("{:.2}x", ratio)
        };
        println!(
            "| {:<22} | {:>10.1} | {:>10.2} | {:>8.2} | {:>16} |",
            r.name, r.ns_per_iter, r.m_req_s, r.gib_s, ratio_str
        );
    }
}

fn verify_all_parsers(
    payloads: &[(&str, Vec<u8>)],
    response_payloads: &[(&str, Vec<u8>)],
    chunk_small: (&[u8], usize),
    chunk_large: (&[u8], usize),
    chunk_small_trailers: (&[u8], usize, usize),
    chunk_large_trailers: (&[u8], usize, usize),
) {
    let mut out = marbhttp_header::span::Request::default();
    for (name, buf) in payloads {
        let n_norm = parse_marb_normal(buf, &mut out);
        assert!(n_norm > buf.len(), "marb-normal failed on {}", name);
        let n_lazy = parse_marb_lazy(buf);
        assert!(n_lazy > buf.len(), "marb-lazy failed on {}", name);
        let n_lazy_h = parse_marb_lazy_host(buf);
        assert!(n_lazy_h > buf.len(), "marb-lazy+Host failed on {}", name);
        let n_sec = parse_marb_secure(buf, &mut out);
        assert_eq!(n_sec, n_norm, "marb-secure mismatch on {}", name);
        let n_hp = parse_httparse(buf);
        assert_eq!(n_hp, n_norm, "httparse mismatch on {}", name);
        let n_ntex = parse_ntex_httparse(buf);
        assert_eq!(n_ntex, n_norm, "ntex-httparse mismatch on {}", name);
    }

    let resp_cfg = SecureConfig::default();
    let mut resp_out = marbhttp_header::span::Response::default();
    for (name, buf) in response_payloads {
        let consumed = marbhttp_header::span::parse_response(buf, &mut resp_out)
            .unwrap_or_else(|e| panic!("marb-resp failed on {}: {:?}", name, e));
        assert_eq!(consumed, buf.len(), "marb-resp consumed mismatch on {}", name);
        let n_resp = consumed + resp_out.count;
        let n_resp_sec = parse_marb_response_secure(buf, &mut resp_out, &resp_cfg);
        assert_eq!(n_resp_sec, n_resp, "marb-resp-secure mismatch on {}", name);

        let mut hp_headers = [httparse::EMPTY_HEADER; 64];
        let mut hp_resp = httparse::Response::new(&mut hp_headers);
        let hp_consumed = match hp_resp.parse(buf) {
            Ok(httparse::Status::Complete(n)) => n,
            other => panic!("httparse-resp failed on {}: {:?}", name, other),
        };
        assert_eq!(hp_consumed, consumed, "httparse-resp consumed mismatch on {}", name);
        assert_eq!(
            hp_resp.code,
            Some(resp_out.code),
            "httparse-resp status code mismatch on {}",
            name
        );
        assert_eq!(
            hp_resp.version,
            Some(resp_out.version),
            "httparse-resp version mismatch on {}",
            name
        );
        assert_eq!(
            hp_resp.headers.len(),
            resp_out.count,
            "httparse-resp header count mismatch on {}",
            name
        );
        assert_eq!(parse_httparse_response(buf), n_resp);

        let mut ntex_resp = ntex_httparse::Response::default();
        let ntex_pos = match ntex_resp.parse(buf) {
            Ok(ntex_httparse::Status::Complete(n)) => n,
            other => panic!("ntex-resp failed on {}: {:?}", name, other),
        };
        assert_eq!(
            ntex_resp.code, resp_out.code,
            "ntex-resp status code mismatch on {}",
            name
        );
        assert_eq!(
            ntex_resp.version, resp_out.version,
            "ntex-resp version mismatch on {}",
            name
        );
        assert!(ntex_pos < buf.len(), "ntex-resp status line pos invalid on {}", name);
        assert_eq!(
            parse_ntex_response(buf),
            n_resp,
            "ntex-resp mismatch on {}",
            name
        );
    }

    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    for (label, wire, expected_body) in [
        ("chunk-small", chunk_small.0, chunk_small.1),
        ("chunk-large", chunk_large.0, chunk_large.1),
    ] {
        let mut n = 0usize;
        let consumed = decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap();
        assert_eq!(consumed, wire.len(), "marb-body-eager consumed mismatch on {}", label);
        assert_eq!(n, expected_body, "marb-body-eager mismatch on {}", label);

        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut lazy_n = 0usize;
        loop {
            match d.step(&wire[pos..]).unwrap() {
                Step::Data { data: s, consumed } => {
                    pos += consumed;
                    lazy_n += s.len();
                }
                Step::End { trailers, consumed } => {
                    pos += consumed;
                    assert!(trailers.is_empty(), "unexpected trailers on {}", label);
                    break;
                }
                Step::Incomplete { .. } => panic!("unexpected Incomplete on {}", label),
            }
        }
        assert_eq!(pos, wire.len(), "marb-body-lazy consumed mismatch on {}", label);
        assert_eq!(lazy_n, expected_body, "marb-body-lazy mismatch on {}", label);

        let mut sec_n = 0usize;
        let sec_consumed = decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!(
            sec_consumed,
            wire.len(),
            "marb-body-secure consumed mismatch on {}",
            label
        );
        assert_eq!(sec_n, expected_body, "marb-body-secure mismatch on {}", label);

        assert_eq!(
            decode_marb_secure_pull(wire, sc),
            expected_body,
            "marb-body-sec-pull mismatch on {}",
            label
        );
        assert_eq!(
            decode_httparse_chunked(wire),
            expected_body,
            "httparse-chunked mismatch on {}",
            label
        );
        assert_eq!(
            decode_ntex_chunked(wire),
            expected_body,
            "ntex-chunked mismatch on {}",
            label
        );
    }

    for (label, wire, expected_body, expected_trailer_count) in [
        (
            "chunk-small-trailers",
            chunk_small_trailers.0,
            chunk_small_trailers.1,
            chunk_small_trailers.2,
        ),
        (
            "chunk-large-trailers",
            chunk_large_trailers.0,
            chunk_large_trailers.1,
            chunk_large_trailers.2,
        ),
    ] {
        let mut n = 0usize;
        let consumed = decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap();
        assert_eq!(consumed, wire.len(), "marb-body-eager consumed mismatch on {}", label);
        assert_eq!(n, expected_body, "marb-body-eager mismatch on {}", label);

        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut lazy_n = 0usize;
        let got_trailers = loop {
            match d.step(&wire[pos..]).unwrap() {
                Step::Data { data: s, consumed } => {
                    pos += consumed;
                    lazy_n += s.len();
                }
                Step::End { trailers, consumed } => {
                    pos += consumed;
                    break trailers;
                }
                Step::Incomplete { .. } => panic!("unexpected Incomplete on {}", label),
            }
        };
        assert_eq!(pos, wire.len(), "marb-body-lazy consumed mismatch on {}", label);
        assert_eq!(lazy_n, expected_body, "marb-body-lazy mismatch on {}", label);
        assert_eq!(
            got_trailers, SAMPLE_TRAILERS,
            "marb-body-lazy trailers mismatch on {}",
            label
        );
        validate_trailers(got_trailers, &sc).unwrap();

        let mut sec_n = 0usize;
        let sec_consumed = decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!(
            sec_consumed,
            wire.len(),
            "marb-body-secure consumed mismatch on {}",
            label
        );
        assert_eq!(sec_n, expected_body, "marb-body-secure mismatch on {}", label);

        assert_eq!(
            decode_marb_secure_pull(wire, sc),
            expected_body,
            "marb-body-sec-pull mismatch on {}",
            label
        );
        assert_eq!(
            decode_marb_pull_with_validate_trailers(wire, fc, &sc),
            expected_body,
            "marb-body+trailers mismatch on {}",
            label
        );
        assert_eq!(
            decode_httparse_chunked_trailers(wire),
            (expected_body, expected_trailer_count),
            "httparse-chunked-trailers mismatch on {}",
            label
        );
        assert_eq!(
            decode_ntex_chunked_trailers(wire),
            (expected_body, expected_trailer_count),
            "ntex-chunked-trailers mismatch on {}",
            label
        );
    }
}

fn export_payloads_to_dir(
    dir: &std::path::Path,
    payloads: &[(&str, Vec<u8>)],
    chunk_small: (&[u8], usize),
    chunk_large: (&[u8], usize),
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut manifest = String::from("kind\tname\tfilename\twire_bytes\texpected_count\n");
    let mut out = marbhttp_header::span::Request::default();

    for (name, buf) in payloads {
        let consumed = marbhttp_header::span::parse_request(buf, &mut out).map_err(|e| {
            std::io::Error::other(format!("marb-normal failed on {}: {:?}", name, e))
        })?;
        assert_eq!(consumed, buf.len(), "consumed mismatch on {}", name);
        let filename = format!("head_{}.bin", name);
        std::fs::write(dir.join(&filename), buf)?;
        manifest.push_str(&format!(
            "head\t{}\t{}\t{}\t{}\n",
            name,
            filename,
            buf.len(),
            out.count
        ));
    }

    for (name, filename, wire, expected_body) in [
        ("chunk-small", "chunk_small.bin", chunk_small.0, chunk_small.1),
        ("chunk-large", "chunk_large.bin", chunk_large.0, chunk_large.1),
    ] {
        std::fs::write(dir.join(filename), wire)?;
        manifest.push_str(&format!(
            "chunked\t{}\t{}\t{}\t{}\n",
            name,
            filename,
            wire.len(),
            expected_body
        ));
    }

    std::fs::write(dir.join("manifest.tsv"), manifest)?;
    Ok(())
}

fn print_tsv_row(kind: &str, payload: &str, wire_bytes: usize, r: &BenchResult) {
    println!(
        "{}\t{}\t{}\t{}\t{:.3}\t{:.4}\t{:.4}\tok",
        kind, payload, r.name, wire_bytes, r.ns_per_iter, r.m_req_s, r.gib_s
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut export_dir: Option<String> = None;
    let mut tsv_mode = false;
    let mut cli = BaselineCli::default();
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--export-payloads" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("error: --export-payloads requires a directory argument");
                    std::process::exit(2);
                }
                export_dir = Some(args[idx].clone());
            }
            "--tsv" => {
                tsv_mode = true;
            }
            _ => match cli.try_consume_flag(&args, &mut idx) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!("error: unknown argument '{}'", args[idx]);
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                }
            },
        }
        idx += 1;
    }

    if cli.help {
        eprintln!(
            "Usage: competitors [--export-payloads <dir>] [--tsv] [OPTIONS]\n\
             \n\
             Options:\n\
             \x20 --export-payloads <dir>       Export exact head and chunked payloads + manifest.tsv and exit.\n\
             \x20 --tsv                         Emit structured TSV rows instead of Markdown tables.\n\
             {}",
            baseline_usage_options()
        );
        return;
    }

    if tsv_mode && cli.has_baseline_flags() {
        eprintln!(
            "error: --tsv cannot be combined with --json, --save-baseline, or --compare-baseline"
        );
        std::process::exit(2);
    }

    let preloaded_baseline = if export_dir.is_none() && !tsv_mode {
        preload_baseline(&cli, "competitors").unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        })
    } else {
        None
    };

    let payloads = build_http_payloads();
    let response_payloads = build_response_payloads();
    let (cs_wire, cs_body) = build_chunked_payload(8, 64);
    let (cl_wire, cl_body) = build_chunked_payload(64, 1024);
    let (cst_wire, cst_body) = build_chunked_payload_with_trailers(8, 64, SAMPLE_TRAILERS);
    let (clt_wire, clt_body) = build_chunked_payload_with_trailers(64, 1024, SAMPLE_TRAILERS);

    if let Some(dir) = export_dir {
        export_payloads_to_dir(
            std::path::Path::new(&dir),
            &payloads,
            (&cs_wire, cs_body),
            (&cl_wire, cl_body),
        )
        .unwrap_or_else(|e| {
            eprintln!("error: failed to export payloads to '{}': {}", dir, e);
            std::process::exit(1);
        });
        return;
    }

    verify_all_parsers(
        &payloads,
        &response_payloads,
        (&cs_wire, cs_body),
        (&cl_wire, cl_body),
        (&cst_wire, cst_body, 3),
        (&clt_wire, clt_body, 3),
    );

    if tsv_mode {
        println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");
        for (label, buf) in &payloads {
            let len = buf.len();
            let mut out = marbhttp_header::span::Request::default();
            let r_norm = run_bench("marb-normal", len, || parse_marb_normal(black_box(buf), &mut out));
            let r_lazy = run_bench("marb-lazy", len, || parse_marb_lazy(black_box(buf)));
            let r_lazy_h = run_bench("marb-lazy+Host", len, || parse_marb_lazy_host(black_box(buf)));
            let r_sec = run_bench("marb-secure", len, || parse_marb_secure(black_box(buf), &mut out));
            let r_hp = run_bench("httparse", len, || parse_httparse(black_box(buf)));
            let r_ntex = run_bench("ntex-httparse", len, || parse_ntex_httparse(black_box(buf)));
            for r in [&r_norm, &r_lazy, &r_lazy_h, &r_sec, &r_hp, &r_ntex] {
                print_tsv_row("head", label, len, r);
            }
        }

        let fc = BodyConfig::default();
        let sc = SecureBodyConfig::default();
        for (label, wire) in [
            ("chunk-small", cs_wire.as_slice()),
            ("chunk-large", cl_wire.as_slice()),
        ] {
            let r_eager = run_bench("marb-body-eager", wire.len(), || {
                let mut n = 0usize;
                decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
                n
            });
            let r_lazy = run_bench("marb-body-lazy", wire.len(), || {
                let mut d = ChunkedDecoder::new(fc);
                let mut pos = 0usize;
                let mut n = 0usize;
                while let Step::Data { data: s, consumed } = d.step(&black_box(wire)[pos..]).unwrap() {
                    pos += consumed;
                    n += s.len();
                }
                n
            });
            let r_sec = run_bench("marb-body-secure", wire.len(), || {
                let mut n = 0usize;
                decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
                n
            });
            let r_sec_pull = run_bench("marb-body-sec-pull", wire.len(), || {
                decode_marb_secure_pull(black_box(wire), sc)
            });
            let r_hp = run_bench("httparse-chunked", wire.len(), || {
                decode_httparse_chunked(black_box(wire))
            });
            let r_ntex = run_bench("ntex-chunked", wire.len(), || {
                decode_ntex_chunked(black_box(wire))
            });
            for r in [&r_eager, &r_lazy, &r_sec, &r_sec_pull, &r_hp, &r_ntex] {
                print_tsv_row("chunked", label, wire.len(), r);
            }
        }

        let range_req: &[u8] = b"GET /video/chunk.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-499, 500-999, 1000-1499\r\nAccept: */*\r\n\r\n";
        let range_val: &str = "bytes=0-499, 500-999, 1000-1499";
        assert!(http_range_header::parse_range_header(range_val).is_ok());

        let r_range_only = run_bench("http-range-header", range_val.len(), || {
            http_range_header::parse_range_header(black_box(range_val))
                .map(|r| r.len())
                .unwrap_or(0)
        });
        let r_marb_range = run_bench("marb-lazy+range", range_req.len(), || {
            match marbhttp_header::lazy::parse_head(black_box(range_req)) {
                Ok((h, _)) => match marbhttp_header::lazy::get_header(range_req, &h, b"Range") {
                    Some(sp) => {
                        let s = std::str::from_utf8(
                            &range_req[sp.off as usize..(sp.off + sp.len) as usize],
                        )
                        .unwrap();
                        http_range_header::parse_range_header(s)
                            .map(|r| r.len())
                            .unwrap_or(0)
                    }
                    None => 0,
                },
                Err(_) => 0,
            }
        });
        let r_hp_range = run_bench("httparse+range", range_req.len(), || {
            let mut hdrs = [httparse::EMPTY_HEADER; 16];
            let mut req = httparse::Request::new(&mut hdrs);
            match req.parse(black_box(range_req)) {
                Ok(httparse::Status::Complete(_)) => {
                    for h in req.headers.iter() {
                        if h.name.eq_ignore_ascii_case("Range") {
                            let s = std::str::from_utf8(h.value).unwrap();
                            return http_range_header::parse_range_header(s)
                                .map(|r| r.len())
                                .unwrap_or(0);
                        }
                    }
                    0
                }
                _ => 0,
            }
        });
        let r_marb_norm_range = run_bench("marb-norm+range", range_req.len(), || {
            let mut out = marbhttp_header::span::Request::default();
            match marbhttp_header::span::parse_request(black_box(range_req), &mut out) {
                Ok(_) => {
                    for h in &out.headers[..out.count] {
                        let name =
                            &range_req[h.name.off as usize..(h.name.off + h.name.len) as usize];
                        if name.eq_ignore_ascii_case(b"Range") {
                            let val = &range_req
                                [h.value.off as usize..(h.value.off + h.value.len) as usize];
                            let s = std::str::from_utf8(val).unwrap();
                            return http_range_header::parse_range_header(s)
                                .map(|r| r.len())
                                .unwrap_or(0);
                        }
                    }
                    0
                }
                Err(_) => 0,
            }
        });
        print_tsv_row("range", "range-req", range_req.len(), &r_marb_norm_range);
        print_tsv_row("range", "range-req", range_req.len(), &r_marb_range);
        print_tsv_row("range", "range-req", range_req.len(), &r_hp_range);
        print_tsv_row("range", "range-req", range_val.len(), &r_range_only);
        return;
    }

    let print_output = !cli.json;
    let mut report = BenchReport::new("competitors");

    if print_output {
        println!("# marbhttp vs Rust Competitors Benchmark");
        println!(
            "Methodology: {}ms warmup + {} rounds x {}ms (median ns/iter). Ratio = competitor / marb (>1.00x means marbhttp is faster).",
            WARMUP.as_millis(),
            ROUNDS,
            ROUND_DUR.as_millis()
        );
    }

    // Track summary ratios across all 8 HTTP/1.x payloads.
    let mut summary_rows: Vec<(&'static str, usize, f64, f64, f64, f64)> = Vec::new();

    if print_output {
        println!("\n## 1. HTTP/1.x Request Head Parsing");
    }
    for (label, buf) in &payloads {
        let len = buf.len();
        let mut out = marbhttp_header::span::Request::default();

        let r_norm = run_bench("marb-normal", len, || parse_marb_normal(black_box(buf), &mut out));
        let r_lazy = run_bench("marb-lazy", len, || parse_marb_lazy(black_box(buf)));
        let r_lazy_h = run_bench("marb-lazy+Host", len, || parse_marb_lazy_host(black_box(buf)));
        let r_sec = run_bench("marb-secure", len, || parse_marb_secure(black_box(buf), &mut out));
        let r_hp = run_bench("httparse", len, || parse_httparse(black_box(buf)));
        let r_ntex = run_bench("ntex-httparse", len, || parse_ntex_httparse(black_box(buf)));

        let base = r_norm.ns_per_iter;
        summary_rows.push((
            label,
            len,
            r_norm.ns_per_iter,
            r_sec.ns_per_iter,
            r_hp.ns_per_iter / base,
            r_ntex.ns_per_iter / base,
        ));

        let rows = [r_norm, r_lazy, r_lazy_h, r_sec, r_hp, r_ntex];
        for r in &rows {
            report.push(format!("request/{label}/{}", r.name), len, r.ns_per_iter);
        }
        if print_output {
            print_table(
                &format!("{} ({}B)", label, len),
                &rows,
                base,
                "marb-normal",
            );
        }
    }

    if print_output {
        println!("\n### HTTP/1.x Head Speedup Summary (competitor / marb-normal)");
        println!(
            "| {:<8} | {:>5} | {:>11} | {:>11} | {:>10} | {:>13} |",
            "Payload", "Bytes", "marb-normal", "marb-secure", "httparse", "ntex-httparse"
        );
        println!(
            "|{:-<10}|{:-<7}|{:-<13}|{:-<13}|{:-<12}|{:-<15}|",
            "", "", "", "", "", ""
        );
        for (label, len, norm_ns, sec_ns, hp_x, ntex_x) in &summary_rows {
            println!(
                "| {:<8} | {:>5} | {:>9.1}ns | {:>9.1}ns | {:>9.2}x | {:>12.2}x |",
                label, len, norm_ns, sec_ns, hp_x, ntex_x
            );
        }
    }

    // Section 2: HTTP/1.x Response Head Parsing
    if print_output {
        println!("\n## 2. HTTP/1.x Response Head Parsing");
    }
    let resp_cfg = SecureConfig::default();
    let mut resp_summary_rows: Vec<(&'static str, usize, f64, f64, f64, f64)> = Vec::new();
    for (label, buf) in &response_payloads {
        let len = buf.len();
        let mut out = marbhttp_header::span::Response::default();

        let r_resp = run_bench("marb-resp", len, || {
            parse_marb_response(black_box(buf), &mut out)
        });
        let r_resp_sec = run_bench("marb-resp-secure", len, || {
            parse_marb_response_secure(black_box(buf), &mut out, &resp_cfg)
        });
        let r_hp = run_bench("httparse-resp", len, || {
            parse_httparse_response(black_box(buf))
        });
        let r_ntex = run_bench("ntex-httparse-resp", len, || {
            parse_ntex_response(black_box(buf))
        });

        let base = r_resp.ns_per_iter;
        resp_summary_rows.push((
            label,
            len,
            r_resp.ns_per_iter,
            r_resp_sec.ns_per_iter,
            r_hp.ns_per_iter / base,
            r_ntex.ns_per_iter / base,
        ));

        let rows = [r_resp, r_resp_sec, r_hp, r_ntex];
        for r in &rows {
            report.push(format!("response/{label}/{}", r.name), len, r.ns_per_iter);
        }
        if print_output {
            print_table(
                &format!("{} ({}B)", label, len),
                &rows,
                base,
                "marb-resp",
            );
        }
    }

    if print_output {
        println!("\n### HTTP/1.x Response Head Speedup Summary (competitor / marb-resp)");
        println!(
            "| {:<10} | {:>5} | {:>11} | {:>16} | {:>10} | {:>13} |",
            "Payload", "Bytes", "marb-resp", "marb-resp-secure", "httparse", "ntex-httparse"
        );
        println!(
            "|{:-<12}|{:-<7}|{:-<13}|{:-<18}|{:-<12}|{:-<15}|",
            "", "", "", "", "", ""
        );
        for (label, len, resp_ns, sec_ns, hp_x, ntex_x) in &resp_summary_rows {
            println!(
                "| {:<10} | {:>5} | {:>9.1}ns | {:>14.1}ns | {:>9.2}x | {:>12.2}x |",
                label, len, resp_ns, sec_ns, hp_x, ntex_x
            );
        }
    }

    // Section 3: Chunked Body Decoding (Trailer-Free)
    if print_output {
        println!("\n## 3. Chunked Body Decoding (Trailer-Free)");
    }
    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    for (key_label, label, wire, body_len) in [
        ("chunk-small", "chunk-small (8x64B)", cs_wire.as_slice(), cs_body),
        ("chunk-large", "chunk-large (64x1024B)", cl_wire.as_slice(), cl_body),
    ] {
        let r_eager = run_bench("marb-body-eager", wire.len(), || {
            let mut n = 0usize;
            decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
            n
        });
        let r_lazy = run_bench("marb-body-lazy", wire.len(), || {
            let mut d = ChunkedDecoder::new(fc);
            let mut pos = 0usize;
            let mut n = 0usize;
            while let Step::Data { data: s, consumed } = d.step(&black_box(wire)[pos..]).unwrap() {
                pos += consumed;
                n += s.len();
            }
            n
        });
        let r_sec = run_bench("marb-body-secure", wire.len(), || {
            let mut n = 0usize;
            decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
            n
        });
        let r_sec_pull = run_bench("marb-body-sec-pull", wire.len(), || {
            decode_marb_secure_pull(black_box(wire), sc)
        });
        let r_hp = run_bench("httparse-chunked", wire.len(), || {
            decode_httparse_chunked(black_box(wire))
        });
        let r_ntex = run_bench("ntex-chunked", wire.len(), || {
            decode_ntex_chunked(black_box(wire))
        });

        let base = r_eager.ns_per_iter;
        let rows = [r_eager, r_lazy, r_sec, r_sec_pull, r_hp, r_ntex];
        for r in &rows {
            report.push(format!("chunked/{key_label}/{}", r.name), wire.len(), r.ns_per_iter);
        }
        if print_output {
            print_table(
                &format!("{} (wire={}B, body={}B)", label, wire.len(), body_len),
                &rows,
                base,
                "marb-body",
            );
        }
    }

    // Section 4: Chunked Body Decoding (With Trailers)
    if print_output {
        println!("\n## 4. Chunked Body Decoding (With Trailers)");
    }
    for (key_label, label, wire, body_len) in [
        ("chunk-small-trailers", "chunk-small-trailers (8x64B + 3 trailers)", cst_wire.as_slice(), cst_body),
        ("chunk-large-trailers", "chunk-large-trailers (64x1024B + 3 trailers)", clt_wire.as_slice(), clt_body),
    ] {
        let r_eager = run_bench("marb-body-eager", wire.len(), || {
            let mut n = 0usize;
            decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
            n
        });
        let r_lazy = run_bench("marb-body-lazy", wire.len(), || {
            let mut d = ChunkedDecoder::new(fc);
            let mut pos = 0usize;
            let mut n = 0usize;
            loop {
                match d.step(&black_box(wire)[pos..]).unwrap() {
                    Step::Data { data: s, consumed } => {
                        pos += consumed;
                        n += s.len();
                    }
                    Step::End { trailers, .. } => {
                        black_box(trailers);
                        break;
                    }
                    Step::Incomplete { .. } => panic!("unexpected Incomplete"),
                }
            }
            n
        });
        let r_sec = run_bench("marb-body-secure", wire.len(), || {
            let mut n = 0usize;
            decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
            n
        });
        let r_sec_pull = run_bench("marb-body-sec-pull", wire.len(), || {
            decode_marb_secure_pull(black_box(wire), sc)
        });
        let r_pull_val = run_bench("marb-body+trailers", wire.len(), || {
            decode_marb_pull_with_validate_trailers(black_box(wire), fc, &sc)
        });
        let r_hp = run_bench("httparse-chunked", wire.len(), || {
            decode_httparse_chunked_trailers(black_box(wire)).0
        });
        let r_ntex = run_bench("ntex-chunked", wire.len(), || {
            decode_ntex_chunked_trailers(black_box(wire)).0
        });

        let base = r_eager.ns_per_iter;
        let rows = [r_eager, r_lazy, r_sec, r_sec_pull, r_pull_val, r_hp, r_ntex];
        for r in &rows {
            report.push(
                format!("chunked-trailers/{key_label}/{}", r.name),
                wire.len(),
                r.ns_per_iter,
            );
        }
        if print_output {
            print_table(
                &format!("{} (wire={}B, body={}B)", label, wire.len(), body_len),
                &rows,
                base,
                "marb-body",
            );
        }
    }

    // Section 5: Range Request Parsing
    if print_output {
        println!("\n## 5. Range Request Parsing (marbhttp vs httparse + http-range-header)");
    }

    // Range request extraction + http-range-header parsing
    let range_req: &[u8] = b"GET /video/chunk.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-499, 500-999, 1000-1499\r\nAccept: */*\r\n\r\n";
    let range_val: &str = "bytes=0-499, 500-999, 1000-1499";
    assert!(http_range_header::parse_range_header(range_val).is_ok());

    let r_range_only = run_bench("http-range-header", range_val.len(), || {
        http_range_header::parse_range_header(black_box(range_val))
            .map(|r| r.len())
            .unwrap_or(0)
    });
    let r_marb_range = run_bench("marb-lazy+range", range_req.len(), || {
        match marbhttp_header::lazy::parse_head(black_box(range_req)) {
            Ok((h, _)) => match marbhttp_header::lazy::get_header(range_req, &h, b"Range") {
                Some(sp) => {
                    let s = std::str::from_utf8(&range_req[sp.off as usize..(sp.off + sp.len) as usize]).unwrap();
                    http_range_header::parse_range_header(s).map(|r| r.len()).unwrap_or(0)
                }
                None => 0,
            },
            Err(_) => 0,
        }
    });
    let r_hp_range = run_bench("httparse+range", range_req.len(), || {
        let mut hdrs = [httparse::EMPTY_HEADER; 16];
        let mut req = httparse::Request::new(&mut hdrs);
        match req.parse(black_box(range_req)) {
            Ok(httparse::Status::Complete(_)) => {
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("Range") {
                        let s = std::str::from_utf8(h.value).unwrap();
                        return http_range_header::parse_range_header(s)
                            .map(|r| r.len())
                            .unwrap_or(0);
                    }
                }
                0
            }
            _ => 0,
        }
    });
    let r_marb_norm_range = run_bench("marb-norm+range", range_req.len(), || {
        let mut out = marbhttp_header::span::Request::default();
        match marbhttp_header::span::parse_request(black_box(range_req), &mut out) {
            Ok(_) => {
                for h in &out.headers[..out.count] {
                    let name = &range_req[h.name.off as usize..(h.name.off + h.name.len) as usize];
                    if name.eq_ignore_ascii_case(b"Range") {
                        let val = &range_req[h.value.off as usize..(h.value.off + h.value.len) as usize];
                        let s = std::str::from_utf8(val).unwrap();
                        return http_range_header::parse_range_header(s)
                            .map(|r| r.len())
                            .unwrap_or(0);
                    }
                }
                0
            }
            Err(_) => 0,
        }
    });
    let range_base = r_marb_norm_range.ns_per_iter;
    report.push(
        format!("range/{}", r_marb_norm_range.name),
        range_req.len(),
        r_marb_norm_range.ns_per_iter,
    );
    report.push(
        format!("range/{}", r_marb_range.name),
        range_req.len(),
        r_marb_range.ns_per_iter,
    );
    report.push(
        format!("range/{}", r_hp_range.name),
        range_req.len(),
        r_hp_range.ns_per_iter,
    );
    report.push(
        format!("range/{}", r_range_only.name),
        range_val.len(),
        r_range_only.ns_per_iter,
    );
    if print_output {
        print_table(
            &format!("Range Request Parsing ({}B)", range_req.len()),
            &[r_marb_norm_range, r_marb_range, r_hp_range, r_range_only],
            range_base,
            "marb-range",
        );
    }

    let code = finish_benchmark(&cli, &report, preloaded_baseline.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_lengths_match_spec() {
        let payloads = build_http_payloads();
        let expected = [
            ("tiny", 41),
            ("small", 68),
            ("med", 144),
            ("b430", 430),
            ("browser", 534),
            ("pico", 703),
            ("hdr40", 2197),
            ("big", 3886),
        ];
        assert_eq!(payloads.len(), expected.len());
        for ((name, buf), (exp_name, exp_len)) in payloads.iter().zip(expected.iter()) {
            assert_eq!(name, exp_name);
            assert_eq!(buf.len(), *exp_len, "payload {} byte length mismatch", name);
        }
    }

    #[test]
    fn response_payload_lengths_and_headers_match_spec() {
        let responses = build_response_payloads();
        assert_eq!(responses.len(), 4);
        let expected_names = ["resp-tiny", "resp-small", "resp-med", "resp-large"];
        let expected_headers = [1usize, 5, 12, 36];
        let mut out = marbhttp_header::span::Response::default();
        for (((name, buf), exp_name), exp_hdrs) in responses
            .iter()
            .zip(expected_names.iter())
            .zip(expected_headers.iter())
        {
            assert_eq!(name, exp_name);
            let consumed = marbhttp_header::span::parse_response(buf, &mut out).unwrap();
            assert_eq!(consumed, buf.len(), "response {} length mismatch", name);
            assert_eq!(out.count, *exp_hdrs, "response {} header count mismatch", name);
        }
    }

    #[test]
    fn all_parsers_agree_on_all_payloads() {
        let payloads = build_http_payloads();
        let response_payloads = build_response_payloads();
        let (cs_wire, cs_body) = build_chunked_payload(8, 64);
        let (cl_wire, cl_body) = build_chunked_payload(64, 1024);
        let (cst_wire, cst_body) = build_chunked_payload_with_trailers(8, 64, SAMPLE_TRAILERS);
        let (clt_wire, clt_body) = build_chunked_payload_with_trailers(64, 1024, SAMPLE_TRAILERS);
        verify_all_parsers(
            &payloads,
            &response_payloads,
            (&cs_wire, cs_body),
            (&cl_wire, cl_body),
            (&cst_wire, cst_body, 3),
            (&clt_wire, clt_body, 3),
        );
    }

    #[test]
    fn export_payloads_writes_exact_files_and_manifest() {
        let payloads = build_http_payloads();
        let (cs_wire, cs_body) = build_chunked_payload(8, 64);
        let (cl_wire, cl_body) = build_chunked_payload(64, 1024);
        let dir = std::env::temp_dir().join(format!(
            "marbhttp_export_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        export_payloads_to_dir(&dir, &payloads, (&cs_wire, cs_body), (&cl_wire, cl_body))
            .expect("export_payloads_to_dir failed");

        let manifest = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        let lines: Vec<&str> = manifest.lines().collect();
        assert_eq!(lines.len(), 1 + 8 + 2);
        assert_eq!(lines[0], "kind\tname\tfilename\twire_bytes\texpected_count");

        for (name, buf) in &payloads {
            let exported = std::fs::read(dir.join(format!("head_{}.bin", name))).unwrap();
            assert_eq!(exported, *buf, "exported head payload {} mismatch", name);
        }
        assert_eq!(std::fs::read(dir.join("chunk_small.bin")).unwrap(), cs_wire);
        assert_eq!(std::fs::read(dir.join("chunk_large.bin")).unwrap(), cl_wire);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
