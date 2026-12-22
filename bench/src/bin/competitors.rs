use std::hint::black_box;
use std::time::{Duration, Instant};

use headers::{ContentLength, Header as TypedHeader, HeaderMapExt, Host};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Uri, Version};
use marbhttp_body::{decode_chunked_with, BodyConfig, ChunkedDecoder, Frame};
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig};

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

#[inline]
fn parse_httparse_http(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let n = match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return 0,
    };
    let method = match req.method.and_then(|m| Method::from_bytes(m.as_bytes()).ok()) {
        Some(m) => m,
        None => return 0,
    };
    let uri = match req.path.and_then(|p| Uri::try_from(p).ok()) {
        Some(u) => u,
        None => return 0,
    };
    let version = match req.version {
        Some(0) => Version::HTTP_10,
        Some(1) => Version::HTTP_11,
        _ => return 0,
    };
    let mut map = HeaderMap::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        let name = match HeaderName::from_bytes(h.name.as_bytes()) {
            Ok(n) => n,
            Err(_) => return 0,
        };
        let val = match HeaderValue::from_bytes(h.value) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        map.append(name, val);
    }
    let count = map.len();
    black_box((method, uri, version, map));
    n + count
}

#[inline]
fn parse_httparse_http_headers(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let n = match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return 0,
    };
    let method = match req.method.and_then(|m| Method::from_bytes(m.as_bytes()).ok()) {
        Some(m) => m,
        None => return 0,
    };
    let uri = match req.path.and_then(|p| Uri::try_from(p).ok()) {
        Some(u) => u,
        None => return 0,
    };
    let mut map = HeaderMap::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        let name = match HeaderName::from_bytes(h.name.as_bytes()) {
            Ok(n) => n,
            Err(_) => return 0,
        };
        let val = match HeaderValue::from_bytes(h.value) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        map.append(name, val);
    }
    let host_len = map.typed_get::<Host>().map(|h| h.hostname().len()).unwrap_or(0);
    black_box((method, uri));
    n + host_len
}

// --- Chunked body decoder entry points ---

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
    chunk_small: (&[u8], usize),
    chunk_large: (&[u8], usize),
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
        let n_http = parse_httparse_http(buf);
        assert!(n_http > buf.len(), "httparse+http failed on {}", name);
        let n_hdrs = parse_httparse_http_headers(buf);
        assert!(n_hdrs > buf.len(), "httparse+http+headers failed on {}", name);
    }

    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    for (label, wire, expected_body) in [
        ("chunk-small", chunk_small.0, chunk_small.1),
        ("chunk-large", chunk_large.0, chunk_large.1),
    ] {
        let mut n = 0usize;
        decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap();
        assert_eq!(n, expected_body, "marb-body-eager mismatch on {}", label);

        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut lazy_n = 0usize;
        loop {
            match d.next_frame(&wire[pos..]).unwrap() {
                Frame::Data(s) => {
                    pos += d.last_advance();
                    lazy_n += s.len();
                }
                Frame::End { .. } => break,
            }
        }
        assert_eq!(lazy_n, expected_body, "marb-body-lazy mismatch on {}", label);

        let mut sec_n = 0usize;
        decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!(sec_n, expected_body, "marb-body-secure mismatch on {}", label);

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
}

fn main() {
    let payloads = build_http_payloads();
    let (cs_wire, cs_body) = build_chunked_payload(8, 64);
    let (cl_wire, cl_body) = build_chunked_payload(64, 1024);

    verify_all_parsers(&payloads, (&cs_wire, cs_body), (&cl_wire, cl_body));

    println!("# marbhttp vs Rust Competitors Benchmark");
    println!(
        "Methodology: {}ms warmup + {} rounds x {}ms (median ns/iter). Ratio = competitor / marb (>1.00x means marbhttp is faster).",
        WARMUP.as_millis(),
        ROUNDS,
        ROUND_DUR.as_millis()
    );

    // Track summary ratios across all 8 HTTP/1.x payloads.
    let mut summary_rows: Vec<(&'static str, usize, f64, f64, f64, f64, f64, f64)> = Vec::new();

    println!("\n## 1. HTTP/1.x Request Head Parsing");
    for (label, buf) in &payloads {
        let len = buf.len();
        let mut out = marbhttp_header::span::Request::default();

        let r_norm = run_bench("marb-normal", len, || parse_marb_normal(black_box(buf), &mut out));
        let r_lazy = run_bench("marb-lazy", len, || parse_marb_lazy(black_box(buf)));
        let r_lazy_h = run_bench("marb-lazy+Host", len, || parse_marb_lazy_host(black_box(buf)));
        let r_sec = run_bench("marb-secure", len, || parse_marb_secure(black_box(buf), &mut out));
        let r_hp = run_bench("httparse", len, || parse_httparse(black_box(buf)));
        let r_ntex = run_bench("ntex-httparse", len, || parse_ntex_httparse(black_box(buf)));
        let r_http = run_bench("httparse+http", len, || parse_httparse_http(black_box(buf)));
        let r_hdrs = run_bench("httparse+http+headers", len, || {
            parse_httparse_http_headers(black_box(buf))
        });

        let base = r_norm.ns_per_iter;
        summary_rows.push((
            label,
            len,
            r_norm.ns_per_iter,
            r_sec.ns_per_iter,
            r_hp.ns_per_iter / base,
            r_ntex.ns_per_iter / base,
            r_http.ns_per_iter / base,
            r_hdrs.ns_per_iter / base,
        ));

        let rows = [r_norm, r_lazy, r_lazy_h, r_sec, r_hp, r_ntex, r_http, r_hdrs];
        print_table(
            &format!("{} ({}B)", label, len),
            &rows,
            base,
            "marb-normal",
        );
    }

    println!("\n### HTTP/1.x Head Speedup Summary (competitor / marb-normal)");
    println!(
        "| {:<8} | {:>5} | {:>11} | {:>11} | {:>10} | {:>13} | {:>13} | {:>21} |",
        "Payload", "Bytes", "marb-normal", "marb-secure", "httparse", "ntex-httparse", "httparse+http", "httparse+http+headers"
    );
    println!(
        "|{:-<10}|{:-<7}|{:-<13}|{:-<13}|{:-<12}|{:-<15}|{:-<15}|{:-<23}|",
        "", "", "", "", "", "", "", ""
    );
    for (label, len, norm_ns, sec_ns, hp_x, ntex_x, http_x, hdrs_x) in &summary_rows {
        println!(
            "| {:<8} | {:>5} | {:>9.1}ns | {:>9.1}ns | {:>9.2}x | {:>12.2}x | {:>12.2}x | {:>20.2}x |",
            label, len, norm_ns, sec_ns, hp_x, ntex_x, http_x, hdrs_x
        );
    }

    // Section 2: Chunked Body Decoding
    println!("\n## 2. Chunked Body Decoding");
    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    for (label, wire, body_len) in [
        ("chunk-small (8x64B)", cs_wire.as_slice(), cs_body),
        ("chunk-large (64x1024B)", cl_wire.as_slice(), cl_body),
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
                match d.next_frame(&black_box(wire)[pos..]).unwrap() {
                    Frame::Data(s) => {
                        pos += d.last_advance();
                        n += s.len();
                    }
                    Frame::End { .. } => break,
                }
            }
            n
        });
        let r_sec = run_bench("marb-body-secure", wire.len(), || {
            let mut n = 0usize;
            decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
            n
        });
        let r_hp = run_bench("httparse-chunked", wire.len(), || {
            decode_httparse_chunked(black_box(wire))
        });
        let r_ntex = run_bench("ntex-chunked", wire.len(), || {
            decode_ntex_chunked(black_box(wire))
        });

        let base = r_eager.ns_per_iter;
        let rows = [r_eager, r_lazy, r_sec, r_hp, r_ntex];
        print_table(
            &format!("{} (wire={}B, body={}B)", label, wire.len(), body_len),
            &rows,
            base,
            "marb-body",
        );
    }

    // Section 3: Specialized Header Value & Range Parsing
    println!("\n## 3. Header Value & Range Parsing (marbhttp-header-secure vs headers / http-range-header)");

    // 3a. Host header validation
    let host_bytes: &[u8] = b"api.example.com:8443";
    assert!(marbhttp_header_secure::host_valid(host_bytes));
    {
        let hv = HeaderValue::from_bytes(host_bytes).unwrap();
        let mut iter = std::iter::once(&hv);
        assert!(Host::decode(&mut iter).is_ok());
    }
    let r_marb_host = run_bench("marb-sec::host_valid", host_bytes.len(), || {
        marbhttp_header_secure::host_valid(black_box(host_bytes)) as usize
    });
    let r_headers_host = run_bench("headers::Host::decode", host_bytes.len(), || {
        let hv = HeaderValue::from_bytes(black_box(host_bytes)).unwrap();
        let mut iter = std::iter::once(&hv);
        Host::decode(&mut iter).map(|h| h.hostname().len()).unwrap_or(0)
    });
    let host_base = r_marb_host.ns_per_iter;
    print_table(
        "Host Header Validation (api.example.com:8443)",
        &[r_marb_host, r_headers_host],
        host_base,
        "marb-sec",
    );

    // 3b. Content-Length parsing
    let cl_bytes: &[u8] = b"1048576";
    assert_eq!(marbhttp_header_secure::parse_content_length(cl_bytes), Some(1_048_576));
    let r_marb_cl = run_bench("marb-sec::parse_cl", cl_bytes.len(), || {
        marbhttp_header_secure::parse_content_length(black_box(cl_bytes)).unwrap_or(0) as usize
    });
    let r_headers_cl = run_bench("headers::ContentLength", cl_bytes.len(), || {
        let hv = HeaderValue::from_bytes(black_box(cl_bytes)).unwrap();
        let mut iter = std::iter::once(&hv);
        ContentLength::decode(&mut iter).map(|c| c.0 as usize).unwrap_or(0)
    });
    let cl_base = r_marb_cl.ns_per_iter;
    print_table(
        "Content-Length Parsing (1048576)",
        &[r_marb_cl, r_headers_cl],
        cl_base,
        "marb-sec",
    );

    // 3c. Range request extraction + http-range-header parsing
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
    print_table(
        &format!("Range Request Parsing ({}B)", range_req.len()),
        &[r_marb_norm_range, r_marb_range, r_hp_range, r_range_only],
        range_base,
        "marb-range",
    );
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
    fn all_parsers_agree_on_all_payloads() {
        let payloads = build_http_payloads();
        let (cs_wire, cs_body) = build_chunked_payload(8, 64);
        let (cl_wire, cl_body) = build_chunked_payload(64, 1024);
        verify_all_parsers(&payloads, (&cs_wire, cs_body), (&cl_wire, cl_body));
    }
}
