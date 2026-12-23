use std::hint::black_box;
use std::time::Duration;

use bench::{
    baseline_usage_options, bench_ns_per_iter, build_chunked_payload,
    build_chunked_payload_with_trailers, build_http_request_payloads, finish_benchmark,
    parse_httparse, parse_marb_lazy, parse_marb_lazy_host, parse_marb_normal, parse_marb_secure,
    preload_baseline, run_step_full, run_step_full_with_trailers, BaselineCli, BenchReport,
    BenchRole,
};
use marbhttp_body::{decode_chunked_with, BodyConfig, ChunkedDecoder};
use marbhttp_body_secure::{
    decode_secure_chunked_with, validate_trailers, SecureBodyConfig, SecureChunkedDecoder,
};
use marbhttp_header_secure::SecureConfig;

const WARMUP: Duration = Duration::from_millis(30);
const ROUND_DUR: Duration = Duration::from_millis(60);
const ROUNDS: usize = 5;
const BATCH_SIZE: usize = 64;

struct BenchResult {
    name: &'static str,
    ns_per_iter: f64,
    m_req_s: f64,
    gib_s: f64,
    role: BenchRole,
}

fn run_bench_with_role<F: FnMut() -> usize>(
    name: &'static str,
    payload_bytes: usize,
    role: BenchRole,
    f: F,
) -> BenchResult {
    let ns = bench_ns_per_iter(WARMUP, ROUND_DUR, ROUNDS, BATCH_SIZE, f);
    BenchResult {
        name,
        ns_per_iter: ns,
        m_req_s: 1e3 / ns,
        gib_s: (payload_bytes as f64) / (ns * 1e-9) / (1024.0 * 1024.0 * 1024.0),
        role,
    }
}
fn run_bench<F: FnMut() -> usize>(name: &'static str, bytes: usize, f: F) -> BenchResult {
    run_bench_with_role(name, bytes, BenchRole::Gated, f)
}
fn run_bench_ref<F: FnMut() -> usize>(name: &'static str, bytes: usize, f: F) -> BenchResult {
    run_bench_with_role(name, bytes, BenchRole::Reference, f)
}

fn build_response_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let tiny = b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n".to_vec();
    let small = concat!(
        "HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
        "Content-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\n",
        "Connection: keep-alive\r\nX-Request-Id: req-0192837465\r\n\r\n",
    )
    .as_bytes()
    .to_vec();
    let med = concat!(
        "HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\n",
        "Content-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n",
        "Cache-Control: public, max-age=3600, stale-while-revalidate=60\r\n",
        "ETag: \"v1-abcdef0123456789\"\r\nVary: Accept-Encoding, Accept-Language\r\n",
        "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n",
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nX-Request-Id: 9f8e7d6c5b4a3210\r\n\r\n",
    ).as_bytes().to_vec();
    let mut large = concat!(
        "HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\n",
        "Content-Type: application/json; charset=utf-8\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n",
    ).as_bytes().to_vec();
    for i in 0..30 {
        large.extend_from_slice(
            format!("X-Response-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n")
                .as_bytes(),
        );
    }
    large.extend_from_slice(b"Set-Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789; Path=/; HttpOnly; Secure\r\n\r\n");
    vec![("resp-tiny", tiny), ("resp-small", small), ("resp-med", med), ("resp-large", large)]
}

const SAMPLE_TRAILERS: &[u8] = concat!(
    "X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n",
    "X-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\n",
    "Server-Timing: db;dur=53, app;dur=47.2\r\n",
)
.as_bytes();

#[inline]
fn parse_ntex_headers<const N: usize>(buf: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    let (mut headers, mut count) = ([ntex_httparse::Header::default(); N], 0usize);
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
                black_box(&headers[..count]);
                return Some((pos + n, count));
            }
            _ => return None,
        }
    }
}

#[inline]
fn parse_ntex_httparse(buf: &[u8]) -> usize {
    let mut req = ntex_httparse::Request::default();
    match req.parse(buf) {
        Ok(ntex_httparse::Status::Complete(pos)) => {
            parse_ntex_headers::<64>(buf, pos).map_or(0, |(e, c)| e + c)
        }
        _ => 0,
    }
}

#[inline]
fn parse_marb_response_secure(
    buf: &[u8],
    out: &mut marbhttp_header::span::Response,
    cfg: &SecureConfig,
) -> usize {
    match marbhttp_header::span::parse_response_secure(buf, out, cfg) {
        Ok(marbhttp_header::span::SecureResponseStatus::Complete(o)) => {
            black_box(o);
            o.consumed + o.header_count
        }
        _ => 0,
    }
}

#[inline]
fn decode_marb_secure_pull(buf: &[u8], sc: SecureBodyConfig) -> usize {
    let (total, pos, _) = run_step_full(SecureChunkedDecoder::new(sc), buf);
    debug_assert_eq!(pos, buf.len());
    total
}

#[inline]
fn decode_marb_pull_with_validate_trailers(
    buf: &[u8],
    fc: BodyConfig,
    sc: &SecureBodyConfig,
) -> usize {
    let (total, pos, trailers) = run_step_full_with_trailers(ChunkedDecoder::new(fc), buf);
    validate_trailers(trailers, sc).unwrap();
    debug_assert_eq!(pos, buf.len());
    total
}

#[inline(always)]
fn decode_chunked_loop<T: Default>(
    buf: &[u8],
    mut parse_size: impl FnMut(&[u8]) -> Option<(usize, usize)>,
    on_zero: impl FnOnce(&[u8], usize, usize) -> T,
) -> T {
    let (mut pos, mut total) = (0usize, 0usize);
    while let Some((consumed, size)) = parse_size(&buf[pos..]) {
        pos += consumed;
        if size == 0 {
            return on_zero(buf, pos, total);
        }
        if pos + size + 2 > buf.len() {
            return T::default();
        }
        total += black_box(&buf[pos..pos + size]).len();
        pos += size + 2;
    }
    T::default()
}

macro_rules! chunk_size_fn {
    ($krate:ident) => {
        |s: &[u8]| match $krate::parse_chunk_size(s) {
            Ok($krate::Status::Complete((c, n))) => Some((c, n as usize)),
            _ => None,
        }
    };
}

#[inline]
fn decode_httparse_chunked(buf: &[u8]) -> usize {
    decode_chunked_loop(buf, chunk_size_fn!(httparse), |b, p, t| {
        if b.get(p..p + 2) == Some(b"\r\n") {
            t
        } else {
            0
        }
    })
}

#[inline]
fn decode_httparse_chunked_trailers(buf: &[u8]) -> (usize, usize) {
    decode_chunked_loop(buf, chunk_size_fn!(httparse), |buf, pos, total| {
        let mut trailers = [httparse::EMPTY_HEADER; 16];
        match httparse::parse_headers(&buf[pos..], &mut trailers) {
            Ok(httparse::Status::Complete((c, parsed))) if pos + c == buf.len() => {
                black_box(parsed);
                (total, parsed.len())
            }
            _ => (0, 0),
        }
    })
}

#[inline]
fn decode_ntex_chunked(buf: &[u8]) -> usize {
    decode_chunked_loop(buf, chunk_size_fn!(ntex_httparse), |b, p, t| {
        if b.get(p..p + 2) == Some(b"\r\n") {
            t
        } else {
            0
        }
    })
}

#[inline]
fn decode_ntex_chunked_trailers(buf: &[u8]) -> (usize, usize) {
    decode_chunked_loop(buf, chunk_size_fn!(ntex_httparse), |buf, pos, total| {
        match parse_ntex_headers::<16>(buf, pos) {
            Some((end, count)) if end == buf.len() => (total, count),
            _ => (0, 0),
        }
    })
}

fn print_speedup_summary(
    title: &str,
    payload_w: usize,
    base_hdr: &str,
    sec_hdr: &str,
    sec_w: usize,
    rows: &[(&str, usize, f64, f64, f64, f64)],
) {
    println!("\n### {title}");
    println!(
        "| {:<payload_w$} | {:>5} | {:>11} | {:>sec_w$} | {:>10} | {:>13} |",
        "Payload", "Bytes", base_hdr, sec_hdr, "httparse", "ntex-httparse"
    );
    println!(
        "|{:-<pw$}|{:-<7}|{:-<13}|{:-<sw$}|{:-<12}|{:-<15}|",
        "",
        "",
        "",
        "",
        "",
        "",
        pw = payload_w + 2,
        sw = sec_w + 2
    );
    let sec_num_w = sec_w - 2;
    for (label, len, base_ns, sec_ns, hp_x, ntex_x) in rows {
        println!(
            "| {:<payload_w$} | {:>5} | {:>9.1}ns | {:>sec_num_w$.1}ns | {:>9.2}x | {:>12.2}x |",
            label, len, base_ns, sec_ns, hp_x, ntex_x
        );
    }
}

fn print_table(title: &str, results: &[BenchResult], baseline_ns: f64, baseline_label: &str) {
    println!("\n### {title}");
    println!(
        "| {:<22} | {:>10} | {:>10} | {:>8} | {:>16} |",
        "Parser",
        "ns/iter",
        "M req/s",
        "GiB/s",
        format!("vs {baseline_label}")
    );
    println!("|{:-<24}|{:-<12}|{:-<12}|{:-<10}|{:-<18}|", "", "", "", "", "");
    for r in results {
        let ratio = if (r.ns_per_iter - baseline_ns).abs() < 1e-9 {
            "1.00x (base)".into()
        } else {
            format!("{:.2}x", r.ns_per_iter / baseline_ns)
        };
        println!(
            "| {:<22} | {:>10.1} | {:>10.2} | {:>8.2} | {:>16} |",
            r.name, r.ns_per_iter, r.m_req_s, r.gib_s, ratio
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
        assert!(n_norm > buf.len(), "marb-normal failed on {name}");
        assert!(parse_marb_lazy(buf) > buf.len(), "marb-lazy failed on {name}");
        assert!(parse_marb_lazy_host(buf) > buf.len(), "marb-lazy+Host failed on {name}");
        assert_eq!(parse_marb_secure(buf, &mut out), n_norm, "marb-secure mismatch on {name}");
        assert_eq!(parse_httparse(buf), n_norm, "httparse mismatch on {name}");
        assert_eq!(parse_ntex_httparse(buf), n_norm, "ntex-httparse mismatch on {name}");
    }

    let (resp_cfg, mut resp_out) =
        (SecureConfig::default(), marbhttp_header::span::Response::default());
    for (name, buf) in response_payloads {
        let consumed = marbhttp_header::span::parse_response(buf, &mut resp_out)
            .unwrap_or_else(|e| panic!("marb-resp failed on {name}: {e:?}"));
        assert_eq!(consumed, buf.len(), "marb-resp consumed mismatch on {name}");
        let n_resp = consumed + resp_out.count;
        assert_eq!(
            parse_marb_response_secure(buf, &mut resp_out, &resp_cfg),
            n_resp,
            "marb-resp-secure mismatch on {name}"
        );

        let mut hp_headers = [httparse::EMPTY_HEADER; 64];
        let mut hp_resp = httparse::Response::new(&mut hp_headers);
        let Ok(httparse::Status::Complete(hp_consumed)) = hp_resp.parse(buf) else {
            panic!("httparse-resp failed on {name}");
        };
        assert_eq!(
            (hp_consumed, hp_resp.code, hp_resp.version, hp_resp.headers.len()),
            (consumed, Some(resp_out.code), Some(resp_out.version), resp_out.count),
            "httparse-resp mismatch on {name}"
        );

        let mut ntex_resp = ntex_httparse::Response::default();
        let Ok(ntex_httparse::Status::Complete(ntex_pos)) = ntex_resp.parse(buf) else {
            panic!("ntex-resp failed on {name}");
        };
        let (ntex_end, ntex_cnt) = parse_ntex_headers::<64>(buf, ntex_pos)
            .unwrap_or_else(|| panic!("ntex-resp headers failed on {name}"));
        assert!(ntex_pos < buf.len(), "ntex-resp status line pos invalid on {name}");
        assert_eq!(
            (ntex_resp.code, ntex_resp.version, ntex_end, ntex_cnt),
            (resp_out.code, resp_out.version, consumed, resp_out.count),
            "ntex-resp mismatch on {name}"
        );
    }

    let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
    for (label, wire, expected_body, expected_trailers) in [
        ("chunk-small", chunk_small.0, chunk_small.1, None),
        ("chunk-large", chunk_large.0, chunk_large.1, None),
        (
            "chunk-small-trailers",
            chunk_small_trailers.0,
            chunk_small_trailers.1,
            Some(chunk_small_trailers.2),
        ),
        (
            "chunk-large-trailers",
            chunk_large_trailers.0,
            chunk_large_trailers.1,
            Some(chunk_large_trailers.2),
        ),
    ] {
        let (mut n, mut sec_n) = (0usize, 0usize);
        assert_eq!(
            (decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap(), n),
            (wire.len(), expected_body),
            "marb-body-eager mismatch on {label}"
        );
        let (lazy_n, pos, got_trailers) =
            run_step_full_with_trailers(ChunkedDecoder::new(fc), wire);
        assert_eq!(
            (pos, lazy_n),
            (wire.len(), expected_body),
            "marb-body-lazy mismatch on {label}"
        );
        assert_eq!(
            (decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap(), sec_n),
            (wire.len(), expected_body),
            "marb-body-secure mismatch on {label}"
        );
        assert_eq!(
            decode_marb_secure_pull(wire, sc),
            expected_body,
            "marb-body-sec-pull mismatch on {label}"
        );
        if let Some(exp_cnt) = expected_trailers {
            assert_eq!(
                got_trailers, SAMPLE_TRAILERS,
                "marb-body-lazy trailers mismatch on {label}"
            );
            validate_trailers(got_trailers, &sc).unwrap();
            assert_eq!(
                decode_marb_pull_with_validate_trailers(wire, fc, &sc),
                expected_body,
                "marb-body+trailers on {label}"
            );
            assert_eq!(
                decode_httparse_chunked_trailers(wire),
                (expected_body, exp_cnt),
                "httparse-chunked-trailers on {label}"
            );
            assert_eq!(
                decode_ntex_chunked_trailers(wire),
                (expected_body, exp_cnt),
                "ntex-chunked-trailers on {label}"
            );
        } else {
            assert!(got_trailers.is_empty(), "unexpected trailers on {label}");
            assert_eq!(decode_httparse_chunked(wire), expected_body, "httparse-chunked on {label}");
            assert_eq!(decode_ntex_chunked(wire), expected_body, "ntex-chunked on {label}");
        }
    }
}

fn export_payloads_to_dir(
    dir: &std::path::Path,
    payloads: &[(&str, Vec<u8>)],
    chunk_small: (&[u8], usize),
    chunk_large: (&[u8], usize),
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let (mut manifest, mut out) = (
        String::from("kind\tname\tfilename\twire_bytes\texpected_count\n"),
        marbhttp_header::span::Request::default(),
    );
    for (name, buf) in payloads {
        let consumed = marbhttp_header::span::parse_request(buf, &mut out)
            .map_err(|e| std::io::Error::other(format!("marb-normal failed on {name}: {e:?}")))?;
        assert_eq!(consumed, buf.len(), "consumed mismatch on {name}");
        let filename = format!("head_{name}.bin");
        std::fs::write(dir.join(&filename), buf)?;
        manifest.push_str(&format!("head\t{name}\t{filename}\t{}\t{}\n", buf.len(), out.count));
    }
    for (name, filename, wire, expected_body) in [
        ("chunk-small", "chunk_small.bin", chunk_small.0, chunk_small.1),
        ("chunk-large", "chunk_large.bin", chunk_large.0, chunk_large.1),
    ] {
        std::fs::write(dir.join(filename), wire)?;
        manifest
            .push_str(&format!("chunked\t{name}\t{filename}\t{}\t{expected_body}\n", wire.len()));
    }
    std::fs::write(dir.join("manifest.tsv"), manifest)
}

enum OutputMode {
    Tsv,
    Markdown,
    Json,
}
struct OutputSink {
    mode: OutputMode,
    report: BenchReport,
}
struct SectionMeta<'a>(&'a str, &'a str, &'a str, &'a str, &'a str);

impl OutputSink {
    fn new(mode: OutputMode) -> Self {
        Self { mode, report: BenchReport::new("competitors") }
    }
    fn is_tsv(&self) -> bool {
        matches!(self.mode, OutputMode::Tsv)
    }
    fn is_markdown(&self) -> bool {
        matches!(self.mode, OutputMode::Markdown)
    }
    fn emit(&mut self, m: SectionMeta<'_>, results: &[BenchResult], wire_lens: &[usize]) {
        if self.is_tsv() {
            for (r, &wb) in results.iter().zip(wire_lens) {
                println!(
                    "{}\t{}\t{}\t{wb}\t{:.3}\t{:.4}\t{:.4}\tok",
                    m.0, m.1, r.name, r.ns_per_iter, r.m_req_s, r.gib_s
                );
            }
            return;
        }
        for (r, &wb) in results.iter().zip(wire_lens) {
            self.report.push_with_role(format!("{}/{}", m.2, r.name), wb, r.ns_per_iter, r.role);
        }
        if self.is_markdown() {
            print_table(m.3, results, results[0].ns_per_iter, m.4);
        }
    }
    fn emit_uniform(&mut self, m: SectionMeta<'_>, wire_bytes: usize, results: &[BenchResult]) {
        self.emit(m, results, &vec![wire_bytes; results.len()]);
    }
}

fn bench_request_head(buf: &[u8]) -> [BenchResult; 6] {
    let (len, mut out) = (buf.len(), marbhttp_header::span::Request::default());
    [
        run_bench("marb-normal", len, || parse_marb_normal(black_box(buf), &mut out)),
        run_bench("marb-lazy", len, || parse_marb_lazy(black_box(buf))),
        run_bench("marb-lazy+Host", len, || parse_marb_lazy_host(black_box(buf))),
        run_bench("marb-secure", len, || parse_marb_secure(black_box(buf), &mut out)),
        run_bench_ref("httparse", len, || parse_httparse(black_box(buf))),
        run_bench_ref("ntex-httparse", len, || parse_ntex_httparse(black_box(buf))),
    ]
}

fn bench_chunked_body(
    wire: &[u8],
    fc: BodyConfig,
    sc: SecureBodyConfig,
    with_trailers: bool,
) -> Vec<BenchResult> {
    let len = wire.len();
    let mut rows = vec![
        run_bench("marb-body-eager", len, || {
            let mut n = 0;
            decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
            n
        }),
        run_bench("marb-body-lazy", len, || {
            let (n, _, t) = run_step_full_with_trailers(ChunkedDecoder::new(fc), black_box(wire));
            black_box(t);
            n
        }),
        run_bench("marb-body-secure", len, || {
            let mut n = 0;
            decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
            n
        }),
        run_bench("marb-body-sec-pull", len, || decode_marb_secure_pull(black_box(wire), sc)),
    ];
    if with_trailers {
        rows.extend([
            run_bench("marb-body+trailers", len, || {
                decode_marb_pull_with_validate_trailers(black_box(wire), fc, &sc)
            }),
            run_bench_ref("httparse-chunked", len, || {
                decode_httparse_chunked_trailers(black_box(wire)).0
            }),
            run_bench_ref("ntex-chunked", len, || decode_ntex_chunked_trailers(black_box(wire)).0),
        ]);
    } else {
        rows.extend([
            run_bench_ref("httparse-chunked", len, || decode_httparse_chunked(black_box(wire))),
            run_bench_ref("ntex-chunked", len, || decode_ntex_chunked(black_box(wire))),
        ]);
    }
    rows
}

#[inline]
fn parse_range_bytes(val: &[u8]) -> usize {
    http_range_header::parse_range_header(std::str::from_utf8(val).unwrap()).map_or(0, |r| r.len())
}

#[inline]
fn parse_marb_range_bytes(val: &[u8]) -> usize {
    let mut specs = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
    marbhttp_header::range::parse_byte_ranges_into(val, &mut specs).unwrap_or(0)
}

fn bench_range_request(range_req: &[u8], range_val: &str) -> ([BenchResult; 5], [usize; 5]) {
    let (len, rbytes) = (range_req.len(), range_val.as_bytes());
    let r_marb_range_only =
        run_bench("marb-range", rbytes.len(), || parse_marb_range_bytes(black_box(rbytes)));
    let r_range_only = run_bench_ref("http-range-header", rbytes.len(), || {
        http_range_header::parse_range_header(black_box(range_val)).map_or(0, |r| r.len())
    });
    let r_marb_range = run_bench("marb-lazy+range", len, || {
        marbhttp_header::lazy::parse_head(black_box(range_req))
            .ok()
            .and_then(|(h, _)| marbhttp_header::lazy::get_header(range_req, &h, b"Range"))
            .map_or(0, |sp| parse_marb_range_bytes(sp.as_slice(range_req)))
    });
    let r_hp_range = run_bench_ref("httparse+range", len, || {
        let mut hdrs = [httparse::EMPTY_HEADER; 16];
        let mut req = httparse::Request::new(&mut hdrs);
        if matches!(req.parse(black_box(range_req)), Ok(httparse::Status::Complete(_))) {
            return req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("Range"))
                .map_or(0, |h| parse_range_bytes(h.value));
        }
        0
    });
    let r_marb_norm_range = run_bench("marb-norm+range", len, || {
        let mut out = marbhttp_header::span::Request::default();
        if marbhttp_header::span::parse_request(black_box(range_req), &mut out).is_ok() {
            return out.get_header(range_req, b"Range").map_or(0, parse_marb_range_bytes);
        }
        0
    });
    (
        [r_marb_norm_range, r_marb_range, r_hp_range, r_marb_range_only, r_range_only],
        [len, len, len, rbytes.len(), rbytes.len()],
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut export_dir, mut tsv_mode, mut cli, mut idx) =
        (None, false, BaselineCli::default(), 0usize);
    while idx < args.len() {
        match args[idx].as_str() {
            "--export-payloads" => {
                idx += 1;
                export_dir = Some(
                    args.get(idx)
                        .unwrap_or_else(|| {
                            eprintln!("error: --export-payloads requires a directory argument");
                            std::process::exit(2);
                        })
                        .clone(),
                );
            }
            "--tsv" => tsv_mode = true,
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
            "Usage: competitors [--export-payloads <dir>] [--tsv] [OPTIONS]\n\nOptions:\n\
               --export-payloads <dir>       Export exact head and chunked payloads + manifest.tsv and exit.\n\
               --tsv                         Emit structured TSV rows instead of Markdown tables.\n{}",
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

    let payloads = build_http_request_payloads("med", true);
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
            eprintln!("error: failed to export payloads to '{dir}': {e}");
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

    let mode = if tsv_mode {
        OutputMode::Tsv
    } else if cli.json {
        OutputMode::Json
    } else {
        OutputMode::Markdown
    };
    let mut sink = OutputSink::new(mode);

    if sink.is_tsv() {
        println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");
    } else if sink.is_markdown() {
        println!("# marbhttp vs Rust Competitors Benchmark");
        println!("Methodology: {}ms warmup + {} rounds x {}ms (median ns/iter). Ratio = competitor / marb (>1.00x means marbhttp is faster).", WARMUP.as_millis(), ROUNDS, ROUND_DUR.as_millis());
        println!("\n## 1. HTTP/1.x Request Head Parsing");
    }

    let mut summary_rows = Vec::new();
    for (label, buf) in &payloads {
        let (len, rows) = (buf.len(), bench_request_head(buf));
        if !sink.is_tsv() {
            let base = rows[0].ns_per_iter;
            summary_rows.push((
                *label,
                len,
                base,
                rows[3].ns_per_iter,
                rows[4].ns_per_iter / base,
                rows[5].ns_per_iter / base,
            ));
        }
        sink.emit_uniform(
            SectionMeta(
                "head",
                label,
                &format!("request/{label}"),
                &format!("{label} ({len}B)"),
                "marb-normal",
            ),
            len,
            &rows,
        );
    }
    if sink.is_markdown() {
        print_speedup_summary(
            "HTTP/1.x Head Speedup Summary (competitor / marb-normal)",
            8,
            "marb-normal",
            "marb-secure",
            11,
            &summary_rows,
        );
    }

    if !sink.is_tsv() {
        if sink.is_markdown() {
            println!("\n## 2. HTTP/1.x Response Head Parsing");
        }
        let (resp_cfg, mut resp_summary) = (SecureConfig::default(), Vec::new());
        for (label, buf) in &response_payloads {
            let (len, mut out) = (buf.len(), marbhttp_header::span::Response::default());
            let rows = [
                run_bench("marb-resp", len, || {
                    marbhttp_header::span::parse_response(black_box(buf), &mut out)
                        .map_or(0, |n| n + out.count)
                }),
                run_bench("marb-resp-secure", len, || {
                    parse_marb_response_secure(black_box(buf), &mut out, &resp_cfg)
                }),
                run_bench_ref("httparse-resp", len, || {
                    let mut hdrs = [httparse::EMPTY_HEADER; 64];
                    let mut resp = httparse::Response::new(&mut hdrs);
                    match resp.parse(black_box(buf)) {
                        Ok(httparse::Status::Complete(n)) => n + resp.headers.len(),
                        _ => 0,
                    }
                }),
                run_bench_ref("ntex-httparse-resp", len, || {
                    let mut resp = ntex_httparse::Response::default();
                    match resp.parse(black_box(buf)) {
                        Ok(ntex_httparse::Status::Complete(p)) => {
                            parse_ntex_headers::<64>(buf, p).map_or(0, |(e, c)| e + c)
                        }
                        _ => 0,
                    }
                }),
            ];
            let base = rows[0].ns_per_iter;
            resp_summary.push((
                *label,
                len,
                base,
                rows[1].ns_per_iter,
                rows[2].ns_per_iter / base,
                rows[3].ns_per_iter / base,
            ));
            sink.emit_uniform(
                SectionMeta(
                    "response",
                    label,
                    &format!("response/{label}"),
                    &format!("{label} ({len}B)"),
                    "marb-resp",
                ),
                len,
                &rows,
            );
        }
        if sink.is_markdown() {
            print_speedup_summary(
                "HTTP/1.x Response Head Speedup Summary (competitor / marb-resp)",
                10,
                "marb-resp",
                "marb-resp-secure",
                16,
                &resp_summary,
            );
        }
    }

    let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
    for (heading, section_kind, with_trailers, cases) in [
        (
            "## 3. Chunked Body Decoding (Trailer-Free)",
            "chunked",
            false,
            [
                ("chunk-small", "chunk-small (8x64B)", cs_wire.as_slice(), cs_body),
                ("chunk-large", "chunk-large (64x1024B)", cl_wire.as_slice(), cl_body),
            ],
        ),
        (
            "## 4. Chunked Body Decoding (With Trailers)",
            "chunked-trailers",
            true,
            [
                (
                    "chunk-small-trailers",
                    "chunk-small-trailers (8x64B + 3 trailers)",
                    cst_wire.as_slice(),
                    cst_body,
                ),
                (
                    "chunk-large-trailers",
                    "chunk-large-trailers (64x1024B + 3 trailers)",
                    clt_wire.as_slice(),
                    clt_body,
                ),
            ],
        ),
    ] {
        if with_trailers && sink.is_tsv() {
            continue;
        }
        if sink.is_markdown() {
            println!("\n{heading}");
        }
        for (key_label, label, wire, body_len) in cases {
            let rows = bench_chunked_body(wire, fc, sc, with_trailers);
            sink.emit_uniform(
                SectionMeta(
                    section_kind,
                    key_label,
                    &format!("{section_kind}/{key_label}"),
                    &format!("{label} (wire={}B, body={body_len}B)", wire.len()),
                    "marb-body",
                ),
                wire.len(),
                &rows,
            );
        }
    }

    if sink.is_markdown() {
        println!("\n## 5. Range Request Parsing (marbhttp vs httparse + http-range-header)");
    }
    let range_req: &[u8] = b"GET /video/chunk.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-499, 500-999, 1000-1499\r\nAccept: */*\r\n\r\n";
    let range_val = "bytes=0-499, 500-999, 1000-1499";
    assert!(http_range_header::parse_range_header(range_val).is_ok());
    assert_eq!(parse_marb_range_bytes(range_val.as_bytes()), 3);
    let (range_rows, range_lens) = bench_range_request(range_req, range_val);
    sink.emit(
        SectionMeta(
            "range",
            "range-req",
            "range",
            &format!("Range Request Parsing ({}B)", range_req.len()),
            "marb-range",
        ),
        &range_rows,
        &range_lens,
    );
    if sink.is_tsv() {
        return;
    }

    let code = finish_benchmark(&cli, &sink.report, preloaded_baseline.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_lengths_match_spec() {
        let payloads = build_http_request_payloads("med", true);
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
        for ((name, buf), exp) in payloads.iter().zip(expected) {
            assert_eq!((*name, buf.len()), exp);
        }
    }

    #[test]
    fn response_payload_lengths_and_headers_match_spec() {
        let responses = build_response_payloads();
        let expected =
            [("resp-tiny", 1usize), ("resp-small", 5), ("resp-med", 12), ("resp-large", 36)];
        assert_eq!(responses.len(), expected.len());
        let mut out = marbhttp_header::span::Response::default();
        for ((name, buf), (exp_name, exp_hdrs)) in responses.iter().zip(expected) {
            assert_eq!(
                (*name, marbhttp_header::span::parse_response(buf, &mut out).unwrap(), out.count),
                (exp_name, buf.len(), exp_hdrs)
            );
        }
    }

    #[test]
    fn all_parsers_agree_on_all_payloads() {
        let (payloads, response_payloads) =
            (build_http_request_payloads("med", true), build_response_payloads());
        let ((cs_w, cs_b), (cl_w, cl_b)) =
            (build_chunked_payload(8, 64), build_chunked_payload(64, 1024));
        let ((cst_w, cst_b), (clt_w, clt_b)) = (
            build_chunked_payload_with_trailers(8, 64, SAMPLE_TRAILERS),
            build_chunked_payload_with_trailers(64, 1024, SAMPLE_TRAILERS),
        );
        verify_all_parsers(
            &payloads,
            &response_payloads,
            (&cs_w, cs_b),
            (&cl_w, cl_b),
            (&cst_w, cst_b, 3),
            (&clt_w, clt_b, 3),
        );
    }

    #[test]
    fn export_payloads_writes_exact_files_and_manifest() {
        let payloads = build_http_request_payloads("med", true);
        let ((cs_w, cs_b), (cl_w, cl_b)) =
            (build_chunked_payload(8, 64), build_chunked_payload(64, 1024));
        let dir = std::env::temp_dir().join(format!("marbhttp_export_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        export_payloads_to_dir(&dir, &payloads, (&cs_w, cs_b), (&cl_w, cl_b)).unwrap();
        let manifest = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        let lines: Vec<&str> = manifest.lines().collect();
        assert_eq!(
            (lines.len(), lines[0]),
            (11, "kind\tname\tfilename\twire_bytes\texpected_count")
        );
        for (name, buf) in &payloads {
            assert_eq!(std::fs::read(dir.join(format!("head_{name}.bin"))).unwrap(), *buf);
        }
        assert_eq!(std::fs::read(dir.join("chunk_small.bin")).unwrap(), cs_w);
        assert_eq!(std::fs::read(dir.join("chunk_large.bin")).unwrap(), cl_w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn assert_chunked_rejected(cases: &[&[u8]]) {
        for &buf in cases {
            assert_eq!((decode_httparse_chunked(buf), decode_ntex_chunked(buf)), (0, 0));
            assert_eq!(
                (decode_httparse_chunked_trailers(buf), decode_ntex_chunked_trailers(buf)),
                ((0, 0), (0, 0))
            );
        }
    }

    #[test]
    fn chunked_decoders_reject_truncated_chunks() {
        assert_chunked_rejected(&[
            b"5\r\nabc",
            b"5\r\nabcde",
            b"5\r\nabcde\r",
            b"5\r\nabcde\r\n4\r\nab",
        ]);
    }

    #[test]
    fn chunked_decoders_reject_missing_trailing_crlf() {
        let valid = b"4\r\nWiki\r\n0\r\n\r\n";
        assert_eq!((decode_httparse_chunked(valid), decode_ntex_chunked(valid)), (4, 4));
        assert_chunked_rejected(&[b"4\r\nWiki\r\n0\r\n", b"4\r\nWiki\r\n0\r\n\r"]);
    }

    #[test]
    fn chunked_trailer_decoders_reject_trailing_garbage() {
        let valid = b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\n";
        assert_eq!(
            (decode_httparse_chunked_trailers(valid), decode_ntex_chunked_trailers(valid)),
            ((4, 1), (4, 1))
        );
        let garbage = b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\nextra";
        assert_eq!(
            (decode_httparse_chunked_trailers(garbage), decode_ntex_chunked_trailers(garbage)),
            ((0, 0), (0, 0))
        );
    }
}
