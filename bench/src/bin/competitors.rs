use std::hint::black_box;
use std::io::Write as _;
use std::time::Duration;

use bench::{
    baseline_usage_options, bench_ns_per_iter, build_chunked_payload,
    build_chunked_payload_with_trailers, build_http_request_payloads, eager_chunked_len as eager_c,
    eager_secure_chunked_len as eager_sc, finish_or_exit, parse_httparse, parse_marb_lazy,
    parse_marb_lazy_host, parse_marb_normal, parse_marb_secure, preload_baseline, run_step_full,
    BaselineCli, BenchReport, BenchRole,
};
use marbhttp_body::{decode_chunked_with, BodyConfig, ChunkedDecoder};
use marbhttp_body_secure::{
    decode_secure_chunked_with, validate_trailers, SecureBodyConfig, SecureChunkedDecoder,
};
use marbhttp_header_secure::SecureConfig;

const WU: Duration = Duration::from_millis(30);
const RD: Duration = Duration::from_millis(60);
const TRL: &[u8] = b"X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\nX-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\nServer-Timing: db;dur=53, app;dur=47.2\r\n";

struct Res {
    name: &'static str,
    ns: f64,
    mr: f64,
    gib: f64,
    role: BenchRole,
}
fn rb(name: &'static str, pb: usize, role: BenchRole, f: impl FnMut() -> usize) -> Res {
    let ns = bench_ns_per_iter(WU, RD, 5, 64, f);
    Res { name, ns, mr: 1e3 / ns, gib: pb as f64 / (ns * 1e-9) / 1_073_741_824.0, role }
}

fn build_resps() -> Vec<(&'static str, Vec<u8>)> {
    let mut lg = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n".to_vec();
    for i in 0..30 {
        let _ = write!(
            lg,
            "X-Response-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n"
        );
    }
    lg.extend_from_slice(b"Set-Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789; Path=/; HttpOnly; Secure\r\n\r\n");
    vec![
        ("resp-tiny", b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n".to_vec()),
        ("resp-small", b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\nConnection: keep-alive\r\nX-Request-Id: req-0192837465\r\n\r\n".to_vec()),
        ("resp-med", b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nCache-Control: public, max-age=3600, stale-while-revalidate=60\r\nETag: \"v1-abcdef0123456789\"\r\nVary: Accept-Encoding, Accept-Language\r\nStrict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nX-Request-Id: 9f8e7d6c5b4a3210\r\n\r\n".to_vec()),
        ("resp-large", lg),
    ]
}

#[inline]
fn ntex_hdrs<const N: usize>(b: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    use ntex_httparse::{HeaderParsed, Status};
    let (mut hs, mut cnt) = ([ntex_httparse::Header::default(); N], 0);
    loop {
        let mut h = ntex_httparse::Header::default();
        match h.parse(&b[pos..]) {
            Ok(Status::Complete(HeaderParsed::Header(n))) => {
                if cnt < N {
                    hs[cnt] = h;
                    cnt += 1;
                }
                pos += n;
            }
            Ok(Status::Complete(HeaderParsed::Eof(n))) => {
                black_box(&hs[..cnt]);
                return Some((pos + n, cnt));
            }
            _ => return None,
        }
    }
}
#[inline]
fn ntex_req(b: &[u8]) -> usize {
    match ntex_httparse::Request::default().parse(b) {
        Ok(ntex_httparse::Status::Complete(p)) => ntex_hdrs::<64>(b, p).map_or(0, |(e, c)| e + c),
        _ => 0,
    }
}
#[inline]
fn ntex_resp(b: &[u8]) -> usize {
    match ntex_httparse::Response::default().parse(b) {
        Ok(ntex_httparse::Status::Complete(p)) => ntex_hdrs::<64>(b, p).map_or(0, |(e, c)| e + c),
        _ => 0,
    }
}
#[inline]
fn hp_resp(b: &[u8]) -> usize {
    let mut h = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Response::new(&mut h);
    match r.parse(b) {
        Ok(httparse::Status::Complete(n)) => n + r.headers.len(),
        _ => 0,
    }
}
#[inline]
fn marb_resp(b: &[u8], out: &mut marbhttp_header::span::Response) -> usize {
    marbhttp_header::span::parse_response(b, out).map_or(0, |n| n + out.count)
}
#[inline]
fn marb_resp_sec(b: &[u8], out: &mut marbhttp_header::span::Response, cfg: &SecureConfig) -> usize {
    match marbhttp_header::span::parse_response_secure(b, out, cfg) {
        Ok(marbhttp_header::span::SecureResponseStatus::Complete(o)) => {
            black_box(o);
            o.consumed + o.header_count
        }
        _ => 0,
    }
}
#[inline]
fn marb_range(v: &[u8]) -> usize {
    let mut sp = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
    marbhttp_header::range::parse_byte_ranges_into(v, &mut sp).unwrap_or(0)
}
#[inline]
fn hp_range(b: &[u8]) -> usize {
    let mut h = [httparse::EMPTY_HEADER; 16];
    let mut r = httparse::Request::new(&mut h);
    if !matches!(r.parse(b), Ok(httparse::Status::Complete(_))) {
        return 0;
    }
    r.headers.iter().find(|h| h.name.eq_ignore_ascii_case("Range")).map_or(0, |h| {
        let s = std::str::from_utf8(h.value).unwrap();
        http_range_header::parse_range_header(s).map_or(0, |x| x.len())
    })
}

#[inline(always)]
fn chunk_loop<T: Default>(
    b: &[u8],
    mut sz_fn: impl FnMut(&[u8]) -> Option<(usize, usize)>,
    on_z: impl FnOnce(&[u8], usize, usize) -> T,
) -> T {
    let (mut p, mut tot) = (0, 0);
    while let Some((c, sz)) = sz_fn(&b[p..]) {
        p += c;
        if sz == 0 {
            return on_z(b, p, tot);
        }
        if p + sz + 2 > b.len() {
            return T::default();
        }
        tot += black_box(&b[p..p + sz]).len();
        p += sz + 2;
    }
    T::default()
}
macro_rules! sz {
    ($k:ident) => {
        |s: &[u8]| match $k::parse_chunk_size(s) {
            Ok($k::Status::Complete((c, n))) => Some((c, n as usize)),
            _ => None,
        }
    };
}
#[inline]
fn dec_hp_c(b: &[u8]) -> usize {
    chunk_loop(b, sz!(httparse), |b, p, t| if b.get(p..p + 2) == Some(b"\r\n") { t } else { 0 })
}
#[inline]
fn dec_hp_ct(b: &[u8]) -> (usize, usize) {
    chunk_loop(b, sz!(httparse), |b, p, t| {
        let mut tr = [httparse::EMPTY_HEADER; 16];
        match httparse::parse_headers(&b[p..], &mut tr) {
            Ok(httparse::Status::Complete((c, ps))) if p + c == b.len() => {
                black_box(ps);
                (t, ps.len())
            }
            _ => (0, 0),
        }
    })
}
#[inline]
fn dec_nx_c(b: &[u8]) -> usize {
    chunk_loop(
        b,
        sz!(ntex_httparse),
        |b, p, t| {
            if b.get(p..p + 2) == Some(b"\r\n") {
                t
            } else {
                0
            }
        },
    )
}
#[inline]
fn dec_nx_ct(b: &[u8]) -> (usize, usize) {
    chunk_loop(b, sz!(ntex_httparse), |b, p, t| match ntex_hdrs::<16>(b, p) {
        Some((end, cnt)) if end == b.len() => (t, cnt),
        _ => (0, 0),
    })
}

fn print_sum(
    t: &str,
    pw: usize,
    bh: &str,
    sh: &str,
    sw: usize,
    rows: &[(&str, usize, f64, f64, f64, f64)],
) {
    let (pw2, sw2, snw) = (pw + 2, sw + 2, sw - 2);
    println!("\n### {t}\n| {:<pw$} | {:>5} | {:>11} | {:>sw$} | {:>10} | {:>13} |\n|{:-<pw2$}|{:-<7}|{:-<13}|{:-<sw2$}|{:-<12}|{:-<15}|",
        "Payload", "Bytes", bh, sh, "httparse", "ntex-httparse", "", "", "", "", "", "");
    for (l, len, bn, sn, hx, nx) in rows {
        println!(
            "| {l:<pw$} | {len:>5} | {bn:>9.1}ns | {sn:>snw$.1}ns | {hx:>9.2}x | {nx:>12.2}x |"
        );
    }
}

fn verify_all(
    reqs: &[(&str, Vec<u8>)],
    resps: &[(&str, Vec<u8>)],
    chks: &[(&str, &[u8], usize, Option<usize>)],
) {
    let mut out = marbhttp_header::span::Request::default();
    for (n, b) in reqs {
        let nn = parse_marb_normal(b, &mut out);
        assert!(nn > b.len() && parse_marb_lazy(b) > b.len() && parse_marb_lazy_host(b) > b.len());
        let got = (parse_marb_secure(b, &mut out), parse_httparse(b), ntex_req(b));
        assert_eq!(got, (nn, nn, nn), "{n}");
    }
    let (rcfg, mut rout) = (SecureConfig::default(), marbhttp_header::span::Response::default());
    for (n, b) in resps {
        let c = marbhttp_header::span::parse_response(b, &mut rout).unwrap();
        assert_eq!((c, marb_resp_sec(b, &mut rout, &rcfg)), (b.len(), c + rout.count), "{n}");
        let (mut hph, mut nr) = ([httparse::EMPTY_HEADER; 64], ntex_httparse::Response::default());
        let mut hpr = httparse::Response::new(&mut hph);
        let Ok(httparse::Status::Complete(hc)) = hpr.parse(b) else { panic!("hp {n}") };
        assert_eq!(
            (hc, hpr.code, hpr.version, hpr.headers.len()),
            (c, Some(rout.code), Some(rout.version), rout.count)
        );
        let Ok(ntex_httparse::Status::Complete(np)) = nr.parse(b) else { panic!("nx {n}") };
        let (ne, nc) = ntex_hdrs::<64>(b, np).unwrap();
        assert!(
            np < b.len()
                && (nr.code, nr.version, ne, nc) == (rout.code, rout.version, c, rout.count)
        );
    }
    let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
    for &(l, w, eb, et) in chks {
        let (mut n, mut sn) = (0, 0);
        assert_eq!(
            (decode_chunked_with(w, &fc, |s| n += s.len()).unwrap(), n),
            (w.len(), eb),
            "{l}"
        );
        let (ln, pos, tr) = run_step_full(ChunkedDecoder::new(fc), w);
        assert_eq!((pos, ln), (w.len(), eb), "{l}");
        assert_eq!(
            (decode_secure_chunked_with(w, &sc, |s| sn += s.len()).unwrap(), sn),
            (w.len(), eb),
            "{l}"
        );
        assert_eq!(run_step_full(SecureChunkedDecoder::new(sc), w).0, eb, "{l}");
        if let Some(ec) = et {
            assert_eq!(tr, TRL);
            validate_trailers(tr, &sc).unwrap();
            assert_eq!((dec_hp_ct(w), dec_nx_ct(w)), ((eb, ec), (eb, ec)));
        } else {
            assert!(tr.is_empty() && (dec_hp_c(w), dec_nx_c(w)) == (eb, eb));
        }
    }
}

fn export_payloads(
    dir: &std::path::Path,
    reqs: &[(&str, Vec<u8>)],
    cs: (&[u8], usize),
    cl: (&[u8], usize),
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut man = String::from("kind\tname\tfilename\twire_bytes\texpected_count\n");
    let mut out = marbhttp_header::span::Request::default();
    for (n, b) in reqs {
        let c = marbhttp_header::span::parse_request(b, &mut out)
            .map_err(|e| std::io::Error::other(format!("{n}: {e:?}")))?;
        assert_eq!(c, b.len());
        let f = format!("head_{n}.bin");
        std::fs::write(dir.join(&f), b)?;
        man.push_str(&format!("head\t{n}\t{f}\t{}\t{}\n", b.len(), out.count));
    }
    for (n, f, w, eb) in [
        ("chunk-small", "chunk_small.bin", cs.0, cs.1),
        ("chunk-large", "chunk_large.bin", cl.0, cl.1),
    ] {
        std::fs::write(dir.join(f), w)?;
        man.push_str(&format!("chunked\t{n}\t{f}\t{}\t{eb}\n", w.len()));
    }
    std::fs::write(dir.join("manifest.tsv"), man)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Tsv,
    Md,
    Json,
}

struct Sink {
    mode: Mode,
    report: BenchReport,
}
impl Sink {
    fn emit(&mut self, meta: [&str; 5], rows: &[Res], lens: &[usize]) {
        let [k, l, kp, hdr, base_l] = meta;
        if self.mode == Mode::Tsv {
            for (r, &wb) in rows.iter().zip(lens) {
                println!("{k}\t{l}\t{}\t{wb}\t{:.3}\t{:.4}\t{:.4}\tok", r.name, r.ns, r.mr, r.gib);
            }
            return;
        }
        for (r, &wb) in rows.iter().zip(lens) {
            self.report.push_with_role(format!("{kp}/{}", r.name), wb, r.ns, r.role);
        }
        if self.mode == Mode::Md {
            let base = rows[0].ns;
            println!("\n### {hdr}\n| {:<22} | {:>10} | {:>10} | {:>8} | {:>16} |\n|{:-<24}|{:-<12}|{:-<12}|{:-<10}|{:-<18}|",
                "Parser", "ns/iter", "M req/s", "GiB/s", format!("vs {base_l}"), "", "", "", "", "");
            for r in rows {
                let rat = if (r.ns - base).abs() < 1e-9 {
                    "1.00x (base)".into()
                } else {
                    format!("{:.2}x", r.ns / base)
                };
                println!(
                    "| {:<22} | {:>10.1} | {:>10.2} | {:>8.2} | {:>16} |",
                    r.name, r.ns, r.mr, r.gib, rat
                );
            }
        }
    }
    fn u(&mut self, meta: [&str; 5], wb: usize, rows: &[Res]) {
        self.emit(meta, rows, &vec![wb; rows.len()]);
    }
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut exp_dir, mut tsv, mut cli, mut i) = (None, false, BaselineCli::default(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--export-payloads" => {
                i += 1;
                let d = args.get(i).unwrap_or_else(|| die("--export-payloads requires a dir"));
                exp_dir = Some(d.clone());
            }
            "--tsv" => tsv = true,
            _ => match cli.try_consume_flag(&args, &mut i) {
                Ok(true) => {}
                Ok(false) => die(&format!("unknown argument '{}'", args[i])),
                Err(e) => die(&e),
            },
        }
        i += 1;
    }
    if cli.help {
        eprintln!("Usage: competitors [--export-payloads <dir>] [--tsv] [OPTIONS]\n\nOptions:\n  --export-payloads <dir>       Export exact head and chunked payloads + manifest.tsv and exit.\n  --tsv                         Emit structured TSV rows instead of Markdown tables.\n{}", baseline_usage_options());
        return;
    }
    if tsv && cli.has_baseline_flags() {
        die("--tsv cannot be combined with --json, --save-baseline, or --compare-baseline");
    }
    let pre = if exp_dir.is_none() && !tsv {
        preload_baseline(&cli, "competitors").unwrap_or_else(|e| die(&e))
    } else {
        None
    };
    let (reqs, resps) = (build_http_request_payloads("med", true), build_resps());
    let ((csw, csb), (clw, clb)) = (build_chunked_payload(8, 64), build_chunked_payload(64, 1024));
    let (cstw, cstb) = build_chunked_payload_with_trailers(8, 64, TRL);
    let (cltw, cltb) = build_chunked_payload_with_trailers(64, 1024, TRL);
    if let Some(dir) = exp_dir {
        export_payloads(std::path::Path::new(&dir), &reqs, (&csw, csb), (&clw, clb))
            .unwrap_or_else(|e| {
                eprintln!("error: failed to export payloads to '{dir}': {e}");
                std::process::exit(1);
            });
        return;
    }
    let chks = [
        ("chunk-small", &csw[..], csb, None),
        ("chunk-large", &clw[..], clb, None),
        ("chunk-small-trailers", &cstw[..], cstb, Some(3)),
        ("chunk-large-trailers", &cltw[..], cltb, Some(3)),
    ];
    verify_all(&reqs, &resps, &chks);
    let mode = if tsv {
        Mode::Tsv
    } else if cli.json {
        Mode::Json
    } else {
        Mode::Md
    };
    let mut sink = Sink { mode, report: BenchReport::new("competitors") };
    if mode == Mode::Tsv {
        println!("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus");
    } else if mode == Mode::Md {
        println!("# marbhttp vs Rust Competitors Benchmark\nMethodology: {}ms warmup + 5 rounds x {}ms (median ns/iter). Ratio = competitor / marb (>1.00x means marbhttp is faster).\n\n## 1. HTTP/1.x Request Head Parsing", WU.as_millis(), RD.as_millis());
    }
    let (g, rf, mut sum) = (BenchRole::Gated, BenchRole::Reference, Vec::new());
    for (lbl, buf) in &reqs {
        let (len, mut out) = (buf.len(), marbhttp_header::span::Request::default());
        let rows = [
            rb("marb-normal", len, g, || parse_marb_normal(black_box(buf), &mut out)),
            rb("marb-lazy", len, g, || parse_marb_lazy(black_box(buf))),
            rb("marb-lazy+Host", len, g, || parse_marb_lazy_host(black_box(buf))),
            rb("marb-secure", len, g, || parse_marb_secure(black_box(buf), &mut out)),
            rb("httparse", len, rf, || parse_httparse(black_box(buf))),
            rb("ntex-httparse", len, rf, || ntex_req(black_box(buf))),
        ];
        if mode != Mode::Tsv {
            let (b0, s0) = (rows[0].ns, rows[3].ns);
            sum.push((*lbl, len, b0, s0, rows[4].ns / b0, rows[5].ns / b0));
        }
        let (kp, hd) = (format!("request/{lbl}"), format!("{lbl} ({len}B)"));
        sink.u(["head", lbl, &kp, &hd, "marb-normal"], len, &rows);
    }
    if mode == Mode::Md {
        let t = "HTTP/1.x Head Speedup Summary (competitor / marb-normal)";
        print_sum(t, 8, "marb-normal", "marb-secure", 11, &sum);
    }
    if mode != Mode::Tsv {
        if mode == Mode::Md {
            println!("\n## 2. HTTP/1.x Response Head Parsing");
        }
        let (rcfg, mut rsum) = (SecureConfig::default(), Vec::new());
        for (lbl, buf) in &resps {
            let (len, mut out) = (buf.len(), marbhttp_header::span::Response::default());
            let rows = [
                rb("marb-resp", len, g, || marb_resp(black_box(buf), &mut out)),
                rb("marb-resp-secure", len, g, || marb_resp_sec(black_box(buf), &mut out, &rcfg)),
                rb("httparse-resp", len, rf, || hp_resp(black_box(buf))),
                rb("ntex-httparse-resp", len, rf, || ntex_resp(black_box(buf))),
            ];
            let (b0, s0) = (rows[0].ns, rows[1].ns);
            rsum.push((*lbl, len, b0, s0, rows[2].ns / b0, rows[3].ns / b0));
            let (kp, hd) = (format!("response/{lbl}"), format!("{lbl} ({len}B)"));
            sink.u(["response", lbl, &kp, &hd, "marb-resp"], len, &rows);
        }
        if mode == Mode::Md {
            let t = "HTTP/1.x Response Head Speedup Summary (competitor / marb-resp)";
            print_sum(t, 10, "marb-resp", "marb-resp-secure", 16, &rsum);
        }
    }
    let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
    let secs = [
        (
            "## 3. Chunked Body Decoding (Trailer-Free)",
            "chunked",
            false,
            [
                ("chunk-small", "chunk-small (8x64B)", &csw[..], csb),
                ("chunk-large", "chunk-large (64x1024B)", &clw[..], clb),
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
                    &cstw[..],
                    cstb,
                ),
                (
                    "chunk-large-trailers",
                    "chunk-large-trailers (64x1024B + 3 trailers)",
                    &cltw[..],
                    cltb,
                ),
            ],
        ),
    ];
    for (hdr, kind, trl, cases) in secs {
        if trl && mode == Mode::Tsv {
            continue;
        }
        if mode == Mode::Md {
            println!("\n{hdr}");
        }
        for (kl, lbl, w, bl) in cases {
            let l = w.len();
            let mut rows = vec![
                rb("marb-body-eager", l, g, || eager_c(w, &fc)),
                rb("marb-body-lazy", l, g, || {
                    run_step_full(ChunkedDecoder::new(fc), black_box(w)).0
                }),
                rb("marb-body-secure", l, g, || eager_sc(w, &sc)),
                rb("marb-body-sec-pull", l, g, || {
                    run_step_full(SecureChunkedDecoder::new(sc), black_box(w)).0
                }),
            ];
            if trl {
                rows.push(rb("marb-body+trailers", l, g, || {
                    let (n, _, t) = run_step_full(ChunkedDecoder::new(fc), black_box(w));
                    validate_trailers(t, &sc).unwrap();
                    n
                }));
                rows.push(rb("httparse-chunked", l, rf, || dec_hp_ct(black_box(w)).0));
                rows.push(rb("ntex-chunked", l, rf, || dec_nx_ct(black_box(w)).0));
            } else {
                rows.push(rb("httparse-chunked", l, rf, || dec_hp_c(black_box(w))));
                rows.push(rb("ntex-chunked", l, rf, || dec_nx_c(black_box(w))));
            }
            let (kp, hd) = (format!("{kind}/{kl}"), format!("{lbl} (wire={l}B, body={bl}B)"));
            sink.u([kind, kl, &kp, &hd, "marb-body"], l, &rows);
        }
    }
    if mode == Mode::Md {
        println!("\n## 5. Range Request Parsing (marbhttp vs httparse + http-range-header)");
    }
    let rreq: &[u8] = b"GET /video/chunk.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-499, 500-999, 1000-1499\r\nAccept: */*\r\n\r\n";
    let rval = "bytes=0-499, 500-999, 1000-1499";
    assert!(
        http_range_header::parse_range_header(rval).is_ok() && marb_range(rval.as_bytes()) == 3
    );
    let (rl, rvl, mut rout) = (rreq.len(), rval.len(), marbhttp_header::span::Request::default());
    let rrows = [
        rb("marb-norm+range", rl, g, || {
            marbhttp_header::span::parse_request(black_box(rreq), &mut rout)
                .ok()
                .and_then(|_| rout.get_header(rreq, b"Range"))
                .map_or(0, marb_range)
        }),
        rb("marb-lazy+range", rl, g, || {
            marbhttp_header::lazy::parse_head(black_box(rreq))
                .ok()
                .and_then(|(h, _)| marbhttp_header::lazy::get_header(rreq, &h, b"Range"))
                .map_or(0, |s| marb_range(s.as_slice(rreq)))
        }),
        rb("httparse+range", rl, rf, || hp_range(black_box(rreq))),
        rb("marb-range", rvl, g, || marb_range(black_box(rval.as_bytes()))),
        rb("http-range-header", rvl, rf, || {
            http_range_header::parse_range_header(black_box(rval)).map_or(0, |x| x.len())
        }),
    ];
    let hd = format!("Range Request Parsing ({rl}B)");
    sink.emit(["range", "range-req", "range", &hd, "marb-range"], &rrows, &[rl, rl, rl, rvl, rvl]);
    if mode != Mode::Tsv {
        finish_or_exit(&cli, &sink.report, pre.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_lengths_match_spec() {
        let got: Vec<_> =
            build_http_request_payloads("med", true).iter().map(|(n, b)| (*n, b.len())).collect();
        let exp = [
            ("tiny", 41),
            ("small", 68),
            ("med", 144),
            ("b430", 430),
            ("browser", 534),
            ("pico", 703),
            ("hdr40", 2197),
            ("big", 3886),
        ];
        assert_eq!(got, exp);
    }
    #[test]
    fn response_payload_lengths_and_headers_match_spec() {
        let mut out = marbhttp_header::span::Response::default();
        let got: Vec<_> = build_resps()
            .into_iter()
            .map(|(n, b)| {
                assert_eq!(marbhttp_header::span::parse_response(&b, &mut out).unwrap(), b.len());
                (n, out.count)
            })
            .collect();
        assert_eq!(
            got,
            [("resp-tiny", 1), ("resp-small", 5), ("resp-med", 12), ("resp-large", 36)]
        );
    }
    #[test]
    fn all_parsers_agree_on_all_payloads() {
        let (reqs, resps) = (build_http_request_payloads("med", true), build_resps());
        let ((csw, csb), (clw, clb)) =
            (build_chunked_payload(8, 64), build_chunked_payload(64, 1024));
        let (cstw, cstb) = build_chunked_payload_with_trailers(8, 64, TRL);
        let (cltw, cltb) = build_chunked_payload_with_trailers(64, 1024, TRL);
        let chks = [
            ("cs", &csw[..], csb, None),
            ("cl", &clw[..], clb, None),
            ("cst", &cstw[..], cstb, Some(3)),
            ("clt", &cltw[..], cltb, Some(3)),
        ];
        verify_all(&reqs, &resps, &chks);
    }
    #[test]
    fn export_payloads_writes_exact_files_and_manifest() {
        let reqs = build_http_request_payloads("med", true);
        let ((csw, csb), (clw, clb)) =
            (build_chunked_payload(8, 64), build_chunked_payload(64, 1024));
        let dir = std::env::temp_dir().join(format!("marbhttp_export_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        export_payloads(&dir, &reqs, (&csw, csb), (&clw, clb)).unwrap();
        let man = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        let lines: Vec<&str> = man.lines().collect();
        assert_eq!(
            (lines.len(), lines[0]),
            (11, "kind\tname\tfilename\twire_bytes\texpected_count")
        );
        for (n, b) in &reqs {
            assert_eq!(std::fs::read(dir.join(format!("head_{n}.bin"))).unwrap(), *b);
        }
        assert_eq!(std::fs::read(dir.join("chunk_small.bin")).unwrap(), csw);
        assert_eq!(std::fs::read(dir.join("chunk_large.bin")).unwrap(), clw);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn assert_rej(cases: &[&[u8]]) {
        for &b in cases {
            assert_eq!(
                (dec_hp_c(b), dec_nx_c(b), dec_hp_ct(b), dec_nx_ct(b)),
                (0, 0, (0, 0), (0, 0))
            );
        }
    }
    #[test]
    fn chunked_decoders_reject_truncated_chunks() {
        assert_rej(&[b"5\r\nabc", b"5\r\nabcde", b"5\r\nabcde\r", b"5\r\nabcde\r\n4\r\nab"]);
    }
    #[test]
    fn chunked_decoders_reject_missing_trailing_crlf() {
        assert_eq!(
            (dec_hp_c(b"4\r\nWiki\r\n0\r\n\r\n"), dec_nx_c(b"4\r\nWiki\r\n0\r\n\r\n")),
            (4, 4)
        );
        assert_rej(&[b"4\r\nWiki\r\n0\r\n", b"4\r\nWiki\r\n0\r\n\r"]);
    }
    #[test]
    fn chunked_trailer_decoders_reject_trailing_garbage() {
        let (ok, bad) =
            (b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\n", b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\nextra");
        assert_eq!((dec_hp_ct(ok), dec_nx_ct(ok)), ((4, 1), (4, 1)));
        assert_eq!((dec_hp_ct(bad), dec_nx_ct(bad)), ((0, 0), (0, 0)));
    }
}
