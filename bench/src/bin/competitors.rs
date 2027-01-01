macro_rules! ntex_msg {
    ($($n:ident => $ty:ident);*) => {
        $(
            #[inline]
            fn $n(b: &[u8]) -> usize {
                match ntex_httparse::$ty::default().parse(b) {
                    Ok(ntex_httparse::Status::Complete(p)) => ntex_hdrs::<64>(b, p).map_or(0, |(e, c)| e + c),
                    _ => 0,
                }
            }
        )*
    };
}
macro_rules! dec_c {
    ($($n:ident => $k:ident);*) => {
        $(
            #[inline]
            fn $n(b: &[u8]) -> usize {
                chunk_loop(
                    b,
                    |s: &[u8]| match $k::parse_chunk_size(s) {
                        Ok($k::Status::Complete((c, n))) => Some((c, n as usize)),
                        _ => None,
                    },
                    |b, p, t| if b.get(p..p + 2) == Some(b"\r\n") { t } else { 0 },
                )
            }
        )*
    };
}

macro_rules! sz {
    ($k:ident) => {
        |s: &[u8]| match $k::parse_chunk_size(s) {
            Ok($k::Status::Complete((c, n))) => Some((c, n as usize)),
            _ => None,
        }
    };
}
use bench::parser_competitors::{
    bench_nom, bench_pest, bench_winnow, chumsky_http1_parser, chumsky_range_parser, chumsky_uri_parser, parse_chumsky_usize_with, parse_nom_range, parse_nom_uri, parse_pest_range, parse_pest_uri, parse_winnow_range,
    parse_winnow_uri,
};
use bench::timing::{print_tsv_row, EXT_ROUND, EXT_ROUNDS, EXT_WARMUP, TSV_HEADER};
use bench::{
    baseline_usage_options, bench_gated_ns_per_iter, build_chunked_payload, build_chunked_payload_with_trailers, build_http_request_payloads, die_arg, eager_chunked_len as eager_c, eager_secure_chunked_len as eager_sc,
    export_manifest_payloads, finish_or_exit, gib_per_sec, parse_httparse, parse_marb_lazy, parse_marb_lazy_host, parse_marb_normal, parse_marb_range as marb_range, parse_marb_secure, parse_proto_args, preload_baseline,
    run_step_full, BaselineGate, BenchReport, BenchRole, ManifestPayload, ProtoCli, TimingSpec,
};
use marbhttp_body::{decode_chunked_with, BodyConfig, ChunkedDecoder};
use marbhttp_body_secure::{decode_secure_chunked_with, validate_trailers, SecureBodyConfig, SecureChunkedDecoder};
use marbhttp_header_secure::SecureConfig;
use std::{hint::black_box, io::Write as _};
const TRL: &[u8] =
    b"X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\nX-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\nServer-Timing: db;dur=53, app;dur=47.2\r\n";
ntex_msg!(ntex_req => Request; ntex_resp => Response);
dec_c!(dec_hp_c => httparse; dec_nx_c => ntex_httparse);
struct Res {
    name: &'static str,
    ns: f64,
    mr: f64,
    gib: f64,
    role: BenchRole,
}
fn rb(gate: Option<&BaselineGate>, kp: &str, name: &'static str, pb: usize, role: BenchRole, f: impl FnMut() -> usize) -> Res {
    let ns = bench_gated_ns_per_iter(gate, &format!("{kp}/{name}"), role, TimingSpec::EXT, f);
    Res { name, ns, mr: 1e3 / ns, gib: gib_per_sec(pb, ns), role }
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
        Ok(marbhttp_header::span::SecureResponseStatus::Complete(o)) => (black_box(o), o.consumed + o.header_count).1,
        _ => 0,
    }
}
#[inline]
fn hp_range(b: &[u8]) -> usize {
    let mut h = [httparse::EMPTY_HEADER; 16];
    let mut r = httparse::Request::new(&mut h);
    matches!(r.parse(b), Ok(httparse::Status::Complete(_)))
        .then(|| {
            r.headers.iter().find(|h| h.name.eq_ignore_ascii_case("Range")).map_or(0, |h| {
                http_range_header::parse_range_header(std::str::from_utf8(h.value).unwrap()).map_or(0, |x| {
                    let _ = black_box(&x);
                    x.len()
                })
            })
        })
        .unwrap_or(0)
}
#[inline]
fn dec_hp_ct(b: &[u8]) -> (usize, usize) {
    chunk_loop(b, sz!(httparse), |b, p, t| {
        let mut tr = [httparse::EMPTY_HEADER; 16];
        match httparse::parse_headers(&b[p..], &mut tr) {
            Ok(httparse::Status::Complete((c, ps))) if p + c == b.len() => (black_box(ps), (t, ps.len())).1,
            _ => (0, 0),
        }
    })
}
#[inline]
fn dec_nx_ct(b: &[u8]) -> (usize, usize) {
    chunk_loop(b, sz!(ntex_httparse), |b, p, t| match ntex_hdrs::<16>(b, p) {
        Some((end, cnt)) if end == b.len() => (t, cnt),
        _ => (0, 0),
    })
}
#[inline]
fn ntex_hdrs<const N: usize>(b: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    use ntex_httparse::{Header, HeaderParsed, Status};
    let (mut hs, mut cnt) = ([Header::default(); N], 0);
    loop {
        let mut h = Header::default();
        match h.parse(&b[pos..]) {
            Ok(Status::Complete(HeaderParsed::Header(n))) => {
                if cnt < N {
                    (hs[cnt], cnt) = (h, cnt + 1);
                }
                pos += n;
            }
            Ok(Status::Complete(HeaderParsed::Eof(n))) => return (black_box(&hs[..cnt]), Some((pos + n, cnt))).1,
            _ => return None,
        }
    }
}
#[inline(always)]
fn chunk_loop<T: Default>(b: &[u8], mut sz_fn: impl FnMut(&[u8]) -> Option<(usize, usize)>, on_z: impl FnOnce(&[u8], usize, usize) -> T) -> T {
    let (mut p, mut tot) = (0, 0);
    while let Some((c, sz)) = sz_fn(&b[p..]) {
        p += c;
        if sz == 0 {
            return on_z(b, p, tot);
        } else if p + sz + 2 > b.len() {
            return T::default();
        }
        (tot, p) = (tot + black_box(&b[p..p + sz]).len(), p + sz + 2);
    }
    T::default()
}
fn print_sum(t: &str, pw: usize, bh: &str, sh: &str, sw: usize, rows: &[(&str, usize, f64, f64, f64, f64)]) {
    let (pw2, sw2, snw) = (pw + 2, sw + 2, sw - 2);
    println!("\n### {t}\n| {:<pw$} | {:>5} | {:>11} | {:>sw$} | {:>10} | {:>13} |\n|{:-<pw2$}|{:-<7}|{:-<13}|{:-<sw2$}|{:-<12}|{:-<15}|", "Payload", "Bytes", bh, sh, "httparse", "ntex-httparse", "", "", "", "", "", "");
    rows.iter().for_each(|(l, len, bn, sn, hx, nx)| println!("| {l:<pw$} | {len:>5} | {bn:>9.1}ns | {sn:>snw$.1}ns | {hx:>9.2}x | {nx:>12.2}x |"));
}
fn print_comb_sum(rows: &[(&str, usize, f64, f64, [f64; 4])]) {
    println!(
        concat!(
            "\n### HTTP/1.x Rust Parser Combinators Speedup Summary (combinator / marb-normal)\n",
            "| {:<8} | {:>5} | {:>11} | {:>11} | {:>9} | {:>9} | {:>9} | {:>9} |\n",
            "|{:-<10}|{:-<7}|{:-<13}|{:-<13}|{:-<11}|{:-<11}|{:-<11}|{:-<11}|"
        ),
        "Payload", "Bytes", "marb-normal", "marb-secure", "nom", "winnow", "pest", "chumsky", "", "", "", "", "", "", "", ""
    );
    rows.iter().for_each(|(l, b, m, s, r)| println!("| {l:<8} | {b:>5} | {m:>9.1}ns | {s:>9.1}ns | {:>8.2}x | {:>8.2}x | {:>8.2}x | {:>8.2}x |", r[0], r[1], r[2], r[3]));
}
impl Sink {
    fn u(&mut self, [k, l, kp, hdr, base_l]: [&str; 5], wb: usize, rows: &[Res]) {
        if self.mode == Mode::Tsv {
            return rows.iter().for_each(|r| print_tsv_row(k, l, r.name, wb, r.ns));
        }
        rows.iter().for_each(|r| self.report.push_with_role(format!("{kp}/{}", r.name), wb, r.ns, r.role));
        if self.mode == Mode::Md {
            let base = rows[0].ns;
            println!("\n### {hdr}\n| {:<22} | {:>10} | {:>10} | {:>8} | {:>18} |\n|{:-<24}|{:-<12}|{:-<12}|{:-<10}|{:-<20}|", "Parser", "ns/iter", "M req/s", "GiB/s", format!("vs {base_l}"), "", "", "", "", "");
            rows.iter()
                .for_each(|r| println!("| {:<22} | {:>10.1} | {:>10.2} | {:>8.2} | {:>18} |", r.name, r.ns, r.mr, r.gib, if (r.ns - base).abs() < 1e-9 { "1.00x (base)".into() } else { format!("{:.2}x", r.ns / base) }));
        }
    }
}
fn build_resps() -> Vec<(&'static str, Vec<u8>)> {
    let mut lg = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n".to_vec();
    (0..30).for_each(|i| _ = write!(lg, "X-Response-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n"));
    lg.extend_from_slice(b"Set-Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789; Path=/; HttpOnly; Secure\r\n\r\n");
    vec![
        ("resp-tiny", b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n".to_vec()),
        (
            "resp-small",
            concat!(
                "HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
                "Content-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\n",
                "Connection: keep-alive\r\nX-Request-Id: req-0192837465\r\n\r\n"
            )
            .as_bytes()
            .to_vec(),
        ),
        (
            "resp-med",
            concat!(
                "HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\n",
                "Content-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\n",
                "Connection: keep-alive\r\nCache-Control: public, max-age=3600, stale-while-revalidate=60\r\n",
                "ETag: \"v1-abcdef0123456789\"\r\nVary: Accept-Encoding, Accept-Language\r\n",
                "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n",
                "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
                "X-Request-Id: 9f8e7d6c5b4a3210\r\n\r\n"
            )
            .as_bytes()
            .to_vec(),
        ),
        ("resp-large", lg),
    ]
}
fn verify_all(reqs: &[(&str, Vec<u8>)], resps: &[(&str, Vec<u8>)], chks: &[(&str, &[u8], usize, Option<usize>)]) {
    let (mut out, cp, rcfg, mut rout, fc, sc) =
        (marbhttp_header::span::Request::default(), chumsky_http1_parser(), SecureConfig::default(), marbhttp_header::span::Response::default(), BodyConfig::default(), SecureBodyConfig::default());
    for (n, b) in reqs {
        let nn = parse_marb_normal(b, &mut out);
        assert!(nn > b.len() && parse_marb_lazy(b) > b.len() && parse_marb_lazy_host(b) > b.len());
        assert_eq!((parse_marb_secure(b, &mut out), parse_httparse(b), ntex_req(b), bench_nom(b), bench_winnow(b), bench_pest(b), parse_chumsky_usize_with(&cp, b)), (nn, nn, nn, nn, nn, nn, nn), "{n}");
    }
    for (n, b) in resps {
        let c = marbhttp_header::span::parse_response(b, &mut rout).unwrap();
        assert_eq!((c, marb_resp_sec(b, &mut rout, &rcfg)), (b.len(), c + rout.count), "{n}");
        let (mut hph, mut nr) = ([httparse::EMPTY_HEADER; 64], ntex_httparse::Response::default());
        let mut hpr = httparse::Response::new(&mut hph);
        let (Ok(httparse::Status::Complete(hc)), Ok(ntex_httparse::Status::Complete(np))) = (hpr.parse(b), nr.parse(b)) else { panic!("hp/nx {n}") };
        let (ne, nc) = ntex_hdrs::<64>(b, np).unwrap();
        assert_eq!((hc, hpr.code, hpr.version, hpr.headers.len()), (c, Some(rout.code), Some(rout.version), rout.count));
        assert!(np < b.len() && (nr.code, nr.version, ne, nc) == (rout.code, rout.version, c, rout.count));
    }
    for &(l, w, eb, et) in chks {
        let ((mut n, mut sn), (ln, pos, tr)) = ((0, 0), run_step_full(ChunkedDecoder::new(fc), w));
        assert_eq!(
            (decode_chunked_with(w, &fc, |s| n += s.len()).unwrap(), n, pos, ln, decode_secure_chunked_with(w, &sc, |s| sn += s.len()).unwrap(), sn, run_step_full(SecureChunkedDecoder::new(sc), w).0),
            (w.len(), eb, w.len(), eb, w.len(), eb, eb),
            "{l}"
        );
        if let Some(ec) = et {
            validate_trailers(tr, &sc).unwrap();
            assert_eq!((tr, dec_hp_ct(w), dec_nx_ct(w)), (TRL, (eb, ec), (eb, ec)));
        } else {
            assert!(tr.is_empty() && (dec_hp_c(w), dec_nx_c(w)) == (eb, eb));
        }
    }
}
fn export_payloads(dir: &std::path::Path, reqs: &[(&str, Vec<u8>)], cs: (&[u8], usize), cl: (&[u8], usize)) -> Result<(), String> {
    let (mut out, mut heads) = (marbhttp_header::span::Request::default(), Vec::with_capacity(reqs.len()));
    for (n, b) in reqs {
        assert_eq!(marbhttp_header::span::parse_request(b, &mut out).map_err(|e| format!("{n}: {e:?}"))?, b.len());
        heads.push((*n, format!("head_{n}.bin"), b.as_slice(), out.count));
    }
    let mut entries: Vec<ManifestPayload<'_>> = heads.iter().map(|(n, f, b, c)| ("head", *n, f.as_str(), *b, None, *c)).collect();
    entries.extend([("chunked", "chunk-small", "chunk_small.bin", cs.0, None, cs.1), ("chunked", "chunk-large", "chunk_large.bin", cl.0, None, cl.1)]);
    export_manifest_payloads(dir, &entries)
}
fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCli, String> {
    let cli = parse_proto_args(args)?;
    if cli.tsv && cli.base.has_baseline_flags() {
        return Err("--tsv cannot be combined with --json, --save-baseline, or --compare-baseline".into());
    }
    Ok(cli)
}
fn main() {
    let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.base.help {
        return println!(
            concat!(
                "Usage: competitors [--export-payloads <dir>] [--tsv] [OPTIONS]\n\nOptions:\n",
                "  --export-payloads <dir>       Export exact head and chunked payloads + manifest.tsv and exit.\n",
                "  --tsv                         Emit structured TSV rows instead of Markdown tables.\n{}"
            ),
            baseline_usage_options()
        );
    }
    let pre = (cli.export_payloads.is_none() && !cli.tsv).then(|| preload_baseline(&cli.base, "competitors").unwrap_or_else(die_arg)).flatten();
    let ((reqs, resps), ((csw, csb), (clw, clb), (cstw, cstb), (cltw, cltb))) = (
        (build_http_request_payloads("med", true), build_resps()),
        (build_chunked_payload(8, 64), build_chunked_payload(64, 1024), build_chunked_payload_with_trailers(8, 64, TRL), build_chunked_payload_with_trailers(64, 1024, TRL)),
    );
    if let Some(dir) = &cli.export_payloads {
        return export_payloads(dir, &reqs, (&csw, csb), (&clw, clb)).unwrap_or_else(|e| {
            eprintln!("error: failed to export payloads to '{}': {e}", dir.display());
            std::process::exit(1);
        });
    }
    verify_all(&reqs, &resps, &[("chunk-small", &csw, csb, None), ("chunk-large", &clw, clb, None), ("chunk-small-trailers", &cstw, cstb, Some(3)), ("chunk-large-trailers", &cltw, cltb, Some(3))]);
    let (mode, gate) = (
        if cli.tsv {
            Mode::Tsv
        } else if cli.base.json {
            Mode::Json
        } else {
            Mode::Md
        },
        BaselineGate::from_cli(&cli.base, pre.as_ref()),
    );
    let (g_ref, mut sink, g, rf, mut sum, mut comb_sum, chumsky_p) =
        (gate.as_ref(), Sink { mode, report: BenchReport::new("competitors") }, BenchRole::Gated, BenchRole::Reference, Vec::new(), Vec::new(), chumsky_http1_parser());
    if mode == Mode::Tsv {
        println!("{TSV_HEADER}");
    } else if mode == Mode::Md {
        println!(
            concat!(
                "# marbhttp vs Rust Competitors Benchmark\n",
                "Methodology: {}ms warmup + {} rounds x {}ms (lower-quartile ns/iter). ",
                "Ratio = competitor / marb (>1.00x means marbhttp is faster).\n\n",
                "## 1. HTTP/1.x Request Head Parsing"
            ),
            EXT_WARMUP.as_millis(),
            EXT_ROUNDS,
            EXT_ROUND.as_millis()
        );
    }
    for (lbl, buf) in &reqs {
        let (len, mut out, kp) = (buf.len(), marbhttp_header::span::Request::default(), format!("request/{lbl}"));
        let rows = [
            rb(g_ref, &kp, "marb-normal", len, g, || parse_marb_normal(black_box(buf), &mut out)),
            rb(g_ref, &kp, "marb-lazy", len, g, || parse_marb_lazy(black_box(buf))),
            rb(g_ref, &kp, "marb-lazy+Host", len, g, || parse_marb_lazy_host(black_box(buf))),
            rb(g_ref, &kp, "marb-secure", len, g, || parse_marb_secure(black_box(buf), &mut out)),
            rb(g_ref, &kp, "httparse", len, rf, || parse_httparse(black_box(buf))),
            rb(g_ref, &kp, "ntex-httparse", len, rf, || ntex_req(black_box(buf))),
            rb(g_ref, &kp, "nom", len, rf, || bench_nom(black_box(buf))),
            rb(g_ref, &kp, "winnow", len, rf, || bench_winnow(black_box(buf))),
            rb(g_ref, &kp, "pest", len, rf, || bench_pest(black_box(buf))),
            rb(g_ref, &kp, "chumsky", len, rf, || parse_chumsky_usize_with(&chumsky_p, black_box(buf))),
        ];
        if mode != Mode::Tsv {
            sum.push((*lbl, len, rows[0].ns, rows[3].ns, rows[4].ns / rows[0].ns, rows[5].ns / rows[0].ns));
            comb_sum.push((*lbl, len, rows[0].ns, rows[3].ns, [rows[6].ns / rows[0].ns, rows[7].ns / rows[0].ns, rows[8].ns / rows[0].ns, rows[9].ns / rows[0].ns]));
        }
        sink.u(["head", lbl, &kp, &format!("{lbl} ({len}B)"), "marb-normal"], len, &rows);
    }
    if mode == Mode::Md {
        print_sum("HTTP/1.x Head Speedup Summary (competitor / marb-normal)", 8, "marb-normal", "marb-secure", 11, &sum);
        print_comb_sum(&comb_sum);
    }
    if mode != Mode::Tsv {
        if mode == Mode::Md {
            println!("\n## 2. HTTP/1.x Response Head Parsing");
        }
        let (rcfg, mut rsum) = (SecureConfig::default(), Vec::new());
        for (lbl, buf) in &resps {
            let (len, mut out, kp) = (buf.len(), marbhttp_header::span::Response::default(), format!("response/{lbl}"));
            let rows = [
                rb(g_ref, &kp, "marb-resp", len, g, || marb_resp(black_box(buf), &mut out)),
                rb(g_ref, &kp, "marb-resp-secure", len, g, || marb_resp_sec(black_box(buf), &mut out, &rcfg)),
                rb(g_ref, &kp, "httparse-resp", len, rf, || hp_resp(black_box(buf))),
                rb(g_ref, &kp, "ntex-httparse-resp", len, rf, || ntex_resp(black_box(buf))),
            ];
            rsum.push((*lbl, len, rows[0].ns, rows[1].ns, rows[2].ns / rows[0].ns, rows[3].ns / rows[0].ns));
            sink.u(["response", lbl, &kp, &format!("{lbl} ({len}B)"), "marb-resp"], len, &rows);
        }
        if mode == Mode::Md {
            print_sum("HTTP/1.x Response Head Speedup Summary (competitor / marb-resp)", 10, "marb-resp", "marb-resp-secure", 16, &rsum);
        }
    }
    let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
    for (hdr, kind, trl, cases) in [
        ("## 3. Chunked Body Decoding (Trailer-Free)", "chunked", false, [("chunk-small", "chunk-small (8x64B)", &csw[..], csb), ("chunk-large", "chunk-large (64x1024B)", &clw[..], clb)]),
        (
            "## 4. Chunked Body Decoding (With Trailers)",
            "chunked-trailers",
            true,
            [("chunk-small-trailers", "chunk-small-trailers (8x64B + 3 trailers)", &cstw[..], cstb), ("chunk-large-trailers", "chunk-large-trailers (64x1024B + 3 trailers)", &cltw[..], cltb)],
        ),
    ] {
        if trl && mode == Mode::Tsv {
            continue;
        }
        if mode == Mode::Md {
            println!("\n{hdr}");
        }
        for (kl, lbl, w, bl) in cases {
            let (l, kp) = (w.len(), format!("{kind}/{kl}"));
            let mut rows = vec![
                rb(g_ref, &kp, "marb-body-eager", l, g, || eager_c(w, &fc)),
                rb(g_ref, &kp, "marb-body-lazy", l, g, || run_step_full(ChunkedDecoder::new(fc), black_box(w)).0),
                rb(g_ref, &kp, "marb-body-secure", l, g, || eager_sc(w, &sc)),
                rb(g_ref, &kp, "marb-body-sec-pull", l, g, || run_step_full(SecureChunkedDecoder::new(sc), black_box(w)).0),
            ];
            if trl {
                rows.extend([
                    rb(g_ref, &kp, "marb-body+trailers", l, g, || {
                        let (n, _, t) = run_step_full(ChunkedDecoder::new(fc), black_box(w));
                        validate_trailers(t, &sc).unwrap();
                        n
                    }),
                    rb(g_ref, &kp, "httparse-chunked", l, rf, || dec_hp_ct(black_box(w)).0),
                    rb(g_ref, &kp, "ntex-chunked", l, rf, || dec_nx_ct(black_box(w)).0),
                ]);
            } else {
                rows.extend([rb(g_ref, &kp, "httparse-chunked", l, rf, || dec_hp_c(black_box(w))), rb(g_ref, &kp, "ntex-chunked", l, rf, || dec_nx_c(black_box(w)))]);
            }
            sink.u([kind, kl, &kp, &format!("{lbl} (wire={l}B, body={bl}B)"), "marb-body"], l, &rows);
        }
    }
    if mode == Mode::Md {
        println!("\n## 5. Range Request Parsing (marbhttp vs httparse + http-range-header)");
    }
    let (rreq, rval): (&[u8], &str) =
        (b"GET /video/chunk.mp4 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nRange: bytes=0-499, 500-999, 1000-1499\r\nAccept: */*\r\n\r\n", "bytes=0-499, 500-999, 1000-1499");
    assert!(http_range_header::parse_range_header(rval).is_ok() && marb_range(rval.as_bytes()) == 3);
    let (rl, rvl, mut rout, chumsky_range_p, chumsky_uri_p) = (rreq.len(), rval.len(), marbhttp_header::span::Request::default(), chumsky_range_parser(), chumsky_uri_parser());
    sink.u(
        ["range", "range-req", "range/range-req", &format!("Range Request Parsing ({rl}B)"), "marb-norm+range"],
        rl,
        &[
            rb(g_ref, "range/range-req", "marb-norm+range", rl, g, || marbhttp_header::span::parse_request(black_box(rreq), &mut rout).ok().and_then(|_| rout.get_header(rreq, b"Range")).map_or(0, marb_range)),
            rb(g_ref, "range/range-req", "marb-lazy+range", rl, g, || {
                marbhttp_header::lazy::parse_head(black_box(rreq)).ok().and_then(|(h, _)| marbhttp_header::lazy::get_header(rreq, &h, b"Range")).map_or(0, |s| marb_range(s.as_slice(rreq)))
            }),
            rb(g_ref, "range/range-req", "httparse+range", rl, rf, || hp_range(black_box(rreq))),
        ],
    );
    sink.u(
        ["range", "range-val", "range/range-val", &format!("Range Header Value Parsing ({rvl}B)"), "marb-range"],
        rvl,
        &[
            rb(g_ref, "range/range-val", "marb-range", rvl, g, || marb_range(black_box(rval.as_bytes()))),
            rb(g_ref, "range/range-val", "http-range-header", rvl, rf, || {
                http_range_header::parse_range_header(black_box(rval)).map_or(0, |x| {
                    let _ = black_box(&x);
                    x.len()
                })
            }),
            rb(g_ref, "range/range-val", "nom-range", rvl, rf, || parse_nom_range(black_box(rval.as_bytes()))),
            rb(g_ref, "range/range-val", "winnow-range", rvl, rf, || parse_winnow_range(black_box(rval.as_bytes()))),
            rb(g_ref, "range/range-val", "pest-range", rvl, rf, || parse_pest_range(black_box(rval.as_bytes()))),
            rb(g_ref, "range/range-val", "chumsky-range", rvl, rf, || parse_chumsky_usize_with(&chumsky_range_p, black_box(rval.as_bytes()))),
        ],
    );
    if mode == Mode::Md {
        println!("\n## 6. URI / Authority Parsing (marbhttp vs nom / winnow / pest / chumsky)");
    }
    for (ulbl, ubytes) in [("uri-origin", &b"/v1/items/42?sort=desc&limit=50"[..]), ("uri-abs", b"https://api.example.com:8443/v1/items?a=1&b=2"), ("uri-ipv6", b"http://[2001:db8::1]:8080/health?check=full")] {
        let (ul, fast, kp) = (ubytes.len(), marbhttp_header::uri::parse_target_bytes(ubytes), format!("uri/{ulbl}"));
        assert!(
            fast.is_ok()
                && fast == marbhttp_header_secure::uri::parse_target_bytes(ubytes)
                && (parse_nom_uri(ubytes), parse_winnow_uri(ubytes), parse_pest_uri(ubytes), parse_chumsky_usize_with(&chumsky_uri_p, ubytes)) == (ul, ul, ul, ul),
            "{ulbl}"
        );
        sink.u(
            ["uri", ulbl, &kp, &format!("{ulbl} ({ul}B)"), "marb-uri"],
            ul,
            &[
                rb(g_ref, &kp, "marb-uri", ul, g, || {
                    marbhttp_header::uri::parse_target_bytes(black_box(ubytes)).map_or(0, |t| {
                        let _ = black_box(t);
                        ul
                    })
                }),
                rb(g_ref, &kp, "marb-uri-sec", ul, g, || {
                    marbhttp_header_secure::uri::parse_target_bytes(black_box(ubytes)).map_or(0, |t| {
                        let _ = black_box(t);
                        ul
                    })
                }),
                rb(g_ref, &kp, "nom-uri", ul, rf, || parse_nom_uri(black_box(ubytes))),
                rb(g_ref, &kp, "winnow-uri", ul, rf, || parse_winnow_uri(black_box(ubytes))),
                rb(g_ref, &kp, "pest-uri", ul, rf, || parse_pest_uri(black_box(ubytes))),
                rb(g_ref, &kp, "chumsky-uri", ul, rf, || parse_chumsky_usize_with(&chumsky_uri_p, black_box(ubytes))),
            ],
        );
    }
    if mode != Mode::Tsv {
        finish_or_exit(&cli.base, &sink.report, pre.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_payload_lengths_and_headers_match_spec() {
        let mut o = marbhttp_header::span::Response::default();
        assert_eq!(
            build_resps().into_iter().map(|(n, b)| (assert_eq!(marbhttp_header::span::parse_response(&b, &mut o).unwrap(), b.len()), (n, o.count)).1).collect::<Vec<_>>(),
            [("resp-tiny", 1), ("resp-small", 5), ("resp-med", 12), ("resp-large", 36)]
        );
    }
    #[test]
    fn all_parsers_agree_on_all_payloads() {
        let ((csw, csb), (clw, clb), (cstw, cstb), (cltw, cltb)) =
            (build_chunked_payload(8, 64), build_chunked_payload(64, 1024), build_chunked_payload_with_trailers(8, 64, TRL), build_chunked_payload_with_trailers(64, 1024, TRL));
        verify_all(&build_http_request_payloads("med", true), &build_resps(), &[("cs", &csw, csb, None), ("cl", &clw, clb, None), ("cst", &cstw, cstb, Some(3)), ("clt", &cltw, cltb, Some(3))]);
    }
    #[test]
    fn export_payloads_writes_exact_files_and_manifest() {
        let (reqs, (csw, csb), (clw, clb), dir) =
            (build_http_request_payloads("med", true), build_chunked_payload(8, 64), build_chunked_payload(64, 1024), std::env::temp_dir().join(format!("marbhttp_export_test_{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir);
        export_payloads(&dir, &reqs, (&csw, csb), (&clw, clb)).unwrap();
        let man = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        let lines: Vec<&str> = man.lines().collect();
        assert_eq!((lines.len(), lines[0]), (11, "kind\tname\tfilename\twire_bytes\texpected_count"));
        reqs.iter().for_each(|(n, b)| assert_eq!(std::fs::read(dir.join(format!("head_{n}.bin"))).unwrap(), *b));
        assert_eq!((std::fs::read(dir.join("chunk_small.bin")).unwrap(), std::fs::read(dir.join("chunk_large.bin")).unwrap()), (csw, clw));
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn assert_rej(cases: &[&[u8]]) {
        cases.iter().for_each(|&b| assert_eq!((dec_hp_c(b), dec_nx_c(b), dec_hp_ct(b), dec_nx_ct(b)), (0, 0, (0, 0), (0, 0))));
    }
    #[test]
    fn chunked_decoders_reject_truncated_chunks() {
        assert_rej(&[b"5\r\nabc", b"5\r\nabcde", b"5\r\nabcde\r", b"5\r\nabcde\r\n4\r\nab"]);
    }
    #[test]
    fn chunked_decoders_reject_missing_trailing_crlf() {
        assert_eq!((dec_hp_c(b"4\r\nWiki\r\n0\r\n\r\n"), dec_nx_c(b"4\r\nWiki\r\n0\r\n\r\n")), (4, 4));
        assert_rej(&[b"4\r\nWiki\r\n0\r\n", b"4\r\nWiki\r\n0\r\n\r"]);
    }
    #[test]
    fn chunked_trailer_decoders_reject_trailing_garbage() {
        let (ok, bad) = (b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\n", b"4\r\nWiki\r\n0\r\nX-Foo: bar\r\n\r\nextra");
        assert_eq!((dec_hp_ct(ok), dec_nx_ct(ok), dec_hp_ct(bad), dec_nx_ct(bad)), ((4, 1), (4, 1), (0, 0), (0, 0)));
    }
    #[test]
    fn cli_parses_inline_export_and_rejects_empty_or_conflicting_flags() {
        let cli = parse_cli(["--export-payloads=/tmp/out", "--tsv"]).unwrap();
        assert!(cli.tsv && cli.export_payloads == Some(std::path::PathBuf::from("/tmp/out")));
        for bad in [&["--export-payloads="][..], &["--export-payloads", ""], &["--tsv", "--save-baseline=/tmp/b.json"], &["--tsv", "--gate-all"]] {
            assert!(parse_cli(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }
}
