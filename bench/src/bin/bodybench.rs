macro_rules! impl_ip { ($($t:ty),*) => {$(impl IpDec for $t { #[inline] fn step_ip(&mut self, b: &mut [u8]) -> InPlaceStep { self.step(b).unwrap() } })*}; }

use bench::{
    bench_gated_ns_per_iter, build_chunked_payload as chunked, build_chunked_payload_with_trailers as chunked_trl, eager_chunked_len as eager_n, eager_secure_chunked_len as sec_eager_n, encode_codec_vec, finish_or_exit,
    init_baseline_cli, run_codec_all, run_step_full, run_step_full_mut, BaselineGate, BenchReport, BenchRole, StepDecoder, TimingSpec,
};
use marbhttp_body::{
    codec::{BrotliDecoder, BrotliEncoder, ContentEncodingDecoder, ContentEncodingEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder},
    decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers, decode_cl, BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step,
    Trailer, TrailerIter,
};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with, decode_secure_chunked_with_trailers, decode_secure_cl, validate_trailers, SecureBodyConfig, SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder,
    SecureCloseDelimitedDecoder, SecureFraming, SecureInPlaceChunkedDecoder, SecureTrailerIter,
};
use std::hint::black_box;
const TRL_S: &[u8] = b"X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\nServer-Timing: db;dur=53, app;dur=47.2\r\n";
const TRL_L: &[u8] = concat!(
    "X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n",
    "X-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\n",
    "Server-Timing: db;dur=53, app;dur=47.2, cache;desc=\"hit\"\r\n",
    "X-Request-Id: req-0192837465abcdef\r\n",
    "X-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736\r\n",
    "X-Backend-Region: us-west-2\r\n",
    "X-Stream-Status: ok\r\n",
    "X-Final-Digest: crc32c=1a2b3c4d\r\n"
)
.as_bytes();
impl_ip!(InPlaceChunkedDecoder, SecureInPlaceChunkedDecoder);
trait IpDec {
    fn step_ip(&mut self, b: &mut [u8]) -> InPlaceStep;
}
struct CodecPayloads {
    plain: Vec<u8>,
    rle_plain: Vec<u8>,
    zstd_raw: Vec<u8>,
    zstd_rle: Vec<u8>,
    zstd_enc: Vec<u8>,
    brotli: Vec<u8>,
    gzip: Vec<u8>,
    zlib: Vec<u8>,
    deflate: Vec<u8>,
    zstd_gzip: Vec<u8>,
    web_html: Vec<u8>,
    web_gzip: Vec<u8>,
    web_brotli: Vec<u8>,
    web_zstd: Vec<u8>,
}
impl CodecPayloads {
    fn build() -> Self {
        const SAMPLE: &[u8] = b"{\"status\":\"ok\",\"service\":\"marbhttp\",\"encoding\":\"zstd,gzip,deflate\",\"seq\":1234567890}\n";
        const WEB_SAMPLE: &[u8] = concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<title>marbhttp web payload</title>",
            "<style>body{font-family:system-ui;margin:0;padding:1rem}",
            ".card{border:1px solid #ddd;border-radius:8px;padding:12px}</style></head>",
            "<body><main class=\"card\"><h1>HTTP/3 &amp; Compression</h1>",
            "<p>Realistic mixed HTML, CSS, and embedded JSON state for codec benchmarking.</p>",
            "<script type=\"application/json\">{\"route\":\"/articles/42\",",
            "\"cache\":\"public, max-age=3600\",\"tags\":[\"http\",\"gzip\",\"brotli\",\"zstd\"]}",
            "</script></main></body></html>\n"
        )
        .as_bytes();
        let mut plain = Vec::with_capacity(4096);
        while plain.len() < 4096 {
            let take = (4096 - plain.len()).min(SAMPLE.len());
            plain.extend_from_slice(&SAMPLE[..take]);
        }
        let mut web_html = Vec::with_capacity(8192);
        while web_html.len() < 8192 {
            let take = (8192 - web_html.len()).min(WEB_SAMPLE.len());
            web_html.extend_from_slice(&WEB_SAMPLE[..take]);
        }
        let rle_plain = vec![b'Z'; 4096];
        let zstd_raw = bench::zstd_fixtures::raw_frame(&plain, true, true, 0);
        let zstd_rle = bench::zstd_fixtures::rle_frame(b'Z', rle_plain.len(), true);
        let zstd_enc = encode_codec_vec(ZstdEncoder::new(), &plain);
        let brotli = encode_codec_vec(BrotliEncoder::new(), &plain);
        let gzip = encode_codec_vec(GzipEncoder::new(), &plain);
        let zlib = encode_codec_vec(ZlibEncoder::new(), &plain);
        let deflate = encode_codec_vec(DeflateEncoder::new(), &plain);
        let zstd_gzip = encode_codec_vec(GzipEncoder::new(), &zstd_raw);
        let web_gzip = encode_codec_vec(GzipEncoder::new(), &web_html);
        let web_brotli = encode_codec_vec(BrotliEncoder::new(), &web_html);
        let web_zstd = encode_codec_vec(ZstdEncoder::new(), &web_html);
        Self { plain, rle_plain, zstd_raw, zstd_rle, zstd_enc, brotli, gzip, zlib, deflate, zstd_gzip, web_html, web_gzip, web_brotli, web_zstd }
    }
}
struct BodyPayloads {
    cs: (Vec<u8>, usize),
    cl: (Vec<u8>, usize),
    cst: (Vec<u8>, usize),
    clt: (Vec<u8>, usize),
    cl_s: Vec<u8>,
    cl_l: Vec<u8>,
    codecs: CodecPayloads,
}
impl BodyPayloads {
    fn build() -> Self {
        Self { cs: chunked(8, 64), cl: chunked(64, 1024), cst: chunked_trl(8, 64, TRL_S), clt: chunked_trl(64, 1024, TRL_L), cl_s: vec![b'x'; 512], cl_l: vec![b'x'; 65536], codecs: CodecPayloads::build() }
    }
}
struct Runner {
    print: bool,
    spec: TimingSpec,
    gate: Option<BaselineGate>,
    report: BenchReport,
}
impl Runner {
    fn new(print: bool, spec: TimingSpec, gate: Option<BaselineGate>) -> Self {
        Self { print, spec, gate, report: BenchReport::new("bodybench") }
    }
    fn rr(&mut self, k: &str, i: usize, b: usize, r: BenchRole, f: impl FnMut() -> usize) {
        let ns = bench_gated_ns_per_iter(self.gate.as_ref(), k, r, self.spec, f);
        if self.print {
            println!("{k:<34} in={i:<6} body={b:<6} {ns:>9.1}ns");
        }
        self.report.push_with_role(k, i, ns, r);
    }
    fn g(&mut self, k: &str, i: usize, b: usize, f: impl FnMut() -> usize) {
        self.rr(k, i, b, BenchRole::Gated, f);
    }
}
#[inline]
fn sf<const E: bool, D: StepDecoder>(mut d: D, b: &[u8]) -> usize {
    run_step_full_mut::<E, _>(&mut d, black_box(b)).0
}
#[inline]
fn sp<const E: bool, D: StepDecoder>(mut d: D, b: &[u8], s: usize) -> usize {
    run_split::<E, _>(&mut d, black_box(b), s).0
}
#[inline]
fn flen<D: StepDecoder>(mut d: D, w: &[u8]) -> usize {
    match d.step_slice(black_box(w)) {
        Step::Data { data, .. } => data.len(),
        _ => 0,
    }
}
#[inline]
fn trl_sum<'a, E: std::fmt::Debug>(it: impl Iterator<Item = Result<Trailer<'a>, E>>) -> usize {
    it.map(|r| r.unwrap()).map(|t| t.name.len() + t.value.len()).sum()
}
#[inline]
fn run_split<const E: bool, D: StepDecoder>(d: &mut D, b: &[u8], s: usize) -> (usize, usize, usize) {
    let (mut p, mut av, mut n) = (0, s.min(b.len()), 0);
    loop {
        match d.step_slice(&b[p..av]) {
            Step::Data { data, consumed } => {
                (p, n) = (p + consumed, n + black_box(data).len());
                if D::ADVANCE_ON_DATA_BOUNDARY && p == av && av < b.len() {
                    av = (av + s).min(b.len());
                }
            }
            Step::End { trailers, consumed } => return (d.finish_eof_ok(), (n, p + consumed, black_box(trailers).len())).1,
            Step::Incomplete { consumed } => {
                p += consumed;
                if av >= b.len() && consumed == 0 {
                    assert!(E, "stalled split stream");
                    d.finish_eof_ok();
                    return (n, p, 0);
                }
                av = (av + s).min(b.len());
            }
        }
    }
}
#[inline]
fn ip_split<D: IpDec>(mut d: D, sc: &mut [u8], w: &[u8], s: usize) -> (usize, usize, usize) {
    let (mut src, mut live, mut tw, mut tc) = (0, 0, 0, 0);
    loop {
        if src < w.len() {
            let tk = s.min(w.len() - src);
            sc[live..live + tk].copy_from_slice(&w[src..src + tk]);
            (src, live) = (src + tk, live + tk);
        }
        match d.step_ip(&mut sc[..live]) {
            InPlaceStep::Incomplete { written, consumed } => {
                black_box(&sc[..written]);
                (tw, tc) = (tw + written, tc + consumed);
                assert!(!(src >= w.len() && consumed == 0), "stalled in-place split stream");
                sc.copy_within(consumed..live, 0);
                live -= consumed;
            }
            InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => return (black_box(&sc[..written]), (tw + written, tc + consumed, black_box(&sc[ts..te]).len())).1,
        }
    }
}
fn vs<const E: bool, const D: bool, T: StepDecoder>(b: &[u8], sz: usize, exp: (usize, usize, usize), mut mk: impl FnMut() -> T) {
    let (mut f, mut s) = (mk(), mk());
    let (n, p, t) = run_step_full_mut::<E, _>(&mut f, b);
    assert_eq!(((n, p, t.len()), run_split::<E, _>(&mut s, b, sz)), (exp, exp));
    assert!(!D || (f.is_done_ok() && s.is_done_ok()));
}
fn verify_all(fc: BodyConfig, sc: SecureBodyConfig, p: &BodyPayloads) {
    let mut scr = vec![0u8; p.clt.0.len().max(p.cl.0.len())];
    for (w, eb, et, sz) in [(&p.cs.0[..], p.cs.1, &[][..], 64usize), (&p.cl.0[..], p.cl.1, &[][..], 1024), (&p.cst.0[..], p.cst.1, TRL_S, 64), (&p.clt.0[..], p.clt.1, TRL_L, 1024)] {
        let (mut ebv, mut sn, mut tn, mut stn) = (Vec::with_capacity(eb), 0, 0, 0);
        let ((c1, c2), (dt, st)) = (
            (decode_chunked_with(w, &fc, |s| ebv.extend_from_slice(s)).unwrap(), decode_secure_chunked_with(w, &sc, |s| sn += s.len()).unwrap()),
            (decode_chunked_with_trailers(w, &fc, |s| tn += s.len()).unwrap(), decode_secure_chunked_with_trailers(w, &sc, |s| stn += s.len()).unwrap()),
        );
        assert_eq!((c1, ebv.len(), c2, sn, tn, dt.consumed, dt.trailers, stn, st.consumed, st.trailers), (w.len(), eb, w.len(), eb, eb, w.len(), et, eb, w.len(), et));
        let e = (eb, w.len(), et.len());
        vs::<false, false, _>(w, sz, e, || ChunkedDecoder::new(fc));
        vs::<false, false, _>(w, sz, e, || SecureChunkedDecoder::new(sc));
        vs::<false, true, _>(w, sz, e, || BodyDecoder::new(Framing::Chunked, fc).unwrap());
        vs::<false, true, _>(w, sz, e, || SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap());
        macro_rules! chk_ip {
            ($one:expr, $mk:expr) => {{
                let wk = &mut scr[..w.len()];
                wk.copy_from_slice(w);
                let ip = ($one)(wk).unwrap();
                assert_eq!((ip.body(wk), ip.consumed, ip.trailers(wk)), (&ebv[..], w.len(), et));
                assert_eq!((ip_split($mk, &mut scr, w, w.len()), ip_split($mk, &mut scr, w, sz)), (e, e));
            }};
        }
        chk_ip!(|b| decode_chunked_in_place(b, &fc), InPlaceChunkedDecoder::new(fc));
        chk_ip!(|b| decode_secure_chunked_in_place(b, &sc), SecureInPlaceChunkedDecoder::new(sc));
        if !et.is_empty() {
            let (_, pos, got) = run_step_full(SecureChunkedDecoder::new(sc), w);
            assert_eq!((pos, got), (w.len(), et));
        }
    }
    for (b, sz) in [(&p.cl_s[..], 128usize), (&p.cl_l[..], 4096)] {
        let (l, u, e) = (b.len(), b.len() as u64, (b.len(), b.len(), 0));
        assert_eq!((decode_cl(b, u, &fc).unwrap().len(), decode_secure_cl(b, u, &sc).unwrap().len()), (l, l));
        vs::<false, false, _>(b, sz, e, || ClDecoder::new(u, fc).unwrap());
        vs::<false, false, _>(b, sz, e, || SecureClDecoder::new(u, sc).unwrap());
        vs::<false, false, _>(b, sz, e, || BodyDecoder::new(Framing::ContentLength(u), fc).unwrap());
        vs::<false, false, _>(b, sz, e, || SecureBodyDecoder::new(SecureFraming::ContentLength(u), sc).unwrap());
        vs::<true, true, _>(b, sz, e, || CloseDelimitedDecoder::new(fc));
        vs::<true, true, _>(b, sz, e, || SecureCloseDelimitedDecoder::new(sc));
        vs::<true, true, _>(b, sz, e, || BodyDecoder::new(Framing::CloseDelimited, fc).unwrap());
        vs::<true, true, _>(b, sz, e, || SecureBodyDecoder::new(SecureFraming::CloseDelimited, sc).unwrap());
    }
    macro_rules! chk_ka {
        ($d:expr, $fr:ident, $cw:expr, $ce:expr) => {{
            let (mut d, ce, s) = ($d, (p.cl_s.len(), p.cl_s.len(), 0), |d: &mut _, b| {
                let (n, q, t) = run_step_full_mut::<false, _>(d, b);
                (n, q, t.len())
            });
            assert_eq!(s(&mut d, b""), (0, 0, 0));
            d.reset($fr::ContentLength(p.cl_s.len() as u64)).unwrap();
            assert_eq!(s(&mut d, &p.cl_s), ce);
            d.reset($fr::Chunked).unwrap();
            assert_eq!(s(&mut d, $cw), $ce);
            d.reset($fr::CloseDelimited).unwrap();
            let (n, q, t) = run_step_full_mut::<true, _>(&mut d, &p.cl_s);
            assert_eq!((n, q, t.len()), ce);
        }};
    }
    chk_ka!(BodyDecoder::new(Framing::NoBody, fc).unwrap(), Framing, &p.cs.0, (p.cs.1, p.cs.0.len(), 0));
    chk_ka!(SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap(), SecureFraming, &p.cst.0, (p.cst.1, p.cst.0.len(), TRL_S.len()));
    for (raw, cnt) in [(TRL_S, 2usize), (TRL_L, 8)] {
        validate_trailers(raw, &sc).unwrap();
        let (a, b): (Vec<_>, Vec<_>) = (TrailerIter::new(raw, fc).map(Result::unwrap).collect(), SecureTrailerIter::new(raw, sc).map(Result::unwrap).collect());
        assert_eq!((a.len(), b), (cnt, a));
    }
    let mut cbuf = vec![0u8; 8192];
    let mut zd = ZstdDecoder::new();
    let n = run_codec_all(&mut zd, &p.codecs.zstd_raw, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let n = run_codec_all(&mut zd, &p.codecs.zstd_rle, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.rle_plain.as_slice());
    let n = run_codec_all(&mut zd, &p.codecs.zstd_enc, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let n = run_codec_all(&mut BrotliDecoder::new(), &p.codecs.brotli, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let n = run_codec_all(&mut GzipDecoder::new(), &p.codecs.gzip, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let n = run_codec_all(&mut ZlibDecoder::new(), &p.codecs.zlib, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let n = run_codec_all(&mut DeflateDecoder::new(), &p.codecs.deflate, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let mut ce_dec = ContentEncodingDecoder::from_header_with_max_depth(b"zstd, gzip", 4).unwrap();
    let n = run_codec_all(&mut ce_dec, &p.codecs.zstd_gzip, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let gz_enc_wire = encode_codec_vec(ContentEncodingEncoder::from_token(b"gzip").unwrap(), &p.codecs.plain);
    let n = run_codec_all(&mut GzipDecoder::new(), &gz_enc_wire, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let def_enc_wire = encode_codec_vec(ContentEncodingEncoder::from_token(b"deflate").unwrap(), &p.codecs.plain);
    let n = run_codec_all(&mut ZlibDecoder::new(), &def_enc_wire, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let br_enc_wire = encode_codec_vec(ContentEncodingEncoder::from_token(b"br").unwrap(), &p.codecs.plain);
    let n = run_codec_all(&mut BrotliDecoder::new(), &br_enc_wire, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let zstd_enc_wire = encode_codec_vec(ContentEncodingEncoder::from_token(b"zstd").unwrap(), &p.codecs.plain);
    let n = run_codec_all(&mut zd, &zstd_enc_wire, &mut cbuf);
    assert_eq!(&cbuf[..n], p.codecs.plain.as_slice());
    let mut wbuf = vec![0u8; 16384];
    let n = run_codec_all(&mut GzipDecoder::new(), &p.codecs.web_gzip, &mut wbuf);
    assert_eq!(&wbuf[..n], p.codecs.web_html.as_slice());
    let n = run_codec_all(&mut BrotliDecoder::new(), &p.codecs.web_brotli, &mut wbuf);
    assert_eq!(&wbuf[..n], p.codecs.web_html.as_slice());
    let n = run_codec_all(&mut zd, &p.codecs.web_zstd, &mut wbuf);
    assert_eq!(&wbuf[..n], p.codecs.web_html.as_slice());
}
fn run_all(r: &mut Runner, fc: BodyConfig, sc: SecureBodyConfig, p: &mut BodyPayloads) {
    let (mut copy_buf, mut scr, cd, scd) = (vec![0u8; 65536], vec![0u8; p.clt.0.len().max(p.cl.0.len())], || ChunkedDecoder::new(fc), || SecureChunkedDecoder::new(sc));
    for (pre, w, b, sz, sl, ssl, lf, eq) in [
        ("chunk-small", &p.cs.0[..], p.cs.1, 64, Some("64B"), Some("64B"), true, false),
        ("chunk-large", &p.cl.0[..], p.cl.1, 1024, Some("1024B"), Some("1K"), true, true),
        ("chunk-small-trl", &p.cst.0[..], p.cst.1, 64, None, None, false, false),
        ("chunk-large-trl", &p.clt.0[..], p.clt.1, 1024, None, None, false, false),
    ] {
        let l = w.len();
        r.g(&format!("{pre} eager"), l, b, || eager_n(w, &fc));
        if lf {
            r.g(&format!("{pre} lazy-full"), l, b, || sf::<false, _>(cd(), w));
        }
        r.g(&format!("{pre} step-full"), l, b, || sf::<false, _>(cd(), w));
        if let Some(s) = sl {
            r.g(&format!("{pre} step-split-{s}"), l, b, || sp::<false, _>(cd(), w, sz));
        }
        r.g(&format!("{pre} secure-eager"), l, b, || sec_eager_n(w, &sc));
        r.g(&format!("{pre} secure-step-full"), l, b, || sf::<false, _>(scd(), w));
        r.g(&ssl.map_or_else(|| format!("{pre} secure-step-split"), |s| format!("{pre} secure-step-split-{s}")), l, b, || sp::<false, _>(scd(), w, sz));
        if lf {
            r.g(&format!("{pre} lazy-first"), l, b, || flen(cd(), w));
            r.g(&format!("{pre} secure-step-first"), l, b, || flen(scd(), w));
        }
        if eq {
            r.g(&format!("{pre} eager-1st-only-equiv"), l, b, || eager_n(w, &fc));
        }
    }
    for (n, raw) in [("validate-trailers small (2 hdrs)", TRL_S), ("validate-trailers large (8 hdrs)", TRL_L)] {
        r.g(n, raw.len(), 0, || (validate_trailers(black_box(raw), &sc).unwrap(), raw.len()).1);
    }
    for (pre, b, sz, cp) in [("cl-small", &p.cl_s[..], 128, false), ("cl-large", &p.cl_l[..], 4096, true)] {
        let (l, u) = (b.len(), b.len() as u64);
        let (c1, c2) = (|| ClDecoder::new(u, fc).unwrap(), || SecureClDecoder::new(u, sc).unwrap());
        r.g(&format!("{pre} slice"), l, l, || decode_cl(black_box(b), u, &fc).unwrap().len());
        r.g(&format!("{pre} step-full"), l, l, || sf::<false, _>(c1(), b));
        r.g(&format!("{pre} step-split-{sz}B"), l, l, || sp::<false, _>(c1(), b, sz));
        if cp {
            r.rr(&format!("{pre} memcpy-baseline"), l, l, BenchRole::Reference, || (copy_buf.copy_from_slice(black_box(b)), black_box(&copy_buf).len()).1);
        }
        r.g(&format!("{pre} secure-slice"), l, l, || decode_secure_cl(black_box(b), u, &sc).unwrap().len());
        r.g(&format!("{pre} secure-step-full"), l, l, || sf::<false, _>(c2(), b));
        r.g(&format!("{pre} secure-step-split-{sz}B"), l, l, || sp::<false, _>(c2(), b, sz));
    }
    macro_rules! bd {
        ($e:expr, $l:expr, $w:expr, $b:expr, $f1:expr, $f2:expr) => {
            r.g(&format!("body-dec {} full", $l), $w.len(), $b, || sf::<$e, _>(BodyDecoder::new($f1, fc).unwrap(), $w));
            r.g(&format!("sec-body-dec {} full", $l), $w.len(), $b, || sf::<$e, _>(SecureBodyDecoder::new($f2, sc).unwrap(), $w));
        };
    }
    for (l, b) in [("cl-small", &p.cl_s[..]), ("cl-large", &p.cl_l[..])] {
        bd!(false, l, b, b.len(), Framing::ContentLength(b.len() as u64), SecureFraming::ContentLength(b.len() as u64));
    }
    for (l, w, b) in [("chunk-small", &p.cs.0[..], p.cs.1), ("chunk-large", &p.cl.0[..], p.cl.1)] {
        bd!(false, l, w, b, Framing::Chunked, SecureFraming::Chunked);
    }
    for (l, b) in [("close-small", &p.cl_s[..]), ("close-large", &p.cl_l[..])] {
        bd!(true, l, b, b.len(), Framing::CloseDelimited, SecureFraming::CloseDelimited);
    }
    let (ki, kb) = (p.cl_s.len() * 2 + p.cs.0.len(), p.cl_s.len() * 2 + p.cs.1);
    macro_rules! ka {
        ($name:expr, $d:expr, $fr:ident) => {{
            let mut d = $d;
            r.g($name, ki, kb, || {
                d.reset($fr::ContentLength(p.cl_s.len() as u64)).unwrap();
                let a = run_step_full_mut::<false, _>(&mut d, black_box(&p.cl_s)).0;
                d.reset($fr::Chunked).unwrap();
                let b = run_step_full_mut::<false, _>(&mut d, black_box(&p.cs.0)).0;
                d.reset($fr::CloseDelimited).unwrap();
                a + b + run_step_full_mut::<true, _>(&mut d, black_box(&p.cl_s)).0
            });
        }};
    }
    ka!("body-dec keepalive-reset", BodyDecoder::new(Framing::NoBody, fc).unwrap(), Framing);
    ka!("sec-body-dec keepalive-reset", SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap(), SecureFraming);
    for (l, w, b) in [("chunk-small", &p.cs.0[..], p.cs.1), ("chunk-large", &p.cl.0[..], p.cl.1)] {
        macro_rules! ipb {
            ($t:expr, $one:expr, $mk:expr) => {
                r.g(&format!("{} oneshot", $t), w.len(), b, || {
                    let wk = &mut scr[..w.len()];
                    wk.copy_from_slice(black_box(w));
                    black_box(($one)(wk).unwrap().body(wk)).len()
                });
                r.g(&format!("{} step", $t), w.len(), b, || ip_split($mk, &mut scr, black_box(w), w.len()).0);
            };
        }
        ipb!(format!("in-place {l}"), |wk| decode_chunked_in_place(wk, &fc), InPlaceChunkedDecoder::new(fc));
        ipb!(format!("sec-in-place {l}"), |wk| decode_secure_chunked_in_place(wk, &sc), SecureInPlaceChunkedDecoder::new(sc));
    }
    for (l, w, b) in [("chunk-small-trl", &p.cst.0[..], p.cst.1), ("chunk-large-trl", &p.clt.0[..], p.clt.1)] {
        r.g(&format!("{l} eager-trailers"), w.len(), b, || {
            let mut n = 0;
            n + black_box(decode_chunked_with_trailers(black_box(w), &fc, |s| n += s.len()).unwrap().trailers).len()
        });
        r.g(&format!("{l} sec-eager-trl"), w.len(), b, || {
            let mut n = 0;
            n + black_box(decode_secure_chunked_with_trailers(black_box(w), &sc, |s| n += s.len()).unwrap().trailers).len()
        });
    }
    for (l, raw) in [("small (2 hdrs)", TRL_S), ("large (8 hdrs)", TRL_L)] {
        r.g(&format!("trailer-iter {l}"), raw.len(), 0, || trl_sum(TrailerIter::new(black_box(raw), fc)));
        r.g(&format!("sec-trailer-iter {l}"), raw.len(), 0, || trl_sum(SecureTrailerIter::new(black_box(raw), sc)));
    }
    for (l, b, sz) in [("small", &p.cl_s[..], 128), ("large", &p.cl_l[..], 4096)] {
        let (len, c1, c2) = (b.len(), || CloseDelimitedDecoder::new(fc), || SecureCloseDelimitedDecoder::new(sc));
        r.g(&format!("close-delim {l} full"), len, len, || sf::<true, _>(c1(), b));
        r.g(&format!("close-delim {l} split-{sz}B"), len, len, || sp::<true, _>(c1(), b, sz));
        r.g(&format!("sec-close-delim {l} full"), len, len, || sf::<true, _>(c2(), b));
        r.g(&format!("sec-close-delim {l} split-{sz}B"), len, len, || sp::<true, _>(c2(), b, sz));
    }
    {
        let mut cbuf = vec![0u8; 8192];
        let mut zd = ZstdDecoder::new();
        r.g("codec zstd-raw-4K dec", p.codecs.zstd_raw.len(), p.codecs.plain.len(), || run_codec_all(&mut zd, black_box(&p.codecs.zstd_raw), &mut cbuf));
        r.g("codec zstd-rle-4K dec", p.codecs.zstd_rle.len(), p.codecs.rle_plain.len(), || run_codec_all(&mut zd, black_box(&p.codecs.zstd_rle), &mut cbuf));
        let mut gzd = GzipDecoder::new();
        r.g("codec gzip-4K dec", p.codecs.gzip.len(), p.codecs.plain.len(), || run_codec_all(&mut gzd, black_box(&p.codecs.gzip), &mut cbuf));
        let mut zld = ZlibDecoder::new();
        r.g("codec zlib-4K dec", p.codecs.zlib.len(), p.codecs.plain.len(), || run_codec_all(&mut zld, black_box(&p.codecs.zlib), &mut cbuf));
        let mut dfd = DeflateDecoder::new();
        r.g("codec deflate-4K dec", p.codecs.deflate.len(), p.codecs.plain.len(), || run_codec_all(&mut dfd, black_box(&p.codecs.deflate), &mut cbuf));
        let mut ced = ContentEncodingDecoder::from_header_with_max_depth(b"zstd, gzip", 4).unwrap();
        r.g("codec ce-zstd-gzip-4K dec", p.codecs.zstd_gzip.len(), p.codecs.plain.len(), || run_codec_all(&mut ced, black_box(&p.codecs.zstd_gzip), &mut cbuf));
        let mut cee_gz = ContentEncodingEncoder::from_token(b"gzip").unwrap();
        r.g("codec ce-enc-gzip-4K", p.codecs.plain.len(), p.codecs.gzip.len(), || run_codec_all(&mut cee_gz, black_box(&p.codecs.plain), &mut cbuf));
        let mut cee_def = ContentEncodingEncoder::from_token(b"deflate").unwrap();
        r.g("codec ce-enc-deflate-4K", p.codecs.plain.len(), p.codecs.zlib.len(), || run_codec_all(&mut cee_def, black_box(&p.codecs.plain), &mut cbuf));
        let mut brd = BrotliDecoder::new();
        r.g("codec brotli-4K dec", p.codecs.brotli.len(), p.codecs.plain.len(), || run_codec_all(&mut brd, black_box(&p.codecs.brotli), &mut cbuf));
        let mut bre = BrotliEncoder::new();
        r.g("codec brotli-4K enc", p.codecs.plain.len(), p.codecs.brotli.len(), || run_codec_all(&mut bre, black_box(&p.codecs.plain), &mut cbuf));
        let mut zse = ZstdEncoder::new();
        r.g("codec zstd-4K enc", p.codecs.plain.len(), p.codecs.zstd_enc.len(), || run_codec_all(&mut zse, black_box(&p.codecs.plain), &mut cbuf));
        let mut cee_br = ContentEncodingEncoder::from_token(b"br").unwrap();
        r.g("codec ce-enc-br-4K", p.codecs.plain.len(), p.codecs.brotli.len(), || run_codec_all(&mut cee_br, black_box(&p.codecs.plain), &mut cbuf));
        let mut cee_zstd = ContentEncodingEncoder::from_token(b"zstd").unwrap();
        r.g("codec ce-enc-zstd-4K", p.codecs.plain.len(), p.codecs.zstd_enc.len(), || run_codec_all(&mut cee_zstd, black_box(&p.codecs.plain), &mut cbuf));
        let mut wbuf = vec![0u8; 16384];
        r.g("codec gzip-web-8K dec", p.codecs.web_gzip.len(), p.codecs.web_html.len(), || run_codec_all(&mut gzd, black_box(&p.codecs.web_gzip), &mut wbuf));
        r.g("codec brotli-web-8K dec", p.codecs.web_brotli.len(), p.codecs.web_html.len(), || run_codec_all(&mut brd, black_box(&p.codecs.web_brotli), &mut wbuf));
        r.g("codec zstd-web-8K dec", p.codecs.web_zstd.len(), p.codecs.web_html.len(), || run_codec_all(&mut zd, black_box(&p.codecs.web_zstd), &mut wbuf));
    }
    black_box((&mut p.cl_s, &mut p.cl_l));
}
fn main() {
    let Some((cli, pre)) = init_baseline_cli("bodybench") else { return };
    let (fc, sc, mut p, mut r) = (BodyConfig::default(), SecureBodyConfig::default(), BodyPayloads::build(), Runner::new(!cli.json, TimingSpec::EXT, BaselineGate::from_cli(&cli, pre.as_ref())));
    verify_all(fc, sc, &p);
    run_all(&mut r, fc, sc, &mut p);
    finish_or_exit(&cli, &r.report, pre.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_body_decoders_and_trailers_agree() {
        verify_all(BodyConfig::default(), SecureBodyConfig::default(), &BodyPayloads::build());
    }
    #[test]
    fn split_streaming_edge_buffer_sizes() {
        let ((fc, sc), (cst, cst_b)) = ((BodyConfig::default(), SecureBodyConfig::default()), chunked_trl(8, 64, TRL_S));
        let (ec, mut scr, cl, ecl) = ((cst_b, cst.len(), TRL_S.len()), vec![0u8; cst.len()], vec![b'z'; 512], (512, 512, 0));
        macro_rules! chk {
            ($e:expr, $d:expr, $b:expr, $rs:expr, $exp:expr) => {{
                let mut d = $d;
                assert_eq!(run_split::<$e, _>(&mut d, $b, $rs), $exp);
                assert!(!$e || d.is_done_ok());
            }};
        }
        for rs in [1usize, 7, 19, 64, 257] {
            chk!(false, ChunkedDecoder::new(fc), &cst, rs, ec);
            chk!(false, SecureChunkedDecoder::new(sc), &cst, rs, ec);
            assert_eq!((ip_split(InPlaceChunkedDecoder::new(fc), &mut scr, &cst, rs), ip_split(SecureInPlaceChunkedDecoder::new(sc), &mut scr, &cst, rs)), (ec, ec));
            chk!(false, BodyDecoder::new(Framing::Chunked, fc).unwrap(), &cst, rs, ec);
            chk!(false, SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap(), &cst, rs, ec);
        }
        for rs in [1usize, 13, 128, 512] {
            chk!(false, ClDecoder::new(512, fc).unwrap(), &cl, rs, ecl);
            chk!(false, SecureClDecoder::new(512, sc).unwrap(), &cl, rs, ecl);
            chk!(false, BodyDecoder::new(Framing::ContentLength(512), fc).unwrap(), &cl, rs, ecl);
            chk!(false, SecureBodyDecoder::new(SecureFraming::ContentLength(512), sc).unwrap(), &cl, rs, ecl);
            chk!(true, CloseDelimitedDecoder::new(fc), &cl, rs, ecl);
            chk!(true, SecureCloseDelimitedDecoder::new(sc), &cl, rs, ecl);
        }
    }
    #[test]
    fn bench_runner_records_finite_positive_timings_for_all_workloads() {
        let (mut p, mut r) = (BodyPayloads::build(), Runner::new(false, TimingSpec::new(std::time::Duration::ZERO, std::time::Duration::from_micros(100), 1, 1), None));
        run_all(&mut r, BodyConfig::default(), SecureBodyConfig::default(), &mut p);
        const KEYS: &str = concat!(
            "chunk-small eager|chunk-small lazy-full|chunk-small step-full|chunk-small step-split-64B|",
            "chunk-small secure-eager|chunk-small secure-step-full|chunk-small secure-step-split-64B|",
            "chunk-small lazy-first|chunk-small secure-step-first|",
            "chunk-large eager|chunk-large lazy-full|chunk-large step-full|chunk-large step-split-1024B|",
            "chunk-large secure-eager|chunk-large secure-step-full|chunk-large secure-step-split-1K|",
            "chunk-large lazy-first|chunk-large secure-step-first|chunk-large eager-1st-only-equiv|",
            "chunk-small-trl eager|chunk-small-trl step-full|chunk-small-trl secure-eager|",
            "chunk-small-trl secure-step-full|chunk-small-trl secure-step-split|",
            "chunk-large-trl eager|chunk-large-trl step-full|chunk-large-trl secure-eager|",
            "chunk-large-trl secure-step-full|chunk-large-trl secure-step-split|",
            "validate-trailers small (2 hdrs)|validate-trailers large (8 hdrs)|",
            "cl-small slice|cl-small step-full|cl-small step-split-128B|",
            "cl-small secure-slice|cl-small secure-step-full|cl-small secure-step-split-128B|",
            "cl-large slice|cl-large step-full|cl-large step-split-4096B|cl-large memcpy-baseline|",
            "cl-large secure-slice|cl-large secure-step-full|cl-large secure-step-split-4096B|",
            "body-dec cl-small full|sec-body-dec cl-small full|body-dec cl-large full|sec-body-dec cl-large full|",
            "body-dec chunk-small full|sec-body-dec chunk-small full|body-dec chunk-large full|sec-body-dec chunk-large full|",
            "body-dec close-small full|sec-body-dec close-small full|body-dec close-large full|sec-body-dec close-large full|",
            "body-dec keepalive-reset|sec-body-dec keepalive-reset|",
            "in-place chunk-small oneshot|in-place chunk-small step|sec-in-place chunk-small oneshot|sec-in-place chunk-small step|",
            "in-place chunk-large oneshot|in-place chunk-large step|sec-in-place chunk-large oneshot|sec-in-place chunk-large step|",
            "chunk-small-trl eager-trailers|chunk-small-trl sec-eager-trl|chunk-large-trl eager-trailers|chunk-large-trl sec-eager-trl|",
            "trailer-iter small (2 hdrs)|sec-trailer-iter small (2 hdrs)|trailer-iter large (8 hdrs)|sec-trailer-iter large (8 hdrs)|",
            "close-delim small full|close-delim small split-128B|sec-close-delim small full|sec-close-delim small split-128B|",
            "close-delim large full|close-delim large split-4096B|sec-close-delim large full|sec-close-delim large split-4096B|",
            "codec zstd-raw-4K dec|codec zstd-rle-4K dec|codec gzip-4K dec|codec zlib-4K dec|codec deflate-4K dec|",
            "codec ce-zstd-gzip-4K dec|codec ce-enc-gzip-4K|codec ce-enc-deflate-4K|codec brotli-4K dec|",
            "codec brotli-4K enc|codec zstd-4K enc|codec ce-enc-br-4K|codec ce-enc-zstd-4K|",
            "codec gzip-web-8K dec|codec brotli-web-8K dec|codec zstd-web-8K dec"
        );
        let (exp, got): (Vec<_>, Vec<_>) = (KEYS.split('|').collect(), r.report.results.iter().map(|e| e.key.as_str()).collect());
        assert_eq!((exp.len(), r.report.binary.as_str(), r.report.schema_version, got), (98, "bodybench", bench::SCHEMA_VERSION, exp));
        r.report.results.iter().for_each(|e| assert!(e.ns_per_iter.is_finite() && e.ns_per_iter > 0.0 && e.role == if e.key == "cl-large memcpy-baseline" { BenchRole::Reference } else { BenchRole::Gated }));
        bench::format_json(&r.report).expect("valid JSON");
    }
}
