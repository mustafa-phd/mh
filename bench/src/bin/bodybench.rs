use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_ns_per_iter, build_chunked_payload as chunked,
    build_chunked_payload_with_trailers as chunked_trl, eager_chunked_len as eager_n,
    eager_secure_chunked_len as sec_eager_n, finish_or_exit, init_baseline_cli, run_step_full,
    run_step_full_mut, BenchReport, BenchRole, StepDecoder,
};
use marbhttp_body::{
    decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers, decode_cl,
    BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Framing,
    InPlaceChunkedDecoder, InPlaceStep, Step, Trailer, TrailerIter,
};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with,
    decode_secure_chunked_with_trailers, decode_secure_cl, validate_trailers, SecureBodyConfig,
    SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder,
    SecureFraming, SecureInPlaceChunkedDecoder, SecureTrailerIter,
};

const TRL_S: &[u8] = b"X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\nServer-Timing: db;dur=53, app;dur=47.2\r\n";
const TRL_L: &[u8] = b"X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\nX-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\nServer-Timing: db;dur=53, app;dur=47.2, cache;desc=\"hit\"\r\nX-Request-Id: req-0192837465abcdef\r\nX-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736\r\nX-Backend-Region: us-west-2\r\nX-Stream-Status: ok\r\nX-Final-Digest: crc32c=1a2b3c4d\r\n";

#[inline]
fn run_split<const E: bool, D: StepDecoder>(
    d: &mut D,
    b: &[u8],
    s: usize,
) -> (usize, usize, usize) {
    let (mut p, mut av, mut n) = (0, s.min(b.len()), 0);
    loop {
        match d.step_slice(&b[p..av]) {
            Step::Data { data, consumed } => {
                p += consumed;
                n += black_box(data).len();
                if D::ADVANCE_ON_DATA_BOUNDARY && p == av && av < b.len() {
                    av = (av + s).min(b.len());
                }
            }
            Step::End { trailers, consumed } => {
                d.finish_eof_ok();
                return (n, p + consumed, black_box(trailers).len());
            }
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

trait IpDec {
    fn step_ip(&mut self, b: &mut [u8]) -> InPlaceStep;
}
impl IpDec for InPlaceChunkedDecoder {
    #[inline]
    fn step_ip(&mut self, b: &mut [u8]) -> InPlaceStep {
        self.step(b).unwrap()
    }
}
impl IpDec for SecureInPlaceChunkedDecoder {
    #[inline]
    fn step_ip(&mut self, b: &mut [u8]) -> InPlaceStep {
        self.step(b).unwrap()
    }
}

#[inline]
fn ip_split<D: IpDec>(mut d: D, sc: &mut [u8], w: &[u8], s: usize) -> (usize, usize, usize) {
    let (mut src, mut live, mut tw, mut tc) = (0, 0, 0, 0);
    loop {
        if src < w.len() {
            let tk = s.min(w.len() - src);
            sc[live..live + tk].copy_from_slice(&w[src..src + tk]);
            src += tk;
            live += tk;
        }
        match d.step_ip(&mut sc[..live]) {
            InPlaceStep::Incomplete { written, consumed } => {
                black_box(&sc[..written]);
                tw += written;
                tc += consumed;
                assert!(!(src >= w.len() && consumed == 0), "stalled in-place split stream");
                sc.copy_within(consumed..live, 0);
                live -= consumed;
            }
            InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                black_box(&sc[..written]);
                return (tw + written, tc + consumed, black_box(&sc[ts..te]).len());
            }
        }
    }
}

#[inline]
fn trl_sum<'a, E: std::fmt::Debug>(it: impl Iterator<Item = Result<Trailer<'a>, E>>) -> usize {
    it.map(|r| r.unwrap()).map(|t| t.name.len() + t.value.len()).sum()
}

struct BodyPayloads {
    cs: (Vec<u8>, usize),
    cl: (Vec<u8>, usize),
    cst: (Vec<u8>, usize),
    clt: (Vec<u8>, usize),
    cl_s: Vec<u8>,
    cl_l: Vec<u8>,
}
impl BodyPayloads {
    fn build() -> Self {
        Self {
            cs: chunked(8, 64),
            cl: chunked(64, 1024),
            cst: chunked_trl(8, 64, TRL_S),
            clt: chunked_trl(64, 1024, TRL_L),
            cl_s: vec![b'x'; 512],
            cl_l: vec![b'x'; 65536],
        }
    }
}

fn vs<const E: bool, const D: bool, T: StepDecoder>(
    b: &[u8],
    sz: usize,
    exp: (usize, usize, usize),
    mut mk: impl FnMut() -> T,
) {
    let (mut f, mut s) = (mk(), mk());
    let (n, p, t) = run_step_full_mut::<E, _>(&mut f, b);
    assert_eq!((n, p, t.len()), exp);
    assert_eq!(run_split::<E, _>(&mut s, b, sz), exp);
    assert!(!D || (f.is_done_ok() && s.is_done_ok()));
}

fn verify_all(fc: BodyConfig, sc: SecureBodyConfig, p: &BodyPayloads) {
    let mut scr = vec![0u8; p.clt.0.len().max(p.cl.0.len())];
    for (w, eb, et, sz) in [
        (&p.cs.0[..], p.cs.1, &[][..], 64usize),
        (&p.cl.0[..], p.cl.1, &[][..], 1024),
        (&p.cst.0[..], p.cst.1, TRL_S, 64),
        (&p.clt.0[..], p.clt.1, TRL_L, 1024),
    ] {
        let (mut ebv, mut sn, mut tn, mut stn) = (Vec::with_capacity(eb), 0, 0, 0);
        let c1 = decode_chunked_with(w, &fc, |s| ebv.extend_from_slice(s)).unwrap();
        let c2 = decode_secure_chunked_with(w, &sc, |s| sn += s.len()).unwrap();
        let dt = decode_chunked_with_trailers(w, &fc, |s| tn += s.len()).unwrap();
        let st = decode_secure_chunked_with_trailers(w, &sc, |s| stn += s.len()).unwrap();
        assert_eq!((c1, ebv.len(), c2, sn), (w.len(), eb, w.len(), eb));
        assert_eq!((tn, dt.consumed, dt.trailers), (eb, w.len(), et));
        assert_eq!((stn, st.consumed, st.trailers), (eb, w.len(), et));
        let e = (eb, w.len(), et.len());
        vs::<false, false, _>(w, sz, e, || ChunkedDecoder::new(fc));
        vs::<false, false, _>(w, sz, e, || SecureChunkedDecoder::new(sc));
        vs::<false, true, _>(w, sz, e, || BodyDecoder::new(Framing::Chunked, fc).unwrap());
        vs::<false, true, _>(w, sz, e, || {
            SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap()
        });
        macro_rules! chk_ip {
            ($one:expr, $mk:expr) => {{
                let wk = &mut scr[..w.len()];
                wk.copy_from_slice(w);
                let ip = ($one)(wk).unwrap();
                assert_eq!((ip.body(wk), ip.consumed, ip.trailers(wk)), (&ebv[..], w.len(), et));
                assert_eq!(
                    (ip_split($mk, &mut scr, w, w.len()), ip_split($mk, &mut scr, w, sz)),
                    (e, e)
                );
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
        assert_eq!(decode_cl(b, u, &fc).unwrap().len(), l);
        assert_eq!(decode_secure_cl(b, u, &sc).unwrap().len(), l);
        let (fcl, scl) = (Framing::ContentLength(u), SecureFraming::ContentLength(u));
        vs::<false, false, _>(b, sz, e, || ClDecoder::new(u, fc).unwrap());
        vs::<false, false, _>(b, sz, e, || SecureClDecoder::new(u, sc).unwrap());
        vs::<false, false, _>(b, sz, e, || BodyDecoder::new(fcl, fc).unwrap());
        vs::<false, false, _>(b, sz, e, || SecureBodyDecoder::new(scl, sc).unwrap());
        vs::<true, true, _>(b, sz, e, || CloseDelimitedDecoder::new(fc));
        vs::<true, true, _>(b, sz, e, || SecureCloseDelimitedDecoder::new(sc));
        vs::<true, true, _>(b, sz, e, || BodyDecoder::new(Framing::CloseDelimited, fc).unwrap());
        vs::<true, true, _>(b, sz, e, || {
            SecureBodyDecoder::new(SecureFraming::CloseDelimited, sc).unwrap()
        });
    }
    macro_rules! chk_ka {
        ($d:expr, $fr:ident, $cw:expr, $ce:expr) => {{
            let (mut d, ce) = ($d, (p.cl_s.len(), p.cl_s.len(), 0));
            let s = |d: &mut _, b| {
                let (n, q, t) = run_step_full_mut::<false, _>(d, b);
                (n, q, t.len())
            };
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
    let bd = BodyDecoder::new(Framing::NoBody, fc).unwrap();
    let sbd = SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap();
    chk_ka!(bd, Framing, &p.cs.0, (p.cs.1, p.cs.0.len(), 0));
    chk_ka!(sbd, SecureFraming, &p.cst.0, (p.cst.1, p.cst.0.len(), TRL_S.len()));
    for (raw, cnt) in [(TRL_S, 2usize), (TRL_L, 8)] {
        validate_trailers(raw, &sc).unwrap();
        let a: Vec<_> = TrailerIter::new(raw, fc).map(Result::unwrap).collect();
        let b: Vec<_> = SecureTrailerIter::new(raw, sc).map(Result::unwrap).collect();
        assert_eq!((a.len(), b), (cnt, a));
    }
}

struct Runner {
    print: bool,
    wu: Duration,
    rd: Duration,
    rounds: usize,
    batch: usize,
    report: BenchReport,
}
impl Runner {
    fn new(print: bool, wu: Duration, rd: Duration, rounds: usize, batch: usize) -> Self {
        Self { print, wu, rd, rounds, batch, report: BenchReport::new("bodybench") }
    }
    fn rr(&mut self, k: &str, i: usize, b: usize, r: BenchRole, f: impl FnMut() -> usize) {
        let ns = bench_ns_per_iter(self.wu, self.rd, self.rounds, self.batch, f);
        if self.print {
            println!("{k:<34} in={i:<6} body={b:<6} {ns:>9.1}ns");
        }
        self.report.push_with_role(k, i, ns, r);
    }
    fn g(&mut self, k: &str, i: usize, b: usize, f: impl FnMut() -> usize) {
        self.rr(k, i, b, BenchRole::Gated, f);
    }
}

fn run_all(r: &mut Runner, fc: BodyConfig, sc: SecureBodyConfig, p: &mut BodyPayloads) {
    let mut copy_buf = vec![0u8; 65536];
    let (cd, scd) = (|| ChunkedDecoder::new(fc), || SecureChunkedDecoder::new(sc));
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
        let ssn = ssl.map_or_else(
            || format!("{pre} secure-step-split"),
            |s| format!("{pre} secure-step-split-{s}"),
        );
        r.g(&ssn, l, b, || sp::<false, _>(scd(), w, sz));
        if lf {
            r.g(&format!("{pre} lazy-first"), l, b, || flen(cd(), w));
            r.g(&format!("{pre} secure-step-first"), l, b, || flen(scd(), w));
        }
        if eq {
            r.g(&format!("{pre} eager-1st-only-equiv"), l, b, || eager_n(w, &fc));
        }
    }
    for (n, raw) in
        [("validate-trailers small (2 hdrs)", TRL_S), ("validate-trailers large (8 hdrs)", TRL_L)]
    {
        r.g(n, raw.len(), 0, || {
            validate_trailers(black_box(raw), &sc).unwrap();
            raw.len()
        });
    }
    for (pre, b, sz, cp) in
        [("cl-small", &p.cl_s[..], 128, false), ("cl-large", &p.cl_l[..], 4096, true)]
    {
        let (l, u) = (b.len(), b.len() as u64);
        let (c1, c2) = (|| ClDecoder::new(u, fc).unwrap(), || SecureClDecoder::new(u, sc).unwrap());
        r.g(&format!("{pre} slice"), l, l, || decode_cl(black_box(b), u, &fc).unwrap().len());
        r.g(&format!("{pre} step-full"), l, l, || sf::<false, _>(c1(), b));
        r.g(&format!("{pre} step-split-{sz}B"), l, l, || sp::<false, _>(c1(), b, sz));
        if cp {
            r.rr(&format!("{pre} memcpy-baseline"), l, l, BenchRole::Reference, || {
                copy_buf.copy_from_slice(black_box(b));
                black_box(&copy_buf).len()
            });
        }
        r.g(&format!("{pre} secure-slice"), l, l, || {
            decode_secure_cl(black_box(b), u, &sc).unwrap().len()
        });
        r.g(&format!("{pre} secure-step-full"), l, l, || sf::<false, _>(c2(), b));
        r.g(&format!("{pre} secure-step-split-{sz}B"), l, l, || sp::<false, _>(c2(), b, sz));
    }
    macro_rules! bd {
        ($e:expr, $l:expr, $w:expr, $b:expr, $f1:expr, $f2:expr) => {
            r.g(&format!("body-dec {} full", $l), $w.len(), $b, || {
                sf::<$e, _>(BodyDecoder::new($f1, fc).unwrap(), $w)
            });
            r.g(&format!("sec-body-dec {} full", $l), $w.len(), $b, || {
                sf::<$e, _>(SecureBodyDecoder::new($f2, sc).unwrap(), $w)
            });
        };
    }
    for (l, b) in [("cl-small", &p.cl_s[..]), ("cl-large", &p.cl_l[..])] {
        let u = b.len() as u64;
        bd!(false, l, b, b.len(), Framing::ContentLength(u), SecureFraming::ContentLength(u));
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
    let bd0 = BodyDecoder::new(Framing::NoBody, fc).unwrap();
    let sbd0 = SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap();
    ka!("body-dec keepalive-reset", bd0, Framing);
    ka!("sec-body-dec keepalive-reset", sbd0, SecureFraming);
    let mut scr = vec![0u8; p.clt.0.len().max(p.cl.0.len())];
    for (l, w, b) in [("chunk-small", &p.cs.0[..], p.cs.1), ("chunk-large", &p.cl.0[..], p.cl.1)] {
        macro_rules! ipb {
            ($t:expr, $one:expr, $mk:expr) => {
                r.g(&format!("{} oneshot", $t), w.len(), b, || {
                    let wk = &mut scr[..w.len()];
                    wk.copy_from_slice(black_box(w));
                    black_box(($one)(wk).unwrap().body(wk)).len()
                });
                r.g(&format!("{} step", $t), w.len(), b, || {
                    ip_split($mk, &mut scr, black_box(w), w.len()).0
                });
            };
        }
        let (ip1, ip2) =
            (|| InPlaceChunkedDecoder::new(fc), || SecureInPlaceChunkedDecoder::new(sc));
        ipb!(format!("in-place {l}"), |wk| decode_chunked_in_place(wk, &fc), ip1());
        ipb!(format!("sec-in-place {l}"), |wk| decode_secure_chunked_in_place(wk, &sc), ip2());
    }
    for (l, w, b) in
        [("chunk-small-trl", &p.cst.0[..], p.cst.1), ("chunk-large-trl", &p.clt.0[..], p.clt.1)]
    {
        r.g(&format!("{l} eager-trailers"), w.len(), b, || {
            let mut n = 0;
            let d = decode_chunked_with_trailers(black_box(w), &fc, |s| n += s.len()).unwrap();
            n + black_box(d.trailers).len()
        });
        r.g(&format!("{l} sec-eager-trl"), w.len(), b, || {
            let mut n = 0;
            let d =
                decode_secure_chunked_with_trailers(black_box(w), &sc, |s| n += s.len()).unwrap();
            n + black_box(d.trailers).len()
        });
    }
    for (l, raw) in [("small (2 hdrs)", TRL_S), ("large (8 hdrs)", TRL_L)] {
        r.g(&format!("trailer-iter {l}"), raw.len(), 0, || {
            trl_sum(TrailerIter::new(black_box(raw), fc))
        });
        r.g(&format!("sec-trailer-iter {l}"), raw.len(), 0, || {
            trl_sum(SecureTrailerIter::new(black_box(raw), sc))
        });
    }
    for (l, b, sz) in [("small", &p.cl_s[..], 128), ("large", &p.cl_l[..], 4096)] {
        let len = b.len();
        let (c1, c2) = (|| CloseDelimitedDecoder::new(fc), || SecureCloseDelimitedDecoder::new(sc));
        r.g(&format!("close-delim {l} full"), len, len, || sf::<true, _>(c1(), b));
        r.g(&format!("close-delim {l} split-{sz}B"), len, len, || sp::<true, _>(c1(), b, sz));
        r.g(&format!("sec-close-delim {l} full"), len, len, || sf::<true, _>(c2(), b));
        r.g(&format!("sec-close-delim {l} split-{sz}B"), len, len, || sp::<true, _>(c2(), b, sz));
    }
    black_box((&mut p.cl_s, &mut p.cl_l));
}

fn main() {
    let Some((cli, pre)) = init_baseline_cli("bodybench") else { return };
    let (fc, sc, mut p) =
        (BodyConfig::default(), SecureBodyConfig::default(), BodyPayloads::build());
    let mut r = Runner::new(!cli.json, Duration::from_millis(30), Duration::from_millis(60), 5, 64);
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
        let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
        let (cst, cst_b) = chunked_trl(8, 64, TRL_S);
        let (ec, mut scr) = ((cst_b, cst.len(), TRL_S.len()), vec![0u8; cst.len()]);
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
            assert_eq!(ip_split(InPlaceChunkedDecoder::new(fc), &mut scr, &cst, rs), ec);
            assert_eq!(ip_split(SecureInPlaceChunkedDecoder::new(sc), &mut scr, &cst, rs), ec);
            chk!(false, BodyDecoder::new(Framing::Chunked, fc).unwrap(), &cst, rs, ec);
            let sbd = SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap();
            chk!(false, sbd, &cst, rs, ec);
        }
        let (cl, ecl) = (vec![b'z'; 512], (512, 512, 0));
        for rs in [1usize, 13, 128, 512] {
            chk!(false, ClDecoder::new(512, fc).unwrap(), &cl, rs, ecl);
            chk!(false, SecureClDecoder::new(512, sc).unwrap(), &cl, rs, ecl);
            let bd = BodyDecoder::new(Framing::ContentLength(512), fc).unwrap();
            let sbd = SecureBodyDecoder::new(SecureFraming::ContentLength(512), sc).unwrap();
            chk!(false, bd, &cl, rs, ecl);
            chk!(false, sbd, &cl, rs, ecl);
            chk!(true, CloseDelimitedDecoder::new(fc), &cl, rs, ecl);
            chk!(true, SecureCloseDelimitedDecoder::new(sc), &cl, rs, ecl);
        }
    }

    #[test]
    fn bench_runner_records_finite_positive_timings_for_all_workloads() {
        let mut p = BodyPayloads::build();
        let mut r = Runner::new(false, Duration::ZERO, Duration::from_micros(100), 1, 1);
        run_all(&mut r, BodyConfig::default(), SecureBodyConfig::default(), &mut p);
        const KEYS: &str = "chunk-small eager|chunk-small lazy-full|chunk-small step-full|chunk-small step-split-64B|chunk-small secure-eager|chunk-small secure-step-full|chunk-small secure-step-split-64B|chunk-small lazy-first|chunk-small secure-step-first|chunk-large eager|chunk-large lazy-full|chunk-large step-full|chunk-large step-split-1024B|chunk-large secure-eager|chunk-large secure-step-full|chunk-large secure-step-split-1K|chunk-large lazy-first|chunk-large secure-step-first|chunk-large eager-1st-only-equiv|chunk-small-trl eager|chunk-small-trl step-full|chunk-small-trl secure-eager|chunk-small-trl secure-step-full|chunk-small-trl secure-step-split|chunk-large-trl eager|chunk-large-trl step-full|chunk-large-trl secure-eager|chunk-large-trl secure-step-full|chunk-large-trl secure-step-split|validate-trailers small (2 hdrs)|validate-trailers large (8 hdrs)|cl-small slice|cl-small step-full|cl-small step-split-128B|cl-small secure-slice|cl-small secure-step-full|cl-small secure-step-split-128B|cl-large slice|cl-large step-full|cl-large step-split-4096B|cl-large memcpy-baseline|cl-large secure-slice|cl-large secure-step-full|cl-large secure-step-split-4096B|body-dec cl-small full|sec-body-dec cl-small full|body-dec cl-large full|sec-body-dec cl-large full|body-dec chunk-small full|sec-body-dec chunk-small full|body-dec chunk-large full|sec-body-dec chunk-large full|body-dec close-small full|sec-body-dec close-small full|body-dec close-large full|sec-body-dec close-large full|body-dec keepalive-reset|sec-body-dec keepalive-reset|in-place chunk-small oneshot|in-place chunk-small step|sec-in-place chunk-small oneshot|sec-in-place chunk-small step|in-place chunk-large oneshot|in-place chunk-large step|sec-in-place chunk-large oneshot|sec-in-place chunk-large step|chunk-small-trl eager-trailers|chunk-small-trl sec-eager-trl|chunk-large-trl eager-trailers|chunk-large-trl sec-eager-trl|trailer-iter small (2 hdrs)|sec-trailer-iter small (2 hdrs)|trailer-iter large (8 hdrs)|sec-trailer-iter large (8 hdrs)|close-delim small full|close-delim small split-128B|sec-close-delim small full|sec-close-delim small split-128B|close-delim large full|close-delim large split-4096B|sec-close-delim large full|sec-close-delim large split-4096B";
        let exp: Vec<&str> = KEYS.split('|').collect();
        let got: Vec<&str> = r.report.results.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(exp.len(), 82);
        assert_eq!(
            (r.report.binary.as_str(), r.report.schema_version),
            ("bodybench", bench::SCHEMA_VERSION)
        );
        assert_eq!(got, exp);
        for e in &r.report.results {
            let er = if e.key == "cl-large memcpy-baseline" {
                BenchRole::Reference
            } else {
                BenchRole::Gated
            };
            assert!(e.ns_per_iter.is_finite() && e.ns_per_iter > 0.0 && e.role == er);
        }
        bench::format_json(&r.report).expect("valid JSON");
    }
}
