use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_ns_per_iter, build_chunked_payload as chunked,
    build_chunked_payload_with_trailers as chunked_with_trailers, finish_benchmark,
    init_baseline_cli, run_step_full, run_step_full_with_trailers, BenchReport, BenchRole,
    StepDecoder,
};
use marbhttp_body::{
    decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers, decode_cl,
    BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Framing,
    InPlaceChunkedDecoder, InPlaceDecoded, InPlaceStep, Step, Trailer, TrailerIter,
};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with,
    decode_secure_chunked_with_trailers, decode_secure_cl, validate_trailers, SecureBodyConfig,
    SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder,
    SecureFraming, SecureInPlaceChunkedDecoder, SecureTrailerIter,
};

const WARMUP: Duration = Duration::from_millis(30);
const ROUND_DUR: Duration = Duration::from_millis(60);
const ROUNDS: usize = 5;
const BATCH_SIZE: usize = 64;

const TRAILERS_SMALL: &[u8] = concat!(
    "X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n",
    "Server-Timing: db;dur=53, app;dur=47.2\r\n",
)
.as_bytes();

const TRAILERS_LARGE: &[u8] = concat!(
    "X-Checksum: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n",
    "X-Signature: ed25519=abcdef0123456789abcdef0123456789abcdef0123456789\r\n",
    "Server-Timing: db;dur=53, app;dur=47.2, cache;desc=\"hit\"\r\n",
    "X-Request-Id: req-0192837465abcdef\r\n",
    "X-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736\r\n",
    "X-Backend-Region: us-west-2\r\n",
    "X-Stream-Status: ok\r\n",
    "X-Final-Digest: crc32c=1a2b3c4d\r\n",
)
.as_bytes();

#[inline]
fn run_step_full_mut<const CALL_EOF: bool, D: StepDecoder>(
    d: &mut D,
    buf: &[u8],
) -> (usize, usize, usize) {
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step_slice(&buf[pos..]) {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                d.finish_eof_ok();
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                if CALL_EOF && pos == buf.len() {
                    d.finish_eof_ok();
                    return (n, pos, 0);
                }
                panic!("unexpected Incomplete on full buffer");
            }
        }
    }
}

#[inline]
fn run_step_split<const CALL_EOF: bool, D: StepDecoder>(
    d: &mut D,
    buf: &[u8],
    read_size: usize,
) -> (usize, usize, usize) {
    let mut pos = 0usize;
    let mut avail = read_size.min(buf.len());
    let mut n = 0usize;
    loop {
        match d.step_slice(&buf[pos..avail]) {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
                if D::ADVANCE_ON_DATA_BOUNDARY && pos == avail && avail < buf.len() {
                    avail = (avail + read_size).min(buf.len());
                }
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                d.finish_eof_ok();
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                if avail >= buf.len() && consumed == 0 {
                    if CALL_EOF {
                        d.finish_eof_ok();
                        return (n, pos, 0);
                    }
                    panic!("stalled split stream");
                }
                avail = (avail + read_size).min(buf.len());
            }
        }
    }
}

trait InPlaceDecoder {
    fn step_in_place(&mut self, buf: &mut [u8]) -> InPlaceStep;
}

macro_rules! impl_in_place_decoder {
    ($($ty:ty),* $(,)?) => {
        $(
            impl InPlaceDecoder for $ty {
                #[inline]
                fn step_in_place(&mut self, buf: &mut [u8]) -> InPlaceStep {
                    self.step(buf).unwrap()
                }
            }
        )*
    };
}

impl_in_place_decoder!(InPlaceChunkedDecoder, SecureInPlaceChunkedDecoder);

#[inline]
fn run_in_place_full<D: InPlaceDecoder>(
    mut d: D,
    scratch: &mut [u8],
    wire: &[u8],
) -> (usize, usize, usize) {
    let work = &mut scratch[..wire.len()];
    work.copy_from_slice(wire);
    match d.step_in_place(work) {
        InPlaceStep::End {
            written,
            consumed,
            trailers_start,
            trailers_end,
        } => {
            black_box(&work[..written]);
            (written, consumed, black_box(&work[trailers_start..trailers_end]).len())
        }
        InPlaceStep::Incomplete { .. } => panic!("unexpected Incomplete on full in-place buffer"),
    }
}

#[inline]
fn run_in_place_split<D: InPlaceDecoder>(
    mut d: D,
    scratch: &mut [u8],
    wire: &[u8],
    read_size: usize,
) -> (usize, usize, usize) {
    let mut src = 0usize;
    let mut live = 0usize;
    let mut total_written = 0usize;
    let mut total_consumed = 0usize;
    loop {
        if src < wire.len() {
            let take = read_size.min(wire.len() - src);
            scratch[live..live + take].copy_from_slice(&wire[src..src + take]);
            src += take;
            live += take;
        }
        match d.step_in_place(&mut scratch[..live]) {
            InPlaceStep::Incomplete { written, consumed } => {
                black_box(&scratch[..written]);
                total_written += written;
                total_consumed += consumed;
                assert!(!(src >= wire.len() && consumed == 0), "stalled in-place split stream");
                scratch.copy_within(consumed..live, 0);
                live -= consumed;
            }
            InPlaceStep::End {
                written,
                consumed,
                trailers_start,
                trailers_end,
            } => {
                black_box(&scratch[..written]);
                let trailers_len = black_box(&scratch[trailers_start..trailers_end]).len();
                return (total_written + written, total_consumed + consumed, trailers_len);
            }
        }
    }
}

struct BodyPayloads {
    cs: Vec<u8>,
    cs_body: usize,
    cl: Vec<u8>,
    cl_body: usize,
    cst: Vec<u8>,
    cst_body: usize,
    clt: Vec<u8>,
    clt_body: usize,
    cl_small: Vec<u8>,
    cl_large: Vec<u8>,
}

impl BodyPayloads {
    fn build() -> Self {
        let (cs, cs_body) = chunked(8, 64);
        let (cl, cl_body) = chunked(64, 1024);
        let (cst, cst_body) = chunked_with_trailers(8, 64, TRAILERS_SMALL);
        let (clt, clt_body) = chunked_with_trailers(64, 1024, TRAILERS_LARGE);
        Self {
            cs,
            cs_body,
            cl,
            cl_body,
            cst,
            cst_body,
            clt,
            clt_body,
            cl_small: vec![b'x'; 512],
            cl_large: vec![b'x'; 65536],
        }
    }
}

#[derive(Clone, Copy)]
struct VerifyCase<'a> {
    label: &'a str,
    buf: &'a [u8],
    split_sz: usize,
    expected: (usize, usize, usize),
}

impl VerifyCase<'_> {
    fn step_one<const EOF: bool, const DONE: bool, D: StepDecoder>(self, tag: &str, mut make: impl FnMut() -> D) {
        let (mut full, mut split) = (make(), make());
        assert_eq!(run_step_full_mut::<EOF, _>(&mut full, self.buf), self.expected, "{} {tag} full", self.label);
        assert_eq!(run_step_split::<EOF, _>(&mut split, self.buf, self.split_sz), self.expected, "{} {tag} split", self.label);
        if DONE {
            assert!(full.is_done_ok() && split.is_done_ok(), "{} {tag} is_done", self.label);
        }
    }

    fn step_pair<const EOF: bool, const DONE: bool, P: StepDecoder, S: StepDecoder>(
        self, tag: &str, plain: impl FnMut() -> P, sec: impl FnMut() -> S,
    ) {
        self.step_one::<EOF, DONE, _>(tag, plain);
        self.step_one::<EOF, DONE, _>(&format!("sec-{tag}"), sec);
    }

    fn in_place_one<D: InPlaceDecoder>(
        self, tag: &str, scratch: &mut [u8], expected: (&[u8], &[u8]),
        oneshot: impl FnOnce(&mut [u8]) -> InPlaceDecoded, mut make_step: impl FnMut() -> D,
    ) {
        let work = &mut scratch[..self.buf.len()];
        work.copy_from_slice(self.buf);
        let ip = oneshot(work);
        assert_eq!((ip.body(work), ip.consumed, ip.trailers(work)), (expected.0, self.buf.len(), expected.1), "{} {tag}", self.label);
        assert_eq!(run_in_place_full(make_step(), scratch, self.buf), self.expected, "{} {tag}-step-full", self.label);
        assert_eq!(run_in_place_split(make_step(), scratch, self.buf, self.split_sz), self.expected, "{} {tag}-step-split", self.label);
    }
}

fn verify_keepalive<D: StepDecoder>(
    d: &mut D, p: &BodyPayloads, chunked_wire: &[u8], chunked_exp: (usize, usize, usize),
    mut reset_cl: impl FnMut(&mut D, u64), mut reset_chunked: impl FnMut(&mut D), mut reset_close: impl FnMut(&mut D),
) {
    let cl_exp = (p.cl_small.len(), p.cl_small.len(), 0);
    assert_eq!(run_step_full_mut::<false, _>(d, b""), (0, 0, 0));
    reset_cl(d, p.cl_small.len() as u64);
    assert_eq!(run_step_full_mut::<false, _>(d, &p.cl_small), cl_exp);
    reset_chunked(d);
    assert_eq!(run_step_full_mut::<false, _>(d, chunked_wire), chunked_exp);
    reset_close(d);
    assert_eq!(run_step_full_mut::<true, _>(d, &p.cl_small), cl_exp);
}

fn verify_all(fc: BodyConfig, sc: SecureBodyConfig, p: &BodyPayloads) {
    let mut scratch = vec![0u8; p.clt.len().max(p.cl.len())];

    // Chunked parity (both trailer-free and trailer-bearing).
    for (label, wire, expected_body, expected_trailers, split_sz) in [
        ("chunk-small", p.cs.as_slice(), p.cs_body, &[][..], 64usize),
        ("chunk-large", p.cl.as_slice(), p.cl_body, &[][..], 1024usize),
        ("chunk-small-trailers", p.cst.as_slice(), p.cst_body, TRAILERS_SMALL, 64usize),
        ("chunk-large-trailers", p.clt.as_slice(), p.clt_body, TRAILERS_LARGE, 1024usize),
    ] {
        let mut expected_bytes = Vec::with_capacity(expected_body);
        let consumed = decode_chunked_with(wire, &fc, |s| expected_bytes.extend_from_slice(s)).unwrap();
        assert_eq!((expected_bytes.len(), consumed), (expected_body, wire.len()), "{label} eager");

        let (mut sec_n, mut trl_n, mut sec_trl_n) = (0usize, 0usize, 0usize);
        let sec_consumed = decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!((sec_n, sec_consumed), (expected_body, wire.len()), "{label} secure-eager");

        let dec_trl = decode_chunked_with_trailers(wire, &fc, |s| trl_n += s.len()).unwrap();
        let sec_trl = decode_secure_chunked_with_trailers(wire, &sc, |s| sec_trl_n += s.len()).unwrap();
        for (tag, n, dec) in [("eager-trailers", trl_n, dec_trl), ("secure-eager-trailers", sec_trl_n, sec_trl)] {
            assert_eq!((n, dec.consumed, dec.trailers), (expected_body, wire.len(), expected_trailers), "{label} {tag}");
        }

        let c = VerifyCase { label, buf: wire, split_sz, expected: (expected_body, wire.len(), expected_trailers.len()) };
        c.step_pair::<false, false, _, _>("step", || ChunkedDecoder::new(fc), || SecureChunkedDecoder::new(sc));
        c.in_place_one("in-place", &mut scratch, (&expected_bytes, expected_trailers), |w| decode_chunked_in_place(w, &fc).unwrap(), || InPlaceChunkedDecoder::new(fc));
        c.in_place_one("sec-in-place", &mut scratch, (&expected_bytes, expected_trailers), |w| decode_secure_chunked_in_place(w, &sc).unwrap(), || SecureInPlaceChunkedDecoder::new(sc));
        c.step_pair::<false, true, _, _>("body-dec", || BodyDecoder::new(Framing::Chunked, fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap());

        if !expected_trailers.is_empty() {
            let (_, pos, got_trailers) = run_step_full_with_trailers(SecureChunkedDecoder::new(sc), wire);
            assert_eq!((pos, got_trailers), (wire.len(), expected_trailers));
        }
    }

    // Content-Length and Close-Delimited parity.
    for (label, buf, split_sz) in [
        ("cl-small", p.cl_small.as_slice(), 128usize),
        ("cl-large", p.cl_large.as_slice(), 4096usize),
    ] {
        let len = buf.len();
        assert_eq!(decode_cl(buf, len as u64, &fc).unwrap().len(), len);
        assert_eq!(decode_secure_cl(buf, len as u64, &sc).unwrap().len(), len);

        let c = VerifyCase { label, buf, split_sz, expected: (len, len, 0) };
        c.step_pair::<false, false, _, _>("step", || ClDecoder::new(len as u64, fc).unwrap(), || SecureClDecoder::new(len as u64, sc).unwrap());
        c.step_pair::<false, false, _, _>("body-dec cl", || BodyDecoder::new(Framing::ContentLength(len as u64), fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::ContentLength(len as u64), sc).unwrap());
        c.step_pair::<true, true, _, _>("close-delim", || CloseDelimitedDecoder::new(fc), || SecureCloseDelimitedDecoder::new(sc));
        c.step_pair::<true, true, _, _>("body-dec close-delim", || BodyDecoder::new(Framing::CloseDelimited, fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::CloseDelimited, sc).unwrap());
    }

    // Keep-alive reset() reuse across framing modes on a single decoder instance.
    verify_keepalive(
        &mut BodyDecoder::new(Framing::NoBody, fc).unwrap(), p, &p.cs, (p.cs_body, p.cs.len(), 0),
        |d, n| d.reset(Framing::ContentLength(n)).unwrap(), |d| d.reset(Framing::Chunked).unwrap(), |d| d.reset(Framing::CloseDelimited).unwrap(),
    );
    verify_keepalive(
        &mut SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap(), p, &p.cst, (p.cst_body, p.cst.len(), TRAILERS_SMALL.len()),
        |d, n| d.reset(SecureFraming::ContentLength(n)).unwrap(), |d| d.reset(SecureFraming::Chunked).unwrap(), |d| d.reset(SecureFraming::CloseDelimited).unwrap(),
    );

    // Direct trailer validation and TrailerIter / SecureTrailerIter parity.
    for (raw, expected_count) in [(TRAILERS_SMALL, 2usize), (TRAILERS_LARGE, 8usize)] {
        validate_trailers(raw, &sc).unwrap();
        let plain_items: Vec<_> = TrailerIter::new(raw, fc).map(Result::unwrap).collect();
        let sec_items: Vec<_> = SecureTrailerIter::new(raw, sc).map(Result::unwrap).collect();
        assert_eq!(plain_items.len(), expected_count);
        assert_eq!(sec_items, plain_items);
    }
}

struct BenchRunner {
    print_output: bool,
    warmup: Duration,
    round_dur: Duration,
    rounds: usize,
    batch_size: usize,
    report: BenchReport,
}

impl BenchRunner {
    fn new(print_output: bool) -> Self {
        Self {
            print_output,
            warmup: WARMUP,
            round_dur: ROUND_DUR,
            rounds: ROUNDS,
            batch_size: BATCH_SIZE,
            report: BenchReport::new("bodybench"),
        }
    }

    #[cfg(test)]
    fn with_timing(
        print_output: bool,
        warmup: Duration,
        round_dur: Duration,
        rounds: usize,
        batch_size: usize,
    ) -> Self {
        Self {
            print_output,
            warmup,
            round_dur,
            rounds,
            batch_size,
            report: BenchReport::new("bodybench"),
        }
    }

    fn run_with_role<F: FnMut() -> usize>(
        &mut self,
        name: &str,
        inlen: usize,
        bodylen: usize,
        role: BenchRole,
        f: F,
    ) {
        let ns = bench_ns_per_iter(
            self.warmup,
            self.round_dur,
            self.rounds,
            self.batch_size,
            f,
        );
        if self.print_output {
            println!("{:<34} in={:<6} body={:<6} {:>9.1}ns", name, inlen, bodylen, ns);
        }
        self.report.push_with_role(name, inlen, ns, role);
    }

    fn run<F: FnMut() -> usize>(&mut self, name: &str, inlen: usize, bodylen: usize, f: F) {
        self.run_with_role(name, inlen, bodylen, BenchRole::Gated, f);
    }

    fn run_reference<F: FnMut() -> usize>(
        &mut self,
        name: &str,
        inlen: usize,
        bodylen: usize,
        f: F,
    ) {
        self.run_with_role(name, inlen, bodylen, BenchRole::Reference, f);
    }
}

struct ChunkedSuiteSpec<'a> {
    prefix: &'a str,
    wire: &'a [u8],
    body_len: usize,
    split_sz: usize,
    split_label: Option<&'a str>,
    sec_split_label: Option<&'a str>,
    include_lazy_and_first: bool,
    include_eager_equiv: bool,
}

fn run_chunked_suite(
    runner: &mut BenchRunner,
    spec: &ChunkedSuiteSpec<'_>,
    fc: BodyConfig,
    sc: SecureBodyConfig,
) {
    let wire = spec.wire;
    let p = spec.prefix;
    let body = spec.body_len;

    runner.run(&format!("{p} eager"), wire.len(), body, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
        n
    });
    if spec.include_lazy_and_first {
        runner.run(&format!("{p} lazy-full"), wire.len(), body, || {
            run_step_full(ChunkedDecoder::new(fc), black_box(wire)).0
        });
    }
    runner.run(&format!("{p} step-full"), wire.len(), body, || {
        run_step_full(ChunkedDecoder::new(fc), black_box(wire)).0
    });
    if let Some(split_label) = spec.split_label {
        runner.run(
            &format!("{p} step-split-{split_label}"),
            wire.len(),
            body,
            || run_step_split::<false, _>(&mut ChunkedDecoder::new(fc), black_box(wire), spec.split_sz).0,
        );
    }
    runner.run(&format!("{p} secure-eager"), wire.len(), body, || {
        let mut n = 0usize;
        decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
        n
    });
    runner.run(&format!("{p} secure-step-full"), wire.len(), body, || {
        run_step_full(SecureChunkedDecoder::new(sc), black_box(wire)).0
    });
    let sec_split_name = match spec.sec_split_label {
        Some(lbl) => format!("{p} secure-step-split-{lbl}"),
        None => format!("{p} secure-step-split"),
    };
    runner.run(&sec_split_name, wire.len(), body, || {
        run_step_split::<false, _>(&mut SecureChunkedDecoder::new(sc), black_box(wire), spec.split_sz).0
    });
    if spec.include_lazy_and_first {
        runner.run(&format!("{p} lazy-first"), wire.len(), body, || {
            let mut d = ChunkedDecoder::new(fc);
            match d.step(black_box(wire)).unwrap() {
                Step::Data { data: s, .. } => s.len(),
                _ => 0,
            }
        });
        runner.run(&format!("{p} secure-step-first"), wire.len(), body, || {
            let mut d = SecureChunkedDecoder::new(sc);
            match d.step(black_box(wire)).unwrap() {
                Step::Data { data, .. } => data.len(),
                _ => 0,
            }
        });
    }
    if spec.include_eager_equiv {
        runner.run(&format!("{p} eager-1st-only-equiv"), wire.len(), body, || {
            let mut n = 0usize;
            decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
            n
        });
    }
}

struct ClSuiteSpec<'a> {
    prefix: &'a str,
    buf: &'a [u8],
    split_sz: usize,
}

fn run_cl_suite(
    runner: &mut BenchRunner,
    spec: &ClSuiteSpec<'_>,
    fc: BodyConfig,
    sc: SecureBodyConfig,
    copy_buf: Option<&mut [u8]>,
) {
    let prefix = spec.prefix;
    let buf = spec.buf;
    let split_sz = spec.split_sz;
    let len = buf.len();
    let len_u64 = len as u64;
    runner.run(&format!("{prefix} slice"), len, len, || {
        decode_cl(black_box(buf), len_u64, &fc).unwrap().len()
    });
    runner.run(&format!("{prefix} step-full"), len, len, || {
        run_step_full(ClDecoder::new(len_u64, fc).unwrap(), black_box(buf)).0
    });
    runner.run(&format!("{prefix} step-split-{split_sz}B"), len, len, || {
        run_step_split::<false, _>(&mut ClDecoder::new(len_u64, fc).unwrap(), black_box(buf), split_sz).0
    });
    if let Some(dst) = copy_buf {
        runner.run_reference(&format!("{prefix} memcpy-baseline"), len, len, || {
            dst.copy_from_slice(black_box(buf));
            black_box(&*dst);
            dst.len()
        });
    }
    runner.run(&format!("{prefix} secure-slice"), len, len, || {
        decode_secure_cl(black_box(buf), len_u64, &sc)
            .unwrap()
            .len()
    });
    runner.run(&format!("{prefix} secure-step-full"), len, len, || {
        run_step_full(SecureClDecoder::new(len_u64, sc).unwrap(), black_box(buf)).0
    });
    runner.run(
        &format!("{prefix} secure-step-split-{split_sz}B"),
        len,
        len,
        || {
            run_step_split::<false, _>(
                &mut SecureClDecoder::new(len_u64, sc).unwrap(),
                black_box(buf),
                split_sz,
            )
            .0
        },
    );
}

fn run_all_benchmarks(
    runner: &mut BenchRunner,
    fc: BodyConfig,
    sc: SecureBodyConfig,
    payloads: &mut BodyPayloads,
) {
    let mut copy_buf = vec![0u8; 65536];

    // Chunked (trailer-free and with trailers).
    for spec in [
        ChunkedSuiteSpec {
            prefix: "chunk-small",
            wire: &payloads.cs,
            body_len: payloads.cs_body,
            split_sz: 64,
            split_label: Some("64B"),
            sec_split_label: Some("64B"),
            include_lazy_and_first: true,
            include_eager_equiv: false,
        },
        ChunkedSuiteSpec {
            prefix: "chunk-large",
            wire: &payloads.cl,
            body_len: payloads.cl_body,
            split_sz: 1024,
            split_label: Some("1024B"),
            sec_split_label: Some("1K"),
            include_lazy_and_first: true,
            include_eager_equiv: true,
        },
        ChunkedSuiteSpec {
            prefix: "chunk-small-trl",
            wire: &payloads.cst,
            body_len: payloads.cst_body,
            split_sz: 64,
            split_label: None,
            sec_split_label: None,
            include_lazy_and_first: false,
            include_eager_equiv: false,
        },
        ChunkedSuiteSpec {
            prefix: "chunk-large-trl",
            wire: &payloads.clt,
            body_len: payloads.clt_body,
            split_sz: 1024,
            split_label: None,
            sec_split_label: None,
            include_lazy_and_first: false,
            include_eager_equiv: false,
        },
    ] {
        run_chunked_suite(runner, &spec, fc, sc);
    }

    // Direct trailer validation.
    runner.run(
        "validate-trailers small (2 hdrs)",
        TRAILERS_SMALL.len(),
        0,
        || {
            validate_trailers(black_box(TRAILERS_SMALL), &sc).unwrap();
            TRAILERS_SMALL.len()
        },
    );
    runner.run(
        "validate-trailers large (8 hdrs)",
        TRAILERS_LARGE.len(),
        0,
        || {
            validate_trailers(black_box(TRAILERS_LARGE), &sc).unwrap();
            TRAILERS_LARGE.len()
        },
    );

    // CL.
    run_cl_suite(
        runner,
        &ClSuiteSpec {
            prefix: "cl-small",
            buf: &payloads.cl_small,
            split_sz: 128,
        },
        fc,
        sc,
        None,
    );
    run_cl_suite(
        runner,
        &ClSuiteSpec {
            prefix: "cl-large",
            buf: &payloads.cl_large,
            split_sz: 4096,
        },
        fc,
        sc,
        Some(&mut copy_buf),
    );

    // Extended API coverage (appended after the 44 baseline-compatible workloads).
    run_extended_benchmarks(runner, fc, sc, payloads);

    black_box(&mut payloads.cl_small);
    black_box(&mut payloads.cl_large);
}

fn bench_body_dec_pair<const EOF: bool, P: StepDecoder, S: StepDecoder>(
    runner: &mut BenchRunner, label: &str, wire: &[u8], body: usize, mut plain: impl FnMut() -> P, mut sec: impl FnMut() -> S,
) {
    runner.run(&format!("body-dec {label} full"), wire.len(), body, || run_step_full_mut::<EOF, _>(&mut plain(), black_box(wire)).0);
    runner.run(&format!("sec-body-dec {label} full"), wire.len(), body, || run_step_full_mut::<EOF, _>(&mut sec(), black_box(wire)).0);
}

fn bench_keepalive<D: StepDecoder>(
    runner: &mut BenchRunner, name: &str, p: &BodyPayloads, d: &mut D,
    mut reset_cl: impl FnMut(&mut D, u64), mut reset_chunked: impl FnMut(&mut D), mut reset_close: impl FnMut(&mut D),
) {
    let (ka_in, ka_body) = (p.cl_small.len() * 2 + p.cs.len(), p.cl_small.len() * 2 + p.cs_body);
    runner.run(name, ka_in, ka_body, || {
        reset_cl(d, p.cl_small.len() as u64);
        let a = run_step_full_mut::<false, _>(d, black_box(&p.cl_small)).0;
        reset_chunked(d);
        let b = run_step_full_mut::<false, _>(d, black_box(&p.cs)).0;
        reset_close(d);
        a + b + run_step_full_mut::<true, _>(d, black_box(&p.cl_small)).0
    });
}

fn bench_in_place_variant<D: InPlaceDecoder>(
    runner: &mut BenchRunner, tag: &str, wire: &[u8], body: usize, scratch: &mut [u8],
    mut oneshot: impl FnMut(&mut [u8]) -> InPlaceDecoded, mut make_step: impl FnMut() -> D,
) {
    runner.run(&format!("{tag} oneshot"), wire.len(), body, || {
        let work = &mut scratch[..wire.len()];
        work.copy_from_slice(black_box(wire));
        black_box(oneshot(work).body(work)).len()
    });
    runner.run(&format!("{tag} step"), wire.len(), body, || run_in_place_full(make_step(), scratch, black_box(wire)).0);
}

fn bench_trailer_iter<'a, E: std::fmt::Debug, I: Iterator<Item = Result<Trailer<'a>, E>>>(
    runner: &mut BenchRunner, name: &str, raw: &'a [u8], mut make_iter: impl FnMut(&'a [u8]) -> I,
) {
    runner.run(name, raw.len(), 0, || make_iter(black_box(raw)).map(|i| { let t = i.unwrap(); t.name.len() + t.value.len() }).sum());
}

fn bench_close_delim_variant<D: StepDecoder>(
    runner: &mut BenchRunner, tag: &str, buf: &[u8], split_sz: usize, mut make_dec: impl FnMut() -> D,
) {
    let len = buf.len();
    runner.run(&format!("{tag} full"), len, len, || run_step_full_mut::<true, _>(&mut make_dec(), black_box(buf)).0);
    runner.run(&format!("{tag} split-{split_sz}B"), len, len, || run_step_split::<true, _>(&mut make_dec(), black_box(buf), split_sz).0);
}

fn run_extended_benchmarks(
    runner: &mut BenchRunner,
    fc: BodyConfig,
    sc: SecureBodyConfig,
    payloads: &BodyPayloads,
) {
    // 1. Unified BodyDecoder & SecureBodyDecoder across CL, Chunked, CloseDelimited, and reset().
    for (label, buf) in [("cl-small", payloads.cl_small.as_slice()), ("cl-large", payloads.cl_large.as_slice())] {
        let len = buf.len();
        bench_body_dec_pair::<false, _, _>(runner, label, buf, len, || BodyDecoder::new(Framing::ContentLength(len as u64), fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::ContentLength(len as u64), sc).unwrap());
    }
    for (label, wire, body) in [("chunk-small", payloads.cs.as_slice(), payloads.cs_body), ("chunk-large", payloads.cl.as_slice(), payloads.cl_body)] {
        bench_body_dec_pair::<false, _, _>(runner, label, wire, body, || BodyDecoder::new(Framing::Chunked, fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap());
    }
    for (label, buf) in [("close-small", payloads.cl_small.as_slice()), ("close-large", payloads.cl_large.as_slice())] {
        bench_body_dec_pair::<true, _, _>(runner, label, buf, buf.len(), || BodyDecoder::new(Framing::CloseDelimited, fc).unwrap(), || SecureBodyDecoder::new(SecureFraming::CloseDelimited, sc).unwrap());
    }
    bench_keepalive(
        runner, "body-dec keepalive-reset", payloads, &mut BodyDecoder::new(Framing::NoBody, fc).unwrap(),
        |d, n| d.reset(Framing::ContentLength(n)).unwrap(), |d| d.reset(Framing::Chunked).unwrap(), |d| d.reset(Framing::CloseDelimited).unwrap(),
    );
    bench_keepalive(
        runner, "sec-body-dec keepalive-reset", payloads, &mut SecureBodyDecoder::new(SecureFraming::NoBody, sc).unwrap(),
        |d, n| d.reset(SecureFraming::ContentLength(n)).unwrap(), |d| d.reset(SecureFraming::Chunked).unwrap(), |d| d.reset(SecureFraming::CloseDelimited).unwrap(),
    );

    // 2. In-place chunked decoders (preallocated mutable scratch buffer, zero allocs in loop).
    let mut scratch = vec![0u8; payloads.clt.len().max(payloads.cl.len())];
    for (label, wire, body) in [("chunk-small", payloads.cs.as_slice(), payloads.cs_body), ("chunk-large", payloads.cl.as_slice(), payloads.cl_body)] {
        bench_in_place_variant(runner, &format!("in-place {label}"), wire, body, &mut scratch, |w| decode_chunked_in_place(w, &fc).unwrap(), || InPlaceChunkedDecoder::new(fc));
        bench_in_place_variant(runner, &format!("sec-in-place {label}"), wire, body, &mut scratch, |w| decode_secure_chunked_in_place(w, &sc).unwrap(), || SecureInPlaceChunkedDecoder::new(sc));
    }

    // 3. Eager chunked-with-trailers & TrailerIter / SecureTrailerIter.
    for (label, wire, body) in [("chunk-small-trl", payloads.cst.as_slice(), payloads.cst_body), ("chunk-large-trl", payloads.clt.as_slice(), payloads.clt_body)] {
        runner.run(&format!("{label} eager-trailers"), wire.len(), body, || {
            let mut n = 0usize;
            n + black_box(decode_chunked_with_trailers(black_box(wire), &fc, |s| n += s.len()).unwrap().trailers).len()
        });
        runner.run(&format!("{label} sec-eager-trl"), wire.len(), body, || {
            let mut n = 0usize;
            n + black_box(decode_secure_chunked_with_trailers(black_box(wire), &sc, |s| n += s.len()).unwrap().trailers).len()
        });
    }
    for (label, raw) in [("small (2 hdrs)", TRAILERS_SMALL), ("large (8 hdrs)", TRAILERS_LARGE)] {
        bench_trailer_iter(runner, &format!("trailer-iter {label}"), raw, |b| TrailerIter::new(b, fc));
        bench_trailer_iter(runner, &format!("sec-trailer-iter {label}"), raw, |b| SecureTrailerIter::new(b, sc));
    }

    // 4. CloseDelimitedDecoder & SecureCloseDelimitedDecoder (full & split + finish_eof).
    for (label, buf, split_sz) in [("small", payloads.cl_small.as_slice(), 128usize), ("large", payloads.cl_large.as_slice(), 4096usize)] {
        bench_close_delim_variant(runner, &format!("close-delim {label}"), buf, split_sz, || CloseDelimitedDecoder::new(fc));
        bench_close_delim_variant(runner, &format!("sec-close-delim {label}"), buf, split_sz, || SecureCloseDelimitedDecoder::new(sc));
    }
}

fn main() {
    let Some((cli, preloaded_baseline)) = init_baseline_cli("bodybench") else {
        return;
    };
    let mut runner = BenchRunner::new(!cli.json);
    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    let mut payloads = BodyPayloads::build();

    // Startup correctness & parity checks across all decoders and payloads.
    verify_all(fc, sc, &payloads);

    run_all_benchmarks(&mut runner, fc, sc, &mut payloads);

    let code = finish_benchmark(&cli, &runner.report, preloaded_baseline.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_body_decoders_and_trailers_agree() {
        let fc = BodyConfig::default();
        let sc = SecureBodyConfig::default();
        let payloads = BodyPayloads::build();
        verify_all(fc, sc, &payloads);
    }

    #[test]
    fn split_streaming_edge_buffer_sizes() {
        fn assert_step<const EOF: bool, D: StepDecoder>(mut d: D, buf: &[u8], read_sz: usize, exp: (usize, usize, usize), tag: &str) {
            assert_eq!(run_step_split::<EOF, _>(&mut d, buf, read_sz), exp, "{tag} split failed at read_sz={read_sz}");
            if EOF {
                assert!(d.is_done_ok(), "{tag} split not done at read_sz={read_sz}");
            }
        }

        let (fc, sc) = (BodyConfig::default(), SecureBodyConfig::default());
        let (cst, cst_body) = chunked_with_trailers(8, 64, TRAILERS_SMALL);
        let exp_cst = (cst_body, cst.len(), TRAILERS_SMALL.len());
        let mut scratch = vec![0u8; cst.len()];
        for read_sz in [1usize, 7, 19, 64, 257] {
            assert_step::<false, _>(ChunkedDecoder::new(fc), &cst, read_sz, exp_cst, "chunked");
            assert_step::<false, _>(SecureChunkedDecoder::new(sc), &cst, read_sz, exp_cst, "secure chunked");
            assert_eq!(run_in_place_split(InPlaceChunkedDecoder::new(fc), &mut scratch, &cst, read_sz), exp_cst, "in-place split failed at read_sz={read_sz}");
            assert_eq!(run_in_place_split(SecureInPlaceChunkedDecoder::new(sc), &mut scratch, &cst, read_sz), exp_cst, "secure in-place split failed at read_sz={read_sz}");
            assert_step::<false, _>(BodyDecoder::new(Framing::Chunked, fc).unwrap(), &cst, read_sz, exp_cst, "body-dec chunked");
            assert_step::<false, _>(SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap(), &cst, read_sz, exp_cst, "sec-body-dec chunked");
        }
        let (cl_buf, exp_cl) = (vec![b'z'; 512], (512, 512, 0));
        for read_sz in [1usize, 13, 128, 512] {
            assert_step::<false, _>(ClDecoder::new(512, fc).unwrap(), &cl_buf, read_sz, exp_cl, "cl");
            assert_step::<false, _>(SecureClDecoder::new(512, sc).unwrap(), &cl_buf, read_sz, exp_cl, "secure cl");
            assert_step::<false, _>(BodyDecoder::new(Framing::ContentLength(512), fc).unwrap(), &cl_buf, read_sz, exp_cl, "body-dec cl");
            assert_step::<false, _>(SecureBodyDecoder::new(SecureFraming::ContentLength(512), sc).unwrap(), &cl_buf, read_sz, exp_cl, "sec-body-dec cl");
            assert_step::<true, _>(CloseDelimitedDecoder::new(fc), &cl_buf, read_sz, exp_cl, "close-delim");
            assert_step::<true, _>(SecureCloseDelimitedDecoder::new(sc), &cl_buf, read_sz, exp_cl, "sec-close-delim");
        }
    }

    #[test]
    fn bench_runner_records_finite_positive_timings_for_all_workloads() {
        let fc = BodyConfig::default();
        let sc = SecureBodyConfig::default();
        let mut payloads = BodyPayloads::build();
        let mut runner = BenchRunner::with_timing(
            false,
            Duration::ZERO,
            Duration::from_micros(100),
            1,
            1,
        );

        run_all_benchmarks(&mut runner, fc, sc, &mut payloads);

        let expected_keys = [
            // 44 legacy baseline-compatible workloads (order and keys preserved).
            "chunk-small eager",
            "chunk-small lazy-full",
            "chunk-small step-full",
            "chunk-small step-split-64B",
            "chunk-small secure-eager",
            "chunk-small secure-step-full",
            "chunk-small secure-step-split-64B",
            "chunk-small lazy-first",
            "chunk-small secure-step-first",
            "chunk-large eager",
            "chunk-large lazy-full",
            "chunk-large step-full",
            "chunk-large step-split-1024B",
            "chunk-large secure-eager",
            "chunk-large secure-step-full",
            "chunk-large secure-step-split-1K",
            "chunk-large lazy-first",
            "chunk-large secure-step-first",
            "chunk-large eager-1st-only-equiv",
            "chunk-small-trl eager",
            "chunk-small-trl step-full",
            "chunk-small-trl secure-eager",
            "chunk-small-trl secure-step-full",
            "chunk-small-trl secure-step-split",
            "chunk-large-trl eager",
            "chunk-large-trl step-full",
            "chunk-large-trl secure-eager",
            "chunk-large-trl secure-step-full",
            "chunk-large-trl secure-step-split",
            "validate-trailers small (2 hdrs)",
            "validate-trailers large (8 hdrs)",
            "cl-small slice",
            "cl-small step-full",
            "cl-small step-split-128B",
            "cl-small secure-slice",
            "cl-small secure-step-full",
            "cl-small secure-step-split-128B",
            "cl-large slice",
            "cl-large step-full",
            "cl-large step-split-4096B",
            "cl-large memcpy-baseline",
            "cl-large secure-slice",
            "cl-large secure-step-full",
            "cl-large secure-step-split-4096B",
            // 38 extended workloads covering all 12 newer public body APIs.
            "body-dec cl-small full",
            "sec-body-dec cl-small full",
            "body-dec cl-large full",
            "sec-body-dec cl-large full",
            "body-dec chunk-small full",
            "sec-body-dec chunk-small full",
            "body-dec chunk-large full",
            "sec-body-dec chunk-large full",
            "body-dec close-small full",
            "sec-body-dec close-small full",
            "body-dec close-large full",
            "sec-body-dec close-large full",
            "body-dec keepalive-reset",
            "sec-body-dec keepalive-reset",
            "in-place chunk-small oneshot",
            "in-place chunk-small step",
            "sec-in-place chunk-small oneshot",
            "sec-in-place chunk-small step",
            "in-place chunk-large oneshot",
            "in-place chunk-large step",
            "sec-in-place chunk-large oneshot",
            "sec-in-place chunk-large step",
            "chunk-small-trl eager-trailers",
            "chunk-small-trl sec-eager-trl",
            "chunk-large-trl eager-trailers",
            "chunk-large-trl sec-eager-trl",
            "trailer-iter small (2 hdrs)",
            "sec-trailer-iter small (2 hdrs)",
            "trailer-iter large (8 hdrs)",
            "sec-trailer-iter large (8 hdrs)",
            "close-delim small full",
            "close-delim small split-128B",
            "sec-close-delim small full",
            "sec-close-delim small split-128B",
            "close-delim large full",
            "close-delim large split-4096B",
            "sec-close-delim large full",
            "sec-close-delim large split-4096B",
        ];

        assert_eq!(expected_keys.len(), 82);
        assert_eq!(runner.report.binary, "bodybench");
        assert_eq!(runner.report.schema_version, bench::SCHEMA_VERSION);
        assert_eq!(runner.report.results.len(), expected_keys.len());

        let actual_keys: Vec<&str> = runner
            .report
            .results
            .iter()
            .map(|entry| entry.key.as_str())
            .collect();
        assert_eq!(actual_keys, expected_keys);

        for entry in &runner.report.results {
            assert!(
                entry.ns_per_iter.is_finite() && entry.ns_per_iter > 0.0,
                "expected finite positive ns_per_iter for '{}', got {}",
                entry.key,
                entry.ns_per_iter
            );
            let expected_role = if entry.key == "cl-large memcpy-baseline" {
                BenchRole::Reference
            } else {
                BenchRole::Gated
            };
            assert_eq!(
                entry.role, expected_role,
                "unexpected role for '{}'",
                entry.key
            );
        }

        bench::format_json(&runner.report).expect("report should serialize to valid JSON");
    }
}
