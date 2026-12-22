use std::hint::black_box;
use std::time::Instant;

use bench::{
    baseline_usage_options, finish_benchmark, parse_baseline_args, preload_baseline, BenchReport,
};
use marbhttp_body::{
    decode_chunked_with, decode_cl, BodyConfig, ChunkedDecoder, ClDecoder, Step,
};
use marbhttp_body_secure::{
    decode_secure_chunked_with, decode_secure_cl, validate_trailers, SecureBodyConfig,
    SecureChunkedDecoder, SecureClDecoder,
};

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

fn med(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn chunked(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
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

fn chunked_with_trailers(nchunks: usize, size: usize, trailers: &[u8]) -> (Vec<u8>, usize) {
    let (mut v, body) = chunked(nchunks, size);
    v.truncate(v.len() - 2);
    v.extend_from_slice(trailers);
    v.extend_from_slice(b"\r\n");
    (v, body)
}

#[inline]
fn run_chunked_step_full(wire: &[u8], fc: BodyConfig) -> (usize, usize, usize) {
    let mut d = ChunkedDecoder::new(fc);
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step(&wire[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full chunked buffer"),
        }
    }
}

#[inline]
fn run_chunked_step_split(wire: &[u8], fc: BodyConfig, read_size: usize) -> (usize, usize, usize) {
    let mut d = ChunkedDecoder::new(fc);
    let mut pos = 0usize;
    let mut avail = read_size.min(wire.len());
    let mut n = 0usize;
    loop {
        match d.step(&wire[pos..avail]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(
                    avail < wire.len() || consumed > 0,
                    "stalled split chunked stream"
                );
                avail = (avail + read_size).min(wire.len());
            }
        }
    }
}

#[inline]
fn run_secure_chunked_step_full(wire: &[u8], sc: SecureBodyConfig) -> (usize, usize, usize) {
    let mut d = SecureChunkedDecoder::new(sc);
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step(&wire[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { .. } => {
                panic!("unexpected Incomplete on full secure chunked buffer")
            }
        }
    }
}

#[inline]
fn run_secure_chunked_step_split(
    wire: &[u8],
    sc: SecureBodyConfig,
    read_size: usize,
) -> (usize, usize, usize) {
    let mut d = SecureChunkedDecoder::new(sc);
    let mut pos = 0usize;
    let mut avail = read_size.min(wire.len());
    let mut n = 0usize;
    loop {
        match d.step(&wire[pos..avail]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(
                    avail < wire.len() || consumed > 0,
                    "stalled split secure chunked stream"
                );
                avail = (avail + read_size).min(wire.len());
            }
        }
    }
}

#[inline]
fn run_cl_step_full(buf: &[u8], fc: BodyConfig) -> (usize, usize) {
    let mut d = ClDecoder::new(buf.len() as u64, fc).unwrap();
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step(&buf[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                return (n, pos);
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full CL buffer"),
        }
    }
}

#[inline]
fn run_cl_step_split(buf: &[u8], fc: BodyConfig, read_size: usize) -> (usize, usize) {
    let mut d = ClDecoder::new(buf.len() as u64, fc).unwrap();
    let mut pos = 0usize;
    let mut avail = read_size.min(buf.len());
    let mut n = 0usize;
    loop {
        match d.step(&buf[pos..avail]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
                if pos == avail && avail < buf.len() {
                    avail = (avail + read_size).min(buf.len());
                }
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                return (n, pos);
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(avail < buf.len(), "stalled split CL stream");
                avail = (avail + read_size).min(buf.len());
            }
        }
    }
}

#[inline]
fn run_secure_cl_step_full(buf: &[u8], sc: SecureBodyConfig) -> (usize, usize) {
    let mut d = SecureClDecoder::new(buf.len() as u64, sc).unwrap();
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step(&buf[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                return (n, pos);
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full secure CL buffer"),
        }
    }
}

#[inline]
fn run_secure_cl_step_split(buf: &[u8], sc: SecureBodyConfig, read_size: usize) -> (usize, usize) {
    let mut d = SecureClDecoder::new(buf.len() as u64, sc).unwrap();
    let mut pos = 0usize;
    let mut avail = read_size.min(buf.len());
    let mut n = 0usize;
    loop {
        match d.step(&buf[pos..avail]).unwrap() {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
                if pos == avail && avail < buf.len() {
                    avail = (avail + read_size).min(buf.len());
                }
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                return (n, pos);
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(avail < buf.len(), "stalled split secure CL stream");
                avail = (avail + read_size).min(buf.len());
            }
        }
    }
}

struct BodyPayloads<'a> {
    cs: &'a [u8],
    cs_body: usize,
    cl: &'a [u8],
    cl_body: usize,
    cst: &'a [u8],
    cst_body: usize,
    clt: &'a [u8],
    clt_body: usize,
    cl_small: &'a [u8],
    cl_large: &'a [u8],
}

fn verify_all(fc: BodyConfig, sc: SecureBodyConfig, p: &BodyPayloads<'_>) {
    // Trailer-free chunked parity.
    for (label, wire, expected_body, split_sz) in [
        ("chunk-small", p.cs, p.cs_body, 64usize),
        ("chunk-large", p.cl, p.cl_body, 1024usize),
    ] {
        let mut n = 0usize;
        let consumed = decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap();
        assert_eq!((n, consumed), (expected_body, wire.len()), "{} eager", label);

        let mut sec_n = 0usize;
        let sec_consumed = decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!(
            (sec_n, sec_consumed),
            (expected_body, wire.len()),
            "{} secure-eager",
            label
        );

        assert_eq!(
            run_chunked_step_full(wire, fc),
            (expected_body, wire.len(), 0),
            "{} step-full",
            label
        );
        assert_eq!(
            run_chunked_step_split(wire, fc, split_sz),
            (expected_body, wire.len(), 0),
            "{} step-split",
            label
        );
        assert_eq!(
            run_secure_chunked_step_full(wire, sc),
            (expected_body, wire.len(), 0),
            "{} secure-step-full",
            label
        );
        assert_eq!(
            run_secure_chunked_step_split(wire, sc, split_sz),
            (expected_body, wire.len(), 0),
            "{} secure-step-split",
            label
        );
    }

    // Trailer-bearing chunked parity.
    for (label, wire, expected_body, expected_trailers, split_sz) in [
        (
            "chunk-small-trailers",
            p.cst,
            p.cst_body,
            TRAILERS_SMALL,
            64usize,
        ),
        (
            "chunk-large-trailers",
            p.clt,
            p.clt_body,
            TRAILERS_LARGE,
            1024usize,
        ),
    ] {
        let mut n = 0usize;
        let consumed = decode_chunked_with(wire, &fc, |s| n += s.len()).unwrap();
        assert_eq!((n, consumed), (expected_body, wire.len()), "{} eager", label);

        let mut sec_n = 0usize;
        let sec_consumed = decode_secure_chunked_with(wire, &sc, |s| sec_n += s.len()).unwrap();
        assert_eq!(
            (sec_n, sec_consumed),
            (expected_body, wire.len()),
            "{} secure-eager",
            label
        );

        assert_eq!(
            run_chunked_step_full(wire, fc),
            (expected_body, wire.len(), expected_trailers.len()),
            "{} step-full",
            label
        );
        assert_eq!(
            run_chunked_step_split(wire, fc, split_sz),
            (expected_body, wire.len(), expected_trailers.len()),
            "{} step-split",
            label
        );
        assert_eq!(
            run_secure_chunked_step_full(wire, sc),
            (expected_body, wire.len(), expected_trailers.len()),
            "{} secure-step-full",
            label
        );
        assert_eq!(
            run_secure_chunked_step_split(wire, sc, split_sz),
            (expected_body, wire.len(), expected_trailers.len()),
            "{} secure-step-split",
            label
        );

        // Verify exact trailer bytes yielded by SecureChunkedDecoder::step().
        let mut d = SecureChunkedDecoder::new(sc);
        let mut pos = 0usize;
        let mut got_trailers = Vec::new();
        loop {
            match d.step(&wire[pos..]).unwrap() {
                Step::Data { consumed, .. } => pos += consumed,
                Step::End { trailers, consumed } => {
                    pos += consumed;
                    got_trailers.extend_from_slice(trailers);
                    break;
                }
                Step::Incomplete { .. } => panic!("unexpected Incomplete on {}", label),
            }
        }
        assert_eq!(pos, wire.len());
        assert_eq!(got_trailers.as_slice(), expected_trailers);
    }

    // Content-Length parity.
    for (label, buf, split_sz) in [
        ("cl-small", p.cl_small, 128usize),
        ("cl-large", p.cl_large, 4096usize),
    ] {
        let len = buf.len();
        assert_eq!(decode_cl(buf, len as u64, &fc).unwrap().len(), len);
        assert_eq!(decode_secure_cl(buf, len as u64, &sc).unwrap().len(), len);
        assert_eq!(run_cl_step_full(buf, fc), (len, len), "{} step-full", label);
        assert_eq!(
            run_cl_step_split(buf, fc, split_sz),
            (len, len),
            "{} step-split",
            label
        );
        assert_eq!(
            run_secure_cl_step_full(buf, sc),
            (len, len),
            "{} secure-step-full",
            label
        );
        assert_eq!(
            run_secure_cl_step_split(buf, sc, split_sz),
            (len, len),
            "{} secure-step-split",
            label
        );
    }

    // Direct trailer validation checks.
    validate_trailers(TRAILERS_SMALL, &sc).unwrap();
    validate_trailers(TRAILERS_LARGE, &sc).unwrap();
}

struct BenchRunner {
    print_output: bool,
    report: BenchReport,
}

impl BenchRunner {
    fn new(print_output: bool) -> Self {
        Self {
            print_output,
            report: BenchReport::new("bodybench"),
        }
    }

    fn run<F: FnMut() -> usize>(
        &mut self,
        name: &str,
        inlen: usize,
        bodylen: usize,
        it: usize,
        mut f: F,
    ) {
        for _ in 0..2000 {
            let _ = f();
        }
        let mut t = Vec::new();
        let mut sum = 0usize;
        for _ in 0..3 {
            sum = 0;
            let s = Instant::now();
            for _ in 0..it {
                sum += black_box(f());
            }
            t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9);
        }
        let ns = med(&mut t);
        if self.print_output {
            println!(
                "{:<34} in={:<6} body={:<6} {:>9.1}ns sum={}",
                name, inlen, bodylen, ns, sum
            );
        }
        self.report.push(name, inlen, ns);
    }
}

fn main() {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if cli.help {
        eprintln!(
            "Usage: bodybench [OPTIONS]\n\nOptions:\n{}",
            baseline_usage_options()
        );
        return;
    }
    let preloaded_baseline = preload_baseline(&cli, "bodybench").unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    let mut runner = BenchRunner::new(!cli.json);
    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    let (cs, cs_body) = chunked(8, 64);
    let (cl, cl_body) = chunked(64, 1024);
    let (cst, cst_body) = chunked_with_trailers(8, 64, TRAILERS_SMALL);
    let (clt, clt_body) = chunked_with_trailers(64, 1024, TRAILERS_LARGE);
    let mut cl_small = vec![b'x'; 512];
    let mut cl_large = vec![b'x'; 65536];
    let mut copy_buf = vec![0u8; 65536];

    // Startup correctness & parity checks across all decoders and payloads.
    verify_all(
        fc,
        sc,
        &BodyPayloads {
            cs: &cs,
            cs_body,
            cl: &cl,
            cl_body,
            cst: &cst,
            cst_body,
            clt: &clt,
            clt_body,
            cl_small: &cl_small,
            cl_large: &cl_large,
        },
    );

    // Chunked small (trailer-free).
    let it = 2_000_000;
    runner.run("chunk-small eager", cs.len(), cs_body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(&cs), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-small lazy-full", cs.len(), cs_body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut n = 0usize;
        loop {
            match d.step(&cs[pos..]).unwrap() {
                Step::Data { data: s, consumed } => {
                    pos += consumed;
                    n += s.len();
                }
                Step::End { consumed, .. } => {
                    black_box(pos + consumed);
                    break;
                }
                Step::Incomplete { .. } => panic!("unexpected Incomplete"),
            }
        }
        n
    });
    runner.run("chunk-small step-full", cs.len(), cs_body, it, || {
        run_chunked_step_full(black_box(&cs), fc).0
    });
    runner.run("chunk-small step-split-64B", cs.len(), cs_body, it / 4, || {
        run_chunked_step_split(black_box(&cs), fc, 64).0
    });
    runner.run("chunk-small secure-eager", cs.len(), cs_body, it, || {
        let mut n = 0usize;
        decode_secure_chunked_with(black_box(&cs), &sc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-small secure-step-full", cs.len(), cs_body, it, || {
        run_secure_chunked_step_full(black_box(&cs), sc).0
    });
    runner.run(
        "chunk-small secure-step-split-64B",
        cs.len(),
        cs_body,
        it / 4,
        || run_secure_chunked_step_split(black_box(&cs), sc, 64).0,
    );
    runner.run("chunk-small lazy-first", cs.len(), cs_body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        match d.step(black_box(&cs)).unwrap() {
            Step::Data { data: s, .. } => s.len(),
            _ => 0,
        }
    });
    runner.run("chunk-small secure-step-first", cs.len(), cs_body, it, || {
        let mut d = SecureChunkedDecoder::new(sc);
        match d.step(black_box(&cs)).unwrap() {
            Step::Data { data, .. } => data.len(),
            _ => 0,
        }
    });

    // Chunked large (trailer-free).
    let it = 20_000;
    runner.run("chunk-large eager", cl.len(), cl_body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(&cl), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-large lazy-full", cl.len(), cl_body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut n = 0usize;
        loop {
            match d.step(&cl[pos..]).unwrap() {
                Step::Data { data: s, consumed } => {
                    pos += consumed;
                    n += s.len();
                }
                Step::End { consumed, .. } => {
                    black_box(pos + consumed);
                    break;
                }
                Step::Incomplete { .. } => panic!("unexpected Incomplete"),
            }
        }
        n
    });
    runner.run("chunk-large step-full", cl.len(), cl_body, it, || {
        run_chunked_step_full(black_box(&cl), fc).0
    });
    runner.run("chunk-large step-split-1024B", cl.len(), cl_body, it, || {
        run_chunked_step_split(black_box(&cl), fc, 1024).0
    });
    runner.run("chunk-large secure-eager", cl.len(), cl_body, it, || {
        let mut n = 0usize;
        decode_secure_chunked_with(black_box(&cl), &sc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-large secure-step-full", cl.len(), cl_body, it, || {
        run_secure_chunked_step_full(black_box(&cl), sc).0
    });
    runner.run(
        "chunk-large secure-step-split-1K",
        cl.len(),
        cl_body,
        it,
        || run_secure_chunked_step_split(black_box(&cl), sc, 1024).0,
    );
    runner.run("chunk-large lazy-first", cl.len(), cl_body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        match d.step(black_box(&cl)).unwrap() {
            Step::Data { data: s, .. } => s.len(),
            _ => 0,
        }
    });
    runner.run("chunk-large secure-step-first", cl.len(), cl_body, it, || {
        let mut d = SecureChunkedDecoder::new(sc);
        match d.step(black_box(&cl)).unwrap() {
            Step::Data { data, .. } => data.len(),
            _ => 0,
        }
    });
    runner.run(
        "chunk-large eager-1st-only-equiv",
        cl.len(),
        cl_body,
        it,
        || {
            let mut n = 0usize;
            decode_chunked_with(black_box(&cl), &fc, |s| n += s.len()).unwrap();
            n
        },
    );

    // Chunked with trailers.
    let it = 500_000;
    runner.run("chunk-small-trl eager", cst.len(), cst_body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(&cst), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-small-trl step-full", cst.len(), cst_body, it, || {
        run_chunked_step_full(black_box(&cst), fc).0
    });
    runner.run(
        "chunk-small-trl secure-eager",
        cst.len(),
        cst_body,
        it,
        || {
            let mut n = 0usize;
            decode_secure_chunked_with(black_box(&cst), &sc, |s| n += s.len()).unwrap();
            n
        },
    );
    runner.run(
        "chunk-small-trl secure-step-full",
        cst.len(),
        cst_body,
        it,
        || run_secure_chunked_step_full(black_box(&cst), sc).0,
    );
    runner.run(
        "chunk-small-trl secure-step-split",
        cst.len(),
        cst_body,
        it / 2,
        || run_secure_chunked_step_split(black_box(&cst), sc, 64).0,
    );

    let it = 20_000;
    runner.run("chunk-large-trl eager", clt.len(), clt_body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(&clt), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run("chunk-large-trl step-full", clt.len(), clt_body, it, || {
        run_chunked_step_full(black_box(&clt), fc).0
    });
    runner.run(
        "chunk-large-trl secure-eager",
        clt.len(),
        clt_body,
        it,
        || {
            let mut n = 0usize;
            decode_secure_chunked_with(black_box(&clt), &sc, |s| n += s.len()).unwrap();
            n
        },
    );
    runner.run(
        "chunk-large-trl secure-step-full",
        clt.len(),
        clt_body,
        it,
        || run_secure_chunked_step_full(black_box(&clt), sc).0,
    );
    runner.run(
        "chunk-large-trl secure-step-split",
        clt.len(),
        clt_body,
        it,
        || run_secure_chunked_step_split(black_box(&clt), sc, 1024).0,
    );

    // Direct trailer validation.
    let it = 1_000_000;
    runner.run(
        "validate-trailers small (2 hdrs)",
        TRAILERS_SMALL.len(),
        0,
        it,
        || {
            validate_trailers(black_box(TRAILERS_SMALL), &sc).unwrap();
            TRAILERS_SMALL.len()
        },
    );
    runner.run(
        "validate-trailers large (8 hdrs)",
        TRAILERS_LARGE.len(),
        0,
        it / 4,
        || {
            validate_trailers(black_box(TRAILERS_LARGE), &sc).unwrap();
            TRAILERS_LARGE.len()
        },
    );

    // CL.
    let it = 2_000_000;
    runner.run("cl-small slice", cl_small.len(), 512, it, || {
        decode_cl(black_box(&cl_small), 512, &fc).unwrap().len()
    });
    runner.run("cl-small step-full", cl_small.len(), 512, it, || {
        run_cl_step_full(black_box(&cl_small), fc).0
    });
    runner.run("cl-small step-split-128B", cl_small.len(), 512, it, || {
        run_cl_step_split(black_box(&cl_small), fc, 128).0
    });
    runner.run("cl-small secure-slice", cl_small.len(), 512, it, || {
        decode_secure_cl(black_box(&cl_small), 512, &sc)
            .unwrap()
            .len()
    });
    runner.run("cl-small secure-step-full", cl_small.len(), 512, it, || {
        run_secure_cl_step_full(black_box(&cl_small), sc).0
    });
    runner.run(
        "cl-small secure-step-split-128B",
        cl_small.len(),
        512,
        it,
        || run_secure_cl_step_split(black_box(&cl_small), sc, 128).0,
    );

    let it = 20_000;
    runner.run("cl-large slice", cl_large.len(), 65536, it, || {
        decode_cl(black_box(&cl_large), 65536, &fc).unwrap().len()
    });
    runner.run("cl-large step-full", cl_large.len(), 65536, it, || {
        run_cl_step_full(black_box(&cl_large), fc).0
    });
    runner.run("cl-large step-split-4096B", cl_large.len(), 65536, it, || {
        run_cl_step_split(black_box(&cl_large), fc, 4096).0
    });
    runner.run("cl-large memcpy-baseline", cl_large.len(), 65536, it, || {
        copy_buf.copy_from_slice(black_box(&cl_large));
        black_box(&copy_buf);
        copy_buf.len()
    });
    runner.run("cl-large secure-slice", cl_large.len(), 65536, it, || {
        decode_secure_cl(black_box(&cl_large), 65536, &sc)
            .unwrap()
            .len()
    });
    runner.run("cl-large secure-step-full", cl_large.len(), 65536, it, || {
        run_secure_cl_step_full(black_box(&cl_large), sc).0
    });
    runner.run(
        "cl-large secure-step-split-4096B",
        cl_large.len(),
        65536,
        it,
        || run_secure_cl_step_split(black_box(&cl_large), sc, 4096).0,
    );

    black_box(&mut cl_small);
    black_box(&mut cl_large);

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
        let (cs, cs_body) = chunked(8, 64);
        let (cl, cl_body) = chunked(64, 1024);
        let (cst, cst_body) = chunked_with_trailers(8, 64, TRAILERS_SMALL);
        let (clt, clt_body) = chunked_with_trailers(64, 1024, TRAILERS_LARGE);
        let cl_small = vec![b'x'; 512];
        let cl_large = vec![b'x'; 65536];

        verify_all(
            fc,
            sc,
            &BodyPayloads {
                cs: &cs,
                cs_body,
                cl: &cl,
                cl_body,
                cst: &cst,
                cst_body,
                clt: &clt,
                clt_body,
                cl_small: &cl_small,
                cl_large: &cl_large,
            },
        );
    }

    #[test]
    fn split_streaming_edge_buffer_sizes() {
        let fc = BodyConfig::default();
        let sc = SecureBodyConfig::default();
        let (cst, cst_body) = chunked_with_trailers(8, 64, TRAILERS_SMALL);
        for read_sz in [1usize, 7, 19, 64, 257] {
            assert_eq!(
                run_chunked_step_split(&cst, fc, read_sz),
                (cst_body, cst.len(), TRAILERS_SMALL.len()),
                "chunked split failed at read_sz={}",
                read_sz
            );
            assert_eq!(
                run_secure_chunked_step_split(&cst, sc, read_sz),
                (cst_body, cst.len(), TRAILERS_SMALL.len()),
                "secure chunked split failed at read_sz={}",
                read_sz
            );
        }
        let cl_buf = vec![b'z'; 512];
        for read_sz in [1usize, 13, 128, 512] {
            assert_eq!(run_cl_step_split(&cl_buf, fc, read_sz), (512, 512));
            assert_eq!(run_secure_cl_step_split(&cl_buf, sc, read_sz), (512, 512));
        }
    }
}
