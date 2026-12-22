use std::hint::black_box;
use std::time::Instant;

use bench::{
    build_chunked_payload as chunked, build_chunked_payload_with_trailers as chunked_with_trailers,
    finish_benchmark, init_baseline_cli, median, BenchReport,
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

trait StepDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool;
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a>;
}

impl StepDecoder for ChunkedDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = false;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for SecureChunkedDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = false;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for ClDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = true;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for SecureClDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = true;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

#[inline]
fn run_step_full<D: StepDecoder>(mut d: D, buf: &[u8]) -> (usize, usize, usize) {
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
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer"),
        }
    }
}

#[inline]
fn run_step_split<D: StepDecoder>(
    mut d: D,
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
                return (n, pos, black_box(trailers).len());
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(
                    avail < buf.len() || (!D::ADVANCE_ON_DATA_BOUNDARY && consumed > 0),
                    "stalled split stream"
                );
                avail = (avail + read_size).min(buf.len());
            }
        }
    }
}

#[inline]
fn run_chunked_step_split(wire: &[u8], fc: BodyConfig, read_size: usize) -> (usize, usize, usize) {
    run_step_split(ChunkedDecoder::new(fc), wire, read_size)
}

#[inline]
fn run_secure_chunked_step_split(
    wire: &[u8],
    sc: SecureBodyConfig,
    read_size: usize,
) -> (usize, usize, usize) {
    run_step_split(SecureChunkedDecoder::new(sc), wire, read_size)
}

#[inline]
fn run_cl_step_split(buf: &[u8], fc: BodyConfig, read_size: usize) -> (usize, usize) {
    let (n, pos, _) = run_step_split(ClDecoder::new(buf.len() as u64, fc).unwrap(), buf, read_size);
    (n, pos)
}

#[inline]
fn run_secure_cl_step_split(buf: &[u8], sc: SecureBodyConfig, read_size: usize) -> (usize, usize) {
    let (n, pos, _) =
        run_step_split(SecureClDecoder::new(buf.len() as u64, sc).unwrap(), buf, read_size);
    (n, pos)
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
    // Chunked parity (both trailer-free and trailer-bearing).
    for (label, wire, expected_body, expected_trailers, split_sz) in [
        ("chunk-small", p.cs, p.cs_body, &[][..], 64usize),
        ("chunk-large", p.cl, p.cl_body, &[][..], 1024usize),
        ("chunk-small-trailers", p.cst, p.cst_body, TRAILERS_SMALL, 64usize),
        ("chunk-large-trailers", p.clt, p.clt_body, TRAILERS_LARGE, 1024usize),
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

        let expected = (expected_body, wire.len(), expected_trailers.len());
        assert_eq!(
            run_step_full(ChunkedDecoder::new(fc), wire),
            expected,
            "{} step-full",
            label
        );
        assert_eq!(
            run_chunked_step_split(wire, fc, split_sz),
            expected,
            "{} step-split",
            label
        );
        assert_eq!(
            run_step_full(SecureChunkedDecoder::new(sc), wire),
            expected,
            "{} secure-step-full",
            label
        );
        assert_eq!(
            run_secure_chunked_step_split(wire, sc, split_sz),
            expected,
            "{} secure-step-split",
            label
        );

        if !expected_trailers.is_empty() {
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
    }

    // Content-Length parity.
    for (label, buf, split_sz) in [
        ("cl-small", p.cl_small, 128usize),
        ("cl-large", p.cl_large, 4096usize),
    ] {
        let len = buf.len();
        assert_eq!(decode_cl(buf, len as u64, &fc).unwrap().len(), len);
        assert_eq!(decode_secure_cl(buf, len as u64, &sc).unwrap().len(), len);
        assert_eq!(
            run_step_full(ClDecoder::new(len as u64, fc).unwrap(), buf),
            (len, len, 0),
            "{} step-full",
            label
        );
        assert_eq!(
            run_cl_step_split(buf, fc, split_sz),
            (len, len),
            "{} step-split",
            label
        );
        assert_eq!(
            run_step_full(SecureClDecoder::new(len as u64, sc).unwrap(), buf),
            (len, len, 0),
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
        let ns = median(&mut t);
        if self.print_output {
            println!(
                "{:<34} in={:<6} body={:<6} {:>9.1}ns sum={}",
                name, inlen, bodylen, ns, sum
            );
        }
        self.report.push(name, inlen, ns);
    }
}

struct ChunkedSuiteSpec<'a> {
    prefix: &'a str,
    wire: &'a [u8],
    body_len: usize,
    it: usize,
    split_sz: usize,
    split_it: usize,
    split_label: &'a str,
    sec_split_label: &'a str,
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
    let it = spec.it;

    runner.run(&format!("{p} eager"), wire.len(), body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run(&format!("{p} lazy-full"), wire.len(), body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        let mut pos = 0usize;
        let mut n = 0usize;
        loop {
            match d.step(&wire[pos..]).unwrap() {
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
    runner.run(&format!("{p} step-full"), wire.len(), body, it, || {
        run_step_full(ChunkedDecoder::new(fc), black_box(wire)).0
    });
    runner.run(
        &format!("{p} step-split-{}", spec.split_label),
        wire.len(),
        body,
        spec.split_it,
        || run_chunked_step_split(black_box(wire), fc, spec.split_sz).0,
    );
    runner.run(&format!("{p} secure-eager"), wire.len(), body, it, || {
        let mut n = 0usize;
        decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
        n
    });
    runner.run(&format!("{p} secure-step-full"), wire.len(), body, it, || {
        run_step_full(SecureChunkedDecoder::new(sc), black_box(wire)).0
    });
    runner.run(
        &format!("{p} secure-step-split-{}", spec.sec_split_label),
        wire.len(),
        body,
        spec.split_it,
        || run_secure_chunked_step_split(black_box(wire), sc, spec.split_sz).0,
    );
    runner.run(&format!("{p} lazy-first"), wire.len(), body, it, || {
        let mut d = ChunkedDecoder::new(fc);
        match d.step(black_box(wire)).unwrap() {
            Step::Data { data: s, .. } => s.len(),
            _ => 0,
        }
    });
    runner.run(&format!("{p} secure-step-first"), wire.len(), body, it, || {
        let mut d = SecureChunkedDecoder::new(sc);
        match d.step(black_box(wire)).unwrap() {
            Step::Data { data, .. } => data.len(),
            _ => 0,
        }
    });
    if spec.include_eager_equiv {
        runner.run(
            &format!("{p} eager-1st-only-equiv"),
            wire.len(),
            body,
            it,
            || {
                let mut n = 0usize;
                decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
                n
            },
        );
    }
}

struct TrailerSuiteSpec<'a> {
    prefix: &'a str,
    wire: &'a [u8],
    body_len: usize,
    it: usize,
    split_sz: usize,
    split_it: usize,
}

fn run_chunked_trailers_suite(
    runner: &mut BenchRunner,
    spec: &TrailerSuiteSpec<'_>,
    fc: BodyConfig,
    sc: SecureBodyConfig,
) {
    let prefix = spec.prefix;
    let wire = spec.wire;
    let body = spec.body_len;
    let it = spec.it;
    runner.run(&format!("{prefix} eager"), wire.len(), body, it, || {
        let mut n = 0usize;
        decode_chunked_with(black_box(wire), &fc, |s| n += s.len()).unwrap();
        n
    });
    runner.run(&format!("{prefix} step-full"), wire.len(), body, it, || {
        run_step_full(ChunkedDecoder::new(fc), black_box(wire)).0
    });
    runner.run(&format!("{prefix} secure-eager"), wire.len(), body, it, || {
        let mut n = 0usize;
        decode_secure_chunked_with(black_box(wire), &sc, |s| n += s.len()).unwrap();
        n
    });
    runner.run(&format!("{prefix} secure-step-full"), wire.len(), body, it, || {
        run_step_full(SecureChunkedDecoder::new(sc), black_box(wire)).0
    });
    runner.run(
        &format!("{prefix} secure-step-split"),
        wire.len(),
        body,
        spec.split_it,
        || run_secure_chunked_step_split(black_box(wire), sc, spec.split_sz).0,
    );
}

struct ClSuiteSpec<'a> {
    prefix: &'a str,
    buf: &'a [u8],
    it: usize,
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
    let it = spec.it;
    let split_sz = spec.split_sz;
    let len = buf.len();
    let len_u64 = len as u64;
    runner.run(&format!("{prefix} slice"), len, len, it, || {
        decode_cl(black_box(buf), len_u64, &fc).unwrap().len()
    });
    runner.run(&format!("{prefix} step-full"), len, len, it, || {
        run_step_full(ClDecoder::new(len_u64, fc).unwrap(), black_box(buf)).0
    });
    runner.run(&format!("{prefix} step-split-{split_sz}B"), len, len, it, || {
        run_cl_step_split(black_box(buf), fc, split_sz).0
    });
    if let Some(dst) = copy_buf {
        runner.run(&format!("{prefix} memcpy-baseline"), len, len, it, || {
            dst.copy_from_slice(black_box(buf));
            black_box(&*dst);
            dst.len()
        });
    }
    runner.run(&format!("{prefix} secure-slice"), len, len, it, || {
        decode_secure_cl(black_box(buf), len_u64, &sc)
            .unwrap()
            .len()
    });
    runner.run(&format!("{prefix} secure-step-full"), len, len, it, || {
        run_step_full(SecureClDecoder::new(len_u64, sc).unwrap(), black_box(buf)).0
    });
    runner.run(
        &format!("{prefix} secure-step-split-{split_sz}B"),
        len,
        len,
        it,
        || run_secure_cl_step_split(black_box(buf), sc, split_sz).0,
    );
}

fn main() {
    let Some((cli, preloaded_baseline)) = init_baseline_cli("bodybench") else {
        return;
    };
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

    // Chunked (trailer-free).
    run_chunked_suite(
        &mut runner,
        &ChunkedSuiteSpec {
            prefix: "chunk-small",
            wire: &cs,
            body_len: cs_body,
            it: 2_000_000,
            split_sz: 64,
            split_it: 500_000,
            split_label: "64B",
            sec_split_label: "64B",
            include_eager_equiv: false,
        },
        fc,
        sc,
    );
    run_chunked_suite(
        &mut runner,
        &ChunkedSuiteSpec {
            prefix: "chunk-large",
            wire: &cl,
            body_len: cl_body,
            it: 20_000,
            split_sz: 1024,
            split_it: 20_000,
            split_label: "1024B",
            sec_split_label: "1K",
            include_eager_equiv: true,
        },
        fc,
        sc,
    );

    // Chunked with trailers.
    run_chunked_trailers_suite(
        &mut runner,
        &TrailerSuiteSpec {
            prefix: "chunk-small-trl",
            wire: &cst,
            body_len: cst_body,
            it: 500_000,
            split_sz: 64,
            split_it: 250_000,
        },
        fc,
        sc,
    );
    run_chunked_trailers_suite(
        &mut runner,
        &TrailerSuiteSpec {
            prefix: "chunk-large-trl",
            wire: &clt,
            body_len: clt_body,
            it: 20_000,
            split_sz: 1024,
            split_it: 20_000,
        },
        fc,
        sc,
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
    run_cl_suite(
        &mut runner,
        &ClSuiteSpec {
            prefix: "cl-small",
            buf: &cl_small,
            it: 2_000_000,
            split_sz: 128,
        },
        fc,
        sc,
        None,
    );
    run_cl_suite(
        &mut runner,
        &ClSuiteSpec {
            prefix: "cl-large",
            buf: &cl_large,
            it: 20_000,
            split_sz: 4096,
        },
        fc,
        sc,
        Some(&mut copy_buf),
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
