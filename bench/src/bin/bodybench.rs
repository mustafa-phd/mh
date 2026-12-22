use std::hint::black_box;
use std::time::Duration;

use bench::{
    bench_ns_per_iter, build_chunked_payload as chunked,
    build_chunked_payload_with_trailers as chunked_with_trailers, finish_benchmark,
    init_baseline_cli, run_step_full, run_step_full_with_trailers, BenchReport, StepDecoder,
};
use marbhttp_body::{
    decode_chunked_with, decode_cl, BodyConfig, ChunkedDecoder, ClDecoder, Step,
};
use marbhttp_body_secure::{
    decode_secure_chunked_with, decode_secure_cl, validate_trailers, SecureBodyConfig,
    SecureChunkedDecoder, SecureClDecoder,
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

fn verify_all(fc: BodyConfig, sc: SecureBodyConfig, p: &BodyPayloads) {
    // Chunked parity (both trailer-free and trailer-bearing).
    for (label, wire, expected_body, expected_trailers, split_sz) in [
        ("chunk-small", p.cs.as_slice(), p.cs_body, &[][..], 64usize),
        ("chunk-large", p.cl.as_slice(), p.cl_body, &[][..], 1024usize),
        ("chunk-small-trailers", p.cst.as_slice(), p.cst_body, TRAILERS_SMALL, 64usize),
        ("chunk-large-trailers", p.clt.as_slice(), p.clt_body, TRAILERS_LARGE, 1024usize),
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
            let (_, pos, got_trailers) =
                run_step_full_with_trailers(SecureChunkedDecoder::new(sc), wire);
            assert_eq!(pos, wire.len());
            assert_eq!(got_trailers, expected_trailers);
        }
    }

    // Content-Length parity.
    for (label, buf, split_sz) in [
        ("cl-small", p.cl_small.as_slice(), 128usize),
        ("cl-large", p.cl_large.as_slice(), 4096usize),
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

    fn run<F: FnMut() -> usize>(&mut self, name: &str, inlen: usize, bodylen: usize, f: F) {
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
        self.report.push(name, inlen, ns);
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
            || run_chunked_step_split(black_box(wire), fc, spec.split_sz).0,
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
        run_secure_chunked_step_split(black_box(wire), sc, spec.split_sz).0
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
        run_cl_step_split(black_box(buf), fc, split_sz).0
    });
    if let Some(dst) = copy_buf {
        runner.run(&format!("{prefix} memcpy-baseline"), len, len, || {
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
        || run_secure_cl_step_split(black_box(buf), sc, split_sz).0,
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

    black_box(&mut payloads.cl_small);
    black_box(&mut payloads.cl_large);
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

    #[test]
    fn bench_runner_records_finite_positive_timings_for_all_44_workloads() {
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
        ];

        assert_eq!(expected_keys.len(), 44);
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
        }

        bench::format_json(&runner.report).expect("report should serialize to valid JSON");
    }
}
