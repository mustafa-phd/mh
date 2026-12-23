use std::hint::black_box;
use std::time::Duration;

use bench::{baseline_usage_options, bench_ns_per_iter, compare_reports_with_gate_all, format_json, load_report, preload_baseline, save_report, BaselineCli, BenchReport, BenchRole};
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint, parse_h3_frame, parse_quic_packet_header, validate_h3_request, H3Config, H3Connection, H3Event, H3Frame, H3FrameHeader, H3FrameType,
    QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader, QUIC_VERSION_1,
};
use marbhttp_header_secure::SecureConfig;

const STATIC_HEADERS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"accept", b"*/*"), (b"accept-encoding", b"gzip, deflate, br"), (b"cache-control", b"no-cache")];

const REQ_HEADERS: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"api.example.com"),
    (b":path", b"/v1/users/profile?include=roles&lang=en"),
    (b"content-type", b"application/json"),
    (b"content-length", b"64"),
    (b"user-agent", b"marbhttp-h3-bench/0.1"),
    (b"accept", b"application/json"),
    (b"x-request-id", b"req-0192837465abcdef"),
];

/// Representative 12-header HTTP/3 request block with static indices and Huffman literals.
const SECURE_REQ_12_HEADERS: &[(&[u8], &[u8])] = &[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"api.example.com"),
    (b":path", b"/v1/orders/2026/summary?limit=50&currency=USD"),
    (b"accept", b"application/json"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-language", b"en-US,en;q=0.9"),
    (b"cache-control", b"no-cache"),
    (b"user-agent", b"marbhttp-h3-bench/0.1"),
    (b"origin", b"https://app.example.com"),
    (b"x-request-id", b"req-0192837465abcdef"),
    (b"x-forwarded-proto", b"https"),
];

const DCID: &[u8] = b"\x01\x02\x03\x04\x05\x06\x07\x08";
const SCID: &[u8] = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22";

#[derive(Debug, Clone, Default)]
struct H3Cli {
    tsv: bool,
    base: BaselineCli,
}

fn parse_h3_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<H3Cli, String> {
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut cli = H3Cli::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--tsv" {
            cli.tsv = true;
        } else if !cli.base.try_consume_flag(&args, &mut i)? {
            return Err(format!("unknown argument '{}'", args[i]));
        }
        i += 1;
    }
    if cli.tsv && cli.base.json {
        return Err("--tsv and --json are mutually exclusive".into());
    }
    Ok(cli)
}

fn gib_per_sec(bytes: usize, ns: f64) -> f64 {
    if ns > 0.0 {
        (bytes as f64) / (ns * 1.073_741_824)
    } else {
        0.0
    }
}

fn format_tsv(report: &BenchReport) -> String {
    let mut out = String::from("workload\tns_per_op\tgibs\n");
    for e in &report.results {
        let gibs = gib_per_sec(e.payload_bytes, e.ns_per_iter);
        out.push_str(&format!("{}\t{:.3}\t{:.4}\n", e.key, e.ns_per_iter, gibs));
    }
    out
}

struct H3Payloads {
    vi_buf: [u8; 8],
    vi_len: usize,
    init_hdr: QuicPacketHeader<'static>,
    init_wire: Vec<u8>,
    short_hdr: QuicPacketHeader<'static>,
    short_wire: Vec<u8>,
    fh: H3FrameHeader,
    fh_wire: Vec<u8>,
    static_block: Vec<u8>,
    lit_block: Vec<u8>,
    secure_12_block: Vec<u8>,
    enc_stream: Vec<u8>,
    dyn_block: Vec<u8>,
    frame_data_large_wire: Vec<u8>,
    stream_wire: Vec<u8>,
}

impl H3Payloads {
    fn build() -> Self {
        let mut vi_buf = [0u8; 8];
        let vi_len = encode_varint(1_000_000, &mut vi_buf).unwrap();

        let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: DCID, scid: SCID, token: b"", payload_len: 1170, pn_len: 2 };
        let mut init_wire = Vec::new();
        encode_quic_packet_header(&init_hdr, &mut init_wire).unwrap();

        let short_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: false, pn_len: 2, dcid: DCID };
        let mut short_wire = Vec::new();
        encode_quic_packet_header(&short_hdr, &mut short_wire).unwrap();

        let fh = H3FrameHeader { frame_type: H3FrameType::Data, length: 16_384 };
        let mut fh_wire = Vec::new();
        fh.encode(&mut fh_wire).unwrap();

        let mut enc_static = QpackEncoder::new(0, true);
        let mut static_block = Vec::new();
        enc_static.encode_field_section(STATIC_HEADERS, &mut static_block, None);

        let mut enc_lit = QpackEncoder::new(0, true);
        let mut lit_block = Vec::new();
        enc_lit.encode_field_section(REQ_HEADERS, &mut lit_block, None);

        let mut enc_sec12 = QpackEncoder::new(0, true);
        let mut secure_12_block = Vec::new();
        enc_sec12.encode_field_section(SECURE_REQ_12_HEADERS, &mut secure_12_block, None);

        let mut enc_dyn = QpackEncoder::new(4096, true);
        let mut enc_stream = Vec::new();
        let mut dyn_block = Vec::new();
        enc_dyn.encode_field_section(REQ_HEADERS, &mut dyn_block, Some(&mut enc_stream));

        // Large HTTP/3 DATA + HEADERS + GREASE frame stream for QUIC varint demultiplexing throughput.
        let mut frame_data_large_wire = Vec::with_capacity(70_000);
        let data_chunk = vec![b'd'; 16_384];
        let grease_payload = [0x5Au8; 24];
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &secure_12_block }, &mut frame_data_large_wire).unwrap();
        encode_h3_frame(&H3Frame::Unknown { frame_type: 0x21, payload: &grease_payload }, &mut frame_data_large_wire).unwrap();
        for _ in 0..4 {
            encode_h3_frame(&H3Frame::Data { payload: &data_chunk }, &mut frame_data_large_wire).unwrap();
        }
        encode_h3_frame(&H3Frame::Unknown { frame_type: 0x40, payload: &grease_payload }, &mut frame_data_large_wire).unwrap();

        let payload = [b'a'; 64];
        let mut stream_wire = Vec::new();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &lit_block }, &mut stream_wire).unwrap();
        encode_h3_frame(&H3Frame::Data { payload: &payload }, &mut stream_wire).unwrap();

        Self { vi_buf, vi_len, init_hdr, init_wire, short_hdr, short_wire, fh, fh_wire, static_block, lit_block, secure_12_block, enc_stream, dyn_block, frame_data_large_wire, stream_wire }
    }
}

fn demux_h3_frame_stream(wire: &[u8]) -> usize {
    let mut pos = 0;
    let mut acc = 0usize;
    while pos < wire.len() {
        let (frame, consumed) = parse_h3_frame(&wire[pos..], 65_536).unwrap();
        pos += consumed;
        acc += match frame {
            H3Frame::Data { payload } => payload.len(),
            H3Frame::Headers { encoded_field_section } => encoded_field_section.len(),
            H3Frame::Unknown { frame_type, payload } => (frame_type as usize) + payload.len(),
            _ => unreachable!(),
        };
    }
    pos + acc
}

fn verify_all(p: &H3Payloads) {
    let (v, n) = decode_varint(&p.vi_buf[..p.vi_len]).unwrap();
    assert_eq!((v, n), (1_000_000, p.vi_len));

    let mut scratch = QpackScratch::new();
    let mut dec_sec12 = QpackDecoder::new(4096, 0);
    dec_sec12.decode_field_section(&p.secure_12_block, &mut scratch, 65_536).unwrap();
    let head12 = validate_h3_request(&scratch, &SecureConfig::new()).unwrap();
    assert_eq!(head12.header_count, 12);

    let mut pos = 0;
    let (mut headers_n, mut data_n, mut grease_n, mut data_bytes) = (0usize, 0usize, 0usize, 0usize);
    while pos < p.frame_data_large_wire.len() {
        let (frame, consumed) = parse_h3_frame(&p.frame_data_large_wire[pos..], 65_536).unwrap();
        pos += consumed;
        match frame {
            H3Frame::Headers { .. } => headers_n += 1,
            H3Frame::Data { payload } => {
                data_n += 1;
                data_bytes += payload.len();
            }
            H3Frame::Unknown { frame_type, .. } => {
                assert!(H3FrameType::is_grease(frame_type));
                grease_n += 1;
            }
            other => panic!("unexpected frame in stream: {other:?}"),
        }
    }
    assert_eq!((pos, headers_n, data_n, grease_n, data_bytes), (p.frame_data_large_wire.len(), 1, 4, 2, 65_536));

    let mut conn = H3Connection::new_established(H3Config::new());
    let (ev1, n1) = conn.feed_request_frame(0, &p.stream_wire, true).unwrap();
    let (ev2, n2) = conn.feed_request_frame(0, &p.stream_wire[n1..], true).unwrap();
    assert_eq!(n1 + n2, p.stream_wire.len());
    assert!(matches!(ev1, H3Event::RequestHeaders { .. }));
    assert!(matches!(ev2, H3Event::Data { data, .. } if data.len() == 64));
}

struct Runner {
    print_table: bool,
    warmup: Duration,
    round: Duration,
    rounds: usize,
    batch: usize,
    report: BenchReport,
}

impl Runner {
    fn new(print_table: bool, warmup: Duration, round: Duration, rounds: usize, batch: usize) -> Self {
        Self { print_table, warmup, round, rounds, batch, report: BenchReport::new("h3bench") }
    }

    fn run(&mut self, key: &str, label: &str, bytes: usize, batch_mult: usize, f: impl FnMut() -> usize) {
        let ns = bench_ns_per_iter(self.warmup, self.round, self.rounds, (self.batch * batch_mult).max(1), f);
        if self.print_table {
            let gib_s = gib_per_sec(bytes, ns);
            let ops_m = if ns > 0.0 { 1000.0 / ns } else { 0.0 };
            println!("{label:<46} {bytes:>6} B | {ns:>8.1} ns/op | {ops_m:>7.2} Mops/s | {gib_s:>6.2} GiB/s");
        }
        self.report.push_with_role(key, bytes, ns, BenchRole::Gated);
    }
}

fn run_all(r: &mut Runner, p: &H3Payloads) {
    if r.print_table {
        println!("marbhttp-h3 benchmark (zero external runtime deps, #![forbid(unsafe_code)])");
        println!("{}", "-".repeat(98));
    }

    let sec_cfg = SecureConfig::new();
    let mut scratch = QpackScratch::new();

    // Representative 12-header HTTP/3 request block with static indices, Huffman literals, and RFC 9114 security validation.
    let mut dec_sec12 = QpackDecoder::new(4096, 0);
    r.run("marb-h3-qpack-req-secure", "marb-h3-qpack-req-secure (12 hdrs + RFC9114)", p.secure_12_block.len(), 1, || {
        dec_sec12.decode_field_section(black_box(&p.secure_12_block), &mut scratch, 65_536).unwrap();
        let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
        head.header_count + head.regular_start
    });

    // Large HTTP/3 DATA + HEADERS + GREASE frame stream demultiplexing with QUIC varint decoding.
    r.run("marb-h3-frame-data-large", "marb-h3-frame-data-large (DATA+HDR+GREASE)", p.frame_data_large_wire.len(), 4, || demux_h3_frame_stream(black_box(&p.frame_data_large_wire)));

    // 1. QUIC VarInt decode & encode (4-byte value)
    let vi_slice = &p.vi_buf[..p.vi_len];
    r.run("quic_varint_decode", "quic varint decode (4B)", p.vi_len, 16, || {
        let (v, n) = decode_varint(black_box(vi_slice)).unwrap();
        (v as usize) + n
    });

    r.run("quic_varint_encode", "quic varint encode (4B)", p.vi_len, 16, || {
        let mut out = [0u8; 8];
        let n = encode_varint(black_box(1_000_000), &mut out).unwrap();
        out[0] as usize + n
    });

    // 2. QUIC Long Header (Initial) & Short Header (1-RTT) decode/encode
    r.run("quic_initial_header_decode", "quic Initial Long Header decode", p.init_wire.len(), 8, || {
        let (h, n) = parse_quic_packet_header(black_box(&p.init_wire), 8).unwrap();
        match h {
            QuicPacketHeader::Initial { payload_len, .. } => (payload_len as usize) + n,
            _ => unreachable!(),
        }
    });

    let mut enc_pkt_buf = Vec::with_capacity(64);
    r.run("quic_initial_header_encode", "quic Initial Long Header encode", p.init_wire.len(), 8, || {
        enc_pkt_buf.clear();
        encode_quic_packet_header(black_box(&p.init_hdr), &mut enc_pkt_buf).unwrap()
    });

    r.run("quic_short_header_decode", "quic 1-RTT Short Header decode", p.short_wire.len(), 16, || {
        let (h, n) = parse_quic_packet_header(black_box(&p.short_wire), 8).unwrap();
        match h {
            QuicPacketHeader::ShortOneRtt { pn_len, .. } => (pn_len as usize) + n,
            _ => unreachable!(),
        }
    });

    r.run("quic_short_header_encode", "quic 1-RTT Short Header encode", p.short_wire.len(), 16, || {
        enc_pkt_buf.clear();
        encode_quic_packet_header(black_box(&p.short_hdr), &mut enc_pkt_buf).unwrap()
    });

    // 3. HTTP/3 FrameHeader decode & encode
    r.run("h3_frame_header_decode", "h3 frame_header decode", p.fh_wire.len(), 16, || {
        let (h, n) = H3FrameHeader::decode(black_box(&p.fh_wire)).unwrap();
        (h.length as usize) + n
    });

    r.run("h3_frame_header_encode", "h3 frame_header encode", p.fh_wire.len(), 16, || {
        enc_pkt_buf.clear();
        black_box(p.fh).encode(&mut enc_pkt_buf).unwrap()
    });

    // 4. QPACK decode (static indexed, literal + Huffman, warm dynamic table) & encode
    let mut dec_static = QpackDecoder::new(4096, 0);
    r.run("qpack_static", "qpack decode (6 static indexed)", p.static_block.len(), 4, || {
        dec_static.decode_field_section(black_box(&p.static_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });

    let mut dec_lit = QpackDecoder::new(4096, 0);
    r.run("qpack_literal_huffman", "qpack decode (literal + Huffman)", p.lit_block.len(), 1, || {
        dec_lit.decode_field_section(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });

    let mut dec_dyn = QpackDecoder::new(4096, 0);
    dec_dyn.feed_encoder_stream(&p.enc_stream).unwrap();
    r.run("qpack_warm_dyn", "qpack decode (warm dynamic table)", p.dyn_block.len(), 4, || {
        dec_dyn.decode_field_section(black_box(&p.dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });

    let mut enc_out = Vec::with_capacity(256);
    r.run("qpack_encode_literal_huffman", "qpack encode (literal + Huffman)", p.lit_block.len(), 1, || {
        let mut e = QpackEncoder::new(0, true);
        enc_out.clear();
        e.encode_field_section(black_box(REQ_HEADERS), &mut enc_out, None);
        enc_out.len()
    });

    let mut enc_dyn = QpackEncoder::new(4096, true);
    let mut dummy_stream = Vec::new();
    enc_dyn.encode_field_section(REQ_HEADERS, &mut enc_out, Some(&mut dummy_stream));
    r.run("qpack_encode_warm_dyn", "qpack encode (warm dynamic table)", p.dyn_block.len(), 4, || {
        enc_out.clear();
        enc_dyn.encode_field_section(black_box(REQ_HEADERS), &mut enc_out, None);
        enc_out.len()
    });

    // 5. End-to-end: QPACK + marbhttp-header-secure validation
    r.run("qpack_validate", "qpack + marbhttp-header-secure validate", p.lit_block.len(), 1, || {
        dec_lit.decode_field_section(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
        head.header_count + head.content_length.unwrap_or(0) as usize
    });

    // 6. Full end-to-end 1-RTT HTTP/3 request (HEADERS + QPACK + header-secure + DATA + SecureClDecoder)
    let h3_cfg = H3Config::new();
    r.run("e2e_h3_conn", "e2e 1-RTT H3Connection (HDR+QPACK+sec+DATA)", p.stream_wire.len(), 1, || {
        let mut conn = H3Connection::new_established(h3_cfg);
        let (ev1, n1) = conn.feed_request_frame(0, black_box(&p.stream_wire), true).unwrap();
        let (ev2, n2) = conn.feed_request_frame(0, black_box(&p.stream_wire[n1..]), true).unwrap();
        match (ev1, ev2) {
            (H3Event::RequestHeaders { head, .. }, H3Event::Data { data, .. }) => n1 + n2 + head.header_count + data.len(),
            _ => unreachable!(),
        }
    });
}

fn finish_h3(cli: &H3Cli, report: &BenchReport, pre: Option<&BenchReport>) -> i32 {
    (|| -> Result<i32, String> {
        if cli.tsv {
            print!("{}", format_tsv(report));
        } else if cli.base.json {
            print!("{}", format_json(report)?);
        }
        if let Some(p) = &cli.base.save_baseline {
            save_report(p, report)?;
            eprintln!("Saved {} baseline ({} workloads) to {}", report.binary, report.results.len(), p.display());
        }
        if let Some(p) = &cli.base.compare_baseline {
            let owned = if pre.is_none() { Some(load_report(p)?) } else { None };
            let cmp = compare_reports_with_gate_all(pre.or(owned.as_ref()).unwrap(), report, cli.base.max_regression_pct, cli.base.min_delta_ns, cli.base.gate_all)?;
            let summary = cmp.format_summary();
            if cli.tsv || cli.base.json {
                eprint!("{summary}");
            } else {
                print!("{summary}");
            }
            return Ok(i32::from(!cmp.passed()));
        }
        Ok(0)
    })()
    .unwrap_or_else(|e| {
        eprintln!("error: {e}");
        2
    })
}

fn main() {
    let cli = parse_h3_args(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if cli.base.help {
        eprintln!("Usage: h3bench [OPTIONS]\n\nOptions:\n  --tsv                         Emit tab-separated rows (workload\\tns_per_op\\tgibs) to stdout.\n{}", baseline_usage_options());
        return;
    }
    let pre = preload_baseline(&cli.base, "h3bench").unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });

    let payloads = H3Payloads::build();
    verify_all(&payloads);
    let mut runner = Runner::new(!cli.tsv && !cli.base.json, Duration::from_millis(120), Duration::from_millis(80), 7, 256);
    run_all(&mut runner, &payloads);
    let code = finish_h3(&cli, &runner.report, pre.as_ref());
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h3_payloads_verify_cleanly() {
        verify_all(&H3Payloads::build());
    }

    #[test]
    fn h3_cli_parses_tsv_and_rejects_conflicts() {
        let cli = parse_h3_args(["--tsv", "--compare-baseline", "/tmp/base.json"]).expect("valid tsv");
        assert!(cli.tsv && !cli.base.json);
        assert_eq!(cli.base.compare_baseline.as_deref().and_then(|p| p.to_str()), Some("/tmp/base.json"));

        assert!(parse_h3_args(["--tsv", "--json"]).is_err());
        assert!(parse_h3_args(["--unknown-flag"]).is_err());
    }

    #[test]
    fn h3bench_records_required_keys_tsv_and_baseline_gate() {
        let payloads = H3Payloads::build();
        let mut runner = Runner::new(false, Duration::ZERO, Duration::from_micros(100), 1, 1);
        run_all(&mut runner, &payloads);

        let keys: Vec<&str> = runner.report.results.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(runner.report.binary, "h3bench");
        assert_eq!(runner.report.schema_version, bench::SCHEMA_VERSION);
        assert_eq!(
            keys,
            vec![
                "marb-h3-qpack-req-secure",
                "marb-h3-frame-data-large",
                "quic_varint_decode",
                "quic_varint_encode",
                "quic_initial_header_decode",
                "quic_initial_header_encode",
                "quic_short_header_decode",
                "quic_short_header_encode",
                "h3_frame_header_decode",
                "h3_frame_header_encode",
                "qpack_static",
                "qpack_literal_huffman",
                "qpack_warm_dyn",
                "qpack_encode_literal_huffman",
                "qpack_encode_warm_dyn",
                "qpack_validate",
                "e2e_h3_conn",
            ]
        );

        let tsv = format_tsv(&runner.report);
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines[0], "workload\tns_per_op\tgibs");
        assert_eq!(lines.len(), runner.report.results.len() + 1);
        for line in &lines[1..] {
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(cols.len(), 3, "expected 3 TSV columns in '{line}'");
            let ns: f64 = cols[1].parse().expect("ns_per_op float");
            let gibs: f64 = cols[2].parse().expect("gibs float");
            assert!(ns.is_finite() && ns > 0.0);
            assert!(gibs.is_finite() && gibs > 0.0);
        }

        let json = format_json(&runner.report).expect("valid JSON");
        let parsed = bench::parse_json(&json).expect("round-trip JSON");
        let cmp_ok = compare_reports_with_gate_all(&parsed, &runner.report, 5.0, 1.5, false).expect("compare ok");
        assert!(cmp_ok.passed());

        let mut regressed = runner.report.clone();
        regressed.results[0].ns_per_iter = parsed.results[0].ns_per_iter * 2.0 + 10.0;
        let cmp_fail = compare_reports_with_gate_all(&parsed, &regressed, 5.0, 1.5, false).expect("compare fail");
        assert!(!cmp_fail.passed());
        assert_eq!(cmp_fail.regressed_rows().len(), 1);
        assert_eq!(cmp_fail.regressed_rows()[0].key, "marb-h3-qpack-req-secure");
    }
}
