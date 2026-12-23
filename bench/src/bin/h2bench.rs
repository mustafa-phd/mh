use std::hint::black_box;
use std::time::Duration;

use bench::{bench_ns_per_iter, finish_or_exit, init_baseline_cli, BenchReport, BenchRole};
use marbhttp_h2::{
    detect_cleartext_protocol, encode_frame, encode_settings, parse_frame, validate_h2_request, CleartextProtocol, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder,
    HpackEncoder, Setting, SettingId, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_header_secure::SecureConfig;

const REQ_HEADERS: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"api.example.com"),
    (b":path", b"/v1/users/profile?include=roles&lang=en"),
    (b"content-type", b"application/json"),
    (b"content-length", b"64"),
    (b"user-agent", b"marbhttp-h2-bench/0.1"),
    (b"accept", b"application/json"),
    (b"x-request-id", b"req-0192837465abcdef"),
];

const MIXED_WARM_HEADERS: &[(&[u8], &[u8])] = &[(b":authority", b"api.example.com"), (b"user-agent", b"marbhttp-h2-bench/0.1"), (b"accept", b"application/json"), (b"content-type", b"application/json")];

const MIXED_INDEXED_HEADERS: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"api.example.com"),
    (b"accept-encoding", b"gzip, deflate"),
    (b"user-agent", b"marbhttp-h2-bench/0.1"),
    (b"accept", b"application/json"),
    (b"content-type", b"application/json"),
];

const MIXED_LITERAL_HEADERS: &[(&[u8], &[u8])] = &[
    (b":path", b"/v1/users/profile?include=roles&lang=en"),
    (b"authorization", b"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
    (b"cookie", b"session=abcdef0123456789; theme=dark"),
    (b"x-request-id", b"req-0192837465abcdef"),
];

const HTTP1_UPGRADE: &[u8] = b"GET /v1/users/profile?include=roles&lang=en HTTP/1.1\r\n\
Host: api.example.com\r\n\
Connection: Upgrade, HTTP2-Settings\r\n\
Upgrade: h2c\r\n\
HTTP2-Settings: AAMAAABkAAQAAgAA\r\n\
User-Agent: marbhttp-h2-bench/0.1\r\n\
Accept: application/json\r\n\
\r\n";

struct H2Payloads {
    hdr: FrameHeader,
    hdr_bytes: [u8; 9],
    indexed_block: [u8; 6],
    lit_block: Vec<u8>,
    warm_init: Vec<u8>,
    dyn_block: Vec<u8>,
    mixed_init: Vec<u8>,
    mixed_req_block: Vec<u8>,
    frame_seq_wire: Vec<u8>,
    stream_wire: Vec<u8>,
}

impl H2Payloads {
    fn build() -> Self {
        let hdr = FrameHeader { length: 16_384, frame_type: FrameType::Data, flags: 0x01, stream_id: 1 };
        let mut hdr_bytes = [0u8; 9];
        hdr.encode(&mut hdr_bytes).unwrap();

        let indexed_block = [0x82, 0x87, 0x84, 0x85, 0x88, 0x90];

        let mut enc_lit = HpackEncoder::new(0);
        let mut lit_block = Vec::new();
        enc_lit.encode_into(REQ_HEADERS, &mut lit_block);

        let mut enc_dyn = HpackEncoder::default();
        let mut warm_init = Vec::new();
        enc_dyn.encode_into(REQ_HEADERS, &mut warm_init);
        let mut dyn_block = Vec::new();
        enc_dyn.encode_into(REQ_HEADERS, &mut dyn_block);

        // Realistic RFC 7541 request header block: static + warm dynamic + Huffman literals (never-indexed for idempotent loops).
        let mut enc_mix = HpackEncoder::default();
        let mut mixed_init = Vec::new();
        enc_mix.encode_into(MIXED_WARM_HEADERS, &mut mixed_init);
        let mut mixed_req_block = Vec::new();
        enc_mix.encode_into(MIXED_INDEXED_HEADERS, &mut mixed_req_block);
        for &(name, value) in MIXED_LITERAL_HEADERS {
            enc_mix.encode_never_indexed(name, value, &mut mixed_req_block);
        }

        // Standard HTTP/2 frame sequence: HEADERS + DATA + SETTINGS + WINDOW_UPDATE.
        let payload = [b'a'; 64];
        let mut frame_seq_wire = Vec::new();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &lit_block, pad_len: 0 }, &mut frame_seq_wire).unwrap();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: &payload, pad_len: 0 }, &mut frame_seq_wire).unwrap();
        encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 128 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut frame_seq_wire).unwrap();
        encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: 65_536 }, &mut frame_seq_wire).unwrap();

        let mut stream_wire = Vec::new();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &lit_block, pad_len: 0 }, &mut stream_wire).unwrap();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: &payload, pad_len: 0 }, &mut stream_wire).unwrap();

        Self { hdr, hdr_bytes, indexed_block, lit_block, warm_init, dyn_block, mixed_init, mixed_req_block, frame_seq_wire, stream_wire }
    }
}

fn decode_frame_seq(wire: &[u8]) -> usize {
    let mut pos = 0;
    let mut acc = 0usize;
    while pos < wire.len() {
        let (frame, consumed) = parse_frame(&wire[pos..], MIN_MAX_FRAME_SIZE).unwrap();
        pos += consumed;
        acc += match frame {
            Frame::Headers { header_block, .. } => header_block.len(),
            Frame::Data { data, .. } => data.len(),
            Frame::Settings { payload, .. } => payload.len(),
            Frame::WindowUpdate { increment, .. } => increment as usize,
            _ => unreachable!(),
        };
    }
    pos + acc
}

fn verify_all(p: &H2Payloads) {
    let decoded_hdr = FrameHeader::decode(&p.hdr_bytes).unwrap();
    assert_eq!(decoded_hdr, p.hdr);

    let mut pos = 0;
    let mut frame_kinds = 0usize;
    while pos < p.frame_seq_wire.len() {
        let (frame, consumed) = parse_frame(&p.frame_seq_wire[pos..], MIN_MAX_FRAME_SIZE).unwrap();
        pos += consumed;
        match (frame_kinds, frame) {
            (0, Frame::Headers { stream_id: 1, .. }) => {}
            (1, Frame::Data { stream_id: 1, end_stream: true, data, .. }) => assert_eq!(data.len(), 64),
            (2, Frame::Settings { ack: false, payload }) => assert_eq!(payload.len(), 12),
            (3, Frame::WindowUpdate { stream_id: 0, increment: 65_536 }) => {}
            other => panic!("unexpected frame in sequence: {other:?}"),
        }
        frame_kinds += 1;
    }
    assert_eq!((pos, frame_kinds), (p.frame_seq_wire.len(), 4));

    let mut scratch = HeaderBlockScratch::new();
    let mut dec_mix = HpackDecoder::default();
    dec_mix.decode_into(&p.mixed_init, &mut scratch, 65_536).unwrap();
    dec_mix.decode_into(&p.mixed_req_block, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), MIXED_INDEXED_HEADERS.len() + MIXED_LITERAL_HEADERS.len());

    let mut dec_lit = HpackDecoder::default();
    dec_lit.decode_into(&p.lit_block, &mut scratch, 65_536).unwrap();
    let head = validate_h2_request(&scratch, &SecureConfig::new()).unwrap();
    assert_eq!(head.header_count, REQ_HEADERS.len());
    assert_eq!(head.content_length, Some(64));

    let mut conn = H2Connection::new(H2Config::new());
    let (ev1, n1) = conn.feed_frame(&p.stream_wire).unwrap();
    let (ev2, n2) = conn.feed_frame(&p.stream_wire[n1..]).unwrap();
    assert_eq!(n1 + n2, p.stream_wire.len());
    assert!(matches!(ev1, H2Event::RequestHeaders { .. }));
    assert!(matches!(ev2, H2Event::Data { data, .. } if data.len() == 64));

    assert_eq!(detect_cleartext_protocol(CLIENT_PREFACE), CleartextProtocol::H2cPriorKnowledge);
    assert_eq!(detect_cleartext_protocol(HTTP1_UPGRADE), CleartextProtocol::Http1);
    let (_, upg_head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), HTTP1_UPGRADE).unwrap();
    assert_eq!(consumed, HTTP1_UPGRADE.len());
    assert!(upg_head.header_count >= 5);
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
        Self { print_table, warmup, round, rounds, batch, report: BenchReport::new("h2bench") }
    }

    fn run(&mut self, key: &str, label: &str, bytes: usize, batch_mult: usize, f: impl FnMut() -> usize) {
        let ns = bench_ns_per_iter(self.warmup, self.round, self.rounds, (self.batch * batch_mult).max(1), f);
        if self.print_table {
            let gib_s = if ns > 0.0 { (bytes as f64) / (ns * 1.073_741_824) } else { 0.0 };
            let ops_m = if ns > 0.0 { 1000.0 / ns } else { 0.0 };
            println!("{label:<44} {bytes:>6} B | {ns:>8.1} ns/op | {ops_m:>7.2} Mops/s | {gib_s:>6.2} GiB/s");
        }
        self.report.push_with_role(key, bytes, ns, BenchRole::Gated);
    }
}

fn run_all(r: &mut Runner, p: &H2Payloads) {
    if r.print_table {
        println!("marbhttp-h2 benchmark (zero external runtime deps, #![forbid(unsafe_code)])");
        println!("{}", "-".repeat(96));
    }

    // Standard HTTP/2 frame sequence: HEADERS + DATA + SETTINGS + WINDOW_UPDATE
    r.run("h2-frame-decode", "h2-frame-decode (HDR+DATA+SET+WU)", p.frame_seq_wire.len(), 4, || decode_frame_seq(black_box(&p.frame_seq_wire)));

    // Realistic HPACK request header block (RFC 7541 static + dynamic + Huffman literals)
    let mut scratch = HeaderBlockScratch::new();
    let mut dec_mix = HpackDecoder::default();
    dec_mix.decode_into(&p.mixed_init, &mut scratch, 65_536).unwrap();
    r.run("hpack-decode-req", "hpack-decode-req (static+dyn+Huffman)", p.mixed_req_block.len(), 1, || {
        dec_mix.decode_into(black_box(&p.mixed_req_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });

    // 1. FrameHeader decode & encode (9 bytes)
    r.run("frame_header_decode", "frame_header decode (9B)", 9, 16, || {
        let h = FrameHeader::decode(black_box(&p.hdr_bytes)).unwrap();
        h.length as usize + h.stream_id as usize
    });

    r.run("frame_header_encode", "frame_header encode (9B)", 9, 16, || {
        let mut out = [0u8; 9];
        black_box(p.hdr).encode(&mut out).unwrap();
        out[0] as usize + out[8] as usize
    });

    // 2. HPACK decode (indexed static only)
    let mut dec_static = HpackDecoder::default();
    r.run("hpack_static", "hpack decode (6 static indexed)", p.indexed_block.len(), 4, || {
        dec_static.decode_into(black_box(&p.indexed_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });

    // 3. HPACK decode (literal + Huffman, typical browser/API request)
    let mut dec_lit = HpackDecoder::default();
    r.run("hpack_literal_huffman", "hpack decode (literal + Huffman)", p.lit_block.len(), 1, || {
        dec_lit.decode_into(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });

    // 4. HPACK decode (warm dynamic table, steady-state connection)
    let mut dec_dyn = HpackDecoder::default();
    dec_dyn.decode_into(&p.warm_init, &mut scratch, 65_536).unwrap();
    r.run("hpack_warm_dyn", "hpack decode (warm dynamic table)", p.dyn_block.len(), 4, || {
        dec_dyn.decode_into(black_box(&p.dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });

    // 5. HPACK encode (literal + Huffman, fresh table)
    let mut enc_buf = Vec::with_capacity(256);
    r.run("hpack_encode_literal_huffman", "hpack encode (literal + Huffman)", p.lit_block.len(), 1, || {
        let mut e = HpackEncoder::new(0);
        enc_buf.clear();
        e.encode_into(black_box(REQ_HEADERS), &mut enc_buf);
        enc_buf.len()
    });

    // 6. HPACK encode (warm dynamic table)
    let mut enc_dyn = HpackEncoder::default();
    enc_dyn.encode_into(REQ_HEADERS, &mut enc_buf);
    r.run("hpack_encode_warm_dyn", "hpack encode (warm dynamic table)", p.dyn_block.len(), 4, || {
        enc_buf.clear();
        enc_dyn.encode_into(black_box(REQ_HEADERS), &mut enc_buf);
        enc_buf.len()
    });

    // 7. End-to-end: HPACK decode + marbhttp-header-secure validation
    let sec_cfg = SecureConfig::new();
    r.run("hpack_validate", "hpack + marbhttp-header-secure validate", p.lit_block.len(), 1, || {
        dec_lit.decode_into(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
        head.header_count + head.content_length.unwrap_or(0) as usize
    });

    // 8. Full end-to-end H2Connection: HEADERS frame + HPACK + header-secure + DATA frame + SecureClDecoder
    let h2_cfg = H2Config::new();
    r.run("e2e_h2_conn", "e2e H2Connection (HEADERS+HPACK+sec+DATA)", p.stream_wire.len(), 1, || {
        let mut conn = H2Connection::new(h2_cfg);
        let (ev1, n1) = conn.feed_frame(black_box(&p.stream_wire)).unwrap();
        let (ev2, n2) = conn.feed_frame(black_box(&p.stream_wire[n1..])).unwrap();
        match (ev1, ev2) {
            (H2Event::RequestHeaders { head, .. }, H2Event::Data { data, .. }) => n1 + n2 + head.header_count + data.len(),
            _ => unreachable!(),
        }
    });

    // 9. h2c prior-knowledge cleartext protocol detection (preface & HTTP/1.1)
    r.run("h2c_detect_preface", "h2c detect_cleartext_protocol (preface)", CLIENT_PREFACE.len(), 16, || usize::from(detect_cleartext_protocol(black_box(CLIENT_PREFACE)) == CleartextProtocol::H2cPriorKnowledge));

    r.run("h2c_detect_http1", "h2c detect_cleartext_protocol (HTTP/1.1)", HTTP1_UPGRADE.len(), 16, || usize::from(detect_cleartext_protocol(black_box(HTTP1_UPGRADE)) == CleartextProtocol::Http1));

    // 10. h2c HTTP/1.1 Upgrade end-to-end (parse + header-secure + base64url + Settings + Stream 1)
    r.run("h2c_upgrade", "h2c upgrade e2e (HTTP/1.1 -> H2Connection)", HTTP1_UPGRADE.len(), 1, || {
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(h2_cfg, black_box(HTTP1_UPGRADE)).unwrap();
        consumed + head.header_count + conn.remote_initial_window_size() as usize
    });
}

fn main() {
    let Some((cli, pre)) = init_baseline_cli("h2bench") else {
        return;
    };
    let payloads = H2Payloads::build();
    verify_all(&payloads);
    let mut runner = Runner::new(!cli.json, Duration::from_millis(120), Duration::from_millis(80), 7, 256);
    run_all(&mut runner, &payloads);
    finish_or_exit(&cli, &runner.report, pre.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_payloads_verify_cleanly() {
        verify_all(&H2Payloads::build());
    }

    #[test]
    fn h2bench_records_required_keys_and_valid_json() {
        let payloads = H2Payloads::build();
        let mut runner = Runner::new(false, Duration::ZERO, Duration::from_micros(100), 1, 1);
        run_all(&mut runner, &payloads);

        let keys: Vec<&str> = runner.report.results.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(runner.report.binary, "h2bench");
        assert_eq!(runner.report.schema_version, bench::SCHEMA_VERSION);
        assert_eq!(
            keys,
            vec![
                "h2-frame-decode",
                "hpack-decode-req",
                "frame_header_decode",
                "frame_header_encode",
                "hpack_static",
                "hpack_literal_huffman",
                "hpack_warm_dyn",
                "hpack_encode_literal_huffman",
                "hpack_encode_warm_dyn",
                "hpack_validate",
                "e2e_h2_conn",
                "h2c_detect_preface",
                "h2c_detect_http1",
                "h2c_upgrade",
            ]
        );
        for entry in &runner.report.results {
            assert!(entry.ns_per_iter.is_finite() && entry.ns_per_iter > 0.0, "bad ns for {}", entry.key);
            assert!(entry.payload_bytes > 0, "bad bytes for {}", entry.key);
            assert_eq!(entry.role, BenchRole::Gated);
        }

        let json = bench::format_json(&runner.report).expect("valid JSON");
        let parsed = bench::parse_json(&json).expect("round-trip JSON");
        assert_eq!(parsed.binary, "h2bench");
        assert_eq!(parsed.results.len(), runner.report.results.len());

        let cmp_ok = bench::compare_reports_with_gate_all(&parsed, &runner.report, 5.0, 1.5, false).expect("compare ok");
        assert!(cmp_ok.passed());

        let mut regressed = runner.report.clone();
        regressed.results[0].ns_per_iter = parsed.results[0].ns_per_iter * 2.0 + 10.0;
        let cmp_fail = bench::compare_reports_with_gate_all(&parsed, &regressed, 5.0, 1.5, false).expect("compare fail");
        assert!(!cmp_fail.passed());
        assert_eq!(cmp_fail.regressed_rows().len(), 1);
        assert_eq!(cmp_fail.regressed_rows()[0].key, "h2-frame-decode");
    }
}
