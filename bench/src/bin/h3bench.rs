use std::hint::black_box;
use std::time::Duration;

use bench::bench_ns_per_iter;
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint, parse_quic_packet_header, validate_h3_request, H3Config, H3Connection, H3Event, H3Frame, H3FrameHeader, H3FrameType, QpackDecoder,
    QpackEncoder, QpackScratch, QuicPacketHeader, QUIC_VERSION_1,
};
use marbhttp_header_secure::SecureConfig;

fn report(name: &str, bytes: usize, ns: f64) {
    let gib_s = if ns > 0.0 { (bytes as f64) / (ns * 1.073_741_824) } else { 0.0 };
    let ops_m = if ns > 0.0 { 1000.0 / ns } else { 0.0 };
    println!("{name:<46} {bytes:>6} B | {ns:>8.1} ns/op | {ops_m:>7.2} Mops/s | {gib_s:>6.2} GiB/s");
}

fn main() {
    let warmup = Duration::from_millis(120);
    let round = Duration::from_millis(80);
    let rounds = 7;
    let batch = 256;

    println!("marbhttp-h3 benchmark (zero external runtime deps, #![forbid(unsafe_code)])");
    println!("{}", "-".repeat(98));

    // 1. QUIC VarInt decode & encode (4-byte value)
    let mut vi_buf = [0u8; 8];
    let vi_len = encode_varint(1_000_000, &mut vi_buf).unwrap();
    let vi_slice = &vi_buf[..vi_len];

    let ns_vi_dec = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let (v, n) = decode_varint(black_box(vi_slice)).unwrap();
        (v as usize) + n
    });
    report("quic varint decode (4B)", vi_len, ns_vi_dec);

    let ns_vi_enc = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let mut out = [0u8; 8];
        let n = encode_varint(black_box(1_000_000), &mut out).unwrap();
        out[0] as usize + n
    });
    report("quic varint encode (4B)", vi_len, ns_vi_enc);

    // 2. QUIC Long Header (Initial) & Short Header (1-RTT) decode/encode
    let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
    let scid = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22";
    let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid, scid, token: b"", payload_len: 1170, pn_len: 2 };
    let mut init_wire = Vec::new();
    encode_quic_packet_header(&init_hdr, &mut init_wire).unwrap();

    let ns_init_dec = bench_ns_per_iter(warmup, round, rounds, batch * 8, || {
        let (h, n) = parse_quic_packet_header(black_box(&init_wire), 8).unwrap();
        match h {
            QuicPacketHeader::Initial { payload_len, .. } => (payload_len as usize) + n,
            _ => unreachable!(),
        }
    });
    report("quic Initial Long Header decode", init_wire.len(), ns_init_dec);

    let mut enc_pkt_buf = Vec::with_capacity(64);
    let ns_init_enc = bench_ns_per_iter(warmup, round, rounds, batch * 8, || {
        enc_pkt_buf.clear();
        encode_quic_packet_header(black_box(&init_hdr), &mut enc_pkt_buf).unwrap()
    });
    report("quic Initial Long Header encode", init_wire.len(), ns_init_enc);

    let short_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: false, pn_len: 2, dcid };
    let mut short_wire = Vec::new();
    encode_quic_packet_header(&short_hdr, &mut short_wire).unwrap();

    let ns_short_dec = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let (h, n) = parse_quic_packet_header(black_box(&short_wire), 8).unwrap();
        match h {
            QuicPacketHeader::ShortOneRtt { pn_len, .. } => (pn_len as usize) + n,
            _ => unreachable!(),
        }
    });
    report("quic 1-RTT Short Header decode", short_wire.len(), ns_short_dec);

    let ns_short_enc = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        enc_pkt_buf.clear();
        encode_quic_packet_header(black_box(&short_hdr), &mut enc_pkt_buf).unwrap()
    });
    report("quic 1-RTT Short Header encode", short_wire.len(), ns_short_enc);

    // 3. HTTP/3 FrameHeader decode & encode
    let fh = H3FrameHeader { frame_type: H3FrameType::Data, length: 16_384 };
    let mut fh_wire = Vec::new();
    fh.encode(&mut fh_wire).unwrap();

    let ns_fh_dec = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let (h, n) = H3FrameHeader::decode(black_box(&fh_wire)).unwrap();
        (h.length as usize) + n
    });
    report("h3 frame_header decode", fh_wire.len(), ns_fh_dec);

    let ns_fh_enc = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        enc_pkt_buf.clear();
        black_box(fh).encode(&mut enc_pkt_buf).unwrap()
    });
    report("h3 frame_header encode", fh_wire.len(), ns_fh_enc);

    // 4. QPACK decode (static indexed, literal + Huffman, warm dynamic table) & encode
    let static_headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"accept", b"*/*"), (b"accept-encoding", b"gzip, deflate, br"), (b"cache-control", b"no-cache")];
    let mut enc_static = QpackEncoder::new(0, true);
    let mut static_block = Vec::new();
    enc_static.encode_field_section(static_headers, &mut static_block, None);

    let mut dec_static = QpackDecoder::new(4096, 0);
    let mut scratch = QpackScratch::new();
    let ns_qpack_static = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        dec_static.decode_field_section(black_box(&static_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    report("qpack decode (6 static indexed)", static_block.len(), ns_qpack_static);

    let req_headers: &[(&[u8], &[u8])] = &[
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
    let mut enc_lit = QpackEncoder::new(0, true);
    let mut lit_block = Vec::new();
    enc_lit.encode_field_section(req_headers, &mut lit_block, None);

    let mut dec_lit = QpackDecoder::new(4096, 0);
    let ns_qpack_lit = bench_ns_per_iter(warmup, round, rounds, batch, || {
        dec_lit.decode_field_section(black_box(&lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    report("qpack decode (literal + Huffman)", lit_block.len(), ns_qpack_lit);

    let mut enc_dyn = QpackEncoder::new(4096, true);
    let mut enc_stream = Vec::new();
    let mut dyn_block = Vec::new();
    enc_dyn.encode_field_section(req_headers, &mut dyn_block, Some(&mut enc_stream));
    let mut dec_dyn = QpackDecoder::new(4096, 0);
    dec_dyn.feed_encoder_stream(&enc_stream).unwrap();

    let ns_qpack_dyn = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        dec_dyn.decode_field_section(black_box(&dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    report("qpack decode (warm dynamic table)", dyn_block.len(), ns_qpack_dyn);

    let mut enc_out = Vec::with_capacity(256);
    let ns_qpack_enc = bench_ns_per_iter(warmup, round, rounds, batch, || {
        let mut e = QpackEncoder::new(0, true);
        enc_out.clear();
        e.encode_field_section(black_box(req_headers), &mut enc_out, None);
        enc_out.len()
    });
    report("qpack encode (literal + Huffman)", enc_out.len(), ns_qpack_enc);

    let ns_qpack_enc_dyn = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        enc_out.clear();
        enc_dyn.encode_field_section(black_box(req_headers), &mut enc_out, None);
        enc_out.len()
    });
    report("qpack encode (warm dynamic table)", enc_out.len(), ns_qpack_enc_dyn);

    // 5. End-to-end: QPACK + marbhttp-header-secure validation
    let sec_cfg = SecureConfig::new();
    let ns_val = bench_ns_per_iter(warmup, round, rounds, batch, || {
        dec_lit.decode_field_section(black_box(&lit_block), &mut scratch, 65_536).unwrap();
        let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
        head.header_count + head.content_length.unwrap_or(0) as usize
    });
    report("qpack + marbhttp-header-secure validate", lit_block.len(), ns_val);

    // 6. Full end-to-end 1-RTT HTTP/3 request (HEADERS + QPACK + header-secure + DATA + SecureClDecoder)
    let payload = [b'a'; 64];
    let mut stream_wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &lit_block }, &mut stream_wire).unwrap();
    encode_h3_frame(&H3Frame::Data { payload: &payload }, &mut stream_wire).unwrap();

    let h3_cfg = H3Config::new();
    let ns_e2e = bench_ns_per_iter(warmup, round, rounds, batch, || {
        let mut conn = H3Connection::new_established(h3_cfg);
        let (ev1, n1) = conn.feed_request_frame(0, black_box(&stream_wire), true).unwrap();
        let (ev2, n2) = conn.feed_request_frame(0, black_box(&stream_wire[n1..]), true).unwrap();
        match (ev1, ev2) {
            (H3Event::RequestHeaders { head, .. }, H3Event::Data { data, .. }) => n1 + n2 + head.header_count + data.len(),
            _ => unreachable!(),
        }
    });
    report("e2e 1-RTT H3Connection (HDR+QPACK+sec+DATA)", stream_wire.len(), ns_e2e);
}
