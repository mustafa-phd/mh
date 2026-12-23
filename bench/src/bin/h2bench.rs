use std::hint::black_box;
use std::time::Duration;

use bench::bench_ns_per_iter;
use marbhttp_h2::{
    detect_cleartext_protocol, encode_frame, validate_h2_request, CleartextProtocol, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, CLIENT_PREFACE,
};
use marbhttp_header_secure::SecureConfig;

fn report(name: &str, bytes: usize, ns: f64) {
    let gib_s = if ns > 0.0 { (bytes as f64) / (ns * 1.073_741_824) } else { 0.0 };
    let ops_m = if ns > 0.0 { 1000.0 / ns } else { 0.0 };
    println!("{name:<44} {bytes:>6} B | {ns:>8.1} ns/op | {ops_m:>7.2} Mops/s | {gib_s:>6.2} GiB/s");
}

fn main() {
    let warmup = Duration::from_millis(120);
    let round = Duration::from_millis(80);
    let rounds = 7;
    let batch = 256;

    println!("marbhttp-h2 benchmark (zero external runtime deps, #![forbid(unsafe_code)])");
    println!("{}", "-".repeat(96));

    // 1. FrameHeader decode & encode (9 bytes)
    let hdr = FrameHeader { length: 16_384, frame_type: FrameType::Data, flags: 0x01, stream_id: 1 };
    let mut hdr_bytes = [0u8; 9];
    hdr.encode(&mut hdr_bytes).unwrap();

    let ns_hdr_dec = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let h = FrameHeader::decode(black_box(&hdr_bytes)).unwrap();
        h.length as usize + h.stream_id as usize
    });
    report("frame_header decode (9B)", 9, ns_hdr_dec);

    let ns_hdr_enc = bench_ns_per_iter(warmup, round, rounds, batch * 16, || {
        let mut out = [0u8; 9];
        black_box(hdr).encode(&mut out).unwrap();
        out[0] as usize + out[8] as usize
    });
    report("frame_header encode (9B)", 9, ns_hdr_enc);

    // 2. HPACK decode (indexed static only)
    let indexed_block: &[u8] = &[0x82, 0x87, 0x84, 0x85, 0x88, 0x90];
    let mut dec_static = HpackDecoder::default();
    let mut scratch = HeaderBlockScratch::new();
    let ns_hpack_idx = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        dec_static.decode_into(black_box(indexed_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    report("hpack decode (6 static indexed)", indexed_block.len(), ns_hpack_idx);

    // 3. HPACK decode (literal + Huffman, typical browser/API request)
    let req_headers: &[(&[u8], &[u8])] = &[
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
    let mut enc_lit = HpackEncoder::new(0); // disable dynamic table so literals+Huffman are encoded
    let mut lit_block = Vec::new();
    enc_lit.encode_into(req_headers, &mut lit_block);

    let mut dec_lit = HpackDecoder::default();
    let ns_hpack_huff = bench_ns_per_iter(warmup, round, rounds, batch, || {
        dec_lit.decode_into(black_box(&lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    report("hpack decode (literal + Huffman)", lit_block.len(), ns_hpack_huff);

    // 4. HPACK decode (warm dynamic table, steady-state connection)
    let mut enc_dyn = HpackEncoder::default();
    let mut warm_init = Vec::new();
    enc_dyn.encode_into(req_headers, &mut warm_init);
    let mut dyn_block = Vec::new();
    enc_dyn.encode_into(req_headers, &mut dyn_block);

    let mut dec_dyn = HpackDecoder::default();
    dec_dyn.decode_into(&warm_init, &mut scratch, 65_536).unwrap();
    let ns_hpack_dyn = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        dec_dyn.decode_into(black_box(&dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    report("hpack decode (warm dynamic table)", dyn_block.len(), ns_hpack_dyn);

    // 5. HPACK encode (literal + Huffman, fresh table)
    let mut enc_buf = Vec::with_capacity(256);
    let ns_hpack_enc = bench_ns_per_iter(warmup, round, rounds, batch, || {
        let mut e = HpackEncoder::new(0);
        enc_buf.clear();
        e.encode_into(black_box(req_headers), &mut enc_buf);
        enc_buf.len()
    });
    report("hpack encode (literal + Huffman)", enc_buf.len(), ns_hpack_enc);

    // 6. HPACK encode (warm dynamic table)
    let ns_hpack_enc_dyn = bench_ns_per_iter(warmup, round, rounds, batch * 4, || {
        enc_buf.clear();
        enc_dyn.encode_into(black_box(req_headers), &mut enc_buf);
        enc_buf.len()
    });
    report("hpack encode (warm dynamic table)", enc_buf.len(), ns_hpack_enc_dyn);

    // 7. End-to-end: HPACK decode + marbhttp-header-secure validation
    let sec_cfg = SecureConfig::new();
    let ns_val = bench_ns_per_iter(warmup, round, rounds, batch, || {
        dec_lit.decode_into(black_box(&lit_block), &mut scratch, 65_536).unwrap();
        let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
        head.header_count + head.content_length.unwrap_or(0) as usize
    });
    report("hpack + marbhttp-header-secure validate", lit_block.len(), ns_val);

    // 8. Full end-to-end H2Connection: HEADERS frame + HPACK + header-secure + DATA frame + SecureClDecoder
    let payload = [b'a'; 64];
    let mut stream_wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &lit_block, pad_len: 0 }, &mut stream_wire).unwrap();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: &payload, pad_len: 0 }, &mut stream_wire).unwrap();

    let h2_cfg = H2Config::new();
    let ns_e2e = bench_ns_per_iter(warmup, round, rounds, batch, || {
        let mut conn = H2Connection::new(h2_cfg);
        let (ev1, n1) = conn.feed_frame(black_box(&stream_wire)).unwrap();
        let (ev2, n2) = conn.feed_frame(black_box(&stream_wire[n1..])).unwrap();
        match (ev1, ev2) {
            (H2Event::RequestHeaders { head, .. }, H2Event::Data { data, .. }) => n1 + n2 + head.header_count + data.len(),
            _ => unreachable!(),
        }
    });
    report("e2e H2Connection (HEADERS+HPACK+sec+DATA)", stream_wire.len(), ns_e2e);

    // 9. h2c prior-knowledge cleartext protocol detection (preface & HTTP/1.1)
    let http1_upgrade = b"GET /v1/users/profile?include=roles&lang=en HTTP/1.1\r\n\
        Host: api.example.com\r\n\
        Connection: Upgrade, HTTP2-Settings\r\n\
        Upgrade: h2c\r\n\
        HTTP2-Settings: AAMAAABkAAQAAgAA\r\n\
        User-Agent: marbhttp-h2-bench/0.1\r\n\
        Accept: application/json\r\n\
        \r\n";

    let ns_det_h2c = bench_ns_per_iter(warmup, round, rounds, batch * 16, || usize::from(detect_cleartext_protocol(black_box(CLIENT_PREFACE)) == CleartextProtocol::H2cPriorKnowledge));
    report("h2c detect_cleartext_protocol (preface)", CLIENT_PREFACE.len(), ns_det_h2c);

    let ns_det_h1 = bench_ns_per_iter(warmup, round, rounds, batch * 16, || usize::from(detect_cleartext_protocol(black_box(http1_upgrade)) == CleartextProtocol::Http1));
    report("h2c detect_cleartext_protocol (HTTP/1.1)", http1_upgrade.len(), ns_det_h1);

    // 10. h2c HTTP/1.1 Upgrade end-to-end (parse + header-secure + base64url + Settings + Stream 1)
    let ns_h2c_upg = bench_ns_per_iter(warmup, round, rounds, batch, || {
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(h2_cfg, black_box(http1_upgrade)).unwrap();
        consumed + head.header_count + conn.remote_initial_window_size() as usize
    });
    report("h2c upgrade e2e (HTTP/1.1 -> H2Connection)", http1_upgrade.len(), ns_h2c_upg);
}
