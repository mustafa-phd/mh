use bench::{encode_kv_headers, export_manifest_payloads, pack_varied_payloads, run_proto_bin, TableRunner};
use marbhttp_h2::{
    detect_cleartext_protocol, encode_frame, encode_settings, parse_frame, validate_h2_request, CleartextProtocol, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event, HeaderBlockScratch, HpackDecoder,
    HpackEncoder, Setting, SettingId, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_header_secure::SecureConfig;
use std::hint::black_box;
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
const MIXED_WARM: &[(&[u8], &[u8])] = &[(b":authority", b"api.example.com"), (b"user-agent", b"marbhttp-h2-bench/0.1"), (b"accept", b"application/json"), (b"content-type", b"application/json")];
const MIXED_INDEXED: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"api.example.com"),
    (b"accept-encoding", b"gzip, deflate"),
    (b"user-agent", b"marbhttp-h2-bench/0.1"),
    (b"accept", b"application/json"),
    (b"content-type", b"application/json"),
];
const MIXED_LITERAL: &[(&[u8], &[u8])] = &[
    (b":path", b"/v1/users/profile?include=roles&lang=en"),
    (b"authorization", b"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
    (b"cookie", b"session=abcdef0123456789; theme=dark"),
    (b"x-request-id", b"req-0192837465abcdef"),
];
const HTTP1_UPGRADE: &[u8] = b"GET /v1/users/profile?include=roles&lang=en HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nUser-Agent: marbhttp-h2-bench/0.1\r\nAccept: application/json\r\n\r\n";
const EVICT_TABLE_SIZE: usize = 256;
const STRESS_RESET_ITERS: usize = 64;
const VARIED_N: usize = 64;
struct H2Payloads {
    hdr: FrameHeader,
    hdr_bytes: [u8; 9],
    indexed_block: [u8; 6],
    lit_block: Vec<u8>,
    warm_init: Vec<u8>,
    dyn_block: Vec<u8>,
    evict_init: Vec<u8>,
    evict_block: Vec<u8>,
    mixed_init: Vec<u8>,
    mixed_req_block: Vec<u8>,
    req_headers_kv: Vec<u8>,
    frame_seq_wire: Vec<u8>,
    stream_wire: Vec<u8>,
    stress_wire: Vec<u8>,
    varied_rids: Vec<String>,
    varied_lit_blocks: Vec<Vec<u8>>,
    varied_dyn_init: Vec<u8>,
    varied_dyn_blocks: Vec<Vec<u8>>,
    varied_hdrs_kv: Vec<Vec<u8>>,
    varied_stream_wires: Vec<Vec<u8>>,
}
impl H2Payloads {
    fn build() -> Self {
        let (hdr, mut hdr_bytes, indexed_block) = (FrameHeader { length: 16_384, frame_type: FrameType::Data, flags: 0x01, stream_id: 1 }, [0u8; 9], [0x82, 0x87, 0x84, 0x85, 0x88, 0x90]);
        hdr.encode(&mut hdr_bytes).unwrap();
        let (mut lit_block, mut warm_init, mut dyn_block, mut evict_init, mut evict_block, mut mixed_init, mut mixed_req_block) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut enc_dyn, mut enc_evict_init, mut enc_mix) = (HpackEncoder::default(), HpackEncoder::default(), HpackEncoder::default());
        HpackEncoder::new(0).encode_into(REQ_HEADERS, &mut lit_block);
        enc_dyn.encode_into(REQ_HEADERS, &mut warm_init);
        enc_dyn.encode_into(REQ_HEADERS, &mut dyn_block);
        enc_evict_init.set_max_table_size(EVICT_TABLE_SIZE);
        enc_evict_init.encode_into(REQ_HEADERS, &mut evict_init);
        HpackEncoder::new(EVICT_TABLE_SIZE).encode_into(REQ_HEADERS, &mut evict_block);
        enc_mix.encode_into(MIXED_WARM, &mut mixed_init);
        enc_mix.encode_into(MIXED_INDEXED, &mut mixed_req_block);
        MIXED_LITERAL.iter().for_each(|&(n, v)| enc_mix.encode_never_indexed(n, v, &mut mixed_req_block));
        let (payload, mut stream_wire, mut stress_wire) = ([b'a'; 64], Vec::new(), Vec::with_capacity(2048));
        let enc_h = |sid, w: &mut Vec<u8>| encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &lit_block, pad_len: 0 }, w).unwrap();
        let enc_d = |sid, w: &mut Vec<u8>| encode_frame(&Frame::Data { stream_id: sid, end_stream: true, data: &payload, pad_len: 0 }, w).unwrap();
        enc_h(1, &mut stream_wire);
        enc_d(1, &mut stream_wire);
        (0..8u32).for_each(|i| _ = enc_h(i * 2 + 1, &mut stress_wire));
        (0..8u32).for_each(|i| _ = enc_d(i * 2 + 1, &mut stress_wire));
        let mut frame_seq_wire = stream_wire.clone();
        encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 128 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut frame_seq_wire).unwrap();
        encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: 65_536 }, &mut frame_seq_wire).unwrap();
        let varied_rids: Vec<String> = (0..VARIED_N).map(|i| format!("req-{:016x}", 0x0192_8374_65ab_cdefu64.wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)))).collect();
        let (mut varied_lit_blocks, mut varied_dyn_init, mut varied_dyn_blocks, mut varied_hdrs_kv, mut varied_stream_wires) =
            (Vec::with_capacity(VARIED_N), Vec::new(), Vec::with_capacity(VARIED_N), Vec::with_capacity(VARIED_N), Vec::with_capacity(VARIED_N));
        let (mut enc_vlit, mut enc_vdyn) = (HpackEncoder::new(0), HpackEncoder::default());
        enc_vdyn.encode_into(&REQ_HEADERS[..8], &mut varied_dyn_init);
        for rid in &varied_rids {
            let mut h = [REQ_HEADERS[0]; 9];
            h.copy_from_slice(REQ_HEADERS);
            h[8] = (b"x-request-id", rid.as_bytes());
            let (mut lb, mut db, mut sw) = (Vec::new(), Vec::new(), Vec::new());
            enc_vlit.encode_into(&h, &mut lb);
            enc_vdyn.encode_into(&h[..8], &mut db);
            enc_vdyn.encode_header_with_mode(b"x-request-id", rid.as_bytes(), marbhttp_h2::IndexingMode::WithoutIndexing, &mut db);
            encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &lb, pad_len: 0 }, &mut sw).unwrap();
            enc_d(1, &mut sw);
            varied_lit_blocks.push(lb);
            varied_dyn_blocks.push(db);
            varied_hdrs_kv.push(encode_kv_headers(&h));
            varied_stream_wires.push(sw);
        }
        Self {
            hdr,
            hdr_bytes,
            indexed_block,
            lit_block,
            warm_init,
            dyn_block,
            evict_init,
            evict_block,
            mixed_init,
            mixed_req_block,
            req_headers_kv: encode_kv_headers(REQ_HEADERS),
            frame_seq_wire,
            stream_wire,
            stress_wire,
            varied_rids,
            varied_lit_blocks,
            varied_dyn_init,
            varied_dyn_blocks,
            varied_hdrs_kv,
            varied_stream_wires,
        }
    }
}
struct StressRunner {
    conn: H2Connection,
    cfg: H2Config,
    wire: Vec<u8>,
    stream_slots: Vec<(usize, u32)>,
    reset_iters: usize,
    sid_stride: u32,
    iters: usize,
    next_sid: u32,
}
impl StressRunner {
    fn new(wire: &[u8], cfg: H2Config, reset_iters: usize, sid_stride: u32) -> Self {
        let (min_s, cfg) = ((reset_iters * (sid_stride as usize / 2)) as u32, cfg.with_require_preface(false));
        let (cfg, mut pos, mut slots) = (if cfg.max_concurrent_streams < min_s { cfg.with_max_concurrent_streams(min_s) } else { cfg }, 0usize, Vec::with_capacity(16));
        while pos + 9 <= wire.len() {
            let h = FrameHeader::decode(&wire[pos..pos + 9]).unwrap();
            if h.stream_id != 0 {
                slots.push((pos + 5, (h.stream_id - 1) / 2));
            }
            pos += 9 + h.length as usize;
        }
        Self { conn: H2Connection::new(cfg), cfg, wire: wire.to_vec(), stream_slots: slots, reset_iters, sid_stride, iters: 0, next_sid: 1 }
    }
    fn prepare_iter(&mut self) -> u32 {
        if self.iters >= self.reset_iters {
            (self.conn, self.iters, self.next_sid) = (H2Connection::new(self.cfg), 0, 1);
        }
        let base = self.next_sid;
        (self.next_sid, self.iters) = (self.next_sid + self.sid_stride, self.iters + 1);
        base
    }
    fn feed_wire(&mut self) -> usize {
        let (mut pos, mut acc) = (0, 0usize);
        while pos < self.wire.len() {
            let (ev, n) = self.conn.feed_frame(black_box(&self.wire[pos..])).unwrap();
            pos += n;
            acc += match ev {
                H2Event::RequestHeaders { head, .. } => head.header_count,
                H2Event::Data { data, .. } => data.len(),
                _ => unreachable!(),
            };
        }
        pos + acc
    }
    fn step(&mut self) -> usize {
        let base = self.prepare_iter();
        for &(off, slot) in &self.stream_slots {
            self.wire[off..off + 4].copy_from_slice(&((base + slot * 2) & 0x7fff_ffff).to_be_bytes());
        }
        self.feed_wire()
    }
    fn step_wire(&mut self, src: &[u8]) -> usize {
        let base = self.prepare_iter();
        self.wire.clear();
        self.wire.extend_from_slice(src);
        let sid_bytes = (base & 0x7fff_ffff).to_be_bytes();
        let mut pos = 0usize;
        while pos + 9 <= self.wire.len() {
            let len = ((self.wire[pos] as usize) << 16) | ((self.wire[pos + 1] as usize) << 8) | (self.wire[pos + 2] as usize);
            self.wire[pos + 5..pos + 9].copy_from_slice(&sid_bytes);
            pos += 9 + len;
        }
        self.feed_wire()
    }
}
fn decode_frame_seq(wire: &[u8]) -> usize {
    let (mut pos, mut acc) = (0, 0usize);
    while pos < wire.len() {
        let (f, c) = parse_frame(&wire[pos..], MIN_MAX_FRAME_SIZE).unwrap();
        pos += c;
        acc += match f {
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
    assert_eq!(FrameHeader::decode(&p.hdr_bytes).unwrap(), p.hdr);
    let (mut pos, mut fk) = (0, 0usize);
    while pos < p.frame_seq_wire.len() {
        let (f, c) = parse_frame(&p.frame_seq_wire[pos..], MIN_MAX_FRAME_SIZE).unwrap();
        pos += c;
        match (fk, f) {
            (0, Frame::Headers { stream_id: 1, .. }) | (3, Frame::WindowUpdate { stream_id: 0, increment: 65_536 }) => {}
            (1, Frame::Data { stream_id: 1, end_stream: true, data, .. }) => assert_eq!(data.len(), 64),
            (2, Frame::Settings { ack: false, payload }) => assert_eq!(payload.len(), 12),
            other => panic!("unexpected frame in sequence: {other:?}"),
        }
        fk += 1;
    }
    assert_eq!((pos, fk), (p.frame_seq_wire.len(), 4));
    let (mut scratch, mut dec_mix, mut dec_lit, mut dec_evict, mut dec_evict_dtsu) =
        (HeaderBlockScratch::new(), HpackDecoder::default(), HpackDecoder::default(), HpackDecoder::new(EVICT_TABLE_SIZE), HpackDecoder::default());
    dec_mix.decode_into(&p.mixed_init, &mut scratch, 65_536).unwrap();
    dec_mix.decode_into(&p.mixed_req_block, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), MIXED_INDEXED.len() + MIXED_LITERAL.len());
    dec_lit.decode_into(&p.lit_block, &mut scratch, 65_536).unwrap();
    let head = validate_h2_request(&scratch, &SecureConfig::new()).unwrap();
    assert_eq!((head.header_count, head.content_length), (REQ_HEADERS.len(), Some(64)));
    dec_evict_dtsu.decode_into(&p.evict_init, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), REQ_HEADERS.len());
    for _ in 0..2 {
        dec_evict.decode_into(&p.evict_block, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), REQ_HEADERS.len());
        dec_evict_dtsu.decode_into(&p.evict_block, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), REQ_HEADERS.len());
    }
    let mut dec_vdyn = HpackDecoder::default();
    dec_vdyn.decode_into(&p.varied_dyn_init, &mut scratch, 65_536).unwrap();
    for (i, (lb, db)) in p.varied_lit_blocks.iter().zip(&p.varied_dyn_blocks).enumerate() {
        dec_lit.decode_into(lb, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(8), Some((b"x-request-id".as_slice(), p.varied_rids[i].as_bytes())));
        dec_vdyn.decode_into(db, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(8), Some((b"x-request-id".as_slice(), p.varied_rids[i].as_bytes())));
    }
    let (bench_cfg, mut conn) = (H2Config::new().with_require_preface(false), H2Connection::new(H2Config::new().with_require_preface(false)));
    let (ev1, n1) = conn.feed_frame(&p.stream_wire).unwrap();
    let (ev2, n2) = conn.feed_frame(&p.stream_wire[n1..]).unwrap();
    assert!(n1 + n2 == p.stream_wire.len() && matches!(ev1, H2Event::RequestHeaders { .. }) && matches!(ev2, H2Event::Data { data, .. } if data.len() == 64));
    assert_eq!(StressRunner::new(&p.stress_wire, bench_cfg, STRESS_RESET_ITERS, 16).step(), p.stress_wire.len() + 8 * (REQ_HEADERS.len() + 64));
    assert_eq!((detect_cleartext_protocol(CLIENT_PREFACE), detect_cleartext_protocol(HTTP1_UPGRADE)), (CleartextProtocol::H2cPriorKnowledge, CleartextProtocol::Http1));
    let (_, upg, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), HTTP1_UPGRADE).unwrap();
    assert!(consumed == HTTP1_UPGRADE.len() && upg.header_count >= 5);
}
fn run_all(r: &mut TableRunner, p: &H2Payloads) {
    r.banner("marbhttp-h2 benchmark (zero external runtime deps, #![forbid(unsafe_code)])", 96);
    r.run("h2-frame-decode", "h2-frame-decode (HDR+DATA+SET+WU)", p.frame_seq_wire.len(), 1, || decode_frame_seq(black_box(&p.frame_seq_wire)));
    let (mut scratch, mut dec_mix, mut dec_static, mut dec_lit, mut dec_dyn, mut dec_evict) =
        (HeaderBlockScratch::new(), HpackDecoder::default(), HpackDecoder::default(), HpackDecoder::default(), HpackDecoder::default(), HpackDecoder::new(EVICT_TABLE_SIZE));
    dec_mix.decode_into(&p.mixed_init, &mut scratch, 65_536).unwrap();
    r.run("hpack-decode-req", "hpack-decode-req (static+dyn+Huffman)", p.mixed_req_block.len(), 1, || {
        dec_mix.decode_into(black_box(&p.mixed_req_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    r.run("frame_header_decode", "frame_header decode (9B)", 9, 1, || {
        let h = FrameHeader::decode(black_box(&p.hdr_bytes)).unwrap();
        h.length as usize + h.stream_id as usize
    });
    r.run("frame_header_encode", "frame_header encode (9B)", 9, 1, || {
        let mut out = [0u8; 9];
        black_box(p.hdr).encode(&mut out).unwrap();
        let out = black_box(out);
        out[0] as usize + out[8] as usize
    });
    r.run("hpack_static", "hpack decode (6 static indexed)", p.indexed_block.len(), 1, || {
        dec_static.decode_into(black_box(&p.indexed_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("hpack_literal_huffman", "hpack decode (literal + Huffman)", p.lit_block.len(), 1, || {
        dec_lit.decode_into(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    dec_dyn.decode_into(&p.warm_init, &mut scratch, 65_536).unwrap();
    r.run("hpack_warm_dyn", "hpack decode (warm dynamic table)", p.dyn_block.len(), 1, || {
        dec_dyn.decode_into(black_box(&p.dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("hpack_dyn_eviction", "hpack decode (dynamic table eviction)", p.evict_block.len(), 1, || {
        dec_evict.decode_into(black_box(&p.evict_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    let (mut enc_buf, mut enc_lit, mut enc_dyn, sec_cfg, h2_cfg) = (Vec::with_capacity(256), HpackEncoder::new(0), HpackEncoder::default(), SecureConfig::new(), H2Config::new().with_require_preface(false));
    r.run("hpack_encode_literal_huffman", "hpack encode (literal + Huffman)", p.req_headers_kv.len(), 1, || {
        enc_buf.clear();
        enc_lit.encode_into(black_box(REQ_HEADERS), &mut enc_buf);
        black_box(enc_buf.as_slice()).len()
    });
    enc_dyn.encode_into(REQ_HEADERS, &mut enc_buf);
    r.run("hpack_encode_warm_dyn", "hpack encode (warm dynamic table)", p.req_headers_kv.len(), 1, || {
        enc_buf.clear();
        enc_dyn.encode_into(black_box(REQ_HEADERS), &mut enc_buf);
        black_box(enc_buf.as_slice()).len()
    });
    r.run("hpack_validate", "hpack + marbhttp-header-secure validate", p.lit_block.len(), 1, || {
        dec_lit.decode_into(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        let h = validate_h2_request(&scratch, &sec_cfg).unwrap();
        h.header_count + h.content_length.unwrap_or(0) as usize
    });
    let (mut e2e_runner, mut stress_runner) = (StressRunner::new(&p.stream_wire, h2_cfg, 256, 2), StressRunner::new(&p.stress_wire, h2_cfg, STRESS_RESET_ITERS, 16));
    r.run("e2e_h2_conn", "e2e H2Connection (HEADERS+HPACK+sec+DATA)", p.stream_wire.len(), 1, || e2e_runner.step());
    r.run("h2_stress_multistream", "stress 8-stream interleaved H2Connection", p.stress_wire.len(), 1, || stress_runner.step());
    r.run("h2c_detect_preface", "h2c detect_cleartext_protocol (preface)", CLIENT_PREFACE.len(), 16, || usize::from(detect_cleartext_protocol(black_box(CLIENT_PREFACE)) == CleartextProtocol::H2cPriorKnowledge));
    r.run("h2c_detect_http1", "h2c detect_cleartext_protocol (HTTP/1.1)", HTTP1_UPGRADE.len(), 16, || usize::from(detect_cleartext_protocol(black_box(HTTP1_UPGRADE)) == CleartextProtocol::Http1));
    r.run("h2c_upgrade", "h2c upgrade e2e (HTTP/1.1 -> H2Connection)", HTTP1_UPGRADE.len(), 1, || {
        let (c, h, n) = H2Connection::from_h2c_upgrade(h2_cfg, black_box(HTTP1_UPGRADE)).unwrap();
        n + h.header_count + c.remote_initial_window_size() as usize
    });
    let (mut dec_vlit, mut dec_vdyn, mut enc_vlit, mut enc_vdyn, mut vidx) = (HpackDecoder::default(), HpackDecoder::default(), HpackEncoder::new(0), HpackEncoder::default(), 0usize);
    dec_vdyn.decode_into(&p.varied_dyn_init, &mut scratch, 65_536).unwrap();
    enc_vdyn.encode_into(&REQ_HEADERS[..8], &mut enc_buf);
    let mut varied_hdrs = [REQ_HEADERS[0]; 9];
    varied_hdrs.copy_from_slice(REQ_HEADERS);
    r.run("hpack_varied_decode_lit", "hpack decode varied (64 x-request-id, lit)", p.varied_lit_blocks[0].len(), 1, || {
        let blk = &p.varied_lit_blocks[vidx & (VARIED_N - 1)];
        vidx = vidx.wrapping_add(1);
        dec_vlit.decode_into(black_box(blk), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("hpack_varied_decode_dyn", "hpack decode varied (64 x-request-id, dyn)", p.varied_dyn_blocks[0].len(), 1, || {
        let blk = &p.varied_dyn_blocks[vidx & (VARIED_N - 1)];
        vidx = vidx.wrapping_add(1);
        dec_vdyn.decode_into(black_box(blk), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("hpack_varied_encode_lit", "hpack encode varied (64 x-request-id, lit)", p.varied_hdrs_kv[0].len(), 1, || {
        let rid = p.varied_rids[vidx & (VARIED_N - 1)].as_bytes();
        vidx = vidx.wrapping_add(1);
        varied_hdrs[8] = (b"x-request-id", rid);
        enc_buf.clear();
        enc_vlit.encode_into(black_box(&varied_hdrs), &mut enc_buf);
        black_box(enc_buf.as_slice()).len()
    });
    r.run("hpack_varied_encode_dyn", "hpack encode varied (64 x-request-id, dyn)", p.varied_hdrs_kv[0].len(), 1, || {
        let rid = p.varied_rids[vidx & (VARIED_N - 1)].as_bytes();
        vidx = vidx.wrapping_add(1);
        varied_hdrs[8] = (b"x-request-id", rid);
        enc_buf.clear();
        enc_vdyn.encode_into(black_box(&varied_hdrs), &mut enc_buf);
        black_box(enc_buf.as_slice()).len()
    });
    let mut varied_e2e_runner = StressRunner::new(&p.varied_stream_wires[0], h2_cfg, 256, 2);
    r.run("e2e_h2_conn_varied", "e2e H2Connection varied (64 x-request-id)", p.varied_stream_wires[0].len(), 1, || {
        let sw = &p.varied_stream_wires[vidx & (VARIED_N - 1)];
        vidx = vidx.wrapping_add(1);
        varied_e2e_runner.step_wire(sw)
    });
}
fn export_h2_payloads(dir: &std::path::Path, p: &H2Payloads) -> Result<(), String> {
    let (vlit, vdyn, vkv, vconn) = (pack_varied_payloads(&p.varied_lit_blocks), pack_varied_payloads(&p.varied_dyn_blocks), pack_varied_payloads(&p.varied_hdrs_kv), pack_varied_payloads(&p.varied_stream_wires));
    export_manifest_payloads(
        dir,
        &[
            ("h2", "hpack-decode-req", "h2_hpack_decode_req.bin", &p.mixed_req_block, Some(&p.mixed_init), MIXED_INDEXED.len() + MIXED_LITERAL.len()),
            ("h2", "hpack_static", "h2_hpack_static.bin", &p.indexed_block, None, 6),
            ("h2", "hpack_literal_huffman", "h2_hpack_literal_huffman.bin", &p.lit_block, None, REQ_HEADERS.len()),
            ("h2", "hpack_warm_dyn", "h2_hpack_warm_dyn.bin", &p.dyn_block, Some(&p.warm_init), REQ_HEADERS.len()),
            ("h2", "hpack_dyn_eviction", "h2_hpack_dyn_eviction.bin", &p.evict_block, Some(&p.evict_init), REQ_HEADERS.len()),
            ("h2-validate", "hpack_validate", "h2_hpack_validate.bin", &p.lit_block, None, REQ_HEADERS.len()),
            ("h2-encode", "hpack_encode_literal_huffman", "h2_hpack_encode_lit.bin", &p.req_headers_kv, None, REQ_HEADERS.len()),
            ("h2-encode", "hpack_encode_warm_dyn", "h2_hpack_encode_dyn.bin", &p.req_headers_kv, Some(&p.req_headers_kv), REQ_HEADERS.len()),
            ("h2-frame", "h2-frame-decode", "h2_frame_decode.bin", &p.frame_seq_wire, None, 4),
            ("h2-frame", "frame_header_decode", "h2_frame_header.bin", &p.hdr_bytes, None, 1),
            ("h2-frame", "frame_header_encode", "h2_frame_header_encode.bin", &p.hdr_bytes, None, 1),
            ("h2-conn", "e2e_h2_conn", "h2_e2e_conn.bin", &p.stream_wire, None, 2),
            ("h2-conn", "h2_stress_multistream", "h2_stress_multistream.bin", &p.stress_wire, None, 16),
            ("h2-varied", "hpack_varied_decode_lit", "h2_hpack_varied_decode_lit.bin", &vlit, None, REQ_HEADERS.len()),
            ("h2-varied", "hpack_varied_decode_dyn", "h2_hpack_varied_decode_dyn.bin", &vdyn, Some(&p.varied_dyn_init), REQ_HEADERS.len()),
            ("h2-encode-varied", "hpack_varied_encode_lit", "h2_hpack_varied_encode_lit.bin", &vkv, None, REQ_HEADERS.len()),
            ("h2-encode-varied", "hpack_varied_encode_dyn", "h2_hpack_varied_encode_dyn.bin", &vkv, Some(&p.req_headers_kv), REQ_HEADERS.len()),
            ("h2-conn-varied", "e2e_h2_conn_varied", "h2_e2e_conn_varied.bin", &vconn, None, 2),
        ],
    )
}
fn main() {
    run_proto_bin("h2bench", 44, H2Payloads::build, verify_all, export_h2_payloads, run_all);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn h2_payloads_verify_cleanly() {
        verify_all(&H2Payloads::build());
    }
    #[test]
    fn h2_export_payloads_writes_manifest_and_init_files() {
        let dir = std::env::temp_dir().join(format!("marb_h2_export_{}", std::process::id()));
        export_h2_payloads(&dir, &H2Payloads::build()).unwrap();
        let man = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        assert!(
            man.contains("hpack-decode-req")
                && man.contains("hpack_warm_dyn")
                && man.contains("hpack_dyn_eviction")
                && man.contains("hpack_validate")
                && man.contains("h2-frame-decode")
                && man.contains("frame_header_encode")
                && man.contains("hpack_varied_encode_dyn")
                && man.contains("e2e_h2_conn_varied")
        );
        assert!(
            dir.join("h2_hpack_decode_req.bin.init").exists()
                && dir.join("h2_hpack_warm_dyn.bin.init").exists()
                && dir.join("h2_hpack_dyn_eviction.bin.init").exists()
                && dir.join("h2_hpack_validate.bin").exists()
                && dir.join("h2_frame_header_encode.bin").exists()
                && dir.join("h2_hpack_varied_decode_dyn.bin.init").exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn h2_stress_runner_resets_every_64_iterations() {
        let p = H2Payloads::build();
        let exp = p.stress_wire.len() + 8 * (REQ_HEADERS.len() + 64);
        let mut sr = StressRunner::new(&p.stress_wire, H2Config::new().with_require_preface(false), STRESS_RESET_ITERS, 16);
        (0..STRESS_RESET_ITERS + 2).for_each(|_| assert_eq!(sr.step(), exp));
        assert_eq!(sr.iters, 2);
    }
    #[test]
    fn h2bench_records_required_keys_and_valid_json() {
        let (p, mut r) = (H2Payloads::build(), TableRunner::new("h2bench", false, 44, Duration::ZERO, Duration::from_micros(100), 1, 1));
        run_all(&mut r, &p);
        bench::assert_bench_report_contract(
            &r.report,
            "h2bench",
            &[
                "h2-frame-decode",
                "hpack-decode-req",
                "frame_header_decode",
                "frame_header_encode",
                "hpack_static",
                "hpack_literal_huffman",
                "hpack_warm_dyn",
                "hpack_dyn_eviction",
                "hpack_encode_literal_huffman",
                "hpack_encode_warm_dyn",
                "hpack_validate",
                "e2e_h2_conn",
                "h2_stress_multistream",
                "h2c_detect_preface",
                "h2c_detect_http1",
                "h2c_upgrade",
                "hpack_varied_decode_lit",
                "hpack_varied_decode_dyn",
                "hpack_varied_encode_lit",
                "hpack_varied_encode_dyn",
                "e2e_h2_conn_varied",
            ],
        );
    }
}
