use bench::{build_varied_request_ids, encode_kv_headers, export_manifest_payloads, next_varied_idx, pack_varied_payloads, proto_req_headers, run_proto_bin, TableRunner, STRESS_RESET_ITERS, VARIED_N};
use marbhttp_h3::{
    decode_h3_datagram, decode_h3_masque_datagram, decode_varint, decode_webtransport_bidi_header, decode_webtransport_capsule, encode_capsule, encode_h3_datagram, encode_h3_frame, encode_h3_masque_datagram,
    encode_h3_settings, encode_quic_packet_header, encode_varint, encode_webtransport_bidi_header, parse_h3_frame, parse_proxy_status, parse_quic_packet_header, split_gro_datagrams, validate_h3_request, Capsule,
    EncryptionLevel, H3Config, H3Connection, H3Event, H3Frame, H3FrameHeader, H3FrameType, H3Setting, H3SettingId, H3TransportDriver, QpackDecoder, QpackEncoder, QpackScratch, QuicEcnCodepoint, QuicGsoBatcher,
    QuicPacketHeader, QuicTransport, TransportEvent, UniStreamType, ZeroRttPolicy, QUIC_VERSION_1,
};
use marbhttp_header_secure::SecureConfig;
use std::hint::black_box;
const STATIC_HEADERS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"accept", b"*/*"), (b"accept-encoding", b"gzip, deflate, br"), (b"cache-control", b"no-cache")];
const REQ_HEADERS: &[(&[u8], &[u8])] = &proto_req_headers(b"marbhttp-h3-bench/0.1");
const RESP_HEADERS: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json"), (b"content-length", b"16")];
const ZERO_RTT_GET_HEADERS: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/health")];
const SECURE_REQ_12: &[(&[u8], &[u8])] = &[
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
const QUIC_VARINTS: &[u64] = &[37, 15_293, 1_000_000, 151_288_809_941_952_652];
struct H3Payloads {
    vi_wire: Vec<u8>,
    init_hdr: QuicPacketHeader<'static>,
    init_hdr_len: usize,
    init_wire: Vec<u8>,
    short_hdr: QuicPacketHeader<'static>,
    short_hdr_len: usize,
    short_wire: Vec<u8>,
    fh: H3FrameHeader,
    fh_wire: Vec<u8>,
    static_block: Vec<u8>,
    lit_block: Vec<u8>,
    secure_12_block: Vec<u8>,
    enc_stream: Vec<u8>,
    dyn_block: Vec<u8>,
    req_headers_kv: Vec<u8>,
    frame_data_large_wire: Vec<u8>,
    stream_wire: Vec<u8>,
    zero_rtt_get_wire: Vec<u8>,
    varied_rids: Vec<String>,
    varied_lit_blocks: Vec<Vec<u8>>,
    varied_dyn_enc_stream: Vec<u8>,
    varied_dyn_blocks: Vec<Vec<u8>>,
    varied_hdrs_kv: Vec<Vec<u8>>,
    varied_dyn_init_kv: Vec<u8>,
    varied_stream_wires: Vec<Vec<u8>>,
    gso_pkt: Vec<u8>,
    gso_mtu_payload: Vec<u8>,
    gro_buf: Vec<u8>,
    h3_dgram_payload: [u8; 64],
    wt_dgram_wire: Vec<u8>,
    wt_capsule_wire: Vec<u8>,
    proxy_status_hdr: &'static [u8],
}
impl H3Payloads {
    fn build() -> Self {
        let (mut vi_wire, mut tmp) = (Vec::with_capacity(16), [0u8; 8]);
        for &v in QUIC_VARINTS {
            let n = encode_varint(v, &mut tmp).unwrap();
            vi_wire.extend_from_slice(&tmp[..n]);
        }
        let (init_hdr, short_hdr, fh) = (
            QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: DCID, scid: SCID, token: b"", payload_len: 1174, pn_len: 2 },
            QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: false, pn_len: 2, dcid: DCID },
            H3FrameHeader { frame_type: H3FrameType::Data, length: 16_384 },
        );
        let (mut init_wire, mut short_wire, mut fh_wire) = (Vec::with_capacity(1200), Vec::with_capacity(32), Vec::new());
        let (init_hdr_len, short_hdr_len) = (encode_quic_packet_header(&init_hdr, &mut init_wire).unwrap(), encode_quic_packet_header(&short_hdr, &mut short_wire).unwrap());
        init_wire.resize(init_wire.len() + 1174, 0x00);
        short_wire.resize(short_wire.len() + 20, 0x00);
        fh.encode(&mut fh_wire).unwrap();
        let enc0 = |hs: &[(&[u8], &[u8])]| {
            let mut v = Vec::new();
            QpackEncoder::new(0, true).encode_field_section(hs, &mut v, None);
            v
        };
        let (static_block, lit_block, secure_12_block, mut enc_stream, mut dyn_block) = (enc0(STATIC_HEADERS), enc0(REQ_HEADERS), enc0(SECURE_REQ_12), Vec::new(), Vec::new());
        QpackEncoder::new(4096, true).encode_field_section(REQ_HEADERS, &mut dyn_block, Some(&mut enc_stream));
        let (mut frame_data_large_wire, data_chunk, grease, payload, mut stream_wire) = (Vec::with_capacity(70_000), vec![b'd'; 16_384], [0x5Au8; 24], [b'a'; 64], Vec::new());
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &secure_12_block }, &mut frame_data_large_wire).unwrap();
        encode_h3_frame(&H3Frame::Unknown { frame_type: 0x21, payload: &grease }, &mut frame_data_large_wire).unwrap();
        (0..4).for_each(|_| _ = encode_h3_frame(&H3Frame::Data { payload: &data_chunk }, &mut frame_data_large_wire).unwrap());
        encode_h3_frame(&H3Frame::Unknown { frame_type: 0x40, payload: &grease }, &mut frame_data_large_wire).unwrap();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &lit_block }, &mut stream_wire).unwrap();
        encode_h3_frame(&H3Frame::Data { payload: &payload }, &mut stream_wire).unwrap();
        let varied_rids = build_varied_request_ids();
        let (mut varied_lit_blocks, mut varied_dyn_blocks, mut varied_hdrs_kv, mut varied_stream_wires, mut varied_dyn_enc_stream) =
            (Vec::with_capacity(VARIED_N), Vec::with_capacity(VARIED_N), Vec::with_capacity(VARIED_N), Vec::with_capacity(VARIED_N), Vec::new());
        let mut vdyn_enc = QpackEncoder::new(4096, true);
        let mut seed_blk = Vec::new();
        vdyn_enc.encode_field_section(&REQ_HEADERS[..REQ_HEADERS.len() - 1], &mut seed_blk, Some(&mut varied_dyn_enc_stream));
        for rid in &varied_rids {
            let mut hdrs = [(&[][..], &[][..]); 9];
            hdrs[..8].copy_from_slice(&REQ_HEADERS[..8]);
            hdrs[8] = (b"x-request-id", rid.as_bytes());
            let lblk = enc0(&hdrs);
            let mut sw = Vec::with_capacity(lblk.len() + payload.len() + 8);
            encode_h3_frame(&H3Frame::Headers { encoded_field_section: &lblk }, &mut sw).unwrap();
            encode_h3_frame(&H3Frame::Data { payload: &payload }, &mut sw).unwrap();
            let mut dblk = Vec::new();
            vdyn_enc.encode_field_section(&hdrs, &mut dblk, None);
            varied_lit_blocks.push(lblk);
            varied_dyn_blocks.push(dblk);
            varied_hdrs_kv.push(encode_kv_headers(&hdrs));
            varied_stream_wires.push(sw);
        }
        let (gso_pkt, gso_mtu_payload, gro_buf, h3_dgram_payload) = (vec![0x43u8; 1200], vec![0x43u8; 1200 * 3 + 600], vec![0x43u8; 1200 * 8], [0x5Au8; 64]);
        let (mut zero_rtt_get_wire, mut wt_dgram_wire) = (Vec::with_capacity(64), Vec::with_capacity(80));
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &enc0(ZERO_RTT_GET_HEADERS) }, &mut zero_rtt_get_wire).unwrap();
        encode_h3_datagram(0, &h3_dgram_payload, &mut wt_dgram_wire).unwrap();
        let mut wt_capsule_wire = Vec::new();
        encode_capsule(&Capsule::CloseWebTransportSession { error_code: 0, message: b"done" }, &mut wt_capsule_wire).unwrap();
        let proxy_status_hdr: &'static [u8] = b"edge-gw; error=dns_error; rcode=\"NXDOMAIN\"; next-protocol=h3, origin-gw; received-status=502; details=\"upstream timeout\"";
        Self {
            vi_wire,
            init_hdr,
            init_hdr_len,
            init_wire,
            short_hdr,
            short_hdr_len,
            short_wire,
            fh,
            fh_wire,
            static_block,
            lit_block,
            secure_12_block,
            enc_stream,
            dyn_block,
            req_headers_kv: encode_kv_headers(REQ_HEADERS),
            frame_data_large_wire,
            stream_wire,
            zero_rtt_get_wire,
            varied_rids,
            varied_lit_blocks,
            varied_dyn_enc_stream,
            varied_dyn_blocks,
            varied_hdrs_kv,
            varied_dyn_init_kv: encode_kv_headers(&REQ_HEADERS[..8]),
            varied_stream_wires,
            gso_pkt,
            gso_mtu_payload,
            gro_buf,
            h3_dgram_payload,
            wt_dgram_wire,
            wt_capsule_wire,
            proxy_status_hdr,
        }
    }
}
fn decode_varints(wire: &[u8]) -> (usize, usize) {
    let (mut pos, mut cnt, mut acc) = (0, 0, 0usize);
    while pos < wire.len() {
        let (v, n) = decode_varint(&wire[pos..]).unwrap();
        pos += n;
        cnt += 1;
        acc = acc.wrapping_add(v as usize).wrapping_add(n);
    }
    (cnt, acc)
}
struct H3StressRunner {
    conn: H3Connection,
    reset_iters: usize,
    streams_per_iter: u64,
    concurrent: bool,
    iters: usize,
    next_sid: u64,
}
impl H3StressRunner {
    fn new(cfg: H3Config, reset_iters: usize, streams_per_iter: u64) -> Self {
        Self::with_mode(cfg, reset_iters, streams_per_iter, false)
    }
    fn new_concurrent(cfg: H3Config, reset_iters: usize, streams_per_iter: u64) -> Self {
        Self::with_mode(cfg, reset_iters, streams_per_iter, true)
    }
    fn with_mode(cfg: H3Config, reset_iters: usize, streams_per_iter: u64, concurrent: bool) -> Self {
        let min_s = streams_per_iter as u32;
        let cfg = if cfg.max_concurrent_streams < min_s { cfg.with_max_concurrent_streams(min_s) } else { cfg };
        Self { conn: H3Connection::new_established(cfg), reset_iters, streams_per_iter, concurrent, iters: 0, next_sid: 0 }
    }
    fn step(&mut self, stream_wire: &[u8]) -> usize {
        if self.iters >= self.reset_iters {
            (self.iters, self.next_sid) = (0, 0);
        }
        let (base, mut acc) = (self.next_sid, 0usize);
        (self.next_sid, self.iters) = (self.next_sid + self.streams_per_iter * 4, self.iters + 1);
        if !self.concurrent {
            for i in 0..self.streams_per_iter {
                let sid = base + i * 4;
                let (ev1, n1) = self.conn.feed_request_frame(sid, black_box(stream_wire), true).unwrap();
                let (ev2, n2) = self.conn.feed_request_frame(sid, black_box(&stream_wire[n1..]), true).unwrap();
                acc += match (ev1, ev2) {
                    (H3Event::RequestHeaders { head, .. }, H3Event::Data { data, .. }) => n1 + n2 + head.header_count + data.len(),
                    _ => unreachable!(),
                };
            }
            return acc;
        }
        let mut n1s = [0usize; 32];
        for (i, n1_slot) in n1s.iter_mut().enumerate().take(self.streams_per_iter as usize) {
            let sid = base + (i as u64) * 4;
            let (ev1, n1) = self.conn.feed_request_frame(sid, black_box(stream_wire), false).unwrap();
            *n1_slot = n1;
            acc += match ev1 {
                H3Event::RequestHeaders { head, .. } => n1 + head.header_count,
                _ => unreachable!(),
            };
        }
        for (i, &n1) in n1s.iter().enumerate().take(self.streams_per_iter as usize) {
            let sid = base + (i as u64) * 4;
            let (ev2, n2) = self.conn.feed_request_frame(sid, black_box(&stream_wire[n1..]), true).unwrap();
            acc += match ev2 {
                H3Event::Data { data, .. } => n2 + data.len(),
                _ => unreachable!(),
            };
        }
        acc
    }
}
struct BenchTransport {
    written: usize,
    path_mtu: Option<usize>,
    ecn_batches: usize,
}
impl BenchTransport {
    const fn new(path_mtu: Option<usize>) -> Self {
        Self { written: 0, path_mtu, ecn_batches: 0 }
    }
}
impl QuicTransport for BenchTransport {
    type Error = ();
    fn send_uni_stream(&mut self, _stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.written = self.written.wrapping_add(data.len());
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, _stream_id: u64, data: &[u8], _fin: bool) -> Result<usize, ()> {
        self.written = self.written.wrapping_add(data.len());
        Ok(data.len())
    }
    fn reset_stream(&mut self, _stream_id: u64, _error_code: marbhttp_h3::H3ErrorCode) -> Result<(), ()> {
        Ok(())
    }
    fn stop_sending(&mut self, _stream_id: u64, _error_code: marbhttp_h3::H3ErrorCode) -> Result<(), ()> {
        Ok(())
    }
    fn close_connection(&mut self, _error_code: marbhttp_h3::H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.written = self.written.wrapping_add(data.len());
        Ok(data.len())
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.path_mtu
    }
    fn max_gso_segments(&self) -> usize {
        16
    }
    fn path_mtu(&self) -> Option<usize> {
        self.path_mtu
    }
    fn send_packet_batch(&mut self, coalesced_packets: &[u8], _segment_size: usize) -> Result<usize, ()> {
        self.written = self.written.wrapping_add(coalesced_packets.len());
        Ok(coalesced_packets.len())
    }
    fn send_packet_batch_with_ecn(&mut self, batch: &[u8], _segment_size: usize, _ecn: QuicEcnCodepoint) -> Result<usize, ()> {
        self.written = self.written.wrapping_add(batch.len());
        self.ecn_batches = self.ecn_batches.wrapping_add(1);
        Ok(batch.len())
    }
}
struct DriverBenchRunner {
    drv: H3TransportDriver,
    transport: BenchTransport,
    next_sid: u64,
    resp_body: [u8; 16],
}
impl DriverBenchRunner {
    fn new() -> Self {
        let (mut drv, mut transport) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
        drv.open_local_control_stream(&mut transport, 3).unwrap();
        Self { drv, transport, next_sid: 0, resp_body: [b'r'; 16] }
    }
    fn new_zero_rtt() -> Self {
        let cfg = H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent);
        let (mut drv, mut transport) = (H3TransportDriver::new(H3Connection::new(cfg)), BenchTransport::new(Some(1200)));
        let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: DCID, scid: SCID, payload_len: 1200, pn_len: 2 };
        for ev in [TransportEvent::ZeroRttPacket { header: zrtt }, TransportEvent::HandshakeAlpn { alpn: b"h3" }, TransportEvent::AddressValidated] {
            drv.process_event(&mut transport, ev, |_, _| {}).unwrap();
        }
        drv.open_local_control_stream(&mut transport, 3).unwrap();
        Self { drv, transport, next_sid: 0, resp_body: [b'r'; 16] }
    }
    fn step(&mut self, stream_wire: &[u8]) -> usize {
        let sid = self.next_sid;
        self.next_sid += 4;
        let mut acc = 0usize;
        self.drv
            .process_event(&mut self.transport, TransportEvent::BidiStreamData { stream_id: sid, data: black_box(stream_wire), fin: true }, |ev, _conn| match ev {
                H3Event::RequestHeaders { head, .. } => acc += head.header_count,
                H3Event::Data { data, .. } => acc += data.len(),
                _ => {}
            })
            .unwrap();
        let sent = self.drv.send_response(&mut self.transport, sid, black_box(RESP_HEADERS), Some(black_box(&self.resp_body)), true).unwrap();
        acc + sent
    }
    fn step_zero_rtt(&mut self, stream_wire: &[u8]) -> usize {
        let sid = self.next_sid;
        self.next_sid += 4;
        let mut acc = 0usize;
        self.drv
            .process_event(&mut self.transport, TransportEvent::BidiStreamData { stream_id: sid, data: black_box(stream_wire), fin: true }, |ev, conn| match ev {
                H3Event::RequestHeaders { head, level, .. } => {
                    acc += head.header_count + usize::from(conn.is_early_data_request(level)) + usize::from(conn.should_reject_too_early(level, &head));
                }
                H3Event::Data { data, .. } => acc += data.len(),
                _ => {}
            })
            .unwrap();
        let sent = self.drv.send_response(&mut self.transport, sid, black_box(RESP_HEADERS), Some(black_box(&self.resp_body)), true).unwrap();
        acc + sent
    }
}
struct WtDgramDriverRunner {
    drv: H3TransportDriver,
    transport: BenchTransport,
}
impl WtDgramDriverRunner {
    fn new() -> Self {
        let cfg = H3Config::new().with_enable_h3_datagram(true).with_enable_webtransport(true).with_enable_connect_protocol(true);
        let (mut drv, mut transport) = (H3TransportDriver::new(H3Connection::new_established(cfg)), BenchTransport::new(Some(1200)));
        drv.open_local_control_stream(&mut transport, 3).unwrap();
        let mut peer_ctrl = Vec::with_capacity(32);
        UniStreamType::Control.encode(&mut peer_ctrl).unwrap();
        encode_h3_settings(
            &[H3Setting { id: H3SettingId::H3Datagram, value: 1 }, H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 64 }],
            &mut peer_ctrl,
        )
        .unwrap();
        drv.process_event(&mut transport, TransportEvent::UniStreamData { stream_id: 2, data: &peer_ctrl, fin: false }, |_, _| {}).unwrap();
        drv.connection_mut().register_webtransport_session(0).unwrap();
        Self { drv, transport }
    }
    fn step(&mut self, wt_dgram_wire: &[u8], payload: &[u8]) -> usize {
        let mut acc = 0usize;
        self.drv
            .process_event(&mut self.transport, TransportEvent::Datagram { data: black_box(wt_dgram_wire) }, |ev, _| {
                if let H3Event::Datagram { stream_id, payload } = ev {
                    acc += stream_id as usize + payload.len();
                }
            })
            .unwrap();
        let sent = self.drv.send_datagram(&mut self.transport, 0, black_box(payload)).unwrap();
        acc + sent
    }
}
fn demux_h3_frame_stream(wire: &[u8]) -> usize {
    let (mut pos, mut acc) = (0, 0usize);
    while pos < wire.len() {
        let (f, c) = parse_h3_frame(&wire[pos..], 65_536).unwrap();
        pos += c;
        acc += match f {
            H3Frame::Data { payload } => payload.len(),
            H3Frame::Headers { encoded_field_section } => encoded_field_section.len(),
            H3Frame::Unknown { frame_type, payload } => (frame_type as usize) + payload.len(),
            _ => unreachable!(),
        };
    }
    pos + acc
}
fn verify_all(p: &H3Payloads) {
    assert!(p.vi_wire.len() == 15 && decode_varints(&p.vi_wire).0 == QUIC_VARINTS.len() && p.init_wire.len() >= 1200);
    assert_eq!((p.init_hdr_len, parse_quic_packet_header(&p.init_wire, DCID.len()).unwrap().1, p.short_hdr_len, parse_quic_packet_header(&p.short_wire, DCID.len()).unwrap().1), (26, 26, 9, 9));
    let (mut scratch, mut dec) = (QpackScratch::new(), QpackDecoder::new(4096, 0));
    dec.decode_field_section(&p.secure_12_block, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h3_request(&scratch, &SecureConfig::new()).unwrap().header_count, 12);
    let (mut pos, mut hn, mut dn, mut gn, mut db) = (0, 0, 0, 0, 0);
    while pos < p.frame_data_large_wire.len() {
        let (f, c) = parse_h3_frame(&p.frame_data_large_wire[pos..], 65_536).unwrap();
        pos += c;
        match f {
            H3Frame::Headers { .. } => hn += 1,
            H3Frame::Data { payload } => {
                dn += 1;
                db += payload.len();
            }
            H3Frame::Unknown { frame_type, .. } => {
                assert!(H3FrameType::is_grease(frame_type));
                gn += 1;
            }
            other => panic!("unexpected frame in stream: {other:?}"),
        }
    }
    assert_eq!((pos, hn, dn, gn, db), (p.frame_data_large_wire.len(), 1, 4, 2, 65_536));
    let mut conn = H3Connection::new_established(H3Config::new());
    let (ev1, n1) = conn.feed_request_frame(0, &p.stream_wire, true).unwrap();
    let (ev2, n2) = conn.feed_request_frame(0, &p.stream_wire[n1..], true).unwrap();
    assert!(n1 + n2 == p.stream_wire.len() && matches!(ev1, H3Event::RequestHeaders { .. }) && matches!(ev2, H3Event::Data { data, .. } if data.len() == 64));
    assert_eq!(H3StressRunner::new(H3Config::new(), STRESS_RESET_ITERS, 8).step(&p.stream_wire), 8 * (p.stream_wire.len() + REQ_HEADERS.len() + 64));
    assert_eq!(H3StressRunner::new_concurrent(H3Config::new(), STRESS_RESET_ITERS, 32).step(&p.stream_wire), 32 * (p.stream_wire.len() + REQ_HEADERS.len() + 64));
    assert!(DriverBenchRunner::new().step(&p.stream_wire) > REQ_HEADERS.len() + 64 + 16);
    assert!(DriverBenchRunner::new_zero_rtt().step_zero_rtt(&p.zero_rtt_get_wire) > ZERO_RTT_GET_HEADERS.len() + 1 + 16);
    let (mut ecn_drv, mut ecn_tx) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
    let mut ecn_sent = 0usize;
    for ecn in [QuicEcnCodepoint::Ect0, QuicEcnCodepoint::Ect0, QuicEcnCodepoint::Ect1, QuicEcnCodepoint::Ect1, QuicEcnCodepoint::Ce] {
        ecn_sent += ecn_drv.queue_gso_packet_with_ecn(&mut ecn_tx, &p.gso_pkt, EncryptionLevel::OneRtt, false, ecn).unwrap();
    }
    ecn_sent += ecn_drv.flush_gso_batch(&mut ecn_tx).unwrap();
    assert_eq!((ecn_sent, ecn_tx.ecn_batches), (1200 * 5, 3));
    let (mut mtu_drv, mut mtu_tx) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
    let mtu_flushed = mtu_drv.send_stream_via_gso(&mut mtu_tx, 0, &p.gso_mtu_payload, EncryptionLevel::OneRtt, false, QuicEcnCodepoint::Ect0).unwrap() + mtu_drv.flush_gso_batch(&mut mtu_tx).unwrap();
    assert_eq!(mtu_flushed, p.gso_mtu_payload.len());
    assert_eq!(WtDgramDriverRunner::new().step(&p.wt_dgram_wire, &p.h3_dgram_payload), p.h3_dgram_payload.len() + p.wt_dgram_wire.len());
    let mut gso = QuicGsoBatcher::new(16);
    for _ in 0..8 {
        gso.try_push(&p.gso_pkt, EncryptionLevel::OneRtt, false, None).unwrap();
    }
    assert_eq!(gso.drain_bytes_with(None, |b| Ok(b.data.len())).unwrap(), 1200 * 8);
    assert_eq!(split_gro_datagrams(&p.gro_buf, 1200).count(), 8);
    let mut dgram_buf = Vec::with_capacity(80);
    let dn = encode_h3_datagram(4, &p.h3_dgram_payload, &mut dgram_buf).unwrap();
    let (dsid, dpay) = decode_h3_datagram(&dgram_buf[..dn]).unwrap();
    assert_eq!((dsid, dpay.len()), (4, 64));
    let mut wt_buf = Vec::with_capacity(16);
    let wn = encode_webtransport_bidi_header(4, &mut wt_buf).unwrap();
    assert_eq!(decode_webtransport_bidi_header(&wt_buf[..wn]).unwrap(), (4, wn));
    assert!(matches!(decode_webtransport_capsule(&p.wt_capsule_wire, 1024).unwrap().0, Capsule::CloseWebTransportSession { error_code: 0, message: b"done" }));
    dgram_buf.clear();
    let mn = encode_h3_masque_datagram(4, 0, &p.h3_dgram_payload, &mut dgram_buf).unwrap();
    assert_eq!(decode_h3_masque_datagram(&dgram_buf[..mn]).unwrap(), (4, 0, p.h3_dgram_payload.as_slice()));
    assert_eq!(parse_proxy_status(p.proxy_status_hdr).unwrap().len(), 2);
}
fn run_all(r: &mut TableRunner, p: &H3Payloads) {
    r.banner("marbhttp-h3 benchmark (zero external runtime deps, #![forbid(unsafe_code)])", 98);
    let (sec_cfg, mut scratch, mut dec_sec12, mut enc_pkt_buf) = (SecureConfig::new(), QpackScratch::new(), QpackDecoder::new(4096, 0), Vec::with_capacity(64));
    r.run("marb-h3-qpack-req-secure", "marb-h3-qpack-req-secure (12 hdrs + RFC9114)", p.secure_12_block.len(), 1, || {
        dec_sec12.decode_field_section(black_box(&p.secure_12_block), &mut scratch, 65_536).unwrap();
        let h = validate_h3_request(&scratch, &sec_cfg).unwrap();
        h.header_count + h.regular_start
    });
    r.run("qpack_req_secure_raw", "qpack_req_secure_raw (12 hdrs raw QPACK)", p.secure_12_block.len(), 1, || {
        dec_sec12.decode_field_section(black_box(&p.secure_12_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    r.run("marb-h3-frame-data-large", "marb-h3-frame-data-large (DATA+HDR+GREASE)", p.frame_data_large_wire.len(), 1, || demux_h3_frame_stream(black_box(&p.frame_data_large_wire)));
    r.run("quic_varint_decode", "quic varint decode (1/2/4/8B)", p.vi_wire.len(), 1, || decode_varints(black_box(&p.vi_wire)).1);
    r.run("quic_varint_encode", "quic varint encode (1/2/4/8B)", p.vi_wire.len(), 1, || {
        let mut out = [0u8; 8];
        black_box(QUIC_VARINTS)
            .iter()
            .map(|&v| {
                let n = encode_varint(v, &mut out).unwrap();
                (out[0] as usize) + n
            })
            .sum()
    });
    r.run("quic_initial_header_decode", "quic Initial Long Header decode", p.init_hdr_len, 1, || match parse_quic_packet_header(black_box(&p.init_wire), 8).unwrap() {
        (QuicPacketHeader::Initial { payload_len, .. }, n) => (payload_len as usize) + n,
        _ => unreachable!(),
    });
    r.run("quic_initial_header_encode", "quic Initial Long Header encode", p.init_hdr_len, 1, || {
        enc_pkt_buf.clear();
        let n = encode_quic_packet_header(black_box(&p.init_hdr), &mut enc_pkt_buf).unwrap();
        let _ = black_box(enc_pkt_buf.as_slice());
        n
    });
    r.run("quic_short_header_decode", "quic 1-RTT Short Header decode", p.short_hdr_len, 1, || match parse_quic_packet_header(black_box(&p.short_wire), 8).unwrap() {
        (QuicPacketHeader::ShortOneRtt { pn_len, .. }, n) => (pn_len as usize) + n,
        _ => unreachable!(),
    });
    r.run("quic_short_header_encode", "quic 1-RTT Short Header encode", p.short_hdr_len, 1, || {
        enc_pkt_buf.clear();
        let n = encode_quic_packet_header(black_box(&p.short_hdr), &mut enc_pkt_buf).unwrap();
        let _ = black_box(enc_pkt_buf.as_slice());
        n
    });
    r.run("h3_frame_header_decode", "h3 frame_header decode", p.fh_wire.len(), 1, || {
        let (h, n) = H3FrameHeader::decode(black_box(&p.fh_wire)).unwrap();
        (h.length as usize) + n
    });
    r.run("h3_frame_header_encode", "h3 frame_header encode", p.fh_wire.len(), 1, || {
        enc_pkt_buf.clear();
        let n = black_box(p.fh).encode(&mut enc_pkt_buf).unwrap();
        let _ = black_box(enc_pkt_buf.as_slice());
        n
    });
    let (mut dec_static, mut dec_lit, mut dec_dyn) = (QpackDecoder::new(4096, 0), QpackDecoder::new(4096, 0), QpackDecoder::new(4096, 0));
    r.run("qpack_static", "qpack decode (6 static indexed)", p.static_block.len(), 1, || {
        dec_static.decode_field_section(black_box(&p.static_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("qpack_literal_huffman", "qpack decode (literal + Huffman)", p.lit_block.len(), 1, || {
        dec_lit.decode_field_section(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        scratch.buffer().len()
    });
    dec_dyn.feed_encoder_stream(&p.enc_stream).unwrap();
    r.run("qpack_warm_dyn", "qpack decode (warm dynamic table)", p.dyn_block.len(), 1, || {
        dec_dyn.decode_field_section(black_box(&p.dyn_block), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    let (mut enc_out, mut enc_lit, mut enc_dyn, mut enc_dyn_stream) = (Vec::with_capacity(256), QpackEncoder::new(0, true), QpackEncoder::new(4096, true), Vec::with_capacity(256));
    r.run("qpack_encode_literal_huffman", "qpack encode (literal + Huffman)", p.req_headers_kv.len(), 1, || {
        enc_out.clear();
        enc_lit.encode_field_section(black_box(REQ_HEADERS), &mut enc_out, None);
        black_box(enc_out.as_slice()).len()
    });
    enc_dyn.encode_field_section_for_stream(0, REQ_HEADERS, &mut enc_out, Some(&mut enc_dyn_stream));
    if enc_out.first().is_some_and(|&b| b != 0) {
        enc_dyn.feed_decoder_stream(&[0x80]).unwrap();
    }
    r.run("qpack_encode_warm_dyn", "qpack encode (warm dynamic table)", p.req_headers_kv.len(), 1, || {
        enc_out.clear();
        enc_dyn_stream.clear();
        enc_dyn.encode_field_section_for_stream(0, black_box(REQ_HEADERS), &mut enc_out, Some(&mut enc_dyn_stream));
        if enc_out.first().is_some_and(|&b| b != 0) {
            enc_dyn.feed_decoder_stream(black_box(&[0x80])).unwrap();
        }
        black_box(enc_out.as_slice()).len() + black_box(enc_dyn_stream.as_slice()).len()
    });
    r.run("qpack_validate", "qpack + marbhttp-header-secure validate", p.lit_block.len(), 1, || {
        dec_lit.decode_field_section(black_box(&p.lit_block), &mut scratch, 65_536).unwrap();
        let h = validate_h3_request(&scratch, &sec_cfg).unwrap();
        h.header_count + h.content_length.unwrap_or(0) as usize
    });
    let (mut e2e_runner, mut stress_runner, mut stress_runner_32, mut driver_runner) =
        (H3StressRunner::new(H3Config::new(), 256, 1), H3StressRunner::new(H3Config::new(), STRESS_RESET_ITERS, 8), H3StressRunner::new_concurrent(H3Config::new(), STRESS_RESET_ITERS, 32), DriverBenchRunner::new());
    r.run("e2e_h3_conn", "e2e 1-RTT H3Connection (HDR+QPACK+sec+DATA)", p.stream_wire.len(), 1, || e2e_runner.step(&p.stream_wire));
    r.run("h3_stress_multistream", "stress 8-stream H3Connection", p.stream_wire.len() * 8, 1, || stress_runner.step(&p.stream_wire));
    r.run("h3_stress_multistream_32", "stress 32-stream H3Connection", p.stream_wire.len() * 32, 1, || stress_runner_32.step(&p.stream_wire));
    r.run("h3_driver_e2e", "e2e H3TransportDriver (poll+resp+flush)", p.stream_wire.len() + 16, 1, || driver_runner.step(&p.stream_wire));
    let (mut dec_vlit, mut dec_vdyn, mut enc_vlit, mut enc_vdyn, mut vidx) = (QpackDecoder::new(4096, 0), QpackDecoder::new(4096, 0), QpackEncoder::new(0, true), QpackEncoder::new(4096, true), 0usize);
    dec_vdyn.feed_encoder_stream(&p.varied_dyn_enc_stream).unwrap();
    enc_out.clear();
    enc_dyn_stream.clear();
    enc_vdyn.encode_field_section_for_stream(0, &REQ_HEADERS[..8], &mut enc_out, Some(&mut enc_dyn_stream));
    if enc_out.first().is_some_and(|&b| b != 0) {
        enc_vdyn.feed_decoder_stream(&[0x80]).unwrap();
    }
    let mut varied_hdrs = [(&[][..], &[][..]); 9];
    varied_hdrs[..8].copy_from_slice(&REQ_HEADERS[..8]);
    r.run("qpack_varied_decode_lit", "qpack decode varied (64 x-request-id, lit)", p.varied_lit_blocks[0].len(), 1, || {
        dec_vlit.decode_field_section(black_box(&p.varied_lit_blocks[next_varied_idx(&mut vidx)]), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("qpack_varied_decode_dyn", "qpack decode varied (64 x-request-id, dyn)", p.varied_dyn_blocks[0].len(), 1, || {
        dec_vdyn.decode_field_section(black_box(&p.varied_dyn_blocks[next_varied_idx(&mut vidx)]), &mut scratch, 65_536).unwrap();
        scratch.len()
    });
    r.run("qpack_varied_encode_lit", "qpack encode varied (64 x-request-id, lit)", p.varied_hdrs_kv[0].len(), 1, || {
        varied_hdrs[8] = (b"x-request-id", p.varied_rids[next_varied_idx(&mut vidx)].as_bytes());
        enc_out.clear();
        enc_vlit.encode_field_section(black_box(&varied_hdrs), &mut enc_out, None);
        black_box(enc_out.as_slice()).len()
    });
    r.run("qpack_varied_encode_dyn", "qpack encode varied (64 x-request-id, dyn)", p.varied_hdrs_kv[0].len(), 1, || {
        varied_hdrs[8] = (b"x-request-id", p.varied_rids[next_varied_idx(&mut vidx)].as_bytes());
        enc_out.clear();
        enc_dyn_stream.clear();
        enc_vdyn.encode_field_section_for_stream(0, black_box(&varied_hdrs), &mut enc_out, Some(&mut enc_dyn_stream));
        if enc_out.first().is_some_and(|&b| b != 0) {
            enc_vdyn.feed_decoder_stream(black_box(&[0x80])).unwrap();
        }
        black_box(enc_out.as_slice()).len() + black_box(enc_dyn_stream.as_slice()).len()
    });
    let mut varied_e2e_runner = H3StressRunner::new(H3Config::new(), 256, 1);
    r.run("e2e_h3_conn_varied", "e2e 1-RTT H3Connection varied (64 x-request-id)", p.varied_stream_wires[0].len(), 1, || varied_e2e_runner.step(&p.varied_stream_wires[next_varied_idx(&mut vidx)]));
    run_gso_wt_masque(r, p);
}
#[inline(never)]
fn run_gso_wt_masque(r: &mut TableRunner, p: &H3Payloads) {
    let mut gso_batcher = QuicGsoBatcher::new(16);
    r.run("quic_gso_batch_drain", "quic GSO batch push + drain (8x1200B)", p.gro_buf.len(), 1, || {
        for _ in 0..8 {
            gso_batcher.try_push(black_box(&p.gso_pkt), EncryptionLevel::OneRtt, false, None).unwrap();
        }
        gso_batcher.drain_bytes_with(None, |b| Ok(black_box(b.data).len().min(b.segment_size * 8))).unwrap()
    });
    r.run("quic_gro_split", "quic GRO datagram split (8x1200B)", p.gro_buf.len(), 1, || split_gro_datagrams(black_box(&p.gro_buf), 1200).map(|d| d[0] as usize + d.len()).sum());
    let (mut gso_drv, mut gso_tx) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
    r.run("h3_driver_gso_gro", "H3TransportDriver GSO queue/flush + GRO (4x1200B)", 1200 * 8, 1, || {
        let mut n = 0usize;
        for _ in 0..4 {
            n += gso_drv.queue_gso_packet(&mut gso_tx, black_box(&p.gso_pkt), EncryptionLevel::OneRtt, false).unwrap();
        }
        n += gso_drv.flush_gso_batch(&mut gso_tx).unwrap();
        let mut g = 0usize;
        gso_drv
            .process_gro_datagrams(black_box(&p.gro_buf[..1200 * 4]), 1200, |d, _| {
                g += d.len();
                Ok(())
            })
            .unwrap();
        n + g
    });
    let mut zero_rtt_runner = DriverBenchRunner::new_zero_rtt();
    r.run("h3_driver_zero_rtt", "H3TransportDriver 0-RTT request+response", p.zero_rtt_get_wire.len() + 16, 1, || zero_rtt_runner.step_zero_rtt(&p.zero_rtt_get_wire));
    let (mut ecn_drv, mut ecn_tx) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
    r.run("h3_driver_gso_ecn", "H3TransportDriver ECN GSO batching (5x1200B)", 1200 * 5, 1, || {
        let mut n = 0usize;
        for ecn in [QuicEcnCodepoint::Ect0, QuicEcnCodepoint::Ect0, QuicEcnCodepoint::Ect1, QuicEcnCodepoint::Ect1, QuicEcnCodepoint::Ce] {
            n += ecn_drv.queue_gso_packet_with_ecn(&mut ecn_tx, black_box(&p.gso_pkt), EncryptionLevel::OneRtt, false, ecn).unwrap();
        }
        n + ecn_drv.flush_gso_batch(&mut ecn_tx).unwrap()
    });
    let (mut mtu_drv, mut mtu_tx) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), BenchTransport::new(Some(1200)));
    r.run("h3_driver_gso_mtu_split", "H3TransportDriver MTU-split GSO (4200B/1200B)", p.gso_mtu_payload.len(), 1, || {
        mtu_drv.send_stream_via_gso(&mut mtu_tx, 0, black_box(&p.gso_mtu_payload), EncryptionLevel::OneRtt, false, QuicEcnCodepoint::Ect0).unwrap() + mtu_drv.flush_gso_batch(&mut mtu_tx).unwrap()
    });
    let mut wt_dgram_runner = WtDgramDriverRunner::new();
    r.run("h3_driver_wt_datagram", "H3TransportDriver WT/H3 datagram RX+TX (64B)", p.wt_dgram_wire.len() + p.h3_dgram_payload.len(), 1, || wt_dgram_runner.step(&p.wt_dgram_wire, &p.h3_dgram_payload));
    let mut codec_buf = Vec::with_capacity(128);
    r.run("h3_datagram_codec", "RFC 9297 H3 datagram encode + decode (64B)", p.h3_dgram_payload.len(), 1, || {
        codec_buf.clear();
        let n = encode_h3_datagram(4, black_box(&p.h3_dgram_payload), &mut codec_buf).unwrap();
        let (sid, pay) = decode_h3_datagram(black_box(&codec_buf[..n])).unwrap();
        sid as usize + pay.len()
    });
    r.run("wt_stream_capsule_codec", "WebTransport bidi hdr + capsule codec", p.wt_capsule_wire.len() + 2, 1, || {
        codec_buf.clear();
        let n = encode_webtransport_bidi_header(4, &mut codec_buf).unwrap();
        let (sid, _) = decode_webtransport_bidi_header(black_box(&codec_buf[..n])).unwrap();
        let (cap, cn) = decode_webtransport_capsule(black_box(&p.wt_capsule_wire), 1024).unwrap();
        sid as usize + cn + usize::from(matches!(cap, Capsule::CloseWebTransportSession { .. }))
    });
    r.run("masque_dgram_and_proxy_status", "MASQUE H3 datagram + RFC 9209 Proxy-Status", p.h3_dgram_payload.len() + p.proxy_status_hdr.len(), 1, || {
        codec_buf.clear();
        let n = encode_h3_masque_datagram(4, 0, black_box(&p.h3_dgram_payload), &mut codec_buf).unwrap();
        let (sid, ctx, pay) = decode_h3_masque_datagram(black_box(&codec_buf[..n])).unwrap();
        let ps = parse_proxy_status(black_box(p.proxy_status_hdr)).unwrap();
        sid as usize + ctx as usize + pay.len() + ps.len()
    });
}
fn export_h3_payloads(dir: &std::path::Path, p: &H3Payloads) -> Result<(), String> {
    let (vlit, vdyn, vkv, vconn) = (pack_varied_payloads(&p.varied_lit_blocks), pack_varied_payloads(&p.varied_dyn_blocks), pack_varied_payloads(&p.varied_hdrs_kv), pack_varied_payloads(&p.varied_stream_wires));
    export_manifest_payloads(
        dir,
        &[
            ("h3-validate", "marb-h3-qpack-req-secure", "h3_qpack_req_secure.bin", &p.secure_12_block, None, SECURE_REQ_12.len()),
            ("h3", "qpack_req_secure_raw", "h3_qpack_req_secure_raw.bin", &p.secure_12_block, None, SECURE_REQ_12.len()),
            ("h3", "qpack_static", "h3_qpack_static.bin", &p.static_block, None, STATIC_HEADERS.len()),
            ("h3", "qpack_literal_huffman", "h3_qpack_literal_huffman.bin", &p.lit_block, None, REQ_HEADERS.len()),
            ("h3", "qpack_warm_dyn", "h3_qpack_warm_dyn.bin", &p.dyn_block, Some(&p.enc_stream), REQ_HEADERS.len()),
            ("h3-validate", "qpack_validate", "h3_qpack_validate.bin", &p.lit_block, None, REQ_HEADERS.len()),
            ("h3-encode", "qpack_encode_literal_huffman", "h3_qpack_encode_lit.bin", &p.req_headers_kv, None, REQ_HEADERS.len()),
            ("h3-encode", "qpack_encode_warm_dyn", "h3_qpack_encode_dyn.bin", &p.req_headers_kv, Some(&p.req_headers_kv), REQ_HEADERS.len()),
            ("h3-frame", "marb-h3-frame-data-large", "h3_frame_data_large.bin", &p.frame_data_large_wire, None, 7),
            ("h3-frame", "h3_frame_header_decode", "h3_frame_header.bin", &p.fh_wire, None, 1),
            ("h3-conn", "e2e_h3_conn", "h3_e2e_conn.bin", &p.stream_wire, None, 2),
            ("h3-varied", "qpack_varied_decode_lit", "h3_qpack_varied_decode_lit.bin", &vlit, None, REQ_HEADERS.len()),
            ("h3-varied", "qpack_varied_decode_dyn", "h3_qpack_varied_decode_dyn.bin", &vdyn, Some(&p.varied_dyn_enc_stream), REQ_HEADERS.len()),
            ("h3-encode-varied", "qpack_varied_encode_lit", "h3_qpack_varied_encode_lit.bin", &vkv, None, REQ_HEADERS.len()),
            ("h3-encode-varied", "qpack_varied_encode_dyn", "h3_qpack_varied_encode_dyn.bin", &vkv, Some(&p.varied_dyn_init_kv), REQ_HEADERS.len()),
            ("h3-conn-varied", "e2e_h3_conn_varied", "h3_e2e_conn_varied.bin", &vconn, None, 2),
            ("quic", "quic_varint_decode", "quic_varint.bin", &p.vi_wire, None, QUIC_VARINTS.len()),
            ("quic", "quic_initial_header_decode", "quic_initial_hdr.bin", &p.init_wire, None, 1),
            ("quic", "quic_short_header_decode", "quic_short_hdr.bin", &p.short_wire, None, 1),
        ],
    )
}
fn main() {
    run_proto_bin("h3bench", 46, H3Payloads::build, verify_all, export_h3_payloads, run_all);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn h3_payloads_verify_cleanly() {
        verify_all(&H3Payloads::build());
    }
    #[test]
    fn h3_stress_runner_resets_every_64_iterations() {
        let p = H3Payloads::build();
        let exp = 8 * (p.stream_wire.len() + REQ_HEADERS.len() + 64);
        let mut sr = H3StressRunner::new(H3Config::new(), STRESS_RESET_ITERS, 8);
        (0..STRESS_RESET_ITERS + 2).for_each(|_| assert_eq!(sr.step(&p.stream_wire), exp));
        assert_eq!(sr.iters, 2);
    }
    #[test]
    fn h3_export_payloads_writes_manifest_and_init_files() {
        let dir = std::env::temp_dir().join(format!("marb_h3_export_{}", std::process::id()));
        let p = H3Payloads::build();
        export_h3_payloads(&dir, &p).unwrap();
        let man = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        assert!(
            man.contains("h3-validate\tmarb-h3-qpack-req-secure")
                && man.contains("h3\tqpack_req_secure_raw")
                && man.contains("qpack_warm_dyn")
                && man.contains("qpack_validate")
                && man.contains("marb-h3-frame-data-large")
                && man.contains("quic\tquic_varint_decode\tquic_varint.bin\t15\t4")
        );
        assert!(
            man.contains("h3-varied\tqpack_varied_decode_lit")
                && man.contains("h3-varied\tqpack_varied_decode_dyn")
                && man.contains("h3-encode-varied\tqpack_varied_encode_lit")
                && man.contains("h3-encode-varied\tqpack_varied_encode_dyn")
                && man.contains("h3-conn-varied\te2e_h3_conn_varied")
        );
        assert!(
            dir.join("h3_qpack_warm_dyn.bin.init").exists()
                && dir.join("h3_qpack_req_secure_raw.bin").exists()
                && dir.join("h3_qpack_varied_decode_dyn.bin.init").exists()
                && dir.join("h3_qpack_varied_encode_dyn.bin.init").exists()
        );
        for (file, exp) in [
            ("h3_qpack_varied_decode_lit.bin", &p.varied_lit_blocks),
            ("h3_qpack_varied_decode_dyn.bin", &p.varied_dyn_blocks),
            ("h3_qpack_varied_encode_lit.bin", &p.varied_hdrs_kv),
            ("h3_qpack_varied_encode_dyn.bin", &p.varied_hdrs_kv),
            ("h3_e2e_conn_varied.bin", &p.varied_stream_wires),
        ] {
            let raw = std::fs::read(dir.join(file)).unwrap();
            let items = bench::timing::unpack_varied_payloads(&raw);
            assert_eq!(items.len(), VARIED_N);
            assert!(items.iter().zip(exp).all(|(a, b)| *a == b.as_slice()), "varied unpack mismatch for {file}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn h3bench_records_required_keys_tsv_and_baseline_gate() {
        let (p, mut r) = (H3Payloads::build(), TableRunner::new("h3bench", false, 46, Duration::ZERO, Duration::from_micros(100), 1, 1));
        run_all(&mut r, &p);
        bench::assert_bench_report_contract(
            &r.report,
            "h3bench",
            &[
                "marb-h3-qpack-req-secure",
                "qpack_req_secure_raw",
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
                "h3_stress_multistream",
                "h3_stress_multistream_32",
                "h3_driver_e2e",
                "qpack_varied_decode_lit",
                "qpack_varied_decode_dyn",
                "qpack_varied_encode_lit",
                "qpack_varied_encode_dyn",
                "e2e_h3_conn_varied",
                "quic_gso_batch_drain",
                "quic_gro_split",
                "h3_driver_gso_gro",
                "h3_driver_zero_rtt",
                "h3_driver_gso_ecn",
                "h3_driver_gso_mtu_split",
                "h3_driver_wt_datagram",
                "h3_datagram_codec",
                "wt_stream_capsule_codec",
                "masque_dgram_and_proxy_status",
            ],
        );
        for (k, exp) in [("quic_initial_header_decode", 26), ("quic_initial_header_encode", 26), ("quic_short_header_decode", 9), ("quic_short_header_encode", 9)] {
            assert_eq!(r.report.results.iter().find(|e| e.key == k).unwrap().payload_bytes, exp, "unexpected payload_bytes for {k}");
        }
        let tsv = bench::format_tsv_simple(&r.report);
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!((lines[0], lines.len()), ("workload\tns_per_op\tgibs", r.report.results.len() + 1));
        for line in &lines[1..] {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c.len(), 3, "expected 3 TSV columns in '{line}'");
            let (ns, gibs): (f64, f64) = (c[1].parse().expect("ns_per_op float"), c[2].parse().expect("gibs float"));
            assert!(ns.is_finite() && ns > 0.0 && gibs.is_finite() && gibs > 0.0);
        }
    }
}
