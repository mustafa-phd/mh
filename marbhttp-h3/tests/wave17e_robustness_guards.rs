use marbhttp_h3::*;

#[derive(Default)]
struct MockTransport {
    bidi: Vec<(u64, Vec<u8>, bool)>,
    uni: Vec<(u64, Vec<u8>)>,
    closed: Option<H3ErrorCode>,
}
impl MockTransport {
    fn bidi_bytes(&self, sid: u64) -> Vec<u8> {
        self.bidi.iter().filter(|(id, _, _)| *id == sid).flat_map(|(_, d, _)| d.iter().copied()).collect()
    }
    fn bidi_has_fin(&self, sid: u64) -> bool {
        self.bidi.iter().any(|(id, _, fin)| *id == sid && *fin)
    }
}
impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, d: &[u8]) -> Result<usize, ()> {
        self.uni.push((sid, d.to_vec()));
        Ok(d.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, d: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((sid, d.to_vec(), fin));
        Ok(d.len())
    }
    fn close_connection(&mut self, c: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        self.closed = Some(c);
        Ok(())
    }
}

fn mk_headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut enc, mut fs, mut wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
    enc.encode_field_section(headers, &mut fs, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire).unwrap();
    wire
}

#[test]
fn a0016f45_server_head_responses_allow_content_length_without_body() {
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    let head_req = mk_headers_frame(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/asset.bin")]);
    // 1. HEAD with FIN on HEADERS (fast path) -> 200 + content-length: 1234 + empty body + FIN succeeds.
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &head_req, fin: true }, |_, _| {}).unwrap();
    let resp_200 = [(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"1234")];
    assert!(sdrv.send_response(&mut tr, 0, &resp_200, None, true).unwrap() > 0);
    assert!(tr.bidi_has_fin(0));

    // 2. HEAD with fin=false on HEADERS followed by empty DATA with fin=true + 100 Continue -> 200 succeeds.
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &head_req, fin: false }, |_, _| {}).unwrap();
    let mut empty_data = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"" }, &mut empty_data).unwrap();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &empty_data, fin: true }, |_, _| {}).unwrap();
    sdrv.send_response(&mut tr, 4, &[(b":status", b"100")], None, false).unwrap();
    assert!(sdrv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap() > 0);

    // 3. HEAD response with non-empty body must still be rejected with ContentLengthMismatch.
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &head_req, fin: true }, |_, _| {}).unwrap();
    assert_eq!(
        sdrv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true),
        Err(H3Error::ContentLengthMismatch)
    );

    // 4. GET response with content-length > 0 and empty body + FIN must still fail with ContentLengthMismatch.
    let get_req = mk_headers_frame(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/asset.bin")]);
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: &get_req, fin: true }, |_, _| {}).unwrap();
    assert_eq!(sdrv.send_response(&mut tr, 12, &resp_200, None, true), Err(H3Error::ContentLengthMismatch));
}

#[test]
fn a0016f45_peer_opened_wt_bidi_preserves_mapping_on_inbound_fin() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true);
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = MockTransport::default();
    let wt_connect = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_webtransport_session(0));

    // Case A: peer opens WT bidi stream 4 with header + payload + fin=true in a single event (handle_wt_bidi_open_cold).
    let mut wt_open = Vec::new();
    encode_webtransport_bidi_header(0, &mut wt_open).unwrap();
    wt_open.extend_from_slice(b"ping");
    let mut got = Vec::new();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_open, fin: true }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            got.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got, vec![(4, 0, b"ping".to_vec(), true)]);
    assert_eq!(sdrv.connection().webtransport_bidi_session(4), Some(0));
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 4, b"pong", true).unwrap(), 4);
    assert_eq!(tr.bidi_bytes(4), b"pong");
    assert!(tr.bidi_has_fin(4));
    assert_eq!(sdrv.connection().webtransport_bidi_session(4), None);
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 4, b"extra", true), Err(H3Error::IdError));

    // Case B: peer opens WT bidi stream 8 with fin=false, then sends data + fin=true (handle_bidi_data).
    let mut wt_hdr = Vec::new();
    encode_webtransport_bidi_header(0, &mut wt_hdr).unwrap();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &wt_hdr, fin: false }, |_, _| {}).unwrap();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: b"req", fin: true }, |_, _| {}).unwrap();
    assert_eq!(sdrv.connection().webtransport_bidi_session(8), Some(0));
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 8, b"res-", false).unwrap(), 4);
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 8, b"ok", true).unwrap(), 2);
    assert_eq!(tr.bidi_bytes(8), b"res-ok");
    assert_eq!(sdrv.connection().webtransport_bidi_session(8), None);

    // Case C: server sends outbound FIN first while peer inbound is still open, then peer sends data + FIN.
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: &wt_hdr, fin: false }, |_, _| {}).unwrap();
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 12, b"early-fin", true).unwrap(), 9);
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 12, b"dup", false), Err(H3Error::IdError));
    assert_eq!(sdrv.connection().webtransport_bidi_session(12), Some(0));
    let mut got_c = Vec::new();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: b"tail", fin: true }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            got_c.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got_c, vec![(12, 0, b"tail".to_vec(), true)]);
    assert_eq!(sdrv.connection().webtransport_bidi_session(12), None);

    // Case D: closing the WT session rejects subsequent replies on half-closed peer-opened bidi streams.
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 16, data: &wt_open, fin: true }, |_, _| {}).unwrap();
    sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
    assert!(!sdrv.connection().is_webtransport_session(0));
    assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 16, b"late", true), Err(H3Error::IdError));
}

#[test]
fn a0016f45_webtransport_enable_sets_nonzero_default_session_cap() {
    let default_wt = H3Config::new().with_enable_webtransport(true);
    assert!(default_wt.enable_webtransport);
    assert!(default_wt.webtransport_max_sessions > 0);
    assert_eq!(default_wt.webtransport_max_sessions, 64);

    // Explicit override after or before with_enable_webtransport(true) is preserved.
    let cap_after = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(2);
    assert_eq!(cap_after.webtransport_max_sessions, 2);
    let cap_before = H3Config::new().with_webtransport_max_sessions(3).with_enable_webtransport(true);
    assert_eq!(cap_before.webtransport_max_sessions, 3);
    let explicit_zero = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(0);
    assert_eq!(explicit_zero.webtransport_max_sessions, 0);
    let disabled = H3Config::new().with_enable_webtransport(false);
    assert_eq!(disabled.webtransport_max_sessions, 0);

    // Enforce default cap of 64 concurrent sessions.
    let mut conn = H3Connection::new_established(default_wt);
    for i in 0..64u64 {
        conn.register_webtransport_session(i * 4).unwrap();
    }
    assert_eq!(conn.active_webtransport_session_count(), 64);
    assert_eq!(conn.register_webtransport_session(64 * 4), Err(H3Error::MaxConcurrentStreamsExceeded));
}
