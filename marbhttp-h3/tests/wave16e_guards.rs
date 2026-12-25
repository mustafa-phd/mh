extern crate alloc;

use alloc::{format, vec, vec::Vec};
use marbhttp_h3::{
    encode_h3_frame, encode_h3_settings, parse_h3_frame, validate_h3_request, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3Role, H3Setting, H3SettingId, H3SettingsIter, H3TransportDriver,
    QpackDecoder, QpackEncoder, QpackScratch, QuicTransport, SliceSink, TransportEvent, UniStreamType,
};
use marbhttp_header_secure::SecureConfig;

#[test]
fn p0_7b67121a_dynamic_indexed_sets_block_used_and_prevents_cross_request_leak() {
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 16);
    let mut enc_stream = Vec::new();
    let mut secret_block = Vec::new();
    let mut secret_hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"victim.example.com".to_vec()),
        (b":path".to_vec(), b"/secret".to_vec()),
        (b"authorization".to_vec(), b"Bearer victim-token".to_vec()),
    ];
    for i in 0..15 {
        secret_hdrs.push((format!("x-victim-{i}").into_bytes(), format!("secret-val-{i}").into_bytes()));
    }
    let refs: Vec<(&[u8], &[u8])> = secret_hdrs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
    let mut warmup = Vec::new();
    enc.encode_field_section(&refs, &mut warmup, Some(&mut enc_stream));
    dec.feed_encoder_stream(&enc_stream).unwrap();
    enc_stream.clear();
    enc.encode_field_section(&refs, &mut secret_block, Some(&mut enc_stream));
    assert!(enc_stream.is_empty());

    let mut scratch = QpackScratch::new();
    let ric = dec.decode_field_section(&secret_block, &mut scratch, 65_536).unwrap();
    assert!(ric > 0);
    assert_eq!(scratch.len(), refs.len());

    // Decode empty block [0x00, 0x00] into SAME scratch — must clear victim headers!
    dec.decode_field_section(&[0x00, 0x00], &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 0);
    assert!(scratch.iter().next().is_none());

    // Purely dynamic-indexed single-entry block via decode_general, followed by static-only block.
    let mut single_dyn = Vec::new();
    let one = [(b"x-victim-0".as_slice(), b"secret-val-0".as_slice())];
    enc.encode_field_section(&one, &mut single_dyn, None);
    dec.decode_field_section(&single_dyn, &mut scratch, 512).unwrap();
    assert_eq!(scratch.len(), 1);
    assert_eq!(scratch.get(0), Some((b"x-victim-0".as_slice(), b"secret-val-0".as_slice())));

    let mut static_block = Vec::new();
    QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"next.example.com"), (b":path", b"/public")], &mut static_block, None);
    dec.decode_field_section(&static_block, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 4);
    assert!(scratch.iter().all(|(n, _)| n != b"x-victim-0"));
}

#[test]
fn p1_outbound_validation_parity_101_duplicate_cl_authority_te_and_wide_headers() {
    let mut server = H3Connection::new_established(H3Config::new());
    let mut client = H3Connection::new_established(H3Config::new().with_role(H3Role::Client));
    let mut out = Vec::new();

    // 101 Switching Protocols must be rejected outbound (RFC 9114 §4.2).
    assert_eq!(server.encode_headers(0, &[(b":status", b"101")], &mut out, None), Err(H3Error::InvalidPseudoHeader));

    // Duplicate identical content-length must be rejected outbound (matching inbound).
    assert!(matches!(server.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"5"), (b"content-length", b"5"),], &mut out, None,), Err(H3Error::HeaderSecurity(_))));
    assert!(matches!(
        client.encode_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"content-length", b"5"), (b"content-length", b"5"),], &mut out, None,),
        Err(H3Error::HeaderSecurity(_))
    ));

    // Malformed :authority hosts/ports must be rejected outbound AND inbound.
    for bad_host in [b"a.0".as_slice(), b"foo:bar".as_slice(), b"foo:99999".as_slice(), b"a..b".as_slice(), b"user@example.com".as_slice()] {
        assert!(
            matches!(
                client.encode_headers(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", bad_host), (b":path", b"/"),], &mut out, None,),
                Err(H3Error::HeaderSecurity(_)) | Err(H3Error::InvalidHeaderValue)
            ),
            "outbound should reject bad :authority {:?}",
            core::str::from_utf8(bad_host)
        );

        let mut blk = Vec::new();
        QpackEncoder::new(0, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", bad_host), (b":path", b"/")], &mut blk, None);
        let mut dec = QpackDecoder::new(0, 0);
        let mut sc = QpackScratch::new();
        dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
        assert!(validate_h3_request(&sc, &SecureConfig::new()).is_err(), "inbound should reject bad :authority {:?}", core::str::from_utf8(bad_host));
    }

    // te: trailers is allowed; te: gzip is forbidden.
    out.clear();
    client.encode_headers(8, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"te", b"trailers")], &mut out, None).unwrap();
    assert_eq!(client.encode_headers(12, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"te", b"gzip"),], &mut out, None,), Err(H3Error::ForbiddenHeader));

    // Wide header section (>24 headers, >512B) succeeds in single pass without copy.
    let mut wide: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"example.com".to_vec()), (b":path".to_vec(), b"/wide".to_vec())];
    for i in 0..30 {
        wide.push((format!("x-hdr-{i:02}").into_bytes(), format!("value-padding-{i:02}-abcdefghij").into_bytes()));
    }
    let wrefs: Vec<(&[u8], &[u8])> = wide.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
    out.clear();
    assert!(client.encode_headers(16, &wrefs, &mut out, None).is_ok());
}

#[test]
fn p1_push_promise_transactional_rollback_on_small_sink_and_oversized_frame() {
    let mut server = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_max_frame_payload_size(128));
    let mut ctrl = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 16 }], &mut ctrl).unwrap();
    server.feed_control_frame(&ctrl).unwrap();
    let mut max_push = Vec::new();
    encode_h3_frame(&H3Frame::MaxPushId { push_id: 4 }, &mut max_push).unwrap();
    server.feed_control_frame(&max_push).unwrap();

    let hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme".as_slice(), b"https".as_slice()),
        (b":authority".as_slice(), b"push.example.com".as_slice()),
        (b":path".as_slice(), b"/asset.js".as_slice()),
        (b"x-push-tag".as_slice(), b"transactional-test".as_slice()),
    ];
    let mut enc_out = Vec::new();

    // 1. Failing write into too-small SliceSink must NOT burn push_id 0 or mutate QPACK encoder.
    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(server.encode_push_promise(0, 0, &hdrs, &mut sink, Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
    assert_eq!(server.encoder().dynamic_table().insert_count(), 0);
    assert!(enc_out.is_empty());

    // 2. Oversized PUSH_PROMISE (> max_frame_payload_size, and > table capacity so literal) must NOT burn push_id 0 or mutate QPACK.
    let huge_val = vec![b'a'; 5000];
    let huge_hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme".as_slice(), b"https".as_slice()),
        (b":authority".as_slice(), b"push.example.com".as_slice()),
        (b":path".as_slice(), b"/huge".as_slice()),
        (b"x-huge".as_slice(), huge_val.as_slice()),
    ];
    let mut out = Vec::new();
    assert_eq!(server.encode_push_promise(0, 0, &huge_hdrs, &mut out, Some(&mut enc_out)), Err(H3Error::FrameTooLarge));
    assert_eq!(server.encoder().dynamic_table().insert_count(), 0);
    assert!(enc_out.is_empty());

    // 3. Subsequent valid encode_push_promise with the SAME push_id 0 must succeed!
    out.clear();
    server.encode_push_promise(0, 0, &hdrs, &mut out, Some(&mut enc_out)).unwrap();
    assert!(!out.is_empty());
    // Duplicate push_id 0 after commit must now fail.
    assert_eq!(server.encode_push_promise(0, 0, &hdrs, &mut out, Some(&mut enc_out)), Err(H3Error::IdError));
}

#[test]
fn p1_webtransport_fc4dd657_gating_body_order_fast_fin_cleanup_and_split_0x40() {
    let wt_req = [
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":protocol".as_slice(), b"webtransport".as_slice()),
        (b":scheme".as_slice(), b"https".as_slice()),
        (b":authority".as_slice(), b"wt.example.com".as_slice()),
        (b":path".as_slice(), b"/session".as_slice()),
    ];
    let mut qpack_blk = Vec::new();
    QpackEncoder::new(0, false).encode_field_section(&wt_req, &mut qpack_blk, None);
    let mut hdr_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &qpack_blk }, &mut hdr_frame).unwrap();

    // 1. Server with enable_connect_protocol=true, enable_webtransport=false must NOT open a WT session.
    let mut srv_no_wt = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(false));
    srv_no_wt.feed_request_frame(0, &hdr_frame, false).unwrap();
    assert_eq!(srv_no_wt.active_webtransport_session_count(), 0);

    // 2. Server with enable_webtransport=true: BodyTracker error (CL > max_body) must NOT leak WT session.
    let wt_bad_cl = [
        (b":method".as_slice(), b"CONNECT".as_slice()),
        (b":protocol".as_slice(), b"webtransport".as_slice()),
        (b":scheme".as_slice(), b"https".as_slice()),
        (b":authority".as_slice(), b"wt.example.com".as_slice()),
        (b":path".as_slice(), b"/session".as_slice()),
        (b"content-length".as_slice(), b"99999".as_slice()),
    ];
    let mut bad_blk = Vec::new();
    QpackEncoder::new(0, false).encode_field_section(&wt_bad_cl, &mut bad_blk, None);
    let mut bad_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &bad_blk }, &mut bad_frame).unwrap();
    let mut srv_wt = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4).with_max_body(100));
    assert!(srv_wt.feed_request_frame(0, &bad_frame, false).is_err());
    assert_eq!(srv_wt.active_webtransport_session_count(), 0);

    // 3. Valid WT session closed via fast-fin DATA frame must clean up WT session!
    srv_wt.feed_request_frame(4, &hdr_frame, false).unwrap();
    assert_eq!(srv_wt.active_webtransport_session_count(), 1);
    let mut data_frame = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"bye" }, &mut data_frame).unwrap();
    srv_wt.feed_request_frame(4, &data_frame, true).unwrap();
    assert_eq!(srv_wt.active_webtransport_session_count(), 0);

    // 4. Split 0x40 chunk followed by non-0x41 (e.g. [0x40, 0x00] -> 2-byte varint frame type 0x40, len 0)
    // must restore the 0x40 byte into bidi_in and parse as a normal H3 stream frame.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4)));
    let mut t = MockTransport::new(usize::MAX);
    let mut saw_req = false;
    drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 0, data: &hdr_frame, fin: false }, |ev, _| {
        if matches!(ev, H3Event::RequestHeaders { .. }) {
            saw_req = true;
        }
    })
    .unwrap();
    assert!(saw_req);

    let mut ev1_cnt = 0usize;
    drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 4, data: &[0x40], fin: false }, |_, _| ev1_cnt += 1).unwrap();
    assert_eq!(ev1_cnt, 0);

    let mut saw_ignored = false;
    drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 4, data: &[0x40, 0x00], fin: true }, |ev, _| {
        if matches!(ev, H3Event::Ignored { frame_type: 0x40, stream_id: 4 }) {
            saw_ignored = true;
        }
    })
    .unwrap();
    assert!(saw_ignored);
}

#[test]
fn p1_bounded_push_id_sets_sequential_and_sparse_dos() {
    let mut server = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(64).with_max_control_frames(100_000));
    let mut settings = Vec::new();
    encode_h3_settings(&[], &mut settings).unwrap();
    server.feed_control_frame(&settings).unwrap();
    let mut max_push = Vec::new();
    encode_h3_frame(&H3Frame::MaxPushId { push_id: 1_000_000 }, &mut max_push).unwrap();
    server.feed_control_frame(&max_push).unwrap();

    // 10,000 sequential CANCEL_PUSH frames: watermark compacts to 0 entries in `above`!
    let mut frame = Vec::new();
    for id in 0..10_000u64 {
        frame.clear();
        encode_h3_frame(&H3Frame::CancelPush { push_id: id }, &mut frame).unwrap();
        server.feed_control_frame(&frame).unwrap();
    }
    assert_eq!(server.tracked_push_id_count(), 0);

    // 10,000 sparse CANCEL_PUSH frames: bounded by metadata_cap (~256).
    for i in 0..10_000u64 {
        frame.clear();
        encode_h3_frame(&H3Frame::CancelPush { push_id: 20_000 + i * 3 }, &mut frame).unwrap();
        server.feed_control_frame(&frame).unwrap();
    }
    assert!(server.tracked_push_id_count() <= 512);
}

#[test]
fn p1_warm_qpack_encoder_wide_32_and_64_headers() {
    for count in [32usize, 64usize] {
        let mut enc = QpackEncoder::new(16_384, true);
        let mut dec = QpackDecoder::new(16_384, 16);
        let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"wide.example.com".to_vec()), (b":path".to_vec(), b"/items".to_vec())];
        while hdrs.len() < count {
            let i = hdrs.len();
            hdrs.push((format!("x-w-{i:02}").into_bytes(), format!("v-{i:02}").into_bytes()));
        }
        let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();

        let (mut blk1, mut enc_stream) = (Vec::new(), Vec::new());
        enc.encode_field_section(&refs, &mut blk1, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();

        let (mut blk2, mut enc_stream2) = (Vec::new(), Vec::new());
        enc.encode_field_section(&refs, &mut blk2, Some(&mut enc_stream2));
        if !enc_stream2.is_empty() {
            dec.feed_encoder_stream(&enc_stream2).unwrap();
        }
        // Compressed warm block should be much smaller than raw header bytes.
        assert!(blk2.len() < count * 4);

        let mut scratch = QpackScratch::new();
        let ric = dec.decode_field_section(&blk2, &mut scratch, 65_536).unwrap();
        assert!(ric > 0);
        assert_eq!(scratch.len(), count);
        for (i, (n, v)) in refs.iter().enumerate() {
            assert_eq!(scratch.get(i), Some((*n, *v)));
        }
    }
}

#[test]
fn p2_grease_custom_settings_peer_unknown_settings_and_partial_send_data() {
    let mut conn = H3Connection::new_established(H3Config::new().with_grease(true));
    assert_eq!(conn.add_custom_setting(0x02, 1), Err(H3Error::SettingsError));
    assert_eq!(conn.add_custom_setting(0x06, 1024), Err(H3Error::SettingsError));
    conn.add_custom_setting(0x99, 42).unwrap();
    assert_eq!(conn.add_custom_setting(0x99, 43), Err(H3Error::SettingsError));
    assert_eq!(conn.custom_settings(), &[H3Setting { id: H3SettingId::Unknown(0x99), value: 42 }]);

    let mut ctrl = Vec::new();
    conn.encode_local_control_stream(&mut ctrl).unwrap();
    let (ty, n0) = UniStreamType::decode(&ctrl).unwrap();
    assert_eq!(ty, UniStreamType::Control);
    let (f1, n1) = parse_h3_frame(&ctrl[n0..], 65_536).unwrap();
    let H3Frame::Settings { payload } = f1 else { panic!("expected SETTINGS") };
    let parsed: Vec<H3Setting> = H3SettingsIter::new(payload).collect::<Result<_, _>>().unwrap();
    assert!(parsed.contains(&H3Setting { id: H3SettingId::Unknown(0x99), value: 42 }));
    assert!(parsed.contains(&H3Setting { id: H3SettingId::Unknown(0x21), value: 0 }));
    let (f2, n2) = parse_h3_frame(&ctrl[n0 + n1..], 65_536).unwrap();
    assert_eq!(f2, H3Frame::Unknown { frame_type: 0x21, payload: &[] });
    assert_eq!(n0 + n1 + n2, ctrl.len());

    let mut peer = H3Connection::new_established(H3Config::new());
    peer.feed_control_frame(&ctrl[n0..n0 + n1]).unwrap();
    assert_eq!(peer.peer_setting(0x99), Some(42));
    assert_eq!(peer.peer_setting(0x21), Some(0));
    assert_eq!(peer.peer_setting(0x777), None);
    assert_eq!(peer.peer_unknown_settings().len(), 2);

    // Flow-control-aware send_data_partial.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut t = MockTransport::new(1024);
    drv.send_headers(&mut t, 0, &[(b":status", b"200")], false).unwrap();
    t.written.clear();
    t.cap = 10; // cap 10 bytes -> 2B DATA header + 8B payload
    let (sent, _wire) = drv.send_data_partial(&mut t, 0, b"0123456789abcdef", true).unwrap();
    assert_eq!(sent, 8);
    assert_eq!(t.written.len(), 1);
    assert!(!t.written[0].2);
    let (sent2, _wire2) = drv.send_data_partial(&mut t, 0, &b"0123456789abcdef"[sent..], true).unwrap();
    assert_eq!(sent2, 8);
    assert!(t.written[1].2);
}

struct MockTransport {
    cap: usize,
    written: Vec<(u64, Vec<u8>, bool)>,
}

impl MockTransport {
    fn new(cap: usize) -> Self {
        Self { cap, written: Vec::new() }
    }
}

impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, _stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        Ok(data.len().min(self.cap))
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        let n = data.len().min(self.cap);
        self.written.push((stream_id, data[..n].to_vec(), fin && n == data.len()));
        Ok(n)
    }
    fn stream_capacity(&self, _stream_id: u64) -> Option<usize> {
        Some(self.cap)
    }
    fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), ()> {
        Ok(())
    }
    fn stop_sending(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), ()> {
        Ok(())
    }
    fn close_connection(&mut self, _error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        Ok(())
    }
}
