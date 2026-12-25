extern crate alloc;
marbhttp_header_secure::compact_items! { mod common; #[path = "common/hdrs.rs"] mod hdrs; use alloc::{vec, vec::Vec}; use common::MockTransport; use hdrs::mk_hdrs as encode_headers_frame; use marbhttp_h3::{encode_h3_frame, encode_webtransport_bidi_header, parse_h3_frame, H3Config, H3Connection, H3Error, H3Event, H3Frame, H3Role, H3SettingId, H3SettingsIter, H3TransportDriver, TransportEvent}; }

fn ignore_ev(_: H3Event<'_>, _: &H3Connection) {}

#[test]
fn p1_a0016f45_server_head_response_with_content_length_auto_tracked() {
    // 1. Direct H3Connection: HEAD with fin=true -> server encodes 200 + Content-Length: 1024 without manual register_request_method.
    let mut conn = H3Connection::new_established(H3Config::new());
    let head_req = encode_headers_frame(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/asset.bin")]);
    let (ev, consumed) = conn.feed_request_frame(0, &head_req, true).unwrap();
    assert_eq!(consumed, head_req.len());
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));

    let mut out = Vec::new();
    conn.encode_headers(0, &[(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"1024")], &mut out, None).unwrap();
    assert!(!out.is_empty());

    // 2. H3TransportDriver: HEAD with fin=true -> send_headers(fin=true) with Content-Length: 1024 succeeds!
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tx = MockTransport::default();
    let mut events = Vec::new();
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 0, data: &head_req, fin: true }, &mut |ev: H3Event<'_>, _: &H3Connection| {
        events.push(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    })
    .unwrap();
    assert_eq!(events, vec![true]);
    drv.send_headers(&mut tx, 0, &[(b":status", b"200"), (b"content-length", b"1024")], true).unwrap();

    // 3. HEAD with 103 Early Hints before final 200 OK + Content-Length: 4096 + fin=true.
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 4, data: &head_req, fin: false }, &mut ignore_ev).unwrap();
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 4, data: b"", fin: true }, &mut ignore_ev).unwrap();
    drv.send_headers(&mut tx, 4, &[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], false).unwrap();
    drv.send_headers(&mut tx, 4, &[(b":status", b"200"), (b"content-length", b"4096")], true).unwrap();

    // 4. HEAD response must still reject non-empty DATA payload with ContentLengthMismatch.
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 8, data: &head_req, fin: true }, &mut ignore_ev).unwrap();
    drv.send_headers(&mut tx, 8, &[(b":status", b"200"), (b"content-length", b"1024")], false).unwrap();
    assert_eq!(drv.send_data(&mut tx, 8, b"illegal-body", true), Err(H3Error::ContentLengthMismatch));
}

#[test]
fn p1_a0016f45_webtransport_config_default_max_sessions() {
    // Default with_enable_webtransport(true) sets a non-zero max_sessions cap (64) and advertises it in SETTINGS.
    let cfg = H3Config::new().with_enable_webtransport(true);
    assert!(cfg.enable_webtransport);
    assert_eq!(cfg.webtransport_max_sessions, 64);

    let mut settings_wire = Vec::new();
    H3Connection::new_established(cfg).encode_local_control_stream(&mut settings_wire).unwrap();
    let (H3Frame::Settings { payload }, _) = parse_h3_frame(&settings_wire[1..], 4096).unwrap() else {
        panic!("expected SETTINGS frame");
    };
    let mut saw_enable = false;
    let mut saw_max = None;
    for s in H3SettingsIter::new(payload) {
        let s = s.unwrap();
        match s.id {
            H3SettingId::EnableWebTransport => saw_enable = s.value == 1,
            H3SettingId::WebTransportMaxSessions => saw_max = Some(s.value),
            _ => {}
        }
    }
    assert!(saw_enable);
    assert_eq!(saw_max, Some(64));

    // Explicit override before or after with_enable_webtransport(true) is preserved.
    let before = H3Config::new().with_webtransport_max_sessions(4).with_enable_webtransport(true);
    assert_eq!(before.webtransport_max_sessions, 4);
    let after = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(4);
    assert_eq!(after.webtransport_max_sessions, 4);
    let explicit_zero = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(0);
    assert_eq!(explicit_zero.webtransport_max_sessions, 0);

    // Server configured with ONLY .with_enable_webtransport(true) accepts a WebTransport CONNECT session.
    let mut server = H3Connection::new_established(H3Config::new().with_enable_webtransport(true));
    let wt_connect = encode_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
    let (ev, _) = server.feed_request_frame(0, &wt_connect, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }));
    assert!(server.is_webtransport_session(0));
}

#[test]
fn p1_a0016f45_webtransport_bidi_inbound_fin_allows_server_reply() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_webtransport(true)));
    let mut tx = MockTransport::default();

    // Establish WebTransport session on stream 0.
    let wt_connect = encode_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, &mut ignore_ev).unwrap();
    assert!(drv.connection().is_webtransport_session(0));

    // Case A: Client opens WT bidi stream 4 with payload AND fin=true in the very first chunk.
    let mut bidi_open_fin = Vec::new();
    encode_webtransport_bidi_header(0, &mut bidi_open_fin).unwrap();
    bidi_open_fin.extend_from_slice(b"ping");
    let mut got = Vec::new();
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 4, data: &bidi_open_fin, fin: true }, &mut |ev: H3Event<'_>, _: &H3Connection| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            got.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got, vec![(4, 0, b"ping".to_vec(), true)]);
    // Binding MUST remain alive after peer inbound FIN so server can reply!
    assert_eq!(drv.connection().webtransport_bidi_session(4), Some(0));

    // Server replies in two chunks and finishes with fin=true.
    drv.send_webtransport_bidi_data(&mut tx, 4, b"pong-1", false).unwrap();
    assert_eq!(drv.connection().webtransport_bidi_session(4), Some(0));
    drv.send_webtransport_bidi_data(&mut tx, 4, b"pong-2", true).unwrap();
    // Both peer FIN and local FIN sent -> binding cleaned up!
    assert_eq!(drv.connection().webtransport_bidi_session(4), None);

    // Case B: Client opens WT bidi stream 8 with fin=false, then sends fin=true in a second chunk.
    let mut bidi_open = Vec::new();
    encode_webtransport_bidi_header(0, &mut bidi_open).unwrap();
    bidi_open.extend_from_slice(b"hello");
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 8, data: &bidi_open, fin: false }, &mut ignore_ev).unwrap();
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 8, data: b"-world", fin: true }, &mut ignore_ev).unwrap();
    assert_eq!(drv.connection().webtransport_bidi_session(8), Some(0));
    drv.send_webtransport_bidi_data(&mut tx, 8, b"ack", true).unwrap();
    assert_eq!(drv.connection().webtransport_bidi_session(8), None);

    // Case C: Explicit close_webtransport_session cleans up half-closed bidi bindings immediately.
    let mut bidi_open3 = Vec::new();
    encode_webtransport_bidi_header(0, &mut bidi_open3).unwrap();
    drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 12, data: &bidi_open3, fin: true }, &mut ignore_ev).unwrap();
    assert_eq!(drv.connection().webtransport_bidi_session(12), Some(0));
    drv.connection_mut().close_webtransport_session(0);
    assert_eq!(drv.connection().webtransport_bidi_session(12), None);
}

#[test]
fn p1_a0016f45_bounded_push_id_sets_under_churn() {
    let mut client = H3Connection::new_established(H3Config::new().with_role(H3Role::Client).with_max_concurrent_streams(8).with_max_control_frames(4096));
    let mut settings = Vec::new();
    encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut settings).unwrap();
    client.feed_control_frame(&settings).unwrap();
    let mut max_push = Vec::new();
    client.encode_max_push_id(10_000, &mut max_push).unwrap();

    // Feed 512 CANCEL_PUSH frames with sparse push IDs — must stay bounded and never OOM or fail.
    for i in 0..512u64 {
        let mut frame = Vec::new();
        encode_h3_frame(&H3Frame::CancelPush { push_id: i * 17 + 1 }, &mut frame).unwrap();
        let (ev, _) = client.feed_control_frame(&frame).unwrap();
        assert_eq!(ev, H3Event::CancelPush { push_id: i * 17 + 1 });
    }
    assert!(client.tracked_push_id_count() <= 64);
    // Feed 512 sequential CANCEL_PUSH frames — contiguous prefix compresses in O(1).
    for i in 0..512u64 {
        let mut frame = Vec::new();
        encode_h3_frame(&H3Frame::CancelPush { push_id: i }, &mut frame).unwrap();
        let (ev, _) = client.feed_control_frame(&frame).unwrap();
        assert_eq!(ev, H3Event::CancelPush { push_id: i });
    }
    assert!(client.tracked_push_id_count() <= 64);
    assert_eq!(client.local_max_push_id(), Some(10_000));
}

marbhttp_header_secure::compact_items! {
#[test] fn wave21a_h3_error_hash_config_strict_and_conn_parity() {
    use marbhttp_h3::{H3ErrorCode, H3ErrorScope, ZeroRttPolicy, MAX_VARINT}; use std::collections::HashSet;
    let (e1, e2, mut errs) = (H3Error::FrameUnexpected, H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnexpectedBody), HashSet::new());
    errs.insert(e1); errs.insert(e2); assert_eq!((errs.len(), e1.error_code(), e1.h3_error_code(), e1.scope(), e1.is_connection_error(), e1.is_stream_error(), e1.is_local_error()), (2, H3ErrorCode::FrameUnexpected, H3ErrorCode::FrameUnexpected, H3ErrorScope::Connection, true, false, false));
    let strict = H3Config::strict().with_max_field_section_size(usize::MAX).with_qpack_max_table_capacity(usize::MAX).with_qpack_blocked_streams(u64::MAX).with_webtransport_max_sessions(u64::MAX).with_max_frame_payload_size(usize::MAX);
    assert!(strict.header_security.require_authority_or_host);
    assert_eq!((strict.zero_rtt_policy, strict.max_field_section_size, strict.qpack_max_table_capacity, strict.qpack_blocked_streams, strict.webtransport_max_sessions), (ZeroRttPolicy::Disabled, MAX_VARINT as usize, MAX_VARINT as usize, MAX_VARINT, MAX_VARINT));
    let (mut srv, mut settings, mut orig) = (H3Connection::new_established(H3Config::strict()), Vec::new(), Vec::new());
    assert!(!srv.peer_settings_received()); encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut settings).unwrap(); srv.feed_control_frame(&settings).unwrap();
    assert!(srv.peer_settings_received()); srv.send_origin(&[b"https://example.com"], &mut orig).unwrap(); assert!(matches!(parse_h3_frame(&orig, 4096).unwrap().0, H3Frame::Origin { .. }));
}
}

#[test]
fn rfc9114_s431_mandatory_authority_or_host_for_http_https() {
    use marbhttp_h3::{validate_h3_request, H3ErrorCode, QpackDecoder, QpackEncoder, QpackScratch};
    use marbhttp_header_secure::SecureError;

    let cfg = H3Config::new().header_security;
    assert!(cfg.require_authority_or_host);
    let check = |hdrs: &[(&[u8], &[u8])]| {
        let mut sc = QpackScratch::new();
        for &(k, v) in hdrs {
            sc.push(k, v);
        }
        validate_h3_request(&sc, &cfg)
    };

    // h3spec::illegalHeader0: https request omitting both :authority and host -> MissingHost (H3_MESSAGE_ERROR).
    let err = check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")]).unwrap_err();
    assert_eq!(err, H3Error::HeaderSecurity(SecureError::MissingHost));
    assert_eq!(err.h3_error_code(), H3ErrorCode::MessageError);

    // Same for http (case-insensitive scheme).
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/index.html")]), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"HTTPS"), (b":path", b"/")]), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));

    // Inbound H3Connection also rejects illegalHeader0 wire bytes (QPACK static indexed :method=GET, :scheme=https, :path=/).
    let illegal_wire = encode_headers_frame(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")]);
    let mut server = H3Connection::new_established(H3Config::new());
    assert_eq!(server.feed_request_frame(0, &illegal_wire, true), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));

    // Outbound client H3Connection also rejects http/https requests omitting both :authority and host.
    let mut client = H3Connection::new_client_established(H3Config::new());
    let mut out = Vec::new();
    assert_eq!(client.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));

    // Valid: :authority present, or host present, or OPTIONS * (RFC 9114 §4.3.1), or non-http(s) scheme.
    assert!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")]).is_ok());
    assert!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", b"example.com")]).is_ok());
    assert!(check(&[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")]).is_ok());
    assert!(check(&[(b":method", b"GET"), (b":scheme", b"urn"), (b":path", b"/foo")]).is_ok());

    // QPACK-decoded illegalHeader0 wire bytes also fail validate_h3_request.
    let mut enc = QpackEncoder::new(0, true);
    let mut block = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut block, None);
    let mut qsc = QpackScratch::new();
    QpackDecoder::new(4096, 0).decode_field_section(&block, &mut qsc, 65_536).unwrap();
    assert_eq!(validate_h3_request(&qsc, &cfg), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
}
