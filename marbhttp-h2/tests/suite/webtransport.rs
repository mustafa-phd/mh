use super::common::{assert_sink_too_small, enc_headers, ext_connect_pair, hdr_f, open_ext_connect, set_f, upg_req};
use marbhttp_h2::{
    webtransport::{
        check_same_origin, decode_wt_capsule, decode_wt_capsule_wire, decode_wt_protocol, encode_wt_available_protocols, encode_wt_capsule, encode_wt_protocol, negotiate_wt_protocol, parse_webtransport_request,
        parse_wt_available_protocols, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, wt_stream_dir,
        wt_stream_is_bidi, wt_stream_is_client, OriginPolicy, WebTransportConfig, WebTransportSession, WebTransportSessionState, WebTransportStreamDir, WtCapsule, CAPSULE_TYPE_WT_CLOSE_SESSION,
        CAPSULE_TYPE_WT_DATA_BLOCKED, CAPSULE_TYPE_WT_DRAIN_SESSION, CAPSULE_TYPE_WT_MAX_DATA, CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, CAPSULE_TYPE_WT_MAX_STREAMS_UNI, CAPSULE_TYPE_WT_MAX_STREAM_DATA,
        CAPSULE_TYPE_WT_RESET_STREAM, CAPSULE_TYPE_WT_STOP_SENDING, CAPSULE_TYPE_WT_STREAM, CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI, CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED,
        CAPSULE_TYPE_WT_STREAM_FIN, PROTOCOL_WEBTRANSPORT, WT_CLOSE_MESSAGE_MAX_LEN, WT_MAX_STREAMS_LIMIT,
    },
    *,
};
use marbhttp_header_secure::SecureError;

#[test]
fn wt_handshake_subprotocols_and_origin_validation() {
    let mut offered = Vec::new();
    encode_wt_available_protocols(&[b"chat-v2", b"chat-v1", br#"esc\"proto"#], &mut offered).unwrap();
    assert_eq!(parse_wt_available_protocols(&offered).unwrap(), vec![b"chat-v2".to_vec(), b"chat-v1".to_vec(), br#"esc\"proto"#.to_vec()]);
    assert_eq!(negotiate_wt_protocol(&offered, &[b"chat-v1", b"chat-v2"]).unwrap(), Some(b"chat-v2".as_slice()));
    assert_eq!(negotiate_wt_protocol(&offered, &[b"other"]).unwrap(), None);
    assert_eq!(encode_wt_available_protocols(&[], &mut Vec::new()), Err(H2Error::InvalidHeaderValue));
    assert_eq!(parse_wt_available_protocols(b""), Err(H2Error::InvalidHeaderValue));
    assert_eq!(parse_wt_available_protocols(b"123"), Err(H2Error::InvalidHeaderValue));

    let mut selected = Vec::new();
    encode_wt_protocol(b"chat-v2", &mut selected).unwrap();
    assert_eq!(decode_wt_protocol(&selected).unwrap(), b"chat-v2");
    assert_eq!(decode_wt_protocol(b"token"), Err(H2Error::InvalidHeaderValue));

    assert!(check_same_origin(b"https://wt.example", b"https", b"wt.example:443"));
    assert!(check_same_origin(b"HTTPS://WT.EXAMPLE:443", b"https", b"wt.example"));
    assert!(!check_same_origin(b"http://wt.example", b"https", b"wt.example"));
    assert!(!check_same_origin(b"null", b"https", b"wt.example"));

    let (mut srv, mut cli) = ext_connect_pair(super::common::h2_cfg().with_wt_max_sessions(4));
    let mut wire = Vec::new();
    let base = webtransport_request_headers_with_protocols(b"wt.example", b"/wt/chat", &offered);
    let mut req = base.to_vec();
    req.push((b"origin", b"https://wt.example"));
    let sid = cli.send_request(&req, false, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, end_stream), (sid, false));

    let wt_req = parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[b"chat-v1", b"chat-v2"]).unwrap();
    assert_eq!(wt_req.scheme, b"https");
    assert_eq!(wt_req.authority, b"wt.example");
    assert_eq!(wt_req.path, b"/wt/chat");
    assert_eq!(wt_req.origin, Some(b"https://wt.example".as_slice()));
    assert_eq!(wt_req.negotiated_protocol, Some(b"chat-v2".as_slice()));

    let allowed = [b"https://app.example".as_slice()];
    assert_eq!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&allowed), &[b"chat-v2"]), Err(H2Error::StreamProtocolError));
    assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowList(&[b"https://wt.example:443"]), &[]).is_ok());
    assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::Custom(&|o| o == Some(b"https://wt.example".as_slice())), &[]).is_ok());
    assert!(parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::AllowAny, &[]).is_ok());

    let mut resp_wire = Vec::new();
    let resp_hdrs = webtransport_response_headers_with_protocol(&selected);
    srv.send_response(sid, &resp_hdrs, false, &mut resp_wire).unwrap();
    let (H2Event::Response { head: rhead, .. }, _) = cli.feed_frame(&resp_wire).unwrap() else { panic!("expected Response") };
    assert_eq!(rhead.status, 200);
    assert_eq!(webtransport_request_headers(b"wt.example", b"/").len(), 5);
    assert_eq!(webtransport_response_headers(), [(b":status".as_slice(), b"200".as_slice())]);

    // Reject duplicate Origin header on an incoming Extended CONNECT request.
    assert_eq!(PROTOCOL_WEBTRANSPORT, b"webtransport");
    let mut dup_wire = Vec::new();
    let mut dup_req = webtransport_request_headers(b"wt.example", b"/dup").to_vec();
    dup_req.push((b"origin", b"https://wt.example"));
    dup_req.push((b"origin", b"https://wt.example"));
    cli.send_request(&dup_req, false, &mut dup_wire).unwrap();
    let (H2Event::RequestHeaders { head: dup_head, .. }, _) = srv.feed_frame(&dup_wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(parse_webtransport_request(&dup_head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]), Err(H2Error::InvalidHeaderValue));

    // Reject non-webtransport Extended CONNECT protocol (e.g. websocket).
    let mut ws_wire = Vec::new();
    cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/ws")], false, &mut ws_wire).unwrap();
    let (H2Event::RequestHeaders { head: ws_head, .. }, _) = srv.feed_frame(&ws_wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(parse_webtransport_request(&ws_head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]), Err(H2Error::InvalidPseudoHeader));
}

#[test]
fn wt_capsule_codecs_all_types_roundtrip_and_errors() {
    let cases = [
        (WtCapsule::Datagram { payload: b"dg-payload" }, CAPSULE_TYPE_DATAGRAM),
        (WtCapsule::Stream { stream_id: 0, data: b"hello", fin: false }, CAPSULE_TYPE_WT_STREAM),
        (WtCapsule::Stream { stream_id: 4, data: b"world", fin: true }, CAPSULE_TYPE_WT_STREAM_FIN),
        (WtCapsule::ResetStream { stream_id: 2, error_code: 42 }, CAPSULE_TYPE_WT_RESET_STREAM),
        (WtCapsule::StopSending { stream_id: 1, error_code: 7 }, CAPSULE_TYPE_WT_STOP_SENDING),
        (WtCapsule::MaxData { max_data: 1_048_576 }, CAPSULE_TYPE_WT_MAX_DATA),
        (WtCapsule::MaxStreamData { stream_id: 8, max_stream_data: 65_536 }, CAPSULE_TYPE_WT_MAX_STREAM_DATA),
        (WtCapsule::MaxStreams { bidi: true, max_streams: 128 }, CAPSULE_TYPE_WT_MAX_STREAMS_BIDI),
        (WtCapsule::MaxStreams { bidi: false, max_streams: 64 }, CAPSULE_TYPE_WT_MAX_STREAMS_UNI),
        (WtCapsule::DataBlocked { max_data: 1_048_576 }, CAPSULE_TYPE_WT_DATA_BLOCKED),
        (WtCapsule::StreamDataBlocked { stream_id: 8, max_stream_data: 65_536 }, CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED),
        (WtCapsule::StreamsBlocked { bidi: true, max_streams: 128 }, CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI),
        (WtCapsule::StreamsBlocked { bidi: false, max_streams: 64 }, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI),
        (WtCapsule::CloseSession { error_code: 0x0102_0304, message: b"goodbye" }, CAPSULE_TYPE_WT_CLOSE_SESSION),
        (WtCapsule::DrainSession {}, CAPSULE_TYPE_WT_DRAIN_SESSION),
        (WtCapsule::Unknown { capsule_type: 0x3344, value: b"ext" }, 0x3344),
    ];
    for (cap, expected_ty) in cases {
        assert_eq!(cap.capsule_type(), expected_ty);
        let mut wire = Vec::new();
        let written = encode_wt_capsule(&cap, &mut wire).unwrap();
        assert_eq!(written, wire.len());
        let (decoded, used) = decode_wt_capsule_wire(&wire, 65_536).unwrap();
        assert_eq!((decoded, used), (cap, wire.len()));
        let (raw_cap, raw_used) = decode_capsule(&wire, 65_536).unwrap();
        assert_eq!((decode_wt_capsule(&raw_cap).unwrap(), raw_used), (cap, wire.len()));
        assert_sink_too_small(2, |s| encode_wt_capsule(&cap, s));
    }

    // Malformed capsules: non-empty DRAIN_SESSION, invalid UTF-8 / oversize CLOSE_SESSION, stream limit > 2^60, trailing bytes.
    assert_eq!(decode_wt_capsule(&Capsule::Unknown { capsule_type: CAPSULE_TYPE_WT_DRAIN_SESSION, value: b"x" }), Err(H2Error::CapsuleError));
    assert_eq!(decode_wt_capsule(&Capsule::Unknown { capsule_type: CAPSULE_TYPE_WT_CLOSE_SESSION, value: b"\x00\x01" }), Err(H2Error::CapsuleError));
    assert_eq!(encode_wt_capsule(&WtCapsule::CloseSession { error_code: 1, message: &[0xFF] }, &mut Vec::new()), Err(H2Error::CapsuleError));
    assert_eq!(encode_wt_capsule(&WtCapsule::CloseSession { error_code: 1, message: &[b'a'; WT_CLOSE_MESSAGE_MAX_LEN + 1] }, &mut Vec::new()), Err(H2Error::CapsuleError));
    assert_eq!(encode_wt_capsule(&WtCapsule::MaxStreams { bidi: true, max_streams: WT_MAX_STREAMS_LIMIT + 1 }, &mut Vec::new()), Err(H2Error::CapsuleError));
    assert_eq!(encode_wt_capsule(&WtCapsule::StreamsBlocked { bidi: false, max_streams: WT_MAX_STREAMS_LIMIT + 1 }, &mut Vec::new()), Err(H2Error::CapsuleError));
    assert_eq!(decode_wt_capsule(&Capsule::Unknown { capsule_type: CAPSULE_TYPE_WT_MAX_DATA, value: &[0x01, 0x02] }), Err(H2Error::CapsuleError));
}

#[test]
fn wt_session_multiplexing_flow_control_and_anti_dos_over_h2() {
    let wt_cfg = WebTransportConfig::new()
        .with_initial_max_data(16)
        .with_initial_max_stream_data_bidi(10)
        .with_initial_max_stream_data_uni(8)
        .with_initial_max_streams_bidi(2)
        .with_initial_max_streams_uni(1)
        .with_peer_initial_max_data(16)
        .with_peer_initial_max_stream_data_bidi(10)
        .with_peer_initial_max_stream_data_uni(8)
        .with_peer_initial_max_streams_bidi(2)
        .with_peer_initial_max_streams_uni(1)
        .with_max_datagram_len(12)
        .with_max_tracked_streams(3);

    let mut cli_wt = WebTransportSession::with_seed(H2Role::Client, wt_cfg, 0x1111);
    let mut srv_wt = WebTransportSession::with_seed(H2Role::Server, wt_cfg, 0x2222);

    // Client stream ID parity: bidi = 0, 4, ...; uni = 2, 6, ...
    let c_bidi0 = cli_wt.open_stream(WebTransportStreamDir::Bidi).unwrap();
    let c_uni0 = cli_wt.open_stream(WebTransportStreamDir::Uni).unwrap();
    assert_eq!((c_bidi0, c_uni0), (0, 2));
    assert!(wt_stream_is_client(c_bidi0) && wt_stream_is_bidi(c_bidi0) && wt_stream_dir(c_bidi0) == WebTransportStreamDir::Bidi);
    assert!(wt_stream_is_client(c_uni0) && !wt_stream_is_bidi(c_uni0) && wt_stream_dir(c_uni0) == WebTransportStreamDir::Uni);
    // Second client uni stream exceeds peer_initial_max_streams_uni (1).
    assert_eq!(cli_wt.open_stream(WebTransportStreamDir::Uni), Err(H2Error::MaxConcurrentStreamsExceeded));

    // Pipe WebTransport capsules through a live H2Connection Extended CONNECT stream!
    let (mut h2_srv, mut h2_cli) = ext_connect_pair(super::common::h2_cfg());
    let h2_sid = open_ext_connect(&mut h2_cli, &mut h2_srv, b"/wt");

    let mut cap_wire = Vec::new();
    cli_wt.send_stream_capsule(c_bidi0, b"1234567890", false, &mut cap_wire).unwrap();
    // Next byte exceeds per-stream bidi send window (10).
    assert_eq!(cli_wt.send_stream_capsule(c_bidi0, b"x", false, &mut cap_wire), Err(H2Error::StreamFlowControlError));
    cli_wt.send_datagram_capsule(b"dgram-ok", &mut cap_wire).unwrap();
    // Oversize datagram rejected.
    assert_eq!(cli_wt.send_datagram_capsule(b"0123456789abc", &mut cap_wire), Err(H2Error::CapsuleError));

    let mut h2_wire = Vec::new();
    h2_cli.send_data(h2_sid, &cap_wire, false, &mut h2_wire).unwrap();
    let (H2Event::Data { data, end_stream, .. }, _) = h2_srv.feed_frame(&h2_wire).unwrap() else { panic!("expected Data") };
    let mut got_caps = Vec::new();
    h2_srv
        .feed_capsule_data(h2_sid, data, end_stream, |ev, _| {
            if let H2Event::Capsule { capsule, .. } = ev {
                let decoded = srv_wt.feed_h2_capsule(&capsule).unwrap();
                got_caps.push(decoded.capsule_type());
            }
        })
        .unwrap();
    assert_eq!(got_caps, vec![CAPSULE_TYPE_WT_STREAM, CAPSULE_TYPE_DATAGRAM]);
    assert_eq!(srv_wt.stream_recv_window(c_bidi0), Some((10, 10)));
    assert_eq!(srv_wt.session_recv_bytes(), 10);

    // Server grants more stream & session data window; client receives and sends FIN.
    let mut grant_wire = Vec::new();
    srv_wt.grant_max_stream_data(c_bidi0, 20, &mut grant_wire).unwrap();
    srv_wt.grant_max_data(32, &mut grant_wire).unwrap();
    srv_wt.grant_max_streams(WebTransportStreamDir::Uni, 2, &mut grant_wire).unwrap();
    let mut pos = 0;
    while pos < grant_wire.len() {
        let (cap, n) = decode_wt_capsule_wire(&grant_wire[pos..], 65_536).unwrap();
        cli_wt.on_capsule(&cap).unwrap();
        pos += n;
    }
    assert_eq!((cli_wt.peer_max_data(), cli_wt.peer_max_streams(WebTransportStreamDir::Uni)), (32, 2));

    let mut fin_wire = Vec::new();
    cli_wt.send_stream_capsule(c_bidi0, b"done", true, &mut fin_wire).unwrap();
    let (fin_cap, _) = decode_wt_capsule_wire(&fin_wire, 65_536).unwrap();
    srv_wt.on_capsule(&fin_cap).unwrap();
    // Further data after FIN is rejected.
    assert_eq!(srv_wt.on_capsule(&WtCapsule::Stream { stream_id: c_bidi0, data: b"late", fin: false }), Err(H2Error::StreamClosed));

    // Reject inbound stream data on a locally-initiated unidirectional stream (server cannot receive on server-uni stream 3).
    let s_uni0 = srv_wt.open_stream(WebTransportStreamDir::Uni).unwrap();
    assert_eq!(s_uni0, 3);
    assert_eq!(srv_wt.on_capsule(&WtCapsule::Stream { stream_id: s_uni0, data: b"bad", fin: false }), Err(H2Error::StreamProtocolError));

    // Drain & Close lifecycle.
    let mut drain_wire = Vec::new();
    srv_wt.send_drain_session(&mut drain_wire).unwrap();
    assert_eq!(srv_wt.state(), WebTransportSessionState::Draining);
    assert_eq!(srv_wt.open_stream(WebTransportStreamDir::Bidi), Err(H2Error::RefusedStream));
    let (drain_cap, _) = decode_wt_capsule_wire(&drain_wire, 65_536).unwrap();
    cli_wt.on_capsule(&drain_cap).unwrap();
    assert_eq!(cli_wt.state(), WebTransportSessionState::Draining);

    let mut close_wire = Vec::new();
    cli_wt.send_close_session(0x99, b"done", &mut close_wire).unwrap();
    assert_eq!((cli_wt.state(), cli_wt.close_error_code()), (WebTransportSessionState::Closed, Some(0x99)));
    let (close_cap, _) = decode_wt_capsule_wire(&close_wire, 65_536).unwrap();
    srv_wt.on_capsule(&close_cap).unwrap();
    assert_eq!((srv_wt.state(), srv_wt.close_error_code()), (WebTransportSessionState::Closed, Some(0x99)));
    assert_eq!(srv_wt.on_capsule(&WtCapsule::Datagram { payload: b"after-close" }), Err(H2Error::CapsuleError));
}

#[test]
fn vectored_frame_segments_wire_equivalence_and_zero_copy() {
    let payload_large = vec![0xAB; 4_096];
    let data_cases: &[(u32, bool, &[u8], u8)] = &[(1, false, b"", 0), (1, true, b"hello vectored", 0), (3, false, b"padded payload", 11), (5, true, b"", 7), (7, false, &payload_large, 32)];
    for &(sid, end_stream, data, pad_len) in data_cases {
        let segs = encode_data_segments(sid, end_stream, data, pad_len).unwrap();
        // Verify zero-copy borrowing of payload slice.
        assert_eq!(segs.payload_segment().as_ptr(), data.as_ptr());

        let mut contiguous = Vec::new();
        encode_frame(&Frame::Data { stream_id: sid, end_stream, data, pad_len }, &mut contiguous).unwrap();
        assert_eq!(segs.wire_len(), contiguous.len());

        // Check no_std slice iteration & ByteSink output.
        let mut from_slices = Vec::new();
        segs.for_each_slice(|s| from_slices.extend_from_slice(s));
        assert_eq!(from_slices, contiguous);

        let mut from_sink = Vec::new();
        assert_eq!(segs.write_to_sink(&mut from_sink).unwrap(), contiguous.len());
        assert_eq!(from_sink, contiguous);

        // Check std IoSlice vectored output.
        #[cfg(feature = "std")]
        {
            let (io_slices, count) = segs.as_io_slices();
            let mut from_io = Vec::new();
            for s in &io_slices[..count] {
                from_io.extend_from_slice(s);
            }
            assert_eq!(from_io, contiguous);

            let mut vec_out = Vec::new();
            assert_eq!(segs.write_vectored_all(&mut vec_out).unwrap(), contiguous.len());
            assert_eq!(vec_out, contiguous);
        }
    }

    let hdr_block = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/vectored")], 0);
    let prio = PrioritySpec { exclusive: true, dependency: 3, weight: 42 };
    for &(end_stream, end_headers, priority, pad_len) in &[(false, true, None, 0u8), (true, false, Some(prio), 0), (true, true, Some(prio), 13), (false, true, None, 5)] {
        let segs = encode_headers_segments(1, end_stream, end_headers, priority, &hdr_block, pad_len).unwrap();
        assert_eq!(segs.payload_segment().as_ptr(), hdr_block.as_ptr());
        let mut contiguous = Vec::new();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream, end_headers, priority, header_block: &hdr_block, pad_len }, &mut contiguous).unwrap();
        let mut from_sink = Vec::new();
        segs.write_to_sink(&mut from_sink).unwrap();
        assert_eq!(from_sink, contiguous);
        #[cfg(feature = "std")]
        {
            let mut vec_out = Vec::new();
            segs.write_vectored_all(&mut vec_out).unwrap();
            assert_eq!(vec_out, contiguous);
        }
    }

    let cont_segs = FrameSegments::encode_continuation(1, true, &hdr_block).unwrap();
    let mut cont_contig = Vec::new();
    encode_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &hdr_block }, &mut cont_contig).unwrap();
    let mut cont_sink = Vec::new();
    cont_segs.write_to_sink(&mut cont_sink).unwrap();
    assert_eq!(cont_sink, cont_contig);

    // Validation parity and SliceSink rollback.
    assert_eq!(FrameSegments::encode_data(0, false, b"x", 0), Err(H2Error::InvalidStreamId));
    assert_eq!(FrameSegments::encode_headers(3, false, true, Some(PrioritySpec { exclusive: false, dependency: 3, weight: 1 }), b"x", 0), Err(H2Error::ProtocolError));
    assert_sink_too_small(5, |s| cont_segs.write_to_sink(s));
}

#[cfg(feature = "std")]
#[test]
fn vectored_write_all_handles_partial_writes_interrupted_and_write_zero() {
    let segs = FrameSegments::encode_data(9, true, b"partial-vectored-payload-0123456789", 6).unwrap();
    let mut expected = Vec::new();
    encode_frame(&Frame::Data { stream_id: 9, end_stream: true, data: b"partial-vectored-payload-0123456789", pad_len: 6 }, &mut expected).unwrap();

    for step in [1usize, 2, 3, 7, 13] {
        let mut w = super::common::ShortWriter::new(step);
        w.interrupt_once = true;
        assert_eq!(segs.write_vectored_all(&mut w).unwrap(), expected.len());
        assert_eq!(w.out, expected);
    }

    let mut zero_w = super::common::ShortWriter::new(0);
    assert_eq!(segs.write_vectored_all(&mut zero_w).unwrap_err().kind(), std::io::ErrorKind::WriteZero);
}

#[test]
fn hardened_h2_config_secure_defaults_and_opt_in_regression() {
    let sec = H2Config::secure();
    assert_eq!(sec, H2Config::strict());
    assert!(sec.require_preface);
    assert!(sec.header_security.require_authority_or_host);
    assert!(!sec.allow_h2c_upgrade);
    assert!(!sec.enable_push);
    assert!(sec.settings_ack_timeout_us > 0);
    assert!(sec.keep_alive_min_ping_interval_us > 0);
    assert!(sec.graceful_shutdown_timeout_us > 0);
    assert!(sec.max_connection_idle_us > 0);

    // 1. Missing preface and missing initial SETTINGS rejected.
    let mut srv = super::common::srv_cfg(sec);
    let good_req = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/")], 0));
    assert_eq!(srv.feed_frame(&good_req), Err(H2Error::InvalidPreface));
    srv.feed_preface(CLIENT_PREFACE).unwrap();
    assert_eq!(srv.feed_frame(&good_req), Err(H2Error::ProtocolError));
    srv.feed_frame(&set_f(&[])).unwrap();
    assert!(matches!(srv.feed_frame(&good_req), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));

    // 2. Missing :authority and malformed :authority rejected under hardened defaults.
    let no_auth = hdr_f(3, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], 0));
    assert_eq!(srv.feed_frame(&no_auth), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    let bad_auth = hdr_f(5, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host:99999"), (b":path", b"/")], 0));
    assert_eq!(srv.feed_frame(&bad_auth), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));

    // 3. Unrequested cleartext h2c upgrade rejected by default; explicit opt-in succeeds.
    let upg = upg_req("GET", "/health", "api.example.com", "AAMAAABk", "");
    assert_eq!(H2Connection::from_h2c_upgrade(sec, &upg).unwrap_err(), H2Error::H2cUpgradeDisabled);
    assert!(H2Connection::from_h2c_upgrade(sec.with_h2c_upgrade(true), &upg).is_ok());

    // 4. Explicit lenient preface opt-out works for test/cleartext harnesses.
    let mut lenient = super::common::srv_cfg(sec.with_lenient_preface());
    assert!(matches!(lenient.feed_frame(&good_req), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));

    // 5. Timeout guards fire under poll_timers on H2Config::secure().
    let mut timed = super::common::srv_cfg(sec);
    let mut out = Vec::new();
    timed.send_local_settings(&mut out).unwrap();
    out.clear();
    assert_eq!(timed.poll_timers(0, &mut out), Ok(0));
    assert_eq!(timed.poll_timers(sec.settings_ack_timeout_us, &mut out), Err(H2Error::SettingsTimeout));
}

#[test]
fn webtransport_closed_peer_stream_cannot_resurrect_and_capsules_strictly_validated() {
    let cfg = WebTransportConfig::new().with_initial_max_stream_data_uni(16).with_initial_max_stream_data_bidi(16).with_initial_max_streams_uni(16).with_initial_max_streams_bidi(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);

    // 1. Peer opens uni stream 2, sends FIN, stream is reclaimed -> cannot resurrect with fresh flow control.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"0123456789abcdef", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"again", fin: false }), Err(H2Error::StreamClosed));

    // 2. Out-of-order peer uni closes advance watermark cleanly and still reject resurrection.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 10, data: b"hi", fin: true }).unwrap(); // seq 2
    srv.on_capsule(&WtCapsule::Stream { stream_id: 6, data: b"hi", fin: true }).unwrap(); // seq 1 -> watermark advances past 0,1,2
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 10, data: b"resurrect", fin: false }), Err(H2Error::StreamClosed));
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 6, data: b"resurrect", fin: false }), Err(H2Error::StreamClosed));

    // 3. Peer ResetStream on untracked peer uni stream permanently closes it.
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: 14, error_code: 1 }).unwrap(); // seq 3
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 14, data: b"after-rst", fin: false }), Err(H2Error::StreamClosed));

    // 4. Peer bidi stream 0 closed on both sides cannot resurrect.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"req", fin: true }).unwrap();
    let mut out = Vec::new();
    srv.send_stream_capsule(0, b"resp", true, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"resurrect", fin: false }), Err(H2Error::StreamClosed));
    assert_eq!(srv.send_stream_capsule(0, b"late", false, &mut out), Err(H2Error::StreamClosed));

    // 5. StreamDataBlocked enforces stream ID bounds (seq >= local_max_streams rejected).
    let oob_uni = (16u64 << 2) | 2;
    assert_eq!(srv.on_capsule(&WtCapsule::StreamDataBlocked { stream_id: oob_uni, max_stream_data: 16 }), Err(H2Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn h2c_101_upgrade_response_rejects_forbidden_headers_and_multi_protocol_upgrade() {
    use marbhttp_h2::validate_h2c_upgrade_response;
    let cfg = marbhttp_header_secure::SecureConfig::default();

    // Valid 101 Switching Protocols response
    assert!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", &cfg).is_ok());
    // Forbidden HTTP2-Settings in 101 response (RFC 7540 §3.2.1)
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
    // Multi-protocol Upgrade in 101 response (RFC 9110 §15.2.2)
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c, websocket\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
    // Duplicate Upgrade headers in 101 response
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nUpgrade: h2c\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
}

#[test]
fn h2_webtransport_settings_negotiation_and_e2e_capsule_routing() {
    // 1. Default H2Config does NOT advertise WebTransport settings.
    let mut default_srv = super::common::srv();
    let mut default_cli = super::common::cli();
    let mut wire = Vec::new();
    default_srv.send_local_settings(&mut wire).unwrap();
    default_cli.feed_frame(&wire).unwrap();
    assert!(!default_cli.webtransport_negotiated());
    assert_eq!(default_cli.peer_wt_max_sessions(), None);
    assert_eq!(default_cli.open_webtransport_session().unwrap_err(), H2Error::ProtocolError);

    // 2. Both endpoints advertise SETTINGS_ENABLE_CONNECT_PROTOCOL + SETTINGS_WT_MAX_SESSIONS + Draft-15 initial params.
    let srv_wt_cfg =
        WebTransportConfig::new().with_initial_max_data(512_000).with_initial_max_stream_data_uni(64_000).with_initial_max_stream_data_bidi(128_000).with_initial_max_streams_uni(16).with_initial_max_streams_bidi(32);
    let cli_wt_cfg =
        WebTransportConfig::new().with_initial_max_data(256_000).with_initial_max_stream_data_uni(32_000).with_initial_max_stream_data_bidi(64_000).with_initial_max_streams_uni(8).with_initial_max_streams_bidi(12);

    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_wt_max_sessions(4));
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_wt_max_sessions(2));
    srv.set_local_wt_settings(&srv_wt_cfg);
    cli.set_local_wt_settings(&cli_wt_cfg);

    let (mut s2c, mut c2s) = (Vec::new(), Vec::new());
    srv.send_local_settings(&mut s2c).unwrap();
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();

    cli.feed_frame(&s2c).unwrap();
    let pos = srv.feed_preface(&c2s).unwrap();
    srv.feed_frame(&c2s[pos..]).unwrap();

    assert!(cli.webtransport_negotiated());
    assert!(srv.webtransport_negotiated());
    assert_eq!(cli.peer_wt_max_sessions(), Some(4));
    assert_eq!(cli.peer_wt_initial_max_data(), Some(512_000));
    assert_eq!(cli.peer_wt_initial_max_stream_data_uni(), Some(64_000));
    assert_eq!(cli.peer_wt_initial_max_stream_data_bidi(), Some(128_000));
    assert_eq!(cli.peer_wt_initial_max_streams_uni(), Some(16));
    assert_eq!(cli.peer_wt_initial_max_streams_bidi(), Some(32));

    assert_eq!(srv.peer_wt_max_sessions(), Some(2));
    assert_eq!(srv.peer_wt_initial_max_data(), Some(256_000));
    assert_eq!(srv.peer_wt_initial_max_stream_data_uni(), Some(32_000));
    assert_eq!(srv.peer_wt_initial_max_stream_data_bidi(), Some(64_000));
    assert_eq!(srv.peer_wt_initial_max_streams_uni(), Some(8));
    assert_eq!(srv.peer_wt_initial_max_streams_bidi(), Some(12));

    // 3. Open sessions seeded from negotiated settings.
    let mut cli_sess = cli.open_webtransport_session().unwrap();
    let mut srv_sess = srv.open_webtransport_session().unwrap();
    assert_eq!((cli_sess.local_max_data(), cli_sess.peer_max_data()), (256_000, 512_000));
    assert_eq!((srv_sess.local_max_data(), srv_sess.peer_max_data()), (512_000, 256_000));

    // 4. Reject invalid schemes on client send_webtransport_request.
    c2s.clear();
    assert_eq!(cli.send_webtransport_request(b"ftp", b"wt.example", b"/s", &[], &mut c2s), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(cli.send_webtransport_request(b"ws", b"wt.example", b"/s", &[], &mut c2s), Err(H2Error::InvalidPseudoHeader));

    // 5. Complete Extended CONNECT handshake and route capsules end-to-end.
    let sid = cli.send_webtransport_request(b"https", b"wt.example", b"/chat", &[(b"origin", b"https://wt.example")], &mut c2s).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(&c2s).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, end_stream), (sid, false));
    let wt_req = parse_webtransport_request(&head, srv.header_scratch(), OriginPolicy::SameOrigin, &[]).unwrap();
    assert_eq!((wt_req.scheme, wt_req.authority, wt_req.path), (b"https".as_slice(), b"wt.example".as_slice(), b"/chat".as_slice()));

    s2c.clear();
    srv.accept_webtransport_request(sid, &[], &mut s2c).unwrap();
    let (H2Event::Response { stream_id: rsid, head: rhead, end_stream: rend }, _) = cli.feed_frame(&s2c).unwrap() else { panic!("expected Response") };
    assert_eq!((rsid, rhead.status, rend), (sid, 200, false));

    // 6. Client sends WT_STREAM + DATAGRAM capsules; server feeds DATA via feed_wt_capsule_data.
    let bidi_id = cli_sess.open_stream(WebTransportStreamDir::Bidi).unwrap();
    c2s.clear();
    let mut cap_buf = Vec::new();
    cli_sess.send_stream_capsule(bidi_id, b"hello wt", true, &mut cap_buf).unwrap();
    cli.send_data(sid, &cap_buf, false, &mut c2s).unwrap();
    cli.send_wt_capsule(sid, &WtCapsule::Datagram { payload: b"dgram-1" }, false, &mut c2s).unwrap();

    let mut received = Vec::new();
    let mut off = 0;
    while off < c2s.len() {
        let (H2Event::Data { stream_id, data, end_stream }, n) = srv.feed_frame(&c2s[off..]).unwrap() else { panic!("expected Data") };
        off += n;
        srv.feed_wt_capsule_data(stream_id, &mut srv_sess, data, end_stream, |cap| match cap {
            WtCapsule::Stream { stream_id, data, fin } => received.push((0u8, stream_id, data.to_vec(), fin)),
            WtCapsule::Datagram { payload } => received.push((1u8, 0, payload.to_vec(), false)),
            _ => {}
        })
        .unwrap();
    }
    assert_eq!(received, vec![(0, bidi_id, b"hello wt".to_vec(), true), (1, 0, b"dgram-1".to_vec(), false)]);
    assert_eq!(srv_sess.tracked_stream_count(), 1);

    // Server replies on bidi_id with FIN -> stream reclaimed on both sides.
    s2c.clear();
    cap_buf.clear();
    srv_sess.send_stream_capsule(bidi_id, b"reply", true, &mut cap_buf).unwrap();
    srv.send_data(sid, &cap_buf, false, &mut s2c).unwrap();
    assert_eq!(srv_sess.tracked_stream_count(), 0);
    let (H2Event::Data { stream_id, data, end_stream }, _) = cli.feed_frame(&s2c).unwrap() else { panic!("expected Data") };
    let mut got_reply = Vec::new();
    cli.feed_wt_capsule_data(stream_id, &mut cli_sess, data, end_stream, |cap| {
        if let WtCapsule::Stream { data, fin, .. } = cap {
            got_reply.push((data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got_reply, vec![(b"reply".to_vec(), true)]);
    assert_eq!(cli_sess.tracked_stream_count(), 0);
}

#[test]
fn webtransport_stop_sending_reclaims_streams_without_leaks_and_validates_scheme() {
    let cfg = WebTransportConfig::new().with_initial_max_streams_uni(16).with_initial_max_streams_bidi(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();

    // 1. Peer uni stream (client-initiated uni = 2): receive data, send STOP_SENDING -> receive side stays open
    //    until peer FIN/RESET_STREAM arrives, then reclaimed (0 leaks).
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"partial", fin: false }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.send_stop_sending_capsule(2, 0x42, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    // Reclaimed peer uni stream cannot be resurrected.
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"late", fin: false }), Err(H2Error::StreamClosed));

    // 2. Peer bidi stream (0): receive partial data, peer sends STOP_SENDING (closes local send side only),
    //    server sends STOP_SENDING (does not close local recv side early), then peer RESET_STREAM closes recv side,
    //    and server sends RESET_STREAM to finish send side -> reclaimed (0 leaks).
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"req", fin: false }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.on_capsule(&WtCapsule::StopSending { stream_id: 0, error_code: 7 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    out.clear();
    srv.send_stop_sending_capsule(0, 8, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: 0, error_code: 8 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.send_reset_stream_capsule(0, 7, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"late", fin: false }), Err(H2Error::StreamClosed));

    // 3. Untracked peer uni stream (6): send_stop_sending_capsule encodes without inserting a leaked entry
    //    and does not close the receive side until peer FIN/RESET_STREAM arrives.
    out.clear();
    srv.send_stop_sending_capsule(6, 99, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: 6, error_code: 99 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 6, data: b"late", fin: false }), Err(H2Error::StreamClosed));

    // 4. Local uni stream (server-initiated uni = 3): peer sends STOP_SENDING -> send half stopped,
    //    stream remains tracked until local RESET_STREAM completes termination and reclaims it.
    let local_uni = srv.open_stream(WebTransportStreamDir::Uni).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.on_capsule(&WtCapsule::StopSending { stream_id: local_uni, error_code: 1 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    assert_eq!(srv.send_stream_capsule(local_uni, b"blocked", false, &mut out), Err(H2Error::StreamClosed));
    srv.send_reset_stream_capsule(local_uni, 1, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);

    // 5. Out-of-bounds stream ID rejected by send_stop_sending_capsule.
    let oob_uni = (16u64 << 2) | 2;
    assert_eq!(srv.send_stop_sending_capsule(oob_uni, 1, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));

    // 6. Scheme validation in parse_webtransport_request accepts https/http and rejects ftp/ws.
    let mut h2_srv = super::common::srv_cfg(super::common::h2_cfg().with_enable_connect_protocol(true).with_wt_max_sessions(8));
    for (sid, scheme, expect_ok) in [(1u32, b"https".as_slice(), true), (3, b"http", true), (5, b"ftp", false), (7, b"wss", false)] {
        let blk = enc_headers(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", scheme), (b":authority", b"wt.example"), (b":path", b"/wt")], 0);
        let (H2Event::RequestHeaders { head, .. }, _) = h2_srv.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap() else { panic!("expected RequestHeaders") };
        let res = parse_webtransport_request(&head, h2_srv.header_scratch(), OriginPolicy::AllowAny, &[]);
        assert_eq!(res.is_ok(), expect_ok, "scheme {:?}", core::str::from_utf8(scheme));
    }
}

#[test]
fn webtransport_initial_stream_flow_control_failure_does_not_leak_slot() {
    let cfg = WebTransportConfig::new()
        .with_initial_max_data(32)
        .with_initial_max_stream_data_bidi(4)
        .with_initial_max_stream_data_uni(4)
        .with_initial_max_streams_bidi(8)
        .with_initial_max_streams_uni(8)
        .with_max_tracked_streams(2);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);

    // Oversized first capsule on new peer bidi stream (0) and uni stream (2) must fail WITHOUT inserting slots.
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"12345", fin: false }), Err(H2Error::StreamFlowControlError));
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.stream_recv_window(0), None);
    assert_eq!(srv.session_recv_bytes(), 0);

    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"12345", fin: false }), Err(H2Error::StreamFlowControlError));
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.stream_recv_window(2), None);
    assert_eq!(srv.session_recv_bytes(), 0);

    // Session flow-control violation on a new stream must also leave zero tracked entries.
    let big = [b'x'; 40];
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 4, data: &big, fin: false }), Err(H2Error::FlowControlError));
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.stream_recv_window(4), None);

    // Subsequent valid first capsule on stream 0 succeeds cleanly.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"ok", fin: false }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    assert_eq!(srv.stream_recv_window(0), Some((2, 4)));
    assert_eq!(srv.session_recv_bytes(), 2);
}

#[test]
fn webtransport_reclamation_under_out_of_order_closed_set_pressure_never_leaks_slots() {
    // max_out_of_order = max_tracked_streams.saturating_mul(2).max(64) == 64 when max_tracked_streams == 16.
    let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(128).with_initial_max_streams_uni(128).with_max_tracked_streams(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();

    // Keep bidi seq 0 (sid 0) and uni seq 0 (sid 2) open so closed_peer_watermark stays at 0.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"a", fin: false }).unwrap();
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"a", fin: false }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 2);

    // Fill both bidi and uni out-of-order closed_peer sets to capacity (64 entries: seq 1..=64).
    for seq in 1u64..=64 {
        let bidi_sid = seq << 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: bidi_sid, data: b"", fin: true }).unwrap();
        out.clear();
        srv.send_stream_capsule(bidi_sid, b"", true, &mut out).unwrap();

        let uni_sid = (seq << 2) | 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: uni_sid, data: b"", fin: true }).unwrap();
    }
    assert_eq!(srv.tracked_stream_count(), 2);

    // 1. Contiguous closed streams 1..=64 coalesce into a single half-open interval [1, 65),
    //    so closing sid_65 and sid_66 succeeds and reclaims slots without hitting the 64-interval cap.
    let sid_65 = 65u64 << 2;
    srv.on_capsule(&WtCapsule::Stream { stream_id: sid_65, data: b"r", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 3);
    out.clear();
    assert_eq!(srv.send_stream_capsule(sid_65, b"w", true, &mut out), Ok(8));
    assert_eq!(srv.tracked_stream_count(), 2);
    assert_eq!(srv.stream_send_window(sid_65), None);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: sid_65, data: b"x", fin: false }), Err(H2Error::StreamClosed));

    let sid_66 = 66u64 << 2;
    srv.on_capsule(&WtCapsule::Stream { stream_id: sid_66, data: b"r", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 3);
    out.clear();
    assert!(srv.send_reset_stream_capsule(sid_66, 0x10, &mut out).is_ok());
    assert_eq!(srv.tracked_stream_count(), 2);
    assert_eq!(srv.stream_recv_window(sid_66), None);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: sid_66, data: b"x", fin: false }), Err(H2Error::StreamClosed));

    // 2. Non-contiguous disjoint intervals saturate the 64-interval cap: closing 64 odd sequences
    //    (1, 3, ..., 127) fills all 64 disjoint intervals, so closing another disjoint stream (129)
    //    fails transactionally without writing bytes or dropping tracking (preventing resurrection).
    let disjoint_cfg = WebTransportConfig::new().with_initial_max_streams_bidi(256).with_max_tracked_streams(16);
    let mut disjoint_srv = WebTransportSession::new(H2Role::Server, disjoint_cfg);
    for k in 0u64..64 {
        let sid = (2 * k + 1) << 2;
        disjoint_srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"", fin: true }).unwrap();
        out.clear();
        disjoint_srv.send_stream_capsule(sid, b"", true, &mut out).unwrap();
    }
    assert_eq!(disjoint_srv.tracked_stream_count(), 0);

    let sid_fail = 129u64 << 2;
    disjoint_srv.on_capsule(&WtCapsule::Stream { stream_id: sid_fail, data: b"r", fin: true }).unwrap();
    assert_eq!(disjoint_srv.tracked_stream_count(), 1);
    out.clear();
    assert_eq!(disjoint_srv.send_stream_capsule(sid_fail, b"w", true, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert!(out.is_empty());
    assert_eq!(disjoint_srv.tracked_stream_count(), 1);

    assert_eq!(disjoint_srv.send_reset_stream_capsule(sid_fail, 0x10, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert!(out.is_empty());
    assert_eq!(disjoint_srv.tracked_stream_count(), 1);

    // Bridging two adjacent disjoint intervals (seq 2 merges [1,2) and [3,4) into [1,4)) frees a slot,
    // allowing sid_fail to close and reclaim cleanly.
    let sid_bridge = 2u64 << 2;
    disjoint_srv.on_capsule(&WtCapsule::Stream { stream_id: sid_bridge, data: b"", fin: true }).unwrap();
    out.clear();
    disjoint_srv.send_stream_capsule(sid_bridge, b"", true, &mut out).unwrap();
    out.clear();
    assert_eq!(disjoint_srv.send_stream_capsule(sid_fail, b"w", true, &mut out), Ok(8));
    assert_eq!(disjoint_srv.tracked_stream_count(), 0);
    assert_eq!(disjoint_srv.on_capsule(&WtCapsule::Stream { stream_id: sid_fail, data: b"late", fin: false }), Err(H2Error::StreamClosed));
}

#[test]
fn send_reset_stream_capsule_enforces_stream_id_bounds_transactionally() {
    let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(4).with_initial_max_streams_uni(4);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut cli = WebTransportSession::new(H2Role::Client, cfg);
    let mut out = b"PRE".to_vec();

    // 1. Unallocated local bidi/uni stream IDs rejected transactionally (0 bytes written).
    assert_eq!(srv.send_reset_stream_capsule(1, 0x11, &mut out), Err(H2Error::InvalidStreamId));
    assert_eq!(srv.send_reset_stream_capsule(3, 0x12, &mut out), Err(H2Error::InvalidStreamId));
    assert_eq!(cli.send_reset_stream_capsule(0, 0x13, &mut out), Err(H2Error::InvalidStreamId));
    assert_eq!(cli.send_reset_stream_capsule(2, 0x14, &mut out), Err(H2Error::InvalidStreamId));
    assert_eq!(out, b"PRE");
    assert_eq!((srv.tracked_stream_count(), cli.tracked_stream_count()), (0, 0));

    // 2. Out-of-bounds peer bidi stream ID rejected transactionally (seq >= local_max_streams = 4),
    //    and peer uni stream rejected as non-sendable (StreamProtocolError).
    let oob_peer_bidi = 4u64 << 2;
    let oob_peer_uni = (4u64 << 2) | 2;
    assert_eq!(srv.send_reset_stream_capsule(oob_peer_bidi, 0x21, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert_eq!(srv.send_reset_stream_capsule(oob_peer_uni, 0x22, &mut out), Err(H2Error::StreamProtocolError));
    assert_eq!(out, b"PRE");

    // 3. Valid locally-opened uni stream is reset and immediately reclaimed.
    let local_uni = srv.open_stream(WebTransportStreamDir::Uni).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    out.clear();
    srv.send_reset_stream_capsule(local_uni, 0x42, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    let (cap, _) = decode_wt_capsule_wire(&out, 4096).unwrap();
    assert_eq!(cap, WtCapsule::ResetStream { stream_id: local_uni, error_code: 0x42 });

    // 4. Valid peer bidi stream reset succeeds and encodes cleanly.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"hi", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    out.clear();
    srv.send_reset_stream_capsule(0, 0x77, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    let (cap2, _) = decode_wt_capsule_wire(&out, 4096).unwrap();
    assert_eq!(cap2, WtCapsule::ResetStream { stream_id: 0, error_code: 0x77 });
}

#[test]
fn send_data_segments_and_batch_segments_parity() {
    let mut cfg = super::common::h2_cfg().with_max_frame_size(16_384);
    cfg.initial_window_size = 65_535;
    let (mut cli, mut srv, mut hdr_wire) = (super::common::cli_cfg(cfg), super::common::srv_cfg(cfg), Vec::new());
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"seg.example"), (b":path", b"/upload")], false, &mut hdr_wire).unwrap();
    srv.feed_frame(&hdr_wire).unwrap();

    // Send 3 chunks via send_data_vectored_segments and verify wire equivalence on server.
    let chunks: [&[u8]; 3] = [b"chunk-one-", b"chunk-two-", b"chunk-three"];
    let mut segs = Vec::new();
    let wire_len = cli.send_data_vectored_segments(sid, &chunks, true, &mut segs).unwrap();
    let mut wire = Vec::new();
    for s in &segs {
        s.write_to_sink(&mut wire).unwrap();
    }
    assert_eq!(wire.len(), wire_len);
    let mut got = Vec::new();
    let mut off = 0;
    let mut saw_end = false;
    while off < wire.len() {
        let (H2Event::Data { stream_id, data, end_stream }, n) = srv.feed_frame(&wire[off..]).unwrap() else {
            panic!("expected Data");
        };
        assert_eq!(stream_id, sid);
        got.extend_from_slice(data);
        saw_end |= end_stream;
        off += n;
    }
    assert_eq!((got.as_slice(), saw_end), (b"chunk-one-chunk-two-chunk-three".as_slice(), true));
}

#[test]
fn held_open_early_stream_does_not_brick_closed_peer_set() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WtCapsule};
    let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(256).with_initial_max_streams_uni(256).with_max_tracked_streams(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();
    // Hold seq 0 open on both bidi and uni.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"hold", fin: false }).unwrap();
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"hold", fin: false }).unwrap();
    // Close 200 contiguous higher streams (far beyond 64) — coalesced into 1 interval.
    for seq in 1u64..=200 {
        let bsid = seq << 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: bsid, data: b"", fin: true }).unwrap();
        out.clear();
        srv.send_stream_capsule(bsid, b"", true, &mut out).unwrap();
        let usid = (seq << 2) | 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: usid, data: b"", fin: true }).unwrap();
    }
    assert_eq!(srv.tracked_stream_count(), 2);
    // None of the closed streams can be resurrected.
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 100 << 2, data: b"x", fin: false }), Err(H2Error::StreamClosed));
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: (100 << 2) | 2, data: b"x", fin: false }), Err(H2Error::StreamClosed));
}

#[test]
fn outbound_reclaim_failure_is_transactional_and_prevents_resurrection() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WtCapsule};
    let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(512).with_max_tracked_streams(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();
    // Create 64 disjoint closed intervals by closing odd sequences 1, 3, 5, ..., 127 (keeping even seqs open/unclosed).
    for k in 0u64..64 {
        let sid = (2 * k + 1) << 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"", fin: true }).unwrap();
        out.clear();
        srv.send_stream_capsule(sid, b"", true, &mut out).unwrap();
    }
    // Now open disjoint stream seq 129 (sid 129 << 2) with recv fin=true.
    let sid_fail = 129u64 << 2;
    srv.on_capsule(&WtCapsule::Stream { stream_id: sid_fail, data: b"r", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    out.clear();
    // Outbound send_stream_capsule fails transactionally: no bytes written, stream stays tracked (no resurrection).
    assert_eq!(srv.send_stream_capsule(sid_fail, b"w", true, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert!(out.is_empty());
    assert_eq!(srv.tracked_stream_count(), 1);
    assert_eq!(srv.stream_send_window(sid_fail), Some((0, cfg.peer_initial_max_stream_data_bidi)));
}

#[test]
fn send_stop_sending_does_not_close_recv_side_early() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WtCapsule};
    let cfg = WebTransportConfig::new().with_initial_max_streams_uni(16);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"hi", fin: false }).unwrap();
    srv.send_stop_sending_capsule(2, 0x42, &mut out).unwrap();
    // Receive side remains open until peer sends FIN or RESET_STREAM.
    assert_eq!(srv.tracked_stream_count(), 1);
    srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"!", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"late", fin: false }), Err(H2Error::StreamClosed));
}

fn wt_connect_frame_for_cap(sid: u32) -> Vec<u8> {
    use marbhttp_h2::{encode_frame, Frame, HpackEncoder};
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut blk);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
    wire
}

#[test]
fn server_enforces_advertised_wt_max_sessions_cap() {
    use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection};
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_wt_max_sessions(1));
    srv.feed_frame(&wt_connect_frame_for_cap(1)).unwrap();
    assert_eq!(srv.active_wt_sessions(), 1);
    assert_eq!(srv.feed_frame(&wt_connect_frame_for_cap(3)), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert_eq!(srv.active_wt_sessions(), 1);
    // Closing stream 1 decrements active_wt_sessions so stream 5 is accepted.
    let mut rst = Vec::new();
    encode_frame(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel }, &mut rst).unwrap();
    srv.feed_frame(&rst).unwrap();
    assert_eq!(srv.active_wt_sessions(), 0);
    srv.feed_frame(&wt_connect_frame_for_cap(5)).unwrap();
    assert_eq!(srv.active_wt_sessions(), 1);
}

#[test]
fn feed_wt_capsule_data_cleans_up_stream_and_preserves_wt_error() {
    use marbhttp_h2::webtransport::{encode_wt_capsule, WebTransportConfig, WebTransportSession, WtCapsule};
    use marbhttp_h2::{H2Config, H2Connection, StreamState};
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_wt_max_sessions(4));
    srv.feed_frame(&wt_connect_frame_for_cap(1)).unwrap();
    srv.feed_frame(&wt_connect_frame_for_cap(3)).unwrap();
    let mut sess = WebTransportSession::new(H2Role::Server, WebTransportConfig::new().with_initial_max_data(4));
    // First capsule violates session flow control (5 > 4), followed by a truncated malformed capsule in the same chunk.
    let mut chunk = Vec::new();
    encode_wt_capsule(&WtCapsule::Stream { stream_id: 0, data: b"12345", fin: false }, &mut chunk).unwrap();
    chunk.extend_from_slice(&[0x40]); // truncated varint at EOF
    let err = srv.feed_wt_capsule_data(1, &mut sess, &chunk, true, |_| {}).unwrap_err();
    assert_eq!(err, H2Error::StreamFlowControlError);
    assert!(err.is_stream_error());
    assert_eq!(srv.active_wt_sessions(), 1);
    assert_eq!(srv.stream_state(1), StreamState::Closed);
    assert_eq!(srv.stream_state(3), StreamState::Open);
    assert_eq!(srv.local_goaway_last_stream_id(), None);
}

#[test]
fn wt_session_on_capsule_reclaim_failure_is_transactional() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WtCapsule};
    let cfg = WebTransportConfig::new().with_max_tracked_streams(64).with_initial_max_streams_bidi(2048).with_initial_max_streams_uni(2048);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    // Fill the 128-entry out-of-order closed_peer[uni] interval table with non-adjacent peer uni streams (seq 2, 4, ..., 256).
    for i in 1..=128u64 {
        let uni_sid = ((i * 2) << 2) | 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: uni_sid, data: b"", fin: true }).unwrap();
    }
    // Open peer uni stream seq 1024 (non-adjacent to any interval); its send side is already closed, so peer fin/reset would reclaim it.
    let sid = (1024u64 << 2) | 2;
    srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"x", fin: false }).unwrap();
    let before_recv = srv.session_recv_bytes();
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"yz", fin: true }), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert_eq!(srv.session_recv_bytes(), before_recv);
    assert_eq!(srv.on_capsule(&WtCapsule::ResetStream { stream_id: sid, error_code: 7 }), Err(H2Error::MaxConcurrentStreamsExceeded));
    // Stream is still open for recv because the failed reclaim did not commit partial state.
    srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"ok", fin: false }).unwrap();
    assert_eq!(srv.session_recv_bytes(), before_recv + 2);
}

#[test]
fn wt_outbound_helpers_reject_non_wt_ext_connect_and_track_client_sessions() {
    use marbhttp_h2::webtransport::WtCapsule;
    use marbhttp_h2::{H2Config, H2Connection};
    let mut cli = H2Connection::new_client(H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4));
    let mut srv = H2Connection::new(H2Config::new().with_enable_connect_protocol(true).with_wt_max_sessions(4));
    let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
    cli.write_client_preface(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();
    let pos = srv.feed_preface(&c2s).unwrap();
    assert_eq!(pos, c2s.len());
    cli.feed_frame(&s2c).unwrap();
    c2s.clear();
    s2c.clear();

    // Non-WT Extended CONNECT (websocket) must not be accepted as WebTransport or send WT capsules.
    let ws_sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/ws")], false, &mut c2s).unwrap();
    assert!(cli.is_extended_connect_stream(ws_sid));
    assert!(!cli.is_wt_session_stream(ws_sid));
    assert_eq!(cli.active_wt_sessions(), 0);
    assert_eq!(cli.send_wt_capsule(ws_sid, &WtCapsule::Datagram { payload: b"hi" }, false, &mut c2s), Err(H2Error::CapsuleError));
    srv.feed_frame(&c2s).unwrap();
    assert_eq!(srv.accept_webtransport_request(ws_sid, &[], &mut s2c), Err(H2Error::ProtocolError));
    assert_eq!(srv.send_wt_capsule(ws_sid, &WtCapsule::Datagram { payload: b"hi" }, false, &mut s2c), Err(H2Error::CapsuleError));

    // Real client WT session is tracked in active_wt_sessions and supports send_wt_capsule.
    c2s.clear();
    let wt_sid = cli.send_webtransport_request(b"https", b"ex", b"/wt", &[], &mut c2s).unwrap();
    assert!(cli.is_wt_session_stream(wt_sid));
    assert_eq!(cli.active_wt_sessions(), 1);
    cli.send_wt_capsule(wt_sid, &WtCapsule::Datagram { payload: b"ok" }, true, &mut c2s).unwrap();
    assert_eq!(cli.active_wt_sessions(), 1);
    cli.send_rst_stream(wt_sid, ErrorCode::Cancel, &mut c2s).unwrap();
    assert_eq!(cli.active_wt_sessions(), 0);
}

#[test]
fn send_reset_stream_capsule_rejects_untracked_and_closed_streams() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WebTransportStreamDir, WtCapsule};
    let mut cli = WebTransportSession::new(H2Role::Client, WebTransportConfig::new());
    let mut out = Vec::new();
    // Unopened peer bidi stream 1 (server-initiated) is untracked -> InvalidStreamId.
    assert_eq!(cli.send_reset_stream_capsule(1, 0, &mut out), Err(H2Error::InvalidStreamId));
    assert!(out.is_empty());
    // Open local stream 0, close both sides, then reset must return StreamClosed.
    let sid = cli.open_stream(WebTransportStreamDir::Bidi).unwrap();
    cli.send_stream_capsule(sid, b"hi", true, &mut out).unwrap();
    out.clear();
    assert_eq!(cli.send_reset_stream_capsule(sid, 1, &mut out), Err(H2Error::StreamClosed));
    assert!(out.is_empty());
    cli.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"", fin: true }).unwrap();
    assert_eq!(cli.send_reset_stream_capsule(sid, 1, &mut out), Err(H2Error::StreamClosed));
    assert!(out.is_empty());
}

#[test]
fn wt_stop_sending_closes_only_send_half_and_preserves_unopened_peer_stream_updates() {
    use marbhttp_h2::webtransport::{WebTransportConfig, WebTransportSession, WtCapsule};
    let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(16).with_initial_max_stream_data_bidi(1024);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);
    let mut out = Vec::new();

    // 1. Receiving STOP_SENDING on an active peer bidi stream (0) closes ONLY the send half;
    //    the receive half stays open and stream remains tracked until send RESET_STREAM + peer FIN.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"part1", fin: false }).unwrap();
    srv.on_capsule(&WtCapsule::StopSending { stream_id: 0, error_code: 0x11 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    assert_eq!(srv.send_stream_capsule(0, b"nope", false, &mut out), Err(H2Error::StreamClosed));
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"part2", fin: true }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    // Outbound send_stop_sending_capsule must reject already-finished receive half.
    assert_eq!(srv.send_stop_sending_capsule(0, 0x22, &mut out), Err(H2Error::StreamClosed));
    assert!(out.is_empty());
    srv.send_reset_stream_capsule(0, 0x11, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    // Already-reclaimed peer stream must also reject send_stop_sending_capsule.
    out.clear();
    assert_eq!(srv.send_stop_sending_capsule(0, 0x22, &mut out), Err(H2Error::StreamClosed));
    assert!(out.is_empty());

    // 2. Unopened peer bidi stream (4): MAX_STREAM_DATA must NOT be dropped.
    srv.on_capsule(&WtCapsule::MaxStreamData { stream_id: 4, max_stream_data: 524_288 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);
    assert_eq!(srv.stream_send_window(4), Some((0, 524_288)));

    // 3. Unopened peer bidi stream (8): STOP_SENDING must NOT be dropped; send side is stopped,
    //    while receive side still accepts data.
    srv.on_capsule(&WtCapsule::StopSending { stream_id: 8, error_code: 5 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 2);
    assert_eq!(srv.send_stream_capsule(8, b"blocked", false, &mut out), Err(H2Error::StreamClosed));
    srv.on_capsule(&WtCapsule::Stream { stream_id: 8, data: b"still-ok", fin: false }).unwrap();
}

#[test]
fn wt_server_rejects_when_wt_max_sessions_zero_and_validates_capsule_stream() {
    use marbhttp_h2::webtransport::{encode_wt_capsule, WebTransportConfig, WebTransportSession, WtCapsule};
    use marbhttp_h2::{H2Config, H2Connection};

    // 1. Server with wt_max_sessions == 0 (default) must reject Extended CONNECT webtransport.
    let mut srv_disabled = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true));
    let wt_blk = enc_headers(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], 0);
    assert_eq!(srv_disabled.feed_frame(&hdr_f(1, false, true, &wt_blk)), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert_eq!(srv_disabled.active_wt_sessions(), 0);
    assert!(!srv_disabled.is_wt_session_stream(1));

    // 2. feed_wt_capsule_data must reject non-WT Extended CONNECT streams (e.g. websocket).
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true).with_wt_max_sessions(2));
    let ws_blk = enc_headers(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")], 0);
    srv.feed_frame(&hdr_f(1, false, true, &ws_blk)).unwrap();
    assert!(srv.is_extended_connect_stream(1));
    assert!(!srv.is_wt_session_stream(1));
    let mut sess = WebTransportSession::new(H2Role::Server, WebTransportConfig::new());
    let mut cap = Vec::new();
    encode_wt_capsule(&WtCapsule::Datagram { payload: b"hi" }, &mut cap).unwrap();
    assert_eq!(srv.feed_wt_capsule_data(1, &mut sess, &cap, false, |_| {}), Err(H2Error::CapsuleError));
}

#[test]
fn wt_public_config_fields_clamped_on_construction() {
    use marbhttp_h2::webtransport::WT_MAX_STREAMS_LIMIT;
    use marbhttp_header_secure::varint::MAX_VARINT;

    let mut cfg = WebTransportConfig::new();
    cfg.initial_max_data = u64::MAX;
    cfg.initial_max_stream_data_bidi = u64::MAX;
    cfg.initial_max_stream_data_uni = u64::MAX;
    cfg.initial_max_streams_bidi = u64::MAX;
    cfg.initial_max_streams_uni = u64::MAX;
    cfg.peer_initial_max_data = u64::MAX;
    cfg.peer_initial_max_stream_data_bidi = u64::MAX;
    cfg.peer_initial_max_stream_data_uni = u64::MAX;
    cfg.peer_initial_max_streams_bidi = u64::MAX;
    cfg.peer_initial_max_streams_uni = u64::MAX;
    cfg.max_capsule_len = usize::MAX;
    cfg.max_datagram_len = usize::MAX;

    let sess = WebTransportSession::new(H2Role::Server, cfg);
    assert_eq!(sess.local_max_data(), MAX_VARINT);
    assert_eq!(sess.peer_max_data(), MAX_VARINT);
    assert_eq!(sess.local_max_streams(WebTransportStreamDir::Bidi), WT_MAX_STREAMS_LIMIT);
    assert_eq!(sess.local_max_streams(WebTransportStreamDir::Uni), WT_MAX_STREAMS_LIMIT);
    assert_eq!(sess.peer_max_streams(WebTransportStreamDir::Bidi), WT_MAX_STREAMS_LIMIT);
    assert_eq!(sess.peer_max_streams(WebTransportStreamDir::Uni), WT_MAX_STREAMS_LIMIT);
    assert_eq!(sess.config().initial_max_stream_data_bidi, MAX_VARINT);
    assert_eq!(sess.config().initial_max_stream_data_uni, MAX_VARINT);
    assert_eq!(sess.config().peer_initial_max_stream_data_bidi, MAX_VARINT);
    assert_eq!(sess.config().peer_initial_max_stream_data_uni, MAX_VARINT);
    assert_eq!(sess.config().max_capsule_len, MAX_VARINT as usize);
    assert_eq!(sess.config().max_datagram_len, MAX_VARINT as usize);
}

#[test]
fn wt_recv_closed_stream_credit_and_late_reset_edge_cases() {
    use marbhttp_header_secure::varint::MAX_VARINT;

    let cfg = WebTransportConfig::new().with_initial_max_data(4).with_initial_max_stream_data_bidi(16).with_initial_max_streams_bidi(8);
    let mut srv = WebTransportSession::new(H2Role::Server, cfg);

    // 1. Peer opens bidi stream 0 and exhausts the 4-byte session receive credit with FIN.
    srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"abcd", fin: true }).unwrap();
    assert_eq!(srv.session_recv_bytes(), 4);
    assert_eq!(srv.tracked_stream_count(), 1);

    // 2. Late Stream data on the receive-closed stream when session credit == 0 MUST return StreamClosed (not FlowControlError) and not mutate counters.
    assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"late", fin: false }), Err(H2Error::StreamClosed));
    assert_eq!(srv.session_recv_bytes(), 4);
    assert_eq!(srv.stream_recv_window(0), Some((4, 16)));

    // 3. grant_max_stream_data on a receive-closed half-open bidi stream MUST return StreamClosed without writing output.
    let mut out = Vec::new();
    assert_eq!(srv.grant_max_stream_data(0, 32, &mut out), Err(H2Error::StreamClosed));
    assert!(out.is_empty());

    // 4. Late ResetStream after FIN on still-tracked bidi stream is idempotent Ok(()), and ResetStream/StopSending with error_code > MAX_VARINT are rejected.
    assert_eq!(srv.on_capsule(&WtCapsule::ResetStream { stream_id: 0, error_code: MAX_VARINT + 1 }), Err(H2Error::CapsuleError));
    assert_eq!(srv.on_capsule(&WtCapsule::StopSending { stream_id: 0, error_code: MAX_VARINT + 1 }), Err(H2Error::CapsuleError));
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: 0, error_code: 42 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 1);

    // 5. Close send side -> stream 0 is reclaimed; subsequent late ResetStream is idempotent Ok(()) and does NOT resurrect or leak slots.
    srv.send_stream_capsule(0, b"ok", true, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: 0, error_code: 99 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);

    // 6. Local bidi stream fully closed and reclaimed: late ResetStream is idempotent Ok(()) without leaking.
    let local_bidi = srv.open_stream(WebTransportStreamDir::Bidi).unwrap();
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: local_bidi, error_code: 7 }).unwrap();
    srv.send_reset_stream_capsule(local_bidi, 8, &mut out).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
    srv.on_capsule(&WtCapsule::ResetStream { stream_id: local_bidi, error_code: 9 }).unwrap();
    assert_eq!(srv.tracked_stream_count(), 0);
}

#[test]
fn wt_send_stream_capsule_enforces_max_capsule_len() {
    let cfg = WebTransportConfig::new().with_max_capsule_len(8);
    let mut cli = WebTransportSession::new(H2Role::Client, cfg);
    let sid = cli.open_stream(WebTransportStreamDir::Bidi).unwrap(); // sid = 0 -> varint_len = 1
    let mut out = Vec::new();
    // 1 byte stream_id + 8 bytes data = 9 > max_capsule_len (8) -> CapsuleError, transactional (0 bytes written, 0 send bytes counted).
    assert_eq!(cli.send_stream_capsule(sid, b"12345678", false, &mut out), Err(H2Error::CapsuleError));
    assert!(out.is_empty());
    assert_eq!(cli.session_send_bytes(), 0);
    // 1 byte stream_id + 7 bytes data = 8 == max_capsule_len (8) -> succeeds.
    assert!(cli.send_stream_capsule(sid, b"1234567", true, &mut out).is_ok());
    assert_eq!(cli.session_send_bytes(), 7);
}

#[test]
fn h2c_upgrade_large_connection_header_strips_hop_by_hop_o_n() {
    let mut req = String::from("GET /large-conn HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nConnection: Upgrade, HTTP2-Settings");
    for i in 0..120 {
        req.push_str(&format!(", X-Hop-{i}"));
    }
    req.push_str("\r\n");
    for i in 0..120 {
        req.push_str(&format!("x-hop-{i}: drop-{i}\r\n"));
    }
    req.push_str("X-Keep-Me: alive\r\n\r\n");
    let sec = marbhttp_header_secure::SecureConfig::new().with_max_headers(256).with_max_head(16_384).with_max_value(4096);
    let cfg = H2Config::new().with_header_security(sec);
    let (conn, head, consumed) = H2Connection::from_h2c_upgrade(cfg, req.as_bytes()).unwrap();
    assert_eq!(consumed, req.len());
    let mut kept = Vec::new();
    for (n, v) in conn.header_scratch().iter() {
        kept.push((n.to_vec(), v.to_vec()));
    }
    assert!(kept.iter().any(|(n, v)| n == b"x-keep-me" && v == b"alive"));
    assert!(!kept.iter().any(|(n, _)| n.starts_with(b"x-hop-")));
    assert_eq!(head.header_count, 5); // 4 pseudos + x-keep-me
}
