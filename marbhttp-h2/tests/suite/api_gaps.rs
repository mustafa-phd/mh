use super::common::{assert_sink_too_small, cli, cont_f, enc_headers, get4, pf, pp_f, prio_upd_f, srv, upg_req};
use marbhttp_h2::{
    decode_base64url_no_pad_into, decode_capsule, decode_http2_settings_into, decode_int, encode_capsule, encode_int, encode_int_into, parse_frame, verify_preface, ByteSink, ErrorCode, ErrorScope, FeedError, Frame,
    FrameHeader, FrameType, H2Capsule, H2CapsuleReader, H2Config, H2Connection, H2Error, H2Event, H2Framing, H2PriorityScheduler, H2Role, PriorityScheduler, RequestHead, ResponseHead, SecureError, Setting, SettingId,
    SinkOverflow, SliceSink, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use std::error::Error;

#[test]
fn verify_preface_valid_incomplete_and_invalid() {
    for (inp, exp) in [
        (CLIENT_PREFACE.as_slice(), Ok(24)),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nextra", Ok(24)),
        (&CLIENT_PREFACE[..10], Err(H2Error::Incomplete)),
        (b"", Err(H2Error::Incomplete)),
        (b"GET / HTTP/1.1\r\n\r\n", Err(H2Error::InvalidPreface)),
        (b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n", Err(H2Error::InvalidPreface)),
    ] {
        assert_eq!(verify_preface(inp), exp);
    }
}

#[test]
fn unknown_error_code_setting_id_h2framing_and_error_sources() {
    let unk_err = ErrorCode::from_u32(0x1234);
    assert_eq!((unk_err, unk_err.as_u32(), format!("{unk_err}")), (ErrorCode::Unknown(0x1234), 0x1234, "UNKNOWN(0x1234)".to_string()));
    let unk_set = SettingId::from_u16(0xBEEF);
    assert_eq!((unk_set, unk_set.as_u16(), Setting { id: unk_set, value: u32::MAX }.validate()), (SettingId::Unknown(0xBEEF), 0xBEEF, Ok(())));
    assert_eq!(H2Framing::NoBody, marbhttp_h2::Framing::NoBody);
    assert!(H2Error::HeaderSecurity(SecureError::MalformedHost).source().is_some() && H2Error::ProtocolError.source().is_none());

    let fe: FeedError = H2Connection::new(H2Config::new()).feed_frame_into(&[], &mut Vec::new()).unwrap_err();
    assert_eq!((format!("{fe}"), fe.source().map(ToString::to_string)), (format!("{}", H2Error::Incomplete), Some(format!("{}", H2Error::Incomplete))));
}

#[test]
fn headers_vs_priority_self_dependency_error_scope_asymmetry() {
    let blk = enc_headers(&get4(b"dep.test", b"/"), 0);
    for (frame_type, flags, tail, err, scope) in
        [(FrameType::Headers, 0x24u8, blk.as_slice(), H2Error::ProtocolError, ErrorScope::Connection), (FrameType::Priority, 0, &[], H2Error::StreamProtocolError, ErrorScope::Stream)]
    {
        let mut wire = Vec::new();
        FrameHeader { length: (5 + tail.len()) as u32, frame_type, flags, stream_id: 1 }.encode_into(&mut wire).unwrap();
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.push(15);
        wire.extend_from_slice(tail);
        assert_eq!((parse_frame(&wire, MIN_MAX_FRAME_SIZE), err.scope()), (Err(err), scope));
    }
}

#[test]
fn priority_update_push_frame_handling() {
    let mut srv = srv();
    let wire = prio_upd_f(true, 2, b"u=2, i");
    let (ev, n) = srv.feed_frame(&wire).unwrap();
    assert_eq!((n, ev, ev.stream_id()), (wire.len(), H2Event::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"u=2, i" }, None));
}

#[test]
fn split_push_promise_with_continuation_hpack_sync() {
    let (mut cli, mut out, mut reply) = (cli(), Vec::new(), Vec::new());
    let sid = cli.send_request(&get4(b"push.test", b"/"), true, &mut out).unwrap();
    let blk = enc_headers(&get4(b"push.test", b"/pushed"), 4096);
    let (p1, p2) = blk.split_at(blk.len() / 2);
    assert_eq!(cli.feed_frame(&pp_f(sid, false, 2, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: sid });
    let f2 = cont_f(sid, true, p2);
    let outcome = cli.feed_frame_into(&f2, &mut reply).unwrap();
    assert_eq!((outcome.event, pf(&reply).0), (H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: 2 }, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel }));
}

#[test]
fn h2_capsule_aliases_seeded_scheduler_and_head_helpers() {
    let cap: H2Capsule<'_> = H2Capsule::Datagram { payload: b"dgram" };
    let mut cbuf = [0u8; 32];
    let clen = encode_capsule(&cap, &mut SliceSink::new(&mut cbuf)).unwrap();
    assert_eq!(decode_capsule(&cbuf[..clen], 64).unwrap(), (cap, clen));
    let (mut reader, mut seen) = (H2CapsuleReader::new(64), Vec::new());
    reader.feed(&cbuf[..clen], |c| seen.push(c.payload().to_vec())).unwrap();
    assert_eq!(seen, vec![b"dgram".to_vec()]);

    let mut sched = PriorityScheduler::with_seed(0xA5A5_5A5A);
    sched.push(1, StreamPriority::new(4, false));
    sched.push(3, StreamPriority::new(1, true));
    assert!(!sched.is_empty());

    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false), 0x1122_3344_5566_7788);
    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false), 0x8877_6655_4433_2211);
    let mut req_head = RequestHead::new(b"GET", b"/v1/ping").unwrap();
    for (k, v) in [(b"Host".as_slice(), b"ignored.example".as_slice()), (b"X-Trace-Id", b"abc-123"), (b"accept", b"application/json")] {
        req_head.headers_mut().insert(k, v).unwrap();
    }
    let mut req_buf = [0u8; 512];
    let mut req_sink = SliceSink::new(&mut req_buf);
    let sid = cli.send_request_head(&req_head, b"https", Some(b"api.example.com"), true, &mut req_sink).unwrap();
    let req_len = req_sink.len();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = srv.feed_frame(&req_buf[..req_len]).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, end_stream, n, head.authority(srv.header_scratch())), (sid, true, req_len, Some(b"api.example.com".as_slice())));
    let got_hdrs: Vec<_> = srv.header_scratch().iter().collect();
    assert!(got_hdrs.contains(&(b"x-trace-id".as_slice(), b"abc-123".as_slice())) && got_hdrs.contains(&(b"accept".as_slice(), b"application/json".as_slice())) && !got_hdrs.iter().any(|(k, _)| *k == b"host"));

    let mut info_head = ResponseHead::new(103).unwrap();
    info_head.headers_mut().insert(b"Link", b"</app.js>; rel=preload").unwrap();
    let mut resp_head = ResponseHead::new(200).unwrap();
    resp_head.headers_mut().insert(b"Content-Type", b"text/plain").unwrap();
    let mut resp_buf = [0u8; 512];
    let mut resp_sink = SliceSink::new(&mut resp_buf);
    let n1 = srv.send_response_head(sid, &info_head, false, &mut resp_sink).unwrap();
    let n2 = srv.send_response_head(sid, &resp_head, true, &mut resp_sink).unwrap();
    let resp_len = resp_sink.len();
    assert_eq!(n1 + n2, resp_len);
    let (H2Event::InformationalResponse { head: ih, .. }, c1) = cli.feed_frame(&resp_buf[..resp_len]).unwrap() else { panic!("expected InformationalResponse") };
    let (H2Event::Response { head: rh, end_stream, .. }, c2) = cli.feed_frame(&resp_buf[c1..resp_len]).unwrap() else { panic!("expected Response") };
    assert_eq!((ih.status, rh.status, end_stream, c1 + c2), (103, 200, true, resp_len));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"content-type" && v == b"text/plain"));
}

#[test]
fn api_symmetry_bytesink_and_seeded_constructors() {
    let mut vec_out = Vec::new();
    encode_int(1337, 5, 0x20, &mut vec_out);
    let mut buf = [0u8; 8];
    let mut sink = SliceSink::new(&mut buf);
    encode_int_into(1337, 5, 0x20, &mut sink).unwrap();
    assert_eq!((sink.as_slice(), decode_int(sink.as_slice(), 5).unwrap()), (vec_out.as_slice(), (1337, vec_out.len())));
    assert_eq!(encode_int_into(1337, 5, 0x20, &mut SliceSink::new(&mut [0u8; 1])), Err(SinkOverflow));

    let mut b64_buf = [0u8; 16];
    let mut b64_sink = SliceSink::new(&mut b64_buf);
    b64_sink.try_extend_from_slice(b"pre:").unwrap();
    assert_eq!((decode_base64url_no_pad_into(b"aGVsbG8", &mut b64_sink).unwrap(), b64_sink.as_slice()), (5, b"pre:hello".as_slice()));
    assert_eq!((decode_base64url_no_pad_into(b"!!!!", &mut b64_sink), b64_sink.as_slice()), (Err(H2Error::InvalidH2cUpgrade), b"pre:hello".as_slice()));
    assert_sink_too_small(4, |s| decode_base64url_no_pad_into(b"aGVsbG8", s));

    struct NoClaimSink(Vec<u8>);
    impl ByteSink for NoClaimSink {
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
            self.0.push(byte);
            Ok(())
        }
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
        fn len(&self) -> usize {
            self.0.len()
        }
        fn truncate(&mut self, len: usize) {
            self.0.truncate(len);
        }
    }
    let mut custom = NoClaimSink(Vec::new());
    assert_eq!((decode_base64url_no_pad_into(b"aGVsbG8", &mut custom).unwrap(), custom.0.as_slice()), (5, b"hello".as_slice()));

    let mut sbuf = [0u8; 16];
    let mut ssink = SliceSink::new(&mut sbuf);
    ssink.try_push(0xAA).unwrap();
    let sn = decode_http2_settings_into(b"AAMAAABk", MIN_MAX_FRAME_SIZE, &mut ssink).unwrap();
    assert_eq!((sn, &ssink.as_slice()[..1], &ssink.as_slice()[1..]), (6, [0xAA].as_slice(), &[0, 3, 0, 0, 0, 100][..]));
    assert_sink_too_small(4, |s| decode_http2_settings_into(b"AAMAAABk", MIN_MAX_FRAME_SIZE, s));

    let mut sched = H2PriorityScheduler::with_seed(0xCAFE_BABE);
    sched.push(1, StreamPriority::new(2, false));
    assert!(!sched.is_empty());
    assert_eq!(H2Connection::with_role_and_seed(H2Config::new(), H2Role::Client, 0x1234_5678).role(), H2Role::Client);
    let upgrade_req = upg_req("GET", "/seeded", "example.com", "AAMAAABk", "");
    let (conn, head, consumed) = H2Connection::from_h2c_upgrade_with_seed(H2Config::new(), &upgrade_req, 0x9988_7766).unwrap();
    assert_eq!((consumed, head.path(conn.header_scratch())), (upgrade_req.len(), Some(b"/seeded".as_slice())));
}

#[test]
fn typed_standard_connect_via_send_request_head() {
    let (mut cli, mut srv, mut wire) = (cli(), srv(), Vec::new());

    // 1. Explicit authority takes precedence over Host; :scheme and :path omitted; Host skipped
    let mut req1 = RequestHead::new(b"CONNECT", b"ignored.example:443").unwrap();
    req1.headers_mut().insert(b"Host", b"host-ignored.example:443").unwrap();
    req1.headers_mut().insert(b"X-Proxy-Tag", b"tag-1").unwrap();
    let sid1 = cli.send_request_head(&req1, b"https", Some(b"proxy.example:443"), false, &mut wire).unwrap();
    let H2Event::RequestHeaders { stream_id, head, end_stream: false } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected RequestHeaders") };
    assert_eq!(
        (stream_id, head.method(srv.header_scratch()), head.authority(srv.header_scratch()), head.scheme(srv.header_scratch()), head.path(srv.header_scratch())),
        (sid1, b"CONNECT".as_slice(), Some(b"proxy.example:443".as_slice()), None, None)
    );
    assert!(!srv.header_scratch().iter().any(|(k, _)| k == b"host") && srv.header_scratch().iter().any(|(k, v)| k == b"x-proxy-tag" && v == b"tag-1"));

    // 2. Fallback to Host header when authority is None
    wire.clear();
    let mut req2 = RequestHead::new(b"CONNECT", b"target-ignored.example:443").unwrap();
    req2.headers_mut().insert(b"Host", b"host-auth.example:8443").unwrap();
    let sid2 = cli.send_request_head(&req2, b"https", None, false, &mut wire).unwrap();
    let H2Event::RequestHeaders { head: h2, .. } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected RequestHeaders") };
    assert_eq!((sid2, h2.authority(srv.header_scratch()), h2.scheme(srv.header_scratch()), h2.path(srv.header_scratch())), (3, Some(b"host-auth.example:8443".as_slice()), None, None));

    // 3. Fallback to head.target() when both authority and Host are absent
    wire.clear();
    let req3 = RequestHead::new(b"CONNECT", b"target-auth.example:443").unwrap();
    let sid3 = cli.send_request_head(&req3, b"https", None, false, &mut wire).unwrap();
    let H2Event::RequestHeaders { head: h3, .. } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected RequestHeaders") };
    assert_eq!((sid3, h3.authority(srv.header_scratch()), h3.scheme(srv.header_scratch()), h3.path(srv.header_scratch())), (5, Some(b"target-auth.example:443".as_slice()), None, None));

    // 4. Rejections: missing port, content-length on CONNECT, and server-role call
    wire.clear();
    let bad_port = RequestHead::new(b"CONNECT", b"ok.example:443").unwrap();
    assert_eq!((cli.send_request_head(&bad_port, b"https", Some(b"no-port.example"), false, &mut wire), wire.is_empty()), (Err(H2Error::HeaderSecurity(SecureError::MalformedHost)), true));

    let mut bad_cl = RequestHead::new(b"CONNECT", b"cl.example:443").unwrap();
    bad_cl.headers_mut().insert(b"content-length", b"0").unwrap();
    assert_eq!((cli.send_request_head(&bad_cl, b"https", None, false, &mut wire), wire.is_empty()), (Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)), true));

    assert_eq!((srv.send_request_head(&req3, b"https", None, false, &mut wire), wire.is_empty()), (Err(H2Error::ProtocolError), true));
}

#[test]
fn typed_extended_connect_head_and_capsule_roundtrip() {
    use marbhttp_h2::{Capsule, HeaderMap, CAPSULE_TYPE_DATAGRAM};

    let (mut cli_no_ext, mut wire) = (cli(), Vec::new());
    let mut hdrs = HeaderMap::new();
    hdrs.append_sensitive(b"Authorization", b"Bearer masque-secret").unwrap();
    hdrs.insert(b"Capsule-Protocol", b"?1").unwrap();

    // Transactional rejection before peer advertises SETTINGS_ENABLE_CONNECT_PROTOCOL=1
    assert_eq!(
        (cli_no_ext.send_extended_connect_head(b"connect-udp", (b"https", b"masque.example", b"/.well-known/masque/udp/192.0.2.1/443/"), &hdrs, false, &mut wire), wire.is_empty(), cli_no_ext.active_stream_count()),
        (Err(H2Error::ProtocolError), true, 0)
    );

    // Enable RFC 8441 on server and advertise settings to client
    let (mut srv, mut cli) = (H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), cli());
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    wire.clear();

    // Server role rejected
    assert_eq!((srv.send_extended_connect_head(b"connect-udp", (b"https", b"masque.example", b"/wt"), &hdrs, false, &mut wire), wire.is_empty()), (Err(H2Error::ProtocolError), true));

    // SliceSink overflow rollback
    assert_sink_too_small(8, |s| cli.send_extended_connect_head(b"connect-udp", (b"https", b"masque.example", b"/.well-known/masque/udp/192.0.2.1/443/"), &hdrs, false, s).map(|_| 0));
    assert_eq!(cli.active_stream_count(), 0);

    // Full extended CONNECT + NeverIndexed preservation + Capsule roundtrip
    let sid = cli.send_extended_connect_head(b"connect-udp", (b"https", b"masque.example", b"/.well-known/masque/udp/192.0.2.1/443/"), &hdrs, false, &mut wire).unwrap();
    assert_eq!((sid, cli.is_extended_connect_stream(sid)), (1, true));
    let H2Event::RequestHeaders { stream_id, head, end_stream: false } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected RequestHeaders") };
    assert_eq!(
        (stream_id, srv.is_extended_connect_stream(sid), head.method(srv.header_scratch()), head.protocol(srv.header_scratch()), head.scheme(srv.header_scratch()), head.authority(srv.header_scratch())),
        (sid, true, b"CONNECT".as_slice(), Some(b"connect-udp".as_slice()), Some(b"https".as_slice()), Some(b"masque.example".as_slice()))
    );
    let auth_idx = srv.header_scratch().iter().position(|(k, v)| k == b"authorization" && v == b"Bearer masque-secret").expect("authorization header");
    assert!(srv.header_scratch().is_never_indexed(auth_idx));

    wire.clear();
    srv.send_response(sid, &[(b":status", b"200")], false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();

    wire.clear();
    cli.send_capsule(sid, &Capsule::Datagram { payload: b"ext-connect-dgram" }, false, &mut wire).unwrap();
    let H2Event::Data { stream_id: 1, data, end_stream: false } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected Data") };
    let mut caps = Vec::new();
    srv.feed_capsule_data(sid, data, false, |ev, _| {
        if let H2Event::Capsule { capsule, .. } = ev {
            caps.push((capsule.capsule_type(), capsule.payload().to_vec()));
        }
    })
    .unwrap();
    assert_eq!(caps, vec![(CAPSULE_TYPE_DATAGRAM, b"ext-connect-dgram".to_vec())]);
}
