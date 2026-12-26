#[path = "common/frame.rs"]
mod frame;
#[path = "common/headers.rs"]
mod headers;

use frame::enc_frame;
use headers::enc_headers;
use marbhttp_h2::{
    parse_frame, verify_preface, ErrorCode, ErrorScope, FeedError, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, H2Framing, SecureError, Setting, SettingId, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use std::error::Error;

#[test]
fn verify_preface_valid_incomplete_and_invalid() {
    assert_eq!(verify_preface(CLIENT_PREFACE), Ok(24));
    assert_eq!(verify_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nextra"), Ok(24));
    assert_eq!(verify_preface(&CLIENT_PREFACE[..10]), Err(H2Error::Incomplete));
    assert_eq!(verify_preface(b""), Err(H2Error::Incomplete));
    assert_eq!(verify_preface(b"GET / HTTP/1.1\r\n\r\n"), Err(H2Error::InvalidPreface));
    assert_eq!(verify_preface(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"), Err(H2Error::InvalidPreface));
}

#[test]
fn unknown_error_code_setting_id_h2framing_and_error_sources() {
    let unk_err = ErrorCode::from_u32(0x1234);
    assert_eq!((unk_err, unk_err.as_u32(), format!("{unk_err}")), (ErrorCode::Unknown(0x1234), 0x1234, "UNKNOWN(0x1234)".to_string()));

    let unk_set = SettingId::from_u16(0xBEEF);
    assert_eq!((unk_set, unk_set.as_u16()), (SettingId::Unknown(0xBEEF), 0xBEEF));
    assert_eq!(Setting { id: unk_set, value: u32::MAX }.validate(), Ok(()));

    let f: H2Framing = H2Framing::NoBody;
    assert_eq!(f, marbhttp_h2::Framing::NoBody);

    let sec_err = H2Error::HeaderSecurity(SecureError::MalformedHost);
    assert!(sec_err.source().is_some());
    assert!(H2Error::ProtocolError.source().is_none());

    let mut conn = H2Connection::new(H2Config::new());
    let fe: FeedError = conn.feed_frame_into(&[], &mut Vec::new()).unwrap_err();
    assert_eq!(format!("{fe}"), format!("{}", H2Error::Incomplete));
    assert_eq!(fe.source().map(ToString::to_string), Some(format!("{}", H2Error::Incomplete)));
}

#[test]
fn headers_vs_priority_self_dependency_error_scope_asymmetry() {
    let blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dep.test"), (b":path", b"/")], 0);
    // HEADERS with PRIORITY self-dependency -> connection-scoped ProtocolError.
    let mut hdr_wire = Vec::new();
    let plen = 5 + blk.len();
    FrameHeader { length: plen as u32, frame_type: FrameType::Headers, flags: 0x20 | 0x04, stream_id: 1 }.encode_into(&mut hdr_wire).unwrap();
    hdr_wire.extend_from_slice(&1u32.to_be_bytes());
    hdr_wire.push(15);
    hdr_wire.extend_from_slice(&blk);
    assert_eq!(parse_frame(&hdr_wire, MIN_MAX_FRAME_SIZE), Err(H2Error::ProtocolError));
    assert_eq!(H2Error::ProtocolError.scope(), ErrorScope::Connection);

    // PRIORITY frame with self-dependency -> stream-scoped StreamProtocolError.
    let mut prio_wire = Vec::new();
    FrameHeader { length: 5, frame_type: FrameType::Priority, flags: 0, stream_id: 1 }.encode_into(&mut prio_wire).unwrap();
    prio_wire.extend_from_slice(&1u32.to_be_bytes());
    prio_wire.push(15);
    assert_eq!(parse_frame(&prio_wire, MIN_MAX_FRAME_SIZE), Err(H2Error::StreamProtocolError));
    assert_eq!(H2Error::StreamProtocolError.scope(), ErrorScope::Stream);
}

#[test]
fn priority_update_push_frame_handling() {
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let wire = enc_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"u=2, i" });
    let (ev, n) = srv.feed_frame(&wire).unwrap();
    assert_eq!(n, wire.len());
    assert_eq!(ev, H2Event::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"u=2, i" });
    assert_eq!(ev.stream_id(), None);
}

#[test]
fn split_push_promise_with_continuation_hpack_sync() {
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut out = Vec::new();
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/")], true, &mut out).unwrap();
    let blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/pushed")], 4096);
    let (p1, p2) = blk.split_at(blk.len() / 2);

    let pp = enc_frame(&Frame::PushPromise { stream_id: sid, end_headers: false, promised_stream_id: 2, header_block: p1, pad_len: 0 });
    let cont = enc_frame(&Frame::Continuation { stream_id: sid, end_headers: true, header_block: p2 });
    assert_eq!(cli.feed_frame(&pp).unwrap().0, H2Event::ContinuationPending { stream_id: sid });
    let mut reply = Vec::new();
    let outcome = cli.feed_frame_into(&cont, &mut reply).unwrap();
    assert_eq!(outcome.event, H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: 2 });
    assert_eq!(parse_frame(&reply, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel });
}

#[test]
fn h2_capsule_aliases_seeded_scheduler_and_head_helpers() {
    use marbhttp_h2::{decode_capsule, encode_capsule, ByteSink, H2Capsule, H2CapsuleReader, PriorityScheduler, RequestHead, ResponseHead, SliceSink, StreamPriority};

    // Dual-stack H2Capsule / H2CapsuleReader aliases
    let cap: H2Capsule<'_> = H2Capsule::Datagram { payload: b"dgram" };
    let mut cbuf = [0u8; 32];
    let clen = encode_capsule(&cap, &mut SliceSink::new(&mut cbuf)).unwrap();
    let (decoded, consumed) = decode_capsule(&cbuf[..clen], 64).unwrap();
    assert_eq!((decoded, consumed), (cap, clen));
    let mut reader = H2CapsuleReader::new(64);
    let mut seen = Vec::new();
    reader.feed(&cbuf[..clen], |c| seen.push(c.payload().to_vec())).unwrap();
    assert_eq!(seen, vec![b"dgram".to_vec()]);

    // PriorityScheduler::with_seed
    let mut sched = PriorityScheduler::with_seed(0xA5A5_5A5A);
    sched.push(1, StreamPriority { urgency: 4, incremental: false });
    sched.push(3, StreamPriority { urgency: 1, incremental: true });
    assert!(!sched.is_empty());

    // H2Connection::with_seed + send_request_head / send_response_head into fixed SliceSink (zero sink allocs)
    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false), 0x1122_3344_5566_7788);
    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false), 0x8877_6655_4433_2211);

    let mut req_head = RequestHead::new(b"GET", b"/v1/ping").unwrap();
    req_head.headers_mut().insert(b"Host", b"ignored.example").unwrap();
    req_head.headers_mut().insert(b"X-Trace-Id", b"abc-123").unwrap();
    req_head.headers_mut().insert(b"accept", b"application/json").unwrap();

    let mut req_buf = [0u8; 512];
    let mut req_sink = SliceSink::new(&mut req_buf);
    let sid = cli.send_request_head(&req_head, b"https", Some(b"api.example.com"), true, &mut req_sink).unwrap();
    let req_len = req_sink.len();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = srv.feed_frame(&req_buf[..req_len]).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, end_stream, n), (sid, true, req_len));
    assert_eq!(head.authority(srv.header_scratch()), Some(b"api.example.com".as_slice()));
    let got_hdrs: Vec<_> = srv.header_scratch().iter().collect();
    assert!(got_hdrs.contains(&(b"x-trace-id".as_slice(), b"abc-123".as_slice())));
    assert!(got_hdrs.contains(&(b"accept".as_slice(), b"application/json".as_slice())));
    assert!(!got_hdrs.iter().any(|(k, _)| *k == b"host"));

    // Informational 103 + Final 200 ResponseHead via SliceSink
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
    assert_eq!(ih.status, 103);
    let (H2Event::Response { head: rh, end_stream, .. }, c2) = cli.feed_frame(&resp_buf[c1..resp_len]).unwrap() else { panic!("expected Response") };
    assert_eq!((rh.status, end_stream, c1 + c2), (200, true, resp_len));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"content-type" && v == b"text/plain"));
}

#[test]
fn api_symmetry_bytesink_and_seeded_constructors() {
    use marbhttp_h2::{
        decode_base64url_no_pad_into, decode_http2_settings_into, decode_int, encode_int, encode_int_into, ByteSink, H2Config, H2Connection, H2Error, H2PriorityScheduler, H2Role, SinkOverflow, SliceSink, StreamPriority,
        MIN_MAX_FRAME_SIZE,
    };

    // encode_int_into matches encode_int and enforces SliceSink capacity
    let mut vec_out = Vec::new();
    encode_int(1337, 5, 0x20, &mut vec_out);
    let mut buf = [0u8; 8];
    let mut sink = SliceSink::new(&mut buf);
    encode_int_into(1337, 5, 0x20, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), vec_out.as_slice());
    assert_eq!(decode_int(sink.as_slice(), 5).unwrap(), (1337, vec_out.len()));
    let mut tiny = [0u8; 1];
    assert_eq!(encode_int_into(1337, 5, 0x20, &mut SliceSink::new(&mut tiny)), Err(SinkOverflow));

    // decode_base64url_no_pad_into: SliceSink fast path, rollback on overflow/invalid, and custom ByteSink fallback
    let mut b64_buf = [0u8; 16];
    let mut b64_sink = SliceSink::new(&mut b64_buf);
    b64_sink.try_extend_from_slice(b"pre:").unwrap();
    let n = decode_base64url_no_pad_into(b"aGVsbG8", &mut b64_sink).unwrap();
    assert_eq!((n, b64_sink.as_slice()), (5, b"pre:hello".as_slice()));
    assert_eq!(decode_base64url_no_pad_into(b"!!!!", &mut b64_sink), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(b64_sink.as_slice(), b"pre:hello");
    let mut small = [0u8; 4];
    let mut small_sink = SliceSink::new(&mut small);
    assert_eq!(decode_base64url_no_pad_into(b"aGVsbG8", &mut small_sink), Err(H2Error::BufferTooSmall));
    assert!(small_sink.is_empty());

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
    assert_eq!(decode_base64url_no_pad_into(b"aGVsbG8", &mut custom).unwrap(), 5);
    assert_eq!(custom.0.as_slice(), b"hello");

    // decode_http2_settings_into: valid + overflow rollback
    let mut sbuf = [0u8; 16];
    let mut ssink = SliceSink::new(&mut sbuf);
    ssink.try_push(0xAA).unwrap();
    let sn = decode_http2_settings_into(b"AAMAAABk", MIN_MAX_FRAME_SIZE, &mut ssink).unwrap();
    assert_eq!((sn, &ssink.as_slice()[..1], &ssink.as_slice()[1..]), (6, [0xAA].as_slice(), &[0, 3, 0, 0, 0, 100][..]));
    let mut stiny = [0u8; 4];
    let mut stiny_sink = SliceSink::new(&mut stiny);
    assert_eq!(decode_http2_settings_into(b"AAMAAABk", MIN_MAX_FRAME_SIZE, &mut stiny_sink), Err(H2Error::BufferTooSmall));
    assert!(stiny_sink.is_empty());

    // H2PriorityScheduler alias & seeded constructors
    let mut sched = H2PriorityScheduler::with_seed(0xCAFE_BABE);
    sched.push(1, StreamPriority { urgency: 2, incremental: false });
    assert!(!sched.is_empty());

    let cli = H2Connection::with_role_and_seed(H2Config::new(), H2Role::Client, 0x1234_5678);
    assert_eq!(cli.role(), H2Role::Client);
    let upgrade_req = b"GET /seeded HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let (conn, head, consumed) = H2Connection::from_h2c_upgrade_with_seed(H2Config::new(), upgrade_req, 0x9988_7766).unwrap();
    assert_eq!((consumed, head.path(conn.header_scratch())), (upgrade_req.len(), Some(b"/seeded".as_slice())));
}
