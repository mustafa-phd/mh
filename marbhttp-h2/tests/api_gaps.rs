use marbhttp_h2::{
    encode_frame, parse_frame, verify_preface, ErrorCode, ErrorScope, FeedError, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, H2Framing, HpackEncoder, SecureError, Setting, SettingId,
    CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use std::error::Error;

fn enc_frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

fn enc_headers(headers: &[(&[u8], &[u8])], table_size: usize) -> Vec<u8> {
    let (mut enc, mut out) = (HpackEncoder::new(table_size), Vec::new());
    enc.encode_into(headers, &mut out);
    out
}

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
