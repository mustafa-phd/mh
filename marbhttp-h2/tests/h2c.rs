//! Consolidated `h2c` upgrade, `HTTP2-Settings`, and root-target boundary regression tests.

#[path = "common/b64.rs"]
mod b64;
mod common;

use b64::b64url_no_pad;
use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{
    decode_http2_settings, encode_settings, parse_frame, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, H2RequestHead, H2Role, RequestMethod, Setting, SettingId, SliceSink, StreamPriority, StreamState,
};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn encode_settings_b64(pairs: &[(u16, u32)]) -> String {
    let mut raw = Vec::with_capacity(pairs.len() * 6);
    for &(id, val) in pairs {
        raw.extend_from_slice(&id.to_be_bytes());
        raw.extend_from_slice(&val.to_be_bytes());
    }
    String::from_utf8(b64url_no_pad(&raw)).unwrap()
}

fn upg_req(method: &str, target: &str, host: &str, settings_b64: &str, extra_headers: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n{extra_headers}\r\n").into_bytes()
}

fn root_req(method: &str, host: &str, settings_b64: &str, extra: &str) -> Vec<u8> {
    upg_req(method, "/", host, settings_b64, extra)
}

fn upg_ok(cfg: H2Config, raw: &[u8]) -> (H2Connection, H2RequestHead, usize) {
    H2Connection::from_h2c_upgrade(cfg, raw).unwrap()
}

fn upg_err(cfg: H2Config, raw: &[u8]) -> H2Error {
    H2Connection::from_h2c_upgrade(cfg, raw).unwrap_err()
}

#[test]
fn static_table_single_rodata_buffer_and_fused_h2c_settings() {
    let (base, total) = (marbhttp_h2::STATIC_TABLE[0].0.as_ptr() as usize, marbhttp_h2::STATIC_TABLE.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>());
    assert_eq!(total, 684);
    for &(k, v) in &marbhttp_h2::STATIC_TABLE {
        assert!((k.as_ptr() as usize).wrapping_sub(base) + k.len() <= total);
        if !v.is_empty() {
            assert!((v.as_ptr() as usize).wrapping_sub(base) + v.len() <= total);
        }
    }
    let raw_mid = b"GET /resume HTTP/1.1\r\nHost: ex.com\r\nX-A: 1\r\nX-B: 2\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nX-Drop: gone\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\n";
    let (conn, head, consumed) = upg_ok(H2Config::new(), raw_mid);
    assert_eq!(
        (consumed, head.path.map(|s| s.as_slice(conn.header_scratch().buffer())), conn.header_scratch().get(4), conn.header_scratch().get(5), conn.header_scratch().len()),
        (raw_mid.len(), Some(b"/resume".as_slice()), Some((b"x-a".as_slice(), b"1".as_slice())), Some((b"x-b".as_slice(), b"2".as_slice())), 6)
    );
    let raw_post = b"GET /post HTTP/1.1\r\nHost: ex.com\r\nX-Keep: ok\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAEAAAgA\r\n\r\n";
    let (conn2, _, consumed2) = upg_ok(H2Config::new(), raw_post);
    assert_eq!((consumed2, conn2.remote_header_table_size(), conn2.header_scratch().get(4)), (raw_post.len(), 2048, Some((b"x-keep".as_slice(), b"ok".as_slice()))));
    let (mut out, mut dec_buf) = (b"pre".to_vec(), Vec::new());
    assert_eq!(encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 10 }, Setting { id: SettingId::EnablePush, value: 2 }], &mut out), Err(H2Error::ProtocolError));
    assert_eq!(out, b"pre");
    assert_eq!(decode_http2_settings(b"AAMAAABkAAIAAAAC", 16_384, &mut dec_buf), Err(H2Error::ProtocolError));
    assert!(dec_buf.is_empty());
}

#[test]
fn h2c_head_method_and_local_settings_ack_state() {
    let head_upg = upg_req("HEAD", "/status", "api.example.com", "AAMAAABkAAQCAAAAAAIAAAAA", "");
    let (mut srv, head, consumed) = upg_ok(H2Config::new(), &head_upg);
    let mut out = Vec::new();
    srv.send_response(1, &[(b":status", b"200"), (b"content-length", b"4096")], true, &mut out).unwrap();
    assert_eq!((consumed, head.request_method(srv.header_scratch()), srv.stream_state(1)), (head_upg.len(), RequestMethod::Head, StreamState::Closed));

    let (mut sender, mut peer, mut f1, mut f2, mut f3, ack) =
        (H2Connection::new(H2Config::new().with_initial_window_size(65_535)), H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new(), Vec::new(), enc_frame(&Frame::Settings { ack: true, payload: &[] }));
    sender.send_local_settings(&mut f1).unwrap();
    sender.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 131_072 }], &mut f2).unwrap();
    assert_eq!((sender.send_local_settings(&mut f3).unwrap(), parse_frame(&f3, 16_384).unwrap(), sender.pending_settings_acks()), (9, (Frame::Settings { ack: false, payload: &[] }, 9), 3));
    for frame in [&f1, &f2, &f3] {
        assert_eq!((peer.feed_frame(frame).unwrap().0, sender.feed_frame(&ack).unwrap().0), (H2Event::Settings { ack: false }, H2Event::Settings { ack: true }));
    }
    assert_eq!((sender.pending_settings_acks(), peer.remote_initial_window_size(), sender.config().initial_window_size), (0, 131_072, 131_072));

    let mut timed = H2Connection::new(H2Config::new().with_settings_ack_timeout_us(5_000));
    timed.record_activity(2_000);
    assert_eq!(timed.next_timeout_us(), None);
    out.clear();
    timed.send_local_settings(&mut out).unwrap();
    assert_eq!(timed.next_timeout_us(), Some(7_000));
    timed.feed_frame(&ack).unwrap();
    assert_eq!(timed.next_timeout_us(), None);
    out.clear();
    timed.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
    assert_eq!((timed.next_timeout_us(), timed.poll_timers(7_000, &mut out)), (Some(7_000), Err(H2Error::SettingsTimeout)));

    let mut bdp = H2Connection::new(
        H2Config::new().with_require_preface(false).with_initial_connection_window_size(1_048_576).with_initial_window_size(65_535).with_bdp_auto_tune_stream_window(true).with_settings_ack_timeout_us(5_000),
    );
    bdp.feed_frame(&hdr_f(1, false, true, &enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.example"), (b":path", b"/upload")], 0))).unwrap();
    out.clear();
    bdp.send_bdp_ping(10_000, *b"BDPPROBE", &mut out).unwrap();
    let chunk = vec![b'x'; 16_000];
    for _ in 0..4 {
        bdp.feed_frame(&enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: &chunk, pad_len: 0 })).unwrap();
    }
    out.clear();
    assert!(bdp.on_bdp_ping_ack(*b"BDPPROBE", 20_000, 1_048_576, &mut out).unwrap().is_some());
    assert_eq!((bdp.pending_settings_acks(), bdp.next_timeout_us()), (1, Some(25_000)));
}

#[test]
fn h2c_upgrade_accepts_and_strips_custom_hop_by_hop_headers() {
    let raw = b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-Before-Conn: drop-me\r\nConnection: Upgrade, X-Before-Conn, X-After-Conn, Priority, X-Absent\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-After-Conn: drop-me-too\r\nPriority: u=1, i\r\nTE: trailers\r\nX-Keep: yes\r\n\r\n";
    let (conn, head, consumed) = upg_ok(H2Config::new(), raw);
    assert_eq!((consumed, head.method(conn.header_scratch()), head.authority(conn.header_scratch()), conn.stream_priority(1)), (raw.len(), b"GET".as_slice(), Some(&b"api.example.com"[..]), StreamPriority::DEFAULT));
    let names: Vec<&[u8]> = conn.header_scratch().iter().map(|(n, _)| n).collect();
    assert!(names.contains(&&b"te"[..]) && names.contains(&&b"x-keep"[..]) && !names.contains(&&b"x-before-conn"[..]) && !names.contains(&&b"x-after-conn"[..]) && !names.contains(&&b"priority"[..]));
    for bad_token in ["Host", "Content-Length", "Transfer-Encoding"] {
        let req = format!("GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, {bad_token}\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(upg_err(H2Config::new(), req.as_bytes()), H2Error::HeaderSecurity(SecureError::ConnectionListsFramingHeader));
    }
}

#[test]
fn frame_type_lut_single_parse_feed_into_and_h2c_max_target_zero_parity() {
    for b in 0u8..=255 {
        assert_eq!(FrameType::from_u8(b).as_u8(), b);
    }
    assert_eq!((FrameType::from_u8(0x0), FrameType::from_u8(0x11), FrameType::from_u8(0xfe)), (FrameType::Data, FrameType::PriorityUpdatePush, FrameType::Unknown(0xfe)));

    let (mut conn, mut settings) = (H2Connection::new(H2Config::new().with_require_preface(false)), Vec::new());
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut settings).unwrap();
    let err = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut [0u8; 4])).unwrap_err();
    assert_eq!((err.error, err.consumed, err.written), (H2Error::BufferTooSmall, 0, 0));
    let out = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut [0u8; 16])).unwrap();
    assert_eq!((out.consumed, out.written), (settings.len(), 9));

    let cfg = H2Config::new().with_header_security(SecureConfig::new().with_max_target(0));
    let fast_req = root_req("GET", "example.com", "AAMAAABk", "");
    let slow_req = root_req("OPTIONS", "example.com", "AAMAAABk", "");
    assert_eq!((upg_err(cfg, &fast_req), upg_err(cfg, &slow_req)), (H2Error::HeaderSecurity(SecureError::TargetTooLarge), H2Error::HeaderSecurity(SecureError::TargetTooLarge)));
    assert_eq!(upg_ok(H2Config::new(), &fast_req).0.next_writable_stream(), Some(1));
}

#[test]
fn h2c_root_target_max_target_and_max_headers_boundaries() {
    let base_req = root_req("GET", "a.b", "AAMAAABk", "");
    let del_req = root_req("DELETE", "a.b", "AAMAAABk", "");
    let req_one_extra = root_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n");
    let req_2b = upg_req("GET", "/a", "a.b", "AAMAAABk", "");
    let req_hop = b"GET / HTTP/1.1\r\nHost: a.b\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: bye\r\n\r\n";

    let cfg_t1 = H2Config::new().with_header_security(SecureConfig::new().with_max_target(1));
    for req in [&base_req[..], &del_req[..]] {
        assert!(H2Connection::from_h2c_upgrade(cfg_t1, req).is_ok());
    }
    assert_eq!(upg_err(cfg_t1, &req_2b), H2Error::HeaderSecurity(SecureError::TargetTooLarge));

    for (req, ok_lim) in [(&base_req[..], 4usize), (&del_req[..], 4), (&req_one_extra[..], 5), (&req_hop[..], 5)] {
        assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_header_security(SecureConfig::new().with_max_headers(ok_lim)), req).is_ok());
        assert_eq!(upg_err(H2Config::new().with_header_security(SecureConfig::new().with_max_headers(ok_lim - 1)), req), H2Error::HeaderSecurity(SecureError::TooLarge));
    }
}

#[test]
fn h2c_root_target_header_list_size_and_field_limits() {
    let base_req = root_req("GET", "a.b", "AAMAAABk", "");
    let del_req = root_req("DELETE", "a.b", "AAMAAABk", "");
    let req_one_extra = root_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n");
    let req_te = root_req("GET", "a.b", "AAMAAABk", "TE: trailers\r\n");
    for (req, exact_size) in [(&base_req[..], 168usize), (&del_req[..], 171), (&req_one_extra[..], 206), (&req_te[..], 210)] {
        assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(exact_size), req).is_ok());
        assert_eq!(upg_err(H2Config::new().with_max_header_list_size(exact_size - 1), req), H2Error::HeaderListTooLarge);
    }

    for method in ["GET", "DELETE"] {
        let req = root_req(method, "a.b", "AAMAAABk", "");
        for sec in [SecureConfig::new().with_max_head(req.len() - 1), SecureConfig::new().with_max_name(13), SecureConfig::new().with_max_value(22)] {
            assert_eq!(upg_err(H2Config::new().with_header_security(sec), &req), H2Error::HeaderSecurity(SecureError::TooLarge));
        }
    }

    let req_us = root_req("GET", "a.b", "AAMAAABk", "X_Custom: 1\r\n");
    assert_eq!(upg_err(H2Config::new(), &req_us), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_header_security(SecureConfig::new().with_strict_no_underscores(false)), &req_us).is_ok());
    assert_eq!(upg_err(H2Config::new().with_header_security(SecureConfig::new().with_max_headers(4)), &req_te), H2Error::HeaderSecurity(SecureError::TooLarge));
}

#[test]
fn h2c_root_target_http2_settings_invalid_and_oversized_boundaries() {
    let (conn_empty, head_empty, _) = upg_ok(H2Config::new(), &root_req("GET", "ex.com", "", ""));
    assert_eq!((head_empty.path(conn_empty.header_scratch()), conn_empty.remote_max_concurrent_streams()), (Some(b"/".as_slice()), None));

    for bad in ["AAMAAAB=", "AAM+AABk", "AAM/AABk", "AAM!AABk", "A", "AAAAA"] {
        assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", bad, "")), H2Error::InvalidH2cUpgrade);
    }
    for bad_len in ["AAA", "AAAA", "AAAAAA", "AAAAAAA"] {
        assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", bad_len, "")), H2Error::FrameSizeError);
    }
    assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", "AAMAAABk", "HTTP2-Settings: AAMAAABk\r\n")), H2Error::InvalidH2cUpgrade);

    let s64 = encode_settings_b64(&vec![(0x3u16, 100u32); 64]);
    let s65 = encode_settings_b64(&vec![(0x3u16, 100u32); 65]);
    assert_eq!(upg_ok(H2Config::new(), &root_req("GET", "ex.com", &s64, "")).0.remote_max_concurrent_streams(), Some(100));
    assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", &s65, "")), H2Error::ControlFrameLimitExceeded);

    for (id, val, expected) in [
        (SettingId::EnablePush, 2u32, H2Error::ProtocolError),
        (SettingId::InitialWindowSize, 0x8000_0000, H2Error::FlowControlError),
        (SettingId::MaxFrameSize, 16_383, H2Error::ProtocolError),
        (SettingId::MaxFrameSize, 16_777_216, H2Error::ProtocolError),
    ] {
        assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", &encode_settings_b64(&[(id.as_u16(), val)]), "")), expected);
    }
}

#[test]
fn h2c_root_target_method_preservation_and_role_gating() {
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        let req = root_req(method, "api.example.test", "AAMAAABk", "");
        let (conn, head, consumed) = upg_ok(H2Config::new(), &req);
        let expected_rm = if method == "HEAD" { RequestMethod::Head } else { RequestMethod::Other };
        assert_eq!(
            (consumed, head.method(conn.header_scratch()), head.path(conn.header_scratch()), head.request_method(conn.header_scratch()), conn.stream_state(1)),
            (req.len(), method.as_bytes(), Some(b"/".as_slice()), expected_rm, StreamState::HalfClosedRemote)
        );
    }
    let (conn_star, head_star, _) = upg_ok(H2Config::new(), &upg_req("OPTIONS", "*", "api.example.test", "AAMAAABk", ""));
    assert_eq!((head_star.method(conn_star.header_scratch()), head_star.path(conn_star.header_scratch())), (b"OPTIONS".as_slice(), Some(b"*".as_slice())));

    let (conn_cl0, head_cl0, _) = upg_ok(H2Config::new(), &root_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 0\r\n"));
    assert_eq!((head_cl0.method(conn_cl0.header_scratch()), head_cl0.content_length), (b"POST".as_slice(), Some(0)));
    assert_eq!(upg_err(H2Config::new(), &root_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 5\r\n")), H2Error::InvalidH2cUpgrade);
    assert_eq!(upg_err(H2Config::new(), &upg_req("CONNECT", "tunnel.example.test:443", "tunnel.example.test:443", "AAMAAABk", "")), H2Error::InvalidH2cUpgrade);

    let valid_req = root_req("GET", "api.example.test", "AAMAAABk", "");
    for (cfg, exp) in [
        (H2Config::new().with_allow_h2c_upgrade(false), H2Error::H2cUpgradeDisabled),
        (H2Config::new().with_role(H2Role::Client), H2Error::ProtocolError),
        (H2Config::new().with_max_concurrent_streams(0), H2Error::MaxConcurrentStreamsExceeded),
    ] {
        assert_eq!(upg_err(cfg, &valid_req), exp);
    }
}

#[test]
fn h2c_root_target_malformed_upgrade_headers_and_scheme_rules() {
    let invalid_h2c: &[(&[u8], H2Error)] = &[
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c, h2\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.0\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nTransfer-Encoding: chunked\r\n\r\n", H2Error::InvalidH2cUpgrade),
        (b"GET / HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::HeaderSecurity(SecureError::MissingHost)),
        (b"GET / HTTP/1.1\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::HeaderSecurity(SecureError::BareLineEnding)),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\n", H2Error::Incomplete),
        (b"GET https://secure.example/ HTTP/1.1\r\nHost: secure.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", H2Error::InvalidH2cUpgrade),
    ];
    for &(raw, expected) in invalid_h2c {
        assert_eq!(upg_err(H2Config::new(), raw), expected);
    }
    assert_eq!(upg_err(H2Config::new(), &root_req("GET", "bad host", "AAMAAABk", "")), H2Error::HeaderSecurity(SecureError::MalformedHost));
    assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", "AAMAAABk", "Host: ex.com\r\n")), H2Error::HeaderSecurity(SecureError::DuplicateHost));

    let multi_upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings, Upgrade\r\nUpgrade: websocket, h2c\r\nHTTP2-Settings: AAMAAABk\r\nTE: gzip\r\nTE: Trailers\r\n\r\n";
    let (conn_m, head_m, _) = upg_ok(H2Config::new(), multi_upg);
    let te_vals: Vec<&[u8]> = conn_m.header_scratch().iter().filter(|(n, _)| *n == b"te").map(|(_, v)| v).collect();
    assert_eq!((head_m.scheme(conn_m.header_scratch()), te_vals), (Some(b"http".as_slice()), vec![b"trailers".as_slice()]));

    let (conn_443, head_443, _) = upg_ok(H2Config::new(), &root_req("GET", "secure.example:443", "AAMAAABk", ""));
    assert_eq!(head_443.scheme(conn_443.header_scratch()), Some(b"http".as_slice()));
    let (conn_abs, head_abs, _) = upg_ok(H2Config::new(), &upg_req("GET", "http://plain.example/", "plain.example", "AAMAAABk", ""));
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"http".as_slice()), Some(b"/".as_slice())));
}

#[test]
fn h2c_cleartext_scheme_spoofing_rejected_and_prevalidation() {
    for (target, host) in [("HTTPS://secure.example/secret", "secure.example"), ("Https://secure.example:443/", "secure.example:443")] {
        assert_eq!(upg_err(H2Config::new(), &upg_req("GET", target, host, "AAMAAABk", "")), H2Error::InvalidH2cUpgrade);
    }
    assert_eq!(upg_err(H2Config::new(), &upg_req("GET", "ftp://files.example/a", "files.example", "AAMAAABk", "")), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));

    for host in ["secure.example:443", "[::1]:443"] {
        let (conn, head, _) = upg_ok(H2Config::new(), &root_req("GET", host, "AAMAAABk", ""));
        assert_eq!((head.scheme(conn.header_scratch()), head.authority(conn.header_scratch())), (Some(b"http".as_slice()), Some(host.as_bytes())));
    }
    let (conn_up, head_up, _) = upg_ok(H2Config::new(), &upg_req("GET", "HTTP://plain.example/api?v=1", "plain.example", "AAMAAABk", ""));
    assert_eq!((head_up.scheme(conn_up.header_scratch()), head_up.path(conn_up.header_scratch())), (Some(b"http".as_slice()), Some(b"/api?v=1".as_slice())));
    assert_eq!(upg_err(H2Config::new(), &root_req("GET", "ex.com", "!!!invalid!!!", "")), H2Error::InvalidH2cUpgrade);
}

#[test]
fn h2c_upgrade_into_reuses_connection_cleans_on_error_and_handles_hops_and_spill() {
    let mut conn = H2Connection::new(H2Config::new());
    let ext_settings = encode_settings_b64(&[(SettingId::MaxConcurrentStreams.as_u16(), 42), (0xF001, 77)]);
    let req1 = root_req("GET", "one.example", &ext_settings, "Priority: u=1, i\r\nX-First: alpha\r\n");
    let (h1, n1) = conn.from_h2c_upgrade_into(H2Config::new(), &req1).unwrap();
    assert_eq!((n1, h1.authority(conn.header_scratch()), h1.path(conn.header_scratch())), (req1.len(), Some(b"one.example".as_slice()), Some(b"/".as_slice())));
    assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.next_writable_stream()), (1, 1, Some(1)));
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001), conn.stream_priority(1)), (Some(42), Some(77), StreamPriority::new(1, true)));

    let req2 = upg_req("HEAD", "/v2/status", "two.example", "AAMAAABk", "X-Second: beta\r\n");
    let (h2, n2) = conn.from_h2c_upgrade_into(H2Config::new(), &req2).unwrap();
    assert_eq!(
        (n2, h2.method(conn.header_scratch()), h2.authority(conn.header_scratch()), h2.path(conn.header_scratch())),
        (req2.len(), b"HEAD".as_slice(), Some(b"two.example".as_slice()), Some(b"/v2/status".as_slice()))
    );
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001), conn.stream_priority(1)), (Some(100), None, StreamPriority::DEFAULT));
    assert!(conn.header_scratch().iter().all(|(k, _)| k != b"x-first") && conn.header_scratch().iter().any(|(k, v)| k == b"x-second" && v == b"beta"));

    let spoof = upg_req("GET", "https://spoof.example/", "spoof.example", "AAMAAABk", "");
    let bad_set = root_req("GET", "bad.example", "!!!bad!!!", "X-Leak: should-clear\r\n");
    for (cfg, bad_req, expected) in [
        (H2Config::new().with_allow_h2c_upgrade(false), req2.as_slice(), H2Error::H2cUpgradeDisabled),
        (H2Config::new().with_role(H2Role::Client), req2.as_slice(), H2Error::ProtocolError),
        (H2Config::new().with_max_concurrent_streams(0), req2.as_slice(), H2Error::MaxConcurrentStreamsExceeded),
        (H2Config::new(), spoof.as_slice(), H2Error::InvalidH2cUpgrade),
        (H2Config::new(), bad_set.as_slice(), H2Error::InvalidH2cUpgrade),
    ] {
        assert!(conn.from_h2c_upgrade_into(H2Config::new(), &req1).is_ok());
        assert_eq!(conn.from_h2c_upgrade_into(cfg, bad_req).unwrap_err(), expected);
        assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.header_scratch().len(), conn.next_writable_stream(), conn.remote_extension_setting(0xF001)), (0, 0, 0, None, None));
    }

    let hop_req = b"GET /hop HTTP/1.1\r\nHost: hop.example\r\nConnection: Upgrade, HTTP2-Settings, X-Drop, Priority\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: secret\r\nPriority: u=0, i\r\nTE: trailers\r\nX-Keep: ok\r\n\r\n";
    let (h_hop, _) = conn.from_h2c_upgrade_into(H2Config::new(), hop_req).unwrap();
    assert_eq!((h_hop.path(conn.header_scratch()), conn.stream_priority(1)), (Some(b"/hop".as_slice()), StreamPriority::DEFAULT));
    assert!(conn.header_scratch().iter().all(|(k, _)| k != b"x-drop" && k != b"priority"));
    assert!(conn.header_scratch().iter().any(|(k, v)| k == b"te" && v == b"trailers") && conn.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"ok"));

    let big_extra: String = (0..26).map(|i| format!("X-Spill-{i:02}: {i:024}\r\n")).collect();
    let spill_req = root_req("GET", "spill.example", "AAMAAABk", &big_extra);
    let (c_new, h_new, n_new) = upg_ok(H2Config::new(), &spill_req);
    let (h_into, n_into) = conn.from_h2c_upgrade_into(H2Config::new(), &spill_req).unwrap();
    assert_eq!((n_new, n_into, h_new.header_count, h_into.header_count), (spill_req.len(), spill_req.len(), 30, 30));
    assert_eq!(c_new.header_scratch().iter().collect::<Vec<_>>(), conn.header_scratch().iter().collect::<Vec<_>>());

    let (h_after, _) = conn.from_h2c_upgrade_into(H2Config::new(), &req2).unwrap();
    assert_eq!((h_after.header_count, h_after.path(conn.header_scratch())), (5, Some(b"/v2/status".as_slice())));
}

#[test]
fn h2c_upgrade_into_preserves_explicit_hash_seed() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
    let req = root_req("GET", "seed.example", "AAMAAABk", "");
    let bad_req = upg_req("GET", "https://bad.example/", "bad.example", "AAMAAABk", "");

    let (mut c1, mut c2) = (H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678), H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678));
    assert_eq!(c1.from_h2c_upgrade_into(cfg, &bad_req), Err(H2Error::InvalidH2cUpgrade));
    c1.from_h2c_upgrade_into(cfg, &req).unwrap();
    c2.from_h2c_upgrade_into(cfg, &req).unwrap();
    c1.record_activity(1_000_000);
    c2.record_activity(1_000_000);
    assert_eq!(c1.next_timeout_us().unwrap(), c2.next_timeout_us().unwrap());

    let distinct: std::collections::BTreeSet<u64> = [1u64, 2, 3, 4, 5, 0xDEAD_BEEF, 0xCAFE_BABE_1234_5678]
        .into_iter()
        .map(|seed| {
            let mut c = H2Connection::with_seed(cfg, seed);
            c.from_h2c_upgrade_into(cfg, &req).unwrap();
            c.record_activity(1_000_000);
            c.next_timeout_us().unwrap()
        })
        .collect();
    assert!(distinct.len() >= 4);
}

#[test]
fn h2c_upgrade_spill_with_many_connection_hop_tokens_and_seeded_filter() {
    let mut raw = String::from("GET /spill-hops HTTP/1.1\r\nHost: hops.example\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nConnection: Upgrade, HTTP2-Settings");
    for i in 0..12 {
        raw.push_str(&format!(", X-Hop-{i:02}"));
    }
    raw.push_str("\r\n");
    for i in 0..12 {
        raw.push_str(&format!("X-Hop-{i:02}: drop-me-{i:02}\r\n"));
    }
    for i in 0..20 {
        raw.push_str(&format!("X-Keep-{i:02}: keep-val-{i:02}-0123456789abcdef\r\n"));
    }
    raw.push_str("TE: trailers\r\nPriority: u=2, i\r\n\r\n");
    assert!(raw.len() > 512);

    let (c1, h1, n1) = upg_ok(H2Config::new(), raw.as_bytes());
    let mut c2 = H2Connection::with_seed(H2Config::new(), 0x5555_AAAA_1111_2222);
    let (h2, n2) = c2.from_h2c_upgrade_into(H2Config::new(), raw.as_bytes()).unwrap();
    assert_eq!((n1, n2, h1.header_count, h2.header_count), (raw.len(), raw.len(), 26, 26));
    assert_eq!(c1.header_scratch().iter().collect::<Vec<_>>(), c2.header_scratch().iter().collect::<Vec<_>>());
    assert_eq!((c1.stream_priority(1), c2.stream_priority(1)), (StreamPriority::new(2, true), StreamPriority::new(2, true)));
    assert!(c1.header_scratch().iter().all(|(k, _)| !k.starts_with(b"x-hop-")));
    assert!(c1.header_scratch().iter().any(|(k, v)| k == b"te" && v == b"trailers"));
    assert!(c1.header_scratch().iter().any(|(k, v)| k == b"x-keep-19" && v == b"keep-val-19-0123456789abcdef"));
}
