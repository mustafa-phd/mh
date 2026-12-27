//! Consolidated `h2c` upgrade, `HTTP2-Settings`, and root-target boundary regression tests.

#[path = "common/b64.rs"]
mod b64;
mod common;

use b64::b64url_no_pad;
use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{decode_http2_settings, encode_settings, parse_frame, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, H2Role, RequestMethod, Setting, SettingId, SliceSink, StreamPriority, StreamState};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn encode_settings_b64(pairs: &[(u16, u32)]) -> String {
    let mut raw = Vec::with_capacity(pairs.len() * 6);
    for &(id, val) in pairs {
        raw.extend_from_slice(&id.to_be_bytes());
        raw.extend_from_slice(&val.to_be_bytes());
    }
    String::from_utf8(b64url_no_pad(&raw)).unwrap()
}

fn root_upgrade_req(method: &str, host: &str, settings_b64: &str, extra_headers: &str) -> Vec<u8> {
    format!("{method} / HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n{extra_headers}\r\n").into_bytes()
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
    let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), raw_mid).unwrap();
    assert_eq!(
        (consumed, head.path.map(|s| s.as_slice(conn.header_scratch().buffer())), conn.header_scratch().get(4), conn.header_scratch().get(5), conn.header_scratch().len()),
        (raw_mid.len(), Some(b"/resume".as_slice()), Some((b"x-a".as_slice(), b"1".as_slice())), Some((b"x-b".as_slice(), b"2".as_slice())), 6)
    );
    let raw_post = b"GET /post HTTP/1.1\r\nHost: ex.com\r\nX-Keep: ok\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAEAAAgA\r\n\r\n";
    let (conn2, _, consumed2) = H2Connection::from_h2c_upgrade(H2Config::new(), raw_post).unwrap();
    assert_eq!((consumed2, conn2.remote_header_table_size(), conn2.header_scratch().get(4)), (raw_post.len(), 2048, Some((b"x-keep".as_slice(), b"ok".as_slice()))));
    let (mut out, mut dec_buf) = (b"pre".to_vec(), Vec::new());
    assert_eq!(encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 10 }, Setting { id: SettingId::EnablePush, value: 2 }], &mut out), Err(H2Error::ProtocolError));
    assert_eq!(out, b"pre");
    assert_eq!(decode_http2_settings(b"AAMAAABkAAIAAAAC", 16_384, &mut dec_buf), Err(H2Error::ProtocolError));
    assert!(dec_buf.is_empty());
}

#[test]
fn h2c_head_method_and_local_settings_ack_state() {
    let head_upg = b"HEAD /status HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
    let (mut srv, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), head_upg).unwrap();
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
    let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), raw).unwrap();
    assert_eq!((consumed, head.method(conn.header_scratch()), head.authority(conn.header_scratch()), conn.stream_priority(1)), (raw.len(), b"GET".as_slice(), Some(&b"api.example.com"[..]), StreamPriority::DEFAULT));
    let names: Vec<&[u8]> = conn.header_scratch().iter().map(|(n, _)| n).collect();
    assert!(names.contains(&&b"te"[..]) && names.contains(&&b"x-keep"[..]) && !names.contains(&&b"x-before-conn"[..]) && !names.contains(&&b"x-after-conn"[..]) && !names.contains(&&b"priority"[..]));
    for bad_token in [b"Host".as_slice(), b"Content-Length", b"Transfer-Encoding"] {
        let mut req = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, ".to_vec();
        req.extend_from_slice(bad_token);
        req.extend_from_slice(b"\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(
            H2Connection::from_h2c_upgrade(H2Config::new(), &req).unwrap_err(),
            H2Error::HeaderSecurity(SecureError::ConnectionListsFramingHeader),
            "expected rejection for Connection: {}",
            String::from_utf8_lossy(bad_token)
        );
    }
}

#[test]
fn frame_type_lut_single_parse_feed_into_and_h2c_max_target_zero_parity() {
    // Exhaustive FrameType u8 LUT roundtrip.
    for b in 0u8..=255 {
        assert_eq!(FrameType::from_u8(b).as_u8(), b);
    }
    assert_eq!(FrameType::from_u8(0x0), FrameType::Data);
    assert_eq!(FrameType::from_u8(0x11), FrameType::PriorityUpdatePush);
    assert_eq!(FrameType::from_u8(0xfe), FrameType::Unknown(0xfe));

    // feed_frame_into bounded SliceSink precheck parity.
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut settings).unwrap();
    let mut tiny = [0u8; 4];
    let err = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert_eq!((err.error, err.consumed, err.written), (H2Error::BufferTooSmall, 0, 0));
    let mut ok_buf = [0u8; 16];
    let out = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut ok_buf)).unwrap();
    assert_eq!((out.consumed, out.written), (settings.len(), 9));

    // from_h2c_upgrade with max_target == 0 must reject root path "/" on both fast & slow paths.
    let cfg = H2Config::new().with_header_security(SecureConfig::new().with_max_target(0));
    let fast_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let slow_req = b"OPTIONS / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(cfg, fast_req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TargetTooLarge));
    assert_eq!(H2Connection::from_h2c_upgrade(cfg, slow_req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TargetTooLarge));

    // Valid h2c upgrade must make stream 1 immediately visible to next_writable_stream() in O(1).
    let (h2c_conn, _, _) = H2Connection::from_h2c_upgrade(H2Config::new(), fast_req).unwrap();
    assert_eq!(h2c_conn.next_writable_stream(), Some(1));
}

#[test]
fn h2c_root_target_max_target_and_max_headers_boundaries() {
    let base_req = root_upgrade_req("GET", "a.b", "AAMAAABk", "");
    let cfg_t1 = H2Config::new().with_header_security(SecureConfig::new().with_max_target(1));
    assert!(H2Connection::from_h2c_upgrade(cfg_t1, &base_req).is_ok());
    assert!(H2Connection::from_h2c_upgrade(cfg_t1, &root_upgrade_req("DELETE", "a.b", "AAMAAABk", "")).is_ok());
    let req_2b = b"GET /a HTTP/1.1\r\nHost: a.b\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(cfg_t1, req_2b).unwrap_err(), H2Error::HeaderSecurity(SecureError::TargetTooLarge));

    let cfg_h4 = H2Config::new().with_header_security(SecureConfig::new().with_max_headers(4));
    let cfg_h3 = H2Config::new().with_header_security(SecureConfig::new().with_max_headers(3));
    assert!(H2Connection::from_h2c_upgrade(cfg_h4, &base_req).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(cfg_h3, &base_req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
    assert!(H2Connection::from_h2c_upgrade(cfg_h4, &root_upgrade_req("DELETE", "a.b", "AAMAAABk", "")).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(cfg_h3, &root_upgrade_req("DELETE", "a.b", "AAMAAABk", "")).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));

    let req_one_extra = root_upgrade_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n");
    let cfg_h5 = H2Config::new().with_header_security(SecureConfig::new().with_max_headers(5));
    assert!(H2Connection::from_h2c_upgrade(cfg_h5, &req_one_extra).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(cfg_h4, &req_one_extra).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));

    let req_hop = b"GET / HTTP/1.1\r\nHost: a.b\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: bye\r\n\r\n";
    assert!(H2Connection::from_h2c_upgrade(cfg_h5, req_hop).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(cfg_h4, req_hop).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
}

#[test]
fn h2c_root_target_header_list_size_and_field_limits() {
    let base_req = root_upgrade_req("GET", "a.b", "AAMAAABk", "");
    let req_one_extra = root_upgrade_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n");
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(168), &base_req).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(167), &base_req).unwrap_err(), H2Error::HeaderListTooLarge);

    let del_req = root_upgrade_req("DELETE", "a.b", "AAMAAABk", "");
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(171), &del_req).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(170), &del_req).unwrap_err(), H2Error::HeaderListTooLarge);
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(206), &req_one_extra).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(205), &req_one_extra).unwrap_err(), H2Error::HeaderListTooLarge);

    for method in ["GET", "DELETE"] {
        let req = root_upgrade_req(method, "a.b", "AAMAAABk", "");
        let cfg_head = H2Config::new().with_header_security(SecureConfig::new().with_max_head(req.len() - 1));
        assert_eq!(H2Connection::from_h2c_upgrade(cfg_head, &req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
        let cfg_name = H2Config::new().with_header_security(SecureConfig::new().with_max_name(13));
        assert_eq!(H2Connection::from_h2c_upgrade(cfg_name, &req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
        let cfg_val = H2Config::new().with_header_security(SecureConfig::new().with_max_value(22));
        assert_eq!(H2Connection::from_h2c_upgrade(cfg_val, &req).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
    }

    let req_us = root_upgrade_req("GET", "a.b", "AAMAAABk", "X_Custom: 1\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &req_us).unwrap_err(), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_header_security(SecureConfig::new().with_strict_no_underscores(false)), &req_us).is_ok());

    let req_te = root_upgrade_req("GET", "a.b", "AAMAAABk", "TE: trailers\r\n");
    assert!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(210), &req_te).is_ok());
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_header_list_size(209), &req_te).unwrap_err(), H2Error::HeaderListTooLarge);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_header_security(SecureConfig::new().with_max_headers(4)), &req_te).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
}

#[test]
fn h2c_root_target_http2_settings_invalid_and_oversized_boundaries() {
    // Empty HTTP2-Settings (0 settings = 0 bytes) is valid per RFC 7540 §3.2.1.
    let (conn_empty, head_empty, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", "", "")).unwrap();
    assert_eq!((head_empty.path(conn_empty.header_scratch()), conn_empty.remote_max_concurrent_streams()), (Some(b"/".as_slice()), None));

    // Invalid base64url characters (+, /, =, !, space) and invalid length (len % 4 == 1).
    for bad in ["AAMAAAB=", "AAM+AABk", "AAM/AABk", "AAM!AABk", "A", "AAAAA"] {
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", bad, "")).unwrap_err(), H2Error::InvalidH2cUpgrade, "expected InvalidH2cUpgrade for {bad}");
    }

    // Decoded length not a multiple of 6 bytes (e.g., 2, 3, 4, 5 bytes) -> FrameSizeError.
    for bad_len in ["AAA", "AAAA", "AAAAAA", "AAAAAAA"] {
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", bad_len, "")).unwrap_err(), H2Error::FrameSizeError, "expected FrameSizeError for {bad_len}");
    }

    // Duplicate HTTP2-Settings header rejected.
    let dup = root_upgrade_req("GET", "ex.com", "AAMAAABk", "HTTP2-Settings: AAMAAABk\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &dup).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // Exact 64-setting boundary (384 bytes) succeeds; 65 settings (390 bytes) fails with ControlFrameLimitExceeded.
    let s64 = encode_settings_b64(&vec![(0x3u16, 100u32); 64]);
    let s65 = encode_settings_b64(&vec![(0x3u16, 100u32); 65]);
    let (conn64, _, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &s64, "")).unwrap();
    assert_eq!(conn64.remote_max_concurrent_streams(), Some(100));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &s65, "")).unwrap_err(), H2Error::ControlFrameLimitExceeded);

    // Invalid setting values inside HTTP2-Settings payload.
    let bad_push = encode_settings_b64(&[(SettingId::EnablePush.as_u16(), 2)]);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &bad_push, "")).unwrap_err(), H2Error::ProtocolError);
    let bad_iws = encode_settings_b64(&[(SettingId::InitialWindowSize.as_u16(), 0x8000_0000)]);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &bad_iws, "")).unwrap_err(), H2Error::FlowControlError);
    let bad_mfs_lo = encode_settings_b64(&[(SettingId::MaxFrameSize.as_u16(), 16_383)]);
    let bad_mfs_hi = encode_settings_b64(&[(SettingId::MaxFrameSize.as_u16(), 16_777_216)]);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &bad_mfs_lo, "")).unwrap_err(), H2Error::ProtocolError);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", &bad_mfs_hi, "")).unwrap_err(), H2Error::ProtocolError);
}

#[test]
fn h2c_root_target_method_preservation_and_role_gating() {
    // Preserve standard and custom methods on root target "/".
    for (method, expected_rm) in [
        ("GET", RequestMethod::Other),
        ("HEAD", RequestMethod::Head),
        ("POST", RequestMethod::Other),
        ("PUT", RequestMethod::Other),
        ("DELETE", RequestMethod::Other),
        ("OPTIONS", RequestMethod::Other),
        ("PATCH", RequestMethod::Other),
    ] {
        let req = root_upgrade_req(method, "api.example.test", "AAMAAABk", "");
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), &req).unwrap();
        assert_eq!(consumed, req.len());
        assert_eq!(head.method(conn.header_scratch()), method.as_bytes());
        assert_eq!(head.path(conn.header_scratch()), Some(b"/".as_slice()));
        assert_eq!(head.request_method(conn.header_scratch()), expected_rm);
        assert_eq!(conn.stream_state(1), StreamState::HalfClosedRemote);
    }

    // OPTIONS * is preserved with :path = "*".
    let opt_star = b"OPTIONS * HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let (conn_star, head_star, _) = H2Connection::from_h2c_upgrade(H2Config::new(), opt_star).unwrap();
    assert_eq!((head_star.method(conn_star.header_scratch()), head_star.path(conn_star.header_scratch())), (b"OPTIONS".as_slice(), Some(b"*".as_slice())));

    // POST with Content-Length: 0 is accepted; non-zero Content-Length is rejected.
    let (conn_cl0, head_cl0, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 0\r\n")).unwrap();
    assert_eq!((head_cl0.method(conn_cl0.header_scratch()), head_cl0.content_length), (b"POST".as_slice(), Some(0)));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 5\r\n")).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // CONNECT cannot upgrade via h2c.
    let connect_req = b"CONNECT tunnel.example.test:443 HTTP/1.1\r\nHost: tunnel.example.test:443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), connect_req).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // Config gating: allow_h2c_upgrade = false, Client role, and max_concurrent_streams = 0.
    let valid_req = root_upgrade_req("GET", "api.example.test", "AAMAAABk", "");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_allow_h2c_upgrade(false), &valid_req).unwrap_err(), H2Error::H2cUpgradeDisabled);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_role(H2Role::Client), &valid_req).unwrap_err(), H2Error::ProtocolError);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_max_concurrent_streams(0), &valid_req).unwrap_err(), H2Error::MaxConcurrentStreamsExceeded);
}

#[test]
fn h2c_root_target_malformed_upgrade_headers_and_scheme_rules() {
    // Missing Upgrade, forbidden Upgrade: h2, missing Connection tokens, missing HTTP2-Settings, HTTP/1.0, chunked TE.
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
    ];
    for &(raw, expected) in invalid_h2c {
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), raw).unwrap_err(), expected, "expected {expected:?} for {}", String::from_utf8_lossy(raw));
    }

    // Malformed host, duplicate host, bare LF, and incomplete request.
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "bad host", "AAMAAABk", "")).unwrap_err(), H2Error::HeaderSecurity(SecureError::MalformedHost));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", "AAMAAABk", "Host: ex.com\r\n")).unwrap_err(), H2Error::HeaderSecurity(SecureError::DuplicateHost));
    assert_eq!(
        H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n").unwrap_err(),
        H2Error::HeaderSecurity(SecureError::BareLineEnding)
    );
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\n").unwrap_err(), H2Error::Incomplete);

    // Multi-token Upgrade with h2c (and no h2) succeeds; TE: gzip is stripped while TE: trailers is kept lowercase.
    let multi_upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings, Upgrade\r\nUpgrade: websocket, h2c\r\nHTTP2-Settings: AAMAAABk\r\nTE: gzip\r\nTE: Trailers\r\n\r\n";
    let (conn_m, head_m, _) = H2Connection::from_h2c_upgrade(H2Config::new(), multi_upg).unwrap();
    assert_eq!(head_m.scheme(conn_m.header_scratch()), Some(b"http".as_slice()));
    let te_vals: Vec<&[u8]> = conn_m.header_scratch().iter().filter(|(n, _)| *n == b"te").map(|(_, v)| v).collect();
    assert_eq!(te_vals, vec![b"trailers".as_slice()]);

    // RFC 7540 §3.2: cleartext h2c MUST always use `http` (even on :443) and reject `https://` absolute-form.
    let (conn_443, head_443, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "secure.example:443", "AAMAAABk", "")).unwrap();
    assert_eq!(head_443.scheme(conn_443.header_scratch()), Some(b"http".as_slice()));
    let abs_https = b"GET https://secure.example/ HTTP/1.1\r\nHost: secure.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), abs_https).unwrap_err(), H2Error::InvalidH2cUpgrade);
    let abs_http = b"GET http://plain.example/ HTTP/1.1\r\nHost: plain.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let (conn_abs, head_abs, _) = H2Connection::from_h2c_upgrade(H2Config::new(), abs_http).unwrap();
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"http".as_slice()), Some(b"/".as_slice())));
}

#[test]
fn h2c_cleartext_scheme_spoofing_rejected_and_prevalidation() {
    // RFC 7540 §3.2: mixed-case https:// MUST be rejected on cleartext h2c, and non-HTTP schemes fail target validation.
    for req in [
        b"GET HTTPS://secure.example/secret HTTP/1.1\r\nHost: secure.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".as_slice(),
        b"GET Https://secure.example:443/ HTTP/1.1\r\nHost: secure.example:443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n",
    ] {
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), req).unwrap_err(), H2Error::InvalidH2cUpgrade);
    }
    let ftp_req = b"GET ftp://files.example/a HTTP/1.1\r\nHost: files.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), ftp_req).unwrap_err(), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));

    // Cleartext :443 (both hostname and IPv6 literal) MUST still emit `:scheme = http`.
    for host in ["secure.example:443", "[::1]:443"] {
        let (conn, head, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", host, "AAMAAABk", "")).unwrap();
        assert_eq!(head.scheme(conn.header_scratch()), Some(b"http".as_slice()));
        assert_eq!(head.authority(conn.header_scratch()), Some(host.as_bytes()));
    }

    // Mixed-case HTTP:// absolute-form succeeds and normalizes `:scheme` to lowercase `http`.
    let abs_upper_http = b"GET HTTP://plain.example/api?v=1 HTTP/1.1\r\nHost: plain.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let (conn_up, head_up, _) = H2Connection::from_h2c_upgrade(H2Config::new(), abs_upper_http).unwrap();
    assert_eq!(head_up.scheme(conn_up.header_scratch()), Some(b"http".as_slice()));
    assert_eq!(head_up.path(conn_up.header_scratch()), Some(b"/api?v=1".as_slice()));

    // Invalid HTTP2-Settings payload rejected cleanly during pre-parse before allocating H2Connection.
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &root_upgrade_req("GET", "ex.com", "!!!invalid!!!", "")).unwrap_err(), H2Error::InvalidH2cUpgrade);
}

#[test]
fn h2c_upgrade_into_reuses_connection_cleans_on_error_and_handles_hops_and_spill() {
    let mut conn = H2Connection::new(H2Config::new());

    // 1. First pooled upgrade with extension setting + custom priority.
    let ext_settings = encode_settings_b64(&[(SettingId::MaxConcurrentStreams.as_u16(), 42), (0xF001, 77)]);
    let req1 = root_upgrade_req("GET", "one.example", &ext_settings, "Priority: u=1, i\r\nX-First: alpha\r\n");
    let (h1, n1) = conn.from_h2c_upgrade_into(H2Config::new(), &req1).unwrap();
    assert_eq!((n1, h1.authority(conn.header_scratch()), h1.path(conn.header_scratch())), (req1.len(), Some(b"one.example".as_slice()), Some(b"/".as_slice())));
    assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.next_writable_stream()), (1, 1, Some(1)));
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001)), (Some(42), Some(77)));
    assert_eq!(conn.stream_priority(1), marbhttp_h2::StreamPriority::new(1, true));

    // 2. Repeated pooled upgrade resets previous state (old headers, extension settings, priority).
    let req2 = b"HEAD /v2/status HTTP/1.1\r\nHost: two.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Second: beta\r\n\r\n";
    let (h2, n2) = conn.from_h2c_upgrade_into(H2Config::new(), req2).unwrap();
    assert_eq!(
        (n2, h2.method(conn.header_scratch()), h2.authority(conn.header_scratch()), h2.path(conn.header_scratch())),
        (req2.len(), b"HEAD".as_slice(), Some(b"two.example".as_slice()), Some(b"/v2/status".as_slice()))
    );
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001)), (Some(100), None));
    assert_eq!(conn.stream_priority(1), marbhttp_h2::StreamPriority::DEFAULT);
    assert!(conn.header_scratch().iter().all(|(k, _)| k != b"x-first"));
    assert!(conn.header_scratch().iter().any(|(k, v)| k == b"x-second" && v == b"beta"));

    // 3. Precheck and mid-parse errors leave `conn` cleanly reset (0 streams, empty scratch, no stale ext settings).
    for (cfg, bad_req, expected) in [
        (H2Config::new().with_allow_h2c_upgrade(false), req2.as_slice(), H2Error::H2cUpgradeDisabled),
        (H2Config::new().with_role(H2Role::Client), req2.as_slice(), H2Error::ProtocolError),
        (H2Config::new().with_max_concurrent_streams(0), req2.as_slice(), H2Error::MaxConcurrentStreamsExceeded),
        (H2Config::new(), b"GET https://spoof.example/ HTTP/1.1\r\nHost: spoof.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".as_slice(), H2Error::InvalidH2cUpgrade),
        (H2Config::new(), &root_upgrade_req("GET", "bad.example", "!!!bad!!!", "X-Leak: should-clear\r\n"), H2Error::InvalidH2cUpgrade),
    ] {
        // Seed live state before each error to verify cleanup.
        assert!(conn.from_h2c_upgrade_into(H2Config::new(), &req1).is_ok());
        assert_eq!(conn.from_h2c_upgrade_into(cfg, bad_req).unwrap_err(), expected);
        assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.header_scratch().len()), (0, 0, 0));
        assert_eq!((conn.next_writable_stream(), conn.remote_extension_setting(0xF001)), (None, None));
    }

    // 4. Custom Connection hop-by-hop stripping (including stripping `Priority`) + `TE: trailers` preservation.
    let hop_req = b"GET /hop HTTP/1.1\r\nHost: hop.example\r\nConnection: Upgrade, HTTP2-Settings, X-Drop, Priority\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: secret\r\nPriority: u=0, i\r\nTE: trailers\r\nX-Keep: ok\r\n\r\n";
    let (h_hop, _) = conn.from_h2c_upgrade_into(H2Config::new(), hop_req).unwrap();
    assert_eq!(h_hop.path(conn.header_scratch()), Some(b"/hop".as_slice()));
    assert_eq!(conn.stream_priority(1), marbhttp_h2::StreamPriority::DEFAULT);
    assert!(conn.header_scratch().iter().all(|(k, _)| k != b"x-drop" && k != b"priority"));
    assert!(conn.header_scratch().iter().any(|(k, v)| k == b"te" && v == b"trailers"));
    assert!(conn.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"ok"));

    // 5. Header spill (> 24 headers and > 512 B buffer) via both `from_h2c_upgrade` and `from_h2c_upgrade_into`.
    let mut big_extra = String::new();
    for i in 0..26 {
        big_extra.push_str(&format!("X-Spill-{i:02}: {:024}\r\n", i));
    }
    let spill_req = root_upgrade_req("GET", "spill.example", "AAMAAABk", &big_extra);
    let (c_new, h_new, n_new) = H2Connection::from_h2c_upgrade(H2Config::new(), &spill_req).unwrap();
    let (h_into, n_into) = conn.from_h2c_upgrade_into(H2Config::new(), &spill_req).unwrap();
    assert_eq!((n_new, n_into, h_new.header_count, h_into.header_count), (spill_req.len(), spill_req.len(), 30, 30));
    assert_eq!(c_new.header_scratch().iter().collect::<Vec<_>>(), conn.header_scratch().iter().collect::<Vec<_>>());

    // Subsequent small upgrade on the previously spilled `conn` succeeds cleanly.
    let (h_after, _) = conn.from_h2c_upgrade_into(H2Config::new(), req2).unwrap();
    assert_eq!((h_after.header_count, h_after.path(conn.header_scratch())), (5, Some(b"/v2/status".as_slice())));
}

#[test]
fn h2c_upgrade_into_preserves_explicit_hash_seed() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
    let req = root_upgrade_req("GET", "seed.example", "AAMAAABk", "");
    let bad_req = b"GET https://bad.example/ HTTP/1.1\r\nHost: bad.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";

    // Two connections with the same explicit seed must retain identical deterministic jitter
    // after both successful and failed `from_h2c_upgrade_into` resets.
    let mut c1 = H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678);
    let mut c2 = H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678);
    assert_eq!(c1.from_h2c_upgrade_into(cfg, bad_req), Err(H2Error::InvalidH2cUpgrade));
    c1.from_h2c_upgrade_into(cfg, &req).unwrap();
    c2.from_h2c_upgrade_into(cfg, &req).unwrap();
    c1.record_activity(1_000_000);
    c2.record_activity(1_000_000);
    let t1 = c1.next_timeout_us().unwrap();
    let t2 = c2.next_timeout_us().unwrap();
    assert_eq!(t1, t2, "from_h2c_upgrade_into must preserve explicit HashDoS seed");

    let mut distinct = std::collections::BTreeSet::new();
    for seed in [1u64, 2, 3, 4, 5, 0xDEAD_BEEF, 0xCAFE_BABE_1234_5678] {
        let mut c = H2Connection::with_seed(cfg, seed);
        c.from_h2c_upgrade_into(cfg, &req).unwrap();
        c.record_activity(1_000_000);
        distinct.insert(c.next_timeout_us().unwrap());
    }
    assert!(distinct.len() >= 4, "distinct explicit seeds must remain distinct after from_h2c_upgrade_into");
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
    assert!(raw.len() > 512, "expected spilled h2c upgrade request");

    let (c1, h1, n1) = H2Connection::from_h2c_upgrade(H2Config::new(), raw.as_bytes()).unwrap();
    let mut c2 = H2Connection::with_seed(H2Config::new(), 0x5555_AAAA_1111_2222);
    let (h2, n2) = c2.from_h2c_upgrade_into(H2Config::new(), raw.as_bytes()).unwrap();
    // 4 pseudos + 20 x-keep-* + te + priority = 26 headers (all 12 x-hop-* stripped).
    assert_eq!((n1, n2, h1.header_count, h2.header_count), (raw.len(), raw.len(), 26, 26));
    assert_eq!(c1.header_scratch().iter().collect::<Vec<_>>(), c2.header_scratch().iter().collect::<Vec<_>>());
    assert_eq!(c1.stream_priority(1), marbhttp_h2::StreamPriority::new(2, true));
    assert_eq!(c2.stream_priority(1), marbhttp_h2::StreamPriority::new(2, true));
    for (k, _) in c1.header_scratch().iter() {
        assert!(!k.starts_with(b"x-hop-"), "custom hop-by-hop header {k:?} was not stripped");
    }
    assert!(c1.header_scratch().iter().any(|(k, v)| k == b"te" && v == b"trailers"));
    assert!(c1.header_scratch().iter().any(|(k, v)| k == b"x-keep-19" && v == b"keep-val-19-0123456789abcdef"));
}
