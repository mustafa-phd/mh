//! Consolidated `h2c` upgrade, `HTTP2-Settings`, and root-target boundary regression tests.

use super::common::{
    assert_sink_too_small, b64url_no_pad, cli, cli_srv, data_f, enc_headers, encode_settings_b64, has_hdr, has_no_hdr, hdr_f, hdr_val, pf, post4, req_head, root_req, send_req_feed, send_req_head_feed, send_resp_feed,
    set_ack_f, set_f, srv, upg_err, upg_err_def, upg_ok_def, upg_req,
};
use marbhttp_h2::{
    decode_base64url_no_pad, decode_http2_settings, encode_base64url_no_pad, encode_base64url_no_pad_into, encode_config_http2_settings, encode_http2_settings, encode_settings, parse_frame, Frame, FrameType, H2Config,
    H2Connection, H2Error, H2Event, H2Role, RequestMethod, Setting, SettingId, SettingsIter, SliceSink, StreamPriority, StreamState, CLIENT_PREFACE,
};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn cfg_sec(sec: SecureConfig) -> H2Config {
    super::common::h2_cfg().with_header_security(sec)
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
    let (conn, head, consumed) = upg_ok_def(raw_mid);
    assert_eq!(
        (consumed, head.path.map(|s| s.as_slice(conn.header_scratch().buffer())), conn.header_scratch().get(4), conn.header_scratch().get(5), conn.header_scratch().len()),
        (raw_mid.len(), Some(b"/resume".as_slice()), Some((b"x-a".as_slice(), b"1".as_slice())), Some((b"x-b".as_slice(), b"2".as_slice())), 6)
    );
    let raw_post = b"GET /post HTTP/1.1\r\nHost: ex.com\r\nX-Keep: ok\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAEAAAgA\r\n\r\n";
    let (conn2, _, consumed2) = upg_ok_def(raw_post);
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
    let (mut srv, head, consumed) = upg_ok_def(&head_upg);
    let mut out = Vec::new();
    srv.send_response(1, &[(b":status", b"200"), (b"content-length", b"4096")], true, &mut out).unwrap();
    assert_eq!((consumed, head.request_method(srv.header_scratch()), srv.stream_state(1)), (head_upg.len(), RequestMethod::Head, StreamState::Closed));

    let (mut sender, mut peer, mut f1, mut f2, mut f3, ack) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(65_535)), cli(), Vec::new(), Vec::new(), Vec::new(), set_ack_f());
    sender.send_local_settings(&mut f1).unwrap();
    sender.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 131_072 }], &mut f2).unwrap();
    assert_eq!((sender.send_local_settings(&mut f3).unwrap(), parse_frame(&f3, 16_384).unwrap(), sender.pending_settings_acks()), (9, (Frame::Settings { ack: false, payload: &[] }, 9), 3));
    for frame in [&f1, &f2, &f3] {
        assert_eq!((peer.feed_frame(frame).unwrap().0, sender.feed_frame(&ack).unwrap().0), (H2Event::Settings { ack: false }, H2Event::Settings { ack: true }));
    }
    assert_eq!((sender.pending_settings_acks(), peer.remote_initial_window_size(), sender.config().initial_window_size), (0, 131_072, 131_072));

    let mut timed = super::common::srv_cfg(super::common::h2_cfg().with_settings_ack_timeout_us(5_000));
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

    let mut bdp =
        super::common::srv_cfg(super::common::h2_cfg().with_initial_connection_window_size(1_048_576).with_initial_window_size(65_535).with_bdp_auto_tune_stream_window(true).with_settings_ack_timeout_us(5_000));
    bdp.feed_frame(&hdr_f(1, false, true, &enc_headers(&post4(b"bdp.example", b"/upload"), 0))).unwrap();
    out.clear();
    bdp.send_bdp_ping(10_000, *b"BDPPROBE", &mut out).unwrap();
    let chunk = vec![b'x'; 16_000];
    for _ in 0..4 {
        bdp.feed_frame(&data_f(1, false, &chunk)).unwrap();
    }
    out.clear();
    assert!(bdp.on_bdp_ping_ack(*b"BDPPROBE", 20_000, 1_048_576, &mut out).unwrap().is_some());
    assert_eq!((bdp.pending_settings_acks(), bdp.next_timeout_us()), (1, Some(25_000)));
}

#[test]
fn h2c_upgrade_accepts_and_strips_custom_hop_by_hop_headers() {
    let raw = concat!(
        "GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-Before-Conn: drop-me\r\n",
        "Connection: Upgrade, X-Before-Conn, X-After-Conn, Priority, X-Absent\r\n",
        "Connection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\n",
        "X-After-Conn: drop-me-too\r\nPriority: u=1, i\r\nTE: trailers\r\nX-Keep: yes\r\n\r\n",
    )
    .as_bytes();
    let (conn, head, consumed) = upg_ok_def(raw);
    assert_eq!((consumed, head.method(conn.header_scratch()), head.authority(conn.header_scratch()), conn.stream_priority(1)), (raw.len(), b"GET".as_slice(), Some(&b"api.example.com"[..]), StreamPriority::DEFAULT));
    let sc = conn.header_scratch();
    assert!(has_hdr(sc, b"te", b"trailers") && has_hdr(sc, b"x-keep", b"yes") && has_no_hdr(sc, b"x-before-conn") && has_no_hdr(sc, b"x-after-conn") && has_no_hdr(sc, b"priority"));
    for bad_token in ["Host", "Content-Length", "Transfer-Encoding"] {
        let req = format!("GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, {bad_token}\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(upg_err_def(req.as_bytes()), H2Error::HeaderSecurity(SecureError::ConnectionListsFramingHeader));
    }
}

#[test]
fn frame_type_lut_single_parse_feed_into_and_h2c_max_target_zero_parity() {
    for b in 0u8..=255 {
        assert_eq!(FrameType::from_u8(b).as_u8(), b);
    }
    assert_eq!((FrameType::from_u8(0x0), FrameType::from_u8(0x11), FrameType::from_u8(0xfe)), (FrameType::Data, FrameType::PriorityUpdatePush, FrameType::Unknown(0xfe)));

    let (mut conn, settings) = (srv(), set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }]));
    let err = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut [0u8; 4])).unwrap_err();
    assert_eq!((err.error, err.consumed, err.written), (H2Error::BufferTooSmall, 0, 0));
    let out = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut [0u8; 16])).unwrap();
    assert_eq!((out.consumed, out.written), (settings.len(), 9));

    let cfg = cfg_sec(SecureConfig::new().with_max_target(0));
    let (fast_req, slow_req) = (root_req("GET", "example.com", "AAMAAABk", ""), root_req("OPTIONS", "example.com", "AAMAAABk", ""));
    assert_eq!((upg_err(cfg, &fast_req), upg_err(cfg, &slow_req)), (H2Error::HeaderSecurity(SecureError::TargetTooLarge), H2Error::HeaderSecurity(SecureError::TargetTooLarge)));
    assert_eq!(upg_ok_def(&fast_req).0.next_writable_stream(), Some(1));
}

#[test]
fn h2c_root_target_max_target_and_max_headers_boundaries() {
    let (base_req, del_req, req_one_extra, req_2b) =
        (root_req("GET", "a.b", "AAMAAABk", ""), root_req("DELETE", "a.b", "AAMAAABk", ""), root_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n"), upg_req("GET", "/a", "a.b", "AAMAAABk", ""));
    let req_hop = b"GET / HTTP/1.1\r\nHost: a.b\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: bye\r\n\r\n";

    let cfg_t1 = cfg_sec(SecureConfig::new().with_max_target(1));
    for req in [&base_req[..], &del_req[..]] {
        assert!(H2Connection::from_h2c_upgrade(cfg_t1, req).is_ok());
    }
    assert_eq!(upg_err(cfg_t1, &req_2b), H2Error::HeaderSecurity(SecureError::TargetTooLarge));

    for (req, ok_lim) in [(&base_req[..], 4usize), (&del_req[..], 4), (&req_one_extra[..], 5), (&req_hop[..], 5)] {
        assert!(H2Connection::from_h2c_upgrade(cfg_sec(SecureConfig::new().with_max_headers(ok_lim)), req).is_ok());
        assert_eq!(upg_err(cfg_sec(SecureConfig::new().with_max_headers(ok_lim - 1)), req), H2Error::HeaderSecurity(SecureError::TooLarge));
    }
}

#[test]
fn h2c_root_target_header_list_size_and_field_limits() {
    let (base_req, del_req, req_one_extra, req_te) =
        (root_req("GET", "a.b", "AAMAAABk", ""), root_req("DELETE", "a.b", "AAMAAABk", ""), root_req("GET", "a.b", "AAMAAABk", "X-One: 1\r\n"), root_req("GET", "a.b", "AAMAAABk", "TE: trailers\r\n"));
    for (req, exact_size) in [(&base_req[..], 168usize), (&del_req[..], 171), (&req_one_extra[..], 206), (&req_te[..], 210)] {
        assert!(H2Connection::from_h2c_upgrade(super::common::h2_cfg().with_max_header_list_size(exact_size), req).is_ok());
        assert_eq!(upg_err(super::common::h2_cfg().with_max_header_list_size(exact_size - 1), req), H2Error::HeaderListTooLarge);
    }

    for method in ["GET", "DELETE"] {
        let req = root_req(method, "a.b", "AAMAAABk", "");
        for sec in [SecureConfig::new().with_max_head(req.len() - 1), SecureConfig::new().with_max_name(13), SecureConfig::new().with_max_value(22)] {
            assert_eq!(upg_err(cfg_sec(sec), &req), H2Error::HeaderSecurity(SecureError::TooLarge));
        }
    }

    let req_us = root_req("GET", "a.b", "AAMAAABk", "X_Custom: 1\r\n");
    assert_eq!(upg_err_def(&req_us), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    assert!(H2Connection::from_h2c_upgrade(cfg_sec(SecureConfig::new().with_strict_no_underscores(false)), &req_us).is_ok());
    assert_eq!(upg_err(cfg_sec(SecureConfig::new().with_max_headers(4)), &req_te), H2Error::HeaderSecurity(SecureError::TooLarge));
}

#[test]
fn h2c_root_target_http2_settings_invalid_and_oversized_boundaries() {
    let (conn_empty, head_empty, _) = upg_ok_def(&root_req("GET", "ex.com", "", ""));
    assert_eq!((head_empty.path(conn_empty.header_scratch()), conn_empty.remote_max_concurrent_streams()), (Some(b"/".as_slice()), None));

    for bad in ["AAMAAAB=", "AAM+AABk", "AAM/AABk", "AAM!AABk", "A", "AAAAA"] {
        assert_eq!(upg_err_def(&root_req("GET", "ex.com", bad, "")), H2Error::InvalidH2cUpgrade);
    }
    for bad_len in ["AAA", "AAAA", "AAAAAA", "AAAAAAA"] {
        assert_eq!(upg_err_def(&root_req("GET", "ex.com", bad_len, "")), H2Error::FrameSizeError);
    }
    assert_eq!(upg_err_def(&root_req("GET", "ex.com", "AAMAAABk", "HTTP2-Settings: AAMAAABk\r\n")), H2Error::InvalidH2cUpgrade);

    let s64 = encode_settings_b64(&vec![(0x3u16, 100u32); 64]);
    let s65 = encode_settings_b64(&vec![(0x3u16, 100u32); 65]);
    assert_eq!(upg_ok_def(&root_req("GET", "ex.com", &s64, "")).0.remote_max_concurrent_streams(), Some(100));
    assert_eq!(upg_err_def(&root_req("GET", "ex.com", &s65, "")), H2Error::ControlFrameLimitExceeded);

    for (id, val, expected) in [
        (SettingId::EnablePush, 2u32, H2Error::ProtocolError),
        (SettingId::InitialWindowSize, 0x8000_0000, H2Error::FlowControlError),
        (SettingId::MaxFrameSize, 16_383, H2Error::ProtocolError),
        (SettingId::MaxFrameSize, 16_777_216, H2Error::ProtocolError),
    ] {
        assert_eq!(upg_err_def(&root_req("GET", "ex.com", &encode_settings_b64(&[(id.as_u16(), val)]), "")), expected);
    }
}

#[test]
fn h2c_root_target_method_preservation_and_role_gating() {
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        let req = root_req(method, "api.example.test", "AAMAAABk", "");
        let (conn, head, consumed) = upg_ok_def(&req);
        let expected_rm = if method == "HEAD" { RequestMethod::Head } else { RequestMethod::Other };
        assert_eq!(
            (consumed, head.method(conn.header_scratch()), head.path(conn.header_scratch()), head.request_method(conn.header_scratch()), conn.stream_state(1)),
            (req.len(), method.as_bytes(), Some(b"/".as_slice()), expected_rm, StreamState::HalfClosedRemote)
        );
    }
    let (conn_star, head_star, _) = upg_ok_def(&upg_req("OPTIONS", "*", "api.example.test", "AAMAAABk", ""));
    assert_eq!((head_star.method(conn_star.header_scratch()), head_star.path(conn_star.header_scratch())), (b"OPTIONS".as_slice(), Some(b"*".as_slice())));

    let (conn_cl0, head_cl0, _) = upg_ok_def(&root_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 0\r\n"));
    assert_eq!((head_cl0.method(conn_cl0.header_scratch()), head_cl0.content_length), (b"POST".as_slice(), Some(0)));
    assert_eq!(upg_err_def(&root_req("POST", "api.example.test", "AAMAAABk", "Content-Length: 5\r\n")), H2Error::InvalidH2cUpgrade);
    assert_eq!(upg_err_def(&upg_req("CONNECT", "tunnel.example.test:443", "tunnel.example.test:443", "AAMAAABk", "")), H2Error::InvalidH2cUpgrade);

    let valid_req = root_req("GET", "api.example.test", "AAMAAABk", "");
    for (cfg, exp) in [
        (super::common::h2_cfg().with_allow_h2c_upgrade(false), H2Error::H2cUpgradeDisabled),
        (super::common::h2_cfg().with_role(H2Role::Client), H2Error::ProtocolError),
        (super::common::h2_cfg().with_max_concurrent_streams(0), H2Error::MaxConcurrentStreamsExceeded),
    ] {
        assert_eq!(upg_err(cfg, &valid_req), exp);
    }
}

#[test]
fn h2c_root_target_malformed_upgrade_headers_and_scheme_rules() {
    let mk = |head: &str, hdrs: &str| format!("{head}\r\n{hdrs}\r\n\r\n").into_bytes();
    for (raw, expected) in [
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c, h2\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Host: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.0", "Host: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk"), H2Error::InvalidH2cUpgrade),
        (root_req("GET", "ex.com", "AAMAAABk", "Transfer-Encoding: chunked\r\n"), H2Error::InvalidH2cUpgrade),
        (mk("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk"), H2Error::HeaderSecurity(SecureError::MissingHost)),
        (b"GET / HTTP/1.1\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".to_vec(), H2Error::HeaderSecurity(SecureError::BareLineEnding)),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\n".to_vec(), H2Error::Incomplete),
        (upg_req("GET", "https://secure.example/", "secure.example", "AAMAAABk", ""), H2Error::InvalidH2cUpgrade),
    ] {
        assert_eq!(upg_err_def(&raw), expected);
    }
    assert_eq!(upg_err_def(&root_req("GET", "bad host", "AAMAAABk", "")), H2Error::HeaderSecurity(SecureError::MalformedHost));
    assert_eq!(upg_err_def(&root_req("GET", "ex.com", "AAMAAABk", "Host: ex.com\r\n")), H2Error::HeaderSecurity(SecureError::DuplicateHost));

    let multi_upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings, Upgrade\r\nUpgrade: websocket, h2c\r\nHTTP2-Settings: AAMAAABk\r\nTE: gzip\r\nTE: Trailers\r\n\r\n";
    let (conn_m, head_m, _) = upg_ok_def(multi_upg);
    let te_vals: Vec<&[u8]> = conn_m.header_scratch().iter().filter(|(n, _)| *n == b"te").map(|(_, v)| v).collect();
    assert_eq!((head_m.scheme(conn_m.header_scratch()), te_vals), (Some(b"http".as_slice()), vec![b"trailers".as_slice()]));

    let (conn_443, head_443, _) = upg_ok_def(&root_req("GET", "secure.example:443", "AAMAAABk", ""));
    assert_eq!(head_443.scheme(conn_443.header_scratch()), Some(b"http".as_slice()));
    let (conn_abs, head_abs, _) = upg_ok_def(&upg_req("GET", "http://plain.example/", "plain.example", "AAMAAABk", ""));
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"http".as_slice()), Some(b"/".as_slice())));
}

#[test]
fn h2c_cleartext_scheme_spoofing_rejected_and_prevalidation() {
    for (target, host) in [("HTTPS://secure.example/secret", "secure.example"), ("Https://secure.example:443/", "secure.example:443")] {
        assert_eq!(upg_err_def(&upg_req("GET", target, host, "AAMAAABk", "")), H2Error::InvalidH2cUpgrade);
    }
    assert_eq!(upg_err_def(&upg_req("GET", "ftp://files.example/a", "files.example", "AAMAAABk", "")), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));

    for host in ["secure.example:443", "[::1]:443"] {
        let (conn, head, _) = upg_ok_def(&root_req("GET", host, "AAMAAABk", ""));
        assert_eq!((head.scheme(conn.header_scratch()), head.authority(conn.header_scratch())), (Some(b"http".as_slice()), Some(host.as_bytes())));
    }
    let (conn_up, head_up, _) = upg_ok_def(&upg_req("GET", "HTTP://plain.example/api?v=1", "plain.example", "AAMAAABk", ""));
    assert_eq!((head_up.scheme(conn_up.header_scratch()), head_up.path(conn_up.header_scratch())), (Some(b"http".as_slice()), Some(b"/api?v=1".as_slice())));
    assert_eq!(upg_err_def(&root_req("GET", "ex.com", "!!!invalid!!!", "")), H2Error::InvalidH2cUpgrade);
}

#[test]
fn h2c_upgrade_into_reuses_connection_cleans_on_error_and_handles_hops_and_spill() {
    let mut conn = super::common::srv();
    let ext_settings = encode_settings_b64(&[(SettingId::MaxConcurrentStreams.as_u16(), 42), (0xF001, 77)]);
    let req1 = root_req("GET", "one.example", &ext_settings, "Priority: u=1, i\r\nX-First: alpha\r\n");
    let (h1, n1) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &req1).unwrap();
    assert_eq!((n1, h1.authority(conn.header_scratch()), h1.path(conn.header_scratch())), (req1.len(), Some(b"one.example".as_slice()), Some(b"/".as_slice())));
    assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.next_writable_stream()), (1, 1, Some(1)));
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001), conn.stream_priority(1)), (Some(42), Some(77), StreamPriority::new(1, true)));

    let req2 = upg_req("HEAD", "/v2/status", "two.example", "AAMAAABk", "X-Second: beta\r\n");
    let (h2, n2) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &req2).unwrap();
    assert_eq!(
        (n2, h2.method(conn.header_scratch()), h2.authority(conn.header_scratch()), h2.path(conn.header_scratch())),
        (req2.len(), b"HEAD".as_slice(), Some(b"two.example".as_slice()), Some(b"/v2/status".as_slice()))
    );
    assert_eq!((conn.remote_max_concurrent_streams(), conn.remote_extension_setting(0xF001), conn.stream_priority(1)), (Some(100), None, StreamPriority::DEFAULT));
    assert!(has_no_hdr(conn.header_scratch(), b"x-first") && has_hdr(conn.header_scratch(), b"x-second", b"beta"));

    let spoof = upg_req("GET", "https://spoof.example/", "spoof.example", "AAMAAABk", "");
    let bad_set = root_req("GET", "bad.example", "!!!bad!!!", "X-Leak: should-clear\r\n");
    for (cfg, bad_req, expected) in [
        (super::common::h2_cfg().with_allow_h2c_upgrade(false), req2.as_slice(), H2Error::H2cUpgradeDisabled),
        (super::common::h2_cfg().with_role(H2Role::Client), req2.as_slice(), H2Error::ProtocolError),
        (super::common::h2_cfg().with_max_concurrent_streams(0), req2.as_slice(), H2Error::MaxConcurrentStreamsExceeded),
        (super::common::h2_cfg(), spoof.as_slice(), H2Error::InvalidH2cUpgrade),
        (super::common::h2_cfg(), bad_set.as_slice(), H2Error::InvalidH2cUpgrade),
    ] {
        assert!(conn.from_h2c_upgrade_into(super::common::h2_cfg(), &req1).is_ok());
        assert_eq!(conn.from_h2c_upgrade_into(cfg, bad_req).unwrap_err(), expected);
        assert_eq!((conn.active_stream_count(), conn.last_remote_stream_id(), conn.header_scratch().len(), conn.next_writable_stream(), conn.remote_extension_setting(0xF001)), (0, 0, 0, None, None));
    }

    let hop_req = concat!(
        "GET /hop HTTP/1.1\r\nHost: hop.example\r\nConnection: Upgrade, HTTP2-Settings, X-Drop, Priority\r\n",
        "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: secret\r\nPriority: u=0, i\r\nTE: trailers\r\nX-Keep: ok\r\n\r\n",
    )
    .as_bytes();
    let (h_hop, _) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), hop_req).unwrap();
    assert_eq!((h_hop.path(conn.header_scratch()), conn.stream_priority(1)), (Some(b"/hop".as_slice()), StreamPriority::DEFAULT));
    assert!(has_no_hdr(conn.header_scratch(), b"x-drop") && has_no_hdr(conn.header_scratch(), b"priority") && has_hdr(conn.header_scratch(), b"te", b"trailers") && has_hdr(conn.header_scratch(), b"x-keep", b"ok"));

    let big_extra: String = (0..26).map(|i| format!("X-Spill-{i:02}: {i:024}\r\n")).collect();
    let spill_req = root_req("GET", "spill.example", "AAMAAABk", &big_extra);
    let (c_new, h_new, n_new) = upg_ok_def(&spill_req);
    let (h_into, n_into) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &spill_req).unwrap();
    assert_eq!((n_new, n_into, h_new.header_count, h_into.header_count), (spill_req.len(), spill_req.len(), 30, 30));
    assert_eq!(c_new.header_scratch().iter().collect::<Vec<_>>(), conn.header_scratch().iter().collect::<Vec<_>>());

    let (h_after, _) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &req2).unwrap();
    assert_eq!((h_after.header_count, h_after.path(conn.header_scratch())), (5, Some(b"/v2/status".as_slice())));
}

#[test]
fn h2c_upgrade_into_preserves_explicit_hash_seed() {
    let cfg = super::common::h2_cfg().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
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

    let (c1, h1, n1) = upg_ok_def(raw.as_bytes());
    let mut c2 = H2Connection::with_seed(super::common::h2_cfg(), 0x5555_AAAA_1111_2222);
    let (h2, n2) = c2.from_h2c_upgrade_into(super::common::h2_cfg(), raw.as_bytes()).unwrap();
    assert_eq!((n1, n2, h1.header_count, h2.header_count), (raw.len(), raw.len(), 26, 26));
    assert_eq!(c1.header_scratch().iter().collect::<Vec<_>>(), c2.header_scratch().iter().collect::<Vec<_>>());
    assert_eq!((c1.stream_priority(1), c2.stream_priority(1)), (StreamPriority::new(2, true), StreamPriority::new(2, true)));
    assert!(c1.header_scratch().iter().all(|(k, _)| !k.starts_with(b"x-hop-")) && has_hdr(c1.header_scratch(), b"te", b"trailers") && has_hdr(c1.header_scratch(), b"x-keep-19", b"keep-val-19-0123456789abcdef"));
}

#[test]
fn h2c_client_base64url_and_http2_settings_encode_roundtrip_and_rollback() {
    for input in [b"".as_slice(), b"a", b"ab", b"abc", b"abcd", b"\xfb\xff\xfe", b"\x00\x10\x83\x10Q\x87 \x92\x8b0\xd3\x8fA\x14\x93QU\x97a\x96\x9b"] {
        let (mut via_vec, mut via_sink, mut decoded) = (Vec::new(), Vec::new(), Vec::new());
        let (n1, n2) = (encode_base64url_no_pad(input, &mut via_vec), encode_base64url_no_pad_into(input, &mut via_sink).unwrap());
        assert_eq!((n1, n2, via_vec.as_slice(), via_vec.contains(&b'=')), (via_vec.len(), via_sink.len(), via_sink.as_slice(), false));
        assert_eq!(via_vec, b64url_no_pad(input));
        decode_base64url_no_pad(&via_vec, &mut decoded).unwrap();
        assert_eq!(decoded.as_slice(), input);
    }

    assert_sink_too_small(3, |s| encode_base64url_no_pad_into(b"abc", s));

    use SettingId::*;
    let settings = [(HeaderTableSize, 2048), (EnablePush, 0), (MaxConcurrentStreams, 64), (InitialWindowSize, 131_072), (MaxFrameSize, 32_768), (Unknown(0xF001), 99)].map(|(id, value)| Setting { id, value });
    let mut encoded = Vec::new();
    let written = encode_http2_settings(&settings, &mut encoded).unwrap();
    assert_eq!((written, encoded.len(), encoded.contains(&b'=')), (settings.len() * 8, written, false));

    let (mut decoded_raw, mut empty_out) = (Vec::new(), Vec::new());
    decode_http2_settings(&encoded, 16_384, &mut decoded_raw).unwrap();
    assert_eq!(SettingsIter::new(&decoded_raw).map(Result::unwrap).collect::<Vec<_>>(), settings);
    assert_eq!(encode_http2_settings(&[], &mut empty_out), Ok(0));
    decoded_raw.clear();
    decode_http2_settings(&empty_out, 16_384, &mut decoded_raw).unwrap();
    assert!(decoded_raw.is_empty());

    for (id, value, expected) in
        [(EnablePush, 2, H2Error::ProtocolError), (InitialWindowSize, 0x8000_0000, H2Error::FlowControlError), (MaxFrameSize, 16_383, H2Error::ProtocolError), (MaxFrameSize, 16_777_216, H2Error::ProtocolError)]
    {
        let mut out = b"keep:".to_vec();
        assert_eq!((encode_http2_settings(&[Setting { id: MaxConcurrentStreams, value: 10 }, Setting { id, value }], &mut out), out.as_slice()), (Err(expected), b"keep:".as_slice()));
    }

    assert_sink_too_small(12, |s| encode_http2_settings(&settings[..2], s));

    let cfg = super::common::h2_cfg()
        .with_header_table_size(2048)
        .with_enable_push(false)
        .with_max_concurrent_streams(64)
        .with_initial_window_size(131_072)
        .with_max_frame_size(32_768)
        .with_max_header_list_size(32_768)
        .with_enable_connect_protocol(true)
        .with_no_rfc7540_priorities(true);
    let mut cfg_b64 = Vec::new();
    assert_eq!(encode_config_http2_settings(&cfg, &mut cfg_b64).unwrap(), cfg_b64.len());
    decoded_raw.clear();
    decode_http2_settings(&cfg_b64, 16_384, &mut decoded_raw).unwrap();
    let decoded_settings: Vec<_> = SettingsIter::new(&decoded_raw).map(Result::unwrap).collect();
    for s in settings[..5].iter().copied().chain([Setting { id: MaxHeaderListSize, value: 32_768 }, Setting { id: EnableConnectProtocol, value: 1 }, Setting { id: NoRfc7540Priorities, value: 1 }]) {
        assert!(decoded_settings.contains(&s));
    }
}

#[test]
fn h2c_client_upgrade_handshake_stream1_response_and_stream3_followup() {
    let cli_cfg = super::common::h2_cfg().with_header_table_size(2048).with_enable_push(false).with_max_concurrent_streams(64).with_initial_window_size(131_072).with_max_frame_size(32_768);
    let mut settings_hdr = Vec::new();
    encode_config_http2_settings(&cli_cfg, &mut settings_hdr).unwrap();

    let upgrade_req = upg_req("GET", "/upgrade-target", "h2c.example", core::str::from_utf8(&settings_hdr).unwrap(), "X-Client: marbhttp\r\n");
    let (mut srv, req_head, consumed) = upg_ok_def(&upgrade_req);
    assert_eq!(
        (consumed, req_head.path(srv.header_scratch()), srv.stream_state(1), srv.remote_header_table_size(), srv.remote_max_concurrent_streams(), srv.remote_initial_window_size(), srv.remote_max_frame_size()),
        (upgrade_req.len(), Some(b"/upgrade-target".as_slice()), StreamState::HalfClosedRemote, 2048, Some(64), 131_072, 32_768)
    );

    let mut cli_to_srv = Vec::new();
    let (mut cli, written) = H2Connection::from_client_h2c_upgrade(cli_cfg, &mut cli_to_srv).unwrap();
    assert!(written == cli_to_srv.len() && cli_to_srv.starts_with(CLIENT_PREFACE));
    assert!(matches!(pf(&cli_to_srv[CLIENT_PREFACE.len()..]).0, Frame::Settings { ack: false, .. }));
    assert_eq!((cli.stream_state(1), cli.active_stream_count()), (StreamState::HalfClosedLocal, 1));

    let (mut srv_to_cli, mut cli_acks) = (Vec::new(), Vec::new());
    srv.send_local_settings(&mut srv_to_cli).unwrap();
    let pref_used = srv.feed_preface(&cli_to_srv).unwrap();
    let srv_set_out = srv.feed_frame_into(&cli_to_srv[pref_used..], &mut srv_to_cli).unwrap();
    assert_eq!((pref_used, pref_used + srv_set_out.consumed, srv_set_out.event), (CLIENT_PREFACE.len(), cli_to_srv.len(), H2Event::Settings { ack: false }));

    let cli_set_out = cli.feed_frame_into(&srv_to_cli, &mut cli_acks).unwrap();
    let cli_ack_out = cli.feed_frame_into(&srv_to_cli[cli_set_out.consumed..], &mut cli_acks).unwrap();
    assert_eq!((cli_set_out.event, cli_ack_out.event, cli_set_out.consumed + cli_ack_out.consumed), (H2Event::Settings { ack: false }, H2Event::Settings { ack: true }, srv_to_cli.len()));
    assert_eq!(srv.feed_frame(&cli_acks).unwrap().0, H2Event::Settings { ack: true });

    let mut wire = Vec::new();
    srv.send_informational_response(1, &[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], &mut wire).unwrap();
    srv.send_response(1, &[(b":status", b"200"), (b"content-type", b"text/plain")], false, &mut wire).unwrap();
    srv.send_data(1, b"upgraded-body", true, &mut wire).unwrap();

    let (ev1, c1) = cli.feed_frame(&wire).unwrap();
    let (ev2, c2) = cli.feed_frame(&wire[c1..]).unwrap();
    let (ev3, c3) = cli.feed_frame(&wire[c1 + c2..]).unwrap();
    assert!(matches!(ev1, H2Event::InformationalResponse { stream_id: 1, head } if head.status == 103));
    assert!(matches!(ev2, H2Event::Response { stream_id: 1, head, end_stream: false } if head.status == 200));
    assert!(matches!(ev3, H2Event::Data { stream_id: 1, data: b"upgraded-body", end_stream: true }));
    assert_eq!((c1 + c2 + c3, cli.stream_state(1)), (wire.len(), StreamState::Closed));

    assert_eq!(send_req_feed(&mut cli, &mut srv, &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"h2c.example"), (b":path", b"/next")], true).0, 3);
    assert_eq!(hdr_val(srv.header_scratch(), b":path"), Some(b"/next".as_slice()));

    send_resp_feed(&mut srv, &mut cli, 3, &[(b":status", b"204")], true);
    assert_eq!(cli.stream_state(3), StreamState::Closed);

    wire.clear();
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"h2c.example"), (b":path", b"/five")], true, &mut wire).unwrap(), 5);
}

#[test]
fn h2c_client_upgrade_errors_and_transactional_sink_rollback() {
    let mut out = Vec::new();
    for (cfg, exp) in [(super::common::h2_cfg().with_allow_h2c_upgrade(false), H2Error::H2cUpgradeDisabled), (super::common::h2_cfg().with_max_local_concurrent_streams(0), H2Error::MaxConcurrentStreamsExceeded)] {
        assert_eq!(H2Connection::from_client_h2c_upgrade(cfg, &mut out).unwrap_err(), exp);
        assert!(out.is_empty());
    }
    for cap in [0usize, 10, CLIENT_PREFACE.len(), CLIENT_PREFACE.len() + 8] {
        assert_sink_too_small(cap, |s| H2Connection::from_client_h2c_upgrade(super::common::h2_cfg(), s).map(|(_, n)| n));
    }
    let (mut seeded, n) = H2Connection::from_client_h2c_upgrade_with_seed(super::common::h2_cfg(), 0x1234_5678_9ABC_DEF0, &mut out).unwrap();
    assert!(n > CLIENT_PREFACE.len() && seeded.stream_state(1) == StreamState::HalfClosedLocal);
    assert_eq!(seeded.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"seed.example"), (b":path", b"/")], true, &mut Vec::new()).unwrap(), 3);
}

#[test]
fn h2c_client_upgrade_with_method_supports_head_and_rejects_connect() {
    let mut out = Vec::new();
    assert_eq!(H2Connection::from_client_h2c_upgrade_with_method(super::common::h2_cfg(), RequestMethod::Connect, &mut out).unwrap_err(), H2Error::InvalidH2cUpgrade);
    assert!(out.is_empty());
    assert_eq!(H2Connection::from_client_h2c_upgrade_with_method_and_seed(super::common::h2_cfg(), RequestMethod::Connect, 0xCAFE_BABE, &mut out).unwrap_err(), H2Error::InvalidH2cUpgrade);
    assert!(out.is_empty());

    let head_upg = upg_req("HEAD", "/meta", "head.example", "AAMAAABk", "");
    for seeded in [false, true] {
        let mut cli_out = Vec::new();
        let (mut cli, _) = if seeded {
            H2Connection::from_client_h2c_upgrade_with_method_and_seed(super::common::h2_cfg(), RequestMethod::Head, 0x1234_5678_9ABC_DEF0, &mut cli_out).unwrap()
        } else {
            H2Connection::from_client_h2c_upgrade_with_method(super::common::h2_cfg(), RequestMethod::Head, &mut cli_out).unwrap()
        };
        let (mut srv, _, _) = upg_ok_def(&head_upg);
        let mut s2c = Vec::new();
        srv.send_local_settings(&mut s2c).unwrap();
        let pos = srv.feed_preface(&cli_out).unwrap();
        srv.feed_frame(&cli_out[pos..]).unwrap();
        cli.feed_frame(&s2c).unwrap();

        s2c.clear();
        srv.send_response(1, &[(b":status", b"200"), (b"content-length", b"100")], true, &mut s2c).unwrap();
        let (ev, consumed) = cli.feed_frame(&s2c).unwrap();
        assert!(matches!(ev, H2Event::Response { stream_id: 1, head, end_stream: true } if head.status == 200 && head.content_length == Some(100)));
        assert_eq!((consumed, cli.stream_state(1)), (s2c.len(), StreamState::Closed));
    }
}

#[test]
fn swar_copy_lower_ascii_no_cross_lane_carry_all_alignments() {
    let high_bytes = [0x80u8, 0xC1, 0xDB, 0xFF];
    let adj_bytes = *b"@AZ[";
    for hi in high_bytes {
        for adj in adj_bytes {
            for align in 0..8usize {
                for total_len in (align + 2).max(8)..=24 {
                    let mut src = vec![b'x'; total_len];
                    src[align] = hi;
                    src[align + 1] = adj;
                    let expected: Vec<u8> = src.iter().map(u8::to_ascii_lowercase).collect();
                    let mut dst = vec![0u8; total_len];
                    marbhttp_h2::h2c::_copy_lower_ascii(&mut dst, &src);
                    assert_eq!(dst, expected, "SWAR carry bug for hi={hi:#04x}, adj={adj:#04x}, align={align}, len={total_len}");
                }
            }
        }
    }
}

#[test]
fn swar_h2c_and_hpack_lowercasing_and_obs_text_all_alignments() {
    let high_bytes = [0x80u8, 0xC1, 0xDB, 0xFF];
    let adj_bytes = *b"@AZ[";
    for align in 0..8usize {
        // Test h2c upgrade header name lowercasing across all 8 alignments
        let name = format!("X-{}AZ-HDR", "Q".repeat(align));
        let expected_name = name.to_ascii_lowercase();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"GET /swar HTTP/1.1\r\nHost: swar.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n");
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(b": ");
        let mut val = vec![b'v'; align + 16];
        val[align] = high_bytes[align % high_bytes.len()];
        val[align + 1] = adj_bytes[align % adj_bytes.len()];
        raw.extend_from_slice(&val);
        raw.extend_from_slice(b"\r\n\r\n");
        let (conn, _, consumed) = upg_ok_def(&raw);
        assert_eq!((consumed, hdr_val(conn.header_scratch(), expected_name.as_bytes())), (raw.len(), Some(val.as_slice())));

        // Test HPACK HeaderMap uppercase name lowercasing across all 8 alignments
        let (mut cli, mut srv) = cli_srv();
        let req = req_head(b"GET", b"/swar-hpack", &[(name.as_bytes(), &val, false)]);
        send_req_head_feed(&mut cli, &mut srv, &req, b"https", Some(b"swar.example"), true);
        assert_eq!(hdr_val(srv.header_scratch(), expected_name.as_bytes()), Some(val.as_slice()));
    }
}

#[test]
fn h2c_connection_te_strips_te_trailers() {
    let raw_with_te = b"GET /te HTTP/1.1\r\nHost: te.example\r\nConnection: Upgrade, HTTP2-Settings, TE\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nTE: trailers\r\nX-Keep: yes\r\n\r\n";
    let (conn, head, consumed) = upg_ok_def(raw_with_te);
    assert_eq!((consumed, head.header_count), (raw_with_te.len(), 5));
    assert!(has_no_hdr(conn.header_scratch(), b"te") && has_hdr(conn.header_scratch(), b"x-keep", b"yes"));

    // Also verify when TE appears before Connection header
    let stripped_before = b"GET /te-strip2 HTTP/1.1\r\nHost: te.example\r\nTE: trailers\r\nConnection: Upgrade, HTTP2-Settings, te\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Keep: ok\r\n\r\n";
    let (conn_b, _, consumed_b) = upg_ok_def(stripped_before);
    assert_eq!(consumed_b, stripped_before.len());
    assert!(has_no_hdr(conn_b.header_scratch(), b"te") && has_hdr(conn_b.header_scratch(), b"x-keep", b"ok"));

    let (conn2, _, _) = upg_ok_def(&upg_req("GET", "/te", "te.example", "AAMAAABk", "TE: trailers\r\n"));
    assert!(has_hdr(conn2.header_scratch(), b"te", b"trailers"));
}

#[test]
fn h2c_inline_and_heap_spill_boundaries() {
    let big_val = "v".repeat(600);
    let raw_big = upg_req("GET", "/spill-bytes", "spill.example", "AAMAAABk", &format!("X-Big: {big_val}\r\nX-Tail: ok\r\n"));
    let (mut conn, head, consumed) = upg_ok_def(&raw_big);
    assert_eq!((consumed, head.path(conn.header_scratch())), (raw_big.len(), Some(b"/spill-bytes".as_slice())));
    assert!(has_hdr(conn.header_scratch(), b"x-big", big_val.as_bytes()) && has_hdr(conn.header_scratch(), b"x-tail", b"ok"));

    let near_val = "a".repeat(490);
    let raw_pseudo_spill = upg_req("GET", "/pseudo-spill", "spill.example", "AAMAAABk", &format!("X-Near: {near_val}\r\n"));
    let (head2, consumed2) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &raw_pseudo_spill).unwrap();
    assert_eq!((consumed2, head2.path(conn.header_scratch())), (raw_pseudo_spill.len(), Some(b"/pseudo-spill".as_slice())));
    assert!(has_hdr(conn.header_scratch(), b"x-near", near_val.as_bytes()));

    let many_hdrs: String = (0..25).map(|i| format!("X-H-{i:02}: v{i}\r\n")).collect();
    let raw_many = upg_req("GET", "/many", "many.example", "AAMAAABk", &many_hdrs);
    let (head3, consumed3) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &raw_many).unwrap();
    assert_eq!((consumed3, head3.header_count), (raw_many.len(), 29));
    assert!(has_hdr(conn.header_scratch(), b"x-h-24", b"v24"));

    let raw_small = upg_req("GET", "/small", "small.example", "AAMAAABk", "X-S: 1\r\n");
    let (head4, consumed4) = conn.from_h2c_upgrade_into(super::common::h2_cfg(), &raw_small).unwrap();
    assert_eq!((consumed4, head4.header_count, head4.path(conn.header_scratch())), (raw_small.len(), 5, Some(b"/small".as_slice())));
    assert!(has_hdr(conn.header_scratch(), b"x-s", b"1"));
}

#[test]
fn h2c_http2_settings_single_pass_and_streaming_boundaries() {
    for (count, final_val, path) in [(11u32, 250u32, "/med"), (63, 512, "/max")] {
        let mut pairs: Vec<(u16, u32)> = (0..count).map(|i| (3u16, 10 + i)).collect();
        pairs.push((3, final_val));
        assert_eq!(upg_ok_def(&upg_req("GET", path, "b.example", &encode_settings_b64(&pairs), "")).0.remote_max_concurrent_streams(), Some(final_val));
    }
    let over_pairs: Vec<(u16, u32)> = (0..65).map(|i| (3u16, 10 + i)).collect();
    assert_eq!(upg_err_def(&upg_req("GET", "/over", "b.example", &encode_settings_b64(&over_pairs), "")), H2Error::ControlFrameLimitExceeded);

    for (bad, expected) in [("A", H2Error::InvalidH2cUpgrade), ("!!!!!!!!", H2Error::InvalidH2cUpgrade), ("AAAA", H2Error::FrameSizeError)] {
        assert_eq!(upg_err_def(&upg_req("GET", "/bad", "b.example", bad, "")), expected);
    }
}

#[test]
fn h2c_shared_line_and_value_scanning_edge_cases() {
    let base_hdrs = "Host: scan.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n";

    for (raw, err) in [
        (b"GET / HTTP/1.1\nHost: scan.example\r\n\r\n".as_slice(), H2Error::HeaderSecurity(SecureError::BareLineEnding)),
        (b"GET / HTTP/1.1\rHost: scan.example\r\n\r\n", H2Error::HeaderSecurity(SecureError::BareLineEnding)),
        (b"GET / HTTP/1.1\r", H2Error::Incomplete),
    ] {
        assert_eq!(upg_err_def(raw), err);
    }
    assert_eq!(upg_err(cfg_sec(SecureConfig::new().with_max_head(12)), b"GET /long-path HTTP/1.1\r\nHost: scan.example\r\n\r\n"), H2Error::HeaderSecurity(SecureError::TooLarge));

    let raw_ows = upg_req("GET", "/ows", "scan.example", "AAMAAABk", "X-Trim: \t  alpha\tbeta-0123456789abcdef  \t \r\nX-Empty:\t  \r\n");
    let (conn, _, consumed) = upg_ok_def(&raw_ows);
    assert_eq!(consumed, raw_ows.len());
    assert!(has_hdr(conn.header_scratch(), b"x-trim", b"alpha\tbeta-0123456789abcdef") && has_hdr(conn.header_scratch(), b"x-empty", b""));

    for bad_tail in ["X-Bad: 0123456789\nX-Next: 1\r\n\r\n", "X-Bad: 0123456789\rX-Next: 1\r\n\r\n", "X-Bad: 01234567\x0089\n\r\n"] {
        assert_eq!(upg_err_def(format!("GET /bad HTTP/1.1\r\n{base_hdrs}{bad_tail}").as_bytes()), H2Error::HeaderSecurity(SecureError::BareLineEnding));
    }
    for ctrl in [0x00u8, 0x0bu8, 0x1fu8, 0x7fu8] {
        let mut raw = format!("GET /ctrl HTTP/1.1\r\n{base_hdrs}X-Ctrl: 012345678").into_bytes();
        raw.push(ctrl);
        raw.extend_from_slice(b"tail\r\n\r\n");
        assert_eq!(upg_err_def(&raw), H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
    }

    assert_eq!(upg_err_def(format!("GET /eof HTTP/1.1\r\n{base_hdrs}X-Cut: 0123456789\r").as_bytes()), H2Error::Incomplete);
    assert_eq!(
        upg_err(cfg_sec(SecureConfig::new().with_max_head(base_hdrs.len() + 30)), &upg_req("GET", "/eof", "scan.example", "AAMAAABk", "X-Cut: 0123456789abcdef0123456789\r\n")),
        H2Error::HeaderSecurity(SecureError::TooLarge)
    );
}

#[test]
fn h2c_upgrade_rejects_pri_uppercase_h2c_and_malformed_upgrade_connection() {
    // 1. PRI method must be rejected (RFC 9113 §3.5).
    for raw in [upg_req("PRI", "/", "pri.example", "AAMAAABk", ""), upg_req("PRI", "*", "pri.example", "AAMAAABk", "")] {
        assert_eq!(upg_err_def(&raw), H2Error::InvalidH2cUpgrade);
    }

    // 2. Non-exact / uppercase h2c tokens must be rejected (RFC 9113 §3.2 requires exact lowercase "h2c").
    for bad_upg in ["H2C", "H2c", "h2C", "foo/1, H2C"] {
        let raw = format!("GET / HTTP/1.1\r\nHost: case.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: {bad_upg}\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(upg_err_def(raw.as_bytes()), H2Error::InvalidH2cUpgrade);
    }

    // 3. Malformed Upgrade protocol values must be rejected (RFC 9110 §7.8: protocol = token ["/" token]).
    for bad_upg in ["h2c, bad proto", "h2c, foo/", "h2c, /1.0", "h2c, a/b/c", "h2c;x=1"] {
        let raw = format!("GET / HTTP/1.1\r\nHost: upg.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: {bad_upg}\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(upg_err_def(raw.as_bytes()), H2Error::InvalidH2cUpgrade);
    }
    // Valid multi-protocol Upgrade with exact lowercase h2c and valid token/version must succeed.
    let valid_upg = b"GET / HTTP/1.1\r\nHost: upg.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: foo/1.0, h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(upg_ok_def(valid_upg).2, valid_upg.len());

    // 4. Malformed Connection option values must be rejected (RFC 9110 §7.6.1: connection-option = token).
    for bad_conn in ["Upgrade, HTTP2-Settings, bad opt", "Upgrade, HTTP2-Settings, foo/bar", "Upgrade, HTTP2-Settings, a=b"] {
        let raw = format!("GET / HTTP/1.1\r\nHost: conn.example\r\nConnection: {bad_conn}\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert_eq!(upg_err_def(raw.as_bytes()), H2Error::InvalidH2cUpgrade);
    }
}

#[test]
fn pooled_h2c_upgrade_resets_hpack_state_when_dynamic_table_is_empty() {
    let cfg_256 = super::common::h2_cfg().with_header_table_size(256).with_allow_h2c_upgrade(true);
    let mut out = Vec::new();

    // 1. Server pooled upgrade after SETTINGS ACK leaves dynamic table empty with matching max_size=256
    //    but a pending mandatory RFC 7541 §4.2 table-size update requirement.
    let mut srv_conn = super::common::srv_cfg(cfg_256);
    srv_conn.send_local_settings(&mut out).unwrap();
    srv_conn.feed_frame(&set_ack_f()).unwrap();
    assert!(srv_conn.hpack().dynamic_table().is_empty());
    assert_eq!(srv_conn.hpack().dynamic_table().max_size(), 256);

    let upg = upg_req("GET", "/pooled-1", "pool.example", "AAMAAABk", "");
    let (_, consumed) = srv_conn.from_h2c_upgrade_into(cfg_256, &upg).unwrap();
    assert_eq!(consumed, upg.len());
    assert_eq!(srv_conn.hpack().protocol_max_table_size(), 256);

    srv_conn.feed_preface(CLIENT_PREFACE).unwrap();
    srv_conn.feed_frame(&set_f(&[])).unwrap();
    let req3 = enc_headers(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"pool.example"), (b":path", b"/after-reset")], 0);
    let req3_frame = hdr_f(3, true, true, &req3);
    let (ev, _) = srv_conn.feed_frame(&req3_frame).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 3, end_stream: true, .. }));
    assert_eq!(hdr_val(srv_conn.header_scratch(), b":path"), Some(b"/after-reset".as_slice()));

    // 2. Server pooled upgrade after lowering to 256 then raising protocol_max_table_size to 1024
    //    while keeping dynamic table empty (max_size still 256) and populating the decode cache.
    let mut srv_conn2 = super::common::srv_cfg(super::common::h2_cfg().with_header_table_size(4096).with_allow_h2c_upgrade(true));
    srv_conn2.feed_preface(CLIENT_PREFACE).unwrap();
    srv_conn2.feed_frame(&set_f(&[])).unwrap();
    for sid in [1u32, 3] {
        srv_conn2.feed_frame(&hdr_f(sid, true, true, &req3)).unwrap();
    }
    out.clear();
    srv_conn2.send_settings(&[Setting { id: SettingId::HeaderTableSize, value: 256 }], &mut out).unwrap();
    srv_conn2.feed_frame(&set_ack_f()).unwrap();
    out.clear();
    srv_conn2.send_settings(&[Setting { id: SettingId::HeaderTableSize, value: 1024 }], &mut out).unwrap();
    srv_conn2.feed_frame(&set_ack_f()).unwrap();
    assert!(srv_conn2.hpack().dynamic_table().is_empty());
    assert_eq!((srv_conn2.hpack().dynamic_table().max_size(), srv_conn2.hpack().protocol_max_table_size()), (256, 1024));

    srv_conn2.from_h2c_upgrade_into(cfg_256, &upg).unwrap();
    assert_eq!(srv_conn2.hpack().protocol_max_table_size(), 256);
    srv_conn2.feed_preface(CLIENT_PREFACE).unwrap();
    srv_conn2.feed_frame(&set_f(&[])).unwrap();
    // Dynamic table size update to 512 (0x3F, 0xE1, 0x03) exceeds new protocol_max_table_size=256.
    let mut over_cap_block = vec![0x3F, 0xE1, 0x03];
    over_cap_block.extend_from_slice(&req3);
    assert_eq!(srv_conn2.feed_frame(&hdr_f(3, true, true, &over_cap_block)), Err(H2Error::InvalidDynamicTableSizeUpdate));

    // 3. Client pooled upgrade after SETTINGS ACK leaves dynamic table empty with pending size update.
    let mut cli_conn = super::common::srv_cfg(cfg_256.with_role(H2Role::Client));
    out.clear();
    cli_conn.send_local_settings(&mut out).unwrap();
    cli_conn.feed_frame(&set_ack_f()).unwrap();
    assert!(cli_conn.hpack().dynamic_table().is_empty());
    assert_eq!(cli_conn.hpack().dynamic_table().max_size(), 256);

    out.clear();
    cli_conn.from_client_h2c_upgrade_into(cfg_256, RequestMethod::Other, &mut out).unwrap();
    cli_conn.feed_frame(&set_f(&[])).unwrap();
    let resp1 = enc_headers(&[(b":status", b"200"), (b"x-ok", b"1")], 0);
    let resp1_frame = hdr_f(1, true, true, &resp1);
    let (ev_cli, _) = cli_conn.feed_frame(&resp1_frame).unwrap();
    assert!(matches!(ev_cli, H2Event::Response { stream_id: 1, head, end_stream: true } if head.status == 200));
    assert_eq!(hdr_val(cli_conn.header_scratch(), b":status"), Some(b"200".as_slice()));
}

#[test]
fn h2c_upgrade_merges_repeated_priority_headers_with_and_without_extra_hops() {
    use marbhttp_h2::StreamPriority;
    let req1 = upg_req("GET", "/p1", "prio.example", "AAMAAABk", "Priority: u=1\r\nPriority: i\r\nPriority: u=99\r\n");
    let (conn1, _, _) = upg_ok_def(&req1);
    assert_eq!(conn1.stream_priority(1), StreamPriority::new(1, true));

    // With extra hop-by-hop headers in Connection (triggers compact_extra_hops).
    let req2 = b"GET /p2 HTTP/1.1\r\nHost: prio.example\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-Drop: bye\r\nPriority: u=6, i\r\nPriority: u=2\r\n\r\n";
    let (conn2, _, _) = upg_ok_def(req2);
    assert_eq!(conn2.stream_priority(1), StreamPriority::new(2, true));

    // If Priority itself is listed in Connection as hop-by-hop, it must be stripped and default priority used.
    let req3 = b"GET /p3 HTTP/1.1\r\nHost: prio.example\r\nConnection: Upgrade, HTTP2-Settings, Priority\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nPriority: u=0, i\r\n\r\n";
    let (conn3, _, _) = upg_ok_def(req3);
    assert_eq!(conn3.stream_priority(1), StreamPriority::DEFAULT);
}

#[test]
fn validate_101_response_enforces_underscore_security_policy() {
    use marbhttp_h2::{validate_h2c_upgrade_response, H2Error};
    use marbhttp_header_secure::{SecureConfig, SecureError};
    let raw_us = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nX_Custom: 1\r\n\r\n";
    let strict = SecureConfig::new().with_strict_no_underscores(true);
    assert_eq!(validate_h2c_upgrade_response(raw_us, &strict), Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    let raw_obf = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nContent_Length: 5\r\n\r\n";
    assert_eq!(validate_h2c_upgrade_response(raw_obf, &SecureConfig::new()), Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
}

#[test]
fn from_h2c_upgrade_into_accepts_config_by_ref() {
    use marbhttp_h2::{H2Config, H2Connection};
    let cfg = H2Config::new();
    let mut conn = H2Connection::new(cfg);
    let raw = b"GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let cfg_ref: &H2Config = &cfg;
    let (head, consumed) = conn.from_h2c_upgrade_into(cfg_ref, raw).unwrap();
    assert_eq!(consumed, raw.len());
    assert_eq!(head.path(conn.header_scratch()), Some(b"/hello".as_slice()));
}

#[test]
fn validate_101_response_requires_lowercase_h2c_upgrade_token() {
    use marbhttp_h2::{validate_h2c_upgrade_response, H2Error};
    use marbhttp_header_secure::SecureConfig;
    let cfg = SecureConfig::new();
    let ok = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    assert_eq!(validate_h2c_upgrade_response(ok, &cfg), Ok(ok.len()));
    for bad in [
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: H2C\r\n\r\n".as_slice(),
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: H2c\r\n\r\n".as_slice(),
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2C\r\n\r\n".as_slice(),
    ] {
        assert_eq!(validate_h2c_upgrade_response(bad, &cfg), Err(H2Error::InvalidH2cUpgrade));
    }
}
