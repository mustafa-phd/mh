use super::common::{cli, enc_frame, enc_headers, enc_raw_settings, get4, hdr_f, pf, srv};
use marbhttp_h2::{Frame, FrameHeader, FrameType, H2Connection, H2Error, H2Event, Setting, SettingId, SettingsIter, MIN_MAX_FRAME_SIZE};

#[test]
fn extension_settings_handshake_and_unknown_rejection() {
    let (mut srv, mut cli, mut wire) = (srv(), cli(), Vec::new());
    assert_eq!(srv.send_local_settings_with_extensions(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }], &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());

    let exts = [Setting { id: SettingId::Unknown(0x4d44), value: 1 }, Setting { id: SettingId::Unknown(0x9001), value: 42 }];
    srv.send_local_settings_with_extensions(&exts, &mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = pf(&wire) else { panic!("expected SETTINGS") };
    let parsed: Vec<Setting> = SettingsIter::new(payload).collect::<Result<_, _>>().unwrap();
    assert!(parsed.contains(&exts[0]) && parsed.contains(&exts[1]));

    assert_eq!(cli.feed_frame(&wire).unwrap().0, H2Event::Settings { ack: false });
    assert_eq!(
        (cli.remote_extension_setting(0x4d44), cli.remote_extension_setting(0x9001), cli.remote_extension_setting(0x9999), cli.remote_extension_settings().collect::<Vec<_>>()),
        (Some(1), Some(42), None, vec![(0x4d44, 1), (0x9001, 42)])
    );
}

#[test]
fn remote_extension_settings_last_value_wins_cap_32_and_transactional_rollback() {
    let mut cli = cli();
    let bad_frame = enc_raw_settings(&[(0x5000, 7), (SettingId::MaxFrameSize.as_u16(), 100)]);
    assert_eq!((cli.feed_frame(&bad_frame), cli.remote_extension_setting(0x5000)), (Err(H2Error::ProtocolError), None));

    let mut pairs: Vec<(u16, u32)> = (0..40u16).map(|i| (0x6000 + i, i as u32)).collect();
    pairs.push((0x6000, 999));
    cli.feed_frame(&enc_raw_settings(&pairs)).unwrap();
    assert_eq!((cli.remote_extension_settings().len(), cli.remote_extension_setting(0x6000), cli.remote_extension_setting(0x601F), cli.remote_extension_setting(0x6020)), (32, Some(999), Some(31), None));
}

#[test]
fn h2c_upgrade_records_peer_extension_settings() {
    let req = b"GET /ext HTTP/1.1\r\nHost: ext.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: TUQAAAAB\r\n\r\n";
    let (conn, _, _) = H2Connection::from_h2c_upgrade(super::common::h2_cfg(), req).unwrap();
    assert_eq!((conn.remote_extension_setting(0x4d44), conn.remote_extension_settings().collect::<Vec<_>>()), (Some(1), vec![(0x4d44, 1)]));
}

#[test]
fn extension_frame_register_unregister_dispatch_and_send_validation() {
    let (mut srv, mut cli) = (srv(), cli());
    for ty in [0x00u8, 0x01, 0x04, 0x09, 0x0a, 0x0c, 0x10, 0x11] {
        assert_eq!(srv.register_extension_frame_type(ty), Err(H2Error::ProtocolError));
    }
    for ty in (0x00u8..=0x09).chain([0x0a, 0x0c, 0x10, 0x11]) {
        assert_eq!(cli.send_extension_frame(ty, 0, 0, b"x", &mut Vec::new()), Err(H2Error::ProtocolError));
    }
    assert_eq!(cli.send_extension_frame(0x4d, 0, 0x8000_0001, b"x", &mut Vec::new()), Err(H2Error::InvalidStreamId));
    assert_eq!(cli.send_extension_frame(0x4d, 0, 1, &vec![0u8; MIN_MAX_FRAME_SIZE as usize + 1], &mut Vec::new()), Err(H2Error::FrameSizeError));

    let mut wire = Vec::new();
    cli.send_extension_frame(0x4d, 0x04, 1, b"meta-bytes", &mut wire).unwrap();
    assert_eq!(srv.feed_frame(&wire).unwrap().0, H2Event::Ignored { frame_type: FrameType::Unknown(0x4d), stream_id: 1 });

    srv.register_extension_frame_type(0x4d).unwrap();
    let (ev2, _) = srv.feed_frame(&wire).unwrap();
    assert_eq!((ev2, ev2.stream_id()), (H2Event::ExtensionFrame { frame_type: 0x4d, flags: 0x04, stream_id: 1, payload: b"meta-bytes" }, Some(1)));

    srv.unregister_extension_frame_type(0x4d);
    assert_eq!(srv.feed_frame(&wire).unwrap().0, H2Event::Ignored { frame_type: FrameType::Unknown(0x4d), stream_id: 1 });
}

#[test]
fn extension_frame_enforces_continuation_interleaving_and_flood_limits() {
    let mut s1 = super::common::srv_cfg(super::common::h2_cfg().with_max_control_frames(2));
    s1.register_extension_frame_type(0x4d).unwrap();
    let ext = enc_frame(&Frame::Unknown { header: FrameHeader { length: 2, frame_type: FrameType::Unknown(0x4d), flags: 0, stream_id: 0 }, payload: b"ok" });
    assert_eq!(s1.feed_frame(&ext).unwrap().0.stream_id(), None);
    s1.feed_frame(&ext).unwrap();
    assert_eq!(s1.feed_frame(&ext), Err(H2Error::ControlFrameLimitExceeded));

    let mut srv2 = srv();
    srv2.register_extension_frame_type(0x4d).unwrap();
    let blk = enc_headers(&get4(b"a.test", b"/"), 0);
    srv2.feed_frame(&hdr_f(1, true, false, &blk[..2])).unwrap();
    assert_eq!(srv2.feed_frame(&ext), Err(H2Error::ContinuationRequired));
}

#[test]
fn rfc9218_repeated_priority_headers_merge_symmetrically_outbound_and_inbound() {
    use marbhttp_h2::StreamPriority;
    let (mut c, mut s) = (cli(), srv());
    // 1. Separate urgency and incremental headers, repeated across multiple streams (exercising HPACK decode cache hits).
    let req1 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/a"), (b"priority", b"u=1"), (b"priority", b"i")];
    for expected_sid in [1u32, 3, 5] {
        let mut wire = Vec::new();
        let sid = c.send_request(&req1, false, &mut wire).unwrap();
        assert_eq!(sid, expected_sid);
        assert_eq!(c.stream_priority(sid), StreamPriority::new(1, true));
        s.feed_frame(&wire).unwrap();
        assert_eq!(s.stream_priority(sid), StreamPriority::new(1, true));
    }

    // 2. Later urgency overrides earlier urgency while preserving incremental; invalid trailing header is ignored.
    let req2 = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"prio.example"),
        (b":path", b"/b"),
        (b"priority", b"u=5, i"),
        (b"priority", b"u=2"),
        (b"priority", b"u=99"),
        (b"cookie", b"a=1"),
        (b"cookie", b"b=2"),
    ];
    let mut wire = Vec::new();
    let sid = c.send_request(&req2, false, &mut wire).unwrap();
    assert_eq!(c.stream_priority(sid), StreamPriority::new(2, true));
    s.feed_frame(&wire).unwrap();
    assert_eq!(s.stream_priority(sid), StreamPriority::new(2, true));
}

#[test]
fn rfc9218_continuation_fragmented_repeated_priority_headers_merge_symmetrically() {
    use marbhttp_h2::{encode_frame, StreamPriority};
    let mut s = srv();
    let req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio-cont.example"), (b":path", b"/frag"), (b"priority", b"u=6"), (b"priority", b"i"), (b"priority", b"u=1")];
    let block = enc_headers(&req, 4096);
    assert!(block.len() >= 12);
    // Split HPACK block across HEADERS + multiple CONTINUATION frames at small boundaries.
    let mut wire = Vec::new();
    wire.extend_from_slice(&hdr_f(1, true, false, &block[..4]));
    let mid = block.len() / 2;
    encode_frame(&Frame::Continuation { stream_id: 1, end_headers: false, header_block: &block[4..mid] }, &mut wire).unwrap();
    encode_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &block[mid..] }, &mut wire).unwrap();

    let mut pos = 0usize;
    let mut got_req = false;
    while pos < wire.len() {
        let (ev, used) = s.feed_frame(&wire[pos..]).unwrap();
        pos += used;
        if let H2Event::RequestHeaders { stream_id, .. } = ev {
            assert_eq!(stream_id, 1);
            got_req = true;
        }
    }
    assert!(got_req);
    assert_eq!(s.stream_priority(1), StreamPriority::new(1, true));
}

#[cfg(feature = "tokio-async")]
#[test]
fn tokio_h2_driver_request_response_flow_control_and_keepalive() {
    use core::time::Duration;
    use marbhttp_h2::tokio_async::{TokioH2Driver, TokioH2Event};
    use marbhttp_h2::{ErrorCode, H2Config, H2Role};

    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    rt.block_on(async {
        let (client_io, server_io) = tokio::io::duplex(16_384);
        let mut client = TokioH2Driver::new(client_io, H2Config::new().with_role(H2Role::Client)).with_keepalive(Duration::from_secs(30));
        let mut server = TokioH2Driver::new(server_io, H2Config::new());

        client.handshake().await.unwrap();
        server.handshake().await.unwrap();

        let stream = client.open_stream(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/echo")], false).await.unwrap();
        let ping_opaque = client.send_keepalive_ping().await.unwrap();
        let sent = stream.send_data(&mut client, b"hello tokio h2", true).await.unwrap();
        assert_eq!(sent, 14);

        let mut got_req = false;
        let mut got_data = Vec::new();
        while !got_req || got_data.len() < 14 {
            match server.next_event().await.unwrap().unwrap() {
                TokioH2Event::RequestHeaders { stream_id, headers, end_stream } => {
                    assert_eq!(stream_id, stream.stream_id());
                    assert!(!end_stream);
                    assert!(headers.iter().any(|(k, v)| k == b":path" && v == b"/echo"));
                    got_req = true;
                }
                TokioH2Event::Data { stream_id, data, end_stream } => {
                    assert_eq!(stream_id, stream.stream_id());
                    got_data.extend_from_slice(&data);
                    server.release_capacity(stream_id, data.len() as u32).await.unwrap();
                    if end_stream {
                        server.send_response(stream_id, &[(b":status", b"200")], true).await.unwrap();
                    }
                }
                _ => {}
            }
        }
        assert_eq!(got_data, b"hello tokio h2");

        let mut got_resp = false;
        let mut got_ping_ack = false;
        while !got_resp || !got_ping_ack {
            match client.next_event().await.unwrap().unwrap() {
                TokioH2Event::ResponseHeaders { stream_id, end_stream, .. } => {
                    assert_eq!(stream_id, stream.stream_id());
                    assert!(end_stream);
                    got_resp = true;
                }
                TokioH2Event::PingAck(op) => {
                    assert_eq!(op, ping_opaque);
                    got_ping_ack = true;
                }
                _ => {}
            }
        }
        client.shutdown_graceful(ErrorCode::NoError, b"done").await.unwrap();
    });
}
