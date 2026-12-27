mod common;

use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{parse_frame, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, Setting, SettingId, SettingsIter, MIN_MAX_FRAME_SIZE};

fn no_pref_srv() -> H2Connection {
    H2Connection::new(H2Config::new().with_require_preface(false))
}

fn no_pref_cli() -> H2Connection {
    H2Connection::new_client(H2Config::new().with_require_preface(false))
}

#[test]
fn extension_settings_handshake_and_unknown_rejection() {
    let (mut srv, mut cli, mut wire) = (no_pref_srv(), no_pref_cli(), Vec::new());
    assert_eq!(srv.send_local_settings_with_extensions(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }], &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());

    let exts = [Setting { id: SettingId::Unknown(0x4d44), value: 1 }, Setting { id: SettingId::Unknown(0x9001), value: 42 }];
    srv.send_local_settings_with_extensions(&exts, &mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else { panic!("expected SETTINGS") };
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
    let mut cli = no_pref_cli();
    let mut bad_payload = Vec::new();
    for (id, val) in [(0x5000u16, 7u32), (SettingId::MaxFrameSize.as_u16(), 100)] {
        bad_payload.extend_from_slice(&id.to_be_bytes());
        bad_payload.extend_from_slice(&val.to_be_bytes());
    }
    let mut bad_frame = Vec::new();
    FrameHeader { length: bad_payload.len() as u32, frame_type: FrameType::Settings, flags: 0, stream_id: 0 }.encode_into(&mut bad_frame).unwrap();
    bad_frame.extend_from_slice(&bad_payload);
    assert_eq!((cli.feed_frame(&bad_frame), cli.remote_extension_setting(0x5000)), (Err(H2Error::ProtocolError), None));

    let mut payload = Vec::new();
    for i in 0..40u16 {
        payload.extend_from_slice(&(0x6000 + i).to_be_bytes());
        payload.extend_from_slice(&(i as u32).to_be_bytes());
    }
    payload.extend_from_slice(&0x6000u16.to_be_bytes());
    payload.extend_from_slice(&999u32.to_be_bytes());
    cli.feed_frame(&enc_frame(&Frame::Settings { ack: false, payload: &payload })).unwrap();
    assert_eq!((cli.remote_extension_settings().len(), cli.remote_extension_setting(0x6000), cli.remote_extension_setting(0x601F), cli.remote_extension_setting(0x6020)), (32, Some(999), Some(31), None));
}

#[test]
fn h2c_upgrade_records_peer_extension_settings() {
    let req = b"GET /ext HTTP/1.1\r\nHost: ext.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: TUQAAAAB\r\n\r\n";
    let (conn, _, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req).unwrap();
    assert_eq!((conn.remote_extension_setting(0x4d44), conn.remote_extension_settings().collect::<Vec<_>>()), (Some(1), vec![(0x4d44, 1)]));
}

#[test]
fn extension_frame_register_unregister_dispatch_and_send_validation() {
    let (mut srv, mut cli) = (no_pref_srv(), no_pref_cli());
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
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_control_frames(2));
    srv.register_extension_frame_type(0x4d).unwrap();
    let ext = enc_frame(&Frame::Unknown { header: FrameHeader { length: 2, frame_type: FrameType::Unknown(0x4d), flags: 0, stream_id: 0 }, payload: b"ok" });
    assert_eq!(srv.feed_frame(&ext).unwrap().0.stream_id(), None);
    srv.feed_frame(&ext).unwrap();
    assert_eq!(srv.feed_frame(&ext), Err(H2Error::ControlFrameLimitExceeded));

    let mut srv2 = no_pref_srv();
    srv2.register_extension_frame_type(0x4d).unwrap();
    let blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")], 0);
    srv2.feed_frame(&hdr_f(1, true, false, &blk[..2])).unwrap();
    assert_eq!(srv2.feed_frame(&ext), Err(H2Error::ContinuationRequired));
}
