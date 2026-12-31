#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_h3::{
    decode_h3_datagram, encode_capsule, encode_h3_datagram, encode_h3_frame, encode_h3_settings, encode_varint,
    qpack::{encode_decoder_instruction_into, QpackDecoderInstruction},
    Capsule, H3Config, H3Connection, H3Frame, H3Role, H3Setting, H3SettingId, QpackEncoder, UniStreamType,
};

fn h3_cfg(role: H3Role) -> H3Config {
    H3Config::new()
        .with_role(role)
        .with_max_concurrent_streams(8)
        .with_max_uni_streams(8)
        .with_qpack_max_table_capacity(4096)
        .with_qpack_blocked_streams(4)
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(4)
        .with_wt_enabled(true)
        .with_wt_max_sessions(4)
        .with_max_control_frames(64)
}

fn new_pair() -> (H3Config, H3Config, H3Connection, H3Connection) {
    let srv_cfg = h3_cfg(H3Role::Server);
    let cli_cfg = h3_cfg(H3Role::Client);
    let mut srv = H3Connection::new_established(srv_cfg);
    let mut cli = H3Connection::new_client_established(cli_cfg);
    let mut ctrl = Vec::new();
    let _ = UniStreamType::Control.encode(&mut ctrl);
    let _ = encode_h3_settings(
        &[
            H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 },
            H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 },
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
        ],
        &mut ctrl,
    );
    if let Ok((_, n)) = srv.open_uni_stream(2, &ctrl) {
        let _ = srv.feed_control_frame(&ctrl[n..]);
    }
    if let Ok((_, n)) = cli.open_uni_stream(3, &ctrl) {
        let _ = cli.feed_control_frame(&ctrl[n..]);
    }
    (srv_cfg, cli_cfg, srv, cli)
}

fn assert_invariants(tag: &str, conn: &H3Connection, cfg: &H3Config) {
    assert!(conn.active_stream_count() <= cfg.max_concurrent_streams as usize, "{tag}: active_stream_count exceeded");
    let max_wt = cfg.webtransport_max_sessions.max(cfg.wt_max_sessions) as usize;
    assert!(conn.active_webtransport_session_count() <= max_wt, "{tag}: active_webtransport_session_count exceeded");
    assert!(conn.capsule_buffered_bytes() <= cfg.max_frame_payload_size, "{tag}: capsule_buffered_bytes exceeded");
    assert!(conn.qpack().blocked_stream_count() <= cfg.qpack_blocked_streams as usize, "{tag}: qpack blocked_stream_count exceeded");
    assert!(conn.qpack().dynamic_table().size() <= cfg.qpack_max_table_capacity, "{tag}: qpack dynamic_table size exceeded");
    assert!(conn.tracked_push_id_count() <= 256, "{tag}: tracked_push_id_count exceeded");
}

fuzz_target!(|data: &[u8]| {
    let (srv_cfg, cli_cfg, mut srv, mut cli) = new_pair();
    let mut qenc = QpackEncoder::new(4096, true);
    let (mut next_req_sid, mut next_push_id, mut next_push_sid) = (0u64, 0u64, 15u64);
    let mut pending_es = Vec::with_capacity(128);
    let (mut wire, mut fsec, mut es, mut dec_inst, mut dgram) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(128), Vec::with_capacity(32), Vec::with_capacity(128));
    let mut i = 0usize;

    while i < data.len() {
        let b = data[i];
        i += 1;
        wire.clear();
        fsec.clear();
        es.clear();
        dec_inst.clear();
        dgram.clear();
        let mut reset_srv = false;
        let mut reset_cli = false;

        match b & 0x07 {
            0 => {
                let frame = match (b >> 3) & 0x03 {
                    0 => H3Frame::MaxPushId { push_id: next_push_id.saturating_add(4) },
                    1 => H3Frame::GoAway { id: next_req_sid },
                    2 => H3Frame::CancelPush { push_id: next_push_id },
                    _ => H3Frame::Unknown { frame_type: 0x21, payload: b"grease" },
                };
                let _ = encode_h3_frame(&frame, &mut wire);
                if let Err(e) = srv.feed_control_frame(&wire)
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
            1 => {
                if !pending_es.is_empty() {
                    if let Err(e) = srv.feed_qpack_encoder_stream(&pending_es)
                        && e.is_connection_error()
                    {
                        reset_srv = true;
                    }
                    pending_es.clear();
                }
                if !reset_srv {
                    let sid = next_req_sid;
                    next_req_sid = next_req_sid.saturating_add(4);
                    let val = [b'a' + (b % 26); 8];
                    qenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"h3.local"), (b":path", b"/qpack"), (b"x-dyn", &val)], &mut fsec, Some(&mut es));
                    let delay_es = (b & 0x10) != 0;
                    if !es.is_empty()
                        && !delay_es
                        && let Err(e) = srv.feed_qpack_encoder_stream(&es)
                        && e.is_connection_error()
                    {
                        reset_srv = true;
                    }
                    if !reset_srv {
                        let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire);
                        if let Err(e) = srv.feed_request_frame(sid, &wire, (b & 0x20) != 0)
                            && e.is_connection_error()
                        {
                            reset_srv = true;
                        }
                    }
                    if !reset_srv && delay_es && !es.is_empty() {
                        pending_es.extend_from_slice(&es);
                    }
                }
            }
            2 => {
                let inst = match (b >> 3) & 0x03 {
                    0 => QpackDecoderInstruction::SectionAck(next_req_sid.saturating_sub(4)),
                    1 => QpackDecoderInstruction::StreamCancellation(next_req_sid.saturating_sub(4)),
                    _ => QpackDecoderInstruction::InsertCountIncrement(u64::from(b >> 5)),
                };
                let _ = encode_decoder_instruction_into(inst, &mut dec_inst);
                if let Err(e) = srv.feed_qpack_decoder_stream(&dec_inst)
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
            3 => {
                let sid = next_req_sid.saturating_sub(4);
                let plen = ((b >> 3) as usize).min(data.len().saturating_sub(i));
                let payload = &data[i..i + plen];
                i += plen;
                let _ = encode_h3_frame(&H3Frame::Data { payload }, &mut wire);
                if let Err(e) = srv.feed_request_frame(sid, &wire, (b & 0x80) != 0)
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
            4 => {
                let pid = next_push_id;
                next_push_id = next_push_id.saturating_add(1);
                let psid = next_push_sid;
                next_push_sid = next_push_sid.saturating_add(4);
                let mut hdr = Vec::new();
                let _ = UniStreamType::Push.encode(&mut hdr);
                let mut pid_buf = [0u8; 8];
                if let Ok(n) = encode_varint(pid, &mut pid_buf) {
                    hdr.extend_from_slice(&pid_buf[..n]);
                }
                match cli.open_uni_stream(psid, &hdr) {
                    Ok((_, off)) => {
                        if let Err(e) = cli.bind_push_stream(psid, &hdr[off..])
                            && e.is_connection_error()
                        {
                            reset_cli = true;
                        }
                    }
                    Err(e) if e.is_connection_error() => reset_cli = true,
                    Err(_) => {}
                }
                if !reset_cli {
                    QpackEncoder::new(0, false).encode_field_section(&[(b":status", b"200")], &mut fsec, None);
                    let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire);
                    if let Err(e) = cli.feed_push_frame(psid, &wire, true)
                        && e.is_connection_error()
                    {
                        reset_cli = true;
                    }
                    let _ = cli.finish_push_stream(psid);
                }
            }
            5 => {
                let sid = next_req_sid.saturating_sub(4);
                let cap = match (b >> 3) & 0x03 {
                    0 => Capsule::Datagram { payload: b"cap-dg" },
                    1 => Capsule::WtMaxData { max_data: 4096 },
                    2 => Capsule::DrainWebTransportSession,
                    _ => Capsule::Unknown { capsule_type: 0x21, value: b"ext" },
                };
                let _ = encode_capsule(&cap, &mut wire);
                if let Err(e) = srv.feed_capsule_data(sid, &wire, false, |_, _| {})
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
            6 => {
                let sid = next_req_sid.saturating_sub(4);
                let plen = ((b >> 3) as usize).min(data.len().saturating_sub(i));
                let payload = &data[i..i + plen];
                i += plen;
                if encode_h3_datagram(sid, payload, &mut dgram).is_ok() {
                    let (dsid, dpl) = decode_h3_datagram(&dgram).expect("valid h3 datagram roundtrip");
                    assert_eq!((dsid, dpl), (sid, payload));
                    if let Err(e) = srv.feed_datagram(&dgram)
                        && e.is_connection_error()
                    {
                        reset_srv = true;
                    }
                }
            }
            _ => {
                let raw_len = ((b >> 3) as usize).min(data.len().saturating_sub(i));
                let raw = &data[i..i + raw_len];
                i += raw_len;
                if let Err(e) = srv.feed_request_frame(next_req_sid, raw, (b & 0x80) != 0)
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
        }

        assert_invariants("h3_srv", &srv, &srv_cfg);
        assert_invariants("h3_cli", &cli, &cli_cfg);
        if reset_srv {
            let (_, _, fresh_srv, _) = new_pair();
            srv = fresh_srv;
            qenc = QpackEncoder::new(4096, true);
            next_req_sid = 0;
            pending_es.clear();
        }
        if reset_cli {
            let (_, _, _, fresh_cli) = new_pair();
            cli = fresh_cli;
            next_push_id = 0;
            next_push_sid = 15;
        }
    }
});
