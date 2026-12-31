#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_h2::{encode_frame, encode_settings, ErrorCode, Frame, H2Config, H2Connection, HpackEncoder, Setting, SettingId, CLIENT_PREFACE, MAX_WINDOW_SIZE};

fn new_pair() -> (H2Config, H2Connection, H2Connection) {
    let cfg = H2Config::new().with_max_concurrent_streams(8).with_enable_connect_protocol(true).with_enable_push(true).with_max_continuation_frames(8).with_max_control_frames(64);
    let mut srv = H2Connection::new(cfg);
    let mut cli = H2Connection::new_client(cfg);
    let mut wire = Vec::with_capacity(32);
    let _ = srv.feed_preface(CLIENT_PREFACE);
    let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire);
    let _ = srv.feed_frame(&wire);
    let _ = cli.feed_frame(&wire);
    (cfg, srv, cli)
}

fn assert_invariants(tag: &str, conn: &H2Connection, max_streams: u32, prev_goaway: &mut Option<u32>) {
    let cap = (max_streams as usize).saturating_add(4);
    assert!(conn.active_stream_count() <= cap, "{tag}: active_stream_count exceeded {cap}");
    assert!(conn.local_reset_stream_count() <= 256, "{tag}: local_reset_stream_count exceeded 256");
    assert!(conn.capsule_buffered_bytes() <= 65_536, "{tag}: capsule_buffered_bytes exceeded 65536");
    assert!(conn.stats().pending_settings_acks <= 128, "{tag}: pending_settings_acks exceeded 128");
    let max_win = MAX_WINDOW_SIZE as i64;
    assert!(conn.conn_recv_window() <= max_win && conn.conn_send_window() <= max_win, "{tag}: conn window overflow");
    for (sid, _) in conn.active_streams() {
        let rw = conn.stream_recv_window(sid).expect("missing recv window");
        let sw = conn.stream_send_window(sid).expect("missing send window");
        assert!(rw <= max_win && sw <= max_win, "{tag}: stream {sid} window overflow");
    }
    if let Some(cur) = conn.remote_goaway_id() {
        if let Some(prev) = *prev_goaway {
            assert!(cur <= prev, "{tag}: remote GOAWAY increased from {prev} to {cur}");
        }
        *prev_goaway = Some(cur);
    }
}

fuzz_target!(|data: &[u8]| {
    let (cfg, mut srv, mut cli) = new_pair();
    let (mut srv_enc, mut cli_enc) = (HpackEncoder::new(4096), HpackEncoder::new(4096));
    let (mut next_client_sid, mut next_push_sid) = (1u32, 2u32);
    let (mut prev_srv_ga, mut prev_cli_ga) = (None, None);
    let (mut srv_open, mut cli_open) = (Vec::<u32>::new(), Vec::<u32>::new());
    let (mut wire, mut hblk, mut sbuf, mut tmp_out) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(64), Vec::with_capacity(128));
    let mut i = 0usize;

    while i < data.len() {
        let b = data[i];
        i += 1;
        let to_client = (b & 0x80) != 0;
        let op = b & 0x0f;
        let flag = (b & 0x10) != 0;
        wire.clear();
        hblk.clear();
        sbuf.clear();

        if to_client && cli_open.is_empty() && matches!(op, 1 | 2 | 3 | 4 | 5 | 6 | 9) {
            tmp_out.clear();
            if let Ok(sid) = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cli")], false, &mut tmp_out) {
                cli_open.push(sid);
            }
        }

        match op {
            0 => {
                if flag {
                    let _ = encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut wire);
                } else {
                    let win = if (b & 0x20) != 0 { 65_535 } else { 1024 };
                    let _ = encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: win }, Setting { id: SettingId::MaxConcurrentStreams, value: 8 }], &mut sbuf);
                    let _ = encode_frame(&Frame::Settings { ack: false, payload: &sbuf }, &mut wire);
                }
            }
            1 => {
                let sid = if to_client {
                    let s = cli_open.last().copied().unwrap_or(1);
                    cli_enc.encode_into(&[(b":status", b"200"), (b"content-type", b"text/plain")], &mut hblk);
                    if flag {
                        cli_open.retain(|&id| id != s);
                    }
                    s
                } else {
                    let s = next_client_sid;
                    next_client_sid = next_client_sid.saturating_add(2);
                    let method: &[u8] = if (b & 0x20) != 0 { b"POST" } else { b"GET" };
                    srv_enc.encode_into(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/items")], &mut hblk);
                    if !flag {
                        srv_open.push(s);
                    }
                    s
                };
                let _ = encode_frame(&Frame::Headers { stream_id: sid, end_stream: flag, end_headers: true, priority: None, header_block: &hblk, pad_len: 0 }, &mut wire);
            }
            2 => {
                let sid = if to_client {
                    let s = cli_open.last().copied().unwrap_or(1);
                    cli_enc.encode_into(&[(b":status", b"200"), (b"x-cont", b"1")], &mut hblk);
                    s
                } else {
                    let s = next_client_sid;
                    next_client_sid = next_client_sid.saturating_add(2);
                    srv_enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cont")], &mut hblk);
                    srv_open.push(s);
                    s
                };
                let split = (hblk.len() / 2).max(1).min(hblk.len());
                let _ = encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: false, priority: None, header_block: &hblk[..split], pad_len: 0 }, &mut wire);
                let _ = encode_frame(&Frame::Continuation { stream_id: sid, end_headers: true, header_block: &hblk[split..] }, &mut wire);
            }
            3 => {
                let sid = if to_client { cli_open.last().copied().unwrap_or(1) } else { srv_open.last().copied().unwrap_or(1) };
                let plen = ((b >> 5) as usize * 4).min(data.len().saturating_sub(i));
                let payload = &data[i..i + plen];
                i += plen;
                let _ = encode_frame(&Frame::Data { stream_id: sid, end_stream: flag, data: payload, pad_len: 0 }, &mut wire);
            }
            4 => {
                let sid = if flag {
                    0
                } else if to_client {
                    cli_open.last().copied().unwrap_or(1)
                } else {
                    srv_open.last().copied().unwrap_or(1)
                };
                let inc = if (b & 0x20) != 0 { 4096 } else { MAX_WINDOW_SIZE };
                let _ = encode_frame(&Frame::WindowUpdate { stream_id: sid, increment: inc }, &mut wire);
            }
            5 => {
                let sid = if to_client { cli_open.last().copied().unwrap_or(1) } else { srv_open.last().copied().unwrap_or(1) };
                let _ = encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: sid, priority_field_value: b"u=3, i" }, &mut wire);
            }
            6 => {
                let sid = if to_client { cli_open.pop().unwrap_or(1) } else { srv_open.pop().unwrap_or(1) };
                let _ = encode_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel }, &mut wire);
            }
            7 => {
                let last_id = if to_client { cli_open.last().copied().unwrap_or(0) } else { next_client_sid.saturating_sub(2) };
                let _ = encode_frame(&Frame::GoAway { last_stream_id: last_id, error_code: ErrorCode::NoError, debug_data: b"goaway" }, &mut wire);
            }
            8 => {
                let _ = encode_frame(&Frame::Ping { ack: flag, opaque_data: *b"fuzzping" }, &mut wire);
            }
            9 => {
                let assoc = if to_client { cli_open.last().copied().unwrap_or(1) } else { srv_open.last().copied().unwrap_or(1) };
                let promised = if to_client {
                    let p = next_push_sid;
                    next_push_sid = next_push_sid.saturating_add(2);
                    cli_enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/push")], &mut hblk);
                    p
                } else {
                    HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/push")], &mut hblk);
                    next_push_sid
                };
                let _ = encode_frame(&Frame::PushPromise { stream_id: assoc, end_headers: true, promised_stream_id: promised, header_block: &hblk, pad_len: 0 }, &mut wire);
            }
            _ => {
                let raw_len = ((b & 0x3f) as usize).min(data.len().saturating_sub(i));
                wire.extend_from_slice(&data[i..i + raw_len]);
                i += raw_len;
            }
        }

        let (conn, prev_ga, label) = if to_client { (&mut cli, &mut prev_cli_ga, "h2_cli") } else { (&mut srv, &mut prev_srv_ga, "h2_srv") };
        let mut pos = 0usize;
        let mut reset_needed = false;
        while pos < wire.len() {
            match conn.feed_frame(&wire[pos..]) {
                Ok((_, n)) => {
                    assert!(n > 0 && pos + n <= wire.len(), "{label}: invalid consumed length {n}");
                    pos += n;
                }
                Err(e) => {
                    if e.is_connection_error() {
                        reset_needed = true;
                    }
                    break;
                }
            }
        }
        assert_invariants(label, conn, cfg.max_concurrent_streams, prev_ga);
        if reset_needed {
            let (_, fresh_srv, fresh_cli) = new_pair();
            if to_client {
                cli = fresh_cli;
                cli_enc = HpackEncoder::new(4096);
                prev_cli_ga = None;
                next_push_sid = 2;
                cli_open.clear();
            } else {
                srv = fresh_srv;
                srv_enc = HpackEncoder::new(4096);
                prev_srv_ga = None;
                next_client_sid = 1;
                srv_open.clear();
            }
        }
    }
});
