use bench::{
    die_arg,
    diff_oracle::{all_oracle_seeds, log_capped, mutate_bytes, parse_fuzz_cli, verify_static_protocol_invariants, Rng, MODE_H3, MUT_TOKS_ALL, ORACLE_MODES, ORACLE_MODE_COUNT},
    kani_proofs, DiffReport,
};
use marbhttp_h2::{encode_frame, encode_settings, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, HpackEncoder, Setting, SettingId, CLIENT_PREFACE, MAX_WINDOW_SIZE};
use marbhttp_h3::{
    decode_capsule, decode_h3_datagram, decode_varint, decode_varint_minimal, decode_webtransport_capsule, detect_stateless_reset, encode_capsule, encode_connection_close, encode_h3_datagram, encode_h3_frame,
    encode_h3_settings, encode_quic_packet_header, encode_varint, iter_coalesced_quic_packets, parse_connection_close, parse_quic_packet_header,
    qpack::{encode_decoder_instruction_into, QpackDecoderInstruction},
    transport::{H3TransportDriver, QuicTransport, TransportEvent},
    Capsule, CapsuleReader, ConnectionCloseFrame, EncryptionLevel, H3Config, H3Connection, H3Error, H3ErrorCode, H3Frame, H3Role, H3Setting, H3SettingId, QpackEncoder, QuicGsoBatcher, QuicLifecycle, QuicPacketHeader,
    UniStreamType, ZeroRttPolicy, MAX_VARINT,
};
use std::process::ExitCode;

const STATEFUL_MODE_COUNT: usize = 4;
const TOTAL_MODE_COUNT: usize = ORACLE_MODE_COUNT + STATEFUL_MODE_COUNT;
const MODE_STATEFUL_H2: usize = ORACLE_MODE_COUNT;
const MODE_STATEFUL_H3: usize = ORACLE_MODE_COUNT + 1;
const MODE_STATEFUL_QUIC: usize = ORACLE_MODE_COUNT + 2;
const MODE_STATEFUL_WT: usize = ORACLE_MODE_COUNT + 3;

const STATEFUL_MODE_NAMES: [&str; STATEFUL_MODE_COUNT] = ["stateful_h2", "stateful_h3", "stateful_quic", "stateful_wt"];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FuzzAllReport {
    totals: [usize; TOTAL_MODE_COUNT],
    fails: [usize; TOTAL_MODE_COUNT],
}

impl DiffReport for FuzzAllReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn check_h2_conn_invariants(tag: &str, conn: &H2Connection, max_streams: u32, prev_remote_goaway: &mut Option<u32>) -> Result<(), String> {
    let active = conn.active_stream_count();
    let cap = (max_streams as usize).saturating_add(4);
    if active > cap {
        return Err(format!("{tag}: active_stream_count {active} exceeded bound {cap}"));
    }
    if conn.local_reset_stream_count() > 256 {
        return Err(format!("{tag}: local_reset_stream_count {} exceeded bound 256", conn.local_reset_stream_count()));
    }
    if conn.capsule_buffered_bytes() > 65_536 {
        return Err(format!("{tag}: capsule_buffered_bytes {} exceeded bound 65536", conn.capsule_buffered_bytes()));
    }
    let stats = conn.stats();
    if stats.pending_settings_acks > 128 {
        return Err(format!("{tag}: pending_settings_acks {} exceeded bound 128", stats.pending_settings_acks));
    }
    let max_win = MAX_WINDOW_SIZE as i64;
    if conn.conn_recv_window() > max_win || conn.conn_send_window() > max_win {
        return Err(format!("{tag}: conn windows out of bounds recv={} send={}", conn.conn_recv_window(), conn.conn_send_window()));
    }
    for (sid, _) in conn.active_streams() {
        let rw = conn.stream_recv_window(sid).ok_or_else(|| format!("{tag}: missing recv window for active stream {sid}"))?;
        let sw = conn.stream_send_window(sid).ok_or_else(|| format!("{tag}: missing send window for active stream {sid}"))?;
        if rw > max_win || sw > max_win {
            return Err(format!("{tag}: stream {sid} window overflow rw={rw} sw={sw}"));
        }
    }
    if let Some(cur) = conn.remote_goaway_id() {
        if let Some(prev) = *prev_remote_goaway
            && cur > prev
        {
            return Err(format!("{tag}: remote GOAWAY last_stream_id increased from {prev} to {cur}"));
        }
        *prev_remote_goaway = Some(cur);
    }
    Ok(())
}

fn new_h2_stateful_pair() -> (H2Config, H2Connection, H2Connection) {
    let cfg = H2Config::new().with_max_concurrent_streams(8).with_enable_connect_protocol(true).with_enable_push(true).with_max_continuation_frames(8).with_max_control_frames(64);
    let mut srv = H2Connection::new(cfg);
    let mut cli = H2Connection::new_client(cfg);
    let mut wire = Vec::with_capacity(64);
    let _ = srv.feed_preface(CLIENT_PREFACE);
    let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire);
    let _ = srv.feed_frame(&wire);
    let _ = cli.feed_frame(&wire);
    (cfg, srv, cli)
}

fn fuzz_h2_stateful(rng: &mut Rng, steps: usize) -> Result<(), String> {
    let (cfg, mut srv, mut cli) = new_h2_stateful_pair();
    let mut srv_enc = HpackEncoder::new(4096);
    let mut cli_enc = HpackEncoder::new(4096);
    let (mut next_client_sid, mut next_push_sid) = (1u32, 2u32);
    let mut prev_srv_goaway = None;
    let mut prev_cli_goaway = None;
    let mut srv_open_streams: Vec<u32> = Vec::new();
    let mut cli_open_streams: Vec<u32> = Vec::new();
    let (mut wire, mut hblk, mut sbuf, mut tmp_out) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(64), Vec::with_capacity(128));
    let mut ok_frames = 0usize;

    for step in 0..steps {
        wire.clear();
        hblk.clear();
        sbuf.clear();
        let to_client = rng.below(4) == 0;
        let op = if step < 10 { step } else { rng.below(11) };

        if to_client && cli_open_streams.is_empty() && matches!(op, 1 | 2 | 3 | 4 | 5 | 6 | 9) {
            tmp_out.clear();
            if let Ok(sid) = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cli")], false, &mut tmp_out) {
                cli_open_streams.push(sid);
            }
        }

        match op {
            0 => {
                // SETTINGS (ACK or valid/adversarial parameter updates)
                if rng.below(3) == 0 {
                    let _ = encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut wire);
                } else {
                    let win = match rng.below(4) {
                        0 => 0,
                        1 => 1024,
                        2 => 65_535,
                        _ => MAX_WINDOW_SIZE,
                    };
                    let settings = [
                        Setting { id: SettingId::InitialWindowSize, value: win },
                        Setting { id: SettingId::MaxConcurrentStreams, value: 8 },
                        Setting { id: SettingId::HeaderTableSize, value: 2048 },
                        Setting { id: SettingId::EnablePush, value: u32::from(rng.below(2) == 0) },
                    ];
                    let _ = encode_settings(&settings, &mut sbuf);
                    let _ = encode_frame(&Frame::Settings { ack: false, payload: &sbuf }, &mut wire);
                }
            }
            1 => {
                // HEADERS (complete GET/POST/Extended CONNECT or server response on open client stream)
                let end_stream = rng.below(2) == 0;
                let sid = if to_client {
                    let s = cli_open_streams.last().copied().unwrap_or(1);
                    cli_enc.encode_into(&[(b":status", b"200"), (b"content-type", b"text/plain")], &mut hblk);
                    if end_stream {
                        cli_open_streams.retain(|&id| id != s);
                    }
                    s
                } else {
                    let s = next_client_sid;
                    next_client_sid = next_client_sid.saturating_add(2);
                    if rng.below(3) == 0 {
                        srv_enc.encode_into(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/ws")], &mut hblk);
                    } else {
                        let method: &[u8] = if rng.below(2) == 0 { b"GET" } else { b"POST" };
                        srv_enc.encode_into(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/items")], &mut hblk);
                    }
                    if !end_stream {
                        srv_open_streams.push(s);
                    }
                    s
                };
                let _ = encode_frame(&Frame::Headers { stream_id: sid, end_stream, end_headers: true, priority: None, header_block: &hblk, pad_len: 0 }, &mut wire);
            }
            2 => {
                // HEADERS + CONTINUATION sequence (and occasional illegal interleaving)
                let interleave = rng.below(4) == 0;
                let sid = if to_client {
                    let s = cli_open_streams.last().copied().unwrap_or(1);
                    if interleave {
                        HpackEncoder::new(0).encode_into(&[(b":status", b"200"), (b"x-seq", b"abc123")], &mut hblk);
                    } else {
                        cli_enc.encode_into(&[(b":status", b"200"), (b"x-seq", b"abc123")], &mut hblk);
                    }
                    s
                } else {
                    let s = next_client_sid;
                    next_client_sid = next_client_sid.saturating_add(2);
                    if interleave {
                        HpackEncoder::new(0).encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cont"), (b"x-seq", b"abc123")], &mut hblk);
                    } else {
                        srv_enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cont"), (b"x-seq", b"abc123")], &mut hblk);
                        srv_open_streams.push(s);
                    }
                    s
                };
                let split = (hblk.len() / 2).max(1).min(hblk.len());
                let _ = encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: false, priority: None, header_block: &hblk[..split], pad_len: 0 }, &mut wire);
                if interleave {
                    // Interleave PING inside CONTINUATION (must error cleanly, no panic)
                    let _ = encode_frame(&Frame::Ping { ack: false, opaque_data: *b"interlve" }, &mut wire);
                } else {
                    let _ = encode_frame(&Frame::Continuation { stream_id: sid, end_headers: true, header_block: &hblk[split..] }, &mut wire);
                }
            }
            3 => {
                // DATA (valid, padded, empty, or end_stream)
                let sid = if to_client { cli_open_streams.last().copied().unwrap_or(1) } else { srv_open_streams.last().copied().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1)) };
                let plen = rng.below(32);
                let payload: Vec<u8> = (0..plen).map(|i| b'a' + ((i + step) % 26) as u8).collect();
                let pad_len = if rng.below(3) == 0 { (rng.below(8)) as u8 } else { 0 };
                let end_stream = rng.below(2) == 0;
                if end_stream {
                    if to_client {
                        cli_open_streams.retain(|&id| id != sid);
                    } else {
                        srv_open_streams.retain(|&id| id != sid);
                    }
                }
                let _ = encode_frame(&Frame::Data { stream_id: sid, end_stream, data: &payload, pad_len }, &mut wire);
            }
            4 => {
                // WINDOW_UPDATE (connection or stream, small or overflow)
                let sid = if rng.below(2) == 0 {
                    0
                } else if to_client {
                    cli_open_streams.last().copied().unwrap_or(1)
                } else {
                    srv_open_streams.last().copied().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1))
                };
                let inc = match rng.below(4) {
                    0 => 0,
                    1 => 16,
                    2 => 4096,
                    _ => MAX_WINDOW_SIZE,
                };
                let _ = encode_frame(&Frame::WindowUpdate { stream_id: sid, increment: inc }, &mut wire);
            }
            5 => {
                // PRIORITY_UPDATE (RFC 9218)
                let sid = if to_client { cli_open_streams.last().copied().unwrap_or(1) } else { srv_open_streams.last().copied().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1)) };
                let pval: &[u8] = match rng.below(4) {
                    0 => b"u=0, i",
                    1 => b"u=7",
                    2 => b"u=3, i=?0",
                    _ => b"u=99, bad\x00",
                };
                let _ = encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: sid, priority_field_value: pval }, &mut wire);
            }
            6 => {
                // RST_STREAM
                let sid = if to_client { cli_open_streams.pop().unwrap_or(1) } else { srv_open_streams.pop().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1)) };
                let code = if rng.below(2) == 0 { ErrorCode::Cancel } else { ErrorCode::NoError };
                let _ = encode_frame(&Frame::RstStream { stream_id: sid, error_code: code }, &mut wire);
            }
            7 => {
                // GOAWAY
                let last_id = if to_client { cli_open_streams.last().copied().unwrap_or(0) } else { next_client_sid.saturating_sub(2) };
                let _ = encode_frame(&Frame::GoAway { last_stream_id: last_id, error_code: ErrorCode::NoError, debug_data: b"drain" }, &mut wire);
            }
            8 => {
                // PING
                let ack = rng.below(2) == 0;
                let _ = encode_frame(&Frame::Ping { ack, opaque_data: (step as u64).to_be_bytes() }, &mut wire);
            }
            9 => {
                // PUSH_PROMISE (valid on client or illegal on server without desyncing srv_enc)
                let assoc = if to_client { cli_open_streams.last().copied().unwrap_or(1) } else { srv_open_streams.last().copied().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1)) };
                let promised = if to_client {
                    let p = next_push_sid;
                    next_push_sid = next_push_sid.saturating_add(2);
                    cli_enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/pushed")], &mut hblk);
                    p
                } else {
                    HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/pushed")], &mut hblk);
                    next_push_sid
                };
                let _ = encode_frame(&Frame::PushPromise { stream_id: assoc, end_headers: true, promised_stream_id: promised, header_block: &hblk, pad_len: 0 }, &mut wire);
            }
            _ => {
                // Unexpected CONTINUATION or raw mutated frame header
                let mut fh = [0u8; 9];
                let _ = FrameHeader { length: 1, frame_type: FrameType::Continuation, flags: 0x04, stream_id: 1 }.encode(&mut fh);
                wire.extend_from_slice(&fh);
                wire.push(0x82);
            }
        }

        let (conn, prev_ga, label) = if to_client { (&mut cli, &mut prev_cli_goaway, "h2_cli") } else { (&mut srv, &mut prev_srv_goaway, "h2_srv") };
        let mut pos = 0usize;
        let mut reset_needed = false;
        while pos < wire.len() {
            match conn.feed_frame(&wire[pos..]) {
                Ok((_, n)) => {
                    if n == 0 || pos + n > wire.len() {
                        return Err(format!("{label}: invalid consumed length n={n} rem={}", wire.len() - pos));
                    }
                    ok_frames += 1;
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
        check_h2_conn_invariants(label, conn, cfg.max_concurrent_streams, prev_ga)?;
        if reset_needed {
            let (_, fresh_srv, fresh_cli) = new_h2_stateful_pair();
            if to_client {
                cli = fresh_cli;
                cli_enc = HpackEncoder::new(4096);
                prev_cli_goaway = None;
                next_push_sid = 2;
                cli_open_streams.clear();
            } else {
                srv = fresh_srv;
                srv_enc = HpackEncoder::new(4096);
                prev_srv_goaway = None;
                next_client_sid = 1;
                srv_open_streams.clear();
            }
        }
    }
    if steps >= 16 && ok_frames == 0 {
        return Err("h2 stateful fuzzer made zero accepted frame progress".into());
    }
    Ok(())
}

fn h3_stateful_cfg(role: H3Role) -> H3Config {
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

fn check_h3_conn_invariants(tag: &str, conn: &H3Connection, cfg: &H3Config) -> Result<(), String> {
    if conn.active_stream_count() > cfg.max_concurrent_streams as usize {
        return Err(format!("{tag}: active_stream_count {} > {}", conn.active_stream_count(), cfg.max_concurrent_streams));
    }
    let max_wt = cfg.webtransport_max_sessions.max(cfg.wt_max_sessions) as usize;
    if conn.active_webtransport_session_count() > max_wt {
        return Err(format!("{tag}: active_webtransport_session_count {} > {max_wt}", conn.active_webtransport_session_count()));
    }
    if conn.capsule_buffered_bytes() > cfg.max_frame_payload_size {
        return Err(format!("{tag}: capsule_buffered_bytes {} > {}", conn.capsule_buffered_bytes(), cfg.max_frame_payload_size));
    }
    if conn.qpack().blocked_stream_count() > cfg.qpack_blocked_streams as usize {
        return Err(format!("{tag}: qpack blocked_stream_count {} > {}", conn.qpack().blocked_stream_count(), cfg.qpack_blocked_streams));
    }
    if conn.qpack().dynamic_table().size() > cfg.qpack_max_table_capacity {
        return Err(format!("{tag}: qpack dynamic_table size {} > {}", conn.qpack().dynamic_table().size(), cfg.qpack_max_table_capacity));
    }
    if conn.tracked_push_id_count() > 256 {
        return Err(format!("{tag}: tracked_push_id_count {} > 256", conn.tracked_push_id_count()));
    }
    Ok(())
}

fn new_h3_stateful_pair() -> (H3Config, H3Config, H3Connection, H3Connection) {
    let srv_cfg = h3_stateful_cfg(H3Role::Server);
    let cli_cfg = h3_stateful_cfg(H3Role::Client);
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

fn fuzz_h3_stateful(rng: &mut Rng, steps: usize) -> Result<(), String> {
    let (srv_cfg, cli_cfg, mut srv, mut cli) = new_h3_stateful_pair();
    let mut qenc = QpackEncoder::new(4096, true);
    let (mut next_req_sid, mut next_push_id, mut next_push_sid) = (0u64, 0u64, 15u64);
    let mut pending_qpack_es = Vec::with_capacity(128);
    let (mut wire, mut fsec, mut es, mut dec_inst, mut dgram) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(128), Vec::with_capacity(32), Vec::with_capacity(128));
    let mut ok_ops = 0usize;

    for step in 0..steps {
        wire.clear();
        fsec.clear();
        es.clear();
        dec_inst.clear();
        dgram.clear();
        let mut reset_srv = false;
        let mut reset_cli = false;
        let op = if step < 8 { step } else { rng.below(9) };

        match op {
            0 => {
                // Control stream frames (MAX_PUSH_ID, GOAWAY, CANCEL_PUSH, PRIORITY_UPDATE, GREASE, illegal DATA)
                let frame = match rng.below(5) {
                    0 => H3Frame::MaxPushId { push_id: next_push_id.saturating_add(4) },
                    1 => H3Frame::GoAway { id: next_req_sid },
                    2 => H3Frame::CancelPush { push_id: next_push_id },
                    3 => H3Frame::Unknown { frame_type: 0x21, payload: b"grease" },
                    _ => H3Frame::Data { payload: b"bad-on-ctrl" },
                };
                let _ = encode_h3_frame(&frame, &mut wire);
                match srv.feed_control_frame(&wire) {
                    Ok(_) => ok_ops += 1,
                    Err(e) if e.is_connection_error() => reset_srv = true,
                    Err(_) => {}
                }
            }
            1 => {
                // QPACK encoder stream updates + dynamic-table request HEADERS (with delayed/blocked delivery, never dropped)
                if !pending_qpack_es.is_empty() {
                    if let Err(e) = srv.feed_qpack_encoder_stream(&pending_qpack_es)
                        && e.is_connection_error()
                    {
                        reset_srv = true;
                    }
                    pending_qpack_es.clear();
                }
                if !reset_srv {
                    let sid = next_req_sid;
                    next_req_sid = next_req_sid.saturating_add(4);
                    let val = format!("dyn-v-{step}");
                    qenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"h3.local"), (b":path", b"/qpack"), (b"x-dyn", val.as_bytes())], &mut fsec, Some(&mut es));
                    let delay_es = rng.below(4) == 0;
                    if !es.is_empty() && !delay_es {
                        match srv.feed_qpack_encoder_stream(&es) {
                            Ok(_) => ok_ops += 1,
                            Err(e) if e.is_connection_error() => reset_srv = true,
                            Err(_) => {}
                        }
                    }
                    if !reset_srv {
                        let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire);
                        match srv.feed_request_frame(sid, &wire, rng.below(2) == 0) {
                            Ok(_) => ok_ops += 1,
                            Err(e) if e.is_connection_error() => reset_srv = true,
                            Err(_) => {}
                        }
                    }
                    if !reset_srv && delay_es && !es.is_empty() {
                        pending_qpack_es.extend_from_slice(&es);
                    }
                }
            }
            2 => {
                // QPACK decoder stream instructions (valid & adversarial)
                let inst = match rng.below(3) {
                    0 => QpackDecoderInstruction::SectionAck(next_req_sid.saturating_sub(4)),
                    1 => QpackDecoderInstruction::StreamCancellation(next_req_sid.saturating_sub(4)),
                    _ => QpackDecoderInstruction::InsertCountIncrement(rng.below(3) as u64),
                };
                let _ = encode_decoder_instruction_into(inst, &mut dec_inst);
                match srv.feed_qpack_decoder_stream(&dec_inst) {
                    Ok(_) => ok_ops += 1,
                    Err(e) if e.is_connection_error() => reset_srv = true,
                    Err(_) => {}
                }
            }
            3 => {
                // Request DATA + trailers on active request stream
                let sid = next_req_sid.saturating_sub(4);
                let payload = b"h3-data-chunk";
                let _ = encode_h3_frame(&H3Frame::Data { payload }, &mut wire);
                match srv.feed_request_frame(sid, &wire, false) {
                    Ok(_) => ok_ops += 1,
                    Err(e) if e.is_connection_error() => reset_srv = true,
                    Err(_) => {}
                }
                if !reset_srv {
                    wire.clear();
                    QpackEncoder::new(0, false).encode_field_section(&[(b"x-trl", b"ok")], &mut fsec, None);
                    let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire);
                    match srv.feed_request_frame(sid, &wire, true) {
                        Ok(_) => ok_ops += 1,
                        Err(e) if e.is_connection_error() => reset_srv = true,
                        Err(_) => {}
                    }
                }
            }
            4 => {
                // Push stream lifecycle on client connection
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
                        ok_ops += 1;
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
                    if let Err(e) = cli.feed_push_frame(psid, &wire, false)
                        && e.is_connection_error()
                    {
                        reset_cli = true;
                    }
                }
                if !reset_cli {
                    wire.clear();
                    let _ = encode_h3_frame(&H3Frame::Data { payload: b"push-body" }, &mut wire);
                    if let Err(e) = cli.feed_push_frame(psid, &wire, true)
                        && e.is_connection_error()
                    {
                        reset_cli = true;
                    }
                    let _ = cli.finish_push_stream(psid);
                }
            }
            5 => {
                // Register WebTransport session + bind uni/bidi WT streams
                let sid = next_req_sid;
                next_req_sid = next_req_sid.saturating_add(4);
                QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"h3.local"), (b":path", b"/wt")], &mut fsec, None);
                let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire);
                match srv.feed_request_frame(sid, &wire, false) {
                    Ok(_) => {
                        ok_ops += 1;
                        let _ = srv.register_webtransport_session(sid);
                    }
                    Err(e) if e.is_connection_error() => reset_srv = true,
                    Err(_) => {}
                }
            }
            6 => {
                // RFC 9297 Capsule stream feeding (including partial chunks)
                let sid = next_req_sid.saturating_sub(4);
                let cap = match rng.below(4) {
                    0 => Capsule::Datagram { payload: b"cap-dgram" },
                    1 => Capsule::WtMaxData { max_data: 4096 },
                    2 => Capsule::DrainWebTransportSession,
                    _ => Capsule::Unknown { capsule_type: 0x21, value: b"ext" },
                };
                let _ = encode_capsule(&cap, &mut wire);
                let split = (wire.len() / 2).max(1).min(wire.len());
                if let Err(e) = srv.feed_capsule_data(sid, &wire[..split], false, |_, _| {})
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
                if !reset_srv
                    && let Err(e) = srv.feed_capsule_data(sid, &wire[split..], false, |_, _| {})
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
            7 => {
                // RFC 9297 HTTP/3 datagram encode/decode + feed_datagram
                let sid = next_req_sid.saturating_sub(4);
                let payload = b"h3-dgram-payload";
                if encode_h3_datagram(sid, payload, &mut dgram).is_ok() {
                    let (dsid, dpl) = decode_h3_datagram(&dgram).map_err(|e| format!("h3 dgram rt decode: {e:?}"))?;
                    if dsid != sid || dpl != payload {
                        return Err(format!("h3 dgram rt mismatch: ({dsid}, {dpl:?})"));
                    }
                    match srv.feed_datagram(&dgram) {
                        Ok(_) => ok_ops += 1,
                        Err(e) if e.is_connection_error() => reset_srv = true,
                        Err(_) => {}
                    }
                }
            }
            _ => {
                // Adversarial mutated control/request bytes
                let len = 1 + rng.below(24);
                wire.extend((0..len).map(|_| rng.next_u64() as u8));
                if let Err(e) = srv.feed_request_frame(next_req_sid, &wire, rng.below(2) == 0)
                    && e.is_connection_error()
                {
                    reset_srv = true;
                }
            }
        }

        check_h3_conn_invariants("h3_srv", &srv, &srv_cfg)?;
        check_h3_conn_invariants("h3_cli", &cli, &cli_cfg)?;
        if reset_srv {
            let (_, _, fresh_srv, _) = new_h3_stateful_pair();
            srv = fresh_srv;
            qenc = QpackEncoder::new(4096, true);
            next_req_sid = 0;
            pending_qpack_es.clear();
        }
        if reset_cli {
            let (_, _, _, fresh_cli) = new_h3_stateful_pair();
            cli = fresh_cli;
            next_push_id = 0;
            next_push_sid = 15;
        }
    }
    if steps >= 16 && ok_ops == 0 {
        return Err("h3 stateful fuzzer made zero accepted progress".into());
    }
    Ok(())
}

fn fuzz_quic_stateful(rng: &mut Rng, steps: usize) -> Result<(), String> {
    let policy = match rng.below(3) {
        0 => ZeroRttPolicy::Disabled,
        1 => ZeroRttPolicy::RejectNonIdempotent,
        _ => ZeroRttPolicy::AllowAll,
    };
    let mut ql = QuicLifecycle::new(policy);
    let mut gso = QuicGsoBatcher::new(4);
    let (mut recv_pre_val, mut sent_pre_val) = (0u64, 0u64);
    let dcid = *b"quicdcid";
    let scid = *b"quicscid";
    let mut pkt = Vec::with_capacity(2048);

    // Varint boundary + edge-case round-trip invariants
    for &v in &[0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, MAX_VARINT] {
        let mut vb = [0u8; 8];
        let n = encode_varint(v, &mut vb).map_err(|e| format!("quic varint encode {v}: {e:?}"))?;
        let (dv, dn) = decode_varint(&vb[..n]).map_err(|e| format!("quic varint decode {v}: {e:?}"))?;
        let (mv, mn) = decode_varint_minimal(&vb[..n]).map_err(|e| format!("quic varint minimal {v}: {e:?}"))?;
        if (dv, dn) != (v, n) || (mv, mn) != (v, n) {
            return Err(format!("quic varint mismatch for {v}: ({dv},{dn}) vs ({mv},{mn})"));
        }
    }

    for step in 0..steps {
        pkt.clear();
        let op = if step < 8 { step } else { rng.below(9) };
        match op {
            0 => {
                // Initial packet (<1200B must fail with InitialDatagramTooSmall; >=1200B succeeds)
                let hdr = QuicPacketHeader::Initial { version: 1, dcid: &dcid, scid: &scid, token: &[], payload_len: 16, pn_len: 2 };
                encode_quic_packet_header(&hdr, &mut pkt).map_err(|e| format!("encode Initial: {e:?}"))?;
                pkt.resize(pkt.len() + 16, 0xaa);
                let small_ok = ql.on_client_initial(pkt.len(), &hdr);
                if !ql.is_closed() && !ql.handshake_confirmed() && small_ok != Err(H3Error::InitialDatagramTooSmall) {
                    return Err(format!("expected InitialDatagramTooSmall for {}B Initial, got {small_ok:?}", pkt.len()));
                }
                let big_len = 1200 + rng.below(64);
                let res = ql.on_client_initial(big_len, &hdr);
                if res.is_ok() && !ql.address_validated() {
                    recv_pre_val = recv_pre_val.saturating_add(big_len as u64);
                }
            }
            1 => {
                // Coalesced UDP datagram: Initial + 0-RTT + Handshake + Short 1-RTT
                let h_init = QuicPacketHeader::Initial { version: 1, dcid: &dcid, scid: &scid, token: &[], payload_len: 8, pn_len: 1 };
                let h_0rtt = QuicPacketHeader::ZeroRtt { version: 1, dcid: &dcid, scid: &scid, payload_len: 6, pn_len: 2 };
                let h_hs = QuicPacketHeader::Handshake { version: 1, dcid: &dcid, scid: &scid, payload_len: 4, pn_len: 1 };
                let h_1rtt = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: rng.below(2) == 0, pn_len: 1, dcid: &dcid };
                encode_quic_packet_header(&h_init, &mut pkt).map_err(|e| format!("coalesce init: {e:?}"))?;
                pkt.extend_from_slice(&[1u8; 8]);
                encode_quic_packet_header(&h_0rtt, &mut pkt).map_err(|e| format!("coalesce 0rtt: {e:?}"))?;
                pkt.extend_from_slice(&[2u8; 6]);
                encode_quic_packet_header(&h_hs, &mut pkt).map_err(|e| format!("coalesce hs: {e:?}"))?;
                pkt.extend_from_slice(&[3u8; 4]);
                encode_quic_packet_header(&h_1rtt, &mut pkt).map_err(|e| format!("coalesce 1rtt: {e:?}"))?;
                pkt.extend_from_slice(&[4u8; 10]);

                let mut total_bytes = 0usize;
                let mut count = 0usize;
                for item in iter_coalesced_quic_packets(&pkt, dcid.len()) {
                    let cp = item.map_err(|e| format!("coalesced iter failed: {e:?}"))?;
                    total_bytes += cp.raw.len();
                    count += 1;
                    let (re_hdr, _) = parse_quic_packet_header(cp.raw, dcid.len()).map_err(|e| format!("reparse coalesced: {e:?}"))?;
                    if re_hdr != cp.header {
                        return Err("coalesced packet header reparse mismatch".into());
                    }
                }
                if count != 4 || total_bytes != pkt.len() {
                    return Err(format!("coalesced count/len mismatch: count={count} bytes={total_bytes}/{}", pkt.len()));
                }
            }
            2 => {
                // 0-RTT packet + method replay safety checks
                let h_0rtt = QuicPacketHeader::ZeroRtt { version: 1, dcid: &dcid, scid: &scid, payload_len: 8, pn_len: 2 };
                let _ = ql.on_zero_rtt_packet(&h_0rtt);
                let safe_ok = ql.check_method_allowed_at_level(EncryptionLevel::ZeroRtt, b"GET").is_ok();
                let unsafe_ok = ql.check_method_allowed_at_level(EncryptionLevel::ZeroRtt, b"POST").is_ok();
                match policy {
                    ZeroRttPolicy::Disabled if safe_ok || unsafe_ok => return Err("0-RTT Disabled permitted method".into()),
                    ZeroRttPolicy::RejectNonIdempotent if !safe_ok || unsafe_ok => return Err("0-RTT RejectNonIdempotent violated".into()),
                    ZeroRttPolicy::AllowAll if !safe_ok || !unsafe_ok => return Err("0-RTT AllowAll rejected method".into()),
                    _ => {}
                }
            }
            3 => {
                // Anti-amplification 3x budget enforcement before & after validation
                if !ql.address_validated() {
                    let rx = 100 + rng.below(300);
                    ql.record_received_bytes(rx);
                    recv_pre_val = recv_pre_val.saturating_add(rx as u64);
                    let expected_budget = recv_pre_val.saturating_mul(3).saturating_sub(sent_pre_val);
                    if ql.remaining_amplification_budget() != expected_budget {
                        return Err(format!("amplification budget mismatch: got {} expected {expected_budget}", ql.remaining_amplification_budget()));
                    }
                    let over = (expected_budget as usize).saturating_add(1);
                    if !ql.is_closed() && ql.record_sent_bytes(over) != Err(H3Error::AntiAmplificationLimit) {
                        return Err("expected AntiAmplificationLimit when exceeding 3x budget".into());
                    }
                    let send_ok = (expected_budget as usize).min(64);
                    if !ql.is_closed() && send_ok > 0 {
                        ql.record_sent_bytes(send_ok).map_err(|e| format!("within-budget send failed: {e:?}"))?;
                        sent_pre_val = sent_pre_val.saturating_add(send_ok as u64);
                    }
                } else if ql.remaining_amplification_budget() != u64::MAX {
                    return Err("validated address must have unlimited amplification budget".into());
                }
            }
            4 => {
                // ALPN negotiation + Handshake + Confirm (0-RTT -> 1-RTT transition)
                if !ql.is_closed() {
                    if ql.on_handshake_alpn(b"h2").is_ok() {
                        return Err("QUIC accepted invalid ALPN h2".into());
                    }
                    let _ = ql.on_handshake_alpn(b"h3");
                    let h_hs = QuicPacketHeader::Handshake { version: 1, dcid: &dcid, scid: &scid, payload_len: 4, pn_len: 1 };
                    let _ = ql.on_client_handshake(&h_hs);
                    let _ = ql.confirm_handshake();
                }
            }
            5 => {
                // 1-RTT Short header + key phase flip + GSO batching with independent budget accounting
                let kp = rng.below(2) == 0;
                let h_1rtt = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: kp, pn_len: 1, dcid: &dcid };
                let _ = ql.on_short_header_with_pn(&h_1rtt, step as u64 + 1);
                let _ = gso.try_push(&[0x40; 32], EncryptionLevel::OneRtt, kp, Some(&ql));
                if !gso.is_empty() && rng.below(2) == 0 {
                    let was_unvalidated = !ql.address_validated();
                    if let Ok(Some(drained)) = gso.drain_with(Some(&mut ql), |seg| Ok::<_, H3Error>(seg.data.len()))
                        && was_unvalidated
                        && !ql.address_validated()
                    {
                        sent_pre_val = sent_pre_val.saturating_add(drained as u64);
                        let expected_budget = recv_pre_val.saturating_mul(3).saturating_sub(sent_pre_val);
                        if ql.remaining_amplification_budget() != expected_budget {
                            return Err(format!("GSO amplification budget mismatch: got {} expected {expected_budget}", ql.remaining_amplification_budget()));
                        }
                    }
                }
            }
            6 => {
                // Path challenge / address validation / migration (sync per-path amplification reset)
                if !ql.is_closed() {
                    if ql.on_path_challenge().is_ok() {
                        recv_pre_val = 0;
                        sent_pre_val = 0;
                    }
                    if rng.below(2) == 0 {
                        ql.validate_address();
                        let _ = ql.on_path_response_migrated();
                    }
                }
            }
            7 => {
                // CONNECTION_CLOSE frame roundtrip + stateless reset detection
                let cc = ConnectionCloseFrame::Application { error_code: 0x0100, reason: b"done" };
                encode_connection_close(&cc, &mut pkt).map_err(|e| format!("encode CC: {e:?}"))?;
                let (dec_cc, consumed) = parse_connection_close(&pkt).map_err(|e| format!("decode CC: {e:?}"))?;
                if dec_cc != cc || consumed != pkt.len() {
                    return Err("CONNECTION_CLOSE roundtrip mismatch".into());
                }
                let mut reset_dg = vec![0x41u8; 32];
                let tok = [0x5au8; 16];
                reset_dg[16..].copy_from_slice(&tok);
                if !detect_stateless_reset(&reset_dg, &tok) {
                    return Err("stateless reset detection failed".into());
                }
                if rng.below(4) == 0 {
                    ql.on_connection_close(&cc);
                    if !ql.is_closed() {
                        return Err("QuicLifecycle not closed after on_connection_close".into());
                    }
                    // Reset lifecycle for remaining steps
                    ql = QuicLifecycle::new(policy);
                    gso.clear();
                    recv_pre_val = 0;
                    sent_pre_val = 0;
                }
            }
            _ => {
                // Mutated coalesced datagram edge cases (must never panic)
                let len = rng.below(64);
                pkt.extend((0..len).map(|_| rng.next_u64() as u8));
                let mut consumed = 0usize;
                for item in iter_coalesced_quic_packets(&pkt, 8) {
                    match item {
                        Ok(cp) => consumed += cp.raw.len(),
                        Err(_) => break,
                    }
                }
                if consumed > pkt.len() {
                    return Err(format!("coalesced consumed {consumed} > len {}", pkt.len()));
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct WtMemTransport {
    uni: Vec<(u64, Vec<u8>, bool)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    dgrams: Vec<Vec<u8>>,
}

impl WtMemTransport {
    fn is_empty(&self) -> bool {
        self.uni.is_empty() && self.bidi.is_empty() && self.dgrams.is_empty()
    }

    fn drain_to(&mut self, dst: &mut H3TransportDriver, dst_tx: &mut Self) {
        for (sid, data, fin) in std::mem::take(&mut self.uni) {
            let _ = dst.process_event(dst_tx, TransportEvent::UniStreamData { stream_id: sid, data: &data, fin }, |_, _| {});
        }
        for (sid, data, fin) in std::mem::take(&mut self.bidi) {
            let _ = dst.process_event(dst_tx, TransportEvent::BidiStreamData { stream_id: sid, data: &data, fin }, |_, _| {});
        }
        for dg in std::mem::take(&mut self.dgrams) {
            let _ = dst.process_event(dst_tx, TransportEvent::Datagram { data: &dg }, |_, _| {});
        }
    }
}

fn drain_wt_pair(cli: &mut H3TransportDriver, cli_tx: &mut WtMemTransport, srv: &mut H3TransportDriver, srv_tx: &mut WtMemTransport) {
    for _ in 0..8 {
        if cli_tx.is_empty() && srv_tx.is_empty() {
            break;
        }
        if !cli_tx.is_empty() {
            cli_tx.drain_to(srv, srv_tx);
        }
        if !srv_tx.is_empty() {
            srv_tx.drain_to(cli, cli_tx);
        }
    }
}

impl QuicTransport for WtMemTransport {
    type Error = ();
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((stream_id, data.to_vec(), false));
        Ok(data.len())
    }
    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.uni.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.dgrams.push(data.to_vec());
        Ok(data.len())
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(1200)
    }
}

fn wt_stateful_cfg(role: H3Role) -> H3Config {
    H3Config::new()
        .with_role(role)
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(3)
        .with_wt_enabled(true)
        .with_wt_max_sessions(3)
        .with_wt_initial_max_data(256)
        .with_wt_initial_max_streams_uni(3)
        .with_wt_initial_max_streams_bidi(3)
        .with_wt_max_buffered_streams(4)
        .with_wt_max_buffered_streams_per_session(2)
        .with_max_total_buffered_bytes(8192)
}

fn check_wt_driver_invariants(tag: &str, drv: &H3TransportDriver, cfg: &H3Config, sessions: &[u64]) -> Result<(), String> {
    let conn = drv.connection();
    let max_sess = cfg.webtransport_max_sessions.max(cfg.wt_max_sessions) as usize;
    if conn.active_webtransport_session_count() > max_sess {
        return Err(format!("{tag}: active_webtransport_session_count {} > {max_sess}", conn.active_webtransport_session_count()));
    }
    if drv.buffered_webtransport_stream_count() > cfg.wt_max_buffered_streams {
        return Err(format!("{tag}: buffered_webtransport_stream_count {} > {}", drv.buffered_webtransport_stream_count(), cfg.wt_max_buffered_streams));
    }
    if drv.buffered_stream_bytes() > cfg.max_total_buffered_bytes {
        return Err(format!("{tag}: buffered_stream_bytes {} > {}", drv.buffered_stream_bytes(), cfg.max_total_buffered_bytes));
    }
    for &sid in sessions {
        if let Some(fc) = conn.webtransport_flow_control(sid) {
            if fc.enforced_local && (fc.local_data_recv > fc.local_max_data || fc.local_streams_uni_recv > fc.local_max_streams_uni || fc.local_streams_bidi_recv > fc.local_max_streams_bidi) {
                return Err(format!("{tag}: session {sid} local flow-control exceeded: {fc:?}"));
            }
            if fc.enforced_peer && (fc.peer_data_sent > fc.peer_max_data || fc.peer_streams_uni_sent > fc.peer_max_streams_uni || fc.peer_streams_bidi_sent > fc.peer_max_streams_bidi) {
                return Err(format!("{tag}: session {sid} peer flow-control exceeded: {fc:?}"));
            }
        }
    }
    Ok(())
}

fn fuzz_wt_stateful(rng: &mut Rng, steps: usize) -> Result<(), String> {
    let cli_cfg = wt_stateful_cfg(H3Role::Client);
    let srv_cfg = wt_stateful_cfg(H3Role::Server);
    let mut cli = H3TransportDriver::new(H3Connection::new(cli_cfg));
    let mut srv = H3TransportDriver::new(H3Connection::new(srv_cfg));
    let (mut cli_tx, mut srv_tx) = (WtMemTransport::default(), WtMemTransport::default());

    for (d, tx) in [(&mut cli, &mut cli_tx), (&mut srv, &mut srv_tx)] {
        let _ = d.process_event(tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {});
        let _ = d.process_event(tx, TransportEvent::HandshakeConfirmed, |_, _| {});
    }
    let _ = cli.open_local_control_stream(&mut cli_tx, 2);
    let _ = srv.open_local_control_stream(&mut srv_tx, 3);
    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);

    let mut sessions = Vec::new();
    let (mut next_bidi_sid, mut next_uni_sid) = (0u64, 6u64);
    let mut cap_wire = Vec::with_capacity(128);

    for step in 0..steps {
        let op = if step < 8 { step } else { rng.below(9) };
        match op {
            0 => {
                // Open a new WebTransport session (exercises max_sessions cap when > 3)
                let sid = next_bidi_sid;
                next_bidi_sid = next_bidi_sid.saturating_add(4);
                let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.local"), (b":path", b"/session")];
                if cli.send_request(&mut cli_tx, sid, wt_req, None, false).is_ok() {
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    if srv.send_response(&mut srv_tx, sid, &[(b":status", b"200")], None, false).is_ok() {
                        drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                        sessions.push(sid);
                    }
                }
            }
            1 => {
                // Open and send data on a WebTransport uni stream (exercises uni stream cap & data flow control)
                if let Some(&sess) = sessions.last() {
                    let usid = next_uni_sid;
                    next_uni_sid = next_uni_sid.saturating_add(4);
                    let _ = cli.open_webtransport_uni_stream(&mut cli_tx, usid, sess);
                    let chunk_len = 8 + rng.below(48);
                    let payload = vec![b'u'; chunk_len];
                    let _ = cli.send_webtransport_uni_data(&mut cli_tx, usid, &payload, rng.below(2) == 0);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            2 => {
                // Open and send data on a WebTransport bidi stream (exercises bidi stream cap & data flow control)
                if let Some(&sess) = sessions.last() {
                    let bsid = next_bidi_sid;
                    next_bidi_sid = next_bidi_sid.saturating_add(4);
                    let _ = cli.open_webtransport_bidi_stream(&mut cli_tx, bsid, sess);
                    let chunk_len = 8 + rng.below(48);
                    let payload = vec![b'b'; chunk_len];
                    let _ = cli.send_webtransport_bidi_data(&mut cli_tx, bsid, &payload, rng.below(2) == 0);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            3 => {
                // Capsule framing round-trip + whole vs 1-byte split CapsuleReader parity
                cap_wire.clear();
                let cap = match rng.below(7) {
                    0 => Capsule::Datagram { payload: b"wt-cap-dg" },
                    1 => Capsule::WtMaxData { max_data: 512 + (step as u64) * 32 },
                    2 => Capsule::WtMaxStreamsUni { max_streams: 4 + (step as u64 % 4) },
                    3 => Capsule::WtMaxStreamsBidi { max_streams: 4 + (step as u64 % 4) },
                    4 => Capsule::WtDataBlocked { limit: 256 },
                    5 => Capsule::WtStreamsBlockedUni { limit: 3 },
                    _ => Capsule::WtStreamsBlockedBidi { limit: 3 },
                };
                encode_capsule(&cap, &mut cap_wire).map_err(|e| format!("wt encode capsule: {e:?}"))?;
                let (dec_cap, n) = decode_webtransport_capsule(&cap_wire, 65_536).map_err(|e| format!("wt decode capsule: {e:?}"))?;
                if dec_cap != cap || n != cap_wire.len() {
                    return Err(format!("wt capsule rt mismatch: {dec_cap:?} vs {cap:?}"));
                }
                let mut reader = CapsuleReader::new(65_536);
                let mut split_count = 0usize;
                for b in &cap_wire {
                    reader.feed_webtransport(std::slice::from_ref(b), |_| split_count += 1).map_err(|e| format!("wt capsule split feed: {e:?}"))?;
                }
                if split_count != 1 {
                    return Err(format!("wt capsule 1-byte split expected 1 capsule, got {split_count}"));
                }
                if let Some(&sess) = sessions.last() {
                    let _ = cli.send_capsule(&mut cli_tx, sess, &cap, false);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    if let Capsule::Datagram { .. } = cap {
                        let _ = decode_capsule(&cap_wire, 65_536);
                    }
                }
            }
            4 => {
                // Early/reordered WebTransport uni stream targeting an unopened future session ID
                let future_sess = next_bidi_sid.saturating_add(4);
                let usid = next_uni_sid;
                next_uni_sid = next_uni_sid.saturating_add(4);
                let mut raw_hdr = Vec::with_capacity(24);
                let mut vbuf = [0u8; 8];
                if let Ok(n) = encode_varint(0x54, &mut vbuf) {
                    raw_hdr.extend_from_slice(&vbuf[..n]);
                }
                if let Ok(n) = encode_varint(future_sess, &mut vbuf) {
                    raw_hdr.extend_from_slice(&vbuf[..n]);
                }
                raw_hdr.extend_from_slice(b"early");
                let _ = cli_tx.send_uni_stream(usid, &raw_hdr);
                drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
            }
            5 => {
                // RFC 9297 datagram over WebTransport session
                if let Some(&sess) = sessions.last() {
                    let _ = cli.send_datagram(&mut cli_tx, sess, b"wt-dgram");
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            6 => {
                // Drain WebTransport session
                if let Some(&sess) = sessions.first() {
                    let _ = srv.drain_webtransport_session(&mut srv_tx, sess);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
            7 => {
                // Close WebTransport session cleanly
                if let Some(sess) = sessions.first().copied() {
                    let _ = cli.close_webtransport_session_with_error(&mut cli_tx, sess, (step as u32) & 0xff, b"close");
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    cli.close_webtransport_session(&mut cli_tx, sess);
                    srv.close_webtransport_session(&mut srv_tx, sess);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                    sessions.remove(0);
                }
            }
            _ => {
                // Send flow-control credit update from server to client
                if let Some(&sess) = sessions.last() {
                    let _ = srv.send_capsule(&mut srv_tx, sess, &Capsule::WtMaxData { max_data: 1024 }, false);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx);
                }
            }
        }

        check_wt_driver_invariants("wt_cli", &cli, &cli_cfg, &sessions)?;
        check_wt_driver_invariants("wt_srv", &srv, &srv_cfg, &sessions)?;
    }
    Ok(())
}

fn run_stateful_mode(mode_idx: usize, rng: &mut Rng, steps: usize) -> Result<(), String> {
    match mode_idx {
        0 => fuzz_h2_stateful(rng, steps),
        1 => fuzz_h3_stateful(rng, steps),
        2 => fuzz_quic_stateful(rng, steps),
        3 => fuzz_wt_stateful(rng, steps),
        _ => Err(format!("unknown stateful mode index {mode_idx}")),
    }
}

fn run_fuzz_all(iters: usize, seed: u64) -> FuzzAllReport {
    let seeds = all_oracle_seeds();
    kani_proofs::run_smoke_checks();
    let (mut rng, mut r, mut shown, mut buf) = (Rng(seed.max(1)), FuzzAllReport::default(), [0usize; TOTAL_MODE_COUNT], Vec::with_capacity(256));
    if let Err(e) = verify_static_protocol_invariants() {
        log_capped(&mut r.fails[MODE_H3], &mut shown[MODE_H3], 5, || format!("STATIC-PROTO {e}"));
    }
    for (mode, spec) in ORACLE_MODES.iter().enumerate() {
        for &s in seeds[mode] {
            r.totals[mode] += 1;
            if let Err(e) = (spec.verify)(s) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{}-SEED {e} buf={s:?}", spec.name));
            }
        }
    }
    // Deterministic baseline run for every structure-aware stateful protocol mode
    for (sm, name) in STATEFUL_MODE_NAMES.iter().enumerate() {
        let mode = ORACLE_MODE_COUNT + sm;
        r.totals[mode] += 1;
        let mut seed_rng = Rng(seed.wrapping_add((sm as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).max(1));
        if let Err(e) = run_stateful_mode(sm, &mut seed_rng, 24) {
            log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{name}-SEED {e}"));
        }
    }
    for it in 0..iters {
        let mode = it % TOTAL_MODE_COUNT;
        if mode < ORACLE_MODE_COUNT {
            let spec = ORACLE_MODES[mode];
            buf.clear();
            if rng.below(5) == 0 {
                let len = rng.below(64);
                buf.extend((0..len).map(|_| rng.next_u64() as u8));
            } else {
                buf.extend_from_slice(rng.pick(seeds[mode]));
                mutate_bytes(&mut rng, &mut buf, MUT_TOKS_ALL, 256);
            }
            r.totals[mode] += 1;
            if let Err(e) = (spec.verify)(&buf) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} {e} buf={buf:?}", spec.name));
            }
        } else {
            let sm = mode - ORACLE_MODE_COUNT;
            let steps = 16 + rng.below(24);
            r.totals[mode] += 1;
            if let Err(e) = run_stateful_mode(sm, &mut rng, steps) {
                log_capped(&mut r.fails[mode], &mut shown[mode], 5, || format!("FUZZ-{} iter={it} {e}", STATEFUL_MODE_NAMES[sm]));
            }
        }
    }
    r
}

fn parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(usize, u64, bool), String> {
    parse_fuzz_cli(args, 500, 0x517C_C1B7_2722_0A95)
}

fn main() -> ExitCode {
    let (iters, seed, help) = parse_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if help {
        println!("Usage: fuzz_all [--iters <N>] [--seed <u64>]\n\nOptions:\n  --iters <N>    Total fuzzing iterations across all modes (default: 500).\n  --seed <u64>   Deterministic PRNG seed.\n  -h, --help     Print this help message and exit.");
        return ExitCode::SUCCESS;
    }
    let r = run_fuzz_all(iters, seed);
    println!("fuzz_all totals={:?} fails={:?} stateful={{h2:{},h3:{},quic:{},wt:{}}}", r.totals, r.fails, r.totals[MODE_STATEFUL_H2], r.totals[MODE_STATEFUL_H3], r.totals[MODE_STATEFUL_QUIC], r.totals[MODE_STATEFUL_WT]);
    r.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_all_smoke_and_cli() {
        let r = run_fuzz_all(if cfg!(debug_assertions) { 60 } else { 200 }, 42);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
        assert!(r.totals.iter().all(|&n| n > 0));
        assert_eq!(parse_args(["--iters", "100", "--seed=7"]).unwrap(), (100, 7, false));
        assert!(parse_args(["--help"]).unwrap().2);
        assert!(parse_args(["--iters=0"]).is_err() && parse_args(["--bad"]).is_err());
    }

    #[test]
    fn stateful_protocol_fuzz_modes_pass_deterministically() {
        for (idx, name) in STATEFUL_MODE_NAMES.iter().enumerate() {
            let mut rng = Rng(0xDEAD_BEEF_0000_0001u64.wrapping_add(idx as u64));
            run_stateful_mode(idx, &mut rng, 48).unwrap_or_else(|e| panic!("{name} failed: {e}"));
        }
    }
}
