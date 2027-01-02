//! Raw mutated wire-byte stateful fuzz drivers for HTTP/2 and WebTransport/HTTP/3.
//!
//! Unlike opcode-driven generators, these drivers feed arbitrary and mutated raw wire bytes
//! directly into `marbhttp_h2::H2Connection`, `marbhttp_h2::WebTransportSession`, and
//! `marbhttp_h3::H3Connection`, verifying panic-freedom and bounded memory/state invariants.

use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, H2Event, H2Role, WebTransportConfig, WebTransportSession, CLIENT_PREFACE, FRAME_HEADER_LEN, MAX_WINDOW_SIZE};
use marbhttp_h3::{encode_h3_settings, H3Config, H3Connection, H3Role, H3Setting, H3SettingId, UniStreamType};

const MAX_WIRE_BYTES: usize = 16_384;
const MAX_WIRE_STEPS: usize = 128;
const H2_MAX_STREAMS: u32 = 8;
const H2_MAX_WT_SESSIONS: u32 = 4;
const H2_MAX_LOCAL_RESETS: usize = 256;
const H2_MAX_CAPSULE_BUF: usize = 65_536;
const H2_MAX_PENDING_SETTINGS_ACKS: u32 = 128;
const H3_MAX_ACTIVE_STREAMS: usize = 16;
const H3_MAX_WT_SESSIONS: usize = 4;
const H3_QPACK_MAX_TABLE_CAPACITY: usize = 4096;
const H3_QPACK_BLOCKED_STREAMS: u64 = 8;
const H3_MAX_FIELD_SECTION_SIZE: usize = 16_384;
const H3_MAX_CAPSULE_BUF: usize = 65_536;
const H3_MAX_TRACKED_PUSH_IDS: usize = 256;

fn check_h2_wire_invariants(conn: &H2Connection, max_wt_sessions: u32, prev_remote_goaway: &mut Option<u32>) -> Result<(), String> {
    let active = conn.active_stream_count();
    let stats = conn.stats();
    if active != stats.active_streams {
        return Err(format!("h2_wire: active_stream_count {active} != stats.active_streams {}", stats.active_streams));
    }
    if active > H2_MAX_STREAMS as usize {
        return Err(format!("h2_wire: active_stream_count {active} exceeded bound {H2_MAX_STREAMS}"));
    }
    let active_wt = conn.active_wt_sessions();
    if active_wt > max_wt_sessions {
        return Err(format!("h2_wire: active_wt_sessions {active_wt} exceeded bound {max_wt_sessions}"));
    }
    if conn.local_reset_stream_count() > H2_MAX_LOCAL_RESETS {
        return Err(format!("h2_wire: local_reset_stream_count {} exceeded bound {H2_MAX_LOCAL_RESETS}", conn.local_reset_stream_count()));
    }
    if conn.capsule_buffered_bytes() > H2_MAX_CAPSULE_BUF {
        return Err(format!("h2_wire: capsule_buffered_bytes {} exceeded bound {H2_MAX_CAPSULE_BUF}", conn.capsule_buffered_bytes()));
    }
    if stats.pending_settings_acks > H2_MAX_PENDING_SETTINGS_ACKS {
        return Err(format!("h2_wire: pending_settings_acks {} exceeded bound {H2_MAX_PENDING_SETTINGS_ACKS}", stats.pending_settings_acks));
    }
    let dec_dt = conn.hpack().dynamic_table();
    if stats.hpack_decoder_table_size != dec_dt.size() || dec_dt.size() > dec_dt.max_size() {
        return Err(format!("h2_wire: hpack decoder dynamic table inconsistent size={} stats={} max={}", dec_dt.size(), stats.hpack_decoder_table_size, dec_dt.max_size()));
    }
    if let Some(enc) = conn.hpack_encoder() {
        let enc_dt = enc.dynamic_table();
        if stats.hpack_encoder_table_size != enc_dt.size() || enc_dt.size() > enc_dt.max_size() {
            return Err(format!("h2_wire: hpack encoder dynamic table inconsistent size={} stats={} max={}", enc_dt.size(), stats.hpack_encoder_table_size, enc_dt.max_size()));
        }
    }
    let max_win = MAX_WINDOW_SIZE as i64;
    if conn.conn_recv_window() > max_win || conn.conn_send_window() > max_win {
        return Err(format!("h2_wire: conn windows out of bounds recv={} send={}", conn.conn_recv_window(), conn.conn_send_window()));
    }
    for (sid, _) in conn.active_streams() {
        let rw = conn.stream_recv_window(sid).ok_or_else(|| format!("h2_wire: missing recv window for active stream {sid}"))?;
        let sw = conn.stream_send_window(sid).ok_or_else(|| format!("h2_wire: missing send window for active stream {sid}"))?;
        if rw > max_win || sw > max_win {
            return Err(format!("h2_wire: stream {sid} window overflow rw={rw} sw={sw}"));
        }
    }
    if let Some(cur) = conn.remote_goaway_id() {
        if let Some(prev) = *prev_remote_goaway
            && cur > prev
        {
            return Err(format!("h2_wire: remote GOAWAY last_stream_id increased from {prev} to {cur}"));
        }
        *prev_remote_goaway = Some(cur);
    }
    Ok(())
}

/// Feeds raw mutated HTTP/2 wire bytes into a stateful `H2Connection` (and `WebTransportSession`
/// over H2), verifying panic-freedom, flow-control bounds, GOAWAY monotonicity, and bounded memory.
pub fn fuzz_h2_wire_stateful(data: &[u8]) -> Result<(), String> {
    let data = &data[..data.len().min(MAX_WIRE_BYTES)];
    let (mode, wire) = match data.split_first() {
        Some((&m, rest)) => (m, rest),
        None => return Ok(()),
    };
    let is_client = (mode & 0x01) != 0;
    let preseed_handshake = (mode & 0x02) != 0;
    let use_auto_reply = (mode & 0x04) != 0;
    let enable_wt = (mode & 0x08) != 0;
    let max_wt_sessions = if enable_wt { H2_MAX_WT_SESSIONS } else { 0 };

    let cfg = H2Config::new()
        .with_max_concurrent_streams(H2_MAX_STREAMS)
        .with_enable_connect_protocol(true)
        .with_enable_push(true)
        .with_max_continuation_frames(8)
        .with_max_control_frames(64)
        .with_wt_max_sessions(max_wt_sessions);

    let mut conn = if is_client { H2Connection::new_client(cfg) } else { H2Connection::new(cfg) };
    let wt_cfg = WebTransportConfig::default();
    if enable_wt {
        conn.set_local_wt_settings(&wt_cfg);
    }
    let mut wt_sess = WebTransportSession::new(if is_client { H2Role::Client } else { H2Role::Server }, wt_cfg);
    let mut prev_goaway = None;

    if preseed_handshake {
        let mut init_wire = Vec::with_capacity(32);
        if !is_client {
            let _ = conn.feed_preface(CLIENT_PREFACE);
        }
        let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut init_wire);
        let _ = conn.feed_frame(&init_wire);
        if is_client {
            let mut req_out = Vec::with_capacity(64);
            let _ = conn.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/wire")], false, &mut req_out);
        }
    }

    let mut pos = 0usize;
    if !is_client
        && !preseed_handshake
        && wire.len() >= CLIENT_PREFACE.len()
        && let Ok(consumed) = conn.feed_preface(wire)
    {
        pos += consumed;
    }

    let mut reply_buf = Vec::with_capacity(256);
    for _ in 0..MAX_WIRE_STEPS {
        if pos >= wire.len() {
            break;
        }
        let rem = &wire[pos..];
        if use_auto_reply {
            reply_buf.clear();
            match conn.feed_frame_into(rem, &mut reply_buf) {
                Ok(outcome) => {
                    if let H2Event::Data { stream_id, data: payload, end_stream, .. } = outcome.event
                        && enable_wt
                    {
                        let _ = conn.feed_wt_capsule_data(stream_id, &mut wt_sess, payload, end_stream, |_| {});
                    }
                    pos += outcome.consumed.max(1);
                }
                Err(fe) => {
                    check_h2_wire_invariants(&conn, max_wt_sessions, &mut prev_goaway)?;
                    if fe.error.is_stream_error() && fe.consumed > 0 {
                        pos += fe.consumed;
                        continue;
                    }
                    break;
                }
            }
        } else {
            match conn.feed_frame(rem) {
                Ok((ev, consumed)) => {
                    if let H2Event::Data { stream_id, data: payload, end_stream, .. } = ev
                        && enable_wt
                    {
                        let _ = conn.feed_wt_capsule_data(stream_id, &mut wt_sess, payload, end_stream, |_| {});
                    }
                    pos += consumed.max(1);
                }
                Err(err) => {
                    check_h2_wire_invariants(&conn, max_wt_sessions, &mut prev_goaway)?;
                    if err.is_stream_error() {
                        let skip = conn.last_consumed_frame_len();
                        if skip > 0 && skip <= rem.len() {
                            pos += skip;
                            continue;
                        }
                        if rem.len() >= FRAME_HEADER_LEN {
                            let flen = ((rem[0] as usize) << 16) | ((rem[1] as usize) << 8) | (rem[2] as usize);
                            let total = FRAME_HEADER_LEN.saturating_add(flen);
                            if total <= rem.len() {
                                pos += total;
                                continue;
                            }
                        }
                    }
                    break;
                }
            }
        }
        check_h2_wire_invariants(&conn, max_wt_sessions, &mut prev_goaway)?;
    }
    check_h2_wire_invariants(&conn, max_wt_sessions, &mut prev_goaway)
}

#[derive(Default)]
struct H3WireTrackers {
    prev_dec_insert_count: u64,
    prev_dec_dropped_count: u64,
    prev_dec_ack_insert_count: u64,
    prev_enc_known_received_count: u64,
    prev_remote_goaway: Option<u64>,
}

fn check_h3_wt_wire_invariants(conn: &H3Connection, trackers: &mut H3WireTrackers) -> Result<(), String> {
    let stats = conn.stats();
    let active_streams = conn.active_stream_count();
    if stats.active_streams != active_streams {
        return Err(format!("wt_h3_wire: stats.active_streams {} != active_stream_count {active_streams}", stats.active_streams));
    }
    if active_streams > H3_MAX_ACTIVE_STREAMS {
        return Err(format!("wt_h3_wire: active_streams {active_streams} exceeded bound {H3_MAX_ACTIVE_STREAMS}"));
    }
    let wt_active = conn.active_webtransport_session_count();
    if wt_active > H3_MAX_WT_SESSIONS {
        return Err(format!("wt_h3_wire: active_webtransport_session_count {wt_active} exceeded bound {H3_MAX_WT_SESSIONS}"));
    }
    let cap_buf = conn.capsule_buffered_bytes();
    let max_cap_buf = H3_MAX_CAPSULE_BUF.min(conn.config().max_frame_payload_size);
    if cap_buf > max_cap_buf {
        return Err(format!("wt_h3_wire: capsule_buffered_bytes {cap_buf} exceeded bound {max_cap_buf}"));
    }
    if conn.tracked_push_id_count() > H3_MAX_TRACKED_PUSH_IDS {
        return Err(format!("wt_h3_wire: tracked_push_id_count {} exceeded bound {H3_MAX_TRACKED_PUSH_IDS}", conn.tracked_push_id_count()));
    }

    let qdec = conn.qpack();
    let dec_dt = qdec.dynamic_table();
    if dec_dt.capacity() > H3_QPACK_MAX_TABLE_CAPACITY {
        return Err(format!("wt_h3_wire: qpack decoder capacity {} exceeded max {H3_QPACK_MAX_TABLE_CAPACITY}", dec_dt.capacity()));
    }
    if dec_dt.size() > dec_dt.capacity() || dec_dt.size() > H3_QPACK_MAX_TABLE_CAPACITY {
        return Err(format!("wt_h3_wire: qpack decoder size {} exceeded capacity {} / max {H3_QPACK_MAX_TABLE_CAPACITY}", dec_dt.size(), dec_dt.capacity()));
    }
    let dec_ic = dec_dt.insert_count();
    let dec_dc = dec_dt.dropped_count();
    if dec_dc > dec_ic {
        return Err(format!("wt_h3_wire: qpack decoder dropped_count {dec_dc} exceeded insert_count {dec_ic}"));
    }
    if dec_ic - dec_dc != dec_dt.len() as u64 {
        return Err(format!("wt_h3_wire: qpack decoder len {} != insert_count {dec_ic} - dropped_count {dec_dc}", dec_dt.len()));
    }
    if dec_ic < trackers.prev_dec_insert_count {
        return Err(format!("wt_h3_wire: qpack decoder insert_count regressed from {} to {dec_ic}", trackers.prev_dec_insert_count));
    }
    if dec_dc < trackers.prev_dec_dropped_count {
        return Err(format!("wt_h3_wire: qpack decoder dropped_count regressed from {} to {dec_dc}", trackers.prev_dec_dropped_count));
    }
    let dec_ack = qdec.acknowledged_insert_count();
    if dec_ack < trackers.prev_dec_ack_insert_count {
        return Err(format!("wt_h3_wire: qpack decoder acknowledged_insert_count regressed from {} to {dec_ack}", trackers.prev_dec_ack_insert_count));
    }
    if dec_ack > dec_ic {
        return Err(format!("wt_h3_wire: qpack decoder acknowledged_insert_count {dec_ack} exceeded insert_count {dec_ic}"));
    }
    if qdec.blocked_stream_count() > H3_QPACK_BLOCKED_STREAMS as usize {
        return Err(format!("wt_h3_wire: qpack blocked_stream_count {} exceeded bound {H3_QPACK_BLOCKED_STREAMS}", qdec.blocked_stream_count()));
    }
    if qdec.blocked_bytes() > qdec.max_blocked_bytes() {
        return Err(format!("wt_h3_wire: qpack blocked_bytes {} exceeded bound {}", qdec.blocked_bytes(), qdec.max_blocked_bytes()));
    }
    trackers.prev_dec_insert_count = dec_ic;
    trackers.prev_dec_dropped_count = dec_dc;
    trackers.prev_dec_ack_insert_count = dec_ack;

    let qenc = conn.encoder();
    let enc_dt = qenc.dynamic_table();
    if enc_dt.capacity() > enc_dt.max_capacity() || enc_dt.size() > enc_dt.capacity() {
        return Err(format!("wt_h3_wire: qpack encoder table out of bounds size={} cap={} max={}", enc_dt.size(), enc_dt.capacity(), enc_dt.max_capacity()));
    }
    let enc_ic = enc_dt.insert_count();
    let enc_dc = enc_dt.dropped_count();
    if enc_dc > enc_ic || enc_ic - enc_dc != enc_dt.len() as u64 {
        return Err(format!("wt_h3_wire: qpack encoder counts inconsistent ic={enc_ic} dc={enc_dc} len={}", enc_dt.len()));
    }
    let krc = qenc.known_received_count();
    if krc < trackers.prev_enc_known_received_count {
        return Err(format!("wt_h3_wire: qpack encoder known_received_count regressed from {} to {krc}", trackers.prev_enc_known_received_count));
    }
    if krc > enc_ic {
        return Err(format!("wt_h3_wire: qpack encoder known_received_count {krc} exceeded insert_count {enc_ic}"));
    }
    if qenc.potentially_blocked_stream_count() > qenc.max_blocked_streams() {
        return Err(format!("wt_h3_wire: qpack encoder potentially_blocked_stream_count {} exceeded max {}", qenc.potentially_blocked_stream_count(), qenc.max_blocked_streams()));
    }
    if qenc.unacked_section_count() > qenc.max_tracked_sections() {
        return Err(format!("wt_h3_wire: qpack encoder unacked_section_count {} exceeded max {}", qenc.unacked_section_count(), qenc.max_tracked_sections()));
    }
    trackers.prev_enc_known_received_count = krc;

    if let Some(cur) = conn.remote_goaway_id() {
        if let Some(prev) = trackers.prev_remote_goaway
            && cur > prev
        {
            return Err(format!("wt_h3_wire: remote GOAWAY id increased from {prev} to {cur}"));
        }
        trackers.prev_remote_goaway = Some(cur);
    }
    Ok(())
}

fn preseed_h3_control_and_qpack(conn: &mut H3Connection, is_client: bool) {
    let (ctrl_sid, qenc_sid, qdec_sid) = if is_client { (3u64, 7u64, 11u64) } else { (2u64, 6u64, 10u64) };
    let mut ctrl = Vec::with_capacity(64);
    let _ = UniStreamType::Control.encode(&mut ctrl);
    let _ = encode_h3_settings(
        &[
            H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: H3_QPACK_MAX_TABLE_CAPACITY as u64 },
            H3Setting { id: H3SettingId::QpackBlockedStreams, value: H3_QPACK_BLOCKED_STREAMS },
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::WebTransportMaxSessions, value: H3_MAX_WT_SESSIONS as u64 },
            H3Setting { id: H3SettingId::WtMaxSessions, value: H3_MAX_WT_SESSIONS as u64 },
        ],
        &mut ctrl,
    );
    if let Ok((_, n)) = conn.open_uni_stream(ctrl_sid, &ctrl) {
        let _ = conn.feed_control_frame(&ctrl[n..]);
    }
    let mut qenc = Vec::with_capacity(4);
    let _ = UniStreamType::QpackEncoder.encode(&mut qenc);
    let _ = conn.open_uni_stream(qenc_sid, &qenc);
    let mut qdec = Vec::with_capacity(4);
    let _ = UniStreamType::QpackDecoder.encode(&mut qdec);
    let _ = conn.open_uni_stream(qdec_sid, &qdec);
}

/// Feeds raw mutated HTTP/3 + WebTransport wire bytes across control streams, QPACK encoder/decoder
/// streams, request/Extended-CONNECT streams, capsules, datagrams, and WebTransport bidi/uni streams,
/// verifying panic-freedom and bounded memory invariants.
pub fn fuzz_wt_h3_wire_stateful(data: &[u8]) -> Result<(), String> {
    let data = &data[..data.len().min(MAX_WIRE_BYTES)];
    let (mode, wire) = match data.split_first() {
        Some((&m, rest)) => (m, rest),
        None => return Ok(()),
    };
    let is_client = (mode & 0x01) != 0;
    let preseed = (mode & 0x02) != 0;

    let cfg = H3Config::new()
        .with_qpack_max_table_capacity(H3_QPACK_MAX_TABLE_CAPACITY)
        .with_qpack_blocked_streams(H3_QPACK_BLOCKED_STREAMS)
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_wt_max_sessions(H3_MAX_WT_SESSIONS as u64)
        .with_max_concurrent_streams(H3_MAX_ACTIVE_STREAMS as u32)
        .with_max_field_section_size(H3_MAX_FIELD_SECTION_SIZE);

    let mut conn = H3Connection::with_role_established(cfg, if is_client { H3Role::Client } else { H3Role::Server });
    let mut trackers = H3WireTrackers::default();
    if preseed {
        preseed_h3_control_and_qpack(&mut conn, is_client);
        check_h3_wt_wire_invariants(&conn, &mut trackers)?;
    }

    // Fallback for tiny raw inputs without a full 4-byte channel record header.
    if wire.len() < 4 {
        let _ = conn.feed_control_frame(wire);
        let _ = conn.feed_qpack_encoder_stream(wire);
        let _ = conn.feed_qpack_decoder_stream(wire);
        let _ = conn.feed_request_frame(0, wire, true);
        let _ = conn.feed_datagram(wire);
        let _ = conn.feed_capsule_data(0, wire, true, |_, _| {});
        return check_h3_wt_wire_invariants(&conn, &mut trackers);
    }

    let mut pos = 0usize;
    for _ in 0..MAX_WIRE_STEPS {
        if pos + 4 > wire.len() {
            break;
        }
        let ch = wire[pos] % 10;
        let sid_hint = u64::from(wire[pos + 1] & 0x0F);
        let fin = (wire[pos + 1] & 0x80) != 0;
        let plen = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]) as usize;
        pos += 4;
        let end = pos.saturating_add(plen).min(wire.len());
        let payload = &wire[pos..end];
        pos = end;

        let req_sid = sid_hint * 4;
        let uni_sid = (sid_hint * 4) + if is_client { 3 } else { 2 };
        let bidi_sid = (sid_hint * 4) + if is_client { 1 } else { 0 };

        match ch {
            0 => {
                if let Ok((ty, n)) = conn.open_uni_stream(uni_sid, payload) {
                    let rem = &payload[n..];
                    match ty {
                        UniStreamType::Control => {
                            let _ = conn.feed_control_frame(rem);
                        }
                        UniStreamType::QpackEncoder => {
                            let _ = conn.feed_qpack_encoder_stream(rem);
                        }
                        UniStreamType::QpackDecoder => {
                            let _ = conn.feed_qpack_decoder_stream(rem);
                        }
                        _ => {
                            let _ = conn.feed_extension_uni_stream(uni_sid, rem, fin);
                        }
                    }
                }
            }
            1 => {
                let mut fpos = 0usize;
                for _ in 0..16 {
                    if fpos >= payload.len() {
                        break;
                    }
                    match conn.feed_control_frame(&payload[fpos..]) {
                        Ok((_, n)) => fpos += n.max(1),
                        Err(_) => break,
                    }
                }
            }
            2 => {
                let _ = conn.feed_qpack_encoder_stream(payload);
            }
            3 => {
                let _ = conn.feed_qpack_decoder_stream(payload);
            }
            4 => {
                let mut fpos = 0usize;
                for _ in 0..16 {
                    if fpos >= payload.len() {
                        break;
                    }
                    match conn.feed_request_frame(req_sid, &payload[fpos..], fin) {
                        Ok((_, n)) => fpos += n.max(1),
                        Err(_) => break,
                    }
                }
            }
            5 => {
                let _ = conn.feed_request_data_chunk(req_sid, payload, fin);
            }
            6 => {
                let _ = conn.feed_capsule_data(req_sid, payload, fin, |_, _| {});
            }
            7 => {
                let _ = conn.feed_datagram(payload);
            }
            8 => {
                let _ = conn.feed_webtransport_bidi_header(bidi_sid, payload);
            }
            _ => {
                if fin {
                    let _ = conn.finish_request_stream(req_sid);
                } else {
                    conn.reset_request_stream(req_sid);
                }
                let _ = conn.feed_extension_uni_stream(uni_sid, payload, fin);
            }
        }
        check_h3_wt_wire_invariants(&conn, &mut trackers)?;
    }

    check_h3_wt_wire_invariants(&conn, &mut trackers)
}
