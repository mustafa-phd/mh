use crate::diff_oracle::Rng;
use marbhttp_body::codec::{CodecError, CompressionLevel, DecompressionGuardConfig, StreamCodec};
use marbhttp_body::{BodyConfig, BodyDecoder, ContentEncoding, ContentTranscoder, Framing};
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder};
use marbhttp_h2::{
    encode_frame, encode_settings, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Role, HpackEncoder, Setting, SettingId, WebTransportConfig, WebTransportSession, WebTransportStreamDir, WtCapsule,
    CLIENT_PREFACE, MAX_WINDOW_SIZE,
};
use marbhttp_h3::{
    decode_capsule, decode_h3_datagram, decode_varint, decode_varint_minimal, decode_webtransport_capsule, detect_stateless_reset, encode_capsule, encode_connection_close, encode_h3_datagram, encode_h3_frame,
    encode_h3_settings, encode_quic_packet_header, encode_varint, iter_coalesced_quic_packets, parse_connection_close, parse_quic_packet_header,
    qpack::{encode_decoder_instruction_into, QpackDecoderInstruction},
    transport::{H3TransportDriver, QuicTransport, TransportEvent},
    Capsule, CapsuleReader, ConnectionCloseFrame, EarlyDataDecision, EarlyDataPolicy, EncryptionLevel, H3Config, H3Connection, H3Error, H3ErrorScope, H3Event, H3Frame, H3Role, H3Setting, H3SettingId, QpackEncoder,
    QuicGsoBatcher, QuicLifecycle, QuicPacketHeader, UniStreamType, ZeroRttPolicy, MAX_VARINT,
};
use marbhttp_header_secure::altsvc::{AltSvcCache, AltSvcCacheConfig, OriginKey};
use marbhttp_header_secure::early_data::{EarlyData, EarlyDataRequest, TooEarlyReason};
use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, PoolConfig, PoolError};

pub const STATEFUL_MODE_COUNT: usize = 6;
pub const STATEFUL_MODE_NAMES: [&str; STATEFUL_MODE_COUNT] = ["stateful_h2", "stateful_h3", "stateful_quic", "stateful_wt", "stateful_ws", "stateful_h1"];

const QUIC_V1: u32 = marbhttp_h3::QUIC_VERSION_1;
const QUIC_V2: u32 = 0x6b33_43cf;
const MAX_LIBFUZZER_STEPS: usize = 384;

trait FuzzSource {
    fn next_u8(&mut self) -> u8;
    fn below(&mut self, bound: usize) -> usize;
    fn has_more(&self) -> bool;
}

impl FuzzSource for Rng {
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn below(&mut self, bound: usize) -> usize {
        Rng::below(self, bound)
    }

    fn has_more(&self) -> bool {
        true
    }
}

struct ByteSource<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteSource<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl FuzzSource for ByteSource<'_> {
    fn next_u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else if bound <= 256 {
            (self.next_u8() as usize) % bound
        } else {
            let lo = self.next_u8() as usize;
            let hi = self.next_u8() as usize;
            ((hi << 8) | lo) % bound
        }
    }

    fn has_more(&self) -> bool {
        self.pos < self.data.len()
    }
}

fn fill_fuzz_bytes<S: FuzzSource>(src: &mut S, min_len: usize, max_len: usize, out: &mut Vec<u8>) {
    out.clear();
    let span = max_len.saturating_sub(min_len).saturating_add(1);
    let len = min_len + src.below(span);
    for _ in 0..len {
        out.push(src.next_u8());
    }
}

fn fill_fuzz_ascii<S: FuzzSource>(src: &mut S, min_len: usize, max_len: usize, out: &mut Vec<u8>) {
    out.clear();
    let span = max_len.saturating_sub(min_len).saturating_add(1);
    let len = min_len + src.below(span);
    for _ in 0..len {
        out.push(b'a' + (src.next_u8() % 26));
    }
}

fn check_h2_conn_invariants(tag: &str, conn: &H2Connection, max_streams: u32, prev_remote_goaway: &mut Option<u32>) -> Result<(), String> {
    let active = conn.active_stream_count();
    let cap = max_streams as usize;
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

fn new_h2_stateful_pair() -> Result<(H2Config, H2Connection, H2Connection), String> {
    let cfg = H2Config::new().with_max_concurrent_streams(8).with_enable_connect_protocol(true).with_enable_push(true).with_max_continuation_frames(8).with_max_control_frames(64);
    let mut srv = H2Connection::new(cfg);
    let mut cli = H2Connection::new_client(cfg);
    let mut wire = Vec::with_capacity(64);
    srv.feed_preface(CLIENT_PREFACE).map_err(|e| format!("h2 setup preface: {e:?}"))?;
    encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).map_err(|e| format!("h2 setup settings encode: {e:?}"))?;
    srv.feed_frame(&wire).map_err(|e| format!("h2 setup srv settings: {e:?}"))?;
    cli.feed_frame(&wire).map_err(|e| format!("h2 setup cli settings: {e:?}"))?;
    Ok((cfg, srv, cli))
}

fn pick_h2_sid(to_client: bool, cli_open: &[u32], srv_open: &[u32], next_client_sid: u32) -> u32 {
    if to_client {
        cli_open.last().copied().unwrap_or(1)
    } else {
        srv_open.last().copied().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1))
    }
}

fn reset_h2_client(cli: &mut H2Connection, cli_enc: &mut HpackEncoder, prev_cli_goaway: &mut Option<u32>, next_push_sid: &mut u32, cli_open_streams: &mut Vec<u32>) -> Result<(), String> {
    let (_, _, fresh_cli) = new_h2_stateful_pair()?;
    *cli = fresh_cli;
    *cli_enc = HpackEncoder::new(4096);
    *prev_cli_goaway = None;
    *next_push_sid = 2;
    cli_open_streams.clear();
    Ok(())
}

fn fuzz_h2_impl<S: FuzzSource>(src: &mut S, max_steps: usize, force_init_ops: bool) -> Result<(), String> {
    let (cfg, mut srv, mut cli) = new_h2_stateful_pair()?;
    let mut srv_enc = HpackEncoder::new(4096);
    let mut cli_enc = HpackEncoder::new(4096);
    let (mut next_client_sid, mut next_push_sid) = (1u32, 2u32);
    let mut prev_srv_goaway = None;
    let mut prev_cli_goaway = None;
    let mut srv_open_streams: Vec<u32> = Vec::new();
    let mut cli_open_streams: Vec<u32> = Vec::new();
    let (mut wire, mut hblk, mut tmp_out) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(128));
    let (mut scratch_a, mut scratch_b, mut cap_bytes) = (Vec::with_capacity(64), Vec::with_capacity(64), Vec::with_capacity(128));
    let mut ok_frames = 0usize;

    for step in 0..max_steps {
        if !src.has_more() {
            break;
        }
        wire.clear();
        hblk.clear();
        let to_client = src.below(4) == 0;
        let op = if force_init_ops && step < 15 { step } else { src.below(16) };

        if to_client && cli_open_streams.is_empty() && matches!(op, 1 | 2 | 3 | 4 | 5 | 6 | 9) {
            tmp_out.clear();
            match cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/cli")], false, &mut tmp_out) {
                Ok(sid) => cli_open_streams.push(sid),
                Err(e) if e.is_connection_error() || e == marbhttp_h2::H2Error::RefusedStream => reset_h2_client(&mut cli, &mut cli_enc, &mut prev_cli_goaway, &mut next_push_sid, &mut cli_open_streams)?,
                Err(e) => return Err(format!("h2 cli send_request unexpected stream error: {e:?}")),
            }
        }

        match op {
            0 => {
                // SETTINGS (ACK or valid/adversarial parameter updates)
                if src.below(3) == 0 {
                    encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut wire).map_err(|e| format!("h2 encode settings ack: {e:?}"))?;
                } else {
                    let win = match src.below(4) {
                        0 => 0,
                        1 => 1024,
                        2 => 65_535,
                        _ => MAX_WINDOW_SIZE,
                    };
                    let settings = [
                        Setting { id: SettingId::InitialWindowSize, value: win },
                        Setting { id: SettingId::MaxConcurrentStreams, value: 8 },
                        Setting { id: SettingId::HeaderTableSize, value: 2048 },
                        Setting { id: SettingId::EnablePush, value: u32::from(src.below(2) == 0) },
                    ];
                    encode_settings(&settings, &mut wire).map_err(|e| format!("h2 encode settings frame: {e:?}"))?;
                }
            }
            1 => {
                // HEADERS (complete GET/POST/PUT/DELETE/HEAD/Extended CONNECT or server response on open client stream)
                let end_stream = src.below(2) == 0;
                fill_fuzz_ascii(src, 1, 48, &mut scratch_a);
                let sid = if to_client {
                    let s = cli_open_streams.last().copied().unwrap_or(1);
                    cli_enc.encode_into(&[(b":status", b"200"), (b"content-type", b"text/plain"), (b"x-fuzz", scratch_a.as_slice())], &mut hblk);
                    if end_stream {
                        cli_open_streams.retain(|&id| id != s);
                    }
                    s
                } else {
                    let s = next_client_sid;
                    next_client_sid = next_client_sid.saturating_add(2);
                    if src.below(3) == 0 {
                        srv_enc.encode_into(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/ws")], &mut hblk);
                    } else {
                        let method: &[u8] = match src.below(5) {
                            0 => b"GET",
                            1 => b"POST",
                            2 => b"PUT",
                            3 => b"DELETE",
                            _ => b"HEAD",
                        };
                        scratch_b.clear();
                        scratch_b.extend_from_slice(b"/items/");
                        scratch_b.extend_from_slice(&scratch_a[..scratch_a.len().min(16)]);
                        srv_enc.encode_into(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", scratch_b.as_slice()), (b"x-fuzz", scratch_a.as_slice())], &mut hblk);
                    }
                    if !end_stream {
                        srv_open_streams.push(s);
                    }
                    s
                };
                encode_frame(&Frame::Headers { stream_id: sid, end_stream, end_headers: true, priority: None, header_block: &hblk, pad_len: 0 }, &mut wire).map_err(|e| format!("h2 encode headers: {e:?}"))?;
            }
            2 => {
                // HEADERS + CONTINUATION sequence (and occasional illegal interleaving)
                let interleave = src.below(4) == 0;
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
                encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: false, priority: None, header_block: &hblk[..split], pad_len: 0 }, &mut wire)
                    .map_err(|e| format!("h2 encode cont headers: {e:?}"))?;
                if interleave {
                    // Interleave PING inside CONTINUATION (must error cleanly, no panic)
                    encode_frame(&Frame::Ping { ack: false, opaque_data: *b"interlve" }, &mut wire).map_err(|e| format!("h2 encode interleave ping: {e:?}"))?;
                } else {
                    encode_frame(&Frame::Continuation { stream_id: sid, end_headers: true, header_block: &hblk[split..] }, &mut wire).map_err(|e| format!("h2 encode continuation: {e:?}"))?;
                }
            }
            3 => {
                // DATA (valid, padded, empty, or end_stream with fuzz-derived payload up to 256B)
                let sid = pick_h2_sid(to_client, &cli_open_streams, &srv_open_streams, next_client_sid);
                fill_fuzz_bytes(src, 0, 256, &mut scratch_a);
                let pad_len = if src.below(3) == 0 { src.below(16) as u8 } else { 0 };
                let end_stream = src.below(2) == 0;
                if end_stream {
                    if to_client {
                        cli_open_streams.retain(|&id| id != sid);
                    } else {
                        srv_open_streams.retain(|&id| id != sid);
                    }
                }
                encode_frame(&Frame::Data { stream_id: sid, end_stream, data: &scratch_a, pad_len }, &mut wire).map_err(|e| format!("h2 encode data: {e:?}"))?;
            }
            4 => {
                // WINDOW_UPDATE (connection or stream, small or overflow)
                let sid = if src.below(2) == 0 { 0 } else { pick_h2_sid(to_client, &cli_open_streams, &srv_open_streams, next_client_sid) };
                let inc = match src.below(4) {
                    0 => 0,
                    1 => 16,
                    2 => 4096,
                    _ => MAX_WINDOW_SIZE,
                };
                if inc == 0 {
                    let mut fh = [0u8; 9];
                    FrameHeader { length: 4, frame_type: FrameType::WindowUpdate, flags: 0, stream_id: sid }.encode(&mut fh).map_err(|e| format!("h2 encode raw zero window_update: {e:?}"))?;
                    wire.extend_from_slice(&fh);
                    wire.extend_from_slice(&0u32.to_be_bytes());
                } else {
                    encode_frame(&Frame::WindowUpdate { stream_id: sid, increment: inc }, &mut wire).map_err(|e| format!("h2 encode window_update: {e:?}"))?;
                }
            }
            5 => {
                // PRIORITY_UPDATE (RFC 9218)
                let sid = pick_h2_sid(to_client, &cli_open_streams, &srv_open_streams, next_client_sid);
                let pval: &[u8] = match src.below(4) {
                    0 => b"u=0, i",
                    1 => b"u=7",
                    2 => b"u=3, i=?0",
                    _ => b"u=99, bad\x00",
                };
                encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: sid, priority_field_value: pval }, &mut wire).map_err(|e| format!("h2 encode priority_update: {e:?}"))?;
            }
            6 => {
                // RST_STREAM
                let sid = if to_client { cli_open_streams.pop().unwrap_or(1) } else { srv_open_streams.pop().unwrap_or_else(|| next_client_sid.saturating_sub(2).max(1)) };
                let code = if src.below(2) == 0 { ErrorCode::Cancel } else { ErrorCode::NoError };
                encode_frame(&Frame::RstStream { stream_id: sid, error_code: code }, &mut wire).map_err(|e| format!("h2 encode rst_stream: {e:?}"))?;
            }
            7 => {
                // GOAWAY
                let last_id = if to_client { cli_open_streams.last().copied().unwrap_or(0) } else { next_client_sid.saturating_sub(2) };
                encode_frame(&Frame::GoAway { last_stream_id: last_id, error_code: ErrorCode::NoError, debug_data: b"drain" }, &mut wire).map_err(|e| format!("h2 encode goaway: {e:?}"))?;
            }
            8 => {
                // PING
                let ack = src.below(2) == 0;
                encode_frame(&Frame::Ping { ack, opaque_data: (step as u64).to_be_bytes() }, &mut wire).map_err(|e| format!("h2 encode ping: {e:?}"))?;
            }
            9 => {
                // PUSH_PROMISE (valid on client or illegal on server without desyncing srv_enc)
                let assoc = pick_h2_sid(to_client, &cli_open_streams, &srv_open_streams, next_client_sid);
                let promised = if to_client {
                    let p = next_push_sid;
                    next_push_sid = next_push_sid.saturating_add(2);
                    cli_enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/pushed")], &mut hblk);
                    p
                } else {
                    HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/pushed")], &mut hblk);
                    next_push_sid
                };
                encode_frame(&Frame::PushPromise { stream_id: assoc, end_headers: true, promised_stream_id: promised, header_block: &hblk, pad_len: 0 }, &mut wire)
                    .map_err(|e| format!("h2 encode push_promise: {e:?}"))?;
            }
            10 => {
                // Wave 112: WebTransport-over-H2 session negotiation + capsule exchange (no silent drops)
                let wt_cfg = WebTransportConfig::default();
                let wt_h2_cfg = cfg.with_wt_max_sessions(4);
                let mut wt_srv = H2Connection::new(wt_h2_cfg);
                let mut wt_cli = H2Connection::new_client(wt_h2_cfg);
                wt_srv.set_local_wt_settings(&wt_cfg);
                wt_cli.set_local_wt_settings(&wt_cfg);
                wt_srv.feed_preface(CLIENT_PREFACE).map_err(|e| format!("h2 wt preface: {e:?}"))?;
                tmp_out.clear();
                wt_cli.send_local_settings(&mut tmp_out).map_err(|e| format!("h2 wt cli settings: {e:?}"))?;
                wt_srv.feed_frame(&tmp_out).map_err(|e| format!("h2 wt srv feed settings: {e:?}"))?;
                tmp_out.clear();
                wt_srv.send_local_settings(&mut tmp_out).map_err(|e| format!("h2 wt srv settings: {e:?}"))?;
                wt_cli.feed_frame(&tmp_out).map_err(|e| format!("h2 wt cli feed settings: {e:?}"))?;
                tmp_out.clear();
                let wt_sid = wt_cli.send_webtransport_request(b"https", b"fuzz.local", b"/wt", &[], &mut tmp_out).map_err(|e| format!("h2 wt send req: {e:?}"))?;
                wt_srv.feed_frames_batch_progress(&tmp_out, |_, _| Ok(())).map_err(|e| format!("h2 wt srv feed req: {e:?}"))?;
                tmp_out.clear();
                wt_srv.accept_webtransport_request(wt_sid, &[], &mut tmp_out).map_err(|e| format!("h2 wt accept: {e:?}"))?;
                wt_cli.feed_frames_batch_progress(&tmp_out, |_, _| Ok(())).map_err(|e| format!("h2 wt cli feed accept: {e:?}"))?;
                let mut srv_sess = wt_srv.open_webtransport_session().map_err(|e| format!("h2 wt open session: {e:?}"))?;
                fill_fuzz_bytes(src, 1, 48, &mut scratch_a);
                let cap = match src.below(4) {
                    0 => WtCapsule::Datagram { payload: &scratch_a },
                    1 => WtCapsule::Stream { stream_id: 0, data: &scratch_a, fin: src.below(2) == 0 },
                    2 => WtCapsule::MaxData { max_data: 4096 },
                    _ => WtCapsule::DrainSession {},
                };
                tmp_out.clear();
                let cap_fin = src.below(2) == 0;
                wt_cli.send_wt_capsule(wt_sid, &cap, cap_fin, &mut tmp_out).map_err(|e| format!("h2 wt send capsule: {e:?}"))?;
                cap_bytes.clear();
                let mut saw_fin = false;
                wt_srv
                    .feed_frames_batch_progress(&tmp_out, |ev, _| {
                        if let marbhttp_h2::H2Event::Data { data, end_stream, .. } = ev {
                            cap_bytes.extend_from_slice(data);
                            saw_fin |= end_stream;
                        }
                        Ok(())
                    })
                    .map_err(|e| format!("h2 wt srv feed capsule data: {e:?}"))?;
                if cap_bytes.is_empty() || saw_fin != cap_fin {
                    return Err(format!("h2 wt capsule DATA/FIN mismatch: len={} saw_fin={saw_fin} expected={cap_fin}", cap_bytes.len()));
                }
                let mut delivered = 0usize;
                wt_srv.feed_wt_capsule_data(wt_sid, &mut srv_sess, &cap_bytes, cap_fin, |_| delivered += 1).map_err(|e| format!("h2 wt feed capsule: {e:?}"))?;
                if delivered != 1 {
                    return Err(format!("h2 wt expected 1 delivered capsule, got {delivered}"));
                }
                if cap_bytes.len() > 1 {
                    let mut trunc_sess = WebTransportSession::new(H2Role::Server, wt_cfg);
                    if wt_srv.feed_wt_capsule_data(wt_sid, &mut trunc_sess, &cap_bytes[..cap_bytes.len() - 1], true, |_| {}).is_ok() {
                        return Err("h2 wt accepted truncated capsule on final DATA+FIN".into());
                    }
                }
                let (mut wt_srv_ga, mut wt_cli_ga) = (None, None);
                check_h2_conn_invariants("h2_wt_srv", &wt_srv, cfg.max_concurrent_streams, &mut wt_srv_ga)?;
                check_h2_conn_invariants("h2_wt_cli", &wt_cli, cfg.max_concurrent_streams, &mut wt_cli_ga)?;
                ok_frames += 1;
                continue;
            }
            11 => {
                // Wave 112: Vectored DATA segments + HPACK tail-value cache pressure (no silent drops)
                fill_fuzz_ascii(src, 4, 32, &mut scratch_a);
                let sid = next_client_sid;
                next_client_sid = next_client_sid.saturating_add(2);
                srv_enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/vec"), (b"x-tail", scratch_a.as_slice())], &mut hblk);
                encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &hblk, pad_len: 0 }, &mut wire).map_err(|e| format!("h2 encode vec headers: {e:?}"))?;
                fill_fuzz_bytes(src, 1, 40, &mut scratch_a);
                fill_fuzz_bytes(src, 1, 40, &mut scratch_b);
                let mut vec_cli = H2Connection::new_client(cfg);
                tmp_out.clear();
                let vsid =
                    vec_cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fuzz.local"), (b":path", b"/vec")], false, &mut tmp_out).map_err(|e| format!("h2 vec send_request: {e:?}"))?;
                let mut segs = Vec::with_capacity(4);
                let written = vec_cli.send_data_vectored_segments(vsid, &[scratch_a.as_slice(), scratch_b.as_slice()], true, &mut segs).map_err(|e| format!("h2 vec send_data: {e:?}"))?;
                let expected_payload: usize = segs.iter().map(|s| s.wire_len()).sum();
                if written != expected_payload || written < scratch_a.len() + scratch_b.len() {
                    return Err(format!("h2 vectored segments mismatch: written={written} total={expected_payload}"));
                }
                srv_open_streams.push(sid);
            }
            12 => {
                // RFC 7838 ALTSVC & RFC 8336 ORIGIN frames
                if src.below(2) == 0 {
                    let origin: &[u8] = if src.below(2) == 0 { b"https://fuzz.local" } else { b"" };
                    let sid = if origin.is_empty() { pick_h2_sid(to_client, &cli_open_streams, &srv_open_streams, next_client_sid) } else { 0 };
                    encode_frame(&Frame::AltSvc { stream_id: sid, origin, field_value: b"h3=\":443\"; ma=3600" }, &mut wire).map_err(|e| format!("h2 encode altsvc: {e:?}"))?;
                } else {
                    scratch_a.clear();
                    let orig = b"https://fuzz.local";
                    scratch_a.extend_from_slice(&(orig.len() as u16).to_be_bytes());
                    scratch_a.extend_from_slice(orig);
                    encode_frame(&Frame::Origin { payload: &scratch_a }, &mut wire).map_err(|e| format!("h2 encode origin: {e:?}"))?;
                }
            }
            13 => {
                // Wave 122-B–124: RFC 9458 OHTTP, RFC 9209 Proxy-Status, RFC 9842 dcb/dcz, and RFC 9651 browser_sec
                use marbhttp_body::codec::{parse_dcb_header, parse_dcz_header, DCB_MAGIC, DCZ_MAGIC};
                use marbhttp_header_secure::{
                    browser_sec::{ClearSiteData, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, OriginAgentCluster, PermissionsPolicy, ReferrerPolicy, SecFetchSite},
                    compression_dict::{AvailableDictionary, DictionaryId, UseAsDictionary},
                    ohttp::{
                        encode_encapsulated_request, encode_encapsulated_response, encode_key_config, parse_encapsulated_request, parse_encapsulated_response, parse_key_config, HpkeAeadId, HpkeKdfId, HpkeKemId,
                        OhttpEncapsulatedRequest, OhttpEncapsulatedResponse, OhttpKeyConfig,
                    },
                    proxy_status::{encode_proxy_status, parse_proxy_status},
                };
                fill_fuzz_bytes(src, 0, 96, &mut scratch_a);
                let _ = parse_key_config(&scratch_a);
                let _ = parse_encapsulated_request(&scratch_a);
                let _ = parse_encapsulated_response(&scratch_a, HpkeAeadId::Aes128Gcm);
                let _ = parse_proxy_status(&scratch_a);
                let _ = parse_dcb_header(&scratch_a);
                let _ = parse_dcz_header(&scratch_a);
                let _ = UseAsDictionary::parse(&scratch_a);
                let _ = AvailableDictionary::parse(&scratch_a);
                let _ = DictionaryId::parse(&scratch_a);
                let _ = ClearSiteData::parse(&scratch_a);
                let _ = CrossOriginOpenerPolicy::parse(&scratch_a);
                let _ = CrossOriginEmbedderPolicy::parse(&scratch_a);
                let _ = OriginAgentCluster::parse(&scratch_a);
                let _ = PermissionsPolicy::parse(&scratch_a);
                let _ = SecFetchSite::parse(&scratch_a);
                let _ = ReferrerPolicy::parse(&scratch_a);

                let mut pk = [0u8; 32];
                for b in &mut pk {
                    *b = src.next_u8();
                }
                let suites = [0x00, 0x01, 0x00, 0x01];
                let kc = OhttpKeyConfig { key_id: src.next_u8(), kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk, symmetric_algorithms: &suites };
                tmp_out.clear();
                encode_key_config(&kc, &mut tmp_out).map_err(|e| format!("ohttp fuzz encode_key_config: {e:?}"))?;
                let (dec_kc, kc_n) = parse_key_config(&tmp_out).map_err(|e| format!("ohttp fuzz parse_key_config: {e:?}"))?;
                if kc_n != tmp_out.len() || dec_kc.key_id != kc.key_id || dec_kc.public_key != pk {
                    return Err("ohttp fuzz key_config roundtrip mismatch".into());
                }
                let ct = if scratch_a.len() >= 16 { &scratch_a[..16] } else { &[0x22u8; 16][..] };
                let req =
                    OhttpEncapsulatedRequest { key_id: kc.key_id, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, kdf_id: HpkeKdfId::HkdfSha256 as u16, aead_id: HpkeAeadId::Aes128Gcm as u16, enc: &pk, ciphertext: ct };
                tmp_out.clear();
                encode_encapsulated_request(&req, &mut tmp_out).map_err(|e| format!("ohttp fuzz encode req: {e:?}"))?;
                let dec_req = parse_encapsulated_request(&tmp_out).map_err(|e| format!("ohttp fuzz parse req: {e:?}"))?;
                if dec_req.ciphertext != ct {
                    return Err("ohttp fuzz encapsulated request mismatch".into());
                }
                let resp = OhttpEncapsulatedResponse { response_nonce: &pk[..16], ciphertext: ct };
                tmp_out.clear();
                encode_encapsulated_response(&resp, HpkeAeadId::Aes128Gcm, &mut tmp_out).map_err(|e| format!("ohttp fuzz encode resp: {e:?}"))?;
                let dec_resp = parse_encapsulated_response(&tmp_out, HpkeAeadId::Aes128Gcm).map_err(|e| format!("ohttp fuzz parse resp: {e:?}"))?;
                if dec_resp.response_nonce != resp.response_nonce || dec_resp.ciphertext != ct {
                    return Err("ohttp fuzz encapsulated response mismatch".into());
                }
                tmp_out.clear();
                tmp_out.extend_from_slice(&DCB_MAGIC);
                tmp_out.extend_from_slice(&pk);
                if parse_dcb_header(&tmp_out) != Some(pk) {
                    return Err("rfc9842 fuzz parse_dcb_header roundtrip mismatch".into());
                }
                tmp_out.clear();
                tmp_out.extend_from_slice(&DCZ_MAGIC);
                tmp_out.extend_from_slice(&pk);
                if parse_dcz_header(&tmp_out) != Some(pk) {
                    return Err("rfc9842 fuzz parse_dcz_header roundtrip mismatch".into());
                }
                let ps_raw = b"EdgeProxy; error=connection_timeout; received-status=504";
                let ps_entries = parse_proxy_status(ps_raw).map_err(|e| format!("rfc9209 fuzz parse: {e:?}"))?;
                tmp_out.clear();
                encode_proxy_status(&ps_entries, &mut tmp_out).map_err(|e| format!("rfc9209 fuzz encode: {e:?}"))?;
                if parse_proxy_status(&tmp_out).is_err() {
                    return Err("rfc9209 fuzz re-parse failed".into());
                }
                ok_frames += 1;
                continue;
            }
            14 => {
                // H2 Extended CONNECT final DATA+FIN RFC 9297 capsule roundtrip
                use marbhttp_h2::{encode_capsule as h2_enc_cap, Capsule as H2Cap};
                fill_fuzz_bytes(src, 1, 48, &mut scratch_a);
                cap_bytes.clear();
                h2_enc_cap(&H2Cap::Datagram { payload: &scratch_a }, &mut cap_bytes).map_err(|e| format!("h2 cap encode: {e:?}"))?;
                let mut reader = marbhttp_h2::CapsuleReader::new(65_536);
                let mut seen = 0usize;
                let split = (cap_bytes.len() / 2).max(1);
                reader.feed(&cap_bytes[..split], |_| seen += 1).map_err(|e| format!("h2 cap feed p1: {e:?}"))?;
                reader.feed(&cap_bytes[split..], |_| seen += 1).map_err(|e| format!("h2 cap feed p2: {e:?}"))?;
                reader.finish().map_err(|e| format!("h2 cap finish on DATA+FIN: {e:?}"))?;
                if seen != 1 {
                    return Err(format!("h2 cap expected 1 capsule before FIN, got {seen}"));
                }
                ok_frames += 1;
                continue;
            }
            _ => {
                // Unexpected CONTINUATION or raw mutated frame header
                let mut fh = [0u8; 9];
                FrameHeader { length: 1, frame_type: FrameType::Continuation, flags: 0x04, stream_id: 1 }.encode(&mut fh).map_err(|e| format!("h2 encode raw frame header: {e:?}"))?;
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
            if to_client {
                reset_h2_client(&mut cli, &mut cli_enc, &mut prev_cli_goaway, &mut next_push_sid, &mut cli_open_streams)?;
            } else {
                let (_, fresh_srv, _) = new_h2_stateful_pair()?;
                srv = fresh_srv;
                srv_enc = HpackEncoder::new(4096);
                prev_srv_goaway = None;
                next_client_sid = 1;
                srv_open_streams.clear();
            }
        }
    }
    if force_init_ops && max_steps >= 16 && ok_frames == 0 {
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

fn classify_h3_err(ctx: &str, err: H3Error, reset: &mut bool) -> Result<(), String> {
    if err == H3Error::BufferTooSmall {
        return Err(format!("{ctx}: unexpected BufferTooSmall with growable buffer"));
    }
    match err.scope() {
        H3ErrorScope::Connection => {
            *reset = true;
            Ok(())
        }
        H3ErrorScope::Stream | H3ErrorScope::Local => Ok(()),
    }
}

fn new_h3_stateful_pair() -> Result<(H3Config, H3Config, H3Connection, H3Connection), String> {
    let srv_cfg = h3_stateful_cfg(H3Role::Server);
    let cli_cfg = h3_stateful_cfg(H3Role::Client);
    let mut srv = H3Connection::new_established(srv_cfg);
    let mut cli = H3Connection::new_client_established(cli_cfg);
    let mut ctrl = Vec::new();
    UniStreamType::Control.encode(&mut ctrl).map_err(|e| format!("h3 setup uni ctrl encode: {e:?}"))?;
    encode_h3_settings(
        &[
            H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 },
            H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 },
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
        ],
        &mut ctrl,
    )
    .map_err(|e| format!("h3 setup settings encode: {e:?}"))?;
    let (_, srv_n) = srv.open_uni_stream(2, &ctrl).map_err(|e| format!("h3 setup srv open ctrl: {e:?}"))?;
    srv.feed_control_frame(&ctrl[srv_n..]).map_err(|e| format!("h3 setup srv settings: {e:?}"))?;
    let (_, cli_n) = cli.open_uni_stream(3, &ctrl).map_err(|e| format!("h3 setup cli open ctrl: {e:?}"))?;
    cli.feed_control_frame(&ctrl[cli_n..]).map_err(|e| format!("h3 setup cli settings: {e:?}"))?;
    Ok((srv_cfg, cli_cfg, srv, cli))
}

fn fuzz_h3_impl<S: FuzzSource>(src: &mut S, max_steps: usize, force_init_ops: bool) -> Result<(), String> {
    let (srv_cfg, cli_cfg, mut srv, mut cli) = new_h3_stateful_pair()?;
    let mut qenc = QpackEncoder::new(4096, true);
    let (mut next_req_sid, mut next_push_id, mut next_push_sid) = (0u64, 0u64, 15u64);
    let mut pending_qpack_es = Vec::with_capacity(128);
    let (mut wire, mut fsec, mut es, mut dec_inst, mut dgram) = (Vec::with_capacity(256), Vec::with_capacity(128), Vec::with_capacity(128), Vec::with_capacity(32), Vec::with_capacity(128));
    let (mut scratch, mut hdr) = (Vec::with_capacity(160), Vec::with_capacity(16));
    let mut ok_ops = 0usize;

    for step in 0..max_steps {
        if !src.has_more() {
            break;
        }
        wire.clear();
        fsec.clear();
        es.clear();
        dec_inst.clear();
        dgram.clear();
        let mut reset_srv = false;
        let mut reset_cli = false;
        let op = if force_init_ops && step < 8 { step } else { src.below(9) };

        match op {
            0 => {
                // Control stream frames (MAX_PUSH_ID, GOAWAY, CANCEL_PUSH, ORIGIN, PRIORITY_UPDATE, GREASE, illegal DATA)
                fill_fuzz_bytes(src, 1, 64, &mut scratch);
                let mut origin_pl = Vec::new();
                let frame = match src.below(8) {
                    0 => H3Frame::MaxPushId { push_id: next_push_id.saturating_add(4) },
                    1 => H3Frame::GoAway { id: next_req_sid },
                    2 => H3Frame::CancelPush { push_id: next_push_id },
                    3 => {
                        let o = b"https://h3.local";
                        origin_pl.extend_from_slice(&(o.len() as u16).to_be_bytes());
                        origin_pl.extend_from_slice(o);
                        H3Frame::Origin { payload: &origin_pl }
                    }
                    4 => H3Frame::PriorityUpdateRequest { element_id: next_req_sid.saturating_sub(4), priority_field_value: b"u=1, i" },
                    5 => H3Frame::PriorityUpdatePush { element_id: next_push_id, priority_field_value: b"u=5" },
                    6 => H3Frame::Unknown { frame_type: 0x21, payload: &scratch },
                    _ => H3Frame::Data { payload: &scratch },
                };
                encode_h3_frame(&frame, &mut wire).map_err(|e| format!("h3 encode ctrl frame: {e:?}"))?;
                match srv.feed_control_frame(&wire) {
                    Ok(_) => ok_ops += 1,
                    Err(e) => classify_h3_err("h3_ctrl", e, &mut reset_srv)?,
                }
            }
            1 => {
                // QPACK encoder stream updates + dynamic-table request HEADERS (with delayed/blocked delivery, never dropped)
                if !pending_qpack_es.is_empty() {
                    if let Err(e) = srv.feed_qpack_encoder_stream(&pending_qpack_es) {
                        classify_h3_err("h3_pending_qpack_es", e, &mut reset_srv)?;
                    }
                    pending_qpack_es.clear();
                }
                if !reset_srv {
                    let sid = next_req_sid;
                    next_req_sid = next_req_sid.saturating_add(4);
                    fill_fuzz_ascii(src, 4, 64, &mut scratch);
                    qenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"h3.local"), (b":path", b"/qpack"), (b"x-dyn", scratch.as_slice())], &mut fsec, Some(&mut es));
                    let delay_es = src.below(4) == 0;
                    if !es.is_empty() && !delay_es {
                        match srv.feed_qpack_encoder_stream(&es) {
                            Ok(_) => ok_ops += 1,
                            Err(e) => classify_h3_err("h3_qpack_es", e, &mut reset_srv)?,
                        }
                    }
                    if !reset_srv {
                        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire).map_err(|e| format!("h3 encode req headers: {e:?}"))?;
                        match srv.feed_request_frame(sid, &wire, src.below(2) == 0) {
                            Ok(_) => ok_ops += 1,
                            Err(e) => classify_h3_err("h3_req_headers", e, &mut reset_srv)?,
                        }
                    }
                    if !reset_srv && delay_es && !es.is_empty() {
                        pending_qpack_es.extend_from_slice(&es);
                    }
                }
            }
            2 => {
                // QPACK decoder stream instructions (valid & adversarial)
                let inst = match src.below(3) {
                    0 => QpackDecoderInstruction::SectionAck(next_req_sid.saturating_sub(4)),
                    1 => QpackDecoderInstruction::StreamCancellation(next_req_sid.saturating_sub(4)),
                    _ => QpackDecoderInstruction::InsertCountIncrement(src.below(3) as u64),
                };
                encode_decoder_instruction_into(inst, &mut dec_inst).map_err(|e| format!("h3 encode qpack dec inst: {e:?}"))?;
                match srv.feed_qpack_decoder_stream(&dec_inst) {
                    Ok(_) => ok_ops += 1,
                    Err(e) => classify_h3_err("h3_qpack_dec", e, &mut reset_srv)?,
                }
            }
            3 => {
                // Request DATA + trailers on active request stream (fuzz-derived payloads)
                let sid = next_req_sid.saturating_sub(4);
                fill_fuzz_bytes(src, 1, 160, &mut scratch);
                encode_h3_frame(&H3Frame::Data { payload: &scratch }, &mut wire).map_err(|e| format!("h3 encode req data: {e:?}"))?;
                match srv.feed_request_frame(sid, &wire, false) {
                    Ok(_) => ok_ops += 1,
                    Err(e) => classify_h3_err("h3_req_data", e, &mut reset_srv)?,
                }
                if !reset_srv {
                    wire.clear();
                    fill_fuzz_ascii(src, 1, 32, &mut scratch);
                    QpackEncoder::new(0, false).encode_field_section(&[(b"x-trl", scratch.as_slice())], &mut fsec, None);
                    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire).map_err(|e| format!("h3 encode req trailers: {e:?}"))?;
                    match srv.feed_request_frame(sid, &wire, true) {
                        Ok(_) => ok_ops += 1,
                        Err(e) => classify_h3_err("h3_req_trailers", e, &mut reset_srv)?,
                    }
                }
            }
            4 => {
                // Push stream lifecycle on client connection
                let pid = next_push_id;
                next_push_id = next_push_id.saturating_add(1);
                let psid = next_push_sid;
                next_push_sid = next_push_sid.saturating_add(4);
                hdr.clear();
                UniStreamType::Push.encode(&mut hdr).map_err(|e| format!("h3 encode push uni type: {e:?}"))?;
                let mut pid_buf = [0u8; 8];
                let pid_n = encode_varint(pid, &mut pid_buf).map_err(|e| format!("h3 encode push id: {e:?}"))?;
                hdr.extend_from_slice(&pid_buf[..pid_n]);
                match cli.open_uni_stream(psid, &hdr) {
                    Ok((_, off)) => {
                        ok_ops += 1;
                        if let Err(e) = cli.bind_push_stream(psid, &hdr[off..]) {
                            classify_h3_err("h3_bind_push", e, &mut reset_cli)?;
                        }
                    }
                    Err(e) => classify_h3_err("h3_open_push", e, &mut reset_cli)?,
                }
                if !reset_cli {
                    QpackEncoder::new(0, false).encode_field_section(&[(b":status", b"200")], &mut fsec, None);
                    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire).map_err(|e| format!("h3 encode push headers: {e:?}"))?;
                    if let Err(e) = cli.feed_push_frame(psid, &wire, false) {
                        classify_h3_err("h3_push_headers", e, &mut reset_cli)?;
                    }
                }
                if !reset_cli {
                    wire.clear();
                    fill_fuzz_bytes(src, 1, 128, &mut scratch);
                    encode_h3_frame(&H3Frame::Data { payload: &scratch }, &mut wire).map_err(|e| format!("h3 encode push data: {e:?}"))?;
                    if let Err(e) = cli.feed_push_frame(psid, &wire, true) {
                        classify_h3_err("h3_push_data", e, &mut reset_cli)?;
                    }
                }
                if !reset_cli && let Err(e) = cli.finish_push_stream(psid) {
                    classify_h3_err("h3_finish_push", e, &mut reset_cli)?;
                }
            }
            5 => {
                // Register WebTransport session + bind uni/bidi WT streams
                let sid = next_req_sid;
                next_req_sid = next_req_sid.saturating_add(4);
                QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"h3.local"), (b":path", b"/wt")], &mut fsec, None);
                encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire).map_err(|e| format!("h3 encode wt connect: {e:?}"))?;
                match srv.feed_request_frame(sid, &wire, false) {
                    Ok(_) => {
                        ok_ops += 1;
                        if let Err(e) = srv.register_webtransport_session(sid) {
                            classify_h3_err("h3_register_wt", e, &mut reset_srv)?;
                        }
                    }
                    Err(e) => classify_h3_err("h3_wt_connect", e, &mut reset_srv)?,
                }
            }
            6 => {
                // RFC 9297 Capsule stream feeding (incl. final DATA+FIN) + RFC 9484 MASQUE CONNECT-IP fuzzing
                use core::net::{IpAddr, Ipv4Addr};
                use marbhttp_h3::masque::{
                    decode_h3_masque_datagram, decode_ip_capsule, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_masque_datagram,
                    encode_route_advertisement, AssignedAddress, IpAddressRange, IpCapsule, RequestedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
                };
                let sid = next_req_sid.saturating_sub(4);
                fill_fuzz_bytes(src, 1, 128, &mut scratch);
                let _ = decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &scratch);
                let _ = decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &scratch);
                let _ = decode_ip_capsule_raw(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &scratch);
                let _ = decode_masque_datagram(&scratch);
                let _ = decode_h3_masque_datagram(&scratch);
                let _ = marbhttp_header_secure::masque_ip::validate_ip_packet(&scratch);
                let mut ttl_pkt = scratch.clone();
                let _ = marbhttp_header_secure::masque_ip::decrement_ip_ttl(&mut ttl_pkt);
                if let Ok(txt) = core::str::from_utf8(&scratch) {
                    let _ = marbhttp_header_secure::masque_ip::parse_connect_ip_template("/.well-known/masque/ip/{target}/{ipproto}/", txt);
                }
                let oct = [10u8, src.next_u8(), src.next_u8(), src.next_u8()];
                let assigned = [AssignedAddress { request_id: u64::from(oct[1]), addr: IpAddr::V4(Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3])), prefix_len: 32 }];
                dgram.clear();
                encode_address_assign(&assigned, &mut dgram).map_err(|e| format!("masque encode_address_assign: {e:?}"))?;
                let (ip_cap_raw, _) = decode_capsule(&dgram, 4096).map_err(|e| format!("masque decode_capsule: {e:?}"))?;
                let IpCapsule::AddressAssign(it) = decode_ip_capsule(ip_cap_raw).map_err(|e| format!("masque decode_ip_capsule: {e:?}"))? else {
                    return Err("masque expected AddressAssign".into());
                };
                if it.collect::<Vec<_>>() != assigned {
                    return Err("masque AddressAssign roundtrip mismatch".into());
                }
                let requested = [RequestedAddress { request_id: u64::from(oct[1]).max(1), addr: IpAddr::V4(Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3])), prefix_len: 32 }];
                dgram.clear();
                encode_address_request(&requested, &mut dgram).map_err(|e| format!("masque encode_address_request: {e:?}"))?;
                let (req_cap_raw, _) = decode_capsule(&dgram, 4096).map_err(|e| format!("masque decode req capsule: {e:?}"))?;
                if !matches!(decode_ip_capsule(req_cap_raw), Ok(IpCapsule::AddressRequest(_))) {
                    return Err("masque expected AddressRequest".into());
                }
                let lo = oct[2].min(oct[3]);
                let hi = oct[2].max(oct[3]);
                let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, oct[1], lo, 0)), end: IpAddr::V4(Ipv4Addr::new(10, oct[1], hi, 255)), ip_protocol: oct[1] }];
                dgram.clear();
                encode_route_advertisement(&routes, &mut dgram).map_err(|e| format!("masque encode_route_adv: {e:?}"))?;
                let (rt_cap_raw, _) = decode_capsule(&dgram, 4096).map_err(|e| format!("masque decode route capsule: {e:?}"))?;
                if !matches!(decode_ip_capsule(rt_cap_raw), Ok(IpCapsule::RouteAdvertisement(_))) {
                    return Err("masque expected RouteAdvertisement".into());
                }
                dgram.clear();
                encode_masque_datagram(0, &scratch, &mut dgram).map_err(|e| format!("masque encode dgram: {e:?}"))?;
                if decode_masque_datagram(&dgram) != Ok((0, scratch.as_slice())) {
                    return Err("masque datagram roundtrip mismatch".into());
                }
                dgram.clear();
                encode_h3_masque_datagram(sid, 0, &scratch, &mut dgram).map_err(|e| format!("masque encode h3 dgram: {e:?}"))?;
                if decode_h3_masque_datagram(&dgram) != Ok((sid, 0, scratch.as_slice())) {
                    return Err("masque h3 datagram roundtrip mismatch".into());
                }
                let cap = match src.below(4) {
                    0 => Capsule::Datagram { payload: &scratch },
                    1 => Capsule::WtMaxData { max_data: 4096 },
                    2 => Capsule::DrainWebTransportSession,
                    _ => Capsule::Unknown { capsule_type: 0x21, value: &scratch },
                };
                encode_capsule(&cap, &mut wire).map_err(|e| format!("h3 encode capsule: {e:?}"))?;
                let split = (wire.len() / 2).max(1).min(wire.len());
                let fin = src.below(2) == 0;
                if let Err(e) = srv.feed_capsule_data(sid, &wire[..split], false, |_, _| {}) {
                    classify_h3_err("h3_capsule_part1", e, &mut reset_srv)?;
                }
                if !reset_srv && let Err(e) = srv.feed_capsule_data(sid, &wire[split..], fin, |_, _| {}) {
                    classify_h3_err("h3_capsule_part2", e, &mut reset_srv)?;
                }
            }
            7 => {
                // RFC 9297 HTTP/3 datagram encode/decode + feed_datagram (fuzz-derived payload)
                let sid = next_req_sid.saturating_sub(4);
                fill_fuzz_bytes(src, 1, 128, &mut scratch);
                encode_h3_datagram(sid, &scratch, &mut dgram).map_err(|e| format!("h3 encode dgram: {e:?}"))?;
                let (dsid, dpl) = decode_h3_datagram(&dgram).map_err(|e| format!("h3 dgram rt decode: {e:?}"))?;
                if dsid != sid || dpl != scratch.as_slice() {
                    return Err(format!("h3 dgram rt mismatch: ({dsid}, {dpl:?})"));
                }
                match srv.feed_datagram(&dgram) {
                    Ok(_) => ok_ops += 1,
                    Err(e) => classify_h3_err("h3_dgram", e, &mut reset_srv)?,
                }
            }
            _ => {
                // Adversarial mutated control/request bytes (up to 1024B)
                let len = 1 + src.below(1024);
                wire.extend((0..len).map(|_| src.next_u8()));
                if let Err(e) = srv.feed_request_frame(next_req_sid, &wire, src.below(2) == 0) {
                    classify_h3_err("h3_mutated_req", e, &mut reset_srv)?;
                }
            }
        }

        check_h3_conn_invariants("h3_srv", &srv, &srv_cfg)?;
        check_h3_conn_invariants("h3_cli", &cli, &cli_cfg)?;
        if reset_srv {
            let (_, _, fresh_srv, _) = new_h3_stateful_pair()?;
            srv = fresh_srv;
            qenc = QpackEncoder::new(4096, true);
            next_req_sid = 0;
            pending_qpack_es.clear();
        }
        if reset_cli {
            let (_, _, _, fresh_cli) = new_h3_stateful_pair()?;
            cli = fresh_cli;
            next_push_id = 0;
            next_push_sid = 15;
        }
    }
    if force_init_ops && max_steps >= 16 && ok_ops == 0 {
        return Err("h3 stateful fuzzer made zero accepted progress".into());
    }
    Ok(())
}

fn fuzz_quic_impl<S: FuzzSource>(src: &mut S, max_steps: usize, force_init_ops: bool) -> Result<(), String> {
    let policy = match src.below(3) {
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

    for step in 0..max_steps {
        if !src.has_more() {
            break;
        }
        pkt.clear();
        let op = if force_init_ops && step < 9 { step } else { src.below(10) };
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
                let big_len = 1200 + src.below(64);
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
                let h_1rtt = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: src.below(2) == 0, pn_len: 1, dcid: &dcid };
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
                match ql.on_zero_rtt_packet(&h_0rtt) {
                    Ok(()) => {
                        if policy == ZeroRttPolicy::Disabled || ql.is_closed() {
                            return Err("on_zero_rtt_packet succeeded when disabled or closed".into());
                        }
                    }
                    Err(H3Error::BufferTooSmall) => return Err("on_zero_rtt_packet returned unexpected BufferTooSmall".into()),
                    Err(_) => {}
                }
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
                    let rx = 100 + src.below(300);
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
                    if let Err(H3Error::BufferTooSmall) = ql.on_handshake_alpn(b"h3") {
                        return Err("QUIC on_handshake_alpn(h3) returned BufferTooSmall".into());
                    }
                    let h_hs = QuicPacketHeader::Handshake { version: 1, dcid: &dcid, scid: &scid, payload_len: 4, pn_len: 1 };
                    if let Err(H3Error::BufferTooSmall) = ql.on_client_handshake(&h_hs) {
                        return Err("QUIC on_client_handshake returned BufferTooSmall".into());
                    }
                    match ql.confirm_handshake() {
                        Ok(()) => {
                            if !ql.handshake_confirmed() {
                                return Err("QUIC confirm_handshake succeeded without setting handshake_confirmed".into());
                            }
                        }
                        Err(H3Error::BufferTooSmall) => return Err("QUIC confirm_handshake returned BufferTooSmall".into()),
                        Err(_) => {}
                    }
                }
            }
            5 => {
                // 1-RTT Short header + key phase flip + GSO batching with independent budget accounting
                let kp = src.below(2) == 0;
                let h_1rtt = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: kp, pn_len: 1, dcid: &dcid };
                if let Err(H3Error::BufferTooSmall) = ql.on_short_header_with_pn(&h_1rtt, step as u64 + 1) {
                    return Err("QUIC on_short_header_with_pn returned BufferTooSmall".into());
                }
                match gso.try_push(&[0x40; 32], EncryptionLevel::OneRtt, kp, Some(&ql)) {
                    Ok(marbhttp_h3::QuicGsoPushOutcome::Queued) => {
                        if gso.is_empty() {
                            return Err("GSO batcher remained empty after Queued try_push".into());
                        }
                    }
                    Ok(marbhttp_h3::QuicGsoPushOutcome::FlushRequired) => {}
                    Err(H3Error::BufferTooSmall) => return Err("GSO try_push returned BufferTooSmall".into()),
                    Err(_) => {}
                }
                if !gso.is_empty() && src.below(2) == 0 {
                    let was_unvalidated = !ql.address_validated();
                    let drain_res = if src.below(2) == 0 {
                        gso.drain_bytes_with(Some(&mut ql), |seg| Ok::<_, H3Error>(seg.data.len())).map(|n| (n > 0).then_some(n))
                    } else {
                        gso.drain_with(Some(&mut ql), |seg| Ok::<_, H3Error>(seg.data.len()))
                    };
                    if let Ok(Some(drained)) = drain_res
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
                    if src.below(2) == 0 {
                        ql.validate_address();
                        match ql.on_path_response_migrated() {
                            Ok(()) => {
                                if !ql.address_validated() {
                                    return Err("QUIC address not validated after on_path_response_migrated".into());
                                }
                            }
                            Err(H3Error::BufferTooSmall) => return Err("QUIC on_path_response_migrated returned BufferTooSmall".into()),
                            Err(_) => {}
                        }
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
                let mut reset_dg = [0x41u8; 32];
                let tok = [0x5au8; 16];
                reset_dg[16..].copy_from_slice(&tok);
                if !detect_stateless_reset(&reset_dg, &tok) {
                    return Err("stateless reset detection failed".into());
                }
                if src.below(4) == 0 {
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
            8 => {
                // RFC 9368 QUIC Compatible Version Negotiation (valid roundtrip + untrusted bytes)
                use marbhttp_h3::quic::{decode_version_information, encode_version_information, select_compatible_version, validate_server_version_information};
                let offered: &[u32] = if src.below(2) == 0 { &[QUIC_V2, QUIC_V1] } else { &[QUIC_V1, QUIC_V2] };
                encode_version_information(QUIC_V1, offered, &mut pkt).map_err(|e| format!("quic cvn encode: {e:?}"))?;
                let vi = decode_version_information(&pkt).map_err(|e| format!("quic cvn decode: {e:?}"))?;
                let chosen = select_compatible_version(QUIC_V1, &vi, &[QUIC_V2, QUIC_V1]).map_err(|e| format!("quic cvn select: {e:?}"))?;
                if chosen != offered[0] {
                    return Err(format!("quic cvn chosen mismatch: got {chosen:#x} expected {:#x}", offered[0]));
                }
                pkt.clear();
                encode_version_information(chosen, offered, &mut pkt).map_err(|e| format!("quic cvn srv encode: {e:?}"))?;
                let srv_vi = decode_version_information(&pkt).map_err(|e| format!("quic cvn srv decode: {e:?}"))?;
                validate_server_version_information(chosen, offered, &srv_vi).map_err(|e| format!("quic cvn validate: {e:?}"))?;
                pkt.clear();
                let rlen = src.below(64);
                pkt.extend((0..rlen).map(|_| src.next_u8()));
                if let Ok(raw_vi) = decode_version_information(&pkt) {
                    let _ = select_compatible_version(raw_vi.chosen_version, &raw_vi, &[QUIC_V2, QUIC_V1]);
                }
            }
            _ => {
                // Mutated coalesced datagram edge cases up to full MTU (1500B; must never panic)
                let len = src.below(1500);
                pkt.extend((0..len).map(|_| src.next_u8()));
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

use crate::loopback::MemQuicTransport as WtMemTransport;

fn drain_wt_to(src: &mut WtMemTransport, ctx: &str, dst: &mut H3TransportDriver, dst_tx: &mut WtMemTransport, reset_flag: &mut bool) -> Result<(), String> {
    for (sid, data, fin) in std::mem::take(&mut src.uni) {
        if let Err(e) = dst.process_event(dst_tx, TransportEvent::UniStreamData { stream_id: sid, data: &data, fin }, |_, _| {}) {
            classify_h3_err(ctx, e, reset_flag)?;
        }
    }
    for (sid, data, fin) in std::mem::take(&mut src.bidi) {
        if let Err(e) = dst.process_event(dst_tx, TransportEvent::BidiStreamData { stream_id: sid, data: &data, fin }, |_, _| {}) {
            classify_h3_err(ctx, e, reset_flag)?;
        }
    }
    for dg in std::mem::take(&mut src.dgrams) {
        if let Err(e) = dst.process_event(dst_tx, TransportEvent::Datagram { data: &dg }, |_, _| {}) {
            classify_h3_err(ctx, e, reset_flag)?;
        }
    }
    Ok(())
}

fn drain_wt_pair(cli: &mut H3TransportDriver, cli_tx: &mut WtMemTransport, srv: &mut H3TransportDriver, srv_tx: &mut WtMemTransport, reset_flag: &mut bool) -> Result<(), String> {
    for _ in 0..8 {
        if cli_tx.is_empty() && srv_tx.is_empty() {
            break;
        }
        if !cli_tx.is_empty() {
            drain_wt_to(cli_tx, "wt_cli_to_srv", srv, srv_tx, reset_flag)?;
        }
        if !srv_tx.is_empty() {
            drain_wt_to(srv_tx, "wt_srv_to_cli", cli, cli_tx, reset_flag)?;
        }
    }
    Ok(())
}

fn new_wt_stateful_pair() -> Result<(H3Config, H3Config, H3TransportDriver, WtMemTransport, H3TransportDriver, WtMemTransport), String> {
    let cli_cfg = wt_stateful_cfg(H3Role::Client);
    let srv_cfg = wt_stateful_cfg(H3Role::Server);
    let mut cli = H3TransportDriver::new(H3Connection::new(cli_cfg));
    let mut srv = H3TransportDriver::new(H3Connection::new(srv_cfg));
    let (mut cli_tx, mut srv_tx) = (WtMemTransport::default(), WtMemTransport::default());
    for (d, tx) in [(&mut cli, &mut cli_tx), (&mut srv, &mut srv_tx)] {
        d.process_event(tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}).map_err(|e| format!("wt setup alpn: {e:?}"))?;
        d.process_event(tx, TransportEvent::HandshakeConfirmed, |_, _| {}).map_err(|e| format!("wt setup confirm: {e:?}"))?;
    }
    cli.open_local_control_stream(&mut cli_tx, 2).map_err(|e| format!("wt setup cli ctrl: {e:?}"))?;
    srv.open_local_control_stream(&mut srv_tx, 3).map_err(|e| format!("wt setup srv ctrl: {e:?}"))?;
    let mut setup_reset = false;
    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut setup_reset)?;
    if setup_reset {
        return Err("wt setup triggered connection-scoped error".into());
    }
    Ok((cli_cfg, srv_cfg, cli, cli_tx, srv, srv_tx))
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

fn fuzz_wt_impl<S: FuzzSource>(src: &mut S, max_steps: usize, force_init_ops: bool) -> Result<(), String> {
    let (cli_cfg, srv_cfg, mut cli, mut cli_tx, mut srv, mut srv_tx) = new_wt_stateful_pair()?;

    let mut sessions = Vec::new();
    let (mut next_bidi_sid, mut next_uni_sid) = (0u64, 6u64);
    let mut cap_wire = Vec::with_capacity(128);
    let mut raw_hdr = Vec::with_capacity(24);
    let mut fuzz_buf = Vec::with_capacity(128);
    let mut wt_reset_flag = false;

    for step in 0..max_steps {
        if !src.has_more() {
            break;
        }
        let op = if force_init_ops && step < 8 { step } else { src.below(9) };
        match op {
            0 => {
                // Open a new WebTransport session (exercises max_sessions cap when > 3)
                let sid = next_bidi_sid;
                next_bidi_sid = next_bidi_sid.saturating_add(4);
                let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.local"), (b":path", b"/session")];
                match cli.send_request(&mut cli_tx, sid, wt_req, None, false) {
                    Ok(_) => {
                        drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                        if !wt_reset_flag {
                            match srv.send_response(&mut srv_tx, sid, &[(b":status", b"200")], None, false) {
                                Ok(_) => {
                                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                                    if !wt_reset_flag {
                                        sessions.push(sid);
                                    }
                                }
                                Err(e) => classify_h3_err("wt_send_resp", e, &mut wt_reset_flag)?,
                            }
                        }
                    }
                    Err(e) => classify_h3_err("wt_send_req", e, &mut wt_reset_flag)?,
                }
            }
            1 => {
                // Open and send data on a WebTransport uni stream (exercises uni stream cap & data flow control)
                if let Some(&sess) = sessions.last() {
                    let usid = next_uni_sid;
                    next_uni_sid = next_uni_sid.saturating_add(4);
                    if let Err(e) = cli.open_webtransport_uni_stream(&mut cli_tx, usid, sess) {
                        classify_h3_err("wt_open_uni", e, &mut wt_reset_flag)?;
                    }
                    fill_fuzz_bytes(src, 1, 128, &mut fuzz_buf);
                    if let Err(e) = cli.send_webtransport_uni_data(&mut cli_tx, usid, &fuzz_buf, src.below(2) == 0) {
                        classify_h3_err("wt_send_uni", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                }
            }
            2 => {
                // Open and send data on a WebTransport bidi stream (exercises bidi stream cap & data flow control)
                if let Some(&sess) = sessions.last() {
                    let bsid = next_bidi_sid;
                    next_bidi_sid = next_bidi_sid.saturating_add(4);
                    if let Err(e) = cli.open_webtransport_bidi_stream(&mut cli_tx, bsid, sess) {
                        classify_h3_err("wt_open_bidi", e, &mut wt_reset_flag)?;
                    }
                    fill_fuzz_bytes(src, 1, 128, &mut fuzz_buf);
                    if let Err(e) = cli.send_webtransport_bidi_data(&mut cli_tx, bsid, &fuzz_buf, src.below(2) == 0) {
                        classify_h3_err("wt_send_bidi", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                }
            }
            3 => {
                // Capsule framing round-trip + whole vs 1-byte split CapsuleReader parity
                cap_wire.clear();
                fill_fuzz_bytes(src, 1, 64, &mut fuzz_buf);
                let cap = match src.below(7) {
                    0 => Capsule::Datagram { payload: &fuzz_buf },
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
                    let send_fin = src.below(4) == 0;
                    if let Err(e) = cli.send_capsule(&mut cli_tx, sess, &cap, send_fin) {
                        classify_h3_err("wt_send_capsule", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                    if let Capsule::Datagram { .. } = cap {
                        let (std_cap, std_n) = decode_capsule(&cap_wire, 65_536).map_err(|e| format!("wt std decode capsule: {e:?}"))?;
                        if std_cap != cap || std_n != cap_wire.len() {
                            return Err(format!("wt std capsule mismatch: {std_cap:?} vs {cap:?}"));
                        }
                    }
                }
            }
            4 => {
                // Early/reordered WebTransport uni stream targeting an unopened future session ID
                let future_sess = next_bidi_sid.saturating_add(4);
                let usid = next_uni_sid;
                next_uni_sid = next_uni_sid.saturating_add(4);
                raw_hdr.clear();
                let mut vbuf = [0u8; 8];
                let n1 = encode_varint(0x54, &mut vbuf).map_err(|e| format!("wt early uni type encode: {e:?}"))?;
                raw_hdr.extend_from_slice(&vbuf[..n1]);
                let n2 = encode_varint(future_sess, &mut vbuf).map_err(|e| format!("wt early sess id encode: {e:?}"))?;
                raw_hdr.extend_from_slice(&vbuf[..n2]);
                raw_hdr.extend_from_slice(b"early");
                cli_tx.send_uni_stream(usid, &raw_hdr).map_err(|()| "wt mem transport send_uni failed".to_string())?;
                drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
            }
            5 => {
                // RFC 9297 datagram over WebTransport session
                if let Some(&sess) = sessions.last() {
                    fill_fuzz_bytes(src, 1, 128, &mut fuzz_buf);
                    if let Err(e) = cli.send_datagram(&mut cli_tx, sess, &fuzz_buf) {
                        classify_h3_err("wt_send_dgram", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                }
            }
            6 => {
                // Drain WebTransport session
                if let Some(&sess) = sessions.first() {
                    if let Err(e) = srv.drain_webtransport_session(&mut srv_tx, sess) {
                        classify_h3_err("wt_drain_sess", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                }
            }
            7 => {
                // Close WebTransport session cleanly
                if let Some(sess) = sessions.first().copied() {
                    if let Err(e) = cli.close_webtransport_session_with_error(&mut cli_tx, sess, (step as u32) & 0xff, b"close") {
                        classify_h3_err("wt_close_with_err", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                    cli.close_webtransport_session(&mut cli_tx, sess);
                    srv.close_webtransport_session(&mut srv_tx, sess);
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                    sessions.remove(0);
                }
            }
            _ => {
                // Send flow-control credit update from server to client
                if let Some(&sess) = sessions.last() {
                    if let Err(e) = srv.send_capsule(&mut srv_tx, sess, &Capsule::WtMaxData { max_data: 1024 }, false) {
                        classify_h3_err("wt_srv_credit", e, &mut wt_reset_flag)?;
                    }
                    drain_wt_pair(&mut cli, &mut cli_tx, &mut srv, &mut srv_tx, &mut wt_reset_flag)?;
                }
            }
        }

        check_wt_driver_invariants("wt_cli", &cli, &cli_cfg, &sessions)?;
        check_wt_driver_invariants("wt_srv", &srv, &srv_cfg, &sessions)?;
        if wt_reset_flag {
            let (_, _, fresh_cli, fresh_cli_tx, fresh_srv, fresh_srv_tx) = new_wt_stateful_pair()?;
            cli = fresh_cli;
            cli_tx = fresh_cli_tx;
            srv = fresh_srv;
            srv_tx = fresh_srv_tx;
            sessions.clear();
            next_bidi_sid = 0;
            next_uni_sid = 6;
            wt_reset_flag = false;
        }
    }
    Ok(())
}

fn fuzz_ws_impl<S: FuzzSource>(src: &mut S, steps: usize) -> Result<(), String> {
    use marbhttp_body::ws_deflate::{ws_message_compressor, ws_message_decompressor};
    use marbhttp_header_secure::websocket::{
        apply_mask, apply_mask_offset, strip_deflate_trailer, FrameHeader, FrameHeaderStatus, Opcode, PerMessageDeflateConfig, PerMessageDeflatePolicy, SecWebSocketExtensions, WsCloseHandshake, WsCloseState,
        WsFrameConfig, WsFrameDecoder, WsRole,
    };
    use marbhttp_header_secure::SliceSink;

    let pmd_cfg = PerMessageDeflateConfig::new().with_client_no_context_takeover(true).with_server_no_context_takeover(true);
    let mut cli_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client).with_allow_rsv1(true).with_enforce_close_handshake(true));
    let mut srv_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_allow_rsv1(true).with_enforce_close_handshake(true));
    let mut cli_hs = WsCloseHandshake::new();
    let mut srv_hs = WsCloseHandshake::new();
    let mut comp = ws_message_compressor(&pmd_cfg, WsRole::Client);
    let mut decomp = ws_message_decompressor(&pmd_cfg, WsRole::Server, 512);
    let mut tmp = Vec::with_capacity(128);
    let mut wire = Vec::with_capacity(128);

    for _ in 0..steps {
        if !src.has_more() {
            break;
        }
        match src.next_u8() % 7 {
            0 => {
                // Valid frame header encode/decode roundtrip + SWAR mask involution & offset equivalence.
                let op = match src.next_u8() % 5 {
                    0 => Opcode::Text,
                    1 => Opcode::Binary,
                    2 => Opcode::Ping,
                    3 => Opcode::Pong,
                    _ => Opcode::Close,
                };
                let masked = (src.next_u8() & 1) != 0;
                let mask = [src.next_u8(), src.next_u8(), src.next_u8(), src.next_u8()];
                fill_fuzz_bytes(src, 0, if op.is_control() { 32 } else { 96 }, &mut tmp);
                let hdr = FrameHeader::new(true, op, tmp.len() as u64).with_mask(masked.then_some(mask));
                let mut hbuf = [0u8; 14];
                let mut sink = SliceSink::new(&mut hbuf);
                let written = hdr.encode(&mut sink).map_err(|e| format!("ws hdr encode: {e:?}"))?;
                let decoded = FrameHeader::decode(sink.as_slice(), true).map_err(|e| format!("ws hdr decode: {e:?}"))?;
                if decoded != FrameHeaderStatus::Complete(hdr, written) {
                    return Err("ws FrameHeader roundtrip mismatch".into());
                }
                let mut masked_a = tmp.clone();
                apply_mask(mask, &mut masked_a);
                let mut unmasked = masked_a.clone();
                apply_mask(mask, &mut unmasked);
                if unmasked != tmp {
                    return Err("ws apply_mask involution failed".into());
                }
                let split = if tmp.is_empty() { 0 } else { src.below(tmp.len() + 1) };
                let mut masked_b = tmp.clone();
                apply_mask(mask, &mut masked_b[..split]);
                apply_mask_offset(mask, split, &mut masked_b[split..]);
                if masked_a != masked_b {
                    return Err("ws apply_mask_offset split equivalence failed".into());
                }
            }
            1 => {
                // Adversarial raw wire bytes into FrameHeader::decode and stateful WsFrameDecoder.
                fill_fuzz_bytes(src, 0, 64, &mut tmp);
                let _ = FrameHeader::decode(&tmp, true);
                let _ = FrameHeader::decode(&tmp, false);
                let dec = if (src.next_u8() & 1) == 0 { &mut srv_dec } else { &mut cli_dec };
                if let Ok(FrameHeaderStatus::Complete(hdr, consumed)) = dec.decode_header(&tmp) {
                    let body = &tmp[consumed..];
                    let take = (hdr.payload_len as usize).min(body.len());
                    let _ = dec.validate_payload_chunk(&hdr, &body[..take], true);
                }
            }
            2 => {
                // RFC 7692 permessage-deflate bounded roundtrip (compress -> decompress).
                fill_fuzz_bytes(src, 0, 128, &mut tmp);
                wire.clear();
                if comp.compress_message(Opcode::Binary, &tmp, &mut wire).is_ok() {
                    let mut out = Vec::new();
                    let n = decomp.decompress_message(Opcode::Binary, &wire, &mut out).map_err(|e| format!("ws_deflate roundtrip decompress: {e:?}"))?;
                    if n != tmp.len() || out != tmp {
                        return Err("ws_deflate roundtrip payload mismatch".into());
                    }
                }
            }
            3 => {
                // Adversarial raw compressed bytes into bounded ws_message_decompressor.
                fill_fuzz_bytes(src, 0, 96, &mut tmp);
                let mut adv_decomp = ws_message_decompressor(&pmd_cfg, WsRole::Server, 256);
                let mut out = Vec::new();
                if let Ok(n) = adv_decomp.decompress_message(Opcode::Binary, &tmp, &mut out)
                    && (n > 256 || out.len() != n)
                {
                    return Err(format!("ws_deflate exceeded max payload bound: n={n} len={}", out.len()));
                }
                if let Some(stripped) = strip_deflate_trailer(&tmp)
                    && stripped.len() + 4 != tmp.len()
                {
                    return Err("strip_deflate_trailer length invariant failed".into());
                }
            }
            4 => {
                // WsCloseHandshake FSM transitions and post-close invariants.
                fill_fuzz_bytes(src, 0, 32, &mut tmp);
                let mask = [src.next_u8(), src.next_u8(), src.next_u8(), src.next_u8()];
                let mut cbuf = [0u8; 140];
                let mut csink = SliceSink::new(&mut cbuf);
                if cli_hs.is_open() {
                    let _ = cli_hs.encode_close_frame(WsRole::Client, Some(mask), Some(1000), "bye", &mut csink);
                    if cli_hs.state() == WsCloseState::CloseSent && cli_hs.check_send_frame(Opcode::Text).is_ok() {
                        return Err("ws close handshake allowed sending Text after CloseSent".into());
                    }
                } else {
                    let _ = cli_hs.on_recv_close(&tmp);
                }
                if let Ok(ev) = srv_hs.on_recv_close(&tmp)
                    && ev.should_echo
                {
                    let mut ebuf = [0u8; 140];
                    let mut esink = SliceSink::new(&mut ebuf);
                    let _ = srv_hs.encode_echo_close(WsRole::Server, None, &mut esink);
                    if !srv_hs.is_closed() {
                        return Err("ws server echo-close did not transition to Closed".into());
                    }
                }
            }
            5 => {
                // RFC 7692 extension header parsing & negotiation.
                fill_fuzz_bytes(src, 0, 96, &mut tmp);
                if let Ok(exts) = SecWebSocketExtensions::parse(&tmp)
                    && let Some(cfg) = PerMessageDeflateConfig::negotiate_from_extensions(&exts, &PerMessageDeflatePolicy::new())
                {
                    let mut ebuf = [0u8; 128];
                    let mut esink = SliceSink::new(&mut ebuf);
                    let _ = cfg.encode(&mut esink);
                }
            }
            _ => {
                cli_dec.reset();
                srv_dec.reset();
                cli_hs.reset();
                srv_hs.reset();
                comp.reset();
                decomp.reset();
            }
        }
    }
    Ok(())
}

fn fuzz_h1_impl<S: FuzzSource>(src: &mut S, steps: usize) -> Result<(), String> {
    use marbhttp_header_secure::h1_conn::{H1Conn, H1ConnConfig, H1RequestSpec, H1ResponseSpec, H1State};
    use marbhttp_header_secure::{ConnectionSignals, RequestMethod};

    let mut cfg = H1ConnConfig::new().with_allow_pipelining(true).with_max_pipeline(4).with_max_interim_responses(4);
    let mut cli = H1Conn::with_config(marbhttp_header_secure::h1_conn::H1Role::Client, cfg);
    let mut srv = H1Conn::with_config(marbhttp_header_secure::h1_conn::H1Role::Server, cfg);

    for _ in 0..steps {
        if !src.has_more() {
            break;
        }
        match src.next_u8() % 7 {
            0 => {
                // Send a request head on client with varied method/version/framing/expect/upgrade/close.
                let flags = src.next_u8();
                let method = match flags & 3 {
                    0 => RequestMethod::Other,
                    1 => RequestMethod::Head,
                    _ => RequestMethod::Connect,
                };
                let ver = (flags >> 2) & 1;
                let chunked = (flags & 8) != 0 && ver == 1;
                let expect_100 = (flags & 16) != 0 && ver == 1;
                let close = (flags & 32) != 0;
                let upgrade = (flags & 64) != 0 && ver == 1 && !chunked;
                let cl = u64::from(src.next_u8() & 63);
                let mut spec =
                    H1RequestSpec::new(method).with_version(ver).with_connection(ConnectionSignals::_from_bits(u8::from(close) | (u8::from(upgrade) << 2))).with_upgrade(upgrade).with_expect_100_continue(expect_100);
                if chunked {
                    spec = spec.with_chunked(true);
                } else if cl > 0 && !upgrade {
                    spec = spec.with_content_length(cl);
                }
                let _ = cli.on_send_request_head(spec);
            }
            1 => {
                // Advance client request body (CL or chunked + trailers).
                let sub = src.next_u8() % 4;
                match sub {
                    0 => {
                        let _ = cli.on_request_body_bytes(u64::from(src.next_u8() & 31));
                    }
                    1 => {
                        let _ = cli.on_request_chunk_end();
                    }
                    2 => {
                        let _ = cli.on_request_trailers_complete();
                    }
                    _ => {
                        let _ = cli.on_request_body_complete();
                    }
                }
            }
            2 => {
                // Server informational response checks (100/102/103 valid; 101 invalid via informational).
                let st = match src.next_u8() % 4 {
                    0 => 100,
                    1 => 101,
                    2 => 102,
                    _ => 103,
                };
                let res = srv.on_send_informational(st);
                if st == 101 && res.is_ok() {
                    return Err("H1Conn::on_send_informational unexpectedly accepted 101".into());
                }
            }
            3 => {
                // Server response head with varied status/version/framing.
                let flags = src.next_u8();
                let status = match flags & 7 {
                    0 => 200,
                    1 => 204,
                    2 => 304,
                    3 => 101,
                    4 => 400,
                    5 => 404,
                    6 => 500,
                    _ => 201,
                };
                let ver = (flags >> 3) & 1;
                let chunked = (flags & 16) != 0 && ver == 1;
                let cl = u64::from(src.next_u8() & 31);
                let mut rspec = H1ResponseSpec::new(status).with_version(ver);
                if chunked {
                    rspec = rspec.with_chunked(true);
                } else if cl > 0 {
                    rspec = rspec.with_content_length(cl);
                }
                let _ = srv.on_send_response_head(rspec);
            }
            4 => {
                // Advance response body & trailers on both endpoints.
                let sub = src.next_u8() % 4;
                let conn = if (src.next_u8() & 1) == 0 { &mut cli } else { &mut srv };
                match sub {
                    0 => {
                        let _ = conn.on_response_body_bytes(u64::from(src.next_u8() & 31));
                    }
                    1 => {
                        let _ = conn.on_response_chunk_end();
                    }
                    2 => {
                        let _ = conn.on_response_trailers_complete();
                    }
                    _ => {
                        let _ = conn.on_response_body_complete();
                    }
                }
            }
            5 => {
                // Adversarial smuggling & EOF checks.
                let mut bad = H1Conn::client();
                if bad.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_content_length(5).with_chunked(true)).is_ok() {
                    return Err("H1Conn accepted simultaneous CL + chunked".into());
                }
                let _ = cli.on_eof();
                let _ = srv.on_eof();
            }
            _ => {
                // Reset with toggled pipelining config.
                let allow_pipe = (src.next_u8() & 1) != 0;
                cfg = H1ConnConfig::new().with_allow_pipelining(allow_pipe).with_max_pipeline(if allow_pipe { 4 } else { 1 }).with_max_interim_responses(4);
                cli = H1Conn::with_config(marbhttp_header_secure::h1_conn::H1Role::Client, cfg);
                srv = H1Conn::with_config(marbhttp_header_secure::h1_conn::H1Role::Server, cfg);
            }
        }
        // Core state-machine invariants must hold after every transition.
        if cli.in_flight() > 4 || srv.in_flight() > 4 {
            return Err("H1Conn in_flight exceeded max_pipeline".into());
        }
        if cli.can_reuse() && (cli.state() != H1State::Idle || cli.in_flight() != 0 || cli.must_close()) {
            return Err("H1Conn client can_reuse invariant violated".into());
        }
        if srv.can_reuse() && (srv.state() != H1State::Idle || srv.in_flight() != 0 || srv.must_close()) {
            return Err("H1Conn server can_reuse invariant violated".into());
        }
    }
    Ok(())
}

pub fn run_stateful_mode(mode_idx: usize, rng: &mut Rng, steps: usize) -> Result<(), String> {
    match mode_idx {
        0 => fuzz_h2_impl(rng, steps, true),
        1 => fuzz_h3_impl(rng, steps, true),
        2 => fuzz_quic_impl(rng, steps, true),
        3 => fuzz_wt_impl(rng, steps, true),
        4 => fuzz_ws_impl(rng, steps),
        5 => fuzz_h1_impl(rng, steps),
        _ => Err(format!("unknown stateful mode index {mode_idx}")),
    }
}

pub fn fuzz_h2_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_h2_impl(&mut src, MAX_LIBFUZZER_STEPS, false)
}

pub fn fuzz_h3_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_h3_impl(&mut src, MAX_LIBFUZZER_STEPS, false)
}

pub fn fuzz_quic_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_quic_impl(&mut src, MAX_LIBFUZZER_STEPS, false)
}

pub fn fuzz_wt_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_wt_impl(&mut src, MAX_LIBFUZZER_STEPS, false)
}

pub fn fuzz_ws_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_ws_impl(&mut src, MAX_LIBFUZZER_STEPS)
}

pub fn fuzz_h1_bytes(data: &[u8]) -> Result<(), String> {
    let mut src = ByteSource::new(data);
    fuzz_h1_impl(&mut src, MAX_LIBFUZZER_STEPS)
}

/// Deterministic invariant verification for Wave 112-114 APIs:
/// `WebTransportSession`, `H3TransportDriver`, `BatchDecodeStep`, `ContentTranscoder` safety guards,
/// `ConnectionPool`, `AltSvcCache`, and RFC 8470 Early-Data.
pub fn verify_wave112_114_invariants() -> Result<(), String> {
    // 1. Wave 112: WebTransportSession (over H2) stream + capsule + close invariants
    let wt_cfg = WebTransportConfig::default();
    let mut wt_cli = WebTransportSession::new(H2Role::Client, wt_cfg);
    let mut wt_srv = WebTransportSession::new(H2Role::Server, wt_cfg);
    let bidi_id = wt_cli.open_stream(WebTransportStreamDir::Bidi).map_err(|e| format!("wt_sess open_stream bidi: {e:?}"))?;
    let mut cap_wire = Vec::new();
    wt_cli.send_stream_capsule(bidi_id, b"wave112-wt", true, &mut cap_wire).map_err(|e| format!("wt_sess send_stream: {e:?}"))?;
    let (dec_cap, n) = marbhttp_h2::decode_wt_capsule_wire(&cap_wire, 65_536).map_err(|e| format!("wt_sess decode_capsule: {e:?}"))?;
    if n != cap_wire.len() {
        return Err(format!("wt_sess capsule len mismatch: {n} != {}", cap_wire.len()));
    }
    wt_srv.on_capsule(&dec_cap).map_err(|e| format!("wt_sess srv on_capsule: {e:?}"))?;
    cap_wire.clear();
    wt_cli.send_close_session(0, b"bye", &mut cap_wire).map_err(|e| format!("wt_sess close: {e:?}"))?;
    let (close_cap, _) = marbhttp_h2::decode_wt_capsule_wire(&cap_wire, 65_536).map_err(|e| format!("wt_sess decode close: {e:?}"))?;
    wt_srv.on_capsule(&close_cap).map_err(|e| format!("wt_sess srv close: {e:?}"))?;
    if wt_cli.open_stream(WebTransportStreamDir::Uni).is_ok() {
        return Err("wt_sess allowed opening stream after close".into());
    }

    // 2. Wave 113: BatchDecodeStep (BodyDecoder & SecureBodyDecoder zero-copy batch decode)
    let chunked_wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut fast_dec = BodyDecoder::new(Framing::Chunked, BodyConfig::default()).map_err(|e| format!("fast_dec init: {e:?}"))?;
    let mut sec_dec = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::default()).map_err(|e| format!("sec_dec init: {e:?}"))?;
    let (mut fast_out, mut sec_out) = (Vec::new(), Vec::new());
    let (mut fpos, mut spos) = (0usize, 0usize);
    let mut slots: [&[u8]; 4] = [&[]; 4];
    loop {
        let step = fast_dec.decode_batch_slices(&chunked_wire[fpos..], &mut slots).map_err(|e| format!("batch fast decode: {e:?}"))?;
        for s in &slots[..step.slices] {
            fast_out.extend_from_slice(s);
        }
        fpos += step.consumed;
        if step.finished {
            break;
        }
    }
    loop {
        let step = sec_dec.decode_batch_slices(&chunked_wire[spos..], &mut slots).map_err(|e| format!("batch secure decode: {e:?}"))?;
        for s in &slots[..step.slices] {
            sec_out.extend_from_slice(s);
        }
        spos += step.consumed;
        if step.finished {
            break;
        }
    }
    if fast_out != b"hello world" || sec_out != fast_out || fpos != chunked_wire.len() || spos != chunked_wire.len() {
        return Err(format!("BatchDecodeStep mismatch: fast={fast_out:?} sec={sec_out:?}"));
    }

    // 3. Wave 113: ContentTranscoder decompression bomb guard
    let bomb_plain = vec![b'A'; 16 * 1024];
    let gzip_bomb = crate::encode_codec_vec(marbhttp_body::codec::GzipEncoder::new(), &bomb_plain);
    let mut strict_guard = DecompressionGuardConfig::default();
    strict_guard.max_output_bytes = 2048;
    strict_guard.max_expansion_ratio = 10;
    strict_guard.ratio_grace_bytes = 16;
    let mut transcoder = ContentTranscoder::from_encodings_with_guard(ContentEncoding::Gzip, ContentEncoding::Identity, CompressionLevel::Default, strict_guard).map_err(|e| format!("transcoder init: {e:?}"))?;
    let mut out_buf = [0u8; 512];
    let mut pos = 0usize;
    let mut bomb_rejected = false;
    for _ in 0..64 {
        match transcoder.process(&gzip_bomb[pos..], &mut out_buf, true) {
            Ok(p) => {
                pos += p.consumed;
                if p.finished {
                    break;
                }
            }
            Err(CodecError::ExpansionRatioExceeded | CodecError::DecompressedTooLarge) => {
                bomb_rejected = true;
                break;
            }
            Err(e) => return Err(format!("transcoder unexpected error: {e:?}")),
        }
    }
    if !bomb_rejected {
        return Err("ContentTranscoder failed to reject gzip decompression bomb under strict guard".into());
    }

    // 4. Wave 114: ConnectionPool acquire/release/cap/evict invariants
    let pool_origin = OriginKey::new(b"https", b"pool.example", 443);
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new().with_max_idle_per_origin(2).with_max_active_per_origin(2).with_max_total_idle(4).with_idle_timeout_secs(10));
    let a1 = pool.acquire(&pool_origin, 100).map_err(|e| format!("pool acquire 1: {e:?}"))?;
    let a2 = pool.acquire(&pool_origin, 100).map_err(|e| format!("pool acquire 2: {e:?}"))?;
    if !matches!(a1, AcquireOutcome::NeedNew) || !matches!(a2, AcquireOutcome::NeedNew) {
        return Err("pool expected NeedNew for first two acquires".into());
    }
    if pool.acquire(&pool_origin, 100) != Err(PoolError::OriginLimitReached) {
        return Err("pool failed to enforce max_active_per_origin cap".into());
    }
    if pool.release(&pool_origin, 42u32, 100).is_some() {
        return Err("pool unexpectedly rejected idle connection within cap".into());
    }
    if pool.acquire(&pool_origin, 105) != Ok(AcquireOutcome::Reused(42u32)) {
        return Err("pool failed to reuse released idle connection".into());
    }
    pool.discard(&pool_origin);
    pool.release(&pool_origin, 99u32, 105);
    let evicted = pool.evict_expired(120);
    let st = pool.stats();
    if evicted != vec![99u32] || st.total_active != 0 || st.total_idle != 0 {
        return Err(format!("pool eviction invariant failed: evicted={evicted:?} stats={st:?}"));
    }

    // 5. Wave 114: AltSvcCache ingest/lookup/broken-backoff/network-change invariants
    let mut altsvc = AltSvcCache::new(AltSvcCacheConfig::default());
    let alt_origin = OriginKey::new(b"https", b"alt.example", 443);
    altsvc.ingest_header(&alt_origin, b"h3=\":443\"; ma=3600, h2=\":443\"; ma=3600", 1000).map_err(|e| format!("altsvc ingest: {e:?}"))?;
    let best = altsvc.best_alternative(&alt_origin, &[b"h3", b"h2"], 1001).ok_or_else(|| "altsvc missing best_alternative".to_string())?;
    if !best.is_h3() {
        return Err("altsvc did not prefer h3".into());
    }
    let _ = altsvc.mark_h3_broken(&alt_origin, 1002);
    if !altsvc.is_h3_broken(&alt_origin, 1003) {
        return Err("altsvc h3 not marked broken after mark_h3_broken".into());
    }
    let fallback = altsvc.best_alternative(&alt_origin, &[b"h3", b"h2"], 1003).ok_or_else(|| "altsvc missing h2 fallback".to_string())?;
    if fallback.is_h3() {
        return Err("altsvc returned broken h3 instead of h2 fallback".into());
    }
    altsvc.mark_h3_healthy(&alt_origin);
    if altsvc.is_h3_broken(&alt_origin, 1004) {
        return Err("altsvc h3 still broken after mark_h3_healthy".into());
    }
    altsvc.on_network_change();
    let _ = altsvc.prune_expired(5000);

    // 6. Wave 114: RFC 8470 Early-Data policy + H3Connection::evaluate_early_data invariants
    EarlyData::parse(b"1").map_err(|e| format!("EarlyData::parse(1): {e:?}"))?;
    if EarlyData::parse(b"2").is_ok() {
        return Err("EarlyData::parse accepted invalid value '2'".into());
    }
    let ed_policy = EarlyDataPolicy::default();
    let safe_req = EarlyDataRequest { method: b"GET", target: b"/static/app.js", received_in_early_data: true, has_early_data_header: true, has_credentials: false };
    if ed_policy.evaluate(&safe_req) != EarlyDataDecision::Allow {
        return Err("EarlyDataPolicy rejected safe 0-RTT GET".into());
    }
    let unsafe_post = EarlyDataRequest { method: b"POST", target: b"/pay", received_in_early_data: true, has_early_data_header: false, has_credentials: false };
    if ed_policy.evaluate(&unsafe_post) != EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod) {
        return Err("EarlyDataPolicy did not reject 0-RTT POST with UnsafeMethod".into());
    }
    let (_, _, mut h3_srv, _) = new_h3_stateful_pair()?;
    let (mut fsec, mut wire) = (Vec::new(), Vec::new());
    QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ed.example"), (b":path", b"/submit"), (b"early-data", b"1")], &mut fsec, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fsec }, &mut wire).map_err(|e| format!("h3 ed encode: {e:?}"))?;
    let (ev, _) = h3_srv.feed_request_frame(0, &wire, true).map_err(|e| format!("h3 ed feed: {e:?}"))?;
    let H3Event::RequestHeaders { head, .. } = ev else {
        return Err("h3 ed expected RequestHeaders event".into());
    };
    if !matches!(h3_srv.evaluate_early_data(EncryptionLevel::ZeroRtt, &head, &ed_policy), EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod)) {
        return Err("H3Connection::evaluate_early_data did not reject 0-RTT POST".into());
    }

    // 7. Wave 115-123: RFC 9458 OHTTP key config + request/response encapsulation roundtrip
    {
        use marbhttp_header_secure::ohttp::{
            encode_encapsulated_request, encode_encapsulated_response, encode_key_configs, parse_encapsulated_request, parse_encapsulated_response, parse_key_configs, HpkeAeadId, HpkeKdfId, HpkeKemId,
            OhttpEncapsulatedRequest, OhttpEncapsulatedResponse, OhttpKeyConfig,
        };
        let pub_key = [0x42u8; 32];
        let suites: [u8; 4] = [0x00, 0x01, 0x00, 0x01];
        let cfg_item = OhttpKeyConfig { key_id: 1, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pub_key, symmetric_algorithms: &suites };
        let mut kc_wire = Vec::new();
        encode_key_configs(&[cfg_item], &mut kc_wire).map_err(|e| format!("ohttp encode_key_configs: {e:?}"))?;
        let parsed_kc: Vec<_> = parse_key_configs(&kc_wire).collect::<Result<Vec<_>, _>>().map_err(|e| format!("ohttp parse_key_configs: {e:?}"))?;
        if parsed_kc.len() != 1 || parsed_kc[0].key_id != 1 || parsed_kc[0].public_key != pub_key {
            return Err("ohttp key config roundtrip mismatch".into());
        }
        let enc_req = OhttpEncapsulatedRequest {
            key_id: 1,
            kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16,
            kdf_id: HpkeKdfId::HkdfSha256 as u16,
            aead_id: HpkeAeadId::Aes128Gcm as u16,
            enc: &[0x11u8; 32],
            ciphertext: &[0x22u8; 24],
        };
        let mut req_wire = Vec::new();
        encode_encapsulated_request(&enc_req, &mut req_wire).map_err(|e| format!("ohttp encode req: {e:?}"))?;
        let dec_req = parse_encapsulated_request(&req_wire).map_err(|e| format!("ohttp parse req: {e:?}"))?;
        if dec_req.key_id != 1 || dec_req.ciphertext != enc_req.ciphertext {
            return Err("ohttp encapsulated request roundtrip mismatch".into());
        }
        let enc_resp = OhttpEncapsulatedResponse { response_nonce: &[0x33u8; 16], ciphertext: &[0x44u8; 20] };
        let mut resp_wire = Vec::new();
        encode_encapsulated_response(&enc_resp, HpkeAeadId::Aes128Gcm, &mut resp_wire).map_err(|e| format!("ohttp encode resp: {e:?}"))?;
        let dec_resp = parse_encapsulated_response(&resp_wire, HpkeAeadId::Aes128Gcm).map_err(|e| format!("ohttp parse resp: {e:?}"))?;
        if dec_resp.response_nonce != enc_resp.response_nonce || dec_resp.ciphertext != enc_resp.ciphertext {
            return Err("ohttp encapsulated response roundtrip mismatch".into());
        }
    }

    // 8. Wave 115-123: RFC 9209 Proxy-Status parse/encode roundtrip
    {
        use marbhttp_header_secure::proxy_status::{encode_proxy_status, parse_proxy_status};
        let raw = b"ExampleCDN; error=dns_timeout; next-hop=\"192.0.2.1\"; received-status=504";
        let entries = parse_proxy_status(raw).map_err(|e| format!("proxy_status parse: {e:?}"))?;
        if entries.len() != 1 || entries[0].received_status != Some(504) {
            return Err("proxy_status parse mismatch".into());
        }
        let mut out = Vec::new();
        encode_proxy_status(&entries, &mut out).map_err(|e| format!("proxy_status encode: {e:?}"))?;
        let rt = parse_proxy_status(&out).map_err(|e| format!("proxy_status roundtrip parse: {e:?}"))?;
        if rt.len() != 1 || rt[0].received_status != Some(504) {
            return Err("proxy_status roundtrip mismatch".into());
        }
    }

    // 9. Wave 115-123: RFC 9368 QUIC Compatible Version Negotiation
    {
        use marbhttp_h3::quic::{decode_version_information, encode_version_information, select_compatible_version, validate_server_version_information};
        let mut vi_wire = Vec::new();
        encode_version_information(QUIC_V1, &[QUIC_V2, QUIC_V1], &mut vi_wire).map_err(|e| format!("cvn encode: {e:?}"))?;
        let vi = decode_version_information(&vi_wire).map_err(|e| format!("cvn decode: {e:?}"))?;
        let chosen = select_compatible_version(QUIC_V1, &vi, &[QUIC_V2, QUIC_V1]).map_err(|e| format!("cvn select: {e:?}"))?;
        if chosen != QUIC_V2 {
            return Err(format!("cvn expected QUIC_V2, got {chosen:#x}"));
        }
        let mut srv_vi_wire = Vec::new();
        encode_version_information(QUIC_V2, &[QUIC_V2, QUIC_V1], &mut srv_vi_wire).map_err(|e| format!("cvn srv encode: {e:?}"))?;
        let srv_vi = decode_version_information(&srv_vi_wire).map_err(|e| format!("cvn srv decode: {e:?}"))?;
        validate_server_version_information(QUIC_V2, &[QUIC_V2, QUIC_V1], &srv_vi).map_err(|e| format!("cvn validate: {e:?}"))?;
    }

    // 10. Wave 115-123: Transcoding negotiation + browser security headers + modern RFC 9421/9842/9440 headers
    {
        use marbhttp_header_secure::{
            browser_sec::{ClearSiteData, OriginAgentCluster, PermissionsPolicy},
            client_cert::ClientCert,
            compression_dict::UseAsDictionary,
            csp::ContentSecurityPolicy,
            http_sig::SignatureInput,
            transcode::{negotiate_transcoding, TranscodeAction, TranscodeEncoding, TranscodePolicy, TranscodeRequest},
        };
        let mut treq = TranscodeRequest::new();
        treq.accept_encoding = Some(b"zstd, gzip;q=0.8");
        treq.content_type = Some(b"application/json");
        treq.content_length = Some(4096);
        let plan = negotiate_transcoding(&treq, &TranscodePolicy::default()).map_err(|e| format!("negotiate_transcoding: {e:?}"))?;
        if !matches!(plan.action, TranscodeAction::Encode(TranscodeEncoding::Zstd)) {
            return Err(format!("unexpected transcode action: {:?}", plan.action));
        }
        if OriginAgentCluster::parse(b"?1").is_err()
            || ClearSiteData::parse(b"\"cache\", \"cookies\"").is_err()
            || PermissionsPolicy::parse(b"camera=(), geolocation=(self)").is_err()
            || ContentSecurityPolicy::parse(b"default-src 'self'; script-src 'none'").is_err()
            || SignatureInput::parse(b"sig1=(\"@method\" \"@path\");created=1618884473;alg=\"ed25519\"").is_err()
            || UseAsDictionary::parse(b"match=\"/app/*.js\", type=raw").is_err()
            || ClientCert::parse(b":MIIDBA==:").is_err()
        {
            return Err("Wave 115-123 browser_sec/modern-RFC header parse failed".into());
        }
        let mut dcb_wire = Vec::from(marbhttp_body::codec::DCB_MAGIC);
        dcb_wire.extend_from_slice(&[0x5au8; 32]);
        let mut dcz_wire = Vec::from(marbhttp_body::codec::DCZ_MAGIC);
        dcz_wire.extend_from_slice(&[0xa5u8; 32]);
        if marbhttp_body::codec::parse_dcb_header(&dcb_wire) != Some([0x5au8; 32])
            || marbhttp_body::codec::parse_dcz_header(&dcz_wire) != Some([0xa5u8; 32])
            || marbhttp_body::codec::parse_dcb_header(&dcb_wire[..35]).is_some()
            || marbhttp_body::codec::parse_dcz_header(&dcz_wire[..39]).is_some()
        {
            return Err("RFC 9842 dcb/dcz header parser invariant failed".into());
        }
    }

    // 11. Wave 124-G6: >64B mixed-case header names, H2 pre-preface/oversized-frame, H3/QPACK blocked-stream & capsules, RFC 9842 dcb/dcz edge cases
    {
        use marbhttp_h2::frame::{decode_frames_batch, verify_preface, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
        use marbhttp_h3::qpack::{QpackDecodeStatus, QpackDecoder, QpackScratch};
        use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
        use marbhttp_header_secure::capsule::{decode_capsule, encode_capsule, Capsule};
        use marbhttp_header_secure::{HeaderMap, SliceSink};

        // 11a. >64B mixed-case header name insertion, lookup, and HTTP/1.1 secure parse.
        let long_mixed = b"X-Wave124-Mixed-Case-Stack-Spill-Header-Name-Exceeding-Sixty-Four-Bytes";
        let long_lower = b"x-wave124-mixed-case-stack-spill-header-name-exceeding-sixty-four-bytes";
        let mut hmap = HeaderMap::new();
        hmap.insert(long_mixed, b"spill-ok").map_err(|e| format!("HeaderMap >64B insert: {e:?}"))?;
        if hmap.get(long_lower) != Some(b"spill-ok".as_slice()) || hmap.get(long_mixed) != Some(b"spill-ok".as_slice()) || hmap._all_custom_names_lowercase() {
            return Err("HeaderMap >64B mixed-case lookup/lowercase invariant failed".into());
        }
        let mut raw_h1 = Vec::from(b"GET /g6 HTTP/1.1\r\nHost: g6.example\r\n".as_slice());
        raw_h1.extend_from_slice(long_mixed);
        raw_h1.extend_from_slice(b": spill-ok\r\n\r\n");
        let mut h1_req = Request::default();
        if !matches!(parse_request_secure_default(&raw_h1, &mut h1_req), Ok(SecureStatus::Complete(_))) {
            return Err("HTTP/1.1 secure parser failed on >64B mixed-case header name".into());
        }

        // 11b. H2 pre-preface (24B) validation & oversized frame rejection (> active_max_frame_size).
        if verify_preface(CLIENT_PREFACE) != Ok(24) || verify_preface(&CLIENT_PREFACE[..23]).is_ok() || verify_preface(b"GET / HTTP/1.1\r\n\r\n      ").is_ok() {
            return Err("H2 verify_preface pre-preface invariant failed".into());
        }
        let oversized_hdr = [0x00u8, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]; // length = 16385 > 16384
        if decode_frames_batch(&oversized_hdr, MIN_MAX_FRAME_SIZE, |_| Ok(())).is_ok() {
            return Err("H2 decode_frames_batch failed to reject oversized frame header".into());
        }

        // 11c. H3/QPACK blocked-stream & unblock via encoder stream + RFC 9297 capsule roundtrip.
        let mut qenc = QpackEncoder::new(256, true);
        let (mut enc_stream, mut fsec) = (Vec::new(), Vec::new());
        qenc.encode_field_section(&[(b":method", b"GET"), (b"x-blocked-hdr", b"wave124-g6")], &mut fsec, Some(&mut enc_stream));
        let mut qdec = QpackDecoder::new(256, 4);
        let mut qscratch = QpackScratch::new();
        let st = qdec.decode_field_section_or_block(4, &fsec, &mut qscratch, 4096).map_err(|e| format!("qpack block: {e:?}"))?;
        if matches!(st, QpackDecodeStatus::Blocked { .. }) {
            qdec.feed_encoder_stream(&enc_stream).map_err(|e| format!("qpack unblock enc_stream: {e:?}"))?;
            if !qdec.has_unblocked() || !matches!(qdec.pop_unblocked(&mut qscratch), Some(Ok((4, _)))) {
                return Err("QPACK blocked stream did not unblock after encoder stream".into());
            }
        }
        let mut cbuf = [0u8; 64];
        let mut csink = SliceSink::new(&mut cbuf);
        encode_capsule(&Capsule::Datagram { payload: b"g6-cap" }, &mut csink).map_err(|e| format!("capsule enc: {e:?}"))?;
        let (dcap, _) = decode_capsule(csink.as_slice(), 1024).map_err(|e| format!("capsule dec: {e:?}"))?;
        if dcap != (Capsule::Datagram { payload: b"g6-cap" }) {
            return Err("RFC 9297 capsule roundtrip mismatch".into());
        }

        // 11d. RFC 9842 dcb/dcz corrupted magic & empty edge cases.
        let mut bad_dcb = Vec::from(b"\xffDCX".as_slice());
        bad_dcb.extend_from_slice(&[0x11u8; 32]);
        let mut bad_dcz = Vec::from(b"\x5e\x2a\x4d\x18\x20\x00\x00\x01".as_slice());
        bad_dcz.extend_from_slice(&[0x22u8; 32]);
        if marbhttp_body::codec::parse_dcb_header(&bad_dcb).is_some()
            || marbhttp_body::codec::parse_dcz_header(&bad_dcz).is_some()
            || marbhttp_body::codec::parse_dcb_header(&[]).is_some()
            || marbhttp_body::codec::parse_dcz_header(&[]).is_some()
        {
            return Err("RFC 9842 dcb/dcz invalid magic/empty edge case was not rejected".into());
        }
    }
    Ok(())
}
