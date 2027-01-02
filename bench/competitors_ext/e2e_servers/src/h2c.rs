//! Minimal zero-dependency RFC 9113 HTTP/2 (`h2c` prior-knowledge) multiplexed client
//! and baseline server for `e2e_servers` (compiles offline with `rustc --edition 2024`).

use crate::e2e_common::{connect_tcp_stream, run_concurrent_workers_sampled, scheduled_instant, PeakMemSample};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

// Static HPACK block: :method=GET (0x82), :scheme=http (0x86),
// :path=/health (literal without indexing, name idx 4),
// :authority=127.0.0.1 (literal without indexing, name idx 1).
const REQ_HEALTH_HPACK: &[u8] = &[0x82, 0x86, 0x04, 0x07, b'/', b'h', b'e', b'a', b'l', b't', b'h', 0x01, 0x09, b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.', b'1'];

// Static HPACK response block: :status=200 (0x88)
const RESP_200_HPACK: &[u8] = &[0x88];

fn write_frame(buf: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    buf.push(((len >> 16) & 0xff) as u8);
    buf.push(((len >> 8) & 0xff) as u8);
    buf.push((len & 0xff) as u8);
    buf.push(ftype);
    buf.push(flags);
    buf.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    buf.extend_from_slice(payload);
}

fn write_window_update(buf: &mut Vec<u8>, stream_id: u32, inc: u32) {
    let payload = (inc & 0x7fff_ffff).to_be_bytes();
    write_frame(buf, FRAME_WINDOW_UPDATE, 0, stream_id, &payload);
}

fn decode_hpack_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let val = (first & mask) as usize;
    if val < mask as usize {
        return Some((val, 1));
    }
    let mut acc = val;
    let mut shift = 0u32;
    for (i, &b) in buf[1..].iter().enumerate() {
        if shift >= 28 {
            return None;
        }
        acc = acc.checked_add(((b & 0x7f) as usize) << shift)?;
        if (b & 0x80) == 0 {
            return Some((acc, i + 2));
        }
        shift += 7;
    }
    None
}

fn decode_hpack_str(buf: &[u8]) -> Option<(bool, &[u8], usize)> {
    let first = *buf.first()?;
    let huffman = (first & 0x80) != 0;
    let (len, used) = decode_hpack_int(buf, 7)?;
    let end = used.checked_add(len)?;
    let val = buf.get(used..end)?;
    Some((huffman, val, end))
}

fn is_2xx_status_value(huffman: bool, val: &[u8]) -> bool {
    if !huffman {
        return val.len() == 3 && val[0] == b'2' && val[1].is_ascii_digit() && val[2].is_ascii_digit();
    }
    // RFC 7541 Appendix B Huffman: '2' is 5-bit prefix 0b00010, and any 3 ASCII digits occupy 15..=18 bits (2..=3 bytes).
    (2..=3).contains(&val.len()) && (val[0] >> 3) == 0b00010
}

fn is_2xx_hpack_status(mut block: &[u8]) -> bool {
    // Skip any leading HPACK Dynamic Table Size Update instructions (001xxxxx).
    while let Some(&b) = block.first() {
        if (b & 0xe0) == 0x20 {
            let Some((_, used)) = decode_hpack_int(block, 5) else {
                return false;
            };
            block = &block[used..];
        } else {
            break;
        }
    }
    let Some(&first) = block.first() else {
        return false;
    };
    if (first & 0x80) != 0 {
        // Indexed Header Field Representation: static table 8=:status 200, 9=204, 10=206.
        return decode_hpack_int(block, 7).is_some_and(|(idx, _)| matches!(idx, 8..=10));
    }
    let prefix_bits = if (first & 0xc0) == 0x40 {
        6
    } else if (first & 0xf0) == 0x00 || (first & 0xf0) == 0x10 {
        4
    } else {
        return false;
    };
    let Some((name_idx, used)) = decode_hpack_int(block, prefix_bits) else {
        return false;
    };
    let rest = &block[used..];
    let after_name = if name_idx == 8 {
        rest
    } else if name_idx == 0 {
        let Some((name_huff, name_bytes, name_used)) = decode_hpack_str(rest) else {
            return false;
        };
        if name_huff || name_bytes != b":status" {
            return false;
        }
        &rest[name_used..]
    } else {
        return false;
    };
    decode_hpack_str(after_name).is_some_and(|(huff, val, _)| is_2xx_status_value(huff, val))
}

fn headers_block_slice(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut start = 0usize;
    let mut end = payload.len();
    if (flags & FLAG_PADDED) != 0 {
        let pad_len = *payload.first()? as usize;
        start += 1;
        end = end.checked_sub(pad_len)?;
        if start > end {
            return None;
        }
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start = start.checked_add(5)?;
        if start > end {
            return None;
        }
    }
    payload.get(start..end)
}

fn process_client_frames(
    st: &mut TcpStream, raw_rx: &mut Vec<u8>, ctrl_tx: &mut Vec<u8>, in_flight: &mut HashMap<u32, (Instant, bool)>, mut samples: Option<&mut Vec<u64>>, conn_rx_bytes: &mut u32,
) -> Result<usize, String> {
    let mut completed = 0usize;
    let mut pos = 0usize;
    ctrl_tx.clear();
    while raw_rx.len() - pos >= 9 {
        let hdr = &raw_rx[pos..pos + 9];
        let payload_len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        let frame_len = 9 + payload_len;
        if raw_rx.len() - pos < frame_len {
            break;
        }
        let payload = &raw_rx[pos + 9..pos + frame_len];
        pos += frame_len;
        match ftype {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    write_frame(ctrl_tx, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    write_frame(ctrl_tx, FRAME_PING, FLAG_ACK, 0, payload);
                }
            }
            FRAME_GOAWAY => return Err("h2c server sent GOAWAY".into()),
            FRAME_RST_STREAM => return Err(format!("h2c server sent RST_STREAM on stream {sid}")),
            FRAME_HEADERS => {
                if let Some(entry) = in_flight.get_mut(&sid) {
                    let ok_status = headers_block_slice(payload, flags).is_some_and(is_2xx_hpack_status);
                    if ok_status {
                        entry.1 = true;
                    }
                    if (flags & FLAG_END_STREAM) != 0 {
                        let (t0, got_2xx) = in_flight.remove(&sid).ok_or("h2c missing stream")?;
                        if !got_2xx {
                            return Err(format!("h2c stream {sid} ended without 2xx status"));
                        }
                        if let Some(out) = samples.as_deref_mut() {
                            out.push(t0.elapsed().as_nanos() as u64);
                        }
                        completed += 1;
                    }
                }
            }
            FRAME_DATA => {
                if payload_len > 0 {
                    *conn_rx_bytes = conn_rx_bytes.saturating_add(payload_len as u32);
                    if *conn_rx_bytes >= 32_768 {
                        write_window_update(ctrl_tx, 0, *conn_rx_bytes);
                        *conn_rx_bytes = 0;
                    }
                }
                if (flags & FLAG_END_STREAM) != 0
                    && let Some((t0, got_2xx)) = in_flight.remove(&sid)
                {
                    if !got_2xx {
                        return Err(format!("h2c stream {sid} DATA ended without 2xx status"));
                    }
                    if let Some(out) = samples.as_deref_mut() {
                        out.push(t0.elapsed().as_nanos() as u64);
                    }
                    completed += 1;
                }
            }
            _ => {}
        }
    }
    if pos > 0 {
        raw_rx.drain(..pos);
    }
    if !ctrl_tx.is_empty() {
        st.write_all(ctrl_tx).map_err(|e| format!("h2c ctrl write: {e}"))?;
    }
    Ok(completed)
}

struct H2cDrainCtx<'a> {
    st: &'a mut TcpStream,
    raw_rx: &'a mut Vec<u8>,
    ctrl_tx: &'a mut Vec<u8>,
    in_flight: &'a mut HashMap<u32, (Instant, bool)>,
    conn_rx_bytes: &'a mut u32,
}

fn drain_h2c_responses(ctx: &mut H2cDrainCtx<'_>, mut samples: Option<&mut Vec<u64>>, deadline: Option<Instant>) -> Result<usize, String> {
    let mut tmp = [0u8; 4096];
    let mut completed = process_client_frames(ctx.st, ctx.raw_rx, ctx.ctrl_tx, ctx.in_flight, samples.as_deref_mut(), ctx.conn_rx_bytes)?;
    if completed > 0 && deadline.is_none() {
        return Ok(completed);
    }
    loop {
        if ctx.in_flight.is_empty() {
            return Ok(completed);
        }
        let timeout = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(completed);
                }
                rem
            }
            None => Duration::from_secs(5),
        };
        let _ = ctx.st.set_read_timeout(Some(timeout));
        match ctx.st.read(&mut tmp) {
            Ok(0) => return Err("h2c server closed connection unexpectedly".into()),
            Ok(n) => {
                ctx.raw_rx.extend_from_slice(&tmp[..n]);
                completed += process_client_frames(ctx.st, ctx.raw_rx, ctx.ctrl_tx, ctx.in_flight, samples.as_deref_mut(), ctx.conn_rx_bytes)?;
                if completed > 0 && deadline.is_none() {
                    return Ok(completed);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if deadline.is_some() {
                    return Ok(completed);
                }
                return Err(format!("h2c read timed out: {e}"));
            }
            Err(e) => return Err(format!("h2c read: {e}")),
        }
    }
}

struct H2cWorkerLoopCfg {
    worker_idx: usize,
    concurrency: usize,
    iters: usize,
    h2_in_flight: usize,
    target_rps: usize,
}

fn run_h2c_worker_phase(
    st: &mut TcpStream, next_sid: &mut u32, wbuf: &mut Vec<u8>, raw_rx: &mut Vec<u8>, ctrl_tx: &mut Vec<u8>, conn_rx_bytes: &mut u32, cfg: H2cWorkerLoopCfg, mut samples: Option<&mut Vec<u64>>,
) -> Result<(), String> {
    let max_in_flight = cfg.h2_in_flight.clamp(1, 64);
    let mut in_flight: HashMap<u32, (Instant, bool)> = HashMap::with_capacity(max_in_flight);
    let worker_start = Instant::now();
    let mut sent = 0usize;
    let target_rps = if samples.is_some() { cfg.target_rps } else { 0 };
    while sent < cfg.iters || !in_flight.is_empty() {
        wbuf.clear();
        while sent < cfg.iters && in_flight.len() < max_in_flight {
            let t0 = if target_rps > 0 {
                let due = scheduled_instant(worker_start, cfg.worker_idx, sent, cfg.concurrency, target_rps);
                let now = Instant::now();
                if due > now {
                    if in_flight.is_empty() {
                        thread::sleep(due - now);
                    } else {
                        break;
                    }
                }
                due
            } else {
                Instant::now()
            };
            let sid = *next_sid;
            *next_sid = next_sid.wrapping_add(2);
            write_frame(wbuf, FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, sid, REQ_HEALTH_HPACK);
            in_flight.insert(sid, (t0, false));
            sent += 1;
        }
        if !wbuf.is_empty() {
            st.write_all(wbuf).map_err(|e| format!("h2c write: {e}"))?;
        }
        if !in_flight.is_empty() {
            let deadline = if target_rps > 0 && sent < cfg.iters && in_flight.len() < max_in_flight { Some(scheduled_instant(worker_start, cfg.worker_idx, sent, cfg.concurrency, target_rps)) } else { None };
            let mut drain = H2cDrainCtx { st, raw_rx, ctrl_tx, in_flight: &mut in_flight, conn_rx_bytes };
            drain_h2c_responses(&mut drain, samples.as_deref_mut(), deadline)?;
        }
    }
    Ok(())
}

/// Drives concurrent multiplexed HTTP/2 (`h2c` prior-knowledge) load against `addr`.
pub fn drive_h2c_load(addr: SocketAddr, iters: usize, warmup: usize, concurrency: usize, h2_in_flight: usize, target_rps: usize, server_pid: Option<u32>) -> Result<(Vec<u64>, Duration, PeakMemSample), String> {
    let (mut all, wall, peak_mem) = run_concurrent_workers_sampled(concurrency, iters, "h2c", server_pid, move |worker_idx, gate| {
        let mut st = connect_tcp_stream(addr, "h2c")?;
        let mut init = Vec::with_capacity(64);
        init.extend_from_slice(H2_PREFACE);
        write_frame(&mut init, FRAME_SETTINGS, 0, 0, &[]);
        // Advertise a generous initial connection window so high-concurrency runs never stall.
        write_window_update(&mut init, 0, 1024 * 1024);
        st.write_all(&init).map_err(|e| format!("h2c preface write: {e}"))?;

        let mut next_sid = 1u32;
        let mut wbuf = Vec::with_capacity(2048);
        let mut raw_rx = Vec::with_capacity(4096);
        let mut ctrl_tx = Vec::with_capacity(256);
        let mut conn_rx_bytes = 0u32;

        if warmup > 0 {
            let wcfg = H2cWorkerLoopCfg { worker_idx, concurrency, iters: warmup, h2_in_flight, target_rps: 0 };
            run_h2c_worker_phase(&mut st, &mut next_sid, &mut wbuf, &mut raw_rx, &mut ctrl_tx, &mut conn_rx_bytes, wcfg, None)?;
        }
        if !gate.arrive() {
            return Err("h2c warmup aborted by sibling worker".into());
        }
        let mut samples = Vec::with_capacity(iters);
        let mcfg = H2cWorkerLoopCfg { worker_idx, concurrency, iters, h2_in_flight, target_rps };
        run_h2c_worker_phase(&mut st, &mut next_sid, &mut wbuf, &mut raw_rx, &mut ctrl_tx, &mut conn_rx_bytes, mcfg, Some(&mut samples))?;
        Ok(samples)
    })?;
    all.sort_unstable();
    Ok((all, wall, peak_mem))
}

/// Baseline zero-dependency HTTP/2 (`h2c` prior-knowledge) loopback server returning `200 OK` + `body`.
pub fn serve_static_h2c_listener(listener: TcpListener, body: Arc<[u8]>) {
    for stream in listener.incoming() {
        let Ok(mut st) = stream else { break };
        let _ = st.set_nodelay(true);
        let body_w = Arc::clone(&body);
        thread::spawn(move || {
            let mut preface = [0u8; 24];
            if st.read_exact(&mut preface).is_err() || preface != H2_PREFACE {
                return;
            }
            let mut wbuf = Vec::with_capacity(512);
            write_frame(&mut wbuf, FRAME_SETTINGS, 0, 0, &[]);
            if st.write_all(&wbuf).is_err() {
                return;
            }
            let mut rbuf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            loop {
                match st.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                }
                wbuf.clear();
                let mut pos = 0usize;
                while rbuf.len() - pos >= 9 {
                    let hdr = &rbuf[pos..pos + 9];
                    let payload_len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                    let ftype = hdr[3];
                    let flags = hdr[4];
                    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                    let frame_len = 9 + payload_len;
                    if rbuf.len() - pos < frame_len {
                        break;
                    }
                    let payload = &rbuf[pos + 9..pos + frame_len];
                    pos += frame_len;
                    match ftype {
                        FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => write_frame(&mut wbuf, FRAME_SETTINGS, FLAG_ACK, 0, &[]),
                        FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => write_frame(&mut wbuf, FRAME_PING, FLAG_ACK, 0, payload),
                        FRAME_HEADERS if sid > 0 => {
                            write_frame(&mut wbuf, FRAME_HEADERS, FLAG_END_HEADERS, sid, RESP_200_HPACK);
                            write_frame(&mut wbuf, FRAME_DATA, FLAG_END_STREAM, sid, &body_w);
                        }
                        FRAME_GOAWAY => return,
                        _ => {}
                    }
                }
                if pos > 0 {
                    rbuf.drain(..pos);
                }
                if !wbuf.is_empty() && st.write_all(&wbuf).is_err() {
                    return;
                }
            }
        });
    }
}
