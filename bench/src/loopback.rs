use crate::{dbg, httpbin_mh};
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, Step};
use marbhttp_h2::{ErrorCode, ErrorScope, FrameHeader, H2Config, H2Connection, H2Event, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE};
use marbhttp_header::span::{parse_request_secure_default, Request, SecureStatus};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let c = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
    Ok(c)
}
fn spawn_loopback(conns: usize, serve: impl Fn(TcpStream) + Send + 'static) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    let a = l.local_addr().map_err(|e| e.to_string())?;
    Ok((
        a,
        thread::spawn(move || {
            for _ in 0..conns {
                let Ok((st, _)) = l.accept() else { break };
                serve(st);
            }
        }),
    ))
}
pub fn serve_tcp_loop(listener: TcpListener, stop: Option<Arc<AtomicBool>>, handler: impl Fn(TcpStream) + Send + Sync + 'static) {
    let handler = Arc::new(handler);
    let mut workers = Vec::new();
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let Ok((st, _)) = listener.accept() else { break };
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
            break;
        }
        let _ = st.set_nodelay(true);
        let h = Arc::clone(&handler);
        workers.push(thread::spawn(move || h(st)));
    }
    for w in workers {
        let _ = w.join();
    }
}
pub struct HttpbinLoopback {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<std::io::Result<()>>,
}
impl HttpbinLoopback {
    pub fn spawn() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("httpbin bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("httpbin local_addr: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || httpbin_mh::serve_listener(listener, Some(stop_bg)));
        Ok(Self { addr, stop, handle })
    }
    pub fn stop(self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        self.handle.join().map_err(|_| "httpbin thread panicked".to_string())?.map_err(|e| e.to_string())
    }
}

pub struct HttpResp {
    pub status: u16,
    pub raw_head: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl HttpResp {
    pub fn hdr(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.iter().find(|(k, _)| k == &lower).map(|(_, v)| v.as_str())
    }
    pub fn hdrs_all(&self, name: &str) -> Vec<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.iter().filter(|(k, _)| k == &lower).map(|(_, v)| v.as_str()).collect()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub struct HttpbinTestServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<std::io::Result<()>>>,
}
impl HttpbinTestServer {
    pub fn start() -> Self {
        let srv = HttpbinLoopback::spawn().expect("spawn httpbin test server");
        Self { addr: srv.addr, stop: srv.stop, handle: Some(srv.handle) }
    }
    pub fn send_raw(&self, req: &[u8]) -> HttpResp {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        stream.write_all(req).expect("write");
        read_http_response(&mut stream, req.starts_with(b"HEAD "))
    }
    pub fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpResp {
        let mut raw = Vec::with_capacity(256 + body.len());
        let _ = write!(raw, "{method} {path} HTTP/1.1\r\n");
        let (mut has_host, mut has_cl, mut has_te, mut has_conn) = (false, false, false, false);
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            } else if k.eq_ignore_ascii_case("connection") {
                has_conn = true;
            }
            let _ = write!(raw, "{k}: {v}\r\n");
        }
        if !has_host {
            raw.extend_from_slice(b"Host: localhost\r\n");
        }
        if !body.is_empty() && !has_cl && !has_te {
            let _ = write!(raw, "Content-Length: {}\r\n", body.len());
        }
        if !has_conn {
            raw.extend_from_slice(b"Connection: close\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(body);
        self.send_raw(&raw)
    }
    pub fn get(&self, path: &str) -> HttpResp {
        self.request("GET", path, &[], b"")
    }
}
impl Drop for HttpbinTestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const MAX_LOOPBACK_HEAD_BYTES: usize = 64 * 1024;
const MAX_LOOPBACK_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn read_http_response(stream: &mut TcpStream, is_head: bool) -> HttpResp {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        assert!(buf.len() < MAX_LOOPBACK_HEAD_BYTES, "HTTP response head exceeded {MAX_LOOPBACK_HEAD_BYTES} bytes");
        let n = stream.read(&mut tmp).expect("read head");
        assert!(n > 0, "unexpected EOF before header end");
        buf.extend_from_slice(&tmp[..n]);
    };
    let raw_head = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    let mut lines = raw_head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line.split_whitespace().nth(1).expect("status code").parse().expect("u16 status");
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_owned();
            if kl == "content-length" {
                content_length = vt.parse().ok();
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((kl, vt));
        }
    }
    let mut body = buf[head_end..].to_vec();
    if is_head || status == 204 || status == 304 || (100..200).contains(&status) {
        return HttpResp { status, raw_head, headers, body: Vec::new() };
    }
    if is_chunked {
        loop {
            if body.windows(5).any(|w| w == b"0\r\n\r\n") || body.starts_with(b"0\r\n\r\n") {
                break;
            }
            assert!(body.len() < MAX_LOOPBACK_BODY_BYTES, "chunked response exceeded {MAX_LOOPBACK_BODY_BYTES} bytes");
            let n = stream.read(&mut tmp).expect("read chunked");
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let decoded = decode_chunked_simple(&body);
        return HttpResp { status, raw_head, headers, body: decoded };
    }
    if let Some(cl) = content_length {
        assert!(cl <= MAX_LOOPBACK_BODY_BYTES, "Content-Length {cl} exceeded {MAX_LOOPBACK_BODY_BYTES} bytes");
        while body.len() < cl {
            let n = stream.read(&mut tmp).expect("read cl body");
            assert!(n > 0, "unexpected EOF reading CL body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    }
    HttpResp { status, raw_head, headers, body }
}

fn decode_chunked_simple(wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        let crlf = wire[pos..].windows(2).position(|w| w == b"\r\n").expect("chunk size crlf");
        let sz_str = std::str::from_utf8(&wire[pos..pos + crlf]).expect("chunk size utf8").trim();
        let sz = usize::from_str_radix(sz_str, 16).expect("hex size");
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        out.extend_from_slice(&wire[pos..pos + sz]);
        pos += sz + 2;
    }
    out
}

pub fn verify_httpbin_core_probes(addr: SocketAddr) -> Result<(), String> {
    let r1 = h1_exchange(addr, b"GET /get?probe=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let r1s = String::from_utf8_lossy(&r1);
    if !r1s.starts_with("HTTP/1.1 200 ") || !r1s.contains("\"probe\": \"1\"") {
        return Err(format!("httpbin /get mismatch: {r1s}"));
    }
    let r2 = h1_exchange(addr, b"GET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    if !r2.starts_with(b"HTTP/1.1 204 ") {
        return Err("httpbin /status/204 did not return 204".into());
    }
    let r3 = h1_exchange(addr, b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let sep = r3.windows(4).position(|w| w == b"\r\n\r\n").ok_or("httpbin /gzip missing header terminator")?;
    let r3h = String::from_utf8_lossy(&r3[..sep]).to_ascii_lowercase();
    let r3b = &r3[sep + 4..];
    if !r3h.starts_with("http/1.1 200 ") || !r3h.contains("content-encoding: gzip") || r3b.len() < 2 || r3b[0] != 0x1f || r3b[1] != 0x8b {
        return Err("httpbin /gzip did not return valid gzip response".into());
    }
    let r4 = h1_exchange(addr, b"POST /anything HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")?;
    if !r4.starts_with(b"HTTP/1.1 400 ") {
        return Err("httpbin did not reject CL+TE smuggling probe with 400".into());
    }
    Ok(())
}

pub fn decompress_all<C: marbhttp_body::codec::StreamCodec>(mut dec: C, wire: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 128 * 1024];
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let p = dec.process(&wire[in_pos..], &mut out[out_pos..], true).expect("decompress");
        in_pos += p.consumed;
        out_pos += p.produced;
        if p.finished {
            out.truncate(out_pos);
            return out;
        }
    }
}
#[derive(Clone, Copy)]
pub enum QuicDir {
    Uni(bool),
    Bidi,
}
#[derive(Default)]
pub struct MemQuicTransport {
    pub uni: Vec<(u64, Vec<u8>, bool)>,
    pub bidi: Vec<(u64, Vec<u8>, bool)>,
    pub dgrams: Vec<Vec<u8>>,
}
impl MemQuicTransport {
    pub fn clear(&mut self) {
        self.uni.clear();
        self.bidi.clear();
        self.dgrams.clear();
    }
    pub fn is_empty(&self) -> bool {
        self.uni.is_empty() && self.bidi.is_empty() && self.dgrams.is_empty()
    }
    pub fn deliver(&mut self, dir: QuicDir, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut on_ev: impl FnMut(marbhttp_h3::H3Event<'_>)) -> Result<(), String> {
        match dir {
            QuicDir::Uni(fin_last) => {
                let chunks = std::mem::take(&mut self.uni);
                let last = chunks.len().saturating_sub(1);
                for (idx, (sid, data, fin)) in chunks.into_iter().enumerate() {
                    dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::UniStreamData { stream_id: sid, data: &data, fin: fin || (fin_last && idx == last) }, |ev, _| on_ev(ev))
                        .map_err(|e| format!("{ctx}: {e:?}"))?;
                }
            }
            QuicDir::Bidi => {
                for (sid, data, fin) in std::mem::take(&mut self.bidi) {
                    dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::BidiStreamData { stream_id: sid, data: &data, fin }, |ev, _| on_ev(ev)).map_err(|e| format!("{ctx}: {e:?}"))?;
                }
            }
        }
        Ok(())
    }
    pub fn deliver_dgrams(&mut self, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut on_ev: impl FnMut(marbhttp_h3::H3Event<'_>)) -> Result<(), String> {
        for dg in std::mem::take(&mut self.dgrams) {
            dst.process_event(dst_tx, marbhttp_h3::transport::TransportEvent::Datagram { data: &dg }, |ev, _| on_ev(ev)).map_err(|e| format!("{ctx}: {e:?}"))?;
        }
        Ok(())
    }
    pub fn expect(&mut self, dir: QuicDir, ctx: &str, msg: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, mut pred: impl FnMut(marbhttp_h3::H3Event<'_>) -> bool) -> Result<(), String> {
        let mut got = false;
        self.deliver(dir, ctx, dst, dst_tx, |ev| got |= pred(ev))?;
        if !got {
            return Err(msg.to_string());
        }
        Ok(())
    }
    pub fn collect_into(
        &mut self, dir: QuicDir, ctx: &str, dst: &mut marbhttp_h3::transport::H3TransportDriver, dst_tx: &mut Self, out: &mut Vec<u8>, mut pick: impl FnMut(marbhttp_h3::H3Event<'_>) -> Option<&[u8]>,
    ) -> Result<(), String> {
        out.clear();
        self.deliver(dir, ctx, dst, dst_tx, |ev| {
            if let Some(d) = pick(ev) {
                out.extend_from_slice(d);
            }
        })
    }
}
impl marbhttp_h3::transport::QuicTransport for MemQuicTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec(), false));
        Ok(data.len())
    }
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, _: marbhttp_h3::H3ErrorCode, _: &[u8]) -> Result<(), ()> {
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
pub fn spawn_h1_loopback(conns: usize) -> Result<(SocketAddr, JoinHandle<()>), String> {
    spawn_loopback(conns, serve_h1_conn)
}
pub fn spawn_h2_loopback(conns: usize, get_body: &'static [u8], err_msg: &'static [u8]) -> Result<(SocketAddr, JoinHandle<()>), String> {
    spawn_loopback(conns, move |st| serve_h2_conn(st, get_body, err_msg))
}
pub fn handle_h1_bytes(buf: &[u8]) -> Result<usize, &'static str> {
    let out = match parse_request_secure_default(buf, &mut Request::default()) {
        Ok(SecureStatus::Complete(o)) => o,
        Ok(SecureStatus::Partial) => return Err("incomplete"),
        Err(_) => return Err("rejected"),
    };
    let (mut dec, mut pos, mut len) = (SecureBodyDecoder::from_secure_outcome(&out, SecureBodyConfig::default()).map_err(|_| "bad_body_cfg")?, out.consumed, 0usize);
    loop {
        match dec.step(&buf[pos..]).map_err(|_| "bad_body")? {
            Step::Data { data, consumed } => (len, pos) = (len + data.len(), pos + consumed),
            Step::End { .. } => return Ok(len),
            Step::Incomplete { .. } => return Err("incomplete_body"),
        }
    }
}
pub fn serve_h1_conn(mut st: TcpStream) {
    let (_, mut buf) = (st.set_read_timeout(Some(Duration::from_secs(2))), Vec::new());
    if (&mut st).take((MAX_LOOPBACK_BODY_BYTES + 1) as u64).read_to_end(&mut buf).is_err() || buf.is_empty() {
        return;
    }
    let resp = if buf.len() > MAX_LOOPBACK_BODY_BYTES {
        b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBIG".to_vec()
    } else {
        match handle_h1_bytes(&buf) {
            Ok(n) => {
                let b = format!("OK:{n}");
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).into_bytes()
            }
            Err(_) => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD".to_vec(),
        }
    };
    let _ = st.write_all(&resp);
}
pub fn h1_exchange(addr: SocketAddr, req: &[u8]) -> Result<Vec<u8>, String> {
    let (mut c, mut resp) = (tcp_connect(addr)?, Vec::new());
    c.write_all(req).and_then(|_| c.shutdown(Shutdown::Write)).map_err(|e| e.to_string())?;
    (&mut c).take((MAX_LOOPBACK_BODY_BYTES + 1) as u64).read_to_end(&mut resp).map_err(|e| e.to_string())?;
    if resp.len() > MAX_LOOPBACK_BODY_BYTES {
        return Err(format!("h1_exchange response exceeded {MAX_LOOPBACK_BODY_BYTES} bytes"));
    }
    Ok(resp)
}
fn read_h2_frame_capped(st: &mut TcpStream, out: &mut Vec<u8>, max_frame_size: u32) -> Result<(), String> {
    out.clear();
    let mut hb = [0u8; 9];
    st.read_exact(&mut hb).map_err(|e| e.to_string())?;
    let plen = dbg(FrameHeader::decode(&hb))?.length;
    if plen > max_frame_size {
        return Err("frame_size_error".into());
    }
    out.extend_from_slice(&hb);
    if plen > 0 {
        out.resize(9 + plen as usize, 0);
        st.read_exact(&mut out[9..]).map_err(|e| e.to_string())?;
    }
    Ok(())
}
pub fn read_h2_frame(st: &mut TcpStream, out: &mut Vec<u8>) -> Result<(), String> {
    read_h2_frame_capped(st, out, MIN_MAX_FRAME_SIZE)
}
pub fn h2_connect_client(addr: SocketAddr) -> Result<(TcpStream, H2Connection, Vec<u8>, Vec<u8>), String> {
    let (mut c, mut cli, mut w, rb) = (tcp_connect(addr)?, H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
    dbg(cli.write_client_preface(&mut w).and_then(|_| cli.send_local_settings(&mut w)))?;
    c.write_all(&w).map_err(|e| e.to_string())?;
    Ok((c, cli, w, rb))
}
pub fn h2_connect_and_handshake(addr: SocketAddr) -> Result<(TcpStream, H2Connection, Vec<u8>, Vec<u8>), String> {
    let (mut c, mut cli, w, mut rb) = h2_connect_client(addr)?;
    for _ in 0..2 {
        read_h2_frame(&mut c, &mut rb)?;
        dbg(cli.feed_frame(&rb))?;
    }
    Ok((c, cli, w, rb))
}
fn graceful_close(st: &mut TcpStream) {
    let _ = (st.flush(), st.shutdown(Shutdown::Write), st.set_read_timeout(Some(Duration::from_millis(50))));
    let mut sink = [0u8; 256];
    while st.read(&mut sink).is_ok_and(|n| n > 0) {}
}
pub fn serve_h2_conn(mut st: TcpStream, get_body: &[u8], err_msg: &[u8]) {
    let (_, mut pref, cfg) = (st.set_read_timeout(Some(Duration::from_secs(2))), [0u8; CLIENT_PREFACE.len()], H2Config::new());
    let (mut conn, mut out, mut fbuf, mut bodies, mut pending_tx) = (H2Connection::new(cfg), Vec::new(), Vec::new(), HashMap::<u32, Vec<u8>>::new(), HashMap::<u32, (Vec<u8>, usize)>::new());
    let send_goaway = |conn: &mut H2Connection, st: &mut TcpStream, code: ErrorCode, out: &mut Vec<u8>| {
        let _ = (conn.send_goaway(conn.last_remote_stream_id(), code, err_msg, out), st.write_all(out));
        graceful_close(st);
    };
    if st.read_exact(&mut pref).is_err() || conn.feed_preface(&pref).is_err() {
        send_goaway(&mut conn, &mut st, ErrorCode::ProtocolError, &mut out);
        return;
    }
    if conn.send_local_settings(&mut out).is_err() || st.write_all(&out).is_err() {
        return;
    }
    let send_ok = |conn: &mut H2Connection, ptx: &mut HashMap<u32, (Vec<u8>, usize)>, sid: u32, body: &[u8], out: &mut Vec<u8>| {
        if conn.send_response(sid, &[(b":status", b"200")], false, out).is_ok()
            && let Ok((n, _)) = conn.send_data_partial(sid, body, true, out)
            && n < body.len()
        {
            ptx.insert(sid, (body.to_vec(), n));
        }
    };
    let flush_tx = |conn: &mut H2Connection, ptx: &mut HashMap<u32, (Vec<u8>, usize)>, out: &mut Vec<u8>| {
        let mut sids: Vec<u32> = ptx.keys().copied().collect();
        sids.sort_unstable();
        for sid in sids {
            if ptx.get_mut(&sid).is_some_and(|(b, off)| match conn.send_data_partial(sid, &b[*off..], true, out) {
                Ok((n, _)) => {
                    *off += n;
                    *off >= b.len()
                }
                Err(_) => true,
            }) {
                ptx.remove(&sid);
            }
        }
    };
    loop {
        out.clear();
        match read_h2_frame_capped(&mut st, &mut fbuf, cfg.max_frame_size) {
            Ok(()) => {}
            Err(e) if e == "frame_size_error" => {
                send_goaway(&mut conn, &mut st, ErrorCode::FrameSizeError, &mut out);
                break;
            }
            Err(_) => break,
        }
        match conn.feed_frame(&fbuf) {
            Ok((H2Event::Settings { ack: false }, _)) => {
                let _ = conn.send_settings_ack(&mut out);
                flush_tx(&mut conn, &mut pending_tx, &mut out);
            }
            Ok((H2Event::WindowUpdate { .. }, _)) => flush_tx(&mut conn, &mut pending_tx, &mut out),
            Ok((H2Event::Ping { ack: false, opaque_data }, _)) => _ = conn.send_ping(opaque_data, true, &mut out),
            Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                if end_stream {
                    send_ok(&mut conn, &mut pending_tx, stream_id, get_body, &mut out);
                } else {
                    bodies.insert(stream_id, Vec::new());
                }
            }
            Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                let total_buffered: usize = bodies.values().map(Vec::len).sum();
                if total_buffered.saturating_add(data.len()) > MAX_LOOPBACK_BODY_BYTES {
                    bodies.remove(&stream_id);
                    pending_tx.remove(&stream_id);
                    let _ = conn.send_rst_stream(stream_id, ErrorCode::EnhanceYourCalm, &mut out);
                } else {
                    let _ = bodies.get_mut(&stream_id).map(|b| b.extend_from_slice(data));
                    if end_stream {
                        let p = bodies.remove(&stream_id).unwrap_or_default();
                        send_ok(&mut conn, &mut pending_tx, stream_id, &p, &mut out);
                    }
                }
            }
            Ok((H2Event::Trailers { stream_id, .. }, _)) => {
                let p = bodies.remove(&stream_id).unwrap_or_default();
                send_ok(&mut conn, &mut pending_tx, stream_id, &p, &mut out);
            }
            Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                bodies.remove(&stream_id);
                pending_tx.remove(&stream_id);
            }
            Ok((H2Event::GoAway { .. }, _)) => {
                graceful_close(&mut st);
                break;
            }
            Ok(_) => {}
            Err(err) if err.scope() == ErrorScope::Stream => {
                if let Some(se) = conn.take_last_stream_error() {
                    bodies.remove(&se.stream_id);
                    pending_tx.remove(&se.stream_id);
                    let _ = conn.send_rst_stream(se.stream_id, se.error_code, &mut out);
                } else {
                    send_goaway(&mut conn, &mut st, err.error_code(), &mut out);
                    break;
                }
            }
            Err(err) => {
                send_goaway(&mut conn, &mut st, err.error_code(), &mut out);
                break;
            }
        }
        if !out.is_empty() && st.write_all(&out).is_err() {
            break;
        }
    }
}
pub fn h2c_client_roundtrip(addr: SocketAddr, ping: [u8; 8], get_path: &[u8], get_exp: &[u8], post_body: &[u8]) -> Result<(bool, bool, bool, bool), String> {
    let (mut c, mut cli, mut w, mut rb) = h2_connect_client(addr)?;
    read_h2_frame(&mut c, &mut rb)?;
    let got_srv = matches!(cli.feed_frame(&rb), Ok((H2Event::Settings { ack: false }, _)));
    w.clear();
    dbg(cli.send_settings_ack(&mut w).and_then(|_| cli.send_ping(ping, false, &mut w)))?;
    let s1 = dbg(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", get_path)], true, &mut w))?;
    let s3 = dbg(cli.send_request(&[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/echo")], false, &mut w))?;
    dbg(cli.send_data(s3, post_body, true, &mut w))?;
    c.write_all(&w).map_err(|e| e.to_string())?;
    let (mut ack_s, mut ack_p, mut got_g, mut got_p) = (false, false, false, false);
    while !(ack_s && ack_p && got_g && got_p) {
        read_h2_frame(&mut c, &mut rb)?;
        match dbg(cli.feed_frame(&rb))?.0 {
            H2Event::Settings { ack: true } => ack_s = true,
            H2Event::Ping { ack: true, opaque_data } if opaque_data == ping => ack_p = true,
            H2Event::Response { stream_id, head, .. } if (stream_id == s1 || stream_id == s3) && head.status == 200 => {}
            H2Event::Data { stream_id, data, end_stream: true } if stream_id == s1 && data == get_exp => got_g = true,
            H2Event::Data { stream_id, data, end_stream: true } if stream_id == s3 && data == post_body => got_p = true,
            other => return Err(format!("unexpected h2 event: {other:?}")),
        }
    }
    w.clear();
    dbg(cli.send_goaway(0, ErrorCode::NoError, &[], &mut w))?;
    c.write_all(&w).map_err(|e| e.to_string())?;
    Ok((got_srv && ack_s, ack_p, got_g, got_p))
}
type H1LoopbackCase = (&'static str, &'static [u8], &'static [u8], &'static [u8]);
pub const H1_LOOPBACK_CASES: &[H1LoopbackCase] = &[
    ("h1_loopback_valid_get", b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:0"),
    ("h1_loopback_chunked_post_trailers", b"POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Check: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:5"),
    ("h1_loopback_reject_cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
    ("h1_loopback_reject_obs_fold", b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Fold: 1\r\n 2\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
];
pub fn verify_h1_loopback_suite() -> Result<(), String> {
    let (addr, srv) = spawn_h1_loopback(H1_LOOPBACK_CASES.len())?;
    for &(_, req, pre, suf) in H1_LOOPBACK_CASES {
        let resp = h1_exchange(addr, req)?;
        if !resp.starts_with(pre) || !resp.ends_with(suf) {
            return Err(format!("expected {:?}..{:?}, got {:?}", String::from_utf8_lossy(pre), String::from_utf8_lossy(suf), String::from_utf8_lossy(&resp)));
        }
    }
    srv.join().map_err(|_| "tcp server thread panicked".to_string())
}
pub fn verify_h2c_loopback_roundtrip(ping: [u8; 8], get_path: &[u8], get_body: &'static [u8], err_msg: &'static [u8], post_body: &[u8]) -> Result<(), String> {
    let (addr, srv) = spawn_h2_loopback(1, get_body, err_msg)?;
    let res = h2c_client_roundtrip(addr, ping, get_path, get_body, post_body)?;
    ensure!(res == (true, true, true, true), "h2c loopback mismatch: {res:?}");
    srv.join().map_err(|_| "h2 tcp server thread panicked".to_string())
}

/// Result summary of the live UDP loopback HTTP/3 + WebTransport + RFC 9297 conformance exchange.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct H3WtLoopbackOutcome {
    pub quic_settings_exchanged: bool,
    pub h3_get_ok: bool,
    pub h3_post_trailers_ok: bool,
    pub wt_session_open: bool,
    pub wt_uni_echo: bool,
    pub wt_bidi_echo: bool,
    pub rfc9297_datagram_echo: bool,
    pub rfc9297_capsule_echo: bool,
    pub wt_drain_and_close: bool,
    pub server_clean_exit: bool,
}

impl H3WtLoopbackOutcome {
    const fn all_passed(&self) -> bool {
        self.quic_settings_exchanged
            && self.h3_get_ok
            && self.h3_post_trailers_ok
            && self.wt_session_open
            && self.wt_uni_echo
            && self.wt_bidi_echo
            && self.rfc9297_datagram_echo
            && self.rfc9297_capsule_echo
            && self.wt_drain_and_close
            && self.server_clean_exit
    }
}

const UDP_QUIC_DCID: [u8; 8] = *b"mh3wt001";
const UDP_ENV_UNI: u8 = 1;
const UDP_ENV_BIDI: u8 = 2;
const UDP_ENV_DGRAM: u8 = 3;
const UDP_ENV_CLOSE: u8 = 4;

struct UdpQuicTransport {
    sock: std::net::UdpSocket,
    peer: SocketAddr,
    tx_buf: Vec<u8>,
}

impl UdpQuicTransport {
    fn new(sock: std::net::UdpSocket, peer: SocketAddr) -> Self {
        Self { sock, peer, tx_buf: Vec::with_capacity(2048) }
    }
    fn send_envelope(&mut self, kind: u8, sid: Option<u64>, fin: Option<bool>, payload: &[u8]) -> Result<usize, String> {
        use marbhttp_h3::{encode_quic_packet_header, QuicPacketHeader};
        self.tx_buf.clear();
        let hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: &UDP_QUIC_DCID };
        dbg(encode_quic_packet_header(&hdr, &mut self.tx_buf))?;
        self.tx_buf.push(kind);
        if let Some(s) = sid {
            self.tx_buf.extend_from_slice(&s.to_be_bytes());
        }
        if let Some(f) = fin {
            self.tx_buf.push(u8::from(f));
        }
        self.tx_buf.extend_from_slice(payload);
        self.sock.send_to(&self.tx_buf, self.peer).map_err(|e| format!("udp send_to: {e}"))?;
        Ok(payload.len())
    }
}

impl marbhttp_h3::transport::QuicTransport for UdpQuicTransport {
    type Error = String;
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, String> {
        self.send_envelope(UDP_ENV_UNI, Some(stream_id), Some(false), data)
    }
    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, String> {
        self.send_envelope(UDP_ENV_UNI, Some(stream_id), Some(fin), data)
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, String> {
        self.send_envelope(UDP_ENV_BIDI, Some(stream_id), Some(fin), data)
    }
    fn close_connection(&mut self, error_code: marbhttp_h3::H3ErrorCode, reason: &[u8]) -> Result<(), String> {
        let _ = self.send_envelope(UDP_ENV_CLOSE, Some(error_code.as_u64()), None, reason)?;
        Ok(())
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, String> {
        self.send_envelope(UDP_ENV_DGRAM, None, None, data)
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(1200)
    }
}

enum UdpPacket {
    Uni { stream_id: u64, fin: bool, data: Vec<u8> },
    Bidi { stream_id: u64, fin: bool, data: Vec<u8> },
    Datagram(Vec<u8>),
    Close,
}

fn decode_udp_quic_packet(raw: &[u8]) -> Result<UdpPacket, String> {
    use marbhttp_h3::{parse_quic_packet_header, QuicPacketHeader};
    let (hdr, off) = dbg(parse_quic_packet_header(raw, UDP_QUIC_DCID.len()))?;
    ensure!(matches!(hdr, QuicPacketHeader::ShortOneRtt { dcid, .. } if dcid == UDP_QUIC_DCID), "unexpected QUIC packet header on loopback UDP");
    let body = raw.get(off..).ok_or("missing envelope body")?;
    let (&kind, rest) = body.split_first().ok_or("empty envelope")?;
    match kind {
        UDP_ENV_UNI | UDP_ENV_BIDI => {
            ensure!(rest.len() >= 9, "truncated stream envelope");
            let stream_id = u64::from_be_bytes(rest[..8].try_into().map_err(|_| "sid bytes")?);
            let fin = rest[8] != 0;
            let data = rest[9..].to_vec();
            Ok(if kind == UDP_ENV_UNI { UdpPacket::Uni { stream_id, fin, data } } else { UdpPacket::Bidi { stream_id, fin, data } })
        }
        UDP_ENV_DGRAM => Ok(UdpPacket::Datagram(rest.to_vec())),
        UDP_ENV_CLOSE => Ok(UdpPacket::Close),
        _ => Err(format!("unknown UDP envelope kind {kind}")),
    }
}

fn h3_wt_loopback_cfg(role: marbhttp_h3::H3Role) -> marbhttp_h3::H3Config {
    marbhttp_h3::H3Config::new().with_role(role).with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_wt_enabled(true)
}

fn step<T, E: core::fmt::Debug>(tag: &str, r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{tag}: {e:?}"))
}

/// Runs a live UDP loopback HTTP/3 + WebTransport + RFC 9297 datagram/capsule conformance session.
pub fn run_h3_wt_udp_loopback() -> Result<H3WtLoopbackOutcome, String> {
    use marbhttp_h3::{
        decode_capsule,
        transport::{H3TransportDriver, TransportEvent},
        Capsule, H3Connection, H3Event, H3Role,
    };
    let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 wt udp srv bind: {e}"))?;
    let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 wt udp cli bind: {e}"))?;
    let srv_addr = srv_sock.local_addr().map_err(|e| e.to_string())?;
    let cli_addr = cli_sock.local_addr().map_err(|e| e.to_string())?;
    srv_sock.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
    cli_sock.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;

    let srv_handle = thread::spawn(move || -> Result<(bool, bool, bool), String> {
        let mut tx = UdpQuicTransport::new(srv_sock, cli_addr);
        let mut srv = H3TransportDriver::new(H3Connection::new(h3_wt_loopback_cfg(H3Role::Server)));
        step("srv alpn", srv.process_event(&mut tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}))?;
        step("srv confirm", srv.process_event(&mut tx, TransportEvent::HandshakeConfirmed, |_, _| {}))?;
        step("srv ctrl", srv.open_local_control_stream(&mut tx, 3))?;
        let (mut rbuf, mut post_bodies, mut wt_uni_buf, mut wt_bidi_buf) = ([0u8; 4096], HashMap::<u64, Vec<u8>>::new(), Vec::new(), Vec::new());
        let (mut saw_drain, mut saw_close, mut wt_uni_sent) = (false, false, false);
        for _ in 0..64 {
            let (n, _) = tx.sock.recv_from(&mut rbuf).map_err(|e| format!("srv udp recv: {e}"))?;
            let pkt = decode_udp_quic_packet(&rbuf[..n])?;
            let mut actions: Vec<(u8, u64, Vec<u8>)> = Vec::new();
            let mut on_ev = |ev: H3Event<'_>, conn: &H3Connection| match ev {
                H3Event::RequestHeaders { stream_id, head, fin, .. } => {
                    if head.method(conn.header_scratch()) == b"CONNECT" {
                        actions.push((1, stream_id, Vec::new()));
                    } else if fin {
                        actions.push((2, stream_id, b"ok-marbhttp-h3".to_vec()));
                    } else {
                        post_bodies.insert(stream_id, Vec::new());
                    }
                }
                H3Event::Data { stream_id, data, fin } => {
                    if conn.is_webtransport_session(stream_id) {
                        if let Ok((Capsule::Datagram { payload }, _)) = decode_capsule(data, 65_536) {
                            actions.push((6, stream_id, payload.to_vec()));
                        }
                    } else {
                        if let Some(b) = post_bodies.get_mut(&stream_id) {
                            b.extend_from_slice(data);
                        }
                        if fin && let Some(body) = post_bodies.remove(&stream_id) {
                            actions.push((2, stream_id, body));
                        }
                    }
                }
                H3Event::Trailers { stream_id } => {
                    if let Some(body) = post_bodies.remove(&stream_id) {
                        actions.push((2, stream_id, body));
                    }
                }
                H3Event::WebTransportUniData { session_id, data, fin, .. } => {
                    wt_uni_buf.extend_from_slice(data);
                    if fin {
                        actions.push((3, session_id, std::mem::take(&mut wt_uni_buf)));
                    }
                }
                H3Event::WebTransportBidiData { stream_id, data, fin, .. } => {
                    wt_bidi_buf.extend_from_slice(data);
                    if fin {
                        actions.push((4, stream_id, std::mem::take(&mut wt_bidi_buf)));
                    }
                }
                H3Event::Datagram { stream_id, payload } => actions.push((5, stream_id, payload.to_vec())),
                H3Event::Capsule { stream_id, capsule: Capsule::Datagram { payload } } => actions.push((6, stream_id, payload.to_vec())),
                H3Event::WebTransportSessionDrain { session_id: 8 } => saw_drain = true,
                H3Event::WebTransportSessionClose { session_id: 8, error_code: 42, message: b"bye" } => saw_close = true,
                _ => {}
            };
            match pkt {
                UdpPacket::Uni { stream_id, fin, data } => {
                    step("srv uni", srv.process_event(&mut tx, TransportEvent::UniStreamData { stream_id, data: &data, fin }, &mut on_ev))?;
                }
                UdpPacket::Bidi { stream_id, fin, data } => {
                    step("srv bidi", srv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id, data: &data, fin }, &mut on_ev))?;
                }
                UdpPacket::Datagram(data) => {
                    step("srv dgram", srv.process_event(&mut tx, TransportEvent::Datagram { data: &data }, &mut on_ev))?;
                }
                UdpPacket::Close => break,
            }
            for (act, id, payload) in actions {
                match act {
                    1 => {
                        step("srv resp wt", srv.send_response(&mut tx, id, &[(b":status", b"200")], None, false))?;
                    }
                    2 => {
                        step("srv resp http", srv.send_response(&mut tx, id, &[(b":status", b"200")], Some(&payload), true))?;
                    }
                    3 => {
                        if !wt_uni_sent {
                            step("srv wt uni open", srv.open_webtransport_uni_stream(&mut tx, 7, id))?;
                            wt_uni_sent = true;
                        }
                        step("srv wt uni data", srv.send_webtransport_uni_data(&mut tx, 7, &payload, true))?;
                    }
                    4 => {
                        step("srv wt bidi data", srv.send_webtransport_bidi_data(&mut tx, id, &payload, true))?;
                    }
                    5 => {
                        step("srv dgram send", srv.send_datagram(&mut tx, id, &payload))?;
                    }
                    6 => {
                        step("srv capsule send", srv.send_capsule(&mut tx, id, &Capsule::Datagram { payload: &payload }, false))?;
                    }
                    _ => {}
                }
            }
            if saw_drain && saw_close {
                break;
            }
        }
        Ok((saw_drain, saw_close, srv.buffered_stream_bytes() == 0))
    });

    let mut cli_tx = UdpQuicTransport::new(cli_sock, srv_addr);
    let mut cli = H3TransportDriver::new(H3Connection::new(h3_wt_loopback_cfg(H3Role::Client)));
    step("cli alpn", cli.process_event(&mut cli_tx, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}))?;
    step("cli confirm", cli.process_event(&mut cli_tx, TransportEvent::HandshakeConfirmed, |_, _| {}))?;
    step("cli ctrl", cli.open_local_control_stream(&mut cli_tx, 2))?;

    let mut out = H3WtLoopbackOutcome::default();
    let mut rbuf = [0u8; 4096];
    fn recv_one(cli: &mut H3TransportDriver, cli_tx: &mut UdpQuicTransport, rbuf: &mut [u8], mut on_ev: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), String> {
        let (n, _) = cli_tx.sock.recv_from(rbuf).map_err(|e| format!("cli udp recv: {e}"))?;
        match decode_udp_quic_packet(&rbuf[..n])? {
            UdpPacket::Uni { stream_id, fin, data } => step("cli uni", cli.process_event(cli_tx, TransportEvent::UniStreamData { stream_id, data: &data, fin }, &mut on_ev)),
            UdpPacket::Bidi { stream_id, fin, data } => step("cli bidi", cli.process_event(cli_tx, TransportEvent::BidiStreamData { stream_id, data: &data, fin }, &mut on_ev)),
            UdpPacket::Datagram(data) => step("cli dgram", cli.process_event(cli_tx, TransportEvent::Datagram { data: &data }, &mut on_ev)),
            UdpPacket::Close => Ok(()),
        }
    }

    // 1. Wait for server SETTINGS on control stream.
    while !out.quic_settings_exchanged {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| {
            if matches!(ev, H3Event::Settings(_)) {
                out.quic_settings_exchanged = true;
            }
        })?;
    }

    // 2. HTTP/3 GET on stream 0 + POST with trailers on stream 4.
    let get_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/health")];
    let post_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/echo")];
    step("cli get", cli.send_request(&mut cli_tx, 0, get_hdrs, None, true))?;
    step("cli post", cli.send_request(&mut cli_tx, 4, post_hdrs, Some(b"h3-loopback-body"), false))?;
    step("cli trailers", cli.send_trailers(&mut cli_tx, 4, &[(b"x-digest", b"ok")]))?;

    let (mut get_status, mut get_body, mut post_status, mut post_body) = (0u16, Vec::new(), 0u16, Vec::new());
    let (mut get_done, mut post_done) = (false, false);
    while !(get_done && post_done) {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| match ev {
            H3Event::Response { stream_id: 0, head, .. } => get_status = head.status,
            H3Event::Data { stream_id: 0, data, fin } => {
                get_body.extend_from_slice(data);
                get_done |= fin;
            }
            H3Event::Response { stream_id: 4, head, .. } => post_status = head.status,
            H3Event::Data { stream_id: 4, data, fin } => {
                post_body.extend_from_slice(data);
                post_done |= fin;
            }
            _ => {}
        })?;
    }
    out.h3_get_ok = get_status == 200 && get_body == b"ok-marbhttp-h3";
    out.h3_post_trailers_ok = post_status == 200 && post_body == b"h3-loopback-body";

    // 3. Open WebTransport session on bidi stream 8 via Extended CONNECT.
    let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/wt")];
    step("cli wt connect", cli.send_request(&mut cli_tx, 8, wt_req, None, false))?;
    while !out.wt_session_open {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, conn| {
            if matches!(ev, H3Event::Response { stream_id: 8, head, .. } if head.status == 200) && conn.is_webtransport_session(8) {
                out.wt_session_open = true;
            }
        })?;
    }

    // 4. WebTransport unidirectional stream echo.
    step("cli wt uni open", cli.open_webtransport_uni_stream(&mut cli_tx, 6, 8))?;
    step("cli wt uni data", cli.send_webtransport_uni_data(&mut cli_tx, 6, b"wt-uni-hello", true))?;
    let (mut got_uni, mut uni_done) = (Vec::new(), false);
    while !uni_done {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| {
            if let H3Event::WebTransportUniData { session_id: 8, data, fin, .. } = ev {
                got_uni.extend_from_slice(data);
                uni_done |= fin;
            }
        })?;
    }
    out.wt_uni_echo = got_uni == b"wt-uni-hello";

    // 5. WebTransport bidirectional stream echo.
    step("cli wt bidi open", cli.open_webtransport_bidi_stream(&mut cli_tx, 12, 8))?;
    step("cli wt bidi data", cli.send_webtransport_bidi_data(&mut cli_tx, 12, b"wt-bidi-ping", true))?;
    let (mut got_bidi, mut bidi_done) = (Vec::new(), false);
    while !bidi_done {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id: 12, session_id: 8, data, fin } = ev {
                got_bidi.extend_from_slice(data);
                bidi_done |= fin;
            }
        })?;
    }
    out.wt_bidi_echo = got_bidi == b"wt-bidi-ping";

    // 6. RFC 9297 HTTP/3 datagram echo.
    step("cli dgram", cli.send_datagram(&mut cli_tx, 8, b"rfc9297-dgram"))?;
    let mut got_dg = Vec::new();
    while got_dg.is_empty() {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| {
            if let H3Event::Datagram { stream_id: 8, payload } = ev {
                got_dg.extend_from_slice(payload);
            }
        })?;
    }
    out.rfc9297_datagram_echo = got_dg == b"rfc9297-dgram";

    // 7. RFC 9297 Capsule::Datagram echo on WebTransport session stream 8.
    step("cli capsule dgram", cli.send_capsule(&mut cli_tx, 8, &Capsule::Datagram { payload: b"rfc9297-capsule" }, false))?;
    let mut got_cap = Vec::new();
    while got_cap.is_empty() {
        recv_one(&mut cli, &mut cli_tx, &mut rbuf, |ev, _| match ev {
            H3Event::Capsule { stream_id: 8, capsule: Capsule::Datagram { payload } } if got_cap.is_empty() => got_cap.extend_from_slice(payload),
            H3Event::Data { stream_id: 8, data, .. } if got_cap.is_empty() => {
                if let Ok((Capsule::Datagram { payload }, _)) = decode_capsule(data, 65_536) {
                    got_cap.extend_from_slice(payload);
                }
            }
            _ => {}
        })?;
    }
    out.rfc9297_capsule_echo = got_cap == b"rfc9297-capsule";

    // 8. WebTransport DRAIN + CLOSE capsules & clean server exit.
    step("cli capsule drain", cli.send_capsule(&mut cli_tx, 8, &Capsule::DrainWebTransportSession, false))?;
    step("cli capsule close", cli.send_capsule(&mut cli_tx, 8, &Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" }, true))?;
    let (saw_drain, saw_close, srv_clean_buf) = srv_handle.join().map_err(|_| "h3 wt udp server panicked".to_string())??;
    out.wt_drain_and_close = saw_drain && saw_close;
    out.server_clean_exit = srv_clean_buf && cli.buffered_stream_bytes() == 0;
    Ok(out)
}

/// Verifies that every check in [`run_h3_wt_udp_loopback`] succeeded.
pub fn verify_h3_wt_udp_loopback() -> Result<(), String> {
    let out = run_h3_wt_udp_loopback()?;
    ensure!(out.all_passed(), "h3/wt udp loopback mismatch: {out:?}");
    Ok(())
}

/// Serves keep-alive HTTP/1.1 requests on `st` by responding with `resp` for each parsed request.
pub fn serve_h1_static_conn(mut st: TcpStream, resp: &[u8]) {
    let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
    let mut rbuf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut req = Request::default();
    loop {
        match st.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
        }
        loop {
            match parse_request_secure_default(&rbuf, &mut req) {
                Ok(SecureStatus::Complete(out)) => {
                    rbuf.drain(..out.consumed);
                    if st.write_all(resp).is_err() {
                        return;
                    }
                }
                Ok(SecureStatus::Partial) => break,
                Err(_) => return,
            }
        }
    }
}

/// Shared QUIC + TLS 1.3 test certificate, crypto provider, and config builders for `proto_harness` and `e2e_bench`.
#[cfg(feature = "h3-quic")]
pub mod quic_tls {
    use crate::decode_base64_standard;
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use quinn::rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
    use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use quinn::rustls::sign::SigningKey;
    use quinn::rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use quinn::{ClientConfig, ServerConfig};
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    const TEST_CERT_B64: &str = concat!(
        "MIIBgjCCASmgAwIBAgIUYaLh6RLDI4oRGSVIzhW9NM2V8PgwCgYIKoZIzj0EAwIw",
        "FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjI2MDMxOTQyWhgPMjEyNjEy",
        "MDIwMzE5NDJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI",
        "KoZIzj0DAQcDQgAEszb9UyjAvp18Jn005tOBaLXREtJoJ1xV8uJ6YyrEUYhXpXLq",
        "x3yUYPSHBFTFMwOxDz9ICV/0rprET1/VYxQFtaNTMFEwHQYDVR0OBBYEFEbqGiHQ",
        "My7dLQXvmmDY8mKKjf9WMB8GA1UdIwQYMBaAFEbqGiHQMy7dLQXvmmDY8mKKjf9W",
        "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgQh4UYrRqL0nTW0dZ",
        "j4kLX3Hgomn1hHsxPJCC4DpFgBkCIDo+ruCeC6ylYJFE8ZoX2KayyL48yWroY/65",
        "jxx1eK6n"
    );

    const TEST_KEY_B64: &str =
        concat!("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6r7HVPuKgxlzkTQH", "GBzoBrwFp3QT/y8ldnHhfKPLKMShRANCAASzNv1TKMC+nXwmfTTm04FotdES0mgn", "XFXy4npjKsRRiFelcurHfJRg9IcEVMUzA7EPP0gJX/SumsRPX9VjFAW1");

    pub fn test_cert_der() -> Result<Vec<u8>, String> {
        decode_base64_standard(TEST_CERT_B64)
    }

    #[derive(Debug)]
    struct HarnessRingProvider;

    impl SecureRandom for HarnessRingProvider {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            for chunk in buf.chunks_mut(8) {
                let mut h = RandomState::new().build_hasher();
                h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
                let bytes = h.finish().to_ne_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl KeyProvider for HarnessRingProvider {
        fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, RustlsError> {
            quinn::rustls::crypto::ring::sign::any_supported_type(&key_der)
        }
    }

    fn crypto_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: quinn::rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
            kx_groups: quinn::rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
            signature_verification_algorithms: WebPkiSupportedAlgorithms { all: &[], mapping: &[] },
            secure_random: &HarnessRingProvider,
            key_provider: &HarnessRingProvider,
        })
    }

    #[derive(Debug)]
    struct TestCertVerifier {
        expected: Option<Vec<u8>>,
    }

    impl ServerCertVerifier for TestCertVerifier {
        fn verify_server_cert(
            &self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            if self.expected.as_deref().is_none_or(|exp| end_entity.as_ref() == exp) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(RustlsError::InvalidCertificate(quinn::rustls::CertificateError::UnknownIssuer))
            }
        }

        fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, RustlsError> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ED25519]
        }
    }

    fn build_transport_config() -> Arc<quinn::TransportConfig> {
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65_536));
        transport.datagram_send_buffer_size(65_536);
        Arc::new(transport)
    }

    pub fn build_server_config() -> Result<(ServerConfig, Vec<u8>), String> {
        let cert_der = test_cert_der()?;
        let key_der = decode_base64_standard(TEST_KEY_B64)?;
        let mut tls_server = quinn::rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 server config: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
            .map_err(|e| format!("tls cert/key: {e}"))?;
        tls_server.alpn_protocols = vec![b"h3".to_vec()];
        tls_server.max_early_data_size = u32::MAX;
        // RFC 8446 §8.1: rustls only enables 0-RTT early_data with stateful resumption (`!ticketer.enabled()`).
        tls_server.session_storage = quinn::rustls::server::ServerSessionMemoryCache::new(8192);
        tls_server.send_tls13_tickets = 4;
        let quic_srv = QuicServerConfig::try_from(tls_server).map_err(|e| format!("quic server config: {e}"))?;
        let mut srv_cfg = ServerConfig::with_crypto(Arc::new(quic_srv));
        srv_cfg.transport_config(build_transport_config());
        Ok((srv_cfg, cert_der))
    }

    #[derive(Debug)]
    struct CountingClientSessionStore {
        inner: quinn::rustls::client::ClientSessionMemoryCache,
        tls13_tickets: std::sync::Mutex<std::collections::VecDeque<quinn::rustls::client::Tls13ClientSessionValue>>,
        tickets: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl quinn::rustls::client::ClientSessionStore for CountingClientSessionStore {
        fn set_kx_hint(&self, server_name: ServerName<'static>, group: quinn::rustls::NamedGroup) {
            self.inner.set_kx_hint(server_name, group);
        }

        fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<quinn::rustls::NamedGroup> {
            self.inner.kx_hint(server_name)
        }

        fn set_tls12_session(&self, server_name: ServerName<'static>, value: quinn::rustls::client::Tls12ClientSessionValue) {
            self.inner.set_tls12_session(server_name, value);
        }

        fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<quinn::rustls::client::Tls12ClientSessionValue> {
            self.inner.tls12_session(server_name)
        }

        fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
            self.inner.remove_tls12_session(server_name);
        }

        fn insert_tls13_ticket(&self, _server_name: ServerName<'static>, value: quinn::rustls::client::Tls13ClientSessionValue) {
            let mut q = self.tls13_tickets.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= 64 {
                q.pop_front();
            }
            q.push_back(value);
            self.tickets.store(q.len(), Ordering::Release);
        }

        fn take_tls13_ticket(&self, _server_name: &ServerName<'static>) -> Option<quinn::rustls::client::Tls13ClientSessionValue> {
            let mut q = self.tls13_tickets.lock().unwrap_or_else(|e| e.into_inner());
            let ticket = q.pop_front();
            self.tickets.store(q.len(), Ordering::Release);
            ticket
        }
    }

    fn build_client_config_inner(expected: Option<Vec<u8>>, ticket_counter: Option<Arc<std::sync::atomic::AtomicUsize>>) -> Result<ClientConfig, String> {
        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 client config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestCertVerifier { expected }))
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        tls_client.enable_early_data = true;
        if let Some(tickets) = ticket_counter {
            tls_client.resumption = quinn::rustls::client::Resumption::store(Arc::new(CountingClientSessionStore {
                inner: quinn::rustls::client::ClientSessionMemoryCache::new(256),
                tls13_tickets: std::sync::Mutex::new(std::collections::VecDeque::with_capacity(64)),
                tickets,
            }));
        }
        let mut cli_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_client).map_err(|e| format!("quic client config: {e}"))?));
        cli_cfg.transport_config(build_transport_config());
        Ok(cli_cfg)
    }

    pub fn build_pinned_client_config(cert_der: Vec<u8>) -> Result<ClientConfig, String> {
        build_client_config_inner(Some(cert_der), None)
    }

    pub fn build_pinned_client_config_with_ticket_counter(cert_der: Vec<u8>) -> Result<(ClientConfig, Arc<std::sync::atomic::AtomicUsize>), String> {
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cfg = build_client_config_inner(Some(cert_der), Some(Arc::clone(&counter)))?;
        Ok((cfg, counter))
    }

    pub fn build_interop_client_config() -> Result<ClientConfig, String> {
        build_client_config_inner(None, None)
    }

    pub async fn connect_h3_client(
        addr: std::net::SocketAddr, sni: &str, client_cfg: ClientConfig, h3_cfg: marbhttp_h3::H3Config, timeout: std::time::Duration, label: &str,
    ) -> Result<(quinn::Endpoint, marbhttp_h3::QuinnH3Connection, tokio::task::JoinHandle<()>), String> {
        let bind_addr: std::net::SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse().map_err(|e| format!("{label} bind addr: {e}"))?;
        let mut ep = quinn::Endpoint::client(bind_addr).map_err(|e| format!("{label} bind: {e}"))?;
        ep.set_default_client_config(client_cfg);
        let conn =
            tokio::time::timeout(timeout, ep.connect(addr, sni).map_err(|e| format!("{label} connect: {e}"))?).await.map_err(|_| format!("{label} handshake timed out"))?.map_err(|e| format!("{label} handshake: {e}"))?;
        let client = marbhttp_h3::QuinnH3Connection::new_client(conn, h3_cfg).map_err(|e| format!("{label} init: {e:?}"))?;
        client.open_control_streams().await.map_err(|e| format!("{label} control streams: {e:?}"))?;
        let uni_cli = client.clone();
        let uni_task = tokio::spawn(async move {
            let _ = uni_cli.drive_uni_streams().await;
        });
        Ok((ep, client, uni_task))
    }
}
