use bench::httpbin_mh::serve_listener;
use bench::loopback::{h2_connect_and_handshake, read_h2_frame, serve_h2_conn, serve_tcp_loop};
use bench::{die_arg, parse_flags, parse_json_value, parse_usize_flag, percentile_us, read_proc_pss_kib, read_proc_rss_kib, read_pss_kib, read_rss_kib, take_flag_val, JVal};
use marbhttp_h2::H2Event;
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint_into, parse_quic_packet_header, H3Config, H3Connection, H3Event, H3Frame, QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader,
};
use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const QUIC_BENCH_DCID: &[u8] = b"mh-e2e01";

#[derive(Debug, Clone, PartialEq, Eq)]
struct E2eCli {
    help: bool,
    json: bool,
    self_test: bool,
    rattle_corpus: bool,
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h2_in_flight: usize,
    server_threads: usize,
    target_rps: usize,
    serve: Option<String>,
}

impl Default for E2eCli {
    fn default() -> Self {
        Self { help: false, json: false, self_test: false, rattle_corpus: false, iters: 200, warmup: 32, concurrency: 4, h2_in_flight: 8, server_threads: 2, target_rps: 0, serve: None }
    }
}

fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<E2eCli, String> {
    let mut cli = E2eCli::default();
    let mut iters_set = false;
    let mut warmup_set = false;
    let mut conc_set = false;
    let mut h2_inflight_set = false;
    let mut srv_threads_set = false;
    parse_flags(args, |a, i, fl, inl| match fl {
        "-h" | "--help" if inl.is_none() => {
            cli.help = true;
            Ok(())
        }
        "--json" if inl.is_none() => {
            cli.json = true;
            Ok(())
        }
        "--self-test" if inl.is_none() => {
            cli.self_test = true;
            Ok(())
        }
        "--rattle-corpus" if inl.is_none() => {
            cli.rattle_corpus = true;
            Ok(())
        }
        "--iters" => {
            cli.iters = parse_usize_flag(a, i, fl, inl, 1)?;
            iters_set = true;
            Ok(())
        }
        "--warmup" => {
            cli.warmup = parse_usize_flag(a, i, fl, inl, 0)?;
            warmup_set = true;
            Ok(())
        }
        "--concurrency" => {
            cli.concurrency = parse_usize_flag(a, i, fl, inl, 1)?;
            conc_set = true;
            Ok(())
        }
        "--h2-in-flight" => {
            cli.h2_in_flight = parse_usize_flag(a, i, fl, inl, 1)?;
            h2_inflight_set = true;
            Ok(())
        }
        "--server-threads" => {
            cli.server_threads = parse_usize_flag(a, i, fl, inl, 1)?;
            srv_threads_set = true;
            Ok(())
        }
        "--target-rps" => {
            cli.target_rps = parse_usize_flag(a, i, fl, inl, 1)?;
            Ok(())
        }
        "--serve" => {
            cli.serve = Some(take_flag_val(a, i, fl, inl)?.to_string());
            Ok(())
        }
        _ => Err(format!("unknown argument '{}'", a[*i])),
    })?;
    if cli.self_test {
        if !iters_set {
            cli.iters = 32;
        }
        if !warmup_set {
            cli.warmup = 4;
        }
        if !conc_set {
            cli.concurrency = 2;
        }
        if !h2_inflight_set {
            cli.h2_in_flight = 4;
        }
        if !srv_threads_set {
            cli.server_threads = 2;
        }
    }
    Ok(cli)
}

struct SyncGate {
    target: usize,
    state: Mutex<(usize, bool)>,
    cvar: Condvar,
}

impl SyncGate {
    fn new(target: usize) -> Self {
        Self { target: target.max(1), state: Mutex::new((0, false)), cvar: Condvar::new() }
    }

    fn arrive(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1 {
            return false;
        }
        guard.0 += 1;
        if guard.0 >= self.target {
            self.cvar.notify_all();
            return true;
        }
        while guard.0 < self.target && !guard.1 {
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        !guard.1
    }

    fn abort(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        self.cvar.notify_all();
    }
}

#[derive(Debug, Clone)]
struct BenchMetric {
    name: &'static str,
    protocol: &'static str,
    load_mode: &'static str,
    isolation: &'static str,
    requests: usize,
    elapsed_ms: f64,
    rps: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    rss_kib: u64,
    pss_kib: u64,
    server_rss_kib: u64,
    server_pss_kib: u64,
    client_rss_kib: u64,
    client_pss_kib: u64,
}

struct MetricContext {
    name: &'static str,
    protocol: &'static str,
    load_mode: &'static str,
    isolation: &'static str,
    server_pid: Option<u32>,
}

fn summarize(ctx: MetricContext, mut samples_ns: Vec<u64>, wall: Duration) -> BenchMetric {
    samples_ns.sort_unstable();
    let requests = samples_ns.len();
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    let client_rss_kib = read_rss_kib();
    let client_pss_kib = read_pss_kib();
    let (server_rss_kib, server_pss_kib) = match ctx.server_pid {
        Some(pid) => (read_proc_rss_kib(Some(pid)), read_proc_pss_kib(Some(pid))),
        None => (client_rss_kib, client_pss_kib),
    };
    BenchMetric {
        name: ctx.name,
        protocol: ctx.protocol,
        load_mode: ctx.load_mode,
        isolation: ctx.isolation,
        requests,
        elapsed_ms: elapsed_s * 1_000.0,
        rps: (requests as f64) / elapsed_s,
        p50_us: percentile_us(&samples_ns, 0.50),
        p95_us: percentile_us(&samples_ns, 0.95),
        p99_us: percentile_us(&samples_ns, 0.99),
        p999_us: percentile_us(&samples_ns, 0.999),
        max_us: samples_ns.last().copied().unwrap_or(0) as f64 / 1_000.0,
        rss_kib: server_rss_kib,
        pss_kib: server_pss_kib,
        server_rss_kib,
        server_pss_kib,
        client_rss_kib,
        client_pss_kib,
    }
}

fn validate_http1_status_any(head_str: &str) -> Result<u16, String> {
    let first = head_str.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let ver = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(format!("invalid HTTP version in status line: {first}"));
    }
    let code = code_str.parse::<u16>().map_err(|_| format!("invalid status code in line: {first}"))?;
    if !(100..600).contains(&code) {
        return Err(format!("out-of-range HTTP status {code}: {first}"));
    }
    Ok(code)
}

fn validate_http1_status_2xx(head_str: &str) -> Result<u16, String> {
    let code = validate_http1_status_any(head_str)?;
    if !(200..300).contains(&code) {
        let first = head_str.lines().next().unwrap_or("");
        return Err(format!("non-2xx HTTP status {code}: {first}"));
    }
    Ok(code)
}

fn read_until_pos<R: Read>(stream: &mut R, buf: &mut Vec<u8>, tmp: &mut [u8], need: usize, ctx: &str) -> Result<(), String> {
    while buf.len() < need {
        let n = stream.read(tmp).map_err(|e| format!("{ctx}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF during {ctx}"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

fn find_crlf_from<R: Read>(stream: &mut R, buf: &mut Vec<u8>, tmp: &mut [u8], start: usize, ctx: &str) -> Result<usize, String> {
    loop {
        if let Some(rel) = buf[start..].windows(2).position(|w| w == b"\r\n") {
            return Ok(start + rel);
        }
        let n = stream.read(tmp).map_err(|e| format!("{ctx}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF during {ctx}"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_http1_response_from<R: Read>(stream: &mut R, buf: &mut Vec<u8>, is_head: bool, require_2xx: bool, mut decoded_body: Option<&mut Vec<u8>>) -> Result<(u16, bool), String> {
    buf.clear();
    if let Some(out) = decoded_body.as_deref_mut() {
        out.clear();
    }
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).map_err(|e| format!("read head: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading response head".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
    }
    let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| "non-utf8 response head")?;
    let status = if require_2xx { validate_http1_status_2xx(head_str)? } else { validate_http1_status_any(head_str)? };
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = Some(v.trim().parse::<usize>().map_err(|_| "bad content-length")?);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("chunked")) {
                    is_chunked = true;
                }
            } else if key.eq_ignore_ascii_case("connection") && v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close")) {
                conn_close = true;
            }
        }
    }
    if is_head || (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok((status, conn_close));
    }
    if is_chunked {
        let mut cursor = head_end;
        loop {
            let line_end = find_crlf_from(stream, buf, &mut tmp, cursor, "read chunk size")?;
            let size_line = std::str::from_utf8(&buf[cursor..line_end]).map_err(|_| "non-utf8 chunk size line")?;
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            if size_hex.is_empty() {
                return Err("empty chunk size".into());
            }
            let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
            cursor = line_end + 2;
            if chunk_size == 0 {
                loop {
                    let tr_end = find_crlf_from(stream, buf, &mut tmp, cursor, "read chunk trailer")?;
                    let empty = tr_end == cursor;
                    cursor = tr_end + 2;
                    if empty {
                        break;
                    }
                }
                break;
            }
            let chunk_end = cursor.checked_add(chunk_size).and_then(|v| v.checked_add(2)).ok_or("chunk size overflow")?;
            read_until_pos(stream, buf, &mut tmp, chunk_end, "read chunk data")?;
            if &buf[cursor + chunk_size..chunk_end] != b"\r\n" {
                return Err("missing CRLF after chunk payload".into());
            }
            if let Some(out) = decoded_body.as_deref_mut() {
                out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
            }
            cursor = chunk_end;
        }
        return Ok((status, conn_close));
    }
    let body_len = content_len.unwrap_or(0);
    let total = head_end.checked_add(body_len).ok_or("content-length overflow")?;
    read_until_pos(stream, buf, &mut tmp, total, "read response body")?;
    if let Some(out) = decoded_body {
        out.extend_from_slice(&buf[head_end..total]);
    }
    Ok((status, conn_close))
}

fn read_http1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), String> {
    read_http1_response_from(stream, buf, false, true, None).map(|_| ())
}

fn paced_start(worker_start: Instant, worker_idx: usize, iter_idx: usize, concurrency: usize, target_rps: usize) -> Instant {
    if target_rps == 0 {
        return Instant::now();
    }
    let worker_rps = ((target_rps as f64) / (concurrency.max(1) as f64)).max(1.0);
    let interval = Duration::from_secs_f64(1.0 / worker_rps);
    let stagger = interval.mul_f64((worker_idx as f64) / (concurrency.max(1) as f64));
    let scheduled = worker_start + stagger + interval.saturating_mul(iter_idx as u32);
    let now = Instant::now();
    if scheduled > now {
        thread::sleep(scheduled - now);
    }
    scheduled
}

fn encode_quic_h3_datagram(pn: u8, stream_id: u64, h3_payload: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    out.clear();
    let pkt_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: QUIC_BENCH_DCID };
    encode_quic_packet_header(&pkt_hdr, out).map_err(|e| format!("quic hdr enc: {e:?}"))?;
    out.push(pn);
    encode_varint_into(stream_id, out).map_err(|e| format!("quic sid enc: {e:?}"))?;
    out.extend_from_slice(h3_payload);
    Ok(())
}

fn decode_quic_h3_datagram(datagram: &[u8]) -> Result<(u8, u64, &[u8]), String> {
    let (pkt_hdr, hdr_len) = parse_quic_packet_header(datagram, QUIC_BENCH_DCID.len()).map_err(|e| format!("quic hdr dec: {e:?}"))?;
    match pkt_hdr {
        QuicPacketHeader::ShortOneRtt { pn_len: 1, dcid, .. } if dcid == QUIC_BENCH_DCID => {}
        other => return Err(format!("unexpected QUIC header: {other:?}")),
    }
    if hdr_len >= datagram.len() {
        return Err("truncated QUIC packet number".into());
    }
    let pn = datagram[hdr_len];
    let (stream_id, sid_len) = decode_varint(&datagram[hdr_len + 1..]).map_err(|e| format!("quic sid dec: {e:?}"))?;
    let payload_off = hdr_len + 1 + sid_len;
    Ok((pn, stream_id, &datagram[payload_off..]))
}

fn spawn_isolated_server(mode: &str, server_threads: usize) -> Result<(Child, SocketAddr), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(exe)
        .arg("--serve")
        .arg(mode)
        .arg("--server-threads")
        .arg(server_threads.max(1).to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("spawn --serve {mode}: {e}"))?;
    let stdout = child.stdout.take().ok_or_else(|| format!("missing stdout for --serve {mode}"))?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("--serve {mode} exited before READY"))
        }
        Ok(_) => match line.trim().strip_prefix("READY ").and_then(|s| s.parse::<SocketAddr>().ok()) {
            Some(addr) => Ok((child, addr)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                Err(format!("--serve {mode} invalid READY line: '{}'", line.trim()))
            }
        },
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("--serve {mode} read READY failed: {e}"))
        }
    }
}

fn serve_tcp_multithreaded(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, handler: impl Fn(TcpStream) + Send + Sync + 'static) {
    let threads = server_threads.max(1);
    if threads == 1 {
        serve_tcp_loop(listener, stop, handler);
        return;
    }
    let handler = Arc::new(handler);
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let Ok(l) = listener.try_clone() else { continue };
        let h = Arc::clone(&handler);
        let s = stop.as_ref().map(Arc::clone);
        handles.push(thread::spawn(move || serve_tcp_loop(l, s, move |st| h(st))));
    }
    drop(listener);
    for handle in handles {
        let _ = handle.join();
    }
}

fn wake_tcp_listeners(addr: SocketAddr, server_threads: usize) {
    for _ in 0..server_threads.max(1) {
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
    }
}

fn serve_h1_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    serve_tcp_multithreaded(listener, server_threads, stop, |mut st| {
        let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
        let mut rbuf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut req = SpanReq::default();
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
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
    });
}

fn serve_h2c_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    serve_tcp_multithreaded(listener, server_threads, stop, |st| serve_h2_conn(st, b"ok-h2", b"e2e"));
}

fn serve_httpbin_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    let threads = server_threads.max(1);
    if threads == 1 {
        let _ = serve_listener(listener, stop);
        return;
    }
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let Ok(cloned) = listener.try_clone() else { continue };
        let s = stop.as_ref().map(Arc::clone);
        handles.push(thread::spawn(move || {
            let _ = serve_listener(cloned, s);
        }));
    }
    drop(listener);
    for h in handles {
        let _ = h.join();
    }
}

fn serve_h3_quic_udp_worker(srv_sock: UdpSocket, stop: Option<Arc<AtomicBool>>, stream_stride: u64, stream_offset: u64) {
    let _ = srv_sock.set_read_timeout(Some(Duration::from_millis(50)));
    let mut rbuf = [0u8; 4096];
    let mut resp_hdr = Vec::with_capacity(64);
    let mut resp_h3 = Vec::with_capacity(128);
    let mut resp_pkt = Vec::with_capacity(160);
    let mut qenc = QpackEncoder::new(0, false);
    let mut h3_srv = H3Connection::new_established(H3Config::new());
    let mut next_stream_id = stream_offset * 4;
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let Ok((n, peer)) = srv_sock.recv_from(&mut rbuf) else { continue };
        let Ok((pn, _client_sid, h3_payload)) = decode_quic_h3_datagram(&rbuf[..n]) else { continue };
        let sid = next_stream_id;
        next_stream_id += stream_stride * 4;
        if let Ok((H3Event::RequestHeaders { .. }, _)) = h3_srv.feed_request_frame(sid, h3_payload, true) {
            resp_hdr.clear();
            qenc.encode_field_section(&[(b":status", b"200")], &mut resp_hdr, None);
            resp_h3.clear();
            let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &resp_hdr }, &mut resp_h3);
            let _ = encode_h3_frame(&H3Frame::Data { payload: b"ok-h3" }, &mut resp_h3);
            if encode_quic_h3_datagram(pn, sid, &resp_h3, &mut resp_pkt).is_ok() {
                let _ = srv_sock.send_to(&resp_pkt, peer);
            }
        }
    }
}

fn serve_h3_quic_udp_loop(srv_sock: UdpSocket, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    let threads = server_threads.max(1);
    if threads == 1 {
        serve_h3_quic_udp_worker(srv_sock, stop, 1, 0);
        return;
    }
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let Ok(cloned) = srv_sock.try_clone() else { continue };
        let s = stop.as_ref().map(Arc::clone);
        let stride = threads as u64;
        let offset = idx as u64;
        handles.push(thread::spawn(move || serve_h3_quic_udp_worker(cloned, s, stride, offset)));
    }
    drop(srv_sock);
    for h in handles {
        let _ = h.join();
    }
}

fn announce_ready(addr: SocketAddr) {
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
}

fn run_serve_mode(mode: &str, server_threads: usize) -> ExitCode {
    match mode {
        "h1" | "h2c" | "httpbin" => {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            announce_ready(addr);
            match mode {
                "h1" => serve_h1_loop(listener, server_threads, None),
                "h2c" => serve_h2c_loop(listener, server_threads, None),
                _ => serve_httpbin_loop(listener, server_threads, None),
            }
            ExitCode::SUCCESS
        }
        "h3-quic-udp" => {
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = sock.local_addr() else { return ExitCode::FAILURE };
            announce_ready(addr);
            serve_h3_quic_udp_loop(sock, server_threads, None);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown --serve mode: {other}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone, Copy)]
struct RunCfg {
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h2_in_flight: usize,
    server_threads: usize,
    target_rps: usize,
    isolate: bool,
}

fn run_h1_keepalive_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if cfg.isolate {
        let (child, addr) = spawn_isolated_server("h1", cfg.server_threads)?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h1 bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_threads = cfg.server_threads;
        let srv = thread::spawn(move || serve_h1_loop(listener, srv_threads, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let gate = Arc::new(SyncGate::new(cfg.concurrency + 1));
    let mut handles = Vec::with_capacity(cfg.concurrency);
    for worker_idx in 0..cfg.concurrency {
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = match TcpStream::connect(addr) {
                Ok(s) => s,
                Err(e) => {
                    gate_w.abort();
                    return Err(format!("h1 connect: {e}"));
                }
            };
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
            let mut rbuf = Vec::with_capacity(256);
            for _ in 0..cfg.warmup {
                if let Err(e) = st.write_all(req).map_err(|e| e.to_string()).and_then(|()| read_http1_response(&mut st, &mut rbuf)) {
                    gate_w.abort();
                    return Err(e);
                }
            }
            if !gate_w.arrive() {
                return Err("h1 warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(cfg.iters);
            let worker_start = Instant::now();
            for i in 0..cfg.iters {
                let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(cfg.iters * cfg.concurrency);
    let mut err: Option<String> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(s)) => all_samples.extend_from_slice(&s),
            Ok(Err(e)) if err.is_none() => err = Some(e),
            Err(_) if err.is_none() => err = Some("h1 worker panicked".to_string()),
            _ => {}
        }
    }
    let wall = start.elapsed();
    let metric = summarize(MetricContext { name: "h1_keepalive_get", protocol: "http/1.1", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        wake_tcp_listeners(addr, cfg.server_threads);
        let _ = srv.join();
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(metric)
}

fn h2_drain_one_response(st: &mut TcpStream, cli: &mut marbhttp_h2::H2Connection, rbuf: &mut Vec<u8>, in_flight: &mut HashMap<u32, (Instant, bool)>, samples: Option<&mut Vec<u64>>) -> Result<(), String> {
    loop {
        read_h2_frame(st, rbuf)?;
        let (ev, _) = cli.feed_frame(rbuf).map_err(|e| format!("h2 feed_frame: {e:?}"))?;
        match ev {
            H2Event::Response { stream_id, head, end_stream } => {
                if !(200..300).contains(&head.status) {
                    return Err(format!("h2 non-2xx status: {}", head.status));
                }
                if let Some(entry) = in_flight.get_mut(&stream_id) {
                    entry.1 = true;
                    if end_stream {
                        let (t0, _) = in_flight.remove(&stream_id).ok_or("h2 missing stream")?;
                        if let Some(out) = samples {
                            out.push(t0.elapsed().as_nanos() as u64);
                        }
                        return Ok(());
                    }
                }
            }
            H2Event::Data { stream_id, end_stream: true, .. } => {
                if let Some((t0, got_2xx)) = in_flight.remove(&stream_id) {
                    if !got_2xx {
                        return Err("h2 stream ended without 2xx response headers".into());
                    }
                    if let Some(out) = samples {
                        out.push(t0.elapsed().as_nanos() as u64);
                    }
                    return Ok(());
                }
            }
            _ => {}
        }
    }
}

fn run_h2c_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if cfg.isolate {
        let (child, addr) = spawn_isolated_server("h2c", cfg.server_threads)?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h2 bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_threads = cfg.server_threads;
        let srv = thread::spawn(move || serve_h2c_loop(listener, srv_threads, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let max_in_flight = cfg.h2_in_flight.clamp(1, 64);
    let gate = Arc::new(SyncGate::new(cfg.concurrency + 1));
    let mut handles = Vec::with_capacity(cfg.concurrency);
    for worker_idx in 0..cfg.concurrency {
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let (mut st, mut cli, mut wbuf, mut rbuf) = match h2_connect_and_handshake(addr) {
                Ok(v) => v,
                Err(e) => {
                    gate_w.abort();
                    return Err(e);
                }
            };
            let _ = st.set_nodelay(true);
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/")];
            let mut in_flight: HashMap<u32, (Instant, bool)> = HashMap::with_capacity(max_in_flight);

            // Warmup phase (unmeasured, respects h2_in_flight multiplexing)
            let mut warm_sent = 0usize;
            while warm_sent < cfg.warmup || !in_flight.is_empty() {
                wbuf.clear();
                while warm_sent < cfg.warmup && in_flight.len() < max_in_flight {
                    match cli.send_request(hdrs, true, &mut wbuf) {
                        Ok(sid) => {
                            in_flight.insert(sid, (Instant::now(), false));
                            warm_sent += 1;
                        }
                        Err(e) => {
                            gate_w.abort();
                            return Err(format!("h2 warmup send_request: {e:?}"));
                        }
                    }
                }
                if !wbuf.is_empty()
                    && let Err(e) = st.write_all(&wbuf)
                {
                    gate_w.abort();
                    return Err(e.to_string());
                }
                if !in_flight.is_empty()
                    && let Err(e) = h2_drain_one_response(&mut st, &mut cli, &mut rbuf, &mut in_flight, None)
                {
                    gate_w.abort();
                    return Err(e);
                }
            }

            if !gate_w.arrive() {
                return Err("h2 warmup aborted by sibling worker".into());
            }

            let mut samples = Vec::with_capacity(cfg.iters);
            let worker_start = Instant::now();
            let mut sent = 0usize;
            while sent < cfg.iters || !in_flight.is_empty() {
                wbuf.clear();
                while sent < cfg.iters && in_flight.len() < max_in_flight {
                    let t0 = paced_start(worker_start, worker_idx, sent, cfg.concurrency, cfg.target_rps);
                    let sid = cli.send_request(hdrs, true, &mut wbuf).map_err(|e| format!("h2 send_request: {e:?}"))?;
                    in_flight.insert(sid, (t0, false));
                    sent += 1;
                    if cfg.target_rps > 0 {
                        break;
                    }
                }
                if !wbuf.is_empty() {
                    st.write_all(&wbuf).map_err(|e| e.to_string())?;
                }
                if !in_flight.is_empty() {
                    h2_drain_one_response(&mut st, &mut cli, &mut rbuf, &mut in_flight, Some(&mut samples))?;
                }
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(cfg.iters * cfg.concurrency);
    let mut err: Option<String> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(s)) => all_samples.extend_from_slice(&s),
            Ok(Err(e)) if err.is_none() => err = Some(e),
            Err(_) if err.is_none() => err = Some("h2 worker panicked".to_string()),
            _ => {}
        }
    }
    let wall = start.elapsed();
    let metric = summarize(MetricContext { name: "h2c_multiplexed_get", protocol: "http/2", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        wake_tcp_listeners(addr, cfg.server_threads);
        let _ = srv.join();
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(metric)
}

struct H3UdpClientState {
    qenc: QpackEncoder,
    qdec: QpackDecoder,
    qsc: QpackScratch,
    hdr_buf: Vec<u8>,
    req_h3: Vec<u8>,
    req_pkt: Vec<u8>,
    rbuf: [u8; 4096],
}

impl H3UdpClientState {
    fn new() -> Self {
        Self {
            qenc: QpackEncoder::new(0, false),
            qdec: QpackDecoder::new(0, 0),
            qsc: QpackScratch::new(),
            hdr_buf: Vec::with_capacity(128),
            req_h3: Vec::with_capacity(160),
            req_pkt: Vec::with_capacity(192),
            rbuf: [0u8; 4096],
        }
    }

    fn roundtrip(&mut self, sock: &UdpSocket, pn: u8, sid: u64) -> Result<(), String> {
        self.hdr_buf.clear();
        self.qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"127.0.0.1"), (b":path", b"/")], &mut self.hdr_buf, None);
        self.req_h3.clear();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &self.hdr_buf }, &mut self.req_h3).map_err(|e| format!("h3 enc: {e:?}"))?;
        encode_quic_h3_datagram(pn, sid, &self.req_h3, &mut self.req_pkt)?;
        sock.send(&self.req_pkt).map_err(|e| e.to_string())?;
        let n = sock.recv(&mut self.rbuf).map_err(|e| e.to_string())?;
        let (resp_pn, _resp_sid, h3_resp) = decode_quic_h3_datagram(&self.rbuf[..n])?;
        if resp_pn != pn {
            return Err(format!("quic pn mismatch: expected {pn}, got {resp_pn}"));
        }
        let (frame, used) = marbhttp_h3::parse_h3_frame(h3_resp, 65_536).map_err(|e| format!("h3 dec hdr: {e:?}"))?;
        let H3Frame::Headers { encoded_field_section } = frame else {
            return Err("expected H3 HEADERS frame".into());
        };
        self.qdec.decode_field_section(encoded_field_section, &mut self.qsc, 65_536).map_err(|e| format!("qpack dec: {e:?}"))?;
        let status_2xx = self.qsc.iter().find(|(k, _)| *k == b":status").and_then(|(_, v)| std::str::from_utf8(v).ok()).and_then(|s| s.parse::<u16>().ok()).is_some_and(|code| (200..300).contains(&code));
        if !status_2xx {
            return Err("h3 response missing 2xx :status".into());
        }
        let (data_frame, _) = marbhttp_h3::parse_h3_frame(&h3_resp[used..], 65_536).map_err(|e| format!("h3 dec data: {e:?}"))?;
        if !matches!(data_frame, H3Frame::Data { .. }) {
            return Err("expected H3 DATA frame".into());
        }
        Ok(())
    }
}

fn run_h3_quic_udp_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if cfg.isolate {
        let (child, addr) = spawn_isolated_server("h3-quic-udp", cfg.server_threads)?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 udp bind: {e}"))?;
        let addr = srv_sock.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_threads = cfg.server_threads;
        let srv = thread::spawn(move || serve_h3_quic_udp_loop(srv_sock, srv_threads, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let gate = Arc::new(SyncGate::new(cfg.concurrency + 1));
    let mut handles = Vec::with_capacity(cfg.concurrency);
    for worker_idx in 0..cfg.concurrency {
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let sock = match UdpSocket::bind("127.0.0.1:0") {
                Ok(s) => s,
                Err(e) => {
                    gate_w.abort();
                    return Err(format!("h3 client bind: {e}"));
                }
            };
            if let Err(e) = sock.connect(addr) {
                gate_w.abort();
                return Err(e.to_string());
            }
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut state = H3UdpClientState::new();
            for w in 0..cfg.warmup {
                let pn = (w & 0xff) as u8;
                if let Err(e) = state.roundtrip(&sock, pn, (w as u64) * 4) {
                    gate_w.abort();
                    return Err(e);
                }
            }
            if !gate_w.arrive() {
                return Err("h3 warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(cfg.iters);
            let worker_start = Instant::now();
            for i in 0..cfg.iters {
                let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
                let pn = ((cfg.warmup + i) & 0xff) as u8;
                state.roundtrip(&sock, pn, ((cfg.warmup + i) as u64) * 4)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(cfg.iters * cfg.concurrency);
    let mut err: Option<String> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(s)) => all_samples.extend_from_slice(&s),
            Ok(Err(e)) if err.is_none() => err = Some(e),
            Err(_) if err.is_none() => err = Some("h3 worker panicked".to_string()),
            _ => {}
        }
    }
    let wall = start.elapsed();
    let metric = summarize(MetricContext { name: "h3_udp_frame_roundtrip", protocol: "quic-h3-frame", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(metric)
}

#[derive(Clone, Copy)]
struct LoadOpts {
    iters: usize,
    warmup: usize,
    concurrency: usize,
    target_rps: usize,
    server_pid: Option<u32>,
    isolation: &'static str,
}

fn run_httpbin_case(addr: SocketAddr, name: &'static str, req: &'static [u8], opts: LoadOpts) -> Result<BenchMetric, String> {
    let gate = Arc::new(SyncGate::new(opts.concurrency + 1));
    let mut handles = Vec::with_capacity(opts.concurrency);
    for worker_idx in 0..opts.concurrency {
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = match TcpStream::connect(addr) {
                Ok(s) => s,
                Err(e) => {
                    gate_w.abort();
                    return Err(format!("httpbin connect: {e}"));
                }
            };
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(8192);
            for _ in 0..opts.warmup {
                if let Err(e) = st.write_all(req).map_err(|e| e.to_string()).and_then(|()| read_http1_response(&mut st, &mut rbuf)) {
                    gate_w.abort();
                    return Err(e);
                }
            }
            if !gate_w.arrive() {
                return Err("httpbin warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(opts.iters);
            let worker_start = Instant::now();
            for i in 0..opts.iters {
                let t0 = paced_start(worker_start, worker_idx, i, opts.concurrency, opts.target_rps);
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(opts.iters * opts.concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "httpbin worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    Ok(summarize(MetricContext { name, protocol: "httpbin_mh", load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid }, all_samples, wall))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CorpusRequest {
    family: String,
    raw: Vec<u8>,
    is_head: bool,
}

fn is_valid_http_method(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
}

fn load_rattle_corpus_requests(corpus_path: &Path, limit: usize) -> Vec<CorpusRequest> {
    let Ok(raw) = std::fs::read_to_string(corpus_path) else {
        return Vec::new();
    };
    let mut family_index: HashMap<String, usize> = HashMap::new();
    let mut buckets: Vec<Vec<CorpusRequest>> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(JVal::Obj(fields)) = parse_json_value(trimmed) else {
            continue;
        };
        let get_str = |k: &str| fields.iter().find(|(fk, _)| fk == k).and_then(|(_, v)| v.as_str());
        let family = get_str("family").unwrap_or("unknown").to_string();
        let method = get_str("method").unwrap_or("GET");
        let path = get_str("path").unwrap_or("/get");
        let body = get_str("body").unwrap_or("");
        if !is_valid_http_method(method) || !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
            continue;
        }
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let mut has_host = false;
        if let Some(hdrs) = fields.iter().find(|(fk, _)| fk == "headers").and_then(|(_, v)| v.as_arr()) {
            for entry in hdrs {
                let Some(pair) = entry.as_arr() else { continue };
                if pair.len() != 2 {
                    continue;
                }
                let (Some(name), Some(val)) = (pair[0].as_str(), pair[1].as_str()) else { continue };
                if name.is_empty() || name.contains('\r') || name.contains('\n') || val.contains('\r') || val.contains('\n') {
                    continue;
                }
                if name.eq_ignore_ascii_case("connection") {
                    continue;
                }
                if !body.is_empty() && name.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                if name.eq_ignore_ascii_case("host") {
                    has_host = true;
                }
                let _ = write!(req, "{name}: {val}\r\n");
            }
        }
        if !has_host {
            req.push_str("Host: 127.0.0.1\r\n");
        }
        req.push_str("Connection: keep-alive\r\n");
        if !body.is_empty() {
            let _ = write!(req, "Content-Length: {}\r\n", body.len());
        }
        req.push_str("\r\n");
        req.push_str(body);
        let item = CorpusRequest { family: family.clone(), raw: req.into_bytes(), is_head: method == "HEAD" };
        if let Some(&idx) = family_index.get(&family) {
            buckets[idx].push(item);
        } else {
            let idx = buckets.len();
            family_index.insert(family, idx);
            buckets.push(vec![item]);
        }
    }
    let total: usize = buckets.iter().map(Vec::len).sum();
    let cap = if limit == 0 { total } else { limit.min(total) };
    let mut out = Vec::with_capacity(cap);
    let mut round = 0usize;
    while out.len() < cap {
        let mut added = false;
        for bucket in &buckets {
            if let Some(item) = bucket.get(round) {
                out.push(item.clone());
                added = true;
                if out.len() >= cap {
                    break;
                }
            }
        }
        if !added {
            break;
        }
        round += 1;
    }
    out
}

fn connect_rattle_stream(addr: SocketAddr) -> Result<TcpStream, String> {
    let st = TcpStream::connect(addr).map_err(|e| format!("rattle connect: {e}"))?;
    let _ = st.set_nodelay(true);
    let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
    Ok(st)
}

fn run_rattle_corpus_case(addr: SocketAddr, opts: LoadOpts) -> Result<BenchMetric, String> {
    let corpus_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus.jsonl");
    let mut reqs = load_rattle_corpus_requests(&corpus_path, usize::MAX);
    if reqs.is_empty() {
        reqs.push(CorpusRequest { family: "get".to_string(), raw: b"GET /get?rattle=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".to_vec(), is_head: false });
    }
    let reqs = Arc::new(reqs);
    let gate = Arc::new(SyncGate::new(opts.concurrency + 1));
    let mut handles = Vec::with_capacity(opts.concurrency);
    for worker_id in 0..opts.concurrency {
        let reqs_w = Arc::clone(&reqs);
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = match connect_rattle_stream(addr) {
                Ok(s) => s,
                Err(e) => {
                    gate_w.abort();
                    return Err(e);
                }
            };
            let mut rbuf = Vec::with_capacity(8192);
            for w in 0..opts.warmup {
                let req = &reqs_w[(worker_id + w) % reqs_w.len()];
                match st.write_all(&req.raw).map_err(|e| e.to_string()).and_then(|()| read_http1_response_from(&mut st, &mut rbuf, req.is_head, false, None)) {
                    Ok((_, conn_close)) => {
                        if conn_close {
                            st = match connect_rattle_stream(addr) {
                                Ok(s) => s,
                                Err(e) => {
                                    gate_w.abort();
                                    return Err(e);
                                }
                            };
                        }
                    }
                    Err(e) => {
                        gate_w.abort();
                        return Err(format!("rattle warmup ({}): {e}", req.family));
                    }
                }
            }
            if !gate_w.arrive() {
                return Err("rattle warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(opts.iters);
            let worker_start = Instant::now();
            for i in 0..opts.iters {
                let req = &reqs_w[(worker_id + i) % reqs_w.len()];
                let t0 = paced_start(worker_start, worker_id, i, opts.concurrency, opts.target_rps);
                st.write_all(&req.raw).map_err(|e| e.to_string())?;
                let (_, conn_close) = read_http1_response_from(&mut st, &mut rbuf, req.is_head, false, None).map_err(|e| format!("rattle ({}): {e}", req.family))?;
                samples.push(t0.elapsed().as_nanos() as u64);
                if conn_close {
                    st = connect_rattle_stream(addr)?;
                }
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(opts.iters * opts.concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "rattle worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    Ok(summarize(
        MetricContext { name: "rattle_corpus_httpbin", protocol: "httpbin_mh", load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid },
        all_samples,
        wall,
    ))
}

fn run_all(cfg: RunCfg, rattle_corpus: bool) -> Result<Vec<BenchMetric>, String> {
    let mut metrics = Vec::with_capacity(8);
    metrics.push(run_h1_keepalive_bench(cfg)?);
    metrics.push(run_h2c_bench(cfg)?);
    metrics.push(run_h3_quic_udp_bench(cfg)?);

    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if cfg.isolate {
        let (child, addr) = spawn_isolated_server("httpbin", cfg.server_threads)?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("httpbin bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_threads = cfg.server_threads;
        let srv = thread::spawn(move || serve_httpbin_loop(listener, srv_threads, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let load_opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid, isolation };
    let httpbin_res = (|| -> Result<(), String> {
        metrics.push(run_httpbin_case(addr, "httpbin_mh_get", b"GET /get?bench=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        metrics.push(run_httpbin_case(
            addr,
            "httpbin_mh_post",
            b"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\n{\"bench\":\"e2e_ok\"}",
            load_opts,
        )?);
        metrics.push(run_httpbin_case(addr, "httpbin_mh_gzip", b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        metrics.push(run_httpbin_case(addr, "httpbin_mh_bytes_4k", b"GET /bytes/4096 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        if rattle_corpus {
            metrics.push(run_rattle_corpus_case(addr, load_opts)?);
        }
        Ok(())
    })();

    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        wake_tcp_listeners(addr, cfg.server_threads);
        let _ = srv.join();
    }
    httpbin_res?;
    Ok(metrics)
}

fn format_json(cli: &E2eCli, metrics: &[BenchMetric]) -> String {
    let mut out = String::with_capacity(1536);
    let _ = write!(
        out,
        "{{\"schema_version\":1,\"iters\":{},\"warmup\":{},\"concurrency\":{},\"h2_in_flight\":{},\"server_threads\":{},\"target_rps\":{},\"rss_kib\":{},\"pss_kib\":{},\"benchmarks\":[",
        cli.iters,
        cli.warmup,
        cli.concurrency,
        cli.h2_in_flight,
        cli.server_threads,
        cli.target_rps,
        read_rss_kib(),
        read_pss_kib()
    );
    for (i, m) in metrics.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"protocol\":\"{}\",\"load_mode\":\"{}\",\"isolation\":\"{}\",\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{},\"server_rss_kib\":{},\"server_pss_kib\":{},\"client_rss_kib\":{},\"client_pss_kib\":{}}}",
            m.name,
            m.protocol,
            m.load_mode,
            m.isolation,
            m.requests,
            m.elapsed_ms,
            m.rps,
            m.p50_us,
            m.p95_us,
            m.p99_us,
            m.p999_us,
            m.max_us,
            m.rss_kib,
            m.pss_kib,
            m.server_rss_kib,
            m.server_pss_kib,
            m.client_rss_kib,
            m.client_pss_kib
        );
    }
    out.push_str("]}");
    out
}

fn format_table(metrics: &[BenchMetric]) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "{:<24} {:<14} {:<11} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "benchmark", "protocol", "mode", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "srv_rss", "srv_pss", "cli_rss"
    );
    for m in metrics {
        let _ = writeln!(
            out,
            "{:<24} {:<14} {:<11} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9} {:>9} {:>9}",
            m.name, m.protocol, m.load_mode, m.requests, m.rps, m.p50_us, m.p95_us, m.p99_us, m.p999_us, m.max_us, m.server_rss_kib, m.server_pss_kib, m.client_rss_kib
        );
    }
    out
}

fn main() -> ExitCode {
    let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        println!(
            "Usage: e2e_bench [OPTIONS]\n\nOptions:\n  --iters <N>           Requests per worker (default: 200; 32 with --self-test).\n  --warmup <N>          Unmeasured warmup requests per worker before timing (default: 32; 4 with --self-test).\n  --concurrency <N>     Concurrent client workers (default: 4; 2 with --self-test).\n  --h2-in-flight <N>    Max concurrent multiplexed HTTP/2 streams per worker (default: 8; 4 with --self-test).\n  --server-threads <N>  Multi-threaded server listener/worker threads (default: 2).\n  --target-rps <N>      Enable open-loop pacing at target RPS (measures queueing latency).\n  --rattle-corpus       Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh.\n  --self-test           Fast deterministic smoke run verifying all E2E loops.\n  --json                Emit machine-readable JSON report to stdout.\n  --serve <MODE>        Internal isolated server subprocess mode (h1|h2c|h3-quic-udp|httpbin).\n  -h, --help            Print this help message and exit."
        );
        return ExitCode::SUCCESS;
    }
    if let Some(mode) = cli.serve.as_deref() {
        return run_serve_mode(mode, cli.server_threads);
    }
    let cfg = RunCfg { iters: cli.iters, warmup: cli.warmup, concurrency: cli.concurrency, h2_in_flight: cli.h2_in_flight, server_threads: cli.server_threads, target_rps: cli.target_rps, isolate: true };
    match run_all(cfg, cli.rattle_corpus) {
        Ok(metrics) => {
            if cli.json {
                println!("{}", format_json(&cli, &metrics));
            } else {
                print!("{}", format_table(&metrics));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("e2e_bench error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2e_cli_parsing_and_percentiles() {
        assert_eq!(parse_cli::<[&str; 0], _>([]).unwrap(), E2eCli::default());
        assert_eq!(
            parse_cli(["--self-test", "--json", "--rattle-corpus"]).unwrap(),
            E2eCli { help: false, json: true, self_test: true, rattle_corpus: true, iters: 32, warmup: 4, concurrency: 2, h2_in_flight: 4, server_threads: 2, target_rps: 0, serve: None }
        );
        assert_eq!(
            parse_cli(["--iters", "50", "--warmup", "0", "--concurrency=3", "--h2-in-flight=16", "--server-threads", "4", "--target-rps", "500"]).unwrap(),
            E2eCli { help: false, json: false, self_test: false, rattle_corpus: false, iters: 50, warmup: 0, concurrency: 3, h2_in_flight: 16, server_threads: 4, target_rps: 500, serve: None }
        );
        assert!(parse_cli(["--iters", "0"]).is_err());
        assert!(parse_cli(["--concurrency", "0"]).is_err());
        assert!(parse_cli(["--h2-in-flight", "0"]).is_err());
        assert!(parse_cli(["--server-threads", "0"]).is_err());
        assert!(parse_cli(["--target-rps", "0"]).is_err());
        assert!(parse_cli(["--unknown"]).is_err());
        assert!((percentile_us(&[1000, 2000, 3000, 4000, 10_000], 0.50) - 3.0).abs() < 1e-6);
    }

    #[test]
    fn e2e_http_status_and_quic_framing_validation() {
        assert_eq!(validate_http1_status_2xx("HTTP/1.1 200 OK\r\n\r\n"), Ok(200));
        assert_eq!(validate_http1_status_2xx("HTTP/1.1 204 No Content\r\n\r\n"), Ok(204));
        assert!(validate_http1_status_2xx("HTTP/1.1 404 Not Found\r\n\r\n").is_err());
        assert!(validate_http1_status_2xx("HTTP/1.1 500 Internal Server Error\r\n\r\n").is_err());
        assert!(validate_http1_status_2xx("GARBAGE 200 OK\r\n\r\n").is_err());
        let mut pkt = Vec::new();
        encode_quic_h3_datagram(7, 12, b"\x00\x02ok", &mut pkt).expect("quic pkt enc");
        let (pn, sid, payload) = decode_quic_h3_datagram(&pkt).expect("quic pkt dec");
        assert_eq!((pn, sid, payload), (7, 12, b"\x00\x02ok".as_slice()));
    }

    #[test]
    fn e2e_self_test_emits_valid_json() {
        let cli = parse_cli(["--self-test", "--json", "--rattle-corpus", "--iters", "8", "--warmup", "4", "--concurrency", "2", "--h2-in-flight", "4", "--server-threads", "2"]).unwrap();
        let cfg = RunCfg { iters: cli.iters, warmup: cli.warmup, concurrency: cli.concurrency, h2_in_flight: cli.h2_in_flight, server_threads: cli.server_threads, target_rps: cli.target_rps, isolate: false };
        let metrics = run_all(cfg, cli.rattle_corpus).expect("e2e self-test should pass");
        assert_eq!(metrics.len(), 8);
        assert!(metrics.iter().any(|m| m.name == "h3_udp_frame_roundtrip" && m.protocol == "quic-h3-frame"));
        assert!(!metrics.iter().any(|m| m.protocol == "http/3"));
        for m in &metrics {
            assert_eq!(m.requests, 16);
            assert!(m.rps > 0.0, "expected positive rps for {}", m.name);
            assert!(m.max_us >= m.p999_us && m.p999_us >= m.p99_us);
        }
        let json = format_json(&cli, &metrics);
        let parsed = parse_json_value(&json).expect("valid JSON");
        let JVal::Obj(root) = parsed else { panic!("expected JSON object") };
        assert!(root.iter().any(|(k, _)| k == "pss_kib"));
        assert!(root.iter().any(|(k, _)| k == "warmup"));
        assert!(root.iter().any(|(k, _)| k == "h2_in_flight"));
        assert!(root.iter().any(|(k, _)| k == "server_threads"));
        let benches = root.iter().find(|(k, _)| k == "benchmarks").map(|(_, v)| v);
        assert!(matches!(benches, Some(JVal::Arr(arr)) if arr.len() == 8));
        let table = format_table(&metrics);
        assert!(table.contains("srv_pss"), "table output must include srv_pss column: {table}");
    }

    #[test]
    fn rattle_corpus_loads_all_46_families_and_preserves_headers() {
        use std::collections::HashSet;
        let corpus_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus.jsonl");
        let reqs = load_rattle_corpus_requests(&corpus_path, usize::MAX);
        assert_eq!(reqs.len(), 505, "expected all 505 corpus entries");
        let first_46_families: HashSet<&str> = reqs.iter().take(46).map(|r| r.family.as_str()).collect();
        assert_eq!(first_46_families.len(), 46, "first 46 stratified requests must cover all 46 families");

        // Verify real corpus headers are preserved instead of dropped
        let first_get = std::str::from_utf8(&reqs[0].raw).expect("utf8 req");
        assert!(first_get.contains("Host: httpbin.test\r\n"), "missing corpus Host header: {first_get}");
        assert!(first_get.contains("User-Agent: judge/1.0\r\n"), "missing corpus User-Agent header: {first_get}");
        assert!(first_get.contains("X-Forwarded-For: 203.0.113.9\r\n"), "missing corpus X-Forwarded-For header: {first_get}");
        assert!(first_get.contains("Connection: keep-alive\r\n"), "missing keep-alive header: {first_get}");

        // Verify POST body preserves real Content-Type rather than forcing text/plain
        let post_req = reqs.iter().find(|r| r.family == "post").expect("post family");
        let post_str = std::str::from_utf8(&post_req.raw).expect("utf8 post");
        assert!(post_str.contains("Content-Type: "), "missing corpus Content-Type: {post_str}");
        assert!(post_str.contains("Content-Length: "), "missing Content-Length: {post_str}");
        assert!(reqs.iter().any(|r| r.family == "head" && r.is_head), "HEAD family must set is_head=true");
    }

    #[test]
    fn http1_response_decodes_chunked_and_head_and_rejects_malformed_chunks() {
        let mut buf = Vec::new();
        let mut body = Vec::new();

        // Multi-chunk with chunk extension and trailer headers
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&wire[..]);
        let (status, close) = read_http1_response_from(&mut cursor, &mut buf, false, true, Some(&mut body)).expect("chunked decode");
        assert_eq!(status, 200);
        assert!(!close);
        assert_eq!(body, b"hello world");

        // HEAD response with Content-Length must not read body bytes
        let head_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&head_wire[..]);
        let (status, _) = read_http1_response_from(&mut cursor, &mut buf, true, true, Some(&mut body)).expect("head decode");
        assert_eq!(status, 200);
        assert!(body.is_empty());

        // Non-2xx accepted when require_2xx=false (e.g. corpus 302/404/405), rejected when true
        let redirect_wire = b"HTTP/1.1 302 Found\r\nLocation: /get\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&redirect_wire[..]);
        let (status, close) = read_http1_response_from(&mut cursor, &mut buf, false, false, Some(&mut body)).expect("302 corpus decode");
        assert_eq!(status, 302);
        assert!(close);
        let mut cursor = std::io::Cursor::new(&redirect_wire[..]);
        assert!(read_http1_response_from(&mut cursor, &mut buf, false, true, None).is_err());

        // Malformed chunk missing CRLF after payload must error
        let bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcdXX0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&bad_chunk[..]);
        assert!(read_http1_response_from(&mut cursor, &mut buf, false, true, None).is_err());
    }
}
