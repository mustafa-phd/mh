use bench::httpbin_mh::serve_listener;
use bench::loopback::{h2_connect_and_handshake, read_h2_frame, serve_h2_conn};
use bench::{die_arg, parse_flags, parse_json_value, parse_usize_flag, percentile_us, read_pss_kib, read_rss_kib, take_flag_val, JVal};
use marbhttp_h2::H2Event;
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint_into, parse_quic_packet_header, H3Config, H3Connection, H3Event, H3Frame, QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader,
};
use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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
    concurrency: usize,
    target_rps: usize,
    serve: Option<String>,
}

impl Default for E2eCli {
    fn default() -> Self {
        Self { help: false, json: false, self_test: false, rattle_corpus: false, iters: 200, concurrency: 4, target_rps: 0, serve: None }
    }
}

fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<E2eCli, String> {
    let mut cli = E2eCli::default();
    let mut iters_set = false;
    let mut conc_set = false;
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
        "--concurrency" => {
            cli.concurrency = parse_usize_flag(a, i, fl, inl, 1)?;
            conc_set = true;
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
        if !conc_set {
            cli.concurrency = 2;
        }
    }
    Ok(cli)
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

fn read_proc_rss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Some(p) = pid {
            if let Ok(status) = std::fs::read_to_string(format!("/proc/{p}/status")) {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("VmRSS:")
                        && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
                    {
                        return kib;
                    }
                }
            }
            0
        } else {
            read_rss_kib()
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        read_rss_kib()
    }
}

fn read_proc_pss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Some(p) = pid {
            if let Ok(rollup) = std::fs::read_to_string(format!("/proc/{p}/smaps_rollup")) {
                for line in rollup.lines() {
                    if let Some(rest) = line.strip_prefix("Pss:")
                        && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
                    {
                        return kib;
                    }
                }
            }
            if let Ok(smaps) = std::fs::read_to_string(format!("/proc/{p}/smaps")) {
                let mut sum = 0u64;
                for line in smaps.lines() {
                    if let Some(rest) = line.strip_prefix("Pss:")
                        && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
                    {
                        sum = sum.saturating_add(kib);
                    }
                }
                if sum > 0 {
                    return sum;
                }
            }
            0
        } else {
            read_pss_kib()
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        read_pss_kib()
    }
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

fn validate_http1_status_2xx(head_str: &str) -> Result<u16, String> {
    let first = head_str.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let ver = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(format!("invalid HTTP version in status line: {first}"));
    }
    let code = code_str.parse::<u16>().map_err(|_| format!("invalid status code in line: {first}"))?;
    if !(200..300).contains(&code) {
        return Err(format!("non-2xx HTTP status {code}: {first}"));
    }
    Ok(code)
}

fn read_http1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), String> {
    buf.clear();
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
    let _status = validate_http1_status_2xx(head_str)?;
    let mut content_len = 0usize;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().map_err(|_| "bad content-length")?;
        }
    }
    let total = head_end + content_len;
    while buf.len() < total {
        let n = stream.read(&mut tmp).map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading response body".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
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

fn spawn_isolated_server(mode: &str) -> Result<(Child, SocketAddr), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(exe).arg("--serve").arg(mode).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().map_err(|e| format!("spawn --serve {mode}: {e}"))?;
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

fn serve_h1_loop(listener: TcpListener, stop: Option<Arc<AtomicBool>>) {
    let mut workers = Vec::new();
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let Ok((mut st, _)) = listener.accept() else { break };
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
            break;
        }
        let _ = st.set_nodelay(true);
        let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
        workers.push(thread::spawn(move || {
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
        }));
    }
    for w in workers {
        let _ = w.join();
    }
}

fn serve_h2c_loop(listener: TcpListener, stop: Option<Arc<AtomicBool>>) {
    let mut workers = Vec::new();
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let Ok((st, _)) = listener.accept() else { break };
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
            break;
        }
        let _ = st.set_nodelay(true);
        workers.push(thread::spawn(move || serve_h2_conn(st, b"ok-h2", b"e2e")));
    }
    for w in workers {
        let _ = w.join();
    }
}

fn serve_h3_quic_udp_loop(srv_sock: UdpSocket, stop: Option<Arc<AtomicBool>>) {
    let _ = srv_sock.set_read_timeout(Some(Duration::from_millis(200)));
    let mut rbuf = [0u8; 4096];
    let mut resp_hdr = Vec::with_capacity(64);
    let mut resp_h3 = Vec::with_capacity(128);
    let mut resp_pkt = Vec::with_capacity(160);
    let mut qenc = QpackEncoder::new(0, false);
    let mut h3_srv = H3Connection::new_established(H3Config::new());
    let mut next_stream_id = 0u64;
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let Ok((n, peer)) = srv_sock.recv_from(&mut rbuf) else { continue };
        let Ok((pn, _client_sid, h3_payload)) = decode_quic_h3_datagram(&rbuf[..n]) else { continue };
        let sid = next_stream_id;
        next_stream_id += 4;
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

fn run_serve_mode(mode: &str) -> ExitCode {
    match mode {
        "h1" => {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
            serve_h1_loop(listener, None);
            ExitCode::SUCCESS
        }
        "h2c" => {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
            serve_h2c_loop(listener, None);
            ExitCode::SUCCESS
        }
        "h3-quic-udp" => {
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = sock.local_addr() else { return ExitCode::FAILURE };
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
            serve_h3_quic_udp_loop(sock, None);
            ExitCode::SUCCESS
        }
        "httpbin" => {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
            let _ = serve_listener(listener, None);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown --serve mode: {other}");
            ExitCode::FAILURE
        }
    }
}

fn run_h1_keepalive_bench(iters: usize, concurrency: usize, target_rps: usize, isolate: bool) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if isolate {
        let (child, addr) = spawn_isolated_server("h1")?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h1 bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || serve_h1_loop(listener, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for worker_idx in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("h1 connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
            let mut rbuf = Vec::with_capacity(256);
            let mut samples = Vec::with_capacity(iters);
            let worker_start = Instant::now();
            for i in 0..iters {
                let t0 = paced_start(worker_start, worker_idx, i, concurrency, target_rps);
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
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
    let metric = summarize(MetricContext { name: "h1_keepalive_get", protocol: "http/1.1", load_mode: if target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        let _ = srv.join();
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(metric)
}

fn run_h2c_bench(iters: usize, concurrency: usize, target_rps: usize, isolate: bool) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if isolate {
        let (child, addr) = spawn_isolated_server("h2c")?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h2 bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || serve_h2c_loop(listener, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for worker_idx in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let (mut st, mut cli, mut wbuf, mut rbuf) = h2_connect_and_handshake(addr)?;
            let _ = st.set_nodelay(true);
            let mut samples = Vec::with_capacity(iters);
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/")];
            let worker_start = Instant::now();
            for i in 0..iters {
                let t0 = paced_start(worker_start, worker_idx, i, concurrency, target_rps);
                wbuf.clear();
                let sid = cli.send_request(hdrs, true, &mut wbuf).map_err(|e| format!("h2 send_request: {e:?}"))?;
                st.write_all(&wbuf).map_err(|e| e.to_string())?;
                let mut got_status_2xx = false;
                let mut got_end = false;
                while !got_end {
                    read_h2_frame(&mut st, &mut rbuf)?;
                    let (ev, _) = cli.feed_frame(&rbuf).map_err(|e| format!("h2 feed_frame: {e:?}"))?;
                    match ev {
                        H2Event::Response { stream_id, head, end_stream } if stream_id == sid => {
                            if !(200..300).contains(&head.status) {
                                return Err(format!("h2 non-2xx status: {}", head.status));
                            }
                            got_status_2xx = true;
                            if end_stream {
                                got_end = true;
                            }
                        }
                        H2Event::Data { stream_id, end_stream, .. } if stream_id == sid && end_stream => got_end = true,
                        _ => {}
                    }
                }
                if !got_status_2xx {
                    return Err("h2 stream ended without 2xx response headers".into());
                }
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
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
    let metric = summarize(MetricContext { name: "h2c_multiplexed_get", protocol: "http/2", load_mode: if target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
    if let Some(mut c) = child_guard {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some((stop, srv)) = inproc_guard {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        let _ = srv.join();
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(metric)
}

fn run_h3_quic_udp_bench(iters: usize, concurrency: usize, target_rps: usize, isolate: bool) -> Result<BenchMetric, String> {
    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if isolate {
        let (child, addr) = spawn_isolated_server("h3-quic-udp")?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 udp bind: {e}"))?;
        let addr = srv_sock.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || serve_h3_quic_udp_loop(srv_sock, Some(srv_stop)));
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for worker_idx in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 client bind: {e}"))?;
            sock.connect(addr).map_err(|e| e.to_string())?;
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut qenc = QpackEncoder::new(0, false);
            let mut qdec = QpackDecoder::new(0, 0);
            let mut qsc = QpackScratch::new();
            let mut hdr_buf = Vec::with_capacity(128);
            let mut req_h3 = Vec::with_capacity(160);
            let mut req_pkt = Vec::with_capacity(192);
            let mut rbuf = [0u8; 4096];
            let mut samples = Vec::with_capacity(iters);
            let worker_start = Instant::now();
            for i in 0..iters {
                let t0 = paced_start(worker_start, worker_idx, i, concurrency, target_rps);
                let pn = (i & 0xff) as u8;
                hdr_buf.clear();
                qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"127.0.0.1"), (b":path", b"/")], &mut hdr_buf, None);
                req_h3.clear();
                encode_h3_frame(&H3Frame::Headers { encoded_field_section: &hdr_buf }, &mut req_h3).map_err(|e| format!("h3 enc: {e:?}"))?;
                encode_quic_h3_datagram(pn, (i as u64) * 4, &req_h3, &mut req_pkt)?;
                sock.send(&req_pkt).map_err(|e| e.to_string())?;
                let n = sock.recv(&mut rbuf).map_err(|e| e.to_string())?;
                let (resp_pn, _resp_sid, h3_resp) = decode_quic_h3_datagram(&rbuf[..n])?;
                if resp_pn != pn {
                    return Err(format!("quic pn mismatch: expected {pn}, got {resp_pn}"));
                }
                let (frame, used) = marbhttp_h3::parse_h3_frame(h3_resp, 65_536).map_err(|e| format!("h3 dec hdr: {e:?}"))?;
                let H3Frame::Headers { encoded_field_section } = frame else {
                    return Err("expected H3 HEADERS frame".into());
                };
                qdec.decode_field_section(encoded_field_section, &mut qsc, 65_536).map_err(|e| format!("qpack dec: {e:?}"))?;
                let status_2xx = qsc.iter().find(|(k, _)| *k == b":status").and_then(|(_, v)| std::str::from_utf8(v).ok()).and_then(|s| s.parse::<u16>().ok()).is_some_and(|code| (200..300).contains(&code));
                if !status_2xx {
                    return Err("h3 response missing 2xx :status".into());
                }
                let (data_frame, _) = marbhttp_h3::parse_h3_frame(&h3_resp[used..], 65_536).map_err(|e| format!("h3 dec data: {e:?}"))?;
                if !matches!(data_frame, H3Frame::Data { .. }) {
                    return Err("expected H3 DATA frame".into());
                }
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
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
    let metric = summarize(MetricContext { name: "h3_udp_frame_roundtrip", protocol: "quic-h3-frame", load_mode: if target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation, server_pid }, all_samples, wall);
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
    concurrency: usize,
    target_rps: usize,
    server_pid: Option<u32>,
    isolation: &'static str,
}

fn run_httpbin_case(addr: SocketAddr, name: &'static str, req: &'static [u8], opts: LoadOpts) -> Result<BenchMetric, String> {
    let start = Instant::now();
    let mut handles = Vec::with_capacity(opts.concurrency);
    for worker_idx in 0..opts.concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("httpbin connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(8192);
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
    let mut all_samples = Vec::with_capacity(opts.iters * opts.concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "httpbin worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    Ok(summarize(MetricContext { name, protocol: "httpbin_mh", load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid }, all_samples, wall))
}

fn load_rattle_corpus_requests(corpus_path: &Path, limit: usize) -> Vec<Vec<u8>> {
    let Ok(raw) = std::fs::read_to_string(corpus_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        if out.len() >= limit {
            break;
        }
        let Ok(JVal::Obj(fields)) = parse_json_value(line) else {
            continue;
        };
        let get_str = |k: &str| fields.iter().find(|(fk, _)| fk == k).and_then(|(_, v)| v.as_str());
        let method = get_str("method").unwrap_or("GET");
        let path = get_str("path").unwrap_or("/get");
        let body = get_str("body").unwrap_or("");
        if !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "PATCH") || !path.starts_with('/') {
            continue;
        }
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n");
        if !body.is_empty() {
            let _ = write!(req, "Content-Length: {}\r\nContent-Type: text/plain\r\n", body.len());
        }
        req.push_str("\r\n");
        req.push_str(body);
        out.push(req.into_bytes());
    }
    out
}

fn run_rattle_corpus_case(addr: SocketAddr, opts: LoadOpts) -> Result<BenchMetric, String> {
    let corpus_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus.jsonl");
    let mut reqs = load_rattle_corpus_requests(&corpus_path, 32);
    if reqs.is_empty() {
        reqs.push(b"GET /get?rattle=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".to_vec());
    }
    let reqs = Arc::new(reqs);
    let start = Instant::now();
    let mut handles = Vec::with_capacity(opts.concurrency);
    for worker_id in 0..opts.concurrency {
        let reqs_w = Arc::clone(&reqs);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("rattle connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(8192);
            let mut samples = Vec::with_capacity(opts.iters);
            let worker_start = Instant::now();
            for i in 0..opts.iters {
                let req = &reqs_w[(worker_id + i) % reqs_w.len()];
                let t0 = paced_start(worker_start, worker_id, i, opts.concurrency, opts.target_rps);
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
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

fn run_all(iters: usize, concurrency: usize, rattle_corpus: bool, target_rps: usize, isolate: bool) -> Result<Vec<BenchMetric>, String> {
    let mut metrics = Vec::with_capacity(8);
    metrics.push(run_h1_keepalive_bench(iters, concurrency, target_rps, isolate)?);
    metrics.push(run_h2c_bench(iters, concurrency, target_rps, isolate)?);
    metrics.push(run_h3_quic_udp_bench(iters, concurrency, target_rps, isolate)?);

    let mut child_guard: Option<Child> = None;
    let mut inproc_guard: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)> = None;
    let (addr, server_pid, isolation) = if isolate {
        let (child, addr) = spawn_isolated_server("httpbin")?;
        let pid = child.id();
        child_guard = Some(child);
        (addr, Some(pid), "subprocess")
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("httpbin bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            let _ = serve_listener(listener, Some(srv_stop));
        });
        inproc_guard = Some((stop, srv));
        (addr, None, "in-process")
    };

    let load_opts = LoadOpts { iters, concurrency, target_rps, server_pid, isolation };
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
        let _ = TcpStream::connect(addr);
        let _ = srv.join();
    }
    httpbin_res?;
    Ok(metrics)
}

fn format_json(cli: &E2eCli, metrics: &[BenchMetric]) -> String {
    let mut out = String::with_capacity(1536);
    let _ =
        write!(out, "{{\"schema_version\":1,\"iters\":{},\"concurrency\":{},\"target_rps\":{},\"rss_kib\":{},\"pss_kib\":{},\"benchmarks\":[", cli.iters, cli.concurrency, cli.target_rps, read_rss_kib(), read_pss_kib());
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

fn main() -> ExitCode {
    let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        println!(
            "Usage: e2e_bench [OPTIONS]\n\nOptions:\n  --iters <N>         Requests per worker (default: 200; 32 with --self-test).\n  --concurrency <N>   Concurrent client workers (default: 4; 2 with --self-test).\n  --target-rps <N>    Enable open-loop pacing at target RPS (measures queueing latency).\n  --rattle-corpus     Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh.\n  --self-test         Fast deterministic smoke run verifying all E2E loops.\n  --json              Emit machine-readable JSON report to stdout.\n  --serve <MODE>      Internal isolated server subprocess mode (h1|h2c|h3-quic-udp|httpbin).\n  -h, --help          Print this help message and exit."
        );
        return ExitCode::SUCCESS;
    }
    if let Some(mode) = cli.serve.as_deref() {
        return run_serve_mode(mode);
    }
    match run_all(cli.iters, cli.concurrency, cli.rattle_corpus, cli.target_rps, true) {
        Ok(metrics) => {
            if cli.json {
                println!("{}", format_json(&cli, &metrics));
            } else {
                println!(
                    "{:<24} {:<14} {:<11} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
                    "benchmark", "protocol", "mode", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "srv_rss", "cli_rss"
                );
                for m in &metrics {
                    println!(
                        "{:<24} {:<14} {:<11} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9} {:>9}",
                        m.name, m.protocol, m.load_mode, m.requests, m.rps, m.p50_us, m.p95_us, m.p99_us, m.p999_us, m.max_us, m.server_rss_kib, m.client_rss_kib
                    );
                }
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
        assert_eq!(parse_cli(["--self-test", "--json", "--rattle-corpus"]).unwrap(), E2eCli { help: false, json: true, self_test: true, rattle_corpus: true, iters: 32, concurrency: 2, target_rps: 0, serve: None });
        assert_eq!(
            parse_cli(["--iters", "50", "--concurrency=3", "--target-rps", "500"]).unwrap(),
            E2eCli { help: false, json: false, self_test: false, rattle_corpus: false, iters: 50, concurrency: 3, target_rps: 500, serve: None }
        );
        assert!(parse_cli(["--iters", "0"]).is_err());
        assert!(parse_cli(["--concurrency", "0"]).is_err());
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
        let cli = parse_cli(["--self-test", "--json", "--rattle-corpus", "--iters", "8", "--concurrency", "2"]).unwrap();
        let metrics = run_all(cli.iters, cli.concurrency, cli.rattle_corpus, cli.target_rps, false).expect("e2e self-test should pass");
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
        let benches = root.iter().find(|(k, _)| k == "benchmarks").map(|(_, v)| v);
        assert!(matches!(benches, Some(JVal::Arr(arr)) if arr.len() == 8));
    }
}
