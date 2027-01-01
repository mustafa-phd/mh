#[path = "../../competitors_ext/common/e2e_common.rs"]
mod e2e_common;

use bench::httpbin_mh::serve_multi_ready;
use bench::loopback::{h2_connect_and_handshake, serve_h2_conn, serve_tcp_loop};
use bench::{die_arg, parse_flags, parse_json_value, parse_usize_flag, take_flag_val, JVal};
use e2e_common::{
    announce_ready, connect_tcp_stream, paced_start, percentile_us, read_http1_response, read_http1_response_from, read_proc_pss_kib, read_proc_rss_kib, run_concurrent_workers_raw, scheduled_instant, ChildGuard,
    PeakProcMemSampler, SyncGate,
};
use marbhttp_h2::H2Event;
#[cfg(not(feature = "h3-quic"))]
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint_into, parse_quic_packet_header, H3Config, H3Connection, H3Event, H3Frame, QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader,
};
use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
#[cfg(not(feature = "h3-quic"))]
use std::net::UdpSocket;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(not(feature = "h3-quic"))]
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

fn summarize(ctx: MetricContext, mut samples_ns: Vec<u64>, wall: Duration, peak_srv_mem: Option<(u64, u64)>) -> BenchMetric {
    samples_ns.sort_unstable();
    let requests = samples_ns.len();
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    let client_rss_kib = read_proc_rss_kib(None);
    let client_pss_kib = read_proc_pss_kib(None);
    let (server_rss_kib, server_pss_kib) = match peak_srv_mem {
        Some(pair) => pair,
        None => match ctx.server_pid {
            Some(pid) => (read_proc_rss_kib(Some(pid)), read_proc_pss_kib(Some(pid))),
            None => (client_rss_kib, client_pss_kib),
        },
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

#[cfg(not(feature = "h3-quic"))]
fn encode_quic_h3_datagram(pn: u8, stream_id: u64, h3_payload: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    out.clear();
    let pkt_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: QUIC_BENCH_DCID };
    encode_quic_packet_header(&pkt_hdr, out).map_err(|e| format!("quic hdr enc: {e:?}"))?;
    out.push(pn);
    encode_varint_into(stream_id, out).map_err(|e| format!("quic sid enc: {e:?}"))?;
    out.extend_from_slice(h3_payload);
    Ok(())
}

#[cfg(not(feature = "h3-quic"))]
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

enum ServerGuardKind {
    Subprocess(ChildGuard),
    InProc { stop: Arc<AtomicBool>, srv: Option<thread::JoinHandle<()>>, wake_tcp: Option<(SocketAddr, usize)> },
}

struct ServerHandle {
    addr: SocketAddr,
    isolation: &'static str,
    kind: ServerGuardKind,
}

impl ServerHandle {
    fn server_pid(&self) -> Option<u32> {
        match &self.kind {
            ServerGuardKind::Subprocess(c) => Some(c.pid()),
            ServerGuardKind::InProc { .. } => None,
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let ServerGuardKind::InProc { stop, srv, wake_tcp } = &mut self.kind {
            stop.store(true, Ordering::Release);
            if let Some((addr, threads)) = *wake_tcp {
                wake_tcp_listeners(addr, threads);
            }
            if let Some(h) = srv.take() {
                let _ = h.join();
            }
        }
    }
}

fn spawn_isolated_server(mode: &str, server_threads: usize) -> Result<ServerHandle, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(["--serve", mode, "--server-threads"]).arg(server_threads.max(1).to_string());
    let (child, addr) = ChildGuard::spawn_ready(&mut cmd, &format!("--serve {mode}"))?;
    Ok(ServerHandle { addr, isolation: "subprocess", kind: ServerGuardKind::Subprocess(child) })
}

fn start_tcp_server(cfg: RunCfg, mode: &'static str, serve_fn: fn(TcpListener, usize, Option<Arc<AtomicBool>>)) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server(mode, cfg.server_threads);
    }
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("{mode} bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv_threads = cfg.server_threads;
    let srv = thread::spawn(move || serve_fn(listener, srv_threads, Some(srv_stop)));
    Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: Some((addr, cfg.server_threads)) } })
}

#[cfg(not(feature = "h3-quic"))]
fn start_udp_server(cfg: RunCfg, mode: &'static str, serve_fn: fn(UdpSocket, usize, Option<Arc<AtomicBool>>)) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server(mode, cfg.server_threads);
    }
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("{mode} bind: {e}"))?;
    let addr = sock.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv_threads = cfg.server_threads;
    let srv = thread::spawn(move || serve_fn(sock, srv_threads, Some(srv_stop)));
    Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: None } })
}

fn run_concurrent_workers<F>(concurrency: usize, iters: usize, label: &'static str, ctx: MetricContext, worker_fn: F) -> Result<BenchMetric, String>
where
    F: Fn(usize, &SyncGate) -> Result<Vec<u64>, String> + Send + Sync + 'static,
{
    let mem_sampler = PeakProcMemSampler::start(ctx.server_pid);
    let (all_samples, wall) = run_concurrent_workers_raw(concurrency, iters, label, worker_fn)?;
    let peak_srv_mem = mem_sampler.finish();
    Ok(summarize(ctx, all_samples, wall, Some(peak_srv_mem)))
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

fn serve_h1_proxy_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    let Ok(up_listener) = TcpListener::bind("127.0.0.1:0") else { return };
    let Ok(up_addr) = up_listener.local_addr() else { return };
    let up_stop = stop.as_ref().map(Arc::clone);
    let up_handle = thread::spawn(move || {
        const UPSTREAM_BODY: &[u8] = br#"{"status":"ok","service":"upstream-origin","proxy":"marbhttp","items":[1,2,3,4]}"#;
        let mut resp_bytes = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", UPSTREAM_BODY.len()).into_bytes();
        resp_bytes.extend_from_slice(UPSTREAM_BODY);
        let resp_bytes: Arc<[u8]> = Arc::from(resp_bytes);
        serve_tcp_loop(up_listener, up_stop, move |mut st| {
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let mut req = SpanReq::default();
            loop {
                match st.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                }
                loop {
                    match parse_request_secure_default(&rbuf, &mut req) {
                        Ok(SecureStatus::Complete(out)) => {
                            rbuf.drain(..out.consumed);
                            if st.write_all(&resp_bytes).is_err() {
                                return;
                            }
                        }
                        Ok(SecureStatus::Partial) => break,
                        Err(_) => return,
                    }
                }
            }
        });
    });

    let pool: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::with_capacity(32)));
    serve_tcp_multithreaded(listener, server_threads, stop.clone(), move |mut cli| {
        let _ = cli.set_read_timeout(Some(Duration::from_secs(5)));
        let mut rbuf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut req = SpanReq::default();
        let mut up_rbuf = Vec::with_capacity(1024);
        let mut up_body = Vec::with_capacity(256);
        let mut fwd_req = Vec::with_capacity(256);
        let mut resp_out = Vec::with_capacity(512);
        loop {
            match cli.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
            }
            loop {
                match parse_request_secure_default(&rbuf, &mut req) {
                    Ok(SecureStatus::Complete(out)) => {
                        let path = std::str::from_utf8(req.path_slice(&rbuf)).unwrap_or("/health");
                        fwd_req.clear();
                        let _ = write!(fwd_req, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: marbhttp-proxy\r\nConnection: keep-alive\r\n\r\n");
                        rbuf.drain(..out.consumed);

                        let mut up_stream = match pool.lock().ok().and_then(|mut g| g.pop()) {
                            Some(s) => s,
                            None => match connect_tcp_stream(up_addr, "h1-proxy-up") {
                                Ok(s) => s,
                                Err(_) => return,
                            },
                        };
                        let exchange_ok = up_stream.write_all(&fwd_req).is_ok() && read_http1_response_from(&mut up_stream, &mut up_rbuf, false, true, Some(&mut up_body)).is_ok();
                        if !exchange_ok {
                            let Ok(mut fresh) = connect_tcp_stream(up_addr, "h1-proxy-up") else { return };
                            if fresh.write_all(&fwd_req).is_err() || read_http1_response_from(&mut fresh, &mut up_rbuf, false, true, Some(&mut up_body)).is_err() {
                                return;
                            }
                            up_stream = fresh;
                        }
                        if let Ok(mut g) = pool.lock()
                            && g.len() < 32
                        {
                            g.push(up_stream);
                        }
                        resp_out.clear();
                        let _ = write!(resp_out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", up_body.len());
                        resp_out.extend_from_slice(&up_body);
                        if cli.write_all(&resp_out).is_err() {
                            return;
                        }
                    }
                    Ok(SecureStatus::Partial) => break,
                    Err(_) => return,
                }
            }
        }
    });

    if let Some(s) = stop {
        s.store(true, Ordering::Release);
    }
    let _ = TcpStream::connect_timeout(&up_addr, Duration::from_millis(50));
    let _ = up_handle.join();
}

fn serve_h2c_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
    serve_tcp_multithreaded(listener, server_threads, stop, |st| serve_h2_conn(st, b"ok-h2", b"e2e"));
}

fn start_httpbin_server(cfg: RunCfg) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server("httpbin", cfg.server_threads);
    }
    let (tx, rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv_threads = cfg.server_threads.max(1);
    let srv = thread::spawn(move || {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let mut ready_tx = Some(tx);
        if let Err(e) = serve_multi_ready(bind_addr, srv_threads, Some(srv_stop), |bound| {
            if let Some(ch) = ready_tx.take() {
                let _ = ch.send(Ok(bound));
            }
        }) && let Some(ch) = ready_tx.take()
        {
            let _ = ch.send(Err(format!("httpbin bind: {e}")));
        }
    });
    let addr = rx.recv().map_err(|_| "httpbin server thread exited before ready".to_string())??;
    Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: Some((addr, cfg.server_threads)) } })
}

#[cfg(not(feature = "h3-quic"))]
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

#[cfg(not(feature = "h3-quic"))]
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

fn run_serve_mode(mode: &str, server_threads: usize) -> ExitCode {
    match mode {
        "h1" | "h1-proxy" | "h2c" => {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            announce_ready(addr);
            match mode {
                "h1" => serve_h1_loop(listener, server_threads, None),
                "h1-proxy" => serve_h1_proxy_loop(listener, server_threads, None),
                _ => serve_h2c_loop(listener, server_threads, None),
            }
            ExitCode::SUCCESS
        }
        "httpbin" => {
            let Ok(bind_addr) = "127.0.0.1:0".parse::<SocketAddr>() else { return ExitCode::FAILURE };
            match serve_multi_ready(bind_addr, server_threads, None, announce_ready) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("httpbin server error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(feature = "h3-quic")]
        "h3-quic" => match h3_quic_tls::serve_h3_quic_subprocess(server_threads) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("h3-quic server error: {e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(not(feature = "h3-quic"))]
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

fn run_h1_request_case(addr: SocketAddr, name: &'static str, protocol: &'static str, req: &'static [u8], opts: LoadOpts) -> Result<BenchMetric, String> {
    let ctx = MetricContext { name, protocol, load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid };
    run_concurrent_workers(opts.concurrency, opts.iters, name, ctx, move |worker_idx, gate| {
        let mut st = connect_tcp_stream(addr, name)?;
        let mut rbuf = Vec::with_capacity(8192);
        for _ in 0..opts.warmup {
            st.write_all(req).map_err(|e| e.to_string())?;
            read_http1_response(&mut st, &mut rbuf)?;
        }
        if !gate.arrive() {
            return Err(format!("{name} warmup aborted by sibling worker"));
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
    })
}

fn run_h1_keepalive_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let srv = start_tcp_server(cfg, "h1", serve_h1_loop)?;
    let opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid: srv.server_pid(), isolation: srv.isolation };
    run_h1_request_case(srv.addr, "h1_keepalive_get", "http/1.1", b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", opts)
}

fn run_h1_reverse_proxy_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let srv = start_tcp_server(cfg, "h1-proxy", serve_h1_proxy_loop)?;
    let opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid: srv.server_pid(), isolation: srv.isolation };
    run_h1_request_case(srv.addr, "h1_reverse_proxy_get", "http/1.1-proxy", b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", opts)
}

fn h2_process_buffered_frames(cli: &mut marbhttp_h2::H2Connection, raw_rx: &mut Vec<u8>, in_flight: &mut HashMap<u32, (Instant, bool)>, mut samples: Option<&mut Vec<u64>>) -> Result<usize, String> {
    let mut completed = 0usize;
    let mut pos = 0usize;
    while raw_rx.len() - pos >= 9 {
        let b = &raw_rx[pos..pos + 9];
        let payload_len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
        let frame_len = 9 + payload_len;
        if raw_rx.len() - pos < frame_len {
            break;
        }
        let (ev, _) = cli.feed_frame(&raw_rx[pos..pos + frame_len]).map_err(|e| format!("h2 feed_frame: {e:?}"))?;
        pos += frame_len;
        match ev {
            H2Event::Response { stream_id, head, end_stream } => {
                if !(200..300).contains(&head.status) {
                    return Err(format!("h2 non-2xx status: {}", head.status));
                }
                if let Some(entry) = in_flight.get_mut(&stream_id) {
                    entry.1 = true;
                    if end_stream {
                        let (t0, _) = in_flight.remove(&stream_id).ok_or("h2 missing stream")?;
                        if let Some(out) = samples.as_deref_mut() {
                            out.push(t0.elapsed().as_nanos() as u64);
                        }
                        completed += 1;
                    }
                }
            }
            H2Event::Data { stream_id, end_stream: true, .. } => {
                if let Some((t0, got_2xx)) = in_flight.remove(&stream_id) {
                    if !got_2xx {
                        return Err("h2 stream ended without 2xx response headers".into());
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
    Ok(completed)
}

fn h2_drain_responses(
    st: &mut TcpStream, cli: &mut marbhttp_h2::H2Connection, raw_rx: &mut Vec<u8>, in_flight: &mut HashMap<u32, (Instant, bool)>, mut samples: Option<&mut Vec<u64>>, deadline: Option<Instant>,
) -> Result<usize, String> {
    let mut tmp = [0u8; 4096];
    let mut completed = h2_process_buffered_frames(cli, raw_rx, in_flight, samples.as_deref_mut())?;
    if completed > 0 && deadline.is_none() {
        return Ok(completed);
    }
    loop {
        if in_flight.is_empty() {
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
        let _ = st.set_read_timeout(Some(timeout));
        match st.read(&mut tmp) {
            Ok(0) => return Err("h2 server closed connection unexpectedly".into()),
            Ok(n) => {
                raw_rx.extend_from_slice(&tmp[..n]);
                completed += h2_process_buffered_frames(cli, raw_rx, in_flight, samples.as_deref_mut())?;
                if completed > 0 && deadline.is_none() {
                    return Ok(completed);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if deadline.is_some() {
                    return Ok(completed);
                }
                return Err(format!("h2 read timed out: {e}"));
            }
            Err(e) => return Err(format!("h2 read: {e}")),
        }
    }
}

struct H2cClientIo<'a> {
    st: &'a mut TcpStream,
    cli: &'a mut marbhttp_h2::H2Connection,
    wbuf: &'a mut Vec<u8>,
    raw_rx: &'a mut Vec<u8>,
}

fn run_h2c_worker_loop(io: &mut H2cClientIo<'_>, hdrs: &[(&[u8], &[u8])], worker_idx: usize, cfg: RunCfg, iters: usize, mut samples: Option<&mut Vec<u64>>) -> Result<usize, String> {
    let max_in_flight = cfg.h2_in_flight.clamp(1, 64);
    let mut in_flight: HashMap<u32, (Instant, bool)> = HashMap::with_capacity(max_in_flight);
    let mut peak_in_flight = 0usize;
    let worker_start = Instant::now();
    let mut sent = 0usize;
    let target_rps = if samples.is_some() { cfg.target_rps } else { 0 };
    while sent < iters || !in_flight.is_empty() {
        io.wbuf.clear();
        while sent < iters && in_flight.len() < max_in_flight {
            let t0 = if target_rps > 0 {
                let due = scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, target_rps);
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
            let sid = io.cli.send_request(hdrs, true, io.wbuf).map_err(|e| format!("h2 send_request: {e:?}"))?;
            in_flight.insert(sid, (t0, false));
            peak_in_flight = peak_in_flight.max(in_flight.len());
            sent += 1;
        }
        if !io.wbuf.is_empty() {
            io.st.write_all(io.wbuf).map_err(|e| e.to_string())?;
        }
        if !in_flight.is_empty() {
            let deadline = if target_rps > 0 && sent < iters && in_flight.len() < max_in_flight { Some(scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, target_rps)) } else { None };
            h2_drain_responses(io.st, io.cli, io.raw_rx, &mut in_flight, samples.as_deref_mut(), deadline)?;
        }
    }
    Ok(peak_in_flight)
}

fn run_h2c_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let srv = start_tcp_server(cfg, "h2c", serve_h2c_loop)?;
    let addr = srv.addr;
    let ctx = MetricContext { name: "h2c_multiplexed_get", protocol: "http/2", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
    run_concurrent_workers(cfg.concurrency, cfg.iters, "h2", ctx, move |worker_idx, gate| {
        let (mut st, mut cli, mut wbuf, mut raw_rx) = h2_connect_and_handshake(addr)?;
        let _ = st.set_nodelay(true);
        raw_rx.clear();
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/")];
        let mut io = H2cClientIo { st: &mut st, cli: &mut cli, wbuf: &mut wbuf, raw_rx: &mut raw_rx };
        run_h2c_worker_loop(&mut io, hdrs, worker_idx, cfg, cfg.warmup, None)?;
        if !gate.arrive() {
            return Err("h2 warmup aborted by sibling worker".into());
        }
        let mut samples = Vec::with_capacity(cfg.iters);
        run_h2c_worker_loop(&mut io, hdrs, worker_idx, cfg, cfg.iters, Some(&mut samples))?;
        Ok(samples)
    })
}

#[cfg(not(feature = "h3-quic"))]
struct H3UdpClientState {
    qenc: QpackEncoder,
    qdec: QpackDecoder,
    qsc: QpackScratch,
    hdr_buf: Vec<u8>,
    req_h3: Vec<u8>,
    req_pkt: Vec<u8>,
    rbuf: [u8; 4096],
}

#[cfg(not(feature = "h3-quic"))]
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

#[cfg(not(feature = "h3-quic"))]
fn run_h3_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let srv = start_udp_server(cfg, "h3-quic-udp", serve_h3_quic_udp_loop)?;
    let addr = srv.addr;
    let ctx = MetricContext { name: "h3_udp_frame_roundtrip", protocol: "quic-h3-frame", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
    run_concurrent_workers(cfg.concurrency, cfg.iters, "h3", ctx, move |worker_idx, gate| {
        let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 client bind: {e}"))?;
        sock.connect(addr).map_err(|e| e.to_string())?;
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut state = H3UdpClientState::new();
        for w in 0..cfg.warmup {
            state.roundtrip(&sock, (w & 0xff) as u8, (w as u64) * 4)?;
        }
        if !gate.arrive() {
            return Err("h3 warmup aborted by sibling worker".into());
        }
        let mut samples = Vec::with_capacity(cfg.iters);
        let worker_start = Instant::now();
        for i in 0..cfg.iters {
            let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
            state.roundtrip(&sock, ((cfg.warmup + i) & 0xff) as u8, ((cfg.warmup + i) as u64) * 4)?;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        Ok(samples)
    })
}

#[cfg(feature = "h3-quic")]
mod h3_quic_tls {
    use super::{announce_ready, run_concurrent_workers, scheduled_instant, spawn_isolated_server, BenchMetric, MetricContext, RunCfg, ServerGuardKind, ServerHandle};
    use marbhttp_h3::{H3Config, H3ErrorCode, QuinnH3BidiStream, QuinnH3Connection, QuinnH3StreamFrame};
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use quinn::rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms};
    use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use quinn::rustls::sign::SigningKey;
    use quinn::rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use quinn::{ClientConfig, Endpoint, ServerConfig};
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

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

    fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
        let cleaned: Vec<u8> = input.bytes().filter(|b| !matches!(b, b'\n' | b'\r' | b' ')).collect();
        let mut out = vec![0u8; (cleaned.len() / 4) * 3];
        let (n, bad) = marbhttp_header_secure::base64::decode_standard_ct(&cleaned, &mut out).ok_or_else(|| "invalid base64 length/padding".to_string())?;
        if bad != 0 {
            return Err("invalid base64 byte".to_string());
        }
        out.truncate(n);
        Ok(out)
    }

    #[derive(Debug)]
    struct BenchRingProvider;

    impl SecureRandom for BenchRingProvider {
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

    impl KeyProvider for BenchRingProvider {
        fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, RustlsError> {
            quinn::rustls::crypto::ring::sign::any_supported_type(&key_der)
        }
    }

    fn crypto_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: quinn::rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
            kx_groups: quinn::rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
            signature_verification_algorithms: WebPkiSupportedAlgorithms { all: &[], mapping: &[] },
            secure_random: &BenchRingProvider,
            key_provider: &BenchRingProvider,
        })
    }

    #[derive(Debug)]
    struct PinnedCertVerifier {
        expected: Vec<u8>,
    }

    impl ServerCertVerifier for PinnedCertVerifier {
        fn verify_server_cert(
            &self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            if end_entity.as_ref() == self.expected.as_slice() {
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

    fn build_server_config() -> Result<(ServerConfig, Vec<u8>), String> {
        let cert_der = decode_b64(TEST_CERT_B64)?;
        let key_der = decode_b64(TEST_KEY_B64)?;
        let mut tls_server = quinn::rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 server config: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
            .map_err(|e| format!("tls cert/key: {e}"))?;
        tls_server.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv = QuicServerConfig::try_from(tls_server).map_err(|e| format!("quic server config: {e}"))?;
        Ok((ServerConfig::with_crypto(Arc::new(quic_srv)), cert_der))
    }

    fn build_client_config(cert_der: Vec<u8>) -> Result<ClientConfig, String> {
        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|e| format!("tls13 client config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected: cert_der }))
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cli = QuicClientConfig::try_from(tls_client).map_err(|e| format!("quic client config: {e}"))?;
        Ok(ClientConfig::new(Arc::new(quic_cli)))
    }

    async fn handle_request_stream(mut stream: QuinnH3BidiStream) {
        let mut saw_headers = false;
        while let Ok(Some(frame)) = stream.recv_frame().await {
            if matches!(frame, QuinnH3StreamFrame::RequestHeaders(_)) {
                saw_headers = true;
            }
        }
        if !saw_headers {
            return;
        }
        let resp_hdrs: [(&[u8], &[u8]); 3] = [(b":status", b"200"), (b"content-type", b"text/plain"), (b"content-length", b"5")];
        if stream.send_response(&resp_hdrs, false).await.is_ok() {
            let _ = stream.send_data(b"ok-h3", true).await;
        }
    }

    async fn serve_h3_quic_conn(conn: quinn::Connection) {
        let Ok(h3) = QuinnH3Connection::new_server(conn, H3Config::new()) else {
            return;
        };
        if h3.open_control_streams().await.is_err() {
            return;
        }
        let uni_h3 = h3.clone();
        let uni_task = tokio::spawn(async move {
            let _ = uni_h3.drive_uni_streams().await;
        });
        while let Ok(stream) = h3.accept_request_stream().await {
            tokio::spawn(handle_request_stream(stream));
        }
        uni_task.abort();
    }

    pub fn serve_h3_quic_subprocess(server_threads: usize) -> Result<(), String> {
        let (server_cfg, _) = build_server_config()?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(server_threads.max(1)).enable_all().build().map_err(|e| format!("tokio runtime: {e}"))?;
        rt.block_on(async move {
            let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e}"))?;
            let endpoint = Endpoint::server(server_cfg, bind_addr).map_err(|e| format!("quic bind: {e}"))?;
            let local = endpoint.local_addr().map_err(|e| e.to_string())?;
            announce_ready(local);
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        serve_h3_quic_conn(conn).await;
                    }
                });
            }
            Ok(())
        })
    }

    fn start_h3_quic_server(cfg: RunCfg) -> Result<ServerHandle, String> {
        if cfg.isolate {
            return spawn_isolated_server("h3-quic", cfg.server_threads);
        }
        let (server_cfg, _) = build_server_config()?;
        let (tx, rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_threads = cfg.server_threads.max(1);
        let srv = thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(srv_threads).enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(Err(format!("tokio runtime: {e}")));
                    return;
                }
            };
            rt.block_on(async move {
                let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
                let endpoint = match Endpoint::server(server_cfg, bind_addr) {
                    Ok(ep) => ep,
                    Err(e) => {
                        let _ = tx.send(Err(format!("quic server bind: {e}")));
                        return;
                    }
                };
                let local = match endpoint.local_addr() {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let _ = tx.send(Ok(local));
                loop {
                    if srv_stop.load(Ordering::Acquire) {
                        endpoint.close(0u32.into(), b"done");
                        break;
                    }
                    match tokio::time::timeout(Duration::from_millis(20), endpoint.accept()).await {
                        Ok(Some(incoming)) => {
                            tokio::spawn(async move {
                                if let Ok(conn) = incoming.await {
                                    serve_h3_quic_conn(conn).await;
                                }
                            });
                        }
                        Ok(None) => break,
                        Err(_) => {}
                    }
                }
            });
        });
        let addr = rx.recv().map_err(|_| "h3-quic server thread exited before ready".to_string())??;
        Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: None } })
    }

    async fn run_one_h3_stream(client: QuinnH3Connection, t0: Instant) -> Result<u64, String> {
        let mut s = client.open_request_stream().await.map_err(|e| format!("h3 open stream: {e:?}"))?;
        s.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true).await.map_err(|e| format!("h3 send req: {e:?}"))?;
        let mut got_2xx = false;
        let mut got_body = false;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), s.recv_frame()).await.map_err(|_| "h3 recv timeout".to_string())?.map_err(|e| format!("h3 recv: {e:?}"))? {
            match frame {
                QuinnH3StreamFrame::ResponseHeaders(resp) => got_2xx = (200..300).contains(&resp.status),
                QuinnH3StreamFrame::Data { data, .. } if !data.is_empty() => got_body = true,
                _ => {}
            }
        }
        if !got_2xx || !got_body {
            return Err(format!("h3 invalid response: status_2xx={got_2xx} body={got_body}"));
        }
        Ok(t0.elapsed().as_nanos() as u64)
    }

    async fn run_h3_phase(client: &QuinnH3Connection, worker_idx: usize, cfg: RunCfg, iters: usize, record_samples: bool) -> Result<Vec<u64>, String> {
        let max_in_flight = cfg.h2_in_flight.clamp(1, 32);
        let mut join_set: tokio::task::JoinSet<Result<u64, String>> = tokio::task::JoinSet::new();
        let mut samples = if record_samples { Vec::with_capacity(iters) } else { Vec::new() };
        let worker_start = Instant::now();
        let target_rps = if record_samples { cfg.target_rps } else { 0 };
        let mut sent = 0usize;

        while sent < iters || !join_set.is_empty() {
            while sent < iters && join_set.len() < max_in_flight {
                let t0 = if target_rps > 0 {
                    let due = scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, target_rps);
                    let now = Instant::now();
                    if due > now {
                        if join_set.is_empty() {
                            tokio::time::sleep(due - now).await;
                        } else {
                            break;
                        }
                    }
                    due
                } else {
                    Instant::now()
                };
                join_set.spawn(run_one_h3_stream(client.clone(), t0));
                sent += 1;
            }
            if let Some(res) = join_set.join_next().await {
                let ns = res.map_err(|e| format!("h3 stream task join: {e}"))??;
                if record_samples {
                    samples.push(ns);
                }
            }
        }
        Ok(samples)
    }

    pub fn run_h3_quic_tls_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
        let srv = start_h3_quic_server(cfg)?;
        let addr = srv.addr;
        let cert_der = decode_b64(TEST_CERT_B64)?;
        let ctx = MetricContext { name: "h3_quic_tls_get", protocol: "http/3", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
        run_concurrent_workers(cfg.concurrency, cfg.iters, "h3-quic", ctx, move |worker_idx, gate| {
            let client_cfg = build_client_config(cert_der.clone())?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("h3 client rt: {e}"))?;
            rt.block_on(async move {
                let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e}"))?;
                let mut ep = Endpoint::client(bind_addr).map_err(|e| format!("h3 client bind: {e}"))?;
                ep.set_default_client_config(client_cfg);
                let conn = tokio::time::timeout(Duration::from_secs(5), ep.connect(addr, "example.com").map_err(|e| format!("h3 connect: {e}"))?)
                    .await
                    .map_err(|_| "h3 QUIC+TLS handshake timed out".to_string())?
                    .map_err(|e| format!("h3 handshake: {e}"))?;
                let client = QuinnH3Connection::new_client(conn, H3Config::new()).map_err(|e| format!("h3 client init: {e:?}"))?;
                client.open_control_streams().await.map_err(|e| format!("h3 control streams: {e:?}"))?;
                let uni_cli = client.clone();
                let uni_task = tokio::spawn(async move {
                    let _ = uni_cli.drive_uni_streams().await;
                });

                if cfg.warmup > 0 {
                    let _ = run_h3_phase(&client, worker_idx, cfg, cfg.warmup, false).await?;
                }
                if !gate.arrive() {
                    uni_task.abort();
                    return Err("h3 warmup aborted by sibling worker".into());
                }
                let samples = run_h3_phase(&client, worker_idx, cfg, cfg.iters, true).await?;
                client.close(H3ErrorCode::NoError, b"done");
                uni_task.abort();
                ep.wait_idle().await;
                Ok(samples)
            })
        })
    }
}

#[cfg(feature = "h3-quic")]
fn run_h3_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    h3_quic_tls::run_h3_quic_tls_bench(cfg)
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
    run_h1_request_case(addr, name, "httpbin_mh", req, opts)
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

fn decode_corpus_body_b64(input: &str) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return input.as_bytes().to_vec();
    }
    let mut out = vec![0u8; (cleaned.len() / 4) * 3];
    match marbhttp_header_secure::base64::decode_standard_ct(&cleaned, &mut out) {
        Some((n, 0)) => {
            out.truncate(n);
            out
        }
        _ => input.as_bytes().to_vec(),
    }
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
        let body_b64 = get_str("body").unwrap_or("");
        let body_bytes = decode_corpus_body_b64(body_b64);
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
                if !body_bytes.is_empty() && name.eq_ignore_ascii_case("content-length") {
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
        if !body_bytes.is_empty() {
            let _ = write!(req, "Content-Length: {}\r\n", body_bytes.len());
        }
        req.push_str("\r\n");
        let mut raw_req = req.into_bytes();
        raw_req.extend_from_slice(&body_bytes);
        let item = CorpusRequest { family: family.clone(), raw: raw_req, is_head: method == "HEAD" };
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

fn run_rattle_corpus_case(addr: SocketAddr, opts: LoadOpts) -> Result<BenchMetric, String> {
    let corpus_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus.jsonl");
    let mut reqs = load_rattle_corpus_requests(&corpus_path, usize::MAX);
    if reqs.is_empty() {
        reqs.push(CorpusRequest { family: "get".to_string(), raw: b"GET /get?rattle=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".to_vec(), is_head: false });
    }
    let reqs = Arc::new(reqs);
    let ctx = MetricContext { name: "rattle_corpus_httpbin", protocol: "httpbin_mh", load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid };
    run_concurrent_workers(opts.concurrency, opts.iters, "rattle", ctx, move |worker_id, gate| {
        let mut st = connect_tcp_stream(addr, "rattle")?;
        let mut rbuf = Vec::with_capacity(8192);
        for w in 0..opts.warmup {
            let req = &reqs[(worker_id + w) % reqs.len()];
            st.write_all(&req.raw).map_err(|e| format!("rattle warmup ({}): {e}", req.family))?;
            let (_, conn_close) = read_http1_response_from(&mut st, &mut rbuf, req.is_head, false, None).map_err(|e| format!("rattle warmup ({}): {e}", req.family))?;
            if conn_close {
                st = connect_tcp_stream(addr, "rattle")?;
            }
        }
        if !gate.arrive() {
            return Err("rattle warmup aborted by sibling worker".into());
        }
        let mut samples = Vec::with_capacity(opts.iters);
        let worker_start = Instant::now();
        for i in 0..opts.iters {
            let req = &reqs[(worker_id + i) % reqs.len()];
            let t0 = paced_start(worker_start, worker_id, i, opts.concurrency, opts.target_rps);
            st.write_all(&req.raw).map_err(|e| e.to_string())?;
            let (_, conn_close) = read_http1_response_from(&mut st, &mut rbuf, req.is_head, false, None).map_err(|e| format!("rattle ({}): {e}", req.family))?;
            samples.push(t0.elapsed().as_nanos() as u64);
            if conn_close {
                st = connect_tcp_stream(addr, "rattle")?;
            }
        }
        Ok(samples)
    })
}

fn run_all(cfg: RunCfg, rattle_corpus: bool) -> Result<Vec<BenchMetric>, String> {
    let mut metrics = Vec::with_capacity(9);
    metrics.push(run_h1_keepalive_bench(cfg)?);
    metrics.push(run_h1_reverse_proxy_bench(cfg)?);
    metrics.push(run_h2c_bench(cfg)?);
    metrics.push(run_h3_bench(cfg)?);

    let srv = start_httpbin_server(cfg)?;
    let load_opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid: srv.server_pid(), isolation: srv.isolation };
    metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_get", b"GET /get?bench=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
    metrics.push(run_httpbin_case(
        srv.addr,
        "httpbin_mh_post",
        b"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\n{\"bench\":\"e2e_ok\"}",
        load_opts,
    )?);
    metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_gzip", b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
    metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_bytes_4k", b"GET /bytes/4096 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
    if rattle_corpus {
        metrics.push(run_rattle_corpus_case(srv.addr, load_opts)?);
    }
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
        read_proc_rss_kib(None),
        read_proc_pss_kib(None)
    );
    for (i, m) in metrics.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            concat!(
                "{{\"name\":\"{}\",\"protocol\":\"{}\",\"load_mode\":\"{}\",\"isolation\":\"{}\",",
                "\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},",
                "\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},",
                "\"rss_kib\":{},\"pss_kib\":{},\"server_rss_kib\":{},\"server_pss_kib\":{},",
                "\"client_rss_kib\":{},\"client_pss_kib\":{}}}"
            ),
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
        println!(concat!(
            "Usage: e2e_bench [OPTIONS]\n\nOptions:\n",
            "  --iters <N>           Requests per worker (default: 200; 32 with --self-test).\n",
            "  --warmup <N>          Unmeasured warmup requests per worker before timing (default: 32; 4 with --self-test).\n",
            "  --concurrency <N>     Concurrent client workers (default: 4; 2 with --self-test).\n",
            "  --h2-in-flight <N>    Max concurrent multiplexed HTTP/2 & HTTP/3 streams per worker (default: 8; 4 with --self-test).\n",
            "  --server-threads <N>  Multi-threaded server listener/worker threads (default: 2).\n",
            "  --target-rps <N>      Enable open-loop pacing at target RPS (measures queueing latency).\n",
            "  --rattle-corpus       Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh.\n",
            "  --self-test           Fast deterministic smoke run verifying all E2E loops.\n",
            "  --json                Emit machine-readable JSON report to stdout.\n",
            "  --serve <MODE>        Internal isolated server subprocess mode (h1|h1-proxy|h2c|h3-quic|h3-quic-udp|httpbin).\n",
            "  -h, --help            Print this help message and exit."
        ));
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
    use crate::e2e_common::validate_http1_status_2xx;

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
        #[cfg(not(feature = "h3-quic"))]
        {
            let mut pkt = Vec::new();
            encode_quic_h3_datagram(7, 12, b"\x00\x02ok", &mut pkt).expect("quic pkt enc");
            let (pn, sid, payload) = decode_quic_h3_datagram(&pkt).expect("quic pkt dec");
            assert_eq!((pn, sid, payload), (7, 12, b"\x00\x02ok".as_slice()));
        }
    }

    #[test]
    fn e2e_self_test_emits_valid_json() {
        let cli = parse_cli(["--self-test", "--json", "--rattle-corpus", "--iters", "8", "--warmup", "4", "--concurrency", "2", "--h2-in-flight", "4", "--server-threads", "2"]).unwrap();
        let cfg = RunCfg { iters: cli.iters, warmup: cli.warmup, concurrency: cli.concurrency, h2_in_flight: cli.h2_in_flight, server_threads: cli.server_threads, target_rps: cli.target_rps, isolate: false };
        let metrics = run_all(cfg, cli.rattle_corpus).expect("e2e self-test should pass");
        assert_eq!(metrics.len(), 9);
        assert!(metrics.iter().any(|m| m.name == "h1_reverse_proxy_get" && m.protocol == "http/1.1-proxy"));
        #[cfg(feature = "h3-quic")]
        assert!(metrics.iter().any(|m| m.name == "h3_quic_tls_get" && m.protocol == "http/3"));
        #[cfg(not(feature = "h3-quic"))]
        {
            assert!(metrics.iter().any(|m| m.name == "h3_udp_frame_roundtrip" && m.protocol == "quic-h3-frame"));
            assert!(!metrics.iter().any(|m| m.protocol == "http/3"));
        }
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
        assert!(matches!(benches, Some(JVal::Arr(arr)) if arr.len() == 9));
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

        // Verify POST body preserves real Content-Type and decodes base64 corpus payload
        let post_req = reqs.iter().find(|r| r.family == "post").expect("post family");
        let head_end = post_req.raw.windows(4).position(|w| w == b"\r\n\r\n").expect("post head end") + 4;
        let post_head = std::str::from_utf8(&post_req.raw[..head_end]).expect("utf8 post head");
        let post_body = &post_req.raw[head_end..];
        assert!(post_head.contains("Content-Type: "), "missing corpus Content-Type: {post_head}");
        assert!(post_head.contains(&format!("Content-Length: {}\r\n", post_body.len())), "Content-Length mismatch for decoded body: {post_head}");
        if post_head.contains("Content-Type: application/json") {
            let body_str = std::str::from_utf8(post_body).expect("utf8 json body");
            assert!(parse_json_value(body_str).is_ok(), "decoded JSON POST body must be valid JSON, not raw base64: {body_str:?}");
        }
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

    #[test]
    fn open_loop_h2_multiplexes_beyond_single_stream() {
        let cfg = RunCfg { iters: 16, warmup: 2, concurrency: 1, h2_in_flight: 8, server_threads: 1, target_rps: 500_000, isolate: false };
        let srv = start_tcp_server(cfg, "h2c", serve_h2c_loop).expect("start h2c server");
        let (mut st, mut cli, mut wbuf, mut raw_rx) = h2_connect_and_handshake(srv.addr).expect("h2 handshake");
        let _ = st.set_nodelay(true);
        raw_rx.clear();
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/")];
        let mut samples = Vec::with_capacity(cfg.iters);
        let mut io = H2cClientIo { st: &mut st, cli: &mut cli, wbuf: &mut wbuf, raw_rx: &mut raw_rx };
        let peak = run_h2c_worker_loop(&mut io, hdrs, 0, cfg, cfg.iters, Some(&mut samples)).expect("open-loop h2 worker");
        assert_eq!(samples.len(), cfg.iters);
        assert!(peak > 1, "expected open-loop H2 multiplexing peak_in_flight > 1, got {peak}");
    }
}
