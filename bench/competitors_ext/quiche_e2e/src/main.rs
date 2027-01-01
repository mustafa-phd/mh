//! Live encrypted QUIC + TLS 1.3 HTTP/3 loopback E2E benchmark for `cloudflare/quiche`.
//!
//! Spawns a subprocess `quiche` UDP HTTP/3 server (`--serve`) with an ephemeral self-signed TLS
//! certificate and drives real encrypted QUIC + TLS 1.3 multi-stream HTTP/3 requests from
//! concurrent client workers, reporting RPS, p50/p95/p99/p99.9/max latency, and server/client
//! RSS/PSS in the shared `e2e_servers` JSON schema.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use quiche::h3::NameValue;

const MAX_DATAGRAM_SIZE: usize = 1350;
const HEALTH_BODY: &[u8] = br#"{"status":"ok"}"#;

#[path = "../../common/proc_metrics.rs"]
mod proc_metrics;
use proc_metrics::{percentile_us, read_proc_pss_kib, read_proc_rss_kib};

#[derive(Clone, Copy, Debug, Default)]
struct ProcessMem {
    rss_kib: u64,
    pss_kib: u64,
}

fn measure_mem(pid: Option<u32>) -> ProcessMem {
    ProcessMem { rss_kib: read_proc_rss_kib(pid), pss_kib: read_proc_pss_kib(pid) }
}

struct OpenLoopPacer {
    start: OnceLock<Instant>,
    interval_ns: f64,
    next_slot: AtomicU64,
}

impl OpenLoopPacer {
    fn new(target_rps: usize) -> Self {
        Self { start: OnceLock::new(), interval_ns: 1_000_000_000.0 / (target_rps.max(1) as f64), next_slot: AtomicU64::new(0) }
    }

    fn arm(&self, now: Instant) {
        let _ = self.start.set(now);
    }

    fn wait_for_slot(&self) -> Instant {
        let start = *self.start.get_or_init(Instant::now);
        let slot = self.next_slot.fetch_add(1, Ordering::Relaxed);
        let target = start + Duration::from_nanos((slot as f64 * self.interval_ns) as u64);
        let now = Instant::now();
        if target > now {
            thread::sleep(target - now);
        }
        target
    }
}

struct WarmupGate {
    target: usize,
    state: Mutex<(usize, bool, Option<Instant>)>,
    cvar: Condvar,
}

impl WarmupGate {
    fn new(target: usize) -> Self {
        Self { target: target.max(1), state: Mutex::new((0, false, None)), cvar: Condvar::new() }
    }

    fn arrive(&self) -> Option<Instant> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1 {
            return None;
        }
        guard.0 += 1;
        if guard.0 >= self.target {
            let now = Instant::now();
            guard.2 = Some(now);
            self.cvar.notify_all();
            return Some(now);
        }
        while guard.0 < self.target && !guard.1 {
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if guard.1 {
            None
        } else {
            guard.2
        }
    }

    fn abort(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        self.cvar.notify_all();
    }
}

fn next_arg_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_usize_arg(flag: &str, raw: &str) -> Result<usize, String> {
    raw.parse::<usize>().map_err(|_| format!("invalid integer for {flag}: '{raw}'"))
}

fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let v = parse_usize_arg(flag, raw)?;
    if v == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(v)
}

#[derive(Clone, Debug)]
struct Config {
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h3_in_flight: usize,
    target_rps: Option<usize>,
    json: bool,
    serve: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { iters: 200, warmup: 16, concurrency: 4, h3_in_flight: 4, target_rps: None, json: false, serve: false }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iters" => cfg.iters = parse_positive_usize("--iters", &next_arg_value(&mut args, "--iters")?)?,
            "--warmup" => cfg.warmup = parse_usize_arg("--warmup", &next_arg_value(&mut args, "--warmup")?)?,
            "--concurrency" => cfg.concurrency = parse_positive_usize("--concurrency", &next_arg_value(&mut args, "--concurrency")?)?,
            "--h3-in-flight" => cfg.h3_in_flight = parse_positive_usize("--h3-in-flight", &next_arg_value(&mut args, "--h3-in-flight")?)?,
            "--target-rps" => cfg.target_rps = Some(parse_positive_usize("--target-rps", &next_arg_value(&mut args, "--target-rps")?)?),
            "--json" => cfg.json = true,
            "--serve" => cfg.serve = true,
            "-h" | "--help" => {
                println!("Usage: quiche_e2e_bench [--iters N] [--warmup N] [--concurrency N] [--h3-in-flight N] [--target-rps N] [--json] [--serve]");
                std::process::exit(0);
            }
            other if other.starts_with("--iters=") => {
                cfg.iters = parse_positive_usize("--iters", &other["--iters=".len()..])?;
            }
            other if other.starts_with("--warmup=") => {
                cfg.warmup = parse_usize_arg("--warmup", &other["--warmup=".len()..])?;
            }
            other if other.starts_with("--concurrency=") => {
                cfg.concurrency = parse_positive_usize("--concurrency", &other["--concurrency=".len()..])?;
            }
            other if other.starts_with("--h3-in-flight=") => {
                cfg.h3_in_flight = parse_positive_usize("--h3-in-flight", &other["--h3-in-flight=".len()..])?;
            }
            other if other.starts_with("--target-rps=") => {
                cfg.target_rps = Some(parse_positive_usize("--target-rps", &other["--target-rps=".len()..])?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

struct TempCertFiles {
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl TempCertFiles {
    fn generate() -> Result<Self, String> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).map_err(|e| format!("rcgen self-signed cert generation failed: {e}"))?;
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        let cert_path = dir.join(format!("quiche_e2e_{pid}.cert.pem"));
        let key_path = dir.join(format!("quiche_e2e_{pid}.key.pem"));
        std::fs::write(&cert_path, cert_pem).map_err(|e| format!("write cert pem: {e}"))?;
        std::fs::write(&key_path, key_pem).map_err(|e| format!("write key pem: {e}"))?;
        Ok(Self { cert_path, key_path })
    }
}

impl Drop for TempCertFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.cert_path);
        let _ = std::fs::remove_file(&self.key_path);
    }
}

fn configure_quic_common(cfg: &mut quiche::Config) -> Result<(), String> {
    cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL).map_err(|e| format!("set_application_protos: {e}"))?;
    cfg.set_max_idle_timeout(10_000);
    cfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    cfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    cfg.set_initial_max_data(16_000_000);
    cfg.set_initial_max_stream_data_bidi_local(1_048_576);
    cfg.set_initial_max_stream_data_bidi_remote(1_048_576);
    cfg.set_initial_max_stream_data_uni(1_048_576);
    cfg.set_initial_max_streams_bidi(256);
    cfg.set_initial_max_streams_uni(16);
    cfg.set_disable_active_migration(true);
    Ok(())
}

fn make_conn_id(seed: u64) -> [u8; quiche::MAX_CONN_ID_LEN] {
    let mut id = [0u8; quiche::MAX_CONN_ID_LEN];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (std::process::id() as u64);
    for chunk in id.chunks_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let bytes = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    id
}

struct ServerPeer {
    conn: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
    pending_bodies: HashMap<u64, usize>,
}

fn run_server() -> Result<(), String> {
    let certs = TempCertFiles::generate()?;
    let mut quic_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).map_err(|e| format!("quiche::Config::new: {e}"))?;
    quic_cfg.load_cert_chain_from_pem_file(certs.cert_path.to_str().ok_or("non-utf8 cert path")?).map_err(|e| format!("load_cert_chain_from_pem_file: {e}"))?;
    quic_cfg.load_priv_key_from_pem_file(certs.key_path.to_str().ok_or("non-utf8 key path")?).map_err(|e| format!("load_priv_key_from_pem_file: {e}"))?;
    configure_quic_common(&mut quic_cfg)?;
    let h3_cfg = quiche::h3::Config::new().map_err(|e| format!("h3::Config::new: {e}"))?;

    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind udp: {e}"))?;
    socket.set_nonblocking(true).map_err(|e| format!("set_nonblocking: {e}"))?;
    let local_addr = socket.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    println!("READY {local_addr}");
    let _ = std::io::stdout().flush();

    let mut peers: HashMap<Vec<u8>, ServerPeer> = HashMap::new();
    let mut recv_buf = [0u8; 65_535];
    let mut send_buf = [0u8; MAX_DATAGRAM_SIZE];
    let mut scid_seq = 1u64;

    loop {
        let mut did_work = false;
        loop {
            match socket.recv_from(&mut recv_buf) {
                Ok((len, from)) => {
                    did_work = true;
                    let pkt = &mut recv_buf[..len];
                    let hdr = match quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN) {
                        Ok(h) => h,
                        Err(_) => continue,
                    };
                    let dcid_key = hdr.dcid.as_ref().to_vec();
                    let peer = if peers.contains_key(&dcid_key) {
                        peers.get_mut(&dcid_key)
                    } else if hdr.ty == quiche::Type::Initial {
                        let scid_bytes = make_conn_id(scid_seq);
                        scid_seq = scid_seq.wrapping_add(1);
                        let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                        let Ok(conn) = quiche::accept(&scid, None, local_addr, from, &mut quic_cfg) else {
                            continue;
                        };
                        let key = scid_bytes.to_vec();
                        peers.insert(key.clone(), ServerPeer { conn, h3: None, pending_bodies: HashMap::new() });
                        peers.get_mut(&key)
                    } else {
                        None
                    };

                    if let Some(peer) = peer {
                        let recv_info = quiche::RecvInfo { from, to: local_addr };
                        let _ = peer.conn.recv(pkt, recv_info);
                        if peer.conn.is_established() && peer.h3.is_none() {
                            if let Ok(h3_conn) = quiche::h3::Connection::with_transport(&mut peer.conn, &h3_cfg) {
                                peer.h3 = Some(h3_conn);
                            }
                        }
                        if let Some(h3_conn) = peer.h3.as_mut() {
                            poll_server_h3(&mut peer.conn, h3_conn, &mut peer.pending_bodies);
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        let mut closed_keys = Vec::new();
        for (key, peer) in &mut peers {
            if let Some(timeout) = peer.conn.timeout() {
                if timeout.is_zero() {
                    peer.conn.on_timeout();
                    did_work = true;
                }
            }
            if let Some(h3_conn) = peer.h3.as_mut() {
                flush_pending_server_bodies(&mut peer.conn, h3_conn, &mut peer.pending_bodies);
            }
            loop {
                match peer.conn.send(&mut send_buf) {
                    Ok((written, send_info)) => {
                        did_work = true;
                        let _ = socket.send_to(&send_buf[..written], send_info.to);
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
            if peer.conn.is_closed() {
                closed_keys.push(key.clone());
            }
        }
        for key in closed_keys {
            peers.remove(&key);
        }

        if !did_work {
            thread::sleep(Duration::from_micros(50));
        }
    }
}

fn poll_server_h3(conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, pending_bodies: &mut HashMap<u64, usize>) {
    let mut scratch = [0u8; 4096];
    let resp_headers = [quiche::h3::Header::new(b":status", b"200"), quiche::h3::Header::new(b"content-type", b"application/json"), quiche::h3::Header::new(b"content-length", b"15")];
    loop {
        match h3.poll(conn) {
            Ok((stream_id, quiche::h3::Event::Headers { .. })) => {
                if h3.send_response(conn, stream_id, &resp_headers, false).is_ok() {
                    match h3.send_body(conn, stream_id, HEALTH_BODY, true) {
                        Ok(written) if written < HEALTH_BODY.len() => {
                            pending_bodies.insert(stream_id, written);
                        }
                        Ok(_) => {}
                        Err(quiche::h3::Error::Done) => {
                            pending_bodies.insert(stream_id, 0);
                        }
                        Err(_) => {}
                    }
                }
            }
            Ok((stream_id, quiche::h3::Event::Data)) => while h3.recv_body(conn, stream_id, &mut scratch).is_ok() {},
            Ok((_, quiche::h3::Event::Finished)) | Ok((_, quiche::h3::Event::Reset(_))) | Ok((_, quiche::h3::Event::PriorityUpdate)) | Ok((_, quiche::h3::Event::GoAway)) => {}
            Err(quiche::h3::Error::Done) => break,
            Err(_) => break,
        }
    }
}

fn flush_pending_server_bodies(conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, pending_bodies: &mut HashMap<u64, usize>) {
    let mut done = Vec::new();
    for (&stream_id, offset) in pending_bodies.iter_mut() {
        match h3.send_body(conn, stream_id, &HEALTH_BODY[*offset..], true) {
            Ok(written) => {
                *offset += written;
                if *offset >= HEALTH_BODY.len() {
                    done.push(stream_id);
                }
            }
            Err(quiche::h3::Error::Done) => {}
            Err(_) => done.push(stream_id),
        }
    }
    for sid in done {
        pending_bodies.remove(&sid);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_server_subprocess() -> Result<(ChildGuard, SocketAddr, u32), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let child = Command::new(exe).arg("--serve").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().map_err(|e| format!("spawn quiche server subprocess: {e}"))?;
    let mut guard = ChildGuard(child);
    let pid = guard.0.id();
    let stdout = guard.0.stdout.take().ok_or("missing server stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| format!("read READY line: {e}"))?;
    let addr_str = line.trim().strip_prefix("READY ").ok_or_else(|| format!("unexpected server READY line: '{}'", line.trim()))?;
    let addr: SocketAddr = addr_str.parse().map_err(|e| format!("parse server addr '{addr_str}': {e}"))?;
    Ok((guard, addr, pid))
}

struct InFlightReq {
    start: Instant,
    recorded: bool,
    status_ok: bool,
    body_len: usize,
}

fn drive_h3_phase(
    socket: &UdpSocket, local_addr: SocketAddr, conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, req_headers: &[quiche::h3::Header], count: usize, recorded: bool, h3_in_flight: usize,
    pacer: Option<&OpenLoopPacer>, stop_flag: &AtomicBool, recv_buf: &mut [u8], send_buf: &mut [u8], body_scratch: &mut [u8], latencies_ns: &mut Vec<u64>,
) -> Result<(), String> {
    let mut sent = 0usize;
    let mut completed = 0usize;
    let mut in_flight: HashMap<u64, InFlightReq> = HashMap::with_capacity(h3_in_flight);
    let mut pending_starts: VecDeque<Instant> = VecDeque::new();

    while completed < count && !stop_flag.load(Ordering::Relaxed) {
        while sent < count && (in_flight.len() + pending_starts.len()) < h3_in_flight {
            let start = if recorded {
                if let Some(p) = pacer {
                    p.wait_for_slot()
                } else {
                    Instant::now()
                }
            } else {
                Instant::now()
            };
            pending_starts.push_back(start);
            sent += 1;
        }

        while let Some(&start) = pending_starts.front() {
            match h3.send_request(conn, req_headers, true) {
                Ok(stream_id) => {
                    pending_starts.pop_front();
                    in_flight.insert(stream_id, InFlightReq { start, recorded, status_ok: false, body_len: 0 });
                }
                Err(quiche::h3::Error::StreamBlocked) | Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(format!("h3 send_request failed: {e}")),
            }
        }

        flush_client_packets(socket, conn, send_buf);
        let got_pkt = pump_client_recv(socket, local_addr, conn, recv_buf);
        if let Some(t) = conn.timeout() {
            if t.is_zero() {
                conn.on_timeout();
            }
        }

        let mut progressed = got_pkt;
        loop {
            match h3.poll(conn) {
                Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                    progressed = true;
                    if let Some(st) = in_flight.get_mut(&stream_id) {
                        for hdr in &list {
                            if hdr.name() == b":status" && hdr.value() == b"200" {
                                st.status_ok = true;
                            }
                        }
                    }
                }
                Ok((stream_id, quiche::h3::Event::Data)) => {
                    progressed = true;
                    while let Ok(read_n) = h3.recv_body(conn, stream_id, body_scratch) {
                        if let Some(st) = in_flight.get_mut(&stream_id) {
                            st.body_len += read_n;
                        }
                    }
                }
                Ok((stream_id, quiche::h3::Event::Finished)) => {
                    progressed = true;
                    if let Some(st) = in_flight.remove(&stream_id) {
                        if !st.status_ok || st.body_len != HEALTH_BODY.len() {
                            return Err(format!("invalid quiche H3 response on stream {stream_id}: status_ok={} body_len={}", st.status_ok, st.body_len));
                        }
                        if st.recorded {
                            latencies_ns.push(st.start.elapsed().as_nanos() as u64);
                        }
                        completed += 1;
                    }
                }
                Ok((stream_id, quiche::h3::Event::Reset(err))) => {
                    return Err(format!("quiche H3 stream {stream_id} reset with code {err}"));
                }
                Ok((_, quiche::h3::Event::PriorityUpdate)) | Ok((_, quiche::h3::Event::GoAway)) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(format!("h3 poll error: {e}")),
            }
        }

        if conn.is_closed() && completed < count {
            return Err("quiche connection closed before completing all requests".into());
        }
        if !progressed {
            thread::sleep(Duration::from_micros(25));
        }
    }
    Ok(())
}

fn run_client_worker(
    worker_id: usize, server_addr: SocketAddr, warmup: usize, iters: usize, h3_in_flight: usize, pacer: Option<Arc<OpenLoopPacer>>, gate: Arc<WarmupGate>, stop_flag: Arc<AtomicBool>, seq_gen: Arc<AtomicU64>,
) -> Result<(Vec<u64>, Instant), String> {
    let res: Result<(Vec<u64>, Instant), String> = (|| {
        let mut quic_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).map_err(|e| format!("client quiche::Config::new: {e}"))?;
        quic_cfg.verify_peer(false);
        configure_quic_common(&mut quic_cfg)?;
        let h3_cfg = quiche::h3::Config::new().map_err(|e| format!("client h3::Config::new: {e}"))?;

        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("client bind udp: {e}"))?;
        socket.set_nonblocking(true).map_err(|e| format!("client set_nonblocking: {e}"))?;
        let local_addr = socket.local_addr().map_err(|e| format!("client local_addr: {e}"))?;

        let seed = seq_gen.fetch_add(1, Ordering::Relaxed) + (worker_id as u64) * 997 + 1;
        let scid_bytes = make_conn_id(seed);
        let scid = quiche::ConnectionId::from_ref(&scid_bytes);
        let mut conn = quiche::connect(Some("localhost"), &scid, local_addr, server_addr, &mut quic_cfg).map_err(|e| format!("quiche::connect: {e}"))?;

        let mut recv_buf = [0u8; 65_535];
        let mut send_buf = [0u8; MAX_DATAGRAM_SIZE];
        let mut body_scratch = [0u8; 4096];

        // Complete QUIC + TLS 1.3 handshake before measuring.
        let handshake_deadline = Instant::now() + Duration::from_secs(10);
        let mut h3: Option<quiche::h3::Connection> = None;
        while h3.is_none() {
            if Instant::now() > handshake_deadline {
                return Err("quiche QUIC+TLS handshake timed out".into());
            }
            flush_client_packets(&socket, &mut conn, &mut send_buf);
            pump_client_recv(&socket, local_addr, &mut conn, &mut recv_buf);
            if let Some(t) = conn.timeout() {
                if t.is_zero() {
                    conn.on_timeout();
                }
            }
            if conn.is_established() {
                h3 = Some(quiche::h3::Connection::with_transport(&mut conn, &h3_cfg).map_err(|e| format!("h3::Connection::with_transport: {e}"))?);
                flush_client_packets(&socket, &mut conn, &mut send_buf);
                break;
            }
            if conn.is_closed() {
                return Err("quiche connection closed during handshake".into());
            }
            thread::sleep(Duration::from_micros(50));
        }

        let mut h3 = h3.ok_or("missing h3 connection")?;
        let req_headers = [quiche::h3::Header::new(b":method", b"GET"), quiche::h3::Header::new(b":scheme", b"https"), quiche::h3::Header::new(b":authority", b"localhost"), quiche::h3::Header::new(b":path", b"/health")];
        let mut latencies_ns = Vec::with_capacity(iters);

        if warmup > 0 {
            drive_h3_phase(&socket, local_addr, &mut conn, &mut h3, &req_headers, warmup, false, h3_in_flight, None, &stop_flag, &mut recv_buf, &mut send_buf, &mut body_scratch, &mut latencies_ns)?;
        }

        let Some(measured_start) = gate.arrive() else {
            return Err("warmup aborted by sibling worker".into());
        };
        if let Some(ref p) = pacer {
            p.arm(measured_start);
        }

        drive_h3_phase(&socket, local_addr, &mut conn, &mut h3, &req_headers, iters, true, h3_in_flight, pacer.as_deref(), &stop_flag, &mut recv_buf, &mut send_buf, &mut body_scratch, &mut latencies_ns)?;

        let _ = conn.close(true, 0, b"done");
        flush_client_packets(&socket, &mut conn, &mut send_buf);
        Ok((latencies_ns, measured_start))
    })();
    if res.is_err() {
        stop_flag.store(true, Ordering::Relaxed);
        gate.abort();
    }
    res
}

fn flush_client_packets(socket: &UdpSocket, conn: &mut quiche::Connection, send_buf: &mut [u8]) {
    loop {
        match conn.send(send_buf) {
            Ok((written, send_info)) => {
                let _ = socket.send_to(&send_buf[..written], send_info.to);
            }
            Err(quiche::Error::Done) => break,
            Err(_) => break,
        }
    }
}

fn pump_client_recv(socket: &UdpSocket, local_addr: SocketAddr, conn: &mut quiche::Connection, recv_buf: &mut [u8]) -> bool {
    let mut got_any = false;
    loop {
        match socket.recv_from(recv_buf) {
            Ok((len, from)) => {
                got_any = true;
                let recv_info = quiche::RecvInfo { from, to: local_addr };
                let _ = conn.recv(&mut recv_buf[..len], recv_info);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    got_any
}

fn run_bench(cfg: Config) -> Result<(), String> {
    let (_server_guard, server_addr, server_pid) = spawn_server_subprocess()?;

    let pacer = cfg.target_rps.map(|rps| Arc::new(OpenLoopPacer::new(rps)));
    let gate = Arc::new(WarmupGate::new(cfg.concurrency));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let seq_gen = Arc::new(AtomicU64::new(1));

    let mut handles = Vec::with_capacity(cfg.concurrency);
    for worker_id in 0..cfg.concurrency {
        let pacer_cl = pacer.clone();
        let gate_cl = gate.clone();
        let stop_cl = stop_flag.clone();
        let seq_cl = seq_gen.clone();
        let warmup = cfg.warmup;
        let iters = cfg.iters;
        let in_flight = cfg.h3_in_flight;
        handles.push(thread::spawn(move || run_client_worker(worker_id, server_addr, warmup, iters, in_flight, pacer_cl, gate_cl, stop_cl, seq_cl)));
    }

    let mut all_lat_ns = Vec::with_capacity(cfg.iters * cfg.concurrency);
    let mut measured_start: Option<Instant> = None;
    let mut first_err: Option<String> = None;
    for h in handles {
        match h.join() {
            Ok(Ok((mut v, t0))) => {
                measured_start.get_or_insert(t0);
                all_lat_ns.append(&mut v);
            }
            Ok(Err(e)) => {
                stop_flag.store(true, Ordering::Relaxed);
                gate.abort();
                first_err.get_or_insert_with(|| format!("quiche client worker error: {e}"));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Relaxed);
                gate.abort();
                first_err.get_or_insert_with(|| "quiche client worker panicked".to_string());
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }

    let elapsed = measured_start.map_or(Duration::ZERO, |t0| t0.elapsed());
    let server_mem: ProcessMem = measure_mem(Some(server_pid));
    let client_mem: ProcessMem = measure_mem(None);
    all_lat_ns.sort_unstable();
    let requests = all_lat_ns.len();
    let elapsed_ms = elapsed.as_secs_f64() * 1_000.0;
    let rps = if elapsed.as_secs_f64() > 0.0 { requests as f64 / elapsed.as_secs_f64() } else { 0.0 };
    let p50_us = percentile_us(&all_lat_ns, 0.50);
    let p95_us = percentile_us(&all_lat_ns, 0.95);
    let p99_us = percentile_us(&all_lat_ns, 0.99);
    let p999_us = percentile_us(&all_lat_ns, 0.999);
    let max_us = all_lat_ns.last().copied().unwrap_or(0) as f64 / 1_000.0;
    let mode = if cfg.target_rps.is_some() { "open-loop" } else { "closed-loop" };
    let stack = "quiche-h3-e2e";

    if cfg.json {
        println!(
            concat!(
                "{{\"schema_version\":1,\"iters\":{},\"warmup\":{},\"concurrency\":{},",
                "\"h3_in_flight\":{},\"target_rps\":{},\"rss_kib\":{},\"pss_kib\":{},",
                "\"stacks\":[{{\"stack\":\"{}\",\"protocol\":\"http/3\",\"load_mode\":\"{}\",",
                "\"isolation\":\"subprocess\",\"requests\":{},\"elapsed_ms\":{:.3},",
                "\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},",
                "\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{},",
                "\"server_rss_kib\":{},\"server_pss_kib\":{},\"client_rss_kib\":{},",
                "\"client_pss_kib\":{}}}]}}"
            ),
            cfg.iters,
            cfg.warmup,
            cfg.concurrency,
            cfg.h3_in_flight,
            cfg.target_rps.unwrap_or(0),
            client_mem.rss_kib,
            client_mem.pss_kib,
            stack,
            mode,
            requests,
            elapsed_ms,
            rps,
            p50_us,
            p95_us,
            p99_us,
            p999_us,
            max_us,
            server_mem.rss_kib,
            server_mem.pss_kib,
            server_mem.rss_kib,
            server_mem.pss_kib,
            client_mem.rss_kib,
            client_mem.pss_kib,
        );
    } else {
        println!("{:<18} {:<10} {:<11} {:>8} {:>10.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}", stack, "http/3", mode, requests, rps, p50_us, p95_us, p99_us, p999_us, max_us);
    }
    Ok(())
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if cfg.serve {
        if let Err(e) = run_server() {
            eprintln!("quiche server error: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if let Err(e) = run_bench(cfg) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
