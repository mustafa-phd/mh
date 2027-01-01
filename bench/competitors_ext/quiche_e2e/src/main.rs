//! Live encrypted QUIC + TLS 1.3 HTTP/3 loopback E2E benchmark for `cloudflare/quiche`.
//!
//! Spawns a subprocess `quiche` UDP HTTP/3 server (`--serve`) with an ephemeral self-signed TLS
//! certificate and drives real encrypted QUIC + TLS 1.3 workloads from concurrent client workers
//! using an event-driven `poll(2)` loop (no fixed sleep polling), reporting RPS,
//! p50/p95/p99/p99.9/max latency, and server/client RSS/PSS in the shared `e2e_servers` JSON schema.
//!
//! Supported workloads (`--workload`):
//! - `h3-1rtt`: Multiplexed 1-RTT HTTP/3 GET `/health`.
//! - `h3-0rtt`: 0-RTT session-ticket resumed HTTP/3 GET `/health` (early data).
//! - `h3-dgram`: RFC 9297 HTTP/3 DATAGRAM echo round-trip.
//! - `wt`: WebTransport over HTTP/3 Extended CONNECT session + datagram echo round-trip.
//! - `all` (default): Runs all four workloads against the same server subprocess.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use quiche::h3::NameValue;

const MAX_DATAGRAM_SIZE: usize = 1350;
const HEALTH_BODY: &[u8] = br#"{"status":"ok"}"#;
const DGRAM_PAYLOAD: &[u8] = b"quiche-dgram-echo-payload";

#[path = "../../common/proc_metrics.rs"]
mod proc_metrics;
use proc_metrics::{percentile_us, read_proc_pss_kib, read_proc_rss_kib, scheduled_instant, PeakMemSample, PeakProcMemSampler};

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn wait_udp_readable(socket: &UdpSocket, timeout: Option<Duration>) {
    use std::ffi::c_void;
    use std::os::unix::io::AsRawFd;

    if matches!(timeout, Some(d) if d.is_zero()) {
        return;
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    const POLLIN: i16 = 0x0001;

    unsafe extern "C" {
        fn ppoll(fds: *mut PollFd, nfds: u64, tmo_p: *const Timespec, sigmask: *const c_void) -> i32;
    }

    let capped = timeout.unwrap_or(Duration::from_millis(20)).min(Duration::from_millis(50));
    let ts = Timespec { tv_sec: capped.as_secs() as i64, tv_nsec: capped.subsec_nanos() as i64 };
    let mut pfd = PollFd { fd: socket.as_raw_fd(), events: POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid stack-allocated `PollFd` for 1 descriptor and `ts` is a valid `Timespec`.
    let _ = unsafe { ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
}

#[cfg(all(unix, not(all(target_os = "linux", target_pointer_width = "64"))))]
fn wait_udp_readable(socket: &UdpSocket, timeout: Option<Duration>) {
    use std::os::unix::io::AsRawFd;

    if matches!(timeout, Some(d) if d.is_zero()) {
        return;
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    #[cfg(target_os = "linux")]
    type Nfds = u64;
    #[cfg(not(target_os = "linux"))]
    type Nfds = u32;

    const POLLIN: i16 = 0x0001;

    unsafe extern "C" {
        fn poll(fds: *mut PollFd, nfds: Nfds, timeout: i32) -> i32;
    }

    let timeout_ms = match timeout {
        None => 20,
        Some(d) => d.as_millis().clamp(1, 50) as i32,
    };
    let mut pfd = PollFd { fd: socket.as_raw_fd(), events: POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid stack-allocated `PollFd` for 1 descriptor.
    let _ = unsafe { poll(&mut pfd, 1, timeout_ms) };
}

#[cfg(not(unix))]
fn wait_udp_readable(_socket: &UdpSocket, timeout: Option<Duration>) {
    let wait = timeout.unwrap_or(Duration::from_millis(1)).min(Duration::from_millis(1));
    if !wait.is_zero() {
        thread::sleep(wait);
    }
}

fn min_timeout(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn handle_timeout(conn: &mut quiche::Connection) -> bool {
    if let Some(t) = conn.timeout()
        && t.is_zero()
    {
        conn.on_timeout();
        return true;
    }
    false
}

#[derive(Clone, Copy, Debug, Default)]
struct ProcessMem {
    rss_kib: u64,
    pss_kib: u64,
}

fn measure_mem(pid: Option<u32>) -> ProcessMem {
    ProcessMem { rss_kib: read_proc_rss_kib(pid), pss_kib: read_proc_pss_kib(pid) }
}

fn paced_wait(measured_start: Instant, worker_id: usize, iter_idx: usize, concurrency: usize, target_rps: usize) -> Instant {
    let due = scheduled_instant(measured_start, worker_id, iter_idx, concurrency, target_rps);
    let now = Instant::now();
    if due > now {
        thread::sleep(due - now);
    }
    due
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Workload {
    H3OneRtt,
    H3ZeroRtt,
    H3Dgram,
    WebTransport,
}

impl Workload {
    fn stack_name(self) -> &'static str {
        match self {
            Self::H3OneRtt => "quiche-h3-e2e",
            Self::H3ZeroRtt => "quiche-h3-0rtt-e2e",
            Self::H3Dgram => "quiche-h3-dgram-e2e",
            Self::WebTransport => "quiche-wt-e2e",
        }
    }

    fn protocol_name(self) -> &'static str {
        match self {
            Self::H3OneRtt => "http/3",
            Self::H3ZeroRtt => "http/3-0rtt",
            Self::H3Dgram => "http/3-dgram",
            Self::WebTransport => "webtransport-h3",
        }
    }
}

fn parse_workloads(raw: &str) -> Result<Vec<Workload>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match item {
            "all" => return Ok(vec![Workload::H3OneRtt, Workload::H3ZeroRtt, Workload::H3Dgram, Workload::WebTransport]),
            "h3-1rtt" | "h3" => out.push(Workload::H3OneRtt),
            "h3-0rtt" | "0rtt" => out.push(Workload::H3ZeroRtt),
            "h3-dgram" | "dgram" => out.push(Workload::H3Dgram),
            "wt" | "webtransport" => out.push(Workload::WebTransport),
            other => return Err(format!("unknown workload '{other}' (expected all|h3-1rtt|h3-0rtt|h3-dgram|wt)")),
        }
    }
    if out.is_empty() {
        return Err("empty --workload value".into());
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct Config {
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h3_in_flight: usize,
    target_rps: Option<usize>,
    workloads: Vec<Workload>,
    json: bool,
    serve: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self { iters: 200, warmup: 16, concurrency: 4, h3_in_flight: 4, target_rps: None, workloads: vec![Workload::H3OneRtt, Workload::H3ZeroRtt, Workload::H3Dgram, Workload::WebTransport], json: false, serve: false }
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
            "--workload" => cfg.workloads = parse_workloads(&next_arg_value(&mut args, "--workload")?)?,
            "--json" => cfg.json = true,
            "--serve" => cfg.serve = true,
            "-h" | "--help" => {
                println!("Usage: quiche_e2e_bench [--iters N] [--warmup N] [--concurrency N] [--h3-in-flight N] [--target-rps N] [--workload all|h3-1rtt|h3-0rtt|h3-dgram|wt] [--json] [--serve]");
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
            other if other.starts_with("--workload=") => {
                cfg.workloads = parse_workloads(&other["--workload=".len()..])?;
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
    cfg.enable_early_data();
    cfg.enable_dgram(true, 1024, 1024);
    Ok(())
}

fn configure_h3_common() -> Result<quiche::h3::Config, String> {
    let mut h3_cfg = quiche::h3::Config::new().map_err(|e| format!("h3::Config::new: {e}"))?;
    h3_cfg.enable_extended_connect(true);
    Ok(h3_cfg)
}

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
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
    drop(certs);
    configure_quic_common(&mut quic_cfg)?;
    let h3_cfg = configure_h3_common()?;

    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind udp: {e}"))?;
    socket.set_nonblocking(true).map_err(|e| format!("set_nonblocking: {e}"))?;
    let local_addr = socket.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    println!("READY {local_addr}");
    let _ = std::io::stdout().flush();

    let mut peers: HashMap<Vec<u8>, ServerPeer> = HashMap::new();
    let mut recv_buf = [0u8; 65_535];
    let mut send_buf = [0u8; MAX_DATAGRAM_SIZE];
    let mut dgram_buf = [0u8; MAX_DATAGRAM_SIZE];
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
                        if (peer.conn.is_established() || peer.conn.is_in_early_data())
                            && peer.h3.is_none()
                            && let Ok(h3_conn) = quiche::h3::Connection::with_transport(&mut peer.conn, &h3_cfg)
                        {
                            peer.h3 = Some(h3_conn);
                        }
                        if let Some(h3_conn) = peer.h3.as_mut() {
                            poll_server_h3(&mut peer.conn, h3_conn, &mut peer.pending_bodies);
                        }
                        while let Ok(n) = peer.conn.dgram_recv(&mut dgram_buf) {
                            let _ = peer.conn.dgram_send(&dgram_buf[..n]);
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        let mut closed_keys = Vec::new();
        let mut min_timeout: Option<Duration> = None;
        for (key, peer) in &mut peers {
            if handle_timeout(&mut peer.conn) {
                did_work = true;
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
            if let Some(t) = peer.conn.timeout() {
                min_timeout = Some(match min_timeout {
                    Some(cur) => cur.min(t),
                    None => t,
                });
            }
            if peer.conn.is_closed() {
                closed_keys.push(key.clone());
            }
        }
        for key in closed_keys {
            peers.remove(&key);
        }

        if !did_work {
            wait_udp_readable(&socket, min_timeout);
        }
    }
}

fn poll_server_h3(conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, pending_bodies: &mut HashMap<u64, usize>) {
    let mut scratch = [0u8; 4096];
    let resp_headers = [quiche::h3::Header::new(b":status", b"200"), quiche::h3::Header::new(b"content-type", b"application/json"), quiche::h3::Header::new(b"content-length", b"15")];
    let wt_headers = [quiche::h3::Header::new(b":status", b"200")];
    loop {
        match h3.poll(conn) {
            Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                let mut is_wt_connect = false;
                let mut is_connect = false;
                for hdr in &list {
                    if hdr.name() == b":method" && hdr.value() == b"CONNECT" {
                        is_connect = true;
                    } else if hdr.name() == b":protocol" && hdr.value() == b"webtransport" {
                        is_wt_connect = true;
                    }
                }
                if is_connect && is_wt_connect {
                    let _ = h3.send_response(conn, stream_id, &wt_headers, false);
                } else if h3.send_response(conn, stream_id, &resp_headers, false).is_ok() {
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

struct ClientIo {
    socket: UdpSocket,
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    recv_buf: Vec<u8>,
    send_buf: [u8; MAX_DATAGRAM_SIZE],
    body_scratch: [u8; 4096],
}

impl ClientIo {
    fn new(server_addr: SocketAddr) -> Result<Self, String> {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("client bind udp: {e}"))?;
        socket.set_nonblocking(true).map_err(|e| format!("client set_nonblocking: {e}"))?;
        let local_addr = socket.local_addr().map_err(|e| format!("client local_addr: {e}"))?;
        Ok(Self { socket, local_addr, server_addr, recv_buf: vec![0u8; 65_535], send_buf: [0u8; MAX_DATAGRAM_SIZE], body_scratch: [0u8; 4096] })
    }

    fn flush(&mut self, conn: &mut quiche::Connection) {
        loop {
            match conn.send(&mut self.send_buf) {
                Ok((written, send_info)) => {
                    let _ = self.socket.send_to(&self.send_buf[..written], send_info.to);
                }
                Err(quiche::Error::Done) => break,
                Err(_) => break,
            }
        }
    }

    fn pump_recv(&mut self, conn: &mut quiche::Connection) -> bool {
        let mut got_any = false;
        loop {
            match self.socket.recv_from(&mut self.recv_buf) {
                Ok((len, from)) => {
                    got_any = true;
                    let recv_info = quiche::RecvInfo { from, to: self.local_addr };
                    let _ = conn.recv(&mut self.recv_buf[..len], recv_info);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        got_any
    }

    fn wait_readable(&self, timeout: Option<Duration>) {
        wait_udp_readable(&self.socket, timeout);
    }
}

struct InFlightReq {
    start: Instant,
    recorded: bool,
    status_ok: bool,
    body_len: usize,
}

struct PhaseOpts<'a> {
    count: usize,
    recorded: bool,
    h3_in_flight: usize,
    measured_start: Instant,
    worker_id: usize,
    concurrency: usize,
    target_rps: usize,
    stop_flag: &'a AtomicBool,
}

fn establish_client_h3(io: &mut ClientIo, quic_cfg: &mut quiche::Config, h3_cfg: &quiche::h3::Config, seed: u64) -> Result<(quiche::Connection, quiche::h3::Connection), String> {
    let scid_bytes = make_conn_id(seed);
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some("localhost"), &scid, io.local_addr, io.server_addr, quic_cfg).map_err(|e| format!("quiche::connect: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if Instant::now() > deadline {
            return Err("quiche QUIC+TLS handshake timed out".into());
        }
        io.flush(&mut conn);
        let got_pkt = io.pump_recv(&mut conn);
        handle_timeout(&mut conn);
        if conn.is_established() {
            let h3 = quiche::h3::Connection::with_transport(&mut conn, h3_cfg).map_err(|e| format!("h3::Connection::with_transport: {e}"))?;
            io.flush(&mut conn);
            return Ok((conn, h3));
        }
        if conn.is_closed() {
            return Err("quiche connection closed during handshake".into());
        }
        if !got_pkt {
            io.wait_readable(conn.timeout());
        }
    }
}

fn drive_h3_phase(io: &mut ClientIo, conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, req_headers: &[quiche::h3::Header], opts: &PhaseOpts<'_>, latencies_ns: &mut Vec<u64>) -> Result<(), String> {
    let mut sent = 0usize;
    let mut completed = 0usize;
    let mut in_flight: HashMap<u64, InFlightReq> = HashMap::with_capacity(opts.h3_in_flight);
    let mut pending_starts: VecDeque<Instant> = VecDeque::new();

    let target_rps = if opts.recorded { opts.target_rps } else { 0 };
    while completed < opts.count && !opts.stop_flag.load(Ordering::Relaxed) {
        while sent < opts.count && (in_flight.len() + pending_starts.len()) < opts.h3_in_flight {
            let start = if target_rps > 0 {
                let due = scheduled_instant(opts.measured_start, opts.worker_id, sent, opts.concurrency, target_rps);
                if due > Instant::now() {
                    break;
                }
                due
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
                    in_flight.insert(stream_id, InFlightReq { start, recorded: opts.recorded, status_ok: false, body_len: 0 });
                }
                Err(quiche::h3::Error::StreamBlocked) | Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(format!("h3 send_request failed: {e}")),
            }
        }

        io.flush(conn);
        let got_pkt = io.pump_recv(conn);
        let timed_out = handle_timeout(conn);

        let mut progressed = got_pkt || timed_out;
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
                    while let Ok(read_n) = h3.recv_body(conn, stream_id, &mut io.body_scratch) {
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

        if conn.is_closed() && completed < opts.count {
            return Err("quiche connection closed before completing all requests".into());
        }
        if !progressed {
            let pace_timeout = if target_rps > 0 && sent < opts.count && (in_flight.len() + pending_starts.len()) < opts.h3_in_flight {
                let next_due = scheduled_instant(opts.measured_start, opts.worker_id, sent, opts.concurrency, target_rps);
                Some(next_due.saturating_duration_since(Instant::now()))
            } else {
                None
            };
            io.wait_readable(min_timeout(conn.timeout(), pace_timeout));
        }
    }
    Ok(())
}

fn fetch_session_ticket(io: &mut ClientIo, quic_cfg: &mut quiche::Config, h3_cfg: &quiche::h3::Config, seed: u64) -> Result<Vec<u8>, String> {
    let (mut conn, mut h3) = establish_client_h3(io, quic_cfg, h3_cfg, seed)?;
    let req_headers = [quiche::h3::Header::new(b":method", b"GET"), quiche::h3::Header::new(b":scheme", b"https"), quiche::h3::Header::new(b":authority", b"localhost"), quiche::h3::Header::new(b":path", b"/health")];
    let _ = h3.send_request(&mut conn, &req_headers, true).map_err(|e| format!("ticket probe send_request: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ticket: Option<Vec<u8>> = None;
    while ticket.is_none() {
        if Instant::now() > deadline {
            return Err("timed out waiting for TLS 1.3 NewSessionTicket".into());
        }
        io.flush(&mut conn);
        let got_pkt = io.pump_recv(&mut conn);
        handle_timeout(&mut conn);
        while let Ok((sid, ev)) = h3.poll(&mut conn) {
            if let quiche::h3::Event::Data = ev {
                while h3.recv_body(&mut conn, sid, &mut io.body_scratch).is_ok() {}
            }
        }
        if let Some(sess) = conn.session() {
            ticket = Some(sess.to_vec());
            break;
        }
        if !got_pkt {
            io.wait_readable(conn.timeout());
        }
    }
    let _ = conn.close(true, 0, b"ticket-done");
    io.flush(&mut conn);
    ticket.ok_or_else(|| "missing TLS 1.3 session ticket".into())
}

fn drive_h3_0rtt_once(io: &mut ClientIo, quic_cfg: &mut quiche::Config, h3_cfg: &quiche::h3::Config, ticket: &[u8], seed: u64, req_headers: &[quiche::h3::Header]) -> Result<(), String> {
    let scid_bytes = make_conn_id(seed);
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some("localhost"), &scid, io.local_addr, io.server_addr, quic_cfg).map_err(|e| format!("0rtt connect: {e}"))?;
    conn.set_session(ticket).map_err(|e| format!("0rtt set_session: {e}"))?;
    io.flush(&mut conn);
    if !conn.is_in_early_data() {
        return Err("quiche 0-RTT connection did not enter early data after set_session".into());
    }
    let mut h3 = quiche::h3::Connection::with_transport(&mut conn, h3_cfg).map_err(|e| format!("0rtt h3::with_transport: {e}"))?;
    let sid = h3.send_request(&mut conn, req_headers, true).map_err(|e| format!("0rtt send_request: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut status_ok = false;
    let mut body_len = 0usize;
    loop {
        if Instant::now() > deadline {
            return Err("quiche 0-RTT request timed out".into());
        }
        io.flush(&mut conn);
        let got_pkt = io.pump_recv(&mut conn);
        handle_timeout(&mut conn);
        let mut progressed = got_pkt;
        loop {
            match h3.poll(&mut conn) {
                Ok((s, quiche::h3::Event::Headers { list, .. })) if s == sid => {
                    progressed = true;
                    for hdr in &list {
                        if hdr.name() == b":status" && hdr.value() == b"200" {
                            status_ok = true;
                        }
                    }
                }
                Ok((s, quiche::h3::Event::Data)) if s == sid => {
                    progressed = true;
                    while let Ok(n) = h3.recv_body(&mut conn, s, &mut io.body_scratch) {
                        body_len += n;
                    }
                }
                Ok((s, quiche::h3::Event::Finished)) if s == sid => {
                    let _ = conn.close(true, 0, b"0rtt-done");
                    io.flush(&mut conn);
                    if !status_ok || body_len != HEALTH_BODY.len() {
                        return Err(format!("invalid 0-RTT H3 response: status_ok={status_ok} body_len={body_len}"));
                    }
                    return Ok(());
                }
                Ok((s, quiche::h3::Event::Reset(err))) if s == sid => {
                    return Err(format!("0-RTT stream {s} reset with code {err}"));
                }
                Ok(_) => progressed = true,
                Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(format!("0-RTT h3 poll error: {e}")),
            }
        }
        if conn.is_closed() {
            return Err("quiche 0-RTT connection closed before response finished".into());
        }
        if !progressed {
            io.wait_readable(conn.timeout());
        }
    }
}

fn drive_dgram_phase(io: &mut ClientIo, conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection, quarter_stream_id: u64, opts: &PhaseOpts<'_>, latencies_ns: &mut Vec<u64>) -> Result<(), String> {
    let mut quarter_prefix = Vec::with_capacity(8);
    encode_varint(quarter_stream_id, &mut quarter_prefix);
    let expected_len = quarter_prefix.len() + 8 + DGRAM_PAYLOAD.len();
    let max_in_flight = opts.h3_in_flight.max(1);
    let mut frame = Vec::with_capacity(expected_len);
    let mut dgram_in = [0u8; MAX_DATAGRAM_SIZE];
    let mut in_flight: HashMap<u64, Instant> = HashMap::with_capacity(max_in_flight);
    let target_rps = if opts.recorded { opts.target_rps } else { 0 };
    let mut sent = 0usize;
    let mut completed = 0usize;
    let mut last_progress = Instant::now();

    while completed < opts.count && !opts.stop_flag.load(Ordering::Relaxed) {
        let mut progressed = false;
        while sent < opts.count && in_flight.len() < max_in_flight {
            let start = if target_rps > 0 {
                let due = scheduled_instant(opts.measured_start, opts.worker_id, sent, opts.concurrency, target_rps);
                if due > Instant::now() {
                    break;
                }
                due
            } else {
                Instant::now()
            };
            frame.clear();
            frame.extend_from_slice(&quarter_prefix);
            frame.extend_from_slice(&(sent as u64).to_le_bytes());
            frame.extend_from_slice(DGRAM_PAYLOAD);
            match conn.dgram_send(&frame) {
                Ok(()) => {
                    in_flight.insert(sent as u64, start);
                    sent += 1;
                    progressed = true;
                    last_progress = Instant::now();
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(format!("dgram_send failed: {e}")),
            }
        }

        io.flush(conn);
        let got_pkt = io.pump_recv(conn);
        let timed_out = handle_timeout(conn);
        progressed |= got_pkt || timed_out;
        while h3.poll(conn).is_ok() {
            progressed = true;
        }
        while let Ok(n) = conn.dgram_recv(&mut dgram_in) {
            progressed = true;
            if n == expected_len && dgram_in[..quarter_prefix.len()] == quarter_prefix[..] && &dgram_in[quarter_prefix.len() + 8..n] == DGRAM_PAYLOAD {
                let mut seq_bytes = [0u8; 8];
                seq_bytes.copy_from_slice(&dgram_in[quarter_prefix.len()..quarter_prefix.len() + 8]);
                let seq = u64::from_le_bytes(seq_bytes);
                if let Some(start) = in_flight.remove(&seq) {
                    if opts.recorded {
                        latencies_ns.push(start.elapsed().as_nanos() as u64);
                    }
                    completed += 1;
                    last_progress = Instant::now();
                }
            }
        }
        io.flush(conn);

        if !in_flight.is_empty() && last_progress.elapsed() > Duration::from_secs(5) {
            return Err(format!("timed out waiting for datagram echo (completed={completed}/{} in_flight={})", opts.count, in_flight.len()));
        }
        if conn.is_closed() && completed < opts.count {
            return Err("quiche connection closed during datagram echo".into());
        }
        if !progressed {
            let pace_timeout = if target_rps > 0 && sent < opts.count && in_flight.len() < max_in_flight {
                let next_due = scheduled_instant(opts.measured_start, opts.worker_id, sent, opts.concurrency, target_rps);
                Some(next_due.saturating_duration_since(Instant::now()))
            } else {
                None
            };
            io.wait_readable(min_timeout(conn.timeout(), pace_timeout));
        }
    }
    Ok(())
}

fn open_webtransport_session(io: &mut ClientIo, conn: &mut quiche::Connection, h3: &mut quiche::h3::Connection) -> Result<u64, String> {
    let wt_req = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"webtransport"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", b"/wt"),
    ];
    let sid = h3.send_request(conn, &wt_req, false).map_err(|e| format!("webtransport CONNECT send_request: {e}"))?;
    io.flush(conn);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Instant::now() > deadline {
            return Err("timed out waiting for WebTransport CONNECT 200".into());
        }
        let got_pkt = io.pump_recv(conn);
        handle_timeout(conn);
        let mut progressed = got_pkt;
        loop {
            match h3.poll(conn) {
                Ok((s, quiche::h3::Event::Headers { list, .. })) if s == sid => {
                    for hdr in &list {
                        if hdr.name() == b":status" && hdr.value() == b"200" {
                            return Ok(sid);
                        }
                    }
                    return Err("WebTransport CONNECT returned non-200 status".into());
                }
                Ok((s, quiche::h3::Event::Reset(err))) if s == sid => {
                    return Err(format!("WebTransport CONNECT stream {s} reset with code {err}"));
                }
                Ok(_) => progressed = true,
                Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(format!("WebTransport h3 poll error: {e}")),
            }
        }
        io.flush(conn);
        if conn.is_closed() {
            return Err("quiche connection closed during WebTransport CONNECT".into());
        }
        if !progressed {
            io.wait_readable(conn.timeout());
        }
    }
}

struct WorkerArgs {
    workload: Workload,
    worker_id: usize,
    concurrency: usize,
    server_addr: SocketAddr,
    warmup: usize,
    iters: usize,
    h3_in_flight: usize,
    target_rps: usize,
    gate: Arc<WarmupGate>,
    stop_flag: Arc<AtomicBool>,
    seq_gen: Arc<AtomicU64>,
}

fn run_client_worker(args: WorkerArgs) -> Result<(Vec<u64>, Instant), String> {
    let res: Result<(Vec<u64>, Instant), String> = (|| {
        let mut quic_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).map_err(|e| format!("client quiche::Config::new: {e}"))?;
        quic_cfg.verify_peer(false);
        configure_quic_common(&mut quic_cfg)?;
        let h3_cfg = configure_h3_common()?;
        let mut io = ClientIo::new(args.server_addr)?;

        let req_headers = [quiche::h3::Header::new(b":method", b"GET"), quiche::h3::Header::new(b":scheme", b"https"), quiche::h3::Header::new(b":authority", b"localhost"), quiche::h3::Header::new(b":path", b"/health")];
        let mut latencies_ns = Vec::with_capacity(args.iters);
        let next_seed = || args.seq_gen.fetch_add(1, Ordering::Relaxed) + (args.worker_id as u64) * 997 + 1;

        match args.workload {
            Workload::H3OneRtt => {
                let (mut conn, mut h3) = establish_client_h3(&mut io, &mut quic_cfg, &h3_cfg, next_seed())?;
                if args.warmup > 0 {
                    let opts = PhaseOpts {
                        count: args.warmup,
                        recorded: false,
                        h3_in_flight: args.h3_in_flight,
                        measured_start: Instant::now(),
                        worker_id: args.worker_id,
                        concurrency: args.concurrency,
                        target_rps: 0,
                        stop_flag: &args.stop_flag,
                    };
                    drive_h3_phase(&mut io, &mut conn, &mut h3, &req_headers, &opts, &mut latencies_ns)?;
                }
                let Some(measured_start) = args.gate.arrive() else {
                    return Err("warmup aborted by sibling worker".into());
                };
                let opts = PhaseOpts {
                    count: args.iters,
                    recorded: true,
                    h3_in_flight: args.h3_in_flight,
                    measured_start,
                    worker_id: args.worker_id,
                    concurrency: args.concurrency,
                    target_rps: args.target_rps,
                    stop_flag: &args.stop_flag,
                };
                drive_h3_phase(&mut io, &mut conn, &mut h3, &req_headers, &opts, &mut latencies_ns)?;
                let _ = conn.close(true, 0, b"done");
                io.flush(&mut conn);
                Ok((latencies_ns, measured_start))
            }
            Workload::H3ZeroRtt => {
                let ticket = fetch_session_ticket(&mut io, &mut quic_cfg, &h3_cfg, next_seed())?;
                for _ in 0..args.warmup {
                    if args.stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    drive_h3_0rtt_once(&mut io, &mut quic_cfg, &h3_cfg, &ticket, next_seed(), &req_headers)?;
                }
                let Some(measured_start) = args.gate.arrive() else {
                    return Err("warmup aborted by sibling worker".into());
                };
                for iter_idx in 0..args.iters {
                    if args.stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let start = if args.target_rps > 0 { paced_wait(measured_start, args.worker_id, iter_idx, args.concurrency, args.target_rps) } else { Instant::now() };
                    drive_h3_0rtt_once(&mut io, &mut quic_cfg, &h3_cfg, &ticket, next_seed(), &req_headers)?;
                    latencies_ns.push(start.elapsed().as_nanos() as u64);
                }
                Ok((latencies_ns, measured_start))
            }
            Workload::H3Dgram => {
                let (mut conn, mut h3) = establish_client_h3(&mut io, &mut quic_cfg, &h3_cfg, next_seed())?;
                if conn.dgram_max_writable_len().is_none() {
                    return Err("peer did not enable QUIC DATAGRAM transport extension".into());
                }
                if args.warmup > 0 {
                    let opts = PhaseOpts {
                        count: args.warmup,
                        recorded: false,
                        h3_in_flight: 1,
                        measured_start: Instant::now(),
                        worker_id: args.worker_id,
                        concurrency: args.concurrency,
                        target_rps: 0,
                        stop_flag: &args.stop_flag,
                    };
                    drive_dgram_phase(&mut io, &mut conn, &mut h3, 0, &opts, &mut latencies_ns)?;
                }
                let Some(measured_start) = args.gate.arrive() else {
                    return Err("warmup aborted by sibling worker".into());
                };
                let opts = PhaseOpts {
                    count: args.iters,
                    recorded: true,
                    h3_in_flight: if args.target_rps > 0 { args.h3_in_flight } else { 1 },
                    measured_start,
                    worker_id: args.worker_id,
                    concurrency: args.concurrency,
                    target_rps: args.target_rps,
                    stop_flag: &args.stop_flag,
                };
                drive_dgram_phase(&mut io, &mut conn, &mut h3, 0, &opts, &mut latencies_ns)?;
                let _ = conn.close(true, 0, b"done");
                io.flush(&mut conn);
                Ok((latencies_ns, measured_start))
            }
            Workload::WebTransport => {
                let (mut conn, mut h3) = establish_client_h3(&mut io, &mut quic_cfg, &h3_cfg, next_seed())?;
                let session_sid = open_webtransport_session(&mut io, &mut conn, &mut h3)?;
                let quarter_sid = session_sid / 4;
                if args.warmup > 0 {
                    let opts = PhaseOpts {
                        count: args.warmup,
                        recorded: false,
                        h3_in_flight: 1,
                        measured_start: Instant::now(),
                        worker_id: args.worker_id,
                        concurrency: args.concurrency,
                        target_rps: 0,
                        stop_flag: &args.stop_flag,
                    };
                    drive_dgram_phase(&mut io, &mut conn, &mut h3, quarter_sid, &opts, &mut latencies_ns)?;
                }
                let Some(measured_start) = args.gate.arrive() else {
                    return Err("warmup aborted by sibling worker".into());
                };
                let opts = PhaseOpts {
                    count: args.iters,
                    recorded: true,
                    h3_in_flight: if args.target_rps > 0 { args.h3_in_flight } else { 1 },
                    measured_start,
                    worker_id: args.worker_id,
                    concurrency: args.concurrency,
                    target_rps: args.target_rps,
                    stop_flag: &args.stop_flag,
                };
                drive_dgram_phase(&mut io, &mut conn, &mut h3, quarter_sid, &opts, &mut latencies_ns)?;
                let _ = conn.close(true, 0, b"done");
                io.flush(&mut conn);
                Ok((latencies_ns, measured_start))
            }
        }
    })();
    if res.is_err() {
        args.stop_flag.store(true, Ordering::Relaxed);
        args.gate.abort();
    }
    res
}

struct StackStats {
    stack: &'static str,
    protocol: &'static str,
    mode: &'static str,
    requests: usize,
    elapsed_ms: f64,
    rps: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
    server_mem: ProcessMem,
    client_mem: ProcessMem,
}

fn run_single_workload(cfg: &Config, workload: Workload, server_addr: SocketAddr, server_pid: u32, seq_gen: &Arc<AtomicU64>) -> Result<StackStats, String> {
    let gate = Arc::new(WarmupGate::new(cfg.concurrency + 1));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let target_rps = cfg.target_rps.unwrap_or(0);

    let mut handles = Vec::with_capacity(cfg.concurrency);
    for worker_id in 0..cfg.concurrency {
        let args = WorkerArgs {
            workload,
            worker_id,
            concurrency: cfg.concurrency,
            server_addr,
            warmup: cfg.warmup,
            iters: cfg.iters,
            h3_in_flight: cfg.h3_in_flight,
            target_rps,
            gate: gate.clone(),
            stop_flag: stop_flag.clone(),
            seq_gen: seq_gen.clone(),
        };
        handles.push(thread::spawn(move || run_client_worker(args)));
    }

    let measured_gate_start = gate.arrive();
    let mem_sampler = PeakProcMemSampler::start(Some(server_pid));
    let mut all_lat_ns = Vec::with_capacity(cfg.iters * cfg.concurrency);
    let mut measured_start = measured_gate_start;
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
                first_err.get_or_insert_with(|| format!("quiche client worker ({}) error: {e}", workload.stack_name()));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Relaxed);
                gate.abort();
                first_err.get_or_insert_with(|| format!("quiche client worker ({}) panicked", workload.stack_name()));
            }
        }
    }
    let peak_mem: PeakMemSample = mem_sampler.finish_all();
    if let Some(e) = first_err {
        return Err(e);
    }

    let elapsed = measured_start.map_or(Duration::ZERO, |t0| t0.elapsed());
    let server_mem = ProcessMem { rss_kib: peak_mem.server_rss_kib, pss_kib: peak_mem.server_pss_kib };
    let client_mem = ProcessMem { rss_kib: peak_mem.client_rss_kib, pss_kib: peak_mem.client_pss_kib };
    all_lat_ns.sort_unstable();
    let requests = all_lat_ns.len();
    let elapsed_ms = elapsed.as_secs_f64() * 1_000.0;
    let rps = if elapsed.as_secs_f64() > 0.0 { requests as f64 / elapsed.as_secs_f64() } else { 0.0 };
    Ok(StackStats {
        stack: workload.stack_name(),
        protocol: workload.protocol_name(),
        mode: if cfg.target_rps.is_some() { "open-loop" } else { "closed-loop" },
        requests,
        elapsed_ms,
        rps,
        p50_us: percentile_us(&all_lat_ns, 0.50),
        p95_us: percentile_us(&all_lat_ns, 0.95),
        p99_us: percentile_us(&all_lat_ns, 0.99),
        p999_us: percentile_us(&all_lat_ns, 0.999),
        max_us: all_lat_ns.last().copied().unwrap_or(0) as f64 / 1_000.0,
        server_mem,
        client_mem,
    })
}

fn run_bench(cfg: Config) -> Result<(), String> {
    let (_server_guard, server_addr, server_pid) = spawn_server_subprocess()?;
    let seq_gen = Arc::new(AtomicU64::new(1));
    let mut results = Vec::with_capacity(cfg.workloads.len());
    for &w in &cfg.workloads {
        results.push(run_single_workload(&cfg, w, server_addr, server_pid, &seq_gen)?);
    }

    let client_mem = measure_mem(None);
    if cfg.json {
        print!(
            "{{\"schema_version\":1,\"iters\":{},\"warmup\":{},\"concurrency\":{},\"h3_in_flight\":{},\"target_rps\":{},\"rss_kib\":{},\"pss_kib\":{},\"stacks\":[",
            cfg.iters,
            cfg.warmup,
            cfg.concurrency,
            cfg.h3_in_flight,
            cfg.target_rps.unwrap_or(0),
            client_mem.rss_kib,
            client_mem.pss_kib,
        );
        for (idx, s) in results.iter().enumerate() {
            if idx > 0 {
                print!(",");
            }
            print!(
                concat!(
                    "{{\"stack\":\"{}\",\"protocol\":\"{}\",\"load_mode\":\"{}\",",
                    "\"isolation\":\"subprocess\",\"requests\":{},\"elapsed_ms\":{:.3},",
                    "\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},",
                    "\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{},",
                    "\"server_rss_kib\":{},\"server_pss_kib\":{},\"client_rss_kib\":{},",
                    "\"client_pss_kib\":{}}}"
                ),
                s.stack,
                s.protocol,
                s.mode,
                s.requests,
                s.elapsed_ms,
                s.rps,
                s.p50_us,
                s.p95_us,
                s.p99_us,
                s.p999_us,
                s.max_us,
                s.server_mem.rss_kib,
                s.server_mem.pss_kib,
                s.server_mem.rss_kib,
                s.server_mem.pss_kib,
                s.client_mem.rss_kib,
                s.client_mem.pss_kib,
            );
        }
        println!("]}}");
    } else {
        for s in &results {
            println!("{:<18} {:<15} {:<11} {:>8} {:>10.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}", s.stack, s.protocol, s.mode, s.requests, s.rps, s.p50_us, s.p95_us, s.p99_us, s.p999_us, s.max_us);
        }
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
