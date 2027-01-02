#[path = "../../competitors_ext/common/e2e_common.rs"]
mod e2e_common;

use bench::httpbin_mh::serve_multi_ready;
use bench::loopback::{h2_connect_and_handshake, serve_h1_static_conn, serve_h2_conn, serve_tcp_loop};
use bench::ws_deflate::{BodyWsDeflateCompressor, BodyWsDeflateDecompressor};
use bench::{decode_base64_standard, die_arg, finish_baseline_check, load_httpbin_corpus_jsonl, parse_flags, parse_usize_flag, preload_baseline, take_flag_val, BaselineCli, BenchReport, BenchRole};
use e2e_common::proc_metrics::{read_proc_pss_kib, read_proc_rss_kib};
use e2e_common::{
    announce_ready, connect_tcp_stream, json_escape, paced_start, percentile_us, read_http1_response, read_http1_response_from, run_concurrent_workers_sampled, scheduled_instant, ChildGuard, PeakMemSample, SyncGate,
};
use marbhttp_body::codec::CompressionLevel;
use marbhttp_h2::H2Event;
#[cfg(not(feature = "h3-quic"))]
use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_quic_packet_header, encode_varint_into, parse_quic_packet_header, H3Config, H3Connection, H3Event, H3Frame, QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader,
};
use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
use marbhttp_header_secure::websocket::{
    apply_mask, FrameHeader, FrameHeaderStatus, Opcode, PerMessageDeflateConfig, PerMessageDeflatePolicy, SecWebSocketAccept, SecWebSocketExtensions, SecWebSocketKey, WsFrameConfig, WsFrameDecoder, WsMessageCompressor,
    WsMessageDecompressor, WsRole,
};
use marbhttp_header_secure::SliceSink;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
#[cfg(not(feature = "h3-quic"))]
use std::net::UdpSocket;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(not(feature = "h3-quic"))]
const QUIC_BENCH_DCID: &[u8] = b"mh-e2e01";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TcpTransport {
    #[default]
    Auto,
    Blocking,
    Epoll,
}

impl TcpTransport {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "blocking" => Ok(Self::Blocking),
            "epoll" | "event" => Ok(Self::Epoll),
            other => Err(format!("invalid --transport '{other}': expected auto|blocking|epoll")),
        }
    }

    fn as_cli_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Blocking => "blocking",
            Self::Epoll => "epoll",
        }
    }

    fn use_epoll(self) -> bool {
        cfg!(target_os = "linux") && matches!(self, Self::Auto | Self::Epoll)
    }

    fn resolved_label(self) -> &'static str {
        if self.use_epoll() {
            "linux-epoll"
        } else {
            "blocking"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WorkloadSelection {
    h3_1rtt: bool,
    h3_0rtt: bool,
    h3_dgram: bool,
    wt: bool,
    ws: bool,
    ws_deflate: bool,
    explicit_filter: bool,
}

impl Default for WorkloadSelection {
    fn default() -> Self {
        Self::all()
    }
}

impl WorkloadSelection {
    const fn all() -> Self {
        Self { h3_1rtt: true, h3_0rtt: true, h3_dgram: true, wt: true, ws: true, ws_deflate: true, explicit_filter: false }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        let mut sel = Self { h3_1rtt: false, h3_0rtt: false, h3_dgram: false, wt: false, ws: false, ws_deflate: false, explicit_filter: true };
        for item in raw.split(',') {
            match item {
                "all" => return Ok(Self::all()),
                "h3-1rtt" | "h3" => sel.h3_1rtt = true,
                "h3-0rtt" | "0rtt" => sel.h3_0rtt = true,
                "h3-dgram" | "dgram" => sel.h3_dgram = true,
                "wt" | "webtransport" => sel.wt = true,
                "ws" | "websocket" => sel.ws = true,
                "ws-deflate" | "permessage-deflate" => sel.ws_deflate = true,
                other => return Err(format!("invalid --workload item '{other}'")),
            }
        }
        Ok(sel)
    }

    #[cfg(feature = "h3-quic")]
    const fn any_h3(self) -> bool {
        self.h3_1rtt || self.h3_0rtt || self.h3_dgram || self.wt
    }
}

#[derive(Debug, Clone, PartialEq)]
struct E2eCli {
    help: bool,
    json: bool,
    self_test: bool,
    rattle_corpus: bool,
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h2_in_flight: usize,
    h3_in_flight: usize,
    workload: Option<String>,
    server_threads: usize,
    target_rps: usize,
    transport: TcpTransport,
    udp_offload: bool,
    serve: Option<String>,
    bench_ws_addr: Option<SocketAddr>,
    stack_name: String,
    server_pid: Option<u32>,
    save_baseline: Option<PathBuf>,
    compare_baseline: Option<PathBuf>,
    max_regression_pct: f64,
    min_delta_ns: f64,
    gate_all: bool,
}

impl Default for E2eCli {
    fn default() -> Self {
        Self {
            help: false,
            json: false,
            self_test: false,
            rattle_corpus: false,
            iters: 200,
            warmup: 32,
            concurrency: 4,
            h2_in_flight: 8,
            h3_in_flight: 8,
            workload: None,
            server_threads: 2,
            target_rps: 0,
            transport: TcpTransport::Auto,
            udp_offload: true,
            serve: None,
            bench_ws_addr: None,
            stack_name: String::from("external"),
            server_pid: None,
            save_baseline: None,
            compare_baseline: None,
            max_regression_pct: 5.0,
            min_delta_ns: 1.5,
            gate_all: false,
        }
    }
}

impl E2eCli {
    fn baseline_cli(&self) -> BaselineCli {
        BaselineCli {
            json: self.json,
            save_baseline: self.save_baseline.clone(),
            compare_baseline: self.compare_baseline.clone(),
            max_regression_pct: self.max_regression_pct,
            min_delta_ns: self.min_delta_ns,
            gate_all: self.gate_all,
            iters: None,
            help: self.help,
        }
    }

    fn workload_selection(&self) -> Result<WorkloadSelection, String> {
        match self.workload.as_deref() {
            Some(raw) => WorkloadSelection::parse(raw),
            None => Ok(WorkloadSelection::all()),
        }
    }
}

fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<E2eCli, String> {
    let mut cli = E2eCli::default();
    let mut iters_set = false;
    let mut warmup_set = false;
    let mut conc_set = false;
    let mut h2_inflight_set = false;
    let mut h3_inflight_set = false;
    let mut srv_threads_set = false;
    let parse_f64_nonneg = |fl: &str, v: &str| v.parse::<f64>().ok().filter(|&x| x.is_finite() && x >= 0.0).ok_or_else(|| format!("{fl} expects a finite non-negative number, got '{v}'"));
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
        "--h3-in-flight" => {
            cli.h3_in_flight = parse_usize_flag(a, i, fl, inl, 1)?;
            h3_inflight_set = true;
            Ok(())
        }
        "--workload" => {
            let val = take_flag_val(a, i, fl, inl)?;
            let _ = WorkloadSelection::parse(val)?;
            cli.workload = Some(val.to_string());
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
        "--transport" => {
            cli.transport = TcpTransport::parse(take_flag_val(a, i, fl, inl)?)?;
            Ok(())
        }
        "--no-udp-offload" if inl.is_none() => {
            cli.udp_offload = false;
            Ok(())
        }
        "--serve" => {
            cli.serve = Some(take_flag_val(a, i, fl, inl)?.to_string());
            Ok(())
        }
        "--bench-ws-addr" => {
            let raw = take_flag_val(a, i, fl, inl)?;
            let addr = raw.parse::<SocketAddr>().map_err(|_| format!("invalid --bench-ws-addr value '{raw}' (expected host:port)"))?;
            cli.bench_ws_addr = Some(addr);
            Ok(())
        }
        "--stack-name" => {
            cli.stack_name = take_flag_val(a, i, fl, inl)?.to_string();
            Ok(())
        }
        "--server-pid" => {
            let raw = take_flag_val(a, i, fl, inl)?;
            let pid = raw.parse::<u32>().ok().filter(|&p| p > 0).ok_or_else(|| format!("invalid --server-pid value '{raw}'"))?;
            cli.server_pid = Some(pid);
            Ok(())
        }
        "--save-baseline" => {
            cli.save_baseline = Some(PathBuf::from(take_flag_val(a, i, fl, inl)?));
            Ok(())
        }
        "--baseline" | "--compare-baseline" => {
            cli.compare_baseline = Some(PathBuf::from(take_flag_val(a, i, fl, inl)?));
            Ok(())
        }
        "--max-regression-pct" => {
            cli.max_regression_pct = parse_f64_nonneg(fl, take_flag_val(a, i, fl, inl)?)?;
            Ok(())
        }
        "--min-delta-ns" => {
            cli.min_delta_ns = parse_f64_nonneg(fl, take_flag_val(a, i, fl, inl)?)?;
            Ok(())
        }
        "--gate-all" if inl.is_none() => {
            cli.gate_all = true;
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
        if !h3_inflight_set {
            cli.h3_in_flight = if h2_inflight_set { cli.h2_in_flight } else { 4 };
        }
        if !srv_threads_set {
            cli.server_threads = 2;
        }
    } else if !h3_inflight_set && h2_inflight_set {
        cli.h3_in_flight = cli.h2_in_flight;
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

fn summarize(ctx: MetricContext, mut samples_ns: Vec<u64>, wall: Duration, peak_mem: PeakMemSample) -> BenchMetric {
    samples_ns.sort_unstable();
    let requests = samples_ns.len();
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    let client_rss_kib = peak_mem.client_rss_kib;
    let client_pss_kib = peak_mem.client_pss_kib;
    let server_rss_kib = peak_mem.server_rss_kib;
    let server_pss_kib = peak_mem.server_pss_kib;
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

fn spawn_isolated_server(mode: &str, server_threads: usize, transport: TcpTransport, udp_offload: bool) -> Result<ServerHandle, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(["--serve", mode, "--server-threads"]).arg(server_threads.max(1).to_string());
    cmd.args(["--transport", transport.as_cli_str()]);
    if !udp_offload {
        cmd.arg("--no-udp-offload");
    }
    let (child, addr) = ChildGuard::spawn_ready(&mut cmd, &format!("--serve {mode}"))?;
    Ok(ServerHandle { addr, isolation: "subprocess", kind: ServerGuardKind::Subprocess(child) })
}

fn bind_tcp_listener_for_bench() -> std::io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        bench::epoll_util::bind_reuseport_listener(addr)
    }
    #[cfg(not(target_os = "linux"))]
    {
        TcpListener::bind("127.0.0.1:0")
    }
}

fn start_tcp_server(cfg: RunCfg, mode: &'static str, serve_fn: fn(TcpListener, usize, TcpTransport, Option<Arc<AtomicBool>>)) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server(mode, cfg.server_threads, cfg.transport, cfg.udp_offload);
    }
    let listener = bind_tcp_listener_for_bench().map_err(|e| format!("{mode} bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv_threads = cfg.server_threads;
    let transport = cfg.transport;
    let srv = thread::spawn(move || serve_fn(listener, srv_threads, transport, Some(srv_stop)));
    Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: Some((addr, cfg.server_threads)) } })
}

#[cfg(not(feature = "h3-quic"))]
fn start_udp_server(cfg: RunCfg, mode: &'static str, serve_fn: fn(UdpSocket, usize, bool, Option<Arc<AtomicBool>>)) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server(mode, cfg.server_threads, cfg.transport, cfg.udp_offload);
    }
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("{mode} bind: {e}"))?;
    let addr = sock.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv_threads = cfg.server_threads;
    let udp_offload = cfg.udp_offload;
    let srv = thread::spawn(move || serve_fn(sock, srv_threads, udp_offload, Some(srv_stop)));
    Ok(ServerHandle { addr, isolation: "in-process", kind: ServerGuardKind::InProc { stop, srv: Some(srv), wake_tcp: None } })
}

fn run_concurrent_workers<F>(concurrency: usize, iters: usize, label: &'static str, ctx: MetricContext, worker_fn: F) -> Result<BenchMetric, String>
where
    F: Fn(usize, &SyncGate) -> Result<Vec<u64>, String> + Send + Sync + 'static,
{
    let (all_samples, wall, peak_mem) = run_concurrent_workers_sampled(concurrency, iters, label, ctx.server_pid, worker_fn)?;
    Ok(summarize(ctx, all_samples, wall, peak_mem))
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

#[cfg(target_os = "linux")]
mod linux_transport {
    use marbhttp_h2::{ErrorCode, ErrorScope, H2Config, H2Connection, H2Event, CLIENT_PREFACE};
    use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
    use std::collections::HashMap;
    #[cfg(not(feature = "h3-quic"))]
    use std::io;
    use std::io::{ErrorKind, IoSlice, Read, Write};
    #[cfg(not(feature = "h3-quic"))]
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    #[cfg(not(feature = "h3-quic"))]
    const UDP_SEGMENT: libc::c_int = 103;
    #[cfg(not(feature = "h3-quic"))]
    const UDP_GRO: libc::c_int = 104;

    #[cfg(not(feature = "h3-quic"))]
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    #[cfg(not(feature = "h3-quic"))]
    pub struct UdpOffloadSocket {
        sock: UdpSocket,
        gso_enabled: bool,
        gro_enabled: bool,
    }

    #[cfg(not(feature = "h3-quic"))]
    impl UdpOffloadSocket {
        pub fn new(sock: UdpSocket, enable_offload: bool) -> Self {
            if !enable_offload {
                return Self { sock, gso_enabled: false, gro_enabled: false };
            }
            let fd = sock.as_raw_fd();
            let gro_on: libc::c_int = 1;
            // SAFETY: `fd` is a valid UDP socket owned by `sock`, and `gro_on` is a valid `c_int` buffer.
            let gro_enabled = unsafe { libc::setsockopt(fd, libc::IPPROTO_UDP, UDP_GRO, (&raw const gro_on).cast::<libc::c_void>(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) == 0 };
            let gso_probe: u16 = 0;
            // SAFETY: `fd` is a valid UDP socket owned by `sock`; probing `UDP_SEGMENT=0` tests kernel GSO support without altering single-packet sends.
            let gso_enabled = unsafe { libc::setsockopt(fd, libc::IPPROTO_UDP, UDP_SEGMENT, (&raw const gso_probe).cast::<libc::c_void>(), std::mem::size_of::<u16>() as libc::socklen_t) == 0 };
            Self { sock, gso_enabled, gro_enabled }
        }

        #[cfg(test)]
        pub fn gso_enabled(&self) -> bool {
            self.gso_enabled
        }

        #[cfg(test)]
        pub fn gro_enabled(&self) -> bool {
            self.gro_enabled
        }

        pub fn recv_gro(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<u16>)> {
            if !self.gro_enabled {
                return self.sock.recv_from(buf).map(|(n, peer)| (n, peer, None));
            }
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast::<libc::c_void>(), iov_len: buf.len() };
            // SAFETY: `sockaddr_storage` is a plain C struct safe to zero-initialize.
            let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut cmsg_buf = CmsgBuf([0u8; 64]);
            // SAFETY: `msghdr` is a plain C struct safe to zero-initialize before populating pointers/lengths.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&raw mut peer_storage).cast::<libc::c_void>();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_buf.0.len();

            // SAFETY: `msg` points to valid stack buffers (`buf`, `peer_storage`, `cmsg_buf`) that outlive the `recvmsg` call.
            let n = unsafe { libc::recvmsg(self.sock.as_raw_fd(), &raw mut msg, 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let peer = sockaddr_to_socket_addr(&peer_storage, msg.msg_namelen)?;
            let mut gro_seg: Option<u16> = None;
            // SAFETY: `msg` was populated by `recvmsg` with valid control buffer bounds; `CMSG_FIRSTHDR`/`CMSG_NXTHDR` stay within `cmsg_buf`.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::IPPROTO_UDP && (*cmsg).cmsg_type == UDP_GRO {
                        let data = libc::CMSG_DATA(cmsg);
                        let seg = std::ptr::read_unaligned(data.cast::<u16>());
                        if seg > 0 {
                            gro_seg = Some(seg);
                        }
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                }
            }
            Ok((n as usize, peer, gro_seg))
        }

        pub fn send_gso_batch(&mut self, payload: &[u8], segment_size: u16, peer: Option<SocketAddr>) -> io::Result<usize> {
            if payload.is_empty() {
                return Ok(0);
            }
            let seg = usize::from(segment_size);
            if !self.gso_enabled || seg == 0 || payload.len() <= seg {
                return self.send_segmented_fallback(payload, seg, peer);
            }
            let mut iov = libc::iovec { iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(), iov_len: payload.len() };
            // SAFETY: `msghdr` and `sockaddr_storage` are plain C structs safe to zero-initialize.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            // SAFETY: `sockaddr_storage` is a plain C struct safe to zero-initialize.
            let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            if let Some(addr) = peer {
                let len = socket_addr_to_sockaddr(addr, &mut peer_storage);
                msg.msg_name = (&raw mut peer_storage).cast::<libc::c_void>();
                msg.msg_namelen = len;
            }
            let mut cmsg_buf = CmsgBuf([0u8; 64]);
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
            // SAFETY: `CMSG_SPACE(2)` is well within `cmsg_buf.0.len()` (64 bytes).
            msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };

            // SAFETY: `cmsg_buf` is 8-byte aligned and sized for at least one `cmsghdr` + `u16`.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                if cmsg.is_null() {
                    return self.send_segmented_fallback(payload, seg, peer);
                }
                (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                (*cmsg).cmsg_type = UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as usize;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
            }

            // SAFETY: `msg` references valid buffers (`payload`, `peer_storage`, `cmsg_buf`) for the duration of `sendmsg`.
            let n = unsafe { libc::sendmsg(self.sock.as_raw_fd(), &raw const msg, 0) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EMSGSIZE)) {
                self.gso_enabled = false;
                return self.send_segmented_fallback(payload, seg, peer);
            }
            Err(err)
        }

        fn send_segmented_fallback(&self, payload: &[u8], seg: usize, peer: Option<SocketAddr>) -> io::Result<usize> {
            let chunk_len = if seg == 0 { payload.len() } else { seg };
            let mut total = 0usize;
            for chunk in payload.chunks(chunk_len) {
                total += match peer {
                    Some(addr) => self.sock.send_to(chunk, addr)?,
                    None => self.sock.send(chunk)?,
                };
            }
            Ok(total)
        }
    }

    #[cfg(not(feature = "h3-quic"))]
    fn sockaddr_to_socket_addr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> io::Result<SocketAddr> {
        let family = i32::from(storage.ss_family);
        if family == libc::AF_INET && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
            // SAFETY: `ss_family == AF_INET` and `len` covers `sockaddr_in`.
            let sa = unsafe { std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
        if family == libc::AF_INET6 && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() {
            // SAFETY: `ss_family == AF_INET6` and `len` covers `sockaddr_in6`.
            let sa = unsafe { std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            return Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, sa.sin6_flowinfo, sa.sin6_scope_id)));
        }
        Err(io::Error::new(ErrorKind::InvalidData, "unsupported peer sockaddr family"))
    }

    #[cfg(not(feature = "h3-quic"))]
    fn socket_addr_to_sockaddr(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: `sockaddr_in` is a plain C struct safe to zero-initialize.
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() };
                // SAFETY: `sockaddr_storage` is at least as large and aligned as `sockaddr_in`.
                unsafe {
                    std::ptr::write_unaligned((storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(), sa);
                }
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                // SAFETY: `sockaddr_in6` is a plain C struct safe to zero-initialize.
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_flowinfo = v6.flowinfo();
                sa.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };
                sa.sin6_scope_id = v6.scope_id();
                // SAFETY: `sockaddr_storage` is at least as large and aligned as `sockaddr_in6`.
                unsafe {
                    std::ptr::write_unaligned((storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(), sa);
                }
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    use super::{
        apply_mask, BodyWsDeflateCompressor, BodyWsDeflateDecompressor, CompressionLevel, FrameHeader, FrameHeaderStatus, Opcode, PerMessageDeflateConfig, PerMessageDeflatePolicy, SecWebSocketAccept,
        SecWebSocketExtensions, SecWebSocketKey, SliceSink, WsFrameConfig, WsFrameDecoder, WsMessageCompressor, WsMessageDecompressor, WsRole,
    };
    use bench::epoll_util::{bind_reuseport_listener, check_socket_error, connect_nonblocking, ConnSlab, Epoll, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
    use marbhttp_header::span::{parse_response_secure_default, Response as SpanResp, SecureResponseStatus};
    use std::collections::VecDeque;

    trait EpollConn {
        fn raw_fd(&self) -> RawFd;
        fn wants_write(&self) -> bool;
        fn on_readable(&mut self) -> bool;
        fn on_writable(&mut self) -> bool;
    }

    #[inline]
    fn read_into_buf(stream: &mut TcpStream, rbuf: &mut Vec<u8>, filled: &mut usize) -> (bool, bool) {
        let mut peer_closed = false;
        loop {
            if *filled == rbuf.len() {
                let new_len = rbuf.len().saturating_mul(2).max(4096);
                rbuf.resize(new_len, 0);
            }
            let avail = rbuf.len() - *filled;
            match stream.read(&mut rbuf[*filled..]) {
                Ok(0) => {
                    peer_closed = true;
                    break;
                }
                Ok(n) => {
                    *filled += n;
                    if n < avail {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return (false, false),
            }
        }
        (true, peer_closed)
    }

    #[inline]
    fn consume_buf(rbuf: &mut [u8], filled: &mut usize, consumed: usize) {
        if consumed >= *filled {
            *filled = 0;
        } else if consumed > 0 {
            rbuf.copy_within(consumed..*filled, 0);
            *filled -= consumed;
        }
    }

    fn flush_nonblocking(stream: &mut TcpStream, wbuf: &mut Vec<u8>, woff: &mut usize) -> bool {
        while *woff < wbuf.len() {
            match stream.write(&wbuf[*woff..]) {
                Ok(0) => return false,
                Ok(n) => *woff += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if *woff >= wbuf.len() {
            wbuf.clear();
            *woff = 0;
        }
        true
    }

    pub(crate) fn flush_vectored_or_queue(stream: &mut TcpStream, head: &[u8], body: &[u8], wbuf: &mut Vec<u8>, woff: &mut usize) -> bool {
        let pending_len = wbuf.len().saturating_sub(*woff);
        let total = pending_len + head.len() + body.len();
        if total == 0 {
            return true;
        }
        let mut written = 0usize;
        while written < total {
            let pending = &wbuf[*woff..];
            let segs = [pending, head, body];
            let mut iov = [IoSlice::new(&[]); 3];
            let mut iov_len = 0usize;
            let mut skip = written;
            for seg in segs {
                if seg.is_empty() {
                    continue;
                }
                if skip >= seg.len() {
                    skip -= seg.len();
                } else {
                    iov[iov_len] = IoSlice::new(&seg[skip..]);
                    iov_len += 1;
                    skip = 0;
                }
            }
            if iov_len == 0 {
                break;
            }
            match stream.write_vectored(&iov[..iov_len]) {
                Ok(0) => return false,
                Ok(n) => written += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if written >= total {
            wbuf.clear();
            *woff = 0;
            return true;
        }
        if written >= pending_len {
            let rem_off = written - pending_len;
            wbuf.clear();
            *woff = 0;
            if rem_off < head.len() {
                wbuf.extend_from_slice(&head[rem_off..]);
                wbuf.extend_from_slice(body);
            } else {
                wbuf.extend_from_slice(&body[rem_off - head.len()..]);
            }
        } else {
            *woff += written;
            wbuf.extend_from_slice(head);
            wbuf.extend_from_slice(body);
        }
        true
    }

    fn flush_vectored_repeated(stream: &mut TcpStream, resp: &[u8], mut count: usize, wbuf: &mut Vec<u8>, woff: &mut usize) -> bool {
        const MAX_BATCH: usize = 16;
        while count > 0 {
            let batch = count.min(MAX_BATCH);
            let pending_len = wbuf.len().saturating_sub(*woff);
            let total = pending_len + batch * resp.len();
            let mut written = 0usize;
            while written < total {
                let pending = &wbuf[*woff..];
                let mut iov = [IoSlice::new(&[]); MAX_BATCH + 1];
                let mut iov_len = 0usize;
                let mut skip = written;
                if !pending.is_empty() {
                    if skip >= pending.len() {
                        skip -= pending.len();
                    } else {
                        iov[iov_len] = IoSlice::new(&pending[skip..]);
                        iov_len += 1;
                        skip = 0;
                    }
                }
                for _ in 0..batch {
                    if skip >= resp.len() {
                        skip -= resp.len();
                    } else {
                        iov[iov_len] = IoSlice::new(&resp[skip..]);
                        iov_len += 1;
                        skip = 0;
                    }
                }
                if iov_len == 0 {
                    break;
                }
                match stream.write_vectored(&iov[..iov_len]) {
                    Ok(0) => return false,
                    Ok(n) => written += n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
            if written >= total {
                wbuf.clear();
                *woff = 0;
                count -= batch;
            } else {
                if written >= pending_len {
                    let rem_off = written - pending_len;
                    wbuf.clear();
                    *woff = 0;
                    let full_written = rem_off / resp.len();
                    let partial_off = rem_off % resp.len();
                    if partial_off > 0 {
                        wbuf.extend_from_slice(&resp[partial_off..]);
                        for _ in (full_written + 1)..count {
                            wbuf.extend_from_slice(resp);
                        }
                    } else {
                        for _ in full_written..count {
                            wbuf.extend_from_slice(resp);
                        }
                    }
                } else {
                    *woff += written;
                    for _ in 0..count {
                        wbuf.extend_from_slice(resp);
                    }
                }
                return true;
            }
        }
        if *woff < wbuf.len() {
            return flush_nonblocking(stream, wbuf, woff);
        }
        true
    }

    #[inline]
    fn format_h1_proxy_resp_head(buf: &mut [u8; 160], body_len: usize) -> usize {
        let mut cur = std::io::Cursor::new(&mut buf[..]);
        let _ = write!(cur, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: keep-alive\r\n\r\n");
        cur.position() as usize
    }

    struct H1EpollConn {
        stream: TcpStream,
        rbuf: Vec<u8>,
        filled: usize,
        wbuf: Vec<u8>,
        woff: usize,
        req: SpanReq,
        resp: &'static [u8],
    }

    impl H1EpollConn {
        fn new(stream: TcpStream, resp: &'static [u8]) -> Self {
            Self { stream, rbuf: vec![0u8; 4096], filled: 0, wbuf: Vec::with_capacity(4096), woff: 0, req: SpanReq::default(), resp }
        }
    }

    impl EpollConn for H1EpollConn {
        fn raw_fd(&self) -> RawFd {
            self.stream.as_raw_fd()
        }

        fn wants_write(&self) -> bool {
            self.woff < self.wbuf.len()
        }

        fn on_readable(&mut self) -> bool {
            let (alive, peer_closed) = read_into_buf(&mut self.stream, &mut self.rbuf, &mut self.filled);
            if !alive {
                return false;
            }
            let mut pos = 0usize;
            let mut ready_resps = 0usize;
            while pos < self.filled {
                match parse_request_secure_default(&self.rbuf[pos..self.filled], &mut self.req) {
                    Ok(SecureStatus::Complete(out)) => {
                        pos += out.consumed;
                        ready_resps += 1;
                    }
                    Ok(SecureStatus::Partial) => break,
                    Err(_) => return false,
                }
            }
            consume_buf(&mut self.rbuf, &mut self.filled, pos);
            if !flush_vectored_repeated(&mut self.stream, self.resp, ready_resps, &mut self.wbuf, &mut self.woff) {
                return false;
            }
            !peer_closed || self.wants_write()
        }

        fn on_writable(&mut self) -> bool {
            flush_nonblocking(&mut self.stream, &mut self.wbuf, &mut self.woff)
        }
    }

    struct H2cEpollConn {
        stream: TcpStream,
        conn: H2Connection,
        max_frame_size: usize,
        preface_done: bool,
        rbuf: Vec<u8>,
        filled: usize,
        wbuf: Vec<u8>,
        woff: usize,
        bodies: HashMap<u32, Vec<u8>>,
        pending_tx: HashMap<u32, (Vec<u8>, usize)>,
        get_body: &'static [u8],
        err_msg: &'static [u8],
    }

    impl H2cEpollConn {
        fn new(stream: TcpStream, get_body: &'static [u8], err_msg: &'static [u8]) -> Self {
            let cfg = H2Config::new();
            let max_frame_size = cfg.max_frame_size as usize;
            Self {
                stream,
                conn: H2Connection::new(cfg),
                max_frame_size,
                preface_done: false,
                rbuf: vec![0u8; 8192],
                filled: 0,
                wbuf: Vec::with_capacity(8192),
                woff: 0,
                bodies: HashMap::new(),
                pending_tx: HashMap::new(),
                get_body,
                err_msg,
            }
        }

        fn send_ok(&mut self, sid: u32, body: &[u8]) {
            if self.conn.send_response(sid, &[(b":status", b"200")], false, &mut self.wbuf).is_ok()
                && let Ok((n, _)) = self.conn.send_data_partial(sid, body, true, &mut self.wbuf)
                && n < body.len()
            {
                self.pending_tx.insert(sid, (body.to_vec(), n));
            }
        }

        fn flush_pending_tx(&mut self) {
            let mut sids: Vec<u32> = self.pending_tx.keys().copied().collect();
            sids.sort_unstable();
            for sid in sids {
                if self.pending_tx.get_mut(&sid).is_some_and(|(b, off)| match self.conn.send_data_partial(sid, &b[*off..], true, &mut self.wbuf) {
                    Ok((n, _)) => {
                        *off += n;
                        *off >= b.len()
                    }
                    Err(_) => true,
                }) {
                    self.pending_tx.remove(&sid);
                }
            }
        }
    }

    impl EpollConn for H2cEpollConn {
        fn raw_fd(&self) -> RawFd {
            self.stream.as_raw_fd()
        }

        fn wants_write(&self) -> bool {
            self.woff < self.wbuf.len()
        }

        fn on_readable(&mut self) -> bool {
            let (alive, peer_closed) = read_into_buf(&mut self.stream, &mut self.rbuf, &mut self.filled);
            if !alive {
                return false;
            }
            let mut pos = 0usize;
            if !self.preface_done {
                if self.filled < CLIENT_PREFACE.len() {
                    return !peer_closed;
                }
                if self.conn.feed_preface(&self.rbuf[..CLIENT_PREFACE.len()]).is_err() {
                    let _ = self.conn.send_goaway(self.conn.last_remote_stream_id(), ErrorCode::ProtocolError, self.err_msg, &mut self.wbuf);
                    let _ = flush_nonblocking(&mut self.stream, &mut self.wbuf, &mut self.woff);
                    return false;
                }
                pos = CLIENT_PREFACE.len();
                self.preface_done = true;
                if self.conn.send_local_settings(&mut self.wbuf).is_err() {
                    return false;
                }
            }
            let mut close_after_flush = false;
            while self.filled - pos >= 9 {
                let b = &self.rbuf[pos..pos + 9];
                let payload_len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
                if payload_len > self.max_frame_size {
                    let _ = self.conn.send_goaway(self.conn.last_remote_stream_id(), ErrorCode::FrameSizeError, self.err_msg, &mut self.wbuf);
                    close_after_flush = true;
                    break;
                }
                let frame_len = 9 + payload_len;
                if self.filled - pos < frame_len {
                    break;
                }
                match self.conn.feed_frame(&self.rbuf[pos..pos + frame_len]) {
                    Ok((H2Event::Settings { ack: false }, _)) => {
                        let _ = self.conn.send_settings_ack(&mut self.wbuf);
                        self.flush_pending_tx();
                    }
                    Ok((H2Event::WindowUpdate { .. }, _)) => self.flush_pending_tx(),
                    Ok((H2Event::Ping { ack: false, opaque_data }, _)) => {
                        let _ = self.conn.send_ping(opaque_data, true, &mut self.wbuf);
                    }
                    Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                        if end_stream {
                            self.send_ok(stream_id, self.get_body);
                        } else {
                            self.bodies.insert(stream_id, Vec::new());
                        }
                    }
                    Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                        if let Some(b) = self.bodies.get_mut(&stream_id) {
                            b.extend_from_slice(data);
                        }
                        if end_stream {
                            let p = self.bodies.remove(&stream_id).unwrap_or_default();
                            self.send_ok(stream_id, &p);
                        }
                    }
                    Ok((H2Event::Trailers { stream_id, .. }, _)) => {
                        let p = self.bodies.remove(&stream_id).unwrap_or_default();
                        self.send_ok(stream_id, &p);
                    }
                    Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                        self.bodies.remove(&stream_id);
                        self.pending_tx.remove(&stream_id);
                    }
                    Ok((H2Event::GoAway { .. }, _)) => {
                        close_after_flush = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(err) if err.scope() == ErrorScope::Stream => {
                        if let Some(se) = self.conn.take_last_stream_error() {
                            let _ = self.conn.send_rst_stream(se.stream_id, se.error_code, &mut self.wbuf);
                        }
                    }
                    Err(err) => {
                        let _ = self.conn.send_goaway(self.conn.last_remote_stream_id(), err.error_code(), self.err_msg, &mut self.wbuf);
                        close_after_flush = true;
                        break;
                    }
                }
                pos += frame_len;
            }
            consume_buf(&mut self.rbuf, &mut self.filled, pos);
            if !flush_nonblocking(&mut self.stream, &mut self.wbuf, &mut self.woff) {
                return false;
            }
            if close_after_flush {
                return false;
            }
            !peer_closed || self.wants_write()
        }

        fn on_writable(&mut self) -> bool {
            flush_nonblocking(&mut self.stream, &mut self.wbuf, &mut self.woff)
        }
    }

    fn run_epoll_worker<C: EpollConn>(listener: TcpListener, stop: Option<Arc<AtomicBool>>, make_conn: impl Fn(TcpStream) -> C) {
        if listener.set_nonblocking(true).is_err() {
            return;
        }
        let Ok(ep) = Epoll::new() else { return };
        let lfd = listener.as_raw_fd();
        if ep.add(lfd, EPOLLIN, 0).is_err() {
            return;
        }
        let mut conns: ConnSlab<(C, bool)> = ConnSlab::with_capacity(64);
        let mut events = [EpollEvent { events: 0, data: 0 }; 64];

        while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
            let Ok(n) = ep.wait(&mut events, 25) else { break };
            for ev in &events[..n] {
                let tok = ev.data;
                if tok == 0 {
                    loop {
                        match listener.accept() {
                            Ok((st, _)) => {
                                if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
                                    break;
                                }
                                let _ = st.set_nodelay(true);
                                if st.set_nonblocking(true).is_err() {
                                    continue;
                                }
                                let conn = make_conn(st);
                                let cfd = conn.raw_fd();
                                let want_w = conn.wants_write();
                                let mut mask = EPOLLIN | EPOLLRDHUP;
                                if want_w {
                                    mask |= EPOLLOUT;
                                }
                                let id = conns.insert((conn, want_w));
                                if ep.add(cfd, mask, id).is_err() {
                                    conns.remove(id);
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return,
                        }
                    }
                    continue;
                }
                let mut alive = true;
                let mut update_mask: Option<(RawFd, bool)> = None;
                let mut dead_fd: Option<RawFd> = None;
                if let Some((conn, prev_want_w)) = conns.get_mut(tok) {
                    let ev_bits = ev.events;
                    if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 && (ev_bits & EPOLLIN) == 0 {
                        alive = false;
                    }
                    if alive && (ev_bits & (EPOLLIN | EPOLLRDHUP)) != 0 {
                        alive = conn.on_readable();
                    }
                    if alive && (ev_bits & EPOLLOUT) != 0 {
                        alive = conn.on_writable();
                    }
                    if alive {
                        let now_want_w = conn.wants_write();
                        if now_want_w != *prev_want_w {
                            *prev_want_w = now_want_w;
                            update_mask = Some((conn.raw_fd(), now_want_w));
                        }
                    } else {
                        dead_fd = Some(conn.raw_fd());
                    }
                }
                if !alive {
                    if let Some(fd) = dead_fd {
                        ep.del(fd);
                    }
                    conns.remove(tok);
                } else if let Some((fd, want_w)) = update_mask {
                    let mut mask = EPOLLIN | EPOLLRDHUP;
                    if want_w {
                        mask |= EPOLLOUT;
                    }
                    if ep.modify(fd, mask, tok).is_err() {
                        ep.del(fd);
                        conns.remove(tok);
                    }
                }
            }
        }
    }

    fn split_reuseport_listeners(listener: TcpListener, threads: usize) -> Vec<TcpListener> {
        let mut out = Vec::with_capacity(threads);
        let addr = listener.local_addr().ok();
        out.push(listener);
        for _ in 1..threads {
            if let Some(a) = addr
                && let Ok(l) = bind_reuseport_listener(a)
            {
                out.push(l);
            } else if let Ok(l) = out[0].try_clone() {
                out.push(l);
            }
        }
        out
    }

    fn serve_epoll_multithreaded<C: EpollConn>(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, make_conn: impl Fn(TcpStream) -> C + Send + Sync + 'static) {
        let threads = server_threads.max(1);
        if threads == 1 {
            run_epoll_worker(listener, stop, make_conn);
            return;
        }
        let make_conn = Arc::new(make_conn);
        let listeners = split_reuseport_listeners(listener, threads);
        let mut handles = Vec::with_capacity(listeners.len());
        for l in listeners {
            let mc = Arc::clone(&make_conn);
            let s = stop.as_ref().map(Arc::clone);
            handles.push(thread::spawn(move || run_epoll_worker(l, s, move |st| mc(st))));
        }
        for h in handles {
            let _ = h.join();
        }
    }

    pub fn serve_h1_epoll_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, resp: &'static [u8]) {
        serve_epoll_multithreaded(listener, server_threads, stop, move |st| H1EpollConn::new(st, resp));
    }

    pub fn serve_h2c_epoll_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, get_body: &'static [u8], err_msg: &'static [u8]) {
        serve_epoll_multithreaded(listener, server_threads, stop, move |st| H2cEpollConn::new(st, get_body, err_msg));
    }

    struct ProxyClient {
        stream: TcpStream,
        rbuf: Vec<u8>,
        filled: usize,
        wbuf: Vec<u8>,
        woff: usize,
        req: SpanReq,
        peer_closed: bool,
        want_w: bool,
        pending_reqs: VecDeque<Vec<u8>>,
        in_flight_up: Option<u64>,
    }

    const UPSTREAM_TOKEN_BIT: u64 = 1u64 << 63;

    struct ProxyUpstream {
        stream: TcpStream,
        client_tok: Option<u64>,
        wbuf: Vec<u8>,
        woff: usize,
        rbuf: Vec<u8>,
        filled: usize,
        resp: SpanResp,
        want_w: bool,
        connecting: bool,
    }

    fn parse_complete_upstream_body(buf: &[u8], resp: &mut SpanResp) -> Result<Option<(usize, usize, usize)>, ()> {
        match parse_response_secure_default(buf, resp) {
            Ok(SecureResponseStatus::Complete(out)) => {
                let cl = out.content_length.unwrap_or(0) as usize;
                let total = out.consumed.saturating_add(cl);
                if buf.len() < total {
                    Ok(None)
                } else {
                    Ok(Some((out.consumed, total, total)))
                }
            }
            Ok(SecureResponseStatus::Partial) => Ok(None),
            Err(_) => Err(()),
        }
    }

    fn run_proxy_epoll_worker(listener: TcpListener, stop: Option<Arc<AtomicBool>>, up_addr: std::net::SocketAddr) {
        if listener.set_nonblocking(true).is_err() {
            return;
        }
        let Ok(ep) = Epoll::new() else { return };
        if ep.add(listener.as_raw_fd(), EPOLLIN, 0).is_err() {
            return;
        }
        let mut clients: ConnSlab<ProxyClient> = ConnSlab::with_capacity(64);
        let mut upstreams: ConnSlab<ProxyUpstream> = ConnSlab::with_capacity(64);
        let mut idle_upstreams: Vec<u64> = Vec::with_capacity(32);
        let mut free_req_bufs: Vec<Vec<u8>> = Vec::with_capacity(32);
        let mut events = [EpollEvent { events: 0, data: 0 }; 64];

        let start_next_upstream = |cli_tok: u64, cli: &mut ProxyClient, upstreams: &mut ConnSlab<ProxyUpstream>, idle_upstreams: &mut Vec<u64>, free_req_bufs: &mut Vec<Vec<u8>>| -> bool {
            if cli.in_flight_up.is_some() {
                return true;
            }
            let Some(mut fwd_req) = cli.pending_reqs.pop_front() else {
                return true;
            };
            // Fast path: reuse an already-registered idle upstream socket with zero epoll_ctl or heap churn.
            while let Some(up_tok) = idle_upstreams.pop() {
                let Some(up) = upstreams.get_mut(up_tok) else {
                    continue;
                };
                up.wbuf.clear();
                std::mem::swap(&mut up.wbuf, &mut fwd_req);
                up.woff = 0;
                up.filled = 0;
                if flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                    let want_w = up.woff < up.wbuf.len();
                    let mod_ok = if want_w != up.want_w {
                        up.want_w = want_w;
                        let mut mask = EPOLLIN | EPOLLRDHUP;
                        if want_w {
                            mask |= EPOLLOUT;
                        }
                        ep.modify(up.stream.as_raw_fd(), mask, up_tok | UPSTREAM_TOKEN_BIT).is_ok()
                    } else {
                        true
                    };
                    if mod_ok {
                        up.client_tok = Some(cli_tok);
                        cli.in_flight_up = Some(up_tok);
                        if free_req_bufs.len() < 64 {
                            free_req_bufs.push(fwd_req);
                        }
                        return true;
                    }
                }
                // Pooled idle upstream was closed by origin; recover request bytes and evict stale socket.
                std::mem::swap(&mut up.wbuf, &mut fwd_req);
                let fd = up.stream.as_raw_fd();
                ep.del(fd);
                upstreams.remove(up_tok);
            }
            // Slow path: dial a fresh non-blocking upstream socket and register it once in epoll.
            let Ok((mut stream, connected)) = connect_nonblocking(up_addr) else {
                return false;
            };
            let mut woff = 0usize;
            let (connecting, want_w) = if connected {
                if !flush_nonblocking(&mut stream, &mut fwd_req, &mut woff) {
                    return false;
                }
                (false, woff < fwd_req.len())
            } else {
                (true, true)
            };
            let fd = stream.as_raw_fd();
            let mut mask = EPOLLIN | EPOLLRDHUP;
            if want_w {
                mask |= EPOLLOUT;
            }
            let up_tok = upstreams.insert(ProxyUpstream { stream, client_tok: Some(cli_tok), wbuf: fwd_req, woff, rbuf: vec![0u8; 2048], filled: 0, resp: SpanResp::default(), want_w, connecting });
            if ep.add(fd, mask, up_tok | UPSTREAM_TOKEN_BIT).is_err() {
                upstreams.remove(up_tok);
                return false;
            }
            cli.in_flight_up = Some(up_tok);
            true
        };

        while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
            let Ok(n) = ep.wait(&mut events, 25) else { break };
            for ev in &events[..n] {
                let tok = ev.data;
                if tok == 0 {
                    loop {
                        match listener.accept() {
                            Ok((st, _)) => {
                                if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
                                    break;
                                }
                                let _ = st.set_nodelay(true);
                                if st.set_nonblocking(true).is_err() {
                                    continue;
                                }
                                let cfd = st.as_raw_fd();
                                let cli_tok = clients.insert(ProxyClient {
                                    stream: st,
                                    rbuf: vec![0u8; 4096],
                                    filled: 0,
                                    wbuf: Vec::with_capacity(4096),
                                    woff: 0,
                                    req: SpanReq::default(),
                                    peer_closed: false,
                                    want_w: false,
                                    pending_reqs: VecDeque::with_capacity(4),
                                    in_flight_up: None,
                                });
                                if ep.add(cfd, EPOLLIN | EPOLLRDHUP, cli_tok).is_err() {
                                    clients.remove(cli_tok);
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return,
                        }
                    }
                    continue;
                }

                let ev_bits = ev.events;
                if (tok & UPSTREAM_TOKEN_BIT) == 0 {
                    // Client socket event.
                    let mut alive = true;
                    if let Some(cli) = clients.get_mut(tok) {
                        if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 && (ev_bits & EPOLLIN) == 0 {
                            alive = false;
                        }
                        if alive && (ev_bits & (EPOLLIN | EPOLLRDHUP)) != 0 {
                            let (ok, closed) = read_into_buf(&mut cli.stream, &mut cli.rbuf, &mut cli.filled);
                            if !ok {
                                alive = false;
                            } else {
                                cli.peer_closed |= closed;
                                let mut pos = 0usize;
                                while pos < cli.filled {
                                    match parse_request_secure_default(&cli.rbuf[pos..cli.filled], &mut cli.req) {
                                        Ok(SecureStatus::Complete(out)) => {
                                            let path = std::str::from_utf8(cli.req.path_slice(&cli.rbuf[pos..cli.filled])).unwrap_or("/health");
                                            let mut fwd = free_req_bufs.pop().unwrap_or_else(|| Vec::with_capacity(128 + path.len()));
                                            fwd.clear();
                                            let _ = write!(fwd, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: marbhttp-proxy\r\nConnection: keep-alive\r\n\r\n");
                                            cli.pending_reqs.push_back(fwd);
                                            pos += out.consumed;
                                        }
                                        Ok(SecureStatus::Partial) => break,
                                        Err(_) => {
                                            alive = false;
                                            break;
                                        }
                                    }
                                }
                                consume_buf(&mut cli.rbuf, &mut cli.filled, pos);
                                if alive && !start_next_upstream(tok, cli, &mut upstreams, &mut idle_upstreams, &mut free_req_bufs) {
                                    alive = false;
                                }
                            }
                        }
                        if alive && (ev_bits & EPOLLOUT) != 0 && !flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff) {
                            alive = false;
                        }
                        if alive {
                            let want_w = cli.woff < cli.wbuf.len();
                            if cli.peer_closed && !want_w && cli.in_flight_up.is_none() && cli.pending_reqs.is_empty() {
                                alive = false;
                            } else if want_w != cli.want_w {
                                cli.want_w = want_w;
                                let mut mask = EPOLLIN | EPOLLRDHUP;
                                if want_w {
                                    mask |= EPOLLOUT;
                                }
                                if ep.modify(cli.stream.as_raw_fd(), mask, tok).is_err() {
                                    alive = false;
                                }
                            }
                        }
                    }
                    if !alive && let Some(mut cli) = clients.remove(tok) {
                        ep.del(cli.stream.as_raw_fd());
                        while let Some(buf) = cli.pending_reqs.pop_front() {
                            if free_req_bufs.len() < 64 {
                                free_req_bufs.push(buf);
                            }
                        }
                        if let Some(up_tok) = cli.in_flight_up
                            && let Some(up) = upstreams.remove(up_tok)
                        {
                            ep.del(up.stream.as_raw_fd());
                        }
                    }
                } else {
                    // Upstream socket event (active or idle pooled socket).
                    let up_tok = tok & !UPSTREAM_TOKEN_BIT;
                    let mut remove_up = false;
                    let mut done_cli: Option<(u64, bool)> = None;
                    if let Some(up) = upstreams.get_mut(up_tok) {
                        if let Some(cli_tok) = up.client_tok {
                            let mut up_alive = true;
                            let mut body_span: Option<(usize, usize, usize)> = None;
                            if up.connecting {
                                if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 {
                                    up_alive = false;
                                } else if (ev_bits & EPOLLOUT) != 0 {
                                    if check_socket_error(up.stream.as_raw_fd()).is_err() {
                                        up_alive = false;
                                    } else {
                                        up.connecting = false;
                                        if !flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                                            up_alive = false;
                                        }
                                    }
                                }
                            } else {
                                if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 && (ev_bits & EPOLLIN) == 0 {
                                    up_alive = false;
                                }
                                if up_alive && (ev_bits & EPOLLOUT) != 0 && !flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                                    up_alive = false;
                                }
                            }
                            if up_alive && !up.connecting && (ev_bits & (EPOLLIN | EPOLLRDHUP)) != 0 {
                                let (ok, closed) = read_into_buf(&mut up.stream, &mut up.rbuf, &mut up.filled);
                                if !ok {
                                    up_alive = false;
                                } else {
                                    match parse_complete_upstream_body(&up.rbuf[..up.filled], &mut up.resp) {
                                        Ok(Some(span)) => {
                                            body_span = Some(span);
                                        }
                                        Ok(None) if closed => {
                                            up_alive = false;
                                        }
                                        Ok(None) => {}
                                        Err(()) => {
                                            up_alive = false;
                                        }
                                    }
                                }
                            }
                            if let Some((body_start, body_end, consumed)) = body_span {
                                let mut cli_write_ok = true;
                                if let Some(cli) = clients.get_mut(cli_tok) {
                                    let body = &up.rbuf[body_start..body_end];
                                    let mut hdr_buf = [0u8; 160];
                                    let hdr_len = format_h1_proxy_resp_head(&mut hdr_buf, body.len());
                                    cli_write_ok = flush_vectored_or_queue(&mut cli.stream, &hdr_buf[..hdr_len], body, &mut cli.wbuf, &mut cli.woff);
                                }
                                consume_buf(&mut up.rbuf, &mut up.filled, consumed);
                                up.client_tok = None;
                                if up.want_w {
                                    up.want_w = false;
                                    if ep.modify(up.stream.as_raw_fd(), EPOLLIN | EPOLLRDHUP, tok).is_err() {
                                        remove_up = true;
                                    }
                                }
                                if !remove_up && idle_upstreams.len() < 32 {
                                    idle_upstreams.push(up_tok);
                                } else {
                                    remove_up = true;
                                }
                                if remove_up {
                                    ep.del(up.stream.as_raw_fd());
                                }
                                done_cli = Some((cli_tok, cli_write_ok));
                            } else if !up_alive {
                                ep.del(up.stream.as_raw_fd());
                                remove_up = true;
                                done_cli = Some((cli_tok, false));
                            } else {
                                let want_w = up.connecting || up.woff < up.wbuf.len();
                                if want_w != up.want_w {
                                    up.want_w = want_w;
                                    let mut mask = EPOLLIN | EPOLLRDHUP;
                                    if want_w {
                                        mask |= EPOLLOUT;
                                    }
                                    if ep.modify(up.stream.as_raw_fd(), mask, tok).is_err() {
                                        ep.del(up.stream.as_raw_fd());
                                        remove_up = true;
                                        done_cli = Some((cli_tok, false));
                                    }
                                }
                            }
                        } else {
                            // Idle pooled upstream became readable/closed: evict if peer closed or errored.
                            let closed_or_err = (ev_bits & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0;
                            if closed_or_err || !read_into_buf(&mut up.stream, &mut up.rbuf, &mut up.filled).0 || up.filled == 0 {
                                ep.del(up.stream.as_raw_fd());
                                remove_up = true;
                            }
                        }
                    }
                    if remove_up {
                        upstreams.remove(up_tok);
                    }
                    if let Some((cli_tok, ok)) = done_cli {
                        if ok {
                            let mut cli_alive = true;
                            if let Some(cli) = clients.get_mut(cli_tok) {
                                cli.in_flight_up = None;
                                if !flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff) {
                                    cli_alive = false;
                                }
                                if cli_alive && !start_next_upstream(cli_tok, cli, &mut upstreams, &mut idle_upstreams, &mut free_req_bufs) {
                                    cli_alive = false;
                                }
                                if cli_alive {
                                    let want_w = cli.woff < cli.wbuf.len();
                                    if cli.peer_closed && !want_w && cli.in_flight_up.is_none() && cli.pending_reqs.is_empty() {
                                        cli_alive = false;
                                    } else if want_w != cli.want_w {
                                        cli.want_w = want_w;
                                        let mut mask = EPOLLIN | EPOLLRDHUP;
                                        if want_w {
                                            mask |= EPOLLOUT;
                                        }
                                        if ep.modify(cli.stream.as_raw_fd(), mask, cli_tok).is_err() {
                                            cli_alive = false;
                                        }
                                    }
                                }
                            }
                            if !cli_alive && let Some(mut cli) = clients.remove(cli_tok) {
                                ep.del(cli.stream.as_raw_fd());
                                while let Some(buf) = cli.pending_reqs.pop_front() {
                                    if free_req_bufs.len() < 64 {
                                        free_req_bufs.push(buf);
                                    }
                                }
                                if let Some(u2) = cli.in_flight_up
                                    && let Some(up2) = upstreams.remove(u2)
                                {
                                    ep.del(up2.stream.as_raw_fd());
                                }
                            }
                        } else if let Some(mut cli) = clients.remove(cli_tok) {
                            ep.del(cli.stream.as_raw_fd());
                            while let Some(buf) = cli.pending_reqs.pop_front() {
                                if free_req_bufs.len() < 64 {
                                    free_req_bufs.push(buf);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn serve_h1_proxy_epoll_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, up_addr: std::net::SocketAddr) {
        let threads = server_threads.max(1);
        if threads == 1 {
            run_proxy_epoll_worker(listener, stop, up_addr);
            return;
        }
        let listeners = split_reuseport_listeners(listener, threads);
        let mut handles = Vec::with_capacity(listeners.len());
        for l in listeners {
            let s = stop.as_ref().map(Arc::clone);
            handles.push(thread::spawn(move || run_proxy_epoll_worker(l, s, up_addr)));
        }
        for h in handles {
            let _ = h.join();
        }
    }

    struct H2cProxyClient {
        stream: TcpStream,
        conn: marbhttp_h2::H2Connection,
        preface_done: bool,
        rbuf: Vec<u8>,
        filled: usize,
        wbuf: Vec<u8>,
        woff: usize,
        want_w: bool,
        peer_closed: bool,
        close_conn: bool,
        stream_paths: HashMap<u32, String>,
        pending_reqs: VecDeque<(u32, Vec<u8>)>,
        in_flight_ups: HashMap<u64, u32>,
        pending_tx: HashMap<u32, (Vec<u8>, usize)>,
    }

    impl H2cProxyClient {
        fn flush_pending_tx(&mut self) {
            if self.pending_tx.is_empty() {
                return;
            }
            let sids: Vec<u32> = self.pending_tx.keys().copied().collect();
            for sid in sids {
                let mut done = false;
                if let Some((body, off)) = self.pending_tx.get_mut(&sid) {
                    if let Ok((n, _)) = self.conn.send_data_partial(sid, &body[*off..], true, &mut self.wbuf) {
                        *off += n;
                        if *off >= body.len() {
                            done = true;
                        }
                    } else {
                        done = true;
                    }
                }
                if done {
                    self.pending_tx.remove(&sid);
                }
            }
        }
    }

    struct H2cProxyUpstream {
        stream: TcpStream,
        owner: Option<(u64, u32)>,
        wbuf: Vec<u8>,
        woff: usize,
        rbuf: Vec<u8>,
        filled: usize,
        resp: SpanResp,
        want_w: bool,
        connecting: bool,
    }

    fn run_h2c_proxy_epoll_worker(listener: TcpListener, stop: Option<Arc<AtomicBool>>, up_addr: std::net::SocketAddr) {
        if listener.set_nonblocking(true).is_err() {
            return;
        }
        let Ok(ep) = Epoll::new() else { return };
        if ep.add(listener.as_raw_fd(), EPOLLIN, 0).is_err() {
            return;
        }
        let max_frame_size = H2Config::default().max_frame_size as usize;
        let mut clients: ConnSlab<H2cProxyClient> = ConnSlab::with_capacity(64);
        let mut upstreams: ConnSlab<H2cProxyUpstream> = ConnSlab::with_capacity(128);
        let mut idle_upstreams: Vec<u64> = Vec::with_capacity(64);
        let mut free_req_bufs: Vec<Vec<u8>> = Vec::with_capacity(64);
        let mut events = [EpollEvent { events: 0, data: 0 }; 64];

        let dispatch_pending = |cli_tok: u64, cli: &mut H2cProxyClient, upstreams: &mut ConnSlab<H2cProxyUpstream>, idle_upstreams: &mut Vec<u64>, free_req_bufs: &mut Vec<Vec<u8>>| -> bool {
            'req: while let Some((sid, mut fwd_req)) = cli.pending_reqs.pop_front() {
                while let Some(up_tok) = idle_upstreams.pop() {
                    let Some(up) = upstreams.get_mut(up_tok) else {
                        continue;
                    };
                    up.wbuf.clear();
                    std::mem::swap(&mut up.wbuf, &mut fwd_req);
                    up.woff = 0;
                    up.filled = 0;
                    if flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                        let want_w = up.woff < up.wbuf.len();
                        let mod_ok = if want_w != up.want_w {
                            up.want_w = want_w;
                            let mut mask = EPOLLIN | EPOLLRDHUP;
                            if want_w {
                                mask |= EPOLLOUT;
                            }
                            ep.modify(up.stream.as_raw_fd(), mask, up_tok | UPSTREAM_TOKEN_BIT).is_ok()
                        } else {
                            true
                        };
                        if mod_ok {
                            up.owner = Some((cli_tok, sid));
                            cli.in_flight_ups.insert(up_tok, sid);
                            if free_req_bufs.len() < 128 {
                                free_req_bufs.push(fwd_req);
                            }
                            continue 'req;
                        }
                    }
                    std::mem::swap(&mut up.wbuf, &mut fwd_req);
                    ep.del(up.stream.as_raw_fd());
                    upstreams.remove(up_tok);
                }
                let Ok((mut stream, connected)) = connect_nonblocking(up_addr) else {
                    let _ = cli.conn.send_rst_stream(sid, ErrorCode::InternalError, &mut cli.wbuf);
                    continue;
                };
                let mut woff = 0usize;
                let (connecting, want_w) = if connected {
                    if !flush_nonblocking(&mut stream, &mut fwd_req, &mut woff) {
                        let _ = cli.conn.send_rst_stream(sid, ErrorCode::InternalError, &mut cli.wbuf);
                        continue;
                    }
                    (false, woff < fwd_req.len())
                } else {
                    (true, true)
                };
                let fd = stream.as_raw_fd();
                let mut mask = EPOLLIN | EPOLLRDHUP;
                if want_w {
                    mask |= EPOLLOUT;
                }
                let up_tok = upstreams.insert(H2cProxyUpstream { stream, owner: Some((cli_tok, sid)), wbuf: fwd_req, woff, rbuf: vec![0u8; 2048], filled: 0, resp: SpanResp::default(), want_w, connecting });
                if ep.add(fd, mask, up_tok | UPSTREAM_TOKEN_BIT).is_err() {
                    upstreams.remove(up_tok);
                    let _ = cli.conn.send_rst_stream(sid, ErrorCode::InternalError, &mut cli.wbuf);
                    continue;
                }
                cli.in_flight_ups.insert(up_tok, sid);
            }
            true
        };

        let mut dirty_clients: Vec<u64> = Vec::with_capacity(64);
        while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
            let Ok(n) = ep.wait(&mut events, 25) else { break };
            dirty_clients.clear();
            for ev in &events[..n] {
                let tok = ev.data;
                if tok == 0 {
                    loop {
                        match listener.accept() {
                            Ok((st, _)) => {
                                if stop.as_ref().is_some_and(|s| s.load(Ordering::Acquire)) {
                                    break;
                                }
                                let _ = st.set_nodelay(true);
                                if st.set_nonblocking(true).is_err() {
                                    continue;
                                }
                                let conn = H2Connection::new(H2Config::default());
                                let wbuf = Vec::with_capacity(4096);
                                let cfd = st.as_raw_fd();
                                let cli_tok = clients.insert(H2cProxyClient {
                                    stream: st,
                                    conn,
                                    preface_done: false,
                                    rbuf: vec![0u8; 8192],
                                    filled: 0,
                                    wbuf,
                                    woff: 0,
                                    want_w: false,
                                    peer_closed: false,
                                    close_conn: false,
                                    stream_paths: HashMap::new(),
                                    pending_reqs: VecDeque::with_capacity(8),
                                    in_flight_ups: HashMap::new(),
                                    pending_tx: HashMap::new(),
                                });
                                if ep.add(cfd, EPOLLIN | EPOLLRDHUP, cli_tok).is_err() {
                                    clients.remove(cli_tok);
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return,
                        }
                    }
                    continue;
                }

                let ev_bits = ev.events;
                if (tok & UPSTREAM_TOKEN_BIT) == 0 {
                    let mut alive = true;
                    if let Some(cli) = clients.get_mut(tok) {
                        if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 && (ev_bits & EPOLLIN) == 0 {
                            alive = false;
                        }
                        if alive && (ev_bits & (EPOLLIN | EPOLLRDHUP)) != 0 {
                            let (ok, closed) = read_into_buf(&mut cli.stream, &mut cli.rbuf, &mut cli.filled);
                            if !ok {
                                alive = false;
                            } else {
                                cli.peer_closed |= closed;
                                let mut pos = 0usize;
                                if !cli.preface_done && cli.filled >= CLIENT_PREFACE.len() {
                                    if cli.conn.feed_preface(&cli.rbuf[..CLIENT_PREFACE.len()]).is_err() {
                                        let _ = cli.conn.send_goaway(cli.conn.last_remote_stream_id(), ErrorCode::ProtocolError, b"h2c-proxy", &mut cli.wbuf);
                                        let _ = flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff);
                                        alive = false;
                                    } else {
                                        pos = CLIENT_PREFACE.len();
                                        cli.preface_done = true;
                                        if cli.conn.send_local_settings(&mut cli.wbuf).is_err() {
                                            alive = false;
                                        }
                                    }
                                }
                                if alive && cli.preface_done {
                                    while cli.filled - pos >= 9 {
                                        let b = &cli.rbuf[pos..pos + 9];
                                        let payload_len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
                                        if payload_len > max_frame_size {
                                            let _ = cli.conn.send_goaway(cli.conn.last_remote_stream_id(), ErrorCode::FrameSizeError, b"h2c-proxy", &mut cli.wbuf);
                                            cli.close_conn = true;
                                            break;
                                        }
                                        let frame_len = 9 + payload_len;
                                        if cli.filled - pos < frame_len {
                                            break;
                                        }
                                        match cli.conn.feed_frame(&cli.rbuf[pos..pos + frame_len]) {
                                            Ok((H2Event::Settings { ack: false }, _)) => {
                                                let _ = cli.conn.send_settings_ack(&mut cli.wbuf);
                                            }
                                            Ok((H2Event::Ping { ack: false, opaque_data }, _)) => {
                                                let _ = cli.conn.send_ping(opaque_data, true, &mut cli.wbuf);
                                            }
                                            Ok((H2Event::WindowUpdate { .. }, _)) => {
                                                cli.flush_pending_tx();
                                            }
                                            Ok((H2Event::RequestHeaders { stream_id, head, end_stream }, _)) => {
                                                let path = head.path(cli.conn.header_scratch()).and_then(|p| std::str::from_utf8(p).ok()).unwrap_or("/health");
                                                if end_stream {
                                                    let mut fwd = free_req_bufs.pop().unwrap_or_else(|| Vec::with_capacity(128 + path.len()));
                                                    fwd.clear();
                                                    let _ = write!(fwd, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: marbhttp-proxy\r\nConnection: keep-alive\r\n\r\n");
                                                    cli.pending_reqs.push_back((stream_id, fwd));
                                                } else {
                                                    cli.stream_paths.insert(stream_id, path.to_string());
                                                }
                                            }
                                            Ok((H2Event::Data { stream_id, end_stream: true, .. }, _)) | Ok((H2Event::Trailers { stream_id }, _)) => {
                                                let path = cli.stream_paths.remove(&stream_id).unwrap_or_else(|| "/health".to_string());
                                                let mut fwd = free_req_bufs.pop().unwrap_or_else(|| Vec::with_capacity(128 + path.len()));
                                                fwd.clear();
                                                let _ = write!(fwd, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: marbhttp-proxy\r\nConnection: keep-alive\r\n\r\n");
                                                cli.pending_reqs.push_back((stream_id, fwd));
                                            }
                                            Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                                                cli.stream_paths.remove(&stream_id);
                                                cli.pending_tx.remove(&stream_id);
                                            }
                                            Ok((H2Event::GoAway { .. }, _)) => {
                                                cli.close_conn = true;
                                                pos += frame_len;
                                                break;
                                            }
                                            Ok(_) => {}
                                            Err(err) if err.scope() == ErrorScope::Stream => {
                                                if let Some(se) = cli.conn.take_last_stream_error() {
                                                    let _ = cli.conn.send_rst_stream(se.stream_id, se.error_code, &mut cli.wbuf);
                                                }
                                            }
                                            Err(err) => {
                                                let _ = cli.conn.send_goaway(cli.conn.last_remote_stream_id(), err.error_code(), b"h2c-proxy", &mut cli.wbuf);
                                                cli.close_conn = true;
                                                pos += frame_len;
                                                break;
                                            }
                                        }
                                        pos += frame_len;
                                    }
                                    consume_buf(&mut cli.rbuf, &mut cli.filled, pos);
                                    if alive {
                                        let _ = dispatch_pending(tok, cli, &mut upstreams, &mut idle_upstreams, &mut free_req_bufs);
                                    }
                                }
                            }
                        }
                        if alive && !cli.wbuf.is_empty() && !flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff) {
                            alive = false;
                        }
                        if alive {
                            let want_w = cli.woff < cli.wbuf.len();
                            if (cli.peer_closed || cli.close_conn) && !want_w && cli.in_flight_ups.is_empty() && cli.pending_reqs.is_empty() && cli.pending_tx.is_empty() {
                                alive = false;
                            } else if want_w != cli.want_w {
                                cli.want_w = want_w;
                                let mut mask = EPOLLIN | EPOLLRDHUP;
                                if want_w {
                                    mask |= EPOLLOUT;
                                }
                                if ep.modify(cli.stream.as_raw_fd(), mask, tok).is_err() {
                                    alive = false;
                                }
                            }
                        }
                    }
                    if !alive && let Some(mut cli) = clients.remove(tok) {
                        ep.del(cli.stream.as_raw_fd());
                        while let Some((_, buf)) = cli.pending_reqs.pop_front() {
                            if free_req_bufs.len() < 128 {
                                free_req_bufs.push(buf);
                            }
                        }
                        for (up_tok, _) in cli.in_flight_ups.drain() {
                            if let Some(up) = upstreams.remove(up_tok) {
                                ep.del(up.stream.as_raw_fd());
                            }
                        }
                    }
                } else {
                    let up_tok = tok & !UPSTREAM_TOKEN_BIT;
                    let mut remove_up = false;
                    let mut done_owner: Option<(u64, u32, bool)> = None;
                    if let Some(up) = upstreams.get_mut(up_tok) {
                        if let Some((cli_tok, sid)) = up.owner {
                            let mut up_alive = true;
                            let mut body_span: Option<(usize, usize, usize)> = None;
                            if up.connecting {
                                if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 {
                                    up_alive = false;
                                } else if (ev_bits & EPOLLOUT) != 0 {
                                    if check_socket_error(up.stream.as_raw_fd()).is_err() {
                                        up_alive = false;
                                    } else {
                                        up.connecting = false;
                                        if !flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                                            up_alive = false;
                                        }
                                    }
                                }
                            } else {
                                if (ev_bits & (EPOLLERR | EPOLLHUP)) != 0 && (ev_bits & EPOLLIN) == 0 {
                                    up_alive = false;
                                }
                                if up_alive && (ev_bits & EPOLLOUT) != 0 && !flush_nonblocking(&mut up.stream, &mut up.wbuf, &mut up.woff) {
                                    up_alive = false;
                                }
                            }
                            if up_alive && !up.connecting && (ev_bits & (EPOLLIN | EPOLLRDHUP)) != 0 {
                                let (ok, closed) = read_into_buf(&mut up.stream, &mut up.rbuf, &mut up.filled);
                                if !ok {
                                    up_alive = false;
                                } else {
                                    match parse_complete_upstream_body(&up.rbuf[..up.filled], &mut up.resp) {
                                        Ok(Some(span)) => body_span = Some(span),
                                        Ok(None) if closed => up_alive = false,
                                        Ok(None) => {}
                                        Err(()) => up_alive = false,
                                    }
                                }
                            }
                            if let Some((body_start, body_end, consumed)) = body_span {
                                if let Some(cli) = clients.get_mut(cli_tok) {
                                    let body = &up.rbuf[body_start..body_end];
                                    if cli.conn.send_response(sid, &[(b":status", b"200"), (b"content-type", b"application/json")], false, &mut cli.wbuf).is_ok()
                                        && let Ok((sent, _)) = cli.conn.send_data_partial(sid, body, true, &mut cli.wbuf)
                                        && sent < body.len()
                                    {
                                        cli.pending_tx.insert(sid, (body.to_vec(), sent));
                                    }
                                    if !dirty_clients.contains(&cli_tok) {
                                        dirty_clients.push(cli_tok);
                                    }
                                }
                                consume_buf(&mut up.rbuf, &mut up.filled, consumed);
                                up.owner = None;
                                if up.want_w {
                                    up.want_w = false;
                                    if ep.modify(up.stream.as_raw_fd(), EPOLLIN | EPOLLRDHUP, tok).is_err() {
                                        remove_up = true;
                                    }
                                }
                                if !remove_up && idle_upstreams.len() < 64 {
                                    idle_upstreams.push(up_tok);
                                } else {
                                    remove_up = true;
                                }
                                if remove_up {
                                    ep.del(up.stream.as_raw_fd());
                                }
                                done_owner = Some((cli_tok, sid, true));
                            } else if !up_alive {
                                ep.del(up.stream.as_raw_fd());
                                remove_up = true;
                                done_owner = Some((cli_tok, sid, false));
                            } else {
                                let want_w = up.connecting || up.woff < up.wbuf.len();
                                if want_w != up.want_w {
                                    up.want_w = want_w;
                                    let mut mask = EPOLLIN | EPOLLRDHUP;
                                    if want_w {
                                        mask |= EPOLLOUT;
                                    }
                                    if ep.modify(up.stream.as_raw_fd(), mask, tok).is_err() {
                                        ep.del(up.stream.as_raw_fd());
                                        remove_up = true;
                                        done_owner = Some((cli_tok, sid, false));
                                    }
                                }
                            }
                        } else {
                            let closed_or_err = (ev_bits & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0;
                            if closed_or_err || !read_into_buf(&mut up.stream, &mut up.rbuf, &mut up.filled).0 || up.filled == 0 {
                                ep.del(up.stream.as_raw_fd());
                                remove_up = true;
                            }
                        }
                    }
                    if remove_up {
                        upstreams.remove(up_tok);
                    }
                    if let Some((cli_tok, sid, ok)) = done_owner {
                        let mut cli_alive = true;
                        if let Some(cli) = clients.get_mut(cli_tok) {
                            cli.in_flight_ups.remove(&up_tok);
                            if !ok {
                                let _ = cli.conn.send_rst_stream(sid, ErrorCode::InternalError, &mut cli.wbuf);
                                if !flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff) {
                                    cli_alive = false;
                                }
                            }
                            if cli_alive {
                                let _ = dispatch_pending(cli_tok, cli, &mut upstreams, &mut idle_upstreams, &mut free_req_bufs);
                                if !dirty_clients.contains(&cli_tok) {
                                    let want_w = cli.woff < cli.wbuf.len();
                                    if (cli.peer_closed || cli.close_conn) && !want_w && cli.in_flight_ups.is_empty() && cli.pending_reqs.is_empty() && cli.pending_tx.is_empty() {
                                        cli_alive = false;
                                    } else if want_w != cli.want_w {
                                        cli.want_w = want_w;
                                        let mut mask = EPOLLIN | EPOLLRDHUP;
                                        if want_w {
                                            mask |= EPOLLOUT;
                                        }
                                        if ep.modify(cli.stream.as_raw_fd(), mask, cli_tok).is_err() {
                                            cli_alive = false;
                                        }
                                    }
                                }
                            }
                        }
                        if !cli_alive && let Some(mut cli) = clients.remove(cli_tok) {
                            ep.del(cli.stream.as_raw_fd());
                            while let Some((_, buf)) = cli.pending_reqs.pop_front() {
                                if free_req_bufs.len() < 128 {
                                    free_req_bufs.push(buf);
                                }
                            }
                            for (u2, _) in cli.in_flight_ups.drain() {
                                if let Some(up2) = upstreams.remove(u2) {
                                    ep.del(up2.stream.as_raw_fd());
                                }
                            }
                        }
                    }
                }
            }
            for &cli_tok in &dirty_clients {
                let mut cli_alive = true;
                if let Some(cli) = clients.get_mut(cli_tok) {
                    if !cli.wbuf.is_empty() && !flush_nonblocking(&mut cli.stream, &mut cli.wbuf, &mut cli.woff) {
                        cli_alive = false;
                    }
                    if cli_alive {
                        let want_w = cli.woff < cli.wbuf.len();
                        if (cli.peer_closed || cli.close_conn) && !want_w && cli.in_flight_ups.is_empty() && cli.pending_reqs.is_empty() && cli.pending_tx.is_empty() {
                            cli_alive = false;
                        } else if want_w != cli.want_w {
                            cli.want_w = want_w;
                            let mut mask = EPOLLIN | EPOLLRDHUP;
                            if want_w {
                                mask |= EPOLLOUT;
                            }
                            if ep.modify(cli.stream.as_raw_fd(), mask, cli_tok).is_err() {
                                cli_alive = false;
                            }
                        }
                    }
                }
                if !cli_alive && let Some(mut cli) = clients.remove(cli_tok) {
                    ep.del(cli.stream.as_raw_fd());
                    while let Some((_, buf)) = cli.pending_reqs.pop_front() {
                        if free_req_bufs.len() < 128 {
                            free_req_bufs.push(buf);
                        }
                    }
                    for (u2, _) in cli.in_flight_ups.drain() {
                        if let Some(up2) = upstreams.remove(u2) {
                            ep.del(up2.stream.as_raw_fd());
                        }
                    }
                }
            }
        }
    }

    struct WsEpollConn {
        stream: TcpStream,
        rbuf: Vec<u8>,
        filled: usize,
        wbuf: Vec<u8>,
        woff: usize,
        upgraded: bool,
        dec: Option<WsFrameDecoder>,
        comp: Option<WsMessageCompressor<BodyWsDeflateCompressor>>,
        decomp: Option<WsMessageDecompressor<BodyWsDeflateDecompressor>>,
        plain: Vec<u8>,
        wire: Vec<u8>,
    }

    impl WsEpollConn {
        fn new(stream: TcpStream) -> Self {
            Self { stream, rbuf: vec![0u8; 4096], filled: 0, wbuf: Vec::with_capacity(1024), woff: 0, upgraded: false, dec: None, comp: None, decomp: None, plain: Vec::new(), wire: Vec::new() }
        }
    }

    impl EpollConn for WsEpollConn {
        fn raw_fd(&self) -> RawFd {
            self.stream.as_raw_fd()
        }

        fn wants_write(&self) -> bool {
            self.woff < self.wbuf.len()
        }

        fn on_readable(&mut self) -> bool {
            let (ok, peer_closed) = read_into_buf(&mut self.stream, &mut self.rbuf, &mut self.filled);
            if !ok {
                return false;
            }
            if !self.upgraded {
                let Some(pos) = self.rbuf[..self.filled].windows(4).position(|w| w == b"\r\n\r\n") else {
                    return !peer_closed && self.filled <= 16_384;
                };
                let head_end = pos + 4;
                let mut req = SpanReq::default();
                let Ok(SecureStatus::Complete(_)) = parse_request_secure_default(&self.rbuf[..head_end], &mut req) else {
                    return false;
                };
                let head = &self.rbuf[..head_end];
                let path = req.path_slice(head);
                let ws_key = req.headers_all(head, b"sec-websocket-key").next().and_then(|val| SecWebSocketKey::parse(val).ok());
                let ws_ext_raw = req.headers_all(head, b"sec-websocket-extensions").next().map(|val| val.to_vec());
                let Some(key) = ws_key else { return false };
                let accept = SecWebSocketAccept::from_key(key);
                let mut accept_buf = [0u8; 64];
                let mut accept_sink = SliceSink::new(&mut accept_buf);
                if accept.encode(&mut accept_sink).is_err() {
                    return false;
                }
                let deflate_cfg = if path == b"/ws-deflate" {
                    ws_ext_raw.as_deref().and_then(|raw| SecWebSocketExtensions::parse(raw).ok()).and_then(|exts| {
                        let policy = PerMessageDeflatePolicy::new().with_server_no_context_takeover(true).with_client_no_context_takeover(true);
                        PerMessageDeflateConfig::negotiate_from_extensions(&exts, &policy)
                    })
                } else {
                    None
                };
                let mut resp = [0u8; 384];
                let mut rlen = 0usize;
                let mut push_slice = |s: &[u8]| -> bool {
                    if rlen + s.len() > resp.len() {
                        return false;
                    }
                    resp[rlen..rlen + s.len()].copy_from_slice(s);
                    rlen += s.len();
                    true
                };
                if !push_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ") || !push_slice(accept_sink.as_slice()) || !push_slice(b"\r\n") {
                    return false;
                }
                if let Some(cfg) = deflate_cfg {
                    let mut ext_buf = [0u8; 128];
                    let mut ext_sink = SliceSink::new(&mut ext_buf);
                    if cfg.encode(&mut ext_sink).is_ok() && (!push_slice(b"Sec-WebSocket-Extensions: ") || !push_slice(ext_sink.as_slice()) || !push_slice(b"\r\n")) {
                        return false;
                    }
                }
                if !push_slice(b"\r\n") {
                    return false;
                }
                if !flush_vectored_or_queue(&mut self.stream, &resp[..rlen], &[], &mut self.wbuf, &mut self.woff) {
                    return false;
                }
                consume_buf(&mut self.rbuf, &mut self.filled, head_end);
                self.dec = Some(WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_allow_rsv1(deflate_cfg.is_some()).with_max_frame_payload(1 << 20).with_max_message_payload(1 << 20)));
                self.comp = deflate_cfg.map(|c| WsMessageCompressor::for_role(BodyWsDeflateCompressor::new(CompressionLevel::Fast, c.no_context_takeover_for_sender(WsRole::Server)), &c, WsRole::Server));
                self.decomp = deflate_cfg.map(|c| WsMessageDecompressor::for_role(BodyWsDeflateDecompressor::new(), &c, WsRole::Server, 1 << 20));
                self.upgraded = true;
            }

            let mut pos = 0usize;
            while pos < self.filled {
                let Some(dec) = self.dec.as_mut() else { return false };
                let (hdr, hdr_len) = match dec.decode_header(&self.rbuf[pos..self.filled]) {
                    Ok(FrameHeaderStatus::Complete(h, n)) => (h, n),
                    Ok(FrameHeaderStatus::Partial(_)) => break,
                    Err(_) => return false,
                };
                let Ok(plen) = usize::try_from(hdr.payload_len) else { return false };
                let total = hdr_len + plen;
                if self.filled - pos < total {
                    break;
                }
                let pstart = pos + hdr_len;
                let pend = pos + total;
                if let Some(mask) = hdr.mask {
                    apply_mask(mask, &mut self.rbuf[pstart..pend]);
                }
                if dec.validate_payload_chunk(&hdr, &self.rbuf[pstart..pend], true).is_err() {
                    return false;
                }
                match hdr.opcode {
                    Opcode::Close => {
                        let close_hdr = FrameHeader::new(true, Opcode::Close, plen as u64);
                        let mut hbuf = [0u8; 16];
                        let mut hsink = SliceSink::new(&mut hbuf);
                        if let Ok(hlen) = close_hdr.encode(&mut hsink) {
                            let _ = flush_vectored_or_queue(&mut self.stream, &hbuf[..hlen], &self.rbuf[pstart..pend], &mut self.wbuf, &mut self.woff);
                        }
                        return false;
                    }
                    Opcode::Ping => {
                        let ping_hdr = FrameHeader::new(true, Opcode::Pong, plen as u64);
                        let mut hbuf = [0u8; 16];
                        let mut hsink = SliceSink::new(&mut hbuf);
                        let Ok(hlen) = ping_hdr.encode(&mut hsink) else { return false };
                        if !flush_vectored_or_queue(&mut self.stream, &hbuf[..hlen], &self.rbuf[pstart..pend], &mut self.wbuf, &mut self.woff) {
                            return false;
                        }
                    }
                    Opcode::Text | Opcode::Binary => {
                        if hdr.rsv1
                            && let (Some(d), Some(c)) = (self.decomp.as_mut(), self.comp.as_mut())
                        {
                            self.plain.clear();
                            if d.decompress_message(hdr.opcode, &self.rbuf[pstart..pend], &mut self.plain).is_err() {
                                return false;
                            }
                            self.wire.clear();
                            if c.compress_message(hdr.opcode, &self.plain, &mut self.wire).is_err() {
                                return false;
                            }
                            let wire_hdr = FrameHeader::new(true, hdr.opcode, self.wire.len() as u64).with_rsv1(true);
                            let mut hbuf = [0u8; 16];
                            let mut hsink = SliceSink::new(&mut hbuf);
                            let Ok(hlen) = wire_hdr.encode(&mut hsink) else { return false };
                            if !flush_vectored_or_queue(&mut self.stream, &hbuf[..hlen], &self.wire, &mut self.wbuf, &mut self.woff) {
                                return false;
                            }
                        } else {
                            let echo_hdr = FrameHeader::new(true, hdr.opcode, plen as u64);
                            let mut hbuf = [0u8; 16];
                            let mut hsink = SliceSink::new(&mut hbuf);
                            let Ok(hlen) = echo_hdr.encode(&mut hsink) else { return false };
                            if !flush_vectored_or_queue(&mut self.stream, &hbuf[..hlen], &self.rbuf[pstart..pend], &mut self.wbuf, &mut self.woff) {
                                return false;
                            }
                        }
                    }
                    Opcode::Pong | Opcode::Continuation => {}
                }
                pos = pend;
            }
            consume_buf(&mut self.rbuf, &mut self.filled, pos);
            !peer_closed || self.wants_write()
        }

        fn on_writable(&mut self) -> bool {
            flush_nonblocking(&mut self.stream, &mut self.wbuf, &mut self.woff)
        }
    }

    pub fn serve_ws_epoll_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>) {
        serve_epoll_multithreaded(listener, server_threads, stop, WsEpollConn::new);
    }

    pub fn serve_h2c_proxy_epoll_loop(listener: TcpListener, server_threads: usize, stop: Option<Arc<AtomicBool>>, up_addr: std::net::SocketAddr) {
        let threads = server_threads.max(1);
        if threads == 1 {
            run_h2c_proxy_epoll_worker(listener, stop, up_addr);
            return;
        }
        let listeners = split_reuseport_listeners(listener, threads);
        let mut handles = Vec::with_capacity(listeners.len());
        for l in listeners {
            let s = stop.as_ref().map(Arc::clone);
            handles.push(thread::spawn(move || run_h2c_proxy_epoll_worker(l, s, up_addr)));
        }
        for h in handles {
            let _ = h.join();
        }
    }
}

fn serve_h1_loop(listener: TcpListener, server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) {
    const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
    #[cfg(target_os = "linux")]
    if transport.use_epoll() {
        linux_transport::serve_h1_epoll_loop(listener, server_threads, stop, RESP);
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = transport;
    serve_tcp_multithreaded(listener, server_threads, stop, |st| serve_h1_static_conn(st, RESP));
}

const PROXY_UPSTREAM_RESP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 79\r\nConnection: keep-alive\r\n\r\n{\"status\":\"ok\",\"service\":\"upstream-origin\",\"proxy\":\"marbhttp\",\"items\":[1,2,3,4]}";

struct UpstreamOriginHandle {
    addr: SocketAddr,
    pool: Arc<Mutex<Vec<TcpStream>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl UpstreamOriginHandle {
    fn spawn(server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) -> Option<Self> {
        let up_listener = bind_tcp_listener_for_bench().ok()?;
        let addr = up_listener.local_addr().ok()?;
        let up_threads = server_threads.max(1);
        let handle = thread::spawn(move || {
            #[cfg(target_os = "linux")]
            if transport.use_epoll() {
                linux_transport::serve_h1_epoll_loop(up_listener, up_threads, stop, PROXY_UPSTREAM_RESP);
                return;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = transport;
            serve_tcp_multithreaded(up_listener, up_threads, stop, |st| serve_h1_static_conn(st, PROXY_UPSTREAM_RESP));
        });
        Some(Self { addr, pool: Arc::new(Mutex::new(Vec::with_capacity(32))), handle: Some(handle) })
    }

    fn shutdown(mut self, stop: Option<Arc<AtomicBool>>) {
        if let Ok(mut g) = self.pool.lock() {
            g.clear();
        }
        if let Some(s) = stop {
            s.store(true, Ordering::Release);
        }
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn forward_to_upstream_pooled(up_addr: SocketAddr, pool: &Mutex<Vec<TcpStream>>, tag: &str, fwd_req: &[u8], up_rbuf: &mut Vec<u8>, up_body: &mut Vec<u8>) -> bool {
    let mut up_stream = match pool.lock().ok().and_then(|mut g| g.pop()) {
        Some(s) => s,
        None => match connect_tcp_stream(up_addr, tag) {
            Ok(s) => s,
            Err(_) => return false,
        },
    };
    let ok = up_stream.write_all(fwd_req).is_ok() && read_http1_response_from(&mut up_stream, up_rbuf, false, true, Some(up_body)).is_ok();
    if !ok {
        let Ok(mut fresh) = connect_tcp_stream(up_addr, tag) else { return false };
        if fresh.write_all(fwd_req).is_err() || read_http1_response_from(&mut fresh, up_rbuf, false, true, Some(up_body)).is_err() {
            return false;
        }
        up_stream = fresh;
    }
    if let Ok(mut g) = pool.lock()
        && g.len() < 32
    {
        g.push(up_stream);
    }
    true
}

fn serve_h1_proxy_loop(listener: TcpListener, server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) {
    let Some(upstream) = UpstreamOriginHandle::spawn(server_threads, transport, stop.as_ref().map(Arc::clone)) else { return };
    let up_addr = upstream.addr;
    let pool_blocking = Arc::clone(&upstream.pool);
    let run_blocking = |listener: TcpListener| {
        let pool = pool_blocking;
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

                            if !forward_to_upstream_pooled(up_addr, &pool, "h1-proxy-up", &fwd_req, &mut up_rbuf, &mut up_body) {
                                return;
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
    };
    #[cfg(target_os = "linux")]
    if transport.use_epoll() {
        linux_transport::serve_h1_proxy_epoll_loop(listener, server_threads, stop.clone(), up_addr);
    } else {
        run_blocking(listener);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = transport;
        run_blocking(listener);
    }

    upstream.shutdown(stop);
}

fn serve_h2c_loop(listener: TcpListener, server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) {
    #[cfg(target_os = "linux")]
    if transport.use_epoll() {
        linux_transport::serve_h2c_epoll_loop(listener, server_threads, stop, b"ok-h2", b"e2e");
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = transport;
    serve_tcp_multithreaded(listener, server_threads, stop, |st| serve_h2_conn(st, b"ok-h2", b"e2e"));
}

fn serve_h2c_proxy_conn(mut cli: TcpStream, up_addr: SocketAddr, pool: &Mutex<Vec<TcpStream>>) {
    use marbhttp_h2::{ErrorCode, ErrorScope, H2Config, H2Connection, CLIENT_PREFACE};

    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(5)));
    let cfg = H2Config::new();
    let max_frame_size = cfg.max_frame_size as usize;
    let mut conn = H2Connection::new(cfg);
    let mut preface = [0u8; CLIENT_PREFACE.len()];
    if cli.read_exact(&mut preface).is_err() || conn.feed_preface(&preface).is_err() {
        return;
    }
    let mut wbuf = Vec::with_capacity(8192);
    if conn.send_local_settings(&mut wbuf).is_err() || cli.write_all(&wbuf).is_err() {
        return;
    }
    let mut rbuf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let mut up_rbuf = Vec::with_capacity(1024);
    let mut up_body = Vec::with_capacity(256);
    let mut fwd_req = Vec::with_capacity(256);
    let mut pending_paths: HashMap<u32, String> = HashMap::new();
    let mut pending_tx: HashMap<u32, (Vec<u8>, usize)> = HashMap::new();
    let mut ready_streams: Vec<(u32, String)> = Vec::with_capacity(16);

    let forward_one = |path: &str, fwd_req: &mut Vec<u8>, up_rbuf: &mut Vec<u8>, up_body: &mut Vec<u8>| -> bool {
        fwd_req.clear();
        let _ = write!(fwd_req, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: marbhttp-h2c-proxy\r\nConnection: keep-alive\r\n\r\n");
        forward_to_upstream_pooled(up_addr, pool, "h2c-proxy-up", fwd_req, up_rbuf, up_body)
    };

    loop {
        match cli.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
        }
        wbuf.clear();
        ready_streams.clear();
        let mut pos = 0usize;
        let mut close_conn = false;
        while rbuf.len() - pos >= 9 {
            let b = &rbuf[pos..pos + 9];
            let payload_len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
            if payload_len > max_frame_size {
                let _ = conn.send_goaway(conn.last_remote_stream_id(), ErrorCode::FrameSizeError, b"h2c-proxy", &mut wbuf);
                close_conn = true;
                break;
            }
            let frame_len = 9 + payload_len;
            if rbuf.len() - pos < frame_len {
                break;
            }
            match conn.feed_frame(&rbuf[pos..pos + frame_len]) {
                Ok((H2Event::Settings { ack: false }, _)) => {
                    let _ = conn.send_settings_ack(&mut wbuf);
                }
                Ok((H2Event::Ping { ack: false, opaque_data }, _)) => {
                    let _ = conn.send_ping(opaque_data, true, &mut wbuf);
                }
                Ok((H2Event::WindowUpdate { .. }, _)) => {
                    let mut sids: Vec<u32> = pending_tx.keys().copied().collect();
                    sids.sort_unstable();
                    for sid in sids {
                        if pending_tx.get_mut(&sid).is_some_and(|(body, off)| match conn.send_data_partial(sid, &body[*off..], true, &mut wbuf) {
                            Ok((n, _)) => {
                                *off += n;
                                *off >= body.len()
                            }
                            Err(_) => true,
                        }) {
                            pending_tx.remove(&sid);
                        }
                    }
                }
                Ok((H2Event::RequestHeaders { stream_id, head, end_stream }, _)) => {
                    let path = head.path(conn.header_scratch()).and_then(|p| std::str::from_utf8(p).ok()).unwrap_or("/health").to_string();
                    if end_stream {
                        ready_streams.push((stream_id, path));
                    } else {
                        pending_paths.insert(stream_id, path);
                    }
                }
                Ok((H2Event::Data { stream_id, end_stream: true, .. }, _)) | Ok((H2Event::Trailers { stream_id }, _)) => {
                    let path = pending_paths.remove(&stream_id).unwrap_or_else(|| "/health".to_string());
                    ready_streams.push((stream_id, path));
                }
                Ok((H2Event::RstStream { stream_id, .. }, _)) => {
                    pending_paths.remove(&stream_id);
                    pending_tx.remove(&stream_id);
                }
                Ok((H2Event::GoAway { .. }, _)) => {
                    close_conn = true;
                    break;
                }
                Ok(_) => {}
                Err(err) if err.scope() == ErrorScope::Stream => {
                    if let Some(se) = conn.take_last_stream_error() {
                        let _ = conn.send_rst_stream(se.stream_id, se.error_code, &mut wbuf);
                    }
                }
                Err(err) => {
                    let _ = conn.send_goaway(conn.last_remote_stream_id(), err.error_code(), b"h2c-proxy", &mut wbuf);
                    close_conn = true;
                    break;
                }
            }
            pos += frame_len;
        }
        if pos > 0 {
            rbuf.drain(..pos);
        }
        for (sid, path) in ready_streams.drain(..) {
            if !forward_one(&path, &mut fwd_req, &mut up_rbuf, &mut up_body) {
                let _ = conn.send_rst_stream(sid, ErrorCode::InternalError, &mut wbuf);
                continue;
            }
            if conn.send_response(sid, &[(b":status", b"200"), (b"content-type", b"application/json")], false, &mut wbuf).is_ok()
                && let Ok((n, _)) = conn.send_data_partial(sid, &up_body, true, &mut wbuf)
                && n < up_body.len()
            {
                pending_tx.insert(sid, (up_body.clone(), n));
            }
        }
        if !wbuf.is_empty() && cli.write_all(&wbuf).is_err() {
            break;
        }
        if close_conn {
            break;
        }
    }
}

fn serve_h2c_proxy_loop(listener: TcpListener, server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) {
    let Some(upstream) = UpstreamOriginHandle::spawn(server_threads, transport, stop.as_ref().map(Arc::clone)) else { return };
    let up_addr = upstream.addr;
    #[cfg(target_os = "linux")]
    if transport.use_epoll() {
        linux_transport::serve_h2c_proxy_epoll_loop(listener, server_threads, stop.clone(), up_addr);
        upstream.shutdown(stop);
        return;
    }
    let pool_srv = Arc::clone(&upstream.pool);
    serve_tcp_multithreaded(listener, server_threads, stop.clone(), move |cli| {
        serve_h2c_proxy_conn(cli, up_addr, &pool_srv);
    });
    upstream.shutdown(stop);
}

fn start_httpbin_server(cfg: RunCfg) -> Result<ServerHandle, String> {
    if cfg.isolate {
        return spawn_isolated_server("httpbin", cfg.server_threads, cfg.transport, cfg.udp_offload);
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
fn serve_h3_quic_udp_worker(srv_sock: UdpSocket, udp_offload: bool, stop: Option<Arc<AtomicBool>>, stream_stride: u64, stream_offset: u64) {
    let _ = srv_sock.set_read_timeout(Some(Duration::from_millis(50)));
    #[cfg(target_os = "linux")]
    let mut offload = linux_transport::UdpOffloadSocket::new(srv_sock, udp_offload);
    #[cfg(not(target_os = "linux"))]
    let _ = udp_offload;
    let mut rbuf = vec![0u8; 65_536];
    let mut resp_hdr = Vec::with_capacity(64);
    let mut resp_h3 = Vec::with_capacity(128);
    let mut resp_pkt = Vec::with_capacity(160);
    let mut batch_buf = Vec::with_capacity(4096);
    let mut qenc = QpackEncoder::new(0, false);
    let mut h3_srv = H3Connection::new_established(H3Config::new());
    let mut next_stream_id = stream_offset * 4;
    while stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        #[cfg(target_os = "linux")]
        let Ok((n, peer, gro_seg)) = offload.recv_gro(&mut rbuf) else {
            continue;
        };
        #[cfg(not(target_os = "linux"))]
        let Ok((n, peer, gro_seg)) = srv_sock.recv_from(&mut rbuf).map(|(n, p)| (n, p, None::<u16>)) else {
            continue;
        };

        let seg_len = gro_seg.map(usize::from).filter(|&sz| sz > 0).unwrap_or(n.max(1));
        batch_buf.clear();
        let mut batch_seg_size: Option<u16> = None;
        for dgram in rbuf[..n].chunks(seg_len) {
            let Ok((pn, _client_sid, h3_payload)) = decode_quic_h3_datagram(dgram) else { continue };
            let sid = next_stream_id;
            next_stream_id += stream_stride * 4;
            if let Ok((H3Event::RequestHeaders { .. }, _)) = h3_srv.feed_request_frame(sid, h3_payload, true) {
                resp_hdr.clear();
                qenc.encode_field_section(&[(b":status", b"200")], &mut resp_hdr, None);
                resp_h3.clear();
                let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &resp_hdr }, &mut resp_h3);
                let _ = encode_h3_frame(&H3Frame::Data { payload: b"ok-h3" }, &mut resp_h3);
                if encode_quic_h3_datagram(pn, sid, &resp_h3, &mut resp_pkt).is_ok() {
                    let pkt_len = u16::try_from(resp_pkt.len()).ok();
                    if batch_buf.is_empty() {
                        batch_seg_size = pkt_len;
                        batch_buf.extend_from_slice(&resp_pkt);
                    } else if batch_seg_size == pkt_len {
                        batch_buf.extend_from_slice(&resp_pkt);
                    } else {
                        #[cfg(target_os = "linux")]
                        let _ = offload.send_gso_batch(&batch_buf, batch_seg_size.unwrap_or(0), Some(peer));
                        #[cfg(not(target_os = "linux"))]
                        for chunk in batch_buf.chunks(usize::from(batch_seg_size.unwrap_or(0)).max(batch_buf.len())) {
                            let _ = srv_sock.send_to(chunk, peer);
                        }
                        batch_buf.clear();
                        batch_seg_size = pkt_len;
                        batch_buf.extend_from_slice(&resp_pkt);
                    }
                }
            }
        }
        if !batch_buf.is_empty() {
            #[cfg(target_os = "linux")]
            let _ = offload.send_gso_batch(&batch_buf, batch_seg_size.unwrap_or(0), Some(peer));
            #[cfg(not(target_os = "linux"))]
            for chunk in batch_buf.chunks(usize::from(batch_seg_size.unwrap_or(0)).max(batch_buf.len())) {
                let _ = srv_sock.send_to(chunk, peer);
            }
        }
    }
}

#[cfg(not(feature = "h3-quic"))]
fn serve_h3_quic_udp_loop(srv_sock: UdpSocket, server_threads: usize, udp_offload: bool, stop: Option<Arc<AtomicBool>>) {
    let threads = server_threads.max(1);
    if threads == 1 {
        serve_h3_quic_udp_worker(srv_sock, udp_offload, stop, 1, 0);
        return;
    }
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let Ok(cloned) = srv_sock.try_clone() else { continue };
        let s = stop.as_ref().map(Arc::clone);
        let stride = threads as u64;
        let offset = idx as u64;
        handles.push(thread::spawn(move || serve_h3_quic_udp_worker(cloned, udp_offload, s, stride, offset)));
    }
    drop(srv_sock);
    for h in handles {
        let _ = h.join();
    }
}

fn run_serve_mode(mode: &str, server_threads: usize, transport: TcpTransport, udp_offload: bool) -> ExitCode {
    #[cfg(feature = "h3-quic")]
    let _ = udp_offload;
    match mode {
        "h1" | "h1-proxy" | "h2c" | "h2c-proxy" | "ws" => {
            let Ok(listener) = bind_tcp_listener_for_bench() else { return ExitCode::FAILURE };
            let Ok(addr) = listener.local_addr() else { return ExitCode::FAILURE };
            announce_ready(addr);
            match mode {
                "h1" => serve_h1_loop(listener, server_threads, transport, None),
                "h1-proxy" => serve_h1_proxy_loop(listener, server_threads, transport, None),
                "h2c-proxy" => serve_h2c_proxy_loop(listener, server_threads, transport, None),
                "ws" => serve_ws_loop(listener, server_threads, transport, None),
                _ => serve_h2c_loop(listener, server_threads, transport, None),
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
            serve_h3_quic_udp_loop(sock, server_threads, udp_offload, None);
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
    h3_in_flight: usize,
    workload: WorkloadSelection,
    server_threads: usize,
    target_rps: usize,
    transport: TcpTransport,
    udp_offload: bool,
    isolate: bool,
}

const WS_BENCH_PAYLOAD: &[u8] = concat!(
    "{\"service\":\"marbhttp-ws-e2e\",\"channel\":\"telemetry.v1\",\"status\":\"ok\",",
    "\"metrics\":{\"rps\":125000,\"p50_us\":18.4,\"p99_us\":64.2,\"compressed\":true},",
    "\"tags\":[\"websocket\",\"rfc6455\",\"rfc7692\",\"permessage-deflate\",\"loopback\",\"zero-copy\"],",
    "\"padding\":\"marbhttp-permessage-deflate-benchmark-payload-marbhttp-permessage-deflate-benchmark-payload\"}"
)
.as_bytes();

fn read_ws_frame_inplace(stream: &mut TcpStream, rbuf: &mut Vec<u8>, dec: &mut WsFrameDecoder) -> Result<(FrameHeader, usize, usize), String> {
    let (hdr, hdr_len) = loop {
        match dec.decode_header(rbuf).map_err(|e| format!("ws header decode: {e:?}"))? {
            FrameHeaderStatus::Complete(h, n) => break (h, n),
            FrameHeaderStatus::Partial(_) => {
                let old_len = rbuf.len();
                rbuf.resize(old_len + 4096, 0);
                let n = stream.read(&mut rbuf[old_len..]).map_err(|e| format!("ws read header: {e}"))?;
                rbuf.truncate(old_len + n);
                if n == 0 {
                    return Err("ws unexpected EOF reading header".into());
                }
            }
        }
    };
    let plen = usize::try_from(hdr.payload_len).map_err(|_| "ws payload_len overflow".to_string())?;
    let total = hdr_len + plen;
    while rbuf.len() < total {
        let old_len = rbuf.len();
        let want = (total - old_len).max(4096);
        rbuf.resize(old_len + want, 0);
        let n = stream.read(&mut rbuf[old_len..]).map_err(|e| format!("ws read payload: {e}"))?;
        rbuf.truncate(old_len + n);
        if n == 0 {
            return Err("ws unexpected EOF reading payload".into());
        }
    }
    if let Some(mask) = hdr.mask {
        apply_mask(mask, &mut rbuf[hdr_len..total]);
    }
    dec.validate_payload_chunk(&hdr, &rbuf[hdr_len..total], true).map_err(|e| format!("ws payload validate: {e:?}"))?;
    Ok((hdr, hdr_len, total))
}

fn read_ws_frame(stream: &mut TcpStream, rbuf: &mut Vec<u8>, dec: &mut WsFrameDecoder, payload_out: &mut Vec<u8>) -> Result<FrameHeader, String> {
    let (hdr, hdr_len, total) = read_ws_frame_inplace(stream, rbuf, dec)?;
    payload_out.clear();
    payload_out.extend_from_slice(&rbuf[hdr_len..total]);
    if total == rbuf.len() {
        rbuf.clear();
    } else {
        rbuf.drain(..total);
    }
    Ok(hdr)
}

fn write_all_two_slices(stream: &mut TcpStream, a: &[u8], b: &[u8]) -> std::io::Result<()> {
    let mut off = 0usize;
    let total = a.len() + b.len();
    while off < total {
        let written = if off < a.len() {
            let iov = [std::io::IoSlice::new(&a[off..]), std::io::IoSlice::new(b)];
            stream.write_vectored(&iov)
        } else {
            stream.write(&b[off - a.len()..])
        };
        match written {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "write_vectored returned 0")),
            Ok(n) => off += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_ws_frame(stream: &mut TcpStream, fin: bool, rsv1: bool, opcode: Opcode, mask: Option<[u8; 4]>, payload: &[u8], wbuf: &mut Vec<u8>) -> Result<(), String> {
    let hdr = FrameHeader::new(fin, opcode, payload.len() as u64).with_rsv1(rsv1).with_mask(mask);
    let mut hbuf = [0u8; 16];
    let mut hsink = SliceSink::new(&mut hbuf);
    let hlen = hdr.encode(&mut hsink).map_err(|e| format!("ws hdr encode: {e:?}"))?;
    if let Some(m) = mask {
        wbuf.clear();
        wbuf.extend_from_slice(&hbuf[..hlen]);
        let body_off = wbuf.len();
        wbuf.extend_from_slice(payload);
        apply_mask(m, &mut wbuf[body_off..]);
        stream.write_all(wbuf).map_err(|e| format!("ws write frame: {e}"))
    } else {
        write_all_two_slices(stream, &hbuf[..hlen], payload).map_err(|e| format!("ws write frame: {e}"))
    }
}

fn serve_ws_conn(mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut rbuf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if rbuf.len() > 16_384 {
            return;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
        }
    };
    let mut req = SpanReq::default();
    let Ok(SecureStatus::Complete(_)) = parse_request_secure_default(&rbuf[..head_end], &mut req) else {
        return;
    };
    let head = &rbuf[..head_end];
    let path = req.path_slice(head);
    let ws_key = req.headers_all(head, b"sec-websocket-key").next().and_then(|val| SecWebSocketKey::parse(val).ok());
    let ws_ext_raw = req.headers_all(head, b"sec-websocket-extensions").next().map(|val| val.to_vec());
    let Some(key) = ws_key else { return };
    let accept = SecWebSocketAccept::from_key(key);
    let mut accept_buf = [0u8; 64];
    let mut accept_sink = SliceSink::new(&mut accept_buf);
    if accept.encode(&mut accept_sink).is_err() {
        return;
    }
    let deflate_cfg = if path == b"/ws-deflate" {
        ws_ext_raw.as_deref().and_then(|raw| SecWebSocketExtensions::parse(raw).ok()).and_then(|exts| {
            let policy = PerMessageDeflatePolicy::new().with_server_no_context_takeover(true).with_client_no_context_takeover(true);
            PerMessageDeflateConfig::negotiate_from_extensions(&exts, &policy)
        })
    } else {
        None
    };
    let mut resp = Vec::with_capacity(256);
    resp.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    resp.extend_from_slice(accept_sink.as_slice());
    resp.extend_from_slice(b"\r\n");
    if let Some(cfg) = deflate_cfg {
        let mut ext_buf = [0u8; 128];
        let mut ext_sink = SliceSink::new(&mut ext_buf);
        if cfg.encode(&mut ext_sink).is_ok() {
            resp.extend_from_slice(b"Sec-WebSocket-Extensions: ");
            resp.extend_from_slice(ext_sink.as_slice());
            resp.extend_from_slice(b"\r\n");
        }
    }
    resp.extend_from_slice(b"\r\n");
    if stream.write_all(&resp).is_err() {
        return;
    }
    rbuf.drain(..head_end);

    let mut dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_allow_rsv1(deflate_cfg.is_some()).with_max_frame_payload(1 << 20).with_max_message_payload(1 << 20));
    let mut comp = deflate_cfg.map(|c| WsMessageCompressor::for_role(BodyWsDeflateCompressor::new(CompressionLevel::Fast, c.no_context_takeover_for_sender(WsRole::Server)), &c, WsRole::Server));
    let mut decomp = deflate_cfg.map(|c| WsMessageDecompressor::for_role(BodyWsDeflateDecompressor::new(), &c, WsRole::Server, 1 << 20));
    let mut plain = Vec::with_capacity(1024);
    let mut wire = Vec::with_capacity(1024);
    let mut wbuf = Vec::with_capacity(1024);

    while let Ok((hdr, hdr_len, total)) = read_ws_frame_inplace(&mut stream, &mut rbuf, &mut dec) {
        let payload = &rbuf[hdr_len..total];
        let keep_going = match hdr.opcode {
            Opcode::Close => {
                let _ = write_ws_frame(&mut stream, true, false, Opcode::Close, None, payload, &mut wbuf);
                false
            }
            Opcode::Ping => write_ws_frame(&mut stream, true, false, Opcode::Pong, None, payload, &mut wbuf).is_ok(),
            Opcode::Text | Opcode::Binary => {
                if hdr.rsv1
                    && let (Some(d), Some(c)) = (decomp.as_mut(), comp.as_mut())
                {
                    plain.clear();
                    if d.decompress_message(hdr.opcode, payload, &mut plain).is_err() {
                        false
                    } else {
                        wire.clear();
                        if c.compress_message(hdr.opcode, &plain, &mut wire).is_err() {
                            false
                        } else {
                            write_ws_frame(&mut stream, true, true, hdr.opcode, None, &wire, &mut wbuf).is_ok()
                        }
                    }
                } else {
                    write_ws_frame(&mut stream, true, false, hdr.opcode, None, payload, &mut wbuf).is_ok()
                }
            }
            Opcode::Pong | Opcode::Continuation => true,
        };
        if total == rbuf.len() {
            rbuf.clear();
        } else {
            rbuf.drain(..total);
        }
        if !keep_going {
            break;
        }
    }
}

fn serve_ws_loop(listener: TcpListener, server_threads: usize, transport: TcpTransport, stop: Option<Arc<AtomicBool>>) {
    #[cfg(target_os = "linux")]
    if matches!(transport, TcpTransport::Epoll) {
        linux_transport::serve_ws_epoll_loop(listener, server_threads, stop);
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = transport;
    serve_tcp_multithreaded(listener, server_threads, stop, serve_ws_conn);
}

fn ws_client_handshake(stream: &mut TcpStream, path: &str, use_deflate: bool) -> Result<(Vec<u8>, Option<PerMessageDeflateConfig>), String> {
    let key = SecWebSocketKey::from_nonce(*b"0123456789abcdef");
    let mut key_buf = [0u8; 32];
    let mut key_sink = SliceSink::new(&mut key_buf);
    key.encode(&mut key_sink).map_err(|e| format!("ws key encode: {e:?}"))?;
    let expected_accept = SecWebSocketAccept::from_key(key);
    let mut exp_buf = [0u8; 64];
    let mut exp_sink = SliceSink::new(&mut exp_buf);
    expected_accept.encode(&mut exp_sink).map_err(|e| format!("ws accept encode: {e:?}"))?;

    let mut req = Vec::with_capacity(256);
    req.extend_from_slice(b"GET ");
    req.extend_from_slice(path.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ");
    req.extend_from_slice(key_sink.as_slice());
    req.extend_from_slice(b"\r\n");
    if use_deflate {
        req.extend_from_slice(b"Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n");
    }
    req.extend_from_slice(b"\r\n");
    stream.write_all(&req).map_err(|e| format!("ws handshake write: {e}"))?;

    let mut rbuf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).map_err(|e| format!("ws handshake read: {e}"))?;
        if n == 0 {
            return Err("ws handshake EOF before 101".into());
        }
        rbuf.extend_from_slice(&tmp[..n]);
    };
    let head_str = std::str::from_utf8(&rbuf[..head_end]).map_err(|_| "ws handshake non-utf8".to_string())?;
    if !head_str.starts_with("HTTP/1.1 101 ") {
        return Err(format!("ws handshake expected 101, got: {}", head_str.lines().next().unwrap_or("")));
    }
    let exp_str = std::str::from_utf8(exp_sink.as_slice()).map_err(|_| "ws accept utf8".to_string())?;
    let mut accept_ok = false;
    let mut negotiated = None;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("sec-websocket-accept") && vt == exp_str {
                accept_ok = true;
            } else if kt.eq_ignore_ascii_case("sec-websocket-extensions")
                && let Ok(exts) = SecWebSocketExtensions::parse(vt.as_bytes())
                && let Some(ext) = exts.iter().next()
                && let Ok(cfg) = PerMessageDeflateConfig::parse_response(&ext)
            {
                negotiated = Some(cfg);
            }
        }
    }
    if !accept_ok {
        return Err("ws handshake Sec-WebSocket-Accept mismatch".into());
    }
    if use_deflate && negotiated.is_none() {
        return Err("ws-deflate handshake server did not negotiate permessage-deflate".into());
    }
    rbuf.drain(..head_end);
    Ok((rbuf, negotiated))
}

fn run_ws_case_on(addr: SocketAddr, name: &'static str, protocol: &'static str, path: &'static str, use_deflate: bool, opts: LoadOpts) -> Result<BenchMetric, String> {
    let ctx = MetricContext { name, protocol, load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid };
    run_concurrent_workers(opts.concurrency, opts.iters, name, ctx, move |worker_idx, gate| {
        let mut st = connect_tcp_stream(addr, name)?;
        let (mut rbuf, deflate_cfg) = ws_client_handshake(&mut st, path, use_deflate)?;
        let mut dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client).with_allow_rsv1(use_deflate).with_max_frame_payload(1 << 20).with_max_message_payload(1 << 20));
        let mut comp = deflate_cfg.map(|c| WsMessageCompressor::for_role(BodyWsDeflateCompressor::new(CompressionLevel::Fast, c.no_context_takeover_for_sender(WsRole::Client)), &c, WsRole::Client));
        let mut decomp = deflate_cfg.map(|c| WsMessageDecompressor::for_role(BodyWsDeflateDecompressor::new(), &c, WsRole::Client, 1 << 20));
        let mut rx_payload = Vec::with_capacity(1024);
        let mut plain = Vec::with_capacity(1024);
        let mut wire = Vec::with_capacity(1024);
        let mut wbuf = Vec::with_capacity(1024);
        let mask = [0x12, 0x34, 0x56, (worker_idx as u8).wrapping_add(0x78)];

        let mut roundtrip = |st: &mut TcpStream| -> Result<(), String> {
            if use_deflate {
                let c = comp.as_mut().ok_or("missing ws compressor")?;
                let d = decomp.as_mut().ok_or("missing ws decompressor")?;
                wire.clear();
                c.compress_message(Opcode::Text, WS_BENCH_PAYLOAD, &mut wire).map_err(|e| format!("ws compress: {e:?}"))?;
                write_ws_frame(st, true, true, Opcode::Text, Some(mask), &wire, &mut wbuf)?;
                let hdr = read_ws_frame(st, &mut rbuf, &mut dec, &mut rx_payload)?;
                if hdr.opcode != Opcode::Text {
                    return Err(format!("ws-deflate unexpected opcode {:?}", hdr.opcode));
                }
                if hdr.rsv1 {
                    plain.clear();
                    d.decompress_message(Opcode::Text, &rx_payload, &mut plain).map_err(|e| format!("ws decompress: {e:?}"))?;
                    if plain != WS_BENCH_PAYLOAD {
                        return Err(format!("ws-deflate echo payload mismatch (len={})", plain.len()));
                    }
                } else if rx_payload != WS_BENCH_PAYLOAD {
                    return Err(format!("ws-deflate uncompressed echo mismatch (len={})", rx_payload.len()));
                }
            } else {
                write_ws_frame(st, true, false, Opcode::Text, Some(mask), WS_BENCH_PAYLOAD, &mut wbuf)?;
                let hdr = read_ws_frame(st, &mut rbuf, &mut dec, &mut rx_payload)?;
                if hdr.opcode != Opcode::Text || hdr.rsv1 || rx_payload != WS_BENCH_PAYLOAD {
                    return Err(format!("ws echo mismatch (op={:?}, rsv1={}, len={})", hdr.opcode, hdr.rsv1, rx_payload.len()));
                }
            }
            Ok(())
        };

        for _ in 0..opts.warmup {
            roundtrip(&mut st)?;
        }
        if !gate.arrive() {
            return Err(format!("{name} warmup aborted by sibling worker"));
        }
        let mut samples = Vec::with_capacity(opts.iters);
        let worker_start = Instant::now();
        for i in 0..opts.iters {
            let t0 = paced_start(worker_start, worker_idx, i, opts.concurrency, opts.target_rps);
            roundtrip(&mut st)?;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        let _ = write_ws_frame(&mut st, true, false, Opcode::Close, Some(mask), &1000u16.to_be_bytes(), &mut wbuf);
        Ok(samples)
    })
}

fn run_ws_benches(cfg: RunCfg) -> Result<Vec<BenchMetric>, String> {
    if !cfg.workload.ws && !cfg.workload.ws_deflate {
        return Ok(Vec::new());
    }
    let srv = start_tcp_server(cfg, "ws", serve_ws_loop)?;
    let opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid: srv.server_pid(), isolation: srv.isolation };
    let mut out = Vec::with_capacity(2);
    if cfg.workload.ws {
        out.push(run_ws_case_on(srv.addr, "ws_echo", "websocket", "/ws", false, opts)?);
    }
    if cfg.workload.ws_deflate {
        out.push(run_ws_case_on(srv.addr, "ws_deflate_echo", "websocket-deflate", "/ws-deflate", true, opts)?);
    }
    Ok(out)
}

fn run_external_ws_benches(addr: SocketAddr, cfg: RunCfg, server_pid: Option<u32>) -> Result<Vec<BenchMetric>, String> {
    let opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid, isolation: "external" };
    let mut out = Vec::with_capacity(2);
    if cfg.workload.ws || !cfg.workload.explicit_filter {
        out.push(run_ws_case_on(addr, "ws_echo", "websocket", "/ws", false, opts)?);
    }
    if cfg.workload.ws_deflate || !cfg.workload.explicit_filter {
        out.push(run_ws_case_on(addr, "ws_deflate_echo", "websocket-deflate", "/ws-deflate", true, opts)?);
    }
    Ok(out)
}

fn run_h1_request_case_arc(addr: SocketAddr, name: &'static str, protocol: &'static str, req: Arc<[u8]>, opts: LoadOpts) -> Result<BenchMetric, String> {
    let ctx = MetricContext { name, protocol, load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: opts.isolation, server_pid: opts.server_pid };
    run_concurrent_workers(opts.concurrency, opts.iters, name, ctx, move |worker_idx, gate| {
        let mut st = connect_tcp_stream(addr, name)?;
        let mut rbuf = Vec::with_capacity(8192);
        for _ in 0..opts.warmup {
            st.write_all(&req).map_err(|e| e.to_string())?;
            read_http1_response(&mut st, &mut rbuf)?;
        }
        if !gate.arrive() {
            return Err(format!("{name} warmup aborted by sibling worker"));
        }
        let mut samples = Vec::with_capacity(opts.iters);
        let worker_start = Instant::now();
        for i in 0..opts.iters {
            let t0 = paced_start(worker_start, worker_idx, i, opts.concurrency, opts.target_rps);
            st.write_all(&req).map_err(|e| e.to_string())?;
            read_http1_response(&mut st, &mut rbuf)?;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        Ok(samples)
    })
}

fn run_h1_request_case(addr: SocketAddr, name: &'static str, protocol: &'static str, req: &'static [u8], opts: LoadOpts) -> Result<BenchMetric, String> {
    run_h1_request_case_arc(addr, name, protocol, Arc::<[u8]>::from(req), opts)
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
            H2Event::GoAway { error_code, .. } => {
                return Err(format!("h2 server sent GOAWAY ({error_code:?})"));
            }
            H2Event::RstStream { stream_id, error_code } => {
                return Err(format!("h2 server sent RST_STREAM on stream {stream_id} ({error_code:?})"));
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
    if deadline.is_none() {
        let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
    }
    loop {
        if in_flight.is_empty() {
            return Ok(completed);
        }
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Ok(completed);
            }
            let _ = st.set_read_timeout(Some(rem));
        }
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

fn run_h2c_reverse_proxy_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    let srv = start_tcp_server(cfg, "h2c-proxy", serve_h2c_proxy_loop)?;
    let addr = srv.addr;
    let ctx = MetricContext { name: "h2c_reverse_proxy_get", protocol: "http/2-proxy", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
    run_concurrent_workers(cfg.concurrency, cfg.iters, "h2-proxy", ctx, move |worker_idx, gate| {
        let (mut st, mut cli, mut wbuf, mut raw_rx) = h2_connect_and_handshake(addr)?;
        let _ = st.set_nodelay(true);
        raw_rx.clear();
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/health")];
        let mut io = H2cClientIo { st: &mut st, cli: &mut cli, wbuf: &mut wbuf, raw_rx: &mut raw_rx };
        run_h2c_worker_loop(&mut io, hdrs, worker_idx, cfg, cfg.warmup, None)?;
        if !gate.arrive() {
            return Err("h2-proxy warmup aborted by sibling worker".into());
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
}

#[cfg(not(feature = "h3-quic"))]
impl H3UdpClientState {
    fn new() -> Self {
        Self { qenc: QpackEncoder::new(0, false), qdec: QpackDecoder::new(0, 0), qsc: QpackScratch::new(), hdr_buf: Vec::with_capacity(128), req_h3: Vec::with_capacity(160), req_pkt: Vec::with_capacity(192) }
    }

    fn verify_h3_response(&mut self, pkt: &[u8]) -> Result<u8, String> {
        let (resp_pn, _resp_sid, h3_resp) = decode_quic_h3_datagram(pkt)?;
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
        Ok(resp_pn)
    }

    fn build_request_pkt(&mut self, pn: u8, sid: u64) -> Result<(), String> {
        self.hdr_buf.clear();
        self.qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"127.0.0.1"), (b":path", b"/")], &mut self.hdr_buf, None);
        self.req_h3.clear();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &self.hdr_buf }, &mut self.req_h3).map_err(|e| format!("h3 enc: {e:?}"))?;
        encode_quic_h3_datagram(pn, sid, &self.req_h3, &mut self.req_pkt)
    }

    fn roundtrip(&mut self, sock: &UdpSocket, pn: u8, sid: u64) -> Result<(), String> {
        self.build_request_pkt(pn, sid)?;
        sock.send(&self.req_pkt).map_err(|e| e.to_string())?;
        let mut rbuf = [0u8; 4096];
        let n = sock.recv(&mut rbuf).map_err(|e| e.to_string())?;
        let resp_pn = self.verify_h3_response(&rbuf[..n])?;
        if resp_pn != pn {
            return Err(format!("quic pn mismatch: expected {pn}, got {resp_pn}"));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn roundtrip_gso_batch(&mut self, offload: &mut linux_transport::UdpOffloadSocket, start_idx: usize, count: usize) -> Result<usize, String> {
        let mut batch_buf = Vec::with_capacity(count * 64);
        let mut seg_len: Option<usize> = None;
        let mut sent_count = 0usize;
        let mut expected_pns = [0u8; 16];
        let limit = count.min(expected_pns.len());
        for offset in 0..limit {
            let seq = start_idx + offset;
            let pn = (seq & 0xff) as u8;
            let sid = (seq as u64) * 4;
            self.build_request_pkt(pn, sid)?;
            if let Some(sl) = seg_len {
                if self.req_pkt.len() != sl {
                    break;
                }
            } else {
                seg_len = Some(self.req_pkt.len());
            }
            batch_buf.extend_from_slice(&self.req_pkt);
            expected_pns[sent_count] = pn;
            sent_count += 1;
        }
        let seg = seg_len.unwrap_or(0);
        let seg_u16 = u16::try_from(seg).map_err(|_| "h3 GSO segment size overflow".to_string())?;
        offload.send_gso_batch(&batch_buf, seg_u16, None).map_err(|e| format!("h3 gso send: {e}"))?;
        let mut rx_buf = [0u8; 16_384];
        let mut got = 0usize;
        while got < sent_count {
            let (n, _peer, gro_seg) = offload.recv_gro(&mut rx_buf).map_err(|e| format!("h3 gro recv: {e}"))?;
            let chunk_len = gro_seg.map(usize::from).filter(|&sz| sz > 0).unwrap_or(n.max(1));
            for dgram in rx_buf[..n].chunks(chunk_len) {
                let resp_pn = self.verify_h3_response(dgram)?;
                if !expected_pns[..sent_count].contains(&resp_pn) {
                    return Err(format!("quic batch unexpected pn {resp_pn}"));
                }
                got += 1;
                if got >= sent_count {
                    break;
                }
            }
        }
        Ok(sent_count)
    }
}

#[cfg(all(not(feature = "h3-quic"), target_os = "linux"))]
fn wait_h3_udp_readable(sock: &UdpSocket, timeout: Duration) {
    use std::os::unix::io::AsRawFd;

    if timeout.is_zero() {
        return;
    }
    let capped = timeout.min(Duration::from_millis(50));
    let ts = libc::timespec { tv_sec: capped.as_secs() as libc::time_t, tv_nsec: capped.subsec_nanos() as libc::c_long };
    let mut pfd = libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid stack-allocated `pollfd` for 1 descriptor and `ts` is a valid `timespec`.
    let _ = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
}

#[cfg(all(not(feature = "h3-quic"), not(target_os = "linux")))]
fn wait_h3_udp_readable(_sock: &UdpSocket, timeout: Duration) {
    let wait = timeout.min(Duration::from_millis(1));
    if !wait.is_zero() {
        thread::sleep(wait);
    }
}

#[cfg(not(feature = "h3-quic"))]
fn run_h3_udp_open_loop_worker(state: &mut H3UdpClientState, sock: &UdpSocket, worker_idx: usize, cfg: RunCfg, iters: usize, samples: &mut Vec<u64>) -> Result<usize, String> {
    sock.set_nonblocking(true).map_err(|e| format!("h3 set_nonblocking: {e}"))?;
    let max_in_flight = cfg.h3_in_flight.clamp(1, 64);
    let mut in_flight: [Option<Instant>; 256] = [None; 256];
    let mut in_flight_len = 0usize;
    let mut peak_in_flight = 0usize;
    let mut rbuf = [0u8; 4096];
    let worker_start = Instant::now();
    let mut sent = 0usize;
    let mut last_progress = Instant::now();

    while sent < iters || in_flight_len > 0 {
        let mut progressed = false;
        while sent < iters && in_flight_len < max_in_flight {
            let due = scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, cfg.target_rps);
            if due > Instant::now() {
                break;
            }
            let seq = cfg.warmup + sent;
            let pn = (seq & 0xff) as u8;
            if in_flight[pn as usize].is_some() {
                break;
            }
            state.build_request_pkt(pn, (seq as u64) * 4)?;
            match sock.send(&state.req_pkt) {
                Ok(_) => {
                    in_flight[pn as usize] = Some(due);
                    in_flight_len += 1;
                    peak_in_flight = peak_in_flight.max(in_flight_len);
                    sent += 1;
                    progressed = true;
                    last_progress = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("h3 open-loop send: {e}")),
            }
        }
        loop {
            match sock.recv(&mut rbuf) {
                Ok(n) => {
                    progressed = true;
                    let resp_pn = state.verify_h3_response(&rbuf[..n])?;
                    let t0 = in_flight[resp_pn as usize].take().ok_or_else(|| format!("h3 open-loop unexpected pn {resp_pn}"))?;
                    in_flight_len -= 1;
                    samples.push(t0.elapsed().as_nanos() as u64);
                    last_progress = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("h3 open-loop recv: {e}")),
            }
        }
        if in_flight_len > 0 && last_progress.elapsed() > Duration::from_secs(2) {
            return Err(format!("h3 open-loop recv timed out (sent={sent}/{iters} in_flight={in_flight_len})"));
        }
        if !progressed && (sent < iters || in_flight_len > 0) {
            let wait = if sent < iters && in_flight_len < max_in_flight {
                scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, cfg.target_rps).saturating_duration_since(Instant::now())
            } else {
                Duration::from_millis(50)
            };
            if !wait.is_zero() {
                wait_h3_udp_readable(sock, wait);
            }
        }
    }
    Ok(peak_in_flight)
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
        #[cfg(target_os = "linux")]
        let use_gso_batch = cfg.udp_offload && cfg.target_rps == 0 && cfg.h2_in_flight > 1;
        #[cfg(target_os = "linux")]
        if use_gso_batch {
            let mut offload = linux_transport::UdpOffloadSocket::new(sock, true);
            let batch_max = cfg.h2_in_flight.clamp(2, 16);
            let mut w = 0usize;
            while w < cfg.warmup {
                let n = state.roundtrip_gso_batch(&mut offload, w, (cfg.warmup - w).min(batch_max))?;
                w += n;
            }
            if !gate.arrive() {
                return Err("h3 warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(cfg.iters);
            let mut done = 0usize;
            while done < cfg.iters {
                let t0 = Instant::now();
                let n = state.roundtrip_gso_batch(&mut offload, cfg.warmup + done, (cfg.iters - done).min(batch_max))?;
                let per_req_ns = (t0.elapsed().as_nanos() as u64) / (n.max(1) as u64);
                for _ in 0..n {
                    samples.push(per_req_ns);
                }
                done += n;
            }
            return Ok(samples);
        }
        for w in 0..cfg.warmup {
            state.roundtrip(&sock, (w & 0xff) as u8, (w as u64) * 4)?;
        }
        if !gate.arrive() {
            return Err("h3 warmup aborted by sibling worker".into());
        }
        let mut samples = Vec::with_capacity(cfg.iters);
        if cfg.target_rps > 0 {
            run_h3_udp_open_loop_worker(&mut state, &sock, worker_idx, cfg, cfg.iters, &mut samples)?;
            return Ok(samples);
        }
        for i in 0..cfg.iters {
            let t0 = Instant::now();
            state.roundtrip(&sock, ((cfg.warmup + i) & 0xff) as u8, ((cfg.warmup + i) as u64) * 4)?;
            samples.push(t0.elapsed().as_nanos() as u64);
        }
        Ok(samples)
    })
}

#[cfg(feature = "h3-quic")]
mod h3_quic_tls {
    use super::{announce_ready, paced_start, run_concurrent_workers, scheduled_instant, spawn_isolated_server, BenchMetric, MetricContext, RunCfg, ServerGuardKind, ServerHandle};
    use bench::loopback::quic_tls::{build_pinned_client_config, build_pinned_client_config_with_ticket_counter, build_server_config, connect_h3_client, test_cert_der};
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_h3::{H3Config, H3Error, H3ErrorCode, QuinnH3BidiStream, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame, WebTransportSession, ZeroRttSettingsCache};
    use marbhttp_header_secure::altsvc::{AltSvcCacheConfig, OriginKey};
    use marbhttp_header_secure::pool::{PoolConfig, PoolKey};
    use quinn::Endpoint;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    const DGRAM_PAYLOAD: &[u8] = b"mh-h3-dgram-echo-payload";
    const WT_ORIGIN: &[u8] = b"https://example.com";
    const WT_PROTOCOL_OFFER: &[u8] = b"\"wt-bench-v1\"";
    const WT_PROTOCOL_TOKEN: &[u8] = b"wt-bench-v1";
    const WT_STREAM_PAYLOAD: &[u8] = b"mh-webtransport-stream-echo-payload-v1";

    fn h3_bench_config() -> H3Config {
        H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_zero_rtt_policy(marbhttp_h3::ZeroRttPolicy::AllowAll)
    }

    async fn serve_wt_session_streams(session: WebTransportSession) {
        session.start_background_driver();
        let dgram_session = session.clone();
        let dgram_task = tokio::spawn(async move {
            while let Ok(Some(payload)) = dgram_session.recv_datagram().await {
                let _ = dgram_session.send_datagram(&payload);
            }
        });
        let bidi_session = session.clone();
        let bidi_task = tokio::spawn(async move {
            while let Ok(mut bidi) = bidi_session.accept_bidi().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok(Some(n)) = bidi.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if bidi.write(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                    let _ = bidi.finish();
                });
            }
        });
        let uni_session = session.clone();
        let uni_task = tokio::spawn(async move {
            while let Ok(Some(mut rx)) = uni_session.accept_uni().await {
                let s = uni_session.clone();
                tokio::spawn(async move {
                    let mut payload = Vec::with_capacity(64);
                    let mut buf = [0u8; 2048];
                    while let Ok(Some(n)) = rx.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        payload.extend_from_slice(&buf[..n]);
                    }
                    if let Ok(mut tx) = s.open_uni().await
                        && tx.write(&payload).await.is_ok()
                    {
                        let _ = tx.finish();
                    }
                });
            }
        });
        let _ = session.closed().await;
        dgram_task.abort();
        bidi_task.abort();
        uni_task.abort();
    }

    async fn handle_request_stream(h3: QuinnH3Connection, mut stream: QuinnH3BidiStream) {
        let Ok(Some(first)) = stream.recv_frame().await else {
            return;
        };
        let QuinnH3StreamFrame::RequestHeaders(req) = first else {
            return;
        };
        let is_wt = req.protocol().is_some_and(|p| p == b"webtransport" || p == b"webtransport-h3");
        let is_dgram_anchor = req.path() == b"/dgram";
        if is_wt {
            if let Ok(session) = h3.negotiate_webtransport_session(stream, &req, Some(&[WT_ORIGIN]), &[WT_PROTOCOL_TOKEN]).await {
                serve_wt_session_streams(session).await;
            }
            return;
        }
        if is_dgram_anchor {
            if stream.send_response(&[(b":status", b"200")], false).await.is_ok() {
                let dgram_h3 = h3.clone();
                let dgram_task = tokio::spawn(async move {
                    loop {
                        match dgram_h3.recv_datagram().await {
                            Ok((sid, payload)) => {
                                for _ in 0..50 {
                                    match dgram_h3.send_datagram(sid, &payload) {
                                        Ok(()) => break,
                                        Err(QuinnH3Error::H3(H3Error::SettingsError)) => {
                                            tokio::time::sleep(Duration::from_millis(1)).await;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                            Err(QuinnH3Error::H3(H3Error::SettingsError)) => {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                            Err(_) => break,
                        }
                    }
                });
                while let Ok(Some(_)) = stream.recv_frame().await {}
                dgram_task.abort();
            }
            return;
        }
        while let Ok(Some(_)) = stream.recv_frame().await {}
        let resp_hdrs: [(&[u8], &[u8]); 3] = [(b":status", b"200"), (b"content-type", b"text/plain"), (b"content-length", b"5")];
        if stream.send_response(&resp_hdrs, false).await.is_ok() {
            let _ = stream.send_data(b"ok-h3", true).await;
        }
    }

    async fn serve_h3_quic_incoming(incoming: quinn::Incoming) {
        let Ok(connecting) = incoming.accept() else {
            return;
        };
        let Ok((h3, zero_rtt)) = QuinnH3Connection::accept_0rtt(connecting, h3_bench_config()).await else {
            return;
        };
        if let Some(z) = zero_rtt {
            let z_h3 = h3.clone();
            tokio::spawn(async move {
                let _ = z.await;
                let _ = z_h3.confirm_0rtt();
            });
        }
        if h3.open_control_streams().await.is_err() {
            return;
        }
        let uni_h3 = h3.clone();
        let uni_task = tokio::spawn(async move {
            let _ = uni_h3.drive_uni_streams().await;
        });
        while let Ok(stream) = h3.accept_request_stream().await {
            tokio::spawn(handle_request_stream(h3.clone(), stream));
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
                tokio::spawn(serve_h3_quic_incoming(incoming));
            }
            Ok(())
        })
    }

    fn start_h3_quic_server(cfg: RunCfg) -> Result<ServerHandle, String> {
        if cfg.isolate {
            return spawn_isolated_server("h3-quic", cfg.server_threads, cfg.transport, cfg.udp_offload);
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
                            tokio::spawn(serve_h3_quic_incoming(incoming));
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

    async fn run_one_h3_stream(client: &QuinnH3Connection, t0: Instant) -> Result<u64, String> {
        let mut s = client.open_request_stream().await.map_err(|e| format!("h3 open stream: {e:?}"))?;
        s.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true).await.map_err(|e| format!("h3 send req: {e:?}"))?;
        let mut got_2xx = false;
        let mut got_body = false;
        while let Some(frame) = s.recv_frame().await.map_err(|e| format!("h3 recv: {e:?}"))? {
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

    pub(super) async fn run_h3_phase(client: &QuinnH3Connection, worker_idx: usize, cfg: RunCfg, iters: usize, record_samples: bool) -> Result<(Vec<u64>, usize), String> {
        let max_in_flight = cfg.h3_in_flight.clamp(1, 32);
        let target_rps = if record_samples { cfg.target_rps } else { 0 };
        // Closed-loop fast path: spawn `max_in_flight` reusable tasks instead of one task + timer per request.
        if target_rps == 0 {
            let task_count = max_in_flight.min(iters.max(1));
            let next_idx = Arc::new(AtomicUsize::new(0));
            let mut join_set: tokio::task::JoinSet<Result<Vec<u64>, String>> = tokio::task::JoinSet::new();
            let per_task_cap = if record_samples { iters / task_count + 4 } else { 0 };
            for _ in 0..task_count {
                let cli = client.clone();
                let counter = Arc::clone(&next_idx);
                join_set.spawn(async move {
                    let mut local = Vec::with_capacity(per_task_cap);
                    loop {
                        let idx = counter.fetch_add(1, Ordering::Relaxed);
                        if idx >= iters {
                            break;
                        }
                        let ns = run_one_h3_stream(&cli, Instant::now()).await?;
                        if record_samples {
                            local.push(ns);
                        }
                    }
                    Ok(local)
                });
            }
            let mut samples = if record_samples { Vec::with_capacity(iters) } else { Vec::new() };
            tokio::time::timeout(Duration::from_secs(60), async {
                while let Some(res) = join_set.join_next().await {
                    let local = res.map_err(|e| format!("h3 worker task join: {e}"))??;
                    if record_samples {
                        samples.extend_from_slice(&local);
                    }
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|_| "h3 phase timeout".to_string())??;
            return Ok((samples, if iters == 0 { 0 } else { task_count }));
        }

        let mut join_set: tokio::task::JoinSet<Result<u64, String>> = tokio::task::JoinSet::new();
        let mut samples = if record_samples { Vec::with_capacity(iters) } else { Vec::new() };
        let worker_start = Instant::now();
        let mut sent = 0usize;
        let mut peak_in_flight = 0usize;

        tokio::time::timeout(Duration::from_secs(60), async {
            while sent < iters || !join_set.is_empty() {
                while let Some(res) = join_set.try_join_next() {
                    let ns = res.map_err(|e| format!("h3 stream task join: {e}"))??;
                    if record_samples {
                        samples.push(ns);
                    }
                }
                while sent < iters && join_set.len() < max_in_flight {
                    let due = scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, target_rps);
                    if due > Instant::now() {
                        break;
                    }
                    let cli = client.clone();
                    join_set.spawn(async move { run_one_h3_stream(&cli, due).await });
                    peak_in_flight = peak_in_flight.max(join_set.len());
                    sent += 1;
                }
                if sent >= iters && join_set.is_empty() {
                    break;
                }
                let next_due = (sent < iters && join_set.len() < max_in_flight).then(|| scheduled_instant(worker_start, worker_idx, sent, cfg.concurrency, target_rps));
                match (join_set.is_empty(), next_due) {
                    (true, Some(dl)) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                    }
                    (false, Some(dl)) => {
                        tokio::select! {
                            biased;
                            res = join_set.join_next() => {
                                if let Some(res) = res {
                                    let ns = res.map_err(|e| format!("h3 stream task join: {e}"))??;
                                    if record_samples {
                                        samples.push(ns);
                                    }
                                }
                            }
                            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(dl)) => {}
                        }
                    }
                    (false, None) => {
                        if let Some(res) = join_set.join_next().await {
                            let ns = res.map_err(|e| format!("h3 stream task join: {e}"))??;
                            if record_samples {
                                samples.push(ns);
                            }
                        }
                    }
                    (true, None) => break,
                }
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "h3 open-loop phase timeout".to_string())??;
        Ok((samples, peak_in_flight))
    }

    async fn wait_for_peer_datagram_ready(client: &QuinnH3Connection, stream_id: u64) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if client.max_datagram_payload_size(stream_id).is_some() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Err("timed out waiting for peer H3 SETTINGS_H3_DATAGRAM".into())
    }

    async fn run_one_h3_0rtt_request(ep: &Endpoint, addr: SocketAddr, cache: &ZeroRttSettingsCache, tickets: &AtomicUsize, t0: Instant, require_0rtt: bool) -> Result<u64, String> {
        let connecting = ep.connect(addr, "example.com").map_err(|e| format!("h3 0rtt connect: {e}"))?;
        let (client, zero_rtt) = QuinnH3Connection::connect_0rtt_with_cache(connecting, h3_bench_config(), "example.com", cache).await.map_err(|e| format!("h3 0rtt init: {e:?}"))?;
        if require_0rtt && zero_rtt.is_none() {
            client.close(H3ErrorCode::NoError, b"no-0rtt");
            return Err("h3 0rtt failed: connection fell back to 1-RTT (missing TLS ticket or cached SETTINGS)".into());
        }
        let confirm_task = zero_rtt.map(|z| {
            let c = client.clone();
            tokio::spawn(async move {
                let accepted = z.await;
                let _ = c.complete_0rtt(accepted).await;
                accepted
            })
        });
        client.open_control_streams().await.map_err(|e| format!("h3 0rtt control: {e:?}"))?;
        let uni_cli = client.clone();
        let uni_task = tokio::spawn(async move {
            let _ = uni_cli.drive_uni_streams().await;
        });
        let ns = tokio::time::timeout(Duration::from_secs(5), run_one_h3_stream(&client, t0)).await.map_err(|_| "h3 0rtt stream timeout".to_string())??;
        if let Some(t) = confirm_task {
            let accepted = tokio::time::timeout(Duration::from_secs(2), t).await.map_err(|_| "h3 0rtt handshake confirm timeout".to_string())?.map_err(|e| format!("h3 0rtt confirm join: {e}"))?;
            if require_0rtt && !accepted {
                client.close(H3ErrorCode::NoError, b"0rtt-rejected");
                uni_task.abort();
                return Err("h3 0rtt rejected by server (early data not accepted)".into());
            }
            // Only wait for a fresh server NewSessionTicket when our single-use ticket pool is running low.
            if tickets.load(Ordering::Acquire) == 0 {
                let deadline = Instant::now() + Duration::from_millis(50);
                while tickets.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_micros(200)).await;
                }
            }
        } else if !require_0rtt {
            // Priming 1-RTT connection: wait for both peer SETTINGS and at least one TLS 1.3 NewSessionTicket.
            let deadline = Instant::now() + Duration::from_millis(100);
            while (cache.get("example.com").is_none() || tickets.load(Ordering::Acquire) == 0) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
        }
        client.close(H3ErrorCode::NoError, b"done");
        uni_task.abort();
        Ok(ns)
    }

    fn run_h3_quic_1rtt_on(srv: &ServerHandle, cfg: RunCfg, cert_der: &[u8]) -> Result<BenchMetric, String> {
        let addr = srv.addr;
        let cert_der = cert_der.to_vec();
        let ctx = MetricContext { name: "h3_quic_tls_get", protocol: "http/3", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
        run_concurrent_workers(cfg.concurrency, cfg.iters, "h3-quic", ctx, move |worker_idx, gate| {
            let client_cfg = build_pinned_client_config(cert_der.clone())?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("h3 client rt: {e}"))?;
            rt.block_on(async move {
                let pool = QuinnH3ClientPool::new(PoolConfig::new(), AltSvcCacheConfig::default());
                let key = PoolKey::from_origin(OriginKey::new(b"https", b"example.com", addr.port()));
                let mut ep_slot = None;
                let mut uni_slot = None;
                let (conn_id, client) = pool
                    .acquire_or_dial(&key, cfg.h3_in_flight.clamp(1, 32), || async {
                        let (ep, client, uni_task) = connect_h3_client(addr, "example.com", client_cfg, h3_bench_config(), Duration::from_secs(5), "h3").await?;
                        ep_slot = Some(ep);
                        uni_slot = Some(uni_task);
                        Ok::<QuinnH3Connection, String>(client)
                    })
                    .await
                    .map_err(|e| format!("h3 pool acquire: {e}"))?;

                if cfg.warmup > 0 {
                    let _ = run_h3_phase(&client, worker_idx, cfg, cfg.warmup, false).await?;
                }
                if !gate.arrive() {
                    if let Some(u) = uni_slot {
                        u.abort();
                    }
                    pool.release_stream(conn_id);
                    return Err("h3 warmup aborted by sibling worker".into());
                }
                let (samples, _) = run_h3_phase(&client, worker_idx, cfg, cfg.iters, true).await?;
                client.close(H3ErrorCode::NoError, b"done");
                pool.release_stream(conn_id);
                if let Some(u) = uni_slot {
                    u.abort();
                }
                if let Some(ep) = ep_slot {
                    ep.wait_idle().await;
                }
                Ok(samples)
            })
        })
    }

    fn run_h3_quic_0rtt_on(srv: &ServerHandle, cfg: RunCfg, cert_der: &[u8]) -> Result<BenchMetric, String> {
        let addr = srv.addr;
        let cert_der = cert_der.to_vec();
        let ctx = MetricContext { name: "h3_quic_0rtt_get", protocol: "http/3-0rtt", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
        run_concurrent_workers(cfg.concurrency, cfg.iters, "h3-0rtt", ctx, move |worker_idx, gate| {
            let (client_cfg, tickets) = build_pinned_client_config_with_ticket_counter(cert_der.clone())?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("h3 0rtt rt: {e}"))?;
            rt.block_on(async move {
                let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|e| format!("addr: {e}"))?;
                let mut ep = Endpoint::client(bind_addr).map_err(|e| format!("h3 0rtt bind: {e}"))?;
                ep.set_default_client_config(client_cfg);
                let pool = QuinnH3ClientPool::with_zero_rtt_cache(PoolConfig::new(), AltSvcCacheConfig::default(), ZeroRttSettingsCache::new(16));
                let cache = pool.zero_rtt_cache();
                // Prime TLS 1.3 NewSessionTicket and 0-RTT PeerSettings cache with one 1-RTT request.
                let _ = run_one_h3_0rtt_request(&ep, addr, &cache, &tickets, Instant::now(), false).await?;
                if pool.cached_zero_rtt_settings("example.com").is_none() {
                    return Err("h3 0rtt prime did not populate PeerSettings cache".into());
                }

                for w in 0..cfg.warmup {
                    let _ = run_one_h3_0rtt_request(&ep, addr, &cache, &tickets, Instant::now(), true).await.map_err(|e| format!("warmup[{w}]: {e}"))?;
                }
                if !gate.arrive() {
                    return Err("h3 0rtt warmup aborted by sibling worker".into());
                }
                let mut samples = Vec::with_capacity(cfg.iters);
                let worker_start = Instant::now();
                for i in 0..cfg.iters {
                    let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
                    let ns = run_one_h3_0rtt_request(&ep, addr, &cache, &tickets, t0, true).await.map_err(|e| format!("iter[{i}]: {e}"))?;
                    samples.push(ns);
                }
                ep.wait_idle().await;
                Ok(samples)
            })
        })
    }

    async fn run_dgram_echo_roundtrip(client: &QuinnH3Connection, wt_session: Option<&WebTransportSession>, stream_id: u64, seq: u64) -> Result<(), String> {
        let mut msg = [0u8; 8 + DGRAM_PAYLOAD.len()];
        msg[..8].copy_from_slice(&seq.to_be_bytes());
        msg[8..].copy_from_slice(DGRAM_PAYLOAD);
        if let Some(session) = wt_session {
            session.send_datagram(&msg).map_err(|e| format!("wt dgram send: {e:?}"))?;
            let rx_payload = session.recv_datagram().await.map_err(|e| format!("wt dgram recv: {e:?}"))?.ok_or_else(|| "wt session closed before dgram echo".to_string())?;
            if rx_payload.as_slice() != &msg[..] {
                return Err(format!("wt dgram echo mismatch: len={}", rx_payload.len()));
            }
            return Ok(());
        }
        client.send_datagram(stream_id, &msg).map_err(|e| format!("h3 dgram send: {e:?}"))?;
        let (rx_sid, rx_payload) = client.recv_datagram().await.map_err(|e| format!("h3 dgram recv: {e:?}"))?;
        if rx_sid != stream_id || rx_payload.as_slice() != &msg[..] {
            return Err(format!("h3 dgram echo mismatch: sid={rx_sid} expected={stream_id} len={}", rx_payload.len()));
        }
        Ok(())
    }

    async fn open_verified_wt_session(client: &QuinnH3Connection) -> Result<WebTransportSession, String> {
        wait_for_peer_datagram_ready(client, 0).await?;
        let session = tokio::time::timeout(Duration::from_secs(5), client.open_webtransport_session_with_options(b"example.com", b"/wt", Some(WT_ORIGIN), Some(WT_PROTOCOL_OFFER)))
            .await
            .map_err(|_| "wt session open timed out".to_string())?
            .map_err(|e| format!("wt session open: {e:?}"))?;
        if session.negotiated_protocol() != Some(WT_PROTOCOL_OFFER) {
            return Err(format!("wt-protocol negotiation mismatch: got {:?}", session.negotiated_protocol()));
        }
        session.start_background_driver();
        Ok(session)
    }

    fn run_h3_quic_dgram_on(srv: &ServerHandle, cfg: RunCfg, cert_der: &[u8], is_wt: bool) -> Result<BenchMetric, String> {
        let addr = srv.addr;
        let cert_der = cert_der.to_vec();
        let (name, protocol, label) = if is_wt { ("h3_quic_wt_dgram_echo", "webtransport-h3", "h3-wt") } else { ("h3_quic_dgram_echo", "http/3-dgram", "h3-dgram") };
        let ctx = MetricContext { name, protocol, load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
        run_concurrent_workers(cfg.concurrency, cfg.iters, label, ctx, move |worker_idx, gate| {
            let client_cfg = build_pinned_client_config(cert_der.clone())?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("{label} rt: {e}"))?;
            rt.block_on(async move {
                let (ep, client, uni_task) = connect_h3_client(addr, "example.com", client_cfg, h3_bench_config(), Duration::from_secs(5), label).await?;

                let wt_session;
                let _anchor_stream;
                let target_sid = if is_wt {
                    let session = open_verified_wt_session(&client).await?;
                    let sid = session.session_id();
                    wt_session = Some(session);
                    _anchor_stream = None;
                    sid
                } else {
                    let mut anchor = client.open_request_stream().await.map_err(|e| format!("h3 dgram open stream: {e:?}"))?;
                    let sid = anchor.stream_id();
                    anchor.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/dgram")], false).await.map_err(|e| format!("h3 dgram anchor send: {e:?}"))?;
                    let ok = tokio::time::timeout(Duration::from_secs(5), anchor.recv_frame()).await.map_err(|_| "h3 dgram anchor timeout".to_string())?.map_err(|e| format!("h3 dgram anchor recv: {e:?}"))?;
                    if !matches!(ok, Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (200..300).contains(&resp.status)) {
                        return Err("h3 dgram anchor did not return 2xx".into());
                    }
                    wait_for_peer_datagram_ready(&client, sid).await?;
                    wt_session = None;
                    _anchor_stream = Some(anchor);
                    sid
                };

                tokio::time::timeout(Duration::from_secs(30), async {
                    for w in 0..cfg.warmup {
                        run_dgram_echo_roundtrip(&client, wt_session.as_ref(), target_sid, w as u64).await?;
                    }
                    Ok::<(), String>(())
                })
                .await
                .map_err(|_| format!("{label} warmup timeout"))??;
                if !gate.arrive() {
                    uni_task.abort();
                    return Err(format!("{label} warmup aborted by sibling worker"));
                }
                let mut samples = Vec::with_capacity(cfg.iters);
                let worker_start = Instant::now();
                tokio::time::timeout(Duration::from_secs(60), async {
                    for i in 0..cfg.iters {
                        let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
                        run_dgram_echo_roundtrip(&client, wt_session.as_ref(), target_sid, (cfg.warmup + i) as u64).await?;
                        samples.push(t0.elapsed().as_nanos() as u64);
                    }
                    Ok::<(), String>(())
                })
                .await
                .map_err(|_| format!("{label} measurement timeout"))??;
                client.close(H3ErrorCode::NoError, b"done");
                uni_task.abort();
                ep.wait_idle().await;
                Ok(samples)
            })
        })
    }

    async fn run_wt_bidi_roundtrip(session: &WebTransportSession, seq: u64) -> Result<(), String> {
        let mut msg = [0u8; 8 + WT_STREAM_PAYLOAD.len()];
        msg[..8].copy_from_slice(&seq.to_be_bytes());
        msg[8..].copy_from_slice(WT_STREAM_PAYLOAD);
        let mut bidi = session.open_bidi().await.map_err(|e| format!("wt open_bidi: {e:?}"))?;
        bidi.write(&msg).await.map_err(|e| format!("wt bidi write: {e:?}"))?;
        bidi.finish().map_err(|e| format!("wt bidi finish: {e:?}"))?;
        let mut rx = [0u8; 8 + WT_STREAM_PAYLOAD.len()];
        let mut got = 0usize;
        while got < rx.len() {
            match bidi.read(&mut rx[got..]).await.map_err(|e| format!("wt bidi read: {e:?}"))? {
                Some(0) | None => break,
                Some(n) => got += n,
            }
        }
        if got != rx.len() || rx != msg {
            return Err(format!("wt bidi echo mismatch: got={got} expected={}", rx.len()));
        }
        Ok(())
    }

    async fn run_wt_uni_roundtrip(session: &WebTransportSession, seq: u64) -> Result<(), String> {
        let mut msg = [0u8; 8 + WT_STREAM_PAYLOAD.len()];
        msg[..8].copy_from_slice(&seq.to_be_bytes());
        msg[8..].copy_from_slice(WT_STREAM_PAYLOAD);
        let mut tx = session.open_uni().await.map_err(|e| format!("wt open_uni: {e:?}"))?;
        tx.write(&msg).await.map_err(|e| format!("wt uni write: {e:?}"))?;
        tx.finish().map_err(|e| format!("wt uni finish: {e:?}"))?;
        let mut rx_stream = session.accept_uni().await.map_err(|e| format!("wt accept_uni: {e:?}"))?.ok_or_else(|| "wt session closed before uni echo".to_string())?;
        let mut rx = [0u8; 8 + WT_STREAM_PAYLOAD.len()];
        let mut got = 0usize;
        while got < rx.len() {
            match rx_stream.read(&mut rx[got..]).await.map_err(|e| format!("wt uni read: {e:?}"))? {
                Some(0) | None => break,
                Some(n) => got += n,
            }
        }
        if got != rx.len() || rx != msg {
            return Err(format!("wt uni echo mismatch: got={got} expected={}", rx.len()));
        }
        Ok(())
    }

    fn run_h3_quic_wt_stream_on(srv: &ServerHandle, cfg: RunCfg, cert_der: &[u8], is_bidi: bool) -> Result<BenchMetric, String> {
        let addr = srv.addr;
        let cert_der = cert_der.to_vec();
        let (name, label) = if is_bidi { ("h3_quic_wt_bidi_echo", "h3-wt-bidi") } else { ("h3_quic_wt_uni_echo", "h3-wt-uni") };
        let ctx = MetricContext { name, protocol: "webtransport-h3", load_mode: if cfg.target_rps > 0 { "open-loop" } else { "closed-loop" }, isolation: srv.isolation, server_pid: srv.server_pid() };
        run_concurrent_workers(cfg.concurrency, cfg.iters, label, ctx, move |worker_idx, gate| {
            let client_cfg = build_pinned_client_config(cert_der.clone())?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("{label} rt: {e}"))?;
            rt.block_on(async move {
                let (ep, client, uni_task) = connect_h3_client(addr, "example.com", client_cfg, h3_bench_config(), Duration::from_secs(5), label).await?;
                let session = open_verified_wt_session(&client).await?;

                tokio::time::timeout(Duration::from_secs(30), async {
                    for w in 0..cfg.warmup {
                        if is_bidi {
                            run_wt_bidi_roundtrip(&session, w as u64).await?;
                        } else {
                            run_wt_uni_roundtrip(&session, w as u64).await?;
                        }
                    }
                    Ok::<(), String>(())
                })
                .await
                .map_err(|_| format!("{label} warmup timeout"))??;
                if !gate.arrive() {
                    uni_task.abort();
                    return Err(format!("{label} warmup aborted by sibling worker"));
                }
                let mut samples = Vec::with_capacity(cfg.iters);
                let worker_start = Instant::now();
                tokio::time::timeout(Duration::from_secs(60), async {
                    for i in 0..cfg.iters {
                        let t0 = paced_start(worker_start, worker_idx, i, cfg.concurrency, cfg.target_rps);
                        if is_bidi {
                            run_wt_bidi_roundtrip(&session, (cfg.warmup + i) as u64).await?;
                        } else {
                            run_wt_uni_roundtrip(&session, (cfg.warmup + i) as u64).await?;
                        }
                        samples.push(t0.elapsed().as_nanos() as u64);
                    }
                    Ok::<(), String>(())
                })
                .await
                .map_err(|_| format!("{label} measurement timeout"))??;
                client.close(H3ErrorCode::NoError, b"done");
                uni_task.abort();
                ep.wait_idle().await;
                Ok(samples)
            })
        })
    }

    #[cfg(test)]
    pub fn run_h3_quic_tls_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
        let srv = start_h3_quic_server(cfg)?;
        let cert_der = test_cert_der()?;
        run_h3_quic_1rtt_on(&srv, cfg, &cert_der)
    }

    pub fn run_h3_quic_tls_benches(cfg: RunCfg) -> Result<Vec<BenchMetric>, String> {
        if !cfg.workload.any_h3() {
            return Ok(Vec::new());
        }
        let srv = start_h3_quic_server(cfg)?;
        let cert_der = test_cert_der()?;
        let mut out = Vec::with_capacity(6);
        if cfg.workload.h3_1rtt {
            out.push(run_h3_quic_1rtt_on(&srv, cfg, &cert_der)?);
        }
        if cfg.workload.h3_0rtt {
            out.push(run_h3_quic_0rtt_on(&srv, cfg, &cert_der)?);
        }
        if cfg.workload.h3_dgram {
            out.push(run_h3_quic_dgram_on(&srv, cfg, &cert_der, false)?);
        }
        if cfg.workload.wt {
            out.push(run_h3_quic_dgram_on(&srv, cfg, &cert_der, true)?);
            out.push(run_h3_quic_wt_stream_on(&srv, cfg, &cert_der, true)?);
            out.push(run_h3_quic_wt_stream_on(&srv, cfg, &cert_der, false)?);
        }
        Ok(out)
    }
}

#[cfg(all(feature = "h3-quic", test))]
fn run_h3_bench(cfg: RunCfg) -> Result<BenchMetric, String> {
    h3_quic_tls::run_h3_quic_tls_bench(cfg)
}

#[cfg(feature = "h3-quic")]
fn run_h3_benches(cfg: RunCfg) -> Result<Vec<BenchMetric>, String> {
    h3_quic_tls::run_h3_quic_tls_benches(cfg)
}

#[cfg(not(feature = "h3-quic"))]
fn run_h3_benches(cfg: RunCfg) -> Result<Vec<BenchMetric>, String> {
    if cfg.workload.explicit_filter && !cfg.workload.h3_1rtt {
        return Ok(Vec::new());
    }
    Ok(vec![run_h3_bench(cfg)?])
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
    decode_base64_standard(input).unwrap_or_else(|_| input.as_bytes().to_vec())
}

fn load_rattle_corpus_requests(corpus_path: &Path, limit: usize) -> Vec<CorpusRequest> {
    let Ok(rows) = load_httpbin_corpus_jsonl(corpus_path) else {
        return Vec::new();
    };
    let mut family_index: HashMap<String, usize> = HashMap::new();
    let mut buckets: Vec<Vec<CorpusRequest>> = Vec::new();
    for row in rows {
        let family = if row.family.is_empty() { "unknown".to_string() } else { row.family };
        let body_bytes = decode_corpus_body_b64(&row.body);
        if !is_valid_http_method(&row.method) || !row.path.starts_with('/') || row.path.contains('\r') || row.path.contains('\n') {
            continue;
        }
        let mut req = format!("{} {} HTTP/1.1\r\n", row.method, row.path);
        let mut has_host = false;
        for (name, val) in &row.headers {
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
        let item = CorpusRequest { family: family.clone(), raw: raw_req, is_head: row.method == "HEAD" };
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

fn build_post_64k_request() -> Arc<[u8]> {
    const BODY_LEN: usize = 65_536;
    const PREFIX: &[u8] = b"{\"data\":\"";
    const SUFFIX: &[u8] = b"\"}";
    let pad_len = BODY_LEN - PREFIX.len() - SUFFIX.len();
    let header = format!("POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {BODY_LEN}\r\nConnection: keep-alive\r\n\r\n");
    let mut req = Vec::with_capacity(header.len() + BODY_LEN);
    req.extend_from_slice(header.as_bytes());
    req.extend_from_slice(PREFIX);
    req.resize(req.len() + pad_len, b'a');
    req.extend_from_slice(SUFFIX);
    Arc::from(req)
}

fn run_all(cfg: RunCfg, rattle_corpus: bool) -> Result<Vec<BenchMetric>, String> {
    let mut metrics = Vec::with_capacity(18);
    if !cfg.workload.explicit_filter {
        metrics.push(run_h1_keepalive_bench(cfg)?);
        metrics.push(run_h1_reverse_proxy_bench(cfg)?);
        metrics.push(run_h2c_bench(cfg)?);
        metrics.push(run_h2c_reverse_proxy_bench(cfg)?);
    }
    metrics.extend(run_ws_benches(cfg)?);
    metrics.extend(run_h3_benches(cfg)?);

    if !cfg.workload.explicit_filter {
        let srv = start_httpbin_server(cfg)?;
        let load_opts = LoadOpts { iters: cfg.iters, warmup: cfg.warmup, concurrency: cfg.concurrency, target_rps: cfg.target_rps, server_pid: srv.server_pid(), isolation: srv.isolation };
        metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_get", b"GET /get?bench=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_get_2params", b"GET /get?a=1&b=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        metrics.push(run_httpbin_case(
            srv.addr,
            "httpbin_mh_post",
            b"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\n{\"bench\":\"e2e_ok\"}",
            load_opts,
        )?);
        metrics.push(run_h1_request_case_arc(srv.addr, "httpbin_mh_post_64k", "httpbin_mh", build_post_64k_request(), load_opts)?);
        metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_gzip", b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        metrics.push(run_httpbin_case(srv.addr, "httpbin_mh_bytes_4k", b"GET /bytes/4096 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", load_opts)?);
        if rattle_corpus {
            metrics.push(run_rattle_corpus_case(srv.addr, load_opts)?);
        }
    }
    Ok(metrics)
}

fn metrics_to_bench_report(metrics: &[BenchMetric]) -> BenchReport {
    let mut rep = BenchReport::new("e2e_bench");
    for m in metrics {
        let ns_per_op = if m.rps > 0.0 { 1_000_000_000.0 / m.rps } else { 0.0 };
        rep.push_with_role(m.name, m.requests, ns_per_op, BenchRole::Gated);
    }
    rep
}

fn format_json(cli: &E2eCli, metrics: &[BenchMetric]) -> String {
    let allocator = if cfg!(feature = "mimalloc") { "mimalloc" } else { "system" };
    let peak_rss_kib = metrics.iter().map(|m| m.server_rss_kib.max(m.client_rss_kib)).max().unwrap_or(0).max(read_proc_rss_kib(None));
    let peak_pss_kib = metrics.iter().map(|m| m.server_pss_kib.max(m.client_pss_kib)).max().unwrap_or(0).max(read_proc_pss_kib(None));
    let mut out = String::with_capacity(1536);
    let _ = write!(
        out,
        concat!(
            "{{\"schema_version\":1,\"stack\":\"{}\",\"iters\":{},\"warmup\":{},\"concurrency\":{},\"h2_in_flight\":{},\"h3_in_flight\":{},",
            "\"server_threads\":{},\"target_rps\":{},\"tcp_transport\":\"{}\",\"udp_offload\":{},",
            "\"allocator\":\"{}\",\"rss_kib\":{},\"pss_kib\":{},\"benchmarks\":["
        ),
        json_escape(if cli.bench_ws_addr.is_some() { &cli.stack_name } else { "marbhttp" }),
        cli.iters,
        cli.warmup,
        cli.concurrency,
        cli.h2_in_flight,
        cli.h3_in_flight,
        cli.server_threads,
        cli.target_rps,
        cli.transport.resolved_label(),
        cli.udp_offload && cfg!(target_os = "linux"),
        allocator,
        peak_rss_kib,
        peak_pss_kib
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
            json_escape(m.name),
            json_escape(m.protocol),
            json_escape(m.load_mode),
            json_escape(m.isolation),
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
            "  --iters <N>                 Requests per worker (default: 200; 32 with --self-test).\n",
            "  --warmup <N>                Unmeasured warmup requests per worker before timing (default: 32; 4 with --self-test).\n",
            "  --concurrency <N>           Concurrent client workers (default: 4; 2 with --self-test).\n",
            "  --h2-in-flight <N>          Max concurrent multiplexed HTTP/2 streams per worker (default: 8; 4 with --self-test).\n",
            "  --h3-in-flight <N>          Max concurrent multiplexed HTTP/3 streams per worker (defaults to --h2-in-flight).\n",
            "  --workload <LIST>           Comma-separated suites: all|h3-1rtt|h3-0rtt|h3-dgram|wt|ws|ws-deflate.\n",
            "  --server-threads <N>        Multi-threaded server listener/worker threads (default: 2).\n",
            "  --target-rps <N>            Enable open-loop pacing at target RPS (measures queueing latency).\n",
            "  --transport <MODE>          TCP server transport: auto|blocking|epoll (default: auto; epoll on Linux).\n",
            "  --no-udp-offload            Disable Linux UDP GSO/GRO socket offload adapter.\n",
            "  --rattle-corpus             Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh.\n",
            "  --self-test                 Fast deterministic smoke run verifying all E2E loops.\n",
            "  --json                      Emit machine-readable JSON report to stdout.\n",
            "  --save-baseline <path>      Write deterministic JSON baseline snapshot to <path>.\n",
            "  --baseline <path>           Compare current run against baseline JSON at <path> (alias: --compare-baseline).\n",
            "  --compare-baseline <path>   Compare current run against baseline JSON at <path>.\n",
            "  --max-regression-pct <f64>  Max allowed % slowdown before failing (default: 5.0).\n",
            "  --min-delta-ns <f64>        Min absolute ns/op slowdown floor before failing (default: 1.5).\n",
            "  --gate-all                  Also gate reference rows against regression thresholds.\n",
            "  --bench-ws-addr <addr>      Benchmark an external live WebSocket server (/ws and /ws-deflate).\n",
            "  --stack-name <name>         Label for --bench-ws-addr external server (default: external).\n",
            "  --server-pid <pid>          External server PID for RSS/PSS memory sampling with --bench-ws-addr.\n",
            "  --serve <MODE>              Internal isolated server subprocess mode (h1|h1-proxy|h2c|h2c-proxy|ws|h3-quic|h3-quic-udp|httpbin).\n",
            "  -h, --help                  Print this help message and exit."
        ));
        return ExitCode::SUCCESS;
    }
    if let Some(mode) = cli.serve.as_deref() {
        return run_serve_mode(mode, cli.server_threads, cli.transport, cli.udp_offload);
    }
    let baseline_cli = cli.baseline_cli();
    let preloaded_baseline = preload_baseline(&baseline_cli, "e2e_bench").unwrap_or_else(die_arg);
    let workload = cli.workload_selection().unwrap_or_else(die_arg);
    let cfg = RunCfg {
        iters: cli.iters,
        warmup: cli.warmup,
        concurrency: cli.concurrency,
        h2_in_flight: cli.h2_in_flight,
        h3_in_flight: cli.h3_in_flight,
        workload,
        server_threads: cli.server_threads,
        target_rps: cli.target_rps,
        transport: cli.transport,
        udp_offload: cli.udp_offload,
        isolate: true,
    };
    let result = match cli.bench_ws_addr {
        Some(addr) => run_external_ws_benches(addr, cfg, cli.server_pid),
        None => run_all(cfg, cli.rattle_corpus),
    };
    match result {
        Ok(metrics) => {
            if cli.json {
                println!("{}", format_json(&cli, &metrics));
            } else {
                print!("{}", format_table(&metrics));
            }
            if baseline_cli.save_baseline.is_some() || baseline_cli.compare_baseline.is_some() {
                let rep = metrics_to_bench_report(&metrics);
                let code = finish_baseline_check(&baseline_cli, &rep, preloaded_baseline.as_ref(), cli.json);
                return ExitCode::from(code as u8);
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
    use bench::{parse_json_value, JVal};

    #[test]
    fn e2e_cli_parsing_and_percentiles() {
        assert_eq!(parse_cli::<[&str; 0], _>([]).unwrap(), E2eCli::default());
        assert_eq!(
            parse_cli(["--self-test", "--json", "--rattle-corpus"]).unwrap(),
            E2eCli {
                help: false,
                json: true,
                self_test: true,
                rattle_corpus: true,
                iters: 32,
                warmup: 4,
                concurrency: 2,
                h2_in_flight: 4,
                h3_in_flight: 4,
                workload: None,
                server_threads: 2,
                target_rps: 0,
                transport: TcpTransport::Auto,
                udp_offload: true,
                serve: None,
                bench_ws_addr: None,
                stack_name: String::from("external"),
                server_pid: None,
                save_baseline: None,
                compare_baseline: None,
                max_regression_pct: 5.0,
                min_delta_ns: 1.5,
                gate_all: false,
            }
        );
        assert_eq!(
            parse_cli([
                "--iters",
                "50",
                "--warmup",
                "0",
                "--concurrency=3",
                "--h2-in-flight=16",
                "--h3-in-flight=12",
                "--workload=h3-1rtt,wt,ws,ws-deflate",
                "--server-threads",
                "4",
                "--target-rps",
                "500",
                "--transport",
                "blocking",
                "--no-udp-offload",
                "--save-baseline",
                "/tmp/e2e_base.json",
                "--baseline=/tmp/e2e_ref.json",
                "--max-regression-pct=7.5",
                "--min-delta-ns=2.0",
                "--gate-all"
            ])
            .unwrap(),
            E2eCli {
                help: false,
                json: false,
                self_test: false,
                rattle_corpus: false,
                iters: 50,
                warmup: 0,
                concurrency: 3,
                h2_in_flight: 16,
                h3_in_flight: 12,
                workload: Some("h3-1rtt,wt,ws,ws-deflate".to_string()),
                server_threads: 4,
                target_rps: 500,
                transport: TcpTransport::Blocking,
                udp_offload: false,
                serve: None,
                bench_ws_addr: None,
                stack_name: String::from("external"),
                server_pid: None,
                save_baseline: Some(PathBuf::from("/tmp/e2e_base.json")),
                compare_baseline: Some(PathBuf::from("/tmp/e2e_ref.json")),
                max_regression_pct: 7.5,
                min_delta_ns: 2.0,
                gate_all: true,
            }
        );
        // When --h2-in-flight is set without --h3-in-flight, h3_in_flight inherits h2_in_flight.
        assert_eq!(parse_cli(["--h2-in-flight=12"]).unwrap().h3_in_flight, 12);
        assert!(parse_cli(["--h3-in-flight", "0"]).is_err());
        assert!(parse_cli(["--workload", "unknown-wl"]).is_err());
        assert!(parse_cli(["--max-regression-pct", "-1"]).is_err());
        assert!(parse_cli(["--min-delta-ns", "nan"]).is_err());
        assert_eq!(parse_cli(["--transport=epoll"]).unwrap().transport, TcpTransport::Epoll);
        assert!(parse_cli(["--transport", "invalid"]).is_err());
        assert!(parse_cli(["--iters", "0"]).is_err());
        assert!(parse_cli(["--concurrency", "0"]).is_err());
        assert!(parse_cli(["--h2-in-flight", "0"]).is_err());
        assert!(parse_cli(["--server-threads", "0"]).is_err());
        assert!(parse_cli(["--target-rps", "0"]).is_err());
        assert!(parse_cli(["--unknown"]).is_err());
        assert!((percentile_us(&[1000, 2000, 3000, 4000, 10_000], 0.50) - 3.0).abs() < 1e-6);
    }

    #[test]
    fn e2e_ws_and_deflate_and_baseline_gating() {
        let cfg = RunCfg {
            iters: 8,
            warmup: 2,
            concurrency: 2,
            h2_in_flight: 4,
            h3_in_flight: 4,
            workload: WorkloadSelection::parse("ws,ws-deflate").unwrap(),
            server_threads: 2,
            target_rps: 0,
            transport: TcpTransport::Auto,
            udp_offload: true,
            isolate: false,
        };
        let metrics = run_all(cfg, false).expect("ws + ws-deflate filtered run should pass");
        assert_eq!(metrics.len(), 2);
        assert_eq!(metrics[0].name, "ws_echo");
        assert_eq!(metrics[0].protocol, "websocket");
        assert_eq!(metrics[1].name, "ws_deflate_echo");
        assert_eq!(metrics[1].protocol, "websocket-deflate");
        for m in &metrics {
            assert_eq!(m.requests, 16);
            assert!(m.rps > 0.0);
        }

        // Verify baseline save + pass + regression fail via bench::finish_baseline_check.
        let rep = metrics_to_bench_report(&metrics);
        let tmp_base = std::env::temp_dir().join(format!("e2e_bench_base_{}.json", std::process::id()));
        let save_cli = BaselineCli { save_baseline: Some(tmp_base.clone()), ..BaselineCli::default() };
        assert_eq!(finish_baseline_check(&save_cli, &rep, None, true), 0);
        let cmp_cli = BaselineCli { compare_baseline: Some(tmp_base.clone()), max_regression_pct: 5.0, min_delta_ns: 1.5, ..BaselineCli::default() };
        let pre = preload_baseline(&cmp_cli, "e2e_bench").expect("preload").expect("some");
        assert_eq!(finish_baseline_check(&cmp_cli, &rep, Some(&pre), true), 0);
        let mut regressed = rep.clone();
        regressed.results[0].ns_per_iter = pre.results[0].ns_per_iter * 2.5 + 100.0;
        assert_eq!(finish_baseline_check(&cmp_cli, &regressed, Some(&pre), true), 1);
        let _ = std::fs::remove_file(&tmp_base);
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
        let cfg = RunCfg {
            iters: cli.iters,
            warmup: cli.warmup,
            concurrency: cli.concurrency,
            h2_in_flight: cli.h2_in_flight,
            h3_in_flight: cli.h3_in_flight,
            workload: cli.workload_selection().unwrap(),
            server_threads: cli.server_threads,
            target_rps: cli.target_rps,
            transport: cli.transport,
            udp_offload: cli.udp_offload,
            isolate: false,
        };
        let metrics = run_all(cfg, cli.rattle_corpus).expect("e2e self-test should pass");
        #[cfg(feature = "h3-quic")]
        let expected_len = 19;
        #[cfg(not(feature = "h3-quic"))]
        let expected_len = 14;
        assert_eq!(metrics.len(), expected_len);
        assert!(metrics.iter().any(|m| m.name == "h1_reverse_proxy_get" && m.protocol == "http/1.1-proxy"));
        assert!(metrics.iter().any(|m| m.name == "h2c_reverse_proxy_get" && m.protocol == "http/2-proxy"));
        assert!(metrics.iter().any(|m| m.name == "ws_echo" && m.protocol == "websocket"));
        assert!(metrics.iter().any(|m| m.name == "ws_deflate_echo" && m.protocol == "websocket-deflate"));
        assert!(metrics.iter().any(|m| m.name == "httpbin_mh_get_2params" && m.protocol == "httpbin_mh"));
        #[cfg(feature = "h3-quic")]
        {
            assert!(metrics.iter().any(|m| m.name == "h3_quic_wt_bidi_echo" && m.protocol == "webtransport-h3"));
            assert!(metrics.iter().any(|m| m.name == "h3_quic_wt_uni_echo" && m.protocol == "webtransport-h3"));
        }
        assert!(metrics.iter().any(|m| m.name == "httpbin_mh_post_64k" && m.protocol == "httpbin_mh"));
        #[cfg(feature = "h3-quic")]
        {
            assert!(metrics.iter().any(|m| m.name == "h3_quic_tls_get" && m.protocol == "http/3"));
            assert!(metrics.iter().any(|m| m.name == "h3_quic_0rtt_get" && m.protocol == "http/3-0rtt"));
            assert!(metrics.iter().any(|m| m.name == "h3_quic_dgram_echo" && m.protocol == "http/3-dgram"));
            assert!(metrics.iter().any(|m| m.name == "h3_quic_wt_dgram_echo" && m.protocol == "webtransport-h3"));
        }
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
        assert!(root.iter().any(|(k, _)| k == "h3_in_flight"));
        assert!(root.iter().any(|(k, _)| k == "server_threads"));
        let benches = root.iter().find(|(k, _)| k == "benchmarks").map(|(_, v)| v);
        assert!(matches!(benches, Some(JVal::Arr(arr)) if arr.len() == expected_len));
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
        let cfg = RunCfg {
            iters: 16,
            warmup: 2,
            concurrency: 1,
            h2_in_flight: 8,
            h3_in_flight: 8,
            workload: WorkloadSelection::all(),
            server_threads: 1,
            target_rps: 500_000,
            transport: TcpTransport::Auto,
            udp_offload: true,
            isolate: false,
        };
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

    #[cfg(not(feature = "h3-quic"))]
    #[test]
    fn open_loop_h3_multiplexes_beyond_single_stream() {
        let cfg = RunCfg {
            iters: 16,
            warmup: 2,
            concurrency: 1,
            h2_in_flight: 8,
            h3_in_flight: 8,
            workload: WorkloadSelection::all(),
            server_threads: 1,
            target_rps: 500_000,
            transport: TcpTransport::Auto,
            udp_offload: true,
            isolate: false,
        };
        let srv = start_udp_server(cfg, "h3-quic-udp", serve_h3_quic_udp_loop).expect("start h3 udp server");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("h3 client bind");
        sock.connect(srv.addr).expect("h3 client connect");
        let mut state = H3UdpClientState::new();
        let mut samples = Vec::with_capacity(cfg.iters);
        let peak = run_h3_udp_open_loop_worker(&mut state, &sock, 0, cfg, cfg.iters, &mut samples).expect("open-loop h3 udp worker");
        assert_eq!(samples.len(), cfg.iters);
        assert!(peak > 1, "expected open-loop H3 UDP multiplexing peak_in_flight > 1, got {peak}");
    }

    #[cfg(feature = "h3-quic")]
    #[test]
    fn open_loop_h3_multiplexes_beyond_single_stream() {
        let cfg = RunCfg {
            iters: 16,
            warmup: 2,
            concurrency: 1,
            h2_in_flight: 8,
            h3_in_flight: 8,
            workload: WorkloadSelection::all(),
            server_threads: 1,
            target_rps: 500_000,
            transport: TcpTransport::Auto,
            udp_offload: true,
            isolate: false,
        };
        let metric = run_h3_bench(cfg).expect("open-loop h3 quic bench");
        assert_eq!(metric.requests, cfg.iters);
        assert_eq!(metric.load_mode, "open-loop");
        assert!(metric.rps > 0.0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_epoll_tcp_transport_serves_h1_and_h2c() {
        let cfg = RunCfg {
            iters: 8,
            warmup: 2,
            concurrency: 4,
            h2_in_flight: 4,
            h3_in_flight: 4,
            workload: WorkloadSelection::all(),
            server_threads: 2,
            target_rps: 0,
            transport: TcpTransport::Epoll,
            udp_offload: true,
            isolate: false,
        };
        let h1 = run_h1_keepalive_bench(cfg).expect("epoll h1 bench");
        assert_eq!(h1.requests, 32);
        let h1_proxy = run_h1_reverse_proxy_bench(cfg).expect("epoll h1 proxy bench");
        assert_eq!(h1_proxy.requests, 32);
        let h2 = run_h2c_bench(cfg).expect("epoll h2c bench");
        assert_eq!(h2.requests, 32);

        let blocking_cfg = RunCfg { transport: TcpTransport::Blocking, ..cfg };
        let h1_blk = run_h1_keepalive_bench(blocking_cfg).expect("blocking h1 bench");
        assert_eq!(h1_blk.requests, 32);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_epoll_nonblocking_connect_and_vectored_write() {
        use bench::epoll_util::{check_socket_error, connect_nonblocking, Epoll, EpollEvent, EPOLLOUT};
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let (mut cli, immediate) = connect_nonblocking(addr).expect("nonblocking connect");
        if !immediate {
            let ep = Epoll::new().expect("epoll");
            ep.add(cli.as_raw_fd(), EPOLLOUT, 1).expect("epoll add");
            let mut evs = [EpollEvent { events: 0, data: 0 }; 4];
            let n = ep.wait(&mut evs, 1000).expect("epoll wait");
            assert!(n >= 1);
            check_socket_error(cli.as_raw_fd()).expect("SO_ERROR ok");
        }
        let (mut srv, _) = listener.accept().expect("accept");
        srv.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");

        let mut wbuf = b"PRE:".to_vec();
        let mut woff = 0usize;
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let body = b"hello";
        assert!(linux_transport::flush_vectored_or_queue(&mut cli, head, body, &mut wbuf, &mut woff));
        assert!(wbuf.is_empty() && woff == 0);

        let mut got = vec![0u8; 4 + head.len() + body.len()];
        srv.read_exact(&mut got).expect("read vectored payload");
        let mut expected = Vec::from(b"PRE:".as_slice());
        expected.extend_from_slice(head);
        expected.extend_from_slice(body);
        assert_eq!(got, expected);
    }

    #[cfg(all(target_os = "linux", not(feature = "h3-quic")))]
    #[test]
    fn linux_udp_gso_gro_adapter_roundtrip_and_fallback() {
        let rx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
        rx_sock.set_read_timeout(Some(Duration::from_secs(2))).expect("rx timeout");
        let rx_addr = rx_sock.local_addr().expect("rx addr");
        let rx = linux_transport::UdpOffloadSocket::new(rx_sock, true);

        let tx_sock = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        tx_sock.connect(rx_addr).expect("connect tx");
        let mut tx = linux_transport::UdpOffloadSocket::new(tx_sock, true);

        // Send 3x 32-byte segments via GSO (or graceful runtime fallback if kernel/loopback rejects GSO).
        let payload: Vec<u8> = (0u8..96).collect();
        let sent = tx.send_gso_batch(&payload, 32, None).expect("send_gso_batch");
        assert_eq!(sent, 96);

        let mut received = Vec::with_capacity(96);
        let mut rbuf = [0u8; 4096];
        while received.len() < 96 {
            let (n, _peer, gro_seg) = rx.recv_gro(&mut rbuf).expect("recv_gro");
            let step = gro_seg.map(usize::from).filter(|&s| s > 0).unwrap_or(n.max(1));
            for seg in rbuf[..n].chunks(step) {
                received.extend_from_slice(seg);
            }
        }
        assert_eq!(received, payload);

        // Explicit offload-disabled mode must also work cleanly without GSO/GRO.
        let tx_plain_sock = UdpSocket::bind("127.0.0.1:0").expect("bind plain tx");
        let mut tx_plain = linux_transport::UdpOffloadSocket::new(tx_plain_sock, false);
        assert!(!tx_plain.gso_enabled() && !tx_plain.gro_enabled());
        let sent_plain = tx_plain.send_gso_batch(&payload[..64], 32, Some(rx_addr)).expect("plain segmented send");
        assert_eq!(sent_plain, 64);

        let h3_cfg = RunCfg {
            iters: 12,
            warmup: 4,
            concurrency: 2,
            h2_in_flight: 4,
            h3_in_flight: 4,
            workload: WorkloadSelection::all(),
            server_threads: 2,
            target_rps: 0,
            transport: TcpTransport::Epoll,
            udp_offload: true,
            isolate: false,
        };
        let h3 = run_h3_bench(h3_cfg).expect("h3 udp gso batched bench");
        assert_eq!(h3.requests, 24);
    }
}
