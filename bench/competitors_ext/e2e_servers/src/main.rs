use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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

struct BenchResult {
    stack: String,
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
    server_rss_kib: u64,
    server_pss_kib: u64,
    client_rss_kib: u64,
    client_pss_kib: u64,
}

fn read_proc_rss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let path = match pid {
            Some(p) => format!("/proc/{p}/status"),
            None => "/proc/self/status".to_string(),
        };
        if let Ok(status) = std::fs::read_to_string(path) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
                {
                    return kib;
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

fn read_proc_pss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let (rollup_path, smaps_path) = match pid {
            Some(p) => (format!("/proc/{p}/smaps_rollup"), format!("/proc/{p}/smaps")),
            None => ("/proc/self/smaps_rollup".to_string(), "/proc/self/smaps".to_string()),
        };
        if let Ok(rollup) = std::fs::read_to_string(rollup_path) {
            for line in rollup.lines() {
                if let Some(rest) = line.strip_prefix("Pss:")
                    && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
                {
                    return kib;
                }
            }
        }
        if let Ok(smaps) = std::fs::read_to_string(smaps_path) {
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
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

fn validate_http1_status_2xx(head: &str) -> Result<u16, String> {
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(format!("invalid HTTP version in status line: '{status_line}'"));
    }
    let code = code_str.parse::<u16>().map_err(|_| format!("non-numeric HTTP status in '{status_line}'"))?;
    if !(200..300).contains(&code) {
        return Err(format!("non-2xx HTTP status {code} in '{status_line}'"));
    }
    Ok(code)
}

fn read_http1_ok(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), String> {
    buf.clear();
    let mut tmp = [0u8; 2048];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| "non-utf8 head")?;
    let _status = validate_http1_status_2xx(head)?;
    let mut cl = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            cl = v.trim().parse::<usize>().map_err(|_| format!("invalid content-length header: '{}'", v.trim()))?;
        }
    }
    while buf.len() < head_end + cl {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF in body".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

fn drive_load(addr: SocketAddr, iters: usize, warmup: usize, concurrency: usize, target_rps: usize) -> Result<(Vec<u64>, Duration), String> {
    let per_worker_interval = if target_rps > 0 {
        let worker_rps = ((target_rps as f64) / (concurrency.max(1) as f64)).max(1.0);
        Some(Duration::from_secs_f64(1.0 / worker_rps))
    } else {
        None
    };
    let gate = Arc::new(SyncGate::new(concurrency + 1));
    let mut handles = Vec::with_capacity(concurrency);
    for worker_idx in 0..concurrency {
        let gate_w = Arc::clone(&gate);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = match TcpStream::connect(addr) {
                Ok(s) => s,
                Err(e) => {
                    gate_w.abort();
                    return Err(e.to_string());
                }
            };
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
            let mut rbuf = Vec::with_capacity(512);
            for _ in 0..warmup {
                if let Err(e) = st.write_all(req).map_err(|e| e.to_string()).and_then(|()| read_http1_ok(&mut st, &mut rbuf)) {
                    gate_w.abort();
                    return Err(e);
                }
            }
            if !gate_w.arrive() {
                return Err("warmup aborted by sibling worker".into());
            }
            let mut samples = Vec::with_capacity(iters);
            let worker_start = Instant::now();
            let stagger = per_worker_interval.map(|iv| iv.mul_f64((worker_idx as f64) / (concurrency.max(1) as f64)));
            for i in 0..iters {
                let t0 = if let Some(iv) = per_worker_interval {
                    let scheduled = worker_start + stagger.unwrap_or(Duration::ZERO) + iv.saturating_mul(i as u32);
                    let now = Instant::now();
                    if scheduled > now {
                        thread::sleep(scheduled - now);
                    }
                    scheduled
                } else {
                    Instant::now()
                };
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_ok(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all = Vec::with_capacity(iters * concurrency);
    for h in handles {
        all.extend_from_slice(&h.join().map_err(|_| "worker panicked".to_string())??);
    }
    let wall = start.elapsed();
    all.sort_unstable();
    Ok((all, wall))
}

fn serve_std_tcp() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
    for stream in listener.incoming() {
        let Ok(mut st) = stream else { break };
        let _ = st.set_nodelay(true);
        thread::spawn(move || {
            let mut rbuf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
            loop {
                match st.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                }
                while let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                    rbuf.drain(..pos + 4);
                    if st.write_all(resp).is_err() {
                        return;
                    }
                }
            }
        });
    }
    Ok(())
}

#[cfg(feature = "axum")]
fn serve_axum() -> Result<(), String> {
    use axum::{routing::get, Router};
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        println!("READY {addr}");
        let _ = std::io::stdout().flush();
        let app = Router::new().route("/health", get(|| async { "ok" }));
        axum::serve(listener, app).await.map_err(|e| e.to_string())
    })
}

#[cfg(feature = "xitca-web")]
fn serve_xitca() -> Result<(), String> {
    use xitca_web::{handler::handler_service, route::get, App};
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
    App::new().at("/health", get(handler_service(|| async { "ok" }))).serve().listen(listener).map_err(|e| e.to_string())?.run().wait().map_err(|e| e.to_string())
}

#[cfg(feature = "pingora")]
fn serve_pingora() -> Result<(), String> {
    use async_trait::async_trait;
    use http::{header::CONTENT_LENGTH, Response, StatusCode};
    use pingora_core::apps::http_app::ServeHttp;
    use pingora_core::protocols::http::ServerSession;
    use pingora_core::server::Server;
    use pingora_core::services::listening::Service;

    struct HealthApp;
    #[async_trait]
    impl ServeHttp for HealthApp {
        async fn response(&self, _session: &mut ServerSession) -> Response<Vec<u8>> {
            Response::builder().status(StatusCode::OK).header(CONTENT_LENGTH, "2").body(b"ok".to_vec()).expect("pingora response")
        }
    }

    let probe = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = probe.local_addr().map_err(|e| e.to_string())?;
    drop(probe);
    let mut server = Server::new(None).map_err(|e| e.to_string())?;
    server.bootstrap();
    let mut svc = Service::new("pingora-e2e".to_string(), HealthApp);
    svc.add_tcp(&addr.to_string());
    server.add_service(svc);
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
    server.run_forever();
}

#[cfg(feature = "pingora")]
fn spawn_upstream_origin() -> Result<SocketAddr, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("upstream bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    thread::spawn(move || {
        const UPSTREAM_BODY: &[u8] = br#"{"status":"ok","service":"upstream-origin","proxy":"pingora","items":[1,2,3,4]}"#;
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", UPSTREAM_BODY.len());
        let mut resp_bytes = resp.into_bytes();
        resp_bytes.extend_from_slice(UPSTREAM_BODY);
        let resp_arc = Arc::new(resp_bytes);
        for stream in listener.incoming() {
            let Ok(mut st) = stream else { break };
            let _ = st.set_nodelay(true);
            let resp_w = Arc::clone(&resp_arc);
            thread::spawn(move || {
                let mut rbuf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                loop {
                    match st.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                    }
                    while let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                        rbuf.drain(..pos + 4);
                        if st.write_all(&resp_w).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    Ok(addr)
}

#[cfg(feature = "pingora")]
fn serve_pingora_proxy() -> Result<(), String> {
    use async_trait::async_trait;
    use http::{header::CONTENT_LENGTH, header::CONTENT_TYPE, Response, StatusCode};
    use pingora_core::apps::http_app::ServeHttp;
    use pingora_core::protocols::http::ServerSession;
    use pingora_core::server::Server;
    use pingora_core::services::listening::Service;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream as AsyncTcpStream;
    use tokio::sync::Mutex as AsyncMutex;

    struct ProxyApp {
        upstream: SocketAddr,
        pool: AsyncMutex<Vec<AsyncTcpStream>>,
    }

    impl ProxyApp {
        async fn forward(&self, path: &str) -> Result<Vec<u8>, String> {
            let mut stream = match self.pool.lock().await.pop() {
                Some(s) => s,
                None => {
                    let s = AsyncTcpStream::connect(self.upstream).await.map_err(|e| format!("upstream connect: {e}"))?;
                    let _ = s.set_nodelay(true);
                    s
                }
            };
            let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-By: pingora-proxy\r\nConnection: keep-alive\r\n\r\n");
            stream.write_all(req.as_bytes()).await.map_err(|e| format!("upstream write: {e}"))?;
            let mut buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 1024];
            let head_end = loop {
                let n = stream.read(&mut tmp).await.map_err(|e| format!("upstream read head: {e}"))?;
                if n == 0 {
                    return Err("upstream EOF".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| "upstream non-utf8")?;
            let _ = validate_http1_status_2xx(head)?;
            let mut cl = 0usize;
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse::<usize>().map_err(|_| "upstream bad content-length")?;
                }
            }
            while buf.len() < head_end + cl {
                let n = stream.read(&mut tmp).await.map_err(|e| format!("upstream read body: {e}"))?;
                if n == 0 {
                    return Err("upstream body EOF".into());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = buf[head_end..head_end + cl].to_vec();
            let mut pool = self.pool.lock().await;
            if pool.len() < 32 {
                pool.push(stream);
            }
            Ok(body)
        }
    }

    #[async_trait]
    impl ServeHttp for ProxyApp {
        async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
            let path = session.req_header().uri.path();
            match self.forward(path).await {
                Ok(body) => Response::builder().status(StatusCode::OK).header(CONTENT_TYPE, "application/json").header(CONTENT_LENGTH, body.len().to_string()).body(body).expect("pingora proxy response"),
                Err(_) => Response::builder().status(StatusCode::BAD_GATEWAY).header(CONTENT_LENGTH, "11").body(b"bad gateway".to_vec()).expect("pingora error response"),
            }
        }
    }

    let upstream = spawn_upstream_origin()?;
    wait_tcp_ready(upstream)?;
    let probe = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = probe.local_addr().map_err(|e| e.to_string())?;
    drop(probe);
    let mut server = Server::new(None).map_err(|e| e.to_string())?;
    server.bootstrap();
    let app = ProxyApp { upstream, pool: AsyncMutex::new(Vec::with_capacity(16)) };
    let mut svc = Service::new("pingora-proxy-e2e".to_string(), app);
    svc.add_tcp(&addr.to_string());
    server.add_service(svc);
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
    server.run_forever();
}

fn wait_tcp_ready(addr: SocketAddr) -> Result<(), String> {
    for _ in 0..100 {
        if let Ok(st) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            drop(st);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for server on {addr}"))
}

fn bench_external_addr(stack: String, addr: SocketAddr, server_pid: Option<u32>, isolation: &'static str, iters: usize, warmup: usize, concurrency: usize, target_rps: usize) -> Result<BenchResult, String> {
    wait_tcp_ready(addr)?;
    let (all, wall) = drive_load(addr, iters, warmup, concurrency, target_rps)?;
    let server_rss_kib = server_pid.map_or(0, |p| read_proc_rss_kib(Some(p)));
    let server_pss_kib = server_pid.map_or(0, |p| read_proc_pss_kib(Some(p)));
    let client_rss_kib = read_proc_rss_kib(None);
    let client_pss_kib = read_proc_pss_kib(None);
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    Ok(BenchResult {
        stack,
        load_mode: if target_rps > 0 { "open-loop" } else { "closed-loop" },
        isolation,
        requests: all.len(),
        elapsed_ms: elapsed_s * 1_000.0,
        rps: (all.len() as f64) / elapsed_s,
        p50_us: percentile_us(&all, 0.50),
        p95_us: percentile_us(&all, 0.95),
        p99_us: percentile_us(&all, 0.99),
        p999_us: percentile_us(&all, 0.999),
        max_us: all.last().copied().unwrap_or(0) as f64 / 1_000.0,
        server_rss_kib,
        server_pss_kib,
        client_rss_kib,
        client_pss_kib,
    })
}

fn bench_isolated_stack(stack: &'static str, iters: usize, warmup: usize, concurrency: usize, target_rps: usize) -> Result<BenchResult, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(exe).arg("--serve").arg(stack).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().map_err(|e| format!("spawn {stack}: {e}"))?;
    let child_pid = child.id();
    let stdout = child.stdout.take().ok_or_else(|| format!("missing stdout for {stack}"))?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read_res = reader.read_line(&mut line);
    let addr = match read_res {
        Ok(0) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{stack} server exited before printing READY"));
        }
        Ok(_) => match line.trim().strip_prefix("READY ").and_then(|s| s.parse::<SocketAddr>().ok()) {
            Some(a) => a,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{stack} invalid READY line: '{}'", line.trim()));
            }
        },
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{stack} read READY failed: {e}"));
        }
    };
    let res = bench_external_addr(stack.to_string(), addr, Some(child_pid), "subprocess", iters, warmup, concurrency, target_rps);
    let _ = child.kill();
    let _ = child.wait();
    res
}

fn format_json(results: &[BenchResult]) -> String {
    let mut out = String::with_capacity(768);
    out.push_str("{\"schema_version\":1,\"stacks\":[");
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"stack\":\"{}\",\"load_mode\":\"{}\",\"isolation\":\"{}\",\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{},\"server_rss_kib\":{},\"server_pss_kib\":{},\"client_rss_kib\":{},\"client_pss_kib\":{}}}",
            r.stack,
            r.load_mode,
            r.isolation,
            r.requests,
            r.elapsed_ms,
            r.rps,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.p999_us,
            r.max_us,
            r.server_rss_kib,
            r.server_pss_kib,
            r.server_rss_kib,
            r.server_pss_kib,
            r.client_rss_kib,
            r.client_pss_kib
        );
    }
    out.push_str("]}");
    out
}

fn run_serve_mode(stack: &str) -> ExitCode {
    let res = match stack {
        "std-tcp-baseline" => serve_std_tcp(),
        #[cfg(feature = "axum")]
        "axum" => serve_axum(),
        #[cfg(feature = "xitca-web")]
        "xitca-web" => serve_xitca(),
        #[cfg(feature = "pingora")]
        "pingora" => serve_pingora(),
        #[cfg(feature = "pingora")]
        "pingora-proxy" => serve_pingora_proxy(),
        other => Err(format!("unsupported server stack '{other}'")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serve error ({stack}): {e}");
            ExitCode::FAILURE
        }
    }
}

fn collect_stack_runs<F>(stacks: &[&'static str], mut run_stack: F) -> (Vec<BenchResult>, Vec<&'static str>)
where
    F: FnMut(&'static str) -> Result<BenchResult, String>,
{
    let mut results = Vec::with_capacity(stacks.len());
    let mut failed = Vec::new();
    for &stack in stacks {
        match run_stack(stack) {
            Ok(r) => results.push(r),
            Err(e) => {
                eprintln!("{stack} failed: {e}");
                failed.push(stack);
            }
        }
    }
    (results, failed)
}

fn exit_code_for_failures(failed: &[&'static str]) -> ExitCode {
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("e2e_servers failed stacks: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}

fn enabled_stacks() -> &'static [&'static str] {
    &[
        "std-tcp-baseline",
        #[cfg(feature = "axum")]
        "axum",
        #[cfg(feature = "xitca-web")]
        "xitca-web",
        #[cfg(feature = "pingora")]
        "pingora",
        #[cfg(feature = "pingora")]
        "pingora-proxy",
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    help: bool,
    iters: usize,
    warmup: usize,
    concurrency: usize,
    target_rps: usize,
    json: bool,
    serve_stack: Option<String>,
    bench_addr: Option<SocketAddr>,
    stack_name: String,
    server_pid: Option<u32>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self { help: false, iters: 200, warmup: 16, concurrency: 4, target_rps: 0, json: false, serve_stack: None, bench_addr: None, stack_name: "external".to_string(), server_pid: None }
    }
}

fn take_value<'a>(flag: &str, inline: Option<&'a str>, args: &'a [String], idx: &mut usize) -> Result<&'a str, String> {
    if let Some(v) = inline {
        if v.is_empty() {
            return Err(format!("missing value for {flag}"));
        }
        return Ok(v);
    }
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_usize_min(flag: &str, raw: &str, min: usize) -> Result<usize, String> {
    let val = raw.parse::<usize>().map_err(|_| format!("invalid {flag} value '{raw}'"))?;
    if val < min {
        return Err(format!("{flag} must be >= {min}, got {val}"));
    }
    Ok(val)
}

fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(iter: I) -> Result<CliArgs, String> {
    let args: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut cli = CliArgs::default();
    let mut idx = 0usize;
    while idx < args.len() {
        let raw = args[idx].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (raw, None),
        };
        match flag {
            "-h" | "--help" if inline.is_none() => cli.help = true,
            "--json" if inline.is_none() => cli.json = true,
            "--iters" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.iters = parse_usize_min(flag, v, 1)?;
            }
            "--warmup" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.warmup = parse_usize_min(flag, v, 0)?;
            }
            "--concurrency" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.concurrency = parse_usize_min(flag, v, 1)?;
            }
            "--target-rps" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.target_rps = parse_usize_min(flag, v, 1)?;
            }
            "--serve" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.serve_stack = Some(v.to_string());
            }
            "--bench-addr" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                let addr = v.parse::<SocketAddr>().map_err(|_| format!("invalid --bench-addr value '{v}' (expected host:port)"))?;
                cli.bench_addr = Some(addr);
            }
            "--stack-name" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.stack_name = v.to_string();
            }
            "--server-pid" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                let pid = v.parse::<u32>().map_err(|_| format!("invalid --server-pid value '{v}'"))?;
                if pid == 0 {
                    return Err("--server-pid must be >= 1, got 0".into());
                }
                cli.server_pid = Some(pid);
            }
            _ => return Err(format!("unknown argument: {raw}")),
        }
        idx += 1;
    }
    Ok(cli)
}

fn main() -> ExitCode {
    let cli = match parse_cli(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if cli.help {
        println!("Usage: e2e-servers-ext [--iters N] [--warmup N] [--concurrency N] [--target-rps N] [--json] [--serve <stack>] [--bench-addr <host:port> --stack-name <name> [--server-pid <pid>]]");
        return ExitCode::SUCCESS;
    }
    if let Some(stack) = cli.serve_stack {
        return run_serve_mode(&stack);
    }

    let (results, failed) = if let Some(addr) = cli.bench_addr {
        match bench_external_addr(cli.stack_name, addr, cli.server_pid, "external", cli.iters, cli.warmup, cli.concurrency, cli.target_rps) {
            Ok(r) => (vec![r], Vec::new()),
            Err(e) => {
                eprintln!("external server benchmark failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let stacks = enabled_stacks();
        collect_stack_runs(stacks, |stack| bench_isolated_stack(stack, cli.iters, cli.warmup, cli.concurrency, cli.target_rps))
    };

    if !results.is_empty() {
        if cli.json {
            println!("{}", format_json(&results));
        } else {
            println!("{:<18} {:<11} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10} {:>10}", "stack", "mode", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "srv_rss", "srv_pss", "cli_rss");
            for r in &results {
                println!(
                    "{:<18} {:<11} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>10} {:>10} {:>10}",
                    r.stack, r.load_mode, r.requests, r.rps, r.p50_us, r.p95_us, r.p99_us, r.p999_us, r.max_us, r.server_rss_kib, r.server_pss_kib, r.client_rss_kib
                );
            }
        }
    }
    exit_code_for_failures(&failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result(stack: &'static str) -> BenchResult {
        BenchResult {
            stack: stack.to_string(),
            load_mode: "open-loop",
            isolation: "subprocess",
            requests: 8,
            elapsed_ms: 10.0,
            rps: 800.0,
            p50_us: 100.0,
            p95_us: 150.0,
            p99_us: 200.0,
            p999_us: 250.0,
            max_us: 300.0,
            server_rss_kib: 4096,
            server_pss_kib: 2048,
            client_rss_kib: 4096,
            client_pss_kib: 2048,
        }
    }

    #[test]
    fn cli_supports_equals_syntax_and_rejects_zero_values() {
        assert_eq!(parse_cli::<[&str; 0], _>([]).unwrap(), CliArgs::default());
        let parsed =
            parse_cli(["--iters=64", "--warmup=0", "--concurrency=3", "--target-rps=500", "--json", "--bench-addr=127.0.0.1:8080", "--stack-name=uwebsockets", "--server-pid=1234"]).expect("valid --flag=value args");
        assert_eq!(parsed.iters, 64);
        assert_eq!(parsed.warmup, 0);
        assert_eq!(parsed.concurrency, 3);
        assert_eq!(parsed.target_rps, 500);
        assert!(parsed.json);
        assert_eq!(parsed.bench_addr, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(parsed.stack_name, "uwebsockets");
        assert_eq!(parsed.server_pid, Some(1234));

        for bad in [
            vec!["--iters", "0"],
            vec!["--iters=0"],
            vec!["--concurrency", "0"],
            vec!["--concurrency=0"],
            vec!["--target-rps", "0"],
            vec!["--target-rps=0"],
            vec!["--server-pid=0"],
            vec!["--json=true"],
            vec!["--unknown"],
        ] {
            assert!(parse_cli(bad.clone()).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn collect_stack_runs_succeeds_when_all_stacks_pass() {
        let stacks = ["std-tcp-baseline", "axum", "xitca-web", "pingora", "pingora-proxy"];
        let (results, failed) = collect_stack_runs(&stacks, |s| Ok(sample_result(s)));
        assert_eq!(results.len(), 5);
        assert!(failed.is_empty());
        assert_eq!(exit_code_for_failures(&failed), ExitCode::SUCCESS);
    }

    #[test]
    fn collect_stack_runs_propagates_competitor_failures() {
        let stacks = ["std-tcp-baseline", "axum", "xitca-web", "pingora", "pingora-proxy"];
        let (results, failed) = collect_stack_runs(&stacks, |s| match s {
            "axum" => Err("axum bind error".to_string()),
            "pingora" => Err("pingora startup timeout".to_string()),
            ok => Ok(sample_result(ok)),
        });
        let ok_names: Vec<&str> = results.iter().map(|r| r.stack.as_str()).collect();
        assert_eq!(ok_names, vec!["std-tcp-baseline", "xitca-web", "pingora-proxy"]);
        assert_eq!(failed, vec!["axum", "pingora"]);
        assert_eq!(exit_code_for_failures(&failed), ExitCode::FAILURE);
    }
}
