use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct BenchResult {
    stack: &'static str,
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
}

fn read_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>() {
                        return kib;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn read_pss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(rollup) = std::fs::read_to_string("/proc/self/smaps_rollup") {
            for line in rollup.lines() {
                if let Some(rest) = line.strip_prefix("Pss:") {
                    if let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>() {
                        return kib;
                    }
                }
            }
        }
        if let Ok(smaps) = std::fs::read_to_string("/proc/self/smaps") {
            let mut sum = 0u64;
            for line in smaps.lines() {
                if let Some(rest) = line.strip_prefix("Pss:") {
                    if let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>() {
                        sum = sum.saturating_add(kib);
                    }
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
    let mut cl = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse::<usize>().unwrap_or(0);
            }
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

fn drive_load(addr: SocketAddr, stack: &'static str, iters: usize, concurrency: usize) -> Result<BenchResult, String> {
    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| e.to_string())?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
            let mut rbuf = Vec::with_capacity(512);
            let mut samples = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_ok(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all = Vec::with_capacity(iters * concurrency);
    for h in handles {
        all.extend_from_slice(&h.join().map_err(|_| "worker panicked".to_string())??);
    }
    let wall = start.elapsed();
    all.sort_unstable();
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    Ok(BenchResult {
        stack,
        requests: all.len(),
        elapsed_ms: elapsed_s * 1_000.0,
        rps: (all.len() as f64) / elapsed_s,
        p50_us: percentile_us(&all, 0.50),
        p95_us: percentile_us(&all, 0.95),
        p99_us: percentile_us(&all, 0.99),
        p999_us: percentile_us(&all, 0.999),
        max_us: all.last().copied().unwrap_or(0) as f64 / 1_000.0,
        rss_kib: read_rss_kib(),
        pss_kib: read_pss_kib(),
    })
}

fn bench_std_tcp(iters: usize, concurrency: usize) -> Result<BenchResult, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let s_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !s_stop.load(Ordering::Acquire) {
            let Ok((mut st, _)) = listener.accept() else { break };
            if s_stop.load(Ordering::Acquire) {
                break;
            }
            let _ = st.set_nodelay(true);
            workers.push(thread::spawn(move || {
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
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });
    let res = drive_load(addr, "std-tcp-baseline", iters, concurrency);
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv.join();
    res
}

#[cfg(feature = "axum")]
fn bench_axum(iters: usize, concurrency: usize) -> Result<BenchResult, String> {
    use axum::{routing::get, Router};
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<SocketAddr>();
    let srv = thread::spawn(move || {
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("axum bind");
            let addr = listener.local_addr().expect("axum addr");
            let _ = tx.send(addr);
            let app = Router::new().route("/health", get(|| async { "ok" }));
            let _ = axum::serve(listener, app).await;
        });
    });
    let addr = rx.recv().map_err(|e| e.to_string())?;
    let res = drive_load(addr, "axum", iters, concurrency);
    drop(srv);
    res
}

#[cfg(feature = "xitca-web")]
fn bench_xitca(iters: usize, concurrency: usize) -> Result<BenchResult, String> {
    use xitca_web::{handler::handler_service, route::get, App};
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let srv = thread::spawn(move || {
        let _ = App::new().at("/health", get(handler_service(|| async { "ok" }))).serve().listen(listener).expect("xitca listen").run().wait();
    });
    thread::sleep(Duration::from_millis(50));
    let res = drive_load(addr, "xitca-web", iters, concurrency);
    drop(srv);
    res
}

#[cfg(feature = "pingora")]
fn bench_pingora(iters: usize, concurrency: usize) -> Result<BenchResult, String> {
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
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "2")
                .body(b"ok".to_vec())
                .expect("pingora response")
        }
    }

    let probe = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = probe.local_addr().map_err(|e| e.to_string())?;
    drop(probe);
    let srv = thread::spawn(move || {
        let mut server = Server::new(None).expect("pingora server");
        server.bootstrap();
        let mut svc = Service::new("pingora-e2e".to_string(), HealthApp);
        svc.add_tcp(&addr.to_string());
        server.add_service(svc);
        server.run_forever();
    });
    thread::sleep(Duration::from_millis(150));
    let res = drive_load(addr, "pingora", iters, concurrency);
    drop(srv);
    res
}

fn format_json(results: &[BenchResult]) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"schema_version\":1,\"stacks\":[");
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"stack\":\"{}\",\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{}}}",
            r.stack, r.requests, r.elapsed_ms, r.rps, r.p50_us, r.p95_us, r.p99_us, r.p999_us, r.max_us, r.rss_kib, r.pss_kib
        );
    }
    out.push_str("]}");
    out
}

fn main() -> ExitCode {
    let mut iters = 200usize;
    let mut concurrency = 4usize;
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--iters" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<usize>().ok()) {
                    iters = v.max(1);
                }
            }
            "--concurrency" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<usize>().ok()) {
                    concurrency = v.max(1);
                }
            }
            "-h" | "--help" => {
                println!("Usage: e2e-servers-ext [--iters N] [--concurrency N] [--json]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }
    let mut results = Vec::new();
    match bench_std_tcp(iters, concurrency) {
        Ok(r) => results.push(r),
        Err(e) => {
            eprintln!("std-tcp-baseline failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    #[cfg(feature = "axum")]
    match bench_axum(iters, concurrency) {
        Ok(r) => results.push(r),
        Err(e) => eprintln!("axum failed: {e}"),
    }
    #[cfg(feature = "xitca-web")]
    match bench_xitca(iters, concurrency) {
        Ok(r) => results.push(r),
        Err(e) => eprintln!("xitca-web failed: {e}"),
    }
    #[cfg(feature = "pingora")]
    match bench_pingora(iters, concurrency) {
        Ok(r) => results.push(r),
        Err(e) => eprintln!("pingora failed: {e}"),
    }

    if json {
        println!("{}", format_json(&results));
    } else {
        println!("{:<20} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}", "stack", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "rss_kib", "pss_kib");
        for r in &results {
            println!("{:<20} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9} {:>9}", r.stack, r.requests, r.rps, r.p50_us, r.p95_us, r.p99_us, r.p999_us, r.max_us, r.rss_kib, r.pss_kib);
        }
    }
    ExitCode::SUCCESS
}
