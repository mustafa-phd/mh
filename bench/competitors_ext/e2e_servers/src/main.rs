#[path = "../../common/e2e_common.rs"]
mod e2e_common;
mod h2c;

use e2e_common::{announce_ready, connect_tcp_stream, paced_start, percentile_us, read_http1_response, run_concurrent_workers_sampled, ChildGuard, PeakMemSample};
use h2c::{drive_h2c_load, serve_static_h2c_listener};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchProtocol {
    H1,
    H2c,
    All,
}

impl BenchProtocol {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "h1" | "http1" | "http/1.1" => Ok(Self::H1),
            "h2" | "h2c" | "http2" | "http/2" => Ok(Self::H2c),
            "all" | "both" => Ok(Self::All),
            other => Err(format!("invalid --protocol value '{other}' (expected h1, h2c, or all)")),
        }
    }
}

struct BenchResult {
    stack: String,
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
    server_rss_kib: u64,
    server_pss_kib: u64,
    client_rss_kib: u64,
    client_pss_kib: u64,
}

#[derive(Clone, Copy)]
struct DriveOpts {
    iters: usize,
    warmup: usize,
    concurrency: usize,
    h2_in_flight: usize,
    server_threads: usize,
    target_rps: usize,
    use_h2c: bool,
}

fn drive_load(addr: SocketAddr, opts: DriveOpts, server_pid: Option<u32>) -> Result<(Vec<u64>, Duration, PeakMemSample), String> {
    if opts.use_h2c {
        return drive_h2c_load(addr, opts.iters, opts.warmup, opts.concurrency, opts.h2_in_flight, opts.target_rps, server_pid);
    }
    let (mut all, wall, peak_mem) = run_concurrent_workers_sampled(opts.concurrency, opts.iters, "e2e", server_pid, move |worker_idx, gate| {
        let mut st = connect_tcp_stream(addr, "e2e")?;
        let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        let mut rbuf = Vec::with_capacity(512);
        for _ in 0..opts.warmup {
            st.write_all(req).map_err(|e| e.to_string())?;
            read_http1_response(&mut st, &mut rbuf)?;
        }
        if !gate.arrive() {
            return Err("warmup aborted by sibling worker".into());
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
    })?;
    all.sort_unstable();
    Ok((all, wall, peak_mem))
}

fn serve_static_h1_listener(listener: TcpListener, resp: Arc<[u8]>) {
    for stream in listener.incoming() {
        let Ok(mut st) = stream else { break };
        let _ = st.set_nodelay(true);
        let resp_w = Arc::clone(&resp);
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
}

fn serve_std_tcp(use_h2c: bool) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    announce_ready(addr);
    if use_h2c {
        serve_static_h2c_listener(listener, Arc::from(*b"ok"));
    } else {
        serve_static_h1_listener(listener, Arc::from(*b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"));
    }
    Ok(())
}

#[cfg(feature = "axum")]
fn serve_axum(server_threads: usize) -> Result<(), String> {
    use axum::{routing::get, Router};
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(server_threads.max(1)).enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        println!("READY {addr}");
        let _ = std::io::stdout().flush();
        // `axum::serve` uses hyper's auto HTTP/1.1 + HTTP/2 (h2c prior-knowledge) connection builder.
        let app = Router::new().route("/health", get(|| async { "ok" }));
        axum::serve(listener, app).await.map_err(|e| e.to_string())
    })
}

#[cfg(feature = "xitca-web")]
fn serve_xitca(server_threads: usize, use_h2c: bool) -> Result<(), String> {
    use xitca_web::{handler::handler_service, route::get, App};
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    announce_ready(addr);
    let app = App::new().at("/health", get(handler_service(|| async { "ok" })));
    if use_h2c {
        use xitca_web::http::{Request, RequestExt};
        use xitca_web::service::{Service, ServiceExt};
        async fn h2_to_web_req<S>(svc: &S, req: Request<RequestExt<xitca_http::h2::RequestBody>>) -> Result<S::Response, S::Error>
        where
            S: Service<Request<RequestExt<xitca_http::body::RequestBody>>>,
        {
            svc.call(req.map(|ext| ext.map_body(xitca_http::body::RequestBody::H2))).await
        }
        let svc = app.finish().enclosed_fn(h2_to_web_req).enclosed(xitca_http::HttpServiceBuilder::h2());
        xitca_server::Builder::new().worker_threads(server_threads.max(1)).listen("xitca-web-h2c", listener, svc).build().wait().map_err(|e| e.to_string())
    } else {
        app.serve().worker_threads(server_threads.max(1)).listen(listener).map_err(|e| e.to_string())?.run().wait().map_err(|e| e.to_string())
    }
}

#[cfg(feature = "pingora")]
fn serve_pingora(server_threads: usize) -> Result<(), String> {
    use async_trait::async_trait;
    use http::{header::CONTENT_LENGTH, Response, StatusCode};
    use pingora_core::apps::http_app::{HttpServer, ServeHttp};
    use pingora_core::apps::HttpServerOptions;
    use pingora_core::protocols::http::ServerSession;
    use pingora_core::server::configuration::ServerConf;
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
    let mut conf = ServerConf::default();
    conf.threads = server_threads.max(1);
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let mut h2_opts = HttpServerOptions::default();
    h2_opts.h2c = true;
    let mut app = HttpServer::new_app(HealthApp);
    app.server_options = Some(h2_opts);
    let mut svc = Service::new("pingora-e2e".to_string(), app);
    svc.add_tcp(&addr.to_string());
    server.add_service(svc);
    thread::spawn(move || {
        if wait_tcp_ready(addr).is_ok() {
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
        }
    });
    server.run_forever();
}

#[cfg(feature = "pingora")]
fn spawn_upstream_origin() -> Result<SocketAddr, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("upstream bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    thread::spawn(move || {
        const UPSTREAM_BODY: &[u8] = br#"{"status":"ok","service":"upstream-origin","proxy":"pingora","items":[1,2,3,4]}"#;
        let mut resp_bytes = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", UPSTREAM_BODY.len()).into_bytes();
        resp_bytes.extend_from_slice(UPSTREAM_BODY);
        serve_static_h1_listener(listener, Arc::from(resp_bytes));
    });
    Ok(addr)
}

#[cfg(feature = "pingora")]
fn serve_pingora_proxy(server_threads: usize) -> Result<(), String> {
    use async_trait::async_trait;
    use pingora_core::apps::HttpServerOptions;
    use pingora_core::server::configuration::ServerConf;
    use pingora_core::server::Server;
    use pingora_core::upstreams::peer::HttpPeer;
    use pingora_proxy::{http_proxy_service, ProxyHttp, Session};

    struct ReverseProxy {
        upstream: SocketAddr,
    }

    #[async_trait]
    impl ProxyHttp for ReverseProxy {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(&self, _session: &mut Session, _ctx: &mut Self::CTX) -> pingora_core::Result<Box<HttpPeer>> {
            Ok(Box::new(HttpPeer::new(self.upstream, false, String::new())))
        }
    }

    let upstream = spawn_upstream_origin()?;
    wait_tcp_ready(upstream)?;

    let probe = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = probe.local_addr().map_err(|e| e.to_string())?;
    drop(probe);

    let mut conf = ServerConf::default();
    conf.threads = server_threads.max(1);
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut proxy_svc = http_proxy_service(&server.configuration, ReverseProxy { upstream });
    let mut h2_opts = HttpServerOptions::default();
    h2_opts.h2c = true;
    proxy_svc.app_logic_mut().expect("pingora proxy app logic").server_options = Some(h2_opts);
    proxy_svc.add_tcp(&addr.to_string());
    server.add_service(proxy_svc);

    thread::spawn(move || {
        if wait_tcp_ready(addr).is_ok() {
            println!("READY {addr}");
            let _ = std::io::stdout().flush();
        }
    });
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

fn bench_external_addr(stack: String, addr: SocketAddr, server_pid: Option<u32>, isolation: &'static str, opts: DriveOpts) -> Result<BenchResult, String> {
    wait_tcp_ready(addr)?;
    let (all, wall, peak_mem) = drive_load(addr, opts, server_pid)?;
    let (server_rss_kib, server_pss_kib) = if server_pid.is_some() { (peak_mem.server_rss_kib, peak_mem.server_pss_kib) } else { (0, 0) };
    let client_rss_kib = peak_mem.client_rss_kib;
    let client_pss_kib = peak_mem.client_pss_kib;
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    Ok(BenchResult {
        stack,
        protocol: if opts.use_h2c { "http/2" } else { "http/1.1" },
        load_mode: if opts.target_rps > 0 { "open-loop" } else { "closed-loop" },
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

fn bench_isolated_stack(stack: &'static str, opts: DriveOpts) -> Result<BenchResult, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    let serve_name = match (stack, opts.use_h2c) {
        ("std-tcp-baseline", true) => "std-tcp-baseline-h2c",
        ("xitca-web", true) => "xitca-web-h2c",
        _ => stack,
    };
    cmd.args(["--serve", serve_name, "--server-threads"]).arg(opts.server_threads.max(1).to_string());
    let (child, addr) = ChildGuard::spawn_ready(&mut cmd, serve_name)?;
    let _child_guard = child;
    let label = if opts.use_h2c { format!("{stack}-h2c") } else { stack.to_string() };
    bench_external_addr(label, addr, Some(_child_guard.pid()), "subprocess", opts)
}

fn json_escape(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(escaped, "\\u{:04x}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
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
            concat!(
                "{{\"stack\":\"{}\",\"protocol\":\"{}\",\"load_mode\":\"{}\",\"isolation\":\"{}\",",
                "\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},",
                "\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},",
                "\"rss_kib\":{},\"pss_kib\":{},\"server_rss_kib\":{},\"server_pss_kib\":{},",
                "\"client_rss_kib\":{},\"client_pss_kib\":{}}}"
            ),
            json_escape(&r.stack),
            json_escape(r.protocol),
            json_escape(r.load_mode),
            json_escape(r.isolation),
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

fn run_serve_mode(stack: &str, server_threads: usize) -> ExitCode {
    let res = match stack {
        "std-tcp-baseline" => serve_std_tcp(false),
        "std-tcp-baseline-h2c" => serve_std_tcp(true),
        #[cfg(feature = "axum")]
        "axum" => serve_axum(server_threads),
        #[cfg(feature = "xitca-web")]
        "xitca-web" => serve_xitca(server_threads, false),
        #[cfg(feature = "xitca-web")]
        "xitca-web-h2c" => serve_xitca(server_threads, true),
        #[cfg(feature = "pingora")]
        "pingora" => serve_pingora(server_threads),
        #[cfg(feature = "pingora")]
        "pingora-proxy" => serve_pingora_proxy(server_threads),
        other => {
            let _ = server_threads;
            Err(format!("unsupported server stack '{other}'"))
        }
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

fn external_run_plan(stack_name: &str, protocol: BenchProtocol) -> Vec<(String, bool)> {
    match protocol {
        BenchProtocol::H1 => vec![(stack_name.to_string(), false)],
        BenchProtocol::H2c => vec![(stack_name.to_string(), true)],
        BenchProtocol::All => vec![(stack_name.to_string(), false), (format!("{stack_name}-h2c"), true)],
    }
}

fn collect_external_runs<F>(stack_name: &str, protocol: BenchProtocol, mut run_proto: F) -> (Vec<BenchResult>, Vec<String>)
where
    F: FnMut(String, bool) -> Result<BenchResult, String>,
{
    let plan = external_run_plan(stack_name, protocol);
    let mut results = Vec::with_capacity(plan.len());
    let mut failed = Vec::new();
    for (label, use_h2c) in plan {
        match run_proto(label.clone(), use_h2c) {
            Ok(r) => results.push(r),
            Err(e) => {
                eprintln!("external server benchmark ({label}) failed: {e}");
                failed.push(label);
            }
        }
    }
    (results, failed)
}

fn exit_code_for_failures<S: AsRef<str>>(failed: &[S]) -> ExitCode {
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        let joined: Vec<&str> = failed.iter().map(AsRef::as_ref).collect();
        eprintln!("e2e_servers failed stacks: {}", joined.join(", "));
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
    h2_in_flight: usize,
    server_threads: usize,
    target_rps: usize,
    protocol: BenchProtocol,
    json: bool,
    serve_stack: Option<String>,
    bench_addr: Option<SocketAddr>,
    stack_name: String,
    server_pid: Option<u32>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            help: false,
            iters: 200,
            warmup: 16,
            concurrency: 4,
            h2_in_flight: 8,
            server_threads: 2,
            target_rps: 0,
            protocol: BenchProtocol::H1,
            json: false,
            serve_stack: None,
            bench_addr: None,
            stack_name: "external".to_string(),
            server_pid: None,
        }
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
            "--h2-in-flight" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.h2_in_flight = parse_usize_min(flag, v, 1)?;
            }
            "--server-threads" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.server_threads = parse_usize_min(flag, v, 1)?;
            }
            "--target-rps" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.target_rps = parse_usize_min(flag, v, 1)?;
            }
            "--protocol" => {
                let v = take_value(flag, inline, &args, &mut idx)?;
                cli.protocol = BenchProtocol::parse(v)?;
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
        println!(concat!(
            "Usage: e2e-servers-ext [--iters N] [--warmup N] [--concurrency N] [--h2-in-flight N] ",
            "[--server-threads N] [--target-rps N] [--protocol h1|h2c|all] [--json] [--serve <stack>] ",
            "[--bench-addr <host:port> --stack-name <name> [--server-pid <pid>]]"
        ));
        return ExitCode::SUCCESS;
    }
    if let Some(stack) = cli.serve_stack {
        return run_serve_mode(&stack, cli.server_threads);
    }

    let base_opts = DriveOpts {
        iters: cli.iters,
        warmup: cli.warmup,
        concurrency: cli.concurrency,
        h2_in_flight: cli.h2_in_flight,
        server_threads: cli.server_threads,
        target_rps: cli.target_rps,
        use_h2c: cli.protocol == BenchProtocol::H2c,
    };

    let (results, failed) = if let Some(addr) = cli.bench_addr {
        collect_external_runs(&cli.stack_name, cli.protocol, |label, use_h2c| {
            bench_external_addr(label, addr, cli.server_pid, "external", DriveOpts { use_h2c, ..base_opts })
        })
    } else {
        let stacks = enabled_stacks();
        let (res, f) = match cli.protocol {
            BenchProtocol::H1 => collect_stack_runs(stacks, |stack| bench_isolated_stack(stack, DriveOpts { use_h2c: false, ..base_opts })),
            BenchProtocol::H2c => collect_stack_runs(stacks, |stack| bench_isolated_stack(stack, DriveOpts { use_h2c: true, ..base_opts })),
            BenchProtocol::All => {
                let (mut r1, mut f1) = collect_stack_runs(stacks, |stack| bench_isolated_stack(stack, DriveOpts { use_h2c: false, ..base_opts }));
                let (r2, f2) = collect_stack_runs(stacks, |stack| bench_isolated_stack(stack, DriveOpts { use_h2c: true, ..base_opts }));
                r1.extend(r2);
                f1.extend(f2);
                (r1, f1)
            }
        };
        (res, f.into_iter().map(str::to_string).collect())
    };

    if !results.is_empty() {
        if cli.json {
            println!("{}", format_json(&results));
        } else {
            println!(
                "{:<22} {:<9} {:<11} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>10} {:>10} {:>10}",
                "stack", "proto", "mode", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "srv_rss", "srv_pss", "cli_rss"
            );
            for r in &results {
                println!(
                    "{:<22} {:<9} {:<11} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>10} {:>10} {:>10}",
                    r.stack, r.protocol, r.load_mode, r.requests, r.rps, r.p50_us, r.p95_us, r.p99_us, r.p999_us, r.max_us, r.server_rss_kib, r.server_pss_kib, r.client_rss_kib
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
            protocol: "http/1.1",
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
        let parsed = parse_cli([
            "--iters=64",
            "--warmup=0",
            "--concurrency=3",
            "--h2-in-flight=12",
            "--server-threads=4",
            "--target-rps=500",
            "--protocol=all",
            "--json",
            "--bench-addr=127.0.0.1:8080",
            "--stack-name=uwebsockets",
            "--server-pid=1234",
        ])
        .expect("valid --flag=value args");
        assert_eq!(parsed.iters, 64);
        assert_eq!(parsed.warmup, 0);
        assert_eq!(parsed.concurrency, 3);
        assert_eq!(parsed.h2_in_flight, 12);
        assert_eq!(parsed.server_threads, 4);
        assert_eq!(parsed.target_rps, 500);
        assert_eq!(parsed.protocol, BenchProtocol::All);
        assert!(parsed.json);
        assert_eq!(parsed.bench_addr, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(parsed.stack_name, "uwebsockets");
        assert_eq!(parsed.server_pid, Some(1234));

        for bad in [
            vec!["--iters", "0"],
            vec!["--iters=0"],
            vec!["--concurrency", "0"],
            vec!["--concurrency=0"],
            vec!["--h2-in-flight=0"],
            vec!["--server-threads=0"],
            vec!["--target-rps", "0"],
            vec!["--target-rps=0"],
            vec!["--protocol=bogus"],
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

    #[test]
    fn external_protocol_selection_preserves_h2c_in_all_mode() {
        assert_eq!(external_run_plan("ext", BenchProtocol::H1), vec![("ext".to_string(), false)]);
        assert_eq!(external_run_plan("ext", BenchProtocol::H2c), vec![("ext".to_string(), true)]);
        assert_eq!(
            external_run_plan("ext", BenchProtocol::All),
            vec![("ext".to_string(), false), ("ext-h2c".to_string(), true)]
        );

        let mut seen = Vec::new();
        let (results, failed) = collect_external_runs("uwebsockets", BenchProtocol::All, |label, use_h2c| {
            seen.push((label.clone(), use_h2c));
            let mut r = sample_result("external");
            r.stack = label;
            r.protocol = if use_h2c { "http/2" } else { "http/1.1" };
            Ok(r)
        });
        assert_eq!(seen, vec![("uwebsockets".to_string(), false), ("uwebsockets-h2c".to_string(), true)]);
        assert!(failed.is_empty());
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].protocol, "http/1.1");
        assert_eq!(results[1].protocol, "http/2");

        let (partial, part_failed) = collect_external_runs("ext", BenchProtocol::All, |label, use_h2c| {
            if use_h2c {
                Err("h2c unsupported".to_string())
            } else {
                let mut r = sample_result("external");
                r.stack = label;
                Ok(r)
            }
        });
        assert_eq!(partial.len(), 1);
        assert_eq!(part_failed, vec!["ext-h2c".to_string()]);
        assert_eq!(exit_code_for_failures(&part_failed), ExitCode::FAILURE);
    }

    #[test]
    fn format_json_escapes_stack_names() {
        let mut r = sample_result("custom\"stack\\v1\n\t\x07");
        r.protocol = "http/1.1";
        let out = format_json(&[r]);
        assert!(out.contains("\"stack\":\"custom\\\"stack\\\\v1\\n\\t\\u0007\""), "unexpected json: {out}");
    }
}
