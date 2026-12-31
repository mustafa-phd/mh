use bench::httpbin_mh::serve_listener;
use bench::loopback::{h2_connect_and_handshake, read_h2_frame, serve_h2_conn};
use bench::{die_arg, parse_flags, parse_json_value, parse_usize_flag, percentile_us, read_pss_kib, read_rss_kib, JVal};
use marbhttp_h2::H2Event;
use marbhttp_h3::{encode_h3_frame, H3Config, H3Connection, H3Event, H3Frame, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::span::{parse_request_secure_default, Request as SpanReq, SecureStatus};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
struct E2eCli {
    help: bool,
    json: bool,
    self_test: bool,
    rattle_corpus: bool,
    iters: usize,
    concurrency: usize,
}

impl Default for E2eCli {
    fn default() -> Self {
        Self { help: false, json: false, self_test: false, rattle_corpus: false, iters: 200, concurrency: 4 }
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

fn summarize(name: &'static str, protocol: &'static str, mut samples_ns: Vec<u64>, wall: Duration) -> BenchMetric {
    samples_ns.sort_unstable();
    let requests = samples_ns.len();
    let elapsed_s = wall.as_secs_f64().max(1e-9);
    BenchMetric {
        name,
        protocol,
        requests,
        elapsed_ms: elapsed_s * 1_000.0,
        rps: (requests as f64) / elapsed_s,
        p50_us: percentile_us(&samples_ns, 0.50),
        p95_us: percentile_us(&samples_ns, 0.95),
        p99_us: percentile_us(&samples_ns, 0.99),
        p999_us: percentile_us(&samples_ns, 0.999),
        max_us: samples_ns.last().copied().unwrap_or(0) as f64 / 1_000.0,
        rss_kib: read_rss_kib(),
        pss_kib: read_pss_kib(),
    }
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
    if !head_str.starts_with("HTTP/1.1 200") {
        let first = head_str.lines().next().unwrap_or("");
        return Err(format!("unexpected status line: {first}"));
    }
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

fn run_h1_keepalive_bench(iters: usize, concurrency: usize) -> Result<BenchMetric, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h1 bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !srv_stop.load(Ordering::Acquire) {
            let Ok((mut st, _)) = listener.accept() else { break };
            if srv_stop.load(Ordering::Acquire) {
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
    });

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("h1 connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
            let mut rbuf = Vec::with_capacity(256);
            let mut samples = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "h1 worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv.join();
    Ok(summarize("h1_keepalive_get", "http/1.1", all_samples, wall))
}

fn run_h2c_bench(iters: usize, concurrency: usize) -> Result<BenchMetric, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("h2 bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !srv_stop.load(Ordering::Acquire) {
            let Ok((st, _)) = listener.accept() else { break };
            if srv_stop.load(Ordering::Acquire) {
                break;
            }
            let _ = st.set_nodelay(true);
            workers.push(thread::spawn(move || serve_h2_conn(st, b"ok-h2", b"e2e")));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let (mut st, mut cli, mut wbuf, mut rbuf) = h2_connect_and_handshake(addr)?;
            let _ = st.set_nodelay(true);
            let mut samples = Vec::with_capacity(iters);
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"127.0.0.1"), (b":path", b"/")];
            for _ in 0..iters {
                let t0 = Instant::now();
                wbuf.clear();
                let sid = cli.send_request(hdrs, true, &mut wbuf).map_err(|e| format!("h2 send_request: {e:?}"))?;
                st.write_all(&wbuf).map_err(|e| e.to_string())?;
                let mut got_end = false;
                while !got_end {
                    read_h2_frame(&mut st, &mut rbuf)?;
                    let (ev, _) = cli.feed_frame(&rbuf).map_err(|e| format!("h2 feed_frame: {e:?}"))?;
                    match ev {
                        H2Event::Response { stream_id, end_stream, .. } if stream_id == sid && end_stream => got_end = true,
                        H2Event::Data { stream_id, end_stream, .. } if stream_id == sid && end_stream => got_end = true,
                        _ => {}
                    }
                }
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "h2 worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv.join();
    Ok(summarize("h2c_multiplexed_get", "http/2", all_samples, wall))
}

fn run_h3_udp_bench(iters: usize, concurrency: usize) -> Result<BenchMetric, String> {
    let srv_sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 udp bind: {e}"))?;
    let addr = srv_sock.local_addr().map_err(|e| e.to_string())?;
    let _ = srv_sock.set_read_timeout(Some(Duration::from_millis(200)));
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut rbuf = [0u8; 4096];
        let mut resp_hdr = Vec::with_capacity(64);
        let mut resp_wire = Vec::with_capacity(128);
        let mut qenc = QpackEncoder::new(0, false);
        let mut h3_srv = H3Connection::new_established(H3Config::new());
        let mut next_stream_id = 0u64;
        while !srv_stop.load(Ordering::Acquire) {
            let Ok((n, peer)) = srv_sock.recv_from(&mut rbuf) else { continue };
            let sid = next_stream_id;
            next_stream_id += 4;
            if let Ok((H3Event::RequestHeaders { .. }, _)) = h3_srv.feed_request_frame(sid, &rbuf[..n], true) {
                resp_hdr.clear();
                qenc.encode_field_section(&[(b":status", b"200")], &mut resp_hdr, None);
                resp_wire.clear();
                let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &resp_hdr }, &mut resp_wire);
                let _ = encode_h3_frame(&H3Frame::Data { payload: b"ok-h3" }, &mut resp_wire);
                let _ = srv_sock.send_to(&resp_wire, peer);
            }
        }
    });

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("h3 client bind: {e}"))?;
            sock.connect(addr).map_err(|e| e.to_string())?;
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut qenc = QpackEncoder::new(0, false);
            let mut qdec = QpackDecoder::new(0, 0);
            let mut qsc = QpackScratch::new();
            let mut hdr_buf = Vec::with_capacity(128);
            let mut req_wire = Vec::with_capacity(160);
            let mut rbuf = [0u8; 4096];
            let mut samples = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                hdr_buf.clear();
                qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"127.0.0.1"), (b":path", b"/")], &mut hdr_buf, None);
                req_wire.clear();
                encode_h3_frame(&H3Frame::Headers { encoded_field_section: &hdr_buf }, &mut req_wire).map_err(|e| format!("h3 enc: {e:?}"))?;
                sock.send(&req_wire).map_err(|e| e.to_string())?;
                let n = sock.recv(&mut rbuf).map_err(|e| e.to_string())?;
                let (frame, used) = marbhttp_h3::parse_h3_frame(&rbuf[..n], 65_536).map_err(|e| format!("h3 dec hdr: {e:?}"))?;
                if let H3Frame::Headers { encoded_field_section } = frame {
                    qdec.decode_field_section(encoded_field_section, &mut qsc, 65_536).map_err(|e| format!("qpack dec: {e:?}"))?;
                }
                let _ = marbhttp_h3::parse_h3_frame(&rbuf[used..n], 65_536).map_err(|e| format!("h3 dec data: {e:?}"))?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "h3 worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    Ok(summarize("h3_udp_frame_roundtrip", "http/3", all_samples, wall))
}

fn run_httpbin_case(addr: SocketAddr, name: &'static str, req: &'static [u8], iters: usize, concurrency: usize) -> Result<BenchMetric, String> {
    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("httpbin connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(8192);
            let mut samples = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "httpbin worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    Ok(summarize(name, "httpbin_mh", all_samples, wall))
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

fn run_rattle_corpus_case(addr: SocketAddr, iters: usize, concurrency: usize) -> Result<BenchMetric, String> {
    let corpus_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus.jsonl");
    let mut reqs = load_rattle_corpus_requests(&corpus_path, 32);
    if reqs.is_empty() {
        reqs.push(b"GET /get?rattle=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".to_vec());
    }
    let reqs = Arc::new(reqs);
    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for worker_id in 0..concurrency {
        let reqs_w = Arc::clone(&reqs);
        handles.push(thread::spawn(move || -> Result<Vec<u64>, String> {
            let mut st = TcpStream::connect(addr).map_err(|e| format!("rattle connect: {e}"))?;
            let _ = st.set_nodelay(true);
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let mut rbuf = Vec::with_capacity(8192);
            let mut samples = Vec::with_capacity(iters);
            for i in 0..iters {
                let req = &reqs_w[(worker_id + i) % reqs_w.len()];
                let t0 = Instant::now();
                st.write_all(req).map_err(|e| e.to_string())?;
                read_http1_response(&mut st, &mut rbuf)?;
                samples.push(t0.elapsed().as_nanos() as u64);
            }
            Ok(samples)
        }));
    }
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    for h in handles {
        let s = h.join().map_err(|_| "rattle worker panicked".to_string())??;
        all_samples.extend_from_slice(&s);
    }
    let wall = start.elapsed();
    Ok(summarize("rattle_corpus_httpbin", "httpbin_mh", all_samples, wall))
}

fn run_all(iters: usize, concurrency: usize, rattle_corpus: bool) -> Result<Vec<BenchMetric>, String> {
    let mut metrics = Vec::with_capacity(8);
    metrics.push(run_h1_keepalive_bench(iters, concurrency)?);
    metrics.push(run_h2c_bench(iters, concurrency)?);
    metrics.push(run_h3_udp_bench(iters, concurrency)?);

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("httpbin bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let _ = serve_listener(listener, Some(srv_stop));
    });
    metrics.push(run_httpbin_case(addr, "httpbin_mh_get", b"GET /get?bench=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters, concurrency)?);
    metrics.push(run_httpbin_case(
        addr,
        "httpbin_mh_post",
        b"POST /post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\n{\"bench\":\"e2e_ok\"}",
        iters,
        concurrency,
    )?);
    metrics.push(run_httpbin_case(addr, "httpbin_mh_gzip", b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters, concurrency)?);
    metrics.push(run_httpbin_case(addr, "httpbin_mh_bytes_4k", b"GET /bytes/4096 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n", iters, concurrency)?);
    if rattle_corpus {
        metrics.push(run_rattle_corpus_case(addr, iters, concurrency)?);
    }
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv.join();
    Ok(metrics)
}

fn format_json(cli: &E2eCli, metrics: &[BenchMetric]) -> String {
    let mut out = String::with_capacity(1024);
    let _ = write!(out, "{{\"schema_version\":1,\"iters\":{},\"concurrency\":{},\"rss_kib\":{},\"pss_kib\":{},\"benchmarks\":[", cli.iters, cli.concurrency, read_rss_kib(), read_pss_kib());
    for (i, m) in metrics.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"protocol\":\"{}\",\"requests\":{},\"elapsed_ms\":{:.3},\"rps\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2},\"rss_kib\":{},\"pss_kib\":{}}}",
            m.name, m.protocol, m.requests, m.elapsed_ms, m.rps, m.p50_us, m.p95_us, m.p99_us, m.p999_us, m.max_us, m.rss_kib, m.pss_kib
        );
    }
    out.push_str("]}");
    out
}

fn main() -> ExitCode {
    let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        println!(
            "Usage: e2e_bench [OPTIONS]\n\nOptions:\n  --iters <N>         Requests per worker (default: 200; 32 with --self-test).\n  --concurrency <N>   Concurrent client workers (default: 4; 2 with --self-test).\n  --rattle-corpus     Also replay bench/rattle-benchmark/corpus.jsonl against httpbin_mh.\n  --self-test         Fast deterministic smoke run verifying all E2E loops.\n  --json              Emit machine-readable JSON report to stdout.\n  -h, --help          Print this help message and exit."
        );
        return ExitCode::SUCCESS;
    }
    match run_all(cli.iters, cli.concurrency, cli.rattle_corpus) {
        Ok(metrics) => {
            if cli.json {
                println!("{}", format_json(&cli, &metrics));
            } else {
                println!("{:<24} {:<11} {:>8} {:>11} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}", "benchmark", "protocol", "reqs", "rps", "p50_us", "p95_us", "p99_us", "p999_us", "max_us", "rss_kib", "pss_kib");
                for m in &metrics {
                    println!(
                        "{:<24} {:<11} {:>8} {:>11.1} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9} {:>9}",
                        m.name, m.protocol, m.requests, m.rps, m.p50_us, m.p95_us, m.p99_us, m.p999_us, m.max_us, m.rss_kib, m.pss_kib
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
        assert_eq!(parse_cli(["--self-test", "--json", "--rattle-corpus"]).unwrap(), E2eCli { help: false, json: true, self_test: true, rattle_corpus: true, iters: 32, concurrency: 2 });
        assert_eq!(parse_cli(["--iters", "50", "--concurrency=3"]).unwrap(), E2eCli { help: false, json: false, self_test: false, rattle_corpus: false, iters: 50, concurrency: 3 });
        assert!(parse_cli(["--iters", "0"]).is_err());
        assert!(parse_cli(["--concurrency", "0"]).is_err());
        assert!(parse_cli(["--unknown"]).is_err());
        assert!((percentile_us(&[1000, 2000, 3000, 4000, 10_000], 0.50) - 3.0).abs() < 1e-6);
    }

    #[test]
    fn e2e_self_test_emits_valid_json() {
        let cli = parse_cli(["--self-test", "--json", "--rattle-corpus", "--iters", "8", "--concurrency", "2"]).unwrap();
        let metrics = run_all(cli.iters, cli.concurrency, cli.rattle_corpus).expect("e2e self-test should pass");
        assert_eq!(metrics.len(), 8);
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
