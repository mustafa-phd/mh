use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub struct SyncGate {
    target: usize,
    state: Mutex<(usize, bool)>,
    cvar: Condvar,
}

impl SyncGate {
    pub fn new(target: usize) -> Self {
        Self { target: target.max(1), state: Mutex::new((0, false)), cvar: Condvar::new() }
    }

    pub fn arrive(&self) -> bool {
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

    pub fn abort(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        self.cvar.notify_all();
    }
}

pub struct ChildGuard(Child);

impl ChildGuard {
    pub fn spawn_ready(cmd: &mut Command, label: &str) -> Result<(Self, SocketAddr), String> {
        let mut child = Self(cmd.stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().map_err(|e| format!("spawn {label}: {e}"))?);
        let stdout = child.0.stdout.take().ok_or_else(|| format!("missing stdout for {label}"))?;
        let (tx, rx) = mpsc::channel::<Result<String, String>>();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let res = match reader.read_line(&mut line) {
                Ok(0) => Err("exited before READY".to_string()),
                Ok(_) => Ok(line),
                Err(e) => Err(format!("read READY failed: {e}")),
            };
            let _ = tx.send(res);
        });
        let line = match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return Err(format!("{label} {e}")),
            Err(_) => {
                // ChildGuard::drop kills and reaps the timed-out child process so no server leaks.
                return Err(format!("{label} timed out waiting for READY"));
            }
        };
        let addr = line.trim().strip_prefix("READY ").and_then(|s| s.parse::<SocketAddr>().ok()).ok_or_else(|| format!("{label} invalid READY line: '{}'", line.trim()))?;
        Ok((child, addr))
    }

    pub fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn announce_ready(addr: SocketAddr) {
    println!("READY {addr}");
    let _ = std::io::stdout().flush();
}

pub fn connect_tcp_stream(addr: SocketAddr, label: &str) -> Result<TcpStream, String> {
    let st = TcpStream::connect(addr).map_err(|e| format!("{label} connect: {e}"))?;
    let _ = st.set_nodelay(true);
    let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
    Ok(st)
}

#[cfg(target_os = "linux")]
fn sum_proc_kib(path: &str, prefix: &str, first_only: bool) -> u64 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix)
            && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
        {
            if first_only {
                return kib;
            }
            sum = sum.saturating_add(kib);
        }
    }
    sum
}

#[cfg(target_os = "linux")]
fn proc_path(pid: Option<u32>, leaf: &str) -> String {
    match pid {
        Some(p) => format!("/proc/{p}/{leaf}"),
        None => format!("/proc/self/{leaf}"),
    }
}

pub fn read_proc_rss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        sum_proc_kib(&proc_path(pid, "status"), "VmRSS:", true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

pub fn read_proc_pss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let rollup = sum_proc_kib(&proc_path(pid, "smaps_rollup"), "Pss:", true);
        if rollup > 0 {
            rollup
        } else {
            sum_proc_kib(&proc_path(pid, "smaps"), "Pss:", false)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

/// Periodically samples a target process's RSS and PSS *during* active benchmark load
/// so peak memory under load is captured rather than only post-load idle memory.
pub struct PeakProcMemSampler {
    pid: Option<u32>,
    stop: Arc<AtomicBool>,
    peak_rss: Arc<AtomicU64>,
    peak_pss: Arc<AtomicU64>,
    handle: Option<thread::JoinHandle<()>>,
}

impl PeakProcMemSampler {
    pub fn start(pid: Option<u32>) -> Self {
        let init_rss = read_proc_rss_kib(pid);
        let init_pss = read_proc_pss_kib(pid);
        let stop = Arc::new(AtomicBool::new(false));
        let peak_rss = Arc::new(AtomicU64::new(init_rss));
        let peak_pss = Arc::new(AtomicU64::new(init_pss));
        let s = Arc::clone(&stop);
        let r = Arc::clone(&peak_rss);
        let p = Arc::clone(&peak_pss);
        let handle = thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                let rss = read_proc_rss_kib(pid);
                let pss = read_proc_pss_kib(pid);
                r.fetch_max(rss, Ordering::Relaxed);
                p.fetch_max(pss, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(10));
            }
        });
        Self { pid, stop, peak_rss, peak_pss, handle: Some(handle) }
    }

    pub fn finish(mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let end_rss = read_proc_rss_kib(self.pid);
        let end_pss = read_proc_pss_kib(self.pid);
        let rss = self.peak_rss.load(Ordering::Relaxed).max(end_rss);
        let pss = self.peak_pss.load(Ordering::Relaxed).max(end_pss);
        (rss, pss)
    }
}

impl Drop for PeakProcMemSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

pub fn validate_http1_status_any(head_str: &str) -> Result<u16, String> {
    let first = head_str.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let ver = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(format!("invalid HTTP version in status line: '{first}'"));
    }
    let code = code_str.parse::<u16>().map_err(|_| format!("invalid status code in line: '{first}'"))?;
    if !(100..600).contains(&code) {
        return Err(format!("out-of-range HTTP status {code}: '{first}'"));
    }
    Ok(code)
}

pub fn validate_http1_status_2xx(head_str: &str) -> Result<u16, String> {
    let code = validate_http1_status_any(head_str)?;
    if !(200..300).contains(&code) {
        let first = head_str.lines().next().unwrap_or("");
        return Err(format!("non-2xx HTTP status {code}: '{first}'"));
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

pub fn read_http1_response_from<R: Read>(stream: &mut R, buf: &mut Vec<u8>, is_head: bool, require_2xx: bool, mut decoded_body: Option<&mut Vec<u8>>) -> Result<(u16, bool), String> {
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

pub fn read_http1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), String> {
    read_http1_response_from(stream, buf, false, true, None).map(|_| ())
}

pub fn scheduled_instant(worker_start: Instant, worker_idx: usize, iter_idx: usize, concurrency: usize, target_rps: usize) -> Instant {
    if target_rps == 0 {
        return Instant::now();
    }
    let worker_rps = ((target_rps as f64) / (concurrency.max(1) as f64)).max(1e-6);
    let interval = Duration::from_secs_f64(1.0 / worker_rps);
    let stagger = interval.mul_f64((worker_idx as f64) / (concurrency.max(1) as f64));
    worker_start + stagger + interval.saturating_mul(iter_idx as u32)
}

pub fn paced_start(worker_start: Instant, worker_idx: usize, iter_idx: usize, concurrency: usize, target_rps: usize) -> Instant {
    let scheduled = scheduled_instant(worker_start, worker_idx, iter_idx, concurrency, target_rps);
    let now = Instant::now();
    if scheduled > now {
        thread::sleep(scheduled - now);
    }
    scheduled
}

pub fn run_concurrent_workers_raw<F>(concurrency: usize, iters: usize, label: &str, worker_fn: F) -> Result<(Vec<u64>, Duration), String>
where
    F: Fn(usize, &SyncGate) -> Result<Vec<u64>, String> + Send + Sync + 'static,
{
    let gate = Arc::new(SyncGate::new(concurrency + 1));
    let worker_fn = Arc::new(worker_fn);
    let mut handles = Vec::with_capacity(concurrency);
    for worker_idx in 0..concurrency {
        let gate_w = Arc::clone(&gate);
        let wf = Arc::clone(&worker_fn);
        handles.push(thread::spawn(move || match wf(worker_idx, &gate_w) {
            Ok(s) => Ok(s),
            Err(e) => {
                gate_w.abort();
                Err(e)
            }
        }));
    }
    let _ = gate.arrive();
    let start = Instant::now();
    let mut all_samples = Vec::with_capacity(iters * concurrency);
    let mut err: Option<String> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(s)) => all_samples.extend_from_slice(&s),
            Ok(Err(e)) if err.is_none() => err = Some(e),
            Err(_) if err.is_none() => err = Some(format!("{label} worker panicked")),
            _ => {}
        }
    }
    let wall = start.elapsed();
    if let Some(e) = err {
        return Err(e);
    }
    Ok((all_samples, wall))
}
