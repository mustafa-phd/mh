//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.x (HTTP/1.0 & HTTP/1.1) server
//! powered by a non-blocking `epoll` (Linux) / `kqueue` (BSD/macOS) event loop and pooled reusable per-connection buffers.

pub mod assets;
pub mod handlers;
pub mod json;
pub mod kqueue;
pub mod mt19937;
pub mod parity;

use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::io::{ErrorKind, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use marbhttp_body::codec::{BrotliEncoder, CompressionLevel, GzipEncoder, StreamCodec, ZlibEncoder, ZstdEncoder};
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};
use marbhttp_header::span::{parse_request_secure, RequestN, SecureStatus};
use marbhttp_header_secure::{SecureConfig, SecureError, SecureOutcome};

use self::handlers::{DispatchAction, DripPlan};

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
const INITIAL_READ_CAP: usize = 4 * 1024;
const INITIAL_BODY_CAP: usize = 8 * 1024;
const BODY_READ_CHUNK: usize = 64 * 1024;
const MAX_CHUNK_META_BYTES: usize = 256 * 1024;
const INITIAL_RESP_CAP: usize = 2 * 1024;
const INITIAL_JSON_CAP: usize = 2 * 1024;
pub(crate) const MAX_IDLE_BUF_CAP: usize = 64 * 1024;
const MAX_POOL_BUFS: usize = 8;
const MAX_POOLED_BUF_CAP: usize = 1024 * 1024;
const MAX_POOL_SIZE: usize = 128;
const MAX_CONNS_PER_WORKER: usize = 1024;
const MAX_CONCURRENT_DRIPS: usize = 64;
const MAX_DRIP_COALESCE_BYTES: usize = 4096;
const CONTINUE_100_BYTES: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const SERVICE_UNAVAILABLE_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\nService Unavailable";

thread_local! {
    static LARGE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static WORKER_ENCODERS: RefCell<WorkerEncoders> = const { RefCell::new(WorkerEncoders::new()) };
    static CACHED_DATE: Cell<CachedDate> = const { Cell::new(CachedDate::EPOCH) };
}

struct WorkerEncoders {
    gzip: Option<GzipEncoder>,
    zlib: Option<ZlibEncoder>,
    brotli: Option<BrotliEncoder>,
    zstd: Option<ZstdEncoder>,
}

impl WorkerEncoders {
    const fn new() -> Self {
        Self { gzip: None, zlib: None, brotli: None, zstd: None }
    }
}

#[derive(Clone, Copy)]
struct CachedDate {
    in_loop: bool,
    epoch_sec: u64,
    next_refresh: Option<Instant>,
    formatted: [u8; 29],
}

impl CachedDate {
    const EPOCH: Self = Self { in_loop: false, epoch_sec: 0, next_refresh: None, formatted: *b"Thu, 01 Jan 1970 00:00:00 GMT" };
}

/// RAII guard marking the current worker thread as inside an event loop that refreshes
/// the 1-second cached HTTP `Date` header once per poll/epoll batch.
struct EventLoopDateGuard {
    prev: bool,
}

impl EventLoopDateGuard {
    fn enter(now: Instant) -> Self {
        let prev = CACHED_DATE.with(|cell| {
            let mut d = cell.get();
            let prev = d.in_loop;
            d.in_loop = true;
            cell.set(d);
            prev
        });
        refresh_cached_date_if_due(now);
        Self { prev }
    }
}

impl Drop for EventLoopDateGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        CACHED_DATE.with(|cell| {
            let mut d = cell.get();
            d.in_loop = prev;
            cell.set(d);
        });
    }
}

/// Refreshes the thread-local formatted HTTP `Date` header only when the second has ticked.
#[inline]
fn refresh_cached_date_if_due(now: Instant) {
    CACHED_DATE.with(|cell| {
        let mut d = cell.get();
        if d.next_refresh.is_some_and(|nr| now < nr) {
            return;
        }
        let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        let sec = dur.as_secs();
        if sec != d.epoch_sec || d.next_refresh.is_none() {
            d.epoch_sec = sec;
            format_http_date(sec, &mut d.formatted);
        }
        let rem_ns = 1_000_000_000u32.saturating_sub(dur.subsec_nanos()).max(1);
        d.next_refresh = Some(now + Duration::from_nanos(u64::from(rem_ns)));
        cell.set(d);
    });
}

/// Returns the per-worker 1-second cached RFC 7231 `Date` header value with zero syscalls
/// per response inside active worker event loops.
#[inline]
pub fn cached_http_date() -> [u8; 29] {
    CACHED_DATE.with(|cell| {
        let mut d = cell.get();
        if d.in_loop {
            return d.formatted;
        }
        let sec = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |dur| dur.as_secs());
        if sec != d.epoch_sec || d.next_refresh.is_none() {
            d.epoch_sec = sec;
            format_http_date(sec, &mut d.formatted);
            d.next_refresh = Some(Instant::now());
            cell.set(d);
        }
        d.formatted
    })
}

/// Compresses `input` into `out` using a lazily initialized per-worker `GzipEncoder`.
pub(crate) fn compress_gzip(input: &[u8], out: &mut Vec<u8>) -> bool {
    WORKER_ENCODERS.with(|cell| {
        let mut encs = cell.borrow_mut();
        let enc = encs.gzip.get_or_insert_with(|| GzipEncoder::with_level(CompressionLevel::Fast));
        ConnState::compress_with(enc, input, out)
    })
}

/// Compresses `input` into `out` using a lazily initialized per-worker `ZlibEncoder`.
pub(crate) fn compress_zlib(input: &[u8], out: &mut Vec<u8>) -> bool {
    WORKER_ENCODERS.with(|cell| {
        let mut encs = cell.borrow_mut();
        let enc = encs.zlib.get_or_insert_with(|| ZlibEncoder::with_level(CompressionLevel::Fast));
        ConnState::compress_with(enc, input, out)
    })
}

/// Compresses `input` into `out` using a lazily initialized per-worker `BrotliEncoder`.
pub(crate) fn compress_brotli(input: &[u8], out: &mut Vec<u8>) -> bool {
    WORKER_ENCODERS.with(|cell| {
        let mut encs = cell.borrow_mut();
        let enc = encs.brotli.get_or_insert_with(|| BrotliEncoder::with_level(CompressionLevel::Fast));
        ConnState::compress_with(enc, input, out)
    })
}

/// Compresses `input` into `out` using a lazily initialized per-worker `ZstdEncoder`.
pub(crate) fn compress_zstd(input: &[u8], out: &mut Vec<u8>) -> bool {
    WORKER_ENCODERS.with(|cell| {
        let mut encs = cell.borrow_mut();
        let enc = encs.zstd.get_or_insert_with(|| ZstdEncoder::with_level(CompressionLevel::Fast));
        ConnState::compress_with(enc, input, out)
    })
}

/// Borrows a warm buffer of at least `min_cap` bytes from the per-worker thread-local pool,
/// avoiding cross-thread lock contention, per-connection RSS hoarding, and repeated page faults.
pub(crate) fn take_large_buf(min_cap: usize) -> Vec<u8> {
    LARGE_BUF_POOL.with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut() {
            let mut best_idx: Option<usize> = None;
            let mut best_cap = usize::MAX;
            for (i, b) in pool.iter().enumerate() {
                let cap = b.capacity();
                if cap >= min_cap && cap < best_cap {
                    best_cap = cap;
                    best_idx = Some(i);
                }
            }
            if let Some(idx) = best_idx {
                let mut buf = pool.swap_remove(idx);
                buf.clear();
                return buf;
            }
            if let Some(mut buf) = pool.pop() {
                buf.clear();
                buf.reserve(min_cap);
                return buf;
            }
        }
        Vec::with_capacity(min_cap)
    })
}

/// Returns an oversized buffer to the per-worker thread-local pool (or drops it to return pages to the OS).
pub(crate) fn return_large_buf(mut buf: Vec<u8>) {
    buf.clear();
    let cap = buf.capacity();
    if cap <= MAX_IDLE_BUF_CAP || cap > MAX_POOLED_BUF_CAP {
        return;
    }
    let dropped = LARGE_BUF_POOL.with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut()
            && pool.len() < MAX_POOL_BUFS
        {
            pool.push(buf);
            None
        } else {
            Some(buf)
        }
    });
    drop(dropped);
}

const SECURE_CFG: SecureConfig =
    SecureConfig::new().with_max_headers(64).with_max_head(65_536).with_max_content_length(MAX_BODY_BYTES).with_allow_any_method(true).with_allow_browser_target(true).with_strict_no_underscores(false);

const BODY_CFG: SecureBodyConfig = SecureBodyConfig::new().with_max_body(MAX_BODY_BYTES).with_strict_no_underscores(false);

/// Selects the zero-copy response body payload written via `write_vectored` after `resp_buf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RespBody {
    #[default]
    Inline,
    JsonBuf,
    CompBuf,
    Static(&'static [u8]),
}

/// Per-connection reusable buffers so hot routes allocate zero/near-zero bytes while keeping
/// per-connection memory minimal (compression encoders and HTTP date cache live per worker).
pub struct ConnState {
    pub read_buf: Vec<u8>,
    pub resp_buf: Vec<u8>,
    pub body_buf: Vec<u8>,
    pub json_buf: Vec<u8>,
    pub comp_buf: Vec<u8>,
    pub req: RequestN<64>,
    pub rng_state: u64,
    pub(crate) inline_body: Option<(usize, usize)>,
    pub(crate) resp_body: RespBody,
}

impl Default for ConnState {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnState {
    pub fn new() -> Self {
        Self {
            read_buf: vec![0u8; INITIAL_READ_CAP],
            resp_buf: Vec::with_capacity(INITIAL_RESP_CAP),
            body_buf: Vec::new(),
            json_buf: Vec::with_capacity(INITIAL_JSON_CAP),
            comp_buf: Vec::new(),
            req: RequestN::default(),
            rng_state: mt19937::next_entropy_u64(),
            inline_body: None,
            resp_body: RespBody::Inline,
        }
    }

    /// Returns the decoded request body bytes (borrowing directly from `read_buf` when inline).
    #[inline]
    pub(crate) fn request_body(&self) -> &[u8] {
        match self.inline_body {
            Some((start, end)) => &self.read_buf[start..end],
            None => &self.body_buf,
        }
    }

    /// Returns the trailing vectored response body slice associated with `resp_body`.
    #[inline]
    pub(crate) fn resp_body_slice(&self) -> &[u8] {
        match self.resp_body {
            RespBody::Inline => &[],
            RespBody::JsonBuf => &self.json_buf,
            RespBody::CompBuf => &self.comp_buf,
            RespBody::Static(s) => s,
        }
    }

    /// Resets transient buffers and caps oversized allocations before returning to [`ConnStatePool`].
    pub fn reset_for_pool(&mut self) {
        self.resp_buf.clear();
        self.body_buf.clear();
        self.json_buf.clear();
        self.comp_buf.clear();
        self.inline_body = None;
        self.resp_body = RespBody::Inline;
        self.shrink_for_idle(0);
        self.req.count = 0;
    }

    /// Returns oversized per-connection buffers to the per-worker pool when idle
    /// so many concurrent keep-alive connections maintain low RSS without per-request
    /// small-buffer allocation churn.
    #[inline]
    pub(crate) fn shrink_for_idle(&mut self, filled: usize) {
        if self.body_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::take(&mut self.body_buf);
            return_large_buf(old);
        }
        if self.json_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::take(&mut self.json_buf);
            return_large_buf(old);
        }
        if self.resp_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::take(&mut self.resp_buf);
            return_large_buf(old);
        }
        if self.comp_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::take(&mut self.comp_buf);
            return_large_buf(old);
        }
        if self.read_buf.len() > MAX_IDLE_BUF_CAP && filled <= INITIAL_READ_CAP {
            self.read_buf.truncate(INITIAL_READ_CAP);
            self.read_buf.shrink_to_fit();
        }
    }

    /// Returns the per-worker 1-second cached RFC 7231 `Date` header value.
    #[inline]
    pub fn date_header(&mut self) -> [u8; 29] {
        cached_http_date()
    }

    /// Compresses `input` with a reusable `marbhttp_body` `StreamCodec` into `self.comp_buf`.
    pub fn compress_with<C: StreamCodec>(enc: &mut C, input: &[u8], out: &mut Vec<u8>) -> bool {
        enc.reset();
        out.clear();
        let cap = input.len().saturating_add(input.len() / 4).max(512);
        out.resize(cap, 0);
        let (mut in_pos, mut out_pos) = (0usize, 0usize);
        loop {
            if out_pos == out.len() {
                out.resize(out.len().saturating_mul(2).max(1024), 0);
            }
            match enc.process(&input[in_pos..], &mut out[out_pos..], true) {
                Ok(p) => {
                    in_pos += p.consumed;
                    out_pos += p.produced;
                    if p.finished {
                        out.truncate(out_pos);
                        return true;
                    }
                    if p.consumed == 0 && p.produced == 0 {
                        out.resize(out.len().saturating_mul(2).max(1024), 0);
                    }
                }
                Err(_) => return false,
            }
        }
    }
}

/// Reusable pool of [`ConnState`] buffers & codec instances to avoid per-connection allocations.
pub struct ConnStatePool {
    free: Vec<ConnState>,
    max_size: usize,
}

impl Default for ConnStatePool {
    fn default() -> Self {
        Self::new(MAX_POOL_SIZE)
    }
}

impl ConnStatePool {
    pub fn new(max_size: usize) -> Self {
        Self { free: Vec::with_capacity(max_size.min(32)), max_size }
    }

    #[inline]
    pub fn acquire(&mut self) -> ConnState {
        self.free.pop().unwrap_or_default()
    }

    #[inline]
    pub fn release(&mut self, mut state: ConnState) {
        if self.free.len() < self.max_size {
            state.reset_for_pool();
            self.free.push(state);
        }
    }

    pub fn pooled_len(&self) -> usize {
        self.free.len()
    }
}

/// Formats a Unix timestamp (seconds) into an RFC 7231 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`).
pub fn format_http_date(epoch_secs: u64, out: &mut [u8; 29]) {
    const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
    const MONTHS: [&[u8; 3]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

    let secs_in_day = (epoch_secs % 86_400) as u32;
    let hour = (secs_in_day / 3600) as u8;
    let min = ((secs_in_day % 3600) / 60) as u8;
    let sec = (secs_in_day % 60) as u8;

    let days_since_epoch = epoch_secs / 86_400;
    let dow = (days_since_epoch % 7) as usize;

    // Howard Hinnant civil_from_days algorithm (exact Gregorian calendar)
    let z = days_since_epoch as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let year = (y + i64::from(month <= 2)) as u32;

    out[0..3].copy_from_slice(DAYS[dow]);
    out[3..5].copy_from_slice(b", ");
    out[5] = b'0' + (day / 10);
    out[6] = b'0' + (day % 10);
    out[7] = b' ';
    out[8..11].copy_from_slice(MONTHS[month - 1]);
    out[11] = b' ';
    out[12] = b'0' + ((year / 1000) % 10) as u8;
    out[13] = b'0' + ((year / 100) % 10) as u8;
    out[14] = b'0' + ((year / 10) % 10) as u8;
    out[15] = b'0' + (year % 10) as u8;
    out[16] = b' ';
    out[17] = b'0' + (hour / 10);
    out[18] = b'0' + (hour % 10);
    out[19] = b':';
    out[20] = b'0' + (min / 10);
    out[21] = b'0' + (min % 10);
    out[22] = b':';
    out[23] = b'0' + (sec / 10);
    out[24] = b'0' + (sec % 10);
    out[25..29].copy_from_slice(b" GMT");
}

/// Entrypoint for `httpbin_mh`: reads `BIND` (default `127.0.0.1:8080`) and optional
/// `--workers <N>` CLI flag or `HTTPBIN_WORKERS` / `WORKERS` env var, then serves forever.
pub fn run_from_env() -> std::io::Result<()> {
    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let workers = parse_worker_count();
    if workers <= 1 {
        let listener = TcpListener::bind(&bind)?;
        return serve_listener(listener, None);
    }
    let addr = bind.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "failed to resolve BIND address"))?;
    serve_multi(addr, workers, None)
}

fn parse_worker_count() -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(val) = arg.strip_prefix("--workers=")
            && let Ok(n) = val.parse::<usize>()
        {
            return n.clamp(1, 32);
        }
        if arg == "--workers"
            && let Some(val) = args.next()
            && let Ok(n) = val.parse::<usize>()
        {
            return n.clamp(1, 32);
        }
    }
    for var in ["HTTPBIN_WORKERS", "WORKERS"] {
        if let Ok(val) = std::env::var(var)
            && let Ok(n) = val.parse::<usize>()
        {
            return n.clamp(1, 32);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
        std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 16)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
    {
        1
    }
}

/// Serves incoming TCP connections on `addr` across `workers` event-loop threads using
/// `SO_REUSEPORT` on Linux (`epoll`) and BSD/macOS (`kqueue`), falling back to a single
/// listener when `workers <= 1` or on other platforms.
pub fn serve_multi(addr: SocketAddr, workers: usize, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    serve_multi_ready(addr, workers, stop, |_| {})
}

/// Like [`serve_multi`], but invokes `on_ready(bound_addr)` once all per-worker listeners
/// are bound and listening (supporting ephemeral port `0` with `SO_REUSEPORT` scaling).
pub fn serve_multi_ready<F: FnOnce(SocketAddr)>(addr: SocketAddr, workers: usize, stop: Option<Arc<AtomicBool>>, on_ready: F) -> std::io::Result<()> {
    let workers = workers.max(1);
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
        if workers == 1 {
            let listener = TcpListener::bind(addr)?;
            let bound_addr = listener.local_addr()?;
            on_ready(bound_addr);
            return serve_listener(listener, stop);
        }
        #[cfg(target_os = "linux")]
        let bind_fn = epoll_sys::bind_reuseport_listener;
        #[cfg(not(target_os = "linux"))]
        let bind_fn = kqueue::sys::bind_reuseport_listener;

        let first = bind_fn(addr)?;
        let bound_addr = first.local_addr()?;
        let mut listeners = Vec::with_capacity(workers);
        listeners.push(first);
        for _ in 1..workers {
            listeners.push(bind_fn(bound_addr)?);
        }
        on_ready(bound_addr);
        let mut handles = Vec::with_capacity(workers - 1);
        for listener in listeners.drain(1..) {
            let stop_clone = stop.clone();
            handles.push(std::thread::spawn(move || serve_listener(listener, stop_clone)));
        }
        let primary = listeners.remove(0);
        let res = serve_listener(primary, stop);
        for handle in handles {
            let _ = handle.join();
        }
        res
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
    {
        let _ = workers;
        let listener = TcpListener::bind(addr)?;
        let bound_addr = listener.local_addr()?;
        on_ready(bound_addr);
        serve_listener(listener, stop)
    }
}

/// Serves incoming TCP connections on `listener` using a non-blocking event loop
/// (`epoll` on Linux, `kqueue` on BSD/macOS, `poll` fallback elsewhere) and pooled
/// reusable connection buffers until `stop` becomes `true` (if provided).
pub fn serve_listener(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    {
        serve_epoll(listener, stop)
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
        kqueue::sys::serve_kqueue(listener, stop)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
    {
        serve_poll_fallback(listener, stop)
    }
}

enum ConnPhase {
    ReadingHead,
    SendingContinue { offset: usize, outcome: SecureOutcome, head_len: usize, keep_alive: bool },
    ReadingFixedBody { outcome: SecureOutcome, head_len: usize, cl: usize, got: usize, keep_alive: bool },
    ReadingBody { decoder: SecureBodyDecoder, outcome: SecureOutcome, head_len: usize, pos: usize, keep_alive: bool },
    Delayed { ready_at: Instant, keep_alive: bool, total_consumed: usize },
    Dripping { next_at: Instant, plan: DripPlan, write_pos: usize, head_flushed: bool, final_sent: bool, total_consumed: usize },
    Writing { write_pos: usize, keep_alive: bool, total_consumed: usize },
    ClosingError { write_pos: usize },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DriveStatus {
    WaitIo,
    Close,
}

struct PeerIp {
    buf: [u8; 45],
    len: u8,
}

impl PeerIp {
    fn from_ip(ip: IpAddr) -> Self {
        struct StackWriter<'a> {
            buf: &'a mut [u8; 45],
            pos: usize,
        }
        impl std::fmt::Write for StackWriter<'_> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.buf.len() - self.pos);
                self.buf[self.pos..self.pos + take].copy_from_slice(&bytes[..take]);
                self.pos += take;
                Ok(())
            }
        }
        let mut buf = [0u8; 45];
        let mut w = StackWriter { buf: &mut buf, pos: 0 };
        let _ = write!(w, "{ip}");
        let len = w.pos as u8;
        Self { buf, len }
    }

    #[inline]
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("127.0.0.1")
    }
}

pub(crate) struct Connection {
    pub(crate) stream: TcpStream,
    peer_ip: PeerIp,
    state: ConnState,
    filled: usize,
    phase: ConnPhase,
    last_activity: Instant,
    phase_started: Instant,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    pub(crate) interest: u32,
}

#[derive(Clone, Copy)]
enum NonBlockWrite {
    Done,
    WouldBlock,
    Close,
}

fn write_all_nb(stream: &mut TcpStream, data: &[u8], pos: &mut usize, last_activity: &mut Instant, now: Instant) -> NonBlockWrite {
    while *pos < data.len() {
        match stream.write(&data[*pos..]) {
            Ok(0) => return NonBlockWrite::Close,
            Ok(n) => {
                *pos += n;
                *last_activity = now;
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => return NonBlockWrite::WouldBlock,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return NonBlockWrite::Close,
        }
    }
    NonBlockWrite::Done
}

impl Connection {
    fn new(stream: TcpStream, peer: SocketAddr, state: ConnState, now: Instant) -> Self {
        Self {
            stream,
            peer_ip: PeerIp::from_ip(peer.ip()),
            state,
            filled: 0,
            phase: ConnPhase::ReadingHead,
            last_activity: now,
            phase_started: now,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
            interest: 0,
        }
    }

    #[inline]
    pub(crate) fn want_read(&self) -> bool {
        matches!(self.phase, ConnPhase::ReadingHead | ConnPhase::ReadingFixedBody { .. } | ConnPhase::ReadingBody { .. })
    }

    #[inline]
    pub(crate) fn want_write(&self) -> bool {
        match self.phase {
            ConnPhase::SendingContinue { .. } | ConnPhase::Writing { .. } | ConnPhase::ClosingError { .. } => true,
            ConnPhase::Dripping { write_pos, head_flushed, plan, .. } => {
                if !head_flushed && !plan.initial_delay.is_zero() {
                    false
                } else {
                    write_pos < self.state.resp_buf.len()
                }
            }
            ConnPhase::ReadingHead | ConnPhase::ReadingFixedBody { .. } | ConnPhase::ReadingBody { .. } | ConnPhase::Delayed { .. } => false,
        }
    }

    #[inline]
    fn is_dripping(&self) -> bool {
        matches!(self.phase, ConnPhase::Dripping { .. })
    }

    #[inline]
    fn next_deadline(&self) -> Option<Instant> {
        match self.phase {
            ConnPhase::Delayed { ready_at, .. } => Some(ready_at),
            ConnPhase::Dripping { next_at, write_pos, head_flushed, final_sent, plan, .. } => {
                if (!head_flushed && !plan.initial_delay.is_zero()) || (write_pos >= self.state.resp_buf.len() && !final_sent) {
                    Some(next_at)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[inline]
    fn is_timed_out(&self, now: Instant) -> bool {
        let idle = now.duration_since(self.last_activity);
        match self.phase {
            ConnPhase::ReadingHead => {
                if self.filled > 0 && now.duration_since(self.phase_started) > HEADER_TIMEOUT {
                    return true;
                }
                idle > READ_TIMEOUT
            }
            ConnPhase::ReadingFixedBody { .. } | ConnPhase::ReadingBody { .. } => idle > READ_TIMEOUT || now.duration_since(self.phase_started) > BODY_TOTAL_TIMEOUT,
            ConnPhase::Delayed { .. } => false,
            ConnPhase::Dripping { .. } => self.want_write() && idle > READ_TIMEOUT,
            ConnPhase::SendingContinue { .. } | ConnPhase::Writing { .. } | ConnPhase::ClosingError { .. } => idle > READ_TIMEOUT,
        }
    }

    fn enter_error(&mut self, status: u16, reason: &str) {
        build_error_response(&mut self.state, status, reason);
        self.phase = ConnPhase::ClosingError { write_pos: 0 };
    }

    fn enter_body_err(&mut self, err: SecureBodyError) {
        match err {
            SecureBodyError::BodyTooLarge => self.enter_error(413, "Payload Too Large"),
            _ => self.enter_error(400, "Bad Request"),
        }
    }

    fn finish_request(&mut self, keep_alive: bool, total_consumed: usize, now: Instant) -> bool {
        if total_consumed < self.filled {
            self.state.read_buf.copy_within(total_consumed..self.filled, 0);
            self.filled -= total_consumed;
        } else {
            self.filled = 0;
        }
        self.state.resp_buf.clear();
        self.state.json_buf.clear();
        self.state.comp_buf.clear();
        self.state.inline_body = None;
        self.state.resp_body = RespBody::Inline;
        self.state.shrink_for_idle(if keep_alive { self.filled } else { 0 });
        if keep_alive {
            self.phase = ConnPhase::ReadingHead;
            self.phase_started = now;
            true
        } else {
            false
        }
    }

    fn dispatch_ready(&mut self, outcome: &SecureOutcome, head_len: usize, body_wire_len: usize, keep_alive: bool, now: Instant, allow_drip: bool) {
        let total_consumed = head_len + body_wire_len;
        match handlers::dispatch(&mut self.state, outcome, self.peer_ip.as_str(), keep_alive) {
            DispatchAction::Respond { keep_alive: ka } => {
                self.phase = ConnPhase::Writing { write_pos: 0, keep_alive: ka, total_consumed };
            }
            DispatchAction::DelayedRespond { ready_at, keep_alive: ka } => {
                self.phase = ConnPhase::Delayed { ready_at, keep_alive: ka, total_consumed };
            }
            DispatchAction::Drip(plan) => {
                if !allow_drip {
                    self.enter_error(503, "Service Unavailable");
                    return;
                }
                if plan.initial_delay.is_zero() {
                    self.phase = ConnPhase::Dripping { next_at: now, plan, write_pos: 0, head_flushed: false, final_sent: false, total_consumed };
                } else {
                    self.phase = ConnPhase::Dripping { next_at: now + plan.initial_delay, plan, write_pos: 0, head_flushed: false, final_sent: false, total_consumed };
                }
            }
        }
    }

    /// Drives the connection state machine forward without blocking.
    fn drive(&mut self, now: Instant, allow_drip: bool) -> DriveStatus {
        loop {
            let phase = std::mem::replace(&mut self.phase, ConnPhase::ReadingHead);
            match phase {
                ConnPhase::ReadingHead => {
                    if self.filled > 0 {
                        match parse_request_head_httpbin(&self.state.read_buf[..self.filled], &mut self.state.req) {
                            Ok(SecureStatus::Complete(outcome)) => {
                                let head_len = outcome.consumed;
                                if outcome.version == 0 && outcome.is_chunked {
                                    self.enter_error(400, "Bad Request");
                                    continue;
                                }
                                let keep_alive = outcome.should_keep_alive();
                                if outcome.content_length.is_some_and(|cl| cl > MAX_BODY_BYTES) {
                                    self.enter_error(413, "Payload Too Large");
                                    continue;
                                }
                                if outcome.is_chunked
                                    && let Err(err) = SecureBodyDecoder::from_secure_outcome(&outcome, BODY_CFG)
                                {
                                    self.enter_body_err(err);
                                    continue;
                                }
                                if outcome.version >= 1 && outcome.has_expect_100_continue() {
                                    self.phase = ConnPhase::SendingContinue { offset: 0, outcome, head_len, keep_alive };
                                    continue;
                                }
                                self.start_body_or_dispatch(outcome, head_len, keep_alive, now, allow_drip);
                                continue;
                            }
                            Ok(SecureStatus::Partial) => {}
                            Err(e) => {
                                let (status, reason) = map_secure_error(e);
                                self.enter_error(status, reason);
                                continue;
                            }
                        }
                    }
                    if self.filled == self.state.read_buf.len() {
                        if self.state.read_buf.len() >= 65_536 {
                            self.enter_error(431, "Request Header Fields Too Large");
                            continue;
                        }
                        let new_len = (self.state.read_buf.len() * 2).min(65_536);
                        self.state.read_buf.resize(new_len, 0);
                    }
                    match self.stream.read(&mut self.state.read_buf[self.filled..]) {
                        Ok(0) => return DriveStatus::Close,
                        Ok(n) => {
                            if self.filled == 0 {
                                self.phase_started = now;
                            }
                            self.filled += n;
                            self.last_activity = now;
                            continue;
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            self.phase = ConnPhase::ReadingHead;
                            return DriveStatus::WaitIo;
                        }
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => return DriveStatus::Close,
                    }
                }
                ConnPhase::SendingContinue { mut offset, outcome, head_len, keep_alive } => match write_all_nb(&mut self.stream, CONTINUE_100_BYTES, &mut offset, &mut self.last_activity, now) {
                    NonBlockWrite::Done => self.start_body_or_dispatch(outcome, head_len, keep_alive, now, allow_drip),
                    NonBlockWrite::WouldBlock => {
                        self.phase = ConnPhase::SendingContinue { offset, outcome, head_len, keep_alive };
                        return DriveStatus::WaitIo;
                    }
                    NonBlockWrite::Close => return DriveStatus::Close,
                },
                ConnPhase::ReadingFixedBody { outcome, head_len, cl, mut got, keep_alive } => {
                    let mut closed = false;
                    while got < cl {
                        let chunk_cap = if got == 0 { INITIAL_BODY_CAP } else { BODY_READ_CHUNK };
                        let want = (cl - got).min(chunk_cap);
                        grow_body_buf_incremental(&mut self.state.body_buf, want, cl);
                        match read_into_vec_spare(&mut self.stream, &mut self.state.body_buf, want) {
                            Ok(0) => {
                                closed = true;
                                break;
                            }
                            Ok(n) => {
                                got += n;
                                self.last_activity = now;
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                self.phase = ConnPhase::ReadingFixedBody { outcome, head_len, cl, got, keep_alive };
                                return DriveStatus::WaitIo;
                            }
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return DriveStatus::Close,
                        }
                    }
                    if closed {
                        self.enter_error(400, "Bad Request");
                        continue;
                    }
                    // All body bytes were read directly into `body_buf`; `read_buf` holds only `head_len`.
                    self.dispatch_ready(&outcome, head_len, 0, keep_alive, now, allow_drip);
                    continue;
                }
                ConnPhase::ReadingBody { mut decoder, outcome, head_len, mut pos, keep_alive } => {
                    let mut done_wire: Option<usize> = None;
                    let mut body_err: Option<SecureBodyError> = None;
                    loop {
                        match decoder.step(&self.state.read_buf[pos..self.filled]) {
                            Ok(Step::Data { data, consumed }) => {
                                self.state.body_buf.extend_from_slice(data);
                                pos += consumed;
                                continue;
                            }
                            Ok(Step::End { consumed, .. }) => {
                                pos += consumed;
                                done_wire = Some(pos - head_len);
                                break;
                            }
                            Ok(Step::Incomplete { consumed }) => {
                                pos += consumed;
                                break;
                            }
                            Err(e) => {
                                body_err = Some(e);
                                break;
                            }
                        }
                    }
                    if let Some(err) = body_err {
                        self.enter_body_err(err);
                        continue;
                    }
                    if let Some(wire_len) = done_wire {
                        self.dispatch_ready(&outcome, head_len, wire_len, keep_alive, now, allow_drip);
                        continue;
                    }
                    // Need more bytes from socket while keeping [0..head_len] intact so RequestN spans stay valid.
                    if self.filled == self.state.read_buf.len() {
                        let unparsed = self.filled - pos;
                        if pos > head_len && unparsed < self.state.read_buf.len() - head_len {
                            self.state.read_buf.copy_within(pos..self.filled, head_len);
                            pos = head_len;
                            self.filled = head_len + unparsed;
                        } else {
                            let max_len = head_len + MAX_CHUNK_META_BYTES;
                            if self.state.read_buf.len() >= max_len {
                                self.enter_error(400, "Bad Request");
                                continue;
                            }
                            let new_len = (self.state.read_buf.len() * 2).min(max_len);
                            self.state.read_buf.resize(new_len, 0);
                        }
                    }
                    match self.stream.read(&mut self.state.read_buf[self.filled..]) {
                        Ok(0) => {
                            self.enter_error(400, "Bad Request");
                            continue;
                        }
                        Ok(n) => {
                            self.filled += n;
                            self.last_activity = now;
                            self.phase = ConnPhase::ReadingBody { decoder, outcome, head_len, pos, keep_alive };
                            continue;
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            self.phase = ConnPhase::ReadingBody { decoder, outcome, head_len, pos, keep_alive };
                            return DriveStatus::WaitIo;
                        }
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => {
                            self.phase = ConnPhase::ReadingBody { decoder, outcome, head_len, pos, keep_alive };
                            continue;
                        }
                        Err(_) => return DriveStatus::Close,
                    }
                }
                ConnPhase::Delayed { ready_at, keep_alive, total_consumed } => {
                    self.last_activity = now;
                    if now >= ready_at {
                        self.phase = ConnPhase::Writing { write_pos: 0, keep_alive, total_consumed };
                        continue;
                    }
                    self.phase = ConnPhase::Delayed { ready_at, keep_alive, total_consumed };
                    return DriveStatus::WaitIo;
                }
                ConnPhase::Dripping { mut next_at, mut plan, mut write_pos, mut head_flushed, mut final_sent, total_consumed } => {
                    // If initial delay hasn't expired yet before sending headers, wait on timer
                    // without arming EPOLLOUT (zero CPU spin).
                    if !head_flushed && !plan.initial_delay.is_zero() {
                        self.last_activity = now;
                        if now < next_at {
                            self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                            return DriveStatus::WaitIo;
                        }
                        plan.initial_delay = Duration::ZERO;
                    }
                    // Flush whatever is currently in resp_buf first.
                    match write_all_nb(&mut self.stream, &self.state.resp_buf, &mut write_pos, &mut self.last_activity, now) {
                        NonBlockWrite::Done => {}
                        NonBlockWrite::WouldBlock => {
                            self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                            return DriveStatus::WaitIo;
                        }
                        NonBlockWrite::Close => return DriveStatus::Close,
                    }
                    if !head_flushed {
                        head_flushed = true;
                        self.state.resp_buf.clear();
                        write_pos = 0;
                        next_at = now;
                    }
                    if final_sent {
                        if !self.finish_request(plan.keep_alive, total_consumed, now) {
                            return DriveStatus::Close;
                        }
                        continue;
                    }
                    if plan.remaining == 0 {
                        if plan.chunked {
                            self.state.resp_buf.clear();
                            self.state.resp_buf.extend_from_slice(b"0\r\n\r\n");
                            write_pos = 0;
                            final_sent = true;
                            self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                            continue;
                        }
                        if !self.finish_request(plan.keep_alive, total_consumed, now) {
                            return DriveStatus::Close;
                        }
                        continue;
                    }
                    if now < next_at {
                        self.last_activity = now;
                        self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                        return DriveStatus::WaitIo;
                    }
                    // Coalesce bytes already due by `now` (up to MAX_DRIP_COALESCE_BYTES) so sub-millisecond
                    // pauses never busy-spin 1-byte write syscalls.
                    let pause_ns = plan.pause.as_nanos();
                    let due = match now.duration_since(next_at).as_nanos().checked_div(pause_ns) {
                        Some(q) => {
                            let extra = q.min(MAX_DRIP_COALESCE_BYTES as u128) as usize;
                            (1 + extra).min(plan.remaining).min(MAX_DRIP_COALESCE_BYTES)
                        }
                        None => plan.remaining.min(MAX_DRIP_COALESCE_BYTES),
                    };
                    self.state.resp_buf.clear();
                    write_pos = 0;
                    if plan.chunked {
                        if due == 1 {
                            self.state.resp_buf.extend_from_slice(b"1\r\n*\r\n");
                        } else {
                            let _ = write!(self.state.resp_buf, "{due:x}\r\n");
                            let base = self.state.resp_buf.len();
                            self.state.resp_buf.resize(base + due, b'*');
                            self.state.resp_buf.extend_from_slice(b"\r\n");
                        }
                    } else {
                        self.state.resp_buf.resize(due, b'*');
                    }
                    plan.remaining -= due;
                    if plan.remaining > 0 {
                        let step = plan.pause.saturating_mul(due as u32);
                        let scheduled = next_at + step;
                        next_at = if scheduled <= now { now + plan.pause } else { scheduled };
                    } else {
                        next_at = now;
                    }
                    self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                    continue;
                }
                ConnPhase::Writing { mut write_pos, keep_alive, total_consumed } => {
                    let head_len = self.state.resp_buf.len();
                    let body_len = self.state.resp_body_slice().len();
                    let total_len = head_len + body_len;
                    while write_pos < total_len {
                        let res = if body_len == 0 {
                            self.stream.write(&self.state.resp_buf[write_pos..])
                        } else if write_pos < head_len {
                            let body = self.state.resp_body_slice();
                            let bufs = [IoSlice::new(&self.state.resp_buf[write_pos..]), IoSlice::new(body)];
                            self.stream.write_vectored(&bufs)
                        } else {
                            let body = self.state.resp_body_slice();
                            self.stream.write(&body[write_pos - head_len..])
                        };
                        match res {
                            Ok(0) => return DriveStatus::Close,
                            Ok(n) => {
                                write_pos += n;
                                self.last_activity = now;
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                self.phase = ConnPhase::Writing { write_pos, keep_alive, total_consumed };
                                return DriveStatus::WaitIo;
                            }
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return DriveStatus::Close,
                        }
                    }
                    if !self.finish_request(keep_alive, total_consumed, now) {
                        return DriveStatus::Close;
                    }
                    if self.filled > 0 {
                        // Pipelined request bytes already buffered: process immediately.
                        continue;
                    }
                    return DriveStatus::WaitIo;
                }
                ConnPhase::ClosingError { mut write_pos } => {
                    if let NonBlockWrite::WouldBlock = write_all_nb(&mut self.stream, &self.state.resp_buf, &mut write_pos, &mut self.last_activity, now) {
                        self.phase = ConnPhase::ClosingError { write_pos };
                        return DriveStatus::WaitIo;
                    }
                    return DriveStatus::Close;
                }
            }
        }
    }

    fn start_body_or_dispatch(&mut self, outcome: SecureOutcome, head_len: usize, keep_alive: bool, now: Instant, allow_drip: bool) {
        self.state.body_buf.clear();
        self.state.inline_body = None;
        if outcome.content_length.is_none() && !outcome.is_chunked {
            self.dispatch_ready(&outcome, head_len, 0, keep_alive, now, allow_drip);
            return;
        }
        // Fast path for Content-Length bodies: never eagerly allocate `cl` bytes before body bytes
        // arrive; borrow directly from `read_buf` when already received, or read directly into `body_buf`.
        if !outcome.is_chunked
            && let Some(cl_u64) = outcome.content_length
        {
            if cl_u64 == 0 {
                self.dispatch_ready(&outcome, head_len, 0, keep_alive, now, allow_drip);
                return;
            }
            if cl_u64 > MAX_BODY_BYTES {
                self.enter_error(413, "Payload Too Large");
                return;
            }
            let cl = cl_u64 as usize;
            let avail = self.filled - head_len;
            if avail >= cl {
                self.state.inline_body = Some((head_len, head_len + cl));
                self.dispatch_ready(&outcome, head_len, cl, keep_alive, now, allow_drip);
                return;
            }
            if avail > 0 {
                let pre_target = cl.min(BODY_READ_CHUNK).max(avail);
                grow_body_buf_incremental(&mut self.state.body_buf, pre_target, cl);
                self.state.body_buf.extend_from_slice(&self.state.read_buf[head_len..self.filled]);
                self.filled = head_len;
            }
            self.phase_started = now;
            self.phase = ConnPhase::ReadingFixedBody { outcome, head_len, cl, got: avail, keep_alive };
            return;
        }
        let decoder = match SecureBodyDecoder::from_secure_outcome(&outcome, BODY_CFG) {
            Ok(d) => d,
            Err(err) => {
                self.enter_body_err(err);
                return;
            }
        };
        if let Some(cl) = outcome.content_length {
            let cap = (cl as usize).min(INITIAL_BODY_CAP);
            self.state.body_buf.reserve(cap);
        }
        self.phase_started = now;
        self.phase = ConnPhase::ReadingBody { decoder, outcome, head_len, pos: head_len, keep_alive };
    }
}

/// Reads up to `max_bytes` from `stream` directly into `buf`'s uninitialized spare capacity
/// without zero-filling or double-copying.
#[cfg(unix)]
#[inline]
fn read_into_vec_spare(stream: &mut TcpStream, buf: &mut Vec<u8>, max_bytes: usize) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    }
    let spare = buf.spare_capacity_mut();
    let count = max_bytes.min(spare.len());
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: `stream.as_raw_fd()` is a valid open socket fd; `spare.as_mut_ptr()` points to
    // `count <= spare.len()` writable bytes within `buf`'s allocation; `read(2)` writes at most
    // `n <= count` initialized bytes into `spare[..n]`.
    let rc = unsafe { read(stream.as_raw_fd(), spare.as_mut_ptr().cast(), count) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        let n = rc as usize;
        // SAFETY: `read(2)` succeeded and initialized `n <= count <= spare.len()` bytes starting at `buf.len()`.
        unsafe { buf.set_len(buf.len() + n) };
        Ok(n)
    }
}

#[cfg(not(unix))]
#[inline]
fn read_into_vec_spare(stream: &mut TcpStream, buf: &mut Vec<u8>, max_bytes: usize) -> std::io::Result<usize> {
    let old_len = buf.len();
    let count = max_bytes.min(buf.capacity().saturating_sub(old_len));
    if count == 0 {
        return Ok(0);
    }
    buf.resize(old_len + count, 0);
    match stream.read(&mut buf[old_len..old_len + count]) {
        Ok(n) => {
            buf.truncate(old_len + n);
            Ok(n)
        }
        Err(e) => {
            buf.truncate(old_len);
            Err(e)
        }
    }
}

/// Parses an HTTP/1.x request head with `parse_request_secure`, falling back ONLY when
/// `SecureError::MalformedRequestTarget` is caused solely by invalid `%`-escapes inside the
/// query string after `?` (e.g. `?status=%ZZ` or `?status=500%` required by `test_httpbin.py`).
/// Sanitization replaces each invalid `%` in the query with a single ASCII `_` byte on a
/// temporary copy so all `parse_request_secure` security checks still run and all `RequestN`
/// spans retain exact byte offsets into `raw`.
#[inline]
fn parse_request_head_httpbin(raw: &[u8], req: &mut RequestN<64>) -> Result<SecureStatus, SecureError> {
    match parse_request_secure(raw, req, &SECURE_CFG) {
        Err(SecureError::MalformedRequestTarget) => parse_request_query_percent_fallback(raw, req),
        other => other,
    }
}

#[cold]
#[inline(never)]
fn parse_request_query_percent_fallback(raw: &[u8], req: &mut RequestN<64>) -> Result<SecureStatus, SecureError> {
    let Some(line_end) = raw.windows(2).position(|w| w == b"\r\n") else {
        return Err(SecureError::MalformedRequestTarget);
    };
    let line = &raw[..line_end];
    let Some(sp1) = line.iter().position(|&b| b == b' ') else {
        return Err(SecureError::MalformedRequestTarget);
    };
    let after_sp1 = &line[sp1 + 1..];
    let Some(sp2_rel) = after_sp1.iter().position(|&b| b == b' ') else {
        return Err(SecureError::MalformedRequestTarget);
    };
    let target_start = sp1 + 1;
    let target_end = target_start + sp2_rel;
    let target = &raw[target_start..target_end];
    let Some(q_rel) = target.iter().position(|&b| b == b'?') else {
        return Err(SecureError::MalformedRequestTarget);
    };
    let query_start = target_start + q_rel + 1;
    let query = &raw[query_start..target_end];
    if !query.contains(&b'%') {
        return Err(SecureError::MalformedRequestTarget);
    }
    let Some(head_rel) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(SecureStatus::Partial);
    };
    let head_end = head_rel + 4;
    let mut sanitized = raw[..head_end].to_vec();
    let mut changed = false;
    let mut i = query_start;
    while i < target_end {
        if sanitized[i] == b'%' {
            let valid_hex = i + 2 < target_end && sanitized[i + 1].is_ascii_hexdigit() && sanitized[i + 2].is_ascii_hexdigit();
            if !valid_hex {
                sanitized[i] = b'_';
                changed = true;
            }
        }
        i += 1;
    }
    if !changed {
        return Err(SecureError::MalformedRequestTarget);
    }
    parse_request_secure(&sanitized, req, &SECURE_CFG)
}

/// Incrementally grows `body_buf` to hold `additional` newly-arrived bytes without ever
/// pre-allocating an unreceived `Content-Length` payload.
#[inline]
fn grow_body_buf_incremental(body_buf: &mut Vec<u8>, additional: usize, max_len: usize) {
    let needed = body_buf.len().saturating_add(additional);
    if needed <= body_buf.capacity() {
        return;
    }
    let target = needed.next_power_of_two().max(INITIAL_BODY_CAP).min(max_len).max(needed);
    if body_buf.capacity() <= MAX_IDLE_BUF_CAP && target > MAX_IDLE_BUF_CAP && target <= MAX_POOLED_BUF_CAP {
        let mut pooled = take_large_buf(target);
        pooled.extend_from_slice(body_buf);
        let old = std::mem::replace(body_buf, pooled);
        return_large_buf(old);
    } else {
        body_buf.reserve(target - body_buf.len());
    }
}

fn map_secure_error(err: SecureError) -> (u16, &'static str) {
    match err {
        SecureError::TooLarge => (431, "Request Header Fields Too Large"),
        SecureError::TargetTooLarge => (414, "URI Too Long"),
        SecureError::ContentLengthTooLarge => (413, "Payload Too Large"),
        _ => (400, "Bad Request"),
    }
}

fn build_error_response(state: &mut ConnState, status: u16, reason: &str) {
    let date = cached_http_date();
    state.resp_buf.clear();
    state.resp_body = RespBody::Inline;
    let _ = write!(
        state.resp_buf,
        "HTTP/1.1 {status} {reason}\r\nDate: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        std::str::from_utf8(&date).unwrap_or("Thu, 01 Jan 1970 00:00:00 GMT"),
        reason.len()
    );
}

/// O(1) indexed generational slab keyed by packed `u64` tokens stored in `epoll_event.data`.
/// Token encoding: `(generation << 32) | (slot_index + 1)`, reserving `0` for `LISTENER_TOKEN`.
struct ConnSlab<T> {
    slots: Vec<SlabSlot<T>>,
    free: Vec<u32>,
    active: usize,
}

struct SlabSlot<T> {
    generation: u32,
    item: Option<T>,
}

impl<T> ConnSlab<T> {
    fn with_capacity(cap: usize) -> Self {
        Self { slots: Vec::with_capacity(cap), free: Vec::with_capacity(cap), active: 0 }
    }

    #[inline]
    fn len(&self) -> usize {
        self.active
    }

    #[inline]
    fn encode(idx: usize, generation: u32) -> u64 {
        (u64::from(generation) << 32) | ((idx as u64) + 1)
    }

    #[inline]
    fn decode(token: u64) -> Option<(usize, u32)> {
        let low = (token & 0xffff_ffff) as u32;
        if low == 0 {
            return None;
        }
        Some(((low - 1) as usize, (token >> 32) as u32))
    }

    #[inline]
    fn insert(&mut self, item: T) -> u64 {
        self.active += 1;
        if let Some(idx_u32) = self.free.pop() {
            let idx = idx_u32 as usize;
            let slot = &mut self.slots[idx];
            slot.item = Some(item);
            Self::encode(idx, slot.generation)
        } else {
            let idx = self.slots.len();
            self.slots.push(SlabSlot { generation: 0, item: Some(item) });
            Self::encode(idx, 0)
        }
    }

    #[inline]
    fn get(&self, token: u64) -> Option<&T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get(idx)?;
        if slot.generation == generation {
            slot.item.as_ref()
        } else {
            None
        }
    }

    #[inline]
    fn get_mut(&mut self, token: u64) -> Option<&mut T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation == generation {
            slot.item.as_mut()
        } else {
            None
        }
    }

    #[inline]
    fn remove(&mut self, token: u64) -> Option<T> {
        let (idx, generation) = Self::decode(token)?;
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != generation {
            return None;
        }
        let item = slot.item.take()?;
        slot.generation = slot.generation.wrapping_add(1);
        self.free.push(idx as u32);
        self.active -= 1;
        Some(item)
    }
}

#[cfg(target_os = "linux")]
mod epoll_sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::{FromRawFd, RawFd};

    pub const EPOLL_CLOEXEC: i32 = 0x80000;
    pub const EPOLL_CTL_ADD: i32 = 1;
    pub const EPOLL_CTL_DEL: i32 = 2;
    pub const EPOLL_CTL_MOD: i32 = 3;

    pub const EPOLLIN: u32 = 0x001;
    pub const EPOLLOUT: u32 = 0x004;
    pub const EPOLLERR: u32 = 0x008;
    pub const EPOLLHUP: u32 = 0x010;
    pub const EPOLLRDHUP: u32 = 0x2000;

    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    const SOCK_STREAM: i32 = 1;
    const SOCK_CLOEXEC: i32 = 0x80000;
    const SOL_SOCKET: i32 = 1;
    const SO_REUSEADDR: i32 = 2;
    const SO_REUSEPORT: i32 = 15;
    const LISTEN_BACKLOG: i32 = 1024;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy)]
    pub struct EpollEvent {
        pub events: u32,
        pub data: u64,
    }

    unsafe extern "C" {
        fn epoll_create1(flags: i32) -> i32;
        fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
        fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const std::ffi::c_void, optlen: u32) -> i32;
        fn bind(fd: i32, addr: *const std::ffi::c_void, addrlen: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    /// Binds a TCP listener with `SO_REUSEADDR` and `SO_REUSEPORT` for multi-worker epoll scaling.
    pub fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<TcpListener> {
        let domain = match addr {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        };
        // SAFETY: `socket` takes integer constants (`AF_INET`/`AF_INET6`, `SOCK_STREAM | SOCK_CLOEXEC`, 0)
        // with no pointer arguments; a non-negative return value is a newly created owned socket fd.
        let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let one: i32 = 1;
        for opt in [SO_REUSEADDR, SO_REUSEPORT] {
            // SAFETY: `fd` is a valid open socket fd; `&one` points to an initialized `i32` of size 4
            // valid for the duration of the `setsockopt` call.
            let rc = unsafe { setsockopt(fd, SOL_SOCKET, opt, (&raw const one).cast(), std::mem::size_of::<i32>() as u32) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
                let _ = unsafe { close(fd) };
                return Err(err);
            }
        }
        let bind_rc = match addr {
            SocketAddr::V4(v4) => {
                let sa = SockAddrIn { sin_family: AF_INET as u16, sin_port: v4.port().to_be(), sin_addr: u32::from_ne_bytes(v4.ip().octets()), sin_zero: [0u8; 8] };
                // SAFETY: `fd` is a valid open IPv4 socket fd; `&sa` is an initialized `sockaddr_in`
                // with exact byte size `size_of::<SockAddrIn>()` valid for the duration of `bind`.
                unsafe { bind(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn>() as u32) }
            }
            SocketAddr::V6(v6) => {
                let sa = SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo().to_be(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() };
                // SAFETY: `fd` is a valid open IPv6 socket fd; `&sa` is an initialized `sockaddr_in6`
                // with exact byte size `size_of::<SockAddrIn6>()` valid for the duration of `bind`.
                unsafe { bind(fd, (&raw const sa).cast(), std::mem::size_of::<SockAddrIn6>() as u32) }
            }
        };
        if bind_rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
            let _ = unsafe { close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is a valid bound TCP socket fd; `listen` takes only integer arguments.
        let listen_rc = unsafe { listen(fd, LISTEN_BACKLOG) };
        if listen_rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `fd` is uniquely owned here and not yet transferred to `TcpListener`; close once on error.
            let _ = unsafe { close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is a valid, bound, listening TCP socket fd uniquely owned by this function;
        // ownership is transferred exactly once to `TcpListener`.
        Ok(unsafe { TcpListener::from_raw_fd(fd) })
    }

    pub struct Epoll {
        fd: RawFd,
    }

    impl Epoll {
        pub fn new() -> io::Result<Self> {
            // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` is a Linux syscall taking only an integer
            // flags bitmask with no pointer arguments; a non-negative return value is a newly
            // allocated, uniquely owned epoll fd that `Epoll::drop` will close.
            let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self { fd })
            }
        }

        pub fn add(&self, target: RawFd, events: u32, token: u64) -> io::Result<()> {
            let mut ev = EpollEvent { events, data: token };
            // SAFETY: `self.fd` is a valid owned epoll fd; `&mut ev` points to a fully
            // initialized, ABI-compatible `EpollEvent` (matching Linux `struct epoll_event`)
            // valid for the duration of `epoll_ctl(EPOLL_CTL_ADD)`, and the kernel validates `target`.
            let rc = unsafe { epoll_ctl(self.fd, EPOLL_CTL_ADD, target, &mut ev) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn modify(&self, target: RawFd, events: u32, token: u64) -> io::Result<()> {
            let mut ev = EpollEvent { events, data: token };
            // SAFETY: `self.fd` is a valid owned epoll fd; `&mut ev` points to a fully
            // initialized, ABI-compatible `EpollEvent` (matching Linux `struct epoll_event`)
            // valid for the duration of `epoll_ctl(EPOLL_CTL_MOD)`, and the kernel validates `target`.
            let rc = unsafe { epoll_ctl(self.fd, EPOLL_CTL_MOD, target, &mut ev) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn del(&self, target: RawFd) {
            // SAFETY: `self.fd` is a valid owned epoll fd; Linux 2.6.9+ ignores the `event`
            // pointer for `EPOLL_CTL_DEL`, so passing a null pointer is valid, and the kernel
            // validates `target`.
            let _ = unsafe { epoll_ctl(self.fd, EPOLL_CTL_DEL, target, std::ptr::null_mut()) };
        }

        pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
            // SAFETY: `self.fd` is a valid owned epoll fd; `events` is a uniquely borrowed,
            // initialized `&mut [EpollEvent]` slice so `events.as_mut_ptr()` is non-null and
            // writable for `events.len()` entries (callers pass a bounded 256-element buffer
            // within `i32::MAX`), and `epoll_wait` writes at most `maxevents` initialized items.
            let rc = unsafe { epoll_wait(self.fd, events.as_mut_ptr(), events.len() as i32, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    Ok(0)
                } else {
                    Err(err)
                }
            } else {
                Ok(rc as usize)
            }
        }
    }

    impl Drop for Epoll {
        fn drop(&mut self) {
            // SAFETY: `self.fd` is a valid epoll fd uniquely owned by `self` (created by
            // `epoll_create1` in `Epoll::new`) and is closed exactly once here during `Drop`.
            let _ = unsafe { close(self.fd) };
        }
    }
}

pub(crate) trait EventReactor {
    fn on_add(&mut self, conn: &mut Connection, token: u64) -> bool;
    fn on_update(&mut self, conn: &mut Connection, token: u64) -> bool;
    fn on_remove(&mut self, conn: &Connection);
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
struct NoopReactor;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
impl EventReactor for NoopReactor {
    #[inline]
    fn on_add(&mut self, _conn: &mut Connection, _token: u64) -> bool {
        true
    }

    #[inline]
    fn on_update(&mut self, _conn: &mut Connection, _token: u64) -> bool {
        true
    }

    #[inline]
    fn on_remove(&mut self, _conn: &Connection) {}
}

#[derive(Clone, Copy)]
pub(crate) enum DriveReason {
    #[cfg(unix)]
    Io { err: bool, hup: bool },
    #[cfg(unix)]
    Timer(Instant),
    #[cfg(not(unix))]
    Poll,
}

pub(crate) struct EventLoopState {
    pool: ConnStatePool,
    conns: ConnSlab<Connection>,
    timer_heap: BinaryHeap<Reverse<(Instant, u64)>>,
    active_drips: usize,
    #[cfg(unix)]
    last_sweep: Instant,
    #[cfg(unix)]
    expired_conns: Vec<u64>,
}

impl EventLoopState {
    fn new() -> Self {
        Self {
            pool: ConnStatePool::default(),
            conns: ConnSlab::with_capacity(64),
            timer_heap: BinaryHeap::with_capacity(32),
            active_drips: 0,
            #[cfg(unix)]
            last_sweep: Instant::now(),
            #[cfg(unix)]
            expired_conns: Vec::with_capacity(16),
        }
    }

    /// O(1) amortized next-deadline lookup via min-heap (zero scan when no timers are active).
    #[cfg(unix)]
    #[inline]
    fn next_timeout_ms(&mut self, now: Instant, max_wait_ms: i32) -> i32 {
        let mut timeout_ms = max_wait_ms;
        while let Some(&Reverse((dl, tok))) = self.timer_heap.peek() {
            let valid = self.conns.get(tok).is_some_and(|c| c.next_deadline() == Some(dl));
            if !valid {
                self.timer_heap.pop();
                continue;
            }
            if dl <= now {
                timeout_ms = 0;
            } else {
                let rem_ms = dl.duration_since(now).as_millis().min(max_wait_ms as u128) as i32;
                timeout_ms = timeout_ms.min(rem_ms.max(1));
            }
            break;
        }
        timeout_ms
    }

    #[inline]
    fn remove_conn<R: EventReactor>(&mut self, token: u64, reactor: &mut R) -> bool {
        if let Some(conn) = self.conns.remove(token) {
            if conn.is_dripping() {
                self.active_drips = self.active_drips.saturating_sub(1);
            }
            reactor.on_remove(&conn);
            self.pool.release(conn.state);
            true
        } else {
            false
        }
    }

    #[inline]
    fn accept_ready<R: EventReactor>(&mut self, listener: &TcpListener, now: Instant, reactor: &mut R, drive_immediately: bool) -> bool {
        let mut accepted = false;
        loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    accepted = true;
                    let _ = stream.set_nonblocking(true);
                    if self.conns.len() >= MAX_CONNS_PER_WORKER {
                        let _ = stream.write(SERVICE_UNAVAILABLE_503);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let mut conn = Connection::new(stream, peer, self.pool.acquire(), now);
                    if drive_immediately && conn.drive(now, self.active_drips < MAX_CONCURRENT_DRIPS) == DriveStatus::Close {
                        self.pool.release(conn.state);
                        continue;
                    }
                    let is_drip = conn.is_dripping();
                    let dl = conn.next_deadline();
                    let tok = self.conns.insert(conn);
                    let added = self.conns.get_mut(tok).is_some_and(|c| reactor.on_add(c, tok));
                    if added {
                        if is_drip {
                            self.active_drips += 1;
                        }
                        if let Some(deadline) = dl {
                            self.timer_heap.push(Reverse((deadline, tok)));
                        }
                    } else if let Some(conn) = self.conns.remove(tok) {
                        self.pool.release(conn.state);
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        accepted
    }

    #[inline]
    fn drive_token<R: EventReactor>(&mut self, token: u64, now: Instant, reason: DriveReason, reactor: &mut R) -> bool {
        let mut remove = false;
        if let Some(conn) = self.conns.get_mut(token) {
            let (err, hup, check_timeout, expected_deadline) = match reason {
                #[cfg(unix)]
                DriveReason::Io { err, hup } => (err, hup, false, None),
                #[cfg(unix)]
                DriveReason::Timer(dl) => (false, false, false, Some(dl)),
                #[cfg(not(unix))]
                DriveReason::Poll => (false, false, true, None),
            };
            if let Some(dl) = expected_deadline
                && conn.next_deadline() != Some(dl)
            {
                return false;
            }
            let was_drip = conn.is_dripping();
            let prev_dl = if expected_deadline.is_some() { None } else { conn.next_deadline() };
            if err || (hup && !conn.want_read()) || conn.drive(now, self.active_drips < MAX_CONCURRENT_DRIPS) == DriveStatus::Close || (check_timeout && conn.is_timed_out(now)) {
                remove = true;
            } else {
                let is_drip = conn.is_dripping();
                if !was_drip && is_drip {
                    self.active_drips += 1;
                } else if was_drip && !is_drip {
                    self.active_drips = self.active_drips.saturating_sub(1);
                }
                if let Some(dl) = conn.next_deadline()
                    && Some(dl) != prev_dl
                {
                    self.timer_heap.push(Reverse((dl, token)));
                }
                if !reactor.on_update(conn, token) {
                    remove = true;
                }
            }
        }
        remove && self.remove_conn(token, reactor)
    }

    /// Drives due timer-scheduled connections (`/delay`, `/drip`) in O(k log T).
    #[cfg(unix)]
    #[inline]
    fn drive_due_timers<R: EventReactor>(&mut self, now: Instant, reactor: &mut R) {
        while let Some(&Reverse((dl, tok))) = self.timer_heap.peek() {
            if dl > now {
                break;
            }
            self.timer_heap.pop();
            self.drive_token(tok, now, DriveReason::Timer(dl), reactor);
        }
    }

    /// Periodically sweeps idle / header-timeout / body-timeout connections.
    #[cfg(unix)]
    #[inline]
    fn sweep_expired<R: EventReactor>(&mut self, now: Instant, reactor: &mut R) {
        if self.conns.len() > 0 && now.duration_since(self.last_sweep) >= Duration::from_millis(250) {
            self.last_sweep = now;
            self.expired_conns.clear();
            for (idx, slot) in self.conns.slots.iter().enumerate() {
                if let Some(ref conn) = slot.item
                    && conn.is_timed_out(now)
                {
                    self.expired_conns.push(ConnSlab::<Connection>::encode(idx, slot.generation));
                }
            }
            for i in 0..self.expired_conns.len() {
                let tok = self.expired_conns[i];
                self.remove_conn(tok, reactor);
            }
            self.expired_conns.clear();
        }
    }
}

#[cfg(target_os = "linux")]
struct EpollReactor {
    epoll: epoll_sys::Epoll,
}

#[cfg(target_os = "linux")]
impl EpollReactor {
    #[inline]
    fn compute_interest(conn: &Connection) -> u32 {
        use epoll_sys::{EPOLLIN, EPOLLOUT, EPOLLRDHUP};
        let mut mask = EPOLLRDHUP;
        if conn.want_read() {
            mask |= EPOLLIN;
        }
        if conn.want_write() {
            mask |= EPOLLOUT;
        }
        mask
    }
}

#[cfg(target_os = "linux")]
impl EventReactor for EpollReactor {
    #[inline]
    fn on_add(&mut self, conn: &mut Connection, token: u64) -> bool {
        use std::os::fd::AsRawFd;
        let interest = Self::compute_interest(conn);
        conn.interest = interest;
        self.epoll.add(conn.stream.as_raw_fd(), interest, token).is_ok()
    }

    #[inline]
    fn on_update(&mut self, conn: &mut Connection, token: u64) -> bool {
        use std::os::fd::AsRawFd;
        let desired = Self::compute_interest(conn);
        if desired == conn.interest {
            return true;
        }
        if self.epoll.modify(conn.stream.as_raw_fd(), desired, token).is_ok() {
            conn.interest = desired;
            true
        } else {
            false
        }
    }

    #[inline]
    fn on_remove(&mut self, conn: &Connection) {
        use std::os::fd::AsRawFd;
        self.epoll.del(conn.stream.as_raw_fd());
    }
}

#[cfg(target_os = "linux")]
fn serve_epoll(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    use epoll_sys::{Epoll, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN};

    const LISTENER_TOKEN: u64 = 0;

    let epoll = Epoll::new()?;
    epoll.add(listener.as_raw_fd(), EPOLLIN, LISTENER_TOKEN)?;
    let mut reactor = EpollReactor { epoll };
    let mut state = EventLoopState::new();
    let mut events = [EpollEvent { events: 0, data: 0 }; 256];
    let _date_guard = EventLoopDateGuard::enter(Instant::now());

    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }

        let max_wait_ms: i32 = if stop.is_some() { 5 } else { 50 };
        let timeout_ms = state.next_timeout_ms(Instant::now(), max_wait_ms);
        let n = reactor.epoll.wait(&mut events, timeout_ms)?;
        let now = Instant::now();
        refresh_cached_date_if_due(now);

        for ev in &events[..n] {
            let token = ev.data;
            if token == LISTENER_TOKEN {
                let _ = state.accept_ready(&listener, now, &mut reactor, true);
                continue;
            }
            let ev_mask = ev.events;
            state.drive_token(token, now, DriveReason::Io { err: (ev_mask & EPOLLERR) != 0, hup: (ev_mask & EPOLLHUP) != 0 }, &mut reactor);
        }

        state.drive_due_timers(now, &mut reactor);
        state.sweep_expired(now, &mut reactor);
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
mod poll_sys {
    use std::io;
    use std::os::fd::RawFd;

    pub const POLLIN: i16 = 0x0001;
    pub const POLLOUT: i16 = 0x0004;
    pub const POLLERR: i16 = 0x0008;
    pub const POLLHUP: i16 = 0x0010;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: RawFd,
        pub events: i16,
        pub revents: i16,
    }

    unsafe extern "C" {
        fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    }

    pub fn wait(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
        // SAFETY: `fds` is a valid, initialized mutable slice of ABI-compatible `PollFd` structs
        // (`struct pollfd`) valid for the duration of the POSIX `poll(2)` syscall.
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len(), timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                Ok(0)
            } else {
                Err(err)
            }
        } else {
            Ok(rc as usize)
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))))]
fn serve_poll_fallback(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    use poll_sys::{PollFd, POLLERR, POLLHUP, POLLIN, POLLOUT};

    let mut reactor = NoopReactor;
    let mut state = EventLoopState::new();
    let mut pollfds: Vec<PollFd> = Vec::with_capacity(65);
    let mut tokens: Vec<u64> = Vec::with_capacity(64);
    let _date_guard = EventLoopDateGuard::enter(Instant::now());

    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let max_wait_ms: i32 = if stop.is_some() { 5 } else { 50 };
        let timeout_ms = state.next_timeout_ms(Instant::now(), max_wait_ms);

        pollfds.clear();
        tokens.clear();
        pollfds.push(PollFd { fd: listener.as_raw_fd(), events: POLLIN, revents: 0 });
        for (idx, slot) in state.conns.slots.iter().enumerate() {
            if let Some(ref conn) = slot.item {
                let mut ev = 0i16;
                if conn.want_read() {
                    ev |= POLLIN;
                }
                if conn.want_write() {
                    ev |= POLLOUT;
                }
                pollfds.push(PollFd { fd: conn.stream.as_raw_fd(), events: ev, revents: 0 });
                tokens.push(ConnSlab::<Connection>::encode(idx, slot.generation));
            }
        }

        let _ = poll_sys::wait(&mut pollfds, timeout_ms)?;
        let now = Instant::now();
        refresh_cached_date_if_due(now);

        if (pollfds[0].revents & POLLIN) != 0 {
            let _ = state.accept_ready(&listener, now, &mut reactor, true);
        }

        for (i, &tok) in tokens.iter().enumerate() {
            let revents = pollfds[i + 1].revents;
            if revents != 0 {
                state.drive_token(tok, now, DriveReason::Io { err: (revents & POLLERR) != 0, hup: (revents & POLLHUP) != 0 }, &mut reactor);
            }
        }

        state.drive_due_timers(now, &mut reactor);
        state.sweep_expired(now, &mut reactor);
    }
}

#[cfg(all(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")), not(unix)))]
fn serve_poll_fallback(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    let mut reactor = NoopReactor;
    let mut state = EventLoopState::new();
    let mut tokens: Vec<u64> = Vec::with_capacity(64);
    let mut idle_spins: u32 = 0;
    let _date_guard = EventLoopDateGuard::enter(Instant::now());

    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let now = Instant::now();
        refresh_cached_date_if_due(now);
        let mut did_work = state.accept_ready(&listener, now, &mut reactor, false);
        tokens.clear();
        for (idx, slot) in state.conns.slots.iter().enumerate() {
            if slot.item.is_some() {
                tokens.push(ConnSlab::<Connection>::encode(idx, slot.generation));
            }
        }
        for tok in tokens.drain(..) {
            if state.drive_token(tok, now, DriveReason::Poll, &mut reactor) {
                did_work = true;
            }
        }
        if did_work {
            idle_spins = 0;
        } else if idle_spins < 16 {
            idle_spins += 1;
            std::thread::yield_now();
        } else {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loopback::HttpbinTestServer;

    fn read_response_all(stream: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
        out
    }

    #[test]
    fn conn_slab_o1_lookup_and_generation_safety() {
        let mut slab = ConnSlab::with_capacity(4);
        let t1 = slab.insert(10u32);
        let t2 = slab.insert(20u32);
        assert_eq!(slab.len(), 2);
        assert_eq!(slab.get(t1), Some(&10));
        assert_eq!(slab.get(t2), Some(&20));
        assert_eq!(slab.remove(t1), Some(10));
        assert_eq!(slab.get(t1), None);
        let t3 = slab.insert(30u32);
        assert_ne!(t1, t3, "recycled slot must bump generation");
        assert_eq!(slab.get(t1), None, "stale token must not alias recycled slot");
        assert_eq!(slab.get(t3), Some(&30));
        assert_eq!(slab.len(), 2);
    }

    #[test]
    fn split_packet_64kb_post_does_not_stall() {
        let srv = HttpbinTestServer::start();
        let body = vec![b'a'; 64 * 1024];
        let head = format!("POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());

        let t0 = Instant::now();
        let mut stream = TcpStream::connect(srv.addr).expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        // Send headers first, pause briefly so server enters ReadingFixedBody and waits in epoll,
        // then stream the 64 KiB body in split segments.
        stream.write_all(head.as_bytes()).expect("write head");
        std::thread::sleep(Duration::from_millis(15));
        for chunk in body.chunks(8192) {
            stream.write_all(chunk).expect("write body chunk");
            std::thread::sleep(Duration::from_millis(2));
        }
        let resp = read_response_all(&mut stream);
        let elapsed = t0.elapsed();

        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {}", &text[..text.len().min(200)]);
        assert!(elapsed < Duration::from_millis(800), "split-packet 64 KiB POST stalled: {elapsed:?}");
    }

    #[test]
    fn header_only_64mb_post_does_not_eagerly_allocate() {
        let mut state = ConnState::new();
        let req = b"POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 67108864\r\n\r\n";
        state.read_buf[..req.len()].copy_from_slice(req);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server_stream, peer) = listener.accept().expect("accept");
        server_stream.set_nonblocking(true).expect("nonblocking");
        let now = Instant::now();
        let mut conn = Connection::new(server_stream, peer, state, now);
        conn.filled = req.len();
        let status = conn.drive(now, true);
        assert!(status == DriveStatus::WaitIo);
        assert!(conn.want_read(), "ReadingFixedBody must want_read for epoll");
        assert_eq!(conn.state.body_buf.len(), 0);
        assert!(conn.state.body_buf.capacity() <= INITIAL_BODY_CAP, "body_buf eagerly allocated {} bytes", conn.state.body_buf.capacity());
        drop(client);
    }

    #[test]
    fn drip_caps_enforced_in_server_timing() {
        let srv = HttpbinTestServer::start();
        let mut stream = TcpStream::connect(srv.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        // Request huge duration/delay/numbytes with HEAD so response is immediate after delay check;
        // verify Server-Timing reflects capped values (<= 10000 ms each) and Content-Length <= 65536.
        stream.write_all(b"HEAD /drip?duration=999999&delay=0&numbytes=99999999 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");
        let resp = read_response_all(&mut stream);

        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "resp={text}");
        assert!(text.contains("Content-Length: 65536\r\n"), "numbytes should be capped at 65536: {text}");
        assert!(text.contains("write_duration;dur=10000.00"), "duration should be capped at 10s: {text}");
    }

    #[test]
    fn drip_initial_delay_disarms_want_write_and_sets_timer() {
        let mut state = ConnState::new();
        let req = b"GET /drip?delay=1&numbytes=4&duration=0.1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        state.read_buf[..req.len()].copy_from_slice(req);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server_stream, peer) = listener.accept().expect("accept");
        server_stream.set_nonblocking(true).expect("nonblocking");
        let now = Instant::now();
        let mut conn = Connection::new(server_stream, peer, state, now);
        conn.filled = req.len();
        let status = conn.drive(now, true);
        assert!(status == DriveStatus::WaitIo);
        assert!(conn.is_dripping(), "expected ConnPhase::Dripping");
        assert!(!conn.want_write(), "EPOLLOUT must NOT be armed while waiting for /drip initial_delay");
        assert!(conn.next_deadline().is_some(), "timer deadline must be scheduled during /drip initial_delay");
        assert!(!conn.is_timed_out(now + Duration::from_secs(5)), "initial_delay wait must not trigger write timeout");
        drop(client);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn multi_worker_reuseport_serves_concurrent_requests() {
        let probe = epoll_sys::bind_reuseport_listener("127.0.0.1:0".parse().expect("addr")).expect("bind reuseport");
        let addr = probe.local_addr().expect("local_addr");
        drop(probe);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            let _ = serve_multi(addr, 2, Some(stop_bg));
        });
        // Wait briefly for listeners to bind.
        let mut ready = false;
        for _ in 0..50 {
            if TcpStream::connect(addr).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(ready, "serve_multi did not become ready");

        let mut clients = Vec::new();
        for _ in 0..8 {
            clients.push(std::thread::spawn(move || {
                let mut s = TcpStream::connect(addr).expect("connect");
                s.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
                s.write_all(b"GET /bytes/4096 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");
                let resp = read_response_all(&mut s);
                assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
                let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("head end") + 4;
                assert_eq!(resp.len() - head_end, 4096);
            }));
        }
        for c in clients {
            c.join().expect("client join");
        }
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        let _ = srv.join();
    }

    #[test]
    fn expect_100_continue_oversized_body_returns_413_without_100_continue() {
        let srv = HttpbinTestServer::start();
        let mut stream = TcpStream::connect(srv.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        let req = format!("POST /post HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_BODY_BYTES + 1);
        stream.write_all(req.as_bytes()).expect("write");
        let resp = read_response_all(&mut stream);

        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "expected 413 directly without 100 Continue, got: {text}");
        assert!(!text.contains("100 Continue"), "must not emit 100 Continue before 413: {text}");
    }

    #[test]
    fn status_204_and_304_never_emit_message_body() {
        let srv = HttpbinTestServer::start();
        for path in ["/status/204", "/status/304", "/drip?code=204&numbytes=10&duration=0", "/drip?code=304&numbytes=10&duration=0"] {
            let mut stream = TcpStream::connect(srv.addr).expect("connect");
            stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).expect("write");
            let resp = read_response_all(&mut stream);
            let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("head end") + 4;
            let head = std::str::from_utf8(&resp[..head_end]).expect("utf8 head");
            let body = &resp[head_end..];
            assert!(body.is_empty(), "path {path} emitted non-empty body ({} bytes): {head}", body.len());
            if path.contains("204") {
                assert!(!head.to_ascii_lowercase().contains("content-length:"), "204 must not emit Content-Length: {head}");
                assert!(!head.to_ascii_lowercase().contains("transfer-encoding:"), "204 must not emit Transfer-Encoding: {head}");
            }
        }
    }

    #[test]
    fn conn_state_is_compact_without_embedded_encoders() {
        assert!(std::mem::size_of::<ConnState>() < 2048, "ConnState should not embed compression encoders (size={})", std::mem::size_of::<ConnState>());
    }
}
