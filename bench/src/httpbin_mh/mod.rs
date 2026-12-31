//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.x (HTTP/1.0 & HTTP/1.1) server
//! powered by a non-blocking `epoll` event loop and pooled reusable per-connection buffers.

pub mod assets;
pub mod handlers;
pub mod json;
pub mod mt19937;
pub mod parity;

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use marbhttp_body::codec::{BrotliEncoder, CompressionLevel, GzipEncoder, StreamCodec, ZlibEncoder, ZstdEncoder};
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};
use marbhttp_header::span::{parse_request_secure, RequestN, SecureStatus};
use marbhttp_header_secure::{SecureConfig, SecureError, SecureOutcome};

use self::handlers::{DispatchAction, DripPlan};

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
const INITIAL_READ_CAP: usize = 4 * 1024;
const INITIAL_RESP_CAP: usize = 2 * 1024;
const INITIAL_JSON_CAP: usize = 2 * 1024;
pub(crate) const MAX_IDLE_BUF_CAP: usize = 16 * 1024;
const MAX_POOL_BUFS: usize = 8;
const MAX_POOLED_BUF_CAP: usize = 1024 * 1024;
const MAX_POOL_SIZE: usize = 128;
const CONTINUE_100_BYTES: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

static LARGE_BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Borrows a warm buffer of at least `min_cap` bytes from the bounded shared pool,
/// avoiding per-connection RSS hoarding on large payloads and repeated `mmap`/`munmap` page faults.
pub(crate) fn take_large_buf(min_cap: usize) -> Vec<u8> {
    if let Ok(mut pool) = LARGE_BUF_POOL.lock() {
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
}

/// Returns an oversized buffer to the bounded shared pool (or drops it to return pages to the OS).
pub(crate) fn return_large_buf(mut buf: Vec<u8>) {
    buf.clear();
    let cap = buf.capacity();
    if cap <= MAX_IDLE_BUF_CAP || cap > MAX_POOLED_BUF_CAP {
        return;
    }
    let dropped = if let Ok(mut pool) = LARGE_BUF_POOL.lock() {
        if pool.len() < MAX_POOL_BUFS {
            pool.push(buf);
            None
        } else {
            Some(buf)
        }
    } else {
        Some(buf)
    };
    drop(dropped);
}

const SECURE_CFG: SecureConfig =
    SecureConfig::new().with_max_headers(64).with_max_head(65_536).with_max_content_length(MAX_BODY_BYTES).with_allow_any_method(true).with_allow_browser_target(true).with_strict_no_underscores(false);

const BODY_CFG: SecureBodyConfig = SecureBodyConfig::new().with_max_body(MAX_BODY_BYTES).with_strict_no_underscores(false);

/// Per-connection reusable buffers and `marbhttp` codecs so hot routes allocate zero/near-zero bytes.
pub struct ConnState {
    pub read_buf: Vec<u8>,
    pub resp_buf: Vec<u8>,
    pub body_buf: Vec<u8>,
    pub json_buf: Vec<u8>,
    pub comp_buf: Vec<u8>,
    pub req: RequestN<64>,
    pub gzip_enc: GzipEncoder,
    pub zlib_enc: ZlibEncoder,
    pub brotli_enc: BrotliEncoder,
    pub zstd_enc: ZstdEncoder,
    cached_date_sec: u64,
    cached_date: [u8; 29],
}

impl Default for ConnState {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnState {
    pub fn new() -> Self {
        let mut s = Self {
            read_buf: vec![0u8; INITIAL_READ_CAP],
            resp_buf: Vec::with_capacity(INITIAL_RESP_CAP),
            body_buf: Vec::new(),
            json_buf: Vec::with_capacity(INITIAL_JSON_CAP),
            comp_buf: Vec::new(),
            req: RequestN::default(),
            gzip_enc: GzipEncoder::with_level(CompressionLevel::Fast),
            zlib_enc: ZlibEncoder::with_level(CompressionLevel::Fast),
            brotli_enc: BrotliEncoder::with_level(CompressionLevel::Fast),
            zstd_enc: ZstdEncoder::with_level(CompressionLevel::Fast),
            cached_date_sec: 0,
            cached_date: *b"Thu, 01 Jan 1970 00:00:00 GMT",
        };
        s.refresh_date();
        s
    }

    /// Resets transient buffers and caps oversized allocations before returning to [`ConnStatePool`].
    pub fn reset_for_pool(&mut self) {
        self.resp_buf.clear();
        self.body_buf.clear();
        self.json_buf.clear();
        self.comp_buf.clear();
        self.shrink_for_idle(0);
        self.req.count = 0;
    }

    /// Returns oversized per-connection buffers to the bounded shared pool when idle
    /// so many concurrent keep-alive connections maintain low RSS.
    #[inline]
    pub(crate) fn shrink_for_idle(&mut self, filled: usize) {
        if self.body_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::take(&mut self.body_buf);
            return_large_buf(old);
        }
        if self.json_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::replace(&mut self.json_buf, Vec::with_capacity(INITIAL_JSON_CAP));
            return_large_buf(old);
        }
        if self.resp_buf.capacity() > MAX_IDLE_BUF_CAP {
            let old = std::mem::replace(&mut self.resp_buf, Vec::with_capacity(INITIAL_RESP_CAP));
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

    /// Returns the cached RFC 7231 `Date` header value, refreshing at most once per second.
    #[inline]
    pub fn date_header(&mut self) -> &[u8; 29] {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if now != self.cached_date_sec {
            self.cached_date_sec = now;
            format_http_date(now, &mut self.cached_date);
        }
        &self.cached_date
    }

    fn refresh_date(&mut self) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.cached_date_sec = now;
        format_http_date(now, &mut self.cached_date);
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

/// Entrypoint for `httpbin_mh`: reads `BIND` (default `127.0.0.1:8080`) and serves forever.
pub fn run_from_env() -> std::io::Result<()> {
    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let listener = TcpListener::bind(&bind)?;
    serve_listener(listener, None)
}

/// Serves incoming TCP connections on `listener` using a non-blocking event loop
/// and pooled reusable connection buffers until `stop` becomes `true` (if provided).
pub fn serve_listener(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    {
        serve_epoll(listener, stop)
    }
    #[cfg(not(target_os = "linux"))]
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

struct Connection {
    stream: TcpStream,
    peer_ip: String,
    state: ConnState,
    filled: usize,
    phase: ConnPhase,
    last_activity: Instant,
    #[cfg(target_os = "linux")]
    interest: u32,
}

impl Connection {
    fn new(stream: TcpStream, peer: SocketAddr, state: ConnState, now: Instant) -> Self {
        Self {
            stream,
            peer_ip: peer.ip().to_string(),
            state,
            filled: 0,
            phase: ConnPhase::ReadingHead,
            last_activity: now,
            #[cfg(target_os = "linux")]
            interest: 0,
        }
    }

    #[inline]
    fn want_read(&self) -> bool {
        matches!(self.phase, ConnPhase::ReadingHead | ConnPhase::ReadingBody { .. })
    }

    #[inline]
    fn want_write(&self) -> bool {
        match self.phase {
            ConnPhase::SendingContinue { .. } | ConnPhase::Writing { .. } | ConnPhase::ClosingError { .. } => true,
            ConnPhase::Dripping { write_pos, .. } => write_pos < self.state.resp_buf.len(),
            ConnPhase::ReadingHead | ConnPhase::ReadingFixedBody { .. } | ConnPhase::ReadingBody { .. } | ConnPhase::Delayed { .. } => false,
        }
    }

    #[inline]
    fn next_deadline(&self) -> Option<Instant> {
        match self.phase {
            ConnPhase::Delayed { ready_at, .. } => Some(ready_at),
            ConnPhase::Dripping { next_at, write_pos, final_sent, .. } if write_pos >= self.state.resp_buf.len() && !final_sent => Some(next_at),
            _ => None,
        }
    }

    fn enter_error(&mut self, status: u16, reason: &str) {
        build_error_response(&mut self.state, status, reason);
        self.phase = ConnPhase::ClosingError { write_pos: 0 };
    }

    fn finish_request(&mut self, keep_alive: bool, total_consumed: usize) -> bool {
        if total_consumed < self.filled {
            self.state.read_buf.copy_within(total_consumed..self.filled, 0);
            self.filled -= total_consumed;
        } else {
            self.filled = 0;
        }
        self.state.resp_buf.clear();
        self.state.shrink_for_idle(if keep_alive { self.filled } else { 0 });
        if keep_alive {
            self.phase = ConnPhase::ReadingHead;
            true
        } else {
            false
        }
    }

    fn dispatch_ready(&mut self, outcome: &SecureOutcome, head_len: usize, body_wire_len: usize, keep_alive: bool, now: Instant) {
        let total_consumed = head_len + body_wire_len;
        match handlers::dispatch(&mut self.state, outcome, &self.peer_ip, keep_alive) {
            DispatchAction::Respond { keep_alive: ka } => {
                self.phase = ConnPhase::Writing { write_pos: 0, keep_alive: ka, total_consumed };
            }
            DispatchAction::DelayedRespond { ready_at, keep_alive: ka } => {
                self.phase = ConnPhase::Delayed { ready_at, keep_alive: ka, total_consumed };
            }
            DispatchAction::Drip(plan) => {
                if plan.initial_delay.is_zero() {
                    self.phase = ConnPhase::Dripping { next_at: now, plan, write_pos: 0, head_flushed: false, final_sent: false, total_consumed };
                } else {
                    self.phase = ConnPhase::Dripping { next_at: now + plan.initial_delay, plan, write_pos: 0, head_flushed: false, final_sent: false, total_consumed };
                }
            }
        }
    }

    /// Drives the connection state machine forward without blocking.
    fn drive(&mut self, now: Instant) -> DriveStatus {
        loop {
            let phase = std::mem::replace(&mut self.phase, ConnPhase::ReadingHead);
            match phase {
                ConnPhase::ReadingHead => {
                    if self.filled > 0 {
                        match parse_request_secure(&self.state.read_buf[..self.filled], &mut self.state.req, &SECURE_CFG) {
                            Ok(SecureStatus::Complete(outcome)) => {
                                let head_len = outcome.consumed;
                                if outcome.version == 0 && outcome.is_chunked {
                                    self.enter_error(400, "Bad Request");
                                    continue;
                                }
                                let keep_alive = outcome.should_keep_alive();
                                if outcome.version >= 1 && outcome.has_expect_100_continue() {
                                    self.phase = ConnPhase::SendingContinue { offset: 0, outcome, head_len, keep_alive };
                                    continue;
                                }
                                self.start_body_or_dispatch(outcome, head_len, keep_alive, now);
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
                ConnPhase::SendingContinue { mut offset, outcome, head_len, keep_alive } => {
                    while offset < CONTINUE_100_BYTES.len() {
                        match self.stream.write(&CONTINUE_100_BYTES[offset..]) {
                            Ok(0) => return DriveStatus::Close,
                            Ok(n) => {
                                offset += n;
                                self.last_activity = now;
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                self.phase = ConnPhase::SendingContinue { offset, outcome, head_len, keep_alive };
                                return DriveStatus::WaitIo;
                            }
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return DriveStatus::Close,
                        }
                    }
                    self.start_body_or_dispatch(outcome, head_len, keep_alive, now);
                }
                ConnPhase::ReadingFixedBody { outcome, head_len, cl, mut got, keep_alive } => {
                    let mut closed = false;
                    while got < cl {
                        match self.stream.read(&mut self.state.body_buf[got..cl]) {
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
                    self.dispatch_ready(&outcome, head_len, 0, keep_alive, now);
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
                        match err {
                            SecureBodyError::BodyTooLarge => self.enter_error(413, "Payload Too Large"),
                            _ => self.enter_error(400, "Bad Request"),
                        }
                        continue;
                    }
                    if let Some(wire_len) = done_wire {
                        self.dispatch_ready(&outcome, head_len, wire_len, keep_alive, now);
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
                            let new_len = (self.state.read_buf.len() * 2).min(head_len + 256 * 1024);
                            if new_len <= self.state.read_buf.len() {
                                self.state.read_buf.resize(self.state.read_buf.len() + 64 * 1024, 0);
                            } else {
                                self.state.read_buf.resize(new_len, 0);
                            }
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
                    self.last_activity = now;
                    // If initial delay hasn't expired yet before sending headers, wait.
                    if !head_flushed && !plan.initial_delay.is_zero() && now < next_at {
                        self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                        return DriveStatus::WaitIo;
                    }
                    // Flush whatever is currently in resp_buf first.
                    while write_pos < self.state.resp_buf.len() {
                        match self.stream.write(&self.state.resp_buf[write_pos..]) {
                            Ok(0) => return DriveStatus::Close,
                            Ok(n) => {
                                write_pos += n;
                                self.last_activity = now;
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                                return DriveStatus::WaitIo;
                            }
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return DriveStatus::Close,
                        }
                    }
                    if !head_flushed {
                        head_flushed = true;
                        self.state.resp_buf.clear();
                        write_pos = 0;
                        next_at = now;
                    }
                    if final_sent {
                        if !self.finish_request(plan.keep_alive, total_consumed) {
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
                        if !self.finish_request(plan.keep_alive, total_consumed) {
                            return DriveStatus::Close;
                        }
                        continue;
                    }
                    if now < next_at {
                        self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                        return DriveStatus::WaitIo;
                    }
                    self.state.resp_buf.clear();
                    write_pos = 0;
                    if plan.chunked {
                        self.state.resp_buf.extend_from_slice(b"1\r\n*\r\n");
                    } else {
                        self.state.resp_buf.push(b'*');
                    }
                    plan.remaining -= 1;
                    if plan.remaining > 0 {
                        next_at = now + plan.pause;
                    } else {
                        next_at = now;
                    }
                    self.phase = ConnPhase::Dripping { next_at, plan, write_pos, head_flushed, final_sent, total_consumed };
                    continue;
                }
                ConnPhase::Writing { mut write_pos, keep_alive, total_consumed } => {
                    while write_pos < self.state.resp_buf.len() {
                        match self.stream.write(&self.state.resp_buf[write_pos..]) {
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
                    if !self.finish_request(keep_alive, total_consumed) {
                        return DriveStatus::Close;
                    }
                    if self.filled > 0 {
                        // Pipelined request bytes already buffered: process immediately.
                        continue;
                    }
                    return DriveStatus::WaitIo;
                }
                ConnPhase::ClosingError { mut write_pos } => {
                    while write_pos < self.state.resp_buf.len() {
                        match self.stream.write(&self.state.resp_buf[write_pos..]) {
                            Ok(0) => return DriveStatus::Close,
                            Ok(n) => {
                                write_pos += n;
                                self.last_activity = now;
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                self.phase = ConnPhase::ClosingError { write_pos };
                                return DriveStatus::WaitIo;
                            }
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return DriveStatus::Close,
                        }
                    }
                    return DriveStatus::Close;
                }
            }
        }
    }

    fn start_body_or_dispatch(&mut self, outcome: SecureOutcome, head_len: usize, keep_alive: bool, now: Instant) {
        self.state.body_buf.clear();
        if outcome.content_length.is_none() && !outcome.is_chunked {
            self.dispatch_ready(&outcome, head_len, 0, keep_alive, now);
            return;
        }
        // Fast path for Content-Length bodies: read directly into `body_buf` without
        // bounce copies through `read_buf`, keeping `read_buf[..head_len]` intact for `RequestN` spans.
        if !outcome.is_chunked
            && let Some(cl_u64) = outcome.content_length
        {
            if cl_u64 == 0 {
                self.dispatch_ready(&outcome, head_len, 0, keep_alive, now);
                return;
            }
            if cl_u64 > MAX_BODY_BYTES {
                self.enter_error(413, "Payload Too Large");
                return;
            }
            let cl = cl_u64 as usize;
            if cl > self.state.body_buf.capacity() {
                if cl > MAX_IDLE_BUF_CAP {
                    let old = std::mem::replace(&mut self.state.body_buf, take_large_buf(cl));
                    return_large_buf(old);
                } else {
                    self.state.body_buf.reserve(cl);
                }
            }
            let avail = self.filled - head_len;
            if avail >= cl {
                self.state.body_buf.extend_from_slice(&self.state.read_buf[head_len..head_len + cl]);
                self.dispatch_ready(&outcome, head_len, cl, keep_alive, now);
                return;
            }
            self.state.body_buf.resize(cl, 0);
            if avail > 0 {
                self.state.body_buf[..avail].copy_from_slice(&self.state.read_buf[head_len..self.filled]);
                self.filled = head_len;
            }
            self.phase = ConnPhase::ReadingFixedBody { outcome, head_len, cl, got: avail, keep_alive };
            return;
        }
        let decoder = match SecureBodyDecoder::from_secure_outcome(&outcome, BODY_CFG) {
            Ok(d) => d,
            Err(SecureBodyError::BodyTooLarge) => {
                self.enter_error(413, "Payload Too Large");
                return;
            }
            Err(_) => {
                self.enter_error(400, "Bad Request");
                return;
            }
        };
        if let Some(cl) = outcome.content_length {
            let cap = (cl as usize).min(MAX_IDLE_BUF_CAP);
            self.state.body_buf.reserve(cap);
        }
        self.phase = ConnPhase::ReadingBody { decoder, outcome, head_len, pos: head_len, keep_alive };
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
    let date = *state.date_header();
    state.resp_buf.clear();
    let _ = write!(
        state.resp_buf,
        "HTTP/1.1 {status} {reason}\r\nDate: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        std::str::from_utf8(&date).unwrap_or("Thu, 01 Jan 1970 00:00:00 GMT"),
        reason.len()
    );
}

#[cfg(target_os = "linux")]
mod epoll_sys {
    use std::io;
    use std::os::fd::RawFd;

    pub const EPOLL_CLOEXEC: i32 = 0x80000;
    pub const EPOLL_CTL_ADD: i32 = 1;
    pub const EPOLL_CTL_DEL: i32 = 2;
    pub const EPOLL_CTL_MOD: i32 = 3;

    pub const EPOLLIN: u32 = 0x001;
    pub const EPOLLOUT: u32 = 0x004;
    pub const EPOLLERR: u32 = 0x008;
    pub const EPOLLHUP: u32 = 0x010;
    pub const EPOLLRDHUP: u32 = 0x2000;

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
        fn close(fd: i32) -> i32;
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

#[cfg(target_os = "linux")]
fn serve_epoll(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    use epoll_sys::{Epoll, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};

    const LISTENER_TOKEN: u64 = 0;

    let epoll = Epoll::new()?;
    epoll.add(listener.as_raw_fd(), EPOLLIN, LISTENER_TOKEN)?;

    let mut pool = ConnStatePool::default();
    let mut conns: HashMap<u64, Connection> = HashMap::with_capacity(64);
    let mut next_token: u64 = 1;
    let mut events = [EpollEvent { events: 0, data: 0 }; 256];
    let mut last_sweep = Instant::now();
    let mut ready_timers: Vec<u64> = Vec::with_capacity(16);
    let mut expired_conns: Vec<u64> = Vec::with_capacity(16);

    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }

        let now = Instant::now();
        let max_wait_ms: i32 = if stop.is_some() { 5 } else { 50 };
        let mut timeout_ms = max_wait_ms;
        for conn in conns.values() {
            if let Some(dl) = conn.next_deadline() {
                if dl <= now {
                    timeout_ms = 0;
                    break;
                }
                let rem_ms = dl.duration_since(now).as_millis().min(max_wait_ms as u128) as i32;
                timeout_ms = timeout_ms.min(rem_ms.max(1));
            }
        }

        let n = epoll.wait(&mut events, timeout_ms)?;
        let now = Instant::now();

        for ev in &events[..n] {
            let ev_mask = ev.events;
            let token = ev.data;
            if token == LISTENER_TOKEN {
                loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(true);
                            let _ = stream.set_nodelay(true);
                            let raw_fd = stream.as_raw_fd();
                            let tok = next_token;
                            next_token = next_token.wrapping_add(1).max(1);
                            let mut conn = Connection::new(stream, peer, pool.acquire(), now);
                            if conn.drive(now) == DriveStatus::Close {
                                pool.release(conn.state);
                                continue;
                            }
                            let interest = compute_interest(&conn);
                            conn.interest = interest;
                            if epoll.add(raw_fd, interest, tok).is_ok() {
                                conns.insert(tok, conn);
                            } else {
                                pool.release(conn.state);
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                continue;
            }

            let mut remove = false;
            if let Some(conn) = conns.get_mut(&token) {
                if (ev_mask & EPOLLERR) != 0 || ((ev_mask & EPOLLHUP) != 0 && !conn.want_read()) || conn.drive(now) == DriveStatus::Close {
                    remove = true;
                } else {
                    let desired = compute_interest(conn);
                    if desired != conn.interest {
                        if epoll.modify(conn.stream.as_raw_fd(), desired, token).is_ok() {
                            conn.interest = desired;
                        } else {
                            remove = true;
                        }
                    }
                }
            }
            if remove && let Some(conn) = conns.remove(&token) {
                epoll.del(conn.stream.as_raw_fd());
                pool.release(conn.state);
            }
        }

        // Drive any timer-scheduled connections (/delay, /drip) whose deadlines arrived.
        ready_timers.clear();
        for (&tok, conn) in &conns {
            if conn.next_deadline().is_some_and(|dl| dl <= now) {
                ready_timers.push(tok);
            }
        }
        for tok in ready_timers.drain(..) {
            let mut remove = false;
            if let Some(conn) = conns.get_mut(&tok) {
                if conn.drive(now) == DriveStatus::Close {
                    remove = true;
                } else {
                    let desired = compute_interest(conn);
                    if desired != conn.interest {
                        if epoll.modify(conn.stream.as_raw_fd(), desired, tok).is_ok() {
                            conn.interest = desired;
                        } else {
                            remove = true;
                        }
                    }
                }
            }
            if remove && let Some(conn) = conns.remove(&tok) {
                epoll.del(conn.stream.as_raw_fd());
                pool.release(conn.state);
            }
        }

        // Periodically sweep idle connections exceeding READ_TIMEOUT.
        if now.duration_since(last_sweep) >= Duration::from_millis(250) {
            last_sweep = now;
            expired_conns.clear();
            for (&tok, conn) in &conns {
                if conn.next_deadline().is_none() && now.duration_since(conn.last_activity) > READ_TIMEOUT {
                    expired_conns.push(tok);
                }
            }
            for tok in expired_conns.drain(..) {
                if let Some(conn) = conns.remove(&tok) {
                    epoll.del(conn.stream.as_raw_fd());
                    pool.release(conn.state);
                }
            }
        }
    }

    #[inline]
    fn compute_interest(conn: &Connection) -> u32 {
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

#[cfg(not(target_os = "linux"))]
fn serve_poll_fallback(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    let mut pool = ConnStatePool::default();
    let mut conns: HashMap<u64, Connection> = HashMap::with_capacity(64);
    let mut next_token: u64 = 1;
    let mut keys: Vec<u64> = Vec::with_capacity(64);

    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let now = Instant::now();
        let mut did_work = false;
        loop {
            match listener.accept() {
                Ok((stream, peer)) => {
                    did_work = true;
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.set_nodelay(true);
                    let tok = next_token;
                    next_token = next_token.wrapping_add(1).max(1);
                    let conn = Connection::new(stream, peer, pool.acquire(), now);
                    conns.insert(tok, conn);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        keys.clear();
        keys.extend(conns.keys().copied());
        for tok in keys.drain(..) {
            let mut remove = false;
            if let Some(conn) = conns.get_mut(&tok) {
                if conn.drive(now) == DriveStatus::Close || (conn.next_deadline().is_none() && now.duration_since(conn.last_activity) > READ_TIMEOUT) {
                    remove = true;
                }
            }
            if remove && let Some(conn) = conns.remove(&tok) {
                pool.release(conn.state);
                did_work = true;
            }
        }
        if !did_work {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
