//! Ultra-fast, full-parity `marbhttp`-backed `httpbin` HTTP/1.x (HTTP/1.0 & HTTP/1.1) server.

pub mod assets;
pub mod handlers;
pub mod json;
pub mod mt19937;
pub mod parity;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use marbhttp_body::codec::{BrotliEncoder, CompressionLevel, GzipEncoder, StreamCodec, ZlibEncoder, ZstdEncoder};
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};
use marbhttp_header::span::{parse_request_secure, RequestN, SecureStatus};
use marbhttp_header_secure::{SecureConfig, SecureError, SecureOutcome};

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
const INITIAL_READ_CAP: usize = 8 * 1024;
const INITIAL_RESP_CAP: usize = 8 * 1024;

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
            body_buf: Vec::with_capacity(4096),
            json_buf: Vec::with_capacity(4096),
            comp_buf: Vec::with_capacity(4096),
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

/// Serves incoming TCP connections on `listener` until `stop` becomes `true` (if provided).
pub fn serve_listener(listener: TcpListener, stop: Option<Arc<AtomicBool>>) -> std::io::Result<()> {
    if stop.is_some() {
        listener.set_nonblocking(true)?;
    }
    loop {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
                thread::spawn(move || handle_connection(stream, peer));
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, peer: SocketAddr) {
    let peer_ip = peer.ip().to_string();
    let mut state = ConnState::new();
    let mut filled = 0usize;

    loop {
        // 1. Parse HTTP/1.x request head using marbhttp_header::span::parse_request_secure
        let outcome: SecureOutcome = loop {
            if filled > 0 {
                match parse_request_secure(&state.read_buf[..filled], &mut state.req, &SECURE_CFG) {
                    Ok(SecureStatus::Complete(out)) => break out,
                    Ok(SecureStatus::Partial) => {}
                    Err(e) => {
                        let (status, reason) = map_secure_error(e);
                        write_error_response(&mut stream, &mut state, status, reason);
                        return;
                    }
                }
            }
            if filled == state.read_buf.len() {
                if state.read_buf.len() >= 65_536 {
                    write_error_response(&mut stream, &mut state, 431, "Request Header Fields Too Large");
                    return;
                }
                state.read_buf.resize(state.read_buf.len() * 2, 0);
            }
            match stream.read(&mut state.read_buf[filled..]) {
                Ok(0) => return,
                Ok(n) => filled += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        };

        let head_len = outcome.consumed;
        // Defense-in-depth for RFC 9112 §6.1 / CWE-444: reject Transfer-Encoding on HTTP/1.0.
        if outcome.version == 0 && outcome.is_chunked {
            write_error_response(&mut stream, &mut state, 400, "Bad Request");
            return;
        }
        let keep_alive = outcome.should_keep_alive();

        // Handle Expect: 100-continue before reading request body (RFC 9110 §10.1.1: never send 100 Continue to HTTP/1.0)
        if outcome.version >= 1 && outcome.has_expect_100_continue() && stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
            return;
        }

        // 2. Decode request body using marbhttp_body_secure::SecureBodyDecoder
        let body_wire_len = match read_request_body(&mut stream, &mut state, &outcome, &mut filled, head_len) {
            Ok(consumed_wire) => consumed_wire,
            Err(SecureBodyError::BodyTooLarge) => {
                write_error_response(&mut stream, &mut state, 413, "Payload Too Large");
                return;
            }
            Err(_) => {
                write_error_response(&mut stream, &mut state, 400, "Bad Request");
                return;
            }
        };

        // 3. Dispatch to httpbin route handler
        let keep_open = handlers::dispatch(&mut stream, &mut state, &outcome, &peer_ip, keep_alive);

        let total_consumed = head_len + body_wire_len;
        if total_consumed < filled {
            state.read_buf.copy_within(total_consumed..filled, 0);
            filled -= total_consumed;
        } else {
            filled = 0;
        }

        if !keep_open {
            return;
        }
    }
}

fn read_request_body(stream: &mut TcpStream, state: &mut ConnState, outcome: &SecureOutcome, filled: &mut usize, head_len: usize) -> Result<usize, SecureBodyError> {
    state.body_buf.clear();
    if outcome.content_length.is_none() && !outcome.is_chunked {
        return Ok(0);
    }

    let mut decoder = SecureBodyDecoder::from_secure_outcome(outcome, BODY_CFG)?;
    let mut pos = head_len;

    // Fast path for Content-Length bodies: reserve exact capacity once
    if let Some(cl) = outcome.content_length {
        if cl == 0 {
            return Ok(0);
        }
        state.body_buf.reserve(cl as usize);
    }

    loop {
        match decoder.step(&state.read_buf[pos..*filled])? {
            Step::Data { data, consumed } => {
                state.body_buf.extend_from_slice(data);
                pos += consumed;
                continue;
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                return Ok(pos - head_len);
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
            }
        }
        // Need more bytes from socket. Keep head bytes [0..head_len] intact so RequestN spans stay valid.
        if *filled == state.read_buf.len() {
            // Keep head bytes [0..head_len] intact so RequestN spans stay valid during dispatch.
            let unparsed = *filled - pos;
            if pos > head_len && unparsed < state.read_buf.len() - head_len {
                state.read_buf.copy_within(pos..*filled, head_len);
                pos = head_len;
                *filled = head_len + unparsed;
            } else {
                let new_len = (state.read_buf.len() * 2).min(head_len + 256 * 1024);
                if new_len <= state.read_buf.len() {
                    // Compact into a fresh buffer tail if needed
                    state.read_buf.resize(state.read_buf.len() + 64 * 1024, 0);
                } else {
                    state.read_buf.resize(new_len, 0);
                }
            }
        }
        match stream.read(&mut state.read_buf[*filled..]) {
            Ok(0) => return Err(SecureBodyError::Incomplete),
            Ok(n) => *filled += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(SecureBodyError::Incomplete),
        }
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

fn write_error_response(stream: &mut TcpStream, state: &mut ConnState, status: u16, reason: &str) {
    let date = *state.date_header();
    state.resp_buf.clear();
    let _ = write!(
        state.resp_buf,
        "HTTP/1.1 {status} {reason}\r\nDate: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        std::str::from_utf8(&date).unwrap_or("Thu, 01 Jan 1970 00:00:00 GMT"),
        reason.len()
    );
    let _ = stream.write_all(&state.resp_buf);
}
