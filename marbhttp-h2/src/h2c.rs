//! Cleartext HTTP/2 (`h2c`) support: prior-knowledge detection (RFC 9113 §3.4)
//! and HTTP/1.1 `Upgrade: h2c` validation & `HTTP2-Settings` decoding (RFC 7540 §3.2).

use alloc::vec::Vec;
use marbhttp_header::span::RequestN;
use marbhttp_header_secure::{validate_request_headers_strict, TE_TOKEN_CHARS};

use crate::conn::H2Config;
use crate::error::H2Error;
use crate::frame::{SettingsIter, CLIENT_PREFACE};
use crate::hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD};
use crate::validate::{validate_h2_request, H2RequestHead};

/// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

doc_enum! {
    /// Result of inspecting the leading bytes of a cleartext TCP connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CleartextProtocol {
        H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge, RFC 9113 §3.4).";
        Http1 => "Leading bytes represent an HTTP/1.x request (not HTTP/2 prior knowledge).";
        Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x; read more bytes.";
        Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start (e.g. malformed `PRI` or binary/TLS).";
    }
}

/// Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4).
#[inline]
pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
    if buf.is_empty() {
        return CleartextProtocol::Incomplete;
    }
    if buf[0] == b'P' {
        if buf.len() >= CLIENT_PREFACE.len() {
            if &buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE {
                return CleartextProtocol::H2cPriorKnowledge;
            }
        } else if CLIENT_PREFACE.starts_with(buf) {
            return CleartextProtocol::Incomplete;
        }
        if buf.starts_with(b"PRI ") {
            return CleartextProtocol::Invalid;
        }
    }
    for (idx, &b) in buf.iter().enumerate() {
        if b == b' ' {
            return if idx == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 };
        } else if !TE_TOKEN_CHARS[b as usize] {
            return CleartextProtocol::Invalid;
        }
    }
    CleartextProtocol::Http1
}

const B64URL_DEC: [u8; 256] = {
    let (mut t, mut i) = ([0xFFu8; 256], 0usize);
    while i < 26 {
        (t[b'A' as usize + i], t[b'a' as usize + i]) = (i as u8, (i + 26) as u8);
        if i < 10 {
            t[b'0' as usize + i] = (i + 52) as u8;
        }
        i += 1;
    }
    (t[b'-' as usize], t[b'_' as usize]) = (62, 63);
    t
};

#[inline]
fn decode_base64url_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H2Error> {
    let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<4>());
    for &[c0, c1, c2, c3] in chunks {
        let (a, b, c, d) = (B64URL_DEC[c0 as usize], B64URL_DEC[c1 as usize], B64URL_DEC[c2 as usize], B64URL_DEC[c3 as usize]);
        ensure!((a | b | c | d) != 0xFF, H2Error::InvalidH2cUpgrade);
        (dst[w], dst[w + 1], dst[w + 2]) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d);
        w += 3;
    }
    match tail {
        [c0, c1] => {
            let (a, b) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize]);
            ensure!((a | b) != 0xFF && (b & 0x0F) == 0, H2Error::InvalidH2cUpgrade);
            dst[w] = (a << 2) | (b >> 4);
            w += 1;
        }
        [c0, c1, c2] => {
            let (a, b, c) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize], B64URL_DEC[*c2 as usize]);
            ensure!((a | b | c) != 0xFF && (c & 0x03) == 0, H2Error::InvalidH2cUpgrade);
            (dst[w], dst[w + 1]) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2));
            w += 2;
        }
        _ => {}
    }
    Ok(w)
}

#[inline]
fn b64url_decoded_len(input_len: usize) -> Result<usize, H2Error> {
    let rem = input_len & 3;
    ensure!(rem != 1, H2Error::InvalidH2cUpgrade);
    Ok((input_len / 4) * 3 + rem.saturating_sub(1))
}

/// Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written.
pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let (decoded_len, start_len) = (b64url_decoded_len(input.len())?, out.len());
    out.resize(start_len + decoded_len, 0);
    decode_base64url_into_slice(input, &mut out[start_len..]).inspect_err(|_| out.truncate(start_len))?;
    Ok(decoded_len)
}

/// Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1).
pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
    out.clear();
    let decoded_len = decode_base64url_no_pad(input, out)?;
    if decoded_len > max_frame_size as usize || !decoded_len.is_multiple_of(6) {
        out.clear();
        return Err(H2Error::FrameSizeError);
    }
    SettingsIter::new(out).try_for_each(|item| item.map(|_| ()))
}

#[inline]
fn trim_ows(s: &[u8]) -> &[u8] {
    let is_ows = |b: &u8| matches!(*b, b' ' | b'\t');
    let start = s.iter().position(|b| !is_ows(b)).unwrap_or(s.len());
    let end = s[start..].iter().rposition(|b| !is_ows(b)).map_or(start, |i| start + i + 1);
    &s[start..end]
}

#[inline]
fn http1_target_to_h2_path(target: &[u8]) -> &[u8] {
    if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        let rest = &target[7..];
        rest.iter().position(|&b| b == b'/').map_or(b"/".as_slice(), |p| &rest[p..])
    } else {
        target
    }
}

#[inline]
fn push_checked(scratch: &mut HeaderBlockScratch, name: &[u8], value: &[u8], list_size: &mut usize, max_list_size: usize) -> Result<(), H2Error> {
    let next = list_size.saturating_add(name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD));
    ensure!(next <= max_list_size, H2Error::HeaderListTooLarge);
    *list_size = next;
    scratch.push_raw(name, value)
}

/// Stack-first buffer for decoded `HTTP2-Settings` payloads (avoids heap allocation for <= 60B settings).
pub(crate) struct SettingsBuf {
    stack: [u8; 64],
    stack_len: usize,
    heap: Vec<u8>,
}

impl SettingsBuf {
    #[inline]
    pub(crate) fn new() -> Self {
        Self { stack: [0u8; 64], stack_len: 0, heap: Vec::new() }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.heap.is_empty() {
            &self.stack[..self.stack_len]
        } else {
            &self.heap
        }
    }

    fn decode_from(&mut self, input: &[u8], max_frame_size: u32) -> Result<(), H2Error> {
        let decoded_len = b64url_decoded_len(input.len())?;
        if decoded_len <= self.stack.len() && decoded_len <= max_frame_size as usize && decoded_len.is_multiple_of(6) {
            self.stack_len = decode_base64url_into_slice(input, &mut self.stack)?;
            SettingsIter::new(&self.stack[..self.stack_len]).try_for_each(|item| item.map(|_| ()))
        } else {
            decode_http2_settings(input, max_frame_size, &mut self.heap)
        }
    }
}

/// Validates a pre-parsed HTTP/1.1 request, verifies `h2c` upgrade invariants, decodes `HTTP2-Settings`,
/// and translates the request head into `scratch`.
pub(crate) fn validate_and_extract_h2c_upgrade<const N: usize>(
    raw: &[u8], req: &RequestN<N>, prevalidated_host: Option<marbhttp_header_secure::Span>, config: &H2Config, settings_out: &mut SettingsBuf, scratch: &mut HeaderBlockScratch,
) -> Result<H2RequestHead, H2Error> {
    ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
    ensure!(req.version == 1, H2Error::InvalidH2cUpgrade);
    let host_span = match prevalidated_host {
        Some(h) => h,
        None => validate_request_headers_strict(raw, req.headers_slice(), &config.header_security, Some(req.path), req.version, Some(req.method))?.host.ok_or(H2Error::InvalidH2cUpgrade)?,
    };
    let method = req.method_slice(raw);
    ensure!(method != b"CONNECT", H2Error::InvalidH2cUpgrade);

    let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut http2_settings) = (false, false, false, None);
    for (name, value) in req.headers_iter(raw) {
        if name.eq_ignore_ascii_case(b"connection") {
            for t in value.split(|&b| b == b',').map(trim_ows) {
                has_conn_upgrade |= t.eq_ignore_ascii_case(b"upgrade");
                has_conn_settings |= t.eq_ignore_ascii_case(b"http2-settings");
            }
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            for t in value.split(|&b| b == b',').map(trim_ows) {
                ensure!(!t.eq_ignore_ascii_case(b"h2"), H2Error::InvalidH2cUpgrade);
                has_upgrade_h2c |= t.eq_ignore_ascii_case(b"h2c");
            }
        } else if name.eq_ignore_ascii_case(b"http2-settings") {
            ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade);
            http2_settings = Some(trim_ows(value));
        }
    }
    ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
    settings_out.decode_from(http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?, config.max_frame_size)?;

    scratch.clear();
    let (mut list_size, max_list) = (0usize, config.max_header_list_size);
    for (n, v) in [(b":method".as_slice(), method), (b":scheme", b"http"), (b":authority", host_span.as_slice(raw)), (b":path", http1_target_to_h2_path(req.path_slice(raw)))] {
        push_checked(scratch, n, v, &mut list_size, max_list)?;
    }
    let (mut stack_name, mut heap_name) = ([0u8; 256], Vec::new());
    for (name, value) in req.headers_iter(raw) {
        let lower: &[u8] = if name.len() <= stack_name.len() {
            for (d, &s) in stack_name[..name.len()].iter_mut().zip(name) {
                *d = s.to_ascii_lowercase();
            }
            &stack_name[..name.len()]
        } else {
            heap_name.clear();
            heap_name.extend(name.iter().map(u8::to_ascii_lowercase));
            &heap_name
        };
        if matches!(lower, b"connection" | b"upgrade" | b"http2-settings" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"host") {
            continue;
        }
        let val = trim_ows(value);
        if lower == b"te" {
            if val.eq_ignore_ascii_case(b"trailers") {
                push_checked(scratch, b"te", b"trailers", &mut list_size, max_list)?;
            }
            continue;
        }
        push_checked(scratch, lower, val, &mut list_size, max_list)?;
    }
    validate_h2_request(scratch, &config.header_security)
}
