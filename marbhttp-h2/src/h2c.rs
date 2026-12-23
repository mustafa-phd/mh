//! Cleartext HTTP/2 (`h2c`) prior-knowledge detection (RFC 9113 §3.4) and
//! HTTP/1.1 `Upgrade: h2c` (RFC 7540 §3.2) validation, base64url `HTTP2-Settings`
//! decoding, and `101 Switching Protocols` response generation.

use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, SecureStatus};

use crate::conn::H2Config;
use crate::error::H2Error;
use crate::frame::{SettingsIter, CLIENT_PREFACE};
use crate::hpack::HeaderBlockScratch;
use crate::validate::{validate_h2_request, H2RequestHead};

/// Complete HTTP/1.1 `101 Switching Protocols` response for accepting an `h2c` upgrade.
pub const H2C_UPGRADE_RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// Result of classifying the start of a cleartext TCP stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleartextProtocol {
    /// Buffer starts with the full 24-byte RFC 9113 §3.4 HTTP/2 client connection preface.
    Http2PriorKnowledge,
    /// Buffer diverges from the HTTP/2 client preface and should be handled as HTTP/1.x.
    Http1,
    /// Buffer is shorter than 24 bytes and matches the HTTP/2 preface prefix; more bytes are needed.
    Incomplete,
}

/// Returns `true` if `buf` matches a prefix of (or begins with) [`CLIENT_PREFACE`].
///
/// An empty slice returns `true` because more bytes are required to distinguish
/// `h2c` prior knowledge from HTTP/1.1.
#[inline]
pub fn is_client_preface_prefix(buf: &[u8]) -> bool {
    let check_len = buf.len().min(CLIENT_PREFACE.len());
    buf[..check_len] == CLIENT_PREFACE[..check_len]
}

/// Classifies a cleartext connection buffer as HTTP/2 prior knowledge (`h2c`), HTTP/1.x,
/// or [`CleartextProtocol::Incomplete`] when fewer than 24 matching bytes are available.
#[inline]
pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
    if buf.len() >= CLIENT_PREFACE.len() {
        if &buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE {
            CleartextProtocol::Http2PriorKnowledge
        } else {
            CleartextProtocol::Http1
        }
    } else if CLIENT_PREFACE.starts_with(buf) {
        CleartextProtocol::Incomplete
    } else {
        CleartextProtocol::Http1
    }
}

/// Appends [`H2C_UPGRADE_RESPONSE`] (`101 Switching Protocols`) to `out`.
#[inline]
pub fn write_h2c_upgrade_response(out: &mut Vec<u8>) {
    out.extend_from_slice(H2C_UPGRADE_RESPONSE);
}

/// Compile-time lookup table for RFC 4648 §5 base64url decoding (no padding).
const BASE64URL_LUT: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 26 {
        table[(b'A' + i) as usize] = i;
        table[(b'a' + i) as usize] = 26 + i;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        table[(b'0' + d) as usize] = 52 + d;
        d += 1;
    }
    table[b'-' as usize] = 62;
    table[b'_' as usize] = 63;
    table
};

/// Decodes a strict RFC 4648 §5 base64url string without `=` padding into `out`.
///
/// Rejects standard base64 characters (`+`, `/`), `=` padding, whitespace, invalid lengths
/// (`len % 4 == 1`), and non-canonical non-zero trailing bits (RFC 4648 §3.5).
/// Returns the number of decoded bytes appended to `out`.
pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let rem = input.len() & 3;
    if rem == 1 {
        return Err(H2Error::InvalidHttp2Settings);
    }
    let full_groups = input.len() >> 2;
    let decoded_len = full_groups * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    out.reserve(decoded_len);

    let full_bytes = full_groups << 2;
    let mut idx = 0;
    while idx < full_bytes {
        let a = BASE64URL_LUT[input[idx] as usize];
        let b = BASE64URL_LUT[input[idx + 1] as usize];
        let c = BASE64URL_LUT[input[idx + 2] as usize];
        let d = BASE64URL_LUT[input[idx + 3] as usize];
        if (a | b | c | d) & 0xC0 != 0 {
            return Err(H2Error::InvalidHttp2Settings);
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        idx += 4;
    }

    if rem == 2 {
        let a = BASE64URL_LUT[input[idx] as usize];
        let b = BASE64URL_LUT[input[idx + 1] as usize];
        if ((a | b) & 0xC0) != 0 || (b & 0x0F) != 0 {
            return Err(H2Error::InvalidHttp2Settings);
        }
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = BASE64URL_LUT[input[idx] as usize];
        let b = BASE64URL_LUT[input[idx + 1] as usize];
        let c = BASE64URL_LUT[input[idx + 2] as usize];
        if ((a | b | c) & 0xC0) != 0 || (c & 0x03) != 0 {
            return Err(H2Error::InvalidHttp2Settings);
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }

    Ok(decoded_len)
}

/// Decodes and strictly validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1).
///
/// Decodes base64url (no padding) into `out`, verifies that the decoded length is a multiple
/// of 6 bytes and does not exceed `max_frame_size`, and validates every 6-byte setting via
/// [`SettingsIter`].
pub fn decode_http2_settings(value: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let start = out.len();
    let decoded_len = decode_base64url_no_pad(value, out)?;
    if decoded_len % 6 != 0 || decoded_len > max_frame_size as usize {
        out.truncate(start);
        return Err(H2Error::InvalidHttp2Settings);
    }
    for item in SettingsIter::new(&out[start..]) {
        if let Err(err) = item {
            out.truncate(start);
            return Err(err);
        }
    }
    Ok(decoded_len)
}

/// Validated HTTP/1.1 `Upgrade: h2c` request ready to transition into an [`crate::H2Connection`].
#[derive(Clone, Debug)]
pub struct H2cUpgrade {
    /// Number of bytes consumed from the HTTP/1.1 input buffer.
    pub consumed: usize,
    /// Decoded and validated raw `SETTINGS` frame payload from `HTTP2-Settings`.
    pub settings_payload: Vec<u8>,
    /// Validated HTTP/2 request head for Stream 1 (spans index into [`Self::scratch`]).
    pub head: H2RequestHead,
    /// Scratch buffer owning the Stream 1 HTTP/2 header names and values.
    pub scratch: HeaderBlockScratch,
}

impl H2cUpgrade {
    /// Returns a zero-copy [`SettingsIter`] over the decoded peer `HTTP2-Settings` entries.
    #[inline]
    pub fn settings(&self) -> SettingsIter<'_> {
        SettingsIter::new(&self.settings_payload)
    }
}

#[inline]
fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn is_connection_listed(req: &Http1Request, buf: &[u8], header_name: &[u8]) -> bool {
    for (name, value) in req.headers_iter(buf) {
        if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&b| b == b',') {
                if trim_ows(token).eq_ignore_ascii_case(header_name) {
                    return true;
                }
            }
        }
    }
    false
}

#[inline]
fn is_hop_by_hop_or_upgrade(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-connection")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"upgrade")
        || name.eq_ignore_ascii_case(b"http2-settings")
}

/// Extracts the HTTP/2 `:path` pseudo-header value from an HTTP/1.1 request-target.
#[inline]
fn extract_h2c_path(target: &[u8]) -> Result<&[u8], H2Error> {
    if target == b"*" || target.starts_with(b"/") {
        return Ok(target);
    }
    // Absolute-form over cleartext h2c must use `http://`.
    if target.len() > 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        let rest = &target[7..];
        if let Some(slash) = rest.iter().position(|&b| b == b'/') {
            return Ok(&rest[slash..]);
        }
        return Ok(b"/");
    }
    Err(H2Error::InvalidH2cUpgrade)
}

/// Parses and validates an HTTP/1.1 `Upgrade: h2c` request using `marbhttp-header` and
/// `marbhttp-header-secure`.
///
/// Enforces:
/// - `config.allow_h2c_upgrade` must be `true` (fail-closed by default).
/// - HTTP/1.1 version (`version == 1`), non-`CONNECT` method, and no unconsumed HTTP/1.1
///   body (`Transfer-Encoding: chunked` or non-zero `Content-Length` rejected to prevent
///   desync/smuggling).
/// - `Upgrade` contains `h2c` (case-insensitive) and does not contain `h2` (TLS-only token).
/// - `Connection` contains both `Upgrade` and `HTTP2-Settings` tokens (case-insensitive)
///   and does not contain `close`.
/// - Exactly one `HTTP2-Settings` header with valid unpadded base64url encoding and valid
///   RFC 9113 `SETTINGS` payload.
/// - Final Stream 1 header block passes [`validate_h2_request`].
pub fn parse_h2c_upgrade(buf: &[u8], config: &H2Config) -> Result<H2cUpgrade, H2Error> {
    let mut req = Http1Request::default();
    let outcome = match parse_request_secure(buf, &mut req, &config.header_security)? {
        SecureStatus::Complete(outcome) => outcome,
        SecureStatus::Partial => return Err(H2Error::Incomplete),
    };

    if !config.allow_h2c_upgrade {
        return Err(H2Error::H2cUpgradeDisallowed);
    }

    if outcome.version != 1 {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    let method = outcome.method.as_slice(buf);
    if method.eq_ignore_ascii_case(b"CONNECT") {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    // Smuggling/desync guard: reject chunked or non-zero Content-Length bodies on h2c upgrade
    // since Stream 1 transitions directly to HalfClosedRemote.
    if outcome.is_chunked || outcome.content_length.is_some_and(|cl| cl > 0) {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    if outcome.connection.has_close() {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    let mut saw_upgrade_h2c = false;
    let mut saw_upgrade_h2 = false;
    let mut conn_has_upgrade = false;
    let mut conn_has_http2_settings = false;
    let mut http2_settings_value: Option<&[u8]> = None;
    let mut http2_settings_count = 0usize;

    for (name, value) in req.headers_iter(buf) {
        if name.eq_ignore_ascii_case(b"upgrade") {
            for token in value.split(|&b| b == b',') {
                let t = trim_ows(token);
                if t.eq_ignore_ascii_case(b"h2c") {
                    saw_upgrade_h2c = true;
                } else if t.eq_ignore_ascii_case(b"h2") {
                    saw_upgrade_h2 = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&b| b == b',') {
                let t = trim_ows(token);
                if t.eq_ignore_ascii_case(b"upgrade") {
                    conn_has_upgrade = true;
                } else if t.eq_ignore_ascii_case(b"http2-settings") {
                    conn_has_http2_settings = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"http2-settings") {
            http2_settings_count += 1;
            http2_settings_value = Some(value);
        }
    }

    if saw_upgrade_h2 || !saw_upgrade_h2c || !conn_has_upgrade || !conn_has_http2_settings {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    if http2_settings_count != 1 {
        return Err(H2Error::InvalidHttp2Settings);
    }
    let settings_b64 = http2_settings_value.ok_or(H2Error::InvalidHttp2Settings)?;
    let mut settings_payload = Vec::new();
    decode_http2_settings(settings_b64, config.max_frame_size, &mut settings_payload)?;

    let host = outcome.host.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(buf);
    let path = extract_h2c_path(outcome.path.as_slice(buf))?;

    let mut scratch = HeaderBlockScratch::new();
    scratch.push_raw(b":method", method)?;
    scratch.push_raw(b":scheme", b"http")?;
    scratch.push_raw(b":authority", host)?;
    scratch.push_raw(b":path", path)?;

    for (name, value) in req.headers_iter(buf) {
        if is_hop_by_hop_or_upgrade(name) || is_connection_listed(&req, buf, name) {
            continue;
        }
        if name.eq_ignore_ascii_case(b"te") && !value.eq_ignore_ascii_case(b"trailers") {
            continue;
        }
        if name.eq_ignore_ascii_case(b"te") {
            scratch.push_raw(b"te", b"trailers")?;
        } else {
            scratch.push_raw_lowercase_name(name, value)?;
        }
    }

    let head = validate_h2_request(&scratch, &config.header_security)?;

    Ok(H2cUpgrade { consumed: outcome.consumed, settings_payload, head, scratch })
}
