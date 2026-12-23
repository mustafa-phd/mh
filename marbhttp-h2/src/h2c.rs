//! Cleartext HTTP/2 (`h2c`) support: prior-knowledge detection (RFC 9113 §3.4)
//! and HTTP/1.1 `Upgrade: h2c` validation & `HTTP2-Settings` decoding (RFC 7540 §3.2).

use alloc::vec::Vec;
use marbhttp_header::span::RequestN;
use marbhttp_header_secure::{validate_request_headers_strict, SecureMetadata, TE_TOKEN_CHARS};

use crate::conn::H2Config;
use crate::error::H2Error;
use crate::frame::{SettingsIter, CLIENT_PREFACE};
use crate::hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD};
use crate::validate::{validate_h2_request, H2RequestHead};

/// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// Result of inspecting the leading bytes of a cleartext TCP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CleartextProtocol {
    /// Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge, RFC 9113 §3.4).
    H2cPriorKnowledge,
    /// Leading bytes represent an HTTP/1.x request (not HTTP/2 prior knowledge).
    Http1,
    /// Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x; read more bytes.
    Incomplete,
    /// Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start (e.g. malformed `PRI` or binary/TLS).
    Invalid,
}

/// Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4).
///
/// Distinguishes the 24-byte HTTP/2 client connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`)
/// from HTTP/1.x requests, returning [`CleartextProtocol::Incomplete`] for partial preface prefixes
/// and [`CleartextProtocol::Invalid`] for malformed `PRI ` prefaces or non-token binary bytes.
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
            if buf.starts_with(b"PRI ") {
                return CleartextProtocol::Invalid;
            }
        } else {
            if CLIENT_PREFACE.starts_with(buf) {
                return CleartextProtocol::Incomplete;
            }
            if buf.starts_with(b"PRI ") {
                return CleartextProtocol::Invalid;
            }
        }
    }

    // Validate the leading HTTP/1.x method token bytes up to the first SP.
    for (idx, &b) in buf.iter().enumerate() {
        if b == b' ' {
            return if idx == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 };
        }
        if !TE_TOKEN_CHARS[b as usize] {
            return CleartextProtocol::Invalid;
        }
    }

    CleartextProtocol::Http1
}

/// RFC 4648 §5 base64url decoding lookup table (`0xFF` = invalid).
const B64URL_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        t[(b'A' as usize) + i] = i as u8;
        t[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        t[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    t[b'-' as usize] = 62;
    t[b'_' as usize] = 63;
    t
};

/// Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written.
///
/// Rejects `=` padding, standard base64 `+`/`/`, whitespace, any non-base64url byte,
/// invalid lengths (`len % 4 == 1`), and non-zero unused trailing bits.
pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let rem = input.len() & 3;
    if rem == 1 {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    let full_groups = input.len() / 4;
    let decoded_len = full_groups * 3 + if rem == 0 { 0 } else { rem - 1 };
    let start_len = out.len();
    out.reserve(decoded_len);

    let full_end = full_groups * 4;
    let mut i = 0usize;
    while i < full_end {
        let a = B64URL_DEC[input[i] as usize];
        let b = B64URL_DEC[input[i + 1] as usize];
        let c = B64URL_DEC[input[i + 2] as usize];
        let d = B64URL_DEC[input[i + 3] as usize];
        if (a | b | c | d) == 0xFF {
            out.truncate(start_len);
            return Err(H2Error::InvalidH2cUpgrade);
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }

    if rem == 2 {
        let a = B64URL_DEC[input[full_end] as usize];
        let b = B64URL_DEC[input[full_end + 1] as usize];
        if (a | b) == 0xFF || (b & 0x0F) != 0 {
            out.truncate(start_len);
            return Err(H2Error::InvalidH2cUpgrade);
        }
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = B64URL_DEC[input[full_end] as usize];
        let b = B64URL_DEC[input[full_end + 1] as usize];
        let c = B64URL_DEC[input[full_end + 2] as usize];
        if (a | b | c) == 0xFF || (c & 0x03) != 0 {
            out.truncate(start_len);
            return Err(H2Error::InvalidH2cUpgrade);
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }

    Ok(decoded_len)
}

/// Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1).
///
/// Decodes base64url (no padding) into `out`, enforces `decoded_len <= max_frame_size` and
/// `decoded_len % 6 == 0`, and validates every 6-byte `SETTINGS` parameter via [`SettingsIter`].
pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
    out.clear();
    let decoded_len = decode_base64url_no_pad(input, out)?;
    if decoded_len > max_frame_size as usize || !decoded_len.is_multiple_of(6) {
        out.clear();
        return Err(H2Error::FrameSizeError);
    }
    for item in SettingsIter::new(out) {
        item?;
    }
    Ok(())
}

/// Trims leading and trailing HTTP optional whitespace (`SP` / `HTAB`).
#[inline]
fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Strips `http://authority` from an absolute-form HTTP/1.1 target to yield an HTTP/2 `:path`.
#[inline]
fn http1_target_to_h2_path(target: &[u8]) -> &[u8] {
    if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        let rest = &target[7..];
        match rest.iter().position(|&b| b == b'/') {
            Some(pos) => &rest[pos..],
            None => b"/",
        }
    } else {
        target
    }
}

/// Returns `true` for HTTP/1.1 hop-by-hop or upgrade headers stripped when translating to HTTP/2.
#[inline]
fn is_stripped_upgrade_header(name_lower: &[u8]) -> bool {
    matches!(name_lower, b"connection" | b"upgrade" | b"http2-settings" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"host")
}

/// Pushes a `(name, value)` pair into `scratch` while enforcing `max_header_list_size`.
#[inline]
fn push_checked(scratch: &mut HeaderBlockScratch, name: &[u8], value: &[u8], list_size: &mut usize, max_list_size: usize) -> Result<(), H2Error> {
    let entry = name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
    let next = list_size.saturating_add(entry);
    if next > max_list_size {
        return Err(H2Error::HeaderListTooLarge);
    }
    *list_size = next;
    scratch.push_raw(name, value)
}

/// Validates a pre-parsed HTTP/1.1 request using `marbhttp-header-secure`, verifies `h2c` upgrade
/// invariants, decodes `HTTP2-Settings`, and translates the request head into `scratch`.
pub(crate) fn validate_and_extract_h2c_upgrade<const N: usize>(
    raw: &[u8], req: &RequestN<N>, prevalidated_host: Option<marbhttp_header_secure::Span>, config: &H2Config, settings_out: &mut Vec<u8>, scratch: &mut HeaderBlockScratch,
) -> Result<H2RequestHead, H2Error> {
    if !config.allow_h2c_upgrade {
        return Err(H2Error::H2cUpgradeDisabled);
    }

    // RFC 7540 §3.2 / RFC 9110 §7.8: Upgrade requires HTTP/1.1.
    if req.version != 1 {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    let host_span = match prevalidated_host {
        Some(h) => h,
        None => {
            let meta: SecureMetadata = validate_request_headers_strict(raw, req.headers_slice(), &config.header_security, Some(req.path), req.version, Some(req.method))?;
            meta.host.ok_or(H2Error::InvalidH2cUpgrade)?
        }
    };

    let method = req.method_slice(raw);
    if method == b"CONNECT" {
        return Err(H2Error::InvalidH2cUpgrade);
    }

    let mut has_conn_upgrade = false;
    let mut has_conn_settings = false;
    let mut has_upgrade_h2c = false;
    let mut http2_settings: Option<&[u8]> = None;

    for (name, value) in req.headers_iter(raw) {
        if name.eq_ignore_ascii_case(b"connection") {
            for tok in value.split(|&b| b == b',') {
                let t = trim_ows(tok);
                if t.eq_ignore_ascii_case(b"upgrade") {
                    has_conn_upgrade = true;
                } else if t.eq_ignore_ascii_case(b"http2-settings") {
                    has_conn_settings = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            for tok in value.split(|&b| b == b',') {
                let t = trim_ows(tok);
                if t.eq_ignore_ascii_case(b"h2") {
                    // Explicitly reject TLS-only `h2` upgrade token over cleartext.
                    return Err(H2Error::InvalidH2cUpgrade);
                }
                if t.eq_ignore_ascii_case(b"h2c") {
                    has_upgrade_h2c = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"http2-settings") {
            if http2_settings.is_some() {
                // RFC 7540 §3.2.1: MUST include exactly one HTTP2-Settings header field.
                return Err(H2Error::InvalidH2cUpgrade);
            }
            http2_settings = Some(trim_ows(value));
        }
    }

    if !has_conn_upgrade || !has_conn_settings || !has_upgrade_h2c {
        return Err(H2Error::InvalidH2cUpgrade);
    }
    let settings_b64 = http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?;
    decode_http2_settings(settings_b64, config.max_frame_size, settings_out)?;

    // Translate the validated HTTP/1.1 request into an HTTP/2 header block in `scratch`.
    scratch.clear();
    let mut list_size = 0usize;
    let max_list = config.max_header_list_size;

    let authority = host_span.as_slice(raw);
    let path = http1_target_to_h2_path(req.path_slice(raw));

    push_checked(scratch, b":method", method, &mut list_size, max_list)?;
    push_checked(scratch, b":scheme", b"http", &mut list_size, max_list)?;
    push_checked(scratch, b":authority", authority, &mut list_size, max_list)?;
    push_checked(scratch, b":path", path, &mut list_size, max_list)?;

    let mut stack_name = [0u8; 256];
    let mut heap_name = Vec::new();

    for (name, value) in req.headers_iter(raw) {
        let lower: &[u8] = if name.len() <= stack_name.len() {
            for (dst, &src) in stack_name[..name.len()].iter_mut().zip(name.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            &stack_name[..name.len()]
        } else {
            heap_name.clear();
            heap_name.extend(name.iter().map(u8::to_ascii_lowercase));
            &heap_name
        };

        if is_stripped_upgrade_header(lower) {
            continue;
        }
        if lower == b"te" {
            let trimmed = trim_ows(value);
            if trimmed.eq_ignore_ascii_case(b"trailers") {
                push_checked(scratch, b"te", b"trailers", &mut list_size, max_list)?;
            }
            continue;
        }
        push_checked(scratch, lower, trim_ows(value), &mut list_size, max_list)?;
    }

    validate_h2_request(scratch, &config.header_security)
}
