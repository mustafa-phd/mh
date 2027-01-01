//! RFC 9209 `Proxy-Status` HTTP header field parser and encoder.
//!
//! Provides a fast single-pass RFC 9209 / RFC 9651 Structured Field List parser and transactional
//! encoder shared across HTTP/1.1, HTTP/2, and HTTP/3 (including MASQUE) crates.
//!
//! ```
//! # #[cfg(feature = "alloc")]
//! # {
//! use marbhttp_header_secure::proxy_status::{encode_proxy_status, parse_proxy_status, ProxyErrorType, ProxyStatusEntry};
//! let entry = ProxyStatusEntry::with_token("edge-proxy")
//!     .with_error(ProxyErrorType::ConnectionTimeout)
//!     .with_next_hop("192.0.2.1:443");
//! let mut wire = Vec::new();
//! encode_proxy_status(core::slice::from_ref(&entry), &mut wire).unwrap();
//! let parsed = parse_proxy_status(&wire).unwrap();
//! assert_eq!(parsed.len(), 1);
//! assert_eq!(parsed[0].error, Some(ProxyErrorType::ConnectionTimeout));
//! assert_eq!(parsed[0].recommended_status_code(), 504);
//! # }
//! ```

#[cfg(feature = "alloc")]
use alloc::{borrow::Cow, string::String, vec::Vec};
use core::fmt;

use crate::SinkOverflow;
#[cfg(feature = "alloc")]
use crate::{
    as_dyn_sink, base64,
    priority::sfv::{self, BareItem, ParamEntry, SfvError},
    write_atomic, Aligned64, ByteSink,
};

/// Lowercase HTTP header name for RFC 9209 `Proxy-Status`.
pub const PROXY_STATUS_HEADER: &[u8] = b"proxy-status";
/// Maximum number of `Proxy-Status` hops accepted by [`parse_proxy_status`] (RFC 9209).
pub const MAX_PROXY_STATUS_ENTRIES: usize = 64;
/// Maximum total `Proxy-Status` header value length in bytes accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_HEADER_LEN: usize = 8192;
/// Maximum number of Structured Field parameters per `Proxy-Status` hop accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_PARAMS: usize = 16;
/// Maximum raw byte length of a single `Proxy-Status` proxy identifier or parameter value accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_PARAM_LEN: usize = 1024;

/// Error returned when parsing or encoding an RFC 9209 `Proxy-Status` header value.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyStatusError {
    /// Header value or entry violated RFC 9209 / RFC 9651 syntax or anti-DoS bounds.
    InvalidHeaderValue,
    /// Output [`crate::ByteSink`] did not have enough space for the encoded header value.
    BufferTooSmall,
}

impl fmt::Display for ProxyStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            Self::InvalidHeaderValue => "invalid RFC 9209 Proxy-Status header value",
            Self::BufferTooSmall => "output buffer too small for Proxy-Status encoding",
        })
    }
}

impl core::error::Error for ProxyStatusError {}

impl From<SinkOverflow> for ProxyStatusError {
    #[inline]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
const fn map_sfv_err(err: SfvError) -> ProxyStatusError {
    match err {
        SfvError::Overflow => ProxyStatusError::BufferTooSmall,
        _ => ProxyStatusError::InvalidHeaderValue,
    }
}

macro_rules! define_proxy_errors {
    ($($var:ident => ($tok:literal, $code:literal);)*) => {
        /// RFC 9209 §2.3 standard `Proxy-Status` `error` parameter tokens and recommended HTTP status mappings.
        #[repr(u8)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ProxyErrorType {
            $(#[doc = concat!("RFC 9209 §2.3 `", $tok, "` (recommended HTTP `", stringify!($code), "`).")] $var,)*
        }
        const PROXY_ERROR_TABLE: &[(&str, u16)] = &[$(($tok, $code),)*];
        impl ProxyErrorType {
            #[inline(always)]
            fn from_token_str(token: &str) -> Option<Self> {
                if !(9..=34).contains(&token.len()) {
                    return None;
                }
                match token {
                    $($tok => Some(Self::$var),)*
                    _ => None,
                }
            }
        }
    };
}

define_proxy_errors! {
    DnsTimeout => ("dns_timeout", 504); DnsError => ("dns_error", 502); DestinationNotFound => ("destination_not_found", 500);
    DestinationUnavailable => ("destination_unavailable", 503); DestinationIpProhibited => ("destination_ip_prohibited", 403);
    DestinationIpUnroutable => ("destination_ip_unroutable", 502); ConnectionRefused => ("connection_refused", 502);
    ConnectionTerminated => ("connection_terminated", 502); ConnectionTimeout => ("connection_timeout", 504);
    ConnectionReadTimeout => ("connection_read_timeout", 504); ConnectionWriteTimeout => ("connection_write_timeout", 504);
    ConnectionLimitReached => ("connection_limit_reached", 503); TlsProtocolError => ("tls_protocol_error", 502);
    TlsCertificateError => ("tls_certificate_error", 502); HttpRequestDenied => ("http_request_denied", 403);
    HttpRequestError => ("http_request_error", 400); HttpResponseIncomplete => ("http_response_incomplete", 502);
    HttpResponseHeaderSectionSize => ("http_response_header_section_size", 502); HttpResponseHeaderSize => ("http_response_header_size", 502);
    HttpResponseBodySize => ("http_response_body_size", 502); HttpResponseTrailerSectionSize => ("http_response_trailer_section_size", 502);
    HttpResponseTrailerSize => ("http_response_trailer_size", 502); HttpResponseTransferCoding => ("http_response_transfer_coding", 502);
    HttpResponseContentCoding => ("http_response_content_coding", 502); HttpResponseTimeout => ("http_response_timeout", 504);
    HttpUpgradeFailed => ("http_upgrade_failed", 502); HttpProtocolError => ("http_protocol_error", 502);
    ProxyInternalResponse => ("proxy_internal_response", 500); ProxyInternalError => ("proxy_internal_error", 500);
    ProxyConfigurationError => ("proxy_configuration_error", 500); ProxyLoopDetected => ("proxy_loop_detected", 502);
}

impl ProxyErrorType {
    /// Returns the RFC 9209 §2.3 wire token string for this proxy error type in O(1).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        PROXY_ERROR_TABLE[self as usize].0
    }
    /// Returns the RFC 9209 §2.3 wire token bytes for this proxy error type in O(1).
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
    /// Parses an RFC 9209 §2.3 wire token into a [`ProxyErrorType`], returning `None` for unknown extension tokens.
    #[inline]
    pub fn from_token(token: &[u8]) -> Option<Self> {
        if !(9..=34).contains(&token.len()) {
            return None;
        }
        core::str::from_utf8(token).ok().and_then(Self::from_token_str)
    }
    /// Returns the RFC 9209 §2.3 recommended HTTP status code (`400`, `403`, `500`, `502`, `503`, or `504`) in O(1).
    #[inline]
    pub const fn recommended_status_code(self) -> u16 {
        PROXY_ERROR_TABLE[self as usize].1
    }
    /// Returns the RFC 9209 §2.3 recommended HTTP status code as an ASCII byte slice (e.g. `b"502"`) in O(1).
    #[inline]
    pub const fn recommended_status_bytes(self) -> &'static [u8] {
        match self.recommended_status_code() {
            400 => b"400",
            403 => b"403",
            500 => b"500",
            503 => b"503",
            504 => b"504",
            _ => b"502",
        }
    }
}

impl fmt::Display for ProxyErrorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(feature = "alloc")]
/// RFC 9209 §2 proxy identifier in a `Proxy-Status` Structured Field List member (either a Token or String).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProxyId<'a> {
    /// RFC 9651 Token proxy identifier (e.g. `example-proxy`).
    Token(Cow<'a, str>),
    /// RFC 9651 String proxy identifier (e.g. `"Example Proxy"`).
    String(Cow<'a, str>),
}

#[cfg(feature = "alloc")]
impl<'a> ProxyId<'a> {
    /// Returns the proxy identifier as a string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Token(s) | Self::String(s) => s.as_ref(),
        }
    }
}

#[cfg(feature = "alloc")]
/// A single hop entry in an RFC 9209 `Proxy-Status` Structured Field List.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProxyStatusEntry<'a> {
    /// Proxy identifier (RFC 9651 Token or String).
    pub proxy: ProxyId<'a>,
    /// RFC 9209 §2.1.1 `error` parameter (standard [`ProxyErrorType`] token, if present and recognized).
    pub error: Option<ProxyErrorType>,
    /// RFC 9209 §2.1.2 `next-hop` parameter (hostname, IP, or `host:port`).
    pub next_hop: Option<Cow<'a, str>>,
    /// RFC 9209 §2.1.3 `next-protocol` parameter (raw ALPN protocol identifier bytes, wire-encoded as an SFV Byte Sequence).
    pub next_protocol: Option<Cow<'a, [u8]>>,
    /// RFC 9209 §2.1.4 `received-status` parameter (HTTP status code received from the next hop, `100..=999`).
    pub received_status: Option<u16>,
    /// RFC 9209 §2.1.5 `details` parameter (human-readable diagnostic string).
    pub details: Option<Cow<'a, str>>,
    /// RFC 9209 §2.3.2 `rcode` extra parameter for `dns_error` (e.g. `"NXDOMAIN"`, `"SERVFAIL"`).
    pub rcode: Option<Cow<'a, str>>,
}

#[cfg(feature = "alloc")]
const PS_TOK_START: u8 = 1 << 0;
#[cfg(feature = "alloc")]
const PS_TOK: u8 = 1 << 1;
#[cfg(feature = "alloc")]
const PS_KEY_START: u8 = 1 << 2;
#[cfg(feature = "alloc")]
const PS_KEY: u8 = 1 << 3;
#[cfg(feature = "alloc")]
const PS_QSTR: u8 = 1 << 4;
#[cfg(feature = "alloc")]
const PS_B64: u8 = 1 << 5;

#[cfg(feature = "alloc")]
const fn mask_if(cond: bool, bit: u8) -> u8 {
    if cond {
        bit
    } else {
        0
    }
}

#[cfg(feature = "alloc")]
static PS_LUT: Aligned64<[u8; 256]> = Aligned64({
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = mask_if(b.is_ascii_alphabetic() || b == b'*', PS_TOK_START)
            | mask_if(b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b':' | b'/'), PS_TOK)
            | mask_if(b.is_ascii_lowercase() || b == b'*', PS_KEY_START)
            | mask_if(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*'), PS_KEY)
            | mask_if(matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\', PS_QSTR)
            | mask_if(b.is_ascii_alphanumeric() || b == b'+' || b == b'/', PS_B64);
        i += 1;
    }
    t
});

#[cfg(feature = "alloc")]
fn is_sfv_token_str(s: &str) -> bool {
    let Some((&first, rest)) = s.as_bytes().split_first() else {
        return false;
    };
    (PS_LUT.0[first as usize] & PS_TOK_START) != 0 && rest.iter().all(|&c| (PS_LUT.0[c as usize] & PS_TOK) != 0)
}

#[cfg(feature = "alloc")]
impl<'a> ProxyStatusEntry<'a> {
    /// Creates a new [`ProxyStatusEntry`], choosing [`ProxyId::Token`] when `proxy` is a valid RFC 9651 Token and [`ProxyId::String`] otherwise.
    #[inline]
    pub fn new(proxy: impl Into<Cow<'a, str>>) -> Self {
        let proxy = proxy.into();
        Self::from_id(if is_sfv_token_str(proxy.as_ref()) { ProxyId::Token(proxy) } else { ProxyId::String(proxy) })
    }
    /// Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::Token`].
    #[inline]
    pub fn with_token(token: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::Token(token.into()))
    }
    /// Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::String`].
    #[inline]
    pub fn with_string(name: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::String(name.into()))
    }
    const fn from_id(proxy: ProxyId<'a>) -> Self {
        Self { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None }
    }
    /// Sets the RFC 9209 `error` parameter.
    #[inline]
    pub const fn with_error(mut self, v: ProxyErrorType) -> Self {
        self.error = Some(v);
        self
    }
    /// Sets the RFC 9209 `received-status` parameter (`100..=999`).
    #[inline]
    pub const fn with_received_status(mut self, v: u16) -> Self {
        self.received_status = Some(v);
        self
    }
    /// Sets the RFC 9209 `next-hop` parameter.
    #[inline]
    pub fn with_next_hop(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.next_hop = Some(v.into());
        self
    }
    /// Sets the RFC 9209 `next-protocol` parameter (raw ALPN bytes, e.g. `b"h3"`).
    #[inline]
    pub fn with_next_protocol(mut self, v: impl Into<Cow<'a, [u8]>>) -> Self {
        self.next_protocol = Some(v.into());
        self
    }
    /// Sets the RFC 9209 `details` parameter.
    #[inline]
    pub fn with_details(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.details = Some(v.into());
        self
    }
    /// Sets the RFC 9209 §2.3.2 `rcode` parameter (for `dns_error`).
    #[inline]
    pub fn with_rcode(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.rcode = Some(v.into());
        self
    }
    /// Returns the RFC 9209 recommended HTTP status code for [`Self::error`], defaulting to `502` when no error is set.
    #[inline]
    pub const fn recommended_status_code(&self) -> u16 {
        if let Some(err) = self.error {
            err.recommended_status_code()
        } else {
            502
        }
    }
    /// Returns the RFC 9209 recommended HTTP status code bytes for [`Self::error`], defaulting to `b"502"` when no error is set.
    #[inline]
    pub const fn recommended_status_bytes(&self) -> &'static [u8] {
        if let Some(err) = self.error {
            err.recommended_status_bytes()
        } else {
            b"502"
        }
    }
}

#[cfg(feature = "alloc")]
fn encode_proxy_status_entry_into(entry: &ProxyStatusEntry<'_>, sink: &mut dyn ByteSink) -> Result<(), ProxyStatusError> {
    let bare = match &entry.proxy {
        ProxyId::Token(s) => BareItem::Token(s.as_bytes()),
        ProxyId::String(s) => BareItem::String(s.as_bytes()),
    };
    let mut stack_b64 = [0u8; 64];
    let mut heap_b64 = Vec::new();
    let mut params: [ParamEntry<'_>; 6] = [(b"", BareItem::Boolean(false)); 6];
    let mut n_params = 0usize;
    let mut push = |k: &'static [u8], v| {
        params[n_params] = (k, v);
        n_params += 1;
    };
    if let Some(err) = entry.error {
        push(b"error", BareItem::Token(err.as_bytes()));
    }
    if let Some(ref next_hop) = entry.next_hop {
        push(b"next-hop", BareItem::String(next_hop.as_bytes()));
    }
    if let Some(ref next_proto) = entry.next_protocol {
        let raw = next_proto.as_ref();
        let b64_slice: &[u8] = if raw.is_empty() {
            b""
        } else if raw.len() <= 48 {
            let written = base64::encode_standard(raw, &mut stack_b64);
            &stack_b64[..written]
        } else {
            let b64_len = raw.len().div_ceil(3).checked_mul(4).ok_or(ProxyStatusError::InvalidHeaderValue)?;
            heap_b64.resize(b64_len, 0);
            let written = base64::encode_standard(raw, &mut heap_b64);
            &heap_b64[..written]
        };
        push(b"next-protocol", BareItem::ByteSequence(b64_slice));
    }
    if let Some(status) = entry.received_status {
        if !(100..=999).contains(&status) {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
        push(b"received-status", BareItem::Integer(status as i64));
    }
    if let Some(ref details) = entry.details {
        push(b"details", BareItem::String(details.as_bytes()));
    }
    if let Some(ref rcode) = entry.rcode {
        push(b"rcode", BareItem::String(rcode.as_bytes()));
    }
    sfv::encode_item(bare, &params[..n_params], sink).map_err(map_sfv_err)?;
    Ok(())
}

#[cfg(feature = "alloc")]
#[inline(never)]
fn encode_proxy_status_dyn(entries: &[ProxyStatusEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, ProxyStatusError> {
    if entries.is_empty() {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    write_atomic(out, |sink| {
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                sink.try_extend_from_slice(b", ")?;
            }
            encode_proxy_status_entry_into(entry, sink)?;
        }
        Ok(())
    })
}

#[cfg(feature = "alloc")]
/// Transactionally encodes a single [`ProxyStatusEntry`] as an RFC 9209 / RFC 9651 Structured Field Item into `out`.
#[inline(always)]
pub fn encode_proxy_status_entry<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<usize, ProxyStatusError> {
    encode_proxy_status_dyn(core::slice::from_ref(entry), &mut as_dyn_sink(out))
}

#[cfg(feature = "alloc")]
/// Transactionally encodes a non-empty slice of [`ProxyStatusEntry`] hops as an RFC 9209 `Proxy-Status` Structured Field List into `out`.
#[inline(always)]
pub fn encode_proxy_status<S: ByteSink + ?Sized>(entries: &[ProxyStatusEntry<'_>], out: &mut S) -> Result<usize, ProxyStatusError> {
    encode_proxy_status_dyn(entries, &mut as_dyn_sink(out))
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_token<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<&'a str, ProxyStatusError> {
    let start = *i;
    let rest = &b[start..];
    let (&first, tail) = rest.split_first().ok_or(ProxyStatusError::InvalidHeaderValue)?;
    if (PS_LUT.0[first as usize] & PS_TOK_START) == 0 {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let mut n = 1usize;
    for &c in tail {
        if (PS_LUT.0[c as usize] & PS_TOK) == 0 {
            break;
        }
        n += 1;
    }
    if CHECK_LEN && n > MAX_PROXY_STATUS_PARAM_LEN {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let end = start + n;
    *i = end;
    Ok(&s[start..end])
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_parse_string_escaped<'a>(b: &[u8], i: &mut usize, start: usize, first_esc: usize, check_len: bool) -> Result<Cow<'a, str>, ProxyStatusError> {
    let mut j = first_esc;
    while j < b.len() {
        let c = b[j];
        if (PS_LUT.0[c as usize] & PS_QSTR) != 0 {
            j += 1;
        } else if c == b'"' {
            if check_len && j - start > MAX_PROXY_STATUS_PARAM_LEN {
                return Err(ProxyStatusError::InvalidHeaderValue);
            }
            *i = j + 1;
            let mut out = String::with_capacity(j - start);
            let mut k = start;
            while k < j {
                if b[k] == b'\\' {
                    k += 1;
                }
                out.push(b[k] as char);
                k += 1;
            }
            return Ok(Cow::Owned(out));
        } else if c == b'\\' {
            j += 1;
            if j >= b.len() || !matches!(b[j], b'"' | b'\\') {
                return Err(ProxyStatusError::InvalidHeaderValue);
            }
            j += 1;
        } else {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
    }
    Err(ProxyStatusError::InvalidHeaderValue)
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_scan_qstr_fast(rest: &[u8]) -> usize {
    let mut j = 0usize;
    for &c in rest.as_chunks::<8>().0 {
        let w = u64::from_ne_bytes(c);
        let oob = (w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080;
        let q = w ^ 0x2222_2222_2222_2222;
        let eq_q = q.wrapping_sub(0x0101_0101_0101_0101) & !q & 0x8080_8080_8080_8080;
        let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let eq_bs = bs.wrapping_sub(0x0101_0101_0101_0101) & !bs & 0x8080_8080_8080_8080;
        if (oob | eq_q | eq_bs) != 0 {
            break;
        }
        j += 8;
    }
    for &c in &rest[j..] {
        if (PS_LUT.0[c as usize] & PS_QSTR) == 0 {
            break;
        }
        j += 1;
    }
    j
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_string<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<Cow<'a, str>, ProxyStatusError> {
    let open = *i;
    if b.get(open) != Some(&b'"') {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let start = open + 1;
    let rest = &b[start..];
    let rel = ps_scan_qstr_fast(rest);
    let Some(&term) = rest.get(rel) else {
        return Err(ProxyStatusError::InvalidHeaderValue);
    };
    let end = start + rel;
    if term == b'"' {
        if CHECK_LEN && rel > MAX_PROXY_STATUS_PARAM_LEN {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
        *i = end + 1;
        return Ok(Cow::Borrowed(&s[start..end]));
    }
    if term == b'\\' {
        return ps_parse_string_escaped(b, i, start, end, CHECK_LEN);
    }
    Err(ProxyStatusError::InvalidHeaderValue)
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_tok_or_str<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<(bool, Cow<'a, str>), ProxyStatusError> {
    match b.get(*i) {
        Some(b'"') => Ok((false, ps_parse_string::<CHECK_LEN>(s, b, i)?)),
        Some(&c) if (PS_LUT.0[c as usize] & PS_TOK_START) != 0 => Ok((true, Cow::Borrowed(ps_parse_token::<CHECK_LEN>(s, b, i)?))),
        _ => Err(ProxyStatusError::InvalidHeaderValue),
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_status_int(b: &[u8], i: &mut usize) -> Result<u16, ProxyStatusError> {
    let rest = b.get(*i..).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    let Some(&[d0, d1, d2]) = rest.first_chunk::<3>() else {
        return Err(ProxyStatusError::InvalidHeaderValue);
    };
    if !matches!(d0, b'1'..=b'9') || !d1.is_ascii_digit() || !d2.is_ascii_digit() || matches!(rest.get(3), Some(b'0'..=b'9' | b'.')) {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    *i += 3;
    Ok(((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16))
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_parse_next_proto_b64<'a>(b: &[u8], i: &mut usize, check_len: bool) -> Result<Cow<'a, [u8]>, ProxyStatusError> {
    *i += 1;
    let bstart = *i;
    while *i < b.len() && (PS_LUT.0[b[*i] as usize] & PS_B64) != 0 {
        *i += 1;
    }
    let mut pad = 0usize;
    while *i < b.len() && b[*i] == b'=' && pad < 2 {
        *i += 1;
        pad += 1;
    }
    if b.get(*i) != Some(&b':') {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let raw = &b[bstart..*i];
    *i += 1;
    if check_len && raw.len() > MAX_PROXY_STATUS_PARAM_LEN {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    if raw.is_empty() {
        return Ok(Cow::Borrowed(&[]));
    }
    if (raw.len() & 3) != 0 {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let mut decoded = alloc::vec![0u8; (raw.len() / 4) * 3];
    let (dec_len, bad) = base64::decode_standard_ct(raw, &mut decoded).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    if bad != 0 {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    decoded.truncate(dec_len);
    Ok(Cow::Owned(decoded))
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_skip_unknown_bare(b: &[u8], i: &mut usize) -> Result<(), ProxyStatusError> {
    let start = *i;
    let first = *b.get(start).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    let mut end = start + 1;
    if first == b'"' || (first == b'%' && b.get(start + 1) == Some(&b'"')) {
        if first == b'%' {
            end += 1;
        }
        while end < b.len() {
            if b[end] == b'\\' && first == b'"' {
                end += 2;
            } else if b[end] == b'"' {
                end += 1;
                break;
            } else {
                end += 1;
            }
        }
        if end > b.len() || b.get(end - 1) != Some(&b'"') {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
    } else if first == b':' {
        while end < b.len() && b[end] != b':' {
            end += 1;
        }
        if end >= b.len() {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
        end += 1;
    } else {
        while end < b.len() && !matches!(b[end], b';' | b',' | b' ' | b'\t') {
            end += 1;
        }
    }
    sfv::parse_item(&b[start..end]).map_err(map_sfv_err)?;
    *i = end;
    Ok(())
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_skip_unknown_param(b: &[u8], i: &mut usize, k0: u8) -> Result<(), ProxyStatusError> {
    if (PS_LUT.0[k0 as usize] & PS_KEY_START) == 0 {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let start = *i;
    let mut j = start + 1;
    while j < b.len() && (PS_LUT.0[b[j] as usize] & PS_KEY) != 0 {
        j += 1;
    }
    let key = &b[start..j];
    *i = j;
    if b.get(j) == Some(&b'=') {
        *i = j + 1;
        ps_skip_unknown_bare(b, i)
    } else if matches!(key, b"error" | b"next-hop" | b"next-protocol" | b"received-status" | b"details" | b"rcode") {
        Err(ProxyStatusError::InvalidHeaderValue)
    } else {
        Ok(())
    }
}

#[cfg(feature = "alloc")]
#[inline]
fn parse_proxy_status_inner<const CHECK_LEN: bool>(s: &str) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i] == b' ' {
        i += 1;
    }
    if i >= b.len() {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let mut entries = Vec::with_capacity(if b.len() <= 64 { 1 } else { 2 });
    loop {
        if entries.len() >= MAX_PROXY_STATUS_ENTRIES {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
        let (is_token, proxy_name) = ps_parse_tok_or_str::<CHECK_LEN>(s, b, &mut i)?;
        entries.push(ProxyStatusEntry::from_id(if is_token { ProxyId::Token(proxy_name) } else { ProxyId::String(proxy_name) }));
        let Some(entry) = entries.last_mut() else {
            return Err(ProxyStatusError::InvalidHeaderValue);
        };
        let mut param_count = 0usize;
        while i < b.len() && b[i] == b';' {
            i += 1;
            if i < b.len() && b[i] == b' ' {
                i += 1;
                while i < b.len() && b[i] == b' ' {
                    i += 1;
                }
            }
            let krest = &b[i..];
            let Some(&k0) = krest.first() else {
                return Err(ProxyStatusError::InvalidHeaderValue);
            };
            param_count += 1;
            if param_count > MAX_PROXY_STATUS_PARAMS {
                return Err(ProxyStatusError::InvalidHeaderValue);
            }
            match (k0, krest.get(1).copied()) {
                (b'e', Some(b'r')) if krest.starts_with(b"error=") => {
                    i += 6;
                    entry.error = ProxyErrorType::from_token_str(ps_parse_token::<CHECK_LEN>(s, b, &mut i)?);
                }
                (b'r', Some(b'c')) if krest.starts_with(b"rcode=") => {
                    i += 6;
                    entry.rcode = Some(ps_parse_string::<CHECK_LEN>(s, b, &mut i)?);
                }
                (b'r', Some(b'e')) if krest.starts_with(b"received-status=") => {
                    i += 16;
                    entry.received_status = Some(ps_parse_status_int(b, &mut i)?);
                }
                (b'd', Some(b'e')) if krest.starts_with(b"details=") => {
                    i += 8;
                    entry.details = Some(ps_parse_string::<CHECK_LEN>(s, b, &mut i)?);
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-protocol=") => {
                    i += 14;
                    match b.get(i) {
                        Some(b':') => entry.next_protocol = Some(ps_parse_next_proto_b64(b, &mut i, CHECK_LEN)?),
                        Some(&c) if (PS_LUT.0[c as usize] & PS_TOK_START) != 0 => entry.next_protocol = Some(Cow::Borrowed(ps_parse_token::<CHECK_LEN>(s, b, &mut i)?.as_bytes())),
                        _ => return Err(ProxyStatusError::InvalidHeaderValue),
                    }
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-hop=") => {
                    i += 9;
                    entry.next_hop = Some(ps_parse_tok_or_str::<CHECK_LEN>(s, b, &mut i)?.1);
                }
                _ => ps_skip_unknown_param(b, &mut i, k0)?,
            }
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] != b',' {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
        i += 1;
        if i < b.len() && b[i] == b' ' {
            i += 1;
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
    }
    Ok(entries)
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn parse_proxy_status_long(s: &str) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    parse_proxy_status_inner::<true>(s)
}

#[cfg(feature = "alloc")]
/// Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass.
///
/// Extracts each proxy hop (Token or String) and known parameters (`error`, `next-hop`, `next-protocol`,
/// `received-status`, `details`, `rcode`), tolerating unknown extension parameters and unknown `error` tokens while
/// enforcing DoS bounds ([`MAX_PROXY_STATUS_HEADER_LEN`], [`MAX_PROXY_STATUS_ENTRIES`], [`MAX_PROXY_STATUS_PARAMS`],
/// [`MAX_PROXY_STATUS_PARAM_LEN`]).
pub fn parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    if header_value.len() > MAX_PROXY_STATUS_HEADER_LEN {
        return Err(ProxyStatusError::InvalidHeaderValue);
    }
    let s = core::str::from_utf8(header_value).map_err(|_| ProxyStatusError::InvalidHeaderValue)?;
    if header_value.len() <= MAX_PROXY_STATUS_PARAM_LEN {
        parse_proxy_status_inner::<false>(s)
    } else {
        parse_proxy_status_long(s)
    }
}
