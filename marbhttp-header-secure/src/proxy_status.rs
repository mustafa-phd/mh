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

#[cfg(feature = "alloc")]
use crate::{
    as_dyn_sink, base64,
    priority::sfv::{self, BareItem, SfvError},
    scan_clean_quoted,
    sink::stage_atomic,
    skip_ows, ByteSink, CF_SFV_B64, CHAR_FLAGS,
};

crate::pub_consts! {
    "Lowercase HTTP header name for RFC 9209 `Proxy-Status`." => PROXY_STATUS_HEADER: &[u8] = b"proxy-status";
    "Maximum number of `Proxy-Status` hops accepted by [`parse_proxy_status`] (RFC 9209)." => MAX_PROXY_STATUS_ENTRIES: usize = 64;
    "Maximum total `Proxy-Status` header value length in bytes accepted by [`parse_proxy_status`]." => MAX_PROXY_STATUS_HEADER_LEN: usize = 8192;
    "Maximum number of Structured Field parameters per `Proxy-Status` hop accepted by [`parse_proxy_status`]." => MAX_PROXY_STATUS_PARAMS: usize = 16;
    "Maximum raw byte length of a single `Proxy-Status` proxy identifier or parameter value accepted by [`parse_proxy_status`]." => MAX_PROXY_STATUS_PARAM_LEN: usize = 1024;
}
crate::def_err_enum! {
    /// Error returned when parsing or encoding an RFC 9209 `Proxy-Status` header value.
    pub enum ProxyStatusError {
        InvalidHeaderValue => "invalid RFC 9209 Proxy-Status header value",
        BufferTooSmall => "output buffer too small for Proxy-Status encoding",
    }
}
crate::impl_from_sink_overflow!(ProxyStatusError => BufferTooSmall);
#[cfg(feature = "alloc")]
#[inline(always)]
const fn map_sfv_err(err: SfvError) -> ProxyStatusError {
    match err {
        SfvError::Overflow => ProxyStatusError::BufferTooSmall,
        _ => ProxyStatusError::InvalidHeaderValue,
    }
}
#[inline(always)]
const fn proxy_error_hash(b: &[u8]) -> usize {
    let n = b.len();
    let v = (b[0] as u32) | ((b[n - 5] as u32) << 8) | ((b[n - 8] as u32) << 16) | ((n as u32) << 24);
    (v.wrapping_mul(0xd22f_02f3) >> 26) as usize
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
        static PROXY_ERROR_HASH_TABLE: crate::Aligned64<[Option<ProxyErrorType>; 64]> = crate::Aligned64({
            let mut t = [None; 64];
            $(
                let h = proxy_error_hash($tok.as_bytes());
                assert!(t[h].is_none(), "ProxyErrorType hash collision");
                t[h] = Some(ProxyErrorType::$var);
            )*
            t
        });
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
    crate::pub_getters! {
        "Returns the RFC 9209 §2.3 wire token string for this proxy error type in O(1)." => const as_str(self) -> &'static str = PROXY_ERROR_TABLE[self as usize].0;
        "Returns the RFC 9209 §2.3 wire token bytes for this proxy error type in O(1)." => const as_bytes(self) -> &'static [u8] = self.as_str().as_bytes();
        "Returns the RFC 9209 §2.3 recommended HTTP status code (`400`, `403`, `500`, `502`, `503`, or `504`) in O(1)." => const recommended_status_code(self) -> u16 = PROXY_ERROR_TABLE[self as usize].1;
    }
    /// Parses an RFC 9209 §2.3 wire token into a [`ProxyErrorType`], returning `None` for unknown extension tokens.
    #[inline]
    pub fn from_token(token: &[u8]) -> Option<Self> {
        crate::ret_if!(!(9..=34).contains(&token.len()), None);
        let cand = PROXY_ERROR_HASH_TABLE[proxy_error_hash(token)]?;
        (cand.as_bytes() == token).then_some(cand)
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
crate::doc_struct! {
    /// A single hop entry in an RFC 9209 `Proxy-Status` Structured Field List.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct ProxyStatusEntry<'a> {
        "Proxy identifier (RFC 9651 Token or String)." => pub proxy: ProxyId<'a>,
        "RFC 9209 §2.1.1 `error` parameter (standard [`ProxyErrorType`] token, if present and recognized)." => pub error: Option<ProxyErrorType>,
        "RFC 9209 §2.1.2 `next-hop` parameter (hostname, IP, or `host:port`)." => pub next_hop: Option<Cow<'a, str>>,
        "RFC 9209 §2.1.3 `next-protocol` parameter (raw ALPN protocol identifier bytes, wire-encoded as an SFV Byte Sequence)." => pub next_protocol: Option<Cow<'a, [u8]>>,
        "RFC 9209 §2.1.4 `received-status` parameter (HTTP status code received from the next hop, `100..=999`)." => pub received_status: Option<u16>,
        "RFC 9209 §2.1.5 `details` parameter (human-readable diagnostic string)." => pub details: Option<Cow<'a, str>>,
        "RFC 9209 §2.3.2 `rcode` extra parameter for `dns_error` (e.g. `\"NXDOMAIN\"`, `\"SERVFAIL\"`)." => pub rcode: Option<Cow<'a, str>>,
    }
}
#[cfg(feature = "alloc")]
#[inline(always)]
const fn is_ps_tok_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'*'
}
#[cfg(feature = "alloc")]
#[inline(always)]
const fn is_ps_qstr(b: u8) -> bool {
    matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\'
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn is_ps_b64(b: u8) -> bool {
    (CHAR_FLAGS[b as usize] & CF_SFV_B64) != 0
}
#[cfg(feature = "alloc")]
fn is_sfv_token_str(s: &str) -> bool {
    sfv::scan_token_end(s.as_bytes(), 0) == Some(s.len())
}
#[cfg(feature = "alloc")]
impl<'a> ProxyStatusEntry<'a> {
    /// Creates a new [`ProxyStatusEntry`], choosing [`ProxyId::Token`] when `proxy` is a valid RFC 9651 Token and [`ProxyId::String`] otherwise.
    #[inline]
    pub fn new(proxy: impl Into<Cow<'a, str>>) -> Self {
        let proxy = proxy.into();
        Self::from_id(if is_sfv_token_str(proxy.as_ref()) { ProxyId::Token(proxy) } else { ProxyId::String(proxy) })
    }
    crate::pub_getters! {
        "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::Token`]." => fn with_token(token: impl Into<Cow<'a, str>>) -> Self = Self::from_id(ProxyId::Token(token.into()));
        "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::String`]." => fn with_string(name: impl Into<Cow<'a, str>>) -> Self = Self::from_id(ProxyId::String(name.into()));
    }
    const fn from_id(proxy: ProxyId<'a>) -> Self {
        Self { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None }
    }
    crate::const_setters! {
        /// Sets the RFC 9209 `error` parameter.
        with_error(v: ProxyErrorType) => error = Some(v),
        /// Sets the RFC 9209 `received-status` parameter (`100..=999`).
        with_received_status(v: u16) => received_status = Some(v),
    }
    crate::pub_getters! {
        "Sets the RFC 9209 `next-hop` parameter." => fn with_next_hop(mut self, v: impl Into<Cow<'a, str>>) -> Self = { self.next_hop = Some(v.into()); self };
        "Sets the RFC 9209 `next-protocol` parameter (raw ALPN bytes, e.g. `b\"h3\"`)." => fn with_next_protocol(mut self, v: impl Into<Cow<'a, [u8]>>) -> Self = { self.next_protocol = Some(v.into()); self };
        "Sets the RFC 9209 `details` parameter." => fn with_details(mut self, v: impl Into<Cow<'a, str>>) -> Self = { self.details = Some(v.into()); self };
        "Sets the RFC 9209 §2.3.2 `rcode` parameter (for `dns_error`)." => fn with_rcode(mut self, v: impl Into<Cow<'a, str>>) -> Self = { self.rcode = Some(v.into()); self };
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
#[inline]
fn write_ps_string_bounded(s: &str, sink: &mut dyn ByteSink) -> Result<(), ProxyStatusError> {
    crate::ensure!(s.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    let before = sink.len();
    sfv::write_bare_item(BareItem::String(s.as_bytes()), sink).map_err(map_sfv_err)?;
    crate::ensure!(sink.len().saturating_sub(before).saturating_sub(2) <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    Ok(())
}
#[cfg(feature = "alloc")]
#[inline]
fn write_ps_str_param(prefix: &[u8], val: &Option<Cow<'_, str>>, sink: &mut dyn ByteSink) -> Result<(), ProxyStatusError> {
    if let Some(s) = val {
        sink.try_extend_from_slice(prefix)?;
        write_ps_string_bounded(s, sink)?;
    }
    Ok(())
}
#[cfg(feature = "alloc")]
fn encode_proxy_status_entry_into(entry: &ProxyStatusEntry<'_>, sink: &mut dyn ByteSink) -> Result<(), ProxyStatusError> {
    match &entry.proxy {
        ProxyId::Token(s) => {
            crate::ensure!(s.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
            sfv::write_bare_item(BareItem::Token(s.as_bytes()), sink).map_err(map_sfv_err)?;
        }
        ProxyId::String(s) => write_ps_string_bounded(s, sink)?,
    }
    if let Some(err) = entry.error {
        sink.try_extend_from_slice(b";error=")?;
        sink.try_extend_from_slice(err.as_bytes())?;
    }
    write_ps_str_param(b";next-hop=", &entry.next_hop, sink)?;
    if let Some(ref next_proto) = entry.next_protocol {
        let raw = next_proto.as_ref();
        crate::ensure!(raw.len().div_ceil(3).saturating_mul(4) <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
        sink.try_extend_from_slice(b";next-protocol=:")?;
        let mut stack_b64 = [0u8; 64];
        for chunk in raw.chunks(48) {
            let written = base64::encode_standard(chunk, &mut stack_b64);
            sink.try_extend_from_slice(&stack_b64[..written])?;
        }
        sink.try_push(b':')?;
    }
    if let Some(status) = entry.received_status {
        crate::ensure!((100..=999).contains(&status), ProxyStatusError::InvalidHeaderValue);
        sink.try_extend_from_slice(b";received-status=")?;
        let d = [b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8];
        sink.try_extend_from_slice(&d)?;
    }
    write_ps_str_param(b";details=", &entry.details, sink)?;
    write_ps_str_param(b";rcode=", &entry.rcode, sink)
}
#[cfg(feature = "alloc")]
#[inline(never)]
fn encode_proxy_status_dyn(entries: &[ProxyStatusEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, ProxyStatusError> {
    crate::ensure!(!entries.is_empty() && entries.len() <= MAX_PROXY_STATUS_ENTRIES, ProxyStatusError::InvalidHeaderValue);
    stage_atomic::<256, ProxyStatusError>(out, entries.len().saturating_mul(64), |sink| {
        let start = sink.len();
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                sink.try_extend_from_slice(b", ")?;
            }
            encode_proxy_status_entry_into(entry, sink)?;
            crate::ensure!(sink.len() - start <= MAX_PROXY_STATUS_HEADER_LEN, ProxyStatusError::InvalidHeaderValue);
        }
        Ok(())
    })
}
#[cfg(feature = "alloc")]
crate::pub_getters! {
    #[inline(always)] fn encode_proxy_status_entry[S: ByteSink + ?Sized](entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<usize, ProxyStatusError> =>
        encode_proxy_status_dyn(core::slice::from_ref(entry), &mut as_dyn_sink(out)), "Transactionally encodes a single [`ProxyStatusEntry`] as an RFC 9209 / RFC 9651 Structured Field Item into `out`.";
}
#[cfg(feature = "alloc")]
crate::pub_getters! {
    #[inline(always)] fn encode_proxy_status[S: ByteSink + ?Sized](entries: &[ProxyStatusEntry<'_>], out: &mut S) -> Result<usize, ProxyStatusError> =>
        encode_proxy_status_dyn(entries, &mut as_dyn_sink(out)), "Transactionally encodes a non-empty slice of [`ProxyStatusEntry`] hops as an RFC 9209 `Proxy-Status` Structured Field List into `out`.";
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_token_bytes<'a, const CHECK_LEN: bool>(b: &'a [u8], i: &mut usize) -> Result<&'a [u8], ProxyStatusError> {
    let start = *i;
    let end = sfv::scan_token_end(b, start).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    crate::ensure!(!CHECK_LEN || end - start <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    *i = end;
    Ok(&b[start..end])
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_token<'a, const CHECK_LEN: bool>(b: &'a [u8], i: &mut usize) -> Result<&'a str, ProxyStatusError> {
    core::str::from_utf8(ps_parse_token_bytes::<CHECK_LEN>(b, i)?).map_err(|_| ProxyStatusError::InvalidHeaderValue)
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_parse_string_escaped<'a>(b: &[u8], i: &mut usize, start: usize, first_esc: usize, check_len: bool) -> Result<Cow<'a, str>, ProxyStatusError> {
    let mut j = first_esc;
    while j < b.len() {
        let c = b[j];
        if is_ps_qstr(c) {
            j += 1;
        } else if c == b'"' {
            crate::ensure!(!check_len || j - start <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
            *i = j + 1;
            let (mut out, mut k) = (String::with_capacity(j - start), start);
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
            crate::ensure!(j < b.len() && matches!(b[j], b'"' | b'\\'), ProxyStatusError::InvalidHeaderValue);
            j += 1;
        } else {
            return Err(ProxyStatusError::InvalidHeaderValue);
        }
    }
    Err(ProxyStatusError::InvalidHeaderValue)
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_string<'a, const CHECK_LEN: bool>(b: &'a [u8], i: &mut usize) -> Result<Cow<'a, str>, ProxyStatusError> {
    let open = *i;
    crate::ensure!(b.get(open) == Some(&b'"'), ProxyStatusError::InvalidHeaderValue);
    let start = open + 1;
    let end = scan_clean_quoted(b, start);
    let &term = b.get(end).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    if term == b'"' {
        crate::ensure!(!CHECK_LEN || end - start <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
        *i = end + 1;
        return core::str::from_utf8(&b[start..end]).map(Cow::Borrowed).map_err(|_| ProxyStatusError::InvalidHeaderValue);
    }
    crate::ensure!(term == b'\\', ProxyStatusError::InvalidHeaderValue);
    ps_parse_string_escaped(b, i, start, end, CHECK_LEN)
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_tok_or_str<'a, const CHECK_LEN: bool>(b: &'a [u8], i: &mut usize) -> Result<(bool, Cow<'a, str>), ProxyStatusError> {
    match b.get(*i) {
        Some(b'"') => Ok((false, ps_parse_string::<CHECK_LEN>(b, i)?)),
        Some(&c) if is_ps_tok_start(c) => Ok((true, Cow::Borrowed(ps_parse_token::<CHECK_LEN>(b, i)?))),
        _ => Err(ProxyStatusError::InvalidHeaderValue),
    }
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn ps_parse_status_int(b: &[u8], i: &mut usize) -> Result<u16, ProxyStatusError> {
    let rest = b.get(*i..).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    let &[d0, d1, d2] = rest.first_chunk::<3>().ok_or(ProxyStatusError::InvalidHeaderValue)?;
    crate::ensure!(matches!(d0, b'1'..=b'9') && d1.is_ascii_digit() && d2.is_ascii_digit() && !matches!(rest.get(3), Some(b'0'..=b'9' | b'.')), ProxyStatusError::InvalidHeaderValue);
    *i += 3;
    Ok(((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16))
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_parse_next_proto_b64<'a>(b: &[u8], i: &mut usize, check_len: bool) -> Result<Cow<'a, [u8]>, ProxyStatusError> {
    *i += 1;
    let bstart = *i;
    while *i < b.len() && is_ps_b64(b[*i]) {
        *i += 1;
    }
    let mut pad = 0usize;
    while *i < b.len() && b[*i] == b'=' && pad < 2 {
        (*i, pad) = (*i + 1, pad + 1);
    }
    crate::ensure!(b.get(*i) == Some(&b':'), ProxyStatusError::InvalidHeaderValue);
    let raw = &b[bstart..*i];
    *i += 1;
    crate::ensure!(!check_len || raw.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    crate::ret_if!(raw.is_empty(), Ok(Cow::Borrowed(&[])));
    crate::ensure!((raw.len() & 3) == 0, ProxyStatusError::InvalidHeaderValue);
    let max_dec = (raw.len() / 4) * 3;
    if max_dec <= 64 {
        let mut stack = [0u8; 64];
        let dec_len = base64::decode_standard_fast(raw, &mut stack).ok_or(ProxyStatusError::InvalidHeaderValue)?;
        let decoded = &stack[..dec_len];
        return Ok(match decoded {
            b"h2" => Cow::Borrowed(b"h2".as_slice()),
            b"h3" => Cow::Borrowed(b"h3".as_slice()),
            b"http/1.1" => Cow::Borrowed(b"http/1.1".as_slice()),
            b"http/1.0" => Cow::Borrowed(b"http/1.0".as_slice()),
            _ => Cow::Owned(decoded.to_vec()),
        });
    }
    let mut decoded = alloc::vec![0u8; max_dec];
    let dec_len = base64::decode_standard_fast(raw, &mut decoded).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    decoded.truncate(dec_len);
    Ok(Cow::Owned(decoded))
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn ps_skip_unknown_param(b: &[u8], i: &mut usize) -> Result<(), ProxyStatusError> {
    let start = *i;
    let end = sfv::scan_key_end(b, start).ok_or(ProxyStatusError::InvalidHeaderValue)?;
    let key = &b[start..end];
    *i = end;
    if b.get(end) == Some(&b'=') {
        *i = end + 1;
        sfv::parse_bare_item_at(b, i).map(|_| ()).map_err(map_sfv_err)
    } else {
        crate::ensure!(!matches!(key, b"error" | b"next-hop" | b"next-protocol" | b"received-status" | b"details" | b"rcode"), ProxyStatusError::InvalidHeaderValue);
        Ok(())
    }
}
#[cfg(feature = "alloc")]
#[inline]
fn parse_proxy_status_inner<'a, const CHECK_LEN: bool>(b: &'a [u8], mut on_entry: impl FnMut(ProxyStatusEntry<'a>)) -> Result<usize, ProxyStatusError> {
    let mut i = skip_ows(b, 0);
    crate::ensure!(i < b.len(), ProxyStatusError::InvalidHeaderValue);
    let mut count = 0usize;
    loop {
        crate::ensure!(count < MAX_PROXY_STATUS_ENTRIES, ProxyStatusError::InvalidHeaderValue);
        let (is_token, proxy_name) = ps_parse_tok_or_str::<CHECK_LEN>(b, &mut i)?;
        let mut entry = ProxyStatusEntry::from_id(if is_token { ProxyId::Token(proxy_name) } else { ProxyId::String(proxy_name) });
        let mut param_count = 0usize;
        while i < b.len() && b[i] == b';' {
            i += 1;
            while i < b.len() && b[i] == b' ' {
                i += 1;
            }
            let krest = &b[i..];
            let &k0 = krest.first().ok_or(ProxyStatusError::InvalidHeaderValue)?;
            param_count += 1;
            crate::ensure!(param_count <= MAX_PROXY_STATUS_PARAMS, ProxyStatusError::InvalidHeaderValue);
            match (k0, krest.get(1).copied()) {
                (b'e', Some(b'r')) if krest.starts_with(b"error=") => {
                    i += 6;
                    entry.error = ProxyErrorType::from_token(ps_parse_token_bytes::<CHECK_LEN>(b, &mut i)?);
                }
                (b'r', Some(b'c')) if krest.starts_with(b"rcode=") => {
                    i += 6;
                    entry.rcode = Some(ps_parse_string::<CHECK_LEN>(b, &mut i)?);
                }
                (b'r', Some(b'e')) if krest.starts_with(b"received-status=") => {
                    i += 16;
                    entry.received_status = Some(ps_parse_status_int(b, &mut i)?);
                }
                (b'd', Some(b'e')) if krest.starts_with(b"details=") => {
                    i += 8;
                    entry.details = Some(ps_parse_string::<CHECK_LEN>(b, &mut i)?);
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-protocol=") => {
                    i += 14;
                    match b.get(i) {
                        Some(b':') => entry.next_protocol = Some(ps_parse_next_proto_b64(b, &mut i, CHECK_LEN)?),
                        Some(&c) if is_ps_tok_start(c) => entry.next_protocol = Some(Cow::Borrowed(ps_parse_token_bytes::<CHECK_LEN>(b, &mut i)?)),
                        _ => return Err(ProxyStatusError::InvalidHeaderValue),
                    }
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-hop=") => {
                    i += 9;
                    entry.next_hop = Some(ps_parse_tok_or_str::<CHECK_LEN>(b, &mut i)?.1);
                }
                _ => ps_skip_unknown_param(b, &mut i)?,
            }
        }
        on_entry(entry);
        count += 1;
        i = skip_ows(b, i);
        crate::brk_if!(i >= b.len());
        crate::ensure!(b[i] == b',', ProxyStatusError::InvalidHeaderValue);
        i = skip_ows(b, i + 1);
        crate::ensure!(i < b.len(), ProxyStatusError::InvalidHeaderValue);
    }
    Ok(count)
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn parse_proxy_status_long<'a>(b: &'a [u8], on_entry: impl FnMut(ProxyStatusEntry<'a>)) -> Result<usize, ProxyStatusError> {
    parse_proxy_status_inner::<true>(b, on_entry)
}
#[cfg(feature = "alloc")]
/// Streaming single-pass RFC 9209 `Proxy-Status` parser that invokes `on_entry` for each hop without allocating a `Vec`.
pub fn parse_proxy_status_with<'a>(header_value: &'a [u8], on_entry: impl FnMut(ProxyStatusEntry<'a>)) -> Result<usize, ProxyStatusError> {
    crate::ensure!(header_value.len() <= MAX_PROXY_STATUS_HEADER_LEN, ProxyStatusError::InvalidHeaderValue);
    if header_value.len() <= MAX_PROXY_STATUS_PARAM_LEN {
        parse_proxy_status_inner::<false>(header_value, on_entry)
    } else {
        parse_proxy_status_long(header_value, on_entry)
    }
}
#[cfg(feature = "alloc")]
/// Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass.
///
/// Extracts each proxy hop (Token or String) and known parameters (`error`, `next-hop`, `next-protocol`,
/// `received-status`, `details`, `rcode`), tolerating unknown extension parameters and unknown `error` tokens while
/// enforcing DoS bounds ([`MAX_PROXY_STATUS_HEADER_LEN`], [`MAX_PROXY_STATUS_ENTRIES`], [`MAX_PROXY_STATUS_PARAMS`], [`MAX_PROXY_STATUS_PARAM_LEN`]).
pub fn parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    let mut entries = Vec::with_capacity(if header_value.len() <= 64 { 1 } else { 2 });
    parse_proxy_status_with(header_value, |entry| entries.push(entry))?;
    Ok(entries)
}
