//! RFC 9209 `Proxy-Status` HTTP header field parser and encoder.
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
    base64,
    priority::sfv::{self, BareItem, ListMember, SfvError},
    sink::stage_atomic,
    ByteSink,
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
crate::doc_err_enum! {
    /// Error returned when parsing or encoding an RFC 9209 `Proxy-Status` header value.
    #[non_exhaustive]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
    pub enum ProxyStatusError {
        InvalidHeaderValue => "invalid RFC 9209 Proxy-Status header value";
        BufferTooSmall => "output buffer too small for Proxy-Status encoding";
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
fn is_sfv_token_str(s: &str) -> bool {
    sfv::scan_token_end(s.as_bytes(), 0) == Some(s.len())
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
        #[inline] const as_str(self) -> &'static str => PROXY_ERROR_TABLE[self as usize].0, "Returns the RFC 9209 §2.3 wire token string for this proxy error type in O(1).";
        #[inline] const as_bytes(self) -> &'static [u8] => self.as_str().as_bytes(), "Returns the RFC 9209 §2.3 wire token bytes for this proxy error type in O(1).";
        #[inline] const recommended_status_code(self) -> u16 => PROXY_ERROR_TABLE[self as usize].1, "Returns the RFC 9209 §2.3 recommended HTTP status code (`400`, `403`, `500`, `502`, `503`, or `504`) in O(1).";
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
    crate::pub_getters! {
        #[inline] fn as_str(&self) -> &str => match self { Self::Token(s) | Self::String(s) => s.as_ref(), }, "Returns the proxy identifier as a string slice.";
    }
}
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
struct ProxyStatusExtensions<'a> {
    unknown_error: Option<Cow<'a, str>>,
    extra_params: Vec<(Cow<'a, str>, Option<Cow<'a, str>>)>,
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
        "Preserved RFC 9209 unknown `error` extension token and unknown extension parameters (boxed to keep common entries zero-alloc)." => extensions: Option<alloc::boxed::Box<ProxyStatusExtensions<'a>>>,
    }
}
#[cfg(feature = "alloc")]
impl<'a> ProxyStatusEntry<'a> {
    #[doc = "Creates a new [`ProxyStatusEntry`], choosing [`ProxyId::Token`] when `proxy` is a valid RFC 9651 Token and [`ProxyId::String`] otherwise."]
    #[inline]
    pub fn new(proxy: impl Into<Cow<'a, str>>) -> Self {
        let proxy = proxy.into();
        Self::from_id(if is_sfv_token_str(proxy.as_ref()) { ProxyId::Token(proxy) } else { ProxyId::String(proxy) })
    }
    crate::pub_getters! {
        #[inline] const fn recommended_status_code(&self) -> u16 =>
            if let Some(err) = self.error { err.recommended_status_code() } else { 502 }, "Returns the RFC 9209 recommended HTTP status code for [`Self::error`], defaulting to `502` when no error is set.";
        #[inline] const fn recommended_status_bytes(&self) -> &'static [u8] => if let Some(err) = self.error { err.recommended_status_bytes() } else { b"502" },
            "Returns the RFC 9209 recommended HTTP status code bytes for [`Self::error`], defaulting to `b\"502\"` when no error is set.";
        #[inline] fn with_token(token: impl Into<Cow<'a, str>>) -> Self => Self::from_id(ProxyId::Token(token.into())), "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::Token`].";
        #[inline] fn with_string(name: impl Into<Cow<'a, str>>) -> Self => Self::from_id(ProxyId::String(name.into())), "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::String`].";
        #[inline] fn unknown_error(&self) -> Option<&str> =>
            self.extensions.as_deref().and_then(|e| e.unknown_error.as_deref()), "Returns the preserved RFC 9209 unknown `error` extension token, if any.";
        #[inline] fn extra_params(&self) -> &[(Cow<'a, str>, Option<Cow<'a, str>>)] =>
            self.extensions.as_deref().map_or(&[], |e| e.extra_params.as_slice()), "Returns preserved RFC 9209 unknown extension parameters as `(key, optional_sfv_value)` pairs.";
    }
    #[doc = "Sets the RFC 9209 `next-hop` parameter."]
    #[inline]
    pub fn with_next_hop(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.next_hop = Some(v.into());
        self
    }
    #[doc = "Sets the RFC 9209 `next-protocol` parameter (raw ALPN bytes, e.g. `b\"h3\"`)."]
    #[inline]
    pub fn with_next_protocol(mut self, v: impl Into<Cow<'a, [u8]>>) -> Self {
        self.next_protocol = Some(v.into());
        self
    }
    #[doc = "Sets the RFC 9209 `details` parameter."]
    #[inline]
    pub fn with_details(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.details = Some(v.into());
        self
    }
    #[doc = "Sets the RFC 9209 §2.3.2 `rcode` parameter (for `dns_error`)."]
    #[inline]
    pub fn with_rcode(mut self, v: impl Into<Cow<'a, str>>) -> Self {
        self.rcode = Some(v.into());
        self
    }
    #[doc = "Sets an RFC 9209 unknown extension `error` token (clearing any standard [`Self::error`])."]
    #[inline]
    pub fn with_unknown_error(mut self, token: impl Into<Cow<'a, str>>) -> Self {
        self.error = None;
        self.extensions_mut().unknown_error = Some(token.into());
        self
    }
    #[doc = "Appends or updates a preserved RFC 9209 unknown extension parameter (`None` value encodes as bare boolean true `;key`)."]
    #[inline]
    pub fn with_extra_param(mut self, key: impl Into<Cow<'a, str>>, value: Option<Cow<'a, str>>) -> Self {
        self.set_extra_param(key.into(), value);
        self
    }
    #[inline]
    fn extensions_mut(&mut self) -> &mut ProxyStatusExtensions<'a> {
        self.extensions.get_or_insert_with(|| alloc::boxed::Box::new(ProxyStatusExtensions::default()))
    }
    #[inline]
    fn set_extra_param(&mut self, key: Cow<'a, str>, value: Option<Cow<'a, str>>) {
        let params = &mut self.extensions_mut().extra_params;
        if let Some(existing) = params.iter_mut().find(|(k, _)| k.as_ref() == key.as_ref()) {
            existing.1 = value;
        } else {
            params.push((key, value));
        }
    }
    #[inline]
    fn clear_unknown_error(&mut self) {
        if let Some(ext) = self.extensions.as_deref_mut() {
            ext.unknown_error = None;
            if ext.extra_params.is_empty() {
                self.extensions = None;
            }
        }
    }
    const fn from_id(proxy: ProxyId<'a>) -> Self {
        Self { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None, extensions: None }
    }
    crate::const_setters! {
        /// Sets the RFC 9209 `error` parameter.
        with_error(v: ProxyErrorType) => error = Some(v),
        /// Sets the RFC 9209 `received-status` parameter (`100..=999`).
        with_received_status(v: u16) => received_status = Some(v),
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
    } else if let Some(unk) = entry.unknown_error() {
        crate::ensure!(unk.len() <= MAX_PROXY_STATUS_PARAM_LEN && is_sfv_token_str(unk), ProxyStatusError::InvalidHeaderValue);
        sink.try_extend_from_slice(b";error=")?;
        sink.try_extend_from_slice(unk.as_bytes())?;
    }
    write_ps_str_param(b";next-hop=", &entry.next_hop, sink)?;
    if let Some(ref next_proto) = entry.next_protocol {
        let raw = next_proto.as_ref();
        crate::ensure!(raw.len().div_ceil(3).saturating_mul(4) <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
        sink.try_extend_from_slice(b";next-protocol=:")?;
        let _ = base64::encode_standard_into_sink(raw, sink)?;
        sink.try_push(b':')?;
    }
    if let Some(status) = entry.received_status {
        crate::ensure!((100..=999).contains(&status), ProxyStatusError::InvalidHeaderValue);
        sink.try_extend_from_slice(b";received-status=")?;
        let d = [b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8];
        sink.try_extend_from_slice(&d)?;
    }
    write_ps_str_param(b";details=", &entry.details, sink)?;
    write_ps_str_param(b";rcode=", &entry.rcode, sink)?;
    for (k, v) in entry.extra_params() {
        let kb = k.as_bytes();
        crate::ensure!(kb.len() <= MAX_PROXY_STATUS_PARAM_LEN && sfv::scan_key_end(kb, 0) == Some(kb.len()), ProxyStatusError::InvalidHeaderValue);
        sink.try_push(b';')?;
        sink.try_extend_from_slice(kb)?;
        if let Some(val) = v {
            let vb = val.as_bytes();
            crate::ensure!(vb.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
            let parsed = sfv::parse_item(vb).map_err(map_sfv_err)?;
            crate::ensure!(parsed.params.is_empty(), ProxyStatusError::InvalidHeaderValue);
            sink.try_push(b'=')?;
            sink.try_extend_from_slice(vb)?;
        }
    }
    Ok(())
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
crate::impl_encode_dyn! {
    "Transactionally encodes a single [`ProxyStatusEntry`] as an RFC 9209 / RFC 9651 Structured Field Item into `out`." =>
        pub fn encode_proxy_status_entry(entry: &ProxyStatusEntry<'_>) -> Result<usize, ProxyStatusError> => encode_proxy_status_dyn(core::slice::from_ref(entry));
    "Transactionally encodes a non-empty slice of [`ProxyStatusEntry`] hops as an RFC 9209 `Proxy-Status` Structured Field List into `out`." =>
        pub fn encode_proxy_status(entries: &[ProxyStatusEntry<'_>]) -> Result<usize, ProxyStatusError> => encode_proxy_status_dyn(entries);
}
#[cfg(feature = "alloc")]
#[inline]
fn decode_sfv_str<'a>(raw: &'a [u8]) -> Result<Cow<'a, str>, ProxyStatusError> {
    crate::ensure!(raw.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    crate::ret_if!(!raw.contains(&b'\\'), core::str::from_utf8(raw).map(Cow::Borrowed).map_err(|_| ProxyStatusError::InvalidHeaderValue));
    let mut buf = Vec::with_capacity(raw.len());
    sfv::unescape_string(raw, &mut buf).map_err(map_sfv_err)?;
    String::from_utf8(buf).map(Cow::Owned).map_err(|_| ProxyStatusError::InvalidHeaderValue)
}
#[cfg(feature = "alloc")]
#[inline]
fn ps_parse_token<'a>(raw: &'a [u8]) -> Result<Cow<'a, str>, ProxyStatusError> {
    crate::ensure!(raw.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    core::str::from_utf8(raw).map(Cow::Borrowed).map_err(|_| ProxyStatusError::InvalidHeaderValue)
}
#[cfg(feature = "alloc")]
#[inline]
fn decode_sfv_tok_or_str<'a>(bare: BareItem<'a>) -> Result<(bool, Cow<'a, str>), ProxyStatusError> {
    match bare {
        BareItem::Token(t) => Ok((true, ps_parse_token(t)?)),
        BareItem::String(raw) => Ok((false, decode_sfv_str(raw)?)),
        _ => Err(ProxyStatusError::InvalidHeaderValue),
    }
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn decode_next_proto_b64<'a>(raw: &[u8]) -> Result<Cow<'a, [u8]>, ProxyStatusError> {
    crate::ensure!(raw.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
    crate::ret_if!(raw.is_empty(), Ok(Cow::Borrowed(&[])));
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
fn encode_extra_param_val<'a>(val: BareItem<'a>) -> Result<Option<Cow<'a, str>>, ProxyStatusError> {
    match val {
        BareItem::Boolean(true) => Ok(None),
        BareItem::Boolean(false) => Ok(Some(Cow::Borrowed("?0"))),
        BareItem::Token(t) => Ok(Some(ps_parse_token(t)?)),
        other => {
            let wire_item = match other {
                BareItem::String(raw) => BareItem::RawString(raw),
                x => x,
            };
            let mut buf = Vec::with_capacity(16);
            sfv::write_bare_item(wire_item, &mut buf).map_err(map_sfv_err)?;
            crate::ensure!(buf.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
            String::from_utf8(buf).map(|s| Some(Cow::Owned(s))).map_err(|_| ProxyStatusError::InvalidHeaderValue)
        }
    }
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn parse_proxy_status_long<'a>(header_value: &'a [u8], on_entry: &mut dyn FnMut(ProxyStatusEntry<'a>)) -> Result<usize, ProxyStatusError> {
    crate::ensure!(header_value.len() <= MAX_PROXY_STATUS_HEADER_LEN, ProxyStatusError::InvalidHeaderValue);
    let (trimmed, mut count) = (crate::trim_ows(header_value), 0usize);
    for member in sfv::parse_list(trimmed) {
        crate::ensure!(count < MAX_PROXY_STATUS_ENTRIES, ProxyStatusError::InvalidHeaderValue);
        let ListMember::Item(item) = member.map_err(map_sfv_err)? else {
            return Err(ProxyStatusError::InvalidHeaderValue);
        };
        let (is_token, proxy_name) = decode_sfv_tok_or_str(item.bare)?;
        let mut entry = ProxyStatusEntry::from_id(if is_token { ProxyId::Token(proxy_name) } else { ProxyId::String(proxy_name) });
        let mut param_count = 0usize;
        for (key, val) in item.params.iter() {
            param_count += 1;
            crate::ensure!(param_count <= MAX_PROXY_STATUS_PARAMS, ProxyStatusError::InvalidHeaderValue);
            match key {
                b"error" => {
                    let BareItem::Token(tok) = val else { return Err(ProxyStatusError::InvalidHeaderValue) };
                    crate::ensure!(tok.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
                    if let Some(known) = ProxyErrorType::from_token(tok) {
                        entry.error = Some(known);
                        entry.clear_unknown_error();
                    } else {
                        entry.error = None;
                        entry.extensions_mut().unknown_error = Some(ps_parse_token(tok)?);
                    }
                }
                b"next-hop" => entry.next_hop = Some(decode_sfv_tok_or_str(val)?.1),
                b"next-protocol" => {
                    entry.next_protocol = Some(match val {
                        BareItem::ByteSequence(raw) => decode_next_proto_b64(raw)?,
                        BareItem::Token(tok) => {
                            crate::ensure!(tok.len() <= MAX_PROXY_STATUS_PARAM_LEN, ProxyStatusError::InvalidHeaderValue);
                            Cow::Borrowed(tok)
                        }
                        _ => return Err(ProxyStatusError::InvalidHeaderValue),
                    });
                }
                b"received-status" => {
                    let BareItem::Integer(v) = val else { return Err(ProxyStatusError::InvalidHeaderValue) };
                    crate::ensure!((100..=999).contains(&v), ProxyStatusError::InvalidHeaderValue);
                    entry.received_status = Some(v as u16);
                }
                b"details" => {
                    let BareItem::String(raw) = val else { return Err(ProxyStatusError::InvalidHeaderValue) };
                    entry.details = Some(decode_sfv_str(raw)?);
                }
                b"rcode" => {
                    let BareItem::String(raw) = val else { return Err(ProxyStatusError::InvalidHeaderValue) };
                    entry.rcode = Some(decode_sfv_str(raw)?);
                }
                other_key => {
                    let k = ps_parse_token(other_key)?;
                    let v = encode_extra_param_val(val)?;
                    entry.set_extra_param(k, v);
                }
            }
        }
        on_entry(entry);
        count += 1;
    }
    crate::ensure!(count > 0, ProxyStatusError::InvalidHeaderValue);
    Ok(count)
}
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub const PS_TOK_START: u8 = 2;
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub const PS_QSTR: u8 = 4;
#[cfg(feature = "alloc")]
#[doc(hidden)]
#[inline]
pub fn ps_scan_tok(b: &[u8]) -> usize {
    let Some((&first, tail)) = b.split_first() else { return 0 };
    crate::ret_if!(!first.is_ascii_alphabetic() && first != b'*', 0);
    let mut n = 1;
    for &c in tail {
        if (crate::CHAR_FLAGS_CONST[c as usize] & crate::CF_SFV_TOKEN) == 0 {
            break;
        }
        n += 1;
    }
    n
}
#[cfg(feature = "alloc")]
#[doc(hidden)]
#[inline(always)]
pub const fn swar_bad_qstr(w: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let non_ascii_or_del = (w | w.wrapping_add(LO)) & HI;
    let below_sp = w.wrapping_sub(0x2020_2020_2020_2020) & HI;
    let q = w ^ 0x2222_2222_2222_2222;
    let has_q = q.wrapping_sub(LO) & !q & HI;
    let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
    let has_bs = bs.wrapping_sub(LO) & !bs & HI;
    non_ascii_or_del | below_sp | has_q | has_bs
}
#[cfg(feature = "alloc")]
#[inline]
fn scan_clean_qstr(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let (chunks, rem) = b.as_chunks::<8>();
    for chunk in chunks {
        let bad = swar_bad_qstr(u64::from_le_bytes(*chunk));
        if bad != 0 {
            let off = (bad.trailing_zeros() >> 3) as usize;
            return (chunk[off] == b'"').then_some(i + off);
        }
        i += 8;
    }
    for &c in rem {
        crate::ret_if!(!(0x20..=0x7e).contains(&c) || c == b'"' || c == b'\\', (c == b'"').then_some(i));
        i += 1;
    }
    None
}
#[cfg(feature = "alloc")]
#[inline]
fn parse_proxy_status_fast_into<'a>(header_value: &'a [u8], mut push: impl FnMut(ProxyStatusEntry<'a>) -> bool) -> Option<usize> {
    crate::ret_if!(header_value.len() > MAX_PROXY_STATUS_PARAM_LEN, None);
    let s = core::str::from_utf8(header_value).ok()?;
    let (b, len) = (s.as_bytes(), s.len());
    let mut i = crate::_swar::skip_ows(b, 0);
    crate::ret_if!(i >= len, None);
    let mut count = 0usize;
    loop {
        crate::ret_if!(count >= MAX_PROXY_STATUS_ENTRIES, None);
        let proxy = if b[i] == b'"' {
            let k = scan_clean_qstr(&b[i + 1..])?;
            let val = &s[i + 1..i + 1 + k];
            i += k + 2;
            ProxyId::String(Cow::Borrowed(val))
        } else {
            let n = ps_scan_tok(&b[i..]);
            crate::ret_if!(n == 0, None);
            let val = &s[i..i + n];
            i += n;
            ProxyId::Token(Cow::Borrowed(val))
        };
        let mut entry = ProxyStatusEntry::from_id(proxy);
        let mut params = 0usize;
        while i < len && b[i] == b';' {
            i += 1;
            while i < len && b[i] == b' ' {
                i += 1;
            }
            params += 1;
            crate::ret_if!(params > MAX_PROXY_STATUS_PARAMS || i >= len, None);
            let rest = &b[i..];
            let qslot: Option<&mut Option<Cow<'_, str>>> = match rest[0] {
                b'e' if let Some(val) = rest.strip_prefix(b"error=") => {
                    let n = ps_scan_tok(val);
                    crate::ret_if!(n == 0, None);
                    entry.error = Some(ProxyErrorType::from_token(&val[..n])?);
                    i += 6 + n;
                    None
                }
                b'd' if rest.starts_with(b"details=") => {
                    i += 8;
                    Some(&mut entry.details)
                }
                b'r' if rest.starts_with(b"rcode=") => {
                    i += 6;
                    Some(&mut entry.rcode)
                }
                b'r' if let Some(val) = rest.strip_prefix(b"received-status=") => {
                    let &[d0, d1, d2] = val.first_chunk::<3>()?;
                    crate::ret_if!(!matches!(d0, b'1'..=b'9') || !d1.is_ascii_digit() || !d2.is_ascii_digit() || matches!(val.get(3), Some(b'0'..=b'9' | b'.')), None);
                    entry.received_status = Some(((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16));
                    i += 19;
                    None
                }
                b'n' if let Some(val) = rest.strip_prefix(b"next-protocol=") => {
                    if val.first() == Some(&b':') {
                        let inner = &val[1..];
                        let end = crate::_swar::find_byte_swar(inner, b':')?;
                        let raw_b64 = &inner[..end];
                        let decoded = match raw_b64 {
                            b"aDI=" => Cow::Borrowed(b"h2".as_slice()),
                            b"aDM=" => Cow::Borrowed(b"h3".as_slice()),
                            b"aHR0cC8xLjE=" => Cow::Borrowed(b"http/1.1".as_slice()),
                            b"aHR0cC8xLjA=" => Cow::Borrowed(b"http/1.0".as_slice()),
                            _ => decode_next_proto_b64(raw_b64).ok()?,
                        };
                        entry.next_protocol = Some(decoded);
                        i += 14 + end + 2;
                    } else {
                        let n = ps_scan_tok(val);
                        crate::ret_if!(n == 0, None);
                        entry.next_protocol = Some(Cow::Borrowed(&val[..n]));
                        i += 14 + n;
                    }
                    None
                }
                b'n' if let Some(val) = rest.strip_prefix(b"next-hop=") => {
                    i += 9;
                    if val.first() == Some(&b'"') {
                        let k = scan_clean_qstr(&val[1..])?;
                        entry.next_hop = Some(Cow::Borrowed(&s[i + 1..i + 1 + k]));
                        i += k + 2;
                    } else {
                        let n = ps_scan_tok(val);
                        crate::ret_if!(n == 0, None);
                        entry.next_hop = Some(Cow::Borrowed(&s[i..i + n]));
                        i += n;
                    }
                    None
                }
                _ => return None,
            };
            if let Some(slot) = qslot {
                crate::ret_if!(b.get(i) != Some(&b'"'), None);
                let k = scan_clean_qstr(&b[i + 1..])?;
                *slot = Some(Cow::Borrowed(&s[i + 1..i + 1 + k]));
                i += k + 2;
            }
        }
        crate::ret_if!(!push(entry), None);
        count += 1;
        crate::ret_if!(i >= len, Some(count));
        if b[i] != b',' {
            i = crate::_swar::skip_ows(b, i);
            crate::ret_if!(i >= len, Some(count));
            crate::ret_if!(b[i] != b',', None);
        }
        i = crate::_swar::skip_ows(b, i + 1);
        crate::ret_if!(i >= len, None);
    }
}
#[cfg(feature = "alloc")]
/// Streaming single-pass RFC 9209 `Proxy-Status` parser that invokes `on_entry` for each hop without allocating a `Vec`.
#[inline]
pub fn parse_proxy_status_with<'a>(header_value: &'a [u8], mut on_entry: impl FnMut(ProxyStatusEntry<'a>)) -> Result<usize, ProxyStatusError> {
    let mut staged: [Option<ProxyStatusEntry<'a>>; 4] = [None, None, None, None];
    let mut n = 0usize;
    if let Some(count) = parse_proxy_status_fast_into(header_value, |entry| {
        crate::ret_if!(n >= staged.len(), false);
        staged[n] = Some(entry);
        n += 1;
        true
    }) {
        for slot in &mut staged[..count] {
            if let Some(entry) = slot.take() {
                on_entry(entry);
            }
        }
        return Ok(count);
    }
    parse_proxy_status_long(header_value, &mut on_entry)
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn parse_proxy_status_slow(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    let mut entries = Vec::with_capacity(if header_value.len() <= 64 { 1 } else { 2 });
    parse_proxy_status_long(header_value, &mut |entry| entries.push(entry))?;
    Ok(entries)
}
#[cfg(feature = "alloc")]
/// Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass.
#[inline]
pub fn parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, ProxyStatusError> {
    let mut entries = Vec::with_capacity(if header_value.len() <= 64 { 1 } else { 2 });
    if parse_proxy_status_fast_into(header_value, |entry| {
        entries.push(entry);
        true
    })
    .is_some()
    {
        return Ok(entries);
    }
    parse_proxy_status_slow(header_value)
}
