//! RFC 9114 §4.2/§4.3 & RFC 9220 HTTP/3 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{
    response_framing, validate_request, validate_response, validate_trailers, write_http1_request, write_http1_response, BinaryHttpError, BinaryRequestHead, BinaryResponseHead, BodyTrackerError,
};
pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
use marbhttp_header_secure::{Header, SecureConfig, SecureOutcome, Span};

use crate::error::H3Error;
use crate::qpack::QpackScratch;

#[inline(always)]
pub(crate) fn map_err(e: BinaryHttpError) -> H3Error {
    match e {
        BinaryHttpError::InvalidPseudoHeader => H3Error::InvalidPseudoHeader,
        BinaryHttpError::ForbiddenHeader => H3Error::ForbiddenHeader,
        BinaryHttpError::InvalidHeaderName => H3Error::InvalidHeaderName,
        BinaryHttpError::InvalidHeaderValue => H3Error::InvalidHeaderValue,
        BinaryHttpError::HeaderSecurity(se) => H3Error::HeaderSecurity(se),
    }
}

impl From<BodyTrackerError> for H3Error {
    #[inline(always)]
    fn from(e: BodyTrackerError) -> Self {
        match e {
            BodyTrackerError::BodyTooLarge => Self::BodyTooLarge,
            BodyTrackerError::ContentLengthMismatch => Self::ContentLengthMismatch,
        }
    }
}

doc_struct! {
    /// Validated HTTP/3 request head with spans indexing into the associated [`QpackScratch`] buffer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H3RequestHead {
        "Span of the `:method` pseudo-header value." => pub method: Span,
        "Span of the `:scheme` pseudo-header value (`None` for plain `CONNECT`)." => pub scheme: Option<Span>,
        "Span of the `:authority` pseudo-header value, if present." => pub authority: Option<Span>,
        "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`)." => pub path: Option<Span>,
        "Span of the `:protocol` pseudo-header value (RFC 9220 Extended `CONNECT`), if present." => pub protocol: Option<Span>,
        "Span of the `host` regular header value, if present." => pub host: Option<Span>,
        "Parsed `content-length` value, if present." => pub content_length: Option<u64>,
        "Start index of regular (non-pseudo) headers in the scratch header list." => pub regular_start: usize,
        "Total number of headers (pseudo + regular) in the block." => pub header_count: usize,
    }
}

impl From<BinaryRequestHead> for H3RequestHead {
    #[inline(always)]
    fn from(h: BinaryRequestHead) -> Self {
        Self {
            method: h.method,
            scheme: h.scheme,
            authority: h.authority,
            path: h.path,
            protocol: h.protocol,
            host: h.host,
            content_length: h.content_length,
            regular_start: h.regular_start,
            header_count: h.header_count,
        }
    }
}

macro_rules! slice_getters {
    ($($doc:literal => $name:ident(&$self:ident, $sc:ident) -> $ret:ty { $body:expr };)*) => {
        $(#[doc = $doc] #[inline] pub fn $name<'a>(&$self, $sc: &'a QpackScratch) -> $ret { $body })*
    };
}

impl H3RequestHead {
    slice_getters! {
        "Returns the `:method` slice from `sc`." => method(&self, sc) -> &'a [u8] { self.method.as_slice(sc.buffer()) };
        "Returns the `:scheme` slice from `sc`, if present." => scheme(&self, sc) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(sc.buffer())) };
        "Returns the `:authority` slice from `sc`, if present." => authority(&self, sc) -> Option<&'a [u8]> { self.authority.map(|s| s.as_slice(sc.buffer())) };
        "Returns the `:path` slice from `sc`, if present." => path(&self, sc) -> Option<&'a [u8]> { self.path.map(|s| s.as_slice(sc.buffer())) };
        "Returns the `:protocol` slice from `sc`, if present (RFC 9220 Extended `CONNECT`)." => protocol(&self, sc) -> Option<&'a [u8]> { self.protocol.map(|s| s.as_slice(sc.buffer())) };
        "Returns the effective host (`:authority` preferred, falling back to `host` header)." => effective_host(&self, sc) -> Option<&'a [u8]> { self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())) };
        "Returns the slice of regular (non-pseudo) header spans from `sc`." => regular_headers(&self, sc) -> &'a [Header] { &sc.headers()[self.regular_start..self.header_count] };
    }
    pub_getters! {
        "Returns the [`RequestMethod`] category for response-framing rules." => pub fn request_method(&self, sc: &QpackScratch) -> RequestMethod { RequestMethod::from_bytes(self.method(sc)) };
        "Serializes this validated request head into an HTTP/1.1 request wire block." => pub fn write_http1(&self, sc: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> { write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) };
        "Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`." => pub fn to_verified_http1(&self, sc: &QpackScratch, cfg: &SecureConfig, out: &mut Vec<u8>) -> Result<SecureOutcome, H3Error> {
            let start = out.len();
            self.write_http1(sc, out)?;
            match marbhttp_header::span::parse_request_secure(&out[start..], &mut marbhttp_header::span::Request::default(), cfg)? { marbhttp_header::span::SecureStatus::Complete(o) => Ok(o), marbhttp_header::span::SecureStatus::Partial => Err(H3Error::Incomplete) }
        };
    }
    pub_getters! {
        "Returns the binary HTTP body [`Framing`] corresponding to this validated request." => pub const fn framing(&self) -> Framing { match self.content_length { Some(cl) => Framing::ContentLength(cl), None => Framing::StreamDelimited } };
    }
}

doc_struct! {
    /// Validated HTTP/3 response head with spans indexing into the associated [`QpackScratch`] buffer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H3ResponseHead {
        "Parsed 3-digit HTTP status code (`100..=599`)." => pub status: u16,
        "Parsed `content-length` value, if present." => pub content_length: Option<u64>,
        "Start index of regular (non-pseudo) headers in the scratch header list." => pub regular_start: usize,
        "Total number of headers (pseudo + regular) in the block." => pub header_count: usize,
    }
}

impl From<BinaryResponseHead> for H3ResponseHead {
    #[inline(always)]
    fn from(h: BinaryResponseHead) -> Self {
        Self { status: h.status, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count }
    }
}

impl H3ResponseHead {
    slice_getters! {
        "Returns the slice of regular (non-pseudo) header spans from `sc`." => regular_headers(&self, sc) -> &'a [Header] { &sc.headers()[self.regular_start..self.header_count] };
    }
    pub_getters! {
        "Returns the binary HTTP body [`Framing`] for this response given the originating [`RequestMethod`]." => pub const fn framing(&self, method: RequestMethod) -> Framing { response_framing(self.status, self.content_length, method) };
    }
    pub_getters! {
        "Serializes this validated response head into an HTTP/1.1 response wire block." => pub fn write_http1(&self, sc: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> { write_http1_response(self.status, self.regular_headers(sc), sc.buffer(), out); Ok(()) };
    }
}

/// Validates a decoded HTTP/3 request header block against RFC 9114/9220 and `marbhttp-header-secure` security policies.
#[inline]
pub fn validate_h3_request(sc: &QpackScratch, cfg: &SecureConfig) -> Result<H3RequestHead, H3Error> {
    validate_request::<true, false>(sc.headers(), sc.buffer(), sc.static_masks(), cfg).map(H3RequestHead::from).map_err(map_err)
}

/// Validates a decoded HTTP/3 response header block against RFC 9114 and `marbhttp-header-secure` security policies.
#[inline]
pub fn validate_h3_response(sc: &QpackScratch, cfg: &SecureConfig) -> Result<H3ResponseHead, H3Error> {
    validate_response::<true>(sc.headers(), sc.buffer(), sc.static_masks(), cfg).map(H3ResponseHead::from).map_err(map_err)
}

/// Validates a decoded HTTP/3 trailing header block.
#[inline]
pub fn validate_h3_trailers(sc: &QpackScratch, cfg: &SecureConfig) -> Result<(), H3Error> {
    validate_trailers::<true>(sc.headers(), sc.buffer(), sc.static_masks(), cfg).map_err(map_err)
}
