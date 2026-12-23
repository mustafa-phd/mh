//! RFC 9113 §8.2/§8.3 and RFC 8441 HTTP/2 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request, SecureStatus};
use marbhttp_header_secure::binary_http::{self, BinaryHttpError, BinaryRequestHead, BinaryResponseHead, BodyTrackerError};
pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
use marbhttp_header_secure::{Header, SecureConfig, SecureOutcome, Span};

use crate::error::H2Error;
use crate::hpack::HeaderBlockScratch;

macro_rules! v_items { ($($i:item)*) => { $($i)* }; }

v_items! {
    #[inline(always)] pub(crate) fn map_err(e: BinaryHttpError) -> H2Error {
        match e {
            BinaryHttpError::InvalidPseudoHeader => H2Error::InvalidPseudoHeader,
            BinaryHttpError::ForbiddenHeader => H2Error::ForbiddenHeader,
            BinaryHttpError::InvalidHeaderName => H2Error::InvalidHeaderName,
            BinaryHttpError::InvalidHeaderValue => H2Error::InvalidHeaderValue,
            BinaryHttpError::HeaderSecurity(se) => H2Error::HeaderSecurity(se),
        }
    }
    impl From<BodyTrackerError> for H2Error {
        #[inline(always)] fn from(e: BodyTrackerError) -> Self { match e { BodyTrackerError::BodyTooLarge => Self::BodyTooLarge, BodyTrackerError::ContentLengthMismatch => Self::ContentLengthMismatch } }
    }
    doc_struct! {
        /// Validated HTTP/2 request head with spans indexing into the associated scratch buffer.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H2RequestHead {
            method: Span => "Span of the `:method` pseudo-header value.";
            scheme: Option<Span> => "Span of the `:scheme` pseudo-header value (`None` for plain `CONNECT`).";
            authority: Option<Span> => "Span of the `:authority` pseudo-header value, if present.";
            path: Option<Span> => "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`).";
            protocol: Option<Span> => "Span of the RFC 8441 `:protocol` pseudo-header value, if present.";
            host: Option<Span> => "Span of the `host` regular header value, if present.";
            content_length: Option<u64> => "Parsed `content-length` value, if present.";
            regular_start: usize => "Start index of regular (non-pseudo) headers in the scratch header list.";
            header_count: usize => "Total number of headers (pseudo + regular) in the block.";
        }
    }
    impl From<BinaryRequestHead> for H2RequestHead {
        #[inline(always)] fn from(h: BinaryRequestHead) -> Self { Self { method: h.method, scheme: h.scheme, authority: h.authority, path: h.path, protocol: h.protocol, host: h.host, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } }
    }
    impl H2RequestHead {
        pub_getters! {
            #[inline] method<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [u8] => self.method.as_slice(sc.buffer()), "Returns the `:method` slice from `scratch`.";
            #[inline] scheme<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.scheme.map(|s| s.as_slice(sc.buffer())), "Returns the `:scheme` slice from `scratch`, if present.";
            #[inline] authority<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.authority.map(|s| s.as_slice(sc.buffer())), "Returns the `:authority` slice from `scratch`, if present.";
            #[inline] path<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.path.map(|s| s.as_slice(sc.buffer())), "Returns the `:path` slice from `scratch`, if present.";
            #[inline] protocol<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.protocol.map(|s| s.as_slice(sc.buffer())), "Returns the RFC 8441 `:protocol` slice from `scratch`, if present.";
            #[inline] effective_host<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())), "Returns the effective host (`:authority` preferred, falling back to `host` header).";
            #[inline] regular_headers<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [Header] => &sc.headers()[self.regular_start..self.header_count], "Returns the slice of regular (non-pseudo) header spans from `scratch`.";
            #[inline] request_method(&self, sc: &HeaderBlockScratch) -> RequestMethod => RequestMethod::from_bytes(self.method(sc)), "Returns the [`RequestMethod`] category for response-framing rules.";
            #[inline] const framing(&self) -> Framing => match self.content_length { Some(cl) => Framing::ContentLength(cl), None => Framing::StreamDelimited }, "Returns the binary HTTP body [`Framing`] corresponding to this validated request.";
        }
        /// Serializes this validated request head into an HTTP/1.1 request wire block.
        pub fn write_http1(&self, sc: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> { binary_http::write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) }
        /// Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`.
        pub fn to_verified_http1(&self, sc: &HeaderBlockScratch, cfg: &SecureConfig, out: &mut Vec<u8>) -> Result<SecureOutcome, H2Error> {
            let start = out.len();
            self.write_http1(sc, out)?;
            match parse_request_secure(&out[start..], &mut Request::default(), cfg)? { SecureStatus::Complete(o) => Ok(o), SecureStatus::Partial => Err(H2Error::Incomplete) }
        }
    }
    doc_struct! {
        /// Validated HTTP/2 response head with spans indexing into the associated scratch buffer.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H2ResponseHead {
            status: u16 => "Parsed 3-digit HTTP status code (`100..=599`).";
            content_length: Option<u64> => "Parsed `content-length` value, if present.";
            regular_start: usize => "Start index of regular (non-pseudo) headers in the scratch header list.";
            header_count: usize => "Total number of headers (pseudo + regular) in the block.";
        }
    }
    impl From<BinaryResponseHead> for H2ResponseHead {
        #[inline(always)] fn from(h: BinaryResponseHead) -> Self { Self { status: h.status, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } }
    }
    impl H2ResponseHead {
        pub_getters! {
            #[inline] regular_headers<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [Header] => &sc.headers()[self.regular_start..self.header_count], "Returns the slice of regular (non-pseudo) header spans from `scratch`.";
            #[inline] const framing(&self, method: RequestMethod) -> Framing => binary_http::response_framing(self.status, self.content_length, method), "Returns the binary HTTP body [`Framing`] for this response given the originating [`RequestMethod`].";
        }
        /// Serializes this validated response head into an HTTP/1.1 response wire block.
        pub fn write_http1(&self, sc: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> { binary_http::write_http1_response(self.status, self.regular_headers(sc), sc.buffer(), out); Ok(()) }
    }
    /// Validates a decoded HTTP/2 request header block against RFC 9113, RFC 8441, and `marbhttp-header-secure` policies.
    #[inline] pub fn validate_h2_request(sc: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2RequestHead, H2Error> { binary_http::validate_request::<false, true>(sc.headers(), sc.buffer(), (0, 0), cfg).map(H2RequestHead::from).map_err(map_err) }
    /// Validates a decoded HTTP/2 response header block against RFC 9113 and `marbhttp-header-secure` policies.
    #[inline] pub fn validate_h2_response(sc: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2ResponseHead, H2Error> { binary_http::validate_response::<false>(sc.headers(), sc.buffer(), (0, 0), cfg).map(H2ResponseHead::from).map_err(map_err) }
    /// Validates a decoded HTTP/2 trailing header block.
    #[inline] pub fn validate_h2_trailers(sc: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<(), H2Error> { binary_http::validate_trailers::<false>(sc.headers(), sc.buffer(), (0, 0), cfg).map_err(map_err) }
}
