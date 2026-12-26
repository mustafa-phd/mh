//! Owned HTTP/1.1 [`RequestHead`] / [`ResponseHead`] builders and RFC 9110 §7.6.1 [`sanitize_hop_by_hop`].
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{KnownHeader, RequestHead, ResponseHead, SecureConfig, sanitize_hop_by_hop};
//! let mut req = RequestHead::new(b"GET", b"/api").unwrap()
//!     .header(KnownHeader::Host, b"example.com").unwrap()
//!     .header(KnownHeader::Connection, b"keep-alive, x-hop").unwrap()
//!     .header(b"X-Hop", b"drop-me").unwrap();
//! sanitize_hop_by_hop(req.headers_mut(), true);
//! assert!(req.headers().get(KnownHeader::Host) == Some(b"example.com".as_slice()));
//! assert!(!req.headers().contains_key(KnownHeader::Connection) && !req.headers().contains_key(b"x-hop"));
//! let cfg = SecureConfig::new();
//! let mut out = Vec::new();
//! let n = req.encode_http1(&cfg, &mut out).unwrap();
//! assert_eq!(&out[..n], b"GET /api HTTP/1.1\r\nhost: example.com\r\n\r\n");
//! let resp = ResponseHead::new(201).unwrap().header(KnownHeader::ContentLength, b"0").unwrap();
//! out.clear();
//! resp.encode_http1(&cfg, &mut out).unwrap();
//! assert_eq!(out, b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n");
//! ```

use crate::{
    canonical_reason, classify_known_header, compact_items, encode_http1_request_head_map, encode_http1_response_head_map, ensure, eq_ascii_ci_fast, trim_ows, validate::validate_method_slice, ByteSink, HeaderKey,
    HeaderMap, Http1EncodeError, KnownHeader, ParseError, SecureConfig, SecureError,
};
use alloc::vec::Vec;

compact_items! {
    #[inline] fn te_has_trailers(headers: &HeaderMap) -> bool {
        for v in headers.get_all(KnownHeader::Te) {
            for part in v.split(|&b| b == b',') {
                if eq_ascii_ci_fast(trim_ows(part), b"trailers") { return true; }
            }
        }
        false
    }
    #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers from `headers` in place.\n\nRemoves `Connection` plus all field-names nominated in `Connection` header values, as well as `Keep-Alive`, `Proxy-Connection`, `Trailer`, `Transfer-Encoding`, `Upgrade`, and `TE` (unless `keep_te_trailers` is `true` and `TE` includes `trailers`, in which case `TE` is normalized to `trailers`)."]
    pub fn sanitize_hop_by_hop(headers: &mut HeaderMap, keep_te_trailers: bool) {
        let mut extra_known: u128 = 0;
        let mut extra_buf: Vec<u8> = Vec::new();
        let mut extra_spans: Vec<(usize, usize)> = Vec::new();
        if headers.contains_key(KnownHeader::Connection) {
            for val in headers.get_all(KnownHeader::Connection) {
                for raw in val.split(|&b| b == b',') {
                    let tok = trim_ows(raw);
                    if tok.is_empty() { continue; }
                    if let Some(kh) = classify_known_header(tok) {
                        if !matches!(kh, KnownHeader::Connection | KnownHeader::Te | KnownHeader::Trailer | KnownHeader::TransferEncoding | KnownHeader::Upgrade) {
                            extra_known |= 1u128 << kh.index();
                        }
                    } else if !eq_ascii_ci_fast(tok, b"close") && !eq_ascii_ci_fast(tok, b"keep-alive") && !eq_ascii_ci_fast(tok, b"proxy-connection") {
                        let start = extra_buf.len();
                        extra_buf.extend_from_slice(tok);
                        extra_spans.push((start, extra_buf.len()));
                    }
                }
            }
        }
        headers.remove(KnownHeader::Connection);
        headers.remove(b"keep-alive");
        headers.remove(b"proxy-connection");
        headers.remove(KnownHeader::Trailer);
        headers.remove(KnownHeader::TransferEncoding);
        headers.remove(KnownHeader::Upgrade);
        if headers.contains_key(KnownHeader::Te) {
            if keep_te_trailers && te_has_trailers(headers) {
                let _ = headers.insert(KnownHeader::Te, b"trailers");
            } else {
                headers.remove(KnownHeader::Te);
            }
        }
        while extra_known != 0 {
            let idx = extra_known.trailing_zeros() as usize;
            extra_known &= extra_known - 1;
            if idx < KnownHeader::COUNT { headers.remove(KnownHeader::ALL[idx]); }
        }
        for &(s, e) in &extra_spans { headers.remove(&extra_buf[s..e]); }
    }

    #[doc = "Owned HTTP/1.1 request head builder backed by [`HeaderMap`]."]
    #[derive(Clone, Debug)]
    pub struct RequestHead { method: Vec<u8>, target: Vec<u8>, headers: HeaderMap }
    impl RequestHead {
        #[doc = "Creates a new HTTP/1.1 request head after validating `method` and `target` strictly against RFC 9112."]
        #[inline] pub fn new(method: impl AsRef<[u8]>, target: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            let (m, t, cfg) = (method.as_ref(), target.as_ref(), SecureConfig::new());
            validate_method_slice(m, &cfg)?;
            let tlen = u32::try_from(t.len()).map_err(|_| SecureError::TargetTooLarge)?;
            crate::uri::validate_target(t, m, crate::Span { off: 0, len: tlen }, None, cfg.max_target, cfg.allow_browser_target)?;
            Ok(Self { method: m.to_vec(), target: t.to_vec(), headers: HeaderMap::new() })
        }
        #[doc = "Inserts or replaces a header entry on this request head."]
        #[inline] pub fn header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.insert(name, value)?;
            Ok(self)
        }
        #[doc = "Appends a header entry to this request head without removing existing values."]
        #[inline] pub fn append_header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.append(name, value)?;
            Ok(self)
        }
        #[doc = "Replaces the underlying [`HeaderMap`]."]
        #[inline] pub fn with_headers(mut self, headers: HeaderMap) -> Self { self.headers = headers; self }
        #[doc = "Returns the request method bytes."] #[inline(always)] pub fn method(&self) -> &[u8] { &self.method }
        #[doc = "Returns the request target bytes."] #[inline(always)] pub fn target(&self) -> &[u8] { &self.target }
        #[doc = "Returns a shared reference to the request [`HeaderMap`]."] #[inline(always)] pub const fn headers(&self) -> &HeaderMap { &self.headers }
        #[doc = "Returns a mutable reference to the request [`HeaderMap`]."] #[inline(always)] pub const fn headers_mut(&mut self) -> &mut HeaderMap { &mut self.headers }
        #[doc = "Consumes this builder and returns the owned [`HeaderMap`]."] #[inline] pub fn into_headers(self) -> HeaderMap { self.headers }
        #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers in place."] #[inline] pub fn sanitize_hop_by_hop(&mut self, keep_te_trailers: bool) { sanitize_hop_by_hop(&mut self.headers, keep_te_trailers); }
        #[doc = "Validates against `cfg` and encodes this HTTP/1.1 request head into `out` atomically."]
        #[inline] pub fn encode_http1<S: ByteSink + ?Sized>(&self, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
            encode_http1_request_head_map(&self.method, &self.target, &self.headers, cfg, out)
        }
    }

    #[doc = "Owned HTTP/1.1 response head builder backed by [`HeaderMap`]."]
    #[derive(Clone, Debug)]
    pub struct ResponseHead { status: u16, headers: HeaderMap }
    impl ResponseHead {
        #[doc = "Creates a new HTTP/1.1 response head after validating `status` is in `100..=599`."]
        #[inline] pub fn new(status: u16) -> Result<Self, SecureError> {
            ensure!((100..=599).contains(&status), SecureError::Parse(ParseError::Invalid));
            Ok(Self { status, headers: HeaderMap::new() })
        }
        #[doc = "Inserts or replaces a header entry on this response head."]
        #[inline] pub fn header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.insert(name, value)?;
            Ok(self)
        }
        #[doc = "Appends a header entry to this response head without removing existing values."]
        #[inline] pub fn append_header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.append(name, value)?;
            Ok(self)
        }
        #[doc = "Replaces the underlying [`HeaderMap`]."]
        #[inline] pub fn with_headers(mut self, headers: HeaderMap) -> Self { self.headers = headers; self }
        #[doc = "Returns the numeric HTTP status code (`100..=599`)."] #[inline(always)] pub const fn status(&self) -> u16 { self.status }
        #[doc = "Returns the canonical RFC 9110 reason phrase for [`Self::status`]."] #[inline(always)] pub const fn reason(&self) -> &'static str { canonical_reason(self.status) }
        #[doc = "Returns a shared reference to the response [`HeaderMap`]."] #[inline(always)] pub const fn headers(&self) -> &HeaderMap { &self.headers }
        #[doc = "Returns a mutable reference to the response [`HeaderMap`]."] #[inline(always)] pub const fn headers_mut(&mut self) -> &mut HeaderMap { &mut self.headers }
        #[doc = "Consumes this builder and returns the owned [`HeaderMap`]."] #[inline] pub fn into_headers(self) -> HeaderMap { self.headers }
        #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers in place."] #[inline] pub fn sanitize_hop_by_hop(&mut self, keep_te_trailers: bool) { sanitize_hop_by_hop(&mut self.headers, keep_te_trailers); }
        #[doc = "Validates against `cfg` and encodes this HTTP/1.1 response head into `out` atomically."]
        #[inline] pub fn encode_http1<S: ByteSink + ?Sized>(&self, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
            encode_http1_response_head_map(self.status, &self.headers, cfg, out)
        }
    }
}
