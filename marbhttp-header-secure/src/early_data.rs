//! Cross-protocol RFC 8470 `Early-Data` header and `425 Too Early` 0-RTT replay protection.
//!
//! Provides `#![no_std]`, zero-allocation primitives usable across HTTP/1.1, HTTP/2, and HTTP/3
//! servers and intermediaries to parse/emit the `Early-Data: 1` header field (RFC 8470 §5.1),
//! evaluate 0-RTT replay risk against a configurable [`EarlyDataPolicy`], and construct
//! `425 Too Early` responses (RFC 8470 §5.2).
//!
//! ```
//! use marbhttp_header_secure::early_data::{
//!     encode_too_early_http1, EarlyData, EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest,
//!     TooEarlyReason,
//! };
//! use marbhttp_header_secure::{SliceSink, TypedHeader};
//!
//! let hdr = EarlyData::parse(b" 1 ").unwrap();
//! assert_eq!(hdr.as_bytes(), b"1");
//!
//! let policy = EarlyDataPolicy::new();
//! let get_req = EarlyDataRequest::new(b"GET", b"/items").with_received_in_early_data(true);
//! assert_eq!(policy.evaluate(&get_req), EarlyDataDecision::AllowAndForwardHeader);
//!
//! let post_req = EarlyDataRequest::new(b"POST", b"/items").with_has_early_data_header(true);
//! assert_eq!(
//!     policy.evaluate(&post_req),
//!     EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod),
//! );
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_too_early_http1(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"HTTP/1.1 425 Too Early\r\ncontent-length: 0\r\n\r\n");
//! ```

use crate::{doc_err_enum, ensure, eq_ascii_ci_fast, sink::write_atomic, trim_ows, ByteSink, CombinableTypedHeader, SinkOverflow, TypedHeaderName};
/// RFC 8470 §5.2 `425 Too Early` HTTP status code.
pub const TOO_EARLY_STATUS: u16 = 425;
crate::pub_consts! {
    "Canonical lowercase RFC 8470 `Early-Data` header name bytes." => EARLY_DATA_HEADER_NAME: &[u8] = b"early-data";
    "Minimal HTTP/2 and HTTP/3 `:status` + `content-length` header pairs for a `425 Too Early` response." => TOO_EARLY_H2_H3_HEADERS: [(&[u8], &[u8]); 2] = [(b":status", b"425"), (b"content-length", b"0")];
    "Pre-formatted HTTP/1.1 `425 Too Early` response head with zero-length body." => TOO_EARLY_HTTP1_RESPONSE: &[u8] = b"HTTP/1.1 425 Too Early\r\ncontent-length: 0\r\n\r\n";
}
doc_err_enum! {
    /// Error returned when parsing or encoding an RFC 8470 `Early-Data` header value.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum EarlyDataError {
        Empty => "`Early-Data` header value was empty.", "empty Early-Data header value";
        InvalidValue => "`Early-Data` header value was not `1`.", "invalid Early-Data header value";
        Overflow => "Destination [`ByteSink`] overflowed.", "Early-Data sink overflow";
    }
}
crate::impl_from_sink_overflow!(EarlyDataError => Overflow);
/// Validated RFC 8470 §5.1 `Early-Data: 1` header value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EarlyData;
impl EarlyData {
    /// Canonical wire value (`b"1"`) defined by RFC 8470 §5.1.
    pub const VALUE: &'static [u8] = b"1";
    /// Parses and validates an RFC 8470 §5.1 `Early-Data` header field value (`1` with optional OWS).
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, EarlyDataError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), EarlyDataError::Empty);
        ensure!(s == Self::VALUE, EarlyDataError::InvalidValue);
        Ok(Self)
    }
    crate::pub_getters! {
    #[inline(always)] const as_bytes(&self) -> &'static [u8] => Self::VALUE, "Returns the canonical wire value bytes (`b\"1\"`).";
    }
    #[doc = "Transactionally encodes `1` into `out`, returning the number of bytes written (`1`)."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        write_atomic(out, |s| s.try_extend_from_slice(Self::VALUE))
    }
}
crate::typed::impl_typed_headers! {
    EarlyData => (TypedHeaderName::Custom(EARLY_DATA_HEADER_NAME), EarlyDataError, SinkOverflow, EarlyData::parse, EarlyData::encode);
}
impl<'a> CombinableTypedHeader<'a> for EarlyData {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        let _ = Self::parse(value)?;
        Ok(())
    }
}
/// Scans an iterator of `(name, value)` header pairs per RFC 8470 §5.1, returning `true` if any `Early-Data` header has an OWS-trimmed value equal to `1` (ignoring non-`1` values).
#[inline]
pub fn has_early_data_header<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> bool {
    for (name, value) in headers {
        crate::ret_if!(name.len() == EARLY_DATA_HEADER_NAME.len() && eq_ascii_ci_fast(name, EARLY_DATA_HEADER_NAME) && trim_ows(value) == EarlyData::VALUE, true);
    }
    false
}
crate::pub_getters! {
#[inline(always)] const fn is_safe_method(method: &[u8]) -> bool => matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE" | b"QUERY"),
        "Returns `true` if `method` is a safe HTTP method per RFC 9110 §9.2.1 (`GET`, `HEAD`, `OPTIONS`, `TRACE`) or `draft-ietf-httpbis-safe-method-w-body` (`QUERY`).";
#[inline(always)] const fn is_idempotent_method(method: &[u8]) -> bool => is_safe_method(method) || matches!(method, b"PUT" | b"DELETE"),
        "Returns `true` if `method` is an idempotent HTTP method per RFC 9110 §9.2.2 (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `QUERY`, `PUT`, `DELETE`).";
#[inline(always)] const fn can_retry_after_425(was_sent_in_early_data: bool) -> bool => was_sent_in_early_data,
        "Returns `true` if a client receiving `425 Too Early` may automatically retry the request after the TLS handshake completes (RFC 8470 §5.2: only when the request was sent in early data).";
}
#[doc = "Transactionally writes a minimal HTTP/1.1 `425 Too Early` response (`content-length: 0`) into `out`."]
#[inline]
pub fn encode_too_early_http1<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, SinkOverflow> {
    write_atomic(out, |s| s.try_extend_from_slice(TOO_EARLY_HTTP1_RESPONSE))
}
crate::doc_enum! {
    /// Reason a request carrying 0-RTT early data was rejected with `425 Too Early`.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TooEarlyReason {
        PolicyRejectAll => "Policy rejects all early-data requests unconditionally.";
        UnsafeMethod => "HTTP method is not safe (RFC 9110 §9.2.1) and idempotent methods are not permitted.";
        NonIdempotentMethod => "HTTP method is neither safe nor idempotent (RFC 9110 §9.2.2).";
        QueryStringDisallowed => "Request target contains a query string (`?`) disallowed by policy.";
        AuthenticatedDisallowed => "Request carries authentication credentials (`Authorization` / `Cookie`) disallowed by policy.";
    }
}
/// Replay-protection decision returned by [`EarlyDataPolicy::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlyDataDecision {
    /// Request is permitted (either not early data, or allowed by policy with no header mutation needed).
    Allow,
    /// Request is permitted, and because it arrived in transport 0-RTT without an `Early-Data: 1` header, an intermediary forwarding the request MUST add `Early-Data: 1` (RFC 8470 §5.1).
    AllowAndForwardHeader,
    /// Request carries unacceptable 0-RTT replay risk and MUST be rejected with `425 Too Early` (RFC 8470 §5.2).
    RejectTooEarly(TooEarlyReason),
}
impl EarlyDataDecision {
    crate::pub_getters! {
        #[inline(always)] const is_allowed(&self) -> bool => matches!(self, Self::Allow | Self::AllowAndForwardHeader), "Returns `true` if the request is allowed to proceed.";
        #[inline(always)] const is_rejected(&self) -> bool => matches!(self, Self::RejectTooEarly(_)), "Returns `true` if the request must be rejected with `425 Too Early`.";
        #[inline(always)] const fn should_add_early_data_header(&self) -> bool =>
            matches!(self, Self::AllowAndForwardHeader), "Returns `true` if an intermediary forwarding this request MUST inject `Early-Data: 1`.";
        #[inline(always)] const fn status_code(&self) -> Option<u16> =>
            match self { Self::RejectTooEarly(_) => Some(TOO_EARLY_STATUS), Self::Allow | Self::AllowAndForwardHeader => None, }, "Returns `Some(425)` when rejected, or `None` when allowed.";
    }
}
crate::doc_struct! {
    /// Protocol-agnostic request metadata evaluated by [`EarlyDataPolicy`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct EarlyDataRequest<'a> {
        method: &'a [u8] => "HTTP request method bytes (e.g. `b\"GET\"`, `b\"POST\"`).";
        target: &'a [u8] => "HTTP request target / `:path` bytes (used to detect query strings `?`).";
        received_in_early_data: bool => "Whether the request arrived on TLS 1.3 / QUIC 0-RTT early data at the transport layer.";
        has_early_data_header: bool => "Whether an `Early-Data: 1` header field was present on the incoming request.";
        has_credentials: bool => "Whether the request carries credentials (e.g. `Authorization`, `Proxy-Authorization`, or `Cookie`).";
    }
}
impl<'a> EarlyDataRequest<'a> {
    crate::const_setters! {
        /// Sets whether the request was received in transport-layer 0-RTT early data.
        with_received_in_early_data(received: bool) => received_in_early_data = received,
        /// Sets whether an `Early-Data: 1` header was present in the request.
        with_has_early_data_header(present: bool) => has_early_data_header = present,
        /// Sets whether the request carries authentication credentials or cookies.
        with_has_credentials(has_credentials: bool) => has_credentials = has_credentials,
    }
    crate::pub_getters! {
        #[inline(always)] const fn is_early_data(&self) -> bool =>
            self.received_in_early_data || self.has_early_data_header, "Returns `true` if the request is considered early data (either via transport 0-RTT or `Early-Data: 1`).";
        #[inline(always)] const fn must_add_early_data_header(&self) -> bool =>
            self.received_in_early_data && !self.has_early_data_header, "Returns `true` if an intermediary forwarding this request MUST add `Early-Data: 1` (RFC 8470 §5.1).";
        #[inline(always)] const fn new(method: &'a [u8], target: &'a [u8]) -> Self => Self { method, target, received_in_early_data: false, has_early_data_header: false, has_credentials: false },
            "Constructs a new [`EarlyDataRequest`] for `method` and `target` with early-data flags initially `false`.";
    }
}
crate::doc_struct! {
    /// Configurable RFC 8470 0-RTT replay-protection policy shared across HTTP/1.1, HTTP/2, and HTTP/3.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct EarlyDataPolicy {
        allow_safe_methods: bool => "Permit RFC 9110 §9.2.1 safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) in early data.";
        allow_idempotent_methods: bool => "Permit non-safe RFC 9110 §9.2.2 idempotent methods (`PUT`, `DELETE`) in early data.";
        allow_query_string: bool => "Permit requests whose target contains a query string (`?`) in early data.";
        allow_authenticated: bool => "Permit requests carrying authentication credentials or cookies in early data.";
    }
}
crate::impl_default!(EarlyDataPolicy => Self::new());
impl EarlyDataPolicy {
    crate::pub_getters! {
    #[inline(always)] const fn new() -> Self => Self { allow_safe_methods: true, allow_idempotent_methods: false, allow_query_string: true, allow_authenticated: true },
                "Default RFC 8470 policy: allows safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`), rejects unsafe/non-safe methods (including `PUT`, `DELETE`, `POST`, `PATCH`) with `425 Too Early`.";
    }
    #[doc = "Strict replay-protection policy: allows only unauthenticated safe methods without query strings."]
    #[inline(always)]
    pub const fn strict() -> Self {
        Self { allow_safe_methods: true, allow_idempotent_methods: false, allow_query_string: false, allow_authenticated: false }
    }
    crate::pub_getters! {
    #[inline] fn evaluate_method(&self, method: &[u8], is_early_data: bool) -> EarlyDataDecision =>
                self.evaluate(&EarlyDataRequest::new(method, b"/").with_has_early_data_header(is_early_data)), "Convenience shorthand evaluating a request method and combined early-data flag.";
    }
    #[doc = "Unconditionally rejects all early-data requests with `425 Too Early`."]
    #[inline(always)]
    pub const fn reject_all() -> Self {
        Self { allow_safe_methods: false, allow_idempotent_methods: false, allow_query_string: false, allow_authenticated: false }
    }
    crate::const_setters! {
        /// Configures whether RFC 9110 safe methods are permitted in early data.
        with_allow_safe_methods(allow: bool) => allow_safe_methods = allow,
        /// Configures whether non-safe idempotent methods (`PUT`, `DELETE`) are permitted in early data.
        with_allow_idempotent_methods(allow: bool) => allow_idempotent_methods = allow,
        /// Configures whether request targets containing `?` query strings are permitted in early data.
        with_allow_query_string(allow: bool) => allow_query_string = allow,
        /// Configures whether authenticated/cookie-bearing requests are permitted in early data.
        with_allow_authenticated(allow: bool) => allow_authenticated = allow,
    }
    /// Evaluates `req` against this policy and returns an [`EarlyDataDecision`].
    #[inline]
    pub fn evaluate(&self, req: &EarlyDataRequest<'_>) -> EarlyDataDecision {
        crate::ret_if!(!req.is_early_data(), EarlyDataDecision::Allow);
        crate::ret_if!(!self.allow_safe_methods && !self.allow_idempotent_methods, EarlyDataDecision::RejectTooEarly(TooEarlyReason::PolicyRejectAll));
        let method_ok = if is_safe_method(req.method) {
            self.allow_safe_methods
        } else if is_idempotent_method(req.method) {
            self.allow_idempotent_methods
        } else {
            false
        };
        if !method_ok {
            let reason = if self.allow_idempotent_methods { TooEarlyReason::NonIdempotentMethod } else { TooEarlyReason::UnsafeMethod };
            return EarlyDataDecision::RejectTooEarly(reason);
        }
        crate::ret_if!(!self.allow_query_string && crate::_swar::find_byte_swar(req.target, b'?').is_some(), EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));
        crate::ret_if!(!self.allow_authenticated && req.has_credentials, EarlyDataDecision::RejectTooEarly(TooEarlyReason::AuthenticatedDisallowed));
        if req.must_add_early_data_header() {
            EarlyDataDecision::AllowAndForwardHeader
        } else {
            EarlyDataDecision::Allow
        }
    }
}
/// Builds an owned [`crate::ResponseHead`] representing a minimal `425 Too Early` response (`content-length: 0`).
#[cfg(feature = "alloc")]
#[inline]
pub fn too_early_response_head() -> Result<crate::ResponseHead, crate::SecureError> {
    let mut head = crate::ResponseHead::new(TOO_EARLY_STATUS)?;
    head.headers_mut().insert(crate::KnownHeader::ContentLength, b"0")?;
    Ok(head)
}
