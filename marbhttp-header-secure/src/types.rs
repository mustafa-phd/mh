//! Core public data types, configuration, framing metadata, and error enums for `marbhttp-header-secure`.

use crate::{binary_http::RequestMethod, uri};

/// Zero-copy head-line metadata handed off from `marbhttp-header` parsers to `marbhttp-header-secure`.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeadMeta {
    /// Known HTTP method tag (`0` = unknown/other, `1`..=`9` = GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH/TRACE/CONNECT).
    pub known_method: u8,
    /// True when all observed line endings in the head were strict CRLF.
    pub strict_crlf: bool,
    /// Number of leading empty lines skipped before the start line.
    pub leading_empty_lines: u16,
}

impl HeadMeta {
    /// Unknown or non-standard HTTP method tag.
    pub const METHOD_UNKNOWN: u8 = 0;
    /// `GET` method tag.
    pub const METHOD_GET: u8 = 1;
    /// `POST` method tag.
    pub const METHOD_POST: u8 = 2;
    /// `HEAD` method tag.
    pub const METHOD_HEAD: u8 = 3;
    /// `PUT` method tag.
    pub const METHOD_PUT: u8 = 4;
    /// `DELETE` method tag.
    pub const METHOD_DELETE: u8 = 5;
    /// `OPTIONS` method tag.
    pub const METHOD_OPTIONS: u8 = 6;
    /// `PATCH` method tag.
    pub const METHOD_PATCH: u8 = 7;
    /// `TRACE` method tag.
    pub const METHOD_TRACE: u8 = 8;
    /// `CONNECT` method tag.
    pub const METHOD_CONNECT: u8 = 9;

    /// Constructs a [`HeadMeta`] handoff value.
    #[inline(always)]
    pub const fn new(known_method: u8, strict_crlf: bool, leading_empty_lines: u16) -> Self {
        Self { known_method, strict_crlf, leading_empty_lines }
    }

    /// Returns `true` when `known_method` is one of the 9 standard methods.
    #[inline(always)]
    pub const fn is_known_method(self) -> bool {
        self.known_method >= Self::METHOD_GET && self.known_method <= Self::METHOD_CONNECT
    }

    /// Returns `true` when `known_method` is `CONNECT`.
    #[inline(always)]
    pub const fn is_connect(self) -> bool {
        self.known_method == Self::METHOD_CONNECT
    }
}

/// Byte span (`off`, `len`) into the caller's buffer (8 bytes, `#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    /// Byte offset from the start of the buffer.
    pub off: u32,
    /// Length in bytes.
    pub len: u32,
}

impl Span {
    /// Returns the byte slice covered by this span in `buf`.
    #[inline]
    pub fn as_slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.as_range()]
    }

    /// Returns the byte slice covered by this span in `buf`, or `None` if out of bounds.
    #[inline]
    pub fn get(self, buf: &[u8]) -> Option<&[u8]> {
        buf.get(self.off as usize..(self.off as usize).checked_add(self.len as usize)?)
    }

    /// Returns `true` when this span has zero length.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Returns the `start..end` byte index range of this span without panicking on overflow.
    #[inline]
    pub const fn as_range(self) -> core::ops::Range<usize> {
        let s = self.off as usize;
        s..s.saturating_add(self.len as usize)
    }
}

/// One parsed header as name/value spans.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Span of the header name.
    pub name: Span,
    /// Span of the header value.
    pub value: Span,
}

/// 1-byte bitfield of `Connection` header tokens observed during validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSignals(pub(crate) u8);

impl ConnectionSignals {
    /// Returns `true` if `Connection` included `keep-alive`.
    #[inline]
    pub const fn has_keep_alive(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Returns `true` if `Connection` included `close`.
    #[inline]
    pub const fn has_close(self) -> bool {
        (self.0 & 2) != 0
    }

    /// Returns `true` if `Connection` included `upgrade`.
    #[inline]
    pub const fn has_upgrade(self) -> bool {
        (self.0 & 4) != 0
    }

    #[inline]
    pub(crate) const fn persists(self, version: u8) -> bool {
        !self.has_close() && (version >= 1 || self.has_keep_alive())
    }
}

#[inline(always)]
pub(crate) const fn no_body_status(code: u16) -> bool {
    code < 200 || code == 204 || code == 304
}

#[inline(always)]
pub(crate) const fn is_connect_2xx(status: Option<u16>, method: RequestMethod) -> bool {
    matches!(method, RequestMethod::Connect) && matches!(status, Some(c) if c >= 200 && c < 300)
}

#[inline(always)]
pub(crate) const fn is_no_body_response(status: Option<u16>, method: RequestMethod) -> bool {
    matches!(method, RequestMethod::Head) || is_connect_2xx(status, method) || matches!(status, Some(c) if no_body_status(c))
}

#[inline]
const fn response_framing_impl(content_length: Option<u64>, is_chunked: bool, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
    if is_no_body_response(status, method) {
        ResponseFraming::NoBody
    } else if is_chunked {
        ResponseFraming::Chunked
    } else if let Some(cl) = content_length {
        ResponseFraming::ContentLength(cl)
    } else {
        ResponseFraming::CloseDelimited
    }
}

/// Framing metadata returned by secure head validators.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureMetadata {
    /// Parsed `Content-Length` value, if present.
    pub content_length: Option<u64>,
    /// True when `Transfer-Encoding` ends in `chunked`.
    pub is_chunked: bool,
    /// Span of the validated `Host` header value, if present.
    pub host: Option<Span>,
    /// Span of the first `Upgrade` header value, if present.
    pub upgrade: Option<Span>,
    /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
    pub h2c_upgrade: bool,
    /// Observed `Connection` header signals.
    pub connection: ConnectionSignals,
    /// True when `Expect: 100-continue` was observed.
    pub expect_100_continue: bool,
}

impl SecureMetadata {
    #[doc(hidden)]
    #[inline]
    pub const fn _new(content_length: Option<u64>, is_chunked: bool, host: Option<Span>, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals) -> Self {
        Self { content_length, is_chunked, host, upgrade, h2c_upgrade, connection, expect_100_continue: false }
    }

    /// Returns `true` when `Expect: 100-continue` was observed.
    #[inline]
    pub const fn has_expect_100_continue(&self) -> bool {
        self.expect_100_continue
    }

    /// Returns `true` when the request connection should persist for HTTP minor `version`.
    pub const fn should_keep_alive_request(&self, version: u8) -> bool {
        self.connection.persists(version)
    }

    /// Returns `true` when the response connection should persist for HTTP minor `version` and `status`.
    ///
    /// Returns `false` for `101 Switching Protocols` since the connection leaves HTTP/1.x framing.
    pub const fn should_keep_alive_response(&self, version: u8, status: Option<u16>) -> bool {
        !matches!(status, Some(101)) && self.connection.persists(version) && (self.content_length.is_some() || self.is_chunked || matches!(status, Some(c) if no_body_status(c)))
    }

    /// Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`].
    #[inline]
    pub const fn response_framing(&self, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
        response_framing_impl(self.content_length, self.is_chunked, status, method)
    }

    /// Returns `true` when the response connection should persist for HTTP minor `version`, `status`, and originating [`RequestMethod`].
    #[inline]
    pub const fn should_keep_alive_response_for_method(&self, version: u8, status: Option<u16>, method: RequestMethod) -> bool {
        !matches!(status, Some(101)) && !is_connect_2xx(status, method) && self.connection.persists(version) && !matches!(self.response_framing(status, method), ResponseFraming::CloseDelimited)
    }

    /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.upgrade.is_some() && self.connection.has_upgrade()
    }

    /// Parses the validated `Host` header span into an [`uri::Authority`], if present.
    #[inline]
    pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
        self.host.map(|h| uri::parse_authority(buf, h))
    }
}

/// `Complete` payload of `parse_request_secure`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureOutcome {
    /// Total bytes consumed from the input buffer.
    pub consumed: usize,
    /// Span of the HTTP request method.
    pub method: Span,
    /// Span of the HTTP request-target.
    pub path: Span,
    /// HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).
    pub version: u8,
    /// Number of parsed headers.
    pub header_count: usize,
    /// Parsed `Content-Length` value, if present.
    pub content_length: Option<u64>,
    /// True when `Transfer-Encoding` ends in `chunked`.
    pub is_chunked: bool,
    /// Span of the validated `Host` header value, if present.
    pub host: Option<Span>,
    /// Span of the first `Upgrade` header value, if present.
    pub upgrade: Option<Span>,
    /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
    pub h2c_upgrade: bool,
    /// Observed `Connection` header signals.
    pub connection: ConnectionSignals,
    /// True when `Expect: 100-continue` was observed.
    pub expect_100_continue: bool,
}

impl SecureOutcome {
    #[doc(hidden)]
    #[inline]
    pub const fn _from_meta(consumed: usize, method: Span, path: Span, version: u8, header_count: usize, m: SecureMetadata) -> Self {
        Self {
            consumed,
            method,
            path,
            version,
            header_count,
            content_length: m.content_length,
            is_chunked: m.is_chunked,
            host: m.host,
            upgrade: m.upgrade,
            h2c_upgrade: m.h2c_upgrade,
            connection: m.connection,
            expect_100_continue: m.expect_100_continue,
        }
    }

    /// Returns `true` when `Expect: 100-continue` was observed.
    #[inline]
    pub const fn has_expect_100_continue(&self) -> bool {
        self.expect_100_continue
    }

    /// Returns `true` when the request connection should persist.
    pub const fn should_keep_alive(&self) -> bool {
        self.connection.persists(self.version)
    }

    /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.upgrade.is_some() && self.connection.has_upgrade()
    }

    /// Parses the request-target span (`self.path`) into a zero-copy [`uri::ParsedTarget`].
    #[inline]
    pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> {
        uri::parse_target(buf, self.path)
    }

    /// Parses the request-target span (`self.path`) with configurable browser-target leniency.
    #[inline]
    pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> {
        uri::parse_target_with_browser(buf, self.path, allow_browser_target)
    }

    /// Parses the validated `Host` header span into an [`uri::Authority`], if present.
    #[inline]
    pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
        self.host.map(|h| uri::parse_authority(buf, h))
    }
}

/// `Complete` payload of `parse_response_secure`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureResponseOutcome {
    /// Total bytes consumed from the input buffer.
    pub consumed: usize,
    /// HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).
    pub version: u8,
    /// 3-digit HTTP status code.
    pub code: u16,
    /// Span of the HTTP reason phrase.
    pub reason: Span,
    /// Number of parsed headers.
    pub header_count: usize,
    /// Parsed `Content-Length` value, if present.
    pub content_length: Option<u64>,
    /// True when `Transfer-Encoding` ends in `chunked`.
    pub is_chunked: bool,
    /// Span of the first `Upgrade` header value, if present.
    pub upgrade: Option<Span>,
    /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
    pub h2c_upgrade: bool,
    /// Observed `Connection` header signals.
    pub connection: ConnectionSignals,
}

impl SecureResponseOutcome {
    #[doc(hidden)]
    #[inline]
    pub const fn _from_meta(consumed: usize, version: u8, code: u16, reason: Span, header_count: usize, m: SecureMetadata) -> Self {
        Self { consumed, version, code, reason, header_count, content_length: m.content_length, is_chunked: m.is_chunked, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection }
    }

    /// Returns `true` when `Connection` and HTTP version allow persistence for a bodyless response (e.g. `HEAD`).
    pub const fn should_keep_alive_without_body(&self) -> bool {
        self.connection.persists(self.version)
    }

    /// Returns `true` when the response connection should persist given its framing and status code.
    ///
    /// Returns `false` for `101 Switching Protocols` since the connection leaves HTTP/1.x framing.
    pub const fn should_keep_alive(&self) -> bool {
        self.code != 101 && self.should_keep_alive_without_body() && (self.content_length.is_some() || self.is_chunked || no_body_status(self.code))
    }

    /// Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`].
    #[inline]
    pub const fn response_framing(&self, method: RequestMethod) -> ResponseFraming {
        response_framing_impl(self.content_length, self.is_chunked, Some(self.code), method)
    }

    /// Returns `true` when the response connection should persist given the originating [`RequestMethod`].
    ///
    /// Returns `false` for `101 Switching Protocols` and `2xx` `CONNECT` responses.
    #[inline]
    pub const fn should_keep_alive_for_method(&self, method: RequestMethod) -> bool {
        self.code != 101 && !is_connect_2xx(Some(self.code), method) && self.connection.persists(self.version) && !matches!(self.response_framing(method), ResponseFraming::CloseDelimited)
    }

    /// Returns `true` when the response is a `101 Switching Protocols` upgrade.
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.code == 101 && self.upgrade.is_some() && self.connection.has_upgrade()
    }
}

/// Syntax-parse failure, mirroring `marbhttp-header::Error`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Input violates HTTP/1.x syntax or contains invalid spans.
    Invalid,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::Invalid => "invalid HTTP syntax",
        })
    }
}

impl core::error::Error for ParseError {}

/// Result of `parse_request_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureStatus {
    /// Complete validated request head.
    Complete(SecureOutcome),
    /// More bytes are needed before the request head is complete.
    Partial,
}

/// Result of `parse_response_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureResponseStatus {
    /// Complete validated response head.
    Complete(SecureResponseOutcome),
    /// More bytes are needed before the response head is complete.
    Partial,
}

/// HTTP/1.x response body framing determined from validated headers, status code, and originating request method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseFraming {
    /// Response carries no HTTP message body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT` tunnel).
    NoBody,
    /// Response body has an exact `Content-Length` in bytes.
    ContentLength(u64),
    /// Response body uses `Transfer-Encoding: chunked`.
    Chunked,
    /// Response body is delimited by connection close (EOF).
    CloseDelimited,
}

/// Tunable fail-closed configuration for secure HTTP/1.x head validation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureConfig {
    /// Maximum consumed header length in bytes (default 65,536).
    pub max_head: usize,
    /// Maximum header count (default 48).
    pub max_headers: usize,
    /// Maximum header-name length in bytes (default 256).
    pub max_name: usize,
    /// Maximum header-value length in bytes (default 65,536).
    pub max_value: usize,
    /// Reject any header name containing `_` (default true).
    pub strict_no_underscores: bool,
    /// Accept single- or multi-line Transfer-Encoding lists ending in a single `chunked` (default false).
    pub allow_te_list: bool,
    /// Reject bare LF/CR line endings (default true).
    pub strict_crlf: bool,
    /// Maximum leading empty lines before the request line (default 1).
    pub max_leading_empty_lines: usize,
    /// Maximum Content-Length value (default 2^63 - 1).
    pub max_content_length: u64,
    /// Accept any token method instead of the nine known methods (default false).
    pub allow_any_method: bool,
    /// Maximum request-target length in bytes (default 65,536).
    pub max_target: usize,
    /// Accept extra unencoded printable browser target chars (default false).
    pub allow_browser_target: bool,
    /// Accept spaces/tabs before `:` in responses (default false).
    pub allow_spaces_after_header_name_in_responses: bool,
    /// Accept multiple SP in response status lines (default false).
    pub allow_multiple_spaces_in_response_status_delimiters: bool,
    /// Accept non-dangerous control bytes in response values (default false).
    pub allow_relaxed_header_values: bool,
    /// Accept RFC 8441 / RFC 9220 Extended CONNECT (`:protocol`) in binary HTTP requests (default false).
    pub allow_extended_connect: bool,
    /// Reject http/https binary-HTTP requests missing both `:authority` and `host` headers (default false).
    pub require_authority_or_host: bool,
}

impl SecureConfig {
    /// Creates a fail-closed configuration with default security limits.
    pub const fn new() -> Self {
        Self {
            max_head: 65_536,
            max_headers: 48,
            max_name: 256,
            max_value: 65_536,
            strict_no_underscores: true,
            allow_te_list: false,
            strict_crlf: true,
            max_leading_empty_lines: 1,
            max_content_length: i64::MAX as u64,
            allow_any_method: false,
            max_target: 65_536,
            allow_browser_target: false,
            allow_spaces_after_header_name_in_responses: false,
            allow_multiple_spaces_in_response_status_delimiters: false,
            allow_relaxed_header_values: false,
            allow_extended_connect: false,
            require_authority_or_host: false,
        }
    }

    /// Returns `true` if any response leniency option is enabled.
    pub const fn has_response_leniency(&self) -> bool {
        self.allow_spaces_after_header_name_in_responses || self.allow_multiple_spaces_in_response_status_delimiters || self.allow_relaxed_header_values
    }

    /// Maximum consumed header length in bytes (default 65,536).
    pub const fn with_max_head(mut self, max_head: usize) -> Self {
        self.max_head = max_head;
        self
    }

    /// Maximum header count (default 48).
    pub const fn with_max_headers(mut self, max_headers: usize) -> Self {
        self.max_headers = max_headers;
        self
    }

    /// Maximum header-name length in bytes (default 256).
    pub const fn with_max_name(mut self, max_name: usize) -> Self {
        self.max_name = max_name;
        self
    }

    /// Maximum header-value length in bytes (default 65,536).
    pub const fn with_max_value(mut self, max_value: usize) -> Self {
        self.max_value = max_value;
        self
    }

    /// Reject any header name containing `_` (default true).
    pub const fn with_strict_no_underscores(mut self, strict_no_underscores: bool) -> Self {
        self.strict_no_underscores = strict_no_underscores;
        self
    }

    /// Accept single- or multi-line Transfer-Encoding lists ending in a single `chunked` (default false).
    pub const fn with_allow_te_list(mut self, allow_te_list: bool) -> Self {
        self.allow_te_list = allow_te_list;
        self
    }

    /// Reject bare LF/CR line endings (default true).
    pub const fn with_strict_crlf(mut self, strict_crlf: bool) -> Self {
        self.strict_crlf = strict_crlf;
        self
    }

    /// Maximum leading empty lines before the request line (default 1).
    pub const fn with_max_leading_empty_lines(mut self, max_leading_empty_lines: usize) -> Self {
        self.max_leading_empty_lines = max_leading_empty_lines;
        self
    }

    /// Maximum Content-Length value (default 2^63 - 1).
    pub const fn with_max_content_length(mut self, max_content_length: u64) -> Self {
        self.max_content_length = max_content_length;
        self
    }

    /// Accept any token method instead of the nine known methods (default false).
    pub const fn with_allow_any_method(mut self, allow_any_method: bool) -> Self {
        self.allow_any_method = allow_any_method;
        self
    }

    /// Maximum request-target length in bytes (default 65,536).
    pub const fn with_max_target(mut self, max_target: usize) -> Self {
        self.max_target = max_target;
        self
    }

    /// Accept extra unencoded printable browser target chars (default false).
    pub const fn with_allow_browser_target(mut self, allow_browser_target: bool) -> Self {
        self.allow_browser_target = allow_browser_target;
        self
    }

    /// Accept spaces/tabs before `:` in responses (default false).
    pub const fn with_allow_spaces_after_header_name_in_responses(mut self, allow_spaces_after_header_name_in_responses: bool) -> Self {
        self.allow_spaces_after_header_name_in_responses = allow_spaces_after_header_name_in_responses;
        self
    }

    /// Accept multiple SP in response status lines (default false).
    pub const fn with_allow_multiple_spaces_in_response_status_delimiters(mut self, allow_multiple_spaces_in_response_status_delimiters: bool) -> Self {
        self.allow_multiple_spaces_in_response_status_delimiters = allow_multiple_spaces_in_response_status_delimiters;
        self
    }

    /// Accept non-dangerous control bytes in response values (default false).
    pub const fn with_allow_relaxed_header_values(mut self, allow_relaxed_header_values: bool) -> Self {
        self.allow_relaxed_header_values = allow_relaxed_header_values;
        self
    }

    /// Accept RFC 8441 / RFC 9220 Extended CONNECT (`:protocol`) in binary HTTP requests (default false).
    pub const fn with_allow_extended_connect(mut self, allow_extended_connect: bool) -> Self {
        self.allow_extended_connect = allow_extended_connect;
        self
    }

    /// Reject http/https binary-HTTP requests missing both `:authority` and `host` headers (default false).
    pub const fn with_require_authority_or_host(mut self, require_authority_or_host: bool) -> Self {
        self.require_authority_or_host = require_authority_or_host;
        self
    }
}

impl Default for SecureConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Granular rejection error from secure HTTP/1.x head validation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureError {
    /// Underlying HTTP syntax or span error.
    Parse(ParseError),
    /// HTTP header section exceeds configured limit.
    TooLarge,
    /// Duplicate Content-Length header.
    DuplicateContentLength,
    /// Duplicate Transfer-Encoding header.
    DuplicateTransferEncoding,
    /// Conflicting Content-Length and Transfer-Encoding headers.
    ContentLengthAndTransferEncoding,
    /// Duplicate Host header.
    DuplicateHost,
    /// Missing Host header.
    MissingHost,
    /// Unknown HTTP method.
    UnknownMethod,
    /// Malformed HTTP method.
    MalformedMethod,
    /// Host header does not match request-target authority.
    HostAuthorityMismatch,
    /// Underscore not allowed in header name.
    UnderscoreInHeaderName,
    /// Malformed Content-Length header.
    MalformedContentLength,
    /// Content-Length exceeds configured maximum.
    ContentLengthTooLarge,
    /// Malformed Transfer-Encoding header.
    MalformedTransferEncoding,
    /// Malformed Host header.
    MalformedHost,
    /// Malformed request-target.
    MalformedRequestTarget,
    /// Malformed header name.
    MalformedHeaderName,
    /// Malformed header value.
    MalformedHeaderValue,
    /// Bare line ending not allowed.
    BareLineEnding,
    /// Unexpected body framing header for method or status.
    UnexpectedBody,
    /// Too many leading empty lines.
    TooManyLeadingEmptyLines,
    /// Connection header lists forbidden framing header.
    ConnectionListsFramingHeader,
    /// Request-target exceeds configured maximum length.
    TargetTooLarge,
}

impl core::fmt::Display for SecureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse(e) => core::fmt::Display::fmt(e, f),
            Self::TooLarge => f.write_str("HTTP header section exceeds configured limit"),
            Self::DuplicateContentLength => f.write_str("duplicate Content-Length header"),
            Self::DuplicateTransferEncoding => f.write_str("duplicate Transfer-Encoding header"),
            Self::ContentLengthAndTransferEncoding => f.write_str("conflicting Content-Length and Transfer-Encoding headers"),
            Self::DuplicateHost => f.write_str("duplicate Host header"),
            Self::MissingHost => f.write_str("missing Host header"),
            Self::UnknownMethod => f.write_str("unknown HTTP method"),
            Self::MalformedMethod => f.write_str("malformed HTTP method"),
            Self::HostAuthorityMismatch => f.write_str("Host header does not match request-target authority"),
            Self::UnderscoreInHeaderName => f.write_str("underscore not allowed in header name"),
            Self::MalformedContentLength => f.write_str("malformed Content-Length header"),
            Self::ContentLengthTooLarge => f.write_str("Content-Length exceeds configured maximum"),
            Self::MalformedTransferEncoding => f.write_str("malformed Transfer-Encoding header"),
            Self::MalformedHost => f.write_str("malformed Host header"),
            Self::MalformedRequestTarget => f.write_str("malformed request-target"),
            Self::MalformedHeaderName => f.write_str("malformed header name"),
            Self::MalformedHeaderValue => f.write_str("malformed header value"),
            Self::BareLineEnding => f.write_str("bare line ending not allowed"),
            Self::UnexpectedBody => f.write_str("unexpected body framing header for method or status"),
            Self::TooManyLeadingEmptyLines => f.write_str("too many leading empty lines"),
            Self::ConnectionListsFramingHeader => f.write_str("Connection header lists forbidden framing header"),
            Self::TargetTooLarge => f.write_str("request-target exceeds configured maximum length"),
        }
    }
}

impl core::error::Error for SecureError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        if let Self::Parse(e) = self {
            Some(e)
        } else {
            None
        }
    }
}
