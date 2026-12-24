//! Core HTTP/1.x security types, RFC 9110 character/SWAR tables, and the single-source-of-truth
//! security header registry.

use crate::binary_http::RequestMethod;
use crate::host::host_valid;
use crate::uri;

// ---------------------------------------------------------------------------
// Zero-cost inline byte-loading & SWAR helpers (replacing opaque `m!(...)` macros)
// ---------------------------------------------------------------------------

#[inline(always)]
pub(crate) fn read_le_u16(s: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(s[off..off + 2].try_into().unwrap())
}

#[inline(always)]
pub(crate) fn read_le_u32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(s[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub(crate) fn read_le_u64(s: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(s[off..off + 8].try_into().unwrap())
}

/// ASCII case-insensitive comparison of 2 bytes against a lowercase ASCII-alpha literal.
///
/// Exact because `(b | 0x20)` maps into `b'a'..=b'z'` only for `b'A'..=b'Z'` and `b'a'..=b'z'`.
#[inline(always)]
pub(crate) fn eq_ascii_lower_alpha2(s: &[u8], off: usize, lit: &[u8; 2]) -> bool {
    (read_le_u16(s, off) | 0x2020) == u16::from_le_bytes(*lit)
}

/// ASCII case-insensitive comparison of 4 bytes against a lowercase ASCII-alpha literal.
#[inline(always)]
pub(crate) fn eq_ascii_lower_alpha4(s: &[u8], off: usize, lit: &[u8; 4]) -> bool {
    (read_le_u32(s, off) | 0x2020_2020) == u32::from_le_bytes(*lit)
}

/// ASCII case-insensitive comparison of 8 bytes against a lowercase ASCII-alpha literal.
#[inline(always)]
pub(crate) fn eq_ascii_lower_alpha8(s: &[u8], off: usize, lit: &[u8; 8]) -> bool {
    (read_le_u64(s, off) | _swar::LOWER) == u64::from_le_bytes(*lit)
}

/// ASCII case-insensitive comparison of a 7-byte slice against two overlapping 4-byte alpha literals.
#[inline(always)]
pub(crate) fn eq_ascii_lower_alpha7(s: &[u8], head4: &[u8; 4], tail4: &[u8; 4]) -> bool {
    s.len() == 7 && eq_ascii_lower_alpha4(s, 0, head4) && eq_ascii_lower_alpha4(s, 3, tail4)
}

#[inline(always)]
pub(crate) fn load16(s: &[u8], off: usize) -> &[u8; 16] {
    s[off..off + 16].try_into().unwrap()
}

#[inline(always)]
pub(crate) fn or16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = a[i] | b[i];
    }
    r
}

#[inline(always)]
pub(crate) fn any_nonzero_16(a: [u8; 16]) -> bool {
    u128::from_ne_bytes(a) != 0
}

#[inline(always)]
pub(crate) fn any_nonzero_masked_16(a: [u8; 16], len: usize) -> bool {
    let mask = LEN_MASK[len];
    let mut masked = [0u8; 16];
    for i in 0..16 {
        masked[i] = a[i] & mask[i];
    }
    any_nonzero_16(masked)
}

// ---------------------------------------------------------------------------
// Core Public Types
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Response Framing Helpers
// ---------------------------------------------------------------------------

#[inline(always)]
pub(crate) const fn no_body_status(c: u16) -> bool {
    c < 200 || c == 204 || c == 304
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

// ---------------------------------------------------------------------------
// Canonical Internal SWAR Helpers (shared across workspace crates)
// ---------------------------------------------------------------------------

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    use super::read_le_u64;

    /// Packs up to 8 bytes starting at `at` into a little-endian `u64`.
    pub const fn pack8(s: &[u8], at: usize) -> u64 {
        let mut w = 0u64;
        let mut i = 0;
        while i < 8 {
            if at + i < s.len() {
                w |= (s[at + i] as u64) << (8 * i);
            }
            i += 1;
        }
        w
    }

    const CL: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 6));
    const TE: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 9));
    pub(crate) const LOWER: u64 = 0x2020_2020_2020_2020;
    const H8: u64 = 0x8080_8080_8080_8080;

    /// Returns a SWAR bitmask with bit 7 set in each lane of `w` equal to `c`.
    #[inline(always)]
    pub const fn word_has_mask(w: u64, c: u8) -> u64 {
        let z = w ^ (c as u64 * 0x0101_0101_0101_0101);
        z.wrapping_sub(0x0101_0101_0101_0101) & !z & H8
    }

    /// Returns `true` when `n` is ASCII case-insensitively `"content-length"`.
    #[inline(always)]
    pub fn is_content_length_14(n: &[u8]) -> bool {
        n.len() == 14 && (read_le_u64(n, 0) | 0x0020_2020_2020_2020) == CL.0 && (read_le_u64(n, 6) | 0x2020_2020_2020_0020) == CL.1
    }

    /// Returns `true` when `n` is ASCII case-insensitively `"transfer-encoding"`.
    #[inline(always)]
    pub fn is_transfer_encoding_17(n: &[u8]) -> bool {
        n.len() == 17 && n[8] == b'-' && (read_le_u64(n, 0) | LOWER) == TE.0 && (read_le_u64(n, 9) | LOWER) == TE.1
    }

    /// Returns `true` when lowercase 4-byte little-endian `w4_lower` equals `"host"`.
    #[inline(always)]
    pub const fn is_host_w4(w4_lower: u32) -> bool {
        w4_lower == u32::from_le_bytes(*b"host")
    }

    /// Returns `true` if a header name of length `len` starting with `first_byte` could match any HTTP/1.x security/framing header.
    #[inline(always)]
    pub const fn maybe_security_header_first(len: usize, first_byte: u8) -> bool {
        if len > 17 {
            return false;
        }
        let f = first_byte | 0x20;
        (f == super::SEC_FIRST_BYTE[len]) | ((len == 14) & (f == b'h'))
    }
}

// ---------------------------------------------------------------------------
// RFC 9110 Character Lookup Tables & Security Header Registry
// ---------------------------------------------------------------------------

/// The RFC 9110 tchar table, used for header-name validation.
pub const TE_TOKEN_CHARS: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        );
        i += 1;
    }
    t
};

/// Shared RFC 9110 tchar lookup table alias for sibling crates.
#[doc(hidden)]
pub const TOKEN_MAP: [bool; 256] = TE_TOKEN_CHARS;

/// Shared ASCII hexadecimal nibble lookup table (`0..=15`, or `0xFF` for non-hex bytes).
#[doc(hidden)]
pub const HEX_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xFF,
        };
        i += 1;
    }
    t
};

pub(crate) const PCHAR_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = match b {
            b'%' => 3,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
            _ => 0,
        };
        i += 1;
    }
    t
};

pub(crate) const LEN_MASK: [[u8; 16]; 17] = {
    let mut t = [[0u8; 16]; 17];
    let mut l = 0;
    while l <= 16 {
        let mut i = 0;
        while i < l {
            t[l][i] = 0xff;
            i += 1;
        }
        l += 1;
    }
    t
};

pub(crate) const SEC_FIRST_BYTE: [u8; 18] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't'];

pub(crate) const SEC_FIRST_MASK_M1: [u32; 16] = [0, 0, 0, 1 << (b'h' & 31), 0, 1 << (b'e' & 31), 1 << (b'u' & 31), 0, 0, 1 << (b'c' & 31), 0, 0, 0, (1 << (b'c' & 31)) | (1 << (b'h' & 31)), 0, 0];

/// Security-sensitive header names that must NEVER be accepted when obscured with `_`
/// (even when `strict_no_underscores == false`), across HTTP/1.x, HTTP/2, and HTTP/3.
const OBSCURED_SECURITY_HEADERS: [&[u8]; 9] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade", b"keep-alive", b"proxy-connection", b"te"];

/// Canonical security-relevant header classification for HTTP/1.x framing validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameKind {
    Other,
    Host,
    Expect,
    Connection,
    Upgrade,
    ContentLength,
    Http2Settings,
    TransferEncoding,
}

#[inline(always)]
pub(crate) const fn is_ctl_byte(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

#[inline(always)]
pub(crate) const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 {
    const B: u64 = 0x0101_0101_0101_0101;
    !((w | 0x8080_8080_8080_8080).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B)
}

#[inline(always)]
pub(crate) const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 {
    const B: u32 = 0x0101_0101;
    !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B)
}

#[inline(always)]
const fn swar_bad_alnum8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080
}

#[inline(always)]
const fn swar_bad_alnum4(w: u32) -> u32 {
    let z = w ^ 0x2d2d_2d2d;
    (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'0', b'9') & !(z.wrapping_sub(0x0101_0101) & !z & 0x8080_8080))) & 0x8080_8080
}

#[inline(always)]
fn bad_alnum(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i] ^ b'-');
    }
    r
}

#[inline(always)]
pub(crate) const fn swar_bad_vchar8(w: u64) -> u64 {
    (w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080
}

#[inline(always)]
const fn swar_bad_vchar4(w: u32) -> u32 {
    (w | w.wrapping_sub(0x2020_2020) | w.wrapping_add(0x0101_0101)) & 0x8080_8080
}

#[inline(always)]
fn bad_val_byte(b: u8) -> u8 {
    0x20u8.saturating_sub(b).min(b ^ 0x09) | 1u8.saturating_sub(b ^ 0x7f)
}

#[inline(always)]
pub(crate) fn bad_val(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = bad_val_byte(c[i]);
    }
    r
}

#[inline(always)]
fn bad_val_fast(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = c[i].wrapping_sub(0x20).saturating_sub(0x5e);
    }
    r
}

#[inline(always)]
pub(crate) fn scan_ge16_pos(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> usize {
    let l = v.len();
    if l <= 32 {
        if any_nonzero_16(f(load16(v, 0))) {
            return 0;
        }
        return if l == 16 || !any_nonzero_16(f(load16(v, l - 16))) { l } else { l - 16 };
    }
    let (chunks64, _) = v.as_chunks::<64>();
    let mut off = 0usize;
    for ch in chunks64 {
        let a = f(load16(ch, 0));
        let b = f(load16(ch, 16));
        let c = f(load16(ch, 32));
        let d = f(load16(ch, 48));
        if any_nonzero_16(or16(or16(a, b), or16(c, d))) {
            return off;
        }
        off += 64;
    }
    if l - off >= 32 {
        if any_nonzero_16(or16(f(load16(v, off)), f(load16(v, off + 16)))) {
            return off;
        }
        off += 32;
    }
    if l - off >= 16 {
        if any_nonzero_16(f(load16(v, off))) {
            return off;
        }
        off += 16;
    }
    if off == l || !any_nonzero_16(f(load16(v, l - 16))) {
        l
    } else {
        l - 16
    }
}

#[inline(always)]
fn scan_ge16(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> bool {
    scan_ge16_pos(v, f) == v.len()
}

#[inline(always)]
pub(crate) fn classify_name_kind(n: &[u8]) -> NameKind {
    match n.len() {
        4 if eq_ascii_lower_alpha4(n, 0, b"host") => NameKind::Host,
        6 if eq_ascii_lower_alpha4(n, 0, b"expe") && eq_ascii_lower_alpha2(n, 4, b"ct") => NameKind::Expect,
        7 if eq_ascii_lower_alpha4(n, 0, b"upgr") && eq_ascii_lower_alpha4(n, 3, b"rade") => NameKind::Upgrade,
        10 if eq_ascii_lower_alpha8(n, 0, b"connecti") && eq_ascii_lower_alpha2(n, 8, b"on") => NameKind::Connection,
        14 if _swar::is_content_length_14(n) => NameKind::ContentLength,
        14 if n[4] == b'2' && n[5] == b'-' && eq_ascii_lower_alpha4(n, 0, b"http") && eq_ascii_lower_alpha8(n, 6, b"settings") => NameKind::Http2Settings,
        17 if _swar::is_transfer_encoding_17(n) => NameKind::TransferEncoding,
        _ => NameKind::Other,
    }
}

#[cold]
#[inline(never)]
fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> {
    if !n.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
        return Err(SecureError::MalformedHeaderName);
    }
    Ok(n.contains(&b'_'))
}

#[inline(always)]
pub(crate) fn name_has_no_us_fast(b: &[u8], no: usize, nl: usize) -> bool {
    if nl == 0 || nl > 32 {
        return false;
    }
    if nl <= 8 {
        no + 8 <= b.len() && _swar::word_has_mask(read_le_u64(b, no) & (u64::MAX >> (64 - 8 * nl)), b'_') == 0
    } else if nl <= 16 {
        (_swar::word_has_mask(read_le_u64(b, no), b'_') | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_')) == 0
    } else {
        (_swar::word_has_mask(read_le_u64(b, no), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + 8), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + nl - 16), b'_')
            | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_'))
            == 0
    }
}

#[inline(always)]
pub(crate) fn has_us_le16(c: &[u8; 16], nl: usize) -> bool {
    let mut eq = [0u8; 16];
    for i in 0..16 {
        eq[i] = if c[i] == b'_' { 0xff } else { 0 };
    }
    any_nonzero_masked_16(eq, nl)
}

#[inline(always)]
pub(crate) fn classify_name_trusted(b: &[u8], no: usize, nl: usize) -> (bool, NameKind) {
    if name_has_no_us_fast(b, no, nl) {
        let kind = if _swar::maybe_security_header_first(nl, b[no]) { classify_name_kind(&b[no..no + nl]) } else { NameKind::Other };
        return (false, kind);
    }
    let n = &b[no..no + nl];
    let us = n.contains(&b'_');
    (us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) })
}

#[inline(always)]
pub(crate) fn classify_name_untrusted(b: &[u8], no: usize, nl: usize) -> Result<(bool, NameKind), SecureError> {
    let n = &b[no..no + nl];
    let us = if nl <= 16 && no + 16 <= b.len() {
        any_nonzero_masked_16(bad_alnum(load16(b, no)), nl) && validate_tchar_slow(n)?
    } else if (17..=32).contains(&nl) {
        any_nonzero_16(or16(bad_alnum(load16(n, 0)), bad_alnum(load16(n, nl - 16)))) && validate_tchar_slow(n)?
    } else {
        validate_tchar_slow(n)?
    };
    Ok((us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) }))
}

#[inline(always)]
pub(crate) fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> {
    s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))
}

#[inline(always)]
pub(crate) fn parse_cl_le19(v: &[u8]) -> Option<u64> {
    v.iter().try_fold(0u64, |n, &b| {
        let d = b.wrapping_sub(b'0');
        (d <= 9).then_some(n * 10 + d as u64)
    })
}

/// Parses an RFC 9110 §8.6 `Content-Length` value (`1*DIGIT`, checked arithmetic; leading zeros
/// such as `0042` normalize to `42` while duplicate `Content-Length` headers are always rejected).
#[inline]
pub fn parse_content_length(value: &[u8]) -> Option<u64> {
    match value.len() {
        0 => None,
        1..=19 => parse_cl_le19(value),
        _ => value.iter().try_fold(0u64, |n, &b| {
            let d = b.wrapping_sub(b'0');
            (d <= 9).then(|| n.checked_mul(10)?.checked_add(d as u64)).flatten()
        }),
    }
}

/// Trims leading and trailing HTTP OWS (`SP` / `HTAB`) from `value`.
#[doc(hidden)]
#[inline(always)]
pub fn trim_ows(value: &[u8]) -> &[u8] {
    trim_slice(value, 0).0
}

#[cold]
#[inline(never)]
pub(crate) fn trim_slice_slow(sl: &[u8], off: usize) -> (&[u8], usize) {
    let non_ows = |b: &u8| !matches!(b, b' ' | b'\t');
    let s = sl.iter().position(non_ows).unwrap_or(sl.len());
    let e = sl[s..].iter().rposition(non_ows).map_or(s, |i| s + i + 1);
    (&sl[s..e], off + s)
}

#[inline(always)]
pub(crate) fn trim_slice(mut sl: &[u8], mut off: usize) -> (&[u8], usize) {
    if let Some((&b' ', r)) = sl.split_first() {
        sl = r;
        off += 1;
    }
    if sl.is_empty() {
        return (sl, off);
    }
    let (a, b) = (sl[0], sl[sl.len() - 1]);
    if (a == b' ') | (a == b'\t') | (b == b' ') | (b == b'\t') {
        return trim_slice_slow(sl, off);
    }
    (sl, off)
}

#[inline]
pub(crate) fn te_list_line(value: &[u8]) -> Option<bool> {
    let (mut last, mut cnt) = (b"".as_slice(), 0usize);
    let ok = !value.is_empty()
        && value.split(|&b| b == b',').all(|p| {
            let t = trim_slice_slow(p, 0).0;
            cnt += usize::from(t.eq_ignore_ascii_case(b"chunked"));
            last = t;
            !t.is_empty() && t.iter().all(|&b| TE_TOKEN_CHARS[b as usize])
        });
    let last_chunked = last.eq_ignore_ascii_case(b"chunked");
    (ok && (cnt == 0 || (cnt == 1 && last_chunked))).then_some(last_chunked)
}

/// True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.
#[inline]
pub fn te_chunked(value: &[u8], allow_list: bool) -> bool {
    if !allow_list {
        trim_slice(value, 0).0.eq_ignore_ascii_case(b"chunked")
    } else {
        te_list_line(value) == Some(true)
    }
}

/// Compares `name` against `target` after replacing `_` with `-` and ASCII lower-casing.
#[doc(hidden)]
pub fn normalized_eq_security(n: &[u8], t: &[u8]) -> bool {
    n.len() == t.len() && n.iter().zip(t).all(|(&a, &b)| (if a == b'_' { b'-' } else { a.to_ascii_lowercase() }) == b.to_ascii_lowercase())
}

/// Compares `name` against `target` after stripping all `_` and ASCII lower-casing.
#[doc(hidden)]
pub fn stripped_eq_security(n: &[u8], t: &[u8]) -> bool {
    let mut ti = 0;
    n.iter().all(|&b| {
        b == b'_'
            || (ti < t.len() && b.eq_ignore_ascii_case(&t[ti]) && {
                ti += 1;
                true
            })
    }) && ti == t.len()
}

/// Single-source-of-truth check: returns `true` when `name` is an underscore-obscured form of
/// ANY header in [`OBSCURED_SECURITY_HEADERS`].
///
/// Takes no slice parameter so partial table checks are structurally impossible.
#[inline(always)]
pub(crate) fn is_obscured_security_name(name: &[u8]) -> bool {
    OBSCURED_SECURITY_HEADERS.iter().any(|&t| (normalized_eq_security(name, t) || stripped_eq_security(name, t)) && !name.eq_ignore_ascii_case(t))
}

/// Single-source-of-truth underscore policy shared across HTTP/1.x, HTTP/2, and HTTP/3.
///
/// Always called when `name` is known to contain `'_'`.
#[inline(always)]
pub(crate) fn reject_if_forbidden_underscore(name: &[u8], strict_no_underscores: bool) -> Result<(), SecureError> {
    if strict_no_underscores || is_obscured_security_name(name) {
        return Err(SecureError::UnderscoreInHeaderName);
    }
    Ok(())
}

/// Returns `true` when every byte in `value` is printable ASCII (`0x20..=0x7E`).
#[inline(always)]
pub(crate) fn is_all_vchar_sp(value: &[u8]) -> bool {
    let l = value.len();
    if l >= 32 {
        let main_len = l & !31;
        let main_bad = value[..main_len].iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e));
        let mut acc = bad_val_fast(load16(value, l - 16));
        if l - main_len > 16 {
            acc = or16(acc, bad_val_fast(load16(value, main_len)));
        }
        main_bad == 0 && !any_nonzero_16(acc)
    } else if l >= 16 {
        !any_nonzero_16(or16(bad_val_fast(load16(value, 0)), bad_val_fast(load16(value, l - 16))))
    } else if l >= 8 {
        (swar_bad_vchar8(u64::from_ne_bytes(value[..8].try_into().unwrap())) | swar_bad_vchar8(u64::from_ne_bytes(value[l - 8..].try_into().unwrap()))) == 0
    } else if l >= 4 {
        (swar_bad_vchar4(u32::from_ne_bytes(value[..4].try_into().unwrap())) | swar_bad_vchar4(u32::from_ne_bytes(value[l - 4..].try_into().unwrap()))) == 0
    } else {
        value.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0
    }
}

#[cold]
#[inline(never)]
fn value_control_free_slow(value: &[u8]) -> bool {
    value.iter().all(|&b| !is_ctl_byte(b))
}

/// True when `value` contains no control bytes except TAB and no `0x7F`.
#[inline]
pub fn value_control_free(value: &[u8]) -> bool {
    is_all_vchar_sp(value) || value_control_free_slow(value)
}

#[inline(always)]
pub(crate) fn tchar_name_valid_no_us(n: &[u8]) -> Result<bool, SecureError> {
    let l = n.len();
    if l >= 16 {
        if scan_ge16(n, bad_alnum) {
            return Ok(false);
        }
    } else if l >= 8 {
        if (swar_bad_alnum8(read_le_u64(n, 0)) | swar_bad_alnum8(read_le_u64(n, l - 8))) == 0 {
            return Ok(false);
        }
    } else if l >= 4 && (swar_bad_alnum4(read_le_u32(n, 0)) | swar_bad_alnum4(read_le_u32(n, l - 4))) == 0 {
        return Ok(false);
    }
    validate_tchar_slow(n)
}

#[inline]
fn tchar_name_valid(n: &[u8]) -> bool {
    tchar_name_valid_no_us(n).is_ok()
}

#[cold]
#[inline(never)]
fn known_method_other(m: &[u8]) -> bool {
    matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT")
}

#[cold]
#[inline(never)]
fn validate_any_method(m: &[u8]) -> Result<(), SecureError> {
    if m.is_empty() || !tchar_name_valid(m) {
        return Err(SecureError::MalformedMethod);
    }
    Ok(())
}

#[inline(always)]
pub(crate) fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
    if config.allow_any_method {
        return validate_any_method(m);
    }
    let ok = match m.len() {
        3 => m == b"GET" || m == b"PUT",
        4 => {
            let w = read_le_u32(m, 0);
            w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD")
        }
        _ => known_method_other(m),
    };
    if !ok {
        return Err(SecureError::UnknownMethod);
    }
    Ok(())
}

/// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
#[inline(always)]
pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> {
    validate_method_slice(span_bytes(buf, method)?, config)
}

#[inline(always)]
pub(crate) fn host_valid_checked(buf: &[u8], span: Span) -> Result<(), SecureError> {
    if host_valid(span_bytes(buf, span)?) {
        Ok(())
    } else {
        Err(SecureError::MalformedHost)
    }
}
