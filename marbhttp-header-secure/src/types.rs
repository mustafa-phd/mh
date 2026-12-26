//! Core public data types, configuration, framing metadata, and error enums for `marbhttp-header-secure`.

use crate::{binary_http::RequestMethod, doc_enum, doc_struct, impl_default, pub_consts, uri};

macro_rules! define_secure_config {
    ($($field:ident: $ty:ty = $def:expr, $with:ident => $doc:literal;)*) => {
        /// Tunable fail-closed configuration for secure HTTP/1.x head validation.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct SecureConfig {
            $(#[doc = $doc] pub $field: $ty,)*
        }
        impl SecureConfig {
            /// Creates a fail-closed configuration with default security limits.
            pub const fn new() -> Self {
                Self { $($field: $def,)* }
            }
            /// Returns `true` if any response leniency option is enabled.
            pub const fn has_response_leniency(&self) -> bool {
                self.allow_spaces_after_header_name_in_responses
                    || self.allow_multiple_spaces_in_response_status_delimiters
                    || self.allow_relaxed_header_values
            }
            $(
                #[doc = $doc]
                pub const fn $with(mut self, $field: $ty) -> Self {
                    self.$field = $field;
                    self
                }
            )*
        }
        impl_default!(SecureConfig => Self::new());
    };
}

macro_rules! define_secure_error {
    ($($var:ident => $doc:literal, $msg:literal;)*) => {
        /// Granular rejection error from secure HTTP/1.x head validation.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum SecureError {
            /// Underlying HTTP syntax or span error.
            Parse(ParseError),
            $(#[doc = $doc] $var,)*
        }
        impl core::fmt::Display for SecureError {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    Self::Parse(e) => core::fmt::Display::fmt(e, f),
                    $(Self::$var => f.write_str($msg),)*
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
    };
}

doc_struct! {
    /// Zero-copy head-line metadata handed off from `marbhttp-header` parsers to `marbhttp-header-secure`.
    #[doc(hidden)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct HeadMeta {
        known_method: u8 => "Known HTTP method tag (`0` = unknown/other, `1`..=`9` = GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH/TRACE/CONNECT).";
        strict_crlf: bool => "True when all observed line endings in the head were strict CRLF.";
        leading_empty_lines: u16 => "Number of leading empty lines skipped before the start line.";
    }
}
impl HeadMeta {
    pub_consts! {
        "Unknown or non-standard HTTP method tag." => METHOD_UNKNOWN: u8 = 0;
        "`GET` method tag." => METHOD_GET: u8 = 1;
        "`POST` method tag." => METHOD_POST: u8 = 2;
        "`HEAD` method tag." => METHOD_HEAD: u8 = 3;
        "`PUT` method tag." => METHOD_PUT: u8 = 4;
        "`DELETE` method tag." => METHOD_DELETE: u8 = 5;
        "`OPTIONS` method tag." => METHOD_OPTIONS: u8 = 6;
        "`PATCH` method tag." => METHOD_PATCH: u8 = 7;
        "`TRACE` method tag." => METHOD_TRACE: u8 = 8;
        "`CONNECT` method tag." => METHOD_CONNECT: u8 = 9;
    }
    #[doc = "Constructs a [`HeadMeta`] handoff value."]
    #[inline(always)]
    pub const fn new(known_method: u8, strict_crlf: bool, leading_empty_lines: u16) -> Self {
        Self { known_method, strict_crlf, leading_empty_lines }
    }
    #[doc = "Returns `true` when `known_method` is one of the 9 standard methods."]
    #[inline(always)]
    pub const fn is_known_method(self) -> bool {
        self.known_method >= Self::METHOD_GET && self.known_method <= Self::METHOD_CONNECT
    }
    #[doc = "Returns `true` when `known_method` is `CONNECT`."]
    #[inline(always)]
    pub const fn is_connect(self) -> bool {
        self.known_method == Self::METHOD_CONNECT
    }
}
doc_struct! {
    /// Byte span (`off`, `len`) into the caller's buffer (8 bytes, `#[repr(C)]`).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Span {
        off: u32 => "Byte offset from the start of the buffer.";
        len: u32 => "Length in bytes.";
    }
}
doc_struct! {
    /// One parsed header as name/value spans.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Header {
        name: Span => "Span of the header name.";
        value: Span => "Span of the header value.";
    }
}
doc_struct! {
    /// Framing metadata returned by secure head validators.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecureMetadata {
        content_length: Option<u64> => "Parsed `Content-Length` value, if present.";
        is_chunked: bool => "True when `Transfer-Encoding` ends in `chunked`.";
        host: Option<Span> => "Span of the validated `Host` header value, if present.";
        upgrade: Option<Span> => "Span of the first `Upgrade` header value, if present.";
        h2c_upgrade: bool => "True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.";
        connection: ConnectionSignals => "Observed `Connection` header signals.";
        expect_100_continue: bool => "True when `Expect: 100-continue` was observed.";
    }
}
doc_struct! {
    /// `Complete` payload of `parse_request_secure`.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecureOutcome {
        consumed: usize => "Total bytes consumed from the input buffer.";
        method: Span => "Span of the HTTP request method.";
        path: Span => "Span of the HTTP request-target.";
        version: u8 => "HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).";
        header_count: usize => "Number of parsed headers.";
        content_length: Option<u64> => "Parsed `Content-Length` value, if present.";
        is_chunked: bool => "True when `Transfer-Encoding` ends in `chunked`.";
        host: Option<Span> => "Span of the validated `Host` header value, if present.";
        upgrade: Option<Span> => "Span of the first `Upgrade` header value, if present.";
        h2c_upgrade: bool => "True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.";
        connection: ConnectionSignals => "Observed `Connection` header signals.";
        expect_100_continue: bool => "True when `Expect: 100-continue` was observed.";
    }
}
doc_struct! {
    /// `Complete` payload of `parse_response_secure`.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecureResponseOutcome {
        consumed: usize => "Total bytes consumed from the input buffer.";
        version: u8 => "HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).";
        code: u16 => "3-digit HTTP status code.";
        reason: Span => "Span of the HTTP reason phrase.";
        header_count: usize => "Number of parsed headers.";
        content_length: Option<u64> => "Parsed `Content-Length` value, if present.";
        is_chunked: bool => "True when `Transfer-Encoding` ends in `chunked`.";
        upgrade: Option<Span> => "Span of the first `Upgrade` header value, if present.";
        h2c_upgrade: bool => "True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.";
        connection: ConnectionSignals => "Observed `Connection` header signals.";
    }
}
doc_enum! {
    /// Syntax-parse failure, mirroring `marbhttp-header::Error`.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ParseError {
        Invalid => "Input violates HTTP/1.x syntax or contains invalid spans.";
    }
}
doc_enum! {
    /// Result of `parse_request_secure`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SecureStatus {
        Complete(SecureOutcome) => "Complete validated request head.";
        Partial => "More bytes are needed before the request head is complete.";
    }
}
doc_enum! {
    /// Result of `parse_response_secure`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SecureResponseStatus {
        Complete(SecureResponseOutcome) => "Complete validated response head.";
        Partial => "More bytes are needed before the response head is complete.";
    }
}
doc_enum! {
    /// HTTP/1.x response body framing determined from validated headers, status code, and originating request method.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ResponseFraming {
        NoBody => "Response carries no HTTP message body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT` tunnel).";
        ContentLength(u64) => "Response body has an exact `Content-Length` in bytes.";
        Chunked => "Response body uses `Transfer-Encoding: chunked`.";
        CloseDelimited => "Response body is delimited by connection close (EOF).";
    }
}
/// 1-byte bitfield of `Connection` header tokens observed during validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSignals(pub(crate) u8);
impl Span {
    #[doc = "Returns the byte slice covered by this span in `buf`."]
    #[inline]
    pub fn as_slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.as_range()]
    }
    #[doc = "Returns the byte slice covered by this span in `buf`, or `None` if out of bounds."]
    #[inline]
    pub fn get(self, buf: &[u8]) -> Option<&[u8]> {
        buf.get(self.off as usize..(self.off as usize).checked_add(self.len as usize)?)
    }
    #[doc = "Returns `true` when this span has zero length."]
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
    #[doc = "Returns the `start..end` byte index range of this span without panicking on overflow."]
    #[inline]
    pub const fn as_range(self) -> core::ops::Range<usize> {
        let s = self.off as usize;
        s..s.saturating_add(self.len as usize)
    }
}
impl ConnectionSignals {
    #[doc = "Constructs `ConnectionSignals` directly from raw bitflags (`1` = keep-alive, `2` = close, `4` = upgrade)."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _from_bits(bits: u8) -> Self {
        Self(bits & 0x7)
    }
    #[doc = "Returns `true` if `Connection` included `keep-alive`."]
    #[inline]
    pub const fn has_keep_alive(self) -> bool {
        (self.0 & 1) != 0
    }
    #[doc = "Returns `true` if `Connection` included `close`."]
    #[inline]
    pub const fn has_close(self) -> bool {
        (self.0 & 2) != 0
    }
    #[doc = "Returns `true` if `Connection` included `upgrade`."]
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
const fn response_framing_impl(cl: Option<u64>, chunked: bool, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
    if is_no_body_response(status, method) {
        ResponseFraming::NoBody
    } else if chunked {
        ResponseFraming::Chunked
    } else if let Some(n) = cl {
        ResponseFraming::ContentLength(n)
    } else {
        ResponseFraming::CloseDelimited
    }
}
#[inline]
const fn keep_alive_resp_impl(conn: ConnectionSignals, cl: Option<u64>, chunked: bool, version: u8, status: Option<u16>, method: RequestMethod) -> bool {
    !matches!(status, Some(101)) && !is_connect_2xx(status, method) && conn.persists(version) && !matches!(response_framing_impl(cl, chunked, status, method), ResponseFraming::CloseDelimited)
}
macro_rules! impl_req_meta_methods {
    () => {
        #[doc = "Returns `true` when `Expect: 100-continue` was observed."]
        #[inline]
        pub const fn has_expect_100_continue(&self) -> bool {
            self.expect_100_continue
        }
        #[doc = "Returns `true` when both `Upgrade` and `Connection: upgrade` are present."]
        pub const fn is_protocol_upgrade(&self) -> bool {
            self.upgrade.is_some() && self.connection.has_upgrade()
        }
        #[doc = "Parses the validated `Host` header span into an [`uri::Authority`], if present."]
        #[inline]
        pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> {
            self.host.map(|h| uri::parse_authority(buf, h))
        }
    };
}
impl SecureMetadata {
    #[doc(hidden)]
    #[inline]
    pub const fn _new(content_length: Option<u64>, is_chunked: bool, host: Option<Span>, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals) -> Self {
        Self { content_length, is_chunked, host, upgrade, h2c_upgrade, connection, expect_100_continue: false }
    }
    impl_req_meta_methods!();
    #[doc = "Returns `true` when the request connection should persist for HTTP minor `version`."]
    pub const fn should_keep_alive_request(&self, version: u8) -> bool {
        self.connection.persists(version)
    }
    #[doc = "Returns `true` when the response connection should persist for HTTP minor `version` and `status` (`false` for `101`)."]
    pub const fn should_keep_alive_response(&self, version: u8, status: Option<u16>) -> bool {
        keep_alive_resp_impl(self.connection, self.content_length, self.is_chunked, version, status, RequestMethod::Other)
    }
    #[doc = "Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`]."]
    #[inline]
    pub const fn response_framing(&self, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
        response_framing_impl(self.content_length, self.is_chunked, status, method)
    }
    #[doc = "Returns `true` when the response connection should persist for HTTP minor `version`, `status`, and originating [`RequestMethod`]."]
    #[inline]
    pub const fn should_keep_alive_response_for_method(&self, version: u8, status: Option<u16>, method: RequestMethod) -> bool {
        keep_alive_resp_impl(self.connection, self.content_length, self.is_chunked, version, status, method)
    }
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
    impl_req_meta_methods!();
    #[doc = "Returns `true` when the request connection should persist."]
    pub const fn should_keep_alive(&self) -> bool {
        self.connection.persists(self.version)
    }
    #[doc = "Parses the request-target span (`self.path`) into a zero-copy [`uri::ParsedTarget`]."]
    #[inline]
    pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> {
        uri::parse_target(buf, self.path)
    }
    #[doc = "Parses the request-target span (`self.path`) with configurable browser-target leniency."]
    #[inline]
    pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> {
        uri::parse_target_with_browser(buf, self.path, allow_browser_target)
    }
}
impl SecureResponseOutcome {
    #[doc(hidden)]
    #[inline]
    pub const fn _from_meta(consumed: usize, version: u8, code: u16, reason: Span, header_count: usize, m: SecureMetadata) -> Self {
        Self { consumed, version, code, reason, header_count, content_length: m.content_length, is_chunked: m.is_chunked, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection }
    }
    #[doc = "Returns `true` when `Connection` and HTTP version allow persistence for a bodyless response (e.g. `HEAD`)."]
    pub const fn should_keep_alive_without_body(&self) -> bool {
        self.connection.persists(self.version)
    }
    #[doc = "Returns `true` when the response connection should persist given its framing and status code (`false` for `101`)."]
    pub const fn should_keep_alive(&self) -> bool {
        keep_alive_resp_impl(self.connection, self.content_length, self.is_chunked, self.version, Some(self.code), RequestMethod::Other)
    }
    #[doc = "Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`]."]
    #[inline]
    pub const fn response_framing(&self, method: RequestMethod) -> ResponseFraming {
        response_framing_impl(self.content_length, self.is_chunked, Some(self.code), method)
    }
    #[doc = "Returns `true` when the response connection should persist given the originating [`RequestMethod`] (`false` for `101` and `2xx` `CONNECT`)."]
    #[inline]
    pub const fn should_keep_alive_for_method(&self, method: RequestMethod) -> bool {
        keep_alive_resp_impl(self.connection, self.content_length, self.is_chunked, self.version, Some(self.code), method)
    }
    #[doc = "Returns `true` when the response is a `101 Switching Protocols` upgrade."]
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.code == 101 && self.upgrade.is_some() && self.connection.has_upgrade()
    }
}
impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::Invalid => "invalid HTTP syntax",
        })
    }
}
impl core::error::Error for ParseError {}

define_secure_config! {
    max_head: usize = 65_536, with_max_head => "Maximum consumed header length in bytes (default 65,536).";
    max_headers: usize = 48, with_max_headers => "Maximum header count (default 48).";
    max_name: usize = 256, with_max_name => "Maximum header-name length in bytes (default 256).";
    max_value: usize = 65_536, with_max_value => "Maximum header-value length in bytes (default 65,536).";
    strict_no_underscores: bool = true, with_strict_no_underscores => "Reject any header name containing `_` (default true).";
    allow_te_list: bool = false, with_allow_te_list => "Accept single- or multi-line Transfer-Encoding lists ending in a single `chunked` (default false).";
    strict_crlf: bool = true, with_strict_crlf => "Reject bare LF/CR line endings (default true).";
    max_leading_empty_lines: usize = 1, with_max_leading_empty_lines => "Maximum leading empty lines before the request line (default 1).";
    max_content_length: u64 = i64::MAX as u64, with_max_content_length => "Maximum Content-Length value (default 2^63 - 1).";
    allow_any_method: bool = false, with_allow_any_method => "Accept any token method instead of the nine known methods (default false).";
    max_target: usize = 65_536, with_max_target => "Maximum request-target length in bytes (default 65,536).";
    allow_browser_target: bool = false, with_allow_browser_target => "Accept extra unencoded printable browser target chars (default false).";
    allow_spaces_after_header_name_in_responses: bool = false, with_allow_spaces_after_header_name_in_responses => "Accept spaces/tabs before `:` in responses (default false).";
    allow_multiple_spaces_in_response_status_delimiters: bool = false, with_allow_multiple_spaces_in_response_status_delimiters => "Accept multiple SP in response status lines (default false).";
    allow_relaxed_header_values: bool = false, with_allow_relaxed_header_values => "Accept non-dangerous control bytes in response values (default false).";
    allow_extended_connect: bool = false, with_allow_extended_connect => "Accept RFC 8441 / RFC 9220 Extended CONNECT (`:protocol`) in binary HTTP requests (default false).";
    require_authority_or_host: bool = false, with_require_authority_or_host => "Reject http/https binary-HTTP requests missing both `:authority` and `host` headers (default false).";
}

define_secure_error! {
    TooLarge => "HTTP header section exceeds configured limit.", "HTTP header section exceeds configured limit";
    DuplicateContentLength => "Duplicate Content-Length header.", "duplicate Content-Length header";
    DuplicateTransferEncoding => "Duplicate Transfer-Encoding header.", "duplicate Transfer-Encoding header";
    ContentLengthAndTransferEncoding => "Conflicting Content-Length and Transfer-Encoding headers.", "conflicting Content-Length and Transfer-Encoding headers";
    DuplicateHost => "Duplicate Host header.", "duplicate Host header";
    MissingHost => "Missing Host header.", "missing Host header";
    UnknownMethod => "Unknown HTTP method.", "unknown HTTP method";
    MalformedMethod => "Malformed HTTP method.", "malformed HTTP method";
    HostAuthorityMismatch => "Host header does not match request-target authority.", "Host header does not match request-target authority";
    UnderscoreInHeaderName => "Underscore not allowed in header name.", "underscore not allowed in header name";
    MalformedContentLength => "Malformed Content-Length header.", "malformed Content-Length header";
    ContentLengthTooLarge => "Content-Length exceeds configured maximum.", "Content-Length exceeds configured maximum";
    MalformedTransferEncoding => "Malformed Transfer-Encoding header.", "malformed Transfer-Encoding header";
    MalformedHost => "Malformed Host header.", "malformed Host header";
    MalformedRequestTarget => "Malformed request-target.", "malformed request-target";
    MalformedHeaderName => "Malformed header name.", "malformed header name";
    MalformedHeaderValue => "Malformed header value.", "malformed header value";
    BareLineEnding => "Bare line ending not allowed.", "bare line ending not allowed";
    UnexpectedBody => "Unexpected body framing header for method or status.", "unexpected body framing header for method or status";
    TooManyLeadingEmptyLines => "Too many leading empty lines.", "too many leading empty lines";
    ConnectionListsFramingHeader => "Connection header lists forbidden framing header.", "Connection header lists forbidden framing header";
    TargetTooLarge => "Request-target exceeds configured maximum length.", "request-target exceeds configured maximum length";
}
