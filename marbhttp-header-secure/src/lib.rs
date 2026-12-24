//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//!
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict, validate_response_headers};
//! let sp = |off, len| Span { off, len };
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [Header { name: sp(18, 4), value: sp(24, 6) }, Header { name: sp(32, 10), value: sp(44, 19) }, Header { name: sp(65, 7), value: sp(74, 9) }];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let m = validate_request_headers_strict(raw, &hs, &cfg, Some(sp(4, 3)), 1, Some(sp(0, 3))).unwrap();
//! assert!(m.should_keep_alive_request(1) && m.is_protocol_upgrade());
//! let r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let rm = validate_response_headers(r, &[Header { name: sp(17, 14), value: sp(33, 1) }], &cfg, 1, Some(200)).unwrap();
//! assert_eq!((rm.content_length, rm.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! let r304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n";
//! let m304 = validate_response_headers(r304, &[Header { name: sp(27, 14), value: sp(43, 2) }], &cfg, 1, Some(304)).unwrap();
//! assert_eq!((m304.content_length, m304.should_keep_alive_response(1, Some(304))), (Some(42), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[doc(hidden)]
pub mod binary_http;
#[doc(hidden)]
pub use binary_http::huffman;
pub use binary_http::prefixed_int;

pub use binary_http::{ExtensiblePriority, RequestMethod};

macro_rules! hs_items { ($($i:item)*) => { $($i)* }; }
hs_items! {
    #[doc(hidden)] #[macro_export] macro_rules! compact_items { ($($i:item)*) => { $($i)* }; }
    #[doc(hidden)] #[macro_export] macro_rules! ensure { ($cond:expr, $err:expr) => { if !($cond) { return Err($err); } }; }
    #[doc(hidden)] #[macro_export] macro_rules! bail_if { ($cond:expr, $err:expr) => { if $cond { return Err($err); } }; }
    #[doc(hidden)] #[macro_export] macro_rules! pub_consts { ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => { $(#[doc = $doc] pub const $name: $ty = $val;)* }; }
    #[doc(hidden)] #[macro_export] macro_rules! impl_default {
        ($ty:ty => $expr:expr) => { impl Default for $ty { #[inline] fn default() -> Self { $expr } } };
        ($($ty:ty => $expr:expr;)+) => { $(impl Default for $ty { #[inline] fn default() -> Self { $expr } })+ };
    }
    #[doc(hidden)] #[macro_export] macro_rules! doc_struct {
        ($(#[$m:meta])* pub struct $name:ident { $($f:ident: $t:ty => $d:literal;)* }) => { $(#[$m])* pub struct $name { $(#[doc = $d] pub $f: $t,)* } };
        ($(#[$meta:meta])* pub struct $name:ident { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => { $(#[$meta])* pub struct $name { $(#[doc = $fdoc] $fvis $f: $ft,)* } };
    }
    #[doc(hidden)] #[macro_export] macro_rules! doc_enum {
        ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => { $(#[$m])* pub enum $name { $(#[doc = $d] $v $(($($t),*))?,)* } };
        ($(#[$meta:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)* }) => {
            $(#[$meta])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)* }
        };
    }
    #[doc(hidden)] #[macro_export] macro_rules! doc_struct_enum {
        ($(#[$m:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($var:ident => $vdoc:literal { $($field:ident: $ty:ty => $fdoc:literal,)* })* }) => {
            $(#[$m])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $var { $(#[doc = $fdoc] $field: $ty,)* },)* }
        };
    }
    #[doc(hidden)] #[macro_export] macro_rules! pub_getters {
        () => {};
        ($(#[$a:meta])* const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
            #[doc = $doc] $(#[$a])* pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
            $crate::pub_getters!($($rest)*);
        };
        ($(#[$a:meta])* $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
            #[doc = $doc] $(#[$a])* pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
            $crate::pub_getters!($($rest)*);
        };
        ($($doc:literal => $vis:vis fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
            $(#[doc = $doc] #[inline] $vis fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+
        };
        ($($doc:literal => $vis:vis const fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
            $(#[doc = $doc] #[inline] $vis const fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+
        };
        ($($doc:literal => $vis:vis fn $name:ident(&mut $this:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? { $($body:tt)* };)+) => {
            $(#[doc = $doc] #[inline] $vis fn $name(&mut $this $(, $arg: $aty)*) $(-> $ret)? { $($body)* })+
        };
    }
    /// Error returned when a fixed-capacity [`ByteSink`] cannot accommodate more bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SinkOverflow;
    impl core::fmt::Display for SinkOverflow { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("destination byte sink overflow") } }
    impl core::error::Error for SinkOverflow {}
    /// Zero-cost byte output sink supporting both stack slices ([`SliceSink`]) and growable buffers (`Vec<u8>`).
    pub trait ByteSink {
        /// Appends a single byte, returning [`SinkOverflow`] if capacity is exhausted.
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow>;
        /// Appends all bytes from `bytes`, returning [`SinkOverflow`] if capacity is exhausted.
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow>;
        /// Returns the number of bytes currently written to this sink.
        fn len(&self) -> usize;
        /// Truncates the sink to `len` bytes if `len < self.len()`.
        fn truncate(&mut self, len: usize);
        /// Returns `true` when zero bytes have been written.
        #[inline(always)] fn is_empty(&self) -> bool { self.len() == 0 }
        /// Hints that `additional` more bytes may be written (no-op for fixed-capacity sinks).
        #[inline(always)] fn reserve(&mut self, _additional: usize) {}
        /// Claims a contiguous writable slice of `len` bytes at the end of the sink, advancing `self.len()`, or returns `None` if unsupported or out of capacity.
        #[inline(always)] fn try_claim_slice(&mut self, _len: usize) -> Option<&mut [u8]> { None }
        /// Appends `count` zero bytes, returning [`SinkOverflow`] if capacity is exhausted.
        #[inline(always)] fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> { for _ in 0..count { self.try_push(0)?; } Ok(()) }
        /// Alias for [`Self::try_push`].
        #[inline(always)] fn push_byte(&mut self, byte: u8) -> Result<(), SinkOverflow> { self.try_push(byte) }
        /// Alias for [`Self::try_extend_from_slice`].
        #[inline(always)] fn push_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { self.try_extend_from_slice(bytes) }
    }
    /// Fixed-capacity stack-buffer [`ByteSink`] cursor writing into a caller-supplied `&mut [u8]`.
    #[derive(Debug)] pub struct SliceSink<'a> { buf: &'a mut [u8], pos: usize }
    impl<'a> SliceSink<'a> {
        /// Wraps `buf` as an empty [`SliceSink`].
        #[inline(always)] pub fn new(buf: &'a mut [u8]) -> Self { Self { buf, pos: 0 } }
        /// Returns the written prefix of the backing buffer.
        #[inline(always)] pub fn as_slice(&self) -> &[u8] { &self.buf[..self.pos] }
        /// Consumes the sink and returns the written prefix with lifetime `'a`.
        #[inline(always)] pub fn into_written(self) -> &'a [u8] { &self.buf[..self.pos] }
        /// Returns the remaining writable capacity in bytes.
        #[inline(always)] pub fn remaining(&self) -> usize { self.buf.len() - self.pos }
        /// Resets the write cursor to zero.
        #[inline(always)] pub fn clear(&mut self) { self.pos = 0; }
    }
    impl ByteSink for SliceSink<'_> {
        #[inline(always)] fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> { if self.pos >= self.buf.len() { return Err(SinkOverflow); } self.buf[self.pos] = byte; self.pos += 1; Ok(()) }
        #[inline(always)] fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { let end = self.pos.checked_add(bytes.len()).filter(|&e| e <= self.buf.len()).ok_or(SinkOverflow)?; binary_http::copy_short_inline(&mut self.buf[self.pos..end], bytes); self.pos = end; Ok(()) }
        #[inline(always)] fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> { let end = self.pos.checked_add(count).filter(|&e| e <= self.buf.len()).ok_or(SinkOverflow)?; self.buf[self.pos..end].fill(0); self.pos = end; Ok(()) }
        #[inline(always)] fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> { let s = self.pos; let e = s.checked_add(len).filter(|&e| e <= self.buf.len())?; self.pos = e; Some(&mut self.buf[s..e]) }
        #[inline(always)] fn len(&self) -> usize { self.pos }
        #[inline(always)] fn truncate(&mut self, len: usize) { if len < self.pos { self.pos = len; } }
    }
    #[cfg(feature = "alloc")]
    impl ByteSink for alloc::vec::Vec<u8> {
        #[inline(always)] fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> { self.push(byte); Ok(()) }
        #[inline(always)] fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { self.extend_from_slice(bytes); Ok(()) }
        #[inline(always)] fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> { self.resize(self.len() + count, 0); Ok(()) }
        #[inline(always)] fn reserve(&mut self, additional: usize) { self.reserve(additional); }
        #[inline(always)] fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> { let s = self.len(); let e = s.checked_add(len)?; self.resize(e, 0); Some(&mut self[s..e]) }
        #[inline(always)] fn len(&self) -> usize { self.len() }
        #[inline(always)] fn truncate(&mut self, len: usize) { self.truncate(len); }
    }
}

hs_items! {
    /// Zero-copy head-line metadata handed off from `marbhttp-header` parsers to `marbhttp-header-secure`.
    #[doc(hidden)] #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct HeadMeta {
        /// Known HTTP method tag (`0` = unknown/other, `1`..=`9` = GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH/TRACE/CONNECT).
        pub known_method: u8,
        /// True when all observed line endings in the head were strict CRLF.
        pub strict_crlf: bool,
        /// Number of leading empty lines skipped before the start line.
        pub leading_empty_lines: u16,
    }
    impl HeadMeta {
        pub_consts! {
            "Unknown or non-standard HTTP method tag." => METHOD_UNKNOWN: u8 = 0;
            "`GET` method tag." => METHOD_GET: u8 = 1; "`POST` method tag." => METHOD_POST: u8 = 2; "`HEAD` method tag." => METHOD_HEAD: u8 = 3;
            "`PUT` method tag." => METHOD_PUT: u8 = 4; "`DELETE` method tag." => METHOD_DELETE: u8 = 5; "`OPTIONS` method tag." => METHOD_OPTIONS: u8 = 6;
            "`PATCH` method tag." => METHOD_PATCH: u8 = 7; "`TRACE` method tag." => METHOD_TRACE: u8 = 8; "`CONNECT` method tag." => METHOD_CONNECT: u8 = 9;
        }
        /// Constructs a [`HeadMeta`] handoff value.
        #[inline(always)] pub const fn new(known_method: u8, strict_crlf: bool, leading_empty_lines: u16) -> Self { Self { known_method, strict_crlf, leading_empty_lines } }
        /// Returns `true` when `known_method` is one of the 9 standard methods.
        #[inline(always)] pub const fn is_known_method(self) -> bool { self.known_method >= Self::METHOD_GET && self.known_method <= Self::METHOD_CONNECT }
        /// Returns `true` when `known_method` is `CONNECT`.
        #[inline(always)] pub const fn is_connect(self) -> bool { self.known_method == Self::METHOD_CONNECT }
    }
}

macro_rules! pub_structs {
    ($($(#[$a:meta])* struct $n:ident { $($(#[$fa:meta])* $f:ident: $t:ty),* } impl { $($m:item)* })*) => {
        $($(#[$a])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $n { $($(#[$fa])* pub $f: $t,)* } impl $n { $($m)* })*
    };
}
pub_structs! {
    /// Byte span (`off`, `len`) into the caller's buffer (8 bytes, `#[repr(C)]`).
    #[repr(C)] #[derive(Default)] struct Span {
        /// Byte offset from the start of the buffer.
        off: u32,
        /// Length in bytes.
        len: u32
    } impl {
        /// Returns the byte slice covered by this span in `buf`.
        #[inline] pub fn as_slice(self, buf: &[u8]) -> &[u8] { &buf[self.as_range()] }
        /// Returns the byte slice covered by this span in `buf`, or `None` if out of bounds.
        #[inline] pub fn get(self, buf: &[u8]) -> Option<&[u8]> { buf.get(self.off as usize..(self.off as usize).checked_add(self.len as usize)?) }
        /// Returns `true` when this span has zero length.
        #[inline] pub const fn is_empty(self) -> bool { self.len == 0 }
        /// Returns the `start..end` byte index range of this span without panicking on overflow.
        #[inline] pub const fn as_range(self) -> core::ops::Range<usize> { let s = self.off as usize; s..s.saturating_add(self.len as usize) }
    }
    /// One parsed header as name/value spans.
    #[repr(C)] #[derive(Default)] struct Header {
        /// Span of the header name.
        name: Span,
        /// Span of the header value.
        value: Span
    } impl {}
    /// Framing metadata returned by secure head validators.
    #[non_exhaustive] struct SecureMetadata {
        /// Parsed `Content-Length` value, if present.
        content_length: Option<u64>,
        /// True when `Transfer-Encoding` ends in `chunked`.
        is_chunked: bool,
        /// Span of the validated `Host` header value, if present.
        host: Option<Span>,
        /// Span of the first `Upgrade` header value, if present.
        upgrade: Option<Span>,
        /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
        h2c_upgrade: bool,
        /// Observed `Connection` header signals.
        connection: ConnectionSignals,
        /// True when `Expect: 100-continue` was observed.
        expect_100_continue: bool
    } impl {
        #[doc(hidden)] #[inline] pub const fn _new(content_length: Option<u64>, is_chunked: bool, host: Option<Span>, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals) -> Self { Self { content_length, is_chunked, host, upgrade, h2c_upgrade, connection, expect_100_continue: false } }
        /// Returns `true` when `Expect: 100-continue` was observed.
        #[inline] pub const fn has_expect_100_continue(&self) -> bool { self.expect_100_continue }
        /// Returns `true` when the request connection should persist for HTTP minor `version`.
        pub const fn should_keep_alive_request(&self, version: u8) -> bool { self.connection.persists(version) }
        /// Returns `true` when the response connection should persist for HTTP minor `version` and `status`.
        ///
        /// Returns `false` for `101 Switching Protocols` since the connection leaves HTTP/1.x framing.
        pub const fn should_keep_alive_response(&self, version: u8, status: Option<u16>) -> bool {
            if matches!(status, Some(101)) { return false; }
            self.connection.persists(version) && (self.content_length.is_some() || self.is_chunked || matches!(status, Some(c) if no_body_status(c)))
        }
        /// Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`].
        #[inline] pub const fn response_framing(&self, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
            response_framing_impl(self.content_length, self.is_chunked, status, method)
        }
        /// Returns `true` when the response connection should persist for HTTP minor `version`, `status`, and originating [`RequestMethod`].
        #[inline] pub const fn should_keep_alive_response_for_method(&self, version: u8, status: Option<u16>, method: RequestMethod) -> bool {
            if matches!(status, Some(101)) || (matches!(method, RequestMethod::Connect) && matches!(status, Some(c) if c >= 200 && c < 300)) { return false; }
            self.connection.persists(version) && !matches!(self.response_framing(status, method), ResponseFraming::CloseDelimited)
        }
        /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
        pub const fn is_protocol_upgrade(&self) -> bool { self.upgrade.is_some() && self.connection.has_upgrade() }
        /// Parses the validated `Host` header span into an [`uri::Authority`], if present.
        #[inline] pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> { self.host.map(|h| uri::parse_authority(buf, h)) }
    }
    /// `Complete` payload of `parse_request_secure`.
    #[non_exhaustive] struct SecureOutcome {
        /// Total bytes consumed from the input buffer.
        consumed: usize,
        /// Span of the HTTP request method.
        method: Span,
        /// Span of the HTTP request-target.
        path: Span,
        /// HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).
        version: u8,
        /// Number of parsed headers.
        header_count: usize,
        /// Parsed `Content-Length` value, if present.
        content_length: Option<u64>,
        /// True when `Transfer-Encoding` ends in `chunked`.
        is_chunked: bool,
        /// Span of the validated `Host` header value, if present.
        host: Option<Span>,
        /// Span of the first `Upgrade` header value, if present.
        upgrade: Option<Span>,
        /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
        h2c_upgrade: bool,
        /// Observed `Connection` header signals.
        connection: ConnectionSignals,
        /// True when `Expect: 100-continue` was observed.
        expect_100_continue: bool
    } impl {
        #[doc(hidden)] #[inline] pub const fn _from_meta(consumed: usize, method: Span, path: Span, version: u8, header_count: usize, m: SecureMetadata) -> Self { Self { consumed, method, path, version, header_count, content_length: m.content_length, is_chunked: m.is_chunked, host: m.host, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection, expect_100_continue: m.expect_100_continue } }
        /// Returns `true` when `Expect: 100-continue` was observed.
        #[inline] pub const fn has_expect_100_continue(&self) -> bool { self.expect_100_continue }
        /// Returns `true` when the request connection should persist.
        pub const fn should_keep_alive(&self) -> bool { self.connection.persists(self.version) }
        /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
        pub const fn is_protocol_upgrade(&self) -> bool { self.upgrade.is_some() && self.connection.has_upgrade() }
        /// Parses the request-target span (`self.path`) into a zero-copy [`uri::ParsedTarget`].
        #[inline] pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target(buf, self.path) }
        /// Parses the request-target span (`self.path`) with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
        /// Parses the validated `Host` header span into an [`uri::Authority`], if present.
        #[inline] pub fn parse_host(&self, buf: &[u8]) -> Option<Result<uri::Authority, SecureError>> { self.host.map(|h| uri::parse_authority(buf, h)) }
    }
    /// `Complete` payload of `parse_response_secure`.
    #[non_exhaustive] struct SecureResponseOutcome {
        /// Total bytes consumed from the input buffer.
        consumed: usize,
        /// HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).
        version: u8,
        /// 3-digit HTTP status code.
        code: u16,
        /// Span of the HTTP reason phrase.
        reason: Span,
        /// Number of parsed headers.
        header_count: usize,
        /// Parsed `Content-Length` value, if present.
        content_length: Option<u64>,
        /// True when `Transfer-Encoding` ends in `chunked`.
        is_chunked: bool,
        /// Span of the first `Upgrade` header value, if present.
        upgrade: Option<Span>,
        /// True when `Upgrade: h2c` and `HTTP2-Settings` were both observed.
        h2c_upgrade: bool,
        /// Observed `Connection` header signals.
        connection: ConnectionSignals
    } impl {
        #[doc(hidden)] #[inline] pub const fn _from_meta(consumed: usize, version: u8, code: u16, reason: Span, header_count: usize, m: SecureMetadata) -> Self { Self { consumed, version, code, reason, header_count, content_length: m.content_length, is_chunked: m.is_chunked, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection } }
        /// Returns `true` when `Connection` and HTTP version allow persistence for a bodyless response (e.g. `HEAD`).
        pub const fn should_keep_alive_without_body(&self) -> bool { self.connection.persists(self.version) }
        /// Returns `true` when the response connection should persist given its framing and status code.
        ///
        /// Returns `false` for `101 Switching Protocols` since the connection leaves HTTP/1.x framing.
        pub const fn should_keep_alive(&self) -> bool { self.code != 101 && self.should_keep_alive_without_body() && (self.content_length.is_some() || self.is_chunked || no_body_status(self.code)) }
        /// Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`].
        #[inline] pub const fn response_framing(&self, method: RequestMethod) -> ResponseFraming {
            response_framing_impl(self.content_length, self.is_chunked, Some(self.code), method)
        }
        /// Returns `true` when the response connection should persist given the originating [`RequestMethod`].
        ///
        /// Returns `false` for `101 Switching Protocols` and `2xx` `CONNECT` responses.
        #[inline] pub const fn should_keep_alive_for_method(&self, method: RequestMethod) -> bool {
            if self.code == 101 || (matches!(method, RequestMethod::Connect) && self.code >= 200 && self.code < 300) { return false; }
            self.connection.persists(self.version) && !matches!(self.response_framing(method), ResponseFraming::CloseDelimited)
        }
        /// Returns `true` when the response is a `101 Switching Protocols` upgrade.
        pub const fn is_protocol_upgrade(&self) -> bool { self.code == 101 && self.upgrade.is_some() && self.connection.has_upgrade() }
    }
}
macro_rules! pub_enums {
    ($($(#[$a:meta])* enum $n:ident { $($(#[$va:meta])* $v:ident $(($t:ty))?),* })*) => {
        $($(#[$a])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $n { $($(#[$va])* $v $(($t))?,)* })*
    };
}
pub_enums! {
    /// Syntax-parse failure, mirroring `marbhttp-header::Error`.
    #[non_exhaustive]
    enum ParseError {
        /// Input violates HTTP/1.x syntax or contains invalid spans.
        Invalid
    }
    /// Result of `parse_request_secure`.
    enum SecureStatus {
        /// Complete validated request head.
        Complete(SecureOutcome),
        /// More bytes are needed before the request head is complete.
        Partial
    }
    /// Result of `parse_response_secure`.
    enum SecureResponseStatus {
        /// Complete validated response head.
        Complete(SecureResponseOutcome),
        /// More bytes are needed before the response head is complete.
        Partial
    }
    /// HTTP/1.x response body framing determined from validated headers, status code, and originating request method.
    enum ResponseFraming {
        /// Response carries no HTTP message body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT` tunnel).
        NoBody,
        /// Response body has an exact `Content-Length` in bytes.
        ContentLength(u64),
        /// Response body uses `Transfer-Encoding: chunked`.
        Chunked,
        /// Response body is delimited by connection close (EOF).
        CloseDelimited
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NameKind {
    Other,
    Host,
    Expect,
    Connection,
    Upgrade,
    ContentLength,
    Http2Settings,
    TransferEncoding,
}

macro_rules! define_secure_config {
    ($($f:ident: $t:ty = $d:expr, $w:ident, $doc:literal;)*) => {
        /// Tunable fail-closed configuration for secure HTTP/1.x head validation.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureConfig { $(#[doc = $doc] pub $f: $t,)* }
        impl SecureConfig {
            /// Creates a fail-closed configuration with default security limits.
            pub const fn new() -> Self { Self { $($f: $d,)* } }
            /// Returns `true` if any response leniency option is enabled.
            pub const fn has_response_leniency(&self) -> bool { self.allow_spaces_after_header_name_in_responses || self.allow_multiple_spaces_in_response_status_delimiters || self.allow_relaxed_header_values }
            $(#[doc = $doc] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })*
        }
        impl Default for SecureConfig { fn default() -> Self { Self::new() } }
    };
}
define_secure_config! {
    max_head: usize = 65_536, with_max_head, "Maximum consumed header length in bytes (default 65,536).";
    max_headers: usize = 48, with_max_headers, "Maximum header count (default 48).";
    max_name: usize = 256, with_max_name, "Maximum header-name length in bytes (default 256).";
    max_value: usize = 65_536, with_max_value, "Maximum header-value length in bytes (default 65,536).";
    strict_no_underscores: bool = true, with_strict_no_underscores, "Reject any header name containing `_` (default true).";
    allow_te_list: bool = false, with_allow_te_list, "Accept single- or multi-line Transfer-Encoding lists ending in a single `chunked` (default false).";
    strict_crlf: bool = true, with_strict_crlf, "Reject bare LF/CR line endings (default true).";
    max_leading_empty_lines: usize = 1, with_max_leading_empty_lines, "Maximum leading empty lines before the request line (default 1).";
    max_content_length: u64 = i64::MAX as u64, with_max_content_length, "Maximum Content-Length value (default 2^63 - 1).";
    allow_any_method: bool = false, with_allow_any_method, "Accept any token method instead of the nine known methods (default false).";
    max_target: usize = 65_536, with_max_target, "Maximum request-target length in bytes (default 65,536).";
    allow_browser_target: bool = false, with_allow_browser_target, "Accept extra unencoded printable browser target chars (default false).";
    allow_spaces_after_header_name_in_responses: bool = false, with_allow_spaces_after_header_name_in_responses, "Accept spaces/tabs before `:` in responses (default false).";
    allow_multiple_spaces_in_response_status_delimiters: bool = false, with_allow_multiple_spaces_in_response_status_delimiters, "Accept multiple SP in response status lines (default false).";
    allow_relaxed_header_values: bool = false, with_allow_relaxed_header_values, "Accept non-dangerous control bytes in response values (default false).";
    allow_extended_connect: bool = false, with_allow_extended_connect, "Accept RFC 8441 / RFC 9220 Extended CONNECT (`:protocol`) in binary HTTP requests (default false).";
    require_authority_or_host: bool = false, with_require_authority_or_host, "Reject http/https binary-HTTP requests missing both `:authority` and `host` headers (default false).";
}

macro_rules! define_secure_error {
    ($($(#[$a:meta])* $v:ident => $msg:literal;)*) => {
        /// Granular rejection error from secure HTTP/1.x head validation.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SecureError {
            /// Underlying HTTP syntax or span error.
            Parse(ParseError),
            $($(#[$a])* #[doc = $msg] $v,)*
        }
        impl core::fmt::Display for SecureError {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self { Self::Parse(e) => core::fmt::Display::fmt(e, f), $(Self::$v => f.write_str($msg),)* }
            }
        }
        impl core::error::Error for SecureError { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { if let Self::Parse(e) = self { Some(e) } else { None } } }
    };
}
define_secure_error! {
    TooLarge => "HTTP header section exceeds configured limit";
    DuplicateContentLength => "duplicate Content-Length header";
    DuplicateTransferEncoding => "duplicate Transfer-Encoding header";
    ContentLengthAndTransferEncoding => "conflicting Content-Length and Transfer-Encoding headers";
    DuplicateHost => "duplicate Host header";
    MissingHost => "missing Host header";
    UnknownMethod => "unknown HTTP method";
    MalformedMethod => "malformed HTTP method";
    HostAuthorityMismatch => "Host header does not match request-target authority";
    UnderscoreInHeaderName => "underscore not allowed in header name";
    MalformedContentLength => "malformed Content-Length header";
    ContentLengthTooLarge => "Content-Length exceeds configured maximum";
    MalformedTransferEncoding => "malformed Transfer-Encoding header";
    MalformedHost => "malformed Host header";
    MalformedRequestTarget => "malformed request-target";
    MalformedHeaderName => "malformed header name";
    MalformedHeaderValue => "malformed header value";
    BareLineEnding => "bare line ending not allowed";
    UnexpectedBody => "unexpected body framing header for method or status";
    TooManyLeadingEmptyLines => "too many leading empty lines";
    ConnectionListsFramingHeader => "Connection header lists forbidden framing header";
    TargetTooLarge => "request-target exceeds configured maximum length";
}

macro_rules! m {
    (ok $c:expr, $e:expr) => { if !$c { return Err($e); } };
    (le $t:ty, $s:expr, $o:expr) => { <$t>::from_le_bytes($s[$o..$o + core::mem::size_of::<$t>()].try_into().unwrap()) };
    (eq4 $s:expr, $o:expr, $k:expr) => { (m!(le u32, $s, $o) | 0x2020_2020) == u32::from_le_bytes(*$k) };
    (eq7 $s:expr, $a:expr, $b:expr) => { $s.len() == 7 && m!(eq4 $s, 0, $a) && m!(eq4 $s, 3, $b) };
    (eq8 $s:expr, $o:expr, $k:expr) => { (m!(le u64, $s, $o) | _swar::LOWER) == _swar::pack8($k, 0) };
    (m16 $i:ident => $e:expr) => {{ let mut r = [0u8; 16]; for $i in 0..16 { r[$i] = $e; } r }};
    (c16 $s:expr, $o:expr) => { <&_ as TryInto<&[u8; 16]>>::try_into(&$s[$o..$o + 16]).unwrap() };
    (or16 $a:expr, $b:expr) => {{ let (x, y) = ($a, $b); m!(m16 i => x[i] | y[i]) }};
    (nz $a:expr) => { u128::from_ne_bytes($a) != 0 };
    (mnz $a:expr, $l:expr) => {{ let (x, m) = ($a, LEN_MASK[$l]); m!(nz m!(m16 i => x[i] & m[i])) }};
    (bits $($n:ident = $s:expr),*) => { $(const $n: u32 = 1 << $s;)* };
    (tbl $t:ty, $d:expr, |$b:ident| $e:expr) => {{ let (mut t, mut i) = ([$d; 256], 0); while i < 256 { let $b = i as u8; t[i] = $e; i += 1; } t }};
    (items $($f:item)*) => { $($f)* };
}

m!(items
    impl core::fmt::Display for ParseError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { Self::Invalid => "invalid HTTP syntax" }) } }
    impl core::error::Error for ParseError {}
    /// 1-byte bitfield of `Connection` header tokens observed during validation.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ConnectionSignals(u8);
    impl ConnectionSignals {
        /// Returns `true` if `Connection` included `keep-alive`.
        #[inline] pub const fn has_keep_alive(self) -> bool { (self.0 & 1) != 0 }
        /// Returns `true` if `Connection` included `close`.
        #[inline] pub const fn has_close(self) -> bool { (self.0 & 2) != 0 }
        /// Returns `true` if `Connection` included `upgrade`.
        #[inline] pub const fn has_upgrade(self) -> bool { (self.0 & 4) != 0 }
        #[inline] const fn persists(self, v: u8) -> bool { !self.has_close() && (v >= 1 || self.has_keep_alive()) }
    }
    #[inline] const fn no_body_status(c: u16) -> bool { c < 200 || c == 204 || c == 304 }
    #[inline] const fn response_framing_impl(content_length: Option<u64>, is_chunked: bool, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
        if matches!(method, RequestMethod::Head)
            || (matches!(method, RequestMethod::Connect) && matches!(status, Some(c) if c >= 200 && c < 300))
            || matches!(status, Some(c) if no_body_status(c))
        {
            ResponseFraming::NoBody
        } else if is_chunked {
            ResponseFraming::Chunked
        } else if let Some(cl) = content_length {
            ResponseFraming::ContentLength(cl)
        } else {
            ResponseFraming::CloseDelimited
        }
    }
);

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    m!(items
        /// Packs up to 8 bytes starting at `at` into a little-endian `u64`.
        pub const fn pack8(s: &[u8], at: usize) -> u64 { let (mut w, mut i) = (0u64, 0); while i < 8 { if at + i < s.len() { w |= (s[at + i] as u64) << (8 * i); } i += 1; } w }
        const CL: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 6));
        const TE: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 9));
        pub(crate) const LOWER: u64 = 0x2020_2020_2020_2020;
        const H8: u64 = 0x8080_8080_8080_8080;
        /// Returns a SWAR bitmask with bit 7 set in each lane of `w` equal to `c`.
        #[inline(always)] pub const fn word_has_mask(w: u64, c: u8) -> u64 { let z = w ^ (c as u64 * 0x0101_0101_0101_0101); z.wrapping_sub(0x0101_0101_0101_0101) & !z & H8 }
        /// Returns `true` when `n` is ASCII case-insensitively `"content-length"`.
        #[inline(always)] pub fn is_content_length_14(n: &[u8]) -> bool { n.len() == 14 && (m!(le u64, n, 0) | 0x0020_2020_2020_2020) == CL.0 && (m!(le u64, n, 6) | 0x2020_2020_2020_0020) == CL.1 }
        /// Returns `true` when `n` is ASCII case-insensitively `"transfer-encoding"`.
        #[inline(always)] pub fn is_transfer_encoding_17(n: &[u8]) -> bool { n.len() == 17 && n[8] == b'-' && (m!(le u64, n, 0) | LOWER) == TE.0 && (m!(le u64, n, 9) | LOWER) == TE.1 }
        /// Returns `true` when lowercase 4-byte little-endian `w4_lower` equals `"host"`.
        #[inline(always)] pub const fn is_host_w4(w4_lower: u32) -> bool { w4_lower == u32::from_le_bytes(*b"host") }
        /// Returns `true` if a header name of length `len` starting with `first_byte` could match any HTTP/1.x security/framing header.
        #[inline(always)] pub const fn maybe_security_header_first(len: usize, first_byte: u8) -> bool {
            if len > 17 { return false; }
            let f = first_byte | 0x20;
            (f == super::SEC_FIRST_BYTE[len]) | ((len == 14) & (f == b'h'))
        }
    );
}

m!(items
    /// The RFC 9110 tchar table, used for header-name validation.
    pub const TE_TOKEN_CHARS: [bool; 256] = m!(tbl bool, false, |b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
    /// Shared RFC 9110 tchar lookup table alias for sibling crates.
    #[doc(hidden)] pub const TOKEN_MAP: [bool; 256] = TE_TOKEN_CHARS;
    /// Shared ASCII hexadecimal nibble lookup table (`0..=15`, or `0xFF` for non-hex bytes).
    #[doc(hidden)] pub const HEX_LUT: [u8; 256] = m!(tbl u8, 0xFF, |b| match b { b'0'..=b'9' => b - b'0', b'a'..=b'f' => b - b'a' + 10, b'A'..=b'F' => b - b'A' + 10, _ => 0xFF });
    const HOST_FAST: [u8; 256] = m!(tbl u8, 0, |b| match b { b'.' => 2, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => 1, _ => 0 });
    pub(crate) const PCHAR_LUT: [u8; 256] = m!(tbl u8, 0, |b| match b {
        b'%' => 3,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
        _ => 0,
    });
    const LEN_MASK: [[u8; 16]; 17] = { let (mut t, mut l) = ([[0u8; 16]; 17], 0); while l <= 16 { let mut i = 0; while i < l { (t[l][i], i) = (0xff, i + 1); } l += 1; } t };
    const SEC_FIRST_BYTE: [u8; 18] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't'];
    fn is_unres(b: u8) -> bool { matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=') }
    #[inline(always)] const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 { const B: u64 = 0x0101_0101_0101_0101; !((w | 0x8080_8080_8080_8080).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B) }
    #[inline(always)] const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 { const B: u32 = 0x0101_0101; !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B) }
    #[inline(always)] const fn swar_bad_host8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_path_fast8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'-', b'9'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_path_fast4(w: u32) -> u32 { (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'-', b'9'))) & 0x8080_8080 }
    #[inline(always)] const fn swar_bad_alnum8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_alnum4(w: u32) -> u32 { let z = w ^ 0x2d2d_2d2d; (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'0', b'9') & !(z.wrapping_sub(0x0101_0101) & !z & 0x8080_8080))) & 0x8080_8080 }
    #[inline(always)] fn bad_alnum(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i] ^ b'-')) }
    #[inline(always)] fn bad_host(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i].wrapping_sub(b'-').saturating_sub(1))) }
    pub(crate) const OBSCURED_SECURITY_HEADERS: [&[u8]; 9] = [
        b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade", b"keep-alive", b"proxy-connection", b"te",
    ];
    #[inline(always)] fn dot_mask_16(c: &[u8; 16]) -> u16 {
        const PACK: u64 = 0x0002_0408_1020_4081;
        let m0 = _swar::word_has_mask(m!(le u64, c, 0), b'.');
        let m1 = _swar::word_has_mask(m!(le u64, c, 8), b'.');
        ((m0.wrapping_mul(PACK) >> 56) as u16) | (((m1.wrapping_mul(PACK) >> 56) as u16) << 8)
    }
    #[inline(always)] pub(crate) const fn swar_bad_vchar8(w: u64) -> u64 { (w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080 }
    #[inline(always)] pub(crate) const fn swar_bad_vchar4(w: u32) -> u32 { (w | w.wrapping_sub(0x2020_2020) | w.wrapping_add(0x0101_0101)) & 0x8080_8080 }
    #[inline(always)] fn bad_val_byte(b: u8) -> u8 { 0x20u8.saturating_sub(b).min(b ^ 0x09) | 1u8.saturating_sub(b ^ 0x7f) }
    #[inline(always)] fn bad_val(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => bad_val_byte(c[i])) }
    #[inline(always)] fn bad_val_fast(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => c[i].wrapping_sub(0x20).saturating_sub(0x5e)) }
    #[inline(always)] pub(crate) fn bad_vchar16(c: &[u8; 16]) -> bool { m!(nz bad_val_fast(c)) }
    #[inline(always)] fn bad_pchar(c: &[u8; 16]) -> [u8; 16] {
        m!(m16 i => {
            let b = c[i];
            (b | 0x20).wrapping_sub(b'a').saturating_sub(25)
                .min(b.wrapping_sub(0x26).saturating_sub(25) | 1u8.saturating_sub((b | 2) ^ b'>'))
                .min(b ^ b'_').min(b ^ b'@').min(b ^ b'~')
        })
    }
    #[inline(always)] fn scan_ge16_pos(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> usize {
        let l = v.len();
        if l <= 32 {
            if m!(nz f(m!(c16 v, 0))) { return 0; }
            return if l == 16 || !m!(nz f(m!(c16 v, l - 16))) { l } else { l - 16 };
        }
        let (chunks64, _) = v.as_chunks::<64>();
        let mut off = 0usize;
        for ch in chunks64 {
            let (a, b, c, d) = (f(m!(c16 ch, 0)), f(m!(c16 ch, 16)), f(m!(c16 ch, 32)), f(m!(c16 ch, 48)));
            if m!(nz m!(or16 m!(or16 a, b), m!(or16 c, d))) { return off; }
            off += 64;
        }
        if l - off >= 32 { if m!(nz m!(or16 f(m!(c16 v, off)), f(m!(c16 v, off + 16)))) { return off; } off += 32; }
        if l - off >= 16 { if m!(nz f(m!(c16 v, off))) { return off; } off += 16; }
        if off == l || !m!(nz f(m!(c16 v, l - 16))) { l } else { l - 16 }
    }
    #[inline(always)] fn scan_ge16(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> bool { scan_ge16_pos(v, f) == v.len() }
    #[inline(always)] fn classify_name_kind(n: &[u8]) -> NameKind {
        use NameKind::*;
        match n.len() {
            4 if m!(eq4 n, 0, b"host") => Host,
            6 if m!(eq4 n, 0, b"expe") && (m!(le u16, n, 4) | 0x2020) == u16::from_le_bytes(*b"ct") => Expect,
            7 if m!(eq4 n, 0, b"upgr") && m!(eq4 n, 3, b"rade") => Upgrade,
            10 if m!(eq8 n, 0, b"connecti") && (m!(le u16, n, 8) | 0x2020) == u16::from_le_bytes(*b"on") => Connection,
            14 if _swar::is_content_length_14(n) => ContentLength,
            14 if n[4] == b'2' && n[5] == b'-' && m!(eq4 n, 0, b"http") && m!(eq8 n, 6, b"settings") => Http2Settings,
            17 if _swar::is_transfer_encoding_17(n) => TransferEncoding,
            _ => Other,
        }
    }
    #[cold] #[inline(never)] fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> { m!(ok n.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), SecureError::MalformedHeaderName); Ok(n.contains(&b'_')) }
    #[inline(always)] fn name_has_no_us_fast(b: &[u8], no: usize, nl: usize) -> bool {
        if nl == 0 || nl > 32 { return false; }
        if nl <= 8 { no + 8 <= b.len() && _swar::word_has_mask(m!(le u64, b, no) & (u64::MAX >> (64 - 8 * nl)), b'_') == 0 }
        else if nl <= 16 { (_swar::word_has_mask(m!(le u64, b, no), b'_') | _swar::word_has_mask(m!(le u64, b, no + nl - 8), b'_')) == 0 }
        else {
            (_swar::word_has_mask(m!(le u64, b, no), b'_')
                | _swar::word_has_mask(m!(le u64, b, no + 8), b'_')
                | _swar::word_has_mask(m!(le u64, b, no + nl - 16), b'_')
                | _swar::word_has_mask(m!(le u64, b, no + nl - 8), b'_')) == 0
        }
    }
    #[inline(always)] fn classify_name_trusted(b: &[u8], no: usize, nl: usize) -> (bool, NameKind) {
        if name_has_no_us_fast(b, no, nl) { return (false, if _swar::maybe_security_header_first(nl, b[no]) { classify_name_kind(&b[no..no + nl]) } else { NameKind::Other }); }
        let n = &b[no..no + nl];
        let us = n.contains(&b'_');
        (us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) })
    }
    #[inline(always)] fn classify_name_untrusted(b: &[u8], no: usize, nl: usize) -> Result<(bool, NameKind), SecureError> {
        let n = &b[no..no + nl];
        let us = if nl <= 16 && no + 16 <= b.len() { m!(mnz bad_alnum(m!(c16 b, no)), nl) && validate_tchar_slow(n)? }
            else if (17..=32).contains(&nl) { m!(nz m!(or16 bad_alnum(m!(c16 n, 0)), bad_alnum(m!(c16 n, nl - 16)))) && validate_tchar_slow(n)? }
            else { validate_tchar_slow(n)? };
        Ok((us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) }))
    }
    #[inline(always)] fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> { s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid)) }
    #[inline(always)] fn parse_cl_le19(v: &[u8]) -> Option<u64> { v.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then_some(n * 10 + d as u64) }) }
    #[inline] fn parse_port_opt(p: &[u8]) -> Option<Option<u16>> {
        if p.is_empty() { return Some(None); }
        (p.len() <= 5).then(|| parse_cl_le19(p).filter(|&n| n <= 65_535).map(|n| Some(n as u16))).flatten()
    }
    /// Parses a Content-Length value (digits only, checked arithmetic; leading zeros accepted).
    #[inline] pub fn parse_content_length(value: &[u8]) -> Option<u64> {
        match value.len() { 0 => None, 1..=19 => parse_cl_le19(value), _ => value.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then(|| n.checked_mul(10)?.checked_add(d as u64)).flatten() }) }
    }
    /// Trims leading and trailing HTTP OWS (`SP` / `HTAB`) from `value`.
    #[doc(hidden)] #[inline(always)] pub fn trim_ows(value: &[u8]) -> &[u8] { trim_slice(value, 0).0 }
    #[cold] #[inline(never)] fn trim_slice_slow(sl: &[u8], off: usize) -> (&[u8], usize) { let ows = |b: &u8| !matches!(b, b' ' | b'\t'); let s = sl.iter().position(ows).unwrap_or(sl.len()); let e = sl[s..].iter().rposition(ows).map_or(s, |i| s + i + 1); (&sl[s..e], off + s) }
    #[inline(always)] fn trim_slice(mut sl: &[u8], mut off: usize) -> (&[u8], usize) {
        if let Some((&b' ', r)) = sl.split_first() { (sl, off) = (r, off + 1); }
        if sl.is_empty() { return (sl, off); }
        let (a, b) = (sl[0], sl[sl.len() - 1]);
        if (a == b' ') | (a == b'\t') | (b == b' ') | (b == b'\t') { return trim_slice_slow(sl, off); }
        (sl, off)
    }
    #[inline(always)] fn hex2_ok(s: &[u8], i: usize) -> bool { s.get(i + 1..i + 3).is_some_and(|x| (HEX_LUT[x[0] as usize] | HEX_LUT[x[1] as usize]) != 0xFF) }
    #[inline(always)] fn hex2_non_ctl(s: &[u8], i: usize) -> bool {
        s.get(i + 1..i + 3).is_some_and(|x| {
            let (hi, lo) = (HEX_LUT[x[0] as usize], HEX_LUT[x[1] as usize]);
            (hi | lo) != 0xFF && { let v = (hi << 4) | lo; v >= 0x20 && v != 0x7f }
        })
    }
    fn ipv6_valid(s: &[u8]) -> bool {
        let l = s.len();
        if l < 2 { return false; }
        let (mut i, mut groups, mut seen_dc) = (0usize, 0u8, false);
        if s[0] == b':' {
            if s[1] != b':' { return false; }
            (seen_dc, i) = (true, 2);
            if i == l { return true; }
        }
        while i < l {
            let seg = i;
            let mut digits = 0u8;
            while i < l && digits < 4 && HEX_LUT[s[i] as usize] != 0xFF { (i, digits) = (i + 1, digits + 1); }
            if i < l && s[i] == b'.' {
                if !fast_canonical_ipv4(&s[seg..]) { return false; }
                groups += 2;
                break;
            }
            if digits == 0 || groups >= 8 { return false; }
            groups += 1;
            if i == l { break; }
            if s[i] != b':' { return false; }
            i += 1;
            if i == l { return false; }
            if s[i] == b':' {
                if seen_dc { return false; }
                (seen_dc, i) = (true, i + 1);
                if i == l { break; }
            }
        }
        if seen_dc { groups < 8 } else { groups == 8 }
    }
    #[inline(always)] fn parse_v4_oct(s: &[u8], i: usize) -> Option<usize> {
        let l = s.len();
        if i >= l { return None; }
        let d0 = s[i].wrapping_sub(b'0');
        if d0 > 9 { return None; }
        let j = i + 1;
        if d0 == 0 || j >= l || s[j] == b'.' { return Some(j); }
        let d1 = s[j].wrapping_sub(b'0');
        if d1 > 9 { return None; }
        let k = j + 1;
        if k >= l || s[k] == b'.' { return Some(k); }
        let d2 = s[k].wrapping_sub(b'0');
        if d2 > 9 || (d0 as u32) * 100 + (d1 as u32) * 10 + (d2 as u32) > 255 { return None; }
        Some(k + 1)
    }
    #[inline(always)] fn fast_canonical_ipv4(s: &[u8]) -> bool {
        let l = s.len();
        if !(7..=15).contains(&l) { return false; }
        let Some(i) = parse_v4_oct(s, 0) else { return false };
        if i >= l || s[i] != b'.' { return false; }
        let Some(i) = parse_v4_oct(s, i + 1) else { return false };
        if i >= l || s[i] != b'.' { return false; }
        let Some(i) = parse_v4_oct(s, i + 1) else { return false };
        if i >= l || s[i] != b'.' { return false; }
        parse_v4_oct(s, i + 1) == Some(l)
    }
    #[cold] #[inline(never)] fn host_fast_long(s: &[u8]) -> bool {
        let sl = s.len();
        let (mut i, mut ph, mut ls, mut pe) = (0usize, 0u16, 0usize, 0usize);
        loop {
            let c = m!(c16 s, i);
            let dots = dot_mask_16(c);
            if m!(nz bad_host(c)) || ((dots & (dots >> 1)) | (ph & (dots & 1))) != 0 { return false; }
            let nd = dots & (u16::MAX << (pe - i));
            if nd != 0 {
                if (i + nd.trailing_zeros() as usize) - ls > 63 { return false; }
                ls = i + 16 - nd.leading_zeros() as usize;
            } else if i + 16 - ls > 63 {
                return false;
            }
            pe = i + 16;
            if pe == sl { break; }
            (ph, i) = if i + 32 <= sl { (dots >> 15, i + 16) } else { (0, sl - 16) };
        }
        !s[ls].is_ascii_digit()
    }
    #[inline(always)] fn host_fast_ok(v: &[u8]) -> bool {
        let s = v.strip_suffix(b".").unwrap_or(v);
        let sl = s.len();
        if sl == 0 || v.len() > 255 || s[0] == b'.' || s[sl - 1] == b'.' { return false; }
        let ls = if sl < 8 {
            let (mut pd, mut ls) = (false, 0);
            for (i, &b) in s.iter().enumerate() { let k = HOST_FAST[b as usize]; if k == 0 || (k == 2 && pd) { return false; } (pd, ls) = (k == 2, if k == 2 { i + 1 } else { ls }); }
            ls
        } else if sl <= 16 {
            let (w0, w1) = (m!(le u64, s, 0), m!(le u64, s, sl - 8));
            if (swar_bad_host8(w0) | swar_bad_host8(w1)) != 0 { return false; }
            let (d0, d1) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'));
            if ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8)) | if sl == 16 { (d0 >> 56) & d1 } else { 0 }) != 0 { return false; }
            if d1 != 0 { sl - (d1.leading_zeros() as usize >> 3) } else if d0 != 0 { 8 - (d0.leading_zeros() as usize >> 3) } else { 0 }
        } else if sl <= 32 {
            let (w0, w1, w2, w3) = (m!(le u64, s, 0), m!(le u64, s, 8), m!(le u64, s, sl - 16), m!(le u64, s, sl - 8));
            if (swar_bad_host8(w0) | swar_bad_host8(w1) | swar_bad_host8(w2) | swar_bad_host8(w3)) != 0 { return false; }
            let (d0, d1, d2, d3) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'), _swar::word_has_mask(w2, b'.'), _swar::word_has_mask(w3, b'.'));
            let adj = (d0 & (d0 >> 8))
                | (d1 & (d1 >> 8))
                | (d2 & (d2 >> 8))
                | (d3 & (d3 >> 8))
                | ((d0 >> 56) & d1)
                | ((d2 >> 56) & d3)
                | if sl == 32 { (d1 >> 56) & d2 } else { 0 };
            if adj != 0 { return false; }
            if d3 != 0 { sl - (d3.leading_zeros() as usize >> 3) }
            else if d2 != 0 { sl - 8 - (d2.leading_zeros() as usize >> 3) }
            else if d1 != 0 { 16 - (d1.leading_zeros() as usize >> 3) }
            else if d0 != 0 { 8 - (d0.leading_zeros() as usize >> 3) }
            else { 0 }
        } else {
            return host_fast_long(s);
        };
        !s[ls].is_ascii_digit()
    }
    #[inline(always)] fn split_digit_end_port(value: &[u8]) -> Option<(&[u8], Option<u16>)> {
        let l = value.len();
        let (mut i, b, mut col) = (l - 1, l.saturating_sub(6), None);
        while i > b {
            i -= 1;
            let c = value[i];
            if c == b':' { col = Some(i); break; }
            if c.wrapping_sub(b'0') > 9 { break; }
        }
        match col {
            Some(0) => None,
            Some(c) => {
                let port = if l - (c + 1) == 5 {
                    let p = (value[c + 1] - b'0') as u32 * 10_000 + (value[c + 2] - b'0') as u32 * 1_000 + (value[c + 3] - b'0') as u32 * 100 + (value[c + 4] - b'0') as u32 * 10 + (value[c + 5] - b'0') as u32;
                    if p > 65_535 { return None; }
                    p as u16
                } else {
                    let mut p = 0u32;
                    for &ch in &value[c + 1..l] { p = p * 10 + (ch - b'0') as u32; }
                    p as u16
                };
                Some((&value[..c], Some(port)))
            }
            None => Some((value, None)),
        }
    }
    #[inline(always)] fn parse_host_parts(value: &[u8]) -> Option<(usize, Option<u16>, uri::HostKind)> {
        let l = value.len();
        if l == 0 || l > 255 { return None; }
        let (h, p) = if value[l - 1].is_ascii_digit() {
            if value[0] == b'[' { return host_valid_slow(value); }
            let (h, p) = split_digit_end_port(value)?;
            if h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(h) { return Some((h.len(), p, uri::HostKind::Ipv4)); }
            (h, p)
        } else { (value, None) };
        if host_fast_ok(h) { Some((h.len(), p, uri::HostKind::RegName)) } else { host_valid_slow(value) }
    }
    #[cold] #[inline(never)] fn host_valid_slow_bool(v: &[u8]) -> bool { host_valid_slow(v).is_some() }
    /// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986.
    #[inline] pub fn host_valid(value: &[u8]) -> bool {
        let l = value.len();
        if l == 0 || l > 255 { return false; }
        let h = if value[l - 1].is_ascii_digit() {
            if value[0] == b'[' { return host_valid_slow_bool(value); }
            let Some((h, _)) = split_digit_end_port(value) else { return false };
            if h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(h) { return true; }
            h
        } else { value };
        host_fast_ok(h) || host_valid_slow_bool(value)
    }
    #[cold] #[inline(never)] fn host_valid_slow(v: &[u8]) -> Option<(usize, Option<u16>, uri::HostKind)> {
        if v[0] == b'[' {
            let c = v.iter().position(|&b| b == b']').filter(|&c| c > 1)?;
            if !ipv6_valid(&v[1..c]) { return None; }
            let port = if c + 1 == v.len() { None } else if v[c + 1] == b':' { parse_port_opt(&v[c + 2..])? } else { return None };
            return Some((c + 1, port, uri::HostKind::Ipv6));
        }
        let (hp_orig, pp) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
        let port = match pp { Some(p) => parse_port_opt(p)?, None => None };
        if hp_orig.is_empty() { return None; }
        let has_trailing_dot = hp_orig.len() > 1 && hp_orig.ends_with(b".");
        let hp = if has_trailing_dot { &hp_orig[..hp_orig.len() - 1] } else { hp_orig };
        let (mut vals, mut n, mut num, mut dec, mut lnum) = ([0u64; 4], 0usize, true, true, false);
        for l in hp.split(|&b| b == b'.') {
            if !(1..=63).contains(&l.len()) { return None; }
            let mut i = 0;
            while i < l.len() { let b = l[i]; i += if b == b'%' && hex2_non_ctl(l, i) { 3 } else if is_unres(b) { 1 } else { return None }; }
            let hex = l.len() >= 2 && l[0] == b'0' && (l[1] | 0x20) == b'x';
            let (r, d, id) = if hex { (16u32, &l[2..], false) } else if l.len() > 1 && l[0] == b'0' { (8, l, false) } else { (10, l, true) };
            let p = (!d.is_empty()).then(|| d.iter().try_fold(0u64, |a, &b| a.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64))).flatten();
            lnum = p.is_some() || l.iter().all(u8::is_ascii_digit) || hex;
            if let Some(x) = p { if n < 4 { vals[n] = x; } dec &= id; } else { (num, dec) = (false, false); }
            n += 1;
        }
        let aton = num && n <= 4 && vals[..n - 1].iter().all(|&x| x <= 255) && vals[n - 1] < 256u64.pow((5 - n) as u32);
        let ok4 = !has_trailing_dot && n == 4 && num && dec && vals.iter().all(|&x| x <= 255);
        (!(aton && !(n == 4 && dec)) && !(lnum && !ok4)).then_some((hp_orig.len(), port, if ok4 { uri::HostKind::Ipv4 } else { uri::HostKind::RegName }))
    }
    #[inline] fn te_list_line(value: &[u8]) -> Option<bool> {
        let (mut last, mut cnt) = (b"".as_slice(), 0usize);
        let ok = !value.is_empty() && value.split(|&b| b == b',').all(|p| { let t = trim_slice_slow(p, 0).0; cnt += usize::from(t.eq_ignore_ascii_case(b"chunked")); last = t; !t.is_empty() && t.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) });
        let last_chunked = last.eq_ignore_ascii_case(b"chunked");
        (ok && (cnt == 0 || (cnt == 1 && last_chunked))).then_some(last_chunked)
    }
    /// True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.
    #[inline] pub fn te_chunked(value: &[u8], allow_list: bool) -> bool {
        if !allow_list { trim_slice(value, 0).0.eq_ignore_ascii_case(b"chunked") } else { te_list_line(value) == Some(true) }
    }
    /// Compares `name` against `target` after replacing `_` with `-` and ASCII lower-casing.
    #[doc(hidden)] pub fn normalized_eq_security(n: &[u8], t: &[u8]) -> bool { n.len() == t.len() && n.iter().zip(t).all(|(&a, &b)| (if a == b'_' { b'-' } else { a.to_ascii_lowercase() }) == b.to_ascii_lowercase()) }
    /// Compares `name` against `target` after stripping all `_` and ASCII lower-casing.
    #[doc(hidden)] pub fn stripped_eq_security(n: &[u8], t: &[u8]) -> bool { let mut ti = 0; n.iter().all(|&b| b == b'_' || (ti < t.len() && b.eq_ignore_ascii_case(&t[ti]) && { ti += 1; true })) && ti == t.len() }
    #[inline(always)] fn pchar_step(pq: &[u8], i: usize, br: bool) -> usize {
        match PCHAR_LUT[pq[i] as usize] {
            1 => 1,
            2 if br => 1,
            3 if hex2_ok(pq, i) => 3,
            _ => 0,
        }
    }
    #[cold] #[inline(never)] fn pchar_scalar(pq: &[u8], br: bool) -> bool { let mut i = 0; while i < pq.len() { let s = pchar_step(pq, i, br); if s == 0 { return false; } i += s; } true }
    #[cold] #[inline(never)] fn pchar_hybrid(pq: &[u8], mut i: usize, br: bool) -> bool {
        let len = pq.len();
        while len - i >= 16 {
            let bits = u128::from_le_bytes(bad_pchar(m!(c16 pq, i)));
            if bits == 0 { i += 16; continue; }
            i += (bits.trailing_zeros() >> 3) as usize;
            let s = pchar_step(pq, i, br);
            if s == 0 { return false; }
            i += s;
        }
        i >= len || pchar_scalar(&pq[i..], br)
    }
    #[inline(never)] fn pchar_long(pq: &[u8], br: bool) -> bool {
        let pos = scan_ge16_pos(pq, bad_pchar);
        pos == pq.len() || pchar_hybrid(pq, pos, br)
    }
    #[inline(always)] fn pchar_in_buf(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
        if len == 0 { return true; }
        if len <= 8 && buf.len() - off >= 8 {
            let mask = u64::MAX >> (64 - 8 * len);
            let w = m!(le u64, buf, off) & mask;
            if (swar_bad_path_fast8(w) & mask) == 0 { return true; }
        } else if (9..=16).contains(&len) {
            let (w0, w1) = (m!(le u64, buf, off), m!(le u64, buf, off + len - 8));
            if (swar_bad_path_fast8(w0) | swar_bad_path_fast8(w1)) == 0 { return true; }
        } else if (17..=32).contains(&len) && !m!(nz m!(or16 bad_pchar(m!(c16 buf, off)), bad_pchar(m!(c16 buf, off + len - 16)))) {
            return true;
        }
        let pq = &buf[off..off + len];
        if len < 16 { pchar_scalar(pq, br) } else { pchar_long(pq, br) }
    }
    #[inline] pub(crate) fn pchar_valid(pq: &[u8], br: bool) -> bool {
        let l = pq.len();
        if l >= 16 { return pchar_long(pq, br); }
        if l >= 8 {
            let (w0, w1) = (m!(le u64, pq, 0), m!(le u64, pq, l - 8));
            if (swar_bad_path_fast8(w0) | swar_bad_path_fast8(w1)) == 0 { return true; }
        } else if l >= 4 {
            let (w0, w1) = (m!(le u32, pq, 0), m!(le u32, pq, l - 4));
            if (swar_bad_path_fast4(w0) | swar_bad_path_fast4(w1)) == 0 { return true; }
        } else if pq.iter().all(|&b| PCHAR_LUT[b as usize] == 1) {
            return true;
        }
        pchar_scalar(pq, br)
    }
    #[inline(always)] pub(crate) fn scheme_valid(s: &[u8]) -> bool {
        s == b"https" || s == b"http" || (s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    }
    #[inline] pub(crate) fn has_non_empty_port(auth: &[u8]) -> bool {
        let ci = if auth.first() == Some(&b'[') { auth.iter().position(|&b| b == b']').map(|c| c + 1) } else { auth.iter().position(|&b| b == b':') };
        ci.is_some_and(|c| auth.get(c) == Some(&b':') && c + 1 < auth.len())
    }
    fn split_auth_port(h: &[u8]) -> (&[u8], Option<u16>) {
        let sep = if h.first() == Some(&b'[') {
            h.iter().position(|&b| b == b']').and_then(|c| (h.get(c + 1) == Some(&b':')).then_some(c + 1))
        } else {
            h.iter().position(|&b| b == b':')
        };
        match sep {
            Some(c) if c > 0 => (&h[..c], parse_port_opt(&h[c + 1..]).flatten()),
            _ => (h, None),
        }
    }
    fn authority_matches(a: &[u8], b: &[u8], sch: &[u8]) -> bool {
        let def = if sch.eq_ignore_ascii_case(b"http") { Some(80) } else if sch.eq_ignore_ascii_case(b"https") { Some(443) } else { None };
        let ((ha, pa), (hb, pb)) = (split_auth_port(a), split_auth_port(b));
        ha.eq_ignore_ascii_case(hb) && pa.filter(|&p| Some(p) != def) == pb.filter(|&p| Some(p) != def)
    }
    #[inline(always)] fn split_pq_unchecked(s: &[u8], base_off: u32) -> uri::PathAndQuery {
        match s.iter().position(|&b| b == b'?') {
            Some(q) => uri::PathAndQuery { path: Span { off: base_off, len: q as u32 }, query: Some(Span { off: base_off + q as u32 + 1, len: (s.len() - q - 1) as u32 }) },
            None => uri::PathAndQuery { path: Span { off: base_off, len: s.len() as u32 }, query: None },
        }
    }
    #[inline(always)] fn origin_target_valid(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
        len == 1 || (buf[off + 1] != b'/' && pchar_in_buf(buf, off, len, br))
    }
    #[cold] #[inline(never)] fn parse_target_non_origin(ps: &[u8], base_off: u32, br: bool) -> Result<(uri::ParsedTarget, usize, usize), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        if ps == b"*" {
            return Ok((uri::ParsedTarget { form: uri::TargetForm::Asterisk, scheme: None, authority: None, path_and_query: None }, 0, 0));
        }
        if let Some(ss) = ps.windows(3).position(|w| w == b"://") {
            let sch = &ps[..ss];
            m!(ok scheme_valid(sch), bad);
            let a_start = ss + 3;
            let a_end = ps[a_start..].iter().position(|&b| b == b'/' || b == b'?').map_or(ps.len(), |d| a_start + d);
            let auth = &ps[a_start..a_end];
            let (host_len, port, kind) = parse_host_parts(auth).ok_or(bad)?;
            let rest = &ps[a_end..];
            m!(ok pchar_in_buf(rest, 0, rest.len(), br), bad);
            let pq = (!rest.is_empty()).then(|| split_pq_unchecked(rest, base_off + a_end as u32));
            return Ok((
                uri::ParsedTarget {
                    form: uri::TargetForm::Absolute,
                    scheme: Some(Span { off: base_off, len: ss as u32 }),
                    authority: Some(uri::Authority { host: Span { off: base_off + a_start as u32, len: host_len as u32 }, port, kind }),
                    path_and_query: pq,
                },
                a_start,
                a_end,
            ));
        }
        m!(ok !ps.contains(&b'/') && !ps.contains(&b'?'), bad);
        let (host_len, port, kind) = parse_host_parts(ps).ok_or(bad)?;
        m!(ok port.is_some(), bad);
        Ok((
            uri::ParsedTarget {
                form: uri::TargetForm::Authority,
                scheme: None,
                authority: Some(uri::Authority { host: Span { off: base_off, len: host_len as u32 }, port, kind }),
                path_and_query: None,
            },
            0,
            ps.len(),
        ))
    }
    #[inline(always)] fn validate_target(buf: &[u8], m: &[u8], p: Span, hs: Option<Span>, max_t: usize, br: bool) -> Result<(), SecureError> {
        let ps = span_bytes(buf, p)?;
        m!(ok !ps.is_empty(), SecureError::MalformedRequestTarget);
        m!(ok ps.len() <= max_t, SecureError::TargetTooLarge);
        if ps[0] != b'/' { return validate_target_non_origin(buf, m, ps, hs, br); }
        m!(ok m != b"CONNECT" && origin_target_valid(buf, p.off as usize, ps.len(), br), SecureError::MalformedRequestTarget);
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_target_non_origin(buf: &[u8], m: &[u8], ps: &[u8], hs: Option<Span>, br: bool) -> Result<(), SecureError> {
        let bad = SecureError::MalformedRequestTarget;
        let (parsed, a_start, a_end) = parse_target_non_origin(ps, 0, br)?;
        match parsed.form {
            uri::TargetForm::Asterisk => { m!(ok m == b"OPTIONS", bad); }
            uri::TargetForm::Absolute => {
                m!(ok m != b"CONNECT", bad);
                if let Some(h) = hs {
                    let sch = parsed.scheme.map_or(b"".as_slice(), |s| s.as_slice(ps));
                    m!(ok authority_matches(&ps[a_start..a_end], span_bytes(buf, h)?, sch), SecureError::HostAuthorityMismatch);
                }
            }
            uri::TargetForm::Authority => {
                m!(ok m == b"CONNECT", bad);
                if let Some(h) = hs { m!(ok ps.eq_ignore_ascii_case(span_bytes(buf, h)?), SecureError::HostAuthorityMismatch); }
            }
            uri::TargetForm::Origin => {}
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn value_control_free_slow(value: &[u8]) -> bool {
        value.iter().all(|&b| (b == b'\t' || b >= 0x20) && b != 0x7f)
    }
    /// True when `value` contains no control bytes except TAB and no `0x7F`.
    #[inline] pub fn value_control_free(value: &[u8]) -> bool {
        let l = value.len();
        if l >= 32 {
            let main_len = l & !31;
            let main_bad = value[..main_len].iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e));
            let mut acc = bad_val_fast(m!(c16 value, l - 16));
            if l - main_len > 16 { acc = m!(or16 acc, bad_val_fast(m!(c16 value, main_len))); }
            if main_bad == 0 && !m!(nz acc) { return true; }
            return value_control_free_slow(value);
        }
        if l >= 16 {
            let acc = m!(or16 bad_val_fast(m!(c16 value, 0)), bad_val_fast(m!(c16 value, l - 16)));
            if !m!(nz acc) { return true; }
            return value_control_free_slow(value);
        }
        if l >= 8 {
            let (w0, w1) = (u64::from_ne_bytes(value[..8].try_into().unwrap()), u64::from_ne_bytes(value[l - 8..].try_into().unwrap()));
            if (swar_bad_vchar8(w0) | swar_bad_vchar8(w1)) == 0 { return true; }
            return value_control_free_slow(value);
        }
        if l >= 4 {
            let (w0, w1) = (u32::from_ne_bytes(value[..4].try_into().unwrap()), u32::from_ne_bytes(value[l - 4..].try_into().unwrap()));
            if (swar_bad_vchar4(w0) | swar_bad_vchar4(w1)) == 0 { return true; }
            return value_control_free_slow(value);
        }
        if value.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0 { return true; }
        value_control_free_slow(value)
    }
    #[inline(always)] pub(crate) fn tchar_name_valid_no_us(n: &[u8]) -> Result<bool, SecureError> {
        let l = n.len();
        if l >= 16 {
            if scan_ge16(n, bad_alnum) { return Ok(false); }
        } else if l >= 8 {
            if (swar_bad_alnum8(m!(le u64, n, 0)) | swar_bad_alnum8(m!(le u64, n, l - 8))) == 0 { return Ok(false); }
        } else if l >= 4 && (swar_bad_alnum4(m!(le u32, n, 0)) | swar_bad_alnum4(m!(le u32, n, l - 4))) == 0 {
            return Ok(false);
        }
        validate_tchar_slow(n)
    }
    #[inline] fn tchar_name_valid(n: &[u8]) -> bool { tchar_name_valid_no_us(n).is_ok() }
);

m!(bits FS_RESP=0, FS_NO_US=1, FS_TE_LIST=2, FS_BR=3, FS_CRLF=4, FS_CL=5, FS_TE=6, FS_HOST=7, FS_CHUNK=8, FS_H2=9, FS_H2C=10, FS_UPG=11, FS_HOST_U=12, FS_KA=13, FS_CLOSE=14, FS_CUPG=15, FS_EXPECT_100=16, FS_BAD_CRLF=17);

m!(items
    /// Incremental framing validator shared by post-parse validators and fused SIMD parsers.
    #[doc(hidden)] #[derive(Clone, Debug)] pub struct FramingState { error: Option<SecureError>, flags: u32, max_name: u32, max_value: u32, max_target: u32, max_cl: u64, cl_value: u64, host_span: Span, upgrade_span: Span }
    #[inline(always)] fn match_conn_fast(v: &[u8]) -> u32 {
        match v.len() {
            10 if (m!(le u64, v, 0) | 0x2020_2000_2020_2020) == _swar::pack8(b"keep-ali", 0) && (m!(le u16, v, 8) | 0x2020) == u16::from_le_bytes(*b"ve") => FS_KA,
            7 if m!(eq4 v, 0, b"upgr") && m!(eq4 v, 3, b"rade") => FS_CUPG,
            5 if (m!(le u32, v, 0) | 0x2020_2020) == u32::from_le_bytes(*b"clos") && (v[4] | 0x20) == b'e' => FS_CLOSE,
            _ => 0,
        }
    }
);
impl FramingState {
    m!(items
        /// Creates a request framing validator from `cfg`.
        #[inline] pub fn new(cfg: &SecureConfig) -> Self { Self::init(false, cfg) }
        /// Creates a response framing validator from `cfg`.
        #[inline] pub fn new_response(cfg: &SecureConfig) -> Self { Self::init(true, cfg) }
        /// Returns the first framing error recorded so far, if any.
        #[inline] pub fn error(&self) -> Option<SecureError> { self.error }
        /// Returns `true` if all observed line endings were strict CRLF.
        #[inline] pub fn crlf_ok(&self) -> bool { (self.flags & FS_BAD_CRLF) == 0 }
        /// Records whether a line ending was strict CRLF.
        #[inline(always)] pub fn record_crlf(&mut self, crlf: bool) { self.flags |= u32::from(!crlf) * FS_BAD_CRLF; }
        #[inline(always)] fn init(resp: bool, c: &SecureConfig) -> Self {
            let f = |b, m| u32::from(b) * m;
            let flags = f(resp, FS_RESP) | f(c.strict_no_underscores, FS_NO_US) | f(c.allow_te_list, FS_TE_LIST) | f(c.allow_browser_target, FS_BR) | f(c.strict_crlf, FS_CRLF);
            Self { error: None, flags, max_name: c.max_name.min(u32::MAX as usize) as u32, max_value: c.max_value.min(u32::MAX as usize) as u32, max_target: c.max_target.min(u32::MAX as usize) as u32, max_cl: c.max_content_length, cl_value: 0, host_span: Span::default(), upgrade_span: Span::default() }
        }
        #[inline(always)] fn try_fast_slice(&mut self, vs: Span, vb: &[u8], ver: u8, kind: NameKind) -> bool {
            use NameKind::*;
            match kind {
                Other => true,
                Host if (self.flags & (FS_RESP | FS_HOST)) == 0 => { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, vs); true }
                Host => (self.flags & FS_RESP) != 0,
                Expect => { if (self.flags & FS_RESP) == 0 && vb.eq_ignore_ascii_case(b"100-continue") { self.flags |= FS_EXPECT_100; } true }
                Connection => { let b = match_conn_fast(vb); self.flags |= b; b != 0 }
                ContentLength => (self.flags & FS_CL) == 0 && (1..=19).contains(&vb.len()) && parse_cl_le19(vb).is_some_and(|cl| cl <= self.max_cl && { (self.flags, self.cl_value) = (self.flags | FS_CL, cl); true }),
                TransferEncoding => ver == 1 && (self.flags & FS_TE) == 0 && m!(eq7 vb, b"chun", b"nked") && { self.flags |= FS_TE | FS_CHUNK; true },
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.len() == 3 && (vb[0] | 0x20) == b'h' && vb[1] == b'2' && (vb[2] | 0x20) == b'c' { self.flags |= FS_H2C; return true; }
                    !vb.contains(&b',')
                }
                Http2Settings => { self.flags |= FS_H2; true }
            }
        }
        #[inline(always)] fn try_fast_span(&mut self, buf: &[u8], val: Span, ver: u8, k: NameKind) -> bool {
            let vb = if matches!(k, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding | NameKind::Expect | NameKind::Upgrade) { val.get(buf) } else { Some(&[][..]) };
            vb.is_some_and(|s| self.try_fast_slice(val, s, ver, k))
        }
        #[inline(never)] fn header_sec_fast(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) -> bool {
            let (no, nl) = (name.off as usize, name.len as usize);
            let k = classify_name_kind(&buf[no..no + nl]);
            if k == NameKind::Other { return false; }
            if !self.try_fast_span(buf, val, ver, k) {
                self.header_slow(buf, name, val, ver);
            }
            true
        }
        /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
        #[inline(always)] pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
            if self.error.is_some() { return; }
            if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            if _swar::maybe_security_header_first(nl, buf[no]) && self.header_sec_fast(buf, name, value, ver) { return; }
            if !name_has_no_us_fast(buf, no, nl) { self.header_slow(buf, name, value, ver); }
        }
        #[inline(always)] fn header_no_us_sec_inline(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            let k = classify_name_kind(&buf[no..no + nl]);
            if k != NameKind::Other && !self.try_fast_span(buf, val, ver, k) {
                self.header_slow(buf, name, val, ver);
            }
        }
        #[inline(never)] fn header_no_us_sec(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            self.header_no_us_sec_inline(buf, name, val, ver);
        }
        /// Feeds one parsed header whose name is already proven free of `'_'`.
        #[inline(always)] pub(crate) fn header_no_us(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) {
            if self.error.is_some() { return; }
            if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if nl <= 17 && (no as u64 + nl as u64) <= buf.len() as u64 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) {
                self.header_no_us_sec(buf, name, value, ver);
            } else if (no as u64 + nl as u64) > buf.len() as u64 {
                self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err();
            }
        }
        /// Feeds one parsed header (value OWS-trimmed) whose name is already SWAR/SIMD-proven free of `'_'`.
        #[doc(hidden)] #[inline(always)] pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
            self.header_no_us(buf, name, value, ver);
        }
        #[inline(never)] fn headers_no_us_loop(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
            let (mn, mv, blen) = (self.max_name, self.max_value, buf.len() as u64);
            for h in headers {
                let nl_u32 = h.name.len;
                if (nl_u32.wrapping_sub(1) >= mn) | (h.value.len > mv) {
                    self.header_slow(buf, h.name, h.value, ver);
                    if self.error.is_some() { return; }
                    continue;
                }
                let nl = nl_u32 as usize;
                if nl == 4 {
                    let no = h.name.off as usize;
                    if (no as u64 + 4) > blen { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
                    if m!(eq4 buf, no, b"host") {
                        if (self.flags & (FS_RESP | FS_HOST)) == 0 {
                            (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value);
                        } else if (self.flags & FS_RESP) == 0 {
                            self.header_slow(buf, h.name, h.value, ver);
                            if self.error.is_some() { return; }
                        }
                    }
                    continue;
                }
                if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 {
                    let no = h.name.off as usize;
                    if (no as u64 + nl as u64) > blen { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
                    if _swar::maybe_security_header_first(nl, buf[no]) {
                        self.header_no_us_sec_inline(buf, h.name, h.value, ver);
                        if self.error.is_some() { return; }
                    }
                }
            }
        }
        /// Feeds a batch of headers whose names are already proven free of `'_'`.
        #[inline(never)] pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
            if self.error.is_some() || headers.is_empty() { return; }
            if headers.len() == 1 {
                let h = &headers[0];
                if h.name.len == 4 && h.value.len <= self.max_value && self.max_name >= 4 {
                    let no = h.name.off as usize;
                    if (no as u64 + 4) <= buf.len() as u64 {
                        if !m!(eq4 buf, no, b"host") { return; }
                        if (self.flags & (FS_RESP | FS_HOST)) == 0 {
                            (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value);
                            return;
                        }
                        if (self.flags & FS_RESP) != 0 { return; }
                    }
                }
            }
            self.headers_no_us_loop(buf, headers, ver);
        }
        /// Feeds one raw `(name, value)` byte slice pair for framing-only validation (OWS-trims `value`).
        #[inline] pub fn header_pair(&mut self, name: &[u8], value: &[u8], ver: u8) {
            if self.error.is_some() { return; }
            if name.len() > self.max_name as usize || value.len() > self.max_value as usize { self.error = Some(SecureError::TooLarge); return; }
            if name.is_empty() { self.error = Some(SecureError::MalformedHeaderName); return; }
            let us = name.contains(&b'_');
            let kind = if us || name.len() > 17 { NameKind::Other } else { classify_name_kind(name) };
            if kind == NameKind::Other && !us { return; }
            let vb = trim_slice(value, 0).0;
            if !us && kind != NameKind::Host && self.try_fast_slice(Span::default(), vb, ver, kind) { return; }
            if let Err(e) = self.apply_cold(name, vb, Span::default(), ver, (us, kind)) { self.error = Some(e); }
        }
        /// Finalizes framing-only rules (CL/TE conflicts, TE completion, version, status) returning `(content_length, is_chunked)`.
        #[inline] pub fn finish_framing(&self, ver: u8, status: Option<u16>) -> Result<(Option<u64>, bool), SecureError> {
            use SecureError::*;
            let (f, has) = (self.flags, |b| (self.flags & b) != 0);
            m!(ok ver <= 1, Parse(ParseError::Invalid));
            if let Some(e) = self.error { return Err(e); }
            let (cl, te) = (has(FS_CL), has(FS_TE));
            m!(ok!(cl && te), ContentLengthAndTransferEncoding);
            m!(ok(f & (FS_TE | FS_CHUNK)) != FS_TE, MalformedTransferEncoding);
            if has(FS_RESP) {
                m!(ok!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody);
            }
            Ok((cl.then_some(self.cl_value), has(FS_CHUNK)))
        }
        #[cold] #[inline(never)] fn fail<T>(&mut self, buf: &[u8], fallback: SecureError) -> Result<T, SecureError> {
            if (self.flags & FS_HOST_U) != 0 {
                self.flags &= !FS_HOST_U;
                let err = match span_bytes(buf, self.host_span) { Ok(hb) if host_valid(hb) => None, Ok(_) => Some(SecureError::MalformedHost), Err(e) => Some(e) };
                if let Some(e) = err { self.error = Some(e); return Err(e); }
            }
            Err(fallback)
        }
        #[cold] #[inline(never)] fn header_slow(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            if name.len > self.max_name || val.len > self.max_value { self.error = self.fail::<()>(buf, SecureError::TooLarge).err(); return; }
            if name.len == 0 { self.error = self.fail::<()>(buf, SecureError::MalformedHeaderName).err(); return; }
            let Some(nb) = name.get(buf) else { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; };
            let (no, nl) = (name.off as usize, name.len as usize);
            let (us, k) = classify_name_trusted(buf, no, nl);
            if k == NameKind::Other && !us { return; }
            let skip = matches!(k, NameKind::Other | NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
            let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
            if let Err(e) = vb.and_then(|v| self.apply_cold(nb, v, val, ver, (us, k))) { self.error = self.fail::<()>(buf, e).err(); }
        }
        #[cold] #[inline(never)] fn apply_cold(&mut self, nb: &[u8], vb: &[u8], vs: Span, ver: u8, (us, kind): (bool, NameKind)) -> Result<(), SecureError> {
            use {NameKind::*, SecureError::*};
            let sm = |&t: &&[u8]| (normalized_eq_security(nb, t) || stripped_eq_security(nb, t)) && !nb.eq_ignore_ascii_case(t);
            m!(ok!(us && ((self.flags & FS_NO_US) != 0 || OBSCURED_SECURITY_HEADERS[..6].iter().any(sm))), UnderscoreInHeaderName);
            match kind {
                Host if (self.flags & FS_RESP) == 0 => { m!(ok(self.flags & FS_HOST) == 0, DuplicateHost); self.flags |= FS_HOST; m!(ok host_valid(vb), MalformedHost); self.host_span = vs; }
                Expect if (self.flags & FS_RESP) == 0 => { if vb.eq_ignore_ascii_case(b"100-continue") { self.flags |= FS_EXPECT_100; } }
                Connection => for p in vb.split(|&c| c == b',') {
                    let t = trim_slice_slow(p, 0).0;
                    m!(ok !(t.eq_ignore_ascii_case(b"host") || t.eq_ignore_ascii_case(b"content-length") || t.eq_ignore_ascii_case(b"transfer-encoding")), ConnectionListsFramingHeader);
                    self.flags |= match_conn_fast(t);
                },
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.split(|&b| b == b',').any(|p| trim_slice_slow(p, 0).0.eq_ignore_ascii_case(b"h2c")) { self.flags |= FS_H2C; }
                }
                Http2Settings => self.flags |= FS_H2,
                ContentLength => { m!(ok(self.flags & FS_CL) == 0, DuplicateContentLength); self.flags |= FS_CL; let cl = parse_content_length(vb).ok_or(MalformedContentLength)?; m!(ok cl <= self.max_cl, ContentLengthTooLarge); self.cl_value = cl; }
                TransferEncoding => if (self.flags & FS_TE_LIST) == 0 {
                    m!(ok(self.flags & FS_TE) == 0, DuplicateTransferEncoding);
                    self.flags |= FS_TE;
                    m!(ok ver != 0 && vb.eq_ignore_ascii_case(b"chunked"), MalformedTransferEncoding);
                    self.flags |= FS_CHUNK;
                } else {
                    self.flags |= FS_TE;
                    m!(ok ver != 0 && (self.flags & FS_CHUNK) == 0, MalformedTransferEncoding);
                    if te_list_line(vb).ok_or(MalformedTransferEncoding)? { self.flags |= FS_CHUNK; }
                },
                Host | Expect | Other => {}
            }
            Ok(())
        }
        /// Finalizes framing rules and returns `SecureMetadata`.
        #[inline(always)] pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
            use SecureError::*;
            let (f, has) = (self.flags, |b| (self.flags & b) != 0);
            m!(ok ver <= 1, Parse(ParseError::Invalid));
            m!(ok (f & (FS_CRLF | FS_BAD_CRLF)) != (FS_CRLF | FS_BAD_CRLF), BareLineEnding);
            if let Some(e) = self.error { return Err(e); }
            if has(FS_HOST_U) { m!(ok host_valid(span_bytes(buf, self.host_span)?), MalformedHost); }
            let (cl, te, host, req) = (has(FS_CL), has(FS_TE), has(FS_HOST), !has(FS_RESP));
            if te {
                m!(ok !cl, ContentLengthAndTransferEncoding);
                m!(ok has(FS_CHUNK), MalformedTransferEncoding);
            }
            let host_opt = host.then_some(self.host_span);
            if req {
                m!(ok ver != 1 || host, MissingHost);
                let m = match method {
                    Some(ms) => {
                        let m = span_bytes(buf, ms)?;
                        if (cl | te) && m == b"CONNECT" { return Err(UnexpectedBody); }
                        m
                    }
                    None => b"",
                };
                if let Some(p) = path { validate_target(buf, m, p, host_opt, self.max_target as usize, has(FS_BR))?; }
            } else { m!(ok!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody); }
            Ok(SecureMetadata { content_length: cl.then_some(self.cl_value), is_chunked: has(FS_CHUNK), host: host_opt, upgrade: has(FS_UPG).then_some(self.upgrade_span), h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C), connection: ConnectionSignals(((f >> 13) & 0x7) as u8), expect_100_continue: has(FS_EXPECT_100) })
        }
    );
}

m!(items
    #[cold] fn check_eol_slow(buf: &[u8], mut j: usize, blank: bool) -> Result<(), SecureError> {
        while matches!(buf.get(j), Some(b' ' | b'\t')) { j += 1; }
        if buf.get(j..j + 2) == Some(b"\r\n") {
            let a = j + 2;
            m!(ok !(blank && (buf.get(a) == Some(&b'\n') || (buf.get(a) == Some(&b'\r') && buf.get(a + 1) != Some(&b'\n')))), SecureError::BareLineEnding);
            return Ok(());
        }
        m!(ok blank || !matches!(buf.get(j), Some(b'\n' | b'\r')), SecureError::BareLineEnding);
        Ok(())
    }
    #[cold] #[inline(never)] fn check_eols_slow(buf: &[u8], hs: &[Header], check_last_blank: bool) -> Result<(), SecureError> {
        for h in hs { check_eol_slow(buf, h.value.off as usize + h.value.len as usize, false)?; }
        if let Some(last) = check_last_blank.then(|| hs.last()).flatten() { check_eol_slow(buf, last.value.off as usize + last.value.len as usize, true)?; }
        Ok(())
    }
    #[cold] #[inline(never)] fn check_head_crlf(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
        use SecureError::*;
        let lead = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
        if let Some(ms) = method { let mo = ms.off as usize; m!(ok mo <= buf.len(), Parse(ParseError::Invalid)); m!(ok mo == 0 || lead(&buf[..mo]), BareLineEnding); }
        if let Some(first) = hs.first() {
            let no = first.name.off as usize;
            m!(ok no <= buf.len(), Parse(ParseError::Invalid));
            let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
            m!(ok !bare && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead(&buf[..no])), BareLineEnding);
        } else {
            let st = match path { Some(p) => (p.off as usize).checked_add(p.len as usize).filter(|&e| e <= buf.len()).ok_or(Parse(ParseError::Invalid))?, None => 0 };
            if let Some(d) = buf[st..].iter().position(|&b| b == b'\r' || b == b'\n') { m!(ok buf.get(st + d..st + d + 2) == Some(b"\r\n"), BareLineEnding); return check_eol_slow(buf, st + d, true); }
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn known_method_other(m: &[u8]) -> bool { matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT") }
    #[cold] #[inline(never)] fn validate_any_method(m: &[u8]) -> Result<(), SecureError> { m!(ok !m.is_empty() && tchar_name_valid(m), SecureError::MalformedMethod); Ok(()) }
    #[inline(always)] fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
        if config.allow_any_method { return validate_any_method(m); }
        let ok = match m.len() { 3 => m == b"GET" || m == b"PUT", 4 => { let w = m!(le u32, m, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => known_method_other(m) };
        m!(ok ok, SecureError::UnknownMethod);
        Ok(())
    }
    /// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
    #[inline(always)] pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> {
        validate_method_slice(span_bytes(buf, method)?, config)
    }
    #[inline(never)] fn scan_trusted_headers<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, ver: u8, crlf: bool) -> Result<(), SecureError> {
        let (blen, mn, mv) = (buf.len() as u64, fr.max_name as usize, fr.max_value as usize);
        let (mut crlf_bad, mut crlf_checked) = (false, 0usize);
        macro_rules! fail_eol { ($n:expr, $e:expr) => {{ if crlf_bad { if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..$n], false) { return fr.fail(buf, ce); } } return fr.fail(buf, $e); }}; }
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            if (no as u64 + nl as u64) > blen || (vo as u64 + vl as u64) > blen { fail_eol!(idx, SecureError::Parse(ParseError::Invalid)); }
            if nl > mn || vl > mv { fail_eol!(idx, SecureError::TooLarge); }
            if nl == 0 { fail_eol!(idx, SecureError::MalformedHeaderName); }
            let ve = vo + vl;
            if crlf { crlf_bad |= ve + 2 > buf.len() || m!(le u16, buf, ve) != u16::from_le_bytes(*b"\r\n"); }
            let fast_ok = name_has_no_us_fast(buf, no, nl);
            if fast_ok {
                if !RESP && nl == 4 && m!(eq4 buf, no, b"host") && (fr.flags & FS_HOST) == 0 {
                    (fr.flags, fr.host_span) = (fr.flags | FS_HOST | FS_HOST_U, h.value);
                    continue;
                }
                if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) {
                    if crlf_bad {
                        if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..=idx], false) { return fr.fail(buf, ce); }
                        (crlf_bad, crlf_checked) = (false, idx + 1);
                    }
                    fr.header_no_us_sec(buf, h.name, h.value, ver);
                    if let Some(e) = fr.error { return Err(e); }
                }
                continue;
            }
            if crlf_bad {
                if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..=idx], false) { return fr.fail(buf, ce); }
                (crlf_bad, crlf_checked) = (false, idx + 1);
            }
            fr.header_slow(buf, h.name, h.value, ver);
            if let Some(e) = fr.error { return Err(e); }
        }
        if crlf {
            if let Some(last) = hs.last() {
                let j = last.value.off as usize + last.value.len as usize;
                crlf_bad |= j + 4 > buf.len() || m!(le u32, buf, j) != u32::from_le_bytes(*b"\r\n\r\n");
            }
            if crlf_bad { if let Err(e) = check_eols_slow(buf, &hs[crlf_checked..], true) { return fr.fail(buf, e); } }
        }
        Ok(())
    }
    #[inline(never)] fn validate_headers_loop<const T: bool, const RESP: bool>(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if !RESP { if let Some(ms) = method { validate_method(buf, ms, cfg)?; } }
        m!(ok ver <= 1, SecureError::Parse(ParseError::Invalid));
        m!(ok hs.len() <= cfg.max_headers, SecureError::TooLarge);
        let mut fr = FramingState::init(RESP, cfg);
        let (blen, mn, mv, crlf) = (buf.len() as u64, cfg.max_name, cfg.max_value, cfg.strict_crlf);
        let (req_method, req_path) = if RESP { (None, None) } else { (method, path) };
        if crlf && !(req_method.is_none_or(|m| m.off == 0) && hs.first().is_some_and(|h| { let o = h.name.off as usize; o >= 2 && o <= buf.len() && m!(le u16, buf, o - 2) == u16::from_le_bytes(*b"\r\n") && (req_method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r'))) })) {
            check_head_crlf(buf, hs, req_method, req_path)?;
        }
        if T {
            scan_trusted_headers::<RESP>(buf, hs, &mut fr, ver, crlf)?;
            return fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None });
        }
        let mut crlf_bad = false;
        macro_rules! fail_eol { ($n:expr, $e:expr) => {{ if crlf_bad { if let Err(ce) = check_eols_slow(buf, &hs[..$n], false) { return fr.fail(buf, ce); } } return fr.fail(buf, $e); }}; }
        macro_rules! chk { ($c:expr, $n:expr, $e:expr) => { if !$c { fail_eol!($n, $e); } }; }
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            chk!((no as u64 + nl as u64) <= blen && (vo as u64 + vl as u64) <= blen, idx, SecureError::Parse(ParseError::Invalid));
            chk!(nl <= mn && vl <= mv, idx, SecureError::TooLarge);
            chk!(nl != 0, idx, SecureError::MalformedHeaderName);
            let ve = vo + vl;
            if crlf { crlf_bad |= ve + 2 > buf.len() || m!(le u16, buf, ve) != u16::from_le_bytes(*b"\r\n"); }
            let (vb, s) = trim_slice(&buf[vo..ve], vo);
            let ok = if RESP && cfg.allow_relaxed_header_values { !vb.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) }
                else if vb.len() <= 16 && s + 16 <= buf.len() { !m!(mnz bad_val(m!(c16 buf, s)), vb.len()) }
                else { value_control_free(vb) };
            chk!(ok, idx + 1, SecureError::MalformedHeaderValue);
            let (us, nk) = match classify_name_untrusted(buf, no, nl) { Ok(p) => p, Err(e) => fail_eol!(idx + 1, e) };
            let vs = Span { off: s as u32, len: vb.len() as u32 };
            if (nk != NameKind::Other || us) && (us || !fr.try_fast_slice(vs, vb, ver, nk)) { if let Err(e) = fr.apply_cold(&buf[no..no + nl], vb, vs, ver, (us, nk)) { fail_eol!(idx + 1, e); } }
        }
        if crlf {
            if let Some(last) = hs.last() {
                let j = last.value.off as usize + last.value.len as usize;
                crlf_bad |= j + 4 > buf.len() || m!(le u32, buf, j) != u32::from_le_bytes(*b"\r\n\r\n");
            }
            if crlf_bad { if let Err(e) = check_eols_slow(buf, hs, true) { return fr.fail(buf, e); } }
        }
        fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None })
    }
);

macro_rules! pub_validators {
    ($($(#[$a:meta])* fn $n:ident($($p:ident: $t:ty),*) => $e:expr;)*) => {
        $($(#[$a])* #[inline] pub fn $n($($p: $t),*) -> Result<SecureMetadata, SecureError> { $e })*
    };
}
pub_validators! {
    /// Fail-closed response header validator over already-parsed spans.
    fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) => validate_headers_loop::<false, true>(buf, headers, config, version, None, None, status);
    /// Response framing validator over spans already syntax-validated by `marbhttp-header`.
    fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) => validate_headers_loop::<true, true>(buf, headers, config, version, None, None, status);
    /// Fail-closed request header validator over already-parsed spans.
    fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) => validate_headers_loop::<false, false>(buf, headers, config, version, method, path, None);
    /// Request framing validator over spans already syntax-validated by `marbhttp-header`.
    fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) => validate_headers_loop::<true, false>(buf, headers, config, version, method, path, None);
}

hs_items! {
    /// Error returned by outbound HTTP/1.1 head encoders.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Http1EncodeError {
        /// Outbound head violated RFC 9112 / [`SecureConfig`] syntax, framing, or limit rules.
        Security(SecureError),
        /// Destination [`ByteSink`] did not have enough capacity.
        BufferTooSmall,
    }
    impl core::fmt::Display for Http1EncodeError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { match self { Self::Security(e) => core::fmt::Display::fmt(e, f), Self::BufferTooSmall => f.write_str("destination byte sink overflow") } }
    }
    impl core::error::Error for Http1EncodeError { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { if let Self::Security(e) = self { Some(e) } else { None } } }
    impl From<SecureError> for Http1EncodeError { #[inline(always)] fn from(e: SecureError) -> Self { Self::Security(e) } }
    impl From<SinkOverflow> for Http1EncodeError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    /// Returns the canonical RFC 9110 reason phrase for standard HTTP status codes, or `""` for unknown codes.
    #[inline] pub const fn canonical_reason(status: u16) -> &'static str {
        match status {
            100 => "Continue", 101 => "Switching Protocols", 102 => "Processing", 103 => "Early Hints",
            200 => "OK", 201 => "Created", 202 => "Accepted", 203 => "Non-Authoritative Information", 204 => "No Content", 205 => "Reset Content", 206 => "Partial Content", 207 => "Multi-Status", 208 => "Already Reported", 226 => "IM Used",
            300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Found", 303 => "See Other", 304 => "Not Modified", 305 => "Use Proxy", 307 => "Temporary Redirect", 308 => "Permanent Redirect",
            400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 406 => "Not Acceptable", 407 => "Proxy Authentication Required", 408 => "Request Timeout", 409 => "Conflict", 410 => "Gone", 411 => "Length Required", 412 => "Precondition Failed", 413 => "Content Too Large", 414 => "URI Too Long", 415 => "Unsupported Media Type", 416 => "Range Not Satisfiable", 417 => "Expectation Failed", 418 => "I'm a teapot", 421 => "Misdirected Request", 422 => "Unprocessable Content", 423 => "Locked", 424 => "Failed Dependency", 425 => "Too Early", 426 => "Upgrade Required", 428 => "Precondition Required", 429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 451 => "Unavailable For Legal Reasons",
            500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Timeout", 505 => "HTTP Version Not Supported", 506 => "Variant Also Negotiates", 507 => "Insufficient Storage", 508 => "Loop Detected", 510 => "Not Extended", 511 => "Network Authentication Required",
            _ => "",
        }
    }
    #[inline(always)] fn validate_outbound_headers<'a>(headers: &[(&'a [u8], &'a [u8])], fr: &mut FramingState, cfg: &SecureConfig, is_req: bool) -> Result<(usize, Option<&'a [u8]>), SecureError> {
        m!(ok headers.len() <= cfg.max_headers, SecureError::TooLarge);
        let (mut total, mut host_val) = (0usize, None);
        for &(name, value) in headers {
            m!(ok !name.is_empty(), SecureError::MalformedHeaderName);
            m!(ok name.len() <= cfg.max_name && value.len() <= cfg.max_value, SecureError::TooLarge);
            let us = tchar_name_valid_no_us(name)?;
            m!(ok value_control_free(value), SecureError::MalformedHeaderValue);
            if us || _swar::maybe_security_header_first(name.len(), name[0]) {
                let kind = if us { NameKind::Other } else { classify_name_kind(name) };
                if us || kind != NameKind::Other {
                    let vb = trim_slice(value, 0).0;
                    if !us && kind == NameKind::Host && is_req {
                        m!(ok (fr.flags & FS_HOST) == 0, SecureError::DuplicateHost);
                        m!(ok host_valid(vb), SecureError::MalformedHost);
                        fr.flags |= FS_HOST;
                        host_val = Some(vb);
                    } else if us || !fr.try_fast_slice(Span::default(), vb, 1, kind) {
                        fr.apply_cold(name, vb, Span::default(), 1, (us, kind))?;
                    }
                }
            }
            total = total.checked_add(name.len()).and_then(|n| n.checked_add(value.len())).and_then(|n| n.checked_add(4)).ok_or(SecureError::TooLarge)?;
        }
        Ok((total, host_val))
    }
    #[inline(always)] pub(crate) const fn http1_status_prefix(status: u16) -> [u8; 13] {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8, b' ']
    }
    #[cold] #[inline(never)] fn write_http1_head_fallback<'a, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, S: ByteSink + ?Sized>(start_line: &[&[u8]], headers: I, out: &mut S) -> Result<(), SinkOverflow> {
        binary_http::write_atomic(out, |o| {
            for s in start_line { o.try_extend_from_slice(s)?; }
            for (n, v) in headers { for s in [n, b": ", v, b"\r\n"] { o.try_extend_from_slice(s)?; } }
            o.try_extend_from_slice(b"\r\n")
        })?;
        Ok(())
    }
    #[inline(always)] pub(crate) fn write_http1_head<'a, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, S: ByteSink + ?Sized>(start_line: &[&[u8]], total: usize, headers: I, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some(dst) = out.try_claim_slice(total) {
            let mut p = 0usize;
            for s in start_line { binary_http::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
            for (n, v) in headers {
                binary_http::copy_short_inline(&mut dst[p..p + n.len()], n); p += n.len();
                dst[p] = b':'; dst[p + 1] = b' '; p += 2;
                binary_http::copy_short_inline(&mut dst[p..p + v.len()], v); p += v.len();
                dst[p] = b'\r'; dst[p + 1] = b'\n'; p += 2;
            }
            dst[p] = b'\r'; dst[p + 1] = b'\n';
            Ok(())
        } else {
            write_http1_head_fallback(start_line, headers, out)
        }
    }
    /// Validates and encodes an outbound HTTP/1.1 request head into `out` in a single allocation-free claim.
    ///
    /// Enforces RFC 9112 CRLF/token/target/framing rules and [`SecureConfig`] limits, returning bytes written.
    pub fn encode_http1_request_head<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        validate_method_slice(method, cfg)?;
        let mut fr = FramingState::new(cfg);
        let (hdr_bytes, host_val) = validate_outbound_headers(headers, &mut fr, cfg, true)?;
        let (cl, te) = fr.finish_framing(1, None)?;
        m!(ok host_val.is_some(), Http1EncodeError::Security(SecureError::MissingHost));
        if (cl.is_some() || te) && method == b"CONNECT" { return Err(Http1EncodeError::Security(SecureError::UnexpectedBody)); }
        m!(ok !target.is_empty(), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
        m!(ok target.len() <= cfg.max_target, Http1EncodeError::Security(SecureError::TargetTooLarge));
        if target[0] == b'/' {
            m!(ok method != b"CONNECT" && (target.len() == 1 || (target[1] != b'/' && pchar_in_buf(target, 0, target.len(), cfg.allow_browser_target))), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
        } else {
            let hv = host_val.unwrap();
            validate_target_non_origin(hv, method, target, Some(Span { off: 0, len: hv.len() as u32 }), cfg.allow_browser_target)?;
        }
        let total = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        m!(ok total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[method, b" ", target, b" HTTP/1.1\r\n"], total, headers.iter().copied(), out)?;
        Ok(total)
    }
    /// Validates and encodes an outbound HTTP/1.1 response head (with canonical RFC 9110 reason phrase) into `out`.
    ///
    /// Enforces RFC 9112 CRLF/token/framing rules and [`SecureConfig`] limits, returning bytes written.
    pub fn encode_http1_response_head<S: ByteSink + ?Sized>(status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        m!(ok (100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid)));
        let mut fr = FramingState::new_response(cfg);
        let (hdr_bytes, _) = validate_outbound_headers(headers, &mut fr, cfg, false)?;
        fr.finish_framing(1, Some(status))?;
        let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix(status));
        let total = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        m!(ok total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[prefix.as_slice(), reason, b"\r\n"], total, headers.iter().copied(), out)?;
        Ok(total)
    }
}

/// Zero-copy, allocation-free RFC 9112 §3.2 request-target and RFC 3986 authority parser.
///
/// ```
/// use marbhttp_header_secure::uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm};
/// let t = parse_target_bytes(b"/items/42?sort=asc&limit=10").unwrap();
/// assert_eq!((t.form(), t.path_slice(b"/items/42?sort=asc&limit=10"), t.query_slice(b"/items/42?sort=asc&limit=10")), (TargetForm::Origin, Some(b"/items/42".as_slice()), Some(b"sort=asc&limit=10".as_slice())));
/// let a = parse_authority_bytes(b"[::1]:8443").unwrap();
/// assert_eq!((a.kind(), a.host_slice(b"[::1]:8443"), a.host_unbracketed(b"[::1]:8443"), a.port()), (HostKind::Ipv6, b"[::1]".as_slice(), b"::1".as_slice(), Some(8443)));
/// ```
pub mod uri {
    use crate::{origin_target_valid, parse_host_parts, parse_target_non_origin, pchar_in_buf, span_bytes, split_pq_unchecked, SecureError, Span};
    hs_items! {
        doc_enum! {
            /// RFC 9112 §3.2 HTTP/1.1 request-target syntax form.
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum TargetForm {
                Origin => "Origin-form request-target (e.g. `/path?query`).";
                Absolute => "Absolute-form request-target (e.g. `http://example.com:8080/path?query`).";
                Authority => "Authority-form request-target for `CONNECT` (e.g. `example.com:443`).";
                Asterisk => "Asterisk-form request-target for `OPTIONS` (`*`).";
            }
        }
        doc_enum! {
            /// Classification of an RFC 3986 authority host component.
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum HostKind {
                Ipv6 => "Bracketed IPv6 literal (e.g. `[::1]`).";
                Ipv4 => "Canonical dotted-quad IPv4 address (e.g. `127.0.0.1`).";
                RegName => "Registered domain name or percent-encoded reg-name (e.g. `example.com`).";
            }
        }
        doc_struct! {
            /// Zero-copy parsed RFC 3986 authority (`host[:port]`).
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct Authority {
                host: Span => "Span of the host component (includes `[` and `]` for [`HostKind::Ipv6`]).";
                port: Option<u16> => "Optional parsed 16-bit TCP port (`None` when absent or empty `host:`).";
                kind: HostKind => "Syntax classification of `host`.";
            }
        }
        impl Authority {
            /// Returns the host byte slice from `buf` (includes brackets for IPv6 literals).
            #[inline] pub fn host_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.host.as_slice(buf) }
            /// Returns the host byte slice with surrounding `[` and `]` stripped for [`HostKind::Ipv6`].
            #[inline] pub fn host_unbracketed<'a>(&self, buf: &'a [u8]) -> &'a [u8] { let s = self.host.as_slice(buf); if matches!(self.kind, HostKind::Ipv6) && s.len() >= 2 { &s[1..s.len() - 1] } else { s } }
            /// Returns the parsed 16-bit port number, if present.
            #[inline] pub const fn port(&self) -> Option<u16> { self.port }
            /// Returns the [`HostKind`] classification of this authority.
            #[inline] pub const fn kind(&self) -> HostKind { self.kind }
        }
        doc_struct! {
            /// Zero-copy split of a validated path and optional query string (excluding `?`).
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct PathAndQuery {
                path: Span => "Span of the path component before `?` (or the entire slice when no `?` is present).";
                query: Option<Span> => "Span of the query component after `?`, if `?` was present.";
            }
        }
        impl PathAndQuery {
            /// Returns the path byte slice from `buf`.
            #[inline] pub fn path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] { self.path.as_slice(buf) }
            /// Returns the raw query byte slice (without leading `?`) from `buf`, if present.
            #[inline] pub fn query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.query.map(|q| q.as_slice(buf)) }
            /// Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string.
            #[inline] pub fn query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> { QueryIter::new(self.query_slice(buf).unwrap_or(b"")) }
        }
        doc_struct! {
            /// Zero-copy parsed RFC 9112 §3.2 HTTP/1.1 request-target.
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct ParsedTarget {
                form: TargetForm => "Classified RFC 9112 request-target form.";
                scheme: Option<Span> => "Scheme span for [`TargetForm::Absolute`] (e.g. `http` or `https`).";
                authority: Option<Authority> => "Authority component for [`TargetForm::Absolute`] and [`TargetForm::Authority`].";
                path_and_query: Option<PathAndQuery> => "Path and optional query component for [`TargetForm::Origin`] and [`TargetForm::Absolute`].";
            }
        }
        impl ParsedTarget {
            /// Returns the classified [`TargetForm`].
            #[inline] pub const fn form(&self) -> TargetForm { self.form }
            /// Returns the scheme byte slice from `buf` for [`TargetForm::Absolute`].
            #[inline] pub fn scheme_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(buf)) }
            /// Returns the parsed [`Authority`], if present.
            #[inline] pub const fn authority(&self) -> Option<Authority> { self.authority }
            /// Returns the host byte slice from `buf`, if an authority is present.
            #[inline] pub fn host_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.authority.map(|a| a.host_slice(buf)) }
            /// Returns the parsed port number, if an authority with a port is present.
            #[inline] pub const fn port(&self) -> Option<u16> { match self.authority { Some(a) => a.port, None => None } }
            /// Returns the [`PathAndQuery`] view, if present.
            #[inline] pub const fn path_and_query(&self) -> Option<PathAndQuery> { self.path_and_query }
            /// Returns the path byte slice from `buf`, if a path component is present.
            #[inline] pub fn path_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.path_and_query.map(|pq| pq.path_slice(buf)) }
            /// Returns the raw query byte slice (without leading `?`) from `buf`, if present.
            #[inline] pub fn query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> { self.path_and_query.and_then(|pq| pq.query_slice(buf)) }
            /// Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string.
            #[inline] pub fn query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> { QueryIter::new(self.query_slice(buf).unwrap_or(b"")) }
        }
        /// Zero-allocation iterator yielding raw `(key, value)` byte slice pairs from an `&`-delimited query string.
        ///
        /// Skips empty segments caused by leading, trailing, or consecutive `&` delimiters.
        /// Pairs without `=` yield `(pair, b"")`; pairs starting with `=` yield `(b"", value)`.
        #[derive(Clone, Debug)] pub struct QueryIter<'a> { rest: &'a [u8] }
        impl<'a> QueryIter<'a> {
            /// Creates a [`QueryIter`] over a raw query byte slice (without leading `?`).
            #[inline] pub const fn new(query: &'a [u8]) -> Self { Self { rest: query } }
        }
        impl<'a> Iterator for QueryIter<'a> {
            type Item = (&'a [u8], &'a [u8]);
            #[inline] fn next(&mut self) -> Option<Self::Item> {
                while !self.rest.is_empty() {
                    let (seg, next) = match self.rest.iter().position(|&b| b == b'&') { Some(i) => (&self.rest[..i], &self.rest[i + 1..]), None => (self.rest, b"".as_slice()) };
                    self.rest = next;
                    if !seg.is_empty() { return Some(match seg.iter().position(|&b| b == b'=') { Some(eq) => (&seg[..eq], &seg[eq + 1..]), None => (seg, b"".as_slice()) }); }
                }
                None
            }
        }
        impl core::iter::FusedIterator for QueryIter<'_> {}
        /// Parses and validates an RFC 3986 authority (`Host` header or URI authority) at `span` in `buf`.
        #[inline] pub fn parse_authority(buf: &[u8], span: Span) -> Result<Authority, SecureError> {
            let (host_len, port, kind) = parse_host_parts(span_bytes(buf, span)?).ok_or(SecureError::MalformedHost)?;
            Ok(Authority { host: Span { off: span.off, len: host_len as u32 }, port, kind })
        }
        /// Convenience wrapper around [`parse_authority`] for a standalone byte slice (`off = 0`).
        #[inline] pub fn parse_authority_bytes(bytes: &[u8]) -> Result<Authority, SecureError> { parse_authority(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedHost)? }) }
        /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
            let ps = span_bytes(buf, span)?;
            if ps.is_empty() { return Err(SecureError::MalformedRequestTarget); }
            if ps[0] == b'/' {
                if !origin_target_valid(buf, span.off as usize, ps.len(), allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
                return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(split_pq_unchecked(ps, span.off)) });
            }
            parse_target_non_origin(ps, span.off, allow_browser_target).map(|(t, _, _)| t)
        }
        /// Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules.
        #[inline] pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> { parse_target_with_browser(buf, span, false) }
        /// Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`).
        #[inline] pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> { parse_target(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedRequestTarget)? }) }
        /// Validates and splits a path-and-query span in `buf` into [`PathAndQuery`].
        #[inline] pub fn parse_path_and_query(buf: &[u8], span: Span) -> Result<PathAndQuery, SecureError> {
            let ps = span_bytes(buf, span)?;
            if ps.is_empty() || !pchar_in_buf(buf, span.off as usize, ps.len(), false) { return Err(SecureError::MalformedRequestTarget); }
            Ok(split_pq_unchecked(ps, span.off))
        }
    }
}

macro_rules! define_known_headers {
    ($($v:ident => $name:literal),* $(,)?) => {
        /// Standard RFC 9110 HTTP request and response header names for O(1) indexed lookup via [`HeaderIndex`].
        #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum KnownHeader { $(#[doc = concat!("The `", $name, "` header.")] $v,)* }
        impl KnownHeader {
            /// Total number of [`KnownHeader`] variants (`64`).
            pub const COUNT: usize = [$(Self::$v,)*].len();
            /// All [`KnownHeader`] variants in discriminant order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$v,)*];
            const NAMES: [&'static str; Self::COUNT] = [$($name,)*];
            /// Returns the canonical lowercase HTTP header name as a `&'static str`.
            #[inline(always)] pub const fn as_str(self) -> &'static str { Self::NAMES[self as usize] }
            /// Returns the canonical lowercase HTTP header name as a byte slice.
            #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { self.as_str().as_bytes() }
            /// Returns the compact `0..64` table index for this header.
            #[inline(always)] pub const fn index(self) -> usize { self as usize }
        }
        impl core::fmt::Display for KnownHeader { #[inline] fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(self.as_str()) } }
        impl AsRef<str> for KnownHeader { #[inline(always)] fn as_ref(&self) -> &str { self.as_str() } }
        impl AsRef<[u8]> for KnownHeader { #[inline(always)] fn as_ref(&self) -> &[u8] { self.as_bytes() } }
    };
}
define_known_headers! {
    Host => "host", Connection => "connection", ContentLength => "content-length", TransferEncoding => "transfer-encoding",
    Upgrade => "upgrade", Expect => "expect", Http2Settings => "http2-settings", Accept => "accept",
    AcceptCharset => "accept-charset", AcceptEncoding => "accept-encoding", AcceptLanguage => "accept-language", AcceptRanges => "accept-ranges",
    AccessControlAllowCredentials => "access-control-allow-credentials", AccessControlAllowHeaders => "access-control-allow-headers",
    AccessControlAllowMethods => "access-control-allow-methods", AccessControlAllowOrigin => "access-control-allow-origin",
    AccessControlExposeHeaders => "access-control-expose-headers", AccessControlMaxAge => "access-control-max-age",
    AccessControlRequestHeaders => "access-control-request-headers", AccessControlRequestMethod => "access-control-request-method",
    Age => "age", Allow => "allow", AltSvc => "alt-svc", Authorization => "authorization",
    CacheControl => "cache-control", ContentDisposition => "content-disposition", ContentEncoding => "content-encoding",
    ContentLanguage => "content-language", ContentLocation => "content-location", ContentRange => "content-range",
    ContentType => "content-type", Cookie => "cookie", Date => "date", ETag => "etag", Expires => "expires",
    Forwarded => "forwarded", From => "from", IfMatch => "if-match", IfModifiedSince => "if-modified-since",
    IfNoneMatch => "if-none-match", IfRange => "if-range", IfUnmodifiedSince => "if-unmodified-since",
    LastModified => "last-modified", Link => "link", Location => "location", MaxForwards => "max-forwards",
    Origin => "origin", Pragma => "pragma", ProxyAuthenticate => "proxy-authenticate", ProxyAuthorization => "proxy-authorization",
    Range => "range", Referer => "referer", RetryAfter => "retry-after", Server => "server", SetCookie => "set-cookie",
    StrictTransportSecurity => "strict-transport-security", Te => "te", Trailer => "trailer", UserAgent => "user-agent",
    Vary => "vary", Via => "via", WwwAuthenticate => "www-authenticate", XForwardedFor => "x-forwarded-for", XForwardedProto => "x-forwarded-proto",
}

hs_items! {
    /// Classifies an HTTP header name into a [`KnownHeader`] in O(1) time (ASCII case-insensitive).
    ///
    /// Uses length-bucketed constant-time candidate selection followed by exact ASCII case-insensitive
    /// verification so non-matching names of the same length never produce false positives.
    #[inline] pub fn classify_known_header(name: &[u8]) -> Option<KnownHeader> {
        use KnownHeader::*;
        let cand = match name.len() {
            2 => Te,
            3 => match name[0] | 0x20 { b'a' => Age, b'v' => Via, _ => return None },
            4 => return match m!(le u32, name, 0) | 0x2020_2020 {
                x if x == u32::from_le_bytes(*b"host") => Some(Host), x if x == u32::from_le_bytes(*b"date") => Some(Date),
                x if x == u32::from_le_bytes(*b"etag") => Some(ETag), x if x == u32::from_le_bytes(*b"from") => Some(From),
                x if x == u32::from_le_bytes(*b"link") => Some(Link), x if x == u32::from_le_bytes(*b"vary") => Some(Vary),
                _ => None,
            },
            5 => match name[0] | 0x20 { b'a' => Allow, b'r' => Range, _ => return None },
            6 => match name[0] | 0x20 { b'a' => Accept, b'c' => Cookie, b'e' => Expect, b'o' => Origin, b'p' => Pragma, b's' => Server, _ => return None },
            7 => match name[0] | 0x20 { b'a' => AltSvc, b'e' => Expires, b'r' => Referer, b't' => Trailer, b'u' => Upgrade, _ => return None },
            8 => match name[3] | 0x20 { b'a' => Location, b'm' => IfMatch, b'r' => IfRange, _ => return None },
            9 => Forwarded,
            10 => match name[0] | 0x20 { b'c' => Connection, b's' => SetCookie, b'u' => UserAgent, _ => return None },
            11 => RetryAfter,
            12 => match name[0] | 0x20 { b'c' => ContentType, b'm' => MaxForwards, _ => return None },
            13 => match (name[0] | 0x20, name[1] | 0x20) { (b'a', b'c') => AcceptRanges, (b'a', b'u') => Authorization, (b'c', b'a') => CacheControl, (b'c', b'o') => ContentRange, (b'i', b'f') => IfNoneMatch, (b'l', b'a') => LastModified, _ => return None },
            14 => match name[0] | 0x20 { b'a' => AcceptCharset, b'c' => ContentLength, b'h' => Http2Settings, _ => return None },
            15 => match name[7] | 0x20 { b'e' => AcceptEncoding, b'l' => AcceptLanguage, b'r' => XForwardedFor, _ => return None },
            16 => match (name[0] | 0x20, name[8] | 0x20, name[9] | 0x20) { (b'c', b'e', b'n') => ContentEncoding, (b'c', b'l', b'a') => ContentLanguage, (b'c', b'l', b'o') => ContentLocation, (b'w', b'e', b'n') => WwwAuthenticate, _ => return None },
            17 => match name[0] | 0x20 { b'i' => IfModifiedSince, b't' => TransferEncoding, b'x' => XForwardedProto, _ => return None },
            18 => ProxyAuthenticate,
            19 => match name[0] | 0x20 { b'c' => ContentDisposition, b'i' => IfUnmodifiedSince, b'p' => ProxyAuthorization, _ => return None },
            22 => AccessControlMaxAge, 25 => StrictTransportSecurity, 27 => AccessControlAllowOrigin,
            28 => match name[21] | 0x20 { b'h' => AccessControlAllowHeaders, b'm' => AccessControlAllowMethods, _ => return None },
            29 => match name[15] | 0x20 { b'e' => AccessControlExposeHeaders, b'r' => AccessControlRequestMethod, _ => return None },
            30 => AccessControlRequestHeaders, 32 => AccessControlAllowCredentials,
            _ => return None,
        };
        name.eq_ignore_ascii_case(cand.as_bytes()).then_some(cand)
    }
    const INDEX_EMPTY: u8 = 0xFF;
    const INDEX_OVERFLOW: u8 = 0xFE;
    /// Stack-allocated, `Copy`, allocation-free O(1) index for standard [`KnownHeader`] values (72 bytes).
    ///
    /// Stores the first slot index (`0..=253`, `0xFE` when first occurrence is at slot `>= 254`, or
    /// `0xFF` when absent) for each of the 64 [`KnownHeader`] variants, plus a 64-bit duplicate mask.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct HeaderIndex { slots: [u8; KnownHeader::COUNT], multi: u64 }
    impl Default for HeaderIndex { #[inline] fn default() -> Self { Self::empty() } }
    impl HeaderIndex {
        /// Creates an empty [`HeaderIndex`] with no headers recorded.
        #[inline] pub const fn empty() -> Self { Self { slots: [INDEX_EMPTY; KnownHeader::COUNT], multi: 0 } }
        /// Records a [`KnownHeader`] occurrence at slot `slot_idx`.
        #[doc(hidden)] #[inline(always)] pub fn record_slot(&mut self, header: KnownHeader, slot_idx: usize) {
            let k = header.index();
            if self.slots[k] == INDEX_EMPTY { self.slots[k] = if slot_idx < INDEX_OVERFLOW as usize { slot_idx as u8 } else { INDEX_OVERFLOW }; } else { self.multi |= 1u64 << k; }
        }
        /// Builds a [`HeaderIndex`] in a single O(N) pass over parsed [`Header`] spans referencing `buf`.
        #[inline] pub fn from_headers(buf: &[u8], headers: &[Header]) -> Self {
            let mut idx = Self::empty();
            for (i, h) in headers.iter().enumerate() {
                if let Some(name) = h.name.get(buf).filter(|_| h.value.get(buf).is_some()) {
                    if let Some(kh) = classify_known_header(name) { idx.record_slot(kh, i); }
                }
            }
            idx
        }
        /// Returns `true` in O(1) if `header` was observed at least once.
        #[inline(always)] pub const fn contains(&self, header: KnownHeader) -> bool { self.slots[header as usize] != INDEX_EMPTY }
        /// Returns `true` in O(1) if `header` was observed two or more times.
        #[inline(always)] pub const fn has_multiple(&self, header: KnownHeader) -> bool { (self.multi & (1u64 << (header as u8))) != 0 }
        /// Returns the first value [`Span`] for `header` in O(1) (or scanning from slot 254 on overflow).
        #[inline] pub fn get_span(&self, header: KnownHeader, buf: &[u8], headers: &[Header]) -> Option<Span> {
            let slot = self.slots[header.index()];
            if slot == INDEX_EMPTY { return None; }
            if slot < INDEX_OVERFLOW { let h = headers.get(slot as usize)?; return h.value.get(buf).map(|_| h.value); }
            let target = header.as_bytes();
            headers.get(INDEX_OVERFLOW as usize..)?.iter().find_map(|h| (h.name.len as usize == target.len() && h.name.get(buf).is_some_and(|n| n.eq_ignore_ascii_case(target)) && h.value.get(buf).is_some()).then_some(h.value))
        }
        /// Returns the first value byte slice for `header` in O(1) (or scanning from slot 254 on overflow).
        #[inline] pub fn get<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &[Header]) -> Option<&'a [u8]> { self.get_span(header, buf, headers).and_then(|s| s.get(buf)) }
        /// Returns a zero-allocation iterator over all value byte slices matching `header`.
        ///
        /// Absent headers terminate in O(1); single-occurrence headers at slot `< 254` yield in O(1)
        /// without scanning; duplicate headers start scanning directly from the first known slot.
        #[inline] pub fn get_all<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &'a [Header]) -> IndexedHeaderValuesIter<'a> {
            let (slot, target) = (self.slots[header.index()], header.as_bytes());
            let (pos, scan_rest, first_direct) = if slot == INDEX_EMPTY { (headers.len(), false, false) }
                else if slot < INDEX_OVERFLOW { (slot as usize, self.has_multiple(header), true) }
                else { ((INDEX_OVERFLOW as usize).min(headers.len()), true, false) };
            IndexedHeaderValuesIter { buf, headers, pos, target, scan_rest, first_direct }
        }
    }
    /// Zero-allocation iterator yielding all header value slices matching a [`KnownHeader`] via [`HeaderIndex`].
    #[derive(Clone, Debug)] pub struct IndexedHeaderValuesIter<'a> { buf: &'a [u8], headers: &'a [Header], pos: usize, target: &'static [u8], scan_rest: bool, first_direct: bool }
    impl<'a> Iterator for IndexedHeaderValuesIter<'a> {
        type Item = &'a [u8];
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            if self.first_direct {
                self.first_direct = false;
                let val = self.headers.get(self.pos).and_then(|h| h.value.get(self.buf));
                self.pos = if self.scan_rest { self.pos + 1 } else { self.headers.len() };
                if val.is_some() { return val; }
            }
            while self.pos < self.headers.len() {
                let h = &self.headers[self.pos];
                self.pos += 1;
                if h.name.len as usize == self.target.len() && h.name.get(self.buf).is_some_and(|n| n.eq_ignore_ascii_case(self.target)) {
                    if let Some(v) = h.value.get(self.buf) { return Some(v); }
                }
            }
            None
        }
    }
    impl core::iter::FusedIterator for IndexedHeaderValuesIter<'_> {}
}
