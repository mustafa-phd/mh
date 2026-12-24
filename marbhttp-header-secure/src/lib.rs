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
mod codec;
#[doc(hidden)]
pub mod huffman;
mod known_header;
pub mod uri;

pub use binary_http::{ExtensiblePriority, RequestMethod};
pub use codec::prefixed_int;
pub use known_header::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};

#[doc(hidden)]
#[macro_export]
macro_rules! compact_items { ($($i:item)*) => { $($i)* }; }
#[doc(hidden)]
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($f:ident: $t:ty => $d:literal;)* }) => { $(#[$m])* pub struct $name { $(#[doc = $d] pub $f: $t,)* } };
    ($(#[$meta:meta])* pub struct $name:ident { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => { $(#[$meta])* pub struct $name { $(#[doc = $fdoc] $fvis $f: $ft,)* } };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => { $(#[$m])* pub enum $name { $(#[doc = $d] $v $(($($t),*))?,)* } };
    ($(#[$meta:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)* }) => {
        $(#[$meta])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)* }
    };
}

compact_items! {
    #[doc(hidden)] #[macro_export] macro_rules! pub_consts { ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => { $(#[doc = $doc] pub const $name: $ty = $val;)* }; }
    #[doc(hidden)] #[macro_export] macro_rules! impl_default {
        ($ty:ty => $expr:expr) => { impl Default for $ty { #[inline] fn default() -> Self { $expr } } };
        ($($ty:ty => $expr:expr;)+) => { $(impl Default for $ty { #[inline] fn default() -> Self { $expr } })+ };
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
        #[inline(always)] fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { let end = self.pos.checked_add(bytes.len()).filter(|&e| e <= self.buf.len()).ok_or(SinkOverflow)?; codec::copy_short_inline(&mut self.buf[self.pos..end], bytes); self.pos = end; Ok(()) }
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
            !matches!(status, Some(101)) && self.connection.persists(version) && (self.content_length.is_some() || self.is_chunked || matches!(status, Some(c) if no_body_status(c)))
        }
        /// Determines HTTP/1.x response body framing from status code and originating [`RequestMethod`].
        #[inline] pub const fn response_framing(&self, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
            response_framing_impl(self.content_length, self.is_chunked, status, method)
        }
        /// Returns `true` when the response connection should persist for HTTP minor `version`, `status`, and originating [`RequestMethod`].
        #[inline] pub const fn should_keep_alive_response_for_method(&self, version: u8, status: Option<u16>, method: RequestMethod) -> bool {
            !matches!(status, Some(101)) && !is_connect_2xx(status, method) && self.connection.persists(version) && !matches!(self.response_framing(status, method), ResponseFraming::CloseDelimited)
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
            self.code != 101 && !is_connect_2xx(Some(self.code), method) && self.connection.persists(self.version) && !matches!(self.response_framing(method), ResponseFraming::CloseDelimited)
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
}

compact_items! {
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
    #[inline(always)] const fn no_body_status(c: u16) -> bool { c < 200 || c == 204 || c == 304 }
    #[inline(always)] pub(crate) const fn is_connect_2xx(status: Option<u16>, method: RequestMethod) -> bool {
        matches!(method, RequestMethod::Connect) && matches!(status, Some(c) if c >= 200 && c < 300)
    }
    #[inline(always)] pub(crate) const fn is_no_body_response(status: Option<u16>, method: RequestMethod) -> bool {
        matches!(method, RequestMethod::Head) || is_connect_2xx(status, method) || matches!(status, Some(c) if no_body_status(c))
    }
    #[inline] const fn response_framing_impl(content_length: Option<u64>, is_chunked: bool, status: Option<u16>, method: RequestMethod) -> ResponseFraming {
        if is_no_body_response(status, method) { ResponseFraming::NoBody }
        else if is_chunked { ResponseFraming::Chunked }
        else if let Some(cl) = content_length { ResponseFraming::ContentLength(cl) }
        else { ResponseFraming::CloseDelimited }
    }
}

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    crate::compact_items! {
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
    }
}

compact_items! {
    /// The RFC 9110 tchar table, used for header-name validation.
    pub const TE_TOKEN_CHARS: [bool; 256] = m!(tbl bool, false, |b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
    /// Shared RFC 9110 tchar lookup table alias for sibling crates.
    #[doc(hidden)] pub const TOKEN_MAP: [bool; 256] = TE_TOKEN_CHARS;
    /// Shared ASCII hexadecimal nibble lookup table (`0..=15`, or `0xFF` for non-hex bytes).
    #[doc(hidden)] pub const HEX_LUT: [u8; 256] = m!(tbl u8, 0xFF, |b| match b { b'0'..=b'9' => b - b'0', b'a'..=b'f' => b - b'a' + 10, b'A'..=b'F' => b - b'A' + 10, _ => 0xFF });
    pub(crate) const PCHAR_LUT: [u8; 256] = m!(tbl u8, 0, |b| match b {
        b'%' => 3,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
        _ => 0,
    });
    const LEN_MASK: [[u8; 16]; 17] = { let (mut t, mut l) = ([[0u8; 16]; 17], 0); while l <= 16 { let mut i = 0; while i < l { (t[l][i], i) = (0xff, i + 1); } l += 1; } t };
    const SEC_FIRST_BYTE: [u8; 18] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't'];
    #[inline(always)] pub(crate) const fn is_ctl_byte(b: u8) -> bool { (b < 0x20 && b != b'\t') || b == 0x7f }
    #[inline(always)] pub(crate) const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 { const B: u64 = 0x0101_0101_0101_0101; !((w | 0x8080_8080_8080_8080).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B) }
    #[inline(always)] pub(crate) const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 { const B: u32 = 0x0101_0101; !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B) }
    #[inline(always)] const fn swar_bad_alnum8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_alnum4(w: u32) -> u32 { let z = w ^ 0x2d2d_2d2d; (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'0', b'9') & !(z.wrapping_sub(0x0101_0101) & !z & 0x8080_8080))) & 0x8080_8080 }
    #[inline(always)] fn bad_alnum(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i] ^ b'-')) }
    pub(crate) const OBSCURED_SECURITY_HEADERS: [&[u8]; 9] = [
        b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade", b"keep-alive", b"proxy-connection", b"te",
    ];
    #[inline(always)] pub(crate) const fn swar_bad_vchar8(w: u64) -> u64 { (w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_vchar4(w: u32) -> u32 { (w | w.wrapping_sub(0x2020_2020) | w.wrapping_add(0x0101_0101)) & 0x8080_8080 }
    #[inline(always)] fn bad_val_byte(b: u8) -> u8 { 0x20u8.saturating_sub(b).min(b ^ 0x09) | 1u8.saturating_sub(b ^ 0x7f) }
    #[inline(always)] fn bad_val(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => bad_val_byte(c[i])) }
    #[inline(always)] fn bad_val_fast(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => c[i].wrapping_sub(0x20).saturating_sub(0x5e)) }
    #[inline(always)] pub(crate) fn scan_ge16_pos(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> usize {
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
    #[cold] #[inline(never)] fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> { ensure!(n.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), SecureError::MalformedHeaderName); Ok(n.contains(&b'_')) }
    #[inline(always)] fn name_has_no_us_fast(b: &[u8], no: usize, nl: usize) -> bool {
        if nl == 0 || nl > 32 { return false; }
        if nl <= 8 { no + 8 <= b.len() && _swar::word_has_mask(m!(le u64, b, no) & (u64::MAX >> (64 - 8 * nl)), b'_') == 0 }
        else if nl <= 16 { (_swar::word_has_mask(m!(le u64, b, no), b'_') | _swar::word_has_mask(m!(le u64, b, no + nl - 8), b'_')) == 0 }
        else { (_swar::word_has_mask(m!(le u64, b, no), b'_') | _swar::word_has_mask(m!(le u64, b, no + 8), b'_') | _swar::word_has_mask(m!(le u64, b, no + nl - 16), b'_') | _swar::word_has_mask(m!(le u64, b, no + nl - 8), b'_')) == 0 }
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
    #[inline(always)] pub(crate) fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> { s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid)) }
    #[inline(always)] pub(crate) fn parse_cl_le19(v: &[u8]) -> Option<u64> { v.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then_some(n * 10 + d as u64) }) }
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
    /// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986.
    #[inline] pub fn host_valid(value: &[u8]) -> bool { uri::host_valid_impl(value) }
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
    #[inline(always)] pub(crate) fn is_obscured_security_name(name: &[u8], targets: &[&[u8]]) -> bool {
        targets.iter().any(|&t| (normalized_eq_security(name, t) || stripped_eq_security(name, t)) && !name.eq_ignore_ascii_case(t))
    }
    /// Returns `true` when every byte in `value` is printable ASCII (`0x20..=0x7E`).
    #[inline(always)] pub(crate) fn is_all_vchar_sp(value: &[u8]) -> bool {
        let l = value.len();
        if l >= 32 {
            let main_len = l & !31;
            let main_bad = value[..main_len].iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e));
            let mut acc = bad_val_fast(m!(c16 value, l - 16));
            if l - main_len > 16 { acc = m!(or16 acc, bad_val_fast(m!(c16 value, main_len))); }
            main_bad == 0 && !m!(nz acc)
        } else if l >= 16 {
            !m!(nz m!(or16 bad_val_fast(m!(c16 value, 0)), bad_val_fast(m!(c16 value, l - 16))))
        } else if l >= 8 {
            (swar_bad_vchar8(u64::from_ne_bytes(value[..8].try_into().unwrap())) | swar_bad_vchar8(u64::from_ne_bytes(value[l - 8..].try_into().unwrap()))) == 0
        } else if l >= 4 {
            (swar_bad_vchar4(u32::from_ne_bytes(value[..4].try_into().unwrap())) | swar_bad_vchar4(u32::from_ne_bytes(value[l - 4..].try_into().unwrap()))) == 0
        } else {
            value.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0
        }
    }
    #[cold] #[inline(never)] fn value_control_free_slow(value: &[u8]) -> bool { value.iter().all(|&b| !is_ctl_byte(b)) }
    /// True when `value` contains no control bytes except TAB and no `0x7F`.
    #[inline] pub fn value_control_free(value: &[u8]) -> bool { is_all_vchar_sp(value) || value_control_free_slow(value) }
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
}

m!(bits FS_RESP=0, FS_NO_US=1, FS_TE_LIST=2, FS_BR=3, FS_CRLF=4, FS_CL=5, FS_TE=6, FS_HOST=7, FS_CHUNK=8, FS_H2=9, FS_H2C=10, FS_UPG=11, FS_HOST_U=12, FS_KA=13, FS_CLOSE=14, FS_CUPG=15, FS_EXPECT_100=16, FS_BAD_CRLF=17);

compact_items! {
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
}
impl FramingState {
    compact_items! {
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
            if !self.try_fast_span(buf, val, ver, k) { self.header_slow(buf, name, val, ver); }
            true
        }
        /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
        #[inline(always)] pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.flags |= u32::from(!crlf) * FS_BAD_CRLF;
            if self.error.is_some() { return; }
            if name.len.wrapping_sub(1) >= self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            if nl <= 17 && SEC_FIRST_BYTE[nl] != 0 && _swar::maybe_security_header_first(nl, buf[no]) && self.header_sec_fast(buf, name, value, ver) { return; }
            if !name_has_no_us_fast(buf, no, nl) { self.header_slow(buf, name, value, ver); }
        }
        #[inline(always)] fn header_no_us_sec_inline(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = self.fail::<()>(buf, SecureError::Parse(ParseError::Invalid)).err(); return; }
            let k = classify_name_kind(&buf[no..no + nl]);
            if k != NameKind::Other && !self.try_fast_span(buf, val, ver, k) { self.header_slow(buf, name, val, ver); }
        }
        #[inline(never)] fn header_no_us_sec(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) { self.header_no_us_sec_inline(buf, name, val, ver); }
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
                        if (self.flags & (FS_RESP | FS_HOST)) == 0 { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, h.value); return; }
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
            ensure!(ver <= 1, Parse(ParseError::Invalid));
            if let Some(e) = self.error { return Err(e); }
            let (cl, te) = (has(FS_CL), has(FS_TE));
            ensure!(!(cl && te), ContentLengthAndTransferEncoding);
            ensure!((f & (FS_TE | FS_CHUNK)) != FS_TE, MalformedTransferEncoding);
            if has(FS_RESP) { ensure!(!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody); }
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
            ensure!(!(us && ((self.flags & FS_NO_US) != 0 || is_obscured_security_name(nb, &OBSCURED_SECURITY_HEADERS[..6]))), UnderscoreInHeaderName);
            match kind {
                Host if (self.flags & FS_RESP) == 0 => { ensure!((self.flags & FS_HOST) == 0, DuplicateHost); self.flags |= FS_HOST; ensure!(host_valid(vb), MalformedHost); self.host_span = vs; }
                Expect if (self.flags & FS_RESP) == 0 => { if vb.eq_ignore_ascii_case(b"100-continue") { self.flags |= FS_EXPECT_100; } }
                Connection => for p in vb.split(|&c| c == b',') {
                    let t = trim_slice_slow(p, 0).0;
                    ensure!(!(t.eq_ignore_ascii_case(b"host") || t.eq_ignore_ascii_case(b"content-length") || t.eq_ignore_ascii_case(b"transfer-encoding")), ConnectionListsFramingHeader);
                    self.flags |= match_conn_fast(t);
                },
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.split(|&b| b == b',').any(|p| trim_slice_slow(p, 0).0.eq_ignore_ascii_case(b"h2c")) { self.flags |= FS_H2C; }
                }
                Http2Settings => self.flags |= FS_H2,
                ContentLength => { ensure!((self.flags & FS_CL) == 0, DuplicateContentLength); self.flags |= FS_CL; let cl = parse_content_length(vb).ok_or(MalformedContentLength)?; ensure!(cl <= self.max_cl, ContentLengthTooLarge); self.cl_value = cl; }
                TransferEncoding => if (self.flags & FS_TE_LIST) == 0 {
                    ensure!((self.flags & FS_TE) == 0, DuplicateTransferEncoding);
                    self.flags |= FS_TE;
                    ensure!(ver != 0 && vb.eq_ignore_ascii_case(b"chunked"), MalformedTransferEncoding);
                    self.flags |= FS_CHUNK;
                } else {
                    self.flags |= FS_TE;
                    ensure!(ver != 0 && (self.flags & FS_CHUNK) == 0, MalformedTransferEncoding);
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
            ensure!(ver <= 1, Parse(ParseError::Invalid));
            ensure!((f & (FS_CRLF | FS_BAD_CRLF)) != (FS_CRLF | FS_BAD_CRLF), BareLineEnding);
            if let Some(e) = self.error { return Err(e); }
            if has(FS_HOST_U) { ensure!(host_valid(span_bytes(buf, self.host_span)?), MalformedHost); }
            let (cl, te, host, req) = (has(FS_CL), has(FS_TE), has(FS_HOST), !has(FS_RESP));
            if te {
                ensure!(!cl, ContentLengthAndTransferEncoding);
                ensure!(has(FS_CHUNK), MalformedTransferEncoding);
            }
            let host_opt = host.then_some(self.host_span);
            if req {
                ensure!(ver != 1 || host, MissingHost);
                let m = match method {
                    Some(ms) => {
                        let m = span_bytes(buf, ms)?;
                        if (cl | te) && m == b"CONNECT" { return Err(UnexpectedBody); }
                        m
                    }
                    None => b"",
                };
                if let Some(p) = path { uri::validate_target(buf, m, p, host_opt, self.max_target as usize, has(FS_BR))?; }
            } else { ensure!(!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody); }
            Ok(SecureMetadata { content_length: cl.then_some(self.cl_value), is_chunked: has(FS_CHUNK), host: host_opt, upgrade: has(FS_UPG).then_some(self.upgrade_span), h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C), connection: ConnectionSignals(((f >> 13) & 0x7) as u8), expect_100_continue: has(FS_EXPECT_100) })
        }
    }
}

compact_items! {
    #[cold] fn check_eol_slow(buf: &[u8], mut j: usize, blank: bool) -> Result<(), SecureError> {
        while matches!(buf.get(j), Some(b' ' | b'\t')) { j += 1; }
        if buf.get(j..j + 2) == Some(b"\r\n") {
            let a = j + 2;
            ensure!(!(blank && (buf.get(a) == Some(&b'\n') || (buf.get(a) == Some(&b'\r') && buf.get(a + 1) != Some(&b'\n')))), SecureError::BareLineEnding);
            return Ok(());
        }
        ensure!(blank || !matches!(buf.get(j), Some(b'\n' | b'\r')), SecureError::BareLineEnding);
        Ok(())
    }
    #[cold] #[inline(never)] fn check_eols_slow(buf: &[u8], hs: &[Header], check_last_blank: bool) -> Result<(), SecureError> {
        for h in hs { check_eol_slow(buf, h.value.off as usize + h.value.len as usize, false)?; }
        if let Some(last) = check_last_blank.then(|| hs.last()).flatten() { check_eol_slow(buf, last.value.off as usize + last.value.len as usize, true)?; }
        Ok(())
    }
    #[inline(always)] fn finish_trailing_crlf(buf: &[u8], hs: &[Header], mut crlf_bad: bool, fr: &mut FramingState) -> Result<(), SecureError> {
        if let Some(last) = hs.last() {
            let j = last.value.off as usize + last.value.len as usize;
            crlf_bad |= j + 4 > buf.len() || m!(le u32, buf, j) != u32::from_le_bytes(*b"\r\n\r\n");
        }
        if crlf_bad { if let Err(e) = check_eols_slow(buf, hs, true) { return fr.fail(buf, e); } }
        Ok(())
    }
    #[cold] #[inline(never)] fn check_head_crlf(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
        use SecureError::*;
        let lead = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
        if let Some(ms) = method { let mo = ms.off as usize; ensure!(mo <= buf.len(), Parse(ParseError::Invalid)); ensure!(mo == 0 || lead(&buf[..mo]), BareLineEnding); }
        if let Some(first) = hs.first() {
            let no = first.name.off as usize;
            ensure!(no <= buf.len(), Parse(ParseError::Invalid));
            let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
            ensure!(!bare && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead(&buf[..no])), BareLineEnding);
        } else {
            let st = match path { Some(p) => (p.off as usize).checked_add(p.len as usize).filter(|&e| e <= buf.len()).ok_or(Parse(ParseError::Invalid))?, None => 0 };
            if let Some(d) = buf[st..].iter().position(|&b| b == b'\r' || b == b'\n') { ensure!(buf.get(st + d..st + d + 2) == Some(b"\r\n"), BareLineEnding); return check_eol_slow(buf, st + d, true); }
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn known_method_other(m: &[u8]) -> bool { matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT") }
    #[cold] #[inline(never)] fn validate_any_method(m: &[u8]) -> Result<(), SecureError> { ensure!(!m.is_empty() && tchar_name_valid(m), SecureError::MalformedMethod); Ok(()) }
    #[inline(always)] fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
        if config.allow_any_method { return validate_any_method(m); }
        let ok = match m.len() { 3 => m == b"GET" || m == b"PUT", 4 => { let w = m!(le u32, m, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => known_method_other(m) };
        ensure!(ok, SecureError::UnknownMethod);
        Ok(())
    }
    /// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
    #[inline(always)] pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> { validate_method_slice(span_bytes(buf, method)?, config) }
    #[cold] #[inline(never)] fn check_eols_and_header_sec<const SLOW: bool>(buf: &[u8], hs: &[Header], crlf_checked: usize, idx: usize, crlf_bad: u16, fr: &mut FramingState, ver: u8) -> Result<(u16, usize), SecureError> {
        let (mut cb, mut cc) = (crlf_bad, crlf_checked);
        if cb != 0 {
            if let Err(ce) = check_eols_slow(buf, &hs[cc..=idx], false) { return fr.fail(buf, ce); }
            (cb, cc) = (0, idx + 1);
        }
        let h = hs[idx];
        if SLOW { fr.header_slow(buf, h.name, h.value, ver); } else { fr.header_no_us_sec(buf, h.name, h.value, ver); }
        if let Some(e) = fr.error { return Err(e); }
        Ok((cb, cc))
    }
    #[cold] #[inline(never)] fn scan_trusted_header_slow<const RESP: bool, const CRLF: bool>(buf: &[u8], hs: &[Header], idx: usize, crlf_bad: u16, crlf_checked: usize, fr: &mut FramingState, ver: u8) -> Result<(u16, usize), SecureError> {
        let (h, blen, mn, mv) = (hs[idx], buf.len() as u64, fr.max_name as usize, fr.max_value as usize);
        let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        let (ne, ve) = (no as u64 + nl as u64, vo as u64 + vl as u64);
        let mut cb = crlf_bad;
        macro_rules! fail_eol { ($e:expr) => {{ if CRLF && cb != 0 { if let Err(ce) = check_eols_slow(buf, &hs[crlf_checked..idx], false) { return fr.fail(buf, ce); } } return fr.fail(buf, $e); }}; }
        if (ne > blen) | (ve > blen) { fail_eol!(SecureError::Parse(ParseError::Invalid)); }
        if (nl > mn) | (vl > mv) { fail_eol!(SecureError::TooLarge); }
        if nl == 0 { fail_eol!(SecureError::MalformedHeaderName); }
        if CRLF { cb |= u16::from(ve + 2 > blen || m!(le u16, buf, ve as usize) != u16::from_le_bytes(*b"\r\n")); }
        if name_has_no_us_fast(buf, no, nl) {
            if _swar::maybe_security_header_first(nl, buf[no]) {
                return check_eols_and_header_sec::<false>(buf, hs, crlf_checked, idx, cb, fr, ver);
            }
            return Ok((cb, crlf_checked));
        }
        check_eols_and_header_sec::<true>(buf, hs, crlf_checked, idx, cb, fr, ver)
    }
    #[cold] #[inline(never)] fn scan_trusted_headers_no_crlf<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, ver: u8) -> Result<(), SecureError> {
        for idx in 0..hs.len() { scan_trusted_header_slow::<RESP, false>(buf, hs, idx, 0, 0, fr, ver)?; }
        Ok(())
    }
    const SEC_BY_FIRST: [u32; 32] = {
        let mut t = [0u32; 32];
        t[(b'h' & 0x1f) as usize] = (1 << 4) | (1 << 14);
        t[(b'e' & 0x1f) as usize] = 1 << 6;
        t[(b'u' & 0x1f) as usize] = 1 << 7;
        t[(b'c' & 0x1f) as usize] = (1 << 10) | (1 << 14);
        t
    };
    #[inline(never)] fn scan_trusted_headers_crlf<const RESP: bool>(buf: &[u8], hs: &[Header], fr: &mut FramingState, ver: u8) -> Result<(), SecureError> {
        let (blen, mn16, mv) = (buf.len() as u64, (fr.max_name as usize).min(16), fr.max_value as usize);
        let (mut crlf_bad, mut crlf_checked) = (0u16, 0usize);
        for (idx, h) in hs.iter().enumerate() {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            let ve = vo as u64 + vl as u64;
            if nl <= 16 && (nl.wrapping_sub(1) < mn16) & (vl <= mv) & ((no as u64 + 16) <= blen) & (ve + 2 <= blen) {
                crlf_bad |= m!(le u16, buf, ve as usize) ^ u16::from_le_bytes(*b"\r\n");
                let c = m!(c16 buf, no);
                if !m!(mnz m!(m16 i => if c[i] == b'_' { 0xff } else { 0 }), nl) {
                    if ((SEC_BY_FIRST[(c[0] & 0x1f) as usize] >> nl) & 1) != 0 {
                        if !RESP && nl == 4 && m!(eq4 c, 0, b"host") && (fr.flags & FS_HOST) == 0 {
                            (fr.flags, fr.host_span) = (fr.flags | FS_HOST | FS_HOST_U, h.value);
                            continue;
                        }
                        if nl == 10 && m!(eq8 c, 0, b"connecti") && (m!(le u16, c, 8) | 0x2020) == u16::from_le_bytes(*b"on") {
                            let b = match_conn_fast(&buf[vo..ve as usize]);
                            if b != 0 { fr.flags |= b; continue; }
                        }
                        (crlf_bad, crlf_checked) = check_eols_and_header_sec::<false>(buf, hs, crlf_checked, idx, crlf_bad, fr, ver)?;
                    }
                    continue;
                }
            }
            (crlf_bad, crlf_checked) = scan_trusted_header_slow::<RESP, true>(buf, hs, idx, crlf_bad, crlf_checked, fr, ver)?;
        }
        finish_trailing_crlf(buf, &hs[crlf_checked..], crlf_bad != 0, fr)
    }
    #[cold] #[inline(never)] fn validate_preparsed_request_slow(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
        validate_headers_loop::<true, false>(buf, hs, cfg, ver, method, path, None)
    }
    #[inline(never)] fn validate_preparsed_request_fast(buf: &[u8], hs: &[Header], cfg: &SecureConfig, path: Option<Span>, ver: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
        if ver > 1 || hs.len() > cfg.max_headers || !cfg.strict_crlf || cfg.allow_any_method || cfg.max_name < 16 || buf.len() > cfg.max_value || buf.len() < 16 {
            return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method);
        }
        let m_slice = match method {
            Some(ms) => {
                let Some(m) = ms.get(buf) else { return Err(SecureError::Parse(ParseError::Invalid)); };
                if ms.off != 0 { return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method); }
                let ok = match m.len() { 3 => m == b"GET" || m == b"PUT", 4 => { let w = m!(le u32, m, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => known_method_other(m) };
                if !ok { return Err(SecureError::UnknownMethod); }
                m
            }
            None => b"",
        };
        let Some(first) = hs.first() else { return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method); };
        let fo = first.name.off as usize;
        if fo < 2 || fo > buf.len() || m!(le u16, buf, fo - 2) != u16::from_le_bytes(*b"\r\n") || (method.is_none() && matches!(buf.first(), Some(b'\n' | b'\r'))) {
            return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method);
        }
        let (blen, max_no, max_ve, mn) = (buf.len() as u64, (buf.len() - 16) as u64, (buf.len() - 2) as u64, cfg.max_name);
        let (mut crlf_bad, mut flags, mut host_span, mut us_bad) = (0u16, 0u32, Span::default(), [0u8; 16]);
        for h in hs {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            let ve = vo as u64 + vl as u64;
            if (nl.wrapping_sub(1) >= 16) | (no as u64 > max_no) | (ve > max_ve) {
                if nl > 16 && nl <= 32 && nl <= mn && (no as u64 + 32) <= blen && ve <= max_ve && (nl != 17 || (buf[no] | 0x20) != b't') {
                    crlf_bad |= m!(le u16, buf, ve as usize) ^ u16::from_le_bytes(*b"\r\n");
                    let (a, b) = (m!(c16 buf, no), m!(c16 buf, no + 16));
                    let (ea, eb, m2) = (m!(m16 i => if a[i] == b'_' { 0xff } else { 0 }), m!(m16 i => if b[i] == b'_' { 0xff } else { 0 }), LEN_MASK[nl - 16]);
                    us_bad = m!(or16 us_bad, m!(or16 ea, m!(m16 i => eb[i] & m2[i])));
                    continue;
                }
                return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method);
            }
            crlf_bad |= m!(le u16, buf, ve as usize) ^ u16::from_le_bytes(*b"\r\n");
            let c = m!(c16 buf, no);
            let (eq, mask) = (m!(m16 i => if c[i] == b'_' { 0xff } else { 0 }), LEN_MASK[nl]);
            us_bad = m!(or16 us_bad, m!(m16 i => eq[i] & mask[i]));
            if ((SEC_BY_FIRST[(c[0] & 0x1f) as usize] >> nl) & 1) != 0 {
                if nl == 4 && m!(eq4 c, 0, b"host") && (flags & FS_HOST) == 0 {
                    (flags, host_span) = (flags | FS_HOST, h.value);
                } else if nl == 10 && m!(eq8 c, 0, b"connecti") && (m!(le u16, c, 8) | 0x2020) == u16::from_le_bytes(*b"on") {
                    let b = match_conn_fast(&buf[vo..ve as usize]);
                    if b == 0 { return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method); }
                    flags |= b;
                } else {
                    return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method);
                }
            }
        }
        let last = hs[hs.len() - 1];
        let j = last.value.off as usize + last.value.len as usize;
        if crlf_bad != 0 || m!(nz us_bad) || j + 4 > buf.len() || m!(le u32, buf, j) != u32::from_le_bytes(*b"\r\n\r\n") {
            return validate_preparsed_request_slow(buf, hs, cfg, path, ver, method);
        }
        let has_host = (flags & FS_HOST) != 0;
        if has_host { ensure!(host_valid(host_span.as_slice(buf)), SecureError::MalformedHost); }
        else if ver == 1 { return Err(SecureError::MissingHost); }
        let host_opt = has_host.then_some(host_span);
        if let Some(p) = path { uri::validate_target(buf, m_slice, p, host_opt, cfg.max_target, cfg.allow_browser_target)?; }
        Ok(SecureMetadata { content_length: None, is_chunked: false, host: host_opt, upgrade: None, h2c_upgrade: false, connection: ConnectionSignals(((flags >> 13) & 0x7) as u8), expect_100_continue: false })
    }
    #[inline(never)] fn validate_headers_loop<const T: bool, const RESP: bool>(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, method: Option<Span>, path: Option<Span>, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if !RESP { if let Some(ms) = method { validate_method(buf, ms, cfg)?; } }
        ensure!(ver <= 1, SecureError::Parse(ParseError::Invalid));
        ensure!(hs.len() <= cfg.max_headers, SecureError::TooLarge);
        let mut fr = FramingState::init(RESP, cfg);
        let (blen, mn, mv, crlf) = (buf.len() as u64, cfg.max_name, cfg.max_value, cfg.strict_crlf);
        let (req_method, req_path) = if RESP { (None, None) } else { (method, path) };
        if crlf && !(req_method.is_none_or(|m| m.off == 0) && hs.first().is_some_and(|h| { let o = h.name.off as usize; o >= 2 && o <= buf.len() && m!(le u16, buf, o - 2) == u16::from_le_bytes(*b"\r\n") && (req_method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r'))) })) {
            check_head_crlf(buf, hs, req_method, req_path)?;
        }
        if T {
            if crlf { scan_trusted_headers_crlf::<RESP>(buf, hs, &mut fr, ver)?; }
            else { scan_trusted_headers_no_crlf::<RESP>(buf, hs, &mut fr, ver)?; }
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
        if crlf { finish_trailing_crlf(buf, hs, crlf_bad, &mut fr)?; }
        fr.finish(buf, req_method, req_path, ver, if RESP { status } else { None })
    }
}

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
    fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) => validate_preparsed_request_fast(buf, headers, config, path, version, method);
}

compact_items! {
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
        ensure!(headers.len() <= cfg.max_headers, SecureError::TooLarge);
        let (mut total, mut host_val) = (0usize, None);
        for &(name, value) in headers {
            ensure!(!name.is_empty(), SecureError::MalformedHeaderName);
            ensure!(name.len() <= cfg.max_name && value.len() <= cfg.max_value, SecureError::TooLarge);
            let us = tchar_name_valid_no_us(name)?;
            ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
            if us || _swar::maybe_security_header_first(name.len(), name[0]) {
                let kind = if us { NameKind::Other } else { classify_name_kind(name) };
                if us || kind != NameKind::Other {
                    let vb = trim_slice(value, 0).0;
                    if !us && kind == NameKind::Host && is_req {
                        ensure!((fr.flags & FS_HOST) == 0, SecureError::DuplicateHost);
                        ensure!(host_valid(vb), SecureError::MalformedHost);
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
            for s in start_line { codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
            for (n, v) in headers {
                codec::copy_short_inline(&mut dst[p..p + n.len()], n); p += n.len();
                dst[p] = b':'; dst[p + 1] = b' '; p += 2;
                codec::copy_short_inline(&mut dst[p..p + v.len()], v); p += v.len();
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
        ensure!(host_val.is_some(), Http1EncodeError::Security(SecureError::MissingHost));
        if (cl.is_some() || te) && method == b"CONNECT" { return Err(Http1EncodeError::Security(SecureError::UnexpectedBody)); }
        ensure!(!target.is_empty(), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
        ensure!(target.len() <= cfg.max_target, Http1EncodeError::Security(SecureError::TargetTooLarge));
        if target[0] == b'/' {
            ensure!(method != b"CONNECT" && uri::origin_target_valid(target, 0, target.len(), cfg.allow_browser_target), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
        } else {
            let hv = host_val.unwrap();
            uri::validate_target_non_origin(hv, method, target, Some(Span { off: 0, len: hv.len() as u32 }), cfg.allow_browser_target)?;
        }
        let total = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[method, b" ", target, b" HTTP/1.1\r\n"], total, headers.iter().copied(), out)?;
        Ok(total)
    }
    /// Validates and encodes an outbound HTTP/1.1 response head (with canonical RFC 9110 reason phrase) into `out`.
    ///
    /// Enforces RFC 9112 CRLF/token/framing rules and [`SecureConfig`] limits, returning bytes written.
    pub fn encode_http1_response_head<S: ByteSink + ?Sized>(status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        ensure!((100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid)));
        let mut fr = FramingState::new_response(cfg);
        let (hdr_bytes, _) = validate_outbound_headers(headers, &mut fr, cfg, false)?;
        fr.finish_framing(1, Some(status))?;
        let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix(status));
        let total = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).and_then(|n| n.checked_add(hdr_bytes)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
        write_http1_head(&[prefix.as_slice(), reason, b"\r\n"], total, headers.iter().copied(), out)?;
        Ok(total)
    }
}
