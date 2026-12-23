#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
//! A tiny, safe, speedy, zero-copy HTTP/1.x parser.
//! Derived from httparse (Copyright (c) 2015-2026 Sean McArthur and httparse contributors), MIT OR Apache-2.0.
//!
//! ```
//! use marbhttp_header::{EMPTY_HEADER, ParserConfig, Request, Status};
//! let (raw, mut headers) = (b"GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n", [EMPTY_HEADER; 16]);
//! let mut req = Request::new(&mut headers);
//! assert_eq!(ParserConfig::default().parse_request(&mut req, raw), Ok(Status::Complete(raw.len())));
//! assert_eq!((req.method, req.path, req.headers[0].name), (Some("GET"), Some("/items"), "Host"));
//! ```
use core::{fmt, mem::MaybeUninit, result, str};
pub mod lazy;
pub mod range;
mod simd;
pub mod span;
use span::diagnostic::{scalar_headers, scalar_req_line, scalar_resp_line, version as diag_version, DiagOutcome, HeaderSink};

macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
pub(crate) use def_items;
def_items! {
    macro_rules! ensure { ($c:expr, $e:expr) => { if !($c) { return Err($e); } }; }
    pub(crate) use ensure;
    macro_rules! def_err_enum {
        ($(#[$meta:meta])* $v:vis enum $n:ident { $($k:ident => $m:literal),* $(,)? }) => {
            $(#[$meta])* #[non_exhaustive] #[derive(Copy, Clone, PartialEq, Eq, Debug)] $v enum $n { $(#[doc = $m] $k,)* }
            impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str([$($m,)*][*self as usize]) } }
            impl core::error::Error for $n {}
        };
    }
    pub(crate) use def_err_enum;
    macro_rules! make_lut { ($init:expr, |$i:ident| $body:expr) => {{ let (mut lut, mut $i) = ([$init; 256], 0usize); while $i < 256 { lut[$i] = $body; $i += 1; } lut }}; }
    pub(crate) static TOKEN_MAP: [bool; 256] = make_lut!(false, |i| matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
    pub(crate) static URI_MAP: [bool; 256] = make_lut!(false, |i| (i >= 0x21 && i != 0x7f) || i >= 0x80);
    static HEX_LUT: [u8; 256] = make_lut!(0xFFu8, |i| match i as u8 { b'0'..=b'9' => i as u8 - b'0', b'a'..=b'f' => i as u8 - b'a' + 10, b'A'..=b'F' => i as u8 - b'A' + 10, _ => 0xFF });
    def_err_enum!(
        /// Syntax error returned by the compatibility HTTP/1.x parser APIs.
        pub enum Error {
            HeaderName => "invalid header name", HeaderValue => "invalid header value", NewLine => "invalid new line",
            Status => "invalid response status", Token => "invalid token", TooManyHeaders => "too many headers", Version => "invalid HTTP version",
        }
    );
    /// Error returned by [`parse_chunk_size`] when a chunk-size line is malformed.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct InvalidChunkSize;
    impl fmt::Display for InvalidChunkSize { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("invalid chunk size") } }
    impl core::error::Error for InvalidChunkSize {}
    /// Result alias for compatibility HTTP/1.x parsing APIs.
    pub type Result<T> = result::Result<Status<T>, Error>;
    /// Parsing completion status indicating either a complete parse or an incomplete input.
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub enum Status<T> {
        /// Parse succeeded with the final value (typically bytes consumed).
        Complete(T),
        /// Input ended before the HTTP message completed; supply more bytes and retry.
        Partial,
    }
    impl<T> Status<T> {
        /// Returns `true` if the parse completed.
        #[inline] pub fn is_complete(&self) -> bool { matches!(*self, Self::Complete(..)) }
        /// Returns `true` if more bytes are required.
        #[inline] pub fn is_partial(&self) -> bool { matches!(*self, Self::Partial) }
        /// Unwraps `Status::Complete(t)`, panicking on `Status::Partial`.
        #[inline] pub fn unwrap(self) -> T { match self { Self::Complete(t) => t, Self::Partial => panic!("Tried to unwrap Status::Partial") } }
    }
    struct SliceSink<'b>(*mut Header<'b>, usize);
    impl<'b> HeaderSink<'b> for SliceSink<'b> {
        fn cap(&self) -> usize { self.1 }
        fn push(&mut self, buf: &'b [u8], idx: usize, n: span::Span, v: span::Span) {
            // SAFETY: `idx < self.1` and `n` was validated against `TOKEN_MAP` (pure ASCII).
            unsafe { self.0.add(idx).write(Header { name: str::from_utf8_unchecked(n.as_slice(buf)), value: v.as_slice(buf) }) };
        }
        fn fold(&mut self, buf: &'b [u8], idx: usize, mut pos: usize, vend: usize) {
            // SAFETY: `idx < cnt <= self.1` was previously initialized by `push`.
            let prev = unsafe { &mut (*self.0.add(idx)).value };
            if prev.is_empty() { while pos < vend && matches!(buf[pos], b' ' | b'\t') { pos += 1; } *prev = &buf[pos..vend]; }
            else { let off = prev.as_ptr() as usize - buf.as_ptr() as usize; if vend > off { *prev = &buf[off..vend]; } }
        }
    }
    macro_rules! def_parser_config {
        ($($s:ident / $w:ident / $g:ident),* $(,)?) => {
            /// Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs.
            #[derive(Clone, Debug, Default, PartialEq, Eq)] pub struct ParserConfig { $(pub(crate) $s: bool,)* }
            impl ParserConfig {
                /// Creates a strict `ParserConfig` with all leniency options disabled.
                #[inline(always)] pub const fn new() -> Self { Self { $($s: false,)* } }
                $(/// Sets the corresponding parser leniency option in place.
                pub fn $s(&mut self, value: bool) -> &mut Self { self.$s = value; self }
                /// Consuming builder setter for the corresponding parser leniency option.
                #[inline(always)] pub const fn $w(mut self, value: bool) -> Self { self.$s = value; self }
                /// Returns whether the corresponding parser leniency option is enabled.
                #[inline(always)] pub const fn $g(&self) -> bool { self.$s })*
                /// Parses an HTTP/1.x request using this configuration.
                pub fn parse_request<'b>(&self, req: &mut Request<'_, 'b>, buf: &'b [u8]) -> Result<usize> { req.parse_cfg(buf, &span::SpanConfig::from(self)) }
                /// Parses an HTTP/1.x request into uninitialized header storage using this configuration.
                pub fn parse_request_with_uninit_headers<'h, 'b>(&self, req: &mut Request<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { req.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
                /// Parses an HTTP/1.x response using this configuration.
                pub fn parse_response<'b>(&self, resp: &mut Response<'_, 'b>, buf: &'b [u8]) -> Result<usize> { resp.parse_cfg(buf, &span::SpanConfig::from(self)) }
                /// Parses an HTTP/1.x response into uninitialized header storage using this configuration.
                pub fn parse_response_with_uninit_headers<'h, 'b>(&self, resp: &mut Response<'h, 'b>, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { resp.parse_uninit_cfg(buf, &span::SpanConfig::from(self), h) }
            }
        };
    }
    def_parser_config!(
        allow_spaces_after_header_name_in_responses / with_allow_spaces_after_header_name_in_responses / spaces_after_header_name_in_responses_are_allowed,
        allow_obsolete_multiline_headers_in_responses / with_allow_obsolete_multiline_headers_in_responses / obsolete_multiline_headers_in_responses_are_allowed,
        allow_multiple_spaces_in_request_line_delimiters / with_allow_multiple_spaces_in_request_line_delimiters / multiple_spaces_in_request_line_delimiters_are_allowed,
        allow_multiple_spaces_in_response_status_delimiters / with_allow_multiple_spaces_in_response_status_delimiters / multiple_spaces_in_response_status_delimiters_are_allowed,
        allow_space_before_first_header_name / with_allow_space_before_first_header_name / space_before_first_header_name_is_allowed,
        ignore_invalid_headers_in_responses / with_ignore_invalid_headers_in_responses / invalid_headers_in_responses_are_ignored,
        ignore_invalid_headers_in_requests / with_ignore_invalid_headers_in_requests / invalid_headers_in_requests_are_ignored,
    );
    macro_rules! def_strict_msg {
        ($doc:literal, $ty:ident, $Head:ty, $disp:expr, ($($fdoc:literal, $f:ident : $ft:ty),*), $is_resp:expr, |$fs:ident, $fb:ident, $fc:ident, $fh:ident| $fast:expr, |$s:ident, $b:ident, $c:ident| $line:expr) => {
            #[doc = $doc] #[derive(Debug, Eq, PartialEq)] pub struct $ty<'headers, 'buf> {
                $(#[doc = $fdoc] pub $f: Option<$ft>,)*
                /// Slice of parsed headers referencing `buf`.
                pub headers: &'headers mut [Header<'buf>],
            }
            impl<'h, 'b> $ty<'h, 'b> {
                /// Creates a new message backed by `headers`.
                #[inline] pub fn new(headers: &'h mut [Header<'b>]) -> Self { Self { $($f: None,)* headers } }
                #[cold] #[inline(never)] fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                    $(self.$f = None;)* let ($s, mut sink) = (self, SliceSink(dst.0, dst.1));
                    DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None)))
                }
                #[inline] fn parse_core(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                    if $fb.len() <= simd::MAX_TOTAL {
                        let mut $fh = <$Head>::default();
                        // SAFETY: `dst` points to `dst.1` writable `Header<'b>` slots (valid as `MaybeUninit<Header<'b>>`).
                        let out = unsafe { core::slice::from_raw_parts_mut(dst.0.cast::<MaybeUninit<Header<'b>>>(), dst.1) };
                        // SAFETY: `$disp` validates ASCII syntax and initializes `$fh.count <= dst.1` headers directly into `out`.
                        match unsafe { ($disp)($fb, &mut $fh, out) } {
                            Ok(pos) => { let $fs = self; $fast; return Ok(Status::Complete((pos, $fh.count))); }
                            Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); }
                            Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
                        }
                    }
                    self.parse_core_slow($fb, $fc, dst)
                }
                #[inline] fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> {
                    let (p, l) = (self.headers.as_mut_ptr(), self.headers.len());
                    match self.parse_core(buf, cfg, (p, l))? {
                        // SAFETY: `c <= l == o.len()`.
                        Status::Complete((pos, c)) => { let o = core::mem::take(&mut self.headers); self.headers = unsafe { o.get_unchecked_mut(..c) }; Ok(Status::Complete(pos)) }
                        Status::Partial => Ok(Status::Partial),
                    }
                }
                #[inline] fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
                    let (p, l) = (h.as_mut_ptr() as *mut Header<'b>, h.len());
                    match self.parse_core(buf, cfg, (p, l))? {
                        // SAFETY: `c <= l` elements starting at `p` were initialized by `parse_core`.
                        Status::Complete((pos, c)) => { self.headers = unsafe { &mut *core::ptr::slice_from_raw_parts_mut(p, c) }; Ok(Status::Complete(pos)) }
                        Status::Partial => Ok(Status::Partial),
                    }
                }
                /// Parses an HTTP/1.x message from `buf` using default strict rules.
                #[inline] pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> { self.parse_cfg(buf, &span::SpanConfig::new()) }
                /// Parses an HTTP/1.x message into uninitialized header storage using default strict rules.
                #[inline] pub fn parse_with_uninit_headers(&mut self, buf: &'b [u8], h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> { self.parse_uninit_cfg(buf, &span::SpanConfig::new(), h) }
            }
        };
    }
    def_strict_msg!(
        "Parsed HTTP/1.x request referencing slices of the input buffer.", Request, span::RequestHead, simd::dispatch_parse_out::<simd::CompatOut>,
        ("Parsed HTTP request method (e.g. `\"GET\"`).", method: &'buf str, "Parsed HTTP request target/path.", path: &'buf str, "HTTP/1.x minor version (`0` or `1`).", version: u8), false,
        // SAFETY: `h.method` and `h.path` passed ASCII token/printable validation in `$disp`.
        |r, b, _c, h| { (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(h.method.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(h.path.as_slice(b)) }), Some(h.version)); },
        // SAFETY: `ms` passed ASCII `TOKEN_MAP` validation and `ps` passed `str::from_utf8` validation in `scalar_req_line`.
        |r, b, c| scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| { (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(ms.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(ps.as_slice(b)) }), Some(v)); p })
    );
    def_strict_msg!(
        "Parsed HTTP/1.x response referencing slices of the input buffer.", Response, span::ResponseHead, simd::dispatch_parse_response_out::<simd::CompatOut>,
        ("HTTP/1.x minor version (`0` or `1`).", version: u8, "Three-digit HTTP status code (e.g. `200`).", code: u16, "ASCII reason phrase (empty if non-ASCII).", reason: &'buf str), true,
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        |r, b, c, h| { let mut sl = h.reason.as_slice(b); if c.allow_multiple_spaces_in_response_status_delimiters { while let Some(rest) = sl.strip_prefix(b" ") { sl = rest; } } (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" })); },
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        |r, b, c| scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| { let sl = rs.as_slice(b); (r.version, r.code, r.reason) = (Some(v), Some(co), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" })); p })
    );
    /// A single parsed HTTP header name and raw value slice.
    #[derive(Copy, Clone, Eq, PartialEq)]
    pub struct Header<'a> {
        /// Validated ASCII header field name.
        pub name: &'a str,
        /// Trimmed raw header field value bytes.
        pub value: &'a [u8],
    }
    impl fmt::Debug for Header<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut ds = f.debug_struct("Header"); ds.field("name", &self.name);
            match str::from_utf8(self.value) { Ok(v) => ds.field("value", &v), Err(_) => ds.field("value", &self.value) }; ds.finish()
        }
    }
    /// Empty sentinel header for initializing fixed-size header arrays.
    pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
    #[cold] #[inline(never)] fn parse_headers_slow<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        let mut sink = SliceSink(dst.as_mut_ptr(), dst.len());
        match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? { Status::Complete((pos, count)) => Ok(Status::Complete((pos, &dst[..count]))), Status::Partial => Ok(Status::Partial) }
    }
    /// Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration.
    #[inline] pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        if src.len() <= simd::MAX_TOTAL {
            // SAFETY: `dst` is uniquely borrowed and `Header<'b>` is `Copy`, so viewing as `MaybeUninit<Header<'b>>` for overwrites is sound.
            let out = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<MaybeUninit<Header<'b>>>(), dst.len()) };
            // SAFETY: `dispatch_parse_headers_out` validates ASCII header names and writes `count <= dst.len()` headers directly into `out`.
            match unsafe { simd::dispatch_parse_headers_out::<simd::CompatOut>(src, out) } {
                Ok((pos, count)) => return Ok(Status::Complete((pos, &dst[..count]))),
                Err(span::Error::Incomplete) => return Ok(Status::Partial),
                Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
            }
        }
        parse_headers_slow(src, dst)
    }
    #[doc(hidden)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum ChunkExtError { Incomplete, MalformedSize, MalformedExt }
    #[doc(hidden)] #[inline(never)] pub fn validate_chunk_ext(s: &[u8], mut i: usize, max_ext: Option<usize>) -> result::Result<usize, ChunkExtError> {
        use ChunkExtError as E;
        let total = s.len(); ensure!(i < total, E::Incomplete);
        if matches!(s[i], b'\r' | b'\n') { return Ok(i); }
        if matches!(s[i], b' ' | b'\t') { let end = max_ext.map_or(total, |m| total.min(i.saturating_add(m))); while i < end && matches!(s[i], b' ' | b'\t') { i += 1; } ensure!(i < total, E::Incomplete); }
        ensure!(s[i] == b';', E::MalformedSize);
        let lim = max_ext.map_or(total, |m| total.min((i + 1).saturating_add(m)));
        let nb = |p| if p < lim { Ok(s[p]) } else if p >= total { Err(E::Incomplete) } else { Err(E::MalformedExt) };
        let scan = |p: &mut usize, pred: fn(u8) -> bool| -> result::Result<bool, E> { let st = *p; while *p < lim && pred(s[*p]) { *p += 1; } ensure!(!(*p >= lim && *p < total && pred(s[*p])), E::MalformedExt); Ok(*p > st) };
        let (bws, tok) = (|p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t')), |p: &mut usize| { if scan(p, |c| TOKEN_MAP[c as usize])? { return Ok(()); } nb(*p)?; Err(E::MalformedExt) });
        let mut pos = i;
        loop {
            pos += 1; bws(&mut pos)?; tok(&mut pos)?;
            let mut had = bws(&mut pos)?;
            let b = if pos < total && matches!(s[pos], b'\r' | b'\n') { s[pos] } else { nb(pos)? };
            if b == b'=' {
                pos += 1; bws(&mut pos)?;
                if nb(pos)? == b'"' {
                    pos += 1;
                    loop {
                        let q = nb(pos)?; pos += 1; if q == b'"' { break; }
                        let c = if q == b'\\' { let e = nb(pos)?; pos += 1; e } else { q };
                        ensure!(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80, E::MalformedExt);
                    }
                } else { tok(&mut pos)?; }
                had = bws(&mut pos)?;
            }
            match *s.get(pos).ok_or(E::Incomplete)? { b';' if pos < lim => continue, b'\r' | b'\n' if !had => return Ok(pos), _ => return Err(E::MalformedExt) }
        }
    }
    /// Parses a chunked transfer-coding size line (`hex[;ext]\r\n`), returning `(consumed, size)`.
    pub fn parse_chunk_size(buf: &[u8]) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
        let (mut pos, mut size) = (0usize, 0u64);
        while pos < buf.len() && HEX_LUT[buf[pos] as usize] != 0xFF { ensure!(pos <= 15, InvalidChunkSize); size = (size << 4) | (HEX_LUT[buf[pos] as usize] as u64); pos += 1; }
        if pos >= buf.len() { return Ok(Status::Partial); }
        ensure!(pos != 0, InvalidChunkSize);
        if buf[pos] != b'\r' { pos = match validate_chunk_ext(buf, pos, None) { Ok(p) if buf[p] == b'\r' => p, Err(ChunkExtError::Incomplete) => return Ok(Status::Partial), _ => return Err(InvalidChunkSize) }; }
        match buf.get(pos + 1) { None => Ok(Status::Partial), Some(b'\n') => Ok(Status::Complete((pos + 2, size))), Some(_) => Err(InvalidChunkSize) }
    }
    #[doc(hidden)] pub struct Bytes<'a> { start: *const u8, end: *const u8, cursor: *const u8, phantom: core::marker::PhantomData<&'a ()> }
    macro_rules! impl_bytes {
        (get: $($g:ident : $gt:ty => |$gs:ident| $ge:expr),*; mut_unsafe: $($(#[$doc:meta])* $u:ident($($a:ident : $at:ty),*) -> $ut:ty => |$us:ident| $ue:expr),* $(,)?) => {
            impl<'a> Bytes<'a> {
                // SAFETY: `p.add(s.len())` is the one-past-the-end pointer of `s`.
                #[inline] pub fn new(s: &'a [u8]) -> Self { let p = s.as_ptr(); Self { start: p, end: unsafe { p.add(s.len()) }, cursor: p, phantom: core::marker::PhantomData } }
                $(#[inline] pub fn $g(&self) -> $gt { let $gs = self; $ge })*
                #[inline] pub fn peek_n<const N: usize>(&self) -> Option<[u8; N]> { self.as_ref().get(..N)?.try_into().ok() }
                // SAFETY: `0 <= self.pos()` always holds.
                #[inline] pub fn slice(&mut self) -> &'a [u8] { unsafe { self.slice_skip(0) } }
                #[inline] pub fn commit(&mut self) { self.start = self.cursor; }
                // SAFETY: `n < self.len()` guarantees `cursor.add(n) < end`.
                #[doc = "# Safety\nCursor must be within original slice bounds."] #[inline] pub unsafe fn peek_ahead(&self, n: usize) -> Option<u8> { (n < self.len()).then(|| unsafe { *self.cursor.add(n) }) }
                $(#[inline] $(#[$doc])* pub unsafe fn $u(&mut self $(, $a: $at)*) -> $ut { let $us = self; $ue })*
            }
        };
    }
    impl_bytes!(
        get: pos: usize => |s| s.cursor as usize - s.start as usize, len: usize => |s| s.end as usize - s.cursor as usize,
             is_empty: bool => |s| s.len() == 0, as_ptr: *const u8 => |s| s.cursor, start: *const u8 => |s| s.start, end: *const u8 => |s| s.end;
        mut_unsafe:
            // SAFETY: caller guarantees at least 1 byte remains.
            #[doc = "# Safety\nAt least 1 byte must remain."] bump() -> () => |s| unsafe { s.advance(1) },
            // SAFETY: `assert!(n <= s.len())` guarantees `cursor.add(n) <= end`.
            #[doc = "# Safety\n`n <= self.len()`."] advance(n: usize) -> () => |s| { assert!(n <= s.len()); s.cursor = unsafe { s.cursor.add(n) }; },
            // SAFETY: `assert!(k <= s.pos())` guarantees `start..cursor.sub(k)` is in bounds of the original slice.
            #[doc = "# Safety\n`k <= self.pos()`."] slice_skip(k: usize) -> &'a [u8] => |s| { assert!(k <= s.pos()); let h = unsafe { core::slice::from_raw_parts(s.start, s.cursor.sub(k) as usize - s.start as usize) }; s.commit(); h },
            // SAFETY: caller guarantees `n <= self.len()`.
            #[doc = "# Safety\n`n <= self.len()`."] advance_and_commit(n: usize) -> () => |s| { unsafe { s.advance(n) }; s.commit(); },
            #[doc = "# Safety\n`p` must be within `[self.start(), self.end()]`."] set_cursor(p: *const u8) -> () => |s| { assert!(p >= s.start && p <= s.end); s.cursor = p; },
    );
    // SAFETY: `cursor..end` is a valid subslice of the original `'a` slice.
    impl AsRef<[u8]> for Bytes<'_> { #[inline] fn as_ref(&self) -> &[u8] { unsafe { core::slice::from_raw_parts(self.cursor, self.len()) } } }
    // SAFETY: `self.cursor < self.end` guarantees at least 1 byte remains.
    impl Iterator for Bytes<'_> { type Item = u8; #[inline] fn next(&mut self) -> Option<u8> { (self.cursor < self.end).then(|| unsafe { let b = *self.cursor; self.bump(); b }) } }
    #[doc(hidden)] pub mod _benchable { pub use super::{parse_method, parse_uri, parse_version, Bytes}; }
    #[inline] #[doc(hidden)] pub fn parse_version(bytes: &mut Bytes) -> Result<u8> {
        match DiagOutcome::into_compat(diag_version(bytes.as_ref(), 0)) {
            // SAFETY: `n <= bytes.len()` as returned by `diag_version`.
            Ok(Status::Complete((v, n))) => { unsafe { bytes.advance(n) }; Ok(Status::Complete(v)) }
            // SAFETY: checked `bytes.len() >= 8`.
            Ok(Status::Partial) => Ok(Status::Partial), Err(e) => { if bytes.len() >= 8 { unsafe { bytes.advance(8) }; } Err(e) }
        }
    }
    #[inline] #[doc(hidden)] pub fn parse_method<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
        let rem = bytes.as_ref();
        let adv = if let Some((_, w)) = span::match_known_method(rem, 0) { w } else { let Some(sp) = rem.iter().position(|&b| !TOKEN_MAP[b as usize]) else { return Ok(Status::Partial) }; ensure!(sp != 0 && rem[sp] == b' ', Error::Token); sp + 1 };
        // SAFETY: `adv <= bytes.len()` and bytes before the delimiter passed ASCII `TOKEN_MAP` validation.
        unsafe { bytes.advance(adv) }; Ok(Status::Complete(unsafe { str::from_utf8_unchecked(bytes.slice_skip(1)) }))
    }
    #[inline] #[doc(hidden)] pub fn parse_uri<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
        let rem = bytes.as_ref();
        let Some(sp) = rem.iter().position(|&b| !URI_MAP[b as usize]) else { return Ok(Status::Partial) };
        ensure!(sp != 0 && rem[sp] == b' ', Error::Token);
        // SAFETY: `sp < rem.len() == bytes.len()`.
        let s = str::from_utf8(unsafe { core::slice::from_raw_parts(bytes.as_ptr(), sp) }).map_err(|_| Error::Token)?;
        // SAFETY: `sp + 1 <= rem.len() == bytes.len()`.
        unsafe { bytes.advance(sp + 1) }; Ok(Status::Complete(s))
    }
    #[cfg(test)] pub(crate) fn is_tchar_range(b: u8) -> bool { matches!(b, b'!' | b'#'..=b'\'' | b'*'..=b'+' | b'-'..=b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~') }
}
