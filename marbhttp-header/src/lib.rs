#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
//! A tiny, safe, speedy, zero-copy HTTP/1.x parser.
//! Derived from httparse (Copyright (c) 2015-2026 Sean McArthur and httparse contributors), MIT OR Apache-2.0.
//!
//! ```
//! use marbhttp_header::{EMPTY_HEADER, ParserConfig, Request, Status};
//! let raw = b"GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n";
//! let mut headers = [EMPTY_HEADER; 16];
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
            $(#[$meta])*
            #[non_exhaustive]
            #[derive(Copy, Clone, PartialEq, Eq, Debug)] $v enum $n { $($k,)* }
            impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str([$($m,)*][*self as usize]) } }
            impl core::error::Error for $n {}
        };
    }
    pub(crate) use def_err_enum;
    macro_rules! make_lut { ($init:expr, |$i:ident| $body:expr) => {{ let (mut lut, mut $i) = ([$init; 256], 0usize); while $i < 256 { lut[$i] = $body; $i += 1; } lut }}; }
    pub(crate) static TOKEN_MAP: [bool; 256] = make_lut!(false, |i| matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
    pub(crate) static URI_MAP: [bool; 256] = make_lut!(false, |i| (i >= 0x21 && i != 0x7f) || i >= 0x80);
    static HEX_LUT: [u8; 256] = make_lut!(0xFFu8, |i| match i as u8 { b'0'..=b'9' => i as u8 - b'0', b'a'..=b'f' => i as u8 - b'a' + 10, b'A'..=b'F' => i as u8 - b'A' + 10, _ => 0xFF });
}

def_err_enum!(
    /// Syntax error returned by the compatibility HTTP/1.x parser APIs.
    pub enum Error {
        HeaderName => "invalid header name", HeaderValue => "invalid header value", NewLine => "invalid new line",
        Status => "invalid response status", Token => "invalid token", TooManyHeaders => "too many headers", Version => "invalid HTTP version",
    }
);
def_items! {
    /// Error returned by [`parse_chunk_size`] when a chunk-size line is malformed.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct InvalidChunkSize;
    impl fmt::Display for InvalidChunkSize { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("invalid chunk size") } }
    impl core::error::Error for InvalidChunkSize {}
    /// Result alias for compatibility HTTP/1.x parsing APIs.
    pub type Result<T> = result::Result<Status<T>, Error>;
    /// Parsing completion status indicating either a complete parse or an incomplete input.
    #[derive(Copy, Clone, Eq, PartialEq, Debug)] pub enum Status<T> { Complete(T), Partial }
    impl<T> Status<T> {
        /// Returns `true` if the parse completed.
        #[inline] pub fn is_complete(&self) -> bool { matches!(*self, Self::Complete(..)) }
        /// Returns `true` if more bytes are required.
        #[inline] pub fn is_partial(&self) -> bool { matches!(*self, Self::Partial) }
        /// Unwraps `Status::Complete(t)`, panicking on `Status::Partial`.
        #[inline] pub fn unwrap(self) -> T { match self { Self::Complete(t) => t, Self::Partial => panic!("Tried to unwrap Status::Partial") } }
    }
    const STACK_HDR_CAP: usize = 64;
    #[inline(always)] unsafe fn materialize_spans<'b>(buf: &'b [u8], spans: &[MaybeUninit<span::Header>], count: usize, dst: *mut Header<'b>) {
        for i in 0..count {
            // SAFETY: `i < count <= dst_cap`; SIMD scanner initialized `spans[i]` with ASCII tchar name bytes and in-bounds value bytes.
            let h = unsafe { spans.get_unchecked(i).assume_init() };
            unsafe { dst.add(i).write(Header { name: str::from_utf8_unchecked(h.name.as_slice(buf)), value: h.value.as_slice(buf) }); }
        }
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
}

macro_rules! def_parser_config {
    ($($s:ident / $w:ident / $g:ident),* $(,)?) => {
        /// Configuration for opt-in HTTP/1.x leniency in the compatibility parser APIs.
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct ParserConfig { $(pub(crate) $s: bool,)* }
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
    ($doc:literal, $ty:ident, $Head:ty, $disp:path, ($($f:ident : $ft:ty),*), $is_resp:expr, |$fs:ident, $fb:ident, $fc:ident, $fh:ident| $fast:expr, |$s:ident, $b:ident, $c:ident| $line:expr) => {
        #[doc = $doc]
        #[derive(Debug, Eq, PartialEq)]
        pub struct $ty<'headers, 'buf> { $(pub $f: Option<$ft>,)* pub headers: &'headers mut [Header<'buf>] }
        impl<'h, 'b> $ty<'h, 'b> {
            /// Creates a new message backed by `headers`.
            #[inline] pub fn new(headers: &'h mut [Header<'b>]) -> Self { Self { $($f: None,)* headers } }
            #[cold] #[inline(never)]
            fn parse_core_slow(&mut self, $b: &'b [u8], $c: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                $(self.$f = None;)*
                let ($s, mut sink) = (self, SliceSink(dst.0, dst.1));
                DiagOutcome::into_compat($line.and_then(|pos| scalar_headers($b, (pos, 0), &mut sink, $c, $is_resp, None)))
            }
            #[inline]
            fn parse_core(&mut self, $fb: &'b [u8], $fc: &span::SpanConfig, dst: (*mut Header<'b>, usize)) -> Result<(usize, usize)> {
                if $fb.len() <= simd::MAX_TOTAL {
                    let (mut $fh, mut spans) = (<$Head>::default(), [const { MaybeUninit::<span::Header>::uninit() }; STACK_HDR_CAP]);
                    let cap = dst.1.min(STACK_HDR_CAP);
                    // SAFETY: `$disp` validates ASCII syntax and initializes `$fh.count <= cap <= dst.1` header spans.
                    match unsafe { $disp($fb, &mut $fh, &mut spans[..cap]) } {
                        Ok(pos) => {
                            let $fs = self; $fast;
                            // SAFETY: `$fh.count <= cap <= dst.1` spans were initialized.
                            unsafe { materialize_spans($fb, &spans, $fh.count, dst.0); }
                            return Ok(Status::Complete((pos, $fh.count)));
                        }
                        Err(span::Error::Incomplete) => { $(self.$f = None;)* return Ok(Status::Partial); }
                        Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
                    }
                }
                self.parse_core_slow($fb, $fc, dst)
            }
            #[inline]
            fn parse_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig) -> Result<usize> {
                let (p, l) = (self.headers.as_mut_ptr(), self.headers.len());
                match self.parse_core(buf, cfg, (p, l))? {
                    Status::Complete((pos, c)) => {
                        let o = core::mem::take(&mut self.headers);
                        // SAFETY: `c <= l == o.len()`.
                        self.headers = unsafe { o.get_unchecked_mut(..c) };
                        Ok(Status::Complete(pos))
                    }
                    Status::Partial => Ok(Status::Partial),
                }
            }
            #[inline]
            fn parse_uninit_cfg(&mut self, buf: &'b [u8], cfg: &span::SpanConfig, h: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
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
    "Parsed HTTP/1.x request referencing slices of the input buffer.", Request, span::RequestHead, simd::dispatch_parse, (method: &'buf str, path: &'buf str, version: u8), false,
    |r, b, _c, h| {
        // SAFETY: SIMD request-line parser validates ASCII tchar method and ASCII 33..=126 path bytes.
        (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(h.method.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(h.path.as_slice(b)) }), Some(h.version));
    },
    |r, b, c| scalar_req_line(b, c.allow_multiple_spaces_in_request_line_delimiters, true).map(|(ms, ps, v, p)| {
        // SAFETY: `scalar_req_line` validates ASCII method and valid UTF-8 path.
        (r.method, r.path, r.version) = (Some(unsafe { str::from_utf8_unchecked(ms.as_slice(b)) }), Some(unsafe { str::from_utf8_unchecked(ps.as_slice(b)) }), Some(v));
        p
    })
);
def_strict_msg!(
    "Parsed HTTP/1.x response referencing slices of the input buffer.", Response, span::ResponseHead, simd::dispatch_parse_response, (version: u8, code: u16, reason: &'buf str), true,
    |r, b, c, h| {
        let mut sl = h.reason.as_slice(b);
        if c.allow_multiple_spaces_in_response_status_delimiters { while let Some(rest) = sl.strip_prefix(b" ") { sl = rest; } }
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        (r.version, r.code, r.reason) = (Some(h.version), Some(h.code), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" }));
    },
    |r, b, c| scalar_resp_line(b, c.allow_multiple_spaces_in_response_status_delimiters, false, false).map(|(v, co, rs, p)| {
        let sl = rs.as_slice(b);
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        (r.version, r.code, r.reason) = (Some(v), Some(co), Some(if sl.is_ascii() { unsafe { str::from_utf8_unchecked(sl) } } else { "" }));
        p
    })
);

def_items! {
    /// A single parsed HTTP header name and raw value slice.
    #[derive(Copy, Clone, Eq, PartialEq)] pub struct Header<'a> { pub name: &'a str, pub value: &'a [u8] }
    impl fmt::Debug for Header<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut ds = f.debug_struct("Header"); ds.field("name", &self.name);
            match str::from_utf8(self.value) { Ok(v) => ds.field("value", &v), Err(_) => ds.field("value", &self.value) }; ds.finish()
        }
    }
    /// Empty sentinel header for initializing fixed-size header arrays.
    pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
    #[cold] #[inline(never)]
    fn parse_headers_slow<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        let mut sink = SliceSink(dst.as_mut_ptr(), dst.len());
        match DiagOutcome::into_compat(scalar_headers(src, (0, 0), &mut sink, &span::SpanConfig::new(), false, None))? { Status::Complete((pos, count)) => Ok(Status::Complete((pos, &dst[..count]))), Status::Partial => Ok(Status::Partial) }
    }
    /// Parses an HTTP/1.x header block (or chunked trailer block) into `dst` using SIMD acceleration.
    #[inline]
    pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
        if src.len() <= simd::MAX_TOTAL {
            let mut spans = [const { MaybeUninit::<span::Header>::uninit() }; STACK_HDR_CAP];
            let cap = dst.len().min(STACK_HDR_CAP);
            // SAFETY: `dispatch_parse_headers` validates ASCII header names and writes `count <= cap <= dst.len()` spans.
            match unsafe { simd::dispatch_parse_headers(src, &mut spans[..cap]) } {
                Ok((pos, count)) => {
                    // SAFETY: `count <= cap <= dst.len()`.
                    unsafe { materialize_spans(src, &spans, count, dst.as_mut_ptr()); }
                    return Ok(Status::Complete((pos, &dst[..count])));
                }
                Err(span::Error::Incomplete) => return Ok(Status::Partial),
                Err(span::Error::Invalid | span::Error::TooManyHeaders) => {}
            }
        }
        parse_headers_slow(src, dst)
    }
    #[doc(hidden)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum ChunkExtError { Incomplete, MalformedSize, MalformedExt }
    #[doc(hidden)] #[inline(never)]
    pub fn validate_chunk_ext(s: &[u8], mut i: usize, max_ext: Option<usize>) -> result::Result<usize, ChunkExtError> {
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
}

def_items! { #[doc(hidden)] pub struct Bytes<'a> { start: *const u8, end: *const u8, cursor: *const u8, phantom: core::marker::PhantomData<&'a ()> } }
macro_rules! impl_bytes {
    (get: $($g:ident : $gt:ty => |$gs:ident| $ge:expr),*;
     mut_unsafe: $($(#[$doc:meta])* $u:ident($($a:ident : $at:ty),*) -> $ut:ty => |$us:ident| $ue:expr),* $(,)?) => {
        impl<'a> Bytes<'a> {
            #[inline] pub fn new(s: &'a [u8]) -> Self { let p = s.as_ptr(); Self { start: p, end: unsafe { p.add(s.len()) }, cursor: p, phantom: core::marker::PhantomData } }
            $(#[inline] pub fn $g(&self) -> $gt { let $gs = self; $ge })*
            #[inline] pub fn peek_n<const N: usize>(&self) -> Option<[u8; N]> { self.as_ref().get(..N)?.try_into().ok() }
            #[inline] pub fn slice(&mut self) -> &'a [u8] { unsafe { self.slice_skip(0) } }
            #[inline] pub fn commit(&mut self) { self.start = self.cursor; }
            #[doc = "# Safety\nCursor must be within original slice bounds."]
            #[inline] pub unsafe fn peek_ahead(&self, n: usize) -> Option<u8> { (n < self.len()).then(|| unsafe { *self.cursor.add(n) }) }
            $(#[inline] $(#[$doc])* pub unsafe fn $u(&mut self $(, $a: $at)*) -> $ut { let $us = self; $ue })*
        }
    };
}
impl_bytes!(
    get: pos: usize => |s| s.cursor as usize - s.start as usize, len: usize => |s| s.end as usize - s.cursor as usize,
         is_empty: bool => |s| s.len() == 0, as_ptr: *const u8 => |s| s.cursor, start: *const u8 => |s| s.start, end: *const u8 => |s| s.end;
    mut_unsafe:
        #[doc = "# Safety\nAt least 1 byte must remain."]
        bump() -> () => |s| unsafe { s.advance(1) },
        #[doc = "# Safety\n`n <= self.len()`."]
        advance(n: usize) -> () => |s| { assert!(n <= s.len()); s.cursor = unsafe { s.cursor.add(n) }; },
        #[doc = "# Safety\n`k <= self.pos()`."]
        slice_skip(k: usize) -> &'a [u8] => |s| { assert!(k <= s.pos()); let h = unsafe { core::slice::from_raw_parts(s.start, s.cursor.sub(k) as usize - s.start as usize) }; s.commit(); h },
        #[doc = "# Safety\n`n <= self.len()`."]
        advance_and_commit(n: usize) -> () => |s| { unsafe { s.advance(n) }; s.commit(); },
        #[doc = "# Safety\n`p` must be within `[self.start(), self.end()]`."]
        set_cursor(p: *const u8) -> () => |s| { assert!(p >= s.start && p <= s.end); s.cursor = p; },
);
def_items! {
    impl AsRef<[u8]> for Bytes<'_> { #[inline] fn as_ref(&self) -> &[u8] { unsafe { core::slice::from_raw_parts(self.cursor, self.len()) } } }
    impl Iterator for Bytes<'_> { type Item = u8; #[inline] fn next(&mut self) -> Option<u8> { (self.cursor < self.end).then(|| unsafe { let b = *self.cursor; self.bump(); b }) } }
    #[doc(hidden)] pub mod _benchable { pub use super::{parse_method, parse_uri, parse_version, Bytes}; }
    #[inline] #[doc(hidden)] pub fn parse_version(bytes: &mut Bytes) -> Result<u8> {
        match DiagOutcome::into_compat(diag_version(bytes.as_ref(), 0)) {
            Ok(Status::Complete((v, n))) => { unsafe { bytes.advance(n) }; Ok(Status::Complete(v)) }
            Ok(Status::Partial) => Ok(Status::Partial), Err(e) => { if bytes.len() >= 8 { unsafe { bytes.advance(8) }; } Err(e) }
        }
    }
    #[inline] #[doc(hidden)] pub fn parse_method<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
        let rem = bytes.as_ref();
        let adv = if let Some((_, w)) = span::match_known_method(rem, 0) { w } else { let Some(sp) = rem.iter().position(|&b| !TOKEN_MAP[b as usize]) else { return Ok(Status::Partial) }; ensure!(sp != 0 && rem[sp] == b' ', Error::Token); sp + 1 };
        unsafe { bytes.advance(adv) }; Ok(Status::Complete(unsafe { str::from_utf8_unchecked(bytes.slice_skip(1)) }))
    }
    #[inline] #[doc(hidden)] pub fn parse_uri<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
        let rem = bytes.as_ref();
        let Some(sp) = rem.iter().position(|&b| !URI_MAP[b as usize]) else { return Ok(Status::Partial) };
        ensure!(sp != 0 && rem[sp] == b' ', Error::Token);
        let s = str::from_utf8(unsafe { core::slice::from_raw_parts(bytes.as_ptr(), sp) }).map_err(|_| Error::Token)?;
        unsafe { bytes.advance(sp + 1) }; Ok(Status::Complete(s))
    }
    #[cfg(test)] pub(crate) fn is_tchar_range(b: u8) -> bool { matches!(b, b'!' | b'#'..=b'\'' | b'*'..=b'+' | b'-'..=b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~') }
}

#[cfg(test)]
mod tests {
    use super::{parse_chunk_size, Error, ParserConfig, Request, Response, Status, EMPTY_HEADER};
    use core::mem::MaybeUninit;
    type Hdr<'a> = (&'a str, &'a [u8]);
    const N: usize = 4;
    crate::def_items! {
        fn chk_h(got: &[super::Header], exp: &[Hdr]) { assert_eq!(got.len(), exp.len()); for (h, &(n, v)) in got.iter().zip(exp) { assert_eq!((h.name, h.value), (n, v)); } }
        fn chk_req(c: &ParserConfig, b: &[u8], e: crate::Result<usize>, h: Option<&[Hdr]>) {
            let mut hs = [EMPTY_HEADER; N]; let mut r = Request::new(&mut hs[..]);
            assert_eq!(c.parse_request(&mut r, b), e);
            if let Some(h) = h { assert_eq!((r.method, r.path, r.version), (Some("GET"), Some("/"), Some(1))); chk_h(r.headers, h); }
        }
        fn chk_resp(c: &ParserConfig, b: &[u8], e: crate::Result<usize>, h: Option<&[Hdr]>) {
            let mut hs = [EMPTY_HEADER; N]; let mut r = Response::new(&mut hs[..]);
            assert_eq!(c.parse_response(&mut r, b), e);
            if let Some(h) = h { assert_eq!((r.version, r.code, r.reason), (Some(1), Some(200), Some("OK"))); chk_h(r.headers, h); }
        }
        fn mk(f: fn(&mut ParserConfig) -> &mut ParserConfig) -> ParserConfig { let mut c = ParserConfig::default(); f(&mut c); c }
        #[test] fn request_response_and_config_matrix() {
            let def = ParserConfig::default();
            for &(buf, p, hdrs) in &[
                (&b"GET / HTTP/1.1\r\n\r\n"[..], "/", &[][..]), (b"GET /thing?data=a^ HTTP/1.1\r\n\r\n", "/thing?data=a^", &[]),
                (b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n", "/", &[("Host", b"foo.com".as_slice()), ("Cookie", b"")]),
                (b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n", "/", &[("User-Agent", b"1234567890some\tagent")]),
                (b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n", "/", &[("A", b"A"), ("B", b"B"), ("C", b"C"), ("D", b"D")]),
                (b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n", "/", &[("Host", b"foo.com"), ("User-Agent", b"\xe3\x81\xb2\xe3/1.0")]),
                (b"GET / HTTP/1.1\nHost: foo.bar\n\n", "/", &[("Host", b"foo.bar")]), (b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", "/", &[]), (b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n", "/\\?wayne\\=5", &[]),
            ] { let mut hs = [EMPTY_HEADER; N]; let mut r = Request::new(&mut hs); assert_eq!((r.parse(buf), r.method, r.path, r.version), (Ok(Status::Complete(buf.len())), Some("GET"), Some(p), Some(1))); chk_h(r.headers, hdrs); }
            for b in "G|GET |GET / HTTP/1.1\r\n\r|GET / HTTP/1.|GET / ".split('|') { chk_req(&def, b.as_bytes(), Ok(Status::Partial), None); }
            for (b, e) in [("GET\n/ HTTP/1.1\r\n\r\n", Error::Token), ("GET / HTTP/1!", Error::Version), (" / HTTP/1.1\r\n\r\n", Error::Token), ("GET  HTTP/1.1\r\n\r\n", Error::Token)] { chk_req(&def, b.as_bytes(), Err(e), None); }
            for &(buf, v, code, reason, hdrs) in &[
                (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 1u8, 200u16, "OK", &[][..]), (b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n", 0, 403, "Forbidden", &[("Server", b"foo.bar".as_slice())]),
                (b"HTTP/1.1 200 \r\n\r\n", 1, 200, "", &[]), (b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n", 1, 200, "", &[("Foo", b"bar")]),
                (b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n", 1, 101, "Switching Protocols\t", &[]), (b"HTTP/1.1 200 X\xFFZ\r\n\r\n", 1, 200, "", &[]), (b"\n\nHTTP/1.1 200 OK\n\n", 1, 200, "OK", &[]),
            ] { let mut hs = [EMPTY_HEADER; N]; let mut r = Response::new(&mut hs); assert_eq!((r.parse(buf), r.version, r.code, r.reason), (Ok(Status::Complete(buf.len())), Some(v), Some(code), Some(reason))); chk_h(r.headers, hdrs); }
            chk_resp(&def, b"HTTP/1.1 200 \x00\r\n\r\n", Err(Error::Status), None); chk_resp(&def, b"HTTP/1.1 200", Ok(Status::Partial), None);
            let (rws, ign_r, fold, sbf) = (b"HTTP/1.1 200 OK\r\nAccess : true\r\nBread: baguette\r\n\r\n", mk(|c| c.ignore_invalid_headers_in_responses(true)), mk(|c| c.allow_obsolete_multiline_headers_in_responses(true)), mk(|c| c.allow_space_before_first_header_name(true)));
            chk_resp(&def, rws, Err(Error::HeaderName), None); chk_resp(&mk(|c| c.allow_spaces_after_header_name_in_responses(true)), rws, Ok(Status::Complete(rws.len())), Some(&[("Access", b"true"), ("Bread", b"baguette")]));
            chk_resp(&ign_r, rws, Ok(Status::Complete(rws.len())), Some(&[("Bread", b"baguette")])); chk_req(&mk(|c| c.ignore_invalid_headers_in_requests(true)), b"GET / HTTP/1.1\r\nHost : x\r\n\r\n", Ok(Status::Complete(28)), None);
            for (b, v) in [(&b"HTTP/1.1 200 OK\r\nF: \r\n   \r\n hi\r\n\r\n"[..], &b"hi"[..]), (b"HTTP/1.1 200 OK\r\nF: hi  \r\n \r\n lo\r\n\r\n", b"hi  \r\n \r\n lo"), (b"HTTP/1.1 200 OK\r\nF:   \r\n \r\n\r\n", b"")] {
                chk_resp(&def, b, Err(Error::HeaderName), None); chk_resp(&fold, b, Ok(Status::Complete(b.len())), Some(&[("F", v)]));
            }
            chk_resp(&mk(|c| c.allow_multiple_spaces_in_response_status_delimiters(true)), b"HTTP/1.1   200  OK\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
            chk_req(&mk(|c| c.allow_multiple_spaces_in_request_line_delimiters(true)), b"GET  /    HTTP/1.1\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
            chk_resp(&sbf, b"HTTP/1.1 200 OK\r\n A: 1\r\n\r\n", Ok(Status::Complete(26)), Some(&[("A", b"1")])); chk_req(&sbf, b"GET / HTTP/1.1\r\n \t A: 1\r\n\r\n", Ok(Status::Complete(27)), Some(&[("A", b"1")]));
            chk_req(&sbf, b"GET / HTTP/1.1\r\n A: 1\r\n B: 2\r\n\r\n", Err(Error::HeaderName), None); chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA\0: 1\r\n\r\n", Err(Error::HeaderName), None);
            chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA: \x01\r\nB: 2\r\n\r\n", Ok(Status::Complete(31)), Some(&[("B", b"2")]));
        }
        #[test] fn chunk_size_utf8_uninit_bytes_and_uri_suite() {
            for (i, e) in [("0\r\n", Status::Complete((3, 0))), ("3086d\r\n", Status::Complete((7, 198765))), ("5;a=1;b=\"x\\\"y\\\\z\"\r\n", Status::Complete((19, 5))), ("ffffffffffffffff\r\n", Status::Complete((18, u64::MAX))), ("77a65\r", Status::Partial), ("5;a=\"unclosed", Status::Partial)] { assert_eq!(parse_chunk_size(i.as_bytes()), Ok(e)); }
            for i in "567f8a\rfoo|1ffffffffffffffff\r\n|\r\n|;x\r\n|5;\0\r\n|5;foo bar*\r\n|5   \r\n|5;a=1 \r\n|5;a=\"\\\r\"\r\n".split('|') { assert_eq!(parse_chunk_size(i.as_bytes()), Err(crate::InvalidChunkSize)); }
            for (ok, bs) in [(true, &[0xC2, 0x80][..]), (true, &[0xF4, 0x8F, 0xBF, 0xBF]), (false, &[0xC0, 0x80]), (false, &[0xED, 0xA0, 0x80]), (false, &[0xFF])] { assert_eq!(Request::new(&mut [EMPTY_HEADER; N]).parse(&[&b"GET /"[..], bs, b" HTTP/1.1\r\n\r\n"].concat()).is_ok(), ok); }
            let (raw, mut dst) = (b"Host: example.com\r\nX-Test:  val \t\r\n\r\ntrailing", [EMPTY_HEADER; N]);
            assert!(matches!(crate::parse_headers(raw, &mut dst), Ok(Status::Complete((37, h))) if h.len() == 2));
            assert_eq!(crate::parse_headers(raw, &mut [EMPTY_HEADER; 1]), Err(Error::TooManyHeaders));
            let (mut u, mut r, mut u2, mut p, mut u3, mut p2) = ([MaybeUninit::uninit(); 4], Request::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []));
            assert_eq!((r.parse_with_uninit_headers(b"GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", &mut u), ParserConfig::default().parse_response_with_uninit_headers(&mut p, b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u2), p2.parse_with_uninit_headers(b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u3)), (Ok(Status::Complete(29)), Ok(Status::Complete(25)), Ok(Status::Complete(25))));
            chk_h(r.headers, &[("Host", b"a")]); chk_h(p.headers, &[("S", b"1")]); chk_h(p2.headers, &[("S", b"1")]);
            let pc_all = ParserConfig::new()
                .with_allow_spaces_after_header_name_in_responses(true)
                .with_allow_obsolete_multiline_headers_in_responses(true)
                .with_allow_multiple_spaces_in_request_line_delimiters(true)
                .with_allow_multiple_spaces_in_response_status_delimiters(true)
                .with_allow_space_before_first_header_name(true)
                .with_ignore_invalid_headers_in_responses(true)
                .with_ignore_invalid_headers_in_requests(true);
            assert!(
                pc_all.spaces_after_header_name_in_responses_are_allowed()
                    && pc_all.obsolete_multiline_headers_in_responses_are_allowed()
                    && pc_all.multiple_spaces_in_request_line_delimiters_are_allowed()
                    && pc_all.multiple_spaces_in_response_status_delimiters_are_allowed()
                    && pc_all.space_before_first_header_name_is_allowed()
                    && pc_all.invalid_headers_in_responses_are_ignored()
                    && pc_all.invalid_headers_in_requests_are_ignored()
            );
            let mut b = crate::Bytes::new(b"GET /hello HTTP/1.1\r\n");
            assert_eq!((b.pos(), b.len(), b.peek_n::<3>(), unsafe { b.peek_ahead(0) }), (0, 21, Some(*b"GET"), Some(b'G')));
            assert_eq!((crate::parse_method(&mut b), crate::parse_uri(&mut b), crate::parse_version(&mut b)), (Ok(Status::Complete("GET")), Ok(Status::Complete("/hello")), Ok(Status::Complete(1))));
            assert_eq!((b.next(), b.next(), b.next(), b.is_empty()), (Some(b'\r'), Some(b'\n'), None, true));
            let (mut c, mut d) = (crate::Bytes::new(b"abcdef"), crate::Bytes::new(b"xyz"));
            unsafe { c.bump(); c.advance(2); assert_eq!(c.slice(), b"abc"); c.advance(3); assert_eq!(c.slice_skip(1), b"de"); d.advance_and_commit(1); assert_eq!(d.as_ptr(), d.start()); let e = d.end(); d.set_cursor(e); }
            assert!(d.is_empty());
            for path in "/|/foo/bar?a=b&c=d|/%20b%20?%20d%20|/foo/[61:24:74]:98|/a/%2f/c|/%E4%BD%A0%E5%A5%BD|/%60%7B%7D?`{}|/?'|/\\.\\./|https://example.com:443/".split('|') {
                let s = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n"); let mut hs = [EMPTY_HEADER; N]; let mut rq = Request::new(&mut hs);
                assert_eq!((rq.parse(s.as_bytes()), rq.path), (Ok(Status::Complete(s.len())), Some(path)));
            }
        }
    }
}
