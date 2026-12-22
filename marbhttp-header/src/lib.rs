#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
// missing_docs is intentionally NOT denied: enforcing it
// would need ~70 doc comments across the strict
// API surface, a docs project, not a lint fix. The crate's
// docs live in README.md, SECURITY.md, and docs/.
#![allow(missing_docs)]
//! A tiny, safe, speedy, zero-copy HTTP/1.x parser.
//!
//! The strict parser is derived from httparse (Copyright
//! (c) 2015-2026 Sean McArthur and httparse contributors),
//! used under MIT OR Apache-2.0; see the crate README for
//! the full attribution.
//!
//! Strict HTTP/1.x request/response parser with a stable API:
//! swapping the dependency line in Cargo.toml is enough, no `use`
//! line changes. The fast path fuses delimiter search and
//! validation into one AVX2 pass per segment (one memory load
//! per 32-byte block), instead of separate name-scan, value-scan
//! and trim-scan passes. Header-body `ParserConfig` options
//! (spaces after a name, obsolete folding, ignoring invalid lines)
//! use a scalar slow path with exact strict semantics, while
//! start-line multiple-space delimiters and space before the first
//! header stay on the SIMD/SWAR header fast path.
use core::fmt;
use core::mem::MaybeUninit;
use core::result;
use core::str;
pub mod span;
pub mod lazy;
mod simd;
mod scan;
mod headers;
mod lines;
use lines::{parse_request_core, parse_response_core};
const fn is_token_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}
const fn make_token_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 { ret[i] = is_token_byte(i as u8); i += 1; }
    ret
}
const fn make_uri_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 { ret[i] = (i >= 0x21 && i != 0x7f) || i >= 0x80; i += 1; }
    ret
}
const fn make_value_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 { ret[i] = i == 0x09 || (i >= 0x20 && i != 0x7f) || i >= 0x80; i += 1; }
    ret
}
pub(crate) static TOKEN_MAP: [bool; 256] = make_token_map();
pub(crate) static URI_MAP: [bool; 256] = make_uri_map();
pub(crate) static HEADER_VALUE_MAP: [bool; 256] = make_value_map();
#[inline]
fn is_method_token(b: u8) -> bool { if b.is_ascii_uppercase() { true } else { TOKEN_MAP[b as usize] } }
#[inline]
fn is_header_name_token(b: u8) -> bool { TOKEN_MAP[b as usize] }
#[inline]
fn is_uri_token(b: u8) -> bool { URI_MAP[b as usize] }
#[inline]
fn is_header_value_token(b: u8) -> bool { HEADER_VALUE_MAP[b as usize] }
/// An error in parsing.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// Invalid byte in header name.
    HeaderName,
    /// Invalid byte in header value.
    HeaderValue,
    /// Invalid byte in new line.
    NewLine,
    /// Invalid byte in Response status.
    Status,
    /// Invalid byte where token is required.
    Token,
    /// Parsed more headers than provided buffer can contain.
    TooManyHeaders,
    /// Invalid byte in HTTP version.
    Version,
}
impl Error {
    #[inline]
    fn description_str(&self) -> &'static str {
        match *self {
            Error::HeaderName => "invalid header name",
            Error::HeaderValue => "invalid header value",
            Error::NewLine => "invalid new line",
            Error::Status => "invalid response status",
            Error::Token => "invalid token",
            Error::TooManyHeaders => "too many headers",
            Error::Version => "invalid HTTP version",
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.description_str()) }
}
impl core::error::Error for Error {}
/// An error in parsing a chunk size.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InvalidChunkSize;
impl fmt::Display for InvalidChunkSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("invalid chunk size") }
}
impl core::error::Error for InvalidChunkSize {}
/// A Result of any parsing action.
pub type Result<T> = result::Result<Status<T>, Error>;
/// The result of a successful parse pass.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Status<T> {
    /// The completed result.
    Complete(T),
    /// A partial result.
    Partial,
}
impl<T> Status<T> {
    /// Convenience method to check if status is complete.
    #[inline]
    pub fn is_complete(&self) -> bool { matches!(*self, Status::Complete(..)) }
    /// Convenience method to check if status is partial.
    #[inline]
    pub fn is_partial(&self) -> bool { matches!(*self, Status::Partial) }
    /// Convenience method to unwrap a Complete value. Panics if the status is `Partial`.
    #[inline]
    pub fn unwrap(self) -> T {
        match self {
            Status::Complete(t) => t,
            Status::Partial => panic!("Tried to unwrap Status::Partial"),
        }
    }
}
/// Parser configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParserConfig {
    allow_spaces_after_header_name_in_responses: bool,
    allow_obsolete_multiline_headers_in_responses: bool,
    allow_multiple_spaces_in_request_line_delimiters: bool,
    allow_multiple_spaces_in_response_status_delimiters: bool,
    allow_space_before_first_header_name: bool,
    ignore_invalid_headers_in_responses: bool,
    ignore_invalid_headers_in_requests: bool,
}
impl ParserConfig {
    /// Sets whether spaces and tabs should be allowed after header names in responses.
    pub fn allow_spaces_after_header_name_in_responses(&mut self, value: bool) -> &mut Self { self.allow_spaces_after_header_name_in_responses = value; self }
    /// Sets whether multiple spaces are allowed as delimiters in request lines.
    pub fn allow_multiple_spaces_in_request_line_delimiters(&mut self, value: bool) -> &mut Self { self.allow_multiple_spaces_in_request_line_delimiters = value; self }
    /// Whether multiple spaces are allowed as delimiters in request lines.
    pub fn multiple_spaces_in_request_line_delimiters_are_allowed(&self) -> bool { self.allow_multiple_spaces_in_request_line_delimiters }
    /// Sets whether multiple spaces are allowed as delimiters in response status lines.
    pub fn allow_multiple_spaces_in_response_status_delimiters(&mut self, value: bool) -> &mut Self { self.allow_multiple_spaces_in_response_status_delimiters = value; self }
    /// Whether multiple spaces are allowed as delimiters in response status lines.
    pub fn multiple_spaces_in_response_status_delimiters_are_allowed(&self) -> bool { self.allow_multiple_spaces_in_response_status_delimiters }
    /// Sets whether obsolete multiline headers should be allowed.
    pub fn allow_obsolete_multiline_headers_in_responses(&mut self, value: bool) -> &mut Self { self.allow_obsolete_multiline_headers_in_responses = value; self }
    /// Whether obsolete multiline headers should be allowed.
    pub fn obsolete_multiline_headers_in_responses_are_allowed(&self) -> bool { self.allow_obsolete_multiline_headers_in_responses }
    /// Sets whether white space before the first header is allowed.
    pub fn allow_space_before_first_header_name(&mut self, value: bool) -> &mut Self { self.allow_space_before_first_header_name = value; self }
    /// Whether white space before first header is allowed or not.
    pub fn space_before_first_header_name_are_allowed(&self) -> bool { self.allow_space_before_first_header_name }
    /// Parses a request with the given config.
    pub fn parse_request<'buf>(&self, request: &mut Request<'_, 'buf>, buf: &'buf [u8]) -> Result<usize> { request.parse_with_config(buf, self) }
    /// Parses a request with the given config and buffer for headers.
    pub fn parse_request_with_uninit_headers<'headers, 'buf>(&self, request: &mut Request<'headers, 'buf>, buf: &'buf [u8], headers: &'headers mut [MaybeUninit<Header<'buf>>]) -> Result<usize> { request.parse_with_config_and_uninit_headers(buf, self, headers) }
    /// Sets whether invalid header lines should be silently ignored in responses.
    pub fn ignore_invalid_headers_in_responses(&mut self, value: bool) -> &mut Self { self.ignore_invalid_headers_in_responses = value; self }
    /// Sets whether invalid header lines should be silently ignored in requests.
    pub fn ignore_invalid_headers_in_requests(&mut self, value: bool) -> &mut Self { self.ignore_invalid_headers_in_requests = value; self }
    /// Parses a response with the given config.
    pub fn parse_response<'buf>(&self, response: &mut Response<'_, 'buf>, buf: &'buf [u8]) -> Result<usize> { response.parse_with_config(buf, self) }
    /// Parses a response with the given config and buffer for headers.
    pub fn parse_response_with_uninit_headers<'headers, 'buf>(&self, response: &mut Response<'headers, 'buf>, buf: &'buf [u8], headers: &'headers mut [MaybeUninit<Header<'buf>>]) -> Result<usize> { response.parse_with_config_and_uninit_headers(buf, self, headers) }
    fn to_cfg_req(&self) -> scan::Cfg {
        scan::Cfg { spaces_after_name: false, folding: false, space_before_first: self.allow_space_before_first_header_name, ignore: self.ignore_invalid_headers_in_requests, multi_req: self.allow_multiple_spaces_in_request_line_delimiters, multi_resp: false }
    }
    fn to_cfg_resp(&self) -> scan::Cfg {
        scan::Cfg { spaces_after_name: self.allow_spaces_after_header_name_in_responses, folding: self.allow_obsolete_multiline_headers_in_responses, space_before_first: self.allow_space_before_first_header_name, ignore: self.ignore_invalid_headers_in_responses, multi_req: false, multi_resp: self.allow_multiple_spaces_in_response_status_delimiters }
    }
}
#[inline(always)]
fn finish_headers<'h, 'b>(
    headers: &mut &'h mut [Header<'b>],
    orig: &'h mut [Header<'b>],
    res: Result<(usize, usize)>,
) -> Result<usize> {
    match res {
        Ok(Status::Complete((pos, count))) => {
            *headers = &mut orig[..count];
            Ok(Status::Complete(pos))
        }
        Ok(Status::Partial) => {
            *headers = orig;
            Ok(Status::Partial)
        }
        Err(e) => {
            *headers = orig;
            Err(e)
        }
    }
}

#[inline(always)]
fn finish_uninit_headers<'b>(
    out: &mut &mut [Header<'b>],
    dst_ptr: *mut Header<'b>,
    dst_len: usize,
    res: Result<(usize, usize)>,
) -> Result<usize> {
    match res {
        Ok(Status::Complete((pos, count))) => {
            // SAFETY: count <= dst_len, checked here.
            assert!(count <= dst_len);
            *out = unsafe { &mut *core::ptr::slice_from_raw_parts_mut(dst_ptr, count) };
            Ok(Status::Complete(pos))
        }
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}

/// A parsed Request.
#[derive(Debug, Eq, PartialEq)]
pub struct Request<'headers, 'buf> {
    /// The request method, such as `GET`.
    pub method: Option<&'buf str>,
    /// The request path, such as `/about-us`.
    pub path: Option<&'buf str>,
    /// The request minor version, such as `1` for `HTTP/1.1`.
    pub version: Option<u8>,
    /// The request headers.
    pub headers: &'headers mut [Header<'buf>],
}
impl<'h, 'b> Request<'h, 'b> {
    /// Creates a new Request, using a slice of headers you allocate.
    #[inline]
    pub fn new(headers: &'h mut [Header<'b>]) -> Request<'h, 'b> { Request { method: None, path: None, version: None, headers } }
    #[inline(always)]
    fn parse_impl<const DEFAULT_CFG: bool>(&mut self, buf: &'b [u8], cfg: scan::Cfg) -> Result<usize> {
        let orig = core::mem::take(&mut self.headers);
        let res = parse_request_core::<DEFAULT_CFG>(
            self,
            buf,
            cfg,
            simd::runtime::feature_bits(),
            orig.as_mut_ptr(),
            orig.len(),
        );
        finish_headers(&mut self.headers, orig, res)
    }
    #[inline(always)]
    fn parse_uninit_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: scan::Cfg,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
        let dst_ptr = headers.as_mut_ptr() as *mut Header<'b>;
        let dst_len = headers.len();
        let res = parse_request_core::<DEFAULT_CFG>(
            self,
            buf,
            cfg,
            simd::runtime::feature_bits(),
            dst_ptr,
            dst_len,
        );
        finish_uninit_headers(&mut self.headers, dst_ptr, dst_len, res)
    }
    /// Try to parse a buffer of bytes into the Request, except use an uninitialized slice of `Header`s.
    pub fn parse_with_uninit_headers(&mut self, buf: &'b [u8], headers: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        self.parse_uninit_impl::<true>(buf, scan::Cfg::default(), headers)
    }
    #[inline]
    fn parse_with_config_and_uninit_headers(&mut self, buf: &'b [u8], config: &ParserConfig, headers: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        self.parse_uninit_impl::<false>(buf, config.to_cfg_req(), headers)
    }
    #[inline]
    fn parse_with_config(&mut self, buf: &'b [u8], config: &ParserConfig) -> Result<usize> {
        self.parse_impl::<false>(buf, config.to_cfg_req())
    }
    /// Try to parse a buffer of bytes into the Request.
    pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> {
        self.parse_impl::<true>(buf, scan::Cfg::default())
    }
}
/// A parsed Response.
#[derive(Debug, Eq, PartialEq)]
pub struct Response<'headers, 'buf> {
    /// The response minor version, such as `1` for `HTTP/1.1`.
    pub version: Option<u8>,
    /// The response code, such as `200`.
    pub code: Option<u16>,
    /// The response reason-phrase, such as `OK`.
    pub reason: Option<&'buf str>,
    /// The response headers.
    pub headers: &'headers mut [Header<'buf>],
}
impl<'h, 'b> Response<'h, 'b> {
    /// Creates a new `Response` using a slice of `Header`s you have allocated.
    #[inline]
    pub fn new(headers: &'h mut [Header<'b>]) -> Response<'h, 'b> { Response { version: None, code: None, reason: None, headers } }
    #[inline(always)]
    fn parse_impl<const DEFAULT_CFG: bool>(&mut self, buf: &'b [u8], cfg: scan::Cfg) -> Result<usize> {
        let orig = core::mem::take(&mut self.headers);
        let res = parse_response_core::<DEFAULT_CFG>(
            self,
            buf,
            cfg,
            simd::runtime::feature_bits(),
            orig.as_mut_ptr(),
            orig.len(),
        );
        finish_headers(&mut self.headers, orig, res)
    }
    #[inline(always)]
    fn parse_uninit_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: scan::Cfg,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
        let dst_ptr = headers.as_mut_ptr() as *mut Header<'b>;
        let dst_len = headers.len();
        let res = parse_response_core::<DEFAULT_CFG>(
            self,
            buf,
            cfg,
            simd::runtime::feature_bits(),
            dst_ptr,
            dst_len,
        );
        finish_uninit_headers(&mut self.headers, dst_ptr, dst_len, res)
    }
    /// Try to parse a buffer of bytes into this `Response`.
    pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> {
        self.parse_impl::<true>(buf, scan::Cfg::default())
    }
    #[inline]
    fn parse_with_config(&mut self, buf: &'b [u8], config: &ParserConfig) -> Result<usize> {
        self.parse_impl::<false>(buf, config.to_cfg_resp())
    }
    #[inline]
    fn parse_with_config_and_uninit_headers(&mut self, buf: &'b [u8], config: &ParserConfig, headers: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        self.parse_uninit_impl::<false>(buf, config.to_cfg_resp(), headers)
    }
}
/// Represents a parsed header.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Header<'a> {
    /// The name portion of a header.
    pub name: &'a str,
    /// The value portion of a header.
    pub value: &'a [u8],
}
impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Header");
        f.field("name", &self.name);
        if let Ok(value) = str::from_utf8(self.value) { f.field("value", &value); } else { f.field("value", &self.value); }
        f.finish()
    }
}
/// An empty header, useful for constructing a `Header` array to pass in for parsing.
pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
/// Parse a buffer of bytes as headers.
pub fn parse_headers<'b: 'h, 'h>(src: &'b [u8], dst: &'h mut [Header<'b>]) -> Result<(usize, &'h [Header<'b>])> {
    let res = headers::parse_headers_with_cfg(
        src,
        0,
        dst.as_mut_ptr(),
        dst.len(),
        scan::Cfg::default(),
        simd::runtime::feature_bits(),
    );
    match res {
        Ok(Status::Complete((pos, count))) => Ok(Status::Complete((pos, &dst[..count]))),
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}
const fn make_hex_lut() -> [u8; 256] {
    let mut lut = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 256 {
        lut[i] = match i as u8 {
            b'0'..=b'9' => (i as u8) - b'0',
            b'a'..=b'f' => (i as u8) - b'a' + 10,
            b'A'..=b'F' => (i as u8) - b'A' + 10,
            _ => 0xFF,
        };
        i += 1;
    }
    lut
}
static HEX_LUT: [u8; 256] = make_hex_lut();

/// Parse a buffer of bytes as a chunk size. The size is
/// 1-16 hex digits: an empty size line is an error, not a
/// zero chunk. Extension bytes after ';' are TAB and
/// printable bytes only; control bytes (including a bare
/// LF and NUL) are an error.
pub fn parse_chunk_size(buf: &[u8]) -> result::Result<Status<(usize, u64)>, InvalidChunkSize> {
    let len = buf.len();
    let mut pos = 0usize;
    let mut size: u64 = 0;
    let mut count = 0usize;

    // Fast hex-digit loop using 256-byte LUT.
    while pos < len {
        let d = HEX_LUT[buf[pos] as usize];
        if d == 0xFF {
            break;
        }
        if count > 15 {
            return Err(InvalidChunkSize);
        }
        count += 1;
        size = (size << 4) | (d as u64);
        pos += 1;
    }
    if pos >= len {
        return Ok(Status::Partial);
    }
    if count == 0 {
        return Err(InvalidChunkSize);
    }

    // Straight-line fast path for the common `size\r\n` form.
    if buf[pos] == b'\r' {
        if pos + 1 >= len {
            return Ok(Status::Partial);
        }
        if buf[pos + 1] != b'\n' {
            return Err(InvalidChunkSize);
        }
        return Ok(Status::Complete((pos + 2, size)));
    }

    // Optional whitespace before `;` or `\r\n`.
    while pos < len && (buf[pos] == b' ' || buf[pos] == b'\t') {
        pos += 1;
    }
    if pos >= len {
        return Ok(Status::Partial);
    }

    // Optional chunk extension `;...`.
    if buf[pos] == b';' {
        pos += 1;
        while pos < len {
            let b = buf[pos];
            if b == b'\r' {
                break;
            }
            if (b != b'\t' && b < 0x20) || b == 0x7f {
                return Err(InvalidChunkSize);
            }
            pos += 1;
        }
        if pos >= len {
            return Ok(Status::Partial);
        }
    }

    if buf[pos] != b'\r' {
        return Err(InvalidChunkSize);
    }
    if pos + 1 >= len {
        return Ok(Status::Partial);
    }
    if buf[pos + 1] != b'\n' {
        return Err(InvalidChunkSize);
    }
    Ok(Status::Complete((pos + 2, size)))
}
#[doc(hidden)]
pub struct Bytes<'a> {
    start: *const u8,
    end: *const u8,
    cursor: *const u8,
    phantom: core::marker::PhantomData<&'a ()>,
}
impl<'a> Bytes<'a> {
    #[inline]
    pub fn new(slice: &'a [u8]) -> Bytes<'a> {
        let start = slice.as_ptr();
        let end = unsafe { start.add(slice.len()) };
        Bytes { start, end, cursor: start, phantom: core::marker::PhantomData }
    }
    #[inline]
    pub fn pos(&self) -> usize { self.cursor as usize - self.start as usize }
    /// # Safety
    ///
    /// The cursor must point within the original slice bounds.
    #[inline]
    pub unsafe fn peek_ahead(&self, n: usize) -> Option<u8> {
        // SAFETY: check distance before add; adding first could wrap.
        if n >= self.len() { return None; }
        let p = unsafe { self.cursor.add(n) };
        if p < self.end { Some(unsafe { *p }) } else { None }
    }
    #[inline]
    pub fn peek_n<const N: usize>(&self) -> Option<[u8; N]> { self.as_ref().get(..N)?.try_into().ok() }
    /// # Safety
    ///
    /// At least 1 byte must remain in the buffer.
    #[inline]
    pub unsafe fn bump(&mut self) { unsafe { self.advance(1) } }
    /// # Safety
    ///
    /// `n` must be less than or equal to `self.len()`.
    #[inline]
    pub unsafe fn advance(&mut self, n: usize) {
        // SAFETY: assert, not debug_assert; a caller bug must panic.
        assert!(n <= self.len());
        self.cursor = unsafe { self.cursor.add(n) };
    }
    #[inline]
    pub fn len(&self) -> usize { self.end as usize - self.cursor as usize }
    #[inline]
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    #[inline]
    pub fn slice(&mut self) -> &'a [u8] {
        let slice = unsafe { slice_from_ptr_range(self.start, self.cursor) };
        self.commit();
        slice
    }
    /// # Safety
    ///
    /// `skip` must not exceed the number of uncommitted bytes (`self.pos()`).
    #[inline]
    pub unsafe fn slice_skip(&mut self, skip: usize) -> &'a [u8] {
        // SAFETY: panic on a skip past start.
        assert!(skip <= self.cursor as usize - self.start as usize);
        let head = unsafe { slice_from_ptr_range(self.start, self.cursor.sub(skip)) };
        self.commit();
        head
    }
    #[inline]
    pub fn commit(&mut self) { self.start = self.cursor; }
    /// # Safety
    ///
    /// `n` must be less than or equal to `self.len()`.
    #[inline]
    pub unsafe fn advance_and_commit(&mut self, n: usize) { unsafe { self.advance(n) }; self.commit(); }
    #[inline]
    pub fn as_ptr(&self) -> *const u8 { self.cursor }
    #[inline]
    pub fn start(&self) -> *const u8 { self.start }
    #[inline]
    pub fn end(&self) -> *const u8 { self.end }
    /// # Safety
    ///
    /// `ptr` must point within `[self.start(), self.end()]`.
    #[inline]
    pub unsafe fn set_cursor(&mut self, ptr: *const u8) {
        assert!(ptr >= self.start && ptr <= self.end);
        self.cursor = ptr;
    }
}
impl AsRef<[u8]> for Bytes<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] { unsafe { slice_from_ptr_range(self.cursor, self.end) } }
}
#[inline]
unsafe fn slice_from_ptr_range<'a>(start: *const u8, end: *const u8) -> &'a [u8] {
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}
impl Iterator for Bytes<'_> {
    type Item = u8;
    #[inline]
    fn next(&mut self) -> Option<u8> {
        if self.cursor < self.end { unsafe { let b = *self.cursor; self.bump(); Some(b) } } else { None }
    }
}
/// Internal benchmark helpers, not fit for public consumption.
#[doc(hidden)]
pub mod _benchable {
    pub use super::parse_method;
    pub use super::parse_uri;
    pub use super::parse_version;
    pub use super::Bytes;
}
/// Parse an HTTP version from a `Bytes` cursor, for benchmarks.
#[inline]
#[doc(hidden)]
pub fn parse_version(bytes: &mut Bytes) -> Result<u8> {
    let mut pos = 0usize;
    let res = scan::parse_version_at(bytes.as_ref(), &mut pos);
    if pos > 0 {
        unsafe { bytes.advance(pos); }
    } else if matches!(res, Err(Error::Version)) && bytes.len() >= 8 {
        unsafe { bytes.advance(8); }
    }
    res
}
/// Parse a method from a `Bytes` cursor, for benchmarks.
#[inline]
#[doc(hidden)]
pub fn parse_method<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
    let rem = bytes.as_ref();
    if let Some((_mlen, mws)) = crate::span::line::match_known_method(rem, 0) {
        unsafe { bytes.advance(mws); }
        let head = unsafe { bytes.slice_skip(1) };
        return Ok(Status::Complete(unsafe { core::str::from_utf8_unchecked(head) }));
    }
    if rem.is_empty() { return Ok(Status::Partial); }
    if !is_method_token(rem[0]) { return Err(Error::Token); }
    let mut p = 1usize;
    while p < rem.len() {
        let b = rem[p];
        if b == b' ' {
            unsafe { bytes.advance(p + 1); }
            let head = unsafe { bytes.slice_skip(1) };
            return Ok(Status::Complete(unsafe { core::str::from_utf8_unchecked(head) }));
        }
        if !is_method_token(b) { return Err(Error::Token); }
        p += 1;
    }
    Ok(Status::Partial)
}
/// Parse a URI from a `Bytes` cursor, for benchmarks.
#[inline]
#[doc(hidden)]
pub fn parse_uri<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
    let ptr = bytes.as_ptr();
    let len = bytes.len();
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    let feat = simd::runtime::feature_bits();
    match scan::scan_uri(slice, 0, feat) {
        scan::SpaceScan::Space(sp, has_high) => {
            if sp == 0 { return Err(Error::Token); }
            unsafe { bytes.advance(sp + 1); }
            let uri_slice: &'a [u8] = unsafe { core::slice::from_raw_parts(ptr, sp) };
            let uri = if has_high {
                match core::str::from_utf8(uri_slice) {
                    Ok(s) => s,
                    Err(_) => return Err(Error::Token),
                }
            } else {
                unsafe { core::str::from_utf8_unchecked(uri_slice) }
            };
            Ok(Status::Complete(uri))
        }
        scan::SpaceScan::Invalid(_) => Err(Error::Token),
        scan::SpaceScan::Eof => Ok(Status::Partial),
    }
}

// Range membership for the same tchar set, no table lookup:
// singletons ! | ~ plus the contiguous ranges #..' *..+ -.. . 0..9
// A..Z ^..z (^ _ ` a..z form one range, 0x5E..=0x7A).
// Test oracle only: an independent encoding of the same
// tchar set, cross-checked against the nibble shuffle and
// the table.
#[cfg(test)]
#[inline]
pub(crate) fn is_tchar_range(b: u8) -> bool { matches!(b, b'!' | b'#'..=b'\'' | b'*'..=b'+' | b'-'..=b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~') }
#[cfg(test)]
mod tests {
    use super::{Error, Request, Response, Status, EMPTY_HEADER, parse_chunk_size};

    const NUM_OF_HEADERS: usize = 4;

    macro_rules! req {
        ($name:ident, $buf:expr, |$arg:ident| $body:expr) => (
            req! {$name, $buf, Ok(Status::Complete($buf.len())), |$arg| $body }
        );
        ($name:ident, $buf:expr, $len:expr, |$arg:ident| $body:expr) => (
        #[test]
        fn $name() {
            let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
            let mut req = Request::new(&mut headers[..]);
            let status = req.parse($buf.as_ref());
            assert_eq!(status, $len);
            closure(req);

            fn closure($arg: Request) {
                $body
            }
        }
        )
    }

    req! {
        test_request_simple,
        b"GET / HTTP/1.1\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_simple_with_query_params,
        b"GET /thing?data=a HTTP/1.1\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/thing?data=a");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_simple_with_whatwg_query_params,
        b"GET /thing?data=a^ HTTP/1.1\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/thing?data=a^");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_headers,
        b"GET / HTTP/1.1\r\nHost: foo.com\r\nCookie: \r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 2);
            assert_eq!(req.headers[0].name, "Host");
            assert_eq!(req.headers[0].value, b"foo.com");
            assert_eq!(req.headers[1].name, "Cookie");
            assert_eq!(req.headers[1].value, b"");
        }
    }

    req! {
        test_request_headers_optional_whitespace,
        b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 2);
            assert_eq!(req.headers[0].name, "Host");
            assert_eq!(req.headers[0].value, b"foo.com");
            assert_eq!(req.headers[1].name, "Cookie");
            assert_eq!(req.headers[1].value, b"");
        }
    }

    req! {
        // test the scalar parsing
        test_request_header_value_htab_short,
        b"GET / HTTP/1.1\r\nUser-Agent: some\tagent\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 1);
            assert_eq!(req.headers[0].name, "User-Agent");
            assert_eq!(req.headers[0].value, b"some\tagent");
        }
    }

    req! {
        // test the sse42 parsing
        test_request_header_value_htab_med,
        b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 1);
            assert_eq!(req.headers[0].name, "User-Agent");
            assert_eq!(req.headers[0].value, b"1234567890some\tagent");
        }
    }

    req! {
        // test the avx2 parsing
        test_request_header_value_htab_long,
        b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\t1234567890agent1234567890\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 1);
            assert_eq!(req.headers[0].name, "User-Agent");
            assert_eq!(req.headers[0].value, &b"1234567890some\t1234567890agent1234567890"[..]);
        }
    }

    req! {
        // test the avx2 parsing
        test_request_header_no_space_after_colon,
        b"GET / HTTP/1.1\r\nUser-Agent:omg-no-space1234567890some1234567890agent1234567890\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 1);
            assert_eq!(req.headers[0].name, "User-Agent");
            assert_eq!(req.headers[0].value, &b"omg-no-space1234567890some1234567890agent1234567890"[..]);
        }
    }

    req! {
        test_request_headers_max,
        b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n",
        |req| {
            assert_eq!(req.headers.len(), NUM_OF_HEADERS);
        }
    }

    req! {
        test_request_multibyte,
        b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 2);
            assert_eq!(req.headers[0].name, "Host");
            assert_eq!(req.headers[0].value, b"foo.com");
            assert_eq!(req.headers[1].name, "User-Agent");
            assert_eq!(req.headers[1].value, b"\xe3\x81\xb2\xe3/1.0");
        }
    }

    // A single byte which is part of a method is not invalid
    req! {
        test_request_one_byte_method,
        b"G", Ok(Status::Partial),
        |_req| {}
    }

    // A subset of a method is a partial method, not invalid
    req! {
        test_request_partial_method,
        b"GE", Ok(Status::Partial),
        |_req| {}
    }

    // A method, without the delimiting space, is a partial request
    req! {
        test_request_method_no_delimiter,
        b"GET", Ok(Status::Partial),
        |_req| {}
    }

    // A partial read with just the method and
    // space results in a partial, rather than a token error from uri parsing.
    req! {
        test_request_method_only,
        b"GET ", Ok(Status::Partial),
        |_req| {}
    }

    req! {
        test_request_partial,
        b"GET / HTTP/1.1\r\n\r", Ok(Status::Partial),
        |_req| {}
    }

    req! {
        test_request_partial_version,
        b"GET / HTTP/1.", Ok(Status::Partial),
        |_req| {}
    }

    req! {
        test_request_method_path_no_delimiter,
        b"GET /", Ok(Status::Partial),
        |_req| {}
    }

    req! {
        test_request_method_path_only,
        b"GET / ", Ok(Status::Partial),
        |_req| {}
    }

    req! {
        test_request_partial_parses_headers_as_much_as_it_can,
        b"GET / HTTP/1.1\r\nHost: yolo\r\n",
        Ok(crate::Status::Partial),
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), NUM_OF_HEADERS); // doesn't slice since not Complete
            assert_eq!(req.headers[0].name, "Host");
            assert_eq!(req.headers[0].value, b"yolo");
        }
    }

    req! {
        test_request_newlines,
        b"GET / HTTP/1.1\nHost: foo.bar\n\n",
        |_r| {}
    }

    req! {
        test_request_empty_lines_prefix,
        b"\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_empty_lines_prefix_lf_only,
        b"\n\nGET / HTTP/1.1\n\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_path_backslash,
        b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n",
        |req| {
            assert_eq!(req.method.unwrap(), "GET");
            assert_eq!(req.path.unwrap(), "/\\?wayne\\=5");
            assert_eq!(req.version.unwrap(), 1);
            assert_eq!(req.headers.len(), 0);
        }
    }

    req! {
        test_request_with_invalid_token_delimiter,
        b"GET\n/ HTTP/1.1\r\nHost: foo.bar\r\n\r\n",
        Err(crate::Error::Token),
        |_r| {}
    }


    req! {
        test_request_with_invalid_but_short_version,
        b"GET / HTTP/1!",
        Err(crate::Error::Version),
        |_r| {}
    }

    req! {
        test_request_with_empty_method,
        b" / HTTP/1.1\r\n\r\n",
        Err(crate::Error::Token),
        |_r| {}
    }

    req! {
        test_request_with_empty_path,
        b"GET  HTTP/1.1\r\n\r\n",
        Err(crate::Error::Token),
        |_r| {}
    }

    req! {
        test_request_with_empty_method_and_path,
        b"  HTTP/1.1\r\n\r\n",
        Err(crate::Error::Token),
        |_r| {}
    }

    macro_rules! res {
        ($name:ident, $buf:expr, |$arg:ident| $body:expr) => (
            res! {$name, $buf, Ok(Status::Complete($buf.len())), |$arg| $body }
        );
        ($name:ident, $buf:expr, $len:expr, |$arg:ident| $body:expr) => (
        #[test]
        fn $name() {
            let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
            let mut res = Response::new(&mut headers[..]);
            let status = res.parse($buf.as_ref());
            assert_eq!(status, $len);
            closure(res);

            fn closure($arg: Response) {
                $body
            }
        }
        )
    }

    res! {
        test_response_simple,
        b"HTTP/1.1 200 OK\r\n\r\n",
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "OK");
        }
    }

    res! {
        test_response_newlines,
        b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n",
        |_r| {}
    }

    res! {
        test_response_reason_missing,
        b"HTTP/1.1 200 \r\n\r\n",
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "");
        }
    }

    res! {
        test_response_reason_missing_no_space,
        b"HTTP/1.1 200\r\n\r\n",
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "");
        }
    }

    res! {
        test_response_reason_missing_no_space_with_headers,
        b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n",
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "");
            assert_eq!(res.headers.len(), 1);
            assert_eq!(res.headers[0].name, "Foo");
            assert_eq!(res.headers[0].value, b"bar");
        }
    }

    res! {
        test_response_reason_with_space_and_tab,
        b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n",
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 101);
            assert_eq!(res.reason.unwrap(), "Switching Protocols\t");
        }
    }

    static RESPONSE_REASON_WITH_OBS_TEXT_BYTE: &[u8] = b"HTTP/1.1 200 X\xFFZ\r\n\r\n";
    res! {
        test_response_reason_with_obsolete_text_byte,
        RESPONSE_REASON_WITH_OBS_TEXT_BYTE,
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            // Empty string fallback in case of obs-text
            assert_eq!(res.reason.unwrap(), "");
        }
    }

    res! {
        test_response_reason_with_nul_byte,
        b"HTTP/1.1 200 \x00\r\n\r\n",
        Err(crate::Error::Status),
        |_res| {}
    }

    res! {
        test_response_version_missing_space,
        b"HTTP/1.1",
        Ok(Status::Partial),
        |_res| {}
    }

    res! {
        test_response_code_missing_space,
        b"HTTP/1.1 200",
        Ok(Status::Partial),
        |_res| {}
    }

    res! {
        test_response_partial_parses_headers_as_much_as_it_can,
        b"HTTP/1.1 200 OK\r\nServer: yolo\r\n",
        Ok(crate::Status::Partial),
        |res| {
            assert_eq!(res.version.unwrap(), 1);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "OK");
            assert_eq!(res.headers.len(), NUM_OF_HEADERS); // doesn't slice since not Complete
            assert_eq!(res.headers[0].name, "Server");
            assert_eq!(res.headers[0].value, b"yolo");
        }
    }

    res! {
        test_response_empty_lines_prefix_lf_only,
        b"\n\nHTTP/1.1 200 OK\n\n",
        |_res| {}
    }

    res! {
        test_response_no_cr,
        b"HTTP/1.0 200\nContent-type: text/html\n\n",
        |res| {
            assert_eq!(res.version.unwrap(), 0);
            assert_eq!(res.code.unwrap(), 200);
            assert_eq!(res.reason.unwrap(), "");
            assert_eq!(res.headers.len(), 1);
            assert_eq!(res.headers[0].name, "Content-type");
            assert_eq!(res.headers[0].value, b"text/html");
        }
    }

    /// Check all subset permutations of a partial request line with no headers
    #[test]
    fn partial_permutations() {
        let req_str = "GET / HTTP/1.1\r\n\r\n";
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut req = Request::new(&mut headers[..]);
        for i in 0..req_str.len() {
            let status = req.parse(&req_str.as_bytes()[..i]);
            assert_eq!(
                status,
                Ok(Status::Partial),
                "partial request line should return partial. \
                 Portion which failed: '{seg}' (below {i})",
                seg = &req_str[..i]
            );
        }
    }

    static RESPONSE_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON: &[u8] =
        b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials : true\r\nBread: baguette\r\n\r\n";

    #[test]
    fn test_forbid_response_with_whitespace_between_header_name_and_colon() {
        let mut headers = [EMPTY_HEADER; 2];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_with_whitespace_between_header_name_and_colon() {
        let mut headers = [EMPTY_HEADER; 2];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_spaces_after_header_name_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON);

        assert_eq!(result, Ok(Status::Complete(77)));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 2);
        assert_eq!(response.headers[0].name, "Access-Control-Allow-Credentials");
        assert_eq!(response.headers[0].value, &b"true"[..]);
        assert_eq!(response.headers[1].name, "Bread");
        assert_eq!(response.headers[1].value, &b"baguette"[..]);
    }

    #[test]
    fn test_ignore_header_line_with_whitespaces_after_header_name_in_response() {
        let mut headers = [EMPTY_HEADER; 2];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .ignore_invalid_headers_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON);

        assert_eq!(result, Ok(Status::Complete(77)));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Bread");
        assert_eq!(response.headers[0].value, &b"baguette"[..]);
    }

    static REQUEST_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON: &[u8] =
        b"GET / HTTP/1.1\r\nHost : localhost\r\n\r\n";

    #[test]
    fn test_forbid_request_with_whitespace_between_header_name_and_colon() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut request = Request::new(&mut headers[..]);
        let result = request.parse(REQUEST_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_ignore_header_line_with_whitespaces_after_header_name_in_request() {
        let mut headers = [EMPTY_HEADER; 2];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .ignore_invalid_headers_in_requests(true)
            .parse_request(&mut request, REQUEST_WITH_WHITESPACE_BETWEEN_HEADER_NAME_AND_COLON);

        assert_eq!(result, Ok(Status::Complete(36)));
    }

    static RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_START: &[u8] =
        b"HTTP/1.1 200 OK\r\nLine-Folded-Header: \r\n   \r\n hello there\r\n\r\n";

    #[test]
    fn test_forbid_response_with_obsolete_line_folding_at_start() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_START);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_with_obsolete_line_folding_at_start() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_obsolete_multiline_headers_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_START);

        assert_eq!(result, Ok(Status::Complete(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_START.len())));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Line-Folded-Header");
        assert_eq!(response.headers[0].value, &b"hello there"[..]);
    }

    static RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_END: &[u8] =
        b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello there\r\n   \r\n \r\n\r\n";

    #[test]
    fn test_forbid_response_with_obsolete_line_folding_at_end() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_END);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_with_obsolete_line_folding_at_end() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_obsolete_multiline_headers_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_END);

        assert_eq!(result, Ok(Status::Complete(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_AT_END.len())));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Line-Folded-Header");
        assert_eq!(response.headers[0].value, &b"hello there"[..]);
    }

    static RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_MIDDLE: &[u8] =
        b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello  \r\n \r\n there\r\n\r\n";

    #[test]
    fn test_forbid_response_with_obsolete_line_folding_in_middle() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_MIDDLE);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_with_obsolete_line_folding_in_middle() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_obsolete_multiline_headers_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_MIDDLE);

        assert_eq!(result, Ok(Status::Complete(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_MIDDLE.len())));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Line-Folded-Header");
        assert_eq!(response.headers[0].value, &b"hello  \r\n \r\n there"[..]);
    }

    static RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_EMPTY_HEADER: &[u8] =
        b"HTTP/1.1 200 OK\r\nLine-Folded-Header:   \r\n \r\n \r\n\r\n";

    #[test]
    fn test_forbid_response_with_obsolete_line_folding_in_empty_header() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_EMPTY_HEADER);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_with_obsolete_line_folding_in_empty_header() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_obsolete_multiline_headers_in_responses(true)
            .parse_response(&mut response, RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_EMPTY_HEADER);

        assert_eq!(result, Ok(Status::Complete(RESPONSE_WITH_OBSOLETE_LINE_FOLDING_IN_EMPTY_HEADER.len())));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Line-Folded-Header");
        assert_eq!(response.headers[0].value, &b""[..]);
    }

    #[test]
    fn test_chunk_size() {
        assert_eq!(parse_chunk_size(b"0\r\n"), Ok(Status::Complete((3, 0))));
        assert_eq!(parse_chunk_size(b"12\r\nchunk"), Ok(Status::Complete((4, 18))));
        assert_eq!(parse_chunk_size(b"3086d\r\n"), Ok(Status::Complete((7, 198765))));
        assert_eq!(parse_chunk_size(b"3735AB1;foo bar*\r\n"), Ok(Status::Complete((18, 57891505))));
        assert_eq!(parse_chunk_size(b"3735ab1 ; baz \r\n"), Ok(Status::Complete((16, 57891505))));
        assert_eq!(parse_chunk_size(b"77a65\r"), Ok(Status::Partial));
        assert_eq!(parse_chunk_size(b"ab"), Ok(Status::Partial));
        assert_eq!(parse_chunk_size(b"567f8a\rfoo"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"567f8a\rfoo"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"567xf8a\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"ffffffffffffffff\r\n"), Ok(Status::Complete((18, u64::MAX))));
        assert_eq!(parse_chunk_size(b"1ffffffffffffffff\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"Affffffffffffffff\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"fffffffffffffffff\r\n"), Err(crate::InvalidChunkSize));
        // Hardened against httparse: an empty size line is
        // not a zero chunk, and control bytes are not valid
        // inside a chunk extension.
        assert_eq!(parse_chunk_size(b"\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b";x\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"5;x\ny\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"5;\0\r\n"), Err(crate::InvalidChunkSize));
        assert_eq!(parse_chunk_size(b"5;x\x7f\r\n"), Err(crate::InvalidChunkSize));
    }

    static RESPONSE_WITH_MULTIPLE_SPACE_DELIMITERS: &[u8] =
        b"HTTP/1.1   200  OK\r\n\r\n";

    #[test]
    fn test_forbid_response_with_multiple_space_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_MULTIPLE_SPACE_DELIMITERS);

        assert_eq!(result, Err(crate::Error::Status));
    }

    #[test]
    fn test_allow_response_with_multiple_space_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .parse_response(&mut response, RESPONSE_WITH_MULTIPLE_SPACE_DELIMITERS);

        assert_eq!(result, Ok(Status::Complete(RESPONSE_WITH_MULTIPLE_SPACE_DELIMITERS.len())));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 0);
    }

    /// This is technically allowed by the spec, but we only support multiple spaces as an option,
    /// not stray `\r`s.
    static RESPONSE_WITH_WEIRD_WHITESPACE_DELIMITERS: &[u8] =
        b"HTTP/1.1 200\rOK\r\n\r\n";

    #[test]
    fn test_forbid_response_with_weird_whitespace_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_WEIRD_WHITESPACE_DELIMITERS);

        assert_eq!(result, Err(crate::Error::Status));
    }

    #[test]
    fn test_still_forbid_response_with_weird_whitespace_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .parse_response(&mut response, RESPONSE_WITH_WEIRD_WHITESPACE_DELIMITERS);
        assert_eq!(result, Err(crate::Error::Status));
    }

    static REQUEST_WITH_MULTIPLE_SPACE_DELIMITERS: &[u8] =
        b"GET  /    HTTP/1.1\r\n\r\n";

    #[test]
    fn test_forbid_request_with_multiple_space_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = request.parse(REQUEST_WITH_MULTIPLE_SPACE_DELIMITERS);

        assert_eq!(result, Err(crate::Error::Token));
    }

    #[test]
    fn test_allow_request_with_multiple_space_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_request_line_delimiters(true)
            .parse_request(&mut request, REQUEST_WITH_MULTIPLE_SPACE_DELIMITERS);

        assert_eq!(result, Ok(Status::Complete(REQUEST_WITH_MULTIPLE_SPACE_DELIMITERS.len())));
        assert_eq!(request.method.unwrap(), "GET");
        assert_eq!(request.path.unwrap(), "/");
        assert_eq!(request.version.unwrap(), 1);
        assert_eq!(request.headers.len(), 0);
    }

    /// This is technically allowed by the spec, but we only support multiple spaces as an option,
    /// not stray `\r`s.
    static REQUEST_WITH_WEIRD_WHITESPACE_DELIMITERS: &[u8] =
        b"GET\r/\rHTTP/1.1\r\n\r\n";

    #[test]
    fn test_forbid_request_with_weird_whitespace_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = request.parse(REQUEST_WITH_WEIRD_WHITESPACE_DELIMITERS);

        assert_eq!(result, Err(crate::Error::Token));
    }

    #[test]
    fn test_still_forbid_request_with_weird_whitespace_delimiters() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_request_line_delimiters(true)
            .parse_request(&mut request, REQUEST_WITH_WEIRD_WHITESPACE_DELIMITERS);
        assert_eq!(result, Err(crate::Error::Token));
    }

    static REQUEST_WITH_MULTIPLE_SPACES_AND_BAD_PATH: &[u8] = b"GET   /foo ohno HTTP/1.1\r\n\r\n";

    #[test]
    fn test_request_with_multiple_spaces_and_bad_path() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_request_line_delimiters(true)
            .parse_request(&mut request, REQUEST_WITH_MULTIPLE_SPACES_AND_BAD_PATH);
        assert_eq!(result, Err(crate::Error::Version));
    }

    // This test ensure there is an error when there is a DEL character in the path
    // since we allow all char from 0x21 code except DEL, this test ensure that DEL
    // is not allowed in the path
    static REQUEST_WITH_DEL_IN_PATH: &[u8] = b"GET   /foo\x7Fohno HTTP/1.1\r\n\r\n";

    #[test]
    fn test_request_with_del_in_path() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_request_line_delimiters(true)
            .parse_request(&mut request, crate::tests::REQUEST_WITH_DEL_IN_PATH);
        assert_eq!(result, Err(crate::Error::Token));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_all_utf8_char_in_paths() {
        // two code points
        for i in 128..256 {
            for j in 128..256 {
                let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                let mut request = Request::new(&mut headers[..]);
                let bytes = [i as u8, j as u8];

                match core::str::from_utf8(&bytes) {
                    Ok(s) => {
                        let first_line = format!("GET /{} HTTP/1.1\r\n\r\n", s);
                        let result = crate::ParserConfig::default()
                            .allow_multiple_spaces_in_request_line_delimiters(true)
                            .parse_request(&mut request, first_line.as_bytes());

                        assert_eq!(result, Ok(Status::Complete(20)), "failed for utf8 char i: {}, j: {}", i, j);
                    },
                    Err(_) => {
                        let mut first_line = b"GET /".to_vec();
                        first_line.extend(&bytes);
                        first_line.extend(b" HTTP/1.1\r\n\r\n");

                        let result = crate::ParserConfig::default()
                            .allow_multiple_spaces_in_request_line_delimiters(true)
                            .parse_request(&mut request, first_line.as_slice());

                        assert_eq!(result, Err(crate::Error::Token), "failed for utf8 char i: {}, j: {}", i, j);
                    },
                };

                // three code points starting from 0xe0
                if i < 0xe0 {
                    continue;
                }

                for k in 128..256 {
                    let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                    let mut request = Request::new(&mut headers[..]);
                    let bytes = [i as u8, j as u8, k as u8];

                    match core::str::from_utf8(&bytes) {
                        Ok(s) => {
                            let first_line = format!("GET /{} HTTP/1.1\r\n\r\n", s);
                            let result = crate::ParserConfig::default()
                                .allow_multiple_spaces_in_request_line_delimiters(true)
                                .parse_request(&mut request, first_line.as_bytes());

                            assert_eq!(result, Ok(Status::Complete(21)), "failed for utf8 char i: {}, j: {}, k: {}", i, j, k);
                        },
                        Err(_) => {
                            let mut first_line = b"GET /".to_vec();
                            first_line.extend(&bytes);
                            first_line.extend(b" HTTP/1.1\r\n\r\n");

                            let result = crate::ParserConfig::default()
                                .allow_multiple_spaces_in_request_line_delimiters(true)
                                .parse_request(&mut request, first_line.as_slice());

                            assert_eq!(result, Err(crate::Error::Token), "failed for utf8 char i: {}, j: {}, k: {}", i, j, k);
                        },
                    };

                    // four code points starting from 0xf0
                    if i < 0xf0 {
                        continue;
                    }

                    for l in 128..256 {
                        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                        let mut request = Request::new(&mut headers[..]);
                        let bytes = [i as u8, j as u8, k as u8, l as u8];

                        match core::str::from_utf8(&bytes) {
                            Ok(s) => {
                                let first_line = format!("GET /{} HTTP/1.1\r\n\r\n", s);
                                let result = crate::ParserConfig::default()
                                    .allow_multiple_spaces_in_request_line_delimiters(true)
                                    .parse_request(&mut request, first_line.as_bytes());

                                assert_eq!(result, Ok(Status::Complete(22)), "failed for utf8 char i: {}, j: {}, k: {}, l: {}", i, j, k, l);
                            },
                            Err(_) => {
                                let mut first_line = b"GET /".to_vec();
                                first_line.extend(&bytes);
                                first_line.extend(b" HTTP/1.1\r\n\r\n");

                                let result = crate::ParserConfig::default()
                                    .allow_multiple_spaces_in_request_line_delimiters(true)
                                    .parse_request(&mut request, first_line.as_slice());

                                assert_eq!(result, Err(crate::Error::Token), "failed for utf8 char i: {}, j: {}, k: {}, l: {}", i, j, k, l);
                            },
                        };
                    }
                }
            }
        }
    }

    static RESPONSE_WITH_SPACES_IN_CODE: &[u8] = b"HTTP/1.1 99 200 OK\r\n\r\n";

    #[test]
    fn test_response_with_spaces_in_code() {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .parse_response(&mut response, RESPONSE_WITH_SPACES_IN_CODE);
        assert_eq!(result, Err(crate::Error::Status));
    }

    fn assert_resp_cfg(cfg: &crate::ParserConfig, input: &[u8], expected: crate::Result<usize>, expected_headers: &[(&str, &[u8])]) {
        let mut headers = [EMPTY_HEADER; 2];
        let mut response = Response::new(&mut headers[..]);
        assert_eq!(cfg.parse_response(&mut response, input), expected);
        if expected.is_ok() && !expected_headers.is_empty() {
            assert_eq!(response.version.unwrap(), 1);
            assert_eq!(response.code.unwrap(), 200);
            assert_eq!(response.reason.unwrap(), "OK");
            assert_eq!(response.headers.len(), expected_headers.len());
            for (h, &(name, val)) in response.headers.iter().zip(expected_headers) {
                assert_eq!(h.name, name);
                assert_eq!(h.value, val);
            }
        }
    }

    fn assert_req_cfg(cfg: &crate::ParserConfig, input: &[u8], expected: crate::Result<usize>, expected_headers: &[(&str, &[u8])]) {
        let mut headers = [EMPTY_HEADER; 2];
        let mut request = Request::new(&mut headers[..]);
        assert_eq!(cfg.parse_request(&mut request, input), expected);
        if expected.is_ok() && !expected_headers.is_empty() {
            assert_eq!(request.version.unwrap(), 1);
            assert_eq!(request.method.unwrap(), "GET");
            assert_eq!(request.path.unwrap(), "/");
            assert_eq!(request.headers.len(), expected_headers.len());
            for (h, &(name, val)) in request.headers.iter().zip(expected_headers) {
                assert_eq!(h.name, name);
                assert_eq!(h.value, val);
            }
        }
    }

    #[test]
    fn test_response_with_empty_header_name() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(crate::ParserConfig::default().allow_spaces_after_header_name_in_responses(true), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(45)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_request_with_empty_header_name() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n: hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(44)), &[]);
    }

    #[test]
    fn test_request_with_whitespace_between_header_name_and_colon() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials  : true\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(crate::ParserConfig::default().allow_spaces_after_header_name_in_responses(true), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), REQUEST, Err(crate::Error::HeaderName), &[]);
    }

    #[test]
    fn test_response_with_invalid_char_between_header_name_and_colon() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(crate::ParserConfig::default().allow_spaces_after_header_name_in_responses(true), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(79)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_request_with_invalid_char_between_header_name_and_colon() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(78)), &[]);
    }

    #[test]
    fn test_ignore_header_line_with_missing_colon_in_response() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(70)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_ignore_header_line_with_missing_colon_in_request() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(69)), &[]);
    }

    #[test]
    fn test_response_header_with_missing_colon_with_folding() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(
            crate::ParserConfig::default()
                .allow_obsolete_multiline_headers_in_responses(true)
                .allow_spaces_after_header_name_in_responses(true),
            RESPONSE,
            Err(crate::Error::HeaderName),
            &[],
        );
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(81)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_request_header_with_missing_colon_with_folding() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(80)), &[]);
    }

    #[test]
    fn test_response_header_with_nul_in_header_name() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Err(crate::Error::HeaderName), &[]);
    }

    #[test]
    fn test_request_header_with_nul_in_header_name() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Err(crate::Error::HeaderName), &[]);
    }

    #[test]
    fn test_header_with_cr_in_header_name() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Err(crate::Error::HeaderName), &[]);

        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderName), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Err(crate::Error::HeaderName), &[]);
    }

    #[test]
    fn test_header_with_nul_in_whitespace_before_colon() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(crate::ParserConfig::default().allow_spaces_after_header_name_in_responses(true), RESPONSE, Err(crate::Error::HeaderName), &[]);
        assert_resp_cfg(
            crate::ParserConfig::default()
                .allow_spaces_after_header_name_in_responses(true)
                .ignore_invalid_headers_in_responses(true),
            RESPONSE,
            Err(crate::Error::HeaderName),
            &[],
        );

        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Err(crate::Error::HeaderName), &[]);
    }

    #[test]
    fn test_header_with_nul_in_value() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderValue), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Err(crate::Error::HeaderValue), &[]);

        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderValue), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Err(crate::Error::HeaderValue), &[]);
    }

    #[test]
    fn test_header_with_invalid_char_in_value() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderValue), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(78)), &[("Bread", b"baguette")]);

        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderValue), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(77)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_header_with_invalid_char_in_value_with_folding() {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&crate::ParserConfig::default(), RESPONSE, Err(crate::Error::HeaderValue), &[]);
        assert_resp_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_responses(true), RESPONSE, Ok(Status::Complete(88)), &[("Bread", b"baguette")]);

        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&crate::ParserConfig::default(), REQUEST, Err(crate::Error::HeaderValue), &[]);
        assert_req_cfg(crate::ParserConfig::default().ignore_invalid_headers_in_requests(true), REQUEST, Ok(Status::Complete(87)), &[("Bread", b"baguette")]);
    }

    #[test]
    fn test_method_within_buffer() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

        let mut headers = [EMPTY_HEADER; 0];
        let mut request = Request::new(&mut headers[..]);

        crate::ParserConfig::default()
            .parse_request(&mut request, REQUEST)
            .unwrap();

        // SAFETY: will not wrap
        let buf_end = unsafe { REQUEST.as_ptr().add(REQUEST.len()) };
        // Check that the method str is within the buffer
        let method = request.method.unwrap();
        assert!(REQUEST.as_ptr() <= method.as_ptr());
        assert!(method.as_ptr() <= buf_end);
    }

     static RESPONSE_WITH_SPACE_BEFORE_FIRST_HEADER: &[u8] =
        b"HTTP/1.1 200 OK\r\n Space-Before-Header: hello there\r\n\r\n";

    #[test]
    fn test_forbid_response_with_space_before_first_header() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = response.parse(RESPONSE_WITH_SPACE_BEFORE_FIRST_HEADER);

        assert_eq!(result, Err(crate::Error::HeaderName));
    }

    #[test]
    fn test_allow_response_response_with_space_before_first_header() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .allow_space_before_first_header_name(true)
            .parse_response(&mut response, RESPONSE_WITH_SPACE_BEFORE_FIRST_HEADER);

        assert_eq!(
            result,
            Ok(Status::Complete(
                RESPONSE_WITH_SPACE_BEFORE_FIRST_HEADER.len()
            ))
        );
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "Space-Before-Header");
        assert_eq!(response.headers[0].value, &b"hello there"[..]);
    }

    #[test]
    fn test_no_space_after_colon() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut response = Response::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .parse_response(&mut response, b"HTTP/1.1 200 OK\r\nfoo:bar\r\n\r\n");

        assert_eq!(result, Ok(Status::Complete(28)));
        assert_eq!(response.version.unwrap(), 1);
        assert_eq!(response.code.unwrap(), 200);
        assert_eq!(response.reason.unwrap(), "OK");
        assert_eq!(response.headers.len(), 1);
        assert_eq!(response.headers[0].name, "foo");
        assert_eq!(response.headers[0].value, &b"bar"[..]);
    }

    #[test]
    fn test_request_with_leading_space() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .parse_request(&mut request, b" GET / HTTP/1.1\r\nfoo:bar\r\n\r\n");

        assert_eq!(result, Err(Error::Token));
    }

    #[test]
    fn test_request_with_invalid_method() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut request = Request::new(&mut headers[..]);
        let result = crate::ParserConfig::default()
            .parse_request(&mut request, b"P()ST / HTTP/1.1\r\nfoo:bar\r\n\r\n");

        assert_eq!(result, Err(Error::Token));
    }

    #[test]
    fn test_utf8_in_path_ok() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut request = Request::new(&mut headers[..]);

        let result = crate::ParserConfig::default().parse_request(&mut request, b"GET /test?post=I\xE2\x80\x99msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n");

        assert_eq!(result, Ok(Status::Complete(67)));
        assert_eq!(request.version.unwrap(), 1);
        assert_eq!(request.method.unwrap(), "GET");
        assert_eq!(request.path.unwrap(), "/test?post=I’msorryIforkedyou");
        assert_eq!(request.headers.len(), 1);
        assert_eq!(request.headers[0].name, "Host");
        assert_eq!(request.headers[0].value, &b"example.org"[..]);
    }

    #[test]
    fn test_bad_utf8_in_path() {
        let mut headers = [EMPTY_HEADER; 1];
        let mut request = Request::new(&mut headers[..]);

        let result = crate::ParserConfig::default().parse_request(&mut request, b"GET /test?post=I\xE2msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n");

        assert_eq!(result, Err(crate::Error::Token));
    }

    #[test]
    fn test_scan_uri_swar_avx2_parity_and_utf8() {
        let feat_rt = crate::simd::runtime::feature_bits();
        let mut uris: std::vec::Vec<std::vec::Vec<u8>> = std::vec![
            b"/ HTTP/1.1\r\n".to_vec(),
            b"/inde HTTP/1.1\r\n".to_vec(),
            b"/1234567 HTTP/1.1\r\n".to_vec(),
            b"/12345678 HTTP/1.1\r\n".to_vec(),
            b"/123456789012345 HTTP/1.1\r\n".to_vec(),
            b"/1234567890123456 HTTP/1.1\r\n".to_vec(),
            b"/wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n".to_vec(),
            b"/utf8-\xE2\x80\x99-short HTTP/1.1\r\n".to_vec(),
            b"/bad\x7furi HTTP/1.1\r\n".to_vec(),
            b"/bad\x01uri HTTP/1.1\r\n".to_vec(),
            b"/truncated-no-space".to_vec(),
        ];
        // Boundary lengths (31, 32, 63, 64, 100) with UTF-8 in prefix, middle, and tail
        for n in [31usize, 32, 63, 64, 100] {
            let mut v = vec![b'a'; n];
            v[0] = b'/';
            v.extend_from_slice(b" HTTP/1.1\r\n");
            uris.push(v.clone());

            let mut u = v.clone();
            let mid = n - 4;
            u[mid] = 0xE2;
            u[mid + 1] = 0x80;
            u[mid + 2] = 0x99;
            uris.push(u);
        }
        for uri in &uris {
            let mut buf = b"GET ".to_vec();
            buf.extend_from_slice(uri);
            let r_swar = crate::scan::scan_uri(&buf, 4, 0);
            let r_rt = crate::scan::scan_uri(&buf, 4, feat_rt);
            match (r_swar, r_rt) {
                (crate::scan::SpaceScan::Space(a, ha), crate::scan::SpaceScan::Space(b, hb)) => {
                    assert_eq!((a, ha), (b, hb), "URI Space mismatch on {:?}", buf);
                }
                (crate::scan::SpaceScan::Invalid(()), crate::scan::SpaceScan::Invalid(())) => {}
                (crate::scan::SpaceScan::Eof, crate::scan::SpaceScan::Eof) => {}
                _ => panic!("URI scan variant mismatch on {:?}", buf),
            }
        }
    }

    #[test]
    fn test_request_fast_paths_version_and_newline_errors() {
        // Bad version in 10-byte fast path -> Error::Version, version remains None
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(req.parse(b"GET / HTTP/1.2\r\nHost: a\r\n\r\n"), Err(Error::Version));
        assert_eq!(req.version, None);

        // Bad newline after valid version in 10-byte fast path -> Error::NewLine, version is Some(1)
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(req.parse(b"GET / HTTP/1.1\rXHost: a\r\n\r\n"), Err(Error::NewLine));
        assert_eq!(req.version, Some(1));

        // LF-only after valid version in 10-byte fast path
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        let buf = b"GET / HTTP/1.0\nHost: a\n\n";
        assert_eq!(req.parse(buf), Ok(Status::Complete(buf.len())));
        assert_eq!(req.method, Some("GET"));
        assert_eq!(req.version, Some(0));
        assert_eq!(req.headers.len(), 1);
    }

    #[test]
    fn test_response_fast_paths_200_ok_and_long_reason() {
        // Fast path HTTP/1.1 200 OK\r\n: verify reason slice points inside buf
        let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(buf), Ok(Status::Complete(buf.len())));
        assert_eq!(resp.version, Some(1));
        assert_eq!(resp.code, Some(200));
        assert_eq!(resp.reason, Some("OK"));
        let rptr = resp.reason.unwrap().as_ptr();
        assert!(rptr >= buf.as_ptr() && rptr < unsafe { buf.as_ptr().add(buf.len()) });
        assert_eq!(resp.headers.len(), 1);

        // Long ASCII reason (>= 16B) continues from reason_start + 16
        let long_ok = b"HTTP/1.1 500 Internal Server Error Extended Reason Phrase\r\nContent-Length: 0\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(long_ok), Ok(Status::Complete(long_ok.len())));
        assert_eq!(resp.reason, Some("Internal Server Error Extended Reason Phrase"));

        // Long reason with obs-text (>= 0x80) in first 16 bytes -> has_h preserved -> reason is ""
        let long_hi_prefix = b"HTTP/1.1 200 \x80bcdefghijklmnopqrstuvwxyz0123456789\r\nContent-Length: 0\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(long_hi_prefix), Ok(Status::Complete(long_hi_prefix.len())));
        assert_eq!(resp.reason, Some(""));

        // Long reason with obs-text (>= 0x80) after byte 16 -> tail_high detected -> reason is ""
        let long_hi_tail = b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x80z0123456789\r\nContent-Length: 0\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(long_hi_tail), Ok(Status::Complete(long_hi_tail.len())));
        assert_eq!(resp.reason, Some(""));

        // Long reason with invalid control byte after byte 16 -> Error::Status
        let long_bad = b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x00z0123456789\r\nContent-Length: 0\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(long_bad), Err(Error::Status));

        // Common non-200 status lines (404, 301, 500)
        for &(line, code, reason) in &[
            (&b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"[..], 404u16, "Not Found"),
            (&b"HTTP/1.1 301 Moved Permanently\r\nLocation: /new\r\n\r\n"[..], 301u16, "Moved Permanently"),
            (&b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..], 500u16, "Internal Server Error"),
        ] {
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(line), Ok(Status::Complete(line.len())));
            assert_eq!(resp.version, Some(1));
            assert_eq!(resp.code, Some(code));
            assert_eq!(resp.reason, Some(reason));
            assert_eq!(resp.headers.len(), 1);
        }

        // Empty reason phrases (with space, without space, LF-only)
        for &buf in &[
            &b"HTTP/1.1 204 \r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 204\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 204\nContent-Length: 0\n\n"[..],
            &b"HTTP/1.1 204 \nContent-Length: 0\n\n"[..],
        ] {
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(buf), Ok(Status::Complete(buf.len())));
            assert_eq!(resp.code, Some(204));
            assert_eq!(resp.reason, Some(""));
            assert_eq!(resp.headers.len(), 1);
        }

        // HTAB inside reason phrase (short and across 8B/64B boundaries)
        for reason_bytes in [
            b"Not\tFound".to_vec(),
            b"1234567\t890".to_vec(),
            [vec![b'A'; 63], vec![b'\t'], vec![b'B'; 72]].concat(),
        ] {
            let mut buf = b"HTTP/1.1 404 ".to_vec();
            buf.extend_from_slice(&reason_bytes);
            buf.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(&buf), Ok(Status::Complete(buf.len())));
            assert_eq!(resp.reason, Some(core::str::from_utf8(&reason_bytes).unwrap()));
        }

        // obs-text (>= 0x80) across 8B and 64B boundaries (SWAR prefix, AVX2 tail, scalar tail)
        for &(total_len, obs_pos) in &[
            (1usize, 0usize),
            (8, 0),
            (8, 7),
            (9, 8),
            (64, 63),
            (65, 64),
            (140, 5),
            (140, 64),
            (140, 100),
            (140, 139),
        ] {
            let mut buf = b"HTTP/1.1 200 ".to_vec();
            let mut reason_bytes = vec![b'r'; total_len];
            reason_bytes[obs_pos] = 0x80;
            buf.extend_from_slice(&reason_bytes);
            buf.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(&buf), Ok(Status::Complete(buf.len())));
            assert_eq!(resp.reason, Some(""));
        }

        // Lone CR (followed by non-LF -> Error::Status; truncated at CR -> Partial)
        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(b"HTTP/1.1 404 Not Found\rX\r\n\r\n"), Err(Error::Status));

        let mut hs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp.parse(b"HTTP/1.1 404 Not Found\r"), Ok(Status::Partial));

        // Invalid control bytes and DEL across SWAR/AVX2/tail positions -> Error::Status
        for &bad_byte in &[0x00u8, 0x08, 0x0b, 0x1f, 0x7f] {
            for &(total_len, bad_pos) in &[(4usize, 2usize), (10, 7), (10, 9), (140, 63), (140, 100), (140, 139)] {
                let mut buf = b"HTTP/1.1 500 ".to_vec();
                let mut reason_bytes = vec![b'x'; total_len];
                reason_bytes[bad_pos] = bad_byte;
                buf.extend_from_slice(&reason_bytes);
                buf.extend_from_slice(b"\r\n\r\n");
                let mut hs = [EMPTY_HEADER; 4];
                let mut resp = Response::new(&mut hs);
                assert_eq!(
                    resp.parse(&buf),
                    Err(Error::Status),
                    "expected Error::Status for byte=0x{:02x} len={} pos={}",
                    bad_byte,
                    total_len,
                    bad_pos
                );
            }
        }

        // Truncated mid-reason -> Status::Partial
        for &trunc in &[
            &b"HTTP/1.1 404 "[..],
            &b"HTTP/1.1 404 Not"[..],
            &b"HTTP/1.1 500 Internal Server Error"[..],
        ] {
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(trunc), Ok(Status::Partial));
        }

        // Direct scan_value SWAR (feat=0) vs runtime AVX2 parity
        let feat_rt = crate::simd::runtime::feature_bits();
        for len in [0usize, 1, 7, 8, 9, 31, 32, 63, 64, 65, 128, 150] {
            let mut buf = b"HTTP/1.1 200 ".to_vec();
            buf.resize(buf.len() + len, b'a');
            buf.extend_from_slice(b"\r\n");
            let check = |b: &[u8]| {
                let (s0, h0) = crate::scan::scan_value(b, 13, 0, true);
                let (s1, h1) = crate::scan::scan_value(b, 13, feat_rt, true);
                assert_eq!(h0, h1, "high mismatch on {:?}", b);
                match (s0, s1) {
                    (crate::scan::ValueScan::Eol(p0, c0), crate::scan::ValueScan::Eol(p1, c1)) => {
                        assert_eq!((p0, c0), (p1, c1));
                    }
                    (crate::scan::ValueScan::Invalid(()), crate::scan::ValueScan::Invalid(())) => {}
                    (crate::scan::ValueScan::Eof, crate::scan::ValueScan::Eof) => {}
                    _ => panic!("scan_value variant mismatch on {:?}", b),
                }
            };
            check(&buf);
            if len > 0 {
                let mut obs = buf.clone();
                obs[13 + len - 1] = 0x80;
                check(&obs);
                let mut del = buf.clone();
                del[13 + len / 2] = 0x7f;
                check(&del);
            }
            check(&buf[..13 + len]);
        }
    }

    #[test]
    fn test_parser_config_decoupled_simd_parity() {
        // multi_req stays on header SIMD path and matches strict semantics
        let mut req_cfg = crate::ParserConfig::default();
        req_cfg.allow_multiple_spaces_in_request_line_delimiters(true);
        let req_buf = b"GET   /multi-space   HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut hs);
        assert_eq!(req_cfg.parse_request(&mut req, req_buf), Ok(Status::Complete(req_buf.len())));
        assert_eq!(req.method, Some("GET"));
        assert_eq!(req.path, Some("/multi-space"));
        assert_eq!(req.version, Some(1));
        assert_eq!(req.headers.len(), 3);
        assert_eq!(req.headers[0].name, "Host");
        assert_eq!(req.headers[0].value, b"example.com");

        // multi_resp stays on header SIMD path and matches strict semantics
        let mut resp_cfg = crate::ParserConfig::default();
        resp_cfg.allow_multiple_spaces_in_response_status_delimiters(true);
        let resp_buf = b"HTTP/1.1   404   Not Found\r\nServer: marb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp_cfg.parse_response(&mut resp, resp_buf), Ok(Status::Complete(resp_buf.len())));
        assert_eq!(resp.version, Some(1));
        assert_eq!(resp.code, Some(404));
        assert_eq!(resp.reason, Some("Not Found"));
        assert_eq!(resp.headers.len(), 3);

        // space_before_first stays on header SIMD path: leading SP/HTAB before header 0 allowed,
        // empty headers after spaces allowed, spaces-only is Partial, leading space on header 2 rejected.
        let mut sbf_cfg = crate::ParserConfig::default();
        sbf_cfg.allow_space_before_first_header_name(true);

        let req_sbf = b"GET / HTTP/1.1\r\n \t Host: example.com\r\nAccept: */*\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut hs);
        assert_eq!(sbf_cfg.parse_request(&mut req, req_sbf), Ok(Status::Complete(req_sbf.len())));
        assert_eq!(req.headers.len(), 2);
        assert_eq!(req.headers[0].name, "Host");

        let resp_sbf = b"HTTP/1.1 200 OK\r\n  Content-Length: 0\r\nServer: marb\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut hs);
        assert_eq!(sbf_cfg.parse_response(&mut resp, resp_sbf), Ok(Status::Complete(resp_sbf.len())));
        assert_eq!(resp.headers.len(), 2);
        assert_eq!(resp.headers[0].name, "Content-Length");

        let req_empty_after_ws = b"GET / HTTP/1.1\r\n \t \r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(
            sbf_cfg.parse_request(&mut req, req_empty_after_ws),
            Ok(Status::Complete(req_empty_after_ws.len()))
        );
        assert_eq!(req.headers.len(), 0);

        let req_ws_only = b"GET / HTTP/1.1\r\n     \t  ";
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(sbf_cfg.parse_request(&mut req, req_ws_only), Ok(Status::Partial));

        let req_bad_second = b"GET / HTTP/1.1\r\n Host: example.com\r\n Second: bad\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(sbf_cfg.parse_request(&mut req, req_bad_second), Err(Error::HeaderName));
    }

    #[test]
    fn test_struct_reuse_clears_stale_fields_on_partial_and_err() {
        // Request reuse: populated -> Partial (empty / mid-line) and Err (bad token / bad version)
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        let ok_req = b"POST /items HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        assert_eq!(req.parse(ok_req), Ok(Status::Complete(ok_req.len())));
        assert_eq!(req.method, Some("POST"));
        assert_eq!(req.path, Some("/items"));
        assert_eq!(req.version, Some(1));
        assert_eq!(req.headers.len(), 2);

        // Reuse on Partial after method only: stale path & version must be cleared, headers restored
        assert_eq!(req.parse(b"GET /par"), Ok(Status::Partial));
        assert_eq!(req.method, Some("GET"));
        assert_eq!(req.path, None);
        assert_eq!(req.version, None);
        assert_eq!(req.headers.len(), 2);

        // Reuse on Err at start: all stale fields must be cleared
        assert_eq!(req.parse(b"BAD\x00 / HTTP/1.1\r\n\r\n"), Err(Error::Token));
        assert_eq!(req.method, None);
        assert_eq!(req.path, None);
        assert_eq!(req.version, None);
        assert_eq!(req.headers.len(), 2);

        // Reuse via ParserConfig on Err after path: version must be cleared
        let cfg = crate::ParserConfig::default();
        assert_eq!(cfg.parse_request(&mut req, b"PUT /ok HTTP/9.9\r\n\r\n"), Err(Error::Version));
        assert_eq!(req.method, Some("PUT"));
        assert_eq!(req.path, Some("/ok"));
        assert_eq!(req.version, None);
        assert_eq!(req.headers.len(), 2);

        // Response reuse: populated -> Partial and Err
        let mut rhs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut rhs);
        let ok_resp = b"HTTP/1.1 200 OK\r\nServer: m\r\n\r\n";
        assert_eq!(resp.parse(ok_resp), Ok(Status::Complete(ok_resp.len())));
        assert_eq!(resp.version, Some(1));
        assert_eq!(resp.code, Some(200));
        assert_eq!(resp.reason, Some("OK"));
        assert_eq!(resp.headers.len(), 1);

        // Reuse on Partial after version only: stale code & reason must be cleared
        assert_eq!(resp.parse(b"HTTP/1.0 20"), Ok(Status::Partial));
        assert_eq!(resp.version, Some(0));
        assert_eq!(resp.code, None);
        assert_eq!(resp.reason, None);
        assert_eq!(resp.headers.len(), 1);

        // Reuse on Err at start: all stale fields must be cleared
        assert_eq!(resp.parse(b"BAD/1.1 200 OK\r\n\r\n"), Err(Error::Version));
        assert_eq!(resp.version, None);
        assert_eq!(resp.code, None);
        assert_eq!(resp.reason, None);
        assert_eq!(resp.headers.len(), 1);

        // Reuse via ParserConfig on Err at status code: stale reason must be cleared
        assert_eq!(cfg.parse_response(&mut resp, b"HTTP/1.1 20X OK\r\n\r\n"), Err(Error::Status));
        assert_eq!(resp.version, Some(1));
        assert_eq!(resp.code, None);
        assert_eq!(resp.reason, None);
        assert_eq!(resp.headers.len(), 1);
    }
}
