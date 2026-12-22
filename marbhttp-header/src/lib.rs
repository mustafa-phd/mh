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
mod headers;
use headers::{parse_request_core, parse_response_core};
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
    fn to_cfg_req(&self) -> headers::Cfg {
        headers::Cfg { spaces_after_name: false, folding: false, space_before_first: self.allow_space_before_first_header_name, ignore: self.ignore_invalid_headers_in_requests, multi_req: self.allow_multiple_spaces_in_request_line_delimiters, multi_resp: false }
    }
    fn to_cfg_resp(&self) -> headers::Cfg {
        headers::Cfg { spaces_after_name: self.allow_spaces_after_header_name_in_responses, folding: self.allow_obsolete_multiline_headers_in_responses, space_before_first: self.allow_space_before_first_header_name, ignore: self.ignore_invalid_headers_in_responses, multi_req: false, multi_resp: self.allow_multiple_spaces_in_response_status_delimiters }
    }
}
#[inline(always)]
fn finish_headers<'h, 'b>(
    headers: &mut &'h mut [Header<'b>],
    dst_len: usize,
    res: Result<(usize, usize)>,
) -> Result<usize> {
    match res {
        Ok(Status::Complete((pos, count))) => {
            debug_assert!(count <= dst_len);
            let _ = dst_len;
            let orig = core::mem::take(headers);
            // SAFETY: all header parsers guarantee count <= dst_len == orig.len().
            *headers = unsafe { orig.get_unchecked_mut(..count) };
            Ok(Status::Complete(pos))
        }
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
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
            debug_assert!(count <= dst_len);
            let _ = dst_len;
            // SAFETY: all header parsers initialize 0..count with count <= dst_len.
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
    fn parse_impl<const DEFAULT_CFG: bool>(&mut self, buf: &'b [u8], cfg: headers::Cfg) -> Result<usize> {
        let dst_ptr = self.headers.as_mut_ptr();
        let dst_len = self.headers.len();
        let res = parse_request_core::<DEFAULT_CFG>(
            &mut self.method,
            &mut self.path,
            &mut self.version,
            buf,
            cfg,
            simd::feature_bits(),
            (dst_ptr, dst_len),
        );
        finish_headers(&mut self.headers, dst_len, res)
    }
    #[inline(always)]
    fn parse_uninit_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: headers::Cfg,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
        let dst_ptr = headers.as_mut_ptr() as *mut Header<'b>;
        let dst_len = headers.len();
        let res = parse_request_core::<DEFAULT_CFG>(
            &mut self.method,
            &mut self.path,
            &mut self.version,
            buf,
            cfg,
            simd::feature_bits(),
            (dst_ptr, dst_len),
        );
        finish_uninit_headers(&mut self.headers, dst_ptr, dst_len, res)
    }
    /// Try to parse a buffer of bytes into the Request, except use an uninitialized slice of `Header`s.
    pub fn parse_with_uninit_headers(&mut self, buf: &'b [u8], headers: &'h mut [MaybeUninit<Header<'b>>]) -> Result<usize> {
        self.parse_uninit_impl::<true>(buf, headers::Cfg::default(), headers)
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
        self.parse_impl::<true>(buf, headers::Cfg::default())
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
    fn parse_impl<const DEFAULT_CFG: bool>(&mut self, buf: &'b [u8], cfg: headers::Cfg) -> Result<usize> {
        let dst_ptr = self.headers.as_mut_ptr();
        let dst_len = self.headers.len();
        let res = parse_response_core::<DEFAULT_CFG>(
            &mut self.version,
            &mut self.code,
            &mut self.reason,
            buf,
            cfg,
            simd::feature_bits(),
            (dst_ptr, dst_len),
        );
        finish_headers(&mut self.headers, dst_len, res)
    }
    #[inline(always)]
    fn parse_uninit_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: headers::Cfg,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
        let dst_ptr = headers.as_mut_ptr() as *mut Header<'b>;
        let dst_len = headers.len();
        let res = parse_response_core::<DEFAULT_CFG>(
            &mut self.version,
            &mut self.code,
            &mut self.reason,
            buf,
            cfg,
            simd::feature_bits(),
            (dst_ptr, dst_len),
        );
        finish_uninit_headers(&mut self.headers, dst_ptr, dst_len, res)
    }
    /// Try to parse a buffer of bytes into this `Response`.
    pub fn parse(&mut self, buf: &'b [u8]) -> Result<usize> {
        self.parse_impl::<true>(buf, headers::Cfg::default())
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
        headers::Cfg::default(),
        simd::feature_bits(),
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
    let res = headers::parse_version_at(bytes.as_ref(), &mut pos);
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
    if let Some((_mlen, mws)) = crate::span::match_known_method(rem, 0) {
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
    let feat = simd::feature_bits();
    match headers::scan_uri(slice, 0, feat) {
        headers::SpaceScan::Space(sp, has_high) => {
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
        headers::SpaceScan::Invalid(_) => Err(Error::Token),
        headers::SpaceScan::Eof => Ok(Status::Partial),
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
    use super::{Error, ParserConfig, Request, Response, Status, EMPTY_HEADER, parse_chunk_size};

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
                assert_eq!(req.parse($buf.as_ref()), $len);
                (|$arg: Request| $body)(req);
            }
        );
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
                assert_eq!(res.parse($buf.as_ref()), $len);
                (|$arg: Response| $body)(res);
            }
        );
    }

    fn assert_req_fields(req: &Request, method: &str, path: &str, ver: u8, hdrs: &[(&str, &[u8])]) {
        assert_eq!(req.method.unwrap(), method);
        assert_eq!(req.path.unwrap(), path);
        assert_eq!(req.version.unwrap(), ver);
        assert_eq!(req.headers.len(), hdrs.len());
        for (h, &(n, v)) in req.headers.iter().zip(hdrs) {
            assert_eq!(h.name, n);
            assert_eq!(h.value, v);
        }
    }

    fn assert_resp_fields(res: &Response, ver: u8, code: u16, reason: &str, hdrs: &[(&str, &[u8])]) {
        assert_eq!(res.version.unwrap(), ver);
        assert_eq!(res.code.unwrap(), code);
        assert_eq!(res.reason.unwrap(), reason);
        assert_eq!(res.headers.len(), hdrs.len());
        for (h, &(n, v)) in res.headers.iter().zip(hdrs) {
            assert_eq!(h.name, n);
            assert_eq!(h.value, v);
        }
    }

    fn assert_resp_cfg(cfg: &ParserConfig, input: &[u8], expected: crate::Result<usize>, expected_headers: Option<&[(&str, &[u8])]>) {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut response = Response::new(&mut headers[..]);
        assert_eq!(cfg.parse_response(&mut response, input), expected);
        if let Some(hdrs) = expected_headers {
            assert_resp_fields(&response, 1, 200, "OK", hdrs);
        }
    }

    fn assert_req_cfg(cfg: &ParserConfig, input: &[u8], expected: crate::Result<usize>, expected_headers: Option<&[(&str, &[u8])]>) {
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut request = Request::new(&mut headers[..]);
        assert_eq!(cfg.parse_request(&mut request, input), expected);
        if let Some(hdrs) = expected_headers {
            assert_req_fields(&request, "GET", "/", 1, hdrs);
        }
    }

    req! { test_request_simple, b"GET / HTTP/1.1\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[]) }
    req! { test_request_simple_with_query_params, b"GET /thing?data=a HTTP/1.1\r\n\r\n", |req| assert_req_fields(&req, "GET", "/thing?data=a", 1, &[]) }
    req! { test_request_simple_with_whatwg_query_params, b"GET /thing?data=a^ HTTP/1.1\r\n\r\n", |req| assert_req_fields(&req, "GET", "/thing?data=a^", 1, &[]) }
    req! { test_request_headers, b"GET / HTTP/1.1\r\nHost: foo.com\r\nCookie: \r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("Host", b"foo.com"), ("Cookie", b"")]) }
    req! { test_request_headers_optional_whitespace, b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("Host", b"foo.com"), ("Cookie", b"")]) }
    req! { test_request_header_value_htab_short, b"GET / HTTP/1.1\r\nUser-Agent: some\tagent\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("User-Agent", b"some\tagent")]) }
    req! { test_request_header_value_htab_med, b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("User-Agent", b"1234567890some\tagent")]) }
    req! { test_request_header_value_htab_long, b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\t1234567890agent1234567890\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("User-Agent", b"1234567890some\t1234567890agent1234567890")]) }
    req! { test_request_header_no_space_after_colon, b"GET / HTTP/1.1\r\nUser-Agent:omg-no-space1234567890some1234567890agent1234567890\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("User-Agent", b"omg-no-space1234567890some1234567890agent1234567890")]) }
    req! { test_request_headers_max, b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n", |req| assert_eq!(req.headers.len(), NUM_OF_HEADERS) }
    req! { test_request_multibyte, b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[("Host", b"foo.com"), ("User-Agent", b"\xe3\x81\xb2\xe3/1.0")]) }
    req! { test_request_one_byte_method, b"G", Ok(Status::Partial), |_req| {} }
    req! { test_request_partial_method, b"GE", Ok(Status::Partial), |_req| {} }
    req! { test_request_method_no_delimiter, b"GET", Ok(Status::Partial), |_req| {} }
    req! { test_request_method_only, b"GET ", Ok(Status::Partial), |_req| {} }
    req! { test_request_partial, b"GET / HTTP/1.1\r\n\r", Ok(Status::Partial), |_req| {} }
    req! { test_request_partial_version, b"GET / HTTP/1.", Ok(Status::Partial), |_req| {} }
    req! { test_request_method_path_no_delimiter, b"GET /", Ok(Status::Partial), |_req| {} }
    req! { test_request_method_path_only, b"GET / ", Ok(Status::Partial), |_req| {} }
    req! {
        test_request_partial_parses_headers_as_much_as_it_can,
        b"GET / HTTP/1.1\r\nHost: yolo\r\n",
        Ok(Status::Partial),
        |req| {
            assert_eq!((req.method, req.path, req.version), (Some("GET"), Some("/"), Some(1)));
            assert_eq!(req.headers.len(), NUM_OF_HEADERS);
            assert_eq!((req.headers[0].name, req.headers[0].value), ("Host", b"yolo".as_slice()));
        }
    }
    req! { test_request_newlines, b"GET / HTTP/1.1\nHost: foo.bar\n\n", |_r| {} }
    req! { test_request_empty_lines_prefix, b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", |req| assert_req_fields(&req, "GET", "/", 1, &[]) }
    req! { test_request_empty_lines_prefix_lf_only, b"\n\nGET / HTTP/1.1\n\n", |req| assert_req_fields(&req, "GET", "/", 1, &[]) }
    req! { test_request_path_backslash, b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n", |req| assert_req_fields(&req, "GET", "/\\?wayne\\=5", 1, &[]) }
    req! { test_request_with_invalid_token_delimiter, b"GET\n/ HTTP/1.1\r\nHost: foo.bar\r\n\r\n", Err(Error::Token), |_r| {} }
    req! { test_request_with_invalid_but_short_version, b"GET / HTTP/1!", Err(Error::Version), |_r| {} }
    req! { test_request_with_empty_method, b" / HTTP/1.1\r\n\r\n", Err(Error::Token), |_r| {} }
    req! { test_request_with_empty_path, b"GET  HTTP/1.1\r\n\r\n", Err(Error::Token), |_r| {} }
    req! { test_request_with_empty_method_and_path, b"  HTTP/1.1\r\n\r\n", Err(Error::Token), |_r| {} }

    res! { test_response_simple, b"HTTP/1.1 200 OK\r\n\r\n", |res| assert_resp_fields(&res, 1, 200, "OK", &[]) }
    res! { test_response_newlines, b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n", |_r| {} }
    res! { test_response_reason_missing, b"HTTP/1.1 200 \r\n\r\n", |res| assert_resp_fields(&res, 1, 200, "", &[]) }
    res! { test_response_reason_missing_no_space, b"HTTP/1.1 200\r\n\r\n", |res| assert_resp_fields(&res, 1, 200, "", &[]) }
    res! { test_response_reason_missing_no_space_with_headers, b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n", |res| assert_resp_fields(&res, 1, 200, "", &[("Foo", b"bar")]) }
    res! { test_response_reason_with_space_and_tab, b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n", |res| assert_resp_fields(&res, 1, 101, "Switching Protocols\t", &[]) }
    res! { test_response_reason_with_obsolete_text_byte, b"HTTP/1.1 200 X\xFFZ\r\n\r\n", |res| assert_resp_fields(&res, 1, 200, "", &[]) }
    res! { test_response_reason_with_nul_byte, b"HTTP/1.1 200 \x00\r\n\r\n", Err(Error::Status), |_res| {} }
    res! { test_response_version_missing_space, b"HTTP/1.1", Ok(Status::Partial), |_res| {} }
    res! { test_response_code_missing_space, b"HTTP/1.1 200", Ok(Status::Partial), |_res| {} }
    res! {
        test_response_partial_parses_headers_as_much_as_it_can,
        b"HTTP/1.1 200 OK\r\nServer: yolo\r\n",
        Ok(Status::Partial),
        |res| {
            assert_eq!((res.version, res.code, res.reason), (Some(1), Some(200), Some("OK")));
            assert_eq!(res.headers.len(), NUM_OF_HEADERS);
            assert_eq!((res.headers[0].name, res.headers[0].value), ("Server", b"yolo".as_slice()));
        }
    }
    res! { test_response_empty_lines_prefix_lf_only, b"\n\nHTTP/1.1 200 OK\n\n", |_res| {} }
    res! { test_response_no_cr, b"HTTP/1.0 200\nContent-type: text/html\n\n", |res| assert_resp_fields(&res, 0, 200, "", &[("Content-type", b"text/html")]) }

    #[test]
    fn partial_permutations() {
        let req_str = "GET / HTTP/1.1\r\n\r\n";
        let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
        let mut req = Request::new(&mut headers[..]);
        for i in 0..req_str.len() {
            assert_eq!(req.parse(&req_str.as_bytes()[..i]), Ok(Status::Partial), "below {i}: '{}'", &req_str[..i]);
        }
    }

    #[test]
    fn test_parser_config_whitespace_folding_and_delimiters() {
        let def = ParserConfig::default();
        let resp_ws = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials : true\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&def, resp_ws, Err(Error::HeaderName), None);
        assert_resp_cfg(ParserConfig::default().allow_spaces_after_header_name_in_responses(true), resp_ws, Ok(Status::Complete(77)), Some(&[("Access-Control-Allow-Credentials", b"true"), ("Bread", b"baguette")]));
        assert_resp_cfg(ParserConfig::default().ignore_invalid_headers_in_responses(true), resp_ws, Ok(Status::Complete(77)), Some(&[("Bread", b"baguette")]));

        let req_ws = b"GET / HTTP/1.1\r\nHost : localhost\r\n\r\n";
        assert_req_cfg(&def, req_ws, Err(Error::HeaderName), None);
        assert_req_cfg(ParserConfig::default().ignore_invalid_headers_in_requests(true), req_ws, Ok(Status::Complete(36)), None);

        // Obsolete line folding: start, end, middle, empty
        let fold_cases: &[(&[u8], &[u8])] = &[
            (b"HTTP/1.1 200 OK\r\nLine-Folded-Header: \r\n   \r\n hello there\r\n\r\n", b"hello there"),
            (b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello there\r\n   \r\n \r\n\r\n", b"hello there"),
            (b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello  \r\n \r\n there\r\n\r\n", b"hello  \r\n \r\n there"),
            (b"HTTP/1.1 200 OK\r\nLine-Folded-Header:   \r\n \r\n \r\n\r\n", b""),
        ];
        let mut fold_cfg = ParserConfig::default();
        fold_cfg.allow_obsolete_multiline_headers_in_responses(true);
        for &(buf, val) in fold_cases {
            assert_resp_cfg(&def, buf, Err(Error::HeaderName), None);
            assert_resp_cfg(&fold_cfg, buf, Ok(Status::Complete(buf.len())), Some(&[("Line-Folded-Header", val)]));
        }

        // Multiple spaces & weird whitespace delimiters in responses and requests
        let resp_multi = b"HTTP/1.1   200  OK\r\n\r\n";
        let resp_weird = b"HTTP/1.1 200\rOK\r\n\r\n";
        let mut multi_resp = ParserConfig::default();
        multi_resp.allow_multiple_spaces_in_response_status_delimiters(true);
        assert_resp_cfg(&def, resp_multi, Err(Error::Status), None);
        assert_resp_cfg(&multi_resp, resp_multi, Ok(Status::Complete(resp_multi.len())), Some(&[]));
        assert_resp_cfg(&def, resp_weird, Err(Error::Status), None);
        assert_resp_cfg(&multi_resp, resp_weird, Err(Error::Status), None);
        assert_resp_cfg(&multi_resp, b"HTTP/1.1 99 200 OK\r\n\r\n", Err(Error::Status), None);

        let req_multi = b"GET  /    HTTP/1.1\r\n\r\n";
        let req_weird = b"GET\r/\rHTTP/1.1\r\n\r\n";
        let mut multi_req = ParserConfig::default();
        multi_req.allow_multiple_spaces_in_request_line_delimiters(true);
        assert_req_cfg(&def, req_multi, Err(Error::Token), None);
        assert_req_cfg(&multi_req, req_multi, Ok(Status::Complete(req_multi.len())), Some(&[]));
        assert_req_cfg(&def, req_weird, Err(Error::Token), None);
        assert_req_cfg(&multi_req, req_weird, Err(Error::Token), None);
        assert_req_cfg(&multi_req, b"GET   /foo ohno HTTP/1.1\r\n\r\n", Err(Error::Version), None);
        assert_req_cfg(&multi_req, b"GET   /foo\x7Fohno HTTP/1.1\r\n\r\n", Err(Error::Token), None);

        // Space before first header, no space after colon, leading space, invalid method, UTF-8 paths
        let resp_sbf = b"HTTP/1.1 200 OK\r\n Space-Before-Header: hello there\r\n\r\n";
        assert_resp_cfg(&def, resp_sbf, Err(Error::HeaderName), None);
        assert_resp_cfg(ParserConfig::default().allow_space_before_first_header_name(true), resp_sbf, Ok(Status::Complete(resp_sbf.len())), Some(&[("Space-Before-Header", b"hello there")]));
        assert_resp_cfg(&def, b"HTTP/1.1 200 OK\r\nfoo:bar\r\n\r\n", Ok(Status::Complete(28)), Some(&[("foo", b"bar")]));
        assert_req_cfg(&def, b" GET / HTTP/1.1\r\nfoo:bar\r\n\r\n", Err(Error::Token), None);
        assert_req_cfg(&def, b"P()ST / HTTP/1.1\r\nfoo:bar\r\n\r\n", Err(Error::Token), None);
        assert_req_cfg(&def, b"GET /test?post=I\xE2msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n", Err(Error::Token), None);
        let mut hs = [EMPTY_HEADER; 1];
        let mut req = Request::new(&mut hs[..]);
        assert_eq!(def.parse_request(&mut req, b"GET /test?post=I\xE2\x80\x99msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n"), Ok(Status::Complete(67)));
        assert_req_fields(&req, "GET", "/test?post=I’msorryIforkedyou", 1, &[("Host", b"example.org")]);
    }

    #[test]
    fn test_chunk_size() {
        let ok_cases = [
            (&b"0\r\n"[..], Status::Complete((3, 0))),
            (&b"12\r\nchunk"[..], Status::Complete((4, 18))),
            (&b"3086d\r\n"[..], Status::Complete((7, 198765))),
            (&b"3735AB1;foo bar*\r\n"[..], Status::Complete((18, 57891505))),
            (&b"3735ab1 ; baz \r\n"[..], Status::Complete((16, 57891505))),
            (&b"77a65\r"[..], Status::Partial),
            (&b"ab"[..], Status::Partial),
            (&b"ffffffffffffffff\r\n"[..], Status::Complete((18, u64::MAX))),
        ];
        for (inp, exp) in ok_cases {
            assert_eq!(parse_chunk_size(inp), Ok(exp), "{:?}", inp);
        }
        let err_cases: &[&[u8]] = &[
            b"567f8a\rfoo", b"567xf8a\r\n", b"1ffffffffffffffff\r\n", b"Affffffffffffffff\r\n",
            b"fffffffffffffffff\r\n", b"\r\n", b";x\r\n", b"5;x\ny\r\n", b"5;\0\r\n", b"5;x\x7f\r\n",
        ];
        for &inp in err_cases {
            assert_eq!(parse_chunk_size(inp), Err(crate::InvalidChunkSize), "{:?}", inp);
        }
    }

    #[test]
    fn test_all_utf8_char_in_paths() {
        // ISO/IEC/IEEE 29119 equivalence-partition & boundary-value UTF-8 matrix:
        // zero heap allocations, runs under Miri, and exercises both short paths
        // and >=128-byte paths (crossing the 64B SWAR -> scan_uri_avx2 handoff).
        let cases: &[(&[u8], bool)] = &[
            // 1-byte valid ASCII URI boundaries
            (b"!", true),
            (b"~", true),
            // 2-byte valid UTF-8 boundaries (U+0080, U+07FF)
            (&[0xC2, 0x80], true),
            (&[0xDF, 0xBF], true),
            // 3-byte valid UTF-8 boundaries (U+0800, U+D7FF, U+E000, U+FFFF)
            (&[0xE0, 0xA0, 0x80], true),
            (&[0xED, 0x9F, 0xBF], true),
            (&[0xEE, 0x80, 0x80], true),
            (&[0xEF, 0xBF, 0xBF], true),
            // 4-byte valid UTF-8 boundaries (U+10000, U+10FFFF)
            (&[0xF0, 0x90, 0x80, 0x80], true),
            (&[0xF4, 0x8F, 0xBF, 0xBF], true),
            // Overlong encodings (2B, 3B, 4B)
            (&[0xC0, 0x80], false),
            (&[0xC1, 0xBF], false),
            (&[0xE0, 0x80, 0x80], false),
            (&[0xE0, 0x9F, 0xBF], false),
            (&[0xF0, 0x80, 0x80, 0x80], false),
            (&[0xF0, 0x8F, 0xBF, 0xBF], false),
            // UTF-16 surrogates (U+D800..=U+DFFF)
            (&[0xED, 0xA0, 0x80], false),
            (&[0xED, 0xAD, 0xBF], false),
            (&[0xED, 0xB0, 0x80], false),
            (&[0xED, 0xBF, 0xBF], false),
            // Above U+10FFFF and invalid lead bytes
            (&[0xF4, 0x90, 0x80, 0x80], false),
            (&[0xF5, 0x80, 0x80, 0x80], false),
            (&[0xF8, 0x88, 0x80, 0x80], false),
            (&[0xFE], false),
            (&[0xFF], false),
            // Lone continuation bytes
            (&[0x80], false),
            (&[0xBF], false),
            (&[0x80, 0x80], false),
            // Truncated multi-byte sequences
            (&[0xC2], false),
            (&[0xE0, 0xA0], false),
            (&[0xE2, 0x80], false),
            (&[0xF0, 0x90, 0x80], false),
            (&[0xF4, 0x8F, 0xBF], false),
            // Non-continuation byte following valid lead
            (&[0xC2, b'!'], false),
            (&[0xE2, 0x80, b'!'], false),
            (&[0xF0, 0x90, 0x80, b'!'], false),
        ];

        let mut cfg = ParserConfig::default();
        cfg.allow_multiple_spaces_in_request_line_delimiters(true);
        let mut stack_buf = [b'a'; 256];

        // Test each sequence on short paths, at the 64B SWAR/AVX2 handoff, and
        // inside the >=128B AVX2 region (prefix_pad + suffix_pad >= 128).
        for &(prefix_pad, suffix_pad) in &[(0usize, 0usize), (62, 70), (130, 16)] {
            for &(bytes, expect_valid) in cases {
                assert_eq!(core::str::from_utf8(bytes).is_ok(), expect_valid, "oracle {:?}", bytes);
                let mut n = 0usize;
                stack_buf[..5].copy_from_slice(b"GET /");
                n += 5;
                stack_buf[n..n + prefix_pad].fill(b'a');
                n += prefix_pad;
                stack_buf[n..n + bytes.len()].copy_from_slice(bytes);
                n += bytes.len();
                stack_buf[n..n + suffix_pad].fill(b'b');
                n += suffix_pad;
                let tail = b" HTTP/1.1\r\n\r\n";
                stack_buf[n..n + tail.len()].copy_from_slice(tail);
                n += tail.len();

                let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                let mut request = Request::new(&mut headers[..]);
                let expected = if expect_valid {
                    Ok(Status::Complete(n))
                } else {
                    Err(Error::Token)
                };
                assert_eq!(
                    cfg.parse_request(&mut request, &stack_buf[..n]),
                    expected,
                    "prefix_pad={prefix_pad} suffix_pad={suffix_pad} bytes={bytes:?}"
                );
            }
        }
    }

    #[test]
    fn test_invalid_headers_and_ignore_config_matrix() {
        let def = ParserConfig::default();
        let mut sp_resp = ParserConfig::default();
        sp_resp.allow_spaces_after_header_name_in_responses(true);
        let mut ign_resp = ParserConfig::default();
        ign_resp.ignore_invalid_headers_in_responses(true);
        let mut ign_req = ParserConfig::default();
        ign_req.ignore_invalid_headers_in_requests(true);
        let mut fold_sp_resp = ParserConfig::default();
        fold_sp_resp.allow_obsolete_multiline_headers_in_responses(true).allow_spaces_after_header_name_in_responses(true);
        let mut sp_ign_resp = ParserConfig::default();
        sp_ign_resp.allow_spaces_after_header_name_in_responses(true).ignore_invalid_headers_in_responses(true);

        // Empty header name
        let r_empty = b"HTTP/1.1 200 OK\r\n: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&sp_resp, r_empty, Err(Error::HeaderName), None);
        assert_resp_cfg(&ign_resp, r_empty, Ok(Status::Complete(45)), Some(&[("Bread", b"baguette")]));
        let q_empty = b"GET / HTTP/1.1\r\n: hello\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&def, q_empty, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_req, q_empty, Ok(Status::Complete(44)), None);

        // Response-only flags do not affect requests
        let q_sp = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials  : true\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&sp_resp, q_sp, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_resp, q_sp, Err(Error::HeaderName), None);

        // Invalid char before colon, missing colon, missing colon with folding
        for &(r_buf, q_buf, r_len, q_len, use_fold_sp) in &[
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n"[..], 79usize, 78usize, false),
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n"[..], 70, 69, false),
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n"[..], 81, 80, true),
        ] {
            assert_resp_cfg(if use_fold_sp { &fold_sp_resp } else { &sp_resp }, r_buf, Err(Error::HeaderName), None);
            assert_resp_cfg(&ign_resp, r_buf, Ok(Status::Complete(r_len)), Some(&[("Bread", b"baguette")]));
            assert_req_cfg(&def, q_buf, Err(Error::HeaderName), None);
            assert_req_cfg(&ign_req, q_buf, Ok(Status::Complete(q_len)), None);
        }

        // NUL/CR in header name, NUL in whitespace before colon, NUL in value: never ignored
        for &(r_buf, q_buf, err) in &[
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n"[..], Error::HeaderName),
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n"[..], Error::HeaderName),
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n"[..], Error::HeaderValue),
        ] {
            assert_resp_cfg(&def, r_buf, Err(err), None);
            assert_resp_cfg(&ign_resp, r_buf, Err(err), None);
            assert_req_cfg(&def, q_buf, Err(err), None);
            assert_req_cfg(&ign_req, q_buf, Err(err), None);
        }
        let r_nul_ws = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&sp_resp, r_nul_ws, Err(Error::HeaderName), None);
        assert_resp_cfg(&sp_ign_resp, r_nul_ws, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_req, b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n", Err(Error::HeaderName), None);

        // Invalid non-NUL control byte in value (with & without folding): ignored when configured
        for &(r_buf, q_buf, r_len, q_len) in &[
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n"[..], 78usize, 77usize),
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n"[..], 88, 87),
        ] {
            assert_resp_cfg(&def, r_buf, Err(Error::HeaderValue), None);
            assert_resp_cfg(&ign_resp, r_buf, Ok(Status::Complete(r_len)), Some(&[("Bread", b"baguette")]));
            assert_req_cfg(&def, q_buf, Err(Error::HeaderValue), None);
            assert_req_cfg(&ign_req, q_buf, Ok(Status::Complete(q_len)), Some(&[("Bread", b"baguette")]));
        }
    }

    #[test]
    fn test_method_within_buffer() {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        let mut headers = [EMPTY_HEADER; 0];
        let mut request = Request::new(&mut headers[..]);
        ParserConfig::default().parse_request(&mut request, REQUEST).unwrap();
        let buf_end = unsafe { REQUEST.as_ptr().add(REQUEST.len()) };
        let method = request.method.unwrap();
        assert!(REQUEST.as_ptr() <= method.as_ptr() && method.as_ptr() <= buf_end);
    }

    #[test]
    fn test_scan_uri_swar_avx2_parity_and_utf8() {
        let feat_rt = crate::simd::feature_bits();
        let mut uris: std::vec::Vec<std::vec::Vec<u8>> = std::vec![
            b"/ HTTP/1.1\r\n".to_vec(), b"/inde HTTP/1.1\r\n".to_vec(), b"/1234567 HTTP/1.1\r\n".to_vec(),
            b"/12345678 HTTP/1.1\r\n".to_vec(), b"/123456789012345 HTTP/1.1\r\n".to_vec(), b"/1234567890123456 HTTP/1.1\r\n".to_vec(),
            b"/wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n".to_vec(),
            b"/utf8-\xE2\x80\x99-short HTTP/1.1\r\n".to_vec(), b"/bad\x7furi HTTP/1.1\r\n".to_vec(),
            b"/bad\x01uri HTTP/1.1\r\n".to_vec(), b"/truncated-no-space".to_vec(),
        ];
        // Include 127, 128, 129, 160, 192, 256 so total - start >= 128 enters scan_uri_avx2.
        for n in [31usize, 32, 63, 64, 100, 127, 128, 129, 160, 192, 256] {
            let mut base = vec![b'a'; n];
            base[0] = b'/';
            // Truncated (EOF) variant
            uris.push(base.clone());
            // Valid ASCII with space + HTTP/1.1
            let mut v = base.clone();
            v.extend_from_slice(b" HTTP/1.1\r\n");
            uris.push(v.clone());
            // Place valid UTF-8, invalid UTF-8, and control bytes (0x01, 0x7f) at
            // prefix, 64B handoff boundary, AVX2 middle, and tail.
            let positions: &[usize] = if n >= 128 {
                &[4, 62, 64, 96, n - 4]
            } else {
                &[4, n - 4]
            };
            for &pos in positions {
                if pos + 3 < n {
                    let mut utf8_ok = v.clone();
                    utf8_ok[pos..pos + 3].copy_from_slice(b"\xE2\x80\x99");
                    uris.push(utf8_ok);
                    let mut utf8_bad = v.clone();
                    utf8_bad[pos..pos + 3].copy_from_slice(b"\xED\xA0\x80");
                    uris.push(utf8_bad);
                }
                for &ctrl in &[0x01u8, 0x7f, b' '] {
                    let mut c = v.clone();
                    c[pos] = ctrl;
                    uris.push(c);
                }
            }
        }
        for uri in &uris {
            let mut buf = b"GET ".to_vec();
            buf.extend_from_slice(uri);
            match (crate::headers::scan_uri(&buf, 4, 0), crate::headers::scan_uri(&buf, 4, feat_rt)) {
                (crate::headers::SpaceScan::Space(a, ha), crate::headers::SpaceScan::Space(b, hb)) => assert_eq!((a, ha), (b, hb)),
                (crate::headers::SpaceScan::Invalid(()), crate::headers::SpaceScan::Invalid(()))
                | (crate::headers::SpaceScan::Eof, crate::headers::SpaceScan::Eof) => {}
                _ => panic!("URI scan variant mismatch on len={}", buf.len()),
            }
        }
    }

    #[test]
    fn test_scan_method_swar_avx2_parity() {
        let feat_rt = crate::simd::feature_bits();
        let assert_parity = |buf: &[u8], start: usize| {
            match (
                crate::headers::scan_method(buf, start, 0),
                crate::headers::scan_method(buf, start, feat_rt),
            ) {
                (crate::headers::MethodScan::Space(a), crate::headers::MethodScan::Space(b)) => {
                    assert_eq!(a, b, "space mismatch start={start} len={}", buf.len());
                }
                (crate::headers::MethodScan::Invalid(()), crate::headers::MethodScan::Invalid(()))
                | (crate::headers::MethodScan::Eof, crate::headers::MethodScan::Eof) => {}
                _ => panic!("method scan variant mismatch start={start} len={}", buf.len()),
            }
        };
        for len in [1usize, 7, 31, 32, 33, 48, 64] {
            let mut valid_eof = vec![b'A'; len];
            assert_parity(&valid_eof, 0);
            let mut with_space = valid_eof.clone();
            with_space.extend_from_slice(b" / HTTP/1.1\r\n");
            assert_parity(&with_space, 0);
            // Non-zero start offset (e.g. after leading CRLF)
            let mut prefixed = b"\r\n".to_vec();
            prefixed.extend_from_slice(&with_space);
            assert_parity(&prefixed, 2);
            // Invalid bytes at start, middle, and end of token
            for &bad in &[0x00u8, 0x1f, b'(', b':', 0x7f, 0x80] {
                for pos in [0, len / 2, len - 1] {
                    valid_eof[pos] = bad;
                    assert_parity(&valid_eof, 0);
                    let mut bad_sp = valid_eof.clone();
                    bad_sp.extend_from_slice(b" / HTTP/1.1\r\n");
                    assert_parity(&bad_sp, 0);
                    valid_eof[pos] = b'A';
                }
            }
        }
    }

    #[test]
    fn test_request_fast_paths_version_and_newline_errors() {
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        assert_eq!(req.parse(b"GET / HTTP/1.2\r\nHost: a\r\n\r\n"), Err(Error::Version));
        assert_eq!(req.version, None);
        assert_eq!(req.parse(b"GET / HTTP/1.1\rXHost: a\r\n\r\n"), Err(Error::NewLine));
        assert_eq!(req.version, Some(1));
        let buf = b"GET / HTTP/1.0\nHost: a\n\n";
        assert_eq!(req.parse(buf), Ok(Status::Complete(buf.len())));
        assert_eq!((req.method, req.version, req.headers.len()), (Some("GET"), Some(0), 1));
    }

    #[test]
    fn test_response_fast_paths_200_ok_and_long_reason() {
        let parse_ok = |buf: &[u8], code: u16, reason: &str| {
            let mut hs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut hs);
            assert_eq!(resp.parse(buf), Ok(Status::Complete(buf.len())));
            assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (Some(1), Some(code), Some(reason), 1));
            resp.reason.unwrap().as_ptr()
        };
        let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let rptr = parse_ok(buf, 200, "OK");
        assert!(rptr >= buf.as_ptr() && rptr < unsafe { buf.as_ptr().add(buf.len()) });

        parse_ok(b"HTTP/1.1 500 Internal Server Error Extended Reason Phrase\r\nContent-Length: 0\r\n\r\n", 500, "Internal Server Error Extended Reason Phrase");
        parse_ok(b"HTTP/1.1 200 \x80bcdefghijklmnopqrstuvwxyz0123456789\r\nContent-Length: 0\r\n\r\n", 200, "");
        parse_ok(b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x80z0123456789\r\nContent-Length: 0\r\n\r\n", 200, "");

        let mut hs = [EMPTY_HEADER; 4];
        assert_eq!(Response::new(&mut hs).parse(b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x00z0123456789\r\nContent-Length: 0\r\n\r\n"), Err(Error::Status));
        assert_eq!(Response::new(&mut hs).parse(b"HTTP/1.1 404 Not Found\rX\r\n\r\n"), Err(Error::Status));
        assert_eq!(Response::new(&mut hs).parse(b"HTTP/1.1 404 Not Found\r"), Ok(Status::Partial));

        for &(line, code, reason) in &[
            (&b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"[..], 404u16, "Not Found"),
            (&b"HTTP/1.1 301 Moved Permanently\r\nLocation: /new\r\n\r\n"[..], 301, "Moved Permanently"),
            (&b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..], 500, "Internal Server Error"),
            (&b"HTTP/1.1 204 \r\nContent-Length: 0\r\n\r\n"[..], 204, ""),
            (&b"HTTP/1.1 204\r\nContent-Length: 0\r\n\r\n"[..], 204, ""),
            (&b"HTTP/1.1 204\nContent-Length: 0\n\n"[..], 204, ""),
            (&b"HTTP/1.1 204 \nContent-Length: 0\n\n"[..], 204, ""),
        ] {
            parse_ok(line, code, reason);
        }

        for reason_bytes in [b"Not\tFound".to_vec(), b"1234567\t890".to_vec(), [vec![b'A'; 63], vec![b'\t'], vec![b'B'; 72]].concat()] {
            let mut b = b"HTTP/1.1 404 ".to_vec();
            b.extend_from_slice(&reason_bytes);
            b.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            parse_ok(&b, 404, core::str::from_utf8(&reason_bytes).unwrap());
        }

        for &(total_len, obs_pos) in &[(1usize, 0usize), (8, 0), (8, 7), (9, 8), (64, 63), (65, 64), (140, 5), (140, 64), (140, 100), (140, 139)] {
            let mut b = b"HTTP/1.1 200 ".to_vec();
            let mut r = vec![b'r'; total_len];
            r[obs_pos] = 0x80;
            b.extend_from_slice(&r);
            b.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            parse_ok(&b, 200, "");
        }

        for &bad_byte in &[0x00u8, 0x08, 0x0b, 0x1f, 0x7f] {
            for &(total_len, bad_pos) in &[(4usize, 2usize), (10, 7), (10, 9), (140, 63), (140, 100), (140, 139)] {
                let mut b = b"HTTP/1.1 500 ".to_vec();
                let mut r = vec![b'x'; total_len];
                r[bad_pos] = bad_byte;
                b.extend_from_slice(&r);
                b.extend_from_slice(b"\r\n\r\n");
                let mut hs_err = [EMPTY_HEADER; 4];
                assert_eq!(Response::new(&mut hs_err).parse(&b), Err(Error::Status), "byte={:#x} len={} pos={}", bad_byte, total_len, bad_pos);
            }
        }

        for &trunc in &[&b"HTTP/1.1 404 "[..], &b"HTTP/1.1 404 Not"[..], &b"HTTP/1.1 500 Internal Server Error"[..]] {
            assert_eq!(Response::new(&mut hs).parse(trunc), Ok(Status::Partial));
        }

        let feat_rt = crate::simd::feature_bits();
        for len in [0usize, 1, 7, 8, 9, 31, 32, 63, 64, 65, 128, 150] {
            let mut b = b"HTTP/1.1 200 ".to_vec();
            b.resize(b.len() + len, b'a');
            b.extend_from_slice(b"\r\n");
            let check = |s: &[u8]| {
                let (s0, h0) = crate::headers::scan_value(s, 13, 0);
                let (s1, h1) = crate::headers::scan_value(s, 13, feat_rt);
                assert_eq!(h0, h1);
                match (s0, s1) {
                    (crate::headers::ValueScan::Eol(p0, c0), crate::headers::ValueScan::Eol(p1, c1)) => assert_eq!((p0, c0), (p1, c1)),
                    (crate::headers::ValueScan::Invalid(()), crate::headers::ValueScan::Invalid(()))
                    | (crate::headers::ValueScan::Eof, crate::headers::ValueScan::Eof) => {}
                    _ => panic!("scan_value variant mismatch on {:?}", s),
                }
            };
            check(&b);
            if len > 0 {
                let mut obs = b.clone(); obs[13 + len - 1] = 0x80; check(&obs);
                let mut del = b.clone(); del[13 + len / 2] = 0x7f; check(&del);
            }
            check(&b[..13 + len]);
        }
    }

    #[test]
    fn test_parser_config_decoupled_simd_parity() {
        let mut hs = [EMPTY_HEADER; 8];
        let mut req_cfg = ParserConfig::default();
        req_cfg.allow_multiple_spaces_in_request_line_delimiters(true);
        let req_buf = b"GET   /multi-space   HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
        let mut req = Request::new(&mut hs);
        assert_eq!(req_cfg.parse_request(&mut req, req_buf), Ok(Status::Complete(req_buf.len())));
        assert_eq!((req.method, req.path, req.version, req.headers.len(), req.headers[0].name, req.headers[0].value), (Some("GET"), Some("/multi-space"), Some(1), 3, "Host", b"example.com".as_slice()));

        let mut resp_cfg = ParserConfig::default();
        resp_cfg.allow_multiple_spaces_in_response_status_delimiters(true);
        let resp_buf = b"HTTP/1.1   404   Not Found\r\nServer: marb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut resp = Response::new(&mut hs);
        assert_eq!(resp_cfg.parse_response(&mut resp, resp_buf), Ok(Status::Complete(resp_buf.len())));
        assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (Some(1), Some(404), Some("Not Found"), 3));

        let mut sbf = ParserConfig::default();
        sbf.allow_space_before_first_header_name(true);
        let req_sbf = b"GET / HTTP/1.1\r\n \t Host: example.com\r\nAccept: */*\r\n\r\n";
        let mut req = Request::new(&mut hs);
        assert_eq!(sbf.parse_request(&mut req, req_sbf), Ok(Status::Complete(req_sbf.len())));
        assert_eq!((req.headers.len(), req.headers[0].name), (2, "Host"));

        let resp_sbf = b"HTTP/1.1 200 OK\r\n  Content-Length: 0\r\nServer: marb\r\n\r\n";
        let mut resp = Response::new(&mut hs);
        assert_eq!(sbf.parse_response(&mut resp, resp_sbf), Ok(Status::Complete(resp_sbf.len())));
        assert_eq!((resp.headers.len(), resp.headers[0].name), (2, "Content-Length"));

        let empty_ws = b"GET / HTTP/1.1\r\n \t \r\n";
        assert_req_cfg(&sbf, empty_ws, Ok(Status::Complete(empty_ws.len())), Some(&[]));
        assert_req_cfg(&sbf, b"GET / HTTP/1.1\r\n     \t  ", Ok(Status::Partial), None);
        assert_req_cfg(&sbf, b"GET / HTTP/1.1\r\n Host: example.com\r\n Second: bad\r\n\r\n", Err(Error::HeaderName), None);
    }

    #[test]
    fn test_struct_reuse_clears_stale_fields_on_partial_and_err() {
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs);
        let ok_req = b"POST /items HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        assert_eq!(req.parse(ok_req), Ok(Status::Complete(ok_req.len())));
        assert_eq!((req.method, req.path, req.version, req.headers.len()), (Some("POST"), Some("/items"), Some(1), 2));
        assert_eq!(req.parse(b"GET /par"), Ok(Status::Partial));
        assert_eq!((req.method, req.path, req.version, req.headers.len()), (Some("GET"), None, None, 2));
        assert_eq!(req.parse(b"BAD\x00 / HTTP/1.1\r\n\r\n"), Err(Error::Token));
        assert_eq!((req.method, req.path, req.version, req.headers.len()), (None, None, None, 2));
        assert_eq!(ParserConfig::default().parse_request(&mut req, b"PUT /ok HTTP/9.9\r\n\r\n"), Err(Error::Version));
        assert_eq!((req.method, req.path, req.version, req.headers.len()), (Some("PUT"), Some("/ok"), None, 2));

        let mut rhs = [EMPTY_HEADER; 4];
        let mut resp = Response::new(&mut rhs);
        let ok_resp = b"HTTP/1.1 200 OK\r\nServer: m\r\n\r\n";
        assert_eq!(resp.parse(ok_resp), Ok(Status::Complete(ok_resp.len())));
        assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (Some(1), Some(200), Some("OK"), 1));
        assert_eq!(resp.parse(b"HTTP/1.0 20"), Ok(Status::Partial));
        assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (Some(0), None, None, 1));
        assert_eq!(resp.parse(b"BAD/1.1 200 OK\r\n\r\n"), Err(Error::Version));
        assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (None, None, None, 1));
        assert_eq!(ParserConfig::default().parse_response(&mut resp, b"HTTP/1.1 200 Bad\x00\r\n\r\n"), Err(Error::Status));
        assert_eq!((resp.version, resp.code, resp.reason, resp.headers.len()), (Some(1), Some(200), None, 1));
    }

    #[test]
    fn test_public_parse_headers_and_status_and_config_getters() {
        // Status helpers
        let c: Status<usize> = Status::Complete(42);
        let p: Status<usize> = Status::Partial;
        assert!(c.is_complete() && !c.is_partial());
        assert!(p.is_partial() && !p.is_complete());
        assert_eq!(c.unwrap(), 42);

        // ParserConfig *_are_allowed getters
        let mut cfg = ParserConfig::default();
        assert!(!cfg.multiple_spaces_in_request_line_delimiters_are_allowed());
        assert!(!cfg.multiple_spaces_in_response_status_delimiters_are_allowed());
        assert!(!cfg.obsolete_multiline_headers_in_responses_are_allowed());
        assert!(!cfg.space_before_first_header_name_are_allowed());
        cfg.allow_multiple_spaces_in_request_line_delimiters(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_space_before_first_header_name(true);
        assert!(cfg.multiple_spaces_in_request_line_delimiters_are_allowed());
        assert!(cfg.multiple_spaces_in_response_status_delimiters_are_allowed());
        assert!(cfg.obsolete_multiline_headers_in_responses_are_allowed());
        assert!(cfg.space_before_first_header_name_are_allowed());

        // Top-level marbhttp_header::parse_headers
        let mut dst = [EMPTY_HEADER; 4];
        let raw = b"Host: example.com\r\nX-Test:  val \t\r\n\r\ntrailing";
        match crate::parse_headers(raw, &mut dst) {
            Ok(Status::Complete((n, hs))) => {
                assert_eq!(n, 37);
                assert_eq!(hs.len(), 2);
                assert_eq!((hs[0].name, hs[0].value), ("Host", b"example.com".as_slice()));
                assert_eq!((hs[1].name, hs[1].value), ("X-Test", b"val".as_slice()));
            }
            other => panic!("unexpected {:?}", other),
        }
        assert_eq!(crate::parse_headers(b"Host: example.com\r\n", &mut dst), Ok(Status::Partial));
        assert_eq!(crate::parse_headers(b"Bad Name: 1\r\n\r\n", &mut dst), Err(Error::HeaderName));
        let mut tiny = [EMPTY_HEADER; 1];
        assert_eq!(crate::parse_headers(raw, &mut tiny), Err(Error::TooManyHeaders));
        assert_eq!(crate::parse_headers(b"\r\n", &mut []), Ok(Status::Complete((2, &[][..]))));
    }

    #[test]
    fn test_uninit_headers_apis_safety_and_outcomes() {
        use core::mem::MaybeUninit;
        let cfg = ParserConfig::default();

        // 1. Request::parse_with_uninit_headers: Complete, Partial, Error, TooManyHeaders
        let req_ok = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Id: 7\r\n\r\n";
        let mut uninit = [MaybeUninit::uninit(); 4];
        let mut req = Request::new(&mut []);
        assert_eq!(req.parse_with_uninit_headers(req_ok, &mut uninit), Ok(Status::Complete(req_ok.len())));
        assert_req_fields(&req, "GET", "/ok", 1, &[("Host", b"example.com"), ("X-Id", b"7")]);

        let mut uninit_p = [MaybeUninit::uninit(); 4];
        let mut req_p = Request::new(&mut []);
        assert_eq!(req_p.parse_with_uninit_headers(b"GET /ok HTTP/1.1\r\nHost: partial", &mut uninit_p), Ok(Status::Partial));
        assert!(req_p.headers.is_empty());

        let mut uninit_e = [MaybeUninit::uninit(); 4];
        let mut req_e = Request::new(&mut []);
        assert_eq!(req_e.parse_with_uninit_headers(b"GET /ok HTTP/1.1\r\nBad Name: 1\r\n\r\n", &mut uninit_e), Err(Error::HeaderName));
        assert!(req_e.headers.is_empty());

        let mut uninit_cap = [MaybeUninit::uninit(); 1];
        let mut req_cap = Request::new(&mut []);
        assert_eq!(req_cap.parse_with_uninit_headers(req_ok, &mut uninit_cap), Err(Error::TooManyHeaders));
        assert!(req_cap.headers.is_empty());

        // 2. ParserConfig::parse_request_with_uninit_headers
        let mut cfg_req = ParserConfig::default();
        cfg_req.allow_multiple_spaces_in_request_line_delimiters(true);
        let req_multi = b"POST   /multi   HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        let mut uninit_cr = [MaybeUninit::uninit(); 4];
        let mut req_c = Request::new(&mut []);
        assert_eq!(cfg_req.parse_request_with_uninit_headers(&mut req_c, req_multi, &mut uninit_cr), Ok(Status::Complete(req_multi.len())));
        assert_req_fields(&req_c, "POST", "/multi", 1, &[("Host", b"a"), ("X", b"1")]);

        let mut uninit_crp = [MaybeUninit::uninit(); 4];
        let mut req_cp = Request::new(&mut []);
        assert_eq!(cfg.parse_request_with_uninit_headers(&mut req_cp, b"GET / HTTP/1.1\r\nA: 1\r\n", &mut uninit_crp), Ok(Status::Partial));
        assert!(req_cp.headers.is_empty());

        let mut uninit_cre = [MaybeUninit::uninit(); 4];
        let mut req_ce = Request::new(&mut []);
        assert_eq!(cfg.parse_request_with_uninit_headers(&mut req_ce, b"BAD\x00 / HTTP/1.1\r\n\r\n", &mut uninit_cre), Err(Error::Token));
        assert!(req_ce.headers.is_empty());

        let mut uninit_crc = [MaybeUninit::uninit(); 1];
        let mut req_cc = Request::new(&mut []);
        assert_eq!(cfg.parse_request_with_uninit_headers(&mut req_cc, req_ok, &mut uninit_crc), Err(Error::TooManyHeaders));
        assert!(req_cc.headers.is_empty());

        // 3. ParserConfig::parse_response_with_uninit_headers
        let resp_ok = b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 0\r\n\r\n";
        let mut uninit_rs = [MaybeUninit::uninit(); 4];
        let mut resp = Response::new(&mut []);
        assert_eq!(cfg.parse_response_with_uninit_headers(&mut resp, resp_ok, &mut uninit_rs), Ok(Status::Complete(resp_ok.len())));
        assert_resp_fields(&resp, 1, 200, "OK", &[("Server", b"mh"), ("Content-Length", b"0")]);

        let mut uninit_rsp = [MaybeUninit::uninit(); 4];
        let mut resp_p = Response::new(&mut []);
        assert_eq!(cfg.parse_response_with_uninit_headers(&mut resp_p, b"HTTP/1.1 200 OK\r\nServer: mh\r\n", &mut uninit_rsp), Ok(Status::Partial));
        assert!(resp_p.headers.is_empty());

        let mut uninit_rse = [MaybeUninit::uninit(); 4];
        let mut resp_e = Response::new(&mut []);
        assert_eq!(cfg.parse_response_with_uninit_headers(&mut resp_e, b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", &mut uninit_rse), Err(Error::HeaderName));
        assert!(resp_e.headers.is_empty());

        let mut uninit_rsc = [MaybeUninit::uninit(); 1];
        let mut resp_c = Response::new(&mut []);
        assert_eq!(cfg.parse_response_with_uninit_headers(&mut resp_c, resp_ok, &mut uninit_rsc), Err(Error::TooManyHeaders));
        assert!(resp_c.headers.is_empty());
    }

    #[test]
    fn test_bytes_and_benchable_line_helpers() {
        let mut b = crate::Bytes::new(b"GET /hello HTTP/1.1\r\n");
        assert_eq!(b.pos(), 0);
        assert_eq!(b.len(), 21);
        assert!(!b.is_empty());
        assert_eq!(b.as_ref(), b"GET /hello HTTP/1.1\r\n");
        assert_eq!(b.peek_n::<3>(), Some(*b"GET"));
        assert_eq!(b.peek_n::<30>(), None);
        assert_eq!(unsafe { b.peek_ahead(0) }, Some(b'G'));
        assert_eq!(unsafe { b.peek_ahead(20) }, Some(b'\n'));
        assert_eq!(unsafe { b.peek_ahead(21) }, None);

        assert_eq!(crate::parse_method(&mut b), Ok(Status::Complete("GET")));
        assert_eq!(crate::parse_uri(&mut b), Ok(Status::Complete("/hello")));
        assert_eq!(crate::parse_version(&mut b), Ok(Status::Complete(1)));
        assert_eq!(b.next(), Some(b'\r'));
        assert_eq!(b.next(), Some(b'\n'));
        assert_eq!(b.next(), None);
        assert!(b.is_empty());

        // Low-level Bytes cursor operations
        let mut c = crate::Bytes::new(b"abcdef");
        unsafe { c.bump(); }
        assert_eq!(c.pos(), 1);
        unsafe { c.advance(2); }
        assert_eq!(c.slice(), b"abc");
        assert_eq!(c.pos(), 0);
        unsafe { c.advance(3); }
        assert_eq!(unsafe { c.slice_skip(1) }, b"de");
        assert!(c.is_empty());

        let mut d = crate::Bytes::new(b"xyz");
        unsafe { d.advance_and_commit(1); }
        assert_eq!(d.as_ref(), b"yz");
        let start = d.start();
        let end = d.end();
        assert_eq!(d.as_ptr(), start);
        unsafe { d.set_cursor(end); }
        assert!(d.is_empty());

        // Error & Partial paths for parse_method / parse_uri / parse_version
        let mut bm = crate::Bytes::new(b"CUSTOM ");
        assert_eq!(crate::parse_method(&mut bm), Ok(Status::Complete("CUSTOM")));
        let mut bm_p = crate::Bytes::new(b"GET");
        assert_eq!(crate::parse_method(&mut bm_p), Ok(Status::Partial));
        let mut bm_e = crate::Bytes::new(b" /");
        assert_eq!(crate::parse_method(&mut bm_e), Err(Error::Token));
        let mut bm_e2 = crate::Bytes::new(b"G\x00T ");
        assert_eq!(crate::parse_method(&mut bm_e2), Err(Error::Token));

        let mut bu_utf8 = crate::Bytes::new(b"/caf\xC3\xA9 HTTP/1.1");
        assert_eq!(crate::parse_uri(&mut bu_utf8), Ok(Status::Complete("/café")));
        let mut bu_bad = crate::Bytes::new(b"/bad\xFF HTTP/1.1");
        assert_eq!(crate::parse_uri(&mut bu_bad), Err(Error::Token));
        let mut bu_empty = crate::Bytes::new(b" HTTP/1.1");
        assert_eq!(crate::parse_uri(&mut bu_empty), Err(Error::Token));
        let mut bu_part = crate::Bytes::new(b"/partial");
        assert_eq!(crate::parse_uri(&mut bu_part), Ok(Status::Partial));

        let mut bv0 = crate::Bytes::new(b"HTTP/1.0");
        assert_eq!(crate::parse_version(&mut bv0), Ok(Status::Complete(0)));
        let mut bvp = crate::Bytes::new(b"HTTP/1.");
        assert_eq!(crate::parse_version(&mut bvp), Ok(Status::Partial));
        let mut bve = crate::Bytes::new(b"HTTP/2.0");
        assert_eq!(crate::parse_version(&mut bve), Err(Error::Version));
    }

    #[test]
    fn wave_b2_scan_value_uri_and_strict_boundary_parity() {
        let feat_rt = crate::simd::feature_bits();
        // 1. scan_value & scan_uri 64B prefix/handoff/tail parity with obs-text, HTAB, DEL.
        for len in [56usize, 63, 64, 65, 72, 76, 95, 96, 128, 150] {
            for &(byte, pos) in &[(0x80u8, 8usize), (0x80, 63), (0x80, 64), (b'\t', 63), (b'\t', 64), (0x7f, 63), (0x7f, 64), (0xff, len - 1)] {
                if pos >= len { continue; }
                let mut v = vec![b'v'; len];
                v[pos] = byte;
                v.extend_from_slice(b"\r\n");
                let (a, ha) = crate::headers::scan_value(&v, 0, 0);
                let (b, hb) = crate::headers::scan_value(&v, 0, feat_rt);
                assert_eq!(
                    (matches!(a, crate::headers::ValueScan::Eol(_, _)), ha),
                    (matches!(b, crate::headers::ValueScan::Eol(_, _)), hb),
                    "scan_value parity len={len} byte={byte:#x} pos={pos}",
                );
                if let (crate::headers::ValueScan::Eol(ea, na), crate::headers::ValueScan::Eol(eb, nb)) = (a, b) {
                    assert_eq!((ea, na), (eb, nb));
                }

                let mut u = vec![b'u'; len];
                u[0] = b'/';
                u[pos.max(1)] = byte;
                u.extend_from_slice(b" HTTP/1.1\r\n");
                let ua = crate::headers::scan_uri(&u, 0, 0);
                let ub = crate::headers::scan_uri(&u, 0, feat_rt);
                assert_eq!(
                    matches!(ua, crate::headers::SpaceScan::Space(_, _)),
                    matches!(ub, crate::headers::SpaceScan::Space(_, _)),
                    "scan_uri parity len={len} byte={byte:#x} pos={pos}",
                );
            }
        }

        // 2. Strict Request::parse & Response::parse across 15/16/31/32/63/64/1024B header sizes.
        for hlen in [15usize, 16, 31, 32, 63, 64, 1024] {
            let val = vec![b'z'; hlen];
            let req_buf = [b"GET / HTTP/1.1\r\nX-B: ", &val[..], b"\r\nHost: a\r\n\r\n"].concat();
            let mut hs = [EMPTY_HEADER; 4];
            let mut req = Request::new(&mut hs);
            assert_eq!(req.parse(&req_buf), Ok(Status::Complete(req_buf.len())));
            assert_eq!(req.headers.len(), 2);
            assert_eq!(req.headers[0].value.len(), hlen);

            let resp_buf = [b"HTTP/1.1 200 OK\r\nX-B: ", &val[..], b"\r\nServer: mh\r\n\r\n"].concat();
            let mut rhs = [EMPTY_HEADER; 4];
            let mut resp = Response::new(&mut rhs);
            assert_eq!(resp.parse(&resp_buf), Ok(Status::Complete(resp_buf.len())));
            assert_eq!(resp.headers.len(), 2);
            assert_eq!(resp.headers[0].value.len(), hlen);
        }
    }
}
