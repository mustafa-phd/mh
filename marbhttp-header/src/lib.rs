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
//!
//! ```
//! use marbhttp_header::{EMPTY_HEADER, ParserConfig, Request, Status};
//!
//! let raw = b"GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n";
//! let mut headers = [EMPTY_HEADER; 16];
//! let mut req = Request::new(&mut headers);
//! assert_eq!(ParserConfig::default().parse_request(&mut req, raw), Ok(Status::Complete(raw.len())));
//! assert_eq!((req.method, req.path, req.headers[0].name), (Some("GET"), Some("/items"), "Host"));
//! ```
use core::fmt;
use core::mem::MaybeUninit;
use core::result;
use core::str;
mod headers;
pub mod lazy;
pub mod range;
mod simd;
pub mod span;
use headers::{parse_request_core, parse_response_core};
const fn is_token_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}
const fn make_token_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 {
        ret[i] = is_token_byte(i as u8);
        i += 1;
    }
    ret
}
const fn make_uri_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 {
        ret[i] = (i >= 0x21 && i != 0x7f) || i >= 0x80;
        i += 1;
    }
    ret
}
const fn make_value_map() -> [bool; 256] {
    let mut ret = [false; 256];
    let mut i = 0;
    while i < 256 {
        ret[i] = i == 0x09 || (i >= 0x20 && i != 0x7f) || i >= 0x80;
        i += 1;
    }
    ret
}
pub(crate) static TOKEN_MAP: [bool; 256] = make_token_map();
pub(crate) static URI_MAP: [bool; 256] = make_uri_map();
pub(crate) static HEADER_VALUE_MAP: [bool; 256] = make_value_map();
#[inline]
fn is_method_token(b: u8) -> bool {
    if b.is_ascii_uppercase() {
        true
    } else {
        TOKEN_MAP[b as usize]
    }
}
#[inline]
fn is_header_name_token(b: u8) -> bool {
    TOKEN_MAP[b as usize]
}
#[inline]
fn is_uri_token(b: u8) -> bool {
    URI_MAP[b as usize]
}
#[inline]
fn is_header_value_token(b: u8) -> bool {
    HEADER_VALUE_MAP[b as usize]
}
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description_str())
    }
}
impl core::error::Error for Error {}
/// An error in parsing a chunk size.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InvalidChunkSize;
impl fmt::Display for InvalidChunkSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid chunk size")
    }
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
    pub fn is_complete(&self) -> bool {
        matches!(*self, Status::Complete(..))
    }
    /// Convenience method to check if status is partial.
    #[inline]
    pub fn is_partial(&self) -> bool {
        matches!(*self, Status::Partial)
    }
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
    pub(crate) allow_spaces_after_header_name_in_responses: bool,
    pub(crate) allow_obsolete_multiline_headers_in_responses: bool,
    pub(crate) allow_multiple_spaces_in_request_line_delimiters: bool,
    pub(crate) allow_multiple_spaces_in_response_status_delimiters: bool,
    pub(crate) allow_space_before_first_header_name: bool,
    pub(crate) ignore_invalid_headers_in_responses: bool,
    pub(crate) ignore_invalid_headers_in_requests: bool,
}
impl ParserConfig {
    /// Sets whether spaces and tabs should be allowed after header names in responses.
    pub fn allow_spaces_after_header_name_in_responses(&mut self, value: bool) -> &mut Self {
        self.allow_spaces_after_header_name_in_responses = value;
        self
    }
    /// Sets whether multiple spaces are allowed as delimiters in request lines.
    pub fn allow_multiple_spaces_in_request_line_delimiters(&mut self, value: bool) -> &mut Self {
        self.allow_multiple_spaces_in_request_line_delimiters = value;
        self
    }
    /// Whether multiple spaces are allowed as delimiters in request lines.
    pub fn multiple_spaces_in_request_line_delimiters_are_allowed(&self) -> bool {
        self.allow_multiple_spaces_in_request_line_delimiters
    }
    /// Sets whether multiple spaces are allowed as delimiters in response status lines.
    pub fn allow_multiple_spaces_in_response_status_delimiters(
        &mut self,
        value: bool,
    ) -> &mut Self {
        self.allow_multiple_spaces_in_response_status_delimiters = value;
        self
    }
    /// Whether multiple spaces are allowed as delimiters in response status lines.
    pub fn multiple_spaces_in_response_status_delimiters_are_allowed(&self) -> bool {
        self.allow_multiple_spaces_in_response_status_delimiters
    }
    /// Sets whether obsolete multiline headers should be allowed.
    pub fn allow_obsolete_multiline_headers_in_responses(&mut self, value: bool) -> &mut Self {
        self.allow_obsolete_multiline_headers_in_responses = value;
        self
    }
    /// Whether obsolete multiline headers should be allowed.
    pub fn obsolete_multiline_headers_in_responses_are_allowed(&self) -> bool {
        self.allow_obsolete_multiline_headers_in_responses
    }
    /// Sets whether white space before the first header is allowed.
    pub fn allow_space_before_first_header_name(&mut self, value: bool) -> &mut Self {
        self.allow_space_before_first_header_name = value;
        self
    }
    /// Whether white space before first header is allowed or not.
    pub fn space_before_first_header_name_are_allowed(&self) -> bool {
        self.allow_space_before_first_header_name
    }
    /// Parses a request with the given config.
    pub fn parse_request<'buf>(
        &self,
        request: &mut Request<'_, 'buf>,
        buf: &'buf [u8],
    ) -> Result<usize> {
        request.parse_with_config(buf, self)
    }
    /// Parses a request with the given config and buffer for headers.
    pub fn parse_request_with_uninit_headers<'headers, 'buf>(
        &self,
        request: &mut Request<'headers, 'buf>,
        buf: &'buf [u8],
        headers: &'headers mut [MaybeUninit<Header<'buf>>],
    ) -> Result<usize> {
        request.parse_with_config_and_uninit_headers(buf, self, headers)
    }
    /// Sets whether invalid header lines should be silently ignored in responses.
    pub fn ignore_invalid_headers_in_responses(&mut self, value: bool) -> &mut Self {
        self.ignore_invalid_headers_in_responses = value;
        self
    }
    /// Sets whether invalid header lines should be silently ignored in requests.
    pub fn ignore_invalid_headers_in_requests(&mut self, value: bool) -> &mut Self {
        self.ignore_invalid_headers_in_requests = value;
        self
    }
    /// Parses a response with the given config.
    pub fn parse_response<'buf>(
        &self,
        response: &mut Response<'_, 'buf>,
        buf: &'buf [u8],
    ) -> Result<usize> {
        response.parse_with_config(buf, self)
    }
    /// Parses a response with the given config and buffer for headers.
    pub fn parse_response_with_uninit_headers<'headers, 'buf>(
        &self,
        response: &mut Response<'headers, 'buf>,
        buf: &'buf [u8],
        headers: &'headers mut [MaybeUninit<Header<'buf>>],
    ) -> Result<usize> {
        response.parse_with_config_and_uninit_headers(buf, self, headers)
    }
    fn to_cfg_req(&self) -> headers::Cfg {
        headers::Cfg {
            spaces_after_name: false,
            folding: false,
            space_before_first: self.allow_space_before_first_header_name,
            ignore: self.ignore_invalid_headers_in_requests,
            multi_req: self.allow_multiple_spaces_in_request_line_delimiters,
            multi_resp: false,
        }
    }
    fn to_cfg_resp(&self) -> headers::Cfg {
        headers::Cfg {
            spaces_after_name: self.allow_spaces_after_header_name_in_responses,
            folding: self.allow_obsolete_multiline_headers_in_responses,
            space_before_first: self.allow_space_before_first_header_name,
            ignore: self.ignore_invalid_headers_in_responses,
            multi_req: false,
            multi_resp: self.allow_multiple_spaces_in_response_status_delimiters,
        }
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
    pub fn new(headers: &'h mut [Header<'b>]) -> Request<'h, 'b> {
        Request { method: None, path: None, version: None, headers }
    }
    #[inline(always)]
    fn parse_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: headers::Cfg,
    ) -> Result<usize> {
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
    pub fn parse_with_uninit_headers(
        &mut self,
        buf: &'b [u8],
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
        self.parse_uninit_impl::<true>(buf, headers::Cfg::default(), headers)
    }
    #[inline]
    fn parse_with_config_and_uninit_headers(
        &mut self,
        buf: &'b [u8],
        config: &ParserConfig,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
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
    pub fn new(headers: &'h mut [Header<'b>]) -> Response<'h, 'b> {
        Response { version: None, code: None, reason: None, headers }
    }
    #[inline(always)]
    fn parse_impl<const DEFAULT_CFG: bool>(
        &mut self,
        buf: &'b [u8],
        cfg: headers::Cfg,
    ) -> Result<usize> {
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
    fn parse_with_config_and_uninit_headers(
        &mut self,
        buf: &'b [u8],
        config: &ParserConfig,
        headers: &'h mut [MaybeUninit<Header<'b>>],
    ) -> Result<usize> {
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
        if let Ok(value) = str::from_utf8(self.value) {
            f.field("value", &value);
        } else {
            f.field("value", &self.value);
        }
        f.finish()
    }
}
/// An empty header, useful for constructing a `Header` array to pass in for parsing.
pub const EMPTY_HEADER: Header<'static> = Header { name: "", value: b"" };
/// Parse a buffer of bytes as headers.
pub fn parse_headers<'b: 'h, 'h>(
    src: &'b [u8],
    dst: &'h mut [Header<'b>],
) -> Result<(usize, &'h [Header<'b>])> {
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

/// Error returned by [`validate_chunk_ext`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkExtError {
    Incomplete,
    MalformedSize,
    MalformedExt,
}

/// Shared RFC 9112 §7.1.1 chunk-extension validator starting at `s[i]` immediately after hex digits.
/// Returns the byte offset of the terminating `\r` or `\n` (caller enforces CRLF policy).
#[doc(hidden)]
#[inline(never)]
pub fn validate_chunk_ext(
    s: &[u8],
    mut i: usize,
    max_extension: Option<usize>,
) -> result::Result<usize, ChunkExtError> {
    let total = s.len();
    if i >= total {
        return Err(ChunkExtError::Incomplete);
    }
    if s[i] == b'\r' || s[i] == b'\n' {
        return Ok(i);
    }
    if s[i] == b' ' || s[i] == b'\t' {
        let bws_end = max_extension.map_or(total, |m| total.min(i.saturating_add(m)));
        while i < bws_end && (s[i] == b' ' || s[i] == b'\t') {
            i += 1;
        }
        if i >= total {
            return Err(ChunkExtError::Incomplete);
        }
    }
    if s[i] != b';' {
        return Err(ChunkExtError::MalformedSize);
    }
    let limit = max_extension.map_or(total, |m| total.min((i + 1).saturating_add(m)));
    let next_b = |p: usize| {
        if p < limit {
            Ok(s[p])
        } else if p >= total {
            Err(ChunkExtError::Incomplete)
        } else {
            Err(ChunkExtError::MalformedExt)
        }
    };
    let skip_bws = |p: &mut usize| -> result::Result<bool, ChunkExtError> {
        let st = *p;
        while *p < limit && (s[*p] == b' ' || s[*p] == b'\t') {
            *p += 1;
        }
        if *p >= limit && *p < total && (s[*p] == b' ' || s[*p] == b'\t') {
            return Err(ChunkExtError::MalformedExt);
        }
        Ok(*p > st)
    };
    let is_qbyte = |b: u8| b == b'\t' || (b >= 0x20 && b != 0x7f);
    let mut pos = i;
    loop {
        pos += 1;
        skip_bws(&mut pos)?;
        let nstart = pos;
        while pos < limit && TOKEN_MAP[s[pos] as usize] {
            pos += 1;
        }
        if pos == nstart {
            let _ = next_b(pos)?;
            return Err(ChunkExtError::MalformedExt);
        }
        if pos >= limit && pos < total && TOKEN_MAP[s[pos] as usize] {
            return Err(ChunkExtError::MalformedExt);
        }
        let mut had_bws = skip_bws(&mut pos)?;
        let b =
            if pos < total && (s[pos] == b'\r' || s[pos] == b'\n') { s[pos] } else { next_b(pos)? };
        if b == b'=' {
            pos += 1;
            skip_bws(&mut pos)?;
            let vb = next_b(pos)?;
            if vb == b'"' {
                pos += 1;
                loop {
                    let q = next_b(pos)?;
                    pos += 1;
                    if q == b'"' {
                        break;
                    }
                    if q == b'\\' {
                        if !is_qbyte(next_b(pos)?) {
                            return Err(ChunkExtError::MalformedExt);
                        }
                        pos += 1;
                    } else if !is_qbyte(q) {
                        return Err(ChunkExtError::MalformedExt);
                    }
                }
            } else if TOKEN_MAP[vb as usize] {
                pos += 1;
                while pos < limit && TOKEN_MAP[s[pos] as usize] {
                    pos += 1;
                }
                if pos >= limit && pos < total && TOKEN_MAP[s[pos] as usize] {
                    return Err(ChunkExtError::MalformedExt);
                }
            } else {
                return Err(ChunkExtError::MalformedExt);
            }
            had_bws = skip_bws(&mut pos)?;
        }
        if pos >= total {
            return Err(ChunkExtError::Incomplete);
        }
        match s[pos] {
            b';' if pos < limit => continue,
            b'\r' | b'\n' if !had_bws => return Ok(pos),
            _ => return Err(ChunkExtError::MalformedExt),
        }
    }
}

/// Parse a buffer of bytes as a chunk size. The size is
/// 1-16 hex digits: an empty size line is an error, not a
/// zero chunk. Chunk extensions follow RFC 9112 §7.1.1
/// (`*( BWS ";" BWS token [ BWS "=" BWS (token / quoted-string) ] )`),
/// and trailing whitespace before CRLF is rejected.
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

    pos = match validate_chunk_ext(buf, pos, None) {
        Ok(p) => p,
        Err(ChunkExtError::Incomplete) => return Ok(Status::Partial),
        Err(ChunkExtError::MalformedSize | ChunkExtError::MalformedExt) => {
            return Err(InvalidChunkSize)
        }
    };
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
    pub fn pos(&self) -> usize {
        self.cursor as usize - self.start as usize
    }
    /// # Safety
    ///
    /// The cursor must point within the original slice bounds.
    #[inline]
    pub unsafe fn peek_ahead(&self, n: usize) -> Option<u8> {
        // SAFETY: check distance before add; adding first could wrap.
        if n >= self.len() {
            return None;
        }
        let p = unsafe { self.cursor.add(n) };
        if p < self.end {
            Some(unsafe { *p })
        } else {
            None
        }
    }
    #[inline]
    pub fn peek_n<const N: usize>(&self) -> Option<[u8; N]> {
        self.as_ref().get(..N)?.try_into().ok()
    }
    /// # Safety
    ///
    /// At least 1 byte must remain in the buffer.
    #[inline]
    pub unsafe fn bump(&mut self) {
        unsafe { self.advance(1) }
    }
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
    pub fn len(&self) -> usize {
        self.end as usize - self.cursor as usize
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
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
    pub fn commit(&mut self) {
        self.start = self.cursor;
    }
    /// # Safety
    ///
    /// `n` must be less than or equal to `self.len()`.
    #[inline]
    pub unsafe fn advance_and_commit(&mut self, n: usize) {
        unsafe { self.advance(n) };
        self.commit();
    }
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.cursor
    }
    #[inline]
    pub fn start(&self) -> *const u8 {
        self.start
    }
    #[inline]
    pub fn end(&self) -> *const u8 {
        self.end
    }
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
    fn as_ref(&self) -> &[u8] {
        unsafe { slice_from_ptr_range(self.cursor, self.end) }
    }
}
#[inline]
unsafe fn slice_from_ptr_range<'a>(start: *const u8, end: *const u8) -> &'a [u8] {
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}
impl Iterator for Bytes<'_> {
    type Item = u8;
    #[inline]
    fn next(&mut self) -> Option<u8> {
        if self.cursor < self.end {
            unsafe {
                let b = *self.cursor;
                self.bump();
                Some(b)
            }
        } else {
            None
        }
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
        unsafe {
            bytes.advance(pos);
        }
    } else if matches!(res, Err(Error::Version)) && bytes.len() >= 8 {
        unsafe {
            bytes.advance(8);
        }
    }
    res
}
/// Parse a method from a `Bytes` cursor, for benchmarks.
#[inline]
#[doc(hidden)]
pub fn parse_method<'a>(bytes: &mut Bytes<'a>) -> Result<&'a str> {
    let rem = bytes.as_ref();
    if let Some((_mlen, mws)) = crate::span::match_known_method(rem, 0) {
        unsafe {
            bytes.advance(mws);
        }
        let head = unsafe { bytes.slice_skip(1) };
        return Ok(Status::Complete(unsafe { core::str::from_utf8_unchecked(head) }));
    }
    if rem.is_empty() {
        return Ok(Status::Partial);
    }
    if !is_method_token(rem[0]) {
        return Err(Error::Token);
    }
    let mut p = 1usize;
    while p < rem.len() {
        let b = rem[p];
        if b == b' ' {
            unsafe {
                bytes.advance(p + 1);
            }
            let head = unsafe { bytes.slice_skip(1) };
            return Ok(Status::Complete(unsafe { core::str::from_utf8_unchecked(head) }));
        }
        if !is_method_token(b) {
            return Err(Error::Token);
        }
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
            if sp == 0 {
                return Err(Error::Token);
            }
            unsafe {
                bytes.advance(sp + 1);
            }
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
pub(crate) fn is_tchar_range(b: u8) -> bool {
    matches!(b, b'!' | b'#'..=b'\'' | b'*'..=b'+' | b'-'..=b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~')
}
#[cfg(test)]
mod tests {
    use super::{parse_chunk_size, Error, ParserConfig, Request, Response, Status, EMPTY_HEADER};
    const N: usize = 4;

    fn assert_req_fields(r: &Request, m: &str, p: &str, v: u8, hdrs: &[(&str, &[u8])]) {
        assert_eq!(
            (r.method, r.path, r.version, r.headers.len()),
            (Some(m), Some(p), Some(v), hdrs.len())
        );
        for (h, &(n, val)) in r.headers.iter().zip(hdrs) {
            assert_eq!((h.name, h.value), (n, val));
        }
    }
    fn assert_resp_fields(r: &Response, v: u8, c: u16, reason: &str, hdrs: &[(&str, &[u8])]) {
        assert_eq!(
            (r.version, r.code, r.reason, r.headers.len()),
            (Some(v), Some(c), Some(reason), hdrs.len())
        );
        for (h, &(n, val)) in r.headers.iter().zip(hdrs) {
            assert_eq!((h.name, h.value), (n, val));
        }
    }
    fn assert_req_cfg(
        cfg: &ParserConfig,
        buf: &[u8],
        exp: crate::Result<usize>,
        hdrs: Option<&[(&str, &[u8])]>,
    ) {
        let mut hs = [EMPTY_HEADER; N];
        let mut r = Request::new(&mut hs[..]);
        assert_eq!(cfg.parse_request(&mut r, buf), exp);
        if let Some(h) = hdrs {
            assert_req_fields(&r, "GET", "/", 1, h);
        }
    }
    fn assert_resp_cfg(
        cfg: &ParserConfig,
        buf: &[u8],
        exp: crate::Result<usize>,
        hdrs: Option<&[(&str, &[u8])]>,
    ) {
        let mut hs = [EMPTY_HEADER; N];
        let mut r = Response::new(&mut hs[..]);
        assert_eq!(cfg.parse_response(&mut r, buf), exp);
        if let Some(h) = hdrs {
            assert_resp_fields(&r, 1, 200, "OK", h);
        }
    }

    #[test]
    fn test_request_and_response_core_matrix() {
        type ReqCase<'a> = (&'a [u8], &'a str, &'a str, u8, &'a [(&'a str, &'a [u8])]);
        type RespCase<'a> = (&'a [u8], u8, u16, &'a str, &'a [(&'a str, &'a [u8])]);
        let req_ok: &[ReqCase<'_>] = &[
            (b"GET / HTTP/1.1\r\n\r\n", "GET", "/", 1, &[]),
            (b"GET /thing?data=a HTTP/1.1\r\n\r\n", "GET", "/thing?data=a", 1, &[]),
            (b"GET /thing?data=a^ HTTP/1.1\r\n\r\n", "GET", "/thing?data=a^", 1, &[]),
            (b"GET / HTTP/1.1\r\nHost: foo.com\r\nCookie: \r\n\r\n", "GET", "/", 1, &[("Host", b"foo.com"), ("Cookie", b"")]),
            (b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n", "GET", "/", 1, &[("Host", b"foo.com"), ("Cookie", b"")]),
            (b"GET / HTTP/1.1\r\nUser-Agent: some\tagent\r\n\r\n", "GET", "/", 1, &[("User-Agent", b"some\tagent")]),
            (b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n", "GET", "/", 1, &[("User-Agent", b"1234567890some\tagent")]),
            (b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\t1234567890agent1234567890\r\n\r\n", "GET", "/", 1, &[("User-Agent", b"1234567890some\t1234567890agent1234567890")]),
            (b"GET / HTTP/1.1\r\nUser-Agent:omg-no-space1234567890some1234567890agent1234567890\r\n\r\n", "GET", "/", 1, &[("User-Agent", b"omg-no-space1234567890some1234567890agent1234567890")]),
            (b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n", "GET", "/", 1, &[("A", b"A"), ("B", b"B"), ("C", b"C"), ("D", b"D")]),
            (b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n", "GET", "/", 1, &[("Host", b"foo.com"), ("User-Agent", b"\xe3\x81\xb2\xe3/1.0")]),
            (b"GET / HTTP/1.1\nHost: foo.bar\n\n", "GET", "/", 1, &[("Host", b"foo.bar")]),
            (b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", "GET", "/", 1, &[]),
            (b"\n\nGET / HTTP/1.1\n\n", "GET", "/", 1, &[]),
            (b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n", "GET", "/\\?wayne\\=5", 1, &[]),
        ];
        for &(buf, m, p, v, hdrs) in req_ok {
            let mut hs = [EMPTY_HEADER; N];
            let mut req = Request::new(&mut hs[..]);
            assert_eq!(req.parse(buf), Ok(Status::Complete(buf.len())));
            assert_req_fields(&req, m, p, v, hdrs);
        }
        let req_other: &[(&[u8], crate::Result<usize>)] = &[
            (b"G", Ok(Status::Partial)),
            (b"GE", Ok(Status::Partial)),
            (b"GET", Ok(Status::Partial)),
            (b"GET ", Ok(Status::Partial)),
            (b"GET / HTTP/1.1\r\n\r", Ok(Status::Partial)),
            (b"GET / HTTP/1.", Ok(Status::Partial)),
            (b"GET /", Ok(Status::Partial)),
            (b"GET / ", Ok(Status::Partial)),
            (b"GET\n/ HTTP/1.1\r\nHost: foo.bar\r\n\r\n", Err(Error::Token)),
            (b"GET / HTTP/1!", Err(Error::Version)),
            (b" / HTTP/1.1\r\n\r\n", Err(Error::Token)),
            (b"GET  HTTP/1.1\r\n\r\n", Err(Error::Token)),
            (b"  HTTP/1.1\r\n\r\n", Err(Error::Token)),
        ];
        for &(buf, exp) in req_other {
            assert_req_cfg(&ParserConfig::default(), buf, exp, None);
        }

        let mut hs = [EMPTY_HEADER; N];
        let mut req = Request::new(&mut hs[..]);
        assert_eq!(req.parse(b"GET / HTTP/1.1\r\nHost: yolo\r\n"), Ok(Status::Partial));
        assert_eq!(
            (
                req.method,
                req.path,
                req.version,
                req.headers.len(),
                req.headers[0].name,
                req.headers[0].value
            ),
            (Some("GET"), Some("/"), Some(1), N, "Host", b"yolo".as_slice())
        );
        let req_str = b"GET / HTTP/1.1\r\n\r\n";
        for i in 0..req_str.len() {
            assert_eq!(req.parse(&req_str[..i]), Ok(Status::Partial));
        }

        let resp_ok: &[RespCase<'_>] = &[
            (b"HTTP/1.1 200 OK\r\n\r\n", 1, 200, "OK", &[]),
            (
                b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n",
                0,
                403,
                "Forbidden",
                &[("Server", b"foo.bar")],
            ),
            (b"HTTP/1.1 200 \r\n\r\n", 1, 200, "", &[]),
            (b"HTTP/1.1 200\r\n\r\n", 1, 200, "", &[]),
            (b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n", 1, 200, "", &[("Foo", b"bar")]),
            (b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n", 1, 101, "Switching Protocols\t", &[]),
            (b"HTTP/1.1 200 X\xFFZ\r\n\r\n", 1, 200, "", &[]),
            (b"\n\nHTTP/1.1 200 OK\n\n", 1, 200, "OK", &[]),
            (
                b"HTTP/1.0 200\nContent-type: text/html\n\n",
                0,
                200,
                "",
                &[("Content-type", b"text/html")],
            ),
        ];
        for &(buf, v, c, reason, hdrs) in resp_ok {
            let mut rhs = [EMPTY_HEADER; N];
            let mut res = Response::new(&mut rhs[..]);
            assert_eq!(res.parse(buf), Ok(Status::Complete(buf.len())));
            assert_resp_fields(&res, v, c, reason, hdrs);
        }
        for &(buf, exp) in &[
            (&b"HTTP/1.1 200 \x00\r\n\r\n"[..], Err(Error::Status)),
            (b"HTTP/1.1", Ok(Status::Partial)),
            (b"HTTP/1.1 200", Ok(Status::Partial)),
        ] {
            assert_resp_cfg(&ParserConfig::default(), buf, exp, None);
        }
        let mut rhs = [EMPTY_HEADER; N];
        let mut res = Response::new(&mut rhs[..]);
        assert_eq!(res.parse(b"HTTP/1.1 200 OK\r\nServer: yolo\r\n"), Ok(Status::Partial));
        assert_eq!(
            (
                res.version,
                res.code,
                res.reason,
                res.headers.len(),
                res.headers[0].name,
                res.headers[0].value
            ),
            (Some(1), Some(200), Some("OK"), N, "Server", b"yolo".as_slice())
        );

        const METHOD_REQ: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        let mut mreq = Request::new(&mut []);
        ParserConfig::default().parse_request(&mut mreq, METHOD_REQ).unwrap();
        let mptr = mreq.method.unwrap().as_ptr();
        assert!(
            METHOD_REQ.as_ptr() <= mptr
                && mptr <= unsafe { METHOD_REQ.as_ptr().add(METHOD_REQ.len()) }
        );
    }

    #[test]
    fn test_parser_config_whitespace_folding_ignore_and_decoupled_parity() {
        let def = ParserConfig::default();
        let (
            mut sp_resp,
            mut ign_resp,
            mut ign_req,
            mut fold_cfg,
            mut fold_sp_resp,
            mut sp_ign_resp,
            mut multi_resp,
            mut multi_req,
            mut sbf,
        ) = (
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
            ParserConfig::default(),
        );
        sp_resp.allow_spaces_after_header_name_in_responses(true);
        ign_resp.ignore_invalid_headers_in_responses(true);
        ign_req.ignore_invalid_headers_in_requests(true);
        fold_cfg.allow_obsolete_multiline_headers_in_responses(true);
        fold_sp_resp
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_spaces_after_header_name_in_responses(true);
        sp_ign_resp
            .allow_spaces_after_header_name_in_responses(true)
            .ignore_invalid_headers_in_responses(true);
        multi_resp.allow_multiple_spaces_in_response_status_delimiters(true);
        multi_req.allow_multiple_spaces_in_request_line_delimiters(true);
        sbf.allow_space_before_first_header_name(true);

        let resp_ws = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials : true\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&def, resp_ws, Err(Error::HeaderName), None);
        assert_resp_cfg(
            &sp_resp,
            resp_ws,
            Ok(Status::Complete(77)),
            Some(&[("Access-Control-Allow-Credentials", b"true"), ("Bread", b"baguette")]),
        );
        assert_resp_cfg(
            &ign_resp,
            resp_ws,
            Ok(Status::Complete(77)),
            Some(&[("Bread", b"baguette")]),
        );
        let req_ws = b"GET / HTTP/1.1\r\nHost : localhost\r\n\r\n";
        assert_req_cfg(&def, req_ws, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_req, req_ws, Ok(Status::Complete(36)), None);

        for &(buf, val) in &[
            (
                &b"HTTP/1.1 200 OK\r\nLine-Folded-Header: \r\n   \r\n hello there\r\n\r\n"[..],
                &b"hello there"[..],
            ),
            (
                b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello there\r\n   \r\n \r\n\r\n",
                b"hello there",
            ),
            (
                b"HTTP/1.1 200 OK\r\nLine-Folded-Header: hello  \r\n \r\n there\r\n\r\n",
                b"hello  \r\n \r\n there",
            ),
            (b"HTTP/1.1 200 OK\r\nLine-Folded-Header:   \r\n \r\n \r\n\r\n", b""),
        ] {
            assert_resp_cfg(&def, buf, Err(Error::HeaderName), None);
            assert_resp_cfg(
                &fold_cfg,
                buf,
                Ok(Status::Complete(buf.len())),
                Some(&[("Line-Folded-Header", val)]),
            );
        }

        assert_resp_cfg(&def, b"HTTP/1.1   200  OK\r\n\r\n", Err(Error::Status), None);
        assert_resp_cfg(
            &multi_resp,
            b"HTTP/1.1   200  OK\r\n\r\n",
            Ok(Status::Complete(22)),
            Some(&[]),
        );
        for &b in &[&b"HTTP/1.1 200\rOK\r\n\r\n"[..], b"HTTP/1.1 99 200 OK\r\n\r\n"] {
            assert_resp_cfg(&def, b, Err(Error::Status), None);
            assert_resp_cfg(&multi_resp, b, Err(Error::Status), None);
        }
        assert_req_cfg(&def, b"GET  /    HTTP/1.1\r\n\r\n", Err(Error::Token), None);
        assert_req_cfg(
            &multi_req,
            b"GET  /    HTTP/1.1\r\n\r\n",
            Ok(Status::Complete(22)),
            Some(&[]),
        );
        for &(b, e) in &[
            (&b"GET\r/\rHTTP/1.1\r\n\r\n"[..], Error::Token),
            (b"GET   /foo ohno HTTP/1.1\r\n\r\n", Error::Version),
            (b"GET   /foo\x7Fohno HTTP/1.1\r\n\r\n", Error::Token),
        ] {
            assert_req_cfg(&multi_req, b, Err(e), None);
        }
        assert_req_cfg(&def, b"GET\r/\rHTTP/1.1\r\n\r\n", Err(Error::Token), None);

        let resp_sbf = b"HTTP/1.1 200 OK\r\n Space-Before-Header: hello there\r\n\r\n";
        assert_resp_cfg(&def, resp_sbf, Err(Error::HeaderName), None);
        assert_resp_cfg(
            &sbf,
            resp_sbf,
            Ok(Status::Complete(resp_sbf.len())),
            Some(&[("Space-Before-Header", b"hello there")]),
        );
        assert_resp_cfg(
            &def,
            b"HTTP/1.1 200 OK\r\nfoo:bar\r\n\r\n",
            Ok(Status::Complete(28)),
            Some(&[("foo", b"bar")]),
        );
        for &b in &[
            &b" GET / HTTP/1.1\r\nfoo:bar\r\n\r\n"[..],
            b"P()ST / HTTP/1.1\r\nfoo:bar\r\n\r\n",
            b"GET /test?post=I\xE2msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n",
        ] {
            assert_req_cfg(&def, b, Err(Error::Token), None);
        }
        let mut hs = [EMPTY_HEADER; 8];
        let mut req = Request::new(&mut hs[..1]);
        assert_eq!(def.parse_request(&mut req, b"GET /test?post=I\xE2\x80\x99msorryIforkedyou HTTP/1.1\r\nHost: example.org\r\n\r\n"), Ok(Status::Complete(67)));
        assert_req_fields(
            &req,
            "GET",
            "/test?post=I’msorryIforkedyou",
            1,
            &[("Host", b"example.org")],
        );

        // Ignore invalid headers matrix
        for &(r_buf, q_buf, use_fold_sp) in &[
            (&b"HTTP/1.1 200 OK\r\n: hello\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\n: hello\r\nBread: baguette\r\n\r\n"[..], false),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\xFF  : true\r\nBread: baguette\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials\r\nBread: baguette\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \r\n hello\r\nBread: baguette\r\n\r\n", true),
        ] {
            assert_resp_cfg(if use_fold_sp { &fold_sp_resp } else { &sp_resp }, r_buf, Err(Error::HeaderName), None);
            assert_resp_cfg(&ign_resp, r_buf, Ok(Status::Complete(r_buf.len())), Some(&[("Bread", b"baguette")]));
            assert_req_cfg(&def, q_buf, Err(Error::HeaderName), None);
            assert_req_cfg(&ign_req, q_buf, Ok(Status::Complete(q_buf.len())), None);
        }
        let q_sp = b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials  : true\r\nBread: baguette\r\n\r\n";
        assert_req_cfg(&sp_resp, q_sp, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_resp, q_sp, Err(Error::HeaderName), None);
        for &(r_buf, q_buf, err) in &[
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\0entials: hello\r\nBread: baguette\r\n\r\n"[..], Error::HeaderName),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Cred\rentials: hello\r\nBread: baguette\r\n\r\n", Error::HeaderName),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\0o\r\nBread: baguette\r\n\r\n", Error::HeaderValue),
        ] {
            for c in [&def, &ign_resp] { assert_resp_cfg(c, r_buf, Err(err), None); }
            for c in [&def, &ign_req] { assert_req_cfg(c, q_buf, Err(err), None); }
        }
        let r_nul_ws = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n";
        assert_resp_cfg(&sp_resp, r_nul_ws, Err(Error::HeaderName), None);
        assert_resp_cfg(&sp_ign_resp, r_nul_ws, Err(Error::HeaderName), None);
        assert_req_cfg(&ign_req, b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials   \0: hello\r\nBread: baguette\r\n\r\n", Err(Error::HeaderName), None);
        for &(r_buf, q_buf) in &[
            (&b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n"[..], &b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o\r\nBread: baguette\r\n\r\n"[..]),
            (b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n", b"GET / HTTP/1.1\r\nAccess-Control-Allow-Credentials: hell\x01o  \n world!\r\nBread: baguette\r\n\r\n"),
        ] {
            assert_resp_cfg(&def, r_buf, Err(Error::HeaderValue), None);
            assert_resp_cfg(&ign_resp, r_buf, Ok(Status::Complete(r_buf.len())), Some(&[("Bread", b"baguette")]));
            assert_req_cfg(&def, q_buf, Err(Error::HeaderValue), None);
            assert_req_cfg(&ign_req, q_buf, Ok(Status::Complete(q_buf.len())), Some(&[("Bread", b"baguette")]));
        }

        // Decoupled SIMD parity for ParserConfig flags
        let req_buf = b"GET   /multi-space   HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
        let mut req = Request::new(&mut hs);
        assert_eq!(multi_req.parse_request(&mut req, req_buf), Ok(Status::Complete(req_buf.len())));
        assert_eq!(
            (
                req.method,
                req.path,
                req.version,
                req.headers.len(),
                req.headers[0].name,
                req.headers[0].value
            ),
            (Some("GET"), Some("/multi-space"), Some(1), 3, "Host", b"example.com".as_slice())
        );
        let resp_buf = b"HTTP/1.1   404   Not Found\r\nServer: marb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut resp = Response::new(&mut hs);
        assert_eq!(
            multi_resp.parse_response(&mut resp, resp_buf),
            Ok(Status::Complete(resp_buf.len()))
        );
        assert_eq!(
            (resp.version, resp.code, resp.reason, resp.headers.len()),
            (Some(1), Some(404), Some("Not Found"), 3)
        );
        let req_sbf = b"GET / HTTP/1.1\r\n \t Host: example.com\r\nAccept: */*\r\n\r\n";
        let mut req = Request::new(&mut hs);
        assert_eq!(sbf.parse_request(&mut req, req_sbf), Ok(Status::Complete(req_sbf.len())));
        assert_eq!((req.headers.len(), req.headers[0].name), (2, "Host"));
        let resp_sbf2 = b"HTTP/1.1 200 OK\r\n  Content-Length: 0\r\nServer: marb\r\n\r\n";
        let mut resp = Response::new(&mut hs);
        assert_eq!(sbf.parse_response(&mut resp, resp_sbf2), Ok(Status::Complete(resp_sbf2.len())));
        assert_eq!((resp.headers.len(), resp.headers[0].name), (2, "Content-Length"));
        assert_req_cfg(&sbf, b"GET / HTTP/1.1\r\n \t \r\n", Ok(Status::Complete(21)), Some(&[]));
        assert_req_cfg(&sbf, b"GET / HTTP/1.1\r\n     \t  ", Ok(Status::Partial), None);
        assert_req_cfg(
            &sbf,
            b"GET / HTTP/1.1\r\n Host: example.com\r\n Second: bad\r\n\r\n",
            Err(Error::HeaderName),
            None,
        );
    }

    #[test]
    fn test_chunk_size_and_utf8_paths() {
        for &(inp, exp) in &[
            (&b"0\r\n"[..], Status::Complete((3, 0))),
            (b"12\r\nchunk", Status::Complete((4, 18))),
            (b"3086d\r\n", Status::Complete((7, 198765))),
            (b"3735AB1;foo=\"bar*\"\r\n", Status::Complete((20, 57891505))),
            (b"3735ab1 ; baz\r\n", Status::Complete((15, 57891505))),
            (b"5;a=1;b=\"x\\\"y\\\\z\"\r\n", Status::Complete((19, 5))),
            (b"77a65\r", Status::Partial),
            (b"ab", Status::Partial),
            (b"5;a=\"esc\\", Status::Partial),
            (b"5;a=\"unclosed", Status::Partial),
            (b"5 ;", Status::Partial),
            (b"ffffffffffffffff\r\n", Status::Complete((18, u64::MAX))),
        ] {
            assert_eq!(parse_chunk_size(inp), Ok(exp));
        }
        for &inp in &[
            &b"567f8a\rfoo"[..],
            b"567xf8a\r\n",
            b"1ffffffffffffffff\r\n",
            b"Affffffffffffffff\r\n",
            b"fffffffffffffffff\r\n",
            b"\r\n",
            b";x\r\n",
            b"5;x\ny\r\n",
            b"5;\0\r\n",
            b"5;x\x7f\r\n",
            b"5;====\"unterminated\r\n",
            b"5;\r\n",
            b"5;=val\r\n",
            b"5;foo bar*\r\n",
            b"5   \r\n",
            b"5;a=1 \r\n",
            b"5;a=\"bad\r\n\"\r\n",
            b"5;a=\"\\\r\"\r\n",
            b"3735AB1;foo bar*\r\n",
            b"3735ab1 ; baz \r\n",
        ] {
            assert_eq!(parse_chunk_size(inp), Err(crate::InvalidChunkSize));
        }

        let utf8_cases: &[(&[u8], bool)] = &[
            (b"!", true),
            (b"~", true),
            (&[0xC2, 0x80], true),
            (&[0xDF, 0xBF], true),
            (&[0xE0, 0xA0, 0x80], true),
            (&[0xED, 0x9F, 0xBF], true),
            (&[0xEE, 0x80, 0x80], true),
            (&[0xEF, 0xBF, 0xBF], true),
            (&[0xF0, 0x90, 0x80, 0x80], true),
            (&[0xF4, 0x8F, 0xBF, 0xBF], true),
            (&[0xC0, 0x80], false),
            (&[0xC1, 0xBF], false),
            (&[0xE0, 0x80, 0x80], false),
            (&[0xE0, 0x9F, 0xBF], false),
            (&[0xF0, 0x80, 0x80, 0x80], false),
            (&[0xF0, 0x8F, 0xBF, 0xBF], false),
            (&[0xED, 0xA0, 0x80], false),
            (&[0xED, 0xAD, 0xBF], false),
            (&[0xED, 0xB0, 0x80], false),
            (&[0xED, 0xBF, 0xBF], false),
            (&[0xF4, 0x90, 0x80, 0x80], false),
            (&[0xF5, 0x80, 0x80, 0x80], false),
            (&[0xF8, 0x88, 0x80, 0x80], false),
            (&[0xFE], false),
            (&[0xFF], false),
            (&[0x80], false),
            (&[0xBF], false),
            (&[0x80, 0x80], false),
            (&[0xC2], false),
            (&[0xE0, 0xA0], false),
            (&[0xE2, 0x80], false),
            (&[0xF0, 0x90, 0x80], false),
            (&[0xF4, 0x8F, 0xBF], false),
            (&[0xC2, b'!'], false),
            (&[0xE2, 0x80, b'!'], false),
            (&[0xF0, 0x90, 0x80, b'!'], false),
        ];
        let mut cfg = ParserConfig::default();
        cfg.allow_multiple_spaces_in_request_line_delimiters(true);
        let mut stack_buf = [b'a'; 256];
        for &(pp, sp) in &[(0usize, 0usize), (62, 70), (130, 16)] {
            for &(bytes, ok) in utf8_cases {
                assert_eq!(core::str::from_utf8(bytes).is_ok(), ok);
                stack_buf[..5].copy_from_slice(b"GET /");
                stack_buf[5..5 + pp].fill(b'a');
                let mut n = 5 + pp;
                stack_buf[n..n + bytes.len()].copy_from_slice(bytes);
                n += bytes.len();
                stack_buf[n..n + sp].fill(b'b');
                n += sp;
                stack_buf[n..n + 13].copy_from_slice(b" HTTP/1.1\r\n\r\n");
                n += 13;
                let mut hs = [EMPTY_HEADER; N];
                let mut r = Request::new(&mut hs[..]);
                assert_eq!(
                    cfg.parse_request(&mut r, &stack_buf[..n]),
                    if ok { Ok(Status::Complete(n)) } else { Err(Error::Token) }
                );
            }
        }
    }

    #[test]
    fn test_scan_uri_method_value_and_response_fast_paths() {
        let feat_rt = crate::simd::feature_bits();
        let mut uris: Vec<Vec<u8>> = vec![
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
        for n in [31usize, 32, 63, 64, 100, 127, 128, 129, 160, 192, 256] {
            let mut base = vec![b'a'; n];
            base[0] = b'/';
            uris.push(base.clone());
            let mut v = base;
            v.extend_from_slice(b" HTTP/1.1\r\n");
            uris.push(v.clone());
            let (long_pos, short_pos) = ([4usize, 62, 64, 96, n - 4], [4usize, n - 4]);
            for &pos in if n >= 128 { &long_pos[..] } else { &short_pos[..] } {
                if pos + 3 < n {
                    let mut ok = v.clone();
                    ok[pos..pos + 3].copy_from_slice(b"\xE2\x80\x99");
                    uris.push(ok);
                    let mut bad = v.clone();
                    bad[pos..pos + 3].copy_from_slice(b"\xED\xA0\x80");
                    uris.push(bad);
                }
                for &ctrl in &[0x01u8, 0x7f, b' '] {
                    let mut c = v.clone();
                    c[pos] = ctrl;
                    uris.push(c);
                }
            }
        }
        for uri in &uris {
            let buf = [&b"GET "[..], uri].concat();
            match (crate::headers::scan_uri(&buf, 4, 0), crate::headers::scan_uri(&buf, 4, feat_rt))
            {
                (
                    crate::headers::SpaceScan::Space(a, ha),
                    crate::headers::SpaceScan::Space(b, hb),
                ) => assert_eq!((a, ha), (b, hb)),
                (
                    crate::headers::SpaceScan::Invalid(()),
                    crate::headers::SpaceScan::Invalid(()),
                )
                | (crate::headers::SpaceScan::Eof, crate::headers::SpaceScan::Eof) => {}
                _ => panic!("URI scan mismatch len={}", buf.len()),
            }
        }

        let check_method = |buf: &[u8], start: usize| match (
            crate::headers::scan_method(buf, start, 0),
            crate::headers::scan_method(buf, start, feat_rt),
        ) {
            (crate::headers::MethodScan::Space(a), crate::headers::MethodScan::Space(b)) => {
                assert_eq!(a, b)
            }
            (crate::headers::MethodScan::Invalid(()), crate::headers::MethodScan::Invalid(()))
            | (crate::headers::MethodScan::Eof, crate::headers::MethodScan::Eof) => {}
            _ => panic!("method scan mismatch"),
        };
        for len in [1usize, 7, 31, 32, 33, 48, 64] {
            let mut m = vec![b'A'; len];
            check_method(&m, 0);
            let mut sp = [&m[..], b" / HTTP/1.1\r\n"].concat();
            check_method(&sp, 0);
            check_method(&[&b"\r\n"[..], &sp].concat(), 2);
            for &bad in &[0x00u8, 0x1f, b'(', b':', 0x7f, 0x80] {
                for pos in [0, len / 2, len - 1] {
                    m[pos] = bad;
                    sp[pos] = bad;
                    check_method(&m, 0);
                    check_method(&sp, 0);
                    m[pos] = b'A';
                    sp[pos] = b'A';
                }
            }
        }

        // Request & response fast paths + scan_value parity
        let mut hs = [EMPTY_HEADER; N];
        let mut req = Request::new(&mut hs);
        assert_eq!(req.parse(b"GET / HTTP/1.2\r\nHost: a\r\n\r\n"), Err(Error::Version));
        assert_eq!(req.version, None);
        assert_eq!(req.parse(b"GET / HTTP/1.1\rXHost: a\r\n\r\n"), Err(Error::NewLine));
        assert_eq!(req.version, Some(1));
        assert_eq!(req.parse(b"GET / HTTP/1.0\nHost: a\n\n"), Ok(Status::Complete(24)));
        assert_eq!((req.method, req.version, req.headers.len()), (Some("GET"), Some(0), 1));

        let parse_ok = |buf: &[u8], code: u16, reason: &str| {
            let mut h = [EMPTY_HEADER; N];
            let mut resp = Response::new(&mut h);
            assert_eq!(resp.parse(buf), Ok(Status::Complete(buf.len())));
            assert_eq!(
                (resp.version, resp.code, resp.reason, resp.headers.len()),
                (Some(1), Some(code), Some(reason), 1)
            );
            resp.reason.unwrap().as_ptr()
        };
        let b200 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let rptr = parse_ok(b200, 200, "OK");
        assert!(rptr >= b200.as_ptr() && rptr < unsafe { b200.as_ptr().add(b200.len()) });
        for &(line, code, reason) in &[
            (&b"HTTP/1.1 500 Internal Server Error Extended Reason Phrase\r\nContent-Length: 0\r\n\r\n"[..], 500u16, "Internal Server Error Extended Reason Phrase"),
            (b"HTTP/1.1 200 \x80bcdefghijklmnopqrstuvwxyz0123456789\r\nContent-Length: 0\r\n\r\n", 200, ""),
            (b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x80z0123456789\r\nContent-Length: 0\r\n\r\n", 200, ""),
            (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 404, "Not Found"),
            (b"HTTP/1.1 301 Moved Permanently\r\nLocation: /new\r\n\r\n", 301, "Moved Permanently"),
            (b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n", 500, "Internal Server Error"),
            (b"HTTP/1.1 204 \r\nContent-Length: 0\r\n\r\n", 204, ""), (b"HTTP/1.1 204\r\nContent-Length: 0\r\n\r\n", 204, ""),
            (b"HTTP/1.1 204\nContent-Length: 0\n\n", 204, ""), (b"HTTP/1.1 204 \nContent-Length: 0\n\n", 204, ""),
        ] { parse_ok(line, code, reason); }
        for rb in [
            b"Not\tFound".to_vec(),
            b"1234567\t890".to_vec(),
            [vec![b'A'; 63], vec![b'\t'], vec![b'B'; 72]].concat(),
        ] {
            let b = [&b"HTTP/1.1 404 "[..], &rb, b"\r\nContent-Length: 0\r\n\r\n"].concat();
            parse_ok(&b, 404, core::str::from_utf8(&rb).unwrap());
        }
        for &(len, pos) in &[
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
            let mut r = vec![b'r'; len];
            r[pos] = 0x80;
            parse_ok(
                &[&b"HTTP/1.1 200 "[..], &r, b"\r\nContent-Length: 0\r\n\r\n"].concat(),
                200,
                "",
            );
        }
        for &bad in &[0x00u8, 0x08, 0x0b, 0x1f, 0x7f] {
            for &(len, pos) in
                &[(4usize, 2usize), (10, 7), (10, 9), (140, 63), (140, 100), (140, 139)]
            {
                let mut r = vec![b'x'; len];
                r[pos] = bad;
                let bad_buf = [&b"HTTP/1.1 500 "[..], &r, b"\r\n\r\n"].concat();
                let mut h = [EMPTY_HEADER; N];
                assert_eq!(Response::new(&mut h).parse(&bad_buf), Err(Error::Status));
            }
        }
        for &(b, exp) in &[
            (&b"HTTP/1.1 200 abcdefghijklmnopqrstuvwx\x00z0123456789\r\nContent-Length: 0\r\n\r\n"[..], Err(Error::Status)),
            (b"HTTP/1.1 404 Not Found\rX\r\n\r\n", Err(Error::Status)), (b"HTTP/1.1 404 Not Found\r", Ok(Status::Partial)),
            (b"HTTP/1.1 404 ", Ok(Status::Partial)), (b"HTTP/1.1 404 Not", Ok(Status::Partial)), (b"HTTP/1.1 500 Internal Server Error", Ok(Status::Partial)),
        ] { assert_eq!(Response::new(&mut hs).parse(b), exp); }

        for len in [0usize, 1, 7, 8, 9, 31, 32, 63, 64, 65, 128, 150] {
            let mut b = b"HTTP/1.1 200 ".to_vec();
            b.resize(13 + len, b'a');
            b.extend_from_slice(b"\r\n");
            let chk = |s: &[u8]| {
                let ((s0, h0), (s1, h1)) = (
                    crate::headers::scan_value(s, 13, 0),
                    crate::headers::scan_value(s, 13, feat_rt),
                );
                assert_eq!(h0, h1);
                match (s0, s1) {
                    (
                        crate::headers::ValueScan::Eol(p0, c0),
                        crate::headers::ValueScan::Eol(p1, c1),
                    ) => assert_eq!((p0, c0), (p1, c1)),
                    (
                        crate::headers::ValueScan::Invalid(()),
                        crate::headers::ValueScan::Invalid(()),
                    )
                    | (crate::headers::ValueScan::Eof, crate::headers::ValueScan::Eof) => {}
                    _ => panic!("scan_value mismatch"),
                }
            };
            chk(&b);
            chk(&b[..13 + len]);
            if len > 0 {
                let mut obs = b.clone();
                obs[13 + len - 1] = 0x80;
                chk(&obs);
                let mut del = b.clone();
                del[13 + len / 2] = 0x7f;
                chk(&del);
            }
        }
        for len in [56usize, 63, 64, 65, 72, 76, 95, 96, 128, 150] {
            for &(byte, pos) in &[
                (0x80u8, 8usize),
                (0x80, 63),
                (0x80, 64),
                (b'\t', 63),
                (b'\t', 64),
                (0x7f, 63),
                (0x7f, 64),
                (0xff, len - 1),
            ] {
                if pos >= len {
                    continue;
                }
                let mut v = vec![b'v'; len];
                v[pos] = byte;
                v.extend_from_slice(b"\r\n");
                let ((a, ha), (b, hb)) = (
                    crate::headers::scan_value(&v, 0, 0),
                    crate::headers::scan_value(&v, 0, feat_rt),
                );
                assert_eq!(
                    (matches!(a, crate::headers::ValueScan::Eol(_, _)), ha),
                    (matches!(b, crate::headers::ValueScan::Eol(_, _)), hb)
                );
                if let (
                    crate::headers::ValueScan::Eol(ea, na),
                    crate::headers::ValueScan::Eol(eb, nb),
                ) = (a, b)
                {
                    assert_eq!((ea, na), (eb, nb));
                }
                let mut u = vec![b'u'; len];
                u[0] = b'/';
                u[pos.max(1)] = byte;
                u.extend_from_slice(b" HTTP/1.1\r\n");
                assert_eq!(
                    matches!(
                        crate::headers::scan_uri(&u, 0, 0),
                        crate::headers::SpaceScan::Space(_, _)
                    ),
                    matches!(
                        crate::headers::scan_uri(&u, 0, feat_rt),
                        crate::headers::SpaceScan::Space(_, _)
                    )
                );
            }
        }
        for hlen in [15usize, 16, 31, 32, 63, 64, 1024] {
            let val = vec![b'z'; hlen];
            let req_buf = [&b"GET / HTTP/1.1\r\nX-B: "[..], &val, b"\r\nHost: a\r\n\r\n"].concat();
            let mut h1 = [EMPTY_HEADER; N];
            let mut r = Request::new(&mut h1);
            assert_eq!(r.parse(&req_buf), Ok(Status::Complete(req_buf.len())));
            assert_eq!((r.headers.len(), r.headers[0].value.len()), (2, hlen));
            let resp_buf =
                [&b"HTTP/1.1 200 OK\r\nX-B: "[..], &val, b"\r\nServer: mh\r\n\r\n"].concat();
            let mut h2 = [EMPTY_HEADER; N];
            let mut p = Response::new(&mut h2);
            assert_eq!(p.parse(&resp_buf), Ok(Status::Complete(resp_buf.len())));
            assert_eq!((p.headers.len(), p.headers[0].value.len()), (2, hlen));
        }
    }

    #[test]
    fn test_reuse_status_config_uninit_and_bytes_apis() {
        use core::mem::MaybeUninit;
        let mut hs = [EMPTY_HEADER; N];
        let mut req = Request::new(&mut hs);
        let ok_req = b"POST /items HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        assert_eq!(req.parse(ok_req), Ok(Status::Complete(ok_req.len())));
        assert_eq!(
            (req.method, req.path, req.version, req.headers.len()),
            (Some("POST"), Some("/items"), Some(1), 2)
        );
        assert_eq!(req.parse(b"GET /par"), Ok(Status::Partial));
        assert_eq!(
            (req.method, req.path, req.version, req.headers.len()),
            (Some("GET"), None, None, 2)
        );
        assert_eq!(req.parse(b"BAD\x00 / HTTP/1.1\r\n\r\n"), Err(Error::Token));
        assert_eq!((req.method, req.path, req.version, req.headers.len()), (None, None, None, 2));
        assert_eq!(
            ParserConfig::default().parse_request(&mut req, b"PUT /ok HTTP/9.9\r\n\r\n"),
            Err(Error::Version)
        );
        assert_eq!(
            (req.method, req.path, req.version, req.headers.len()),
            (Some("PUT"), Some("/ok"), None, 2)
        );

        let mut rhs = [EMPTY_HEADER; N];
        let mut resp = Response::new(&mut rhs);
        let ok_resp = b"HTTP/1.1 200 OK\r\nServer: m\r\n\r\n";
        assert_eq!(resp.parse(ok_resp), Ok(Status::Complete(ok_resp.len())));
        assert_eq!(resp.parse(b"HTTP/1.0 20"), Ok(Status::Partial));
        assert_eq!(
            (resp.version, resp.code, resp.reason, resp.headers.len()),
            (Some(0), None, None, 1)
        );
        assert_eq!(resp.parse(b"BAD/1.1 200 OK\r\n\r\n"), Err(Error::Version));
        assert_eq!((resp.version, resp.code, resp.reason), (None, None, None));
        assert_eq!(
            ParserConfig::default().parse_response(&mut resp, b"HTTP/1.1 200 Bad\x00\r\n\r\n"),
            Err(Error::Status)
        );
        assert_eq!((resp.version, resp.code, resp.reason), (Some(1), Some(200), None));

        // Status, ParserConfig getters, top-level parse_headers
        let (c, p): (Status<usize>, Status<usize>) = (Status::Complete(42), Status::Partial);
        assert!(
            c.is_complete()
                && !c.is_partial()
                && p.is_partial()
                && !p.is_complete()
                && c.unwrap() == 42
        );
        let mut cfg = ParserConfig::default();
        assert!(
            !cfg.multiple_spaces_in_request_line_delimiters_are_allowed()
                && !cfg.multiple_spaces_in_response_status_delimiters_are_allowed()
                && !cfg.obsolete_multiline_headers_in_responses_are_allowed()
                && !cfg.space_before_first_header_name_are_allowed()
        );
        cfg.allow_multiple_spaces_in_request_line_delimiters(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .allow_obsolete_multiline_headers_in_responses(true)
            .allow_space_before_first_header_name(true);
        assert!(
            cfg.multiple_spaces_in_request_line_delimiters_are_allowed()
                && cfg.multiple_spaces_in_response_status_delimiters_are_allowed()
                && cfg.obsolete_multiline_headers_in_responses_are_allowed()
                && cfg.space_before_first_header_name_are_allowed()
        );

        let mut dst = [EMPTY_HEADER; N];
        let raw = b"Host: example.com\r\nX-Test:  val \t\r\n\r\ntrailing";
        let Ok(Status::Complete((37, hs2))) = crate::parse_headers(raw, &mut dst) else {
            panic!("parse_headers");
        };
        assert_eq!(
            (hs2.len(), hs2[0].name, hs2[0].value, hs2[1].name, hs2[1].value),
            (2, "Host", b"example.com".as_slice(), "X-Test", b"val".as_slice())
        );
        assert_eq!(crate::parse_headers(b"Host: example.com\r\n", &mut dst), Ok(Status::Partial));
        assert_eq!(crate::parse_headers(b"Bad Name: 1\r\n\r\n", &mut dst), Err(Error::HeaderName));
        assert_eq!(crate::parse_headers(raw, &mut [EMPTY_HEADER; 1]), Err(Error::TooManyHeaders));
        assert_eq!(crate::parse_headers(b"\r\n", &mut []), Ok(Status::Complete((2, &[][..]))));

        // Uninit header APIs
        let def = ParserConfig::default();
        let req_ok = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Id: 7\r\n\r\n";
        let mut u = [MaybeUninit::uninit(); 4];
        let mut r = Request::new(&mut []);
        assert_eq!(r.parse_with_uninit_headers(req_ok, &mut u), Ok(Status::Complete(req_ok.len())));
        assert_req_fields(&r, "GET", "/ok", 1, &[("Host", b"example.com"), ("X-Id", b"7")]);
        for &(buf, cap, exp) in &[
            (&b"GET /ok HTTP/1.1\r\nHost: partial"[..], 4, Ok(Status::Partial)),
            (b"GET /ok HTTP/1.1\r\nBad Name: 1\r\n\r\n", 4, Err(Error::HeaderName)),
            (req_ok.as_slice(), 1, Err(Error::TooManyHeaders)),
        ] {
            let mut u2 = [MaybeUninit::uninit(); 4];
            let mut r2 = Request::new(&mut []);
            assert_eq!(r2.parse_with_uninit_headers(buf, &mut u2[..cap]), exp);
            assert!(r2.headers.is_empty());
        }
        let mut cfg_req = ParserConfig::default();
        cfg_req.allow_multiple_spaces_in_request_line_delimiters(true);
        let req_multi = b"POST   /multi   HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        let mut u = [MaybeUninit::uninit(); 4];
        let mut r = Request::new(&mut []);
        assert_eq!(
            cfg_req.parse_request_with_uninit_headers(&mut r, req_multi, &mut u),
            Ok(Status::Complete(req_multi.len()))
        );
        assert_req_fields(&r, "POST", "/multi", 1, &[("Host", b"a"), ("X", b"1")]);
        for &(buf, cap, exp) in &[
            (&b"GET / HTTP/1.1\r\nA: 1\r\n"[..], 4, Ok(Status::Partial)),
            (b"BAD\x00 / HTTP/1.1\r\n\r\n", 4, Err(Error::Token)),
            (req_ok.as_slice(), 1, Err(Error::TooManyHeaders)),
        ] {
            let mut u2 = [MaybeUninit::uninit(); 4];
            let mut r2 = Request::new(&mut []);
            assert_eq!(def.parse_request_with_uninit_headers(&mut r2, buf, &mut u2[..cap]), exp);
            assert!(r2.headers.is_empty());
        }
        let resp_ok = b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 0\r\n\r\n";
        let mut u = [MaybeUninit::uninit(); 4];
        let mut p = Response::new(&mut []);
        assert_eq!(
            def.parse_response_with_uninit_headers(&mut p, resp_ok, &mut u),
            Ok(Status::Complete(resp_ok.len()))
        );
        assert_resp_fields(&p, 1, 200, "OK", &[("Server", b"mh"), ("Content-Length", b"0")]);
        for &(buf, cap, exp) in &[
            (&b"HTTP/1.1 200 OK\r\nServer: mh\r\n"[..], 4, Ok(Status::Partial)),
            (b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", 4, Err(Error::HeaderName)),
            (resp_ok.as_slice(), 1, Err(Error::TooManyHeaders)),
        ] {
            let mut u2 = [MaybeUninit::uninit(); 4];
            let mut p2 = Response::new(&mut []);
            assert_eq!(def.parse_response_with_uninit_headers(&mut p2, buf, &mut u2[..cap]), exp);
            assert!(p2.headers.is_empty());
        }

        // Bytes cursor & benchable line helpers
        let mut b = crate::Bytes::new(b"GET /hello HTTP/1.1\r\n");
        assert_eq!(
            (b.pos(), b.len(), b.is_empty(), b.as_ref(), b.peek_n::<3>(), b.peek_n::<30>()),
            (0, 21, false, &b"GET /hello HTTP/1.1\r\n"[..], Some(*b"GET"), None)
        );
        assert_eq!(
            (unsafe { b.peek_ahead(0) }, unsafe { b.peek_ahead(20) }, unsafe { b.peek_ahead(21) }),
            (Some(b'G'), Some(b'\n'), None)
        );
        assert_eq!(
            (crate::parse_method(&mut b), crate::parse_uri(&mut b), crate::parse_version(&mut b)),
            (Ok(Status::Complete("GET")), Ok(Status::Complete("/hello")), Ok(Status::Complete(1)))
        );
        assert_eq!(
            (b.next(), b.next(), b.next(), b.is_empty()),
            (Some(b'\r'), Some(b'\n'), None, true)
        );
        let mut c = crate::Bytes::new(b"abcdef");
        unsafe {
            c.bump();
        }
        assert_eq!(c.pos(), 1);
        unsafe {
            c.advance(2);
        }
        assert_eq!((c.slice(), c.pos()), (&b"abc"[..], 0));
        unsafe {
            c.advance(3);
        }
        assert_eq!((unsafe { c.slice_skip(1) }, c.is_empty()), (&b"de"[..], true));
        let mut d = crate::Bytes::new(b"xyz");
        unsafe {
            d.advance_and_commit(1);
        }
        assert_eq!((d.as_ref(), d.as_ptr()), (&b"yz"[..], d.start()));
        let end = d.end();
        unsafe {
            d.set_cursor(end);
        }
        assert!(d.is_empty());
        assert_eq!(
            crate::parse_method(&mut crate::Bytes::new(b"CUSTOM ")),
            Ok(Status::Complete("CUSTOM"))
        );
        assert_eq!(crate::parse_method(&mut crate::Bytes::new(b"GET")), Ok(Status::Partial));
        assert_eq!(crate::parse_method(&mut crate::Bytes::new(b" /")), Err(Error::Token));
        assert_eq!(crate::parse_method(&mut crate::Bytes::new(b"G\x00T ")), Err(Error::Token));
        assert_eq!(
            crate::parse_uri(&mut crate::Bytes::new(b"/caf\xC3\xA9 HTTP/1.1")),
            Ok(Status::Complete("/café"))
        );
        assert_eq!(
            crate::parse_uri(&mut crate::Bytes::new(b"/bad\xFF HTTP/1.1")),
            Err(Error::Token)
        );
        assert_eq!(crate::parse_uri(&mut crate::Bytes::new(b" HTTP/1.1")), Err(Error::Token));
        assert_eq!(crate::parse_uri(&mut crate::Bytes::new(b"/partial")), Ok(Status::Partial));
        assert_eq!(
            crate::parse_version(&mut crate::Bytes::new(b"HTTP/1.0")),
            Ok(Status::Complete(0))
        );
        assert_eq!(crate::parse_version(&mut crate::Bytes::new(b"HTTP/1.")), Ok(Status::Partial));
        assert_eq!(crate::parse_version(&mut crate::Bytes::new(b"HTTP/2.0")), Err(Error::Version));
    }

    #[test]
    fn test_uri_suite() {
        const URI_CASES: &[(&str, &str)] = &[
            ("/bar;par?b", "foo"), ("/x", "test"), ("/foo/foo.com", "example.org"), ("/foo/:foo.com", "example.org"),
            ("/%20b%20?%20d%20", "f"), ("/c", "f"), ("/foo/bar", "example.org"), ("/foo/:foo.com/", "example.org"),
            ("/foo/:", "example.org"), ("/foo/:a", "example.org"), ("/foo/:/", "example.org"), ("/foo/:23", "example.org"),
            ("/:23", "example.org"), ("/foo/::", "example.org"), ("/foo/::23", "example.org"), ("/d", "c"),
            ("/foo/:@c:29", "example.org"), ("//@", "foo.com"), ("/b:c/d@foo.com/", "a"), ("/bar.com/", ""),
            ("///////", ""), ("///////bar.com/", ""), ("//://///", ""), ("/foo", ""),
            ("/bar", "foo"), ("/path;a??e", "foo"), ("/abcd?efgh?ijkl", "foo"), ("/abcd", "foo"),
            ("/foo/[61:24:74]:98", "example.org"), ("/foo/[61:27]/:foo", "example.org"), ("/example.com/", "example.org"), ("/example.com/", ""),
            ("/foo/example.com/", "example.org"), ("example.com/", ""), ("/a/b/c", "example.org"), ("/a/%20/c", "example.org"),
            ("/a%2fc", "example.org"), ("/a/%2f/c", "example.org"), ("text/html,test", ""), ("1234567890", ""),
            ("/c:/foo/bar.html", ""), ("/c:////foo/bar.html", ""), ("/C:/foo/bar", ""), ("/file", "server"),
            ("/foo/bar.txt", ""), ("/home/me", ""), ("/test", ""), ("/tmp/mock/test", ""),
            ("/foo", "example.com"), ("/.foo", "example.com"), ("/foo/", "example.com"), ("/foo/..bar", "example.com"),
            ("/foo/ton", "example.com"), ("/a", "example.com"), ("/ton", "example.com"), ("/foo/%2e%2", "example.com"),
            ("/%2e.bar", "example.com"), ("//", "example.com"), ("/foo/bar/", "example.com"), ("/%20foo", "example.com"),
            ("/foo%", "example.com"), ("/foo%2", "example.com"), ("/foo%2zbar", "example.com"), ("/foo%2%C3%82%C2%A9zbar", "example.com"),
            ("/foo%41%7a", "example.com"), ("/foo%C2%91%91", "example.com"), ("/foo%00%51", "example.com"), ("/(%28:%3A%29)", "example.com"),
            ("/%3A%3a%3C%3c", "example.com"), ("/foobar", "example.com"), ("//foo//bar", "example.com"), ("/%7Ffp3%3Eju%3Dduvgw%3Dd", "example.com"),
            ("/@asdf%40", "example.com"), ("/%E4%BD%A0%E5%A5%BD%E4%BD%A0%E5%A5%BD", "example.com"), ("/%E2%80%A5/foo", "example.com"), ("/%EF%BB%BF/foo", "example.com"),
            ("/%E2%80%AE/foo/%E2%80%AD/bar", "example.com"), ("/foo?bar=baz", "www.google.com"), ("test", ""), ("/foo%2Ehtml", "www"),
            ("/foo/html", "www"), ("/foo", "www.google.com"), ("/test.txt", "www.example.com"), ("/aaa/test.txt", "www.example.com"),
            ("/%E4%B8%AD/test.txt", "www.example.com"), ("/...", ""), ("/a", ""), ("/%EF%BF%BD?%EF%BF%BD", "x"),
            ("/bar", "example.com"), ("x@x.com", ""), (",", ""), ("blank", ""),
            ("test?test", ""), ("/%60%7B%7D?`{}", "h"), ("/?%27", "host"), ("/?'", "host"),
            ("/some/path", "example.org"), ("/smth", "example.org"), ("/pa/i", ""), ("/i", "ho"),
            ("/i", ""), ("/pa/pa?i", ""), ("/pa?i", "ho"), ("sd", ""),
            ("sd/sd", ""), ("/pa/pa", ""), ("/pa", "ho"), ("/x", "%C3%B1"),
            (":a@example.net", ""), ("%NBD", ""), ("%1G", ""), ("/relative_import.html", "127.0.0.1"),
            ("/?foo=%7B%22abc%22", "facebook.com"), ("/jqueryui@1.2.3", "localhost"), ("/path?query", "host"), ("/foo/bar?a=b&c=d", "example.org"),
            ("/foo/bar??a=b&c=d", "example.org"), ("/baz?qux", "foo.bar"), ("/C%3A/", ""), ("/C%7C/", ""),
            ("/C:/Users/Domenic/Dropbox/GitHub/tmpvar/jsdom/test/level2/html/files/pix/submit.gif", ""), ("/C:/", ""), ("/d:", ""), ("/d:/", ""),
            ("/test?test", ""), ("/test?x", ""), ("/?fox", ""), ("/localhost//cat", ""),
            ("/mouse", ""), ("/pig", ""), ("/localhost//pig", "lion"), ("/rooibos", "tea"),
            ("/?chai", "tea"), ("/C:", ""), ("/dir/C", "host"), ("/dir/C|a", "host"),
            ("/c:/foo/bar", ""), ("/?q=v", ""), ("?x", "%C3%B1"), ("//", ""),
            ("//x/", ""), ("/someconfig;mode=netascii", "foobar.com"), ("/Index.ut2", "10.10.10.10"), ("/0?baz=bam&qux=baz", "somehost"),
            ("/sup", "host"), ("/foo/bar.git", "github.com"), ("/channel?passwd", "myserver.com"), ("/foo.bar.org?type=TXT", "fw.example.org"),
            ("/ou=People,o=JNDITutorial", "localhost"), ("/foo/bar", "github.com"), ("ietf:rfc:2648", ""), ("joe@example.org,2001:foo/bar", ""),
            ("/path", "H%4fSt"), ("https://example.com:443/", ""), ("d3958f5c-0777-0845-9dcf-2cb28783acaf", ""), ("/test?%22", "example.org"),
            ("/test", "example.org"), ("/test?%3C", "example.org"), ("/test?%3E", "example.org"), ("/test?%E2%8C%A3", "example.org"),
            ("/test?%23%23", "example.org"), ("/test?%GH", "example.org"), ("/test?a", "example.org"), ("/test-a-colon-slash.html", ""),
            ("/test-a-colon-slash-slash.html", ""), ("/test-a-colon-slash-b.html", ""), ("/test-a-colon-slash-slash-b.html", "b"),
        ];
        assert_eq!(URI_CASES.len(), 167);
        for &(path, host) in URI_CASES {
            let raw = std::format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let mut hs = [EMPTY_HEADER; 4];
            let mut req = Request::new(&mut hs[..]);
            assert_eq!(
                req.parse(raw.as_bytes()),
                Ok(Status::Complete(raw.len())),
                "path={path} host={host}"
            );
            assert_req_fields(&req, "GET", path, 1, &[("Host", host.as_bytes())]);
        }
        // urltest_007 & urltest_009 (error cases)
        for &(buf, err) in &[
            (&b"GET  foo.com HTTP/1.1\r\nHost: \r\n\r\n"[..], Error::Token),
            (b"GET x x HTTP/1.1\r\nHost: \r\n\r\n", Error::Version),
        ] {
            let mut hs = [EMPTY_HEADER; 4];
            assert_eq!(Request::new(&mut hs[..]).parse(buf), Err(err));
        }
        // urltest_174
        let buf174 = b"GET \\.\\./ HTTP/1.1\r\n\r\n";
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs[..]);
        assert_eq!(req.parse(buf174), Ok(Status::Complete(buf174.len())));
        assert_req_fields(&req, "GET", "\\.\\./", 1, &[]);
        // urltest_nvidia
        let nvidia_path = "/nvidia_web_services/controller.gfeclientcontent.php/com.nvidia.services.GFEClientContent.getShieldReady/{\"gcV\":\"2.2.2.0\",\"dID\":\"1341\",\"osC\":\"6.20\",\"is6\":\"1\",\"lg\":\"1033\",\"GFPV\":\"389.08\",\"isO\":\"1\",\"sM\":\"16777216\"}";
        let buf_nv = std::format!("GET {nvidia_path} HTTP/1.0\r\nHost: gfwsl.geforce.com\r\n\r\n");
        let mut hs = [EMPTY_HEADER; 4];
        let mut req = Request::new(&mut hs[..]);
        assert_eq!(req.parse(buf_nv.as_bytes()), Ok(Status::Complete(buf_nv.len())));
        assert_req_fields(&req, "GET", nvidia_path, 0, &[("Host", b"gfwsl.geforce.com")]);
    }
}
