#![forbid(unsafe_code)]
//! Real lazy parsing: parse request line + find end of headers only.
//! Headers are parsed on demand by `get_header`; for security decisions use `get_header_checked` or `span::parse_request_secure`.
//!
//! ```
//! use marbhttp_header::lazy::{get_header_checked, parse_head};
//! let raw = b"GET /ping HTTP/1.1\r\nHost: example.com\r\nX-Trace: 42\r\n\r\n";
//! let (head, consumed) = parse_head(raw).unwrap();
//! assert_eq!((consumed, head.path.as_slice(raw)), (raw.len(), b"/ping".as_slice()));
//! assert_eq!(get_header_checked(raw, &head, b"x-trace").unwrap().unwrap().as_slice(raw), b"42");
//! ```
use crate::ensure;
use crate::span::{Error, Header, Span};
use marbhttp_header_secure::{HeaderIndex, IndexedHeaderValuesIter, KnownHeader};

#[doc = "Parsed request line and byte bounds of the raw header block for lazy lookup."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyHead {
    #[doc = "Span of the HTTP request method."]
    pub method: Span,
    #[doc = "Span of the HTTP request target/path."]
    pub path: Span,
    #[doc = "HTTP/1.x minor version (`0` or `1`)."]
    pub version: u8,
    #[doc = "Byte offset where the raw header block starts."]
    pub headers_start: u32,
    #[doc = "Byte offset where the terminating blank line starts."]
    pub headers_end: u32,
}
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(feature = "simd-tier-override"))))]
#[cold]
#[inline(never)]
fn parse_head_err_code(status: u64, over: bool) -> Error {
    match status {
        1 if over => Error::Invalid,
        1 => Error::Incomplete,
        2 => Error::Invalid,
        _ => Error::TooManyHeaders,
    }
}
#[doc = "Parses the HTTP/1.x request line and locates the terminating blank line without eagerly parsing headers."]
#[inline(always)]
pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(feature = "simd-tier-override")))]
    {
        crate::simd::parse_lazy_head_native(head).map_err(|e| if e == Error::Incomplete && buf.len() > crate::simd::MAX_TOTAL { Error::Invalid } else { e })
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(feature = "simd-tier-override"))))]
    {
        let (w0, w1) = crate::simd::parse_lazy_head(head);
        let status = w1 >> 62;
        if status != 0 {
            return Err(parse_head_err_code(status, buf.len() > crate::simd::MAX_TOTAL));
        }
        let hs = (w0 & 0x1f_ffff) as u32;
        let end = ((w0 >> 21) & 0x1f_ffff) as u32;
        let mlen = ((w0 >> 42) & 0xf_ffff) as u32;
        let version = ((w0 >> 62) & 1) as u8;
        let consumed = (end as usize) + 1 + ((w0 >> 63) as usize);
        let poff = (w1 & 0x1f_ffff) as u32;
        let plen = ((w1 >> 21) & 0x1f_ffff) as u32;
        let moff = ((w1 >> 42) & 0xf_ffff) as u32;
        Ok((LazyHead { method: Span { off: moff, len: mlen }, path: Span { off: poff, len: plen }, version, headers_start: hs, headers_end: end }, consumed))
    }
}
#[doc = "Parses a contiguous buffer of pipelined HTTP/1.x request heads lazily into `out`, returning `(parsed_count, bytes_consumed)`."]
#[doc = "Stops cleanly on an incomplete trailing head and hoists runtime SIMD dispatch once across the entire batch."]
#[inline]
pub fn parse_heads_batch(buf: &[u8], out: &mut [LazyHead]) -> Result<(usize, usize), Error> {
    crate::simd::parse_lazy_heads_batch_simd(buf, out, None)
}
#[doc = "Parses a contiguous buffer of pipelined HTTP/1.x request heads lazily into `out`, recording each message's starting byte offset in `offsets` and returning `(parsed_count, bytes_consumed)`."]
#[doc = "Callers can slice message `i` directly via `&buf[offsets[i]..]` without rescanning."]
#[inline]
pub fn parse_heads_batch_with_offsets(buf: &[u8], out: &mut [LazyHead], offsets: &mut [usize]) -> Result<(usize, usize), Error> {
    crate::simd::parse_lazy_heads_batch_simd(buf, out, Some(offsets))
}
#[doc = "Returns `true` if the raw header block contains an obsolete folded (`obs-fold`) line or invalid bounds."]
pub fn has_folded_line(buf: &[u8], head: &LazyHead) -> bool {
    crate::simd::has_folded_line_simd(buf, head.headers_start as usize, head.headers_end as usize)
}
#[doc = "Finds the first header matching `name` (ASCII case-insensitive) without validating other headers."]
#[inline(always)]
pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    if hs >= he || he > buf.len() {
        return None;
    }
    if let Some((sp, _)) = crate::simd::first_line_match_fast(buf, hs, he, name) {
        return Some(sp);
    }
    crate::simd::get_header_fast(buf, hs, he, name)
}
#[doc = "Validates every header in the block with SIMD/SWAR syntax checks and returns the first match for `name`."]
pub fn get_header_checked(buf: &[u8], head: &LazyHead, name: &[u8]) -> Result<Option<Span>, Error> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    ensure!(hs <= he && he <= buf.len(), Error::Invalid);
    if hs == he {
        Ok(None)
    } else {
        crate::simd::checked_lookup(buf, hs, he, name)
    }
}
#[doc = "Zero-allocation iterator yielding every [`Span`] matching a header name in a [`LazyHead`]."]
#[derive(Clone, Debug)]
pub struct LazyHeaderValuesIter<'a, 'n> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
    name: &'n [u8],
    pre: (u8, u8, u8, u8),
    batch: [Span; 8],
    batch_idx: u8,
    batch_len: u8,
}
impl Iterator for LazyHeaderValuesIter<'_, '_> {
    type Item = Span;
    #[inline]
    fn next(&mut self) -> Option<Span> {
        if self.batch_idx < self.batch_len {
            let sp = self.batch[self.batch_idx as usize];
            self.batch_idx += 1;
            return Some(sp);
        }
        if self.pos >= self.end {
            return None;
        }
        let (n, next_pos) = crate::simd::next_header_matches_batch(self.buf, self.pos, self.end, self.name, self.pre, &mut self.batch);
        self.pos = next_pos;
        if n == 0 {
            return None;
        }
        self.batch_len = n as u8;
        self.batch_idx = 1;
        Some(self.batch[0])
    }
    #[inline]
    fn fold<B, F: FnMut(B, Span) -> B>(mut self, mut init: B, mut f: F) -> B {
        while self.batch_idx < self.batch_len {
            let sp = self.batch[self.batch_idx as usize];
            self.batch_idx += 1;
            init = f(init, sp);
        }
        while self.pos < self.end {
            let (n, next_pos) = crate::simd::next_header_matches_batch(self.buf, self.pos, self.end, self.name, self.pre, &mut self.batch);
            self.pos = next_pos;
            for &sp in &self.batch[..n] {
                init = f(init, sp);
            }
        }
        init
    }
}
impl core::iter::FusedIterator for LazyHeaderValuesIter<'_, '_> {}
#[doc = "Returns an iterator yielding all header value spans matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers."]
#[inline]
pub fn get_all<'a, 'n>(buf: &'a [u8], head: &LazyHead, name: &'n [u8]) -> LazyHeaderValuesIter<'a, 'n> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    let (pos, end) = if hs < he && he <= buf.len() && !crate::simd::has_header_name_delim(name) { (hs, he) } else { (0, 0) };
    let pre = if name.is_empty() { (0, 0, 0, 0) } else { crate::simd::name_pre(name) };
    LazyHeaderValuesIter { buf, pos, end, name, pre, batch: [Span::default(); 8], batch_idx: 0, batch_len: 0 }
}
#[doc = "Scans a [`LazyHead`] header block in a single pass and builds a stack-allocated [`HeaderIndex`]."]
#[inline]
pub fn build_header_index(buf: &[u8], head: &LazyHead) -> HeaderIndex {
    crate::simd::build_header_index_simd(buf, head.headers_start as usize, head.headers_end as usize)
}
#[inline]
fn index_headers_into_cleared<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header], index: &mut HeaderIndex) -> Result<&'h [Header], Error> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    ensure!(hs <= he && he <= buf.len(), Error::Invalid);
    if hs == he {
        return Ok(&[]);
    }
    let cnt = match crate::simd::parse_header_block_into(buf, hs, he, out, index) {
        Ok(cnt) => cnt,
        Err(e) => {
            *index = HeaderIndex::empty();
            return Err(e);
        }
    };
    Ok(&out[..cnt])
}
#[doc = "Scans and RFC 9110/9112-validates a [`LazyHead`] header block into `out` and populates `index` in place, returning the active header slice."]
pub fn index_headers_into<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header], index: &mut HeaderIndex) -> Result<&'h [Header], Error> {
    *index = HeaderIndex::empty();
    index_headers_into_cleared(buf, head, out, index)
}
#[doc = "Scans and RFC 9110/9112-validates a [`LazyHead`] header block once into `out`, returning `(HeaderIndex, active_headers)` for O(1) standard header access."]
#[inline]
pub fn index_headers<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
    let mut idx = HeaderIndex::empty();
    let hdrs = index_headers_into_cleared(buf, head, out, &mut idx)?;
    Ok((idx, hdrs))
}
impl LazyHead {
    crate::impl_req_target_methods!();
    #[doc = "Builds a stack-allocated [`HeaderIndex`] over this lazy head's header block."]
    #[inline]
    pub fn header_index(&self, buf: &[u8]) -> HeaderIndex {
        build_header_index(buf, self)
    }
    #[doc = "Scans this lazy head's header block into `out` and populates `index` in place, returning the active header slice."]
    #[inline]
    pub fn index_headers_into<'h>(&self, buf: &[u8], out: &'h mut [Header], index: &mut HeaderIndex) -> Result<&'h [Header], Error> {
        index_headers_into(buf, self, out, index)
    }
    #[doc = "Scans this lazy head's header block into `out` and returns `(HeaderIndex, active_headers)` for O(1) lookups."]
    #[inline]
    pub fn index_headers<'h>(&self, buf: &[u8], out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
        index_headers(buf, self, out)
    }
    #[doc = "Looks up the first value of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`]."]
    #[inline]
    pub fn get_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, headers: &[Header], header: KnownHeader) -> Option<&'a [u8]> {
        index.get(header, buf, headers)
    }
    #[doc = "Looks up the first value [`Span`] of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`]."]
    #[inline]
    pub fn get_indexed_span(&self, buf: &[u8], index: &HeaderIndex, headers: &[Header], header: KnownHeader) -> Option<Span> {
        index.get_span(header, buf, headers)
    }
    #[doc = "Iterates over all values of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`]."]
    #[inline]
    pub fn get_all_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, headers: &'a [Header], header: KnownHeader) -> IndexedHeaderValuesIter<'a> {
        index.get_all(header, buf, headers)
    }
}
