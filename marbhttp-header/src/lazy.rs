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
use marbhttp_header_secure::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};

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
#[cold]
#[inline(never)]
fn parse_head_err(e: Error, over: bool) -> Error {
    if matches!(e, Error::Incomplete) && over {
        Error::Invalid
    } else {
        e
    }
}
#[doc = "Parses the HTTP/1.x request line and locates the terminating blank line without eagerly parsing headers."]
#[inline(always)]
pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
    let head = &buf[..buf.len().min(crate::simd::MAX_TOTAL)];
    let (method, path, version, hs, end, consumed) = match crate::simd::parse_lazy_head(head) {
        Ok(v) => v,
        Err(e) => return Err(parse_head_err(e, buf.len() > crate::simd::MAX_TOTAL)),
    };
    Ok((LazyHead { method, path, version, headers_start: hs as u32, headers_end: end as u32 }, consumed))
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
    if let Some((sp, _)) = crate::simd::first_line_match_fast::<true>(buf, hs, he, name) {
        return Some(sp);
    }
    #[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), not(feature = "simd-tier-override")))]
    if he - hs < 96 && !name.is_empty() && buf.len() >= 16 {
        return crate::simd::get_header_sse2_fast::<true>(buf, hs, he, name).map(|(sp, _)| sp);
    }
    crate::simd::get_header_slow::<true>(buf, hs, he, name).map(|(sp, _)| sp)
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
}
impl Iterator for LazyHeaderValuesIter<'_, '_> {
    type Item = Span;
    #[inline]
    fn next(&mut self) -> Option<Span> {
        if self.pos >= self.end {
            return None;
        }
        let Some((sp, le)) = crate::simd::next_header_match(self.buf, self.pos, self.end, self.name, self.pre) else {
            self.pos = self.end;
            return None;
        };
        self.pos = crate::simd::advance_eol_idx(self.buf, le, self.end);
        Some(sp)
    }
    #[inline]
    fn fold<B, F: FnMut(B, Span) -> B>(mut self, init: B, f: F) -> B {
        if self.pos >= self.end {
            return init;
        }
        let p = self.pos;
        self.pos = self.end;
        crate::simd::fold_header_matches(self.buf, p, self.end, self.name, self.pre, init, f)
    }
}
impl core::iter::FusedIterator for LazyHeaderValuesIter<'_, '_> {}
#[doc = "Returns an iterator yielding all header value spans matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers."]
#[inline]
pub fn get_all<'a, 'n>(buf: &'a [u8], head: &LazyHead, name: &'n [u8]) -> LazyHeaderValuesIter<'a, 'n> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    let (pos, end) = if hs < he && he <= buf.len() && !name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n')) { (hs, he) } else { (0, 0) };
    let pre = if name.is_empty() { (0, 0, 0, 0) } else { crate::simd::name_pre(name) };
    LazyHeaderValuesIter { buf, pos, end, name, pre }
}
#[doc = "Scans a [`LazyHead`] header block in a single pass and builds a stack-allocated [`HeaderIndex`]."]
#[inline]
pub fn build_header_index(buf: &[u8], head: &LazyHead) -> HeaderIndex {
    crate::simd::build_header_index_simd(buf, head.headers_start as usize, head.headers_end as usize)
}
#[cold]
#[inline(never)]
fn index_headers_swar<'h>(sl: &[u8], hs: usize, out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
    let (mut idx, mut slot) = (HeaderIndex::empty(), 0usize);
    crate::simd::for_each_checked_header_swar(sl, hs, |name, value| {
        ensure!(slot < out.len(), Error::TooManyHeaders);
        out[slot] = Header { name, value };
        if let Some(kh) = classify_known_header(name.as_slice(sl)) {
            idx.record_slot(kh, slot);
        }
        slot += 1;
        Ok(())
    })?;
    Ok((idx, &out[..slot]))
}
#[doc = "Scans and RFC 9110/9112-validates a [`LazyHead`] header block once into `out`, returning `(HeaderIndex, active_headers)` for O(1) standard header access."]
pub fn index_headers<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
    let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
    ensure!(hs <= he && he <= buf.len(), Error::Invalid);
    if hs == he {
        return Ok((HeaderIndex::empty(), &[]));
    }
    let term = if he + 1 < buf.len() && buf[he] == b'\r' && buf[he + 1] == b'\n' {
        2
    } else if he < buf.len() && buf[he] == b'\n' {
        1
    } else {
        0
    };
    if term != 0
        && let Some(res) = crate::simd::index_headers_simd(buf, hs, he + term, out)
    {
        let (idx, cnt) = res?;
        return Ok((idx, &out[..cnt]));
    }
    index_headers_swar(&buf[..he], hs, out)
}
impl LazyHead {
    crate::impl_req_target_methods!();
    #[doc = "Builds a stack-allocated [`HeaderIndex`] over this lazy head's header block."]
    #[inline]
    pub fn header_index(&self, buf: &[u8]) -> HeaderIndex {
        build_header_index(buf, self)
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
