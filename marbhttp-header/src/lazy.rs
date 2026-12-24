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
use crate::span::{Error, Header, Span};
use crate::{def_items, ensure, uri};
use marbhttp_header_secure::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader, SecureError};

def_items! {
    /// Parsed request line and byte bounds of the raw header block for lazy lookup.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct LazyHead {
        /// Span of the HTTP request method.
        pub method: Span,
        /// Span of the HTTP request target/path.
        pub path: Span,
        /// HTTP/1.x minor version (`0` or `1`).
        pub version: u8,
        /// Byte offset where the raw header block starts.
        pub headers_start: u32,
        /// Byte offset where the terminating blank line starts.
        pub headers_end: u32,
    }
    #[cold] #[inline(never)] fn parse_head_err(e: Error, over: bool) -> Error {
        if matches!(e, Error::Incomplete) && over { Error::Invalid } else { e }
    }
    #[inline(always)] fn finish_head(head: &[u8], full_len: usize, method: Span, path: Span, ver_hs: u64, end: Option<usize>) -> Result<(LazyHead, usize), Error> {
        let Some(e) = end else { return Err(parse_head_err(Error::Incomplete, full_len > crate::simd::MAX_TOTAL)); };
        let consumed = e + 1 + usize::from(e + 1 < head.len() && head[e] == b'\r');
        Ok((LazyHead { method, path, version: (ver_hs >> 32) as u8, headers_start: ver_hs as u32, headers_end: e as u32 }, consumed))
    }
    /// Parses the HTTP/1.x request line and locates the terminating blank line without eagerly parsing headers.
    #[inline(always)] pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
        let tot = buf.len().min(crate::simd::MAX_TOTAL);
        let head = &buf[..tot];
        let (method, path, version, hs) = match crate::simd::parse_lazy_request_line(head) {
            Ok(v) => v,
            Err(e) => return Err(parse_head_err(e, buf.len() > crate::simd::MAX_TOTAL)),
        };
        let ver_hs = (hs as u64) | ((version as u64) << 32);
        let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) {
            Some(hs)
        } else {
            crate::simd::find_blank_line(head, hs)
        };
        finish_head(head, buf.len(), method, path, ver_hs, end)
    }
    /// Returns `true` if the raw header block contains an obsolete folded (`obs-fold`) line or invalid bounds.
    pub fn has_folded_line(buf: &[u8], head: &LazyHead) -> bool {
        crate::simd::has_folded_line_simd(buf, head.headers_start as usize, head.headers_end as usize)
    }
    /// Finds the first header matching `name` (ASCII case-insensitive) without validating other headers.
    #[inline(always)] pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs >= he || he > buf.len() { return None; }
        crate::simd::first_line_match_fast::<true>(buf, hs, he, name)
            .or_else(|| crate::simd::get_header_slow::<true>(buf, hs, he, name))
            .map(|(sp, _)| sp)
    }
    /// Validates every header in the block with SIMD/SWAR syntax checks and returns the first match for `name`.
    pub fn get_header_checked(buf: &[u8], head: &LazyHead, name: &[u8]) -> Result<Option<Span>, Error> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        ensure!(hs <= he && he <= buf.len(), Error::Invalid);
        if hs == he { return Ok(None); }
        crate::simd::checked_lookup(buf, hs, he, name)
    }
    /// Zero-allocation iterator yielding every [`Span`] matching a header name in a [`LazyHead`].
    #[derive(Clone, Debug)] pub struct LazyHeaderValuesIter<'a, 'n> { buf: &'a [u8], pos: usize, end: usize, name: &'n [u8] }
    impl Iterator for LazyHeaderValuesIter<'_, '_> {
        type Item = Span;
        #[inline] fn next(&mut self) -> Option<Span> {
            if self.pos >= self.end { return None; }
            let Some((sp, le)) = crate::simd::first_line_match_fast::<false>(self.buf, self.pos, self.end, self.name)
                .or_else(|| crate::simd::get_header_slow::<false>(self.buf, self.pos, self.end, self.name)) else {
                self.pos = self.end;
                return None;
            };
            self.pos = advance_eol(self.buf, le, self.end);
            Some(sp)
        }
    }
    impl core::iter::FusedIterator for LazyHeaderValuesIter<'_, '_> {}
    /// Returns an iterator yielding all header value spans matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers.
    #[inline] pub fn get_all<'a, 'n>(buf: &'a [u8], head: &LazyHead, name: &'n [u8]) -> LazyHeaderValuesIter<'a, 'n> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        let (pos, end) = if hs < he && he <= buf.len() && !name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n')) { (hs, he) } else { (0, 0) };
        LazyHeaderValuesIter { buf, pos, end, name }
    }
    #[inline(always)] fn advance_eol(buf: &[u8], le: usize, he: usize) -> usize {
        if le >= he { he } else { le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n') }
    }
    /// Scans a [`LazyHead`] header block in a single pass and builds a stack-allocated [`HeaderIndex`].
    pub fn build_header_index(buf: &[u8], head: &LazyHead) -> HeaderIndex {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs >= he || he > buf.len() { return HeaderIndex::empty(); }
        let (mut pos, mut slot, mut idx) = (hs, 0usize, HeaderIndex::empty());
        while pos < he {
            let le = crate::simd::find_eol_swar_slice(buf, pos, he);
            if let Some(c) = crate::simd::find_colon_swar_slice(buf, pos, le) {
                if let Some(kh) = classify_known_header(&buf[pos..pos + c]) { idx.record_slot(kh, slot); }
                slot += 1;
            }
            pos = advance_eol(buf, le, he);
        }
        idx
    }
    /// Scans and RFC 9110/9112-validates a [`LazyHead`] header block once into `out`, returning `(HeaderIndex, active_headers)` for O(1) standard header access.
    pub fn index_headers<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        ensure!(hs <= he && he <= buf.len(), Error::Invalid);
        if hs == he { return Ok((HeaderIndex::empty(), &[])); }
        let blank_len = if he < buf.len() {
            if buf[he] == b'\n' { 1 } else if he + 1 < buf.len() && buf[he] == b'\r' && buf[he + 1] == b'\n' { 2 } else { 0 }
        } else { 0 };
        if blank_len != 0 && he - hs >= 32 {
            let (consumed, cnt) = crate::simd::dispatch_parse_headers(&buf[hs..he + blank_len], crate::simd::slice_as_uninit_mut(out))?;
            ensure!(consumed == (he - hs) + blank_len, Error::Invalid);
            let mut idx = HeaderIndex::empty();
            for (slot, h) in out[..cnt].iter_mut().enumerate() {
                h.name.off += hs as u32;
                h.value.off += hs as u32;
                if let Some(kh) = classify_known_header(h.name.as_slice(buf)) { idx.record_slot(kh, slot); }
            }
            return Ok((idx, &out[..cnt]));
        }
        let (sl, mut pos, mut slot, mut idx) = (&buf[..he], hs, 0usize, HeaderIndex::empty());
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            let crate::simd::SwarNameScan::Colon(cp) = crate::simd::swar_name_scan(sl, pos) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            let crate::simd::SwarValueScan::Eol(le, cr) = crate::simd::swar_value_scan(sl, cp + 1) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            ensure!(slot < out.len(), Error::TooManyHeaders);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: crate::simd::trim_header_value_span(sl, cp + 1, le) };
            if let Some(kh) = classify_known_header(&sl[pos..cp]) { idx.record_slot(kh, slot); }
            slot += 1;
            pos = le + 1 + usize::from(cr);
        }
        Ok((idx, &out[..slot]))
    }
    impl LazyHead {
        /// Returns the typed HTTP [`Method`](crate::Method) if `self.method` is a standard HTTP method.
        #[inline] pub fn method_enum(&self, buf: &[u8]) -> Option<crate::Method> { self.method.get(buf).and_then(crate::Method::from_bytes) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] using strict RFC 3986 rules.
        #[inline] pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target(buf, self.path) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
        /// Builds a stack-allocated [`HeaderIndex`] over this lazy head's header block.
        #[inline] pub fn header_index(&self, buf: &[u8]) -> HeaderIndex { build_header_index(buf, self) }
        /// Scans this lazy head's header block into `out` and returns `(HeaderIndex, active_headers)` for O(1) lookups.
        #[inline] pub fn index_headers<'h>(&self, buf: &[u8], out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> { index_headers(buf, self, out) }
        /// Looks up the first value of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`].
        #[inline] pub fn get_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, headers: &[Header], header: KnownHeader) -> Option<&'a [u8]> { index.get(header, buf, headers) }
        /// Looks up the first value [`Span`] of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`].
        #[inline] pub fn get_indexed_span(&self, buf: &[u8], index: &HeaderIndex, headers: &[Header], header: KnownHeader) -> Option<Span> { index.get_span(header, buf, headers) }
        /// Iterates over all values of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`].
        #[inline] pub fn get_all_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, headers: &'a [Header], header: KnownHeader) -> IndexedHeaderValuesIter<'a> { index.get_all(header, buf, headers) }
    }
}
