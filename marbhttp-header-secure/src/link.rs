//! Zero-copy, allocation-free RFC 8288 `Link` header parser and [`ByteSink`] encoder.
//!
//! ```
//! use marbhttp_header_secure::link::{encode_link_value, parse_link};
//! use marbhttp_header_secure::SliceSink;
//! let links = parse_link(b"<https://example.com/p/2>; rel=\"next\", </style.css>; rel=preload; as=style").unwrap();
//! let next = links.find_rel(b"next").unwrap();
//! assert_eq!((next.target, next.rel()), (b"https://example.com/p/2".as_slice(), Some(b"next".as_slice())));
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_link_value(b"/p/3", &[(b"rel", b"next")], &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"</p/3>; rel=next");
//! ```

use crate::{
    _swar::{find_byte_from_swar, scan_quoted_end, word_has_mask},
    doc_enum, ensure, eq_ascii_ci_fast, impl_error_display, is_tchar, read_le_u64, scan_quoted_checked, scan_tchar_end,
    sink::write_atomic,
    skip_ows, trim_ows, ByteSink, SinkOverflow,
};

doc_enum! { /// Error returned when parsing or encoding an RFC 8288 `Link` header value.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum LinkError {
    Empty => "`Link` header value was empty.";
    MissingOpenAngle => "`Link` entry was missing the opening `<` URI-reference delimiter.";
    MissingCloseAngle => "`Link` target URI-reference was missing the closing `>`.";
    InvalidTarget => "`Link` target URI-reference was empty or contained forbidden bytes.";
    InvalidParameter => "`Link` parameter violated RFC 8288 `link-param` syntax.";
    Overflow => "Destination [`ByteSink`] overflowed.";
} }
impl_error_display!(LinkError {
    Empty => "empty Link header value",
    MissingOpenAngle => "missing '<' in Link header",
    MissingCloseAngle => "missing '>' in Link header",
    InvalidTarget => "invalid Link target URI-reference",
    InvalidParameter => "invalid Link parameter",
    Overflow => "Link sink overflow",
});
impl From<SinkOverflow> for LinkError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}

#[doc = "Single RFC 8288 `link-param` (`name` with optional `value`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkParam<'a> {
    #[doc = "Parameter name token (e.g. `b\"rel\"`, `b\"type\"`, `b\"title\"`)."]
    pub name: &'a [u8],
    #[doc = "Parameter value slice with enclosing quotes stripped when `quoted` is `true` (empty for bare flag parameters)."]
    pub value: &'a [u8],
    #[doc = "Whether the wire value was a quoted-string."]
    pub quoted: bool,
}

#[doc = "Zero-copy fused iterator over RFC 8288 parameters of a [`LinkValue`]."]
#[derive(Clone, Debug)]
pub struct LinkParamsIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for LinkParamsIter<'a> {
    type Item = LinkParam<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut i = skip_ows(self.rest, 0);
        while i < self.rest.len() && self.rest[i] == b';' {
            i = skip_ows(self.rest, i + 1);
        }
        if i >= self.rest.len() {
            self.rest = b"";
            return None;
        }
        let Some((param, ni)) = scan_link_param::<false>(self.rest, i).ok() else {
            self.rest = b"";
            return None;
        };
        self.rest = &self.rest[ni..];
        Some(param)
    }
}
impl core::iter::FusedIterator for LinkParamsIter<'_> {}

#[doc = "Single zero-copy RFC 8288 `link-value` (`<URI-Reference>; param=value...`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkValue<'a> {
    #[doc = "Target URI-reference inside `<...>`."]
    pub target: &'a [u8],
    params: &'a [u8],
}

#[doc = "Zero-copy fused iterator over validated [`LinkValue`] entries in a [`Link`] header."]
#[derive(Clone, Debug)]
pub struct LinkIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for LinkIter<'a> {
    type Item = LinkValue<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut i = skip_ows_commas(self.rest, 0);
        if i >= self.rest.len() {
            self.rest = b"";
            return None;
        }
        let Some((lv, ni)) = scan_link_value::<false>(self.rest, i).ok() else {
            self.rest = b"";
            return None;
        };
        i = skip_ows(self.rest, ni);
        if i < self.rest.len() && self.rest[i] == b',' {
            i += 1;
        }
        self.rest = &self.rest[i..];
        Some(lv)
    }
}
impl core::iter::FusedIterator for LinkIter<'_> {}

#[doc = "Validated zero-copy RFC 8288 `Link` header value containing one or more [`LinkValue`] entries."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link<'a> {
    raw: &'a [u8],
}

#[inline(always)]
fn is_valid_target_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && b != b'<' && b != b'>'
}
#[inline(always)]
fn target_stop_mask(w: u64) -> u64 {
    (((w.wrapping_sub(0x2121_2121_2121_2121) & !w) | w | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080) | word_has_mask(w, b'<') | word_has_mask(w, b'>')
}
#[inline(always)]
fn is_valid_target(t: &[u8]) -> bool {
    if t.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i + 8 <= t.len() {
        if target_stop_mask(read_le_u64(t, i)) != 0 {
            return false;
        }
        i += 8;
    }
    while i < t.len() {
        if !is_valid_target_byte(t[i]) {
            return false;
        }
        i += 1;
    }
    true
}
#[inline(always)]
fn skip_ows_commas(b: &[u8], i: usize) -> usize {
    crate::skip_ows_sep(b, i, b',')
}
#[inline(always)]
fn scan_link_token_end_trusted(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len && !matches!(b[i], b'=' | b';' | b',' | b' ' | b'\t') {
        i += 1;
    }
    i
}
#[inline(always)]
fn scan_link_param<const VALIDATE: bool>(b: &[u8], start: usize) -> Result<(LinkParam<'_>, usize), LinkError> {
    let ne = if VALIDATE { scan_tchar_end(b, start) } else { scan_link_token_end_trusted(b, start) };
    ensure!(ne > start, LinkError::InvalidParameter);
    let name = &b[start..ne];
    let mut i = skip_ows(b, ne);
    if i >= b.len() || matches!(b[i], b';' | b',') {
        return Ok((LinkParam { name, value: b"", quoted: false }, i));
    }
    ensure!(b[i] == b'=', LinkError::InvalidParameter);
    i = skip_ows(b, i + 1);
    ensure!(i < b.len(), LinkError::InvalidParameter);
    if b[i] == b'"' {
        if VALIDATE {
            let (value, next, _) = scan_quoted_checked(b, i + 1, |c| c < 0x20 && c != b'\t' || c == 0x7f, LinkError::InvalidParameter, LinkError::InvalidParameter)?;
            i = skip_ows(b, next);
            ensure!(i >= b.len() || matches!(b[i], b';' | b','), LinkError::InvalidParameter);
            Ok((LinkParam { name, value, quoted: true }, i))
        } else {
            let end = scan_quoted_end(b, i + 1).ok_or(LinkError::InvalidParameter)?;
            Ok((LinkParam { name, value: &b[i + 1..end], quoted: true }, skip_ows(b, end + 1)))
        }
    } else {
        let ve = if VALIDATE { scan_tchar_end(b, i) } else { scan_link_token_end_trusted(b, i) };
        ensure!(ve > i, LinkError::InvalidParameter);
        let value = &b[i..ve];
        i = skip_ows(b, ve);
        if VALIDATE {
            ensure!(i >= b.len() || matches!(b[i], b';' | b','), LinkError::InvalidParameter);
        }
        Ok((LinkParam { name, value, quoted: false }, i))
    }
}
#[inline]
fn scan_link_value<const VALIDATE: bool>(b: &[u8], mut i: usize) -> Result<(LinkValue<'_>, usize), LinkError> {
    let len = b.len();
    ensure!(i < len && b[i] == b'<', LinkError::MissingOpenAngle);
    i += 1;
    let ts = i;
    if VALIDATE {
        while i + 8 <= len {
            let m = target_stop_mask(read_le_u64(b, i));
            if m != 0 {
                i += (m.trailing_zeros() as usize) >> 3;
                break;
            }
            i += 8;
        }
        while i < len && b[i] != b'>' {
            ensure!(is_valid_target_byte(b[i]), LinkError::InvalidTarget);
            i += 1;
        }
        ensure!(i < len && b[i] == b'>', LinkError::MissingCloseAngle);
        ensure!(i > ts, LinkError::InvalidTarget);
    } else {
        i = find_byte_from_swar(b, ts, b'>').ok_or(LinkError::MissingCloseAngle)?;
    }
    let target = &b[ts..i];
    i = skip_ows(b, i + 1);
    let ps = i;
    if VALIDATE {
        while i < len && b[i] == b';' {
            i = skip_ows(b, i + 1);
            if i >= len || matches!(b[i], b';' | b',') {
                return Err(LinkError::InvalidParameter);
            }
            let (_, ni) = scan_link_param::<true>(b, i)?;
            i = ni;
        }
        ensure!(i >= len || b[i] == b',', LinkError::InvalidParameter);
    } else {
        while i < len {
            let mut k = i;
            while k + 8 <= len {
                let w = read_le_u64(b, k);
                let m = word_has_mask(w, b',') | word_has_mask(w, b'"');
                if m != 0 {
                    k += (m.trailing_zeros() as usize) >> 3;
                    break;
                }
                k += 8;
            }
            while k < len && b[k] != b',' && b[k] != b'"' {
                k += 1;
            }
            i = k;
            if i >= len || b[i] == b',' {
                break;
            }
            i = scan_quoted_end(b, i + 1).ok_or(LinkError::InvalidParameter)? + 1;
        }
    }
    Ok((LinkValue { target, params: &b[ps..i] }, i))
}
#[inline(never)]
fn write_param(name: &[u8], value: &[u8], out: &mut dyn ByteSink) -> Result<(), LinkError> {
    ensure!(is_tchar(name), LinkError::InvalidParameter);
    out.try_extend_from_slice(b"; ")?;
    out.try_extend_from_slice(name)?;
    out.try_push(b'=')?;
    if !value.is_empty() && is_tchar(value) {
        out.try_extend_from_slice(value)?;
    } else {
        out.try_push(b'"')?;
        let (len, mut start, mut i) = (value.len(), 0usize, 0usize);
        while i < len {
            let ch = value[i];
            if (ch < 0x20 && ch != b'\t') || ch == 0x7f {
                return Err(LinkError::InvalidParameter);
            }
            if matches!(ch, b'"' | b'\\') {
                if i > start {
                    out.try_extend_from_slice(&value[start..i])?;
                }
                out.try_push(b'\\')?;
                out.try_push(ch)?;
                start = i + 1;
            }
            i += 1;
        }
        if start < len {
            out.try_extend_from_slice(&value[start..len])?;
        }
        out.try_push(b'"')?;
    }
    Ok(())
}

impl<'a> LinkValue<'a> {
    #[doc = "Creates a parameter-free [`LinkValue`] targeting `target`."]
    #[inline]
    pub const fn new(target: &'a [u8]) -> Self {
        Self { target, params: b"" }
    }
    #[doc = "Parses a single RFC 8288 `link-value` (trimmed of surrounding OWS)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, LinkError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), LinkError::Empty);
        let (lv, end) = scan_link_value::<true>(s, 0)?;
        ensure!(end == s.len(), LinkError::InvalidParameter);
        Ok(lv)
    }
    #[doc = "Returns a zero-copy iterator over all [`LinkParam`] entries of this link-value."]
    #[inline(always)]
    pub const fn params(&self) -> LinkParamsIter<'a> {
        LinkParamsIter { rest: self.params }
    }
    #[doc = "Looks up the first parameter matching `name` (ASCII case-insensitive)."]
    #[inline]
    pub fn param(&self, name: &[u8]) -> Option<LinkParam<'a>> {
        self.params().find(|p| eq_ascii_ci_fast(p.name, name))
    }
    #[doc = "Returns the first `rel` parameter value, if present."]
    #[inline]
    pub fn rel(&self) -> Option<&'a [u8]> {
        self.param(b"rel").map(|p| p.value)
    }
    #[doc = "Returns `true` if the `rel` parameter lists `relation` as a whitespace-separated relation type (ASCII case-insensitive per RFC 8288 §3.3)."]
    #[inline]
    pub fn has_rel(&self, relation: &[u8]) -> bool {
        let Some(rel) = self.rel() else {
            return false;
        };
        rel.split(|&b| matches!(b, b' ' | b'\t')).any(|r| !r.is_empty() && eq_ascii_ci_fast(r, relation))
    }
    #[doc = "Returns the first `title` parameter value, if present."]
    #[inline]
    pub fn title(&self) -> Option<&'a [u8]> {
        self.param(b"title").map(|p| p.value)
    }
    #[doc = "Returns the first `type` parameter value, if present."]
    #[inline]
    pub fn media_type(&self) -> Option<&'a [u8]> {
        self.param(b"type").map(|p| p.value)
    }
    #[doc = "Returns the first `hreflang` parameter value, if present."]
    #[inline]
    pub fn hreflang(&self) -> Option<&'a [u8]> {
        self.param(b"hreflang").map(|p| p.value)
    }
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, LinkError> {
        ensure!(is_valid_target(self.target), LinkError::InvalidTarget);
        if out.is_unbounded() {
            out.reserve(self.target.len() + self.params.len() + 2);
        }
        write_atomic(out, |s| {
            s.try_push(b'<')?;
            s.try_extend_from_slice(self.target)?;
            s.try_push(b'>')?;
            for p in self.params() {
                s.try_extend_from_slice(b"; ")?;
                s.try_extend_from_slice(p.name)?;
                if !p.quoted && p.value.is_empty() {
                    continue;
                }
                if p.quoted && (p.value.is_empty() || !is_tchar(p.value)) {
                    s.try_extend_from_slice(b"=\"")?;
                    s.try_extend_from_slice(p.value)?;
                    s.try_push(b'"')?;
                } else {
                    s.try_push(b'=')?;
                    s.try_extend_from_slice(p.value)?;
                }
            }
            Ok(())
        })
    }
    #[doc = "Transactionally validates and encodes this [`LinkValue`] into `out`."]
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, LinkError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

impl<'a> Link<'a> {
    #[doc = "Parses and validates an RFC 8288 `Link` header value containing one or more comma-separated link-values."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, LinkError> {
        parse_link(input)
    }
    #[doc = "Returns a zero-copy iterator over all validated [`LinkValue`] entries."]
    #[inline(always)]
    pub const fn iter(&self) -> LinkIter<'a> {
        LinkIter { rest: self.raw }
    }
    #[doc = "Returns the first [`LinkValue`] whose `rel` parameter includes `relation` (ASCII case-insensitive)."]
    #[inline]
    pub fn find_rel(&self, relation: &[u8]) -> Option<LinkValue<'a>> {
        self.iter().find(|lv| lv.has_rel(relation))
    }
    #[doc = "Returns the underlying validated raw `Link` header slice."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    #[doc = "Transactionally encodes this [`Link`] header value into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, LinkError> {
        write_atomic(out, |s| {
            s.try_extend_from_slice(self.raw)?;
            Ok(())
        })
    }
}

/// Validates an RFC 8288 `Link` header value and invokes `visit` for each [`LinkValue`] in a single pass, returning the number of link-values visited.
///
/// Because validation and visitation happen in one pass, `visit` may be called for earlier valid
/// entries before an error is returned on a later malformed entry.
///
/// ```
/// use marbhttp_header_secure::link::parse_link_each;
/// let mut next_target = None;
/// let count = parse_link_each(b"</p/2>; rel=\"next\", </s.css>; rel=preload", |lv| {
///     if lv.has_rel(b"next") {
///         next_target = Some(lv.target);
///     }
/// }).unwrap();
/// assert_eq!((count, next_target), (2, Some(b"/p/2".as_slice())));
/// ```
#[inline]
pub fn parse_link_each<'a>(input: &'a [u8], mut visit: impl FnMut(LinkValue<'a>)) -> Result<usize, LinkError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), LinkError::Empty);
    let (mut i, mut count) = (0usize, 0usize);
    while i < s.len() {
        i = skip_ows_commas(s, i);
        if i >= s.len() {
            break;
        }
        let (lv, ni) = scan_link_value::<true>(s, i)?;
        visit(lv);
        count += 1;
        i = skip_ows(s, ni);
        if i < s.len() {
            ensure!(s[i] == b',', LinkError::InvalidParameter);
            i += 1;
        }
    }
    ensure!(count > 0, LinkError::Empty);
    Ok(count)
}

#[doc = "Parses and validates an RFC 8288 `Link` header value into a zero-copy [`Link`]."]
pub fn parse_link(input: &[u8]) -> Result<Link<'_>, LinkError> {
    let s = trim_ows(input);
    parse_link_each(s, |_| {})?;
    Ok(Link { raw: s })
}

#[inline(never)]
fn encode_link_value_dyn(target: &[u8], params: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, LinkError> {
    ensure!(is_valid_target(target), LinkError::InvalidTarget);
    if out.is_unbounded() {
        let cap = target.len() + 2 + params.iter().map(|(k, v)| k.len() + v.len() + 5).sum::<usize>();
        out.reserve(cap);
    }
    write_atomic(out, |s| {
        s.try_push(b'<')?;
        s.try_extend_from_slice(target)?;
        s.try_push(b'>')?;
        for &(k, v) in params {
            write_param(k, v, s)?;
        }
        Ok(())
    })
}
#[doc = "Transactionally validates and encodes a single RFC 8288 `link-value` (`<target>; k=v...`) into `out`."]
#[inline(always)]
pub fn encode_link_value<S: ByteSink + ?Sized>(target: &[u8], params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, LinkError> {
    encode_link_value_dyn(target, params, &mut crate::sink::DynSinkRef(out))
}
