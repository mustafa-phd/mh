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
    skip_ows, trim_ows, ByteSink, KnownHeader, SinkOverflow, TypedHeader, TypedHeaderName,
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
        let Ok((param, ni)) = scan_link_param(self.rest, i) else {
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
        let Some((lv, ni)) = scan_link_value_trusted(self.rest, i) else {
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
fn scan_link_value_trusted(b: &[u8], i: usize) -> Option<(LinkValue<'_>, usize)> {
    if i >= b.len() || b[i] != b'<' {
        return None;
    }
    let ts = i + 1;
    let te = find_byte_from_swar(b, ts, b'>')?;
    let target = &b[ts..te];
    let ps = skip_ows(b, te + 1);
    let mut j = ps;
    let len = b.len();
    while j < len {
        let mut k = j;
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
        j = k;
        if j >= len || b[j] == b',' {
            break;
        }
        j = scan_quoted_end(b, j + 1)? + 1;
    }
    Some((LinkValue { target, params: &b[ps..j] }, j))
}
#[inline(always)]
fn scan_link_param(b: &[u8], start: usize) -> Result<(LinkParam<'_>, usize), LinkError> {
    let ne = scan_tchar_end(b, start);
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
        let (value, next, _) = scan_quoted_checked(b, i + 1, |c| c < 0x20 && c != b'\t' || c == 0x7f, LinkError::InvalidParameter, LinkError::InvalidParameter)?;
        i = skip_ows(b, next);
        ensure!(i >= b.len() || matches!(b[i], b';' | b','), LinkError::InvalidParameter);
        Ok((LinkParam { name, value, quoted: true }, i))
    } else {
        let ve = scan_tchar_end(b, i);
        ensure!(ve > i, LinkError::InvalidParameter);
        let value = &b[i..ve];
        i = skip_ows(b, ve);
        ensure!(i >= b.len() || matches!(b[i], b';' | b','), LinkError::InvalidParameter);
        Ok((LinkParam { name, value, quoted: false }, i))
    }
}
#[inline]
fn scan_link_value(b: &[u8], mut i: usize) -> Result<(LinkValue<'_>, usize), LinkError> {
    let len = b.len();
    ensure!(i < len && b[i] == b'<', LinkError::MissingOpenAngle);
    i += 1;
    let ts = i;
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
    let target = &b[ts..i];
    i = skip_ows(b, i + 1);
    let ps = i;
    while i < len && b[i] == b';' {
        i = skip_ows(b, i + 1);
        if i >= len || matches!(b[i], b';' | b',') {
            return Err(LinkError::InvalidParameter);
        }
        let (_, ni) = scan_link_param(b, i)?;
        i = ni;
    }
    ensure!(i >= len || b[i] == b',', LinkError::InvalidParameter);
    Ok((LinkValue { target, params: &b[ps..i] }, i))
}
#[inline(always)]
fn is_valid_raw_quoted_inner(value: &[u8]) -> bool {
    let (len, mut i) = (value.len(), 0usize);
    while i < len {
        let b = value[i];
        if b == b'\\' {
            i += 1;
            if i >= len {
                return false;
            }
            let c = value[i];
            if (c < 0x20 && c != b'\t') || c == 0x7f {
                return false;
            }
            i += 1;
        } else if b == b'"' || (b < 0x20 && b != b'\t') || b == 0x7f {
            return false;
        } else {
            i += 1;
        }
    }
    true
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
#[inline(never)]
fn write_raw_quoted_param(name: &[u8], raw_inner: &[u8], out: &mut dyn ByteSink) -> Result<(), LinkError> {
    ensure!(is_tchar(name), LinkError::InvalidParameter);
    if !raw_inner.is_empty() && is_tchar(raw_inner) {
        out.try_extend_from_slice(b"; ")?;
        out.try_extend_from_slice(name)?;
        out.try_push(b'=')?;
        out.try_extend_from_slice(raw_inner)?;
    } else {
        ensure!(is_valid_raw_quoted_inner(raw_inner), LinkError::InvalidParameter);
        out.try_extend_from_slice(b"; ")?;
        out.try_extend_from_slice(name)?;
        out.try_extend_from_slice(b"=\"")?;
        out.try_extend_from_slice(raw_inner)?;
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
        let (lv, end) = scan_link_value(s, 0)?;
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
                if !p.quoted && p.value.is_empty() {
                    ensure!(is_tchar(p.name), LinkError::InvalidParameter);
                    s.try_extend_from_slice(b"; ")?;
                    s.try_extend_from_slice(p.name)?;
                } else if p.quoted {
                    write_raw_quoted_param(p.name, p.value, s)?;
                } else {
                    write_param(p.name, p.value, s)?;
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

impl<'a> TypedHeader<'a> for Link<'a> {
    type DecodeError = LinkError;
    type EncodeError = LinkError;
    const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::Link);
    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }
    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

#[doc = "Parses and validates an RFC 8288 `Link` header value into a zero-copy [`Link`]."]
pub fn parse_link(input: &[u8]) -> Result<Link<'_>, LinkError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), LinkError::Empty);
    let (mut i, mut count) = (0usize, 0usize);
    while i < s.len() {
        i = skip_ows_commas(s, i);
        if i >= s.len() {
            break;
        }
        let (_, ni) = scan_link_value(s, i)?;
        count += 1;
        i = skip_ows(s, ni);
        if i < s.len() {
            ensure!(s[i] == b',', LinkError::InvalidParameter);
            i += 1;
        }
    }
    ensure!(count > 0, LinkError::Empty);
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
