//! Zero-copy, allocation-free RFC 6265 `Cookie` and `Set-Cookie` header parsers.
//!
//! ```
//! use marbhttp_header_secure::cookie::{parse_cookies, parse_set_cookie, SameSite};
//! let mut iter = parse_cookies(b"sid=abc123; theme=\"dark\"");
//! assert_eq!((iter.next(), iter.next(), iter.next()), (Some(Ok((b"sid".as_slice(), b"abc123".as_slice()))), Some(Ok((b"theme".as_slice(), b"\"dark\"".as_slice()))), None));
//! let sc = parse_set_cookie(b"sid=abc123; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict; Partitioned").unwrap();
//! assert_eq!((sc.name, sc.value, sc.path, sc.max_age, sc.secure, sc.http_only, sc.same_site, sc.partitioned), (b"sid".as_slice(), b"abc123".as_slice(), Some(b"/".as_slice()), Some(3600), true, true, Some(SameSite::Strict), true));
//! ```

use crate::{
    _swar, bail_if, doc_enum, ensure, eq_ascii_4, eq_ascii_7, eq_ascii_8, impl_error_display, is_all_vchar_sp, is_tchar_byte, read_le_u16, read_le_u32, read_le_u64, scan_all_16, sink::write_atomic, split_byte_swar,
    swar_bad_vchar8, tchar_name_valid, trim_ows, write_i64_sink, ByteSink, SinkOverflow, StreamCursor, CF_COOKIE, CHAR_FLAGS,
};
#[cfg(feature = "alloc")]
use crate::{
    arena::{find_empty_slot, KeyTable, INTMAP_EMPTY},
    chunk16, is_nonzero16, Span,
};
#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec, vec::Vec};

doc_enum! { /// Error returned when parsing, validating, or encoding a `Cookie` or `Set-Cookie` header fails RFC 6265 / RFC 6265bis checks.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum CookieError {
    EmptyName => "Cookie name was empty."; InvalidName => "Cookie name contained a byte outside RFC 9110 `tchar` (including CTLs, whitespace, `=`, `;`).";
    InvalidValue => "Cookie value violated RFC 6265 §4.1.1 `cookie-value` syntax or contained control bytes."; MissingEquals => "Cookie pair was missing the required `=` separator.";
    InvalidAttribute => "A `Set-Cookie` attribute was malformed, empty, or contained control bytes."; InsecurePrefix => "`Set-Cookie` `__Secure-` or `__Host-` prefix violated RFC 6265bis security invariants.";
    SameSiteNoneWithoutSecure => "`Set-Cookie` `SameSite=None` requires the `Secure` attribute per RFC 6265bis."; PartitionedWithoutSecure => "`Set-Cookie` `Partitioned` requires the `Secure` attribute per CHIPS."; Overflow => "Destination [`ByteSink`] overflowed.";
} }
doc_enum! { /// Parsed `SameSite` attribute value from a `Set-Cookie` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum SameSite { Strict => "`SameSite=Strict`."; Lax => "`SameSite=Lax`."; None => "`SameSite=None`."; } }
#[doc = "Parsed RFC 9110 §5.6.7 / RFC 6265 `Expires` HTTP-date in GMT/UTC."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpDate {
    #[doc = "Four-digit Gregorian year (`0000`..=`9999`)."]
    pub year: u16,
    #[doc = "Month of year (`1`..=`12`)."]
    pub month: u8,
    #[doc = "Day of month (`1`..=`31`)."]
    pub day: u8,
    #[doc = "Hour of day (`0`..=`23`)."]
    pub hour: u8,
    #[doc = "Minute of hour (`0`..=`59`)."]
    pub minute: u8,
    #[doc = "Second of minute (`0`..=`60`, allowing leap second `60` per RFC 9110)."]
    pub second: u8,
}
#[doc = "Zero-copy iterator over RFC 6265 §4.2.1 `Cookie` request header `(name, value)` pairs."]
#[derive(Clone, Debug)]
pub struct CookieIter<'a>(StreamCursor<'a>);
#[doc = "Zero-copy iterator over `(name, value)` pairs across multiple `Cookie` request header values (HTTP/2 & HTTP/3)."]
#[derive(Clone, Debug)]
pub struct MultiCookieIter<'a, I> {
    headers: I,
    current: Option<CookieIter<'a>>,
    failed: bool,
}
#[doc = "Validated zero-copy RFC 6265 §4.2.1 `Cookie` request header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cookie<'a> {
    raw: &'a [u8],
}
#[cfg(feature = "alloc")]
#[doc = "Validated, combinable multi-header RFC 6265 `Cookie` collection supporting HTTP/2 and HTTP/3 split `Cookie` headers.\n\nImplements [`crate::TypedHeader`] and [`crate::CombinableTypedHeader`] so `HeaderMap::typed_get_combined::<Cookies>()` decodes all `Cookie` headers without silently losing pairs."]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookies<'a> {
    parts: Vec<Cookie<'a>>,
}
#[cfg(feature = "alloc")]
#[doc = "Infallible zero-copy iterator over validated `(name, value)` pairs in a [`Cookies`] collection."]
#[derive(Clone, Debug)]
pub struct CookiesIter<'b, 'a> {
    parts: core::slice::Iter<'b, Cookie<'a>>,
    current: Option<CookieIter<'a>>,
}
#[doc = "Zero-copy parsed RFC 6265 §4.1.1 `Set-Cookie` response header."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetCookie<'a> {
    #[doc = "Cookie name (validated RFC 9110 `tchar` token)."]
    pub name: &'a [u8],
    #[doc = "Cookie value (validated RFC 6265 `cookie-value`; surrounding quotes preserved if present)."]
    pub value: &'a [u8],
    #[doc = "Raw `Expires` attribute value, if present."]
    pub expires: Option<&'a [u8]>,
    #[doc = "Parsed `Max-Age` delta-seconds, if present."]
    pub max_age: Option<i64>,
    #[doc = "Raw `Domain` attribute value, if present."]
    pub domain: Option<&'a [u8]>,
    #[doc = "Raw `Path` attribute value, if present."]
    pub path: Option<&'a [u8]>,
    #[doc = "Whether the `Secure` attribute was present."]
    pub secure: bool,
    #[doc = "Whether the `HttpOnly` attribute was present."]
    pub http_only: bool,
    #[doc = "Parsed `SameSite` attribute, if present."]
    pub same_site: Option<SameSite>,
    #[doc = "Whether the `Partitioned` attribute (CHIPS) was present."]
    pub partitioned: bool,
}
impl_error_display!(CookieError {
    EmptyName => "empty cookie name", InvalidName => "invalid cookie name", InvalidValue => "invalid cookie value",
    MissingEquals => "missing '=' in cookie pair", InvalidAttribute => "invalid Set-Cookie attribute",
    InsecurePrefix => "cookie prefix violates RFC 6265bis security invariants", SameSiteNoneWithoutSecure => "SameSite=None requires Secure attribute", PartitionedWithoutSecure => "Partitioned requires Secure attribute", Overflow => "cookie sink overflow",
});
crate::impl_from_sink_overflow!(CookieError => Overflow);
#[inline(always)]
fn bad_cookie_octet16(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = b.wrapping_sub(0x21).saturating_sub(0x5d) | u8::from(b == b'"') | u8::from(b == b',') | u8::from(b == b';') | u8::from(b == b'\\');
    }
    r
}
#[inline(always)]
const fn swar_bad_cookie8(w: u64) -> u64 {
    (w | _swar::swar_out8(w, 0x21, 0x7e) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b',') | _swar::word_has_mask(w, b';') | _swar::word_has_mask(w, b'\\')) & 0x8080_8080_8080_8080
}
#[inline(always)]
fn is_cookie_octets(s: &[u8]) -> bool {
    let l = s.len();
    if l >= 16 {
        scan_all_16(s, bad_cookie_octet16)
    } else if l >= 8 {
        (swar_bad_cookie8(read_le_u64(s, 0)) | swar_bad_cookie8(read_le_u64(s, l - 8))) == 0
    } else {
        s.iter().all(|&b| (CHAR_FLAGS[b as usize] & CF_COOKIE) != 0)
    }
}
#[inline(always)]
fn is_valid_cookie_value(val: &[u8]) -> bool {
    is_cookie_octets(if val.first() == Some(&b'"') {
        if val.len() < 2 || val[val.len() - 1] != b'"' {
            return false;
        }
        &val[1..val.len() - 1]
    } else {
        val
    })
}
#[inline(always)]
fn parse_cookie_pair(seg: &[u8]) -> Result<(&[u8], &[u8]), CookieError> {
    let mut i = 0usize;
    while i < seg.len() && is_tchar_byte(seg[i]) {
        i += 1;
    }
    if i >= seg.len() {
        return Err(CookieError::MissingEquals);
    }
    if seg[i] != b'=' {
        return Err(if seg[i + 1..].contains(&b'=') { CookieError::InvalidName } else { CookieError::MissingEquals });
    }
    ensure!(i > 0, CookieError::EmptyName);
    let (name, val) = (&seg[..i], &seg[i + 1..]);
    ensure!(is_valid_cookie_value(val), CookieError::InvalidValue);
    Ok((name, val))
}
impl<'a> CookieIter<'a> {
    #[doc = "Creates a [`CookieIter`] over a raw `Cookie` header field value."]
    #[inline]
    pub const fn new(header: &'a [u8]) -> Self {
        Self(StreamCursor::new(header))
    }
}
impl<'a> Iterator for CookieIter<'a> {
    type Item = Result<(&'a [u8], &'a [u8]), CookieError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.step(None, |r| {
            let (seg, nx) = split_byte_swar(r, b';');
            Ok((parse_cookie_pair(trim_ows(seg))?, nx))
        })
    }
}
impl core::iter::FusedIterator for CookieIter<'_> {}
#[doc = "Parses an RFC 6265 §4.2.1 `Cookie` request header value into a zero-copy [`CookieIter`]."]
#[inline]
pub const fn parse_cookies(header: &[u8]) -> CookieIter<'_> {
    CookieIter::new(header)
}
impl<'a> Cookie<'a> {
    #[doc = "Parses and validates an RFC 6265 §4.2.1 `Cookie` request header value."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CookieError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CookieError::EmptyName);
        let mut count = 0usize;
        for res in parse_cookies(s) {
            res?;
            count += 1;
        }
        ensure!(count > 0, CookieError::EmptyName);
        Ok(Self { raw: s })
    }
    #[doc = "Returns a zero-copy iterator over all validated `(name, value)` cookie pairs."]
    #[inline(always)]
    pub const fn iter(&self) -> CookieIter<'a> {
        CookieIter::new(self.raw)
    }
    #[doc = "Looks up the first cookie value matching `name` (case-sensitive per RFC 6265)."]
    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<&'a [u8]> {
        if name.is_empty() || crate::_swar::find_byte_swar(name, b'=').is_some() {
            return None;
        }
        let mut rest = self.raw;
        while !rest.is_empty() {
            let i = crate::skip_ows_sep(rest, 0, b';');
            if i >= rest.len() {
                break;
            }
            let (seg, next_rest) = match crate::_swar::find_byte_from_swar(rest, i, b';') {
                Some(semi) => (&rest[i..semi], &rest[semi + 1..]),
                None => (&rest[i..], b"".as_slice()),
            };
            rest = next_rest;
            let seg = trim_ows(seg);
            if seg.len() > name.len() && seg[name.len()] == b'=' && &seg[..name.len()] == name {
                return Some(&seg[name.len() + 1..]);
            }
        }
        None
    }
    #[doc = "Returns the underlying validated raw `Cookie` header slice."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    #[doc = "Transactionally encodes this `Cookie` header value into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CookieError> {
        write_atomic(out, |s| {
            s.try_extend_from_slice(self.raw)?;
            Ok(())
        })
    }
}
#[cold]
#[inline(never)]
fn encode_cookies_dyn(pairs: &[(&[u8], &[u8])], total: usize, out: &mut dyn ByteSink) -> Result<usize, CookieError> {
    if out.is_unbounded() {
        out.reserve(total);
    }
    write_atomic(out, |s| {
        for (idx, &(name, value)) in pairs.iter().enumerate() {
            if idx > 0 {
                s.try_extend_from_slice(b"; ")?;
            }
            s.try_extend_from_slice(name)?;
            s.try_push(b'=')?;
            s.try_extend_from_slice(value)?;
        }
        Ok(())
    })
}
#[inline(never)]
fn validate_cookie_pairs_len(pairs: &[(&[u8], &[u8])]) -> Result<usize, CookieError> {
    ensure!(!pairs.is_empty(), CookieError::EmptyName);
    let mut total = (pairs.len() - 1) * 2;
    for &(name, value) in pairs {
        ensure!(!name.is_empty(), CookieError::EmptyName);
        ensure!(tchar_name_valid(name), CookieError::InvalidName);
        ensure!(is_valid_cookie_value(value), CookieError::InvalidValue);
        total = total.checked_add(name.len() + 1 + value.len()).ok_or(CookieError::Overflow)?;
    }
    Ok(total)
}
#[doc = "Transactionally validates and encodes `(name, value)` pairs as an RFC 6265 §4.2.1 `Cookie` request header (`a=1; b=2`)."]
#[inline]
pub fn encode_cookies<S: ByteSink + ?Sized>(pairs: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, CookieError> {
    let total = validate_cookie_pairs_len(pairs)?;
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let mut off = 0usize;
        for (idx, &(name, value)) in pairs.iter().enumerate() {
            if idx > 0 {
                dst[off] = b';';
                dst[off + 1] = b' ';
                off += 2;
            }
            dst[off..off + name.len()].copy_from_slice(name);
            off += name.len();
            dst[off] = b'=';
            off += 1;
            dst[off..off + value.len()].copy_from_slice(value);
            off += value.len();
        }
        return Ok(total);
    }
    encode_cookies_dyn(pairs, total, &mut crate::sink::DynSinkRef(out))
}
#[inline(always)]
fn is_valid_av(val: &[u8]) -> bool {
    !val.is_empty() && is_all_vchar_sp(val)
}
#[inline(always)]
const fn swar_bad_av8(w: u64) -> u64 {
    swar_bad_vchar8(w) | _swar::word_has_mask(w, b';')
}
#[inline(always)]
fn bad_av_no_semi16(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = b.wrapping_sub(0x20).saturating_sub(0x5e) | u8::from(b == b';');
    }
    r
}
#[inline(never)]
fn is_valid_av_no_semi(val: &[u8]) -> bool {
    let l = val.len();
    if l == 0 {
        return false;
    }
    if l >= 16 {
        scan_all_16(val, bad_av_no_semi16)
    } else if l >= 8 {
        (swar_bad_av8(read_le_u64(val, 0)) | swar_bad_av8(read_le_u64(val, l - 8))) == 0
    } else {
        val.iter().all(|&b| (0x20..=0x7e).contains(&b) && b != b';')
    }
}
#[inline(always)]
fn parse_max_age(val: &[u8]) -> Result<i64, CookieError> {
    let (neg, digits) = val.strip_prefix(b"-").map_or((false, val), |d| (true, d));
    ensure!(!digits.is_empty(), CookieError::InvalidAttribute);
    digits.iter().try_fold(0i64, |acc, &b| {
        let d = b.wrapping_sub(b'0');
        ensure!(d <= 9, CookieError::InvalidAttribute);
        let m = acc.checked_mul(10).ok_or(CookieError::InvalidAttribute)?;
        (if neg { m.checked_sub(d as i64) } else { m.checked_add(d as i64) }).ok_or(CookieError::InvalidAttribute)
    })
}
#[inline(always)]
fn parse_same_site(val: &[u8]) -> Result<SameSite, CookieError> {
    match val.len() {
        3 if (read_le_u16(val, 0) | 0x2020) == u16::from_le_bytes(*b"la") && (val[2] | 0x20) == b'x' => Ok(SameSite::Lax),
        4 if eq_ascii_4(val, 0, b"none") => Ok(SameSite::None),
        6 if eq_ascii_4(val, 0, b"stri") && eq_ascii_4(val, 2, b"rict") => Ok(SameSite::Strict),
        _ => Err(CookieError::InvalidAttribute),
    }
}
macro_rules! def_set_cookie_setters {
    ($( $(#[$m:meta])* $fn_name:ident ($field:ident : $ty:ty) => $val:expr ),+ $(,)?) => {
        $(
            $(#[$m])*
            #[inline(always)]
            pub const fn $fn_name(mut self, $field: $ty) -> Self {
                self.$field = $val;
                self
            }
        )+
    };
}

impl<'a> SetCookie<'a> {
    #[doc = "Creates a [`SetCookie`] with `name` and `value` and all optional attributes unset."]
    #[inline]
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self { name, value, expires: None, max_age: None, domain: None, path: None, secure: false, http_only: false, same_site: None, partitioned: false }
    }
    #[doc = "Creates a cookie-removal [`SetCookie`] with empty value, `Max-Age=0`, and epoch `Expires` (`Thu, 01 Jan 1970 00:00:00 GMT`)."]
    #[inline]
    pub const fn removal(name: &'a [u8]) -> Self {
        Self::new(name, b"").with_max_age(0).with_expires(b"Thu, 01 Jan 1970 00:00:00 GMT")
    }
    def_set_cookie_setters! {
        /// Sets the `Expires` attribute.
        with_expires(expires: &'a [u8]) => Some(expires),
        /// Sets the `Max-Age` attribute in seconds.
        with_max_age(max_age: i64) => Some(max_age),
        /// Sets the `Domain` attribute.
        with_domain(domain: &'a [u8]) => Some(domain),
        /// Sets the `Path` attribute.
        with_path(path: &'a [u8]) => Some(path),
        /// Sets the `Secure` attribute.
        with_secure(secure: bool) => secure,
        /// Sets the `HttpOnly` attribute.
        with_http_only(http_only: bool) => http_only,
        /// Sets the `SameSite` attribute.
        with_same_site(same_site: SameSite) => Some(same_site),
        /// Sets the `Partitioned` (CHIPS) attribute.
        with_partitioned(partitioned: bool) => partitioned,
    }
    #[doc = "Validates RFC 6265bis and CHIPS security invariants (`__Secure-`, `__Host-`, `SameSite=None`, and `Partitioned`)."]
    #[inline]
    pub fn validate_security(&self) -> Result<(), CookieError> {
        if self.name.len() >= 7 && self.name[0] == b'_' && self.name[1] == b'_' {
            if self.name[6] == b'-' && eq_ascii_4(self.name, 2, b"host") {
                ensure!(self.secure && self.domain.is_none() && self.path == Some(b"/".as_slice()), CookieError::InsecurePrefix);
            } else if self.name.len() >= 9 && self.name[8] == b'-' && eq_ascii_4(self.name, 2, b"secu") && eq_ascii_4(self.name, 4, b"cure") {
                ensure!(self.secure, CookieError::InsecurePrefix);
            }
        }
        ensure!(self.same_site != Some(SameSite::None) || self.secure, CookieError::SameSiteNoneWithoutSecure);
        ensure!(!self.partitioned || self.secure, CookieError::PartitionedWithoutSecure);
        Ok(())
    }
    #[inline(always)]
    fn write_attrs<S: ByteSink + ?Sized>(&self, ma_slice: &[u8], s: &mut S) -> Result<(), SinkOverflow> {
        s.try_extend_from_slice(self.name)?;
        s.try_push(b'=')?;
        s.try_extend_from_slice(self.value)?;
        if let Some(v) = self.expires {
            s.try_extend_from_slice(b"; Expires=")?;
            s.try_extend_from_slice(v)?;
        }
        if !ma_slice.is_empty() {
            s.try_extend_from_slice(b"; Max-Age=")?;
            s.try_extend_from_slice(ma_slice)?;
        }
        if let Some(v) = self.domain {
            s.try_extend_from_slice(b"; Domain=")?;
            s.try_extend_from_slice(v)?;
        }
        if let Some(v) = self.path {
            s.try_extend_from_slice(b"; Path=")?;
            s.try_extend_from_slice(v)?;
        }
        if self.secure {
            s.try_extend_from_slice(b"; Secure")?;
        }
        if self.http_only {
            s.try_extend_from_slice(b"; HttpOnly")?;
        }
        if let Some(ss) = self.same_site {
            s.try_extend_from_slice(same_site_attr(ss))?;
        }
        if self.partitioned {
            s.try_extend_from_slice(b"; Partitioned")?;
        }
        Ok(())
    }
    #[inline(never)]
    fn write_staged_cookie(&self, ma_slice: &[u8], total: usize, sink: &mut dyn ByteSink) -> Result<usize, CookieError> {
        let mut buf = [0u8; 256];
        let _ = self.write_attrs(ma_slice, &mut crate::SliceSink::new(&mut buf[..total]));
        sink.try_extend_from_slice(&buf[..total])?;
        Ok(total)
    }
    #[inline(never)]
    fn write_to_dyn(&self, sink: &mut dyn ByteSink) -> Result<usize, CookieError> {
        ensure!(!self.name.is_empty(), CookieError::EmptyName);
        ensure!(tchar_name_valid(self.name), CookieError::InvalidName);
        ensure!(is_valid_cookie_value(self.value), CookieError::InvalidValue);
        for v in [self.expires, self.domain, self.path].into_iter().flatten() {
            ensure!(is_valid_av_no_semi(v), CookieError::InvalidAttribute);
        }
        self.validate_security()?;
        let mut ma_buf = [0u8; 20];
        let ma_len = if let Some(ma) = self.max_age {
            let mut ms = crate::SliceSink::new(&mut ma_buf);
            let _ = write_i64_sink(ma, &mut ms);
            ms.len()
        } else {
            0
        };
        let ma_slice = &ma_buf[..ma_len];
        let total = self.name.len()
            + 1
            + self.value.len()
            + self.expires.map_or(0, |v| 10 + v.len())
            + if ma_len > 0 { 10 + ma_len } else { 0 }
            + self.domain.map_or(0, |v| 9 + v.len())
            + self.path.map_or(0, |v| 7 + v.len())
            + if self.secure { 8 } else { 0 }
            + if self.http_only { 10 } else { 0 }
            + self.same_site.map_or(0, |ss| same_site_attr(ss).len())
            + if self.partitioned { 13 } else { 0 };
        if !sink.claim_is_zero_fill()
            && let Some(dst) = sink.try_claim_slice(total)
        {
            let _ = self.write_attrs(ma_slice, &mut crate::SliceSink::new(dst));
            return Ok(total);
        }
        if total <= 256 {
            return self.write_staged_cookie(ma_slice, total, sink);
        }
        if sink.is_unbounded() {
            sink.reserve(total);
        }
        write_atomic(sink, |s| Ok(self.write_attrs(ma_slice, s)?))
    }
    #[doc = "Transactionally validates and serializes this [`SetCookie`] into `sink` without heap allocation."]
    #[inline(always)]
    pub fn write_to<S: ByteSink + ?Sized>(&self, sink: &mut S) -> Result<usize, CookieError> {
        self.write_to_dyn(&mut crate::sink::DynSinkRef(sink))
    }
    #[doc = "Alias for [`Self::write_to`]."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, sink: &mut S) -> Result<usize, CookieError> {
        self.write_to(sink)
    }
    #[doc = "Parses a single RFC 6265 §4.1.1 `Set-Cookie` header value with O(1) attribute dispatch. Performs syntax validation only; call [`Self::validate_security`] or [`Self::parse_strict`] to also enforce RFC 6265bis `__Secure-`, `__Host-`, and `SameSite=None` invariants (which [`Self::write_to`] always enforces)."]
    pub fn parse(header: &'a [u8]) -> Result<Self, CookieError> {
        let (pair_raw, mut rest) = split_byte_swar(trim_ows(header), b';');
        let (name, value) = parse_cookie_pair(trim_ows(pair_raw))?;
        let mut sc = Self::new(name, value);
        while let Some(rem) = rest {
            let (attr_raw, next_rem) = split_byte_swar(rem, b';');
            rest = next_rem;
            let attr = trim_ows(attr_raw);
            bail_if!(attr.is_empty(), CookieError::InvalidAttribute);
            let (aname, aval) = match split_byte_swar(attr, b'=') {
                (k, Some(v)) => (trim_ows(k), Some(trim_ows(v))),
                (_, None) => (attr, None),
            };
            bail_if!(aname.is_empty(), CookieError::InvalidAttribute);
            let req_av = || aval.filter(|v| is_valid_av(v)).ok_or(CookieError::InvalidAttribute);
            let req_flag = || {
                bail_if!(aval.is_some(), CookieError::InvalidAttribute);
                Ok::<_, CookieError>(true)
            };
            match (aname.len(), aname[0] | 0x20) {
                (4, b'p') if eq_ascii_4(aname, 0, b"path") => sc.path = Some(req_av()?),
                (6, b'd') if eq_ascii_4(aname, 0, b"doma") && eq_ascii_4(aname, 2, b"main") => sc.domain = Some(req_av()?),
                (6, b's') if eq_ascii_4(aname, 0, b"secu") && eq_ascii_4(aname, 2, b"cure") => sc.secure = req_flag()?,
                (7, b'e') if eq_ascii_7(aname, b"expi", b"ires") => sc.expires = Some(req_av()?),
                (7, b'm') if (read_le_u32(aname, 0) | 0x0020_2020) == u32::from_le_bytes(*b"max-") && (read_le_u32(aname, 3) | 0x2020_2000) == u32::from_le_bytes(*b"-age") => {
                    sc.max_age = Some(parse_max_age(aval.ok_or(CookieError::InvalidAttribute)?)?)
                }
                (8, b'h') if eq_ascii_8(aname, 0, b"httponly") => sc.http_only = req_flag()?,
                (8, b's') if eq_ascii_8(aname, 0, b"samesite") => sc.same_site = Some(parse_same_site(aval.ok_or(CookieError::InvalidAttribute)?)?),
                (11, b'p') if eq_ascii_8(aname, 0, b"partitio") && eq_ascii_4(aname, 7, b"oned") => sc.partitioned = req_flag()?,
                _ => {
                    ensure!(tchar_name_valid(aname), CookieError::InvalidAttribute);
                    if let Some(v) = aval {
                        ensure!(v.is_empty() || is_all_vchar_sp(v), CookieError::InvalidAttribute);
                    }
                }
            }
        }
        Ok(sc)
    }
    #[doc = "Parses a `Set-Cookie` header value with [`Self::parse`] and immediately enforces RFC 6265bis security invariants via [`Self::validate_security`]."]
    #[inline]
    pub fn parse_strict(header: &'a [u8]) -> Result<Self, CookieError> {
        let sc = Self::parse(header)?;
        sc.validate_security()?;
        Ok(sc)
    }
}
#[doc = "Parses a single RFC 6265 §4.1.1 `Set-Cookie` response header value (syntax only; use [`parse_set_cookie_strict`] to also enforce RFC 6265bis security invariants)."]
#[inline]
pub fn parse_set_cookie(header: &[u8]) -> Result<SetCookie<'_>, CookieError> {
    SetCookie::parse(header)
}
#[doc = "Parses a `Set-Cookie` response header value and enforces RFC 6265bis security invariants (`__Secure-`, `__Host-`, and `SameSite=None` requiring `Secure`)."]
#[inline]
pub fn parse_set_cookie_strict(header: &[u8]) -> Result<SetCookie<'_>, CookieError> {
    SetCookie::parse_strict(header)
}
impl<'a, I: Iterator<Item = &'a [u8]>> MultiCookieIter<'a, I> {
    #[doc = "Creates a [`MultiCookieIter`] yielding `(name, value)` pairs across all `Cookie` header values in `headers`."]
    #[inline]
    pub const fn new(headers: I) -> Self {
        Self { headers, current: None, failed: false }
    }
}
impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for MultiCookieIter<'a, I> {
    type Item = Result<(&'a [u8], &'a [u8]), CookieError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        if let Some(cur) = self.current.as_mut()
            && let Some(item) = cur.next()
        {
            if item.is_err() {
                self.failed = true;
            }
            return Some(item);
        }
        let next_hdr = trim_ows(self.headers.next()?);
        if next_hdr.is_empty() {
            self.failed = true;
            return Some(Err(CookieError::EmptyName));
        }
        let mut it = CookieIter::new(next_hdr);
        match it.next() {
            Some(Ok(pair)) => {
                self.current = Some(it);
                Some(Ok(pair))
            }
            Some(Err(e)) => {
                self.failed = true;
                Some(Err(e))
            }
            None => {
                self.failed = true;
                Some(Err(CookieError::EmptyName))
            }
        }
    }
}
impl<'a, I: Iterator<Item = &'a [u8]>> core::iter::FusedIterator for MultiCookieIter<'a, I> {}
#[doc = "Parses multiple RFC 6265 `Cookie` request header values (e.g. HTTP/2 or HTTP/3 split headers) into a zero-copy [`MultiCookieIter`]."]
#[inline]
pub fn parse_cookies_multi<'a, I: IntoIterator<Item = &'a [u8]>>(headers: I) -> MultiCookieIter<'a, I::IntoIter> {
    MultiCookieIter::new(headers.into_iter())
}
#[doc = "Validates and finds the first cookie matching `name` (case-sensitive per RFC 6265) across multiple `Cookie` header values."]
#[inline]
pub fn find_cookie_multi<'a>(headers: impl IntoIterator<Item = &'a [u8]>, name: &[u8]) -> Result<Option<&'a [u8]>, CookieError> {
    let mut found = None;
    for res in parse_cookies_multi(headers) {
        let (k, v) = res?;
        if found.is_none() && k == name {
            found = Some(v);
        }
    }
    Ok(found)
}
#[cfg(feature = "alloc")]
impl<'a> Cookies<'a> {
    #[doc = "Parses and validates a single `Cookie` header value into a combinable [`Cookies`] collection."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CookieError> {
        Ok(Self { parts: alloc::vec![Cookie::parse(input)?] })
    }
    #[doc = "Parses and validates multiple `Cookie` header values (e.g. from `HeaderMap::get_all(KnownHeader::Cookie)`) into a [`Cookies`] collection."]
    pub fn from_headers<I: IntoIterator<Item = &'a [u8]>>(headers: I) -> Result<Self, CookieError> {
        let mut parts = Vec::new();
        for h in headers {
            parts.push(Cookie::parse(h)?);
        }
        ensure!(!parts.is_empty(), CookieError::EmptyName);
        Ok(Self { parts })
    }
    #[doc = "Validates and appends another `Cookie` header value to this collection."]
    #[inline]
    pub fn combine(&mut self, input: &'a [u8]) -> Result<(), CookieError> {
        self.parts.push(Cookie::parse(input)?);
        Ok(())
    }
    #[doc = "Returns the first cookie value matching `name` (case-sensitive per RFC 6265) across all combined `Cookie` headers."]
    #[inline]
    pub fn get(&self, name: &[u8]) -> Option<&'a [u8]> {
        for part in &self.parts {
            if let Some(v) = part.get(name) {
                return Some(v);
            }
        }
        None
    }
    #[doc = "Returns an infallible zero-copy iterator over all `(name, value)` pairs across all combined `Cookie` headers."]
    #[inline]
    pub fn iter(&self) -> CookiesIter<'_, 'a> {
        CookiesIter { parts: self.parts.iter(), current: None }
    }
    #[doc = "Returns the underlying validated [`Cookie`] header slices."]
    #[inline(always)]
    pub fn headers(&self) -> &[Cookie<'a>] {
        &self.parts
    }
    #[doc = "Returns the number of `Cookie` header lines combined in this collection."]
    #[inline(always)]
    pub fn header_count(&self) -> usize {
        self.parts.len()
    }
    #[doc = "Returns `true` if this collection contains no `Cookie` headers."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
    #[cold]
    #[inline(never)]
    fn encode_dyn(&self, total: usize, out: &mut dyn ByteSink) -> Result<usize, CookieError> {
        if out.is_unbounded() {
            out.reserve(total);
        }
        write_atomic(out, |s| {
            for (idx, part) in self.parts.iter().enumerate() {
                if idx > 0 {
                    s.try_extend_from_slice(b"; ")?;
                }
                s.try_extend_from_slice(part.as_bytes())?;
            }
            Ok(())
        })
    }
    #[doc = "Transactionally encodes all combined `Cookie` headers into `out`, joining multiple headers with `\"; \"` per RFC 9113 §8.2.3."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CookieError> {
        ensure!(!self.parts.is_empty(), CookieError::EmptyName);
        let mut total = (self.parts.len() - 1) * 2;
        for part in &self.parts {
            total = total.checked_add(part.as_bytes().len()).ok_or(CookieError::Overflow)?;
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            let mut off = 0usize;
            for (idx, part) in self.parts.iter().enumerate() {
                if idx > 0 {
                    dst[off] = b';';
                    dst[off + 1] = b' ';
                    off += 2;
                }
                let b = part.as_bytes();
                dst[off..off + b.len()].copy_from_slice(b);
                off += b.len();
            }
            return Ok(total);
        }
        self.encode_dyn(total, &mut crate::sink::DynSinkRef(out))
    }
}
#[cfg(feature = "alloc")]
impl<'b, 'a> Iterator for CookiesIter<'b, 'a> {
    type Item = (&'a [u8], &'a [u8]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(cur) = self.current.as_mut()
                && let Some(Ok(pair)) = cur.next()
            {
                return Some(pair);
            }
            let part = self.parts.next()?;
            self.current = Some(part.iter());
        }
    }
}
#[cfg(feature = "alloc")]
impl core::iter::FusedIterator for CookiesIter<'_, '_> {}
#[inline(always)]
const fn same_site_attr(ss: SameSite) -> &'static [u8] {
    match ss {
        SameSite::Strict => b"; SameSite=Strict",
        SameSite::Lax => b"; SameSite=Lax",
        SameSite::None => b"; SameSite=None",
    }
}
const DAYS_4: [[u8; 4]; 7] = [*b"Sun,", *b"Mon,", *b"Tue,", *b"Wed,", *b"Thu,", *b"Fri,", *b"Sat,"];
const MONTHS_4: [[u8; 4]; 12] = [*b"Jan ", *b"Feb ", *b"Mar ", *b"Apr ", *b"May ", *b"Jun ", *b"Jul ", *b"Aug ", *b"Sep ", *b"Oct ", *b"Nov ", *b"Dec "];
#[inline(always)]
const fn is_day3(b: &[u8]) -> bool {
    matches!(&[b[0], b[1], b[2]], b"Sun" | b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat")
}
#[inline(always)]
const fn parse_month3(b: &[u8]) -> Option<u8> {
    match &[b[0], b[1], b[2]] {
        b"Jan" => Some(1),
        b"Feb" => Some(2),
        b"Mar" => Some(3),
        b"Apr" => Some(4),
        b"May" => Some(5),
        b"Jun" => Some(6),
        b"Jul" => Some(7),
        b"Aug" => Some(8),
        b"Sep" => Some(9),
        b"Oct" => Some(10),
        b"Nov" => Some(11),
        b"Dec" => Some(12),
        _ => None,
    }
}
#[inline(always)]
const fn parse_dec2(b: &[u8]) -> Option<u8> {
    let (d0, d1) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'));
    if d0 <= 9 && d1 <= 9 {
        Some(d0 * 10 + d1)
    } else {
        None
    }
}
#[inline(always)]
const fn parse_dec4(b: &[u8]) -> Option<u16> {
    let (d0, d1, d2, d3) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'), b[2].wrapping_sub(b'0'), b[3].wrapping_sub(b'0'));
    if d0 <= 9 && d1 <= 9 && d2 <= 9 && d3 <= 9 {
        Some((d0 as u16) * 1000 + (d1 as u16) * 100 + (d2 as u16) * 10 + (d3 as u16))
    } else {
        None
    }
}
#[inline(always)]
const fn parse_hms(b: &[u8]) -> Option<(u8, u8, u8)> {
    if b[2] != b':' || b[5] != b':' {
        return None;
    }
    let (Some(h), Some(m), Some(s)) = (parse_dec2(b), parse_dec2(&[b[3], b[4]]), parse_dec2(&[b[6], b[7]])) else {
        return None;
    };
    if h <= 23 && m <= 59 && s <= 60 {
        Some((h, m, s))
    } else {
        None
    }
}
#[inline(always)]
const fn days_in_month(y: u16, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + ((y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)) as u8,
        _ => 0,
    }
}
#[inline(always)]
const fn civil_era_doe(year: u16, m: u8, d: u8) -> (u32, u32) {
    let y = (year as u32) + 400 - (m <= 2) as u32;
    let (era, yoe) = (y / 400, y % 400);
    (era, yoe * 365 + yoe / 4 - yoe / 100 + (153 * (if m > 2 { m - 3 } else { m + 9 }) as u32 + 2) / 5 + d as u32 - 1)
}
#[inline(always)]
fn build_http_date(year: u16, month: u8, day: u8, (hour, minute, second): (u8, u8, u8)) -> Result<HttpDate, CookieError> {
    ensure!(day >= 1 && (day <= 28 || day <= days_in_month(year, month)), CookieError::InvalidAttribute);
    Ok(HttpDate { year, month, day, hour, minute, second })
}
impl HttpDate {
    #[cold]
    #[inline(never)]
    fn parse_obs(b: &[u8]) -> Result<Self, CookieError> {
        if b.len() == 24 && b[3] == b' ' && b[7] == b' ' && b[10] == b' ' && b[19] == b' ' {
            ensure!(is_day3(b), CookieError::InvalidAttribute);
            let day = if b[8] == b' ' {
                let d1 = b[9].wrapping_sub(b'0');
                ensure!(d1 <= 9, CookieError::InvalidAttribute);
                d1
            } else {
                parse_dec2(&b[8..10]).ok_or(CookieError::InvalidAttribute)?
            };
            return build_http_date(
                parse_dec4(&b[20..24]).ok_or(CookieError::InvalidAttribute)?,
                parse_month3(&b[4..7]).ok_or(CookieError::InvalidAttribute)?,
                day,
                parse_hms(&b[11..19]).ok_or(CookieError::InvalidAttribute)?,
            );
        }
        let comma = b.len().checked_sub(24).ok_or(CookieError::InvalidAttribute)?;
        ensure!(b[comma] == b',' && matches!(&b[..comma], b"Sunday" | b"Monday" | b"Tuesday" | b"Wednesday" | b"Thursday" | b"Friday" | b"Saturday"), CookieError::InvalidAttribute);
        let r = &b[comma + 1..];
        ensure!(r.len() == 23 && r[0] == b' ' && r[3] == b'-' && r[7] == b'-' && r[10] == b' ' && &r[19..23] == b" GMT", CookieError::InvalidAttribute);
        let y2 = parse_dec2(&r[8..10]).ok_or(CookieError::InvalidAttribute)? as u16;
        build_http_date(
            if y2 >= 70 { 1900 + y2 } else { 2000 + y2 },
            parse_month3(&r[4..7]).ok_or(CookieError::InvalidAttribute)?,
            parse_dec2(&r[1..3]).ok_or(CookieError::InvalidAttribute)?,
            parse_hms(&r[11..19]).ok_or(CookieError::InvalidAttribute)?,
        )
    }
    #[inline]
    fn parse_inner<const ALLOW_HYPHEN_4Y: bool>(input: &[u8]) -> Result<Self, CookieError> {
        let b = trim_ows(input);
        let sep_ok = if ALLOW_HYPHEN_4Y { (b.len() == 29) && (b[7] == b' ' || b[7] == b'-') && b[11] == b[7] } else { (b.len() == 29) && b[7] == b' ' && b[11] == b' ' };
        if sep_ok && b[3] == b',' && b[4] == b' ' && b[16] == b' ' && &b[25..29] == b" GMT" {
            ensure!(is_day3(b), CookieError::InvalidAttribute);
            return build_http_date(
                parse_dec4(&b[12..16]).ok_or(CookieError::InvalidAttribute)?,
                parse_month3(&b[8..11]).ok_or(CookieError::InvalidAttribute)?,
                parse_dec2(&b[5..7]).ok_or(CookieError::InvalidAttribute)?,
                parse_hms(&b[17..25]).ok_or(CookieError::InvalidAttribute)?,
            );
        }
        Self::parse_obs(b)
    }
    #[doc = "Parses an RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, `asctime-date`) or RFC 6265 hyphenated 4-digit-year `Expires` date."]
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, CookieError> {
        Self::parse_inner::<true>(input)
    }
    #[doc = "Parses a strict RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, `rfc850-date`, or `asctime-date`)."]
    #[doc(hidden)]
    #[inline]
    pub fn _parse_rfc9110(input: &[u8]) -> Result<Self, CookieError> {
        Self::parse_inner::<false>(input)
    }
    #[doc = "Constructs an [`HttpDate`] from signed Unix timestamp seconds since `1970-01-01T00:00:00Z`, returning `None` outside `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z`."]
    #[inline]
    pub const fn from_unix_secs(secs: i64) -> Option<Self> {
        if secs < -62_167_219_200 || secs > 253_402_300_799 {
            return None;
        }
        let (z, tod) = ((secs.div_euclid(86_400) + 865_565) as u32, secs.rem_euclid(86_400) as u32);
        let (era, doe) = (z / 146_097, z % 146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
        let year = (yoe + era * 400 + if month <= 2 { 1 } else { 0 } - 400) as u16;
        Some(Self { year, month, day: (doy - (153 * mp + 2) / 5 + 1) as u8, hour: (tod / 3_600) as u8, minute: ((tod % 3_600) / 60) as u8, second: (tod % 60) as u8 })
    }
    #[doc = "Converts this UTC date/time to signed Unix timestamp seconds since `1970-01-01T00:00:00Z`."]
    #[inline]
    pub const fn to_unix_secs(self) -> i64 {
        let (era, doe) = civil_era_doe(self.year, self.month, self.day);
        ((era as i64) * 146_097 + (doe as i64) - 865_565) * 86_400 + self.hour as i64 * 3_600 + self.minute as i64 * 60 + self.second as i64
    }
    #[cfg(feature = "std")]
    #[doc = "Converts a `std::time::SystemTime` to an [`HttpDate`] (truncating sub-second precision), returning `None` if outside `0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z`."]
    #[inline]
    pub fn from_system_time(time: std::time::SystemTime) -> Option<Self> {
        Self::from_unix_secs(system_time_to_unix_secs(time)?)
    }
    #[cfg(feature = "std")]
    #[doc = "Converts this [`HttpDate`] to a `std::time::SystemTime`, returning `None` if invalid or out of platform `SystemTime` range."]
    #[inline]
    pub fn to_system_time(self) -> Option<std::time::SystemTime> {
        if !self.is_valid() {
            return None;
        }
        let secs = self.to_unix_secs();
        if secs >= 0 {
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs as u64))
        } else {
            std::time::UNIX_EPOCH.checked_sub(std::time::Duration::from_secs(secs.unsigned_abs()))
        }
    }
    #[inline(always)]
    const fn is_valid(self) -> bool {
        self.year <= 9999 && self.month >= 1 && self.month <= 12 && self.day >= 1 && (self.day <= 28 || self.day <= days_in_month(self.year, self.month)) && self.hour <= 23 && self.minute <= 59 && self.second <= 60
    }
    #[doc = "Formats this date into a canonical 29-byte RFC 9110 `IMF-fixdate` array, returning `None` if any field is out of range."]
    #[inline]
    pub const fn to_imf_fixdate(self) -> Option<[u8; 29]> {
        if !self.is_valid() {
            return None;
        }
        const fn d2(v: u8) -> [u8; 2] {
            [b'0' + (v / 10), b'0' + (v % 10)]
        }
        let day4 = DAYS_4[((civil_era_doe(self.year, self.month, self.day).1 + 3) % 7) as usize];
        let mon4 = MONTHS_4[(self.month - 1) as usize];
        let (d, y_hi, y_lo, h, m, s) = (d2(self.day), d2((self.year / 100) as u8), d2((self.year % 100) as u8), d2(self.hour), d2(self.minute), d2(self.second));
        Some([
            day4[0], day4[1], day4[2], day4[3], b' ', d[0], d[1], b' ', mon4[0], mon4[1], mon4[2], mon4[3], y_hi[0], y_hi[1], y_lo[0], y_lo[1], b' ', h[0], h[1], b':', m[0], m[1], b':', s[0], s[1], b' ', b'G', b'M',
            b'T',
        ])
    }
    #[doc = "Encodes this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
        let arr = self.to_imf_fixdate().ok_or(SinkOverflow)?;
        out.try_extend_from_slice(&arr)?;
        Ok(29)
    }
    #[doc = "Formats this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `buf`, returning `None` if `buf.len() < 29` or any field is invalid."]
    #[inline]
    pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
        let arr = self.to_imf_fixdate()?;
        let out = buf.get_mut(..29)?;
        out.copy_from_slice(&arr);
        core::str::from_utf8(out).ok()
    }
}
impl core::fmt::Display for HttpDate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let arr = self.to_imf_fixdate().ok_or(core::fmt::Error)?;
        f.write_str(core::str::from_utf8(&arr).map_err(|_| core::fmt::Error)?)
    }
}
#[cfg(feature = "std")]
#[inline]
fn system_time_to_unix_secs(time: std::time::SystemTime) -> Option<i64> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => {
            let d = e.duration();
            i64::try_from(d.as_secs()).ok()?.checked_add(i64::from(d.subsec_nanos() != 0))?.checked_neg()
        }
    }
}
#[inline]
fn is_ip_literal(host: &[u8]) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.first() == Some(&b'[') && host.last() == Some(&b']') {
        return crate::uri::is_bare_ipv6(&host[1..host.len() - 1]);
    }
    if crate::_swar::find_byte_swar(host, b':').is_some() {
        return crate::uri::is_bare_ipv6(host);
    }
    crate::uri::_fast_canonical_ipv4(host)
}
#[inline]
fn domain_matches_non_ip(request_host: &[u8], cd: &[u8]) -> bool {
    if crate::eq_ascii_ci_fast(request_host, cd) {
        return true;
    }
    if request_host.len() <= cd.len() {
        return false;
    }
    let split = request_host.len() - cd.len();
    request_host[split - 1] == b'.' && crate::eq_ascii_ci_fast(&request_host[split..], cd)
}
#[doc = "Returns `true` if `request_host` domain-matches `cookie_domain` per RFC 6265 §5.1.3.\n\nStrips a single leading `.` from `cookie_domain` (per RFC 6265 §5.2.3), performs ASCII case-insensitive comparison, and forbids suffix-matching against IPv4 or IPv6 literals."]
pub fn domain_matches(request_host: &[u8], cookie_domain: &[u8]) -> bool {
    let cd = cookie_domain.strip_prefix(b".").unwrap_or(cookie_domain);
    if request_host.is_empty() || cd.is_empty() || cd.starts_with(b".") || cd.ends_with(b".") {
        return false;
    }
    if crate::eq_ascii_ci_fast(request_host, cd) {
        return true;
    }
    if !domain_matches_non_ip(request_host, cd) {
        return false;
    }
    !is_ip_literal(request_host)
}
#[doc = "Returns `true` if `request_path` path-matches `cookie_path` per RFC 6265 §5.1.4."]
#[inline]
pub fn path_matches(request_path: &[u8], cookie_path: &[u8]) -> bool {
    if cookie_path.is_empty() || request_path.len() < cookie_path.len() {
        return false;
    }
    if !request_path[..cookie_path.len()].eq(cookie_path) {
        return false;
    }
    request_path.len() == cookie_path.len() || cookie_path.ends_with(b"/") || request_path[cookie_path.len()] == b'/'
}
#[doc = "Computes the RFC 6265 §5.1.4 default-path for a given request URI path."]
#[inline]
pub fn default_path(request_path: &[u8]) -> &[u8] {
    if request_path.first() != Some(&b'/') {
        return b"/";
    }
    match request_path[1..].iter().rposition(|&b| b == b'/') {
        Some(pos) => &request_path[..pos + 1],
        None => b"/",
    }
}
impl SetCookie<'_> {
    #[doc = "Parses the raw `Expires` attribute (if present) into a typed [`HttpDate`]."]
    #[inline]
    pub fn expires_date(&self) -> Option<Result<HttpDate, CookieError>> {
        self.expires.map(HttpDate::parse)
    }
    #[doc = "Returns `Some(true)` if `Expires` is present, valid, and strictly earlier than or equal to `now`; `Some(false)` if in the future; `None` if `Expires` is absent or unparseable."]
    #[inline]
    pub fn is_expired_at(&self, now: HttpDate) -> Option<bool> {
        self.expires_date()?.ok().map(|exp| exp <= now)
    }
    #[doc = "Returns `true` if this cookie has a `Domain` attribute that domain-matches `request_host` per RFC 6265 §5.1.3.\n\nReturns `false` for host-only cookies (`self.domain.is_none()`); use [`Self::matches_request_host`] when you also have the origin host."]
    #[inline]
    pub fn matches_domain(&self, request_host: &[u8]) -> bool {
        self.domain.is_some_and(|d| domain_matches(request_host, d))
    }
    #[doc = "Returns `true` if this cookie should be sent to `request_host` given that it was set by `origin_host` per RFC 6265 §5.1.3 / §5.3.\n\nHost-only cookies (`self.domain.is_none()`) match only `request_host.eq_ignore_ascii_case(origin_host)`. Domain cookies match iff both `origin_host` and `request_host` domain-match `self.domain`."]
    #[inline]
    pub fn matches_request_host(&self, request_host: &[u8], origin_host: &[u8]) -> bool {
        if request_host.is_empty() || origin_host.is_empty() {
            return false;
        }
        match self.domain {
            None => request_host.eq_ignore_ascii_case(origin_host),
            Some(d) => domain_matches(origin_host, d) && domain_matches(request_host, d),
        }
    }
    #[doc = "Returns `true` if `request_path` path-matches this cookie's `Path` attribute (defaulting to `\"/\"` if absent) per RFC 6265 §5.1.4."]
    #[inline]
    pub fn matches_path(&self, request_path: &[u8]) -> bool {
        path_matches(request_path, self.path.unwrap_or(b"/"))
    }
}

#[cfg(feature = "alloc")]
const COOKIE_SLOT_NONE: u32 = u32::MAX;
#[cfg(feature = "alloc")]
const PARTITION_NONE: u16 = 0;
#[cfg(feature = "alloc")]
const CF_HOST_ONLY: u8 = 1 << 0;
#[cfg(feature = "alloc")]
const CF_SECURE: u8 = 1 << 1;
#[cfg(feature = "alloc")]
const CF_HTTP_ONLY: u8 = 1 << 2;
#[cfg(feature = "alloc")]
const CF_PERSISTENT: u8 = 1 << 3;
#[cfg(feature = "alloc")]
const CF_PARTITIONED: u8 = 1 << 4;
#[cfg(feature = "alloc")]
const CF_HAS_EXPIRES: u8 = 1 << 5;
#[cfg(feature = "alloc")]
const CF_ALIVE: u8 = 1 << 6;

#[cfg(feature = "alloc")]
#[inline(always)]
const fn encode_same_site_tag(ss: Option<SameSite>) -> u8 {
    match ss {
        None => 0,
        Some(SameSite::Strict) => 1,
        Some(SameSite::Lax) => 2,
        Some(SameSite::None) => 3,
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
const fn decode_same_site_tag(tag: u8) -> Option<SameSite> {
    match tag {
        1 => Some(SameSite::Strict),
        2 => Some(SameSite::Lax),
        3 => Some(SameSite::None),
        _ => None,
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn hash_domain_ci(domain: &[u8], seed: u64) -> u64 {
    let h = _swar::hash_bytes_wy::<true>(domain, seed);
    if h == INTMAP_EMPTY {
        0
    } else {
        h
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn bad_host_chunk16(c: &[u8; 16]) -> bool {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        let out = b.wrapping_sub(0x21).saturating_sub(0x5d);
        let bad_ch = u8::from(b == b'/' || b == b'?' || b == b'#' || b == b';' || b == b'\\' || b == b'"');
        r[i] = out | bad_ch;
    }
    is_nonzero16(r)
}

#[cfg(feature = "alloc")]
#[inline(always)]
const fn swar_bad_host8(w: u64) -> u64 {
    (w | _swar::swar_out8(w, 0x21, 0x7e)
        | _swar::word_has_mask(w, b'/')
        | _swar::word_has_mask(w, b'?')
        | _swar::word_has_mask(w, b'#')
        | _swar::word_has_mask(w, b';')
        | _swar::word_has_mask(w, b'\\')
        | _swar::word_has_mask(w, b'"'))
        & 0x8080_8080_8080_8080
}

#[cfg(feature = "alloc")]
#[inline]
fn is_valid_host_bytes(host: &[u8]) -> bool {
    let len = host.len();
    if len == 0 || host[0] == b'.' {
        return false;
    }
    if len >= 16 {
        let (chunks, rem) = host.as_chunks::<16>();
        for c in chunks {
            if bad_host_chunk16(c) {
                return false;
            }
        }
        return rem.is_empty() || !bad_host_chunk16(chunk16(host, len - 16));
    }
    if len >= 8 {
        return (swar_bad_host8(read_le_u64(host, 0)) | swar_bad_host8(read_le_u64(host, len - 8))) == 0;
    }
    host.iter().all(|&b| (0x21..=0x7e).contains(&b) && !matches!(b, b'/' | b'?' | b'#' | b';' | b'\\' | b'"'))
}

#[cfg(feature = "alloc")]
#[inline]
fn has_secure_or_host_prefix(name: &[u8]) -> bool {
    name.len() >= 7 && name[0] == b'_' && name[1] == b'_' && ((name[6] == b'-' && eq_ascii_4(name, 2, b"host")) || (name.len() >= 9 && name[8] == b'-' && eq_ascii_4(name, 2, b"secu") && eq_ascii_4(name, 4, b"cure")))
}

#[cfg(feature = "alloc")]
const MATCH_SMALL_CAP: usize = 16;
#[cfg(feature = "alloc")]
const MATCH_STACK_CAP: usize = 64;

#[cfg(feature = "alloc")]
enum SlotStage {
    Empty,
    One(u32),
    Small { buf: [u32; MATCH_SMALL_CAP], len: u8 },
    Stack { buf: [u32; MATCH_STACK_CAP], len: u8 },
    Heap(Vec<u32>),
}

#[cfg(feature = "alloc")]
impl SlotStage {
    #[inline(always)]
    const fn new() -> Self {
        Self::Empty
    }

    #[inline(always)]
    fn push(&mut self, idx: u32) {
        match self {
            Self::Empty => *self = Self::One(idx),
            &mut Self::One(first) => {
                let mut buf = [0u32; MATCH_SMALL_CAP];
                buf[0] = first;
                buf[1] = idx;
                *self = Self::Small { buf, len: 2 };
            }
            Self::Small { buf, len } => {
                let n = *len as usize;
                if n < MATCH_SMALL_CAP {
                    buf[n] = idx;
                    *len += 1;
                } else {
                    let mut next = [0u32; MATCH_STACK_CAP];
                    next[..MATCH_SMALL_CAP].copy_from_slice(buf);
                    next[MATCH_SMALL_CAP] = idx;
                    *self = Self::Stack { buf: next, len: (MATCH_SMALL_CAP + 1) as u8 };
                }
            }
            Self::Stack { buf, len } => {
                let n = *len as usize;
                if n < MATCH_STACK_CAP {
                    buf[n] = idx;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(MATCH_STACK_CAP * 2);
                    v.extend_from_slice(buf);
                    v.push(idx);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(idx),
        }
    }

    #[inline(always)]
    fn as_slice(&self) -> &[u32] {
        match self {
            Self::Empty => &[],
            Self::One(x) => core::slice::from_ref(x),
            Self::Small { buf, len } => &buf[..*len as usize],
            Self::Stack { buf, len } => &buf[..*len as usize],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [u32] {
        match self {
            Self::Empty => &mut [],
            Self::One(x) => core::slice::from_mut(x),
            Self::Small { buf, len } => &mut buf[..*len as usize],
            Self::Stack { buf, len } => &mut buf[..*len as usize],
            Self::Heap(v) => v.as_mut_slice(),
        }
    }
}

#[cfg(feature = "alloc")]
enum LowerHostBuf {
    Stack([u8; 64], u8),
    Heap(Vec<u8>),
}

#[cfg(feature = "alloc")]
impl LowerHostBuf {
    #[inline]
    fn from_ascii_lower(src: &[u8]) -> Self {
        if src.len() <= 64 {
            let mut buf = [0u8; 64];
            _swar::copy_lower_ascii_swar(&mut buf, src);
            Self::Stack(buf, src.len() as u8)
        } else {
            let mut v = vec![0u8; src.len()];
            _swar::copy_lower_ascii_swar(&mut v, src);
            Self::Heap(v)
        }
    }

    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(buf, len) => &buf[..*len as usize],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

/// Memory and capacity bounds for [`CookieJar`] against untrusted upstream servers.
#[cfg(feature = "alloc")]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CookieJarLimits {
    /// Maximum total number of stored cookies across all domains (default: `3000`).
    pub max_cookies: usize,
    /// Maximum number of stored cookies per domain key (default: `50`).
    pub max_per_domain: usize,
    /// Maximum total live byte size of stored cookie fields (`name + value + domain + path`; default: `1 MiB`).
    pub max_bytes: usize,
}

#[cfg(feature = "alloc")]
impl Default for CookieJarLimits {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(feature = "alloc")]
impl CookieJarLimits {
    /// Default RFC 6265 §6.1-inspired limits (`3000` total cookies, `50` per domain, `1 MiB` live bytes).
    pub const DEFAULT: Self = Self { max_cookies: 3000, max_per_domain: 50, max_bytes: 1024 * 1024 };

    /// Creates a [`CookieJarLimits`] initialized to [`Self::DEFAULT`].
    #[inline]
    pub const fn new() -> Self {
        Self::DEFAULT
    }

    /// Sets the maximum total number of stored cookies.
    #[inline(always)]
    pub const fn with_max_cookies(mut self, max_cookies: usize) -> Self {
        self.max_cookies = max_cookies;
        self
    }

    /// Sets the maximum number of cookies per domain key.
    #[inline(always)]
    pub const fn with_max_per_domain(mut self, max_per_domain: usize) -> Self {
        self.max_per_domain = max_per_domain;
        self
    }

    /// Sets the maximum total live byte size of stored cookies.
    #[inline(always)]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

/// Site relationship and CHIPS partition context for `CookieJar` storage and outbound matching.
///
/// Pass this to context-aware `CookieJar` methods (`store_raw_in_context`, `store_set_cookie_in_context`,
/// `matching_cookies_in_context`, `write_cookie_header_in_context`) to enforce RFC 6265bis `SameSite`
/// filtering and W3C PrivacyCG CHIPS (`Partitioned`) top-level site isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CookieRequestContext<'a> {
    /// `true` if the request is same-site with the target origin (RFC 6265bis §5.2).
    pub same_site: bool,
    /// `true` if the request is a top-level navigation using a safe HTTP method (e.g. `GET`, `HEAD`).
    pub top_level_safe_navigation: bool,
    /// `true` for HTTP request/response APIs (includes `HttpOnly` cookies); `false` for non-HTTP APIs (e.g. `document.cookie`).
    pub is_http_api: bool,
    /// Optional normalized top-level site partition key for CHIPS (`Partitioned`) cookies (e.g. `b"https://site-a.example"`).
    pub partition_key: Option<&'a [u8]>,
}

impl Default for CookieRequestContext<'_> {
    #[inline]
    fn default() -> Self {
        Self::SAME_SITE
    }
}

impl<'a> CookieRequestContext<'a> {
    /// Same-site HTTP request context without a CHIPS partition key.
    pub const SAME_SITE: Self = Self { same_site: true, top_level_safe_navigation: false, is_http_api: true, partition_key: None };
    /// Cross-site subresource HTTP request context (omits `SameSite=Strict`, `SameSite=Lax`, and unspecified-SameSite cookies).
    pub const CROSS_SITE_SUBRESOURCE: Self = Self { same_site: false, top_level_safe_navigation: false, is_http_api: true, partition_key: None };
    /// Cross-site top-level safe navigation (`GET`/`HEAD`) context (includes `SameSite=Lax` and `SameSite=None; Secure`, excludes `SameSite=Strict`).
    pub const CROSS_SITE_TOP_LEVEL_NAVIGATION: Self = Self { same_site: false, top_level_safe_navigation: true, is_http_api: true, partition_key: None };

    /// Creates a same-site HTTP request context without a CHIPS partition key.
    #[inline(always)]
    pub const fn same_site() -> Self {
        Self::SAME_SITE
    }

    /// Creates a cross-site subresource HTTP request context without a CHIPS partition key.
    #[inline(always)]
    pub const fn cross_site_subresource() -> Self {
        Self::CROSS_SITE_SUBRESOURCE
    }

    /// Creates a cross-site top-level safe navigation HTTP request context without a CHIPS partition key.
    #[inline(always)]
    pub const fn cross_site_top_level_navigation() -> Self {
        Self::CROSS_SITE_TOP_LEVEL_NAVIGATION
    }

    /// Sets whether the request is same-site with the target origin.
    #[inline(always)]
    pub const fn with_same_site(mut self, same_site: bool) -> Self {
        self.same_site = same_site;
        self
    }

    /// Sets whether the request is a top-level safe navigation (`GET`/`HEAD`).
    #[inline(always)]
    pub const fn with_top_level_safe_navigation(mut self, top_level_safe_navigation: bool) -> Self {
        self.top_level_safe_navigation = top_level_safe_navigation;
        self
    }

    /// Sets whether `HttpOnly` cookies are visible (`true` for HTTP requests, `false` for non-HTTP APIs).
    #[inline(always)]
    pub const fn with_http_api(mut self, is_http_api: bool) -> Self {
        self.is_http_api = is_http_api;
        self
    }

    /// Sets the top-level site partition key for CHIPS (`Partitioned`) cookies.
    #[inline(always)]
    pub const fn with_partition_key(mut self, partition_key: &'a [u8]) -> Self {
        self.partition_key = Some(partition_key);
        self
    }

    /// Clears the CHIPS partition key.
    #[inline(always)]
    pub const fn without_partition_key(mut self) -> Self {
        self.partition_key = None;
        self
    }
}

#[cfg(feature = "alloc")]
#[inline(always)]
fn bad_vchar_chunk16(c: &[u8; 16]) -> bool {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = c[i].wrapping_sub(0x21).saturating_sub(0x5d);
    }
    is_nonzero16(r)
}

#[cfg(feature = "alloc")]
#[inline]
fn is_valid_partition_key(pk: &[u8]) -> bool {
    let len = pk.len();
    if len == 0 {
        return false;
    }
    if len >= 16 {
        let (chunks, rem) = pk.as_chunks::<16>();
        for c in chunks {
            if bad_vchar_chunk16(c) {
                return false;
            }
        }
        return rem.is_empty() || !bad_vchar_chunk16(chunk16(pk, len - 16));
    }
    if len >= 8 {
        let w0 = read_le_u64(pk, 0);
        let w1 = read_le_u64(pk, len - 8);
        return (((w0 | _swar::swar_out8(w0, 0x21, 0x7e)) | (w1 | _swar::swar_out8(w1, 0x21, 0x7e))) & 0x8080_8080_8080_8080) == 0;
    }
    pk.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default)]
struct PartitionTable {
    buf: Vec<u8>,
    spans: Vec<Span>,
    refcounts: Vec<u32>,
    index: KeyTable<false>,
    index_slots: Vec<u16>,
    free_list: Vec<u16>,
    live_entries: usize,
    dead_bytes: usize,
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn grow_partition_index(table: &mut KeyTable<false>, slots: &mut Vec<u16>) {
    let mut next_slots = vec![u16::MAX; (table.keys.len() * 2).max(16)];
    table.rehash_keys(|old_i, new_i| next_slots[new_i] = slots[old_i]);
    *slots = next_slots;
}

#[cfg(feature = "alloc")]
impl PartitionTable {
    #[inline]
    fn clear(&mut self) {
        self.buf.clear();
        self.spans.clear();
        self.refcounts.clear();
        if self.index.len > 0 {
            self.index.keys.fill(INTMAP_EMPTY);
            self.index.len = 0;
            self.index_slots.fill(u16::MAX);
        }
        self.free_list.clear();
        self.live_entries = 0;
        self.dead_bytes = 0;
    }

    #[inline(always)]
    fn get(&self, id: u16) -> Option<&[u8]> {
        if id == PARTITION_NONE {
            return None;
        }
        let idx = (id - 1) as usize;
        self.spans.get(idx).filter(|_| self.refcounts.get(idx).copied().unwrap_or(0) > 0).map(|sp| sp.as_slice(&self.buf))
    }

    #[inline]
    fn find(&self, key: &[u8]) -> Option<u16> {
        if self.index.len == 0 {
            return None;
        }
        let h = hash_domain_ci(key, self.index.seed);
        let bucket = self.index.find_by(h, |b| {
            let idx = self.index_slots[b] as usize;
            idx < self.spans.len() && self.refcounts[idx] > 0 && crate::eq_ascii_ci_fast(self.spans[idx].as_slice(&self.buf), key)
        })?;
        Some(self.index_slots[bucket] + 1)
    }

    #[cold]
    #[inline(never)]
    fn compact(&mut self) {
        if self.live_entries == 0 {
            self.clear();
            return;
        }
        let mut new_buf = Vec::with_capacity(self.buf.len().saturating_sub(self.dead_bytes));
        for (sp, &rc) in self.spans.iter_mut().zip(self.refcounts.iter()) {
            if rc > 0 {
                let off = new_buf.len() as u32;
                new_buf.extend_from_slice(sp.as_slice(&self.buf));
                *sp = Span { off, len: sp.len };
            } else {
                *sp = Span { off: 0, len: 0 };
            }
        }
        self.buf = new_buf;
        self.dead_bytes = 0;
    }

    fn intern_and_inc(&mut self, key: &[u8]) -> Result<u16, CookieError> {
        let seed = self.index.ensure_seed();
        let h = hash_domain_ci(key, seed);
        if let Some(bucket) = self.index.find_by(h, |b| {
            let idx = self.index_slots[b] as usize;
            idx < self.spans.len() && self.refcounts[idx] > 0 && crate::eq_ascii_ci_fast(self.spans[idx].as_slice(&self.buf), key)
        }) {
            let idx = self.index_slots[bucket] as usize;
            self.refcounts[idx] = self.refcounts[idx].checked_add(1).ok_or(CookieError::Overflow)?;
            return Ok((idx + 1) as u16);
        }
        if self.dead_bytes >= 1024 && self.dead_bytes * 2 >= self.buf.len() {
            self.compact();
        }
        let norm = LowerHostBuf::from_ascii_lower(key);
        let norm_bytes = norm.as_slice();
        let off = u32::try_from(self.buf.len()).map_err(|_| CookieError::Overflow)?;
        let len = u32::try_from(norm_bytes.len()).map_err(|_| CookieError::Overflow)?;
        let idx = if let Some(reused) = self.free_list.pop() {
            let idx = reused as usize;
            self.buf.extend_from_slice(norm_bytes);
            self.spans[idx] = Span { off, len };
            self.refcounts[idx] = 1;
            idx
        } else {
            ensure!(self.spans.len() < u16::MAX as usize, CookieError::Overflow);
            let idx = self.spans.len();
            self.buf.extend_from_slice(norm_bytes);
            self.spans.push(Span { off, len });
            self.refcounts.push(1);
            idx
        };
        self.live_entries += 1;
        let bucket = match self.index.probe_insert_by(h, |_| false) {
            Some((b, _)) => b,
            None => {
                grow_partition_index(&mut self.index, &mut self.index_slots);
                find_empty_slot::<false>(&self.index.keys, self.index.seed, h)
            }
        };
        self.index.keys[bucket] = h;
        self.index.len += 1;
        self.index_slots[bucket] = idx as u16;
        Ok((idx + 1) as u16)
    }

    #[inline]
    fn dec_ref(&mut self, id: u16) {
        if id == PARTITION_NONE {
            return;
        }
        let idx = (id - 1) as usize;
        if let Some(rc) = self.refcounts.get_mut(idx)
            && *rc > 0
        {
            *rc -= 1;
            if *rc == 0 {
                self.live_entries = self.live_entries.saturating_sub(1);
                if let Some(&sp) = self.spans.get(idx) {
                    let h = hash_domain_ci(sp.as_slice(&self.buf), self.index.seed);
                    if let Some(bucket) = self.index.find_by(h, |b| self.index_slots[b] as usize == idx) {
                        let slots = &mut self.index_slots;
                        self.index.delete_at(bucket, |dst, src| slots[dst] = slots[src]);
                    }
                    self.dead_bytes = self.dead_bytes.saturating_add(sp.len as usize);
                }
                self.free_list.push(idx as u16);
                if self.live_entries == 0 {
                    self.clear();
                }
            }
        }
    }
}

/// Zero-copy borrowed view of a cookie stored inside a [`CookieJar`].
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredCookieRef<'a> {
    /// Cookie name bytes.
    pub name: &'a [u8],
    /// Cookie value bytes.
    pub value: &'a [u8],
    /// Canonical lowercase domain bytes.
    pub domain: &'a [u8],
    /// Cookie path bytes.
    pub path: &'a [u8],
    /// Expiry timestamp in Unix seconds, or `None` for session cookies.
    pub expires_at: Option<i64>,
    /// Monotonic creation sequence number (preserved across in-place replacement per RFC 6265 §5.3).
    pub creation_seq: u64,
    /// Whether this cookie is host-only (sent only to the exact origin host).
    pub host_only: bool,
    /// Whether the `Secure` attribute is set.
    pub secure: bool,
    /// Whether the `HttpOnly` attribute is set.
    pub http_only: bool,
    /// Whether this cookie is persistent (`Max-Age` or valid `Expires` was present).
    pub persistent: bool,
    /// Parsed `SameSite` attribute, if present.
    pub same_site: Option<SameSite>,
    /// Whether the `Partitioned` (CHIPS) attribute is set.
    pub partitioned: bool,
    /// Normalized top-level site partition key for CHIPS (`Partitioned`) cookies, if stored with one.
    pub partition_key: Option<&'a [u8]>,
}

#[cfg(feature = "alloc")]
const KEY_INDEX_THRESHOLD: u32 = 8;

#[cfg(feature = "alloc")]
#[inline(always)]
fn hash_cookie_key(partition_id: u16, domain: &[u8], name: &[u8], path: &[u8], seed: u64) -> u64 {
    let h_dom = _swar::hash_bytes_wy::<true>(domain, seed);
    let h_name = _swar::hash_bytes_wy::<false>(name, seed ^ 0x517c_c1b7_2722_0a95);
    let h_path = _swar::hash_bytes_wy::<false>(path, seed ^ 0x9e37_79b9_7f4a_7c15);
    let h = _swar::splitmix64_mix(h_dom ^ h_name.rotate_left(21) ^ h_path.rotate_left(43) ^ (partition_id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    if h == INTMAP_EMPTY {
        0
    } else {
        h
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default)]
struct CookieKeyIndex {
    table: KeyTable<false>,
    slots: Vec<u32>,
    active: bool,
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn grow_cookie_key_index(table: &mut KeyTable<false>, slots: &mut Vec<u32>) {
    let mut next_slots = vec![COOKIE_SLOT_NONE; (table.keys.len() * 2).max(16)];
    table.rehash_keys(|old_i, new_i| next_slots[new_i] = slots[old_i]);
    *slots = next_slots;
}

#[cfg(feature = "alloc")]
impl CookieKeyIndex {
    #[inline]
    fn clear(&mut self) {
        if self.table.len > 0 {
            self.table.keys.fill(INTMAP_EMPTY);
            self.table.len = 0;
            self.slots.fill(COOKIE_SLOT_NONE);
        }
        self.active = false;
    }

    #[inline]
    fn insert_slot(&mut self, h: u64, slot_idx: u32) {
        let bucket = match self.table.probe_insert_by(h, |_| false) {
            Some((b, _)) => b,
            None => {
                grow_cookie_key_index(&mut self.table, &mut self.slots);
                find_empty_slot::<false>(&self.table.keys, self.table.seed, h)
            }
        };
        self.table.keys[bucket] = h;
        self.table.len += 1;
        self.slots[bucket] = slot_idx;
    }

    #[inline]
    fn remove_slot(&mut self, h: u64, slot_idx: u32) {
        if let Some(bucket) = self.table.find_by(h, |b| self.slots[b] == slot_idx) {
            let slots = &mut self.slots;
            self.table.delete_at(bucket, |dst, src| slots[dst] = slots[src]);
        }
    }
}

#[cfg(feature = "alloc")]
const SECURE_INDEX_THRESHOLD: u32 = 8;

#[cfg(feature = "alloc")]
#[inline(always)]
fn hash_secure_suffix_name(partition_id: u16, suffix: &[u8], name: &[u8], seed: u64) -> u64 {
    let h_suf = _swar::hash_bytes_wy::<true>(suffix, seed);
    let h_name = _swar::hash_bytes_wy::<false>(name, seed ^ 0x517c_c1b7_2722_0a95);
    let h = _swar::splitmix64_mix(h_suf ^ h_name.rotate_left(23) ^ (partition_id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    if h == INTMAP_EMPTY {
        0
    } else {
        h
    }
}

#[cfg(feature = "alloc")]
#[inline]
fn for_each_non_ip_suffix(domain: &[u8], mut f: impl FnMut(&[u8])) {
    if domain.is_empty() || is_ip_literal(domain) {
        return;
    }
    let mut start = 0usize;
    loop {
        f(&domain[start..]);
        let Some(dot) = _swar::find_byte_from_swar(domain, start, b'.') else {
            break;
        };
        start = dot + 1;
        if start >= domain.len() {
            break;
        }
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default)]
struct SecureSuffixIndex {
    table: KeyTable<false>,
    counts: Vec<u32>,
    active: bool,
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn grow_secure_suffix_index(table: &mut KeyTable<false>, counts: &mut Vec<u32>) {
    let mut next_counts = vec![0u32; (table.keys.len() * 2).max(16)];
    table.rehash_keys(|old_i, new_i| next_counts[new_i] = counts[old_i]);
    *counts = next_counts;
}

#[cfg(feature = "alloc")]
impl SecureSuffixIndex {
    #[inline]
    fn clear(&mut self) {
        if self.table.len > 0 {
            self.table.keys.fill(INTMAP_EMPTY);
            self.table.len = 0;
            self.counts.fill(0);
        }
        self.active = false;
    }

    #[inline]
    fn inc_hash(&mut self, h: u64) {
        let (bucket, existed) = match self.table.probe_insert_by(h, |_| true) {
            Some(found) => found,
            None => {
                grow_secure_suffix_index(&mut self.table, &mut self.counts);
                (find_empty_slot::<false>(&self.table.keys, self.table.seed, h), false)
            }
        };
        if existed {
            self.counts[bucket] = self.counts[bucket].saturating_add(1);
        } else {
            self.table.keys[bucket] = h;
            self.table.len += 1;
            self.counts[bucket] = 1;
        }
    }

    #[inline]
    fn dec_hash(&mut self, h: u64) {
        if let Some(bucket) = self.table.find_by(h, |_| true) {
            let next = self.counts[bucket].saturating_sub(1);
            if next == 0 {
                let counts = &mut self.counts;
                self.table.delete_at(bucket, |dst, src| counts[dst] = counts[src]);
            } else {
                self.counts[bucket] = next;
            }
        }
    }

    #[inline]
    fn add_cookie(&mut self, partition_id: u16, domain: &[u8], name: &[u8]) {
        let seed = self.table.seed;
        for_each_non_ip_suffix(domain, |suf| {
            self.inc_hash(hash_secure_suffix_name(partition_id, suf, name, seed));
        });
    }

    #[inline]
    fn remove_cookie(&mut self, partition_id: u16, domain: &[u8], name: &[u8]) {
        let seed = self.table.seed;
        for_each_non_ip_suffix(domain, |suf| {
            self.dec_hash(hash_secure_suffix_name(partition_id, suf, name, seed));
        });
    }

    #[inline]
    fn may_contain(&self, partition_id: u16, domain: &[u8], name: &[u8]) -> bool {
        if self.table.len == 0 {
            return false;
        }
        let h = hash_secure_suffix_name(partition_id, domain, name, self.table.seed);
        self.table.find_by(h, |_| true).is_some()
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default)]
struct JarAux {
    partitions: PartitionTable,
    key_index: CookieKeyIndex,
    secure_index: SecureSuffixIndex,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug)]
struct CookieSlot {
    name: Span,
    value: Span,
    domain: Span,
    path: Span,
    expires_at: i64,
    creation_seq: u64,
    prev_in_domain: u32,
    next_in_domain: u32,
    prev_order: u32,
    next_order: u32,
    flags: u8,
    same_site: u8,
    partition_id: u16,
}

#[cfg(feature = "alloc")]
const _: () = assert!(core::mem::size_of::<CookieSlot>() <= 72);

#[cfg(feature = "alloc")]
impl CookieSlot {
    #[inline(always)]
    const fn has_flag(self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    #[inline(always)]
    const fn is_expired_at(self, now_secs: i64) -> bool {
        self.has_flag(CF_HAS_EXPIRES) && self.expires_at <= now_secs
    }

    #[inline(always)]
    const fn byte_len(self) -> usize {
        self.name.len as usize + self.value.len as usize + self.domain.len as usize + self.path.len as usize
    }

    #[inline(always)]
    const fn matches_same_site(self, same_site: bool, top_level_safe_navigation: bool) -> bool {
        match self.same_site {
            1 => same_site,
            3 => self.has_flag(CF_SECURE),
            _ => same_site || top_level_safe_navigation,
        }
    }

    #[inline(always)]
    fn as_ref<'a>(self, buf: &'a [u8], partitions: Option<&'a PartitionTable>) -> StoredCookieRef<'a> {
        StoredCookieRef {
            name: self.name.as_slice(buf),
            value: self.value.as_slice(buf),
            domain: self.domain.as_slice(buf),
            path: self.path.as_slice(buf),
            expires_at: self.has_flag(CF_HAS_EXPIRES).then_some(self.expires_at),
            creation_seq: self.creation_seq,
            host_only: self.has_flag(CF_HOST_ONLY),
            secure: self.has_flag(CF_SECURE),
            http_only: self.has_flag(CF_HTTP_ONLY),
            persistent: self.has_flag(CF_PERSISTENT),
            same_site: decode_same_site_tag(self.same_site),
            partitioned: self.has_flag(CF_PARTITIONED),
            partition_key: partitions.and_then(|p| p.get(self.partition_id)),
        }
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug)]
struct DomainChain {
    head: u32,
    tail: u32,
    count: u32,
    secure_count: u32,
    prev_secure: u32,
    next_secure: u32,
}

#[cfg(feature = "alloc")]
impl DomainChain {
    const EMPTY: Self = Self { head: COOKIE_SLOT_NONE, tail: COOKIE_SLOT_NONE, count: 0, secure_count: 0, prev_secure: COOKIE_SLOT_NONE, next_secure: COOKIE_SLOT_NONE };
}

#[cfg(feature = "alloc")]
struct SecureConflictQuery<'a> {
    request_host: &'a [u8],
    host_is_ip: bool,
    cookie_domain: &'a [u8],
    host_only: bool,
    name: &'a [u8],
    cookie_path: &'a [u8],
    now_secs: i64,
    partition_id: u16,
}

#[cfg(feature = "alloc")]
struct MatchQuery<'a> {
    request_host: &'a [u8],
    request_path: &'a [u8],
    is_secure: bool,
    is_http_api: bool,
    now_secs: i64,
    ctx: Option<CookieRequestContext<'a>>,
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn grow_domain_table(table: &mut KeyTable<false>, chains: &mut Vec<DomainChain>, secure_head: &mut u32) {
    let mut next_chains = vec![DomainChain::EMPTY; (table.keys.len() * 2).max(16)];
    let mut new_sec_head = COOKIE_SLOT_NONE;
    table.rehash_keys(|old_i, new_i| {
        let mut c = chains[old_i];
        c.prev_secure = COOKIE_SLOT_NONE;
        c.next_secure = COOKIE_SLOT_NONE;
        if c.secure_count > 0 {
            c.next_secure = new_sec_head;
            if new_sec_head != COOKIE_SLOT_NONE {
                next_chains[new_sec_head as usize].prev_secure = new_i as u32;
            }
            new_sec_head = new_i as u32;
        }
        next_chains[new_i] = c;
    });
    *chains = next_chains;
    *secure_head = new_sec_head;
}

/// Stateful, alloc-backed RFC 6265 HTTP client cookie store indexed by domain via a keyed open-addressed table.
///
/// Stores cookie bytes in a single flat arena with compact [`Span`] slots and intrusive per-domain chains,
/// providing O(1) per-label domain suffix lookups, RFC 6265 §5.3 storage/replacement/eviction, RFC 6265 §5.4
/// longest-path + creation-order `Cookie` header serialization into any [`ByteSink`], and strict DoS bounds
/// via [`CookieJarLimits`].
///
/// # `no_std` Seeding
///
/// Under `std`, hashing is automatically seeded from `std::collections::hash_map::RandomState`.
/// On `no_std` targets without ASLR handling untrusted input, pass a CSPRNG seed via [`CookieJar::with_seed`]
/// or [`CookieJar::with_seed_and_limits`].
///
/// ```
/// use marbhttp_header_secure::cookie::CookieJar;
/// use marbhttp_header_secure::SliceSink;
///
/// let mut jar = CookieJar::with_seed(1);
/// assert_eq!(jar.store_raw(b"sid=abc; Path=/; Secure", b"api.example.com", b"/", true, 1_700_000_000), Ok(true));
/// let mut buf = [0u8; 64];
/// let mut sink = SliceSink::new(&mut buf);
/// let n = jar.write_cookie_header(b"api.example.com", b"/v1", true, 1_700_000_000, &mut sink).unwrap();
/// assert_eq!(&sink.as_slice()[..n], b"sid=abc");
/// ```
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct CookieJar {
    buf: Vec<u8>,
    slots: Vec<CookieSlot>,
    free_head: u32,
    order_head: u32,
    order_tail: u32,
    secure_count: u32,
    secure_bucket_head: u32,
    domain_table: KeyTable<false>,
    domain_chains: Vec<DomainChain>,
    len: u32,
    live_bytes: u32,
    dead_bytes: u32,
    min_expires_at: i64,
    next_seq: u64,
    limits: CookieJarLimits,
    aux: Option<Box<JarAux>>,
}

#[cfg(feature = "alloc")]
const _: () = assert!(core::mem::size_of::<CookieJar>() <= 192);

#[cfg(feature = "alloc")]
impl Default for CookieJar {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
type PublicSuffixFn<'a> = &'a mut dyn FnMut(&[u8]) -> bool;

#[cfg(feature = "alloc")]
impl CookieJar {
    #[inline]
    const fn from_table(domain_table: KeyTable<false>, limits: CookieJarLimits) -> Self {
        Self {
            buf: Vec::new(),
            slots: Vec::new(),
            free_head: COOKIE_SLOT_NONE,
            order_head: COOKIE_SLOT_NONE,
            order_tail: COOKIE_SLOT_NONE,
            secure_count: 0,
            secure_bucket_head: COOKIE_SLOT_NONE,
            domain_table,
            domain_chains: Vec::new(),
            len: 0,
            live_bytes: 0,
            dead_bytes: 0,
            min_expires_at: i64::MAX,
            next_seq: 1,
            limits,
            aux: None,
        }
    }

    /// Creates an empty [`CookieJar`] with [`CookieJarLimits::DEFAULT`] and a randomized per-instance hash seed.
    #[inline]
    pub const fn new() -> Self {
        Self::with_limits(CookieJarLimits::DEFAULT)
    }

    /// Creates an empty [`CookieJar`] with explicit [`CookieJarLimits`] and a randomized per-instance hash seed.
    #[inline]
    pub const fn with_limits(limits: CookieJarLimits) -> Self {
        Self::from_table(KeyTable::new(), limits)
    }

    /// Creates an empty [`CookieJar`] with an explicit deterministic hash `seed` and [`CookieJarLimits::DEFAULT`].
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self::with_seed_and_limits(seed, CookieJarLimits::DEFAULT)
    }

    /// Creates an empty [`CookieJar`] with an explicit deterministic hash `seed` and [`CookieJarLimits`].
    #[inline]
    pub const fn with_seed_and_limits(seed: u64, limits: CookieJarLimits) -> Self {
        Self::from_table(KeyTable::with_seed(seed), limits)
    }

    /// Returns the configured [`CookieJarLimits`].
    #[inline(always)]
    pub const fn limits(&self) -> CookieJarLimits {
        self.limits
    }

    /// Returns the number of currently stored cookies.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if no cookies are stored.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the total live byte size (`name + value + domain + path`) of stored cookies.
    #[inline(always)]
    pub const fn live_bytes(&self) -> usize {
        self.live_bytes as usize
    }

    /// Returns the number of distinct domain keys currently indexed.
    #[inline(always)]
    pub const fn domain_count(&self) -> usize {
        self.domain_table.len
    }

    #[inline]
    fn find_domain_bucket(&self, domain: &[u8]) -> Option<usize> {
        if self.domain_table.len == 0 {
            return None;
        }
        let h = hash_domain_ci(domain, self.domain_table.seed);
        self.domain_table.find_by(h, |bucket| {
            let head = self.domain_chains[bucket].head;
            head != COOKIE_SLOT_NONE && crate::eq_ascii_ci_fast(self.slots[head as usize].domain.as_slice(&self.buf), domain)
        })
    }

    #[inline]
    fn get_or_insert_domain_bucket(&mut self, domain: &[u8]) -> usize {
        let seed = self.domain_table.ensure_seed();
        let h = hash_domain_ci(domain, seed);
        let (bucket, existed) = match self.domain_table.probe_insert_by(h, |b| {
            let head = self.domain_chains[b].head;
            head != COOKIE_SLOT_NONE && crate::eq_ascii_ci_fast(self.slots[head as usize].domain.as_slice(&self.buf), domain)
        }) {
            Some(found) => found,
            None => {
                grow_domain_table(&mut self.domain_table, &mut self.domain_chains, &mut self.secure_bucket_head);
                (find_empty_slot::<false>(&self.domain_table.keys, self.domain_table.seed, h), false)
            }
        };
        if !existed {
            self.domain_table.keys[bucket] = h;
            self.domain_table.len += 1;
            self.domain_chains[bucket] = DomainChain::EMPTY;
        }
        bucket
    }

    #[inline]
    fn unlink_order(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev_order;
        let next = self.slots[idx as usize].next_order;
        if prev == COOKIE_SLOT_NONE {
            self.order_head = next;
        } else {
            self.slots[prev as usize].next_order = next;
        }
        if next == COOKIE_SLOT_NONE {
            self.order_tail = prev;
        } else {
            self.slots[next as usize].prev_order = prev;
        }
        self.slots[idx as usize].prev_order = COOKIE_SLOT_NONE;
        self.slots[idx as usize].next_order = COOKIE_SLOT_NONE;
    }

    #[inline]
    fn free_slot(&mut self, idx: u32) {
        self.unlink_order(idx);
        let slot = &mut self.slots[idx as usize];
        let bytes = slot.byte_len();
        let pid = slot.partition_id;
        slot.flags = 0;
        slot.partition_id = PARTITION_NONE;
        slot.prev_in_domain = COOKIE_SLOT_NONE;
        slot.next_in_domain = self.free_head;
        self.free_head = idx;
        if pid != PARTITION_NONE
            && let Some(aux) = self.aux.as_deref_mut()
        {
            aux.partitions.dec_ref(pid);
        }
        self.len = self.len.saturating_sub(1);
        self.live_bytes = self.live_bytes.saturating_sub(bytes as u32);
        self.dead_bytes = self.dead_bytes.saturating_add(bytes as u32);
    }

    #[cold]
    #[inline(never)]
    fn activate_secure_index(&mut self) {
        let seed = self.domain_table.ensure_seed();
        let aux = self.aux.get_or_insert_with(|| Box::new(JarAux::default()));
        if aux.secure_index.active {
            return;
        }
        if aux.secure_index.table.seed == 0 {
            aux.secure_index.table.seed = seed;
        }
        aux.secure_index.active = true;
        let mut cur_bucket = self.secure_bucket_head;
        while cur_bucket != COOKIE_SLOT_NONE {
            let chain = self.domain_chains[cur_bucket as usize];
            let mut cur = chain.head;
            while cur != COOKIE_SLOT_NONE {
                let slot = self.slots[cur as usize];
                if slot.has_flag(CF_SECURE) {
                    aux.secure_index.add_cookie(slot.partition_id, slot.domain.as_slice(&self.buf), slot.name.as_slice(&self.buf));
                }
                cur = slot.next_in_domain;
            }
            cur_bucket = chain.next_secure;
        }
    }

    #[cold]
    #[inline(never)]
    fn activate_key_index(&mut self) {
        let seed = self.domain_table.ensure_seed();
        let aux = self.aux.get_or_insert_with(|| Box::new(JarAux::default()));
        if aux.key_index.active {
            return;
        }
        if aux.key_index.table.seed == 0 {
            aux.key_index.table.seed = seed;
        }
        let ki_seed = aux.key_index.table.seed;
        aux.key_index.active = true;
        let mut cur = self.order_head;
        while cur != COOKIE_SLOT_NONE {
            let slot = self.slots[cur as usize];
            let h = hash_cookie_key(slot.partition_id, slot.domain.as_slice(&self.buf), slot.name.as_slice(&self.buf), slot.path.as_slice(&self.buf), ki_seed);
            aux.key_index.insert_slot(h, cur);
            cur = slot.next_order;
        }
    }

    #[inline]
    fn remove_from_key_index(&mut self, cur: u32) {
        if let Some(aux) = self.aux.as_deref_mut()
            && aux.key_index.active
        {
            let slot = self.slots[cur as usize];
            let h = hash_cookie_key(slot.partition_id, slot.domain.as_slice(&self.buf), slot.name.as_slice(&self.buf), slot.path.as_slice(&self.buf), aux.key_index.table.seed);
            aux.key_index.remove_slot(h, cur);
        }
    }

    #[inline]
    fn find_cookie_slot(&self, bucket: usize, domain: &[u8], name: &[u8], path: &[u8], partition_id: u16) -> Option<u32> {
        if let Some(aux) = self.aux.as_deref()
            && aux.key_index.active
        {
            let ki = &aux.key_index;
            let h = hash_cookie_key(partition_id, domain, name, path, ki.table.seed);
            let b = ki.table.find_by(h, |bi| {
                let idx = ki.slots[bi];
                if idx == COOKIE_SLOT_NONE {
                    return false;
                }
                let slot = self.slots[idx as usize];
                slot.partition_id == partition_id && slot.name.as_slice(&self.buf) == name && slot.path.as_slice(&self.buf) == path && crate::eq_ascii_ci_fast(slot.domain.as_slice(&self.buf), domain)
            })?;
            return Some(ki.slots[b]);
        }
        let mut cur = self.domain_chains[bucket].head;
        while cur != COOKIE_SLOT_NONE {
            let slot = self.slots[cur as usize];
            if slot.partition_id == partition_id && slot.name.as_slice(&self.buf) == name && slot.path.as_slice(&self.buf) == path {
                return Some(cur);
            }
            cur = slot.next_in_domain;
        }
        None
    }

    #[inline(always)]
    fn inc_bucket_secure(&mut self, bucket: usize) {
        let was_zero = self.domain_chains[bucket].secure_count == 0;
        self.domain_chains[bucket].secure_count += 1;
        self.secure_count += 1;
        if was_zero {
            let old_head = self.secure_bucket_head;
            self.domain_chains[bucket].prev_secure = COOKIE_SLOT_NONE;
            self.domain_chains[bucket].next_secure = old_head;
            if old_head != COOKIE_SLOT_NONE {
                self.domain_chains[old_head as usize].prev_secure = bucket as u32;
            }
            self.secure_bucket_head = bucket as u32;
        }
    }

    #[inline(always)]
    fn dec_bucket_secure(&mut self, bucket: usize) {
        let next_cnt = self.domain_chains[bucket].secure_count.saturating_sub(1);
        self.domain_chains[bucket].secure_count = next_cnt;
        self.secure_count = self.secure_count.saturating_sub(1);
        if next_cnt == 0 {
            let prev = self.domain_chains[bucket].prev_secure;
            let next = self.domain_chains[bucket].next_secure;
            if prev == COOKIE_SLOT_NONE {
                if self.secure_bucket_head == bucket as u32 {
                    self.secure_bucket_head = next;
                }
            } else {
                self.domain_chains[prev as usize].next_secure = next;
            }
            if next != COOKIE_SLOT_NONE {
                self.domain_chains[next as usize].prev_secure = prev;
            }
            self.domain_chains[bucket].prev_secure = COOKIE_SLOT_NONE;
            self.domain_chains[bucket].next_secure = COOKIE_SLOT_NONE;
        }
    }

    #[inline(always)]
    fn delete_empty_domain_bucket(&mut self, bucket: usize) {
        if self.domain_chains[bucket].count == 0 {
            let chains = &mut self.domain_chains;
            let sec_head = &mut self.secure_bucket_head;
            self.domain_table.delete_at(bucket, |dst, src| {
                let c = chains[src];
                chains[dst] = c;
                if c.secure_count > 0 {
                    if c.prev_secure == COOKIE_SLOT_NONE {
                        *sec_head = dst as u32;
                    } else {
                        chains[c.prev_secure as usize].next_secure = dst as u32;
                    }
                    if c.next_secure != COOKIE_SLOT_NONE {
                        chains[c.next_secure as usize].prev_secure = dst as u32;
                    }
                }
            });
        }
    }

    #[inline(always)]
    fn unlink_slot_direct(&mut self, bucket: usize, cur: u32) {
        let prev = self.slots[cur as usize].prev_in_domain;
        let next = self.slots[cur as usize].next_in_domain;
        if prev == COOKIE_SLOT_NONE {
            self.domain_chains[bucket].head = next;
        } else {
            self.slots[prev as usize].next_in_domain = next;
        }
        if next == COOKIE_SLOT_NONE {
            self.domain_chains[bucket].tail = prev;
        } else {
            self.slots[next as usize].prev_in_domain = prev;
        }
        self.slots[cur as usize].prev_in_domain = COOKIE_SLOT_NONE;
        self.domain_chains[bucket].count = self.domain_chains[bucket].count.saturating_sub(1);
        if self.slots[cur as usize].has_flag(CF_SECURE) {
            if let Some(aux) = self.aux.as_deref_mut()
                && aux.secure_index.active
            {
                let slot = self.slots[cur as usize];
                aux.secure_index.remove_cookie(slot.partition_id, slot.domain.as_slice(&self.buf), slot.name.as_slice(&self.buf));
            }
            self.dec_bucket_secure(bucket);
        }
        self.remove_from_key_index(cur);
        self.free_slot(cur);
    }

    fn retain_in_bucket(&mut self, bucket: usize, mut keep: impl FnMut(u32, CookieSlot) -> bool) -> usize {
        let mut removed = 0usize;
        let mut cur = self.domain_chains[bucket].head;
        while cur != COOKIE_SLOT_NONE {
            let slot = self.slots[cur as usize];
            let next = slot.next_in_domain;
            if !keep(cur, slot) {
                self.unlink_slot_direct(bucket, cur);
                removed += 1;
            }
            cur = next;
        }
        self.delete_empty_domain_bucket(bucket);
        removed
    }

    fn retain_all(&mut self, mut keep: impl FnMut(u32, CookieSlot) -> bool) -> usize {
        if self.len == 0 {
            return 0;
        }
        let mut removed = 0usize;
        let mut bucket = 0usize;
        while bucket < self.domain_table.keys.len() {
            if self.domain_table.keys[bucket] != INTMAP_EMPTY {
                let before_len = self.domain_table.len;
                removed += self.retain_in_bucket(bucket, &mut keep);
                // If backward-shift deletion removed this bucket, re-check the same index.
                if self.domain_table.len < before_len {
                    continue;
                }
            }
            bucket += 1;
        }
        if removed > 0 {
            self.maybe_compact();
        }
        removed
    }

    fn remove_matching(&mut self, domain: &[u8], name: &[u8], path: &[u8], partition_id: u16) -> bool {
        let Some(bucket) = self.find_domain_bucket(domain) else {
            return false;
        };
        let Some(cur) = self.find_cookie_slot(bucket, domain, name, path, partition_id) else {
            return false;
        };
        self.unlink_slot_direct(bucket, cur);
        self.delete_empty_domain_bucket(bucket);
        self.maybe_compact();
        true
    }

    #[inline]
    fn purge_expired_in_bucket(&mut self, bucket: usize, now_secs: i64, exclude_slot: Option<u32>) -> usize {
        if now_secs < self.min_expires_at {
            return 0;
        }
        self.retain_in_bucket(bucket, |cur, slot| Some(cur) == exclude_slot || !slot.is_expired_at(now_secs))
    }

    #[inline]
    fn bucket_has_conflicting_secure(&self, bucket: usize, allow_host_only: bool, q: &SecureConflictQuery<'_>) -> bool {
        if self.domain_chains[bucket].secure_count == 0 {
            return false;
        }
        let mut cur = self.domain_chains[bucket].head;
        while cur != COOKIE_SLOT_NONE {
            let slot = self.slots[cur as usize];
            if slot.partition_id == q.partition_id && slot.has_flag(CF_SECURE) && !slot.is_expired_at(q.now_secs) && (allow_host_only || !slot.has_flag(CF_HOST_ONLY)) && slot.name.as_slice(&self.buf) == q.name {
                let existing_path = slot.path.as_slice(&self.buf);
                if path_matches(q.cookie_path, existing_path) || path_matches(existing_path, q.cookie_path) {
                    return true;
                }
            }
            cur = slot.next_in_domain;
        }
        false
    }

    #[inline(always)]
    fn visit_domain_suffix_buckets(&self, host: &[u8], host_is_ip: bool, mut f: impl FnMut(usize, bool, usize) -> bool) -> bool {
        let mut suffix_start = 0usize;
        loop {
            if let Some(bucket) = self.find_domain_bucket(&host[suffix_start..])
                && f(bucket, suffix_start == 0, host.len() - suffix_start)
            {
                return true;
            }
            if host_is_ip {
                return false;
            }
            let Some(dot) = _swar::find_byte_from_swar(host, suffix_start, b'.') else {
                return false;
            };
            suffix_start = dot + 1;
            if suffix_start >= host.len() {
                return false;
            }
        }
    }

    fn has_conflicting_secure_cookie(&self, q: &SecureConflictQuery<'_>) -> bool {
        if self.len == 0 || self.secure_count == 0 {
            return false;
        }
        if self.visit_domain_suffix_buckets(q.request_host, q.host_is_ip, |bucket, exact, suffix_len| {
            let allow_host_only = exact || (!q.host_only && suffix_len >= q.cookie_domain.len());
            self.bucket_has_conflicting_secure(bucket, allow_host_only, q)
        }) {
            return true;
        }
        // If an insecure origin sets a Domain cookie (e.g. Domain=example.com from example.com or sub.example.com),
        // it would also be sent to example.com and all subdomains and could overwrite/shadow any Secure cookie there.
        if !q.host_only {
            if let Some(aux) = self.aux.as_deref()
                && aux.secure_index.active
                && !aux.secure_index.may_contain(q.partition_id, q.cookie_domain, q.name)
            {
                return false;
            }
            let mut cur_bucket = self.secure_bucket_head;
            while cur_bucket != COOKIE_SLOT_NONE {
                let bucket = cur_bucket as usize;
                let chain = self.domain_chains[bucket];
                cur_bucket = chain.next_secure;
                let head = chain.head;
                if head == COOKIE_SLOT_NONE {
                    continue;
                }
                let bucket_dom = self.slots[head as usize].domain.as_slice(&self.buf);
                if bucket_dom.len() >= q.cookie_domain.len() && domain_matches_non_ip(bucket_dom, q.cookie_domain) && self.bucket_has_conflicting_secure(bucket, true, q) {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    fn evict_oldest_in_bucket(&mut self, bucket: usize) -> bool {
        let oldest = self.domain_chains[bucket].tail;
        if oldest == COOKIE_SLOT_NONE {
            return false;
        }
        self.unlink_slot_direct(bucket, oldest);
        self.delete_empty_domain_bucket(bucket);
        true
    }

    fn evict_oldest_global(&mut self, exclude_slot: Option<u32>) -> bool {
        let mut oldest = self.order_head;
        if oldest != COOKIE_SLOT_NONE && Some(oldest) == exclude_slot {
            oldest = self.slots[oldest as usize].next_order;
        }
        if oldest == COOKIE_SLOT_NONE {
            return false;
        }
        let Some(bucket) = self.find_domain_bucket(self.slots[oldest as usize].domain.as_slice(&self.buf)) else {
            return false;
        };
        self.unlink_slot_direct(bucket, oldest);
        self.delete_empty_domain_bucket(bucket);
        true
    }

    #[inline]
    fn reset_storage(&mut self) {
        self.buf.clear();
        self.slots.clear();
        self.free_head = COOKIE_SLOT_NONE;
        self.order_head = COOKIE_SLOT_NONE;
        self.order_tail = COOKIE_SLOT_NONE;
        self.live_bytes = 0;
        self.dead_bytes = 0;
        self.min_expires_at = i64::MAX;
        if let Some(aux) = self.aux.as_deref_mut() {
            aux.partitions.clear();
            aux.key_index.clear();
            aux.secure_index.clear();
        }
    }

    #[cold]
    #[inline(never)]
    fn compact_arena(&mut self) {
        if self.len == 0 {
            self.reset_storage();
            return;
        }
        let mut new_buf = Vec::with_capacity(self.live_bytes as usize);
        for slot in &mut self.slots {
            if !slot.has_flag(CF_ALIVE) {
                continue;
            }
            let copy_span = |sp: Span, old: &[u8], dst: &mut Vec<u8>| -> Span {
                let off = dst.len() as u32;
                dst.extend_from_slice(sp.as_slice(old));
                Span { off, len: sp.len }
            };
            slot.name = copy_span(slot.name, &self.buf, &mut new_buf);
            slot.value = copy_span(slot.value, &self.buf, &mut new_buf);
            slot.domain = copy_span(slot.domain, &self.buf, &mut new_buf);
            slot.path = copy_span(slot.path, &self.buf, &mut new_buf);
        }
        self.buf = new_buf;
        self.dead_bytes = 0;
    }

    #[inline(always)]
    const fn compaction_slack_cap(&self) -> usize {
        let half = self.limits.max_bytes >> 1;
        let slack = if half > 4096 { half } else { 4096 };
        self.limits.max_bytes.saturating_add(slack)
    }

    #[inline]
    fn maybe_compact(&mut self) {
        if self.len == 0 {
            if !self.buf.is_empty() || !self.slots.is_empty() {
                self.reset_storage();
            }
            return;
        }
        let dead = self.dead_bytes as usize;
        if dead > 0 && ((dead >= 1024 && dead * 2 >= self.buf.len()) || self.buf.len() > self.compaction_slack_cap()) {
            self.compact_arena();
        }
    }

    #[inline]
    fn append_bytes(&mut self, bytes: &[u8]) -> Result<Span, CookieError> {
        let off = u32::try_from(self.buf.len()).map_err(|_| CookieError::Overflow)?;
        let len = u32::try_from(bytes.len()).map_err(|_| CookieError::Overflow)?;
        self.buf.extend_from_slice(bytes);
        Ok(Span { off, len })
    }

    #[inline]
    fn find_partition_id(&self, key: &[u8]) -> Option<u16> {
        self.aux.as_deref().and_then(|a| a.partitions.find(key))
    }

    fn intern_partition_id(&mut self, key: &[u8]) -> Result<u16, CookieError> {
        let aux = self.aux.get_or_insert_with(|| Box::new(JarAux::default()));
        aux.partitions.intern_and_inc(key)
    }

    #[inline(never)]
    fn store_set_cookie_inner(
        &mut self, set_cookie: &SetCookie<'_>, target: (&[u8], &[u8], bool), now_secs: i64, ctx: Option<CookieRequestContext<'_>>, is_public_suffix: Option<PublicSuffixFn<'_>>,
    ) -> Result<bool, CookieError> {
        let (request_host, request_path, is_secure) = target;
        ensure!(!set_cookie.name.is_empty(), CookieError::EmptyName);
        ensure!(tchar_name_valid(set_cookie.name), CookieError::InvalidName);
        ensure!(is_valid_cookie_value(set_cookie.value), CookieError::InvalidValue);
        set_cookie.validate_security()?;
        if has_secure_or_host_prefix(set_cookie.name) {
            ensure!(is_secure, CookieError::InsecurePrefix);
        }
        // RFC 6265bis §5.7 step 12: reject creating a Secure cookie from a non-secure origin.
        if set_cookie.secure && !is_secure {
            return Ok(false);
        }
        // W3C PrivacyCG CHIPS: when using context-aware storage, a Partitioned cookie requires a
        // valid caller-supplied top-level site partition key.
        let partition_key_bytes = if set_cookie.partitioned {
            if let Some(c) = ctx {
                let Some(pk) = c.partition_key.filter(|k| is_valid_partition_key(k)) else {
                    return Ok(false);
                };
                Some(pk)
            } else {
                None
            }
        } else {
            None
        };
        if !is_valid_host_bytes(request_host) {
            return Ok(false);
        }

        let mut host_is_ip = None;
        let (cookie_domain, host_only) = match set_cookie.domain {
            Some(raw_dom) => {
                let stripped = raw_dom.strip_prefix(b".").unwrap_or(raw_dom);
                if !is_valid_host_bytes(stripped) || stripped.starts_with(b".") || stripped.ends_with(b".") {
                    return Ok(false);
                }
                let req_ip = is_ip_literal(request_host);
                host_is_ip = Some(req_ip);
                if req_ip || is_ip_literal(stripped) || !domain_matches_non_ip(request_host, stripped) {
                    return Ok(false);
                }
                let norm_dom = LowerHostBuf::from_ascii_lower(stripped);
                if is_public_suffix.is_some_and(|f| f(norm_dom.as_slice())) {
                    if crate::eq_ascii_ci_fast(norm_dom.as_slice(), request_host) {
                        (norm_dom, true)
                    } else {
                        return Ok(false);
                    }
                } else {
                    (norm_dom, false)
                }
            }
            None => (LowerHostBuf::from_ascii_lower(request_host), true),
        };

        let cookie_path = match set_cookie.path {
            Some(p) if p.starts_with(b"/") => p,
            _ => default_path(request_path),
        };

        let existing_pid = match partition_key_bytes {
            Some(pk) => self.find_partition_id(pk),
            None => Some(PARTITION_NONE),
        };

        // RFC 6265bis §5.7 step 20: non-secure origins MUST NOT overwrite, downgrade, shadow,
        // or delete (via Max-Age<=0 / past Expires) an existing live Secure cookie.
        if !is_secure && let Some(pid) = existing_pid {
            if !host_only && self.secure_count >= SECURE_INDEX_THRESHOLD && !self.aux.as_deref().is_some_and(|a| a.secure_index.active) {
                self.activate_secure_index();
            }
            let req_ip = host_is_ip.unwrap_or_else(|| is_ip_literal(request_host));
            if self.has_conflicting_secure_cookie(&SecureConflictQuery {
                request_host,
                host_is_ip: req_ip,
                cookie_domain: cookie_domain.as_slice(),
                host_only,
                name: set_cookie.name,
                cookie_path,
                now_secs,
                partition_id: pid,
            }) {
                return Ok(false);
            }
        }

        let (persistent, has_expires, expires_at) = if let Some(max_age) = set_cookie.max_age {
            if max_age <= 0 {
                if let Some(pid) = existing_pid {
                    self.remove_matching(cookie_domain.as_slice(), set_cookie.name, cookie_path, pid);
                }
                return Ok(false);
            }
            (true, true, now_secs.saturating_add(max_age))
        } else if let Some(raw_exp) = set_cookie.expires {
            match HttpDate::parse(raw_exp) {
                Ok(dt) => {
                    let exp = dt.to_unix_secs();
                    if exp <= now_secs {
                        if let Some(pid) = existing_pid {
                            self.remove_matching(cookie_domain.as_slice(), set_cookie.name, cookie_path, pid);
                        }
                        return Ok(false);
                    }
                    (true, true, exp)
                }
                Err(_) => (false, false, 0),
            }
        } else {
            (false, false, 0)
        };

        let cookie_bytes = set_cookie.name.len().saturating_add(set_cookie.value.len()).saturating_add(cookie_domain.as_slice().len()).saturating_add(cookie_path.len());
        if self.limits.max_cookies == 0 || self.limits.max_per_domain == 0 || cookie_bytes > self.limits.max_bytes {
            return Ok(false);
        }

        let flags = CF_ALIVE
            | if host_only { CF_HOST_ONLY } else { 0 }
            | if set_cookie.secure { CF_SECURE } else { 0 }
            | if set_cookie.http_only { CF_HTTP_ONLY } else { 0 }
            | if persistent { CF_PERSISTENT } else { 0 }
            | if set_cookie.partitioned { CF_PARTITIONED } else { 0 }
            | if has_expires { CF_HAS_EXPIRES } else { 0 };
        let same_site = encode_same_site_tag(set_cookie.same_site);

        // Check for existing (partition_key, domain, name, path) replacement preserving creation_seq.
        if let Some(bucket) = self.find_domain_bucket(cookie_domain.as_slice()) {
            if let Some(pid) = existing_pid
                && let Some(cur) = self.find_cookie_slot(bucket, cookie_domain.as_slice(), set_cookie.name, cookie_path, pid)
            {
                let slot = self.slots[cur as usize];
                let old_val_len = slot.value.len as usize;
                let new_val_len = set_cookie.value.len();
                let mut bucket_may_have_shifted = false;
                if new_val_len > old_val_len {
                    let growth = new_val_len - old_val_len;
                    if (self.live_bytes as usize).saturating_add(growth) > self.limits.max_bytes {
                        bucket_may_have_shifted = true;
                        self.purge_expired_except(now_secs, Some(cur));
                        while (self.live_bytes as usize).saturating_add(growth) > self.limits.max_bytes {
                            if !self.evict_oldest_global(Some(cur)) {
                                return Ok(false);
                            }
                        }
                    }
                }
                if new_val_len <= old_val_len {
                    let start = self.slots[cur as usize].value.off as usize;
                    self.buf[start..start + new_val_len].copy_from_slice(set_cookie.value);
                    self.slots[cur as usize].value.len = new_val_len as u32;
                    self.dead_bytes = self.dead_bytes.saturating_add((old_val_len - new_val_len) as u32);
                } else {
                    if self.dead_bytes > 0 && self.buf.len().saturating_add(new_val_len) > self.compaction_slack_cap() {
                        self.compact_arena();
                    }
                    let new_span = self.append_bytes(set_cookie.value)?;
                    self.slots[cur as usize].value = new_span;
                    self.dead_bytes = self.dead_bytes.saturating_add(old_val_len as u32);
                }
                let was_secure = self.slots[cur as usize].has_flag(CF_SECURE);
                let now_secure = (flags & CF_SECURE) != 0;
                if was_secure != now_secure {
                    if let Some(aux) = self.aux.as_deref_mut()
                        && aux.secure_index.active
                    {
                        if now_secure {
                            aux.secure_index.add_cookie(pid, cookie_domain.as_slice(), set_cookie.name);
                        } else {
                            aux.secure_index.remove_cookie(pid, cookie_domain.as_slice(), set_cookie.name);
                        }
                    }
                    let live_bucket = if bucket_may_have_shifted { self.find_domain_bucket(cookie_domain.as_slice()) } else { Some(bucket) };
                    if let Some(b) = live_bucket {
                        if now_secure {
                            self.inc_bucket_secure(b);
                        } else {
                            self.dec_bucket_secure(b);
                        }
                    }
                }
                self.live_bytes = (self.live_bytes as usize - old_val_len + new_val_len) as u32;
                self.slots[cur as usize].expires_at = expires_at;
                self.slots[cur as usize].flags = flags;
                self.slots[cur as usize].same_site = same_site;
                if has_expires && expires_at < self.min_expires_at {
                    self.min_expires_at = expires_at;
                }
                self.maybe_compact();
                return Ok(true);
            }

            // Enforce per-domain limit before inserting a new cookie for this domain.
            if self.domain_chains[bucket].count as usize >= self.limits.max_per_domain {
                self.purge_expired_in_bucket(bucket, now_secs, None);
                if let Some(mut b) = self.find_domain_bucket(cookie_domain.as_slice()) {
                    while self.domain_chains[b].count as usize >= self.limits.max_per_domain {
                        let will_delete_bucket = self.domain_chains[b].count <= 1;
                        if !self.evict_oldest_in_bucket(b) || will_delete_bucket {
                            break;
                        }
                        if self.domain_table.keys[b] == INTMAP_EMPTY {
                            let Some(nb) = self.find_domain_bucket(cookie_domain.as_slice()) else {
                                break;
                            };
                            b = nb;
                        }
                    }
                }
            }
        }

        // Enforce global count and byte limits.
        if (self.len as usize) >= self.limits.max_cookies || (self.live_bytes as usize).saturating_add(cookie_bytes) > self.limits.max_bytes {
            self.purge_expired(now_secs);
            while (self.len as usize) >= self.limits.max_cookies || (self.live_bytes as usize).saturating_add(cookie_bytes) > self.limits.max_bytes {
                if !self.evict_oldest_global(None) {
                    return Ok(false);
                }
            }
        }

        if self.dead_bytes > 0 && self.buf.len().saturating_add(cookie_bytes) > self.compaction_slack_cap() {
            self.compact_arena();
        }

        // Pre-validate arena and slot bounds before interning a CHIPS partition key so a failed insert
        // can never leak a partition refcount.
        if self.buf.len().checked_add(cookie_bytes).is_none_or(|n| u32::try_from(n).is_err()) {
            if self.dead_bytes > 0 {
                self.compact_arena();
            }
            ensure!(self.buf.len().checked_add(cookie_bytes).is_some_and(|n| u32::try_from(n).is_ok()), CookieError::Overflow);
        }
        ensure!(self.free_head != COOKIE_SLOT_NONE || u32::try_from(self.slots.len()).is_ok(), CookieError::Overflow);

        let partition_id = match partition_key_bytes {
            Some(pk) => self.intern_partition_id(pk)?,
            None => PARTITION_NONE,
        };

        let name_span = self.append_bytes(set_cookie.name)?;
        let val_span = self.append_bytes(set_cookie.value)?;
        let dom_span = self.append_bytes(cookie_domain.as_slice())?;
        let path_span = self.append_bytes(cookie_path)?;

        let creation_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        let bucket = self.get_or_insert_domain_bucket(cookie_domain.as_slice());
        let old_head = self.domain_chains[bucket].head;
        let old_tail = self.order_tail;
        let new_slot = CookieSlot {
            name: name_span,
            value: val_span,
            domain: dom_span,
            path: path_span,
            expires_at,
            creation_seq,
            prev_in_domain: COOKIE_SLOT_NONE,
            next_in_domain: old_head,
            prev_order: old_tail,
            next_order: COOKIE_SLOT_NONE,
            flags,
            same_site,
            partition_id,
        };
        let slot_idx = if self.free_head != COOKIE_SLOT_NONE {
            let idx = self.free_head;
            self.free_head = self.slots[idx as usize].next_in_domain;
            self.slots[idx as usize] = new_slot;
            idx
        } else {
            let idx = u32::try_from(self.slots.len()).map_err(|_| CookieError::Overflow)?;
            self.slots.push(new_slot);
            idx
        };

        if old_head == COOKIE_SLOT_NONE {
            self.domain_chains[bucket].tail = slot_idx;
        } else {
            self.slots[old_head as usize].prev_in_domain = slot_idx;
        }
        if old_tail == COOKIE_SLOT_NONE {
            self.order_head = slot_idx;
        } else {
            self.slots[old_tail as usize].next_order = slot_idx;
        }
        self.order_tail = slot_idx;

        self.domain_chains[bucket].head = slot_idx;
        self.domain_chains[bucket].count += 1;
        if (flags & CF_SECURE) != 0 {
            self.inc_bucket_secure(bucket);
            if let Some(aux) = self.aux.as_deref_mut()
                && aux.secure_index.active
            {
                aux.secure_index.add_cookie(partition_id, cookie_domain.as_slice(), set_cookie.name);
            }
        }
        self.len += 1;
        self.live_bytes += cookie_bytes as u32;
        if has_expires && expires_at < self.min_expires_at {
            self.min_expires_at = expires_at;
        }
        if let Some(aux) = self.aux.as_deref_mut()
            && aux.key_index.active
        {
            let h = hash_cookie_key(partition_id, cookie_domain.as_slice(), set_cookie.name, cookie_path, aux.key_index.table.seed);
            aux.key_index.insert_slot(h, slot_idx);
        } else if self.len >= KEY_INDEX_THRESHOLD {
            self.activate_key_index();
        }
        Ok(true)
    }

    /// Ingests a parsed [`SetCookie`] per RFC 6265 §5.3 using explicit Unix seconds `now_secs` and a
    /// caller-supplied `is_public_suffix` predicate to block eTLD supercookies without embedding a static PSL table.
    ///
    /// Returns `Ok(true)` if the cookie was stored or updated, `Ok(false)` if it was ignored per RFC 6265
    /// (domain mismatch, IP-literal domain cookie, public-suffix rejection, immediate expiry/removal, or
    /// exceeding [`CookieJarLimits`]), or `Err(CookieError)` if syntax or RFC 6265bis security invariants failed.
    #[inline]
    pub fn store_set_cookie_with_psl(
        &mut self, set_cookie: &SetCookie<'_>, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, mut is_public_suffix: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, CookieError> {
        self.store_set_cookie_inner(set_cookie, (request_host, request_path, is_secure), now_secs, None, Some(&mut is_public_suffix))
    }

    /// Ingests a parsed [`SetCookie`] with RFC 6265bis and CHIPS [`CookieRequestContext`] semantics.
    ///
    /// `Partitioned` cookies are keyed by `(ctx.partition_key, domain, name, path)` and are ignored
    /// (`Ok(false)`) when `ctx.partition_key` is absent or invalid.
    #[inline]
    pub fn store_set_cookie_in_context(&mut self, set_cookie: &SetCookie<'_>, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, ctx: CookieRequestContext<'_>) -> Result<bool, CookieError> {
        self.store_set_cookie_inner(set_cookie, (request_host, request_path, is_secure), now_secs, Some(ctx), None)
    }

    /// Ingests a parsed [`SetCookie`] with RFC 6265bis and CHIPS [`CookieRequestContext`] semantics plus a
    /// caller-supplied `is_public_suffix` predicate.
    #[inline]
    pub fn store_set_cookie_in_context_with_psl(
        &mut self, set_cookie: &SetCookie<'_>, target: (&[u8], &[u8], bool), now_secs: i64, ctx: CookieRequestContext<'_>, mut is_public_suffix: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, CookieError> {
        self.store_set_cookie_inner(set_cookie, target, now_secs, Some(ctx), Some(&mut is_public_suffix))
    }

    /// Parses and ingests a raw `Set-Cookie` header value with RFC 6265bis and CHIPS [`CookieRequestContext`] semantics.
    #[inline]
    pub fn store_raw_in_context(&mut self, set_cookie_header: &[u8], request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, ctx: CookieRequestContext<'_>) -> Result<bool, CookieError> {
        let sc = SetCookie::parse(set_cookie_header)?;
        self.store_set_cookie_in_context(&sc, request_host, request_path, is_secure, now_secs, ctx)
    }

    /// Parses and ingests a raw `Set-Cookie` header value with [`CookieRequestContext`] and an `is_public_suffix` predicate.
    #[inline]
    pub fn store_raw_in_context_with_psl(
        &mut self, set_cookie_header: &[u8], target: (&[u8], &[u8], bool), now_secs: i64, ctx: CookieRequestContext<'_>, is_public_suffix: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, CookieError> {
        let sc = SetCookie::parse(set_cookie_header)?;
        self.store_set_cookie_in_context_with_psl(&sc, target, now_secs, ctx, is_public_suffix)
    }

    /// Ingests a parsed [`SetCookie`] per RFC 6265 §5.3 using explicit Unix seconds `now_secs`.
    #[inline]
    pub fn store_set_cookie(&mut self, set_cookie: &SetCookie<'_>, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64) -> Result<bool, CookieError> {
        self.store_set_cookie_inner(set_cookie, (request_host, request_path, is_secure), now_secs, None, None)
    }

    /// Ingests a parsed [`SetCookie`] per RFC 6265 §5.3 using an [`HttpDate`] timestamp.
    #[inline]
    pub fn store_set_cookie_at(&mut self, set_cookie: &SetCookie<'_>, request_host: &[u8], request_path: &[u8], is_secure: bool, now: HttpDate) -> Result<bool, CookieError> {
        self.store_set_cookie(set_cookie, request_host, request_path, is_secure, now.to_unix_secs())
    }

    /// Parses and ingests a raw `Set-Cookie` header value per RFC 6265 §5.3 with explicit Unix seconds `now_secs`
    /// and a caller-supplied `is_public_suffix` predicate.
    #[inline]
    pub fn store_raw_with_psl(&mut self, set_cookie_header: &[u8], request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, is_public_suffix: impl FnMut(&[u8]) -> bool) -> Result<bool, CookieError> {
        let sc = SetCookie::parse(set_cookie_header)?;
        self.store_set_cookie_with_psl(&sc, request_host, request_path, is_secure, now_secs, is_public_suffix)
    }

    /// Parses and ingests a raw `Set-Cookie` header value per RFC 6265 §5.3 using explicit Unix seconds `now_secs`.
    #[inline]
    pub fn store_raw(&mut self, set_cookie_header: &[u8], request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64) -> Result<bool, CookieError> {
        let sc = SetCookie::parse(set_cookie_header)?;
        self.store_set_cookie(&sc, request_host, request_path, is_secure, now_secs)
    }

    /// Parses and ingests a raw `Set-Cookie` header value per RFC 6265 §5.3 using an [`HttpDate`] timestamp.
    #[inline]
    pub fn store_raw_at(&mut self, set_cookie_header: &[u8], request_host: &[u8], request_path: &[u8], is_secure: bool, now: HttpDate) -> Result<bool, CookieError> {
        self.store_raw(set_cookie_header, request_host, request_path, is_secure, now.to_unix_secs())
    }

    fn collect_matching_slots(&self, q: &MatchQuery<'_>, out: &mut SlotStage) {
        if self.len == 0 || !is_valid_host_bytes(q.request_host) {
            return;
        }
        let req_path = if q.request_path.is_empty() { b"/".as_slice() } else { q.request_path };
        let target_pid = q.ctx.and_then(|c| c.partition_key).and_then(|pk| self.find_partition_id(pk));
        self.visit_domain_suffix_buckets(q.request_host, is_ip_literal(q.request_host), |bucket, exact, _| {
            let mut cur = self.domain_chains[bucket].head;
            while cur != COOKIE_SLOT_NONE {
                let slot = self.slots[cur as usize];
                let ctx_ok = match q.ctx {
                    Some(c) => {
                        let part_ok = if slot.has_flag(CF_PARTITIONED) { slot.partition_id != PARTITION_NONE && Some(slot.partition_id) == target_pid } else { true };
                        part_ok && slot.matches_same_site(c.same_site, c.top_level_safe_navigation)
                    }
                    None => slot.partition_id == PARTITION_NONE,
                };
                if ctx_ok
                    && (exact || !slot.has_flag(CF_HOST_ONLY))
                    && (!slot.has_flag(CF_SECURE) || q.is_secure)
                    && (!slot.has_flag(CF_HTTP_ONLY) || q.is_http_api)
                    && !slot.is_expired_at(q.now_secs)
                    && path_matches(req_path, slot.path.as_slice(&self.buf))
                {
                    out.push(cur);
                }
                cur = slot.next_in_domain;
            }
            false
        });
        let slice = out.as_mut_slice();
        if slice.len() <= 1 {
            return;
        }
        let precedes = |a: u32, b: u32| {
            let sa = self.slots[a as usize];
            let sb = self.slots[b as usize];
            sa.path.len > sb.path.len || (sa.path.len == sb.path.len && sa.creation_seq < sb.creation_seq)
        };
        if slice.len() <= 32 {
            for i in 1..slice.len() {
                let key = slice[i];
                let mut j = i;
                while j > 0 && precedes(key, slice[j - 1]) {
                    slice[j] = slice[j - 1];
                    j -= 1;
                }
                slice[j] = key;
            }
        } else {
            slice.sort_unstable_by(|&a, &b| {
                let sa = self.slots[a as usize];
                let sb = self.slots[b as usize];
                sb.path.len.cmp(&sa.path.len).then_with(|| sa.creation_seq.cmp(&sb.creation_seq))
            });
        }
    }

    fn collect_matching_refs(&self, q: &MatchQuery<'_>) -> Vec<StoredCookieRef<'_>> {
        if self.len == 0 || !is_valid_host_bytes(q.request_host) {
            return Vec::new();
        }
        let mut stage = SlotStage::new();
        self.collect_matching_slots(q, &mut stage);
        let idxs = stage.as_slice();
        if idxs.is_empty() {
            return Vec::new();
        }
        let partitions = self.aux.as_deref().map(|a| &a.partitions);
        let mut out = Vec::with_capacity(idxs.len());
        for &i in idxs {
            out.push(self.slots[i as usize].as_ref(&self.buf, partitions));
        }
        out
    }

    /// Returns all cookies matching `(request_host, request_path, is_secure, is_http_api)` at `now_secs`,
    /// sorted per RFC 6265 §5.4 (descending `path.len()`, then ascending `creation_seq`).
    pub fn matching_cookies(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, is_http_api: bool, now_secs: i64) -> Vec<StoredCookieRef<'_>> {
        self.collect_matching_refs(&MatchQuery { request_host, request_path, is_secure, is_http_api, now_secs, ctx: None })
    }

    /// Returns all cookies matching the request under RFC 6265bis `SameSite` and CHIPS partition [`CookieRequestContext`],
    /// sorted per RFC 6265 §5.4 (descending `path.len()`, then ascending `creation_seq`).
    pub fn matching_cookies_in_context(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, ctx: CookieRequestContext<'_>) -> Vec<StoredCookieRef<'_>> {
        self.collect_matching_refs(&MatchQuery { request_host, request_path, is_secure, is_http_api: ctx.is_http_api, now_secs, ctx: Some(ctx) })
    }

    /// Returns all cookies matching the request at [`HttpDate`] `now`, sorted per RFC 6265 §5.4.
    #[inline]
    pub fn matching_cookies_at(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, is_http_api: bool, now: HttpDate) -> Vec<StoredCookieRef<'_>> {
        self.matching_cookies(request_host, request_path, is_secure, is_http_api, now.to_unix_secs())
    }

    #[inline]
    fn write_cookie_header_inner<S: ByteSink + ?Sized>(&self, q: &MatchQuery<'_>, out: &mut S) -> Result<usize, SinkOverflow> {
        if self.len == 0 || !is_valid_host_bytes(q.request_host) {
            return Ok(0);
        }
        let mut stage = SlotStage::new();
        self.collect_matching_slots(q, &mut stage);
        let idxs = stage.as_slice();
        if idxs.is_empty() {
            return Ok(0);
        }
        if out.is_unbounded() {
            let est: usize = idxs.iter().map(|&i| self.slots[i as usize].name.len as usize + self.slots[i as usize].value.len as usize + 3).sum();
            out.reserve(est);
        }
        write_atomic(out, |s| {
            for (pos, &idx) in idxs.iter().enumerate() {
                let slot = self.slots[idx as usize];
                if pos > 0 {
                    s.try_extend_from_slice(b"; ")?;
                }
                s.try_extend_from_slice(slot.name.as_slice(&self.buf))?;
                s.try_push(b'=')?;
                s.try_extend_from_slice(slot.value.as_slice(&self.buf))?;
            }
            Ok(())
        })
    }

    /// Transactionally formats matching cookies into an RFC 6265 §5.4 `Cookie` header value in `out`
    /// (sorted by descending `path.len()` then ascending `creation_seq`). Includes `HttpOnly` cookies.
    ///
    /// Writes `0` bytes and returns `Ok(0)` when no cookies match.
    #[inline]
    pub fn write_cookie_header<S: ByteSink + ?Sized>(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_cookie_header_inner(&MatchQuery { request_host, request_path, is_secure, is_http_api: true, now_secs, ctx: None }, out)
    }

    /// Transactionally formats matching cookies into `out`, controlling `HttpOnly` visibility via `is_http_api`
    /// (`false` excludes `HttpOnly` cookies for non-HTTP APIs such as `document.cookie`).
    #[inline]
    pub fn write_cookie_header_for_api<S: ByteSink + ?Sized>(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, is_http_api: bool, now_secs: i64, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_cookie_header_inner(&MatchQuery { request_host, request_path, is_secure, is_http_api, now_secs, ctx: None }, out)
    }

    /// Transactionally formats matching cookies under RFC 6265bis `SameSite` and CHIPS partition [`CookieRequestContext`]
    /// into an RFC 6265 §5.4 `Cookie` header value in `out` without heap allocation on the hot path.
    #[inline]
    pub fn write_cookie_header_in_context<S: ByteSink + ?Sized>(
        &self, request_host: &[u8], request_path: &[u8], is_secure: bool, now_secs: i64, ctx: CookieRequestContext<'_>, out: &mut S,
    ) -> Result<usize, SinkOverflow> {
        self.write_cookie_header_inner(&MatchQuery { request_host, request_path, is_secure, is_http_api: ctx.is_http_api, now_secs, ctx: Some(ctx) }, out)
    }

    /// Transactionally formats matching cookies at [`HttpDate`] `now` into an RFC 6265 §5.4 `Cookie` header value in `out`.
    #[inline(always)]
    pub fn write_cookie_header_at<S: ByteSink + ?Sized>(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, now: HttpDate, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_cookie_header(request_host, request_path, is_secure, now.to_unix_secs(), out)
    }

    #[inline]
    fn purge_expired_except(&mut self, now_secs: i64, exclude_slot: Option<u32>) -> usize {
        if self.len == 0 || now_secs < self.min_expires_at {
            return 0;
        }
        let mut next_min = i64::MAX;
        let removed = self.retain_all(|cur, slot| {
            let keep = Some(cur) == exclude_slot || !slot.is_expired_at(now_secs);
            if keep && slot.has_flag(CF_HAS_EXPIRES) && slot.expires_at < next_min {
                next_min = slot.expires_at;
            }
            keep
        });
        self.min_expires_at = next_min;
        removed
    }

    /// Removes all cookies expired at `now_secs`, returning the number of cookies removed.
    #[inline]
    pub fn purge_expired(&mut self, now_secs: i64) -> usize {
        self.purge_expired_except(now_secs, None)
    }

    /// Removes all cookies expired at [`HttpDate`] `now`, returning the number of cookies removed.
    #[inline]
    pub fn purge_expired_at(&mut self, now: HttpDate) -> usize {
        self.purge_expired(now.to_unix_secs())
    }

    /// Removes all non-persistent (session) cookies, returning the number of cookies removed.
    #[inline]
    pub fn clear_session_cookies(&mut self) -> usize {
        self.retain_all(|_, slot| slot.has_flag(CF_PERSISTENT))
    }

    /// Removes all cookies from this jar while retaining backing table allocations.
    pub fn clear(&mut self) {
        self.reset_storage();
        if self.domain_table.len > 0 {
            self.domain_table.keys.fill(INTMAP_EMPTY);
            self.domain_table.len = 0;
            self.domain_chains.fill(DomainChain::EMPTY);
        }
        self.secure_count = 0;
        self.secure_bucket_head = COOKIE_SLOT_NONE;
        self.len = 0;
    }

    #[cfg(feature = "std")]
    #[inline]
    fn system_now_secs() -> i64 {
        system_time_to_unix_secs(std::time::SystemTime::now()).unwrap_or(0)
    }

    /// Convenience `std` wrapper around [`Self::store_set_cookie`] using `std::time::SystemTime::now()`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn store_set_cookie_now(&mut self, set_cookie: &SetCookie<'_>, request_host: &[u8], request_path: &[u8], is_secure: bool) -> Result<bool, CookieError> {
        self.store_set_cookie(set_cookie, request_host, request_path, is_secure, Self::system_now_secs())
    }

    /// Convenience `std` wrapper around [`Self::store_raw`] using `std::time::SystemTime::now()`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn store_raw_now(&mut self, set_cookie_header: &[u8], request_host: &[u8], request_path: &[u8], is_secure: bool) -> Result<bool, CookieError> {
        self.store_raw(set_cookie_header, request_host, request_path, is_secure, Self::system_now_secs())
    }

    /// Convenience `std` wrapper around [`Self::matching_cookies`] using `std::time::SystemTime::now()`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn matching_cookies_now(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, is_http_api: bool) -> Vec<StoredCookieRef<'_>> {
        self.matching_cookies(request_host, request_path, is_secure, is_http_api, Self::system_now_secs())
    }

    /// Convenience `std` wrapper around [`Self::write_cookie_header`] using `std::time::SystemTime::now()`.
    #[cfg(feature = "std")]
    #[inline(always)]
    pub fn write_cookie_header_now<S: ByteSink + ?Sized>(&self, request_host: &[u8], request_path: &[u8], is_secure: bool, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_cookie_header(request_host, request_path, is_secure, Self::system_now_secs(), out)
    }

    /// Convenience `std` wrapper around [`Self::purge_expired`] using `std::time::SystemTime::now()`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn purge_expired_now(&mut self) -> usize {
        self.purge_expired(Self::system_now_secs())
    }
}
