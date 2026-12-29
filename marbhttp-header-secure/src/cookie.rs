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
use alloc::vec::Vec;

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
impl From<SinkOverflow> for CookieError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}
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
#[inline(never)]
fn encode_cookies_dyn(pairs: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, CookieError> {
    ensure!(!pairs.is_empty(), CookieError::EmptyName);
    if out.is_unbounded() {
        out.reserve(pairs.iter().map(|(k, v)| k.len() + v.len() + 3).sum());
    }
    write_atomic(out, |s| {
        for (idx, &(name, value)) in pairs.iter().enumerate() {
            ensure!(!name.is_empty(), CookieError::EmptyName);
            ensure!(tchar_name_valid(name), CookieError::InvalidName);
            ensure!(is_valid_cookie_value(value), CookieError::InvalidValue);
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
#[doc = "Transactionally validates and encodes `(name, value)` pairs as an RFC 6265 §4.2.1 `Cookie` request header (`a=1; b=2`)."]
#[inline(always)]
pub fn encode_cookies<S: ByteSink + ?Sized>(pairs: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, CookieError> {
    encode_cookies_dyn(pairs, &mut crate::sink::DynSinkRef(out))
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
    #[doc = "Sets the `Expires` attribute."]
    #[inline(always)]
    pub const fn with_expires(mut self, expires: &'a [u8]) -> Self {
        self.expires = Some(expires);
        self
    }
    #[doc = "Sets the `Max-Age` attribute in seconds."]
    #[inline(always)]
    pub const fn with_max_age(mut self, max_age: i64) -> Self {
        self.max_age = Some(max_age);
        self
    }
    #[doc = "Sets the `Domain` attribute."]
    #[inline(always)]
    pub const fn with_domain(mut self, domain: &'a [u8]) -> Self {
        self.domain = Some(domain);
        self
    }
    #[doc = "Sets the `Path` attribute."]
    #[inline(always)]
    pub const fn with_path(mut self, path: &'a [u8]) -> Self {
        self.path = Some(path);
        self
    }
    #[doc = "Sets the `Secure` attribute."]
    #[inline(always)]
    pub const fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }
    #[doc = "Sets the `HttpOnly` attribute."]
    #[inline(always)]
    pub const fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }
    #[doc = "Sets the `SameSite` attribute."]
    #[inline(always)]
    pub const fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = Some(same_site);
        self
    }
    #[doc = "Sets the `Partitioned` (CHIPS) attribute."]
    #[inline(always)]
    pub const fn with_partitioned(mut self, partitioned: bool) -> Self {
        self.partitioned = partitioned;
        self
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
    fn write_into_slice(&self, ma_slice: &[u8], dst: &mut [u8]) {
        let mut s = crate::SliceSink::new(dst);
        let _ = s.try_extend_from_slice(self.name);
        let _ = s.try_push(b'=');
        let _ = s.try_extend_from_slice(self.value);
        if let Some(v) = self.expires {
            let _ = s.try_extend_from_slice(b"; Expires=");
            let _ = s.try_extend_from_slice(v);
        }
        if !ma_slice.is_empty() {
            let _ = s.try_extend_from_slice(b"; Max-Age=");
            let _ = s.try_extend_from_slice(ma_slice);
        }
        if let Some(v) = self.domain {
            let _ = s.try_extend_from_slice(b"; Domain=");
            let _ = s.try_extend_from_slice(v);
        }
        if let Some(v) = self.path {
            let _ = s.try_extend_from_slice(b"; Path=");
            let _ = s.try_extend_from_slice(v);
        }
        if self.secure {
            let _ = s.try_extend_from_slice(b"; Secure");
        }
        if self.http_only {
            let _ = s.try_extend_from_slice(b"; HttpOnly");
        }
        if let Some(ss) = self.same_site {
            let _ = s.try_extend_from_slice(match ss {
                SameSite::Strict => b"; SameSite=Strict",
                SameSite::Lax => b"; SameSite=Lax",
                SameSite::None => b"; SameSite=None",
            });
        }
        if self.partitioned {
            let _ = s.try_extend_from_slice(b"; Partitioned");
        }
    }
    #[inline(never)]
    fn write_staged_cookie(&self, ma_slice: &[u8], total: usize, sink: &mut dyn ByteSink) -> Result<usize, CookieError> {
        let mut buf = [0u8; 256];
        self.write_into_slice(ma_slice, &mut buf[..total]);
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
        let ss_slice = self.same_site.map(|ss| match ss {
            SameSite::Strict => b"; SameSite=Strict".as_slice(),
            SameSite::Lax => b"; SameSite=Lax",
            SameSite::None => b"; SameSite=None",
        });
        let total = self.name.len()
            + 1
            + self.value.len()
            + self.expires.map_or(0, |v| 10 + v.len())
            + if ma_len > 0 { 10 + ma_len } else { 0 }
            + self.domain.map_or(0, |v| 9 + v.len())
            + self.path.map_or(0, |v| 7 + v.len())
            + if self.secure { 8 } else { 0 }
            + if self.http_only { 10 } else { 0 }
            + ss_slice.map_or(0, <[u8]>::len)
            + if self.partitioned { 13 } else { 0 };
        if !sink.claim_is_zero_fill()
            && let Some(dst) = sink.try_claim_slice(total)
        {
            self.write_into_slice(ma_slice, dst);
            return Ok(total);
        }
        if total <= 256 {
            return self.write_staged_cookie(ma_slice, total, sink);
        }
        if sink.is_unbounded() {
            sink.reserve(total);
        }
        write_atomic(sink, |s| {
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
                s.try_extend_from_slice(match ss {
                    SameSite::Strict => b"; SameSite=Strict",
                    SameSite::Lax => b"; SameSite=Lax",
                    SameSite::None => b"; SameSite=None",
                })?;
            }
            if self.partitioned {
                s.try_extend_from_slice(b"; Partitioned")?;
            }
            Ok(())
        })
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
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, CookieError> {
        ensure!(!self.parts.is_empty(), CookieError::EmptyName);
        if out.is_unbounded() {
            let est: usize = self.parts.iter().map(|p| p.as_bytes().len() + 2).sum();
            out.reserve(est);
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
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CookieError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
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
static DAYS_4: [[u8; 4]; 7] = [*b"Sun,", *b"Mon,", *b"Tue,", *b"Wed,", *b"Thu,", *b"Fri,", *b"Sat,"];
static MONTHS_4: [[u8; 4]; 12] = [*b"Jan ", *b"Feb ", *b"Mar ", *b"Apr ", *b"May ", *b"Jun ", *b"Jul ", *b"Aug ", *b"Sep ", *b"Oct ", *b"Nov ", *b"Dec "];
#[inline(always)]
const fn day4_const(dow: usize) -> [u8; 4] {
    match dow {
        0 => *b"Sun,",
        1 => *b"Mon,",
        2 => *b"Tue,",
        3 => *b"Wed,",
        4 => *b"Thu,",
        5 => *b"Fri,",
        _ => *b"Sat,",
    }
}
#[inline(always)]
const fn month4_const(month: u8) -> [u8; 4] {
    match month {
        1 => *b"Jan ",
        2 => *b"Feb ",
        3 => *b"Mar ",
        4 => *b"Apr ",
        5 => *b"May ",
        6 => *b"Jun ",
        7 => *b"Jul ",
        8 => *b"Aug ",
        9 => *b"Sep ",
        10 => *b"Oct ",
        11 => *b"Nov ",
        _ => *b"Dec ",
    }
}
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
        Self::from_unix_secs(match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).ok()?,
            Err(e) => {
                let d = e.duration();
                i64::try_from(d.as_secs()).ok()?.checked_add(i64::from(d.subsec_nanos() != 0))?.checked_neg()?
            }
        })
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
            let i = (v as usize) * 2;
            [_swar::DEC_PAIRS[i], _swar::DEC_PAIRS[i + 1]]
        }
        let day4 = day4_const(((civil_era_doe(self.year, self.month, self.day).1 + 3) % 7) as usize);
        let mon4 = month4_const(self.month);
        let (d, y_hi, y_lo, h, m, s) = (d2(self.day), d2((self.year / 100) as u8), d2((self.year % 100) as u8), d2(self.hour), d2(self.minute), d2(self.second));
        Some([
            day4[0], day4[1], day4[2], day4[3], b' ', d[0], d[1], b' ', mon4[0], mon4[1], mon4[2], mon4[3], y_hi[0], y_hi[1], y_lo[0], y_lo[1], b' ', h[0], h[1], b':', m[0], m[1], b':', s[0], s[1], b' ', b'G', b'M',
            b'T',
        ])
    }
    #[inline]
    fn to_imf_fixdate_rt(self) -> Option<[u8; 29]> {
        if !self.is_valid() {
            return None;
        }
        let d2 = |v: u8| {
            let i = (v as usize) * 2;
            [crate::DEC_PAIRS_STATIC[i], crate::DEC_PAIRS_STATIC[i + 1]]
        };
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
        let arr = self.to_imf_fixdate_rt().ok_or(SinkOverflow)?;
        out.try_extend_from_slice(&arr)?;
        Ok(29)
    }
    #[doc = "Formats this date as a canonical 29-byte RFC 9110 `IMF-fixdate` into `buf`, returning `None` if `buf.len() < 29` or any field is invalid."]
    #[inline]
    pub fn format_into(self, buf: &mut [u8]) -> Option<&str> {
        let arr = self.to_imf_fixdate_rt()?;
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
#[doc = "Returns `true` if `request_host` domain-matches `cookie_domain` per RFC 6265 §5.1.3.\n\nStrips a single leading `.` from `cookie_domain` (per RFC 6265 §5.2.3), performs ASCII case-insensitive comparison, and forbids suffix-matching against IPv4 or IPv6 literals."]
pub fn domain_matches(request_host: &[u8], cookie_domain: &[u8]) -> bool {
    let cd = cookie_domain.strip_prefix(b".").unwrap_or(cookie_domain);
    if request_host.is_empty() || cd.is_empty() || cd.starts_with(b".") || cd.ends_with(b".") {
        return false;
    }
    if crate::eq_ascii_ci_fast(request_host, cd) {
        return true;
    }
    if request_host.len() <= cd.len() {
        return false;
    }
    let split = request_host.len() - cd.len();
    if request_host[split - 1] != b'.' || !crate::eq_ascii_ci_fast(&request_host[split..], cd) {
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
