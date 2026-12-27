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

doc_enum! { /// Error returned when parsing, validating, or encoding a `Cookie` or `Set-Cookie` header fails RFC 6265 / RFC 6265bis checks.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum CookieError {
    EmptyName => "Cookie name was empty."; InvalidName => "Cookie name contained a byte outside RFC 9110 `tchar` (including CTLs, whitespace, `=`, `;`).";
    InvalidValue => "Cookie value violated RFC 6265 §4.1.1 `cookie-value` syntax or contained control bytes."; MissingEquals => "Cookie pair was missing the required `=` separator.";
    InvalidAttribute => "A `Set-Cookie` attribute was malformed, empty, or contained control bytes."; InsecurePrefix => "`Set-Cookie` `__Secure-` or `__Host-` prefix violated RFC 6265bis security invariants.";
    SameSiteNoneWithoutSecure => "`Set-Cookie` `SameSite=None` requires the `Secure` attribute per RFC 6265bis."; PartitionedWithoutSecure => "`Set-Cookie` `Partitioned` requires the `Secure` attribute per CHIPS."; Overflow => "Destination [`ByteSink`] overflowed.";
} }
doc_enum! { /// Parsed `SameSite` attribute value from a `Set-Cookie` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum SameSite { Strict => "`SameSite=Strict`."; Lax => "`SameSite=Lax`."; None => "`SameSite=None`."; } }
#[doc = "Zero-copy iterator over RFC 6265 §4.2.1 `Cookie` request header `(name, value)` pairs."]
#[derive(Clone, Debug)]
pub struct CookieIter<'a>(StreamCursor<'a>);
#[doc = "Validated zero-copy RFC 6265 §4.2.1 `Cookie` request header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cookie<'a> {
    raw: &'a [u8],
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
    #[inline(never)]
    fn write_to_dyn(&self, sink: &mut dyn ByteSink) -> Result<usize, CookieError> {
        ensure!(!self.name.is_empty(), CookieError::EmptyName);
        ensure!(tchar_name_valid(self.name), CookieError::InvalidName);
        ensure!(is_valid_cookie_value(self.value), CookieError::InvalidValue);
        for v in [self.expires, self.domain, self.path].into_iter().flatten() {
            ensure!(is_valid_av_no_semi(v), CookieError::InvalidAttribute);
        }
        self.validate_security()?;
        if sink.is_unbounded() {
            sink.reserve(
                self.name.len()
                    + 1
                    + self.value.len()
                    + self.expires.map_or(0, |v| 10 + v.len())
                    + if self.max_age.is_some() { 22 } else { 0 }
                    + self.domain.map_or(0, |v| 9 + v.len())
                    + self.path.map_or(0, |v| 7 + v.len())
                    + if self.secure { 8 } else { 0 }
                    + if self.http_only { 10 } else { 0 }
                    + if self.same_site.is_some() { 17 } else { 0 }
                    + if self.partitioned { 13 } else { 0 },
            );
        }
        write_atomic(sink, |s| {
            s.try_extend_from_slice(self.name)?;
            s.try_push(b'=')?;
            s.try_extend_from_slice(self.value)?;
            if let Some(v) = self.expires {
                s.try_extend_from_slice(b"; Expires=")?;
                s.try_extend_from_slice(v)?;
            }
            if let Some(ma) = self.max_age {
                s.try_extend_from_slice(b"; Max-Age=")?;
                write_i64_sink(ma, s)?;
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
