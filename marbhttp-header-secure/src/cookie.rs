//! Zero-copy, allocation-free RFC 6265 `Cookie` and `Set-Cookie` header parsers.
//!
//! ```
//! use marbhttp_header_secure::cookie::{parse_cookies, parse_set_cookie, SameSite};
//!
//! let mut iter = parse_cookies(b"sid=abc123; theme=\"dark\"");
//! assert_eq!(iter.next(), Some(Ok((b"sid".as_slice(), b"abc123".as_slice()))));
//! assert_eq!(iter.next(), Some(Ok((b"theme".as_slice(), b"\"dark\"".as_slice()))));
//! assert_eq!(iter.next(), None);
//!
//! let sc = parse_set_cookie(b"sid=abc123; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict; Partitioned").unwrap();
//! assert_eq!((sc.name, sc.value, sc.path, sc.max_age), (b"sid".as_slice(), b"abc123".as_slice(), Some(b"/".as_slice()), Some(3600)));
//! assert_eq!((sc.secure, sc.http_only, sc.same_site, sc.partitioned), (true, true, Some(SameSite::Strict), true));
//! ```

use crate::{trim_ows, TE_TOKEN_CHARS};

/// O(1) lookup table for RFC 6265 byte classes.
///
/// - Bit 0 (`1`): valid RFC 6265 §4.1.1 `cookie-octet` (`0x21`, `0x23..=0x2B`, `0x2D..=0x3A`, `0x3C..=0x5B`, `0x5D..=0x7E`).
/// - Bit 1 (`2`): valid RFC 6265 §4.1.1 attribute value character (`0x20..=0x7E` excluding `';'`).
const COOKIE_BYTE_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0u8; 256], 0usize);
    while i < 256 {
        let b = i as u8;
        let is_octet = matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E);
        let is_av = b >= 0x20 && b <= 0x7E && b != b';';
        t[i] = (is_octet as u8) | ((is_av as u8) << 1);
        i += 1;
    }
    t
};

/// Error returned when parsing a `Cookie` or `Set-Cookie` header fails RFC 6265 validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieError {
    /// Cookie name was empty.
    EmptyName,
    /// Cookie name contained a byte outside RFC 9110 `tchar` (including CTLs, whitespace, `=`, `;`).
    InvalidName,
    /// Cookie value violated RFC 6265 §4.1.1 `cookie-value` syntax or contained control bytes.
    InvalidValue,
    /// Cookie pair was missing the required `=` separator.
    MissingEquals,
    /// A `Set-Cookie` attribute was malformed, empty, or contained control bytes.
    InvalidAttribute,
}

impl core::fmt::Display for CookieError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::EmptyName => "empty cookie name",
            Self::InvalidName => "invalid cookie name",
            Self::InvalidValue => "invalid cookie value",
            Self::MissingEquals => "missing '=' in cookie pair",
            Self::InvalidAttribute => "invalid Set-Cookie attribute",
        })
    }
}

impl core::error::Error for CookieError {}

#[inline(always)]
fn is_valid_cookie_name(name: &[u8]) -> Result<(), CookieError> {
    if name.is_empty() {
        return Err(CookieError::EmptyName);
    }
    if name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
        Ok(())
    } else {
        Err(CookieError::InvalidName)
    }
}

#[inline(always)]
fn is_valid_cookie_value(val: &[u8]) -> Result<(), CookieError> {
    let inner = if val.first() == Some(&b'"') {
        if val.len() < 2 || val[val.len() - 1] != b'"' {
            return Err(CookieError::InvalidValue);
        }
        &val[1..val.len() - 1]
    } else {
        val
    };
    if inner.iter().all(|&b| (COOKIE_BYTE_LUT[b as usize] & 1) != 0) {
        Ok(())
    } else {
        Err(CookieError::InvalidValue)
    }
}

#[inline(always)]
fn parse_cookie_pair(seg: &[u8]) -> Result<(&[u8], &[u8]), CookieError> {
    let eq = seg.iter().position(|&b| b == b'=').ok_or(CookieError::MissingEquals)?;
    let (name, val) = (&seg[..eq], &seg[eq + 1..]);
    is_valid_cookie_name(name)?;
    is_valid_cookie_value(val)?;
    Ok((name, val))
}

/// Zero-copy iterator over RFC 6265 §4.2.1 `Cookie` request header `(name, value)` pairs.
///
/// Preserves surrounding double quotes on quoted `cookie-value` slices for zero-copy fidelity.
/// Fails closed on the first malformed pair, control byte, CR/LF/NUL, or empty segment, then fuses to `None`.
#[derive(Clone, Debug)]
pub struct CookieIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}

impl<'a> CookieIter<'a> {
    /// Creates a [`CookieIter`] over a raw `Cookie` header field value.
    #[inline]
    pub const fn new(header: &'a [u8]) -> Self {
        Self { rest: header, started: false, done: false }
    }
}

impl<'a> Iterator for CookieIter<'a> {
    type Item = Result<(&'a [u8], &'a [u8]), CookieError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if !self.started {
            self.started = true;
            let trimmed = trim_ows(self.rest);
            if trimmed.is_empty() {
                self.done = true;
                return None;
            }
            self.rest = trimmed;
        }
        let (seg, next_rest) = match self.rest.iter().position(|&b| b == b';') {
            Some(semi) => (&self.rest[..semi], Some(&self.rest[semi + 1..])),
            None => (self.rest, None),
        };
        let seg = trim_ows(seg);
        match next_rest {
            Some(r) => self.rest = r,
            None => self.done = true,
        }
        match parse_cookie_pair(seg) {
            Ok(pair) => Some(Ok(pair)),
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl core::iter::FusedIterator for CookieIter<'_> {}

/// Parses an RFC 6265 §4.2.1 `Cookie` request header value into a zero-copy [`CookieIter`].
#[inline]
pub const fn parse_cookies(header: &[u8]) -> CookieIter<'_> {
    CookieIter::new(header)
}

/// Parsed `SameSite` attribute value from a `Set-Cookie` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SameSite {
    /// `SameSite=Strict`.
    Strict,
    /// `SameSite=Lax`.
    Lax,
    /// `SameSite=None`.
    None,
}

/// Zero-copy parsed RFC 6265 §4.1.1 `Set-Cookie` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetCookie<'a> {
    /// Cookie name (validated RFC 9110 `tchar` token).
    pub name: &'a [u8],
    /// Cookie value (validated RFC 6265 `cookie-value`; surrounding quotes preserved if present).
    pub value: &'a [u8],
    /// Raw `Expires` attribute value, if present.
    pub expires: Option<&'a [u8]>,
    /// Parsed `Max-Age` delta-seconds, if present.
    pub max_age: Option<i64>,
    /// Raw `Domain` attribute value, if present.
    pub domain: Option<&'a [u8]>,
    /// Raw `Path` attribute value, if present.
    pub path: Option<&'a [u8]>,
    /// Whether the `Secure` attribute was present.
    pub secure: bool,
    /// Whether the `HttpOnly` attribute was present.
    pub http_only: bool,
    /// Parsed `SameSite` attribute, if present.
    pub same_site: Option<SameSite>,
    /// Whether the `Partitioned` attribute (CHIPS) was present.
    pub partitioned: bool,
}

#[inline(always)]
fn is_valid_av(val: &[u8]) -> bool {
    !val.is_empty() && val.iter().all(|&b| (COOKIE_BYTE_LUT[b as usize] & 2) != 0)
}

#[inline(always)]
fn parse_max_age(val: &[u8]) -> Result<i64, CookieError> {
    if val.is_empty() {
        return Err(CookieError::InvalidAttribute);
    }
    let (neg, digits) = if val[0] == b'-' { (true, &val[1..]) } else { (false, val) };
    if digits.is_empty() {
        return Err(CookieError::InvalidAttribute);
    }
    let mut acc = 0i64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return Err(CookieError::InvalidAttribute);
        }
        acc = acc.checked_mul(10).ok_or(CookieError::InvalidAttribute)?;
        acc = if neg { acc.checked_sub(d as i64) } else { acc.checked_add(d as i64) }.ok_or(CookieError::InvalidAttribute)?;
    }
    Ok(acc)
}

#[inline(always)]
fn parse_same_site(val: &[u8]) -> Result<SameSite, CookieError> {
    if val.is_empty() {
        return Err(CookieError::InvalidAttribute);
    }
    match (val.len(), val[0] | 0x20) {
        (6, b's') if val.eq_ignore_ascii_case(b"strict") => Ok(SameSite::Strict),
        (3, b'l') if val.eq_ignore_ascii_case(b"lax") => Ok(SameSite::Lax),
        (4, b'n') if val.eq_ignore_ascii_case(b"none") => Ok(SameSite::None),
        _ => Err(CookieError::InvalidAttribute),
    }
}

impl<'a> SetCookie<'a> {
    /// Parses a single RFC 6265 §4.1.1 `Set-Cookie` header value with O(1) attribute dispatch.
    ///
    /// Rejects control characters (including CR, LF, NUL), malformed cookie names/values,
    /// empty attribute segments, invalid `Max-Age` or `SameSite` values, flag attributes carrying `=value`,
    /// and value attributes missing `=value`. Unknown RFC 6265 extension attributes are validated for
    /// control-free printable ASCII and ignored.
    pub fn parse(header: &'a [u8]) -> Result<Self, CookieError> {
        let trimmed = trim_ows(header);
        let (pair_raw, mut rest) = match trimmed.iter().position(|&b| b == b';') {
            Some(semi) => (&trimmed[..semi], Some(&trimmed[semi + 1..])),
            None => (trimmed, None),
        };
        let (name, value) = parse_cookie_pair(trim_ows(pair_raw))?;
        let mut sc = Self { name, value, expires: None, max_age: None, domain: None, path: None, secure: false, http_only: false, same_site: None, partitioned: false };
        while let Some(rem) = rest {
            let (attr_raw, next_rem) = match rem.iter().position(|&b| b == b';') {
                Some(semi) => (&rem[..semi], Some(&rem[semi + 1..])),
                None => (rem, None),
            };
            rest = next_rem;
            let attr = trim_ows(attr_raw);
            if attr.is_empty() {
                return Err(CookieError::InvalidAttribute);
            }
            let (aname, aval) = match attr.iter().position(|&b| b == b'=') {
                Some(eq) => (trim_ows(&attr[..eq]), Some(trim_ows(&attr[eq + 1..]))),
                None => (attr, None),
            };
            if aname.is_empty() || !aname.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
                return Err(CookieError::InvalidAttribute);
            }
            match (aname.len(), aname[0] | 0x20) {
                (4, b'p') if aname.eq_ignore_ascii_case(b"path") => {
                    let v = aval.filter(|v| is_valid_av(v)).ok_or(CookieError::InvalidAttribute)?;
                    sc.path = Some(v);
                }
                (6, b'd') if aname.eq_ignore_ascii_case(b"domain") => {
                    let v = aval.filter(|v| is_valid_av(v)).ok_or(CookieError::InvalidAttribute)?;
                    sc.domain = Some(v);
                }
                (6, b's') if aname.eq_ignore_ascii_case(b"secure") => {
                    if aval.is_some() {
                        return Err(CookieError::InvalidAttribute);
                    }
                    sc.secure = true;
                }
                (7, b'e') if aname.eq_ignore_ascii_case(b"expires") => {
                    let v = aval.filter(|v| is_valid_av(v)).ok_or(CookieError::InvalidAttribute)?;
                    sc.expires = Some(v);
                }
                (7, b'm') if aname.eq_ignore_ascii_case(b"max-age") => {
                    let v = aval.ok_or(CookieError::InvalidAttribute)?;
                    sc.max_age = Some(parse_max_age(v)?);
                }
                (8, b'h') if aname.eq_ignore_ascii_case(b"httponly") => {
                    if aval.is_some() {
                        return Err(CookieError::InvalidAttribute);
                    }
                    sc.http_only = true;
                }
                (8, b's') if aname.eq_ignore_ascii_case(b"samesite") => {
                    let v = aval.ok_or(CookieError::InvalidAttribute)?;
                    sc.same_site = Some(parse_same_site(v)?);
                }
                (11, b'p') if aname.eq_ignore_ascii_case(b"partitioned") => {
                    if aval.is_some() {
                        return Err(CookieError::InvalidAttribute);
                    }
                    sc.partitioned = true;
                }
                _ => {
                    if let Some(v) = aval {
                        if !v.iter().all(|&b| (COOKIE_BYTE_LUT[b as usize] & 2) != 0) {
                            return Err(CookieError::InvalidAttribute);
                        }
                    }
                }
            }
        }
        Ok(sc)
    }
}

/// Parses a single RFC 6265 §4.1.1 `Set-Cookie` response header value.
#[inline]
pub fn parse_set_cookie(header: &[u8]) -> Result<SetCookie<'_>, CookieError> {
    SetCookie::parse(header)
}
