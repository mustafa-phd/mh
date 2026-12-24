//! Zero-copy, allocation-free RFC 6265 `Cookie` and `Set-Cookie` header parsers.
//!
//! ```
//! use marbhttp_header_secure::cookie::{parse_cookies, parse_set_cookie, SameSite};
//! let mut iter = parse_cookies(b"sid=abc123; theme=\"dark\"");
//! assert_eq!((iter.next(), iter.next(), iter.next()), (Some(Ok((b"sid".as_slice(), b"abc123".as_slice()))), Some(Ok((b"theme".as_slice(), b"\"dark\"".as_slice()))), None));
//! let sc = parse_set_cookie(b"sid=abc123; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict; Partitioned").unwrap();
//! assert_eq!((sc.name, sc.value, sc.path, sc.max_age, sc.secure, sc.http_only, sc.same_site, sc.partitioned), (b"sid".as_slice(), b"abc123".as_slice(), Some(b"/".as_slice()), Some(3600), true, true, Some(SameSite::Strict), true));
//! ```

use crate::{_swar, bail_if, compact_items, doc_enum, ensure, is_all_vchar_sp, read_le_u64, trim_ows, TE_TOKEN_CHARS};

doc_enum! {
    /// Error returned when parsing a `Cookie` or `Set-Cookie` header fails RFC 6265 validation.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CookieError {
        EmptyName => "Cookie name was empty.";
        InvalidName => "Cookie name contained a byte outside RFC 9110 `tchar` (including CTLs, whitespace, `=`, `;`).";
        InvalidValue => "Cookie value violated RFC 6265 §4.1.1 `cookie-value` syntax or contained control bytes.";
        MissingEquals => "Cookie pair was missing the required `=` separator.";
        InvalidAttribute => "A `Set-Cookie` attribute was malformed, empty, or contained control bytes.";
    }
}
doc_enum! {
    /// Parsed `SameSite` attribute value from a `Set-Cookie` response header.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SameSite { Strict => "`SameSite=Strict`."; Lax => "`SameSite=Lax`."; None => "`SameSite=None`."; }
}

/// Zero-copy iterator over RFC 6265 §4.2.1 `Cookie` request header `(name, value)` pairs.
#[derive(Clone, Debug)]
pub struct CookieIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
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

compact_items! {
    /// Bit 0: RFC 6265 `cookie-octet`; bit 1: attribute value char (`0x20..=0x7E` excluding `';'`).
    const COOKIE_BYTE_LUT: [u8; 256] = {
        let (mut t, mut i) = ([0u8; 256], 0usize);
        while i < 256 {
            let b = i as u8;
            t[i] = (matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E) as u8) | (((b >= 0x20 && b <= 0x7E && b != b';') as u8) << 1);
            i += 1;
        }
        t
    };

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
    fn split_semi(s: &[u8]) -> (&[u8], Option<&[u8]>) {
        let mut i = 0usize;
        while i + 8 <= s.len() {
            let m = _swar::word_has_mask(read_le_u64(s, i), b';');
            if m != 0 {
                let p = i + (m.trailing_zeros() >> 3) as usize;
                return (&s[..p], Some(&s[p + 1..]));
            }
            i += 8;
        }
        while i < s.len() { if s[i] == b';' { return (&s[..i], Some(&s[i + 1..])); } i += 1; }
        (s, None)
    }

    #[inline(always)]
    fn parse_cookie_pair(seg: &[u8]) -> Result<(&[u8], &[u8]), CookieError> {
        let mut i = 0usize;
        while i < seg.len() && TE_TOKEN_CHARS[seg[i] as usize] { i += 1; }
        if i >= seg.len() { return Err(CookieError::MissingEquals); }
        if seg[i] != b'=' {
            return Err(if seg[i + 1..].contains(&b'=') { CookieError::InvalidName } else { CookieError::MissingEquals });
        }
        ensure!(i > 0, CookieError::EmptyName);
        let (name, val) = (&seg[..i], &seg[i + 1..]);
        let inner = if val.first() == Some(&b'"') {
            ensure!(val.len() >= 2 && val[val.len() - 1] == b'"', CookieError::InvalidValue);
            &val[1..val.len() - 1]
        } else { val };
        ensure!(inner.iter().all(|&b| (COOKIE_BYTE_LUT[b as usize] & 1) != 0), CookieError::InvalidValue);
        Ok((name, val))
    }

    impl<'a> CookieIter<'a> {
        /// Creates a [`CookieIter`] over a raw `Cookie` header field value.
        #[inline] pub const fn new(header: &'a [u8]) -> Self { Self { rest: header, started: false, done: false } }
    }
    impl<'a> Iterator for CookieIter<'a> {
        type Item = Result<(&'a [u8], &'a [u8]), CookieError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            if !self.started {
                self.started = true;
                self.rest = trim_ows(self.rest);
                if self.rest.is_empty() { self.done = true; return None; }
            }
            let (seg, next_rest) = split_semi(self.rest);
            match next_rest { Some(r) => self.rest = r, None => self.done = true }
            match parse_cookie_pair(trim_ows(seg)) {
                Ok(pair) => Some(Ok(pair)),
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
    }
    impl core::iter::FusedIterator for CookieIter<'_> {}

    /// Parses an RFC 6265 §4.2.1 `Cookie` request header value into a zero-copy [`CookieIter`].
    #[inline] pub const fn parse_cookies(header: &[u8]) -> CookieIter<'_> { CookieIter::new(header) }

    #[inline(always)] fn is_valid_av(val: &[u8]) -> bool { !val.is_empty() && is_all_vchar_sp(val) }
    #[inline(always)]
    fn parse_max_age(val: &[u8]) -> Result<i64, CookieError> {
        let (neg, digits) = if let Some(d) = val.strip_prefix(b"-") { (true, d) } else { (false, val) };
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
        match (val.len(), val.first().map_or(0, |&b| b | 0x20)) {
            (6, b's') if val.eq_ignore_ascii_case(b"strict") => Ok(SameSite::Strict),
            (3, b'l') if val.eq_ignore_ascii_case(b"lax") => Ok(SameSite::Lax),
            (4, b'n') if val.eq_ignore_ascii_case(b"none") => Ok(SameSite::None),
            _ => Err(CookieError::InvalidAttribute),
        }
    }

    impl<'a> SetCookie<'a> {
        /// Parses a single RFC 6265 §4.1.1 `Set-Cookie` header value with O(1) attribute dispatch.
        pub fn parse(header: &'a [u8]) -> Result<Self, CookieError> {
            let (pair_raw, mut rest) = split_semi(trim_ows(header));
            let (name, value) = parse_cookie_pair(trim_ows(pair_raw))?;
            let mut sc = Self { name, value, expires: None, max_age: None, domain: None, path: None, secure: false, http_only: false, same_site: None, partitioned: false };
            while let Some(rem) = rest {
                let (attr_raw, next_rem) = split_semi(rem);
                rest = next_rem;
                let attr = trim_ows(attr_raw);
                bail_if!(attr.is_empty(), CookieError::InvalidAttribute);
                let mut i = 0usize;
                while i < attr.len() && TE_TOKEN_CHARS[attr[i] as usize] { i += 1; }
                ensure!(i > 0, CookieError::InvalidAttribute);
                let aname = &attr[..i];
                let aval = if i == attr.len() {
                    None
                } else {
                    while i < attr.len() && matches!(attr[i], b' ' | b'\t') { i += 1; }
                    ensure!(i < attr.len() && attr[i] == b'=', CookieError::InvalidAttribute);
                    Some(trim_ows(&attr[i + 1..]))
                };
                let req_av = || aval.filter(|v| is_valid_av(v)).ok_or(CookieError::InvalidAttribute);
                let req_flag = || { bail_if!(aval.is_some(), CookieError::InvalidAttribute); Ok::<_, CookieError>(true) };
                match (aname.len(), aname[0] | 0x20) {
                    (4, b'p') if aname.eq_ignore_ascii_case(b"path") => sc.path = Some(req_av()?),
                    (6, b'd') if aname.eq_ignore_ascii_case(b"domain") => sc.domain = Some(req_av()?),
                    (6, b's') if aname.eq_ignore_ascii_case(b"secure") => sc.secure = req_flag()?,
                    (7, b'e') if aname.eq_ignore_ascii_case(b"expires") => sc.expires = Some(req_av()?),
                    (7, b'm') if aname.eq_ignore_ascii_case(b"max-age") => sc.max_age = Some(parse_max_age(aval.ok_or(CookieError::InvalidAttribute)?)?),
                    (8, b'h') if aname.eq_ignore_ascii_case(b"httponly") => sc.http_only = req_flag()?,
                    (8, b's') if aname.eq_ignore_ascii_case(b"samesite") => sc.same_site = Some(parse_same_site(aval.ok_or(CookieError::InvalidAttribute)?)?),
                    (11, b'p') if aname.eq_ignore_ascii_case(b"partitioned") => sc.partitioned = req_flag()?,
                    _ => { if let Some(v) = aval { ensure!(v.is_empty() || is_all_vchar_sp(v), CookieError::InvalidAttribute); } }
                }
            }
            Ok(sc)
        }
    }

    /// Parses a single RFC 6265 §4.1.1 `Set-Cookie` response header value.
    #[inline] pub fn parse_set_cookie(header: &[u8]) -> Result<SetCookie<'_>, CookieError> { SetCookie::parse(header) }
}
