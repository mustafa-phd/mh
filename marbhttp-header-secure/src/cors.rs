//! Zero-copy, allocation-free RFC 6454 / Fetch `Origin` and `Access-Control-*` CORS header parsers and [`ByteSink`] encoders.
//!
//! ```
//! use marbhttp_header_secure::cors::{parse_allow_credentials, parse_allow_origin, parse_max_age, parse_origin, AccessControlAllowOrigin, Origin};
//! use marbhttp_header_secure::SliceSink;
//! let orig = parse_origin(b"https://example.com:8443").unwrap();
//! assert!(matches!(orig, Origin::Tuple { scheme: b"https", host: b"example.com", port: Some(8443), .. }));
//! assert_eq!(parse_allow_origin(b"*").unwrap(), AccessControlAllowOrigin::Any);
//! assert_eq!(parse_allow_credentials(b"true").unwrap(), true);
//! assert_eq!(parse_max_age(b"600").unwrap(), 600);
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! orig.encode(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"https://example.com:8443");
//! ```

use crate::{
    _swar, bail_if, classify_known_header, compact_items, doc_enum, ensure, read_le_u32, read_le_u64,
    sink::write_atomic,
    tchar_name_valid, trim_ows,
    uri::{self, HostKind},
    ByteSink, KnownHeader, SinkOverflow,
};

doc_enum! {
    /// Error returned when parsing or encoding `Origin` or `Access-Control-*` CORS headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CorsError {
        Empty => "CORS header value was empty.";
        InvalidOrigin => "`Origin` header value violated RFC 6454 / Fetch syntax.";
        InvalidMethod => "CORS method token was empty or contained non-`tchar` bytes.";
        InvalidHeaderName => "CORS header name was empty or contained non-`tchar` bytes.";
        InvalidCredentials => "`Access-Control-Allow-Credentials` value was not exact case-sensitive `true`.";
        InvalidMaxAge => "`Access-Control-Max-Age` value was not a valid non-negative decimal integer.";
        Overflow => "Numeric value overflowed `u64` or destination [`ByteSink`] overflowed.";
        InvalidSyntax => "CORS header value contained invalid syntax or control bytes.";
    }
}

/// Parsed RFC 6454 / Fetch `Origin` header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    /// Serialized opaque origin (`null`).
    Null,
    /// Validated `(scheme, host, host_kind, port)` origin tuple.
    Tuple {
        /// Validated RFC 3986 URI scheme (e.g. `b"https"`).
        scheme: &'a [u8],
        /// Validated host slice (includes brackets for [`HostKind::Ipv6`]).
        host: &'a [u8],
        /// Classification of `host`.
        host_kind: HostKind,
        /// Optional explicit TCP port (`None` when omitted).
        port: Option<u16>,
    },
}

/// Parsed `Access-Control-Allow-Origin` response header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessControlAllowOrigin<'a> {
    /// Wildcard `*`.
    Any,
    /// Literal `null`.
    Null,
    /// Exact validated [`Origin`] tuple.
    Origin(Origin<'a>),
}

/// Compact `Copy` classification of an HTTP method token for CORS headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CorsMethod<'a> {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
    /// `CONNECT`
    Connect,
    /// `OPTIONS`
    Options,
    /// `TRACE`
    Trace,
    /// `PATCH`
    Patch,
    /// Validated custom RFC 9110 `tchar` method token.
    Other(&'a [u8]),
}

/// O(1) bitmask over the 9 standard RFC 9110 / RFC 5789 HTTP methods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CorsMethodMask(u16);

/// Parsed `Access-Control-Allow-Methods` response header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsMethods<'a> {
    /// Wildcard `*`.
    Any,
    /// Validated comma-separated method list with O(1) standard-method bitmask.
    List {
        /// Trimmed validated raw header slice.
        raw: &'a [u8],
        /// Bitmask of standard methods observed in the list.
        standard: CorsMethodMask,
        /// Whether any custom non-standard method token appeared in the list.
        has_custom: bool,
    },
}

/// Zero-copy iterator over validated method tokens in a CORS method list.
#[derive(Clone, Debug)]
pub struct CorsMethodIter<'a> {
    rest: &'a [u8],
}

/// O(1) bitmask over all [`KnownHeader`] variants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KnownHeaderMask(u128);

/// Parsed `Access-Control-Request-Headers` (or non-wildcard CORS header list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorsRequestHeaders<'a> {
    raw: &'a [u8],
    known: KnownHeaderMask,
    has_custom: bool,
}

/// Parsed `Access-Control-Allow-Headers` or `Access-Control-Expose-Headers` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsHeaderList<'a> {
    /// Wildcard `*`.
    Any,
    /// Validated comma-separated header-name list.
    List(CorsRequestHeaders<'a>),
}

/// Zero-copy iterator over validated `tchar` header names in a CORS header list.
#[derive(Clone, Debug)]
pub struct CorsHeaderIter<'a> {
    rest: &'a [u8],
}

compact_items! {
    impl core::fmt::Display for CorsError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(match *self {
                Self::Empty => "empty CORS header value",
                Self::InvalidOrigin => "invalid Origin header value",
                Self::InvalidMethod => "invalid CORS method token",
                Self::InvalidHeaderName => "invalid CORS header name",
                Self::InvalidCredentials => "invalid Access-Control-Allow-Credentials value",
                Self::InvalidMaxAge => "invalid Access-Control-Max-Age value",
                Self::Overflow => "CORS numeric or buffer overflow",
                Self::InvalidSyntax => "invalid CORS header syntax",
            })
        }
    }
    impl core::error::Error for CorsError {}
    impl From<SinkOverflow> for CorsError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::Overflow } }

    #[inline(always)] fn is_tchar_token(s: &[u8]) -> bool { !s.is_empty() && tchar_name_valid(s) }

    #[inline(always)]
    fn write_u64_sink<S: ByteSink + ?Sized>(mut v: u64, out: &mut S) -> Result<(), SinkOverflow> {
        let (mut buf, mut i) = ([0u8; 20], 20usize);
        loop {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 { break; }
        }
        out.try_extend_from_slice(&buf[i..])
    }

    #[inline(always)]
    fn split_comma_opt(s: &[u8]) -> (&[u8], Option<&[u8]>) {
        let mut i = 0usize;
        while i + 8 <= s.len() {
            let m = _swar::word_has_mask(read_le_u64(s, i), b',');
            if m != 0 {
                let p = i + (m.trailing_zeros() >> 3) as usize;
                return (&s[..p], Some(&s[p + 1..]));
            }
            i += 8;
        }
        while i < s.len() {
            if s[i] == b',' { return (&s[..i], Some(&s[i + 1..])); }
            i += 1;
        }
        (s, None)
    }

    impl<'a> Origin<'a> {
        #[inline]
        fn parse_tuple_trimmed(s: &'a [u8]) -> Result<Self, CorsError> {
            let (scheme, auth) = if s.len() >= 8 && read_le_u64(s, 0) == u64::from_le_bytes(*b"https://") {
                (&s[..5], &s[8..])
            } else if s.len() >= 7 && read_le_u32(s, 0) == u32::from_le_bytes(*b"http") && &s[4..7] == b"://" {
                (&s[..4], &s[7..])
            } else {
                let col = s.iter().position(|&b| b == b':').ok_or(CorsError::InvalidOrigin)?;
                ensure!(s.get(col..col + 3) == Some(b"://"), CorsError::InvalidOrigin);
                let scheme = &s[..col];
                ensure!(uri::scheme_valid(scheme), CorsError::InvalidOrigin);
                (scheme, &s[col + 3..])
            };
            ensure!(!auth.is_empty() && auth.last() != Some(&b':'), CorsError::InvalidOrigin);
            let parsed = uri::parse_authority_bytes(auth).map_err(|_| CorsError::InvalidOrigin)?;
            Ok(Self::Tuple { scheme, host: parsed.host_slice(auth), host_kind: parsed.kind(), port: parsed.port() })
        }

        /// Parses an RFC 6454 / Fetch `Origin` header value (`null` or `scheme://host[:port]`).
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            if s == b"null" { return Ok(Self::Null); }
            Self::parse_tuple_trimmed(s)
        }

        /// Transactionally serializes this [`Origin`] into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            write_atomic(out, |s| match *self {
                Self::Null => Ok(s.try_extend_from_slice(b"null")?),
                Self::Tuple { scheme, host, port, .. } => {
                    ensure!(uri::scheme_valid(scheme) && !host.is_empty() && host.last() != Some(&b':'), CorsError::InvalidOrigin);
                    let a = uri::parse_authority_bytes(host).map_err(|_| CorsError::InvalidOrigin)?;
                    ensure!(a.host_slice(host).len() == host.len() && a.port().is_none(), CorsError::InvalidOrigin);
                    s.try_extend_from_slice(scheme)?;
                    s.try_extend_from_slice(b"://")?;
                    s.try_extend_from_slice(host)?;
                    if let Some(p) = port {
                        s.try_push(b':')?;
                        write_u64_sink(p as u64, s)?;
                    }
                    Ok(())
                }
            })
        }
    }

    /// Parses an RFC 6454 / Fetch `Origin` header value.
    #[inline] pub fn parse_origin(input: &[u8]) -> Result<Origin<'_>, CorsError> { Origin::parse(input) }

    impl<'a> AccessControlAllowOrigin<'a> {
        /// Parses an `Access-Control-Allow-Origin` header value (`*`, `null`, or exact origin tuple).
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            if s == b"*" { return Ok(Self::Any); }
            if s == b"null" { return Ok(Self::Null); }
            Ok(Self::Origin(Origin::parse_tuple_trimmed(s)?))
        }

        /// Transactionally serializes this `Access-Control-Allow-Origin` value into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            write_atomic(out, |s| match *self {
                Self::Any => Ok(s.try_push(b'*')?),
                Self::Null => Ok(s.try_extend_from_slice(b"null")?),
                Self::Origin(orig) => { orig.encode(s)?; Ok(()) }
            })
        }
    }

    /// Parses an `Access-Control-Allow-Origin` header value.
    #[inline] pub fn parse_allow_origin(input: &[u8]) -> Result<AccessControlAllowOrigin<'_>, CorsError> { AccessControlAllowOrigin::parse(input) }

    /// Parses `Access-Control-Allow-Credentials`, accepting only strict case-sensitive `true`.
    #[inline]
    pub fn parse_allow_credentials(input: &[u8]) -> Result<bool, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        ensure!(s == b"true", CorsError::InvalidCredentials);
        Ok(true)
    }

    /// Transactionally encodes `Access-Control-Allow-Credentials` (`true` only per Fetch spec).
    #[inline]
    pub fn encode_allow_credentials<S: ByteSink + ?Sized>(allow: bool, out: &mut S) -> Result<usize, CorsError> {
        ensure!(allow, CorsError::InvalidCredentials);
        write_atomic(out, |s| Ok(s.try_extend_from_slice(b"true")?))
    }

    /// Parses `Access-Control-Max-Age` as a checked non-negative decimal `u64` (seconds).
    #[inline]
    pub fn parse_max_age(input: &[u8]) -> Result<u64, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        let mut n = 0u64;
        for &b in s {
            let d = b.wrapping_sub(b'0');
            ensure!(d <= 9, CorsError::InvalidMaxAge);
            n = n.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(CorsError::Overflow)?;
        }
        Ok(n)
    }

    /// Transactionally encodes `Access-Control-Max-Age` seconds into `out`.
    #[inline]
    pub fn encode_max_age<S: ByteSink + ?Sized>(seconds: u64, out: &mut S) -> Result<usize, CorsError> {
        write_atomic(out, |s| Ok(write_u64_sink(seconds, s)?))
    }

    impl<'a> CorsMethod<'a> {
        #[inline(always)]
        fn classify_token(s: &'a [u8]) -> Self {
            match s.len() {
                3 if s == b"GET" => Self::Get,
                3 if s == b"PUT" => Self::Put,
                4 if s == b"HEAD" => Self::Head,
                4 if s == b"POST" => Self::Post,
                5 if s == b"TRACE" => Self::Trace,
                5 if s == b"PATCH" => Self::Patch,
                6 if s == b"DELETE" => Self::Delete,
                7 if s == b"CONNECT" => Self::Connect,
                7 if s == b"OPTIONS" => Self::Options,
                _ => Self::Other(s),
            }
        }

        /// Parses an `Access-Control-Request-Method` (or single CORS method) token in O(1) time.
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            let m = Self::classify_token(s);
            if matches!(m, Self::Other(_)) { ensure!(is_tchar_token(s), CorsError::InvalidMethod); }
            Ok(m)
        }

        /// Returns the wire byte representation of this method.
        #[inline(always)]
        pub const fn as_bytes(&self) -> &'a [u8] {
            match *self {
                Self::Get => b"GET", Self::Head => b"HEAD", Self::Post => b"POST", Self::Put => b"PUT",
                Self::Delete => b"DELETE", Self::Connect => b"CONNECT", Self::Options => b"OPTIONS",
                Self::Trace => b"TRACE", Self::Patch => b"PATCH", Self::Other(s) => s,
            }
        }

        /// Returns the single-bit mask for standard methods, or `0` for [`Self::Other`].
        #[inline(always)]
        pub const fn bit(&self) -> u16 {
            match *self {
                Self::Get => 1 << 0, Self::Head => 1 << 1, Self::Post => 1 << 2, Self::Put => 1 << 3,
                Self::Delete => 1 << 4, Self::Connect => 1 << 5, Self::Options => 1 << 6,
                Self::Trace => 1 << 7, Self::Patch => 1 << 8, Self::Other(_) => 0,
            }
        }

        /// Transactionally encodes this method into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            let b = self.as_bytes();
            if matches!(*self, Self::Other(_)) { ensure!(is_tchar_token(b), CorsError::InvalidMethod); }
            write_atomic(out, |s| Ok(s.try_extend_from_slice(b)?))
        }
    }

    /// Parses an `Access-Control-Request-Method` header value.
    #[inline] pub fn parse_request_method(input: &[u8]) -> Result<CorsMethod<'_>, CorsError> { CorsMethod::parse(input) }

    impl CorsMethodMask {
        /// Empty method mask.
        pub const EMPTY: Self = Self(0);
        /// Bitmask containing all 9 standard RFC 9110 / RFC 5789 methods.
        pub const ALL_STANDARD: Self = Self((1 << 9) - 1);
        /// Inserts a standard method into the mask (no-op for [`CorsMethod::Other`]).
        #[inline(always)] pub fn insert(&mut self, method: CorsMethod<'_>) { self.0 |= method.bit(); }
        /// Returns `true` in O(1) if `method` is a standard method present in this mask.
        #[inline(always)] pub const fn contains(self, method: CorsMethod<'_>) -> bool { let b = method.bit(); b != 0 && (self.0 & b) != 0 }
        /// Returns `true` if no standard methods are set.
        #[inline(always)] pub const fn is_empty(self) -> bool { self.0 == 0 }
        /// Returns the raw `u16` bitmask.
        #[inline(always)] pub const fn bits(self) -> u16 { self.0 }
    }

    impl<'a> Iterator for CorsMethodIter<'a> {
        type Item = CorsMethod<'a>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            while !self.rest.is_empty() {
                let (part, next) = split_comma_opt(self.rest);
                self.rest = next.unwrap_or(b"");
                let tok = trim_ows(part);
                if !tok.is_empty() { return Some(CorsMethod::classify_token(tok)); }
            }
            None
        }
    }
    impl core::iter::FusedIterator for CorsMethodIter<'_> {}

    impl<'a> CorsMethods<'a> {
        /// Parses `Access-Control-Allow-Methods` (`*` or comma-separated method tokens).
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            if s == b"*" { return Ok(Self::Any); }
            let (mut standard, mut has_custom, mut rest) = (CorsMethodMask::EMPTY, false, s);
            loop {
                let (part, next) = split_comma_opt(rest);
                let tok = trim_ows(part);
                let m = CorsMethod::classify_token(tok);
                let bit = m.bit();
                if bit != 0 {
                    standard.0 |= bit;
                } else {
                    ensure!(is_tchar_token(tok), CorsError::InvalidMethod);
                    has_custom = true;
                }
                match next { Some(r) => rest = r, None => break }
            }
            Ok(Self::List { raw: s, standard, has_custom })
        }

        /// Returns `true` if `method` is allowed (O(1) for wildcard and standard methods).
        #[inline]
        pub fn allows(&self, method: CorsMethod<'_>) -> bool {
            match *self {
                Self::Any => true,
                Self::List { standard, has_custom, .. } => {
                    if method.bit() != 0 { standard.contains(method) }
                    else { has_custom && self.iter().any(|m| m == method) }
                }
            }
        }

        /// Returns a zero-copy iterator over the parsed methods (empty for [`Self::Any`]).
        #[inline] pub const fn iter(&self) -> CorsMethodIter<'a> { match *self { Self::Any => CorsMethodIter { rest: b"" }, Self::List { raw, .. } => CorsMethodIter { rest: raw } } }

        /// Transactionally encodes this `Access-Control-Allow-Methods` value into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            write_atomic(out, |s| match *self {
                Self::Any => Ok(s.try_push(b'*')?),
                Self::List { .. } => {
                    let mut first = true;
                    for m in self.iter() {
                        if !first { s.try_extend_from_slice(b", ")?; }
                        first = false;
                        m.encode(s)?;
                    }
                    ensure!(!first, CorsError::Empty);
                    Ok(())
                }
            })
        }
    }

    /// Parses an `Access-Control-Allow-Methods` header value.
    #[inline] pub fn parse_allow_methods(input: &[u8]) -> Result<CorsMethods<'_>, CorsError> { CorsMethods::parse(input) }

    /// Transactionally encodes a slice of [`CorsMethod`] values for `Access-Control-Allow-Methods`.
    #[inline]
    pub fn encode_allow_methods<S: ByteSink + ?Sized>(methods: &[CorsMethod<'_>], out: &mut S) -> Result<usize, CorsError> {
        ensure!(!methods.is_empty(), CorsError::Empty);
        write_atomic(out, |s| {
            for (i, m) in methods.iter().enumerate() {
                if i > 0 { s.try_extend_from_slice(b", ")?; }
                m.encode(s)?;
            }
            Ok(())
        })
    }

    impl KnownHeaderMask {
        /// Empty header bitmask.
        pub const EMPTY: Self = Self(0);
        /// Inserts `header` into the bitmask in O(1) time.
        #[inline(always)] pub fn insert(&mut self, header: KnownHeader) { self.0 |= 1u128 << header.index(); }
        /// Returns `true` in O(1) time if `header` is present in the bitmask.
        #[inline(always)] pub const fn contains(self, header: KnownHeader) -> bool { (self.0 & (1u128 << header.index())) != 0 }
        /// Returns `true` if no known headers are set.
        #[inline(always)] pub const fn is_empty(self) -> bool { self.0 == 0 }
        /// Returns the full 128-bit mask covering all [`KnownHeader`] variants.
        #[inline(always)] pub const fn bits(self) -> u128 { self.0 }
        /// Returns the low 64 bits of the mask.
        #[inline(always)] pub const fn bits_u64(self) -> u64 { self.0 as u64 }
    }

    impl<'a> Iterator for CorsHeaderIter<'a> {
        type Item = &'a [u8];
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            while !self.rest.is_empty() {
                let (part, next) = split_comma_opt(self.rest);
                self.rest = next.unwrap_or(b"");
                let tok = trim_ows(part);
                if !tok.is_empty() { return Some(tok); }
            }
            None
        }
    }
    impl core::iter::FusedIterator for CorsHeaderIter<'_> {}

    impl<'a> CorsRequestHeaders<'a> {
        #[inline]
        fn parse_trimmed(s: &'a [u8]) -> Result<Self, CorsError> {
            let (mut known, mut has_custom, mut rest) = (KnownHeaderMask::EMPTY, false, s);
            loop {
                let (part, next) = split_comma_opt(rest);
                let tok = trim_ows(part);
                if let Some(kh) = classify_known_header(tok) {
                    known.insert(kh);
                } else {
                    ensure!(is_tchar_token(tok), CorsError::InvalidHeaderName);
                    has_custom = true;
                }
                match next { Some(r) => rest = r, None => break }
            }
            Ok(Self { raw: s, known, has_custom })
        }

        /// Parses `Access-Control-Request-Headers` into a zero-copy list and O(1) [`KnownHeaderMask`].
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            Self::parse_trimmed(s)
        }

        /// Returns the O(1) [`KnownHeaderMask`] of all recognized standard headers in the list.
        #[inline(always)] pub const fn known_mask(&self) -> KnownHeaderMask { self.known }
        /// Returns `true` if any custom header outside [`KnownHeader`] appeared in the list.
        #[inline(always)] pub const fn has_custom(&self) -> bool { self.has_custom }
        /// Returns `true` in O(1) if `header` appeared in the list.
        #[inline(always)] pub const fn contains_known(&self, header: KnownHeader) -> bool { self.known.contains(header) }
        /// Returns `true` if `name` (ASCII case-insensitive) appeared in the list (O(1) for known headers).
        #[inline]
        pub fn contains(&self, name: &[u8]) -> bool {
            if let Some(kh) = classify_known_header(name) { self.known.contains(kh) }
            else { self.has_custom && self.iter().any(|h| h.eq_ignore_ascii_case(name)) }
        }
        /// Returns a zero-copy iterator over all validated header name tokens.
        #[inline] pub const fn iter(&self) -> CorsHeaderIter<'a> { CorsHeaderIter { rest: self.raw } }

        /// Transactionally serializes this header list into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            write_atomic(out, |s| {
                let mut first = true;
                for h in self.iter() {
                    ensure!(is_tchar_token(h), CorsError::InvalidHeaderName);
                    if !first { s.try_extend_from_slice(b", ")?; }
                    first = false;
                    s.try_extend_from_slice(h)?;
                }
                ensure!(!first, CorsError::Empty);
                Ok(())
            })
        }
    }

    /// Parses an `Access-Control-Request-Headers` header value.
    #[inline] pub fn parse_request_headers(input: &[u8]) -> Result<CorsRequestHeaders<'_>, CorsError> { CorsRequestHeaders::parse(input) }

    impl<'a> CorsHeaderList<'a> {
        /// Parses `Access-Control-Allow-Headers` or `Access-Control-Expose-Headers` (`*` or header-name list).
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
            let s = trim_ows(input);
            ensure!(!s.is_empty(), CorsError::Empty);
            if s == b"*" { return Ok(Self::Any); }
            Ok(Self::List(CorsRequestHeaders::parse_trimmed(s)?))
        }

        /// Returns `true` in O(1) if `header` is allowed/exposed.
        #[inline(always)] pub const fn allows_known(&self, header: KnownHeader) -> bool { match *self { Self::Any => true, Self::List(ref l) => l.contains_known(header) } }
        /// Returns `true` if `name` (ASCII case-insensitive) is allowed/exposed.
        #[inline] pub fn allows(&self, name: &[u8]) -> bool { match *self { Self::Any => true, Self::List(ref l) => l.contains(name) } }
        /// Returns a zero-copy iterator over the listed header names (empty for [`Self::Any`]).
        #[inline] pub const fn iter(&self) -> CorsHeaderIter<'a> { match *self { Self::Any => CorsHeaderIter { rest: b"" }, Self::List(ref l) => l.iter() } }

        /// Transactionally serializes this header list into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
            write_atomic(out, |s| match *self {
                Self::Any => Ok(s.try_push(b'*')?),
                Self::List(ref l) => { l.encode(s)?; Ok(()) }
            })
        }
    }

    /// Parses an `Access-Control-Allow-Headers` header value.
    #[inline] pub fn parse_allow_headers(input: &[u8]) -> Result<CorsHeaderList<'_>, CorsError> { CorsHeaderList::parse(input) }
    /// Parses an `Access-Control-Expose-Headers` header value.
    #[inline] pub fn parse_expose_headers(input: &[u8]) -> Result<CorsHeaderList<'_>, CorsError> { CorsHeaderList::parse(input) }

    /// Transactionally encodes a slice of header names for `Access-Control-Request-Headers`,
    /// `Access-Control-Allow-Headers`, or `Access-Control-Expose-Headers`.
    #[inline]
    pub fn encode_header_names<S: ByteSink + ?Sized>(names: &[&[u8]], out: &mut S) -> Result<usize, CorsError> {
        ensure!(!names.is_empty(), CorsError::Empty);
        write_atomic(out, |s| {
            for (i, &name) in names.iter().enumerate() {
                ensure!(is_tchar_token(name), CorsError::InvalidHeaderName);
                bail_if!(name == b"*" && names.len() > 1, CorsError::InvalidHeaderName);
                if i > 0 { s.try_extend_from_slice(b", ")?; }
                s.try_extend_from_slice(name)?;
            }
            Ok(())
        })
    }
}
