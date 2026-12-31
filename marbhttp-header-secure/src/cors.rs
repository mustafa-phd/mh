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
    bail_if, classify_known_header, doc_enum, ensure, impl_error_display, is_tchar,
    sink::write_atomic,
    split_byte_swar, trim_ows,
    uri::{self, HostKind},
    write_u64_sink, ByteSink, KnownHeader,
};

doc_enum! { /// Error returned when parsing or encoding `Origin` or `Access-Control-*` CORS headers.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum CorsError {
    Empty => "CORS header value was empty."; InvalidOrigin => "`Origin` header value violated RFC 6454 / Fetch syntax.";
    InvalidMethod => "CORS method token was empty or contained non-`tchar` bytes."; InvalidHeaderName => "CORS header name was empty or contained non-`tchar` bytes.";
    InvalidCredentials => "`Access-Control-Allow-Credentials` value was not exact case-sensitive `true`."; InvalidMaxAge => "`Access-Control-Max-Age` value was not a valid non-negative decimal integer.";
    Overflow => "Numeric value overflowed `u64` or destination [`ByteSink`] overflowed.";
} }
#[doc = "Parsed RFC 6454 / Fetch `Origin` header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    #[doc = "Serialized opaque origin (`null`)."]
    Null,
    #[doc = "Validated `(scheme, host, host_kind, port)` origin tuple."]
    Tuple {
        #[doc = "Validated RFC 3986 URI scheme (e.g. `b\"https\"`)."]
        scheme: &'a [u8],
        #[doc = "Validated host slice (includes brackets for [`HostKind::Ipv6`])."]
        host: &'a [u8],
        #[doc = "Classification of `host`."]
        host_kind: HostKind,
        #[doc = "Optional explicit TCP port (`None` when omitted)."]
        port: Option<u16>,
    },
}
#[doc = "Parsed `Access-Control-Allow-Origin` response header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessControlAllowOrigin<'a> {
    #[doc = "Wildcard `*`."]
    Any,
    #[doc = "Literal `null`."]
    Null,
    #[doc = "Exact validated [`Origin`] tuple."]
    Origin(Origin<'a>),
}
#[doc = "Compact `Copy` classification of an HTTP method token for CORS headers."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CorsMethod<'a> {
    #[doc = "`GET`"]
    Get,
    #[doc = "`HEAD`"]
    Head,
    #[doc = "`POST`"]
    Post,
    #[doc = "`PUT`"]
    Put,
    #[doc = "`DELETE`"]
    Delete,
    #[doc = "`CONNECT`"]
    Connect,
    #[doc = "`OPTIONS`"]
    Options,
    #[doc = "`TRACE`"]
    Trace,
    #[doc = "`PATCH`"]
    Patch,
    #[doc = "Validated custom RFC 9110 `tchar` method token."]
    Other(&'a [u8]),
}
#[doc = "O(1) bitmask over the 9 standard RFC 9110 / RFC 5789 HTTP methods."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CorsMethodMask(u16);
#[doc = "Parsed `Access-Control-Allow-Methods` response header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsMethods<'a> {
    #[doc = "Wildcard `*`."]
    Any,
    #[doc = "Validated comma-separated method list with O(1) standard-method bitmask."]
    List {
        #[doc = "Trimmed validated raw header slice."]
        raw: &'a [u8],
        #[doc = "Bitmask of standard methods observed in the list."]
        standard: CorsMethodMask,
        #[doc = "Whether any custom non-standard method token appeared in the list."]
        has_custom: bool,
    },
}
#[doc = "Zero-copy iterator over validated method tokens in a CORS method list."]
#[derive(Clone, Debug)]
pub struct CorsMethodIter<'a> {
    rest: &'a [u8],
}
#[doc = "O(1) bitmask over all [`KnownHeader`] variants."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KnownHeaderMask(u128);
#[doc = "Parsed `Access-Control-Request-Headers` (or non-wildcard CORS header list)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorsRequestHeaders<'a> {
    raw: &'a [u8],
    known: KnownHeaderMask,
    has_custom: bool,
}
#[doc = "Parsed `Access-Control-Allow-Headers` or `Access-Control-Expose-Headers` value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsHeaderList<'a> {
    #[doc = "Wildcard `*`."]
    Any,
    #[doc = "Validated comma-separated header-name list."]
    List(CorsRequestHeaders<'a>),
}
#[doc = "Zero-copy iterator over validated `tchar` header names in a CORS header list."]
#[derive(Clone, Debug)]
pub struct CorsHeaderIter<'a> {
    rest: &'a [u8],
}
impl_error_display!(CorsError { Empty => "empty CORS header value", InvalidOrigin => "invalid Origin header value", InvalidMethod => "invalid CORS method token", InvalidHeaderName => "invalid CORS header name", InvalidCredentials => "invalid Access-Control-Allow-Credentials value", InvalidMaxAge => "invalid Access-Control-Max-Age value", Overflow => "CORS numeric or buffer overflow" });
crate::impl_from_sink_overflow!(CorsError => Overflow);
#[inline(always)]
fn next_comma_tok<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    while !rest.is_empty() {
        let (p, nx) = split_byte_swar(rest, b',');
        *rest = nx.unwrap_or(b"");
        let t = trim_ows(p);
        if !t.is_empty() {
            return Some(t);
        }
    }
    None
}
#[inline(always)]
fn parse_comma_list<'a>(mut rest: &'a [u8], mut on_tok: impl FnMut(&'a [u8]) -> Result<(), CorsError>) -> Result<(), CorsError> {
    loop {
        let (p, nx) = split_byte_swar(rest, b',');
        on_tok(trim_ows(p))?;
        match nx {
            Some(r) => rest = r,
            None => return Ok(()),
        }
    }
}
#[inline]
fn write_comma_list<T>(items: impl IntoIterator<Item = T>, out: &mut dyn ByteSink, mut write_one: impl FnMut(T, &mut dyn ByteSink) -> Result<(), CorsError>) -> Result<usize, CorsError> {
    write_atomic(out, |s| {
        let mut first = true;
        for item in items {
            if !first {
                s.try_extend_from_slice(b", ")?;
            }
            first = false;
            write_one(item, s)?;
        }
        ensure!(!first, CorsError::Empty);
        Ok(())
    })
}
impl<'a> Origin<'a> {
    #[inline]
    fn parse_tuple_trimmed(s: &'a [u8]) -> Result<Self, CorsError> {
        let (scheme, auth) = if let Some(sl) = uri::fast_http_scheme_len(s) {
            (&s[..sl], &s[sl + 3..])
        } else {
            let col = s.iter().position(|&b| b == b':').ok_or(CorsError::InvalidOrigin)?;
            ensure!(s.get(col..col + 3) == Some(b"://") && uri::scheme_valid(&s[..col]), CorsError::InvalidOrigin);
            (&s[..col], &s[col + 3..])
        };
        let parsed = uri::parse_authority_no_empty_port(auth).ok_or(CorsError::InvalidOrigin)?;
        Ok(Self::Tuple { scheme, host: parsed.host_slice(auth), host_kind: parsed.kind(), port: parsed.port() })
    }
    #[inline]
    fn parse_trimmed(s: &'a [u8]) -> Result<Self, CorsError> {
        ensure!(!s.is_empty(), CorsError::Empty);
        if s == b"null" {
            Ok(Self::Null)
        } else {
            Self::parse_tuple_trimmed(s)
        }
    }
    #[doc = "Parses an RFC 6454 / Fetch `Origin` header value (`null` or `scheme://host[:port]`)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        Self::parse_trimmed(trim_ows(input))
    }
    #[inline]
    fn write_tuple_bytes(scheme: &[u8], host: &[u8], port: Option<u16>, s: &mut dyn ByteSink) -> Result<(), CorsError> {
        let mut pbuf = [0u8; 6];
        let plen = if let Some(p) = port {
            pbuf[0] = b':';
            1 + crate::_swar::write_u64_slice(p as u64, &mut pbuf[1..]).unwrap_or(0)
        } else {
            0
        };
        let total = scheme.len() + 3 + host.len() + plen;
        if !s.claim_is_zero_fill()
            && let Some(dst) = s.try_claim_slice(total)
        {
            dst[..scheme.len()].copy_from_slice(scheme);
            dst[scheme.len()..scheme.len() + 3].copy_from_slice(b"://");
            let h0 = scheme.len() + 3;
            dst[h0..h0 + host.len()].copy_from_slice(host);
            if plen > 0 {
                dst[h0 + host.len()..].copy_from_slice(&pbuf[..plen]);
            }
            return Ok(());
        }
        if total <= 128 {
            let mut stage = [0u8; 128];
            stage[..scheme.len()].copy_from_slice(scheme);
            stage[scheme.len()..scheme.len() + 3].copy_from_slice(b"://");
            let h0 = scheme.len() + 3;
            stage[h0..h0 + host.len()].copy_from_slice(host);
            if plen > 0 {
                stage[h0 + host.len()..total].copy_from_slice(&pbuf[..plen]);
            }
            s.try_extend_from_slice(&stage[..total])?;
            return Ok(());
        }
        if s.is_unbounded() {
            s.reserve(total);
        }
        s.try_extend_from_slice(scheme)?;
        s.try_extend_from_slice(b"://")?;
        s.try_extend_from_slice(host)?;
        if plen > 0 {
            s.try_extend_from_slice(&pbuf[..plen])?;
        }
        Ok(())
    }
    #[inline]
    fn write_into(&self, s: &mut dyn ByteSink) -> Result<(), CorsError> {
        match *self {
            Self::Null => Ok(s.try_extend_from_slice(b"null")?),
            Self::Tuple { scheme, host, host_kind, port } => {
                ensure!(scheme == b"https" || scheme == b"http" || uri::scheme_valid(scheme), CorsError::InvalidOrigin);
                let host_ok = match host_kind {
                    HostKind::Ipv4 if uri::_fast_canonical_ipv4(host) => true,
                    HostKind::Ipv6 if host.len() >= 4 && host[0] == b'[' && host[host.len() - 1] == b']' && uri::is_bare_ipv6(&host[1..host.len() - 1]) => true,
                    _ => uri::parse_authority_no_empty_port(host).is_some_and(|a| a.host_slice(host).len() == host.len() && a.port().is_none()),
                };
                ensure!(host_ok, CorsError::InvalidOrigin);
                Self::write_tuple_bytes(scheme, host, port, s)
            }
        }
    }
    #[doc = "Transactionally serializes this [`Origin`] into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| self.write_into(s))
    }
}
#[doc = "Parses an RFC 6454 / Fetch `Origin` header value."]
#[inline]
pub fn parse_origin(input: &[u8]) -> Result<Origin<'_>, CorsError> {
    Origin::parse(input)
}
impl<'a> AccessControlAllowOrigin<'a> {
    #[doc = "Parses an `Access-Control-Allow-Origin` header value (`*`, `null`, or exact origin tuple)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        if s == b"*" {
            Ok(Self::Any)
        } else if s == b"null" {
            Ok(Self::Null)
        } else {
            Ok(Self::Origin(Origin::parse_tuple_trimmed(s)?))
        }
    }
    #[doc = "Transactionally serializes this `Access-Control-Allow-Origin` value into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| match *self {
            Self::Any => Ok(s.try_push(b'*')?),
            Self::Null => Ok(s.try_extend_from_slice(b"null")?),
            Self::Origin(orig) => orig.write_into(s),
        })
    }
}
#[doc = "Parses an `Access-Control-Allow-Origin` header value."]
#[inline]
pub fn parse_allow_origin(input: &[u8]) -> Result<AccessControlAllowOrigin<'_>, CorsError> {
    AccessControlAllowOrigin::parse(input)
}
#[doc = "Parses `Access-Control-Allow-Credentials`, accepting only strict case-sensitive `true`."]
#[inline]
pub fn parse_allow_credentials(input: &[u8]) -> Result<bool, CorsError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), CorsError::Empty);
    ensure!(s == b"true", CorsError::InvalidCredentials);
    Ok(true)
}
#[doc = "Transactionally encodes `Access-Control-Allow-Credentials` (`true` only per Fetch spec)."]
#[inline]
pub fn encode_allow_credentials<S: ByteSink + ?Sized>(allow: bool, out: &mut S) -> Result<usize, CorsError> {
    ensure!(allow, CorsError::InvalidCredentials);
    write_atomic(out, |s| Ok(s.try_extend_from_slice(b"true")?))
}
#[doc = "Parses `Access-Control-Max-Age` as a checked non-negative decimal `u64` (seconds)."]
#[inline]
pub fn parse_max_age(input: &[u8]) -> Result<u64, CorsError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), CorsError::Empty);
    crate::parse_u64_decimal(s, CorsError::InvalidMaxAge, CorsError::Overflow)
}
#[doc = "Transactionally encodes `Access-Control-Max-Age` seconds into `out`."]
#[inline]
pub fn encode_max_age<S: ByteSink + ?Sized>(seconds: u64, out: &mut S) -> Result<usize, CorsError> {
    write_atomic(out, |s| Ok(write_u64_sink(seconds, s)?))
}
impl<'a> CorsMethod<'a> {
    #[inline]
    fn classify_token(s: &'a [u8]) -> Self {
        match s {
            b"GET" => Self::Get,
            b"PUT" => Self::Put,
            b"HEAD" => Self::Head,
            b"POST" => Self::Post,
            b"TRACE" => Self::Trace,
            b"PATCH" => Self::Patch,
            b"DELETE" => Self::Delete,
            b"CONNECT" => Self::Connect,
            b"OPTIONS" => Self::Options,
            _ => Self::Other(s),
        }
    }
    #[doc = "Parses an `Access-Control-Request-Method` (or single CORS method) token in O(1) time."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        let m = Self::classify_token(s);
        if matches!(m, Self::Other(_)) {
            ensure!(is_tchar(s), CorsError::InvalidMethod);
        }
        Ok(m)
    }
    #[doc = "Returns the wire byte representation of this method."]
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Self::Get => b"GET",
            Self::Head => b"HEAD",
            Self::Post => b"POST",
            Self::Put => b"PUT",
            Self::Delete => b"DELETE",
            Self::Connect => b"CONNECT",
            Self::Options => b"OPTIONS",
            Self::Trace => b"TRACE",
            Self::Patch => b"PATCH",
            Self::Other(s) => s,
        }
    }
    #[doc = "Returns the single-bit mask for standard methods, or `0` for [`Self::Other`]."]
    #[inline]
    pub const fn bit(&self) -> u16 {
        match *self {
            Self::Get => 1,
            Self::Head => 2,
            Self::Post => 4,
            Self::Put => 8,
            Self::Delete => 16,
            Self::Connect => 32,
            Self::Options => 64,
            Self::Trace => 128,
            Self::Patch => 256,
            Self::Other(_) => 0,
        }
    }
    #[doc = "Transactionally encodes this method into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        let b = self.as_bytes();
        if matches!(*self, Self::Other(_)) {
            ensure!(is_tchar(b), CorsError::InvalidMethod);
        }
        write_atomic(out, |s| Ok(s.try_extend_from_slice(b)?))
    }
}
#[doc = "Parses an `Access-Control-Request-Method` header value."]
#[inline]
pub fn parse_request_method(input: &[u8]) -> Result<CorsMethod<'_>, CorsError> {
    CorsMethod::parse(input)
}
impl CorsMethodMask {
    #[doc = "Empty method mask."]
    pub const EMPTY: Self = Self(0);
    #[doc = "Bitmask containing all 9 standard RFC 9110 / RFC 5789 methods."]
    pub const ALL_STANDARD: Self = Self((1 << 9) - 1);
    #[doc = "Inserts a standard method into the mask (no-op for [`CorsMethod::Other`])."]
    #[inline(always)]
    pub fn insert(&mut self, method: CorsMethod<'_>) {
        self.0 |= method.bit();
    }
    #[doc = "Returns `true` in O(1) if `method` is a standard method present in this mask."]
    #[inline(always)]
    pub const fn contains(self, method: CorsMethod<'_>) -> bool {
        let b = method.bit();
        b != 0 && (self.0 & b) != 0
    }
    #[doc = "Returns `true` if no standard methods are set."]
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[doc = "Returns the raw `u16` bitmask."]
    #[inline(always)]
    pub const fn bits(self) -> u16 {
        self.0
    }
}
impl<'a> Iterator for CorsMethodIter<'a> {
    type Item = CorsMethod<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        next_comma_tok(&mut self.rest).map(CorsMethod::classify_token)
    }
}
impl core::iter::FusedIterator for CorsMethodIter<'_> {}
impl<'a> CorsMethods<'a> {
    #[doc = "Parses `Access-Control-Allow-Methods` (`*` or comma-separated method tokens)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        if s == b"*" {
            return Ok(Self::Any);
        }
        let (mut standard, mut has_custom) = (CorsMethodMask::EMPTY, false);
        parse_comma_list(s, |tok| {
            let bit = CorsMethod::classify_token(tok).bit();
            if bit != 0 {
                standard.0 |= bit;
            } else {
                ensure!(is_tchar(tok) && tok != b"*", CorsError::InvalidMethod);
                has_custom = true;
            }
            Ok(())
        })?;
        Ok(Self::List { raw: s, standard, has_custom })
    }
    #[doc = "Returns `true` if `method` is allowed (O(1) for wildcard and standard methods)."]
    #[inline]
    pub fn allows(&self, method: CorsMethod<'_>) -> bool {
        match *self {
            Self::Any => true,
            Self::List { standard, has_custom, .. } => {
                if method.bit() != 0 {
                    standard.contains(method)
                } else {
                    has_custom && self.iter().any(|m| m == method)
                }
            }
        }
    }
    #[doc = "Returns a zero-copy iterator over the parsed methods (empty for [`Self::Any`])."]
    #[inline]
    pub const fn iter(&self) -> CorsMethodIter<'a> {
        match *self {
            Self::Any => CorsMethodIter { rest: b"" },
            Self::List { raw, .. } => CorsMethodIter { rest: raw },
        }
    }
    #[doc = "Transactionally encodes this `Access-Control-Allow-Methods` value into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        match *self {
            Self::Any => write_atomic(out, |s| Ok(s.try_push(b'*')?)),
            Self::List { raw, .. } => {
                if out.is_unbounded() {
                    out.reserve(raw.len());
                }
                write_comma_list(self.iter(), &mut crate::sink::DynSinkRef(out), |m, s| {
                    bail_if!(matches!(m, CorsMethod::Other(b"*")), CorsError::InvalidMethod);
                    m.encode(s)?;
                    Ok(())
                })
            }
        }
    }
}
#[doc = "Parses an `Access-Control-Allow-Methods` header value."]
#[inline]
pub fn parse_allow_methods(input: &[u8]) -> Result<CorsMethods<'_>, CorsError> {
    CorsMethods::parse(input)
}
#[doc = "Transactionally encodes a slice of [`CorsMethod`] values for `Access-Control-Allow-Methods`."]
#[inline]
pub fn encode_allow_methods<S: ByteSink + ?Sized>(methods: &[CorsMethod<'_>], out: &mut S) -> Result<usize, CorsError> {
    if out.is_unbounded() && !methods.is_empty() {
        out.reserve(methods.iter().map(|m| m.as_bytes().len() + 2).sum());
    }
    write_comma_list(methods, &mut crate::sink::DynSinkRef(out), |m, s| {
        bail_if!(matches!(*m, CorsMethod::Other(b"*")) && methods.len() > 1, CorsError::InvalidMethod);
        m.encode(s)?;
        Ok(())
    })
}
impl KnownHeaderMask {
    #[doc = "Empty header bitmask."]
    pub const EMPTY: Self = Self(0);
    #[doc = "Inserts `header` into the bitmask in O(1) time."]
    #[inline(always)]
    pub fn insert(&mut self, header: KnownHeader) {
        self.0 |= 1u128 << header.index();
    }
    #[doc = "Returns `true` in O(1) time if `header` is present in the bitmask."]
    #[inline(always)]
    pub const fn contains(self, header: KnownHeader) -> bool {
        (self.0 & (1u128 << header.index())) != 0
    }
    #[doc = "Returns `true` if no known headers are set."]
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[doc = "Returns the full 128-bit mask covering all [`KnownHeader`] variants."]
    #[inline(always)]
    pub const fn bits(self) -> u128 {
        self.0
    }
    #[doc = "Returns the low 64 bits of the mask."]
    #[inline(always)]
    pub const fn bits_u64(self) -> u64 {
        self.0 as u64
    }
}
impl<'a> Iterator for CorsHeaderIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        next_comma_tok(&mut self.rest)
    }
}
impl core::iter::FusedIterator for CorsHeaderIter<'_> {}
impl<'a> CorsRequestHeaders<'a> {
    #[inline]
    fn parse_trimmed(s: &'a [u8]) -> Result<Self, CorsError> {
        let (mut known, mut has_custom) = (KnownHeaderMask::EMPTY, false);
        parse_comma_list(s, |tok| {
            if let Some(kh) = classify_known_header(tok) {
                known.insert(kh);
            } else {
                ensure!(is_tchar(tok) && tok != b"*", CorsError::InvalidHeaderName);
                has_custom = true;
            }
            Ok(())
        })?;
        Ok(Self { raw: s, known, has_custom })
    }
    #[doc = "Parses `Access-Control-Request-Headers` into a zero-copy list and O(1) [`KnownHeaderMask`]."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        Self::parse_trimmed(s)
    }
    #[doc = "Returns the O(1) [`KnownHeaderMask`] of all recognized standard headers in the list."]
    #[inline(always)]
    pub const fn known_mask(&self) -> KnownHeaderMask {
        self.known
    }
    #[doc = "Returns `true` if any custom header outside [`KnownHeader`] appeared in the list."]
    #[inline(always)]
    pub const fn has_custom(&self) -> bool {
        self.has_custom
    }
    #[doc = "Returns `true` in O(1) if `header` appeared in the list."]
    #[inline(always)]
    pub const fn contains_known(&self, header: KnownHeader) -> bool {
        self.known.contains(header)
    }
    #[doc = "Returns `true` if `name` (ASCII case-insensitive) appeared in the list (O(1) for known headers)."]
    #[inline]
    pub fn contains(&self, name: &[u8]) -> bool {
        if let Some(kh) = classify_known_header(name) {
            self.known.contains(kh)
        } else {
            self.has_custom && self.iter().any(|h| crate::eq_ascii_ci_fast(h, name))
        }
    }
    #[doc = "Returns a zero-copy iterator over all validated header name tokens."]
    #[inline]
    pub const fn iter(&self) -> CorsHeaderIter<'a> {
        CorsHeaderIter { rest: self.raw }
    }
    #[doc = "Transactionally serializes this header list into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        if out.is_unbounded() {
            out.reserve(self.raw.len());
        }
        write_comma_list(self.iter(), &mut crate::sink::DynSinkRef(out), |h, s| Ok(s.try_extend_from_slice(h)?))
    }
}
#[doc = "Parses an `Access-Control-Request-Headers` header value."]
#[inline]
pub fn parse_request_headers(input: &[u8]) -> Result<CorsRequestHeaders<'_>, CorsError> {
    CorsRequestHeaders::parse(input)
}
impl<'a> CorsHeaderList<'a> {
    #[doc = "Parses `Access-Control-Allow-Headers` or `Access-Control-Expose-Headers` (`*` or header-name list)."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, CorsError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CorsError::Empty);
        if s == b"*" {
            Ok(Self::Any)
        } else {
            Ok(Self::List(CorsRequestHeaders::parse_trimmed(s)?))
        }
    }
    #[doc = "Returns `true` in O(1) if `header` is allowed/exposed.\n\nPer the Fetch standard, wildcard `*` does not cover `Authorization`."]
    #[inline(always)]
    pub const fn allows_known(&self, header: KnownHeader) -> bool {
        match *self {
            Self::Any => !matches!(header, KnownHeader::Authorization),
            Self::List(ref l) => l.contains_known(header),
        }
    }
    #[doc = "Returns `true` if `name` (ASCII case-insensitive) is allowed/exposed.\n\nPer the Fetch standard, wildcard `*` does not cover `Authorization`."]
    #[inline]
    pub fn allows(&self, name: &[u8]) -> bool {
        match *self {
            Self::Any => !crate::eq_ascii_ci_fast(name, b"authorization"),
            Self::List(ref l) => l.contains(name),
        }
    }
    #[doc = "Returns a zero-copy iterator over the listed header names (empty for [`Self::Any`])."]
    #[inline]
    pub const fn iter(&self) -> CorsHeaderIter<'a> {
        match *self {
            Self::Any => CorsHeaderIter { rest: b"" },
            Self::List(ref l) => l.iter(),
        }
    }
    #[doc = "Transactionally serializes this header list into `out`."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CorsError> {
        write_atomic(out, |s| match *self {
            Self::Any => Ok(s.try_push(b'*')?),
            Self::List(ref l) => {
                l.encode(s)?;
                Ok(())
            }
        })
    }
}
#[doc = "Parses an `Access-Control-Allow-Headers` header value."]
#[inline]
pub fn parse_allow_headers(input: &[u8]) -> Result<CorsHeaderList<'_>, CorsError> {
    CorsHeaderList::parse(input)
}
#[doc = "Parses an `Access-Control-Expose-Headers` header value."]
#[inline]
pub fn parse_expose_headers(input: &[u8]) -> Result<CorsHeaderList<'_>, CorsError> {
    CorsHeaderList::parse(input)
}
#[doc = "Transactionally encodes a slice of header names for `Access-Control-Request-Headers`, `Access-Control-Allow-Headers`, or `Access-Control-Expose-Headers`."]
#[inline]
pub fn encode_header_names<S: ByteSink + ?Sized>(names: &[&[u8]], out: &mut S) -> Result<usize, CorsError> {
    if out.is_unbounded() && !names.is_empty() {
        out.reserve(names.iter().map(|n| n.len() + 2).sum());
    }
    write_comma_list(names, &mut crate::sink::DynSinkRef(out), |&name, s| {
        ensure!(is_tchar(name) && !(name == b"*" && names.len() > 1), CorsError::InvalidHeaderName);
        Ok(s.try_extend_from_slice(name)?)
    })
}

#[doc = "Origin matching rule for [`CorsPolicy`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsAllowedOrigins<'a> {
    #[doc = "Allow any valid origin (`Access-Control-Allow-Origin: *`, rejected when credentials are enabled)."]
    Any,
    #[doc = "Allow a single exact origin (e.g. `b\"https://app.example.com\"`)."]
    Exact(&'a [u8]),
    #[doc = "Allow any origin present in the provided list."]
    List(&'a [&'a [u8]]),
}
crate::doc_err_enum! { /// Reason a CORS actual or preflight request was rejected by [`CorsPolicy`].
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum CorsRejectReason {
        MissingOrigin => "Request lacked an `Origin` header.", "missing Origin header";
        InvalidOrigin => "`Origin` header failed RFC 6454 / Fetch validation.", "invalid Origin header";
        OriginNotAllowed => "Request `Origin` is not permitted by the policy.", "Origin not allowed by CORS policy";
        WildcardWithCredentials => "Policy misconfiguration: wildcard `*` origin cannot be combined with `allow_credentials`.", "wildcard Origin cannot be used with credentials";
        MissingRequestMethod => "Preflight request lacked `Access-Control-Request-Method`.", "missing Access-Control-Request-Method header";
        InvalidRequestMethod => "`Access-Control-Request-Method` was not a valid HTTP method token.", "invalid Access-Control-Request-Method header";
        MethodNotAllowed => "Requested method is not permitted by the policy.", "requested method not allowed by CORS policy";
        InvalidRequestHeaders => "`Access-Control-Request-Headers` contained invalid header name syntax.", "invalid Access-Control-Request-Headers header";
        HeaderNotAllowed => "One or more requested headers are not permitted by the policy.", "requested header not allowed by CORS policy";
        InvalidRequestPrivateNetwork => "`Access-Control-Request-Private-Network` value was not exact case-sensitive `true`.", "invalid Access-Control-Request-Private-Network header";
        PrivateNetworkNotAllowed => "Private Network Access preflight request is not permitted by the policy.", "private network access not allowed by CORS policy";
    }
}
const CORS_ORIGIN_TAB: usize = 256;
const CORS_ORIGIN_MAX: usize = 192;
const CORS_HEADER_TAB: usize = 128;
const CORS_HEADER_MASK: usize = CORS_HEADER_TAB - 1;
const CORS_HEADER_MAX: usize = 96;
#[inline(always)]
const fn bloom_bits_ci(s: &[u8], seed: u64) -> u64 {
    let h = crate::hash_bytes_wy::<true>(s, seed);
    (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63))
}
#[inline(always)]
const fn eq_ascii_ci_const(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if !a[i].eq_ignore_ascii_case(&b[i]) {
            return false;
        }
        i += 1;
    }
    true
}
#[inline(always)]
const fn derive_list_seed(items: &[&[u8]], salt: u64) -> u64 {
    let mut s = crate::_swar::splitmix64(salt ^ (items.len() as u64));
    if !items.is_empty() {
        s = crate::_swar::splitmix64(s ^ crate::hash_bytes_wy::<true>(items[0], s));
        s = crate::_swar::splitmix64(s ^ crate::hash_bytes_wy::<true>(items[items.len() - 1], s));
    }
    s | 1
}
const fn build_origin_bloom(list: &[&[u8]], seed: u64) -> u64 {
    let mut bloom = 0u64;
    let mut i = 0usize;
    while i < list.len() {
        bloom |= bloom_bits_ci(list[i], seed);
        i += 1;
    }
    bloom
}
const fn insert_ci_slot<const TAB: usize>(tab: &mut [u8; TAB], list: &[&[u8]], idx: usize, seed: u64, mask: usize) -> Option<usize> {
    let a = list[idx];
    let mut slot = (crate::hash_bytes_wy::<true>(a, seed) as usize) & mask;
    while tab[slot] != 0 {
        if eq_ascii_ci_const(list[(tab[slot] - 1) as usize], a) {
            return None;
        }
        slot = (slot + 1) & mask;
    }
    Some(slot)
}
const CORS_ORIGIN_SMALL_TAB: usize = 128;
const CORS_ORIGIN_SMALL_MAX: usize = 96;
const fn build_origin_index_tab<const TAB: usize>(list: &[&[u8]], seed: u64) -> [u8; TAB] {
    let mut tab = [0u8; TAB];
    let mask = TAB - 1;
    let mut i = 0usize;
    while i < list.len() {
        if let Some(slot) = insert_ci_slot(&mut tab, list, i, seed, mask) {
            tab[slot] = (i + 1) as u8;
        }
        i += 1;
    }
    tab
}
const fn build_header_meta(headers: &[&[u8]], seed: u64) -> (KnownHeaderMask, u64, bool) {
    let (mut known_bits, mut custom_bloom, mut has_custom, mut i) = (0u128, 0u64, false, 0usize);
    while i < headers.len() {
        let a = headers[i];
        match crate::known_header::classify_known_header_const(a) {
            Some(kh) => known_bits |= 1u128 << kh.index(),
            None => {
                has_custom = true;
                custom_bloom |= bloom_bits_ci(a, seed);
            }
        }
        i += 1;
    }
    (KnownHeaderMask(known_bits), custom_bloom, has_custom)
}
const fn build_header_index(headers: &[&[u8]], seed: u64) -> ([u8; CORS_HEADER_TAB], bool) {
    let (mut has_custom, mut tab, mut indexed, mut custom_count, mut i) = (false, [0u8; CORS_HEADER_TAB], headers.len() <= u8::MAX as usize, 0usize, 0usize);
    while i < headers.len() {
        if crate::known_header::classify_known_header_const(headers[i]).is_none() {
            has_custom = true;
            if indexed && let Some(slot) = insert_ci_slot(&mut tab, headers, i, seed, CORS_HEADER_MASK) {
                if custom_count < CORS_HEADER_MAX {
                    tab[slot] = (i + 1) as u8;
                    custom_count += 1;
                } else {
                    indexed = false;
                }
            }
        }
        i += 1;
    }
    (tab, indexed && has_custom)
}
#[cfg(feature = "alloc")]
fn build_dynamic_ci_index(list: &[&[u8]], include: impl Fn(&[u8]) -> bool) -> Option<crate::arena::IndexTable> {
    if list.is_empty() || list.len() >= u32::MAX as usize {
        return None;
    }
    let count = list.iter().filter(|&&item| include(item)).count();
    if count == 0 {
        return None;
    }
    let cap = count.checked_mul(2)?.checked_next_power_of_two()?;
    let seed = crate::_swar::next_intmap_seed();
    let mut tab = crate::arena::IndexTable::with_capacity(cap, seed);
    for (idx, &item) in list.iter().enumerate() {
        if include(item) {
            let h = crate::hash_bytes_wy::<true>(item, seed);
            let _ = tab.insert(h, idx, |i| crate::eq_ascii_ci_fast(list[i], item));
        }
    }
    Some(tab)
}
#[doc = "Response header directives produced by [`CorsPolicy::evaluate_actual`] or [`CorsPolicy::evaluate_preflight`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorsDecision<'a> {
    #[doc = "Value to emit for `Access-Control-Allow-Origin`."]
    pub allow_origin: AccessControlAllowOrigin<'a>,
    #[doc = "Whether to emit `Access-Control-Allow-Credentials: true`."]
    pub allow_credentials: bool,
    #[doc = "Whether `Vary: Origin` must be emitted (always `true` unless `allow_origin` is `Any`)."]
    pub vary_origin: bool,
    #[doc = "Allowed methods mask (populated for preflight decisions)."]
    pub allow_methods: CorsMethodMask,
    #[doc = "Optional `Access-Control-Max-Age` in seconds (populated for preflight decisions)."]
    pub max_age: Option<u64>,
    #[doc = "Explicitly allowed request headers for `Access-Control-Allow-Headers` (populated for preflight decisions)."]
    pub allow_headers: &'a [&'a [u8]],
    #[doc = "Whether to emit `Access-Control-Allow-Headers: *` (populated for preflight decisions)."]
    pub allow_any_header: bool,
    #[doc = "Response headers to emit in `Access-Control-Expose-Headers` (populated for actual response decisions)."]
    pub expose_headers: &'a [&'a [u8]],
    #[doc = "Whether `Vary` must include `Access-Control-Request-Method` (populated for preflight decisions)."]
    pub vary_request_method: bool,
    #[doc = "Whether `Vary` must include `Access-Control-Request-Headers` (populated for preflight decisions)."]
    pub vary_request_headers: bool,
    #[doc = "Whether to emit `Access-Control-Allow-Private-Network: true` (populated for Private Network Access preflight decisions)."]
    pub allow_private_network: bool,
    #[doc = "Whether `Vary` must include `Access-Control-Request-Private-Network` (populated for Private Network Access preflight decisions)."]
    pub vary_request_private_network: bool,
}
static AUTH_HEADER_SLICE: [&[u8]; 1] = [b"Authorization"];
#[cfg(feature = "alloc")]
static VARY_PACKED: ([u8; 858], [(u16, u8); 16]) = {
    const PARTS: [&[u8]; 4] = [b"Origin", b"Access-Control-Request-Method", b"Access-Control-Request-Headers", b"Access-Control-Request-Private-Network"];
    let mut pool = [0u8; 858];
    let mut spans = [(0u16, 0u8); 16];
    let mut pos = 0usize;
    let mut mask = 0usize;
    while mask < 16 {
        let start = pos;
        let mut first = true;
        let mut bit = 0usize;
        while bit < 4 {
            if (mask & (1 << bit)) != 0 {
                if !first {
                    pool[pos] = b',';
                    pool[pos + 1] = b' ';
                    pos += 2;
                }
                first = false;
                let p = PARTS[bit];
                let mut k = 0usize;
                while k < p.len() {
                    pool[pos] = p[k];
                    pos += 1;
                    k += 1;
                }
            }
            bit += 1;
        }
        spans[mask] = (start as u16, (pos - start) as u8);
        mask += 1;
    }
    (pool, spans)
};
#[cfg(feature = "alloc")]
#[inline(always)]
fn vary_lut_slice(mask: usize) -> &'static [u8] {
    let (off, len) = VARY_PACKED.1[mask];
    &VARY_PACKED.0[off as usize..off as usize + len as usize]
}
#[cfg(feature = "alloc")]
#[inline]
fn vary_cors_bit(tok: &[u8]) -> u8 {
    match tok.len() {
        6 if crate::eq_ascii_ci_fast(tok, b"Origin") => 1 << 0,
        29 if crate::eq_ascii_ci_fast(tok, b"Access-Control-Request-Method") => 1 << 1,
        30 if crate::eq_ascii_ci_fast(tok, b"Access-Control-Request-Headers") => 1 << 2,
        38 if crate::eq_ascii_ci_fast(tok, b"Access-Control-Request-Private-Network") => 1 << 3,
        _ => 0,
    }
}
#[cfg(feature = "alloc")]
enum VaryHeapOutcome {
    Star,
    Merged(alloc::vec::Vec<u8>),
}

#[cfg(feature = "alloc")]
struct VarySpillState<'s> {
    prefix: &'s [u8],
    prefix_spans: &'s [(u16, u16)],
    seen_cors_mask: u8,
    seen_bloom: u64,
    vary_mask: usize,
    seed: u64,
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn collect_vary_heap<'a>(state: VarySpillState<'_>, first_tok: Option<&'a [u8]>, mut current_rest: &'a [u8], mut remaining_headers: impl Iterator<Item = &'a [u8]>) -> VaryHeapOutcome {
    let mut seen_cors_mask = state.seen_cors_mask;
    let mut seen_bloom = state.seen_bloom;
    let seed = state.seed;
    let mut merged = alloc::vec::Vec::with_capacity(state.prefix.len().saturating_add(128));
    merged.extend_from_slice(state.prefix);
    let mut spans: alloc::vec::Vec<(usize, usize)> = alloc::vec::Vec::with_capacity(state.prefix_spans.len().saturating_add(16));
    for &(s, e) in state.prefix_spans {
        spans.push((s as usize, e as usize));
    }
    let mut hash_tab = crate::arena::IndexTable::new_seeded(seed);
    let push_tok = |tok: &[u8], merged: &mut alloc::vec::Vec<u8>, spans: &mut alloc::vec::Vec<(usize, usize)>, hash_tab: &mut crate::arena::IndexTable, seen_bloom: &mut u64, seen_cors_mask: &mut u8| -> bool {
        if tok == b"*" {
            return true;
        }
        let h = crate::_swar::hash_bytes_wy::<true>(tok, seed);
        let bloom_bits = (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63));
        let dup = if (*seen_bloom & bloom_bits) != bloom_bits {
            false
        } else if !hash_tab.is_empty() {
            hash_tab
                .find(h, |i| {
                    let (s, e) = spans[i];
                    crate::eq_ascii_ci_fast(&merged[s..e], tok)
                })
                .is_some()
        } else {
            spans.iter().any(|&(s, e)| crate::eq_ascii_ci_fast(&merged[s..e], tok))
        };
        if !dup {
            *seen_bloom |= bloom_bits;
            *seen_cors_mask |= vary_cors_bit(tok);
            if !merged.is_empty() {
                merged.extend_from_slice(b", ");
            }
            let start = merged.len();
            merged.extend_from_slice(tok);
            let idx = spans.len();
            spans.push((start, merged.len()));
            if hash_tab.is_empty() && spans.len() >= 16 {
                *hash_tab = crate::arena::IndexTable::with_capacity(spans.len() * 2, seed);
                for (i, &(s, e)) in spans.iter().enumerate() {
                    let hi = crate::_swar::hash_bytes_wy::<true>(&merged[s..e], seed);
                    let _ = hash_tab.insert(hi, i, |j| {
                        let (sj, ej) = spans[j];
                        crate::eq_ascii_ci_fast(&merged[sj..ej], &merged[s..e])
                    });
                }
            } else if !hash_tab.is_empty() {
                let _ = hash_tab.insert(h, idx, |j| {
                    let (sj, ej) = spans[j];
                    crate::eq_ascii_ci_fast(&merged[sj..ej], tok)
                });
            }
        }
        false
    };
    if let Some(tok) = first_tok
        && push_tok(tok, &mut merged, &mut spans, &mut hash_tab, &mut seen_bloom, &mut seen_cors_mask)
    {
        return VaryHeapOutcome::Star;
    }
    loop {
        while let Some(tok) = next_comma_tok(&mut current_rest) {
            if push_tok(tok, &mut merged, &mut spans, &mut hash_tab, &mut seen_bloom, &mut seen_cors_mask) {
                return VaryHeapOutcome::Star;
            }
        }
        let Some(next_raw) = remaining_headers.next() else {
            break;
        };
        current_rest = next_raw;
    }
    let missing_cors = (state.vary_mask as u8) & !seen_cors_mask;
    if missing_cors != 0 {
        if !merged.is_empty() {
            merged.extend_from_slice(b", ");
        }
        merged.extend_from_slice(vary_lut_slice(missing_cors as usize));
    }
    VaryHeapOutcome::Merged(merged)
}

#[cfg(feature = "alloc")]
fn apply_vary_headers(headers: &mut crate::HeaderMap, vary_mask: usize) -> Result<(), crate::SecureError> {
    if vary_mask == 0 {
        return Ok(());
    }
    if !headers.contains_key(KnownHeader::Vary) {
        return headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, vary_lut_slice(vary_mask), true);
    }
    let seed = crate::_swar::next_intmap_seed();
    let mut stack_buf = [0u8; 256];
    let mut stack_len = 0usize;
    let mut stack_spans = [(0u16, 0u16); 16];
    let mut span_len = 0usize;
    let mut vary_count = 0usize;
    let mut first_raw_exact_star = false;
    let mut first_raw_len = 0usize;
    let mut first_raw_eq_stack = false;
    let mut seen_cors_mask = 0u8;
    let mut seen_bloom = 0u64;
    let mut existing_has_star = false;
    let mut has_dup = false;
    let mut heap_outcome: Option<VaryHeapOutcome> = None;
    {
        let mut iter = headers.get_all(KnownHeader::Vary);
        let mut first_raw: &[u8] = b"";
        while let Some(raw) = iter.next() {
            vary_count += 1;
            if vary_count == 1 {
                first_raw = raw;
                first_raw_len = raw.len();
                if trim_ows(raw) == b"*" {
                    first_raw_exact_star = true;
                    existing_has_star = true;
                    break;
                }
            }
            let mut rest = raw;
            while let Some(tok) = next_comma_tok(&mut rest) {
                if tok == b"*" {
                    existing_has_star = true;
                    break;
                }
                let h = crate::_swar::hash_bytes_wy::<true>(tok, seed);
                let bloom_bits = (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63));
                let dup = (seen_bloom & bloom_bits) == bloom_bits && stack_spans[..span_len].iter().any(|&(s, e)| crate::eq_ascii_ci_fast(&stack_buf[s as usize..e as usize], tok));
                if dup {
                    has_dup = true;
                } else {
                    let sep = usize::from(stack_len > 0) * 2;
                    if span_len >= stack_spans.len() || stack_len + sep + tok.len() > stack_buf.len() {
                        let spill = VarySpillState { prefix: &stack_buf[..stack_len], prefix_spans: &stack_spans[..span_len], seen_cors_mask, seen_bloom, vary_mask, seed };
                        heap_outcome = Some(collect_vary_heap(spill, Some(tok), rest, &mut iter));
                        break;
                    }
                    seen_bloom |= bloom_bits;
                    seen_cors_mask |= vary_cors_bit(tok);
                    if sep != 0 {
                        stack_buf[stack_len] = b',';
                        stack_buf[stack_len + 1] = b' ';
                        stack_len += 2;
                    }
                    let start = stack_len;
                    stack_buf[start..start + tok.len()].copy_from_slice(tok);
                    stack_len += tok.len();
                    stack_spans[span_len] = (start as u16, stack_len as u16);
                    span_len += 1;
                }
            }
            if existing_has_star || heap_outcome.is_some() {
                break;
            }
        }
        if !existing_has_star && heap_outcome.is_none() && vary_count == 1 && !has_dup && first_raw_len == stack_len {
            first_raw_eq_stack = first_raw == &stack_buf[..stack_len];
        }
    }
    if let Some(outcome) = heap_outcome {
        return match outcome {
            VaryHeapOutcome::Star => headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, b"*", true),
            VaryHeapOutcome::Merged(merged) if merged.is_empty() => Ok(()),
            VaryHeapOutcome::Merged(merged) => headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, &merged, true),
        };
    }
    if existing_has_star {
        if vary_count == 1 && first_raw_exact_star && headers.get_all(KnownHeader::Vary).nth(1).is_none() {
            return Ok(());
        }
        return headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, b"*", true);
    }
    let missing_cors = (vary_mask as u8) & !seen_cors_mask;
    if missing_cors == 0 {
        if stack_len == 0 || (vary_count == 1 && !has_dup && first_raw_eq_stack) {
            return Ok(());
        }
        return headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, &stack_buf[..stack_len], true);
    }
    let extra = vary_lut_slice(missing_cors as usize);
    let sep = usize::from(stack_len > 0) * 2;
    if stack_len + sep + extra.len() > stack_buf.len() {
        let mut merged = alloc::vec::Vec::with_capacity(stack_len + sep + extra.len());
        merged.extend_from_slice(&stack_buf[..stack_len]);
        if sep != 0 {
            merged.extend_from_slice(b", ");
        }
        merged.extend_from_slice(extra);
        return headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, &merged, true);
    }
    if sep != 0 {
        stack_buf[stack_len] = b',';
        stack_buf[stack_len + 1] = b' ';
        stack_len += 2;
    }
    stack_buf[stack_len..stack_len + extra.len()].copy_from_slice(extra);
    stack_len += extra.len();
    headers.insert_known_prevalidated_no_compact(KnownHeader::Vary, &stack_buf[..stack_len], true)
}
#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
enum StagedCorsVal {
    Static(&'static [u8]),
    Span(crate::Span),
}
#[cfg(feature = "alloc")]
#[inline]
fn stage_header_list(prefix: Option<&[u8]>, names: &[&[u8]], allow_wildcard_prefix: bool, buf: &mut alloc::vec::Vec<u8>) -> Result<crate::Span, crate::SecureError> {
    let off = buf.len();
    let mut first = true;
    if let Some(p) = prefix {
        buf.extend_from_slice(p);
        first = false;
    }
    for &name in names {
        if !is_tchar(name) || (name == b"*" && (allow_wildcard_prefix || names.len() > 1)) {
            return Err(crate::SecureError::MalformedHeaderValue);
        }
        if !first {
            buf.extend_from_slice(b", ");
        }
        first = false;
        buf.extend_from_slice(name);
    }
    let len = buf.len() - off;
    ensure!(off <= u32::MAX as usize && len <= u32::MAX as usize, crate::SecureError::TooLarge);
    Ok(crate::Span { off: off as u32, len: len as u32 })
}
#[cfg(feature = "alloc")]
#[inline]
fn insert_staged_cors_val(headers: &mut crate::HeaderMap, key: KnownHeader, val: StagedCorsVal) -> Result<(), crate::SecureError> {
    match val {
        StagedCorsVal::Static(bytes) => headers.insert_known_prevalidated_no_compact(key, bytes, true),
        StagedCorsVal::Span(span) => headers.insert_known_staged_no_compact(key, span, true),
    }
}
impl CorsDecision<'_> {
    #[doc = "Writes all CORS response headers (`Access-Control-*` and `Vary`) represented by this decision into `headers`."]
    #[cfg(feature = "alloc")]
    pub fn apply_to_headers(&self, headers: &mut crate::HeaderMap) -> Result<(), crate::SecureError> {
        let saved_buf_len = headers.buf_mut().len();
        let staged = (|| -> Result<(StagedCorsVal, Option<StagedCorsVal>, Option<StagedCorsVal>), crate::SecureError> {
            let origin_val = match self.allow_origin {
                AccessControlAllowOrigin::Any => StagedCorsVal::Static(b"*"),
                AccessControlAllowOrigin::Null => StagedCorsVal::Static(b"null"),
                AccessControlAllowOrigin::Origin(_) => {
                    let off = headers.buf_mut().len();
                    let n = self.allow_origin.encode(headers.buf_mut()).map_err(|_| crate::SecureError::MalformedHeaderValue)?;
                    ensure!(off <= u32::MAX as usize && n <= u32::MAX as usize, crate::SecureError::TooLarge);
                    StagedCorsVal::Span(crate::Span { off: off as u32, len: n as u32 })
                }
            };
            let allow_hdrs_val = if self.allow_any_header {
                match self.allow_headers {
                    [] => Some(StagedCorsVal::Static(b"*")),
                    h if h == AUTH_HEADER_SLICE.as_slice() => Some(StagedCorsVal::Static(b"*, Authorization")),
                    h => Some(StagedCorsVal::Span(stage_header_list(Some(b"*"), h, true, headers.buf_mut())?)),
                }
            } else if !self.allow_headers.is_empty() {
                Some(StagedCorsVal::Span(stage_header_list(None, self.allow_headers, false, headers.buf_mut())?))
            } else {
                None
            };
            let expose_hdrs_val = if !self.expose_headers.is_empty() { Some(StagedCorsVal::Span(stage_header_list(None, self.expose_headers, false, headers.buf_mut())?)) } else { None };
            Ok((origin_val, allow_hdrs_val, expose_hdrs_val))
        })();
        let (origin_val, allow_hdrs_val, expose_hdrs_val) = match staged {
            Ok(vals) => vals,
            Err(e) => {
                headers.buf_mut().truncate(saved_buf_len);
                return Err(e);
            }
        };
        insert_staged_cors_val(headers, KnownHeader::AccessControlAllowOrigin, origin_val)?;
        if self.allow_credentials {
            headers.insert_known_prevalidated_no_compact(KnownHeader::AccessControlAllowCredentials, b"true", true)?;
        }
        if !self.allow_methods.is_empty() {
            static STD: [CorsMethod<'static>; 9] =
                [CorsMethod::Get, CorsMethod::Head, CorsMethod::Post, CorsMethod::Put, CorsMethod::Delete, CorsMethod::Connect, CorsMethod::Options, CorsMethod::Trace, CorsMethod::Patch];
            let mut mstack = [0u8; 64];
            let mut sink = crate::SliceSink::new(&mut mstack);
            for m in STD.iter().copied().filter(|&m| self.allow_methods.contains(m)) {
                if !sink.is_empty() {
                    let _ = sink.try_extend_from_slice(b", ");
                }
                let _ = sink.try_extend_from_slice(m.as_bytes());
            }
            if !sink.is_empty() {
                headers.insert_known_prevalidated_no_compact(KnownHeader::AccessControlAllowMethods, sink.as_slice(), true)?;
            }
        }
        if let Some(val) = allow_hdrs_val {
            insert_staged_cors_val(headers, KnownHeader::AccessControlAllowHeaders, val)?;
        }
        if let Some(val) = expose_hdrs_val {
            insert_staged_cors_val(headers, KnownHeader::AccessControlExposeHeaders, val)?;
        }
        if let Some(age) = self.max_age {
            let mut astack = [0u8; 24];
            let age_len = encode_max_age(age, &mut crate::SliceSink::new(&mut astack)).map_err(|_| crate::SecureError::MalformedHeaderValue)?;
            if age_len != 0 {
                headers.insert_known_prevalidated_no_compact(KnownHeader::AccessControlMaxAge, &astack[..age_len], true)?;
            }
        }
        if self.allow_private_network {
            headers.insert(b"access-control-allow-private-network", b"true")?;
        }
        let vary_mask = (self.vary_origin as usize) | ((self.vary_request_method as usize) << 1) | ((self.vary_request_headers as usize) << 2) | ((self.vary_request_private_network as usize) << 3);
        apply_vary_headers(headers, vary_mask)?;
        headers.maybe_compact();
        Ok(())
    }
}
#[doc = "Zero-allocation Fetch-compliant CORS policy evaluator for actual and preflight requests."]
#[derive(Clone, Copy)]
pub struct CorsPolicy<'a> {
    allowed_origins: CorsAllowedOrigins<'a>,
    allowed_methods: CorsMethodMask,
    allowed_headers: &'a [&'a [u8]],
    expose_headers: &'a [&'a [u8]],
    allowed_known: KnownHeaderMask,
    allowed_custom_bloom: u64,
    origin_bloom: u64,
    origin_seed: u64,
    header_seed: u64,
    allowed_has_custom: bool,
    allow_any_header: bool,
    allow_credentials: bool,
    allow_private_network: bool,
    max_age: Option<u64>,
}
const _: () = assert!(core::mem::size_of::<CorsPolicy<'_>>() <= 200);
impl PartialEq for CorsPolicy<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.allowed_origins == other.allowed_origins
            && self.allowed_methods == other.allowed_methods
            && self.allowed_headers == other.allowed_headers
            && self.expose_headers == other.expose_headers
            && self.allow_any_header == other.allow_any_header
            && self.allow_credentials == other.allow_credentials
            && self.allow_private_network == other.allow_private_network
            && self.max_age == other.max_age
    }
}
impl Eq for CorsPolicy<'_> {}
impl core::fmt::Debug for CorsPolicy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CorsPolicy")
            .field("allowed_origins", &self.allowed_origins)
            .field("allowed_methods", &self.allowed_methods)
            .field("allowed_headers", &self.allowed_headers)
            .field("expose_headers", &self.expose_headers)
            .field("allow_any_header", &self.allow_any_header)
            .field("allow_credentials", &self.allow_credentials)
            .field("allow_private_network", &self.allow_private_network)
            .field("max_age", &self.max_age)
            .finish()
    }
}
#[derive(Clone)]
enum CorsOriginIndex {
    None,
    InlineSmall([u8; CORS_ORIGIN_SMALL_TAB]),
    InlineLarge([u8; CORS_ORIGIN_TAB]),
    #[cfg(feature = "alloc")]
    Dynamic(crate::arena::IndexTable),
}
impl CorsOriginIndex {
    #[inline(always)]
    const fn is_indexed(&self) -> bool {
        !matches!(self, Self::None)
    }
}
#[derive(Clone)]
enum CorsHeaderIndex {
    None,
    Inline([u8; CORS_HEADER_TAB]),
    #[cfg(feature = "alloc")]
    Dynamic(crate::arena::IndexTable),
}
impl CorsHeaderIndex {
    #[inline(always)]
    const fn is_indexed(&self) -> bool {
        !matches!(self, Self::None)
    }
}
#[doc = "Pre-indexed CORS policy with O(1) hash tables for large origin and custom-header allow-lists."]
#[derive(Clone)]
pub struct CompiledCorsPolicy<'a> {
    policy: CorsPolicy<'a>,
    origin_index: CorsOriginIndex,
    header_index: CorsHeaderIndex,
}
impl PartialEq for CompiledCorsPolicy<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.policy == other.policy
    }
}
impl Eq for CompiledCorsPolicy<'_> {}
impl core::fmt::Debug for CompiledCorsPolicy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompiledCorsPolicy").field("policy", &self.policy).field("origin_indexed", &self.origin_index.is_indexed()).field("header_indexed", &self.header_index.is_indexed()).finish()
    }
}
macro_rules! def_cors_setters {
    ($( $(#[$m:meta])* $fn_name:ident ($arg:ident : $ty:ty) => $field:ident = $val:expr ),+ $(,)?) => {
        $(
            $(#[$m])*
            #[inline]
            pub const fn $fn_name(mut self, $arg: $ty) -> Self {
                self.$field = $val;
                self
            }
        )+
    };
}

impl<'a> CorsPolicy<'a> {
    #[doc = "Creates a restrictive CORS policy for `allowed_origins` permitting `GET`, `HEAD`, and `POST` without credentials.\n\nInternal origin and custom-header Bloom/hash seeds are automatically randomized per instance (using `std::collections::hash_map::RandomState` when `std` is enabled). For deterministic seeding or `const` construction, use [`Self::new_with_seed`] or [`Self::with_seed`]."]
    #[inline]
    pub fn new(allowed_origins: CorsAllowedOrigins<'a>) -> Self {
        Self::new_with_seed(allowed_origins, crate::_swar::next_intmap_seed())
    }
    #[doc = "Creates a restrictive CORS policy for `allowed_origins` seeded deterministically with `seed` (usable in `const` contexts)."]
    #[inline]
    pub const fn new_with_seed(allowed_origins: CorsAllowedOrigins<'a>, seed: u64) -> Self {
        let oseed_base = crate::_swar::splitmix64(seed ^ 0x243f_6a88_85a3_08d3) | 1;
        let hseed_base = crate::_swar::splitmix64(seed ^ 0x1319_8a2e_0370_7345) | 1;
        let (origin_seed, origin_bloom) = match allowed_origins {
            CorsAllowedOrigins::List(l) => {
                let oseed = derive_list_seed(l, oseed_base);
                (oseed, build_origin_bloom(l, oseed))
            }
            _ => (oseed_base, 0),
        };
        Self {
            allowed_origins,
            allowed_methods: CorsMethodMask(CorsMethod::Get.bit() | CorsMethod::Head.bit() | CorsMethod::Post.bit()),
            allowed_headers: &[],
            expose_headers: &[],
            allowed_known: KnownHeaderMask::EMPTY,
            allowed_custom_bloom: 0,
            origin_bloom,
            origin_seed,
            header_seed: hseed_base,
            allowed_has_custom: false,
            allow_any_header: false,
            allow_credentials: false,
            allow_private_network: false,
            max_age: None,
        }
    }
    #[doc = "Returns the internal `(origin_seed, header_seed)` pair for diagnostics and testing."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _seeds(&self) -> (u64, u64) {
        (self.origin_seed, self.header_seed)
    }
    #[inline]
    const fn apply_header_meta(&mut self, headers: &'a [&'a [u8]], seed: u64) {
        let (known, bloom, has_custom) = build_header_meta(headers, seed);
        self.allowed_known = known;
        self.allowed_custom_bloom = bloom;
        self.allowed_has_custom = has_custom;
        self.header_seed = seed;
    }
    #[doc = "Re-seeds the internal origin and custom-header Bloom filters and lookup hashes with `seed`."]
    #[inline]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        let oseed = crate::_swar::splitmix64(seed ^ 0x243f_6a88_85a3_08d3) | 1;
        let hseed = crate::_swar::splitmix64(seed ^ 0x1319_8a2e_0370_7345) | 1;
        self.origin_seed = oseed;
        self.header_seed = hseed;
        if let CorsAllowedOrigins::List(l) = self.allowed_origins {
            self.origin_bloom = build_origin_bloom(l, oseed);
        }
        if !self.allowed_headers.is_empty() {
            self.apply_header_meta(self.allowed_headers, hseed);
        }
        self
    }
    def_cors_setters! {
        #[doc = "Sets the permitted standard HTTP methods bitmask."]
        with_methods(methods: CorsMethodMask) => allowed_methods = methods,
        #[doc = "Sets the list of response header names to expose via `Access-Control-Expose-Headers`."]
        with_expose_headers(headers: &'a [&'a [u8]]) => expose_headers = headers,
        #[doc = "Permits any valid requested header (ignored when credentials are enabled unless explicit headers are listed)."]
        with_allow_any_header(allow: bool) => allow_any_header = allow,
        #[doc = "Enables or disables `Access-Control-Allow-Credentials: true`."]
        with_credentials(allow: bool) => allow_credentials = allow,
        #[doc = "Enables or disables Private Network Access (`Access-Control-Allow-Private-Network: true`) for preflight requests with `Access-Control-Request-Private-Network: true`."]
        with_allow_private_network(allow: bool) => allow_private_network = allow,
        #[doc = "Sets the preflight `Access-Control-Max-Age` duration in seconds."]
        with_max_age(seconds: u64) => max_age = Some(seconds),
    }
    #[doc = "Sets the list of permitted request header names (matched ASCII case-insensitively)."]
    #[inline]
    pub const fn with_headers(mut self, headers: &'a [&'a [u8]]) -> Self {
        let seed = derive_list_seed(headers, self.header_seed);
        self.allowed_headers = headers;
        self.apply_header_meta(headers, seed);
        self
    }
    #[doc = "Compiles this policy into a [`CompiledCorsPolicy`] in `const` contexts using fixed-size inline O(1) hash tables (up to 192 origins and 95 custom headers)."]
    #[inline]
    pub const fn compile_const(&self) -> CompiledCorsPolicy<'a> {
        let origin_index = match self.allowed_origins {
            CorsAllowedOrigins::List(l) if l.len() > 4 && l.len() <= CORS_ORIGIN_SMALL_MAX => CorsOriginIndex::InlineSmall(build_origin_index_tab::<CORS_ORIGIN_SMALL_TAB>(l, self.origin_seed)),
            CorsAllowedOrigins::List(l) if l.len() > CORS_ORIGIN_SMALL_MAX && l.len() <= CORS_ORIGIN_MAX => CorsOriginIndex::InlineLarge(build_origin_index_tab::<CORS_ORIGIN_TAB>(l, self.origin_seed)),
            _ => CorsOriginIndex::None,
        };
        let header_index = if self.allowed_has_custom {
            let (tab, ok) = build_header_index(self.allowed_headers, self.header_seed);
            if ok {
                CorsHeaderIndex::Inline(tab)
            } else {
                CorsHeaderIndex::None
            }
        } else {
            CorsHeaderIndex::None
        };
        CompiledCorsPolicy { policy: *self, origin_index, header_index }
    }
    #[doc = "Compiles this policy into a [`CompiledCorsPolicy`] with O(1) origin and custom-header hash tables.\n\nUses fixed-size inline tables for up to 192 origins and 95 custom headers, and dynamically sized power-of-two open-addressing tables when the `alloc` feature is enabled and allowlists exceed the inline limits."]
    #[inline]
    pub fn compile(&self) -> CompiledCorsPolicy<'a> {
        #[cfg(feature = "alloc")]
        let mut compiled = self.compile_const();
        #[cfg(not(feature = "alloc"))]
        let compiled = self.compile_const();
        #[cfg(feature = "alloc")]
        {
            if !compiled.origin_index.is_indexed()
                && let CorsAllowedOrigins::List(l) = self.allowed_origins
                && l.len() > CORS_ORIGIN_MAX
                && let Some(tab) = build_dynamic_ci_index(l, |_| true)
            {
                compiled.origin_index = CorsOriginIndex::Dynamic(tab);
            }
            if self.allowed_has_custom
                && !compiled.header_index.is_indexed()
                && let Some(tab) = build_dynamic_ci_index(self.allowed_headers, |h| classify_known_header(h).is_none())
            {
                compiled.header_index = CorsHeaderIndex::Dynamic(tab);
            }
        }
        compiled
    }
    #[inline]
    fn probe_ci_table<T: Copy>(tab: &[T], list: &[&[u8]], key: &[u8], seed: u64, to_usize: impl Fn(T) -> usize) -> bool {
        let mask = tab.len() - 1;
        let mut slot = (crate::hash_bytes_wy::<true>(key, seed) as usize) & mask;
        loop {
            let e = to_usize(tab[slot]);
            if e == 0 {
                return false;
            }
            if crate::eq_ascii_ci_fast(key, list[e - 1]) {
                return true;
            }
            slot = (slot + 1) & mask;
        }
    }
    #[inline]
    fn bloom_list_contains(list: &[&[u8]], key: &[u8], bloom: u64, seed: u64) -> bool {
        let bits = bloom_bits_ci(key, seed);
        (bloom & bits) == bits && list.iter().any(|a| crate::eq_ascii_ci_fast(key, a))
    }
    #[inline]
    fn origin_list_contains(&self, list: &[&[u8]], trimmed: &[u8]) -> bool {
        Self::bloom_list_contains(list, trimmed, self.origin_bloom, self.origin_seed)
    }
    #[inline]
    fn custom_header_allowed(&self, h: &[u8]) -> bool {
        Self::bloom_list_contains(self.allowed_headers, h, self.allowed_custom_bloom, self.header_seed)
    }
    #[inline]
    fn resolve_origin_with<'b>(&self, origin: Option<&'b [u8]>, origin_contains: impl FnOnce(&[&[u8]], &[u8]) -> bool) -> Result<(AccessControlAllowOrigin<'b>, bool), CorsRejectReason> {
        let trimmed = trim_ows(origin.ok_or(CorsRejectReason::MissingOrigin)?);
        let parsed = Origin::parse_trimmed(trimmed).map_err(|_| CorsRejectReason::InvalidOrigin)?;
        match self.allowed_origins {
            CorsAllowedOrigins::Any => {
                ensure!(!self.allow_credentials, CorsRejectReason::WildcardWithCredentials);
                Ok((AccessControlAllowOrigin::Any, false))
            }
            CorsAllowedOrigins::Exact(a) => {
                ensure!(matches!(parsed, Origin::Tuple { .. }) && crate::eq_ascii_ci_fast(trimmed, a), CorsRejectReason::OriginNotAllowed);
                Ok((AccessControlAllowOrigin::Origin(parsed), true))
            }
            CorsAllowedOrigins::List(l) => {
                ensure!(matches!(parsed, Origin::Tuple { .. }) && origin_contains(l, trimmed), CorsRejectReason::OriginNotAllowed);
                Ok((AccessControlAllowOrigin::Origin(parsed), true))
            }
        }
    }
    #[inline]
    fn evaluate_actual_with<'b>(&self, origin: Option<&'b [u8]>, origin_contains: impl FnOnce(&[&[u8]], &[u8]) -> bool) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        let (allow_origin, vary_origin) = self.resolve_origin_with(origin, origin_contains)?;
        Ok(CorsDecision {
            allow_origin,
            allow_credentials: self.allow_credentials,
            vary_origin,
            allow_methods: CorsMethodMask::EMPTY,
            max_age: None,
            allow_headers: &[],
            allow_any_header: false,
            expose_headers: self.expose_headers,
            vary_request_method: false,
            vary_request_headers: false,
            allow_private_network: false,
            vary_request_private_network: false,
        })
    }
    #[inline]
    fn evaluate_preflight_with<'b>(
        &self, origin: Option<&'b [u8]>, req_method: Option<&'b [u8]>, req_headers: Option<&'b [u8]>, req_private_network: Option<&'b [u8]>, origin_contains: impl FnOnce(&[&[u8]], &[u8]) -> bool,
        mut custom_allowed: impl FnMut(&[u8]) -> bool,
    ) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        let (allow_origin, vary_origin) = self.resolve_origin_with(origin, origin_contains)?;
        let method = CorsMethod::parse(req_method.ok_or(CorsRejectReason::MissingRequestMethod)?).map_err(|_| CorsRejectReason::InvalidRequestMethod)?;
        ensure!(self.allowed_methods.contains(method), CorsRejectReason::MethodNotAllowed);
        let allow_private_network = if let Some(raw_pna) = req_private_network {
            let s = trim_ows(raw_pna);
            ensure!(s == b"true", CorsRejectReason::InvalidRequestPrivateNetwork);
            ensure!(self.allow_private_network, CorsRejectReason::PrivateNetworkNotAllowed);
            true
        } else {
            false
        };
        let emit_any_header = self.allow_any_header && !self.allow_credentials;
        if let Some(raw_hdrs) = req_headers {
            let s = trim_ows(raw_hdrs);
            ensure!(!s.is_empty(), CorsRejectReason::InvalidRequestHeaders);
            let (mut known, mut custom_denied) = (KnownHeaderMask::EMPTY, false);
            parse_comma_list(s, |tok| {
                if let Some(kh) = classify_known_header(tok) {
                    known.insert(kh);
                } else {
                    ensure!(is_tchar(tok) && tok != b"*", CorsError::InvalidHeaderName);
                    if !emit_any_header && !custom_denied && (!self.allowed_has_custom || !custom_allowed(tok)) {
                        custom_denied = true;
                    }
                }
                Ok(())
            })
            .map_err(|_| CorsRejectReason::InvalidRequestHeaders)?;
            if emit_any_header {
                if known.contains(KnownHeader::Authorization) && !self.allowed_known.contains(KnownHeader::Authorization) {
                    return Err(CorsRejectReason::HeaderNotAllowed);
                }
            } else {
                ensure!((known.bits() & !self.allowed_known.bits()) == 0 && !custom_denied, CorsRejectReason::HeaderNotAllowed);
            }
        }
        Ok(CorsDecision {
            allow_origin,
            allow_credentials: self.allow_credentials,
            vary_origin,
            allow_methods: self.allowed_methods,
            max_age: self.max_age,
            allow_headers: if emit_any_header {
                if self.allowed_known.contains(KnownHeader::Authorization) {
                    &AUTH_HEADER_SLICE
                } else {
                    &[]
                }
            } else {
                self.allowed_headers
            },
            allow_any_header: emit_any_header,
            expose_headers: &[],
            vary_request_method: true,
            vary_request_headers: true,
            allow_private_network,
            vary_request_private_network: self.allow_private_network,
        })
    }
    #[doc = "Evaluates an actual (non-preflight) CORS request given its `Origin` header value."]
    #[inline]
    pub fn evaluate_actual<'b>(&self, origin: Option<&'b [u8]>) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.evaluate_actual_with(origin, |l, t| self.origin_list_contains(l, t))
    }
    #[doc = "Evaluates a CORS `OPTIONS` preflight request given its `Origin`, `Access-Control-Request-Method`, and optional `Access-Control-Request-Headers`."]
    #[inline]
    pub fn evaluate_preflight<'b>(&self, origin: Option<&'b [u8]>, req_method: Option<&'b [u8]>, req_headers: Option<&'b [u8]>) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.evaluate_preflight_with(origin, req_method, req_headers, None, |l, t| self.origin_list_contains(l, t), |h| self.custom_header_allowed(h))
    }
    #[doc = "Evaluates a CORS `OPTIONS` preflight request including an optional `Access-Control-Request-Private-Network` header."]
    #[inline]
    pub fn evaluate_preflight_with_pna<'b>(
        &self, origin: Option<&'b [u8]>, req_method: Option<&'b [u8]>, req_headers: Option<&'b [u8]>, req_private_network: Option<&'b [u8]>,
    ) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.evaluate_preflight_with(origin, req_method, req_headers, req_private_network, |l, t| self.origin_list_contains(l, t), |h| self.custom_header_allowed(h))
    }
}
impl<'a> CompiledCorsPolicy<'a> {
    #[doc = "Returns a reference to the underlying [`CorsPolicy`]."]
    #[inline(always)]
    pub const fn policy(&self) -> &CorsPolicy<'a> {
        &self.policy
    }
    #[inline]
    fn origin_list_contains(&self, list: &[&[u8]], trimmed: &[u8]) -> bool {
        match &self.origin_index {
            CorsOriginIndex::InlineSmall(tab) => CorsPolicy::probe_ci_table(tab, list, trimmed, self.policy.origin_seed, |v| v as usize),
            CorsOriginIndex::InlineLarge(tab) => CorsPolicy::probe_ci_table(tab, list, trimmed, self.policy.origin_seed, |v| v as usize),
            #[cfg(feature = "alloc")]
            CorsOriginIndex::Dynamic(tab) => tab.find(crate::hash_bytes_wy::<true>(trimmed, tab.seed()), |i| crate::eq_ascii_ci_fast(trimmed, list[i])).is_some(),
            CorsOriginIndex::None => self.policy.origin_list_contains(list, trimmed),
        }
    }
    #[inline]
    fn custom_header_allowed(&self, h: &[u8]) -> bool {
        match &self.header_index {
            CorsHeaderIndex::Inline(tab) => CorsPolicy::probe_ci_table(tab, self.policy.allowed_headers, h, self.policy.header_seed, |v| v as usize),
            #[cfg(feature = "alloc")]
            CorsHeaderIndex::Dynamic(tab) => tab.find(crate::hash_bytes_wy::<true>(h, tab.seed()), |i| crate::eq_ascii_ci_fast(h, self.policy.allowed_headers[i])).is_some(),
            CorsHeaderIndex::None => self.policy.custom_header_allowed(h),
        }
    }
    #[doc = "Evaluates an actual (non-preflight) CORS request using the pre-compiled lookup tables."]
    #[inline]
    pub fn evaluate_actual<'b>(&self, origin: Option<&'b [u8]>) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.policy.evaluate_actual_with(origin, |l, t| self.origin_list_contains(l, t))
    }
    #[doc = "Evaluates a CORS `OPTIONS` preflight request using the pre-compiled lookup tables."]
    #[inline]
    pub fn evaluate_preflight<'b>(&self, origin: Option<&'b [u8]>, req_method: Option<&'b [u8]>, req_headers: Option<&'b [u8]>) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.policy.evaluate_preflight_with(origin, req_method, req_headers, None, |l, t| self.origin_list_contains(l, t), |h| self.custom_header_allowed(h))
    }
    #[doc = "Evaluates a CORS `OPTIONS` preflight request including `Access-Control-Request-Private-Network` using the pre-compiled lookup tables."]
    #[inline]
    pub fn evaluate_preflight_with_pna<'b>(
        &self, origin: Option<&'b [u8]>, req_method: Option<&'b [u8]>, req_headers: Option<&'b [u8]>, req_private_network: Option<&'b [u8]>,
    ) -> Result<CorsDecision<'b>, CorsRejectReason>
    where
        'a: 'b,
    {
        self.policy.evaluate_preflight_with(origin, req_method, req_headers, req_private_network, |l, t| self.origin_list_contains(l, t), |h| self.custom_header_allowed(h))
    }
}
