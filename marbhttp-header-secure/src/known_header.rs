use crate::{Header, Span};

macro_rules! define_known_headers {
    ($($v:ident => $name:literal),* $(,)?) => {
        /// Standard RFC 9110 HTTP request and response header names for O(1) indexed lookup via [`HeaderIndex`].
        #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum KnownHeader { $(#[doc = concat!("The `", $name, "` header.")] $v,)* }
        impl KnownHeader {
            /// Total number of [`KnownHeader`] variants (`64`).
            pub const COUNT: usize = [$(Self::$v,)*].len();
            /// All [`KnownHeader`] variants in discriminant order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$v,)*];
            const NAMES: [&'static str; Self::COUNT] = [$($name,)*];
            /// Returns the canonical lowercase HTTP header name as a `&'static str`.
            #[inline(always)] pub const fn as_str(self) -> &'static str { Self::NAMES[self as usize] }
            /// Returns the canonical lowercase HTTP header name as a byte slice.
            #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { self.as_str().as_bytes() }
            /// Returns the compact `0..64` table index for this header.
            #[inline(always)] pub const fn index(self) -> usize { self as usize }
        }
        impl core::fmt::Display for KnownHeader { #[inline] fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(self.as_str()) } }
        impl AsRef<str> for KnownHeader { #[inline(always)] fn as_ref(&self) -> &str { self.as_str() } }
        impl AsRef<[u8]> for KnownHeader { #[inline(always)] fn as_ref(&self) -> &[u8] { self.as_bytes() } }
    };
}
define_known_headers! {
    Host => "host", Connection => "connection", ContentLength => "content-length", TransferEncoding => "transfer-encoding",
    Upgrade => "upgrade", Expect => "expect", Http2Settings => "http2-settings", Accept => "accept",
    AcceptCharset => "accept-charset", AcceptEncoding => "accept-encoding", AcceptLanguage => "accept-language", AcceptRanges => "accept-ranges",
    AccessControlAllowCredentials => "access-control-allow-credentials", AccessControlAllowHeaders => "access-control-allow-headers",
    AccessControlAllowMethods => "access-control-allow-methods", AccessControlAllowOrigin => "access-control-allow-origin",
    AccessControlExposeHeaders => "access-control-expose-headers", AccessControlMaxAge => "access-control-max-age",
    AccessControlRequestHeaders => "access-control-request-headers", AccessControlRequestMethod => "access-control-request-method",
    Age => "age", Allow => "allow", AltSvc => "alt-svc", Authorization => "authorization",
    CacheControl => "cache-control", ContentDisposition => "content-disposition", ContentEncoding => "content-encoding",
    ContentLanguage => "content-language", ContentLocation => "content-location", ContentRange => "content-range",
    ContentType => "content-type", Cookie => "cookie", Date => "date", ETag => "etag", Expires => "expires",
    Forwarded => "forwarded", From => "from", IfMatch => "if-match", IfModifiedSince => "if-modified-since",
    IfNoneMatch => "if-none-match", IfRange => "if-range", IfUnmodifiedSince => "if-unmodified-since",
    LastModified => "last-modified", Link => "link", Location => "location", MaxForwards => "max-forwards",
    Origin => "origin", Pragma => "pragma", ProxyAuthenticate => "proxy-authenticate", ProxyAuthorization => "proxy-authorization",
    Range => "range", Referer => "referer", RetryAfter => "retry-after", Server => "server", SetCookie => "set-cookie",
    StrictTransportSecurity => "strict-transport-security", Te => "te", Trailer => "trailer", UserAgent => "user-agent",
    Vary => "vary", Via => "via", WwwAuthenticate => "www-authenticate", XForwardedFor => "x-forwarded-for", XForwardedProto => "x-forwarded-proto",
}

#[inline(always)]
fn eq_known_lower8(a: &[u8], b: &[u8], off: usize) -> bool {
    let (wa, wb) = (u64::from_ne_bytes(a[off..off + 8].try_into().unwrap()), u64::from_ne_bytes(b[off..off + 8].try_into().unwrap()));
    (wa | ((wb & 0x4040_4040_4040_4040) >> 1)) == wb
}

#[inline(always)]
fn eq_known_lower4(a: &[u8], b: &[u8], off: usize) -> bool {
    let (wa, wb) = (u32::from_ne_bytes(a[off..off + 4].try_into().unwrap()), u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()));
    (wa | ((wb & 0x4040_4040) >> 1)) == wb
}

#[inline(always)]
fn eq_known_lower(a: &[u8], b: &[u8]) -> bool {
    let len = b.len();
    if len >= 8 {
        if len <= 16 {
            eq_known_lower8(a, b, 0) & eq_known_lower8(a, b, len - 8)
        } else if len <= 24 {
            eq_known_lower8(a, b, 0) & eq_known_lower8(a, b, 8) & eq_known_lower8(a, b, len - 8)
        } else {
            eq_known_lower8(a, b, 0) & eq_known_lower8(a, b, 8) & eq_known_lower8(a, b, 16) & eq_known_lower8(a, b, len - 8)
        }
    } else if len >= 4 {
        eq_known_lower4(a, b, 0) & eq_known_lower4(a, b, len - 4)
    } else {
        ((a[0] | 0x20) == b[0]) & ((a[1] | 0x20) == b[1]) & ((a[len - 1] | 0x20) == b[len - 1])
    }
}

/// Classifies an HTTP header name into a [`KnownHeader`] in O(1) time (ASCII case-insensitive).
///
/// Uses length-bucketed constant-time candidate selection followed by exact ASCII case-insensitive
/// verification so non-matching names of the same length never produce false positives.
#[inline]
pub fn classify_known_header(name: &[u8]) -> Option<KnownHeader> {
    use KnownHeader::*;
    let cand = match name.len() {
        2 => Te,
        3 => match name[0] | 0x20 {
            b'a' => Age,
            b'v' => Via,
            _ => return None,
        },
        4 => {
            return match u32::from_le_bytes(name[..4].try_into().unwrap()) | 0x2020_2020 {
                x if x == u32::from_le_bytes(*b"host") => Some(Host),
                x if x == u32::from_le_bytes(*b"date") => Some(Date),
                x if x == u32::from_le_bytes(*b"etag") => Some(ETag),
                x if x == u32::from_le_bytes(*b"from") => Some(From),
                x if x == u32::from_le_bytes(*b"link") => Some(Link),
                x if x == u32::from_le_bytes(*b"vary") => Some(Vary),
                _ => None,
            }
        }
        5 => match name[0] | 0x20 {
            b'a' => Allow,
            b'r' => Range,
            _ => return None,
        },
        6 => match name[0] | 0x20 {
            b'a' => Accept,
            b'c' => Cookie,
            b'e' => Expect,
            b'o' => Origin,
            b'p' => Pragma,
            b's' => Server,
            _ => return None,
        },
        7 => match name[0] | 0x20 {
            b'a' => AltSvc,
            b'e' => Expires,
            b'r' => Referer,
            b't' => Trailer,
            b'u' => Upgrade,
            _ => return None,
        },
        8 => match name[3] | 0x20 {
            b'a' => Location,
            b'm' => IfMatch,
            b'r' => IfRange,
            _ => return None,
        },
        9 => Forwarded,
        10 => match name[0] | 0x20 {
            b'c' => Connection,
            b's' => SetCookie,
            b'u' => UserAgent,
            _ => return None,
        },
        11 => RetryAfter,
        12 => match name[0] | 0x20 {
            b'c' => ContentType,
            b'm' => MaxForwards,
            _ => return None,
        },
        13 => match (name[0] | 0x20, name[1] | 0x20) {
            (b'a', b'c') => AcceptRanges,
            (b'a', b'u') => Authorization,
            (b'c', b'a') => CacheControl,
            (b'c', b'o') => ContentRange,
            (b'i', b'f') => IfNoneMatch,
            (b'l', b'a') => LastModified,
            _ => return None,
        },
        14 => match name[0] | 0x20 {
            b'a' => AcceptCharset,
            b'c' => ContentLength,
            b'h' => Http2Settings,
            _ => return None,
        },
        15 => match name[7] | 0x20 {
            b'e' => AcceptEncoding,
            b'l' => AcceptLanguage,
            b'r' => XForwardedFor,
            _ => return None,
        },
        16 => match (name[0] | 0x20, name[8] | 0x20, name[9] | 0x20) {
            (b'c', b'e', b'n') => ContentEncoding,
            (b'c', b'l', b'a') => ContentLanguage,
            (b'c', b'l', b'o') => ContentLocation,
            (b'w', b'e', b'n') => WwwAuthenticate,
            _ => return None,
        },
        17 => match name[0] | 0x20 {
            b'i' => IfModifiedSince,
            b't' => TransferEncoding,
            b'x' => XForwardedProto,
            _ => return None,
        },
        18 => ProxyAuthenticate,
        19 => match name[0] | 0x20 {
            b'c' => ContentDisposition,
            b'i' => IfUnmodifiedSince,
            b'p' => ProxyAuthorization,
            _ => return None,
        },
        22 => AccessControlMaxAge,
        25 => StrictTransportSecurity,
        27 => AccessControlAllowOrigin,
        28 => match name[21] | 0x20 {
            b'h' => AccessControlAllowHeaders,
            b'm' => AccessControlAllowMethods,
            _ => return None,
        },
        29 => match name[15] | 0x20 {
            b'e' => AccessControlExposeHeaders,
            b'r' => AccessControlRequestMethod,
            _ => return None,
        },
        30 => AccessControlRequestHeaders,
        32 => AccessControlAllowCredentials,
        _ => return None,
    };
    eq_known_lower(name, cand.as_bytes()).then_some(cand)
}
const INDEX_EMPTY: u8 = 0xFF;
const INDEX_OVERFLOW: u8 = 0xFE;
/// Stack-allocated, `Copy`, allocation-free O(1) index for standard [`KnownHeader`] values (72 bytes).
///
/// Stores the first slot index (`0..=253`, `0xFE` when first occurrence is at slot `>= 254`, or
/// `0xFF` when absent) for each of the 64 [`KnownHeader`] variants, plus a 64-bit duplicate mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderIndex {
    slots: [u8; KnownHeader::COUNT],
    multi: u64,
}
impl Default for HeaderIndex {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}
impl HeaderIndex {
    /// Creates an empty [`HeaderIndex`] with no headers recorded.
    #[inline]
    pub const fn empty() -> Self {
        Self { slots: [INDEX_EMPTY; KnownHeader::COUNT], multi: 0 }
    }
    /// Records a [`KnownHeader`] occurrence at slot `slot_idx`.
    #[doc(hidden)]
    #[inline(always)]
    pub fn record_slot(&mut self, header: KnownHeader, slot_idx: usize) {
        let k = header.index();
        if self.slots[k] == INDEX_EMPTY {
            self.slots[k] = if slot_idx < INDEX_OVERFLOW as usize { slot_idx as u8 } else { INDEX_OVERFLOW };
        } else {
            self.multi |= 1u64 << k;
        }
    }
    /// Builds a [`HeaderIndex`] in a single O(N) pass over parsed [`Header`] spans referencing `buf`.
    #[inline]
    pub fn from_headers(buf: &[u8], headers: &[Header]) -> Self {
        let mut idx = Self::empty();
        for (i, h) in headers.iter().enumerate() {
            if let Some(name) = h.name.get(buf).filter(|_| h.value.get(buf).is_some()) {
                if let Some(kh) = classify_known_header(name) {
                    idx.record_slot(kh, i);
                }
            }
        }
        idx
    }
    /// Returns `true` in O(1) if `header` was observed at least once.
    #[inline(always)]
    pub const fn contains(&self, header: KnownHeader) -> bool {
        self.slots[header as usize] != INDEX_EMPTY
    }
    /// Returns `true` in O(1) if `header` was observed two or more times.
    #[inline(always)]
    pub const fn has_multiple(&self, header: KnownHeader) -> bool {
        (self.multi & (1u64 << (header as u8))) != 0
    }
    /// Returns the first value [`Span`] for `header` in O(1) (or scanning from slot 254 on overflow).
    #[inline]
    pub fn get_span(&self, header: KnownHeader, buf: &[u8], headers: &[Header]) -> Option<Span> {
        let slot = self.slots[header.index()];
        if slot == INDEX_EMPTY {
            return None;
        }
        if slot < INDEX_OVERFLOW {
            let h = headers.get(slot as usize)?;
            return h.value.get(buf).map(|_| h.value);
        }
        let target = header.as_bytes();
        headers
            .get(INDEX_OVERFLOW as usize..)?
            .iter()
            .find_map(|h| (h.name.len as usize == target.len() && h.name.get(buf).is_some_and(|n| n.eq_ignore_ascii_case(target)) && h.value.get(buf).is_some()).then_some(h.value))
    }
    /// Returns the first value byte slice for `header` in O(1) (or scanning from slot 254 on overflow).
    #[inline]
    pub fn get<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &[Header]) -> Option<&'a [u8]> {
        self.get_span(header, buf, headers).and_then(|s| s.get(buf))
    }
    /// Returns a zero-allocation iterator over all value byte slices matching `header`.
    ///
    /// Absent headers terminate in O(1); single-occurrence headers at slot `< 254` yield in O(1)
    /// without scanning; duplicate headers start scanning directly from the first known slot.
    #[inline]
    pub fn get_all<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &'a [Header]) -> IndexedHeaderValuesIter<'a> {
        let (slot, target) = (self.slots[header.index()], header.as_bytes());
        let (pos, scan_rest, first_direct) = if slot == INDEX_EMPTY {
            (headers.len(), false, false)
        } else if slot < INDEX_OVERFLOW {
            (slot as usize, self.has_multiple(header), true)
        } else {
            ((INDEX_OVERFLOW as usize).min(headers.len()), true, false)
        };
        IndexedHeaderValuesIter { buf, headers, pos, target, scan_rest, first_direct }
    }
}
/// Zero-allocation iterator yielding all header value slices matching a [`KnownHeader`] via [`HeaderIndex`].
#[derive(Clone, Debug)]
pub struct IndexedHeaderValuesIter<'a> {
    buf: &'a [u8],
    headers: &'a [Header],
    pos: usize,
    target: &'static [u8],
    scan_rest: bool,
    first_direct: bool,
}
impl<'a> Iterator for IndexedHeaderValuesIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.first_direct {
            self.first_direct = false;
            let val = self.headers.get(self.pos).and_then(|h| h.value.get(self.buf));
            self.pos = if self.scan_rest { self.pos + 1 } else { self.headers.len() };
            if val.is_some() {
                return val;
            }
        }
        while self.pos < self.headers.len() {
            let h = &self.headers[self.pos];
            self.pos += 1;
            if h.name.len as usize == self.target.len() && h.name.get(self.buf).is_some_and(|n| n.eq_ignore_ascii_case(self.target)) {
                if let Some(v) = h.value.get(self.buf) {
                    return Some(v);
                }
            }
        }
        None
    }
}
impl core::iter::FusedIterator for IndexedHeaderValuesIter<'_> {}
