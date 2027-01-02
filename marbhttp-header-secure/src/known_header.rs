//! Standard 70-variant [`KnownHeader`] enum, O(1) classifier, and compact [`HeaderIndex`].
//!
//! ```
//! use marbhttp_header_secure::{classify_known_header, KnownHeader};
//! assert_eq!(classify_known_header(b"Content-Type"), Some(KnownHeader::ContentType));
//! assert_eq!(KnownHeader::ContentType.as_str(), "content-type");
//! ```
use crate::{eq_ascii_ci_fast, impl_default, Header, Span};

macro_rules! define_known_headers { ($($v:ident => $name:literal),* $(,)?) => {
    #[doc = "Standard RFC 9110 HTTP request and response header names for O(1) indexed lookup via [`HeaderIndex`]."] #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum KnownHeader { $(#[doc = concat!("The `", $name, "` header.")] $v,)* }
    const KNOWN_NAMES_FLAT: &str = concat!($($name,)*);
    const KNOWN_NAME_OFFSETS: [u16; KnownHeader::COUNT + 1] = {
        const LENS: [u8; KnownHeader::COUNT] = [$($name.len() as u8,)*];
        let mut offs = [0u16; KnownHeader::COUNT + 1];
        let (mut off, mut i) = (0usize, 0usize);
        while i < KnownHeader::COUNT {
            offs[i] = off as u16;
            off += LENS[i] as usize;
            i += 1;
        }
        offs[KnownHeader::COUNT] = off as u16;
        offs
    };
    #[inline(always)]
    const fn known_name_bytes(id: usize) -> &'static [u8] {
        let (off, end) = (KNOWN_NAME_OFFSETS[id] as usize, KNOWN_NAME_OFFSETS[id + 1] as usize);
        KNOWN_NAMES_FLAT.as_bytes().split_at(off).1.split_at(end - off).0
    }
    #[inline(always)]
    const fn known_name_str(id: usize) -> &'static str {
        let (off, end) = (KNOWN_NAME_OFFSETS[id] as usize, KNOWN_NAME_OFFSETS[id + 1] as usize);
        KNOWN_NAMES_FLAT.split_at(off).1.split_at(end - off).0
    }
    impl KnownHeader {
        #[doc = "Total number of [`KnownHeader`] variants (`70`)."] pub const COUNT: usize = [$(Self::$v,)*].len();
        #[doc = "All [`KnownHeader`] variants in discriminant order."] pub const ALL: [Self; Self::COUNT] = [$(Self::$v,)*];
        #[doc = "Returns the canonical lowercase HTTP header name as a byte slice."] #[inline] pub const fn as_bytes(self) -> &'static [u8] { known_name_bytes(self as usize) }
        #[doc = "Returns the canonical lowercase HTTP header name as a `&'static str`."] #[inline] pub const fn as_str(self) -> &'static str { known_name_str(self as usize) }
        #[doc = "Returns the compact `0..70` table index for this header."] #[inline(always)] pub const fn index(self) -> usize { self as usize }
        #[doc = "Returns `true` if this header is forbidden in HTTP trailer sections per RFC 9110 §6.5.1."]
        #[inline]
        pub const fn is_forbidden_trailer(self) -> bool {
            crate::validate::is_forbidden_trailer_known(self)
        } }
    impl core::fmt::Display for KnownHeader { #[inline] fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(self.as_str()) } }
    impl AsRef<str> for KnownHeader { #[inline] fn as_ref(&self) -> &str { self.as_str() } }
    impl AsRef<[u8]> for KnownHeader { #[inline] fn as_ref(&self) -> &[u8] { self.as_bytes() } } }; }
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
    Vary => "vary", Via => "via", WwwAuthenticate => "www-authenticate", XForwardedFor => "x-forwarded-for", XForwardedHost => "x-forwarded-host", XForwardedProto => "x-forwarded-proto",
    SecWebSocketKey => "sec-websocket-key", SecWebSocketAccept => "sec-websocket-accept",
    SecWebSocketVersion => "sec-websocket-version", SecWebSocketProtocol => "sec-websocket-protocol",
    SecWebSocketExtensions => "sec-websocket-extensions",
}
const INDEX_EMPTY: u8 = 0xFF;
const INDEX_OVERFLOW: u8 = 0xFE;
#[derive(Clone, Copy)]
struct PhfSlot {
    off: u16,
    len: u8,
    hdr: Option<KnownHeader>,
}
const PHF_EMPTY: PhfSlot = PhfSlot { off: 0, len: 0, hdr: None };
const PHF_MUL: u32 = 0x9e37_9679;
#[doc = "Stack-allocated, `Copy`, allocation-free O(1) index for standard [`KnownHeader`] values."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderIndex {
    multi_lo: u64,
    slots: [u8; KnownHeader::COUNT],
    multi_hi: u8,
}
const _: () = {
    assert!(KnownHeader::COUNT <= 72 && core::mem::size_of::<HeaderIndex>() == 80);
};
impl_default!(HeaderIndex => Self::empty());
#[doc = "Zero-allocation iterator yielding all header value slices matching a [`KnownHeader`] via [`HeaderIndex`]."]
#[derive(Clone, Debug)]
pub struct IndexedHeaderValuesIter<'a> {
    buf: &'a [u8],
    headers: &'a [Header],
    pos: usize,
    target: &'static [u8],
    scan_rest: bool,
    first_direct: bool,
}
#[inline(always)]
const fn phf_slot(len: usize, b0: u8, bm2: u8, bm1: u8) -> usize {
    (((len as u32) | (((b0 | 0x20) as u32) << 8) | (((bm2 | 0x20) as u32) << 16) | (((bm1 | 0x20) as u32) << 24)).wrapping_mul(PHF_MUL) >> 24) as usize
}
#[inline(always)]
fn header_matches_target<'a>(h: &Header, buf: &'a [u8], target: &[u8]) -> Option<&'a [u8]> {
    (h.name.len as usize == target.len() && h.name.get(buf).is_some_and(|n| eq_ascii_ci_fast(n, target))).then(|| h.value.get(buf)).flatten()
}
const fn build_known_phf() -> [PhfSlot; 256] {
    let (mut phf, mut id) = ([PHF_EMPTY; 256], 0usize);
    while id < KnownHeader::COUNT {
        let b = known_name_bytes(id);
        let len = b.len();
        assert!(len >= 2 && len <= 32);
        let slot = phf_slot(len, b[0], b[len - 2], b[len - 1]);
        assert!(phf[slot].len == 0);
        phf[slot] = PhfSlot { off: KNOWN_NAME_OFFSETS[id], len: len as u8, hdr: Some(KnownHeader::ALL[id]) };
        id += 1;
    }
    phf
}
static KNOWN_PHF_STATIC: crate::Aligned64<[PhfSlot; 256]> = crate::Aligned64(build_known_phf());
#[inline(always)]
fn eq_known_lower8(a: &[u8], b: &[u8], off: usize) -> bool {
    let (Some(&ac), Some(&bc)) = (a.get(off..).and_then(<[u8]>::first_chunk::<8>), b.get(off..).and_then(<[u8]>::first_chunk::<8>)) else { return false };
    let bw = u64::from_ne_bytes(bc);
    (u64::from_ne_bytes(ac) | ((bw & 0x4040_4040_4040_4040) >> 1)) == bw
}
#[inline(always)]
fn eq_known_lower4(a: &[u8], b: &[u8], off: usize) -> bool {
    let (Some(&ac), Some(&bc)) = (a.get(off..).and_then(<[u8]>::first_chunk::<4>), b.get(off..).and_then(<[u8]>::first_chunk::<4>)) else { return false };
    let bw = u32::from_ne_bytes(bc);
    (u32::from_ne_bytes(ac) | ((bw & 0x4040_4040) >> 1)) == bw
}
#[inline(always)]
fn eq_known_lower_row(a: &[u8], row: &[u8], len: usize) -> bool {
    if len >= 8 {
        if len <= 16 {
            eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, len - 8)
        } else if len <= 24 {
            eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, 8) & eq_known_lower8(a, row, len - 8)
        } else {
            eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, 8) & eq_known_lower8(a, row, 16) & eq_known_lower8(a, row, len - 8)
        }
    } else if len >= 4 {
        eq_known_lower4(a, row, 0) & eq_known_lower4(a, row, len - 4)
    } else {
        ((a[0] | 0x20) == row[0]) & ((a[1] | 0x20) == row[1]) & ((a[len - 1] | 0x20) == row[len - 1])
    }
}
#[doc = "Classifies an HTTP header name into a [`KnownHeader`] in O(1) time (ASCII case-insensitive)."]
#[inline(always)]
pub fn classify_known_header(name: &[u8]) -> Option<KnownHeader> {
    let len = name.len();
    crate::ret_if!(!(2..=32).contains(&len), None);
    let tail2 = u16::from_le_bytes([name[len - 2], name[len - 1]]) | 0x2020;
    let slot = KNOWN_PHF_STATIC[(((len as u32) | (((name[0] | 0x20) as u32) << 8) | ((tail2 as u32) << 16)).wrapping_mul(PHF_MUL) >> 24) as usize];
    crate::ret_if!(slot.len as usize != len, None);
    let off = slot.off as usize;
    let row = KNOWN_NAMES_FLAT.as_bytes().get(off..off + len)?;
    if eq_known_lower_row(name, row, len) {
        slot.hdr
    } else {
        None
    }
}
#[inline]
pub(crate) const fn classify_known_header_const(name: &[u8]) -> Option<KnownHeader> {
    let len = name.len();
    crate::ret_if!(len < 2 || len > 32, None);
    let mut id = 0usize;
    while id < KnownHeader::COUNT {
        let row = known_name_bytes(id);
        if row.len() == len {
            let (mut i, mut matched) = (0usize, true);
            while i < len {
                let row_b = row[i];
                if (name[i] | ((row_b & 0x40) >> 1)) != row_b {
                    matched = false;
                    break;
                }
                i += 1;
            }
            crate::ret_if!(matched, Some(KnownHeader::ALL[id]));
        }
        id += 1;
    }
    None
}
/// Compact 128-bit bitset over [`KnownHeader`] indices (8-byte aligned to preserve packed struct layouts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct KnownBitset(pub(crate) [u64; 2]);
impl KnownBitset {
    pub(crate) const EMPTY: Self = Self([0, 0]);
    #[inline(always)]
    pub(crate) const fn from_headers(headers: &[KnownHeader]) -> Self {
        let (mut m, mut i) = ([0u64; 2], 0usize);
        while i < headers.len() {
            let idx = headers[i].index();
            m[idx >> 6] |= 1u64 << (idx & 63);
            i += 1;
        }
        Self(m)
    }
    #[inline(always)]
    pub(crate) const fn contains_index(self, idx: usize) -> bool {
        (self.0[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    #[inline(always)]
    pub(crate) const fn contains(self, h: KnownHeader) -> bool {
        self.contains_index(h.index())
    }
    #[inline(always)]
    pub(crate) const fn insert_index(&mut self, idx: usize) {
        self.0[idx >> 6] |= 1u64 << (idx & 63);
    }
    #[inline(always)]
    pub(crate) const fn insert(&mut self, h: KnownHeader) {
        self.insert_index(h.index());
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn remove_index(&mut self, idx: usize) {
        self.0[idx >> 6] &= !(1u64 << (idx & 63));
    }
    #[inline(always)]
    pub(crate) const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1]) == 0
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn count(self) -> u32 {
        self.0[0].count_ones() + self.0[1].count_ones()
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self([self.0[0] & other.0[0], self.0[1] & other.0[1]])
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn difference(self, other: Self) -> Self {
        Self([self.0[0] & !other.0[0], self.0[1] & !other.0[1]])
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) const fn intersects(self, other: Self) -> bool {
        !self.intersection(other).is_empty()
    }
    #[inline(always)]
    pub(crate) const fn to_u128(self) -> u128 {
        (self.0[0] as u128) | ((self.0[1] as u128) << 64)
    }
    #[inline(always)]
    pub(crate) const fn low_u64(self) -> u64 {
        self.0[0]
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn for_each_index(self, mut f: impl FnMut(usize)) {
        for (word_idx, mut bits) in self.0.into_iter().enumerate() {
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                f((word_idx << 6) | tz);
            }
        }
    }
}
pub(crate) const HOP_BY_HOP_KNOWN_MASK: KnownBitset =
    KnownBitset::from_headers(&[KnownHeader::Connection, KnownHeader::ProxyAuthenticate, KnownHeader::ProxyAuthorization, KnownHeader::Trailer, KnownHeader::TransferEncoding, KnownHeader::Upgrade, KnownHeader::Te]);
#[cfg(feature = "alloc")]
pub(crate) const H2_H3_FORBIDDEN_CONN_MASK: KnownBitset = KnownBitset::from_headers(&[KnownHeader::Connection, KnownHeader::TransferEncoding, KnownHeader::Upgrade, KnownHeader::Te]);
#[inline(always)]
pub(crate) fn is_custom_hop_by_hop_name(name: &[u8]) -> bool {
    eq_ascii_ci_fast(name, b"keep-alive") || eq_ascii_ci_fast(name, b"proxy-connection")
}
#[doc = "Returns `true` if `header` is one of the standard RFC 9110 §7.6.1 hop-by-hop [`KnownHeader`] variants."]
#[inline(always)]
pub const fn is_hop_by_hop_known(header: KnownHeader) -> bool {
    HOP_BY_HOP_KNOWN_MASK.contains(header)
}
crate::pub_getters! {
    #[inline] fn is_hop_by_hop_header(name: &[u8]) -> bool => classify_known_header(name).map_or_else(|| is_custom_hop_by_hop_name(name), is_hop_by_hop_known), "Returns `true` if `name` is an RFC 9110 §7.6.1 standard hop-by-hop header (including `Keep-Alive` and `Proxy-Connection`), ASCII case-insensitively.";
}
#[doc = "Returns `true` if `name` is a proxy forwarding header (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, or `X-Forwarded-Proto`) that must be protected from client `Connection` header stripping."]
#[inline]
pub fn is_protected_forwarding_header(name: &[u8]) -> bool {
    classify_known_header(name).is_some_and(|kh| matches!(kh, KnownHeader::Forwarded | KnownHeader::XForwardedFor | KnownHeader::XForwardedHost | KnownHeader::XForwardedProto))
}
#[inline(always)]
pub(crate) const fn is_protected_connection_target_known(header: KnownHeader) -> bool {
    matches!(header, KnownHeader::Host | KnownHeader::ContentLength | KnownHeader::Authorization | KnownHeader::Forwarded | KnownHeader::XForwardedFor | KnownHeader::XForwardedHost | KnownHeader::XForwardedProto)
}
crate::pub_getters! {
    #[inline] fn is_protected_connection_target(name: &[u8]) -> bool => classify_known_header(name).is_some_and(is_protected_connection_target_known), "Returns `true` if `name` is a protected framing, authentication, or forwarding header";
}
impl HeaderIndex {
    #[doc = "Creates an empty [`HeaderIndex`] with no headers recorded."]
    #[inline]
    pub const fn empty() -> Self {
        Self { multi_lo: 0, slots: [INDEX_EMPTY; KnownHeader::COUNT], multi_hi: 0 }
    }
    crate::pub_getters! {
    #[inline(always)] const contains(&self, header: KnownHeader) -> bool => self.slots[header as usize] != INDEX_EMPTY, "Returns `true` in O(1) if `header` was observed at least once.";
    #[inline] fn typed_try_get['a, H: crate::TypedHeader<'a>](&self, buf: &'a [u8], headers: &'a [Header]) -> Result<Option<H>, H::DecodeError> =>
                self.typed_get(buf, headers).transpose(), "Looks up and decodes the first [`crate::TypedHeader`] occurrence, returning `Ok(None)` if absent.";
    #[inline] fn typed_get_all['a, H: crate::TypedHeader<'a> + 'a](&self, buf: &'a [u8], headers: &'a [Header]) -> impl Iterator<Item = Result<H, H::DecodeError>> + 'a =>
                self.iter_for_name(H::NAME, buf, headers).map(H::decode), "Returns a zero-allocation iterator decoding all [`crate::TypedHeader`] occurrences in `headers` referencing `buf`.";
    #[inline] fn typed_get_combined['a, H: crate::CombinableTypedHeader<'a>](&self, buf: &'a [u8], headers: &'a [Header]) -> Option<Result<H, H::DecodeError>> =>
                crate::decode_combined(self.iter_for_name(H::NAME, buf, headers)), "Decodes and combines all occurrences of [`crate::CombinableTypedHeader`] `H` in wire order.";
    #[inline] fn typed_try_get_combined['a, H: crate::CombinableTypedHeader<'a>](&self, buf: &'a [u8], headers: &'a [Header]) -> Result<Option<H>, H::DecodeError> =>
                self.typed_get_combined(buf, headers).transpose(), "Decodes and combines all occurrences of [`crate::CombinableTypedHeader`] `H`, returning `Ok(None)` if absent.";
    }
    #[doc = "Returns `true` in O(1) if `header` was observed two or more times."]
    #[inline(always)]
    pub const fn has_multiple(&self, header: KnownHeader) -> bool {
        let k = header as u8;
        if k < 64 {
            (self.multi_lo & (1u64 << k)) != 0
        } else {
            (self.multi_hi & (1u8 << (k - 64))) != 0
        }
    }
    #[inline(always)]
    fn record_slot_u8(&mut self, header: KnownHeader, slot_u8: u8) {
        let k = header.index();
        if self.slots[k] == INDEX_EMPTY {
            self.slots[k] = slot_u8;
        } else if k < 64 {
            self.multi_lo |= 1u64 << k;
        } else {
            self.multi_hi |= 1u8 << (k - 64);
        }
    }
    #[doc = "Records a [`KnownHeader`] occurrence at slot `slot_idx`."]
    #[doc(hidden)]
    #[inline(always)]
    pub fn record_slot(&mut self, header: KnownHeader, slot_idx: usize) {
        self.record_slot_u8(header, if slot_idx < INDEX_OVERFLOW as usize { slot_idx as u8 } else { INDEX_OVERFLOW });
    }
    #[doc = "Builds a [`HeaderIndex`] in a single O(N) pass over parsed [`Header`] spans referencing `buf`."]
    #[inline]
    pub fn from_headers(buf: &[u8], headers: &[Header]) -> Self {
        let (mut idx, blen, split) = (Self::empty(), buf.len() as u64, headers.len().min(INDEX_OVERFLOW as usize));
        let mut record = |h: &Header, slot: u8| {
            let nl = h.name.len as usize;
            crate::ret_if!(!(2..=32).contains(&nl));
            let (no, vo, vl) = (h.name.off as u64, h.value.off as u64, h.value.len as u64);
            crate::ret_if!(((no + nl as u64) > blen) | ((vo + vl) > blen));
            let start = no as usize;
            if let Some(kh) = classify_known_header(&buf[start..start + nl]) {
                idx.record_slot_u8(kh, slot);
            }
        };
        for (i, h) in headers[..split].iter().enumerate() {
            record(h, i as u8);
        }
        for h in &headers[split..] {
            record(h, INDEX_OVERFLOW);
        }
        idx
    }
    #[doc = "Returns the first value [`Span`] for `header` in O(1) (or scanning from slot 254 on overflow)."]
    #[inline]
    pub fn get_span(&self, header: KnownHeader, buf: &[u8], headers: &[Header]) -> Option<Span> {
        let slot = self.slots[header.index()];
        if slot == INDEX_EMPTY {
            None
        } else if slot < INDEX_OVERFLOW {
            let h = headers.get(slot as usize)?;
            h.value.get(buf).map(|_| h.value)
        } else {
            let t = header.as_bytes();
            headers.get(INDEX_OVERFLOW as usize..)?.iter().find_map(|h| header_matches_target(h, buf, t).map(|_| h.value))
        }
    }
    #[doc = "Returns the first value byte slice for `header` in O(1) (or scanning from slot 254 on overflow)."]
    #[inline]
    pub fn get<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &[Header]) -> Option<&'a [u8]> {
        let slot = self.slots[header.index()];
        if slot == INDEX_EMPTY {
            None
        } else if slot < INDEX_OVERFLOW {
            headers.get(slot as usize)?.value.get(buf)
        } else {
            let t = header.as_bytes();
            headers.get(INDEX_OVERFLOW as usize..)?.iter().find_map(|h| header_matches_target(h, buf, t))
        }
    }
    #[doc = "Returns a zero-allocation iterator over all value byte slices matching `header`."]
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
    #[inline(always)]
    fn iter_for_name<'a>(&self, name: crate::TypedHeaderName, buf: &'a [u8], headers: &'a [Header]) -> IndexedHeaderValuesIter<'a> {
        match name {
            crate::TypedHeaderName::Known(kh) => self.get_all(kh, buf, headers),
            crate::TypedHeaderName::Custom(target) => IndexedHeaderValuesIter { buf, headers, pos: 0, target, scan_rest: true, first_direct: false },
        }
    }
    #[doc = "Looks up and decodes the first [`crate::TypedHeader`] occurrence from `headers` referencing `buf`."]
    #[inline]
    pub fn typed_get<'a, H: crate::TypedHeader<'a>>(&self, buf: &'a [u8], headers: &'a [Header]) -> Option<Result<H, H::DecodeError>> {
        Some(H::decode(match H::NAME {
            crate::TypedHeaderName::Known(kh) => self.get(kh, buf, headers)?,
            crate::TypedHeaderName::Custom(target) => headers.iter().find_map(|h| header_matches_target(h, buf, target))?,
        }))
    }
}
impl<'a> Iterator for IndexedHeaderValuesIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.first_direct {
            self.first_direct = false;
            let val = self.headers.get(self.pos).and_then(|h| h.value.get(self.buf));
            self.pos = if self.scan_rest { self.pos + 1 } else { self.headers.len() };
            crate::ret_if!(val.is_some(), val);
        }
        while self.pos < self.headers.len() {
            let h = &self.headers[self.pos];
            self.pos += 1;
            if let Some(v) = header_matches_target(h, self.buf, self.target) {
                return Some(v);
            }
        }
        None
    }
}
impl core::iter::FusedIterator for IndexedHeaderValuesIter<'_> {}
