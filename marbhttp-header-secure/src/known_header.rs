//! Standard 65-variant [`KnownHeader`] enum, O(1) classifier, and compact [`HeaderIndex`].
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{classify_known_header, KnownHeader};
//! assert_eq!(classify_known_header(b"Content-Type"), Some(KnownHeader::ContentType));
//! assert_eq!(KnownHeader::ContentType.as_str(), "content-type");
//! ```
use crate::{compact_items, impl_default, Header, Span};

macro_rules! define_known_headers {
    ($($v:ident => $name:literal),* $(,)?) => {
        /// Standard RFC 9110 HTTP request and response header names for O(1) indexed lookup via [`HeaderIndex`].
        #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum KnownHeader { $(#[doc = concat!("The `", $name, "` header.")] $v,)* }
        impl KnownHeader {
            /// Total number of [`KnownHeader`] variants (`65`).
            pub const COUNT: usize = [$(Self::$v,)*].len();
            /// All [`KnownHeader`] variants in discriminant order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$v,)*];
            const NAMES: [&'static str; Self::COUNT] = [$($name,)*];
            /// Returns the canonical lowercase HTTP header name as a `&'static str`.
            #[inline(always)] pub const fn as_str(self) -> &'static str { Self::NAMES[self as usize] }
            /// Returns the canonical lowercase HTTP header name as a byte slice.
            #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { self.as_str().as_bytes() }
            /// Returns the compact `0..65` table index for this header.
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
    Vary => "vary", Via => "via", WwwAuthenticate => "www-authenticate", XForwardedFor => "x-forwarded-for", XForwardedHost => "x-forwarded-host", XForwardedProto => "x-forwarded-proto",
}

compact_items! {
    const INDEX_EMPTY: u8 = 0xFF;
    const INDEX_OVERFLOW: u8 = 0xFE;
    const PHF_EMPTY: u16 = 0xFFFF;
    const PHF_MUL: u32 = 0x9e37_88b5;
    #[doc = "Stack-allocated, `Copy`, allocation-free O(1) index for standard [`KnownHeader`] values."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct HeaderIndex { multi_lo: u64, slots: [u8; KnownHeader::COUNT], multi_hi: u8 }
    const _: () = { assert!(KnownHeader::COUNT <= 72); assert!(core::mem::size_of::<HeaderIndex>() == 80); };
    impl_default!(HeaderIndex => Self::empty());
    #[doc = "Zero-allocation iterator yielding all header value slices matching a [`KnownHeader`] via [`HeaderIndex`]."] #[derive(Clone, Debug)] pub struct IndexedHeaderValuesIter<'a> { buf: &'a [u8], headers: &'a [Header], pos: usize, target: &'static [u8], scan_rest: bool, first_direct: bool }
    #[inline(always)] const fn phf_slot(len: usize, b0: u8, bm2: u8, bm1: u8) -> usize {
        let k = (len as u32) | (((b0 | 0x20) as u32) << 8) | (((bm2 | 0x20) as u32) << 16) | (((bm1 | 0x20) as u32) << 24); (k.wrapping_mul(PHF_MUL) >> 24) as usize
    }
    struct KnownTable { phf: [u16; 256], rows: [[u8; 32]; KnownHeader::COUNT] }
    static KNOWN_TABLE: KnownTable = {
        let (mut phf, mut rows, mut id) = ([PHF_EMPTY; 256], [[0u8; 32]; KnownHeader::COUNT], 0usize); while id < KnownHeader::COUNT {
            let b = KnownHeader::NAMES[id].as_bytes(); let len = b.len(); assert!(len >= 2 && len <= 32);
            let slot = phf_slot(len, b[0], b[len - 2], b[len - 1]); assert!(phf[slot] == PHF_EMPTY); phf[slot] = (id as u16) | ((len as u16) << 8);
            let mut j = 0; while j < len { (rows[id][j], j) = (b[j], j + 1); } id += 1;
        } KnownTable { phf, rows } };
    #[inline(always)] fn eq_known_lower8(a: &[u8], b: &[u8; 32], off: usize) -> bool { (u64::from_ne_bytes(a[off..off + 8].try_into().unwrap()) | ((u64::from_ne_bytes(b[off..off + 8].try_into().unwrap()) & 0x4040_4040_4040_4040) >> 1)) == u64::from_ne_bytes(b[off..off + 8].try_into().unwrap()) }
    #[inline(always)] fn eq_known_lower4(a: &[u8], b: &[u8; 32], off: usize) -> bool { (u32::from_ne_bytes(a[off..off + 4].try_into().unwrap()) | ((u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()) & 0x4040_4040) >> 1)) == u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()) }
    #[inline(always)] fn eq_known_lower_row(a: &[u8], row: &[u8; 32], len: usize) -> bool {
        if len >= 8 {
            if len <= 16 { eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, len - 8) }
            else if len <= 24 { eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, 8) & eq_known_lower8(a, row, len - 8) }
            else { eq_known_lower8(a, row, 0) & eq_known_lower8(a, row, 8) & eq_known_lower8(a, row, 16) & eq_known_lower8(a, row, len - 8) }
        } else if len >= 4 { eq_known_lower4(a, row, 0) & eq_known_lower4(a, row, len - 4) }
        else { ((a[0] | 0x20) == row[0]) & ((a[1] | 0x20) == row[1]) & ((a[len - 1] | 0x20) == row[len - 1]) } }
    #[doc = "Classifies an HTTP header name into a [`KnownHeader`] in O(1) time (ASCII case-insensitive)."] #[inline(always)] pub fn classify_known_header(name: &[u8]) -> Option<KnownHeader> {
        let len = name.len(); if !(2..=32).contains(&len) { return None; } let tail2 = u16::from_le_bytes(name[len - 2..].try_into().unwrap()) | 0x2020;
        let k = (len as u32) | (((name[0] | 0x20) as u32) << 8) | ((tail2 as u32) << 16); let entry = KNOWN_TABLE.phf[(k.wrapping_mul(PHF_MUL) >> 24) as usize];
        if (entry >> 8) as usize != len { return None; } let id = (entry & 0xFF) as usize;
        eq_known_lower_row(name, &KNOWN_TABLE.rows[id], len).then_some(KnownHeader::ALL[id]) }
    impl HeaderIndex {
        #[doc = "Creates an empty [`HeaderIndex`] with no headers recorded."] #[inline] pub const fn empty() -> Self { Self { multi_lo: 0, slots: [INDEX_EMPTY; KnownHeader::COUNT], multi_hi: 0 } }
        #[doc = "Records a [`KnownHeader`] occurrence at slot `slot_idx`."] #[doc(hidden)] #[inline(always)] pub fn record_slot(&mut self, header: KnownHeader, slot_idx: usize) {
            let k = header.index();
            if self.slots[k] == INDEX_EMPTY { self.slots[k] = if slot_idx < INDEX_OVERFLOW as usize { slot_idx as u8 } else { INDEX_OVERFLOW }; }
            else if k < 64 { self.multi_lo |= 1u64 << k; } else { self.multi_hi |= 1u8 << (k - 64); }
        }
        #[doc = "Builds a [`HeaderIndex`] in a single O(N) pass over parsed [`Header`] spans referencing `buf`."] #[inline] pub fn from_headers(buf: &[u8], headers: &[Header]) -> Self {
            let mut idx = Self::empty();
            for (i, h) in headers.iter().enumerate() { if let Some(name) = h.name.get(buf).filter(|_| h.value.get(buf).is_some()) && let Some(kh) = classify_known_header(name) { idx.record_slot(kh, i); } }
            idx }
        #[doc = "Returns `true` in O(1) if `header` was observed at least once."] #[inline(always)] pub const fn contains(&self, header: KnownHeader) -> bool { self.slots[header as usize] != INDEX_EMPTY }
        #[doc = "Returns `true` in O(1) if `header` was observed two or more times."] #[inline(always)] pub const fn has_multiple(&self, header: KnownHeader) -> bool {
            let k = header as u8; if k < 64 { (self.multi_lo & (1u64 << k)) != 0 } else { (self.multi_hi & (1u8 << (k - 64))) != 0 } }
        #[doc = "Returns the first value [`Span`] for `header` in O(1) (or scanning from slot 254 on overflow)."] #[inline] pub fn get_span(&self, header: KnownHeader, buf: &[u8], headers: &[Header]) -> Option<Span> {
            let slot = self.slots[header.index()]; if slot == INDEX_EMPTY { return None; }
            if slot < INDEX_OVERFLOW { let h = headers.get(slot as usize)?; return h.value.get(buf).map(|_| h.value); } let target = header.as_bytes();
            headers.get(INDEX_OVERFLOW as usize..)?.iter().find_map(|h| (h.name.len as usize == target.len() && h.name.get(buf).is_some_and(|n| n.eq_ignore_ascii_case(target)) && h.value.get(buf).is_some()).then_some(h.value))
        }
        #[doc = "Returns the first value byte slice for `header` in O(1) (or scanning from slot 254 on overflow)."] #[inline] pub fn get<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &[Header]) -> Option<&'a [u8]> { self.get_span(header, buf, headers).and_then(|s| s.get(buf)) }
        #[doc = "Returns a zero-allocation iterator over all value byte slices matching `header`."] #[inline] pub fn get_all<'a>(&self, header: KnownHeader, buf: &'a [u8], headers: &'a [Header]) -> IndexedHeaderValuesIter<'a> {
            let (slot, target) = (self.slots[header.index()], header.as_bytes());
            let (pos, scan_rest, first_direct) = if slot == INDEX_EMPTY { (headers.len(), false, false) } else if slot < INDEX_OVERFLOW { (slot as usize, self.has_multiple(header), true) } else { ((INDEX_OVERFLOW as usize).min(headers.len()), true, false) };
            IndexedHeaderValuesIter { buf, headers, pos, target, scan_rest, first_direct } } }
    impl<'a> Iterator for IndexedHeaderValuesIter<'a> {
        type Item = &'a [u8];
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            if self.first_direct {
                self.first_direct = false; let val = self.headers.get(self.pos).and_then(|h| h.value.get(self.buf));
                self.pos = if self.scan_rest { self.pos + 1 } else { self.headers.len() }; if val.is_some() { return val; }
            } while self.pos < self.headers.len() {
                let h = &self.headers[self.pos]; self.pos += 1;
                if h.name.len as usize == self.target.len() && h.name.get(self.buf).is_some_and(|n| n.eq_ignore_ascii_case(self.target)) && let Some(v) = h.value.get(self.buf) { return Some(v); }
            } None } }
    impl core::iter::FusedIterator for IndexedHeaderValuesIter<'_> {}
}
