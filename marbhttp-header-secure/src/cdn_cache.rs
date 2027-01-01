//! Zero-copy, `no_std`, allocation-free RFC 9213 `CDN-Cache-Control` and RFC 9211 `Cache-Status`
//! Structured Field codecs built on [`crate::sfv`].
//!
//! Matches `pingora` and Envoy CDN caching header semantics without heap allocation.
//!
//! ```
//! use marbhttp_header_secure::cdn_cache::{
//!     encode_cache_status, parse_cache_status, CacheIdentifier, CacheStatusEntry, CacheStatusForward, CdnCacheControl,
//! };
//! use marbhttp_header_secure::SliceSink;
//!
//! let cc = CdnCacheControl::parse(b"max-age=600, stale-while-revalidate=30, must-revalidate").unwrap();
//! assert_eq!((cc.max_age, cc.stale_while_revalidate, cc.must_revalidate), (Some(600), Some(30), true));
//! let mut buf = [0u8; 96];
//! let mut sink = SliceSink::new(&mut buf);
//! cc.encode(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"max-age=600, must-revalidate, stale-while-revalidate=30");
//!
//! let mut it = parse_cache_status(b"OriginCache; hit; ttl=45, \"CDN Edge\"; fwd=miss; fwd-status=200; stored");
//! let e0 = it.next().unwrap().unwrap();
//! assert_eq!((e0.cache, e0.hit, e0.ttl), (CacheIdentifier::Token(b"OriginCache"), true, Some(45)));
//! let e1 = it.next().unwrap().unwrap();
//! assert_eq!((e1.cache, e1.fwd, e1.fwd_status, e1.stored), (CacheIdentifier::String(b"CDN Edge"), Some(CacheStatusForward::Miss), Some(200), Some(true)));
//! ```

use crate::{
    doc_err_enum, ensure,
    sfv::{self, BareItem, ListMember, SfvError, MAX_INT as SFV_INT_MAX, MIN_INT as SFV_INT_MIN},
    sink::{stage_atomic, write_atomic_slice, write_separated},
    trim_ows, write_i64_sink, ByteSink, TypedHeaderName, HEX_LUT_STATIC,
};
const MAX_NVS_RULES: usize = 64;
const MAX_NVS_QUERY_PARAMS: usize = 64;
doc_err_enum! {
    /// Error returned when parsing or encoding RFC 9213 `CDN-Cache-Control` or RFC 9211 `Cache-Status` headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CdnCacheError {
        Empty => "Header value was empty.", "empty CDN cache header";
        InvalidSyntax => "Header violated RFC 9651 Structured Field syntax.", "invalid structured-field syntax";
        InvalidDirective => "Directive or parameter had an invalid type or out-of-range value.", "invalid CDN-Cache-Control or Cache-Status directive";
        Overflow => "Destination [`ByteSink`] overflowed.", "CDN cache header sink overflow";
    }
}
crate::impl_from_sink_overflow!(CdnCacheError => Overflow);
impl From<SfvError> for CdnCacheError {
    #[inline]
    fn from(e: SfvError) -> Self {
        match e {
            SfvError::Overflow => Self::Overflow,
            SfvError::NumberOutOfRange | SfvError::InvalidValue => Self::InvalidDirective,
            _ => Self::InvalidSyntax,
        }
    }
}
/// Parsed RFC 9213 `CDN-Cache-Control` Structured Field Dictionary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CdnCacheControl {
    /// `max-age=<seconds>` non-negative freshness lifetime in seconds.
    pub max_age: Option<i64>,
    /// `s-maxage=<seconds>` non-negative shared-cache freshness lifetime in seconds.
    pub s_maxage: Option<i64>,
    /// `no-cache` boolean directive.
    pub no_cache: bool,
    /// `no-store` boolean directive.
    pub no_store: bool,
    /// `private` boolean directive.
    pub private: bool,
    /// `public` boolean directive.
    pub public: bool,
    /// `must-revalidate` boolean directive.
    pub must_revalidate: bool,
    /// `must-understand` boolean directive (RFC 9111 §5.2.2.3).
    pub must_understand: bool,
    /// `only-if-cached` boolean directive (RFC 9111 §5.2.1.7).
    pub only_if_cached: bool,
    /// `proxy-revalidate` boolean directive.
    pub proxy_revalidate: bool,
    /// `stale-while-revalidate=<seconds>` non-negative window in seconds.
    pub stale_while_revalidate: Option<i64>,
    /// `stale-if-error=<seconds>` non-negative window in seconds.
    pub stale_if_error: Option<i64>,
}
#[inline]
fn write_comma_sep<S: ByteSink + ?Sized>(first: &mut bool, s: &mut S) -> Result<(), CdnCacheError> {
    if !*first {
        s.try_extend_from_slice(b", ")?;
    }
    *first = false;
    Ok(())
}
impl CdnCacheControl {
    /// Creates an empty [`CdnCacheControl`] with all directives unset.
    #[inline]
    pub const fn new() -> Self {
        Self {
            max_age: None,
            s_maxage: None,
            no_cache: false,
            no_store: false,
            private: false,
            public: false,
            must_revalidate: false,
            must_understand: false,
            only_if_cached: false,
            proxy_revalidate: false,
            stale_while_revalidate: None,
            stale_if_error: None,
        }
    }
    crate::const_setters! {
        /// Sets `max-age` in seconds.
        with_max_age(secs: i64) => max_age = Some(secs),
        /// Sets `s-maxage` in seconds.
        with_s_maxage(secs: i64) => s_maxage = Some(secs),
        /// Sets `no-cache`.
        with_no_cache(enabled: bool) => no_cache = enabled,
        /// Sets `no-store`.
        with_no_store(enabled: bool) => no_store = enabled,
        /// Sets `private`.
        with_private(enabled: bool) => private = enabled,
        /// Sets `public`.
        with_public(enabled: bool) => public = enabled,
        /// Sets `must-revalidate`.
        with_must_revalidate(enabled: bool) => must_revalidate = enabled,
        /// Sets `must-understand` (RFC 9111 §5.2.2.3).
        with_must_understand(enabled: bool) => must_understand = enabled,
        /// Sets `only-if-cached` (RFC 9111 §5.2.1.7).
        with_only_if_cached(enabled: bool) => only_if_cached = enabled,
        /// Sets `proxy-revalidate`.
        with_proxy_revalidate(enabled: bool) => proxy_revalidate = enabled,
        /// Sets `stale-while-revalidate` in seconds.
        with_stale_while_revalidate(secs: i64) => stale_while_revalidate = Some(secs),
        /// Sets `stale-if-error` in seconds.
        with_stale_if_error(secs: i64) => stale_if_error = Some(secs),
    }
    /// Returns `true` if `status` is heuristically cacheable by default under RFC 9110 §15.1 / RFC 9111 §3
    /// (`200`, `203`, `204`, `206`, `300`, `301`, `308`, `404`, `405`, `410`, `414`, `501`).
    #[inline]
    pub const fn is_cacheable_status(status: u16) -> bool {
        matches!(status, 200 | 203 | 204 | 206 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501)
    }
    /// Evaluates RFC 9111 §5.2.2.3 (`must-understand`) and §5.2.2.5 (`no-store`) storage eligibility.
    ///
    /// When `must-understand` is present, a cache MUST NOT store the response unless it understands
    /// the status code's caching requirements (`status_understood == true`); if it does understand
    /// them, RFC 9111 §5.2.2.3 specifies ignoring a paired `no-store` directive.
    ///
    /// ```
    /// use marbhttp_header_secure::cdn_cache::CdnCacheControl;
    /// let cc = CdnCacheControl::parse(b"must-understand, no-store, max-age=60").unwrap();
    /// assert!(cc.allows_storage(true));
    /// assert!(!cc.allows_storage(false));
    /// assert!(!CdnCacheControl::new().with_no_store(true).allows_storage(true));
    /// assert!(CdnCacheControl::is_cacheable_status(200));
    /// assert!(!CdnCacheControl::is_cacheable_status(201));
    /// ```
    #[inline]
    pub const fn allows_storage(&self, status_understood: bool) -> bool {
        if self.must_understand {
            status_understood
        } else {
            !self.no_store
        }
    }
    /// Returns `true` if RFC 9111 §5.2.1.7 (`only-if-cached`) requires failing the request because
    /// no usable cached response is available.
    #[inline]
    pub const fn is_only_if_cached_miss(&self, has_cached_response: bool) -> bool {
        self.only_if_cached && !has_cached_response
    }
    /// Returns `Some(504)` (`504 Gateway Timeout`) when `only-if-cached` is set and no cached
    /// response is available per RFC 9111 §5.2.1.7, or `None` otherwise.
    ///
    /// ```
    /// use marbhttp_header_secure::cdn_cache::CdnCacheControl;
    /// let cc = CdnCacheControl::parse(b"only-if-cached").unwrap();
    /// assert_eq!(cc.only_if_cached_status(false), Some(504));
    /// assert_eq!(cc.only_if_cached_status(true), None);
    /// assert!(cc.is_only_if_cached_miss(false));
    /// ```
    #[inline]
    pub const fn only_if_cached_status(&self, has_cached_response: bool) -> Option<u16> {
        if self.is_only_if_cached_miss(has_cached_response) {
            Some(504)
        } else {
            None
        }
    }
    /// Parses an RFC 9213 `CDN-Cache-Control` Structured Field Dictionary.
    ///
    /// Unknown extension directives are validated as RFC 9651 syntax and ignored.
    pub fn parse(input: &[u8]) -> Result<Self, CdnCacheError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CdnCacheError::Empty);
        let mut out = Self::new();
        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let Some(&first) = key.first() else {
                continue;
            };
            let bad = CdnCacheError::InvalidDirective;
            match (key.len(), first) {
                (6, b'p') if key == b"public" => out.public = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (7, b'm') if key == b"max-age" => out.max_age = Some(member.as_bare().and_then(BareItem::as_nonneg_int).ok_or(bad)?),
                (7, b'p') if key == b"private" => out.private = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (8, b's') if key == b"s-maxage" => out.s_maxage = Some(member.as_bare().and_then(BareItem::as_nonneg_int).ok_or(bad)?),
                (8, b'n') if key == b"no-cache" => out.no_cache = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (8, b'n') if key == b"no-store" => out.no_store = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (14, b's') if key == b"stale-if-error" => out.stale_if_error = Some(member.as_bare().and_then(BareItem::as_nonneg_int).ok_or(bad)?),
                (14, b'o') if key == b"only-if-cached" => out.only_if_cached = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (15, b'm') if key == b"must-revalidate" => out.must_revalidate = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (15, b'm') if key == b"must-understand" => out.must_understand = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (16, b'p') if key == b"proxy-revalidate" => out.proxy_revalidate = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                (22, b's') if key == b"stale-while-revalidate" => out.stale_while_revalidate = Some(member.as_bare().and_then(BareItem::as_nonneg_int).ok_or(bad)?),
                _ => {}
            }
        }
        Ok(out)
    }
    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        let head_ints = [(b"max-age=".as_slice(), self.max_age), (b"s-maxage=", self.s_maxage)];
        let tail_ints = [(b"stale-while-revalidate=".as_slice(), self.stale_while_revalidate), (b"stale-if-error=", self.stale_if_error)];
        let flags = [
            (b"no-cache".as_slice(), self.no_cache),
            (b"no-store", self.no_store),
            (b"private", self.private),
            (b"public", self.public),
            (b"must-revalidate", self.must_revalidate),
            (b"must-understand", self.must_understand),
            (b"only-if-cached", self.only_if_cached),
            (b"proxy-revalidate", self.proxy_revalidate),
        ];
        for secs in [self.max_age, self.s_maxage, self.stale_while_revalidate, self.stale_if_error].into_iter().flatten() {
            ensure!((0..=SFV_INT_MAX).contains(&secs), CdnCacheError::InvalidDirective);
        }
        let has_any = head_ints.iter().chain(&tail_ints).any(|(_, v)| v.is_some()) || flags.iter().any(|(_, f)| *f);
        ensure!(has_any, CdnCacheError::Empty);
        stage_atomic::<256, _>(out, 64, |st| {
            let mut first = true;
            for &(k, v) in &head_ints {
                if let Some(secs) = v {
                    write_comma_sep(&mut first, st)?;
                    st.try_extend_from_slice(k)?;
                    write_i64_sink(secs, st)?;
                }
            }
            for &(k, flag) in &flags {
                if flag {
                    write_comma_sep(&mut first, st)?;
                    st.try_extend_from_slice(k)?;
                }
            }
            for &(k, v) in &tail_ints {
                if let Some(secs) = v {
                    write_comma_sep(&mut first, st)?;
                    st.try_extend_from_slice(k)?;
                    write_i64_sink(secs, st)?;
                }
            }
            Ok(())
        })
    }
    /// Transactionally encodes this [`CdnCacheControl`] as an RFC 9651 Structured Field Dictionary into `out`.
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        self.encode_into(&mut crate::sink::DynSinkRef(out))
    }
}
/// RFC 9211 §2 cache identifier (either a Structured Field Token or String).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheIdentifier<'a> {
    /// RFC 9651 Token cache identifier (e.g. `OriginCache`, `Cloudflare`).
    Token(&'a [u8]),
    /// RFC 9651 String cache identifier (e.g. `"CDN Edge"`).
    String(&'a [u8]),
}
/// Standard RFC 9211 §2.2 `fwd` reason tokens ordered from least to most cache-involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheStatusForward {
    /// `bypass`: cache was configured to not handle the request.
    Bypass,
    /// `method`: request method's semantics required forwarding.
    Method,
    /// `uri-miss`: cache did not contain any responses matching the target URI.
    UriMiss,
    /// `vary-miss`: cache contained a response for the URI, but none matched `Vary`.
    VaryMiss,
    /// `miss`: cache did not contain any usable response.
    Miss,
    /// `request`: cache was able to select a fresh response, but request directives prevented use.
    Request,
    /// `stale`: cache selected a response, but it was stale and needed validation/refresh.
    Stale,
    /// `partial`: cache selected a partial response that did not cover the full request.
    Partial,
}
impl CacheStatusForward {
    /// Parses a standard RFC 9211 §2.2 `fwd` token.
    #[inline]
    pub fn from_token(tok: &[u8]) -> Option<Self> {
        let &first = tok.first()?;
        match (tok.len(), first) {
            (4, b'm') if tok == b"miss" => Some(Self::Miss),
            (5, b's') if tok == b"stale" => Some(Self::Stale),
            (6, b'b') if tok == b"bypass" => Some(Self::Bypass),
            (6, b'm') if tok == b"method" => Some(Self::Method),
            (7, b'r') if tok == b"request" => Some(Self::Request),
            (7, b'p') if tok == b"partial" => Some(Self::Partial),
            (8, b'u') if tok == b"uri-miss" => Some(Self::UriMiss),
            (9, b'v') if tok == b"vary-miss" => Some(Self::VaryMiss),
            _ => None,
        }
    }
    /// Returns the canonical RFC 9211 token bytes for this forward reason.
    #[inline]
    pub const fn as_token(self) -> &'static [u8] {
        match self {
            Self::Bypass => b"bypass",
            Self::Method => b"method",
            Self::UriMiss => b"uri-miss",
            Self::VaryMiss => b"vary-miss",
            Self::Miss => b"miss",
            Self::Request => b"request",
            Self::Stale => b"stale",
            Self::Partial => b"partial",
        }
    }
}
/// Zero-copy parsed RFC 9211 `Cache-Status` list entry representing one cache hop.
#[derive(Clone, Copy, Debug)]
pub struct CacheStatusEntry<'a> {
    /// Cache identifier (Token or String).
    pub cache: CacheIdentifier<'a>,
    /// `;hit` boolean parameter (`true` when the request was satisfied by the cache).
    pub hit: bool,
    /// `;fwd=<token>` reason the request was forwarded to the next hop.
    pub fwd: Option<CacheStatusForward>,
    /// `;fwd-status=<integer>` HTTP status code returned by the next hop (`100..=999`).
    pub fwd_status: Option<u16>,
    /// `;ttl=<integer>` remaining freshness lifetime in seconds (may be negative per RFC 9211 §2.4).
    pub ttl: Option<i64>,
    /// `;stored` boolean parameter indicating whether the cache stored the response.
    pub stored: Option<bool>,
    /// `;collapsed` boolean parameter indicating whether the request was collapsed with another.
    pub collapsed: Option<bool>,
    /// `;key="..."` string parameter identifying the cache key.
    pub key: Option<&'a [u8]>,
    /// `;detail=...` string or token parameter carrying implementation-specific diagnostics.
    pub detail: Option<&'a [u8]>,
    /// `true` when `detail` should be encoded as a Structured Field Token rather than a String.
    pub detail_is_token: bool,
    /// Per-field bitmask tracking SFV String slices that came from parsed wire input containing escapes.
    raw_wire_fields: u8,
}
impl PartialEq for CacheStatusEntry<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.cache == other.cache
            && self.hit == other.hit
            && self.fwd == other.fwd
            && self.fwd_status == other.fwd_status
            && self.ttl == other.ttl
            && self.stored == other.stored
            && self.collapsed == other.collapsed
            && self.key == other.key
            && self.detail == other.detail
            && self.detail_is_token == other.detail_is_token
    }
}
impl Eq for CacheStatusEntry<'_> {}
impl core::hash::Hash for CacheStatusEntry<'_> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.cache.hash(state);
        self.hit.hash(state);
        self.fwd.hash(state);
        self.fwd_status.hash(state);
        self.ttl.hash(state);
        self.stored.hash(state);
        self.collapsed.hash(state);
        self.key.hash(state);
        self.detail.hash(state);
        self.detail_is_token.hash(state);
    }
}
impl<'a> CacheStatusEntry<'a> {
    const RAW_CACHE: u8 = 1 << 0;
    const RAW_KEY: u8 = 1 << 1;
    const RAW_DETAIL: u8 = 1 << 2;

    /// Creates a new [`CacheStatusEntry`] with a Token cache identifier and all parameters unset.
    #[inline]
    pub const fn token(name: &'a [u8]) -> Self {
        Self::new(CacheIdentifier::Token(name))
    }
    /// Creates a new [`CacheStatusEntry`] with a String cache identifier and all parameters unset.
    #[inline]
    pub const fn string(name: &'a [u8]) -> Self {
        Self::new(CacheIdentifier::String(name))
    }
    /// Creates a new [`CacheStatusEntry`] for `cache` with all parameters unset.
    #[inline]
    pub const fn new(cache: CacheIdentifier<'a>) -> Self {
        Self { cache, hit: false, fwd: None, fwd_status: None, ttl: None, stored: None, collapsed: None, key: None, detail: None, detail_is_token: false, raw_wire_fields: 0 }
    }
    crate::const_setters! {
        /// Sets `;hit`.
        with_hit(hit: bool) => hit = hit,
        /// Sets `;fwd=<reason>`.
        with_fwd(fwd: CacheStatusForward) => fwd = Some(fwd),
        /// Sets `;fwd-status=<status>`.
        with_fwd_status(status: u16) => fwd_status = Some(status),
        /// Sets `;ttl=<seconds>`.
        with_ttl(ttl: i64) => ttl = Some(ttl),
        /// Sets `;stored=<bool>`.
        with_stored(stored: bool) => stored = Some(stored),
        /// Sets `;collapsed=<bool>`.
        with_collapsed(collapsed: bool) => collapsed = Some(collapsed),
    }
    /// Sets `;key="..."`.
    #[inline]
    pub const fn with_key(mut self, key: &'a [u8]) -> Self {
        self.key = Some(key);
        self.raw_wire_fields &= !Self::RAW_KEY;
        self
    }
    /// Sets `;detail="..."` as a Structured Field String.
    #[inline]
    pub const fn with_detail(mut self, detail: &'a [u8]) -> Self {
        self.detail = Some(detail);
        self.detail_is_token = false;
        self.raw_wire_fields &= !Self::RAW_DETAIL;
        self
    }
    /// Sets `;detail=<token>` as a Structured Field Token.
    #[inline]
    pub const fn with_detail_token(mut self, detail: &'a [u8]) -> Self {
        self.detail = Some(detail);
        self.detail_is_token = true;
        self.raw_wire_fields &= !Self::RAW_DETAIL;
        self
    }
    fn from_sfv_member(member: ListMember<'a>) -> Result<Self, CdnCacheError> {
        let bad = CdnCacheError::InvalidDirective;
        let item = member.as_item().ok_or(bad)?;
        let (cache, mut raw_wire_fields) = match item.bare {
            BareItem::Token(t) => (CacheIdentifier::Token(t), 0u8),
            BareItem::String(s) => (CacheIdentifier::String(s), if crate::_swar::find_byte_swar(s, b'\\').is_some() { Self::RAW_CACHE } else { 0 }),
            _ => return Err(bad),
        };
        let mut entry = Self::new(cache);
        for (pk, pv) in item.params.iter() {
            let Some(&first) = pk.first() else {
                continue;
            };
            match (pk.len(), first) {
                (3, b'h') if pk == b"hit" => entry.hit = pv.as_bool().ok_or(bad)?,
                (3, b'f') if pk == b"fwd" => entry.fwd = Some(CacheStatusForward::from_token(pv.as_token().ok_or(bad)?).ok_or(bad)?),
                (3, b't') if pk == b"ttl" => entry.ttl = Some(pv.as_int().ok_or(bad)?),
                (3, b'k') if pk == b"key" => {
                    let s = pv.as_string().ok_or(bad)?;
                    entry.key = Some(s);
                    if crate::_swar::find_byte_swar(s, b'\\').is_some() {
                        raw_wire_fields |= Self::RAW_KEY;
                    } else {
                        raw_wire_fields &= !Self::RAW_KEY;
                    }
                }
                (6, b's') if pk == b"stored" => entry.stored = Some(pv.as_bool().ok_or(bad)?),
                (6, b'd') if pk == b"detail" => match pv {
                    BareItem::String(s) => {
                        entry.detail = Some(s);
                        entry.detail_is_token = false;
                        if crate::_swar::find_byte_swar(s, b'\\').is_some() {
                            raw_wire_fields |= Self::RAW_DETAIL;
                        } else {
                            raw_wire_fields &= !Self::RAW_DETAIL;
                        }
                    }
                    BareItem::Token(t) => {
                        entry.detail = Some(t);
                        entry.detail_is_token = true;
                        raw_wire_fields &= !Self::RAW_DETAIL;
                    }
                    _ => return Err(bad),
                },
                (9, b'c') if pk == b"collapsed" => entry.collapsed = Some(pv.as_bool().ok_or(bad)?),
                (10, b'f') if pk == b"fwd-status" => {
                    let status = pv.as_int().filter(|v| (100..=999).contains(v)).ok_or(bad)?;
                    entry.fwd_status = Some(status as u16);
                }
                _ => {}
            }
        }
        entry.raw_wire_fields = raw_wire_fields;
        Ok(entry)
    }
    fn write_body(&self, s: &mut dyn ByteSink) -> Result<(), CdnCacheError> {
        if let Some(st) = self.fwd_status {
            ensure!((100..=999).contains(&st), CdnCacheError::InvalidDirective);
        }
        if let Some(ttl) = self.ttl {
            ensure!((SFV_INT_MIN..=SFV_INT_MAX).contains(&ttl), CdnCacheError::InvalidDirective);
        }
        let bare = match self.cache {
            CacheIdentifier::Token(t) => BareItem::Token(t),
            CacheIdentifier::String(val) => {
                if (self.raw_wire_fields & Self::RAW_CACHE) != 0 {
                    BareItem::RawString(val)
                } else {
                    BareItem::String(val)
                }
            }
        };
        sfv::write_bare_item(bare, s)?;
        if self.hit {
            s.try_extend_from_slice(b";hit")?;
        }
        if let Some(fwd) = self.fwd {
            s.try_extend_from_slice(b";fwd=")?;
            s.try_extend_from_slice(fwd.as_token())?;
        }
        if let Some(st) = self.fwd_status {
            s.try_extend_from_slice(b";fwd-status=")?;
            write_i64_sink(st as i64, s)?;
        }
        if let Some(ttl) = self.ttl {
            s.try_extend_from_slice(b";ttl=")?;
            write_i64_sink(ttl, s)?;
        }
        if let Some(stored) = self.stored {
            s.try_extend_from_slice(if stored { b";stored" } else { b";stored=?0" })?;
        }
        if let Some(collapsed) = self.collapsed {
            s.try_extend_from_slice(if collapsed { b";collapsed" } else { b";collapsed=?0" })?;
        }
        if let Some(key) = self.key {
            s.try_extend_from_slice(b";key=")?;
            let item = if (self.raw_wire_fields & Self::RAW_KEY) != 0 { BareItem::RawString(key) } else { BareItem::String(key) };
            sfv::write_bare_item(item, s)?;
        }
        if let Some(detail) = self.detail {
            s.try_extend_from_slice(b";detail=")?;
            let item = if self.detail_is_token {
                BareItem::Token(detail)
            } else if (self.raw_wire_fields & Self::RAW_DETAIL) != 0 {
                BareItem::RawString(detail)
            } else {
                BareItem::String(detail)
            };
            sfv::write_bare_item(item, s)?;
        }
        Ok(())
    }
    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        stage_atomic::<256, _>(out, 64, |st| self.write_body(st))
    }
    /// Transactionally encodes this [`CacheStatusEntry`] as an RFC 9651 Structured Field Item into `out`.
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        self.encode_into(&mut crate::sink::DynSinkRef(out))
    }
}
/// Zero-copy streaming iterator over RFC 9211 `Cache-Status` list entries.
#[derive(Clone, Debug)]
pub struct CacheStatusIter<'a> {
    inner: sfv::ListIter<'a>,
}
impl<'a> Iterator for CacheStatusIter<'a> {
    type Item = Result<CacheStatusEntry<'a>, CdnCacheError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let res = self.inner.next()?;
        Some(res.map_err(CdnCacheError::from).and_then(CacheStatusEntry::from_sfv_member))
    }
}
impl core::iter::FusedIterator for CacheStatusIter<'_> {}
/// Parses an RFC 9211 `Cache-Status` Structured Field List into a zero-copy [`CacheStatusIter`].
#[inline(always)]
pub const fn parse_cache_status(input: &[u8]) -> CacheStatusIter<'_> {
    CacheStatusIter { inner: sfv::parse_list(input) }
}
#[inline(never)]
fn encode_cache_status_dyn(entries: &[CacheStatusEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
    ensure!(!entries.is_empty(), CdnCacheError::Empty);
    stage_atomic::<256, _>(out, entries.len().saturating_mul(48), |st| write_separated(st, entries, b", ", |entry, s| entry.write_body(s)))
}
/// Transactionally validates and encodes a slice of [`CacheStatusEntry`] items as an RFC 9211 `Cache-Status` header value into `out`.
#[inline(always)]
pub fn encode_cache_status<S: ByteSink + ?Sized>(entries: &[CacheStatusEntry<'_>], out: &mut S) -> Result<usize, CdnCacheError> {
    encode_cache_status_dyn(entries, &mut crate::sink::DynSinkRef(out))
}
/// Zero-copy validated RFC 9211 `Cache-Status` header wrapper implementing [`crate::TypedHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CacheStatus<'a> {
    raw: &'a [u8],
    count: usize,
}
impl<'a> CacheStatus<'a> {
    /// Validates a complete RFC 9211 `Cache-Status` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, CdnCacheError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CdnCacheError::Empty);
        let mut count = 0usize;
        for res in parse_cache_status(s) {
            let _ = res?;
            count += 1;
        }
        ensure!(count > 0, CdnCacheError::Empty);
        Ok(Self { raw: s, count })
    }
    /// Returns the number of cache-hop entries in this `Cache-Status` header.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Returns `true` if this `Cache-Status` header contains zero entries.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Returns the validated raw header bytes.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    /// Returns a zero-copy iterator over all validated [`CacheStatusEntry`] items.
    #[inline(always)]
    pub const fn iter(&self) -> CacheStatusIter<'a> {
        parse_cache_status(self.raw)
    }
    /// Transactionally encodes this validated `Cache-Status` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        write_atomic_slice(out, self.raw)
    }
}
/// Query-parameter matching mode for the `No-Vary-Search` `params` directive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NoVarySearchParams<'a> {
    /// No query parameters are ignored (`params=?0` or omitted).
    #[default]
    None,
    /// All query parameters are ignored (`params` / `params=?1`), subject to `except`.
    All,
    /// Only the listed query parameters are ignored (`params=("a" "b")`).
    List(sfv::InnerList<'a>),
}
/// Zero-copy iterator over string parameter names in a `No-Vary-Search` `params` or `except` list.
#[derive(Clone, Debug)]
pub struct NoVarySearchStringIter<'a> {
    inner: Option<sfv::InnerListIter<'a>>,
}
impl<'a> Iterator for NoVarySearchStringIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let it = self.inner.as_mut()?;
        for item in it {
            if let BareItem::String(s) = item.bare {
                return Some(s);
            }
        }
        None
    }
}
impl core::iter::FusedIterator for NoVarySearchStringIter<'_> {}
/// Zero-copy parsed `No-Vary-Search` Structured Field Dictionary (`draft-ietf-httpbis-no-vary-search`).
///
/// ```
/// use marbhttp_header_secure::cdn_cache::{NoVarySearch, NoVarySearchParams};
/// use marbhttp_header_secure::SliceSink;
///
/// let nvs = NoVarySearch::parse(b"key-order, params, except=(\"id\")").unwrap();
/// assert!(nvs.key_order);
/// assert_eq!(nvs.params, NoVarySearchParams::All);
/// assert!(nvs.ignores_param(b"utm_source"));
/// assert!(!nvs.ignores_param(b"id"));
///
/// let mut buf = [0u8; 64];
/// let mut sink = SliceSink::new(&mut buf);
/// nvs.encode(&mut sink).unwrap();
/// assert_eq!(sink.as_slice(), b"key-order, params, except=(\"id\")");
///
/// let list = NoVarySearch::parse(b"params=(\"utm_source\" \"fbclid\")").unwrap();
/// assert!(list.ignores_param(b"utm_source"));
/// assert!(!list.ignores_param(b"page"));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NoVarySearch<'a> {
    /// Whether query parameter ordering is ignored (`key-order`).
    pub key_order: bool,
    /// Query parameter ignore rule (`params`).
    pub params: NoVarySearchParams<'a>,
    /// Query parameters excluded from `params=?1` (`except=("...")`).
    pub except: Option<sfv::InnerList<'a>>,
}
impl<'a> NoVarySearch<'a> {
    /// Parses a `No-Vary-Search` Structured Field Dictionary in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, CdnCacheError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), CdnCacheError::Empty);
        let mut out = Self::default();
        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let bad = CdnCacheError::InvalidDirective;
            match key {
                b"key-order" => out.key_order = member.as_bare().and_then(BareItem::as_bool).ok_or(bad)?,
                b"params" => {
                    out.params = match member {
                        ListMember::Item(it) => match it.bare.as_bool().ok_or(bad)? {
                            true => NoVarySearchParams::All,
                            false => NoVarySearchParams::None,
                        },
                        ListMember::InnerList(il) => {
                            ensure!(sfv::is_string_inner_list(il), bad);
                            NoVarySearchParams::List(il)
                        }
                    };
                }
                b"except" => {
                    let il = member.as_inner_list().ok_or(bad)?;
                    ensure!(sfv::is_string_inner_list(il), bad);
                    out.except = Some(il);
                }
                _ => {}
            }
        }
        if out.except.is_some() {
            ensure!(matches!(out.params, NoVarySearchParams::All), CdnCacheError::InvalidDirective);
        }
        Ok(out)
    }
    /// Returns a zero-copy iterator over ignored parameter names when `params` is [`NoVarySearchParams::List`].
    #[inline]
    pub const fn params_iter(&self) -> NoVarySearchStringIter<'a> {
        match self.params {
            NoVarySearchParams::List(il) => NoVarySearchStringIter { inner: Some(il.iter()) },
            NoVarySearchParams::None | NoVarySearchParams::All => NoVarySearchStringIter { inner: None },
        }
    }
    /// Returns a zero-copy iterator over excepted parameter names in `except`, if present.
    #[inline]
    pub const fn except_iter(&self) -> NoVarySearchStringIter<'a> {
        match self.except {
            Some(il) => NoVarySearchStringIter { inner: Some(il.iter()) },
            None => NoVarySearchStringIter { inner: None },
        }
    }
    /// Returns `true` if `param_name` does not affect cache variance under this `No-Vary-Search` policy.
    #[inline]
    pub fn ignores_param(&self, param_name: &[u8]) -> bool {
        let key_has_enc = has_encoded_byte::<false, false>(param_name);
        match self.params {
            NoVarySearchParams::None => false,
            NoVarySearchParams::All => !self.except_iter().any(|p| decoded_eq_with_flags::<false, false, false, true>(param_name, key_has_enc, p, has_encoded_byte::<false, true>(p))),
            NoVarySearchParams::List(_) => self.params_iter().any(|p| decoded_eq_with_flags::<false, false, false, true>(param_name, key_has_enc, p, has_encoded_byte::<false, true>(p))),
        }
    }
    /// Pre-collects SFV `params`/`except` rules into `out` so matching never re-parses SFV per parameter.
    /// Returns `None` if the rule list exceeds `out.len()`.
    #[inline]
    fn collect_rules_into(&self, out: &mut [&'a [u8]]) -> Option<(bool, usize, u64)> {
        let (ignore_by_default, it) = match self.params {
            NoVarySearchParams::None => return Some((false, 0, 0)),
            NoVarySearchParams::All => (true, self.except_iter()),
            NoVarySearchParams::List(_) => (false, self.params_iter()),
        };
        let mut n = 0usize;
        let mut rule_enc_mask = 0u64;
        for rule in it {
            if n >= out.len() {
                return None;
            }
            if has_encoded_byte::<false, true>(rule) {
                rule_enc_mask |= 1u64 << n;
            }
            out[n] = rule;
            n += 1;
        }
        Some((ignore_by_default, n, rule_enc_mask))
    }
    #[cold]
    #[inline(never)]
    fn queries_equivalent_many_rules(&self, qa: &[u8], qb: &[u8], qa_enc: bool, qb_enc: bool) -> bool {
        let mut rules = [b"".as_slice(); MAX_NVS_RULES];
        let Some((ignore_by_default, rule_len, rule_enc_mask)) = self.collect_rules_into(&mut rules) else {
            return false;
        };
        queries_equiv_with_rules(self.key_order, (qa, qb), (qa_enc, qb_enc), ignore_by_default, &rules[..rule_len], rule_enc_mask)
    }
    /// Returns `true` if two query strings (with or without leading `?`) are cache-equivalent
    /// under this `No-Vary-Search` policy (`draft-ietf-httpbis-no-vary-search` §5) without heap allocation.
    ///
    /// Applies `application/x-www-form-urlencoded` decoding (`+` -> space, `%XX` -> byte) to query
    /// parameters and SFV unescaping + percent-decoding to `params`/`except` SFV strings, ignores parameters
    /// matched by `params`/`except`, and respects `key-order` while preserving relative value order
    /// for repeated keys. Fails closed (`false`) if rule or non-ignored query parameter counts
    /// exceed bounded stack limits.
    pub fn queries_equivalent(&self, query_a: &[u8], query_b: &[u8]) -> bool {
        if matches!(self.params, NoVarySearchParams::All) && self.except.is_none() {
            return true;
        }
        let qa = query_a.strip_prefix(b"?").unwrap_or(query_a);
        let qb = query_b.strip_prefix(b"?").unwrap_or(query_b);
        if qa == qb {
            return true;
        }
        let qa_enc = has_encoded_byte::<true, false>(qa);
        let qb_enc = has_encoded_byte::<true, false>(qb);
        if matches!(self.params, NoVarySearchParams::None) {
            return queries_equiv_with_rules(self.key_order, (qa, qb), (qa_enc, qb_enc), false, &[], 0);
        }
        let mut small_rules = [b"".as_slice(); 8];
        if let Some((ignore_by_default, rule_len, rule_enc_mask)) = self.collect_rules_into(&mut small_rules) {
            return queries_equiv_with_rules(self.key_order, (qa, qb), (qa_enc, qb_enc), ignore_by_default, &small_rules[..rule_len], rule_enc_mask);
        }
        self.queries_equivalent_many_rules(qa, qb, qa_enc, qb_enc)
    }
    /// Returns `true` if two request targets or URLs are cache-equivalent under this `No-Vary-Search`
    /// policy (identical path/authority before `?`, ignoring any `#fragment`, and equivalent queries).
    #[inline]
    pub fn urls_equivalent(&self, url_a: &[u8], url_b: &[u8]) -> bool {
        #[inline]
        fn split_url(u: &[u8]) -> (&[u8], &[u8]) {
            let mut i = 0usize;
            for &chunk in u.as_chunks::<8>().0 {
                let w = u64::from_ne_bytes(chunk);
                let q = w ^ 0x3f3f_3f3f_3f3f_3f3f;
                let h = w ^ 0x2323_2323_2323_2323;
                let m = ((q.wrapping_sub(0x0101_0101_0101_0101) & !q) | (h.wrapping_sub(0x0101_0101_0101_0101) & !h)) & 0x8080_8080_8080_8080;
                if m != 0 {
                    break;
                }
                i += 8;
            }
            for (rel, &b) in u[i..].iter().enumerate() {
                if b == b'#' {
                    return (&u[..i + rel], b"");
                }
                if b == b'?' {
                    let pos = i + rel;
                    let tail = &u[pos + 1..];
                    let q = match crate::_swar::find_byte_swar(tail, b'#') {
                        Some(j) => &tail[..j],
                        None => tail,
                    };
                    return (&u[..pos], q);
                }
            }
            (u, b"")
        }
        let (base_a, qa) = split_url(url_a);
        let (base_b, qb) = split_url(url_b);
        base_a == base_b && self.queries_equivalent(qa, qb)
    }
    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        ensure!(self.key_order || !matches!(self.params, NoVarySearchParams::None) || self.except.is_some(), CdnCacheError::Empty);
        if self.except.is_some() {
            ensure!(matches!(self.params, NoVarySearchParams::All), CdnCacheError::InvalidDirective);
        }
        stage_atomic::<256, _>(out, 64, |st| {
            let mut first = true;
            let write_str_list = |s: &mut dyn ByteSink, it: NoVarySearchStringIter<'a>| -> Result<(), CdnCacheError> {
                s.try_push(b'(')?;
                write_separated(s, it, b" ", |name, out| sfv::write_bare_item(BareItem::RawString(name), out).map_err(CdnCacheError::from))?;
                Ok(s.try_push(b')')?)
            };
            if self.key_order {
                write_comma_sep(&mut first, st)?;
                st.try_extend_from_slice(b"key-order")?;
            }
            match self.params {
                NoVarySearchParams::None => {}
                NoVarySearchParams::All => {
                    write_comma_sep(&mut first, st)?;
                    st.try_extend_from_slice(b"params")?;
                }
                NoVarySearchParams::List(_) => {
                    write_comma_sep(&mut first, st)?;
                    st.try_extend_from_slice(b"params=")?;
                    write_str_list(st, self.params_iter())?;
                }
            }
            if self.except.is_some() {
                write_comma_sep(&mut first, st)?;
                st.try_extend_from_slice(b"except=")?;
                write_str_list(st, self.except_iter())?;
            }
            Ok(())
        })
    }
    /// Transactionally encodes this [`NoVarySearch`] header as an RFC 9651 Structured Field Dictionary into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        self.encode_into(&mut crate::sink::DynSinkRef(out))
    }
}
crate::typed::impl_typed_headers! {
    CdnCacheControl => (TypedHeaderName::Custom(b"cdn-cache-control"), CdnCacheError, CdnCacheError, Self::parse, Self::encode);
    CacheStatus<'a> => (TypedHeaderName::Custom(b"cache-status"), CdnCacheError, CdnCacheError, Self::parse, Self::encode);
    NoVarySearch<'a> => (TypedHeaderName::Custom(b"no-vary-search"), CdnCacheError, CdnCacheError, Self::parse, Self::encode);
}
#[derive(Clone, Copy)]
struct QueryParamIter<'a> {
    rest: &'a [u8],
}
impl<'a> QueryParamIter<'a> {
    #[inline]
    const fn new(query: &'a [u8]) -> Self {
        Self { rest: query }
    }
}
impl<'a> Iterator for QueryParamIter<'a> {
    type Item = (&'a [u8], &'a [u8]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let (seg, next_rest) = match crate::_swar::find_byte_swar(self.rest, b'&') {
                Some(i) => (&self.rest[..i], &self.rest[i + 1..]),
                None => (self.rest, b"".as_slice()),
            };
            self.rest = next_rest;
            if seg.is_empty() {
                continue;
            }
            return Some(match crate::_swar::find_byte_swar(seg, b'=') {
                Some(eq) => (&seg[..eq], &seg[eq + 1..]),
                None => (seg, b"".as_slice()),
            });
        }
        None
    }
}
#[inline]
fn compare_sorted_params(slice_a: &mut [(&[u8], &[u8], u16)], slice_b: &mut [(&[u8], &[u8], u16)], qa_enc: bool, qb_enc: bool) -> bool {
    if !qa_enc && !qb_enc {
        slice_a.sort_unstable_by(|x, y| x.0.cmp(y.0).then_with(|| x.2.cmp(&y.2)));
        slice_b.sort_unstable_by(|x, y| x.0.cmp(y.0).then_with(|| x.2.cmp(&y.2)));
        return slice_a.iter().zip(slice_b.iter()).all(|(&(ka, va, _), &(kb, vb, _))| ka == kb && va == vb);
    }
    let cmp_entry = |x: &(&[u8], &[u8], u16), y: &(&[u8], &[u8], u16)| form_decoded_cmp_flagged(x.0, (x.2 & 1) != 0, y.0, (y.2 & 1) != 0).then_with(|| (x.2 >> 1).cmp(&(y.2 >> 1)));
    slice_a.sort_unstable_by(cmp_entry);
    slice_b.sort_unstable_by(cmp_entry);
    for (&(ka, va, ta), &(kb, vb, tb)) in slice_a.iter().zip(slice_b.iter()) {
        if !decoded_eq_with_flags::<true, false, true, false>(ka, (ta & 1) != 0, kb, (tb & 1) != 0) || !decoded_eq::<true, true>(va, vb) {
            return false;
        }
    }
    true
}
#[cold]
#[inline(never)]
fn queries_equiv_unordered_large(qa: &[u8], qb: &[u8], qa_enc: bool, qb_enc: bool, is_ignored: &dyn Fn(&[u8], bool) -> bool) -> bool {
    let mut buf_a = [(b"".as_slice(), b"".as_slice(), 0u16); MAX_NVS_QUERY_PARAMS];
    let mut buf_b = [(b"".as_slice(), b"".as_slice(), 0u16); MAX_NVS_QUERY_PARAMS];
    let Some(len_a) = collect_kept_params(qa, qa_enc, &is_ignored, &mut buf_a) else {
        return false;
    };
    let Some(len_b) = collect_kept_params(qb, qb_enc, &is_ignored, &mut buf_b) else {
        return false;
    };
    if len_a != len_b {
        return false;
    }
    if len_a == 0 {
        return true;
    }
    compare_sorted_params(&mut buf_a[..len_a], &mut buf_b[..len_b], qa_enc, qb_enc)
}
#[inline]
fn queries_equiv_unordered(qa: &[u8], qb: &[u8], qa_enc: bool, qb_enc: bool, is_ignored: &impl Fn(&[u8], bool) -> bool) -> bool {
    let mut buf_a = [(b"".as_slice(), b"".as_slice(), 0u16); 8];
    let mut buf_b = [(b"".as_slice(), b"".as_slice(), 0u16); 8];
    let (Some(len_a), Some(len_b)) = (collect_kept_params(qa, qa_enc, is_ignored, &mut buf_a), collect_kept_params(qb, qb_enc, is_ignored, &mut buf_b)) else {
        return queries_equiv_unordered_large(qa, qb, qa_enc, qb_enc, is_ignored);
    };
    if len_a != len_b {
        return false;
    }
    if len_a == 0 {
        return true;
    }
    compare_sorted_params(&mut buf_a[..len_a], &mut buf_b[..len_b], qa_enc, qb_enc)
}
#[inline]
fn queries_equiv_with_rules(key_order: bool, (qa, qb): (&[u8], &[u8]), (qa_enc, qb_enc): (bool, bool), ignore_by_default: bool, active_rules: &[&[u8]], rule_enc_mask: u64) -> bool {
    let is_ignored = |raw_key: &[u8], key_has_enc: bool| -> bool {
        if active_rules.is_empty() {
            return ignore_by_default;
        }
        let mut matched = false;
        if !key_has_enc && rule_enc_mask == 0 {
            for &r in active_rules {
                if raw_key == r {
                    matched = true;
                    break;
                }
            }
        } else {
            for (idx, &r) in active_rules.iter().enumerate() {
                let rule_has_enc = (rule_enc_mask & (1u64 << idx)) != 0;
                if decoded_eq_with_flags::<true, false, false, true>(raw_key, key_has_enc, r, rule_has_enc) {
                    matched = true;
                    break;
                }
            }
        }
        if ignore_by_default {
            !matched
        } else {
            matched
        }
    };
    if !key_order {
        let mut ia = QueryParamIter::new(qa).filter(|&(k, _)| !is_ignored(k, qa_enc && has_encoded_byte::<true, false>(k)));
        let mut ib = QueryParamIter::new(qb).filter(|&(k, _)| !is_ignored(k, qb_enc && has_encoded_byte::<true, false>(k)));
        loop {
            match (ia.next(), ib.next()) {
                (Some((ka, va)), Some((kb, vb))) => {
                    if !qa_enc && !qb_enc {
                        if ka != kb || va != vb {
                            return false;
                        }
                    } else if !decoded_eq::<true, true>(ka, kb) || !decoded_eq::<true, true>(va, vb) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
    queries_equiv_unordered(qa, qb, qa_enc, qb_enc, &is_ignored)
}
#[inline]
fn collect_kept_params<'a>(query: &'a [u8], query_has_enc: bool, is_ignored: &impl Fn(&[u8], bool) -> bool, out: &mut [(&'a [u8], &'a [u8], u16)]) -> Option<usize> {
    let mut n = 0usize;
    for (k, v) in QueryParamIter::new(query) {
        let k_enc = query_has_enc && has_encoded_byte::<true, false>(k);
        if is_ignored(k, k_enc) {
            continue;
        }
        if n >= out.len() {
            return None;
        }
        out[n] = (k, v, ((n as u16) << 1) | u16::from(k_enc));
        n += 1;
    }
    Some(n)
}
struct DecodedIter<'a, const FORM: bool, const SFV: bool> {
    s: &'a [u8],
    pos: usize,
}
impl<'a, const FORM: bool, const SFV: bool> DecodedIter<'a, FORM, SFV> {
    #[inline(always)]
    fn next_raw_byte(&mut self) -> Option<u8> {
        let &b = self.s.get(self.pos)?;
        if SFV && b == b'\\' && self.pos + 1 < self.s.len() {
            let escaped = self.s[self.pos + 1];
            self.pos += 2;
            return Some(escaped);
        }
        self.pos += 1;
        Some(b)
    }
    #[inline(always)]
    fn peek_raw_byte(&self, offset: usize) -> Option<(u8, usize)> {
        let idx = self.pos + offset;
        let &b = self.s.get(idx)?;
        if SFV && b == b'\\' && idx + 1 < self.s.len() {
            return Some((self.s[idx + 1], offset + 2));
        }
        Some((b, offset + 1))
    }
}
impl<'a, const FORM: bool, const SFV: bool> Iterator for DecodedIter<'a, FORM, SFV> {
    type Item = u8;
    #[inline]
    fn next(&mut self) -> Option<u8> {
        let b = self.next_raw_byte()?;
        if FORM && b == b'+' {
            return Some(b' ');
        }
        if b == b'%'
            && let Some((h1, off1)) = self.peek_raw_byte(0)
            && let Some((h2, off2)) = self.peek_raw_byte(off1)
        {
            let hi = HEX_LUT_STATIC[h1 as usize];
            let lo = HEX_LUT_STATIC[h2 as usize];
            if (hi | lo) != 0xFF {
                self.pos += off2;
                return Some((hi << 4) | lo);
            }
        }
        Some(b)
    }
}
#[inline]
fn has_encoded_byte<const FORM: bool, const SFV: bool>(s: &[u8]) -> bool {
    if !FORM && !SFV {
        return crate::_swar::find_byte_swar(s, b'%').is_some();
    }
    let (chunks, rem) = s.as_chunks::<8>();
    for &c in chunks {
        let w = u64::from_ne_bytes(c);
        let p = w ^ 0x2525_2525_2525_2525;
        let mut m = p.wrapping_sub(0x0101_0101_0101_0101) & !p;
        if FORM {
            let pl = w ^ 0x2b2b_2b2b_2b2b_2b2b;
            m |= pl.wrapping_sub(0x0101_0101_0101_0101) & !pl;
        }
        if SFV {
            let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
            m |= bs.wrapping_sub(0x0101_0101_0101_0101) & !bs;
        }
        if (m & 0x8080_8080_8080_8080) != 0 {
            return true;
        }
    }
    for &b in rem {
        if b == b'%' || (FORM && b == b'+') || (SFV && b == b'\\') {
            return true;
        }
    }
    false
}
#[inline]
fn decoded_eq_with_flags<const FORM_A: bool, const SFV_A: bool, const FORM_B: bool, const SFV_B: bool>(a: &[u8], a_enc: bool, b: &[u8], b_enc: bool) -> bool {
    if !a_enc && !b_enc {
        return a == b;
    }
    if FORM_A == FORM_B && SFV_A == SFV_B && a == b {
        return true;
    }
    let mut ia = DecodedIter::<FORM_A, SFV_A> { s: a, pos: 0 };
    let mut ib = DecodedIter::<FORM_B, SFV_B> { s: b, pos: 0 };
    loop {
        match (ia.next(), ib.next()) {
            (Some(ba), Some(bb)) if ba == bb => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}
#[inline]
fn decoded_eq<const FORM_A: bool, const FORM_B: bool>(a: &[u8], b: &[u8]) -> bool {
    decoded_eq_with_flags::<FORM_A, false, FORM_B, false>(a, has_encoded_byte::<FORM_A, false>(a), b, has_encoded_byte::<FORM_B, false>(b))
}
#[inline]
fn form_decoded_cmp_flagged(a: &[u8], a_enc: bool, b: &[u8], b_enc: bool) -> core::cmp::Ordering {
    if a == b {
        return core::cmp::Ordering::Equal;
    }
    if !a_enc && !b_enc {
        return a.cmp(b);
    }
    let mut ia = DecodedIter::<true, false> { s: a, pos: 0 };
    let mut ib = DecodedIter::<true, false> { s: b, pos: 0 };
    loop {
        match (ia.next(), ib.next()) {
            (Some(ba), Some(bb)) => match ba.cmp(&bb) {
                core::cmp::Ordering::Equal => {}
                ord => return ord,
            },
            (None, None) => return core::cmp::Ordering::Equal,
            (None, Some(_)) => return core::cmp::Ordering::Less,
            (Some(_), None) => return core::cmp::Ordering::Greater,
        }
    }
}
