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
    sfv::{self, BareItem, ListMember, SfvError},
    sink::write_atomic,
    trim_ows, write_i64_sink, ByteSink, TypedHeader, TypedHeaderName,
};

const SFV_INT_MAX: i64 = 999_999_999_999_999;
const SFV_INT_MIN: i64 = -999_999_999_999_999;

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
fn expect_nonneg_int(member: ListMember<'_>) -> Result<i64, CdnCacheError> {
    match member {
        ListMember::Item(item) => match item.bare {
            BareItem::Integer(v) if v >= 0 => Ok(v),
            _ => Err(CdnCacheError::InvalidDirective),
        },
        ListMember::InnerList(_) => Err(CdnCacheError::InvalidDirective),
    }
}

#[inline]
fn expect_bool_directive(member: ListMember<'_>) -> Result<bool, CdnCacheError> {
    match member {
        ListMember::Item(item) => match item.bare {
            BareItem::Boolean(b) => Ok(b),
            _ => Err(CdnCacheError::InvalidDirective),
        },
        ListMember::InnerList(_) => Err(CdnCacheError::InvalidDirective),
    }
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

    /// Sets `max-age` in seconds.
    #[inline]
    pub const fn with_max_age(mut self, secs: i64) -> Self {
        self.max_age = Some(secs);
        self
    }

    /// Sets `s-maxage` in seconds.
    #[inline]
    pub const fn with_s_maxage(mut self, secs: i64) -> Self {
        self.s_maxage = Some(secs);
        self
    }

    /// Sets `no-cache`.
    #[inline]
    pub const fn with_no_cache(mut self, enabled: bool) -> Self {
        self.no_cache = enabled;
        self
    }

    /// Sets `no-store`.
    #[inline]
    pub const fn with_no_store(mut self, enabled: bool) -> Self {
        self.no_store = enabled;
        self
    }

    /// Sets `private`.
    #[inline]
    pub const fn with_private(mut self, enabled: bool) -> Self {
        self.private = enabled;
        self
    }

    /// Sets `public`.
    #[inline]
    pub const fn with_public(mut self, enabled: bool) -> Self {
        self.public = enabled;
        self
    }

    /// Sets `must-revalidate`.
    #[inline]
    pub const fn with_must_revalidate(mut self, enabled: bool) -> Self {
        self.must_revalidate = enabled;
        self
    }

    /// Sets `must-understand` (RFC 9111 §5.2.2.3).
    #[inline]
    pub const fn with_must_understand(mut self, enabled: bool) -> Self {
        self.must_understand = enabled;
        self
    }

    /// Sets `only-if-cached` (RFC 9111 §5.2.1.7).
    #[inline]
    pub const fn with_only_if_cached(mut self, enabled: bool) -> Self {
        self.only_if_cached = enabled;
        self
    }

    /// Sets `proxy-revalidate`.
    #[inline]
    pub const fn with_proxy_revalidate(mut self, enabled: bool) -> Self {
        self.proxy_revalidate = enabled;
        self
    }

    /// Sets `stale-while-revalidate` in seconds.
    #[inline]
    pub const fn with_stale_while_revalidate(mut self, secs: i64) -> Self {
        self.stale_while_revalidate = Some(secs);
        self
    }

    /// Sets `stale-if-error` in seconds.
    #[inline]
    pub const fn with_stale_if_error(mut self, secs: i64) -> Self {
        self.stale_if_error = Some(secs);
        self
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
            match (key.len(), first) {
                (6, b'p') if key == b"public" => out.public = expect_bool_directive(member)?,
                (7, b'm') if key == b"max-age" => out.max_age = Some(expect_nonneg_int(member)?),
                (7, b'p') if key == b"private" => out.private = expect_bool_directive(member)?,
                (8, b's') if key == b"s-maxage" => out.s_maxage = Some(expect_nonneg_int(member)?),
                (8, b'n') if key == b"no-cache" => out.no_cache = expect_bool_directive(member)?,
                (8, b'n') if key == b"no-store" => out.no_store = expect_bool_directive(member)?,
                (14, b's') if key == b"stale-if-error" => out.stale_if_error = Some(expect_nonneg_int(member)?),
                (14, b'o') if key == b"only-if-cached" => out.only_if_cached = expect_bool_directive(member)?,
                (15, b'm') if key == b"must-revalidate" => out.must_revalidate = expect_bool_directive(member)?,
                (15, b'm') if key == b"must-understand" => out.must_understand = expect_bool_directive(member)?,
                (16, b'p') if key == b"proxy-revalidate" => out.proxy_revalidate = expect_bool_directive(member)?,
                (22, b's') if key == b"stale-while-revalidate" => out.stale_while_revalidate = Some(expect_nonneg_int(member)?),
                _ => {}
            }
        }
        Ok(out)
    }

    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        for secs in [self.max_age, self.s_maxage, self.stale_while_revalidate, self.stale_if_error].into_iter().flatten() {
            ensure!((0..=SFV_INT_MAX).contains(&secs), CdnCacheError::InvalidDirective);
        }
        let has_any = self.max_age.is_some()
            || self.s_maxage.is_some()
            || self.no_cache
            || self.no_store
            || self.private
            || self.public
            || self.must_revalidate
            || self.must_understand
            || self.only_if_cached
            || self.proxy_revalidate
            || self.stale_while_revalidate.is_some()
            || self.stale_if_error.is_some();
        ensure!(has_any, CdnCacheError::Empty);
        if out.is_unbounded() {
            out.reserve(64);
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            let mut first = true;
            let mut sep = |s: &mut dyn ByteSink| -> Result<(), CdnCacheError> {
                if !first {
                    s.try_extend_from_slice(b", ")?;
                }
                first = false;
                Ok(())
            };
            if let Some(secs) = self.max_age {
                sep(&mut st)?;
                st.try_extend_from_slice(b"max-age=")?;
                write_i64_sink(secs, &mut st)?;
            }
            if let Some(secs) = self.s_maxage {
                sep(&mut st)?;
                st.try_extend_from_slice(b"s-maxage=")?;
                write_i64_sink(secs, &mut st)?;
            }
            for (k, flag) in [
                (b"no-cache".as_slice(), self.no_cache),
                (b"no-store", self.no_store),
                (b"private", self.private),
                (b"public", self.public),
                (b"must-revalidate", self.must_revalidate),
                (b"must-understand", self.must_understand),
                (b"only-if-cached", self.only_if_cached),
                (b"proxy-revalidate", self.proxy_revalidate),
            ] {
                if flag {
                    sep(&mut st)?;
                    st.try_extend_from_slice(k)?;
                }
            }
            if let Some(secs) = self.stale_while_revalidate {
                sep(&mut st)?;
                st.try_extend_from_slice(b"stale-while-revalidate=")?;
                write_i64_sink(secs, &mut st)?;
            }
            if let Some(secs) = self.stale_if_error {
                sep(&mut st)?;
                st.try_extend_from_slice(b"stale-if-error=")?;
                write_i64_sink(secs, &mut st)?;
            }
            st.finish()?;
            Ok(())
        })
    }

    /// Transactionally encodes this [`CdnCacheControl`] as an RFC 9651 Structured Field Dictionary into `out`.
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        self.encode_into(&mut crate::sink::DynSinkRef(out))
    }
}

impl<'a> TypedHeader<'a> for CdnCacheControl {
    type DecodeError = CdnCacheError;
    type EncodeError = CdnCacheError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"cdn-cache-control");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
}

impl<'a> CacheStatusEntry<'a> {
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
        Self { cache, hit: false, fwd: None, fwd_status: None, ttl: None, stored: None, collapsed: None, key: None, detail: None, detail_is_token: false }
    }

    /// Sets `;hit`.
    #[inline]
    pub const fn with_hit(mut self, hit: bool) -> Self {
        self.hit = hit;
        self
    }

    /// Sets `;fwd=<reason>`.
    #[inline]
    pub const fn with_fwd(mut self, fwd: CacheStatusForward) -> Self {
        self.fwd = Some(fwd);
        self
    }

    /// Sets `;fwd-status=<status>`.
    #[inline]
    pub const fn with_fwd_status(mut self, status: u16) -> Self {
        self.fwd_status = Some(status);
        self
    }

    /// Sets `;ttl=<seconds>`.
    #[inline]
    pub const fn with_ttl(mut self, ttl: i64) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Sets `;stored=<bool>`.
    #[inline]
    pub const fn with_stored(mut self, stored: bool) -> Self {
        self.stored = Some(stored);
        self
    }

    /// Sets `;collapsed=<bool>`.
    #[inline]
    pub const fn with_collapsed(mut self, collapsed: bool) -> Self {
        self.collapsed = Some(collapsed);
        self
    }

    /// Sets `;key="..."`.
    #[inline]
    pub const fn with_key(mut self, key: &'a [u8]) -> Self {
        self.key = Some(key);
        self
    }

    /// Sets `;detail="..."` as a Structured Field String.
    #[inline]
    pub const fn with_detail(mut self, detail: &'a [u8]) -> Self {
        self.detail = Some(detail);
        self.detail_is_token = false;
        self
    }

    /// Sets `;detail=<token>` as a Structured Field Token.
    #[inline]
    pub const fn with_detail_token(mut self, detail: &'a [u8]) -> Self {
        self.detail = Some(detail);
        self.detail_is_token = true;
        self
    }

    fn from_sfv_member(member: ListMember<'a>) -> Result<Self, CdnCacheError> {
        let item = match member {
            ListMember::Item(it) => it,
            ListMember::InnerList(_) => return Err(CdnCacheError::InvalidDirective),
        };
        let cache = match item.bare {
            BareItem::Token(t) => CacheIdentifier::Token(t),
            BareItem::String(s) => CacheIdentifier::String(s),
            _ => return Err(CdnCacheError::InvalidDirective),
        };
        let mut entry = Self::new(cache);
        for (pk, pv) in item.params.iter() {
            let Some(&first) = pk.first() else {
                continue;
            };
            match (pk.len(), first) {
                (3, b'h') if pk == b"hit" => match pv {
                    BareItem::Boolean(b) => entry.hit = b,
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (3, b'f') if pk == b"fwd" => match pv {
                    BareItem::Token(t) => entry.fwd = Some(CacheStatusForward::from_token(t).ok_or(CdnCacheError::InvalidDirective)?),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (3, b't') if pk == b"ttl" => match pv {
                    BareItem::Integer(v) => entry.ttl = Some(v),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (3, b'k') if pk == b"key" => match pv {
                    BareItem::String(s) => entry.key = Some(s),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (6, b's') if pk == b"stored" => match pv {
                    BareItem::Boolean(b) => entry.stored = Some(b),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (6, b'd') if pk == b"detail" => match pv {
                    BareItem::String(s) => {
                        entry.detail = Some(s);
                        entry.detail_is_token = false;
                    }
                    BareItem::Token(t) => {
                        entry.detail = Some(t);
                        entry.detail_is_token = true;
                    }
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (9, b'c') if pk == b"collapsed" => match pv {
                    BareItem::Boolean(b) => entry.collapsed = Some(b),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                (10, b'f') if pk == b"fwd-status" => match pv {
                    BareItem::Integer(v) if (100..=999).contains(&v) => entry.fwd_status = Some(v as u16),
                    _ => return Err(CdnCacheError::InvalidDirective),
                },
                _ => {}
            }
        }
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
            CacheIdentifier::String(s) => BareItem::String(s),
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
            sfv::write_bare_item(BareItem::String(key), s)?;
        }
        if let Some(detail) = self.detail {
            s.try_extend_from_slice(b";detail=")?;
            let item = if self.detail_is_token { BareItem::Token(detail) } else { BareItem::String(detail) };
            sfv::write_bare_item(item, s)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        if out.is_unbounded() {
            out.reserve(64);
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            self.write_body(&mut st)?;
            st.finish()?;
            Ok(())
        })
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
    if out.is_unbounded() {
        out.reserve(entries.len().saturating_mul(48));
    }
    write_atomic(out, |s| {
        let mut st = crate::sink::StageSink::<256>::new(s);
        for (i, entry) in entries.iter().enumerate() {
            if i > 0 {
                st.try_extend_from_slice(b", ")?;
            }
            entry.write_body(&mut st)?;
        }
        st.finish()?;
        Ok(())
    })
}

/// Transactionally validates and encodes a slice of [`CacheStatusEntry`] items as an RFC 9211 `Cache-Status` header value into `out`.
#[inline(always)]
pub fn encode_cache_status<S: ByteSink + ?Sized>(entries: &[CacheStatusEntry<'_>], out: &mut S) -> Result<usize, CdnCacheError> {
    encode_cache_status_dyn(entries, &mut crate::sink::DynSinkRef(out))
}

/// Zero-copy validated RFC 9211 `Cache-Status` header wrapper implementing [`TypedHeader`].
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
        write_atomic(out, |s| Ok(s.try_extend_from_slice(self.raw)?))
    }
}

impl<'a> TypedHeader<'a> for CacheStatus<'a> {
    type DecodeError = CdnCacheError;
    type EncodeError = CdnCacheError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"cache-status");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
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

#[inline]
fn validate_string_inner_list(il: sfv::InnerList<'_>) -> Result<(), CdnCacheError> {
    for item in il.iter() {
        ensure!(matches!(item.bare, BareItem::String(_)), CdnCacheError::InvalidDirective);
    }
    Ok(())
}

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
            match key {
                b"key-order" => out.key_order = expect_bool_directive(member)?,
                b"params" => {
                    out.params = match member {
                        ListMember::Item(it) => match it.bare {
                            BareItem::Boolean(true) => NoVarySearchParams::All,
                            BareItem::Boolean(false) => NoVarySearchParams::None,
                            _ => return Err(CdnCacheError::InvalidDirective),
                        },
                        ListMember::InnerList(il) => {
                            validate_string_inner_list(il)?;
                            NoVarySearchParams::List(il)
                        }
                    };
                }
                b"except" => match member {
                    ListMember::InnerList(il) => {
                        validate_string_inner_list(il)?;
                        out.except = Some(il);
                    }
                    ListMember::Item(_) => return Err(CdnCacheError::InvalidDirective),
                },
                _ => {}
            }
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
        match self.params {
            NoVarySearchParams::None => false,
            NoVarySearchParams::All => !self.except_iter().any(|p| p == param_name),
            NoVarySearchParams::List(_) => self.params_iter().any(|p| p == param_name),
        }
    }

    #[inline(never)]
    fn encode_into(&self, out: &mut dyn ByteSink) -> Result<usize, CdnCacheError> {
        ensure!(self.key_order || !matches!(self.params, NoVarySearchParams::None) || self.except.is_some(), CdnCacheError::Empty);
        if out.is_unbounded() {
            out.reserve(64);
        }
        write_atomic(out, |s| {
            let mut st = crate::sink::StageSink::<256>::new(s);
            let mut first = true;
            let mut sep = |s: &mut dyn ByteSink| -> Result<(), CdnCacheError> {
                if !first {
                    s.try_extend_from_slice(b", ")?;
                }
                first = false;
                Ok(())
            };
            let write_str_list = |s: &mut dyn ByteSink, it: NoVarySearchStringIter<'a>| -> Result<(), CdnCacheError> {
                s.try_push(b'(')?;
                for (i, name) in it.enumerate() {
                    if i > 0 {
                        s.try_push(b' ')?;
                    }
                    sfv::write_bare_item(BareItem::String(name), s)?;
                }
                s.try_push(b')')?;
                Ok(())
            };
            if self.key_order {
                sep(&mut st)?;
                st.try_extend_from_slice(b"key-order")?;
            }
            match self.params {
                NoVarySearchParams::None => {}
                NoVarySearchParams::All => {
                    sep(&mut st)?;
                    st.try_extend_from_slice(b"params")?;
                }
                NoVarySearchParams::List(_) => {
                    sep(&mut st)?;
                    st.try_extend_from_slice(b"params=")?;
                    write_str_list(&mut st, self.params_iter())?;
                }
            }
            if self.except.is_some() {
                sep(&mut st)?;
                st.try_extend_from_slice(b"except=")?;
                write_str_list(&mut st, self.except_iter())?;
            }
            st.finish()?;
            Ok(())
        })
    }

    /// Transactionally encodes this [`NoVarySearch`] header as an RFC 9651 Structured Field Dictionary into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, CdnCacheError> {
        self.encode_into(&mut crate::sink::DynSinkRef(out))
    }
}

impl<'a> TypedHeader<'a> for NoVarySearch<'a> {
    type DecodeError = CdnCacheError;
    type EncodeError = CdnCacheError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"no-vary-search");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}
