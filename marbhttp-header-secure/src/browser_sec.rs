//! Zero-dependency, `no_std`-compatible browser security headers and W3C Fetch Metadata CSRF evaluator.
//!
//! All headers in this module use [`crate::TypedHeaderName::Custom`] so [`crate::KnownHeader::COUNT`] remains unchanged.
//!
//! ```
//! use marbhttp_header_secure::browser_sec::{evaluate_fetch_metadata, CrossOriginOpenerPolicy, FetchMetadataDecision, SecFetchDest, SecFetchMode, SecFetchSite, XContentTypeOptions};
//! assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false), FetchMetadataDecision::Reject);
//! assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true), FetchMetadataDecision::Allow);
//! assert_eq!(CrossOriginOpenerPolicy::parse(b"same-origin").unwrap(), CrossOriginOpenerPolicy::SameOrigin);
//! assert_eq!(XContentTypeOptions::parse(b"nosniff").unwrap(), XContentTypeOptions::NoSniff);
//! ```

use crate::{doc_err_enum, ensure, sfv, sink::write_atomic, trim_ows, ByteSink, SinkOverflow, SliceSink, TypedHeader, TypedHeaderName};

doc_err_enum! { /// Error returned when parsing or encoding a browser security or Fetch Metadata header.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum BrowserSecError {
    Empty => "Header value was empty or whitespace-only.", "empty browser security header value";
    InvalidValue => "Header value was not a recognized token for this header.", "invalid browser security header value";
    Overflow => "Destination `ByteSink` overflowed or builder capacity was exceeded.", "browser security header sink overflow";
} }
impl From<SinkOverflow> for BrowserSecError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}
macro_rules! def_browser_sec_header {
        (@parse $s:ident, false, $($var:ident => $wire:literal),+) => { match $s { $($wire => Ok(Self::$var),)+ _ => Err(BrowserSecError::InvalidValue) } };
        (@parse $s:ident, true, $($var:ident => $wire:literal),+) => {{ $(if $s.eq_ignore_ascii_case($wire) { return Ok(Self::$var); })+ Err(BrowserSecError::InvalidValue) }};
        (@parse $s:ident, referrer, $($var:ident => $wire:literal),+) => {{
            let candidate = match $s.len() {
                6 => Some((Self::Origin, b"origin".as_slice())),
                10 => Some((Self::UnsafeUrl, b"unsafe-url".as_slice())),
                11 => match $s[0] | 0x20 {
                    b'n' => Some((Self::NoReferrer, b"no-referrer".as_slice())),
                    b's' => Some((Self::SameOrigin, b"same-origin".as_slice())),
                    _ => None,
                },
                13 => Some((Self::StrictOrigin, b"strict-origin".as_slice())),
                24 => Some((Self::OriginWhenCrossOrigin, b"origin-when-cross-origin".as_slice())),
                26 => Some((Self::NoReferrerWhenDowngrade, b"no-referrer-when-downgrade".as_slice())),
                31 => Some((Self::StrictOriginWhenCrossOrigin, b"strict-origin-when-cross-origin".as_slice())),
                _ => None,
            };
            match candidate {
                Some((variant, wire)) if $s.eq_ignore_ascii_case(wire) => Ok(variant),
                _ => Err(BrowserSecError::InvalidValue),
            }
        }};
        (@parse $s:ident, cross_domain, $($var:ident => $wire:literal),+) => {{
            let candidate = match $s.len() {
                3 => Some((Self::All, b"all".as_slice())),
                4 => Some((Self::None, b"none".as_slice())),
                11 => Some((Self::MasterOnly, b"master-only".as_slice())),
                15 => match $s[3] | 0x20 {
                    b'c' => Some((Self::ByContentType, b"by-content-type".as_slice())),
                    b'f' => Some((Self::ByFtpFilename, b"by-ftp-filename".as_slice())),
                    _ => None,
                },
                18 => Some((Self::NoneThisResponse, b"none-this-response".as_slice())),
                _ => None,
            };
            match candidate {
                Some((variant, wire)) if $s.eq_ignore_ascii_case(wire) => Ok(variant),
                _ => Err(BrowserSecError::InvalidValue),
            }
        }};
        ($(#[$m:meta])* pub enum $ty:ident ($hdr_name:literal, $ci:tt) { $($var:ident => ($wire:literal, $doc:literal)),+ $(,)? }) => {
            $(#[$m])* #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum $ty { $(#[doc = $doc] $var,)+ }
            impl $ty {
                #[doc = "Parses a header value slice into `Self`."] #[inline] pub fn parse(input: &[u8]) -> Result<Self, BrowserSecError> {
                    let s = trim_ows(input); ensure!(!s.is_empty(), BrowserSecError::Empty);
                    def_browser_sec_header!(@parse s, $ci, $($var => $wire),+) }
                #[doc = "Returns the canonical lowercase wire byte representation."] #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { match self { $(Self::$var => $wire,)+ } }
                #[doc = "Encodes this header value into `out`."] #[inline] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> { let b = self.as_bytes(); out.try_extend_from_slice(b)?; Ok(b.len()) }
            }
            impl core::fmt::Display for $ty { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(core::str::from_utf8(self.as_bytes()).unwrap_or("")) } }
            impl<'a> TypedHeader<'a> for $ty {
                type DecodeError = BrowserSecError; type EncodeError = SinkOverflow; const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);
                #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
                #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(*self, out) }
            } }; }

def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Site` request header value.
pub enum SecFetchSite (b"sec-fetch-site", false) { CrossSite => (b"cross-site", "`cross-site`"), SameOrigin => (b"same-origin", "`same-origin`"), SameSite => (b"same-site", "`same-site`"), None => (b"none", "`none` (user-initiated navigation)") } }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Mode` request header value.
pub enum SecFetchMode (b"sec-fetch-mode", false) { Cors => (b"cors", "`cors`"), Navigate => (b"navigate", "`navigate`"), NoCors => (b"no-cors", "`no-cors`"), SameOrigin => (b"same-origin", "`same-origin`"), Websocket => (b"websocket", "`websocket`") } }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Dest` request header value.
pub enum SecFetchDest (b"sec-fetch-dest", false) {
    Audio => (b"audio", "`audio`"), Audioworklet => (b"audioworklet", "`audioworklet`"), Document => (b"document", "`document`"), Embed => (b"embed", "`embed`"), Empty => (b"empty", "`empty`"), Font => (b"font", "`font`"), Frame => (b"frame", "`frame`"),
    Iframe => (b"iframe", "`iframe`"), Image => (b"image", "`image`"), Manifest => (b"manifest", "`manifest`"), Object => (b"object", "`object`"), Paintworklet => (b"paintworklet", "`paintworklet`"), Report => (b"report", "`report`"), Script => (b"script", "`script`"),
    Serviceworker => (b"serviceworker", "`serviceworker`"), Sharedworker => (b"sharedworker", "`sharedworker`"), Style => (b"style", "`style`"), Track => (b"track", "`track`"), Video => (b"video", "`video`"), Worker => (b"worker", "`worker`"), Xslt => (b"xslt", "`xslt`"),
} }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-User` request header value (`?1`).
pub enum SecFetchUser (b"sec-fetch-user", false) { UserActivated => (b"?1", "`?1` (request triggered by user activation)") } }
def_browser_sec_header! { /// HTML `Cross-Origin-Opener-Policy` response header value.
pub enum CrossOriginOpenerPolicy (b"cross-origin-opener-policy", false) { UnsafeNone => (b"unsafe-none", "`unsafe-none`"), SameOriginAllowPopups => (b"same-origin-allow-popups", "`same-origin-allow-popups`"), SameOrigin => (b"same-origin", "`same-origin`") } }
def_browser_sec_header! { /// HTML `Cross-Origin-Embedder-Policy` response header value.
pub enum CrossOriginEmbedderPolicy (b"cross-origin-embedder-policy", false) { UnsafeNone => (b"unsafe-none", "`unsafe-none`"), RequireCorp => (b"require-corp", "`require-corp`"), Credentialless => (b"credentialless", "`credentialless`") } }
def_browser_sec_header! { /// Fetch `Cross-Origin-Resource-Policy` response header value.
pub enum CrossOriginResourcePolicy (b"cross-origin-resource-policy", false) { SameSite => (b"same-site", "`same-site`"), SameOrigin => (b"same-origin", "`same-origin`"), CrossOrigin => (b"cross-origin", "`cross-origin`") } }
def_browser_sec_header! { /// Fetch `X-Content-Type-Options` response header value (`nosniff`).
pub enum XContentTypeOptions (b"x-content-type-options", true) { NoSniff => (b"nosniff", "`nosniff`") } }
def_browser_sec_header! { /// RFC 7034 / HTML `X-Frame-Options` response header value.
pub enum XFrameOptions (b"x-frame-options", true) { Deny => (b"deny", "`deny`"), SameOrigin => (b"sameorigin", "`sameorigin`") } }
def_browser_sec_header! { /// W3C Referrer Policy `Referrer-Policy` response header value.
pub enum ReferrerPolicy (b"referrer-policy", referrer) {
    NoReferrer => (b"no-referrer", "`no-referrer`"), NoReferrerWhenDowngrade => (b"no-referrer-when-downgrade", "`no-referrer-when-downgrade`"), Origin => (b"origin", "`origin`"), OriginWhenCrossOrigin => (b"origin-when-cross-origin", "`origin-when-cross-origin`"),
    SameOrigin => (b"same-origin", "`same-origin`"), StrictOrigin => (b"strict-origin", "`strict-origin`"), StrictOriginWhenCrossOrigin => (b"strict-origin-when-cross-origin", "`strict-origin-when-cross-origin`"), UnsafeUrl => (b"unsafe-url", "`unsafe-url`"),
} }
def_browser_sec_header! { /// HTML `Origin-Agent-Cluster` response header value (`?1` or `?0`).
pub enum OriginAgentCluster (b"origin-agent-cluster", false) {
    Enabled => (b"?1", "`?1` (request origin-keyed agent cluster)"),
    Disabled => (b"?0", "`?0` (do not request origin-keyed agent cluster)"),
} }
def_browser_sec_header! { /// `X-DNS-Prefetch-Control` response header value (`off` or `on`).
pub enum XDnsPrefetchControl (b"x-dns-prefetch-control", true) {
    Off => (b"off", "`off` (disable DNS prefetching)"),
    On => (b"on", "`on` (enable DNS prefetching)"),
} }
def_browser_sec_header! { /// Adobe / Helmet `X-Permitted-Cross-Domain-Policies` response header value.
pub enum XPermittedCrossDomainPolicies (b"x-permitted-cross-domain-policies", cross_domain) {
    None => (b"none", "`none`"),
    MasterOnly => (b"master-only", "`master-only`"),
    ByContentType => (b"by-content-type", "`by-content-type`"),
    ByFtpFilename => (b"by-ftp-filename", "`by-ftp-filename`"),
    All => (b"all", "`all`"),
    NoneThisResponse => (b"none-this-response", "`none-this-response`"),
} }

/// W3C `Clear-Site-Data` response header directive bitmask.
///
/// Represents one or more quoted directives (`"cache"`, `"cookies"`, `"storage"`,
/// `"executionContexts"`, `"clientHints"`, or wildcard `"*"`) in a `Copy` 1-byte mask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClearSiteData(u8);

impl ClearSiteData {
    /// Empty directive set (invalid on the wire).
    pub const EMPTY: Self = Self(0);
    /// `"cache"` directive.
    pub const CACHE: Self = Self(1 << 0);
    /// `"cookies"` directive.
    pub const COOKIES: Self = Self(1 << 1);
    /// `"storage"` directive.
    pub const STORAGE: Self = Self(1 << 2);
    /// `"executionContexts"` directive.
    pub const EXECUTION_CONTEXTS: Self = Self(1 << 3);
    /// `"clientHints"` directive.
    pub const CLIENT_HINTS: Self = Self(1 << 4);
    /// Wildcard `"*"` directive (clears all supported data types).
    pub const ALL: Self = Self(1 << 5);

    /// Returns the raw underlying bitmask.
    #[inline(always)]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if no directives are set.
    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the bitwise union of `self` and `other`.
    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Parses a comma-separated `Clear-Site-Data` header value in a single pass.
    ///
    /// Rejects empty values, unquoted tokens, unknown directives, trailing commas, and control bytes.
    pub fn parse(input: &[u8]) -> Result<Self, BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let mut mask = 0u8;
        for part in s.split(|&b| b == b',') {
            let tok = trim_ows(part);
            ensure!(tok.len() >= 3 && tok[0] == b'"' && tok[tok.len() - 1] == b'"', BrowserSecError::InvalidValue);
            let inner = &tok[1..tok.len() - 1];
            let bit = match inner.len() {
                1 if inner == b"*" => Self::ALL.0,
                5 if inner == b"cache" => Self::CACHE.0,
                7 => match inner[0] {
                    b'c' if inner == b"cookies" => Self::COOKIES.0,
                    b's' if inner == b"storage" => Self::STORAGE.0,
                    _ => return Err(BrowserSecError::InvalidValue),
                },
                11 if inner == b"clientHints" => Self::CLIENT_HINTS.0,
                17 if inner == b"executionContexts" => Self::EXECUTION_CONTEXTS.0,
                _ => return Err(BrowserSecError::InvalidValue),
            };
            mask |= bit;
        }
        ensure!(mask != 0, BrowserSecError::Empty);
        Ok(Self(mask))
    }

    #[inline(never)]
    fn encode_dyn(self, out: &mut dyn ByteSink) -> Result<usize, BrowserSecError> {
        ensure!(!self.is_empty(), BrowserSecError::Empty);
        if self.contains(Self::ALL) {
            out.try_extend_from_slice(b"\"*\"")?;
            return Ok(3);
        }
        const DIRECTIVES: [(ClearSiteData, &[u8]); 5] = [
            (ClearSiteData::CACHE, b"\"cache\""),
            (ClearSiteData::COOKIES, b"\"cookies\""),
            (ClearSiteData::STORAGE, b"\"storage\""),
            (ClearSiteData::EXECUTION_CONTEXTS, b"\"executionContexts\""),
            (ClearSiteData::CLIENT_HINTS, b"\"clientHints\""),
        ];
        write_atomic(out, |s| {
            let mut written_any = false;
            for &(flag, wire) in &DIRECTIVES {
                if self.contains(flag) {
                    if written_any {
                        s.try_extend_from_slice(b", ")?;
                    }
                    s.try_extend_from_slice(wire)?;
                    written_any = true;
                }
            }
            Ok(())
        })
    }

    /// Transactionally encodes this `Clear-Site-Data` value into `out`.
    ///
    /// When [`Self::ALL`] is set, emits canonical `"*"` without duplicate directives.
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, BrowserSecError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

impl core::ops::BitOr for ClearSiteData {
    type Output = Self;
    #[inline(always)]
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for ClearSiteData {
    #[inline(always)]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl core::fmt::Display for ClearSiteData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut buf = [0u8; 80];
        let mut sink = SliceSink::new(&mut buf);
        let n = self.encode(&mut sink).map_err(|_| core::fmt::Error)?;
        f.write_str(core::str::from_utf8(&sink.as_slice()[..n]).map_err(|_| core::fmt::Error)?)
    }
}

impl<'a> TypedHeader<'a> for ClearSiteData {
    type DecodeError = BrowserSecError;
    type EncodeError = BrowserSecError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"clear-site-data");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(*self, out)
    }
}

#[inline]
fn is_valid_permissions_origin(origin: &[u8]) -> bool {
    if origin.is_empty() || matches!(origin[0], b' ' | b'\t') || matches!(origin[origin.len() - 1], b' ' | b'\t') {
        return false;
    }
    matches!(crate::cors::parse_origin(origin), Ok(crate::cors::Origin::Tuple { .. }))
}

/// Validated zero-copy W3C `Permissions-Policy` response header (RFC 9651 Structured Field Dictionary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PermissionsPolicy<'a> {
    raw: &'a [u8],
}

impl<'a> PermissionsPolicy<'a> {
    /// Validates and wraps a `Permissions-Policy` header value in a single pass using [`crate::sfv::parse_dict`].
    ///
    /// Each dictionary member must be either wildcard `*` or a parenthesized inner list whose items are
    /// `self`, `*`, or a valid RFC 6454 origin string (e.g. `"https://example.com"`). Rejects empty values,
    /// non-inner-list items (other than `*`), unexpected parameters, invalid origins, and control bytes.
    pub fn parse(input: &'a [u8]) -> Result<Self, BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let mut count = 0usize;
        for entry in sfv::parse_dict(s) {
            let (_key, member) = entry.map_err(|_| BrowserSecError::InvalidValue)?;
            match member {
                sfv::ListMember::Item(it) => {
                    ensure!(it.params.is_empty() && matches!(it.bare, sfv::BareItem::Token(b"*")), BrowserSecError::InvalidValue);
                }
                sfv::ListMember::InnerList(il) => {
                    ensure!(il.params.is_empty(), BrowserSecError::InvalidValue);
                    for it in il.iter() {
                        ensure!(it.params.is_empty(), BrowserSecError::InvalidValue);
                        match it.bare {
                            sfv::BareItem::Token(b"self" | b"*") => {}
                            sfv::BareItem::String(orig) => ensure!(is_valid_permissions_origin(orig), BrowserSecError::InvalidValue),
                            _ => return Err(BrowserSecError::InvalidValue),
                        }
                    }
                }
            }
            count += 1;
        }
        ensure!(count > 0, BrowserSecError::Empty);
        Ok(Self { raw: s })
    }

    /// Returns the validated raw `Permissions-Policy` header bytes.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns a zero-copy [`crate::sfv::DictIter`] over the validated `(feature, allowlist)` directives.
    #[inline]
    pub const fn iter(&self) -> sfv::DictIter<'a> {
        sfv::parse_dict(self.raw)
    }

    /// Transactionally encodes this `Permissions-Policy` header value into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        out.try_extend_from_slice(self.raw)?;
        Ok(self.raw.len())
    }
}

impl core::fmt::Display for PermissionsPolicy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(core::str::from_utf8(self.raw).map_err(|_| core::fmt::Error)?)
    }
}

impl<'a> TypedHeader<'a> for PermissionsPolicy<'a> {
    type DecodeError = BrowserSecError;
    type EncodeError = SinkOverflow;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"permissions-policy");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

/// Allowlist specification for a single `Permissions-Policy` feature directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionsAllowlist<'a> {
    /// Disable the feature for all origins (`()`).
    None,
    /// Allow the feature for all origins (`*`).
    All,
    /// Allow the feature only for the document's own origin (`(self)`).
    SelfOnly,
    /// Allow the feature for `self` plus the given RFC 6454 origin strings (`(self "https://...")`).
    SelfAndOrigins(&'a [&'a [u8]]),
    /// Allow the feature only for the given RFC 6454 origin strings (`("https://...")`).
    Origins(&'a [&'a [u8]]),
}

const MAX_BUILDER_ORIGINS: usize = 64;
const MAX_BUILDER_DIRECTIVES: usize = 32;

#[inline(never)]
fn encode_permissions_policy_dyn(directives: &[(&[u8], PermissionsAllowlist<'_>)], out: &mut dyn ByteSink) -> Result<usize, BrowserSecError> {
    ensure!(!directives.is_empty(), BrowserSecError::Empty);
    ensure!(directives.len() <= MAX_BUILDER_DIRECTIVES, BrowserSecError::Overflow);
    const EMPTY_PARAMS: &[sfv::ParamEntry<'static>] = &[];
    const SELF_ITEM: &[sfv::ItemEntry<'static>] = &[(sfv::BareItem::Token(b"self"), EMPTY_PARAMS)];
    const EMPTY_ITEMS: &[sfv::ItemEntry<'static>] = &[];

    let mut item_pool: [sfv::ItemEntry<'_>; MAX_BUILDER_ORIGINS] = [(sfv::BareItem::Token(b"self"), EMPTY_PARAMS); MAX_BUILDER_ORIGINS];
    let mut item_ranges: [(usize, usize); MAX_BUILDER_DIRECTIVES] = [(0, 0); MAX_BUILDER_DIRECTIVES];
    let mut pool_len = 0usize;

    for (idx, &(_feat, allowlist)) in directives.iter().enumerate() {
        match allowlist {
            PermissionsAllowlist::None | PermissionsAllowlist::All | PermissionsAllowlist::SelfOnly => {}
            PermissionsAllowlist::SelfAndOrigins(origins) => {
                let start = pool_len;
                ensure!(pool_len + 1 + origins.len() <= MAX_BUILDER_ORIGINS, BrowserSecError::Overflow);
                item_pool[pool_len] = (sfv::BareItem::Token(b"self"), EMPTY_PARAMS);
                pool_len += 1;
                for &orig in origins {
                    ensure!(is_valid_permissions_origin(orig), BrowserSecError::InvalidValue);
                    item_pool[pool_len] = (sfv::BareItem::String(orig), EMPTY_PARAMS);
                    pool_len += 1;
                }
                item_ranges[idx] = (start, pool_len);
            }
            PermissionsAllowlist::Origins(origins) => {
                let start = pool_len;
                ensure!(pool_len + origins.len() <= MAX_BUILDER_ORIGINS, BrowserSecError::Overflow);
                for &orig in origins {
                    ensure!(is_valid_permissions_origin(orig), BrowserSecError::InvalidValue);
                    item_pool[pool_len] = (sfv::BareItem::String(orig), EMPTY_PARAMS);
                    pool_len += 1;
                }
                item_ranges[idx] = (start, pool_len);
            }
        }
    }

    let mut dict_entries: [sfv::DictMemberEntry<'_>; MAX_BUILDER_DIRECTIVES] = [(b"", sfv::MemberEntry::InnerList(EMPTY_ITEMS, EMPTY_PARAMS)); MAX_BUILDER_DIRECTIVES];
    for (idx, &(feat, allowlist)) in directives.iter().enumerate() {
        let member = match allowlist {
            PermissionsAllowlist::None => sfv::MemberEntry::InnerList(EMPTY_ITEMS, EMPTY_PARAMS),
            PermissionsAllowlist::All => sfv::MemberEntry::Item(sfv::BareItem::Token(b"*"), EMPTY_PARAMS),
            PermissionsAllowlist::SelfOnly => sfv::MemberEntry::InnerList(SELF_ITEM, EMPTY_PARAMS),
            PermissionsAllowlist::SelfAndOrigins(_) | PermissionsAllowlist::Origins(_) => {
                let (s, e) = item_ranges[idx];
                sfv::MemberEntry::InnerList(&item_pool[s..e], EMPTY_PARAMS)
            }
        };
        dict_entries[idx] = (feat, member);
    }

    sfv::encode_dict_members(&dict_entries[..directives.len()], out).map_err(|e| match e {
        sfv::SfvError::Overflow => BrowserSecError::Overflow,
        _ => BrowserSecError::InvalidValue,
    })
}

/// Zero-allocation, `no_std`-compatible builder for W3C `Permissions-Policy` headers backed by [`crate::sfv::encode_dict_members`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionsPolicyBuilder<'a, const N: usize = 16> {
    directives: [(&'a [u8], PermissionsAllowlist<'a>); N],
    len: usize,
}

impl<'a, const N: usize> Default for PermissionsPolicyBuilder<'a, N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const N: usize> PermissionsPolicyBuilder<'a, N> {
    /// Creates an empty [`PermissionsPolicyBuilder`].
    #[inline]
    pub const fn new() -> Self {
        Self { directives: [(b"", PermissionsAllowlist::None); N], len: 0 }
    }

    /// Returns the number of configured directives.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no directives have been added.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends a `(feature, allowlist)` directive, returning [`BrowserSecError::Overflow`] if capacity `N` is exceeded.
    #[inline]
    pub fn directive(mut self, feature: &'a [u8], allowlist: PermissionsAllowlist<'a>) -> Result<Self, BrowserSecError> {
        ensure!(self.len < N, BrowserSecError::Overflow);
        self.directives[self.len] = (feature, allowlist);
        self.len += 1;
        Ok(self)
    }

    /// Disallows `feature` for all origins (`feature=()`).
    #[inline]
    pub fn disallow(self, feature: &'a [u8]) -> Result<Self, BrowserSecError> {
        self.directive(feature, PermissionsAllowlist::None)
    }

    /// Allows `feature` only for `self` (`feature=(self)`).
    #[inline]
    pub fn allow_self(self, feature: &'a [u8]) -> Result<Self, BrowserSecError> {
        self.directive(feature, PermissionsAllowlist::SelfOnly)
    }

    /// Allows `feature` for all origins (`feature=*`).
    #[inline]
    pub fn allow_all(self, feature: &'a [u8]) -> Result<Self, BrowserSecError> {
        self.directive(feature, PermissionsAllowlist::All)
    }

    /// Allows `feature` for `self` plus `origins` (`feature=(self "https://...")`).
    #[inline]
    pub fn allow_self_and(self, feature: &'a [u8], origins: &'a [&'a [u8]]) -> Result<Self, BrowserSecError> {
        self.directive(feature, PermissionsAllowlist::SelfAndOrigins(origins))
    }

    /// Allows `feature` only for `origins` (`feature=("https://...")`).
    #[inline]
    pub fn allow_origins(self, feature: &'a [u8], origins: &'a [&'a [u8]]) -> Result<Self, BrowserSecError> {
        self.directive(feature, PermissionsAllowlist::Origins(origins))
    }

    /// Validates and transactionally encodes all directives into `out` via [`crate::sfv::encode_dict_members`].
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, BrowserSecError> {
        encode_permissions_policy_dyn(&self.directives[..self.len], &mut crate::sink::DynSinkRef(out))
    }

    /// Validates and encodes all directives into an owned `Vec<u8>`.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn build_vec(&self) -> Result<alloc::vec::Vec<u8>, BrowserSecError> {
        let mut out = alloc::vec::Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }
}

/// Hardened HTTP response security header bundle with Helmet-compatible defaults.
///
/// Use [`HardenedResponseHeaders::helmet_defaults`] for a one-call baseline matching Helmet defaults
/// (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`,
/// `Origin-Agent-Cluster: ?1`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
/// `X-Frame-Options: sameorigin`, `X-DNS-Prefetch-Control: off`, `X-Permitted-Cross-Domain-Policies: none`),
/// with optional `Cross-Origin-Embedder-Policy`, `Permissions-Policy`, and `Clear-Site-Data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardenedResponseHeaders<'a> {
    /// `Cross-Origin-Opener-Policy` header value.
    pub coop: Option<CrossOriginOpenerPolicy>,
    /// Optional `Cross-Origin-Embedder-Policy` header value.
    pub coep: Option<CrossOriginEmbedderPolicy>,
    /// `Cross-Origin-Resource-Policy` header value.
    pub corp: Option<CrossOriginResourcePolicy>,
    /// `Origin-Agent-Cluster` header value.
    pub origin_agent_cluster: Option<OriginAgentCluster>,
    /// `Referrer-Policy` header value.
    pub referrer_policy: Option<ReferrerPolicy>,
    /// `X-Content-Type-Options` header value.
    pub x_content_type_options: Option<XContentTypeOptions>,
    /// `X-Frame-Options` header value.
    pub x_frame_options: Option<XFrameOptions>,
    /// `X-DNS-Prefetch-Control` header value.
    pub x_dns_prefetch_control: Option<XDnsPrefetchControl>,
    /// `X-Permitted-Cross-Domain-Policies` header value.
    pub x_permitted_cross_domain_policies: Option<XPermittedCrossDomainPolicies>,
    /// Optional validated `Permissions-Policy` header value.
    pub permissions_policy: Option<PermissionsPolicy<'a>>,
    /// Optional `Clear-Site-Data` header value (skipped if [`ClearSiteData::EMPTY`]).
    pub clear_site_data: Option<ClearSiteData>,
}

impl Default for HardenedResponseHeaders<'_> {
    #[inline]
    fn default() -> Self {
        Self::helmet_defaults()
    }
}

impl<'a> HardenedResponseHeaders<'a> {
    /// Returns the Helmet-compatible hardened response header defaults.
    #[inline]
    pub const fn helmet_defaults() -> Self {
        Self {
            coop: Some(CrossOriginOpenerPolicy::SameOrigin),
            coep: None,
            corp: Some(CrossOriginResourcePolicy::SameOrigin),
            origin_agent_cluster: Some(OriginAgentCluster::Enabled),
            referrer_policy: Some(ReferrerPolicy::NoReferrer),
            x_content_type_options: Some(XContentTypeOptions::NoSniff),
            x_frame_options: Some(XFrameOptions::SameOrigin),
            x_dns_prefetch_control: Some(XDnsPrefetchControl::Off),
            x_permitted_cross_domain_policies: Some(XPermittedCrossDomainPolicies::None),
            permissions_policy: None,
            clear_site_data: None,
        }
    }

    /// Sets or clears `Cross-Origin-Opener-Policy`.
    #[inline(always)]
    pub const fn with_coop(mut self, coop: Option<CrossOriginOpenerPolicy>) -> Self {
        self.coop = coop;
        self
    }

    /// Sets or clears `Cross-Origin-Embedder-Policy`.
    #[inline(always)]
    pub const fn with_coep(mut self, coep: Option<CrossOriginEmbedderPolicy>) -> Self {
        self.coep = coep;
        self
    }

    /// Sets or clears `Cross-Origin-Resource-Policy`.
    #[inline(always)]
    pub const fn with_corp(mut self, corp: Option<CrossOriginResourcePolicy>) -> Self {
        self.corp = corp;
        self
    }

    /// Sets or clears `Origin-Agent-Cluster`.
    #[inline(always)]
    pub const fn with_origin_agent_cluster(mut self, oac: Option<OriginAgentCluster>) -> Self {
        self.origin_agent_cluster = oac;
        self
    }

    /// Sets or clears `Referrer-Policy`.
    #[inline(always)]
    pub const fn with_referrer_policy(mut self, rp: Option<ReferrerPolicy>) -> Self {
        self.referrer_policy = rp;
        self
    }

    /// Sets or clears `X-Content-Type-Options`.
    #[inline(always)]
    pub const fn with_x_content_type_options(mut self, xcto: Option<XContentTypeOptions>) -> Self {
        self.x_content_type_options = xcto;
        self
    }

    /// Sets or clears `X-Frame-Options`.
    #[inline(always)]
    pub const fn with_x_frame_options(mut self, xfo: Option<XFrameOptions>) -> Self {
        self.x_frame_options = xfo;
        self
    }

    /// Sets or clears `X-DNS-Prefetch-Control`.
    #[inline(always)]
    pub const fn with_x_dns_prefetch_control(mut self, dns: Option<XDnsPrefetchControl>) -> Self {
        self.x_dns_prefetch_control = dns;
        self
    }

    /// Sets or clears `X-Permitted-Cross-Domain-Policies`.
    #[inline(always)]
    pub const fn with_x_permitted_cross_domain_policies(mut self, pcdp: Option<XPermittedCrossDomainPolicies>) -> Self {
        self.x_permitted_cross_domain_policies = pcdp;
        self
    }

    /// Sets or clears `Permissions-Policy`.
    #[inline(always)]
    pub const fn with_permissions_policy(mut self, policy: Option<PermissionsPolicy<'a>>) -> Self {
        self.permissions_policy = policy;
        self
    }

    /// Sets or clears `Clear-Site-Data`.
    #[inline(always)]
    pub const fn with_clear_site_data(mut self, clear: Option<ClearSiteData>) -> Self {
        self.clear_site_data = clear;
        self
    }

    /// Invokes `emit(name, value)` for each configured header in deterministic order without heap allocation.
    pub fn visit_headers<E>(&self, mut emit: impl FnMut(&'static [u8], &[u8]) -> Result<(), E>) -> Result<(), E> {
        if let Some(v) = self.coop {
            emit(CrossOriginOpenerPolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.coep {
            emit(CrossOriginEmbedderPolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.corp {
            emit(CrossOriginResourcePolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.origin_agent_cluster {
            emit(OriginAgentCluster::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.referrer_policy {
            emit(ReferrerPolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.x_content_type_options {
            emit(XContentTypeOptions::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.x_frame_options {
            emit(XFrameOptions::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.x_dns_prefetch_control {
            emit(XDnsPrefetchControl::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.x_permitted_cross_domain_policies {
            emit(XPermittedCrossDomainPolicies::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.permissions_policy {
            emit(PermissionsPolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if let Some(v) = self.clear_site_data
            && !v.is_empty()
        {
            let mut csd_buf = [0u8; 80];
            let mut sink = SliceSink::new(&mut csd_buf);
            if let Ok(n) = v.encode(&mut sink) {
                emit(ClearSiteData::NAME.as_bytes(), &sink.as_slice()[..n])?;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn write_http1_headers_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        write_atomic(out, |s| {
            self.visit_headers(|name, val| {
                s.try_extend_from_slice(name)?;
                s.try_extend_from_slice(b": ")?;
                s.try_extend_from_slice(val)?;
                s.try_extend_from_slice(b"\r\n")
            })
        })
    }

    /// Transactionally writes all configured headers as HTTP/1.x `name: value\r\n` lines into `out` without heap allocation.
    #[inline(always)]
    pub fn write_http1_headers<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_http1_headers_dyn(&mut crate::sink::DynSinkRef(out))
    }

    /// Inserts or replaces all configured security headers into `headers` using [`crate::HeaderMap::typed_insert`].
    #[cfg(feature = "alloc")]
    pub fn apply_to_header_map(&self, headers: &mut crate::HeaderMap) -> Result<(), crate::SecureError> {
        fn insert_typed<'h, H: TypedHeader<'h>>(headers: &mut crate::HeaderMap, value: &H) -> Result<(), crate::SecureError> {
            match headers.typed_insert(value) {
                Ok(_) => Ok(()),
                Err(crate::TypedInsertError::Header(e)) => Err(e),
                Err(crate::TypedInsertError::Encode(_)) => Err(crate::SecureError::Parse(crate::ParseError::Invalid)),
            }
        }
        if let Some(ref v) = self.coop {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.coep {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.corp {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.origin_agent_cluster {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.referrer_policy {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.x_content_type_options {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.x_frame_options {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.x_dns_prefetch_control {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.x_permitted_cross_domain_policies {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.permissions_policy {
            insert_typed(headers, v)?;
        }
        if let Some(ref v) = self.clear_site_data
            && !v.is_empty()
        {
            insert_typed(headers, v)?;
        }
        Ok(())
    }
}
#[doc = "Result of evaluating W3C Fetch Metadata CSRF / Resource Isolation Policy."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchMetadataDecision {
    #[doc = "Request is permitted under the Resource Isolation Policy."]
    Allow,
    #[doc = "Cross-site request is rejected as a potential CSRF / XS-Leak vector."]
    Reject,
}
#[doc = "Evaluates the standard W3C Fetch Metadata Resource Isolation Policy for CSRF protection.\n\nPermits requests when `Sec-Fetch-Site` is absent (older user agents), `same-origin`, `same-site`, or `none` (direct user navigation). For `cross-site` requests, permits only safe-method (`GET`/`HEAD`) top-level navigations whose destination is not `object` or `embed`."]
#[inline]
pub const fn evaluate_fetch_metadata(site: Option<SecFetchSite>, mode: Option<SecFetchMode>, dest: Option<SecFetchDest>, is_safe_method: bool) -> FetchMetadataDecision {
    match site {
        None | Some(SecFetchSite::SameOrigin | SecFetchSite::SameSite | SecFetchSite::None) => FetchMetadataDecision::Allow,
        Some(SecFetchSite::CrossSite) => {
            if is_safe_method && matches!(mode, Some(SecFetchMode::Navigate)) && !matches!(dest, Some(SecFetchDest::Object | SecFetchDest::Embed)) {
                FetchMetadataDecision::Allow
            } else {
                FetchMetadataDecision::Reject
            }
        }
    }
}
