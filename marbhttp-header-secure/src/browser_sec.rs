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

use crate::{doc_err_enum, ensure, sfv, sink::write_atomic, trim_ows, ByteSink, SinkOverflow, TypedHeader, TypedHeaderName};
doc_err_enum! { /// Error returned when parsing or encoding a browser security or Fetch Metadata header.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum BrowserSecError {
    Empty => "Header value was empty or whitespace-only.", "empty browser security header value";
    InvalidValue => "Header value was not a recognized token for this header.", "invalid browser security header value";
    Overflow => "Destination `ByteSink` overflowed or builder capacity was exceeded.", "browser security header sink overflow";
} }
crate::impl_from_sink_overflow!(BrowserSecError => Overflow);
macro_rules! def_browser_sec_header {
        (@parse $s:ident, false, $($var:ident => $wire:literal),+) => { match $s { $($wire => Ok(Self::$var),)+ _ => Err(BrowserSecError::InvalidValue) } };
        (@parse $s:ident, fetch_dest, $($var:ident => $wire:literal),+) => { def_browser_sec_header!(@parse_fetch_dest $s) };
        (@parse_fetch_dest $s:ident) => {
            match ($s.len(), $s[0]) {
                (4, b'f') if $s == b"font" => Ok(Self::Font),
                (4, b'j') if $s == b"json" => Ok(Self::Json),
                (4, b'x') if $s == b"xslt" => Ok(Self::Xslt),
                (5, b'a') if $s == b"audio" => Ok(Self::Audio),
                (5, b'e') if $s == b"embed" => Ok(Self::Embed),
                (5, b'e') if $s == b"empty" => Ok(Self::Empty),
                (5, b'f') if $s == b"frame" => Ok(Self::Frame),
                (5, b'i') if $s == b"image" => Ok(Self::Image),
                (5, b's') if $s == b"style" => Ok(Self::Style),
                (5, b't') if $s == b"track" => Ok(Self::Track),
                (5, b'v') if $s == b"video" => Ok(Self::Video),
                (6, b'i') if $s == b"iframe" => Ok(Self::Iframe),
                (6, b'o') if $s == b"object" => Ok(Self::Object),
                (6, b'r') if $s == b"report" => Ok(Self::Report),
                (6, b's') if $s == b"script" => Ok(Self::Script),
                (6, b'w') if $s == b"worker" => Ok(Self::Worker),
                (8, b'd') if $s == b"document" => Ok(Self::Document),
                (8, b'm') if $s == b"manifest" => Ok(Self::Manifest),
                (11, b'f') if $s == b"fencedframe" => Ok(Self::Fencedframe),
                (12, b'a') if $s == b"audioworklet" => Ok(Self::Audioworklet),
                (12, b'p') if $s == b"paintworklet" => Ok(Self::Paintworklet),
                (12, b's') if $s == b"sharedworker" => Ok(Self::Sharedworker),
                (13, b's') if $s == b"serviceworker" => Ok(Self::Serviceworker),
                _ => Err(BrowserSecError::InvalidValue),
            }
        };
        (@parse $s:ident, true, $($var:ident => $wire:literal),+) => {{ $(if $s.eq_ignore_ascii_case($wire) { return Ok(Self::$var); })+ Err(BrowserSecError::InvalidValue) }};
        (@parse $s:ident, sfv_token, $($var:ident => $wire:literal),+) => {{
            match $s {
                $($wire => Ok(Self::$var),)+
                _ => {
                    let item = sfv::parse_item($s).map_err(|_| BrowserSecError::InvalidValue)?;
                    match item.bare {
                        sfv::BareItem::Token(tok) => match tok {
                            $($wire => Ok(Self::$var),)+
                            _ => Err(BrowserSecError::InvalidValue),
                        },
                        _ => Err(BrowserSecError::InvalidValue),
                    }
                }
            }
        }};
        (@parse $s:ident, xcto, $($var:ident => $wire:literal),+) => {{
            if $s.eq_ignore_ascii_case(b"nosniff") {
                Ok(Self::NoSniff)
            } else {
                let comma = crate::find_byte_from($s, 0, b',');
                ensure!(comma < $s.len() && crate::value_control_free($s), BrowserSecError::InvalidValue);
                let first = trim_ows(&$s[..comma]);
                ensure!(first.eq_ignore_ascii_case(b"nosniff"), BrowserSecError::InvalidValue);
                Ok(Self::NoSniff)
            }
        }};
        (@parse $s:ident, referrer, $($var:ident => $wire:literal),+) => {{
            #[inline]
            fn match_tok(tok: &[u8]) -> Option<ReferrerPolicy> {
                let c = match (tok.len(), tok[0] | 0x20) {
                    (6, _) => Some(ReferrerPolicy::Origin),
                    (10, _) => Some(ReferrerPolicy::UnsafeUrl),
                    (11, b'n') => Some(ReferrerPolicy::NoReferrer),
                    (11, b's') => Some(ReferrerPolicy::SameOrigin),
                    (13, _) => Some(ReferrerPolicy::StrictOrigin),
                    (24, _) => Some(ReferrerPolicy::OriginWhenCrossOrigin),
                    (26, _) => Some(ReferrerPolicy::NoReferrerWhenDowngrade),
                    (31, _) => Some(ReferrerPolicy::StrictOriginWhenCrossOrigin),
                    _ => None,
                };
                c.filter(|v| tok.eq_ignore_ascii_case(v.as_bytes()))
            }
            if let Some(p) = match_tok($s) {
                Ok(p)
            } else if !$s.contains(&b',') {
                Err(BrowserSecError::InvalidValue)
            } else {
                let mut last = None;
                for part in $s.split(|&b| b == b',') {
                    let tok = trim_ows(part);
                    if tok.is_empty() {
                        continue;
                    }
                    if let Some(p) = match_tok(tok) {
                        last = Some(p);
                    } else {
                        ensure!(crate::is_tchar(tok), BrowserSecError::InvalidValue);
                    }
                }
                last.ok_or(BrowserSecError::InvalidValue)
            }
        }};
        (@parse $s:ident, cross_domain, $($var:ident => $wire:literal),+) => {{
            let c = match $s.len() {
                3 => Some(Self::All),
                4 => Some(Self::None),
                11 => Some(Self::MasterOnly),
                15 => match $s[3] | 0x20 { b'c' => Some(Self::ByContentType), b'f' => Some(Self::ByFtpFilename), _ => None },
                18 => Some(Self::NoneThisResponse),
                _ => None,
            };
            c.filter(|v| $s.eq_ignore_ascii_case(v.as_bytes())).ok_or(BrowserSecError::InvalidValue)
        }};
        ($(#[$m:meta])* pub enum $ty:ident ($hdr_name:literal, $ci:tt) { $($var:ident => ($wire:literal, $doc:literal)),+ $(,)? }) => {
            $(#[$m])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum $ty { $(#[doc = $doc] $var,)+ }
            impl $ty {
                #[doc = "Parses a header value slice into `Self`."] #[inline] pub fn parse(input: &[u8]) -> Result<Self, BrowserSecError> {
                    let s = trim_ows(input); ensure!(!s.is_empty(), BrowserSecError::Empty);
                    def_browser_sec_header!(@parse s, $ci, $($var => $wire),+) }
                #[doc = "Returns the canonical lowercase wire byte representation."] #[inline(always)] pub const fn as_bytes(self) -> &'static [u8] { match self { $(Self::$var => $wire,)+ } }
                #[doc = "Encodes this header value into `out`."]
                #[inline]
                pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
                    let b = self.as_bytes();
                    out.try_extend_from_slice(b)?;
                    Ok(b.len())
                }
            }
            impl core::fmt::Display for $ty { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(core::str::from_utf8(self.as_bytes()).unwrap_or("")) } }
            impl<'a> TypedHeader<'a> for $ty {
                type DecodeError = BrowserSecError; type EncodeError = SinkOverflow; const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);
                #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
                #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(*self, out) }
            } }; }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Site` request header value.
pub enum SecFetchSite (b"sec-fetch-site", false) {
    CrossSite => (b"cross-site", "`cross-site`"),
    SameOrigin => (b"same-origin", "`same-origin`"),
    SameSite => (b"same-site", "`same-site`"),
    None => (b"none", "`none` (user-initiated navigation)")
} }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Mode` request header value.
pub enum SecFetchMode (b"sec-fetch-mode", false) {
    Cors => (b"cors", "`cors`"),
    Navigate => (b"navigate", "`navigate`"),
    NoCors => (b"no-cors", "`no-cors`"),
    SameOrigin => (b"same-origin", "`same-origin`"),
    Websocket => (b"websocket", "`websocket`")
} }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-Dest` request header value.
pub enum SecFetchDest (b"sec-fetch-dest", fetch_dest) {
    Audio => (b"audio", "`audio`"), Audioworklet => (b"audioworklet", "`audioworklet`"),
    Document => (b"document", "`document`"), Embed => (b"embed", "`embed`"),
    Empty => (b"empty", "`empty`"), Fencedframe => (b"fencedframe", "`fencedframe`"),
    Font => (b"font", "`font`"), Frame => (b"frame", "`frame`"),
    Iframe => (b"iframe", "`iframe`"), Image => (b"image", "`image`"),
    Json => (b"json", "`json`"), Manifest => (b"manifest", "`manifest`"),
    Object => (b"object", "`object`"), Paintworklet => (b"paintworklet", "`paintworklet`"),
    Report => (b"report", "`report`"), Script => (b"script", "`script`"),
    Serviceworker => (b"serviceworker", "`serviceworker`"), Sharedworker => (b"sharedworker", "`sharedworker`"),
    Style => (b"style", "`style`"), Track => (b"track", "`track`"),
    Video => (b"video", "`video`"), Worker => (b"worker", "`worker`"),
    Xslt => (b"xslt", "`xslt`"),
} }
def_browser_sec_header! { /// W3C Fetch Metadata `Sec-Fetch-User` request header value (`?1`).
pub enum SecFetchUser (b"sec-fetch-user", false) { UserActivated => (b"?1", "`?1` (request triggered by user activation)") } }
def_browser_sec_header! { /// HTML `Cross-Origin-Opener-Policy` response header value (RFC 9651 Structured Field Item).
pub enum CrossOriginOpenerPolicy (b"cross-origin-opener-policy", sfv_token) {
    UnsafeNone => (b"unsafe-none", "`unsafe-none`"),
    SameOriginAllowPopups => (b"same-origin-allow-popups", "`same-origin-allow-popups`"),
    SameOrigin => (b"same-origin", "`same-origin`"),
    NoopenerAllowPopups => (b"noopener-allow-popups", "`noopener-allow-popups`"),
} }
impl CrossOriginOpenerPolicy {
    /// Parses a `Cross-Origin-Opener-Policy` RFC 9651 Structured Field Item, returning both the policy and its zero-copy [`sfv::Params`] (e.g. `; report-to="..."`).
    #[inline]
    pub fn parse_with_params(input: &[u8]) -> Result<(Self, sfv::Params<'_>), BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let item = sfv::parse_item(s).map_err(|_| BrowserSecError::InvalidValue)?;
        let policy = match item.bare {
            sfv::BareItem::Token(b"unsafe-none") => Self::UnsafeNone,
            sfv::BareItem::Token(b"same-origin-allow-popups") => Self::SameOriginAllowPopups,
            sfv::BareItem::Token(b"same-origin") => Self::SameOrigin,
            sfv::BareItem::Token(b"noopener-allow-popups") => Self::NoopenerAllowPopups,
            _ => return Err(BrowserSecError::InvalidValue),
        };
        Ok((policy, item.params))
    }
}
def_browser_sec_header! { /// HTML `Cross-Origin-Embedder-Policy` response header value (RFC 9651 Structured Field Item).
pub enum CrossOriginEmbedderPolicy (b"cross-origin-embedder-policy", sfv_token) {
    UnsafeNone => (b"unsafe-none", "`unsafe-none`"),
    RequireCorp => (b"require-corp", "`require-corp`"),
    Credentialless => (b"credentialless", "`credentialless`")
} }
impl CrossOriginEmbedderPolicy {
    /// Parses a `Cross-Origin-Embedder-Policy` RFC 9651 Structured Field Item, returning both the policy and its zero-copy [`sfv::Params`] (e.g. `; report-to="..."`).
    #[inline]
    pub fn parse_with_params(input: &[u8]) -> Result<(Self, sfv::Params<'_>), BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let item = sfv::parse_item(s).map_err(|_| BrowserSecError::InvalidValue)?;
        let policy = match item.bare {
            sfv::BareItem::Token(b"unsafe-none") => Self::UnsafeNone,
            sfv::BareItem::Token(b"require-corp") => Self::RequireCorp,
            sfv::BareItem::Token(b"credentialless") => Self::Credentialless,
            _ => return Err(BrowserSecError::InvalidValue),
        };
        Ok((policy, item.params))
    }
}
def_browser_sec_header! { /// Fetch `Cross-Origin-Resource-Policy` response header value.
pub enum CrossOriginResourcePolicy (b"cross-origin-resource-policy", false) {
    SameSite => (b"same-site", "`same-site`"),
    SameOrigin => (b"same-origin", "`same-origin`"),
    CrossOrigin => (b"cross-origin", "`cross-origin`")
} }
def_browser_sec_header! { /// Fetch `X-Content-Type-Options` response header value (`nosniff`).
pub enum XContentTypeOptions (b"x-content-type-options", xcto) { NoSniff => (b"nosniff", "`nosniff`") } }
def_browser_sec_header! { /// RFC 7034 / HTML `X-Frame-Options` response header value.
pub enum XFrameOptions (b"x-frame-options", true) { Deny => (b"deny", "`deny`"), SameOrigin => (b"sameorigin", "`sameorigin`") } }
def_browser_sec_header! { /// W3C Referrer Policy `Referrer-Policy` response header value.
pub enum ReferrerPolicy (b"referrer-policy", referrer) {
    NoReferrer => (b"no-referrer", "`no-referrer`"),
    NoReferrerWhenDowngrade => (b"no-referrer-when-downgrade", "`no-referrer-when-downgrade`"),
    Origin => (b"origin", "`origin`"),
    OriginWhenCrossOrigin => (b"origin-when-cross-origin", "`origin-when-cross-origin`"),
    SameOrigin => (b"same-origin", "`same-origin`"),
    StrictOrigin => (b"strict-origin", "`strict-origin`"),
    StrictOriginWhenCrossOrigin => (b"strict-origin-when-cross-origin", "`strict-origin-when-cross-origin`"),
    UnsafeUrl => (b"unsafe-url", "`unsafe-url`"),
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
    /// Ignores valid unknown quoted directives (such as `"prefetchCache"` or `"prerenderCache"`) per W3C Clear Site Data §3.1,
    /// while rejecting empty values, unquoted or malformed quoted tokens, trailing/leading commas, control bytes, and headers with no recognized directives.
    pub fn parse(input: &[u8]) -> Result<Self, BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let mut mask = 0u8;
        let mut i = 0usize;
        loop {
            ensure!(s.get(i) == Some(&b'"'), BrowserSecError::InvalidValue);
            i += 1;
            let inner_start = i;
            let mut has_escape = false;
            let inner_end = loop {
                let &b = s.get(i).ok_or(BrowserSecError::InvalidValue)?;
                if b == b'"' {
                    break i;
                }
                if b == b'\\' {
                    ensure!(matches!(s.get(i + 1), Some(b'\\' | b'"')), BrowserSecError::InvalidValue);
                    has_escape = true;
                    i += 2;
                } else {
                    ensure!((0x20..=0x7e).contains(&b), BrowserSecError::InvalidValue);
                    i += 1;
                }
            };
            ensure!(inner_end > inner_start, BrowserSecError::InvalidValue);
            if !has_escape {
                let inner = &s[inner_start..inner_end];
                mask |= match inner.len() {
                    1 if inner == b"*" => Self::ALL.0,
                    5 if inner == b"cache" => Self::CACHE.0,
                    7 if inner == b"cookies" => Self::COOKIES.0,
                    7 if inner == b"storage" => Self::STORAGE.0,
                    11 if inner == b"clientHints" => Self::CLIENT_HINTS.0,
                    17 if inner == b"executionContexts" => Self::EXECUTION_CONTEXTS.0,
                    _ => 0,
                };
            }
            i = crate::skip_ows(s, inner_end + 1);
            if i == s.len() {
                break;
            }
            ensure!(s[i] == b',', BrowserSecError::InvalidValue);
            i = crate::skip_ows(s, i + 1);
            ensure!(i < s.len(), BrowserSecError::InvalidValue);
        }
        ensure!(mask != 0, BrowserSecError::InvalidValue);
        Ok(Self(mask))
    }
    #[inline]
    fn format_into_buf(self, buf: &mut [u8; 80]) -> Result<usize, BrowserSecError> {
        ensure!(!self.is_empty(), BrowserSecError::Empty);
        if self.contains(Self::ALL) {
            buf[..3].copy_from_slice(b"\"*\"");
            return Ok(3);
        }
        static DIRECTIVE_BYTES: &[u8] = b"\"cache\"\"cookies\"\"storage\"\"executionContexts\"\"clientHints\"";
        static DIRECTIVE_SPANS: [(ClearSiteData, u8, u8); 5] =
            [(ClearSiteData::CACHE, 0, 7), (ClearSiteData::COOKIES, 7, 9), (ClearSiteData::STORAGE, 16, 9), (ClearSiteData::EXECUTION_CONTEXTS, 25, 19), (ClearSiteData::CLIENT_HINTS, 44, 13)];
        let mut pos = 0usize;
        for &(flag, off, len) in &DIRECTIVE_SPANS {
            if self.contains(flag) {
                let wire = &DIRECTIVE_BYTES[off as usize..off as usize + len as usize];
                if pos > 0 {
                    buf[pos..pos + 2].copy_from_slice(b", ");
                    pos += 2;
                }
                buf[pos..pos + wire.len()].copy_from_slice(wire);
                pos += wire.len();
            }
        }
        Ok(pos)
    }
    /// Transactionally encodes this `Clear-Site-Data` value into `out`.
    ///
    /// When [`Self::ALL`] is set, emits canonical `"*"` without duplicate directives.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, BrowserSecError> {
        let mut buf = [0u8; 80];
        let n = self.format_into_buf(&mut buf)?;
        out.try_extend_from_slice(&buf[..n])?;
        Ok(n)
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
        let n = self.format_into_buf(&mut buf).map_err(|_| core::fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| core::fmt::Error)?)
    }
}
crate::typed::impl_typed_headers! {
    ClearSiteData => (TypedHeaderName::Custom(b"clear-site-data"), BrowserSecError, BrowserSecError, ClearSiteData::parse, |this: &Self, out| Self::encode(*this, out));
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
    /// `self`, `*`, or a valid RFC 6454 origin string (e.g. `"https://example.com"`). Valid RFC 9651 SFV
    /// parameters on dictionary members and inner-list items are accepted per W3C Permissions Policy §6.
    /// Rejects empty values, non-inner-list items (other than `*`), invalid origins, malformed SFV parameters, and control bytes.
    pub fn parse(input: &'a [u8]) -> Result<Self, BrowserSecError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), BrowserSecError::Empty);
        let mut count = 0usize;
        for entry in sfv::parse_dict(s) {
            let (_key, member) = entry.map_err(|_| BrowserSecError::InvalidValue)?;
            match member {
                sfv::ListMember::Item(it) => {
                    ensure!(matches!(it.bare, sfv::BareItem::Token(b"*")), BrowserSecError::InvalidValue);
                }
                sfv::ListMember::InnerList(il) => {
                    for it in il.iter() {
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
crate::typed::impl_typed_headers! {
    PermissionsPolicy<'a> => (TypedHeaderName::Custom(b"permissions-policy"), BrowserSecError, SinkOverflow, PermissionsPolicy::parse, PermissionsPolicy::encode);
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
#[inline]
fn write_permissions_directive(s: &mut dyn ByteSink, emitted: bool, feat: &[u8], allowlist: PermissionsAllowlist<'_>) -> Result<(), BrowserSecError> {
    if emitted {
        s.try_extend_from_slice(b", ")?;
    }
    s.try_extend_from_slice(feat)?;
    match allowlist {
        PermissionsAllowlist::None => s.try_extend_from_slice(b"=()")?,
        PermissionsAllowlist::All => s.try_extend_from_slice(b"=*")?,
        PermissionsAllowlist::SelfOnly => s.try_extend_from_slice(b"=(self)")?,
        PermissionsAllowlist::SelfAndOrigins(origins) | PermissionsAllowlist::Origins(origins) => {
            let with_self = matches!(allowlist, PermissionsAllowlist::SelfAndOrigins(_));
            s.try_extend_from_slice(if with_self { b"=(self" } else { b"=(" })?;
            for (oi, &orig) in origins.iter().enumerate() {
                if with_self || oi > 0 {
                    s.try_push(b' ')?;
                }
                s.try_push(b'"')?;
                s.try_extend_from_slice(orig)?;
                s.try_push(b'"')?;
            }
            s.try_push(b')')?;
        }
    }
    Ok(())
}
#[inline]
fn validate_permissions_directive(feat: &[u8], allowlist: PermissionsAllowlist<'_>) -> Result<(), sfv::SfvError> {
    ensure!(sfv::is_valid_key(feat), sfv::SfvError::InvalidValue);
    match allowlist {
        PermissionsAllowlist::None | PermissionsAllowlist::All | PermissionsAllowlist::SelfOnly => {}
        PermissionsAllowlist::SelfAndOrigins(origins) | PermissionsAllowlist::Origins(origins) => {
            for &orig in origins {
                ensure!(is_valid_permissions_origin(orig), sfv::SfvError::InvalidValue);
            }
        }
    }
    Ok(())
}
#[inline(never)]
fn encode_permissions_policy_dyn(directives: &[(&[u8], PermissionsAllowlist<'_>)], out: &mut dyn ByteSink) -> Result<usize, BrowserSecError> {
    ensure!(!directives.is_empty(), BrowserSecError::Empty);
    write_atomic(out, |s| {
        sfv::write_dedup_iter(
            directives.iter().map(|&(feat, allowlist)| {
                validate_permissions_directive(feat, allowlist)?;
                Ok((feat, allowlist))
            }),
            PermissionsAllowlist::None,
            |idx, feat, allowlist| {
                write_permissions_directive(s, idx > 0, feat, allowlist).map_err(|e| match e {
                    BrowserSecError::Overflow => sfv::SfvError::Overflow,
                    _ => sfv::SfvError::InvalidValue,
                })
            },
        )
        .map_err(|e| match e {
            sfv::SfvError::Overflow => BrowserSecError::Overflow,
            _ => BrowserSecError::InvalidValue,
        })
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
    #[inline]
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
///
/// ```
/// use marbhttp_header_secure::browser_sec::{HardenedResponseHeaders, XFrameOptions};
/// use marbhttp_header_secure::SliceSink;
///
/// let preset = HardenedResponseHeaders::helmet_defaults().with_x_frame_options(Some(XFrameOptions::Deny));
/// let mut buf = [0u8; 512];
/// let mut sink = SliceSink::new(&mut buf);
/// let n = preset.write_http1_headers(&mut sink).unwrap();
/// let wire = core::str::from_utf8(&sink.as_slice()[..n]).unwrap();
/// assert!(wire.contains("x-content-type-options: nosniff\r\n"));
/// assert!(wire.contains("x-frame-options: deny\r\n"));
/// ```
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
crate::impl_default!(HardenedResponseHeaders<'_> => Self::helmet_defaults());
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
    crate::const_setters! {
        /// Sets or clears `Cross-Origin-Opener-Policy`.
        with_coop(value: Option<CrossOriginOpenerPolicy>) => coop = value,
        /// Sets or clears `Cross-Origin-Embedder-Policy`.
        with_coep(value: Option<CrossOriginEmbedderPolicy>) => coep = value,
        /// Sets or clears `Cross-Origin-Resource-Policy`.
        with_corp(value: Option<CrossOriginResourcePolicy>) => corp = value,
        /// Sets or clears `Origin-Agent-Cluster`.
        with_origin_agent_cluster(value: Option<OriginAgentCluster>) => origin_agent_cluster = value,
        /// Sets or clears `Referrer-Policy`.
        with_referrer_policy(value: Option<ReferrerPolicy>) => referrer_policy = value,
        /// Sets or clears `X-Content-Type-Options`.
        with_x_content_type_options(value: Option<XContentTypeOptions>) => x_content_type_options = value,
        /// Sets or clears `X-Frame-Options`.
        with_x_frame_options(value: Option<XFrameOptions>) => x_frame_options = value,
        /// Sets or clears `X-DNS-Prefetch-Control`.
        with_x_dns_prefetch_control(value: Option<XDnsPrefetchControl>) => x_dns_prefetch_control = value,
        /// Sets or clears `X-Permitted-Cross-Domain-Policies`.
        with_x_permitted_cross_domain_policies(value: Option<XPermittedCrossDomainPolicies>) => x_permitted_cross_domain_policies = value,
        /// Sets or clears `Permissions-Policy`.
        with_permissions_policy(value: Option<PermissionsPolicy<'a>>) => permissions_policy = value,
        /// Sets or clears `Clear-Site-Data`.
        with_clear_site_data(value: Option<ClearSiteData>) => clear_site_data = value,
    }
    #[inline]
    fn visit_headers_with_csd<E>(&self, csd: &[u8], mut emit: impl FnMut(&'static [u8], &[u8]) -> Result<(), E>) -> Result<(), E> {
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
        if let Some(ref v) = self.permissions_policy {
            emit(PermissionsPolicy::NAME.as_bytes(), v.as_bytes())?;
        }
        if !csd.is_empty() {
            emit(ClearSiteData::NAME.as_bytes(), csd)?;
        }
        Ok(())
    }
    #[inline]
    fn format_csd(&self, csd_buf: &mut [u8; 80]) -> usize {
        if let Some(v) = self.clear_site_data
            && !v.is_empty()
        {
            v.format_into_buf(csd_buf).unwrap_or(0)
        } else {
            0
        }
    }
    /// Invokes `emit(name, value)` for each configured header in deterministic order without heap allocation.
    pub fn visit_headers<E>(&self, emit: impl FnMut(&'static [u8], &[u8]) -> Result<(), E>) -> Result<(), E> {
        if self.clear_site_data.is_some_and(|v| !v.is_empty()) {
            let mut csd_buf = [0u8; 80];
            let csd_len = self.format_csd(&mut csd_buf);
            self.visit_headers_with_csd(&csd_buf[..csd_len], emit)
        } else {
            self.visit_headers_with_csd(&[], emit)
        }
    }
    #[inline]
    fn write_into_slice(&self, dst: &mut [u8], csd: &[u8]) {
        let mut p = 0usize;
        let _ = self.visit_headers_with_csd::<core::convert::Infallible>(csd, |name, val| {
            crate::http1_encode::write_hdr_to(dst, &mut p, name, val);
            Ok(())
        });
    }
    #[inline(never)]
    fn write_http1_headers_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        let mut csd_buf = [0u8; 80];
        let csd_len = self.format_csd(&mut csd_buf);
        let csd = &csd_buf[..csd_len];
        let mut total = 0usize;
        let _ = self.visit_headers_with_csd::<core::convert::Infallible>(csd, |name, val| {
            total += name.len() + val.len() + 4;
            Ok(())
        });
        if total == 0 {
            return Ok(0);
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            self.write_into_slice(dst, csd);
            return Ok(total);
        }
        if total <= 512 {
            let mut stage = [0u8; 512];
            self.write_into_slice(&mut stage[..total], csd);
            out.try_extend_from_slice(&stage[..total])?;
            return Ok(total);
        }
        out.reserve(total);
        crate::sink::stage_atomic::<512, SinkOverflow>(out, 0, |st| self.visit_headers_with_csd(csd, |name, val| st.push_hdr(name, val, name.len() + val.len() + 4)))
    }
    /// Transactionally writes all configured headers as HTTP/1.x `name: value\r\n` lines into `out` without heap allocation.
    #[inline]
    pub fn write_http1_headers<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        self.write_http1_headers_dyn(&mut crate::sink::DynSinkRef(out))
    }
    /// Inserts or replaces all configured security headers into `headers` using [`crate::HeaderMap::insert`].
    #[cfg(feature = "alloc")]
    pub fn apply_to_header_map(&self, headers: &mut crate::HeaderMap) -> Result<(), crate::SecureError> {
        let mut replaced = false;
        self.visit_headers(|name, val| {
            replaced |= headers.insert_custom_lower_prevalidated_no_compact(name, val, true)?;
            Ok(())
        })?;
        if replaced {
            headers.maybe_compact();
        }
        Ok(())
    }
}
#[doc = "Result of evaluating W3C Fetch Metadata CSRF / Resource Isolation Policy."]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchMetadataDecision {
    #[doc = "Request is permitted under the Resource Isolation Policy."]
    Allow,
    #[doc = "Cross-site request is rejected as a potential CSRF / XS-Leak vector."]
    Reject,
}
/// Evaluates the standard W3C Fetch Metadata Resource Isolation Policy for CSRF protection.
///
/// Permits requests when `Sec-Fetch-Site` is absent (older user agents), `same-origin`, `same-site`,
/// or `none` (direct user navigation). For `cross-site` requests, permits only safe-method
/// (`GET`/`HEAD`) top-level navigations whose destination is not `object` or `embed`.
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
