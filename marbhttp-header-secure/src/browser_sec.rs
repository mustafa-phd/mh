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
            $(#[$m])* #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum $ty { $(#[doc = $doc] $var,)+ }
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

    #[inline]
    fn format_into_buf(self, buf: &mut [u8; 80]) -> Result<usize, BrowserSecError> {
        ensure!(!self.is_empty(), BrowserSecError::Empty);
        if self.contains(Self::ALL) {
            buf[..3].copy_from_slice(b"\"*\"");
            return Ok(3);
        }
        const DIRECTIVE_BYTES: &[u8] = b"\"cache\"\"cookies\"\"storage\"\"executionContexts\"\"clientHints\"";
        const DIRECTIVE_SPANS: [(ClearSiteData, u8, u8); 5] =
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

#[inline]
fn write_permissions_directive<S: ByteSink + ?Sized>(s: &mut S, emitted: bool, feat: &[u8], allowlist: PermissionsAllowlist<'_>) -> Result<(), BrowserSecError> {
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

#[inline(always)]
fn hash_perm_key(k: &[u8]) -> usize {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in k {
        h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
    }
    ((h ^ (h >> 32)) as usize) & 127
}

#[inline]
fn validate_permissions_directives(directives: &[(&[u8], PermissionsAllowlist<'_>)]) -> Result<(), BrowserSecError> {
    ensure!(!directives.is_empty(), BrowserSecError::Empty);
    for &(feat, allowlist) in directives {
        ensure!(sfv::is_valid_key(feat), BrowserSecError::InvalidValue);
        match allowlist {
            PermissionsAllowlist::None | PermissionsAllowlist::All | PermissionsAllowlist::SelfOnly => {}
            PermissionsAllowlist::SelfAndOrigins(origins) | PermissionsAllowlist::Origins(origins) => {
                for &orig in origins {
                    ensure!(is_valid_permissions_origin(orig), BrowserSecError::InvalidValue);
                }
            }
        }
    }
    Ok(())
}

#[inline]
fn encode_permissions_policy<S: ByteSink + ?Sized>(directives: &[(&[u8], PermissionsAllowlist<'_>)], out: &mut S) -> Result<usize, BrowserSecError> {
    validate_permissions_directives(directives)?;
    if directives.len() <= 64 {
        const EMPTY: u8 = 0xFF;
        let mut table = [EMPTY; 128];
        let mut last_idx = [0u8; 64];
        let mut is_first = 0u64;
        for (idx, &(feat, _)) in directives.iter().enumerate() {
            let mut slot = hash_perm_key(feat);
            loop {
                let cur = table[slot];
                if cur == EMPTY {
                    table[slot] = idx as u8;
                    last_idx[idx] = idx as u8;
                    is_first |= 1u64 << idx;
                    break;
                }
                if directives[cur as usize].0 == feat {
                    last_idx[cur as usize] = idx as u8;
                    break;
                }
                slot = (slot + 1) & 127;
            }
        }
        return write_atomic(out, |s| {
            let mut emitted = false;
            let mut bits = is_first;
            while bits != 0 {
                let idx = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let (feat, allowlist) = (directives[idx].0, directives[last_idx[idx] as usize].1);
                write_permissions_directive(s, emitted, feat, allowlist)?;
                emitted = true;
            }
            Ok(())
        });
    }
    write_atomic(out, |s| {
        let mut emitted = false;
        for (idx, &(feat, _)) in directives.iter().enumerate() {
            if directives[..idx].iter().any(|&(k, _)| k == feat) {
                continue;
            }
            let allowlist = directives[idx..].iter().rev().find(|&&(k, _)| k == feat).map_or(directives[idx].1, |&(_, a)| a);
            write_permissions_directive(s, emitted, feat, allowlist)?;
            emitted = true;
        }
        Ok(())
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
        encode_permissions_policy(&self.directives[..self.len], out)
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

impl Default for HardenedResponseHeaders<'_> {
    #[inline]
    fn default() -> Self {
        Self::helmet_defaults()
    }
}

macro_rules! def_hardened_opt_setters {
    ($( $(#[$m:meta])* $fn_name:ident ($field:ident : $ty:ty) ),+ $(,)?) => {
        $(
            $(#[$m])*
            #[inline(always)]
            pub const fn $fn_name(mut self, value: Option<$ty>) -> Self {
                self.$field = value;
                self
            }
        )+
    };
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

    def_hardened_opt_setters! {
        /// Sets or clears `Cross-Origin-Opener-Policy`.
        with_coop(coop: CrossOriginOpenerPolicy),
        /// Sets or clears `Cross-Origin-Embedder-Policy`.
        with_coep(coep: CrossOriginEmbedderPolicy),
        /// Sets or clears `Cross-Origin-Resource-Policy`.
        with_corp(corp: CrossOriginResourcePolicy),
        /// Sets or clears `Origin-Agent-Cluster`.
        with_origin_agent_cluster(origin_agent_cluster: OriginAgentCluster),
        /// Sets or clears `Referrer-Policy`.
        with_referrer_policy(referrer_policy: ReferrerPolicy),
        /// Sets or clears `X-Content-Type-Options`.
        with_x_content_type_options(x_content_type_options: XContentTypeOptions),
        /// Sets or clears `X-Frame-Options`.
        with_x_frame_options(x_frame_options: XFrameOptions),
        /// Sets or clears `X-DNS-Prefetch-Control`.
        with_x_dns_prefetch_control(x_dns_prefetch_control: XDnsPrefetchControl),
        /// Sets or clears `X-Permitted-Cross-Domain-Policies`.
        with_x_permitted_cross_domain_policies(x_permitted_cross_domain_policies: XPermittedCrossDomainPolicies),
        /// Sets or clears `Permissions-Policy`.
        with_permissions_policy(permissions_policy: PermissionsPolicy<'a>),
        /// Sets or clears `Clear-Site-Data`.
        with_clear_site_data(clear_site_data: ClearSiteData),
    }

    /// Invokes `emit(name, value)` for each configured header in deterministic order without heap allocation.
    pub fn visit_headers<E>(&self, mut emit: impl FnMut(&'static [u8], &[u8]) -> Result<(), E>) -> Result<(), E> {
        macro_rules! emit_opt {
            ($opt:expr, $ty:ty) => {
                if let Some(ref v) = $opt {
                    emit(<$ty>::NAME.as_bytes(), v.as_bytes())?;
                }
            };
        }
        emit_opt!(self.coop, CrossOriginOpenerPolicy);
        emit_opt!(self.coep, CrossOriginEmbedderPolicy);
        emit_opt!(self.corp, CrossOriginResourcePolicy);
        emit_opt!(self.origin_agent_cluster, OriginAgentCluster);
        emit_opt!(self.referrer_policy, ReferrerPolicy);
        emit_opt!(self.x_content_type_options, XContentTypeOptions);
        emit_opt!(self.x_frame_options, XFrameOptions);
        emit_opt!(self.x_dns_prefetch_control, XDnsPrefetchControl);
        emit_opt!(self.x_permitted_cross_domain_policies, XPermittedCrossDomainPolicies);
        emit_opt!(self.permissions_policy, PermissionsPolicy<'_>);
        if let Some(v) = self.clear_site_data
            && !v.is_empty()
        {
            let mut csd_buf = [0u8; 80];
            if let Ok(n) = v.format_into_buf(&mut csd_buf) {
                emit(ClearSiteData::NAME.as_bytes(), &csd_buf[..n])?;
            }
        }
        Ok(())
    }

    #[inline]
    fn write_into_slice(&self, dst: &mut [u8], csd: &[u8]) {
        let mut p = 0usize;
        macro_rules! put_opt {
            ($opt:expr, $ty:ty) => {
                if let Some(ref v) = $opt {
                    crate::http1_encode::write_hdr_to(dst, &mut p, <$ty>::NAME.as_bytes(), v.as_bytes());
                }
            };
        }
        put_opt!(self.coop, CrossOriginOpenerPolicy);
        put_opt!(self.coep, CrossOriginEmbedderPolicy);
        put_opt!(self.corp, CrossOriginResourcePolicy);
        put_opt!(self.origin_agent_cluster, OriginAgentCluster);
        put_opt!(self.referrer_policy, ReferrerPolicy);
        put_opt!(self.x_content_type_options, XContentTypeOptions);
        put_opt!(self.x_frame_options, XFrameOptions);
        put_opt!(self.x_dns_prefetch_control, XDnsPrefetchControl);
        put_opt!(self.x_permitted_cross_domain_policies, XPermittedCrossDomainPolicies);
        put_opt!(self.permissions_policy, PermissionsPolicy<'_>);
        if !csd.is_empty() {
            crate::http1_encode::write_hdr_to(dst, &mut p, ClearSiteData::NAME.as_bytes(), csd);
        }
    }

    /// Transactionally writes all configured headers as HTTP/1.x `name: value\r\n` lines into `out` without heap allocation.
    #[inline]
    pub fn write_http1_headers<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        let mut csd_buf = [0u8; 80];
        let csd_len = if let Some(v) = self.clear_site_data
            && !v.is_empty()
        {
            v.format_into_buf(&mut csd_buf).unwrap_or(0)
        } else {
            0
        };
        let mut total = 0usize;
        macro_rules! add_opt {
            ($opt:expr, $ty:ty) => {
                if let Some(ref v) = $opt {
                    total += <$ty>::NAME.as_bytes().len() + v.as_bytes().len() + 4;
                }
            };
        }
        add_opt!(self.coop, CrossOriginOpenerPolicy);
        add_opt!(self.coep, CrossOriginEmbedderPolicy);
        add_opt!(self.corp, CrossOriginResourcePolicy);
        add_opt!(self.origin_agent_cluster, OriginAgentCluster);
        add_opt!(self.referrer_policy, ReferrerPolicy);
        add_opt!(self.x_content_type_options, XContentTypeOptions);
        add_opt!(self.x_frame_options, XFrameOptions);
        add_opt!(self.x_dns_prefetch_control, XDnsPrefetchControl);
        add_opt!(self.x_permitted_cross_domain_policies, XPermittedCrossDomainPolicies);
        add_opt!(self.permissions_policy, PermissionsPolicy<'_>);
        if csd_len > 0 {
            total += ClearSiteData::NAME.as_bytes().len() + csd_len + 4;
        }
        if total == 0 {
            return Ok(0);
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            self.write_into_slice(dst, &csd_buf[..csd_len]);
            return Ok(total);
        }
        if total <= 512 {
            let mut stage = [0u8; 512];
            self.write_into_slice(&mut stage[..total], &csd_buf[..csd_len]);
            out.try_extend_from_slice(&stage[..total])?;
            return Ok(total);
        }
        out.reserve(total);
        write_atomic(out, |s| {
            let mut st = crate::http1_encode::H1Stage::new(s);
            self.visit_headers(|name, val| st.push_hdr(name, val, name.len() + val.len() + 4))?;
            st.flush()
        })
    }

    /// Inserts or replaces all configured security headers into `headers` using [`crate::HeaderMap::insert`].
    #[cfg(feature = "alloc")]
    pub fn apply_to_header_map(&self, headers: &mut crate::HeaderMap) -> Result<(), crate::SecureError> {
        self.visit_headers(|name, val| headers.insert(name, val).map(|_| ()))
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
