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

use crate::{doc_err_enum, ensure, trim_ows, ByteSink, SinkOverflow, TypedHeader, TypedHeaderName};

doc_err_enum! { /// Error returned when parsing a browser security or Fetch Metadata header.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum BrowserSecError {
    Empty => "Header value was empty or whitespace-only.", "empty browser security header value";
    InvalidValue => "Header value was not a recognized token for this header.", "invalid browser security header value";
} }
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
