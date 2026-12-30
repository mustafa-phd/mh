//! Cross-origin and scheme-downgrade HTTP redirect header sanitization helpers.
//!
//! Matches the credential-stripping redirect policies of `reqwest` and `tower-http`:
//! when following a redirect to a different origin (scheme, host, or effective port) or
//! downgrading from a secure scheme (`https`/`wss`) to an insecure scheme (`http`/`ws`),
//! strips `Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`, and any header
//! marked sensitive in [`crate::HeaderMap`] (plus `Referer` on secure-to-insecure
//! downgrades by default).
//!
//! ```
//! use marbhttp_header_secure::redirect::{classify_redirect, same_origin, RedirectRelation};
//!
//! assert!(same_origin(b"https://Example.COM:443/a", b"https://example.com/b").unwrap());
//! assert_eq!(
//!     classify_redirect(b"https://example.com/a", b"https://other.example/b").unwrap(),
//!     RedirectRelation::CrossOrigin
//! );
//! assert_eq!(
//!     classify_redirect(b"https://example.com/a", b"http://example.com/b").unwrap(),
//!     RedirectRelation::SchemeDowngrade
//! );
//! ```

#[cfg(feature = "alloc")]
use crate::HeaderMap;
use crate::{doc_err_enum, ensure, eq_ascii_ci_fast, uri, KnownHeader};

doc_err_enum! {
    /// Error returned when classifying or sanitizing a redirect between two URIs.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum RedirectError {
        EmptyUri => "Source or target redirect URI was empty.", "empty redirect URI";
        MissingScheme => "Redirect URI was missing an explicit scheme (`scheme://host`).", "redirect URI missing scheme";
        InvalidUri => "Redirect URI authority or syntax was invalid.", "invalid redirect URI";
    }
}

/// Origin and transport-security relationship between a redirect source and target URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RedirectRelation {
    /// Same scheme, ASCII case-insensitive host, and effective port (default ports normalized).
    SameOrigin,
    /// Different host, port, or non-downgrading scheme change (e.g. `http` -> `https`).
    CrossOrigin,
    /// Downgrade from a secure scheme (`https`/`wss`) to an insecure scheme (`http`/`ws`).
    SchemeDowngrade,
}

impl RedirectRelation {
    /// Returns `true` if sensitive credentials must be stripped for this redirect.
    #[inline(always)]
    pub const fn strips_credentials(self) -> bool {
        !matches!(self, Self::SameOrigin)
    }
}

/// Parsed normalized origin tuple `(scheme, host, effective_port)` borrowed from a URI byte slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UriOrigin<'a> {
    /// URI scheme bytes (e.g. `b"https"`).
    pub scheme: &'a [u8],
    /// URI host bytes (e.g. `b"example.com"` or `b"[::1]"`).
    pub host: &'a [u8],
    /// Explicit or scheme-default port, if known (`80` for `http`/`ws`, `443` for `https`/`wss`).
    pub port: Option<u16>,
}

/// Policy controlling which headers are stripped on cross-origin or scheme-downgrade redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RedirectSanitizeConfig {
    /// Strip `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2` on cross-origin or scheme-downgrade redirects (default: `true`).
    pub strip_credentials: bool,
    /// Strip any [`crate::HeaderMap`] entry marked sensitive (`insert_sensitive` / `append_sensitive`) on cross-origin or scheme-downgrade redirects (default: `true`).
    pub strip_sensitive_entries: bool,
    /// Strip `Referer` when downgrading from a secure scheme (`https`/`wss`) to an insecure scheme (`http`/`ws`) (default: `true`).
    pub strip_referer_on_downgrade: bool,
}

impl Default for RedirectSanitizeConfig {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl RedirectSanitizeConfig {
    /// Strict default policy matching `reqwest` and `tower-http` (`strip_credentials`, `strip_sensitive_entries`, and `strip_referer_on_downgrade` all enabled).
    pub const DEFAULT: Self = Self { strip_credentials: true, strip_sensitive_entries: true, strip_referer_on_downgrade: true };

    /// Creates a new [`RedirectSanitizeConfig`] with [`Self::DEFAULT`] settings.
    #[inline(always)]
    pub const fn new() -> Self {
        Self::DEFAULT
    }

    /// Configures whether `Referer` is stripped on HTTPS/WSS -> HTTP/WS downgrades.
    #[inline(always)]
    pub const fn with_strip_referer_on_downgrade(mut self, strip: bool) -> Self {
        self.strip_referer_on_downgrade = strip;
        self
    }

    /// Configures whether [`crate::HeaderMap`] entries marked sensitive are stripped on cross-origin/downgrade redirects.
    #[inline(always)]
    pub const fn with_strip_sensitive_entries(mut self, strip: bool) -> Self {
        self.strip_sensitive_entries = strip;
        self
    }
}

#[inline(always)]
fn default_port_for_scheme(scheme: &[u8]) -> Option<u16> {
    if eq_ascii_ci_fast(scheme, b"http") || eq_ascii_ci_fast(scheme, b"ws") {
        Some(80)
    } else if eq_ascii_ci_fast(scheme, b"https") || eq_ascii_ci_fast(scheme, b"wss") {
        Some(443)
    } else {
        None
    }
}

#[inline(always)]
fn is_secure_scheme(scheme: &[u8]) -> bool {
    eq_ascii_ci_fast(scheme, b"https") || eq_ascii_ci_fast(scheme, b"wss")
}

#[inline(always)]
fn is_insecure_scheme(scheme: &[u8]) -> bool {
    eq_ascii_ci_fast(scheme, b"http") || eq_ascii_ci_fast(scheme, b"ws")
}

/// Extracts the normalized [`UriOrigin`] (`scheme`, `host`, effective `port`) from an absolute URI byte slice.
pub fn parse_uri_origin(raw: &[u8]) -> Result<UriOrigin<'_>, RedirectError> {
    ensure!(!raw.is_empty(), RedirectError::EmptyUri);
    let colon = crate::_swar::find_byte_swar(raw, b':').ok_or(RedirectError::MissingScheme)?;
    let scheme = &raw[..colon];
    ensure!(uri::scheme_valid(scheme), RedirectError::InvalidUri);
    ensure!(raw.get(colon + 1..colon + 3) == Some(b"//"), RedirectError::MissingScheme);
    let after = &raw[colon + 3..];
    let mut auth_end = after.len();
    for (i, &b) in after.iter().enumerate() {
        if matches!(b, b'/' | b'?' | b'#') {
            auth_end = i;
            break;
        }
    }
    let auth_raw = &after[..auth_end];
    ensure!(!auth_raw.is_empty(), RedirectError::InvalidUri);
    // Reject userinfo (`user:pass@host`) in redirect origin comparison or strip? Rejecting userinfo prevents credential confusion.
    ensure!(crate::_swar::find_byte_swar(auth_raw, b'@').is_none(), RedirectError::InvalidUri);
    let auth = uri::parse_authority_bytes(auth_raw).map_err(|_| RedirectError::InvalidUri)?;
    let host = auth.host.as_slice(auth_raw);
    let port = auth.port.or_else(|| default_port_for_scheme(scheme));
    Ok(UriOrigin { scheme, host, port })
}

/// Returns `true` if `from_uri` and `to_uri` share the exact same RFC 6454 origin (scheme, host, and effective port).
#[inline]
pub fn same_origin(from_uri: &[u8], to_uri: &[u8]) -> Result<bool, RedirectError> {
    Ok(classify_redirect(from_uri, to_uri)? == RedirectRelation::SameOrigin)
}

/// Returns `true` if redirecting from `from_uri` to `to_uri` downgrades from `https`/`wss` to `http`/`ws`.
#[inline]
pub fn is_scheme_downgrade(from_uri: &[u8], to_uri: &[u8]) -> Result<bool, RedirectError> {
    Ok(classify_redirect(from_uri, to_uri)? == RedirectRelation::SchemeDowngrade)
}

/// Classifies the security relationship between `from_uri` and `to_uri`.
pub fn classify_redirect(from_uri: &[u8], to_uri: &[u8]) -> Result<RedirectRelation, RedirectError> {
    let from = parse_uri_origin(from_uri)?;
    let to = parse_uri_origin(to_uri)?;
    if is_secure_scheme(from.scheme) && is_insecure_scheme(to.scheme) {
        return Ok(RedirectRelation::SchemeDowngrade);
    }
    if eq_ascii_ci_fast(from.scheme, to.scheme) && eq_ascii_ci_fast(from.host, to.host) && from.port == to.port {
        Ok(RedirectRelation::SameOrigin)
    } else {
        Ok(RedirectRelation::CrossOrigin)
    }
}

/// Returns `true` if `name` is a credential header (`Authorization`, `Proxy-Authorization`, `Cookie`, or `Cookie2`)
/// that must be stripped on cross-origin or scheme-downgrade redirects.
#[inline]
pub fn is_sensitive_redirect_header(name: &[u8]) -> bool {
    match crate::classify_known_header(name) {
        Some(KnownHeader::Authorization | KnownHeader::ProxyAuthorization | KnownHeader::Cookie) => true,
        Some(_) => false,
        None => eq_ascii_ci_fast(name, b"cookie2"),
    }
}

/// Strips sensitive headers from `headers` in place when redirecting from `from_uri` to `to_uri`
/// according to [`RedirectSanitizeConfig::DEFAULT`].
///
/// Returns the [`RedirectRelation`] classified for `(from_uri, to_uri)`.
#[cfg(feature = "alloc")]
#[inline]
pub fn sanitize_redirect_headers(headers: &mut HeaderMap, from_uri: &[u8], to_uri: &[u8]) -> Result<RedirectRelation, RedirectError> {
    sanitize_redirect_headers_with_config(headers, from_uri, to_uri, &RedirectSanitizeConfig::DEFAULT)
}

/// Strips sensitive headers from `headers` in place when redirecting from `from_uri` to `to_uri`
/// according to an explicit [`RedirectSanitizeConfig`].
///
/// On [`RedirectRelation::SameOrigin`], `headers` is left untouched. On [`RedirectRelation::CrossOrigin`]
/// or [`RedirectRelation::SchemeDowngrade`], strips configured credential headers (`Authorization`,
/// `Proxy-Authorization`, `Cookie`, `Cookie2`), any entry marked sensitive in [`HeaderMap`], and
/// (on scheme downgrade when enabled) `Referer`.
#[cfg(feature = "alloc")]
pub fn sanitize_redirect_headers_with_config(headers: &mut HeaderMap, from_uri: &[u8], to_uri: &[u8], config: &RedirectSanitizeConfig) -> Result<RedirectRelation, RedirectError> {
    let rel = classify_redirect(from_uri, to_uri)?;
    if !rel.strips_credentials() {
        return Ok(rel);
    }
    let strip_referer = config.strip_referer_on_downgrade && rel == RedirectRelation::SchemeDowngrade;
    headers.retain_with_flags(|name, _val, is_sensitive| {
        if config.strip_sensitive_entries && is_sensitive {
            return false;
        }
        if config.strip_credentials && is_sensitive_redirect_header(name) {
            return false;
        }
        if strip_referer && eq_ascii_ci_fast(name, b"referer") {
            return false;
        }
        true
    });
    Ok(rel)
}
