//! Cross-origin and scheme-downgrade HTTP redirect header sanitization, RFC 9110 method rewriting,
//! body-header stripping, and `Host` header update helpers.
//!
//! Matches the credential-stripping redirect policies of `reqwest` and `tower-http`:
//! when following a redirect to a different origin (scheme, host, or effective port) or
//! downgrading from a secure scheme (`https`/`wss`) to any non-TLS scheme (e.g. `http`, `ws`, `ftp`),
//! strips `Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`, and any header
//! marked sensitive in `HeaderMap` (plus `Referer` on secure-to-insecure
//! downgrades by default).
//!
//! ```
//! use marbhttp_header_secure::redirect::{
//!     classify_redirect, rewrite_redirect_method, same_origin, RedirectRelation,
//! };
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
//! assert_eq!(
//!     classify_redirect(b"https://example.com/a", b"ftp://example.com/b").unwrap(),
//!     RedirectRelation::SchemeDowngrade
//! );
//! let rw = rewrite_redirect_method(303, b"POST");
//! assert_eq!((rw.method, rw.strip_body), (b"GET".as_slice(), true));
//! ```

#[cfg(feature = "alloc")]
use crate::HeaderMap;
use crate::{doc_err_enum, ensure, eq_ascii_ci_fast, uri, write_atomic, ByteSink, KnownHeader};
doc_err_enum! {
    /// Error returned when classifying or sanitizing a redirect between two URIs.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum RedirectError {
        EmptyUri => "Source or target redirect URI was empty.", "empty redirect URI";
        MissingScheme => "Redirect URI was missing an explicit scheme (`scheme://host`).", "redirect URI missing scheme";
        InvalidUri => "Redirect URI authority or syntax was invalid.", "invalid redirect URI";
        BufferTooSmall => "Destination [`ByteSink`] lacked capacity for formatted redirect header.", "redirect sink buffer too small";
    }
}
crate::impl_from_sink_overflow!(RedirectError => BufferTooSmall);
crate::doc_enum! {
    /// Origin and transport-security relationship between a redirect source and target URI.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum RedirectRelation {
        SameOrigin => "Same scheme, ASCII case-insensitive host, and effective port (default ports normalized).";
        CrossOrigin => "Different host, port, or non-downgrading scheme change (e.g. `http` -> `https`).";
        SchemeDowngrade => "Downgrade from a secure TLS scheme (`https`/`wss`) to any non-TLS scheme (e.g. `http`, `ws`, `ftp`).";
    }
}
impl RedirectRelation {
    crate::pub_getters! {
        #[inline(always)] const strips_credentials(self) -> bool => !matches!(self, Self::SameOrigin), "Returns `true` if sensitive credentials must be stripped for this redirect.";
    }
}
/// Result of applying RFC 9110 §15.4 redirect method-rewriting rules for a status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RedirectMethodRewrite<'a> {
    /// Effective HTTP method to use for the redirected request (e.g. `b"GET"` after `303` or `301`/`302` `POST`).
    pub method: &'a [u8],
    /// `true` if the method was rewritten to `GET`, requiring the request body and body-framing headers to be stripped.
    pub strip_body: bool,
}
crate::doc_struct! {
    /// Parsed normalized origin tuple `(scheme, host, effective_port)` borrowed from a URI byte slice.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct UriOrigin<'a> {
        scheme: &'a [u8] => "URI scheme bytes (e.g. `b\"https\"`).";
        host: &'a [u8] => "URI host bytes (e.g. `b\"example.com\"` or `b\"[::1]\"`).";
        port: Option<u16> => "Explicit or scheme-default port, if known (`80` for `http`/`ws`, `443` for `https`/`wss`).";
    }
}
crate::doc_struct! {
    /// Policy controlling which headers are stripped on cross-origin or scheme-downgrade redirects.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct RedirectSanitizeConfig {
        strip_credentials: bool => "Strip `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2` on cross-origin or scheme-downgrade redirects (default: `true`).";
        strip_sensitive_entries: bool => "Strip any `HeaderMap` entry marked sensitive (`insert_sensitive` / `append_sensitive`) on cross-origin or scheme-downgrade redirects (default: `true`).";
        strip_referer_on_downgrade: bool => "Strip `Referer` when downgrading from a secure TLS scheme (`https`/`wss`) to any non-TLS scheme (default: `true`).";
    }
}
crate::impl_default!(RedirectSanitizeConfig => Self::DEFAULT);
impl RedirectSanitizeConfig {
    /// Strict default policy matching `reqwest` and `tower-http` (`strip_credentials`, `strip_sensitive_entries`, and `strip_referer_on_downgrade` all enabled).
    pub const DEFAULT: Self = Self { strip_credentials: true, strip_sensitive_entries: true, strip_referer_on_downgrade: true };
    crate::pub_getters! {
        #[inline(always)] const fn new() -> Self => Self::DEFAULT, "Creates a new [`RedirectSanitizeConfig`] with [`Self::DEFAULT`] settings.";
    }
    crate::const_setters! {
        /// Configures whether `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2` are stripped on cross-origin or scheme-downgrade redirects.
        with_strip_credentials(strip: bool) => strip_credentials = strip,
        /// Configures whether `Referer` is stripped on TLS -> non-TLS scheme downgrades.
        with_strip_referer_on_downgrade(strip: bool) => strip_referer_on_downgrade = strip,
        /// Configures whether `HeaderMap` entries marked sensitive are stripped on cross-origin/downgrade redirects.
        with_strip_sensitive_entries(strip: bool) => strip_sensitive_entries = strip,
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemeKind {
    Http,
    Https,
    Other,
}
impl SchemeKind {
    #[inline(always)]
    fn classify(scheme: &[u8]) -> Self {
        match scheme.len() {
            2 if eq_ascii_ci_fast(scheme, b"ws") => Self::Http,
            3 if eq_ascii_ci_fast(scheme, b"wss") => Self::Https,
            4 if eq_ascii_ci_fast(scheme, b"http") => Self::Http,
            5 if eq_ascii_ci_fast(scheme, b"https") => Self::Https,
            _ => Self::Other,
        }
    }
    #[inline(always)]
    const fn default_port(self) -> Option<u16> {
        match self {
            Self::Http => Some(80),
            Self::Https => Some(443),
            Self::Other => None,
        }
    }
    #[inline(always)]
    const fn is_secure(self) -> bool {
        matches!(self, Self::Https)
    }
}
fn parse_uri_origin_with_kind(raw: &[u8]) -> Result<(UriOrigin<'_>, SchemeKind), RedirectError> {
    ensure!(!raw.is_empty(), RedirectError::EmptyUri);
    let (scheme, kind, after) = if let Some(sl) = uri::fast_http_scheme_len(raw) {
        (&raw[..sl], if sl == 5 { SchemeKind::Https } else { SchemeKind::Http }, &raw[sl + 3..])
    } else {
        let colon = crate::_swar::find_byte_swar(raw, b':').ok_or(RedirectError::MissingScheme)?;
        let scheme = &raw[..colon];
        ensure!(uri::scheme_valid(scheme), RedirectError::InvalidUri);
        ensure!(raw.get(colon + 1..colon + 3) == Some(b"//"), RedirectError::MissingScheme);
        (scheme, SchemeKind::classify(scheme), &raw[colon + 3..])
    };
    let mut i = 0usize;
    while i + 8 <= after.len() {
        let w = crate::read_le_u64(after, i);
        let m = crate::_swar::word_has_mask(w, b'/') | crate::_swar::word_has_mask(w, b'?') | crate::_swar::word_has_mask(w, b'#') | crate::_swar::word_has_mask(w, b'@');
        if m != 0 {
            i += (m.trailing_zeros() >> 3) as usize;
            ensure!(after[i] != b'@', RedirectError::InvalidUri);
            break;
        }
        i += 8;
    }
    let auth_end = if i < after.len() && matches!(after[i], b'/' | b'?' | b'#') {
        i
    } else {
        while i < after.len() {
            let b = after[i];
            crate::brk_if!(matches!(b, b'/' | b'?' | b'#'));
            // Reject userinfo (`user:pass@host`) in redirect origin comparison in the same pass.
            ensure!(b != b'@', RedirectError::InvalidUri);
            i += 1;
        }
        i
    };
    let auth_raw = &after[..auth_end];
    ensure!(!auth_raw.is_empty(), RedirectError::InvalidUri);
    // Reject control bytes (including CR, LF, NUL, DEL) and ASCII space in the URI tail (path/query/fragment).
    ensure!(crate::value_uri_ref_free(&after[auth_end..]), RedirectError::InvalidUri);
    let auth = uri::parse_authority_bytes(auth_raw).map_err(|_| RedirectError::InvalidUri)?;
    let host = auth.host.as_slice(auth_raw);
    let port = auth.port.or_else(|| kind.default_port());
    Ok((UriOrigin { scheme, host, port }, kind))
}
crate::pub_getters! {
"Extracts the normalized [`UriOrigin`] (`scheme`, `host`, effective `port`) from an absolute URI byte slice." =>
        fn parse_uri_origin(raw: &[u8]) -> Result<UriOrigin<'_>, RedirectError> = parse_uri_origin_with_kind(raw).map(|(origin, _)| origin);
"Returns `true` if `from_uri` and `to_uri` share the exact same RFC 6454 origin (scheme, host, and effective port)." =>
        fn same_origin(from_uri: &[u8], to_uri: &[u8]) -> Result<bool, RedirectError> = Ok(classify_redirect(from_uri, to_uri)? == RedirectRelation::SameOrigin);
}
#[doc = "Formats the RFC 9110 §7.2 `Host` header value for `to_uri` into `out`, omitting default ports (`80` for `http`/`ws`, `443` for `https`/`wss`)."]
#[inline]
pub fn format_host_for_uri<S: ByteSink + ?Sized>(to_uri: &[u8], out: &mut S) -> Result<usize, RedirectError> {
    format_host_for_uri_dyn(to_uri, &mut crate::sink::DynSinkRef(out))
}
crate::pub_getters! {
#[inline] fn is_scheme_downgrade(from_uri: &[u8], to_uri: &[u8]) -> Result<bool, RedirectError> => Ok(classify_redirect(from_uri, to_uri)? == RedirectRelation::SchemeDowngrade),
        "Returns `true` if redirecting from `from_uri` to `to_uri` downgrades from a TLS scheme (`https`/`wss`) to any non-TLS scheme.";
}
/// Classifies the security relationship between `from_uri` and `to_uri`.
pub fn classify_redirect(from_uri: &[u8], to_uri: &[u8]) -> Result<RedirectRelation, RedirectError> {
    let (from, from_kind) = parse_uri_origin_with_kind(from_uri)?;
    let (to, to_kind) = parse_uri_origin_with_kind(to_uri)?;
    crate::ret_if!(from_kind.is_secure() && !to_kind.is_secure(), Ok(RedirectRelation::SchemeDowngrade));
    if eq_ascii_ci_fast(from.scheme, to.scheme) && eq_ascii_ci_fast(from.host, to.host) && from.port == to.port {
        Ok(RedirectRelation::SameOrigin)
    } else {
        Ok(RedirectRelation::CrossOrigin)
    }
}
/// Applies RFC 9110 §15.4 redirect method-rewriting rules for `status` and `method`.
///
/// - `301` / `302`: rewrites `POST` to `GET` with `strip_body = true`; preserves all other methods.
/// - `303`: rewrites any method other than `GET` or `HEAD` to `GET` with `strip_body = true`.
/// - `307` / `308` (and other statuses): preserves the original method and body (`strip_body = false`).
#[inline]
pub fn rewrite_redirect_method(status: u16, method: &[u8]) -> RedirectMethodRewrite<'_> {
    match status {
        301 | 302 if method == b"POST" => RedirectMethodRewrite { method: b"GET", strip_body: true },
        303 if method != b"GET" && method != b"HEAD" => RedirectMethodRewrite { method: b"GET", strip_body: true },
        _ => RedirectMethodRewrite { method, strip_body: false },
    }
}
/// Returns `true` if `name` is a request body or representation header that must be stripped when a redirect rewrites the request method to `GET` and drops the body (`Content-Length`, `Content-Type`,
/// `Content-Encoding`, `Content-Language`, `Content-Location`, `Content-Digest`, `Repr-Digest`, `Unencoded-Digest`, `Transfer-Encoding`, or `Content-MD5`).
#[inline]
pub fn is_redirect_body_header(name: &[u8]) -> bool {
    match crate::classify_known_header(name) {
        Some(KnownHeader::ContentLength | KnownHeader::ContentType | KnownHeader::ContentEncoding | KnownHeader::ContentLanguage | KnownHeader::ContentLocation | KnownHeader::TransferEncoding) => true,
        Some(_) => false,
        None => eq_ascii_ci_fast(name, b"content-digest") || eq_ascii_ci_fast(name, b"repr-digest") || eq_ascii_ci_fast(name, b"unencoded-digest") || eq_ascii_ci_fast(name, b"content-md5"),
    }
}
#[cfg(feature = "alloc")]
const fn known_pair_mask(list: &[KnownHeader]) -> [u64; 2] {
    let mut m = [0u64; 2];
    let mut i = 0;
    while i < list.len() {
        let idx = list[i].index();
        m[idx >> 6] |= 1u64 << (idx & 63);
        i += 1;
    }
    m
}
#[cfg(feature = "alloc")]
const REDIRECT_BODY_KNOWN: [KnownHeader; 6] =
    [KnownHeader::ContentLength, KnownHeader::ContentType, KnownHeader::ContentEncoding, KnownHeader::ContentLanguage, KnownHeader::ContentLocation, KnownHeader::TransferEncoding];
#[cfg(feature = "alloc")]
const REDIRECT_BODY_MASK: [u64; 2] = known_pair_mask(&REDIRECT_BODY_KNOWN);
#[cfg(feature = "alloc")]
const REDIRECT_CRED_KNOWN: [KnownHeader; 3] = [KnownHeader::Authorization, KnownHeader::ProxyAuthorization, KnownHeader::Cookie];
#[cfg(feature = "alloc")]
const REDIRECT_CRED_MASK: [u64; 2] = known_pair_mask(&REDIRECT_CRED_KNOWN);
/// Strips request body and representation headers from `headers` in place when a redirect drops the request body.
#[cfg(feature = "alloc")]
#[inline]
pub fn strip_redirect_body_headers(headers: &mut HeaderMap) {
    let km = headers.known_mask();
    let hit = [km[0] & REDIRECT_BODY_MASK[0], km[1] & REDIRECT_BODY_MASK[1]];
    crate::ret_if!((hit[0] | hit[1]) == 0 && !headers.has_custom());
    let mut removed = false;
    if (hit[0] | hit[1]) != 0 {
        for kh in REDIRECT_BODY_KNOWN {
            let idx = kh.index();
            if (hit[idx >> 6] & (1u64 << (idx & 63))) != 0 {
                removed |= headers.remove_known_no_compact(kh);
            }
        }
    }
    if headers.has_custom() {
        for name in [b"content-digest".as_slice(), b"repr-digest", b"unencoded-digest", b"content-md5"] {
            removed |= headers.remove_custom_no_compact(name);
            crate::brk_if!(!headers.has_custom());
        }
    }
    if removed {
        headers.maybe_compact();
    }
}
#[inline(never)]
fn format_host_for_uri_dyn(to_uri: &[u8], out: &mut dyn ByteSink) -> Result<usize, RedirectError> {
    let (origin, kind) = parse_uri_origin_with_kind(to_uri)?;
    let explicit_port = origin.port.filter(|&p| Some(p) != kind.default_port());
    if out.is_unbounded() {
        out.reserve(origin.host.len().saturating_add(6));
    }
    write_atomic(out, |s| {
        s.try_extend_from_slice(origin.host)?;
        if let Some(port) = explicit_port {
            s.try_push(b':')?;
            crate::_swar::write_u64_sink(u64::from(port), s)?;
        }
        Ok(())
    })
}
/// Replaces the `Host` header in `headers` with the authority derived from `to_uri` (omitting default ports).
#[cfg(feature = "alloc")]
pub fn update_redirect_host_header(headers: &mut HeaderMap, to_uri: &[u8]) -> Result<(), RedirectError> {
    let (origin, kind) = parse_uri_origin_with_kind(to_uri)?;
    let explicit_port = origin.port.filter(|&p| Some(p) != kind.default_port());
    if let Some(port) = explicit_port {
        let mut stack = [0u8; 264];
        let mut sink = crate::SliceSink::new(&mut stack);
        if sink.try_extend_from_slice(origin.host).is_ok() && sink.try_push(b':').is_ok() && crate::_swar::write_u64_sink(u64::from(port), &mut sink).is_ok() {
            headers.insert(KnownHeader::Host, sink.as_slice()).map_err(|_| RedirectError::InvalidUri)?;
        } else {
            let mut buf = alloc::vec::Vec::with_capacity(origin.host.len() + 6);
            buf.extend_from_slice(origin.host);
            buf.push(b':');
            let _ = crate::_swar::write_u64_sink(u64::from(port), &mut buf);
            headers.insert(KnownHeader::Host, &buf).map_err(|_| RedirectError::InvalidUri)?;
        }
    } else {
        headers.insert(KnownHeader::Host, origin.host).map_err(|_| RedirectError::InvalidUri)?;
    }
    Ok(())
}
/// Returns `true` if `name` is a credential header (`Authorization`, `Proxy-Authorization`, `Cookie`, or `Cookie2`) that must be stripped on cross-origin or scheme-downgrade redirects.
#[inline]
pub fn is_sensitive_redirect_header(name: &[u8]) -> bool {
    match crate::classify_known_header(name) {
        Some(KnownHeader::Authorization | KnownHeader::ProxyAuthorization | KnownHeader::Cookie) => true,
        Some(_) => false,
        None => eq_ascii_ci_fast(name, b"cookie2"),
    }
}
/// Strips sensitive headers from `headers` in place when redirecting from `from_uri` to `to_uri` according to [`RedirectSanitizeConfig::DEFAULT`].
///
/// Returns the [`RedirectRelation`] classified for `(from_uri, to_uri)`.
#[cfg(feature = "alloc")]
#[inline]
pub fn sanitize_redirect_headers(headers: &mut HeaderMap, from_uri: &[u8], to_uri: &[u8]) -> Result<RedirectRelation, RedirectError> {
    sanitize_redirect_headers_with_config(headers, from_uri, to_uri, &RedirectSanitizeConfig::DEFAULT)
}
/// Strips sensitive headers from `headers` in place when redirecting from `from_uri` to `to_uri` according to an explicit [`RedirectSanitizeConfig`].
///
/// On [`RedirectRelation::SameOrigin`], `headers` is left untouched. On [`RedirectRelation::CrossOrigin`] or [`RedirectRelation::SchemeDowngrade`], strips configured credential headers (`Authorization`,
/// `Proxy-Authorization`, `Cookie`, `Cookie2`), any entry marked sensitive in [`HeaderMap`], and (on scheme downgrade when enabled) `Referer`.
#[cfg(feature = "alloc")]
pub fn sanitize_redirect_headers_with_config(headers: &mut HeaderMap, from_uri: &[u8], to_uri: &[u8], config: &RedirectSanitizeConfig) -> Result<RedirectRelation, RedirectError> {
    let rel = classify_redirect(from_uri, to_uri)?;
    crate::ret_if!(!rel.strips_credentials(), Ok(rel));
    let strip_referer = config.strip_referer_on_downgrade && rel == RedirectRelation::SchemeDowngrade;
    let km = headers.known_mask();
    let mut removed = false;
    if config.strip_credentials {
        let hit = [km[0] & REDIRECT_CRED_MASK[0], km[1] & REDIRECT_CRED_MASK[1]];
        if (hit[0] | hit[1]) != 0 {
            for kh in REDIRECT_CRED_KNOWN {
                let idx = kh.index();
                if (hit[idx >> 6] & (1u64 << (idx & 63))) != 0 {
                    removed |= headers.remove_known_no_compact(kh);
                }
            }
        }
        if headers.has_custom() {
            removed |= headers.remove_custom_no_compact(b"cookie2");
        }
    }
    if strip_referer {
        let ridx = KnownHeader::Referer.index();
        if (km[ridx >> 6] & (1u64 << (ridx & 63))) != 0 {
            removed |= headers.remove_known_no_compact(KnownHeader::Referer);
        }
    }
    if config.strip_sensitive_entries && headers.iter_with_flags().any(|(_, _, is_sensitive)| is_sensitive) {
        headers.retain_with_flags(|_, _, is_sensitive| !is_sensitive);
    } else if removed {
        headers.maybe_compact();
    }
    Ok(rel)
}
