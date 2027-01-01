//! Owned HTTP/1.1 [`RequestHead`] / [`ResponseHead`] builders and RFC 9110 §7.6.1 [`sanitize_hop_by_hop`].
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{KnownHeader, RequestHead, ResponseHead, SecureConfig, sanitize_hop_by_hop};
//! let mut req = RequestHead::new(b"GET", b"/api").unwrap()
//!     .header(KnownHeader::Host, b"example.com").unwrap()
//!     .header(KnownHeader::Connection, b"keep-alive, x-hop").unwrap()
//!     .header(b"X-Hop", b"drop-me").unwrap();
//! sanitize_hop_by_hop(req.headers_mut(), true);
//! assert!(req.headers().get(KnownHeader::Host) == Some(b"example.com".as_slice()));
//! assert!(!req.headers().contains_key(KnownHeader::Connection) && !req.headers().contains_key(b"x-hop"));
//! let cfg = SecureConfig::new();
//! let mut out = Vec::new();
//! let n = req.encode_http1(&cfg, &mut out).unwrap();
//! assert_eq!(&out[..n], b"GET /api HTTP/1.1\r\nhost: example.com\r\n\r\n");
//! let resp = ResponseHead::new(201).unwrap().header(KnownHeader::ContentLength, b"0").unwrap();
//! out.clear();
//! resp.encode_http1(&cfg, &mut out).unwrap();
//! assert_eq!(out, b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n");
//! ```

use crate::{
    canonical_reason, classify_known_header, encode_http1_request_head_map_version, encode_http1_response_head_map_version, ensure, eq_ascii_ci_fast, is_hop_by_hop_known,
    known_header::is_protected_connection_target_known, trim_ows, uri::UriBuilder, validate::validate_method_slice, ByteSink, CombinableTypedHeader, Extensions, Header, HeaderKey, HeaderMap, HeaderMapValues,
    Http1EncodeError, KnownHeader, ParseError, SecureConfig, SecureError, Span, TypedHeader, TypedInsertError,
};
use alloc::vec::Vec;

macro_rules! impl_head_map_methods {
    ($kind:literal) => {
        #[doc = concat!("Inserts or replaces a header entry on this ", $kind, " head.")]
        #[inline]
        pub fn header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.insert(name, value)?;
            Ok(self)
        }
        #[doc = concat!("Appends a header entry to this ", $kind, " head without removing existing values.")]
        #[inline]
        pub fn append_header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.append(name, value)?;
            Ok(self)
        }
        #[doc = concat!("Inserts or replaces a sensitive header entry (redacted in `Debug`) on this ", $kind, " head.")]
        #[inline]
        pub fn sensitive_header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.insert_sensitive(name, value)?;
            Ok(self)
        }
        #[doc = concat!("Appends a sensitive header entry (redacted in `Debug`) to this ", $kind, " head without removing existing values.")]
        #[inline]
        pub fn append_sensitive_header<K: HeaderKey>(mut self, name: K, value: impl AsRef<[u8]>) -> Result<Self, SecureError> {
            self.headers.append_sensitive(name, value)?;
            Ok(self)
        }
        #[doc = concat!("Encodes and inserts or replaces a [`TypedHeader`] on this ", $kind, " head.")]
        #[inline]
        pub fn typed_header<'a, H: TypedHeader<'a>>(mut self, value: &H) -> Result<Self, TypedInsertError<H::EncodeError>> {
            self.headers.typed_insert(value)?;
            Ok(self)
        }
        #[doc = concat!("Encodes and appends a [`TypedHeader`] to this ", $kind, " head without removing existing values.")]
        #[inline]
        pub fn append_typed_header<'a, H: TypedHeader<'a>>(mut self, value: &H) -> Result<Self, TypedInsertError<H::EncodeError>> {
            self.headers.typed_append(value)?;
            Ok(self)
        }
        #[doc = concat!("Returns the first raw value for `key` on this ", $kind, " head, if present.")]
        #[inline]
        pub fn get_header<K: HeaderKey>(&self, key: K) -> Option<&[u8]> {
            self.headers.get(key)
        }
        #[doc = concat!("Returns the first UTF-8 value for `key` on this ", $kind, " head, or `None` if absent.")]
        #[inline]
        pub fn get_header_str<K: HeaderKey>(&self, key: K) -> Option<Result<&str, core::str::Utf8Error>> {
            self.headers.get_str(key)
        }
        #[doc = concat!("Returns an iterator over all raw values for `key` on this ", $kind, " head in insertion order.")]
        #[inline]
        pub fn get_all_headers<K: HeaderKey>(&self, key: K) -> HeaderMapValues<'_> {
            self.headers.get_all(key)
        }
        #[doc = concat!("Looks up and decodes the first [`TypedHeader`] value on this ", $kind, " head.")]
        #[inline]
        pub fn typed_get<'a, H: TypedHeader<'a>>(&'a self) -> Option<Result<H, H::DecodeError>> {
            self.headers.typed_get()
        }
        #[doc = concat!("Looks up and decodes the first [`TypedHeader`] value on this ", $kind, " head, returning `Ok(None)` if absent.")]
        #[inline]
        pub fn typed_try_get<'a, H: TypedHeader<'a>>(&'a self) -> Result<Option<H>, H::DecodeError> {
            self.headers.typed_try_get()
        }
        #[doc = concat!("Returns an iterator decoding all values for [`TypedHeader`] `H` on this ", $kind, " head in insertion order.")]
        #[inline]
        pub fn typed_get_all<'a, H: TypedHeader<'a> + 'a>(&'a self) -> impl Iterator<Item = Result<H, H::DecodeError>> + 'a {
            self.headers.typed_get_all()
        }
        #[doc = concat!("Decodes and combines all values for [`CombinableTypedHeader`] `H` on this ", $kind, " head in insertion order.")]
        #[inline]
        pub fn typed_get_combined<'a, H: CombinableTypedHeader<'a>>(&'a self) -> Option<Result<H, H::DecodeError>> {
            self.headers.typed_get_combined()
        }
        #[doc = concat!("Decodes and combines all values for [`CombinableTypedHeader`] `H` on this ", $kind, " head, returning `Ok(None)` if absent.")]
        #[inline]
        pub fn typed_try_get_combined<'a, H: CombinableTypedHeader<'a>>(&'a self) -> Result<Option<H>, H::DecodeError> {
            self.headers.typed_try_get_combined()
        }
        #[doc = "Returns the HTTP/1.x minor version (`0` for HTTP/1.0, `1` for HTTP/1.1)."]
        #[inline(always)]
        pub const fn version(&self) -> u8 {
            self.version
        }
        #[doc = "Sets the HTTP/1.x minor version (`0` for HTTP/1.0, `1` for HTTP/1.1) atomically."]
        #[inline]
        pub fn set_version(&mut self, version: u8) -> Result<(), SecureError> {
            ensure!(version <= 1, SecureError::Parse(ParseError::Invalid));
            self.version = version;
            Ok(())
        }
        #[doc = "Builder variant of [`Self::set_version`] (`0` for HTTP/1.0, `1` for HTTP/1.1)."]
        #[inline]
        pub fn with_version(mut self, version: u8) -> Result<Self, SecureError> {
            self.set_version(version)?;
            Ok(self)
        }
        #[doc = "Replaces the underlying [`HeaderMap`]."]
        #[inline]
        pub fn with_headers(mut self, headers: HeaderMap) -> Self {
            self.headers = headers;
            self
        }
        #[doc = concat!("Returns a shared reference to the ", $kind, " [`HeaderMap`].")]
        #[inline(always)]
        pub const fn headers(&self) -> &HeaderMap {
            &self.headers
        }
        #[doc = concat!("Returns a mutable reference to the ", $kind, " [`HeaderMap`].")]
        #[inline(always)]
        pub const fn headers_mut(&mut self) -> &mut HeaderMap {
            &mut self.headers
        }
        #[doc = "Consumes this builder and returns the owned [`HeaderMap`]."]
        #[inline]
        pub fn into_headers(self) -> HeaderMap {
            self.headers
        }
        #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers in place."]
        #[inline]
        pub fn sanitize_hop_by_hop(&mut self, keep_te_trailers: bool) {
            sanitize_hop_by_hop(&mut self.headers, keep_te_trailers);
        }
        #[doc = concat!("Returns a shared reference to the ", $kind, " [`Extensions`] type map.")]
        #[inline(always)]
        pub const fn extensions(&self) -> &Extensions {
            &self.extensions
        }
        #[doc = concat!("Returns a mutable reference to the ", $kind, " [`Extensions`] type map.")]
        #[inline(always)]
        pub const fn extensions_mut(&mut self) -> &mut Extensions {
            &mut self.extensions
        }
        #[doc = "Replaces the underlying [`Extensions`] type map."]
        #[inline]
        pub fn with_extensions(mut self, extensions: Extensions) -> Self {
            self.extensions = extensions;
            self
        }
        #[doc = concat!("Inserts a typed extension value into this ", $kind, " head.")]
        #[inline]
        pub fn extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
            let _ = self.extensions.insert(value);
            self
        }
    };
}
#[inline(never)]
fn remove_connection_nominated(headers: &mut HeaderMap) -> bool {
    let (mut extra_known, mut stack_buf, mut stack_len, mut stack_spans, mut stack_count) = (0u128, [0u8; 256], 0usize, [(0u16, 0u16); 16], 0usize);
    let (mut spill_buf, mut spill_spans): (Vec<u8>, Vec<(usize, usize)>) = (Vec::new(), Vec::new());
    for val in headers.get_all(KnownHeader::Connection) {
        for raw in val.split(|&b| b == b',') {
            let tok = trim_ows(raw);
            if tok.is_empty() {
                continue;
            }
            if let Some(kh) = classify_known_header(tok) {
                if !is_hop_by_hop_known(kh) && !is_protected_connection_target_known(kh) {
                    extra_known |= 1u128 << kh.index();
                }
            } else if !eq_ascii_ci_fast(tok, b"close") && !eq_ascii_ci_fast(tok, b"keep-alive") && !eq_ascii_ci_fast(tok, b"proxy-connection") {
                if stack_count < 16 && stack_len + tok.len() <= 256 {
                    stack_buf[stack_len..stack_len + tok.len()].copy_from_slice(tok);
                    stack_spans[stack_count] = (stack_len as u16, (stack_len + tok.len()) as u16);
                    stack_len += tok.len();
                    stack_count += 1;
                } else {
                    let start = spill_buf.len();
                    spill_buf.extend_from_slice(tok);
                    spill_spans.push((start, spill_buf.len()));
                }
            }
        }
    }
    let mut removed = false;
    while extra_known != 0 {
        let idx = extra_known.trailing_zeros() as usize;
        extra_known &= extra_known - 1;
        if idx < KnownHeader::COUNT {
            removed |= headers.remove_known_no_compact(KnownHeader::ALL[idx]);
        }
    }
    for &(s, e) in &stack_spans[..stack_count] {
        removed |= headers.remove_custom_no_compact(&stack_buf[s as usize..e as usize]);
    }
    for &(s, e) in &spill_spans {
        removed |= headers.remove_custom_no_compact(&spill_buf[s..e]);
    }
    removed
}
const CONN_BIT: u64 = 1u64 << KnownHeader::Connection.index();
static OTHER_HOP: crate::Aligned64<[KnownHeader; 5]> = crate::Aligned64([KnownHeader::ProxyAuthenticate, KnownHeader::ProxyAuthorization, KnownHeader::Trailer, KnownHeader::TransferEncoding, KnownHeader::Upgrade]);
/// Strips RFC 9110 §7.6.1 hop-by-hop headers from `headers` in place.
///
/// Removes `Connection` plus non-protected field-names nominated in `Connection` header values,
/// as well as `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`,
/// `Trailer`, `Transfer-Encoding`, `Upgrade`, and `TE` (unless `keep_te_trailers` is `true` and
/// `TE` includes `trailers`, in which case `TE` is normalized to `trailers`). Ignores `Connection`
/// tokens naming protected framing, authentication, or forwarding headers (`Host`, `Content-Length`,
/// `Authorization`, `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`).
pub fn sanitize_hop_by_hop(headers: &mut HeaderMap, keep_te_trailers: bool) {
    let hop_hit = headers.known_mask()[0] & crate::known_header::HOP_BY_HOP_KNOWN_MASK;
    if hop_hit == 0 && !headers.may_have_custom_hop() {
        return;
    }
    let mut removed = false;
    if (hop_hit & CONN_BIT) != 0 {
        let mut conn_it = headers.get_all(KnownHeader::Connection);
        if let Some(first) = conn_it.next() {
            if !(conn_it.next().is_none() && {
                let t = trim_ows(first);
                eq_ascii_ci_fast(t, b"keep-alive") || eq_ascii_ci_fast(t, b"close")
            }) {
                removed |= remove_connection_nominated(headers);
            }
            removed |= headers.remove_known_no_compact(KnownHeader::Connection);
        }
    }
    let other_hop = hop_hit & !CONN_BIT;
    if other_hop != 0 {
        for kh in OTHER_HOP.0 {
            if (other_hop & (1u64 << kh.index())) != 0 {
                removed |= headers.remove_known_no_compact(kh);
            }
        }
        if (other_hop & (1u64 << KnownHeader::Te.index())) != 0 {
            if !keep_te_trailers {
                removed |= headers.remove_known_no_compact(KnownHeader::Te);
            } else {
                let (mut count, mut exact_clean, mut has_trailers) = (0usize, false, false);
                for v in headers.get_all(KnownHeader::Te) {
                    count += 1;
                    if count == 1 && v == b"trailers" {
                        (exact_clean, has_trailers) = (true, true);
                    } else {
                        exact_clean = false;
                        if !has_trailers && v.split(|&b| b == b',').any(|p| eq_ascii_ci_fast(trim_ows(p), b"trailers")) {
                            has_trailers = true;
                        }
                    }
                }
                if !exact_clean {
                    if has_trailers {
                        let _ = headers.insert(KnownHeader::Te, b"trailers");
                    } else {
                        removed |= headers.remove_known_no_compact(KnownHeader::Te);
                    }
                }
            }
        }
    }
    if headers.may_have_custom_hop() {
        removed |= headers.remove_custom_no_compact(b"keep-alive");
        if headers.has_custom() {
            removed |= headers.remove_custom_no_compact(b"proxy-connection");
        }
        headers.clear_custom_hop_flag();
    }
    if removed {
        headers.maybe_compact();
    }
}
type SmallBytes<const N: usize> = crate::sink::StackSpillBuf<N>;
#[doc = "Owned HTTP/1.x request head builder backed by [`HeaderMap`] and lazily boxed [`Extensions`]."]
#[derive(Clone, Debug)]
pub struct RequestHead {
    method: SmallBytes<16>,
    target: SmallBytes<64>,
    version: u8,
    headers: HeaderMap,
    extensions: Extensions,
}
impl RequestHead {
    #[inline]
    fn validate_req_target(method: &[u8], target: &[u8], cfg: &SecureConfig) -> Result<(), SecureError> {
        let tlen = u32::try_from(target.len()).map_err(|_| SecureError::TargetTooLarge)?;
        crate::uri::validate_target(target, method, Span { off: 0, len: tlen }, None, cfg.max_target, cfg.allow_browser_target)
    }
    #[doc = "Creates a new HTTP/1.1 request head after validating `method` and `target` strictly against default [`SecureConfig`]."]
    #[inline]
    pub fn new(method: impl AsRef<[u8]>, target: impl AsRef<[u8]>) -> Result<Self, SecureError> {
        Self::new_with_config(method, target, &SecureConfig::new())
    }
    #[doc = "Creates a new HTTP/1.1 request head after validating `method` and `target` against `cfg`."]
    #[inline]
    pub fn new_with_config(method: impl AsRef<[u8]>, target: impl AsRef<[u8]>, cfg: &SecureConfig) -> Result<Self, SecureError> {
        let (m, t) = (method.as_ref(), target.as_ref());
        validate_method_slice(m, cfg)?;
        Self::validate_req_target(m, t, cfg)?;
        Ok(Self { method: SmallBytes::from_slice(m), target: SmallBytes::from_slice(t), version: 1, headers: HeaderMap::new(), extensions: Extensions::new() })
    }
    #[inline]
    fn build_target_from_uri(method: &[u8], builder: &UriBuilder<'_>, cfg: &SecureConfig) -> Result<SmallBytes<64>, SecureError> {
        let mut sink = SmallBytes::<64>::new();
        let (len, form) = builder.write_into_with_form(&mut sink).map_err(|_| SecureError::MalformedRequestTarget)?;
        ensure!(len <= cfg.max_target && u32::try_from(len).is_ok(), SecureError::TargetTooLarge);
        let form_ok = match form {
            crate::uri::TargetForm::Origin | crate::uri::TargetForm::Absolute => method != b"CONNECT",
            crate::uri::TargetForm::Authority => method == b"CONNECT",
            crate::uri::TargetForm::Asterisk => method == b"OPTIONS",
        };
        ensure!(form_ok, SecureError::MalformedRequestTarget);
        Ok(sink)
    }
    #[doc = "Creates a new HTTP/1.1 request head from `method` and a validated [`UriBuilder`]."]
    #[inline]
    pub fn with_uri_builder(method: impl AsRef<[u8]>, builder: &UriBuilder<'_>, cfg: &SecureConfig) -> Result<Self, SecureError> {
        let m = method.as_ref();
        validate_method_slice(m, cfg)?;
        let target = Self::build_target_from_uri(m, builder, cfg)?;
        Ok(Self { method: SmallBytes::from_slice(m), target, version: 1, headers: HeaderMap::new(), extensions: Extensions::new() })
    }
    #[doc = "Constructs an owned [`RequestHead`] from parsed wire spans referencing `raw`."]
    #[inline]
    pub fn from_parsed(raw: &[u8], method: Span, target: Span, version: u8, headers: &[Header], cfg: &SecureConfig) -> Result<Self, SecureError> {
        ensure!(version <= 1, SecureError::Parse(ParseError::Invalid));
        let (m, t) = (method.get(raw).ok_or(SecureError::Parse(ParseError::Invalid))?, target.get(raw).ok_or(SecureError::Parse(ParseError::Invalid))?);
        validate_method_slice(m, cfg)?;
        Self::validate_req_target(m, t, cfg)?;
        Ok(Self { method: SmallBytes::from_slice(m), target: SmallBytes::from_slice(t), version, headers: HeaderMap::from_prevalidated_headers(raw, headers)?, extensions: Extensions::new() })
    }
    impl_head_map_methods!("request");
    #[doc = "Returns the request method bytes."]
    #[inline(always)]
    pub fn method(&self) -> &[u8] {
        self.method.as_slice()
    }
    #[doc = "Returns the request target bytes."]
    #[inline(always)]
    pub fn target(&self) -> &[u8] {
        self.target.as_slice()
    }
    #[doc = "Atomically validates and updates the request method against `cfg` and the current target."]
    #[inline]
    pub fn set_method(&mut self, method: impl AsRef<[u8]>, cfg: &SecureConfig) -> Result<(), SecureError> {
        let m = method.as_ref();
        validate_method_slice(m, cfg)?;
        Self::validate_req_target(m, self.target.as_slice(), cfg)?;
        self.method.set(m);
        Ok(())
    }
    #[doc = "Atomically validates and updates the request target against `cfg` and the current method."]
    #[inline]
    pub fn set_target(&mut self, target: impl AsRef<[u8]>, cfg: &SecureConfig) -> Result<(), SecureError> {
        let t = target.as_ref();
        Self::validate_req_target(self.method.as_slice(), t, cfg)?;
        self.target.set(t);
        Ok(())
    }
    #[doc = "Atomically formats `builder`, validates the resulting target against `cfg`, and updates this request head's target."]
    #[inline]
    pub fn set_target_from_builder(&mut self, builder: &UriBuilder<'_>, cfg: &SecureConfig) -> Result<(), SecureError> {
        self.target = Self::build_target_from_uri(self.method.as_slice(), builder, cfg)?;
        Ok(())
    }
    #[doc = "Resolves an RFC 3986 §5.2 redirect `location` against the current request target, validates it against `cfg`, and updates this request head's target atomically."]
    pub fn resolve_redirect_target(&mut self, location: &[u8], cfg: &SecureConfig) -> Result<(), SecureError> {
        let cur = self.target.as_slice();
        let mut resolved = SmallBytes::<64>::new();
        if cur.first() == Some(&b'/') { crate::uri::resolve_origin_redirect_into(cur, location, &mut resolved) } else { crate::uri::resolve_reference_into(cur, location, &mut resolved) }
            .map_err(|_| SecureError::MalformedRequestTarget)?;
        Self::validate_req_target(self.method.as_slice(), resolved.as_slice(), cfg)?;
        self.target = resolved;
        Ok(())
    }
    /// Strips sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`, sensitive-flagged entries, and `Referer` on HTTPS/WSS downgrade)
    /// when redirecting cross-origin or downgrading scheme from `from_uri` to `to_uri`.
    #[inline]
    pub fn sanitize_redirect(&mut self, from_uri: &[u8], to_uri: &[u8]) -> Result<crate::redirect::RedirectRelation, crate::redirect::RedirectError> {
        crate::redirect::sanitize_redirect_headers(&mut self.headers, from_uri, to_uri)
    }
    #[doc = "Strips sensitive headers on redirect from `from_uri` to `to_uri` according to `config`."]
    #[inline]
    pub fn sanitize_redirect_with_config(&mut self, from_uri: &[u8], to_uri: &[u8], config: &crate::redirect::RedirectSanitizeConfig) -> Result<crate::redirect::RedirectRelation, crate::redirect::RedirectError> {
        crate::redirect::sanitize_redirect_headers_with_config(&mut self.headers, from_uri, to_uri, config)
    }
    #[doc = "Validates against `cfg` and encodes this HTTP/1.x request head into `out` atomically."]
    #[inline]
    pub fn encode_http1<S: ByteSink + ?Sized>(&self, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        encode_http1_request_head_map_version(self.method.as_slice(), self.target.as_slice(), self.version, &self.headers, cfg, out)
    }
    /// Streams this HTTP/1.x request head as RFC 9113 §8.3.1 / RFC 9114 §4.3.1 HTTP/2 & HTTP/3
    /// pseudo-headers and lowercase non-hop-by-hop regular headers `(name, value, sensitive)`
    /// into `emit` without per-header heap allocations.
    ///
    /// Emits `:method`, `:scheme` (omitted for standard `CONNECT`), `:authority` (using `authority`
    /// if provided, else the `Host` header if present), and `:path` (omitted for standard `CONNECT`),
    /// followed by all non-hop-by-hop headers (stripping `Host`, `Connection`, `Keep-Alive`,
    /// `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and normalizing `TE` to `trailers`).
    pub fn visit_h2_h3_headers<E>(&self, scheme: &[u8], authority: Option<&[u8]>, mut emit: impl FnMut(&[u8], &[u8], bool) -> Result<(), E>) -> Result<(), E> {
        let method = self.method.as_slice();
        let is_connect = method == b"CONNECT";
        emit(b":method", method, false)?;
        if !is_connect {
            emit(b":scheme", scheme, false)?;
        }
        let auth = authority.or_else(|| self.headers.get(KnownHeader::Host));
        if let Some(a) = auth
            && !a.is_empty()
        {
            emit(b":authority", a, false)?;
        }
        if !is_connect {
            emit(b":path", self.target.as_slice(), false)?;
        }
        visit_h2_h3_regular_headers(&self.headers, true, true, emit)
    }
}
#[inline]
fn scan_connection_nominations(headers: &HeaderMap) -> (u128, bool) {
    if (headers.known_mask()[0] & CONN_BIT) == 0 {
        return (0, false);
    }
    let (mut nominated_known, mut has_custom) = (0u128, false);
    for val in headers.get_all(KnownHeader::Connection) {
        let t = trim_ows(val);
        if eq_ascii_ci_fast(t, b"keep-alive") || eq_ascii_ci_fast(t, b"close") {
            continue;
        }
        for raw in val.split(|&b| b == b',') {
            let tok = trim_ows(raw);
            if tok.is_empty() {
                continue;
            }
            if let Some(kh) = classify_known_header(tok) {
                if !is_hop_by_hop_known(kh) && !is_protected_connection_target_known(kh) {
                    nominated_known |= 1u128 << kh.index();
                }
            } else if !eq_ascii_ci_fast(tok, b"close") && !eq_ascii_ci_fast(tok, b"keep-alive") && !eq_ascii_ci_fast(tok, b"proxy-connection") {
                has_custom = true;
            }
        }
    }
    (nominated_known, has_custom)
}
#[cold]
#[inline(never)]
fn is_custom_connection_nominated(headers: &HeaderMap, name: &[u8]) -> bool {
    for val in headers.get_all(KnownHeader::Connection) {
        for raw in val.split(|&b| b == b',') {
            let tok = trim_ows(raw);
            if !tok.is_empty() && eq_ascii_ci_fast(tok, name) {
                return true;
            }
        }
    }
    false
}
#[inline]
fn emit_lowercased<E>(name: &[u8], value: &[u8], sensitive: bool, emit: &mut impl FnMut(&[u8], &[u8], bool) -> Result<(), E>) -> Result<(), E> {
    if !name.iter().any(u8::is_ascii_uppercase) {
        return emit(name, value, sensitive);
    }
    if name.len() <= 128 {
        let mut buf = [0u8; 128];
        crate::_swar::copy_lower_ascii_swar(&mut buf[..name.len()], name);
        return emit(&buf[..name.len()], value, sensitive);
    }
    let lower = crate::to_ascii_lower_box(name);
    emit(&lower, value, sensitive)
}
fn visit_h2_h3_regular_headers<E>(headers: &HeaderMap, skip_host: bool, keep_te_trailers: bool, mut emit: impl FnMut(&[u8], &[u8], bool) -> Result<(), E>) -> Result<(), E> {
    let all_custom_lower = headers._all_custom_names_lowercase();
    let check_custom_hop = headers.may_have_custom_hop();
    if (headers.known_mask()[0] & crate::known_header::HOP_BY_HOP_KNOWN_MASK) == 0 && !check_custom_hop && all_custom_lower {
        for (name, value, known, sensitive) in headers._iter_outbound() {
            if skip_host && known == Some(KnownHeader::Host) {
                continue;
            }
            emit(name, value, sensitive)?;
        }
        return Ok(());
    }
    let (nominated_known, has_nominated_custom) = scan_connection_nominations(headers);
    let mut emitted_te = false;
    for (name, value, known, sensitive) in headers._iter_outbound() {
        if let Some(kh) = known {
            if skip_host && kh == KnownHeader::Host {
                continue;
            }
            if kh == KnownHeader::Te {
                if keep_te_trailers && !emitted_te && value.split(|&b| b == b',').any(|p| eq_ascii_ci_fast(trim_ows(p), b"trailers")) {
                    emitted_te = true;
                    emit(b"te", b"trailers", sensitive)?;
                }
                continue;
            }
            if is_hop_by_hop_known(kh) || (nominated_known != 0 && (nominated_known & (1u128 << kh.index())) != 0) {
                continue;
            }
            emit(name, value, sensitive)?;
        } else {
            if (check_custom_hop && (eq_ascii_ci_fast(name, b"keep-alive") || eq_ascii_ci_fast(name, b"proxy-connection"))) || (has_nominated_custom && is_custom_connection_nominated(headers, name)) {
                continue;
            }
            if all_custom_lower {
                emit(name, value, sensitive)?;
            } else {
                emit_lowercased(name, value, sensitive, &mut emit)?;
            }
        }
    }
    Ok(())
}
impl PartialEq for RequestHead {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version && self.method == other.method && self.target == other.target && self.headers == other.headers
    }
}
impl Eq for RequestHead {}
#[doc = "Owned HTTP/1.x response head builder backed by [`HeaderMap`] and lazily boxed [`Extensions`]."]
#[derive(Clone, Debug)]
pub struct ResponseHead {
    status: u16,
    version: u8,
    headers: HeaderMap,
    extensions: Extensions,
}
impl ResponseHead {
    #[doc = "Creates a new HTTP/1.1 response head after validating `status` is in `100..=599`."]
    #[inline]
    pub fn new(status: u16) -> Result<Self, SecureError> {
        ensure!((100..=599).contains(&status), SecureError::Parse(ParseError::Invalid));
        Ok(Self { status, version: 1, headers: HeaderMap::new(), extensions: Extensions::new() })
    }
    #[doc = "Constructs an owned [`ResponseHead`] from parsed status, version, and header spans referencing `raw`."]
    #[inline]
    pub fn from_parsed(raw: &[u8], version: u8, status: u16, headers: &[Header]) -> Result<Self, SecureError> {
        ensure!(version <= 1 && (100..=599).contains(&status), SecureError::Parse(ParseError::Invalid));
        Ok(Self { status, version, headers: HeaderMap::from_prevalidated_headers(raw, headers)?, extensions: Extensions::new() })
    }
    impl_head_map_methods!("response");
    #[doc = "Returns the numeric HTTP status code (`100..=599`)."]
    #[inline(always)]
    pub const fn status(&self) -> u16 {
        self.status
    }
    #[doc = "Atomically validates and updates the numeric HTTP status code (`100..=599`)."]
    #[inline]
    pub fn set_status(&mut self, status: u16) -> Result<(), SecureError> {
        ensure!((100..=599).contains(&status), SecureError::Parse(ParseError::Invalid));
        self.status = status;
        Ok(())
    }
    #[doc = "Returns the canonical RFC 9110 reason phrase for [`Self::status`]."]
    #[inline(always)]
    pub const fn reason(&self) -> &'static str {
        canonical_reason(self.status)
    }
    #[doc = "Applies a [`crate::browser_sec::HardenedResponseHeaders`] preset to this response head in place."]
    #[inline]
    pub fn apply_hardened_headers(&mut self, preset: &crate::browser_sec::HardenedResponseHeaders<'_>) -> Result<(), SecureError> {
        preset.apply_to_header_map(&mut self.headers)
    }
    #[doc = "Builder variant of [`Self::apply_hardened_headers`], applying a [`crate::browser_sec::HardenedResponseHeaders`] preset."]
    #[inline]
    pub fn hardened_headers(mut self, preset: &crate::browser_sec::HardenedResponseHeaders<'_>) -> Result<Self, SecureError> {
        self.apply_hardened_headers(preset)?;
        Ok(self)
    }
    #[doc = "Validates against `cfg` and encodes this HTTP/1.x response head into `out` atomically."]
    #[inline]
    pub fn encode_http1<S: ByteSink + ?Sized>(&self, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
        encode_http1_response_head_map_version(self.version, self.status, &self.headers, cfg, out)
    }
    /// Streams this HTTP/1.x response head as RFC 9113 §8.3.2 / RFC 9114 §4.3.2 `:status` and
    /// lowercase non-hop-by-hop regular headers `(name, value, sensitive)` into `emit` without
    /// per-header heap allocations.
    pub fn visit_h2_h3_headers<E>(&self, mut emit: impl FnMut(&[u8], &[u8], bool) -> Result<(), E>) -> Result<(), E> {
        let s = self.status;
        let status_buf = [b'0' + (s / 100) as u8, b'0' + ((s / 10) % 10) as u8, b'0' + (s % 10) as u8];
        emit(b":status", &status_buf, false)?;
        visit_h2_h3_regular_headers(&self.headers, false, false, emit)
    }
}
impl PartialEq for ResponseHead {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status && self.version == other.version && self.headers == other.headers
    }
}
impl Eq for ResponseHead {}
