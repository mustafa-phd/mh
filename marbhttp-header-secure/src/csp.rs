//! Zero-copy, `no_std`-compatible W3C Content Security Policy Level 3 parser and injection-safe [`ByteSink`] builder.
//!
//! Both [`ContentSecurityPolicy`] and [`ContentSecurityPolicyReportOnly`] use [`TypedHeaderName::Custom`]
//! so [`crate::KnownHeader::COUNT`] remains unchanged.
//!
//! ```
//! use marbhttp_header_secure::csp::{ContentSecurityPolicy, CspBuilder, CspDirective, CspKeyword};
//! use marbhttp_header_secure::SliceSink;
//!
//! let mut buf = [0u8; 128];
//! let mut sink = SliceSink::new(&mut buf);
//! let mut b = CspBuilder::new(&mut sink);
//! b.directive(CspDirective::DefaultSrc, &[CspKeyword::Self_.into()]).unwrap();
//! b.directive_nonce(CspDirective::ScriptSrc, &[CspKeyword::Self_.into()], b"r4nd0mN0nc3").unwrap();
//! let raw = sink.as_slice();
//! let parsed = ContentSecurityPolicy::parse(raw).unwrap();
//! assert_eq!(parsed.get(CspDirective::DefaultSrc).unwrap().value, b"'self'");
//! ```

use crate::{_swar, base64, doc_err_enum, ensure, eq_ascii_ci_fast, impl_from_sink_overflow, read_le_u64, sink::write_atomic, swar_bad_alnum8, swar_bad_vchar8, trim_ows, ByteSink, SinkOverflow, TypedHeaderName};
use core::fmt;
doc_err_enum! {
    /// Error returned when parsing or building a W3C CSP Level 3 header value.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CspError {
        Empty => "CSP header value or policy contained no directives.", "empty CSP policy";
        InvalidControlByte => "CSP value contained a forbidden control, CR, LF, NUL, or non-ASCII byte.", "forbidden control or non-ASCII byte in CSP";
        InvalidDirectiveName => "CSP directive name was empty or contained invalid bytes.", "invalid CSP directive name";
        InvalidSource => "CSP source expression, nonce, or hash was empty or contained forbidden bytes.", "invalid CSP source expression";
        Overflow => "Destination [`ByteSink`] overflowed.", "CSP sink overflow";
    }
}
impl_from_sink_overflow!(CspError => Overflow);
macro_rules! def_csp_directives {
    ($( $(#[$m:meta])* $var:ident => $wire:literal ),+ $(,)?) => {
        /// Standard W3C Content Security Policy Level 3 directives.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum CspDirective {
            $( $(#[$m])* $var, )+
        }
        impl CspDirective {
            /// Returns the canonical lowercase wire directive name bytes.
            #[inline(always)]
            pub const fn as_bytes(self) -> &'static [u8] {
                match self {
                    $( Self::$var => $wire, )+
                }
            }
        }
    };
}
def_csp_directives! {
    /// `base-uri`
    BaseUri => b"base-uri",
    /// `block-all-mixed-content`
    BlockAllMixedContent => b"block-all-mixed-content",
    /// `child-src`
    ChildSrc => b"child-src",
    /// `connect-src`
    ConnectSrc => b"connect-src",
    /// `default-src`
    DefaultSrc => b"default-src",
    /// `fenced-frame-src`
    FencedFrameSrc => b"fenced-frame-src",
    /// `font-src`
    FontSrc => b"font-src",
    /// `form-action`
    FormAction => b"form-action",
    /// `frame-ancestors`
    FrameAncestors => b"frame-ancestors",
    /// `frame-src`
    FrameSrc => b"frame-src",
    /// `img-src`
    ImgSrc => b"img-src",
    /// `manifest-src`
    ManifestSrc => b"manifest-src",
    /// `media-src`
    MediaSrc => b"media-src",
    /// `navigate-to`
    NavigateTo => b"navigate-to",
    /// `object-src`
    ObjectSrc => b"object-src",
    /// `prefetch-src`
    PrefetchSrc => b"prefetch-src",
    /// `report-to`
    ReportTo => b"report-to",
    /// `report-uri`
    ReportUri => b"report-uri",
    /// `require-trusted-types-for`
    RequireTrustedTypesFor => b"require-trusted-types-for",
    /// `sandbox`
    Sandbox => b"sandbox",
    /// `script-src`
    ScriptSrc => b"script-src",
    /// `script-src-attr`
    ScriptSrcAttr => b"script-src-attr",
    /// `script-src-elem`
    ScriptSrcElem => b"script-src-elem",
    /// `style-src`
    StyleSrc => b"style-src",
    /// `style-src-attr`
    StyleSrcAttr => b"style-src-attr",
    /// `style-src-elem`
    StyleSrcElem => b"style-src-elem",
    /// `trusted-types`
    TrustedTypes => b"trusted-types",
    /// `upgrade-insecure-requests`
    UpgradeInsecureRequests => b"upgrade-insecure-requests",
    /// `worker-src`
    WorkerSrc => b"worker-src",
}
impl CspDirective {
    /// Classifies a standard W3C CSP Level 3 directive name in O(1) time (ASCII case-insensitive).
    #[inline]
    pub fn from_bytes(name: &[u8]) -> Option<Self> {
        let first = name.first().map_or(0, |&b| b | 0x20);
        let candidate = match (name.len(), first) {
            (7, b'i') => Some(Self::ImgSrc),
            (7, b's') => Some(Self::Sandbox),
            (8, b'b') => Some(Self::BaseUri),
            (8, b'f') => Some(Self::FontSrc),
            (9, b'c') => Some(Self::ChildSrc),
            (9, b'f') => Some(Self::FrameSrc),
            (9, b'm') => Some(Self::MediaSrc),
            (9, b'r') => Some(Self::ReportTo),
            (9, b's') => Some(Self::StyleSrc),
            (10, b'o') => Some(Self::ObjectSrc),
            (10, b'r') => Some(Self::ReportUri),
            (10, b's') => Some(Self::ScriptSrc),
            (10, b'w') => Some(Self::WorkerSrc),
            (11, b'c') => Some(Self::ConnectSrc),
            (11, b'd') => Some(Self::DefaultSrc),
            (11, b'f') => Some(Self::FormAction),
            (11, b'n') => Some(Self::NavigateTo),
            (12, b'm') => Some(Self::ManifestSrc),
            (12, b'p') => Some(Self::PrefetchSrc),
            (13, _) => Some(Self::TrustedTypes),
            (14, _) => match name[10] | 0x20 {
                b'a' => Some(Self::StyleSrcAttr),
                b'e' => Some(Self::StyleSrcElem),
                _ => None,
            },
            (15, b'f') => Some(Self::FrameAncestors),
            (15, b's') => match name[11] | 0x20 {
                b'a' => Some(Self::ScriptSrcAttr),
                b'e' => Some(Self::ScriptSrcElem),
                _ => None,
            },
            (16, _) => Some(Self::FencedFrameSrc),
            (23, _) => Some(Self::BlockAllMixedContent),
            (25, b'r') => Some(Self::RequireTrustedTypesFor),
            (25, b'u') => Some(Self::UpgradeInsecureRequests),
            _ => None,
        };
        candidate.filter(|d| eq_ascii_ci_fast(name, d.as_bytes()))
    }
    /// Returns the canonical lowercase wire directive name as `&'static str`.
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(s) => s,
            Err(_) => "",
        }
    }
}
impl fmt::Display for CspDirective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// Standard quoted W3C CSP Level 3 source keywords.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CspKeyword {
    /// `'self'`
    Self_,
    /// `'none'`
    None,
    /// `'unsafe-inline'`
    UnsafeInline,
    /// `'unsafe-eval'`
    UnsafeEval,
    /// `'strict-dynamic'`
    StrictDynamic,
    /// `'unsafe-hashes'`
    UnsafeHashes,
    /// `'report-sample'`
    ReportSample,
    /// `'wasm-unsafe-eval'`
    WasmUnsafeEval,
    /// `'unsafe-allow-redirects'`
    UnsafeAllowRedirects,
}
impl CspKeyword {
    /// Returns the quoted wire representation of this keyword.
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Self_ => b"'self'",
            Self::None => b"'none'",
            Self::UnsafeInline => b"'unsafe-inline'",
            Self::UnsafeEval => b"'unsafe-eval'",
            Self::StrictDynamic => b"'strict-dynamic'",
            Self::UnsafeHashes => b"'unsafe-hashes'",
            Self::ReportSample => b"'report-sample'",
            Self::WasmUnsafeEval => b"'wasm-unsafe-eval'",
            Self::UnsafeAllowRedirects => b"'unsafe-allow-redirects'",
        }
    }
}
/// Cryptographic hash algorithm prefix for W3C CSP Level 3 hash-source expressions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CspHashAlgorithm {
    /// `'sha256-...'`
    Sha256,
    /// `'sha384-...'`
    Sha384,
    /// `'sha512-...'`
    Sha512,
}
impl CspHashAlgorithm {
    /// Returns the wire prefix before the base64 digest bytes.
    #[inline(always)]
    pub const fn prefix_bytes(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"'sha256-",
            Self::Sha384 => b"'sha384-",
            Self::Sha512 => b"'sha512-",
        }
    }
}
/// Typed source expression accepted by [`CspBuilder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CspSource<'a> {
    /// Standard CSP keyword (e.g. `'self'`, `'none'`, `'strict-dynamic'`).
    Keyword(CspKeyword),
    /// Base64/base64url nonce value emitted as `'nonce-<value>'`.
    Nonce(&'a [u8]),
    /// Base64/base64url cryptographic hash emitted as `'<alg>-<value>'`.
    Hash(CspHashAlgorithm, &'a [u8]),
    /// Validated host, scheme, or raw source token (e.g. `b"https:"`, `b"https://cdn.example.com"`).
    Raw(&'a [u8]),
}
impl From<CspKeyword> for CspSource<'_> {
    #[inline(always)]
    fn from(kw: CspKeyword) -> Self {
        Self::Keyword(kw)
    }
}
#[inline(always)]
const fn is_csp_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}
#[inline(always)]
const fn is_csp_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}
#[inline(always)]
const fn is_csp_allowed_wire_byte(b: u8) -> bool {
    (b >= 0x20 && b <= 0x7e) || b == b'\t'
}
#[inline(always)]
fn split_next_byte<'a>(rest: &mut &'a [u8], delim: u8) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let (seg, tail) = match _swar::find_byte_swar(rest, delim) {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (*rest, b"".as_slice()),
    };
    *rest = tail;
    Some(seg)
}
#[cold]
#[inline(never)]
fn b64_err_or_ctl(tail: &[u8]) -> CspError {
    for &b in tail {
        if !is_csp_allowed_wire_byte(b) {
            return CspError::InvalidControlByte;
        }
    }
    CspError::InvalidSource
}
#[inline(always)]
fn skip_alnum_swar(bytes: &[u8], mut i: usize) -> usize {
    while i + 8 <= bytes.len() {
        let m = swar_bad_alnum8(read_le_u64(bytes, i));
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    i
}
#[inline]
fn validate_directive_name(name: &[u8]) -> Result<(), CspError> {
    ensure!(!name.is_empty(), CspError::InvalidDirectiveName);
    let mut i = skip_alnum_swar(name, 0);
    while i < name.len() {
        let b = name[i];
        ensure!(is_csp_allowed_wire_byte(b), CspError::InvalidControlByte);
        ensure!(is_csp_name_byte(b), CspError::InvalidDirectiveName);
        i += 1;
    }
    Ok(())
}
#[inline]
fn validate_raw_source(src: &[u8]) -> Result<(), CspError> {
    ensure!(!src.is_empty(), CspError::InvalidSource);
    let mut i = 0usize;
    while i + 8 <= src.len() {
        let w = read_le_u64(src, i);
        let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b' ') | _swar::word_has_mask(w, b';') | _swar::word_has_mask(w, b',');
        if m != 0 {
            i += (m.trailing_zeros() >> 3) as usize;
            break;
        }
        i += 8;
    }
    while i < src.len() {
        let b = src[i];
        if !is_csp_allowed_wire_byte(b) {
            return Err(CspError::InvalidControlByte);
        }
        ensure!(b > 0x20 && b != b';' && b != b',', CspError::InvalidSource);
        i += 1;
    }
    Ok(())
}
#[inline]
fn validate_b64_token(val: &[u8]) -> Result<(), CspError> {
    if base64::is_valid_csp_token(val) {
        return Ok(());
    }
    Err(b64_err_or_ctl(val))
}
/// Validates a W3C CSP Level 3 serialized policy list in a single SIMD/SWAR-accelerated pass.
fn validate_csp_wire(input: &[u8]) -> Result<(), CspError> {
    ensure!(!input.is_empty(), CspError::Empty);
    let mut i = 0usize;
    let len = input.len();
    loop {
        let mut policy_directives = 0usize;
        loop {
            while i < len && is_csp_ws(input[i]) {
                i += 1;
            }
            if i >= len || input[i] == b',' {
                break;
            }
            if input[i] == b';' {
                i += 1;
                continue;
            }
            let name_start = i;
            i = skip_alnum_swar(input, i);
            while i < len {
                let b = input[i];
                if b == b';' || b == b',' || is_csp_ws(b) {
                    break;
                }
                ensure!(is_csp_allowed_wire_byte(b), CspError::InvalidControlByte);
                ensure!(is_csp_name_byte(b), CspError::InvalidDirectiveName);
                i += 1;
            }
            ensure!(i > name_start, CspError::InvalidDirectiveName);
            policy_directives += 1;
            while i + 8 <= len {
                let w = read_le_u64(input, i);
                let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b';') | _swar::word_has_mask(w, b',');
                if m != 0 {
                    i += (m.trailing_zeros() >> 3) as usize;
                    break;
                }
                i += 8;
            }
            while i < len {
                let b = input[i];
                if b == b';' || b == b',' {
                    break;
                }
                if b.wrapping_sub(0x20) > 0x5e && b != b'\t' {
                    return Err(CspError::InvalidControlByte);
                }
                i += 1;
            }
            if i < len && input[i] == b';' {
                i += 1;
            }
        }
        ensure!(policy_directives > 0, CspError::Empty);
        if i >= len {
            return Ok(());
        }
        // Advance past ',' to the next serialized policy.
        i += 1;
    }
}
/// Single parsed CSP directive (`name` and trimmed `value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CspDirectiveEntry<'a> {
    /// Raw directive name bytes from the wire header.
    pub name: &'a [u8],
    /// Classified standard [`CspDirective`], or `None` for extension/unknown directives.
    pub kind: Option<CspDirective>,
    /// Trimmed raw directive value bytes (empty for valueless directives such as `upgrade-insecure-requests`).
    pub value: &'a [u8],
}
impl<'a> CspDirectiveEntry<'a> {
    /// Returns a zero-copy fused iterator over ASCII-whitespace-delimited source tokens in `self.value`.
    #[inline]
    pub const fn sources(&self) -> CspSourceIter<'a> {
        CspSourceIter { rest: self.value }
    }
}
/// Zero-copy fused iterator over whitespace-delimited source expressions in a CSP directive value.
#[derive(Clone, Debug)]
pub struct CspSourceIter<'a> {
    rest: &'a [u8],
}
#[inline]
fn find_csp_ws(s: &[u8]) -> usize {
    let mut i = 0usize;
    while i + 8 <= s.len() {
        let w = read_le_u64(s, i);
        let m = _swar::word_has_mask(w, b' ') | _swar::word_has_mask(w, b'\t');
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < s.len() && !is_csp_ws(s[i]) {
        i += 1;
    }
    i
}
impl<'a> Iterator for CspSourceIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut s = self.rest;
        while let Some((&b, r)) = s.split_first() {
            if !is_csp_ws(b) {
                break;
            }
            s = r;
        }
        if s.is_empty() {
            self.rest = b"";
            return None;
        }
        let end = find_csp_ws(s);
        self.rest = &s[end..];
        Some(&s[..end])
    }
}
impl core::iter::FusedIterator for CspSourceIter<'_> {}
/// Zero-copy fused iterator over directives within a single serialized CSP policy.
#[derive(Clone, Debug)]
pub struct CspDirectiveIter<'a> {
    rest: &'a [u8],
}
#[inline(always)]
fn split_directive_seg(seg: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = trim_ows(seg);
    if trimmed.is_empty() {
        return None;
    }
    let name_end = find_csp_ws(trimmed);
    Some((&trimmed[..name_end], trim_ows(&trimmed[name_end..])))
}
impl<'a> Iterator for CspDirectiveIter<'a> {
    type Item = CspDirectiveEntry<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(seg) = split_next_byte(&mut self.rest, b';') {
            if let Some((name, value)) = split_directive_seg(seg) {
                return Some(CspDirectiveEntry { name, kind: CspDirective::from_bytes(name), value });
            }
        }
        None
    }
}
impl core::iter::FusedIterator for CspDirectiveIter<'_> {}
/// Single validated W3C CSP Level 3 serialized policy within a header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CspPolicy<'a> {
    raw: &'a [u8],
}
impl<'a> CspPolicy<'a> {
    /// Returns the validated raw wire bytes of this policy.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }
    /// Returns a zero-copy fused iterator over directives in this policy.
    #[inline(always)]
    pub const fn directives(&self) -> CspDirectiveIter<'a> {
        CspDirectiveIter { rest: self.raw }
    }
    #[inline]
    fn find_directive(&self, target: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
        let bytes = self.raw;
        let len = bytes.len();
        let target_len = target.len();
        if target_len == 0 {
            return None;
        }
        let t0 = target[0] | 0x20;
        let mut i = 0usize;
        while i < len {
            while i < len && is_csp_ws(bytes[i]) {
                i += 1;
            }
            if i >= len {
                break;
            }
            if bytes[i] == b';' {
                i += 1;
                continue;
            }
            let after_name = i + target_len;
            if after_name <= len && (bytes[i] | 0x20) == t0 && (after_name == len || is_csp_ws(bytes[after_name]) || bytes[after_name] == b';') && eq_ascii_ci_fast(&bytes[i..after_name], target) {
                let seg_end = _swar::find_byte_from_swar(bytes, after_name, b';').unwrap_or(len);
                return Some((&bytes[i..after_name], trim_ows(&bytes[after_name..seg_end])));
            }
            let Some(semi) = _swar::find_byte_from_swar(bytes, i + 1, b';') else {
                break;
            };
            i = semi + 1;
        }
        None
    }
    /// Looks up a standard directive using W3C CSP Level 3 first-directive-wins semantics.
    #[inline]
    pub fn get(&self, directive: CspDirective) -> Option<CspDirectiveEntry<'a>> {
        let (name, value) = self.find_directive(directive.as_bytes())?;
        Some(CspDirectiveEntry { name, kind: Some(directive), value })
    }
    /// Looks up a directive by ASCII case-insensitive name using W3C CSP Level 3 first-directive-wins semantics.
    #[inline]
    pub fn get_name(&self, target: &[u8]) -> Option<CspDirectiveEntry<'a>> {
        let (name, value) = self.find_directive(target)?;
        Some(CspDirectiveEntry { name, kind: CspDirective::from_bytes(name), value })
    }
}
/// Zero-copy fused iterator over comma-separated serialized policies in a CSP header value.
#[derive(Clone, Debug)]
pub struct CspPolicyIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for CspPolicyIter<'a> {
    type Item = CspPolicy<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        split_next_byte(&mut self.rest, b',').map(|seg| CspPolicy { raw: trim_ows(seg) })
    }
}
impl core::iter::FusedIterator for CspPolicyIter<'_> {}
macro_rules! def_csp_header {
    ($(#[$m:meta])* pub struct $ty:ident ($hdr_name:literal);) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty<'a> {
            raw: &'a [u8],
        }
        impl<'a> $ty<'a> {
            /// Parses and validates a W3C CSP Level 3 header value (single or comma-separated multi-policy list).
            #[inline]
            pub fn parse(input: &'a [u8]) -> Result<Self, CspError> {
                validate_csp_wire(input)?;
                Ok(Self { raw: trim_ows(input) })
            }
            /// Returns the validated raw wire bytes of this CSP header value.
            #[inline(always)]
            pub const fn as_bytes(&self) -> &'a [u8] {
                self.raw
            }
            /// Returns a zero-copy fused iterator over comma-separated serialized policies.
            #[inline(always)]
            pub const fn policies(&self) -> CspPolicyIter<'a> {
                CspPolicyIter { rest: self.raw }
            }
            /// Returns the first serialized policy in this header value.
            #[inline]
            pub fn first_policy(&self) -> CspPolicy<'a> {
                let end = _swar::find_byte_swar(self.raw, b',').unwrap_or(self.raw.len());
                CspPolicy { raw: trim_ows(&self.raw[..end]) }
            }
            /// Returns a zero-copy fused iterator over directives in the first serialized policy.
            #[inline]
            pub fn directives(&self) -> CspDirectiveIter<'a> {
                self.first_policy().directives()
            }
            /// Looks up a standard directive in the first policy (W3C CSP Level 3 first-directive-wins).
            #[inline]
            pub fn get(&self, directive: CspDirective) -> Option<CspDirectiveEntry<'a>> {
                self.first_policy().get(directive)
            }
            /// Looks up a directive by ASCII case-insensitive name in the first policy (first-directive-wins).
            #[inline]
            pub fn get_name(&self, name: &[u8]) -> Option<CspDirectiveEntry<'a>> {
                self.first_policy().get_name(name)
            }
            /// Transactionally encodes the validated CSP wire bytes into `out`.
            #[inline]
            pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
                crate::sink::write_atomic_slice(out, self.raw)
            }
        }
        crate::typed::impl_typed_headers! {
            $ty<'a> => (TypedHeaderName::Custom($hdr_name), CspError, SinkOverflow, Self::parse, Self::encode);
        }
    };
}
def_csp_header! {
    /// Zero-copy validated W3C `Content-Security-Policy` header value.
    pub struct ContentSecurityPolicy (b"content-security-policy");
}
def_csp_header! {
    /// Zero-copy validated W3C `Content-Security-Policy-Report-Only` header value.
    pub struct ContentSecurityPolicyReportOnly (b"content-security-policy-report-only");
}
#[inline]
fn validate_csp_source(src: CspSource<'_>) -> Result<usize, CspError> {
    match src {
        CspSource::Keyword(kw) => Ok(kw.as_bytes().len()),
        CspSource::Raw(raw) => {
            validate_raw_source(raw)?;
            Ok(raw.len())
        }
        CspSource::Nonce(val) => {
            validate_b64_token(val)?;
            Ok(7 + val.len() + 1)
        }
        CspSource::Hash(alg, val) => {
            validate_b64_token(val)?;
            Ok(alg.prefix_bytes().len() + val.len() + 1)
        }
    }
}
#[inline]
fn write_csp_source_validated(src: CspSource<'_>, out: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
    let (prefix, val) = match src {
        CspSource::Keyword(kw) => return out.try_extend_from_slice(kw.as_bytes()),
        CspSource::Raw(raw) => return out.try_extend_from_slice(raw),
        CspSource::Nonce(val) => (b"'nonce-".as_slice(), val),
        CspSource::Hash(alg, val) => (alg.prefix_bytes(), val),
    };
    out.try_extend_from_slice(prefix)?;
    out.try_extend_from_slice(val)?;
    out.try_push(b'\'')
}
#[inline]
fn write_directive_parts(s: &mut dyn ByteSink, need_semi: bool, name: &[u8], sources: &[CspSource<'_>], extra: Option<CspSource<'_>>) -> Result<(), SinkOverflow> {
    if need_semi {
        s.try_extend_from_slice(b"; ")?;
    }
    s.try_extend_from_slice(name)?;
    for src in sources.iter().copied().chain(extra) {
        s.try_push(b' ')?;
        write_csp_source_validated(src, s)?;
    }
    Ok(())
}
#[inline(never)]
fn write_directive_dyn(out: &mut dyn ByteSink, need_semi: bool, name: &[u8], sources: &[CspSource<'_>], extra: Option<CspSource<'_>>) -> Result<(), CspError> {
    let mut total_len = if need_semi { 2 } else { 0 } + name.len();
    for src in sources.iter().copied().chain(extra) {
        total_len += 1 + validate_csp_source(src)?;
    }
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total_len)
    {
        let _ = write_directive_parts(&mut crate::SliceSink::new(dst), need_semi, name, sources, extra);
        return Ok(());
    }
    if out.is_unbounded() {
        out.reserve(total_len);
    }
    write_atomic(out, |s| write_directive_parts(s, need_semi, name, sources, extra))?;
    Ok(())
}
/// Injection-safe streaming W3C CSP Level 3 header builder writing atomically into any [`ByteSink`].
pub struct CspBuilder<'s, S: ByteSink + ?Sized> {
    out: &'s mut S,
    start_len: usize,
    has_directive_in_policy: bool,
    has_policy: bool,
}
impl<S: ByteSink + ?Sized> fmt::Debug for CspBuilder<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CspBuilder").field("bytes_written", &self.bytes_written()).field("has_policy", &self.has_policy).finish()
    }
}
impl<'s, S: ByteSink + ?Sized> CspBuilder<'s, S> {
    /// Creates a new [`CspBuilder`] targeting `out`.
    #[inline]
    pub fn new(out: &'s mut S) -> Self {
        let start_len = out.len();
        Self { out, start_len, has_directive_in_policy: false, has_policy: false }
    }
    /// Returns the number of bytes written by this builder so far.
    #[inline]
    pub fn bytes_written(&self) -> usize {
        self.out.len().saturating_sub(self.start_len)
    }
    #[inline(always)]
    fn write_directive(&mut self, name: &[u8], sources: &[CspSource<'_>], extra: Option<CspSource<'_>>) -> Result<&mut Self, CspError> {
        write_directive_dyn(&mut crate::sink::DynSinkRef(self.out), self.has_directive_in_policy, name, sources, extra)?;
        self.has_directive_in_policy = true;
        self.has_policy = true;
        Ok(self)
    }
    /// Appends a standard directive with one or more validated [`CspSource`] expressions.
    #[inline]
    pub fn directive(&mut self, directive: CspDirective, sources: &[CspSource<'_>]) -> Result<&mut Self, CspError> {
        self.write_directive(directive.as_bytes(), sources, None)
    }
    /// Appends a directive with a validated custom name and zero or more validated [`CspSource`] expressions.
    #[inline]
    pub fn directive_name(&mut self, name: &[u8], sources: &[CspSource<'_>]) -> Result<&mut Self, CspError> {
        validate_directive_name(name)?;
        self.write_directive(name, sources, None)
    }
    /// Appends a valueless standard directive (e.g. [`CspDirective::UpgradeInsecureRequests`]).
    #[inline]
    pub fn flag(&mut self, directive: CspDirective) -> Result<&mut Self, CspError> {
        self.write_directive(directive.as_bytes(), &[], None)
    }
    /// Appends a standard directive with `sources` followed by a validated `'nonce-<nonce>'` source.
    #[inline]
    pub fn directive_nonce(&mut self, directive: CspDirective, sources: &[CspSource<'_>], nonce: &[u8]) -> Result<&mut Self, CspError> {
        self.write_directive(directive.as_bytes(), sources, Some(CspSource::Nonce(nonce)))
    }
    /// Appends a standard directive with `sources` followed by a validated hash source (`'sha256-...'`, `'sha384-...'`, or `'sha512-...'`).
    #[inline]
    pub fn directive_hash(&mut self, directive: CspDirective, sources: &[CspSource<'_>], alg: CspHashAlgorithm, digest_b64: &[u8]) -> Result<&mut Self, CspError> {
        self.write_directive(directive.as_bytes(), sources, Some(CspSource::Hash(alg, digest_b64)))
    }
    /// Starts a new comma-separated policy in a multi-policy CSP header.
    #[inline]
    pub fn next_policy(&mut self) -> Result<&mut Self, CspError> {
        ensure!(self.has_directive_in_policy, CspError::Empty);
        self.out.try_extend_from_slice(b", ")?;
        self.has_directive_in_policy = false;
        Ok(self)
    }
    /// Finalizes the built CSP header, returning the total number of bytes written (or [`CspError::Empty`] if no directive was written).
    #[inline]
    pub fn finish(self) -> Result<usize, CspError> {
        if !self.has_policy || !self.has_directive_in_policy {
            self.out.truncate(self.start_len);
            return Err(CspError::Empty);
        }
        Ok(self.out.len() - self.start_len)
    }
}
/// Canonical `helmet`-compatible strict default CSP policy wire value.
pub const DEFAULT_STRICT_POLICY: &[u8] = concat!(
    "default-src 'self'; base-uri 'self'; font-src 'self' https: data:; form-action 'self'; ",
    "frame-ancestors 'self'; img-src 'self' data:; object-src 'none'; script-src 'self'; ",
    "script-src-attr 'none'; style-src 'self' https:; upgrade-insecure-requests"
)
.as_bytes();
/// Transactionally writes the `helmet`-compatible strict default CSP baseline policy into `out`.
#[inline]
pub fn encode_default_policy<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, CspError> {
    crate::sink::write_atomic_slice(out, DEFAULT_STRICT_POLICY)
}
