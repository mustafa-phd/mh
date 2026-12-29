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

use core::fmt;

use crate::{
    auth::{b64_pad_len, b64_trailing_bits_ok},
    doc_err_enum, ensure, eq_ascii_ci_fast,
    sink::write_atomic,
    ByteSink, SinkOverflow, TypedHeader, TypedHeaderName,
};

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

impl From<SinkOverflow> for CspError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}

/// Standard W3C Content Security Policy Level 3 directives.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CspDirective {
    /// `base-uri`
    BaseUri,
    /// `block-all-mixed-content`
    BlockAllMixedContent,
    /// `child-src`
    ChildSrc,
    /// `connect-src`
    ConnectSrc,
    /// `default-src`
    DefaultSrc,
    /// `fenced-frame-src`
    FencedFrameSrc,
    /// `font-src`
    FontSrc,
    /// `form-action`
    FormAction,
    /// `frame-ancestors`
    FrameAncestors,
    /// `frame-src`
    FrameSrc,
    /// `img-src`
    ImgSrc,
    /// `manifest-src`
    ManifestSrc,
    /// `media-src`
    MediaSrc,
    /// `navigate-to`
    NavigateTo,
    /// `object-src`
    ObjectSrc,
    /// `prefetch-src`
    PrefetchSrc,
    /// `report-to`
    ReportTo,
    /// `report-uri`
    ReportUri,
    /// `require-trusted-types-for`
    RequireTrustedTypesFor,
    /// `sandbox`
    Sandbox,
    /// `script-src`
    ScriptSrc,
    /// `script-src-attr`
    ScriptSrcAttr,
    /// `script-src-elem`
    ScriptSrcElem,
    /// `style-src`
    StyleSrc,
    /// `style-src-attr`
    StyleSrcAttr,
    /// `style-src-elem`
    StyleSrcElem,
    /// `trusted-types`
    TrustedTypes,
    /// `upgrade-insecure-requests`
    UpgradeInsecureRequests,
    /// `worker-src`
    WorkerSrc,
}

impl CspDirective {
    /// Classifies a standard W3C CSP Level 3 directive name in O(1) time (ASCII case-insensitive).
    #[inline]
    pub fn from_bytes(name: &[u8]) -> Option<Self> {
        let candidate = match name.len() {
            7 => match name[0] | 0x20 {
                b'i' => Some((Self::ImgSrc, b"img-src".as_slice())),
                b's' => Some((Self::Sandbox, b"sandbox".as_slice())),
                _ => None,
            },
            8 => match name[0] | 0x20 {
                b'b' => Some((Self::BaseUri, b"base-uri".as_slice())),
                b'f' => Some((Self::FontSrc, b"font-src".as_slice())),
                _ => None,
            },
            9 => match name[0] | 0x20 {
                b'c' => Some((Self::ChildSrc, b"child-src".as_slice())),
                b'f' => Some((Self::FrameSrc, b"frame-src".as_slice())),
                b'm' => Some((Self::MediaSrc, b"media-src".as_slice())),
                b'r' => Some((Self::ReportTo, b"report-to".as_slice())),
                b's' => Some((Self::StyleSrc, b"style-src".as_slice())),
                _ => None,
            },
            10 => match name[0] | 0x20 {
                b'o' => Some((Self::ObjectSrc, b"object-src".as_slice())),
                b'r' => Some((Self::ReportUri, b"report-uri".as_slice())),
                b's' => Some((Self::ScriptSrc, b"script-src".as_slice())),
                b'w' => Some((Self::WorkerSrc, b"worker-src".as_slice())),
                _ => None,
            },
            11 => match name[0] | 0x20 {
                b'c' => Some((Self::ConnectSrc, b"connect-src".as_slice())),
                b'd' => Some((Self::DefaultSrc, b"default-src".as_slice())),
                b'f' => Some((Self::FormAction, b"form-action".as_slice())),
                b'n' => Some((Self::NavigateTo, b"navigate-to".as_slice())),
                _ => None,
            },
            12 => match name[0] | 0x20 {
                b'm' => Some((Self::ManifestSrc, b"manifest-src".as_slice())),
                b'p' => Some((Self::PrefetchSrc, b"prefetch-src".as_slice())),
                _ => None,
            },
            13 => Some((Self::TrustedTypes, b"trusted-types".as_slice())),
            14 => match name[10] | 0x20 {
                b'a' => Some((Self::StyleSrcAttr, b"style-src-attr".as_slice())),
                b'e' => Some((Self::StyleSrcElem, b"style-src-elem".as_slice())),
                _ => None,
            },
            15 => match name[0] | 0x20 {
                b'f' => Some((Self::FrameAncestors, b"frame-ancestors".as_slice())),
                b's' => match name[11] | 0x20 {
                    b'a' => Some((Self::ScriptSrcAttr, b"script-src-attr".as_slice())),
                    b'e' => Some((Self::ScriptSrcElem, b"script-src-elem".as_slice())),
                    _ => None,
                },
                _ => None,
            },
            16 => Some((Self::FencedFrameSrc, b"fenced-frame-src".as_slice())),
            23 => Some((Self::BlockAllMixedContent, b"block-all-mixed-content".as_slice())),
            25 => match name[0] | 0x20 {
                b'r' => Some((Self::RequireTrustedTypesFor, b"require-trusted-types-for".as_slice())),
                b'u' => Some((Self::UpgradeInsecureRequests, b"upgrade-insecure-requests".as_slice())),
                _ => None,
            },
            _ => None,
        };
        match candidate {
            Some((dir, wire)) if eq_ascii_ci_fast(name, wire) => Some(dir),
            _ => None,
        }
    }

    /// Returns the canonical lowercase wire directive name bytes.
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::BaseUri => b"base-uri",
            Self::BlockAllMixedContent => b"block-all-mixed-content",
            Self::ChildSrc => b"child-src",
            Self::ConnectSrc => b"connect-src",
            Self::DefaultSrc => b"default-src",
            Self::FencedFrameSrc => b"fenced-frame-src",
            Self::FontSrc => b"font-src",
            Self::FormAction => b"form-action",
            Self::FrameAncestors => b"frame-ancestors",
            Self::FrameSrc => b"frame-src",
            Self::ImgSrc => b"img-src",
            Self::ManifestSrc => b"manifest-src",
            Self::MediaSrc => b"media-src",
            Self::NavigateTo => b"navigate-to",
            Self::ObjectSrc => b"object-src",
            Self::PrefetchSrc => b"prefetch-src",
            Self::ReportTo => b"report-to",
            Self::ReportUri => b"report-uri",
            Self::RequireTrustedTypesFor => b"require-trusted-types-for",
            Self::Sandbox => b"sandbox",
            Self::ScriptSrc => b"script-src",
            Self::ScriptSrcAttr => b"script-src-attr",
            Self::ScriptSrcElem => b"script-src-elem",
            Self::StyleSrc => b"style-src",
            Self::StyleSrcAttr => b"style-src-attr",
            Self::StyleSrcElem => b"style-src-elem",
            Self::TrustedTypes => b"trusted-types",
            Self::UpgradeInsecureRequests => b"upgrade-insecure-requests",
            Self::WorkerSrc => b"worker-src",
        }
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
fn trim_csp_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if is_csp_ws(b) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if is_csp_ws(b) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn validate_directive_name(name: &[u8]) -> Result<(), CspError> {
    ensure!(!name.is_empty(), CspError::InvalidDirectiveName);
    for &b in name {
        if !is_csp_allowed_wire_byte(b) {
            return Err(CspError::InvalidControlByte);
        }
        ensure!(is_csp_name_byte(b), CspError::InvalidDirectiveName);
    }
    Ok(())
}

#[inline]
fn validate_raw_source(src: &[u8]) -> Result<(), CspError> {
    ensure!(!src.is_empty(), CspError::InvalidSource);
    for &b in src {
        if !is_csp_allowed_wire_byte(b) {
            return Err(CspError::InvalidControlByte);
        }
        ensure!(b > 0x20 && b != b';' && b != b',', CspError::InvalidSource);
    }
    Ok(())
}

#[inline]
fn is_csp_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

#[inline]
fn validate_b64_token(val: &[u8]) -> Result<(), CspError> {
    ensure!(!val.is_empty(), CspError::InvalidSource);
    for &b in val {
        if !is_csp_allowed_wire_byte(b) {
            return Err(CspError::InvalidControlByte);
        }
    }
    let pad = val.iter().rev().take_while(|&&b| b == b'=').count();
    ensure!(pad <= 2, CspError::InvalidSource);
    let body = &val[..val.len() - pad];
    ensure!(!body.is_empty() && body.iter().all(|&b| is_csp_b64_char(b)), CspError::InvalidSource);
    if pad > 0 {
        ensure!(val.len().is_multiple_of(4), CspError::InvalidSource);
        if !body.iter().any(|&b| b == b'-' || b == b'_') {
            ensure!(b64_pad_len(val) == Some(pad) && b64_trailing_bits_ok(val, pad), CspError::InvalidSource);
        }
    }
    Ok(())
}

/// Validates a W3C CSP Level 3 serialized policy list in a single pass.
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
            while i < len {
                let b = input[i];
                if b == b';' || b == b',' || is_csp_ws(b) {
                    break;
                }
                if !is_csp_allowed_wire_byte(b) {
                    return Err(CspError::InvalidControlByte);
                }
                ensure!(is_csp_name_byte(b), CspError::InvalidDirectiveName);
                i += 1;
            }
            ensure!(i > name_start, CspError::InvalidDirectiveName);
            policy_directives += 1;
            while i < len {
                let b = input[i];
                if b == b';' || b == b',' {
                    break;
                }
                if !is_csp_allowed_wire_byte(b) {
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

impl<'a> Iterator for CspSourceIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let s = trim_csp_ws(self.rest);
        if s.is_empty() {
            self.rest = b"";
            return None;
        }
        let end = s.iter().position(|&b| is_csp_ws(b)).unwrap_or(s.len());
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

impl<'a> Iterator for CspDirectiveIter<'a> {
    type Item = CspDirectiveEntry<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (seg, tail) = match self.rest.iter().position(|&b| b == b';') {
                Some(idx) => (&self.rest[..idx], &self.rest[idx + 1..]),
                None => (self.rest, b"".as_slice()),
            };
            self.rest = tail;
            let trimmed = trim_csp_ws(seg);
            if trimmed.is_empty() {
                continue;
            }
            let name_end = trimmed.iter().position(|&b| is_csp_ws(b)).unwrap_or(trimmed.len());
            let name = &trimmed[..name_end];
            let value = trim_csp_ws(&trimmed[name_end..]);
            return Some(CspDirectiveEntry { name, kind: CspDirective::from_bytes(name), value });
        }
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

    /// Looks up a standard directive using W3C CSP Level 3 first-directive-wins semantics.
    #[inline]
    pub fn get(&self, directive: CspDirective) -> Option<CspDirectiveEntry<'a>> {
        self.directives().find(|d| d.kind == Some(directive))
    }

    /// Looks up a directive by ASCII case-insensitive name using W3C CSP Level 3 first-directive-wins semantics.
    #[inline]
    pub fn get_name(&self, name: &[u8]) -> Option<CspDirectiveEntry<'a>> {
        self.directives().find(|d| eq_ascii_ci_fast(d.name, name))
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
        if self.rest.is_empty() {
            return None;
        }
        let (seg, tail) = match self.rest.iter().position(|&b| b == b',') {
            Some(idx) => (&self.rest[..idx], &self.rest[idx + 1..]),
            None => (self.rest, b"".as_slice()),
        };
        self.rest = tail;
        Some(CspPolicy { raw: trim_csp_ws(seg) })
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
                Ok(Self { raw: trim_csp_ws(input) })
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
                let end = self.raw.iter().position(|&b| b == b',').unwrap_or(self.raw.len());
                CspPolicy { raw: trim_csp_ws(&self.raw[..end]) }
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
                write_atomic(out, |s| s.try_extend_from_slice(self.raw))
            }
        }

        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = CspError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);

            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }

            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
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
fn write_csp_source<S: ByteSink + ?Sized>(src: CspSource<'_>, out: &mut S) -> Result<(), CspError> {
    match src {
        CspSource::Keyword(kw) => Ok(out.try_extend_from_slice(kw.as_bytes())?),
        CspSource::Nonce(val) => {
            validate_b64_token(val)?;
            out.try_extend_from_slice(b"'nonce-")?;
            out.try_extend_from_slice(val)?;
            Ok(out.try_push(b'\'')?)
        }
        CspSource::Hash(alg, val) => {
            validate_b64_token(val)?;
            out.try_extend_from_slice(alg.prefix_bytes())?;
            out.try_extend_from_slice(val)?;
            Ok(out.try_push(b'\'')?)
        }
        CspSource::Raw(raw) => {
            validate_raw_source(raw)?;
            Ok(out.try_extend_from_slice(raw)?)
        }
    }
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

    /// Appends a standard directive with one or more validated [`CspSource`] expressions.
    #[inline]
    pub fn directive(&mut self, directive: CspDirective, sources: &[CspSource<'_>]) -> Result<&mut Self, CspError> {
        self.directive_name(directive.as_bytes(), sources)
    }

    /// Appends a directive with a validated custom name and zero or more validated [`CspSource`] expressions.
    pub fn directive_name(&mut self, name: &[u8], sources: &[CspSource<'_>]) -> Result<&mut Self, CspError> {
        validate_directive_name(name)?;
        let need_semi = self.has_directive_in_policy;
        write_atomic(self.out, |s| -> Result<(), CspError> {
            if need_semi {
                s.try_extend_from_slice(b"; ")?;
            }
            s.try_extend_from_slice(name)?;
            for &src in sources {
                s.try_push(b' ')?;
                write_csp_source(src, s)?;
            }
            Ok(())
        })?;
        self.has_directive_in_policy = true;
        self.has_policy = true;
        Ok(self)
    }

    /// Appends a valueless standard directive (e.g. [`CspDirective::UpgradeInsecureRequests`]).
    #[inline]
    pub fn flag(&mut self, directive: CspDirective) -> Result<&mut Self, CspError> {
        self.directive_name(directive.as_bytes(), &[])
    }

    /// Appends a standard directive with `sources` followed by a validated `'nonce-<nonce>'` source.
    pub fn directive_nonce(&mut self, directive: CspDirective, sources: &[CspSource<'_>], nonce: &[u8]) -> Result<&mut Self, CspError> {
        validate_b64_token(nonce)?;
        let need_semi = self.has_directive_in_policy;
        write_atomic(self.out, |s| {
            if need_semi {
                s.try_extend_from_slice(b"; ")?;
            }
            s.try_extend_from_slice(directive.as_bytes())?;
            for &src in sources {
                s.try_push(b' ')?;
                write_csp_source(src, s)?;
            }
            s.try_push(b' ')?;
            write_csp_source(CspSource::Nonce(nonce), s)
        })?;
        self.has_directive_in_policy = true;
        self.has_policy = true;
        Ok(self)
    }

    /// Appends a standard directive with `sources` followed by a validated hash source (`'sha256-...'`, `'sha384-...'`, or `'sha512-...'`).
    pub fn directive_hash(&mut self, directive: CspDirective, sources: &[CspSource<'_>], alg: CspHashAlgorithm, digest_b64: &[u8]) -> Result<&mut Self, CspError> {
        validate_b64_token(digest_b64)?;
        let need_semi = self.has_directive_in_policy;
        write_atomic(self.out, |s| {
            if need_semi {
                s.try_extend_from_slice(b"; ")?;
            }
            s.try_extend_from_slice(directive.as_bytes())?;
            for &src in sources {
                s.try_push(b' ')?;
                write_csp_source(src, s)?;
            }
            s.try_push(b' ')?;
            write_csp_source(CspSource::Hash(alg, digest_b64), s)
        })?;
        self.has_directive_in_policy = true;
        self.has_policy = true;
        Ok(self)
    }

    /// Starts a new comma-separated policy in a multi-policy CSP header.
    pub fn next_policy(&mut self) -> Result<&mut Self, CspError> {
        ensure!(self.has_directive_in_policy, CspError::Empty);
        write_atomic(self.out, |s| -> Result<(), CspError> { Ok(s.try_extend_from_slice(b", ")?) })?;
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
pub const DEFAULT_STRICT_POLICY: &[u8] =
    b"default-src 'self'; base-uri 'self'; font-src 'self' https: data:; form-action 'self'; frame-ancestors 'self'; img-src 'self' data:; object-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self' https:; upgrade-insecure-requests";

/// Transactionally writes the `helmet`-compatible strict default CSP baseline policy into `out`.
#[inline]
pub fn encode_default_policy<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, CspError> {
    write_atomic(out, |s| Ok(s.try_extend_from_slice(DEFAULT_STRICT_POLICY)?))
}
