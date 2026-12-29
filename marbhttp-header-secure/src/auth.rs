//! Zero-copy, allocation-free RFC 9110 §11 HTTP authentication credential and challenge parsers and [`ByteSink`] formatters.
//!
//! ```
//! use marbhttp_header_secure::auth::{decode_basic_into, encode_basic, parse_authorization, parse_challenges, AuthScheme, Credentials};
//! use marbhttp_header_secure::SliceSink;
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! encode_basic(b"Aladdin", b"open sesame", &mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
//! let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { unreachable!() };
//! let mut dec = [0u8; 64];
//! let pair = decode_basic_into(b64, &mut dec).unwrap();
//! assert_eq!((pair.user_id, pair.password), (b"Aladdin".as_slice(), b"open sesame".as_slice()));
//! let ch = parse_challenges(b"Basic realm=\"api\", Bearer error=\"invalid_token\"").collect::<Result<Vec<_>, _>>().unwrap();
//! assert_eq!((ch[0].scheme, ch[1].scheme), (AuthScheme::Basic, AuthScheme::Bearer));
//! ```

use core::fmt;

use crate::{
    bad_alnum_mask16, bail_if, byte_mask_16, chunk16, doc_enum, ensure, eq_ascii_4, find_byte_from, impl_error_display, is_ctl_byte, is_nonzero16, is_tchar, read_le_u16, scan_all_16, scan_quoted_checked,
    sink::write_atomic, skip_ows, trim_ows, unescape_quoted_to_sink, value_control_free, write_quoted_escaped, write_raw_quoted, ByteSink, SinkOverflow, CF_AUTH_OWS, CF_AUTH_OWS_COMMA, CF_AUTH_T68, CF_AUTH_TCHAR,
    CHAR_FLAGS, LEN_MASK,
};

doc_enum! { /// Error returned when parsing, decoding, or encoding RFC 9110 authentication headers.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum AuthError { Empty => "Authentication header value was empty."; InvalidScheme => "Authentication scheme was empty or contained non-`tchar` bytes.";
    InvalidToken68 => "Authentication `token68` payload violated RFC 9110 §11.2 syntax."; InvalidParam => "Authentication `auth-param` violated RFC 9110 §11.2 syntax.";
    InvalidBase64 => "`Basic` base64 payload had invalid alphabet, padding, or non-canonical trailing bits."; MissingColon => "Decoded `Basic` credential payload lacked the required `:` separator.";
    InvalidControlByte => "Authentication value contained a forbidden control byte (CR, LF, NUL, or CTL)."; BufferTooSmall => "Caller output buffer or [`ByteSink`] lacked capacity.";
    InvalidSyntax => "Authentication header violated RFC 9110 §11 syntax."; } }
#[doc = "O(1) ASCII case-insensitive RFC 9110 authentication scheme classification."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthScheme<'a> {
    #[doc = "`Basic` (RFC 7617)."]
    Basic,
    #[doc = "`Bearer` (RFC 6750)."]
    Bearer,
    #[doc = "`Digest` (RFC 7616)."]
    Digest,
    #[doc = "Validated custom RFC 9110 `tchar` scheme token."]
    Other(&'a [u8]),
}
#[doc = "Single parsed RFC 9110 §11.2 `auth-param` (`name=value` or `name=\"value\"`)."]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthParam<'a> {
    #[doc = "Parameter name (validated `tchar` token)."]
    pub name: &'a [u8],
    #[doc = "Parameter value slice (enclosing quotes stripped when `quoted` is `true`)."]
    pub value: &'a [u8],
    #[doc = "Whether the wire value was a quoted-string."]
    pub quoted: bool,
}
#[doc = "Zero-copy fused iterator over comma-separated RFC 9110 `auth-param` pairs."]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthParamIter<'a> {
    rest: &'a [u8],
}
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<AuthParamIter<'_>>() == 16);
    assert!(core::mem::size_of::<Credentials<'_>>() <= 48);
    assert!(core::mem::size_of::<Challenge<'_>>() <= 48);
};
#[doc = "Payload accompanying an authentication scheme in credentials or challenges."]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthPayload<'a> {
    #[doc = "Scheme only, with no parameters or `token68`."]
    Empty,
    #[doc = "Single RFC 9110 `token68` value."]
    Token68(&'a [u8]),
    #[doc = "Comma-separated RFC 9110 `auth-param` list."]
    Params(AuthParamIter<'a>),
}
#[doc = "Parsed `Authorization` or `Proxy-Authorization` credentials (redacted in [`fmt::Debug`])."]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Credentials<'a> {
    #[doc = "`Basic <token68>` raw base64 payload (decode with [`decode_basic_into`])."]
    Basic(&'a [u8]),
    #[doc = "`Bearer <token68>` token payload."]
    Bearer(&'a [u8]),
    #[doc = "`Digest` `auth-param` iterator."]
    Digest(AuthParamIter<'a>),
    #[doc = "Custom scheme with its validated [`AuthPayload`]."]
    Other {
        #[doc = "Validated scheme token."]
        scheme: &'a [u8],
        #[doc = "Validated credential payload."]
        payload: AuthPayload<'a>,
    },
}
#[doc = "Decoded RFC 7617 `Basic` `(user_id, password)` pair (redacted in [`fmt::Debug`])."]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BasicCredentials<'a> {
    #[doc = "User identifier before the first `:`."]
    pub user_id: &'a [u8],
    #[doc = "Password slice after the first `:` (may be empty or contain `:`)."]
    pub password: &'a [u8],
}
#[doc = "Single parsed RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` challenge."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge<'a> {
    #[doc = "Classified authentication scheme."]
    pub scheme: AuthScheme<'a>,
    #[doc = "Challenge payload (`Empty`, `Token68`, or `Params`)."]
    pub payload: AuthPayload<'a>,
}
#[doc = "Zero-copy fused iterator over comma-separated RFC 9110 §11.6.1 challenges."]
#[derive(Clone, Debug)]
pub struct ChallengeIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}
impl_error_display!(AuthError { Empty => "empty authentication header", InvalidScheme => "invalid authentication scheme", InvalidToken68 => "invalid token68", InvalidParam => "invalid auth-param", InvalidBase64 => "invalid Basic base64 payload", MissingColon => "missing ':' in Basic credentials", InvalidControlByte => "forbidden control byte in auth header", BufferTooSmall => "output buffer too small", InvalidSyntax => "invalid authentication header syntax" });
impl From<SinkOverflow> for AuthError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}
impl fmt::Debug for AuthParam<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthParam").field("name", &self.name).field("value", &"<redacted>").field("quoted", &self.quoted).finish()
    }
}
impl fmt::Debug for AuthParamIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthParamIter(<redacted>)")
    }
}
impl fmt::Debug for AuthPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "AuthPayload::Empty",
            Self::Token68(_) => "AuthPayload::Token68(<redacted>)",
            Self::Params(_) => "AuthPayload::Params(<redacted>)",
        })
    }
}
impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic(_) => f.write_str("Credentials::Basic(<redacted>)"),
            Self::Bearer(_) => f.write_str("Credentials::Bearer(<redacted>)"),
            Self::Digest(_) => f.write_str("Credentials::Digest(<redacted>)"),
            Self::Other { scheme, .. } => f.debug_struct("Credentials::Other").field("scheme", scheme).field("payload", &"<redacted>").finish(),
        }
    }
}
impl fmt::Debug for BasicCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicCredentials").field("user_id", &"<redacted>").field("password", &"<redacted>").finish()
    }
}
#[inline(always)]
fn bad_token68_body(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(12)).min(b ^ b'+').min(b ^ b'_').min(b ^ b'~');
    }
    r
}
#[cold]
#[inline(never)]
fn ctl_or(s: &[u8], err: AuthError) -> AuthError {
    if !value_control_free(s) {
        AuthError::InvalidControlByte
    } else {
        err
    }
}
#[doc = "Returns `true` iff `s` matches RFC 9110 §11.2 `token68 = 1*(ALPHA/DIGIT/\"-\"/\".\"/\"_\"/\"~\"/\"+\"/\"/\") *\"=\"`."]
#[inline]
pub fn is_valid_token68(s: &[u8]) -> bool {
    let mut n = s.len();
    while n > 0 && s[n - 1] == b'=' {
        n -= 1;
    }
    if n == 0 {
        return false;
    }
    let body = &s[..n];
    if n >= 16 {
        return scan_all_16(body, bad_token68_body);
    }
    body.iter().all(|&b| (CHAR_FLAGS[b as usize] & CF_AUTH_T68) != 0)
}
#[inline(always)]
fn scan_token(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && (CHAR_FLAGS[s[i] as usize] & CF_AUTH_TCHAR) != 0 {
        i += 1;
    }
    i
}
#[inline(always)]
fn skip_ows_comma(s: &[u8], i: usize) -> usize {
    crate::skip_ows_sep(s, i, b',')
}
#[inline(always)]
fn skip_ows_opt(s: &[u8], i: usize) -> usize {
    if i < s.len() && (CHAR_FLAGS[s[i] as usize] & CF_AUTH_OWS) != 0 {
        skip_ows(s, i + 1)
    } else {
        i
    }
}
#[inline(always)]
fn skip_oc_opt(s: &[u8], i: usize) -> usize {
    if i < s.len() && (CHAR_FLAGS[s[i] as usize] & CF_AUTH_OWS_COMMA) != 0 {
        skip_ows_comma(s, i + 1)
    } else {
        i
    }
}
#[inline(always)]
fn scan_quoted_trusted(s: &[u8], start: usize) -> (&[u8], usize) {
    match scan_quoted_checked(s, start + 1, |_| false, (), ()) {
        Ok((v, end, _)) => (v, end),
        Err(()) => (&s[start + 1..], s.len()),
    }
}
#[inline(always)]
fn scan_alnum_until16(s: &[u8], i: usize, delim: u8) -> Option<usize> {
    if i + 16 > s.len() {
        return None;
    }
    let c = chunk16(s, i);
    let m = byte_mask_16(c, delim);
    if m == 0 {
        return None;
    }
    let l = m.trailing_zeros() as usize;
    (l > 0 && !is_nonzero16(bad_alnum_mask16(c, &LEN_MASK[l]))).then_some(i + l)
}
#[inline(always)]
fn parse_param_val_end(s: &[u8], vs: usize) -> Result<usize, AuthError> {
    if *s.get(vs).ok_or(AuthError::InvalidParam)? == b'"' {
        let (_, nx, _) = scan_quoted_checked(s, vs + 1, is_ctl_byte, AuthError::InvalidControlByte, AuthError::InvalidParam)?;
        return Ok(nx);
    }
    if let Some(end) = scan_alnum_until16(s, vs, b',') {
        return Ok(end);
    }
    let ve = scan_token(s, vs);
    ensure!(ve > vs, AuthError::InvalidParam);
    Ok(ve)
}
#[inline(always)]
fn scan_param_name_eq(s: &[u8], i: usize) -> Result<usize, AuthError> {
    if let Some(eq) = scan_alnum_until16(s, i, b'=') {
        return Ok(eq);
    }
    let ne = scan_token(s, i);
    ensure!(ne > i, AuthError::InvalidParam);
    let eq = skip_ows(s, ne);
    ensure!(s.get(eq) == Some(&b'='), AuthError::InvalidParam);
    Ok(eq)
}
#[inline(always)]
fn scan_auth_param<const VALIDATE: bool>(s: &[u8], i: usize) -> Result<(AuthParam<'_>, usize), AuthError> {
    let len = s.len();
    let (name, eq) = if VALIDATE {
        if let Some(eq) = scan_alnum_until16(s, i, b'=') {
            (&s[i..eq], eq)
        } else {
            let ne = scan_token(s, i);
            ensure!(ne > i, AuthError::InvalidParam);
            let eq = skip_ows(s, ne);
            ensure!(s.get(eq) == Some(&b'='), AuthError::InvalidParam);
            (&s[i..ne], eq)
        }
    } else {
        let eq = find_byte_from(s, i, b'=');
        let mut ne = eq;
        while ne > i && (CHAR_FLAGS[s[ne - 1] as usize] & CF_AUTH_OWS) != 0 {
            ne -= 1;
        }
        (&s[i..ne], eq)
    };
    let vs = skip_ows_opt(s, eq + 1);
    let (value, quoted, nx) = if VALIDATE {
        let &first = s.get(vs).ok_or(AuthError::InvalidParam)?;
        if first == b'"' {
            let (v, nx, _) = scan_quoted_checked(s, vs + 1, is_ctl_byte, AuthError::InvalidControlByte, AuthError::InvalidParam)?;
            (v, true, nx)
        } else if let Some(end) = scan_alnum_until16(s, vs, b',') {
            (&s[vs..end], false, end)
        } else {
            let ve = scan_token(s, vs);
            ensure!(ve > vs, AuthError::InvalidParam);
            (&s[vs..ve], false, ve)
        }
    } else if vs < len && s[vs] == b'"' {
        let (v, nx) = scan_quoted_trusted(s, vs);
        (v, true, nx)
    } else {
        let ve = find_byte_from(s, vs, b',');
        let mut vt = ve;
        while vt > vs && (CHAR_FLAGS[s[vt - 1] as usize] & CF_AUTH_OWS) != 0 {
            vt -= 1;
        }
        (&s[vs..vt], false, ve)
    };
    let next = if VALIDATE {
        if nx == len {
            len
        } else if s[nx] == b',' {
            nx + 1 + usize::from(nx + 1 < len && s[nx + 1] == b' ')
        } else {
            let after = skip_ows(s, nx);
            if after == len {
                len
            } else {
                ensure!(s[after] == b',', AuthError::InvalidParam);
                after + 1
            }
        }
    } else {
        let mut tail = nx;
        while tail < len && s[tail] != b',' {
            tail += 1;
        }
        if tail < len {
            tail + 1
        } else {
            len
        }
    };
    Ok((AuthParam { name, value, quoted }, next))
}
#[inline]
fn validate_params_each<'a>(s: &'a [u8], mut visit: impl FnMut(AuthParam<'a>)) -> Result<usize, AuthError> {
    let (mut i, len, mut count) = (0usize, s.len(), 0usize);
    loop {
        i = skip_oc_opt(s, i);
        if i == len {
            break;
        }
        let (param, next) = scan_auth_param::<true>(s, i)?;
        visit(param);
        count += 1;
        i = next;
    }
    ensure!(count > 0, AuthError::InvalidParam);
    Ok(count)
}
/// Validates comma-separated RFC 9110 §11.2 `auth-param` pairs and invokes `visit` for each [`AuthParam`] in a single pass, returning the number of parameters visited.
///
/// Because validation and visitation happen in one pass, `visit` may be invoked for earlier valid
/// parameters before an error is returned on a later malformed parameter.
///
/// ```
/// use marbhttp_header_secure::auth::parse_auth_params_each;
/// let mut realm = None;
/// let count = parse_auth_params_each(b"realm=\"api\", qop=auth", |p| {
///     if p.name == b"realm" {
///         realm = Some(p.value);
///     }
/// }).unwrap();
/// assert_eq!((count, realm), (2, Some(b"api".as_slice())));
/// ```
#[inline]
pub fn parse_auth_params_each<'a>(input: &'a [u8], visit: impl FnMut(AuthParam<'a>)) -> Result<usize, AuthError> {
    validate_params_each(input, visit).map_err(|e| if e == AuthError::InvalidControlByte { e } else { ctl_or(input, e) })
}
#[inline]
fn validate_params_fast(s: &[u8]) -> Result<AuthParamIter<'_>, AuthError> {
    validate_params_each(s, |_| {})?;
    Ok(AuthParamIter::new(s))
}
#[inline(always)]
fn classify_scheme_tchar(token: &[u8]) -> AuthScheme<'_> {
    match token.len() {
        5 if eq_ascii_4(token, 0, b"basi") && (token[4] | 0x20) == b'c' => AuthScheme::Basic,
        6 if eq_ascii_4(token, 0, b"bear") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"er") => AuthScheme::Bearer,
        6 if eq_ascii_4(token, 0, b"dige") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"st") => AuthScheme::Digest,
        _ => AuthScheme::Other(token),
    }
}
impl<'a> AuthScheme<'a> {
    #[doc = "Classifies an RFC 9110 `auth-scheme` token in O(1) time (ASCII case-insensitive)."]
    #[inline]
    pub fn parse(token: &'a [u8]) -> Result<Self, AuthError> {
        match classify_scheme_tchar(token) {
            Self::Other(_) => {
                ensure!(is_tchar(token), AuthError::InvalidScheme);
                Ok(Self::Other(token))
            }
            known => Ok(known),
        }
    }
    #[doc = "Returns the canonical wire bytes for this scheme."]
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Self::Basic => b"Basic",
            Self::Bearer => b"Bearer",
            Self::Digest => b"Digest",
            Self::Other(s) => s,
        }
    }
}
impl<'a> AuthParamIter<'a> {
    #[inline(always)]
    const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }
}
impl<'a> Iterator for AuthParamIter<'a> {
    type Item = Result<AuthParam<'a>, AuthError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, len) = (self.rest, self.rest.len());
        if len == 0 {
            return None;
        }
        let i = skip_oc_opt(s, usize::from(s[0] == b' '));
        if i == len {
            self.rest = b"";
            return None;
        }
        let Ok((param, next)) = scan_auth_param::<false>(s, i) else {
            self.rest = b"";
            return None;
        };
        self.rest = &s[next..];
        Some(Ok(param))
    }
}
impl core::iter::FusedIterator for AuthParamIter<'_> {}
#[inline(always)]
fn skip_sp(s: &[u8], mut p: usize) -> &[u8] {
    while p < s.len() && s[p] == b' ' {
        p += 1;
    }
    &s[p..]
}
#[inline(always)]
fn parse_token68_fast<'a>(s: &'a [u8], rest: &'a [u8], f: fn(&'a [u8]) -> Credentials<'a>) -> Result<Credentials<'a>, AuthError> {
    if is_valid_token68(rest) {
        Ok(f(rest))
    } else {
        Err(ctl_or(s, AuthError::InvalidToken68))
    }
}
#[cold]
#[inline(never)]
fn parse_authorization_other(s: &[u8]) -> Result<Credentials<'_>, AuthError> {
    ensure!(value_control_free(s), AuthError::InvalidControlByte);
    let mut i = 0usize;
    while i < s.len() && (CHAR_FLAGS[s[i] as usize] & CF_AUTH_OWS) == 0 {
        i += 1;
    }
    let scheme = AuthScheme::parse(&s[..i])?;
    let rest = if i < s.len() {
        ensure!(s[i] == b' ', AuthError::InvalidSyntax);
        skip_sp(s, i)
    } else {
        b""
    };
    match scheme {
        AuthScheme::Basic => {
            ensure!(is_valid_token68(rest), AuthError::InvalidToken68);
            Ok(Credentials::Basic(rest))
        }
        AuthScheme::Bearer => {
            ensure!(is_valid_token68(rest), AuthError::InvalidToken68);
            Ok(Credentials::Bearer(rest))
        }
        AuthScheme::Digest => {
            ensure!(!rest.is_empty(), AuthError::InvalidParam);
            Ok(Credentials::Digest(validate_params_fast(rest)?))
        }
        AuthScheme::Other(raw_scheme) => Ok(Credentials::Other {
            scheme: raw_scheme,
            payload: if rest.is_empty() {
                AuthPayload::Empty
            } else if is_valid_token68(rest) {
                AuthPayload::Token68(rest)
            } else {
                AuthPayload::Params(validate_params_fast(rest)?)
            },
        }),
    }
}
/// Parses an RFC 9110 §11.6.2 `Authorization` or `Proxy-Authorization` header value.
#[inline]
pub fn parse_authorization(input: &[u8]) -> Result<Credentials<'_>, AuthError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), AuthError::Empty);
    let n = s.len();
    if n >= 7 && s[6] == b' ' {
        match classify_scheme_tchar(&s[..6]) {
            AuthScheme::Bearer => return parse_token68_fast(s, skip_sp(s, 7), Credentials::Bearer),
            AuthScheme::Digest => {
                let rest = skip_sp(s, 7);
                if rest.is_empty() {
                    return Err(ctl_or(s, AuthError::InvalidParam));
                }
                let iter = validate_params_fast(rest).map_err(|e| if e == AuthError::InvalidControlByte { e } else { ctl_or(s, e) })?;
                return Ok(Credentials::Digest(iter));
            }
            _ => {}
        }
    }
    if n >= 6 && s[5] == b' ' && matches!(classify_scheme_tchar(&s[..5]), AuthScheme::Basic) {
        return parse_token68_fast(s, skip_sp(s, 6), Credentials::Basic);
    }
    parse_authorization_other(s)
}
#[inline(always)]
pub(crate) fn ct_b64_val(b: u8) -> (u8, u8) {
    let (m_up, m_lo, m_dg, m_pl, m_sl) = (
        0u8.wrapping_sub(u8::from(b.wrapping_sub(b'A') <= 25)),
        0u8.wrapping_sub(u8::from(b.wrapping_sub(b'a') <= 25)),
        0u8.wrapping_sub(u8::from(b.wrapping_sub(b'0') <= 9)),
        0u8.wrapping_sub(u8::from(b == b'+')),
        0u8.wrapping_sub(u8::from(b == b'/')),
    );
    ((m_up & b.wrapping_sub(b'A')) | (m_lo & b.wrapping_sub(b'a' - 26)) | (m_dg & b.wrapping_add(4)) | (m_pl & 62) | (m_sl & 63), !(m_up | m_lo | m_dg | m_pl | m_sl))
}
#[inline(always)]
pub(crate) fn b64_pad_len(b: &[u8]) -> Option<usize> {
    let len = b.len();
    if len == 0 || !len.is_multiple_of(4) {
        return None;
    }
    let pad = usize::from(b[len - 1] == b'=') + usize::from(b[len - 2] == b'=');
    (!(pad == 1 && b[len - 2] == b'=')).then_some(pad)
}
#[inline(always)]
pub(crate) fn b64_trailing_bits_ok(b: &[u8], pad: usize) -> bool {
    let len = b.len();
    if pad == 2 {
        (ct_b64_val(b[len - 3]).0 & 0x0F) == 0
    } else if pad == 1 {
        (ct_b64_val(b[len - 2]).0 & 0x03) == 0
    } else {
        true
    }
}
#[inline(always)]
pub(crate) fn ct_b64_enc(v: u8) -> u8 {
    let x = v & 0x3F;
    x.wrapping_add(65)
        .wrapping_add(0u8.wrapping_sub(u8::from(x >= 26)) & 6)
        .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 52)) & 75)
        .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 62)) & 15)
        .wrapping_add(0u8.wrapping_sub(u8::from(x == 63)) & 3)
}
#[inline(always)]
fn ct_track_basic(b: u8, pos: usize, ctl: &mut u8, colon_idx: &mut usize, found_colon: &mut usize) {
    *ctl |= u8::from(b < 0x20 || b == 0x7F);
    let is_col = 0usize.wrapping_sub(usize::from(b == b':'));
    let take = is_col & !*found_colon;
    *colon_idx = (*colon_idx & !take) | (pos & take);
    *found_colon |= is_col;
}
#[inline(always)]
fn decode_b64_quad_pure([v0, v1, v2, v3]: [u8; 4], out: &mut [u8]) {
    (out[0], out[1], out[2]) = ((v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2), (v2 << 6) | v3);
}
#[inline(always)]
fn decode_b64_16_pure(inp: &[u8; 16], out: &mut [u8; 12], err_acc: &mut [u8; 16]) {
    let mut v = [0u8; 16];
    for i in 0..16 {
        let (val, e) = ct_b64_val(inp[i]);
        v[i] = val;
        err_acc[i] |= e;
    }
    for q in 0..4 {
        decode_b64_quad_pure([v[q * 4], v[q * 4 + 1], v[q * 4 + 2], v[q * 4 + 3]], &mut out[q * 3..q * 3 + 3]);
    }
}
#[inline(always)]
fn pack_b64_3(b0: u8, b1: u8, b2: u8) -> [u8; 4] {
    [b0 >> 2, ((b0 & 3) << 4) | (b1 >> 4), ((b1 & 0xF) << 2) | (b2 >> 6), b2 & 0x3F]
}
#[inline(always)]
fn encode_b64_12(inp: &[u8; 12], out: &mut [u8; 16]) {
    let mut idx = [0u8; 16];
    for q in 0..4 {
        idx[q * 4..q * 4 + 4].copy_from_slice(&pack_b64_3(inp[q * 3], inp[q * 3 + 1], inp[q * 3 + 2]));
    }
    for i in 0..16 {
        out[i] = ct_b64_enc(idx[i]);
    }
}
#[inline(always)]
fn encode_b64_3(inp: &[u8; 3], out: &mut [u8; 4]) {
    let idx = pack_b64_3(inp[0], inp[1], inp[2]);
    for i in 0..4 {
        out[i] = ct_b64_enc(idx[i]);
    }
}
#[inline(always)]
fn has_basic_ctl(s: &[u8]) -> bool {
    if s.len() >= 16 {
        return !scan_all_16(s, |c| {
            let mut r = [0u8; 16];
            for i in 0..16 {
                r[i] = u8::from(c[i] < 0x20 || c[i] == 0x7F);
            }
            r
        });
    }
    s.iter().any(|&b| b < 0x20 || b == 0x7F)
}
/// Constant-time RFC 7617 `Basic` base64 decoder writing into caller buffer `out` and splitting on the first `:`.
pub fn decode_basic_into<'a>(encoded: &[u8], out: &'a mut [u8]) -> Result<BasicCredentials<'a>, AuthError> {
    let pad = b64_pad_len(encoded).ok_or(AuthError::InvalidBase64)?;
    let len = encoded.len();
    let (out_len, full_quads) = ((len / 4) * 3 - pad, len / 4 - usize::from(pad > 0));
    ensure!(out.len() >= out_len, AuthError::BufferTooSmall);
    let ((in16, in_rem), (out12, out_rem), mut err_acc, mut bad, mut pos) = (encoded[..full_quads * 4].as_chunks::<16>(), out[..full_quads * 3].as_chunks_mut::<12>(), [0u8; 16], 0u8, 0usize);
    for (ic, oc) in in16.iter().zip(out12.iter_mut()) {
        decode_b64_16_pure(ic, oc, &mut err_acc);
        pos += 12;
    }
    bad |= u8::from(u128::from_ne_bytes(err_acc) != 0);
    for (ic, oc) in in_rem.as_chunks::<4>().0.iter().zip(out_rem.as_chunks_mut::<3>().0.iter_mut()).take(3) {
        let ((v0, e0), (v1, e1), (v2, e2), (v3, e3)) = (ct_b64_val(ic[0]), ct_b64_val(ic[1]), ct_b64_val(ic[2]), ct_b64_val(ic[3]));
        bad |= e0 | e1 | e2 | e3;
        decode_b64_quad_pure([v0, v1, v2, v3], oc);
        pos += 3;
    }
    if pad > 0 {
        let tail = &encoded[full_quads * 4..];
        let ((v0, e0), (v1, e1)) = (ct_b64_val(tail[0]), ct_b64_val(tail[1]));
        (bad, out[pos]) = (bad | e0 | e1, (v0 << 2) | (v1 >> 4));
        if pad == 2 {
            bad |= v1 & 0x0F;
        } else {
            let (v2, e2) = ct_b64_val(tail[2]);
            (bad, out[pos + 1]) = (bad | e2 | (v2 & 0x03), (v1 << 4) | (v2 >> 2));
        }
    }
    let (mut ctl_acc, mut colon_idx, mut found_colon, mut off) = ([0u8; 16], 0usize, 0usize, 0usize);
    let (chunks16, rem16) = out[..out_len].as_chunks::<16>();
    for c in chunks16 {
        let mut col_m = 0u16;
        for i in 0..16 {
            let b = c[i];
            ctl_acc[i] |= u8::from(b < 0x20 || b == 0x7F);
            col_m |= u16::from(b == b':') << i;
        }
        let has_col = 0usize.wrapping_sub(usize::from(col_m != 0));
        let take = has_col & !found_colon;
        (colon_idx, found_colon, off) = ((colon_idx & !take) | ((off + col_m.trailing_zeros() as usize) & take), found_colon | has_col, off + 16);
    }
    let mut ctl = u8::from(u128::from_ne_bytes(ctl_acc) != 0);
    for &b in rem16 {
        ct_track_basic(b, off, &mut ctl, &mut colon_idx, &mut found_colon);
        off += 1;
    }
    let err = if bad != 0 {
        Some(AuthError::InvalidBase64)
    } else if ctl != 0 {
        Some(AuthError::InvalidControlByte)
    } else if found_colon == 0 {
        Some(AuthError::MissingColon)
    } else {
        None
    };
    if let Some(e) = err {
        out[..out_len].fill(0);
        return Err(e);
    }
    Ok(BasicCredentials { user_id: &out[..colon_idx], password: &out[colon_idx + 1..out_len] })
}
impl<'a> ChallengeIter<'a> {
    #[inline]
    fn next_inner(&mut self) -> Result<Option<Challenge<'a>>, AuthError> {
        let first = !self.started;
        if first {
            self.started = true;
        }
        let (s, len) = (self.rest, self.rest.len());
        let ss = skip_oc_opt(s, 0);
        if ss == len {
            self.done = true;
            return if first { Err(AuthError::Empty) } else { Ok(None) };
        }
        let se = scan_token(s, ss);
        if se == ss {
            return Err(if is_ctl_byte(s[ss]) { AuthError::InvalidControlByte } else { AuthError::InvalidScheme });
        }
        let scheme = classify_scheme_tchar(&s[ss..se]);
        let mut sp = se;
        while sp < len && s[sp] == b' ' {
            sp += 1;
        }
        let after_ows = if sp < len && s[sp] == b'\t' { skip_ows(s, sp + 1) } else { sp };
        if after_ows == len {
            (self.rest, self.done) = (b"", true);
            return Ok(Some(Challenge { scheme, payload: AuthPayload::Empty }));
        }
        if s[after_ows] == b',' {
            self.rest = &s[after_ows + 1..];
            return Ok(Some(Challenge { scheme, payload: AuthPayload::Empty }));
        }
        if sp == se || after_ows != sp {
            return Err(if is_ctl_byte(s[after_ows]) { AuthError::InvalidControlByte } else { AuthError::InvalidSyntax });
        }
        let probe_param = |pos: usize| -> Option<usize> {
            let eq = scan_param_name_eq(s, pos).ok()?;
            let vs = skip_ows_opt(s, eq + 1);
            matches!(s.get(vs), Some(&b) if b == b'"' || (CHAR_FLAGS[b as usize] & CF_AUTH_TCHAR) != 0).then_some(vs)
        };
        let mut i = sp;
        let (mut tchar_ok, mut t68_ok) = (true, true);
        while i < len {
            let f = CHAR_FLAGS[s[i] as usize];
            if (f & (CF_AUTH_TCHAR | CF_AUTH_T68)) == 0 {
                break;
            }
            tchar_ok &= (f & CF_AUTH_TCHAR) != 0;
            t68_ok &= (f & CF_AUTH_T68) != 0;
            i += 1;
        }
        let first_param = if i > sp && tchar_ok {
            let eq = skip_ows_opt(s, i);
            if s.get(eq) == Some(&b'=') {
                let vs = skip_ows_opt(s, eq + 1);
                matches!(s.get(vs), Some(&b) if b == b'"' || (CHAR_FLAGS[b as usize] & CF_AUTH_TCHAR) != 0).then_some(vs)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(mut vs) = first_param {
            loop {
                let nx = parse_param_val_end(s, vs)?;
                let after_p = skip_ows_opt(s, nx);
                let nt = if after_p == len {
                    len
                } else {
                    if s[after_p] != b',' {
                        return Err(if is_ctl_byte(s[after_p]) { AuthError::InvalidControlByte } else { AuthError::InvalidSyntax });
                    }
                    skip_oc_opt(s, after_p + 1 + usize::from(after_p + 1 < len && s[after_p + 1] == b' '))
                };
                if nt < len
                    && let Some(nvs) = probe_param(nt)
                {
                    vs = nvs;
                    continue;
                }
                (self.rest, self.done) = if nt == len { (b"".as_slice(), true) } else { (&s[nt..], false) };
                return Ok(Some(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(&s[sp..after_p])) }));
            }
        }
        let mut te = i;
        while te < len && s[te] == b'=' {
            te += 1;
        }
        if i == sp || !t68_ok || (te < len && (CHAR_FLAGS[s[te] as usize] & CF_AUTH_OWS_COMMA) == 0) {
            while te < len && (CHAR_FLAGS[s[te] as usize] & CF_AUTH_OWS_COMMA) == 0 {
                te += 1;
            }
            return Err(ctl_or(&s[sp..te], AuthError::InvalidToken68));
        }
        let tok = &s[sp..te];
        let after_t = skip_ows(s, te);
        if after_t == len {
            (self.rest, self.done) = (b"", true);
        } else if s[after_t] == b',' {
            self.rest = &s[after_t + 1..];
        } else {
            return Err(if is_ctl_byte(s[after_t]) { AuthError::InvalidControlByte } else { AuthError::InvalidSyntax });
        }
        Ok(Some(Challenge { scheme, payload: AuthPayload::Token68(tok) }))
    }
}
impl<'a> Iterator for ChallengeIter<'a> {
    type Item = Result<Challenge<'a>, AuthError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_inner() {
            Ok(v) => v.map(Ok),
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}
impl core::iter::FusedIterator for ChallengeIter<'_> {}
#[doc = "Parses an RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` header into a zero-copy [`ChallengeIter`]."]
#[inline]
pub const fn parse_challenges(input: &[u8]) -> ChallengeIter<'_> {
    ChallengeIter { rest: input, started: false, done: false }
}
#[inline(never)]
fn encode_slice_b64<'a>(src: &'a [u8], mut dst: &mut [u8]) -> (&'a [u8], usize) {
    let ((in12, rem12), (out16, _), mut written) = (src.as_chunks::<12>(), dst.as_chunks_mut::<16>(), 0usize);
    for (ic, oc) in in12.iter().zip(out16.iter_mut()) {
        encode_b64_12(ic, oc);
        written += 16;
    }
    dst = &mut dst[written..];
    let ((in3, rem3), (out4, _)) = (rem12.as_chunks::<3>(), dst.as_chunks_mut::<4>());
    for (ic, oc) in in3.iter().zip(out4.iter_mut()).take(3) {
        encode_b64_3(ic, oc);
        written += 4;
    }
    (rem3, written)
}
#[inline(always)]
fn encode_b64_tail(rem: &[u8], dst: &mut [u8]) {
    if !rem.is_empty() {
        let (b0, b1) = (rem[0], if rem.len() > 1 { rem[1] } else { 0 });
        (dst[0], dst[1], dst[2], dst[3]) = (ct_b64_enc(b0 >> 2), ct_b64_enc(((b0 & 3) << 4) | (b1 >> 4)), if rem.len() > 1 { ct_b64_enc((b1 & 0xF) << 2) } else { b'=' }, b'=');
    }
}
#[inline(never)]
fn encode_basic_into(user_id: &[u8], password: &[u8], dst: &mut [u8]) {
    let total = user_id.len() + 1 + password.len();
    if total <= 60 {
        let mut raw = [0u8; 60];
        raw[..user_id.len()].copy_from_slice(user_id);
        raw[user_id.len()] = b':';
        raw[user_id.len() + 1..total].copy_from_slice(password);
        let (rem, wi) = encode_slice_b64(&raw[..total], dst);
        encode_b64_tail(rem, &mut dst[wi..]);
        raw[..total].fill(0);
        return;
    }
    let ((u_rem, mut wi), mut bridge) = (encode_slice_b64(user_id, dst), [0u8; 3]);
    let mut blen = u_rem.len();
    bridge[..blen].copy_from_slice(u_rem);
    bridge[blen] = b':';
    blen += 1;
    let take = (3 - blen).min(password.len());
    bridge[blen..blen + take].copy_from_slice(&password[..take]);
    blen += take;
    if blen == 3
        && let Some(out4) = dst[wi..].first_chunk_mut::<4>()
    {
        encode_b64_3(&bridge, out4);
        wi += 4;
        let (p_rem, pw) = encode_slice_b64(&password[take..], &mut dst[wi..]);
        encode_b64_tail(p_rem, &mut dst[wi + pw..]);
    } else {
        encode_b64_tail(&bridge[..blen], &mut dst[wi..]);
    }
}
#[cold]
#[inline(never)]
fn encode_basic_sink(user_id: &[u8], password: &[u8], out: &mut dyn ByteSink) -> Result<usize, AuthError> {
    let enc_len = (user_id.len() + 1 + password.len()).div_ceil(3) * 4;
    out.reserve(6 + enc_len);
    write_atomic(out, |s| {
        s.try_extend_from_slice(b"Basic ")?;
        if enc_len <= 128 {
            let mut tmp = [0u8; 128];
            encode_basic_into(user_id, password, &mut tmp[..enc_len]);
            return Ok(s.try_extend_from_slice(&tmp[..enc_len])?);
        }
        let (mut in_buf, mut out_buf, mut fill) = ([0u8; 48], [0u8; 64], 0usize);
        for mut src in [user_id, b":".as_slice(), password] {
            while !src.is_empty() {
                let n = (48 - fill).min(src.len());
                in_buf[fill..fill + n].copy_from_slice(&src[..n]);
                fill += n;
                src = &src[n..];
                if fill == 48 {
                    encode_slice_b64(&in_buf, &mut out_buf);
                    s.try_extend_from_slice(&out_buf)?;
                    fill = 0;
                }
            }
        }
        if fill > 0 {
            let (rem, wi) = encode_slice_b64(&in_buf[..fill], &mut out_buf);
            encode_b64_tail(rem, &mut out_buf[wi..]);
            s.try_extend_from_slice(&out_buf[..wi + if rem.is_empty() { 0 } else { 4 }])?;
        }
        in_buf.fill(0);
        Ok(())
    })
}
#[inline(always)]
fn check_basic_user(s: &[u8]) -> Result<(), AuthError> {
    let (mut has_col, mut has_ctl) = (false, false);
    for &b in s {
        has_col |= b == b':';
        has_ctl |= b < 0x20 || b == 0x7F;
    }
    bail_if!(has_col, AuthError::InvalidSyntax);
    bail_if!(has_ctl, AuthError::InvalidControlByte);
    Ok(())
}
/// Transactionally encodes a `Basic` `Authorization` header value (`Basic <base64(user_id:password)>`) in constant time.
pub fn encode_basic<S: ByteSink + ?Sized>(user_id: &[u8], password: &[u8], out: &mut S) -> Result<usize, AuthError> {
    check_basic_user(user_id)?;
    bail_if!(has_basic_ctl(password), AuthError::InvalidControlByte);
    let total = user_id.len().checked_add(1).and_then(|n| n.checked_add(password.len())).ok_or(AuthError::BufferTooSmall)?;
    let out_len = total.div_ceil(3).checked_mul(4).and_then(|n| n.checked_add(6)).ok_or(AuthError::BufferTooSmall)?;
    if let Some(dst) = out.try_claim_slice(out_len) {
        dst[..6].copy_from_slice(b"Basic ");
        encode_basic_into(user_id, password, &mut dst[6..]);
        return Ok(out_len);
    }
    encode_basic_sink(user_id, password, &mut crate::sink::DynSinkRef(out))
}
#[doc = "Transactionally encodes a `Bearer` `Authorization` header value (`Bearer <token>`)."]
#[inline]
pub fn encode_bearer<S: ByteSink + ?Sized>(token: &[u8], out: &mut S) -> Result<usize, AuthError> {
    if !is_valid_token68(token) {
        return Err(ctl_or(token, AuthError::InvalidToken68));
    }
    let out_len = 7usize.checked_add(token.len()).ok_or(AuthError::BufferTooSmall)?;
    if let Some(dst) = out.try_claim_slice(out_len) {
        dst[..7].copy_from_slice(b"Bearer ");
        dst[7..].copy_from_slice(token);
        return Ok(out_len);
    }
    out.reserve(out_len);
    write_atomic(out, |s| {
        s.try_extend_from_slice(b"Bearer ")?;
        s.try_extend_from_slice(token)?;
        Ok(())
    })
}
#[inline]
fn write_challenge(scheme: AuthScheme<'_>, out: &mut dyn ByteSink, body: impl FnOnce(&mut dyn ByteSink) -> Result<(), AuthError>) -> Result<usize, AuthError> {
    if let AuthScheme::Other(raw) = scheme {
        ensure!(is_tchar(raw), AuthError::InvalidScheme);
    }
    let sb = scheme.as_bytes();
    write_atomic(out, |s| {
        s.try_extend_from_slice(sb)?;
        body(s)
    })
}
#[inline(never)]
fn encode_challenge_dyn(scheme: AuthScheme<'_>, params: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, AuthError> {
    if out.is_unbounded() {
        out.reserve(scheme.as_bytes().len() + params.iter().map(|&(k, v)| k.len() + v.len() + 5).sum::<usize>());
    }
    write_challenge(scheme, out, |s| {
        for (i, &(k, v)) in params.iter().enumerate() {
            ensure!(is_tchar(k), AuthError::InvalidParam);
            s.try_extend_from_slice(if i == 0 { b" " } else { b", " })?;
            s.try_extend_from_slice(k)?;
            s.try_push(b'=')?;
            write_quoted_escaped(v, is_ctl_byte, AuthError::InvalidControlByte, s)?;
        }
        Ok(())
    })
}
/// Transactionally encodes an RFC 9110 `WWW-Authenticate` / `Proxy-Authenticate` challenge with `auth-param` pairs.
#[inline(always)]
pub fn encode_challenge<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, AuthError> {
    encode_challenge_dyn(scheme, params, &mut crate::sink::DynSinkRef(out))
}
#[inline(never)]
fn encode_challenge_token68_dyn(scheme: AuthScheme<'_>, token68: &[u8], out: &mut dyn ByteSink) -> Result<usize, AuthError> {
    if out.is_unbounded() {
        out.reserve(scheme.as_bytes().len() + 1 + token68.len());
    }
    write_challenge(scheme, out, |s| {
        if !is_valid_token68(token68) {
            return Err(ctl_or(token68, AuthError::InvalidToken68));
        }
        s.try_push(b' ')?;
        Ok(s.try_extend_from_slice(token68)?)
    })
}
#[doc = "Transactionally encodes an RFC 9110 challenge carrying a `token68` payload."]
#[inline(always)]
pub fn encode_challenge_token68<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, token68: &[u8], out: &mut S) -> Result<usize, AuthError> {
    encode_challenge_token68_dyn(scheme, token68, &mut crate::sink::DynSinkRef(out))
}
#[inline]
fn write_auth_param<const VALIDATE: bool>(p: AuthParam<'_>, first: bool, out: &mut dyn ByteSink) -> Result<(), AuthError> {
    if VALIDATE {
        ensure!(is_tchar(p.name), AuthError::InvalidParam);
    }
    out.try_extend_from_slice(if first { b" " } else { b", " })?;
    out.try_extend_from_slice(p.name)?;
    out.try_push(b'=')?;
    if p.quoted {
        if VALIDATE {
            write_raw_quoted(p.value, is_ctl_byte, AuthError::InvalidControlByte, AuthError::InvalidParam, out)
        } else {
            out.try_push(b'"')?;
            out.try_extend_from_slice(p.value)?;
            Ok(out.try_push(b'"')?)
        }
    } else {
        if VALIDATE {
            ensure!(is_tchar(p.value), AuthError::InvalidParam);
        }
        Ok(out.try_extend_from_slice(p.value)?)
    }
}
#[inline(never)]
fn unescape_quoted_dyn(raw: &[u8], out: &mut dyn ByteSink) -> Result<usize, AuthError> {
    unescape_quoted_to_sink(raw, is_ctl_byte, AuthError::InvalidControlByte, AuthError::InvalidParam, out)
}
#[doc = "Unescapes a parsed RFC 9110 quoted-string inner slice (`quoted-pair`) into `out` without heap allocation."]
#[inline(always)]
pub fn unescape_quoted<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, AuthError> {
    unescape_quoted_dyn(raw, &mut crate::sink::DynSinkRef(out))
}
impl AuthParam<'_> {
    #[doc = "Writes this parameter's logical value into `out`, unescaping RFC 9110 `quoted-pair` sequences when `self.quoted` is `true`."]
    #[inline]
    pub fn unescape_value<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AuthError> {
        if self.quoted {
            unescape_quoted(self.value, out)
        } else {
            write_atomic(out, |s| {
                ensure!(is_tchar(self.value), AuthError::InvalidParam);
                Ok(s.try_extend_from_slice(self.value)?)
            })
        }
    }
}
#[inline(never)]
fn encode_challenge_params_dyn(scheme: AuthScheme<'_>, params: &[AuthParam<'_>], out: &mut dyn ByteSink) -> Result<usize, AuthError> {
    if out.is_unbounded() {
        out.reserve(scheme.as_bytes().len() + params.iter().map(|p| p.name.len() + p.value.len() + 3 + 2 * usize::from(p.quoted)).sum::<usize>());
    }
    write_challenge(scheme, out, |s| {
        for (i, &p) in params.iter().enumerate() {
            write_auth_param::<true>(p, i == 0, s)?;
        }
        Ok(())
    })
}
#[doc = "Transactionally encodes an RFC 9110 challenge from parsed [`AuthParam`] entries without double-escaping quoted values."]
#[inline(always)]
pub fn encode_challenge_params<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, params: &[AuthParam<'_>], out: &mut S) -> Result<usize, AuthError> {
    encode_challenge_params_dyn(scheme, params, &mut crate::sink::DynSinkRef(out))
}
impl Credentials<'_> {
    #[doc = "Transactionally serializes these parsed [`Credentials`] into `out`."]
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AuthError> {
        let (scheme, payload) = match *self {
            Self::Basic(tok) => (AuthScheme::Basic, AuthPayload::Token68(tok)),
            Self::Bearer(tok) => (AuthScheme::Bearer, AuthPayload::Token68(tok)),
            Self::Digest(iter) => (AuthScheme::Digest, AuthPayload::Params(iter)),
            Self::Other { scheme, payload } => (AuthScheme::Other(scheme), payload),
        };
        Challenge { scheme, payload }.encode(out)
    }
}
impl Challenge<'_> {
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, AuthError> {
        match self.payload {
            AuthPayload::Empty => write_challenge(self.scheme, out, |_| Ok(())),
            AuthPayload::Token68(tok) => encode_challenge_token68_dyn(self.scheme, tok, out),
            AuthPayload::Params(iter) => {
                if out.is_unbounded() {
                    out.reserve(self.scheme.as_bytes().len() + 1 + iter.rest.len());
                }
                write_challenge(self.scheme, out, |s| {
                    for (i, p) in iter.enumerate() {
                        write_auth_param::<false>(p?, i == 0, s)?;
                    }
                    Ok(())
                })
            }
        }
    }
    #[doc = "Transactionally serializes this parsed [`Challenge`] into `out` without double-escaping quoted parameter values."]
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AuthError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}
