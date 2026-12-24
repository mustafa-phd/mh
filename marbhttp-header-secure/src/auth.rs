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

use crate::{bail_if, compact_items, doc_enum, ensure, is_ctl_byte, sink::write_atomic, trim_ows, ByteSink, SinkOverflow, TE_TOKEN_CHARS};

doc_enum! {
    /// Error returned when parsing, decoding, or encoding RFC 9110 authentication headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AuthError {
        Empty => "Authentication header value was empty.";
        InvalidScheme => "Authentication scheme was empty or contained non-`tchar` bytes.";
        InvalidToken68 => "Authentication `token68` payload violated RFC 9110 §11.2 syntax.";
        InvalidParam => "Authentication `auth-param` violated RFC 9110 §11.2 syntax.";
        InvalidBase64 => "`Basic` base64 payload had invalid alphabet, padding, or non-canonical trailing bits.";
        MissingColon => "Decoded `Basic` credential payload lacked the required `:` separator.";
        InvalidControlByte => "Authentication value contained a forbidden control byte (CR, LF, NUL, or CTL).";
        BufferTooSmall => "Caller output buffer or [`ByteSink`] lacked capacity.";
        InvalidSyntax => "Authentication header violated RFC 9110 §11 syntax.";
    }
}

/// O(1) ASCII case-insensitive RFC 9110 authentication scheme classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthScheme<'a> {
    /// `Basic` (RFC 7617).
    Basic,
    /// `Bearer` (RFC 6750).
    Bearer,
    /// `Digest` (RFC 7616).
    Digest,
    /// Validated custom RFC 9110 `tchar` scheme token.
    Other(&'a [u8]),
}

/// Single parsed RFC 9110 §11.2 `auth-param` (`name=value` or `name="value"`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthParam<'a> {
    /// Parameter name (validated `tchar` token).
    pub name: &'a [u8],
    /// Parameter value slice (enclosing quotes stripped when `quoted` is `true`).
    pub value: &'a [u8],
    /// Whether the wire value was a quoted-string.
    pub quoted: bool,
}

/// Zero-copy fused iterator over comma-separated RFC 9110 `auth-param` pairs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthParamIter<'a> {
    rest: &'a [u8],
    done: bool,
}

/// Payload accompanying an authentication scheme in credentials or challenges.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthPayload<'a> {
    /// Scheme only, with no parameters or `token68`.
    Empty,
    /// Single RFC 9110 `token68` value.
    Token68(&'a [u8]),
    /// Comma-separated RFC 9110 `auth-param` list.
    Params(AuthParamIter<'a>),
}

/// Parsed `Authorization` or `Proxy-Authorization` credentials (redacted in [`fmt::Debug`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Credentials<'a> {
    /// `Basic <token68>` raw base64 payload (decode with [`decode_basic_into`]).
    Basic(&'a [u8]),
    /// `Bearer <token68>` token payload.
    Bearer(&'a [u8]),
    /// `Digest` `auth-param` iterator.
    Digest(AuthParamIter<'a>),
    /// Custom scheme with its validated [`AuthPayload`].
    Other {
        /// Validated scheme token.
        scheme: &'a [u8],
        /// Validated credential payload.
        payload: AuthPayload<'a>,
    },
}

/// Decoded RFC 7617 `Basic` `(user_id, password)` pair (redacted in [`fmt::Debug`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BasicCredentials<'a> {
    /// User identifier before the first `:`.
    pub user_id: &'a [u8],
    /// Password slice after the first `:` (may be empty or contain `:`).
    pub password: &'a [u8],
}

/// Single parsed RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge<'a> {
    /// Classified authentication scheme.
    pub scheme: AuthScheme<'a>,
    /// Challenge payload (`Empty`, `Token68`, or `Params`).
    pub payload: AuthPayload<'a>,
}

/// Zero-copy fused iterator over comma-separated RFC 9110 §11.6.1 challenges.
#[derive(Clone, Debug)]
pub struct ChallengeIter<'a> {
    rest: &'a [u8],
    started: bool,
    done: bool,
}

compact_items! {
    impl fmt::Display for AuthError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match *self {
                Self::Empty => "empty authentication header",
                Self::InvalidScheme => "invalid authentication scheme",
                Self::InvalidToken68 => "invalid token68",
                Self::InvalidParam => "invalid auth-param",
                Self::InvalidBase64 => "invalid Basic base64 payload",
                Self::MissingColon => "missing ':' in Basic credentials",
                Self::InvalidControlByte => "forbidden control byte in auth header",
                Self::BufferTooSmall => "output buffer too small",
                Self::InvalidSyntax => "invalid authentication header syntax",
            })
        }
    }
    impl core::error::Error for AuthError {}
    impl From<SinkOverflow> for AuthError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }

    impl fmt::Debug for AuthParam<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AuthParam").field("name", &self.name).field("value", &"<redacted>").field("quoted", &self.quoted).finish()
        }
    }
    impl fmt::Debug for AuthParamIter<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("AuthParamIter(<redacted>)") }
    }
    impl fmt::Debug for AuthPayload<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Empty => f.write_str("AuthPayload::Empty"),
                Self::Token68(_) => f.write_str("AuthPayload::Token68(<redacted>)"),
                Self::Params(_) => f.write_str("AuthPayload::Params(<redacted>)"),
            }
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

    #[inline(always)] fn is_tchar(s: &[u8]) -> bool { !s.is_empty() && s.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) }
    #[inline(always)] fn is_token68_body(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/') }

    /// Returns `true` iff `s` matches RFC 9110 §11.2 `token68 = 1*(ALPHA/DIGIT/"-"/"."/"_"/"~"/"+"/"/") *"="`.
    #[inline]
    pub fn is_valid_token68(s: &[u8]) -> bool {
        let mut i = 0usize;
        while i < s.len() && is_token68_body(s[i]) { i += 1; }
        if i == 0 { return false; }
        while i < s.len() && s[i] == b'=' { i += 1; }
        i == s.len()
    }

    #[inline(always)] fn skip_ows(s: &[u8], mut i: usize) -> usize { while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; } i }

    fn scan_quoted(s: &[u8], start: usize) -> Result<(&[u8], usize), AuthError> {
        let mut i = start + 1;
        while i < s.len() {
            let b = s[i];
            if b == b'\\' {
                i += 1;
                let &c = s.get(i).ok_or(AuthError::InvalidParam)?;
                bail_if!(is_ctl_byte(c), AuthError::InvalidControlByte);
                i += 1;
            } else if b == b'"' {
                return Ok((&s[start + 1..i], i + 1));
            } else {
                bail_if!(is_ctl_byte(b), AuthError::InvalidControlByte);
                i += 1;
            }
        }
        Err(AuthError::InvalidParam)
    }

    /// Parses one `auth-param` at `s[pos..]`, returning `(param, next_pos)`.
    fn parse_one_param(s: &[u8], pos: usize) -> Result<(AuthParam<'_>, usize), AuthError> {
        let mut i = pos;
        while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
        ensure!(i > pos, AuthError::InvalidParam);
        let name = &s[pos..i];
        i = skip_ows(s, i);
        ensure!(s.get(i) == Some(&b'='), AuthError::InvalidParam);
        i = skip_ows(s, i + 1);
        let &v0 = s.get(i).ok_or(AuthError::InvalidParam)?;
        let (value, quoted, end) = if v0 == b'"' {
            let (inner, nx) = scan_quoted(s, i)?;
            (inner, true, nx)
        } else {
            let vs = i;
            while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
            ensure!(i > vs, AuthError::InvalidParam);
            (&s[vs..i], false, i)
        };
        Ok((AuthParam { name, value, quoted }, end))
    }

    /// Bounded lookahead: returns `true` iff `s[pos..]` starts with `token BWS "=" BWS (token_char | '"')`.
    #[inline]
    fn looks_like_param(s: &[u8], pos: usize) -> bool {
        let mut i = pos;
        while i < s.len() && TE_TOKEN_CHARS[s[i] as usize] { i += 1; }
        if i == pos { return false; }
        i = skip_ows(s, i);
        if s.get(i) != Some(&b'=') { return false; }
        i = skip_ows(s, i + 1);
        matches!(s.get(i), Some(&b) if b == b'"' || TE_TOKEN_CHARS[b as usize])
    }

    impl<'a> AuthScheme<'a> {
        /// Classifies an RFC 9110 `auth-scheme` token in O(1) time (ASCII case-insensitive).
        #[inline]
        pub fn parse(token: &'a [u8]) -> Result<Self, AuthError> {
            ensure!(is_tchar(token), AuthError::InvalidScheme);
            Ok(match token.len() {
                5 if token.eq_ignore_ascii_case(b"basic") => Self::Basic,
                6 if token.eq_ignore_ascii_case(b"bearer") => Self::Bearer,
                6 if token.eq_ignore_ascii_case(b"digest") => Self::Digest,
                _ => Self::Other(token),
            })
        }

        /// Returns the canonical wire bytes for this scheme.
        #[inline(always)]
        pub const fn as_bytes(&self) -> &'a [u8] {
            match *self { Self::Basic => b"Basic", Self::Bearer => b"Bearer", Self::Digest => b"Digest", Self::Other(s) => s }
        }
    }

    impl<'a> AuthParamIter<'a> {
        #[inline] const fn new(rest: &'a [u8]) -> Self { Self { rest, done: false } }
    }
    impl<'a> Iterator for AuthParamIter<'a> {
        type Item = Result<AuthParam<'a>, AuthError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            let mut i = 0usize;
            while i < self.rest.len() && (matches!(self.rest[i], b' ' | b'\t') || self.rest[i] == b',') { i += 1; }
            if i == self.rest.len() { self.done = true; return None; }
            match parse_one_param(self.rest, i) {
                Ok((p, mut nx)) => {
                    nx = skip_ows(self.rest, nx);
                    if nx == self.rest.len() {
                        self.rest = b"";
                        self.done = true;
                    } else if self.rest[nx] == b',' {
                        self.rest = &self.rest[nx + 1..];
                    } else {
                        self.done = true;
                        return Some(Err(AuthError::InvalidParam));
                    }
                    Some(Ok(p))
                }
                Err(e) => { self.done = true; Some(Err(e)) }
            }
        }
    }
    impl core::iter::FusedIterator for AuthParamIter<'_> {}

    /// Parses an RFC 9110 §11.6.2 `Authorization` or `Proxy-Authorization` header value.
    pub fn parse_authorization(input: &[u8]) -> Result<Credentials<'_>, AuthError> {
        bail_if!(input.iter().any(|&b| is_ctl_byte(b)), AuthError::InvalidControlByte);
        let s = trim_ows(input);
        ensure!(!s.is_empty(), AuthError::Empty);
        let mut i = 0usize;
        while i < s.len() && !matches!(s[i], b' ' | b'\t') { i += 1; }
        let scheme = AuthScheme::parse(&s[..i])?;
        let rest = if i < s.len() {
            ensure!(s[i] == b' ', AuthError::InvalidSyntax);
            let mut p = i;
            while p < s.len() && s[p] == b' ' { p += 1; }
            &s[p..]
        } else { b"" };
        match scheme {
            AuthScheme::Basic => { ensure!(is_valid_token68(rest), AuthError::InvalidToken68); Ok(Credentials::Basic(rest)) }
            AuthScheme::Bearer => { ensure!(is_valid_token68(rest), AuthError::InvalidToken68); Ok(Credentials::Bearer(rest)) }
            AuthScheme::Digest => {
                ensure!(!rest.is_empty(), AuthError::InvalidParam);
                let iter = AuthParamIter::new(rest);
                let mut count = 0usize;
                for item in iter { item?; count += 1; }
                ensure!(count > 0, AuthError::InvalidParam);
                Ok(Credentials::Digest(iter))
            }
            AuthScheme::Other(raw_scheme) => {
                let payload = if rest.is_empty() {
                    AuthPayload::Empty
                } else if is_valid_token68(rest) {
                    AuthPayload::Token68(rest)
                } else {
                    let iter = AuthParamIter::new(rest);
                    let mut count = 0usize;
                    for item in iter { item?; count += 1; }
                    ensure!(count > 0, AuthError::InvalidParam);
                    AuthPayload::Params(iter)
                };
                Ok(Credentials::Other { scheme: raw_scheme, payload })
            }
        }
    }

    // Constant-time base64 decoding helper: pure arithmetic/bitwise, zero secret-dependent table lookups.
    #[inline(always)]
    fn ct_b64_val(b: u8) -> (u8, u8) {
        let in_range = |x: u8, lo: u8, hi: u8| -> u8 {
            let ge = ((((x as i16) - (lo as i16)) >> 8) as u8) ^ 0xFF;
            let le = ((((hi as i16) - (x as i16)) >> 8) as u8) ^ 0xFF;
            ge & le
        };
        let eq = |x: u8, t: u8| -> u8 {
            let d = (x ^ t) as i16;
            (((d | -d) >> 8) as u8) ^ 0xFF
        };
        let m_up = in_range(b, b'A', b'Z');
        let m_lo = in_range(b, b'a', b'z');
        let m_dg = in_range(b, b'0', b'9');
        let m_pl = eq(b, b'+');
        let m_sl = eq(b, b'/');
        let val = (m_up & b.wrapping_sub(b'A'))
            | (m_lo & b.wrapping_sub(b'a').wrapping_add(26))
            | (m_dg & b.wrapping_sub(b'0').wrapping_add(52))
            | (m_pl & 62)
            | (m_sl & 63);
        (val, (m_up | m_lo | m_dg | m_pl | m_sl) ^ 0xFF)
    }

    // Constant-time base64 encoding helper: pure arithmetic/bitwise, zero secret-dependent table lookups.
    #[inline(always)]
    fn ct_b64_enc(v: u8) -> u8 {
        let x = v & 0x3F;
        let in_range = |a: u8, lo: u8, hi: u8| -> u8 {
            let ge = ((((a as i16) - (lo as i16)) >> 8) as u8) ^ 0xFF;
            let le = ((((hi as i16) - (a as i16)) >> 8) as u8) ^ 0xFF;
            ge & le
        };
        let eq = |a: u8, t: u8| -> u8 {
            let d = (a ^ t) as i16;
            (((d | -d) >> 8) as u8) ^ 0xFF
        };
        (in_range(x, 0, 25) & x.wrapping_add(b'A'))
            | (in_range(x, 26, 51) & x.wrapping_sub(26).wrapping_add(b'a'))
            | (in_range(x, 52, 61) & x.wrapping_sub(52).wrapping_add(b'0'))
            | (eq(x, 62) & b'+')
            | (eq(x, 63) & b'/')
    }

    /// Constant-time RFC 7617 `Basic` base64 decoder writing into caller buffer `out` and splitting on the first `:`.
    ///
    /// Rejects invalid base64 alphabets, bad padding, non-canonical trailing bits, control bytes, and missing `:`.
    pub fn decode_basic_into<'a>(encoded: &[u8], out: &'a mut [u8]) -> Result<BasicCredentials<'a>, AuthError> {
        let len = encoded.len();
        ensure!(len > 0 && len.is_multiple_of(4), AuthError::InvalidBase64);
        let pad = usize::from(encoded[len - 1] == b'=') + usize::from(encoded[len - 2] == b'=');
        ensure!(!(pad == 1 && encoded[len - 2] == b'='), AuthError::InvalidBase64);
        let out_len = (len / 4) * 3 - pad;
        ensure!(out.len() >= out_len, AuthError::BufferTooSmall);
        let full_quads = if pad > 0 { len / 4 - 1 } else { len / 4 };
        let (mut bad, mut wi) = (0u8, 0usize);
        for q in 0..full_quads {
            let base = q * 4;
            let (v0, e0) = ct_b64_val(encoded[base]);
            let (v1, e1) = ct_b64_val(encoded[base + 1]);
            let (v2, e2) = ct_b64_val(encoded[base + 2]);
            let (v3, e3) = ct_b64_val(encoded[base + 3]);
            bad |= e0 | e1 | e2 | e3;
            out[wi] = (v0 << 2) | (v1 >> 4);
            out[wi + 1] = (v1 << 4) | (v2 >> 2);
            out[wi + 2] = (v2 << 6) | v3;
            wi += 3;
        }
        if pad > 0 {
            let base = full_quads * 4;
            let (v0, e0) = ct_b64_val(encoded[base]);
            let (v1, e1) = ct_b64_val(encoded[base + 1]);
            bad |= e0 | e1;
            if pad == 2 {
                bad |= v1 & 0x0F;
                out[wi] = (v0 << 2) | (v1 >> 4);
                wi += 1;
            } else {
                let (v2, e2) = ct_b64_val(encoded[base + 2]);
                bad |= e2 | (v2 & 0x03);
                out[wi] = (v0 << 2) | (v1 >> 4);
                out[wi + 1] = (v1 << 4) | (v2 >> 2);
                wi += 2;
            }
        }
        if bad != 0 {
            out[..wi].fill(0);
            return Err(AuthError::InvalidBase64);
        }
        let decoded = &out[..wi];
        if decoded.iter().any(|&b| b < 0x20 || b == 0x7F) {
            out[..wi].fill(0);
            return Err(AuthError::InvalidControlByte);
        }
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            out[..wi].fill(0);
            return Err(AuthError::MissingColon);
        };
        Ok(BasicCredentials { user_id: &out[..colon], password: &out[colon + 1..wi] })
    }

    impl<'a> Iterator for ChallengeIter<'a> {
        type Item = Result<Challenge<'a>, AuthError>;
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            if !self.started {
                self.started = true;
                if self.rest.iter().any(|&b| is_ctl_byte(b)) {
                    self.done = true;
                    return Some(Err(AuthError::InvalidControlByte));
                }
                self.rest = trim_ows(self.rest);
                if self.rest.is_empty() { self.done = true; return Some(Err(AuthError::Empty)); }
            }
            let mut i = 0usize;
            while i < self.rest.len() && (matches!(self.rest[i], b' ' | b'\t') || self.rest[i] == b',') { i += 1; }
            if i == self.rest.len() { self.done = true; return None; }
            let ss = i;
            while i < self.rest.len() && TE_TOKEN_CHARS[self.rest[i] as usize] { i += 1; }
            if i == ss { self.done = true; return Some(Err(AuthError::InvalidScheme)); }
            let scheme = match AuthScheme::parse(&self.rest[ss..i]) {
                Ok(s) => s,
                Err(e) => { self.done = true; return Some(Err(e)); }
            };
            let after_scheme = skip_ows(self.rest, i);
            if after_scheme == self.rest.len() {
                self.rest = b"";
                self.done = true;
                return Some(Ok(Challenge { scheme, payload: AuthPayload::Empty }));
            }
            if self.rest[after_scheme] == b',' {
                self.rest = &self.rest[after_scheme + 1..];
                return Some(Ok(Challenge { scheme, payload: AuthPayload::Empty }));
            }
            if after_scheme == i {
                self.done = true;
                return Some(Err(AuthError::InvalidSyntax));
            }
            // Disambiguate auth-param list vs token68 with bounded lookahead.
            if looks_like_param(self.rest, after_scheme) {
                let p_start = after_scheme;
                let mut cur = p_start;
                loop {
                    let (_, nx) = match parse_one_param(self.rest, cur) {
                        Ok(v) => v,
                        Err(e) => { self.done = true; return Some(Err(e)); }
                    };
                    let after_p = skip_ows(self.rest, nx);
                    if after_p == self.rest.len() {
                        let slice = &self.rest[p_start..after_p];
                        self.rest = b"";
                        self.done = true;
                        return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(slice)) }));
                    }
                    if self.rest[after_p] != b',' {
                        self.done = true;
                        return Some(Err(AuthError::InvalidSyntax));
                    }
                    let mut next_tok = after_p + 1;
                    while next_tok < self.rest.len() && (matches!(self.rest[next_tok], b' ' | b'\t') || self.rest[next_tok] == b',') { next_tok += 1; }
                    if next_tok == self.rest.len() {
                        let slice = &self.rest[p_start..after_p];
                        self.rest = b"";
                        self.done = true;
                        return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(slice)) }));
                    }
                    if looks_like_param(self.rest, next_tok) {
                        cur = next_tok;
                    } else {
                        let slice = &self.rest[p_start..after_p];
                        self.rest = &self.rest[next_tok..];
                        return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(slice)) }));
                    }
                }
            }
            // Must be token68 up to OWS / ',' / EOF.
            let ts = after_scheme;
            let mut te = ts;
            while te < self.rest.len() && !matches!(self.rest[te], b' ' | b'\t' | b',') { te += 1; }
            let tok = &self.rest[ts..te];
            if !is_valid_token68(tok) {
                self.done = true;
                return Some(Err(AuthError::InvalidToken68));
            }
            let after_t = skip_ows(self.rest, te);
            if after_t == self.rest.len() {
                self.rest = b"";
                self.done = true;
            } else if self.rest[after_t] == b',' {
                self.rest = &self.rest[after_t + 1..];
            } else {
                self.done = true;
                return Some(Err(AuthError::InvalidSyntax));
            }
            Some(Ok(Challenge { scheme, payload: AuthPayload::Token68(tok) }))
        }
    }
    impl core::iter::FusedIterator for ChallengeIter<'_> {}

    /// Parses an RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` header into a zero-copy [`ChallengeIter`].
    #[inline] pub const fn parse_challenges(input: &[u8]) -> ChallengeIter<'_> { ChallengeIter { rest: input, started: false, done: false } }

    /// Transactionally encodes a `Basic` `Authorization` header value (`Basic <base64(user_id:password)>`) in constant time.
    pub fn encode_basic<S: ByteSink + ?Sized>(user_id: &[u8], password: &[u8], out: &mut S) -> Result<usize, AuthError> {
        bail_if!(user_id.contains(&b':'), AuthError::InvalidSyntax);
        bail_if!(user_id.iter().chain(password).any(|&b| b < 0x20 || b == 0x7F), AuthError::InvalidControlByte);
        write_atomic(out, |s| {
            s.try_extend_from_slice(b"Basic ")?;
            let total = user_id.len() + 1 + password.len();
            let byte_at = |idx: usize| -> u8 {
                if idx < user_id.len() { user_id[idx] }
                else if idx == user_id.len() { b':' }
                else { password[idx - user_id.len() - 1] }
            };
            let mut i = 0usize;
            while i < total {
                let rem = total - i;
                let b0 = byte_at(i);
                let b1 = if rem > 1 { byte_at(i + 1) } else { 0 };
                let b2 = if rem > 2 { byte_at(i + 2) } else { 0 };
                let q = [
                    ct_b64_enc(b0 >> 2),
                    ct_b64_enc(((b0 & 0x03) << 4) | (b1 >> 4)),
                    if rem > 1 { ct_b64_enc(((b1 & 0x0F) << 2) | (b2 >> 6)) } else { b'=' },
                    if rem > 2 { ct_b64_enc(b2 & 0x3F) } else { b'=' },
                ];
                s.try_extend_from_slice(&q)?;
                i += 3;
            }
            Ok(())
        })
    }

    /// Transactionally encodes a `Bearer` `Authorization` header value (`Bearer <token>`).
    #[inline]
    pub fn encode_bearer<S: ByteSink + ?Sized>(token: &[u8], out: &mut S) -> Result<usize, AuthError> {
        bail_if!(token.iter().any(|&b| is_ctl_byte(b)), AuthError::InvalidControlByte);
        ensure!(is_valid_token68(token), AuthError::InvalidToken68);
        write_atomic(out, |s| {
            s.try_extend_from_slice(b"Bearer ")?;
            s.try_extend_from_slice(token)?;
            Ok(())
        })
    }

    /// Transactionally encodes an RFC 9110 `WWW-Authenticate` / `Proxy-Authenticate` challenge with `auth-param` pairs.
    pub fn encode_challenge<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, AuthError> {
        let sb = scheme.as_bytes();
        ensure!(is_tchar(sb), AuthError::InvalidScheme);
        write_atomic(out, |s| {
            s.try_extend_from_slice(sb)?;
            for (i, &(k, v)) in params.iter().enumerate() {
                ensure!(is_tchar(k), AuthError::InvalidParam);
                bail_if!(v.iter().any(|&b| is_ctl_byte(b)), AuthError::InvalidControlByte);
                s.try_extend_from_slice(if i == 0 { b" " } else { b", " })?;
                s.try_extend_from_slice(k)?;
                s.try_extend_from_slice(b"=\"")?;
                for &b in v {
                    if b == b'"' || b == b'\\' { s.try_push(b'\\')?; }
                    s.try_push(b)?;
                }
                s.try_push(b'"')?;
            }
            Ok(())
        })
    }

    /// Transactionally encodes an RFC 9110 challenge carrying a `token68` payload.
    #[inline]
    pub fn encode_challenge_token68<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, token68: &[u8], out: &mut S) -> Result<usize, AuthError> {
        let sb = scheme.as_bytes();
        ensure!(is_tchar(sb), AuthError::InvalidScheme);
        bail_if!(token68.iter().any(|&b| is_ctl_byte(b)), AuthError::InvalidControlByte);
        ensure!(is_valid_token68(token68), AuthError::InvalidToken68);
        write_atomic(out, |s| {
            s.try_extend_from_slice(sb)?;
            s.try_push(b' ')?;
            s.try_extend_from_slice(token68)?;
            Ok(())
        })
    }
}
