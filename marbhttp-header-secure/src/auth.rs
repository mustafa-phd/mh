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

use crate::{bail_if, chunk16, compact_items, doc_enum, ensure, eq_ascii_4, is_ctl_byte, read_le_u16, sink::write_atomic, trim_ows, ByteSink, SinkOverflow, TE_TOKEN_CHARS};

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
        if s.iter().any(|&b| is_ctl_byte(b)) { AuthError::InvalidControlByte } else { err }
    }

    /// Returns `true` iff `s` matches RFC 9110 §11.2 `token68 = 1*(ALPHA/DIGIT/"-"/"."/"_"/"~"/"+"/"/") *"="`.
    #[inline]
    pub fn is_valid_token68(s: &[u8]) -> bool {
        let mut n = s.len();
        while n > 0 && s[n - 1] == b'=' { n -= 1; }
        if n == 0 { return false; }
        let body = &s[..n];
        if n >= 16 {
            let (chunks, rem) = body.as_chunks::<16>();
            let mut acc = [0u8; 16];
            for c in chunks {
                let bad = bad_token68_body(c);
                for i in 0..16 { acc[i] |= bad[i]; }
            }
            if !rem.is_empty() {
                let bad = bad_token68_body(chunk16(body, n - 16));
                for i in 0..16 { acc[i] |= bad[i]; }
            }
            return u128::from_ne_bytes(acc) == 0;
        }
        body.iter().all(|&b| is_token68_body(b))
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
            match token.len() {
                5 if eq_ascii_4(token, 0, b"basi") && (token[4] | 0x20) == b'c' => Ok(Self::Basic),
                6 if eq_ascii_4(token, 0, b"bear") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"er") => Ok(Self::Bearer),
                6 if eq_ascii_4(token, 0, b"dige") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"st") => Ok(Self::Digest),
                _ => { ensure!(is_tchar(token), AuthError::InvalidScheme); Ok(Self::Other(token)) }
            }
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

    #[cold]
    #[inline(never)]
    fn parse_authorization_other(s: &[u8]) -> Result<Credentials<'_>, AuthError> {
        bail_if!(s.iter().any(|&b| is_ctl_byte(b)), AuthError::InvalidControlByte);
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

    /// Parses an RFC 9110 §11.6.2 `Authorization` or `Proxy-Authorization` header value.
    #[inline]
    pub fn parse_authorization(input: &[u8]) -> Result<Credentials<'_>, AuthError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), AuthError::Empty);
        let n = s.len();
        if n >= 7 && eq_ascii_4(s, 0, b"bear") && (read_le_u16(s, 4) | 0x2020) == u16::from_le_bytes(*b"er") && s[6] == b' ' {
            let mut p = 7;
            while p < n && s[p] == b' ' { p += 1; }
            let rest = &s[p..];
            if is_valid_token68(rest) { return Ok(Credentials::Bearer(rest)); }
            return Err(ctl_or(s, AuthError::InvalidToken68));
        }
        if n >= 6 && eq_ascii_4(s, 0, b"basi") && (s[4] | 0x20) == b'c' && s[5] == b' ' {
            let mut p = 6;
            while p < n && s[p] == b' ' { p += 1; }
            let rest = &s[p..];
            if is_valid_token68(rest) { return Ok(Credentials::Basic(rest)); }
            return Err(ctl_or(s, AuthError::InvalidToken68));
        }
        parse_authorization_other(s)
    }

    // Constant-time base64 decoding helper: pure 8-bit arithmetic/bitwise, zero secret-dependent table lookups.
    #[inline(always)]
    fn ct_b64_val(b: u8) -> (u8, u8) {
        let m_up = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'A') <= 25));
        let m_lo = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'a') <= 25));
        let m_dg = 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'0') <= 9));
        let m_pl = 0u8.wrapping_sub(u8::from(b == b'+'));
        let m_sl = 0u8.wrapping_sub(u8::from(b == b'/'));
        let val = (m_up & b.wrapping_sub(b'A'))
            | (m_lo & b.wrapping_sub(b'a' - 26))
            | (m_dg & b.wrapping_add(4))
            | (m_pl & 62)
            | (m_sl & 63);
        (val, !(m_up | m_lo | m_dg | m_pl | m_sl))
    }

    // Constant-time base64 encoding helper: pure 8-bit arithmetic/bitwise, zero secret-dependent table lookups.
    #[inline(always)]
    fn ct_b64_enc(v: u8) -> u8 {
        let x = v & 0x3F;
        x.wrapping_add(65)
            .wrapping_add(0u8.wrapping_sub(u8::from(x >= 26)) & 6)
            .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 52)) & 75)
            .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 62)) & 15)
            .wrapping_add(0u8.wrapping_sub(u8::from(x == 63)) & 3)
    }

    #[inline(always)]
    fn decode_b64_16(inp: &[u8; 16], out: &mut [u8; 12]) -> u8 {
        let (mut v, mut e) = ([0u8; 16], [0u8; 16]);
        for i in 0..16 { (v[i], e[i]) = ct_b64_val(inp[i]); }
        for q in 0..4 {
            let (a, b, c, d) = (v[q * 4], v[q * 4 + 1], v[q * 4 + 2], v[q * 4 + 3]);
            out[q * 3] = (a << 2) | (b >> 4);
            out[q * 3 + 1] = (b << 4) | (c >> 2);
            out[q * 3 + 2] = (c << 6) | d;
        }
        u8::from(u128::from_ne_bytes(e) != 0)
    }

    #[inline(always)]
    fn encode_b64_12(inp: &[u8; 12], out: &mut [u8; 16]) {
        let mut idx = [0u8; 16];
        for q in 0..4 {
            let (b0, b1, b2) = (inp[q * 3], inp[q * 3 + 1], inp[q * 3 + 2]);
            idx[q * 4] = b0 >> 2;
            idx[q * 4 + 1] = ((b0 & 0x03) << 4) | (b1 >> 4);
            idx[q * 4 + 2] = ((b1 & 0x0F) << 2) | (b2 >> 6);
            idx[q * 4 + 3] = b2 & 0x3F;
        }
        for i in 0..16 { out[i] = ct_b64_enc(idx[i]); }
    }

    #[inline(always)]
    fn encode_b64_3(inp: &[u8; 3], out: &mut [u8; 4]) {
        let (b0, b1, b2) = (inp[0], inp[1], inp[2]);
        let idx = [b0 >> 2, ((b0 & 0x03) << 4) | (b1 >> 4), ((b1 & 0x0F) << 2) | (b2 >> 6), b2 & 0x3F];
        for i in 0..4 { out[i] = ct_b64_enc(idx[i]); }
    }

    #[inline(always)]
    fn has_basic_ctl(s: &[u8]) -> bool {
        if s.len() >= 16 {
            let (chunks, rem) = s.as_chunks::<16>();
            let mut acc = [0u8; 16];
            for c in chunks {
                for i in 0..16 { acc[i] |= u8::from(c[i] < 0x20 || c[i] == 0x7F); }
            }
            if !rem.is_empty() {
                let tail = chunk16(s, s.len() - 16);
                for i in 0..16 { acc[i] |= u8::from(tail[i] < 0x20 || tail[i] == 0x7F); }
            }
            return u128::from_ne_bytes(acc) != 0;
        }
        s.iter().any(|&b| b < 0x20 || b == 0x7F)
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
        let full_quads = len / 4 - usize::from(pad > 0);
        let (full_in, full_out) = (&encoded[..full_quads * 4], &mut out[..full_quads * 3]);
        let ((in16, in_rem), (out12, out_rem)) = (full_in.as_chunks::<16>(), full_out.as_chunks_mut::<12>());
        let mut bad = 0u8;
        for (ic, oc) in in16.iter().zip(out12.iter_mut()) {
            bad |= decode_b64_16(ic, oc);
        }
        let ((in4, _), (out3, _)) = (in_rem.as_chunks::<4>(), out_rem.as_chunks_mut::<3>());
        for (ic, oc) in in4.iter().zip(out3.iter_mut()).take(3) {
            let (v0, e0) = ct_b64_val(ic[0]);
            let (v1, e1) = ct_b64_val(ic[1]);
            let (v2, e2) = ct_b64_val(ic[2]);
            let (v3, e3) = ct_b64_val(ic[3]);
            bad |= e0 | e1 | e2 | e3;
            oc[0] = (v0 << 2) | (v1 >> 4);
            oc[1] = (v1 << 4) | (v2 >> 2);
            oc[2] = (v2 << 6) | v3;
        }
        let wi = full_quads * 3;
        if pad > 0 {
            let tail = &encoded[full_quads * 4..];
            let (v0, e0) = ct_b64_val(tail[0]);
            let (v1, e1) = ct_b64_val(tail[1]);
            bad |= e0 | e1;
            if pad == 2 {
                bad |= v1 & 0x0F;
                out[wi] = (v0 << 2) | (v1 >> 4);
            } else {
                let (v2, e2) = ct_b64_val(tail[2]);
                bad |= e2 | (v2 & 0x03);
                out[wi] = (v0 << 2) | (v1 >> 4);
                out[wi + 1] = (v1 << 4) | (v2 >> 2);
            }
        }
        if bad != 0 {
            out[..out_len].fill(0);
            return Err(AuthError::InvalidBase64);
        }
        let decoded = &out[..out_len];
        if has_basic_ctl(decoded) {
            out[..out_len].fill(0);
            return Err(AuthError::InvalidControlByte);
        }
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            out[..out_len].fill(0);
            return Err(AuthError::MissingColon);
        };
        Ok(BasicCredentials { user_id: &out[..colon], password: &out[colon + 1..out_len] })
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

    #[inline(always)]
    fn encode_slice_b64<'a>(src: &'a [u8], mut dst: &mut [u8]) -> (&'a [u8], usize) {
        let mut written = 0usize;
        let (in12, rem12) = src.as_chunks::<12>();
        let (out16, _) = dst.as_chunks_mut::<16>();
        for (ic, oc) in in12.iter().zip(out16.iter_mut()) {
            encode_b64_12(ic, oc);
            written += 16;
        }
        dst = &mut dst[written..];
        let (in3, rem3) = rem12.as_chunks::<3>();
        let (out4, _) = dst.as_chunks_mut::<4>();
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
            dst[0] = ct_b64_enc(b0 >> 2);
            dst[1] = ct_b64_enc(((b0 & 0x03) << 4) | (b1 >> 4));
            dst[2] = if rem.len() > 1 { ct_b64_enc((b1 & 0x0F) << 2) } else { b'=' };
            dst[3] = b'=';
        }
    }

    #[inline(always)]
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
        let (u_rem, mut wi) = encode_slice_b64(user_id, dst);
        let mut bridge = [0u8; 3];
        let mut blen = u_rem.len();
        bridge[..blen].copy_from_slice(u_rem);
        bridge[blen] = b':';
        blen += 1;
        let take = (3 - blen).min(password.len());
        bridge[blen..blen + take].copy_from_slice(&password[..take]);
        blen += take;
        let p_rest = &password[take..];
        if blen == 3 {
            let out4: &mut [u8; 4] = (&mut dst[wi..wi + 4]).try_into().unwrap();
            encode_b64_3(&bridge, out4);
            wi += 4;
            let (p_rem, pw) = encode_slice_b64(p_rest, &mut dst[wi..]);
            encode_b64_tail(p_rem, &mut dst[wi + pw..]);
        } else {
            encode_b64_tail(&bridge[..blen], &mut dst[wi..]);
        }
    }

    #[cold]
    #[inline(never)]
    fn encode_basic_sink<S: ByteSink + ?Sized>(user_id: &[u8], password: &[u8], out: &mut S) -> Result<usize, AuthError> {
        let total = user_id.len() + 1 + password.len();
        let enc_len = total.div_ceil(3) * 4;
        out.reserve(6 + enc_len);
        write_atomic(out, |s| {
            s.try_extend_from_slice(b"Basic ")?;
            if enc_len <= 128 {
                let mut tmp = [0u8; 128];
                encode_basic_into(user_id, password, &mut tmp[..enc_len]);
                s.try_extend_from_slice(&tmp[..enc_len])?;
                return Ok(());
            }
            let (mut in_buf, mut out_buf, mut fill) = ([0u8; 48], [0u8; 64], 0usize);
            for part in [user_id, b":".as_slice(), password] {
                let mut src = part;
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
                let tail_len = wi + if rem.is_empty() { 0 } else { 4 };
                s.try_extend_from_slice(&out_buf[..tail_len])?;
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
        encode_basic_sink(user_id, password, out)
    }

    /// Transactionally encodes a `Bearer` `Authorization` header value (`Bearer <token>`).
    #[inline]
    pub fn encode_bearer<S: ByteSink + ?Sized>(token: &[u8], out: &mut S) -> Result<usize, AuthError> {
        if !is_valid_token68(token) { return Err(ctl_or(token, AuthError::InvalidToken68)); }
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
        if !is_valid_token68(token68) { return Err(ctl_or(token68, AuthError::InvalidToken68)); }
        write_atomic(out, |s| {
            s.try_extend_from_slice(sb)?;
            s.try_push(b' ')?;
            s.try_extend_from_slice(token68)?;
            Ok(())
        })
    }
}
