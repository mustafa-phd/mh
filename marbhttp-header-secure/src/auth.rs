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
    _swar, bad_alnum_mask16, bail_if, chunk16, compact_items, doc_enum, ensure, eq_ascii_4, impl_error_display, is_ctl_byte, is_nonzero16, is_tchar, read_le_u16, read_le_u64, sink::write_atomic, skip_ows,
    swar_bad_vchar8, tchar_name_valid, trim_ows, value_control_free, ByteSink, SinkOverflow, LEN_MASK, TE_TOKEN_CHARS,
};

compact_items! {
    doc_enum! { /// Error returned when parsing, decoding, or encoding RFC 9110 authentication headers.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum AuthError {
            Empty => "Authentication header value was empty."; InvalidScheme => "Authentication scheme was empty or contained non-`tchar` bytes.";
            InvalidToken68 => "Authentication `token68` payload violated RFC 9110 §11.2 syntax."; InvalidParam => "Authentication `auth-param` violated RFC 9110 §11.2 syntax.";
            InvalidBase64 => "`Basic` base64 payload had invalid alphabet, padding, or non-canonical trailing bits."; MissingColon => "Decoded `Basic` credential payload lacked the required `:` separator.";
            InvalidControlByte => "Authentication value contained a forbidden control byte (CR, LF, NUL, or CTL)."; BufferTooSmall => "Caller output buffer or [`ByteSink`] lacked capacity.";
            InvalidSyntax => "Authentication header violated RFC 9110 §11 syntax.";
        } }
    /// O(1) ASCII case-insensitive RFC 9110 authentication scheme classification.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum AuthScheme<'a> {
        #[doc = "`Basic` (RFC 7617)."] Basic, #[doc = "`Bearer` (RFC 6750)."] Bearer,
        #[doc = "`Digest` (RFC 7616)."] Digest, #[doc = "Validated custom RFC 9110 `tchar` scheme token."] Other(&'a [u8]),
    }
    /// Single parsed RFC 9110 §11.2 `auth-param` (`name=value` or `name="value"`).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct AuthParam<'a> {
        #[doc = "Parameter name (validated `tchar` token)."] pub name: &'a [u8],
        #[doc = "Parameter value slice (enclosing quotes stripped when `quoted` is `true`)."] pub value: &'a [u8],
        #[doc = "Whether the wire value was a quoted-string."] pub quoted: bool,
    }
    /// Zero-copy fused iterator over comma-separated RFC 9110 `auth-param` pairs.
    #[derive(Clone, Copy, PartialEq, Eq)] pub struct AuthParamIter<'a> { rest: &'a [u8] }
    /// Payload accompanying an authentication scheme in credentials or challenges.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum AuthPayload<'a> {
        #[doc = "Scheme only, with no parameters or `token68`."] Empty,
        #[doc = "Single RFC 9110 `token68` value."] Token68(&'a [u8]),
        #[doc = "Comma-separated RFC 9110 `auth-param` list."] Params(AuthParamIter<'a>),
    }
    /// Parsed `Authorization` or `Proxy-Authorization` credentials (redacted in [`fmt::Debug`]).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Credentials<'a> {
        #[doc = "`Basic <token68>` raw base64 payload (decode with [`decode_basic_into`])."] Basic(&'a [u8]),
        #[doc = "`Bearer <token68>` token payload."] Bearer(&'a [u8]),
        #[doc = "`Digest` `auth-param` iterator."] Digest(AuthParamIter<'a>),
        #[doc = "Custom scheme with its validated [`AuthPayload`]."] Other { #[doc = "Validated scheme token."] scheme: &'a [u8], #[doc = "Validated credential payload."] payload: AuthPayload<'a> },
    }
    /// Decoded RFC 7617 `Basic` `(user_id, password)` pair (redacted in [`fmt::Debug`]).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct BasicCredentials<'a> { #[doc = "User identifier before the first `:`."] pub user_id: &'a [u8], #[doc = "Password slice after the first `:` (may be empty or contain `:`)."] pub password: &'a [u8] }
    /// Single parsed RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` challenge.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Challenge<'a> { #[doc = "Classified authentication scheme."] pub scheme: AuthScheme<'a>, #[doc = "Challenge payload (`Empty`, `Token68`, or `Params`)."] pub payload: AuthPayload<'a> }
    /// Zero-copy fused iterator over comma-separated RFC 9110 §11.6.1 challenges.
    #[derive(Clone, Debug)] pub struct ChallengeIter<'a> { rest: &'a [u8], started: bool, done: bool }
    impl_error_display!(AuthError {
        Empty => "empty authentication header", InvalidScheme => "invalid authentication scheme", InvalidToken68 => "invalid token68",
        InvalidParam => "invalid auth-param", InvalidBase64 => "invalid Basic base64 payload", MissingColon => "missing ':' in Basic credentials",
        InvalidControlByte => "forbidden control byte in auth header", BufferTooSmall => "output buffer too small", InvalidSyntax => "invalid authentication header syntax",
    });
    impl From<SinkOverflow> for AuthError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    impl fmt::Debug for AuthParam<'_> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("AuthParam").field("name", &self.name).field("value", &"<redacted>").field("quoted", &self.quoted).finish() } }
    impl fmt::Debug for AuthParamIter<'_> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("AuthParamIter(<redacted>)") } }
    impl fmt::Debug for AuthPayload<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match self { Self::Empty => "AuthPayload::Empty", Self::Token68(_) => "AuthPayload::Token68(<redacted>)", Self::Params(_) => "AuthPayload::Params(<redacted>)" })
        }
    }
    impl fmt::Debug for Credentials<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Basic(_) => f.write_str("Credentials::Basic(<redacted>)"), Self::Bearer(_) => f.write_str("Credentials::Bearer(<redacted>)"),
                Self::Digest(_) => f.write_str("Credentials::Digest(<redacted>)"),
                Self::Other { scheme, .. } => f.debug_struct("Credentials::Other").field("scheme", scheme).field("payload", &"<redacted>").finish(),
            }
        }
    }
    impl fmt::Debug for BasicCredentials<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("BasicCredentials").field("user_id", &"<redacted>").field("password", &"<redacted>").finish() }
    }
    const AUTH_LUT: [u8; 256] = {
        let (mut t, mut i) = ([0u8; 256], 0usize);
        while i < 256 {
            let b = i as u8;
            let ows = matches!(b, b' ' | b'\t') as u8;
            let t68 = (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')) as u8;
            t[i] = (TE_TOKEN_CHARS[i] as u8) | (ows << 1) | (((ows != 0 || b == b',') as u8) << 2) | (t68 << 3);
            i += 1;
        }
        t
    };
    #[inline(always)] fn bad_token68_body(c: &[u8; 16]) -> [u8; 16] {
        let mut r = [0u8; 16];
        for i in 0..16 { let b = c[i]; r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(12)).min(b ^ b'+').min(b ^ b'_').min(b ^ b'~'); }
        r
    }
    #[cold] #[inline(never)] fn ctl_or(s: &[u8], err: AuthError) -> AuthError { if !value_control_free(s) { AuthError::InvalidControlByte } else { err } }
    /// Returns `true` iff `s` matches RFC 9110 §11.2 `token68 = 1*(ALPHA/DIGIT/"-"/"."/"_"/"~"/"+"/"/") *"="`.
    #[inline] pub fn is_valid_token68(s: &[u8]) -> bool {
        let mut n = s.len();
        while n > 0 && s[n - 1] == b'=' { n -= 1; }
        if n == 0 { return false; }
        let body = &s[..n];
        if n >= 16 {
            let ((chunks, rem), mut acc) = (body.as_chunks::<16>(), [0u8; 16]);
            for c in chunks { let bad = bad_token68_body(c); for i in 0..16 { acc[i] |= bad[i]; } }
            if !rem.is_empty() { let bad = bad_token68_body(chunk16(body, n - 16)); for i in 0..16 { acc[i] |= bad[i]; } }
            return u128::from_ne_bytes(acc) == 0;
        }
        body.iter().all(|&b| (AUTH_LUT[b as usize] & 8) != 0)
    }
    #[inline(always)] fn scan_token(s: &[u8], mut i: usize) -> usize { while i < s.len() && (AUTH_LUT[s[i] as usize] & 1) != 0 { i += 1; } i }
    #[inline(always)] fn skip_ows_comma(s: &[u8], mut i: usize) -> usize { while i < s.len() && (AUTH_LUT[s[i] as usize] & 4) != 0 { i += 1; } i }
    #[inline(always)] fn find_byte16(c: &[u8; 16], needle: u8) -> u16 { let mut m = 0u16; for (k, &b) in c.iter().enumerate() { m |= u16::from(b == needle) << k; } m }
    #[inline(always)] fn find_quote_or_bs16(c: &[u8; 16]) -> u16 { let mut m = 0u16; for (k, &b) in c.iter().enumerate() { m |= u16::from(b == b'"' || b == b'\\') << k; } m }
    #[inline(always)] fn find_byte_fast(s: &[u8], mut i: usize, needle: u8) -> usize {
        let len = s.len();
        while i + 16 <= len { let m = find_byte16(chunk16(s, i), needle); if m != 0 { return i + m.trailing_zeros() as usize; } i += 16; }
        while i < len && s[i] != needle { i += 1; }
        i
    }
    #[inline(always)] fn scan_quoted_end_no_ctl(s: &[u8], start: usize) -> Result<usize, AuthError> {
        let (mut i, len) = (start + 1, s.len());
        while i + 16 <= len {
            let m = find_quote_or_bs16(chunk16(s, i));
            if m != 0 {
                let p = i + m.trailing_zeros() as usize;
                if s[p] == b'"' { return Ok(p + 1); }
                ensure!(p + 1 < len, AuthError::InvalidParam);
                i = p + 2; continue;
            }
            i += 16;
        }
        while i < len {
            if s[i] == b'"' { return Ok(i + 1); }
            if s[i] == b'\\' { ensure!(i + 1 < len, AuthError::InvalidParam); i += 2; } else { i += 1; }
        }
        Err(AuthError::InvalidParam)
    }
    #[inline(always)] fn scan_quoted_trusted(s: &[u8], start: usize) -> (&[u8], usize) {
        let (mut i, len) = (start + 1, s.len());
        while i + 16 <= len {
            let m = find_quote_or_bs16(chunk16(s, i));
            if m != 0 { let p = i + m.trailing_zeros() as usize; if s[p] == b'"' { return (&s[start + 1..p], p + 1); } i = p + 2; continue; }
            i += 16;
        }
        while i < len { if s[i] == b'"' { return (&s[start + 1..i], i + 1); } i += if s[i] == b'\\' { 2 } else { 1 }; }
        (&s[start + 1..], len)
    }
    #[inline(always)] fn parse_param_val(s: &[u8], vs: usize) -> Result<usize, AuthError> {
        if *s.get(vs).ok_or(AuthError::InvalidParam)? == b'"' { return scan_quoted_end_no_ctl(s, vs); }
        if vs + 16 <= s.len() {
            let c = chunk16(s, vs);
            let m = find_byte16(c, b',');
            if m != 0 { let vl = m.trailing_zeros() as usize; if vl > 0 && !is_nonzero16(bad_alnum_mask16(c, &LEN_MASK[vl])) { return Ok(vs + vl); } }
        }
        let ve = scan_token(s, vs);
        ensure!(ve > vs, AuthError::InvalidParam);
        Ok(ve)
    }
    #[inline(always)] fn scan_param_name_eq(s: &[u8], i: usize) -> Result<usize, AuthError> {
        if i + 16 <= s.len() {
            let c = chunk16(s, i);
            let m = find_byte16(c, b'=');
            if m != 0 { let nl = m.trailing_zeros() as usize; if nl > 0 && !is_nonzero16(bad_alnum_mask16(c, &LEN_MASK[nl])) { return Ok(i + nl); } }
        }
        let ne = scan_token(s, i);
        ensure!(ne > i, AuthError::InvalidParam);
        let eq = skip_ows(s, ne);
        ensure!(s.get(eq) == Some(&b'='), AuthError::InvalidParam);
        Ok(eq)
    }
    #[inline] fn validate_params_fast(s: &[u8]) -> Result<(), AuthError> {
        let (mut i, len, mut count) = (0usize, s.len(), 0usize);
        loop {
            if i < len && (AUTH_LUT[s[i] as usize] & 4) != 0 { i = skip_ows_comma(s, i + 1); }
            if i == len { break; }
            let mut vs = scan_param_name_eq(s, i)? + 1;
            if vs < len && (AUTH_LUT[s[vs] as usize] & 2) != 0 { vs = skip_ows(s, vs + 1); }
            let nx = parse_param_val(s, vs)?;
            count += 1;
            if nx == len { break; }
            if s[nx] == b',' { i = nx + 1; if i < len && s[i] == b' ' { i += 1; } continue; }
            i = skip_ows(s, nx);
            if i == len { break; }
            ensure!(s[i] == b',', AuthError::InvalidParam);
            i += 1;
        }
        ensure!(count > 0, AuthError::InvalidParam);
        Ok(())
    }
    #[inline(always)] fn classify_scheme_tchar(token: &[u8]) -> AuthScheme<'_> {
        match token.len() {
            5 if eq_ascii_4(token, 0, b"basi") && (token[4] | 0x20) == b'c' => AuthScheme::Basic,
            6 if eq_ascii_4(token, 0, b"bear") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"er") => AuthScheme::Bearer,
            6 if eq_ascii_4(token, 0, b"dige") && (read_le_u16(token, 4) | 0x2020) == u16::from_le_bytes(*b"st") => AuthScheme::Digest,
            _ => AuthScheme::Other(token),
        }
    }
    impl<'a> AuthScheme<'a> {
        /// Classifies an RFC 9110 `auth-scheme` token in O(1) time (ASCII case-insensitive).
        #[inline] pub fn parse(token: &'a [u8]) -> Result<Self, AuthError> {
            match classify_scheme_tchar(token) { Self::Other(_) => { ensure!(is_tchar(token), AuthError::InvalidScheme); Ok(Self::Other(token)) } known => Ok(known) }
        }
        /// Returns the canonical wire bytes for this scheme.
        #[inline(always)] pub const fn as_bytes(&self) -> &'a [u8] { match *self { Self::Basic => b"Basic", Self::Bearer => b"Bearer", Self::Digest => b"Digest", Self::Other(s) => s } }
    }
    impl<'a> AuthParamIter<'a> { #[inline] const fn new(rest: &'a [u8]) -> Self { Self { rest } } }
    impl<'a> Iterator for AuthParamIter<'a> {
        type Item = Result<AuthParam<'a>, AuthError>;
        #[inline(always)] fn next(&mut self) -> Option<Self::Item> {
            let (s, len, mut i) = (self.rest, self.rest.len(), 0usize);
            if i < len && s[i] == b' ' { i += 1; }
            if i < len && (AUTH_LUT[s[i] as usize] & 4) != 0 { i = skip_ows_comma(s, i + 1); }
            if i == len { self.rest = b""; return None; }
            let (ns, eq) = (i, find_byte_fast(s, i, b'='));
            let mut ne = eq;
            while ne > ns && (AUTH_LUT[s[ne - 1] as usize] & 2) != 0 { ne -= 1; }
            let mut vs = eq + 1;
            if vs < len && (AUTH_LUT[s[vs] as usize] & 2) != 0 { vs = skip_ows(s, vs + 1); }
            let (value, quoted, nx) = if vs < len && s[vs] == b'"' {
                let (v, nx) = scan_quoted_trusted(s, vs); (v, true, nx)
            } else {
                let ve = find_byte_fast(s, vs, b',');
                let mut vt = ve;
                while vt > vs && (AUTH_LUT[s[vt - 1] as usize] & 2) != 0 { vt -= 1; }
                (&s[vs..vt], false, ve)
            };
            let mut tail = nx;
            if tail < len && s[tail] != b',' { while tail < len && s[tail] != b',' { tail += 1; } }
            self.rest = if tail < len { &s[tail + 1..] } else { b"" };
            Some(Ok(AuthParam { name: &s[ns..ne], value, quoted }))
        }
    }
    impl core::iter::FusedIterator for AuthParamIter<'_> {}
    #[cold] #[inline(never)] fn parse_authorization_other(s: &[u8]) -> Result<Credentials<'_>, AuthError> {
        ensure!(value_control_free(s), AuthError::InvalidControlByte);
        let mut i = 0usize;
        while i < s.len() && (AUTH_LUT[s[i] as usize] & 2) == 0 { i += 1; }
        let scheme = AuthScheme::parse(&s[..i])?;
        let rest = if i < s.len() { ensure!(s[i] == b' ', AuthError::InvalidSyntax); let mut p = i; while p < s.len() && s[p] == b' ' { p += 1; } &s[p..] } else { b"" };
        match scheme {
            AuthScheme::Basic => { ensure!(is_valid_token68(rest), AuthError::InvalidToken68); Ok(Credentials::Basic(rest)) }
            AuthScheme::Bearer => { ensure!(is_valid_token68(rest), AuthError::InvalidToken68); Ok(Credentials::Bearer(rest)) }
            AuthScheme::Digest => { ensure!(!rest.is_empty(), AuthError::InvalidParam); validate_params_fast(rest)?; Ok(Credentials::Digest(AuthParamIter::new(rest))) }
            AuthScheme::Other(raw_scheme) => {
                let payload = if rest.is_empty() { AuthPayload::Empty } else if is_valid_token68(rest) { AuthPayload::Token68(rest) } else { validate_params_fast(rest)?; AuthPayload::Params(AuthParamIter::new(rest)) };
                Ok(Credentials::Other { scheme: raw_scheme, payload })
            }
        }
    }
    /// Parses an RFC 9110 §11.6.2 `Authorization` or `Proxy-Authorization` header value.
    #[inline] pub fn parse_authorization(input: &[u8]) -> Result<Credentials<'_>, AuthError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), AuthError::Empty);
        let n = s.len();
        if n >= 7 && s[6] == b' ' {
            let mut p = 7;
            if eq_ascii_4(s, 0, b"bear") && (read_le_u16(s, 4) | 0x2020) == u16::from_le_bytes(*b"er") {
                while p < n && s[p] == b' ' { p += 1; }
                let rest = &s[p..];
                return if is_valid_token68(rest) { Ok(Credentials::Bearer(rest)) } else { Err(ctl_or(s, AuthError::InvalidToken68)) };
            }
            if eq_ascii_4(s, 0, b"dige") && (read_le_u16(s, 4) | 0x2020) == u16::from_le_bytes(*b"st") {
                ensure!(value_control_free(s), AuthError::InvalidControlByte);
                while p < n && s[p] == b' ' { p += 1; }
                let rest = &s[p..];
                ensure!(!rest.is_empty(), AuthError::InvalidParam);
                validate_params_fast(rest)?;
                return Ok(Credentials::Digest(AuthParamIter::new(rest)));
            }
        }
        if n >= 6 && eq_ascii_4(s, 0, b"basi") && (s[4] | 0x20) == b'c' && s[5] == b' ' {
            let mut p = 6;
            while p < n && s[p] == b' ' { p += 1; }
            let rest = &s[p..];
            return if is_valid_token68(rest) { Ok(Credentials::Basic(rest)) } else { Err(ctl_or(s, AuthError::InvalidToken68)) };
        }
        parse_authorization_other(s)
    }
    #[inline(always)] pub(crate) fn ct_b64_val(b: u8) -> (u8, u8) {
        let (m_up, m_lo, m_dg, m_pl, m_sl) = (
            0u8.wrapping_sub(u8::from(b.wrapping_sub(b'A') <= 25)), 0u8.wrapping_sub(u8::from(b.wrapping_sub(b'a') <= 25)),
            0u8.wrapping_sub(u8::from(b.wrapping_sub(b'0') <= 9)), 0u8.wrapping_sub(u8::from(b == b'+')), 0u8.wrapping_sub(u8::from(b == b'/')),
        );
        ((m_up & b.wrapping_sub(b'A')) | (m_lo & b.wrapping_sub(b'a' - 26)) | (m_dg & b.wrapping_add(4)) | (m_pl & 62) | (m_sl & 63), !(m_up | m_lo | m_dg | m_pl | m_sl))
    }
    #[inline(always)] fn ct_b64_enc(v: u8) -> u8 {
        let x = v & 0x3F;
        x.wrapping_add(65).wrapping_add(0u8.wrapping_sub(u8::from(x >= 26)) & 6).wrapping_sub(0u8.wrapping_sub(u8::from(x >= 52)) & 75)
            .wrapping_sub(0u8.wrapping_sub(u8::from(x >= 62)) & 15).wrapping_add(0u8.wrapping_sub(u8::from(x == 63)) & 3)
    }
    #[inline(always)] fn decode_b64_16(inp: &[u8; 16], out: &mut [u8; 12]) -> u8 {
        let (mut v, mut e) = ([0u8; 16], [0u8; 16]);
        for i in 0..16 { (v[i], e[i]) = ct_b64_val(inp[i]); }
        for q in 0..4 {
            let (a, b, c, d) = (v[q * 4], v[q * 4 + 1], v[q * 4 + 2], v[q * 4 + 3]);
            (out[q * 3], out[q * 3 + 1], out[q * 3 + 2]) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d);
        }
        u8::from(u128::from_ne_bytes(e) != 0)
    }
    #[inline(always)] fn encode_b64_12(inp: &[u8; 12], out: &mut [u8; 16]) {
        let mut idx = [0u8; 16];
        for q in 0..4 {
            let (b0, b1, b2) = (inp[q * 3], inp[q * 3 + 1], inp[q * 3 + 2]);
            (idx[q * 4], idx[q * 4 + 1], idx[q * 4 + 2], idx[q * 4 + 3]) = (b0 >> 2, ((b0 & 3) << 4) | (b1 >> 4), ((b1 & 0xF) << 2) | (b2 >> 6), b2 & 0x3F);
        }
        for i in 0..16 { out[i] = ct_b64_enc(idx[i]); }
    }
    #[inline(always)] fn encode_b64_3(inp: &[u8; 3], out: &mut [u8; 4]) {
        let (b0, b1, b2) = (inp[0], inp[1], inp[2]);
        let idx = [b0 >> 2, ((b0 & 3) << 4) | (b1 >> 4), ((b1 & 0xF) << 2) | (b2 >> 6), b2 & 0x3F];
        for i in 0..4 { out[i] = ct_b64_enc(idx[i]); }
    }
    #[inline(always)] fn has_basic_ctl(s: &[u8]) -> bool {
        if s.len() >= 16 {
            let ((chunks, rem), mut acc) = (s.as_chunks::<16>(), [0u8; 16]);
            for c in chunks { for i in 0..16 { acc[i] |= u8::from(c[i] < 0x20 || c[i] == 0x7F); } }
            if !rem.is_empty() { let tail = chunk16(s, s.len() - 16); for i in 0..16 { acc[i] |= u8::from(tail[i] < 0x20 || tail[i] == 0x7F); } }
            return u128::from_ne_bytes(acc) != 0;
        }
        s.iter().any(|&b| b < 0x20 || b == 0x7F)
    }
    /// Constant-time RFC 7617 `Basic` base64 decoder writing into caller buffer `out` and splitting on the first `:`.
    pub fn decode_basic_into<'a>(encoded: &[u8], out: &'a mut [u8]) -> Result<BasicCredentials<'a>, AuthError> {
        let len = encoded.len();
        ensure!(len > 0 && len.is_multiple_of(4), AuthError::InvalidBase64);
        let pad = usize::from(encoded[len - 1] == b'=') + usize::from(encoded[len - 2] == b'=');
        ensure!(!(pad == 1 && encoded[len - 2] == b'='), AuthError::InvalidBase64);
        let out_len = (len / 4) * 3 - pad;
        ensure!(out.len() >= out_len, AuthError::BufferTooSmall);
        let full_quads = len / 4 - usize::from(pad > 0);
        let ((in16, in_rem), (out12, out_rem)) = (encoded[..full_quads * 4].as_chunks::<16>(), out[..full_quads * 3].as_chunks_mut::<12>());
        let mut bad = 0u8;
        for (ic, oc) in in16.iter().zip(out12.iter_mut()) { bad |= decode_b64_16(ic, oc); }
        let ((in4, _), (out3, _)) = (in_rem.as_chunks::<4>(), out_rem.as_chunks_mut::<3>());
        for (ic, oc) in in4.iter().zip(out3.iter_mut()).take(3) {
            let ((v0, e0), (v1, e1), (v2, e2), (v3, e3)) = (ct_b64_val(ic[0]), ct_b64_val(ic[1]), ct_b64_val(ic[2]), ct_b64_val(ic[3]));
            bad |= e0 | e1 | e2 | e3;
            (oc[0], oc[1], oc[2]) = ((v0 << 2) | (v1 >> 4), (v1 << 4) | (v2 >> 2), (v2 << 6) | v3);
        }
        let wi = full_quads * 3;
        if pad > 0 {
            let tail = &encoded[full_quads * 4..];
            let ((v0, e0), (v1, e1)) = (ct_b64_val(tail[0]), ct_b64_val(tail[1]));
            bad |= e0 | e1;
            out[wi] = (v0 << 2) | (v1 >> 4);
            if pad == 2 { bad |= v1 & 0x0F; } else {
                let (v2, e2) = ct_b64_val(tail[2]);
                bad |= e2 | (v2 & 0x03);
                out[wi + 1] = (v1 << 4) | (v2 >> 2);
            }
        }
        if bad != 0 { out[..out_len].fill(0); return Err(AuthError::InvalidBase64); }
        if has_basic_ctl(&out[..out_len]) { out[..out_len].fill(0); return Err(AuthError::InvalidControlByte); }
        let Some(colon) = out[..out_len].iter().position(|&b| b == b':') else { out[..out_len].fill(0); return Err(AuthError::MissingColon); };
        Ok(BasicCredentials { user_id: &out[..colon], password: &out[colon + 1..out_len] })
    }
    impl<'a> Iterator for ChallengeIter<'a> {
        type Item = Result<Challenge<'a>, AuthError>;
        fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            let first = !self.started;
            if first {
                self.started = true;
                if !value_control_free(self.rest) { self.done = true; return Some(Err(AuthError::InvalidControlByte)); }
                self.rest = trim_ows(self.rest);
            }
            let (s, len) = (self.rest, self.rest.len());
            let ss = if len > 0 && (AUTH_LUT[s[0] as usize] & 4) != 0 { skip_ows_comma(s, 1) } else { 0 };
            if ss == len { self.done = true; return if first { Some(Err(AuthError::Empty)) } else { None }; }
            let se = scan_token(s, ss);
            if se == ss { self.done = true; return Some(Err(AuthError::InvalidScheme)); }
            let scheme = classify_scheme_tchar(&s[ss..se]);
            let mut sp = se;
            while sp < len && s[sp] == b' ' { sp += 1; }
            let after_ows = if sp < len && s[sp] == b'\t' { skip_ows(s, sp + 1) } else { sp };
            if after_ows == len { (self.rest, self.done) = (b"", true); return Some(Ok(Challenge { scheme, payload: AuthPayload::Empty })); }
            if s[after_ows] == b',' { self.rest = &s[after_ows + 1..]; return Some(Ok(Challenge { scheme, payload: AuthPayload::Empty })); }
            if sp == se || after_ows != sp { self.done = true; return Some(Err(AuthError::InvalidSyntax)); }
            let after_scheme = sp;
            let probe_param = |pos: usize| -> Option<usize> {
                let mut vs = scan_param_name_eq(s, pos).ok()? + 1;
                if vs < len && (AUTH_LUT[s[vs] as usize] & 2) != 0 { vs = skip_ows(s, vs + 1); }
                matches!(s.get(vs), Some(&b) if b == b'"' || (AUTH_LUT[b as usize] & 1) != 0).then_some(vs)
            };
            if let Some(mut vs) = probe_param(after_scheme) {
                let p_start = after_scheme;
                loop {
                    let nx = match parse_param_val(s, vs) { Ok(v) => v, Err(e) => { self.done = true; return Some(Err(e)); } };
                    let after_p = if nx < len && (AUTH_LUT[s[nx] as usize] & 2) != 0 { skip_ows(s, nx + 1) } else { nx };
                    if after_p == len { (self.rest, self.done) = (b"", true); return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(&s[p_start..after_p])) })); }
                    if s[after_p] != b',' { self.done = true; return Some(Err(AuthError::InvalidSyntax)); }
                    let mut next_tok = after_p + 1;
                    if next_tok < len && s[next_tok] == b' ' { next_tok += 1; }
                    if next_tok < len && (AUTH_LUT[s[next_tok] as usize] & 4) != 0 { next_tok = skip_ows_comma(s, next_tok + 1); }
                    if next_tok == len { (self.rest, self.done) = (b"", true); return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(&s[p_start..after_p])) })); }
                    if let Some(nvs) = probe_param(next_tok) { vs = nvs; } else {
                        self.rest = &s[next_tok..];
                        return Some(Ok(Challenge { scheme, payload: AuthPayload::Params(AuthParamIter::new(&s[p_start..after_p])) }));
                    }
                }
            }
            let mut te = after_scheme;
            while te < len && (AUTH_LUT[s[te] as usize] & 4) == 0 { te += 1; }
            let tok = &s[after_scheme..te];
            if !is_valid_token68(tok) { self.done = true; return Some(Err(AuthError::InvalidToken68)); }
            let after_t = skip_ows(s, te);
            if after_t == len { (self.rest, self.done) = (b"", true); } else if s[after_t] == b',' { self.rest = &s[after_t + 1..]; } else { self.done = true; return Some(Err(AuthError::InvalidSyntax)); }
            Some(Ok(Challenge { scheme, payload: AuthPayload::Token68(tok) }))
        }
    }
    impl core::iter::FusedIterator for ChallengeIter<'_> {}
    /// Parses an RFC 9110 §11.6.1 `WWW-Authenticate` or `Proxy-Authenticate` header into a zero-copy [`ChallengeIter`].
    #[inline] pub const fn parse_challenges(input: &[u8]) -> ChallengeIter<'_> { ChallengeIter { rest: input, started: false, done: false } }
    #[inline(always)] fn encode_slice_b64<'a>(src: &'a [u8], mut dst: &mut [u8]) -> (&'a [u8], usize) {
        let ((in12, rem12), (out16, _), mut written) = (src.as_chunks::<12>(), dst.as_chunks_mut::<16>(), 0usize);
        for (ic, oc) in in12.iter().zip(out16.iter_mut()) { encode_b64_12(ic, oc); written += 16; }
        dst = &mut dst[written..];
        let ((in3, rem3), (out4, _)) = (rem12.as_chunks::<3>(), dst.as_chunks_mut::<4>());
        for (ic, oc) in in3.iter().zip(out4.iter_mut()).take(3) { encode_b64_3(ic, oc); written += 4; }
        (rem3, written)
    }
    #[inline(always)] fn encode_b64_tail(rem: &[u8], dst: &mut [u8]) {
        if !rem.is_empty() {
            let (b0, b1) = (rem[0], if rem.len() > 1 { rem[1] } else { 0 });
            (dst[0], dst[1], dst[2], dst[3]) = (ct_b64_enc(b0 >> 2), ct_b64_enc(((b0 & 3) << 4) | (b1 >> 4)), if rem.len() > 1 { ct_b64_enc((b1 & 0xF) << 2) } else { b'=' }, b'=');
        }
    }
    #[inline(always)] fn encode_basic_into(user_id: &[u8], password: &[u8], dst: &mut [u8]) {
        let total = user_id.len() + 1 + password.len();
        if total <= 60 {
            let mut raw = [0u8; 60];
            raw[..user_id.len()].copy_from_slice(user_id); raw[user_id.len()] = b':'; raw[user_id.len() + 1..total].copy_from_slice(password);
            let (rem, wi) = encode_slice_b64(&raw[..total], dst);
            encode_b64_tail(rem, &mut dst[wi..]);
            raw[..total].fill(0);
            return;
        }
        let ((u_rem, mut wi), mut bridge) = (encode_slice_b64(user_id, dst), [0u8; 3]);
        let mut blen = u_rem.len();
        bridge[..blen].copy_from_slice(u_rem); bridge[blen] = b':'; blen += 1;
        let take = (3 - blen).min(password.len());
        bridge[blen..blen + take].copy_from_slice(&password[..take]); blen += take;
        if blen == 3 {
            encode_b64_3(&bridge, (&mut dst[wi..wi + 4]).try_into().unwrap()); wi += 4;
            let (p_rem, pw) = encode_slice_b64(&password[take..], &mut dst[wi..]);
            encode_b64_tail(p_rem, &mut dst[wi + pw..]);
        } else { encode_b64_tail(&bridge[..blen], &mut dst[wi..]); }
    }
    #[cold] #[inline(never)] fn encode_basic_sink<S: ByteSink + ?Sized>(user_id: &[u8], password: &[u8], out: &mut S) -> Result<usize, AuthError> {
        let enc_len = (user_id.len() + 1 + password.len()).div_ceil(3) * 4;
        out.reserve(6 + enc_len);
        write_atomic(out, |s| {
            s.try_extend_from_slice(b"Basic ")?;
            if enc_len <= 128 { let mut tmp = [0u8; 128]; encode_basic_into(user_id, password, &mut tmp[..enc_len]); return Ok(s.try_extend_from_slice(&tmp[..enc_len])?); }
            let (mut in_buf, mut out_buf, mut fill) = ([0u8; 48], [0u8; 64], 0usize);
            for mut src in [user_id, b":".as_slice(), password] {
                while !src.is_empty() {
                    let n = (48 - fill).min(src.len());
                    in_buf[fill..fill + n].copy_from_slice(&src[..n]); fill += n; src = &src[n..];
                    if fill == 48 { encode_slice_b64(&in_buf, &mut out_buf); s.try_extend_from_slice(&out_buf)?; fill = 0; }
                }
            }
            if fill > 0 {
                let (rem, wi) = encode_slice_b64(&in_buf[..fill], &mut out_buf);
                encode_b64_tail(rem, &mut out_buf[wi..]);
                s.try_extend_from_slice(&out_buf[..wi + if rem.is_empty() { 0 } else { 4 }])?;
            }
            in_buf.fill(0); Ok(())
        })
    }
    #[inline(always)] fn check_basic_user(s: &[u8]) -> Result<(), AuthError> {
        let (mut has_col, mut has_ctl) = (false, false);
        for &b in s { has_col |= b == b':'; has_ctl |= b < 0x20 || b == 0x7F; }
        bail_if!(has_col, AuthError::InvalidSyntax); bail_if!(has_ctl, AuthError::InvalidControlByte); Ok(())
    }
    /// Transactionally encodes a `Basic` `Authorization` header value (`Basic <base64(user_id:password)>`) in constant time.
    pub fn encode_basic<S: ByteSink + ?Sized>(user_id: &[u8], password: &[u8], out: &mut S) -> Result<usize, AuthError> {
        check_basic_user(user_id)?;
        bail_if!(has_basic_ctl(password), AuthError::InvalidControlByte);
        let total = user_id.len().checked_add(1).and_then(|n| n.checked_add(password.len())).ok_or(AuthError::BufferTooSmall)?;
        let out_len = total.div_ceil(3).checked_mul(4).and_then(|n| n.checked_add(6)).ok_or(AuthError::BufferTooSmall)?;
        if let Some(dst) = out.try_claim_slice(out_len) { dst[..6].copy_from_slice(b"Basic "); encode_basic_into(user_id, password, &mut dst[6..]); return Ok(out_len); }
        encode_basic_sink(user_id, password, out)
    }
    /// Transactionally encodes a `Bearer` `Authorization` header value (`Bearer <token>`).
    #[inline] pub fn encode_bearer<S: ByteSink + ?Sized>(token: &[u8], out: &mut S) -> Result<usize, AuthError> {
        if !is_valid_token68(token) { return Err(ctl_or(token, AuthError::InvalidToken68)); }
        write_atomic(out, |s| { s.try_extend_from_slice(b"Bearer ")?; s.try_extend_from_slice(token)?; Ok(()) })
    }
    #[inline(always)] fn is_clean_quoted_fast(v: &[u8]) -> bool {
        let (mut i, len) = (0usize, v.len());
        while i + 16 <= len {
            let (c, mut bad) = (chunk16(v, i), [0u8; 16]);
            for k in 0..16 { let b = c[k]; bad[k] = u8::from(b.wrapping_sub(0x20) >= 0x5f) | u8::from(b == b'"' || b == b'\\'); }
            if u128::from_ne_bytes(bad) != 0 { return false; }
            i += 16;
        }
        if i + 8 <= len {
            let w = read_le_u64(v, i);
            if (swar_bad_vchar8(w) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b'\\')) != 0 { return false; }
            i += 8;
        }
        v[i..].iter().all(|&b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    }
    #[cold] #[inline(never)] fn encode_challenge_slow<S: ByteSink + ?Sized>(sb: &[u8], params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, AuthError> {
        write_atomic(out, |s| {
            s.try_extend_from_slice(sb)?;
            for (i, &(k, v)) in params.iter().enumerate() {
                ensure!(!k.is_empty() && tchar_name_valid(k), AuthError::InvalidParam);
                s.try_extend_from_slice(if i == 0 { b" " } else { b", " })?; s.try_extend_from_slice(k)?; s.try_extend_from_slice(b"=\"")?;
                for &b in v { bail_if!(is_ctl_byte(b), AuthError::InvalidControlByte); if b == b'"' || b == b'\\' { s.try_push(b'\\')?; } s.try_push(b)?; }
                s.try_push(b'"')?;
            }
            Ok(())
        })
    }
    /// Transactionally encodes an RFC 9110 `WWW-Authenticate` / `Proxy-Authenticate` challenge with `auth-param` pairs.
    pub fn encode_challenge<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, AuthError> {
        let sb = scheme.as_bytes();
        if let AuthScheme::Other(raw) = scheme { ensure!(is_tchar(raw), AuthError::InvalidScheme); }
        let (mut total, mut all_clean) = (sb.len(), true);
        for (i, &(k, v)) in params.iter().enumerate() {
            ensure!(!k.is_empty() && tchar_name_valid(k), AuthError::InvalidParam);
            if !is_clean_quoted_fast(v) { all_clean = false; break; }
            total = total.checked_add(if i == 0 { 4 } else { 5 }).and_then(|n| n.checked_add(k.len())).and_then(|n| n.checked_add(v.len())).ok_or(AuthError::BufferTooSmall)?;
        }
        if all_clean && let Some(dst) = out.try_claim_slice(total) {
            dst[..sb.len()].copy_from_slice(sb);
            let mut pos = sb.len();
            for (i, &(k, v)) in params.iter().enumerate() {
                if i == 0 { dst[pos] = b' '; pos += 1; } else { dst[pos..pos + 2].copy_from_slice(b", "); pos += 2; }
                dst[pos..pos + k.len()].copy_from_slice(k); pos += k.len();
                dst[pos..pos + 2].copy_from_slice(b"=\""); pos += 2;
                dst[pos..pos + v.len()].copy_from_slice(v); pos += v.len();
                dst[pos] = b'"'; pos += 1;
            }
            return Ok(total);
        }
        encode_challenge_slow(sb, params, out)
    }
    /// Transactionally encodes an RFC 9110 challenge carrying a `token68` payload.
    #[inline] pub fn encode_challenge_token68<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, token68: &[u8], out: &mut S) -> Result<usize, AuthError> {
        let sb = scheme.as_bytes();
        ensure!(is_tchar(sb), AuthError::InvalidScheme);
        if !is_valid_token68(token68) { return Err(ctl_or(token68, AuthError::InvalidToken68)); }
        write_atomic(out, |s| { s.try_extend_from_slice(sb)?; s.try_push(b' ')?; s.try_extend_from_slice(token68)?; Ok(()) })
    }
    #[inline] fn validate_raw_quoted(raw: &[u8]) -> Result<(), AuthError> {
        let mut i = 0usize;
        while i < raw.len() {
            let b = raw[i]; bail_if!(is_ctl_byte(b), AuthError::InvalidControlByte);
            if b == b'\\' { i += 1; bail_if!(is_ctl_byte(*raw.get(i).ok_or(AuthError::InvalidParam)?), AuthError::InvalidControlByte); }
            else { bail_if!(b == b'"', AuthError::InvalidParam); }
            i += 1;
        }
        Ok(())
    }
    #[inline] fn write_auth_param<S: ByteSink + ?Sized>(p: AuthParam<'_>, first: bool, out: &mut S) -> Result<(), AuthError> {
        ensure!(!p.name.is_empty() && tchar_name_valid(p.name), AuthError::InvalidParam);
        out.try_extend_from_slice(if first { b" " } else { b", " })?; out.try_extend_from_slice(p.name)?; out.try_push(b'=')?;
        if p.quoted { validate_raw_quoted(p.value)?; out.try_push(b'"')?; out.try_extend_from_slice(p.value)?; Ok(out.try_push(b'"')?) }
        else { ensure!(is_tchar(p.value), AuthError::InvalidParam); Ok(out.try_extend_from_slice(p.value)?) }
    }
    /// Unescapes a parsed RFC 9110 quoted-string inner slice (`quoted-pair`) into `out` without heap allocation.
    pub fn unescape_quoted<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, AuthError> {
        write_atomic(out, |s| {
            let mut i = 0usize;
            while i < raw.len() {
                let b = raw[i]; bail_if!(is_ctl_byte(b), AuthError::InvalidControlByte);
                if b == b'\\' { i += 1; let &c = raw.get(i).ok_or(AuthError::InvalidParam)?; bail_if!(is_ctl_byte(c), AuthError::InvalidControlByte); s.try_push(c)?; }
                else { bail_if!(b == b'"', AuthError::InvalidParam); s.try_push(b)?; }
                i += 1;
            }
            Ok(())
        })
    }
    impl AuthParam<'_> {
        /// Writes this parameter's logical value into `out`, unescaping RFC 9110 `quoted-pair` sequences when `self.quoted` is `true`.
        #[inline] pub fn unescape_value<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AuthError> {
            if self.quoted { unescape_quoted(self.value, out) } else { write_atomic(out, |s| { ensure!(is_tchar(self.value), AuthError::InvalidParam); Ok(s.try_extend_from_slice(self.value)?) }) }
        }
    }
    /// Transactionally encodes an RFC 9110 challenge from parsed [`AuthParam`] entries without double-escaping quoted values.
    pub fn encode_challenge_params<S: ByteSink + ?Sized>(scheme: AuthScheme<'_>, params: &[AuthParam<'_>], out: &mut S) -> Result<usize, AuthError> {
        let sb = scheme.as_bytes();
        if let AuthScheme::Other(raw) = scheme { ensure!(is_tchar(raw), AuthError::InvalidScheme); }
        write_atomic(out, |s| { s.try_extend_from_slice(sb)?; for (i, &p) in params.iter().enumerate() { write_auth_param(p, i == 0, s)?; } Ok(()) })
    }
    impl Challenge<'_> {
        /// Transactionally serializes this parsed [`Challenge`] into `out` without double-escaping quoted parameter values.
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, AuthError> {
            let sb = self.scheme.as_bytes();
            if let AuthScheme::Other(raw) = self.scheme { ensure!(is_tchar(raw), AuthError::InvalidScheme); }
            match self.payload {
                AuthPayload::Empty => write_atomic(out, |s| Ok(s.try_extend_from_slice(sb)?)),
                AuthPayload::Token68(tok) => encode_challenge_token68(self.scheme, tok, out),
                AuthPayload::Params(iter) => write_atomic(out, |s| { s.try_extend_from_slice(sb)?; for (i, p) in iter.enumerate() { write_auth_param(p?, i == 0, s)?; } Ok(()) }),
            }
        }
    }
}
