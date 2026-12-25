//! Zero-copy `no_std` RFC 9110 `Accept-Encoding` bitmask and `Content-Type` (`MediaType`) parsers.
//!
//! ```
//! use marbhttp_header::media::{parse_accept_encoding, parse_media_type, AcceptEncoding};
//! let ae = parse_accept_encoding(b"zstd, br;q=0.9, gzip;q=0.5, deflate;q=0").unwrap();
//! assert!(ae.zstd() && ae.br() && ae.gzip() && !ae.deflate() && ae.is_rejected(AcceptEncoding::DEFLATE));
//! let mt = parse_media_type(b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8").unwrap();
//! assert_eq!((mt.ty, mt.subtype, mt.boundary(), mt.charset()), (b"multipart".as_slice(), b"form-data".as_slice(), Some(b"----abc;123".as_slice()), Some(b"utf-8".as_slice())));
//! ```

use crate::{def_err_enum, def_items, ensure, skip_ows, skip_ows_sep, TOKEN_MAP};
use core::fmt;
use marbhttp_header_secure::{
    _swar::{eq_ascii_4, eq_ascii_8},
    trim_ows,
};

def_items! {
    def_err_enum!(
        /// Errors returned when parsing `Accept-Encoding` or `Content-Type` (`MediaType`) header values.
        pub enum MediaError {
            InvalidAcceptEncoding => "invalid Accept-Encoding header", InvalidWeight => "invalid quality weight",
            InvalidMediaType => "invalid Content-Type media-type", InvalidParameter => "invalid media-type parameter",
        }
    );
    /// Compact 2-byte zero-copy bitmask of parsed RFC 9110 §12.5.3 `Accept-Encoding` content-codings.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct AcceptEncoding { accepted: u8, rejected: u8 }
    macro_rules! ae_flag_fns {
        ($($c:ident = $bit:expr, $cdoc:literal; $fn:ident, $fdoc:literal);* $(;)?) => {
            impl AcceptEncoding {
                $(#[doc = $cdoc] pub const $c: u8 = $bit;)*
                /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value.
                #[inline] pub fn parse(input: &[u8]) -> Result<Self, MediaError> { parse_accept_encoding(input) }
                /// Returns the raw bitmask of explicitly accepted (`q > 0`) codings.
                #[inline(always)] pub const fn bits(self) -> u8 { self.accepted }
                /// Returns the raw bitmask of explicitly rejected (`q = 0`) codings.
                #[inline(always)] pub const fn rejected_bits(self) -> u8 { self.rejected }
                $(#[doc = $fdoc] #[inline(always)] pub const fn $fn(self) -> bool { (self.accepted & Self::$c) != 0 && (self.rejected & Self::$c) == 0 })*
                /// Returns `true` if any coding bit in `mask` was explicitly rejected with `q=0`.
                #[inline(always)] pub const fn is_rejected(self, mask: u8) -> bool { (self.rejected & mask) != 0 }
                /// Returns `true` if the coding(s) in `mask` are acceptable (explicitly accepted or covered by `*`, and not rejected with `q=0`).
                #[inline(always)] pub const fn accepts(self, mask: u8) -> bool { mask != 0 && (self.rejected & mask) == 0 && ((self.accepted & mask) == mask || self.wildcard()) }
                /// Returns `true` if `identity` (unencoded) is acceptable per RFC 9110 §12.5.3.
                #[inline(always)] pub const fn accepts_identity(self) -> bool {
                    if (self.rejected & Self::IDENTITY) != 0 { false } else if (self.accepted & Self::IDENTITY) != 0 { true } else { (self.rejected & Self::WILDCARD) == 0 }
                }
                /// Merges another `Accept-Encoding` header value into `self` (explicit `q=0` rejections remain fail-closed).
                #[inline] pub fn merge(&mut self, other: Self) { self.rejected |= other.rejected; self.accepted = (self.accepted | other.accepted) & !self.rejected; }
            }
        };
    }
    ae_flag_fns!(
        GZIP = 1 << 0, "Bitmask flag for `gzip` (and RFC 9110 §8.4.1.3 alias `x-gzip`)."; gzip, "Returns `true` if `gzip` (or `x-gzip`) was explicitly accepted (`q > 0`) and not rejected.";
        BR = 1 << 1, "Bitmask flag for `br` (Brotli)."; br, "Returns `true` if `br` was explicitly accepted (`q > 0`) and not rejected.";
        ZSTD = 1 << 2, "Bitmask flag for `zstd` (Zstandard)."; zstd, "Returns `true` if `zstd` was explicitly accepted (`q > 0`) and not rejected.";
        DEFLATE = 1 << 3, "Bitmask flag for `deflate`."; deflate, "Returns `true` if `deflate` was explicitly accepted (`q > 0`) and not rejected.";
        IDENTITY = 1 << 4, "Bitmask flag for `identity`."; identity, "Returns `true` if `identity` was explicitly listed with `q > 0` and not rejected.";
        WILDCARD = 1 << 5, "Bitmask flag for `*` (wildcard)."; wildcard, "Returns `true` if `*` was listed with `q > 0` and not rejected.";
    );
    #[inline(always)] fn classify_coding(tok: &[u8]) -> u8 {
        match tok.len() {
            1 if tok[0] == b'*' => AcceptEncoding::WILDCARD,
            2 if (crate::simd::read_le_u16(tok, 0) | 0x2020) == u16::from_le_bytes(*b"br") => AcceptEncoding::BR,
            4 if eq_ascii_4(tok, 0, b"gzip") => AcceptEncoding::GZIP,
            4 if eq_ascii_4(tok, 0, b"zstd") => AcceptEncoding::ZSTD,
            6 if (tok[0] | 0x20) == b'x' && tok[1] == b'-' && eq_ascii_4(tok, 2, b"gzip") => AcceptEncoding::GZIP,
            7 if eq_ascii_4(tok, 0, b"defl") && eq_ascii_4(tok, 3, b"late") => AcceptEncoding::DEFLATE,
            8 if eq_ascii_8(tok, 0, b"identity") => AcceptEncoding::IDENTITY,
            _ => 0,
        }
    }
    #[inline(always)] fn parse_qvalue(b: &[u8], mut i: usize) -> Result<(bool, usize), MediaError> {
        let len = b.len(); ensure!(i < len, MediaError::InvalidWeight);
        let first = b[i]; ensure!(first == b'0' || first == b'1', MediaError::InvalidWeight); i += 1; let mut nonzero = first == b'1';
        if i < len && b[i] == b'.' { i += 1; let lim = len.min(i + 3); while i < lim { let d = b[i].wrapping_sub(b'0'); if d > 9 { break; } else if first == b'1' { ensure!(d == 0, MediaError::InvalidWeight); } else if d != 0 { nonzero = true; } i += 1; } ensure!(i == len || !b[i].is_ascii_digit(), MediaError::InvalidWeight); }
        Ok((nonzero, i))
    }
    /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into a compact [`AcceptEncoding`] bitmask.
    pub fn parse_accept_encoding(input: &[u8]) -> Result<AcceptEncoding, MediaError> {
        let (len, mut i, mut accepted, mut rejected) = (input.len(), 0usize, 0u8, 0u8);
        while i < len {
            i = skip_ows_sep(input, i, b','); if i >= len { break; }
            let ts = i; i = crate::simd::scan_token_end(input, i); ensure!(i > ts, MediaError::InvalidAcceptEncoding);
            let (bit, mut nonzero) = (classify_coding(&input[ts..i]), true); i = skip_ows(input, i);
            if i < len && input[i] == b';' { i = skip_ows(input, i + 1); ensure!(i + 2 <= len && (input[i] | 0x20) == b'q' && input[i + 1] == b'=', MediaError::InvalidWeight); (nonzero, i) = parse_qvalue(input, i + 2)?; i = skip_ows(input, i); }
            if i < len { ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding); i += 1; }
            if bit != 0 { if nonzero { if (rejected & bit) == 0 { accepted |= bit; } } else { rejected |= bit; accepted &= !bit; } }
        }
        Ok(AcceptEncoding { accepted, rejected })
    }
    /// Unescapes RFC 9110 §5.6.4 `quoted-pair` (`\X` -> `X`) escapes in a raw quoted parameter value.
    /// Returns `Some(raw)` zero-copy when no backslash is present, or `None` if `out` is too small or `raw` ends with an unpaired `\`.
    #[inline] pub fn unescape_quoted_param<'a>(raw: &'a [u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
        let Some(mut bs) = crate::simd::find_byte_fast(raw, 0, b'\\') else { return Some(raw); };
        let (mut i, mut w, len) = (0usize, 0usize, raw.len());
        loop {
            let chunk = bs - i; if w + chunk + 1 > out.len() || bs + 1 >= len { return None; }
            if chunk > 0 { out[w..w + chunk].copy_from_slice(&raw[i..bs]); w += chunk; }
            out[w] = raw[bs + 1]; w += 1; i = bs + 2;
            let Some(next) = crate::simd::find_byte_fast(raw, i, b'\\') else { let rem = len - i; if w + rem > out.len() { return None; } else if rem > 0 { out[w..w + rem].copy_from_slice(&raw[i..]); w += rem; } return Some(&out[..w]); };
            bs = next;
        }
    }
    /// Zero-copy parsed RFC 9110 §8.3.1 `Content-Type` media-type (`type/subtype *(; param)`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct MediaType<'a> { #[doc = "Top-level media type token (e.g. `b\"text\"`, `b\"application\"`, `b\"multipart\"`)."] pub ty: &'a [u8], #[doc = "Media subtype token (e.g. `b\"html\"`, `b\"json\"`, `b\"form-data\"`)."] pub subtype: &'a [u8], params: &'a [u8], charset_sp: (u32, u32), boundary_sp: (u32, u32) }
    impl<'a> MediaType<'a> {
        /// Parses an RFC 9110 §8.3.1 `Content-Type` header value.
        #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> { parse_media_type(input) }
        /// Returns a zero-copy iterator over all `(name, value)` parameters in this media-type (surrounding `"` stripped; raw `quoted-pair` escapes preserved).
        #[inline(always)] pub const fn params(&self) -> MediaParamsIter<'a> { MediaParamsIter { rest: self.params } }
        /// Looks up the first parameter matching `name` (ASCII case-insensitive), returning the raw slice with surrounding `"` stripped (use [`Self::param_unescaped`] to unescape RFC 9110 `\"` / `\\` pairs).
        #[inline] pub fn param(&self, name: &[u8]) -> Option<&'a [u8]> { self.params().find(|&(k, _)| crate::simd::eq_ci(k, name)).map(|(_, v)| v) }
        /// Looks up the first parameter matching `name` (ASCII case-insensitive) and unescapes RFC 9110 §5.6.4 `quoted-pair` (`\"`, `\\`) escapes into `out` (zero-copy if no backslash is present).
        #[inline] pub fn param_unescaped<'b>(&self, name: &[u8], out: &'b mut [u8]) -> Option<&'b [u8]> where 'a: 'b { unescape_quoted_param(self.param(name)?, out) }
        #[inline(always)] fn cached_param(&self, (off, len): (u32, u32)) -> Option<&'a [u8]> { (off != u32::MAX).then(|| &self.params[off as usize..off as usize + len as usize]) }
        /// Returns the raw `charset` parameter value, if present.
        #[inline(always)] pub fn charset(&self) -> Option<&'a [u8]> { self.cached_param(self.charset_sp) }
        /// Returns the raw `boundary` parameter value, if present.
        #[inline(always)] pub fn boundary(&self) -> Option<&'a [u8]> { self.cached_param(self.boundary_sp) }
        /// Returns `true` if `self.ty` and `self.subtype` match `(ty, subtype)` (ASCII case-insensitive).
        #[inline] pub fn is_type(&self, ty: &[u8], subtype: &[u8]) -> bool { crate::simd::eq_ci(self.ty, ty) && crate::simd::eq_ci(self.subtype, subtype) }
    }
    #[inline(always)] fn scan_one_param(b: &[u8], mut i: usize) -> Result<(usize, usize, usize, usize), MediaError> {
        let (len, ns) = (b.len(), i); i = crate::simd::scan_token_end(b, i);
        let ne = i; ensure!(ne > ns && i + 1 < len && b[i] == b'=', MediaError::InvalidParameter); i += 1;
        if b[i] == b'"' { let end = crate::simd::scan_quoted_string_end(b, i + 1).ok_or(MediaError::InvalidParameter)?; Ok((ne, i + 1, end, end + 1)) }
        else { let vs = i; i = crate::simd::scan_token_end(b, i); ensure!(i > vs, MediaError::InvalidParameter); Ok((ne, vs, i, i)) }
    }
    /// Zero-copy iterator over validated `(name, value)` parameters of a [`MediaType`] (surrounding `"` stripped; raw `quoted-pair` escapes preserved).
    #[derive(Clone, Debug)] pub struct MediaParamsIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for MediaParamsIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (b, len) = (self.rest, self.rest.len());
            let i = skip_ows_sep(b, 0, b';');
            let Some(eq) = (i < len).then(|| crate::simd::find_byte_fast(b, i, b'=')).flatten() else { self.rest = b""; return None; };
            let vi = eq + 1; if vi >= len { self.rest = b""; return None; }
            let (val, ni) = if b[vi] == b'"' { let Some(end) = crate::simd::scan_quoted_string_end(b, vi + 1) else { self.rest = b""; return None; }; (&b[vi + 1..end], end + 1) }
            else { let ve = crate::simd::find_byte_fast(b, vi, b';').unwrap_or(len); (trim_ows(&b[vi..ve]), ve) };
            self.rest = &b[ni..]; Some((&b[i..eq], val))
        }
    }
    impl core::iter::FusedIterator for MediaParamsIter<'_> {}
    /// Parses and validates an RFC 9110 §8.3.1 `Content-Type` media-type header value.
    pub fn parse_media_type(input: &[u8]) -> Result<MediaType<'_>, MediaError> {
        let b = trim_ows(input); let len = b.len(); ensure!(len >= 3, MediaError::InvalidMediaType);
        let slash = crate::simd::scan_token_end(b, 0); ensure!(slash > 0 && slash < len && b[slash] == b'/', MediaError::InvalidMediaType);
        let (ty, sub_start) = (&b[..slash], slash + 1);
        let mut i = crate::simd::scan_token_end(b, sub_start); ensure!(i > sub_start && TOKEN_MAP[b[sub_start] as usize], MediaError::InvalidMediaType);
        let (subtype, none) = (&b[sub_start..i], (u32::MAX, 0u32)); i = skip_ows(b, i);
        if i == len { return Ok(MediaType { ty, subtype, params: b"", charset_sp: none, boundary_sp: none }); }
        ensure!(b[i] == b';', MediaError::InvalidMediaType);
        let (params_start, mut charset_sp, mut boundary_sp) = (skip_ows_sep(b, i, b';'), none, none);
        while i < len { i = skip_ows(b, i); if i >= len { break; } ensure!(b[i] == b';', MediaError::InvalidParameter); i = skip_ows(b, i + 1); if i < len && b[i] != b';' { let (ns, (ne, vs, ve, ni)) = (i, scan_one_param(b, i)?); let (k, sp) = (&b[ns..ne], ((vs - params_start) as u32, (ve - vs) as u32)); if charset_sp.0 == u32::MAX && k.len() == 7 && eq_ascii_4(k, 0, b"char") && eq_ascii_4(k, 3, b"rset") { charset_sp = sp; } else if boundary_sp.0 == u32::MAX && k.len() == 8 && eq_ascii_8(k, 0, b"boundary") { boundary_sp = sp; } i = ni; } }
        Ok(MediaType { ty, subtype, params: &b[params_start..], charset_sp, boundary_sp })
    }
}
