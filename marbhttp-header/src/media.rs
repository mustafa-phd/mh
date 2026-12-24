//! Zero-copy `no_std` RFC 9110 `Accept-Encoding` bitmask and `Content-Type` (`MediaType`) parsers.
//!
//! ```
//! use marbhttp_header::media::{parse_accept_encoding, parse_media_type, AcceptEncoding};
//! let ae = parse_accept_encoding(b"zstd, br;q=0.9, gzip;q=0.5, deflate;q=0").unwrap();
//! assert!(ae.zstd() && ae.br() && ae.gzip() && !ae.deflate() && ae.is_rejected(AcceptEncoding::DEFLATE));
//! let mt = parse_media_type(b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8").unwrap();
//! assert_eq!((mt.ty, mt.subtype, mt.boundary(), mt.charset()), (b"multipart".as_slice(), b"form-data".as_slice(), Some(b"----abc;123".as_slice()), Some(b"utf-8".as_slice())));
//! ```

use crate::{def_err_enum, def_items, ensure, TOKEN_MAP};
use core::fmt;
use marbhttp_header_secure::trim_ows;

def_items! {
    def_err_enum!(
        /// Errors returned when parsing `Accept-Encoding` or `Content-Type` (`MediaType`) header values.
        pub enum MediaError {
            InvalidAcceptEncoding => "invalid Accept-Encoding header",
            InvalidWeight => "invalid quality weight",
            InvalidMediaType => "invalid Content-Type media-type",
            InvalidParameter => "invalid media-type parameter",
        }
    );

    /// Compact 2-byte zero-copy bitmask of parsed RFC 9110 §12.5.3 `Accept-Encoding` content-codings.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct AcceptEncoding {
        accepted: u8,
        rejected: u8,
    }

    impl AcceptEncoding {
        /// Bitmask flag for `gzip` (and RFC 9110 §8.4.1.3 alias `x-gzip`).
        pub const GZIP: u8 = 1 << 0;
        /// Bitmask flag for `br` (Brotli).
        pub const BR: u8 = 1 << 1;
        /// Bitmask flag for `zstd` (Zstandard).
        pub const ZSTD: u8 = 1 << 2;
        /// Bitmask flag for `deflate`.
        pub const DEFLATE: u8 = 1 << 3;
        /// Bitmask flag for `identity`.
        pub const IDENTITY: u8 = 1 << 4;
        /// Bitmask flag for `*` (wildcard).
        pub const WILDCARD: u8 = 1 << 5;

        /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value.
        #[inline]
        pub fn parse(input: &[u8]) -> Result<Self, MediaError> {
            parse_accept_encoding(input)
        }

        /// Returns the raw bitmask of explicitly accepted (`q > 0`) codings.
        #[inline(always)]
        pub const fn bits(self) -> u8 {
            self.accepted
        }

        /// Returns the raw bitmask of explicitly rejected (`q = 0`) codings.
        #[inline(always)]
        pub const fn rejected_bits(self) -> u8 {
            self.rejected
        }

        /// Returns `true` if `gzip` (or `x-gzip`) was explicitly accepted (`q > 0`) and not rejected.
        #[inline(always)]
        pub const fn gzip(self) -> bool {
            (self.accepted & Self::GZIP) != 0 && (self.rejected & Self::GZIP) == 0
        }

        /// Returns `true` if `br` was explicitly accepted (`q > 0`) and not rejected.
        #[inline(always)]
        pub const fn br(self) -> bool {
            (self.accepted & Self::BR) != 0 && (self.rejected & Self::BR) == 0
        }

        /// Returns `true` if `zstd` was explicitly accepted (`q > 0`) and not rejected.
        #[inline(always)]
        pub const fn zstd(self) -> bool {
            (self.accepted & Self::ZSTD) != 0 && (self.rejected & Self::ZSTD) == 0
        }

        /// Returns `true` if `deflate` was explicitly accepted (`q > 0`) and not rejected.
        #[inline(always)]
        pub const fn deflate(self) -> bool {
            (self.accepted & Self::DEFLATE) != 0 && (self.rejected & Self::DEFLATE) == 0
        }

        /// Returns `true` if `identity` was explicitly listed with `q > 0` and not rejected.
        #[inline(always)]
        pub const fn identity(self) -> bool {
            (self.accepted & Self::IDENTITY) != 0 && (self.rejected & Self::IDENTITY) == 0
        }

        /// Returns `true` if `*` was listed with `q > 0` and not rejected.
        #[inline(always)]
        pub const fn wildcard(self) -> bool {
            (self.accepted & Self::WILDCARD) != 0 && (self.rejected & Self::WILDCARD) == 0
        }

        /// Returns `true` if any coding bit in `mask` was explicitly rejected with `q=0`.
        #[inline(always)]
        pub const fn is_rejected(self, mask: u8) -> bool {
            (self.rejected & mask) != 0
        }

        /// Returns `true` if the coding(s) in `mask` are acceptable (either explicitly accepted or covered by an active `*`, and not explicitly rejected with `q=0`).
        #[inline(always)]
        pub const fn accepts(self, mask: u8) -> bool {
            mask != 0
                && (self.rejected & mask) == 0
                && ((self.accepted & mask) == mask || self.wildcard())
        }

        /// Returns `true` if `identity` (unencoded) is acceptable per RFC 9110 §12.5.3.
        ///
        /// `identity` is acceptable unless explicitly rejected (`identity;q=0`) or rejected via
        /// `*;q=0` without an explicit `identity` acceptance.
        #[inline(always)]
        pub const fn accepts_identity(self) -> bool {
            if (self.rejected & Self::IDENTITY) != 0 {
                return false;
            }
            if (self.accepted & Self::IDENTITY) != 0 {
                return true;
            }
            (self.rejected & Self::WILDCARD) == 0
        }

        /// Merges another `Accept-Encoding` header value into `self` (explicit `q=0` rejections remain fail-closed).
        #[inline]
        pub fn merge(&mut self, other: Self) {
            self.rejected |= other.rejected;
            self.accepted = (self.accepted | other.accepted) & !self.rejected;
        }
    }

    #[inline(always)]
    fn classify_coding(tok: &[u8]) -> u8 {
        match tok.len() {
            1 if tok[0] == b'*' => AcceptEncoding::WILDCARD,
            2 if (crate::simd::read_le_u16(tok, 0) | 0x2020) == u16::from_le_bytes(*b"br") => {
                AcceptEncoding::BR
            }
            4 => match crate::simd::read_le_u32(tok, 0) | 0x2020_2020 {
                w if w == u32::from_le_bytes(*b"gzip") => AcceptEncoding::GZIP,
                w if w == u32::from_le_bytes(*b"zstd") => AcceptEncoding::ZSTD,
                _ => 0,
            },
            6 if (tok[0] | 0x20) == b'x'
                && tok[1] == b'-'
                && (crate::simd::read_le_u32(tok, 2) | 0x2020_2020)
                    == u32::from_le_bytes(*b"gzip") =>
            {
                AcceptEncoding::GZIP
            }
            7 if (crate::simd::read_le_u32(tok, 0) | 0x2020_2020)
                == u32::from_le_bytes(*b"defl")
                && (crate::simd::read_le_u32(tok, 3) | 0x2020_2020)
                    == u32::from_le_bytes(*b"late") =>
            {
                AcceptEncoding::DEFLATE
            }
            8 if (crate::simd::read_le_u64(tok, 0) | 0x2020_2020_2020_2020)
                == u64::from_le_bytes(*b"identity") =>
            {
                AcceptEncoding::IDENTITY
            }
            _ => 0,
        }
    }

    /// Parses RFC 9110 §12.4.2 `qvalue` at `i`, returning `(is_nonzero, next_index)`.
    #[inline(always)]
    fn parse_qvalue(b: &[u8], mut i: usize) -> Result<(bool, usize), MediaError> {
        let len = b.len();
        ensure!(i < len, MediaError::InvalidWeight);
        let first = b[i];
        ensure!(first == b'0' || first == b'1', MediaError::InvalidWeight);
        i += 1;
        let mut nonzero = first == b'1';
        if i < len && b[i] == b'.' {
            i += 1;
            let frac_start = i;
            let lim = len.min(frac_start + 3);
            while i < lim {
                let d = b[i].wrapping_sub(b'0');
                if d > 9 {
                    break;
                }
                if first == b'1' {
                    ensure!(d == 0, MediaError::InvalidWeight);
                } else if d != 0 {
                    nonzero = true;
                }
                i += 1;
            }
            ensure!(i == len || !b[i].is_ascii_digit(), MediaError::InvalidWeight);
        }
        Ok((nonzero, i))
    }

    /// Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into a compact [`AcceptEncoding`] bitmask.
    pub fn parse_accept_encoding(input: &[u8]) -> Result<AcceptEncoding, MediaError> {
        let (len, mut i) = (input.len(), 0usize);
        let (mut accepted, mut rejected) = (0u8, 0u8);
        while i < len {
            while i < len && matches!(input[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= len {
                break;
            }
            let ts = i;
            i = crate::simd::scan_token_end(input, i);
            ensure!(i > ts, MediaError::InvalidAcceptEncoding);
            let bit = classify_coding(&input[ts..i]);
            while i < len && matches!(input[i], b' ' | b'\t') {
                i += 1;
            }
            let mut nonzero = true;
            if i < len && input[i] == b';' {
                i += 1;
                while i < len && matches!(input[i], b' ' | b'\t') {
                    i += 1;
                }
                ensure!(
                    i + 2 <= len && (input[i] | 0x20) == b'q' && input[i + 1] == b'=',
                    MediaError::InvalidWeight
                );
                let (nz, ni) = parse_qvalue(input, i + 2)?;
                nonzero = nz;
                i = ni;
                while i < len && matches!(input[i], b' ' | b'\t') {
                    i += 1;
                }
            }
            if i < len {
                ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding);
                i += 1;
            }
            if bit != 0 {
                if nonzero {
                    if (rejected & bit) == 0 {
                        accepted |= bit;
                    }
                } else {
                    rejected |= bit;
                    accepted &= !bit;
                }
            }
        }
        Ok(AcceptEncoding { accepted, rejected })
    }

    /// Zero-copy parsed RFC 9110 §8.3.1 `Content-Type` media-type (`type/subtype *(; param)`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct MediaType<'a> {
        /// Top-level media type token (e.g. `b"text"`, `b"application"`, `b"multipart"`).
        pub ty: &'a [u8],
        /// Media subtype token (e.g. `b"html"`, `b"json"`, `b"form-data"`).
        pub subtype: &'a [u8],
        params: &'a [u8],
    }

    impl<'a> MediaType<'a> {
        /// Parses an RFC 9110 §8.3.1 `Content-Type` header value.
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> {
            parse_media_type(input)
        }

        /// Returns a zero-copy iterator over all `(name, value)` parameters in this media-type.
        #[inline(always)]
        pub const fn params(&self) -> MediaParamsIter<'a> {
            MediaParamsIter { rest: self.params }
        }

        /// Looks up the first parameter matching `name` (ASCII case-insensitive), unwrapping surrounding quotes if quoted.
        #[inline]
        pub fn param(&self, name: &[u8]) -> Option<&'a [u8]> {
            let nlen = name.len();
            self.params()
                .find(|&(k, _)| k.len() == nlen && crate::simd::name_eq_ci_unchecked(k, name))
                .map(|(_, v)| v)
        }

        /// Returns the `charset` parameter value, if present.
        #[inline]
        pub fn charset(&self) -> Option<&'a [u8]> {
            self.params()
                .find(|&(k, _)| {
                    k.len() == 7
                        && (crate::simd::read_le_u32(k, 0) | 0x2020_2020)
                            == u32::from_le_bytes(*b"char")
                        && (crate::simd::read_le_u32(k, 3) | 0x2020_2020)
                            == u32::from_le_bytes(*b"rset")
                })
                .map(|(_, v)| v)
        }

        /// Returns the `boundary` parameter value, if present.
        #[inline]
        pub fn boundary(&self) -> Option<&'a [u8]> {
            self.params()
                .find(|&(k, _)| {
                    k.len() == 8
                        && (crate::simd::read_le_u64(k, 0) | 0x2020_2020_2020_2020)
                            == u64::from_le_bytes(*b"boundary")
                })
                .map(|(_, v)| v)
        }

        /// Returns `true` if `self.ty` and `self.subtype` match `(ty, subtype)` (ASCII case-insensitive).
        #[inline]
        pub fn is_type(&self, ty: &[u8], subtype: &[u8]) -> bool {
            self.ty.len() == ty.len()
                && self.subtype.len() == subtype.len()
                && crate::simd::name_eq_ci_unchecked(self.ty, ty)
                && crate::simd::name_eq_ci_unchecked(self.subtype, subtype)
        }
    }

    #[inline(always)]
    fn is_qdtext(b: u8) -> bool {
        b == b'\t' || b == b' ' || b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b) || b >= 0x80
    }

    #[inline(always)]
    fn is_quoted_pair_byte(b: u8) -> bool {
        b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80
    }

    /// Scans a single RFC 9110 §5.6.6 parameter (`token "=" (token / quoted-string)`) starting at `i`.
    /// Returns `(name, value_unquoted, next_index)`.
    #[inline(always)]
    fn scan_one_param(b: &[u8], mut i: usize) -> Result<(&[u8], &[u8], usize), MediaError> {
        let len = b.len();
        let ns = i;
        i = crate::simd::scan_token_end(b, i);
        ensure!(i > ns && i < len && b[i] == b'=', MediaError::InvalidParameter);
        let name = &b[ns..i];
        i += 1;
        ensure!(i < len, MediaError::InvalidParameter);
        let val = if b[i] == b'"' {
            i += 1;
            let vs = i;
            loop {
                ensure!(i < len, MediaError::InvalidParameter);
                let c = b[i];
                if c == b'"' {
                    let slice = &b[vs..i];
                    i += 1;
                    break slice;
                }
                if c == b'\\' {
                    i += 1;
                    ensure!(i < len && is_quoted_pair_byte(b[i]), MediaError::InvalidParameter);
                    i += 1;
                } else {
                    ensure!(is_qdtext(c), MediaError::InvalidParameter);
                    i += 1;
                }
            }
        } else {
            let vs = i;
            i = crate::simd::scan_token_end(b, i);
            ensure!(i > vs, MediaError::InvalidParameter);
            &b[vs..i]
        };
        Ok((name, val, i))
    }

    /// Zero-copy iterator over validated `(name, value)` parameters of a [`MediaType`].
    ///
    /// Quoted-string parameter values are returned with their surrounding `"` stripped.
    #[derive(Clone, Debug)]
    pub struct MediaParamsIter<'a> {
        rest: &'a [u8],
    }

    impl<'a> Iterator for MediaParamsIter<'a> {
        type Item = (&'a [u8], &'a [u8]);

        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            let b = self.rest;
            let (len, mut i) = (b.len(), 0usize);
            while i < len && matches!(b[i], b' ' | b'\t' | b';') {
                i += 1;
            }
            if i >= len {
                self.rest = b"";
                return None;
            }
            match scan_one_param(b, i) {
                Ok((name, val, ni)) => {
                    self.rest = &b[ni..];
                    Some((name, val))
                }
                Err(_) => {
                    self.rest = b"";
                    None
                }
            }
        }
    }

    impl core::iter::FusedIterator for MediaParamsIter<'_> {}

    /// Parses and validates an RFC 9110 §8.3.1 `Content-Type` media-type header value.
    pub fn parse_media_type(input: &[u8]) -> Result<MediaType<'_>, MediaError> {
        let b = trim_ows(input);
        let len = b.len();
        ensure!(len >= 3, MediaError::InvalidMediaType);
        let slash = crate::simd::scan_token_end(b, 0);
        ensure!(slash > 0 && slash < len && b[slash] == b'/', MediaError::InvalidMediaType);
        let ty = &b[..slash];
        let sub_start = slash + 1;
        let mut i = crate::simd::scan_token_end(b, sub_start);
        ensure!(i > sub_start && TOKEN_MAP[b[sub_start] as usize], MediaError::InvalidMediaType);
        let subtype = &b[sub_start..i];
        while i < len && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i == len {
            return Ok(MediaType { ty, subtype, params: b"" });
        }
        ensure!(b[i] == b';', MediaError::InvalidMediaType);
        let params_start = i;
        while i < len {
            while i < len && matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= len {
                break;
            }
            ensure!(b[i] == b';', MediaError::InvalidParameter);
            i += 1;
            while i < len && matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= len || b[i] == b';' {
                continue;
            }
            let (_, _, ni) = scan_one_param(b, i)?;
            i = ni;
        }
        Ok(MediaType { ty, subtype, params: &b[params_start..] })
    }
}
