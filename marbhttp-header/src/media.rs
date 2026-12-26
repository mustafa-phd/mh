//! Zero-copy `no_std` RFC 9110 `Accept-Encoding`, `Accept`, `Accept-Language`, and `Content-Type` (`MediaType`) parsers and negotiators.
//!
//! ```
//! use marbhttp_header::media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_media_type, AcceptEncoding, ContentCoding};
//! let ae = parse_accept_encoding(b"zstd;q=0.8, br;q=0.9, gzip;q=0.5, deflate;q=0").unwrap();
//! assert!(ae.zstd() && ae.br() && ae.gzip() && !ae.deflate() && ae.is_rejected(AcceptEncoding::DEFLATE));
//! assert_eq!(ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Zstd, ContentCoding::Br]), Some(ContentCoding::Br));
//! let acc = parse_accept(b"text/html;q=0.7, application/json;q=0.9, */*;q=0.5").unwrap();
//! assert_eq!(acc.negotiate(&[b"text/html", b"application/json"]), Some(b"application/json".as_slice()));
//! let lang = parse_accept_language(b"da, en-gb;q=0.8, en;q=0.7").unwrap();
//! assert_eq!(lang.negotiate(&[b"en-US", b"en-GB"]), Some(b"en-GB".as_slice()));
//! let mt = parse_media_type(b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8").unwrap();
//! assert_eq!((mt.ty, mt.subtype, mt.boundary(), mt.charset()), (b"multipart".as_slice(), b"form-data".as_slice(), Some(b"----abc;123".as_slice()), Some(b"utf-8".as_slice())));
//! ```

use crate::{def_err_enum, def_items, ensure, skip_ows, skip_ows_sep};
use core::{fmt, mem::MaybeUninit};
use marbhttp_header_secure::{
    _swar::{eq_ascii_4, eq_ascii_8},
    trim_ows,
};

def_items! {
    def_err_enum!(#[doc = "Errors returned when parsing `Accept-Encoding`, `Accept`, `Accept-Language`, `Content-Encoding`, or `Content-Type` (`MediaType`) header values."] pub enum MediaError { InvalidAcceptEncoding => "invalid Accept-Encoding header", InvalidWeight => "invalid quality weight", InvalidMediaType => "invalid Content-Type media-type", InvalidParameter => "invalid media-type parameter", InvalidAccept => "invalid Accept header", InvalidAcceptLanguage => "invalid Accept-Language header", InvalidContentEncoding => "invalid Content-Encoding header" });
    #[doc = "Standard HTTP content-coding tokens supported by [`AcceptEncoding::negotiate`]."] #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub enum ContentCoding { #[doc = "`gzip` (and alias `x-gzip`)."] Gzip = 0, #[doc = "`br` (Brotli)."] Br = 1, #[doc = "`zstd` (Zstandard)."] Zstd = 2, #[doc = "`deflate`."] Deflate = 3, #[doc = "`identity` (unencoded)."] Identity = 4 }
    impl ContentCoding {
        #[doc = "Returns the corresponding [`AcceptEncoding`] bitmask flag."] #[inline(always)] pub const fn bit(self) -> u8 { 1u8 << (self as u8) }
        #[doc = "Returns the canonical lowercase token name."] #[inline(always)] pub const fn as_str(self) -> &'static str { match self { Self::Gzip => "gzip", Self::Br => "br", Self::Zstd => "zstd", Self::Deflate => "deflate", Self::Identity => "identity" } }
    }
    #[doc = "Compact zero-copy RFC 9110 §12.5.3 `Accept-Encoding` bitmask and fixed-point `0..=1000` quality weights."] #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)] pub struct AcceptEncoding { accepted: u8, rejected: u8, weights: [u16; 6] }
    macro_rules! ae_flag_fns {
        ($($c:ident = $bit:expr, $cdoc:literal; $fn:ident, $fdoc:literal);* $(;)?) => {
            impl AcceptEncoding {
                $(#[doc = $cdoc] pub const $c: u8 = $bit;)*
                #[doc = "Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value."] #[inline] pub fn parse(input: &[u8]) -> Result<Self, MediaError> { parse_accept_encoding(input) }
                #[doc = "Returns the raw bitmask of explicitly accepted (`q > 0`) codings."] #[inline(always)] pub const fn bits(self) -> u8 { self.accepted }
                #[doc = "Returns the raw bitmask of explicitly rejected (`q = 0`) codings."] #[inline(always)] pub const fn rejected_bits(self) -> u8 { self.rejected }
                $(#[doc = $fdoc] #[inline(always)] pub const fn $fn(self) -> bool { (self.accepted & Self::$c) != 0 && (self.rejected & Self::$c) == 0 })*
                #[doc = "Returns `true` if any coding bit in `mask` was explicitly rejected with `q=0`."] #[inline(always)] pub const fn is_rejected(self, mask: u8) -> bool { (self.rejected & mask) != 0 }
                #[doc = "Returns `true` if the coding(s) in `mask` are acceptable (explicitly accepted or covered by `*`, and not rejected with `q=0`)."] #[inline(always)] pub const fn accepts(self, mask: u8) -> bool { mask != 0 && (self.rejected & mask) == 0 && ((self.accepted & mask) == mask || self.wildcard()) }
                #[doc = "Returns `true` if `identity` (unencoded) is acceptable per RFC 9110 §12.5.3."] #[inline(always)] pub const fn accepts_identity(self) -> bool { if (self.rejected & Self::IDENTITY) != 0 { false } else if (self.accepted & Self::IDENTITY) != 0 { true } else { (self.rejected & Self::WILDCARD) == 0 } }
                #[doc = "Returns the explicit quality weight (`0..=1000`) for `coding` (`0` if rejected or not explicitly listed)."] #[inline(always)] pub const fn coding_weight(self, coding: ContentCoding) -> u16 { self.weights[coding as usize] }
                #[doc = "Returns the quality weight (`0..=1000`) for `*` (`0` if rejected or absent)."] #[inline(always)] pub const fn wildcard_weight(self) -> u16 { self.weights[5] }
                #[doc = "Selects the highest-ranked coding from `offered` per RFC 9110 §12.5.3 (honoring `q=0`, `*`, and implicit `identity` fallback, breaking ties by `offered` order)."]
                #[inline] pub fn negotiate(self, offered: &[ContentCoding]) -> Option<ContentCoding> {
                    let (mut best, mut best_rank) = (None, (0u8, 0u16)); for &c in offered {
                        let bit = c.bit();
                        let rank = if (self.rejected & bit) != 0 { (0, 0) } else if (self.accepted & bit) != 0 { (2, self.weights[c as usize]) } else if (self.rejected & Self::WILDCARD) != 0 { (0, 0) } else if (self.accepted & Self::WILDCARD) != 0 { (2, self.weights[5]) } else if matches!(c, ContentCoding::Identity) { (1, 1) } else { (0, 0) };
                        if rank > best_rank { (best_rank, best) = (rank, Some(c)); }
                    } best }
                #[doc = "Merges another `Accept-Encoding` header value into `self` (explicit `q=0` rejections remain fail-closed)."]
                #[inline] pub fn merge(&mut self, other: Self) {
                    self.rejected |= other.rejected; self.accepted = (self.accepted | other.accepted) & !self.rejected;
                    let mut i = 0; while i < 6 { self.weights[i] = if (self.rejected & (1u8 << i)) != 0 { 0 } else if other.weights[i] > self.weights[i] { other.weights[i] } else { self.weights[i] }; i += 1; }
                } } }; }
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
            1 if tok[0] == b'*' => 5, 2 if (crate::simd::read_le_u16(tok, 0) | 0x2020) == u16::from_le_bytes(*b"br") => 1,
            4 if eq_ascii_4(tok, 0, b"gzip") => 0, 4 if eq_ascii_4(tok, 0, b"zstd") => 2,
            6 if (tok[0] | 0x20) == b'x' && tok[1] == b'-' && eq_ascii_4(tok, 2, b"gzip") => 0,
            7 if eq_ascii_4(tok, 0, b"defl") && eq_ascii_4(tok, 3, b"late") => 3, 8 if eq_ascii_8(tok, 0, b"identity") => 4, _ => 0xFF, } }
    #[inline(always)] fn skip_ows_local(b: &[u8], mut i: usize) -> usize { while i < b.len() && matches!(b[i], b' ' | b'\t') { i += 1; } i }
    #[inline(always)] fn trim_ows_fast(b: &[u8]) -> &[u8] { if !b.is_empty() && b[0] > b' ' && b[b.len() - 1] > b' ' { b } else { trim_ows(b) } }
    #[inline(always)] fn parse_qvalue_at<const VALIDATE: bool>(b: &[u8], mut i: usize) -> Result<(u16, usize), MediaError> {
        let len = b.len();
        if VALIDATE { ensure!(i < len, MediaError::InvalidWeight); } else if i >= len { return Ok((0, len)); }
        let first = b[i]; if VALIDATE { ensure!(first == b'0' || first == b'1', MediaError::InvalidWeight); } i += 1;
        let mut q = if first == b'1' { 1000u16 } else { 0u16 };
        if i < len && b[i] == b'.' {
            i += 1;
            if i < len {
                let d0 = b[i].wrapping_sub(b'0');
                if d0 <= 9 {
                    if VALIDATE { ensure!(first == b'0' || d0 == 0, MediaError::InvalidWeight); }
                    q += (d0 as u16) * 100; i += 1;
                    if i < len {
                        let d1 = b[i].wrapping_sub(b'0');
                        if d1 <= 9 {
                            if VALIDATE { ensure!(first == b'0' || d1 == 0, MediaError::InvalidWeight); }
                            q += (d1 as u16) * 10; i += 1;
                            if i < len {
                                let d2 = b[i].wrapping_sub(b'0');
                                if d2 <= 9 {
                                    if VALIDATE { ensure!(first == b'0' || d2 == 0, MediaError::InvalidWeight); }
                                    q += d2 as u16; i += 1;
                                }
                            }
                        }
                    }
                }
            }
            if VALIDATE { ensure!(i == len || !b[i].is_ascii_digit(), MediaError::InvalidWeight); }
        } Ok((q, i)) }
    #[doc = "Parses an RFC 9110 §12.4.2 quality value (`0`..=`1.000`) into an exact fixed-point `u16` in `0..=1000`."] #[inline] pub fn parse_qvalue(input: &[u8]) -> Option<u16> { let b = trim_ows(input); let (q, end) = parse_qvalue_at::<true>(b, 0).ok()?; (end == b.len()).then_some(q) }
    #[inline(always)] fn parse_weight_param<const VALIDATE: bool>(b: &[u8], i: usize) -> Result<(u16, usize), MediaError> { let i = skip_ows_local(b, i); if VALIDATE { ensure!(i + 2 <= b.len() && (b[i] | 0x20) == b'q' && b[i + 1] == b'=', MediaError::InvalidWeight); } parse_qvalue_at::<VALIDATE>(b, i + 2) }
    #[doc = "Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into a compact weighted [`AcceptEncoding`]."] pub fn parse_accept_encoding(input: &[u8]) -> Result<AcceptEncoding, MediaError> {
        let (len, mut i, mut accepted, mut rejected, mut weights) = (input.len(), 0usize, 0u8, 0u8, [0u16; 6]); while i < len {
            i = skip_ows_sep(input, i, b','); if i >= len { break; }
            let ts = i; i = crate::simd::scan_token_end(input, i); ensure!(i > ts, MediaError::InvalidAcceptEncoding);
            let (idx, mut q) = (classify_coding(&input[ts..i]), 1000u16); i = skip_ows(input, i);
            if i < len && input[i] == b';' { (q, i) = parse_weight_param::<true>(input, i + 1)?; i = skip_ows(input, i); }
            if i < len { ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding); i += 1; }
            if idx < 6 { let bit = 1u8 << idx; if q > 0 { if (rejected & bit) == 0 { accepted |= bit; if q > weights[idx as usize] { weights[idx as usize] = q; } } } else { rejected |= bit; accepted &= !bit; weights[idx as usize] = 0; } }
        } Ok(AcceptEncoding { accepted, rejected, weights }) }
    #[doc = "Unescapes RFC 9110 §5.6.4 `quoted-pair` (`\\X` -> `X`) escapes in a raw quoted parameter value, returning `Some(raw)` zero-copy when no backslash is present."] #[inline] pub fn unescape_quoted_param<'a>(raw: &'a [u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
        let Some(mut bs) = crate::simd::find_byte_fast(raw, 0, b'\\') else { return Some(raw); };
        let (mut i, mut w) = (0usize, 0usize); loop {
            let chunk = bs - i; let &esc = raw.get(bs + 1)?;
            out.get_mut(w..w + chunk)?.copy_from_slice(&raw[i..bs]); w += chunk; *out.get_mut(w)? = esc; w += 1; i = bs + 2;
            let Some(next) = crate::simd::find_byte_fast(raw, i, b'\\') else { let rem = raw.len() - i; out.get_mut(w..w + rem)?.copy_from_slice(&raw[i..]); return Some(&out[..w + rem]); };
            bs = next; } }
    #[doc = "Zero-copy parsed RFC 9110 §8.3.1 `Content-Type` media-type (`type/subtype *(; param)`)."] #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct MediaType<'a> { #[doc = "Top-level media type token (e.g. `b\"text\"`, `b\"application\"`, `b\"multipart\"`)."] pub ty: &'a [u8], #[doc = "Media subtype token (e.g. `b\"html\"`, `b\"json\"`, `b\"form-data\"`)."] pub subtype: &'a [u8], params: &'a [u8], charset_sp: (u32, u32), boundary_sp: (u32, u32) }
    impl<'a> MediaType<'a> {
        #[doc = "`text/plain`"] pub const TEXT_PLAIN: MediaType<'static> = MediaType::new(b"text", b"plain");
        #[doc = "`text/html`"] pub const TEXT_HTML: MediaType<'static> = MediaType::new(b"text", b"html");
        #[doc = "`text/css`"] pub const TEXT_CSS: MediaType<'static> = MediaType::new(b"text", b"css");
        #[doc = "`text/event-stream`"] pub const TEXT_EVENT_STREAM: MediaType<'static> = MediaType::new(b"text", b"event-stream");
        #[doc = "`application/json`"] pub const APPLICATION_JSON: MediaType<'static> = MediaType::new(b"application", b"json");
        #[doc = "`application/octet-stream`"] pub const APPLICATION_OCTET_STREAM: MediaType<'static> = MediaType::new(b"application", b"octet-stream");
        #[doc = "`application/x-www-form-urlencoded`"] pub const APPLICATION_FORM_URLENCODED: MediaType<'static> = MediaType::new(b"application", b"x-www-form-urlencoded");
        #[doc = "`multipart/form-data`"] pub const MULTIPART_FORM_DATA: MediaType<'static> = MediaType::new(b"multipart", b"form-data");
        #[doc = "`application/javascript`"] pub const APPLICATION_JAVASCRIPT: MediaType<'static> = MediaType::new(b"application", b"javascript");
        #[doc = "`image/png`"] pub const IMAGE_PNG: MediaType<'static> = MediaType::new(b"image", b"png");
        #[doc = "`image/svg+xml`"] pub const IMAGE_SVG: MediaType<'static> = MediaType::new(b"image", b"svg+xml");
        #[doc = "Constructs a parameter-free [`MediaType`] from `ty` and `subtype` token slices."] #[inline(always)] pub const fn new(ty: &'a [u8], subtype: &'a [u8]) -> Self { Self { ty, subtype, params: b"", charset_sp: (u32::MAX, 0), boundary_sp: (u32::MAX, 0) } }
        #[doc = "Parses an RFC 9110 §8.3.1 `Content-Type` header value."] #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> { parse_media_type(input) }
        #[doc = "Returns a zero-copy iterator over all `(name, value)` parameters in this media-type (surrounding `\"` stripped; raw `quoted-pair` escapes preserved)."] #[inline(always)] pub const fn params(&self) -> MediaParamsIter<'a> { MediaParamsIter { rest: self.params } }
        #[doc = "Looks up the first parameter matching `name` (ASCII case-insensitive), returning the raw slice with surrounding `\"` stripped (use [`Self::param_unescaped`] to unescape RFC 9110 `\\\"` / `\\\\` pairs)."] #[inline] pub fn param(&self, name: &[u8]) -> Option<&'a [u8]> { self.params().find(|&(k, _)| crate::simd::eq_ci(k, name)).map(|(_, v)| v) }
        #[doc = "Looks up the first parameter matching `name` (ASCII case-insensitive) and unescapes RFC 9110 §5.6.4 `quoted-pair` (`\\\"`, `\\\\`) escapes into `out` (zero-copy if no backslash is present)."] #[inline] pub fn param_unescaped<'b>(&self, name: &[u8], out: &'b mut [u8]) -> Option<&'b [u8]> where 'a: 'b { unescape_quoted_param(self.param(name)?, out) }
        #[inline(always)] fn cached_param(&self, (off, len): (u32, u32)) -> Option<&'a [u8]> { (off != u32::MAX).then(|| &self.params[off as usize..off as usize + len as usize]) }
        #[doc = "Returns the raw `charset` parameter value, if present."] #[inline(always)] pub fn charset(&self) -> Option<&'a [u8]> { self.cached_param(self.charset_sp) }
        #[doc = "Returns the raw `boundary` parameter value, if present."] #[inline(always)] pub fn boundary(&self) -> Option<&'a [u8]> { self.cached_param(self.boundary_sp) }
        #[doc = "Returns `true` if `self.ty` and `self.subtype` match `(ty, subtype)` (ASCII case-insensitive)."] #[inline] pub fn is_type(&self, ty: &[u8], subtype: &[u8]) -> bool { crate::simd::eq_ci(self.ty, ty) && crate::simd::eq_ci(self.subtype, subtype) }
        #[doc = "Formats this `MediaType` (including parameters) into `dst` without allocation, returning `None` if `dst` is too small."] #[inline] pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
            let mut pos = 0usize;
            dst.get_mut(..self.ty.len())?.copy_from_slice(self.ty); pos += self.ty.len();
            *dst.get_mut(pos)? = b'/'; pos += 1;
            dst.get_mut(pos..pos + self.subtype.len())?.copy_from_slice(self.subtype); pos += self.subtype.len();
            for (k, v) in self.params() {
                dst.get_mut(pos..pos + 2)?.copy_from_slice(b"; "); pos += 2;
                dst.get_mut(pos..pos + k.len())?.copy_from_slice(k); pos += k.len();
                *dst.get_mut(pos)? = b'='; pos += 1;
                let is_tok = !v.is_empty() && crate::simd::scan_token_end(v, 0) == v.len();
                if is_tok {
                    dst.get_mut(pos..pos + v.len())?.copy_from_slice(v); pos += v.len();
                } else {
                    *dst.get_mut(pos)? = b'"'; pos += 1;
                    dst.get_mut(pos..pos + v.len())?.copy_from_slice(v); pos += v.len();
                    *dst.get_mut(pos)? = b'"'; pos += 1;
                }
            }
            Some(pos) }
    }
    impl fmt::Display for MediaType<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(core::str::from_utf8(self.ty).map_err(|_| fmt::Error)?)?;
            f.write_str("/")?;
            f.write_str(core::str::from_utf8(self.subtype).map_err(|_| fmt::Error)?)?;
            for (k, v) in self.params() {
                f.write_str("; ")?;
                f.write_str(core::str::from_utf8(k).map_err(|_| fmt::Error)?)?;
                f.write_str("=")?;
                let is_tok = !v.is_empty() && crate::simd::scan_token_end(v, 0) == v.len();
                let vs = core::str::from_utf8(v).map_err(|_| fmt::Error)?;
                if is_tok { f.write_str(vs)?; } else { f.write_str("\"")?; f.write_str(vs)?; f.write_str("\"")?; }
            }
            Ok(()) } }
    #[doc = "`text/plain` media type constant."] pub const TEXT_PLAIN: MediaType<'static> = MediaType::TEXT_PLAIN;
    #[doc = "`text/html` media type constant."] pub const TEXT_HTML: MediaType<'static> = MediaType::TEXT_HTML;
    #[doc = "`text/css` media type constant."] pub const TEXT_CSS: MediaType<'static> = MediaType::TEXT_CSS;
    #[doc = "`text/event-stream` media type constant."] pub const TEXT_EVENT_STREAM: MediaType<'static> = MediaType::TEXT_EVENT_STREAM;
    #[doc = "`application/json` media type constant."] pub const APPLICATION_JSON: MediaType<'static> = MediaType::APPLICATION_JSON;
    #[doc = "`application/octet-stream` media type constant."] pub const APPLICATION_OCTET_STREAM: MediaType<'static> = MediaType::APPLICATION_OCTET_STREAM;
    #[doc = "`application/x-www-form-urlencoded` media type constant."] pub const APPLICATION_FORM_URLENCODED: MediaType<'static> = MediaType::APPLICATION_FORM_URLENCODED;
    #[doc = "`multipart/form-data` media type constant."] pub const MULTIPART_FORM_DATA: MediaType<'static> = MediaType::MULTIPART_FORM_DATA;
    #[doc = "`application/javascript` media type constant."] pub const APPLICATION_JAVASCRIPT: MediaType<'static> = MediaType::APPLICATION_JAVASCRIPT;
    #[doc = "`image/png` media type constant."] pub const IMAGE_PNG: MediaType<'static> = MediaType::IMAGE_PNG;
    #[doc = "`image/svg+xml` media type constant."] pub const IMAGE_SVG: MediaType<'static> = MediaType::IMAGE_SVG;
    #[inline(always)] fn scan_one_param(b: &[u8], mut i: usize) -> Result<(usize, usize, usize, usize), MediaError> {
        let (len, ns) = (b.len(), i); i = crate::simd::scan_token_end(b, i);
        let ne = i; ensure!(ne > ns && i + 1 < len && b[i] == b'=', MediaError::InvalidParameter); i += 1;
        if b[i] == b'"' { let end = crate::simd::scan_quoted_string_end(b, i + 1).ok_or(MediaError::InvalidParameter)?; Ok((ne, i + 1, end, end + 1)) }
        else { let vs = i; i = crate::simd::scan_token_end(b, i); ensure!(i > vs, MediaError::InvalidParameter); Ok((ne, vs, i, i)) } }
    #[doc = "Zero-copy iterator over validated `(name, value)` parameters of a [`MediaType`] or [`MediaRange`] (surrounding `\"` stripped; raw `quoted-pair` escapes preserved)."] #[derive(Clone, Debug)] pub struct MediaParamsIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for MediaParamsIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (b, i) = (self.rest, skip_ows_sep(self.rest, 0, b';'));
            if i >= b.len() { self.rest = b""; return None; }
            let Ok((ne, vs, ve, ni)) = scan_one_param(b, i) else { self.rest = b""; return None; };
            self.rest = &b[ni..]; Some((&b[i..ne], &b[vs..ve])) } }
    impl core::iter::FusedIterator for MediaParamsIter<'_> {}
    #[derive(Copy, Clone)] struct MediaCand<'a> { ty: &'a [u8], subtype: &'a [u8], params: &'a [u8] }
    #[inline(always)] fn scan_tok_short(b: &[u8], mut i: usize) -> usize { while i < b.len() && crate::TOKEN_MAP[b[i] as usize] { i += 1; } i }
    #[inline] fn parse_media_inner<const EXTRACT_META: bool>(input: &[u8]) -> Result<MediaType<'_>, MediaError> {
        let b = trim_ows_fast(input); let len = b.len(); ensure!(len >= 3, MediaError::InvalidMediaType);
        let slash = crate::simd::scan_token_end(b, 0); ensure!(slash > 0 && slash < len && b[slash] == b'/', MediaError::InvalidMediaType);
        let (ty, sub_start) = (&b[..slash], slash + 1);
        let mut i = crate::simd::scan_token_end(b, sub_start); ensure!(i > sub_start, MediaError::InvalidMediaType);
        let (subtype, none) = (&b[sub_start..i], (u32::MAX, 0u32)); i = skip_ows_local(b, i);
        if i == len { return Ok(MediaType { ty, subtype, params: b"", charset_sp: none, boundary_sp: none }); } ensure!(b[i] == b';', MediaError::InvalidMediaType);
        let (params_start, mut charset_sp, mut boundary_sp) = (skip_ows_sep(b, i, b';'), none, none);
        while i < len {
            i = skip_ows_local(b, i); if i >= len { break; } ensure!(b[i] == b';', MediaError::InvalidParameter); i = skip_ows_local(b, i + 1);
            if i < len && b[i] != b';' {
                let ns = i;
                let ne = scan_tok_short(b, ns); ensure!(ne > ns && ne + 1 < len && b[ne] == b'=', MediaError::InvalidParameter);
                let (vs, ve, ni) = if b[ne + 1] == b'"' { let end = crate::simd::scan_quoted_string_end(b, ne + 2).ok_or(MediaError::InvalidParameter)?; (ne + 2, end, end + 1) }
                else { let e = scan_tok_short(b, ne + 1); ensure!(e > ne + 1, MediaError::InvalidParameter); (ne + 1, e, e) };
                if EXTRACT_META {
                    let (k, sp) = (&b[ns..ne], ((vs - params_start) as u32, (ve - vs) as u32));
                    if charset_sp.0 == u32::MAX && k.len() == 7 && eq_ascii_4(k, 0, b"char") && eq_ascii_4(k, 3, b"rset") { charset_sp = sp; }
                    else if boundary_sp.0 == u32::MAX && k.len() == 8 && eq_ascii_8(k, 0, b"boundary") { boundary_sp = sp; }
                }
                i = ni;
            }
        }
        Ok(MediaType { ty, subtype, params: &b[params_start..], charset_sp, boundary_sp }) }
    #[doc = "Parses and validates an RFC 9110 §8.3.1 `Content-Type` media-type header value."] pub fn parse_media_type(input: &[u8]) -> Result<MediaType<'_>, MediaError> { parse_media_inner::<true>(input) }
    #[inline] fn parse_media_cand(input: &[u8]) -> Option<MediaCand<'_>> { parse_media_inner::<false>(input).ok().map(|m| MediaCand { ty: m.ty, subtype: m.subtype, params: m.params }) }
    #[inline(always)] fn skip_one_param_trusted(b: &[u8], mut i: usize) -> usize {
        let len = b.len(); while i < len && b[i] != b'=' { i += 1; } if i >= len { return len; } i += 1;
        if i < len && b[i] == b'"' {
            i += 1; while i < len { let c = b[i]; i += 1; if c == b'"' { break; } else if c == b'\\' && i < len { i += 1; } } i
        } else { while i < len && b[i] > b' ' && b[i] != b',' && b[i] != b';' { i += 1; } i } }
    #[inline(always)] fn scan_media_range<const VALIDATE: bool>(b: &[u8], mut i: usize) -> Result<(MediaRange<'_>, usize), MediaError> {
        let (len, ts) = (b.len(), i);
        let slash = if VALIDATE { let s = crate::simd::scan_token_end(b, ts); ensure!(s > ts && s < len && b[s] == b'/', MediaError::InvalidAccept); s }
        else { let mut s = ts; while s < len && b[s] != b'/' { s += 1; } if s >= len { return Err(MediaError::InvalidAccept); } s };
        let (ty, ss) = (&b[ts..slash], slash + 1);
        i = if VALIDATE { let e = crate::simd::scan_token_end(b, ss); ensure!(e > ss, MediaError::InvalidAccept); e }
        else { let mut p = ss; while p < len && b[p] > b' ' && b[p] != b',' && b[p] != b';' { p += 1; } p };
        let subtype = &b[ss..i]; if VALIDATE { ensure!(ty != b"*" || subtype == b"*", MediaError::InvalidAccept); }
        let (mut q, mut saw_q, mut p_start, mut p_end, mut p_cnt) = (1000u16, false, i, i, 0u16); loop {
            i = skip_ows_local(b, i); if i >= len || b[i] == b',' { break; } else if VALIDATE { ensure!(b[i] == b';', MediaError::InvalidAccept); }
            i = skip_ows_local(b, i + 1); if VALIDATE { ensure!(i < len, MediaError::InvalidParameter); } else if i >= len { break; }
            if i + 1 < len && (b[i] | 0x20) == b'q' && b[i + 1] == b'=' { if VALIDATE { ensure!(!saw_q, MediaError::InvalidWeight); } (q, i) = parse_qvalue_at::<VALIDATE>(b, i + 2)?; saw_q = true; }
            else { let ni = if VALIDATE { scan_one_param(b, i)?.3 } else { skip_one_param_trusted(b, i) }; if !saw_q { if p_cnt == 0 { p_start = i; } p_end = ni; p_cnt = p_cnt.saturating_add(1); } i = ni; }
        }
        if i < len { i += 1; } let base: u16 = if ty == b"*" { 0 } else if subtype == b"*" { 1 } else { 2 };
        Ok((MediaRange { ty, subtype, q, params: if p_cnt > 0 { &b[p_start..p_end] } else { b"" }, specificity: (base << 8) | p_cnt.min(255) }, i)) }
    #[doc = "Single zero-copy media-range item from an RFC 9110 §12.5.1 `Accept` header."] #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct MediaRange<'a> { #[doc = "Media type token or `b\"*\"`."] pub ty: &'a [u8], #[doc = "Media subtype token or `b\"*\"`."] pub subtype: &'a [u8], #[doc = "Fixed-point quality weight in `0..=1000`."] pub q: u16, params: &'a [u8], specificity: u16 }
    #[cold] #[inline(never)] fn match_params_slow(range_params: &[u8], cand_params: &[u8]) -> bool {
        let (mut cached, mut cn, mut cand_it) = ([([].as_slice(), [].as_slice()); 8], 0usize, MediaParamsIter { rest: cand_params });
        while cn < cached.len() { if let Some(kv) = cand_it.next() { cached[cn] = kv; cn += 1; } else { break; } }
        let tail = cand_it.rest;
        (MediaParamsIter { rest: range_params }).all(|(k, v)| {
            if let Some(&(_, ov)) = cached[..cn].iter().find(|&&(ck, _)| crate::simd::eq_ci(ck, k)) { ov == v }
            else if !tail.is_empty() { (MediaParamsIter { rest: tail }).find(|&(ck, _)| crate::simd::eq_ci(ck, k)).is_some_and(|(_, ov)| ov == v) }
            else { false }
        }) }
    impl<'a> MediaRange<'a> {
        #[doc = "Returns a zero-copy iterator over media-range parameters preceding `;q=`."] #[inline(always)] pub const fn params(&self) -> MediaParamsIter<'a> { MediaParamsIter { rest: self.params } }
        #[doc = "Returns RFC 9110 §12.5.1 specificity score (`type/subtype;params` > `type/subtype` > `type/*` > `*/*`)."] #[inline(always)] pub const fn specificity(&self) -> u16 { self.specificity }
        #[inline(always)] fn matches_params(&self, cand_params: &[u8]) -> bool {
            if self.params.is_empty() { true } else if cand_params.is_empty() { false } else if self.params == cand_params { true } else { match_params_slow(self.params, cand_params) } }
        #[inline(always)] fn matches_cand(&self, mt: &MediaCand<'_>) -> bool {
            if self.ty != b"*" && !crate::simd::eq_ci(self.ty, mt.ty) { return false; }
            if self.subtype != b"*" && !crate::simd::eq_ci(self.subtype, mt.subtype) { return false; }
            self.matches_params(mt.params) } }
    #[inline(always)] const fn is_dominated(sc: (u32, u16), rsp: u32, rq: u16) -> bool { sc.0 > rsp || (sc.0 == rsp && (sc.1 == u16::MAX || (rq != 0 && sc.1 >= rq))) }
    #[inline(always)] fn parse_chunk<'b, P: Copy>(chunk: &[&'b [u8]], parse: &mut impl FnMut(&'b [u8]) -> Option<P>, parsed: &mut [MaybeUninit<P>; 32], orig: &mut [MaybeUninit<u8>; 32], scores: &mut [MaybeUninit<(u32, u16)>; 32]) -> usize {
        let mut n = 0usize;
        for (i, &c) in chunk.iter().enumerate() { if let Some(p) = parse(c) { parsed[n].write(p); orig[n].write(i as u8); scores[n].write((0, 0)); n += 1; } }
        n }
    #[inline(always)] fn pick_best<'b>(chunk: &[&'b [u8]], orig: &[u8], scores: &[(u32, u16)], best: &mut Option<&'b [u8]>, bsc: &mut (u16, u32)) {
        for (&idx, &(sp, q)) in orig.iter().zip(scores.iter()) {
            if sp != 0 && q != 0 && q != u16::MAX {
                let sc = (q, sp);
                if sc > *bsc { (*bsc, *best) = (sc, Some(chunk[idx as usize])); }
            }
        } }
    #[inline] fn negotiate_core<'b, P: Copy, R: Copy, I: Iterator<Item = R> + Clone>(offered: &[&'b [u8]], mut ranges_iter: I, mut parse: impl FnMut(&'b [u8]) -> Option<P>, mut score_range: impl FnMut(&R, &[P], &mut [(u32, u16)])) -> Option<&'b [u8]> {
        if offered.is_empty() { return None; }
        let mut parsed = [const { MaybeUninit::<P>::uninit() }; 32];
        let mut orig = [const { MaybeUninit::<u8>::uninit() }; 32];
        let mut scores = [const { MaybeUninit::<(u32, u16)>::uninit() }; 32];
        let (mut best, mut bsc) = (None, (0u16, 0u32));
        if offered.len() <= 32 {
            let n = parse_chunk(offered, &mut parse, &mut parsed, &mut orig, &mut scores); if n == 0 { return None; }
            // SAFETY: `parse_chunk` initialized the first `n <= 32` elements of `parsed`, `orig`, and `scores`.
            let (ps, os, ss) = unsafe { (crate::simd::assume_init_slice(&parsed, n), crate::simd::assume_init_slice(&orig, n), crate::simd::assume_init_slice_mut(&mut scores, n)) };
            for item in ranges_iter { score_range(&item, ps, ss); }
            pick_best(offered, os, ss, &mut best, &mut bsc); return best;
        }
        let mut cached = [const { MaybeUninit::<R>::uninit() }; 64]; let mut cached_len = 0usize;
        while cached_len < cached.len() { if let Some(r) = ranges_iter.next() { cached[cached_len].write(r); cached_len += 1; } else { break; } }
        // SAFETY: the loop above initialized the first `cached_len <= 64` elements of `cached`.
        let cached_slice = unsafe { crate::simd::assume_init_slice(&cached, cached_len) };
        let has_tail = cached_len == cached.len() && ranges_iter.clone().next().is_some();
        for chunk in offered.chunks(32) {
            let n = parse_chunk(chunk, &mut parse, &mut parsed, &mut orig, &mut scores); if n == 0 { continue; }
            // SAFETY: `parse_chunk` initialized the first `n <= 32` elements of `parsed`, `orig`, and `scores`.
            let (ps, os, ss) = unsafe { (crate::simd::assume_init_slice(&parsed, n), crate::simd::assume_init_slice(&orig, n), crate::simd::assume_init_slice_mut(&mut scores, n)) };
            for item in cached_slice { score_range(item, ps, ss); }
            if has_tail { for item in ranges_iter.clone() { score_range(&item, ps, ss); } }
            pick_best(chunk, os, ss, &mut best, &mut bsc);
        }
        best }
    #[inline(always)] fn score_media_range(mr: &MediaRange<'_>, cands: &[MediaCand<'_>], scores: &mut [(u32, u16)]) {
        let (rsp, rq) = (mr.specificity as u32 + 1, mr.q);
        let new_q = if rq == 0 { u16::MAX } else { rq };
        match (mr.specificity >> 8, mr.params.is_empty()) {
            (0, true) => { for sc in scores.iter_mut() { if !is_dominated(*sc, rsp, rq) { *sc = (rsp, new_q); } } }
            (0, false) => { for (c, sc) in cands.iter().zip(scores.iter_mut()) { if !is_dominated(*sc, rsp, rq) && mr.matches_params(c.params) { *sc = (rsp, new_q); } } }
            (1, true) => {
                let (tl, t0) = (mr.ty.len(), mr.ty[0] | 0x20);
                for (c, sc) in cands.iter().zip(scores.iter_mut()) { if !is_dominated(*sc, rsp, rq) && c.ty.len() == tl && (c.ty[0] | 0x20) == t0 && crate::simd::eq_ci(mr.ty, c.ty) { *sc = (rsp, new_q); } }
            }
            (1, false) => {
                let (tl, t0) = (mr.ty.len(), mr.ty[0] | 0x20);
                for (c, sc) in cands.iter().zip(scores.iter_mut()) { if !is_dominated(*sc, rsp, rq) && c.ty.len() == tl && (c.ty[0] | 0x20) == t0 && crate::simd::eq_ci(mr.ty, c.ty) && mr.matches_params(c.params) { *sc = (rsp, new_q); } }
            }
            (_, true) => {
                let (sl, s0) = (mr.subtype.len(), mr.subtype[0] | 0x20);
                for (c, sc) in cands.iter().zip(scores.iter_mut()) { if !is_dominated(*sc, rsp, rq) && c.subtype.len() == sl && (c.subtype[0] | 0x20) == s0 && crate::simd::eq_ci(mr.subtype, c.subtype) && crate::simd::eq_ci(mr.ty, c.ty) { *sc = (rsp, new_q); } }
            }
            (_, false) => {
                let (sl, s0) = (mr.subtype.len(), mr.subtype[0] | 0x20);
                for (c, sc) in cands.iter().zip(scores.iter_mut()) { if !is_dominated(*sc, rsp, rq) && c.subtype.len() == sl && (c.subtype[0] | 0x20) == s0 && crate::simd::eq_ci(mr.subtype, c.subtype) && crate::simd::eq_ci(mr.ty, c.ty) && mr.matches_params(c.params) { *sc = (rsp, new_q); } }
            }
        } }
    #[inline(always)] fn score_lang_range(lr: &LanguageRange<'_>, cands: &[&[u8]], scores: &mut [(u32, u16)]) {
        let rq = lr.q; let new_q = if rq == 0 { u16::MAX } else { rq };
        if lr.tag == b"*" { for sc in scores.iter_mut() { if !is_dominated(*sc, 1, rq) { *sc = (1, new_q); } } }
        else {
            let (rlen, r0, rsp) = (lr.tag.len(), lr.tag[0] | 0x20, lr.tag.len().min(u32::MAX as usize - 1) as u32 + 1);
            for (&t, sc) in cands.iter().zip(scores.iter_mut()) {
                if !is_dominated(*sc, rsp, rq) && t.len() >= rlen && (t[0] | 0x20) == r0 && (t.len() == rlen || t[rlen] == b'-') && crate::simd::eq_ci(&t[..rlen], lr.tag) { *sc = (rsp, new_q); }
            }
        } }
    macro_rules! def_negotiated_header {
        ($ty:ident, $iter:ident, $item:ident, $parse_fn:ident, $scan:ident, $parse_cand:expr, $range_meta:expr, $matches_one:expr, $score_range:expr, $tdoc:literal, $idoc:literal, $pdoc:literal, $itdoc:literal, $qdoc:literal, $ndoc:literal, $pfdoc:literal) => {
            #[doc = $idoc] #[derive(Clone, Debug)] pub struct $iter<'a> { rest: &'a [u8] }
            impl<'a> Iterator for $iter<'a> {
                type Item = $item<'a>;
                #[inline(always)] fn next(&mut self) -> Option<Self::Item> {
                    let b = self.rest;
                    let mut i = usize::from(!b.is_empty() && b[0] == b' ');
                    if i < b.len() && (b[i] <= b' ' || b[i] == b',') { i = skip_ows_sep(b, i, b','); }
                    if i >= b.len() { self.rest = b""; return None; }
                    let Ok((it, ni)) = $scan::<false>(b, i) else { self.rest = b""; return None; }; self.rest = &b[ni..]; Some(it) } }
            impl core::iter::FusedIterator for $iter<'_> {}
            #[doc = $tdoc] #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct $ty<'a> { raw: &'a [u8] }
            impl<'a> $ty<'a> {
                #[doc = $pdoc] #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> { $parse_fn(input) }
                #[doc = $itdoc] #[inline(always)] pub const fn iter(&self) -> $iter<'a> { $iter { rest: self.raw } }
                #[doc = $qdoc] #[inline] pub fn quality(&self, cand: &[u8]) -> u16 {
                    let Some(p) = ($parse_cand)(cand) else { return 0; }; let mut sc = (0u32, 0u16);
                    for r in self.iter() { let (rsp, rq) = ($range_meta)(&r); if !is_dominated(sc, rsp, rq) && ($matches_one)(&r, &p) { sc = (rsp, if rq == 0 { u16::MAX } else { rq }); } }
                    if sc.0 == 0 || sc.1 == u16::MAX { 0 } else { sc.1 } }
                #[doc = $ndoc] #[inline] pub fn negotiate<'b>(&self, offered: &[&'b [u8]]) -> Option<&'b [u8]> { negotiate_core(offered, self.iter(), $parse_cand, $score_range) } }
            #[doc = $pfdoc] pub fn $parse_fn(input: &[u8]) -> Result<$ty<'_>, MediaError> { let (len, mut i) = (input.len(), 0usize); while i < len { i = skip_ows_sep(input, i, b','); if i >= len { break; } (_, i) = $scan::<true>(input, i)?; } Ok($ty { raw: input }) }
        }; }
    def_negotiated_header!(Accept, AcceptIter, MediaRange, parse_accept, scan_media_range, parse_media_cand, |mr: &MediaRange<'_>| (mr.specificity as u32 + 1, mr.q), |mr: &MediaRange<'_>, mt: &MediaCand<'_>| mr.matches_cand(mt), score_media_range,
        "Validated zero-copy RFC 9110 §12.5.1 `Accept` header value.", "Zero-copy iterator over validated [`MediaRange`] entries in an [`Accept`] header.", "Parses and validates an RFC 9110 §12.5.1 `Accept` header value.", "Returns a zero-copy iterator over parsed [`MediaRange`] items.",
        "Returns the effective quality weight (`0..=1000`, `0` if unmatched or excluded) for `media_type`.", "Selects the highest-ranked media type from `offered` per RFC 9110 §12.5.1 (`q`, then specificity, then `offered` order).", "Parses and validates an RFC 9110 §12.5.1 `Accept` header value in O(N) time and O(1) stack space.");
    #[inline] fn scan_lang_tag(b: &[u8], mut i: usize) -> Option<usize> {
        let (len, start) = (b.len(), i); if i >= len { return None; } else if b[i] == b'*' { return Some(i + 1); }
        while i < len && b[i].is_ascii_alphabetic() { i += 1; } if i == start || i - start > 8 { return None; }
        while i < len && b[i] == b'-' { i += 1; let ss = i; while i < len && b[i].is_ascii_alphanumeric() { i += 1; } if i == ss || i - ss > 8 { return None; } } Some(i) }
    #[inline(always)] fn scan_lang_range<const VALIDATE: bool>(b: &[u8], i: usize) -> Result<(LanguageRange<'_>, usize), MediaError> {
        let len = b.len();
        let te = if VALIDATE { scan_lang_tag(b, i).ok_or(MediaError::InvalidAcceptLanguage)? } else { let mut p = i; while p < len && b[p] > b' ' && b[p] != b',' && b[p] != b';' { p += 1; } p };
        let (tag, mut q, mut pos) = (&b[i..te], 1000u16, skip_ows_local(b, te));
        if pos < len && b[pos] == b';' { (q, pos) = parse_weight_param::<VALIDATE>(b, pos + 1)?; pos = skip_ows_local(b, pos); }
        if pos < len { if VALIDATE { ensure!(b[pos] == b',', MediaError::InvalidAcceptLanguage); } pos += 1; } Ok((LanguageRange { tag, q }, pos)) }
    #[inline(always)] fn lang_matches(rtag: &[u8], t: &[u8]) -> bool {
        rtag == b"*" || (t.len() >= rtag.len() && (t.len() == rtag.len() || t[rtag.len()] == b'-') && crate::simd::eq_ci(&t[..rtag.len()], rtag)) }
    #[inline(always)] fn valid_offered_lang(tag: &[u8]) -> Option<&[u8]> { let t = trim_ows_fast(tag); (!t.is_empty() && t != b"*" && scan_lang_tag(t, 0) == Some(t.len())).then_some(t) }
    #[doc = "Single zero-copy language-range item from an RFC 9110 §12.5.4 `Accept-Language` header."] #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct LanguageRange<'a> { #[doc = "BCP 47 language-range tag or `b\"*\"`."] pub tag: &'a [u8], #[doc = "Fixed-point quality weight in `0..=1000`."] pub q: u16 }
    def_negotiated_header!(AcceptLanguage, AcceptLanguageIter, LanguageRange, parse_accept_language, scan_lang_range, valid_offered_lang, |lr: &LanguageRange<'_>| (if lr.tag == b"*" { 1 } else { lr.tag.len().min(u32::MAX as usize - 1) as u32 + 1 }, lr.q), |lr: &LanguageRange<'_>, t: &&[u8]| lang_matches(lr.tag, t), score_lang_range,
        "Validated zero-copy RFC 9110 §12.5.4 `Accept-Language` header value.", "Zero-copy iterator over validated [`LanguageRange`] entries in an [`AcceptLanguage`] header.", "Parses and validates an RFC 9110 §12.5.4 `Accept-Language` header value.", "Returns a zero-copy iterator over parsed [`LanguageRange`] items.",
        "Returns the effective quality weight (`0..=1000`, `0` if unmatched or excluded) for BCP 47 `tag`.", "Selects the highest-ranked language tag from `offered` per RFC 9110 §12.5.4 (`q`, then prefix specificity, then `offered` order).", "Parses and validates an RFC 9110 §12.5.4 `Accept-Language` header value in O(N) time and O(1) stack space.");
    #[doc = "Parsed zero-allocation RFC 9110 §8.4 `Content-Encoding` header value (comma-separated content-coding tokens)."] #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct ContentEncoding<'a> { raw: &'a [u8] }
    #[doc = "Zero-allocation iterator over validated content-coding tokens in a [`ContentEncoding`] header value."] #[derive(Clone, Debug)] pub struct ContentEncodingIter<'a> { rest: &'a [u8] }
    impl<'a> Iterator for ContentEncodingIter<'a> {
        type Item = &'a [u8];
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (b, s) = (self.rest, skip_ows_sep(self.rest, 0, b',')); if s >= b.len() { self.rest = b""; return None; }
            let e = crate::simd::scan_token_end(b, s); self.rest = &b[e..]; Some(&b[s..e]) } }
    impl core::iter::FusedIterator for ContentEncodingIter<'_> {}
    impl<'a> ContentEncoding<'a> {
        #[doc = "Parses an RFC 9110 §8.4 `Content-Encoding` header value."] #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> { parse_content_encoding(input) }
        #[doc = "Returns a zero-allocation iterator over listed content-coding token slices in wire order."] #[inline(always)] pub const fn iter(&self) -> ContentEncodingIter<'a> { ContentEncodingIter { rest: self.raw } }
        #[doc = "Returns `true` if `coding` is listed (ASCII case-insensitive)."] #[inline] pub fn contains(&self, coding: &[u8]) -> bool { self.iter().any(|c| crate::simd::eq_ci(c, coding)) }
        #[doc = "Returns `true` if `coding` is listed (treating `x-gzip` as an alias for `gzip`)."] #[inline] pub fn contains_coding(&self, coding: ContentCoding) -> bool { self.iter().any(|c| classify_coding(c) == coding as u8) }
        #[doc = "Formats this `Content-Encoding` header value into `dst` without allocation, returning `None` if `dst` is too small."] #[inline] pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
            let mut pos = 0usize;
            for c in self.iter() {
                if pos > 0 { dst.get_mut(pos..pos + 2)?.copy_from_slice(b", "); pos += 2; }
                dst.get_mut(pos..pos + c.len())?.copy_from_slice(c); pos += c.len();
            }
            Some(pos) }
    }
    impl fmt::Display for ContentEncoding<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (idx, c) in self.iter().enumerate() {
                if idx > 0 { f.write_str(", ")?; }
                f.write_str(core::str::from_utf8(c).map_err(|_| fmt::Error)?)?;
            }
            Ok(()) } }
    #[doc = "Parses an RFC 9110 §8.4 `Content-Encoding` header value (non-empty comma-separated `token` list)."] #[inline] pub fn parse_content_encoding(input: &[u8]) -> Result<ContentEncoding<'_>, MediaError> {
        let (b, mut i, mut saw) = (trim_ows(input), 0usize, false);
        while i < b.len() {
            i = skip_ows_sep(b, i, b','); if i >= b.len() { break; }
            let s = i; i = crate::simd::scan_token_end(b, i); ensure!(i > s, MediaError::InvalidContentEncoding); saw = true;
            i = skip_ows(b, i); if i < b.len() { ensure!(b[i] == b',', MediaError::InvalidContentEncoding); i += 1; }
        }
        ensure!(saw, MediaError::InvalidContentEncoding);
        Ok(ContentEncoding { raw: b }) }
    #[doc = "Formats a slice of [`ContentCoding`] values as a comma-separated RFC 9110 `Content-Encoding` header into `dst` without allocation."] #[inline] pub fn format_content_encoding_into(codings: &[ContentCoding], dst: &mut [u8]) -> Option<usize> {
        let mut pos = 0usize;
        for &c in codings {
            let b = c.as_str().as_bytes();
            if pos > 0 { dst.get_mut(pos..pos + 2)?.copy_from_slice(b", "); pos += 2; }
            dst.get_mut(pos..pos + b.len())?.copy_from_slice(b); pos += b.len();
        }
        Some(pos) }
}
