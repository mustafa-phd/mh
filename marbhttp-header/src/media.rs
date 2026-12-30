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

use crate::{def_err_enum, ensure, skip_ows, skip_ows_sep, validate_token_list, TokenListIter};
use core::{fmt, mem::MaybeUninit};
use marbhttp_header_secure::{
    _swar::{eq_ascii_4, eq_ascii_8, find_byte_from_swar, find_byte_swar},
    trim_ows,
};

def_err_enum!(#[doc = "Errors returned when parsing `Accept-Encoding`, `Accept`, `Accept-Language`, `Content-Encoding`, or `Content-Type` (`MediaType`) header values."] pub enum MediaError { InvalidAcceptEncoding => "invalid Accept-Encoding header", InvalidWeight => "invalid quality weight", InvalidMediaType => "invalid Content-Type media-type", InvalidParameter => "invalid media-type parameter", InvalidAccept => "invalid Accept header", InvalidAcceptLanguage => "invalid Accept-Language header", InvalidContentEncoding => "invalid Content-Encoding header" });
#[doc = "Standard HTTP content-coding tokens supported by [`AcceptEncoding::negotiate`]."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContentCoding {
    #[doc = "`gzip` (and alias `x-gzip`)."]
    Gzip = 0,
    #[doc = "`br` (Brotli)."]
    Br = 1,
    #[doc = "`zstd` (Zstandard)."]
    Zstd = 2,
    #[doc = "`deflate`."]
    Deflate = 3,
    #[doc = "`identity` (unencoded)."]
    Identity = 4,
}
impl ContentCoding {
    #[doc = "Returns the corresponding [`AcceptEncoding`] bitmask flag."]
    #[inline(always)]
    pub const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }
    #[doc = "Returns the canonical lowercase token name."]
    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Br => "br",
            Self::Zstd => "zstd",
            Self::Deflate => "deflate",
            Self::Identity => "identity",
        }
    }
}
#[doc = "Compact zero-copy RFC 9110 §12.5.3 `Accept-Encoding` bitmask and fixed-point `0..=1000` quality weights."]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptEncoding {
    accepted: u8,
    rejected: u8,
    weights: [u16; 6],
}
macro_rules! ae_flag_fns { ($($c:ident = $bit:expr, $cdoc:literal; $fn:ident, $fdoc:literal);* $(;)?) => { impl AcceptEncoding { $(#[doc = $cdoc] pub const $c: u8 = $bit;)*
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
                #[inline] pub fn negotiate(self, offered: &[ContentCoding]) -> Option<ContentCoding> { let (mut best, mut best_rank) = (None, (0u8, 0u16)); for &c in offered { let bit = c.bit();
                        let rank = if (self.rejected & bit) != 0 { (0, 0) } else if (self.accepted & bit) != 0 { (2, self.weights[c as usize]) } else if (self.rejected & Self::WILDCARD) != 0 { (0, 0) } else if (self.accepted & Self::WILDCARD) != 0 { (2, self.weights[5]) } else if matches!(c, ContentCoding::Identity) { (1, 1) } else { (0, 0) };
                        if rank > best_rank { (best_rank, best) = (rank, Some(c)); } } best } #[doc = "Merges another `Accept-Encoding` header value into `self` (explicit `q=0` rejections remain fail-closed)."] #[inline] pub fn merge(&mut self, other: Self) {
                    self.rejected |= other.rejected; self.accepted = (self.accepted | other.accepted) & !self.rejected;
                    let mut i = 0; while i < 6 { self.weights[i] = if (self.rejected & (1u8 << i)) != 0 { 0 } else if other.weights[i] > self.weights[i] { other.weights[i] } else { self.weights[i] }; i += 1; } } } }; }
ae_flag_fns!(
        GZIP = 1 << 0, "Bitmask flag for `gzip` (and RFC 9110 §8.4.1.3 alias `x-gzip`)."; gzip, "Returns `true` if `gzip` (or `x-gzip`) was explicitly accepted (`q > 0`) and not rejected.";
        BR = 1 << 1, "Bitmask flag for `br` (Brotli)."; br, "Returns `true` if `br` was explicitly accepted (`q > 0`) and not rejected.";
        ZSTD = 1 << 2, "Bitmask flag for `zstd` (Zstandard)."; zstd, "Returns `true` if `zstd` was explicitly accepted (`q > 0`) and not rejected.";
        DEFLATE = 1 << 3, "Bitmask flag for `deflate`."; deflate, "Returns `true` if `deflate` was explicitly accepted (`q > 0`) and not rejected.";
        IDENTITY = 1 << 4, "Bitmask flag for `identity`."; identity, "Returns `true` if `identity` was explicitly listed with `q > 0` and not rejected.";
        WILDCARD = 1 << 5, "Bitmask flag for `*` (wildcard)."; wildcard, "Returns `true` if `*` was listed with `q > 0` and not rejected."; );
static CODING_NAMES: [&[u8]; 6] = [b"gzip", b"br", b"zstd", b"deflate", b"identity", b"*"];
impl AcceptEncoding {
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> {
        let mut mask = (self.accepted | self.rejected) & 0x3F;
        if mask == 0 {
            return Ok(0);
        }
        let mut buf = [const { MaybeUninit::<u8>::uninit() }; 96];
        let mut pos = 0usize;
        let push = |buf: &mut [MaybeUninit<u8>; 96], pos: &mut usize, src: &[u8]| {
            // SAFETY: max possible encoded length for 6 codings is 84 <= 96 bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr(), buf.as_mut_ptr().add(*pos).cast::<u8>(), src.len());
            }
            *pos += src.len();
        };
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if pos > 0 {
                push(&mut buf, &mut pos, b", ");
            }
            push(&mut buf, &mut pos, CODING_NAMES[idx]);
            let bit = 1u8 << idx;
            let q = if (self.rejected & bit) != 0 { 0 } else { self.weights[idx] };
            if q < 1000 {
                let qb = [b';', b'q', b'=', b'0', b'.', b'0' + (q / 100) as u8, b'0' + ((q / 10) % 10) as u8, b'0' + (q % 10) as u8];
                let qlen = if q == 0 {
                    4
                } else if q % 10 != 0 {
                    8
                } else if q % 100 != 0 {
                    7
                } else {
                    6
                };
                push(&mut buf, &mut pos, &qb[..qlen]);
            }
        }
        // SAFETY: `buf[..pos]` was initialized by the loop above.
        let staged = unsafe { crate::simd::assume_init_slice(&buf, pos) };
        out.try_extend_from_slice(staged)?;
        Ok(pos)
    }
}
crate::impl_typed_header!(AcceptEncoding, MediaError, AcceptEncoding, |v| Self::parse(v), |self, out| self.encode_dyn(&mut crate::as_dyn_sink(out)));
impl<'a> crate::CombinableTypedHeader<'a> for AcceptEncoding {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.merge(Self::parse(value)?);
        Ok(())
    }
}
#[inline(always)]
fn classify_coding(tok: &[u8]) -> u8 {
    match tok.len() {
        1 if tok[0] == b'*' => 5,
        2 if (crate::simd::read_le_u16(tok, 0) | 0x2020) == u16::from_le_bytes(*b"br") => 1,
        4 if eq_ascii_4(tok, 0, b"gzip") => 0,
        4 if eq_ascii_4(tok, 0, b"zstd") => 2,
        6 if (tok[0] | 0x20) == b'x' && tok[1] == b'-' && eq_ascii_4(tok, 2, b"gzip") => 0,
        7 if eq_ascii_4(tok, 0, b"defl") && eq_ascii_4(tok, 3, b"late") => 3,
        8 if eq_ascii_8(tok, 0, b"identity") => 4,
        _ => 0xFF,
    }
}
#[inline]
fn parse_qvalue_at<const VALIDATE: bool>(b: &[u8], mut i: usize) -> Result<(u16, usize), MediaError> {
    let len = b.len();
    if VALIDATE {
        ensure!(i < len, MediaError::InvalidWeight);
    } else if i >= len {
        return Ok((0, len));
    }
    let first = b[i];
    if VALIDATE {
        ensure!(first == b'0' || first == b'1', MediaError::InvalidWeight);
    }
    i += 1;
    let mut q = if first == b'1' { 1000u16 } else { 0u16 };
    if i < len && b[i] == b'.' {
        i += 1;
        for mul in [100u16, 10, 1] {
            if i >= len {
                break;
            }
            let d = b[i].wrapping_sub(b'0');
            if d > 9 {
                break;
            }
            if VALIDATE {
                ensure!(first == b'0' || d == 0, MediaError::InvalidWeight);
            }
            q += (d as u16) * mul;
            i += 1;
        }
        if VALIDATE {
            ensure!(i == len || !b[i].is_ascii_digit(), MediaError::InvalidWeight);
        }
    }
    Ok((q, i))
}
#[doc = "Parses an RFC 9110 §12.4.2 quality value (`0`..=`1.000`) into an exact fixed-point `u16` in `0..=1000`."]
#[inline]
pub fn parse_qvalue(input: &[u8]) -> Option<u16> {
    let b = trim_ows(input);
    let (q, end) = parse_qvalue_at::<true>(b, 0).ok()?;
    (end == b.len()).then_some(q)
}
#[inline(always)]
fn parse_weight_param<const VALIDATE: bool>(b: &[u8], i: usize) -> Result<(u16, usize), MediaError> {
    let i = skip_ows(b, i);
    if VALIDATE {
        ensure!(i + 2 <= b.len() && (b[i] | 0x20) == b'q' && b[i + 1] == b'=', MediaError::InvalidWeight);
    }
    parse_qvalue_at::<VALIDATE>(b, i + 2)
}
#[doc = "Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into a compact weighted [`AcceptEncoding`]."]
pub fn parse_accept_encoding(input: &[u8]) -> Result<AcceptEncoding, MediaError> {
    let (len, mut i, mut accepted, mut rejected, mut weights) = (input.len(), 0usize, 0u8, 0u8, [0u16; 6]);
    while i < len {
        i = skip_ows_sep(input, i, b',');
        if i >= len {
            break;
        }
        let ts = i;
        i = crate::simd::scan_token_end(input, i);
        ensure!(i > ts, MediaError::InvalidAcceptEncoding);
        let (idx, mut q) = (classify_coding(&input[ts..i]), 1000u16);
        i = skip_ows(input, i);
        if i < len && input[i] == b';' {
            (q, i) = parse_weight_param::<true>(input, i + 1)?;
            i = skip_ows(input, i);
        }
        if i < len {
            ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding);
            i += 1;
        }
        if idx < 6 {
            let bit = 1u8 << idx;
            if q > 0 {
                if (rejected & bit) == 0 {
                    accepted |= bit;
                    if q > weights[idx as usize] {
                        weights[idx as usize] = q;
                    }
                }
            } else {
                rejected |= bit;
                accepted &= !bit;
                weights[idx as usize] = 0;
            }
        }
    }
    Ok(AcceptEncoding { accepted, rejected, weights })
}
#[doc = "Unescapes RFC 9110 §5.6.4 `quoted-pair` (`\\X` -> `X`) escapes in a raw quoted parameter value, returning `Some(raw)` zero-copy when no backslash is present."]
#[inline]
pub fn unescape_quoted_param<'a>(raw: &'a [u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let Some(mut bs) = find_byte_swar(raw, b'\\') else {
        return Some(raw);
    };
    let (mut i, mut w) = (0usize, 0usize);
    loop {
        let chunk = bs - i;
        let &esc = raw.get(bs + 1)?;
        out.get_mut(w..w + chunk)?.copy_from_slice(&raw[i..bs]);
        w += chunk;
        *out.get_mut(w)? = esc;
        w += 1;
        i = bs + 2;
        let Some(next) = find_byte_from_swar(raw, i, b'\\') else {
            let rem = raw.len() - i;
            out.get_mut(w..w + rem)?.copy_from_slice(&raw[i..]);
            return Some(&out[..w + rem]);
        };
        bs = next;
    }
}
#[doc = "Zero-copy parsed RFC 9110 §8.3.1 `Content-Type` media-type (`type/subtype *(; param)`)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MediaType<'a> {
    #[doc = "Top-level media type token (e.g. `b\"text\"`, `b\"application\"`, `b\"multipart\"`)."]
    pub ty: &'a [u8],
    #[doc = "Media subtype token (e.g. `b\"html\"`, `b\"json\"`, `b\"form-data\"`)."]
    pub subtype: &'a [u8],
    params: &'a [u8],
    charset_sp: (u32, u32),
    boundary_sp: (u32, u32),
}
macro_rules! def_media_consts { ($($c:ident => ($t:literal, $s:literal)),* $(,)?) => { impl MediaType<'_> { $(#[doc = concat!("`", $t, "/", $s, "`")] pub const $c: MediaType<'static> = MediaType::new($t.as_bytes(), $s.as_bytes());)* }
        $(#[doc = concat!("`", $t, "/", $s, "` media type constant.")] pub const $c: MediaType<'static> = MediaType::$c;)* }; }
def_media_consts!(
        TEXT_PLAIN => ("text", "plain"), TEXT_HTML => ("text", "html"), TEXT_CSS => ("text", "css"), TEXT_EVENT_STREAM => ("text", "event-stream"),
        APPLICATION_JSON => ("application", "json"), APPLICATION_OCTET_STREAM => ("application", "octet-stream"), APPLICATION_FORM_URLENCODED => ("application", "x-www-form-urlencoded"),
        MULTIPART_FORM_DATA => ("multipart", "form-data"), APPLICATION_JAVASCRIPT => ("application", "javascript"), IMAGE_PNG => ("image", "png"), IMAGE_SVG => ("image", "svg+xml"), );
impl<'a> MediaType<'a> {
    #[doc = "Constructs a parameter-free [`MediaType`] from `ty` and `subtype` token slices."]
    #[inline(always)]
    pub const fn new(ty: &'a [u8], subtype: &'a [u8]) -> Self {
        Self { ty, subtype, params: b"", charset_sp: (u32::MAX, 0), boundary_sp: (u32::MAX, 0) }
    }
    #[doc = "Parses an RFC 9110 §8.3.1 `Content-Type` header value."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> {
        parse_media_type(input)
    }
    #[doc = "Returns a zero-copy iterator over all `(name, value)` parameters in this media-type (surrounding `\"` stripped; raw `quoted-pair` escapes preserved)."]
    #[inline(always)]
    pub const fn params(&self) -> MediaParamsIter<'a> {
        MediaParamsIter { rest: self.params }
    }
    #[doc = "Looks up the first parameter matching `name` (ASCII case-insensitive), returning the raw slice with surrounding `\"` stripped (use [`Self::param_unescaped`] to unescape RFC 9110 `\\\"` / `\\\\` pairs)."]
    #[inline]
    pub fn param(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.params().find(|&(k, _)| eq_ci(k, name)).map(|(_, v)| v)
    }
    #[doc = "Looks up the first parameter matching `name` (ASCII case-insensitive) and unescapes RFC 9110 §5.6.4 `quoted-pair` (`\\\"`, `\\\\`) escapes into `out` (zero-copy if no backslash is present)."]
    #[inline]
    pub fn param_unescaped<'b>(&self, name: &[u8], out: &'b mut [u8]) -> Option<&'b [u8]>
    where
        'a: 'b,
    {
        unescape_quoted_param(self.param(name)?, out)
    }
    #[inline(always)]
    fn cached_param(&self, (off, len): (u32, u32)) -> Option<&'a [u8]> {
        (off != u32::MAX).then(|| &self.params[off as usize..off as usize + len as usize])
    }
    #[doc = "Returns the raw `charset` parameter value, if present."]
    #[inline(always)]
    pub fn charset(&self) -> Option<&'a [u8]> {
        self.cached_param(self.charset_sp)
    }
    #[doc = "Returns the raw `boundary` parameter value, if present."]
    #[inline(always)]
    pub fn boundary(&self) -> Option<&'a [u8]> {
        self.cached_param(self.boundary_sp)
    }
    #[doc = "Returns `true` if `self.ty` and `self.subtype` match `(ty, subtype)` (ASCII case-insensitive)."]
    #[inline]
    pub fn is_type(&self, ty: &[u8], subtype: &[u8]) -> bool {
        eq_ci(self.ty, ty) && eq_ci(self.subtype, subtype)
    }
    #[inline]
    fn write_params_to<E>(&self, canonical: bool, mut push: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        push(self.ty)?;
        push(b"/")?;
        push(self.subtype)?;
        if self.params.is_empty() {
            return Ok(());
        }
        if canonical {
            push(b"; ")?;
            return push(self.params);
        }
        let mut rest = self.params;
        loop {
            let i = skip_ows_sep(rest, 0, b';');
            if i >= rest.len() {
                break;
            }
            let Some(ne) = find_byte_from_swar(rest, i, b'=') else {
                break;
            };
            let vs = ne + 1;
            if vs >= rest.len() {
                break;
            }
            push(b"; ")?;
            push(&rest[i..ne])?;
            push(b"=")?;
            if rest[vs] == b'"' {
                let end = scan_trusted_quoted_end(rest, vs + 1);
                let v = &rest[vs + 1..end];
                if !v.is_empty() && crate::simd::scan_token_end(v, 0) == v.len() {
                    push(v)?;
                } else {
                    push(b"\"")?;
                    push(v)?;
                    push(b"\"")?;
                }
                rest = &rest[(end + 1).min(rest.len())..];
            } else {
                let end = skip_trusted_token(rest, vs);
                push(&rest[vs..end])?;
                rest = &rest[end..];
            }
        }
        Ok(())
    }
    #[inline]
    fn format_noncanon_uninit(&self, dst: &mut [MaybeUninit<u8>]) -> Option<usize> {
        let mut pos = 0usize;
        self.write_params_to(false, |src| -> Result<(), ()> {
            let out = dst.get_mut(pos..pos + src.len()).ok_or(())?;
            // SAFETY: `src` and `MaybeUninit<u8>` have identical layout; writing initialized bytes into `out`.
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr(), out.as_mut_ptr().cast::<u8>(), src.len());
            }
            pos += src.len();
            Ok(())
        })
        .ok()
        .map(|()| pos)
    }
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> {
        let has_p = !self.params.is_empty();
        let canonical = !has_p || crate::is_canonical_delimited::<b';', true>(self.params);
        if canonical {
            let total = self.ty.len() + 1 + self.subtype.len() + if has_p { 2 + self.params.len() } else { 0 };
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                let tl = self.ty.len();
                dst[..tl].copy_from_slice(self.ty);
                dst[tl] = b'/';
                let se = tl + 1 + self.subtype.len();
                dst[tl + 1..se].copy_from_slice(self.subtype);
                if has_p {
                    dst[se] = b';';
                    dst[se + 1] = b' ';
                    dst[se + 2..].copy_from_slice(self.params);
                }
                return Ok(total);
            }
            if total <= 256 {
                let mut buf = [const { MaybeUninit::<u8>::uninit() }; 256];
                let tl = self.ty.len();
                let se = tl + 1 + self.subtype.len();
                // SAFETY: `total <= 256` and all destination ranges are disjoint within `buf[..total]`.
                unsafe {
                    let bp = buf.as_mut_ptr().cast::<u8>();
                    core::ptr::copy_nonoverlapping(self.ty.as_ptr(), bp, tl);
                    *bp.add(tl) = b'/';
                    core::ptr::copy_nonoverlapping(self.subtype.as_ptr(), bp.add(tl + 1), self.subtype.len());
                    if has_p {
                        *bp.add(se) = b';';
                        *bp.add(se + 1) = b' ';
                        core::ptr::copy_nonoverlapping(self.params.as_ptr(), bp.add(se + 2), self.params.len());
                    }
                }
                // SAFETY: `buf[..total]` was initialized above.
                let staged = unsafe { crate::simd::assume_init_slice(&buf, total) };
                out.try_extend_from_slice(staged)?;
                return Ok(total);
            }
        } else if self.ty.len() + 1 + self.subtype.len() + 2 + self.params.len() <= 256 {
            let mut buf = [const { MaybeUninit::<u8>::uninit() }; 256];
            if let Some(n) = self.format_noncanon_uninit(&mut buf) {
                // SAFETY: `format_noncanon_uninit` initialized `buf[..n]`.
                let staged = unsafe { crate::simd::assume_init_slice(&buf, n) };
                out.try_extend_from_slice(staged)?;
                return Ok(n);
            }
        }
        let s = out.len();
        if self.write_params_to(canonical, |x| out.try_extend_from_slice(x)).is_err() {
            out.truncate(s);
            return Err(crate::SinkOverflow);
        }
        Ok(out.len() - s)
    }
    #[doc = "Encodes this `MediaType` (including parameters) into `out` without allocation."]
    #[inline(always)]
    pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        self.encode_dyn(&mut crate::as_dyn_sink(out))
    }
    #[doc = "Formats this `MediaType` (including parameters) into `dst` without allocation, returning `None` if `dst` is too small."]
    #[inline]
    pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
        self.encode(&mut crate::SliceSink::new(dst)).ok()
    }
}
crate::impl_typed_header!(MediaType<'a>, MediaError, ContentType);
impl fmt::Display for MediaType<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let canonical = self.params.is_empty() || crate::is_canonical_delimited::<b';', true>(self.params);
        self.write_params_to(canonical, |x| f.write_str(core::str::from_utf8(x).map_err(|_| fmt::Error)?))
    }
}
use crate::simd::eq_ci;
#[inline(always)]
fn skip_trusted_token(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len && b[i] > b' ' && b[i] != b',' && b[i] != b';' {
        i += 1;
    }
    i
}
#[inline(always)]
fn scan_trusted_quoted_end(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len {
        let c = b[i];
        if c == b'"' {
            return i;
        }
        i += 1 + usize::from(c == b'\\' && i + 1 < len);
    }
    len
}
#[inline(always)]
fn skip_to_unquoted_comma(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len {
        let c = b[i];
        if c == b',' {
            return i;
        } else if c == b'"' {
            i = (scan_trusted_quoted_end(b, i + 1) + 1).min(len);
        } else {
            i += 1;
        }
    }
    len
}
#[inline]
fn scan_one_param(b: &[u8], mut i: usize) -> Result<(usize, usize, usize, usize), MediaError> {
    let (len, ns) = (b.len(), i);
    i = crate::simd::scan_token_end(b, i);
    let ne = i;
    ensure!(ne > ns && i + 1 < len && b[i] == b'=', MediaError::InvalidParameter);
    i += 1;
    if b[i] == b'"' {
        let end = crate::simd::scan_quoted_string_end(b, i + 1).ok_or(MediaError::InvalidParameter)?;
        Ok((ne, i + 1, end, end + 1))
    } else {
        let vs = i;
        i = crate::simd::scan_token_end(b, i);
        ensure!(i > vs, MediaError::InvalidParameter);
        Ok((ne, vs, i, i))
    }
}
#[doc = "Zero-copy iterator over validated `(name, value)` parameters of a [`MediaType`] or [`MediaRange`] (surrounding `\"` stripped; raw `quoted-pair` escapes preserved)."]
#[derive(Clone, Debug)]
pub struct MediaParamsIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for MediaParamsIter<'a> {
    type Item = (&'a [u8], &'a [u8]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (b, i) = (self.rest, skip_ows_sep(self.rest, 0, b';'));
        if i >= b.len() {
            self.rest = b"";
            return None;
        }
        let Some(ne) = find_byte_from_swar(b, i, b'=') else {
            self.rest = b"";
            return None;
        };
        let vs = ne + 1;
        if vs >= b.len() {
            self.rest = b"";
            return None;
        }
        let (val_s, val_e, ni) = if b[vs] == b'"' {
            let end = scan_trusted_quoted_end(b, vs + 1);
            (vs + 1, end, (end + 1).min(b.len()))
        } else {
            let end = skip_trusted_token(b, vs);
            (vs, end, end)
        };
        self.rest = &b[ni..];
        Some((&b[i..ne], &b[val_s..val_e]))
    }
}
impl core::iter::FusedIterator for MediaParamsIter<'_> {}
#[derive(Copy, Clone)]
struct MediaCand<'a> {
    ty: &'a [u8],
    subtype: &'a [u8],
    params: &'a [u8],
}
#[inline]
fn parse_media_inner<const EXTRACT_META: bool>(input: &[u8]) -> Result<MediaType<'_>, MediaError> {
    let b = trim_ows(input);
    let len = b.len();
    ensure!(len >= 3, MediaError::InvalidMediaType);
    let slash = crate::simd::scan_token_end(b, 0);
    ensure!(slash > 0 && slash < len && b[slash] == b'/', MediaError::InvalidMediaType);
    let (ty, sub_start) = (&b[..slash], slash + 1);
    let mut i = crate::simd::scan_token_end(b, sub_start);
    ensure!(i > sub_start, MediaError::InvalidMediaType);
    let (subtype, none) = (&b[sub_start..i], (u32::MAX, 0u32));
    i = skip_ows(b, i);
    if i == len {
        return Ok(MediaType { ty, subtype, params: b"", charset_sp: none, boundary_sp: none });
    }
    ensure!(b[i] == b';', MediaError::InvalidMediaType);
    let (params_start, mut charset_sp, mut boundary_sp) = (skip_ows_sep(b, i + 1, b';'), none, none);
    i = params_start;
    while i < len {
        let ns = i;
        let (ne, vs, ve, ni) = scan_one_param(b, ns)?;
        if EXTRACT_META {
            let (k, sp) = (&b[ns..ne], ((vs - params_start) as u32, (ve - vs) as u32));
            if charset_sp.0 == u32::MAX && k.len() == 7 && eq_ascii_4(k, 0, b"char") && eq_ascii_4(k, 3, b"rset") {
                charset_sp = sp;
            } else if boundary_sp.0 == u32::MAX && k.len() == 8 && eq_ascii_8(k, 0, b"boundary") {
                boundary_sp = sp;
            }
        }
        i = skip_ows(b, ni);
        if i >= len {
            break;
        }
        ensure!(b[i] == b';', MediaError::InvalidParameter);
        i = skip_ows_sep(b, i + 1, b';');
    }
    Ok(MediaType { ty, subtype, params: &b[params_start..], charset_sp, boundary_sp })
}
#[doc = "Parses and validates an RFC 9110 §8.3.1 `Content-Type` media-type header value."]
pub fn parse_media_type(input: &[u8]) -> Result<MediaType<'_>, MediaError> {
    parse_media_inner::<true>(input)
}
#[inline]
fn parse_media_cand(input: &[u8]) -> Option<MediaCand<'_>> {
    parse_media_inner::<false>(input).ok().map(|m| MediaCand { ty: m.ty, subtype: m.subtype, params: m.params })
}
#[inline(always)]
fn skip_one_param_trusted(b: &[u8], i: usize) -> usize {
    let Some(eq) = find_byte_from_swar(b, i, b'=') else {
        return b.len();
    };
    let vs = eq + 1;
    if vs < b.len() && b[vs] == b'"' {
        (scan_trusted_quoted_end(b, vs + 1) + 1).min(b.len())
    } else {
        skip_trusted_token(b, vs)
    }
}
#[inline]
fn scan_media_range<const VALIDATE: bool>(b: &[u8], mut i: usize) -> Result<(MediaRange<'_>, usize), MediaError> {
    let (len, ts) = (b.len(), i);
    let slash = if VALIDATE {
        let s = crate::simd::scan_token_end(b, ts);
        ensure!(s > ts && s < len && b[s] == b'/', MediaError::InvalidAccept);
        s
    } else {
        find_byte_from_swar(b, ts, b'/').ok_or(MediaError::InvalidAccept)?
    };
    let (ty, ss) = (&b[ts..slash], slash + 1);
    i = if VALIDATE {
        let e = crate::simd::scan_token_end(b, ss);
        ensure!(e > ss, MediaError::InvalidAccept);
        e
    } else {
        skip_trusted_token(b, ss)
    };
    let subtype = &b[ss..i];
    if VALIDATE {
        ensure!(ty != b"*" || subtype == b"*", MediaError::InvalidAccept);
    }
    let (mut q, mut saw_q, mut p_start, mut p_end, mut p_cnt) = (1000u16, false, i, i, 0u16);
    loop {
        i = skip_ows(b, i);
        if i >= len || b[i] == b',' {
            break;
        } else if VALIDATE {
            ensure!(b[i] == b';', MediaError::InvalidAccept);
        } else if saw_q {
            i = skip_to_unquoted_comma(b, i + 1);
            break;
        }
        i = skip_ows(b, i + 1);
        if VALIDATE {
            ensure!(i < len, MediaError::InvalidParameter);
        } else if i >= len {
            break;
        }
        if i + 1 < len && (b[i] | 0x20) == b'q' && b[i + 1] == b'=' {
            if VALIDATE {
                ensure!(!saw_q, MediaError::InvalidWeight);
            }
            (q, i) = parse_qvalue_at::<VALIDATE>(b, i + 2)?;
            saw_q = true;
        } else {
            let ni = if VALIDATE { scan_one_param(b, i)?.3 } else { skip_one_param_trusted(b, i) };
            if !saw_q {
                if p_cnt == 0 {
                    p_start = i;
                }
                p_end = ni;
                p_cnt = p_cnt.saturating_add(1);
            }
            i = ni;
        }
    }
    if i < len {
        i += 1;
    }
    let base: u16 = if ty == b"*" {
        0
    } else if subtype == b"*" {
        1
    } else {
        2
    };
    Ok((MediaRange { ty, subtype, q, params: if p_cnt > 0 { &b[p_start..p_end] } else { b"" }, specificity: (base << 8) | p_cnt.min(255) }, i))
}
#[doc = "Single zero-copy media-range item from an RFC 9110 §12.5.1 `Accept` header."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MediaRange<'a> {
    #[doc = "Media type token or `b\"*\"`."]
    pub ty: &'a [u8],
    #[doc = "Media subtype token or `b\"*\"`."]
    pub subtype: &'a [u8],
    #[doc = "Fixed-point quality weight in `0..=1000`."]
    pub q: u16,
    params: &'a [u8],
    specificity: u16,
}
#[inline(always)]
fn param_val_eq(a: &[u8], b: &[u8]) -> bool {
    a == b || param_val_eq_escaped(a, b)
}
#[cold]
#[inline(never)]
fn param_val_eq_escaped(a: &[u8], b: &[u8]) -> bool {
    let (mut ia, mut ib) = (0usize, 0usize);
    let next = |s: &[u8], i: &mut usize| -> Option<u8> {
        match s.get(*i) {
            None => None,
            Some(&b'\\') => {
                *i += 1;
                Some(match s.get(*i) {
                    Some(&c) => {
                        *i += 1;
                        c
                    }
                    None => b'\\',
                })
            }
            Some(&c) => {
                *i += 1;
                Some(c)
            }
        }
    };
    loop {
        match (next(a, &mut ia), next(b, &mut ib)) {
            (None, None) => return true,
            (Some(ca), Some(cb)) if ca == cb => {}
            _ => return false,
        }
    }
}
#[inline(always)]
fn hash_bytes_ci_seeded(b: &[u8], seed: u64) -> usize {
    marbhttp_header_secure::_swar::hash_bytes_wy::<true>(b, seed) as usize
}
#[inline(always)]
fn hash_media_ci(ty: &[u8], sub: &[u8], seed: u64) -> usize {
    let h = marbhttp_header_secure::_swar::hash_bytes_wy::<true>(ty, seed);
    marbhttp_header_secure::_swar::hash_bytes_wy::<true>(sub, h) as usize
}
#[inline(always)]
fn hash_lang_primary_ci(tag: &[u8], seed: u64) -> usize {
    let end = find_byte_swar(tag, b'-').unwrap_or(tag.len());
    hash_bytes_ci_seeded(&tag[..end], seed)
}
#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
fn match_params_alloc(range_params: &[u8], cand_params: &[u8], seed: u64) -> bool {
    let mut entries = alloc::vec::Vec::<(&[u8], &[u8], bool)>::with_capacity(64);
    let mut tab = alloc::vec![0usize; 128];
    let mut mask = tab.len() - 1;
    for (k, v) in (MediaParamsIter { rest: range_params }) {
        if entries.len() * 2 >= tab.len() {
            let new_len = tab.len() * 2;
            tab = alloc::vec![0usize; new_len];
            mask = new_len - 1;
            for (i, &(ek, _, _)) in entries.iter().enumerate() {
                let mut s = hash_bytes_ci_seeded(ek, seed) & mask;
                while tab[s] != 0 {
                    s = (s + 1) & mask;
                }
                tab[s] = i + 1;
            }
        }
        let mut s = hash_bytes_ci_seeded(k, seed) & mask;
        let mut found = false;
        while tab[s] != 0 {
            let (ek, ev, _) = entries[tab[s] - 1];
            if eq_ci(ek, k) {
                if !param_val_eq(ev, v) {
                    return false;
                }
                found = true;
                break;
            }
            s = (s + 1) & mask;
        }
        if !found {
            entries.push((k, v, false));
            tab[s] = entries.len();
        }
    }
    let mut unmatched = entries.len();
    if unmatched == 0 {
        return true;
    }
    for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
        let mut s = hash_bytes_ci_seeded(ck, seed) & mask;
        while tab[s] != 0 {
            let idx = tab[s] - 1;
            let (ek, ev, matched) = &mut entries[idx];
            if eq_ci(ek, ck) {
                if !*matched {
                    if !param_val_eq(cv, ev) {
                        return false;
                    }
                    *matched = true;
                    unmatched -= 1;
                    if unmatched == 0 {
                        return true;
                    }
                }
                break;
            }
            s = (s + 1) & mask;
        }
    }
    unmatched == 0
}
#[cold]
#[inline(never)]
fn match_params_slow(range_params: &[u8], cand_params: &[u8]) -> bool {
    const SMALL: usize = 8;
    let mut small = [const { MaybeUninit::<(&[u8], &[u8])>::uninit() }; SMALL];
    let mut sn = 0usize;
    let mut small_overflow = false;
    for (k, v) in (MediaParamsIter { rest: range_params }) {
        let mut found = false;
        for slot in &small[..sn] {
            // SAFETY: `small[..sn]` entries were initialized above.
            let (ek, ev) = unsafe { slot.assume_init() };
            if eq_ci(ek, k) {
                if !param_val_eq(ev, v) {
                    return false;
                }
                found = true;
                break;
            }
        }
        if !found {
            if sn == SMALL {
                small_overflow = true;
                break;
            }
            small[sn].write((k, v));
            sn += 1;
        }
    }
    if !small_overflow {
        if sn == 0 {
            return true;
        }
        // SAFETY: `small[..sn]` was initialized by the loop above.
        let init = unsafe { crate::simd::assume_init_slice(&small, sn) };
        let (mut matched_mask, mut unmatched) = (0u8, sn);
        for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
            for (idx, &(ek, ev)) in init.iter().enumerate() {
                if eq_ci(ek, ck) {
                    let bit = 1u8 << idx;
                    if (matched_mask & bit) == 0 {
                        if !param_val_eq(cv, ev) {
                            return false;
                        }
                        matched_mask |= bit;
                        unmatched -= 1;
                        if unmatched == 0 {
                            return true;
                        }
                    }
                    break;
                }
            }
        }
        return unmatched == 0;
    }
    const CAP: usize = 64;
    const TAB: usize = 128;
    const MASK: usize = TAB - 1;
    let seed = marbhttp_header_secure::_swar::splitmix64(marbhttp_header_secure::_swar::next_intmap_seed() ^ (range_params.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (cand_params.len() as u64).rotate_left(19));
    let mut entries = [const { MaybeUninit::<(&[u8], &[u8])>::uninit() }; CAP];
    let mut iter = MediaParamsIter { rest: range_params };
    let mut rn = 0usize;
    let mut tab = [0u8; TAB];
    let mut overflowed = false;
    for (k, v) in iter.by_ref() {
        let mut s = hash_bytes_ci_seeded(k, seed) & MASK;
        let mut found = false;
        while tab[s] != 0 {
            // SAFETY: `tab[s] - 1 < rn` points to an initialized entry.
            let (ek, ev) = unsafe { entries[(tab[s] - 1) as usize].assume_init() };
            if eq_ci(ek, k) {
                if !param_val_eq(ev, v) {
                    return false;
                }
                found = true;
                break;
            }
            s = (s + 1) & MASK;
        }
        if !found {
            if rn == CAP {
                overflowed = true;
                break;
            }
            entries[rn].write((k, v));
            tab[s] = (rn + 1) as u8;
            rn += 1;
        }
    }
    if overflowed {
        #[cfg(feature = "alloc")]
        {
            return match_params_alloc(range_params, cand_params, seed);
        }
        #[cfg(not(feature = "alloc"))]
        {
            // Pure `no_std` fallback: verify current 64-entry batch, then continue remaining batches in bounded stack space.
            let mut rest = range_params;
            while !rest.is_empty() {
                let mut batch_entries = [const { MaybeUninit::<(&[u8], &[u8])>::uninit() }; CAP];
                let mut batch_tab = [0u8; TAB];
                let mut bn = 0usize;
                let mut biter = MediaParamsIter { rest };
                let mut next_rest = b"".as_slice();
                loop {
                    let before = biter.rest;
                    let Some((k, v)) = biter.next() else {
                        break;
                    };
                    let mut s = hash_bytes_ci_seeded(k, seed) & MASK;
                    let mut found = false;
                    while batch_tab[s] != 0 {
                        // SAFETY: `batch_tab[s] - 1 < bn` points to an initialized entry.
                        let (ek, ev) = unsafe { batch_entries[(batch_tab[s] - 1) as usize].assume_init() };
                        if eq_ci(ek, k) {
                            if !param_val_eq(ev, v) {
                                return false;
                            }
                            found = true;
                            break;
                        }
                        s = (s + 1) & MASK;
                    }
                    if !found {
                        if bn == CAP {
                            next_rest = before;
                            break;
                        }
                        batch_entries[bn].write((k, v));
                        batch_tab[s] = (bn + 1) as u8;
                        bn += 1;
                    }
                }
                if bn > 0 {
                    // SAFETY: `batch_entries[..bn]` was initialized in the loop above.
                    let init = unsafe { crate::simd::assume_init_slice(&batch_entries, bn) };
                    let (mut matched_mask, mut unmatched) = (0u64, bn);
                    for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
                        let mut s = hash_bytes_ci_seeded(ck, seed) & MASK;
                        while batch_tab[s] != 0 {
                            let idx = (batch_tab[s] - 1) as usize;
                            let (ek, ev) = init[idx];
                            if eq_ci(ek, ck) {
                                let bit = 1u64 << idx;
                                if (matched_mask & bit) == 0 {
                                    if !param_val_eq(cv, ev) {
                                        return false;
                                    }
                                    matched_mask |= bit;
                                    unmatched -= 1;
                                }
                                break;
                            }
                            s = (s + 1) & MASK;
                        }
                        if unmatched == 0 {
                            break;
                        }
                    }
                    if unmatched != 0 {
                        return false;
                    }
                }
                rest = next_rest;
            }
            return true;
        }
    }
    if rn == 0 {
        return true;
    }
    // SAFETY: `entries[..rn]` was initialized by the loop above.
    let init = unsafe { crate::simd::assume_init_slice(&entries, rn) };
    let (mut matched_mask, mut unmatched) = (0u64, rn);
    for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
        let mut s = hash_bytes_ci_seeded(ck, seed) & MASK;
        while tab[s] != 0 {
            let idx = (tab[s] - 1) as usize;
            let (ek, ev) = init[idx];
            if eq_ci(ek, ck) {
                let bit = 1u64 << idx;
                if (matched_mask & bit) == 0 {
                    if !param_val_eq(cv, ev) {
                        return false;
                    }
                    matched_mask |= bit;
                    unmatched -= 1;
                    if unmatched == 0 {
                        return true;
                    }
                }
                break;
            }
            s = (s + 1) & MASK;
        }
    }
    unmatched == 0
}
impl<'a> MediaRange<'a> {
    #[doc = "Returns a zero-copy iterator over media-range parameters preceding `;q=`."]
    #[inline(always)]
    pub const fn params(&self) -> MediaParamsIter<'a> {
        MediaParamsIter { rest: self.params }
    }
    #[doc = "Returns RFC 9110 §12.5.1 specificity score (`type/subtype;params` > `type/subtype` > `type/*` > `*/*`)."]
    #[inline(always)]
    pub const fn specificity(&self) -> u16 {
        self.specificity
    }
    #[inline(always)]
    fn matches_params(&self, cand_params: &[u8]) -> bool {
        if self.params.is_empty() {
            true
        } else if cand_params.is_empty() {
            false
        } else if self.params == cand_params {
            true
        } else {
            match_params_slow(self.params, cand_params)
        }
    }
    #[inline(always)]
    fn matches_cand(&self, mt: &MediaCand<'_>) -> bool {
        (self.ty == b"*" || eq_ci(self.ty, mt.ty)) && (self.subtype == b"*" || eq_ci(self.subtype, mt.subtype)) && self.matches_params(mt.params)
    }
}
#[inline(always)]
const fn is_dominated(sc: (u16, u16), rsp: u16, rq: u16) -> bool {
    sc.0 > rsp || (sc.0 == rsp && (sc.1 == u16::MAX || (rq != 0 && sc.1 >= rq)))
}
#[inline(always)]
fn parse_chunk<'b, const CAP: usize, P: Copy>(
    chunk: &[&'b [u8]], parse: &mut impl FnMut(&'b [u8]) -> Option<P>, parsed: &mut [MaybeUninit<P>; CAP], orig: &mut [MaybeUninit<u8>; CAP], scores: &mut [MaybeUninit<(u16, u16)>; CAP],
) -> usize {
    let mut n = 0usize;
    for (i, &c) in chunk.iter().enumerate() {
        if let Some(p) = parse(c) {
            parsed[n].write(p);
            orig[n].write(i as u8);
            scores[n].write((0, 0));
            n += 1;
        }
    }
    n
}
#[inline(always)]
fn pick_best<'b>(chunk: &[&'b [u8]], orig: &[u8], scores: &[(u16, u16)], best: &mut Option<&'b [u8]>, bsc: &mut (u16, u16)) {
    for (&idx, &(sp, q)) in orig.iter().zip(scores.iter()) {
        if sp != 0 && q != 0 && q != u16::MAX && (q, sp) > *bsc {
            (*bsc, *best) = ((q, sp), Some(chunk[idx as usize]));
        }
    }
}
trait BucketIndex {
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], f: impl FnMut(usize, &mut (u16, u16)));
}
struct CandBuckets {
    head: [MaybeUninit<u8>; 32],
    next: [MaybeUninit<u8>; 32],
    seed: u64,
    indexed: bool,
}
impl CandBuckets {
    #[inline(always)]
    const fn empty() -> Self {
        Self { head: [const { MaybeUninit::uninit() }; 32], next: [const { MaybeUninit::uninit() }; 32], seed: 0, indexed: false }
    }
    #[inline(always)]
    fn build_n(len: usize, mut hash: impl FnMut(usize, u64) -> usize) -> Self {
        if len < 4 {
            return Self::empty();
        }
        let seed = marbhttp_header_secure::_swar::next_intmap_seed();
        let mut b = Self { head: [const { MaybeUninit::new(0xFF) }; 32], next: [const { MaybeUninit::uninit() }; 32], seed, indexed: true };
        for i in 0..len {
            let slot = hash(i, seed) & 31;
            // SAFETY: all 32 `head` entries were initialized to `0xFF` above.
            let prev = unsafe { b.head[slot].assume_init() };
            b.next[i].write(prev);
            b.head[slot].write(i as u8);
        }
        b
    }
    #[inline(always)]
    fn head_at(&self, slot: usize) -> u8 {
        // SAFETY: callers only call `head_at` when `self.indexed` is true, in which case all 32 `head` entries are initialized.
        unsafe { self.head[slot & 31].assume_init() }
    }
    #[inline(always)]
    fn next_at(&self, i: usize) -> u8 {
        // SAFETY: indices stored in `head`/`next` are always `< len`, and `build_n` initialized `next[..len]`.
        unsafe { self.next[i].assume_init() }
    }
}
impl BucketIndex for CandBuckets {
    #[inline(always)]
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], mut f: impl FnMut(usize, &mut (u16, u16))) {
        if self.indexed {
            let mut cur = self.head_at(hash(self.seed));
            while cur != 0xFF {
                let i = cur as usize;
                cur = self.next_at(i);
                f(i, &mut scores[i]);
            }
        } else {
            for (i, sc) in scores.iter_mut().enumerate() {
                f(i, sc);
            }
        }
    }
}
#[cfg(feature = "alloc")]
struct LargeCandBuckets {
    head: alloc::vec::Vec<usize>,
    next: alloc::vec::Vec<usize>,
    mask: usize,
    seed: u64,
}
#[cfg(feature = "alloc")]
impl LargeCandBuckets {
    fn build_n(len: usize, mut hash: impl FnMut(usize, u64) -> usize) -> Self {
        let seed = marbhttp_header_secure::_swar::next_intmap_seed();
        let tab_len = len.next_power_of_two().max(64);
        let mask = tab_len - 1;
        let mut head = alloc::vec![usize::MAX; tab_len];
        let mut next = alloc::vec![usize::MAX; len];
        for (i, next_slot) in next.iter_mut().enumerate() {
            let slot = hash(i, seed) & mask;
            *next_slot = head[slot];
            head[slot] = i;
        }
        Self { head, next, mask, seed }
    }
}
#[cfg(feature = "alloc")]
impl BucketIndex for LargeCandBuckets {
    #[inline(always)]
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], mut f: impl FnMut(usize, &mut (u16, u16))) {
        let mut cur = self.head[hash(self.seed) & self.mask];
        while cur != usize::MAX {
            let i = cur;
            cur = self.next[i];
            f(i, &mut scores[i]);
        }
    }
}
#[derive(Copy, Clone)]
struct MediaCandSpan {
    ty_off: u16,
    ty_len: u16,
    sub_len: u16,
    params_off: u16,
    params_len: u16,
}
impl MediaCandSpan {
    #[inline(always)]
    fn from_cand(raw: &[u8], c: &MediaCand<'_>) -> Option<Self> {
        let base = raw.as_ptr() as usize;
        Some(Self {
            ty_off: u16::try_from(c.ty.as_ptr() as usize - base).ok()?,
            ty_len: u16::try_from(c.ty.len()).ok()?,
            sub_len: u16::try_from(c.subtype.len()).ok()?,
            params_off: if c.params.is_empty() { 0 } else { u16::try_from(c.params.as_ptr() as usize - base).ok()? },
            params_len: u16::try_from(c.params.len()).ok()?,
        })
    }
    #[inline(always)]
    fn ty<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let o = self.ty_off as usize;
        &raw[o..o + self.ty_len as usize]
    }
    #[inline(always)]
    fn subtype<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let o = self.ty_off as usize + self.ty_len as usize + 1;
        &raw[o..o + self.sub_len as usize]
    }
    #[inline(always)]
    fn params<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        if self.params_len == 0 {
            b""
        } else {
            let o = self.params_off as usize;
            &raw[o..o + self.params_len as usize]
        }
    }
}
#[doc = "Pre-parsed, O(1)-indexed set of up to 32 offered media types for repeated zero-reparse [`Accept::negotiate_offered`] calls."]
pub struct OfferedMedia<'a> {
    raw: [MaybeUninit<&'a [u8]>; 32],
    spans: [MaybeUninit<MediaCandSpan>; 32],
    buckets: CandBuckets,
    len: u8,
}
impl<'a> OfferedMedia<'a> {
    #[doc = "Parses and indexes up to 32 valid offered media-type slices once for reuse across requests."]
    #[inline]
    pub fn new(offered: &[&'a [u8]]) -> Self {
        let (mut raw, mut spans, mut len) = ([const { MaybeUninit::<&'a [u8]>::uninit() }; 32], [const { MaybeUninit::<MediaCandSpan>::uninit() }; 32], 0usize);
        for &c in offered {
            if len == 32 {
                break;
            } else if let Some(p) = parse_media_cand(c)
                && let Some(sp) = MediaCandSpan::from_cand(c, &p)
            {
                raw[len].write(c);
                spans[len].write(sp);
                len += 1;
            }
        }
        // SAFETY: `raw[..len]` and `spans[..len]` were initialized in the loop above.
        let (raw_init, spans_init) = unsafe { (crate::simd::assume_init_slice(&raw, len), crate::simd::assume_init_slice(&spans, len)) };
        let buckets = CandBuckets::build_n(len, |i, seed| hash_media_ci(spans_init[i].ty(raw_init[i]), spans_init[i].subtype(raw_init[i]), seed));
        Self { raw, spans, buckets, len: len as u8 }
    }
    /// Internal bucket hash seed for testing randomized seeding.
    #[doc(hidden)]
    #[inline]
    pub const fn _bucket_seed(&self) -> u64 {
        self.buckets.seed
    }
    #[doc = "Returns the number of valid indexed offered media types."]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
    #[doc = "Returns `true` if no valid media types were indexed."]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}
#[doc = "Pre-parsed, O(1)-indexed set of up to 32 offered BCP 47 language tags for repeated zero-reparse [`AcceptLanguage::negotiate_offered`] calls."]
pub struct OfferedLanguages<'a> {
    raw: [MaybeUninit<&'a [u8]>; 32],
    trim: [MaybeUninit<u8>; 32],
    buckets: CandBuckets,
    len: u8,
}
impl<'a> OfferedLanguages<'a> {
    #[doc = "Validates and indexes up to 32 offered BCP 47 language tags once for reuse across requests."]
    #[inline]
    pub fn new(offered: &[&'a [u8]]) -> Self {
        let (mut raw, mut trim, mut len) = ([const { MaybeUninit::<&'a [u8]>::uninit() }; 32], [const { MaybeUninit::<u8>::uninit() }; 32], 0usize);
        for &c in offered {
            if len == 32 {
                break;
            } else if let Some(t) = valid_offered_lang(c) {
                let lead = t.as_ptr() as usize - c.as_ptr() as usize;
                let trail = c.len() - lead - t.len();
                let packed = if lead < 15 && trail < 15 { ((lead as u8) << 4) | (trail as u8) } else { 0xFF };
                raw[len].write(c);
                trim[len].write(packed);
                len += 1;
            }
        }
        // SAFETY: `raw[..len]` and `trim[..len]` were initialized in the loop above.
        let (raw_init, trim_init) = unsafe { (crate::simd::assume_init_slice(&raw, len), crate::simd::assume_init_slice(&trim, len)) };
        let buckets = CandBuckets::build_n(len, |i, seed| hash_lang_primary_ci(Self::trimmed_at(raw_init[i], trim_init[i]), seed));
        Self { raw, trim, buckets, len: len as u8 }
    }
    /// Internal bucket hash seed for testing randomized seeding.
    #[doc(hidden)]
    #[inline]
    pub const fn _bucket_seed(&self) -> u64 {
        self.buckets.seed
    }
    #[inline(always)]
    fn trimmed_at(c: &'a [u8], packed: u8) -> &'a [u8] {
        if packed == 0 {
            c
        } else if packed != 0xFF {
            let lead = (packed >> 4) as usize;
            let trail = (packed & 0x0F) as usize;
            &c[lead..c.len() - trail]
        } else {
            trim_ows(c)
        }
    }
    #[doc = "Returns the number of valid indexed offered language tags."]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
    #[doc = "Returns `true` if no valid language tags were indexed."]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}
trait NegotiateOps<'b, 'r> {
    type Cand: Copy;
    type Range: Copy;
    fn parse_cand(raw: &'b [u8]) -> Option<Self::Cand>;
    fn hash_cand(cand: &Self::Cand, seed: u64) -> usize;
    fn score_range<B: BucketIndex>(r: &Self::Range, cands: &[Self::Cand], buckets: &B, scores: &mut [(u16, u16)]);
}
struct MediaNegOps;
impl<'b, 'r> NegotiateOps<'b, 'r> for MediaNegOps {
    type Cand = MediaCand<'b>;
    type Range = MediaRange<'r>;
    #[inline(always)]
    fn parse_cand(raw: &'b [u8]) -> Option<Self::Cand> {
        parse_media_cand(raw)
    }
    #[inline(always)]
    fn hash_cand(cand: &Self::Cand, seed: u64) -> usize {
        hash_media_ci(cand.ty, cand.subtype, seed)
    }
    #[inline(always)]
    fn score_range<B: BucketIndex>(r: &Self::Range, cands: &[Self::Cand], buckets: &B, scores: &mut [(u16, u16)]) {
        score_media_range(r, cands, buckets, scores);
    }
}
struct LangNegOps;
impl<'b, 'r> NegotiateOps<'b, 'r> for LangNegOps {
    type Cand = &'b [u8];
    type Range = LanguageRange<'r>;
    #[inline(always)]
    fn parse_cand(raw: &'b [u8]) -> Option<Self::Cand> {
        valid_offered_lang(raw)
    }
    #[inline(always)]
    fn hash_cand(cand: &Self::Cand, seed: u64) -> usize {
        hash_lang_primary_ci(cand, seed)
    }
    #[inline(always)]
    fn score_range<B: BucketIndex>(r: &Self::Range, cands: &[Self::Cand], buckets: &B, scores: &mut [(u16, u16)]) {
        score_lang_range(r, cands, buckets, scores);
    }
}
#[inline]
fn negotiate_single_chunk<'b, 'r, const CAP: usize, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range>>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    let (mut parsed, mut orig, mut scores, mut best, mut bsc) =
        ([const { MaybeUninit::<O::Cand>::uninit() }; CAP], [const { MaybeUninit::<u8>::uninit() }; CAP], [const { MaybeUninit::<(u16, u16)>::uninit() }; CAP], None, (0u16, 0u16));
    let n = parse_chunk::<CAP, O::Cand>(offered, &mut O::parse_cand, &mut parsed, &mut orig, &mut scores);
    if n == 0 {
        return None;
    }
    // SAFETY: `parse_chunk` initialized the first `n <= CAP` elements of `parsed`, `orig`, and `scores`.
    let (ps, os, ss) = unsafe { (crate::simd::assume_init_slice(&parsed, n), crate::simd::assume_init_slice(&orig, n), crate::simd::assume_init_slice_mut(&mut scores, n)) };
    let idx = CandBuckets::build_n(ps.len(), |i, seed| O::hash_cand(&ps[i], seed));
    for item in ranges_iter {
        O::score_range(&item, ps, &idx, ss);
    }
    pick_best(offered, os, ss, &mut best, &mut bsc);
    best
}
#[cold]
#[inline(never)]
fn negotiate_core_large<'b, 'r, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range> + Clone>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    if offered.len() <= 32 {
        return negotiate_single_chunk::<32, O, I>(offered, ranges_iter);
    }
    #[cfg(feature = "alloc")]
    {
        let mut parsed = alloc::vec::Vec::with_capacity(offered.len());
        let mut orig = alloc::vec::Vec::with_capacity(offered.len());
        for (i, &c) in offered.iter().enumerate() {
            if let Some(p) = O::parse_cand(c) {
                parsed.push(p);
                orig.push(i);
            }
        }
        if parsed.is_empty() {
            return None;
        }
        let mut scores = alloc::vec![(0u16, 0u16); parsed.len()];
        let idx = LargeCandBuckets::build_n(parsed.len(), |i, seed| O::hash_cand(&parsed[i], seed));
        for item in ranges_iter {
            O::score_range(&item, &parsed, &idx, &mut scores);
        }
        let (mut best, mut bsc) = (None, (0u16, 0u16));
        for (&oi, &(sp, q)) in orig.iter().zip(scores.iter()) {
            if sp != 0 && q != 0 && q != u16::MAX && (q, sp) > bsc {
                (bsc, best) = ((q, sp), Some(offered[oi]));
            }
        }
        best
    }
    #[cfg(not(feature = "alloc"))]
    {
        let (mut parsed, mut orig, mut scores, mut best, mut bsc) =
            ([const { MaybeUninit::<O::Cand>::uninit() }; 32], [const { MaybeUninit::<u8>::uninit() }; 32], [const { MaybeUninit::<(u16, u16)>::uninit() }; 32], None, (0u16, 0u16));
        for chunk in offered.chunks(32) {
            let n = parse_chunk::<32, O::Cand>(chunk, &mut O::parse_cand, &mut parsed, &mut orig, &mut scores);
            if n == 0 {
                continue;
            }
            // SAFETY: `parse_chunk` initialized the first `n <= 32` elements of `parsed`, `orig`, and `scores`.
            let (ps, os, ss) = unsafe { (crate::simd::assume_init_slice(&parsed, n), crate::simd::assume_init_slice(&orig, n), crate::simd::assume_init_slice_mut(&mut scores, n)) };
            let idx = CandBuckets::build_n(ps.len(), |i, seed| O::hash_cand(&ps[i], seed));
            for item in ranges_iter.clone() {
                O::score_range(&item, ps, &idx, ss);
            }
            pick_best(chunk, os, ss, &mut best, &mut bsc);
        }
        best
    }
}
#[inline]
fn negotiate_core<'b, 'r, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range> + Clone>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    if offered.is_empty() {
        None
    } else if offered.len() > 8 {
        negotiate_core_large::<O, I>(offered, ranges_iter)
    } else {
        negotiate_single_chunk::<8, O, I>(offered, ranges_iter)
    }
}
#[inline]
fn score_media_core<'a, const HAS_PARAMS: bool, B: BucketIndex>(mr: &MediaRange<'_>, buckets: &B, scores: &mut [(u16, u16)], rsp: u16, rq: u16, new_q: u16, get: impl Fn(usize) -> (&'a [u8], &'a [u8], &'a [u8])) {
    match mr.specificity >> 8 {
        0 => {
            for (i, sc) in scores.iter_mut().enumerate() {
                if !is_dominated(*sc, rsp, rq) && (!HAS_PARAMS || mr.matches_params(get(i).2)) {
                    *sc = (rsp, new_q);
                }
            }
        }
        1 => {
            let (tl, t0) = (mr.ty.len(), mr.ty[0] | 0x20);
            for (i, sc) in scores.iter_mut().enumerate() {
                if !is_dominated(*sc, rsp, rq) {
                    let (ty, _, params) = get(i);
                    if ty.len() == tl && (ty[0] | 0x20) == t0 && eq_ci(mr.ty, ty) && (!HAS_PARAMS || mr.matches_params(params)) {
                        *sc = (rsp, new_q);
                    }
                }
            }
        }
        _ => {
            let (tl, sl, s0) = (mr.ty.len(), mr.subtype.len(), mr.subtype[0] | 0x20);
            buckets.for_each_cand(
                |seed| hash_media_ci(mr.ty, mr.subtype, seed),
                scores,
                |i, sc| {
                    if !is_dominated(*sc, rsp, rq) {
                        let (ty, sub, params) = get(i);
                        if sub.len() == sl && ty.len() == tl && (sub[0] | 0x20) == s0 && eq_ci(mr.subtype, sub) && eq_ci(mr.ty, ty) && (!HAS_PARAMS || mr.matches_params(params)) {
                            *sc = (rsp, new_q);
                        }
                    }
                },
            );
        }
    }
}
#[inline(always)]
fn score_media_dispatch<'a, B: BucketIndex>(mr: &MediaRange<'_>, buckets: &B, scores: &mut [(u16, u16)], get: impl Fn(usize) -> (&'a [u8], &'a [u8], &'a [u8])) {
    let (rsp, rq) = (mr.specificity + 1, mr.q);
    let new_q = if rq == 0 { u16::MAX } else { rq };
    if mr.params.is_empty() {
        score_media_core::<false, B>(mr, buckets, scores, rsp, rq, new_q, get);
    } else {
        score_media_core::<true, B>(mr, buckets, scores, rsp, rq, new_q, get);
    }
}
#[inline(always)]
fn score_media_range<B: BucketIndex>(mr: &MediaRange<'_>, cands: &[MediaCand<'_>], buckets: &B, scores: &mut [(u16, u16)]) {
    score_media_dispatch(mr, buckets, scores, |i| (cands[i].ty, cands[i].subtype, cands[i].params));
}
#[inline(always)]
fn score_media_range_offered(mr: &MediaRange<'_>, offered: &OfferedMedia<'_>, scores: &mut [(u16, u16)]) {
    let n = offered.len as usize;
    // SAFETY: `OfferedMedia::new` initialized `raw[..n]` and `spans[..n]`.
    let (raw, spans) = unsafe { (crate::simd::assume_init_slice(&offered.raw, n), crate::simd::assume_init_slice(&offered.spans, n)) };
    score_media_dispatch(mr, &offered.buckets, scores, |i| (spans[i].ty(raw[i]), spans[i].subtype(raw[i]), spans[i].params(raw[i])));
}
#[inline]
fn score_lang_core<'a, B: BucketIndex>(lr: &LanguageRange<'_>, buckets: &B, scores: &mut [(u16, u16)], get: impl Fn(usize) -> &'a [u8]) {
    let (rq, new_q) = (lr.q, if lr.q == 0 { u16::MAX } else { lr.q });
    if lr.tag == b"*" {
        for sc in scores.iter_mut() {
            if !is_dominated(*sc, 1, rq) {
                *sc = (1, new_q);
            }
        }
    } else {
        let (rlen, r0, rsp) = (lr.tag.len(), lr.tag[0] | 0x20, lr.tag.len().min(u16::MAX as usize - 1) as u16 + 1);
        buckets.for_each_cand(
            |seed| hash_lang_primary_ci(lr.tag, seed),
            scores,
            |i, sc| {
                if !is_dominated(*sc, rsp, rq) {
                    let t = get(i);
                    if t.len() >= rlen && (t[0] | 0x20) == r0 && (t.len() == rlen || t[rlen] == b'-') && eq_ci(&t[..rlen], lr.tag) {
                        *sc = (rsp, new_q);
                    }
                }
            },
        );
    }
}
#[inline(always)]
fn score_lang_range<B: BucketIndex>(lr: &LanguageRange<'_>, cands: &[&[u8]], buckets: &B, scores: &mut [(u16, u16)]) {
    score_lang_core(lr, buckets, scores, |i| cands[i]);
}
#[inline(always)]
fn score_lang_range_offered(lr: &LanguageRange<'_>, offered: &OfferedLanguages<'_>, scores: &mut [(u16, u16)]) {
    let n = offered.len as usize;
    // SAFETY: `OfferedLanguages::new` initialized `raw[..n]` and `trim[..n]`.
    let (raw, trim) = unsafe { (crate::simd::assume_init_slice(&offered.raw, n), crate::simd::assume_init_slice(&offered.trim, n)) };
    score_lang_core(lr, &offered.buckets, scores, |i| OfferedLanguages::trimmed_at(raw[i], trim[i]));
}
#[derive(Copy, Clone, Debug)]
struct MediaRangeSpan {
    /// Bits 0..12: `ty_off` (0..4095), bits 12..16: `p_cnt` (0..7) | `base_spec` (2 bits) packed across w0/w1/w2.
    w0: u16,
    w1: u16,
    w2: u16,
}
impl MediaRangeSpan {
    #[inline]
    fn from_range(base: usize, r: &MediaRange<'_>) -> Option<Self> {
        let ty_off = r.ty.as_ptr() as usize - base;
        let ty_len = r.ty.len();
        let sub_len = r.subtype.len();
        let base_spec = (r.specificity >> 8) as usize;
        let p_cnt = (r.specificity & 0xFF) as usize;
        let params_len = r.params.len();
        let params_delta = if params_len == 0 {
            0usize
        } else {
            let sub_end = ty_off + ty_len + 1 + sub_len;
            let p_off = r.params.as_ptr() as usize - base;
            let d = p_off.checked_sub(sub_end)?;
            if !(1..=8).contains(&d) {
                return None;
            }
            d - 1
        };
        if ty_off >= 4096 || ty_len >= 64 || sub_len >= 128 || params_len >= 32 || p_cnt >= 8 || r.q > 1000 {
            return None;
        }
        // w0 (16b): ty_off (12b) | base_spec (2b) | p_cnt_lo (2b)
        // w1 (16b): q (10b) | ty_len (6b)
        // w2 (16b): sub_len (7b) | params_len (5b) | params_delta (3b) | p_cnt_hi (1b)
        let w0 = (ty_off as u16) | ((base_spec as u16) << 12) | (((p_cnt & 3) as u16) << 14);
        let w1 = r.q | ((ty_len as u16) << 10);
        let w2 = (sub_len as u16) | ((params_len as u16) << 7) | ((params_delta as u16) << 12) | (((p_cnt >> 2) as u16) << 15);
        Some(Self { w0, w1, w2 })
    }
    #[inline(always)]
    fn resolve<'a>(&self, raw: &'a [u8]) -> MediaRange<'a> {
        let to = (self.w0 & 0x0FFF) as usize;
        let base_spec = (self.w0 >> 12) & 3;
        let p_cnt = ((self.w0 >> 14) & 3) | ((self.w2 >> 15) << 2);
        let q = self.w1 & 0x03FF;
        let tl = (self.w1 >> 10) as usize;
        let sl = (self.w2 & 0x7F) as usize;
        let pl = ((self.w2 >> 7) & 0x1F) as usize;
        let so = to + tl + 1;
        let params = if pl == 0 {
            b"".as_slice()
        } else {
            let po = so + sl + (((self.w2 >> 12) & 7) as usize) + 1;
            &raw[po..po + pl]
        };
        MediaRange { ty: &raw[to..to + tl], subtype: &raw[so..so + sl], q, params, specificity: (base_spec << 8) | p_cnt }
    }
}
#[derive(Copy, Clone, Debug)]
struct LangRangeSpan(u32);
impl LangRangeSpan {
    #[inline(always)]
    fn from_range(base: usize, r: &LanguageRange<'_>) -> Option<Self> {
        let off = r.tag.as_ptr() as usize - base;
        let len = r.tag.len();
        if off >= 32_768 || len >= 128 || r.q > 1000 {
            return None;
        }
        Some(Self((r.q as u32) | ((len as u32) << 10) | ((off as u32) << 17)))
    }
    #[inline(always)]
    fn resolve<'a>(&self, raw: &'a [u8]) -> LanguageRange<'a> {
        let q = (self.0 & 0x03FF) as u16;
        let len = ((self.0 >> 10) & 0x7F) as usize;
        let o = (self.0 >> 17) as usize;
        LanguageRange { tag: &raw[o..o + len], q }
    }
}
macro_rules! def_negotiated_header {
    ($ty:ident, $iter:ident, $item:ident, $span:ident, $inline_cap:literal, $offered_ty:ident, $kh:ident, $parse_fn:ident, $scan:ident, $parse_cand:expr, $neg_ops:ty, $range_meta:expr, $matches_one:expr, $score_offered:expr, $tdoc:literal, $idoc:literal, $pdoc:literal, $itdoc:literal, $qdoc:literal, $ndoc:literal, $pfdoc:literal) => {
        #[doc = $idoc]
        #[derive(Clone, Debug)]
        pub struct $iter<'a> {
            hdr: &'a $ty<'a>,
            idx: u8,
            tail_off: usize,
        }
        impl<'a> Iterator for $iter<'a> {
            type Item = $item<'a>;
            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                if self.idx < self.hdr.cached_len {
                    // SAFETY: `$parse_fn` initialized `spans[..cached_len]`.
                    let sp = unsafe { self.hdr.spans[self.idx as usize].assume_init() };
                    self.idx += 1;
                    return Some(sp.resolve(self.hdr.raw));
                }
                if self.tail_off >= self.hdr.raw.len() {
                    return None;
                }
                let b = &self.hdr.raw[self.tail_off..];
                let i = skip_ows_sep(b, 0, b',');
                if i >= b.len() {
                    self.tail_off = self.hdr.raw.len();
                    return None;
                }
                let Ok((it, ni)) = $scan::<false>(b, i) else {
                    self.tail_off = self.hdr.raw.len();
                    return None;
                };
                self.tail_off += ni;
                Some(it)
            }
        }
        impl core::iter::FusedIterator for $iter<'_> {}
        #[doc = $tdoc]
        #[derive(Copy, Clone)]
        pub struct $ty<'a> {
            raw: &'a [u8],
            spans: [MaybeUninit<$span>; $inline_cap],
            tail_off: u32,
            cached_len: u8,
        }
        impl fmt::Debug for $ty<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // SAFETY: `$parse_fn` initialized `spans[..cached_len]`.
                let spans = unsafe { crate::simd::assume_init_slice(&self.spans, self.cached_len as usize) };
                f.debug_struct(stringify!($ty)).field("raw", &self.raw).field("spans", &spans).field("tail_off", &self.tail_off).finish()
            }
        }
        impl PartialEq for $ty<'_> {
            #[inline(always)]
            fn eq(&self, other: &Self) -> bool {
                self.raw == other.raw
            }
        }
        impl Eq for $ty<'_> {}
        impl<'a> $ty<'a> {
            #[doc = $pdoc]
            #[inline]
            pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> {
                $parse_fn(input)
            }
            #[doc = $itdoc]
            #[inline(always)]
            pub const fn iter(&self) -> $iter<'_> {
                $iter { hdr: self, idx: 0, tail_off: self.tail_off as usize }
            }
            #[doc = $qdoc]
            #[inline]
            pub fn quality(&self, cand: &[u8]) -> u16 {
                let Some(p) = ($parse_cand)(cand) else {
                    return 0;
                };
                let mut sc = (0u16, 0u16);
                for r in self.iter() {
                    let (rsp, rq) = ($range_meta)(&r);
                    if !is_dominated(sc, rsp, rq) && ($matches_one)(&r, &p) {
                        sc = (rsp, if rq == 0 { u16::MAX } else { rq });
                    }
                }
                if sc.0 == 0 || sc.1 == u16::MAX {
                    0
                } else {
                    sc.1
                }
            }
            #[inline(never)]
            fn negotiate_inner<'b>(&self, offered: &[&'b [u8]]) -> Option<&'b [u8]> {
                negotiate_core::<$neg_ops, _>(offered, self.iter())
            }
            #[doc = $ndoc]
            #[inline]
            pub fn negotiate<'b>(&self, offered: &[&'b [u8]]) -> Option<&'b [u8]> {
                self.negotiate_inner(offered)
            }
            #[inline(never)]
            fn negotiate_offered_inner<'b>(&self, offered: &$offered_ty<'b>) -> Option<&'b [u8]> {
                let n = offered.len as usize;
                if n == 0 {
                    return None;
                }
                let mut scores = [const { MaybeUninit::<(u16, u16)>::uninit() }; 32];
                for s in &mut scores[..n] {
                    s.write((0, 0));
                }
                // SAFETY: the loop above initialized the first `n <= 32` elements of `scores`.
                let ss = unsafe { crate::simd::assume_init_slice_mut(&mut scores, n) };
                for item in self.iter() {
                    ($score_offered)(&item, offered, ss);
                }
                let (mut best, mut bsc) = (None, (0u16, 0u16));
                for (i, &(sp, q)) in ss.iter().enumerate() {
                    if sp != 0 && q != 0 && q != u16::MAX && (q, sp) > bsc {
                        // SAFETY: `offered.raw[..n]` was initialized in `new`, and `i < n`.
                        (bsc, best) = ((q, sp), Some(unsafe { offered.raw[i].assume_init() }));
                    }
                }
                best
            }
            #[doc = "Selects the highest-ranked value from a pre-parsed, O(1)-indexed offered set without reparsing offered items."]
            #[inline]
            pub fn negotiate_offered<'b>(&self, offered: &$offered_ty<'b>) -> Option<&'b [u8]> {
                self.negotiate_offered_inner(offered)
            }
        }
        crate::impl_typed_header!($ty<'a>, MediaError, $kh, |v| Self::parse(v), |self, out| {
            out.try_extend_from_slice(self.raw)?;
            Ok(self.raw.len())
        });
        #[doc = $pfdoc]
        pub fn $parse_fn(input: &[u8]) -> Result<$ty<'_>, MediaError> {
            let (len, mut i, base, mut spans, mut cached_len, mut tail_off) = (input.len(), 0usize, input.as_ptr() as usize, [const { MaybeUninit::<$span>::uninit() }; $inline_cap], 0u8, input.len());
            while i < len {
                i = skip_ows_sep(input, i, b',');
                if i >= len {
                    break;
                }
                let start = i;
                let (item, ni) = $scan::<true>(input, i)?;
                if tail_off == len {
                    if (cached_len as usize) < $inline_cap
                        && let Some(sp) = $span::from_range(base, &item)
                    {
                        spans[cached_len as usize].write(sp);
                        cached_len += 1;
                    } else {
                        tail_off = start;
                    }
                }
                i = ni;
            }
            Ok($ty { raw: input, spans, tail_off: tail_off.min(u32::MAX as usize) as u32, cached_len })
        }
    };
}
def_negotiated_header!(
    Accept,
    AcceptIter,
    MediaRange,
    MediaRangeSpan,
    8,
    OfferedMedia,
    Accept,
    parse_accept,
    scan_media_range,
    parse_media_cand,
    MediaNegOps,
    |mr: &MediaRange<'_>| (mr.specificity + 1, mr.q),
    |mr: &MediaRange<'_>, mt: &MediaCand<'_>| mr.matches_cand(mt),
    score_media_range_offered,
    "Validated zero-copy RFC 9110 §12.5.1 `Accept` header value.",
    "Zero-copy iterator over validated [`MediaRange`] entries in an [`Accept`] header.",
    "Parses and validates an RFC 9110 §12.5.1 `Accept` header value.",
    "Returns a zero-copy iterator over parsed [`MediaRange`] items.",
    "Returns the effective quality weight (`0..=1000`, `0` if unmatched or excluded) for `media_type`.",
    "Selects the highest-ranked media type from `offered` per RFC 9110 §12.5.1 (`q`, then specificity, then `offered` order).",
    "Parses and validates an RFC 9110 §12.5.1 `Accept` header value in O(N) time and O(1) stack space."
);
#[inline]
fn scan_lang_tag(b: &[u8], mut i: usize) -> Option<usize> {
    let (len, start) = (b.len(), i);
    if i >= len {
        return None;
    } else if b[i] == b'*' {
        return Some(i + 1);
    }
    while i < len && b[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == start || i - start > 8 {
        return None;
    }
    while i < len && b[i] == b'-' {
        i += 1;
        let ss = i;
        while i < len && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i == ss || i - ss > 8 {
            return None;
        }
    }
    Some(i)
}
#[inline]
fn scan_lang_range<const VALIDATE: bool>(b: &[u8], i: usize) -> Result<(LanguageRange<'_>, usize), MediaError> {
    let len = b.len();
    let te = if VALIDATE { scan_lang_tag(b, i).ok_or(MediaError::InvalidAcceptLanguage)? } else { skip_trusted_token(b, i) };
    let (tag, mut q, mut pos) = (&b[i..te], 1000u16, skip_ows(b, te));
    if pos < len && b[pos] == b';' {
        (q, pos) = parse_weight_param::<VALIDATE>(b, pos + 1)?;
        pos = skip_ows(b, pos);
    }
    if pos < len {
        if VALIDATE {
            ensure!(b[pos] == b',', MediaError::InvalidAcceptLanguage);
        }
        pos += 1;
    }
    Ok((LanguageRange { tag, q }, pos))
}
#[inline(always)]
fn lang_matches(rtag: &[u8], t: &[u8]) -> bool {
    rtag == b"*" || (t.len() >= rtag.len() && (t.len() == rtag.len() || t[rtag.len()] == b'-') && eq_ci(&t[..rtag.len()], rtag))
}
#[inline(always)]
fn valid_offered_lang(tag: &[u8]) -> Option<&[u8]> {
    let t = trim_ows(tag);
    (!t.is_empty() && t != b"*" && scan_lang_tag(t, 0) == Some(t.len())).then_some(t)
}
#[doc = "Single zero-copy language-range item from an RFC 9110 §12.5.4 `Accept-Language` header."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LanguageRange<'a> {
    #[doc = "BCP 47 language-range tag or `b\"*\"`."]
    pub tag: &'a [u8],
    #[doc = "Fixed-point quality weight in `0..=1000`."]
    pub q: u16,
}
def_negotiated_header!(
    AcceptLanguage,
    AcceptLanguageIter,
    LanguageRange,
    LangRangeSpan,
    8,
    OfferedLanguages,
    AcceptLanguage,
    parse_accept_language,
    scan_lang_range,
    valid_offered_lang,
    LangNegOps,
    |lr: &LanguageRange<'_>| (if lr.tag == b"*" { 1 } else { lr.tag.len().min(u16::MAX as usize - 1) as u16 + 1 }, lr.q),
    |lr: &LanguageRange<'_>, t: &&[u8]| lang_matches(lr.tag, t),
    score_lang_range_offered,
    "Validated zero-copy RFC 9110 §12.5.4 `Accept-Language` header value.",
    "Zero-copy iterator over validated [`LanguageRange`] entries in an [`AcceptLanguage`] header.",
    "Parses and validates an RFC 9110 §12.5.4 `Accept-Language` header value.",
    "Returns a zero-copy iterator over parsed [`LanguageRange`] items.",
    "Returns the effective quality weight (`0..=1000`, `0` if unmatched or excluded) for BCP 47 `tag`.",
    "Selects the highest-ranked language tag from `offered` per RFC 9110 §12.5.4 (`q`, then prefix specificity, then `offered` order).",
    "Parses and validates an RFC 9110 §12.5.4 `Accept-Language` header value in O(N) time and O(1) stack space."
);
#[doc = "Parsed zero-allocation RFC 9110 §8.4 `Content-Encoding` header value (comma-separated content-coding tokens)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ContentEncoding<'a> {
    raw: &'a [u8],
}
crate::def_token_list_iter!("Zero-allocation iterator over validated content-coding tokens in a [`ContentEncoding`] header value.", ContentEncodingIter);
impl<'a> ContentEncoding<'a> {
    #[doc = "Parses an RFC 9110 §8.4 `Content-Encoding` header value."]
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, MediaError> {
        parse_content_encoding(input)
    }
    #[doc = "Returns a zero-allocation iterator over listed content-coding token slices in wire order."]
    #[inline(always)]
    pub const fn iter(&self) -> ContentEncodingIter<'a> {
        ContentEncodingIter(TokenListIter::new(self.raw))
    }
    #[doc = "Returns `true` if `coding` is listed (ASCII case-insensitive)."]
    #[inline]
    pub fn contains(&self, coding: &[u8]) -> bool {
        self.iter().any(|c| eq_ci(c, coding))
    }
    #[doc = "Returns `true` if `coding` is listed (treating `x-gzip` as an alias for `gzip`)."]
    #[inline]
    pub fn contains_coding(&self, coding: ContentCoding) -> bool {
        self.iter().any(|c| classify_coding(c) == coding as u8)
    }
    #[doc = "Encodes this `Content-Encoding` header value into `out` without allocation."]
    #[inline]
    pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        crate::encode_raw_token_list(self.raw, out)
    }
    #[doc = "Formats this `Content-Encoding` header value into `dst` without allocation, returning `None` if `dst` is too small."]
    #[inline]
    pub fn format_into(&self, dst: &mut [u8]) -> Option<usize> {
        crate::format_raw_token_list_uninit(self.raw, crate::simd::slice_as_uninit_mut(dst))
    }
}
crate::impl_typed_header!(ContentEncoding<'a>, MediaError, ContentEncoding);
impl fmt::Display for ContentEncoding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::display_raw_token_list(self.raw, f)
    }
}
#[doc = "Parses an RFC 9110 §8.4 `Content-Encoding` header value (non-empty comma-separated `token` list)."]
#[inline]
pub fn parse_content_encoding(input: &[u8]) -> Result<ContentEncoding<'_>, MediaError> {
    let (raw, count, _) = validate_token_list(input, MediaError::InvalidContentEncoding)?;
    ensure!(count > 0, MediaError::InvalidContentEncoding);
    Ok(ContentEncoding { raw })
}
#[inline]
fn coding_bytes(c: &ContentCoding) -> &[u8] {
    c.as_str().as_bytes()
}
#[doc = "Encodes a slice of [`ContentCoding`] values as a comma-separated RFC 9110 `Content-Encoding` header into `out` without allocation."]
#[inline(always)]
pub fn encode_content_encoding<S: crate::ByteSink + ?Sized>(codings: &[ContentCoding], out: &mut S) -> Result<usize, crate::SinkOverflow> {
    crate::encode_mapped_tokens_dyn(codings, coding_bytes, &mut crate::as_dyn_sink(out))
}
#[doc = "Formats a slice of [`ContentCoding`] values as a comma-separated RFC 9110 `Content-Encoding` header into `dst` without allocation."]
#[inline]
pub fn format_content_encoding_into(codings: &[ContentCoding], dst: &mut [u8]) -> Option<usize> {
    encode_content_encoding(codings, &mut crate::SliceSink::new(dst)).ok()
}

crate::def_err_enum!(#[doc = "Error returned when building a structured RFC 9110 `Content-Type` media-type."] pub enum MediaTypeBuildError {
    InvalidType => "invalid media type token",
    InvalidSubtype => "invalid media subtype token",
    InvalidParamName => "invalid media-type parameter name token",
    ControlChar => "media-type contains a forbidden control character (CR/LF/NUL/CTL)",
    InvalidUtf8 => "media-type parameter value is not valid UTF-8",
    BufferTooSmall => "destination byte sink overflow while encoding media-type",
});

impl From<crate::SinkOverflow> for MediaTypeBuildError {
    #[inline(always)]
    fn from(_: crate::SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}

#[inline(always)]
const fn is_encode_ctl(b: u8) -> bool {
    marbhttp_header_secure::_swar::is_ctl_byte(b) || b == b'\t'
}

#[inline]
fn validate_token_field(s: &[u8], invalid_err: MediaTypeBuildError) -> Result<(), MediaTypeBuildError> {
    if !s.is_empty() && crate::simd::scan_token_end(s, 0) == s.len() {
        return Ok(());
    }
    if s.iter().any(|&b| is_encode_ctl(b)) {
        Err(MediaTypeBuildError::ControlChar)
    } else {
        Err(invalid_err)
    }
}

#[inline(never)]
fn write_media_head_dyn(ty: &[u8], subtype: &[u8], out: &mut dyn crate::ByteSink) -> Result<(), MediaTypeBuildError> {
    validate_token_field(ty, MediaTypeBuildError::InvalidType)?;
    validate_token_field(subtype, MediaTypeBuildError::InvalidSubtype)?;
    marbhttp_header_secure::write_atomic(out, |o| {
        o.try_extend_from_slice(ty)?;
        o.try_push(b'/')?;
        o.try_extend_from_slice(subtype)?;
        Ok(())
    })
    .map(|_| ())
}

#[inline(never)]
fn write_media_param_dyn(name: &[u8], value: &[u8], out: &mut dyn crate::ByteSink) -> Result<(), MediaTypeBuildError> {
    validate_token_field(name, MediaTypeBuildError::InvalidParamName)?;
    marbhttp_header_secure::write_atomic(out, |o| {
        o.try_extend_from_slice(b"; ")?;
        o.try_extend_from_slice(name)?;
        o.try_push(b'=')?;
        if value.is_empty() {
            o.try_extend_from_slice(b"\"\"")?;
            return Ok(());
        }
        let tok_end = crate::simd::scan_token_end(value, 0);
        if tok_end == value.len() {
            o.try_extend_from_slice(value)?;
            return Ok(());
        }
        o.try_push(b'"')?;
        let (mut run, mut i) = (0usize, tok_end);
        while i < value.len() {
            let b = value[i];
            if is_encode_ctl(b) {
                return Err(MediaTypeBuildError::ControlChar);
            }
            if b == b'"' || b == b'\\' {
                if i > run {
                    o.try_extend_from_slice(&value[run..i])?;
                }
                o.try_extend_from_slice(&[b'\\', b])?;
                run = i + 1;
            }
            i += 1;
        }
        if run < value.len() {
            o.try_extend_from_slice(&value[run..])?;
        }
        o.try_push(b'"')?;
        Ok(())
    })
    .map(|_| ())
}

/// Zero-allocation, injection-safe structured RFC 9110 §8.3.1 `Content-Type` media-type builder.
///
/// Validates `type`, `subtype`, and parameter names as RFC 9110 `token`s, automatically quotes and
/// escapes non-token parameter values (`\"`, `\\`), and rejects CR, LF, NUL, and control characters.
pub struct MediaTypeBuilder<'a, S: crate::ByteSink + ?Sized> {
    out: &'a mut S,
    start: usize,
}

impl<S: crate::ByteSink + ?Sized> fmt::Debug for MediaTypeBuilder<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaTypeBuilder").field("written", &self.len()).finish()
    }
}

impl<'a, S: crate::ByteSink + ?Sized> MediaTypeBuilder<'a, S> {
    /// Starts building `ty/subtype` into `out`, validating both tokens and rejecting CTL bytes.
    #[inline(always)]
    pub fn new(ty: &[u8], subtype: &[u8], out: &'a mut S) -> Result<Self, MediaTypeBuildError> {
        let start = out.len();
        write_media_head_dyn(ty, subtype, &mut crate::as_dyn_sink(out))?;
        Ok(Self { out, start })
    }

    /// Appends a validated `; name=value` parameter (auto-quoting/escaping `value` when needed).
    ///
    /// On error, `out` is rolled back atomically to its length prior to this call.
    #[inline(always)]
    pub fn param(&mut self, name: &[u8], value: &[u8]) -> Result<&mut Self, MediaTypeBuildError> {
        write_media_param_dyn(name, value, &mut crate::as_dyn_sink(self.out))?;
        Ok(self)
    }

    /// Appends a `charset=<value>` parameter.
    #[inline(always)]
    pub fn charset(&mut self, charset: &[u8]) -> Result<&mut Self, MediaTypeBuildError> {
        self.param(b"charset", charset)
    }

    /// Appends a `boundary=<value>` parameter.
    #[inline(always)]
    pub fn boundary(&mut self, boundary: &[u8]) -> Result<&mut Self, MediaTypeBuildError> {
        self.param(b"boundary", boundary)
    }

    /// Returns the number of bytes written by this builder so far.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.out.len() - self.start
    }

    /// Returns `true` if no bytes have been written (always `false` after construction).
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Finishes building and returns the total number of bytes written to the sink.
    #[inline(always)]
    pub fn finish(self) -> usize {
        self.out.len() - self.start
    }
}

#[inline(never)]
fn encode_media_type_dyn(ty: &[u8], subtype: &[u8], params: &[(&[u8], &[u8])], out: &mut dyn crate::ByteSink) -> Result<usize, MediaTypeBuildError> {
    marbhttp_header_secure::write_atomic(out, |o| {
        write_media_head_dyn(ty, subtype, o)?;
        for &(k, v) in params {
            write_media_param_dyn(k, v, o)?;
        }
        Ok(())
    })
}

/// Encodes a validated RFC 9110 `Content-Type` header (`ty/subtype` + `params`) atomically into `out`.
#[inline(always)]
pub fn encode_media_type<S: crate::ByteSink + ?Sized>(ty: &[u8], subtype: &[u8], params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, MediaTypeBuildError> {
    encode_media_type_dyn(ty, subtype, params, &mut crate::as_dyn_sink(out))
}

/// Formats a validated RFC 9110 `Content-Type` header (`ty/subtype` + `params`) into `dst` without allocation.
#[inline]
pub fn format_media_type_into(ty: &[u8], subtype: &[u8], params: &[(&[u8], &[u8])], dst: &mut [u8]) -> Result<usize, MediaTypeBuildError> {
    encode_media_type(ty, subtype, params, &mut crate::SliceSink::new(dst))
}

/// Encodes a validated RFC 9110 `Content-Type` header (`ty/subtype` + `params`) into a newly allocated `String`.
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_media_type_string(ty: &[u8], subtype: &[u8], params: &[(&[u8], &[u8])]) -> Result<alloc::string::String, MediaTypeBuildError> {
    let mut buf = alloc::vec::Vec::new();
    encode_media_type(ty, subtype, params, &mut buf)?;
    // Parameter values may contain obs-text (`0x80..=0xFF`); validate UTF-8 if non-ASCII bytes are present.
    alloc::string::String::from_utf8(buf).map_err(|_| MediaTypeBuildError::InvalidUtf8)
}
