//! Zero-copy `no_std` RFC 9110 `Accept-Encoding`, `Accept`, `Accept-Language`, and `Content-Type` (`MediaType`) parsers and negotiators.
//!
//! ```
//! use marbhttp_header_secure::media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_media_type, AcceptEncoding, ContentCoding};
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

use crate::{
    _swar::{eq_ascii_4, eq_ascii_8, find_byte_from_swar, find_byte_swar},
    trim_ows,
};
use crate::{
    _swar::{skip_ows, skip_ows_sep},
    def_err_enum, ensure, validate_token_list, ByteSink,
};
use core::fmt;

def_err_enum!(
    #[doc = "Errors returned when parsing `Accept-Encoding`, `Accept`, `Accept-Language`, `Content-Encoding`, or `Content-Type` (`MediaType`) header values."]
    pub enum MediaError {
        InvalidAcceptEncoding => "invalid Accept-Encoding header",
        InvalidWeight => "invalid quality weight",
        InvalidMediaType => "invalid Content-Type media-type",
        InvalidParameter => "invalid media-type parameter",
        InvalidAccept => "invalid Accept header",
        InvalidAcceptLanguage => "invalid Accept-Language header",
        InvalidContentEncoding => "invalid Content-Encoding header",
    }
);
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
macro_rules! ae_flag_fns {
    ($($c:ident = $bit:expr, $cdoc:literal; $fn:ident, $fdoc:literal);* $(;)?) => {
        impl AcceptEncoding {
            $(
                #[doc = $cdoc]
                pub const $c: u8 = $bit;
                #[doc = $fdoc]
                #[inline(always)]
                pub const fn $fn(self) -> bool {
                    (self.accepted & Self::$c) != 0 && (self.rejected & Self::$c) == 0
                }
            )*
        }
    };
}
impl AcceptEncoding {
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
    /// Returns `true` if any coding bit in `mask` was explicitly rejected with `q=0`.
    #[inline(always)]
    pub const fn is_rejected(self, mask: u8) -> bool {
        (self.rejected & mask) != 0
    }
    /// Returns `true` if the coding(s) in `mask` are acceptable (explicitly accepted or covered by `*`, and not rejected with `q=0`).
    #[inline(always)]
    pub const fn accepts(self, mask: u8) -> bool {
        mask != 0 && (self.rejected & mask) == 0 && ((self.accepted & mask) == mask || self.wildcard())
    }
    /// Returns `true` if `identity` (unencoded) is acceptable per RFC 9110 §12.5.3.
    #[inline(always)]
    pub const fn accepts_identity(self) -> bool {
        if (self.rejected & Self::IDENTITY) != 0 {
            false
        } else if (self.accepted & Self::IDENTITY) != 0 {
            true
        } else {
            (self.rejected & Self::WILDCARD) == 0
        }
    }
    /// Returns the explicit quality weight (`0..=1000`) for `coding` (`0` if rejected or not explicitly listed).
    #[inline(always)]
    pub const fn coding_weight(self, coding: ContentCoding) -> u16 {
        self.weights[coding as usize]
    }
    /// Returns the quality weight (`0..=1000`) for `*` (`0` if rejected or absent).
    #[inline(always)]
    pub const fn wildcard_weight(self) -> u16 {
        self.weights[5]
    }
    /// Selects the highest-ranked coding from `offered` per RFC 9110 §12.5.3 (honoring `q=0`, `*`, and implicit `identity` fallback, breaking ties by `offered` order).
    #[inline]
    pub fn negotiate(self, offered: &[ContentCoding]) -> Option<ContentCoding> {
        let (mut best, mut best_rank) = (None, (0u8, 0u16));
        for &c in offered {
            let bit = c.bit();
            let rank = if (self.rejected & bit) != 0 {
                (0, 0)
            } else if (self.accepted & bit) != 0 {
                (2, self.weights[c as usize])
            } else if (self.rejected & Self::WILDCARD) != 0 {
                (0, 0)
            } else if (self.accepted & Self::WILDCARD) != 0 {
                (2, self.weights[5])
            } else if matches!(c, ContentCoding::Identity) {
                (1, 1)
            } else {
                (0, 0)
            };
            if rank > best_rank {
                (best_rank, best) = (rank, Some(c));
            }
        }
        best
    }
    /// Merges another `Accept-Encoding` header value into `self` (explicit `q=0` rejections remain fail-closed).
    #[inline]
    pub fn merge(&mut self, other: Self) {
        self.rejected |= other.rejected;
        self.accepted = (self.accepted | other.accepted) & !self.rejected;
        let mut i = 0;
        while i < 6 {
            self.weights[i] = if (self.rejected & (1u8 << i)) != 0 {
                0
            } else if other.weights[i] > self.weights[i] {
                other.weights[i]
            } else {
                self.weights[i]
            };
            i += 1;
        }
    }
}
ae_flag_fns!(
        GZIP = 1 << 0, "Bitmask flag for `gzip` (and RFC 9110 §8.4.1.3 alias `x-gzip`)."; gzip, "Returns `true` if `gzip` (or `x-gzip`) was explicitly accepted (`q > 0`) and not rejected.";
        BR = 1 << 1, "Bitmask flag for `br` (Brotli)."; br, "Returns `true` if `br` was explicitly accepted (`q > 0`) and not rejected.";
        ZSTD = 1 << 2, "Bitmask flag for `zstd` (Zstandard)."; zstd, "Returns `true` if `zstd` was explicitly accepted (`q > 0`) and not rejected.";
        DEFLATE = 1 << 3, "Bitmask flag for `deflate`."; deflate, "Returns `true` if `deflate` was explicitly accepted (`q > 0`) and not rejected.";
        IDENTITY = 1 << 4, "Bitmask flag for `identity`."; identity, "Returns `true` if `identity` was explicitly listed with `q > 0` and not rejected.";
        WILDCARD = 1 << 5, "Bitmask flag for `*` (wildcard)."; wildcard, "Returns `true` if `*` was listed with `q > 0` and not rejected."; );
#[repr(C, align(64))]
struct CodingTable {
    bytes: [u8; 26],
    offs: [u8; 7],
}
static CODING_TABLE: CodingTable = CodingTable { bytes: *b"gzipbrzstddeflateidentity*", offs: [0, 4, 6, 10, 17, 25, 26] };
#[inline(always)]
fn coding_name(idx: usize) -> &'static [u8] {
    &CODING_TABLE.bytes[CODING_TABLE.offs[idx] as usize..CODING_TABLE.offs[idx + 1] as usize]
}
impl AcceptEncoding {
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn crate::ByteSink) -> Result<usize, crate::SinkOverflow> {
        let mut mask = (self.accepted | self.rejected) & 0x3F;
        if mask == 0 {
            return Ok(0);
        }
        crate::sink::stage_atomic::<128, crate::SinkOverflow>(out, 48, |o| {
            let mut wrote = false;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if wrote {
                    o.try_extend_from_slice(b", ")?;
                }
                wrote = true;
                o.try_extend_from_slice(coding_name(idx))?;
                let q = if (self.rejected & (1u8 << idx)) != 0 { 0 } else { self.weights[idx] };
                if q < 1000 {
                    let qb = [b';', b'q', b'=', b'0', b'.', b'0' + (q / 100) as u8, b'0' + ((q / 10) % 10) as u8, b'0' + (q % 10) as u8];
                    let qlen = match q {
                        0 => 4,
                        _ if q % 10 != 0 => 8,
                        _ if q % 100 != 0 => 7,
                        _ => 6,
                    };
                    o.try_extend_from_slice(&qb[..qlen])?;
                }
            }
            Ok(())
        })
    }
    #[doc = "Encodes this `Accept-Encoding` header value into `out` without allocation."]
    #[inline]
    pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}
crate::impl_typed_header!(AcceptEncoding, MediaError, AcceptEncoding, |v| Self::parse(v), |self, out| self.encode(out));
impl<'a> crate::CombinableTypedHeader<'a> for AcceptEncoding {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.merge(Self::parse(value)?);
        Ok(())
    }
}
#[inline(always)]
pub(crate) fn classify_coding(tok: &[u8]) -> u8 {
    match tok.len() {
        1 if tok[0] == b'*' => 5,
        2 if (crate::read_le_u16(tok, 0) | 0x2020) == u16::from_le_bytes(*b"br") => 1,
        4 if eq_ascii_4(tok, 0, b"gzip") => 0,
        4 if eq_ascii_4(tok, 0, b"zstd") => 2,
        6 if (tok[0] | 0x20) == b'x' && tok[1] == b'-' && eq_ascii_4(tok, 2, b"gzip") => 0,
        7 if eq_ascii_4(tok, 0, b"defl") && eq_ascii_4(tok, 3, b"late") => 3,
        8 if eq_ascii_8(tok, 0, b"identity") => 4,
        _ => 0xFF,
    }
}
pub(crate) struct TranscodeAcceptEncoding {
    pub(crate) explicit: [Option<u16>; 7],
    pub(crate) wildcard: Option<u16>,
    pub(crate) any: bool,
}
#[inline(always)]
fn scan_short_token_end(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len && crate::is_tchar_byte(b[i]) {
        i += 1;
    }
    i
}
#[inline(always)]
fn skip_ows_fast(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    i
}
#[inline(always)]
fn skip_ows_comma_fast(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    while i < len && matches!(b[i], b' ' | b'\t' | b',') {
        i += 1;
    }
    i
}
#[inline]
pub(crate) fn parse_accept_encoding_transcode(input: &[u8]) -> Result<TranscodeAcceptEncoding, MediaError> {
    let (len, mut i, mut explicit, mut wildcard, mut any) = (input.len(), 0usize, [None; 7], None, false);
    while i < len {
        let b0 = input[i];
        if b0 == b' ' || b0 == b'\t' || b0 == b',' {
            i = skip_ows_comma_fast(input, i + 1);
            if i >= len {
                break;
            }
        }
        any = true;
        let ts = i;
        i = scan_short_token_end(input, i);
        ensure!(i > ts, MediaError::InvalidAcceptEncoding);
        let tok = &input[ts..i];
        let mut q = 1000u16;
        if i < len {
            let mut b = input[i];
            if b == b' ' || b == b'\t' {
                i = skip_ows_fast(input, i + 1);
                b = if i < len { input[i] } else { 0 };
            }
            if b == b';' {
                (q, i) = parse_weight_param::<true>(input, i + 1)?;
                if i < len && (input[i] == b' ' || input[i] == b'\t') {
                    i = skip_ows_fast(input, i + 1);
                }
            }
            if i < len {
                ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding);
                i += 1;
            }
        }
        let slot_idx = match classify_coding(tok) {
            0 => Some(1),
            1 => Some(3),
            2 => Some(4),
            3 => Some(2),
            4 => Some(0),
            5 => {
                wildcard = Some(q);
                None
            }
            _ if tok.len() == 3 && (tok[0] | 0x20) == b'd' && (tok[1] | 0x20) == b'c' => match tok[2] | 0x20 {
                b'b' => Some(5),
                b'z' => Some(6),
                _ => None,
            },
            _ => None,
        };
        if let Some(idx) = slot_idx
            && explicit[idx].is_none_or(|prev| q > prev)
        {
            explicit[idx] = Some(q);
        }
    }
    Ok(TranscodeAcceptEncoding { explicit, wildcard, any })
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
        if i < len {
            let d0 = b[i].wrapping_sub(b'0');
            if d0 <= 9 {
                if VALIDATE {
                    ensure!(first == b'0' || d0 == 0, MediaError::InvalidWeight);
                }
                q += (d0 as u16) * 100;
                i += 1;
                if i < len {
                    let d1 = b[i].wrapping_sub(b'0');
                    if d1 <= 9 {
                        if VALIDATE {
                            ensure!(first == b'0' || d1 == 0, MediaError::InvalidWeight);
                        }
                        q += (d1 as u16) * 10;
                        i += 1;
                        if i < len {
                            let d2 = b[i].wrapping_sub(b'0');
                            if d2 <= 9 {
                                if VALIDATE {
                                    ensure!(first == b'0' || d2 == 0, MediaError::InvalidWeight);
                                }
                                q += d2 as u16;
                                i += 1;
                            }
                        }
                    }
                }
            }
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
    let i = if i < b.len() && (b[i] == b' ' || b[i] == b'\t') { skip_ows_fast(b, i + 1) } else { i };
    if VALIDATE {
        ensure!(i + 2 <= b.len() && (b[i] | 0x20) == b'q' && b[i + 1] == b'=', MediaError::InvalidWeight);
    }
    parse_qvalue_at::<VALIDATE>(b, i + 2)
}
#[doc = "Parses an RFC 9110 §12.5.3 `Accept-Encoding` header value into a compact weighted [`AcceptEncoding`]."]
pub fn parse_accept_encoding(input: &[u8]) -> Result<AcceptEncoding, MediaError> {
    let (len, mut i, mut accepted, mut rejected, mut weights) = (input.len(), 0usize, 0u8, 0u8, [0u16; 6]);
    while i < len {
        let b0 = input[i];
        if b0 == b' ' || b0 == b'\t' || b0 == b',' {
            i = skip_ows_comma_fast(input, i + 1);
            if i >= len {
                break;
            }
        }
        let ts = i;
        i = scan_short_token_end(input, i);
        ensure!(i > ts, MediaError::InvalidAcceptEncoding);
        let (idx, mut q) = (classify_coding(&input[ts..i]), 1000u16);
        if i < len {
            let mut b = input[i];
            if b == b' ' || b == b'\t' {
                i = skip_ows_fast(input, i + 1);
                b = if i < len { input[i] } else { 0 };
            }
            if b == b';' {
                (q, i) = parse_weight_param::<true>(input, i + 1)?;
                if i < len && (input[i] == b' ' || input[i] == b'\t') {
                    i = skip_ows_fast(input, i + 1);
                }
            }
            if i < len {
                ensure!(input[i] == b',', MediaError::InvalidAcceptEncoding);
                i += 1;
            }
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
macro_rules! def_media_consts {
    ($($c:ident => ($t:literal, $s:literal)),* $(,)?) => {
        impl MediaType<'_> {
            $(#[doc = concat!("`", $t, "/", $s, "`")] pub const $c: MediaType<'static> = MediaType::new($t.as_bytes(), $s.as_bytes());)*
        }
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
        for (k, v) in self.params() {
            push(b"; ")?;
            push(k)?;
            push(b"=")?;
            if !v.is_empty() && crate::_swar::scan_token_end(v, 0) == v.len() {
                push(v)?;
            } else {
                push(b"\"")?;
                push(v)?;
                push(b"\"")?;
            }
        }
        Ok(())
    }
    #[inline]
    fn write_canonical_into(&self, dst: &mut [u8]) {
        let tl = self.ty.len();
        let se = tl + 1 + self.subtype.len();
        dst[..tl].copy_from_slice(self.ty);
        dst[tl] = b'/';
        dst[tl + 1..se].copy_from_slice(self.subtype);
        if !self.params.is_empty() {
            dst[se..se + 2].copy_from_slice(b"; ");
            dst[se + 2..].copy_from_slice(self.params);
        }
    }
    #[doc = "Encodes this `MediaType` (including parameters) into `out` without allocation."]
    #[inline]
    pub fn encode<S: crate::ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, crate::SinkOverflow> {
        let has_p = !self.params.is_empty();
        let canonical = !has_p || crate::is_canonical_delimited::<b';', true>(self.params);
        if canonical {
            let total = self.ty.len() + 1 + self.subtype.len() + if has_p { 2 + self.params.len() } else { 0 };
            if !out.claim_is_zero_fill()
                && let Some(dst) = out.try_claim_slice(total)
            {
                self.write_canonical_into(dst);
                return Ok(total);
            }
        }
        crate::write_atomic(out, |o| self.write_params_to(canonical, |x| o.try_extend_from_slice(x)))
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
use crate::_swar::eq_ascii_ci as eq_ci;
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
    i = crate::_swar::scan_token_end(b, i);
    let ne = i;
    ensure!(ne > ns && i + 1 < len && b[i] == b'=', MediaError::InvalidParameter);
    i += 1;
    if b[i] == b'"' {
        let end = crate::_swar::scan_quoted_end(b, i + 1).ok_or(MediaError::InvalidParameter)?;
        Ok((ne, i + 1, end, end + 1))
    } else {
        let vs = i;
        i = crate::_swar::scan_token_end(b, i);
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
    let slash = crate::_swar::scan_token_end(b, 0);
    ensure!(slash > 0 && slash < len && b[slash] == b'/', MediaError::InvalidMediaType);
    let (ty, sub_start) = (&b[..slash], slash + 1);
    let mut i = crate::_swar::scan_token_end(b, sub_start);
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
        let s = crate::_swar::scan_token_end(b, ts);
        ensure!(s > ts && s < len && b[s] == b'/', MediaError::InvalidAccept);
        s
    } else {
        find_byte_from_swar(b, ts, b'/').ok_or(MediaError::InvalidAccept)?
    };
    let (ty, ss) = (&b[ts..slash], slash + 1);
    i = if VALIDATE {
        let e = crate::_swar::scan_token_end(b, ss);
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
    crate::_swar::hash_bytes_wy::<true>(b, seed) as usize
}
#[inline(always)]
fn hash_media_ci(ty: &[u8], sub: &[u8], seed: u64) -> usize {
    let h = crate::_swar::hash_bytes_wy::<true>(ty, seed);
    crate::_swar::hash_bytes_wy::<true>(sub, h) as usize
}
#[inline(always)]
fn hash_lang_primary_ci(tag: &[u8], seed: u64) -> usize {
    let end = find_byte_swar(tag, b'-').unwrap_or(tag.len());
    hash_bytes_ci_seeded(&tag[..end], seed)
}
type ParamPair<'a> = (&'a [u8], &'a [u8]);
#[inline(always)]
fn param_hash_seed(range_len: usize, extra_mix: usize) -> u64 {
    crate::_swar::splitmix64(crate::_swar::next_intmap_seed() ^ (range_len as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (extra_mix as u64).rotate_left(19))
}
#[inline(always)]
fn probe_param_slot(entries: &[ParamPair<'_>], tab: &[u8; 128], k: &[u8], seed: u64) -> Result<usize, usize> {
    let mut s = hash_bytes_ci_seeded(k, seed) & 127;
    while tab[s] != 0 {
        let idx = (tab[s] - 1) as usize;
        if eq_ci(entries[idx].0, k) {
            return Ok(idx);
        }
        s = (s + 1) & 127;
    }
    Err(s)
}
#[inline]
fn index_unique_entries(entries: &[ParamPair<'_>], tab: &mut [u8; 128], seed: u64) {
    for (i, &(ek, _)) in entries.iter().enumerate() {
        let mut s = hash_bytes_ci_seeded(ek, seed) & 127;
        while tab[s] != 0 {
            s = (s + 1) & 127;
        }
        tab[s] = (i + 1) as u8;
    }
}
#[inline]
fn match_cand_u64(entries: &[ParamPair<'_>], tab: &[u8; 128], cand_params: &[u8], seed: u64) -> bool {
    let mut unmatched = entries.len();
    if unmatched == 0 {
        return true;
    }
    let mut matched_mask = 0u64;
    for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
        if let Ok(idx) = probe_param_slot(entries, tab, ck, seed) {
            let bit = 1u64 << idx;
            if (matched_mask & bit) == 0 {
                if !param_val_eq(cv, entries[idx].1) {
                    return false;
                }
                matched_mask |= bit;
                unmatched -= 1;
                if unmatched == 0 {
                    return true;
                }
            }
        }
    }
    false
}
struct Overflow4<'a> {
    init: [ParamPair<'a>; 4],
    extra: ParamPair<'a>,
    rest: &'a [u8],
}
enum SmallParams<'a> {
    Conflict,
    Inline { entries: [ParamPair<'a>; 4], len: usize },
    Overflow(Overflow4<'a>),
}
#[inline]
fn parse_params_small4<'a>(range_params: &'a [u8]) -> SmallParams<'a> {
    let mut small = [(b"".as_slice(), b"".as_slice()); 4];
    let mut rn = 0usize;
    let mut iter = MediaParamsIter { rest: range_params };
    while let Some((k, v)) = iter.next() {
        if let Some(&(_, ev)) = small[..rn].iter().find(|&&(ek, _)| eq_ci(ek, k)) {
            if !param_val_eq(ev, v) {
                return SmallParams::Conflict;
            }
            continue;
        }
        if rn == 4 {
            return SmallParams::Overflow(Overflow4 { init: small, extra: (k, v), rest: iter.rest });
        }
        small[rn] = (k, v);
        rn += 1;
    }
    SmallParams::Inline { entries: small, len: rn }
}
#[inline]
fn match_small4(entries: &[ParamPair<'_>], cand_params: &[u8]) -> bool {
    let mut unmatched = entries.len();
    if unmatched == 0 {
        return true;
    }
    if unmatched == 1 {
        let (ek, ev) = entries[0];
        return (MediaParamsIter { rest: cand_params }).find(|&(ck, _)| eq_ci(ek, ck)).is_some_and(|(_, cv)| param_val_eq(cv, ev));
    }
    let mut matched_mask = 0u8;
    for (ck, cv) in (MediaParamsIter { rest: cand_params }) {
        if let Some((idx, &(_, ev))) = entries.iter().enumerate().find(|&(_, &(ek, _))| eq_ci(ek, ck)) {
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
        }
    }
    false
}
#[inline]
fn fill_params_batch<'a>(iter: &mut MediaParamsIter<'a>, entries: &mut [ParamPair<'a>; 64], mut rn: usize, tab: &mut [u8; 128], seed: u64) -> Option<Result<usize, (ParamPair<'a>, &'a [u8])>> {
    while let Some((k, v)) = iter.next() {
        match probe_param_slot(&entries[..rn], tab, k, seed) {
            Ok(idx) if !param_val_eq(entries[idx].1, v) => return None,
            Ok(_) => {}
            Err(slot) => {
                if rn == 64 {
                    return Some(Err(((k, v), iter.rest)));
                }
                entries[rn] = (k, v);
                tab[slot] = (rn + 1) as u8;
                rn += 1;
            }
        }
    }
    Some(Ok(rn))
}
#[cold]
#[inline(never)]
fn match_params_batched<'a>(first_entries: &[ParamPair<'a>], first_tab: &[u8; 128], mut extra: ParamPair<'a>, mut rest: &'a [u8], cand_params: &[u8], seed: u64) -> bool {
    if !match_cand_u64(first_entries, first_tab, cand_params, seed) {
        return false;
    }
    let mut entries = [(b"".as_slice(), b"".as_slice()); 64];
    let mut tab = [0u8; 128];
    loop {
        tab.fill(0);
        entries[0] = extra;
        tab[hash_bytes_ci_seeded(extra.0, seed) & 127] = 1;
        let mut iter = MediaParamsIter { rest };
        match fill_params_batch(&mut iter, &mut entries, 1, &mut tab, seed) {
            None => return false,
            Some(Ok(rn)) => return match_cand_u64(&entries[..rn], &tab, cand_params, seed),
            Some(Err((next_extra, next_rest))) => {
                if !match_cand_u64(&entries, &tab, cand_params, seed) {
                    return false;
                }
                (extra, rest) = (next_extra, next_rest);
            }
        }
    }
}
/// Builds a stack hash table for media ranges with >4 parameters and invokes `on_matcher`
/// with a closure testing whether candidate parameters match the full parameter set.
#[inline]
fn with_hashed_params(overflow: Overflow4<'_>, range_len: usize, extra_mix: usize, on_matcher: impl FnOnce(&mut dyn FnMut(&[u8]) -> bool)) {
    let seed = param_hash_seed(range_len, extra_mix);
    let mut entries = [(b"".as_slice(), b"".as_slice()); 64];
    let mut tab = [0u8; 128];
    entries[..4].copy_from_slice(&overflow.init);
    entries[4] = overflow.extra;
    index_unique_entries(&entries[..5], &mut tab, seed);
    let mut iter = MediaParamsIter { rest: overflow.rest };
    match fill_params_batch(&mut iter, &mut entries, 5, &mut tab, seed) {
        None => {}
        Some(Ok(count)) => on_matcher(&mut |cand_params| match_cand_u64(&entries[..count], &tab, cand_params, seed)),
        Some(Err((extra, rest))) => on_matcher(&mut |cand_params| match_params_batched(&entries, &tab, extra, rest, cand_params, seed)),
    }
}
#[cold]
#[inline(never)]
fn match_params_hash(overflow: Overflow4<'_>, range_len: usize, cand_params: &[u8]) -> bool {
    let mut matched = false;
    with_hashed_params(overflow, range_len, cand_params.len(), |matcher| matched = matcher(cand_params));
    matched
}
#[inline(never)]
fn match_params_slow(range_params: &[u8], cand_params: &[u8]) -> bool {
    match parse_params_small4(range_params) {
        SmallParams::Conflict => false,
        SmallParams::Inline { entries, len } => match_small4(&entries[..len], cand_params),
        SmallParams::Overflow(ov) => match_params_hash(ov, range_params.len(), cand_params),
    }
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
fn parse_chunk<'b, const CAP: usize, P: Copy>(chunk: &[&'b [u8]], parse: &mut impl FnMut(&'b [u8]) -> Option<P>, parsed: &mut [P; CAP], orig: &mut [u8; CAP]) -> usize {
    let mut n = 0usize;
    for (i, &c) in chunk.iter().enumerate() {
        if let Some(p) = parse(c) {
            parsed[n] = p;
            orig[n] = i as u8;
            n += 1;
        }
    }
    n
}
/// Updates `best` and `best_score` with the highest-ranked `(quality, specificity)` candidate.
#[inline(always)]
fn pick_best_from<'b>(scores: &[(u16, u16)], mut raw_at: impl FnMut(usize) -> &'b [u8], best: &mut Option<&'b [u8]>, best_score: &mut (u16, u16)) {
    for (i, &(specificity, quality)) in scores.iter().enumerate() {
        if specificity != 0 && quality != 0 && quality != u16::MAX && (quality, specificity) > *best_score {
            (*best_score, *best) = ((quality, specificity), Some(raw_at(i)));
        }
    }
}
trait BucketIndex {
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], f: impl FnMut(usize, &mut (u16, u16)));
}
struct LinearBuckets;
impl BucketIndex for LinearBuckets {
    #[inline(always)]
    fn for_each_cand(&self, _hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], mut f: impl FnMut(usize, &mut (u16, u16))) {
        for (i, sc) in scores.iter_mut().enumerate() {
            f(i, sc);
        }
    }
}
struct CandBuckets<const N: usize = 32> {
    head: [u8; N],
    next: [u8; N],
    seed: u64,
    indexed: bool,
}
impl<const N: usize> CandBuckets<N> {
    #[inline(always)]
    const fn empty() -> Self {
        Self { head: [0xFF; N], next: [0xFF; N], seed: 0, indexed: false }
    }
    #[inline(always)]
    fn build_n(len: usize, mut hash: impl FnMut(usize, u64) -> usize) -> Self {
        if len < 4 {
            return Self::empty();
        }
        let seed = crate::_swar::next_intmap_seed();
        let mut b = Self { head: [0xFF; N], next: [0xFF; N], seed, indexed: true };
        for i in 0..len {
            let slot = hash(i, seed) & (N - 1);
            b.next[i] = b.head[slot];
            b.head[slot] = i as u8;
        }
        b
    }
}
impl<const N: usize> BucketIndex for CandBuckets<N> {
    #[inline(always)]
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], mut f: impl FnMut(usize, &mut (u16, u16))) {
        if self.indexed {
            let mut cur = self.head[hash(self.seed) & (N - 1)];
            while cur != 0xFF {
                let i = cur as usize;
                cur = self.next[i];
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
    table: alloc::vec::Vec<u32>,
    next_off: usize,
    mask: usize,
    seed: u64,
}
#[cfg(feature = "alloc")]
impl LargeCandBuckets {
    fn build_n(len: usize, mut hash: impl FnMut(usize, u64) -> usize) -> Self {
        let seed = crate::_swar::next_intmap_seed();
        let tab_len = len.next_power_of_two().max(64);
        let mask = tab_len - 1;
        let mut table = alloc::vec![u32::MAX; tab_len + len];
        for i in 0..len {
            let slot = hash(i, seed) & mask;
            table[tab_len + i] = table[slot];
            table[slot] = i as u32;
        }
        Self { table, next_off: tab_len, mask, seed }
    }
}
#[cfg(feature = "alloc")]
impl BucketIndex for LargeCandBuckets {
    #[inline(always)]
    fn for_each_cand(&self, hash: impl FnOnce(u64) -> usize, scores: &mut [(u16, u16)], mut f: impl FnMut(usize, &mut (u16, u16))) {
        let mut cur = self.table[hash(self.seed) & self.mask];
        while cur != u32::MAX {
            let i = cur as usize;
            cur = self.table[self.next_off + i];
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
    const EMPTY: Self = Self { ty_off: 0, ty_len: 0, sub_len: 0, params_off: 0, params_len: 0 };
    #[inline(always)]
    fn from_cand(raw: &[u8], c: &MediaCand<'_>) -> Option<Self> {
        let base = raw.as_ptr().addr();
        Some(Self {
            ty_off: u16::try_from(c.ty.as_ptr().addr() - base).ok()?,
            ty_len: u16::try_from(c.ty.len()).ok()?,
            sub_len: u16::try_from(c.subtype.len()).ok()?,
            params_off: if c.params.is_empty() { 0 } else { u16::try_from(c.params.as_ptr().addr() - base).ok()? },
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
macro_rules! impl_offered_common {
    ($ty:ident, $len_doc:literal, $empty_doc:literal) => {
        impl $ty<'_> {
            /// Internal bucket hash seed for testing randomized seeding.
            #[doc(hidden)]
            #[inline]
            pub const fn _bucket_seed(&self) -> u64 {
                self.buckets.seed
            }
            #[doc = $len_doc]
            #[inline]
            pub const fn len(&self) -> usize {
                self.len as usize
            }
            #[doc = $empty_doc]
            #[inline]
            pub const fn is_empty(&self) -> bool {
                self.len == 0
            }
        }
    };
}
#[doc = "Pre-parsed, O(1)-indexed set of up to 32 offered media types for repeated zero-reparse [`Accept::negotiate_offered`] calls."]
pub struct OfferedMedia<'a> {
    raw: [&'a [u8]; 32],
    spans: [MediaCandSpan; 32],
    buckets: CandBuckets,
    len: u8,
}
impl<'a> OfferedMedia<'a> {
    #[doc = "Parses and indexes up to 32 valid offered media-type slices once for reuse across requests."]
    #[inline]
    pub fn new(offered: &[&'a [u8]]) -> Self {
        let (mut raw, mut spans, mut len) = ([b"".as_slice(); 32], [MediaCandSpan::EMPTY; 32], 0usize);
        for &c in offered {
            if len == 32 {
                break;
            } else if let Some(p) = parse_media_cand(c)
                && let Some(sp) = MediaCandSpan::from_cand(c, &p)
            {
                raw[len] = c;
                spans[len] = sp;
                len += 1;
            }
        }
        let (raw_init, spans_init) = (&raw[..len], &spans[..len]);
        let buckets = CandBuckets::build_n(len, |i, seed| hash_media_ci(spans_init[i].ty(raw_init[i]), spans_init[i].subtype(raw_init[i]), seed));
        Self { raw, spans, buckets, len: len as u8 }
    }
}
impl_offered_common!(OfferedMedia, "Returns the number of valid indexed offered media types.", "Returns `true` if no valid media types were indexed.");
#[doc = "Pre-parsed, O(1)-indexed set of up to 32 offered BCP 47 language tags for repeated zero-reparse [`AcceptLanguage::negotiate_offered`] calls."]
pub struct OfferedLanguages<'a> {
    raw: [&'a [u8]; 32],
    trim: [u8; 32],
    buckets: CandBuckets,
    len: u8,
}
impl<'a> OfferedLanguages<'a> {
    #[doc = "Validates and indexes up to 32 offered BCP 47 language tags once for reuse across requests."]
    #[inline]
    pub fn new(offered: &[&'a [u8]]) -> Self {
        let (mut raw, mut trim, mut len) = ([b"".as_slice(); 32], [0u8; 32], 0usize);
        for &c in offered {
            if len == 32 {
                break;
            } else if let Some(t) = valid_offered_lang(c) {
                let lead = t.as_ptr().addr() - c.as_ptr().addr();
                let trail = c.len() - lead - t.len();
                let packed = if lead < 15 && trail < 15 { ((lead as u8) << 4) | (trail as u8) } else { 0xFF };
                raw[len] = c;
                trim[len] = packed;
                len += 1;
            }
        }
        let (raw_init, trim_init) = (&raw[..len], &trim[..len]);
        let buckets = CandBuckets::build_n(len, |i, seed| hash_lang_primary_ci(Self::trimmed_at(raw_init[i], trim_init[i]), seed));
        Self { raw, trim, buckets, len: len as u8 }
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
}
impl_offered_common!(OfferedLanguages, "Returns the number of valid indexed offered language tags.", "Returns `true` if no valid language tags were indexed.");
trait NegotiateOps<'b, 'r> {
    type Cand: Copy;
    type Range: Copy;
    const EMPTY_CAND: Self::Cand;
    fn parse_cand(raw: &'b [u8]) -> Option<Self::Cand>;
    fn hash_cand(cand: &Self::Cand, seed: u64) -> usize;
    fn score_range<B: BucketIndex>(r: &Self::Range, cands: &[Self::Cand], buckets: &B, scores: &mut [(u16, u16)]);
    #[cfg(feature = "alloc")]
    fn score_range_pairs<B: BucketIndex>(r: &Self::Range, cands: &[(Self::Cand, u32)], buckets: &B, scores: &mut [(u16, u16)]);
}
struct MediaNegOps;
impl<'b, 'r> NegotiateOps<'b, 'r> for MediaNegOps {
    type Cand = MediaCand<'b>;
    type Range = MediaRange<'r>;
    const EMPTY_CAND: Self::Cand = MediaCand { ty: b"", subtype: b"", params: b"" };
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
    #[cfg(feature = "alloc")]
    #[inline(always)]
    fn score_range_pairs<B: BucketIndex>(r: &Self::Range, cands: &[(Self::Cand, u32)], buckets: &B, scores: &mut [(u16, u16)]) {
        score_media_dispatch(r, buckets, scores, |i| (cands[i].0.ty, cands[i].0.subtype, cands[i].0.params));
    }
}
struct LangNegOps;
impl<'b, 'r> NegotiateOps<'b, 'r> for LangNegOps {
    type Cand = &'b [u8];
    type Range = LanguageRange<'r>;
    const EMPTY_CAND: Self::Cand = b"";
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
    #[cfg(feature = "alloc")]
    #[inline(always)]
    fn score_range_pairs<B: BucketIndex>(r: &Self::Range, cands: &[(Self::Cand, u32)], buckets: &B, scores: &mut [(u16, u16)]) {
        score_lang_core(r, buckets, scores, |i| cands[i].0);
    }
}
#[inline]
fn negotiate_chunk_into<'b, 'r, const CAP: usize, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range>>(offered: &[&'b [u8]], ranges_iter: I, best: &mut Option<&'b [u8]>, bsc: &mut (u16, u16)) {
    let (mut parsed, mut orig, mut scores) = ([O::EMPTY_CAND; CAP], [0u8; CAP], [(0u16, 0u16); CAP]);
    let n = parse_chunk::<CAP, O::Cand>(offered, &mut O::parse_cand, &mut parsed, &mut orig);
    if n == 0 {
        return;
    }
    let (ps, os, ss) = (&parsed[..n], &orig[..n], &mut scores[..n]);
    if CAP <= 8 || ps.len() <= 8 {
        for item in ranges_iter {
            O::score_range(&item, ps, &LinearBuckets, ss);
        }
    } else {
        let idx = CandBuckets::<CAP>::build_n(ps.len(), |i, seed| O::hash_cand(&ps[i], seed));
        for item in ranges_iter {
            O::score_range(&item, ps, &idx, ss);
        }
    }
    pick_best_from(ss, |i| offered[os[i] as usize], best, bsc);
}
#[inline]
fn negotiate_single_chunk<'b, 'r, const CAP: usize, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range>>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    let (mut best, mut bsc) = (None, (0u16, 0u16));
    negotiate_chunk_into::<CAP, O, I>(offered, ranges_iter, &mut best, &mut bsc);
    best
}
#[cold]
#[inline(never)]
fn negotiate_core_large<'b, 'r, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range> + Clone>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    if offered.len() <= 32 {
        return negotiate_single_chunk::<32, O, I>(offered, ranges_iter);
    }
    if offered.len() <= 64 {
        return negotiate_single_chunk::<64, O, I>(offered, ranges_iter);
    }
    #[cfg(feature = "alloc")]
    {
        let mut parsed = alloc::vec::Vec::with_capacity(offered.len());
        for (i, &c) in offered.iter().enumerate() {
            if let Some(p) = O::parse_cand(c) {
                parsed.push((p, i as u32));
            }
        }
        if parsed.is_empty() {
            return None;
        }
        let idx = LargeCandBuckets::build_n(parsed.len(), |i, seed| O::hash_cand(&parsed[i].0, seed));
        let mut scores = alloc::vec![(0u16, 0u16); parsed.len()];
        let (mut best, mut bsc) = (None, (0u16, 0u16));
        for item in ranges_iter {
            O::score_range_pairs(&item, &parsed, &idx, &mut scores);
        }
        pick_best_from(&scores, |i| offered[parsed[i].1 as usize], &mut best, &mut bsc);
        best
    }
    #[cfg(not(feature = "alloc"))]
    {
        let (mut best, mut bsc) = (None, (0u16, 0u16));
        for chunk in offered.chunks(32) {
            negotiate_chunk_into::<32, O, I>(chunk, ranges_iter.clone(), &mut best, &mut bsc);
        }
        best
    }
}
#[inline]
fn negotiate_core<'b, 'r, O: NegotiateOps<'b, 'r>, I: Iterator<Item = O::Range> + Clone>(offered: &[&'b [u8]], ranges_iter: I) -> Option<&'b [u8]> {
    if offered.is_empty() {
        None
    } else if offered.len() <= 8 {
        negotiate_single_chunk::<8, O, I>(offered, ranges_iter)
    } else if offered.len() <= 16 {
        negotiate_single_chunk::<16, O, I>(offered, ranges_iter)
    } else {
        negotiate_core_large::<O, I>(offered, ranges_iter)
    }
}
#[derive(Copy, Clone)]
struct MediaScore {
    rsp: u16,
    rq: u16,
    new_q: u16,
}
#[inline]
fn score_media_core<'a, B: BucketIndex>(mr: &MediaRange<'_>, buckets: &B, scores: &mut [(u16, u16)], ms: MediaScore, get: impl Fn(usize) -> (&'a [u8], &'a [u8], &'a [u8]), mut match_params: impl FnMut(&[u8]) -> bool) {
    match mr.specificity >> 8 {
        0 => {
            for (i, sc) in scores.iter_mut().enumerate() {
                if !is_dominated(*sc, ms.rsp, ms.rq) && match_params(get(i).2) {
                    *sc = (ms.rsp, ms.new_q);
                }
            }
        }
        1 => {
            let (tl, t0) = (mr.ty.len(), mr.ty[0] | 0x20);
            for (i, sc) in scores.iter_mut().enumerate() {
                if !is_dominated(*sc, ms.rsp, ms.rq) {
                    let (ty, _, params) = get(i);
                    if ty.len() == tl && (ty[0] | 0x20) == t0 && eq_ci(mr.ty, ty) && match_params(params) {
                        *sc = (ms.rsp, ms.new_q);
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
                    if !is_dominated(*sc, ms.rsp, ms.rq) {
                        let (ty, sub, params) = get(i);
                        if sub.len() == sl && ty.len() == tl && (sub[0] | 0x20) == s0 && eq_ci(mr.subtype, sub) && eq_ci(mr.ty, ty) && match_params(params) {
                            *sc = (ms.rsp, ms.new_q);
                        }
                    }
                },
            );
        }
    }
}
#[cold]
#[inline(never)]
fn score_media_many_params<'a, B: BucketIndex>(mr: &MediaRange<'_>, buckets: &B, scores: &mut [(u16, u16)], ms: MediaScore, get: impl Fn(usize) -> (&'a [u8], &'a [u8], &'a [u8]), overflow: Overflow4<'_>) {
    with_hashed_params(overflow, mr.params.len(), scores.len(), |matcher| {
        score_media_core(mr, buckets, scores, ms, &get, |cand_params| !cand_params.is_empty() && (mr.params == cand_params || matcher(cand_params)));
    });
}
#[inline(always)]
fn score_media_dispatch<'a, B: BucketIndex>(mr: &MediaRange<'_>, buckets: &B, scores: &mut [(u16, u16)], get: impl Fn(usize) -> (&'a [u8], &'a [u8], &'a [u8])) {
    let (rsp, rq) = (mr.specificity + 1, mr.q);
    let ms = MediaScore { rsp, rq, new_q: if rq == 0 { u16::MAX } else { rq } };
    if mr.params.is_empty() {
        score_media_core(mr, buckets, scores, ms, get, |_| true);
    } else {
        match parse_params_small4(mr.params) {
            SmallParams::Conflict => {}
            SmallParams::Inline { entries, len } => {
                let entries = &entries[..len];
                score_media_core(mr, buckets, scores, ms, get, |cp| !cp.is_empty() && (mr.params == cp || match_small4(entries, cp)));
            }
            SmallParams::Overflow(ov) => score_media_many_params(mr, buckets, scores, ms, get, ov),
        }
    }
}
#[inline(always)]
fn negotiate_offered_core<'b, R>(raw: &[&'b [u8]], iter: impl Iterator<Item = R>, mut score: impl FnMut(&R, &mut [(u16, u16)])) -> Option<&'b [u8]> {
    if raw.is_empty() {
        return None;
    }
    let mut scores = [(0u16, 0u16); 32];
    let ss = &mut scores[..raw.len()];
    for item in iter {
        score(&item, ss);
    }
    let (mut best, mut bsc) = (None, (0u16, 0u16));
    pick_best_from(ss, |i| raw[i], &mut best, &mut bsc);
    best
}
#[inline(always)]
fn score_media_range<B: BucketIndex>(mr: &MediaRange<'_>, cands: &[MediaCand<'_>], buckets: &B, scores: &mut [(u16, u16)]) {
    score_media_dispatch(mr, buckets, scores, |i| (cands[i].ty, cands[i].subtype, cands[i].params));
}
#[inline(always)]
fn score_media_range_offered(mr: &MediaRange<'_>, offered: &OfferedMedia<'_>, scores: &mut [(u16, u16)]) {
    let n = offered.len as usize;
    let (raw, spans) = (&offered.raw[..n], &offered.spans[..n]);
    score_media_dispatch(mr, &offered.buckets, scores, |i| (spans[i].ty(raw[i]), spans[i].subtype(raw[i]), spans[i].params(raw[i])));
}
#[inline(always)]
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
    let (raw, trim) = (&offered.raw[..n], &offered.trim[..n]);
    score_lang_core(lr, &offered.buckets, scores, |i| OfferedLanguages::trimmed_at(raw[i], trim[i]));
}
#[derive(Copy, Clone, Debug)]
struct MediaRangeSpan {
    /// Packed 48-bit span: `ty_off` (11b), `ty_len` (5b), `sub_len` (6b), `q` (10b), `base_spec` (2b), `p_cnt` (4b), `params_len` (7b), `params_delta` (3b).
    w0: u16,
    w1: u16,
    w2: u16,
}
impl MediaRangeSpan {
    const EMPTY: Self = Self { w0: 0, w1: 0, w2: 0 };
    #[inline]
    fn from_range(base: usize, r: &MediaRange<'_>) -> Option<Self> {
        let ty_off = r.ty.as_ptr().addr() - base;
        let ty_len = r.ty.len();
        let sub_len = r.subtype.len();
        let base_spec = (r.specificity >> 8) as usize;
        let p_cnt = (r.specificity & 0xFF) as usize;
        let params_len = r.params.len();
        let params_delta = if params_len == 0 {
            0usize
        } else {
            let sub_end = ty_off + ty_len + 1 + sub_len;
            let p_off = r.params.as_ptr().addr() - base;
            let d = p_off.checked_sub(sub_end)?;
            if !(1..=8).contains(&d) {
                return None;
            }
            d - 1
        };
        if ty_off >= 2048 || ty_len >= 32 || sub_len >= 64 || params_len >= 128 || p_cnt >= 16 || r.q > 1000 {
            return None;
        }
        // w0 (16b): ty_off (11b) | base_spec (2b) | p_cnt_lo (3b)
        // w1 (16b): q (10b) | ty_len (5b) | p_cnt_hi (1b)
        // w2 (16b): sub_len (6b) | params_len (7b) | params_delta (3b)
        let w0 = (ty_off as u16) | ((base_spec as u16) << 11) | (((p_cnt & 7) as u16) << 13);
        let w1 = r.q | ((ty_len as u16) << 10) | (((p_cnt >> 3) as u16) << 15);
        let w2 = (sub_len as u16) | ((params_len as u16) << 6) | ((params_delta as u16) << 13);
        Some(Self { w0, w1, w2 })
    }
    #[inline(always)]
    fn resolve<'a>(&self, raw: &'a [u8]) -> MediaRange<'a> {
        let to = (self.w0 & 0x07FF) as usize;
        let base_spec = (self.w0 >> 11) & 3;
        let p_cnt = ((self.w0 >> 13) & 7) | ((self.w1 >> 15) << 3);
        let q = self.w1 & 0x03FF;
        let tl = ((self.w1 >> 10) & 0x1F) as usize;
        let sl = (self.w2 & 0x3F) as usize;
        let pl = ((self.w2 >> 6) & 0x7F) as usize;
        let so = to + tl + 1;
        let params = if pl == 0 {
            b"".as_slice()
        } else {
            let po = so + sl + (((self.w2 >> 13) & 7) as usize) + 1;
            &raw[po..po + pl]
        };
        MediaRange { ty: &raw[to..to + tl], subtype: &raw[so..so + sl], q, params, specificity: (base_spec << 8) | p_cnt }
    }
}
#[derive(Copy, Clone, Debug)]
struct LangRangeSpan(u32);
impl LangRangeSpan {
    const EMPTY: Self = Self(0);
    #[inline(always)]
    fn from_range(base: usize, r: &LanguageRange<'_>) -> Option<Self> {
        let off = r.tag.as_ptr().addr() - base;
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
    (
        $ty:ident, $iter:ident, $item:ident, $span:ident, $inline_cap:literal, $offered_ty:ident, $kh:ident,
        $parse_fn:ident, $scan:ident, $parse_cand:expr, $neg_ops:ty, $range_meta:expr, $matches_one:expr,
        $score_offered:expr, $tdoc:literal, $idoc:literal, $pdoc:literal, $itdoc:literal, $qdoc:literal,
        $ndoc:literal, $pfdoc:literal
    ) => {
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
                    let sp = self.hdr.spans[self.idx as usize];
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
            spans: [$span; $inline_cap],
            tail_off: u32,
            cached_len: u8,
        }
        impl fmt::Debug for $ty<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let spans = &self.spans[..self.cached_len as usize];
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
                negotiate_offered_core(&offered.raw[..offered.len as usize], self.iter(), |item, ss| ($score_offered)(item, offered, ss))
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
            let (len, mut i, base, mut spans, mut cached_len, mut tail_off) = (input.len(), 0usize, input.as_ptr().addr(), [$span::EMPTY; $inline_cap], 0u8, input.len());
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
                        spans[cached_len as usize] = sp;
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
crate::impl_token_list_header!(
    ContentEncoding,
    ContentEncodingIter,
    MediaError,
    ContentEncoding,
    parse_content_encoding,
    "Parses an RFC 9110 §8.4 `Content-Encoding` header value.",
    "Returns a zero-allocation iterator over listed content-coding token slices in wire order.",
    "Encodes this `Content-Encoding` header value into `out` without allocation.",
    "Formats this `Content-Encoding` header value into `dst` without allocation, returning `None` if `dst` is too small."
);
impl<'a> ContentEncoding<'a> {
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
#[inline]
pub fn encode_content_encoding<S: crate::ByteSink + ?Sized>(codings: &[ContentCoding], out: &mut S) -> Result<usize, crate::SinkOverflow> {
    crate::encode_mapped_tokens(codings, coding_bytes, out)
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
    crate::_swar::is_ctl_byte(b) || b == b'\t'
}

#[inline]
fn validate_token_field(s: &[u8], invalid_err: MediaTypeBuildError) -> Result<(), MediaTypeBuildError> {
    if !s.is_empty() && crate::_swar::scan_token_end(s, 0) == s.len() {
        return Ok(());
    }
    if s.iter().any(|&b| is_encode_ctl(b)) {
        Err(MediaTypeBuildError::ControlChar)
    } else {
        Err(invalid_err)
    }
}

#[inline]
fn write_media_head_to<S: crate::ByteSink + ?Sized>(ty: &[u8], subtype: &[u8], o: &mut S) -> Result<(), MediaTypeBuildError> {
    validate_token_field(ty, MediaTypeBuildError::InvalidType)?;
    validate_token_field(subtype, MediaTypeBuildError::InvalidSubtype)?;
    o.try_extend_from_slice(ty)?;
    o.try_push(b'/')?;
    o.try_extend_from_slice(subtype)?;
    Ok(())
}

#[inline(never)]
fn write_media_head(ty: &[u8], subtype: &[u8], out: &mut dyn crate::ByteSink) -> Result<(), MediaTypeBuildError> {
    crate::sink::stage_atomic::<128, MediaTypeBuildError>(out, ty.len().saturating_add(subtype.len()).saturating_add(1), |o| write_media_head_to(ty, subtype, o)).map(|_| ())
}

#[inline]
fn write_media_param_to<S: crate::ByteSink + ?Sized>(name: &[u8], value: &[u8], o: &mut S) -> Result<(), MediaTypeBuildError> {
    validate_token_field(name, MediaTypeBuildError::InvalidParamName)?;
    o.try_extend_from_slice(b"; ")?;
    o.try_extend_from_slice(name)?;
    o.try_push(b'=')?;
    if value.is_empty() {
        o.try_extend_from_slice(b"\"\"")?;
        return Ok(());
    }
    let tok_end = crate::_swar::scan_token_end(value, 0);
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
}

#[inline(never)]
fn write_media_param(name: &[u8], value: &[u8], out: &mut dyn crate::ByteSink) -> Result<(), MediaTypeBuildError> {
    crate::sink::stage_atomic::<128, MediaTypeBuildError>(out, name.len().saturating_add(value.len()).saturating_add(5), |o| write_media_param_to(name, value, o)).map(|_| ())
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
        write_media_head(ty, subtype, &mut crate::sink::DynSinkRef(out))?;
        Ok(Self { out, start })
    }

    /// Appends a validated `; name=value` parameter (auto-quoting/escaping `value` when needed).
    ///
    /// On error, `out` is rolled back atomically to its length prior to this call.
    #[inline(always)]
    pub fn param(&mut self, name: &[u8], value: &[u8]) -> Result<&mut Self, MediaTypeBuildError> {
        write_media_param(name, value, &mut crate::sink::DynSinkRef(self.out))?;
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
    let mut est = ty.len().saturating_add(1).saturating_add(subtype.len());
    for &(k, v) in params {
        est = est.saturating_add(k.len()).saturating_add(v.len()).saturating_add(5);
    }
    crate::sink::stage_atomic::<256, MediaTypeBuildError>(out, est, |o| {
        write_media_head_to(ty, subtype, o)?;
        for &(k, v) in params {
            write_media_param_to(k, v, o)?;
        }
        Ok(())
    })
}

/// Encodes a validated RFC 9110 `Content-Type` header (`ty/subtype` + `params`) atomically into `out`.
#[inline]
pub fn encode_media_type<S: crate::ByteSink + ?Sized>(ty: &[u8], subtype: &[u8], params: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, MediaTypeBuildError> {
    encode_media_type_dyn(ty, subtype, params, &mut crate::sink::DynSinkRef(out))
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
    let mut cap = ty.len().saturating_add(1).saturating_add(subtype.len());
    for &(k, v) in params {
        cap = cap.saturating_add(k.len()).saturating_add(v.len()).saturating_add(4);
    }
    let mut buf = alloc::vec::Vec::with_capacity(cap);
    encode_media_type(ty, subtype, params, &mut buf)?;
    // Parameter values may contain obs-text (`0x80..=0xFF`); validate UTF-8 if non-ASCII bytes are present.
    alloc::string::String::from_utf8(buf).map_err(|_| MediaTypeBuildError::InvalidUtf8)
}
