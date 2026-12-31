//! Zero-allocation RFC 6266 / RFC 8187 `Content-Disposition` parser and encoder.
//!
//! ```
//! use marbhttp_header_secure::content_disposition::{parse_content_disposition, DispositionType};
//! use marbhttp_header_secure::SliceSink;
//!
//! let cd = parse_content_disposition(
//!     b"attachment; filename=\"report.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf",
//! )
//! .unwrap();
//! assert_eq!(cd.kind, DispositionType::Attachment);
//! assert_eq!(cd.filename, Some(b"report.pdf".as_slice()));
//! let mut buf = [0u8; 32];
//! let mut sink = SliceSink::new(&mut buf);
//! cd.filename_ext.unwrap().decode(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), "résumé.pdf".as_bytes());
//! ```

use crate::{
    _swar, bail_if, doc_enum, ensure, eq_ascii_4, eq_ascii_8, impl_error_display, is_ctl_byte, is_tchar_byte, read_le_u16, read_le_u64, scan_quoted_checked, scan_tchar_end, sink::write_atomic, skip_ows, swar_bad_alnum8,
    swar_bad_vchar8, unescape_quoted_to_sink, write_quoted_escaped, write_raw_quoted, ByteSink, HEX_LUT_STATIC,
};
#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

doc_enum! { /// Error returned when parsing or decoding a `Content-Disposition` header value.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum DispositionError {
    Empty => "Header value was empty or contained only whitespace."; InvalidType => "Disposition type was missing or contained non-tchar bytes."; InvalidParameter => "Disposition parameter name or syntax was malformed."; InvalidQuotedString => "Quoted parameter value was unterminated or had an invalid escape.";
    InvalidExtValue => "RFC 8187 extended parameter value (`charset'lang'value`) was malformed."; InvalidCharset => "RFC 8187 charset token was empty or contained invalid bytes."; InvalidPercentEncoding => "RFC 8187 percent-encoding was truncated or contained non-hex digits."; InvalidUtf8 => "Decoded UTF-8 RFC 8187 value was not valid UTF-8.";
    DuplicateParameter => "A `name`, `filename`, or `filename*` parameter appeared more than once."; ControlChar => "Header value contained a forbidden control byte."; BufferTooSmall => "Destination [`ByteSink`] did not have enough capacity.";
} }
impl_error_display!(DispositionError { Empty => "empty content-disposition", InvalidType => "invalid disposition type", InvalidParameter => "invalid disposition parameter", InvalidQuotedString => "invalid quoted string", InvalidExtValue => "invalid RFC 8187 ext-value", InvalidCharset => "invalid RFC 8187 charset", InvalidPercentEncoding => "invalid percent-encoding", InvalidUtf8 => "invalid UTF-8", DuplicateParameter => "duplicate disposition parameter", ControlChar => "control character", BufferTooSmall => "destination byte sink overflow" });
crate::impl_from_sink_overflow!(DispositionError => BufferTooSmall);
doc_enum! { /// RFC 6266 disposition type token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum DispositionType<'a> { "`inline` disposition." => Inline; "`attachment` disposition." => Attachment; "`form-data` disposition (RFC 7578)." => FormData; "Custom RFC 9110 token disposition type." => Other(&'a [u8]); } }
impl<'a> DispositionType<'a> {
    #[doc = "Returns the canonical or original disposition type bytes."]
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Self::Inline => b"inline",
            Self::Attachment => b"attachment",
            Self::FormData => b"form-data",
            Self::Other(s) => s,
        }
    }
}
#[doc = "Parsed RFC 8187 extended parameter value (`charset'language'value`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExtValue<'a> {
    #[doc = "Character set token (e.g. `UTF-8`)."]
    pub charset: &'a [u8],
    #[doc = "Optional BCP 47 language tag."]
    pub language: Option<&'a [u8]>,
    #[doc = "Raw percent-encoded `value-chars` slice."]
    pub value: &'a [u8],
}
#[inline(always)]
const fn is_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}
#[inline(always)]
const fn is_lang_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}
#[inline(always)]
const fn is_encode_ctl(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}
fn scan_ext_val<const REJECT_TAB: bool, const STOP_DELIM: bool>(raw: &[u8], i: &mut usize) -> Result<(), DispositionError> {
    let ctl = if REJECT_TAB { is_encode_ctl } else { is_ctl_byte };
    while *i < raw.len() {
        while *i + 8 <= raw.len() {
            let w = read_le_u64(raw, *i);
            let ok = _swar::word_has_mask(w, b'-') | _swar::word_has_mask(w, b'_') | _swar::word_has_mask(w, b'.');
            let m = swar_bad_alnum8(w) & !ok;
            if m != 0 {
                *i += (m.trailing_zeros() >> 3) as usize;
                break;
            }
            *i += 8;
        }
        if *i == raw.len() {
            break;
        }
        let b = raw[*i];
        if STOP_DELIM && matches!(b, b';' | b' ' | b'\t') {
            break;
        }
        if b == b'%' {
            let Some(&[h0, h1]) = raw.get(*i + 1..*i + 3) else {
                return Err(DispositionError::InvalidPercentEncoding);
            };
            bail_if!(STOP_DELIM && (matches!(h0, b';' | b' ' | b'\t') || matches!(h1, b';' | b' ' | b'\t')), DispositionError::InvalidPercentEncoding);
            bail_if!(ctl(h0) || ctl(h1), DispositionError::ControlChar);
            let (hi, lo) = (HEX_LUT_STATIC[h0 as usize], HEX_LUT_STATIC[h1 as usize]);
            ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding);
            bail_if!(ctl((hi << 4) | lo), DispositionError::ControlChar);
            *i += 3;
        } else {
            bail_if!(ctl(b), DispositionError::ControlChar);
            ensure!(is_attr_char(b), DispositionError::InvalidExtValue);
            *i += 1;
        }
    }
    Ok(())
}
fn check_token_ctl(s: &[u8], pred: impl Fn(u8) -> bool, err: DispositionError) -> Result<(), DispositionError> {
    let mut ok = true;
    for &b in s {
        bail_if!(is_encode_ctl(b), DispositionError::ControlChar);
        ok &= pred(b);
    }
    ensure!(ok, err);
    Ok(())
}
fn validate_ext_header(charset: &[u8], lang: &[u8]) -> Result<(), DispositionError> {
    ensure!(!charset.is_empty(), DispositionError::InvalidCharset);
    check_token_ctl(charset, is_tchar_byte, DispositionError::InvalidCharset)?;
    ensure!(lang.is_empty() || (lang[0] != b'-' && lang[lang.len() - 1] != b'-'), DispositionError::InvalidExtValue);
    check_token_ctl(lang, is_lang_char, DispositionError::InvalidExtValue)
}
fn validate_ext_parts(charset: &[u8], lang: &[u8], val: &[u8]) -> Result<(), DispositionError> {
    validate_ext_header(charset, lang)?;
    scan_ext_val::<true, false>(val, &mut 0)
}
fn parse_ext_value_impl<'a, const REJECT_TAB: bool, const STOP_DELIM: bool>(raw: &'a [u8], i: &mut usize) -> Result<(&'a [u8], ExtValue<'a>), DispositionError> {
    let v0 = *i;
    let (charset, lang) = if let Some(prefix) = raw.get(v0..v0 + 7)
        && (prefix == b"UTF-8''" || prefix == b"utf-8''")
    {
        *i = v0 + 7;
        (&prefix[..5], b"".as_slice())
    } else {
        let ctl = if REJECT_TAB { is_encode_ctl } else { is_ctl_byte };
        let scan_part = |i: &mut usize, pred: fn(u8) -> bool| -> Result<(&'a [u8], bool), DispositionError> {
            let (start, mut ok) = (*i, true);
            while *i < raw.len() {
                let b = raw[*i];
                bail_if!(ctl(b), DispositionError::ControlChar);
                if b == b'\'' || (STOP_DELIM && matches!(b, b';' | b' ' | b'\t')) {
                    break;
                }
                ok &= pred(b);
                *i += 1;
            }
            ensure!(*i < raw.len() && raw[*i] == b'\'', DispositionError::InvalidExtValue);
            let s = &raw[start..*i];
            *i += 1;
            Ok((s, ok))
        };
        let (charset, cs_ok) = scan_part(i, is_tchar_byte)?;
        let (lang, lang_ok) = scan_part(i, is_lang_char)?;
        ensure!(!charset.is_empty() && cs_ok, DispositionError::InvalidCharset);
        ensure!(lang.is_empty() || (lang_ok && lang[0] != b'-' && lang[lang.len() - 1] != b'-'), DispositionError::InvalidExtValue);
        (charset, lang)
    };
    let val_start = *i;
    scan_ext_val::<REJECT_TAB, STOP_DELIM>(raw, i)?;
    Ok((&raw[v0..*i], ExtValue { charset, language: (!lang.is_empty()).then_some(lang), value: &raw[val_start..*i] }))
}
#[doc = "Parses and validates an RFC 8187 extended parameter value (`charset'lang'value`)."]
#[doc(hidden)]
#[inline]
pub fn _parse_ext_value(raw: &[u8]) -> Result<ExtValue<'_>, DispositionError> {
    parse_ext_value_impl::<false, false>(raw, &mut 0).map(|(_, ev)| ev)
}
#[inline(always)]
fn scan_clean_ext_ascii(val: &[u8], mut i: usize) -> usize {
    while i + 16 <= val.len() {
        let c = crate::chunk16(val, i);
        let mut m = 0u16;
        for (k, &b) in c.iter().enumerate() {
            m |= u16::from(b.wrapping_sub(0x20) > 0x5e || b == b'%') << k;
        }
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 16;
    }
    if i + 8 <= val.len() {
        let w = read_le_u64(val, i);
        let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'%');
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < val.len() {
        let b = val[i];
        if b.wrapping_sub(0x20) > 0x5e || b == b'%' {
            break;
        }
        i += 1;
    }
    i
}
impl<'a> ExtValue<'a> {
    #[inline(never)]
    fn decode_with_slow<const VALIDATE_UTF8: bool, const REJECT_TAB: bool, S: ByteSink + ?Sized>(&self, clean_prefix: usize, out: &mut S) -> Result<usize, DispositionError> {
        let (is_utf8, bad_ctl) = (VALIDATE_UTF8 && self.charset.eq_ignore_ascii_case(b"utf-8"), if REJECT_TAB { is_encode_ctl } else { is_ctl_byte });
        if out.is_unbounded() {
            out.reserve(self.value.len());
        }
        write_atomic(out, |o| {
            let (val, mut i, mut utf8) = (self.value, clean_prefix, crate::Utf8ByteStepper::new());
            let (mut dec_buf, mut dec_len) = ([0u8; 64], 0usize);
            if clean_prefix > 0 {
                if clean_prefix <= dec_buf.len() {
                    dec_buf[..clean_prefix].copy_from_slice(&val[..clean_prefix]);
                    dec_len = clean_prefix;
                } else {
                    o.try_extend_from_slice(&val[..clean_prefix])?;
                }
            }
            while i < val.len() {
                let raw_b = val[i];
                let b = if raw_b != b'%' {
                    i += 1;
                    if raw_b.wrapping_sub(0x20) <= 0x5e && (!is_utf8 || utf8.is_complete()) {
                        if dec_len == dec_buf.len() {
                            o.try_extend_from_slice(&dec_buf)?;
                            dec_len = 0;
                        }
                        dec_buf[dec_len] = raw_b;
                        dec_len += 1;
                        continue;
                    }
                    raw_b
                } else {
                    ensure!(i + 2 < val.len(), DispositionError::InvalidPercentEncoding);
                    let (hi, lo) = (HEX_LUT_STATIC[val[i + 1] as usize], HEX_LUT_STATIC[val[i + 2] as usize]);
                    ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding);
                    i += 3;
                    (hi << 4) | lo
                };
                bail_if!(bad_ctl(b), DispositionError::ControlChar);
                if is_utf8 {
                    ensure!(utf8.push(b), DispositionError::InvalidUtf8);
                }
                if dec_len == dec_buf.len() {
                    o.try_extend_from_slice(&dec_buf)?;
                    dec_len = 0;
                }
                dec_buf[dec_len] = b;
                dec_len += 1;
            }
            if is_utf8 {
                ensure!(utf8.is_complete(), DispositionError::InvalidUtf8);
            }
            if dec_len > 0 {
                o.try_extend_from_slice(&dec_buf[..dec_len])?;
            }
            Ok(())
        })
    }
    #[doc = "Internal parameterized RFC 8187 percent-decoder supporting optional inline UTF-8 validation and strict HTAB rejection."]
    #[doc(hidden)]
    #[inline]
    pub fn _decode_with<const VALIDATE_UTF8: bool, const REJECT_TAB: bool, S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
        let clean_prefix = scan_clean_ext_ascii(self.value, 0);
        if clean_prefix == self.value.len() {
            out.try_extend_from_slice(self.value)?;
            return Ok(self.value.len());
        }
        self.decode_with_slow::<VALIDATE_UTF8, REJECT_TAB, S>(clean_prefix, out)
    }
    #[doc = "Percent-decodes this RFC 8187 value into `out`, validating UTF-8 when `charset` is `UTF-8`."]
    #[inline]
    pub fn decode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
        self._decode_with::<true, false, S>(out)
    }
}
#[doc = "Parsed RFC 6266 `Content-Disposition` header value."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentDisposition<'a> {
    #[doc = "Disposition type (`inline`, `attachment`, `form-data`, or custom token)."]
    pub kind: DispositionType<'a>,
    #[doc = "Optional `name` parameter value (raw slice; may contain `\\` escapes when `name_quoted` is `true`)."]
    pub name: Option<&'a [u8]>,
    #[doc = "Whether `name` was encoded as an HTTP quoted-string."]
    pub name_quoted: bool,
    #[doc = "Optional `filename` parameter value (raw slice; may contain `\\` escapes when `filename_quoted` is `true`)."]
    pub filename: Option<&'a [u8]>,
    #[doc = "Whether `filename` was encoded as an HTTP quoted-string."]
    pub filename_quoted: bool,
    #[doc = "Optional RFC 8187 `filename*` extended parameter."]
    pub filename_ext: Option<ExtValue<'a>>,
}
type ParsedDispositionInner<'a> = (&'a [u8], Option<&'a [u8]>, bool, Option<&'a [u8]>, bool, Option<(&'a [u8], ExtValue<'a>)>);
#[doc = "Raw parsed `Content-Disposition` fields: `(kind, name, filename, filename_quoted, filename_ext)`."]
#[doc(hidden)]
pub type RawDisposition<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, bool, Option<&'a [u8]>);
#[inline]
fn parse_disposition_inner<const REJECT_TAB: bool>(raw: &[u8]) -> Result<ParsedDispositionInner<'_>, DispositionError> {
    let mut i = skip_ows(raw, 0);
    ensure!(i < raw.len(), DispositionError::Empty);
    let t0 = i;
    i = scan_tchar_end(raw, i);
    ensure!(i > t0, DispositionError::InvalidType);
    let (raw_kind, mut name, mut name_quoted, mut filename, mut filename_quoted, mut filename_ext) = (&raw[t0..i], None, false, None, false, None);
    loop {
        i = skip_ows(raw, i);
        if i >= raw.len() {
            break;
        }
        ensure!(raw[i] == b';', DispositionError::InvalidParameter);
        i = skip_ows(raw, i + 1);
        let p0 = i;
        i = scan_tchar_end(raw, i);
        let pname = &raw[p0..i];
        ensure!(!pname.is_empty(), DispositionError::InvalidParameter);
        i = skip_ows(raw, i);
        ensure!(i < raw.len() && raw[i] == b'=', DispositionError::InvalidParameter);
        i = skip_ows(raw, i + 1);
        ensure!(i < raw.len(), DispositionError::InvalidParameter);
        let (is_ext, is_fn, is_name) = match (pname.len(), pname[0] | 0x20) {
            (9, b'f') if eq_ascii_8(pname, 0, b"filename") && pname[8] == b'*' => (true, false, false),
            (8, b'f') if eq_ascii_8(pname, 0, b"filename") => (false, true, false),
            (4, b'n') if eq_ascii_4(pname, 0, b"name") => (false, false, true),
            _ => (false, false, false),
        };
        if is_ext && raw[i] != b'"' {
            bail_if!(raw[i] == b';', DispositionError::InvalidParameter);
            ensure!(filename_ext.is_none(), DispositionError::DuplicateParameter);
            filename_ext = Some(parse_ext_value_impl::<REJECT_TAB, true>(raw, &mut i)?);
            continue;
        }
        let (val, quoted) = if raw[i] == b'"' {
            let ctl = if REJECT_TAB && (is_fn || is_name) { is_encode_ctl } else { is_ctl_byte };
            let (v, nx, _) = scan_quoted_checked(raw, i + 1, ctl, DispositionError::ControlChar, DispositionError::InvalidQuotedString)?;
            i = nx;
            (v, true)
        } else {
            let v0 = i;
            i = scan_tchar_end(raw, i);
            if i < raw.len() && raw[i] != b';' && !matches!(raw[i], b' ' | b'\t') {
                bail_if!(is_ctl_byte(raw[i]), DispositionError::ControlChar);
                return Err(DispositionError::InvalidParameter);
            }
            let v = &raw[v0..i];
            ensure!(!v.is_empty(), DispositionError::InvalidParameter);
            (v, false)
        };
        if is_ext {
            return Err(DispositionError::InvalidExtValue);
        } else if is_fn {
            ensure!(filename.is_none(), DispositionError::DuplicateParameter);
            (filename, filename_quoted) = (Some(val), quoted);
        } else if is_name {
            ensure!(name.is_none(), DispositionError::DuplicateParameter);
            (name, name_quoted) = (Some(val), quoted);
        }
    }
    Ok((raw_kind, name, name_quoted, filename, filename_quoted, filename_ext))
}
#[doc = "Parses a `Content-Disposition` header preserving exact case of disposition type and raw `filename*` slice."]
#[doc(hidden)]
#[inline]
pub fn _parse_disposition_raw(raw: &[u8]) -> Result<RawDisposition<'_>, DispositionError> {
    let (kind, name, _, filename, quoted, ext) = parse_disposition_inner::<false>(raw)?;
    Ok((kind, name, filename, quoted, ext.map(|(r, _)| r)))
}
#[doc = "Parses a `Content-Disposition` header in strict mode (rejecting raw, escaped, and percent-encoded HTAB in `name`, `filename`, and `filename*`)."]
#[doc(hidden)]
#[inline]
pub fn _parse_disposition_raw_strict(raw: &[u8]) -> Result<RawDisposition<'_>, DispositionError> {
    let (kind, name, _, filename, quoted, ext) = parse_disposition_inner::<true>(raw)?;
    Ok((kind, name, filename, quoted, ext.map(|(r, _)| r)))
}
#[inline(never)]
fn unescape_param<S: ByteSink + ?Sized>(val: Option<&[u8]>, quoted: bool, out: &mut S) -> Result<Option<usize>, DispositionError> {
    let Some(raw) = val else {
        return Ok(None);
    };
    if !quoted {
        out.try_extend_from_slice(raw)?;
        return Ok(Some(raw.len()));
    }
    unescape_quoted_to_sink(raw, is_ctl_byte, DispositionError::ControlChar, DispositionError::InvalidQuotedString, out).map(Some)
}
#[inline]
fn write_quoted_param<S: ByteSink + ?Sized>(prefix: &[u8], val: &[u8], quoted: bool, o: &mut S) -> Result<(), DispositionError> {
    o.try_extend_from_slice(prefix)?;
    if quoted {
        write_raw_quoted(val, is_encode_ctl, DispositionError::ControlChar, DispositionError::InvalidQuotedString, o)
    } else {
        write_quoted_escaped(val, is_encode_ctl, DispositionError::ControlChar, o)
    }
}
impl<'a> ContentDisposition<'a> {
    #[doc = "Constructs a [`ContentDisposition`] with the given disposition `kind` and no parameters."]
    #[inline(always)]
    pub const fn new(kind: DispositionType<'a>) -> Self {
        Self { kind, name: None, name_quoted: false, filename: None, filename_quoted: false, filename_ext: None }
    }
    #[doc = "Constructs an `inline` [`ContentDisposition`] with no parameters."]
    #[inline(always)]
    pub const fn inline() -> Self {
        Self::new(DispositionType::Inline)
    }
    #[doc = "Constructs an `attachment` [`ContentDisposition`] with no parameters."]
    #[inline(always)]
    pub const fn attachment() -> Self {
        Self::new(DispositionType::Attachment)
    }
    #[doc = "Constructs a `form-data` [`ContentDisposition`] with no parameters."]
    #[inline(always)]
    pub const fn form_data() -> Self {
        Self::new(DispositionType::FormData)
    }
    #[doc = "Sets the unescaped `name` parameter (will be quoted and escaped on encode)."]
    #[inline(always)]
    pub const fn with_name(mut self, name: &'a [u8]) -> Self {
        self.name = Some(name);
        self.name_quoted = false;
        self
    }
    #[doc = "Sets the unescaped `filename` parameter (will be quoted and escaped on encode)."]
    #[inline(always)]
    pub const fn with_filename(mut self, filename: &'a [u8]) -> Self {
        self.filename = Some(filename);
        self.filename_quoted = false;
        self
    }
    #[doc = "Sets the pre-encoded RFC 8187 `filename*` extended parameter."]
    #[inline(always)]
    pub const fn with_filename_ext(mut self, ext: ExtValue<'a>) -> Self {
        self.filename_ext = Some(ext);
        self
    }
    #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."]
    pub fn parse(raw: &'a [u8]) -> Result<Self, DispositionError> {
        let (raw_kind, name, name_quoted, filename, filename_quoted, ext) = parse_disposition_inner::<false>(raw)?;
        let kind = match (raw_kind.len(), raw_kind[0] | 0x20) {
            (6, b'i') if eq_ascii_4(raw_kind, 0, b"inli") && (read_le_u16(raw_kind, 4) | 0x2020) == u16::from_le_bytes(*b"ne") => DispositionType::Inline,
            (10, b'a') if eq_ascii_8(raw_kind, 0, b"attachme") && (read_le_u16(raw_kind, 8) | 0x2020) == u16::from_le_bytes(*b"nt") => DispositionType::Attachment,
            (9, b'f') if eq_ascii_4(raw_kind, 0, b"form") && raw_kind[4] == b'-' && eq_ascii_4(raw_kind, 5, b"data") => DispositionType::FormData,
            _ => DispositionType::Other(raw_kind),
        };
        Ok(Self { kind, name, name_quoted, filename, filename_quoted, filename_ext: ext.map(|(_, e)| e) })
    }
    #[doc = "Writes the unescaped `name` parameter into `out`, returning `Ok(None)` if absent."]
    #[inline(always)]
    pub fn unescape_name<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> {
        unescape_param(self.name, self.name_quoted, out)
    }
    #[doc = "Writes the unescaped `filename` parameter into `out`, returning `Ok(None)` if absent."]
    #[inline(always)]
    pub fn unescape_filename<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> {
        unescape_param(self.filename, self.filename_quoted, out)
    }
    #[inline]
    fn encode_body<S: ByteSink + ?Sized>(&self, o: &mut S) -> Result<(), DispositionError> {
        if let DispositionType::Other(t) = self.kind {
            ensure!(!t.is_empty(), DispositionError::InvalidType);
            check_token_ctl(t, is_tchar_byte, DispositionError::InvalidType)?;
        }
        o.try_extend_from_slice(self.kind.as_bytes())?;
        if let Some(n) = self.name {
            write_quoted_param(b"; name=", n, self.name_quoted, o)?;
        }
        if let Some(f) = self.filename {
            write_quoted_param(b"; filename=", f, self.filename_quoted, o)?;
        }
        if let Some(ext) = self.filename_ext {
            validate_ext_parts(ext.charset, ext.language.unwrap_or(b""), ext.value)?;
            for s in [b"; filename*=".as_slice(), ext.charset, b"'", ext.language.unwrap_or(b""), b"'", ext.value] {
                o.try_extend_from_slice(s)?;
            }
        }
        Ok(())
    }
    #[doc = "Validates all fields and encodes this `Content-Disposition` value into `out` atomically, returning bytes written."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
        if out.is_unbounded() {
            out.reserve(
                self.kind.as_bytes().len()
                    + self.name.map_or(0, |n| 9 + n.len())
                    + self.filename.map_or(0, |f| 13 + f.len())
                    + self.filename_ext.map_or(0, |e| 14 + e.charset.len() + e.language.map_or(0, <[u8]>::len) + e.value.len()),
            );
        }
        write_atomic(out, |o| self.encode_body(o))
    }
    #[doc = "Atomically encodes this `Content-Disposition` plus an RFC 8187 UTF-8 `filename*` parameter into `out`, rejecting CR/LF/NUL/CTL injection.\n\nReturns [`DispositionError::DuplicateParameter`] if `self.filename_ext` is already set."]
    #[inline]
    pub fn encode_with_filename_utf8<S: ByteSink + ?Sized>(&self, language: Option<&[u8]>, filename_utf8: &str, out: &mut S) -> Result<usize, DispositionError> {
        ensure!(self.filename_ext.is_none(), DispositionError::DuplicateParameter);
        if out.is_unbounded() {
            out.reserve(self.kind.as_bytes().len() + self.name.map_or(0, |n| 9 + n.len()) + self.filename.map_or(0, |f| 13 + f.len()) + filename_utf8.len().saturating_mul(3) + 32);
        }
        write_atomic(out, |o| {
            self.encode_body(o)?;
            o.try_extend_from_slice(b"; filename*=")?;
            write_ext_value_inner(b"UTF-8", language, filename_utf8.as_bytes(), o)
        })
    }
    #[cfg(feature = "alloc")]
    #[inline]
    fn push_ascii_bytes(out: &mut String, bytes: &[u8]) {
        out.reserve(bytes.len());
        for &b in bytes {
            out.push(b as char);
        }
    }
    #[cfg(feature = "alloc")]
    fn encode_body_to_string(&self, out: &mut String) -> Result<(), DispositionError> {
        match self.kind {
            DispositionType::Inline => out.push_str("inline"),
            DispositionType::Attachment => out.push_str("attachment"),
            DispositionType::FormData => out.push_str("form-data"),
            DispositionType::Other(t) => {
                ensure!(!t.is_empty(), DispositionError::InvalidType);
                check_token_ctl(t, is_tchar_byte, DispositionError::InvalidType)?;
                Self::push_ascii_bytes(out, t);
            }
        }
        if let Some(n) = self.name {
            out.push_str("; name=");
            Self::push_quoted_param_to_string(n, self.name_quoted, out)?;
        }
        if let Some(f) = self.filename {
            out.push_str("; filename=");
            Self::push_quoted_param_to_string(f, self.filename_quoted, out)?;
        }
        if let Some(ext) = self.filename_ext {
            let lang = ext.language.unwrap_or(b"");
            validate_ext_parts(ext.charset, lang, ext.value)?;
            out.push_str("; filename*=");
            Self::push_ascii_bytes(out, ext.charset);
            out.push('\'');
            Self::push_ascii_bytes(out, lang);
            out.push('\'');
            Self::push_ascii_bytes(out, ext.value);
        }
        Ok(())
    }
    #[cfg(feature = "alloc")]
    fn push_quoted_param_to_string(val: &[u8], quoted: bool, out: &mut String) -> Result<(), DispositionError> {
        if crate::scan_clean_quoted(val, 0) == val.len() {
            out.reserve(val.len() + 2);
            out.push('"');
            Self::push_ascii_bytes(out, val);
            out.push('"');
            return Ok(());
        }
        let mut tmp = Vec::with_capacity(val.len() + 4);
        if quoted {
            write_raw_quoted(val, is_encode_ctl, DispositionError::ControlChar, DispositionError::InvalidQuotedString, &mut tmp)?;
        } else {
            write_quoted_escaped(val, is_encode_ctl, DispositionError::ControlChar, &mut tmp)?;
        }
        let s = core::str::from_utf8(&tmp).map_err(|_| DispositionError::InvalidUtf8)?;
        out.push_str(s);
        Ok(())
    }
    #[cfg(feature = "alloc")]
    #[doc = "Validates all fields and encodes this `Content-Disposition` value into a `String`."]
    pub fn encode_to_string(&self) -> Result<String, DispositionError> {
        let mut out = String::with_capacity(
            self.kind.as_bytes().len()
                + self.name.map_or(0, |n| 9 + n.len())
                + self.filename.map_or(0, |f| 13 + f.len())
                + self.filename_ext.map_or(0, |e| 14 + e.charset.len() + e.language.map_or(0, <[u8]>::len) + e.value.len()),
        );
        self.encode_body_to_string(&mut out)?;
        Ok(out)
    }
    #[cfg(feature = "alloc")]
    #[doc = "Validates all fields and encodes this `Content-Disposition` plus an RFC 8187 UTF-8 `filename*` parameter into a `String`."]
    pub fn encode_with_filename_utf8_to_string(&self, language: Option<&[u8]>, filename_utf8: &str) -> Result<String, DispositionError> {
        ensure!(self.filename_ext.is_none(), DispositionError::DuplicateParameter);
        let lang = language.unwrap_or(b"");
        let mut out = String::with_capacity(self.kind.as_bytes().len() + self.name.map_or(0, |n| 9 + n.len()) + self.filename.map_or(0, |f| 13 + f.len()) + filename_utf8.len().saturating_mul(3) + 32);
        self.encode_body_to_string(&mut out)?;
        validate_ext_header(b"UTF-8", lang)?;
        out.push_str("; filename*=UTF-8'");
        Self::push_ascii_bytes(&mut out, lang);
        out.push('\'');
        for &b in filename_utf8.as_bytes() {
            bail_if!(is_encode_ctl(b), DispositionError::ControlChar);
            if ATTR_CHAR_MASK[b as usize] != 0 {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(_swar::HEX_UPPER_STATIC[(b >> 4) as usize] as char);
                out.push(_swar::HEX_UPPER_STATIC[(b & 0x0f) as usize] as char);
            }
        }
        Ok(out)
    }
}
static ATTR_CHAR_MASK: [u8; 256] = {
    let (mut t, mut i) = ([0u8; 256], 0usize);
    while i < 256 {
        t[i] = is_attr_char(i as u8) as u8;
        i += 1;
    }
    t
};
fn write_ext_value_inner<S: ByteSink + ?Sized>(charset: &[u8], language: Option<&[u8]>, raw_value: &[u8], out: &mut S) -> Result<(), DispositionError> {
    let lang = language.unwrap_or(b"");
    validate_ext_header(charset, lang)?;
    let prefix_len = charset.len() + lang.len() + 2;
    if prefix_len <= 64 {
        let mut hdr = [0u8; 64];
        hdr[..charset.len()].copy_from_slice(charset);
        hdr[charset.len()] = b'\'';
        hdr[charset.len() + 1..charset.len() + 1 + lang.len()].copy_from_slice(lang);
        hdr[prefix_len - 1] = b'\'';
        out.try_extend_from_slice(&hdr[..prefix_len])?;
    } else {
        out.try_extend_from_slice(charset)?;
        out.try_push(b'\'')?;
        out.try_extend_from_slice(lang)?;
        out.try_push(b'\'')?;
    }
    crate::sink::write_percent_encoded_from::<true, _, _>(raw_value, 0, out, &ATTR_CHAR_MASK, 1, DispositionError::ControlChar)
}
#[doc = "Transactionally encodes an RFC 8187 extended parameter value (`charset'language'value-chars`) into `out`, rejecting CR/LF/NUL/CTL bytes (`< 0x20` or `0x7F`)."]
#[inline]
pub fn encode_ext_value<S: ByteSink + ?Sized>(charset: &[u8], language: Option<&[u8]>, raw_value: &[u8], out: &mut S) -> Result<usize, DispositionError> {
    if out.is_unbounded() {
        out.reserve(charset.len() + language.map_or(0, <[u8]>::len) + raw_value.len() + 16);
    }
    write_atomic(out, |o| write_ext_value_inner(charset, language, raw_value, o))
}
#[doc = "Transactionally encodes a UTF-8 string as an RFC 8187 `UTF-8'<lang>'<percent-encoded>` value into `out`, rejecting CR/LF/NUL/CTL bytes."]
#[inline]
pub fn encode_utf8_ext_value<S: ByteSink + ?Sized>(language: Option<&[u8]>, value: &str, out: &mut S) -> Result<usize, DispositionError> {
    encode_ext_value(b"UTF-8", language, value.as_bytes(), out)
}
#[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."]
#[inline]
pub fn parse_content_disposition(raw: &[u8]) -> Result<ContentDisposition<'_>, DispositionError> {
    ContentDisposition::parse(raw)
}
