//! Zero-allocation RFC 6266 / RFC 8187 `Content-Disposition` parser and encoder.

use crate::{
    _swar, bail_if, compact_items, doc_enum, ensure, impl_error_display, is_ctl_byte, is_tchar, read_le_u64, scan_clean_quoted, scan_quoted_checked, scan_tchar_end, sink::write_atomic, skip_ows, swar_bad_alnum8,
    swar_bad_vchar8, unescape_quoted_to_sink, write_quoted_escaped, ByteSink, SinkOverflow, Utf8ByteStepper, HEX_LUT, TE_TOKEN_CHARS,
};

compact_items! {
    doc_enum! { /// Error returned when parsing or decoding a `Content-Disposition` header value.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum DispositionError {
            Empty => "Header value was empty or contained only whitespace."; InvalidType => "Disposition type was missing or contained non-tchar bytes."; InvalidParameter => "Disposition parameter name or syntax was malformed."; InvalidQuotedString => "Quoted parameter value was unterminated or had an invalid escape.";
            InvalidExtValue => "RFC 8187 extended parameter value (`charset'lang'value`) was malformed."; InvalidCharset => "RFC 8187 charset token was empty or contained invalid bytes."; InvalidPercentEncoding => "RFC 8187 percent-encoding was truncated or contained non-hex digits."; InvalidUtf8 => "Decoded UTF-8 RFC 8187 value was not valid UTF-8.";
            DuplicateParameter => "A `name`, `filename`, or `filename*` parameter appeared more than once."; ControlChar => "Header value contained a forbidden control byte."; BufferTooSmall => "Destination [`ByteSink`] did not have enough capacity.";
        } }
    impl_error_display!(DispositionError { Empty => "empty content-disposition", InvalidType => "invalid disposition type", InvalidParameter => "invalid disposition parameter", InvalidQuotedString => "invalid quoted string", InvalidExtValue => "invalid RFC 8187 ext-value", InvalidCharset => "invalid RFC 8187 charset", InvalidPercentEncoding => "invalid percent-encoding", InvalidUtf8 => "invalid UTF-8", DuplicateParameter => "duplicate disposition parameter", ControlChar => "control character", BufferTooSmall => "destination byte sink overflow" });
    impl From<SinkOverflow> for DispositionError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    doc_enum! { /// RFC 6266 disposition type token.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum DispositionType<'a> { "`inline` disposition." => Inline; "`attachment` disposition." => Attachment; "`form-data` disposition (RFC 7578)." => FormData; "Custom RFC 9110 token disposition type." => Other(&'a [u8]); } }
    impl<'a> DispositionType<'a> { #[doc = "Returns the canonical or original disposition type bytes."] #[inline] pub const fn as_bytes(&self) -> &'a [u8] { match *self { Self::Inline => b"inline", Self::Attachment => b"attachment", Self::FormData => b"form-data", Self::Other(s) => s } } }
    #[doc = "Parsed RFC 8187 extended parameter value (`charset'language'value`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ExtValue<'a> { #[doc = "Character set token (e.g. `UTF-8`)."] pub charset: &'a [u8], #[doc = "Optional BCP 47 language tag."] pub language: Option<&'a [u8]>, #[doc = "Raw percent-encoded `value-chars` slice."] pub value: &'a [u8] }
    #[inline(always)] const fn is_attr_char(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') }
    #[inline(always)] const fn is_lang_char(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'-' }
    #[inline(always)] const fn is_encode_ctl(b: u8) -> bool { b < 0x20 || b == 0x7f }
    fn validate_ext_val<const REJECT_TAB: bool>(val: &[u8]) -> Result<(), DispositionError> {
        let ctl = if REJECT_TAB { is_encode_ctl } else { is_ctl_byte };
        let mut j = 0usize;
        while j < val.len() {
            while j + 8 <= val.len() { let m = swar_bad_alnum8(read_le_u64(val, j)); if m != 0 { j += (m.trailing_zeros() >> 3) as usize; break; } j += 8; }
            if j == val.len() { break; }
            let b = val[j];
            if b == b'%' {
                ensure!(j + 2 < val.len(), DispositionError::InvalidPercentEncoding);
                let (h0, h1) = (val[j + 1], val[j + 2]);
                bail_if!(ctl(h0) || ctl(h1), DispositionError::ControlChar);
                let (hi, lo) = (HEX_LUT[h0 as usize], HEX_LUT[h1 as usize]);
                ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding);
                bail_if!(ctl((hi << 4) | lo), DispositionError::ControlChar);
                j += 3;
            } else { bail_if!(ctl(b), DispositionError::ControlChar); ensure!(is_attr_char(b), DispositionError::InvalidExtValue); j += 1; }
        }
        Ok(()) }
    fn validate_ext_parts(charset: &[u8], lang: &[u8], val: &[u8]) -> Result<(), DispositionError> {
        bail_if!(charset.iter().any(|&b| is_encode_ctl(b)), DispositionError::ControlChar);
        ensure!(!charset.is_empty() && is_tchar(charset), DispositionError::InvalidCharset);
        bail_if!(lang.iter().any(|&b| is_encode_ctl(b)), DispositionError::ControlChar);
        ensure!(lang.is_empty() || (lang[0] != b'-' && lang[lang.len() - 1] != b'-' && lang.iter().all(|&b| is_lang_char(b))), DispositionError::InvalidExtValue);
        validate_ext_val::<true>(val) }
    fn parse_ext_value(raw: &[u8]) -> Result<ExtValue<'_>, DispositionError> {
        let (mut i, mut charset_ok) = (0usize, true);
        while i < raw.len() && raw[i] != b'\'' { let b = raw[i]; bail_if!(is_ctl_byte(b), DispositionError::ControlChar); charset_ok &= TE_TOKEN_CHARS[b as usize]; i += 1; }
        ensure!(i < raw.len(), DispositionError::InvalidExtValue);
        let charset = &raw[..i];
        let (lang_start, mut lang_ok) = (i + 1, true); i = lang_start;
        while i < raw.len() && raw[i] != b'\'' { let b = raw[i]; bail_if!(is_ctl_byte(b), DispositionError::ControlChar); lang_ok &= is_lang_char(b); i += 1; }
        ensure!(i < raw.len(), DispositionError::InvalidExtValue);
        ensure!(!charset.is_empty() && charset_ok, DispositionError::InvalidCharset);
        let (lang, val) = (&raw[lang_start..i], &raw[i + 1..]);
        ensure!(lang.is_empty() || (lang_ok && lang[0] != b'-' && lang[lang.len() - 1] != b'-'), DispositionError::InvalidExtValue);
        validate_ext_val::<false>(val)?;
        Ok(ExtValue { charset, language: (!lang.is_empty()).then_some(lang), value: val }) }
    #[doc = "Parses and validates an RFC 8187 extended parameter value (`charset'lang'value`)."] #[doc(hidden)] #[inline] pub fn _parse_ext_value(raw: &[u8]) -> Result<ExtValue<'_>, DispositionError> { parse_ext_value(raw) }
    impl<'a> ExtValue<'a> {
        #[doc = "Percent-decodes this RFC 8187 value into `out`, validating UTF-8 when `charset` is `UTF-8`."]
        pub fn decode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            let is_utf8 = self.charset.eq_ignore_ascii_case(b"utf-8");
            write_atomic(out, |o| {
                let (val, mut i, mut utf8) = (self.value, 0usize, Utf8ByteStepper::new());
                while i < val.len() {
                    if !is_utf8 || utf8.is_complete() {
                        let start = i;
                        while i + 8 <= val.len() { let w = read_le_u64(val, i); let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'%'); if m != 0 { i += (m.trailing_zeros() >> 3) as usize; break; } i += 8; }
                        while i < val.len() && (0x20..=0x7e).contains(&val[i]) && val[i] != b'%' { i += 1; }
                        if i > start { o.try_extend_from_slice(&val[start..i])?; }
                        if i == val.len() { break; }
                    }
                    let b = if val[i] == b'%' { ensure!(i + 2 < val.len(), DispositionError::InvalidPercentEncoding); let (hi, lo) = (HEX_LUT[val[i + 1] as usize], HEX_LUT[val[i + 2] as usize]); ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding); i += 3; (hi << 4) | lo } else { let c = val[i]; i += 1; c };
                    bail_if!(is_ctl_byte(b), DispositionError::ControlChar);
                    if is_utf8 { ensure!(utf8.push(b), DispositionError::InvalidUtf8); }
                    o.try_push(b)?;
                }
                ensure!(!is_utf8 || utf8.is_complete(), DispositionError::InvalidUtf8); Ok(()) }) } }
    #[doc = "Parsed RFC 6266 `Content-Disposition` header value."] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ContentDisposition<'a> { #[doc = "Disposition type (`inline`, `attachment`, `form-data`, or custom token)."] pub kind: DispositionType<'a>, #[doc = "Optional `name` parameter value (raw slice; unquoted if originally quoted)."] pub name: Option<&'a [u8]>, #[doc = "Optional `filename` parameter value (raw slice; may contain `\\` escapes when `filename_quoted` is `true`)."] pub filename: Option<&'a [u8]>, #[doc = "Whether `filename` was encoded as an HTTP quoted-string."] pub filename_quoted: bool, #[doc = "Optional RFC 8187 `filename*` extended parameter."] pub filename_ext: Option<ExtValue<'a>> }
    type ParsedDispositionInner<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, bool, Option<(&'a [u8], ExtValue<'a>)>);
    #[doc = "Raw parsed `Content-Disposition` fields: `(kind, name, filename, filename_quoted, filename_ext)`."] #[doc(hidden)]
    pub type RawDisposition<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, bool, Option<&'a [u8]>);
    #[inline(always)] fn parse_disposition_inner(raw: &[u8]) -> Result<ParsedDispositionInner<'_>, DispositionError> {
        let mut i = skip_ows(raw, 0); ensure!(i < raw.len(), DispositionError::Empty); let t0 = i; i = scan_tchar_end(raw, i); ensure!(i > t0, DispositionError::InvalidType);
        let raw_kind = &raw[t0..i];
        let (mut name, mut filename, mut filename_quoted, mut filename_ext) = (None, None, false, None); loop {
            i = skip_ows(raw, i); if i >= raw.len() { break; } ensure!(raw[i] == b';', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1);
            let p0 = i; i = scan_tchar_end(raw, i); let pname = &raw[p0..i]; ensure!(!pname.is_empty(), DispositionError::InvalidParameter);
            i = skip_ows(raw, i); ensure!(i < raw.len() && raw[i] == b'=', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1); ensure!(i < raw.len(), DispositionError::InvalidParameter);
            let is_ext = pname.eq_ignore_ascii_case(b"filename*");
            let (val, quoted) = if raw[i] == b'"' { let (v, nx, _) = scan_quoted_checked(raw, i + 1, is_ctl_byte, DispositionError::ControlChar, DispositionError::InvalidQuotedString)?; i = nx; (v, true) }
            else if is_ext { let v0 = i; while i < raw.len() && raw[i] != b';' && !matches!(raw[i], b' ' | b'\t') { i += 1; } let v = &raw[v0..i]; ensure!(!v.is_empty(), DispositionError::InvalidParameter); (v, false) }
            else { let v0 = i; i = scan_tchar_end(raw, i); if i < raw.len() && raw[i] != b';' && !matches!(raw[i], b' ' | b'\t') { bail_if!(is_ctl_byte(raw[i]), DispositionError::ControlChar); return Err(DispositionError::InvalidParameter); } let v = &raw[v0..i]; ensure!(!v.is_empty(), DispositionError::InvalidParameter); (v, false) };
            if is_ext { ensure!(!quoted && filename_ext.is_none(), if quoted { DispositionError::InvalidExtValue } else { DispositionError::DuplicateParameter }); filename_ext = Some((val, parse_ext_value(val)?)); }
            else if pname.eq_ignore_ascii_case(b"filename") { ensure!(filename.is_none(), DispositionError::DuplicateParameter); (filename, filename_quoted) = (Some(val), quoted); }
            else if pname.eq_ignore_ascii_case(b"name") { ensure!(name.is_none(), DispositionError::DuplicateParameter); name = Some(val); }
        } Ok((raw_kind, name, filename, filename_quoted, filename_ext)) }
    #[doc = "Parses a `Content-Disposition` header preserving exact case of disposition type and raw `filename*` slice."] #[doc(hidden)] #[inline]
    pub fn _parse_disposition_raw(raw: &[u8]) -> Result<RawDisposition<'_>, DispositionError> {
        let (kind, name, filename, quoted, ext) = parse_disposition_inner(raw)?; Ok((kind, name, filename, quoted, ext.map(|(r, _)| r))) }
    impl<'a> ContentDisposition<'a> {
        #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."]
        pub fn parse(raw: &'a [u8]) -> Result<Self, DispositionError> {
            let (raw_kind, name, filename, filename_quoted, ext) = parse_disposition_inner(raw)?;
            let kind = match raw_kind { t if t.eq_ignore_ascii_case(b"inline") => DispositionType::Inline, t if t.eq_ignore_ascii_case(b"attachment") => DispositionType::Attachment, t if t.eq_ignore_ascii_case(b"form-data") => DispositionType::FormData, t => DispositionType::Other(t) };
            Ok(Self { kind, name, filename, filename_quoted, filename_ext: ext.map(|(_, e)| e) }) }
        #[doc = "Writes the unescaped `filename` parameter into `out`, returning `Ok(None)` if absent."]
        pub fn unescape_filename<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> {
            let Some(raw) = self.filename else { return Ok(None); }; if !self.filename_quoted { out.try_extend_from_slice(raw)?; return Ok(Some(raw.len())); }
            unescape_quoted_to_sink(raw, is_ctl_byte, DispositionError::ControlChar, DispositionError::InvalidQuotedString, out).map(Some) }
        #[doc = "Validates all fields and encodes this `Content-Disposition` value into `out` atomically, returning bytes written."]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            write_atomic(out, |o| {
                if let DispositionType::Other(t) = self.kind { bail_if!(t.iter().any(|&b| is_encode_ctl(b)), DispositionError::ControlChar); ensure!(is_tchar(t), DispositionError::InvalidType); }
                o.try_extend_from_slice(self.kind.as_bytes())?;
                if let Some(n) = self.name { o.try_extend_from_slice(b"; name=")?; write_quoted_escaped(n, is_encode_ctl, DispositionError::ControlChar, o)?; }
                if let Some(f) = self.filename {
                    o.try_extend_from_slice(b"; filename=")?;
                    if self.filename_quoted {
                        o.try_push(b'"')?; let mut i = 0usize;
                        while i < f.len() {
                            let next = scan_clean_quoted(f, i); if next > i { o.try_extend_from_slice(&f[i..next])?; }
                            if next == f.len() { break; } let b = f[next];
                            if b == b'\\' { let &c = f.get(next + 1).ok_or(DispositionError::InvalidQuotedString)?; bail_if!(is_encode_ctl(c), DispositionError::ControlChar); o.try_extend_from_slice(&f[next..next + 2])?; i = next + 2; }
                            else if b == b'"' { return Err(DispositionError::InvalidQuotedString); }
                            else { bail_if!(is_encode_ctl(b), DispositionError::ControlChar); o.try_push(b)?; i = next + 1; }
                        } o.try_push(b'"')?;
                    } else { write_quoted_escaped(f, is_encode_ctl, DispositionError::ControlChar, o)?; }
                }
                if let Some(ext) = self.filename_ext {
                    validate_ext_parts(ext.charset, ext.language.unwrap_or(b""), ext.value)?;
                    o.try_extend_from_slice(b"; filename*=")?; o.try_extend_from_slice(ext.charset)?; o.try_push(b'\'')?; if let Some(l) = ext.language { o.try_extend_from_slice(l)?; } o.try_push(b'\'')?; o.try_extend_from_slice(ext.value)?;
                } Ok(()) }) } }
    #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."] #[inline] pub fn parse_content_disposition(raw: &[u8]) -> Result<ContentDisposition<'_>, DispositionError> { ContentDisposition::parse(raw) }
}
