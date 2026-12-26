//! Zero-allocation RFC 6266 / RFC 8187 `Content-Disposition` parser and encoder.

use crate::{
    _swar, bail_if, compact_items, doc_enum, ensure, impl_error_display, is_ctl_byte, read_le_u64, scan_quoted_checked, scan_tchar_end, sink::write_atomic, skip_ows, swar_bad_alnum8, swar_bad_vchar8,
    unescape_quoted_to_sink, write_quoted_escaped, write_raw_quoted, ByteSink, SinkOverflow, Utf8ByteStepper, HEX_LUT, TE_TOKEN_CHARS,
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
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum DispositionType<'a> { "`inline` disposition." => Inline; "`attachment` disposition." => Attachment; "`form-data` disposition (RFC 7578)." => FormData; "Custom RFC 9110 token disposition type." => Other(&'a [u8]); } }
    impl<'a> DispositionType<'a> { #[doc = "Returns the canonical or original disposition type bytes."] #[inline] pub const fn as_bytes(&self) -> &'a [u8] { match *self { Self::Inline => b"inline", Self::Attachment => b"attachment", Self::FormData => b"form-data", Self::Other(s) => s } } }
    #[doc = "Parsed RFC 8187 extended parameter value (`charset'language'value`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
        let mut cs_ok = !charset.is_empty();
        for &b in charset { bail_if!(is_encode_ctl(b), DispositionError::ControlChar); cs_ok &= TE_TOKEN_CHARS[b as usize]; }
        ensure!(cs_ok, DispositionError::InvalidCharset);
        let mut lang_ok = lang.is_empty() || (lang[0] != b'-' && lang[lang.len() - 1] != b'-');
        for &b in lang { bail_if!(is_encode_ctl(b), DispositionError::ControlChar); lang_ok &= is_lang_char(b); }
        ensure!(lang_ok, DispositionError::InvalidExtValue);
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
    fn parse_ext_value_inline<'a, const REJECT_TAB: bool>(raw: &'a [u8], i: &mut usize) -> Result<(&'a [u8], ExtValue<'a>), DispositionError> {
        let ctl = if REJECT_TAB { is_encode_ctl } else { is_ctl_byte };
        let (v0, mut charset_ok) = (*i, true);
        while *i < raw.len() { let b = raw[*i]; if b == b'\'' || b == b';' || matches!(b, b' ' | b'\t') { break; } bail_if!(ctl(b), DispositionError::ControlChar); charset_ok &= TE_TOKEN_CHARS[b as usize]; *i += 1; }
        ensure!(*i < raw.len() && raw[*i] == b'\'', DispositionError::InvalidExtValue);
        let charset = &raw[v0..*i]; *i += 1;
        let (lang_start, mut lang_ok) = (*i, true);
        while *i < raw.len() { let b = raw[*i]; if b == b'\'' || b == b';' || matches!(b, b' ' | b'\t') { break; } bail_if!(ctl(b), DispositionError::ControlChar); lang_ok &= is_lang_char(b); *i += 1; }
        ensure!(*i < raw.len() && raw[*i] == b'\'', DispositionError::InvalidExtValue);
        ensure!(!charset.is_empty() && charset_ok, DispositionError::InvalidCharset);
        let lang = &raw[lang_start..*i];
        ensure!(lang.is_empty() || (lang_ok && lang[0] != b'-' && lang[lang.len() - 1] != b'-'), DispositionError::InvalidExtValue);
        *i += 1; let val_start = *i;
        while *i < raw.len() {
            while *i + 8 <= raw.len() { let m = swar_bad_alnum8(read_le_u64(raw, *i)); if m != 0 { *i += (m.trailing_zeros() >> 3) as usize; break; } *i += 8; }
            if *i == raw.len() { break; }
            let b = raw[*i];
            if b == b';' || matches!(b, b' ' | b'\t') { break; }
            if b == b'%' {
                let Some(&[h0, h1]) = raw.get(*i + 1..*i + 3) else { return Err(DispositionError::InvalidPercentEncoding); };
                bail_if!(matches!(h0, b';' | b' ' | b'\t') || matches!(h1, b';' | b' ' | b'\t'), DispositionError::InvalidPercentEncoding);
                bail_if!(ctl(h0) || ctl(h1), DispositionError::ControlChar);
                let (hi, lo) = (HEX_LUT[h0 as usize], HEX_LUT[h1 as usize]);
                ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding);
                bail_if!(ctl((hi << 4) | lo), DispositionError::ControlChar);
                *i += 3;
            } else { bail_if!(ctl(b), DispositionError::ControlChar); ensure!(is_attr_char(b), DispositionError::InvalidExtValue); *i += 1; }
        }
        Ok((&raw[v0..*i], ExtValue { charset, language: (!lang.is_empty()).then_some(lang), value: &raw[val_start..*i] })) }
    #[doc = "Parses and validates an RFC 8187 extended parameter value (`charset'lang'value`)."] #[doc(hidden)] #[inline] pub fn _parse_ext_value(raw: &[u8]) -> Result<ExtValue<'_>, DispositionError> { parse_ext_value(raw) }
    impl<'a> ExtValue<'a> {
        #[doc = "Percent-decodes this RFC 8187 value into `out`, validating UTF-8 when `charset` is `UTF-8`."]
        pub fn decode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            let is_utf8 = self.charset.eq_ignore_ascii_case(b"utf-8");
            if out.is_unbounded() { out.reserve(self.value.len()); }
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
                    let (mut pct, mut pn) = ([0u8; 32], 0usize);
                    while i < val.len() {
                        let b = if val[i] == b'%' {
                            ensure!(i + 2 < val.len(), DispositionError::InvalidPercentEncoding);
                            let (hi, lo) = (HEX_LUT[val[i + 1] as usize], HEX_LUT[val[i + 2] as usize]);
                            ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding);
                            i += 3; (hi << 4) | lo
                        } else {
                            if (!is_utf8 || utf8.is_complete()) && (0x20..=0x7e).contains(&val[i]) { break; }
                            let c = val[i]; i += 1; c
                        };
                        bail_if!(is_ctl_byte(b), DispositionError::ControlChar);
                        if is_utf8 { ensure!(utf8.push(b), DispositionError::InvalidUtf8); }
                        pct[pn] = b; pn += 1;
                        if pn == 32 { o.try_extend_from_slice(&pct)?; pn = 0; }
                    }
                    if pn > 0 { o.try_extend_from_slice(&pct[..pn])?; }
                }
                ensure!(!is_utf8 || utf8.is_complete(), DispositionError::InvalidUtf8); Ok(()) }) } }
    #[doc = "Parsed RFC 6266 `Content-Disposition` header value."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ContentDisposition<'a> { #[doc = "Disposition type (`inline`, `attachment`, `form-data`, or custom token)."] pub kind: DispositionType<'a>, #[doc = "Optional `name` parameter value (raw slice; may contain `\\` escapes when `name_quoted` is `true`)."] pub name: Option<&'a [u8]>, #[doc = "Whether `name` was encoded as an HTTP quoted-string."] pub name_quoted: bool, #[doc = "Optional `filename` parameter value (raw slice; may contain `\\` escapes when `filename_quoted` is `true`)."] pub filename: Option<&'a [u8]>, #[doc = "Whether `filename` was encoded as an HTTP quoted-string."] pub filename_quoted: bool, #[doc = "Optional RFC 8187 `filename*` extended parameter."] pub filename_ext: Option<ExtValue<'a>> }
    type ParsedDispositionInner<'a> = (&'a [u8], Option<&'a [u8]>, bool, Option<&'a [u8]>, bool, Option<(&'a [u8], ExtValue<'a>)>);
    #[doc = "Raw parsed `Content-Disposition` fields: `(kind, name, filename, filename_quoted, filename_ext)`."] #[doc(hidden)]
    pub type RawDisposition<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, bool, Option<&'a [u8]>);
    #[inline(always)] fn parse_disposition_inner<const REJECT_TAB: bool>(raw: &[u8]) -> Result<ParsedDispositionInner<'_>, DispositionError> {
        let mut i = skip_ows(raw, 0); ensure!(i < raw.len(), DispositionError::Empty); let t0 = i; i = scan_tchar_end(raw, i); ensure!(i > t0, DispositionError::InvalidType);
        let raw_kind = &raw[t0..i];
        let (mut name, mut name_quoted, mut filename, mut filename_quoted, mut filename_ext) = (None, false, None, false, None); loop {
            i = skip_ows(raw, i); if i >= raw.len() { break; } ensure!(raw[i] == b';', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1);
            let p0 = i; i = scan_tchar_end(raw, i); let pname = &raw[p0..i]; ensure!(!pname.is_empty(), DispositionError::InvalidParameter);
            i = skip_ows(raw, i); ensure!(i < raw.len() && raw[i] == b'=', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1); ensure!(i < raw.len(), DispositionError::InvalidParameter);
            let is_ext = pname.eq_ignore_ascii_case(b"filename*");
            if is_ext && raw[i] != b'"' {
                bail_if!(raw[i] == b';', DispositionError::InvalidParameter);
                ensure!(filename_ext.is_none(), DispositionError::DuplicateParameter);
                filename_ext = Some(parse_ext_value_inline::<REJECT_TAB>(raw, &mut i)?);
                continue;
            }
            let (is_fn, is_name) = if is_ext { (false, false) } else { (pname.eq_ignore_ascii_case(b"filename"), pname.eq_ignore_ascii_case(b"name")) };
            let (val, quoted) = if raw[i] == b'"' {
                let ctl = if REJECT_TAB && (is_fn || is_name) { is_encode_ctl } else { is_ctl_byte };
                let (v, nx, _) = scan_quoted_checked(raw, i + 1, ctl, DispositionError::ControlChar, DispositionError::InvalidQuotedString)?;
                i = nx; (v, true)
            } else { let v0 = i; i = scan_tchar_end(raw, i); if i < raw.len() && raw[i] != b';' && !matches!(raw[i], b' ' | b'\t') { bail_if!(is_ctl_byte(raw[i]), DispositionError::ControlChar); return Err(DispositionError::InvalidParameter); } let v = &raw[v0..i]; ensure!(!v.is_empty(), DispositionError::InvalidParameter); (v, false) };
            if is_ext { return Err(DispositionError::InvalidExtValue); }
            else if is_fn { ensure!(filename.is_none(), DispositionError::DuplicateParameter); (filename, filename_quoted) = (Some(val), quoted); }
            else if is_name { ensure!(name.is_none(), DispositionError::DuplicateParameter); (name, name_quoted) = (Some(val), quoted); }
        } Ok((raw_kind, name, name_quoted, filename, filename_quoted, filename_ext)) }
    #[doc = "Parses a `Content-Disposition` header preserving exact case of disposition type and raw `filename*` slice."] #[doc(hidden)] #[inline]
    pub fn _parse_disposition_raw(raw: &[u8]) -> Result<RawDisposition<'_>, DispositionError> {
        let (kind, name, _, filename, quoted, ext) = parse_disposition_inner::<false>(raw)?; Ok((kind, name, filename, quoted, ext.map(|(r, _)| r))) }
    #[doc = "Parses a `Content-Disposition` header in strict mode (rejecting raw, escaped, and percent-encoded HTAB in `name`, `filename`, and `filename*`)."] #[doc(hidden)] #[inline]
    pub fn _parse_disposition_raw_strict(raw: &[u8]) -> Result<RawDisposition<'_>, DispositionError> {
        let (kind, name, _, filename, quoted, ext) = parse_disposition_inner::<true>(raw)?; Ok((kind, name, filename, quoted, ext.map(|(r, _)| r))) }
    #[inline] fn unescape_param<S: ByteSink + ?Sized>(val: Option<&[u8]>, quoted: bool, out: &mut S) -> Result<Option<usize>, DispositionError> {
        let Some(raw) = val else { return Ok(None); }; if !quoted { out.try_extend_from_slice(raw)?; return Ok(Some(raw.len())); }
        unescape_quoted_to_sink(raw, is_ctl_byte, DispositionError::ControlChar, DispositionError::InvalidQuotedString, out).map(Some) }
    #[inline] fn write_quoted_param<S: ByteSink + ?Sized>(prefix: &[u8], val: &[u8], quoted: bool, o: &mut S) -> Result<(), DispositionError> {
        o.try_extend_from_slice(prefix)?;
        if quoted { write_raw_quoted(val, is_encode_ctl, DispositionError::ControlChar, DispositionError::InvalidQuotedString, o) }
        else { write_quoted_escaped(val, is_encode_ctl, DispositionError::ControlChar, o) } }
    impl<'a> ContentDisposition<'a> {
        #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."]
        pub fn parse(raw: &'a [u8]) -> Result<Self, DispositionError> {
            let (raw_kind, name, name_quoted, filename, filename_quoted, ext) = parse_disposition_inner::<false>(raw)?;
            let kind = match raw_kind { t if t.eq_ignore_ascii_case(b"inline") => DispositionType::Inline, t if t.eq_ignore_ascii_case(b"attachment") => DispositionType::Attachment, t if t.eq_ignore_ascii_case(b"form-data") => DispositionType::FormData, t => DispositionType::Other(t) };
            Ok(Self { kind, name, name_quoted, filename, filename_quoted, filename_ext: ext.map(|(_, e)| e) }) }
        #[doc = "Writes the unescaped `name` parameter into `out`, returning `Ok(None)` if absent."]
        pub fn unescape_name<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> { unescape_param(self.name, self.name_quoted, out) }
        #[doc = "Writes the unescaped `filename` parameter into `out`, returning `Ok(None)` if absent."]
        pub fn unescape_filename<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> { unescape_param(self.filename, self.filename_quoted, out) }
        #[doc = "Validates all fields and encodes this `Content-Disposition` value into `out` atomically, returning bytes written."]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            if out.is_unbounded() {
                let cap = self.kind.as_bytes().len() + self.name.map_or(0, |n| 9 + n.len()) + self.filename.map_or(0, |f| 13 + f.len()) + self.filename_ext.map_or(0, |e| 14 + e.charset.len() + e.language.map_or(0, <[u8]>::len) + e.value.len());
                out.reserve(cap);
            }
            write_atomic(out, |o| {
                if let DispositionType::Other(t) = self.kind {
                    let mut ok = !t.is_empty();
                    for &b in t { bail_if!(is_encode_ctl(b), DispositionError::ControlChar); ok &= TE_TOKEN_CHARS[b as usize]; }
                    ensure!(ok, DispositionError::InvalidType);
                }
                o.try_extend_from_slice(self.kind.as_bytes())?;
                if let Some(n) = self.name { write_quoted_param(b"; name=", n, self.name_quoted, o)?; }
                if let Some(f) = self.filename { write_quoted_param(b"; filename=", f, self.filename_quoted, o)?; }
                if let Some(ext) = self.filename_ext {
                    validate_ext_parts(ext.charset, ext.language.unwrap_or(b""), ext.value)?;
                    o.try_extend_from_slice(b"; filename*=")?; o.try_extend_from_slice(ext.charset)?; o.try_push(b'\'')?; if let Some(l) = ext.language { o.try_extend_from_slice(l)?; } o.try_push(b'\'')?; o.try_extend_from_slice(ext.value)?;
                } Ok(()) }) } }
    #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."] #[inline] pub fn parse_content_disposition(raw: &[u8]) -> Result<ContentDisposition<'_>, DispositionError> { ContentDisposition::parse(raw) }
}
