//! Zero-allocation RFC 6266 / RFC 8187 `Content-Disposition` parser and encoder.

use crate::{bail_if, compact_items, doc_enum, ensure, impl_error_display, is_ctl_byte, is_tchar, scan_clean_quoted, sink::write_atomic, skip_ows, walk_quoted_pairs, ByteSink, SinkOverflow, HEX_LUT, TE_TOKEN_CHARS};

compact_items! {
    doc_enum! { /// Error returned when parsing or decoding a `Content-Disposition` header value.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum DispositionError {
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
    fn parse_ext_value(raw: &[u8]) -> Result<ExtValue<'_>, DispositionError> {
        let q1 = raw.iter().position(|&b| b == b'\'').ok_or(DispositionError::InvalidExtValue)?; let charset = &raw[..q1]; ensure!(!charset.is_empty() && is_tchar(charset), DispositionError::InvalidCharset);
        let rest = &raw[q1 + 1..]; let q2 = rest.iter().position(|&b| b == b'\'').ok_or(DispositionError::InvalidExtValue)?; let (lang, val, mut i) = (&rest[..q2], &rest[q2 + 1..], 0usize); ensure!(lang.iter().all(|&b| is_lang_char(b)), DispositionError::InvalidExtValue);
        while i < val.len() { if val[i] == b'%' { ensure!(i + 2 < val.len() && HEX_LUT[val[i + 1] as usize] != 0xFF && HEX_LUT[val[i + 2] as usize] != 0xFF, DispositionError::InvalidPercentEncoding); i += 3; } else { ensure!(is_attr_char(val[i]), DispositionError::InvalidExtValue); i += 1; } }
        Ok(ExtValue { charset, language: (!lang.is_empty()).then_some(lang), value: val }) }
    impl<'a> ExtValue<'a> {
        #[doc = "Percent-decodes this RFC 8187 value into `out`, validating UTF-8 when `charset` is `UTF-8`."]
        pub fn decode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, DispositionError> {
            let is_utf8 = self.charset.eq_ignore_ascii_case(b"utf-8");
            write_atomic(out, |o| {
                let (mut i, mut u8_buf, mut u8_len) = (0usize, [0u8; 4], 0usize);
                while i < self.value.len() {
                    let b = if self.value[i] == b'%' { ensure!(i + 2 < self.value.len(), DispositionError::InvalidPercentEncoding); let (hi, lo) = (HEX_LUT[self.value[i + 1] as usize], HEX_LUT[self.value[i + 2] as usize]); ensure!(hi != 0xFF && lo != 0xFF, DispositionError::InvalidPercentEncoding); i += 3; (hi << 4) | lo } else { let c = self.value[i]; i += 1; c };
                    bail_if!(is_ctl_byte(b), DispositionError::ControlChar);
                    if is_utf8 && !(u8_len == 0 && b < 0x80) {
                        u8_buf[u8_len] = b; u8_len += 1; let need = match u8_buf[0] { 0xC2..=0xDF => 2, 0xE0..=0xEF => 3, 0xF0..=0xF4 => 4, _ => return Err(DispositionError::InvalidUtf8) };
                        if u8_len == need { ensure!(core::str::from_utf8(&u8_buf[..need]).is_ok(), DispositionError::InvalidUtf8); u8_len = 0; }
                    }
                    o.try_push(b)?;
                }
                ensure!(u8_len == 0, DispositionError::InvalidUtf8); Ok(()) }) } }
    #[doc = "Parsed RFC 6266 `Content-Disposition` header value."] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ContentDisposition<'a> { #[doc = "Disposition type (`inline`, `attachment`, `form-data`, or custom token)."] pub kind: DispositionType<'a>, #[doc = "Optional `name` parameter value (raw slice; unquoted if originally quoted)."] pub name: Option<&'a [u8]>, #[doc = "Optional `filename` parameter value (raw slice; may contain `\\` escapes when `filename_quoted` is `true`)."] pub filename: Option<&'a [u8]>, #[doc = "Whether `filename` was encoded as an HTTP quoted-string."] pub filename_quoted: bool, #[doc = "Optional RFC 8187 `filename*` extended parameter."] pub filename_ext: Option<ExtValue<'a>> }
    fn scan_quoted_value(s: &[u8], start: usize) -> Result<(&[u8], usize), DispositionError> {
        let mut i = start; loop {
            i = scan_clean_quoted(s, i); let &b = s.get(i).ok_or(DispositionError::InvalidQuotedString)?;
            if b == b'"' { return Ok((&s[start..i], i + 1)); } else if b == b'\\' { let &esc = s.get(i + 1).ok_or(DispositionError::InvalidQuotedString)?; bail_if!(is_ctl_byte(esc), DispositionError::ControlChar); i += 2; } else { bail_if!(is_ctl_byte(b), DispositionError::ControlChar); i += 1; }
        } }
    fn write_quoted<S: ByteSink + ?Sized>(s: &[u8], out: &mut S) -> Result<(), SinkOverflow> { out.try_push(b'"')?; for &b in s { if b == b'"' || b == b'\\' { out.try_push(b'\\')?; } out.try_push(b)?; } out.try_push(b'"') }
    impl<'a> ContentDisposition<'a> {
        #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."]
        pub fn parse(raw: &'a [u8]) -> Result<Self, DispositionError> {
            let mut i = skip_ows(raw, 0); ensure!(i < raw.len(), DispositionError::Empty); let t0 = i; while i < raw.len() && TE_TOKEN_CHARS[raw[i] as usize] { i += 1; } ensure!(i > t0, DispositionError::InvalidType);
            let kind = match &raw[t0..i] { t if t.eq_ignore_ascii_case(b"inline") => DispositionType::Inline, t if t.eq_ignore_ascii_case(b"attachment") => DispositionType::Attachment, t if t.eq_ignore_ascii_case(b"form-data") => DispositionType::FormData, t => DispositionType::Other(t) };
            let (mut name, mut filename, mut filename_quoted, mut filename_ext) = (None, None, false, None); loop {
                i = skip_ows(raw, i); if i >= raw.len() { break; } ensure!(raw[i] == b';', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1);
                let p0 = i; while i < raw.len() && TE_TOKEN_CHARS[raw[i] as usize] { i += 1; } let pname = &raw[p0..i]; ensure!(!pname.is_empty(), DispositionError::InvalidParameter);
                i = skip_ows(raw, i); ensure!(i < raw.len() && raw[i] == b'=', DispositionError::InvalidParameter); i = skip_ows(raw, i + 1); ensure!(i < raw.len(), DispositionError::InvalidParameter);
                let (val, quoted) = if raw[i] == b'"' { let (v, nx) = scan_quoted_value(raw, i + 1)?; i = nx; (v, true) } else { let v0 = i; while i < raw.len() && raw[i] != b';' && !matches!(raw[i], b' ' | b'\t') { bail_if!(is_ctl_byte(raw[i]), DispositionError::ControlChar); i += 1; } let v = &raw[v0..i]; ensure!(!v.is_empty(), DispositionError::InvalidParameter); (v, false) };
                if pname.eq_ignore_ascii_case(b"filename*") { ensure!(!quoted && filename_ext.is_none(), if quoted { DispositionError::InvalidExtValue } else { DispositionError::DuplicateParameter }); filename_ext = Some(parse_ext_value(val)?); } else {
                    if !quoted { ensure!(is_tchar(val), DispositionError::InvalidParameter); }
                    if pname.eq_ignore_ascii_case(b"filename") { ensure!(filename.is_none(), DispositionError::DuplicateParameter); (filename, filename_quoted) = (Some(val), quoted); } else if pname.eq_ignore_ascii_case(b"name") { ensure!(name.is_none(), DispositionError::DuplicateParameter); name = Some(val); }
                }
            } Ok(Self { kind, name, filename, filename_quoted, filename_ext }) }
        #[doc = "Writes the unescaped `filename` parameter into `out`, returning `Ok(None)` if absent."]
        pub fn unescape_filename<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<Option<usize>, DispositionError> {
            let Some(raw) = self.filename else { return Ok(None); }; if !self.filename_quoted { out.try_extend_from_slice(raw)?; return Ok(Some(raw.len())); }
            let (start, mut written) = (out.len(), 0usize); if let Err(e) = walk_quoted_pairs(raw, is_ctl_byte, DispositionError::ControlChar, DispositionError::InvalidQuotedString, |ch| { out.try_push(ch)?; written += 1; Ok(()) }) { out.truncate(start); return Err(e); } Ok(Some(written)) }
        #[doc = "Encodes this `Content-Disposition` value into `out` atomically, returning bytes written."]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            write_atomic(out, |o| {
                o.try_extend_from_slice(self.kind.as_bytes())?;
                if let Some(n) = self.name { o.try_extend_from_slice(b"; name=")?; write_quoted(n, o)?; }
                if let Some(f) = self.filename { o.try_extend_from_slice(b"; filename=")?; write_quoted(f, o)?; }
                if let Some(ext) = self.filename_ext { o.try_extend_from_slice(b"; filename*=")?; o.try_extend_from_slice(ext.charset)?; o.try_push(b'\'')?; if let Some(l) = ext.language { o.try_extend_from_slice(l)?; } o.try_push(b'\'')?; o.try_extend_from_slice(ext.value)?; } Ok(()) }) } }
    #[doc = "Parses a `Content-Disposition` header value per RFC 6266 and RFC 8187."] #[inline] pub fn parse_content_disposition(raw: &[u8]) -> Result<ContentDisposition<'_>, DispositionError> { ContentDisposition::parse(raw) }
}
