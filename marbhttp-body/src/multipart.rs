//! Zero-copy, stack-allocated, `no_std` streaming multipart decoder and encoder (RFC 2046 / RFC 7578).

use marbhttp_header_secure::{bail_if, binary_http::write_atomic, compact_items, doc_struct_enum, trim_ows, value_control_free, ByteSink, SinkOverflow};

use crate::{scan_trailer_line, validate_token_name};

/// Maximum RFC 2046 boundary length in bytes (`70`).
pub const MAX_BOUNDARY_LEN: usize = 70;
const MAX_DELIM_LEN: usize = MAX_BOUNDARY_LEN + 4;
const MAX_TRANSPORT_PAD: usize = 64;

const BCHAR_LUT: [bool; 256] = {
    let (mut t, mut i) = ([false; 256], 0usize);
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_alphanumeric() || matches!(b, b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?' | b' ');
        i += 1;
    }
    t
};

define_body_error!(
    /// Errors returned by streaming multipart decoders, encoders, and `Content-Disposition` parsing.
    MultipartError {
        InvalidBoundary => "invalid RFC 2046 multipart boundary", TooManyParts => "multipart stream exceeds maximum part count",
        TooManyHeaders => "multipart part exceeds maximum header count", HeaderLineTooLong => "multipart part header line exceeds maximum length",
        HeaderBytesTooLarge => "multipart headers exceed maximum byte budget", MalformedHeader => "malformed multipart part header",
        PartBodyTooLarge => "multipart part body exceeds maximum size", TotalBodyTooLarge => "multipart total body exceeds maximum size",
        PreambleTooLarge => "multipart preamble exceeds maximum size", EpilogueTooLarge => "multipart epilogue exceeds maximum size",
        MalformedDelimiter => "malformed multipart boundary delimiter", PrematureEof => "multipart stream ended before closing boundary",
        InvalidContentDisposition => "malformed Content-Disposition header", InvalidField => "invalid control or forbidden character in multipart field",
        InvalidRange => "invalid byte range for multipart/byteranges", AlreadyFinished => "multipart encoder already finished",
        SinkOverflow => "destination byte sink overflow", ForbiddenHeader => "multipart header rejected by security policy",
    }
);

define_config_builders!(
    /// Secure-by-default limits for streaming multipart decoding.
    MultipartConfig {
        max_parts: usize = 1024 => with_max_parts : "Maximum number of parts in a multipart stream (default: 1024).",
        max_part_headers: usize = 64 => with_max_part_headers : "Maximum number of header lines per part (default: 64).",
        max_part_header_line: usize = 8192 => with_max_part_header_line : "Maximum byte length of a single part header line excluding line terminator (default: 8192).",
        max_header_bytes_per_part: usize = 16 * 1024 => with_max_header_bytes_per_part : "Maximum cumulative header bytes per part (default: 16 KiB).",
        max_total_header_bytes: usize = 64 * 1024 => with_max_total_header_bytes : "Maximum cumulative header bytes across all parts (default: 64 KiB).",
        max_part_body: u64 = 16 * 1024 * 1024 => with_max_part_body : "Maximum payload bytes for a single part (default: 16 MiB).",
        max_total_body: u64 = 64 * 1024 * 1024 => with_max_total_body : "Maximum cumulative payload bytes across all parts (default: 64 MiB).",
        max_preamble_bytes: usize = 4096 => with_max_preamble_bytes : "Maximum ignored preamble bytes before the first boundary (default: 4096).",
        max_epilogue_bytes: usize = 4096 => with_max_epilogue_bytes : "Maximum ignored epilogue bytes after the closing boundary (default: 4096).",
        max_boundary_len: usize = MAX_BOUNDARY_LEN => with_max_boundary_len : "Maximum accepted boundary byte length, clamped to RFC 2046 limit 70 (default: 70).",
        strict_crlf: bool = true => with_strict_crlf : "Require strict `\\r\\n` line terminators (default: `true`).",
    }
);

doc_struct_enum!(
    /// One explicit-advance pull step from [`MultipartDecoder::step`].
    #[must_use] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MultipartStep<'a> {
        PartStart => "A new part delimiter was consumed; part headers follow." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        Header => "One validated part header line (`name` and OWS-trimmed `value`)." { name: &'a [u8] => "Header field name bytes.", value: &'a [u8] => "OWS-trimmed header field value bytes.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        HeadersEnd => "End of the current part's header section; part body follows." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        Body => "Zero-copy slice of the current part's payload bytes." { data: &'a [u8] => "Zero-copy payload slice borrowed from the caller buffer.", consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        PartEnd => "End of the current part (next boundary or closing delimiter reached)." { consumed: usize => "Number of input bytes to advance before the next `step()` call.", }
        Done => "Closing `--boundary--` delimiter was reached (or trailing epilogue bytes were consumed)." { consumed: usize => "Number of input bytes to advance.", }
        Incomplete => "Need more input bytes; advance caller buffer by `consumed` first." { consumed: usize => "Number of input bytes already consumed before stalling.", }
    }
);

compact_items! {
    impl From<SinkOverflow> for MultipartError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }

    /// Validates an RFC 2046 §5.1.1 multipart boundary against `max_len` (clamped to `70`).
    #[inline] pub fn validate_boundary(boundary: &[u8], max_len: usize) -> Result<(), MultipartError> {
        let limit = max_len.min(MAX_BOUNDARY_LEN);
        bail_if!(boundary.is_empty() || boundary.len() > limit || boundary[boundary.len() - 1] == b' ', MultipartError::InvalidBoundary);
        for &b in boundary { bail_if!(!BCHAR_LUT[b as usize], MultipartError::InvalidBoundary); }
        Ok(())
    }

    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum DecState { Preamble, Headers, Body, AfterNextDelim, CloseEol, Done, Errored }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum DelimSuffix { NextPart(usize), Close(usize), NotDelimiter, NeedMore }

    /// Stack-allocated, zero-copy streaming multipart decoder with O(n) BMH boundary search.
    #[derive(Clone, Debug)]
    pub struct MultipartDecoder {
        config: MultipartConfig,
        needle: [u8; MAX_DELIM_LEN],
        needle_len: u8,
        bmh_shift: [u8; 256],
        state: DecState,
        latched_err: u8,
        part_count: usize,
        part_header_count: usize,
        part_header_bytes: usize,
        total_header_bytes: usize,
        part_body_bytes: u64,
        total_body_bytes: u64,
        preamble_bytes: usize,
        epilogue_bytes: usize,
    }

    impl MultipartDecoder {
        /// Creates a new streaming multipart decoder for `boundary` and `config`.
        pub fn new(boundary: &[u8], config: MultipartConfig) -> Result<Self, MultipartError> {
            validate_boundary(boundary, config.max_boundary_len)?;
            let mut needle = [0u8; MAX_DELIM_LEN];
            (needle[0], needle[1], needle[2], needle[3]) = (b'\r', b'\n', b'-', b'-');
            needle[4..4 + boundary.len()].copy_from_slice(boundary);
            let needle_len = (boundary.len() + 4) as u8;
            let pat = &needle[usize::from(!config.strict_crlf)..needle_len as usize];
            let mut bmh_shift = [pat.len() as u8; 256];
            for (i, &b) in pat[..pat.len() - 1].iter().enumerate() { bmh_shift[b as usize] = (pat.len() - 1 - i) as u8; }
            Ok(Self { config, needle, needle_len, bmh_shift, state: DecState::Preamble, latched_err: 0, part_count: 0, part_header_count: 0, part_header_bytes: 0, total_header_bytes: 0, part_body_bytes: 0, total_body_bytes: 0, preamble_bytes: 0, epilogue_bytes: 0 })
        }
        /// Resets the decoder for a new multipart stream while preserving boundary and configuration.
        #[inline] pub fn reset(&mut self) {
            (self.state, self.latched_err, self.part_count, self.part_header_count, self.part_header_bytes, self.total_header_bytes) = (DecState::Preamble, 0, 0, 0, 0, 0);
            (self.part_body_bytes, self.total_body_bytes, self.preamble_bytes, self.epilogue_bytes) = (0, 0, 0, 0);
        }
        /// Returns the validated boundary bytes.
        #[inline(always)] pub fn boundary(&self) -> &[u8] { &self.needle[4..self.needle_len as usize] }
        /// Returns a copy of the decoder configuration.
        #[inline(always)] pub const fn config(&self) -> MultipartConfig { self.config }
        /// Returns `true` once the closing `--boundary--` delimiter has been reached cleanly.
        #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, DecState::Done) }
        /// Returns the number of parts started so far.
        #[inline(always)] pub const fn part_count(&self) -> usize { self.part_count }
        /// Returns cumulative part payload bytes emitted so far.
        #[inline(always)] pub const fn total_body_bytes(&self) -> u64 { self.total_body_bytes }
        /// Verifies that the multipart stream reached its closing `--boundary--` before EOF.
        #[inline] pub fn finish_eof(&mut self) -> Result<(), MultipartError> {
            match self.state { DecState::Done => Ok(()), DecState::CloseEol => { self.state = DecState::Done; Ok(()) } DecState::Errored => Err(self.latched()), _ => Err(self.latch(MultipartError::PrematureEof)) }
        }
        /// Advances decoding on `buf`, returning the next [`MultipartStep`] and bytes consumed.
        pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            match self.step_inner(buf) { Ok(s) => Ok(s), Err(e) => Err(self.latch(e)) }
        }
        #[inline(always)] fn latched(&self) -> MultipartError { MultipartError::_from_u8(self.latched_err).unwrap_or(MultipartError::MalformedDelimiter) }
        #[cold] #[inline(never)] fn latch(&mut self, e: MultipartError) -> MultipartError { if self.state != DecState::Errored { (self.state, self.latched_err) = (DecState::Errored, e._to_u8()); } self.latched() }
        #[inline] fn find_boundary(&self, buf: &[u8]) -> Option<(usize, usize)> {
            let pat = &self.needle[usize::from(!self.config.strict_crlf)..self.needle_len as usize];
            let m = pat.len();
            if buf.len() < m { return None; }
            let (first, last, mut i, end) = (pat[0], pat[m - 1], 0usize, buf.len() - m);
            while i <= end {
                let b_last = buf[i + m - 1];
                if b_last == last && buf[i] == first && &buf[i..i + m] == pat {
                    return Some(if !self.config.strict_crlf && i > 0 && buf[i - 1] == b'\r' { (i - 1, m + 1) } else { (i, m) });
                }
                i += self.bmh_shift[b_last as usize] as usize;
            }
            None
        }
        fn parse_delim_suffix(&self, after: &[u8]) -> Result<DelimSuffix, MultipartError> {
            if after.is_empty() { return Ok(DelimSuffix::NeedMore); }
            if after[0] == b'-' { return Ok(if after.len() < 2 { DelimSuffix::NeedMore } else if after[1] == b'-' { DelimSuffix::Close(2) } else { DelimSuffix::NotDelimiter }); }
            let mut i = 0usize;
            while i < after.len() && (after[i] == b' ' || after[i] == b'\t') { i += 1; bail_if!(i > MAX_TRANSPORT_PAD, MultipartError::MalformedDelimiter); }
            if i == after.len() { return Ok(DelimSuffix::NeedMore); }
            match after[i] {
                b'\r' => if i + 1 >= after.len() { Ok(DelimSuffix::NeedMore) } else if after[i + 1] == b'\n' { Ok(DelimSuffix::NextPart(i + 2)) } else { Err(MultipartError::MalformedDelimiter) },
                b'\n' => { bail_if!(self.config.strict_crlf, MultipartError::MalformedDelimiter); Ok(DelimSuffix::NextPart(i + 1)) }
                _ => if i > 0 { Err(MultipartError::MalformedDelimiter) } else { Ok(DelimSuffix::NotDelimiter) },
            }
        }
        #[inline] fn begin_part(&mut self) -> Result<(), MultipartError> {
            self.part_count = self.part_count.checked_add(1).ok_or(MultipartError::TooManyParts)?;
            bail_if!(self.part_count > self.config.max_parts, MultipartError::TooManyParts);
            (self.part_header_count, self.part_header_bytes, self.part_body_bytes, self.state) = (0, 0, 0, DecState::Headers);
            Ok(())
        }
        #[inline] fn add_preamble(&mut self, n: usize) -> Result<(), MultipartError> { self.preamble_bytes = self.preamble_bytes.saturating_add(n); bail_if!(self.preamble_bytes > self.config.max_preamble_bytes, MultipartError::PreambleTooLarge); Ok(()) }
        #[inline] fn add_epilogue(&mut self, n: usize) -> Result<(), MultipartError> { self.epilogue_bytes = self.epilogue_bytes.saturating_add(n); bail_if!(self.epilogue_bytes > self.config.max_epilogue_bytes, MultipartError::EpilogueTooLarge); Ok(()) }
        #[inline] fn step_close_eol<'a>(&mut self, buf: &'a [u8], pre: usize) -> Result<MultipartStep<'a>, MultipartError> {
            let (rest, mut i) = (&buf[pre..], 0usize);
            while i < rest.len() && (rest[i] == b' ' || rest[i] == b'\t') { i += 1; bail_if!(i > MAX_TRANSPORT_PAD, MultipartError::MalformedDelimiter); }
            if i == rest.len() { return Ok(MultipartStep::Incomplete { consumed: pre }); }
            let eol = match rest[i] {
                b'\r' => { if i + 1 >= rest.len() { return Ok(MultipartStep::Incomplete { consumed: pre }); } bail_if!(rest[i + 1] != b'\n', MultipartError::MalformedDelimiter); i + 2 }
                b'\n' => { bail_if!(self.config.strict_crlf, MultipartError::MalformedDelimiter); i + 1 }
                _ => return Err(MultipartError::MalformedDelimiter),
            };
            self.state = DecState::Done;
            Ok(MultipartStep::Done { consumed: pre + eol })
        }
        fn consume_preamble_delim<'a>(&mut self, buf: &'a [u8], dlen: usize) -> Result<MultipartStep<'a>, MultipartError> {
            match self.parse_delim_suffix(&buf[dlen..])? {
                DelimSuffix::NextPart(suf) => { self.begin_part()?; Ok(MultipartStep::PartStart { consumed: dlen + suf }) }
                DelimSuffix::Close(suf) => { self.state = DecState::CloseEol; self.step_close_eol(buf, dlen + suf) }
                DelimSuffix::NeedMore => Ok(MultipartStep::Incomplete { consumed: 0 }),
                DelimSuffix::NotDelimiter => { self.add_preamble(dlen)?; Ok(MultipartStep::Incomplete { consumed: dlen }) }
            }
        }
        fn step_preamble<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            if buf.is_empty() { return Ok(MultipartStep::Incomplete { consumed: 0 }); }
            let bare_len = self.needle_len as usize - 2;
            if self.preamble_bytes == 0 {
                let bare = &self.needle[2..self.needle_len as usize];
                if buf.len() < bare_len { if bare.starts_with(buf) { return Ok(MultipartStep::Incomplete { consumed: 0 }); } }
                else if buf.starts_with(bare) { return self.consume_preamble_delim(buf, bare_len); }
            }
            if let Some((pos, dlen)) = self.find_boundary(buf) {
                return if pos > 0 { self.add_preamble(pos)?; Ok(MultipartStep::Incomplete { consumed: pos }) } else { self.consume_preamble_delim(buf, dlen) };
            }
            let (keep, safe) = (self.needle_len as usize - 1, buf.len().saturating_sub(self.needle_len as usize - 1));
            if safe > 0 { self.add_preamble(safe)?; return Ok(MultipartStep::Incomplete { consumed: safe }); }
            bail_if!(self.preamble_bytes.saturating_add(buf.len()) > self.config.max_preamble_bytes.saturating_add(keep), MultipartError::PreambleTooLarge);
            Ok(MultipartStep::Incomplete { consumed: 0 })
        }
        fn step_headers<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            if buf.is_empty() { return Ok(MultipartStep::Incomplete { consumed: 0 }); }
            if buf[0] == b'\r' { if buf.len() < 2 { return Ok(MultipartStep::Incomplete { consumed: 0 }); } bail_if!(buf[1] != b'\n', MultipartError::MalformedHeader); self.state = DecState::Body; return Ok(MultipartStep::HeadersEnd { consumed: 2 }); }
            if buf[0] == b'\n' { bail_if!(self.config.strict_crlf, MultipartError::MalformedHeader); self.state = DecState::Body; return Ok(MultipartStep::HeadersEnd { consumed: 1 }); }
            let max_line = self.config.max_part_header_line;
            match scan_trailer_line(buf, 0, self.config.strict_crlf, max_line) {
                Ok(Some((col, eol, after))) => {
                    let name = &buf[..col];
                    bail_if!(validate_token_name(name).is_none(), MultipartError::MalformedHeader);
                    self.part_header_count += 1; bail_if!(self.part_header_count > self.config.max_part_headers, MultipartError::TooManyHeaders);
                    (self.part_header_bytes, self.total_header_bytes) = (self.part_header_bytes.saturating_add(after), self.total_header_bytes.saturating_add(after));
                    bail_if!(self.part_header_bytes > self.config.max_header_bytes_per_part || self.total_header_bytes > self.config.max_total_header_bytes, MultipartError::HeaderBytesTooLarge);
                    Ok(MultipartStep::Header { name, value: trim_ows(&buf[col + 1..eol]), consumed: after })
                }
                Ok(None) => {
                    let min_eol: usize = if self.config.strict_crlf { 2 } else { 1 };
                    let est = buf.len().saturating_add(min_eol.saturating_sub(usize::from(buf.last() == Some(&b'\r'))));
                    bail_if!(self.part_header_bytes.saturating_add(est) > self.config.max_header_bytes_per_part || self.total_header_bytes.saturating_add(est) > self.config.max_total_header_bytes, MultipartError::HeaderBytesTooLarge);
                    Ok(MultipartStep::Incomplete { consumed: 0 })
                }
                Err(_) => Err(if buf.len() > max_line && !buf[..=max_line].iter().any(|&b| b == b'\r' || b == b'\n') { MultipartError::HeaderLineTooLong } else { MultipartError::MalformedHeader }),
            }
        }
        #[inline] fn emit_body<'a>(&mut self, data: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            let n = data.len() as u64;
            (self.part_body_bytes, self.total_body_bytes) = (self.part_body_bytes.saturating_add(n), self.total_body_bytes.saturating_add(n));
            bail_if!(self.part_body_bytes > self.config.max_part_body, MultipartError::PartBodyTooLarge);
            bail_if!(self.total_body_bytes > self.config.max_total_body, MultipartError::TotalBodyTooLarge);
            Ok(MultipartStep::Body { data, consumed: data.len() })
        }
        fn step_body<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            if buf.is_empty() { return Ok(MultipartStep::Incomplete { consumed: 0 }); }
            if let Some((pos, dlen)) = self.find_boundary(buf) {
                if pos > 0 { return self.emit_body(&buf[..pos]); }
                return match self.parse_delim_suffix(&buf[dlen..])? {
                    DelimSuffix::NextPart(suf) => { self.state = DecState::AfterNextDelim; Ok(MultipartStep::PartEnd { consumed: dlen + suf }) }
                    DelimSuffix::Close(suf) => { self.state = DecState::CloseEol; Ok(MultipartStep::PartEnd { consumed: dlen + suf }) }
                    DelimSuffix::NeedMore => Ok(MultipartStep::Incomplete { consumed: 0 }),
                    DelimSuffix::NotDelimiter => self.emit_body(&buf[..dlen]),
                };
            }
            let safe = buf.len().saturating_sub(self.needle_len as usize - 1);
            if safe > 0 { self.emit_body(&buf[..safe]) } else { Ok(MultipartStep::Incomplete { consumed: 0 }) }
        }
        fn step_inner<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            match self.state {
                DecState::Preamble => self.step_preamble(buf),
                DecState::Headers => self.step_headers(buf),
                DecState::Body => self.step_body(buf),
                DecState::AfterNextDelim => { self.begin_part()?; Ok(MultipartStep::PartStart { consumed: 0 }) }
                DecState::CloseEol => self.step_close_eol(buf, 0),
                DecState::Done => { if !buf.is_empty() { self.add_epilogue(buf.len())?; } Ok(MultipartStep::Done { consumed: buf.len() }) }
                DecState::Errored => Err(self.latched()),
            }
        }
    }

    /// Zero-copy parsed `Content-Disposition` header value (RFC 6266 / RFC 7578).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ContentDisposition<'a> {
        /// Disposition type token (e.g., `b"form-data"`, `b"attachment"`).
        pub disposition_type: &'a [u8],
        /// Optional `name` parameter value (unquoted slice).
        pub name: Option<&'a [u8]>,
        /// Optional `filename` parameter value (unquoted slice).
        pub filename: Option<&'a [u8]>,
        /// Optional raw RFC 5987 `filename*` parameter value (without percent-decoding).
        pub filename_ext: Option<&'a [u8]>,
    }

    /// Parses a `Content-Disposition` header value with zero heap allocations and strict validation.
    pub fn parse_content_disposition(value: &[u8]) -> Result<ContentDisposition<'_>, MultipartError> {
        bail_if!(!value_control_free(value), MultipartError::InvalidContentDisposition);
        let mut rest = trim_ows(value);
        let semi = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
        let disposition_type = trim_ows(&rest[..semi]);
        bail_if!(validate_token_name(disposition_type).is_none(), MultipartError::InvalidContentDisposition);
        rest = if semi < rest.len() { let r = trim_ows(&rest[semi + 1..]); bail_if!(r.is_empty(), MultipartError::InvalidContentDisposition); r } else { b"" };
        let (mut name, mut filename, mut filename_ext) = (None, None, None);
        while !rest.is_empty() {
            let eq = rest.iter().position(|&b| b == b'=').ok_or(MultipartError::InvalidContentDisposition)?;
            let (param, after_eq) = (trim_ows(&rest[..eq]), trim_ows(&rest[eq + 1..]));
            bail_if!(validate_token_name(param).is_none() || after_eq.is_empty(), MultipartError::InvalidContentDisposition);
            let (val, next) = if after_eq[0] == b'"' {
                let (mut i, mut esc) = (1usize, false);
                while i < after_eq.len() { let b = after_eq[i]; if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { break; } i += 1; }
                bail_if!(i >= after_eq.len() || esc, MultipartError::InvalidContentDisposition);
                let tail = trim_ows(&after_eq[i + 1..]);
                let next = if tail.is_empty() { b"".as_slice() } else { bail_if!(tail[0] != b';', MultipartError::InvalidContentDisposition); let r = trim_ows(&tail[1..]); bail_if!(r.is_empty(), MultipartError::InvalidContentDisposition); r };
                (&after_eq[1..i], next)
            } else {
                let s = after_eq.iter().position(|&b| b == b';').unwrap_or(after_eq.len());
                let raw = trim_ows(&after_eq[..s]);
                bail_if!(raw.is_empty(), MultipartError::InvalidContentDisposition);
                if param.eq_ignore_ascii_case(b"filename*") {
                    let q1 = raw.iter().position(|&b| b == b'\'').ok_or(MultipartError::InvalidContentDisposition)?;
                    let _q2 = raw[q1 + 1..].iter().position(|&b| b == b'\'').ok_or(MultipartError::InvalidContentDisposition)?;
                    bail_if!(q1 == 0 || !raw.iter().all(|&b| b > 0x20 && b < 0x7F && b != b'"'), MultipartError::InvalidContentDisposition);
                } else {
                    bail_if!(validate_token_name(raw).is_none(), MultipartError::InvalidContentDisposition);
                }
                let next = if s < after_eq.len() { let r = trim_ows(&after_eq[s + 1..]); bail_if!(r.is_empty(), MultipartError::InvalidContentDisposition); r } else { b"".as_slice() };
                (raw, next)
            };
            if param.eq_ignore_ascii_case(b"name") { bail_if!(name.is_some(), MultipartError::InvalidContentDisposition); name = Some(val); }
            else if param.eq_ignore_ascii_case(b"filename") { bail_if!(filename.is_some(), MultipartError::InvalidContentDisposition); filename = Some(val); }
            else if param.eq_ignore_ascii_case(b"filename*") { bail_if!(filename_ext.is_some(), MultipartError::InvalidContentDisposition); filename_ext = Some(val); }
            rest = next;
        }
        Ok(ContentDisposition { disposition_type, name, filename, filename_ext })
    }

    #[inline(always)] fn is_safe_quoted_param(s: &[u8]) -> bool { s.iter().all(|&b| b >= 0x20 && b != 0x7F && b != b'"' && b != b'\\') }
    #[inline(always)] const fn u64_dec_len(mut n: u64) -> u64 { let mut l = 1u64; while n >= 10 { n /= 10; l += 1; } l }
    #[inline] fn write_u64_dec<S: ByteSink + ?Sized>(mut n: u64, out: &mut S) -> Result<(), MultipartError> {
        let (mut buf, mut pos) = ([0u8; 20], 20usize);
        loop { pos -= 1; buf[pos] = b'0' + (n % 10) as u8; n /= 10; if n == 0 { break; } }
        out.try_extend_from_slice(&buf[pos..])?; Ok(())
    }

    /// Stack-allocated, zero-copy streaming multipart encoder targeting any [`ByteSink`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MultipartEncoder { boundary: [u8; MAX_BOUNDARY_LEN], boundary_len: u8, parts_started: u64, wire_written: u64, finished: bool }

    impl MultipartEncoder {
        /// Creates a new multipart encoder after validating `boundary` per RFC 2046.
        pub fn new(boundary: &[u8]) -> Result<Self, MultipartError> {
            validate_boundary(boundary, MAX_BOUNDARY_LEN)?;
            let mut buf = [0u8; MAX_BOUNDARY_LEN]; buf[..boundary.len()].copy_from_slice(boundary);
            Ok(Self { boundary: buf, boundary_len: boundary.len() as u8, parts_started: 0, wire_written: 0, finished: false })
        }
        /// Resets the encoder for reuse on a new multipart stream with the same boundary.
        #[inline] pub fn reset(&mut self) { (self.parts_started, self.wire_written, self.finished) = (0, 0, false); }
        /// Returns the validated boundary bytes.
        #[inline(always)] pub fn boundary(&self) -> &[u8] { &self.boundary[..self.boundary_len as usize] }
        /// Returns total wire bytes written so far.
        #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
        /// Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\r\n`.
        #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished }
        #[inline] fn write_delim<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<(), MultipartError> {
            out.try_extend_from_slice(if self.parts_started > 0 { b"\r\n--" } else { b"--" })?;
            out.try_extend_from_slice(self.boundary())?; out.try_extend_from_slice(b"\r\n")?; Ok(())
        }
        #[inline] fn write_headers<'a, S: ByteSink + ?Sized>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<(), MultipartError> {
            for (n, v) in headers {
                bail_if!(validate_token_name(n).is_none() || !value_control_free(v), MultipartError::InvalidField);
                for s in [n, b": ".as_slice(), v, b"\r\n".as_slice()] { out.try_extend_from_slice(s)?; }
            }
            Ok(())
        }
        /// Starts a new generic multipart part with validated `headers`, returning wire bytes written.
        pub fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> {
            bail_if!(self.finished, MultipartError::AlreadyFinished);
            let n = write_atomic(out, |out| -> Result<(), MultipartError> { self.write_delim(out)?; Self::write_headers(headers, out)?; out.try_extend_from_slice(b"\r\n")?; Ok(()) })?;
            (self.parts_started, self.wire_written) = (self.parts_started + 1, self.wire_written + n as u64); Ok(n)
        }
        /// Starts a `multipart/form-data` part with `Content-Disposition`, optional `Content-Type`, and extra headers.
        pub fn start_form_part<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, MultipartError> {
            bail_if!(self.finished, MultipartError::AlreadyFinished);
            bail_if!(!is_safe_quoted_param(name) || filename.is_some_and(|f| !is_safe_quoted_param(f)) || content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct)), MultipartError::InvalidField);
            let n = write_atomic(out, |out| -> Result<(), MultipartError> {
                self.write_delim(out)?;
                for s in [b"Content-Disposition: form-data; name=\"".as_slice(), name, b"\"".as_slice()] { out.try_extend_from_slice(s)?; }
                if let Some(f) = filename { for s in [b"; filename=\"".as_slice(), f, b"\"".as_slice()] { out.try_extend_from_slice(s)?; } }
                out.try_extend_from_slice(b"\r\n")?;
                if let Some(ct) = content_type { for s in [b"Content-Type: ".as_slice(), ct, b"\r\n".as_slice()] { out.try_extend_from_slice(s)?; } }
                Self::write_headers(extra_headers, out)?; out.try_extend_from_slice(b"\r\n")?; Ok(())
            })?;
            (self.parts_started, self.wire_written) = (self.parts_started + 1, self.wire_written + n as u64); Ok(n)
        }
        /// Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range: bytes start-end/total`.
        pub fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, MultipartError> {
            bail_if!(self.finished, MultipartError::AlreadyFinished);
            bail_if!(start > end || end >= total, MultipartError::InvalidRange);
            bail_if!(content_type.is_empty() || !value_control_free(content_type), MultipartError::InvalidField);
            let n = write_atomic(out, |out| -> Result<(), MultipartError> {
                self.write_delim(out)?;
                for s in [b"Content-Type: ".as_slice(), content_type, b"\r\nContent-Range: bytes ".as_slice()] { out.try_extend_from_slice(s)?; }
                write_u64_dec(start, out)?; out.try_push(b'-')?; write_u64_dec(end, out)?; out.try_push(b'/')?; write_u64_dec(total, out)?;
                out.try_extend_from_slice(b"\r\n\r\n")?; Ok(())
            })?;
            (self.parts_started, self.wire_written) = (self.parts_started + 1, self.wire_written + n as u64); Ok(n)
        }
        /// Writes part payload bytes directly into `out`.
        #[inline] pub fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, MultipartError> {
            bail_if!(self.finished, MultipartError::AlreadyFinished); bail_if!(self.parts_started == 0, MultipartError::MalformedDelimiter);
            if !data.is_empty() { out.try_extend_from_slice(data)?; self.wire_written += data.len() as u64; }
            Ok(data.len())
        }
        /// Writes the closing `--boundary--\r\n` delimiter into `out`, marking the encoder finished.
        pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, MultipartError> {
            bail_if!(self.finished, MultipartError::AlreadyFinished);
            let n = write_atomic(out, |out| -> Result<(), MultipartError> {
                out.try_extend_from_slice(if self.parts_started > 0 { b"\r\n--" } else { b"--" })?;
                out.try_extend_from_slice(self.boundary())?; out.try_extend_from_slice(b"--\r\n")?; Ok(())
            })?;
            (self.finished, self.wire_written) = (true, self.wire_written + n as u64); Ok(n)
        }
        /// Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response.
        pub fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> {
            if validate_boundary(boundary, MAX_BOUNDARY_LEN).is_err() || content_type.is_empty() || !value_control_free(content_type) { return None; }
            let (blen, ct_hdr, total_digits, mut wire) = (boundary.len() as u64, 16u64.checked_add(content_type.len() as u64)?, u64_dec_len(total), 0u64);
            for (i, &(start, end)) in ranges.iter().enumerate() {
                if start > end || end >= total { return None; }
                let (delim, cr_hdr, body_len) = (blen.checked_add(if i == 0 { 4 } else { 6 })?, 25u64.checked_add(u64_dec_len(start))?.checked_add(u64_dec_len(end))?.checked_add(total_digits)?, (end - start).checked_add(1)?);
                wire = wire.checked_add(delim)?.checked_add(ct_hdr)?.checked_add(cr_hdr)?.checked_add(2)?.checked_add(body_len)?;
            }
            wire.checked_add(blen.checked_add(if ranges.is_empty() { 6 } else { 8 })?)
        }
    }

    /// Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response.
    #[inline(always)] pub fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> { MultipartEncoder::byteranges_wire_len(boundary, content_type, total, ranges) }
}
