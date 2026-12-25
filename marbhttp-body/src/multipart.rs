//! Zero-copy, stack-allocated, `no_std` streaming multipart decoder and encoder (RFC 2046 / RFC 7578).

use marbhttp_header_secure::{bail_if, binary_http::write_atomic, compact_items, doc_struct_enum, trim_ows, value_control_free, ByteSink, SinkOverflow, HEX_LUT};

use crate::{find_byte_simd, find_two_bytes_simd, validate_token_name};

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
    type ME = MultipartError; type MS<'a> = MultipartStep<'a>;
    impl From<SinkOverflow> for ME { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::SinkOverflow } }

    #[doc = "Validates an RFC 2046 §5.1.1 multipart boundary against `max_len` (clamped to `70`)."]
    #[inline] pub const fn validate_boundary(boundary: &[u8], max_len: usize) -> Result<(), ME> {
        let cap = if max_len < MAX_BOUNDARY_LEN { max_len } else { MAX_BOUNDARY_LEN };
        if boundary.is_empty() || boundary.len() > cap || boundary[boundary.len() - 1] == b' ' { return Err(ME::InvalidBoundary); }
        let mut i = 0; while i < boundary.len() { if !BCHAR_LUT[boundary[i] as usize] { return Err(ME::InvalidBoundary); } i += 1; } Ok(())
    }

    #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum DecState { Preamble, Headers, Body, AfterNextDelim, CloseEol, CloseCr, Done, Errored }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum DelimSuffix { NextPart(usize), Close(usize), NotDelimiter, NeedMore }

    #[doc = "Stack-allocated, zero-copy streaming multipart decoder with SIMD/SWAR boundary search."]
    #[derive(Clone, Debug)] pub struct MultipartDecoder {
        config: MultipartConfig, needle: [u8; MAX_DELIM_LEN], needle_len: u8, state: DecState, latched_err: u8, last_header_has_underscore: bool,
        part_count: usize, part_header_count: usize, part_header_bytes: usize, total_header_bytes: usize, hdr_scanned: usize, hdr_colon: usize,
        part_body_bytes: u64, total_body_bytes: u64, preamble_bytes: usize, epilogue_bytes: usize,
    }
    impl MultipartDecoder {
        #[doc = "Creates a new streaming multipart decoder for `boundary` and `config`."]
        pub fn new(boundary: &[u8], config: MultipartConfig) -> Result<Self, ME> {
            validate_boundary(boundary, config.max_boundary_len)?;
            let mut needle = [0u8; MAX_DELIM_LEN]; (needle[0], needle[1], needle[2], needle[3]) = (b'\r', b'\n', b'-', b'-'); needle[4..4 + boundary.len()].copy_from_slice(boundary);
            Ok(Self { config, needle, needle_len: (boundary.len() + 4) as u8, state: DecState::Preamble, latched_err: 0, last_header_has_underscore: false, part_count: 0, part_header_count: 0, part_header_bytes: 0, total_header_bytes: 0, hdr_scanned: 0, hdr_colon: usize::MAX, part_body_bytes: 0, total_body_bytes: 0, preamble_bytes: 0, epilogue_bytes: 0 })
        }
        #[doc = "Extracts and strictly validates the `boundary` parameter from a `Content-Type: multipart/...` header and constructs a decoder."]
        pub fn from_content_type(content_type: &[u8], config: MultipartConfig) -> Result<Self, ME> {
            let (raw, quoted) = parse_multipart_ct_boundary(content_type)?;
            if !quoted || !raw.contains(&b'\\') { return Self::new(raw, config); }
            let mut tmp = [0u8; MAX_BOUNDARY_LEN]; Self::new(unescape_quoted_string(raw, &mut tmp).map_err(|_| ME::InvalidBoundary)?, config)
        }
        #[doc = "Resets the decoder for a new multipart stream while preserving boundary and configuration."] #[inline] pub fn reset(&mut self) { (self.state, self.latched_err, self.last_header_has_underscore, self.part_count, self.part_header_count, self.part_header_bytes, self.total_header_bytes, self.hdr_scanned, self.hdr_colon, self.part_body_bytes, self.total_body_bytes, self.preamble_bytes, self.epilogue_bytes) = (DecState::Preamble, 0, false, 0, 0, 0, 0, 0, usize::MAX, 0, 0, 0, 0); }
        #[doc = "Returns the validated boundary bytes."] #[inline(always)] pub fn boundary(&self) -> &[u8] { &self.needle[4..self.needle_len as usize] }
        #[doc = "Returns a copy of the decoder configuration."] #[inline(always)] pub const fn config(&self) -> MultipartConfig { self.config }
        #[doc = "Returns `true` once the closing `--boundary--` delimiter has been reached cleanly."] #[inline(always)] pub const fn is_done(&self) -> bool { matches!(self.state, DecState::Done) }
        #[doc = "Returns the number of parts started so far."] #[inline(always)] pub const fn part_count(&self) -> usize { self.part_count }
        #[doc = "Returns cumulative part payload bytes emitted so far."] #[inline(always)] pub const fn total_body_bytes(&self) -> u64 { self.total_body_bytes }
        #[doc = "Returns `true` if the most recently emitted part header name contained an underscore (`_`)."] #[inline(always)] pub const fn last_header_has_underscore(&self) -> bool { self.last_header_has_underscore }
        #[doc = "Verifies that the multipart stream reached its closing `--boundary--` before EOF."] #[inline] pub fn finish_eof(&mut self) -> Result<(), ME> {
            match self.state { DecState::Done => Ok(()), DecState::CloseEol => { self.state = DecState::Done; Ok(()) } DecState::CloseCr if !self.config.strict_crlf => { self.state = DecState::Done; Ok(()) } DecState::CloseCr => Err(self.latch(ME::MalformedDelimiter)), DecState::Errored => Err(self.latched()), _ => Err(self.latch(ME::PrematureEof)) }
        }
        #[doc = "Advances decoding on `buf`, returning the next [`MultipartStep`] and bytes consumed."] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> { match self.step_inner(buf) { Ok(s) => Ok(s), Err(e) => Err(self.latch(e)) } }
        #[inline(always)] fn latched(&self) -> ME { ME::_from_u8(self.latched_err).unwrap_or(ME::MalformedDelimiter) }
        #[cold] #[inline(never)] fn latch(&mut self, e: ME) -> ME { if self.state != DecState::Errored { (self.state, self.latched_err) = (DecState::Errored, e._to_u8()); } self.latched() }
        #[inline] fn find_boundary(&self, buf: &[u8]) -> Option<(usize, usize)> {
            let (strict, pat) = (self.config.strict_crlf, &self.needle[usize::from(!self.config.strict_crlf)..self.needle_len as usize]); let m = pat.len();
            if buf.len() < m { return None; }
            let (last, lf_off, mut pos, span) = (pat[m - 1], usize::from(strict), 0usize, buf.len() - m + 1);
            while pos < span {
                let i = pos + find_two_bytes_simd(&buf[pos + lf_off..span + lf_off], b'\n', &buf[pos + m - 1..span + m - 1], last)?;
                if (!strict || buf[i] == b'\r') && u16::from_le_bytes([buf[i + lf_off + 1], buf[i + lf_off + 2]]) == u16::from_le_bytes(*b"--") && &buf[i..i + m] == pat { return Some(if !strict && i > 0 && buf[i - 1] == b'\r' { (i - 1, m + 1) } else { (i, m) }); }
                pos = i + 1;
            } None
        }
        #[inline] fn scan_pad_eol(&self, s: &[u8], allow_not_delim: bool) -> Result<DelimSuffix, ME> {
            let mut i = 0usize;
            while i < s.len() && (s[i] == b' ' || s[i] == b'\t') { i += 1; if i > MAX_TRANSPORT_PAD { return if allow_not_delim { Ok(DelimSuffix::NotDelimiter) } else { Err(ME::MalformedDelimiter) }; } }
            if i == s.len() { return Ok(DelimSuffix::NeedMore); }
            match s[i] {
                b'\r' => if i + 1 >= s.len() { Ok(DelimSuffix::NeedMore) } else if s[i + 1] == b'\n' { Ok(DelimSuffix::NextPart(i + 2)) } else if allow_not_delim { Ok(DelimSuffix::NotDelimiter) } else { Err(ME::MalformedDelimiter) },
                b'\n' => { bail_if!(self.config.strict_crlf, ME::MalformedDelimiter); Ok(DelimSuffix::NextPart(i + 1)) }
                _ if allow_not_delim => Ok(DelimSuffix::NotDelimiter), _ => Err(ME::MalformedDelimiter),
            }
        }
        fn parse_delim_suffix(&self, after: &[u8]) -> Result<DelimSuffix, ME> {
            if after.is_empty() { return Ok(DelimSuffix::NeedMore); }
            if after[0] == b'-' {
                if after.len() < 2 { return Ok(DelimSuffix::NeedMore); } else if after[1] != b'-' { return Ok(DelimSuffix::NotDelimiter); }
                if after.len() == 2 { return Ok(DelimSuffix::Close(2)); }
                return Ok(if self.scan_pad_eol(&after[2..], true)? == DelimSuffix::NotDelimiter { DelimSuffix::NotDelimiter } else { DelimSuffix::Close(2) });
            }
            self.scan_pad_eol(after, true)
        }
        #[inline] fn begin_part(&mut self) -> Result<(), ME> { let next = self.part_count.checked_add(1).ok_or(ME::TooManyParts)?; bail_if!(next > self.config.max_parts, ME::TooManyParts); (self.part_count, self.part_header_count, self.part_header_bytes, self.hdr_scanned, self.hdr_colon, self.last_header_has_underscore, self.part_body_bytes, self.state) = (next, 0, 0, 0, usize::MAX, false, 0, DecState::Headers); Ok(()) }
        #[inline] fn add_preamble(&mut self, n: usize) -> Result<(), ME> { let next = self.preamble_bytes.saturating_add(n); bail_if!(next > self.config.max_preamble_bytes, ME::PreambleTooLarge); self.preamble_bytes = next; Ok(()) }
        #[inline] fn step_close_eol<'a>(&mut self, buf: &'a [u8], pre: usize) -> Result<MS<'a>, ME> {
            let s = &buf[pre..];
            match self.scan_pad_eol(s, false)? { DelimSuffix::NextPart(eol) => { self.state = DecState::Done; Ok(MS::Done { consumed: pre + eol }) } _ if s.last() == Some(&b'\r') => { self.state = DecState::CloseCr; Ok(MS::Incomplete { consumed: buf.len() }) } _ => Ok(MS::Incomplete { consumed: pre }) }
        }
        fn consume_preamble_delim<'a>(&mut self, buf: &'a [u8], dlen: usize) -> Result<MS<'a>, ME> {
            match self.parse_delim_suffix(&buf[dlen..])? { DelimSuffix::NextPart(suf) => { self.begin_part()?; Ok(MS::PartStart { consumed: dlen + suf }) } DelimSuffix::Close(suf) => { self.state = DecState::CloseEol; self.step_close_eol(buf, dlen + suf) } DelimSuffix::NeedMore => Ok(MS::Incomplete { consumed: 0 }), DelimSuffix::NotDelimiter => { self.add_preamble(dlen)?; Ok(MS::Incomplete { consumed: dlen }) } }
        }
        fn step_preamble<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
            if buf.is_empty() { return Ok(MS::Incomplete { consumed: 0 }); }
            let bare_len = self.needle_len as usize - 2;
            if self.preamble_bytes == 0 {
                let bare = &self.needle[2..self.needle_len as usize];
                if buf.len() < bare_len { if bare.starts_with(buf) { return Ok(MS::Incomplete { consumed: 0 }); } } else if buf.starts_with(bare) { return self.consume_preamble_delim(buf, bare_len); }
            }
            if let Some((pos, dlen)) = self.find_boundary(buf) { return if pos > 0 { self.add_preamble(pos)?; Ok(MS::Incomplete { consumed: pos }) } else { self.consume_preamble_delim(buf, dlen) }; }
            let safe = buf.len().saturating_sub(self.needle_len as usize - 1); if safe > 0 { self.add_preamble(safe)?; Ok(MS::Incomplete { consumed: safe }) } else { Ok(MS::Incomplete { consumed: 0 }) }
        }
        #[inline] fn check_val_ctl(s: &[u8]) -> Result<(), ME> { if !value_control_free(s) { Err(if s.contains(&b'\r') { ME::MalformedHeader } else { ME::ForbiddenHeader }) } else { Ok(()) } }
        #[inline] fn check_header_budget(&self, buf: &[u8]) -> Result<(), ME> { let est = buf.len().saturating_add((if self.config.strict_crlf { 2usize } else { 1 }).saturating_sub(usize::from(buf.last() == Some(&b'\r')))); bail_if!(self.part_header_bytes.saturating_add(est) > self.config.max_header_bytes_per_part || self.total_header_bytes.saturating_add(est) > self.config.max_total_header_bytes, ME::HeaderBytesTooLarge); Ok(()) }
        fn step_headers<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
            if self.hdr_scanned > buf.len() { (self.hdr_scanned, self.hdr_colon) = (0, usize::MAX); }
            if buf.is_empty() { return Ok(MS::Incomplete { consumed: 0 }); }
            if self.hdr_scanned == 0 {
                if buf[0] == b'\r' { if buf.len() < 2 { return Ok(MS::Incomplete { consumed: 0 }); } bail_if!(buf[1] != b'\n', ME::MalformedHeader); self.state = DecState::Body; return Ok(MS::HeadersEnd { consumed: 2 }); }
                if buf[0] == b'\n' { bail_if!(self.config.strict_crlf, ME::MalformedHeader); self.state = DecState::Body; return Ok(MS::HeadersEnd { consumed: 1 }); }
            }
            let max_line = self.config.max_part_header_line;
            if self.hdr_colon == usize::MAX {
                let lim = buf.len().min(max_line.saturating_add(1));
                for (off, &b) in buf[self.hdr_scanned..lim].iter().enumerate() {
                    if b == b':' { let col = self.hdr_scanned + off; let has_us = validate_token_name(&buf[..col]).ok_or(ME::MalformedHeader)?; (self.hdr_colon, self.hdr_scanned, self.last_header_has_underscore) = (col, col + 1, has_us); break; }
                    bail_if!(b == b'\r' || b == b'\n', ME::MalformedHeader);
                }
                if self.hdr_colon == usize::MAX { self.hdr_scanned = lim; bail_if!(buf.len() > max_line, ME::HeaderLineTooLong); self.check_header_budget(buf)?; return Ok(MS::Incomplete { consumed: 0 }); }
            }
            let (col, lim_val) = (self.hdr_colon, buf.len().min(max_line.saturating_add(2)));
            if let Some(rel) = find_byte_simd(&buf[self.hdr_scanned..lim_val], b'\n') {
                let lf = self.hdr_scanned + rel;
                let (eol, after) = if lf > col + 1 && buf[lf - 1] == b'\r' { (lf - 1, lf + 1) } else { bail_if!(self.config.strict_crlf, ME::MalformedHeader); (lf, lf + 1) };
                bail_if!(eol > max_line, ME::HeaderLineTooLong); Self::check_val_ctl(&buf[self.hdr_scanned..eol])?;
                self.part_header_count += 1; bail_if!(self.part_header_count > self.config.max_part_headers, ME::TooManyHeaders);
                (self.part_header_bytes, self.total_header_bytes) = (self.part_header_bytes.saturating_add(after), self.total_header_bytes.saturating_add(after));
                bail_if!(self.part_header_bytes > self.config.max_header_bytes_per_part || self.total_header_bytes > self.config.max_total_header_bytes, ME::HeaderBytesTooLarge);
                (self.hdr_scanned, self.hdr_colon) = (0, usize::MAX); return Ok(MS::Header { name: &buf[..col], value: trim_ows(&buf[col + 1..eol]), consumed: after });
            }
            let end = if lim_val > self.hdr_scanned && lim_val == buf.len() && buf[lim_val - 1] == b'\r' { lim_val - 1 } else { lim_val };
            Self::check_val_ctl(&buf[self.hdr_scanned..end.min(max_line.saturating_add(1))])?; bail_if!(end > max_line, ME::HeaderLineTooLong); self.hdr_scanned = end; self.check_header_budget(buf)?; Ok(MS::Incomplete { consumed: 0 })
        }
        #[inline] fn emit_body<'a>(&mut self, data: &'a [u8]) -> Result<MS<'a>, ME> { let (np, nt) = (self.part_body_bytes.saturating_add(data.len() as u64), self.total_body_bytes.saturating_add(data.len() as u64)); bail_if!(np > self.config.max_part_body, ME::PartBodyTooLarge); bail_if!(nt > self.config.max_total_body, ME::TotalBodyTooLarge); (self.part_body_bytes, self.total_body_bytes) = (np, nt); Ok(MS::Body { data, consumed: data.len() }) }
        fn step_body<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
            if buf.is_empty() { return Ok(MS::Incomplete { consumed: 0 }); }
            if let Some((pos, dlen)) = self.find_boundary(buf) {
                if pos > 0 { return self.emit_body(&buf[..pos]); }
                return match self.parse_delim_suffix(&buf[dlen..])? { DelimSuffix::NextPart(suf) => { self.state = DecState::AfterNextDelim; Ok(MS::PartEnd { consumed: dlen + suf }) } DelimSuffix::Close(suf) => { self.state = DecState::CloseEol; Ok(MS::PartEnd { consumed: dlen + suf }) } DelimSuffix::NeedMore => Ok(MS::Incomplete { consumed: 0 }), DelimSuffix::NotDelimiter => self.emit_body(&buf[..dlen]) };
            }
            let safe = buf.len().saturating_sub(self.needle_len as usize - 1); if safe > 0 { self.emit_body(&buf[..safe]) } else { Ok(MS::Incomplete { consumed: 0 }) }
        }
        fn step_inner<'a>(&mut self, buf: &'a [u8]) -> Result<MS<'a>, ME> {
            match self.state {
                DecState::Preamble => self.step_preamble(buf), DecState::Headers => self.step_headers(buf), DecState::Body => self.step_body(buf),
                DecState::AfterNextDelim => { self.begin_part()?; Ok(MS::PartStart { consumed: 0 }) } DecState::CloseEol => self.step_close_eol(buf, 0),
                DecState::CloseCr => if buf.is_empty() { Ok(MS::Incomplete { consumed: 0 }) } else if buf[0] == b'\n' { self.state = DecState::Done; Ok(MS::Done { consumed: 1 }) } else { Err(ME::MalformedDelimiter) },
                DecState::Done => { let next = self.epilogue_bytes.saturating_add(buf.len()); bail_if!(next > self.config.max_epilogue_bytes, ME::EpilogueTooLarge); self.epilogue_bytes = next; Ok(MS::Done { consumed: buf.len() }) }
                DecState::Errored => Err(self.latched()),
            }
        }
    }

    #[doc = "Zero-copy parsed `Content-Disposition` header value (RFC 6266 / RFC 7578)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ContentDisposition<'a> {
        #[doc = "Disposition type token (e.g., `b\"form-data\"`, `b\"attachment\"`)."] pub disposition_type: &'a [u8],
        #[doc = "Optional `name` parameter value (unquoted slice)."] pub name: Option<&'a [u8]>,
        #[doc = "Optional `filename` parameter value (unquoted slice)."] pub filename: Option<&'a [u8]>,
        #[doc = "Optional raw RFC 5987 `filename*` parameter value (without percent-decoding)."] pub filename_ext: Option<&'a [u8]>,
    }

    #[inline(always)] const fn is_attr_char(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') }
    #[inline] fn split_ext_value(raw: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
        let q1 = raw.iter().position(|&b| b == b'\'')?;
        if q1 == 0 || !raw[..q1].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'+' | b'-' | b'^' | b'_' | b'`' | b'{' | b'}' | b'~')) { return None; }
        let after_q1 = &raw[q1 + 1..]; let q2 = after_q1.iter().position(|&b| b == b'\'')?; let (lang, val) = (&after_q1[..q2], &after_q1[q2 + 1..]);
        if !lang.is_empty() && (lang[0] == b'-' || lang[lang.len() - 1] == b'-' || !lang.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')) { return None; }
        Some((&raw[..q1], lang, val))
    }
    #[inline] fn validate_ext_value(raw: &[u8]) -> bool {
        let Some((_, _, val)) = split_ext_value(raw) else { return false }; let mut i = 0usize;
        while i < val.len() { if val[i] == b'%' { if i + 2 >= val.len() || HEX_LUT[val[i + 1] as usize] == 0xFF || HEX_LUT[val[i + 2] as usize] == 0xFF { return false; } i += 3; } else if is_attr_char(val[i]) { i += 1; } else { return false; } } true
    }
    type ParsedParam<'a> = (&'a [u8], &'a [u8], bool, &'a [u8]);
    #[inline] fn next_param<'a>(rest: &'a [u8], err: ME) -> Result<ParsedParam<'a>, ME> {
        let next_after = |s: &'a [u8]| -> Result<&'a [u8], ME> { let r = trim_ows(s); bail_if!(r.is_empty(), err); Ok(r) };
        let eq = rest.iter().position(|&b| b == b'=').ok_or(err)?; let (param, after_eq) = (trim_ows(&rest[..eq]), trim_ows(&rest[eq + 1..]));
        bail_if!(validate_token_name(param).is_none() || after_eq.is_empty(), err);
        if after_eq[0] == b'"' {
            let (mut i, mut esc) = (1usize, false);
            while i < after_eq.len() { let b = after_eq[i]; if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { break; } i += 1; }
            bail_if!(i >= after_eq.len() || esc, err);
            let tail = trim_ows(&after_eq[i + 1..]); let next = if tail.is_empty() { b"".as_slice() } else { bail_if!(tail[0] != b';', err); next_after(&tail[1..])? };
            Ok((param, &after_eq[1..i], true, next))
        } else {
            let s = after_eq.iter().position(|&b| b == b';').unwrap_or(after_eq.len()); let raw = trim_ows(&after_eq[..s]); bail_if!(raw.is_empty(), err);
            Ok((param, raw, false, if s < after_eq.len() { next_after(&after_eq[s + 1..])? } else { b"".as_slice() }))
        }
    }
    fn parse_multipart_ct_boundary(content_type: &[u8]) -> Result<(&[u8], bool), ME> {
        bail_if!(!value_control_free(content_type), ME::InvalidBoundary); let rest = trim_ows(content_type);
        let semi = rest.iter().position(|&b| b == b';').ok_or(ME::InvalidBoundary)?; let media = trim_ows(&rest[..semi]);
        let slash = media.iter().position(|&b| b == b'/').ok_or(ME::InvalidBoundary)?;
        bail_if!(!media[..slash].eq_ignore_ascii_case(b"multipart") || validate_token_name(&media[slash + 1..]).is_none(), ME::InvalidBoundary);
        let (mut params, mut found) = (trim_ows(&rest[semi + 1..]), None); bail_if!(params.is_empty(), ME::InvalidBoundary);
        while !params.is_empty() {
            let (name, val, quoted, next) = next_param(params, ME::InvalidBoundary)?;
            if !quoted { bail_if!(validate_token_name(val).is_none(), ME::InvalidBoundary); }
            if name.eq_ignore_ascii_case(b"boundary") { bail_if!(found.is_some(), ME::InvalidBoundary); found = Some((val, quoted)); } params = next;
        }
        found.ok_or(ME::InvalidBoundary)
    }
    #[doc = "Extracts and strictly validates the `boundary` parameter from a `Content-Type: multipart/...` header (zero-copy)."]
    pub fn extract_multipart_boundary(content_type: &[u8], max_len: usize) -> Result<&[u8], ME> { let (raw, quoted) = parse_multipart_ct_boundary(content_type)?; bail_if!(quoted && raw.contains(&b'\\'), ME::InvalidBoundary); validate_boundary(raw, max_len)?; Ok(raw) }
    #[doc = "Decodes an RFC 8187 `UTF-8'<lang>'<pct-encoded>` parameter value into `buf` with strict percent-escape and UTF-8 validation."]
    pub fn decode_rfc8187_utf8<'b>(ext_value: &[u8], buf: &'b mut [u8]) -> Result<&'b str, ME> {
        let Some((charset, _, val)) = split_ext_value(ext_value) else { return Err(ME::InvalidContentDisposition) }; bail_if!(!charset.eq_ignore_ascii_case(b"utf-8"), ME::InvalidContentDisposition);
        let (mut i, mut w) = (0usize, 0usize);
        while i < val.len() {
            let b = if val[i] == b'%' { bail_if!(i + 2 >= val.len(), ME::InvalidContentDisposition); let (hi, lo) = (HEX_LUT[val[i + 1] as usize], HEX_LUT[val[i + 2] as usize]); bail_if!(hi == 0xFF || lo == 0xFF, ME::InvalidContentDisposition); i += 3; (hi << 4) | lo } else { bail_if!(!is_attr_char(val[i]), ME::InvalidContentDisposition); let c = val[i]; i += 1; c };
            bail_if!(w >= buf.len(), ME::SinkOverflow); buf[w] = b; w += 1;
        }
        core::str::from_utf8(&buf[..w]).map_err(|_| ME::InvalidContentDisposition)
    }
    #[doc = "Unescapes an RFC 9110 `quoted-string` payload (processing `\\<char>` escapes) into `buf`."]
    pub fn unescape_quoted_string<'b>(raw: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8], ME> {
        let (mut i, mut w) = (0usize, 0usize);
        while i < raw.len() {
            let b = if raw[i] == b'\\' { bail_if!(i + 1 >= raw.len(), ME::InvalidContentDisposition); let c = raw[i + 1]; bail_if!((c < 0x20 && c != b'\t') || c == 0x7F, ME::InvalidContentDisposition); i += 2; c } else { let c = raw[i]; i += 1; c };
            bail_if!(w >= buf.len(), ME::SinkOverflow); buf[w] = b; w += 1;
        } Ok(&buf[..w])
    }
    impl ContentDisposition<'_> {
        #[doc = "Percent-decodes `filename*` (RFC 8187 `UTF-8''...`) into `buf`, validating escapes and UTF-8."] #[inline] pub fn decode_filename_ext<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b str>, ME> { self.filename_ext.map(|raw| decode_rfc8187_utf8(raw, buf)).transpose() }
        #[doc = "Unescapes RFC 9110 `quoted-pair` sequences in `filename` into `buf`."] #[inline] pub fn unescape_filename<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b [u8]>, ME> { self.filename.map(|raw| unescape_quoted_string(raw, buf)).transpose() }
        #[doc = "Resolves the effective UTF-8 filename per RFC 6266 §4.3 (`filename*` preferred over unescaped `filename`)."] #[inline] pub fn resolved_filename<'b>(&self, buf: &'b mut [u8]) -> Result<Option<&'b str>, ME> {
            if let Some(raw) = self.filename_ext { return Ok(Some(decode_rfc8187_utf8(raw, buf)?)); }
            match self.filename { Some(raw) => Ok(Some(core::str::from_utf8(unescape_quoted_string(raw, buf)?).map_err(|_| ME::InvalidContentDisposition)?)), None => Ok(None) }
        }
    }
    #[doc = "Parses a `Content-Disposition` header value with zero heap allocations and strict validation."]
    pub fn parse_content_disposition(value: &[u8]) -> Result<ContentDisposition<'_>, ME> {
        bail_if!(!value_control_free(value), ME::InvalidContentDisposition); let mut rest = trim_ows(value);
        let semi = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
        let disposition_type = trim_ows(&rest[..semi]); bail_if!(validate_token_name(disposition_type).is_none(), ME::InvalidContentDisposition);
        rest = if semi < rest.len() { let r = trim_ows(&rest[semi + 1..]); bail_if!(r.is_empty(), ME::InvalidContentDisposition); r } else { b"" };
        let (mut name, mut filename, mut filename_ext) = (None, None, None);
        while !rest.is_empty() {
            let (param, val, quoted, next) = next_param(rest, ME::InvalidContentDisposition)?; let is_fn_ext = param.eq_ignore_ascii_case(b"filename*");
            if quoted { bail_if!(is_fn_ext, ME::InvalidContentDisposition); } else if is_fn_ext { bail_if!(!validate_ext_value(val), ME::InvalidContentDisposition); } else { bail_if!(validate_token_name(val).is_none(), ME::InvalidContentDisposition); }
            for (key, slot) in [(b"name".as_slice(), &mut name), (b"filename".as_slice(), &mut filename), (b"filename*".as_slice(), &mut filename_ext)] { if param.eq_ignore_ascii_case(key) { bail_if!(slot.is_some(), ME::InvalidContentDisposition); *slot = Some(val); break; } }
            rest = next;
        }
        Ok(ContentDisposition { disposition_type, name, filename, filename_ext })
    }

    #[inline(always)] fn is_safe_quoted_param(s: &[u8]) -> bool { s.iter().all(|&b| b >= 0x20 && b != 0x7F && b != b'"' && b != b'\\') }
    #[inline(always)] const fn u64_dec_len(mut n: u64) -> u64 { let mut l = 1u64; while n >= 10 { n /= 10; l += 1; } l }
    #[inline(always)] const fn is_val_ctl_free_const(s: &[u8]) -> bool { let mut i = 0; while i < s.len() { if (s[i] < 0x20 && s[i] != b'\t') || s[i] == 0x7F { return false; } i += 1; } true }
    struct BatchSink<'a, S: ByteSink + ?Sized> { out: &'a mut S, buf: [u8; 512], pos: usize }
    impl<'a, S: ByteSink + ?Sized> BatchSink<'a, S> {
        #[inline(always)] fn new(out: &'a mut S) -> Self { Self { out, buf: [0u8; 512], pos: 0 } }
        #[inline] fn flush(&mut self) -> Result<(), ME> { if self.pos > 0 { self.out.try_extend_from_slice(&self.buf[..self.pos])?; self.pos = 0; } Ok(()) }
        #[inline] fn push(&mut self, s: &[u8]) -> Result<(), ME> { if s.len() <= self.buf.len() - self.pos { self.buf[self.pos..self.pos + s.len()].copy_from_slice(s); self.pos += s.len(); return Ok(()); } self.flush()?; if s.len() <= self.buf.len() { self.buf[..s.len()].copy_from_slice(s); self.pos = s.len(); } else { self.out.try_extend_from_slice(s)?; } Ok(()) }
        #[inline] fn put(&mut self, parts: &[&[u8]]) -> Result<(), ME> { for s in parts { self.push(s)?; } Ok(()) }
        #[inline] fn push_u64(&mut self, mut n: u64) -> Result<(), ME> { let (mut tmp, mut p) = ([0u8; 20], 20usize); loop { p -= 1; tmp[p] = b'0' + (n % 10) as u8; n /= 10; if n == 0 { break; } } self.push(&tmp[p..]) }
    }

    #[doc = "Stack-allocated, zero-copy streaming multipart encoder targeting any [`ByteSink`]."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct MultipartEncoder { boundary: [u8; MAX_BOUNDARY_LEN], boundary_len: u8, parts_started: u64, wire_written: u64, finished: bool }
    impl MultipartEncoder {
        #[doc = "Creates a new multipart encoder after validating `boundary` per RFC 2046."] pub fn new(boundary: &[u8]) -> Result<Self, ME> { validate_boundary(boundary, MAX_BOUNDARY_LEN)?; let mut buf = [0u8; MAX_BOUNDARY_LEN]; buf[..boundary.len()].copy_from_slice(boundary); Ok(Self { boundary: buf, boundary_len: boundary.len() as u8, parts_started: 0, wire_written: 0, finished: false }) }
        #[doc = "Resets the encoder for reuse on a new multipart stream with the same boundary."] #[inline] pub fn reset(&mut self) { (self.parts_started, self.wire_written, self.finished) = (0, 0, false); }
        #[doc = "Returns the validated boundary bytes."] #[inline(always)] pub fn boundary(&self) -> &[u8] { &self.boundary[..self.boundary_len as usize] }
        #[doc = "Returns total wire bytes written so far."] #[inline(always)] pub const fn wire_written(&self) -> u64 { self.wire_written }
        #[doc = "Returns `true` once [`Self::finish`] has emitted the closing `--boundary--\\r\\n`."] #[inline(always)] pub const fn is_finished(&self) -> bool { self.finished }
        #[inline] fn write_headers_checked<'a, S: ByteSink + ?Sized>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, b: &mut BatchSink<'_, S>, mut check: impl FnMut(&[u8], bool, bool) -> Result<(), ME>) -> Result<(), ME> { for (n, v) in headers { check(n, validate_token_name(n).ok_or(ME::InvalidField)?, value_control_free(v))?; b.put(&[n, b": ", v, b"\r\n"])?; } Ok(()) }
        #[inline] fn emit_part<S: ByteSink + ?Sized>(&mut self, out: &mut S, f: impl FnOnce(&mut BatchSink<'_, S>) -> Result<(), ME>) -> Result<usize, ME> {
            bail_if!(self.finished, ME::AlreadyFinished); let pre: &[u8] = if self.parts_started > 0 { b"\r\n--" } else { b"--" };
            let n = write_atomic(out, |out| -> Result<(), ME> { let mut b = BatchSink::new(out); b.put(&[pre, self.boundary(), b"\r\n"])?; f(&mut b)?; b.push(b"\r\n")?; b.flush() })?;
            (self.parts_started, self.wire_written) = (self.parts_started + 1, self.wire_written + n as u64); Ok(n)
        }
        #[doc(hidden)] #[inline] pub fn start_part_checked<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: impl FnMut(&[u8], bool, bool) -> Result<(), ME>) -> Result<usize, ME> { self.emit_part(out, |b| Self::write_headers_checked(headers, b, check)) }
        #[inline] fn emit_form_part<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: impl FnMut(&[u8], bool, bool) -> Result<(), ME>, write_fn: impl FnOnce(&mut BatchSink<'_, S>) -> Result<(), ME>) -> Result<usize, ME> {
            let mut has_ct = content_type.is_some();
            self.emit_part(out, |b| {
                b.put(&[b"Content-Disposition: form-data; name=\"", name, b"\""])?; write_fn(b)?; b.push(b"\r\n")?;
                if let Some(ct) = content_type { b.put(&[b"Content-Type: ", ct, b"\r\n"])?; }
                Self::write_headers_checked(extra_headers, b, |n, has_us, ctl_ok| { check(n, has_us, ctl_ok)?; bail_if!(n.eq_ignore_ascii_case(b"content-disposition"), ME::InvalidField); if n.eq_ignore_ascii_case(b"content-type") { bail_if!(has_ct, ME::InvalidField); has_ct = true; } Ok(()) })
            })
        }
        #[doc(hidden)] #[inline] pub fn start_form_part_checked<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: impl FnMut(&[u8], bool, bool) -> Result<(), ME>) -> Result<usize, ME> {
            bail_if!(!self.finished && (!is_safe_quoted_param(name) || filename.is_some_and(|f| !is_safe_quoted_param(f)) || content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct))), ME::InvalidField);
            self.emit_form_part(name, content_type, extra_headers, out, check, |b| if let Some(f) = filename { b.put(&[b"; filename=\"", f, b"\""]) } else { Ok(()) })
        }
        #[doc(hidden)] #[inline] pub fn start_form_part_utf8_checked<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: impl FnMut(&[u8], bool, bool) -> Result<(), ME>) -> Result<usize, ME> {
            const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
            bail_if!(!self.finished && (!is_safe_quoted_param(name) || filename_utf8.is_some_and(|f| f.bytes().any(|b| b < 0x20 || b == 0x7F)) || content_type.is_some_and(|ct| ct.is_empty() || !value_control_free(ct))), ME::InvalidField);
            self.emit_form_part(name, content_type, extra_headers, out, check, |b| {
                if let Some(f) = filename_utf8 {
                    b.push(b"; filename=\"")?; for &c in f.as_bytes() { b.push(&[if (0x20..0x7F).contains(&c) && c != b'"' && c != b'\\' { c } else { b'_' }])?; }
                    b.push(b"\"; filename*=UTF-8''")?; for &c in f.as_bytes() { if is_attr_char(c) { b.push(&[c])?; } else { b.push(&[b'%', HEX_UP[(c >> 4) as usize], HEX_UP[(c & 0xF) as usize]])?; } }
                } Ok(())
            })
        }
        #[doc = "Starts a new generic multipart part with validated `headers`, returning wire bytes written."] pub fn start_part<'a, S: ByteSink + ?Sized>(&mut self, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME> { self.start_part_checked(headers, out, |_, _, ok| ok.then_some(()).ok_or(ME::InvalidField)) }
        #[doc = "Starts a `multipart/form-data` part with `Content-Disposition`, optional `Content-Type`, and extra headers."] pub fn start_form_part<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename: Option<&[u8]>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME> { self.start_form_part_checked(name, filename, content_type, extra_headers, out, |_, _, ok| ok.then_some(()).ok_or(ME::InvalidField)) }
        #[doc = "Starts a `multipart/form-data` part emitting an RFC 8187 `filename*=UTF-8''...` parameter (plus safe ASCII fallback `filename`)."] pub fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(&mut self, name: &[u8], filename_utf8: Option<&str>, content_type: Option<&[u8]>, extra_headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, ME> { self.start_form_part_utf8_checked(name, filename_utf8, content_type, extra_headers, out, |_, _, ok| ok.then_some(()).ok_or(ME::InvalidField)) }
        #[doc = "Starts a `multipart/byteranges` part with `Content-Type` and `Content-Range: bytes start-end/total`."] pub fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, content_type: &[u8], start: u64, end: u64, total: u64, out: &mut S) -> Result<usize, ME> {
            bail_if!(self.finished, ME::AlreadyFinished); bail_if!(start > end || end >= total, ME::InvalidRange); bail_if!(content_type.is_empty() || !value_control_free(content_type), ME::InvalidField);
            self.emit_part(out, |b| { b.put(&[b"Content-Type: ", content_type, b"\r\nContent-Range: bytes "])?; b.push_u64(start)?; b.push(b"-")?; b.push_u64(end)?; b.push(b"/")?; b.push_u64(total)?; b.push(b"\r\n") })
        }
        #[doc = "Writes part payload bytes directly into `out`."] #[inline] pub fn write_body<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, ME> { bail_if!(self.finished, ME::AlreadyFinished); bail_if!(self.parts_started == 0, ME::MalformedDelimiter); if !data.is_empty() { out.try_extend_from_slice(data)?; self.wire_written += data.len() as u64; } Ok(data.len()) }
        #[doc = "Writes the closing `--boundary--\\r\\n` delimiter into `out`, marking the encoder finished."] pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, ME> {
            bail_if!(self.finished, ME::AlreadyFinished); let (pre, bnd): (&[u8], &[u8]) = (if self.parts_started > 0 { b"\r\n--" } else { b"--" }, self.boundary());
            let (mut tmp, n) = ([0u8; MAX_DELIM_LEN + 4], pre.len() + bnd.len() + 4);
            tmp[..pre.len()].copy_from_slice(pre); tmp[pre.len()..pre.len() + bnd.len()].copy_from_slice(bnd); tmp[n - 4..n].copy_from_slice(b"--\r\n");
            out.try_extend_from_slice(&tmp[..n])?; (self.finished, self.wire_written) = (true, self.wire_written + n as u64); Ok(n)
        }
        #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."] pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> {
            macro_rules! cadd { ($a:expr $(, $b:expr)*) => {{ let mut v: u64 = $a; $(let Some(n) = v.checked_add($b) else { return None }; v = n;)* v }}; }
            if validate_boundary(boundary, MAX_BOUNDARY_LEN).is_err() || content_type.is_empty() || !is_val_ctl_free_const(content_type) { return None; }
            let (ct_hdr, blen, total_digits, mut wire, mut i) = (cadd!(16, content_type.len() as u64), boundary.len() as u64, u64_dec_len(total), 0u64, 0usize);
            while i < ranges.len() { let (start, end) = ranges[i]; if start > end || end >= total { return None; } wire = cadd!(wire, blen, if i == 0 { 4 } else { 6 }, ct_hdr, 27, u64_dec_len(start), u64_dec_len(end), total_digits, end - start, 1); i += 1; }
            Some(cadd!(wire, blen, if ranges.is_empty() { 6 } else { 8 }))
        }
    }
    #[doc = "Computes the exact checked wire `Content-Length` for a `multipart/byteranges` response."] #[inline(always)] pub const fn byteranges_wire_len(boundary: &[u8], content_type: &[u8], total: u64, ranges: &[(u64, u64)]) -> Option<u64> { MultipartEncoder::byteranges_wire_len(boundary, content_type, total, ranges) }
}
