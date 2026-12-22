//! marbhttp-body: body decoder for marbhttp-header ONLY.
//! Tight coupling is the point: it takes marbhttp-header types (a
//! parsed `Request` with spans, or a framing decided from
//! those spans) and the original buffer, and NEVER re-parses
//! headers, never re-searches for Content-Length /
//! Transfer-Encoding, never copies body bytes. CL bodies are
//! slices; chunked bodies are chunk-data slices yielded one
//! frame at a time. This is the syntax-level body path,
//! analogous to Normal head: it checks framing shape (exact
//! lengths, chunk grammar, terminators, extension limits) but
//! NOT secure policy (trailer framing headers, cumulative
//! secure limits beyond max_body, underscore/tchar trailers):
//! those live only in marbhttp-body-secure. Zero runtime
//! dependencies, no_std-capable (feature "std" only adds the
//! std::error::Error impl).
#![cfg_attr(not(feature = "std"), no_std)]
use marbhttp_header::span::RequestN;
use marbhttp_header_secure::eq_ignore_case;
/// Errors from the body decoder. Granular like
/// SecureError: a caller can count rejections by variant.
/// `Incomplete` is Partial, not a truncated body silently
/// accepted: the caller must supply more bytes and retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError { Incomplete, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, BodyTooLarge, MalformedContentLength, FramingConflict, OverheadTooLarge }
impl core::fmt::Display for BodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "{:?}", self) }
}
#[cfg(feature = "std")]
impl std::error::Error for BodyError {}
/// Framing decided from an already-parsed head, without
/// re-parsing: the caller (or `framing_from_request`) scans
/// the parsed spans once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing { NoBody, ContentLength(u64), Chunked }
/// Limits for body decoding. Defaults are secure-by-default,
/// not unlimited: max_body 16 MiB (heads are 64 KiB by default
/// in secure mode, but bodies legitimately exceed heads; 16 MiB
/// bounds decode work and downstream allocation while fitting
/// typical API bodies), max_extension 1024 bytes (chunk
/// extensions are metadata, not data; longer is rejected, not
/// silently truncated), strict CRLF (bare LF line endings are
/// rejected; opt out only for a peer you control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyConfig { pub max_body: u64, pub max_extension: usize, pub strict_crlf: bool, pub max_trailers: usize, pub max_trailer_line: usize }
impl Default for BodyConfig {
    fn default() -> Self { BodyConfig { max_body: 16 * 1024 * 1024, max_extension: 1024, strict_crlf: true, max_trailers: 64, max_trailer_line: 8192 } }
}
/// One body frame from the pull API. `Data` is a zero-copy
/// slice of the caller's buffer; `End` means the body is
/// complete, with the raw trailer block (empty for CL bodies
/// and for chunked bodies without trailers; the final blank
/// CRLF is consumed, not included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> { Data(&'a [u8]), End { trailers: &'a [u8] } }

/// CL body, buffered: returns exactly the first `content_length`
/// bytes. Short buffer is Incomplete (never a truncated body);
/// content_length above max_body is BodyTooLarge before any
/// byte is returned; extra bytes after the body (pipelined
/// input) are the caller's, not an error.
pub fn decode_cl<'a>(buf: &'a [u8], content_length: u64, config: &BodyConfig) -> Result<&'a [u8], BodyError> {
    if content_length > config.max_body { return Err(BodyError::BodyTooLarge); }
    let n = content_length as usize;
    if buf.len() < n { return Err(BodyError::Incomplete); }
    Ok(&buf[..n])
}
/// One chunk-size line, parsed from `buf` starting at `pos`.
/// Returns (size, data_start, total_header_len) where
/// data_start is the offset of the first data byte. Hex only,
/// 1-16 digits; 17+ digits or a u64 overflow is
/// ChunkSizeOverflow; a non-hex byte, a space inside the
/// number, or a bad line ending is MalformedChunkSize; an
/// extension longer than max_extension is
/// MalformedChunkExtension. Shared by the buffered decoder,
/// the pull decoder, and (through marbhttp-body) the secure
/// decoder: one scanner, one verdict, no fork.
pub fn parse_chunk_size_line(buf: &[u8], pos: usize, config: &BodyConfig) -> Result<(u64, usize), BodyError> {
    let total = buf.len();
    let mut i = pos;
    let mut size: u64 = 0;
    let mut digits = 0usize;
    while i < total {
        let b = buf[i];
        let d = match b { b'0'..=b'9' => (b - b'0') as u64, b'a'..=b'f' => (b - b'a' + 10) as u64, b'A'..=b'F' => (b - b'A' + 10) as u64, _ => break };
        digits += 1;
        if digits > 16 { return Err(BodyError::ChunkSizeOverflow); }
        size = match size.checked_mul(16).and_then(|s| s.checked_add(d)) { Some(s) => s, None => return Err(BodyError::ChunkSizeOverflow) };
        i += 1;
    }
    if digits == 0 { if i >= total { return Err(BodyError::Incomplete); } return Err(BodyError::MalformedChunkSize); }
    if i >= total { return Err(BodyError::Incomplete); }
    if buf[i] == b' ' || buf[i] == b'\t' {
        let bws = i;
        while i < total && (buf[i] == b' ' || buf[i] == b'\t') { i += 1; }
        if i - bws > config.max_extension { return Err(BodyError::MalformedChunkSize); }
        if i >= total { return Err(BodyError::Incomplete); }
    }
    if buf[i] == b';' {
        let ext_start = i + 1;
        let mut j = ext_start;
        while j < total && buf[j] != b'\r' && buf[j] != b'\n' {
            let b = buf[j];
            if !(b == 9 || b > 31) || b == 127 { return Err(BodyError::MalformedChunkExtension); }
            j += 1;
        }
        if j >= total { return Err(BodyError::Incomplete); }
        if j - ext_start > config.max_extension { return Err(BodyError::MalformedChunkExtension); }
        i = j;
    }
    if config.strict_crlf {
        if buf[i] == b'\r' { if i + 1 >= total { return Err(BodyError::Incomplete); } if buf[i + 1] != b'\n' { return Err(BodyError::MalformedChunkSize); } i += 2; }
        else { return Err(BodyError::MalformedChunkSize); }
    } else if buf[i] == b'\r' {
        if i + 1 >= total { return Err(BodyError::Incomplete); } if buf[i + 1] != b'\n' { return Err(BodyError::MalformedChunkSize); } i += 2;
    } else if buf[i] == b'\n' { i += 1; }
    else { return Err(BodyError::MalformedChunkSize); }
    Ok((size, i))
}
pub fn line_end(buf: &[u8], pos: usize, strict_crlf: bool) -> Result<Option<usize>, BodyError> {
    let total = buf.len();
    let mut i = pos;
    while i < total && buf[i] != b'\r' && buf[i] != b'\n' { i += 1; }
    if i >= total { return Ok(None); }
    if strict_crlf {
        if buf[i] == b'\r' { if i + 1 >= total { return Ok(None); } if buf[i + 1] != b'\n' { return Err(BodyError::MalformedTrailer); } return Ok(Some(i + 2)); }
        return Err(BodyError::MalformedTrailer);
    }
    if buf[i] == b'\r' { if i + 1 >= total { return Ok(None); } if buf[i + 1] != b'\n' { return Err(BodyError::MalformedTrailer); } return Ok(Some(i + 2)); }
    Ok(Some(i + 1))
}
/// One trailer line, shared by the buffered decoder, the pull
/// decoder, and the secure trailer validator: the line end is
/// stripped exactly (CRLF -> after - 2, lone LF -> after - 1),
/// the line must fit max_trailer_line and contain a colon with
/// a non-empty name. Returns None when the line has no
/// terminator yet; callers map that to Incomplete (decoders,
/// truncated input) or MalformedTrailer (validators, complete
/// block). A blank line is the caller's job to detect before
/// stepping (its first byte is CR or LF). One step, one
/// verdict, no per-decoder copy of this logic.
pub struct TrailerStep { pub after: usize, pub eol: usize, pub colon: usize }
pub fn trailer_step(buf: &[u8], pos: usize, config: &BodyConfig) -> Result<Option<TrailerStep>, BodyError> {
    let after = match line_end(buf, pos, config.strict_crlf)? { Some(a) => a, None => return Ok(None) };
    let eol = if after >= 2 && buf[after - 2] == b'\r' && buf[after - 1] == b'\n' { after - 2 } else { after - 1 };
    if eol - pos > config.max_trailer_line { return Err(BodyError::MalformedTrailer); }
    let line = &buf[pos..eol];
    let c = line.iter().position(|&b| b == b':').ok_or(BodyError::MalformedTrailer)?;
    if c == 0 { return Err(BodyError::MalformedTrailer); }
    Ok(Some(TrailerStep { after, eol, colon: c }))
}
/// Visit each line of a raw trailer block (bytes between the
/// last-chunk line and the final blank line), calling `f` with
/// (name_off, name_len, value_off, value_len) relative to the
/// block. No allocation: the visitor form keeps this crate
/// core-only. Syntax-level only: each line must contain a colon
/// with a non-empty name and must fit max_trailer_line, else
/// MalformedTrailer; more than max_trailers lines is also
/// MalformedTrailer. Secure trailer policy (tchar, underscore,
/// value control, framing headers) is marbhttp-body-secure's
/// job, using this visitor.
pub fn for_each_trailer_line<F: FnMut(usize, usize, usize, usize)>(raw: &[u8], config: &BodyConfig, mut f: F) -> Result<(), BodyError> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        let step = trailer_step(raw, pos, config)?.ok_or(BodyError::MalformedTrailer)?;
        count += 1;
        if count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
        f(pos, step.colon, pos + step.colon + 1, step.eol - pos - step.colon - 1);
        pos = step.after;
    }
    Ok(())
}
/// Buffered chunked decode: calls `f` once per chunk-data
/// slice (zero-copy), returns total consumed (chunk framing +
/// data + trailers + final CRLF). A short buffer anywhere is
/// Incomplete; nothing is delivered twice.
pub fn decode_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &BodyConfig, mut f: F) -> Result<usize, BodyError> {
    // Buffered decode: direct loop, not the pull state machine.
    // Same verdicts as ChunkedDecoder (same parse_chunk_size_line,
    // same max_body check at the size line, same CRLF terminator
    // rules, same trailer syntax loop).
    let mut pos = 0usize;
    let mut total: u64 = 0;
    loop {
        if overhead_exceeded(pos as u64, total) { return Err(BodyError::OverheadTooLarge); }
        // parse_chunk_size_line returns an ABSOLUTE data-start
        // offset (it takes buf + pos), so pos = hdr.
        let (size, hdr) = parse_chunk_size_line(buf, pos, config)?;
        if total.checked_add(size).map_or(true, |t| t > config.max_body) { return Err(BodyError::BodyTooLarge); }
        pos = hdr;
        if pos > buf.len() { return Err(BodyError::Incomplete); }
        if size == 0 {
            // Trailers: lines until a blank line.
            let mut p = pos;
            let mut count = 0usize;
            loop {
                if p >= buf.len() { return Err(BodyError::Incomplete); }
                if buf[p] == b'\r' {
                    if p + 1 >= buf.len() { return Err(BodyError::Incomplete); }
                    if buf[p + 1] != b'\n' { return Err(BodyError::MalformedTrailer); }
                    if overhead_exceeded((p + 2) as u64, total) { return Err(BodyError::OverheadTooLarge); }
                    return Ok(p + 2);
                }
                if buf[p] == b'\n' {
                    if config.strict_crlf { return Err(BodyError::MalformedTrailer); }
                    if overhead_exceeded((p + 1) as u64, total) { return Err(BodyError::OverheadTooLarge); }
                    return Ok(p + 1);
                }
                match trailer_step(buf, p, config)? {
                    Some(step) => {
                        count += 1;
                        if count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
                        p = step.after;
                    }
                    None => return Err(BodyError::Incomplete),
                }
            }
        }
        total += size;
        let n = size as usize;
        if buf.len() - pos < n { return Err(BodyError::Incomplete); }
        f(&buf[pos..pos + n]);
        pos += n;
        if config.strict_crlf {
            if buf.len() - pos == 0 { return Err(BodyError::Incomplete); }
            if buf[pos] == b'\r' { if buf.len() - pos < 2 { return Err(BodyError::Incomplete); } if buf[pos + 1] != b'\n' { return Err(BodyError::MissingChunkTerminator); } pos += 2; }
            else { return Err(BodyError::MissingChunkTerminator); }
        } else if buf.len() - pos < 1 {
            return Err(BodyError::Incomplete);
        } else if buf[pos] == b'\r' {
            if buf.len() - pos < 2 { return Err(BodyError::Incomplete); }
            if buf[pos + 1] != b'\n' { return Err(BodyError::MissingChunkTerminator); }
            pos += 2;
        } else if buf[pos] == b'\n' { pos += 1; }
        else { return Err(BodyError::MissingChunkTerminator); }
    }
}
/// Pull / lazy chunked decoder. Buffer model (read this before
/// using it): the caller keeps ONE contiguous input buffer and
/// passes its unconsumed suffix (`&buf[cursor..]`) on every
/// call, advancing the cursor by `last_advance()` after each
/// Ok frame AND after each Incomplete: on Incomplete,
/// `last_advance()` reports framing bytes consumed into state
/// by that call (a size line, a CRLF), and the caller MUST
/// advance by it, extend the SAME buffer with more bytes, and
/// retry from the new start. A call that parses a size line
/// but finds no data byte yet returns Incomplete with the size
/// line's length as advance; retrying from the old start would
/// re-read framing as data, so the advance-on-Incomplete rule
/// is part of the contract, not a hint. State is explicit scalar state only (no buffer held,
/// no allocation): chunk remaining, total decoded, trailer
/// progress. Partial frames are NOT re-parsed from byte 0:
/// chunk data advances by the available slice, and only small
/// frames rescan (size line: bounded by 16 + 1 + max_extension
/// + CRLF; terminator: 2 bytes; trailer lines: bounded by
/// max_trailers lines of max_trailer_line bytes each). A chunk
/// that declares more than the remaining max_body allowance is
/// BodyTooLarge at its size line, without waiting for data.
/// The CRLF after chunk data is consumed inside the same call
/// that parses the next size line, so no empty Data frame is
/// ever yielded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState { Size, Data, DataCrlf, Trailers, Done }
// Chunked overhead guard, shared by all three chunked loops
// (pull, buffered, secure): per-piece caps bound each extension
// and trailer, this bounds their total. A stream whose framing
// overhead reaches 100 KiB while decoded data stays below a
// quarter of input is abusive: endless extensions around
// negligible data would otherwise never hit max_body. The read
// pre-check short-circuits the whole test for sub-100 KiB
// streams, where the guard can never trip.
#[inline]
pub fn overhead_exceeded(read: u64, decoded: u64) -> bool { read >= 102_400 && read.saturating_sub(decoded) >= 102_400 && decoded < read / 4 }
pub struct ChunkedDecoder { config: BodyConfig, state: ChunkState, remaining: u64, total: u64, advance: usize, read: u64 }
impl ChunkedDecoder {
    pub fn new(config: BodyConfig) -> Self { ChunkedDecoder { config, state: ChunkState::Size, remaining: 0, total: 0, advance: 0, read: 0 } }
    pub fn total_decoded(&self) -> u64 { self.total }
    pub fn total_read(&self) -> u64 { self.read }
    pub fn is_done(&self) -> bool { self.state == ChunkState::Done }
    pub fn last_advance(&self) -> usize { self.advance }
    #[inline]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        let r = self.next_frame_inner(buf);
        match &r {
            Ok(_) | Err(BodyError::Incomplete) => {
                self.read += self.advance as u64;
                if overhead_exceeded(self.read, self.total) { return Err(BodyError::OverheadTooLarge); }
            }
            Err(_) => {}
        }
        r
    }
    #[inline]
    fn next_frame_inner<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        let mut pos = 0usize;
        loop {
            match self.state {
                ChunkState::Done => { self.advance = pos; return Ok(Frame::End { trailers: &[] }); }
                ChunkState::Size => {
                    let (size, hdr) = match parse_chunk_size_line(&buf[pos..], 0, &self.config) { Ok(v) => v, Err(BodyError::Incomplete) => { self.advance = pos; return Err(BodyError::Incomplete); } Err(e) => return Err(e) };
                    if self.total.checked_add(size).map_or(true, |t| t > self.config.max_body) { return Err(BodyError::BodyTooLarge); }
                    pos += hdr;
                    if size == 0 { self.state = ChunkState::Trailers; } else { self.remaining = size; self.state = ChunkState::Data; }
                }
                ChunkState::Data => {
                    let avail = buf.len() - pos;
                    if avail == 0 { self.advance = pos; return Err(BodyError::Incomplete); }
                    let take = core::cmp::min(avail as u64, self.remaining) as usize;
                    let data = &buf[pos..pos + take];
                    self.remaining -= take as u64;
                    self.total += take as u64;
                    pos += take;
                    if self.remaining == 0 { self.state = ChunkState::DataCrlf; }
                    self.advance = pos;
                    return Ok(Frame::Data(data));
                }
                ChunkState::DataCrlf => {
                    if buf.len() - pos == 0 { self.advance = pos; return Err(BodyError::Incomplete); }
                    if self.config.strict_crlf {
                        if buf[pos] == b'\r' { if buf.len() - pos < 2 { self.advance = pos; return Err(BodyError::Incomplete); } if buf[pos + 1] != b'\n' { return Err(BodyError::MissingChunkTerminator); } pos += 2; }
                        else { return Err(BodyError::MissingChunkTerminator); }
                    } else if buf[pos] == b'\r' {
                        if buf.len() - pos < 2 { self.advance = pos; return Err(BodyError::Incomplete); } if buf[pos + 1] != b'\n' { return Err(BodyError::MissingChunkTerminator); } pos += 2;
                    } else if buf[pos] == b'\n' { pos += 1; }
                    else { return Err(BodyError::MissingChunkTerminator); }
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => {
                    let tstart = pos;
                    let mut p = pos;
                    let mut count = 0usize;
                    loop {
                        if p >= buf.len() { self.advance = tstart; return Err(BodyError::Incomplete); }
                        if buf[p] == b'\r' {
                            if p + 1 >= buf.len() { self.advance = tstart; return Err(BodyError::Incomplete); }
                            if buf[p + 1] != b'\n' { return Err(BodyError::MalformedTrailer); }
                            self.advance = p + 2;
                            self.state = ChunkState::Done;
                            return Ok(Frame::End { trailers: &buf[tstart..p] });
                        }
                        if buf[p] == b'\n' {
                            if self.config.strict_crlf { return Err(BodyError::MalformedTrailer); }
                            self.advance = p + 1;
                            self.state = ChunkState::Done;
                            return Ok(Frame::End { trailers: &buf[tstart..p] });
                        }
                        match trailer_step(buf, p, &self.config)? {
                            Some(step) => {
                                count += 1;
                                if count > self.config.max_trailers { return Err(BodyError::MalformedTrailer); }
                                p = step.after;
                            }
                            None => { self.advance = tstart; return Err(BodyError::Incomplete); }
                        }
                    }
                }
            }
        }
    }
}
fn parse_cl(value: &[u8]) -> Option<u64> { marbhttp_header_secure::parse_content_length(value) }
/// Framing from an already-parsed request, by scanning its
/// header spans (no re-parse, no re-search of raw bytes).
/// Duplicate Content-Length, CL + TE together, and a TE that
/// does not end in chunked are FramingConflict: an ambiguous
/// framing must not silently pick one interpretation. This
/// matches secure defaults; secure mode additionally rejects
/// more (see marbhttp-body-secure).
pub fn framing_from_request<const N: usize>(buf: &[u8], req: &RequestN<N>) -> Result<Framing, BodyError> {
    let mut cl: Option<u64> = None;
    let mut te = false;
    for i in 0..req.count {
        let (name, value) = req.header_slice(buf, i);
        if eq_ignore_case(name, b"content-length") {
            if cl.is_some() { return Err(BodyError::FramingConflict); }
            cl = Some(parse_cl(value).ok_or(BodyError::MalformedContentLength)?);
        } else if eq_ignore_case(name, b"transfer-encoding") {
            if te { return Err(BodyError::FramingConflict); }
            te = true;
            if !marbhttp_header_secure::te_chunked(value, false) { return Err(BodyError::FramingConflict); }
        }
    }
    if te {
        if cl.is_some() { return Err(BodyError::FramingConflict); }
        return Ok(Framing::Chunked);
    }
    match cl { Some(n) => Ok(Framing::ContentLength(n)), None => Ok(Framing::NoBody) }
}
/// Pull / lazy CL decoder: one slice per call, up to the
/// remaining length; `End` when exactly content_length bytes
/// have been delivered. Short buffers deliver what is available
/// (never a truncated body presented as complete: `End` only
/// fires at exactly content_length).
pub struct ClDecoder { remaining: u64, advance: usize }
impl ClDecoder {
    pub fn new(content_length: u64, config: BodyConfig) -> Result<Self, BodyError> {
        if content_length > config.max_body { return Err(BodyError::BodyTooLarge); }
        Ok(ClDecoder { remaining: content_length, advance: 0 })
    }
    pub fn remaining(&self) -> u64 { self.remaining }
    pub fn last_advance(&self) -> usize { self.advance }
    #[inline]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        self.advance = 0;
        if self.remaining == 0 { return Ok(Frame::End { trailers: &[] }); }
        if buf.is_empty() { return Err(BodyError::Incomplete); }
        let take = core::cmp::min(buf.len() as u64, self.remaining) as usize;
        self.remaining -= take as u64;
        self.advance = take;
        Ok(Frame::Data(&buf[..take]))
    }
}
/// Prove a buffer holds a whole CL body without copying: the
/// buffered `decode_cl` above. This re-exported name exists so
/// callers that think in "is this buffer complete?" terms do not
/// have to drive the pull API.
pub use self::decode_cl as cl_slice;

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> BodyConfig { BodyConfig::default() }
    fn collect(buf: &[u8]) -> (Vec<Vec<u8>>, usize, Vec<u8>) {
        let c = cfg();
        let mut d = ChunkedDecoder::new(c);
        let mut pos = 0usize;
        let mut frames = Vec::new();
        let trailers: Vec<u8>;
        loop {
            match d.next_frame(&buf[pos..]).unwrap() {
                Frame::Data(s) => { pos += d.last_advance(); frames.push(s.to_vec()); }
                Frame::End { trailers: t } => { pos += d.last_advance(); trailers = t.to_vec(); break; }
            }
        }
        (frames, pos, trailers)
    }
    // Drive the pull decoder byte-by-byte: on Incomplete, extend
    // the window by one byte and retry from the same start.
    // This proves resume state works without re-parse from 0.
    fn collect_bytewise(full: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let c = cfg();
        let mut d = ChunkedDecoder::new(c);
        let mut cursor = 0usize;
        let mut window = 0usize;
        let mut frames = Vec::new();
        let trailers: Vec<u8>;
        loop {
            if window > full.len() { panic!("bytewise drive ran past input"); }
            match d.next_frame(&full[cursor..window]) {
                Ok(Frame::Data(s)) => { cursor += d.last_advance(); window = cursor; frames.push(s.to_vec()); }
                Ok(Frame::End { trailers: t }) => { cursor += d.last_advance(); trailers = t.to_vec(); break; }
                Err(BodyError::Incomplete) => { cursor += d.last_advance(); if window <= cursor { window = cursor + 1; } else if d.last_advance() == 0 { window += 1; } }
                Err(e) => panic!("bytewise drive unexpected error {:?}", e),
            }
        }
        assert_eq!(cursor, full.len());
        (frames, trailers)
    }
    #[test]
    fn cl_exact_and_short_and_overlimit() { let c = cfg(); assert_eq!(decode_cl(b"hello world", 5, &c).unwrap(), b"hello"); assert_eq!(decode_cl(b"hi", 5, &c).unwrap_err(), BodyError::Incomplete); assert_eq!(decode_cl(b"hello", 5, &c).unwrap(), b"hello"); let mut small = cfg(); small.max_body = 4; assert_eq!(decode_cl(b"hello", 5, &small).unwrap_err(), BodyError::BodyTooLarge); }
    #[test]
    fn cl_pull_slices() { let c = cfg(); let mut d = ClDecoder::new(5, c).unwrap(); let f = d.next_frame(b"hel").unwrap(); assert!(matches!(f, Frame::Data(b"hel"))); assert_eq!(d.last_advance(), 3); let f = d.next_frame(b"loXX").unwrap(); assert!(matches!(f, Frame::Data(b"lo"))); assert_eq!(d.last_advance(), 2); assert!(matches!(d.next_frame(b"").unwrap(), Frame::End { .. })); }
    #[test]
    fn chunked_simple() { let (f, n, t) = collect(b"5\r\nhello\r\n0\r\n\r\n"); assert_eq!(f, vec![b"hello".to_vec()]); assert_eq!(n, 15); assert!(t.is_empty()); }
    #[test]
    fn chunked_extensions_and_trailers() { let (f, _, t) = collect(b"5;ext=1;foo\r\nhello\r\n3\r\nbye\r\n0\r\nX-Check: yes\r\n\r\n"); assert_eq!(f, vec![b"hello".to_vec(), b"bye".to_vec()]); assert_eq!(t, b"X-Check: yes\r\n"); }
    #[test]
    fn chunked_bytewise_matches_buffered() { let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-T: v\r\n\r\n"; let (a, _, ta) = collect(full); let (b, tb) = collect_bytewise(full); let ca: Vec<u8> = a.concat(); let cb: Vec<u8> = b.concat(); assert_eq!(ca, cb); assert_eq!(ca, b"hellobye"); assert_eq!(ta, tb); }
    #[test]
    fn chunked_errors() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"zz\r\n").unwrap_err(), BodyError::MalformedChunkSize); let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"12345678901234567\r\n").unwrap_err(), BodyError::ChunkSizeOverflow); let mut d = ChunkedDecoder::new(c); assert!(matches!(d.next_frame(b"5\r\nhello").unwrap(), Frame::Data(b"hello"))); assert_eq!(d.next_frame(b"XX\r\n").unwrap_err(), BodyError::MissingChunkTerminator); let mut d = ChunkedDecoder::new(c); assert!(matches!(d.next_frame(b"5\r\nhello").unwrap(), Frame::Data(b"hello"))); assert_eq!(d.next_frame(b"").unwrap_err(), BodyError::Incomplete); }
    #[test]
    fn chunked_lf_only_rejected_strict() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"5\nhello\n0\n\n").unwrap_err(), BodyError::MalformedChunkSize); }
    #[test]
    fn chunked_bare_cr_rejected() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"5\rX\r\n").unwrap_err(), BodyError::MalformedChunkSize); }
    #[test]
    fn chunked_extension_too_long() { let mut c = cfg(); c.max_extension = 4; let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"5;extlong\r\nhello\r\n0\r\n\r\n").unwrap_err(), BodyError::MalformedChunkExtension); }
    #[test]
    fn chunked_trailer_no_colon() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"0\r\nbadline\r\n\r\n").unwrap_err(), BodyError::MalformedTrailer); }
    #[test]
    fn chunked_declared_over_max_body() { let mut c = cfg(); c.max_body = 10; let mut d = ChunkedDecoder::new(c); assert_eq!(d.next_frame(b"64\r\n").unwrap_err(), BodyError::BodyTooLarge); }
    #[test]
    fn chunked_split_data_across_buffers() { let c = cfg(); let mut d = ChunkedDecoder::new(c); let f = d.next_frame(b"b\r\nhello").unwrap(); assert!(matches!(f, Frame::Data(b"hello"))); assert_eq!(d.last_advance(), 8); let f = d.next_frame(b" wor").unwrap(); assert!(matches!(f, Frame::Data(b" wor"))); assert_eq!(d.last_advance(), 4); let f = d.next_frame(b"ld\r\n0\r\n\r\n").unwrap(); assert!(matches!(f, Frame::Data(b"ld"))); assert_eq!(d.last_advance(), 2); let f = d.next_frame(b"\r\n0\r\n\r\n").unwrap(); assert!(matches!(f, Frame::End { trailers } if trailers.is_empty())); assert_eq!(d.last_advance(), 7); assert!(d.is_done()); }
    #[test]
    fn framing_from_request_scans_spans() { let mut out = marbhttp_header::span::Request::default(); let buf = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\n\r\n"; marbhttp_header::span::parse_request(buf, &mut out).unwrap(); assert_eq!(framing_from_request(buf, &out).unwrap(), Framing::ContentLength(7)); let mut out2 = marbhttp_header::span::Request::default(); let buf2 = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n"; marbhttp_header::span::parse_request(buf2, &mut out2).unwrap(); assert_eq!(framing_from_request(buf2, &out2).unwrap_err(), BodyError::FramingConflict); }
    #[test]
    fn chunk_size_line_parity_with_strict() { for line in [b"5\r\n".as_slice(), b"a\r\n", b"FF\r\n", b"5;ext\r\n", b"0\r\n", b"5 ;ext\r\n", b"5 \r\n", b"5\t;e\r\n"] { let (size, hdr) = parse_chunk_size_line(line, 0, &cfg()).unwrap(); let strict = marbhttp_header::parse_chunk_size(line).unwrap(); match strict { marbhttp_header::Status::Complete((n, v)) => { assert_eq!(n, hdr); assert_eq!(v, size); }, _ => panic!("strict not complete for {:?}", line) } } }
    fn abusive_chunks(n: usize) -> Vec<u8> {
        let mut b = Vec::new();
        for _ in 0..n {
            b.extend_from_slice(b"1;");
            b.extend_from_slice(&[b'e'; 1024]);
            b.extend_from_slice(b"\r\nX\r\n");
        }
        b.extend_from_slice(b"0\r\n\r\n");
        b
    }
    #[test]
    fn chunked_overhead_guard_trips_and_legitimate_passes() {
        let buf = abusive_chunks(150);
        let mut d = ChunkedDecoder::new(cfg());
        let mut pos = 0usize;
        let mut datas = 0usize;
        let err = loop {
            match d.next_frame(&buf[pos..]) {
                Ok(Frame::Data(_)) => { pos += d.last_advance(); datas += 1; }
                Ok(Frame::End { .. }) => break None,
                Err(e) => break Some(e),
            }
        };
        assert_eq!(err, Some(BodyError::OverheadTooLarge));
        assert!(datas >= 90 && datas < 150);
        let (f, _, _) = collect(&abusive_chunks(90));
        assert_eq!(f.len(), 90);
        let mut out = Vec::new();
        assert_eq!(decode_chunked_with(&abusive_chunks(150), &cfg(), |s| out.push(s.to_vec())).unwrap_err(), BodyError::OverheadTooLarge);
        assert!(decode_chunked_with(&abusive_chunks(90), &cfg(), |_| {}).is_ok());
        let mut legit = Vec::new();
        for _ in 0..10 { legit.extend_from_slice(b"100;"); legit.extend_from_slice(&[b'e'; 100]); legit.extend_from_slice(b"\r\n"); legit.extend_from_slice(&[b'd'; 256]); legit.extend_from_slice(b"\r\n"); }
        legit.extend_from_slice(b"0\r\n\r\n");
        assert!(decode_chunked_with(&legit, &cfg(), |_| {}).is_ok());
        let (f, _, _) = collect(&legit);
        assert_eq!(f.len(), 10);
    }
    #[test]
    fn chunk_size_bws_accepted_and_bounded() {
        assert_eq!(parse_chunk_size_line(b"5 ;ext=1\r\n", 0, &cfg()).unwrap(), (5, 10));
        assert_eq!(parse_chunk_size_line(b"5 \r\n", 0, &cfg()).unwrap(), (5, 4));
        assert_eq!(parse_chunk_size_line(b"5\t;e\r\n", 0, &cfg()).unwrap(), (5, 6));
        let (f, _, _) = collect(b"5 ;ext=1\r\nhello\r\n0\r\n\r\n");
        assert_eq!(f, vec![b"hello".to_vec()]);
        assert_eq!(parse_chunk_size_line(b"5 ", 0, &cfg()).unwrap_err(), BodyError::Incomplete);
        assert_eq!(parse_chunk_size_line(b"5 x\r\n", 0, &cfg()).unwrap_err(), BodyError::MalformedChunkSize);
        let mut c = cfg(); c.max_extension = 4;
        assert_eq!(parse_chunk_size_line(b"5     \r\n", 0, &c).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(parse_chunk_size_line(b"5    ;e\r\n", 0, &c).unwrap(), (5, 9));
    }
    #[test]
    fn short_terminator_first_byte_decides() {
        let mut d = ChunkedDecoder::new(cfg());
        assert!(matches!(d.next_frame(b"3\r\nabcX").unwrap(), Frame::Data(b"abc")));
        assert!(matches!(d.next_frame(b"X").unwrap_err(), BodyError::MissingChunkTerminator));
        assert_eq!(decode_chunked_with(b"3\r\nabcX", &cfg(), |_| {}).unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(decode_chunked_with(b"3\r\nabc\r", &cfg(), |_| {}).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_chunked_with(b"3\r\nabc", &cfg(), |_| {}).unwrap_err(), BodyError::Incomplete);
    }
    #[test]
    fn nonstrict_crlf_trailers_accepted() {
        let mut c = cfg(); c.strict_crlf = false;
        let input = b"5\r\nhello\r\n0\r\nX-T: v\r\n\r\n";
        let mut frames = Vec::new();
        assert_eq!(decode_chunked_with(input, &c, |s| frames.push(s.to_vec())).unwrap(), input.len());
        assert_eq!(frames, vec![b"hello".to_vec()]);
        let mut d = ChunkedDecoder::new(c);
        let mut pos = 0usize; let mut pframes = Vec::new();
        loop { match d.next_frame(&input[pos..]).unwrap() { Frame::Data(s) => { pos += d.last_advance(); pframes.push(s.to_vec()); } Frame::End { .. } => { pos += d.last_advance(); break; } } }
        assert_eq!(pos, input.len()); assert_eq!(pframes, frames);
        let mut seen = Vec::new();
        for_each_trailer_line(b"X-T: v\r\n", &c, |no, nl, vo, vl| seen.push((no, nl, vo, vl))).unwrap();
        assert_eq!(seen, vec![(0, 3, 4, 2)]);
    }
    fn lcg(state: &mut u64) -> u64 { *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *state >> 33 }
    fn gen_chunked(state: &mut u64, trailers: bool) -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..(lcg(state) % 4) {
            let size = (lcg(state) % 13) as usize;
            let sz = if lcg(state) % 2 == 0 { format!("{:X}", size) } else { format!("{:x}", size) };
            v.extend_from_slice(sz.as_bytes());
            match lcg(state) % 4 { 0 => {}, 1 => v.extend_from_slice(b";ext"), 2 => v.extend_from_slice(b";a=b;c"), _ => v.extend_from_slice(b";\x01bad") }
            v.extend_from_slice(b"\r\n");
            for i in 0..size { v.push(b'a' + ((i % 26) as u8)); }
            match lcg(state) % 4 { 0 => v.extend_from_slice(b"\r\n"), 1 => v.extend_from_slice(b"XX"), 2 => v.extend_from_slice(b"\n"), _ => v.extend_from_slice(b"\r\n") }
        }
        v.extend_from_slice(b"0\r\n");
        if trailers { match lcg(state) % 3 { 0 => {}, 1 => v.extend_from_slice(b"X-T: v\r\n"), _ => v.extend_from_slice(b"badline\r\n") } }
        v.extend_from_slice(b"\r\n");
        v
    }
    fn buffered_all(buf: &[u8]) -> Result<(Vec<Vec<u8>>, usize), BodyError> { let mut frames = Vec::new(); match decode_chunked_with(buf, &cfg(), |s| frames.push(s.to_vec())) { Ok(n) => Ok((frames, n)), Err(e) => Err(e) } }
    fn pull_all(buf: &[u8]) -> Result<(Vec<Vec<u8>>, usize), BodyError> {
        let mut d = ChunkedDecoder::new(cfg());
        let mut pos = 0usize; let mut frames = Vec::new();
        loop { match d.next_frame(&buf[pos..]) { Ok(Frame::Data(s)) => { pos += d.last_advance(); frames.push(s.to_vec()); } Ok(Frame::End { .. }) => { pos += d.last_advance(); return Ok((frames, pos)); } Err(e) => return Err(e) } }
    }
    #[test]
    fn buffered_vs_pull_differential() {
        let mut st = 0x12345678u64;
        for _ in 0..300 {
            let full = gen_chunked(&mut st, true);
            let cut = (lcg(&mut st) % (full.len() as u64 + 1)) as usize;
            let input = &full[..cut];
            let b = buffered_all(input);
            let p = pull_all(input);
            match (b, p) {
                (Ok((bf, bn)), Ok((pf, pn))) => { assert_eq!(bf, pf, "frames differ for {:?}", input); assert_eq!(bn, pn, "consumed differs for {:?}", input); }
                (Err(be), Err(pe)) => assert_eq!(be, pe, "error differs for {:?}", input),
                (b, p) => panic!("verdict differs for {:?}: buffered {:?} pull {:?}", input, b.map(|_| ()), p.map(|_| ())),
            }
        }
    }
}
