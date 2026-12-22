//! marbhttp-body-secure: secure body decoding for marbhttp-header ONLY.
//! Takes a SecureOutcome (from marbhttp-header-secure) plus the
//! original buffer and decodes the body the outcome frames.
//! Tight coupling is the point: no header re-parse, no
//! CL/TE/Host re-search, zero-copy slices into the caller's
//! buffer. The chunk syntax loop lives in marbhttp-body and is
//! shared by dependency, not forked: this crate adds secure
//! checks on top (max_body, extension limits, strict CRLF,
//! terminator, trailer validation, trailer framing rejection,
//! EOF mismatch verdicts). Secure logic lives ONLY here.
//! Secure body decoding is eager only
//! (decode_secure_cl / decode_secure_chunked_with).
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
use marbhttp_body::{BodyConfig, BodyError, decode_cl, trailer_step};
use marbhttp_header_secure::{SecureOutcome, TE_TOKEN_CHARS, eq_ignore_case, normalized_eq_security, stripped_eq_security, value_control_free};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBodyError { Incomplete, BodyTooLarge, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, TrailerFramingHeader, TrailerUnderscore, TrailerMalformedName, TrailerMalformedValue, FramingConflict, MalformedContentLength, OverheadTooLarge }
impl core::fmt::Display for SecureBodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "{:?}", self) }
}
#[cfg(feature = "std")]
impl std::error::Error for SecureBodyError {}
impl From<BodyError> for SecureBodyError {
    fn from(e: BodyError) -> Self { match e { BodyError::Incomplete => SecureBodyError::Incomplete, BodyError::MalformedChunkSize => SecureBodyError::MalformedChunkSize, BodyError::ChunkSizeOverflow => SecureBodyError::ChunkSizeOverflow, BodyError::MalformedChunkExtension => SecureBodyError::MalformedChunkExtension, BodyError::MissingChunkTerminator => SecureBodyError::MissingChunkTerminator, BodyError::MalformedTrailer => SecureBodyError::MalformedTrailer, BodyError::BodyTooLarge => SecureBodyError::BodyTooLarge, BodyError::MalformedContentLength => SecureBodyError::MalformedContentLength, BodyError::FramingConflict => SecureBodyError::FramingConflict, BodyError::OverheadTooLarge => SecureBodyError::OverheadTooLarge } }
}
/// Secure body config. Defaults mirror the body defaults
/// plus secure head's underscore policy: max_body 16 MiB
/// (heads default 64 KiB, bodies legitimately exceed heads;
/// 16 MiB bounds decode work while fitting typical API
/// bodies), max_extension 1024 (reject longer, never silently
/// truncate), strict CRLF on, underscores in trailer names
/// rejected, at most 64 trailer lines of at most 8192 bytes.
/// Nothing here is unlimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBodyConfig { pub max_body: u64, pub max_extension: usize, pub strict_crlf: bool, pub strict_no_underscores: bool, pub max_trailers: usize, pub max_trailer_line: usize }
impl Default for SecureBodyConfig {
    fn default() -> Self { SecureBodyConfig { max_body: 16 * 1024 * 1024, max_extension: 1024, strict_crlf: true, strict_no_underscores: true, max_trailers: 64, max_trailer_line: 8192 } }
}
impl SecureBodyConfig {
    fn to_body_config(&self) -> BodyConfig { BodyConfig { max_body: self.max_body, max_extension: self.max_extension, strict_crlf: self.strict_crlf, max_trailers: self.max_trailers, max_trailer_line: self.max_trailer_line } }
}
/// Body framing decided from a secure head outcome. NOT
/// generic: it takes marbhttp-header-secure types directly, because
/// a valid outcome already passed secure head validation
/// (duplicate CL/TE/Host, CL+TE, TE policy all rejected
/// there). The FramingConflict arm exists only for
/// hand-built outcomes that bypass the head validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureFraming { NoBody, ContentLength(u64), Chunked, CloseDelimited }
pub fn framing_from_secure_outcome(o: &SecureOutcome) -> Result<SecureFraming, SecureBodyError> {
    if o.is_chunked { if o.content_length.is_some() { return Err(SecureBodyError::FramingConflict); } return Ok(SecureFraming::Chunked); }
    if let Some(n) = o.content_length { return Ok(SecureFraming::ContentLength(n)); }
    Ok(SecureFraming::NoBody)
}
/// Response framing per RFC 9112 section 6.3: 1xx, 204 and
/// 304 never have a body (status wins over any CL/chunked
/// metadata); otherwise chunked, else CL, else the body runs
/// to close. CL+TE together is a conflict.
pub fn framing_from_secure_response(content_length: Option<u64>, is_chunked: bool, status: u16) -> Result<SecureFraming, SecureBodyError> {
    if (100..200).contains(&status) || status == 204 || status == 304 { return Ok(SecureFraming::NoBody); }
    if is_chunked { if content_length.is_some() { return Err(SecureBodyError::FramingConflict); } return Ok(SecureFraming::Chunked); }
    if let Some(n) = content_length { return Ok(SecureFraming::ContentLength(n)); }
    Ok(SecureFraming::CloseDelimited)
}
/// Is this trailer name a framing header, under either
/// downstream model? Exact match, '_' -> '-' normalisation,
/// and '_' stripping are all checked: 'Content_Length',
/// 'H_ost', '_Host' and 'Ho_st' are all Host/CL smuggling
/// attempts, not innocent names. Checked BEFORE the
/// underscore rule, so an obscured framing name is a
/// framing rejection even in lenient (underscore-allowed)
/// mode.
fn is_framing_trailer(name: &[u8]) -> bool {
    for t in [b"content-length".as_slice(), b"transfer-encoding".as_slice(), b"host".as_slice()] {
        if eq_ignore_case(name, t) || normalized_eq_security(name, t) || stripped_eq_security(name, t) { return true; }
    }
    false
}
/// Validate a raw trailer block (the End frame's trailers
/// slice: each line keeps its own CRLF) with secure header
/// rules. Per line: colon with non-empty name
/// (else MalformedTrailer), line within max_trailer_line and
/// at most max_trailers lines (else MalformedTrailer),
/// framing names rejected (TrailerFramingHeader, both
/// underscore models), '_' rejected when strict
/// (TrailerUnderscore), every name byte tchar
/// (TrailerMalformedName), value control-free
/// (TrailerMalformedValue). A continuation line (leading
/// SP/TAB) fails tchar, so obs-fold is rejected, not
/// unfolded. Duplicate non-framing trailer names are
/// ALLOWED per RFC 9110 section 7.1.2, which forbids only
/// framing/routing/request-modifier/auth headers in
/// trailers; a duplicate framing name is already rejected
/// at its first occurrence.
pub fn validate_trailers(raw: &[u8], config: &SecureBodyConfig) -> Result<(), SecureBodyError> {
    let bc = config.to_body_config();
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        let step = trailer_step(raw, pos, &bc)?.ok_or(SecureBodyError::MalformedTrailer)?;
        if step.colon > 256 { return Err(SecureBodyError::TrailerMalformedName); }
        count += 1;
        if count > config.max_trailers { return Err(SecureBodyError::MalformedTrailer); }
        let name = &raw[pos..pos + step.colon];
        let value = &raw[pos + step.colon + 1..step.eol];
        if is_framing_trailer(name) { return Err(SecureBodyError::TrailerFramingHeader); }
        if config.strict_no_underscores && name.contains(&b'_') { return Err(SecureBodyError::TrailerUnderscore); }
        if !name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) { return Err(SecureBodyError::TrailerMalformedName); }
        if !value_control_free(value) { return Err(SecureBodyError::TrailerMalformedValue); }
        pos = step.after;
    }
    Ok(())
}
/// Eager secure CL body: exactly content_length bytes, short
/// buffer is Incomplete (never a truncated body), over
/// max_body is BodyTooLarge before any byte is returned.
pub fn decode_secure_cl<'a>(buf: &'a [u8], content_length: u64, config: &SecureBodyConfig) -> Result<&'a [u8], SecureBodyError> {
    Ok(decode_cl(buf, content_length, &config.to_body_config())?)
}
/// Eager secure chunked decode: calls `f` once per chunk-data
/// slice, validates trailers at the last chunk, returns total
/// consumed. Trailer errors surface only after all data
/// frames are valid; a chunk-size/extension/terminator error
/// surfaces before any trailer is examined (precedence:
/// errors in byte order win).
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &SecureBodyConfig, mut f: F) -> Result<usize, SecureBodyError> {
    // Buffered secure decode: direct loop, not the pull state
    // machine. Size line via parse_chunk_size_line (same
    // overflow/extension/CRLF rules), max_body at the size
    // line, data slice, CRLF terminator, trailer block found
    // by line_end scanning and validated by validate_trailers.
    // Size/extension/terminator/over-limit errors (byte order)
    // beat trailer errors.
    use marbhttp_body::{line_end as body_line_end, overhead_exceeded, parse_chunk_size_line};
    let bc = config.to_body_config();
    let mut pos = 0usize;
    let mut total: u64 = 0;
    loop {
        if overhead_exceeded(pos as u64, total) { return Err(SecureBodyError::OverheadTooLarge); }
        let (size, hdr) = parse_chunk_size_line(buf, pos, &bc)?;
        if total.checked_add(size).map_or(true, |t| t > config.max_body) { return Err(SecureBodyError::BodyTooLarge); }
        pos = hdr;
        if pos > buf.len() { return Err(SecureBodyError::Incomplete); }
        if size == 0 {
            let tstart = pos;
            let mut p = pos;
            loop {
                if p >= buf.len() { return Err(SecureBodyError::Incomplete); }
                if buf[p] == b'\r' {
                    if p + 1 >= buf.len() { return Err(SecureBodyError::Incomplete); }
                    if buf[p + 1] != b'\n' { return Err(SecureBodyError::MalformedTrailer); }
                    validate_trailers(&buf[tstart..p], config)?;
                    if overhead_exceeded((p + 2) as u64, total) { return Err(SecureBodyError::OverheadTooLarge); }
                    return Ok(p + 2);
                }
                if buf[p] == b'\n' {
                    if config.strict_crlf { return Err(SecureBodyError::MalformedTrailer); }
                    validate_trailers(&buf[tstart..p], config)?;
                    if overhead_exceeded((p + 1) as u64, total) { return Err(SecureBodyError::OverheadTooLarge); }
                    return Ok(p + 1);
                }
                match body_line_end(buf, p, config.strict_crlf)? {
                    Some(after) => { p = after; }
                    None => return Err(SecureBodyError::Incomplete),
                }
            }
        }
        total += size;
        let n = size as usize;
        if buf.len() - pos < n { return Err(SecureBodyError::Incomplete); }
        f(&buf[pos..pos + n]);
        pos += n;
        if config.strict_crlf {
            if buf.len() - pos == 0 { return Err(SecureBodyError::Incomplete); }
            if buf[pos] == b'\r' { if buf.len() - pos < 2 { return Err(SecureBodyError::Incomplete); } if buf[pos + 1] != b'\n' { return Err(SecureBodyError::MissingChunkTerminator); } pos += 2; }
            else { return Err(SecureBodyError::MissingChunkTerminator); }
        } else if buf.len() - pos < 1 {
            return Err(SecureBodyError::Incomplete);
        } else if buf[pos] == b'\r' {
            if buf.len() - pos < 2 { return Err(SecureBodyError::Incomplete); }
            if buf[pos + 1] != b'\n' { return Err(SecureBodyError::MissingChunkTerminator); }
            pos += 2;
        } else if buf[pos] == b'\n' { pos += 1; }
        else { return Err(SecureBodyError::MissingChunkTerminator); }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> SecureBodyConfig { SecureBodyConfig::default() }
    fn eager(buf: &[u8]) -> Result<Vec<Vec<u8>>, SecureBodyError> {
        let mut out = Vec::new();
        decode_secure_chunked_with(buf, &cfg(), |s| out.push(s.to_vec()))?;
        Ok(out)
    }
    #[test]
    fn secure_cl_exact_short_overlimit() { let c = cfg(); assert_eq!(decode_secure_cl(b"hello", 5, &c).unwrap(), b"hello"); assert_eq!(decode_secure_cl(b"hi", 5, &c).unwrap_err(), SecureBodyError::Incomplete); let mut small = cfg(); small.max_body = 4; assert_eq!(decode_secure_cl(b"hello", 5, &small).unwrap_err(), SecureBodyError::BodyTooLarge); }
    #[test]
    fn trailer_cl_rejected() { assert_eq!(eager(b"0\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_te_rejected() { assert_eq!(eager(b"0\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_host_rejected() { assert_eq!(eager(b"0\r\nHost: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_obscured_framing_rejected_both_models() { assert_eq!(eager(b"0\r\nContent_Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); assert_eq!(eager(b"0\r\nH_ost: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); assert_eq!(eager(b"0\r\n_Host: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); let mut lenient = cfg(); lenient.strict_no_underscores = false; let mut out = Vec::new(); assert_eq!(decode_secure_chunked_with(b"0\r\nContent_Length: 5\r\n\r\n", &lenient, |s| out.push(s.to_vec())).unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_underscore_strict_vs_lenient() { assert_eq!(eager(b"0\r\nX_Custom: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore); let mut lenient = cfg(); lenient.strict_no_underscores = false; assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &lenient, |_| {}).is_ok()); }
    #[test]
    fn trailer_tchar_and_value_control() { assert_eq!(eager(b"0\r\nBad;Name: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedName); assert_eq!(eager(b"0\r\nX-T: va\x01l\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedValue); }
    #[test]
    fn trailer_folding_rejected() { assert_eq!(eager(b"0\r\n X-T: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedName); }
    #[test]
    fn trailer_duplicate_nonframing_allowed() { assert!(eager(b"0\r\nX-T: a\r\nX-T: b\r\n\r\n").is_ok()); }
    #[test]
    fn precedence_extension_beats_trailer() { assert_eq!(eager(b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::MalformedChunkExtension); }
    #[test]
    fn precedence_overlimit_beats_trailer() { let mut c = cfg(); c.max_body = 4; assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", &c, |_| {}).unwrap_err(), SecureBodyError::BodyTooLarge); }
    #[test]
    fn secure_chunked_overflow_and_strict_crlf() { assert_eq!(eager(b"12345678901234567\r\n").unwrap_err(), SecureBodyError::ChunkSizeOverflow); assert_eq!(eager(b"5\nhello\n0\n\n").unwrap_err(), SecureBodyError::MalformedChunkSize); }
    #[test]
    fn secure_chunked_overhead_guard() {
        fn abusive(n: usize) -> Vec<u8> { let mut b = Vec::new(); for _ in 0..n { b.extend_from_slice(b"1;"); b.extend_from_slice(&[b'e'; 1024]); b.extend_from_slice(b"\r\nX\r\n"); } b.extend_from_slice(b"0\r\n\r\n"); b }
        assert_eq!(decode_secure_chunked_with(&abusive(150), &cfg(), |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(decode_secure_chunked_with(&abusive(90), &cfg(), |_| {}).is_ok());
    }
    #[test]
    fn framing_from_outcome() { let mut o = SecureOutcome { consumed: 0, method: marbhttp_header_secure::Span { off: 0, len: 0 }, path: marbhttp_header_secure::Span { off: 0, len: 0 }, version: 1, header_count: 0, content_length: None, is_chunked: false, host: None, upgrade: None, h2c_upgrade: false }; assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::NoBody); o.content_length = Some(7); assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::ContentLength(7)); o.is_chunked = true; assert_eq!(framing_from_secure_outcome(&o).unwrap_err(), SecureBodyError::FramingConflict); }
    #[test]
    fn framing_response_status_wins() { assert_eq!(framing_from_secure_response(Some(5), false, 204).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(Some(5), false, 304).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(None, false, 200).unwrap(), SecureFraming::CloseDelimited); assert_eq!(framing_from_secure_response(None, true, 200).unwrap(), SecureFraming::Chunked); assert_eq!(framing_from_secure_response(Some(5), true, 200).unwrap_err(), SecureBodyError::FramingConflict); }
    #[test]
    fn nonstrict_crlf_trailers_accepted() {
        let mut c = cfg(); c.strict_crlf = false;
        assert!(validate_trailers(b"X-T: v\r\n", &c).is_ok());
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nX-T: v\r\n\r\n", &c, |s| out.push(s.to_vec())).unwrap(), 23);
        assert_eq!(out, vec![b"hello".to_vec()]);
    }
    #[test]
    fn span_vs_secure_trailer_free_differential() {
        let inputs: &[&[u8]] = &[
            b"5\r\nhello\r\n0\r\n\r\n", b"a;ext=1\r\n0123456789\r\n0\r\n\r\n", b"FF\r\n", b"5\r\nhelloXX", b"5\nhello\n0\n\n",
            b"12345678901234567\r\n", b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r", b"5\r\nhel",
            b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n", b"0\r\n\r\n", b"", b"zz\r\n", b"3\r\nabcX", b"3\r\nabc\r",
        ];
        for input in inputs {
            let mut ff = Vec::new();
            let plain = marbhttp_body::decode_chunked_with(input, &cfg().to_body_config(), |s| ff.push(s.to_vec()));
            let mut sf = Vec::new();
            let secure = decode_secure_chunked_with(input, &cfg(), |s| sf.push(s.to_vec()));
            match (plain, secure) {
                (Ok(fn_), Ok(sn)) => { assert_eq!(ff, sf, "frames differ for {:?}", input); assert_eq!(fn_, sn, "consumed differs for {:?}", input); }
                (Err(fe), Err(se)) => assert_eq!(SecureBodyError::from(fe), se, "error differs for {:?}", input),
                (f, s) => panic!("verdict differs for {:?}: plain {:?} secure {:?}", input, f.map(|_| ()), s.map(|_| ())),
            }
        }
    }
}
