//! Secure entry points. Framing validation lives in
//! marbhttp-header-secure (standalone, zero deps) as one
//! FramingState implementation with two drivers: the
//! single-shot entries here feed it each header inside the
//! parse pass itself (one pass over the head), and the
//! resumable entries validate the parsed spans afterwards,
//! because a ParseCursor cannot carry framing state. Both
//! crates share the same span types
//! (marbhttp-header-secure's), so parser output feeds the
//! state directly, with no conversion or copy.
#![allow(missing_docs)]
use super::{count_leading_empty_lines, parse_request_internal_fused, parse_request_internal_resume, reset_request, Error, Header, RequestN, ParseCursor};
use super::FramingState;
use super::{SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureStatus};
fn map_parse_err(e: Error) -> marbhttp_header_secure::ParseError { match e { Error::Incomplete => marbhttp_header_secure::ParseError::Incomplete, Error::Invalid => marbhttp_header_secure::ParseError::Invalid, Error::TooManyHeaders => marbhttp_header_secure::ParseError::TooManyHeaders } }
/// Primary span API for untrusted input: span parse + framing
/// validation, in one call, returning metadata so the caller never
/// re-parses Content-Length or re-searches headers. The limit is
/// on the header consumed length n, NOT on buf.len(): a POST with
/// a 2MB body in the same buffer passes if its headers are 500
/// bytes, because only the header prefix (up to max_head+1 bytes)
/// is parsed. If the buffer is larger than max_head and the
/// headers are not complete within max_head+1 bytes, the result
/// is TooLarge, not Partial: waiting for more bytes cannot make
/// a header that already exceeds the limit fit.
/// Incomplete re-parse from byte 0 is inherent to a stateless
/// parser: a caller that re-parses on every Partial must pair
/// this with a timeout and a max buffer, or a slowloris can make
/// it scan O(n^2) bytes. The 64 KiB default bounds that worst
/// case to about 2GB of scanning, versus about 500GB at 1 MiB;
/// it does not solve it alone. See SECURITY.md.
/// parse_request_resume and parse_request_secure_resume keep a
/// ParseCursor across Partial results, so completed lines are
/// never rescanned and the in-progress line is scanned once
/// across calls (the cursor checkpoints inside the current
/// name, value, and request-line path). For complete buffers,
/// parse_request and parse_request_secure stay the entry points.
/// Primary span API for untrusted input (wrapper): on any
/// Err, `out` is reset to default, so a caller reusing `out`
/// never sees a previous success through it nor a
/// rejected current parse. Ok(Partial) is not an error and keeps
/// parse_request's own entry-reset state. The work lives in
/// parse_request_secure_inner below; this wrapper is the
/// only reset point, so no early return inside can forget it.
pub fn parse_request_secure<const N: usize>(buf: &[u8], out: &mut RequestN<N>, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let r = parse_request_secure_inner(buf, out, config);
    if r.is_err() { reset_request(out); }
    r
}
// Shared Complete path for the secure entry points: the
// strict-CRLF span checks and the framing validation. One
// definition, so the resumable entry cannot drift from the
// single-shot entry.
fn secure_complete<const N: usize>(buf: &[u8], out: &mut RequestN<N>, n: usize, config: &SecureConfig, max_head: usize) -> Result<SecureStatus, SecureError> {
    if n > max_head { return Err(SecureError::TooLarge); }
    // Strict CRLF is checked via spans, not a byte scan.
    // Syntax already rejects bare CR inside names, values
    // and paths, so the only bare line endings syntax can
    // accept are line terminators themselves: leading
    // empty lines,
    // the request-line terminator, each header terminator,
    // and the blank line. Checking those, via spans, is
    // O(headers), not O(n). Invariant: if syntax ever
    // allows bare CR inside a value, this check must be
    // revisited, because it would no longer be complete.
    if config.strict_crlf {
        // Leading empty lines, buf[0..method.off].
        let moff = out.method.off as usize;
        for i in 0..moff {
            if buf[i] == b'\n' && (i == 0 || buf[i - 1] != b'\r') { return Err(SecureError::BareLineEnding); }
            if buf[i] == b'\r' && (i + 1 >= moff || buf[i + 1] != b'\n') { return Err(SecureError::BareLineEnding); }
        }
        // Request-line terminator: method + SP + path +
        // SP + version(8 bytes) = terminator start.
        let req_end = moff + out.method.len as usize + 1 + out.path.len as usize + 1 + 8;
        if req_end + 1 >= n || buf[req_end] != b'\r' || buf[req_end + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
        // Each header terminator: from the trimmed value
        // end, skip trailing OWS (already trimmed, so
        // usually 0 bytes), then require CRLF.
        for idx in 0..out.count {
            let h = out.headers[idx];
            let mut j = h.value.off as usize + h.value.len as usize;
            while j < n && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
            if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
        }
        // Blank line: last two header bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' { return Err(SecureError::BareLineEnding); }
    }
    let meta = marbhttp_header_secure::validate_request_headers(buf, &out.headers[..out.count], config, Some(out.path), out.version, Some(out.method), true)?;
    Ok(SecureStatus::Complete(SecureOutcome { consumed: n, method: out.method, path: out.path, version: out.version, header_count: out.count, content_length: meta.content_length, is_chunked: meta.is_chunked, host: meta.host, upgrade: meta.upgrade, h2c_upgrade: meta.h2c_upgrade }))
}
// Complete path for the fused single-shot entry: the parse
// fed every header to `framing` (FramingState) as it was
// produced, so what remains is the wrapper-level verdicts in
// the validator's own order — head cap, strict CRLF, the
// method gate, the header-count cap — and then the state's
// post-header verdicts. Header terminators need no walk
// here: the parser recorded each line's terminator kind as
// it emitted the header, and syntax guarantees the bytes
// between a trimmed value end and its terminator are only
// the OWS the parser trimmed, so "the terminator was CR"
// and "CRLF follows the trimmed value" are the same fact.
fn secure_complete_fused<const N: usize>(buf: &[u8], out: &RequestN<N>, n: usize, config: &SecureConfig, max_head: usize, framing: &FramingState) -> Result<SecureStatus, SecureError> {
    if n > max_head { return Err(SecureError::TooLarge); }
    if config.strict_crlf {
        // Leading empty lines, buf[0..method.off].
        let moff = out.method.off as usize;
        for i in 0..moff {
            if buf[i] == b'\n' && (i == 0 || buf[i - 1] != b'\r') { return Err(SecureError::BareLineEnding); }
            if buf[i] == b'\r' && (i + 1 >= moff || buf[i + 1] != b'\n') { return Err(SecureError::BareLineEnding); }
        }
        // Request-line terminator: method + SP + path +
        // SP + version(8 bytes) = terminator start.
        let req_end = moff + out.method.len as usize + 1 + out.path.len as usize + 1 + 8;
        if req_end + 1 >= n || buf[req_end] != b'\r' || buf[req_end + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
        // Each header terminator: recorded during the parse.
        if !framing.crlf_ok() { return Err(SecureError::BareLineEnding); }
        // Blank line: last two header bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' { return Err(SecureError::BareLineEnding); }
    }
    marbhttp_header_secure::validate_method(buf, out.method, config)?;
    if out.count > config.max_headers { return Err(SecureError::TooLarge); }
    let meta = framing.finish(buf, Some(out.method), Some(out.path), out.version, None)?;
    Ok(SecureStatus::Complete(SecureOutcome { consumed: n, method: out.method, path: out.path, version: out.version, header_count: out.count, content_length: meta.content_length, is_chunked: meta.is_chunked, host: meta.host, upgrade: meta.upgrade, h2c_upgrade: meta.h2c_upgrade }))
}
fn parse_request_secure_inner<const N: usize>(buf: &[u8], out: &mut RequestN<N>, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    // Secure mode caps leading empty lines (default 1); syntax
    // keeps unlimited skipping.
    if count_leading_empty_lines(buf, config.max_leading_empty_lines) > config.max_leading_empty_lines { return Err(SecureError::TooManyLeadingEmptyLines); }
    let max_head = config.max_head.min(crate::simd::MAX_TOTAL);
    // Parse only the header prefix, not the whole buffer. A
    // Complete result with n > max_head is TooLarge; an
    // Incomplete result with buf larger than max_head is also
    // TooLarge. A Complete result with n <= max_head passes
    // even with megabytes of body after the headers.
    let prefix_len = if buf.len() > max_head { (max_head + 1).min(crate::simd::MAX_TOTAL) } else { buf.len() };
    let prefix = &buf[..prefix_len];
    let mut framing = FramingState::new(config);
    match parse_request_internal_fused(prefix, out, &mut framing) {
        Ok(n) => secure_complete_fused(buf, out, n, config, max_head, &framing),
        Err(Error::Incomplete) => {
            if buf.len() > max_head { return Err(SecureError::TooLarge); }
            Ok(SecureStatus::Partial)
        }
        Err(e) => {
            // Cap only from the parser, never re-counted here.
            // The parser returns TooManyHeaders exactly when it
            // reaches a header past the cap (before parsing that
            // line, so an earlier bad
            // line still fails first, with Parse(Invalid)),
            // and secure maps only that signal to TooLarge.
            // parse_request_internal, not parse_request, is
            // used above so the signal is not mapped away
            // to Invalid before it reaches this arm.
            if e == Error::TooManyHeaders { return Err(SecureError::TooLarge); }
            Err(SecureError::Parse(map_parse_err(e)))
        },
    }
}
/// Convenience wrapper with the secure defaults, for callers
/// that do not need to tune the config. The header limit
/// scales with the request's capacity: a RequestN<128>
/// allows 128 here, while the default Request still
/// allows 48, so existing callers see no change.
pub fn parse_request_secure_default<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<SecureStatus, SecureError> {
    let mut cfg = SecureConfig::default(); cfg.max_headers = N; parse_request_secure(buf, out, &cfg)
}
/// Resumable form of `parse_request_secure`: same contract as
/// `parse_request_resume`, plus framing validation on `Complete`.
/// `Partial` leaves `out` and the cursor intact for the next call;
/// any `Err` resets both.
pub fn parse_request_secure_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let r = parse_request_secure_inner_resume(buf, out, cursor, config);
    if r.is_err() { reset_request(out); *cursor = ParseCursor::default(); }
    r
}
/// Resumable form of `parse_request_secure_default`: same contract as
/// `parse_request_secure_resume` with the default config scaled to `N`.
pub fn parse_request_secure_default_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<SecureStatus, SecureError> {
    let mut cfg = SecureConfig::default(); cfg.max_headers = N; parse_request_secure_resume(buf, out, cursor, &cfg)
}
fn parse_request_secure_inner_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    if count_leading_empty_lines(buf, config.max_leading_empty_lines) > config.max_leading_empty_lines { return Err(SecureError::TooManyLeadingEmptyLines); }
    let max_head = config.max_head.min(crate::simd::MAX_TOTAL);
    let prefix_len = if buf.len() > max_head { (max_head + 1).min(crate::simd::MAX_TOTAL) } else { buf.len() };
    let prefix = &buf[..prefix_len];
    match parse_request_internal_resume(prefix, out, cursor) {
        Ok(n) => secure_complete(buf, out, n, config, max_head),
        Err(Error::Incomplete) => {
            if buf.len() > max_head { return Err(SecureError::TooLarge); }
            Ok(SecureStatus::Partial)
        }
        Err(e) => {
            if e == Error::TooManyHeaders { return Err(SecureError::TooLarge); }
            Err(SecureError::Parse(map_parse_err(e)))
        },
    }
}
/// Response validator facade over marbhttp-header-secure: the
/// header types are the secure crate's own, so the slice is
/// validated in place by the one secure implementation. A
/// count beyond the slice, or beyond the facade cap of 64,
/// is Invalid.
pub fn validate_response_headers(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() || count > 64 { return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)); }
    marbhttp_header_secure::validate_response_headers(buf, &headers[..count], config, version, status)
}
