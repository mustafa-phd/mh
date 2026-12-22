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
use super::{
    count_leading_empty_lines, parse_request_internal_fused, parse_request_internal_resume,
    parse_response_internal_fused, parse_response_internal_resume, reset_request, reset_response,
    Error, Header, ParseCursor, RequestN, ResponseN,
};
use super::FramingState;
use super::{
    SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome,
    SecureResponseStatus, SecureStatus,
};
fn map_parse_err(e: Error) -> marbhttp_header_secure::ParseError { match e { Error::Incomplete => marbhttp_header_secure::ParseError::Incomplete, Error::Invalid => marbhttp_header_secure::ParseError::Invalid, Error::TooManyHeaders => marbhttp_header_secure::ParseError::TooManyHeaders } }

#[cold]
fn check_leading_crlf(buf: &[u8], limit: usize) -> Result<(), SecureError> {
    let mut i = 0usize;
    while i < limit && (buf[i] == b'\r' || buf[i] == b'\n') {
        if buf[i] == b'\n' || i + 1 >= limit || buf[i + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        i += 2;
    }
    Ok(())
}

#[inline(always)]
fn prepare_secure_prefix<'a>(buf: &'a [u8], config: &SecureConfig) -> Result<(&'a [u8], usize), SecureError> {
    if count_leading_empty_lines(buf, config.max_leading_empty_lines) > config.max_leading_empty_lines {
        return Err(SecureError::TooManyLeadingEmptyLines);
    }
    let max_head = config.max_head.min(crate::simd::MAX_TOTAL);
    let prefix_len = if buf.len() > max_head { (max_head + 1).min(crate::simd::MAX_TOTAL) } else { buf.len() };
    Ok((&buf[..prefix_len], max_head))
}

#[cold]
fn map_secure_err<S>(err: Error, buf_len: usize, max_head: usize, partial: S) -> Result<S, SecureError> {
    match err {
        Error::Incomplete => {
            if buf_len > max_head { return Err(SecureError::TooLarge); }
            Ok(partial)
        }
        Error::TooManyHeaders => Err(SecureError::TooLarge),
        e => Err(SecureError::Parse(map_parse_err(e))),
    }
}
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
    let r = parse_request_secure_inner(buf, out, None, config);
    if r.is_err() { reset_request(out); }
    r
}
// Shared Complete path for the secure entry points: head-limit
// guard, strict-CRLF span checks, framing validation, and
// SecureOutcome construction. One definition, so the resumable
// entry cannot drift from the single-shot entry.
//
// When `framing` is `Some` (single-shot fused entry), the parse
// fed every header to `framing` as it was produced and recorded
// each header line's terminator kind, so header terminators need
// no walk here (syntax guarantees the bytes between a trimmed
// value end and its terminator are only the OWS the parser
// trimmed, so "the terminator was CR" and "CRLF follows the
// trimmed value" are the same fact), and validation runs in the
// validator's own order: method gate, header-count cap, then
// `framing.finish`. When `framing` is `None` (resumable entry),
// header terminators are checked via spans and framing is
// validated via `validate_request_headers`.
#[inline(always)]
fn secure_complete<const N: usize>(buf: &[u8], out: &RequestN<N>, n: usize, config: &SecureConfig, max_head: usize, framing: Option<&FramingState>) -> Result<SecureStatus, SecureError> {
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
        let moff = out.method.off as usize;
        if moff > 0 { check_leading_crlf(buf, moff)?; }
        // Request-line terminator: method + SP + path +
        // SP + version(8 bytes) = terminator start.
        let req_end = moff + out.method.len as usize + 1 + out.path.len as usize + 1 + 8;
        if req_end + 1 >= n || buf[req_end] != b'\r' || buf[req_end + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
        // Each header terminator: recorded during the parse on
        // the fused path, or walked from the trimmed value end
        // past trailing OWS (usually 0 bytes) on the resumable path.
        match framing {
            Some(f) => {
                if !f.crlf_ok() { return Err(SecureError::BareLineEnding); }
            }
            None => {
                for h in &out.headers[..out.count] {
                    let mut j = h.value.off as usize + h.value.len as usize;
                    while j < n && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
                    if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
                }
            }
        }
        // Blank line: last two header bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' { return Err(SecureError::BareLineEnding); }
    }
    let meta = match framing {
        Some(f) => {
            marbhttp_header_secure::validate_method(buf, out.method, config)?;
            if out.count > config.max_headers { return Err(SecureError::TooLarge); }
            f.finish(buf, Some(out.method), Some(out.path), out.version, None)?
        }
        None => marbhttp_header_secure::validate_preparsed_request_headers(buf, &out.headers[..out.count], config, Some(out.path), out.version, Some(out.method))?,
    };
    Ok(SecureStatus::Complete(SecureOutcome { consumed: n, method: out.method, path: out.path, version: out.version, header_count: out.count, content_length: meta.content_length, is_chunked: meta.is_chunked, host: meta.host, upgrade: meta.upgrade, h2c_upgrade: meta.h2c_upgrade }))
}
#[inline(always)]
fn parse_request_secure_inner<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: Option<&mut ParseCursor>, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
    let err = match cursor {
        None => {
            let mut framing = FramingState::new(config);
            match parse_request_internal_fused(prefix, out, &mut framing) {
                Ok(n) => return secure_complete(buf, out, n, config, max_head, Some(&framing)),
                Err(e) => e,
            }
        }
        Some(cursor) => match parse_request_internal_resume(prefix, out, cursor) {
            Ok(n) => return secure_complete(buf, out, n, config, max_head, None),
            Err(e) => e,
        },
    };
    map_secure_err(err, buf.len(), max_head, SecureStatus::Partial)
}
/// Convenience wrapper with the secure defaults, for callers
/// that do not need to tune the config. The header limit
/// scales with the request's capacity: a RequestN<128>
/// allows 128 here, while the default Request still
/// allows 48, so existing callers see no change.
pub fn parse_request_secure_default<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<SecureStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_request_secure(buf, out, &cfg)
}
/// Resumable form of `parse_request_secure`: same contract as
/// `parse_request_resume`, plus framing validation on `Complete`.
/// `Partial` leaves `out` and the cursor intact for the next call;
/// any `Err` resets both.
pub fn parse_request_secure_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureStatus, SecureError> {
    let r = parse_request_secure_inner(buf, out, Some(cursor), config);
    if r.is_err() { reset_request(out); *cursor = ParseCursor::default(); }
    r
}
/// Resumable form of `parse_request_secure_default`: same contract as
/// `parse_request_secure_resume` with the default config scaled to `N`.
pub fn parse_request_secure_default_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<SecureStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_request_secure_resume(buf, out, cursor, &cfg)
}
/// Primary span API for untrusted HTTP/1.x response heads: span parse +
/// response framing validation in a single pass, returning metadata so the
/// caller never re-parses Content-Length or re-searches headers.
///
/// Enforces `config.max_head` (on the consumed head length, not `buf.len()`),
/// `config.max_headers` (plus `ResponseN<N>` capacity overflow mapped to
/// `SecureError::TooLarge`), `config.max_leading_empty_lines`, and
/// `config.strict_crlf` on leading empty lines, the status line, header lines,
/// and the terminating blank line. On any `Err`, `out` is reset to default.
///
/// Enforces RFC 9112 §6.3 `1xx`, `204`, and `304` body-disallowed checks
/// (rejecting `Content-Length` or `Transfer-Encoding` with
/// `SecureError::UnexpectedBody`), and rejects `Transfer-Encoding` on
/// HTTP/1.0 responses. Responses to `HEAD` requests and `2xx` responses to
/// `CONNECT` requests also carry no message body per RFC 9112 §6.3, which
/// cannot be inferred from the response head alone and remains the caller's
/// responsibility.
pub fn parse_response_secure<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let r = parse_response_secure_inner(buf, out, None, config);
    if r.is_err() { reset_response(out); }
    r
}
#[inline(always)]
fn secure_complete_response<const N: usize>(buf: &[u8], out: &ResponseN<N>, n: usize, config: &SecureConfig, max_head: usize, framing: Option<&FramingState>) -> Result<SecureResponseStatus, SecureError> {
    if n > max_head { return Err(SecureError::TooLarge); }
    if out.count > config.max_headers { return Err(SecureError::TooLarge); }
    if config.strict_crlf {
        if buf[0] == b'\r' || buf[0] == b'\n' {
            check_leading_crlf(buf, n)?;
        }
        // Status-line terminator: `parse_response_line` always places
        // `reason.off + reason.len` at the exact byte index of the `\r` or `\n`
        // ending the status line (whether a reason phrase or space is present).
        let status_eol = out.reason.off as usize + out.reason.len as usize;
        if status_eol + 1 >= n || buf[status_eol] != b'\r' || buf[status_eol + 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        // Header lines: recorded during the fused parse pass, or walked from
        // the trimmed value end past trailing OWS on the resumable path.
        match framing {
            Some(f) => {
                if !f.crlf_ok() { return Err(SecureError::BareLineEnding); }
            }
            None => {
                for h in &out.headers[..out.count] {
                    let mut j = h.value.off as usize + h.value.len as usize;
                    while j < n && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
                    if j + 1 >= n || buf[j] != b'\r' || buf[j + 1] != b'\n' {
                        return Err(SecureError::BareLineEnding);
                    }
                }
            }
        }
        // Blank line: last two consumed head bytes must be CRLF.
        if n < 2 || buf[n - 2] != b'\r' || buf[n - 1] != b'\n' {
            return Err(SecureError::BareLineEnding);
        }
    }
    let meta = match framing {
        Some(f) => f.finish(buf, None, None, out.version, Some(out.code))?,
        None => marbhttp_header_secure::validate_preparsed_response_headers(
            buf,
            &out.headers[..out.count],
            config,
            out.version,
            Some(out.code),
        )?,
    };
    Ok(SecureResponseStatus::Complete(SecureResponseOutcome {
        consumed: n,
        version: out.version,
        code: out.code,
        reason: out.reason,
        header_count: out.count,
        content_length: meta.content_length,
        is_chunked: meta.is_chunked,
        upgrade: meta.upgrade,
        h2c_upgrade: meta.h2c_upgrade,
    }))
}
#[inline(always)]
fn parse_response_secure_inner<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: Option<&mut ParseCursor>, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let (prefix, max_head) = prepare_secure_prefix(buf, config)?;
    let err = match cursor {
        None => {
            let mut framing = FramingState::new_response(config);
            match parse_response_internal_fused(prefix, out, &mut framing) {
                Ok(n) => return secure_complete_response(buf, out, n, config, max_head, Some(&framing)),
                Err(e) => e,
            }
        }
        Some(cursor) => match parse_response_internal_resume(prefix, out, cursor) {
            Ok(n) => return secure_complete_response(buf, out, n, config, max_head, None),
            Err(e) => e,
        },
    };
    map_secure_err(err, buf.len(), max_head, SecureResponseStatus::Partial)
}
/// Convenience wrapper with the secure defaults for HTTP/1.x response heads.
/// The header limit scales with the response's capacity: `ResponseN<128>`
/// allows 128 headers, while the default `Response` allows 48.
pub fn parse_response_secure_default<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<SecureResponseStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_response_secure(buf, out, &cfg)
}
/// Resumable form of `parse_response_secure`: same contract as
/// `parse_response_resume`, plus response framing validation on `Complete`.
/// `Partial` leaves `out` and the cursor intact for the next call; any `Err`
/// resets both.
pub fn parse_response_secure_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor, config: &SecureConfig) -> Result<SecureResponseStatus, SecureError> {
    let r = parse_response_secure_inner(buf, out, Some(cursor), config);
    if r.is_err() {
        reset_response(out);
        *cursor = ParseCursor::default();
    }
    r
}
/// Resumable form of `parse_response_secure_default`: same contract as
/// `parse_response_secure_resume` with the default config scaled to `N`.
pub fn parse_response_secure_default_resume<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, cursor: &mut ParseCursor) -> Result<SecureResponseStatus, SecureError> {
    let cfg = SecureConfig { max_headers: N, ..Default::default() };
    parse_response_secure_resume(buf, out, cursor, &cfg)
}
/// Response validator facade over `marbhttp_header_secure::validate_response_headers`:
/// the header types are the secure crate's own, so the first `count` entries of
/// `headers` are validated in place by the single secure implementation.
///
/// Header count limits are delegated to `config.max_headers` (returning
/// `SecureError::TooLarge` when exceeded). A `count` beyond `headers.len()`
/// returns `SecureError::Parse(ParseError::Invalid)`. Callers holding a
/// `&[Header]` slice (such as `resp.headers_slice()`) may also call
/// [`marbhttp_header_secure::validate_response_headers`] directly.
pub fn validate_response_headers(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() { return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)); }
    marbhttp_header_secure::validate_response_headers(buf, &headers[..count], config, version, status)
}
/// Response validator facade over `marbhttp_header_secure::validate_preparsed_response_headers`:
/// skips redundant OWS trimming, value control-byte, tchar, and CRLF re-checks
/// while enforcing all response framing rules. Callers MUST only pass spans
/// produced directly by `marbhttp-header`'s syntax parser in the same call;
/// prefer [`validate_response_headers`] for any caller-supplied or untrusted spans.
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    if count > headers.len() { return Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)); }
    marbhttp_header_secure::validate_preparsed_response_headers(buf, &headers[..count], config, version, status)
}
