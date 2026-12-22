//! Resumable parse entries: the caller keeps the same
//! output and a ParseCursor across calls on a growing
//! buffer, so completed lines and the proven part of the
//! in-progress line are never rescanned.
#![allow(missing_docs)]
use super::{reset_request, scalar_parse_request_resume, Error, RequestN, ParseCursor};

/// Resumable form of `parse_request` for a growing buffer: the caller
/// keeps the same `out` across calls and only extends the buffer.
/// `Incomplete` leaves the validated prefix in `out` and the cursor
/// inside the in-progress line at the proven frontier, so completed
/// lines and the proven part of the current line are never
/// rescanned. On any `Err`, `out` and the cursor reset; on `Ok`, the
/// cursor resets to default. SWAR only, by design.
pub fn parse_request_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    match parse_request_internal_resume(buf, out, cursor) { Err(Error::TooManyHeaders) => Err(Error::Invalid), r => r }
}
pub(crate) fn parse_request_internal_resume<const N: usize>(buf: &[u8], out: &mut RequestN<N>, cursor: &mut ParseCursor) -> Result<usize, Error> {
    // Single policy point for the resume core: oversize
    // here, reset out + cursor on any Err, cursor default
    // on Ok. Incomplete leaves both intact by design.
    // Same head-cap rule as parse_request_internal: the
    // core sees at most the cap prefix, so a big buffer
    // with a small head resumes, while a head that does
    // not complete within the cap is Invalid.
    let head = if buf.len() > crate::simd::MAX_TOTAL { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    match scalar_parse_request_resume(head, out, cursor) {
        Err(Error::Incomplete) if buf.len() > crate::simd::MAX_TOTAL => { reset_request(out); *cursor = ParseCursor::default(); Err(Error::Invalid) },
        Err(Error::Incomplete) => Err(Error::Incomplete),
        Err(e) => { reset_request(out); *cursor = ParseCursor::default(); Err(e) },
        Ok(n) => { *cursor = ParseCursor::default(); Ok(n) },
    }
}
