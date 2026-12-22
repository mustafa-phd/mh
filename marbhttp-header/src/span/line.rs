//! The request line: leading empty lines, the method
//! token, the path scan, and the version check. Shared by
//! every tier, so a request-line rule change cannot drift
//! between paths.
#![allow(missing_docs)]
use super::{Error, ParseCursor, Span};

// Counts leading CRLF/LF empty lines, stopping at the first
// non-terminator byte or a lone CR. Stops after limit+1, so a
// 64 KiB block of '\n' costs O(limit).
pub(crate) fn count_leading_empty_lines(buf: &[u8], limit: usize) -> usize {
    let mut pos = 0usize; let mut n = 0usize;
    while pos < buf.len() && n <= limit {
        if buf[pos] == b'\r' { if pos + 1 < buf.len() && buf[pos + 1] == b'\n' { n += 1; pos += 2; } else { break; } }
        else if buf[pos] == b'\n' { n += 1; pos += 1; }
        else { break; }
    }
    n
}

// One method helper for scalar, tight and NEON: a token scan,
// identical on every path. The method is 1+ tchar bytes ended
// by exactly one space (token rule). No whitelist
// here; the known-method whitelist lives in secure mode only.
// Truncation (all token bytes, no space yet) is Incomplete; a
// non-token byte before the space, or an empty method, is
// Invalid.
// Fast path first: the 9 known methods by word compare.
// Known methods are a subset of token
// methods, so a match here is the exact verdict the token
// scan would give, at whitelist speed; the per-byte loop
// below runs only for custom methods, truncation, and
// invalid bytes. A known prefix with a bad tail, a wrong
// space, or a truncated tail falls through to the scan,
// which decides it (custom token methods stay accepted).
#[inline(always)]
pub(crate) fn method_token_len(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if pos >= total { return Err(Error::Incomplete); }
    if total - pos >= 4 {
        // One u32 load, one compare per candidate: slice
        // compares here could degrade to memcmp calls, which
        // would cost more than the token loop they replace.
        let w = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        let known: Option<(usize, usize)> = if w == u32::from_le_bytes(*b"GET ") { Some((3, 4)) } else if w == u32::from_le_bytes(*b"POST") { Some((4, 5)) } else if w == u32::from_le_bytes(*b"HEAD") { Some((4, 5)) } else if w == u32::from_le_bytes(*b"PUT ") { Some((3, 4)) } else if w == u32::from_le_bytes(*b"DELE") { Some((6, 7)) } else if w == u32::from_le_bytes(*b"CONN") { Some((7, 8)) } else if w == u32::from_le_bytes(*b"OPTI") { Some((7, 8)) } else if w == u32::from_le_bytes(*b"TRAC") { Some((5, 6)) } else if w == u32::from_le_bytes(*b"PATC") { Some((5, 6)) } else { None };
        if let Some((mlen, mws)) = known {
            if total - pos >= mws && buf[pos + mlen] == b' ' {
                let tail_ok = match mlen { 6 => &buf[pos..pos + 6] == b"DELETE", 7 => (&buf[pos..pos + 7] == b"CONNECT") || (&buf[pos..pos + 7] == b"OPTIONS"), 5 => (&buf[pos..pos + 5] == b"TRACE") || (&buf[pos..pos + 5] == b"PATCH"), _ => true };
                if tail_ok { return Ok((mlen, mws)); }
            }
        }
    }
    let mut end = pos;
    while end < total {
        let b = buf[end];
        if b == b' ' { break; }
        if !crate::TOKEN_MAP[b as usize] { return Err(Error::Invalid); }
        end += 1;
    }
    if end >= total { return Err(Error::Incomplete); }
    if end == pos { return Err(Error::Invalid); }
    Ok((end - pos, end - pos + 1))
}
// Path rule: bytes 33..=126, ASCII-only (RFC 9112 §3.2 /
// RFC 3986 pchar). Strict keeps its own URI map plus valid
// UTF-8; Normal deliberately differs.
// One request-line helper for scalar, AVX512, SSE4.2 and AVX2.
// Input pos is the request start; output pos is just past the
// request-line newline.
// Validate before Incomplete: a bad path byte with no space
// before EOF is Invalid, not Incomplete. Only a clean ASCII
// prefix at EOF is Incomplete.
#[inline(always)]
pub(crate) fn parse_request_line(buf: &[u8], pos: usize) -> Result<(Span, Span, u8, usize), Error> {
    let (method_span, pstart) = request_line_prefix(buf, pos)?;
    let mut pos = match path_scan(buf, pstart) { PathScan::Space(p) => p, PathScan::Invalid => return Err(Error::Invalid), PathScan::Eof => return Err(Error::Incomplete) };
    if pos == pstart { return Err(Error::Invalid); }
    let path_span = Span { off: pstart as u32, len: (pos - pstart) as u32 };
    pos += 1;
    let (version_val, pos) = version_and_crlf(buf, pos)?;
    Ok((method_span, path_span, version_val, pos))
}
// The request line up to the path: leading empty lines plus
// the method token. Split from parse_request_line so the
// resume path can checkpoint at the path stage (see
// request_line_path_resume); the two share this prefix and
// version_and_crlf, so the only duplicated logic is the
// path-stage checkpointing itself.
pub(crate) fn request_line_prefix(buf: &[u8], mut pos: usize) -> Result<(Span, usize), Error> {
    let total = buf.len();
    loop { if pos >= total { return Err(Error::Incomplete); } if buf[pos] == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; continue; } if buf[pos] == b'\n' { pos += 1; continue; } break; }
    let (mlen, mws) = method_token_len(buf, pos)?;
    let method_span = Span { off: pos as u32, len: mlen as u32 };
    pos += mws;
    Ok((method_span, pos))
}
// The path stage of the request line, resumable: the cursor
// (phase 3) holds the path start in offset, the method
// offset in aux, and the proven frontier in scan. Bytes
// before scan were validated by earlier calls, so only the
// new bytes are scanned here; the verdicts are
// parse_request_line's, reached incrementally.
pub(crate) fn request_line_path_resume(buf: &[u8], cursor: &mut ParseCursor) -> Result<(Span, Span, u8, usize), Error> {
    let total = buf.len();
    let pstart = cursor.offset as usize;
    let method_span = Span { off: cursor.aux, len: (cursor.offset - cursor.aux - 1) as u32 };
    let scan = (cursor.scan as usize).max(pstart);
    let pos = match path_scan(buf, scan) { PathScan::Space(p) => p, PathScan::Invalid => return Err(Error::Invalid), PathScan::Eof => { cursor.scan = total as u32; return Err(Error::Incomplete); } };
    if pos == pstart { return Err(Error::Invalid); }
    let path_span = Span { off: pstart as u32, len: (pos - pstart) as u32 };
    // A partial version keeps the checkpoint at the space:
    // the next call re-enters here, the search returns at
    // once, and only the version stage repeats.
    cursor.scan = pos as u32;
    let (version_val, end) = version_and_crlf(buf, pos + 1)?;
    Ok((method_span, path_span, version_val, end))
}
pub(crate) fn path_valid(span: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 8 <= span.len() {
        let x = u64::from_le_bytes(span[i..i + 8].try_into().unwrap());
        // Any byte < 33: hasless, (x - 0x21..) & ~x & 0x80...
        // borrows only originate from bytes < 33, which already
        // trigger, so the ANY query is exact. Any byte == 127:
        // haszero on x ^ 0x7f... Same borrow argument. Any
        // byte >= 128: the high bit itself.
        if (x.wrapping_sub(0x2121212121212121u64) & !x & 0x8080808080808080u64) != 0 { return false; }
        let y = x ^ 0x7f7f7f7f7f7f7f7fu64;
        if (y.wrapping_sub(0x0101010101010101u64) & !y & 0x8080808080808080u64) != 0 { return false; }
        if x & 0x8080808080808080u64 != 0 { return false; }
        i += 8;
    }
    for &b in &span[i..] { if b < 33 || b > 126 { return false; } }
    true
}
// Version (8 bytes, HTTP/1.0 or HTTP/1.1) plus its line
// terminator, shared by the scalar request line and both
// AVX512 request-line paths. One definition, so a version
// rule change cannot drift between paths.
#[inline(always)]
pub(crate) fn version_and_crlf(buf: &[u8], pos: usize) -> Result<(u8, usize), Error> {
    let total = buf.len();
    if total - pos < 8 {
        let avail = &buf[pos..];
        if avail != &b"HTTP/1."[..avail.len()] { return Err(Error::Invalid); }
        return Err(Error::Incomplete);
    }
    let v = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
    let version_val = if v == u64::from_le_bytes(*b"HTTP/1.0") { 0 } else if v == u64::from_le_bytes(*b"HTTP/1.1") { 1 } else { return Err(Error::Invalid); };
    let mut pos = pos + 8;
    if pos >= total { return Err(Error::Incomplete); }
    if buf[pos] == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; } else if buf[pos] == b'\n' { pos += 1; } else { return Err(Error::Invalid); }
    Ok((version_val, pos))
}
// A truncated path is Invalid when any byte is outside
// 33..=126; a clean ASCII prefix is Incomplete.
pub(crate) fn path_truncated_is_invalid(span: &[u8]) -> bool {
    for &b in span { if b < 33 || b > 126 { return true; } }
    false
}
pub(crate) enum PathScan { Space(usize), Invalid, Eof }
// One pass over the path: finds the space that ends it and
// validates the bytes on the way (33..=126, see the path
// rule above). Stop lanes are the space and every byte
// outside that range; subtraction borrows can only flag a
// lane that follows a real stop byte, so the first stop
// lane is always the space or a bad byte, never a valid
// path byte shadowed by a borrow. Running out of input
// leaves a proven-clean prefix: Eof.
pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
    let total = buf.len();
    while pos + 8 <= total {
        let chunk = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let lt = chunk.wrapping_sub(0x2121212121212121) & !chunk;
        let xd = chunk ^ 0x7f7f7f7f7f7f7f7f;
        let stop = (lt | (xd.wrapping_sub(0x0101010101010101) & !xd) | chunk) & 0x8080808080808080;
        if stop == 0 { pos += 8; continue; }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        if buf[at] == b' ' { return PathScan::Space(at); }
        return PathScan::Invalid;
    }
    while pos < total { let b = buf[pos]; if b == b' ' { return PathScan::Space(pos); } if !(33..=126).contains(&b) { return PathScan::Invalid; } pos += 1; }
    PathScan::Eof
}
