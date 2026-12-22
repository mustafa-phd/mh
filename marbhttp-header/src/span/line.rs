//! Request and response start lines: leading empty lines,
//! method token / status code, path / reason scan, and version
//! check. Shared by every tier, so start-line rule changes
//! cannot drift between paths.
#![allow(missing_docs)]
use super::{Error, ParseCursor, Span};

// Counts leading CRLF/LF empty lines, stopping at the first
// non-terminator byte or a lone CR. Stops after limit+1, so a
// 64 KiB block of '\n' costs O(limit).
pub(crate) fn count_leading_empty_lines(buf: &[u8], limit: usize) -> usize {
    let mut pos = 0usize;
    let mut n = 0usize;
    while pos < buf.len() && n <= limit {
        if buf[pos] == b'\r' {
            if pos + 1 < buf.len() && buf[pos + 1] == b'\n' {
                n += 1;
                pos += 2;
            } else {
                break;
            }
        } else if buf[pos] == b'\n' {
            n += 1;
            pos += 1;
        } else {
            break;
        }
    }
    n
}

// Fast known-method dispatch using a pre-loaded 4-byte word `w4`
// (for non-`GET ` methods). Caller guarantees `buf.len() - pos >= 4`.
#[inline(always)]
fn match_known_method_from_w4(buf: &[u8], pos: usize, w4: u32) -> Option<(usize, usize)> {
    const PUT_SP: u32 = u32::from_le_bytes(*b"PUT ");
    const POST4: u32 = u32::from_le_bytes(*b"POST");
    const HEAD4: u32 = u32::from_le_bytes(*b"HEAD");
    const DELE4: u32 = u32::from_le_bytes(*b"DELE");
    const PATC4: u32 = u32::from_le_bytes(*b"PATC");
    const TRAC4: u32 = u32::from_le_bytes(*b"TRAC");
    const OPTI4: u32 = u32::from_le_bytes(*b"OPTI");
    const CONN4: u32 = u32::from_le_bytes(*b"CONN");

    const POST_SP: u64 = u64::from_le_bytes(*b"POST \0\0\0");
    const HEAD_SP: u64 = u64::from_le_bytes(*b"HEAD \0\0\0");
    const PATCH_SP: u64 = u64::from_le_bytes(*b"PATCH \0\0");
    const TRACE_SP: u64 = u64::from_le_bytes(*b"TRACE \0\0");
    const DELETE_SP: u64 = u64::from_le_bytes(*b"DELETE \0");
    const OPTIONS_SP: u64 = u64::from_le_bytes(*b"OPTIONS ");
    const CONNECT_SP: u64 = u64::from_le_bytes(*b"CONNECT ");

    const MASK5: u64 = 0x0000_00FF_FFFF_FFFF;
    const MASK6: u64 = 0x0000_FFFF_FFFF_FFFF;
    const MASK7: u64 = 0x00FF_FFFF_FFFF_FFFF;

    let rem = buf.len() - pos;
    if rem >= 8 {
        // SAFETY: rem >= 8, so pos..pos+8 is in bounds.
        let w8 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
        return match w4 {
            POST4 if (w8 & MASK5) == POST_SP => Some((4, 5)),
            HEAD4 if (w8 & MASK5) == HEAD_SP => Some((4, 5)),
            PUT_SP => Some((3, 4)),
            DELE4 if (w8 & MASK7) == DELETE_SP => Some((6, 7)),
            PATC4 if (w8 & MASK6) == PATCH_SP => Some((5, 6)),
            TRAC4 if (w8 & MASK6) == TRACE_SP => Some((5, 6)),
            OPTI4 if w8 == OPTIONS_SP => Some((7, 8)),
            CONN4 if w8 == CONNECT_SP => Some((7, 8)),
            _ => None,
        };
    }
    match w4 {
        PUT_SP => Some((3, 4)),
        POST4 | HEAD4 if rem >= 5 && buf[pos + 4] == b' ' => Some((4, 5)),
        PATC4 if rem >= 6 && buf[pos + 4] == b'H' && buf[pos + 5] == b' ' => Some((5, 6)),
        TRAC4 if rem >= 6 && buf[pos + 4] == b'E' && buf[pos + 5] == b' ' => Some((5, 6)),
        DELE4 if rem >= 7 && buf[pos + 4] == b'T' && buf[pos + 5] == b'E' && buf[pos + 6] == b' ' => Some((6, 7)),
        _ => None,
    }
}

#[inline(always)]
pub(crate) fn match_known_method(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    let rem = buf.len() - pos;
    if rem < 4 {
        return None;
    }
    // SAFETY: rem >= 4, so pos..pos+4 is in bounds.
    let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
    if w4 == GET_SP {
        return Some((3, 4));
    }
    match_known_method_from_w4(buf, pos, w4)
}

#[inline(always)]
fn method_token_len_slow(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut end = pos;
    while end < total {
        let b = buf[end];
        if b == b' ' {
            break;
        }
        if !crate::TOKEN_MAP[b as usize] {
            return Err(Error::Invalid);
        }
        end += 1;
    }
    if end >= total {
        return Err(Error::Incomplete);
    }
    if end == pos {
        return Err(Error::Invalid);
    }
    Ok((end - pos, end - pos + 1))
}

// One method helper for scalar, tight and NEON: a token scan,
// identical on every path. The method is 1+ tchar bytes ended
// by exactly one space (token rule). No whitelist
// here; the known-method whitelist lives in secure mode only.
// Truncation (all token bytes, no space yet) is Incomplete; a
// non-token byte before the space, or an empty method, is
// Invalid.
#[inline(always)]
pub(crate) fn method_token_len(buf: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if pos >= total {
        return Err(Error::Incomplete);
    }
    if let Some(m) = match_known_method(buf, pos) {
        return Ok(m);
    }
    method_token_len_slow(buf, pos)
}

#[inline(always)]
fn skip_leading_empty_lines(buf: &[u8], mut pos: usize) -> Result<usize, Error> {
    let total = buf.len();
    if pos >= total {
        return Err(Error::Incomplete);
    }
    // Fast path: 99.99% of requests/responses start directly with method or HTTP/.
    let first = unsafe { *buf.get_unchecked(pos) };
    if first != b'\r' && first != b'\n' {
        return Ok(pos);
    }
    loop {
        if pos >= total {
            return Err(Error::Incomplete);
        }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= total {
                return Err(Error::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            pos += 2;
        } else if b == b'\n' {
            pos += 1;
        } else {
            return Ok(pos);
        }
    }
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
    let pos = match path_scan(buf, pstart) {
        PathScan::Space(p) => p,
        PathScan::Invalid => return Err(Error::Invalid),
        PathScan::Eof => return Err(Error::Incomplete),
    };
    if pos == pstart {
        return Err(Error::Invalid);
    }
    let path_span = Span { off: pstart as u32, len: (pos - pstart) as u32 };
    let (version_val, next_pos) = version_and_crlf(buf, pos + 1)?;
    Ok((method_span, path_span, version_val, next_pos))
}

// The request line up to the path: leading empty lines plus
// the method token. Split from parse_request_line so the
// resume path can checkpoint at the path stage (see
// request_line_path_resume); the two share this prefix and
// version_and_crlf, so the only duplicated logic is the
// path-stage checkpointing itself.
#[inline(always)]
pub(crate) fn request_line_prefix(buf: &[u8], pos: usize) -> Result<(Span, usize), Error> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    if buf.len().saturating_sub(pos) >= 4 {
        // SAFETY: pos..pos+4 is in bounds.
        let w4 = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u32) }.to_le();
        if w4 == GET_SP {
            return Ok((Span { off: pos as u32, len: 3 }, pos + 4));
        }
        let b0 = w4 as u8;
        if b0 != b'\r' && b0 != b'\n' {
            if let Some((mlen, mws)) = match_known_method_from_w4(buf, pos, w4) {
                return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws));
            }
            let (mlen, mws) = method_token_len_slow(buf, pos)?;
            return Ok((Span { off: pos as u32, len: mlen as u32 }, pos + mws));
        }
    }
    let pos = skip_leading_empty_lines(buf, pos)?;
    let (mlen, mws) = method_token_len(buf, pos)?;
    let method_span = Span { off: pos as u32, len: mlen as u32 };
    Ok((method_span, pos + mws))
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
    let moff = cursor.aux as usize;
    let scan = cursor.scan as usize;
    if cursor.count != 0 || pstart <= moff || pstart > total || scan < pstart || scan > total {
        return Err(Error::Invalid);
    }
    let method_span = Span { off: cursor.aux, len: cursor.offset - cursor.aux - 1 };
    let pos = match path_scan(buf, scan) {
        PathScan::Space(p) => p,
        PathScan::Invalid => return Err(Error::Invalid),
        PathScan::Eof => {
            cursor.scan = total as u32;
            return Err(Error::Incomplete);
        }
    };
    if pos == pstart {
        return Err(Error::Invalid);
    }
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
        // SAFETY: i + 8 <= span.len().
        let x = unsafe { core::ptr::read_unaligned(span.as_ptr().add(i) as *const u64) }.to_le();
        // Valid path bytes are 33..=126 (0x21..=0x7e):
        // - < 0x21: (x - 0x21..) & !x sets bit 7
        // - == 0x7f: x + 0x01.. sets bit 7 (0x80)
        // - >= 0x80: x itself has bit 7 set
        let bad = ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x)
            | x
            | x.wrapping_add(0x0101_0101_0101_0101u64))
            & 0x8080_8080_8080_8080u64;
        if bad != 0 {
            return false;
        }
        i += 8;
    }
    for &b in &span[i..] {
        if !(33..=126).contains(&b) {
            return false;
        }
    }
    true
}

#[inline(always)]
fn parse_http_version_ge8(buf: &[u8], pos: usize) -> Result<u8, Error> {
    const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
    // SAFETY: caller guarantees buf.len() - pos >= 8.
    let v = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
    if (v ^ H10) & !(1u64 << 56) != 0 {
        return Err(Error::Invalid);
    }
    Ok(((v >> 56) & 1) as u8)
}

#[inline(always)]
fn parse_http_version(buf: &[u8], pos: usize) -> Result<u8, Error> {
    if buf.len() - pos < 8 {
        let avail = &buf[pos..];
        if avail != &b"HTTP/1."[..avail.len()] {
            return Err(Error::Invalid);
        }
        return Err(Error::Incomplete);
    }
    parse_http_version_ge8(buf, pos)
}

// Version (8 bytes, HTTP/1.0 or HTTP/1.1) plus its line
// terminator, shared by the scalar request line and both
// AVX512 request-line paths. One definition, so a version
// rule change cannot drift between paths.
#[inline(always)]
pub(crate) fn version_and_crlf(buf: &[u8], pos: usize) -> Result<(u8, usize), Error> {
    const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

    let total = buf.len();
    let rem = total - pos;
    if rem >= 10 {
        let version_val = parse_http_version_ge8(buf, pos)?;
        // SAFETY: rem >= 10, so pos+8..pos+10 is in bounds.
        let nl = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
        if nl == CRLF {
            return Ok((version_val, pos + 10));
        }
        if (nl as u8) == b'\n' {
            return Ok((version_val, pos + 9));
        }
        return Err(Error::Invalid);
    }
    let version_val = parse_http_version(buf, pos)?;
    let pos = pos + 8;
    if pos >= total {
        return Err(Error::Incomplete);
    }
    let b = buf[pos];
    if b == b'\r' {
        if pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        Ok((version_val, pos + 2))
    } else if b == b'\n' {
        Ok((version_val, pos + 1))
    } else {
        Err(Error::Invalid)
    }
}

pub(crate) enum PathScan {
    Space(usize),
    Invalid,
    Eof,
}

// One pass over the path: finds the space that ends it and
// validates the bytes on the way (33..=126, see the path
// rule above). Stop lanes are the space and every byte
// outside that range; subtraction borrows can only flag a
// lane that follows a real stop byte, so the first stop
// lane is always the space or a bad byte, never a valid
// path byte shadowed by a borrow. Running out of input
// leaves a proven-clean prefix: Eof.
#[inline(always)]
pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
    let total = buf.len();
    let ptr = buf.as_ptr();
    while pos + 8 <= total {
        // SAFETY: pos + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let stop = ((chunk.wrapping_sub(0x2121_2121_2121_2121) & !chunk)
            | chunk
            | chunk.wrapping_add(0x0101_0101_0101_0101))
            & 0x8080_8080_8080_8080;
        if stop == 0 {
            pos += 8;
            continue;
        }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        // SAFETY: at < pos + 8 <= total.
        if unsafe { *ptr.add(at) } == b' ' {
            return PathScan::Space(at);
        }
        return PathScan::Invalid;
    }
    while pos < total {
        // SAFETY: pos < total.
        let b = unsafe { *ptr.add(pos) };
        if b == b' ' {
            return PathScan::Space(pos);
        }
        if !(33..=126).contains(&b) {
            return PathScan::Invalid;
        }
        pos += 1;
    }
    PathScan::Eof
}

/// Result of parsing the HTTP/1.x response status-line prefix up to
/// either the line terminator (`Done`) or the start of the reason phrase (`Reason`).
pub(crate) enum ResponseLinePrefix {
    Done(u8, u16, Span, usize),
    Reason(u8, u16, usize),
}

/// Parses the response status line up to the reason phrase (or through the
/// line terminator if no reason-phrase space is present or on the
/// `HTTP/1.1 200 OK\r\n` fast path). Shared by `parse_response_line` and
/// `scalar_parse_response_resume`.
#[inline(always)]
pub(crate) fn response_line_prefix(buf: &[u8], pos: usize) -> Result<ResponseLinePrefix, Error> {
    const H11_200_OK_CR: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");

    let total = buf.len();
    if total.saturating_sub(pos) >= 17 {
        // SAFETY: pos..pos+17 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        let w16 = unsafe { core::ptr::read_unaligned(p as *const u128) }.to_le();
        if w16 == H11_200_OK_CR && unsafe { *p.add(16) } == b'\n' {
            return Ok(ResponseLinePrefix::Done(
                1,
                200,
                Span { off: (pos + 13) as u32, len: 2 },
                pos + 17,
            ));
        }
    }

    let mut pos = skip_leading_empty_lines(buf, pos)?;
    let (version, code, b) = if total - pos >= 13 {
        let version = parse_http_version_ge8(buf, pos)?;
        // SAFETY: pos..pos+13 is in bounds.
        let p = unsafe { buf.as_ptr().add(pos) };
        if unsafe { *p.add(8) } != b' ' {
            return Err(Error::Invalid);
        }
        let d0 = unsafe { *p.add(9) }.wrapping_sub(b'0');
        let d1 = unsafe { *p.add(10) }.wrapping_sub(b'0');
        let d2 = unsafe { *p.add(11) }.wrapping_sub(b'0');
        if (d0 > 9) | (d1 > 9) | (d2 > 9) {
            return Err(Error::Invalid);
        }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        let b = unsafe { *p.add(12) };
        pos += 12;
        (version, code, b)
    } else {
        let version = parse_http_version(buf, pos)?;
        pos += 8;
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos] != b' ' {
            return Err(Error::Invalid);
        }
        pos += 1;
        let code = if total - pos >= 3 {
            let d0 = buf[pos].wrapping_sub(b'0');
            let d1 = buf[pos + 1].wrapping_sub(b'0');
            let d2 = buf[pos + 2].wrapping_sub(b'0');
            if (d0 > 9) | (d1 > 9) | (d2 > 9) {
                return Err(Error::Invalid);
            }
            pos += 3;
            (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16)
        } else {
            for &byte in &buf[pos..] {
                if !byte.is_ascii_digit() {
                    return Err(Error::Invalid);
                }
            }
            return Err(Error::Incomplete);
        };
        if pos >= total {
            return Err(Error::Incomplete);
        }
        (version, code, buf[pos])
    };

    if b == b' ' {
        Ok(ResponseLinePrefix::Reason(version, code, pos + 1))
    } else if b == b'\r' {
        if pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        let reason = Span { off: pos as u32, len: 0 };
        Ok(ResponseLinePrefix::Done(version, code, reason, pos + 2))
    } else if b == b'\n' {
        let reason = Span { off: pos as u32, len: 0 };
        Ok(ResponseLinePrefix::Done(version, code, reason, pos + 1))
    } else {
        Err(Error::Invalid)
    }
}

/// Resumable reason-phrase stage of the response status line (`phase == 4`):
/// `cursor.offset` holds `reason_start`, `cursor.scan` holds the proven
/// frontier, and `cursor.aux` packs `((version as u32) << 16) | (code as u32)`.
/// Preserves the invariant that `reason.off + reason.len` points to the exact
/// CR or LF terminator byte of the status line.
pub(crate) fn response_line_reason_resume(
    buf: &[u8],
    cursor: &mut ParseCursor,
) -> Result<(u8, u16, Span, usize), Error> {
    let total = buf.len();
    let reason_start = cursor.offset as usize;
    let scan = cursor.scan as usize;
    let version = (cursor.aux >> 16) as u8;
    let code = (cursor.aux & 0xFFFF) as u16;
    if cursor.count != 0
        || (cursor.aux >> 17) != 0
        || code > 999
        || reason_start < 13
        || reason_start > total
        || scan < reason_start
        || scan > total
        || buf[reason_start - 1] != b' '
    {
        return Err(Error::Invalid);
    }
    let (eol_pos, is_cr) = match crate::simd::swar::swar_value_scan(buf, scan) {
        crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
        crate::simd::swar::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::simd::swar::SwarValueScan::Eof => {
            cursor.scan = total as u32;
            return Err(Error::Incomplete);
        }
    };
    let next_pos = if is_cr {
        if eol_pos + 1 >= total {
            cursor.scan = eol_pos as u32;
            return Err(Error::Incomplete);
        }
        if buf[eol_pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        eol_pos + 2
    } else {
        eol_pos + 1
    };
    let reason = Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 };
    Ok((version, code, reason, next_pos))
}

/// Parses an HTTP/1.x response status line:
/// `HTTP/1.x SP 3DIGIT [SP reason-phrase] (CRLF | LF)`
/// Returns `(version, status_code, reason_span, next_pos)`.
#[inline(always)]
pub(crate) fn parse_response_line(buf: &[u8], pos: usize) -> Result<(u8, u16, Span, usize), Error> {
    let (version, code, reason_start) = match response_line_prefix(buf, pos)? {
        ResponseLinePrefix::Done(v, c, r, next) => return Ok((v, c, r, next)),
        ResponseLinePrefix::Reason(v, c, rs) => (v, c, rs),
    };
    let total = buf.len();
    let (eol_pos, is_cr) = match crate::simd::swar::swar_value_scan(buf, reason_start) {
        crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
        crate::simd::swar::SwarValueScan::Invalid => return Err(Error::Invalid),
        crate::simd::swar::SwarValueScan::Eof => return Err(Error::Incomplete),
    };
    let next_pos = if is_cr {
        if eol_pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        if buf[eol_pos + 1] != b'\n' {
            return Err(Error::Invalid);
        }
        eol_pos + 2
    } else {
        eol_pos + 1
    };
    let reason = Span { off: reason_start as u32, len: (eol_pos - reason_start) as u32 };
    Ok((version, code, reason, next_pos))
}
