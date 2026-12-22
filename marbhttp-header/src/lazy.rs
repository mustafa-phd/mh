//! Real lazy parsing: parse request line + find end of headers only.
//! Headers are parsed on demand by `get_header`, not upfront.
//! `parse_head` costs request-line + blank-line search only.
//!
//! Security note for high-sensitivity use: `parse_head` validates the
//! request line (full method bytes, path control rejection) and finds
//! the blank line correctly (see below), but it does NOT validate
//! header names or values. `get_header` returns None both when a header
//! is absent and when its line is malformed (no colon, or a CR not
//! followed by LF in the line it scans), so a caller must not treat
//! None as proof of absence for security decisions such as
//! Content-Length or Transfer-Encoding. For those decisions, use
//! `get_header_checked` (which returns Err on a malformed line, so
//! None really means absent) or, preferably, the primary span API
//! `span::parse_request_secure`, which parses all headers and
//! validates framing in one call. Use raw lazy mode for trusted hot
//! paths or for non-security headers.
use crate::span::{Span, Error, parse_request_line};
/// The output of `parse_head`: request-line spans plus the header
/// range. Headers are parsed on demand with `get_header`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LazyHead { pub method: Span, pub path: Span, pub version: u8, pub headers_start: u32, pub headers_end: u32 }
// SAFETY: caller must have checked has_avx512() and total >= 64,
// and headers_start < total. All loads are in bounds: non-final
// blocks are 64 bytes inside the buffer, the final block is the
// tail at total-64. This function is target_feature, not a plain
// function, so the AVX512 intrinsics are valid without
// target-cpu=native.
// not double-CRLF only: a blank is a line whose first byte
// is a terminator, and a line starts only after LF, so a blank at
// b needs prev LF and (buf[b] is LF, or CR followed by LF):
// (L << 1) & (L | (C & (L >> 1))). Covers LF-LF, LF-CRLF,
// CRLF-LF; earliest wins. A blank at headers_start has no prev LF
// in the headers, so parse_head checks it separately.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn blank_search_avx512(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    use core::arch::x86_64::*;
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let mut bp = headers_start;
    while bp < total {
        let actual_bp = if bp + 64 <= total { bp } else { total - 64 };
        let is_last = actual_bp + 64 >= total;
        let dat = unsafe { _mm512_loadu_si512(buf.as_ptr().add(actual_bp) as *const __m512i) };
        let crm = _mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm = _mm512_cmpeq_epu8_mask(dat, lf_vec);
        let mut blank = (lfm << 1) & (lfm | (crm & (lfm >> 1)));
        // carry ALWAYS: bit 0 of the mask is always 0 (no
        // previous byte inside the load), so a blank at bp is
        // found only by this carry. Without it, a blank is
        // missed when the remainder is exactly 64 bytes and a
        // later pipelined request's blank is returned instead:
        // a desync. Carry fires only when actual_bp == bp; on
        // tail overlap bp is inside the block and the mask
        // finds it.
        if actual_bp == bp && bp > headers_start && buf[bp - 1] == b'\n' {
            let first_blank = (lfm & 1) != 0 || ((crm & 1) != 0 && ((lfm >> 1) & 1) != 0);
            if first_blank { return Some(bp); }
        }
        if is_last {
            if actual_bp < bp { let skip = bp - actual_bp; if skip >= 64 { break; } blank &= !((1u64 << skip) - 1); }
        } else {
            // step 61, not 64: a blank in the first 61 bytes
            // needs buf[b] and buf[b+1] inside the load; a blank
            // at bp+61 starts the next block (prev-LF carry).
            blank &= (1u64 << 61) - 1;
        }
        if blank != 0 { return Some(actual_bp + blank.trailing_zeros() as usize); }
        if is_last { break; }
        bp += 61;
    }
    None
}
fn scalar_blank_scan(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { return Some(j); }
        if buf[j] == b'\n' { return Some(j); }
        while j < total && buf[j] != b'\n' { j += 1; }
        if j < total { j += 1; }
    }
    None
}
/// Parses the request line and finds the header range without parsing
/// any header. Returns the head and the consumed head length.
/// `Incomplete` when no blank line is present yet; `Invalid` on a
/// malformed request line or an input larger than 1 MiB.
pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
    let total = buf.len();
    // Bounds every as u32 below (same limit as the span parser).
    if total > crate::simd::MAX_TOTAL { return Err(Error::Invalid); }
    // Request line via the shared helper, not a local copy.
    // Same verdicts: validate before Incomplete,
    // bad path byte with no space before EOF is Invalid.
    let (method, path, version, headers_start) = parse_request_line(buf, 0)?;
    // Blank-line search, fastest first, correctness preserved by fallback.
    // Immediate check first:
    // for "\r\n\r\n" starting AT headers_start, but the real pattern
    // starts 2 bytes earlier (request-line CRLF + blank CRLF), so it
    // missed the blank and swallowed a second pipelined request as
    // headers of the first. Checking the immediate blank fixes it.
    // no scalar rescan when SIMD found nothing: the mask proof
    // plus property tests (SIMD == scalar on truncations, random
    // requests, block boundaries) mean None is "no blank yet"
    // (Incomplete), not a missed blank. The scalar scan survives
    // only as a debug_assert and as the non-SIMD path.
    let mut end: Option<usize> = None;
    if headers_start < total && buf[headers_start] == b'\n' { end = Some(headers_start); }
    if end.is_none() && headers_start + 1 < total && buf[headers_start] == b'\r' && buf[headers_start + 1] == b'\n' { end = Some(headers_start); }
    let mut used_simd = false;
    if end.is_none() {
        #[cfg(target_arch = "x86_64")]
        {
            if crate::span::has_avx512() && total >= 64 { used_simd = true; unsafe { end = blank_search_avx512(buf, headers_start, total); } }
        }
    }
    if end.is_none() {
        if used_simd {
            // no rescan on Partial: SIMD None is proven (see
            // above) to mean "no blank yet". A full scalar
            // rescan would make a 64KiB slowloris Partial cost
            // O(n) scalar on top of SIMD. Debug builds still
            // assert the scalar scan finds nothing, catching
            // regressions.
            #[cfg(debug_assertions)]
            debug_assert_eq!(scalar_blank_scan(buf, headers_start), None);
            return Err(Error::Incomplete);
        }
        end = scalar_blank_scan(buf, headers_start);
    }
    let e = match end { Some(x) => x, None => return Err(Error::Incomplete) };
    let consumed = if e + 1 < total && buf[e] == b'\r' && buf[e + 1] == b'\n' { e + 2 } else { e + 1 };
    Ok((LazyHead { method, path, version, headers_start: headers_start as u32, headers_end: e as u32 }, consumed))
}
/// Returns true if any header line in `head`'s range starts with SP or HT.
/// Such a line is an obs-fold continuation (RFC 9112), not a new header.
/// Callers using lazy results for a security header must reject when
/// this returns true.
pub fn has_folded_line(buf: &[u8], head: &LazyHead) -> bool {
    let hs = head.headers_start as usize;
    let he = head.headers_end as usize;
    if hs > he || he > buf.len() { return true; }
    let mut pos = hs;
    while pos < he {
        if buf[pos] == b' ' || buf[pos] == b'\t' { return true; }
        while pos < he && buf[pos] != b'\n' { pos += 1; }
        if pos < he { pos += 1; }
    }
    false
}
// SAFETY: caller must have checked has_avx512(), hs < he, and
// buf.len() - hs >= 64. The load is one 64-byte block at hs, in
// bounds. This is a target_feature function, like blank_search.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn first_line_match_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    use core::arch::x86_64::*;
    let dat = unsafe { _mm512_loadu_si512(buf.as_ptr().add(hs) as *const __m512i) };
    let colon_mask = _mm512_cmpeq_epu8_mask(dat, _mm512_set1_epi8(b':' as i8));
    let cr_mask = _mm512_cmpeq_epu8_mask(dat, _mm512_set1_epi8(b'\r' as i8));
    let lf_mask = _mm512_cmpeq_epu8_mask(dat, _mm512_set1_epi8(b'\n' as i8));
    // line end is CR OR LF, not CRLF-pair or LF-alone: the
    // scalar scan stops at the first CR or LF, whichever comes
    // first. CR alone must be a line end in SIMD too, or
    // "a\rb\n" scans as "a\rb" in SIMD but "a" in scalar.
    // CR or LF as line end matches scalar.
    let line_end_mask = cr_mask | lf_mask;
    if colon_mask == 0 || line_end_mask == 0 { return None; }
    let colon_idx = colon_mask.trailing_zeros() as usize;
    let end_idx = line_end_mask.trailing_zeros() as usize;
    if colon_idx >= end_idx { return None; }
    let colon = hs + colon_idx;
    let line_end = hs + end_idx;
    if line_end > he || colon - hs != name.len() { return None; }
    // eq_ignore_ascii_case, not |0x20: |0x20 maps CR (0x0D)
    // to '-' (0x2D), so "Content\rLength" matched "Content-Length".
    // to_ascii_lowercase only folds A-Z, so CR never matches '-'.
    for k in 0..name.len() { if buf[hs + k].to_ascii_lowercase() != name[k].to_ascii_lowercase() { return None; } }
    let mut vs = colon + 1;
    while vs < line_end && (buf[vs] == b' ' || buf[vs] == b'\t') { vs += 1; }
    let mut vend = line_end;
    while vend > vs && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
    Some(Span { off: vs as u32, len: (vend - vs) as u32 })
}
/// Returns the value span of the first header named `name`
/// (case-insensitive), or `None` when absent or malformed. `None`
/// is never proof of absence: for security decisions use
/// `get_header_checked` or `span::parse_request_secure`.
pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
    // head is caller-constructed; guard first.
    {
        let hs = head.headers_start as usize;
        let he = head.headers_end as usize;
        if hs > he || he > buf.len() { return None; }
    }
    // First-line fast path: Host is almost always the first header.
    // If it does not match, or its colon/line end is not in the
    // first block, fall through to the scalar scan below.
    #[cfg(target_arch = "x86_64")]
    {
        let hs = head.headers_start as usize;
        let he = head.headers_end as usize;
        if crate::span::has_avx512() && hs < he && buf.len() - hs >= 64 {
            unsafe { if let Some(v) = first_line_match_avx512(buf, hs, he, name) { return Some(v); } }
        }
    }
    // Scalar scan, line by line. Line-bound colon search:
    // each line is scanned once, colon search is bounded by
    // its own line end, and the loop advances one line per iteration.
    let mut pos = head.headers_start as usize;
    let end = head.headers_end as usize;
    while pos < end {
        let mut line_end = pos;
        while line_end < end && buf[line_end] != b'\r' && buf[line_end] != b'\n' { line_end += 1; }
        let mut colon = pos;
        while colon < line_end && buf[colon] != b':' { colon += 1; }
        if colon < line_end && colon - pos == name.len() {
            let mut ok = true;
            for k in 0..(colon - pos) { if buf[pos + k].to_ascii_lowercase() != name[k].to_ascii_lowercase() { ok = false; break; } }
            if ok {
                let mut vs = colon + 1;
                while vs < line_end && (buf[vs] == b' ' || buf[vs] == b'\t') { vs += 1; }
                let mut vend = line_end;
                while vend > vs && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
                return Some(Span { off: vs as u32, len: (vend - vs) as u32 });
            }
        }
        // Advance to the next line. A CR followed by LF is one
        // terminator; a lone LF is one; a lone CR is treated as a
        // line end here for scanning, and checked callers reject it.
        if line_end >= end { break; }
        if buf[line_end] == b'\r' && line_end + 1 < end && buf[line_end + 1] == b'\n' { pos = line_end + 2; } else { pos = line_end + 1; }
    }
    None
}
/// Checked `get_header`: like `get_header`, but Err(Invalid) if any
/// line in the header range is malformed, so Ok(None) really means
/// "absent and all lines well-formed". Malformed means: a line with
/// no colon, a space/tab before the colon, a line starting with
/// SP/HT (obs-fold), a CR not followed by LF at a line end, an
/// empty line inside the range, a name byte <=32 or 127, or a value
/// byte that is a control other than TAB or 127. This is the lazy
/// answer to the None caveat: raw `get_header` cannot distinguish
/// absent from malformed, this function can. For framing decisions,
/// prefer `span::parse_request_secure`, which checks all headers.
pub fn get_header_checked(buf: &[u8], head: &LazyHead, name: &[u8]) -> Result<Option<Span>, Error> {
    let hs = head.headers_start as usize;
    let he = head.headers_end as usize;
    if hs > he || he > buf.len() { return Err(Error::Invalid); }
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        if buf[pos] == b' ' || buf[pos] == b'\t' { return Err(Error::Invalid); }
        let mut line_end = pos;
        while line_end < he && buf[line_end] != b'\r' && buf[line_end] != b'\n' { line_end += 1; }
        if line_end == pos { return Err(Error::Invalid); }
        // Line terminator must be CRLF or LF, not a lone CR,
        // and a line must end inside the range. In a well-formed
        // head from parse_head, the last header line ends with
        // CRLF before he, so line_end < he and a CR is followed
        // by LF inside the range. Anything else is malformed.
        if line_end >= he { return Err(Error::Invalid); }
        if buf[line_end] == b'\r' && (line_end + 1 >= he || buf[line_end + 1] != b'\n') { return Err(Error::Invalid); }
        let mut colon = pos;
        while colon < line_end && buf[colon] != b':' { colon += 1; }
        if colon >= line_end { return Err(Error::Invalid); }
        // empty name is malformed here: without this, the
        // name-byte loop below runs over an empty range and
        // passes vacuously, so an empty-name line was silently
        // skipped and get_header_checked could return Ok for a
        // head containing a malformed line, breaking its
        // contract that Ok(None) means "absent and all lines
        // well-formed". An empty name cannot smuggle CL/TE/
        // Host (no name to dispatch on), but the contract
        // must still hold.
        if colon == pos { return Err(Error::Invalid); }
        if colon > pos && (buf[colon - 1] == b' ' || buf[colon - 1] == b'\t') { return Err(Error::Invalid); }
        for &b in &buf[pos..colon] { if b <= 32 || b == 127 { return Err(Error::Invalid); } }
        // Value bytes, from after the colon to line_end, after
        // skipping leading OWS: control other than TAB, or 127.
        let mut vs = colon + 1;
        while vs < line_end && (buf[vs] == b' ' || buf[vs] == b'\t') { vs += 1; }
        for &b in &buf[vs..line_end] { if !(b == 9 || b > 31) || b == 127 { return Err(Error::Invalid); } }
        // remember, not return: the contract is Err if ANY
        // line is malformed, so returning on the first match
        // skipped malformed lines AFTER the match (a trailing
        // empty-name line or fold line was never seen, yet
        // Ok(Some) implied a clean head). The checked path is
        // for security decisions, not the hot path (raw
        // get_header still returns on first match), so scanning
        // every line here is the point, not a cost to avoid.
        if found.is_none() && colon - pos == name.len() {
            let mut ok = true;
            for k in 0..(colon - pos) { if buf[pos + k].to_ascii_lowercase() != name[k].to_ascii_lowercase() { ok = false; break; } }
            if ok {
                let mut vend = line_end;
                while vend > vs && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
                found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
            }
        }
        if line_end >= he { break; }
        if buf[line_end] == b'\r' && line_end + 1 < he && buf[line_end + 1] == b'\n' { pos = line_end + 2; } else { pos = line_end + 1; }
    }
    Ok(found)
}

#[cfg(test)]
mod lazy_tests {
    use super::*;
    fn scalar_head(buf: &[u8]) -> Result<(usize, usize), Error> {
        // Independent scalar reference: request line via the same
        // method/path/version rules, blank via line scan only.
        // It never uses SIMD, so SIMD vs scalar comparison is real.
        // it keeps its own method copy, unlike production
        // code: the test reference must NOT share
        // method_token_len, or a bug in method_token_len
        // would pass both sides and the SIMD vs scalar test
        // would be circular.
        let total = buf.len();
        let mut pos = 0usize;
        loop { if pos >= total { return Err(Error::Incomplete); } if buf[pos] == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; continue; } if buf[pos] == b'\n' { pos += 1; continue; } break; }
        let mstart = pos;
        while pos < total && buf[pos] != b' ' { if !crate::TOKEN_MAP[buf[pos] as usize] { return Err(Error::Invalid); } pos += 1; }
        if pos >= total { return Err(Error::Incomplete); }
        if pos == mstart { return Err(Error::Invalid); }
        pos += 1;
        let pstart = pos;
        while pos < total && buf[pos] != b' ' { if buf[pos] < 33 || buf[pos] == 127 { return Err(Error::Invalid); } pos += 1; }
        if pos >= total { return Err(Error::Incomplete); }
        if pos == pstart { return Err(Error::Invalid); }
        pos += 1;
        if total - pos < 8 { return Err(Error::Incomplete); }
        let v = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        if v != u64::from_le_bytes(*b"HTTP/1.0") && v != u64::from_le_bytes(*b"HTTP/1.1") { return Err(Error::Invalid); }
        pos += 8;
        if pos >= total { return Err(Error::Incomplete); }
        if buf[pos] == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; } else if buf[pos] == b'\n' { pos += 1; } else { return Err(Error::Invalid); }
        let hs = pos;
        let mut j = hs;
        while j < total {
            if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { let e = j; let consumed = e + 2; return Ok((e, consumed)); }
            if buf[j] == b'\n' { let e = j; return Ok((e, e + 1)); }
            while j < total && buf[j] != b'\n' { j += 1; }
            if j < total { j += 1; }
        }
        Err(Error::Incomplete)
    }
    #[test]
    fn immediate_blank_not_swallowed() {
        let buf = b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n";
        let (h, n) = parse_head(buf).unwrap();
        assert_eq!(h.headers_start, 16); assert_eq!(h.headers_end, 16); assert_eq!(n, 18);
        assert_eq!(scalar_head(buf).unwrap(), (16, 18));
    }
    #[test]
    fn lf_and_mixed_blanks_are_earliest() {
        let lf = b"GET / HTTP/1.1\nHost: a\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n";
        let (h, _) = parse_head(lf).unwrap(); assert_eq!(scalar_head(lf).unwrap().0, h.headers_end as usize);
        let mixed = b"GET / HTTP/1.1\r\nHost: a\r\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n";
        let (h2, _) = parse_head(mixed).unwrap(); assert_eq!(scalar_head(mixed).unwrap().0, h2.headers_end as usize);
        let crlf = b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\nbody";
        let (hlast, nlast) = parse_head(crlf).unwrap(); assert_eq!(scalar_head(crlf).unwrap(), (hlast.headers_end as usize, nlast));
    }
    #[test]
    fn truncations_match_scalar() {
        let bases: &[&[u8]] = &[
            b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n",
            b"GET / HTTP/1.1\nHost: a\nX: y\n\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\n",
        ];
        for b in bases {
            for len in 0..=b.len() {
                let t = &b[..len];
                let simd = parse_head(t).map(|(h, n)| (h.headers_end as usize, n));
                let scal = scalar_head(t);
                assert_eq!(simd, scal, "trunc {} of {:?}", len, b);
            }
        }
    }
    #[test]
    fn random_requests_match_scalar() {
        // Deterministic xorshift, no external crates.
        let mut state: u64 = 0x123456789abcdef;
        let mut next = move || { state ^= state << 13; state ^= state >> 7; state ^= state << 17; state };
        for _ in 0..20_000 {
            let mut buf = b"GET /x HTTP/1.1".to_vec();
            let nh = 1 + (next() % 5) as usize;
            for _ in 0..nh {
                let term = if next() % 2 == 0 { b"\r\n" as &[u8] } else { b"\n" as &[u8] };
                buf.extend_from_slice(term);
                let nlen = 3 + (next() % 6) as usize;
                for _ in 0..nlen { buf.push(b'a' + (next() % 26) as u8); }
                buf.extend_from_slice(b": ");
                let vlen = 1 + (next() % 20) as usize;
                for _ in 0..vlen { buf.push(b'a' + (next() % 26) as u8); }
            }
            if next() % 2 == 0 { buf.extend_from_slice(b"\r\n\r\n"); } else { buf.extend_from_slice(b"\n\n"); }
            // Note: random terminators mean the blank line is the
            // first empty line; scalar reference handles it.
            let simd = parse_head(&buf).map(|(h, n)| (h.headers_end as usize, n));
            let scal = scalar_head(&buf);
            assert_eq!(simd, scal, "buf {:?}", buf);
        }
    }
    #[test]
    fn blank_at_block_boundaries_matches_scalar() {
        // Blank position at headers_start + 61*k + offset, for
        // k=0..3 and offset 0..63, covering step-61 block
        // boundaries and the final tail block.
        for k in 0..4 {
            for offset in 0..64 {
                let pad_len = k * 61 + offset;
                let mut buf = b"GET /x HTTP/1.1\r\n".to_vec();
                // Pad with a single long header value so the
                // blank position moves, then blank, then body.
                buf.extend_from_slice(b"X: ");
                buf.resize(buf.len() + pad_len, b'a');
                buf.extend_from_slice(b"\r\n\r\nBODY");
                let simd = parse_head(&buf).map(|(h, n)| (h.headers_end as usize, n));
                let scal = scalar_head(&buf);
                assert_eq!(simd, scal, "k={} offset={} pad={} buf_len={}", k, offset, pad_len, buf.len());
            }
        }
    }
    #[test]
    fn pipelined_blank_at_last_block_boundary() {
        // Blank at bp = headers_start+61, previous byte LF,
        // remaining buffer exactly 64 bytes (total = bp+64),
        // with a second pipelined request whose own blank is
        // later in that last block. The first blank must be
        // returned, not the second. Construction: request line
        // 17 bytes, headers_start=17, bp=78. A header "X: " +
        // 56 pad + CRLF = 61 bytes, ending with LF at 77.
        // Blank CRLF at 78..79. Then a second request padded
        // so total = 142 = 78+64.
        for k in [1usize, 2] {
            let hs = 17usize;
            let bp = hs + 61 * k;
            let mut buf = b"GET /x HTTP/1.1\r\n".to_vec();
            // First header block: fill up to bp-2, then CRLF so
            // the line ends at bp-1 with LF. For k=1 this is one
            // header; for k=2 the fill is longer, same shape.
            let fill_len = bp - hs - 2;
            buf.extend_from_slice(b"X: ");
            // "X: " is 3 bytes, need fill_len total header bytes
            // before CRLF? Header line length = bp-hs = 61*k, so
            // value pad = 61*k - 3 - 2.
            let pad = 61 * k - 5;
            buf.resize(buf.len() + pad, b'a');
            buf.extend_from_slice(b"\r\n");
            assert_eq!(buf.len(), bp, "k={} len={} bp={}", k, buf.len(), bp);
            buf.extend_from_slice(b"\r\n");
            // Second pipelined request, padded to total = bp+64.
            let mut second = b"GET /y HTTP/1.1\r\nHost: b\r\n".to_vec();
            let target_total = bp + 64;
            // Second request needs a blank later; add a header
            // "Y: " + pad + CRLF + blank CRLF to reach target.
            let second_fixed = second.len() + 2; // blank CRLF
            let second_pad = target_total - (buf.len() + second_fixed) - 5; // "Y: " 3 + CRLF 2
            second.extend_from_slice(b"Y: ");
            second.resize(second.len() + second_pad, b'c');
            second.extend_from_slice(b"\r\n\r\n");
            buf.extend_from_slice(&second);
            assert_eq!(buf.len(), target_total, "k={} total={} target={}", k, buf.len(), target_total);
            let (h, n) = parse_head(&buf).unwrap();
            assert_eq!(h.headers_end as usize, bp, "k={} AVX returned second blank", k);
            assert_eq!(n, bp + 2);
            assert_eq!(scalar_head(&buf).unwrap().0, bp);
            let _ = fill_len;
        }
    }
    #[test]
    fn get_header_cr_does_not_match_dash_and_line_bound() {
        let buf = b"GET / HTTP/1.1\r\nContent\rLength: 5\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header(buf, &h, b"Content-Length"), None);
        assert!(matches!(get_header_checked(buf, &h, b"Content-Length"), Err(Error::Invalid)));
        // Colon-less lines do not block later headers.
        let buf2 = b"GET / HTTP/1.1\r\nbadline\r\nHost: a\r\n\r\n";
        let (h2, _) = parse_head(buf2).unwrap();
        let v = get_header(buf2, &h2, b"Host").unwrap();
        assert_eq!(&buf2[v.off as usize..(v.off + v.len) as usize], b"a");
        assert!(matches!(get_header_checked(buf2, &h2, b"Host"), Err(Error::Invalid)));
    }
    #[test]
    fn get_header_cr_alone_value_matches_scalar() {
        // Pad to >=64 bytes after headers_start so the first-line
        // AVX path runs, then check CR-alone gives "a", not "a\rb".
        let mut buf = b"GET / HTTP/1.1\r\nHost: a\rb\nX: y\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17\r\n\r\n".to_vec();
        assert!(buf.len() > 64);
        let (h, _) = parse_head(&buf).unwrap();
        let v = get_header(&buf, &h, b"Host").unwrap();
        assert_eq!(&buf[v.off as usize..(v.off + v.len) as usize], b"a");
        buf[0] = b'G';
    }
    #[test]
    fn simd_none_equals_scalar_none_on_partial() {
        // Partial shortcut: when SIMD ran and found no blank,
        // parse_head returns Incomplete WITHOUT a scalar
        // rescan. These inputs are >=64 bytes, so SIMD runs;
        // the scalar scan must also find nothing, and a
        // completed version of the same input must find the
        // blank.
        let cases: &[&[u8]] = &[
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie",
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX: y",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for buf in cases {
            assert!(buf.len() >= 64, "len {}", buf.len());
            assert!(matches!(parse_head(buf), Err(Error::Incomplete)), "{:?}", buf);
            // Scalar blank scan from the end of the request line
            // (first LF + 1) must also find nothing: SIMD None
            // == scalar None, which is what justifies skipping
            // the scalar rescan in the release path.
            let nl = buf.iter().position(|&b| b == b'\n').unwrap() + 1;
            assert_eq!(scalar_blank_scan(buf, nl), None, "{:?}", buf);
            let mut full = buf.to_vec(); full.extend_from_slice(b"\r\n\r\n");
            assert!(parse_head(&full).is_ok(), "{:?}", buf);
        }
        // Direct scalar comparison on truncated inputs of every length, >=64-byte base.
        let base = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n";
        for len in 64..=base.len() {
            let t = &base[..len];
            let simd = parse_head(t).map(|(h, n)| (h.headers_end as usize, n));
            let scal = scalar_head(t);
            assert_eq!(simd, scal, "trunc {} of base", len);
        }
    }
    #[test]
    fn get_header_checked_empty_name_is_malformed() {
        // An empty-name line is malformed, not a
        // vacuous match to skip. Any query against a head
        // containing one must Err, so Ok(None) keeps meaning
        // "absent and all lines well-formed".
        let buf = b"GET / HTTP/1.1\r\n: v\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert!(matches!(get_header_checked(buf, &h, b"Host"), Err(Error::Invalid)));
        assert!(matches!(get_header_checked(buf, &h, b"Cookie"), Err(Error::Invalid)));
        assert!(matches!(get_header_checked(buf, &h, b""), Err(Error::Invalid)));
        // Raw get_header is unchanged: it still finds Host past
        // the empty-name line (raw None means absent-or-bad).
        assert_eq!(get_header(buf, &h, b"Host").map(|v| &buf[v.off as usize..(v.off + v.len) as usize]), Some(b"a".as_slice()));
    }
    #[test]
    fn get_header_checked_scans_lines_after_match() {
        // checked validates every line: a malformed line after
        // the match is an error. The first match is remembered
        // and returned only if all lines pass.
        for tail in [&b": v\r\n"[..], &b"badline\r\n"[..], &b"\tFold: v\r\n"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); buf.extend_from_slice(tail); buf.extend_from_slice(b"\r\n");
            let (h, _) = parse_head(&buf).unwrap();
            assert!(matches!(get_header_checked(&buf, &h, b"Host"), Err(Error::Invalid)), "{:?}", tail);
            assert!(matches!(get_header_checked(&buf, &h, b"Cookie"), Err(Error::Invalid)), "{:?}", tail);
        }
        // Clean head still returns Some for present, None for absent.
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header_checked(buf, &h, b"Host").unwrap().map(|v| &buf[v.off as usize..(v.off + v.len) as usize]), Some(b"a".as_slice()));
        assert_eq!(get_header_checked(buf, &h, b"Cookie").unwrap(), None);
    }
    #[test]
    fn lazy_truncated_high_byte_path_is_invalid() {
        // Lazy path: same verdict as the span parser. A high byte is
        // invalid truncated or complete; only a clean ASCII
        // prefix is Incomplete.
        assert!(matches!(parse_head(b"GET /caf\xc3"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /\xe2\x82"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /abc"), Err(Error::Incomplete)));
    }
    #[test]
    fn lazy_path_bad_byte_truncated_is_invalid() {
        // Same path desync as the span parser: bad byte, no space before
        // EOF, must be Invalid (scalar verdict), not Incomplete.
        assert!(matches!(parse_head(b"GET /a\x00b"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /0123456789\x00abc"), Err(Error::Invalid)));
        assert_eq!(scalar_head(b"GET /a\x00b"), Err(Error::Invalid));
        // Clean truncation stays Incomplete.
        assert!(matches!(parse_head(b"GET /coo"), Err(Error::Incomplete)));
    }
    #[test]
    fn get_header_checked_absent_vs_malformed() {
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header_checked(buf, &h, b"Cookie").unwrap(), None);
        let buf2 = b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\n";
        let (h2, _) = parse_head(buf2).unwrap();
        assert!(matches!(get_header_checked(buf2, &h2, b"Content-Length"), Err(Error::Invalid)));
        assert_eq!(get_header(buf2, &h2, b"Content-Length"), None);
    }
}
