//! SWAR fallback: plain integer blocks, no intrinsics, no
//! feature detection. Reference for every SIMD tier: SIMD
//! and SWAR must agree on every verdict.
#![allow(missing_docs)]
use crate::span::{Span, Header, RequestN, Error, ParseCursor};
use marbhttp_header_secure::FramingState;
// The production fallback when SIMD is disabled or absent,
// on every target. from_le_bytes is used deliberately: on
// any endianness the least-significant byte is the first
// memory byte, so trailing_zeros/8 is the first memory
// byte index.
pub(crate) enum SwarNameScan { Colon(usize), Invalid, Eof }
// Truncated-name verdict for the mask tiers: their name
// scans are range-based (separators and high bytes pass
// them), so a colon-less partial name is only Incomplete
// when every byte seen so far is tchar; without this check
// a truncated name like "X(" would report Incomplete there
// while the token scan reports Invalid. Cold path only: it
// runs when input ends mid-name.
#[inline(always)]
pub(crate) fn partial_name_is_tchar(buf: &[u8], nstart: usize) -> bool {
    buf[nstart..].iter().all(|&b| crate::TOKEN_MAP[b as usize])
}
#[inline(always)]
pub(crate) fn swar_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
    // The token map is the scan: the first non-token byte
    // decides — ':' ends the name, anything else is
    // malformed — and running out of input leaves a prefix
    // that is already proven token bytes.
    let total = buf.len();
    while pos + 4 <= total { let a = crate::TOKEN_PAIR_MAP[u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize]; let b = crate::TOKEN_PAIR_MAP[u16::from_le_bytes(buf[pos + 2..pos + 4].try_into().unwrap()) as usize]; if !(a && b) { break; } pos += 4; }
    while pos + 2 <= total { if !crate::TOKEN_PAIR_MAP[u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize] { break; } pos += 2; }
    while pos < total { let b = buf[pos]; if crate::TOKEN_MAP[b as usize] { pos += 1; continue; } if b == b':' { return SwarNameScan::Colon(pos); } return SwarNameScan::Invalid; }
    SwarNameScan::Eof
}
pub(crate) enum SwarValueScan { Eol(usize, bool), Invalid, Eof }
// Per-lane high bits for the bytes that stop a value scan:
// control bytes (TAB included) and DEL.
#[inline(always)]
pub(crate) fn value_stop_mask(chunk: u64) -> u64 {
    let lt = chunk.wrapping_sub(0x2020202020202020) & !chunk;
    let xd = chunk ^ 0x7f7f7f7f7f7f7f7f;
    (lt | (xd.wrapping_sub(0x0101010101010101) & !xd)) & 0x8080808080808080
}
#[inline(always)]
pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let total = buf.len();
    // Stop lanes are the control bytes and DEL, in one mask.
    // Subtraction borrows can only flag a lane that follows a
    // real stop byte, so the first stop lane always holds a
    // byte that ends or breaks the value: CR, LF, TAB, or a
    // forbidden byte, told apart at that lane.
    while pos + 16 <= total {
        let a = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let sa = value_stop_mask(a);
        if sa == 0 {
            let b = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap());
            let sb = value_stop_mask(b);
            if sb == 0 { pos += 16; continue; }
            let at = pos + 8 + (sb.trailing_zeros() as usize) / 8;
            match buf[at] { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => { pos = at + 1; continue; }, _ => return SwarValueScan::Invalid }
        }
        let at = pos + (sa.trailing_zeros() as usize) / 8;
        match buf[at] { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => pos = at + 1, _ => return SwarValueScan::Invalid }
    }
    while pos + 8 <= total {
        let chunk = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        let stop = value_stop_mask(chunk);
        if stop == 0 { pos += 8; continue; }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        match buf[at] { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => pos = at + 1, _ => return SwarValueScan::Invalid }
    }
    while pos < total { let b = buf[pos]; if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); } if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; } pos += 1; }
    SwarValueScan::Eof
}
// NEON wrappers: translate the SWAR exact-position scans to the
// parser's Result type, so NEON's decision is the SWAR decision.
// pub(crate), used only by the NEON path. The name scan proves
// token bytes as it goes, so running out of input mid-name is
// Incomplete.
#[cfg(target_arch = "aarch64")]
pub(crate) fn neon_exact_name(buf: &[u8], pos: usize) -> Result<usize, Error> { match swar_name_scan(buf, pos) { SwarNameScan::Colon(c) => Ok(c), SwarNameScan::Invalid => Err(Error::Invalid), SwarNameScan::Eof => Err(Error::Incomplete) } }
#[cfg(target_arch = "aarch64")]
pub(crate) fn neon_exact_value(buf: &[u8], pos: usize) -> Result<(usize, bool), Error> { match swar_value_scan(buf, pos) { SwarValueScan::Eol(e, c) => Ok((e, c)), SwarValueScan::Invalid => Err(Error::Invalid), SwarValueScan::Eof => Err(Error::Incomplete) } }
// One SWAR header loop, shared by scalar, the sub-32B
// fallback, and (as the exact-position stage) NEON. A line
// starting with SP/HT needs no obs-fold branch: space and TAB
// are not token bytes, so the name scan returns Invalid at
// the first byte.
pub(crate) fn swar_parse_headers<const N: usize>(buf: &[u8], mut pos: usize, method_span: Span, path_span: Span, version_val: u8, out: &mut RequestN<N>, cursor: &mut ParseCursor, mut count: usize, resume: bool, mut accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    // Partial state on Incomplete, only for resume callers
    // (resume=true): the validated prefix stays in out, and
    // the cursor points at the in-progress line plus the
    // proven frontier inside it (phase/scan/aux, see
    // ParseCursor), so neither a completed line nor the
    // proven part of the current line is ever rescanned.
    // Non-resume callers pass resume=false with a dummy
    // cursor, and keep the old behavior exactly: no partial
    // writes, so every tier still agrees on out state after
    // Incomplete.
    macro_rules! incomplete {
        ($line_start:expr, $phase:expr, $scan:expr, $aux:expr) => {{
            if resume {
                out.method = method_span;
                out.path = path_span;
                out.version = version_val;
                out.count = count;
                cursor.offset = $line_start as u32;
                cursor.count = count as u32;
                cursor.phase = $phase;
                cursor.scan = $scan as u32;
                cursor.aux = $aux as u32;
            }
            return Err(Error::Incomplete);
        }};
    }
    // Resume entry state for the first line only: when the
    // line at pos is the cursor's in-progress line, its name
    // or value scan resumes at the proven frontier. The hint
    // is consumed by that line; later lines start fresh.
    let mut hint_phase = 0u8; let mut hint_scan = 0usize; let mut hint_aux = 0usize;
    if resume && cursor.offset as usize == pos { hint_phase = cursor.phase; hint_scan = cursor.scan as usize; hint_aux = cursor.aux as usize; }
    loop {
        if pos >= total { if hint_phase != 0 { incomplete!(pos, hint_phase, hint_scan, hint_aux); } incomplete!(pos, 0, 0, 0); }
        if buf[pos] == b'\r' { if pos + 1 >= total { incomplete!(pos, 0, 0, 0); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; break; }
        if buf[pos] == b'\n' { pos += 1; break; }
        // First-byte rejection sits BEFORE the cap, identical on
        // every tier: blank line, first-byte rejection, cap,
        // name scan. A malformed 49th line is therefore
        // Invalid, not TooManyHeaders — the only line where
        // the order is observable, since the name scan rejects
        // these bytes anyway on lines 1-48.
        if buf[pos] < 32 || buf[pos] == b' ' { return Err(Error::Invalid); }
        if count >= out.headers.len() { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        // Name stage, with the resume hint when this line is
        // the cursor's in-progress line: phase 2 means name
        // and colon are already known (only the value scan
        // resumes); phase 1 means the name scan resumes at
        // the frontier — the prefix before it is colon-free
        // and token-proven, and the scan proves the rest as
        // it goes.
        let (colon_pos, value_from) = if hint_phase == 2 {
            (hint_aux, hint_scan)
        } else if hint_phase == 1 {
            match swar_name_scan(buf, hint_scan) { SwarNameScan::Colon(c) => (c, 0), SwarNameScan::Invalid => return Err(Error::Invalid), SwarNameScan::Eof => incomplete!(nstart, 1, total, 0) }
        } else {
            match swar_name_scan(buf, pos) { SwarNameScan::Colon(c) => (c, 0), SwarNameScan::Invalid => return Err(Error::Invalid), SwarNameScan::Eof => incomplete!(nstart, 1, total, 0) }
        };
        hint_phase = 0;
        if colon_pos == nstart { return Err(Error::Invalid); }
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total && (buf[vstart] == b' ' || buf[vstart] == b'\t') { vstart += 1; }
        if vstart >= total { incomplete!(nstart, 2, total, colon_pos); }
        // Phase 2 resumes the value scan at its frontier
        // (>= vstart by construction); every other line scans
        // from vstart. vstart itself is recomputed above, so
        // the emitted span is unaffected.
        let vscan = if value_from > vstart { value_from } else { vstart };
        let (eol_pos, is_cr) = match swar_value_scan(buf, vscan) { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => incomplete!(nstart, 2, total, colon_pos) };
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
        if is_cr { if eol_pos + 1 >= total { incomplete!(nstart, 2, eol_pos, colon_pos); } if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); } pos = eol_pos + 2; } else { pos = eol_pos + 1; }
        out.headers[count] = Header { name: Span { off: nstart as u32, len: nlen as u32 }, value: Span { off: vstart as u32, len: (vend - vstart) as u32 } };
        if let Some(a) = accum.as_deref_mut() { a.header(buf, Span { off: nstart as u32, len: nlen as u32 }, Span { off: vstart as u32, len: (vend - vstart) as u32 }, version_val, is_cr); }
        count += 1;
    }
    out.method = method_span; out.path = path_span; out.version = version_val; out.count = count;
    Ok(pos)
}
