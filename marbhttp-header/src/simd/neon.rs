//! NEON header path for aarch64 (Graviton, Axion, Apple
//! Silicon). Design, deliberately, is NOT a second full
//! decision stage: NEON has no movemask, so a bitmask
//! extraction trick would be a new, untestable-on-x86
//! decision path. Instead NEON does the cheap part --
//! "does this 16-byte block contain a colon / a bad byte /
//! a line ending at all?" with one load and a few compares
//! per block -- and the shared SWAR code in swar.rs finds
//! the exact position inside the one block that does.
//! The verdict therefore comes from exactly the same code
//! that x86 tests exercise (swar_name_scan /
//! swar_value_scan, via swar_parse_headers for tiny
//! buffers and via the exact-position scans below), and
//! NEON can only change how many blocks are skipped, never
//! which byte is chosen. A NEON any-check is exact (vector
//! compares, no approximation), so a block it skips truly
//! contains no delimiter and no bad byte.
//! SVE/SVE2: intentionally NOT implemented in this stable
//! crate. Stable Rust has no SVE intrinsics (they are
//! nightly stdarch only), so a "stable SVE2 path" would
//! be fake code. On an SVE2 CPU the runtime falls back to
//! this NEON path, then to SWAR -- correct, and the NEON
//! path is the one that is compile-verified here.
//! ARM32 NEON, RISC-V V, WASM SIMD128: same story -- no
//! gated path in this crate, SWAR is the portable fallback
//! for those arches (see SECURITY.md). SIMD is acceleration
//! on top of SWAR, never a correctness requirement.
#![allow(missing_docs)]
use crate::span::{Span, Header, RequestN, Error, ParseCursor};
use crate::simd::MAX_TOTAL;
use marbhttp_header_secure::FramingState;
#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
// SAFETY: NEON is mandatory on aarch64, so no feature check
// is needed (dispatch in simd/runtime.rs calls this only on
// aarch64). Loads are vld1q_u8, which is unaligned-safe on
// ARM64. Every load is at a block start sp with sp+16 <=
// total; there is NO total-16 tail load -- when fewer than
// 16 bytes remain, the code calls the shared SWAR exact
// scans instead, so every load is in bounds.
pub(crate) unsafe fn parse_request_neon<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> { unsafe { parse_request_neon_accum(buf, out, None) } }
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn parse_request_neon_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> { unsafe { parse_request_neon_accum(buf, out, Some(accum)) } }
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn parse_request_neon_accum<const N: usize>(buf: &[u8], out: &mut RequestN<N>, mut accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    crate::span::reset_request(out);
    if total > MAX_TOTAL { return Err(Error::Invalid); }
    // Request line via the shared helper, not a local copy:
    // same verdicts, one definition (see parse_request_line).
    let (method_span, path_span, version_val, mut pos) = crate::span::parse_request_line(buf, 0)?;
    if total < 64 { return crate::simd::swar::swar_parse_headers(buf, pos, method_span, path_span, version_val, out, &mut ParseCursor::default(), 0, false, accum); }
    // Header loop: NEON any-check blocks + SWAR exact.
    // The exact scans are the same functions SWAR uses
    // (they are not pub, so this file re-implements the
    // scan entry via swar_parse_headers only for tiny
    // buffers; for blocks here it calls the shared scans
    // through the small wrappers in swar.rs -- see
    // neon_exact_name / neon_exact_value there).
    let mut count = 0usize;
    loop {
        if pos >= total { return Err(Error::Incomplete); }
        let b0 = buf[pos];
        if b0 < 32 {
            if b0 == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if buf[pos + 1] != b'\n' { return Err(Error::Invalid); } pos += 2; break; }
            if b0 == b'\n' { pos += 1; break; }
            return Err(Error::Invalid);
        }
        if b0 == b' ' { return Err(Error::Invalid); }
        if count >= out.headers.len() { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        // Colon scan: NEON blocks until a block contains a
        // colon or a bad name byte, then SWAR exact from
        // that block start (the first such byte from there
        // is the verdict, because earlier blocks had none).
        let colon_pos: usize;
        {
            let mut sp = pos;
            loop {
                if sp + 16 <= total {
                    let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
                    let cm = vceqq_u8(dat, vdupq_n_u8(b':'));
                    let lt = vcleq_u8(dat, vdupq_n_u8(32));
                    let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                    let bm = vorrq_u8(lt, eq127);
                    if vmaxvq_u8(cm) != 0 || vmaxvq_u8(bm) != 0 {
                        colon_pos = crate::simd::swar::neon_exact_name(buf, sp)?;
                        break;
                    }
                    sp += 16;
                } else {
                    colon_pos = crate::simd::swar::neon_exact_name(buf, sp)?;
                    break;
                }
            }
        }
        if colon_pos == nstart { return Err(Error::Invalid); }
        // Tchar, not just range: separators and high bytes pass
        // the range scan but fail the token map.
        for &b in &buf[nstart..colon_pos] { if !crate::TOKEN_MAP[b as usize] { return Err(Error::Invalid); } }
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total && (buf[vstart] == b' ' || buf[vstart] == b'\t') { vstart += 1; }
        if vstart >= total { return Err(Error::Incomplete); }
        let (eol_pos, is_cr): (usize, bool);
        {
            let mut sp = vstart;
            loop {
                if sp + 16 <= total {
                    let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
                    let crm = vceqq_u8(dat, vdupq_n_u8(b'\r'));
                    let lfm = vceqq_u8(dat, vdupq_n_u8(b'\n'));
                    let lt = vcltq_u8(dat, vdupq_n_u8(32));
                    let tab = vceqq_u8(dat, vdupq_n_u8(9));
                    let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                    let bm = vorrq_u8(vandq_u8(lt, vmvnq_u8(tab)), eq127);
                    if vmaxvq_u8(crm) != 0 || vmaxvq_u8(lfm) != 0 || vmaxvq_u8(bm) != 0 {
                        let (e, c) = crate::simd::swar::neon_exact_value(buf, sp)?;
                        eol_pos = e; is_cr = c;
                        break;
                    }
                    sp += 16;
                } else {
                    let (e, c) = crate::simd::swar::neon_exact_value(buf, sp)?;
                    eol_pos = e; is_cr = c;
                    break;
                }
            }
        }
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
        if is_cr { if eol_pos + 1 >= total { return Err(Error::Incomplete); } if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); } pos = eol_pos + 2; } else { pos = eol_pos + 1; }
        unsafe { core::ptr::write(out.headers.as_mut_ptr().add(count), Header { name: Span { off: nstart as u32, len: nlen as u32 }, value: Span { off: vstart as u32, len: (vend - vstart) as u32 } }) };
        if let Some(a) = accum.as_deref_mut() { a.header(buf, Span { off: nstart as u32, len: nlen as u32 }, Span { off: vstart as u32, len: (vend - vstart) as u32 }, version_val, is_cr); }
        count += 1;
    }
    out.method = method_span; out.path = path_span; out.version = version_val; out.count = count;
    Ok(pos)
}
