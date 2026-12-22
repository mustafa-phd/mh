//! NEON header path for aarch64 (Graviton, Axion, Apple
//! Silicon). Design, deliberately, is NOT a second full
//! decision stage: NEON has no movemask, so a bitmask
//! extraction trick would be a new, untestable-on-x86
//! decision path. Instead NEON does the cheap part --
//! "does this 16-byte block contain a colon / a bad byte /
//! a line ending at all?" with one load and a few compares
//! per block -- and the shared SWAR code in swar.rs finds
//! the exact position inside the one block that does.
#![allow(missing_docs)]
use crate::span::{Span, Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use marbhttp_header_secure::FramingState;
#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

define_tier_entry! {
    @request
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_request_neon,
    fused: parse_request_neon_fused,
    accum: parse_request_neon_accum,
    check_total: |total, out| {
        if total > MAX_TOTAL {
            crate::span::reset_request(out);
            return Err(Error::Invalid);
        }
    },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            crate::simd::swar::swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_response_neon,
    fused: parse_response_neon_fused,
    accum: parse_response_neon_accum,
    check_total: |total, out| {
        if total > MAX_TOTAL {
            crate::span::reset_response(out);
            return Err(Error::Invalid);
        }
    },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            crate::simd::swar::swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

/// NEON 16-byte header-name scanner with RFC 9110 tchar validation.
/// Returns the index of `:` on success, `Error::Incomplete` on EOF, or
/// `Error::Invalid` on an empty name or non-tchar byte.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_name(buf: &[u8], nstart: usize) -> Result<usize, Error> {
    let total = buf.len();
    let mut sp = nstart;
    while sp + 16 <= total {
        // SAFETY: sp + 16 <= total.
        let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
        let cm = vceqq_u8(dat, vdupq_n_u8(b':'));
        let lt = vcleq_u8(dat, vdupq_n_u8(32));
        let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
        let bm = vorrq_u8(lt, eq127);
        if vmaxvq_u8(vorrq_u8(cm, bm)) != 0 {
            break;
        }
        sp += 16;
    }
    if sp > nstart {
        for &b in &buf[nstart..sp] {
            if !crate::TOKEN_MAP[b as usize] {
                return Err(Error::Invalid);
            }
        }
    }
    let colon_pos = crate::simd::swar::neon_exact_name(buf, sp)?;
    if colon_pos == nstart {
        return Err(Error::Invalid);
    }
    Ok(colon_pos)
}

/// NEON 16-byte header-value scanner.
/// Returns `(eol_pos, is_cr)` on success, `Error::Incomplete` on EOF, or
/// `Error::Invalid` on a forbidden value byte.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_value(buf: &[u8], vstart: usize) -> Result<(usize, bool), Error> {
    let total = buf.len();
    let mut sp = vstart;
    while sp + 16 <= total {
        // SAFETY: sp + 16 <= total.
        let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
        let lt = vcltq_u8(dat, vdupq_n_u8(32));
        let tab = vceqq_u8(dat, vdupq_n_u8(9));
        let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
        let bm = vorrq_u8(vandq_u8(lt, vmvnq_u8(tab)), eq127);
        if vmaxvq_u8(bm) != 0 {
            break;
        }
        sp += 16;
    }
    crate::simd::swar::neon_exact_value(buf, sp)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut count = 0usize;
    let mut all_crlf = true;
    loop {
        if pos >= total { return Err(Error::Incomplete); }
        // SAFETY: pos < total, checked above.
        let b0 = unsafe { *buf.get_unchecked(pos) };
        if b0 < 32 {
            if b0 == b'\r' {
                if pos + 1 >= total { return Err(Error::Incomplete); }
                // SAFETY: pos + 1 < total, checked above.
                if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::Invalid); }
                pos += 2;
                break;
            }
            if b0 == b'\n' { pos += 1; break; }
            return Err(Error::Invalid);
        }
        if b0 == b' ' { return Err(Error::Invalid); }
        if count >= hcap { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        let colon_pos = unsafe { neon_scan_name(buf, nstart) }?;
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total {
            // SAFETY: vstart < total, checked by loop condition.
            let b = unsafe { *buf.get_unchecked(vstart) };
            if b != b' ' && b != b'\t' { break; }
            vstart += 1;
        }
        if vstart >= total { return Err(Error::Incomplete); }
        let (eol_pos, is_cr) = unsafe { neon_scan_value(buf, vstart) }?;
        let mut vend = eol_pos;
        while vend > vstart {
            // SAFETY: vstart < vend <= eol_pos < total.
            let b = unsafe { *buf.get_unchecked(vend - 1) };
            if b != b' ' && b != b'\t' { break; }
            vend -= 1;
        }
        if is_cr {
            if eol_pos + 1 >= total { return Err(Error::Incomplete); }
            // SAFETY: eol_pos + 1 < total, checked above.
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' { return Err(Error::Invalid); }
            pos = eol_pos + 2;
        } else {
            pos = eol_pos + 1;
        }
        unsafe {
            core::ptr::write(
                hptr.add(count),
                Header {
                    name: Span { off: nstart as u32, len: nlen as u32 },
                    value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
                },
            );
        }
        if FUSED {
            all_crlf &= is_cr;
        }
        count += 1;
    }
    if FUSED {
        if let Some(a) = accum {
            for i in 0..count {
                // SAFETY: 0..count were initialized by the NEON header loop.
                let h = unsafe { core::ptr::read(hptr.add(i)) };
                a.header(buf, h.name, h.value, version_val, all_crlf);
            }
        }
    }
    Ok((pos, count))
}
