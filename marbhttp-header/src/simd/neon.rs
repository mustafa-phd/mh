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

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn parse_request_neon<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_neon_accum(buf, out, None) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn parse_request_neon_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_neon_accum(buf, out, Some(accum)) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn parse_request_neon_accum<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    if total > MAX_TOTAL {
        crate::span::reset_request(out);
        return Err(Error::Invalid);
    }
    let (method_span, path_span, version_val, pos) = match crate::span::parse_request_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request(out);
            return Err(e);
        }
    };
    let res = if total < 64 {
        crate::simd::swar::swar_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { neon_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
    };
    match res {
        Ok((end, count)) => {
            out.method = method_span;
            out.path = path_span;
            out.version = version_val;
            out.count = count;
            Ok(end)
        }
        Err(e) => {
            crate::span::reset_request(out);
            Err(e)
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn parse_response_neon<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { parse_response_neon_accum(buf, out, None) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn parse_response_neon_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_response_neon_accum(buf, out, Some(accum)) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn parse_response_neon_accum<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    if total > MAX_TOTAL {
        crate::span::reset_response(out);
        return Err(Error::Invalid);
    }
    let (version_val, code, reason_span, pos) = match crate::span::parse_response_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response(out);
            return Err(e);
        }
    };
    let res = if total < 64 {
        crate::simd::swar::swar_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { neon_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
    };
    match res {
        Ok((end, count)) => {
            out.version = version_val;
            out.code = code;
            out.reason = reason_span;
            out.count = count;
            Ok(end)
        }
        Err(e) => {
            crate::span::reset_response(out);
            Err(e)
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_parse_headers_into(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    mut accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut count = 0usize;
    loop {
        if pos >= total { return Err(Error::Incomplete); }
        let b0 = buf[pos];
        if b0 < 32 {
            if b0 == b'\r' {
                if pos + 1 >= total { return Err(Error::Incomplete); }
                if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
                pos += 2;
                break;
            }
            if b0 == b'\n' { pos += 1; break; }
            return Err(Error::Invalid);
        }
        if b0 == b' ' { return Err(Error::Invalid); }
        if count >= hcap { return Err(Error::TooManyHeaders); }
        let nstart = pos;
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
        if is_cr {
            if eol_pos + 1 >= total { return Err(Error::Incomplete); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); }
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
        if let Some(a) = accum.as_deref_mut() {
            a.header(
                buf,
                Span { off: nstart as u32, len: nlen as u32 },
                Span { off: vstart as u32, len: (vend - vstart) as u32 },
                version_val,
                is_cr,
            );
        }
        count += 1;
    }
    Ok((pos, count))
}
