//! SSE4.2 tier, in httparse's arrangement: header names
//! use the shared SWAR pair-map scan (the map is the
//! validation, so names need no vector pass), and values
//! use the SWAR scan too — except that a value still open
//! after a probed 128 clean bytes continues on 16-byte
//! SSE block masks, where the width pays. The probe and
//! the tail sit behind calls so the header loop body
//! stays small.
#![allow(missing_docs)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
use crate::span::{Span, Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::{swar_name_scan, swar_parse_headers_into, swar_value_scan, value_stop_mask, SwarNameScan, SwarValueScan};
use marbhttp_header_secure::FramingState;

/// Long-value continuation of the value scan, entered
/// with 128 clean bytes already proven: SSE blocks, then
/// a scalar finish. swar_value_scan semantics — the first
/// stop lane decides (CR/LF ends, other forbidden bytes
/// are Invalid, TAB never stops), running out is Eof.
#[target_feature(enable = "sse4.2")]
unsafe fn sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let lo_vec = _mm_set1_epi8(15);
    let zero_vec = _mm_setzero_si128();
    let badval_c_vec = unsafe { _mm_loadu_si128(crate::simd::BADVAL_C.as_ptr() as *const __m128i) };
    let badval_d_vec = unsafe { _mm_loadu_si128(crate::simd::BADVAL_D.as_ptr() as *const __m128i) };
    let total = buf.len();
    while total - pos >= 16 {
        let dat = unsafe { _mm_loadu_si128(buf.as_ptr().add(pos) as *const __m128i) };
        let crlf = (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, cr_vec)) | _mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec))) as u32;
        let hi = _mm_and_si128(_mm_srli_epi16::<4>(dat), lo_vec);
        let bad_ok = _mm_and_si128(_mm_shuffle_epi8(badval_c_vec, dat), _mm_shuffle_epi8(badval_d_vec, hi));
        let bad = (!_mm_movemask_epi8(_mm_cmpeq_epi8(bad_ok, zero_vec)) & 0xFFFF) as u32;
        let comb = bad | crlf;
        if comb == 0 { pos += 16; continue; }
        let idx = comb.trailing_zeros() as usize;
        let at = pos + idx;
        if (crlf >> idx) & 1 == 1 { return SwarValueScan::Eol(at, buf[at] == b'\r'); }
        return SwarValueScan::Invalid;
    }
    while pos < total {
        let b = buf[pos];
        if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); }
        if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; }
        pos += 1;
    }
    SwarValueScan::Eof
}

/// Value scan entry for the tier: the SWAR scan decides
/// directly. Only when at least 1024 bytes remain (a long
/// value is plausible) does the probe path run at all.
#[inline(always)]
fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
    if buf.len() - vstart >= 1024 { return sse42_value_probe(buf, vstart); }
    swar_value_scan(buf, vstart)
}

/// Probe for the long-value handoff: SWAR stop masks over
/// the first 128 bytes decide the value outright (a TAB
/// stop defers the whole value to the SWAR scan); 128
/// clean bytes hand off to the SSE tail.
fn sse42_value_probe(buf: &[u8], vstart: usize) -> SwarValueScan {
    let mut p = vstart;
    while p < vstart + 128 {
        let m1 = value_stop_mask(u64::from_le_bytes(buf[p..p + 8].try_into().unwrap()));
        if m1 != 0 {
            let at = p + (m1.trailing_zeros() as usize) / 8;
            return match buf[at] { b'\r' => SwarValueScan::Eol(at, true), b'\n' => SwarValueScan::Eol(at, false), 9 => swar_value_scan(buf, vstart), _ => SwarValueScan::Invalid };
        }
        let m2 = value_stop_mask(u64::from_le_bytes(buf[p + 8..p + 16].try_into().unwrap()));
        if m2 != 0 {
            let at = p + 8 + (m2.trailing_zeros() as usize) / 8;
            return match buf[at] { b'\r' => SwarValueScan::Eol(at, true), b'\n' => SwarValueScan::Eol(at, false), 9 => swar_value_scan(buf, vstart), _ => SwarValueScan::Invalid };
        }
        p += 16;
    }
    unsafe { sse42_value_tail(buf, p) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_request_sse42<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_sse42_accum(buf, out, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_request_sse42_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_sse42_accum(buf, out, Some(accum)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn parse_request_sse42_accum<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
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
        swar_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { sse42_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_response_sse42<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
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
        swar_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), None)
    } else {
        unsafe { sse42_parse_headers_into(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), None) }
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn sse42_parse_headers_into(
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
        if buf[pos] == b'\r' {
            if pos + 1 >= total { return Err(Error::Incomplete); }
            if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' { pos += 1; break; }
        if buf[pos] <= 32 { return Err(Error::Invalid); }
        if count >= hcap { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        let colon_pos = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::Invalid),
            SwarNameScan::Eof => return Err(Error::Incomplete),
        };
        if colon_pos == nstart { return Err(Error::Invalid); }
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total && (buf[vstart] == b' ' || buf[vstart] == b'\t') { vstart += 1; }
        if vstart >= total { return Err(Error::Incomplete); }
        let (eol_pos, is_cr) = match sse42_value_scan(buf, vstart) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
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
