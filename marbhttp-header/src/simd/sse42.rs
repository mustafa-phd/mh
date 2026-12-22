//! SSE4.2 tier, in httparse's arrangement: header names
//! use the shared SWAR pair-map scan (the map is the
//! validation, so names need no vector pass), and values
//! use the SWAR scan too — except that a value still open
//! after a probed 128 clean bytes continues on 16-byte
//! SSE block masks, where the width pays. The probe and
//! the tail sit behind calls so the header loop body
//! stays small.
#![allow(missing_docs, dead_code)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
use crate::span::{Span, Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::{swar_name_scan, swar_parse_headers_into_const, swar_value_scan, SwarNameScan, SwarValueScan};
use marbhttp_header_secure::FramingState;

// Keep shared tables referenced so simd/mod.rs stays warning-free under -D warnings.
const _: (&[u8; 16], &[u8; 16]) = (&crate::simd::BADVAL_C, &crate::simd::BADVAL_D);

/// 16-byte SSE value scan using a single `_mm_movemask_epi8` per block
/// via range checks (`(b <= 0x1f && b != '\t') || b == 0x7f`), then scalar tail.
/// Matches `swar_value_scan` semantics: first stop lane decides (CR/LF ends,
/// other forbidden bytes are Invalid, TAB never stops), EOF returns `Eof`.
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let lt20_vec = _mm_set1_epi8(0x1f);
    let eq127_vec = _mm_set1_epi8(127);
    let tab_vec = _mm_set1_epi8(9);
    let total = buf.len();
    let ptr = buf.as_ptr();
    while total - pos >= 16 {
        // SAFETY: pos + 16 <= total.
        let dat = unsafe { _mm_loadu_si128(ptr.add(pos) as *const __m128i) };
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(dat, lt20_vec), dat);
        let tab = _mm_cmpeq_epi8(dat, tab_vec);
        let del = _mm_cmpeq_epi8(dat, eq127_vec);
        let bad_v = _mm_or_si128(_mm_andnot_si128(tab, lt20), del);
        let m = _mm_movemask_epi8(bad_v) as u32;
        if m == 0 {
            pos += 16;
            continue;
        }
        let at = pos + m.trailing_zeros() as usize;
        // SAFETY: at < pos + 16 <= total.
        let b = unsafe { *ptr.add(at) };
        if b == b'\r' {
            return SwarValueScan::Eol(at, true);
        }
        if b == b'\n' {
            return SwarValueScan::Eol(at, false);
        }
        return SwarValueScan::Invalid;
    }
    while pos < total {
        // SAFETY: pos < total.
        let b = unsafe { *ptr.add(pos) };
        if b == b'\r' || b == b'\n' {
            return SwarValueScan::Eol(pos, b == b'\r');
        }
        if !(b == 9 || b > 31) || b == 127 {
            return SwarValueScan::Invalid;
        }
        pos += 1;
    }
    SwarValueScan::Eof
}

/// Value scan entry for the SSE4.2 tier: uses 16-byte SSE blocks whenever
/// at least 16 bytes remain in the buffer, otherwise falls back to SWAR.
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
    if buf.len() - vstart >= 16 {
        return unsafe { sse42_value_tail(buf, vstart) };
    }
    swar_value_scan(buf, vstart)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_request_sse42<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_sse42_accum::<N, false>(buf, out, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_request_sse42_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_sse42_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn parse_request_sse42_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    debug_assert!(total <= MAX_TOTAL);
    let (method_span, path_span, version_val, pos) = match crate::span::parse_request_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request(out);
            return Err(e);
        }
    };
    let res = if total < 32 {
        swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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
    debug_assert!(total <= MAX_TOTAL);
    let (version_val, code, reason_span, pos) = match crate::span::parse_response_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response(out);
            return Err(e);
        }
    };
    let res = if total < 32 {
        swar_parse_headers_into_const::<false>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), None)
    } else {
        unsafe { sse42_parse_headers_into::<false>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), None) }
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
unsafe fn sse42_parse_headers_into<const FUSED: bool>(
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
        let (eol_pos, is_cr) = match unsafe { sse42_value_scan(buf, vstart) } {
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
        if FUSED {
            if let Some(a) = accum.as_deref_mut() {
                a.header(
                    buf,
                    Span { off: nstart as u32, len: nlen as u32 },
                    Span { off: vstart as u32, len: (vend - vstart) as u32 },
                    version_val,
                    is_cr,
                );
            }
        }
        count += 1;
    }
    Ok((pos, count))
}
