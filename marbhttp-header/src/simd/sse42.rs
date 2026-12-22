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
use crate::span::{Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::{parse_headers_into_with, swar_parse_headers_into_const, swar_value_scan, SwarValueScan, ValueScanner};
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
pub(crate) unsafe fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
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
    unsafe { parse_response_sse42_accum::<N, false>(buf, out, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn parse_response_sse42_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_response_sse42_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn parse_response_sse42_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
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
        swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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

struct Sse42ValueScanner;

impl ValueScanner for Sse42ValueScanner {
    #[inline(always)]
    unsafe fn scan(buf: &[u8], vstart: usize) -> SwarValueScan {
        // SAFETY: only called from `#[target_feature(enable = "sse4.2")]` functions.
        unsafe { sse42_value_scan(buf, vstart) }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn sse42_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    // SAFETY: `hptr`/`hcap` contract is upheld by the caller, and `sse4.2` is enabled here.
    unsafe { parse_headers_into_with::<FUSED, Sse42ValueScanner>(buf, pos, version_val, hptr, hcap, accum) }
}
