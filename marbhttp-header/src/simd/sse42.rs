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

/// 16-byte SSE value scan using a single `_mm_movemask_epi8` per block
/// via range checks (`(b <= 0x1f && b != '\t') || b == 0x7f`), then scalar tail.
/// Matches `swar_value_scan` semantics: first stop lane decides (CR/LF ends,
/// other forbidden bytes are Invalid, TAB never stops), EOF returns `Eof`.
#[target_feature(enable = "sse4.2")]
#[inline]
pub(crate) unsafe fn sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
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
///
/// # Safety
/// Caller must have `sse4.2` enabled (e.g. via `#[target_feature(enable = "sse4.2")]`).
#[inline(always)]
pub(crate) unsafe fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
    if buf.len() - vstart >= 16 {
        return unsafe { sse42_value_tail(buf, vstart) };
    }
    swar_value_scan(buf, vstart)
}

define_tier_entry! {
    @request
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_request_sse42,
    fused: parse_request_sse42_fused,
    accum: parse_request_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_response_sse42,
    fused: parse_response_sse42_fused,
    accum: parse_response_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

pub(crate) struct Sse42ValueScanner;

impl ValueScanner for Sse42ValueScanner {
    #[inline(always)]
    unsafe fn scan(buf: &[u8], vstart: usize) -> SwarValueScan {
        // SAFETY: only called from `#[target_feature(enable = "sse4.2")]` functions.
        unsafe { sse42_value_scan(buf, vstart) }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn sse42_parse_headers_into<const FUSED: bool>(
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
