//! AVX2 tier: 32-byte blocks, signed compares with an
//! XOR-0x80 bias for unsigned < 32. Request/response start lines are scalar/SWAR.
#![allow(missing_docs, dead_code)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
use crate::span::{Span, Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::swar_parse_headers_into_const;
use marbhttp_header_secure::FramingState;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_request_avx2<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_avx2_accum::<N, false>(buf, out, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_request_avx2_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_avx2_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn parse_request_avx2_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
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
        unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_response_avx2<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { parse_response_avx2_accum::<N, false>(buf, out, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_response_avx2_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_response_avx2_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn parse_response_avx2_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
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
        unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn avx2_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    mut accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut count = 0usize;
    let lt20_vec = _mm256_set1_epi8(0x1f);
    let eq127_vec = _mm256_set1_epi8(127);
    let tab_vec = _mm256_set1_epi8(9);
    let lo_vec = _mm256_set1_epi8(15);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask: u32 = 0;
    let mut bad_val_mask: u32 = 0;
    let mut value_only = false;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its name mask.
    let mut cur_dat = _mm256_setzero_si256();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end && !(block_end - $p < 16 && total - $p >= 32) {
                    let dat = cur_dat;
                    // Shuffle A indexes by dat itself: vpshufb
                    // takes the low nibble and zeroes on bit 7,
                    // which is A[lo] for bytes < 128 and 0
                    // (fail) for high bytes. Saves the lo AND.
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    value_only = false;
                } else {
                    if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                    let dat = unsafe { _mm256_loadu_si256(buf.as_ptr().add(block_ptr) as *const __m256i) };
                    cur_dat = dat;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                    value_only = false;
                }
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                let ptr = buf.as_ptr();
                loop {
                    let is_full = total - $p >= 32;
                    let bp = if is_full { $p } else { total - 32 };
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    let m = _mm256_movemask_epi8(bad_v) as u32;
                    if is_full && m == 0 {
                        $p += 32;
                        if $p >= total { return Err(Error::Incomplete); }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    tier_loop!(buf, hptr, hcap, pos, total, count, version_val, block_ptr, block_end, bad_name_mask, bad_val_mask, u32, accum, FUSED)
}
