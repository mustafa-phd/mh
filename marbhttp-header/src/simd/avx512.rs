//! AVX512 tier: 64-byte blocks, direct mask compares.
//! Request line also uses AVX512 masks, except short paths,
//! which skip vector setup entirely (scalar scan, first 16B).
#![allow(missing_docs, dead_code)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
use crate::span::{Span, Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::swar_parse_headers_into_const;
use marbhttp_header_secure::FramingState;

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_request_tight<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_tight_accum::<N, false>(buf, out, None) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_request_tight_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_tight_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn parse_request_tight_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    debug_assert!(total <= MAX_TOTAL);
    let (method_span, path_span, version_val, pos) = match unsafe { parse_request_line_masks(buf) } {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request(out);
            return Err(e);
        }
    };
    let res = if total < 64 {
        swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_response_tight<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { parse_response_tight_accum::<N, false>(buf, out, None) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_response_tight_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_response_tight_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn parse_response_tight_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    debug_assert!(total <= MAX_TOTAL);
    let (version_val, code, reason_span, pos) = match crate::span::parse_response_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response(out);
            return Err(e);
        }
    };
    let res = if total < 64 {
        swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum)
    } else {
        unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) }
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
pub(crate) unsafe fn parse_response_tight_small<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { parse_response_tight_small_accum::<N, false>(buf, out, None) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
pub(crate) unsafe fn parse_response_tight_small_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_response_tight_small_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
#[inline]
unsafe fn parse_response_tight_small_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    debug_assert!(total <= MAX_TOTAL);
    let (version_val, code, reason_span, pos) = match crate::span::parse_response_line(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response(out);
            return Err(e);
        }
    };
    match unsafe { crate::simd::avx2::avx2_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) } {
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn avx512_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    mut accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut count = 0usize;
    let le32_vec = _mm512_set1_epi8(32i8);
    let tab_vec = _mm512_set1_epi8(9i8);
    let del_vec = _mm512_set1_epi8(127i8);
    let lo_vec = _mm512_set1_epi8(15i8);
    let zero_vec = _mm512_setzero_si512();
    let tchar_a_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask: u64 = 0;
    let mut bad_val_mask: u64 = 0;
    let mut value_only = false;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its name mask.
    let mut cur_dat = _mm512_setzero_si512();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end && !(block_end - $p < 16 && total - $p >= 64) {
                    let dat = cur_dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    value_only = false;
                } else {
                    if total - $p >= 64 { block_ptr = $p; block_end = $p + 64; } else { block_ptr = total - 64; block_end = total; }
                    let dat = unsafe { _mm512_loadu_si512(buf.as_ptr().add(block_ptr) as *const __m512i) };
                    cur_dat = dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    bad_val_mask = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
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
                    let is_full = total - $p >= 64;
                    let bp = if is_full { $p } else { total - 64 };
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
                    let m = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    if is_full && m == 0 {
                        $p += 64;
                        if $p >= total { return Err(Error::Incomplete); }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 64;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    tier_loop!(buf, hptr, hcap, pos, total, count, version_val, block_ptr, block_end, bad_name_mask, bad_val_mask, u64, accum, FUSED)
}

// Small-input entry: AVX512 request line plus the AVX2 header
// loop. Caller guarantees 32 <= total < 64, so the AVX2 tail
// loads stay in bounds. Kept separate so parse_request_tight
// stays byte-identical for the >= 64B path.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
pub(crate) unsafe fn parse_request_tight_small<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { parse_request_tight_small_accum::<N, false>(buf, out, None) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
pub(crate) unsafe fn parse_request_tight_small_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { parse_request_tight_small_accum::<N, true>(buf, out, Some(accum)) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2")]
#[inline]
unsafe fn parse_request_tight_small_accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    debug_assert!(total <= MAX_TOTAL);
    let (method_span, path_span, version_val, pos) = match unsafe { parse_request_line_masks(buf) } {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request(out);
            return Err(e);
        }
    };
    match unsafe { crate::simd::avx2::avx2_parse_headers_into::<FUSED>(buf, pos, version_val, out.headers.as_mut_ptr(), out.headers.len(), accum) } {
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_request_line_masks(buf: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    use core::arch::x86_64::*;
    let total = buf.len();
    let (method_span, mut pos) = crate::span::request_line_prefix(buf, 0)?;
    let pstart = pos;
    // Short path: scalar scan for the space in the first 16
    // bytes. Vector setup costs more than a short path saves,
    // so paths that end here skip the mask path entirely.
    let mut q = pstart;
    let mut short_end: Option<usize> = None;
    while q + 8 <= total && q + 8 <= pstart + 16 {
        let chunk = u64::from_le_bytes(buf[q..q + 8].try_into().unwrap());
        let x = chunk ^ 0x2020202020202020u64;
        let has = (x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has != 0 { short_end = Some(q + (has.trailing_zeros() as usize / 8)); break; }
        q += 8;
    }
    if short_end.is_none() {
        while q < total && q < pstart + 16 {
            if buf[q] == b' ' { short_end = Some(q); break; }
            q += 1;
        }
    }
    if let Some(pe) = short_end {
        if pe == pstart || !crate::span::path_valid(&buf[pstart..pe]) { return Err(Error::Invalid); }
        let path_span = Span { off: pstart as u32, len: (pe - pstart) as u32 };
        pos = pe + 1;
        let (version_val, pos) = crate::span::version_and_crlf(buf, pos)?;
        return Ok((method_span, path_span, version_val, pos));
    }
    let sp_v = _mm512_set1_epi8(32i8);
    let lt32_v = _mm512_set1_epi8(32i8);
    let del_v = _mm512_set1_epi8(127i8);
    let hi_v = _mm512_set1_epi8(-128i8);
    let mut tail: [u8; 64];
    let mut bs = pstart;
    let path_end: usize;
    loop {
        if bs >= total {
            if crate::span::path_truncated_is_invalid(&buf[pstart..]) { return Err(Error::Invalid); }
            return Err(Error::Incomplete);
        }
        let (dat, keep) = if bs + 64 <= total {
            (unsafe { _mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i) }, u64::MAX)
        } else {
            tail = [0u8; 64];
            tail[..total - bs].copy_from_slice(&buf[bs..]);
            (unsafe { _mm512_loadu_si512(tail.as_ptr() as *const __m512i) }, (1u64 << (total - bs)) - 1)
        };
        // Blocks are anchored at pstart: bit indices are relative to bs.
        let sp_m = _mm512_cmpeq_epu8_mask(dat, sp_v) & keep;
        let bad_m = (_mm512_cmplt_epu8_mask(dat, lt32_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep;
        let hi_m = _mm512_cmpge_epu8_mask(dat, hi_v) & keep;
        let sp_idx = if sp_m != 0 { Some(sp_m.trailing_zeros() as usize) } else { None };
        let bad_idx = if bad_m != 0 { Some(bad_m.trailing_zeros() as usize) } else { None };
        match (sp_idx, bad_idx) {
            (Some(s), Some(b)) if b < s => return Err(Error::Invalid),
            (Some(s), _) => {
                if s > 0 && (hi_m & ((1u64 << s) - 1)) != 0 { return Err(Error::Invalid); }
                path_end = bs + s;
                break;
            }
            (None, Some(_)) => return Err(Error::Invalid),
            (None, None) => { if hi_m != 0 { return Err(Error::Invalid); } bs += 64; }
        }
    }
    if path_end == pstart { return Err(Error::Invalid); }
    let path_span = Span { off: pstart as u32, len: (path_end - pstart) as u32 };
    pos = path_end + 1;
    let (version_val, pos) = crate::span::version_and_crlf(buf, pos)?;
    Ok((method_span, path_span, version_val, pos))
}
