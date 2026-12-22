//! AVX2 tier: 32-byte blocks, signed compares with an
//! XOR-0x80 bias for unsigned < 32. Request/response start lines are scalar/SWAR.
#![allow(missing_docs, dead_code)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
use crate::span::{Header, RequestN, ResponseN, Error};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::swar_parse_headers_into_const;
use marbhttp_header_secure::FramingState;

define_tier_entry! {
    @request
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_request_avx2,
    fused: parse_request_avx2_fused,
    accum: parse_request_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_response_avx2,
    fused: parse_response_avx2_fused,
    accum: parse_response_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline(never)]
pub(crate) unsafe fn avx2_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    hptr: *mut Header,
    hcap: usize,
) -> u64 {
    let total = buf.len();
    let lt20_vec = _mm256_set1_epi8(0x1f);
    let eq127_vec = _mm256_set1_epi8(127);
    let tab_vec = _mm256_set1_epi8(9);
    let lo_vec = _mm256_set1_epi8(15);
    let zero_vec = _mm256_setzero_si256();
    let us_vec = _mm256_set1_epi8(b'_' as i8);
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_end = 0usize;
    let mut bad_name_mask: u32 = 0;
    let mut bad_val_mask: u32 = 0;
    let mut us_mask: u32 = 0;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its name mask.
    let mut cur_dat = _mm256_setzero_si256();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 32 { $p } else { total - 32 };
                block_end = bp + 32;
                let dat = unsafe { _mm256_loadu_si256(buf.as_ptr().add(bp) as *const __m256i) };
                cur_dat = dat;
                // Shuffle A indexes by dat itself: vpshufb
                // takes the low nibble and zeroes on bit 7,
                // which is A[lo] for bytes < 128 and 0
                // (fail) for high bytes. Saves the lo AND.
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                if FUSED {
                    us_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, us_vec)) as u32;
                }
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                if FUSED {
                    us_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, us_vec)) as u32;
                }
                mask_state |= 1;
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
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                mask_state |= 2;
            }
        }};
    }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        let (end, hcur, hend, all_crlf, has_underscore) = tier_loop!(buf, hptr, hcap, pos, total, block_end, 32usize, bad_name_mask, bad_val_mask, us_mask, u32, FUSED)?;
        // SAFETY: hcur <= hend and both point into the same Header array.
        Ok((end, unsafe { hend.offset_from(hcur) as usize }, all_crlf, has_underscore))
    })();
    crate::simd::encode_hdr_res(res)
}
