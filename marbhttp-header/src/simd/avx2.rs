//! AVX2 tier: 32-byte blocks, signed compares with an
//! XOR-0x80 bias for unsigned < 32. Request line is scalar.
#![allow(missing_docs)]
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
use crate::span::{Span, Header, RequestN, Error, ParseCursor};
use crate::simd::MAX_TOTAL;
use crate::simd::swar::swar_parse_headers;
use marbhttp_header_secure::FramingState;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_request_avx2<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> { unsafe { parse_request_avx2_accum(buf, out, None) } }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn parse_request_avx2_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> { unsafe { parse_request_avx2_accum(buf, out, Some(accum)) } }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn parse_request_avx2_accum<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    crate::span::reset_request(out);
    if total > MAX_TOTAL { return Err(Error::Invalid); }
    let (method_span, path_span, version_val, pos) = crate::span::parse_request_line(buf, 0)?;
    if total < 32 { return swar_parse_headers(buf, pos, method_span, path_span, version_val, out, &mut ParseCursor::default(), 0, false, accum); }
    unsafe { avx2_parse_headers(buf, pos, method_span, path_span, version_val, out, accum) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn avx2_parse_headers<const N: usize>(buf: &[u8], mut pos: usize, method_span: Span, path_span: Span, version_val: u8, out: &mut RequestN<N>, mut accum: Option<&mut FramingState>) -> Result<usize, Error> {
    let total = buf.len();
    let mut count = 0usize;
    let colon_vec = _mm256_set1_epi8(b':' as i8);
    let cr_vec = _mm256_set1_epi8(b'\r' as i8);
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let bias_vec = _mm256_set1_epi8(-128);
    let lt32_vec = _mm256_set1_epi8(-96);
    let eq127_vec = _mm256_set1_epi8(127);
    let tab_vec = _mm256_set1_epi8(9);
    let lo_vec = _mm256_set1_epi8(15);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut colon_mask: u32 = 0;
    let mut cr_mask: u32 = 0;
    let mut crlf_mask: u32 = 0;
    let mut bad_name_mask: u32 = 0;
    let mut bad_val_mask: u32 = 0;
    let mut value_only = false;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its colon and name masks.
    let mut cur_dat = _mm256_setzero_si256();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end {
                    let dat = cur_dat;
                    colon_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, colon_vec)) as u32;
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
                    colon_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, colon_vec)) as u32;
                    cr_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, cr_vec)) as u32;
                    let lf = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32;
                    crlf_mask = cr_mask | lf;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    let biased = _mm256_xor_si256(dat, bias_vec);
                    let lt32 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(lt32_vec, biased)) as u32;
                    let eq127 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, eq127_vec)) as u32;
                    let tab = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, tab_vec)) as u32;
                    bad_val_mask = (lt32 & !tab) | eq127;
                    value_only = false;
                }
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:expr) => {{
            if !($p < block_end) {
                if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                let dat = unsafe { _mm256_loadu_si256(buf.as_ptr().add(block_ptr) as *const __m256i) };
                cur_dat = dat;
                cr_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, cr_vec)) as u32;
                let lf = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32;
                crlf_mask = cr_mask | lf;
                let biased = _mm256_xor_si256(dat, bias_vec);
                let lt32 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(lt32_vec, biased)) as u32;
                let eq127 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, eq127_vec)) as u32;
                let tab = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, tab_vec)) as u32;
                bad_val_mask = (lt32 & !tab) | eq127;
                value_only = true;
            }
        }};
    }
    tier_loop!(buf, out, pos, total, count, method_span, path_span, version_val, block_ptr, block_end, colon_mask, cr_mask, crlf_mask, bad_name_mask, bad_val_mask, u32, accum)
}
