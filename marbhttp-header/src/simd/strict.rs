use crate::{is_header_name_token, is_header_value_token, is_uri_token};
#[derive(Clone, Copy, Default)]
pub struct Masks {
    pub colon: u32,
    pub cr: u32,
    pub lf: u32,
    pub space: u32,
    pub token_invalid: u32,
    pub value_invalid: u32,
    pub uri_invalid: u32,
    pub high: u32,
}
#[inline]
pub fn has_avx() -> bool {
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
    { std::is_x86_feature_detected!("avx2") }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(feature = "std")))]
    { cfg!(target_feature = "avx2") }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    { false }
}
#[inline]
fn scalar_masks(ptr: *const u8) -> Masks {
    let mut m = Masks::default();
    let mut i = 0;
    while i < 32 {
        let b = unsafe { *ptr.add(i) };
        if b == b':' { m.colon |= 1u32 << i; }
        if b == b'\r' { m.cr |= 1u32 << i; }
        if b == b'\n' { m.lf |= 1u32 << i; }
        if b == b' ' { m.space |= 1u32 << i; }
        if !is_header_name_token(b) { m.token_invalid |= 1u32 << i; }
        if !is_header_value_token(b) { m.value_invalid |= 1u32 << i; }
        if !is_uri_token(b) { m.uri_invalid |= 1u32 << i; }
        if b >= 0x80 { m.high |= 1u32 << i; }
        i += 1;
    }
    m
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn avx_token_invalid_only(ptr: *const u8) -> u32 {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let dat = unsafe { _mm256_loadu_si256(ptr as *const __m256i) };
    let zero = _mm256_setzero_si256();
    let lo = _mm256_and_si256(dat, _mm256_set1_epi8(0x0f));
    let hi = _mm256_and_si256(_mm256_srli_epi16(dat, 4), _mm256_set1_epi8(0x0f));
    let tbl = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(crate::TOKEN_LOW_TABLE.as_ptr() as *const __m128i) });
    let pow = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(crate::POW_TABLE.as_ptr() as *const __m128i) });
    let valid_tok = _mm256_and_si256(_mm256_shuffle_epi8(tbl, lo), _mm256_shuffle_epi8(pow, hi));
    _mm256_movemask_epi8(_mm256_cmpeq_epi8(valid_tok, zero)) as u32
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn avx_value_invalid_only(ptr: *const u8) -> u32 {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let dat = unsafe { _mm256_loadu_si256(ptr as *const __m256i) };
    let low20 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, _mm256_set1_epi8(0x20)), dat);
    let tab = _mm256_cmpeq_epi8(dat, _mm256_set1_epi8(0x09));
    let del = _mm256_cmpeq_epi8(dat, _mm256_set1_epi8(0x7f));
    let vbit = _mm256_andnot_si256(del, _mm256_or_si256(low20, tab));
    !(_mm256_movemask_epi8(vbit) as u32)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn avx_uri_invalid_high(ptr: *const u8) -> (u32, u32) {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let dat = unsafe { _mm256_loadu_si256(ptr as *const __m256i) };
    let high = _mm256_movemask_epi8(dat) as u32;
    let low21 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, _mm256_set1_epi8(0x21)), dat);
    let del = _mm256_cmpeq_epi8(dat, _mm256_set1_epi8(0x7f));
    let ubit = _mm256_andnot_si256(del, low21);
    (!(_mm256_movemask_epi8(ubit) as u32), high)
}
#[inline(always)]
pub fn token_invalid_mask(ptr: *const u8, avx: bool) -> u32 {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    { if avx { unsafe { avx_token_invalid_only(ptr) } } else { scalar_masks(ptr).token_invalid } }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    { let _ = avx; scalar_masks(ptr).token_invalid }
}
#[inline(always)]
pub fn value_invalid_mask(ptr: *const u8, avx: bool) -> u32 {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    { if avx { unsafe { avx_value_invalid_only(ptr) } } else { scalar_masks(ptr).value_invalid } }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    { let _ = avx; scalar_masks(ptr).value_invalid }
}
#[inline(always)]
pub fn uri_invalid_high(ptr: *const u8, avx: bool) -> (u32, u32) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    { if avx { unsafe { avx_uri_invalid_high(ptr) } } else { let m = scalar_masks(ptr); (m.uri_invalid, m.high) } }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    { let _ = avx; let m = scalar_masks(ptr); (m.uri_invalid, m.high) }
}
