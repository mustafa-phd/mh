#[inline(always)]
pub fn has_avx() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    { crate::simd::runtime::has_avx2() }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    { false }
}
