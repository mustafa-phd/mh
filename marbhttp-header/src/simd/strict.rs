#[inline(always)]
pub fn feature_bits() -> u8 {
    crate::simd::runtime::feature_bits()
}
