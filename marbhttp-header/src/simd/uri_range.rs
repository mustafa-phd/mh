//! SIMD-accelerated URI, byte-range, path, reason-phrase, and Host scanners.

use super::*;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
pub(crate) mod simd_range {
    #[inline(always)]
    pub(crate) fn range_dec_shift32(n: usize) -> u32 {
        debug_assert!((1..=4).contains(&n));
        (((4usize.wrapping_sub(n)) & 3) << 3) as u32
    }
    #[inline(always)]
    pub(crate) fn range_dec_shift64(n: usize) -> u32 {
        debug_assert!((1..=8).contains(&n));
        (((8usize.wrapping_sub(n)) & 7) << 3) as u32
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(crate) unsafe fn dec_range_u32_tail(end: *const u8, n: usize) -> u64 {
        let shift = range_dec_shift32(n);
        // SAFETY: caller guarantees `end.sub(4)` is valid for a 4-byte unaligned read and `1 <= n <= 4` (so `shift < 32`).
        let w = unsafe { core::ptr::read_unaligned(end.sub(4).cast::<u32>()).to_le() };
        crate::range::swar_dec4_le(w & (0x0f0f_0f0fu32 << shift))
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(crate) unsafe fn dec_range_u64_tail(end: *const u8, n: usize) -> u64 {
        let shift = range_dec_shift64(n);
        // SAFETY: caller guarantees `end.sub(8)` is valid for an 8-byte unaligned read and `1 <= n <= 8` (so `shift < 64`).
        let w = unsafe { core::ptr::read_unaligned(end.sub(8).cast::<u64>()).to_le() };
        crate::range::swar_dec8_le(w & (0x0f0f_0f0f_0f0f_0f0fu64 << shift))
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline]
    pub unsafe fn dec_range_u64(end: *const u8, n: usize) -> u64 {
        // SAFETY: caller guarantees `base >= 6`, `o >= n`, and `1 <= n <= 18`, keeping all backward loads within `input` at offset >= 3.
        unsafe {
            if n <= 4 {
                dec_range_u32_tail(end, n)
            } else if n <= 8 {
                dec_range_u64_tail(end, n)
            } else if n <= 16 {
                let hi = if n <= 12 { dec_range_u32_tail(end.sub(8), n - 8) } else { dec_range_u64_tail(end.sub(8), n - 8) };
                hi * 100_000_000 + dec_range_u64_tail(end, 8)
            } else {
                dec_range_u32_tail(end.sub(16), n - 16) * 10_000_000_000_000_000 + dec_range_u64_tail(end.sub(8), 8) * 100_000_000 + dec_range_u64_tail(end, 8)
            }
        }
    }
    cfg_not_static_avx512! {
        #[inline(always)]
        pub(crate) fn range_tail_shift(width: usize, rem: usize) -> u32 {
            debug_assert!((1..=width).contains(&rem) && width <= 32);
            (width.wrapping_sub(rem) & 31) as u32
        }
        #[inline(always)]
        pub(crate) fn range_pair_shift(width: usize, rem: usize) -> u32 {
            debug_assert!(rem > width && rem <= width * 2 && rem <= 63);
            (rem.wrapping_sub(width) & 63) as u32
        }
        #[inline(always)]
        pub(crate) fn shift_range_tail((a, b, c, s): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
            let r = range_tail_shift(width, rem);
            ((a >> r) as u64, (b >> r) as u64, (c >> r) as u64, (s >> r) as u64)
        }
        #[inline(always)]
        pub(crate) fn merge_range_pair((a0, b0, c0, s0): (u32, u32, u32, u32), (a1, b1, c1, s1): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
            let sh = range_pair_shift(width, rem);
            (a0 as u64 | ((a1 as u64) << sh), b0 as u64 | ((b1 as u64) << sh), c0 as u64 | ((c1 as u64) << sh), s0 as u64 | ((s1 as u64) << sh))
        }
    }
    #[inline(always)]
    pub fn range_ows_span_clean(ows: u64, p0: usize, end: usize) -> bool {
        debug_assert!(p0 <= end && end <= 63);
        let p0_sh = (p0 & 63) as u32;
        let span_sh = (end.saturating_sub(p0) & 63) as u32;
        ((ows >> p0_sh) & ((1u64 << span_sh) - 1)) == 0
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline]
    pub unsafe fn dec_range_spec_inline(ptr: *const u8, d1: usize, after: usize, n1: usize, n2: usize) -> Option<crate::range::ByteRangeSpec> {
        use crate::range::ByteRangeSpec;
        // SAFETY: caller guarantees `ptr` points at `base >= 6` inside `input`, `d1 >= n1`, and `after >= n2`.
        unsafe {
            if ((n1.wrapping_sub(1)) | (n2.wrapping_sub(1))) < 4 {
                let s = dec_range_u32_tail(ptr.add(d1), n1);
                let e = dec_range_u32_tail(ptr.add(after), n2);
                return (s <= e).then_some(ByteRangeSpec::FromTo(s, e));
            }
            if (n1 | n2) == 0 || n1 > 18 || n2 > 18 {
                return None;
            }
            if n1 == 0 {
                let v = if n2 <= 4 { dec_range_u32_tail(ptr.add(after), n2) } else { dec_range_u64(ptr.add(after), n2) };
                Some(ByteRangeSpec::Suffix(v))
            } else if n2 == 0 {
                let v = if n1 <= 4 { dec_range_u32_tail(ptr.add(d1), n1) } else { dec_range_u64(ptr.add(d1), n1) };
                Some(ByteRangeSpec::From(v))
            } else {
                let (s, e) = (dec_range_u64(ptr.add(d1), n1), dec_range_u64(ptr.add(after), n2));
                (s <= e).then_some(ByteRangeSpec::FromTo(s, e))
            }
        }
    }
    /// # Safety
    /// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
    #[inline]
    pub(crate) unsafe fn decode_range_chunk_ows_slow(
        ptr: *const u8, base: usize, rem: usize, (mut dash, ows, mut sep): (u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize,
    ) -> Result<usize, (usize, usize)> {
        let mut pos = 0usize;
        // SAFETY: Caller upholds all preconditions of `decode_range_chunk_inline`.
        unsafe {
            while sep != 0 {
                let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
                dash &= dash.wrapping_sub(1);
                sep &= sep - 1;
                let p0 = (pos + ((!(ows >> (pos & 63))).trailing_zeros() as usize)).min(after);
                if d1 < p0 || d1 >= after || (dash.trailing_zeros() as usize) < after {
                    return Err((base + pos, count));
                }
                let end = if after > p0 {
                    let tail_ows = (!ows) << (64 - after);
                    after - (tail_ows.leading_zeros() as usize).min(after - p0)
                } else {
                    after
                };
                if !range_ows_span_clean(ows, p0, end) {
                    return Err((base + pos, count));
                }
                let (n1, n2) = (d1 - p0, end - d1 - 1);
                let Some(spec) = dec_range_spec_inline(ptr, d1, end, n1, n2) else {
                    return Err((base + pos, count));
                };
                out_ptr.add(count).write(spec);
                count += 1;
                if sep != 0 {
                    let next_pos = (after + 1).min(rem);
                    pos = (next_pos + ((!(ows >> (next_pos & 63))).trailing_zeros() as usize)).min(rem);
                }
            }
        }
        Ok(count)
    }
    /// # Safety
    /// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
    #[inline]
    pub unsafe fn decode_range_chunk_inline(
        ptr: *const u8, base: usize, rem: usize, (mut dash, comma, ows, vm, mut sep): (u64, u64, u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize,
    ) -> Result<usize, (usize, usize)> {
        debug_assert!((1..=63).contains(&rem));
        let mut pos = 0usize;
        // SAFETY: Caller guarantees `ptr` points at `base >= 6` inside `input` with at least `rem` valid bytes (`1 <= rem <= 63`),
        // and `out_ptr.add(count..count + sep.count_ones())` is valid for writes.
        unsafe {
            if ((ows & !(comma << 1)) & vm) != 0 {
                return decode_range_chunk_ows_slow(ptr, base, rem, (dash, ows, sep), out_ptr, count);
            }
            while sep != 0 {
                let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
                dash &= dash.wrapping_sub(1);
                sep &= sep - 1;
                if d1 < pos || d1 >= after || (dash.trailing_zeros() as usize) < after {
                    return Err((base + pos, count));
                }
                let (n1, n2) = (d1 - pos, after - d1 - 1);
                let Some(spec) = dec_range_spec_inline(ptr, d1, after, n1, n2) else {
                    return Err((base + pos, count));
                };
                out_ptr.add(count).write(spec);
                count += 1;
                if sep != 0 {
                    let next_bit = ((after + 1) & 63) as u32;
                    pos = after + 1 + (((ows >> next_bit) & 1) as usize);
                }
            }
        }
        Ok(count)
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
pub use simd_range::*;
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
macro_rules! range_classify_vec {
    ($v:expr, $mm:ident, $gt:ident, $add:ident, $eq:ident, $or:ident, $andnot:ident, $s1:ident) => {{
        let (vd, vc, vows) = ($eq($v, $s1(b'-' as i8)), $eq($v, $s1(b',' as i8)), $or($eq($v, $s1(b' ' as i8)), $eq($v, $s1(b'\t' as i8))));
        let vbad = $andnot($or($or(vd, vc), vows), $gt($add($v, $s1(80)), $s1(-119)));
        ($mm(vbad) as u32, $mm(vd) as u32, $mm(vc) as u32, $mm(vows) as u32)
    }};
}
cfg_not_static_avx512! {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn load_range_masks_16(base: usize, rem: usize, mut m16: impl FnMut(usize) -> (u32, u32, u32, u32)) -> (u64, u64, u64, u64) {
        if rem > 16 {
            merge_range_pair(m16(base), m16(base + rem - 16), 16, rem)
        } else {
            shift_range_tail(m16(base + rem - 16), 16, rem)
        }
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn load_range_masks_sse2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
        debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
        unsafe { load_range_masks_16(base, rem, |off| range_classify_vec!(load16_ptr(bptr, off), _mm_movemask_epi8, _mm_cmpgt_epi8, _mm_add_epi8, _mm_cmpeq_epi8, _mm_or_si128, _mm_andnot_si128, _mm_set1_epi8)) }
    }
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg(target_arch = "x86_64")]
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
    #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    pub unsafe fn load_range_masks_avx2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
        debug_assert!((1..=63).contains(&rem) && base + rem >= 16);
        // SAFETY: Caller verified AVX2 and guarantees `1 <= rem <= 63` and `base + rem >= 16` within `input`.
        unsafe {
            let m32 = |off: usize| {
                range_classify_vec!(
                    _mm256_loadu_si256(bptr.add(off).cast()),
                    _mm256_movemask_epi8,
                    _mm256_cmpgt_epi8,
                    _mm256_add_epi8,
                    _mm256_cmpeq_epi8,
                    _mm256_or_si256,
                    _mm256_andnot_si256,
                    _mm256_set1_epi8
                )
            };
            if rem > 32 {
                merge_range_pair(m32(base), m32(base + rem - 32), 32, rem)
            } else if base + rem >= 32 {
                shift_range_tail(m32(base + rem - 32), 32, rem)
            } else {
                load_range_masks_sse2(bptr, base, rem)
            }
        }
    }
}
/// # Safety
/// `bptr` must be valid for `base + rem` bytes (`1 <= rem <= 63`, `base >= 6`), and `out` must have room for decoded ranges.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn validate_and_decode_range_chunk(
    bptr: *const u8, base: usize, rem: usize, is_last: bool, (bad, mut dash, comma, ows): (u64, u64, u64, u64), out: &mut [crate::range::ByteRangeSpec], count: usize,
) -> Result<(usize, usize), (usize, usize)> {
    debug_assert!((1..=63).contains(&rem));
    let (end_bit, vm, sep) = if is_last {
        (rem, !0u64, comma | (1u64 << (rem & 63)))
    } else {
        if comma == 0 {
            return Err((base, count));
        }
        let eb = 63 - comma.leading_zeros() as usize;
        (eb, (1u64 << (eb & 63)) - 1, comma)
    };
    let num_ranges = sep.count_ones() as usize;
    dash &= vm;
    if (bad & vm) != 0 || dash.count_ones() as usize != num_ranges || count + num_ranges > out.len() {
        return Err((base, count));
    }
    // SAFETY: Caller guarantees `bptr` is valid for `base + rem` bytes and `count + num_ranges <= out.len()`.
    let next_count = unsafe { decode_range_chunk_inline(bptr.add(base), base, rem, (dash, comma, ows, vm, sep), out.as_mut_ptr(), count)? };
    Ok((end_bit, next_count))
}
/// # Safety
/// `input.len() >= 16` and `load_masks(bptr, base, rem)` must return valid classification masks for `base..base + rem`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn parse_byte_ranges_loop<const MAX_CHUNK: usize>(
    input: &[u8], out: &mut [crate::range::ByteRangeSpec], mut load_masks: impl FnMut(*const u8, usize, usize) -> (u64, u64, u64, u64),
) -> Result<usize, (usize, usize)> {
    let (len, mut base, mut count) = (input.len(), 6usize, 0usize);
    if len < 16 {
        return Err((6, 0));
    }
    let bptr = input.as_ptr();
    loop {
        let (rem, is_last) = ((len - base).min(MAX_CHUNK), len - base <= MAX_CHUNK);
        let masks = load_masks(bptr, base, rem);
        // SAFETY: `len >= 16`, `base >= 6`, and `1 <= rem <= MAX_CHUNK <= 63`.
        let (end_bit, next_count) = unsafe { validate_and_decode_range_chunk(bptr, base, rem, is_last, masks, out, count)? };
        count = next_count;
        if is_last {
            return Ok(count);
        }
        base += end_bit + 1;
        while base < len && (input[base] == b' ' || input[base] == b'\t') {
            base += 1;
        }
        if base >= len {
            return Err((len, count));
        }
    }
}
cfg_not_static_avx512! {
    def_avx2_fn!(noinline_x64 fn parse_byte_ranges_avx2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
        // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `len >= 16` and bounds on all loads/writes.
        unsafe { parse_byte_ranges_x86_body!(loop true, input, out) }
    });
    def_avx2_fn!(x64 fn parse_byte_ranges_avx2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
        // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `16 <= len <= 38` and bounds on all loads/writes.
        unsafe { parse_byte_ranges_x86_body!(single true, input, out) }
    });
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(never)]
pub fn parse_byte_ranges_sse2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; length/bounds checks in macro body keep all loads in bounds.
    unsafe { parse_byte_ranges_x86_body!(loop false, input, out) }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(always)]
pub(crate) fn parse_byte_ranges_sse2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; macro enforces `16 <= len <= 38`, so `10 <= rem <= 32` and all 16-byte loads are in-bounds.
    unsafe { parse_byte_ranges_x86_body!(single false, input, out) }
}
/// # Safety
/// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
    target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
)]
#[inline]
pub(crate) unsafe fn load_range_masks_avx512(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    // SAFETY: Caller verified AVX-512F/BW/VL and `1 <= rem <= 64`, `base + rem <= input.len()`.
    unsafe {
        let k = avx512_ctl_tail_mask(rem);
        let v = if rem >= 64 { _mm512_loadu_si512(bptr.add(base).cast()) } else { _mm512_maskz_loadu_epi8(k, bptr.add(base).cast()) };
        let dm = _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b'-' as i8));
        let cm = _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b',' as i8));
        let ows = _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b' ' as i8)) | _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b'\t' as i8));
        let dig = _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(v, _mm512_set1_epi8(b'0' as i8)), _mm512_set1_epi8(9));
        let bad = (!(dm | cm | ows | dig)) & k;
        (bad, dm, cm, ows)
    }
}
/// # Safety
/// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
    target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
)]
#[inline(never)]
pub(crate) unsafe fn parse_byte_ranges_avx512(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: Caller verified AVX-512F/BW/VL; `parse_byte_ranges_loop` enforces `base < len` and `1 <= rem <= 63`.
    unsafe { parse_byte_ranges_loop::<63>(input, out, |bptr, base, rem| load_range_masks_avx512(bptr, base, rem)) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_byte_ranges_fast_x86(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    if !allow_sse2_fast() || input.len() < 16 {
        return Err((6, 0));
    }
    if input.len() <= 38 {
        return try_x86_64_simd!(parse_byte_ranges_avx512(input, out), parse_byte_ranges_avx2_single(input, out), parse_byte_ranges_sse2_single(input, out));
    }
    try_x86_64_simd!(parse_byte_ranges_avx512(input, out), parse_byte_ranges_avx2(input, out), parse_byte_ranges_sse2(input, out))
}
def_neon_fn!(inline pub unsafe fn range_classify_neon(v: uint8x16_t) -> (u32, u32, u32, u32) {
    // SAFETY: NEON is enabled on this function.
    unsafe {
        let vd = vceqq_u8(v, vdupq_n_u8(b'-'));
        let vc = vceqq_u8(v, vdupq_n_u8(b','));
        let vows = vorrq_u8(vceqq_u8(v, vdupq_n_u8(b' ')), vceqq_u8(v, vdupq_n_u8(b'\t')));
        let vdig = vcleq_u8(vsubq_u8(v, vdupq_n_u8(b'0')), vdupq_n_u8(9));
        let vbad = vmvnq_u8(vorrq_u8(vorrq_u8(vd, vc), vorrq_u8(vows, vdig)));
        (neon_mask_nonzero(vbad) as u32, neon_mask_nonzero(vd) as u32, neon_mask_nonzero(vc) as u32, neon_mask_nonzero(vows) as u32)
    }
});
def_neon_fn!(inline pub(crate) unsafe fn load_range_masks_neon(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
    // SAFETY: NEON is enabled; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
    unsafe { load_range_masks_16(base, rem, |off| range_classify_neon(vld1q_u8(bptr.add(off)))) }
});
def_neon_fn!(inline pub(crate) unsafe fn parse_byte_ranges_neon_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    let len = input.len();
    if !(16..=38).contains(&len) {
        return Err((6, 0));
    }
    let rem = len - 6;
    // SAFETY: NEON is enabled; caller verified `16 <= len <= 38`, so `10 <= rem <= 32`.
    unsafe {
        let bptr = input.as_ptr();
        let (bad, dm, cm, ows) = load_range_masks_neon(bptr, 6, rem);
        if bad == 0 && cm == 0 && dm != 0 && (dm & (dm - 1)) == 0 {
            let p0 = ows.trailing_ones() as usize;
            let dash = dm.trailing_zeros() as usize;
            if p0 <= dash {
                let mut e = rem;
                while e > dash + 1 && ((ows >> (e - 1)) & 1) != 0 {
                    e -= 1;
                }
                if e > p0 + 1 && range_ows_span_clean(ows, p0, e) {
                    let (s_len, e_len) = (dash - p0, e - (dash + 1));
                    if let Some(sp) = dec_range_spec_inline(bptr.add(6), dash, e, s_len, e_len) {
                        if out.is_empty() {
                            return Err((6, 0));
                        }
                        *out.as_mut_ptr() = sp;
                        return Ok(1);
                    }
                }
            }
        }
        Err((6, 0))
    }
});
def_neon_fn!(never pub(crate) unsafe fn parse_byte_ranges_neon(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: NEON is enabled; `parse_byte_ranges_loop` enforces `len >= 16` and `1 <= rem <= 32`.
    unsafe { parse_byte_ranges_loop::<32>(input, out, |bptr, base, rem| load_range_masks_neon(bptr, base, rem)) }
});
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn parse_byte_ranges_fast_neon(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    if !allow_neon_fast() || input.len() < 16 {
        return Err((6, 0));
    }
    if input.len() <= 38 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `16 <= input.len() <= 38`.
        if let Ok(n) = unsafe { parse_byte_ranges_neon_single(input, out) } {
            return Ok(n);
        }
    }
    // SAFETY: NEON verified by `allow_neon_fast()` and `input.len() >= 16`.
    unsafe { parse_byte_ranges_neon(input, out) }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
#[inline]
pub(crate) unsafe fn nibble_lut_bad_128(lo_t: __m128i, hi_t: __m128i, m0f: __m128i, z: __m128i, d: __m128i) -> __m128i {
    _mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z)
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn nibble_lut_bad_256(lo_t: __m256i, hi_t: __m256i, m0f: __m256i, z: __m256i, d: __m256i) -> __m256i {
    _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, d), z)
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
#[inline]
pub unsafe fn nibble_lut_bad_512_mask(lo_t: __m512i, hi_t: __m512i, m0f: __m512i, z: __m512i, d: __m512i) -> u64 {
    let ok = _mm512_and_si512(_mm512_shuffle_epi8(lo_t, d), _mm512_shuffle_epi8(hi_t, _mm512_and_si512(_mm512_srli_epi16::<4>(d), m0f)));
    _mm512_cmpeq_epi8_mask(ok, z)
}
def_neon_fn!(inline pub(crate) unsafe fn nibble_lut_bad_neon(lo_t: uint8x16_t, hi_t: uint8x16_t, m0f: uint8x16_t, zero: uint8x16_t, d: uint8x16_t) -> uint8x16_t {
    let ok = vandq_u8(vqtbl1q_u8(lo_t, vandq_u8(d, m0f)), vqtbl1q_u8(hi_t, vshrq_n_u8::<4>(d)));
    vceqq_u8(ok, zero)
});
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! path_scan_chunks {
    ($w:expr, $fused:expr, $buf:expr, $pos:expr, $path_ok:expr, |$ptr:ident, $p:ident| $load_stop:expr, |$d1:ident| $bad_mask:expr, |$d2:ident| $all_ok:expr) => {{
        let (total, $ptr, mut $p) = ($buf.len(), $buf.as_ptr(), $pos);
        'psc: {
            while $p + $w <= total {
                let (d, s): (_, u64) = $load_stop;
                if s != 0 {
                    let o = s.trailing_zeros() as usize;
                    if $buf[$p + o] != b' ' {
                        break 'psc Ok(PathScan::Invalid);
                    }
                    if $fused && *$path_ok && o > 0 {
                        let $d1 = &d;
                        *$path_ok = ($bad_mask & ((1u64 << o) - 1)) == 0;
                    }
                    break 'psc Ok(PathScan::Space($p + o));
                }
                if $fused && *$path_ok {
                    let $d2 = &d;
                    *$path_ok = $all_ok;
                }
                $p += $w;
            }
            Err($p)
        }
    }};
}
def_sse42_fn!(x64 fn path_scan_fused_ssse3(buf: &[u8], pos: usize, path_ok: &mut bool) -> Result<PathScan, usize> {
    // SAFETY: caller verified SSE4.2/SSSE3; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 16 <= total`.
    unsafe {
        let (v_off, v_lim, lo_t, hi_t, m0f, z) = (
            _mm_set1_epi8(0x5f),
            _mm_set1_epi8(-35i8),
            _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()),
            _mm_loadu_si128(TCHAR_B.as_ptr().cast()),
            _mm_set1_epi8(0x0f),
            _mm_setzero_si128(),
        );
        path_scan_chunks!(
            16,
            true,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm_loadu_si128(ptr.add(p).cast());
                (d, (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d, v_off), v_lim)) as u32) as u64)
            },
            |d| (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, *d)) as u32) as u64,
            |d| (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, *d)) as u32) == 0
        )
    }
});
#[inline]
pub fn path_scan_inner<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    #[cfg(target_arch = "x86_64")]
    let mut pos = pos;
    #[cfg(target_arch = "x86_64")]
    let total = buf.len();
    #[cfg(target_arch = "x86_64")]
    if total.saturating_sub(pos) >= 16 {
        if FUSED {
            dispatch_sse42!(match path_scan_fused_ssse3(buf, pos, path_ok) {
                Ok(r) => return r,
                Err(np) => pos = np,
            });
        }
        if allow_sse2_fast() && total.saturating_sub(pos) >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; `path_scan_chunks!` guards `p + 16 <= buf.len()`.
            let r = unsafe {
                let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
                path_scan_chunks!(
                    16,
                    FUSED,
                    buf,
                    pos,
                    path_ok,
                    |ptr, p| {
                        let d = _mm_loadu_si128(ptr.add(p).cast());
                        (p, (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d, v_off), v_lim)) as u32) as u64)
                    },
                    |p| {
                        let c = &buf[*p..*p + 16];
                        let mut bad = 0u64;
                        for (i, &b) in c.iter().enumerate() {
                            if !((b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_') {
                                bad |= 1u64 << i;
                            }
                        }
                        bad
                    },
                    |p| (marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p)) | marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p + 8))) == 0
                )
            };
            match r {
                Ok(scan) => return scan,
                Err(np) => pos = np,
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && buf.len().saturating_sub(pos) >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() - pos >= 16`.
        return unsafe { path_scan_neon_16::<FUSED>(buf, pos, path_ok) };
    }
    path_scan_swar_tail::<FUSED>(buf, pos, path_ok)
}
#[inline(always)]
pub(crate) fn path_scan_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    path_scan_inner::<true>(buf, pos, path_ok)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn finish_reason_mask(buf: &[u8], rs: usize, mask: u32) -> Option<(Span, usize, bool)> {
    if mask != 0 {
        let at = rs + mask.trailing_zeros() as usize;
        if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
            return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
        }
    }
    None
}
def_avx2_fn!(x64 fn scan_reason_fast_avx2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: caller verified AVX2 and `rs + 32 <= buf.len()`.
    let mask = unsafe { _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8(33), _mm256_add_epi8(_mm256_loadu_si256(buf.as_ptr().add(rs).cast()), _mm256_set1_epi8(1)))) as u32 };
    finish_reason_mask(buf, rs, mask)
});
/// # Safety
/// CPU must support AVX-512F/BW/VL and `rs < buf.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub(crate) unsafe fn scan_reason_fast_avx512(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    let rem = buf.len().saturating_sub(rs);
    if rem == 0 {
        return None;
    }
    // SAFETY: caller verified AVX-512F/BW/VL; masked load keeps `< 64` tail loads strictly in bounds.
    let mask = unsafe {
        if rem >= 64 {
            _mm512_cmplt_epi8_mask(_mm512_add_epi8(_mm512_loadu_si512(buf.as_ptr().add(rs).cast()), _mm512_set1_epi8(1)), _mm512_set1_epi8(33))
        } else {
            let k = avx512_ctl_tail_mask(rem);
            let v = _mm512_maskz_loadu_epi8(k, buf.as_ptr().add(rs).cast());
            _mm512_mask_cmplt_epi8_mask(k, _mm512_add_epi8(v, _mm512_set1_epi8(1)), _mm512_set1_epi8(33))
        }
    };
    if mask != 0 {
        let at = rs + mask.trailing_zeros() as usize;
        if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
            return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
        }
    }
    None
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn scan_reason_fast_sse2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    if allow_sse2_fast() && rs + 16 <= buf.len() {
        // SAFETY: SSE2 is baseline on x86_64; `rs + 16 <= buf.len()`.
        let mask = unsafe { _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(load16_sse2(buf, rs), _mm_set1_epi8(1)))) as u32 };
        return finish_reason_mask(buf, rs, mask);
    }
    None
}
def_neon_fn!(inline pub(crate) unsafe fn scan_reason_fast_neon(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: Caller verified NEON support and `rs + 16 <= buf.len()`.
    // Any byte `< 32` or `>= 127` (including DEL and all non-ASCII `0x80..=0xFF`) sets a nibble,
    // so non-ASCII reason phrases fall back to scalar UTF-8 validation rather than claiming `ascii = true`.
    let nm = unsafe {
        let d = vld1q_u8(buf.as_ptr().add(rs));
        neon_nibble_mask(vorrq_u8(vcltq_u8(d, vdupq_n_u8(32)), vcgeq_u8(d, vdupq_n_u8(127))))
    };
    if nm == 0 {
        return None;
    }
    finish_reason_mask(buf, rs, 1u32 << (nm.trailing_zeros() >> 2))
});
#[inline(always)]
pub(crate) fn scan_reason_fast_baseline(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    return scan_reason_fast_sse2(buf, rs);
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && rs + 16 <= buf.len() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `rs + 16 <= buf.len()`.
        return unsafe { scan_reason_fast_neon(buf, rs) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (buf, rs);
        None
    }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2 and all buffer offsets must stay in bounds.
#[inline(always)]
pub(crate) unsafe fn scan_reason_fast_tier<const ASSUME_AVX2: bool>(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if ASSUME_AVX2 && rs + 32 <= buf.len() {
        // SAFETY: caller guarantees AVX2+BMI1+BMI2 when `ASSUME_AVX2` is true and `rs + 32 <= buf.len()`.
        return unsafe { scan_reason_fast_avx2(buf, rs) };
    }
    scan_reason_fast_baseline(buf, rs)
}
#[inline(always)]
pub(crate) fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if rs < buf.len() {
        dispatch_avx512!(return scan_reason_fast_avx512(buf, rs));
    }
    #[cfg(target_arch = "x86_64")]
    if rs + 32 <= buf.len() {
        dispatch_avx2!(return scan_reason_fast_avx2(buf, rs));
    }
    scan_reason_fast_baseline(buf, rs)
}
def_avx2_fn!(fn path_scan_avx2_32[const FUSED: bool](buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 32 <= total`.
    let r = unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        let (lo_t, hi_t, m0f, z) = if FUSED {
            (
                _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
                _mm256_set1_epi8(0x0f),
                _mm256_setzero_si256(),
            )
        } else {
            (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256())
        };
        path_scan_chunks!(
            32,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm256_loadu_si256(ptr.add(p).cast());
                (d, (_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32) as u64)
            },
            |d| (_mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, *d)) as u32) as u64,
            |d| (_mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, *d)) as u32) == 0
        )
    };
    match r {
        Ok(scan) => scan,
        Err(np) if FUSED => path_scan_fused(buf, np, path_ok),
        Err(np) => path_scan(buf, np),
    }
});
/// # Safety
/// CPU must support AVX-512F/BW/VL + AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
    target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
)]
#[inline]
pub unsafe fn path_scan_avx512_64<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX-512F/BW/VL + AVX2+BMI1+BMI2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 64 <= total`.
    unsafe {
        let (v33, v127) = (_mm512_set1_epi8(33i8), _mm512_set1_epi8(127i8));
        let (lo_t, hi_t, m0f, z) = if FUSED {
            (_mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm512_set1_epi8(0x0f), _mm512_setzero_si512())
        } else {
            (_mm512_setzero_si512(), _mm512_setzero_si512(), _mm512_setzero_si512(), _mm512_setzero_si512())
        };
        let np = match path_scan_chunks!(
            64,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm512_loadu_si512(ptr.add(p).cast());
                (d, _mm512_cmplt_epu8_mask(d, v33) | _mm512_cmpge_epu8_mask(d, v127))
            },
            |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, *d),
            |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, *d) == 0
        ) {
            Ok(scan) => return scan,
            Err(np) => np,
        };
        let rem = buf.len().saturating_sub(np);
        if rem > 0 {
            let k = avx512_ctl_tail_mask(rem);
            let d = _mm512_maskz_loadu_epi8(k, buf.as_ptr().add(np).cast());
            let stop = _mm512_mask_cmplt_epu8_mask(k, d, v33) | _mm512_mask_cmpge_epu8_mask(k, d, v127);
            if stop != 0 {
                let j = stop.trailing_zeros() as usize;
                let end = np + j;
                if FUSED && *path_ok && j > 0 {
                    let pre = (1u64 << j) - 1;
                    *path_ok = (nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d) & pre) == 0;
                }
                return if buf[end] == b' ' { PathScan::Space(end) } else { PathScan::Invalid };
            }
            if FUSED && *path_ok {
                *path_ok = (nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d) & k) == 0;
            }
        }
        PathScan::Eof
    }
}
def_neon_fn!(inline pub(crate) unsafe fn path_scan_neon_16<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: Caller verified NEON support; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs; `path_scan_chunks!` guards `p + 16 <= total`.
    let np = match unsafe {
        let (v33, v127) = (vdupq_n_u8(33), vdupq_n_u8(127));
        let (lo_t, hi_t, m0f, z) = if FUSED { (vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0)) } else { (vdupq_n_u8(0), vdupq_n_u8(0), vdupq_n_u8(0), vdupq_n_u8(0)) };
        path_scan_chunks!(
            16,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = vld1q_u8(ptr.add(p));
                (d, neon_mask_nonzero(vorrq_u8(vcltq_u8(d, v33), vcgeq_u8(d, v127))))
            },
            |d| neon_mask_nonzero(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)),
            |d| vmaxvq_u8(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)) == 0
        )
    } {
        Ok(scan) => return scan,
        Err(np) => np,
    };
    path_scan_swar_tail::<FUSED>(buf, np, path_ok)
});
#[inline]
pub(crate) fn path_scan_resume_inner<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    let rem = buf.len().saturating_sub(pos);
    #[cfg(target_arch = "x86_64")]
    if rem >= 16 {
        dispatch_avx512!(return path_scan_avx512_64::<FUSED>(buf, pos, path_ok));
    }
    if rem >= 32 {
        dispatch_avx2!(return path_scan_avx2_32::<FUSED>(buf, pos, path_ok));
    }
    #[cfg(target_arch = "aarch64")]
    if rem >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `rem >= 16`.
        return unsafe { path_scan_neon_16::<FUSED>(buf, pos, path_ok) };
    }
    if FUSED {
        path_scan_fused(buf, pos, path_ok)
    } else {
        path_scan(buf, pos)
    }
}
#[inline(always)]
pub(crate) fn path_scan_resume(buf: &[u8], pos: usize) -> PathScan {
    let mut pok = false;
    path_scan_resume_inner::<false>(buf, pos, &mut pok)
}
#[inline(always)]
pub(crate) fn path_scan_resume_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    path_scan_resume_inner::<true>(buf, pos, path_ok)
}

#[cfg(target_arch = "x86_64")]
macro_rules! host_char_masks_body {
    ($bytes:expr, $set1:ident, $or:ident, $and:ident, $add:ident, $cmpgt:ident, $cmpeq:ident, $mask:ident) => {{
        let lower = $or($bytes, $set1(0x20));
        let not_alpha = $cmpgt($add(lower, $set1(31)), $set1(-103));
        let not_num_dot_dash = $or($cmpgt($add($bytes, $set1(83)), $set1(-116)), $cmpeq($bytes, $set1(b'/' as i8)));
        ($mask($and(not_alpha, not_num_dot_dash)) as u32, $mask($cmpeq($bytes, $set1(b'.' as i8))) as u32)
    }};
}
/// Classifies 16 bytes of a `Host` header value into `(bad_mask, dot_mask)` using SSE2.
///
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn host_char_masks_128(bytes: __m128i) -> (u32, u32) {
    // SAFETY: SSE2 is baseline on x86_64.
    unsafe { host_char_masks_body!(bytes, _mm_set1_epi8, _mm_or_si128, _mm_and_si128, _mm_add_epi8, _mm_cmpgt_epi8, _mm_cmpeq_epi8, _mm_movemask_epi8) }
}
/// Classifies 32 bytes of a `Host` header value into `(bad_mask, dot_mask)` using AVX2.
///
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn host_char_masks_256(bytes: __m256i) -> (u32, u32) {
    host_char_masks_body!(bytes, _mm256_set1_epi8, _mm256_or_si256, _mm256_and_si256, _mm256_add_epi8, _mm256_cmpgt_epi8, _mm256_cmpeq_epi8, _mm256_movemask_epi8)
}
cfg_not_static_avx512! {
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn host16_sse2(b: &[u8], off: usize) -> (u32, u32) {
        if off.checked_add(16).is_none_or(|e| e > b.len()) {
            return (0xffff, 0);
        }
        // SAFETY: SSE2 is baseline on x86_64 and `off + 16 <= b.len()` is checked above.
        unsafe { host_char_masks_128(load16_sse2(b, off)) }
    }
}
#[cfg(any(
    target_arch = "aarch64",
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    )
))]
macro_rules! host_masks_16 {
    ($off:expr, $len:expr, |$at:ident| $scan16:expr) => {{
        let (off, len) = ($off, $len);
        if len <= 16 {
            if off + len >= 16 {
                let $at = off + len - 16;
                let ((b, d), sh) = ($scan16, 16 - len);
                (b >> sh, d >> sh)
            } else {
                let $at = 0usize;
                let ((b, d), m) = ($scan16, (1u32 << len) - 1);
                ((b >> off) & m, (d >> off) & m)
            }
        } else {
            let $at = off;
            let (b0, d0) = $scan16;
            let $at = off + len - 16;
            let (b1, d1) = $scan16;
            let sh = len - 16;
            (b0 | (b1 << sh), d0 | (d1 << sh))
        }
    }};
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn host_valid_from_masks(buf: &[u8], off: usize, len: usize, bh: u32, mut dm: u32) -> bool {
    let mut hlen = len;
    if bh != 0 {
        let cp = bh.trailing_zeros() as usize;
        if cp == 0 || cp >= len || buf[off + cp] != b':' || !port_valid_fast(&buf[off + cp + 1..off + len]) {
            return false;
        }
        hlen = cp;
        dm &= (1u32 << hlen) - 1;
    }
    let had_tdot = hlen > 1 && buf[off + hlen - 1] == b'.';
    let rlen = hlen - usize::from(had_tdot);
    if had_tdot {
        dm &= (1u32 << rlen) - 1;
    }
    if ((dm & 1) | (dm & (dm >> 1)) | (dm >> (rlen - 1))) != 0 {
        return false;
    }
    let last_off = if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize };
    !buf[off + last_off].is_ascii_digit() || (!had_tdot && rlen <= 15 && dm.count_ones() == 3 && buf[off].is_ascii_digit() && fast_ipv4_inline(&buf[off..off + rlen]))
}
def_neon_fn!(inline pub(crate) unsafe fn host_valid_fast_neon(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    // SAFETY: NEON is enabled; `buf.len() >= 16` and `off + len <= buf.len()`.
    let (bh, dm) = unsafe {
        let ptr = buf.as_ptr();
        let (v20, va, v25, v0, v9, vdash, vdot) = (vdupq_n_u8(0x20), vdupq_n_u8(b'a'), vdupq_n_u8(25), vdupq_n_u8(b'0'), vdupq_n_u8(9), vdupq_n_u8(b'-'), vdupq_n_u8(b'.'));
        host_masks_16!(off, len, |at| {
            let d = vld1q_u8(ptr.add(at));
            let is_a = vcleq_u8(vsubq_u8(vorrq_u8(d, v20), va), v25);
            let is_d = vcleq_u8(vsubq_u8(d, v0), v9);
            let is_dot = vceqq_u8(d, vdot);
            let ok = vorrq_u8(vorrq_u8(is_a, is_d), vorrq_u8(vceqq_u8(d, vdash), is_dot));
            (neon_mask_nonzero(vmvnq_u8(ok)) as u32, neon_mask_nonzero(is_dot) as u32)
        })
    };
    host_valid_from_masks(buf, off, len, bh, dm)
});
cfg_not_static_avx512! {
    def_avx2_fn!(x64 fn host_valid_fast_avx2(buf: &[u8], hs: Span) -> bool {
        let (off, len) = (hs.off as usize, hs.len as usize);
        if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 32 {
            return false;
        }
        // SAFETY: Caller verified AVX2 and `buf.len() >= 32`, `off + len <= buf.len()`.
        let (bh, dm) = unsafe {
            let (at, sh) = if off + len >= 32 { (off + len - 32, 32 - len) } else { (0, off) };
            let (b, d) = host_char_masks_256(_mm256_loadu_si256(buf.as_ptr().add(at).cast()));
            if off + len >= 32 {
                (b >> sh, d >> sh)
            } else {
                let m = if len == 32 { u32::MAX } else { (1u32 << len) - 1 };
                ((b >> sh) & m, (d >> sh) & m)
            }
        };
        host_valid_from_masks(buf, off, len, bh, dm)
    });
}
/// # Safety
/// CPU must support AVX-512F/BW/VL.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub(crate) unsafe fn host_valid_fast_avx512(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() {
        return false;
    }
    // SAFETY: Caller verified AVX-512F/BW/VL and `off + len <= buf.len()`, `1 <= len <= 32`.
    let (bh, dm) = unsafe {
        let k = avx512_ctl_tail_mask(len);
        let bytes = _mm512_maskz_loadu_epi8(k, buf.as_ptr().add(off).cast());
        let lo = _mm512_or_si512(bytes, _mm512_set1_epi8(0x20));
        let is_alpha = _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(lo, _mm512_set1_epi8(b'a' as i8)), _mm512_set1_epi8(25));
        let is_digit = _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(bytes, _mm512_set1_epi8(b'0' as i8)), _mm512_set1_epi8(9));
        let is_dash = _mm512_mask_cmpeq_epi8_mask(k, bytes, _mm512_set1_epi8(b'-' as i8));
        let is_dot = _mm512_mask_cmpeq_epi8_mask(k, bytes, _mm512_set1_epi8(b'.' as i8));
        let bad = (!(is_alpha | is_digit | is_dash | is_dot)) & k;
        (bad as u32, is_dot as u32)
    };
    host_valid_from_masks(buf, off, len, bh, dm)
}
#[inline(always)]
pub(crate) fn host_valid_fast(buf: &[u8], hs: Span) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        try_x86_64_simd!(
            host_valid_fast_avx512(buf, hs) || host_valid_cold(buf, hs),
            (if buf.len() >= 32 {
                host_valid_fast_avx2(buf, hs)
            } else if allow_sse2_fast() {
                host_valid_fast_sse2(buf, hs)
            } else {
                false
            }) || host_valid_cold(buf, hs),
            (allow_sse2_fast() && host_valid_fast_sse2(buf, hs)) || host_valid_cold(buf, hs)
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "aarch64")]
        if allow_neon_fast() {
            // SAFETY: NEON verified by `allow_neon_fast()`.
            if unsafe { host_valid_fast_neon(buf, hs) } {
                return true;
            }
        }
        host_valid_cold(buf, hs)
    }
}
cfg_not_static_avx512! {
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
        let (off, len) = (hs.off as usize, hs.len as usize);
        if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
            return false;
        }
        let (bh, dm) = host_masks_16!(off, len, |at| host16_sse2(buf, at));
        host_valid_from_masks(buf, off, len, bh, dm)
    }
}

/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
pub(crate) unsafe fn check_pct_mask_ptr(ptr: *const u8, len: usize, base: usize, mut mask: u64) -> bool {
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes and every set bit `k` in `mask` satisfies `base + k < len`.
    // Guarding `idx + 2 < len` before dereferencing `idx + 1` and `idx + 2` keeps all loads in bounds.
    unsafe {
        while mask != 0 {
            let idx = base + mask.trailing_zeros() as usize;
            if idx + 2 >= len || !is_ascii_hex_pair(*ptr.add(idx + 1), *ptr.add(idx + 2)) {
                return false;
            }
            mask &= mask.wrapping_sub(1);
        }
        true
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! scan_uri_pq_loop {
    ($w:expr, $s:expr, $base_off:expr, |$ptr:ident, $len:ident, $off:ident| $scan_chunk:expr) => {{
        let ($ptr, $len) = ($s.as_ptr(), $s.len());
        let mut q: Option<usize> = None;
        let mut cur_off = 0usize;
        'pq: loop {
            let $off = if cur_off + $w < $len { cur_off } else { $len - $w };
            let Some(qm): Option<u64> = $scan_chunk else {
                break 'pq None;
            };
            if q.is_none() && qm != 0 {
                q = Some($off + qm.trailing_zeros() as usize);
            }
            if cur_off + $w >= $len {
                break 'pq Some(make_uri_pq($base_off, $len, q));
            }
            cur_off += $w;
        }
    }};
    (checked $w:expr, $s:expr, $base_off:expr, |$ptr:ident, $len:ident, $off:ident| $masks:expr) => {
        scan_uri_pq_loop!($w, $s, $base_off, |$ptr, $len, $off| {
            let (m, pct, qm): (u64, u64, u64) = $masks;
            if m != 0 && ((m & !pct) != 0 || !check_pct_mask_ptr($ptr, $len, $off, m)) {
                None
            } else {
                Some(qm)
            }
        })
    };
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
pub(crate) unsafe fn check_pchar_pct_avx2(ptr: *const u8, len: usize, off: usize, d: __m256i, bad_m: u32, shift: usize) -> bool {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `ptr` is valid for `len` bytes.
    unsafe {
        let pct_m = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, _mm256_set1_epi8(b'%' as i8))) as u32) >> shift;
        (bad_m & !pct_m) == 0 && check_pct_mask_ptr(ptr, len, off, u64::from(bad_m))
    }
}
cfg_not_static_avx512! {
    def_avx2_fn!(x64 fn scan_uri_pq_avx2(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `s.len() >= 32`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
        unsafe {
            let (lo_t, hi_t, m0f, z, vq) = (
                _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
                _mm256_set1_epi8(0x0f),
                _mm256_setzero_si256(),
                _mm256_set1_epi8(b'?' as i8),
            );
            scan_uri_pq_loop!(32, s, base_off, |ptr, len, off| {
                let d = _mm256_loadu_si256(ptr.add(off).cast());
                let b = nibble_lut_bad_256(lo_t, hi_t, m0f, z, d);
                if _mm256_testz_si256(b, b) == 0 && !check_pchar_pct_avx2(ptr, len, off, d, _mm256_movemask_epi8(b) as u32, 0) {
                    None
                } else {
                    Some(_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vq)) as u32 as u64)
                }
            })
        }
    });
}
/// # Safety
/// CPU must support AVX-512F/BW/VL.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub unsafe fn scan_uri_pq_avx512(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: caller verified AVX-512F/BW/VL and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, z, vpct, vq) = (
            _mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
            _mm512_set1_epi8(0x0f),
            _mm512_setzero_si512(),
            _mm512_set1_epi8(b'%' as i8),
            _mm512_set1_epi8(b'?' as i8),
        );
        let (ptr, len) = (s.as_ptr(), s.len());
        if len < 64 {
            let k = avx512_ctl_tail_mask(len);
            let d = _mm512_maskz_loadu_epi8(k, ptr.cast());
            let bad = nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d) & k;
            if bad != 0 {
                let pct = _mm512_mask_cmpeq_epu8_mask(k, d, vpct);
                if (bad & !pct) != 0 || !check_pct_mask_ptr(ptr, len, 0, bad) {
                    return None;
                }
            }
            let qm = _mm512_mask_cmpeq_epu8_mask(k, d, vq);
            return Some(make_uri_pq(base_off, len, (qm != 0).then(|| qm.trailing_zeros() as usize)));
        }
        scan_uri_pq_loop!(checked 64, s, base_off, |ptr, len, off| {
            let d = _mm512_loadu_si512(ptr.add(off).cast());
            (nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d), _mm512_cmpeq_epu8_mask(d, vpct), _mm512_cmpeq_epu8_mask(d, vq))
        })
    }
}
def_neon_fn!(inline pub(crate) unsafe fn scan_uri_pq_neon(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: NEON is enabled; `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, zero, vpct, vq) = (vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b'%'), vdupq_n_u8(b'?'));
        scan_uri_pq_loop!(16, s, base_off, |ptr, len, off| {
            let d = vld1q_u8(ptr.add(off));
            let bad_v = nibble_lut_bad_neon(lo_t, hi_t, m0f, zero, d);
            if vmaxvq_u8(bad_v) != 0 && (vmaxvq_u8(vandq_u8(bad_v, vmvnq_u8(vceqq_u8(d, vpct)))) != 0 || !check_pct_mask_ptr(ptr, len, off, neon_mask_nonzero(bad_v))) {
                None
            } else {
                let qv = vceqq_u8(d, vq);
                Some(if vmaxvq_u8(qv) == 0 { 0 } else { neon_mask_nonzero(qv) })
            }
        })
    }
});
cfg_not_static_avx512! {
    /// # Safety
    /// CPU must support SSE4.2/SSSE3 and `s.len() >= 16`.
    #[cfg(target_arch = "x86_64")]
    #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
    #[inline]
    pub(crate) unsafe fn scan_uri_pq_sse42(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
        // SAFETY: caller verified SSE4.2/SSSE3 and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
        unsafe {
            let (lo_t, hi_t, m0f, z, vpct, vq) =
                (_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_set1_epi8(b'%' as i8), _mm_set1_epi8(b'?' as i8));
            let (ptr, len) = (s.as_ptr(), s.len());
            if len < 32 {
                let (d0, d1) = (_mm_loadu_si128(ptr.cast()), _mm_loadu_si128(ptr.add(len - 16).cast()));
                let (b0, b1) = (nibble_lut_bad_128(lo_t, hi_t, m0f, z, d0), nibble_lut_bad_128(lo_t, hi_t, m0f, z, d1));
                if _mm_movemask_epi8(_mm_or_si128(b0, b1)) != 0 {
                    let m0 = (_mm_movemask_epi8(b0) as u32) as u64;
                    if m0 != 0 && ((m0 & !((_mm_movemask_epi8(_mm_cmpeq_epi8(d0, vpct)) as u32) as u64)) != 0 || !check_pct_mask_ptr(ptr, len, 0, m0)) {
                        return None;
                    }
                    let m1 = (_mm_movemask_epi8(b1) as u32) as u64;
                    if m1 != 0 && ((m1 & !((_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vpct)) as u32) as u64)) != 0 || !check_pct_mask_ptr(ptr, len, len - 16, m1)) {
                        return None;
                    }
                }
                let q0 = _mm_movemask_epi8(_mm_cmpeq_epi8(d0, vq)) as u32;
                let q = if q0 != 0 {
                    Some(q0.trailing_zeros() as usize)
                } else {
                    let q1 = _mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32;
                    (q1 != 0).then(|| (len - 16) + q1.trailing_zeros() as usize)
                };
                return Some(make_uri_pq(base_off, len, q));
            }
            scan_uri_pq_loop!(checked 16, s, base_off, |ptr, len, off| {
                let d = _mm_loadu_si128(ptr.add(off).cast());
                (
                    (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, d)) as u32) as u64,
                    (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vpct)) as u32) as u64,
                    (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32) as u64,
                )
            })
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn scan_uri_pq_long_x86(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    simd_cfg_dispatch! {
        x86_64_avx512: dispatch_avx512!(@u scan_uri_pq_avx512(s, base_off)),
        x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 {
            dispatch_avx512!(@u scan_uri_pq_avx512(s, base_off))
        } else if s.len() >= 32 {
            dispatch_avx2!(@u scan_uri_pq_avx2(s, base_off))
        } else {
            dispatch_sse42!(@u scan_uri_pq_sse42(s, base_off))
        },
        x86_64_sse42: {
            let f = feature_bits();
            if f & FEAT_AVX512 != 0 {
                dispatch_avx512!(@u scan_uri_pq_avx512(s, base_off))
            } else if s.len() >= 32 && (f & FEAT_AVX2) != 0 {
                dispatch_avx2!(@u scan_uri_pq_avx2(s, base_off))
            } else {
                dispatch_sse42!(@u scan_uri_pq_sse42(s, base_off))
            }
        },
        x86_64_none: {
            let f = feature_bits();
            if f & FEAT_AVX512 != 0 {
                dispatch_avx512!(@u scan_uri_pq_avx512(s, base_off))
            } else if s.len() >= 32 && (f & FEAT_AVX2) != 0 {
                dispatch_avx2!(@u scan_uri_pq_avx2(s, base_off))
            } else if f & FEAT_SSE42 != 0 {
                dispatch_sse42!(@u scan_uri_pq_sse42(s, base_off))
            } else {
                marbhttp_header_secure::uri::_scan_pq_fast(s, base_off)
            }
        },
        x86_avx2: marbhttp_header_secure::uri::_scan_pq_fast(s, base_off),
        x86_sse42: marbhttp_header_secure::uri::_scan_pq_fast(s, base_off),
        x86_none: marbhttp_header_secure::uri::_scan_pq_fast(s, base_off),
        aarch64: marbhttp_header_secure::uri::_scan_pq_fast(s, base_off),
        other: marbhttp_header_secure::uri::_scan_pq_fast(s, base_off),
    }
}
#[inline(always)]
pub fn scan_uri_pq_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    #[cfg(target_arch = "x86_64")]
    if s.len() >= 16 {
        return scan_uri_pq_long_x86(s, base_off);
    }
    #[cfg(target_arch = "aarch64")]
    if s.len() >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `s.len() >= 16`.
        return unsafe { scan_uri_pq_neon(s, base_off) };
    }
    marbhttp_header_secure::uri::_scan_pq_fast(s, base_off)
}
cfg_not_static_avx512! {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn finish_abs_ipv6_short(rb: u32, bad: u32, col: u32) -> Option<usize> {
        if (rb & 3) != 0 {
            return None;
        }
        let n = rb.trailing_zeros() as usize;
        let mask = (1u32 << n) - 1;
        if (bad & mask) != 0 || !ipv6_struct_valid((col & mask) as u64, n) {
            return None;
        }
        Some(n + 2)
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! finish_abs_http_target {
    ($short_max:expr, $ps:expr, $base_off:expr, ($scheme_len:expr, $auth_start:expr, $host_len:expr), $kind:expr, |$a_end:ident, $pq_len:ident| $scan_short:expr, |$tail:ident, $off:ident| $scan_long:expr) => {{
        let len = $ps.len();
        'fat: {
            let Some((port, $a_end)) = parse_abs_port_after_host($ps, $auth_start + $host_len) else {
                break 'fat None;
            };
            let pq = if $a_end == len {
                None
            } else if $ps[$a_end] == b'/' || $ps[$a_end] == b'?' {
                let $pq_len = len - $a_end;
                if $pq_len < 16 {
                    let Some(p) = marbhttp_header_secure::uri::_scan_pq_fast(&$ps[$a_end..], $base_off + $a_end as u32) else {
                        break 'fat None;
                    };
                    Some(p)
                } else if $pq_len <= $short_max {
                    let Some(q) = $scan_short else {
                        break 'fat None;
                    };
                    Some(make_uri_pq($base_off + $a_end as u32, $pq_len, q))
                } else {
                    let $tail = &$ps[$a_end..];
                    let $off = $base_off + $a_end as u32;
                    let Some(p) = $scan_long else {
                        break 'fat None;
                    };
                    Some(p)
                }
            } else {
                break 'fat None;
            };
            Some(build_abs_target($base_off, $scheme_len, $auth_start, $host_len, port, $kind, pq))
        }
    }};
}
cfg_not_static_avx512! {
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg(target_arch = "x86_64")]
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    pub(crate) unsafe fn scan_abs_ipv6_avx2(ptr: *const u8, auth_start: usize, len: usize) -> Option<usize> {
        let start = auth_start + 1;
        let rem = len.saturating_sub(start);
        if rem < 3 {
            return None;
        }
        // SAFETY: Caller verified AVX2+BMI1+BMI2 and `len >= 32`; all loads stay within `0..len`.
        unsafe {
            let (hi_t, m0f, z) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let (hex_lo_t, vrb, vcol) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast())), _mm256_set1_epi8(b']' as i8), _mm256_set1_epi8(b':' as i8));
            let (d0, sh0) = if rem >= 32 { (_mm256_loadu_si256(ptr.add(start).cast()), 0usize) } else { (_mm256_loadu_si256(ptr.add(len - 32).cast()), 32 - rem) };
            let rb0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vrb)) as u32) >> sh0;
            let bad0 = (_mm256_movemask_epi8(nibble_lut_bad_256(hex_lo_t, hi_t, m0f, z, d0)) as u32) >> sh0;
            let col0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vcol)) as u32) >> sh0;
            if rb0 != 0 {
                return finish_abs_ipv6_short(rb0, bad0, col0);
            }
            if rem <= 32 || bad0 != 0 {
                return None;
            }
            let rem1 = rem - 32;
            let (d1, sh1) = if rem1 >= 16 { (_mm_loadu_si128(ptr.add(start + 32).cast()), 0usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), 16 - rem1) };
            let rb1 = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vrb))) as u32) >> sh1;
            if rb1 == 0 {
                return None;
            }
            let n1 = rb1.trailing_zeros() as usize;
            let n = 32 + n1;
            if n > 45 {
                return None;
            }
            let m1 = (1u32 << n1) - 1;
            let bad1 = (_mm_movemask_epi8(nibble_lut_bad_128(_mm256_castsi256_si128(hex_lo_t), _mm256_castsi256_si128(hi_t), _mm256_castsi256_si128(m0f), _mm256_castsi256_si128(z), d1)) as u32) >> sh1;
            let col1 = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vcol))) as u32) >> sh1;
            if (bad1 & m1) != 0 {
                return None;
            }
            let col = (col0 as u64) | (((col1 & m1) as u64) << 32);
            if !ipv6_struct_valid(col, n) {
                return None;
            }
            Some(n + 2)
        }
    }
}
cfg_not_static_avx512! {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! scan_abs_long_host_loop {
        ($w:literal, $ptr:expr, $auth_start:expr, $len:expr, $init_off:expr, $init_ls:expr, $init_prev_dot:expr, |$off:ident, $rem:ident| $scan_chunk:expr) => {{
            use marbhttp_header_secure::uri::HostKind;
            let (mut $off, mut last_ls, mut prev_dot) = ($init_off, $init_ls, $init_prev_dot);
            let rem_total = $len - $auth_start;
            let max_scan = rem_total.min(256);
            while $off < max_scan {
                let $rem = rem_total - $off;
                let (nh, dm, avail): (u32, u32, usize) = $scan_chunk;
                let (chunk_len, done) = if nh != 0 { (nh.trailing_zeros() as usize, true) } else { (avail, avail == $rem) };
                let dots = if chunk_len < $w { dm & ((1u32 << chunk_len) - 1) } else { dm };
                if (prev_dot && (dots & 1) != 0) || (dots & (dots >> 1)) != 0 {
                    return None;
                }
                if dots != 0 {
                    let (mut dtmp, mut cur_ls) = (dots, last_ls);
                    while dtmp != 0 {
                        let dp = $off + dtmp.trailing_zeros() as usize;
                        if dp - cur_ls > 63 {
                            return None;
                        }
                        cur_ls = dp + 1;
                        dtmp &= dtmp - 1;
                    }
                    last_ls = cur_ls;
                }
                let total_h = $off + chunk_len;
                if done {
                    if total_h > 255 || total_h == last_ls || total_h - last_ls > 63 || (*$ptr.add($auth_start + last_ls)).is_ascii_digit() {
                        return None;
                    }
                    return Some((total_h, HostKind::RegName));
                }
                if total_h - last_ls > 63 {
                    return None;
                }
                prev_dot = (dots >> ($w - 1)) != 0;
                $off += $w;
            }
            None
        }};
    }
}
cfg_not_static_avx512! {
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2.
    #[cfg(target_arch = "x86_64")]
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    pub(crate) unsafe fn scan_abs_long_host_avx2(
        ptr: *const u8, auth_start: usize, len: usize, (host_lo_t, hi_t, m0f, z, vdot): (__m256i, __m256i, __m256i, __m256i, __m256i), dm0: u32,
    ) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `auth_start + 32 < len`, and bytes `auth_start..auth_start + 32` are all valid host chars with dot mask `dm0`.
        unsafe {
            if ((dm0 & 1) | (dm0 & (dm0 >> 1))) != 0 {
                return None;
            }
            scan_abs_long_host_loop!(32, ptr, auth_start, len, 32usize, (32 - dm0.leading_zeros()) as usize, (dm0 >> 31) != 0, |off, rem| {
                let (d, avail, sh) = if rem >= 32 { (_mm256_loadu_si256(ptr.add(auth_start + off).cast()), 32usize, 0usize) } else { (_mm256_loadu_si256(ptr.add(len - 32).cast()), rem, 32 - rem) };
                ((_mm256_movemask_epi8(nibble_lut_bad_256(host_lo_t, hi_t, m0f, z, d)) as u32) >> sh, (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vdot)) as u32) >> sh, avail)
            })
        }
    }
}
/// # Safety
/// `ptr` must be valid for reads up to `auth_start + avail` bytes.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn classify_abs_short_host<const ALLOW_IPV4: bool>(ptr: *const u8, auth_start: usize, nh: u32, dm: u32, avail: usize) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    use marbhttp_header_secure::uri::HostKind;
    let (host_len, dots) = if nh != 0 {
        if (nh & 1) != 0 {
            return None;
        }
        let h = nh.trailing_zeros() as usize;
        (h, dm & ((1u32 << h) - 1))
    } else {
        (avail, dm)
    };
    let last_ls = (32 - dots.leading_zeros()) as usize;
    if ((dots & 1) | (dots & (1u32 << ((host_len - 1) & 31))) | (dots & (dots >> 1))) != 0 {
        return None;
    }
    // SAFETY: `last_ls < host_len <= avail` and caller guarantees `ptr` is valid for `auth_start + avail`.
    let last_is_digit = unsafe { (*ptr.add(auth_start + last_ls)).is_ascii_digit() };
    if last_is_digit {
        // SAFETY: `auth_start + host_len <= len`.
        if ALLOW_IPV4 && dots.count_ones() == 3 && marbhttp_header_secure::uri::_fast_canonical_ipv4(unsafe { core::slice::from_raw_parts(ptr.add(auth_start), host_len) }) {
            Some((host_len, HostKind::Ipv4))
        } else {
            None
        }
    } else {
        Some((host_len, HostKind::RegName))
    }
}
cfg_not_static_avx512! {
    #[cfg(target_arch = "x86_64")]
    def_avx2_fn!(x64 fn scan_abs_http_avx2(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        use marbhttp_header_secure::uri::HostKind;
        let (ptr, len) = (ps.as_ptr(), ps.len());
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `len >= 32`; all pointer loads below stay within `0..len`.
        unsafe {
            let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
            let auth_start = scheme_len + 3;
            let (hi_t, m0f, z) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
                (scan_abs_ipv6_avx2(ptr, auth_start, len)?, HostKind::Ipv6)
            } else {
                let host_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(HOST_LO_T.as_ptr().cast()));
                let vdot = _mm256_set1_epi8(b'.' as i8);
                let rem_auth = len - auth_start;
                let (d0, avail0, shift0) = if rem_auth >= 32 {
                    (_mm256_loadu_si256(ptr.add(auth_start).cast()), 32usize, 0usize)
                } else {
                    (_mm256_loadu_si256(ptr.add(len - 32).cast()), rem_auth, 32 - rem_auth)
                };
                let nh0 = (_mm256_movemask_epi8(nibble_lut_bad_256(host_lo_t, hi_t, m0f, z, d0)) as u32) >> shift0;
                let dm0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vdot)) as u32) >> shift0;
                if nh0 == 0 && avail0 < rem_auth {
                    scan_abs_long_host_avx2(ptr, auth_start, len, (host_lo_t, hi_t, m0f, z, vdot), dm0)?
                } else {
                    classify_abs_short_host::<true>(ptr, auth_start, nh0, dm0, avail0)?
                }
            };
            finish_abs_http_target!(
                32,
                ps,
                base_off,
                (scheme_len, auth_start, host_len),
                kind,
                |a_end, pq_len| {
                    let d1 = _mm256_loadu_si256(ptr.add(len - 32).cast());
                    let pchar_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()));
                    let shift = 32 - pq_len;
                    let bad_m = (_mm256_movemask_epi8(nibble_lut_bad_256(pchar_lo_t, hi_t, m0f, z, d1)) as u32) >> shift;
                    if bad_m != 0 && !check_pchar_pct_avx2(ptr, len, a_end, d1, bad_m, shift) {
                        None
                    } else {
                        let qm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, _mm256_set1_epi8(b'?' as i8))) as u32) >> shift;
                        Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                    }
                },
                |tail, off| scan_uri_pq_avx2(tail, off)
            )
        }
    });
    /// # Safety
    /// CPU must support SSE4.2/SSSE3 and `ps.len() >= 16`.
    #[cfg(target_arch = "x86_64")]
    #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
    #[inline]
    pub(crate) unsafe fn scan_abs_http_sse42(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        use marbhttp_header_secure::uri::HostKind;
        let (ptr, len) = (ps.as_ptr(), ps.len());
        // SAFETY: caller verified SSE4.2/SSSE3 and `len >= 16`; all pointer loads below stay within `0..len`.
        unsafe {
            let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
            let auth_start = scheme_len + 3;
            let (hi_t, m0f, z, vq, vpct) = (_mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_set1_epi8(b'?' as i8), _mm_set1_epi8(b'%' as i8));
            let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
                let start = auth_start + 1;
                let rem = len.saturating_sub(start);
                if rem < 3 {
                    return None;
                }
                let (d, sh) = if rem >= 16 { (_mm_loadu_si128(ptr.add(start).cast()), 0usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), 16 - rem) };
                let rb = (_mm_movemask_epi8(_mm_cmpeq_epi8(d, _mm_set1_epi8(b']' as i8))) as u32) >> sh;
                if rb == 0 {
                    return None;
                }
                let hex_lo_t = _mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast());
                let bad = (_mm_movemask_epi8(nibble_lut_bad_128(hex_lo_t, hi_t, m0f, z, d)) as u32) >> sh;
                let col = (_mm_movemask_epi8(_mm_cmpeq_epi8(d, _mm_set1_epi8(b':' as i8))) as u32) >> sh;
                (finish_abs_ipv6_short(rb, bad, col)?, HostKind::Ipv6)
            } else {
                let (host_lo_t, vdot) = (_mm_loadu_si128(HOST_LO_T.as_ptr().cast()), _mm_set1_epi8(b'.' as i8));
                let rem_auth = len - auth_start;
                let (nh, dm, avail) = if rem_auth < 16 {
                    let d0 = _mm_loadu_si128(ptr.add(len - 16).cast());
                    let sh = 16 - rem_auth;
                    ((_mm_movemask_epi8(nibble_lut_bad_128(host_lo_t, hi_t, m0f, z, d0)) as u32) >> sh, (_mm_movemask_epi8(_mm_cmpeq_epi8(d0, vdot)) as u32) >> sh, rem_auth)
                } else {
                    let d0 = _mm_loadu_si128(ptr.add(auth_start).cast());
                    let nh0 = _mm_movemask_epi8(nibble_lut_bad_128(host_lo_t, hi_t, m0f, z, d0)) as u32;
                    let dm0 = _mm_movemask_epi8(_mm_cmpeq_epi8(d0, vdot)) as u32;
                    if nh0 != 0 || rem_auth == 16 {
                        (nh0, dm0, 16usize)
                    } else {
                        let (d1, sh1, av) = if rem_auth >= 32 { (_mm_loadu_si128(ptr.add(auth_start + 16).cast()), 0usize, 32usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), 32 - rem_auth, rem_auth) };
                        let nh1 = (_mm_movemask_epi8(nibble_lut_bad_128(host_lo_t, hi_t, m0f, z, d1)) as u32) >> sh1;
                        let dm1 = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vdot)) as u32) >> sh1;
                        (nh1 << 16, dm0 | (dm1 << 16), av)
                    }
                };
                if nh == 0 && avail != rem_auth {
                    (|| {
                        scan_abs_long_host_loop!(16, ptr, auth_start, len, 0usize, 0usize, false, |off, rem| {
                            let (d, av, sh) = if rem >= 16 { (_mm_loadu_si128(ptr.add(auth_start + off).cast()), 16usize, 0usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), rem, 16 - rem) };
                            ((_mm_movemask_epi8(nibble_lut_bad_128(host_lo_t, hi_t, m0f, z, d)) as u32) >> sh, (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vdot)) as u32) >> sh, av)
                        })
                    })()?
                } else {
                    classify_abs_short_host::<true>(ptr, auth_start, nh, dm, avail)?
                }
            };
            finish_abs_http_target!(
                16,
                ps,
                base_off,
                (scheme_len, auth_start, host_len),
                kind,
                |a_end, pq_len| {
                    let d1 = _mm_loadu_si128(ptr.add(len - 16).cast());
                    let pchar_lo_t = _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast());
                    let shift = 16 - pq_len;
                    let bad_m = (_mm_movemask_epi8(nibble_lut_bad_128(pchar_lo_t, hi_t, m0f, z, d1)) as u32) >> shift;
                    if bad_m != 0 && ((bad_m & !((_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vpct)) as u32) >> shift)) != 0 || !check_pct_mask_ptr(ptr, len, a_end, u64::from(bad_m))) {
                        None
                    } else {
                        let qm = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32) >> shift;
                        Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                    }
                },
                |tail, off| scan_uri_pq_sse42(tail, off)
            )
        }
    }
}
/// # Safety
/// CPU must support AVX-512F/BW/VL and `ps.len() >= 16`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
pub(crate) unsafe fn scan_abs_http_avx512(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::HostKind;
    let (ptr, len) = (ps.as_ptr(), ps.len());
    // SAFETY: caller verified AVX-512F/BW/VL and `len >= 16`; all masked/unmasked loads stay within `0..len`.
    unsafe {
        let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
        let auth_start = scheme_len + 3;
        let (hi_t, m0f, z, vpct, vq) = (_mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm512_set1_epi8(0x0f), _mm512_setzero_si512(), _mm512_set1_epi8(b'%' as i8), _mm512_set1_epi8(b'?' as i8));
        let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
            let start = auth_start + 1;
            let rem = len.saturating_sub(start);
            if rem < 3 {
                return None;
            }
            let n_load = rem.min(64);
            let k = avx512_ctl_tail_mask(n_load);
            let d = if rem >= 64 { _mm512_loadu_si512(ptr.add(start).cast()) } else { _mm512_maskz_loadu_epi8(k, ptr.add(start).cast()) };
            let rb = _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(b']' as i8));
            if rb == 0 || (rb & 3) != 0 {
                return None;
            }
            let n = rb.trailing_zeros() as usize;
            if n > 45 {
                return None;
            }
            let m = (1u64 << n) - 1;
            let hex_lo_t = _mm512_broadcast_i32x4(_mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast()));
            if (nibble_lut_bad_512_mask(hex_lo_t, hi_t, m0f, z, d) & m) != 0 {
                return None;
            }
            let col = _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(b':' as i8)) & m;
            if !ipv6_struct_valid(col, n) {
                return None;
            }
            (n + 2, HostKind::Ipv6)
        } else {
            let host_lo_t = _mm512_broadcast_i32x4(_mm_loadu_si128(HOST_LO_T.as_ptr().cast()));
            let vdot = _mm512_set1_epi8(b'.' as i8);
            let rem_auth = len - auth_start;
            let avail0 = rem_auth.min(64);
            let k = avx512_ctl_tail_mask(avail0);
            let d0 = if rem_auth >= 64 { _mm512_loadu_si512(ptr.add(auth_start).cast()) } else { _mm512_maskz_loadu_epi8(k, ptr.add(auth_start).cast()) };
            let nh0 = nibble_lut_bad_512_mask(host_lo_t, hi_t, m0f, z, d0) & k;
            let dm0 = _mm512_mask_cmpeq_epi8_mask(k, d0, vdot);
            let h = if nh0 != 0 { nh0.trailing_zeros() as usize } else { avail0 };
            if h == 0 || (nh0 == 0 && avail0 < rem_auth) {
                return None;
            }
            if h <= 32 {
                classify_abs_short_host::<true>(ptr, auth_start, nh0 as u32, dm0 as u32, avail0.min(32))?
            } else {
                let dots = if h < 64 { dm0 & ((1u64 << h) - 1) } else { dm0 };
                if ((dots & 1) | (dots & (1u64 << (h - 1))) | (dots & (dots >> 1))) != 0 {
                    return None;
                }
                let last_ls = (64 - dots.leading_zeros()) as usize;
                if (*ptr.add(auth_start + last_ls)).is_ascii_digit() {
                    return None;
                }
                (h, HostKind::RegName)
            }
        };
        finish_abs_http_target!(
            63,
            ps,
            base_off,
            (scheme_len, auth_start, host_len),
            kind,
            |a_end, pq_len| {
                let k = avx512_ctl_tail_mask(pq_len);
                let d1 = _mm512_maskz_loadu_epi8(k, ptr.add(a_end).cast());
                let pchar_lo_t = _mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()));
                let bad_m = nibble_lut_bad_512_mask(pchar_lo_t, hi_t, m0f, z, d1) & k;
                if bad_m != 0 && ((bad_m & !_mm512_mask_cmpeq_epu8_mask(k, d1, vpct)) != 0 || !check_pct_mask_ptr(ptr, len, a_end, bad_m)) {
                    None
                } else {
                    let qm = _mm512_mask_cmpeq_epu8_mask(k, d1, vq);
                    Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                }
            },
            |tail, off| scan_uri_pq_avx512(tail, off)
        )
    }
}
def_neon_fn!(cold_never pub(crate) unsafe fn scan_abs_ipv6_neon(ptr: *const u8, auth_start: usize, len: usize) -> Option<usize> {
    if auth_start + 4 > len || len < 16 {
        return None;
    }
    // SAFETY: Caller verified NEON and `len >= 16`, `auth_start + 4 <= len`; all 16B loads stay in `0..len`.
    unsafe {
        let hex_lo_t = vld1q_u8(HEX_COL_LO_T.as_ptr());
        let hi_t = vld1q_u8(TCHAR_B.as_ptr());
        let (m0f, zero, vrb, vcol) = (vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b']'), vdupq_n_u8(b':'));
        let mut off = 0usize;
        let mut col_cnt = 0u32;
        let start = auth_start + 1;
        while off < 48 && start + off < len {
            let rem = len - (start + off);
            let (d, sh, avail) = if rem >= 16 { (vld1q_u8(ptr.add(start + off)), 0usize, 16usize) } else { (vld1q_u8(ptr.add(len - 16)), 16 - rem, rem) };
            let rb_mask = (neon_mask_nonzero(vceqq_u8(d, vrb)) as u32) >> sh;
            let bad_raw = (neon_mask_nonzero(nibble_lut_bad_neon(hex_lo_t, hi_t, m0f, zero, d)) as u32) >> sh;
            let col = (neon_mask_nonzero(vceqq_u8(d, vcol)) as u32) >> sh;
            if rb_mask != 0 {
                let n = rb_mask.trailing_zeros() as usize;
                let total_inner = off + n;
                if total_inner < 2 || total_inner > 45 {
                    return None;
                }
                let mask = if n == 0 { 0u32 } else { (1u32 << n) - 1 };
                if (bad_raw & mask) != 0 {
                    return None;
                }
                col_cnt += (col & mask).count_ones();
                return (col_cnt >= 2).then_some(total_inner + 2);
            }
            let avail_mask = if avail == 16 { 0xffffu32 } else { (1u32 << avail) - 1 };
            if (bad_raw & avail_mask) != 0 {
                return None;
            }
            col_cnt += (col & avail_mask).count_ones();
            off += avail;
        }
        None
    }
});
// Scans an absolute-form HTTP reg-name host beyond 32 bytes (up to 255 bytes) in 16-byte NEON chunks.
def_neon_fn!(cold_never pub(crate) unsafe fn scan_abs_long_host_neon(
    ptr: *const u8, auth_start: usize, len: usize, host_lo_t: uint8x16_t, hi_t: uint8x16_t, m0f: uint8x16_t, zero: uint8x16_t, vdot: uint8x16_t,
) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    // SAFETY: Caller verified NEON and `len >= 16`; all 16B loads stay within `0..len`.
    unsafe {
        scan_abs_long_host_loop!(16, ptr, auth_start, len, 0usize, 0usize, false, |off, rem| {
            let (d, avail, sh) = if rem >= 16 { (vld1q_u8(ptr.add(auth_start + off)), 16usize, 0usize) } else { (vld1q_u8(ptr.add(len - 16)), rem, 16 - rem) };
            ((neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d)) as u32) >> sh, (neon_mask_nonzero(vceqq_u8(d, vdot)) as u32) >> sh, avail)
        })
    }
});
def_neon_fn!(inline pub unsafe fn scan_abs_http_neon(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::HostKind;
    let (ptr, len) = (ps.as_ptr(), ps.len());
    // SAFETY: caller verified NEON and `len >= 16`; all pointer loads below stay within `0..len`.
    unsafe {
        let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
        let auth_start = scheme_len + 3;
        let (hi_t, m0f, zero, vq) = (vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b'?'));
        let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
            (scan_abs_ipv6_neon(ptr, auth_start, len)?, HostKind::Ipv6)
        } else {
            let (host_lo_t, vdot) = (vld1q_u8(HOST_LO_T.as_ptr()), vdupq_n_u8(b'.'));
            let rem_auth = len - auth_start;
            let (nh, dm, avail) = if rem_auth < 16 {
                let d0 = vld1q_u8(ptr.add(len - 16));
                let sh = 16 - rem_auth;
                ((neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d0)) as u32) >> sh, (neon_mask_nonzero(vceqq_u8(d0, vdot)) as u32) >> sh, rem_auth)
            } else {
                let d0 = vld1q_u8(ptr.add(auth_start));
                let nh0 = neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d0)) as u32;
                let dm0 = neon_mask_nonzero(vceqq_u8(d0, vdot)) as u32;
                if nh0 != 0 || rem_auth == 16 {
                    (nh0, dm0, 16usize)
                } else {
                    let (d1, sh1, av) = if rem_auth >= 32 { (vld1q_u8(ptr.add(auth_start + 16)), 0usize, 32usize) } else { (vld1q_u8(ptr.add(len - 16)), 32 - rem_auth, rem_auth) };
                    let nh1 = (neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d1)) as u32) >> sh1;
                    let dm1 = (neon_mask_nonzero(vceqq_u8(d1, vdot)) as u32) >> sh1;
                    (nh1 << 16, dm0 | (dm1 << 16), av)
                }
            };
            if nh == 0 && avail != rem_auth {
                scan_abs_long_host_neon(ptr, auth_start, len, host_lo_t, hi_t, m0f, zero, vdot)?
            } else {
                classify_abs_short_host::<true>(ptr, auth_start, nh, dm, avail)?
            }
        };
        finish_abs_http_target!(
            16,
            ps,
            base_off,
            (scheme_len, auth_start, host_len),
            kind,
            |a_end, pq_len| {
                let d1 = vld1q_u8(ptr.add(len - 16));
                let pchar_lo_t = vld1q_u8(PCHAR_LO_T.as_ptr());
                let shift = 16 - pq_len;
                let bad_m = (neon_mask_nonzero(nibble_lut_bad_neon(pchar_lo_t, hi_t, m0f, zero, d1)) as u32) >> shift;
                if bad_m != 0 && ((bad_m & !((neon_mask_nonzero(vceqq_u8(d1, vdupq_n_u8(b'%'))) as u32) >> shift)) != 0 || !check_pct_mask_ptr(ptr, len, a_end, u64::from(bad_m))) {
                    None
                } else {
                    let qm = (neon_mask_nonzero(vceqq_u8(d1, vq)) as u32) >> shift;
                    Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                }
            },
            |tail, off| scan_uri_pq_neon(tail, off)
        )
    }
});
#[inline]
pub fn scan_abs_http_uri_fast(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    if ps.len() < 8 {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if ps.len() >= 16 {
        return simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u scan_abs_http_avx512(ps, base_off)),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 {
                dispatch_avx512!(@u scan_abs_http_avx512(ps, base_off))
            } else if ps.len() >= 32 {
                dispatch_avx2!(@u scan_abs_http_avx2(ps, base_off))
            } else {
                dispatch_sse42!(@u scan_abs_http_sse42(ps, base_off))
            },
            x86_64_sse42: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u scan_abs_http_avx512(ps, base_off))
                } else if ps.len() >= 32 && (f & FEAT_AVX2) != 0 {
                    dispatch_avx2!(@u scan_abs_http_avx2(ps, base_off))
                } else {
                    dispatch_sse42!(@u scan_abs_http_sse42(ps, base_off))
                }
            },
            x86_64_none: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u scan_abs_http_avx512(ps, base_off))
                } else if ps.len() >= 32 && (f & FEAT_AVX2) != 0 {
                    dispatch_avx2!(@u scan_abs_http_avx2(ps, base_off))
                } else if f & FEAT_SSE42 != 0 {
                    dispatch_sse42!(@u scan_abs_http_sse42(ps, base_off))
                } else {
                    marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off)
                }
            },
            x86_avx2: marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off),
            x86_sse42: marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off),
            x86_none: marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off),
            aarch64: marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off),
            other: marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off),
        };
    }
    #[cfg(target_arch = "aarch64")]
    if ps.len() >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `ps.len() >= 16`.
        return unsafe { scan_abs_http_neon(ps, base_off) };
    }
    marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off)
}
