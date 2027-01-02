//! SIMD-accelerated URI, byte-range, path, reason-phrase, and Host scanners.

use super::*;

/// # Safety
/// All raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline(always)]
pub(crate) unsafe fn dec_range_u32_tail(end: *const u8, n: usize) -> u64 {
    let shift = range_dec_shift32(n);
    // SAFETY: caller guarantees `end.sub(4)` is valid for a 4-byte unaligned read and `1 <= n <= 4` (so `shift < 32`).
    let w = unsafe { core::ptr::read_unaligned(end.sub(4).cast::<u32>()).to_le() };
    crate::range::swar_dec4_le(w & (0x0f0f_0f0fu32 << shift))
}
/// # Safety
/// All raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline(always)]
pub(crate) unsafe fn dec_range_u64_tail(end: *const u8, n: usize) -> u64 {
    let shift = range_dec_shift64(n);
    // SAFETY: caller guarantees `end.sub(8)` is valid for an 8-byte unaligned read and `1 <= n <= 8` (so `shift < 64`).
    let w = unsafe { core::ptr::read_unaligned(end.sub(8).cast::<u64>()).to_le() };
    crate::range::swar_dec8_le(w & (0x0f0f_0f0f_0f0f_0f0fu64 << shift))
}
/// # Safety
/// All raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline]
pub unsafe fn dec_range_u64(end: *const u8, n: usize) -> u64 {
    // SAFETY: caller guarantees `base >= 6`, `o >= n`, and `1 <= n <= 18`, keeping all backward loads within `input` at offset >= 3.
    unsafe {
        match n {
            ..=4 => dec_range_u32_tail(end, n),
            5..=8 => dec_range_u64_tail(end, n),
            9..=16 => (if n <= 12 { dec_range_u32_tail(end.sub(8), n - 8) } else { dec_range_u64_tail(end.sub(8), n - 8) }) * 100_000_000 + dec_range_u64_tail(end, 8),
            _ => dec_range_u32_tail(end.sub(16), n - 16) * 10_000_000_000_000_000 + dec_range_u64_tail(end.sub(8), 8) * 100_000_000 + dec_range_u64_tail(end, 8),
        }
    }
}
/// # Safety
/// All raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline]
pub unsafe fn dec_range_spec_inline(ptr: *const u8, d1: usize, after: usize, n1: usize, n2: usize) -> Option<crate::range::ByteRangeSpec> {
    use crate::range::ByteRangeSpec;
    // SAFETY: caller guarantees `ptr` points at `base >= 6` inside `input`, `d1 >= n1`, and `after >= n2`.
    unsafe {
        match (n1, n2) {
            (1..=4, 1..=4) => {
                let (s, e) = (dec_range_u32_tail(ptr.add(d1), n1), dec_range_u32_tail(ptr.add(after), n2));
                (s <= e).then_some(ByteRangeSpec::FromTo(s, e))
            }
            (0, 0) | (19.., _) | (_, 19..) => None,
            (0, _) => Some(ByteRangeSpec::Suffix(dec_range_u64(ptr.add(after), n2))),
            (_, 0) => Some(ByteRangeSpec::From(dec_range_u64(ptr.add(d1), n1))),
            _ => {
                let (s, e) = (dec_range_u64(ptr.add(d1), n1), dec_range_u64(ptr.add(after), n2));
                (s <= e).then_some(ByteRangeSpec::FromTo(s, e))
            }
        }
    }
}
/// # Safety
/// Caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline]
unsafe fn decode_range_chunk_core<const HAS_OWS: bool>(
    ptr: *const u8, base: usize, rem: usize, (mut dash, ows, mut sep): (u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize,
) -> Result<usize, (usize, usize)> {
    let mut pos = 0usize;
    // SAFETY: Caller upholds all preconditions of `decode_range_chunk_inline`.
    unsafe {
        while sep != 0 {
            let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
            dash &= dash.wrapping_sub(1);
            sep &= sep - 1;
            let (p0, end) = if HAS_OWS {
                let p0 = (pos + ((!(ows >> (pos & 63))).trailing_zeros() as usize)).min(after);
                let end = if after > p0 { after - (((!ows) << (64 - after)).leading_zeros() as usize).min(after - p0) } else { after };
                (p0, end)
            } else {
                (pos, after)
            };
            if d1 < p0 || d1 >= after || (dash.trailing_zeros() as usize) < after || (HAS_OWS && !range_ows_span_clean(ows, p0, end)) {
                return Err((base + pos, count));
            }
            out_ptr.add(count).write(dec_range_spec_inline(ptr, d1, end, d1 - p0, end - d1 - 1).ok_or((base + pos, count))?);
            count += 1;
            if sep != 0 {
                pos = if HAS_OWS {
                    let next_pos = (after + 1).min(rem);
                    (next_pos + ((!(ows >> (next_pos & 63))).trailing_zeros() as usize)).min(rem)
                } else {
                    after + 1 + (((ows >> (((after + 1) & 63) as u32)) & 1) as usize)
                };
            }
        }
    }
    Ok(count)
}
/// # Safety
/// Caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
#[inline]
pub unsafe fn decode_range_chunk_inline(
    ptr: *const u8, base: usize, rem: usize, (dash, comma, ows, vm, sep): (u64, u64, u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, count: usize,
) -> Result<usize, (usize, usize)> {
    debug_assert!((1..=63).contains(&rem));
    // SAFETY: Caller guarantees `ptr` points at `base >= 6` inside `input` with at least `rem` valid bytes (`1 <= rem <= 63`),
    // and `out_ptr.add(count..count + sep.count_ones())` is valid for writes.
    unsafe {
        if ((ows & !(comma << 1)) & vm) != 0 {
            decode_range_chunk_core::<true>(ptr, base, rem, (dash, ows, sep), out_ptr, count)
        } else {
            decode_range_chunk_core::<false>(ptr, base, rem, (dash, ows, sep), out_ptr, count)
        }
    }
}
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
macro_rules! range_classify_vec {
    (128 $v:expr) => {
        range_classify_vec!($v, _mm_movemask_epi8, _mm_cmpgt_epi8, _mm_add_epi8, _mm_cmpeq_epi8, _mm_or_si128, _mm_andnot_si128, _mm_set1_epi8)
    };
    (256 $v:expr) => {
        range_classify_vec!($v, _mm256_movemask_epi8, _mm256_cmpgt_epi8, _mm256_add_epi8, _mm256_cmpeq_epi8, _mm256_or_si256, _mm256_andnot_si256, _mm256_set1_epi8)
    };
    ($v:expr, $mm:ident, $gt:ident, $add:ident, $eq:ident, $or:ident, $andnot:ident, $s1:ident) => {{
        let (vd, vc, vows) = ($eq($v, $s1(b'-' as i8)), $eq($v, $s1(b',' as i8)), $or($eq($v, $s1(b' ' as i8)), $eq($v, $s1(b'\t' as i8))));
        let vbad = $andnot($or($or(vd, vc), vows), $gt($add($v, $s1(80)), $s1(-119)));
        ($mm(vbad) as u32, $mm(vd) as u32, $mm(vc) as u32, $mm(vows) as u32)
    }};
}
cfg_not_static_avx512! {
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn load_range_masks_sse2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
        debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
        unsafe { load_range_masks_16(base, rem, |off| range_classify_vec!(128 load16_ptr(bptr, off))) }
    }
    #[cfg(target_arch = "x86_64")]
    def_avx2_fn!(inline_always pub unsafe fn load_range_masks_avx2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
        debug_assert!((1..=63).contains(&rem) && base + rem >= 16);
        // SAFETY: Caller verified AVX2 and guarantees `1 <= rem <= 63` and `base + rem >= 16` within `input`.
        unsafe {
            let m32 = |off: usize| range_classify_vec!(256 _mm256_loadu_si256(bptr.add(off).cast()));
            if rem > 32 {
                merge_range_pair(m32(base), m32(base + rem - 32), 32, rem)
            } else if base + rem >= 32 {
                shift_range_tail(m32(base + rem - 32), 32, rem)
            } else {
                load_range_masks_sse2(bptr, base, rem)
            }
        }
    });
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
        base = crate::skip_ows(input, base + end_bit + 1);
        if base >= len {
            return Err((len, count));
        }
    }
}
cfg_not_static_avx512! {
    def_avx2_fn!(noinline_x64 fn parse_byte_ranges_avx2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
        // SAFETY: caller verified AVX2+BMI1+BMI2; `parse_byte_ranges_loop` enforces `len >= 16` and `1 <= rem <= 63`.
        unsafe { parse_byte_ranges_loop::<63>(input, out, |bptr, base, rem| load_range_masks_avx2(bptr, base, rem)) }
    });
    def_avx2_fn!(x64 fn parse_byte_ranges_avx2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
        let len = input.len();
        if !(16..=38).contains(&len) {
            return Err((6, 0));
        }
        let (rem, bptr) = (len - 6, input.as_ptr());
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `16 <= len <= 38`, so `10 <= rem <= 32` and all loads/writes stay in bounds.
        unsafe { validate_and_decode_range_chunk(bptr, 6, rem, true, load_range_masks_avx2(bptr, 6, rem), out, 0).map(|(_, count)| count) }
    });
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(never)]
pub fn parse_byte_ranges_sse2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; `parse_byte_ranges_loop` enforces `len >= 16` and `1 <= rem <= 32`.
    unsafe { parse_byte_ranges_loop::<32>(input, out, |bptr, base, rem| load_range_masks_sse2(bptr, base, rem)) }
}
def_avx512_uri_fn!(base #[inline] ; pub(crate) unsafe fn load_512_masked(ptr: *const u8, rem: usize, k: u64) -> __m512i {
    // SAFETY: Caller verified AVX-512F/BW/VL and `ptr` is valid for `rem.min(64)` bytes covered by `k`.
    unsafe { if rem >= 64 { _mm512_loadu_si512(ptr.cast()) } else { _mm512_maskz_loadu_epi8(k, ptr.cast()) } }
});
def_avx512_uri_fn!(full #[inline(never)] ; pub(crate) unsafe fn parse_byte_ranges_avx512(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: Caller verified AVX-512F/BW/VL; `parse_byte_ranges_loop` enforces `base < len` and `1 <= rem <= 63`.
    unsafe {
        parse_byte_ranges_loop::<63>(input, out, |bptr, base, rem| {
            let k = avx512_ctl_tail_mask(rem);
            let v = load_512_masked(bptr.add(base), rem, k);
            let (md, mc) = (_mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b'-' as i8)), _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b',' as i8)));
            let mo = _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b' ' as i8)) | _mm512_mask_cmpeq_epi8_mask(k, v, _mm512_set1_epi8(b'\t' as i8));
            let mg = _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(v, _mm512_set1_epi8(b'0' as i8)), _mm512_set1_epi8(9));
            ((!(md | mc | mo | mg)) & k, md, mc, mo)
        })
    }
});
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) fn parse_byte_ranges_fast(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    {
        if !allow_sse2_fast() || input.len() < 16 {
            return Err((6, 0));
        }
        try_x86_64_simd!(parse_byte_ranges_avx512(input, out), if input.len() <= 38 { parse_byte_ranges_avx2_single(input, out) } else { parse_byte_ranges_avx2(input, out) }, parse_byte_ranges_sse2(input, out))
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && input.len() >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `input.len() >= 16`.
        unsafe { parse_byte_ranges_neon(input, out) }
    } else {
        Err((6, 0))
    }
}
def_neon_fn!(inline pub unsafe fn range_classify_neon(v: uint8x16_t) -> (u32, u32, u32, u32) {
    // SAFETY: NEON is enabled on this function.
    unsafe {
        let (vd, vc) = (vceqq_u8(v, vdupq_n_u8(b'-')), vceqq_u8(v, vdupq_n_u8(b',')));
        let (vows, vdig) = (vorrq_u8(vceqq_u8(v, vdupq_n_u8(b' ')), vceqq_u8(v, vdupq_n_u8(b'\t'))), vcleq_u8(vsubq_u8(v, vdupq_n_u8(b'0')), vdupq_n_u8(9)));
        let vbad = vmvnq_u8(vorrq_u8(vorrq_u8(vd, vc), vorrq_u8(vows, vdig)));
        (neon_mask_nonzero(vbad) as u32, neon_mask_nonzero(vd) as u32, neon_mask_nonzero(vc) as u32, neon_mask_nonzero(vows) as u32)
    }
});
def_neon_fn!(never pub(crate) unsafe fn parse_byte_ranges_neon(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: NEON is enabled; `parse_byte_ranges_loop` enforces `len >= 16` and `1 <= rem <= 32`.
    unsafe { parse_byte_ranges_loop::<32>(input, out, |bptr, base, rem| load_range_masks_16(base, rem, |off| range_classify_neon(vld1q_u8(bptr.add(off))))) }
});
macro_rules! def_nibble_lut_bad {
    ($(#[$a:meta])* $vis:vis fn $name:ident($ty:ty) -> $ret:ty { |$lo:ident, $hi:ident, $m0f:ident, $z:ident, $d:ident| $body:expr }) => {
        /// # Safety
        /// Caller must uphold the target CPU feature and buffer/pointer bounds invariants.
        $(#[$a])* #[inline]
        $vis unsafe fn $name($lo: $ty, $hi: $ty, $m0f: $ty, $z: $ty, $d: $ty) -> $ret { $body }
    };
}
def_nibble_lut_bad!(#[cfg(target_arch = "x86_64")] #[target_feature(enable = "ssse3")] pub(crate) fn nibble_lut_bad_128(__m128i) -> __m128i { |lo, hi, m, z, d| _mm_cmpeq_epi8(nibble_and_128!(lo, hi, m, d), z) });
def_nibble_lut_bad!(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[target_feature(enable = "avx2")] pub(crate) fn nibble_lut_bad_256(__m256i) -> __m256i {
    |lo, hi, m, z, d| _mm256_cmpeq_epi8(nibble_and_256!(lo, hi, m, d), z)
});
def_nibble_lut_bad!(#[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] pub fn nibble_lut_bad_512_mask(__m512i) -> u64 {
    |lo, hi, m, z, d| _mm512_cmpeq_epi8_mask(_mm512_and_si512(_mm512_shuffle_epi8(lo, d), _mm512_shuffle_epi8(hi, _mm512_and_si512(_mm512_srli_epi16::<4>(d), m))), z)
});
#[cfg(target_arch = "aarch64")]
def_nibble_lut_bad!(#[target_feature(enable = "neon")] pub(crate) fn nibble_lut_bad_neon(uint8x16_t) -> uint8x16_t {
    |lo, hi, m, z, d| vceqq_u8(vandq_u8(vqtbl1q_u8(lo, vandq_u8(d, m)), vqtbl1q_u8(hi, vshrq_n_u8::<4>(d))), z)
});
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn finish_path_stop<const FUSED: bool>(buf: &[u8], base: usize, stop: u64, path_ok: &mut bool, bad_mask: impl FnOnce() -> u64) -> PathScan {
    let o = stop.trailing_zeros() as usize;
    if buf[base + o] != b' ' {
        return PathScan::Invalid;
    }
    if FUSED && *path_ok && o > 0 {
        *path_ok = (bad_mask() & ((1u64 << o) - 1)) == 0;
    }
    PathScan::Space(base + o)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn path_scan_chunks<const W: usize, const FUSED: bool, D>(
    buf: &[u8], mut p: usize, path_ok: &mut bool, mut load_stop: impl FnMut(*const u8, usize) -> (D, u64), mut bad_mask: impl FnMut(&D) -> u64, mut all_ok: impl FnMut(&D) -> bool,
) -> Result<PathScan, usize> {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    while p + W <= total {
        let (d, s) = load_stop(ptr, p);
        if s != 0 {
            return Ok(finish_path_stop::<FUSED>(buf, p, s, path_ok, || bad_mask(&d)));
        }
        if FUSED && *path_ok {
            *path_ok = all_ok(&d);
        }
        p += W;
    }
    Err(p)
}
#[inline]
pub fn path_scan_inner<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && buf.len().saturating_sub(pos) >= 16 {
        // SAFETY: SSE2 is baseline on x86_64; `path_scan_chunks` guards `p + 16 <= buf.len()`.
        let r = unsafe {
            let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
            path_scan_chunks::<16, FUSED, _>(
                buf,
                pos,
                path_ok,
                |ptr, p| (p, (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(_mm_loadu_si128(ptr.add(p).cast()), v_off), v_lim)) as u32) as u64),
                |p| pack_swar_bits(marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p))) | (pack_swar_bits(marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p + 8))) << 8),
                |p| (marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p)) | marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p + 8))) == 0,
            )
        };
        return r.unwrap_or_else(|np| path_scan_swar_tail::<FUSED>(buf, np, path_ok));
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && buf.len().saturating_sub(pos) >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() - pos >= 16`.
        return unsafe { path_scan_neon_16::<FUSED>(buf, pos, path_ok) };
    }
    path_scan_swar_tail::<FUSED>(buf, pos, path_ok)
}
def_avx2_fn!(x64 fn scan_reason_fast_avx2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: caller verified AVX2 and `rs + 32 <= buf.len()`.
    let mask = unsafe { _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8(33), _mm256_add_epi8(_mm256_loadu_si256(buf.as_ptr().add(rs).cast()), _mm256_set1_epi8(1)))) as u32 };
    finish_reason_mask(buf, rs, u64::from(mask))
});
def_avx512_uri_fn!(base #[inline] ; pub(crate) unsafe fn scan_reason_fast_avx512(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    let rem = buf.len().saturating_sub(rs);
    if rem == 0 {
        return None;
    }
    // SAFETY: caller verified AVX-512F/BW/VL; masked load keeps `< 64` tail loads strictly in bounds.
    let mask = unsafe {
        let k = avx512_ctl_tail_mask(rem.min(64));
        let v = load_512_masked(buf.as_ptr().add(rs), rem, k);
        _mm512_mask_cmplt_epi8_mask(k, _mm512_add_epi8(v, _mm512_set1_epi8(1)), _mm512_set1_epi8(33))
    };
    finish_reason_mask(buf, rs, mask)
});
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn scan_reason_fast_sse2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    if allow_sse2_fast() && rs + 16 <= buf.len() {
        // SAFETY: SSE2 is baseline on x86_64; `rs + 16 <= buf.len()`.
        let mask = unsafe { _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(load16_ptr(buf.as_ptr(), rs), _mm_set1_epi8(1)))) as u32 };
        return finish_reason_mask(buf, rs, u64::from(mask));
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
    finish_reason_mask(buf, rs, if nm == 0 { 0 } else { 1u64 << (nm.trailing_zeros() >> 2) })
});
#[inline]
pub(crate) fn scan_reason_fast_baseline(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    {
        scan_reason_fast_sse2(buf, rs)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON verified by `allow_neon_fast()` and `rs + 16 <= buf.len()`.
    {
        (allow_neon_fast() && rs + 16 <= buf.len()).then(|| unsafe { scan_reason_fast_neon(buf, rs) }).flatten()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (buf, rs);
        None
    }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2 and all buffer offsets must stay in bounds.
#[inline]
pub(crate) unsafe fn scan_reason_fast_tier<const ASSUME_AVX2: bool>(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if ASSUME_AVX2 && rs + 32 <= buf.len() {
        // SAFETY: caller guarantees AVX2+BMI1+BMI2 when `ASSUME_AVX2` is true and `rs + 32 <= buf.len()`.
        return unsafe { scan_reason_fast_avx2(buf, rs) };
    }
    scan_reason_fast_baseline(buf, rs)
}
#[inline]
pub(crate) fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if rs < buf.len() {
        return try_x86_64_simd!(scan_reason_fast_avx512(buf, rs), if rs + 32 <= buf.len() { scan_reason_fast_avx2(buf, rs) } else { scan_reason_fast_baseline(buf, rs) }, scan_reason_fast_baseline(buf, rs));
    }
    scan_reason_fast_baseline(buf, rs)
}
def_avx2_fn!(fn path_scan_avx2_32[const FUSED: bool](buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks` guards `p + 32 <= total`.
    let r = unsafe {
        let ((v_off, v_lim), (lo_t, hi_t, m0f, z)) = ((_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8)), nibble_lut_init!(256 PCHAR_LO_T));
        let bad = |d: &__m256i| (_mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, *d)) as u32) as u64;
        path_scan_chunks::<32, FUSED, _>(buf, pos, path_ok, |ptr, p| {
            let d = _mm256_loadu_si256(ptr.add(p).cast());
            (d, (_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32) as u64)
        }, bad, |d| bad(d) == 0)
    };
    r.unwrap_or_else(|np| path_scan_inner::<FUSED>(buf, np, path_ok))
});
def_avx512_uri_fn!(full #[inline] ; pub unsafe fn path_scan_avx512_64<const FUSED: bool>(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX-512F/BW/VL + AVX2+BMI1+BMI2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs; masked tail load stays in bounds.
    unsafe {
        let ((v33, v127), (lo_t, hi_t, m0f, z), total, ptr) = ((_mm512_set1_epi8(33i8), _mm512_set1_epi8(127i8)), nibble_lut_init!(512 PCHAR_LO_T), buf.len(), buf.as_ptr());
        while pos < total {
            let rem = total - pos;
            let k = avx512_ctl_tail_mask(rem.min(64));
            let d = load_512_masked(ptr.add(pos), rem, k);
            let stop = _mm512_mask_cmplt_epu8_mask(k, d, v33) | _mm512_mask_cmpge_epu8_mask(k, d, v127);
            if stop != 0 {
                return finish_path_stop::<FUSED>(buf, pos, stop, path_ok, || nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d));
            }
            if FUSED && *path_ok {
                *path_ok = (nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d) & k) == 0;
            }
            pos += 64;
        }
        PathScan::Eof
    }
});
def_neon_fn!(inline pub(crate) unsafe fn path_scan_neon_16<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: Caller verified NEON support; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs; `path_scan_chunks` guards `p + 16 <= total`.
    let r = unsafe {
        let ((v33, v127), (lo_t, hi_t, m0f, z)) = ((vdupq_n_u8(33), vdupq_n_u8(127)), nibble_lut_init!(neon PCHAR_LO_T));
        path_scan_chunks::<16, FUSED, _>(
            buf, pos, path_ok,
            |ptr, p| {
                let d = vld1q_u8(ptr.add(p));
                (d, neon_mask_nonzero(vorrq_u8(vcltq_u8(d, v33), vcgeq_u8(d, v127))))
            },
            |d| neon_mask_nonzero(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)),
            |d| neon_nibble_mask(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)) == 0,
        )
    };
    r.unwrap_or_else(|np| path_scan_swar_tail::<FUSED>(buf, np, path_ok))
});
#[inline]
pub(crate) fn path_scan_resume<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    let rem = buf.len().saturating_sub(pos);
    dispatch_simd!(
        rem,
        avx512_min: 16,
        avx512: return path_scan_avx512_64::<FUSED>(buf, pos, path_ok),
        avx2: return path_scan_avx2_32::<FUSED>(buf, pos, path_ok),
        sse42: {},
        neon: return path_scan_neon_16::<FUSED>(buf, pos, path_ok)
    );
    path_scan_inner::<FUSED>(buf, pos, path_ok)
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
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
#[inline]
pub(crate) fn host_char_masks_128(bytes: __m128i) -> (u32, u32) {
    host_char_masks_body!(bytes, _mm_set1_epi8, _mm_or_si128, _mm_and_si128, _mm_add_epi8, _mm_cmpgt_epi8, _mm_cmpeq_epi8, _mm_movemask_epi8)
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn host_char_masks_256(bytes: __m256i) -> (u32, u32) {
    host_char_masks_body!(bytes, _mm256_set1_epi8, _mm256_or_si256, _mm256_and_si256, _mm256_add_epi8, _mm256_cmpgt_epi8, _mm256_cmpeq_epi8, _mm256_movemask_epi8)
}
#[cfg(any(
    target_arch = "aarch64",
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    )
))]
#[inline(always)]
fn host_masks_16(off: usize, len: usize, mut scan16: impl FnMut(usize) -> (u32, u32)) -> (u32, u32) {
    if len <= 16 {
        if off + len >= 16 {
            let ((b, d), sh) = (scan16(off + len - 16), 16 - len);
            (b >> sh, d >> sh)
        } else {
            let ((b, d), m) = (scan16(0), (1u32 << len) - 1);
            ((b >> off) & m, (d >> off) & m)
        }
    } else {
        let ((b0, d0), (b1, d1), sh) = (scan16(off), scan16(off + len - 16), len - 16);
        (b0 | (b1 << sh), d0 | (d1 << sh))
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn host_valid_checked(buf: &[u8], hs: Span, min_len: usize, masks: impl FnOnce(usize, usize) -> (u32, u32)) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < min_len {
        return false;
    }
    let (bh, dm) = masks(off, len);
    host_valid_from_masks(buf, off, len, bh, dm)
}
def_neon_fn!(inline pub(crate) unsafe fn host_valid_fast_neon(buf: &[u8], hs: Span) -> bool {
    host_valid_checked(buf, hs, 16, |off, len| {
        // SAFETY: NEON is enabled; `buf.len() >= 16` and `off + len <= buf.len()`.
        unsafe {
            let ptr = buf.as_ptr();
            let (v20, va, v25, v0, v9, vdash, vdot) = (vdupq_n_u8(0x20), vdupq_n_u8(b'a'), vdupq_n_u8(25), vdupq_n_u8(b'0'), vdupq_n_u8(9), vdupq_n_u8(b'-'), vdupq_n_u8(b'.'));
            host_masks_16(off, len, |at| {
                let d = vld1q_u8(ptr.add(at));
                let is_dot = vceqq_u8(d, vdot);
                let ok = vorrq_u8(vorrq_u8(vcleq_u8(vsubq_u8(vorrq_u8(d, v20), va), v25), vcleq_u8(vsubq_u8(d, v0), v9)), vorrq_u8(vceqq_u8(d, vdash), is_dot));
                (neon_mask_nonzero(vmvnq_u8(ok)) as u32, neon_mask_nonzero(is_dot) as u32)
            })
        }
    })
});
cfg_not_static_avx512! {
    def_avx2_fn!(x64 fn host_valid_fast_avx2(buf: &[u8], hs: Span) -> bool {
        host_valid_checked(buf, hs, 32, |off, len| {
            // SAFETY: Caller verified AVX2 and `buf.len() >= 32`, `off + len <= buf.len()`.
            unsafe {
                let (at, sh) = if off + len >= 32 { (off + len - 32, 32 - len) } else { (0, off) };
                let (b, d) = host_char_masks_256(_mm256_loadu_si256(buf.as_ptr().add(at).cast()));
                let m = if off + len >= 32 || len == 32 { u32::MAX } else { (1u32 << len) - 1 };
                ((b >> sh) & m, (d >> sh) & m)
            }
        })
    });
}
#[cfg(target_arch = "x86_64")]
macro_rules! host_char_masks_512 {
    ($bytes:expr, $k:expr) => {{
        let (b, k) = ($bytes, $k);
        let ok = _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(_mm512_or_si512(b, _mm512_set1_epi8(0x20)), _mm512_set1_epi8(b'a' as i8)), _mm512_set1_epi8(25))
            | _mm512_mask_cmple_epu8_mask(k, _mm512_sub_epi8(b, _mm512_set1_epi8(b'0' as i8)), _mm512_set1_epi8(9))
            | _mm512_mask_cmpeq_epi8_mask(k, b, _mm512_set1_epi8(b'-' as i8));
        let is_dot = _mm512_mask_cmpeq_epi8_mask(k, b, _mm512_set1_epi8(b'.' as i8));
        ((!(ok | is_dot)) & k, is_dot)
    }};
}
def_avx512_uri_fn!(base #[inline] ; pub(crate) unsafe fn host_valid_fast_avx512(buf: &[u8], hs: Span) -> bool {
    host_valid_checked(buf, hs, 1, |off, len| {
        // SAFETY: Caller verified AVX-512F/BW/VL and `off + len <= buf.len()`, `1 <= len <= 32`.
        let (bh, dm) = unsafe {
            let k = avx512_ctl_tail_mask(len);
            host_char_masks_512!(_mm512_maskz_loadu_epi8(k, buf.as_ptr().add(off).cast()), k)
        };
        (bh as u32, dm as u32)
    })
});
#[inline]
pub(crate) fn host_valid_fast(buf: &[u8], hs: Span) -> bool {
    #[cfg(target_arch = "x86_64")]
    if try_x86_64_simd!(
        host_valid_fast_avx512(buf, hs),
        if buf.len() >= 32 { host_valid_fast_avx2(buf, hs) } else { allow_sse2_fast() && host_valid_fast_sse2(buf, hs) },
        allow_sse2_fast() && host_valid_fast_sse2(buf, hs)
    ) {
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON verified by `allow_neon_fast()`.
    if allow_neon_fast() && unsafe { host_valid_fast_neon(buf, hs) } {
        return true;
    }
    host_valid_cold(buf, hs)
}
cfg_not_static_avx512! {
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
        host_valid_checked(buf, hs, 16, |off, len| {
            host_masks_16(off, len, |at| {
                // SAFETY: SSE2 is baseline on x86_64; `host_valid_checked` + `host_masks_16` guarantee `at + 16 <= buf.len()`.
                unsafe { host_char_masks_128(load16_ptr(buf.as_ptr(), at)) }
            })
        })
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
pub(crate) fn check_pct_mask_ptr(s: &[u8], base: usize, mut mask: u64) -> bool {
    let len = s.len();
    while mask != 0 {
        let idx = base + mask.trailing_zeros() as usize;
        if idx + 2 >= len || !is_ascii_hex_pair(s[idx + 1], s[idx + 2]) {
            return false;
        }
        mask &= mask.wrapping_sub(1);
    }
    true
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(super) fn check_uri_pq_masks(s: &[u8], off: usize, bad: u64, pct: u64, qm: u64) -> Option<u64> {
    (bad == 0 || ((bad & !pct) == 0 && check_pct_mask_ptr(s, off, bad))).then_some(qm)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn scan_uri_pq_chunks<const W: usize>(s: &[u8], base_off: u32, mut scan_chunk: impl FnMut(*const u8, usize) -> Option<u64>) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let (ptr, len, mut q, mut cur_off) = (s.as_ptr(), s.len(), None, 0usize);
    loop {
        let off = if cur_off + W < len { cur_off } else { len - W };
        let qm = scan_chunk(ptr, off)?;
        if q.is_none() && qm != 0 {
            q = Some(off + qm.trailing_zeros() as usize);
        }
        if cur_off + W >= len {
            return Some(make_uri_pq(base_off, len, q));
        }
        cur_off += W;
    }
}
cfg_not_static_avx512! {
    def_avx2_fn!(x64 fn scan_uri_pq_avx2(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
        // SAFETY: caller verified AVX2+BMI1+BMI2 (implying SSE4.2) and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
        unsafe {
            if s.len() < 32 {
                return scan_uri_pq_sse42(s, base_off);
            }
            let ((lo_t, hi_t, m0f, z), vq, vpct) = (nibble_lut_init!(256 PCHAR_LO_T), _mm256_set1_epi8(b'?' as i8), _mm256_set1_epi8(b'%' as i8));
            scan_uri_pq_chunks::<32>(s, base_off, |ptr, off| {
                let d = _mm256_loadu_si256(ptr.add(off).cast());
                let b = nibble_lut_bad_256(lo_t, hi_t, m0f, z, d);
                let bad = if _mm256_testz_si256(b, b) == 0 { u64::from(_mm256_movemask_epi8(b) as u32) } else { 0 };
                let pct = if bad != 0 { u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vpct)) as u32) } else { 0 };
                check_uri_pq_masks(s, off, bad, pct, u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vq)) as u32))
            })
        }
    });
}
def_avx512_uri_fn!(base #[inline] ; unsafe fn scan_pq_masked_avx512(
    s: &[u8], off: usize, pq_len: usize, (pchar_lo_t, hi_t, m0f, z, vpct, vq): (__m512i, __m512i, __m512i, __m512i, __m512i, __m512i),
) -> Option<Option<usize>> {
    // SAFETY: Caller verified AVX-512F/BW/VL and `off + pq_len <= s.len()`, `1 <= pq_len <= 64`.
    unsafe {
        let k = avx512_ctl_tail_mask(pq_len);
        let d = _mm512_maskz_loadu_epi8(k, s.as_ptr().add(off).cast());
        let bad = nibble_lut_bad_512_mask(pchar_lo_t, hi_t, m0f, z, d) & k;
        finish_short_pq(s, off, bad, _mm512_mask_cmpeq_epu8_mask(k, d, vpct), _mm512_mask_cmpeq_epu8_mask(k, d, vq))
    }
});
def_avx512_uri_fn!(base #[inline] ; pub unsafe fn scan_uri_pq_avx512(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: caller verified AVX-512F/BW/VL and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let ((lo_t, hi_t, m0f, z), vpct, vq) = (nibble_lut_init!(512 PCHAR_LO_T), _mm512_set1_epi8(b'%' as i8), _mm512_set1_epi8(b'?' as i8));
        if s.len() < 64 {
            return Some(make_uri_pq(base_off, s.len(), scan_pq_masked_avx512(s, 0, s.len(), (lo_t, hi_t, m0f, z, vpct, vq))?));
        }
        scan_uri_pq_chunks::<64>(s, base_off, |ptr, off| {
            let d = _mm512_loadu_si512(ptr.add(off).cast());
            check_uri_pq_masks(s, off, nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d), _mm512_cmpeq_epu8_mask(d, vpct), _mm512_cmpeq_epu8_mask(d, vq))
        })
    }
});
def_neon_fn!(inline pub(crate) unsafe fn scan_uri_pq_neon(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: NEON is enabled; `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let ((lo_t, hi_t, m0f, zero), vpct, vq) = (nibble_lut_init!(neon PCHAR_LO_T), vdupq_n_u8(b'%'), vdupq_n_u8(b'?'));
        scan_uri_pq_chunks::<16>(s, base_off, |ptr, off| {
            let d = vld1q_u8(ptr.add(off));
            let bad_v = nibble_lut_bad_neon(lo_t, hi_t, m0f, zero, d);
            if neon_nibble_mask(bad_v) != 0 && (neon_nibble_mask(vandq_u8(bad_v, vmvnq_u8(vceqq_u8(d, vpct)))) != 0 || !check_pct_mask_ptr(s, off, neon_mask_nonzero(bad_v))) {
                return None;
            }
            let qnm = neon_nibble_mask(vceqq_u8(d, vq));
            Some(if qnm == 0 { 0 } else { 1u64 << (qnm.trailing_zeros() >> 2) })
        })
    }
});
cfg_not_static_avx512! {
    def_sse42_fn!(x64 fn scan_uri_pq_sse42(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
        // SAFETY: caller verified SSE4.2/SSSE3 and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
        unsafe {
            let ((lo_t, hi_t, m0f, z), vpct, vq) = (nibble_lut_init!(128 PCHAR_LO_T), _mm_set1_epi8(b'%' as i8), _mm_set1_epi8(b'?' as i8));
            let m = |v| u64::from(_mm_movemask_epi8(v) as u32);
            scan_uri_pq_chunks::<16>(s, base_off, |ptr, off| {
                let d = _mm_loadu_si128(ptr.add(off).cast());
                check_uri_pq_masks(s, off, m(nibble_lut_bad_128(lo_t, hi_t, m0f, z, d)), m(_mm_cmpeq_epi8(d, vpct)), m(_mm_cmpeq_epi8(d, vq)))
            })
        }
    });
}
macro_rules! dispatch_uri_16 {
    ($s:expr; $a5:expr, $a2:expr, $s4:expr, $ne:expr, $fb:expr) => {{
        if $s.len() >= 16 {
            return dispatch_tier_expr!(
                dispatch_avx512!(@u $a5), dispatch_avx2!(@u $a2), dispatch_sse42!(@u $s4),
                if allow_neon_fast() { /* SAFETY: NEON verified by `allow_neon_fast()` and `$s.len() >= 16`. */ unsafe { $ne } } else { $fb },
                $fb, $fb
            );
        }
        $fb
    }};
}
#[inline(always)]
pub fn scan_uri_pq_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    dispatch_uri_16!(s; scan_uri_pq_avx512(s, base_off), scan_uri_pq_avx2(s, base_off), scan_uri_pq_sse42(s, base_off), scan_uri_pq_neon(s, base_off), marbhttp_header_secure::uri::_scan_pq_fast(s, base_off))
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn finish_short_pq(ps: &[u8], a_end: usize, bad_m: u64, pct_m: u64, q_m: u64) -> Option<Option<usize>> {
    let qm = check_uri_pq_masks(ps, a_end, bad_m, pct_m, q_m)?;
    Some((qm != 0).then(|| qm.trailing_zeros() as usize))
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn scan_abs_http_with<const SHORT_MAX: usize, T>(
    ps: &[u8], base_off: u32, scan_host: impl FnOnce(*const u8, usize, usize, bool) -> Option<(usize, marbhttp_header_secure::uri::HostKind, T)>,
    scan_short: impl FnOnce(usize, usize, u32, T) -> Option<marbhttp_header_secure::uri::PathAndQuery>, scan_long: impl FnOnce(&[u8], u32) -> Option<marbhttp_header_secure::uri::PathAndQuery>,
) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    let (ptr, len) = (ps.as_ptr(), ps.len());
    let scheme_len = parse_http_scheme_len(read_le_u64(ps, 0))?;
    let auth_start = scheme_len + 3;
    let is_ipv6 = ps[auth_start] == b'[';
    if is_ipv6 && auth_start + 4 > len {
        return None;
    }
    let (host_len, kind, ctx) = scan_host(ptr, auth_start, len, is_ipv6)?;
    let (port, a_end) = parse_abs_port_after_host(ps, auth_start + host_len)?;
    let pq = if a_end == len {
        None
    } else if matches!(ps[a_end], b'/' | b'?') {
        let (pq_len, off) = (len - a_end, base_off + a_end as u32);
        Some(if pq_len < 16 {
            marbhttp_header_secure::uri::_scan_pq_fast(&ps[a_end..], off)?
        } else if pq_len <= SHORT_MAX {
            scan_short(a_end, pq_len, off, ctx)?
        } else {
            scan_long(&ps[a_end..], off)?
        })
    } else {
        return None;
    };
    Some(build_abs_target(base_off, scheme_len, auth_start, host_len, port, kind, pq))
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn scan_abs_long_host_chunks<const W: usize>(
    ps: &[u8], auth_start: usize, (mut off, mut last_ls, mut prev_dot): (usize, usize, bool), mut scan_chunk: impl FnMut(usize, usize) -> (u64, u64, usize),
) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    let (rem_total, max_scan) = (ps.len() - auth_start, (ps.len() - auth_start).min(256));
    while off < max_scan {
        let rem = rem_total - off;
        let (nh, dm, avail) = scan_chunk(off, rem);
        let (chunk_len, done) = if nh != 0 { (nh.trailing_zeros() as usize, true) } else { (avail, avail == rem) };
        let dots = if chunk_len < W { dm & ((1u64 << chunk_len) - 1) } else { dm };
        if (prev_dot && (dots & 1) != 0) || (dots & (dots >> 1)) != 0 {
            return None;
        }
        let mut dtmp = dots;
        while dtmp != 0 {
            let dp = off + dtmp.trailing_zeros() as usize;
            if dp - last_ls > 63 {
                return None;
            }
            last_ls = dp + 1;
            dtmp &= dtmp - 1;
        }
        let total_h = off + chunk_len;
        if done {
            return (total_h <= 255 && total_h > last_ls && total_h - last_ls <= 63 && !ps[auth_start + last_ls].is_ascii_digit()).then_some((total_h, marbhttp_header_secure::uri::HostKind::RegName));
        }
        if total_h - last_ls > 63 {
            return None;
        }
        prev_dot = (dots >> (W - 1)) != 0;
        off += W;
    }
    None
}
cfg_not_static_avx512! {
    def_avx2_fn!(x64 fn scan_abs_ipv6_avx2(ptr: *const u8, auth_start: usize, len: usize, (hi_t, m0f, z): (__m256i, __m256i, __m256i)) -> Option<(usize, Option<__m256i>)> {
        let (start, rem) = (auth_start + 1, len - (auth_start + 1));
        // SAFETY: Caller verified AVX2+BMI1+BMI2 and `len >= 32`, `rem >= 3`; all loads stay within `0..len`.
        unsafe {
            let (hex_lo_t, vrb, vcol) = (_mm256_broadcastsi128_si256(_mm_load_si128(HEX_COL_LO_T.as_ptr().cast())), _mm256_set1_epi8(b']' as i8), _mm256_set1_epi8(b':' as i8));
            let (d0, sh0, tail32) = if rem >= 32 { (_mm256_loadu_si256(ptr.add(start).cast()), 0usize, None) } else { let d = _mm256_loadu_si256(ptr.add(len - 32).cast()); (d, 32 - rem, Some(d)) };
            let m0 = |v| (_mm256_movemask_epi8(v) as u32) >> sh0;
            let (rb0, bad0, col0) = (m0(_mm256_cmpeq_epi8(d0, vrb)), m0(nibble_lut_bad_256(hex_lo_t, hi_t, m0f, z, d0)), m0(_mm256_cmpeq_epi8(d0, vcol)));
            if rb0 != 0 {
                return finish_abs_ipv6_u64(u64::from(rb0), u64::from(bad0), u64::from(col0)).map(|h| (h, tail32));
            }
            if rem <= 32 || bad0 != 0 {
                return None;
            }
            let (rem1, h128, m128, z128) = (rem - 32, _mm256_castsi256_si128(hi_t), _mm256_castsi256_si128(m0f), _mm256_castsi256_si128(z));
            let (d1, sh1) = if rem1 >= 16 { (_mm_loadu_si128(ptr.add(start + 32).cast()), 0usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), 16 - rem1) };
            let m1 = |v| (_mm_movemask_epi8(v) as u32) >> sh1;
            let (rb1, bad1, col1) = (
                m1(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vrb))),
                m1(nibble_lut_bad_128(_mm256_castsi256_si128(hex_lo_t), h128, m128, z128, d1)),
                m1(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vcol))),
            );
            finish_abs_ipv6_u64(u64::from(rb1) << 32, u64::from(bad1) << 32, u64::from(col0) | (u64::from(col1) << 32)).map(|h| (h, None))
        }
    });
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn classify_abs_short_host(ps: &[u8], auth_start: usize, nh: u64, dm: u64, avail: usize) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    use marbhttp_header_secure::uri::HostKind;
    let (host_len, dots) = if nh != 0 {
        if (nh & 1) != 0 {
            return None;
        }
        let h = nh.trailing_zeros() as usize;
        (h, dm & ((1u64 << h) - 1))
    } else {
        (avail, dm)
    };
    let last_ls = (64 - dots.leading_zeros()) as usize;
    if ((dots & 1) | (dots & (1u64 << ((host_len - 1) & 63))) | (dots & (dots >> 1))) != 0 || (host_len > 63 && dots == 0) {
        return None;
    }
    if ps[auth_start + last_ls].is_ascii_digit() {
        (host_len <= 32 && dots.count_ones() == 3 && marbhttp_header_secure::uri::_fast_canonical_ipv4(&ps[auth_start..auth_start + host_len])).then_some((host_len, HostKind::Ipv4))
    } else {
        Some((host_len, HostKind::RegName))
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn finish_abs_wide_host<const W: usize>(
    ps: &[u8], auth_start: usize, rem_auth: usize, (nh0, dm0, avail0): (u64, u64, usize), scan_chunk: impl FnMut(usize, usize) -> (u64, u64, usize),
) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    if nh0 == 0 && avail0 < rem_auth {
        if (W == 64 && dm0 == 0) || ((dm0 & 1) | (dm0 & (dm0 >> 1))) != 0 {
            return None;
        }
        scan_abs_long_host_chunks::<W>(ps, auth_start, (W, (64 - dm0.leading_zeros()) as usize, (dm0 >> (W - 1)) != 0), scan_chunk)
    } else {
        classify_abs_short_host(ps, auth_start, nh0, dm0, avail0)
    }
}
cfg_not_static_avx512! {
    #[cfg(target_arch = "x86_64")]
    def_avx2_fn!(x64 fn scan_abs_http_avx2(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        // SAFETY: caller verified AVX2+BMI1+BMI2; static LUT is 16-byte aligned.
        let (hi_t, m0f, z) = unsafe { (_mm256_broadcastsi128_si256(_mm_load_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256()) };
        scan_abs_http_with::<32, _>(
            ps,
            base_off,
            |ptr, auth_start, len, is_ipv6| {
                if is_ipv6 {
                    // SAFETY: AVX2+BMI1+BMI2 verified by caller and `len >= 32`.
                    let (h, t) = unsafe { scan_abs_ipv6_avx2(ptr, auth_start, len, (hi_t, m0f, z)) }?;
                    return Some((h, marbhttp_header_secure::uri::HostKind::Ipv6, t));
                }
                let rem_auth = len - auth_start;
                // SAFETY: AVX2+BMI1+BMI2 verified by caller; `HOST_LO_T` is a 16-byte static LUT.
                let (host_lo_t, vdot) = unsafe { (_mm256_broadcastsi128_si256(_mm_load_si128(HOST_LO_T.as_ptr().cast())), _mm256_set1_epi8(b'.' as i8)) };
                let host_m = |d, sh| {
                    // SAFETY: AVX2+BMI1+BMI2 verified by caller.
                    unsafe { ((_mm256_movemask_epi8(nibble_lut_bad_256(host_lo_t, hi_t, m0f, z, d)) as u32) >> sh, (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vdot)) as u32) >> sh) }
                };
                let load32 = |at: usize, rem: usize| {
                    let off = if rem >= 32 { at } else { len - 32 };
                    // SAFETY: `len >= 32` and `off + 32 <= len`.
                    (unsafe { _mm256_loadu_si256(ptr.add(off).cast()) }, rem.min(32), 32usize.saturating_sub(rem))
                };
                let (d0, avail0, shift0) = load32(auth_start, rem_auth);
                let (nh0, dm0) = host_m(d0, shift0);
                let (h, k) = finish_abs_wide_host::<32>(ps, auth_start, rem_auth, (u64::from(nh0), u64::from(dm0), avail0), |off, rem| {
                    let (d, av, sh) = load32(auth_start + off, rem);
                    let (nh, dm) = host_m(d, sh);
                    (u64::from(nh), u64::from(dm), av)
                })?;
                Some((h, k, (rem_auth < 32).then_some(d0)))
            },
            |a_end, pq_len, off, tail32| {
                let Some(d1) = tail32 else {
                    return marbhttp_header_secure::uri::_scan_pq_fast(&ps[a_end..], off);
                };
                let shift = 32 - pq_len;
                // SAFETY: AVX2+BMI1+BMI2 verified by caller; `PCHAR_LO_T` is a 16-byte static LUT.
                let (bad_m, pct_m, q_m) = unsafe {
                    let pchar_lo_t = _mm256_broadcastsi128_si256(_mm_load_si128(PCHAR_LO_T.as_ptr().cast()));
                    let bm = u64::from((_mm256_movemask_epi8(nibble_lut_bad_256(pchar_lo_t, hi_t, m0f, z, d1)) as u32) >> shift);
                    let pm = if bm != 0 { u64::from((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, _mm256_set1_epi8(b'%' as i8))) as u32) >> shift) } else { 0 };
                    (bm, pm, u64::from((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, _mm256_set1_epi8(b'?' as i8))) as u32) >> shift))
                };
                Some(make_uri_pq(off, pq_len, finish_short_pq(ps, a_end, bad_m, pct_m, q_m)?))
            },
            // SAFETY: AVX2+BMI1+BMI2 verified by caller.
            |tail, off| unsafe { scan_uri_pq_avx2(tail, off) },
        )
    });
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    fn scan_abs_http_16<V: Copy>(
        ps: &[u8], base_off: u32, (vdot, vpct, vq, vrb, vcol): (V, V, V, V, V), (host_lo, pchar_lo, hex_lo): (V, V, V),
        (load16, bad16, eq16): (impl Fn(*const u8) -> V, impl Fn(V, V) -> u32, impl Fn(V, V) -> u32), scan_pq_long: impl FnOnce(&[u8], u32) -> Option<marbhttp_header_secure::uri::PathAndQuery>,
    ) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        scan_abs_http_with::<16, ()>(
            ps,
            base_off,
            |ptr, auth_start, len, is_ipv6| {
                let load_win = |at: usize, rem: usize| {
                    // SAFETY: Caller guarantees `len >= 16` and `at + rem == len` with `rem > 0`, so both `at` (when `rem >= 16`) and `len - 16` are in bounds.
                    unsafe { if rem >= 16 { (load16(ptr.add(at)), 0usize, 16usize) } else { (load16(ptr.add(len - 16)), 16 - rem, rem) } }
                };
                if is_ipv6 {
                    let (start, mut off, mut col_all) = (auth_start + 1, 0usize, 0u64);
                    while off < 48 && start + off < len {
                        let (d, sh, avail) = load_win(start + off, len - (start + off));
                        let (rb, bad, col) = (eq16(d, vrb) >> sh, bad16(d, hex_lo) >> sh, eq16(d, vcol) >> sh);
                        col_all |= u64::from(col) << off;
                        if rb != 0 {
                            return Some((finish_abs_ipv6_u64(u64::from(rb) << off, u64::from(bad) << off, col_all)?, marbhttp_header_secure::uri::HostKind::Ipv6, ()));
                        }
                        if (bad & if avail == 16 { 0xffff } else { (1u32 << avail) - 1 }) != 0 {
                            return None;
                        }
                        off += avail;
                    }
                    return None;
                }
                let rem_auth = len - auth_start;
                let (d0, sh0, av0) = load_win(auth_start, rem_auth);
                let (nh0, dm0) = (bad16(d0, host_lo) >> sh0, eq16(d0, vdot) >> sh0);
                let (nh, dm, avail) = if nh0 == 0 && rem_auth > 16 {
                    let (d1, sh1, av1) = load_win(auth_start + 16, rem_auth - 16);
                    ((bad16(d1, host_lo) >> sh1) << 16, dm0 | ((eq16(d1, vdot) >> sh1) << 16), 16 + av1)
                } else {
                    (nh0, dm0, av0)
                };
                let (h, k) = if nh == 0 && avail != rem_auth {
                    scan_abs_long_host_chunks::<16>(ps, auth_start, (0, 0, false), |off, rem| {
                        let (d, sh, av) = load_win(auth_start + off, rem);
                        (u64::from(bad16(d, host_lo) >> sh), u64::from(eq16(d, vdot) >> sh), av)
                    })?
                } else {
                    classify_abs_short_host(ps, auth_start, u64::from(nh), u64::from(dm), avail)?
                };
                Some((h, k, ()))
            },
            |a_end, pq_len, off, ()| {
                // SAFETY: Caller guarantees `ps.len() >= 16`, so `ps.len() - 16` is in bounds for a 16-byte load.
                let (d1, shift) = (unsafe { load16(ps.as_ptr().add(ps.len() - 16)) }, 16 - pq_len);
                let bad_m = u64::from(bad16(d1, pchar_lo) >> shift);
                let pct_m = if bad_m != 0 { u64::from(eq16(d1, vpct) >> shift) } else { 0 };
                Some(make_uri_pq(off, pq_len, finish_short_pq(ps, a_end, bad_m, pct_m, u64::from(eq16(d1, vq) >> shift))?))
            },
            scan_pq_long,
        )
    }
    def_sse42_fn!(x64 fn scan_abs_http_sse42(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        // SAFETY: caller verified SSE4.2/SSSE3 and `ps.len() >= 16`; all pointer loads stay within `0..len`.
        unsafe {
            let (host_lo_t, hi_t, m0f, z) = nibble_lut_init!(128 HOST_LO_T);
            scan_abs_http_16(
                ps, base_off,
                (_mm_set1_epi8(b'.' as i8), _mm_set1_epi8(b'%' as i8), _mm_set1_epi8(b'?' as i8), _mm_set1_epi8(b']' as i8), _mm_set1_epi8(b':' as i8)),
                (host_lo_t, _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast())),
                (|p| _mm_loadu_si128(p.cast()), |d, lo| _mm_movemask_epi8(nibble_lut_bad_128(lo, hi_t, m0f, z, d)) as u32, |d, v| _mm_movemask_epi8(_mm_cmpeq_epi8(d, v)) as u32),
                |tail, off| scan_uri_pq_sse42(tail, off),
            )
        }
    });
}
def_avx512_uri_fn!(base #[inline] ; pub(crate) unsafe fn scan_abs_http_avx512(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    // SAFETY: caller verified AVX-512F/BW/VL; static LUT is 16 bytes.
    let (hi_t, m0f, z) = unsafe { (_mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm512_set1_epi8(0x0f), _mm512_setzero_si512()) };
    let (vpct, vq) = avx512_op!((_mm512_set1_epi8(b'%' as i8), _mm512_set1_epi8(b'?' as i8)));
    scan_abs_http_with::<63, ()>(
        ps,
        base_off,
        |ptr, auth_start, len, is_ipv6| {
            if is_ipv6 {
                let (start, rem) = (auth_start + 1, len - (auth_start + 1));
                let k = avx512_ctl_tail_mask(rem.min(64));
                // SAFETY: AVX-512F/BW/VL verified by caller; `k` masks `rem.min(64)` valid bytes starting at `start`.
                let (rb, bad, col) = unsafe {
                    let d = load_512_masked(ptr.add(start), rem, k);
                    (
                        _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(b']' as i8)),
                        nibble_lut_bad_512_mask(_mm512_broadcast_i32x4(_mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast())), hi_t, m0f, z, d),
                        _mm512_mask_cmpeq_epi8_mask(k, d, _mm512_set1_epi8(b':' as i8)),
                    )
                };
                return Some((finish_abs_ipv6_u64(rb, bad, col)?, marbhttp_header_secure::uri::HostKind::Ipv6, ()));
            }
            let rem_auth = len - auth_start;
            // SAFETY: AVX-512F/BW/VL verified by caller; `HOST_LO_T` is a 16-byte static LUT.
            let (host_lo_t, vdot) = unsafe { (_mm512_broadcast_i32x4(_mm_loadu_si128(HOST_LO_T.as_ptr().cast())), _mm512_set1_epi8(b'.' as i8)) };
            let scan_chunk = |at: usize, rem: usize| {
                let av = rem.min(64);
                let kc = avx512_ctl_tail_mask(av);
                // SAFETY: AVX-512F/BW/VL verified by caller; `kc` masks `av` valid bytes at `at`.
                let (nh, dm) = unsafe {
                    let dc = load_512_masked(ptr.add(at), rem, kc);
                    (nibble_lut_bad_512_mask(host_lo_t, hi_t, m0f, z, dc) & kc, _mm512_mask_cmpeq_epi8_mask(kc, dc, vdot))
                };
                (nh, dm, av)
            };
            let (nh0, dm0, avail0) = scan_chunk(auth_start, rem_auth);
            let (hl, kind) = finish_abs_wide_host::<64>(ps, auth_start, rem_auth, (nh0, dm0, avail0), |off, rem| scan_chunk(auth_start + off, rem))?;
            Some((hl, kind, ()))
        },
        |a_end, pq_len, off, ()| {
            // SAFETY: AVX-512F/BW/VL verified by caller; `a_end + pq_len <= ps.len()`.
            let pq = unsafe { scan_pq_masked_avx512(ps, a_end, pq_len, (_mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), hi_t, m0f, z, vpct, vq)) }?;
            Some(make_uri_pq(off, pq_len, pq))
        },
        // SAFETY: AVX-512F/BW/VL verified by caller.
        |tail, off| unsafe { scan_uri_pq_avx512(tail, off) },
    )
});
def_neon_fn!(inline pub unsafe fn scan_abs_http_neon(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    // SAFETY: caller verified NEON and `ps.len() >= 16`; all pointer loads stay within `0..len`.
    unsafe {
        let (host_lo_t, hi_t, m0f, zero) = nibble_lut_init!(neon HOST_LO_T);
        scan_abs_http_16(
            ps, base_off,
            (vdupq_n_u8(b'.'), vdupq_n_u8(b'%'), vdupq_n_u8(b'?'), vdupq_n_u8(b']'), vdupq_n_u8(b':')),
            (host_lo_t, vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(HEX_COL_LO_T.as_ptr())),
            (|p| vld1q_u8(p), |d, lo| neon_mask_nonzero(nibble_lut_bad_neon(lo, hi_t, m0f, zero, d)) as u32, |d, v| neon_mask_nonzero(vceqq_u8(d, v)) as u32),
            |tail, off| scan_uri_pq_neon(tail, off),
        )
    }
});
#[inline]
pub fn scan_abs_http_uri_fast(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    if ps.len() < 8 {
        return None;
    }
    dispatch_uri_16!(
        ps; scan_abs_http_avx512(ps, base_off), if ps.len() >= 32 { scan_abs_http_avx2(ps, base_off) } else { scan_abs_http_sse42(ps, base_off) },
        scan_abs_http_sse42(ps, base_off), scan_abs_http_neon(ps, base_off), marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off)
    )
}
#[cfg(any())]
pub use {parse_byte_ranges_fast as parse_byte_ranges_fast_x86, parse_byte_ranges_neon as parse_byte_ranges_fast_neon};
