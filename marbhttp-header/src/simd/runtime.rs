//! Runtime CPU feature detection and parse dispatch.
//! Detection is cached in an atomic; the dispatch chain is
//! per-arch because the tiers are (AVX512 is x86_64-only,
//! NEON is aarch64-only).
#![allow(missing_docs)]
#[allow(unused_imports)]
use crate::span::{
    scalar_parse_request, scalar_parse_request_fused, scalar_parse_response,
    scalar_parse_response_fused, Error, RequestN, ResponseN,
};
use marbhttp_header_secure::FramingState;

pub(crate) const FEAT_SSE42: u8 = 1;
pub(crate) const FEAT_AVX2: u8 = 2;
pub(crate) const FEAT_AVX512: u8 = 4;

#[inline(always)]
pub(crate) fn feature_bits() -> u8 {
    static CACHED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    let v = CACHED.load(core::sync::atomic::Ordering::Relaxed);
    if v != 0 { return v - 1; }
    let bits = compute_feature_bits();
    CACHED.store(bits + 1, core::sync::atomic::Ordering::Relaxed);
    bits
}

#[cold]
#[inline(never)]
fn compute_feature_bits() -> u8 {
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
    {
        let mut b = 0u8;
        if std::is_x86_feature_detected!("sse4.2") { b |= FEAT_SSE42; }
        if std::is_x86_feature_detected!("avx2") { b |= FEAT_AVX2; }
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512f") { b |= FEAT_AVX512; }
        b
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
    unsafe {
        use core::arch::x86_64::*;
        let leaf1 = __cpuid_count(1, 0);
        let mut b = 0u8;
        if (leaf1.ecx >> 20) & 1 == 1 { b |= FEAT_SSE42; }
        if (leaf1.ecx >> 27) & 1 == 1 && (leaf1.ecx >> 28) & 1 == 1 {
            let xcr0 = _xgetbv(0);
            if (xcr0 & 0x6) == 0x6 {
                let leaf7 = __cpuid_count(7, 0);
                if (leaf7.ebx >> 5) & 1 == 1 { b |= FEAT_AVX2; }
                if (xcr0 & 0xe6) == 0xe6 && ((leaf7.ebx >> 16) & 1 == 1) && ((leaf7.ebx >> 30) & 1 == 1) { b |= FEAT_AVX512; }
            }
        }
        b
    }
    #[cfg(not(any(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))]
    { 0 }
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn has_avx512() -> bool {
    if cfg!(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw")) {
        return true;
    }
    feature_bits() & FEAT_AVX512 != 0
}
#[inline(always)]
pub(crate) fn has_avx2() -> bool {
    if cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2")) {
        return true;
    }
    feature_bits() & FEAT_AVX2 != 0
}
#[cfg(test)]
#[inline(always)]
pub(crate) fn has_sse42() -> bool {
    if cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse4.2")) {
        return true;
    }
    feature_bits() & FEAT_SSE42 != 0
}

// Per-arch request dispatch helpers.
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    if buf.len() >= 32 && buf.len() < 64 {
        unsafe { crate::simd::avx512::parse_request_tight_small(buf, out) }
    } else {
        unsafe { crate::simd::avx512::parse_request_tight(buf, out) }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_request_avx2(buf, out) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_request_sse42(buf, out) }
}

#[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 {
        if buf.len() >= 32 && buf.len() < 64 {
            unsafe { crate::simd::avx512::parse_request_tight_small(buf, out) }
        } else {
            unsafe { crate::simd::avx512::parse_request_tight(buf, out) }
        }
    } else if f & FEAT_AVX2 != 0 {
        unsafe { crate::simd::avx2::parse_request_avx2(buf, out) }
    } else if f & FEAT_SSE42 != 0 {
        unsafe { crate::simd::sse42::parse_request_sse42(buf, out) }
    } else {
        scalar_parse_request(buf, out)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_request_avx2(buf, out) }
}

#[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_request_sse42(buf, out) }
}

#[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX2 != 0 { unsafe { crate::simd::avx2::parse_request_avx2(buf, out) } }
    else if f & FEAT_SSE42 != 0 { unsafe { crate::simd::sse42::parse_request_sse42(buf, out) } }
    else { scalar_parse_request(buf, out) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::neon::parse_request_neon(buf, out) }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    scalar_parse_request(buf, out)
}

// Per-arch response dispatch helpers.
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    if buf.len() >= 32 && buf.len() < 64 {
        unsafe { crate::simd::avx512::parse_response_tight_small(buf, out) }
    } else {
        unsafe { crate::simd::avx512::parse_response_tight(buf, out) }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_response_avx2(buf, out) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_response_sse42(buf, out) }
}

#[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 {
        if buf.len() >= 32 && buf.len() < 64 {
            unsafe { crate::simd::avx512::parse_response_tight_small(buf, out) }
        } else {
            unsafe { crate::simd::avx512::parse_response_tight(buf, out) }
        }
    } else if f & FEAT_AVX2 != 0 {
        unsafe { crate::simd::avx2::parse_response_avx2(buf, out) }
    } else if f & FEAT_SSE42 != 0 {
        unsafe { crate::simd::sse42::parse_response_sse42(buf, out) }
    } else {
        scalar_parse_response(buf, out)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_response_avx2(buf, out) }
}

#[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_response_sse42(buf, out) }
}

#[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX2 != 0 { unsafe { crate::simd::avx2::parse_response_avx2(buf, out) } }
    else if f & FEAT_SSE42 != 0 { unsafe { crate::simd::sse42::parse_response_sse42(buf, out) } }
    else { scalar_parse_response(buf, out) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    unsafe { crate::simd::neon::parse_response_neon(buf, out) }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
    scalar_parse_response(buf, out)
}

// Fused dispatch for secure request parsing.
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    if buf.len() >= 32 && buf.len() < 64 {
        unsafe { crate::simd::avx512::parse_request_tight_small_fused(buf, out, accum) }
    } else {
        unsafe { crate::simd::avx512::parse_request_tight_fused(buf, out, accum) }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 {
        if buf.len() >= 32 && buf.len() < 64 {
            unsafe { crate::simd::avx512::parse_request_tight_small_fused(buf, out, accum) }
        } else {
            unsafe { crate::simd::avx512::parse_request_tight_fused(buf, out, accum) }
        }
    } else if f & FEAT_AVX2 != 0 {
        unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) }
    } else if f & FEAT_SSE42 != 0 {
        unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) }
    } else {
        scalar_parse_request_fused(buf, out, accum)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX2 != 0 { unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) } }
    else if f & FEAT_SSE42 != 0 { unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) } }
    else { scalar_parse_request_fused(buf, out, accum) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::neon::parse_request_neon_fused(buf, out, accum) }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    scalar_parse_request_fused(buf, out, accum)
}

// Fused dispatch for secure response parsing.
#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    if buf.len() >= 32 && buf.len() < 64 {
        unsafe { crate::simd::avx512::parse_response_tight_small_fused(buf, out, accum) }
    } else {
        unsafe { crate::simd::avx512::parse_response_tight_fused(buf, out, accum) }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_response_avx2_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_response_sse42_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 {
        if buf.len() >= 32 && buf.len() < 64 {
            unsafe { crate::simd::avx512::parse_response_tight_small_fused(buf, out, accum) }
        } else {
            unsafe { crate::simd::avx512::parse_response_tight_fused(buf, out, accum) }
        }
    } else if f & FEAT_AVX2 != 0 {
        unsafe { crate::simd::avx2::parse_response_avx2_fused(buf, out, accum) }
    } else if f & FEAT_SSE42 != 0 {
        unsafe { crate::simd::sse42::parse_response_sse42_fused(buf, out, accum) }
    } else {
        scalar_parse_response_fused(buf, out, accum)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::avx2::parse_response_avx2_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::sse42::parse_response_sse42_fused(buf, out, accum) }
}

#[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    let f = feature_bits();
    if f & FEAT_AVX2 != 0 { unsafe { crate::simd::avx2::parse_response_avx2_fused(buf, out, accum) } }
    else if f & FEAT_SSE42 != 0 { unsafe { crate::simd::sse42::parse_response_sse42_fused(buf, out, accum) } }
    else { scalar_parse_response_fused(buf, out, accum) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::neon::parse_response_neon_fused(buf, out, accum) }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    scalar_parse_response_fused(buf, out, accum)
}
