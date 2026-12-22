//! Runtime CPU feature detection and parse dispatch.
//! Detection is cached in an atomic; the dispatch chain is
//! per-arch because the tiers are (AVX512 is x86_64-only,
//! NEON is aarch64-only).
#![allow(missing_docs)]
use crate::span::{scalar_parse_request, scalar_parse_request_fused, Error, RequestN};
use marbhttp_header_secure::FramingState;

// Cached feature bits: 1 = SSE4.2, 2 = AVX2, 4 = AVX512.
// (F+BW; BW is what the byte-mask compares need). Stored as
// bits+1 so 0 stays the uncomputed sentinel (bits may be 0).
// AVX is deliberately NOT a tier (float-only, no integer byte
// compares): an AVX-only CPU uses SSE4.2. Hierarchy: AVX512
// 64B, AVX2 32B, SSE4.2 16B, else SWAR. no_std uses cpuid +
// XCR0, not cpuid alone: AVX512 needs ZMM state enabled
// (XCR0 bits 5,6,7 + SSE/AVX bits 1,2 = 0xe6; leaf 7 EBX 16 = F,
// 30 = BW), AVX2 needs YMM (XCR0 0x6; leaf 7 EBX 5), SSE4.2 is
// leaf 1 ECX 20; OSXSAVE (leaf 1 ECX 27) + AVX (ECX 28) gate
// the AVX tiers. std detection already checks OS support, so
// it needs no XCR0.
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
#[inline(always)]
pub(crate) fn has_avx512() -> bool { feature_bits() & FEAT_AVX512 != 0 }
#[inline(always)]
pub(crate) fn has_avx2() -> bool { feature_bits() & FEAT_AVX2 != 0 }
#[inline(always)]
pub(crate) fn has_sse42() -> bool { feature_bits() & FEAT_SSE42 != 0 }

// Per-arch dispatch helpers: one chain would not compile on
// every target (AVX512 is x86_64-only, NEON is aarch64-only).
#[cfg(target_arch = "x86_64")]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    if has_avx512() { if buf.len() >= 32 && buf.len() < 64 { unsafe { crate::simd::avx512::parse_request_tight_small(buf, out) } } else { unsafe { crate::simd::avx512::parse_request_tight(buf, out) } } }
    else if has_avx2() { unsafe { crate::simd::avx2::parse_request_avx2(buf, out) } }
    else if has_sse42() { unsafe { crate::simd::sse42::parse_request_sse42(buf, out) } }
    else { scalar_parse_request(buf, out) }
}
#[cfg(target_arch = "x86")]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    if has_avx2() { unsafe { crate::simd::avx2::parse_request_avx2(buf, out) } }
    else if has_sse42() { unsafe { crate::simd::sse42::parse_request_sse42(buf, out) } }
    else { scalar_parse_request(buf, out) }
}
#[cfg(target_arch = "aarch64")]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
    // NEON is mandatory on aarch64, so no detection is
    // needed; the NEON path itself falls back to SWAR for
    // its exact-position stage (see simd/neon.rs).
    unsafe { crate::simd::neon::parse_request_neon(buf, out) }
}
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> { scalar_parse_request(buf, out) }

// Fused dispatch: same tier chain, but every header the
// parser emits is also fed to `accum` (secure framing state)
// inside the parse pass itself. Verdicts are the parser's own;
// framing errors are recorded in the state, never returned
// from here, so a syntax error anywhere in the head still
// outranks them.
#[cfg(target_arch = "x86_64")]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    if has_avx512() { if buf.len() >= 32 && buf.len() < 64 { unsafe { crate::simd::avx512::parse_request_tight_small_fused(buf, out, accum) } } else { unsafe { crate::simd::avx512::parse_request_tight_fused(buf, out, accum) } } }
    else if has_avx2() { unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) } }
    else if has_sse42() { unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) } }
    else { scalar_parse_request_fused(buf, out, accum) }
}
#[cfg(target_arch = "x86")]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    if has_avx2() { unsafe { crate::simd::avx2::parse_request_avx2_fused(buf, out, accum) } }
    else if has_sse42() { unsafe { crate::simd::sse42::parse_request_sse42_fused(buf, out, accum) } }
    else { scalar_parse_request_fused(buf, out, accum) }
}
#[cfg(target_arch = "aarch64")]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
    unsafe { crate::simd::neon::parse_request_neon_fused(buf, out, accum) }
}
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> { scalar_parse_request_fused(buf, out, accum) }
