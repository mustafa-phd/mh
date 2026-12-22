//! Runtime CPU feature detection and parse dispatch.
//! Detection is cached in an atomic; the dispatch chain is
//! per-arch because the tiers are (AVX512 is x86_64-only,
//! NEON is aarch64-only).
#![allow(missing_docs)]
#[allow(unused_imports)]
use crate::span::{
    scalar_parse_request, scalar_parse_request_fused, scalar_parse_response,
    scalar_parse_response_fused, Error, Header, RequestN, ResponseN,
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
#[cfg(test)]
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

macro_rules! define_dispatch {
    (
        fn $name:ident<const N: usize>(buf: &[u8], out: &mut $out_ty:ident<N> $(, $extra_arg:ident : $extra_ty:ty)*) -> Result<usize, Error> {
            avx512_small: $avx512_small:path,
            avx512: $avx512:path,
            avx2: $avx2:path,
            sse42: $sse42:path,
            neon: $neon:path,
            scalar: $scalar:path,
        }
    ) => {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            if buf.len() >= 32 && buf.len() < 64 {
                unsafe { $avx512_small(buf, out $(, $extra_arg)*) }
            } else {
                unsafe { $avx512(buf, out $(, $extra_arg)*) }
            }
        }

        #[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            if feature_bits() & FEAT_AVX512 != 0 {
                if buf.len() >= 32 && buf.len() < 64 {
                    unsafe { $avx512_small(buf, out $(, $extra_arg)*) }
                } else {
                    unsafe { $avx512(buf, out $(, $extra_arg)*) }
                }
            } else {
                unsafe { $avx2(buf, out $(, $extra_arg)*) }
            }
        }

        #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            let f = feature_bits();
            if f & FEAT_AVX512 != 0 {
                if buf.len() >= 32 && buf.len() < 64 {
                    unsafe { $avx512_small(buf, out $(, $extra_arg)*) }
                } else {
                    unsafe { $avx512(buf, out $(, $extra_arg)*) }
                }
            } else if f & FEAT_AVX2 != 0 {
                unsafe { $avx2(buf, out $(, $extra_arg)*) }
            } else {
                unsafe { $sse42(buf, out $(, $extra_arg)*) }
            }
        }

        #[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            let f = feature_bits();
            if f & FEAT_AVX512 != 0 {
                if buf.len() >= 32 && buf.len() < 64 {
                    unsafe { $avx512_small(buf, out $(, $extra_arg)*) }
                } else {
                    unsafe { $avx512(buf, out $(, $extra_arg)*) }
                }
            } else if f & FEAT_AVX2 != 0 {
                unsafe { $avx2(buf, out $(, $extra_arg)*) }
            } else if f & FEAT_SSE42 != 0 {
                unsafe { $sse42(buf, out $(, $extra_arg)*) }
            } else {
                $scalar(buf, out $(, $extra_arg)*)
            }
        }

        #[cfg(all(target_arch = "x86", target_feature = "avx2"))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            unsafe { $avx2(buf, out $(, $extra_arg)*) }
        }

        #[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            if feature_bits() & FEAT_AVX2 != 0 {
                unsafe { $avx2(buf, out $(, $extra_arg)*) }
            } else {
                unsafe { $sse42(buf, out $(, $extra_arg)*) }
            }
        }

        #[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            let f = feature_bits();
            if f & FEAT_AVX2 != 0 {
                unsafe { $avx2(buf, out $(, $extra_arg)*) }
            } else if f & FEAT_SSE42 != 0 {
                unsafe { $sse42(buf, out $(, $extra_arg)*) }
            } else {
                $scalar(buf, out $(, $extra_arg)*)
            }
        }

        #[cfg(target_arch = "aarch64")]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            unsafe { $neon(buf, out $(, $extra_arg)*) }
        }

        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        #[inline(always)]
        pub(crate) fn $name<const N: usize>(buf: &[u8], out: &mut $out_ty<N> $(, $extra_arg: $extra_ty)*) -> Result<usize, Error> {
            $scalar(buf, out $(, $extra_arg)*)
        }
    };
}

define_dispatch! {
    fn dispatch_parse<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
        avx512_small: crate::simd::avx512::parse_request_tight_small,
        avx512: crate::simd::avx512::parse_request_tight,
        avx2: crate::simd::avx2::parse_request_avx2,
        sse42: crate::simd::sse42::parse_request_sse42,
        neon: crate::simd::neon::parse_request_neon,
        scalar: scalar_parse_request,
    }
}

define_dispatch! {
    fn dispatch_parse_response<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
        avx512_small: crate::simd::avx512::parse_response_tight_small,
        avx512: crate::simd::avx512::parse_response_tight,
        avx2: crate::simd::avx2::parse_response_avx2,
        sse42: crate::simd::sse42::parse_response_sse42,
        neon: crate::simd::neon::parse_response_neon,
        scalar: scalar_parse_response,
    }
}

define_dispatch! {
    fn dispatch_parse_fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: crate::simd::avx512::parse_request_tight_small_fused,
        avx512: crate::simd::avx512::parse_request_tight_fused,
        avx2: crate::simd::avx2::parse_request_avx2_fused,
        sse42: crate::simd::sse42::parse_request_sse42_fused,
        neon: crate::simd::neon::parse_request_neon_fused,
        scalar: scalar_parse_request_fused,
    }
}

define_dispatch! {
    fn dispatch_parse_response_fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: crate::simd::avx512::parse_response_tight_small_fused,
        avx512: crate::simd::avx512::parse_response_tight_fused,
        avx2: crate::simd::avx2::parse_response_avx2_fused,
        sse42: crate::simd::sse42::parse_response_sse42_fused,
        neon: crate::simd::neon::parse_response_neon_fused,
        scalar: scalar_parse_response_fused,
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_headers_avx512(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    let hptr = out.as_mut_ptr();
    let hcap = out.len();
    let r = unsafe { crate::simd::avx512::avx512_parse_headers_into::<false>(buf, 0, hptr, hcap) };
    unsafe { crate::simd::decode_hdr_res::<false>(r, buf, 0, hptr, hcap, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_headers_avx2(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    let hptr = out.as_mut_ptr();
    let hcap = out.len();
    let r = unsafe { crate::simd::avx2::avx2_parse_headers_into::<false>(buf, 0, hptr, hcap) };
    unsafe { crate::simd::decode_hdr_res::<false>(r, buf, 0, hptr, hcap, None) }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(target_feature = "avx2")))]
#[inline(always)]
unsafe fn parse_headers_sse42(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    unsafe {
        crate::simd::sse42::sse42_parse_headers_into::<false>(
            buf,
            0,
            0,
            out.as_mut_ptr(),
            out.len(),
            None,
        )
    }
}

#[inline(always)]
fn parse_headers_swar(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    crate::simd::swar::swar_parse_headers_into_const::<false>(
        buf,
        0,
        0,
        out.as_mut_ptr(),
        out.len(),
        None,
    )
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 64 {
        unsafe { parse_headers_avx512(buf, out) }
    } else if buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if feature_bits() & FEAT_AVX512 != 0 && buf.len() >= 64 {
        unsafe { parse_headers_avx512(buf, out) }
    } else if buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 && buf.len() >= 64 {
        unsafe { parse_headers_avx512(buf, out) }
    } else if f & FEAT_AVX2 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else if buf.len() >= 32 {
        unsafe { parse_headers_sse42(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    let f = feature_bits();
    if f & FEAT_AVX512 != 0 && buf.len() >= 64 {
        unsafe { parse_headers_avx512(buf, out) }
    } else if f & FEAT_AVX2 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else if f & FEAT_SSE42 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_sse42(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "avx2"))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if feature_bits() & FEAT_AVX2 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else if buf.len() >= 32 {
        unsafe { parse_headers_sse42(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    let f = feature_bits();
    if f & FEAT_AVX2 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_avx2(buf, out) }
    } else if f & FEAT_SSE42 != 0 && buf.len() >= 32 {
        unsafe { parse_headers_sse42(buf, out) }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 64 {
        unsafe {
            crate::simd::neon::neon_parse_headers_into::<false>(
                buf,
                0,
                0,
                out.as_mut_ptr(),
                out.len(),
                None,
            )
        }
    } else {
        parse_headers_swar(buf, out)
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    parse_headers_swar(buf, out)
}
