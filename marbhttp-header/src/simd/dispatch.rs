//! CPU feature detection, SIMD tier dispatch macros, and top-level parse dispatch.

use super::*;

macro_rules! define_tier_pair {
    (
        cfg: $cfg:meta, tf: $tf:meta, assume_avx2: $a2:expr,
        req: ($req_e:ident, $req_f:ident, |$rbuf:ident, $rfused:ident| $rline:expr),
        resp: ($resp_e:ident, $resp_f:ident),
        headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        define_tier_pair!(
            @one $cfg, $tf, false, RequestHead, reset_request_head, $req_e, $req_f,
            (m, p, ver, pos, meta, pok), |o| { (o.method, o.path, o.version) = (m, p, ver); }, pos, meta, pok,
            |$rbuf, $rfused| $rline,
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
        define_tier_pair!(
            @one $cfg, $tf, true, ResponseHead, reset_response_head, $resp_e, $resp_f,
            (ver, code, r, pos, meta, rasc), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, pos, meta, rasc,
            |buf, _F| {
                crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
                    // SAFETY: `$a2` is `true` only on AVX2/AVX-512 tiers where AVX2+BMI1+BMI2 are enabled.
                    unsafe { scan_reason_fast_tier::<$a2>(b, rs) }
                })
            },
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
    };
    (
        @fn $mode:ident, $ret:ty, $fused_val:expr, $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        /// # Safety
        /// Caller must ensure the required target features are enabled and `hstart..hend` is a valid mutable `Header` range.
        #[$cfg]
        #[$tf]
        #[inline(never)]
        pub unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> $ret {
            const IS_RESP: bool = $is_resp;
            let tot = buf.len();
            debug_assert!(tot <= MAX_TOTAL);
            let $lpat = match { const $lfused: bool = $fused_val; let _ = $lfused; let $lbuf = buf; $lexpr } {
                Ok(v) => v,
                Err(e) => return define_tier_pair!(@err $mode, out, $reset, e),
            };
            { let $ob = &mut *out; $assign }
            let hdr_res = { const $hfused: bool = $fused_val; let _ = $hfused; let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend); $hexpr };
            define_tier_pair!(@fin $mode, IS_RESP, $Head, $reset, out, $pok, $mid, hdr_res)
        }
    };
    (@err eager, $out:ident, $reset:ident, $e:ident) => {{ crate::span::$reset($out); pack_fused_err($e) }};
    (@err fused, $_out:ident, $_reset:ident, $e:ident) => { (pack_fused_err($e), 0) };
    (@fin eager, $ir:ident, $Head:ty, $reset:ident, $out:ident, $pok:ident, $mid:ident, $res:ident) => {{ let _ = $mid; finish_tier_eager::<$ir, $Head>($out, crate::span::$reset, |o, c| o.count = c, $pok, $res) }};
    (@fin fused, $ir:ident, $_Head:ty, $_reset:ident, $_out:ident, $pok:ident, $mid:ident, $res:ident) => { finish_tier_fused::<$ir>($pok, $mid, $res) };
    (
        @one $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $entry:ident, $fused:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        define_tier_pair!(@fn eager, u64, false, $cfg, $tf, $is_resp, $Head, $reset, $entry, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
        define_tier_pair!(@fn fused, (u64, u64), true, $cfg, $tf, $is_resp, $Head, $reset, $fused, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
    };
}
macro_rules! simd_cfg_dispatch {
    (@arms $($c:meta => $e:expr),* $(,)?) => {{
        $(#[$c] { $e })*
    }};
    (
        x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr,
        x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?
    ) => {
        simd_cfg_dispatch!(@arms
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl",
                target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"
            )) => $a5,
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2",
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))
            )) => $a2,
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
            )) => $s4,
            cfg(all(
                target_arch = "x86_64",
                any(feature = "simd-tier-override", all(not(target_feature = "sse4.2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
            )) => $xn,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $x2,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xs,
            cfg(all(target_arch = "x86", any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $x0,
            cfg(target_arch = "aarch64") => $a64,
            cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))) => $ot
        )
    };
}
macro_rules! dispatch_simd {
    ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(, sse2: $s2:expr)? $(,)?) => {
        // SAFETY: each branch verifies CPU feature support and minimum length `$len` before invoking the tier kernel.
        unsafe {
            simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 } },
                x86_64_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } $(else if allow_sse2_fast() && $len >= 16 { $s2 })?
                },
                x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                aarch64: {
                    if allow_neon_fast() && $len >= 16 { $ne }
                },
                other: {},
            }
        }
    };
}
macro_rules! cfg_tier {
    (avx512 $($i:item)+) => { $(#[cfg(target_arch = "x86_64")] $i)+ };
    (avx2 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ };
    (sse42 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ };
    (neon $($i:item)+) => { $(#[cfg(target_arch = "aarch64")] $i)+ };
}
macro_rules! cfg_not_static_avx512 {
    ($($i:item)+) => {
        $(
            #[cfg(any(
                feature = "simd-tier-override",
                not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
            ))]
            $i
        )+
    };
}
macro_rules! def_avx2_fn {
    (@emit $(#[$a:meta])* fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        /// # Safety
        /// Caller must ensure AVX2+BMI1+BMI2 are enabled and all buffer/pointer preconditions are upheld.
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
        $(#[$a])*
        pub unsafe fn $name $(<$($g)*>)? ($($args)*) -> $ret {
            $($body)*
        }
    };
    (x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg(target_arch = "x86_64")]
        def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });
    };
    (noinline_x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg(target_arch = "x86_64")]
        def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });
    };
    (noinline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
    (inline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[inline] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
    (fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
}
#[cfg(any(
    not(target_arch = "x86_64"),
    feature = "simd-tier-override",
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
))]
macro_rules! dispatch_avx2 {
    (@u $call:expr) => {{
        // SAFETY: AVX2+BMI1+BMI2 verified at compile time or via `feature_bits()`.
        unsafe { $call }
    }};
    (@rt $call:expr) => { if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) } };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx2!(@u $call), x86_64_avx2: dispatch_avx2!(@u $call), x86_64_sse42: dispatch_avx2!(@rt $call), x86_64_none: dispatch_avx2!(@rt $call),
            x86_avx2: dispatch_avx2!(@u $call), x86_sse42: dispatch_avx2!(@rt $call), x86_none: dispatch_avx2!(@rt $call), aarch64: {}, other: {}
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_avx512 {
    (@u $call:expr) => {{
        // SAFETY: AVX-512F/BW/VL (+ AVX2+BMI1+BMI2) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    }};
    (@rt $call:expr) => { if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) } };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $call), x86_64_avx2: dispatch_avx512!(@rt $call), x86_64_sse42: dispatch_avx512!(@rt $call), x86_64_none: dispatch_avx512!(@rt $call),
            x86_avx2: {}, x86_sse42: {}, x86_none: {}, aarch64: {}, other: {}
        }
    };
}
macro_rules! def_neon_fn {
    (@emit $(#[$a:meta])* ; $($item:tt)*) => {
        /// # Safety
        /// CPU must support ARM64 NEON.
        #[cfg(target_arch = "aarch64")]
        #[target_feature(enable = "neon")]
        $(#[$a])*
        $($item)*
    };
    (inline $($item:tt)*) => { def_neon_fn!(@emit #[inline] ; $($item)*); };
    (never $($item:tt)*) => { def_neon_fn!(@emit #[inline(never)] ; $($item)*); };
    (cold_never $($item:tt)*) => { def_neon_fn!(@emit #[cold] #[inline(never)] ; $($item)*); };
    (plain $($item:tt)*) => { def_neon_fn!(@emit ; $($item)*); };
}
cfg_not_static_avx512! {
    macro_rules! def_sse42_fn {
        (x64 fn $name:ident ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
            /// # Safety
            /// Caller must ensure SSE4.2 is enabled and all buffer/pointer preconditions are upheld.
            #[cfg(target_arch = "x86_64")]
            #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
            #[cfg_attr(target_feature = "sse4.2", inline(always))]
            pub unsafe fn $name($($args)*) -> $ret { $($body)* }
        };
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
macro_rules! dispatch_sse42 {
    (@u $call:expr) => {{
        // SAFETY: SSE4.2 (implying SSSE3) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    }};
    ($call:expr) => {
        dispatch_sse42!($call, ())
    };
    ($call:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, aarch64: $miss, other: $miss
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! try_x86_64_simd {
    ($a512:expr, $a2:expr) => {
        try_x86_64_simd!($a512, $a2, None)
    };
    ($a512:expr, $a2:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $a512),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else { dispatch_avx2!(@u $a2) },
            x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u $a2) } else { $miss } },
            x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u $a2) } else { $miss } },
            x86_avx2: $miss, x86_sse42: $miss, x86_none: $miss, aarch64: $miss, other: $miss
        }
    };
}
#[cfg(not(target_arch = "x86_64"))]
macro_rules! try_x86_64_simd {
    ($a512:expr, $a2:expr) => {
        None
    };
    ($a512:expr, $a2:expr, $miss:expr) => {
        $miss
    };
}
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
pub(super) const FEAT_SSE42: u8 = 1;
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
pub(super) const FEAT_AVX2: u8 = 2;
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
pub(super) const FEAT_AVX512: u8 = 4;
#[cfg(feature = "simd-tier-override")]
pub(super) static SIMD_TIER_CAP: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
#[cfg(feature = "simd-tier-override")]
#[inline]
pub(crate) fn set_simd_tier_cap(mask: u8) -> u8 {
    SIMD_TIER_CAP.swap(mask, core::sync::atomic::Ordering::Relaxed)
}
#[cfg(target_arch = "aarch64")]
pub(super) const FEAT_NEON: u8 = 1;
#[cfg(all(target_arch = "aarch64", feature = "std", not(miri)))]
pub(super) const FEAT_SVE2: u8 = 2;
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) fn aarch64_feature_bits() -> u8 {
    #[cfg(all(not(miri), feature = "std"))]
    let raw = u8::from(std::arch::is_aarch64_feature_detected!("neon")) | (u8::from(std::arch::is_aarch64_feature_detected!("sve2")) * FEAT_SVE2);
    #[cfg(all(not(miri), not(feature = "std")))]
    let raw = FEAT_NEON;
    #[cfg(miri)]
    let raw = 0u8;
    #[cfg(feature = "simd-tier-override")]
    return raw & SIMD_TIER_CAP.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(feature = "simd-tier-override"))]
    raw
}
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) fn allow_neon_fast() -> bool {
    (aarch64_feature_bits() & FEAT_NEON) != 0
}
#[cfg(all(target_arch = "aarch64", feature = "std", not(miri)))]
#[inline(always)]
pub(super) fn allow_sve2_fast() -> bool {
    (aarch64_feature_bits() & FEAT_SVE2) != 0
}
macro_rules! cfg_x86_runtime {
    ($($i:item)+) => {
        $(
            #[cfg(any(
                all(
                    target_arch = "x86_64",
                    any(
                        feature = "simd-tier-override",
                        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
                    )
                ),
                all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
            ))]
            $i
        )+
    };
}
cfg_x86_runtime! {
    pub(super) mod feat_cache {
        pub(crate) const FEAT_INIT: u8 = 1 << 7;
        pub(crate) static CACHED_FEATURES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
        #[cold]
        #[inline(never)]
        pub(crate) fn init_feature_bits() -> u8 {
            let b = compute_feature_bits() | FEAT_INIT;
            CACHED_FEATURES.store(b, core::sync::atomic::Ordering::Relaxed);
            b
        }
        #[inline(always)]
        pub(crate) fn feature_bits() -> u8 {
            use core::sync::atomic::Ordering::Relaxed;
            let v = CACHED_FEATURES.load(Relaxed);
            let raw = (if v != 0 { v } else { init_feature_bits() }) & !FEAT_INIT;
            #[cfg(feature = "simd-tier-override")]
            return raw & super::SIMD_TIER_CAP.load(Relaxed);
            #[cfg(not(feature = "simd-tier-override"))]
            raw
        }
        #[cold]
        #[inline(never)]
        fn compute_feature_bits() -> u8 {
            #[cfg(miri)]
            return 0;
            #[cfg(all(not(miri), any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
            {
                let mut b = (std::is_x86_feature_detected!("sse4.2") as u8) | (((std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")) as u8) * 2);
                #[cfg(target_arch = "x86_64")]
                if (b & 2) != 0 && std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512vl") {
                    b |= 4;
                }
                b
            }
            #[cfg(all(not(miri), target_arch = "x86_64", not(feature = "std")))]
            // SAFETY: `cpuid` is always available on x86_64; `_xgetbv(0)` is only called when OSXSAVE (ECX bit 27) and AVX (bit 28) are set.
            unsafe {
                let l1 = super::__cpuid_count(1, 0);
                let mut b = ((l1.ecx >> 20) & 1) as u8;
                if ((l1.ecx >> 27) & 3) == 3 && (super::_xgetbv(0) & 6) == 6 {
                    let (xcr0, l7) = (super::_xgetbv(0), super::__cpuid_count(7, 0));
                    let has_avx2 = (l7.ebx & 0x128) == 0x128;
                    b |= (has_avx2 as u8) * 2;
                    const AVX512_MASK: u32 = (1 << 16) | (1 << 30) | (1 << 31);
                    if has_avx2 && (xcr0 & 0xe6) == 0xe6 && (l7.ebx & AVX512_MASK) == AVX512_MASK {
                        b |= 4;
                    }
                }
                b
            }
            #[cfg(not(any(miri, all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))]
            return 0;
        }
    }
    pub(crate) use feat_cache::*;
}
macro_rules! define_dispatch {
    (
        fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty
        { $a512:expr, $a2:expr, $s42:expr, $sve2:expr, $neon:expr, $sc:expr $(,)? }
    ) => {
        /// # Safety
        /// Caller must ensure any raw pointer arguments (`hstart..hend`) denote a valid, uniquely borrowed mutable `Header` range.
        #[inline]
        pub unsafe fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret {
            macro_rules! c {
                ($f:expr) => {{
                    // SAFETY: caller verified target feature (or scalar fallback) before invoking `$f`.
                    unsafe { ($f)(buf $(, $arg)*) }
                }};
            }
            simd_cfg_dispatch! {
                x86_64_avx512: c!($a512),
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { c!($a512) } else { c!($a2) },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { c!($a512) } else if f & FEAT_AVX2 != 0 { c!($a2) } else { c!($s42) } },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { c!($a512) } else if f & FEAT_AVX2 != 0 { c!($a2) } else if f & FEAT_SSE42 != 0 { c!($s42) } else { c!($sc) } },
                x86_avx2: c!($a2),
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { c!($a2) } else { c!($s42) },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 { c!($a2) } else if f & FEAT_SSE42 != 0 { c!($s42) } else { c!($sc) } },
                aarch64: {
                    #[cfg(all(feature = "std", not(miri)))]
                    if allow_sve2_fast() {
                        return c!($sve2);
                    }
                    if allow_neon_fast() { c!($neon) } else { c!($sc) }
                },
                other: c!($sc),
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) fn allow_sse2_fast() -> bool {
    #[cfg(feature = "simd-tier-override")]
    return (feature_bits() & FEAT_SSE42) != 0;
    #[cfg(not(feature = "simd-tier-override"))]
    true
}
#[inline(always)]
pub(super) fn hdr_ptrs(headers: &mut [MaybeUninit<Header>]) -> (*mut Header, *mut Header) {
    let r = headers.as_mut_ptr_range();
    (r.start.cast::<Header>(), r.end.cast::<Header>())
}
define_dispatch! {
    fn dispatch_parse_simd_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_request_tight, parse_request_avx2, parse_request_sse42, parse_request_sve2, parse_request_neon, scalar_parse_request
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) const SEC_NATIVE_HOST0_VALID_BIT: u64 = 1u64 << 45;
#[cfg(target_arch = "x86_64")]
macro_rules! def_try_sec_native {
    ($($fn:ident, $Msg:ident, $a512:ident, $a2:ident);+ $(;)?) => {$(
        #[inline(always)]
        pub(crate) fn $fn<const N: usize>(pre: &[u8], o: &mut crate::span::$Msg<N>) -> (u64, u64) {
            let _ = (&pre, &o);
            let hdrs = slice_as_uninit_mut(&mut o.headers);
            try_x86_64_simd!($a512(pre, hdrs, &mut o.count), $a2(pre, hdrs, &mut o.count), (0, 0))
        }
    )+};
}
#[cfg(target_arch = "x86_64")]
def_try_sec_native!(
    try_parse_request_secure_native, RequestN, parse_request_secure_native_avx512, parse_request_secure_native_avx2;
    try_parse_response_secure_native, ResponseN, parse_response_secure_native_avx512, parse_response_secure_native_avx2;
);
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_native_or<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Result<usize, Error> {
    with_resp_head(o, |h, hdrs| try_x86_64_simd!(parse_response_native_avx512(b, h, hdrs), parse_response_native_avx2(b, h, hdrs), parse_response_native_fallback(b, h, hdrs)))
}
pub type CompatReqNative<'b> = Result<(&'b str, &'b str, u8, usize, usize), Error>;
pub type CompatRespNative<'b> = Result<(u8, u16, &'b str, usize, usize), Error>;
macro_rules! def_try_compat_native {
    ($fn:ident, $Ret:ident, $a512:ident, $a2:ident) => {
        #[inline(always)]
        pub(crate) fn $fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut InitBuf<'_, crate::Header<'b>>) -> Option<$Ret<'b>> {
            let _ = (&buf, &headers);
            let res = try_x86_64_simd!($a512::<RESTORE_ON_ERR>(buf, headers.buf), $a2::<RESTORE_ON_ERR>(buf, headers.buf));
            if let Some(Ok((_, _, _, _, c))) = res {
                // SAFETY: `parse_*_compat_native_*_inner` initialized `headers.buf[..c]` with `c <= headers.buf.len()`.
                unsafe { headers.set_init(c) };
            }
            res
        }
    };
}
def_try_compat_native!(try_parse_request_compat_native, CompatReqNative, parse_request_compat_native_avx512_inner, parse_request_compat_native_avx2_inner);
def_try_compat_native!(try_parse_response_compat_native, CompatRespNative, parse_response_compat_native_avx512_inner, parse_response_compat_native_avx2_inner);
macro_rules! def_try_x64_or_neon {
    ($fn:ident $(<const $N:ident : usize>)? ($($arg:ident : $ty:ty),*) -> $ret:ty; neon: $ne:expr; x64: $a5:expr, $a2:expr) => {
        #[inline(always)]
        pub(crate) fn $fn$(<const $N: usize>)?($($arg: $ty),*) -> $ret {
            let _ = ($(&$arg,)*);
            #[cfg(target_arch = "aarch64")]
            if allow_neon_fast() {
                // SAFETY: NEON verified by `allow_neon_fast()`.
                return unsafe { $ne };
            }
            try_x86_64_simd!($a5, $a2)
        }
    };
}
def_try_x64_or_neon!(try_parse_request_resume_fresh<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, c: &mut ParseCursor) -> Option<Result<usize, Error>>;
    neon: with_req_head_resume(o, c, |h, hdrs, cur| parse_request_resume_fresh_neon_inner(b, h, hdrs, cur));
    x64: with_req_head_resume(o, c, |h, hdrs, cur| parse_request_resume_fresh_avx512_inner(b, h, hdrs, cur)),
         with_req_head_resume(o, c, |h, hdrs, cur| parse_request_resume_fresh_avx2_inner(b, h, hdrs, cur)));
def_try_x64_or_neon!(try_parse_headers_resume_ctl(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize>;
    neon: parse_headers_resume_ctl_neon_inner(b, headers, c);
    x64: parse_headers_resume_ctl_avx512_inner(b, headers, c), parse_headers_resume_ctl_avx2_inner(b, headers, c));
#[inline]
pub(super) fn parse_req_line_fused_cb(x: &[u8], h: &mut RequestHead) -> Result<(usize, HeadMeta), Error> {
    let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
    (h.method, h.path, h.version) = (m, p, ver);
    Ok((pos, meta))
}
#[inline]
pub(super) fn parse_resp_line_fused_cb(x: &[u8], h: &mut ResponseHead) -> Result<(usize, HeadMeta), Error> {
    let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
    (h.version, h.code, h.reason) = (ver, code, r);
    Ok((pos, meta))
}
#[cfg(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
macro_rules! def_tier_batch_quad {
    (@plain $(#[$attr:meta])* $name:ident, $Head:ident, $parse:ident) => {
        /// # Safety
        /// Caller must verify CPU support for this SIMD tier.
        $(#[$attr])*
        #[inline(never)]
        pub(crate) unsafe fn $name(buf: &[u8], out: &mut BatchSlots<'_>, mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: Required SIMD tier is enabled on this function.
            unsafe {
                batch_parse_loop!(@slots buf, out, offsets, |_sl, head, idx| {
                    out.run_plain::<$Head, Error>(idx, |h, hdrs| {
                        let (hs, he) = hdr_ptrs(hdrs);
                        unpack_parse_res($parse(head, h, hs, he))
                    })
                })
            }
        }
    };
    (@sec $(#[$attr:meta])* $name:ident, $Head:ident, $Out:ident, $Status:ident, $parse_with:ident, $parse_fused:ident, $reset_h:path, $parse_line:ident) => {
        /// # Safety
        /// Caller must verify CPU support for this SIMD tier.
        $(#[$attr])*
        #[inline(never)]
        pub(crate) unsafe fn $name(
            buf: &[u8], out: &mut BatchSlots<'_>, outcomes: &mut [Option<crate::span::$Out>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            batch_secure_loop!(@slots $Status, buf, out, outcomes, offsets, |sl, idx| {
                out.run_sec::<$Head, _, _>(idx, |r| matches!(r, crate::span::$Status::Complete(_)), |h, hdrs| {
                    crate::span::$parse_with(sl, h, &mut InitBuf::new(hdrs), cfg, |s, hd, hs| finish_fused_dispatch(s, hd, hs, $parse_fused, |x| &mut x.count, $parse_line, $reset_h))
                })
            })
        }
    };
    ($(#[$attr:meta])* ; $req_b:ident, $resp_b:ident, $req_sb:ident, $resp_sb:ident, $req:ident, $resp:ident, $req_f:ident, $resp_f:ident) => {
        def_tier_batch_quad!(@plain $(#[$attr])* $req_b, RequestHead, $req);
        def_tier_batch_quad!(@plain $(#[$attr])* $resp_b, ResponseHead, $resp);
        def_tier_batch_quad!(@sec $(#[$attr])* $req_sb, RequestHead, SecureOutcome, SecureStatus, parse_req_secure_with_fused, $req_f, crate::span::reset_request_head, parse_req_line_fused_cb);
        def_tier_batch_quad!(
            @sec $(#[$attr])* $resp_sb, ResponseHead, SecureResponseOutcome, SecureResponseStatus,
            parse_resp_secure_with_fused, $resp_f, crate::span::reset_response_head, parse_resp_line_fused_cb
        );
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_parse_loop {
    (@slots $buf:expr, $out:expr, $offsets:ident, |$sl:ident, $head:ident, $idx:ident| $parse:expr) => {{
        let (cap, mut off, mut $idx) = ($offsets.as_ref().map_or($out.len(), |o| $out.len().min(o.len())), 0usize, 0usize);
        while $idx < cap && off < $buf.len() {
            let $sl = &$buf[off..];
            let $head = if $sl.len() > MAX_TOTAL { &$sl[..MAX_TOTAL] } else { $sl };
            match $parse {
                Ok(n) => {
                    if let Some(ref mut offs) = $offsets {
                        offs[$idx] = off;
                    }
                    (off, $idx) = (off + n, $idx + 1);
                }
                Err(Error::Incomplete) if $sl.len() > MAX_TOTAL => return Err(Error::Invalid),
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(($idx, off))
    }};
    ($buf:expr, $out:expr, $offsets:ident, |$sl:ident, $head:ident, $slot:ident| $parse:expr) => {{
        batch_parse_loop!(@slots $buf, $out, $offsets, |$sl, $head, count| {
            let $slot = &mut $out[count];
            $parse
        })
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_secure_loop {
    (@slots $Status:ident, $buf:expr, $out:expr, $outcomes:expr, $offsets:ident, |$sl:ident, $idx:ident| $parse_one:expr) => {{
        let (cap, mut off, mut $idx) = ($offsets.as_ref().map_or($out.len().min($outcomes.len()), |offs| $out.len().min($outcomes.len()).min(offs.len())), 0usize, 0usize);
        while $idx < cap && off < $buf.len() {
            let $sl = &$buf[off..];
            match $parse_one? {
                crate::span::$Status::Complete(outcome) => {
                    if let Some(offs) = $offsets.as_deref_mut() {
                        offs[$idx] = off;
                    }
                    off += outcome.consumed;
                    $outcomes[$idx] = Some(outcome);
                    $idx += 1;
                }
                crate::span::$Status::Partial => break,
            }
        }
        Ok(($idx, off))
    }};
}
macro_rules! dispatch_batch_simd {
    (@body $a512:expr, $a2:expr, $s42:expr, $neon:expr, $scalar:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $a512),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else { dispatch_avx2!(@u $a2) },
            x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u $a2) } else { dispatch_sse42!(@u $s42) } },
            x86_64_none: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u $a2) } else if f & FEAT_SSE42 != 0 { dispatch_sse42!(@u $s42) } else { $scalar }
            },
            x86_avx2: $scalar, x86_sse42: dispatch_sse42!(@u $s42),
            x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $s42) } else { $scalar },
            aarch64: if allow_neon_fast() {
                // SAFETY: NEON is baseline on aarch64 and verified by `allow_neon_fast()`.
                unsafe { $neon }
            } else {
                $scalar
            },
            other: $scalar,
        }
    };
    ($buf:expr, $out:expr, $offsets:expr, $a512:expr, $a2:expr, $s42:expr, $neon:expr, $scalar:expr) => {{
        if $buf.is_empty() || $out.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) { return Ok((0, 0)); }
        dispatch_batch_simd!(@body $a512, $a2, $s42, $neon, $scalar)
    }};
    (sec $buf:expr, $out:expr, $outcomes:expr, $offsets:expr, $a512:expr, $a2:expr, $s42:expr, $neon:expr, $scalar:expr) => {{
        if $buf.is_empty() || $out.is_empty() || $outcomes.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) { return Ok((0, 0)); }
        dispatch_batch_simd!(@body $a512, $a2, $s42, $neon, $scalar)
    }};
}
pub(crate) trait SlotHead: Default + Copy {
    fn count(self) -> usize;
    fn with_count(c: usize) -> Self;
    /// # Safety
    /// `slot` must point to a valid `RequestN<N>` / `ResponseN<N>` whose head field offsets match `RequestN<0>` / `ResponseN<0>`.
    unsafe fn write_head(self, slot: *mut u8);
}
macro_rules! impl_slot_head {
    ($Head:ident, $Msg:ident, ($($f:ident),+)) => {
        impl SlotHead for $Head {
            #[inline(always)]
            fn count(self) -> usize { self.count }
            #[inline(always)]
            fn with_count(count: usize) -> Self { Self { count, ..Self::default() } }
            #[inline(always)]
            unsafe fn write_head(self, slot: *mut u8) {
                let p = slot.cast::<crate::span::$Msg<0>>();
                // SAFETY: `$Msg<N>` and `$Msg<0>` share identical head field offsets (verified by `BatchSlots` ctors).
                unsafe { $(core::ptr::addr_of_mut!((*p).$f).write(self.$f);)+ }
            }
        }
    };
}
impl_slot_head!(RequestHead, RequestN, (count, method, path, version));
impl_slot_head!(ResponseHead, ResponseN, (count, reason, code, version));
/// Non-generic descriptor over `&mut [M]` or `&mut [MaybeUninit<M>]` for `RequestN<N>` / `ResponseN<N>`.
pub(crate) struct BatchSlots<'a> {
    base: *mut u8,
    stride: usize,
    len: usize,
    hdr_off: usize,
    hdr_cap: usize,
    uninit: bool,
    _marker: core::marker::PhantomData<&'a mut [u8]>,
}
macro_rules! def_batch_slots_ctors {
    ($fn:ident, $Msg:ident, ($($f:ident),+)) => {
        #[inline(always)]
        pub(crate) fn $fn<const N: usize>(base: *mut u8, len: usize, uninit: bool) -> Self {
            const { assert!(core::mem::offset_of!(crate::span::$Msg<N>, count) == 0); $(assert!(core::mem::offset_of!(crate::span::$Msg<N>, $f) == core::mem::offset_of!(crate::span::$Msg<0>, $f));)+ }
            Self { base, stride: core::mem::size_of::<crate::span::$Msg<N>>(), len, hdr_off: core::mem::offset_of!(crate::span::$Msg<N>, headers), hdr_cap: N, uninit, _marker: core::marker::PhantomData }
        }
    };
}
impl<'a> BatchSlots<'a> {
    def_batch_slots_ctors!(from_req_raw, RequestN, (count, method, path, version, headers));
    def_batch_slots_ctors!(from_resp_raw, ResponseN, (count, reason, code, version, headers));
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline(always)]
    fn slot_ptr(&mut self, i: usize) -> *mut u8 {
        debug_assert!(i < self.len);
        // SAFETY: Caller guarantees `i < self.len`; `self.base` covers `self.len * self.stride` bytes.
        unsafe { self.base.add(i * self.stride) }
    }
    #[inline(always)]
    fn commit<H: SlotHead>(&mut self, i: usize, h: H, prev: usize) {
        let (p, cnt) = (self.slot_ptr(i), h.count());
        // SAFETY: `BatchSlots` constructors verified `RequestN<N>`/`ResponseN<N>` field offsets match `<0>`.
        unsafe { h.write_head(p) };
        let clear_n = if self.uninit { self.hdr_cap.saturating_sub(cnt) } else { prev.saturating_sub(cnt) };
        if clear_n > 0 {
            // SAFETY: Slot `i` has `self.hdr_cap` writable `Header` slots at `self.hdr_off`; `cnt + clear_n <= self.hdr_cap`; `Header::default()` is all-zeroes.
            unsafe { core::ptr::write_bytes(p.add(self.hdr_off).cast::<Header>().add(cnt), 0, clear_n) };
        }
    }
    #[inline(always)]
    pub(crate) fn run_plain<H: SlotHead, E>(&mut self, i: usize, f: impl FnOnce(&mut H, &mut [MaybeUninit<Header>]) -> Result<usize, E>) -> Result<usize, E> {
        self.run_sec(i, |_| true, f)
    }
    #[inline(always)]
    pub(crate) fn run_sec<H: SlotHead, S, E>(&mut self, i: usize, is_complete: fn(&S) -> bool, f: impl FnOnce(&mut H, &mut [MaybeUninit<Header>]) -> Result<S, E>) -> Result<S, E> {
        let p = self.slot_ptr(i);
        // SAFETY: `!self.uninit` guarantees slot `i` is initialized and `count` is at offset 0.
        let prev = if self.uninit { 0 } else { unsafe { p.cast::<usize>().read() }.min(self.hdr_cap) };
        let mut h = H::with_count(prev);
        // SAFETY: Slot `i` is uniquely borrowed and has `self.hdr_cap` `Header` slots at `self.hdr_off`.
        let res = f(&mut h, unsafe { core::slice::from_raw_parts_mut(p.add(self.hdr_off).cast::<MaybeUninit<Header>>(), self.hdr_cap) });
        if res.as_ref().is_ok_and(is_complete) {
            self.commit(i, h, prev);
        } else if !self.uninit {
            self.commit(i, H::default(), prev.max(h.count()).min(self.hdr_cap));
        }
        res
    }
}
#[cfg(any(feature = "simd-tier-override", not(all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
#[inline]
pub(super) fn parse_batch_scalar_idx<E>(buf: &[u8], len: usize, mut offsets: Option<&mut [usize]>, mut parse_one: impl FnMut(&[u8], usize) -> Result<Option<usize>, E>) -> Result<(usize, usize), E> {
    let (cap, mut off, mut count) = (offsets.as_ref().map_or(len, |o| len.min(o.len())), 0usize, 0usize);
    while count < cap && off < buf.len() {
        let Some(n) = parse_one(&buf[off..], count)? else { break };
        if let Some(offs) = offsets.as_deref_mut() {
            offs[count] = off;
        }
        (off, count) = (off + n, count + 1);
    }
    Ok((count, off))
}
macro_rules! def_batch_dispatch_pair {
    (@pub $fn_name:ident, $u_name:ident, $core_fn:ident, $Msg:ident, $from:ident, $Err:ty, ($($a:ident : $at:ty),*)) => {
        #[inline]
        pub(crate) fn $fn_name<const N: usize>(buf: &[u8], out: &mut [crate::span::$Msg<N>], $($a: $at),*) -> Result<(usize, usize), $Err> {
            $core_fn(buf, &mut BatchSlots::$from::<N>(out.as_mut_ptr().cast(), out.len(), false), $($a),*)
        }
        #[inline]
        pub(crate) fn $u_name<'a, const N: usize>(buf: &[u8], out: &'a mut [MaybeUninit<crate::span::$Msg<N>>], $($a: $at),*) -> Result<(&'a mut [crate::span::$Msg<N>], usize), $Err> {
            let (cnt, off) = $core_fn(buf, &mut BatchSlots::$from::<N>(out.as_mut_ptr().cast(), out.len(), true), $($a),*)?;
            // SAFETY: `BatchSlots` initialized all head fields and all `N` header slots of every element in `out[..cnt]`.
            Ok((unsafe { assume_init_slice_mut(&mut out[..cnt]) }, off))
        }
    };
    (plain $fn_name:ident, $u_name:ident, $core_fn:ident, $Msg:ident, $Head:ident, $from:ident, $a512:ident, $a2:ident, $s42:ident, $neon:ident, $scalar_fn:ident) => {
        fn $core_fn(buf: &[u8], out: &mut BatchSlots<'_>, offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            dispatch_batch_simd!(
                buf, out, offsets,
                $a512(buf, out, offsets), $a2(buf, out, offsets), $s42(buf, out, offsets), $neon(buf, out, offsets),
                parse_batch_scalar_idx(buf, out.len(), offsets, |sl, idx| match out.run_plain::<$Head, Error>(idx, |h, hdrs| crate::span::$scalar_fn(sl, h, hdrs).map(|(n, _)| n)) {
                    Ok(n) => Ok(Some(n)),
                    Err(Error::Incomplete) => Ok(None),
                    Err(e) => Err(e),
                })
            )
        }
        def_batch_dispatch_pair!(@pub $fn_name, $u_name, $core_fn, $Msg, $from, Error, (offsets: Option<&mut [usize]>));
    };
    (sec $fn_name:ident, $u_name:ident, $core_fn:ident, $Msg:ident, $Head:ident, $from:ident, $Out:ident, $st:ident, $a512:ident, $a2:ident, $s42:ident, $neon:ident, $scalar_fn:ident) => {
        fn $core_fn(
            buf: &[u8], out: &mut BatchSlots<'_>, outcomes: &mut [Option<crate::span::$Out>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            dispatch_batch_simd!(
                sec buf, out, outcomes, offsets,
                $a512(buf, out, outcomes, offsets, cfg), $a2(buf, out, outcomes, offsets, cfg), $s42(buf, out, outcomes, offsets, cfg), $neon(buf, out, outcomes, offsets, cfg),
                parse_batch_scalar_idx(buf, out.len().min(outcomes.len()), offsets, |s, idx| {
                    out.run_sec::<$Head, _, _>(idx, Option::is_some, |h, hdrs| match crate::span::$scalar_fn(s, h, hdrs, cfg)? {
                        (crate::span::$st::Complete(o), _) => Ok(Some((o, o.consumed))),
                        (crate::span::$st::Partial, _) => Ok(None),
                    })
                    .map(|opt| opt.map(|(o, n)| { outcomes[idx] = Some(o); n }))
                })
            )
        }
        def_batch_dispatch_pair!(
            @pub $fn_name, $u_name, $core_fn, $Msg, $from, crate::span::SecureError,
            (outcomes: &mut [Option<crate::span::$Out>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig)
        );
    };
}
def_batch_dispatch_pair!(
    plain parse_requests_batch_simd, parse_requests_batch_uninit_simd, parse_requests_batch_slots, RequestN, RequestHead, from_req_raw,
    parse_requests_batch_avx512, parse_requests_batch_avx2, parse_requests_batch_sse42, parse_requests_batch_neon, parse_request_with_uninit_headers
);
def_batch_dispatch_pair!(
    plain parse_responses_batch_simd, parse_responses_batch_uninit_simd, parse_responses_batch_slots, ResponseN, ResponseHead, from_resp_raw,
    parse_responses_batch_avx512, parse_responses_batch_avx2, parse_responses_batch_sse42, parse_responses_batch_neon, parse_response_with_uninit_headers
);
def_batch_dispatch_pair!(
    sec parse_requests_secure_batch_simd, parse_requests_secure_batch_uninit_simd, parse_requests_secure_batch_slots, RequestN, RequestHead, from_req_raw,
    SecureOutcome, SecureStatus, parse_requests_secure_batch_avx512, parse_requests_secure_batch_avx2, parse_requests_secure_batch_sse42, parse_requests_secure_batch_neon, parse_request_secure_with_uninit_headers
);
def_batch_dispatch_pair!(
    sec parse_responses_secure_batch_simd, parse_responses_secure_batch_uninit_simd, parse_responses_secure_batch_slots, ResponseN, ResponseHead, from_resp_raw,
    SecureResponseOutcome, SecureResponseStatus, parse_responses_secure_batch_avx512, parse_responses_secure_batch_avx2,
    parse_responses_secure_batch_sse42, parse_responses_secure_batch_neon, parse_response_secure_with_uninit_headers
);
/// # Safety
/// Every element in `slice` must be initialized.
#[inline(always)]
pub(crate) unsafe fn assume_init_slice<T>(slice: &[MaybeUninit<T>]) -> &[T] {
    // SAFETY: Caller guarantees all elements of `slice` are initialized; `MaybeUninit<T>` has the same layout as `T`.
    unsafe { core::slice::from_raw_parts(slice.as_ptr().cast::<T>(), slice.len()) }
}
/// # Safety
/// Every element in `slice` must be initialized.
#[inline(always)]
pub(crate) unsafe fn assume_init_slice_mut<T>(slice: &mut [MaybeUninit<T>]) -> &mut [T] {
    // SAFETY: Caller guarantees all elements of `slice` are initialized; `MaybeUninit<T>` has the same layout as `T`.
    unsafe { core::slice::from_raw_parts_mut(slice.as_mut_ptr().cast::<T>(), slice.len()) }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
pub(crate) fn parse_secure_native_bail<const IS_RESP: bool>(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, (line_start, written, mut sec_mask): (usize, usize, u64)) -> Option<(usize, usize, u64)> {
    let cap = headers.len();
    if written <= cap
        && line_start < pre.len()
        && let Ok((end, more, strict_crlf, us_idx)) = swar_parse_headers_into_track_us(pre, line_start, &mut headers[written..])
    {
        let cnt = written + more;
        // SAFETY: `swar_parse_headers_into_track_us` initialized `headers[written..cnt]`.
        let tail = unsafe { assume_init_slice(&headers[written..cnt]) };
        if strict_crlf && us_idx == more && cnt <= 64 && end <= MAX_SECURE_NATIVE_TOTAL && tail.iter().all(|h| h.name.len <= 63) {
            for (j, h) in tail.iter().enumerate() {
                let name = h.name.as_slice(pre);
                if !name.is_empty() && sec_first_hit::<IS_RESP>(name.len(), name[0]) {
                    sec_mask |= 1u64 << (written + j);
                }
            }
            return Some((end, cnt, sec_mask));
        }
        *count = (*count).min(cap).max(cnt);
        return None;
    }
    *count = if written <= cap && line_start < pre.len() { cap } else { (*count).min(cap).max(written) };
    None
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_native_or<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
    with_req_head(o, |h, hdrs| {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u parse_request_native_avx512(b, h, hdrs)),
            x86_64_avx2: if b.len() >= 80 && (feature_bits() & FEAT_AVX512) != 0 { dispatch_avx512!(@u parse_request_native_avx512(b, h, hdrs)) } else { dispatch_avx2!(@u parse_request_native_avx2(b, h, hdrs)) },
            x86_64_sse42: try_x86_64_simd!(parse_request_native_avx512(b, h, hdrs), parse_request_native_avx2(b, h, hdrs), parse_request_native_fallback(b, h, hdrs)),
            x86_64_none: try_x86_64_simd!(parse_request_native_avx512(b, h, hdrs), parse_request_native_avx2(b, h, hdrs), parse_request_native_fallback(b, h, hdrs)),
            x86_avx2: parse_request_native_fallback(b, h, hdrs), x86_sse42: parse_request_native_fallback(b, h, hdrs),
            x86_none: parse_request_native_fallback(b, h, hdrs), aarch64: parse_request_native_fallback(b, h, hdrs), other: parse_request_native_fallback(b, h, hdrs)
        }
    })
}
#[inline(always)]
fn with_init<T, R>(headers: &mut InitBuf<'_, T>, f: impl FnOnce(&mut [MaybeUninit<T>]) -> Result<(R, usize), Error>) -> Result<R, Error> {
    f(headers.buf).map(|(v, n)| {
        // SAFETY: Caller guarantees `f` initialized `headers.buf[..n]` on `Ok((v, n))`.
        unsafe { headers.set_init(n) };
        v
    })
}
#[inline(always)]
pub(super) fn dispatch_parse_raw(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers`.
    unpack_parse_res(unsafe { dispatch_parse_simd_raw(buf, out, hs, he) })
}
#[inline(always)]
pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    with_init(headers, |raw| dispatch_parse_raw(buf, out, raw).map(|p| (p, out.count)))
}
#[inline]
pub(super) fn dispatch_compat_core<'b, H, R, const RESTORE_ON_ERR: bool>(
    buf: &'b [u8], out: &mut H, headers: &mut InitBuf<'_, crate::Header<'b>>, count_of: fn(&H) -> usize, avx2_try: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<crate::Header<'b>>]) -> Option<Result<R, Error>>,
    fallback: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<Header>]) -> Result<(R, usize), Error>,
) -> Result<R, Error> {
    with_init(headers, |raw_headers| {
        let r = (buf.len() >= 32).then(|| avx2_try(buf, out, raw_headers)).flatten().unwrap_or_else(|| {
            // SAFETY: `fallback` initializes `sp[..count]` with in-bounds ASCII header names.
            unsafe { parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, raw_headers, |sp| fallback(buf, out, sp)) }.map(|(r, _)| r)
        });
        r.map(|v| (v, count_of(out)))
    })
}
macro_rules! def_dispatch_compat {
    ($fn:ident, $Head:ty, $Ret:ty, $a512:ident, $a2:ident, $fb:ident, |$buf:ident, $out:ident, $val:ident| $fin:expr) => {
        #[inline]
        pub(crate) fn $fn<'b, const RESTORE_ON_ERR: bool>($buf: &'b [u8], $out: &mut $Head, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<$Ret, Error> {
            let $val = dispatch_compat_core::<_, _, RESTORE_ON_ERR>(
                $buf,
                $out,
                headers,
                |o| o.count,
                |b, o, raw| {
                    let _ = (&b, &o, &raw);
                    try_x86_64_simd!(Some($a512::<RESTORE_ON_ERR>(b, o, raw)), Some($a2::<RESTORE_ON_ERR>(b, o, raw)), None)
                },
                |b, o, sp| $fb(b, o, sp).map(|r| (r, o.count)),
            )?;
            Ok($fin)
        }
    };
}
def_dispatch_compat!(dispatch_parse_compat, RequestHead, (usize, (&'b str, &'b str)), parse_request_avx512_compat, parse_request_avx2_compat, dispatch_parse_raw, |buf, out, pos| {
    // SAFETY: `out.method` and `out.path` are in-bounds ASCII spans on `Ok`.
    unsafe { (pos, (core::str::from_utf8_unchecked(out.method.as_slice(buf)), core::str::from_utf8_unchecked(out.path.as_slice(buf)))) }
});
define_dispatch! {
    fn dispatch_parse_response_simd_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_response_tight, parse_response_avx2, parse_response_sse42, parse_response_sve2, parse_response_neon, scalar_parse_response
    }
}
#[inline(always)]
pub(super) fn dispatch_parse_response_ascii(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, bool), Error> {
    let (hs, he) = hdr_ptrs(headers);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers`.
    unpack_parse_res_ascii(unsafe { dispatch_parse_response_simd_raw(buf, out, hs, he) })
}
def_dispatch_compat!(dispatch_parse_response_compat, ResponseHead, (usize, &'b str), parse_response_avx512_compat, parse_response_avx2_compat, dispatch_parse_response_ascii, |buf, out, val| {
    let ((pos, ascii), sl) = (val, out.reason.as_slice(buf));
    // SAFETY: `ascii` is `true` only when SIMD scanning proved every byte of `out.reason` is ASCII.
    (pos, if ascii { unsafe { core::str::from_utf8_unchecked(sl) } } else { ascii_or_empty(sl) })
});
#[inline(always)]
pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    with_init(headers, |raw| dispatch_parse_response_ascii(buf, out, raw).map(|(p, _)| (p, out.count)))
}
define_dispatch! {
    fn dispatch_parse_fused_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_request_tight_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_sve2_fused, parse_request_neon_fused, scalar_parse_request_fused
    }
}
define_dispatch! {
    fn dispatch_parse_response_fused_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_response_tight_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_sve2_fused, parse_response_neon_fused, scalar_parse_response_fused
    }
}
#[inline]
pub(super) fn finish_fused_dispatch<H>(
    buf: &[u8], out: &mut H, headers: &mut InitBuf<'_, Header>, raw_fn: unsafe fn(&[u8], &mut H, *mut Header, *mut Header) -> (u64, u64), count_mut: fn(&mut H) -> &mut usize,
    parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, reset: fn(&mut H),
) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers.buf`.
    let raw = unsafe { raw_fn(buf, out, hs, he) };
    let res = if (raw.0 & FUSED_ERR_BIT) == 0 {
        *count_mut(out) = ((raw.0 >> 46) & 0xffff) as usize;
        raw
    } else if raw.0 == FUSED_FALLBACK_ERR {
        fallback_parse_fused(buf, out, headers.buf, raw.1, parse_line, |h, c| *count_mut(h) = c, reset)
    } else {
        reset(out);
        raw
    };
    if (res.0 & FUSED_ERR_BIT) == 0 {
        // SAFETY: Fused parse/fallback initialized `headers.buf[..*count_mut(out)]` when error bit is clear.
        unsafe { headers.set_init(*count_mut(out)) };
    }
    res
}
#[inline]
pub(crate) fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    finish_fused_dispatch(buf, out, headers, dispatch_parse_fused_raw, |o| &mut o.count, parse_req_line_fused_cb, crate::span::reset_request_head)
}
#[inline]
pub(crate) fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    finish_fused_dispatch(buf, out, headers, dispatch_parse_response_fused_raw, |o| &mut o.count, parse_resp_line_fused_cb, crate::span::reset_response_head)
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
pub(super) fn parse_headers_post_ctl_tail(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    // SAFETY: Caller already verified AVX2/AVX-512 (implying SSE4.2); `sse42_parse_headers_into` handles `buf.len() < 16` via SWAR.
    unsafe { sse42_parse_headers_into::<false, false>(buf, pos, headers) }.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline]
pub(super) fn dispatch_parse_headers_from_raw(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    let r = 'd: {
        dispatch_simd!(
            buf.len(),
            avx512: { let (hs, he) = hdr_ptrs(headers); break 'd avx512_ctl_or_sse42_headers::<false, false>(buf, pos, hs, he) },
            avx2: { let (hs, he) = hdr_ptrs(headers); break 'd parse_headers_avx2_at(buf, pos, hs, he) },
            sse42: break 'd sse42_parse_headers_into::<false, false>(buf, pos, headers),
            neon: break 'd neon_parse_headers_into::<false, false>(buf, pos, headers)
        );
        swar_parse_headers_into_const(buf, pos, headers)
    };
    r.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_from(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    with_init(headers, |raw| dispatch_parse_headers_from_raw(buf, pos, raw).map(|(e, c)| ((e, c), c)))
}
#[inline]
pub(crate) fn dispatch_parse_headers_compat<'b>(buf: &'b [u8], dst: &mut [crate::Header<'b>]) -> Result<(usize, usize), Error> {
    let headers = slice_as_uninit_mut(dst);
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 16 {
        let r = headers.as_mut_ptr_range();
        let (hs, he) = (r.start.cast::<crate::Header<'b>>(), r.end.cast::<crate::Header<'b>>());
        if let Some(res) = try_x86_64_simd!(Some(parse_headers_avx512_compat(buf, 0, hs, he)), (buf.len() >= 32).then(|| parse_headers_avx2_compat(buf, 0, hs, he)), None) {
            return res.map_err(|(e, written)| {
                restore_compat_written(headers, (written as u64) << 16);
                e
            });
        }
    }
    #[cfg(target_arch = "aarch64")]
    if buf.len() >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { parse_headers_compat_native_neon(buf, 0, headers) };
    }
    // SAFETY: `dispatch_parse_headers_from_raw` initializes `sp[..cnt]` with in-bounds ASCII header names.
    unsafe { parse_compat_in_place::<true, _>(buf, headers, |sp| dispatch_parse_headers_from_raw(buf, 0, sp)) }
}
#[inline]
pub(crate) fn dispatch_parse_headers_partial(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>, cnt: usize, relaxed: bool) -> PartialHeaders {
    let raw = &mut *headers.buf;
    let res = if relaxed { swar_parse_headers_partial::<true>(buf, pos, raw, cnt) } else { swar_parse_headers_partial::<false>(buf, pos, raw, cnt) };
    let new_cnt = match res {
        PartialHeaders::Done(_, n) | PartialHeaders::Incomplete(_, n) | PartialHeaders::TooManyHeaders(_, n) | PartialHeaders::Stop(_, n) => n,
    };
    // SAFETY: `swar_parse_headers_partial` initialized `headers.buf[..new_cnt]`.
    unsafe { headers.set_init(new_cnt) };
    res
}
#[inline]
pub(crate) fn dispatch_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    swar_parse_headers_resume(buf, pos, slice_as_uninit_mut(headers), cur, cnt, if FUSED { sec_len_mask } else { 0 })
}
define_tier_pair! {
    cfg: cfg(any(
        feature = "simd-tier-override",
        target_arch = "aarch64",
        not(all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2")))
    )),
    tf: cold,
    assume_avx2: false,
    req: (scalar_parse_request, scalar_parse_request_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
    resp: (scalar_parse_response, scalar_parse_response_fused),
    headers: |b, _t, p, hs, he, _F| {
        // SAFETY: `hs..he` is a valid mutable slice of `Header`.
        swar_parse_headers_into_const(b, p, unsafe { uninit_headers_from_raw(hs, he) })
    }
}
#[cfg(any())]
pub use {crate::span::clear_headers_tail as zero_headers_tail, dispatch_parse_compat, dispatch_parse_response_compat, try_parse_headers_resume_ctl, BatchSlots as BatchSlot};
