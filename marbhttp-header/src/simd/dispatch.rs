//! CPU feature detection, SIMD tier dispatch macros, and top-level parse dispatch.

use super::*;

#[inline(always)]
pub(super) fn finish_tier_eager<const IS_RESP: bool, H>(out: &mut H, reset: fn(&mut H), set_count: fn(&mut H, usize), pok: bool, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> u64 {
    match hdr_res {
        Ok((end, count, _, _, _, _)) => {
            set_count(out, count);
            (end as u64) | if IS_RESP { (pok as u64) << 40 } else { 0 }
        }
        Err(e) => {
            reset(out);
            pack_fused_err(e)
        }
    }
}
#[inline]
pub(super) fn finish_tier_fused<const IS_RESP: bool>(pok: bool, meta: HeadMeta, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> (u64, u64) {
    match hdr_res {
        Ok((end, count, crlf, us_idx, sec_mask, sec_ok)) => {
            let head_bits = pack_fused(0, 0, !IS_RESP && pok, meta);
            if count > 0xffff {
                return (FUSED_FALLBACK_ERR, 0);
            }
            if end == 0 {
                return (FUSED_FALLBACK_ERR, (1u64 << 63) | ((crlf as u64) << 46) | head_bits | ((count as u64) << 24) | (us_idx as u64));
            }
            let p = (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((count as u64) << 46) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) } | if sec_ok { FUSED_SEC_MASK_BIT } else { 0 };
            (p, sec_mask)
        }
        Err(e) => (pack_fused_err(e), 0),
    }
}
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
    ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
        // SAFETY: each branch verifies CPU feature support and minimum length `$len` before invoking the tier kernel.
        unsafe {
            simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 } },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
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
                not(all(
                    target_arch = "x86_64",
                    target_feature = "avx512f",
                    target_feature = "avx512bw",
                    target_feature = "avx512vl",
                    target_feature = "avx2",
                    target_feature = "bmi1",
                    target_feature = "bmi2"
                ))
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
macro_rules! dispatch_avx2 {
    (@u $call:expr) => {
        // SAFETY: AVX2+BMI1+BMI2 verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx2!(@u $call), x86_64_avx2: dispatch_avx2!(@u $call),
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_avx2: dispatch_avx2!(@u $call), x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, aarch64: {}, other: {}
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_avx512 {
    (@u $call:expr) => {
        // SAFETY: AVX-512F/BW/VL (+ AVX2+BMI1+BMI2) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $call), x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_64_sse42: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) }, x86_64_none: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_avx2: {}, x86_sse42: {}, x86_none: {}, aarch64: {}, other: {}
        }
    };
}
macro_rules! def_neon_fn {
    (inline $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[inline] $($item)* };
    (never $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[inline(never)] $($item)* };
    (cold_never $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[cold] #[inline(never)] $($item)* };
    (plain $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] $($item)* };
}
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
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_sse42 {
    (@u $call:expr) => {
        // SAFETY: SSE4.2 (implying SSSE3) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, aarch64: {}, other: {}
        }
    };
    ($call:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, aarch64: { $miss }, other: { $miss }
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
            x86_64_sse42: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else {
                    $miss
                }
            },
            x86_64_none: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else {
                    $miss
                }
            },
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
    {
        raw & SIMD_TIER_CAP.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        raw
    }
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
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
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
        {
            raw & super::SIMD_TIER_CAP.load(Relaxed)
        }
        #[cfg(not(feature = "simd-tier-override"))]
        {
            raw
        }
    }
    #[cold]
    #[inline(never)]
    fn compute_feature_bits() -> u8 {
        #[cfg(miri)]
        {
            0
        }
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
        {
            0
        }
    }
}
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
pub(crate) use feat_cache::*;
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
    {
        (feature_bits() & FEAT_SSE42) != 0
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        true
    }
}
#[inline(always)]
pub(super) fn hdr_ptrs(headers: &mut [MaybeUninit<Header>]) -> (*mut Header, *mut Header) {
    let p = headers.as_mut_ptr().cast::<Header>();
    // SAFETY: `p.add(headers.len())` is one-past-the-end of `headers`.
    (p, unsafe { p.add(headers.len()) })
}
define_dispatch! {
    fn dispatch_parse_simd_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_request_tight, parse_request_avx2, parse_request_sse42, parse_request_sve2, parse_request_neon, scalar_parse_request
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(super) fn sec_first_hit<const IS_RESP: bool>(nlen: usize, first: u8) -> bool {
    // Branchless 32-byte table (1/8th the size of the old 256B table, 0 cross-crate calls) matching
    // `marbhttp_header_secure::_swar::maybe_security_header_first`:
    //   Request:  4='h', 6='e', 7='u', 10='c', 14='c'|'h', 17='t'
    //   Response: 7='u', 10='c', 14='c', 17='t'
    const SEC_FIRST_32: [u8; 32] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let f = first | 0x20;
    let exp = SEC_FIRST_32[nlen & 31];
    if IS_RESP {
        (nlen.wrapping_sub(7) < 25) & (f == exp)
    } else {
        (nlen < 32) & ((f == exp) | ((nlen == 14) & (f == b'h')))
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) const SEC_NATIVE_HOST0_VALID_BIT: u64 = 1u64 << 45;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_simd!(parse_request_secure_native_avx512(pre, o), parse_request_secure_native_avx2(pre, o), (0, 0))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::ResponseN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_simd!(parse_response_secure_native_avx512(pre, &mut o.headers, &mut o.count), parse_response_secure_native_avx2(pre, &mut o.headers, &mut o.count), (0, 0))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) fn with_resp_head<const N: usize>(o: &mut crate::span::ResponseN<N>, f: impl FnOnce(&mut ResponseHead, &mut [Header]) -> Result<usize, Error>) -> Result<usize, Error> {
    let mut h = ResponseHead { count: o.count.min(N), ..ResponseHead::default() };
    let res = f(&mut h, &mut o.headers);
    (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count);
    res
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_native_or<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>, fallback: fn(&[u8], &mut crate::span::ResponseN<N>) -> Result<usize, Error>) -> Result<usize, Error> {
    let _ = (&b, &o, &fallback);
    try_x86_64_simd!(with_resp_head(o, |h, hdrs| parse_response_native_avx512(b, h, hdrs)), with_resp_head(o, |h, hdrs| parse_response_native_avx2(b, h, hdrs)), fallback(b, o))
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
#[inline(always)]
pub(crate) fn try_parse_request_resume_fresh<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, c: &mut ParseCursor) -> Option<Result<usize, Error>> {
    let _ = (&b, &o, &c);
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        // SAFETY: NEON verified by `allow_neon_fast()`.
        let res = unsafe { parse_request_resume_fresh_neon_inner(b, &mut h, &mut o.headers, c) };
        if res.is_some() || c.offset != 0 {
            (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        }
        return res;
    }
    try_x86_64_simd!(
        {
            let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
            let res = parse_request_resume_fresh_avx512_inner(b, &mut h, &mut o.headers, c);
            if res.is_some() || c.offset != 0 {
                (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
            }
            res
        },
        {
            let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
            let res = parse_request_resume_fresh_avx2_inner(b, &mut h, &mut o.headers, c);
            if res.is_some() || c.offset != 0 {
                (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
            }
            res
        }
    )
}
#[inline(always)]
pub(crate) fn try_parse_headers_resume_ctl(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
    let _ = (&b, &headers, &c);
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { parse_headers_resume_ctl_neon_inner(b, headers, c) };
    }
    try_x86_64_simd!(parse_headers_resume_ctl_avx512_inner(b, headers, c), parse_headers_resume_ctl_avx2_inner(b, headers, c))
}
#[cfg(any(feature = "simd-tier-override", not(all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
#[inline]
pub(crate) fn parse_batch_scalar<T>(buf: &[u8], out: &mut [T], mut offsets: Option<&mut [usize]>, mut parse_one: impl FnMut(&[u8], &mut T) -> Result<usize, Error>) -> Result<(usize, usize), Error> {
    let cap = offsets.as_ref().map_or(out.len(), |o| out.len().min(o.len()));
    let (mut off, mut count) = (0usize, 0usize);
    while count < cap && off < buf.len() {
        match parse_one(&buf[off..], &mut out[count]) {
            Ok(n) => {
                if let Some(ref mut offs) = offsets {
                    offs[count] = off;
                }
                off += n;
                count += 1;
            }
            Err(Error::Incomplete) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((count, off))
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_parse_loop {
    ($buf:expr, $out:expr, $offsets:ident, |$sl:ident, $head:ident, $slot:ident| $parse:expr) => {{
        let cap = $offsets.as_ref().map_or($out.len(), |o| $out.len().min(o.len()));
        let (mut off, mut count) = (0usize, 0usize);
        while count < cap && off < $buf.len() {
            let $sl = &$buf[off..];
            let $head = if $sl.len() > MAX_TOTAL { &$sl[..MAX_TOTAL] } else { $sl };
            let $slot = &mut $out[count];
            match $parse {
                Ok(n) => {
                    if let Some(ref mut offs) = $offsets {
                        offs[count] = off;
                    }
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) if $sl.len() > MAX_TOTAL => return Err(Error::Invalid),
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
        Ok((count, off))
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_secure_loop {
    ($Status:ident, $buf:expr, $out:expr, $outcomes:expr, $offsets:ident, |$sl:ident, $o:ident| $parse_one:expr) => {{
        let cap = $offsets.as_ref().map_or($out.len().min($outcomes.len()), |offs| $out.len().min($outcomes.len()).min(offs.len()));
        let (mut off, mut count) = (0usize, 0usize);
        while count < cap && off < $buf.len() {
            let ($sl, $o) = (&$buf[off..], &mut $out[count]);
            match $parse_one? {
                crate::span::$Status::Complete(outcome) => {
                    if let Some(offs) = $offsets.as_deref_mut() {
                        offs[count] = off;
                    }
                    off += outcome.consumed;
                    $outcomes[count] = Some(outcome);
                    count += 1;
                }
                crate::span::$Status::Partial => break,
            }
        }
        Ok((count, off))
    }};
}
macro_rules! dispatch_batch_simd {
    (@body $a512:expr, $a2:expr, $s42:expr, $neon:expr, $scalar:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $a512),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else { dispatch_avx2!(@u $a2) },
            x86_64_sse42: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else {
                    dispatch_sse42!(@u $s42)
                }
            },
            x86_64_none: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else if f & FEAT_SSE42 != 0 {
                    dispatch_sse42!(@u $s42)
                } else {
                    $scalar
                }
            },
            x86_avx2: $scalar,
            x86_sse42: dispatch_sse42!(@u $s42),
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
        if $buf.is_empty() || $out.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) {
            return Ok((0, 0));
        }
        dispatch_batch_simd!(@body $a512, $a2, $s42, $neon, $scalar)
    }};
    (sec $buf:expr, $out:expr, $outcomes:expr, $offsets:expr, $a512:expr, $a2:expr, $s42:expr, $neon:expr, $scalar:expr) => {{
        if $buf.is_empty() || $out.is_empty() || $outcomes.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) {
            return Ok((0, 0));
        }
        dispatch_batch_simd!(@body $a512, $a2, $s42, $neon, $scalar)
    }};
}
pub(crate) fn parse_requests_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_requests_batch_avx512(buf, out, offsets),
        parse_requests_batch_avx2(buf, out, offsets),
        parse_requests_batch_sse42(buf, out, offsets),
        parse_requests_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, crate::span::parse_request)
    )
}
pub(crate) fn parse_responses_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_responses_batch_avx512(buf, out, offsets),
        parse_responses_batch_avx2(buf, out, offsets),
        parse_responses_batch_sse42(buf, out, offsets),
        parse_responses_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, crate::span::parse_response)
    )
}
pub(crate) fn parse_requests_secure_batch_simd<const N: usize>(
    buf: &[u8], out: &mut [crate::span::RequestN<N>], outcomes: &mut [Option<crate::span::SecureOutcome>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    dispatch_batch_simd!(
        sec buf, out, outcomes, offsets,
        parse_requests_secure_batch_avx512(buf, out, outcomes, offsets, cfg),
        parse_requests_secure_batch_avx2(buf, out, outcomes, offsets, cfg),
        parse_requests_secure_batch_sse42(buf, out, outcomes, offsets, cfg),
        parse_requests_secure_batch_neon(buf, out, outcomes, offsets, cfg),
        crate::span::parse_secure_batch_core(buf, out, outcomes, offsets, |s, o| crate::span::parse_req_secure_one(s, o, cfg))
    )
}
pub(crate) fn parse_responses_secure_batch_simd<const N: usize>(
    buf: &[u8], out: &mut [crate::span::ResponseN<N>], outcomes: &mut [Option<crate::span::SecureResponseOutcome>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    dispatch_batch_simd!(
        sec buf, out, outcomes, offsets,
        parse_responses_secure_batch_avx512(buf, out, outcomes, offsets, cfg),
        parse_responses_secure_batch_avx2(buf, out, outcomes, offsets, cfg),
        parse_responses_secure_batch_sse42(buf, out, outcomes, offsets, cfg),
        parse_responses_secure_batch_neon(buf, out, outcomes, offsets, cfg),
        crate::span::parse_secure_batch_core(buf, out, outcomes, offsets, |s, o| crate::span::parse_resp_secure_one(s, o, cfg))
    )
}
/// # Safety
/// Every element in `slice` must be initialized.
#[inline(always)]
pub(crate) unsafe fn assume_init_slice_mut<T>(slice: &mut [MaybeUninit<T>]) -> &mut [T] {
    // SAFETY: Caller guarantees all elements of `slice` are initialized; `MaybeUninit<T>` has the same layout as `T`.
    unsafe { core::slice::from_raw_parts_mut(slice.as_mut_ptr().cast::<T>(), slice.len()) }
}
#[inline(always)]
unsafe fn init_req_slot_from_head<const N: usize>(slot: &mut MaybeUninit<crate::span::RequestN<N>>, h: RequestHead) {
    let p = slot.as_mut_ptr();
    // SAFETY: `p` points to valid uninitialized `RequestN<N>`; `h.count <= N` headers were already written to `(*p).headers[..h.count]`.
    unsafe {
        core::ptr::addr_of_mut!((*p).count).write(h.count);
        core::ptr::addr_of_mut!((*p).method).write(h.method);
        core::ptr::addr_of_mut!((*p).path).write(h.path);
        core::ptr::addr_of_mut!((*p).version).write(h.version);
        let tail = N.saturating_sub(h.count);
        if tail > 0 {
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*p).headers).cast::<Header>().add(h.count), 0, tail);
        }
    }
}
#[inline(always)]
unsafe fn init_resp_slot_from_head<const N: usize>(slot: &mut MaybeUninit<crate::span::ResponseN<N>>, h: ResponseHead) {
    let p = slot.as_mut_ptr();
    // SAFETY: `p` points to valid uninitialized `ResponseN<N>`; `h.count <= N` headers were already written to `(*p).headers[..h.count]`.
    unsafe {
        core::ptr::addr_of_mut!((*p).count).write(h.count);
        core::ptr::addr_of_mut!((*p).reason).write(h.reason);
        core::ptr::addr_of_mut!((*p).code).write(h.code);
        core::ptr::addr_of_mut!((*p).version).write(h.version);
        let tail = N.saturating_sub(h.count);
        if tail > 0 {
            core::ptr::write_bytes(core::ptr::addr_of_mut!((*p).headers).cast::<Header>().add(h.count), 0, tail);
        }
    }
}
#[inline(always)]
unsafe fn slot_headers_uninit_mut<const N: usize>(hdrs_ptr: *mut [Header; N]) -> &'static mut [MaybeUninit<Header>] {
    // SAFETY: Caller guarantees `hdrs_ptr` points to valid writable storage for `N` `MaybeUninit<Header>` slots.
    unsafe { core::slice::from_raw_parts_mut(hdrs_ptr.cast::<MaybeUninit<Header>>(), N) }
}
macro_rules! def_batch_uninit_simd {
    (plain $name:ident, $Msg:ident, $Head:ident, $parse:ident, $init:ident) => {
        #[inline]
        pub(crate) fn $name<'a, const N: usize>(buf: &[u8], out: &'a mut [MaybeUninit<crate::span::$Msg<N>>], mut offsets: Option<&mut [usize]>) -> Result<(&'a mut [crate::span::$Msg<N>], usize), Error> {
            let cap = offsets.as_ref().map_or(out.len(), |o| out.len().min(o.len()));
            let (mut off, mut count) = (0usize, 0usize);
            while count < cap && off < buf.len() {
                let mut h = $Head::default();
                // SAFETY: `out[count]` is uniquely borrowed; `hdrs` aliases only its uninitialized `headers` array for this call.
                let hdrs = unsafe { slot_headers_uninit_mut::<N>(core::ptr::addr_of_mut!((*out[count].as_mut_ptr()).headers)) };
                match crate::span::$parse(&buf[off..], &mut h, hdrs) {
                    Ok((n, _)) => {
                        // SAFETY: `$parse` initialized `headers[..h.count]`.
                        unsafe { $init(&mut out[count], h) };
                        if let Some(offs) = offsets.as_deref_mut() {
                            offs[count] = off;
                        }
                        off += n;
                        count += 1;
                    }
                    Err(Error::Incomplete) => break,
                    Err(e) => return Err(e),
                }
            }
            // SAFETY: Every slot in `out[..count]` had all fields and all `N` headers initialized before incrementing `count`.
            Ok((unsafe { assume_init_slice_mut(&mut out[..count]) }, off))
        }
    };
    (sec $name:ident, $Msg:ident, $Head:ident, $Out:ident, $Status:ident, $parse:ident, $init:ident) => {
        #[inline]
        pub(crate) fn $name<'a, const N: usize>(
            buf: &[u8], out: &'a mut [MaybeUninit<crate::span::$Msg<N>>], outcomes: &mut [Option<crate::span::$Out>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(&'a mut [crate::span::$Msg<N>], usize), crate::span::SecureError> {
            let cap = offsets.as_ref().map_or(out.len().min(outcomes.len()), |o| out.len().min(outcomes.len()).min(o.len()));
            let (mut off, mut count) = (0usize, 0usize);
            while count < cap && off < buf.len() {
                let mut h = $Head::default();
                // SAFETY: `out[count]` is uniquely borrowed; `hdrs` aliases only its uninitialized `headers` array for this call.
                let hdrs = unsafe { slot_headers_uninit_mut::<N>(core::ptr::addr_of_mut!((*out[count].as_mut_ptr()).headers)) };
                match crate::span::$parse(&buf[off..], &mut h, hdrs, cfg)? {
                    (crate::span::$Status::Complete(outcome), _) => {
                        // SAFETY: `$parse` initialized `headers[..h.count]`.
                        unsafe { $init(&mut out[count], h) };
                        if let Some(offs) = offsets.as_deref_mut() {
                            offs[count] = off;
                        }
                        off += outcome.consumed;
                        outcomes[count] = Some(outcome);
                        count += 1;
                    }
                    (crate::span::$Status::Partial, _) => break,
                }
            }
            // SAFETY: Every slot in `out[..count]` had all fields and all `N` headers initialized before incrementing `count`.
            Ok((unsafe { assume_init_slice_mut(&mut out[..count]) }, off))
        }
    };
}
def_batch_uninit_simd!(plain parse_requests_batch_uninit_simd, RequestN, RequestHead, parse_request_with_uninit_headers, init_req_slot_from_head);
def_batch_uninit_simd!(plain parse_responses_batch_uninit_simd, ResponseN, ResponseHead, parse_response_with_uninit_headers, init_resp_slot_from_head);
def_batch_uninit_simd!(sec parse_requests_secure_batch_uninit_simd, RequestN, RequestHead, SecureOutcome, SecureStatus, parse_request_secure_with_uninit_headers, init_req_slot_from_head);
def_batch_uninit_simd!(sec parse_responses_secure_batch_uninit_simd, ResponseN, ResponseHead, SecureResponseOutcome, SecureResponseStatus, parse_response_secure_with_uninit_headers, init_resp_slot_from_head);
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_native_or<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, fallback: fn(&[u8], &mut crate::span::RequestN<N>) -> Result<usize, Error>) -> Result<usize, Error> {
    let _ = (&b, &o, &fallback);
    try_x86_64_simd!(parse_request_native_avx512(b, o), parse_request_native_avx2(b, o), fallback(b, o))
}
#[inline(always)]
pub(super) fn dispatch_parse_raw(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers`.
    unpack_parse_res(unsafe { dispatch_parse_simd_raw(buf, out, hs, he) })
}
#[inline(always)]
pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_raw(buf, out, headers.buf);
    if res.is_ok() {
        // SAFETY: `dispatch_parse_raw` initialized `headers.buf[..out.count]` with `out.count <= headers.buf.len()`.
        unsafe { headers.set_init(out.count) };
    }
    res
}

#[inline]
pub(super) fn dispatch_compat_core<'b, H, R, const RESTORE_ON_ERR: bool>(
    buf: &'b [u8], out: &mut H, headers: &mut InitBuf<'_, crate::Header<'b>>, avx2_try: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<crate::Header<'b>>]) -> Option<Result<R, Error>>,
    fallback: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<Header>]) -> Result<(R, usize), Error>,
) -> Result<R, Error> {
    let raw_headers = &mut *headers.buf;
    (buf.len() >= 32).then(|| avx2_try(buf, out, raw_headers)).flatten().unwrap_or_else(|| {
        // SAFETY: `fallback` initializes `sp[..count]` with in-bounds ASCII header names.
        unsafe { parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, raw_headers, |sp| fallback(buf, out, sp)) }.map(|(r, _)| r)
    })
}
#[inline]
pub(crate) fn dispatch_parse_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str, &'b str), Error> {
    let res = dispatch_compat_core::<_, _, RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o, raw| {
            let _ = (&b, &o, &raw);
            try_x86_64_simd!(Some(parse_request_avx512_compat::<RESTORE_ON_ERR>(b, o, raw)), Some(parse_request_avx2_compat::<RESTORE_ON_ERR>(b, o, raw)), None)
        },
        |b, o, sp| dispatch_parse_raw(b, o, sp).map(|pos| (pos, o.count)),
    );
    res.map(|pos| {
        // SAFETY: Both native and fallback paths initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
        // SAFETY: `out.method`/`out.path` were validated as in-bounds ASCII spans.
        unsafe { (pos, span_str_unchecked(buf, out.method), span_str_unchecked(buf, out.path)) }
    })
}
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
#[cold]
#[inline(never)]
pub(super) fn reason_non_ascii_fallback(sl: &[u8]) -> &str {
    ascii_or_empty(sl)
}
#[inline]
pub(crate) fn dispatch_parse_response_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str), Error> {
    let res = dispatch_compat_core::<_, _, RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o, raw| {
            let _ = (&b, &o, &raw);
            try_x86_64_simd!(Some(parse_response_avx512_compat::<RESTORE_ON_ERR>(b, o, raw)), Some(parse_response_avx2_compat::<RESTORE_ON_ERR>(b, o, raw)), None)
        },
        |b, o, sp| dispatch_parse_response_ascii(b, o, sp).map(|r| (r, o.count)),
    );
    res.map(|(pos, ascii)| {
        // SAFETY: Both native and fallback paths initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
        let sl = out.reason.as_slice(buf);
        // SAFETY: `ascii` is `true` only when SIMD scanning proved every byte of `out.reason` is ASCII.
        let reason = if ascii { unsafe { ascii_str_unchecked(sl) } } else { reason_non_ascii_fallback(sl) };
        (pos, reason)
    })
}
#[inline(always)]
pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_response_ascii(buf, out, headers.buf).map(|(p, _)| p);
    if res.is_ok() {
        // SAFETY: `dispatch_parse_response_ascii` initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
    }
    res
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
pub(super) fn finish_fallback_fused(buf: &[u8], pos: usize, meta: HeadMeta, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, u64), u64> {
    let head_bits = pack_fused(0, 0, false, meta);
    match swar_parse_headers_into_const(buf, pos, headers) {
        Ok((end, count, crlf, us_idx, _, _)) => Ok((count, (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) })),
        Err(e) => Err(pack_fused_err(e)),
    }
}
#[cold]
#[inline(never)]
pub(super) fn fallback_parse_fused<H>(
    buf: &[u8], out: &mut H, headers: &mut [MaybeUninit<Header>], state: u64, parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, set_count: impl FnOnce(&mut H, usize), reset: impl FnOnce(&mut H),
) -> (u64, u64) {
    let res = if state != 0 {
        continue_parse_fused(buf, headers, state)
    } else {
        match parse_line(buf, out) {
            Ok((pos, meta)) => finish_fallback_fused(buf, pos, meta, headers),
            Err(e) => Err(pack_fused_err(e)),
        }
    };
    match res {
        Ok((count, bits)) => {
            set_count(out, count);
            (bits, 0)
        }
        Err(e) => {
            reset(out);
            (e, 0)
        }
    }
}
#[cold]
#[inline(never)]
pub(super) fn continue_parse_fused(buf: &[u8], headers: &mut [MaybeUninit<Header>], state: u64) -> Result<(usize, u64), u64> {
    let pos = (state & 0xff_ffff) as usize;
    let count = ((state >> 24) & 0xffff) as usize;
    let head_bits = state & (0x3fu64 << 40);
    let all_crlf = ((state >> 46) & 1) != 0;
    let us_idx = if all_crlf { count } else { usize::MAX };
    let res = if us_idx != usize::MAX {
        swar_parse_headers_into_const(buf, pos, &mut headers[count..]).map(|(e, m, c, _, _, _)| (e, m, c, us_idx))
    } else {
        swar_parse_headers_into_track_us(buf, pos, &mut headers[count..]).map(|(e, m, c, u)| (e, m, c, count + u))
    };
    match res {
        Ok((end, more, tail_crlf, final_us_idx)) => {
            let final_count = count + more;
            let final_crlf = all_crlf & tail_crlf;
            Ok((final_count, (end as u64) | ((final_us_idx as u64) << FUSED_US_SHIFT) | if final_crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) }))
        }
        Err(e) => Err(pack_fused_err(e)),
    }
}
#[inline]
pub(super) fn finish_fused_dispatch<H>(
    buf: &[u8], out: &mut H, headers: &mut InitBuf<'_, Header>, raw: (u64, u64), count_mut: fn(&mut H) -> &mut usize, parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, reset: fn(&mut H),
) -> (u64, u64) {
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
    let (hs, he) = hdr_ptrs(headers.buf);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers.buf`.
    let raw = unsafe { dispatch_parse_fused_raw(buf, out, hs, he) };
    finish_fused_dispatch(
        buf,
        out,
        headers,
        raw,
        |o| &mut o.count,
        |x, h| {
            let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
            (h.method, h.path, h.version) = (m, p, ver);
            Ok((pos, meta))
        },
        crate::span::reset_request_head,
    )
}
#[inline]
pub(crate) fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers.buf`.
    let raw = unsafe { dispatch_parse_response_fused_raw(buf, out, hs, he) };
    finish_fused_dispatch(
        buf,
        out,
        headers,
        raw,
        |o| &mut o.count,
        |x, h| {
            let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
            (h.version, h.code, h.reason) = (ver, code, r);
            Ok((pos, meta))
        },
        crate::span::reset_response_head,
    )
}

#[inline]
pub(super) fn dispatch_parse_headers_from_raw(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    let r = 'd: {
        dispatch_simd!(
            buf.len(),
            avx512: {
                let (hs, he) = hdr_ptrs(headers);
                break 'd avx512_ctl_or_sse42_headers::<false, false>(buf, pos, hs, he)
            },
            avx2: {
                let (hs, he) = hdr_ptrs(headers);
                break 'd parse_headers_avx2_at(buf, pos, hs, he)
            },
            sse42: break 'd sse42_parse_headers_into::<false, false>(buf, pos, headers),
            neon: break 'd neon_parse_headers_into::<false, false>(buf, pos, headers)
        );
        swar_parse_headers_into_const(buf, pos, headers)
    };
    r.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_from(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    let res = dispatch_parse_headers_from_raw(buf, pos, headers.buf);
    if let Ok((_, cnt)) = res {
        // SAFETY: `dispatch_parse_headers_from_raw` initialized `headers.buf[..cnt]` on `Ok`.
        unsafe { headers.set_init(cnt) };
    }
    res
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    dispatch_parse_headers_from(buf, 0, headers)
}
#[inline]
pub(crate) fn dispatch_parse_headers_compat<'b>(buf: &'b [u8], dst: &mut [crate::Header<'b>]) -> Result<(usize, usize), Error> {
    let headers = slice_as_uninit_mut(dst);
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 16 {
        try_x86_64_simd!(
            {
                let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
                return match parse_headers_avx512_compat(buf, 0, hs, hs.add(headers.len())) {
                    Ok(v) => Ok(v),
                    Err((e, written)) => {
                        restore_compat_written(headers, (written as u64) << 16);
                        Err(e)
                    }
                };
            },
            if buf.len() >= 32 {
                let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
                return match parse_headers_avx2_compat(buf, 0, hs, hs.add(headers.len())) {
                    Ok(v) => Ok(v),
                    Err((e, written)) => {
                        restore_compat_written(headers, (written as u64) << 16);
                        Err(e)
                    }
                };
            },
            {}
        );
    }
    #[cfg(target_arch = "aarch64")]
    if buf.len() >= 16 && allow_neon_fast() {
        let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
        // SAFETY: NEON verified by `allow_neon_fast()` and `hs..hs.add(headers.len())` is valid for writes.
        if let Some(v) = unsafe { parse_headers_compat_native_neon(buf, 0, hs, hs.add(headers.len())) } {
            return Ok(v);
        }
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
    let _ = parse_headers_with::<false, false>;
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
