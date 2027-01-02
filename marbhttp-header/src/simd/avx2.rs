//! AVX2 + BMI1/BMI2 HTTP/1.x request, response, secure, compat, resume, and batch kernels.

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
use super::*;

/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn parse_http1_ver_crlf(ptr: *const u8, pe: usize, total: usize) -> Option<u8> {
    if pe + 11 >= total {
        return None;
    }
    // SAFETY: `pe + 11 < total` guarantees reads at `pe..pe + 11` are in bounds.
    unsafe {
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        (((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) == 0).then_some(((w4 >> 8) & 1) as u8)
    }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths, with `total >= 32`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
pub(crate) unsafe fn scan_path_stop_avx2(ptr: *const u8, mut pos: usize, total: usize) -> Option<usize> {
    // SAFETY: Caller guarantees AVX2 is enabled and `ptr` is valid for `total >= 32` bytes.
    unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        while pos + 32 <= total {
            let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(pos).cast()), v_off), v_lim)) as u32;
            if sm != 0 {
                return Some(pos + sm.trailing_zeros() as usize);
            }
            pos += 32;
        }
        let sm = if pos < total { (_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(total - 32).cast()), v_off), v_lim)) as u32) >> ((32 - (total - pos)) as u32) } else { 0 };
        (sm != 0).then(|| pos + sm.trailing_zeros() as usize)
    }
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_mask_256 {
    ($d:expr, $v1:expr, $v33:expr) => {
        _mm256_movemask_epi8(_mm256_cmpgt_epi8($v33, _mm256_add_epi8($d, $v1))) as u32
    };
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn parse_lazy_req_line_x86(head: &[u8], ptr: *const u8, tot: usize) -> Result<(Span, Span, u8, usize), Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `tot >= 36`.
    let (ms, ps, ver, hs) = unsafe {
        if let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>(ptr, tot) {
            let pstart = mlen + 1;
            (Span { off: 0, len: mlen as u32 }, Span { off: pstart as u32, len: (pe - pstart) as u32 }, ver, pe + 11)
        } else {
            parse_lazy_req_line_slow(head)?
        }
    };
    if hs >= tot {
        return Err(Error::Incomplete);
    }
    Ok((ms, ps, ver, hs))
}
cfg_tier!(avx2 macro_rules! avx2_blank_check {
    ($ptr:expr, $tot:expr, $at:expr, |$e:ident, $c:ident| $on:expr) => {{
        if $at + 1 < $tot && core::ptr::read_unaligned($ptr.add($at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
            let ($e, $c) = ($at, $at + 2);
            $on;
        } else if *$ptr.add($at) == b'\n' {
            let ($e, $c) = ($at, $at + 1);
            $on;
        }
    }};
});
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
pub(crate) unsafe fn parse_req_secure_native_core(
    pre: &[u8], headers: &mut [MaybeUninit<Header>], batch: bool, tail_call: impl FnOnce(&[u8], &mut [MaybeUninit<Header>], usize, usize, u8, usize, *mut Header) -> (u64, u64),
) -> (u64, u64) {
    let (total, cap) = (pre.len(), headers.len());
    if !(32..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
        return (0, 0);
    }
    let ptr = pre.as_ptr();
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
    let Some((mlen, pe, ver)) = (unsafe { parse_req_line_native_core::<true>(ptr, total) }) else {
        return (0, 0);
    };
    let (hs, rem, hstart) = (pe + 11, total - (pe + 11), headers.as_mut_ptr().cast::<Header>());
    if rem <= 32 {
        // SAFETY: `rem >= 11`, `cap >= 1`, `32 <= total <= MAX_SECURE_NATIVE_TOTAL`, and `hstart` is valid for 1 write.
        if rem >= 11 && cap >= 1 && unsafe { try_parse_req_1hdr_avx2::<Header, true>(ptr, total, hs, hstart) } {
            return (pack_secure_req_native(total, 1, mlen, pe, ver, true), 1u64);
        }
        return tail_call(pre, headers, mlen, pe, ver, hs, hstart);
    }
    if rem <= 64
        && cap >= 2
        // SAFETY: `33 <= rem <= 64`, `cap >= 2`, and `hstart` is valid for 2 writes.
        && let Some((sec_mask, host_valid)) = unsafe { try_parse_req_2hdr_avx2::<Header, true>(ptr, total, hs, hstart) }
    {
        return (pack_secure_req_native(total, 2, mlen, pe, ver, host_valid), sec_mask);
    }
    if batch
        && rem > 64
        // SAFETY: `rem > 64` and `hstart` is valid for `cap` writes.
        && let Some((end, cnt, sec_mask, host_valid)) = unsafe { try_parse_req_short_batch_avx2::<Header, true>(ptr, total, hs, cap, hstart) }
    {
        return (pack_secure_req_native(end, cnt, mlen, pe, ver, host_valid), sec_mask);
    }
    if (68..=96).contains(&rem)
        && cap >= 3
        // SAFETY: `68 <= rem <= 96`, `cap >= 3`, and `hstart` is valid for 3 writes.
        && let Some((sec_mask, host_valid)) = unsafe { try_parse_req_3hdr_med_avx2::<true>(ptr, total, hs, hstart) }
    {
        return (pack_secure_req_native(total, 3, mlen, pe, ver, host_valid), sec_mask);
    }
    tail_call(pre, headers, mlen, pe, ver, hs, hstart)
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
pub(crate) unsafe fn parse_resp_secure_native_core<const BATCH: bool>(
    pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool, ctl_call: impl FnOnce(usize, *mut Header, *mut Header) -> Result<(usize, usize, u64), (usize, usize, u64)>,
) -> (u64, u64) {
    let (total, cap) = (pre.len(), headers.len());
    if !(17..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
        return (0, 0);
    }
    let ptr = pre.as_ptr();
    if cap >= 1
        && ((32..=76).contains(&total) || (BATCH && try_short && total > 76))
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `total >= 32`, and `headers` has `cap >= 1`.
        && let Some((end, ver, code, reason, sec_mask)) = unsafe { try_parse_resp_1hdr_avx2_core::<true, BATCH>(ptr, total, headers.as_mut_ptr().cast::<Header>()) }
    {
        return (pack_secure_resp_native(end, 1, code, ver, reason), sec_mask);
    }
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `17 <= total <= MAX_SECURE_NATIVE_TOTAL`.
    let Some((ver, code, reason, hs)) = (unsafe { parse_resp_line_native_avx2(ptr, total) }) else {
        return (0, 0);
    };
    if hs >= total || code.wrapping_sub(100) >= 500 || reason.off > 31 || reason.len > u16::MAX as u32 {
        return (0, 0);
    }
    // SAFETY: `hs + 2 <= total == pre.len()`.
    if hs + 2 <= total && unsafe { read_unaligned_ptr::<u16>(ptr, hs) }.to_le() == u16::from_le_bytes(*b"\r\n") {
        return (pack_secure_resp_native(hs + 2, 0, code, ver, reason), 0);
    }
    let (prev, hstart) = ((*count).min(cap), headers.as_mut_ptr().cast::<Header>());
    let bail = if total < 32 {
        (hs, 0, 0)
    } else {
        // SAFETY: `hstart.add(cap)` is one-past-end of `headers`.
        let hend = unsafe { hstart.add(cap) };
        match ctl_call(hs, hstart, hend) {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => return (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
            Ok((_, written, _)) => {
                *count = prev.max(written);
                return (0, 0);
            }
            Err(bail) => bail,
        }
    };
    parse_secure_native_bail::<true>(pre, headers, count, bail).map_or((0, 0), |(end, cnt, sec_mask)| (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask))
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
pub(crate) unsafe fn parse_resp_native_long_core(
    b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>], scan: impl FnOnce(usize, *mut Header, *mut Header) -> Result<(usize, usize), (usize, usize)>,
) -> Result<usize, Error> {
    let (total, cap) = (b.len(), headers.len());
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `32 <= total <= MAX_TOTAL`.
    unsafe {
        let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(b.as_ptr(), total).filter(|x| x.3 < total) else {
            return parse_response_native_fallback(b, o, headers);
        };
        let (prev, hstart) = (o.count.min(cap), headers.as_mut_ptr().cast::<Header>());
        match scan(hs, hstart, hstart.add(cap)) {
            Ok((end, cnt)) => {
                finish_native_resp(o, headers, ver, code, reason, prev, cnt);
                Ok(end)
            }
            Err(bail) => parse_native_long_bail(b, o, headers, prev, bail, |x, hdrs, cnt| finish_native_resp(x, hdrs, ver, code, reason, prev, cnt), crate::span::reset_response_head),
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn sec_native_host0_prefix_core<St>(
    pre: &[u8], hstart: *mut Header, (hs, cap, min_rem, max_b0): (usize, usize, usize, usize), scan_b0: impl FnOnce(u64) -> (usize, St), masks: impl FnOnce(St, usize) -> (bool, u32, u32),
) -> (usize, *mut Header, u64, bool) {
    let (total, ptr) = (pre.len(), pre.as_ptr());
    let (mut scan_hs, mut hcur, mut init_sec, mut host0_valid) = (hs, hstart, 0u64, false);
    if cap >= 1 && hs + min_rem <= total {
        // SAFETY: Caller guarantees `hs + min_rem <= total` (`min_rem >= 10`) and `hstart` is valid for 1 write.
        unsafe {
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            if is_host_colon_sp(hw) {
                let (b0, st) = scan_b0(hw);
                if (7..=max_b0).contains(&b0) && hs + b0 + 2 <= total && read_unaligned_ptr::<u16>(ptr, hs + b0).to_le() == u16::from_le_bytes(*b"\r\n") {
                    let host_len = b0 - 6;
                    let (simple_valid, bad_mask, dot_mask) = masks(st, host_len);
                    if simple_valid || (((hw >> 48) as u8) != b' ' && *ptr.add(hs + b0 - 1) != b' ') {
                        write_header_len(hstart, hs, 4, hs + 6, host_len);
                        host0_valid = simple_valid || host_valid_from_masks(pre, hs + 6, host_len, bad_mask, dot_mask);
                        (scan_hs, hcur, init_sec) = (hs + b0 + 2, hstart.add(1), 1u64);
                    }
                }
            }
        }
    }
    (scan_hs, hcur, init_sec, host0_valid)
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_native_mode_pair {
    (@body $wrap:ident, $m_one:ident, $m_batch:ident, $vis:vis $one:ident, $batch:ident, ($($a:ident : $at:ty),+), $ret:ty, |$is_b:ident, $ts:ident| $body:expr) => {
        $wrap!($m_one $vis unsafe fn $one($($a: $at),+) -> $ret { const $is_b: bool = false; let $ts = true; $body });
        $wrap!($m_batch pub(crate) unsafe fn $batch($($a: $at),+, $ts: bool) -> $ret { const $is_b: bool = true; $body });
    };
    (@mode $wrap:ident, $m_one:ident, $m_batch:ident, $vis:vis $one:ident, $batch:ident, $mode:ident, ($($a:ident : $at:ty),+), $ret:ty) => {
        def_native_mode_pair!(@body $wrap, $m_one, $m_batch, $vis $one, $batch, ($($a: $at),+), $ret, |IS_B, ts| {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $mode($($a),+, IS_B && ts) }
        });
    };
    (
        req $wrap:ident, $m_one:ident, $m_batch:ident, $vis:vis $one:ident, $batch:ident,
        |$b:ident, $o:ident, $hdrs:ident, $mlen:ident, $pe:ident, $ver:ident, $hs:ident, $prev:ident, $hstart:ident, $is_med:ident| $tail:expr
    ) => {
        def_native_mode_pair!(@body $wrap, $m_one, $m_batch, $vis $one, $batch, ($b: &[u8], $o: &mut RequestHead, $hdrs: &mut [MaybeUninit<Header>]), Result<usize, Error>, |IS_B, ts| {
            let (total, cap) = ($b.len(), $hdrs.len());
            if !(32..=MAX_TOTAL).contains(&total) {
                return call_head($o, |h| parse_request_native_fallback($b, h, $hdrs));
            }
            let ptr = $b.as_ptr();
            // SAFETY: Required SIMD features verified by caller and `32 <= total <= MAX_TOTAL`.
            unsafe {
                let Some(($mlen, $pe, $ver)) = parse_req_line_native_core::<false>(ptr, total) else {
                    return call_head($o, |h| parse_request_native_fallback($b, h, $hdrs));
                };
                let ($hs, $prev, $hstart) = ($pe + 11, $o.count.min(cap), $hdrs.as_mut_ptr().cast::<Header>());
                if let Some(cnt) = try_parse_req_short_native(ptr, total, $hs, cap, $hstart) {
                    finish_native_req($o, $hdrs, $mlen, $pe, $ver, $prev, cnt);
                    return Ok(total);
                }
                if IS_B
                    && ts
                    && total - $hs > 64
                    && let Some((end, cnt, _, _)) = try_parse_req_short_batch_avx2::<Header, false>(ptr, total, $hs, cap, $hstart)
                {
                    finish_native_req($o, $hdrs, $mlen, $pe, $ver, $prev, cnt);
                    return Ok(end);
                }
                let $is_med = (68..=96).contains(&(total - $hs)) && cap >= 3;
                $tail
            }
        });
    };
    (resp $wrap:ident, $m_one:ident, $m_batch:ident, $one:ident, $batch:ident, $long:expr) => {
        def_native_mode_pair!(@body $wrap, $m_one, $m_batch, pub(crate) $one, $batch, (b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]), Result<usize, Error>, |IS_B, ts| {
            let (total, cap) = (b.len(), headers.len());
            if !(32..=MAX_TOTAL).contains(&total) {
                return parse_response_native_fallback(b, o, headers);
            }
            // SAFETY: Required SIMD features verified by caller and `32 <= total <= MAX_TOTAL`.
            if cap >= 1
                && (total <= 76 || (IS_B && ts && total > 76))
                && let Some((end, ver, code, reason, _)) = unsafe { try_parse_resp_1hdr_avx2_core::<false, IS_B>(b.as_ptr(), total, headers.as_mut_ptr().cast::<Header>()) }
            {
                finish_native_resp(o, headers, ver, code, reason, o.count.min(cap), 1);
                return Ok(end);
            }
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $long(b, o, headers) }
        });
    };
    (resp_sec $wrap:ident, $m_one:ident, $m_batch:ident, $one:ident, $batch:ident, $core:ident) => {
        def_native_mode_pair!(@body $wrap, $m_one, $m_batch, pub(crate) $one, $batch, (pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize), (u64, u64), |IS_B, ts| {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { parse_resp_secure_native_core::<IS_B>(pre, headers, count, ts, |hs, hstart, hend| $core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_x86_batch_tier_fns {
    (@plain $wrap:ident, $fn_name:ident, $Head:ident, $lim:literal, $one:ident) => {
        $wrap!(never pub(crate) unsafe fn $fn_name(buf: &[u8], out: &mut BatchSlots<'_>, offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            let mut ts = true;
            batch_parse_with(buf, out.len(), offsets, |head, idx| {
                // SAFETY: Caller verified target SIMD features for this tier.
                out.run_plain::<$Head, Error>(idx, |h, hdrs| unsafe { $one(head, h, hdrs, ts) }).inspect(|&n| ts = n <= $lim)
            })
        });
    };
    (@sec $wrap:ident, $fn_name:ident, $Head:ident, $Out:ident, $Status:ident, $lim:literal, $one:ident, $fin:ident, $fb:ident, $check_len:expr) => {
        $wrap!(never pub(crate) unsafe fn $fn_name(
            buf: &[u8], out: &mut BatchSlots<'_>, outcomes: &mut [Option<crate::span::$Out>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            let (allow_nat, mut try_short) = ($check_len(cfg), true);
            batch_secure_with(
                buf, out.len(), outcomes, offsets,
                |sl, idx| {
                    out.run_sec::<$Head, _, _>(idx, |r| matches!(r, crate::span::$Status::Complete(_)), |h, hdrs| {
                        let res = allow_nat
                            .then(|| {
                                let (pre, mh) = crate::span::secure_native_prefix(sl, cfg);
                                // SAFETY: Caller verified target SIMD features; `$one` initializes `hdrs[..cnt]` when `pk.0 != 0`.
                                unsafe {
                                    let pk = $one(pre, hdrs, &mut h.count, try_short);
                                    (pk.0 != 0).then(|| crate::span::$fin(sl, pre, mh, h, assume_init_slice(&hdrs[..((pk.0 >> 17) & 0xff) as usize]), pk, cfg)).flatten()
                                }
                            })
                            .flatten()
                            .unwrap_or_else(|| crate::span::$fb(sl, h, &mut InitBuf::new(hdrs), cfg));
                        if let Ok(crate::span::$Status::Complete(ref outc)) = res {
                            try_short = outc.consumed <= $lim;
                        }
                        res
                    })
                },
                |s| match s { crate::span::$Status::Complete(o) => Some((o, o.consumed)), crate::span::$Status::Partial => None },
            )
        });
    };
    (no_lazy $req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $wrap:ident) => {
        def_x86_batch_tier_fns!(@plain $wrap, $req_fn, RequestHead, 96, $req_one);
        def_x86_batch_tier_fns!(@plain $wrap, $resp_fn, ResponseHead, 76, $resp_one);
        def_x86_batch_tier_fns!(@sec $wrap, $sreq_fn, RequestHead, SecureOutcome, SecureStatus, 96, $sreq_one, finish_secure_req_native_packed, secure_req_raw, |_| true);
        def_x86_batch_tier_fns!(
            @sec $wrap, $sresp_fn, ResponseHead, SecureResponseOutcome, SecureResponseStatus, 76,
            $sresp_one, finish_secure_resp_native_packed, secure_resp_raw, |c: &crate::span::SecureConfig| !c.has_response_leniency()
        );
    };
    (with_lazy $req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $lazy_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $lazy_one:ident, $wrap:ident) => {
        def_x86_batch_tier_fns!(no_lazy $req_fn, $resp_fn, $sreq_fn, $sresp_fn, $req_one, $resp_one, $sreq_one, $sresp_one, $wrap);
        $wrap!(never pub(crate) unsafe fn $lazy_fn(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            batch_parse_with(buf, out.len(), offsets, |head, idx| {
                // SAFETY: Caller verified target SIMD features for this tier and `head.len() >= 36`.
                (if head.len() >= 36 { unsafe { $lazy_one(head) } } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| { out[idx] = h; n })
            })
        });
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_x86_compat_pair {
    (@hdrs $hdrs:ident) => {
        |b, pos, hdrs: &mut [MaybeUninit<crate::Header<'b>>]| {
            let hstart = hdrs.as_mut_ptr().cast::<crate::Header<'b>>();
            // SAFETY: Required x86_64 SIMD features enabled; `hstart..hstart.add(hdrs.len())` is valid for writes.
            unsafe { $hdrs(b, pos, hstart, hstart.add(hdrs.len())) }
        }
    };
    (@compat_hdrs $wrap:ident, $m_hdr:ident, $m_nat:ident, $vis_nat:vis fn $nat_fn:ident, fn $hdr_fn:ident, $core_fn:ident) => {
        $wrap!($m_hdr pub(crate) unsafe fn $hdr_fn<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Result<(usize, usize), (Error, usize)> {
            // SAFETY: Required x86_64 SIMD features enabled and `hstart..hend` is valid for writes.
            unsafe {
                let (cur_pos, written) = if pos < buf.len() {
                    match $core_fn::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, pos, hstart, hstart, hend, 0, None) {
                        Ok((end, count, _)) => return Ok((end, count)),
                        Err((ls, w, _)) => (ls, w),
                    }
                } else { (pos, 0) };
                parse_headers_compat_swar_tail(buf, cur_pos, written, hstart, hend)
            }
        });
        $wrap!($m_nat $vis_nat unsafe fn $nat_fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], hs: usize, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, usize), Error> {
            let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            // SAFETY: Required x86_64 SIMD features enabled and `hstart..hstart.add(headers.len())` is valid for writes.
            unsafe {
                $hdr_fn(buf, hs, hstart, hstart.add(headers.len())).map_err(|(e, written)| {
                    if RESTORE_ON_ERR && written > 0 { restore_compat_count(headers, written); }
                    e
                })
            }
        });
    };
    (@compat_native $wrap:ident, $vis:vis, fn $req_fn:ident, fn $resp_fn:ident, $hdr_fn:ident) => {
        $wrap!(never $vis unsafe fn $req_fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if !(32..=MAX_TOTAL).contains(&total) { return None; }
            // SAFETY: Required x86_64 SIMD features verified by caller and `32 <= total <= MAX_TOTAL`.
            unsafe {
                let (mlen, pe, ver) = parse_req_line_native_core::<false>(ptr, total)?;
                let (ps, hs, hstart) = (mlen + 1, pe + 11, headers.as_mut_ptr().cast::<crate::Header<'b>>());
                let m = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, mlen));
                let p = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ps), pe - ps));
                if let Some(cnt) = try_parse_req_short_native(ptr, total, hs, headers.len(), hstart) {
                    return Some(Ok((m, p, ver, total, cnt)));
                }
                Some($hdr_fn::<RESTORE_ON_ERR>(buf, hs, headers).map(|(end, cnt)| (m, p, ver, end, cnt)))
            }
        });
        $wrap!(never $vis unsafe fn $resp_fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if !(32..=MAX_TOTAL).contains(&total) { return None; }
            // SAFETY: Required x86_64 SIMD features verified by caller and `32 <= total <= MAX_TOTAL`.
            unsafe {
                let (ver, code, reason, hs) = parse_resp_line_native_avx2(ptr, total).filter(|x| x.3 < total)?;
                let r = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(reason.off as usize), reason.len as usize));
                Some($hdr_fn::<RESTORE_ON_ERR>(buf, hs, headers).map(|(end, cnt)| (ver, code, r, end, cnt)))
            }
        });
    };
    ($wrap:ident, $req:ident, $resp:ident, $hdrs:ident) => {
        $wrap!(never pub(crate) unsafe fn $req<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<usize, Error> {
            parse_compat_with_line::<_, _, RESTORE_ON_ERR>(
                buf, out, headers,
                |b, o| {
                    // SAFETY: Required x86_64 SIMD features enabled on this function and `32 <= b.len() <= MAX_TOTAL`.
                    unsafe { parse_request_line_avx2_body!('rline, false, b) }.map(|(m, p, ver, pos, _, _)| { (o.method, o.path, o.version) = (m, p, ver); (pos, ()) })
                },
                def_x86_compat_pair!(@hdrs $hdrs), |o, c| o.count = c, crate::span::reset_request_head,
            ).map(|(end, ())| end)
        });
        $wrap!(never pub(crate) unsafe fn $resp<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, bool), Error> {
            parse_compat_with_line::<_, _, RESTORE_ON_ERR>(
                buf, out, headers,
                |b, o| {
                    // SAFETY: Required x86_64 SIMD features enabled on this function.
                    crate::span::parse_response_line_meta_with(b, 0, |s, rs| unsafe { scan_reason_fast_tier::<true>(s, rs) })
                        .map(|(ver, code, r, pos, _, rasc)| { (o.version, o.code, o.reason) = (ver, code, r); (pos, rasc) })
                },
                def_x86_compat_pair!(@hdrs $hdrs), |o, c| o.count = c, crate::span::reset_response_head,
            )
        });
    };
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! def_resume_pair {
    ($wrap:ident, $min_req:literal, $min_hdr:literal, $req_fn:ident, $hdr_fn:ident, |$rb:ident| $req_line:expr, |$b1:ident, $p1:ident, $hs1:ident, $he1:ident| $scan:expr) => {
        $wrap!(inline pub(crate) unsafe fn $req_fn(b: &[u8], o: &mut RequestHead, headers: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
            let (total, cap) = (b.len(), headers.len());
            if !($min_req..=MAX_TOTAL).contains(&total) {
                return None;
            }
            // SAFETY: Caller verified target SIMD features and `$min_req <= total <= MAX_TOTAL`.
            unsafe {
                let (ms, ps, ver, hs) = { let $rb = b; $req_line }?;
                let (prev, hstart) = (o.count.min(cap), headers.as_mut_ptr());
                let res = { let ($b1, $p1, $hs1, $he1) = (b, hs, hstart, hstart.add(cap)); $scan };
                finish_request_resume_fresh(o, headers, (ms, ps, ver), prev, c, res)
            }
        });
        $wrap!(inline pub(crate) unsafe fn $hdr_fn(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
            let (total, pos, cnt) = (b.len(), c.offset as usize, c.count as usize);
            if !($min_hdr..=MAX_TOTAL).contains(&total) || pos == 0 || pos >= total || cnt > headers.len() || c.phase != 0 {
                return None;
            }
            // SAFETY: Caller verified target SIMD features and `$min_hdr <= total <= MAX_TOTAL`, `pos < total`, `cnt <= headers.len()`.
            unsafe {
                let (hstart, hend) = (headers.as_mut_ptr().add(cnt), headers.as_mut_ptr().add(headers.len()));
                let res = { let ($b1, $p1, $hs1, $he1) = (b, pos, hstart, hend); $scan };
                finish_headers_resume_ctl(c, cnt, res)
            }
        });
    };
    (x64 $wrap:ident, $min_hdr:literal, $req_fn:ident, $hdr_fn:ident, |$b1:ident, $p1:ident, $hs1:ident, $he1:ident| $scan:expr) => {
        def_resume_pair!(
            $wrap, 32, $min_hdr, $req_fn, $hdr_fn,
            |b| parse_req_line_native_core::<false>(b.as_ptr(), b.len()).map(|(ml, pe, v)| (Span { off: 0, len: ml as u32 }, Span { off: (ml + 1) as u32, len: (pe - ml - 1) as u32 }, v, pe + 11)),
            |$b1, $p1, $hs1, $he1| $scan
        );
    };
}
#[cfg(target_arch = "x86_64")]
struct Ctl64State<'a, H> {
    line_start: usize,
    hstart: *mut H,
    hcur: *mut H,
    hend: *mut H,
    sec_mask: u64,
    idx: Option<&'a mut marbhttp_header_secure::HeaderIndex>,
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn emit_ctl_chunk_64<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8, const CHECK_EOF: bool, Ctx>(
    (ptr, total): (*const u8, usize), cb: usize, mut vm: u64, ctx: &Ctx, st: &mut Ctl64State<'_, H>, nlen_fn: &mut impl FnMut(&Ctx, usize, usize) -> usize,
) -> Result<Option<(usize, usize, u64)>, ()> {
    let (crlf, colon_sp) = (u16::from_le_bytes(*b"\r\n"), u16::from_le_bytes(*b": "));
    while vm != 0 {
        let at = cb + (vm.trailing_zeros() as usize);
        // SAFETY: Caller guarantees `ptr` is valid for `total` bytes and `at + 1 < total` when `!CHECK_EOF`.
        if (CHECK_EOF && at + 1 >= total) || unsafe { read_unaligned_ptr::<u16>(ptr, at) }.to_le() != crlf {
            return Err(());
        }
        vm &= vm.wrapping_sub(1);
        vm &= vm.wrapping_sub(1);
        if at == st.line_start {
            // SAFETY: Caller guarantees `st.hstart <= st.hcur` within the same header buffer.
            return if STOP_ON_EMPTY { Ok(Some((at + 2, unsafe { st.hcur.offset_from(st.hstart) as usize }, st.sec_mask))) } else { Err(()) };
        }
        if st.hcur == st.hend {
            return Err(());
        }
        let nlen = nlen_fn(ctx, cb, st.line_start);
        let cp = st.line_start + nlen;
        if nlen.wrapping_sub(1) >= 31 || cp + 2 >= at {
            return Err(());
        }
        // SAFETY: `cp + 2 < at <= total - 2`, so `cp + 4 <= total` and `at - 1 < total`.
        let (w, last_b) = unsafe { (read_unaligned_ptr::<u32>(ptr, cp).to_le(), *ptr.add(at - 1)) };
        if ((w as u16) != colon_sp) | (((w >> 16) as u8) == b' ') | (last_b == b' ') {
            return Err(());
        }
        // SAFETY: `st.hcur < st.hend` is valid for write and spans are within `ptr..ptr + total`.
        unsafe { H::write_at(st.hcur, ptr, st.line_start, cp, cp + 2, at) };
        if HOOK == CTL_HOOK_SEC_REQ || HOOK == CTL_HOOK_SEC_RESP {
            // SAFETY: `st.line_start < total` and `st.hstart <= st.hcur`.
            let (first_b, slot) = unsafe { (*ptr.add(st.line_start), st.hcur.offset_from(st.hstart) as u32) };
            let hit = if HOOK == CTL_HOOK_SEC_RESP { sec_first_hit::<true>(nlen, first_b) } else { sec_first_hit::<false>(nlen, first_b) };
            st.sec_mask |= u64::from(hit).wrapping_shl(slot);
        } else if HOOK == CTL_HOOK_INDEX
            && let Some(hi) = st.idx.as_deref_mut()
        {
            // SAFETY: `st.line_start + nlen == cp < total` and `st.hstart <= st.hcur`.
            let (name_sl, slot) = unsafe { (core::slice::from_raw_parts(ptr.add(st.line_start), nlen), st.hcur.offset_from(st.hstart) as usize) };
            record_known_header_slot(hi, name_sl, slot);
        }
        // SAFETY: `st.hcur < st.hend`, so `st.hcur.add(1) <= st.hend`.
        st.hcur = unsafe { st.hcur.add(1) };
        st.line_start = at + 2;
    }
    Ok(None)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn parse_headers_ctl_64_loop<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8, Ctx>(
    buf: &'b [u8], (hs, safe_end): (usize, usize), (hstart, hcur, hend): (*mut H, *mut H, *mut H), (sec_mask, idx): (u64, Option<&mut marbhttp_header_secure::HeaderIndex>),
    (mut load_main, mut main_nlen): (impl FnMut(&mut usize, u64) -> Option<(u64, Ctx)>, impl FnMut(&Ctx, usize, usize) -> usize),
    (mut load_tail, mut tail_nlen): (impl FnMut(usize, u64) -> (u64, bool, Ctx), impl FnMut(&Ctx, usize, usize) -> usize),
) -> Result<(usize, usize, u64), (usize, usize, u64)> {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let (mut chunk_base, mut skip_bit0) = (hs, 0u64);
    let mut st = Ctl64State { line_start: hs, hstart, hcur, hend, sec_mask, idx };
    'main: {
        while avx2_ctl_main_in_bounds(safe_end, chunk_base) {
            let Some((vm, ctx)) = load_main(&mut chunk_base, skip_bit0) else {
                skip_bit0 = 0;
                continue;
            };
            // SAFETY: Caller guarantees valid slice/header output bounds and `chunk_base <= safe_end`.
            match unsafe { emit_ctl_chunk_64::<H, STOP_ON_EMPTY, HOOK, false, Ctx>((ptr, total), chunk_base, vm, &ctx, &mut st, &mut main_nlen) } {
                Ok(Some(done)) => return Ok(done),
                Ok(None) => {}
                Err(()) => break 'main,
            }
            chunk_base += 64;
            skip_bit0 = u64::from(st.line_start > chunk_base);
        }
        while chunk_base < total {
            let (vm, is_last, ctx) = load_tail(chunk_base, skip_bit0);
            // SAFETY: Caller guarantees valid slice/header output bounds and `chunk_base < total`.
            match unsafe { emit_ctl_chunk_64::<H, STOP_ON_EMPTY, HOOK, true, Ctx>((ptr, total), chunk_base, vm, &ctx, &mut st, &mut tail_nlen) } {
                Ok(Some(done)) => return Ok(done),
                Ok(None) => {}
                Err(()) => break 'main,
            }
            if is_last {
                break;
            }
            chunk_base += 64;
            skip_bit0 = u64::from(st.line_start > chunk_base);
        }
        if !STOP_ON_EMPTY && st.line_start == total {
            // SAFETY: `st.hstart <= st.hcur` within the same header buffer.
            return Ok((total, unsafe { st.hcur.offset_from(st.hstart) as usize }, st.sec_mask));
        }
    }
    // SAFETY: `st.hstart <= st.hcur` within the same header buffer.
    Err((st.line_start, unsafe { st.hcur.offset_from(st.hstart) as usize }, st.sec_mask))
}
#[cfg(target_arch = "x86_64")]
#[macro_use]
pub(crate) mod x86_64_ctl {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
    use super::*;
    #[cfg(kani)]
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(crate) unsafe fn check_hdr_fast<const CHECK_EOL: bool>(ptr: *const u8, ls: usize, at: usize, nlen: usize) -> Option<usize> {
        let vs = ls + nlen + 2;
        if vs >= at {
            return None;
        }
        // SAFETY: Caller guarantees `ls < at` and `at + 2 <= total`; `vs < at` keeps reads at `ls + nlen`, `at - 1`, and `at` in bounds.
        unsafe {
            let w = read_unaligned_ptr::<u32>(ptr, ls + nlen).to_le();
            if (w as u16) != u16::from_le_bytes(*b": ") || ((w >> 16) as u8) == b' ' || *ptr.add(at - 1) == b' ' || (CHECK_EOL && read_unaligned_ptr::<u16>(ptr, at).to_le() != u16::from_le_bytes(*b"\r\n")) {
                return None;
            }
        }
        Some(vs)
    }
    #[cfg(kani)]
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(crate) unsafe fn finish_hdr_fast<const CHECK_EOL: bool>(ptr: *const u8, ls: usize, at: usize, nlen: usize, dst: *mut Header) -> bool {
        // SAFETY: Caller upholds all preconditions of `check_hdr_fast` and `dst` is valid for writes.
        unsafe {
            check_hdr_fast::<CHECK_EOL>(ptr, ls, at, nlen).is_some_and(|vs| {
                write_header_len(dst, ls, nlen, vs, at - vs);
                true
            })
        }
    }
    /// # Safety
    /// CPU must support AVX2.
    #[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"))]
    #[inline]
    pub(crate) unsafe fn alnum_dash_mask_256(d: __m256i) -> u32 {
        // SAFETY: Caller guarantees AVX2. `ALNUM_DASH_LO` and `ALNUM_DASH_HI` are 16-byte-aligned fields inside `#[repr(C, align(64))]` `SIMD_LUTS`.
        unsafe {
            let m0f = _mm256_set1_epi8(0x0f);
            let lo_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            _mm256_movemask_epi8(nibble_lut_bad_256(lo_tbl, hi_tbl, m0f, _mm256_setzero_si256(), d)) as u32
        }
    }
    /// Single-mask CTL-first AVX2 header loop with inline 32B header-name validation.
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
    #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    pub unsafe fn parse_headers_avx2_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, hcur: *mut H, hend: *mut H, sec_mask: u64, idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        if total < 32 || hs >= total {
            // SAFETY: Caller guarantees `hstart <= hcur` within the same header buffer.
            return Err((hs, unsafe { hcur.offset_from(hstart) as usize }, sec_mask));
        }
        let safe_end = avx2_ctl_safe_end(total);
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2.
        let (v1, v33, m0f, zero, lo_tbl, hi_tbl) = unsafe {
            (
                _mm256_set1_epi8(1),
                _mm256_set1_epi8(33),
                _mm256_set1_epi8(0x0f),
                _mm256_setzero_si256(),
                _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast())),
            )
        };
        let load32 = |o: usize| {
            // SAFETY: Caller/plan guarantees `o + 32 <= total == buf.len()`.
            unsafe { _mm256_loadu_si256(ptr.add(o).cast()) }
        };
        let cm_v = |d: __m256i| avx2_op!(ctl_mask_256!(d, v1, v33));
        // SAFETY: AVX2 verified by caller.
        let nm_v = |d: __m256i| unsafe { _mm256_movemask_epi8(nibble_lut_bad_256(lo_tbl, hi_tbl, m0f, zero, d)) as u32 };
        let pm64 = |a: __m256i, b: __m256i| avx2_op!((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, a)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, b)) as u32 as u64) << 32));
        let load_main = |cb: &mut usize, skip_bit0: u64| {
            let (lo, hi) = avx2_ctl_main_window_offsets(*cb);
            let mut vm = ((cm_v(load32(lo)) as u64) | ((cm_v(load32(hi)) as u64) << 32)) & !skip_bit0;
            if vm == 0 {
                *cb += 64;
                while avx2_ctl_fast_skip_in_bounds(safe_end, *cb) {
                    let [o0, o1, o2, o3] = avx2_ctl_fast_skip_offsets(*cb);
                    let (p0, p1, p2, p3, has_ctl) = avx2_op!({
                        let (p0, p1, p2, p3) = (_mm256_add_epi8(load32(o0), v1), _mm256_add_epi8(load32(o1), v1), _mm256_add_epi8(load32(o2), v1), _mm256_add_epi8(load32(o3), v1));
                        let any = _mm256_cmpgt_epi8(v33, _mm256_min_epi8(_mm256_min_epi8(p0, p1), _mm256_min_epi8(p2, p3)));
                        (p0, p1, p2, p3, _mm256_testz_si256(any, any) == 0)
                    });
                    if has_ctl {
                        vm = pm64(p0, p1);
                        if vm == 0 {
                            *cb += 64;
                            vm = pm64(p2, p3);
                        }
                        break;
                    }
                    *cb += 128;
                }
                if vm == 0 {
                    return None;
                }
            }
            Some((vm, ()))
        };
        let main_nlen = |_: &(), _: usize, ls: usize| nm_v(load32(ls)).trailing_zeros() as usize;
        let load_tail = |cb: usize, skip_bit0: u64| match avx2_ctl_tail_plan(total, cb) {
            Avx2CtlTailPlan::Full64 { lo, hi } => (((cm_v(load32(lo)) as u64) | ((cm_v(load32(hi)) as u64) << 32)) & !skip_bit0, false, ()),
            Avx2CtlTailPlan::Tail32 { off, rshift } => (((cm_v(load32(off)) >> rshift) as u64) & !skip_bit0, true, ()),
            Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => (((cm_v(load32(lo)) as u64) | ((cm_v(load32(hi)) as u64) << lshift)) & !skip_bit0, true, ()),
        };
        let tail_nlen = |_: &(), _: usize, ls: usize| {
            let (off, rshift) = hdr_tail_window_32(total, ls);
            (nm_v(load32(off)) >> rshift).trailing_zeros() as usize
        };
        // SAFETY: Caller guarantees `32 <= total <= MAX_TOTAL`, `hs < total`, and `hstart <= hcur <= hend` is valid for writes.
        unsafe { parse_headers_ctl_64_loop::<H, STOP_ON_EMPTY, HOOK, ()>(buf, (hs, safe_end), (hstart, hcur, hend), (sec_mask, idx), (load_main, main_nlen), (load_tail, tail_nlen)) }
    }
    cfg_not_static_avx512! {
        def_avx2_fn!(inline_always pub(crate) unsafe fn parse_headers_avx2_ctl_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H) -> Result<(usize, usize), (usize, usize)> {
            // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
            unsafe { parse_headers_avx2_ctl_core::<H, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hend, 0, None).map(|(e, c, _)| (e, c)).map_err(|(ls, w, _)| (ls, w)) }
        });
    }
}
#[cfg(target_arch = "x86_64")]
pub use x86_64_ctl::*;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! parse_request_line_avx2_body {
    ($lbl:lifetime, $fused:expr, $buf:expr) => {
        $lbl: {
            let buf = $buf;
            let (ms, ps, meta) = match crate::span::request_line_prefix_meta::<$fused>(buf, 0) {
                Ok(v) => v,
                Err(e) => break $lbl Err(e),
            };
            let mut path_ok = $fused;
            let pe = match path_scan_avx2_32::<$fused>(buf, ps, &mut path_ok) {
                PathScan::Space(p) if p > ps => p,
                PathScan::Eof => break $lbl Err(Error::Incomplete),
                _ => break $lbl Err(Error::Invalid),
            };
            finish_request_line_simd::<$fused>(buf, ms, ps, pe, meta, path_ok)
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
pub(crate) fn parse_req_method_slow(w8: u64) -> Option<usize> {
    crate::span::match_known_method_u64(w8).and_then(|(m, _, tag)| (!matches!(tag, HeadMeta::METHOD_TRACE | HeadMeta::METHOD_CONNECT)).then_some(m))
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[inline(always)]
pub(crate) unsafe fn parse_get_root_line(ptr: *const u8) -> Option<u8> {
    // SAFETY: Caller guarantees `total >= 16`.
    unsafe {
        let q1 = read_unaligned_ptr::<u64>(ptr, 8).to_le();
        (((q1 ^ u64::from_le_bytes(*b"TP/1.0\r\n")) & !(1u64 << 40)) == 0).then_some(((q1 >> 40) & 1) as u8)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
def_avx2_fn!(inline pub(crate) unsafe fn parse_req_line_native_core<const SECURE: bool>(ptr: *const u8, total: usize) -> Option<(usize, usize, u8)> {
    // SAFETY: Caller guarantees `total >= 32` and `ptr` is valid for `total` bytes.
    let q0 = unsafe { read_unaligned_ptr::<u64>(ptr, 0) }.to_le();
    if q0 == u64::from_le_bytes(*b"GET / HT") {
        // SAFETY: `total >= 32 >= 16`.
        return Some((3usize, 5usize, unsafe { parse_get_root_line(ptr)? }));
    }
    let w0 = q0 as u32;
    let mlen = if w0 == u32::from_le_bytes(*b"GET ") { 3usize } else { parse_req_method_slow(q0)? };
    let ps = mlen + 1;
    // SAFETY: `ps <= 8` and `total >= 32`, so `ps + 8 <= total`.
    let pw0 = unsafe { core::ptr::read_unaligned(ptr.add(ps) as *const u64) }.to_le();
    if SECURE && (pw0 as u8) != b'/' {
        return None;
    }
    let pstop = path_stop_mask(pw0);
    let pe = if pstop != 0 {
        let plen = (pstop.trailing_zeros() as usize) >> 3;
        if !SECURE && plen == 0 {
            return None;
        }
        if SECURE && plen > 1 {
            let mask = !0u64 >> ((8 - plen) << 3);
            let w = (pw0 & mask) | (0x6161_6161_6161_6161 & !mask);
            // SAFETY: `ptr` is valid for `total` bytes.
            if ((pw0 >> 8) as u8) == b'/' || (marbhttp_header_secure::uri::_swar_bad_pchar8(w) != 0 && !marbhttp_header_secure::uri::_origin_target_fast(unsafe { core::slice::from_raw_parts(ptr, total) }, ps, plen)) {
                return None;
            }
        }
        ps + plen
    } else if SECURE {
        if ((pw0 >> 8) as u8) == b'/' {
            return None;
        }
        // SAFETY: AVX2 verified by caller.
        let ((v_off, v_lim), (lo_t, hi_t, m0f, z), v_pct) = unsafe { ((_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8)), nibble_lut_init!(256 PCHAR_LO_T), _mm256_set1_epi8(b'%' as i8)) };
        let mut q = ps;
        loop {
            if q + 32 > total {
                return None;
            }
            // SAFETY: `q + 32 <= total` and AVX2 verified by caller.
            let (d, sm, bad_v) = unsafe {
                let d = _mm256_loadu_si256(ptr.add(q).cast());
                (d, _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32, nibble_lut_bad_256(lo_t, hi_t, m0f, z, d))
            };
            if sm != 0 {
                let off = sm.trailing_zeros() as usize;
                if off > 0 {
                    let bm = (avx2_op!(_mm256_movemask_epi8(bad_v)) as u32) & ((1u32 << off) - 1);
                    if bm != 0 {
                        // SAFETY: `q + off <= total`.
                        let sl = unsafe { core::slice::from_raw_parts(ptr, q + off) };
                        let pct_m = avx2_op!(_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, v_pct))) as u32;
                        uri_range::check_uri_pq_masks(sl, q, u64::from(bm), u64::from(pct_m), 0)?;
                    }
                }
                break q + off;
            }
            if avx2_op!(_mm256_testz_si256(bad_v, bad_v)) == 0 {
                // SAFETY: `ptr` is valid for `total` bytes.
                let sl = unsafe { core::slice::from_raw_parts(ptr, total) };
                let (bm, pct_m) = avx2_op!((_mm256_movemask_epi8(bad_v) as u32, _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, v_pct)) as u32));
                uri_range::check_uri_pq_masks(sl, q, u64::from(bm), u64::from(pct_m), 0)?;
            }
            q += 32;
        }
    } else {
        // SAFETY: AVX2+BMI1+BMI2 verified by caller and `ps + 8 <= total`.
        unsafe { scan_path_stop_avx2(ptr, ps + 8, total)? }
    };
    // SAFETY: `ptr` is valid for `total` bytes.
    Some((mlen, pe, unsafe { parse_http1_ver_crlf(ptr, pe, total)? }))
});
#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2_only {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
    use super::*;
    def_avx2_fn!(inline pub(crate) unsafe fn parse_resp_line_native_avx2(ptr: *const u8, total: usize) -> Option<(u8, u16, Span, usize)> {
        // SAFETY: Caller guarantees `total >= 17` and `ptr` is valid for `total` bytes.
        let (w8, b8, w9) = unsafe { (read_unaligned_ptr::<u64>(ptr, 0).to_le(), *ptr.add(8), read_unaligned_ptr::<u64>(ptr, 9).to_le()) };
        if (((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(b8 ^ b' ')) != 0 {
            return None;
        }
        let ver = ((w8 >> 56) & 1) as u8;
        if w9 == u64::from_le_bytes(*b"200 OK\r\n") {
            return Some((ver, 200, Span { off: 13, len: 2 }, 17));
        }
        // SAFETY: `total >= 17`, so offsets `9..17` are in bounds.
        let (b9, b10, b11, b12, w13) = unsafe { (*ptr.add(9), *ptr.add(10), *ptr.add(11), *ptr.add(12), read_unaligned_ptr::<u32>(ptr, 13).to_le()) };
        let code = (b12 == b' ').then(|| crate::span::parse_status_code_3(b9, b10, b11)).flatten()?;
        if w13 == u32::from_le_bytes(*b"OK\r\n") {
            return Some((ver, code, Span { off: 13, len: 2 }, 17));
        }
        let (v96, vm34) = avx2_op!((_mm_set1_epi8(96), _mm_set1_epi8(-34)));
        let mut p = 13usize;
        while p + 16 <= total {
            // SAFETY: `p + 16 <= total` and SSE2 is baseline on x86_64.
            let bad = unsafe { _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(_mm_loadu_si128(ptr.add(p).cast()), v96), vm34)) as u32 };
            if bad != 0 {
                let eol = p + bad.trailing_zeros() as usize;
                // SAFETY: `eol + 2 < total`, so `eol + 2 <= total`.
                return (eol + 2 < total && unsafe { read_unaligned_ptr::<u16>(ptr, eol) }.to_le() == u16::from_le_bytes(*b"\r\n")).then_some((ver, code, Span { off: 13, len: (eol - 13) as u32 }, eol + 2));
            }
            p += 16;
        }
        while p + 2 < total {
            // SAFETY: `p + 2 < total`.
            let b = unsafe { *ptr.add(p) };
            if b == b'\r' {
                // SAFETY: `p + 1 < total`.
                return (unsafe { *ptr.add(p + 1) } == b'\n').then_some((ver, code, Span { off: 13, len: (p - 13) as u32 }, p + 2));
            }
            if !(0x20..0x7f).contains(&b) {
                return None;
            }
            p += 1;
        }
        None
    });
    /// Fast-path validation for a port-less, non-IPv4 reg-name `Host` using precomputed character masks.
    #[inline(always)]
    pub(crate) fn host_valid_simple_masks(buf: &[u8], off: usize, host_len: usize, bad_mask: u32, dot_mask: u32) -> bool {
        if bad_mask != 0 || host_len == 0 || host_len > 32 || ((dot_mask & 1) | (dot_mask & (dot_mask >> 1)) | (dot_mask >> (host_len - 1))) != 0 {
            return false;
        }
        let last_label_off = if dot_mask == 0 { 0 } else { 32 - dot_mask.leading_zeros() as usize };
        buf.get(off + last_label_off).is_some_and(|&b| !b.is_ascii_digit())
    }
    def_avx2_fn!(inline unsafe fn host_masks_from_v0(buf: &[u8], hs: usize, host_len: usize, v0: __m256i) -> (bool, u32, u32) {
        // SAFETY: Caller verified AVX2.
        let (raw_bad, raw_dots) = unsafe { host_char_masks_256(v0) };
        let len_mask = (1u32 << host_len) - 1;
        let (bad_mask, dot_mask) = ((raw_bad >> 6) & len_mask, (raw_dots >> 6) & len_mask);
        (host_valid_simple_masks(buf, hs + 6, host_len, bad_mask, dot_mask), bad_mask, dot_mask)
    });
    def_avx2_fn!(inline unsafe fn host_valid_from_v0(buf: &[u8], hs: usize, host_len: usize, v0: __m256i) -> bool {
        // SAFETY: Caller verified AVX2.
        let (simple, bad_mask, dot_mask) = unsafe { host_masks_from_v0(buf, hs, host_len, v0) };
        simple || host_valid_from_masks(buf, hs + 6, host_len, bad_mask, dot_mask)
    });
    cfg_not_static_avx512! {
        def_avx2_fn!(never pub(crate) unsafe fn parse_request_secure_native_long(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
            let (hs, cap, hstart, ptr) = (pe + 11, headers.len(), headers.as_mut_ptr().cast::<Header>(), pre.as_ptr());
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= pre.len() <= MAX_TOTAL`; `pe + 11 < pre.len()`.
            let (host0_valid, res) = unsafe {
                let (scan_hs, hcur, init_sec, host0_valid) = sec_native_host0_prefix_core(
                    pre, hstart, (hs, cap, 32, 29),
                    |_hw| { let v0 = _mm256_loadu_si256(ptr.add(hs).cast()); (ctl_mask_256!(v0, _mm256_set1_epi8(1), _mm256_set1_epi8(33)).trailing_zeros() as usize, v0) },
                    |v0, host_len| host_masks_from_v0(pre, hs, host_len, v0),
                );
                let res = parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, scan_hs, hstart, hcur, hstart.add(cap), init_sec, None);
                (host0_valid, res)
            };
            finish_secure_native_req_ctl(pre, headers, count, (mlen, pe, ver, host0_valid), res)
        });
    }
    def_avx2_fn!(inline_always pub(crate) unsafe fn try_parse_req_1hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> bool {
        let host_len = total - hs - 10;
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `11 <= total - hs <= 32`, and `hstart` is valid for 1 write.
        let hw = unsafe { read_unaligned_ptr::<u64>(ptr, hs).to_le() };
        let ok = if SECURE {
            // SAFETY: `total >= 32` keeps `total - 4` in bounds for an unaligned `u32` read.
            if !is_host_colon_sp(hw) || unsafe { read_unaligned_ptr::<u32>(ptr, total - 4).to_le() } != u32::from_le_bytes(*b"\r\n\r\n") {
                return false;
            }
            let (bad_mask, dot_mask) = match avx2_native_req_plan(total, hs) {
                Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                    // SAFETY: `avx2_native_req_plan` guarantees `load_off + 16 <= total` and AVX2 is enabled.
                    let (b, d) = unsafe { host_char_masks_128(_mm_loadu_si128(ptr.add(load_off).cast())) };
                    (b >> rshift, d >> rshift)
                }
                Avx2NativeReqPlan::OneHdrWide { load_off, host_rshift, .. } => {
                    // SAFETY: `avx2_native_req_plan` guarantees `load_off + 32 <= total` and AVX2 is enabled.
                    let ((b, d), m) = (unsafe { host_char_masks_256(_mm256_loadu_si256(ptr.add(load_off).cast())) }, (1u32 << host_len) - 1);
                    ((b >> host_rshift) & m, (d >> host_rshift) & m)
                }
                _ => return false,
            };
            // SAFETY: Caller guarantees `ptr` is valid for `total` bytes.
            let buf = unsafe { core::slice::from_raw_parts(ptr, total) };
            host_valid_simple_masks(buf, hs + 6, host_len, bad_mask, dot_mask) || host_valid_from_masks(buf, hs + 6, host_len, bad_mask, dot_mask)
        } else {
            if host_colon_sp_diff(hw) != 0 || ((hw >> 48) as u8) == b' ' {
                return false;
            }
            // SAFETY: `total >= 32` keeps `total - 8` in bounds for an unaligned `u64` read.
            let tail8 = unsafe { read_unaligned_ptr::<u64>(ptr, total - 8).to_le() };
            if (tail8 >> 32) as u32 != u32::from_le_bytes(*b"\r\n\r\n") || ((tail8 >> 24) as u8) == b' ' {
                return false;
            }
            match avx2_native_req_plan(total, hs) {
                Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                    // SAFETY: `avx2_native_req_plan` guarantees `load_off + 16 <= total` and AVX2 is enabled.
                    unsafe { ((_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(_mm_loadu_si128(ptr.add(load_off).cast()), _mm_set1_epi8(1)))) as u32) >> rshift) == 0 }
                }
                Avx2NativeReqPlan::OneHdrWide { load_off, ctl_rshift, tail_shift, .. } => {
                    // SAFETY: `avx2_native_req_plan` guarantees `load_off + 32 <= total` and AVX2 is enabled.
                    unsafe { ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(load_off).cast()), _mm256_set1_epi8(1), _mm256_set1_epi8(33)) >> ctl_rshift) ^ (0xFu32 << tail_shift)) == 0 }
                }
                _ => return false,
            }
        };
        if ok {
            // SAFETY: Caller guarantees `hstart` is valid for 1 write and `hs..total - 4` is in bounds.
            unsafe { H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4) };
        }
        ok
    });
    /// # Safety
    /// Caller must ensure `ls + n + 2 < eol` implies `ls + n + 2 < total` and `ptr` is valid up to `eol`.
    #[inline(always)]
    unsafe fn check_hdr_tail_colon(ptr: *const u8, ls: usize, n: usize, eol: usize) -> Option<usize> {
        let cp = ls + n;
        // SAFETY: `cp + 2 < eol` bounds the unaligned `u16` at `cp` and byte at `cp + 2`.
        unsafe { (n.wrapping_sub(1) < 31 && cp + 2 < eol && read_unaligned_ptr::<u16>(ptr, cp).to_le() == u16::from_le_bytes(*b": ") && *ptr.add(cp + 2) != b' ').then_some(cp) }
    }
    def_avx2_fn!(inline_always unsafe fn parse_single_hdr_tail_avx2<'b, H: HeaderOut<'b>>(ptr: *const u8, total: usize, ls: usize, eol: usize, dst: *mut H) -> Option<usize> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total`, `ls < eol <= total`, and `dst` is valid for 1 write.
        let m = unsafe {
            if ls + 16 <= total {
                let (lo, hi) = (_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()), _mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
                _mm_movemask_epi8(nibble_lut_bad_128(lo, hi, _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_loadu_si128(ptr.add(ls).cast()))) as u32
            } else {
                0
            }
        };
        let n = if m != 0 {
            m
        } else {
            let (off, sh) = hdr_tail_window_32(total, ls);
            // SAFETY: `hdr_tail_window_32` guarantees `off + 32 <= total` and `sh < 32`.
            unsafe { alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off).cast())) >> sh }
        }
        .trailing_zeros() as usize;
        // SAFETY: `ls < eol <= total` and `dst` is valid for 1 write.
        let cp = unsafe { check_hdr_tail_colon(ptr, ls, n, eol)? };
        // SAFETY: `dst` is valid for 1 write and `ls..cp`, `cp + 2..eol` are in bounds.
        unsafe { H::write_at(dst, ptr, ls, cp, cp + 2, eol) };
        Some(n)
    });
    def_avx2_fn!(inline_always unsafe fn finish_req_2hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(
        ptr: *const u8, total: usize, hs: usize, eol0: usize, eol1: usize, v0: __m256i, hstart: *mut H,
    ) -> Option<(u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total`, `hs + 6 <= eol0`, `eol0 + 2 < eol1 <= total`, and `hstart` valid for 2 writes.
        unsafe {
            let ls1 = eol0 + 2;
            let n1 = parse_single_hdr_tail_avx2(ptr, total, ls1, eol1, hstart.add(1))?;
            H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
            let (sec_mask, host_valid) = if SECURE {
                (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1), host_valid_from_v0(core::slice::from_raw_parts(ptr, total), hs, eol0 - hs - 6, v0))
            } else {
                (0, false)
            };
            Some((sec_mask, host_valid))
        }
    });
    def_avx2_fn!(inline_always pub(crate) unsafe fn try_parse_req_2hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> Option<(u64, bool)> {
        let Avx2NativeReqPlan::TwoHdr { lo_off, hi_off, hi_lshift, tail_shift } = avx2_native_req_plan(total, hs) else {
            return None;
        };
        let rem = total - hs;
        // SAFETY: Caller verified AVX2+BMI1+BMI2 and `33 <= rem <= 64`, so `lo_off + 32 <= total` and `hi_off + 32 <= total`.
        let (v0, m0, m1) = unsafe {
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            (v0, ctl_mask_256!(v0, v1, v33), ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33))
        };
        let ctl = (m0 as u64) | ((m1 as u64) << hi_lshift);
        let b0 = m0.trailing_zeros() as usize;
        if ctl == ((3u64 << b0) | (0xFu64 << tail_shift)) && m0 != 0 && b0.wrapping_sub(7) <= rem - 13 {
            let (eol0, eol1) = (hs + b0, total - 4);
            // SAFETY: `b0 >= 7` and `hs + b0 + 3 <= total`, `total >= 32`, keeping all unaligned reads in bounds.
            let (hw, e0w, tail8) = unsafe { (read_unaligned_ptr::<u64>(ptr, hs).to_le(), read_unaligned_ptr::<u32>(ptr, eol0 - 1).to_le(), read_unaligned_ptr::<u64>(ptr, total - 8).to_le()) };
            let bad_lit = host_colon_sp_diff(hw) | ((tail8 >> 32) ^ u64::from(u32::from_le_bytes(*b"\r\n\r\n"))) | u64::from(((e0w >> 8) as u16) ^ u16::from_le_bytes(*b"\r\n"));
            if bad_lit == 0 && ((hw >> 48) as u8) != b' ' && (e0w as u8) != b' ' && ((tail8 >> 24) as u8) != b' ' {
                // SAFETY: `eol0 + 2 < eol1 <= total` and `hstart` is valid for 2 writes.
                return unsafe { finish_req_2hdr_avx2::<H, SECURE>(ptr, total, hs, eol0, eol1, v0, hstart) };
            }
        }
        None
    });
    def_avx2_fn!(inline pub(crate) unsafe fn try_parse_req_3hdr_med_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut Header) -> Option<(u64, bool)> {
        let Avx2NativeReqPlan::ThreeHdrMed { lo_off, mid_off, hi_off, tail_rshift, tail_shift } = avx2_native_req_plan(total, hs) else {
            return None;
        };
        let rem0 = total - hs;
        // SAFETY: Caller verified AVX2+BMI1+BMI2 and `avx2_native_req_plan` ensures `lo_off/mid_off/hi_off + 32 <= total`.
        let (v0, m0, m1, m2) = unsafe {
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            let m0 = ctl_mask_256!(v0, v1, v33) as u64;
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(mid_off).cast()), v1, v33) as u64;
            let m2 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33);
            (v0, m0, m1, m2)
        };
        let (ctl0, ctl_tail) = (m0 | (m1 << 32), m2 >> tail_rshift);
        let b0 = ctl0.trailing_zeros() as usize;
        let b1 = (ctl0 & !(3u64.wrapping_shl(b0 as u32))).trailing_zeros() as usize;
        if !((7..62).contains(&b0) && b1 > b0 + 4 && b1 + 6 <= rem0 && b1 < 62 && ctl0 == ((3u64 << b0) | (3u64 << b1)) && ctl_tail == (0xFu32 << tail_shift)) {
            return None;
        }
        let (eol0, eol1, eol2) = (hs + b0, hs + b1, total - 4);
        // SAFETY: `b0 >= 7`, `b1 + 6 <= rem0`, `total >= 68`, so all unaligned reads are in bounds.
        let (hw, bad_lit, no_trail_sp) = unsafe {
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            let bad_lit = host_colon_sp_diff(hw)
                | u64::from(read_unaligned_ptr::<u16>(ptr, eol0).to_le() ^ u16::from_le_bytes(*b"\r\n"))
                | u64::from(read_unaligned_ptr::<u16>(ptr, eol1).to_le() ^ u16::from_le_bytes(*b"\r\n"))
                | u64::from(read_unaligned_ptr::<u32>(ptr, eol2).to_le() ^ u32::from_le_bytes(*b"\r\n\r\n"));
            (hw, bad_lit, *ptr.add(eol0 - 1) != b' ' && *ptr.add(eol1 - 1) != b' ' && *ptr.add(eol2 - 1) != b' ')
        };
        if bad_lit != 0 || ((hw >> 48) as u8) == b' ' || !no_trail_sp {
            return None;
        }
        let (ls1, ls2) = (eol0 + 2, eol1 + 2);
        let (n1, n2) = if ls2 + 16 <= total {
            // SAFETY: `ls1 < ls2` and `ls2 + 16 <= total`; SSE2 is baseline on x86_64.
            let (m1, m2) = unsafe {
                let (m0f, zero, lo_tbl, hi_tbl) =
                    (_mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()), _mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
                let m1 = _mm_movemask_epi8(nibble_lut_bad_128(lo_tbl, hi_tbl, m0f, zero, _mm_loadu_si128(ptr.add(ls1).cast()))) as u32;
                let m2 = _mm_movemask_epi8(nibble_lut_bad_128(lo_tbl, hi_tbl, m0f, zero, _mm_loadu_si128(ptr.add(ls2).cast()))) as u32;
                (m1, m2)
            };
            if m1 == 0 || m2 == 0 {
                return None;
            }
            (m1.trailing_zeros() as usize, m2.trailing_zeros() as usize)
        } else {
            let ((off1, sh1), (off2, sh2)) = (hdr_tail_window_32(total, ls1), hdr_tail_window_32(total, ls2));
            // SAFETY: `hdr_tail_window_32` guarantees `off1 + 32 <= total` and `off2 + 32 <= total`; AVX2 verified by caller.
            unsafe {
                (
                    (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize,
                    (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off2).cast())) >> sh2).trailing_zeros() as usize,
                )
            }
        };
        // SAFETY: `ls1 < eol1 < ls2 < eol2 < total`.
        if let Some(cp1) = unsafe { check_hdr_tail_colon(ptr, ls1, n1, eol1) }
            && let Some(cp2) = unsafe { check_hdr_tail_colon(ptr, ls2, n2, eol2) }
        {
            let (host_len, vs1, vs2) = (b0 - 6, cp1 + 2, cp2 + 2);
            // SAFETY: Caller guarantees `hstart` is valid for 3 writes.
            unsafe {
                write_header_len(hstart, hs, 4, hs + 6, host_len);
                write_header_len(hstart.add(1), ls1, n1, vs1, eol1 - vs1);
                write_header_len(hstart.add(2), ls2, n2, vs2, eol2 - vs2);
            }
            let (sec_mask, host_valid) = if SECURE {
                // SAFETY: `ls1 < ls2 < total` and `ptr` is valid for `total` bytes.
                let (b1_first, b2_first, hv) = unsafe { (*ptr.add(ls1), *ptr.add(ls2), b0 <= 32 && host_valid_from_v0(core::slice::from_raw_parts(ptr, total), hs, host_len, v0)) };
                (1u64 | (u64::from(sec_first_hit::<false>(n1, b1_first)) << 1) | (u64::from(sec_first_hit::<false>(n2, b2_first)) << 2), hv)
            } else {
                (0, false)
            };
            return Some((sec_mask, host_valid));
        }
        None
    });
    cfg_not_static_avx512! {
        def_avx2_fn!(inline pub(crate) unsafe fn parse_request_secure_native_avx2_mode(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller.
            unsafe { parse_req_secure_native_core(pre, headers, try_short, |pre, headers, mlen, pe, ver, _hs, _hstart| parse_request_secure_native_long(pre, headers, count, mlen, pe, ver)) }
        });
        def_native_mode_pair!(
            @mode def_avx2_fn, inline, inline, pub(crate) parse_request_secure_native_avx2, parse_request_secure_native_avx2_batch, parse_request_secure_native_avx2_mode,
            (pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize), (u64, u64)
        );
    }
    def_avx2_fn!(inline pub(crate) unsafe fn try_parse_resp_1hdr_avx2_core<const SECURE: bool, const BATCH: bool>(
        ptr: *const u8, total: usize, hstart: *mut Header,
    ) -> Option<(usize, u8, u16, Span, u64)> {
        // SAFETY: Caller verified `total >= 32` and `ptr` is valid for `total` bytes.
        let (w8, b8, w4) = unsafe { (read_unaligned_ptr::<u64>(ptr, 0).to_le(), *ptr.add(8), read_unaligned_ptr::<u32>(ptr, 9).to_le()) };
        let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(b8 ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
        let code = (pre_bad == 0).then(|| crate::span::parse_status_code_3(w4 as u8, (w4 >> 8) as u8, (w4 >> 16) as u8)).flatten()?;
        let (c1, c33) = avx2_op!((_mm256_set1_epi8(1), _mm256_set1_epi8(33)));
        let m32 = |off: usize| {
            // SAFETY: Caller/branch guarantees `off + 32 <= total`.
            unsafe { ctl_mask_256!(_mm256_loadu_si256(ptr.add(off).cast()), c1, c33) as u64 }
        };
        let (b0, eol1) = if BATCH && total > 76 {
            let ctl = m32(12) | (m32(44) << 32);
            let b0 = ctl.trailing_zeros() as usize;
            let rest = ctl & !(3u64 << (b0 & 63));
            let b1 = rest.trailing_zeros() as usize;
            if !(1..=30).contains(&b0) || !(b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF) {
                return None;
            }
            (b0, 12 + b1)
        } else {
            let rem12 = total - 12;
            let ctl_all = if total >= 44 { m32(12) | (m32(total - 32) << (total - 44)) } else { m32(total - 32) >> (44 - total) };
            let b0 = ctl_all.trailing_zeros() as usize;
            if !(b0 >= 1 && b0 + 7 <= rem12 && ctl_all == ((3u64 << b0) | (0xFu64 << (rem12 - 4)))) {
                return None;
            }
            (b0, total - 4)
        };
        let hs = 14 + b0;
        // SAFETY: `12 + b0 + 2 <= eol1` and `eol1 + 4 <= total`.
        let bad_crlf = unsafe {
            read_unaligned_ptr::<u16>(ptr, 12 + b0).to_le() != u16::from_le_bytes(*b"\r\n")
                || read_unaligned_ptr::<u32>(ptr, eol1).to_le() != u32::from_le_bytes(*b"\r\n\r\n")
                || *ptr.add(eol1 - 1) == b' '
        };
        if bad_crlf || (SECURE && code.wrapping_sub(100) >= 500) {
            return None;
        }
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `total >= 32`, `hs < eol1 < total`, and `hstart` is valid for 1 write.
        let n0 = unsafe { parse_single_hdr_tail_avx2(ptr, total, hs, eol1, hstart)? };
        // SAFETY: `hs < eol1 < total`.
        let sec = if SECURE { u64::from(sec_first_hit::<true>(n0, unsafe { *ptr.add(hs) })) } else { 0 };
        Some((eol1 + 4, ((w8 >> 56) & 1) as u8, code, Span { off: 13, len: (b0 - 1) as u32 }, sec))
    });
    cfg_not_static_avx512! {
        def_native_mode_pair!(resp_sec def_avx2_fn, never, inline, parse_response_secure_native_avx2, parse_response_secure_native_avx2_batch, parse_headers_avx2_ctl_core);
        def_avx2_fn!(inline pub unsafe fn parse_request_native_med(b: &[u8], o: &mut RequestHead, headers: &mut [MaybeUninit<Header>], mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            let prev = o.count.min(headers.len());
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`; `68 <= b.len() - (pe + 11) <= 96`; `headers.len() >= 3`.
            if unsafe { try_parse_req_3hdr_med_avx2::<false>(b.as_ptr(), b.len(), pe + 11, headers.as_mut_ptr().cast::<Header>()) }.is_some() {
                finish_native_req(o, headers, mlen, pe, ver, prev, 3);
                return Ok(b.len());
            }
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`.
            unsafe { parse_request_native_long(b, o, headers, mlen, pe, ver) }
        });
    }
    def_avx2_fn!(inline pub(crate) unsafe fn try_parse_req_short_batch_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(
        ptr: *const u8, total: usize, hs: usize, cap: usize, hstart: *mut H,
    ) -> Option<(usize, usize, u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `total - hs > 64`, and `hstart` is valid for `cap` writes.
        unsafe {
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            if cap < 1 || !is_host_colon_sp(hw) || ((hw >> 48) as u8) == b' ' {
                return None;
            }
            let (v1, v33, v0) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33), _mm256_loadu_si256(ptr.add(hs).cast()));
            let ctl = (ctl_mask_256!(v0, v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs + 32).cast()), v1, v33) as u64) << 32);
            let b0 = ctl.trailing_zeros() as usize;
            let eol0 = hs + b0;
            if !(7..=60).contains(&b0) || *ptr.add(eol0 - 1) == b' ' {
                return None;
            }
            if ((ctl >> b0) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, eol0).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                if SECURE && (b0 > 32 || !host_valid_from_v0(core::slice::from_raw_parts(ptr, total), hs, b0 - 6, v0)) {
                    return None;
                }
                H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                return Some((eol0 + 4, 1, 1u64, SECURE));
            }
            if cap >= 2 && b0 <= 32 && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n") {
                let rest = ctl & !(3u64 << b0);
                let b1 = rest.trailing_zeros() as usize;
                let eol1 = hs + b1;
                if b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, eol1).to_le() == u32::from_le_bytes(*b"\r\n\r\n") && *ptr.add(eol1 - 1) != b' ' {
                    return finish_req_2hdr_avx2::<H, SECURE>(ptr, total, hs, eol0, eol1, v0, hstart).map(|(sm, hv)| (eol1 + 4, 2, sm, hv));
                }
            }
            None
        }
    });
    def_avx2_fn!(inline_always pub(crate) unsafe fn try_parse_req_short_native<'b, H: HeaderOut<'b>>(ptr: *const u8, msg_total: usize, hs: usize, cap: usize, hstart: *mut H) -> Option<usize> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= msg_total <= MAX_TOTAL`, and `hstart` valid for `cap` writes.
        unsafe {
            match msg_total - hs {
                11..=32 if cap >= 1 => try_parse_req_1hdr_avx2::<H, false>(ptr, msg_total, hs, hstart).then_some(1),
                33..=64 if cap >= 2 => try_parse_req_2hdr_avx2::<H, false>(ptr, msg_total, hs, hstart).map(|_| 2),
                _ => None,
            }
        }
    });
    cfg_not_static_avx512! {
        def_avx2_fn!(never pub(crate) unsafe fn parse_request_native_long(b: &[u8], o: &mut RequestHead, headers: &mut [MaybeUninit<Header>], mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            let (hs, cap, prev, hstart) = (pe + 11, headers.len(), o.count.min(headers.len()), headers.as_mut_ptr().cast::<Header>());
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `pe + 11 < total`.
            let res = unsafe { parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(cap)) };
            finish_native_req_ctl(b, o, headers, (mlen, pe, ver, prev), res)
        });
        def_native_mode_pair!(
            req def_avx2_fn, inline, inline, pub parse_request_native_avx2, parse_request_native_avx2_batch,
            |b, o, headers, mlen, pe, ver, _hs, _prev, _hstart, is_med| {
                if is_med {
                    parse_request_native_med(b, o, headers, mlen, pe, ver)
                } else {
                    parse_request_native_long(b, o, headers, mlen, pe, ver)
                }
            }
        );
        def_avx2_fn!(inline pub(crate) unsafe fn parse_response_native_long(b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller.
            unsafe { parse_resp_native_long_core(b, o, headers, |hs, hstart, hend| parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hend)) }
        });
        def_native_mode_pair!(resp def_avx2_fn, always_only, inline, parse_response_native_avx2, parse_response_native_avx2_batch, parse_response_native_long);
    }
    cfg_not_static_avx512! {
        def_x86_compat_pair!(@compat_hdrs def_avx2_fn, never, inline, pub(crate) fn parse_headers_compat_native_avx2, fn parse_headers_avx2_compat, parse_headers_avx2_ctl_core);
        def_x86_compat_pair!(@compat_native def_avx2_fn, pub, fn parse_request_compat_native_avx2_inner, fn parse_response_compat_native_avx2_inner, parse_headers_compat_native_avx2);
        def_resume_pair!(x64 def_avx2_fn, 32, parse_request_resume_fresh_avx2_inner, parse_headers_resume_ctl_avx2_inner, |b, p, hs, he| parse_headers_avx2_ctl_fast::<Header>(b, p, hs, he));
        def_avx2_fn!(inline unsafe fn parse_lazy_head_avx2_batch_one(
            buf: &[u8], off: usize, head: &[u8], lf: __m256i, v14: __m256i, scan_base: &mut usize, scan_mask: &mut u64,
        ) -> Result<(crate::lazy::LazyHead, usize), Error> {
            let (bptr, blen, tot) = (buf.as_ptr(), buf.len(), head.len());
            // SAFETY: Caller verified AVX2+BMI1+BMI2, `off + tot <= blen`, and `tot >= 36`.
            let (ms, ps, ver, hs) = unsafe { parse_lazy_req_line_x86(head, bptr.add(off), tot)? };
            let (abs_hs, abs_lim) = (off + hs, off + tot);
            let (sb0, sm0) = (*scan_base, *scan_mask);
            let mut scan_m = |base: usize, mut m: u64, save: bool| {
                while m != 0 {
                    let at = base + m.trailing_zeros() as usize;
                    m &= m - 1;
                    if at < abs_lim {
                        // SAFETY: `at < abs_lim <= blen`.
                        unsafe {
                            avx2_blank_check!(bptr, abs_lim, at, |e, c| {
                                (*scan_base, *scan_mask) = if save && c < base + 64 { (base, m & !((1u64 << (c - base)) - 1)) } else { (0, 0) };
                                return Some((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: (e - off) as u32 }, c - off));
                            });
                        }
                    }
                }
                None
            };
            let mut bp = abs_hs;
            if sm0 != 0 && abs_hs >= sb0 && abs_hs < sb0 + 64 {
                if let Some(hit) = scan_m(sb0, sm0 & !((1u64 << (abs_hs - sb0)) - 1), true) {
                    return Ok(hit);
                }
                bp = sb0 + 64;
            }
            while bp + 64 <= blen && bp < abs_lim {
                // SAFETY: `bp >= 1` and `bp + 64 <= blen`; AVX2 verified by caller.
                let m64 = unsafe {
                    let (h0, h1) = (avx2_blank_hit32!(bptr, lf, v14, bp), avx2_blank_hit32!(bptr, lf, v14, bp + 32));
                    let any = _mm256_or_si256(h0, h1);
                    if _mm256_testz_si256(any, any) == 0 {
                        (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32)
                    } else {
                        0
                    }
                };
                if m64 != 0
                    && let Some(hit) = scan_m(bp, m64, true)
                {
                    return Ok(hit);
                }
                bp += 64;
            }
            while bp < abs_lim {
                let (at0, skip) = if bp + 32 <= abs_lim { (bp, 0) } else { (abs_lim - 32, bp - (abs_lim - 32)) };
                // SAFETY: `at0 >= 1` and `at0 + 32 <= abs_lim <= blen`; AVX2 verified by caller.
                let m32 = unsafe {
                    let h = avx2_blank_hit32!(bptr, lf, v14, at0);
                    if _mm256_testz_si256(h, h) == 0 { ((_mm256_movemask_epi8(h) as u32) & !((1u32 << (skip & 31)) - 1)) as u64 } else { 0 }
                };
                if m32 != 0
                    && let Some(hit) = scan_m(at0, m32, false)
                {
                    return Ok(hit);
                }
                bp = at0 + 32;
            }
            *scan_mask = 0;
            Err(Error::Incomplete)
        });
        def_avx2_fn!(never pub(crate) unsafe fn parse_lazy_heads_batch_avx2(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: Caller verified AVX2+BMI1+BMI2.
            unsafe {
                let (lf, v14, mut scan_base, mut scan_mask) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), 0usize, 0u64);
                batch_parse_with(buf, out.len(), offsets, |head, idx| {
                    let off = head.as_ptr().offset_from(buf.as_ptr()) as usize;
                    (if head.len() >= 36 { parse_lazy_head_avx2_batch_one(buf, off, head, lf, v14, &mut scan_base, &mut scan_mask) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
                        out[idx] = h;
                        n
                    })
                })
            }
        });
        def_x86_batch_tier_fns!(
            no_lazy parse_requests_batch_avx2, parse_responses_batch_avx2, parse_requests_secure_batch_avx2, parse_responses_secure_batch_avx2,
            parse_request_native_avx2_batch, parse_response_native_avx2_batch, parse_request_secure_native_avx2_batch, parse_response_secure_native_avx2_batch,
            def_avx2_fn
        );
        def_x86_compat_pair!(def_avx2_fn, parse_request_avx2_compat, parse_response_avx2_compat, parse_headers_avx2_compat);
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) use avx2_only::*;

/// # Safety
/// Caller must ensure SSE4.2 is enabled, `written > 0`, `line_start < b.len()`, and `hstart.add(written)..hend` is valid for writes.
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
pub(crate) unsafe fn finish_ctl_or_sse42_tail<const FUSED: bool, const IS_RESP: bool>(
    b: &[u8], line_start: usize, written: usize, sec_mask: u64, hstart: *mut Header, hend: *mut Header,
) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: Caller verified SSE4.2, `written > 0`, `line_start < b.len()`, and `hstart.add(written)..hend` is valid.
    let (end, more, tail_crlf, us_more, tail_sec, tail_ok) = unsafe { sse42_parse_headers_into::<FUSED, IS_RESP>(b, line_start, uninit_headers_from_raw(hstart.add(written), hend)) }?;
    let cnt = written + more;
    if !FUSED {
        return Ok((end, cnt, true, cnt, 0, false));
    }
    let (us_idx, ok) = (if us_more == more { cnt } else { written + us_more }, tail_ok && cnt <= 64);
    Ok((end, cnt, tail_crlf, us_idx, if ok { sec_mask | if written < 64 { tail_sec << written } else { 0 } } else { 0 }, ok))
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_or_sse42_headers_body {
    ($core_fn:ident, $b:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
        if FUSED && $pos >= $b.len() {
            return Err(Error::Incomplete);
        }
        if $pos < $b.len() {
            let r = if !FUSED {
                $core_fn::<Header, true, CTL_HOOK_NONE>($b, $pos, $hstart, $hstart, $hend, 0, None)
            } else if IS_RESP {
                $core_fn::<Header, true, CTL_HOOK_SEC_RESP>($b, $pos, $hstart, $hstart, $hend, 0, None)
            } else {
                $core_fn::<Header, true, CTL_HOOK_SEC_REQ>($b, $pos, $hstart, $hstart, $hend, 0, None)
            };
            match r {
                Ok((end, cnt, sec_mask)) => return Ok((end, cnt, true, cnt, if FUSED { sec_mask } else { 0 }, FUSED && cnt <= 64)),
                Err((line_start, written, sec_mask)) if written > 0 && line_start < $b.len() => {
                    return finish_ctl_or_sse42_tail::<FUSED, IS_RESP>($b, line_start, written, sec_mask, $hstart, $hend);
                }
                Err(_) => {}
            }
        }
        sse42_parse_headers_into::<FUSED, IS_RESP>($b, $pos, uninit_headers_from_raw($hstart, $hend))
    }};
}
def_avx2_fn!(inline fn avx2_ctl_or_sse42_headers[const FUSED: bool, const IS_RESP: bool](b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: AVX2+BMI1+BMI2 (implying SSE4.2) enabled on this function, `32 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        { ctl_or_sse42_headers_body!(parse_headers_avx2_ctl_core, b, pos, hstart, hend) }
        #[cfg(not(target_arch = "x86_64"))]
        sse42_parse_headers_into::<FUSED, IS_RESP>(b, pos, uninit_headers_from_raw(hstart, hend))
    }
});
def_avx512_uri_fn!(full #[inline] ; pub(crate) unsafe fn avx512_ctl_or_sse42_headers<const FUSED: bool, const IS_RESP: bool>(
    b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header,
) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 enabled on this function, `16 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
    unsafe { ctl_or_sse42_headers_body!(parse_headers_avx512_ctl_core, b, pos, hstart, hend) }
});
def_avx2_fn!(noinline fn parse_headers_avx2_at(b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `hstart..hend` is valid for writes.
    unsafe { avx2_ctl_or_sse42_headers::<false, false>(b, pos, hstart, hend) }
});

define_tier_pair! {
    cfg: cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    )),
    tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"),
    assume_avx2: true,
    req: (parse_request_avx2, parse_request_avx2_fused, |b, FUSED| {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
        unsafe { parse_request_line_avx2_body!('rline, FUSED, b) }
    }),
    resp: (parse_response_avx2, parse_response_avx2_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `hs..he` is a valid mutable slice of `Header`.
        unsafe { if t < 32 { swar_parse_headers_into_const(b, p, uninit_headers_from_raw(hs, he)) } else { avx2_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he) } }
    }
}
#[cfg(any())]
pub use {avx2_only::parse_request_native_avx2 as parse_request_native_long, x86_64_ctl::parse_headers_avx2_ctl_core as parse_headers_avx2_ctl_plain_packed};
