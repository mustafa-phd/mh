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
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn scan_path_stop_avx2(ptr: *const u8, mut pos: usize, total: usize) -> Option<usize> {
    // SAFETY: Caller guarantees AVX2 is enabled and `ptr` is valid for `total` bytes.
    unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        while pos + 32 <= total {
            let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(pos).cast()), v_off), v_lim)) as u32;
            if sm != 0 {
                return Some(pos + sm.trailing_zeros() as usize);
            }
            pos += 32;
        }
        None
    }
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_mask_256 {
    ($d:expr, $v1:expr, $v33:expr) => {
        _mm256_movemask_epi8(_mm256_cmpgt_epi8($v33, _mm256_add_epi8($d, $v1))) as u32
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_run_hook {
    ($hook:expr, $ptr:expr, $hstart:expr, $sec_mask:ident, $idx:ident, $ls:expr, $nlen:expr, $slot_ptr:expr) => {
        if $hook == CTL_HOOK_SEC_REQ || $hook == CTL_HOOK_SEC_RESP {
            let first = *$ptr.add($ls);
            let hit = if $hook == CTL_HOOK_SEC_RESP { sec_first_hit::<true>($nlen, first) } else { sec_first_hit::<false>($nlen, first) };
            let slot = $slot_ptr.offset_from($hstart) as u32;
            $sec_mask |= u64::from(hit).wrapping_shl(slot);
        } else if $hook == CTL_HOOK_INDEX
            && let Some(ref mut hi) = $idx
        {
            let slot = $slot_ptr.offset_from($hstart) as usize;
            record_known_header_slot(hi, core::slice::from_raw_parts($ptr.add($ls), $nlen), slot);
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_req_native_body {
    ($b:expr, $o:expr, $n:ident, $batch:expr, | $ptr:ident, $total:ident, $mlen:ident, $pe:ident, $ver:ident, $hs:ident, $prev:ident, $hstart:ident | $med_body:expr, $tail_body:expr) => {{
        let $total = $b.len();
        if !(32..=MAX_TOTAL).contains(&$total) {
            return parse_request_native_fallback_n($b, $o);
        }
        let $ptr = $b.as_ptr();
        let Some(($mlen, $pe, $ver)) = parse_req_line_native_core::<false>($ptr, $total) else {
            return parse_request_native_fallback_n($b, $o);
        };
        let ($hs, $prev, $hstart) = ($pe + 11, $o.count.min($n), $o.headers.as_mut_ptr());
        if let Some(cnt) = try_parse_req_short_native($ptr, $total, $hs, $n, $hstart) {
            finish_native_req_n($o, $mlen, $pe, $ver, $prev, cnt);
            return Ok($total);
        }
        if $batch
            && $total - $hs > 64
            && let Some((end, cnt, _, _)) = try_parse_req_short_batch_avx2::<Header, false>($ptr, $total, $hs, $n, $hstart)
        {
            finish_native_req_n($o, $mlen, $pe, $ver, $prev, cnt);
            return Ok(end);
        }
        if (68..=96).contains(&($total - $hs)) && $n >= 3 {
            $med_body;
        }
        $tail_body
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_lazy_req_line_x86 {
    ($head:expr, $ptr:expr, $tot:expr) => {{
        let (ms, ps, ver, hs) = if let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>($ptr, $tot) {
            let pstart = mlen + 1;
            (Span { off: 0, len: mlen as u32 }, Span { off: pstart as u32, len: (pe - pstart) as u32 }, ver, pe + 11)
        } else {
            parse_lazy_req_line_slow($head)?
        };
        if hs >= $tot {
            return Err(Error::Incomplete);
        }
        (ms, ps, ver, hs)
    }};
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
macro_rules! parse_req_secure_native_body {
    ($pre:expr, $o:expr, $n:ident, $batch:expr, $tail_call:expr) => {{
        let total = $pre.len();
        if !(32..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        let Some((mlen, pe, ver)) = parse_req_line_native_core::<true>(ptr, total) else {
            return (0, 0);
        };
        let (hs, rem, hstart) = (pe + 11, total - (pe + 11), $o.headers.as_mut_ptr());
        if rem <= 32 {
            if rem >= 11 && $n >= 1 && try_parse_req_1hdr_avx2::<Header, true>(ptr, total, hs, hstart) {
                return (pack_secure_req_native(total, 1, mlen, pe, ver, true), 1u64);
            }
            return $tail_call(mlen, pe, ver, hs, hstart);
        }
        if rem <= 64
            && $n >= 2
            && let Some((sec_mask, host_valid)) = try_parse_req_2hdr_avx2::<Header, true>(ptr, total, hs, hstart)
        {
            return (pack_secure_req_native(total, 2, mlen, pe, ver, host_valid), sec_mask);
        }
        if $batch
            && rem > 64
            && let Some((end, cnt, sec_mask, host_valid)) = try_parse_req_short_batch_avx2::<Header, true>(ptr, total, hs, $n, hstart)
        {
            return (pack_secure_req_native(end, cnt, mlen, pe, ver, host_valid), sec_mask);
        }
        if (68..=96).contains(&rem) && $n >= 3 {
            match try_parse_req_3hdr_med_avx2::<true>(ptr, total, hs, hstart) {
                Some(Ok((sec_mask, host_valid))) => return (pack_secure_req_native(total, 3, mlen, pe, ver, host_valid), sec_mask),
                Some(Err(())) => {
                    $o.count = $o.count.min($n).max(3);
                    return (0, 0);
                }
                None => {}
            }
        }
        $tail_call(mlen, pe, ver, hs, hstart)
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_secure_native_body {
    ($pre:expr, $headers:expr, $count:expr, $batch:expr, $ctl_call:expr) => {{
        let (total, cap) = ($pre.len(), $headers.len());
        if !(17..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        if (32..=76).contains(&total)
            && cap >= 1
            && let Some((ver, code, reason, sec_mask)) = try_parse_resp_1hdr_avx2::<true>(ptr, total, $headers.as_mut_ptr())
        {
            return (pack_secure_resp_native(total, 1, code, ver, reason), sec_mask);
        }
        if $batch
            && total > 76
            && cap >= 1
            && let Some((end, ver, code, reason, sec_mask)) = try_parse_resp_1hdr_batch_avx2::<true>(ptr, total, $headers.as_mut_ptr())
        {
            return (pack_secure_resp_native(end, 1, code, ver, reason), sec_mask);
        }
        let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return (0, 0);
        };
        if hs >= total || code.wrapping_sub(100) >= 500 || reason.off > 31 || reason.len > u16::MAX as u32 {
            return (0, 0);
        }
        if hs + 2 <= total && read_unaligned_ptr::<u16>(ptr, hs).to_le() == u16::from_le_bytes(*b"\r\n") {
            return (pack_secure_resp_native(hs + 2, 0, code, ver, reason), 0);
        }
        let (prev, hstart) = ((*$count).min(cap), $headers.as_mut_ptr());
        if total < 32 {
            return match parse_secure_native_bail::<true>($pre, $headers, $count, (hs, 0, 0)) {
                Some((end, cnt, sec_mask)) => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
                None => (0, 0),
            };
        }
        match $ctl_call(hs, hstart, hstart.add(cap)) {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
            Ok((_, written, _)) => {
                *$count = prev.max(written);
                (0, 0)
            }
            Err(bail) => match parse_secure_native_bail::<true>($pre, $headers, $count, bail) {
                Some((end, cnt, sec_mask)) => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
                None => (0, 0),
            },
        }
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_emit_loop {
    (
        $lbl:lifetime, $check_eof:expr, $ptr:expr, $total:expr, $chunk_base:expr, $vm:ident, $crlf:expr,
        $line_start:ident, $hstart:expr, $hcur:ident, $hend:expr, $sec_mask:ident, $stop_on_empty:expr, |$at:ident| $emit:block
    ) => {
        while $vm != 0 {
            let $at = $chunk_base + ($vm.trailing_zeros() as usize);
            if ($check_eof && $at + 1 >= $total) || read_unaligned_ptr::<u16>($ptr, $at).to_le() != $crlf {
                break $lbl;
            }
            $vm &= $vm.wrapping_sub(1);
            $vm &= $vm.wrapping_sub(1);
            if $at == $line_start {
                if $stop_on_empty {
                    return Ok(($at + 2, $hcur.offset_from($hstart) as usize, $sec_mask));
                }
                break $lbl;
            }
            if $hcur == $hend {
                break $lbl;
            }
            $emit
            $hcur = $hcur.add(1);
            $line_start = $at + 2;
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_write_checked_hdr {
    ($lbl:lifetime, $H:ty, $hook:expr, $ptr:expr, $hstart:expr, $hcur:expr, $sec_mask:ident, $idx:ident, $line_start:expr, $at:expr, $nlen:expr, $colon_sp:expr) => {{
        let cp = $line_start + $nlen;
        if $nlen.wrapping_sub(1) >= 31 || cp + 2 >= $at {
            break $lbl;
        }
        let w = read_unaligned_ptr::<u32>($ptr, cp).to_le();
        if ((w & 0xffff) != $colon_sp) | (((w >> 16) as u8) == b' ') | (*$ptr.add($at - 1) == b' ') {
            break $lbl;
        }
        <$H>::write_at($hcur, $ptr, $line_start, cp, cp + 2, $at);
        ctl_run_hook!($hook, $ptr, $hstart, $sec_mask, $idx, $line_start, $nlen, $hcur);
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_req_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, |$hstart:ident, $hs:ident, $m:ident, $p:ident, $ver:ident| $fast:expr) => {{
        let total = $buf.len();
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = $buf.as_ptr();
        let (mlen, pe, $ver) = parse_req_line_native_core::<false>(ptr, total)?;
        let (ps, $hs) = (mlen + 1, pe + 11);
        let $hstart = $headers.as_mut_ptr().cast::<crate::Header<'b>>();
        let $m = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, mlen));
        let $p = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ps), pe - ps));
        $fast;
        Some(parse_headers_compat_native_avx2::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($m, $p, $ver, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, |$hstart:ident, $hs:ident, $ver:ident, $code:ident, $r:ident| $fast:expr) => {{
        let total = $buf.len();
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = $buf.as_ptr();
        let ($ver, $code, reason, $hs) = parse_resp_line_native_avx2(ptr, total)?;
        if $hs >= total {
            return None;
        }
        let $hstart = $headers.as_mut_ptr().cast::<crate::Header<'b>>();
        let $r = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(reason.off as usize), reason.len as usize));
        $fast;
        Some(parse_headers_compat_native_avx2::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($ver, $code, $r, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_native_body {
    ($b:expr, $o:expr, $headers:expr, $batch:expr, $long:expr) => {{
        let (total, cap) = ($b.len(), $headers.len());
        if !(32..=MAX_TOTAL).contains(&total) {
            return parse_response_native_fallback($b, $o, $headers);
        }
        if total <= 76
            && cap >= 1
            && let Some((ver, code, reason, _)) = try_parse_resp_1hdr_avx2::<false>($b.as_ptr(), total, $headers.as_mut_ptr())
        {
            let prev = $o.count.min(cap);
            finish_native_resp($o, $headers, ver, code, reason, prev, 1);
            return Ok(total);
        }
        if $batch
            && total > 76
            && cap >= 1
            && let Some((end, ver, code, reason, _)) = try_parse_resp_1hdr_batch_avx2::<false>($b.as_ptr(), total, $headers.as_mut_ptr())
        {
            let prev = $o.count.min(cap);
            finish_native_resp($o, $headers, ver, code, reason, prev, 1);
            return Ok(end);
        }
        $long
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_x86_batch_tier_fns {
    ($req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $lazy_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $lazy_one:ident, $wrap:ident) => {
        $wrap!(
            pub(crate) unsafe fn $req_fn<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                let mut try_short = true;
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_parse_loop!(buf, out, offsets, |_sl, head, o| {
                        let r = $req_one(head, o, try_short);
                        if let Ok(n) = r {
                            try_short = n <= 96;
                        }
                        r
                    })
                }
            }
        );
        $wrap!(
            pub(crate) unsafe fn $resp_fn<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe { batch_parse_loop!(buf, out, offsets, |_sl, head, o| with_resp_head(o, |h, hdrs| $resp_one(head, h, hdrs))) }
            }
        );
        $wrap!(
            pub(crate) unsafe fn $sreq_fn<const N: usize>(
                buf: &[u8], out: &mut [crate::span::RequestN<N>], outcomes: &mut [Option<crate::span::SecureOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
            ) -> Result<(usize, usize), crate::span::SecureError> {
                let mut try_short = true;
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_secure_loop!(SecureStatus, buf, out, outcomes, offsets, |sl, o| {
                        let ((pre, mh), prev) = (crate::span::secure_native_prefix(sl, cfg), o.count.min(N));
                        let pk = $sreq_one(pre, o, try_short);
                        let res = crate::span::finish_secure_req_native_packed(sl, pre, mh, o, prev, pk, cfg).unwrap_or_else(|| crate::span::parse_request_secure(sl, o, cfg));
                        if let Ok(crate::span::SecureStatus::Complete(ref outc)) = res {
                            try_short = outc.consumed <= 96;
                        }
                        res
                    })
                }
            }
        );
        $wrap!(
            pub(crate) unsafe fn $sresp_fn<const N: usize>(
                buf: &[u8], out: &mut [crate::span::ResponseN<N>], outcomes: &mut [Option<crate::span::SecureResponseOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
            ) -> Result<(usize, usize), crate::span::SecureError> {
                let no_len = !cfg.has_response_leniency();
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_secure_loop!(SecureResponseStatus, buf, out, outcomes, offsets, |sl, o| {
                        if no_len {
                            let ((pre, mh), prev) = (crate::span::secure_native_prefix(sl, cfg), o.count.min(N));
                            let pk = $sresp_one(pre, &mut o.headers, &mut o.count);
                            crate::span::finish_secure_resp_native_packed(sl, pre, mh, o, prev, pk, cfg).unwrap_or_else(|| crate::span::parse_response_secure(sl, o, cfg))
                        } else {
                            crate::span::parse_response_secure(sl, o, cfg)
                        }
                    })
                }
            }
        );
        $wrap!(
            pub(crate) unsafe fn $lazy_fn(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
                        (if head.len() >= 36 { $lazy_one(head) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
                            *slot = h;
                            n
                        })
                    })
                }
            }
        );
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_native_long_body {
    ($b:expr, $o:expr, $headers:expr, |$hs:ident, $hstart:ident, $hend:ident| $scan:expr) => {{
        let (total, cap) = ($b.len(), $headers.len());
        let ptr = $b.as_ptr();
        let Some((ver, code, reason, $hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return parse_response_native_fallback($b, $o, $headers);
        };
        if $hs >= total {
            return parse_response_native_fallback($b, $o, $headers);
        }
        let (prev, $hstart) = ($o.count.min(cap), $headers.as_mut_ptr());
        let $hend = $hstart.add(cap);
        match $scan {
            Ok((end, cnt)) => {
                finish_native_resp($o, $headers, ver, code, reason, prev, cnt);
                Ok(end)
            }
            Err(bail) => parse_native_long_bail(
                $b,
                $o,
                $headers,
                bail,
                |x, hdrs, cnt| finish_native_resp(x, hdrs, ver, code, reason, prev, cnt),
                |x, hdrs| {
                    let clear = bail.1.max(prev).min(hdrs.len());
                    crate::span::clear_headers_tail(&mut hdrs[..clear]);
                    crate::span::reset_response_head(x);
                },
            ),
        }
    }};
}
#[cfg(target_arch = "x86_64")]
#[macro_use]
pub(crate) mod x86_64_ctl {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
    use super::*;
    #[cfg(kani)]
    #[inline(always)]
    pub fn hdr_tail_window(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 16 && pos < total);
        let shift = (pos + 16).saturating_sub(total);
        (pos - shift, (shift & 15) as u32)
    }
    #[inline(always)]
    pub(crate) fn hdr_tail_window_32(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 32 && pos < total);
        let shift = (pos + 32).saturating_sub(total);
        (pos - shift, (shift & 31) as u32)
    }
    pub enum Avx2CtlTailPlan {
        Full64 { lo: usize, hi: usize },
        Tail32 { off: usize, rshift: u32 },
        Overlap64 { lo: usize, hi: usize, lshift: u32 },
    }
    #[inline(always)]
    pub fn avx2_ctl_tail_plan(total: usize, chunk_base: usize) -> Avx2CtlTailPlan {
        debug_assert!(total >= 32 && chunk_base < total);
        let rem = total - chunk_base;
        if rem >= 64 {
            Avx2CtlTailPlan::Full64 { lo: chunk_base, hi: chunk_base + 32 }
        } else if rem <= 32 {
            Avx2CtlTailPlan::Tail32 { off: total - 32, rshift: ((32 - rem) & 31) as u32 }
        } else {
            Avx2CtlTailPlan::Overlap64 { lo: chunk_base, hi: total - 32, lshift: ((rem - 32) & 31) as u32 }
        }
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(crate) unsafe fn finish_hdr_fast<const CHECK_EOL: bool>(ptr: *const u8, ls: usize, at: usize, nlen: usize, dst: *mut Header) -> bool {
        let cp = ls + nlen;
        let vs = cp + 2;
        if vs >= at {
            return false;
        }
        // SAFETY: Caller guarantees `ls < at` and `at + 2 <= total`, and `dst` is valid for writing a `Header`.
        // Because `vs = cp + 2 < at`, we have `cp + 4 < at + 2 <= total`, `at - 1 >= vs > ls`, and `at + 2 <= total`,
        // so the unaligned 4-byte read at `cp`, 2-byte read at `at`, and byte read at `at - 1` are all in bounds.
        unsafe {
            let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
            if ((w & 0xffff) != u16::from_le_bytes(*b": ") as u32) | (((w >> 16) as u8) == b' ') | (*ptr.add(at - 1) == b' ') || (CHECK_EOL && read_unaligned_ptr::<u16>(ptr, at).to_le() != u16::from_le_bytes(*b"\r\n")) {
                return false;
            }
            write_header_len(dst, ls, nlen, vs, at - vs);
        }
        true
    }
    macro_rules! alnum_dash_mask_256_tbl {
        ($d:expr, $lo_tbl:expr, $hi_tbl:expr, $m0f:expr, $zero:expr) => {{
            let d = $d;
            let lo = _mm256_shuffle_epi8($lo_tbl, _mm256_and_si256(d, $m0f));
            let hi = _mm256_shuffle_epi8($hi_tbl, _mm256_and_si256(_mm256_srli_epi16(d, 4), $m0f));
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo, hi), $zero)) as u32
        }};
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
            alnum_dash_mask_256_tbl!(d, lo_tbl, hi_tbl, m0f, _mm256_setzero_si256())
        }
    }
    /// Computes the safe upper bound for the AVX2 CTL main loop (`total.saturating_sub(31)`).
    #[inline(always)]
    pub(crate) const fn avx2_ctl_safe_end(total: usize) -> usize {
        total.saturating_sub(31)
    }
    /// Returns whether the AVX2 CTL main loop's 64-byte window `[chunk_base..chunk_base+64]` stays within `safe_end`.
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 64 <= safe_end
    }
    /// Computes the two 32-byte load offsets for the AVX2 CTL main loop.
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_window_offsets(chunk_base: usize) -> (usize, usize) {
        (chunk_base, chunk_base + 32)
    }
    /// Returns whether the 128-byte `vpminsb` fast-skip window stays within `safe_end`.
    #[inline(always)]
    pub(crate) const fn avx2_ctl_fast_skip_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 128 <= safe_end
    }
    /// Computes the four 32-byte load offsets for the 128-byte `vpminsb` fast-skip.
    #[inline(always)]
    pub(crate) const fn avx2_ctl_fast_skip_offsets(chunk_base: usize) -> [usize; 4] {
        [chunk_base, chunk_base + 32, chunk_base + 64, chunk_base + 96]
    }
    /// Computes the header EOL and colon offsets `(at, cp)` for a CTL main-loop iteration.
    #[cfg(kani)]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_hdr_offsets(chunk_base: usize, bit: usize, line_start: usize, nlen: usize) -> (usize, usize) {
        (chunk_base + bit, line_start + nlen)
    }
    /// Precomputed load offsets and shift counts for native AVX2 1-, 2-, and 3-header request fast paths.
    #[derive(Clone, Copy)]
    pub(crate) enum Avx2NativeReqPlan {
        OneHdrSmall { load_off: usize, rshift: u32 },
        OneHdrWide { load_off: usize, ctl_rshift: u32, host_rshift: u32, tail_shift: u32 },
        TwoHdr { lo_off: usize, hi_off: usize, hi_lshift: u32, tail_shift: u32 },
        ThreeHdrMed { lo_off: usize, mid_off: usize, hi_off: usize, tail_rshift: u32, tail_shift: u32 },
        Long,
    }
    /// Computes load offsets and shift counts for `try_parse_req_{1,2,3}hdr_avx2` given `total >= 32` and `hs < total`.
    #[inline(always)]
    pub(crate) const fn avx2_native_req_plan(total: usize, hs: usize) -> Avx2NativeReqPlan {
        let rem = total - hs;
        if rem >= 11 && rem <= 26 {
            Avx2NativeReqPlan::OneHdrSmall { load_off: total - 20, rshift: (26 - rem) as u32 }
        } else if rem >= 27 && rem <= 32 {
            Avx2NativeReqPlan::OneHdrWide { load_off: total - 32, ctl_rshift: (32 - rem) as u32, host_rshift: (38 - rem) as u32, tail_shift: (rem - 4) as u32 }
        } else if rem >= 33 && rem <= 64 {
            Avx2NativeReqPlan::TwoHdr { lo_off: hs, hi_off: total - 32, hi_lshift: (rem - 32) as u32, tail_shift: (rem - 4) as u32 }
        } else if rem >= 68 && rem <= 96 {
            let tail_rem = rem - 64;
            Avx2NativeReqPlan::ThreeHdrMed { lo_off: hs, mid_off: hs + 32, hi_off: total - 32, tail_rshift: (32 - tail_rem) as u32, tail_shift: (tail_rem - 4) as u32 }
        } else {
            Avx2NativeReqPlan::Long
        }
    }
    /// # Safety
    /// CPU must support AVX2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg(any())]
    #[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"))]
    #[inline]
    pub unsafe fn parse_hdr_tail<'b, H: HeaderOut<'b>>(ptr: *const u8, (total, line_start, at): (usize, usize, usize), dst: *mut H) -> usize {
        // SAFETY: Caller guarantees AVX2, `total >= 32`, `line_start < at < total`, and `dst` is valid for writing an `H`.
        // `hdr_tail_window_32(total, line_start)` yields `(off, shift)` with `off + 32 <= total` and `shift < 32`.
        // The guard `vs < at` ensures `cp + 2 < at < total`, so `read_unaligned_ptr::<u16>(ptr, cp)`, `*ptr.add(vs)`, and `*ptr.add(at - 1)` are in bounds.
        unsafe {
            let (off, shift) = hdr_tail_window_32(total, line_start);
            let nlen = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off).cast())) >> shift).trailing_zeros() as usize;
            if nlen.wrapping_sub(1) >= 31 {
                return 0;
            }
            let (cp, vs) = (line_start + nlen, line_start + nlen + 2);
            if vs >= at || read_unaligned_ptr::<u16>(ptr, cp).to_le() != u16::from_le_bytes(*b": ") || ((*ptr.add(vs) == b' ') | (*ptr.add(at - 1) == b' ')) {
                return 0;
            }
            H::write_at(dst, ptr, line_start, cp, vs, at);
            nlen
        }
    }
    pub(crate) const CTL_HOOK_NONE: u8 = 0;
    pub(crate) const CTL_HOOK_SEC_REQ: u8 = 1;
    pub(crate) const CTL_HOOK_SEC_RESP: u8 = 2;
    pub(crate) const CTL_HOOK_INDEX: u8 = 3;
    #[inline(always)]
    pub(crate) const fn host_colon_sp_diff(hw: u64) -> u64 {
        ((hw | 0x0000_0000_2020_2020) & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"host: \0\0")
    }
    #[inline(always)]
    pub(crate) const fn is_host_colon_sp(hw: u64) -> bool {
        host_colon_sp_diff(hw) == 0
    }
    /// Single-mask CTL-first AVX2 header loop with dependency-free `skip_bit0` and inline 32B header-name validation.
    /// Scans 64B chunks (with 128B `vpminsb` fast-skip on zero-CTL stretches), validates up to 31-byte header names
    /// inline via `alnum_dash_mask_256` (zero `vzeroupper` / calls), and resumes cleanly on bailout.
    /// When `STOP_ON_EMPTY` is true, returns `Ok((end, count, sec_mask))` on empty CRLF line;
    /// when false (pre-framed header block), returns `Ok((total, count, sec_mask))` when `line_start == total`.
    /// On bailout, returns `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    pub unsafe fn parse_headers_avx2_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, mut hcur: *mut H, hend: *mut H, mut sec_mask: u64, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2, `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart <= hcur <= hend` is valid for writes.
        // Main loop enforces `chunk_base + 64 <= total.saturating_sub(31)`, so `lo + 32 <= total`, `hi + 32 <= total`, every `at = chunk_base + bit`
        // satisfies `at + 32 <= total`, and `line_start <= at` guarantees `line_start + 32 <= total` for the branchless 32B name load.
        // Guarding `cp + 2 < at` ensures `cp + 4 <= at + 1 < at + 2 <= total` before reading `u32` at `cp`.
        // Tail uses `avx2_ctl_tail_plan` + `hdr_tail_window_32` with hoisted LUT registers.
        unsafe {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if total < 32 || hs >= total {
                return Err((hs, hcur.offset_from(hstart) as usize, sec_mask));
            }
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let (m0f, zero) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let lo_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            let mut line_start = hs;
            let mut chunk_base = hs;
            let mut skip_bit0 = 0u64;
            let safe_end = avx2_ctl_safe_end(total);
            let crlf = u16::from_le_bytes(*b"\r\n");
            let colon_sp = u16::from_le_bytes(*b": ") as u32;
            'main: {
                while avx2_ctl_main_in_bounds(safe_end, chunk_base) {
                    let (lo, hi) = avx2_ctl_main_window_offsets(chunk_base);
                    let mut vm = ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << 32)) & !skip_bit0;
                    if vm == 0 {
                        chunk_base += 64;
                        skip_bit0 = 0;
                        while avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
                            let [o0, o1, o2, o3] = avx2_ctl_fast_skip_offsets(chunk_base);
                            let p0 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o0).cast()), v1);
                            let p1 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o1).cast()), v1);
                            let p2 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o2).cast()), v1);
                            let p3 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o3).cast()), v1);
                            let any = _mm256_cmpgt_epi8(v33, _mm256_min_epi8(_mm256_min_epi8(p0, p1), _mm256_min_epi8(p2, p3)));
                            if _mm256_testz_si256(any, any) == 0 {
                                vm = (_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p0)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p1)) as u32 as u64) << 32);
                                if vm == 0 {
                                    chunk_base += 64;
                                    vm = (_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p2)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p3)) as u32 as u64) << 32);
                                }
                                break;
                            }
                            chunk_base += 128;
                        }
                        if vm == 0 {
                            continue;
                        }
                    }
                    let next_skip = u64::from(*ptr.add(chunk_base + 63) == b'\r');
                    ctl_emit_loop!('main, false, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(line_start).cast()), lo_tbl, hi_tbl, m0f, zero).trailing_zeros() as usize;
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    chunk_base += 64;
                    skip_bit0 = next_skip;
                }
                loop {
                    if chunk_base >= total {
                        if !STOP_ON_EMPTY && line_start == total {
                            return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        break 'main;
                    }
                    let (mut vm, is_last) = match avx2_ctl_tail_plan(total, chunk_base) {
                        Avx2CtlTailPlan::Full64 { lo, hi } => {
                            (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << 32)) & !skip_bit0, false)
                        }
                        Avx2CtlTailPlan::Tail32 { off, rshift } => (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(off).cast()), v1, v33) >> rshift) as u64) & !skip_bit0, true),
                        Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => {
                            (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << lshift)) & !skip_bit0, true)
                        }
                    };
                    ctl_emit_loop!('main, true, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let (off, rshift) = hdr_tail_window_32(total, line_start);
                        let nlen = (alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(off).cast()), lo_tbl, hi_tbl, m0f, zero) >> rshift).trailing_zeros() as usize;
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    if is_last {
                        if !STOP_ON_EMPTY && line_start == total {
                            return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        break 'main;
                    }
                    chunk_base += 64;
                    skip_bit0 = u64::from(line_start > chunk_base);
                }
            }
            Err((line_start, hcur.offset_from(hstart) as usize, sec_mask))
        }
    }
    cfg_not_static_avx512! {
        /// Single-mask CTL-first AVX2 header loop. Returns `Ok((end, count))` on fast-path completion
        /// (strict CRLF, standard `: ` separator without extra leading/trailing spaces),
        /// or `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
        /// # Safety
        /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
        #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
        pub(crate) unsafe fn parse_headers_avx2_ctl_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H) -> Result<(usize, usize), (usize, usize)> {
            // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
            unsafe { parse_headers_avx2_ctl_core::<H, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hend, 0, None).map(|(end, cnt, _)| (end, cnt)).map_err(|(ls, w, _)| (ls, w)) }
        }
    }
}
#[cfg(target_arch = "x86_64")]
pub use x86_64_ctl::*;

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) fn finish_request_line_simd<const FUSED: bool>(buf: &[u8], ms: Span, ps: usize, pe: usize, mut meta: HeadMeta, mut path_ok: bool) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
    if FUSED && path_ok {
        path_ok = buf[ps] == b'/' && (pe - ps == 1 || buf[ps + 1] != b'/');
    }
    let (v, pos, crlf) = if pe + 11 <= buf.len() {
        let vw = read_le_u64(buf, pe + 1);
        let nl = u16::from_le_bytes([buf[pe + 9], buf[pe + 10]]);
        if (((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | ((nl ^ u16::from_le_bytes(*b"\r\n")) as u64)) == 0 {
            (((vw >> 56) & 1) as u8, pe + 11, true)
        } else {
            crate::span::version_and_crlf_meta(buf, pe + 1)?
        }
    } else {
        crate::span::version_and_crlf_meta(buf, pe + 1)?
    };
    if FUSED {
        meta.strict_crlf &= crlf;
    }
    Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok))
}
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
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cold]
#[inline(never)]
pub(crate) unsafe fn parse_req_method_slow(ptr: *const u8, w0: u32) -> Option<usize> {
    // SAFETY: Caller guarantees `total >= 32`.
    unsafe {
        if w0 == u32::from_le_bytes(*b"PUT ") {
            Some(3)
        } else if (w0 == u32::from_le_bytes(*b"POST") || w0 == u32::from_le_bytes(*b"HEAD")) && *ptr.add(4) == b' ' {
            Some(4)
        } else {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") {
                Some(5)
            } else if (w8 & 0x00FF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") {
                Some(6)
            } else if w8 == u64::from_le_bytes(*b"OPTIONS ") {
                Some(7)
            } else {
                None
            }
        }
    }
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
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; `ptr` must be valid for `total >= 32` bytes.
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
pub(crate) unsafe fn parse_req_line_native_core<const SECURE: bool>(ptr: *const u8, total: usize) -> Option<(usize, usize, u8)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
    unsafe {
        let q0 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
        if q0 == u64::from_le_bytes(*b"GET / HT") {
            return Some((3usize, 5usize, parse_get_root_line(ptr)?));
        }
        let w0 = q0 as u32;
        let mlen = if w0 == u32::from_le_bytes(*b"GET ") { 3usize } else { parse_req_method_slow(ptr, w0)? };
        let ps = mlen + 1;
        let pw0 = core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le();
        if SECURE && (pw0 as u8) != b'/' {
            return None;
        }
        let pstop = path_stop_mask(pw0);
        let pe = if pstop != 0 {
            let plen = (pstop.trailing_zeros() as usize) >> 3;
            let at = ps + plen;
            if !SECURE && plen == 0 {
                return None;
            }
            if SECURE && plen > 1 {
                if ((pw0 >> 8) as u8) == b'/' {
                    return None;
                }
                let mask = !0u64 >> ((8 - plen) << 3);
                let w = (pw0 & mask) | (0x6161_6161_6161_6161 & !mask);
                const H80: u64 = 0x8080_8080_8080_8080;
                let a = w | 0x2020_2020_2020_2020;
                let bad_a = !((a | H80) - 0x6161_6161_6161_6161) | (a + 0x0505_0505_0505_0505);
                let bad_n = !((w | H80) - 0x2d2d_2d2d_2d2d_2d2d) | (w + 0x4646_4646_4646_4646);
                if (bad_a & bad_n & H80) != 0 && !marbhttp_header_secure::uri::_origin_target_fast(core::slice::from_raw_parts(ptr, total), ps, plen) {
                    return None;
                }
            }
            at
        } else if SECURE {
            if ((pw0 >> 8) as u8) == b'/' {
                return None;
            }
            let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
            let (lo_t, hi_t, m0f, z) =
                (_mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let mut q = ps;
            loop {
                if q + 32 > total {
                    return None;
                }
                let d = _mm256_loadu_si256(ptr.add(q).cast());
                let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32;
                let bad_v = nibble_lut_bad_256(lo_t, hi_t, m0f, z, d);
                if sm != 0 {
                    let off = sm.trailing_zeros() as usize;
                    if off > 0 {
                        let bm = (_mm256_movemask_epi8(bad_v) as u32) & ((1u32 << off) - 1);
                        if bm != 0 && !check_pchar_pct_avx2(ptr, q + off, q, d, bm, 0) {
                            return None;
                        }
                    }
                    break q + off;
                }
                if _mm256_testz_si256(bad_v, bad_v) == 0 {
                    let bm = _mm256_movemask_epi8(bad_v) as u32;
                    if !check_pchar_pct_avx2(ptr, total, q, d, bm, 0) {
                        return None;
                    }
                }
                q += 32;
            }
        } else {
            let pstop2 = path_stop_mask(core::ptr::read_unaligned(ptr.add(ps + 8) as *const u64).to_le());
            if pstop2 != 0 {
                ps + 8 + ((pstop2.trailing_zeros() as usize) >> 3)
            } else {
                scan_path_stop_avx2(ptr, ps + 16, total)?
            }
        };
        let ver = parse_http1_ver_crlf(ptr, pe, total)?;
        Some((mlen, pe, ver))
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2_only {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
    use super::*;
    macro_rules! def_avx2_ctl_fn {
        (inline $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[inline]
            $($item)*
        };
        (inline_always $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
            #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
            $($item)*
        };
        (always_only $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
            $($item)*
        };
        (never $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[inline(never)]
            $($item)*
        };
    }
    #[inline]
    pub(crate) fn parse_native_fallback<H: Default>(
        b: &[u8], prev: usize, headers: &mut [Header], dispatch: impl FnOnce(&[u8], &mut H, &mut InitBuf<'_, Header>) -> Result<usize, Error>, reset: fn(&mut H), finish: impl FnOnce(H) -> usize,
    ) -> Result<usize, Error> {
        let mut h = H::default();
        let cap = if b.len() > MAX_TOTAL { &b[..MAX_TOTAL] } else { b };
        let r = dispatch(cap, &mut h, &mut InitBuf::from_slice(headers)).map_err(|e| {
            reset(&mut h);
            if e == Error::Incomplete && b.len() > MAX_TOTAL {
                Error::Invalid
            } else {
                e
            }
        });
        let cnt = finish(h);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
        r
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_fallback(b: &[u8], o: &mut RequestHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse, crate::span::reset_request_head, |h| {
            *o = h;
            h.count
        })
    }
    #[inline(always)]
    pub(crate) fn finish_native_req(o: &mut RequestHead, headers: &mut [Header], mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let ps = mlen + 1;
        (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[inline(always)]
    pub(crate) fn finish_native_req_n<const N: usize>(o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let ps = mlen + 1;
        (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut o.headers[cnt..prev]);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_fallback_n<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        let r = parse_request_native_fallback(b, &mut h, &mut o.headers);
        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        r
    }
    #[inline(always)]
    pub(crate) fn finish_native_resp(o: &mut ResponseHead, headers: &mut [Header], ver: u8, code: u16, reason: Span, prev: usize, cnt: usize) {
        (o.version, o.code, o.reason, o.count) = (ver, code, reason, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_response_native_fallback(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse_response, crate::span::reset_response_head, |h| {
            *o = h;
            h.count
        })
    }
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_resp_line_native_avx2(ptr: *const u8, total: usize) -> Option<(u8, u16, Span, usize)> {
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 17`.
        unsafe {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            let w9 = core::ptr::read_unaligned(ptr.add(9) as *const u64).to_le();
            if (((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | (w9 ^ u64::from_le_bytes(*b"200 OK\r\n"))) == 0 {
                return Some((((w8 >> 56) & 1) as u8, 200, Span { off: 13, len: 2 }, 17));
            }
            if ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || *ptr.add(8) != b' ' {
                return None;
            }
            let ver = ((w8 >> 56) & 1) as u8;
            let (d0, d1, d2) = ((*ptr.add(9)).wrapping_sub(b'0'), (*ptr.add(10)).wrapping_sub(b'0'), (*ptr.add(11)).wrapping_sub(b'0'));
            if d0 > 9 || d1 > 9 || d2 > 9 || *ptr.add(12) != b' ' {
                return None;
            }
            let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
            if core::ptr::read_unaligned(ptr.add(13) as *const u32).to_le() == u32::from_le_bytes(*b"OK\r\n") {
                return Some((ver, code, Span { off: 13, len: 2 }, 17));
            }
            let (v96, vm34) = (_mm_set1_epi8(96), _mm_set1_epi8(-34));
            let mut p = 13usize;
            while p + 16 <= total {
                let d16 = _mm_loadu_si128(ptr.add(p).cast());
                let bad = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d16, v96), vm34)) as u32;
                if bad != 0 {
                    let eol = p + bad.trailing_zeros() as usize;
                    if eol + 2 < total && core::ptr::read_unaligned(ptr.add(eol) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                        return Some((ver, code, Span { off: 13, len: (eol - 13) as u32 }, eol + 2));
                    }
                    return None;
                }
                p += 16;
            }
            while p + 2 < total {
                let b = *ptr.add(p);
                if b == b'\r' {
                    if *ptr.add(p + 1) == b'\n' {
                        return Some((ver, code, Span { off: 13, len: (p - 13) as u32 }, p + 2));
                    }
                    return None;
                }
                if !(0x20..0x7f).contains(&b) {
                    return None;
                }
                p += 1;
            }
            None
        }
    });
    /// Single-mask CTL-first AVX2 header loop for fused secure parsing.
    pub(crate) const MAX_SECURE_NATIVE_TOTAL: usize = u16::MAX as usize;
    #[inline(always)]
    pub(crate) fn pack_secure_req_native(end: usize, cnt: usize, mlen: usize, pe: usize, ver: u8, host0_valid: bool) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && mlen <= 7 && pe <= MAX_SECURE_NATIVE_TOTAL && ver <= 1);
        (end as u64) | ((cnt as u64) << 17) | ((mlen as u64) << 25) | ((pe as u64) << 28) | ((ver as u64) << 44) | (u64::from(host0_valid) << 45)
    }
    /// Fast-path validation for a port-less, non-IPv4 reg-name `Host` using precomputed character masks.
    ///
    /// # Safety
    /// Caller must guarantee `ptr` is valid for reads across `off..off + host_len` when `host_len <= 32`.
    #[inline(always)]
    pub(crate) unsafe fn host_valid_simple_masks(ptr: *const u8, off: usize, host_len: usize, bad_mask: u32, dot_mask: u32) -> bool {
        if bad_mask != 0 || host_len == 0 || host_len > 32 || ((dot_mask & 1) | (dot_mask & (dot_mask >> 1)) | (dot_mask >> (host_len - 1))) != 0 {
            return false;
        }
        let last_label_off = if dot_mask == 0 { 0 } else { 32 - dot_mask.leading_zeros() as usize };
        // SAFETY: `dot_mask >> (host_len - 1) == 0` ensures `last_label_off < host_len`, so `ptr.add(off + last_label_off)` is in bounds.
        !unsafe { *ptr.add(off + last_label_off) }.is_ascii_digit()
    }
    #[inline(always)]
    pub(crate) fn pack_secure_resp_native(end: usize, cnt: usize, code: u16, ver: u8, reason: Span) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && code <= 0x3ff && ver <= 1 && reason.off <= 31 && reason.len <= u16::MAX as u32);
        (end as u64) | ((cnt as u64) << 17) | ((code as u64) << 25) | ((ver as u64) << 35) | ((reason.off as u64) << 36) | ((reason.len as u64) << 41)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_secure_native_bail<const IS_RESP: bool>(pre: &[u8], headers: &mut [Header], count: &mut usize, (line_start, written, mut sec_mask): (usize, usize, u64)) -> Option<(usize, usize, u64)> {
        if written > headers.len() || line_start >= pre.len() {
            *count = (*count).min(headers.len()).max(written);
            return None;
        }
        match swar_parse_headers_into_track_us(pre, line_start, slice_as_uninit_mut(&mut headers[written..])) {
            Ok((end, more, strict_crlf, us_idx)) => {
                let cnt = written + more;
                if strict_crlf && us_idx == more && cnt <= 64 && end <= MAX_SECURE_NATIVE_TOTAL {
                    for (i, h) in headers.iter().enumerate().take(cnt).skip(written) {
                        let name = h.name.as_slice(pre);
                        if name.len() > 63 {
                            *count = (*count).min(headers.len()).max(cnt);
                            return None;
                        }
                        if !name.is_empty() && sec_first_hit::<IS_RESP>(name.len(), name[0]) {
                            sec_mask |= 1u64 << i;
                        }
                    }
                    return Some((end, cnt, sec_mask));
                }
                *count = (*count).min(headers.len()).max(cnt);
                None
            }
            Err(_) => {
                *count = headers.len();
                None
            }
        }
    }
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; `v0` must hold the 32 bytes starting at `ptr.add(hs)` with `hs + 6 + host_len <= total` and `1 <= host_len <= 26`.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    unsafe fn host_masks_from_v0(ptr: *const u8, hs: usize, host_len: usize, v0: __m256i) -> (bool, u32, u32) {
        // SAFETY: Caller verified AVX2 and in-bounds `ptr` for `hs + 6 + host_len`.
        unsafe {
            let (raw_bad, raw_dots) = host_char_masks_256(v0);
            let len_mask = (1u32 << host_len) - 1;
            let (bad_mask, dot_mask) = ((raw_bad >> 6) & len_mask, (raw_dots >> 6) & len_mask);
            (host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask), bad_mask, dot_mask)
        }
    }
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; `v0` must hold the 32 bytes starting at `ptr.add(hs)` with `hs + 6 + host_len <= total` and `1 <= host_len <= 26`.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    unsafe fn host_valid_from_v0(ptr: *const u8, total: usize, hs: usize, host_len: usize, v0: __m256i) -> bool {
        // SAFETY: Caller verified AVX2 and `ptr` is valid for `total` bytes.
        unsafe {
            let (simple, bad_mask, dot_mask) = host_masks_from_v0(ptr, hs, host_len, v0);
            simple || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask)
        }
    }
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_secure_native_long<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= pre.len() <= MAX_TOTAL`; `pe + 11 < pre.len()`.
            unsafe {
                let (hs, hstart, total, ptr) = (pe + 11, o.headers.as_mut_ptr(), pre.len(), pre.as_ptr());
                let (mut scan_hs, mut hcur, mut init_sec, mut host0_valid) = (hs, hstart, 0u64, false);
                if N >= 1 && hs + 32 <= total {
                    let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                    if is_host_colon_sp(hw) {
                        let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                        let v0 = _mm256_loadu_si256(ptr.add(hs).cast());
                        let b0 = ctl_mask_256!(v0, v1, v33).trailing_zeros() as usize;
                        if (7..=29).contains(&b0) && read_unaligned_ptr::<u16>(ptr, hs + b0).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let host_len = b0 - 6;
                            let (simple_valid, bad_mask, dot_mask) = host_masks_from_v0(ptr, hs, host_len, v0);
                            if simple_valid || (((hw >> 48) as u8) != b' ' && *ptr.add(hs + b0 - 1) != b' ') {
                                write_header_len(hstart, hs, 4, hs + 6, host_len);
                                host0_valid = simple_valid || host_valid_from_masks(pre, hs + 6, host_len, bad_mask, dot_mask);
                                scan_hs = hs + b0 + 2;
                                hcur = hstart.add(1);
                                init_sec = 1u64;
                            }
                        }
                    }
                }
                match parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, scan_hs, hstart, hcur, hstart.add(N), init_sec, None) {
                    Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid), sec_mask),
                    Ok((_, written, _)) => {
                        o.count = o.count.min(N).max(written);
                        (0, 0)
                    }
                    Err(bail) => match parse_secure_native_bail::<false>(pre, &mut o.headers, &mut o.count, bail) {
                        Some((end, cnt, sec_mask)) => (pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid), sec_mask),
                        None => (0, 0),
                    },
                }
            }
        });
    }
    def_avx2_ctl_fn!(inline_always pub(crate) unsafe fn try_parse_req_1hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> bool {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `11 <= total - hs <= 32`, and `hstart` is valid for 1 write.
        unsafe {
            let rem = total - hs;
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            let host_len = rem - 10;
            let plan = avx2_native_req_plan(total, hs);
            if SECURE {
                let tail4 = read_unaligned_ptr::<u32>(ptr, total - 4).to_le();
                if !is_host_colon_sp(hw) || tail4 != u32::from_le_bytes(*b"\r\n\r\n") {
                    return false;
                }
                let (bad_mask, dot_mask) = match plan {
                    Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                        let (raw_bad, raw_dots) = host_char_masks_128(_mm_loadu_si128(ptr.add(load_off).cast()));
                        (raw_bad >> rshift, raw_dots >> rshift)
                    }
                    Avx2NativeReqPlan::OneHdrWide { load_off, host_rshift, .. } => {
                        let (raw_bad, raw_dots) = host_char_masks_256(_mm256_loadu_si256(ptr.add(load_off).cast()));
                        let len_mask = (1u32 << host_len) - 1;
                        ((raw_bad >> host_rshift) & len_mask, (raw_dots >> host_rshift) & len_mask)
                    }
                    _ => return false,
                };
                if host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask) || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask) {
                    H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4);
                    return true;
                }
                return false;
            }
            let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
            let ctl_bad = match plan {
                Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                    let d = _mm_loadu_si128(ptr.add(load_off).cast());
                    ((_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(d, _mm_set1_epi8(1)))) as u32) >> rshift) as u64
                }
                Avx2NativeReqPlan::OneHdrWide { load_off, ctl_rshift, tail_shift, .. } => {
                    let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                    let ctl = ctl_mask_256!(_mm256_loadu_si256(ptr.add(load_off).cast()), v1, v33) >> ctl_rshift;
                    u64::from(ctl ^ (0xFu32 << tail_shift))
                }
                _ => return false,
            };
            let ok_host = host_colon_sp_diff(hw)
                | u64::from(((hw >> 48) as u8) == b' ')
                | u64::from(((tail8 >> 24) as u8) == b' ')
                | u64::from(((tail8 >> 32) as u32) ^ u32::from_le_bytes(*b"\r\n\r\n"))
                | ctl_bad;
            if ok_host == 0 {
                H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4);
                return true;
            }
            false
        }
    });
    def_avx2_ctl_fn!(inline_always pub(crate) unsafe fn try_parse_req_2hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> Option<(u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `33 <= total - hs <= 64`, and `hstart` is valid for 2 writes.
        // In the match branch `b0 <= rem - 18`, so `ls1 + 16 = hs + b0 + 18 <= total` and `eol0 + 2 <= total`.
        unsafe {
            let Avx2NativeReqPlan::TwoHdr { lo_off, hi_off, hi_lshift, tail_shift } = avx2_native_req_plan(total, hs) else {
                return None;
            };
            let rem = total - hs;
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            let m0 = ctl_mask_256!(v0, v1, v33);
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33);
            let ctl = (m0 as u64) | ((m1 as u64) << hi_lshift);
            let b0 = m0.trailing_zeros() as usize;
            if ctl == ((3u64 << b0) | (0xFu64 << tail_shift)) && m0 != 0 && b0.wrapping_sub(7) <= rem - 13 {
                let (eol0, eol1) = (hs + b0, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let e0w = read_unaligned_ptr::<u32>(ptr, eol0 - 1).to_le();
                if is_host_colon_sp(hw)
                    && ((hw >> 48) as u8) != b' '
                    && (e0w as u8) != b' '
                    && ((e0w >> 8) as u16) == u16::from_le_bytes(*b"\r\n")
                    && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n")
                    && ((tail8 >> 24) as u8) != b' '
                {
                    let ls1 = eol0 + 2;
                    let (off1, sh1) = hdr_tail_window_32(total, ls1);
                    let n1 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize;
                    let cp = ls1 + n1;
                    if n1.wrapping_sub(1) < 31 && cp + 2 < eol1 {
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                            H::write_at(hstart.add(1), ptr, ls1, cp, cp + 2, eol1);
                            H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                            let (sec_mask, host_valid) = if SECURE { (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1), host_valid_from_v0(ptr, total, hs, b0 - 6, v0)) } else { (0, false) };
                            return Some((sec_mask, host_valid));
                        }
                    }
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_req_3hdr_med_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut Header) -> Option<Result<(u64, bool), ()>> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `68 <= total - hs <= 96`, and `hstart` is valid for 3 writes.
        unsafe {
            let Avx2NativeReqPlan::ThreeHdrMed { lo_off, mid_off, hi_off, tail_rshift, tail_shift } = avx2_native_req_plan(total, hs) else {
                return None;
            };
            let rem0 = total - hs;
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            let m0 = ctl_mask_256!(v0, v1, v33) as u64;
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(mid_off).cast()), v1, v33) as u64;
            let m2 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33);
            let (ctl0, ctl_tail) = (m0 | (m1 << 32), m2 >> tail_rshift);
            let b0 = ctl0.trailing_zeros() as usize;
            let b1 = (ctl0 & !(3u64.wrapping_shl(b0 as u32))).trailing_zeros() as usize;
            if (7..62).contains(&b0) && b1 > b0 + 4 && b1 + 6 <= rem0 && b1 < 62 && ctl0 == ((3u64 << b0) | (3u64 << b1)) && ctl_tail == (0xFu32 << tail_shift) {
                let (eol0, eol1, eol2) = (hs + b0, hs + b1, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                if is_host_colon_sp(hw)
                    && ((hw >> 48) as u8) != b' '
                    && *ptr.add(eol0 - 1) != b' '
                    && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n")
                    && read_unaligned_ptr::<u32>(ptr, eol2).to_le() == u32::from_le_bytes(*b"\r\n\r\n")
                {
                    let (ls1, ls2) = (eol0 + 2, eol1 + 2);
                    let ((off1, sh1), (off2, sh2)) = (hdr_tail_window_32(total, ls1), hdr_tail_window_32(total, ls2));
                    let n1 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize;
                    let n2 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off2).cast())) >> sh2).trailing_zeros() as usize;
                    if n1.wrapping_sub(1) < 31 && n2.wrapping_sub(1) < 31 {
                        if finish_hdr_fast::<true>(ptr, ls1, eol1, n1, hstart.add(1)) && finish_hdr_fast::<false>(ptr, ls2, eol2, n2, hstart.add(2)) {
                            let host_len = b0 - 6;
                            write_header_len(hstart, hs, 4, hs + 6, host_len);
                            let (sec_mask, host_valid) = if SECURE {
                                let host_valid = b0 <= 32 && host_valid_from_v0(ptr, total, hs, host_len, v0);
                                (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1) | (u64::from(sec_first_hit::<false>(n2, *ptr.add(ls2))) << 2), host_valid)
                            } else {
                                (0, false)
                            };
                            return Some(Ok((sec_mask, host_valid)));
                        }
                        return Some(Err(()));
                    }
                }
            }
            None
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(always_only pub(crate) unsafe fn parse_request_secure_native_avx2_mode<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_req_secure_native_body!(pre, o, N, try_short, |mlen, pe, ver, _hs, _hstart| parse_request_secure_native_long(pre, o, mlen, pe, ver)) }
        });
        def_avx2_ctl_fn!(always_only pub(crate) unsafe fn parse_request_secure_native_avx2<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller.
            unsafe { parse_request_secure_native_avx2_mode::<N>(pre, o, false) }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_secure_native_avx2_batch<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller.
            unsafe { parse_request_secure_native_avx2_mode::<N>(pre, o, try_short) }
        });
    }
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_resp_1hdr_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hstart: *mut Header) -> Option<(u8, u16, Span, u64)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= 76`, and `hstart` is valid for 1 write.
        unsafe {
            let w8 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
            let w4 = read_unaligned_ptr::<u32>(ptr, 9).to_le();
            let (d0, d1, d2) = ((w4 as u8).wrapping_sub(b'0'), ((w4 >> 8) as u8).wrapping_sub(b'0'), ((w4 >> 16) as u8).wrapping_sub(b'0'));
            let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
            if pre_bad != 0 || d0 > 9 || d1 > 9 || d2 > 9 {
                return None;
            }
            let (c1, c33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let rem12 = total - 12;
            let ctl_all = if total >= 44 {
                let v0 = _mm256_loadu_si256(ptr.add(12).cast());
                let v1 = _mm256_loadu_si256(ptr.add(total - 32).cast());
                (ctl_mask_256!(v0, c1, c33) as u64) | ((ctl_mask_256!(v1, c1, c33) as u64) << (total - 44))
            } else {
                (ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), c1, c33) >> (44 - total)) as u64
            };
            let b0 = ctl_all.trailing_zeros() as usize;
            if b0 >= 1 && b0 + 7 <= rem12 && ctl_all == ((3u64 << b0) | (0xFu64 << (rem12 - 4))) {
                let (eol0, hs) = (12 + b0, 14 + b0);
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let (off0, sh0) = hdr_tail_window_32(total, hs);
                let n0 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off0).cast())) >> sh0).trailing_zeros() as usize;
                if read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n") && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n") && ((tail8 >> 24) as u8) != b' ' && n0.wrapping_sub(1) < 31 {
                    let cp = hs + n0;
                    if cp + 2 < total - 4 {
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                            let ver = ((w8 >> 56) & 1) as u8;
                            let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
                            if !SECURE || code.wrapping_sub(100) < 500 {
                                let reason = Span { off: 13, len: (b0 - 1) as u32 };
                                write_header_len(hstart, hs, n0, cp + 2, total - 4 - (cp + 2));
                                let sec_mask = if SECURE { u64::from(sec_first_hit::<true>(n0, *ptr.add(hs))) } else { 0 };
                                return Some((ver, code, reason, sec_mask));
                            }
                        }
                    }
                }
            }
            None
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub(crate) unsafe fn parse_response_secure_native_avx2(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_resp_secure_native_body!(pre, headers, count, false, |hs, hstart, hend| parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_response_secure_native_avx2_batch(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_resp_secure_native_body!(pre, headers, count, true, |hs, hstart, hend| parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
        def_avx2_ctl_fn!(inline pub unsafe fn parse_request_native_med<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`; `68 <= b.len() - (pe + 11) <= 96`; `N >= 3`.
            unsafe {
                let prev = o.count.min(N);
                match try_parse_req_3hdr_med_avx2::<false>(b.as_ptr(), b.len(), pe + 11, o.headers.as_mut_ptr()) {
                    Some(Ok(_)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, 3);
                        Ok(b.len())
                    }
                    Some(Err(())) => {
                        o.count = prev.max(3);
                        parse_request_native_fallback_n(b, o)
                    }
                    None => parse_request_native_long(b, o, mlen, pe, ver),
                }
            }
        });
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_native_long_bail<H>(
        b: &[u8], o: &mut H, headers: &mut [Header], (line_start, written): (usize, usize), on_ok: impl FnOnce(&mut H, &mut [Header], usize), on_err: impl FnOnce(&mut H, &mut [Header]),
    ) -> Result<usize, Error> {
        match dispatch_parse_headers_from_raw(b, line_start, slice_as_uninit_mut(&mut headers[written..])) {
            Ok((end, more)) => {
                on_ok(o, headers, written + more);
                Ok(end)
            }
            Err(e) => {
                on_err(o, headers);
                Err(e)
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_long_bail(b: &[u8], o: &mut RequestHead, headers: &mut [Header], (mlen, pe, ver, prev): (usize, usize, u8, usize), bail: (usize, usize)) -> Result<usize, Error> {
        parse_native_long_bail(
            b,
            o,
            headers,
            bail,
            |x, hdrs, cnt| finish_native_req(x, hdrs, mlen, pe, ver, prev, cnt),
            |x, hdrs| {
                let clear = bail.1.max(prev).min(hdrs.len());
                crate::span::clear_headers_tail(&mut hdrs[..clear]);
                crate::span::reset_request_head(x);
            },
        )
    }
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_req_short_batch_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(
        ptr: *const u8, total: usize, hs: usize, cap: usize, hstart: *mut H,
    ) -> Option<(usize, usize, u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `total - hs > 64`, and `hstart` is valid for `cap` writes.
        unsafe {
            if cap < 1 {
                return None;
            }
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            if !is_host_colon_sp(hw) || ((hw >> 48) as u8) == b' ' {
                return None;
            }
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(hs).cast());
            let v1_d = _mm256_loadu_si256(ptr.add(hs + 32).cast());
            let ctl = (ctl_mask_256!(v0, v1, v33) as u64) | ((ctl_mask_256!(v1_d, v1, v33) as u64) << 32);
            let b0 = ctl.trailing_zeros() as usize;
            if !(7..=60).contains(&b0) {
                return None;
            }
            let eol0 = hs + b0;
            if *ptr.add(eol0 - 1) == b' ' {
                return None;
            }
            if ((ctl >> b0) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, eol0).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                let host_len = b0 - 6;
                let host_valid = if SECURE {
                    if b0 > 32 {
                        return None;
                    }
                    if !host_valid_from_v0(ptr, total, hs, host_len, v0) {
                        return None;
                    }
                    true
                } else {
                    false
                };
                H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                return Some((eol0 + 4, 1, 1u64, host_valid));
            }
            if cap >= 2 && b0 <= 32 && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n") {
                let rest = ctl & !(3u64 << b0);
                let b1 = rest.trailing_zeros() as usize;
                if b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, hs + b1).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                    let (ls1, eol1) = (eol0 + 2, hs + b1);
                    if *ptr.add(eol1 - 1) == b' ' {
                        return None;
                    }
                    let (off1, sh1) = hdr_tail_window_32(total, ls1);
                    let n1 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize;
                    let cp = ls1 + n1;
                    if n1.wrapping_sub(1) < 31 && cp + 2 < eol1 {
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                            H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                            H::write_at(hstart.add(1), ptr, ls1, cp, cp + 2, eol1);
                            let (sec_mask, host_valid) = if SECURE {
                                (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1), host_valid_from_v0(ptr, total, hs, b0 - 6, v0))
                            } else {
                                (0, false)
                            };
                            return Some((eol1 + 4, 2, sec_mask, host_valid));
                        }
                    }
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_resp_1hdr_batch_avx2<const SECURE: bool>(
        ptr: *const u8, total: usize, hstart: *mut Header,
    ) -> Option<(usize, u8, u16, Span, u64)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `total > 76`, and `hstart` is valid for 1 write.
        unsafe {
            let w8 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
            let w4 = read_unaligned_ptr::<u32>(ptr, 9).to_le();
            let (d0, d1, d2) = ((w4 as u8).wrapping_sub(b'0'), ((w4 >> 8) as u8).wrapping_sub(b'0'), ((w4 >> 16) as u8).wrapping_sub(b'0'));
            let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
            if pre_bad != 0 || d0 > 9 || d1 > 9 || d2 > 9 {
                return None;
            }
            let (c1, c33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(12).cast());
            let v1 = _mm256_loadu_si256(ptr.add(44).cast());
            let ctl = (ctl_mask_256!(v0, c1, c33) as u64) | ((ctl_mask_256!(v1, c1, c33) as u64) << 32);
            let b0 = ctl.trailing_zeros() as usize;
            if !(1..=30).contains(&b0) || read_unaligned_ptr::<u16>(ptr, 12 + b0).to_le() != u16::from_le_bytes(*b"\r\n") {
                return None;
            }
            let rest = ctl & !(3u64 << b0);
            let b1 = rest.trailing_zeros() as usize;
            if b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, 12 + b1).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                let (hs, eol1) = (14 + b0, 12 + b1);
                if *ptr.add(eol1 - 1) == b' ' {
                    return None;
                }
                let (off0, sh0) = hdr_tail_window_32(total, hs);
                let n0 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off0).cast())) >> sh0).trailing_zeros() as usize;
                let cp = hs + n0;
                if n0.wrapping_sub(1) < 31 && cp + 2 < eol1 {
                    let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                    if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                        let ver = ((w8 >> 56) & 1) as u8;
                        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
                        if !SECURE || code.wrapping_sub(100) < 500 {
                            let reason = Span { off: 13, len: (b0 - 1) as u32 };
                            write_header_len(hstart, hs, n0, cp + 2, eol1 - (cp + 2));
                            let sec_mask = if SECURE { u64::from(sec_first_hit::<true>(n0, *ptr.add(hs))) } else { 0 };
                            return Some((eol1 + 4, ver, code, reason, sec_mask));
                        }
                    }
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline_always pub(crate) unsafe fn try_parse_req_short_native<'b, H: HeaderOut<'b>>(ptr: *const u8, msg_total: usize, hs: usize, cap: usize, hstart: *mut H) -> Option<usize> {
        let rem = msg_total - hs;
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= msg_total <= MAX_TOTAL`, and `hstart` valid for `cap` writes.
        unsafe {
            if rem <= 32 {
                (rem >= 11 && cap >= 1 && try_parse_req_1hdr_avx2::<H, false>(ptr, msg_total, hs, hstart)).then_some(1)
            } else if rem <= 64 && cap >= 2 && try_parse_req_2hdr_avx2::<H, false>(ptr, msg_total, hs, hstart).is_some() {
                Some(2)
            } else {
                None
            }
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_native_long<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `pe + 11 < total`.
            unsafe {
                let (hs, prev) = (pe + 11, o.count.min(N));
                let hstart = o.headers.as_mut_ptr();
                match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
                    Ok((end, cnt)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                        Ok(end)
                    }
                    Err(bail) => {
                        let mut h = RequestHead { count: prev, ..RequestHead::default() };
                        let r = parse_request_native_long_bail(b, &mut h, &mut o.headers, (mlen, pe, ver, prev), bail);
                        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
                        r
                    }
                }
            }
        });
        def_avx2_ctl_fn!(always_only pub unsafe fn parse_request_native_avx2<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_native_body!(
                    b,
                    o,
                    N,
                    false,
                    |_ptr, _total, mlen, pe, ver, _hs, _prev, _hstart| return parse_request_native_med(b, o, mlen, pe, ver),
                    parse_request_native_long(b, o, mlen, pe, ver)
                )
            }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_native_avx2_batch<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_native_body!(
                    b,
                    o,
                    N,
                    try_short,
                    |_ptr, _total, mlen, pe, ver, _hs, _prev, _hstart| return parse_request_native_med(b, o, mlen, pe, ver),
                    parse_request_native_long(b, o, mlen, pe, ver)
                )
            }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_response_native_long(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_long_body!(b, o, headers, |hs, hstart, hend| parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hend)) }
        });
        def_avx2_ctl_fn!(always_only pub(crate) unsafe fn parse_response_native_avx2(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_body!(b, o, headers, false, parse_response_native_long(b, o, headers)) }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_response_native_avx2_batch(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_body!(b, o, headers, true, parse_response_native_long(b, o, headers)) }
        });
    }
    def_avx2_ctl_fn!(
        inline
        pub(crate) unsafe fn parse_headers_compat_native_avx2<'b, const RESTORE_ON_ERR: bool>(
            buf: &'b [u8], hs: usize, headers: &mut [MaybeUninit<crate::Header<'b>>],
        ) -> Result<(usize, usize), Error> {
        let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
        // SAFETY: AVX2+BMI1+BMI2 verified by caller; `hstart.add(headers.len())` is one-past-the-end.
        unsafe {
            match parse_headers_avx2_compat(buf, hs, hstart, hstart.add(headers.len())) {
                Ok(ok) => Ok(ok),
                Err((e, final_written)) => {
                    if RESTORE_ON_ERR && final_written > 0 {
                        restore_compat_count(headers, final_written);
                    }
                    Err(e)
                }
            }
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub unsafe fn parse_request_compat_native_avx2_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, m, p, ver| {
                    if let Some(cnt) = try_parse_req_short_native(buf.as_ptr(), buf.len(), hs, headers.len(), hstart) {
                        return Some(Ok((m, p, ver, buf.len(), cnt)));
                    }
                })
            }
        });
        def_avx2_ctl_fn!(never pub unsafe fn parse_response_compat_native_avx2_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_compat_native_body!(buf, headers, RESTORE_ON_ERR, |_hstart, _hs, _ver, _code, _r| {}) }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_resume_fresh_avx2_inner(b: &[u8], o: &mut RequestHead, headers: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
            let (total, cap) = (b.len(), headers.len());
            if !(32..=MAX_TOTAL).contains(&total) {
                return None;
            }
            let ptr = b.as_ptr();
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
            unsafe {
                let (mlen, pe, ver) = parse_req_line_native_core::<false>(ptr, total)?;
                let (hs, prev, hstart) = (pe + 11, o.count.min(cap), headers.as_mut_ptr());
                match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(cap)) {
                    Ok((end, cnt)) => {
                        finish_native_req(o, headers, mlen, pe, ver, prev, cnt);
                        Some(Ok(end))
                    }
                    Err((line_start, written)) => {
                        finish_native_req(o, headers, mlen, pe, ver, prev, written);
                        *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                        None
                    }
                }
            }
        });
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_headers_resume_ctl_avx2_inner(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
            let total = b.len();
            let (pos, cnt) = (c.offset as usize, c.count as usize);
            if !(32..=MAX_TOTAL).contains(&total) || pos == 0 || pos >= total || cnt > headers.len() || c.phase != 0 {
                return None;
            }
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`, `pos < total`, `cnt <= headers.len()`.
            unsafe {
                let hstart = headers.as_mut_ptr().add(cnt);
                let hend = headers.as_mut_ptr().add(headers.len());
                match parse_headers_avx2_ctl_fast::<Header>(b, pos, hstart, hend) {
                    Ok((end, more)) => {
                        c.count = (cnt + more) as u32;
                        Some(end)
                    }
                    Err((line_start, more)) => {
                        if more > 0 {
                            c.offset = line_start as u32;
                            c.count = (cnt + more) as u32;
                        }
                        None
                    }
                }
            }
        });
    }
    cfg_not_static_avx512! {
        macro_rules! def_avx2_batch_fn {
            ($($item:tt)*) => {
                /// # Safety
                /// CPU must support AVX2+BMI1+BMI2.
                #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
                #[inline(never)]
                $($item)*
            };
        }
        def_x86_batch_tier_fns!(
            parse_requests_batch_avx2,
            parse_responses_batch_avx2,
            parse_requests_secure_batch_avx2,
            parse_responses_secure_batch_avx2,
            parse_lazy_heads_batch_avx2,
            parse_request_native_avx2_batch,
            parse_response_native_avx2_batch,
            parse_request_secure_native_avx2_batch,
            parse_response_secure_native_avx2_batch,
            parse_lazy_head_avx2_core,
            def_avx2_batch_fn
        );
    }
    #[cold]
    #[inline(never)]
    pub fn restore_compat_count<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], written: usize) {
        let lim = written.min(headers.len());
        for h in &mut headers[..lim] {
            h.write(crate::EMPTY_HEADER);
        }
    }
    cfg_not_static_avx512! {
        macro_rules! def_avx2_compat_fn {
            ($name:ident, $Head:ty, $Ret:ty, $reset:path, |$buf:ident, $out:ident| $parse_line:expr => |$end:ident, $extra:ident| $ret_ok:expr) => {
                /// # Safety
                /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
                #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
                #[inline(never)]
                pub(crate) unsafe fn $name<'b, const RESTORE_ON_ERR: bool>($buf: &'b [u8], $out: &mut $Head, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<$Ret, Error> {
                    debug_assert!($buf.len() >= 32 && $buf.len() <= MAX_TOTAL);
                    let (pos, $extra) = match $parse_line {
                        Ok(v) => v,
                        Err(e) => {
                            $reset($out);
                            return Err(e);
                        }
                    };
                    // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
                    match unsafe { parse_headers_compat_native_avx2::<RESTORE_ON_ERR>($buf, pos, headers) } {
                        Ok(($end, count)) => {
                            $out.count = count;
                            Ok($ret_ok)
                        }
                        Err(e) => {
                            $reset($out);
                            Err(e)
                        }
                    }
                }
            };
        }
        def_avx2_compat_fn!(
            parse_request_avx2_compat,
            RequestHead,
            usize,
            crate::span::reset_request_head,
            |buf, out| {
                // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `32 <= buf.len() <= MAX_TOTAL`.
                unsafe { parse_request_line_avx2_body!('rline, false, buf) }.map(|(m, p, ver, pos, _, _)| {
                    (out.method, out.path, out.version) = (m, p, ver);
                    (pos, ())
                })
            } => |end, _u| end
        );
        def_avx2_compat_fn!(
            parse_response_avx2_compat,
            ResponseHead,
            (usize, bool),
            crate::span::reset_response_head,
            |buf, out| {
                crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
                    // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
                    unsafe { scan_reason_fast_tier::<true>(b, rs) }
                })
                .map(|(ver, code, r, pos, _, rasc)| {
                    (out.version, out.code, out.reason) = (ver, code, r);
                    (pos, rasc)
                })
            } => |end, rasc| (end, rasc)
        );
    }
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline(never)]
    pub(crate) unsafe fn parse_headers_avx2_compat<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Result<(usize, usize), (Error, usize)> {
        debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
        let (cur_pos, written) = if pos < buf.len() {
            // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= buf.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
            match unsafe { parse_headers_avx2_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, pos, hstart, hstart, hend, 0, None) } {
                Ok((end, count, _)) => return Ok((end, count)),
                Err((ls, w, _)) => (ls, w),
            }
        } else {
            (pos, 0)
        };
        // SAFETY: `hstart.add(written)..hend` is a valid uniquely-borrowed slice of uninitialized `crate::Header<'b>` slots.
        let rem = unsafe { core::slice::from_raw_parts_mut(hstart.add(written).cast::<MaybeUninit<crate::Header<'b>>>(), hend.offset_from(hstart) as usize - written) };
        // SAFETY: `swar_parse_headers_into_const` initializes `sp[..more]` with in-bounds ASCII header names.
        unsafe { parse_compat_in_place::<true, _>(buf, rem, |sp| swar_parse_headers_into_const(buf, cur_pos, sp).map(|(end, more, _, _, _, _)| (end, more))) }
            .map(|(end, more)| (end, written + more))
            .map_err(|e| (e, written))
    }
}
#[cfg(target_arch = "x86_64")]
pub use avx2_only::*;

#[cfg(target_arch = "x86_64")]
macro_rules! ctl_or_sse42_headers_body {
    ($core_fn:ident, $b:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
        if FUSED {
            if $pos >= $b.len() {
                return Err(Error::Incomplete);
            }
            let r = if IS_RESP { $core_fn::<Header, true, CTL_HOOK_SEC_RESP>($b, $pos, $hstart, $hstart, $hend, 0, None) } else { $core_fn::<Header, true, CTL_HOOK_SEC_REQ>($b, $pos, $hstart, $hstart, $hend, 0, None) };
            match r {
                Ok((end, cnt, sec_mask)) => return Ok((end, cnt, true, cnt, sec_mask, cnt <= 64)),
                Err((line_start, written, sec_mask)) if written > 0 && line_start < $b.len() => {
                    return sse42_parse_headers_into::<true, IS_RESP>($b, line_start, uninit_headers_from_raw($hstart.add(written), $hend)).map(|(end, more, tail_crlf, us_more, tail_sec, tail_ok)| {
                        let cnt = written + more;
                        let us_idx = if us_more == more { cnt } else { written + us_more };
                        let ok = tail_ok && cnt <= 64;
                        let sm = if ok { sec_mask | if written < 64 { tail_sec << written } else { 0 } } else { 0 };
                        (end, cnt, tail_crlf, us_idx, sm, ok)
                    });
                }
                Err(_) => {}
            }
        } else if $pos < $b.len() {
            match $core_fn::<Header, true, CTL_HOOK_NONE>($b, $pos, $hstart, $hstart, $hend, 0, None) {
                Ok((end, cnt, _)) => return Ok((end, cnt, true, cnt, 0, false)),
                Err((line_start, written, _)) if written > 0 && line_start < $b.len() => {
                    return sse42_parse_headers_into::<false, IS_RESP>($b, line_start, uninit_headers_from_raw($hstart.add(written), $hend))
                        .map(|(end, more, _, _, _, _)| (end, written + more, true, written + more, 0, false));
                }
                Err(_) => {}
            }
        }
        sse42_parse_headers_into::<FUSED, IS_RESP>($b, $pos, uninit_headers_from_raw($hstart, $hend))
    }};
}
cfg_tier!(avx2
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline]
    pub(crate) unsafe fn avx2_ctl_or_sse42_headers<const FUSED: bool, const IS_RESP: bool>(
        b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header,
    ) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX2+BMI1+BMI2 (implying SSE4.2) enabled on this function, `32 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            { ctl_or_sse42_headers_body!(parse_headers_avx2_ctl_core, b, pos, hstart, hend) }
            #[cfg(not(target_arch = "x86_64"))]
            sse42_parse_headers_into::<FUSED, IS_RESP>(b, pos, uninit_headers_from_raw(hstart, hend))
        }
    }
);
cfg_tier!(avx512
    /// # Safety
    /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline]
    pub(crate) unsafe fn avx512_ctl_or_sse42_headers<const FUSED: bool, const IS_RESP: bool>(
        b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header,
    ) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 enabled on this function, `32 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
        unsafe { ctl_or_sse42_headers_body!(parse_headers_avx512_ctl_core, b, pos, hstart, hend) }
    }
);
cfg_tier!(avx2
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline(never)]
    pub(crate) unsafe fn parse_headers_avx2_at(b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `hstart..hend` is valid for writes.
        unsafe { avx2_ctl_or_sse42_headers::<false, false>(b, pos, hstart, hend) }
    }
);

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
        unsafe {
            if t < 32 {
                swar_parse_headers_into_const(b, p, uninit_headers_from_raw(hs, he))
            } else {
                avx2_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he)
            }
        }
    }
}
