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
macro_rules! parse_req_native_body {
    ($b:expr, $slot:expr, $n:ident, $batch:expr, | $ptr:ident, $total:ident, $mlen:ident, $pe:ident, $ver:ident, $hs:ident, $prev:ident, $hstart:ident | $med_body:expr, $tail_body:expr) => {{
        let ($total, $ptr) = ($b.len(), $b.as_ptr());
        let Some(($mlen, $pe, $ver)) = (32..=MAX_TOTAL).contains(&$total).then(|| parse_req_line_native_core::<false>($ptr, $total)).flatten() else {
            return parse_slot_with::<$n, _, _, _>($slot, |h, hdrs| parse_request_native_fallback($b, h, hdrs), Result::is_ok);
        };
        let ($hs, $prev, $hstart) = ($pe + 11, $slot.prev_count(), $slot.headers_uninit_mut().as_mut_ptr().cast::<Header>());
        if let Some(cnt) = try_parse_req_short_native($ptr, $total, $hs, $n, $hstart) {
            $slot.commit_head(make_req_head($mlen, $pe, $ver, cnt), $prev);
            return Ok($total);
        }
        if $batch
            && $total - $hs > 64
            && let Some((end, cnt, _, _)) = try_parse_req_short_batch_avx2::<Header, false>($ptr, $total, $hs, $n, $hstart)
        {
            $slot.commit_head(make_req_head($mlen, $pe, $ver, cnt), $prev);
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
    ($pre:expr, $headers:expr, $batch:expr, $tail_call:expr) => {{
        let (total, cap) = ($pre.len(), $headers.len());
        if !(32..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        let Some((mlen, pe, ver)) = parse_req_line_native_core::<true>(ptr, total) else {
            return (0, 0);
        };
        let (hs, rem, hstart) = (pe + 11, total - (pe + 11), $headers.as_mut_ptr().cast::<Header>());
        if rem <= 32 {
            if rem >= 11 && cap >= 1 && try_parse_req_1hdr_avx2::<Header, true>(ptr, total, hs, hstart) {
                return (pack_secure_req_native(total, 1, mlen, pe, ver, true), 1u64);
            }
            return $tail_call(mlen, pe, ver, hs, hstart);
        }
        if rem <= 64
            && cap >= 2
            && let Some((sec_mask, host_valid)) = try_parse_req_2hdr_avx2::<Header, true>(ptr, total, hs, hstart)
        {
            return (pack_secure_req_native(total, 2, mlen, pe, ver, host_valid), sec_mask);
        }
        if $batch
            && rem > 64
            && let Some((end, cnt, sec_mask, host_valid)) = try_parse_req_short_batch_avx2::<Header, true>(ptr, total, hs, cap, hstart)
        {
            return (pack_secure_req_native(end, cnt, mlen, pe, ver, host_valid), sec_mask);
        }
        if (68..=96).contains(&rem)
            && cap >= 3
            && let Some((sec_mask, host_valid)) = try_parse_req_3hdr_med_avx2::<true>(ptr, total, hs, hstart)
        {
            return (pack_secure_req_native(total, 3, mlen, pe, ver, host_valid), sec_mask);
        }
        $tail_call(mlen, pe, ver, hs, hstart)
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_secure_native_body {
    ($pre:expr, $headers:expr, $count:expr, $batch:expr, $try_short:expr, $ctl_call:expr) => {{
        let (total, cap) = ($pre.len(), $headers.len());
        if !(17..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        if cap >= 1
            && ((32..=76).contains(&total) || ($batch && $try_short && total > 76))
            && let Some((end, ver, code, reason, sec_mask)) = try_parse_resp_1hdr_avx2_core::<true, $batch>(ptr, total, $headers.as_mut_ptr().cast::<Header>())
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
        let (prev, hstart) = ((*$count).min(cap), $headers.as_mut_ptr().cast::<Header>());
        let bail = if total < 32 {
            (hs, 0, 0)
        } else {
            match $ctl_call(hs, hstart, hstart.add(cap)) {
                Ok((end, cnt, sec_mask)) if cnt <= 64 => return (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
                Ok((_, written, _)) => {
                    *$count = prev.max(written);
                    return (0, 0);
                }
                Err(bail) => bail,
            }
        };
        match parse_secure_native_bail::<true>($pre, $headers, $count, bail) {
            Some((end, cnt, sec_mask)) => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
            None => (0, 0),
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
        if ((w as u16) != ($colon_sp as u16)) | (((w >> 16) as u8) == b' ') | (*$ptr.add($at - 1) == b' ') {
            break $lbl;
        }
        <$H>::write_at($hcur, $ptr, $line_start, cp, cp + 2, $at);
        if $hook == CTL_HOOK_SEC_REQ || $hook == CTL_HOOK_SEC_RESP {
            let hit = if $hook == CTL_HOOK_SEC_RESP { sec_first_hit::<true>($nlen, *$ptr.add($line_start)) } else { sec_first_hit::<false>($nlen, *$ptr.add($line_start)) };
            $sec_mask |= u64::from(hit).wrapping_shl($hcur.offset_from($hstart) as u32);
        } else if $hook == CTL_HOOK_INDEX
            && let Some(ref mut hi) = $idx
        {
            record_known_header_slot(hi, core::slice::from_raw_parts($ptr.add($line_start), $nlen), $hcur.offset_from($hstart) as usize);
        }
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_req_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, $hdr_fn:ident, |$hstart:ident, $hs:ident, $m:ident, $p:ident, $ver:ident| $fast:expr) => {{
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
        Some($hdr_fn::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($m, $p, $ver, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, $hdr_fn:ident, |$hstart:ident, $hs:ident, $ver:ident, $code:ident, $r:ident| $fast:expr) => {{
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
        Some($hdr_fn::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($ver, $code, $r, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_native_body {
    ($b:expr, $o:expr, $headers:expr, $batch:expr, $try_short:expr, $long:expr) => {{
        let (total, cap) = ($b.len(), $headers.len());
        if !(32..=MAX_TOTAL).contains(&total) {
            return parse_response_native_fallback($b, $o, $headers);
        }
        if cap >= 1
            && (total <= 76 || ($batch && $try_short && total > 76))
            && let Some((end, ver, code, reason, _)) = try_parse_resp_1hdr_avx2_core::<false, $batch>($b.as_ptr(), total, $headers.as_mut_ptr().cast::<Header>())
        {
            ($o.version, $o.code, $o.reason, $o.count) = (ver, code, reason, 1);
            return Ok(end);
        }
        $long
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_native_mode_pair {
    (req $wrap:ident, $m_one:ident, $m_batch:ident, $vis:vis $one:ident, $batch:ident, $mode:ident, $ret:ty) => {
        $wrap!($m_one $vis unsafe fn $one<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> $ret {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $mode::<N, _>(b, o, false) }
        });
        $wrap!($m_batch pub(crate) unsafe fn $batch<const N: usize, S: BatchSlot<crate::span::RequestN<N>, Head = RequestHead>>(b: &[u8], slot: &mut S, try_short: bool) -> $ret {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $mode::<N, S>(b, slot, try_short) }
        });
    };
    (req_sec $wrap:ident, $m_one:ident, $m_batch:ident, $vis:vis $one:ident, $batch:ident, $mode:ident) => {
        $wrap!($m_one $vis unsafe fn $one(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize) -> (u64, u64) {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $mode(pre, headers, count, false) }
        });
        $wrap!($m_batch pub(crate) unsafe fn $batch(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool) -> (u64, u64) {
            // SAFETY: Required SIMD features verified by caller.
            unsafe { $mode(pre, headers, count, try_short) }
        });
    };
    (resp $wrap:ident, $m_one:ident, $m_batch:ident, $one:ident, $batch:ident, $long:expr) => {
        $wrap!($m_one pub(crate) unsafe fn $one(b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
            // SAFETY: Required SIMD features verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_body!(b, o, headers, false, true, $long(b, o, headers)) }
        });
        $wrap!($m_batch pub(crate) unsafe fn $batch(b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>], try_short: bool) -> Result<usize, Error> {
            // SAFETY: Required SIMD features verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_body!(b, o, headers, true, try_short, $long(b, o, headers)) }
        });
    };
    (resp_sec $wrap:ident, $m_one:ident, $m_batch:ident, $one:ident, $batch:ident, $core:ident) => {
        $wrap!($m_one pub(crate) unsafe fn $one(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize) -> (u64, u64) {
            // SAFETY: Required SIMD features verified by caller; macro checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_resp_secure_native_body!(pre, headers, count, false, true, |hs, hstart, hend| $core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
        $wrap!($m_batch pub(crate) unsafe fn $batch(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool) -> (u64, u64) {
            // SAFETY: Required SIMD features verified by caller; macro checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_resp_secure_native_body!(pre, headers, count, true, try_short, |hs, hstart, hend| $core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! sec_native_host0_prefix {
    ($pre:expr, $ptr:expr, $total:expr, $hs:expr, $hstart:expr, $cap:expr, $min_rem:expr, $max_b0:expr, |$hw:ident| $scan_b0:expr, |$st:ident, $host_len:ident| $masks:expr) => {{
        let (mut scan_hs, mut hcur, mut init_sec, mut host0_valid) = ($hs, $hstart, 0u64, false);
        if $cap >= 1 && $hs + $min_rem <= $total {
            let $hw = read_unaligned_ptr::<u64>($ptr, $hs).to_le();
            if is_host_colon_sp($hw) {
                let (b0, $st) = $scan_b0;
                if (7..=$max_b0).contains(&b0) && $hs + b0 + 2 <= $total && read_unaligned_ptr::<u16>($ptr, $hs + b0).to_le() == u16::from_le_bytes(*b"\r\n") {
                    let $host_len = b0 - 6;
                    let (simple_valid, bad_mask, dot_mask): (bool, u32, u32) = $masks;
                    if simple_valid || ((($hw >> 48) as u8) != b' ' && *$ptr.add($hs + b0 - 1) != b' ') {
                        write_header_len($hstart, $hs, 4, $hs + 6, $host_len);
                        host0_valid = simple_valid || host_valid_from_masks($pre, $hs + 6, $host_len, bad_mask, dot_mask);
                        (scan_hs, hcur, init_sec) = ($hs + b0 + 2, $hstart.add(1), 1u64);
                    }
                }
            }
        }
        (scan_hs, hcur, init_sec, host0_valid)
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_x86_batch_tier_fns {
    (@plain $wrap:ident, $fn_name:ident, $Msg:ident, $Head:ident, $lim:literal, |$head:ident, $slot:ident, $ts:ident| $call:expr) => {
        $wrap!(never pub(crate) unsafe fn $fn_name<const N: usize, S: BatchSlot<crate::span::$Msg<N>, Head = $Head>>(buf: &[u8], out: &mut [S], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            let mut $ts = true;
            // SAFETY: Caller verified target SIMD features for this tier.
            unsafe {
                batch_parse_loop!(buf, out, offsets, |_sl, $head, $slot| {
                    let r = $call;
                    if let Ok(n) = r { $ts = n <= $lim; }
                    r
                })
            }
        });
    };
    (@sec $wrap:ident, $fn_name:ident, $Msg:ident, $Head:ident, $Out:ident, $Status:ident, $lim:literal, $one:ident, $fin_head:ident, $fb_uninit:ident, $check_len:expr) => {
        $wrap!(never pub(crate) unsafe fn $fn_name<const N: usize, S: BatchSlot<crate::span::$Msg<N>, Head = $Head>>(
            buf: &[u8], out: &mut [S], outcomes: &mut [Option<crate::span::$Out>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            let (allow_nat, mut try_short) = ($check_len(cfg), true);
            // SAFETY: Caller verified target SIMD features for this tier.
            unsafe {
                batch_secure_loop!($Status, buf, out, outcomes, offsets, |sl, slot| {
                    let prev = slot.prev_count();
                    let fast = if allow_nat {
                        let ((pre, mh), mut written, hdrs) = (crate::span::secure_native_prefix(sl, cfg), prev, slot.headers_uninit_mut());
                        let pk = $one(pre, hdrs, &mut written, try_short);
                        let cnt = ((pk.0 >> 17) & 0xff) as usize;
                        (pk.0 != 0 && cnt <= N).then(|| crate::span::$fin_head(sl, pre, mh, assume_init_slice(&hdrs[..cnt]), N, pk, cfg)).flatten().map(|r| (r, cnt))
                    } else { None };
                    let res = match fast {
                        Some((Ok((head, st)), _)) => { slot.commit_head(head, prev); Ok(st) }
                        Some((Err(e), cnt)) => { slot.reset_on_err(prev.max(cnt)); Err(e) }
                        None => parse_slot_with::<N, _, _, _>(slot, |h, hdrs| crate::span::$fb_uninit(sl, h, hdrs, cfg).map(|(st, _)| st), |r| matches!(r, Ok(crate::span::$Status::Complete(_)))),
                    };
                    if let Ok(crate::span::$Status::Complete(ref outc)) = res { try_short = outc.consumed <= $lim; }
                    res
                })
            }
        });
    };
    (no_lazy $req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $wrap:ident) => {
        def_x86_batch_tier_fns!(@plain $wrap, $req_fn, RequestN, RequestHead, 96, |head, slot, ts| $req_one(head, slot, ts));
        def_x86_batch_tier_fns!(@plain $wrap, $resp_fn, ResponseN, ResponseHead, 76, |head, slot, ts| parse_slot_with::<N, _, _, _>(slot, |h, hdrs| $resp_one(head, h, hdrs, ts), Result::is_ok));
        def_x86_batch_tier_fns!(@sec $wrap, $sreq_fn, RequestN, RequestHead, SecureOutcome, SecureStatus, 96, $sreq_one, finish_secure_req_native_packed_head, parse_request_secure_with_uninit_headers, |_| true);
        def_x86_batch_tier_fns!(
            @sec $wrap, $sresp_fn, ResponseN, ResponseHead, SecureResponseOutcome, SecureResponseStatus, 76,
            $sresp_one, finish_secure_resp_native_packed_head, parse_response_secure_with_uninit_headers, |c: &crate::span::SecureConfig| !c.has_response_leniency()
        );
    };
    ($req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $lazy_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $lazy_one:ident, $wrap:ident) => {
        def_x86_batch_tier_fns!(no_lazy $req_fn, $resp_fn, $sreq_fn, $sresp_fn, $req_one, $resp_one, $sreq_one, $sresp_one, $wrap);
        $wrap!(never pub(crate) unsafe fn $lazy_fn(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: Caller verified target SIMD features for this tier.
            unsafe {
                batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
                    (if head.len() >= 36 { $lazy_one(head) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| { *slot = h; n })
                })
            }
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
            // SAFETY: Required x86_64 SIMD features verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_compat_native_body!(buf, headers, RESTORE_ON_ERR, $hdr_fn, |hstart, hs, m, p, ver| {
                    if let Some(cnt) = try_parse_req_short_native(buf.as_ptr(), buf.len(), hs, headers.len(), hstart) {
                        return Some(Ok((m, p, ver, buf.len(), cnt)));
                    }
                })
            }
        });
        $wrap!(never $vis unsafe fn $resp_fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
            // SAFETY: Required x86_64 SIMD features verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_compat_native_body!(buf, headers, RESTORE_ON_ERR, $hdr_fn, |_hstart, _hs, _ver, _code, _r| {}) }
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
        let $hstart = $headers.as_mut_ptr().cast::<Header>();
        let $hend = $hstart.add(cap);
        match $scan {
            Ok((end, cnt)) => {
                ($o.version, $o.code, $o.reason, $o.count) = (ver, code, reason, cnt);
                Ok(end)
            }
            Err(bail) => match parse_native_long_bail($b, $headers, bail) {
                Ok((end, cnt)) => {
                    ($o.version, $o.code, $o.reason, $o.count) = (ver, code, reason, cnt);
                    Ok(end)
                }
                Err((e, dirty)) => {
                    crate::span::reset_response_head($o);
                    $o.count = dirty;
                    Err(e)
                }
            },
        }
    }};
}
#[cfg(target_arch = "x86_64")]
#[macro_use]
pub(crate) mod x86_64_ctl {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", kani))]
    use super::*;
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
    macro_rules! alnum_dash_mask_256_tbl {
        ($d:expr, $lo_tbl:expr, $hi_tbl:expr, $m0f:expr, $zero:expr) => {{
            let d = $d;
            let lo = _mm256_shuffle_epi8($lo_tbl, d);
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
    /// Single-mask CTL-first AVX2 header loop with inline 32B header-name validation.
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    pub unsafe fn parse_headers_avx2_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, mut hcur: *mut H, hend: *mut H, mut sec_mask: u64, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2, `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart <= hcur <= hend` is valid for writes.
        unsafe {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if total < 32 || hs >= total {
                return Err((hs, hcur.offset_from(hstart) as usize, sec_mask));
            }
            let (v1, v33, m0f, zero) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let (lo_tbl, hi_tbl) = (_mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast())));
            let (mut line_start, mut chunk_base, mut skip_bit0, safe_end) = (hs, hs, 0u64, avx2_ctl_safe_end(total));
            let (crlf, colon_sp) = (u16::from_le_bytes(*b"\r\n"), u16::from_le_bytes(*b": ") as u32);
            macro_rules! cm {
                ($o:expr) => {
                    ctl_mask_256!(_mm256_loadu_si256(ptr.add($o).cast()), v1, v33)
                };
            }
            macro_rules! pm64 {
                ($a:expr, $b:expr) => {
                    (_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, $a)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, $b)) as u32 as u64) << 32)
                };
            }
            'main: {
                while avx2_ctl_main_in_bounds(safe_end, chunk_base) {
                    let (lo, hi) = avx2_ctl_main_window_offsets(chunk_base);
                    let mut vm = ((cm!(lo) as u64) | ((cm!(hi) as u64) << 32)) & !skip_bit0;
                    if vm == 0 {
                        chunk_base += 64;
                        skip_bit0 = 0;
                        while avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
                            let [o0, o1, o2, o3] = avx2_ctl_fast_skip_offsets(chunk_base);
                            let (p0, p1) = (_mm256_add_epi8(_mm256_loadu_si256(ptr.add(o0).cast()), v1), _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o1).cast()), v1));
                            let (p2, p3) = (_mm256_add_epi8(_mm256_loadu_si256(ptr.add(o2).cast()), v1), _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o3).cast()), v1));
                            let any = _mm256_cmpgt_epi8(v33, _mm256_min_epi8(_mm256_min_epi8(p0, p1), _mm256_min_epi8(p2, p3)));
                            if _mm256_testz_si256(any, any) == 0 {
                                vm = pm64!(p0, p1);
                                if vm == 0 {
                                    chunk_base += 64;
                                    vm = pm64!(p2, p3);
                                }
                                break;
                            }
                            chunk_base += 128;
                        }
                        if vm == 0 {
                            continue;
                        }
                    }
                    ctl_emit_loop!('main, false, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(line_start).cast()), lo_tbl, hi_tbl, m0f, zero).trailing_zeros() as usize;
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    chunk_base += 64;
                    skip_bit0 = u64::from(line_start > chunk_base);
                }
                loop {
                    if chunk_base >= total {
                        if !STOP_ON_EMPTY && line_start == total {
                            return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        break 'main;
                    }
                    let (mut vm, is_last) = match avx2_ctl_tail_plan(total, chunk_base) {
                        Avx2CtlTailPlan::Full64 { lo, hi } => (((cm!(lo) as u64) | ((cm!(hi) as u64) << 32)) & !skip_bit0, false),
                        Avx2CtlTailPlan::Tail32 { off, rshift } => (((cm!(off) >> rshift) as u64) & !skip_bit0, true),
                        Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => (((cm!(lo) as u64) | ((cm!(hi) as u64) << lshift)) & !skip_bit0, true),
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
        /// Single-mask CTL-first AVX2 header loop returning packed `(end_or_ls_with_ok_bit, count)` in two registers (`rax:rdx`, zero SRET/stack args).
        /// # Safety
        /// CPU must support AVX2+BMI1+BMI2; `buf.len() <= MAX_TOTAL` and `hstart..hend` is valid for writes.
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
        #[inline(never)]
        unsafe fn parse_headers_avx2_ctl_plain_packed<'b, H: HeaderOut<'b>>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H, hend: *mut H) -> (usize, usize) {
            // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
            unsafe {
                match parse_headers_avx2_ctl_core::<H, true, CTL_HOOK_NONE>(core::slice::from_raw_parts(ptr, total), hs, hstart, hstart, hend, 0, None) {
                    Ok((end, cnt, _)) => (end | (1usize << 63), cnt),
                    Err((ls, w, _)) => (ls, w),
                }
            }
        }
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
        #[inline(never)]
        pub(crate) unsafe fn parse_headers_avx2_ctl_sec_packed<const HOOK: u8>(
            ptr: *const u8, total: usize, hs: usize, hstart: *mut Header, hcur: *mut Header, hend: *mut Header,
        ) -> (u64, u64) {
            let init_sec = u64::from(hcur != hstart);
            // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
            unsafe {
                match parse_headers_avx2_ctl_core::<Header, true, HOOK>(core::slice::from_raw_parts(ptr, total), hs, hstart, hcur, hend, init_sec, None) {
                    Ok((end, cnt, sec)) => ((1u64 << 63) | ((cnt as u64) << 32) | (end as u64), sec),
                    Err((ls, w, sec)) => (((w as u64) << 32) | (ls as u64), sec),
                }
            }
        }
        /// # Safety
        /// CPU must support AVX2+BMI1+BMI2; `buf.len() <= MAX_TOTAL` and `hstart..hend` is valid for writes.
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
        #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
        pub(crate) unsafe fn parse_headers_avx2_ctl_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H) -> Result<(usize, usize), (usize, usize)> {
            // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_plain_packed`.
            let (tag_pos, cnt) = unsafe { parse_headers_avx2_ctl_plain_packed::<H>(buf.as_ptr(), buf.len(), hs, hstart, hend) };
            if (tag_pos as isize) < 0 { Ok((tag_pos & !(1usize << 63), cnt)) } else { Err((tag_pos, cnt)) }
        }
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
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cold]
#[inline(never)]
pub(crate) unsafe fn parse_req_method_slow(ptr: *const u8, _w0: u32) -> Option<usize> {
    // SAFETY: Caller guarantees `total >= 32`.
    let w8 = unsafe { core::ptr::read_unaligned(ptr as *const u64) }.to_le();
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
            let ((v_off, v_lim), (lo_t, hi_t, m0f, z)) = ((_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8)), nibble_lut_init!(256 PCHAR_LO_T));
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
        (@emit $(#[$a:meta])* ; $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            $(#[$a])*
            $($item)*
        };
        (inline $($item:tt)*) => { def_avx2_ctl_fn!(@emit #[inline] ; $($item)*); };
        (inline_always $($item:tt)*) => {
            def_avx2_ctl_fn!(
                @emit
                #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), inline)]
                #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] ;
                $($item)*
            );
        };
        (always_only $($item:tt)*) => { def_avx2_ctl_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] ; $($item)*); };
        (never $($item:tt)*) => { def_avx2_ctl_fn!(@emit #[inline(never)] ; $($item)*); };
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
    def_avx2_ctl_fn!(inline unsafe fn host_masks_from_v0(ptr: *const u8, hs: usize, host_len: usize, v0: __m256i) -> (bool, u32, u32) {
        // SAFETY: Caller verified AVX2 and in-bounds `ptr` for `hs + 6 + host_len`.
        unsafe {
            let (raw_bad, raw_dots) = host_char_masks_256(v0);
            let len_mask = (1u32 << host_len) - 1;
            let (bad_mask, dot_mask) = ((raw_bad >> 6) & len_mask, (raw_dots >> 6) & len_mask);
            (host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask), bad_mask, dot_mask)
        }
    });
    def_avx2_ctl_fn!(inline unsafe fn host_valid_from_v0(ptr: *const u8, total: usize, hs: usize, host_len: usize, v0: __m256i) -> bool {
        // SAFETY: Caller verified AVX2 and `ptr` is valid for `total` bytes.
        unsafe {
            let (simple, bad_mask, dot_mask) = host_masks_from_v0(ptr, hs, host_len, v0);
            simple || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask)
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_request_secure_native_long(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= pre.len() <= MAX_TOTAL`; `pe + 11 < pre.len()`.
            unsafe {
                let (hs, cap, hstart, total, ptr) = (pe + 11, headers.len(), headers.as_mut_ptr().cast::<Header>(), pre.len(), pre.as_ptr());
                let (scan_hs, hcur, _init_sec, host0_valid) = sec_native_host0_prefix!(
                    pre, ptr, total, hs, hstart, cap, 32, 29,
                    |_hw| { let v0 = _mm256_loadu_si256(ptr.add(hs).cast()); (ctl_mask_256!(v0, _mm256_set1_epi8(1), _mm256_set1_epi8(33)).trailing_zeros() as usize, v0) },
                    |v0, host_len| host_masks_from_v0(ptr, hs, host_len, v0)
                );
                let (tag, sec) = parse_headers_avx2_ctl_sec_packed::<CTL_HOOK_SEC_REQ>(ptr, total, scan_hs, hstart, hcur, hstart.add(cap));
                let (pos, cnt) = ((tag as u32) as usize, ((tag >> 32) & 0x7fff_ffff) as usize);
                let res = if (tag as i64) < 0 { Ok((pos, cnt, sec)) } else { Err((pos, cnt, sec)) };
                finish_secure_native_req_ctl(pre, headers, count, (mlen, pe, ver, host0_valid), res)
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
                let ok = host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask) || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask);
                if ok { H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4); }
                return ok;
            }
            let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
            if (((hw & 0x0000_ffff_dfdf_dfdf) ^ u64::from_le_bytes(*b"HOST: \0\0")) | ((tail8 >> 32) ^ u64::from(u32::from_le_bytes(*b"\r\n\r\n")))) != 0
                || ((hw >> 48) as u8) == b' '
                || ((tail8 >> 24) as u8) == b' '
            {
                return false;
            }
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
            if ctl_bad == 0 { H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4); }
            ctl_bad == 0
        }
    });
    def_avx2_ctl_fn!(inline_always unsafe fn parse_single_hdr_tail_avx2<'b, H: HeaderOut<'b>>(ptr: *const u8, total: usize, ls: usize, eol: usize, dst: *mut H) -> Option<usize> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total`, `ls < eol <= total`, and `dst` is valid for 1 write.
        unsafe {
            let (off, sh) = hdr_tail_window_32(total, ls);
            let n = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off).cast())) >> sh).trailing_zeros() as usize;
            let cp = ls + n;
            if n.wrapping_sub(1) < 31 && cp + 2 < eol && read_unaligned_ptr::<u16>(ptr, cp).to_le() == u16::from_le_bytes(*b": ") && *ptr.add(cp + 2) != b' ' {
                H::write_at(dst, ptr, ls, cp, cp + 2, eol);
                return Some(n);
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline_always unsafe fn finish_req_2hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(
        ptr: *const u8, total: usize, hs: usize, eol0: usize, eol1: usize, v0: __m256i, hstart: *mut H,
    ) -> Option<(u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total`, `hs + 6 <= eol0`, `eol0 + 2 < eol1 <= total`, and `hstart` valid for 2 writes.
        unsafe {
            let ls1 = eol0 + 2;
            let n1 = parse_single_hdr_tail_avx2(ptr, total, ls1, eol1, hstart.add(1))?;
            H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
            let (sec_mask, host_valid) = if SECURE { (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1), host_valid_from_v0(ptr, total, hs, eol0 - hs - 6, v0)) } else { (0, false) };
            Some((sec_mask, host_valid))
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
                let (hw, e0w, tail8) = (read_unaligned_ptr::<u64>(ptr, hs).to_le(), read_unaligned_ptr::<u32>(ptr, eol0 - 1).to_le(), read_unaligned_ptr::<u64>(ptr, total - 8).to_le());
                let bad_lit = ((hw & 0x0000_ffff_dfdf_dfdf) ^ u64::from_le_bytes(*b"HOST: \0\0"))
                    | ((tail8 >> 32) ^ u64::from(u32::from_le_bytes(*b"\r\n\r\n")))
                    | u64::from(((e0w >> 8) as u16) ^ u16::from_le_bytes(*b"\r\n"));
                if bad_lit == 0 && ((hw >> 48) as u8) != b' ' && (e0w as u8) != b' ' && ((tail8 >> 24) as u8) != b' ' {
                    return finish_req_2hdr_avx2::<H, SECURE>(ptr, total, hs, eol0, eol1, v0, hstart);
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_req_3hdr_med_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut Header) -> Option<(u64, bool)> {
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
                let bad_lit = ((hw & 0x0000_ffff_dfdf_dfdf) ^ u64::from_le_bytes(*b"HOST: \0\0"))
                    | u64::from(read_unaligned_ptr::<u16>(ptr, eol0).to_le() ^ u16::from_le_bytes(*b"\r\n"))
                    | u64::from(read_unaligned_ptr::<u32>(ptr, eol2).to_le() ^ u32::from_le_bytes(*b"\r\n\r\n"));
                if bad_lit == 0 && ((hw >> 48) as u8) != b' ' && *ptr.add(eol0 - 1) != b' ' {
                    let (ls1, ls2) = (eol0 + 2, eol1 + 2);
                    let (n1, n2) = if ls2 + 16 <= total {
                        let (m0f, zero) = (_mm_set1_epi8(0x0f), _mm_setzero_si128());
                        let (lo_tbl, hi_tbl) = (_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()), _mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
                        let m1 = _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_tbl, hi_tbl, m0f, _mm_loadu_si128(ptr.add(ls1).cast())), zero)) as u32;
                        let m2 = _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_tbl, hi_tbl, m0f, _mm_loadu_si128(ptr.add(ls2).cast())), zero)) as u32;
                        if m1 != 0 && m2 != 0 {
                            (m1.trailing_zeros() as usize, m2.trailing_zeros() as usize)
                        } else {
                            return None;
                        }
                    } else {
                        let ((off1, sh1), (off2, sh2)) = (hdr_tail_window_32(total, ls1), hdr_tail_window_32(total, ls2));
                        let (m0f, zero) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256());
                        let (lo_tbl, hi_tbl) = (_mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast())));
                        (
                            (alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(off1).cast()), lo_tbl, hi_tbl, m0f, zero) >> sh1).trailing_zeros() as usize,
                            (alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(off2).cast()), lo_tbl, hi_tbl, m0f, zero) >> sh2).trailing_zeros() as usize,
                        )
                    };
                    if n1.wrapping_sub(1) < 31
                        && n2.wrapping_sub(1) < 31
                        && let Some(vs1) = check_hdr_fast::<true>(ptr, ls1, eol1, n1)
                        && let Some(vs2) = check_hdr_fast::<false>(ptr, ls2, eol2, n2)
                    {
                        let host_len = b0 - 6;
                        write_header_len(hstart, hs, 4, hs + 6, host_len);
                        write_header_len(hstart.add(1), ls1, n1, vs1, eol1 - vs1);
                        write_header_len(hstart.add(2), ls2, n2, vs2, eol2 - vs2);
                        let (sec_mask, host_valid) = if SECURE {
                            let host_valid = b0 <= 32 && host_valid_from_v0(ptr, total, hs, host_len, v0);
                            (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1) | (u64::from(sec_first_hit::<false>(n2, *ptr.add(ls2))) << 2), host_valid)
                        } else {
                            (0, false)
                        };
                        return Some((sec_mask, host_valid));
                    }
                }
            }
            None
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(always_only pub(crate) unsafe fn parse_request_secure_native_avx2_mode(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_req_secure_native_body!(pre, headers, try_short, |mlen, pe, ver, _hs, _hstart| parse_request_secure_native_long(pre, headers, count, mlen, pe, ver)) }
        });
        def_native_mode_pair!(req_sec def_avx2_ctl_fn, always_only, inline, pub(crate) parse_request_secure_native_avx2, parse_request_secure_native_avx2_batch, parse_request_secure_native_avx2_mode);
    }
    def_avx2_ctl_fn!(inline pub(crate) unsafe fn try_parse_resp_1hdr_avx2_core<const SECURE: bool, const BATCH: bool>(
        ptr: *const u8, total: usize, hstart: *mut Header,
    ) -> Option<(usize, u8, u16, Span, u64)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total` (and `total <= 76` when `!BATCH`, `total > 76` when `BATCH && total > 76`), and `hstart` is valid for 1 write.
        unsafe {
            let (w8, w4) = (read_unaligned_ptr::<u64>(ptr, 0).to_le(), read_unaligned_ptr::<u32>(ptr, 9).to_le());
            let (d0, d1, d2) = ((w4 as u8).wrapping_sub(b'0'), ((w4 >> 8) as u8).wrapping_sub(b'0'), ((w4 >> 16) as u8).wrapping_sub(b'0'));
            let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
            if pre_bad != 0 || d0 > 9 || d1 > 9 || d2 > 9 {
                return None;
            }
            let (c1, c33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let (b0, eol1) = if BATCH && total > 76 {
                let (v0, v1) = (_mm256_loadu_si256(ptr.add(12).cast()), _mm256_loadu_si256(ptr.add(44).cast()));
                let ctl = (ctl_mask_256!(v0, c1, c33) as u64) | ((ctl_mask_256!(v1, c1, c33) as u64) << 32);
                let b0 = ctl.trailing_zeros() as usize;
                if !(1..=30).contains(&b0) || read_unaligned_ptr::<u16>(ptr, 12 + b0).to_le() != u16::from_le_bytes(*b"\r\n") {
                    return None;
                }
                let rest = ctl & !(3u64 << b0);
                let b1 = rest.trailing_zeros() as usize;
                if !(b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, 12 + b1).to_le() == u32::from_le_bytes(*b"\r\n\r\n")) {
                    return None;
                }
                (b0, 12 + b1)
            } else {
                let rem12 = total - 12;
                let ctl_all = if total >= 44 {
                    (ctl_mask_256!(_mm256_loadu_si256(ptr.add(12).cast()), c1, c33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), c1, c33) as u64) << (total - 44))
                } else {
                    (ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), c1, c33) >> (44 - total)) as u64
                };
                let b0 = ctl_all.trailing_zeros() as usize;
                if !(b0 >= 1 && b0 + 7 <= rem12 && ctl_all == ((3u64 << b0) | (0xFu64 << (rem12 - 4))))
                    || read_unaligned_ptr::<u16>(ptr, 12 + b0).to_le() != u16::from_le_bytes(*b"\r\n")
                    || read_unaligned_ptr::<u32>(ptr, total - 4).to_le() != u32::from_le_bytes(*b"\r\n\r\n")
                {
                    return None;
                }
                (b0, total - 4)
            };
            let hs = 14 + b0;
            let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
            if *ptr.add(eol1 - 1) == b' ' || (SECURE && code.wrapping_sub(100) >= 500) {
                return None;
            }
            let n0 = parse_single_hdr_tail_avx2(ptr, total, hs, eol1, hstart)?;
            let ver = ((w8 >> 56) & 1) as u8;
            let reason = Span { off: 13, len: (b0 - 1) as u32 };
            let sec_mask = if SECURE { u64::from(sec_first_hit::<true>(n0, *ptr.add(hs))) } else { 0 };
            Some((eol1 + 4, ver, code, reason, sec_mask))
        }
    });
    cfg_not_static_avx512! {
        def_native_mode_pair!(resp_sec def_avx2_ctl_fn, never, inline, parse_response_secure_native_avx2, parse_response_secure_native_avx2_batch, parse_headers_avx2_ctl_core);
        def_avx2_ctl_fn!(inline pub unsafe fn parse_request_native_med<const N: usize, S: BatchSlot<crate::span::RequestN<N>, Head = RequestHead>>(
            b: &[u8], slot: &mut S, mlen: usize, pe: usize, ver: u8,
        ) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`; `68 <= b.len() - (pe + 11) <= 96`; `N >= 3`.
            unsafe {
                let (hs, prev, hstart) = (pe + 11, slot.prev_count(), slot.headers_uninit_mut().as_mut_ptr().cast::<Header>());
                if try_parse_req_3hdr_med_avx2::<false>(b.as_ptr(), b.len(), hs, hstart).is_some() {
                    slot.commit_head(make_req_head(mlen, pe, ver, 3), prev);
                    return Ok(b.len());
                }
                finish_native_req_ctl_slot::<N, S>(b, slot, (mlen, pe, ver, prev), parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)))
            }
        });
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
            let eol0 = hs + b0;
            if !(7..=60).contains(&b0) || *ptr.add(eol0 - 1) == b' ' {
                return None;
            }
            if ((ctl >> b0) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, eol0).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                if SECURE && (b0 > 32 || !host_valid_from_v0(ptr, total, hs, b0 - 6, v0)) {
                    return None;
                }
                H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                return Some((eol0 + 4, 1, 1u64, SECURE));
            }
            if cap >= 2 && b0 <= 32 && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n") {
                let rest = ctl & !(3u64 << b0);
                let b1 = rest.trailing_zeros() as usize;
                if b1 > b0 + 4 && b1 <= 60 && ((rest >> b1) & 0xF) == 0xF && read_unaligned_ptr::<u32>(ptr, hs + b1).to_le() == u32::from_le_bytes(*b"\r\n\r\n") {
                    let eol1 = hs + b1;
                    if *ptr.add(eol1 - 1) == b' ' {
                        return None;
                    }
                    if let Some((sec_mask, host_valid)) = finish_req_2hdr_avx2::<H, SECURE>(ptr, total, hs, eol0, eol1, v0, hstart) {
                        return Some((eol1 + 4, 2, sec_mask, host_valid));
                    }
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline_always pub(crate) unsafe fn try_parse_req_short_native<'b, H: HeaderOut<'b>>(ptr: *const u8, msg_total: usize, hs: usize, cap: usize, hstart: *mut H) -> Option<usize> {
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
        def_avx2_ctl_fn!(always_only unsafe fn parse_request_native_avx2_mode<const N: usize, S: BatchSlot<crate::span::RequestN<N>, Head = RequestHead>>(
            b: &[u8], slot: &mut S, try_short: bool,
        ) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_native_body!(
                    b, slot, N, try_short,
                    |_ptr, _total, mlen, pe, ver, hs, prev, hstart| return parse_request_native_med::<N, S>(b, slot, mlen, pe, ver),
                    finish_native_req_ctl_slot::<N, S>(b, slot, (mlen, pe, ver, prev), parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)))
                )
            }
        });
        def_native_mode_pair!(req def_avx2_ctl_fn, always_only, inline, pub parse_request_native_avx2, parse_request_native_avx2_batch, parse_request_native_avx2_mode, Result<usize, Error>);
        def_avx2_ctl_fn!(inline pub(crate) unsafe fn parse_response_native_long(b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_long_body!(b, o, headers, |hs, hstart, hend| parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hend)) }
        });
        def_native_mode_pair!(resp def_avx2_ctl_fn, always_only, inline, parse_response_native_avx2, parse_response_native_avx2_batch, parse_response_native_long);
    }
    def_x86_compat_pair!(@compat_hdrs def_avx2_ctl_fn, never, inline, pub(crate) fn parse_headers_compat_native_avx2, fn parse_headers_avx2_compat, parse_headers_avx2_ctl_core);
    cfg_not_static_avx512! {
        def_x86_compat_pair!(@compat_native def_avx2_ctl_fn, pub, fn parse_request_compat_native_avx2_inner, fn parse_response_compat_native_avx2_inner, parse_headers_compat_native_avx2);
        def_resume_pair!(x64 def_avx2_ctl_fn, 32, parse_request_resume_fresh_avx2_inner, parse_headers_resume_ctl_avx2_inner, |b, p, hs, he| parse_headers_avx2_ctl_fast::<Header>(b, p, hs, he));
        def_avx2_ctl_fn!(inline unsafe fn parse_lazy_head_avx2_batch_one(
            buf: &[u8], off: usize, head: &[u8], lf: __m256i, v14: __m256i, scan_base: &mut usize, scan_mask: &mut u64,
        ) -> Result<(crate::lazy::LazyHead, usize), Error> {
            let (bptr, blen, tot) = (buf.as_ptr(), buf.len(), head.len());
            // SAFETY: Caller verified AVX2+BMI1+BMI2, `off + tot <= blen`, and `tot >= 36`.
            unsafe {
                let (ms, ps, ver, hs) = parse_lazy_req_line_x86!(head, bptr.add(off), tot);
                let (abs_hs, abs_lim) = (off + hs, off + tot);
                macro_rules! scan_m {
                    ($base:expr, $mask:expr, $save:expr) => {{
                        let mut m: u64 = $mask;
                        while m != 0 {
                            let at = $base + m.trailing_zeros() as usize;
                            m &= m - 1;
                            if at < abs_lim {
                                avx2_blank_check!(bptr, abs_lim, at, |e, c| {
                                    (*scan_base, *scan_mask) = if $save && c < $base + 64 { ($base, m & !((1u64 << (c - $base)) - 1)) } else { (0, 0) };
                                    return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: (e - off) as u32 }, c - off));
                                });
                            }
                        }
                    }};
                }
                let mut bp = abs_hs;
                if *scan_mask != 0 && abs_hs >= *scan_base && abs_hs < *scan_base + 64 {
                    scan_m!(*scan_base, *scan_mask & !((1u64 << (abs_hs - *scan_base)) - 1), true);
                    bp = *scan_base + 64;
                }
                while bp + 64 <= blen && bp < abs_lim {
                    let (h0, h1) = (avx2_blank_hit32!(bptr, lf, v14, bp), avx2_blank_hit32!(bptr, lf, v14, bp + 32));
                    let any = _mm256_or_si256(h0, h1);
                    if _mm256_testz_si256(any, any) == 0 {
                        scan_m!(bp, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32), true);
                    }
                    bp += 64;
                }
                while bp < abs_lim {
                    let (at0, skip) = if bp + 32 <= abs_lim { (bp, 0) } else { (abs_lim - 32, bp - (abs_lim - 32)) };
                    let h = avx2_blank_hit32!(bptr, lf, v14, at0);
                    if _mm256_testz_si256(h, h) == 0 {
                        scan_m!(at0, ((_mm256_movemask_epi8(h) as u32) & !((1u32 << (skip & 31)) - 1)) as u64, false);
                    }
                    bp = at0 + 32;
                }
                *scan_mask = 0;
                Err(Error::Incomplete)
            }
        });
        def_avx2_ctl_fn!(never pub(crate) unsafe fn parse_lazy_heads_batch_avx2(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: Caller verified AVX2+BMI1+BMI2.
            unsafe {
                let (lf, v14, mut scan_base, mut scan_mask) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), 0usize, 0u64);
                batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
                    let off = head.as_ptr().offset_from(buf.as_ptr()) as usize;
                    (if head.len() >= 36 { parse_lazy_head_avx2_batch_one(buf, off, head, lf, v14, &mut scan_base, &mut scan_mask) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| { *slot = h; n })
                })
            }
        });
        def_x86_batch_tier_fns!(
            no_lazy parse_requests_batch_avx2, parse_responses_batch_avx2, parse_requests_secure_batch_avx2, parse_responses_secure_batch_avx2,
            parse_request_native_avx2_batch, parse_response_native_avx2_batch, parse_request_secure_native_avx2_batch, parse_response_secure_native_avx2_batch,
            def_avx2_ctl_fn
        );
        def_x86_compat_pair!(def_avx2_ctl_fn, parse_request_avx2_compat, parse_response_avx2_compat, parse_headers_avx2_compat);
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) use avx2_only::*;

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
                    return sse42_parse_headers_into::<FUSED, IS_RESP>($b, line_start, uninit_headers_from_raw($hstart.add(written), $hend)).map(|(end, more, tail_crlf, us_more, tail_sec, tail_ok)| {
                        let cnt = written + more;
                        if !FUSED {
                            return (end, cnt, true, cnt, 0, false);
                        }
                        let (us_idx, ok) = (if us_more == more { cnt } else { written + us_more }, tail_ok && cnt <= 64);
                        (end, cnt, tail_crlf, us_idx, if ok { sec_mask | if written < 64 { tail_sec << written } else { 0 } } else { 0 }, ok)
                    });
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
pub use avx2_only::parse_request_native_avx2 as parse_request_native_long;
