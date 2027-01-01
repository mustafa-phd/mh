//! AVX-512F/BW/VL HTTP/1.x request, response, secure, compat, lazy, and batch kernels.

#[cfg(target_arch = "x86_64")]
use super::*;

#[cfg(any(target_arch = "x86_64", kani))]
#[inline(always)]
pub(crate) const fn avx512_ctl_tail_mask(rem: usize) -> u64 {
    if rem >= 64 {
        u64::MAX
    } else {
        (1u64 << rem) - 1
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) mod avx512_only {
    #[cfg(target_arch = "x86_64")]
    use super::*;
    macro_rules! alnum_dash_mask_512_tbl {
        ($v:expr, $lo_tbl:expr, $hi_tbl:expr, $m0f:expr, $zero:expr) => {{
            let v = $v;
            let lo = _mm512_shuffle_epi8($lo_tbl, _mm512_and_si512(v, $m0f));
            let hi = _mm512_shuffle_epi8($hi_tbl, _mm512_and_si512(_mm512_srli_epi16(v, 4), $m0f));
            _mm512_cmpeq_epi8_mask(_mm512_and_si512(lo, hi), $zero)
        }};
    }
    /// 64-byte control-first AVX-512 header loop with 128B fast-skip and masked short tail loads.
    /// # Safety
    /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2; `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart <= hcur <= hend` valid for writes.
    #[cfg_attr(
        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
        target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
    )]
    #[inline]
    pub(crate) unsafe fn parse_headers_avx512_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, mut hcur: *mut H, hend: *mut H, mut sec_mask: u64, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and valid slice/header output bounds.
        unsafe {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if hs >= total {
                return Err((hs, hcur.offset_from(hstart) as usize, sec_mask));
            }
            let (v1, v33) = (_mm512_set1_epi8(1), _mm512_set1_epi8(33));
            let (m0f, zero) = (_mm512_set1_epi8(0x0f), _mm512_setzero_si512());
            let lo_tbl = _mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            let mut line_start = hs;
            let mut chunk_base = hs;
            let mut skip_bit0 = 0u64;
            let main_end = total.saturating_sub(2);
            let crlf = u16::from_le_bytes(*b"\r\n");
            let colon_sp = u16::from_le_bytes(*b": ") as u32;
            'main: {
                while chunk_base + 64 <= main_end {
                    let mut v = _mm512_loadu_si512(ptr.add(chunk_base).cast());
                    let mut vm = _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(v, v1)) & !skip_bit0;
                    if vm == 0 {
                        chunk_base += 64;
                        skip_bit0 = 0;
                        while chunk_base + 128 <= main_end {
                            let r0 = _mm512_loadu_si512(ptr.add(chunk_base).cast());
                            let r1 = _mm512_loadu_si512(ptr.add(chunk_base + 64).cast());
                            let p0 = _mm512_add_epi8(r0, v1);
                            let p1 = _mm512_add_epi8(r1, v1);
                            if _mm512_cmpgt_epi8_mask(v33, _mm512_min_epi8(p0, p1)) != 0 {
                                vm = _mm512_cmpgt_epi8_mask(v33, p0);
                                if vm != 0 {
                                    v = r0;
                                } else {
                                    chunk_base += 64;
                                    v = r1;
                                    vm = _mm512_cmpgt_epi8_mask(v33, p1);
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
                    let non_alnum = alnum_dash_mask_512_tbl!(v, lo_tbl, hi_tbl, m0f, zero);
                    ctl_emit_loop!('main, false, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = if line_start >= chunk_base {
                            (non_alnum >> (line_start - chunk_base)).trailing_zeros() as usize
                        } else if line_start + 64 <= total {
                            alnum_dash_mask_512_tbl!(_mm512_loadu_si512(ptr.add(line_start).cast()), lo_tbl, hi_tbl, m0f, zero).trailing_zeros() as usize
                        } else {
                            let lk = avx512_ctl_tail_mask(total - line_start);
                            let lv = _mm512_maskz_loadu_epi8(lk, ptr.add(line_start).cast());
                            (alnum_dash_mask_512_tbl!(lv, lo_tbl, hi_tbl, m0f, zero) | !lk).trailing_zeros() as usize
                        };
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    chunk_base += 64;
                    skip_bit0 = next_skip;
                }
                while chunk_base < total {
                    let rem = total - chunk_base;
                    let k = avx512_ctl_tail_mask(rem);
                    let v = if rem >= 64 { _mm512_loadu_si512(ptr.add(chunk_base).cast()) } else { _mm512_maskz_loadu_epi8(k, ptr.add(chunk_base).cast()) };
                    let mut vm = _mm512_mask_cmpgt_epi8_mask(k, v33, _mm512_add_epi8(v, v1)) & !skip_bit0;
                    let non_alnum = alnum_dash_mask_512_tbl!(v, lo_tbl, hi_tbl, m0f, zero) | !k;
                    ctl_emit_loop!('main, true, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = if line_start >= chunk_base {
                            (non_alnum >> (line_start - chunk_base)).trailing_zeros() as usize
                        } else {
                            let lk = avx512_ctl_tail_mask(total - line_start);
                            let lv = _mm512_maskz_loadu_epi8(lk, ptr.add(line_start).cast());
                            (alnum_dash_mask_512_tbl!(lv, lo_tbl, hi_tbl, m0f, zero) | !lk).trailing_zeros() as usize
                        };
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    if rem < 64 {
                        break;
                    }
                    chunk_base += 64;
                    skip_bit0 = u64::from(*ptr.add(chunk_base - 1) == b'\r');
                }
                if !STOP_ON_EMPTY && line_start == total {
                    return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                }
            }
            Err((line_start, hcur.offset_from(hstart) as usize, sec_mask))
        }
    }
    macro_rules! def_avx512_ctl_fn {
        (inline_dyn $($fn_item:tt)*) => {
            /// # Safety
            /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
            #[cfg_attr(
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
                target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"),
                inline(never)
            )]
            #[cfg_attr(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline)]
            $($fn_item)*
        };
        (never $($fn_item:tt)*) => {
            /// # Safety
            /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
            #[cfg_attr(
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
                target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
            )]
            #[inline(never)]
            $($fn_item)*
        };
    }
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_native_avx512_mode<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_req_native_body!` checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_req_native_body!(
                b,
                o,
                N,
                try_short,
                |ptr, total, mlen, pe, ver, hs, prev, hstart| {
                    let _ = (ptr, total, mlen, pe, ver, hs, prev, hstart);
                },
                match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hstart.add(N), 0, None) {
                    Ok((end, cnt, _)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                        Ok(end)
                    }
                    Err((ls, w, _)) => {
                        let mut h = RequestHead { count: prev, ..RequestHead::default() };
                        let r = parse_request_native_long_bail(b, &mut h, &mut o.headers, (mlen, pe, ver, prev), (ls, w));
                        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
                        r
                    }
                }
            )
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_native_avx512<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_request_native_avx512_mode::<N>(b, o, false) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_native_avx512_batch<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_request_native_avx512_mode::<N>(b, o, try_short) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_response_native_avx512_mode<const BATCH: bool>(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_resp_native_body!(b, o, headers, BATCH, parse_resp_native_long_body!(b, o, headers, |hs, hstart, hend| {
                parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hend, 0, None).map(|(e, c, _)| (e, c)).map_err(|(ls, w, _)| (ls, w))
            }))
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_response_native_avx512(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_response_native_avx512_mode::<false>(b, o, headers) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_response_native_avx512_batch(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_response_native_avx512_mode::<true>(b, o, headers) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_secure_native_avx512_mode<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_req_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
        unsafe {
            parse_req_secure_native_body!(pre, o, N, try_short, |mlen, pe, ver, hs, hstart| {
                let (total, ptr) = (pre.len(), pre.as_ptr());
                let (mut scan_hs, mut hcur, mut init_sec, mut host0_valid) = (hs, hstart, 0u64, false);
                if N >= 1 && hs + 10 <= total {
                    let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                    if is_host_colon_sp(hw) {
                        let rem_h = (total - hs).min(64);
                        let kh = avx512_ctl_tail_mask(rem_h);
                        let v0 = if rem_h >= 64 { _mm512_loadu_si512(ptr.add(hs).cast()) } else { _mm512_maskz_loadu_epi8(kh, ptr.add(hs).cast()) };
                        let b0 = _mm512_mask_cmpgt_epi8_mask(kh, _mm512_set1_epi8(33), _mm512_add_epi8(v0, _mm512_set1_epi8(1))).trailing_zeros() as usize;
                        if (7..=38).contains(&b0) && hs + b0 + 2 <= total && read_unaligned_ptr::<u16>(ptr, hs + b0).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let host_len = b0 - 6;
                            let lo = _mm512_or_si512(v0, _mm512_set1_epi8(0x20));
                            let is_alpha = _mm512_mask_cmple_epu8_mask(kh, _mm512_sub_epi8(lo, _mm512_set1_epi8(b'a' as i8)), _mm512_set1_epi8(25));
                            let is_digit = _mm512_mask_cmple_epu8_mask(kh, _mm512_sub_epi8(v0, _mm512_set1_epi8(b'0' as i8)), _mm512_set1_epi8(9));
                            let is_dash = _mm512_mask_cmpeq_epi8_mask(kh, v0, _mm512_set1_epi8(b'-' as i8));
                            let is_dot = _mm512_mask_cmpeq_epi8_mask(kh, v0, _mm512_set1_epi8(b'.' as i8));
                            let raw_bad = !(is_alpha | is_digit | is_dash | is_dot) & kh;
                            let len_mask = if host_len == 32 { u32::MAX } else { (1u32 << host_len) - 1 };
                            let (bad_mask, dot_mask) = (((raw_bad >> 6) as u32) & len_mask, ((is_dot >> 6) as u32) & len_mask);
                            let simple_valid = host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask);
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
                match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, scan_hs, hstart, hcur, hstart.add(N), init_sec, None) {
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
            })
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_secure_native_avx512<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_request_secure_native_avx512_mode::<N>(pre, o, false) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_secure_native_avx512_batch<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, try_short: bool) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_request_secure_native_avx512_mode::<N>(pre, o, try_short) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_response_secure_native_avx512(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
        unsafe { parse_resp_secure_native_body!(pre, headers, count, false, |hs, hstart, hend| parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_response_secure_native_avx512_batch(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
        unsafe { parse_resp_secure_native_body!(pre, headers, count, true, |hs, hstart, hend| parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
    });
    def_avx512_ctl_fn!(never pub(crate) unsafe fn parse_request_compat_native_avx512_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_req_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, m, p, ver| {
                if hs < buf.len() {
                    match parse_headers_avx512_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hstart.add(headers.len()), 0, None) {
                        Ok((end, cnt, _)) => return Some(Ok((m, p, ver, end, cnt))),
                        Err((ls, w, _)) if w > 0 && ls < buf.len() => {
                            return Some(match parse_headers_compat_native_avx2::<RESTORE_ON_ERR>(buf, ls, &mut headers[w..]) {
                                Ok((end, more)) => Ok((m, p, ver, end, w + more)),
                                Err(e) => {
                                    if RESTORE_ON_ERR {
                                        restore_compat_count(headers, w);
                                    }
                                    Err(e)
                                }
                            });
                        }
                        Err(_) => {}
                    }
                }
            })
        }
    });
    def_avx512_ctl_fn!(never pub(crate) unsafe fn parse_response_compat_native_avx512_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_resp_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, ver, code, r| {
                match parse_headers_avx512_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hstart.add(headers.len()), 0, None) {
                    Ok((end, cnt, _)) => return Some(Ok((ver, code, r, end, cnt))),
                    Err((ls, w, _)) if w > 0 && ls < buf.len() => {
                        return Some(match parse_headers_compat_native_avx2::<RESTORE_ON_ERR>(buf, ls, &mut headers[w..]) {
                            Ok((end, more)) => Ok((ver, code, r, end, w + more)),
                            Err(e) => {
                                if RESTORE_ON_ERR {
                                    restore_compat_count(headers, w);
                                }
                                Err(e)
                            }
                        });
                    }
                    Err(_) => {}
                }
            })
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_lazy_head_avx512_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
        let (tot, ptr) = (head.len(), head.as_ptr());
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and `head.len() >= 36`.
        unsafe {
            let (ms, ps, ver, hs) = parse_lazy_req_line_x86!(head, ptr, tot);
            let (lf, cr) = (_mm512_set1_epi8(10), _mm512_set1_epi8(13));
            let mut off = hs;
            while off < tot {
                let rem = tot - off;
                let k = avx512_ctl_tail_mask(rem);
                let (prev, curr) = if rem >= 64 {
                    (_mm512_loadu_si512(ptr.add(off - 1).cast()), _mm512_loadu_si512(ptr.add(off).cast()))
                } else {
                    (_mm512_maskz_loadu_epi8(k, ptr.add(off - 1).cast()), _mm512_maskz_loadu_epi8(k, ptr.add(off).cast()))
                };
                let mut hit = _mm512_mask_cmpeq_epi8_mask(k, prev, lf) & (_mm512_cmpeq_epi8_mask(curr, cr) | _mm512_cmpeq_epi8_mask(curr, lf));
                while hit != 0 {
                    let p = off + hit.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, tot, p, |e, c| {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c));
                    });
                    hit &= hit - 1;
                }
                if rem < 64 {
                    break;
                }
                off += 64;
            }
            Err(Error::Incomplete)
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_headers_avx512_compat<'b>(
        buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>,
    ) -> Result<(usize, usize), (Error, usize)> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `hstart..hend` is valid for writes.
        unsafe {
            if pos < buf.len() {
                match parse_headers_avx512_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, pos, hstart, hstart, hend, 0, None) {
                    Ok((end, cnt, _)) => return Ok((end, cnt)),
                    Err((ls, w, _)) if w > 0 && ls < buf.len() => {
                        return parse_headers_avx2_compat(buf, ls, hstart.add(w), hend).map(|(end, more)| (end, w + more)).map_err(|(e, more)| (e, w + more));
                    }
                    Err(_) => {}
                }
            }
            parse_headers_avx2_compat(buf, pos, hstart, hend)
        }
    });
    def_avx512_ctl_fn!(never pub(crate) unsafe fn parse_request_avx512_compat<'b, const RESTORE_ON_ERR: bool>(
        buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<crate::Header<'b>>],
    ) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `buf.len() >= 32`.
        unsafe {
            let pos = match parse_request_line_avx2_body!('rline, false, buf) {
                Ok((m, p, ver, pos, _, _)) => {
                    (out.method, out.path, out.version) = (m, p, ver);
                    pos
                }
                Err(e) => {
                    crate::span::reset_request_head(out);
                    return Err(e);
                }
            };
            let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            match parse_headers_avx512_compat(buf, pos, hstart, hstart.add(headers.len())) {
                Ok((end, count)) => {
                    out.count = count;
                    Ok(end)
                }
                Err((e, written)) => {
                    if RESTORE_ON_ERR && written > 0 {
                        restore_compat_count(headers, written);
                    }
                    crate::span::reset_request_head(out);
                    Err(e)
                }
            }
        }
    });
    def_avx512_ctl_fn!(never pub(crate) unsafe fn parse_response_avx512_compat<'b, const RESTORE_ON_ERR: bool>(
        buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<crate::Header<'b>>],
    ) -> Result<(usize, bool), Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `buf.len() >= 32`.
        unsafe {
            let (pos, ascii) = match crate::span::parse_response_line_meta_with(buf, 0, |b, rs| scan_reason_fast_tier::<true>(b, rs)) {
                Ok((ver, code, r, pos, _, rasc)) => {
                    (out.version, out.code, out.reason) = (ver, code, r);
                    (pos, rasc)
                }
                Err(e) => {
                    crate::span::reset_response_head(out);
                    return Err(e);
                }
            };
            let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            match parse_headers_avx512_compat(buf, pos, hstart, hstart.add(headers.len())) {
                Ok((end, count)) => {
                    out.count = count;
                    Ok((end, ascii))
                }
                Err((e, written)) => {
                    if RESTORE_ON_ERR && written > 0 {
                        restore_compat_count(headers, written);
                    }
                    crate::span::reset_response_head(out);
                    Err(e)
                }
            }
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_request_resume_fresh_avx512_inner(b: &[u8], o: &mut RequestHead, headers: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
        let (total, cap) = (b.len(), headers.len());
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = b.as_ptr();
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
        unsafe {
            let (mlen, pe, ver) = parse_req_line_native_core::<false>(ptr, total)?;
            let (hs, prev, hstart) = (pe + 11, o.count.min(cap), headers.as_mut_ptr());
            match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hstart.add(cap), 0, None) {
                Ok((end, cnt, _)) => {
                    finish_native_req(o, headers, mlen, pe, ver, prev, cnt);
                    Some(Ok(end))
                }
                Err((line_start, written, _)) => {
                    finish_native_req(o, headers, mlen, pe, ver, prev, written);
                    *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                    None
                }
            }
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(crate) unsafe fn parse_headers_resume_ctl_avx512_inner(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
        let total = b.len();
        let (pos, cnt) = (c.offset as usize, c.count as usize);
        if !(16..=MAX_TOTAL).contains(&total) || pos == 0 || pos >= total || cnt > headers.len() || c.phase != 0 {
            return None;
        }
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `16 <= total <= MAX_TOTAL`, `pos < total`, `cnt <= headers.len()`.
        unsafe {
            let hstart = headers.as_mut_ptr().add(cnt);
            let hend = headers.as_mut_ptr().add(headers.len());
            match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, pos, hstart, hstart, hend, 0, None) {
                Ok((end, more, _)) => {
                    c.count = (cnt + more) as u32;
                    Some(end)
                }
                Err((line_start, more, _)) => {
                    if more > 0 {
                        c.offset = line_start as u32;
                        c.count = (cnt + more) as u32;
                    }
                    None
                }
            }
        }
    });
    macro_rules! def_avx512_batch_fn {
        ($($item:tt)*) => { def_avx512_ctl_fn!(never $($item)*); };
    }
    def_x86_batch_tier_fns!(
        parse_requests_batch_avx512,
        parse_responses_batch_avx512,
        parse_requests_secure_batch_avx512,
        parse_responses_secure_batch_avx512,
        parse_lazy_heads_batch_avx512,
        parse_request_native_avx512_batch,
        parse_response_native_avx512_batch,
        parse_request_secure_native_avx512_batch,
        parse_response_secure_native_avx512_batch,
        parse_lazy_head_avx512_core,
        def_avx512_batch_fn
    );
}
#[cfg(target_arch = "x86_64")]
pub(crate) use avx512_only::*;

define_tier_pair! {
    cfg: cfg(target_arch = "x86_64"),
    tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"),
    assume_avx2: true,
    req: (parse_request_tight, parse_request_tight_fused, |b, FUSED| {
// SAFETY: AVX-512F/BW/VL + AVX2+BMI1+BMI2 enabled on this function.
unsafe { parse_request_line_avx2_body!('rline, FUSED, b) } }), resp: (parse_response_tight, parse_response_tight_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: AVX-512F/BW/VL + AVX2+BMI1+BMI2 enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        if t >= 16 {
            avx512_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he)
        } else {
            swar_parse_headers_into_const(b, p, uninit_headers_from_raw(hs, he))
        }
    }
} }
