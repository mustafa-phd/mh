//! AVX-512F/BW/VL HTTP/1.x request, response, secure, compat, lazy, and batch kernels.

#[cfg(target_arch = "x86_64")]
use super::*;

#[cfg(target_arch = "x86_64")]
pub(crate) mod avx512_only {
    #[cfg(target_arch = "x86_64")]
    use super::*;
    def_avx512_uri_fn!(inline pub(crate) unsafe fn parse_headers_avx512_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, hcur: *mut H, hend: *mut H, sec_mask: u64, idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        if hs >= total {
            // SAFETY: Caller guarantees `hstart <= hcur` within the same header buffer.
            return Err((hs, unsafe { hcur.offset_from(hstart) as usize }, sec_mask));
        }
        let main_end = total.saturating_sub(2);
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2; `ALNUM_DASH_LO`/`HI` are 16-byte aligned static LUTs.
        let ((v1, v33, m0f, zero), (lo_tbl, hi_tbl)) = unsafe {
            (
                (_mm512_set1_epi8(1), _mm512_set1_epi8(33), _mm512_set1_epi8(0x0f), _mm512_setzero_si512()),
                (_mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast())), _mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()))),
            )
        };
        let nlen_512 = |non_alnum: &u64, cb: usize, ls: usize| -> usize {
            if ls >= cb {
                (*non_alnum >> (ls - cb)).trailing_zeros() as usize
            } else if ls + 64 <= total {
                // SAFETY: AVX-512F/BW/VL verified by caller and `ls + 64 <= total`.
                unsafe { nibble_lut_bad_512_mask(lo_tbl, hi_tbl, m0f, zero, _mm512_loadu_si512(ptr.add(ls).cast())) }.trailing_zeros() as usize
            } else {
                let lk = avx512_ctl_tail_mask(total - ls);
                // SAFETY: AVX-512F/BW/VL verified by caller; `lk` masks lanes strictly within `total - ls`.
                let bad = unsafe { nibble_lut_bad_512_mask(lo_tbl, hi_tbl, m0f, zero, _mm512_maskz_loadu_epi8(lk, ptr.add(ls).cast())) };
                (bad | !lk).trailing_zeros() as usize
            }
        };
        let load_main = |cb: &mut usize, skip_bit0: u64| {
            // SAFETY: `parse_headers_ctl_64_loop` guarantees `*cb + 64 <= main_end <= total`.
            let (mut v, mut vm) = unsafe {
                let v0 = _mm512_loadu_si512(ptr.add(*cb).cast());
                (v0, _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(v0, v1)) & !skip_bit0)
            };
            if vm == 0 {
                *cb += 64;
                while *cb + 128 <= main_end {
                    // SAFETY: `*cb + 128 <= main_end <= total`; both 64B unaligned loads are in bounds.
                    let hit = unsafe {
                        let (r0, r1) = (_mm512_loadu_si512(ptr.add(*cb).cast()), _mm512_loadu_si512(ptr.add(*cb + 64).cast()));
                        let (p0, p1) = (_mm512_add_epi8(r0, v1), _mm512_add_epi8(r1, v1));
                        (_mm512_cmpgt_epi8_mask(v33, _mm512_min_epi8(p0, p1)) != 0).then(|| (r0, r1, _mm512_cmpgt_epi8_mask(v33, p0), _mm512_cmpgt_epi8_mask(v33, p1)))
                    };
                    if let Some((r0, r1, m0, m1)) = hit {
                        if m0 != 0 {
                            (v, vm) = (r0, m0);
                        } else {
                            *cb += 64;
                            (v, vm) = (r1, m1);
                        }
                        break;
                    }
                    *cb += 128;
                }
                if vm == 0 {
                    return None;
                }
            }
            // SAFETY: AVX-512F/BW/VL verified by caller.
            Some((vm, unsafe { nibble_lut_bad_512_mask(lo_tbl, hi_tbl, m0f, zero, v) }))
        };
        let load_tail = |cb: usize, skip_bit0: u64| {
            let rem = total - cb;
            let k = avx512_ctl_tail_mask(rem);
            // SAFETY: AVX-512F/BW/VL verified by caller; `k` masks `rem` valid bytes starting at `cb`.
            unsafe {
                let v = load_512_masked(ptr.add(cb), rem, k);
                (_mm512_mask_cmpgt_epi8_mask(k, v33, _mm512_add_epi8(v, v1)) & !skip_bit0, rem < 64, nibble_lut_bad_512_mask(lo_tbl, hi_tbl, m0f, zero, v) | !k)
            }
        };
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and valid slice/header output bounds.
        unsafe { parse_headers_ctl_64_loop::<H, STOP_ON_EMPTY, HOOK, u64>(buf, (hs, main_end), (hstart, hcur, hend), (sec_mask, idx), (load_main, nlen_512), (load_tail, nlen_512)) }
    });
    def_avx512_uri_fn!(never pub(crate) unsafe fn parse_headers_avx512_ctl_plain(b: &[u8], hs: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize), (usize, usize)> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `hstart..hend` is valid for writes.
        unsafe { parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hend, 0, None).map(|(e, c, _)| (e, c)).map_err(|(ls, w, _)| (ls, w)) }
    });
    def_native_mode_pair!(
        req def_avx512_uri_fn, inline_dyn, inline_dyn, pub(crate) parse_request_native_avx512, parse_request_native_avx512_batch,
        |b, o, headers, mlen, pe, ver, hs, prev, hstart, _is_med| {
            finish_native_req_ctl(b, o, headers, (mlen, pe, ver, prev), parse_headers_avx512_ctl_plain(b, hs, hstart, hstart.add(headers.len())))
        }
    );
    def_avx512_uri_fn!(inline unsafe fn parse_response_native_avx512_long(b: &[u8], o: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe { parse_resp_native_long_core(b, o, headers, |hs, hstart, hend| parse_headers_avx512_ctl_plain(b, hs, hstart, hend)) }
    });
    def_native_mode_pair!(resp def_avx512_uri_fn, inline_dyn, inline_dyn, parse_response_native_avx512, parse_response_native_avx512_batch, parse_response_native_avx512_long);
    def_avx512_uri_fn!(inline_dyn pub(crate) unsafe fn parse_request_secure_native_avx512_mode(pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize, try_short: bool) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller.
        unsafe {
            parse_req_secure_native_core(pre, headers, try_short, |pre, headers, mlen, pe, ver, hs, hstart| {
                let (total, cap, ptr) = (pre.len(), headers.len(), pre.as_ptr());
                let (scan_hs, hcur, init_sec, host0_valid) = sec_native_host0_prefix_core(
                    pre, hstart, (hs, cap, 10, 38),
                    |_hw| {
                        let rem_h = (total - hs).min(64);
                        let kh = avx512_ctl_tail_mask(rem_h);
                        let v0 = load_512_masked(ptr.add(hs), rem_h, kh);
                        (_mm512_mask_cmpgt_epi8_mask(kh, _mm512_set1_epi8(33), _mm512_add_epi8(v0, _mm512_set1_epi8(1))).trailing_zeros() as usize, (v0, kh))
                    },
                    |st, host_len| {
                        let (raw_bad, is_dot) = host_char_masks_512!(st.0, st.1);
                        let len_mask = if host_len == 32 { u32::MAX } else { (1u32 << host_len) - 1 };
                        let (bad_mask, dot_mask) = (((raw_bad >> 6) as u32) & len_mask, ((is_dot >> 6) as u32) & len_mask);
                        (host_valid_simple_masks(pre, hs + 6, host_len, bad_mask, dot_mask), bad_mask, dot_mask)
                    },
                );
                let res = parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, scan_hs, hstart, hcur, hstart.add(cap), init_sec, None);
                finish_secure_native_req_ctl(pre, headers, count, (mlen, pe, ver, host0_valid), res)
            })
        }
    });
    def_native_mode_pair!(
        @mode def_avx512_uri_fn, inline_dyn, inline_dyn, pub(crate) parse_request_secure_native_avx512, parse_request_secure_native_avx512_batch, parse_request_secure_native_avx512_mode,
        (pre: &[u8], headers: &mut [MaybeUninit<Header>], count: &mut usize), (u64, u64)
    );
    def_native_mode_pair!(resp_sec def_avx512_uri_fn, inline_dyn, inline_dyn, parse_response_secure_native_avx512, parse_response_secure_native_avx512_batch, parse_headers_avx512_ctl_core);
    def_x86_compat_pair!(@compat_hdrs def_avx512_uri_fn, inline_dyn, inline_dyn, fn parse_headers_compat_native_avx512, fn parse_headers_avx512_compat, parse_headers_avx512_ctl_core);
    def_x86_compat_pair!(@compat_native def_avx512_uri_fn, pub(crate), fn parse_request_compat_native_avx512_inner, fn parse_response_compat_native_avx512_inner, parse_headers_compat_native_avx512);
    def_avx512_uri_fn!(inline_dyn pub(crate) unsafe fn parse_lazy_head_avx512_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
        let (tot, ptr) = (head.len(), head.as_ptr());
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and `head.len() >= 36`.
        unsafe {
            let (ms, ps, ver, hs) = parse_lazy_req_line_x86(head, ptr, tot)?;
            let (lf, cr) = (_mm512_set1_epi8(10), _mm512_set1_epi8(13));
            let mut off = hs;
            while off < tot {
                let rem = tot - off;
                let k = avx512_ctl_tail_mask(rem);
                let (prev, curr) = (load_512_masked(ptr.add(off - 1), rem, k), load_512_masked(ptr.add(off), rem, k));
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
    def_x86_compat_pair!(def_avx512_uri_fn, parse_request_avx512_compat, parse_response_avx512_compat, parse_headers_avx512_compat);
    def_resume_pair!(x64 def_avx512_uri_fn, 16, parse_request_resume_fresh_avx512_inner, parse_headers_resume_ctl_avx512_inner, |b, p, hs, he| parse_headers_avx512_ctl_plain(b, p, hs, he));
    def_x86_batch_tier_fns!(
        with_lazy parse_requests_batch_avx512, parse_responses_batch_avx512, parse_requests_secure_batch_avx512, parse_responses_secure_batch_avx512, parse_lazy_heads_batch_avx512,
        parse_request_native_avx512_batch, parse_response_native_avx512_batch, parse_request_secure_native_avx512_batch, parse_response_secure_native_avx512_batch,
        parse_lazy_head_avx512_core, def_avx512_uri_fn
    );
}
#[cfg(any())]
pub use avx512_only::parse_request_native_avx512 as parse_request_native_avx512_mode;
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
