//! AArch64 NEON HTTP/1.x request, response, lazy, and batch kernels.

#[cfg(target_arch = "aarch64")]
use super::*;

def_neon_fn!(inline pub(crate) unsafe fn parse_request_line_neon<const FUSED: bool>(buf: &[u8]) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
    let (ms, ps, meta) = crate::span::request_line_prefix_meta::<FUSED>(buf, 0)?;
    let mut path_ok = FUSED;
    // SAFETY: NEON is enabled on this function.
    let pe = match unsafe { path_scan_neon_16::<FUSED>(buf, ps, &mut path_ok) } {
        PathScan::Space(p) if p > ps => p,
        PathScan::Eof => return Err(Error::Incomplete),
        _ => return Err(Error::Invalid),
    };
    finish_request_line_simd::<FUSED>(buf, ms, ps, pe, meta, path_ok)
});
define_tier_pair! {
    cfg: cfg(target_arch = "aarch64"),
    tf: target_feature(enable = "neon"),
    assume_avx2: false,
    req: (parse_request_neon, parse_request_neon_fused, |b, FUSED| {
        // SAFETY: NEON is enabled on this function.
        unsafe { parse_request_line_neon::<FUSED>(b) }
    }),
    resp: (parse_response_neon, parse_response_neon_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: NEON is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
        unsafe {
            let h = uninit_headers_from_raw(hs, he);
            if t < 16 { swar_parse_headers_into_const(b, p, h) } else { neon_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
        }
    }
}
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub(crate) struct NeonHdrConsts {
    ta: uint8x16_t,
    ta_no_us: uint8x16_t,
    tb: uint8x16_t,
    m0f: uint8x16_t,
    zero: uint8x16_t,
    v32: uint8x16_t,
    v9: uint8x16_t,
    v127: uint8x16_t,
}
#[cfg(target_arch = "aarch64")]
impl NeonHdrConsts {
    /// # Safety
    /// Caller must ensure NEON is enabled.
    #[target_feature(enable = "neon")]
    #[inline]
    pub(crate) unsafe fn load() -> Self {
        // SAFETY: NEON is enabled and `TCHAR_A`/`TCHAR_A_NO_US`/`TCHAR_B` are 16-byte static tables.
        unsafe {
            let (ta, tb, m0f, zero) = nibble_lut_init!(neon TCHAR_A);
            Self { ta, ta_no_us: vld1q_u8(TCHAR_A_NO_US.as_ptr()), tb, m0f, zero, v32: vdupq_n_u8(32), v9: vdupq_n_u8(9), v127: vdupq_n_u8(127) }
        }
    }
}
def_neon_fn!(inline pub(crate) unsafe fn neon_scan_name_with_consts<const STOP_US: bool>(buf: &[u8], mut sp: usize, c: &NeonHdrConsts) -> (SwarNameScan, bool) {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if sp + 16 <= total {
        let ta = if STOP_US { c.ta_no_us } else { c.ta };
        // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
        unsafe {
            while sp + 16 <= total {
                let mask = neon_nibble_mask(nibble_lut_bad_neon(ta, c.tb, c.m0f, c.zero, vld1q_u8(ptr.add(sp))));
                if mask != 0 {
                    let at = sp + ((mask.trailing_zeros() >> 2) as usize);
                    return match *ptr.add(at) {
                        b':' => (SwarNameScan::Colon(at), false),
                        b'_' if STOP_US => (neon_scan_name_with_consts::<false>(buf, at + 1, c).0, true),
                        _ => (SwarNameScan::Invalid, false),
                    };
                }
                sp += 16;
            }
        }
    }
    if STOP_US { swar_name_scan_track_us(buf, sp) } else { (swar_name_scan(buf, sp), false) }
});
def_neon_fn!(inline pub(crate) unsafe fn neon_scan_value_with_consts(buf: &[u8], mut sp: usize, c: &NeonHdrConsts) -> SwarValueScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if sp + 16 <= total {
        // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
        unsafe {
            while sp + 16 <= total {
                let dat = vld1q_u8(ptr.add(sp));
                let bad = vorrq_u8(vandq_u8(vcltq_u8(dat, c.v32), vmvnq_u8(vceqq_u8(dat, c.v9))), vceqq_u8(dat, c.v127));
                let mask = neon_nibble_mask(bad);
                if mask != 0 {
                    let at = sp + ((mask.trailing_zeros() >> 2) as usize);
                    return match *ptr.add(at) {
                        b'\r' => SwarValueScan::Eol(at, true),
                        b'\n' => SwarValueScan::Eol(at, false),
                        _ => SwarValueScan::Invalid,
                    };
                }
                sp += 16;
            }
        }
    }
    crate::scalar::swar_value_scan_inner::<false>(buf, sp)
});
def_neon_fn!(inline unsafe fn neon_alnum_dash_len_tail(ptr: *const u8, tot: usize, off: usize, lo_tbl: uint8x16_t, hi_tbl: uint8x16_t, m0f: uint8x16_t, zero: uint8x16_t) -> usize {
    let (load_off, shift) = if off + 16 <= tot { (off, 0usize) } else { (tot - 16, (off - (tot - 16)) << 2) };
    // SAFETY: NEON is enabled, `tot >= 16`, and `load_off + 16 <= tot`.
    let mask = unsafe { neon_nibble_mask(nibble_lut_bad_neon(lo_tbl, hi_tbl, m0f, zero, vld1q_u8(ptr.add(load_off)))) };
    ((mask >> shift).trailing_zeros() >> 2) as usize
});
def_neon_fn!(inline pub(crate) unsafe fn parse_headers_neon_ctl_core<'b, H: HeaderOut<'b>, const FUSED: bool, const IS_RESP: bool>(
    buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H,
) -> Result<(usize, usize, u64), (usize, usize, u64)> {
    let (tot, ptr) = (buf.len(), buf.as_ptr());
    if tot < 16 || hs >= tot {
        return Err((hs, 0, 0));
    }
    let (crlf, colon_sp) = (u16::from_le_bytes(*b"\r\n"), u16::from_le_bytes(*b": ") as u32);
    let (mut line_start, mut chunk_base, mut hcur, mut sec_mask, mut skip_bit0) = (hs, hs, hstart, 0u64, 0u64);
    // SAFETY: NEON is enabled and static LUTs are 16 bytes.
    let ((v1, v33), (lo_tbl, hi_tbl, m0f, zero)) = unsafe { ((vdupq_n_u8(1), vdupq_n_u8(33)), (vld1q_u8(ALNUM_DASH_LO.as_ptr()), vld1q_u8(ALNUM_DASH_HI.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0))) };
    'main: {
        while chunk_base < tot {
            let (off, shift, is_last) = if chunk_base + 16 <= tot { (chunk_base, 0usize, false) } else { (tot - 16, chunk_base - (tot - 16), true) };
            // SAFETY: NEON is enabled and `off + 16 <= tot`.
            let (d, mut vm) = unsafe {
                let d0 = vld1q_u8(ptr.add(off));
                (d0, (neon_nibble_mask(vcltq_u8(vaddq_u8(d0, v1), v33)) >> (shift << 2)) & !skip_bit0)
            };
            if vm != 0 {
                let next_skip = if !is_last && buf[chunk_base + 15] == b'\r' { 0xFu64 } else { 0u64 };
                // SAFETY: NEON is enabled.
                let non_alnum = unsafe { neon_nibble_mask(nibble_lut_bad_neon(lo_tbl, hi_tbl, m0f, zero, d)) } >> (shift << 2);
                while vm != 0 {
                    let lane = (vm.trailing_zeros() >> 2) as usize;
                    let at = chunk_base + lane;
                    // SAFETY: `at + 1 < tot` guarantees a 2-byte unaligned read at `at` is in bounds.
                    if at + 1 >= tot || unsafe { read_unaligned_ptr::<u16>(ptr, at) }.to_le() != crlf {
                        break 'main;
                    }
                    vm &= !(0xFFu64 << (lane << 2));
                    if at == line_start {
                        // SAFETY: `hstart <= hcur <= hend`.
                        return Ok((at + 2, unsafe { hcur.offset_from(hstart) as usize }, sec_mask));
                    }
                    if hcur == hend {
                        break 'main;
                    }
                    let mut nlen = if line_start >= chunk_base {
                        let rem_d = (tot - chunk_base).min(16) - (line_start - chunk_base);
                        let n0 = ((non_alnum >> ((line_start - chunk_base) << 2)).trailing_zeros() >> 2) as usize;
                        if n0 < rem_d {
                            n0
                        } else {
                            // SAFETY: NEON is enabled, `tot >= 16`, and `line_start < tot`.
                            unsafe { neon_alnum_dash_len_tail(ptr, tot, line_start, lo_tbl, hi_tbl, m0f, zero) }
                        }
                    } else {
                        // SAFETY: NEON is enabled, `tot >= 16`, and `line_start < tot`.
                        unsafe { neon_alnum_dash_len_tail(ptr, tot, line_start, lo_tbl, hi_tbl, m0f, zero) }
                    };
                    if nlen == 16 && line_start + 16 < tot {
                        // SAFETY: NEON is enabled, `tot >= 16`, and `line_start + 16 < tot`.
                        nlen += unsafe { neon_alnum_dash_len_tail(ptr, tot, line_start + 16, lo_tbl, hi_tbl, m0f, zero) };
                    }
                    let cp = line_start + nlen;
                    if nlen.wrapping_sub(1) >= 31 || cp + 2 >= at {
                        break 'main;
                    }
                    // SAFETY: `cp + 2 < at` and `at + 1 < tot`, so `cp + 4 <= tot`.
                    let w = unsafe { read_unaligned_ptr::<u32>(ptr, cp) }.to_le();
                    if (w & 0xFFFF) != colon_sp || ((w >> 16) as u8) <= b' ' || buf[at - 1] <= b' ' {
                        break 'main;
                    }
                    // SAFETY: `hstart <= hcur < hend` and `[line_start..cp]`, `[cp + 2..at]` are valid in-bounds spans.
                    let idx = unsafe {
                        H::write_at(hcur, ptr, line_start, cp, cp + 2, at);
                        let idx = hcur.offset_from(hstart) as usize;
                        hcur = hcur.add(1);
                        idx
                    };
                    if FUSED {
                        sec_mask |= u64::from(idx < 64 && sec_first_hit::<IS_RESP>(nlen, buf[line_start])) << (idx & 63);
                    }
                    line_start = at + 2;
                }
                skip_bit0 = next_skip;
            } else {
                skip_bit0 = 0;
            }
            if is_last {
                break;
            }
            chunk_base += 16;
        }
    }
    // SAFETY: `hstart <= hcur <= hend`.
    Err((line_start, unsafe { hcur.offset_from(hstart) as usize }, sec_mask))
});
def_neon_fn!(plain pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(
    buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>],
) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    let (tot, hcap) = (buf.len(), headers.len());
    let (mut cnt, mut all_crlf, mut us_idx, mut sec_mask, mut sec_ok) = (0usize, true, usize::MAX, 0u64, true);
    let pack = |e, c, crlf, ui, sm, ok| if FUSED { (e, c, crlf, ui, sm, ok) } else { (e, c, crlf, 0, 0, false) };
    if tot >= 16 && pos < tot {
        let hstart = headers.as_mut_ptr().cast::<Header>();
        // SAFETY: NEON is enabled; `hstart..hstart.add(hcap)` is valid for writes.
        match unsafe { parse_headers_neon_ctl_core::<Header, FUSED, IS_RESP>(buf, pos, hstart, hstart.add(hcap)) } {
            Ok((end, written, sm)) => return Ok(pack(end, written, true, written, sm, written <= 64)),
            Err((ls, written, sm)) => (pos, cnt, sec_mask, sec_ok) = (ls, written, sm, written <= 64),
        }
    }
    // SAFETY: NEON is enabled on this function.
    let c = unsafe { NeonHdrConsts::load() };
    loop {
        ensure!(pos < tot, Error::Incomplete);
        if let Some(end_res) = crate::scalar::check_header_block_end(buf, pos) {
            let (n, crlf) = end_res?;
            (pos, all_crlf) = (n, all_crlf & crlf);
            break;
        }
        ensure!(cnt < hcap, Error::TooManyHeaders);
        let ns = pos;
        // SAFETY: NEON is enabled on this function.
        let (scan, saw_us) = unsafe { if FUSED && us_idx == usize::MAX { neon_scan_name_with_consts::<true>(buf, pos, &c) } else { neon_scan_name_with_consts::<false>(buf, pos, &c) } };
        let cp = match scan {
            SwarNameScan::Colon(col) if col > ns => {
                if FUSED && saw_us {
                    (us_idx, sec_ok) = (cnt, false);
                }
                col
            }
            SwarNameScan::Eof => return Err(Error::Incomplete),
            _ => return Err(Error::Invalid),
        };
        let vsc = cp + 1;
        ensure!(vsc < tot, Error::Incomplete);
        // SAFETY: NEON is enabled on this function.
        let (eol, cr) = match unsafe { neon_scan_value_with_consts(buf, vsc, &c) } {
            SwarValueScan::Eol(e, has_cr) => (e, has_cr),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        pos = consume_eol(buf, eol, cr)?;
        all_crlf &= cr;
        if FUSED {
            let nlen = cp - ns;
            sec_ok &= (cnt | nlen) < 64;
            if cnt < 64 && nlen < 32 && sec_first_hit::<IS_RESP>(nlen, buf[ns]) {
                sec_mask |= 1u64 << cnt;
            }
        }
        let (vs, ve) = trim_ows(buf, vsc, eol);
        // SAFETY: `cnt < hcap` guarantees `headers.as_mut_ptr().add(cnt)` is valid for writes.
        unsafe { write_header_at(headers.as_mut_ptr().add(cnt).cast(), ns, cp, vs, ve) };
        cnt += 1;
    }
    Ok(pack(pos, cnt, all_crlf, us_idx.min(cnt), sec_mask, sec_ok))
});

// 2-instruction NEON nibble movemask: maps each 0xFF/0x00 lane `i` to nibble `i` (`0xF`/`0x0`) in a `u64`.
def_neon_fn!(inline pub(crate) unsafe fn neon_nibble_mask(m: uint8x16_t) -> u64 {
    vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(m))))
});
// Pure-register branchless 16-bit movemask via `neon_nibble_mask` (zero memory loads, zero horizontal `vaddv_u8`).
def_neon_fn!(inline pub(crate) unsafe fn neon_mask_nonzero(m: uint8x16_t) -> u64 {
    // SAFETY: NEON is enabled on this function.
    let mut x = unsafe { neon_nibble_mask(m) } & 0x1111_1111_1111_1111u64;
    x = (x | (x >> 3)) & 0x0303_0303_0303_0303u64;
    x = (x | (x >> 6)) & 0x000F_000F_000F_000Fu64;
    x = (x | (x >> 12)) & 0x0000_00FF_0000_00FFu64;
    (x | (x >> 24)) & 0xFFFF
});
// Native AArch64 NEON lazy head parser using `vextq_u8` (single 16B load per block) + 2-instruction nibble movemask.
def_neon_fn!(inline pub(crate) unsafe fn parse_lazy_head_neon_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (tot, ptr) = (head.len(), head.as_ptr());
    // SAFETY: NEON is enabled on this function and `head.len() >= 18`.
    let (ms, ps, ver, hs, _, _) = unsafe { parse_request_line_neon::<false>(head) }?;
    if hs >= tot {
        return Err(Error::Incomplete);
    }
    // SAFETY: NEON is enabled on this function.
    let (lf, cr) = unsafe { (vdupq_n_u8(10), vdupq_n_u8(13)) };
    macro_rules! check_nm {
        ($base:expr, $nm_expr:expr) => {{
            let mut nm = $nm_expr;
            while nm != 0 {
                let idx = (nm.trailing_zeros() >> 2) as usize;
                let at = $base + idx;
                let b0 = head[at];
                let adv = if b0 == b'\r' && at + 1 < tot && head[at + 1] == b'\n' { 2 } else if b0 == b'\n' { 1 } else { 0 };
                if adv != 0 {
                    return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: at as u32 }, at + adv));
                }
                nm &= !(0xFu64 << (idx << 2));
            }
        }};
    }
    // SAFETY: NEON is enabled and `hs >= 1`.
    let (mut p, mut prev_vec) = (hs, unsafe { vdupq_n_u8(head[hs - 1]) });
    while p + 16 <= tot {
        // SAFETY: NEON is enabled and `p + 16 <= tot`.
        let (curr, nm) = unsafe {
            let c = vld1q_u8(ptr.add(p));
            let prev = vextq_u8::<15>(prev_vec, c);
            (c, neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(c, cr), vceqq_u8(c, lf)))))
        };
        check_nm!(p, nm);
        (prev_vec, p) = (curr, p + 16);
    }
    if p < tot {
        let at0 = tot - 16;
        // SAFETY: NEON is enabled and `tot >= 18`, so `at0 >= 2` and `at0 + 16 == tot`.
        let nm = unsafe {
            let (prev, curr) = (vld1q_u8(ptr.add(at0 - 1)), vld1q_u8(ptr.add(at0)));
            neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(curr, cr), vceqq_u8(curr, lf))))
        };
        check_nm!(p, nm >> ((p - at0) << 2));
    }
    Err(Error::Incomplete)
});
def_neon_fn!(inline pub(crate) unsafe fn for_each_checked_header_neon(sl: &[u8], hs: usize, mut on_hdr: impl FnMut(usize, usize, usize) -> Result<(), Error>) -> Result<(), Error> {
    // SAFETY: NEON is enabled on this function.
    let c = unsafe { NeonHdrConsts::load() };
    let (he, mut pos) = (sl.len(), hs);
    while pos < he {
        ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
        // SAFETY: NEON is enabled on this function and `pos < he == sl.len()`.
        let (SwarNameScan::Colon(cp), _) = (unsafe { neon_scan_name_with_consts::<false>(sl, pos, &c) }) else {
            return Err(Error::Invalid);
        };
        ensure!(cp > pos && cp + 1 < he, Error::Invalid);
        // SAFETY: NEON is enabled on this function and `cp + 1 < he == sl.len()`.
        let SwarValueScan::Eol(le, cr) = (unsafe { neon_scan_value_with_consts(sl, cp + 1, &c) }) else {
            return Err(Error::Invalid);
        };
        ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
        on_hdr(pos, cp, le)?;
        pos = le + 1 + usize::from(cr);
    }
    Ok(())
});
def_neon_fn!(never pub(crate) unsafe fn parse_header_block_neon(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = 0usize;
    // SAFETY: NEON is enabled on this function.
    unsafe {
        for_each_checked_header_neon(sl, hs, |pos, cp, le| {
            ensure!(slot < out.len(), Error::TooManyHeaders);
            let (vs, ve) = trim_ows(sl, cp + 1, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, &sl[pos..cp], slot);
            slot += 1;
            Ok(())
        })?;
    }
    Ok(slot)
});
def_neon_fn!(never pub(crate) unsafe fn checked_lookup_neon(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (nlen, mut found) = (name.len(), None);
    // SAFETY: NEON is enabled on this function.
    unsafe {
        for_each_checked_header_neon(sl, hs, |pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(&sl[pos..cp], name) {
                let (vs, ve) = trim_ows(sl, cp + 1, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            Ok(())
        })?;
    }
    Ok(found)
});
def_neon_fn!(inline pub(crate) unsafe fn parse_headers_compat_native_neon<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, usize), Error> {
    let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
    // SAFETY: NEON is enabled; `hstart..hstart.add(headers.len())` is valid for writes.
    let res = unsafe {
        let hend = hstart.add(headers.len());
        parse_headers_neon_ctl_core::<crate::Header<'b>, false, false>(buf, pos, hstart, hend).map(|(e, c, _)| (e, c)).or_else(|(ls, w, _)| parse_headers_compat_swar_tail(buf, ls, w, hstart, hend))
    };
    res.map_err(|(e, written)| {
        if RESTORE_ON_ERR && written > 0 {
            restore_compat_count(headers, written);
        }
        e
    })
});
def_neon_fn!(never pub(crate) unsafe fn parse_request_compat_native_neon_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
    let total = buf.len();
    if !(16..=MAX_TOTAL).contains(&total) {
        return None;
    }
    // SAFETY: NEON is enabled and `16 <= total <= MAX_TOTAL`.
    let (ms, ps, ver, hs, _, _) = unsafe { parse_request_line_neon::<false>(buf) }.ok()?;
    if hs >= total {
        return None;
    }
    // SAFETY: `ms` and `ps` are validated ASCII spans in `buf` produced by `parse_request_line_neon`.
    let (m, p) = unsafe { (core::str::from_utf8_unchecked(ms.as_slice(buf)), core::str::from_utf8_unchecked(ps.as_slice(buf))) };
    // SAFETY: NEON is enabled and `hs < total`.
    Some(unsafe { parse_headers_compat_native_neon::<RESTORE_ON_ERR>(buf, hs, headers) }.map(|(end, cnt)| (m, p, ver, end, cnt)))
});
def_neon_fn!(never pub(crate) unsafe fn parse_response_compat_native_neon_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
    let total = buf.len();
    if !(16..=MAX_TOTAL).contains(&total) {
        return None;
    }
    let (ver, code, reason, hs, _, ascii) = crate::span::parse_response_line_meta_with(buf, 0, |s, rs| {
        if rs + 16 <= s.len() {
            // SAFETY: NEON is enabled and `rs + 16 <= s.len()`.
            unsafe { scan_reason_fast_neon(s, rs) }
        } else {
            None
        }
    })
    .ok()?;
    if hs >= total || !ascii {
        return None;
    }
    // SAFETY: `ascii` is `true`, proving every byte of `reason` is ASCII.
    let r = unsafe { core::str::from_utf8_unchecked(reason.as_slice(buf)) };
    // SAFETY: NEON is enabled and `hs < total`.
    Some(unsafe { parse_headers_compat_native_neon::<RESTORE_ON_ERR>(buf, hs, headers) }.map(|(end, cnt)| (ver, code, r, end, cnt)))
});
def_neon_fn!(never pub(crate) unsafe fn parse_request_neon_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<usize, Error> {
    parse_compat_with_line::<_, (), RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o| {
            // SAFETY: NEON is enabled on this function.
            let (m, p, ver, pos, _, _) = unsafe { parse_request_line_neon::<false>(b) }?;
            (o.method, o.path, o.version) = (m, p, ver);
            Ok((pos, ()))
        },
        |b, pos, hs| {
            let hstart = hs.as_mut_ptr().cast::<crate::Header<'b>>();
            // SAFETY: NEON is enabled and `hstart..hstart.add(hs.len())` is valid for writes.
            unsafe {
                let hend = hstart.add(hs.len());
                parse_headers_neon_ctl_core::<crate::Header<'b>, false, false>(b, pos, hstart, hend).map(|(e, c, _)| (e, c)).or_else(|(ls, w, _)| parse_headers_compat_swar_tail(b, ls, w, hstart, hend))
            }
        },
        |o, c| o.count = c,
        crate::span::reset_request_head,
    )
    .map(|(end, ())| end)
});
def_neon_fn!(never pub(crate) unsafe fn parse_response_neon_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, bool), Error> {
    parse_compat_with_line::<_, bool, RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o| {
            let (ver, code, r, pos, _, rasc) = crate::span::parse_response_line_meta_with(b, 0, |s, rs| {
                if rs + 16 <= s.len() {
                    // SAFETY: NEON is enabled and `rs + 16 <= s.len()`.
                    unsafe { scan_reason_fast_neon(s, rs) }
                } else {
                    None
                }
            })?;
            (o.version, o.code, o.reason) = (ver, code, r);
            Ok((pos, rasc))
        },
        |b, pos, hs| {
            let hstart = hs.as_mut_ptr().cast::<crate::Header<'b>>();
            // SAFETY: NEON is enabled and `hstart..hstart.add(hs.len())` is valid for writes.
            unsafe {
                let hend = hstart.add(hs.len());
                parse_headers_neon_ctl_core::<crate::Header<'b>, false, false>(b, pos, hstart, hend).map(|(e, c, _)| (e, c)).or_else(|(ls, w, _)| parse_headers_compat_swar_tail(b, ls, w, hstart, hend))
            }
        },
        |o, c| o.count = c,
        crate::span::reset_response_head,
    )
});
def_resume_pair!(
    def_neon_fn,
    16,
    16,
    parse_request_resume_fresh_neon_inner,
    parse_headers_resume_ctl_neon_inner,
    |b| parse_request_line_neon::<false>(b).ok().map(|(ms, ps, ver, hs, _, _)| (ms, ps, ver, hs)),
    |b, p, hs, he| parse_headers_neon_ctl_core::<Header, false, false>(b, p, hs, he).map(|(e, n, _)| (e, n)).map_err(|(ls, w, _)| (ls, w))
);
def_neon_fn!(never pub(crate) unsafe fn parse_lazy_heads_batch_neon(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    // SAFETY: NEON is enabled on this function.
    batch_parse_with(buf, out.len(), offsets, |head, idx| {
        (if head.len() >= 18 { unsafe { parse_lazy_head_neon_core(head) } } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
            out[idx] = h;
            n
        })
    })
});
#[cfg(target_arch = "aarch64")]
def_tier_batch_quad!(
    #[target_feature(enable = "neon")] ;
    parse_requests_batch_neon, parse_responses_batch_neon, parse_requests_secure_batch_neon, parse_responses_secure_batch_neon,
    parse_request_neon, parse_response_neon, parse_request_neon_fused, parse_response_neon_fused
);
#[cfg(any())]
pub use {parse_headers_neon_ctl_plain, parse_headers_resume_ctl_neon_inner, parse_request_resume_fresh_neon_inner};
