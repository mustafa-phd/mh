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
define_tier_pair! { cfg: cfg(target_arch = "aarch64"), tf: target_feature(enable = "neon"), assume_avx2: false, req: (parse_request_neon, parse_request_neon_fused, |b, FUSED| {
    // SAFETY: NEON is enabled on this function.
    unsafe { parse_request_line_neon::<FUSED>(b) }
}), resp: (parse_response_neon, parse_response_neon_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: NEON is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 16 { swar_parse_headers_into_const(b, p, h) } else { neon_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
define_tier_pair! { cfg: cfg(all(target_arch = "aarch64", feature = "std", not(miri))), tf: target_feature(enable = "sve2"), assume_avx2: false, req: (parse_request_sve2, parse_request_sve2_fused, |b, FUSED| {
    // SAFETY: SVE2 implies NEON on AArch64.
    unsafe { parse_request_line_neon::<FUSED>(b) }
}), resp: (parse_response_sve2, parse_response_sve2_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: SVE2 implies NEON on AArch64 and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 16 { swar_parse_headers_into_const(b, p, h) } else { neon_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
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
            Self {
                ta: vld1q_u8(TCHAR_A.as_ptr()),
                ta_no_us: vld1q_u8(TCHAR_A_NO_US.as_ptr()),
                tb: vld1q_u8(TCHAR_B.as_ptr()),
                m0f: vdupq_n_u8(0x0f),
                zero: vdupq_n_u8(0),
                v32: vdupq_n_u8(32),
                v9: vdupq_n_u8(9),
                v127: vdupq_n_u8(127),
            }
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
                    let b = *ptr.add(at);
                    if b == b':' {
                        return (SwarNameScan::Colon(at), false);
                    }
                    if STOP_US && b == b'_' {
                        return (neon_scan_name_with_consts::<false>(buf, at + 1, c).0, true);
                    }
                    return (SwarNameScan::Invalid, false);
                }
                sp += 16;
            }
        }
    }
    if STOP_US {
        swar_name_scan_track_us(buf, sp)
    } else {
        (swar_name_scan(buf, sp), false)
    }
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
    swar_value_scan(buf, sp)
});
def_neon_fn!(inline pub(crate) unsafe fn parse_headers_neon_ctl_core<'b, H: HeaderOut<'b>, const FUSED: bool, const IS_RESP: bool>(
    buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H,
) -> Result<(usize, usize, u64), (usize, usize, u64)> {
    let (tot, ptr) = (buf.len(), buf.as_ptr());
    if tot < 16 || hs >= tot {
        return Err((hs, 0, 0));
    }
    // SAFETY: NEON is enabled; `tot >= 16`, `hs < tot`, and `hstart..hend` is valid for writes.
    unsafe {
        let (v1, v33) = (vdupq_n_u8(1), vdupq_n_u8(33));
        let (lo_tbl, hi_tbl, m0f, zero) = (vld1q_u8(ALNUM_DASH_LO.as_ptr()), vld1q_u8(ALNUM_DASH_HI.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0));
        let crlf = u16::from_le_bytes(*b"\r\n");
        let colon_sp = u16::from_le_bytes(*b": ") as u32;
        let (mut line_start, mut chunk_base, mut hcur, mut sec_mask, mut skip_bit0) = (hs, hs, hstart, 0u64, 0u64);
        'main: {
            while chunk_base + 16 <= tot {
                let d = vld1q_u8(ptr.add(chunk_base));
                let mut vm = neon_nibble_mask(vcltq_u8(vaddq_u8(d, v1), v33)) & !skip_bit0;
                if vm != 0 {
                    let next_skip = if *ptr.add(chunk_base + 15) == b'\r' { 0xFu64 } else { 0u64 };
                    let non_alnum = neon_nibble_mask(nibble_lut_bad_neon(lo_tbl, hi_tbl, m0f, zero, d));
                    while vm != 0 {
                        let lane = (vm.trailing_zeros() >> 2) as usize;
                        let at = chunk_base + lane;
                        if at + 1 >= tot || read_unaligned_ptr::<u16>(ptr, at).to_le() != crlf {
                            break 'main;
                        }
                        vm &= !(0xFFu64 << (lane << 2));
                        if at == line_start {
                            return Ok((at + 2, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        if hcur == hend {
                            break 'main;
                        }
                        let nlen = if line_start >= chunk_base {
                            ((non_alnum >> ((line_start - chunk_base) << 2)).trailing_zeros() >> 2) as usize
                        } else if line_start + 16 <= tot {
                            (neon_nibble_mask(nibble_lut_bad_neon(lo_tbl, hi_tbl, m0f, zero, vld1q_u8(ptr.add(line_start)))).trailing_zeros() >> 2) as usize
                        } else {
                            break 'main;
                        };
                        let cp = line_start + nlen;
                        if nlen == 0 || nlen >= 16 || cp + 2 >= at {
                            break 'main;
                        }
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w & 0xFFFF) != colon_sp || ((w >> 16) as u8) <= b' ' || *ptr.add(at - 1) <= b' ' {
                            break 'main;
                        }
                        H::write_at(hcur, ptr, line_start, cp, cp + 2, at);
                        if FUSED {
                            let idx = hcur.offset_from(hstart) as usize;
                            if idx < 64 && sec_first_hit::<IS_RESP>(nlen, *ptr.add(line_start)) {
                                sec_mask |= 1u64 << idx;
                            }
                        }
                        hcur = hcur.add(1);
                        line_start = at + 2;
                    }
                    skip_bit0 = next_skip;
                } else {
                    skip_bit0 = 0;
                }
                chunk_base += 16;
            }
        }
        Err((line_start, hcur.offset_from(hstart) as usize, sec_mask))
    }
});
def_neon_fn!(plain pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(
    buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>],
) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    let (tot, hcap) = (buf.len(), headers.len());
    let (mut cnt, mut all_crlf, mut us_idx, mut sec_mask, mut sec_ok) = (0usize, true, usize::MAX, 0u64, true);
    if tot >= 16 && pos < tot {
        let hstart = headers.as_mut_ptr().cast::<Header>();
        // SAFETY: NEON is enabled; `hstart..hstart.add(hcap)` is valid for writes.
        match unsafe { parse_headers_neon_ctl_core::<Header, FUSED, IS_RESP>(buf, pos, hstart, hstart.add(hcap)) } {
            Ok((end, written, sm)) => {
                if FUSED {
                    return Ok((end, written, true, written, sm, written <= 64));
                }
                return Ok((end, written, true, 0, 0, false));
            }
            Err((ls, written, sm)) => {
                pos = ls;
                cnt = written;
                sec_mask = sm;
                sec_ok = written <= 64;
            }
        }
    }
    // SAFETY: NEON is enabled on this function.
    let c = unsafe { NeonHdrConsts::load() };
    loop {
        ensure!(pos < tot, Error::Incomplete);
        match buf[pos] {
            b'\r' => {
                pos = consume_eol(buf, pos, true)?;
                break;
            }
            b'\n' => {
                all_crlf = false;
                pos += 1;
                break;
            }
            b if b <= 32 => return Err(Error::Invalid),
            _ => {}
        }
        ensure!(cnt < hcap, Error::TooManyHeaders);
        let ns = pos;
        // SAFETY: NEON is enabled on this function.
        let (scan, saw_us) = unsafe {
            if FUSED && us_idx == usize::MAX {
                neon_scan_name_with_consts::<true>(buf, pos, &c)
            } else {
                neon_scan_name_with_consts::<false>(buf, pos, &c)
            }
        };
        let cp = match scan {
            SwarNameScan::Colon(col) if col > ns => {
                if FUSED && saw_us {
                    us_idx = cnt;
                    sec_ok = false;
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
    if FUSED {
        Ok((pos, cnt, all_crlf, us_idx.min(cnt), sec_mask, sec_ok))
    } else {
        Ok((pos, cnt, all_crlf, 0, 0, false))
    }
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
    unsafe {
        let (ms, ps, ver, hs, _, _) = parse_request_line_neon::<false>(head)?;
        if hs >= tot {
            return Err(Error::Incomplete);
        }
        let (lf, cr) = (vdupq_n_u8(10), vdupq_n_u8(13));
        macro_rules! check_nm {
            ($base:expr, $nm_expr:expr) => {{
                let mut nm = $nm_expr;
                while nm != 0 {
                    let idx = (nm.trailing_zeros() >> 2) as usize;
                    let at = $base + idx;
                    if at + 1 < tot && *ptr.add(at) == b'\r' && *ptr.add(at + 1) == b'\n' {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: at as u32 }, at + 2));
                    } else if *ptr.add(at) == b'\n' {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: at as u32 }, at + 1));
                    }
                    nm &= !(0xFu64 << (idx << 2));
                }
            }};
        }
        let mut p = hs;
        let mut prev_vec = vdupq_n_u8(*ptr.add(hs - 1));
        while p + 16 <= tot {
            let curr = vld1q_u8(ptr.add(p));
            let prev = vextq_u8::<15>(prev_vec, curr);
            check_nm!(p, neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(curr, cr), vceqq_u8(curr, lf)))));
            prev_vec = curr;
            p += 16;
        }
        if p < tot {
            let at0 = tot - 16;
            let (prev, curr) = (vld1q_u8(ptr.add(at0 - 1)), vld1q_u8(ptr.add(at0)));
            check_nm!(p, neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(curr, cr), vceqq_u8(curr, lf)))) >> ((p - at0) << 2));
        }
        Err(Error::Incomplete)
    }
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
def_neon_fn!(inline pub(crate) unsafe fn parse_headers_compat_native_neon<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Option<(usize, usize)> {
    // SAFETY: NEON is enabled; caller verified `hstart..hend` valid for writes.
    unsafe { parse_headers_neon_ctl_core::<crate::Header<'b>, false, false>(buf, pos, hstart, hend).ok().map(|(e, c, _)| (e, c)) }
});
def_neon_fn!(inline pub(crate) unsafe fn parse_request_resume_fresh_neon_inner(b: &[u8], o: &mut RequestHead, headers: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
    let (total, cap) = (b.len(), headers.len());
    if !(16..=MAX_TOTAL).contains(&total) {
        return None;
    }
    // SAFETY: NEON is enabled; `16 <= total <= MAX_TOTAL`.
    unsafe {
        let Ok((ms, ps, ver, hs, _, _)) = parse_request_line_neon::<false>(b) else {
            return None;
        };
        let (prev, hstart) = (o.count.min(cap), headers.as_mut_ptr());
        match parse_headers_neon_ctl_core::<Header, false, false>(b, hs, hstart, hstart.add(cap)) {
            Ok((end, cnt, _)) => {
                (o.method, o.path, o.version, o.count) = (ms, ps, ver, cnt);
                if cnt < prev {
                    crate::span::clear_headers_tail(&mut headers[cnt..prev]);
                }
                Some(Ok(end))
            }
            Err((line_start, written, _)) => {
                (o.method, o.path, o.version, o.count) = (ms, ps, ver, written);
                if written < prev {
                    crate::span::clear_headers_tail(&mut headers[written..prev]);
                }
                *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                None
            }
        }
    }
});
def_neon_fn!(inline pub(crate) unsafe fn parse_headers_resume_ctl_neon_inner(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
    let total = b.len();
    let (pos, cnt) = (c.offset as usize, c.count as usize);
    if !(16..=MAX_TOTAL).contains(&total) || pos == 0 || pos >= total || cnt > headers.len() || c.phase != 0 {
        return None;
    }
    // SAFETY: NEON is enabled; `16 <= total <= MAX_TOTAL`, `pos < total`, `cnt <= headers.len()`.
    unsafe {
        let hstart = headers.as_mut_ptr().add(cnt);
        let hend = headers.as_mut_ptr().add(headers.len());
        match parse_headers_neon_ctl_core::<Header, false, false>(b, pos, hstart, hend) {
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
def_neon_fn!(never pub(crate) unsafe fn parse_lazy_heads_batch_neon(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    // SAFETY: NEON is enabled on this function.
    unsafe {
        batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
            (if head.len() >= 18 { parse_lazy_head_neon_core(head) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
                *slot = h;
                n
            })
        })
    }
});
#[cfg(target_arch = "aarch64")]
macro_rules! def_neon_batch_fn {
    ($name:ident, $Msg:ident, $Head:ident, $parse:ident, $reset:ident, |$o:ident, $h:ident| $assign:expr) => {
        /// # Safety
        /// CPU must support ARM64 NEON.
        #[cfg(target_arch = "aarch64")]
        #[target_feature(enable = "neon")]
        #[inline(never)]
        pub(crate) unsafe fn $name<const N: usize>(buf: &[u8], out: &mut [crate::span::$Msg<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: NEON is enabled on this function.
            unsafe {
                batch_parse_loop!(buf, out, offsets, |_sl, head, $o| {
                    let prev = $o.count.min(N);
                    let mut $h = $Head::default();
                    let (hs, he) = hdr_ptrs(slice_as_uninit_mut(&mut $o.headers));
                    match unpack_parse_res($parse(head, &mut $h, hs, he)) {
                        Ok(n) => {
                            $assign;
                            if $h.count < prev {
                                crate::span::clear_headers_tail(&mut $o.headers[$h.count..prev]);
                            }
                            Ok(n)
                        }
                        Err(e) => {
                            crate::span::$reset($o);
                            Err(e)
                        }
                    }
                })
            }
        }
    };
}
#[cfg(target_arch = "aarch64")]
def_neon_batch_fn!(parse_requests_batch_neon, RequestN, RequestHead, parse_request_neon, reset_request, |o, h| (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count));
#[cfg(target_arch = "aarch64")]
def_neon_batch_fn!(parse_responses_batch_neon, ResponseN, ResponseHead, parse_response_neon, reset_response, |o, h| (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count));
#[cfg(target_arch = "aarch64")]
macro_rules! def_neon_secure_batch_fn {
    ($name:ident, $Msg:ident, $Out:ident, $Status:ident, $parse_with:ident, $parse_fused:ident, $reset:path, |$x:ident, $hd:ident| $parse_line:expr) => {
        def_neon_fn!(never pub(crate) unsafe fn $name<const N: usize>(
            buf: &[u8], out: &mut [crate::span::$Msg<N>], outcomes: &mut [Option<crate::span::$Out>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            // SAFETY: NEON is enabled on this function; `hdr_ptrs` produces valid header bounds from `hs.buf`.
            unsafe {
                batch_secure_loop!($Status, buf, out, outcomes, offsets, |sl, o| {
                    crate::span::$parse_with(sl, o, cfg, |s, h, hs| {
                        let (hstart, hend) = hdr_ptrs(hs.buf);
                        let raw = $parse_fused(s, h, hstart, hend);
                        finish_fused_dispatch(s, h, hs, raw, |x| &mut x.count, |$x, $hd| $parse_line, $reset)
                    })
                })
            }
        });
    };
}
#[cfg(target_arch = "aarch64")]
def_neon_secure_batch_fn!(parse_requests_secure_batch_neon, RequestN, SecureOutcome, SecureStatus, parse_req_secure_with_fused, parse_request_neon_fused, crate::span::reset_request_head, |x, hd| {
    let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
    (hd.method, hd.path, hd.version) = (m, p, ver);
    Ok((pos, meta))
});
#[cfg(target_arch = "aarch64")]
def_neon_secure_batch_fn!(parse_responses_secure_batch_neon, ResponseN, SecureResponseOutcome, SecureResponseStatus, parse_resp_secure_with_fused, parse_response_neon_fused, crate::span::reset_response_head, |x, hd| {
    let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
    (hd.version, hd.code, hd.reason) = (ver, code, r);
    Ok((pos, meta))
});
