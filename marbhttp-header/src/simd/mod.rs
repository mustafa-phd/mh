//! SIMD tiers, one file per type
//! `src/simd/`: AVX512, AVX2, SSE4.2, NEON and SWAR. The
//! shared tier_loop serves AVX512 and AVX2, which differ
//! only in block width and mask computation, not in
//! decisions; SSE4.2 and NEON run their own loops over the
//! shared SWAR scans.
#![allow(missing_docs)]
// Tchar nibble tables for the AVX512/AVX2 name masks. A byte
// is tchar iff (A[lo] & B[hi]) != 0, where lo is the low
// nibble and hi the high nibble. B gives one bit per high
// nibble (hi 2..7, the only highs tchar bytes have); A gives,
// per low nibble, the bitmask of highs that form a tchar byte
// with it. Brute-force verified over all 256 bytes against
// the token map. A range-compare mask for the same set
// needs 24 ops per block against 7 for the shuffle, so the
// shuffle is the production check; the scalar range form
// is a test oracle (is_tchar_range, cfg(test)).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! tier_loop {
    ($buf:ident, $hptr:ident, $hcap:ident, $pos:ident, $total:ident, $block_end:ident, $block_w:expr, $bad_name_mask:ident, $bad_val_mask:ident, $us_mask:ident, $mask:ty, $fused:expr) => {{
        let mut hcur = $hptr;
        // SAFETY: caller guarantees $hptr points to at least $hcap writable Header slots.
        let hend = unsafe { $hptr.add($hcap) };
        let mut all_crlf = true;
        let mut us_acc: $mask = 0;
        loop {
            if $pos >= $total { return Err(Error::Incomplete); }
            // SAFETY: pos < total, checked above.
            let b0 = unsafe { *$buf.get_unchecked($pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if $pos + 1 >= $total { return Err(Error::Incomplete); }
                    if unsafe { *$buf.get_unchecked($pos + 1) } != b'\n' { return Err(Error::Invalid); }
                    $pos += 2;
                    break;
                }
                if b0 == b'\n' { $pos += 1; break; }
                return Err(Error::Invalid);
            }
            // First-byte check only for the cap case: a
            // malformed 49th line is Invalid, not
            // TooManyHeaders.
            if hcur >= hend { if b0 == b' ' { return Err(Error::Invalid); } return Err(Error::TooManyHeaders); }
            let nstart = $pos;
            let colon_pos: usize;
            {
                let mut sp = $pos;
                loop {
                    // Name scan: ':' is not a tchar, so bad_name_mask already
                    // has a set bit at every ':'. First set bit is either ':'
                    // (end of name) or an invalid/EOL byte (Invalid).
                    ensure_name!(sp);
                    let off = $block_w - ($block_end - sp);
                    let comb = $bad_name_mask >> off;
                    if comb == 0 {
                        if $block_end >= $total {
                            if !crate::simd::swar::partial_name_is_tchar($buf, nstart) { return Err(Error::Invalid); }
                            return Err(Error::Incomplete);
                        }
                        if $fused {
                            us_acc |= $us_mask >> off;
                        }
                        sp = $block_end;
                        continue;
                    }
                    let idx = comb.trailing_zeros() as usize;
                    // SAFETY: sp + idx < block_end <= total.
                    if unsafe { *$buf.get_unchecked(sp + idx) } == b':' {
                        if $fused {
                            us_acc |= ($us_mask >> off) & (((1 as $mask) << idx).wrapping_sub(1));
                        }
                        colon_pos = sp + idx;
                        break;
                    }
                    return Err(Error::Invalid);
                }
            }
            if colon_pos == nstart { return Err(Error::Invalid); }
            let nlen = colon_pos - nstart;
            if colon_pos + 1 >= $total { return Err(Error::Incomplete); }
            // Pack name Span into one u64 before the value scan to free a GPR while
            // leaving out.headers untouched if the value scan returns an error.
            #[cfg(target_endian = "little")]
            let name_packed = (nstart as u32 as u64) | ((nlen as u32 as u64) << 32);
            // EOL scan first, from colon+1, before the OWS loop:
            // OWS bytes (space/TAB) are never in bad_val, so the
            // first bad_val/EOL at or after colon+1 is the same as
            // the first at or after vstart, and the EOL tzcnt no
            // longer waits for the OWS load chain.
            const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
            let eol_pos: usize;
            let is_cr: bool;
            let next_pos: usize;
            {
                let mut sp = colon_pos + 1;
                loop {
                    // Value scan: first set bit in bad_val is an
                    // EOL, or a bad byte before any EOL (Invalid).
                    // Bad bytes after the EOL are ignored.
                    ensure_value!(sp);
                    let off = $block_w - ($block_end - sp);
                    let comb = $bad_val_mask >> off;
                    if comb == 0 {
                        if $block_end >= $total { return Err(Error::Incomplete); }
                        sp = $block_end;
                        continue;
                    }
                    let idx = comb.trailing_zeros() as usize;
                    let at = sp + idx;
                    // SAFETY: at < block_end <= total.
                    if at + 1 < $total {
                        let w = unsafe { core::ptr::read_unaligned($buf.as_ptr().add(at) as *const u16) }.to_le();
                        if w == CRLF {
                            eol_pos = at;
                            is_cr = true;
                            next_pos = at + 2;
                            break;
                        }
                        if (w as u8) == b'\n' {
                            eol_pos = at;
                            is_cr = false;
                            next_pos = at + 1;
                            break;
                        }
                        return Err(Error::Invalid);
                    }
                    let eb = unsafe { *$buf.get_unchecked(at) };
                    if eb == b'\n' {
                        eol_pos = at;
                        is_cr = false;
                        next_pos = at + 1;
                        break;
                    }
                    if eb == b'\r' { return Err(Error::Incomplete); }
                    return Err(Error::Invalid);
                }
            }
            // Branchless fast path for the 99% case: single SP after ':'.
            // buf[eol_pos] is CR or LF (!= ' '), so this never steps past eol_pos.
            // In [colon_pos+1, eol_pos), bad_val_mask already rejected all bytes <= 32
            // except SP (32) and HT (9), so <= b' ' is exact for OWS.
            let mut vstart = colon_pos + 1;
            vstart += (unsafe { *$buf.get_unchecked(vstart) } == b' ') as usize;
            if vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                vstart += 1;
                while vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                    vstart += 1;
                }
            }
            let mut vend = eol_pos;
            // SAFETY: vend > vstart, vend <= eol_pos < total.
            // Trim with one compare: bad-value check already rejected every byte <=32
            // except space and TAB in [vstart, eol), so <=32 here means space or TAB.
            while vend > vstart && unsafe { *$buf.get_unchecked(vend - 1) } <= 32 { vend -= 1; }
            $pos = next_pos;
            #[cfg(target_endian = "little")]
            unsafe {
                let val_packed = (vstart as u32 as u64) | (((vend - vstart) as u32 as u64) << 32);
                let p = hcur as *mut u64;
                core::ptr::write_unaligned(p, name_packed);
                core::ptr::write_unaligned(p.add(1), val_packed);
            }
            #[cfg(not(target_endian = "little"))]
            unsafe {
                core::ptr::write(
                    hcur,
                    Header {
                        name: crate::span::Span { off: nstart as u32, len: nlen as u32 },
                        value: crate::span::Span { off: vstart as u32, len: (vend - vstart) as u32 },
                    },
                );
            }
            if $fused {
                all_crlf &= is_cr;
            }
            // SAFETY: hcur < hend was checked above.
            hcur = unsafe { hcur.add(1) };
        }
        Ok(($pos, hcur, hend, all_crlf, us_acc != 0))
    }};
}


macro_rules! define_tier_entry {
    (
        @request
        cfg: $cfg:meta,
        target_feature: $tf:meta,
        entry: $entry:ident,
        fused: $fused:ident,
        accum: $accum:ident,
        check_total: |$total:ident, $out:ident| $check_total:block,
        line: |$lbuf:ident| $line_expr:expr,
        headers: |$hbuf:ident, $htotal:ident, $hpos:ident, $hver:ident, $hptr:ident, $hcap:ident, $hacc:ident| $hdr_expr:expr
    ) => {
        #[$cfg]
        #[$tf]
        pub(crate) unsafe fn $entry<const N: usize>(buf: &[u8], out: &mut RequestN<N>) -> Result<usize, Error> {
            unsafe { $accum::<N, false>(buf, out, None) }
        }

        #[$cfg]
        #[$tf]
        pub(crate) unsafe fn $fused<const N: usize>(buf: &[u8], out: &mut RequestN<N>, accum: &mut FramingState) -> Result<usize, Error> {
            unsafe { $accum::<N, true>(buf, out, Some(accum)) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        unsafe fn $accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut RequestN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
            let $total = buf.len();
            let $out = out;
            $check_total
            let $lbuf = buf;
            let (method_span, path_span, version_val, pos) = match $line_expr {
                Ok(v) => v,
                Err(e) => {
                    crate::span::reset_request($out);
                    return Err(e);
                }
            };
            $out.method = method_span;
            $out.path = path_span;
            $out.version = version_val;
            let $hbuf = buf;
            let $htotal = $total;
            let $hpos = pos;
            let $hver = version_val;
            let $hptr = $out.headers.as_mut_ptr();
            let $hcap = $out.headers.len();
            let $hacc = accum;
            match $hdr_expr {
                Ok((end, count)) => {
                    $out.count = count;
                    Ok(end)
                }
                Err(e) => {
                    crate::span::reset_request($out);
                    Err(e)
                }
            }
        }
    };
    (
        @response
        cfg: $cfg:meta,
        target_feature: $tf:meta,
        entry: $entry:ident,
        fused: $fused:ident,
        accum: $accum:ident,
        check_total: |$total:ident, $out:ident| $check_total:block,
        line: |$lbuf:ident| $line_expr:expr,
        headers: |$hbuf:ident, $htotal:ident, $hpos:ident, $hver:ident, $hptr:ident, $hcap:ident, $hacc:ident| $hdr_expr:expr
    ) => {
        #[$cfg]
        #[$tf]
        pub(crate) unsafe fn $entry<const N: usize>(buf: &[u8], out: &mut ResponseN<N>) -> Result<usize, Error> {
            unsafe { $accum::<N, false>(buf, out, None) }
        }

        #[$cfg]
        #[$tf]
        pub(crate) unsafe fn $fused<const N: usize>(buf: &[u8], out: &mut ResponseN<N>, accum: &mut FramingState) -> Result<usize, Error> {
            unsafe { $accum::<N, true>(buf, out, Some(accum)) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        unsafe fn $accum<const N: usize, const FUSED: bool>(buf: &[u8], out: &mut ResponseN<N>, accum: Option<&mut FramingState>) -> Result<usize, Error> {
            let $total = buf.len();
            let $out = out;
            $check_total
            let $lbuf = buf;
            let (version_val, code, reason_span, pos) = match $line_expr {
                Ok(v) => v,
                Err(e) => {
                    crate::span::reset_response($out);
                    return Err(e);
                }
            };
            $out.version = version_val;
            $out.code = code;
            $out.reason = reason_span;
            let $hbuf = buf;
            let $htotal = $total;
            let $hpos = pos;
            let $hver = version_val;
            let $hptr = $out.headers.as_mut_ptr();
            let $hcap = $out.headers.len();
            let $hacc = accum;
            match $hdr_expr {
                Ok((end, count)) => {
                    $out.count = count;
                    Ok(end)
                }
                Err(e) => {
                    crate::span::reset_response($out);
                    Err(e)
                }
            }
        }
    };
}

pub const MAX_TOTAL: usize = 1_048_576;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) fn encode_hdr_res(res: Result<(usize, usize, bool, bool), crate::span::Error>) -> u64 {
    match res {
        Ok((end, rem, all_crlf, has_underscore)) => {
            debug_assert!(rem <= 0x1fff_ffff);
            (end as u32 as u64)
                | (((rem as u64) & 0x1fff_ffff) << 32)
                | ((has_underscore as u64) << 61)
                | ((all_crlf as u64) << 62)
        }
        Err(crate::span::Error::Incomplete) => u64::MAX,
        Err(crate::span::Error::Invalid) => u64::MAX - 1,
        Err(crate::span::Error::TooManyHeaders) => u64::MAX - 2,
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
unsafe fn decode_hdr_res_with_underscores(
    buf: &[u8],
    version_val: u8,
    hptr: *mut crate::span::Header,
    count: usize,
    all_crlf: bool,
    a: &mut marbhttp_header_secure::FramingState,
) {
    for i in 0..count {
        // SAFETY: 0..count were initialized by the SIMD header loop.
        let h = unsafe { core::ptr::read(hptr.add(i)) };
        a.header(buf, h.name, h.value, version_val, all_crlf);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn decode_hdr_res<const FUSED: bool>(
    r: u64,
    buf: &[u8],
    version_val: u8,
    hptr: *mut crate::span::Header,
    hcap: usize,
    accum: Option<&mut marbhttp_header_secure::FramingState>,
) -> Result<(usize, usize), crate::span::Error> {
    if r >= u64::MAX - 2 {
        match r {
            u64::MAX => Err(crate::span::Error::Incomplete),
            x if x == u64::MAX - 1 => Err(crate::span::Error::Invalid),
            _ => Err(crate::span::Error::TooManyHeaders),
        }
    } else {
        let end = (r as u32) as usize;
        let rem = ((r >> 32) & 0x1fff_ffff) as usize;
        let count = hcap - rem;
        if FUSED {
            if let Some(a) = accum {
                let has_underscore = ((r >> 61) & 1) != 0;
                let all_crlf = (r >> 62) != 0;
                a.record_crlf(all_crlf);
                if !has_underscore {
                    for i in 0..count {
                        // SAFETY: 0..count were initialized by the SIMD header loop.
                        let h = unsafe { core::ptr::read(hptr.add(i)) };
                        a.header_no_underscores(buf, h.name, h.value, version_val);
                    }
                } else {
                    // SAFETY: 0..count were initialized by the SIMD header loop.
                    unsafe { decode_hdr_res_with_underscores(buf, version_val, hptr, count, all_crlf, a) };
                }
            }
        }
        Ok((end, count))
    }
}
pub mod runtime;
#[cfg(target_arch = "x86_64")]
pub mod avx512;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod avx2;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod sse42;
#[cfg(target_arch = "aarch64")]
pub mod neon;
pub mod swar;
