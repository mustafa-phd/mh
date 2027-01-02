//! SSE2 and SSE4.2 HTTP/1.x header, block, and lookup kernels.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::*;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::ensure;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! nibble_and_256 {
    ($lo:expr, $hi:expr, $m0f:expr, $dat:expr) => {
        _mm256_and_si256(_mm256_shuffle_epi8($lo, $dat), _mm256_shuffle_epi8($hi, _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $m0f)))
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! nibble_and_128 {
    ($lo:expr, $hi:expr, $m0f:expr, $dat:expr) => {
        _mm_and_si128(_mm_shuffle_epi8($lo, $dat), _mm_shuffle_epi8($hi, _mm_and_si128(_mm_srli_epi16::<4>($dat), $m0f)))
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) enum ValEol {
    Done(usize, bool, usize),
    Cont,
    Eof,
    CrEof,
    Inv,
}
/// # Safety
/// `at < total` and `ptr` must be valid for reads up to `total`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn check_val_eol(ptr: *const u8, total: usize, at: usize) -> ValEol {
    // SAFETY: caller guarantees `at < total` and `ptr` is valid for `total` bytes.
    unsafe {
        if at + 1 < total {
            let w = core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le();
            return match w as u8 {
                b'\r' if w == u16::from_le_bytes(*b"\r\n") => ValEol::Done(at, true, at + 2),
                b'\n' => ValEol::Done(at, false, at + 1),
                b'\t' | 0x80..=0xff => ValEol::Cont,
                _ => ValEol::Inv,
            };
        }
        match *ptr.add(at) {
            b'\n' => ValEol::Done(at, false, at + 1),
            b'\r' => ValEol::CrEof,
            b'\t' | 0x80..=0xff => ValEol::Eof,
            _ => ValEol::Inv,
        }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
pub(crate) fn trim_ows_ptr_slow<const RELAXED: bool>(buf: &[u8], mut vs: usize, mut ve: usize) -> (usize, usize) {
    while vs < ve && is_ows_trim::<RELAXED>(buf[vs]) {
        vs += 1;
    }
    while ve > vs && is_ows_trim::<RELAXED>(buf[ve - 1]) {
        ve -= 1;
    }
    (vs, ve)
}
/// Trims leading and trailing OWS from a header value slice `[colon_pos + 1..eol_pos)`.
///
/// # Safety
/// Caller must guarantee `colon_pos + 1 <= eol_pos <= buf.len()` and that `ptr` is valid for reads up to `eol_pos`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn trim_ows_fast<const RELAXED: bool>(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
    if colon_pos + 1 >= eol_pos {
        return (eol_pos, eol_pos);
    }
    // SAFETY: Caller guarantees `colon_pos + 1 < eol_pos <= buf.len()` and `ptr` is valid for reads up to `eol_pos`.
    let (mut vs, mut ve) = (colon_pos + 1 + usize::from(unsafe { *ptr.add(colon_pos + 1) } == b' '), eol_pos);
    if vs >= ve {
        return (ve, ve);
    }
    // SAFETY: `vs < ve <= eol_pos`, so reads at `vs` and `ve - 1` and slice `0..eol_pos` are in bounds.
    let needs_slow = unsafe {
        if RELAXED {
            is_ows_trim::<true>(*ptr.add(vs)) || is_ows_trim::<true>(*ptr.add(ve - 1))
        } else {
            (*ptr.add(vs) <= b' ') | (*ptr.add(ve - 1) <= b' ')
        }
    };
    if needs_slow {
        // SAFETY: `ptr` is valid for `eol_pos` bytes.
        (vs, ve) = trim_ows_ptr_slow::<RELAXED>(unsafe { core::slice::from_raw_parts(ptr, eol_pos) }, vs, ve);
    }
    (vs, ve)
}
/// # Safety
/// Caller must ensure SSE4.2 is enabled on the current CPU and `buf.len() >= 16`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
pub(crate) unsafe fn sse42_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    let total = buf.len();
    if total < 16 {
        return swar_parse_headers_into_const(buf, pos, headers);
    }
    let (ptr, tchar_a_ptr) = (buf.as_ptr(), if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
    // SAFETY: SSE4.2 is enabled on this function; `total >= 16`; static tables are 16 bytes; `headers` is valid.
    unsafe {
        simd_block_scanner!(@init sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
        let hstart = headers.as_mut_ptr().cast::<Header>();
        let (mut hcur, hend) = (hstart, hstart.add(headers.len()));
        let slm = if IS_RESP { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ };
        let (mut sec_mask, mut sec_ok, mut us_idx) = (0u64, FUSED, usize::MAX);
        loop {
            ensure!(pos < total, Error::Incomplete);
            let mut sp = pos;
            let colon_pos = simd_block_scanner!(@scan_name sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state,
                return Err(if hcur >= hend { Error::TooManyHeaders } else { Error::Incomplete }));
            let b = *ptr.add(colon_pos);
            if colon_pos == pos && matches!(b, b'\r' | b'\n') {
                mask_state &= !(u8::from(FUSED && b == b'\n') << 2);
                pos = consume_eol(buf, pos, b == b'\r')?;
                break;
            }
            if FUSED && b == b'_' {
                ensure!(hcur < hend, Error::TooManyHeaders);
                (us_idx, sec_ok, sc.4, block_end) = (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i), 0);
                continue;
            }
            ensure!(colon_pos != pos, Error::Invalid);
            ensure!(hcur < hend, Error::TooManyHeaders);
            ensure!(b == b':', Error::Invalid);
            let mut vsp = colon_pos + 1;
            ensure!(vsp < total, Error::Incomplete);
            let (eol_pos, is_cr, next_pos) = simd_block_scanner!(@scan_value sc, ptr, total, vsp, block_end, bad_val_mask, mask_state,
                return Err(Error::Incomplete), |_at| return Err(Error::Incomplete));
            mask_state &= !(u8::from(FUSED && !is_cr) << 2);
            let (vs, ve) = trim_ows_fast::<false>(ptr, colon_pos, eol_pos);
            write_header_at(hcur, pos, colon_pos, vs, ve);
            if FUSED {
                let (i, n) = (hcur.offset_from(hstart) as usize, colon_pos - pos);
                sec_ok &= (i | n) < 64;
                sec_mask |= ((slm >> (n & 63)) & 1) << (i & 63);
            }
            hcur = hcur.add(1);
            pos = next_pos;
        }
        let cnt = hcur.offset_from(hstart) as usize;
        Ok((pos, cnt, !FUSED || (mask_state & 4) != 0, us_idx.min(cnt), sec_mask, sec_ok))
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! for_each_header_block_x86 {
    ($w:literal, $mask_ty:ty, $sl:expr, $hs:expr, $zero:expr, |$p:ident| $load:expr, |$dn:ident| $bad_name:expr, |$dv:ident| $bad_val:expr, |$ptr:ident, $pos:ident, $cp:ident, $le:ident| $body:expr) => {{
        let (he, $ptr, mut $pos) = ($sl.len(), $sl.as_ptr(), $hs);
        let (mut dat, mut be, mut bn, mut bv, mut ms) = ($zero, 0usize, 0 as $mask_ty, 0 as $mask_ty, 0u8);
        while $pos < he {
            let mut sp = $pos;
            let $cp = simd_block_scanner!(@scan_name_w $w, dat, $ptr, he, sp, be, bn, ms, |$p| $load, |$dn| $bad_name, return Err(Error::Invalid));
            crate::ensure!($cp != $pos && *$ptr.add($cp) == b':', Error::Invalid);
            let mut vsp = $cp + 1;
            crate::ensure!(vsp < he, Error::Invalid);
            let ($le, _, next_pos) = simd_block_scanner!(@scan_value_w $w, dat, $ptr, he, vsp, be, bv, ms, |$p| $load, |$dv| $bad_val, return Err(Error::Invalid), |_cr| return Err(Error::Invalid));
            $body;
            $pos = next_pos;
        }
    }};
    (@lookup $w:literal, $mask_ty:ty, $sl:expr, $hs:expr, $name:expr, $zero:expr, |$p:ident| $load:expr, |$dn:ident| $bad_name:expr, |$dv:ident| $bad_val:expr) => {{
        if $sl.len() < $w {
            return checked_lookup_swar($sl, $hs, $name);
        }
        let (nlen, mut found) = ($name.len(), None);
        for_each_header_block_x86!($w, $mask_ty, $sl, $hs, $zero, |$p| $load, |$dn| $bad_name, |$dv| $bad_val, |ptr, pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), $name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
        });
        Ok(found)
    }};
}
/// # Safety
/// CPU must support SSE4.2/SSSE3.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
pub(crate) unsafe fn parse_header_block_sse42(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    if sl.len() < 16 {
        return crate::scalar::parse_header_block_swar(sl, hs, 0, out, idx);
    }
    let mut slot = 0usize;
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `sl.len() >= 16` with `hs < sl.len()`.
    unsafe {
        let ((v1, v33), (lo_t, hi_t, m0f, z)) = ((_mm_set1_epi8(1), _mm_set1_epi8(33)), nibble_lut_init!(128 TCHAR_A));
        for_each_header_block_x86!(
            16,
            u16,
            sl,
            hs,
            z,
            |p| _mm_loadu_si128(p.cast()),
            |d| _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z)) as u16,
            |d| _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u16,
            |ptr, pos, cp, le| {
                ensure!(slot < out.len(), Error::TooManyHeaders);
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
                record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
                slot += 1;
            }
        );
    }
    Ok(slot)
}
/// # Safety
/// CPU must support SSE4.2/SSSE3.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
pub(crate) unsafe fn checked_lookup_sse42(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `hs <= sl.len()`.
    unsafe {
        let ((v1, v33), (lo_t, hi_t, m0f, z)) = ((_mm_set1_epi8(1), _mm_set1_epi8(33)), nibble_lut_init!(128 TCHAR_A));
        for_each_header_block_x86!(
            @lookup 16, u16, sl, hs, name, z, |p| _mm_loadu_si128(p.cast()),
            |d| _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z)) as u16,
            |d| _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u16
        )
    }
}

define_tier_pair! {
    cfg: cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    )),
    tf: target_feature(enable = "sse4.2"),
    assume_avx2: false,
    req: (parse_request_sse42, parse_request_sse42_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
    resp: (parse_response_sse42, parse_response_sse42_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: SSE4.2 is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
        unsafe {
            let h = uninit_headers_from_raw(hs, he);
            if t < 16 { swar_parse_headers_into_const(b, p, h) } else { sse42_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
        }
    }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_tier_batch_quad!(
    #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))] ;
    parse_requests_batch_sse42, parse_responses_batch_sse42, parse_requests_secure_batch_sse42, parse_responses_secure_batch_sse42,
    parse_request_sse42, parse_response_sse42, parse_request_sse42_fused, parse_response_sse42_fused
);
/// # Safety
/// CPU must support SSE4.2.
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
pub(crate) unsafe fn parse_lazy_heads_batch_sse42(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    batch_parse_with(buf, out.len(), offsets, |head, idx| {
        parse_lazy_head_fallback_direct(head).map(|(h, n)| {
            out[idx] = h;
            n
        })
    })
}
