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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) struct X86BlockScanner<V: Copy, const W: usize> {
    dat: V,
    block_end: usize,
    bad_name: u64,
    bad_val: u64,
    pub(crate) mask_state: u8,
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<V: Copy, const W: usize> X86BlockScanner<V, W> {
    #[inline(always)]
    pub(crate) const fn new(zero: V, mask_state: u8) -> Self {
        Self { dat: zero, block_end: 0, bad_name: 0, bad_val: 0, mask_state }
    }
    /// # Safety
    /// Caller guarantees `ptr` is valid for `total >= W` bytes and `sp <= total`.
    #[inline(always)]
    pub(crate) unsafe fn scan_name(&mut self, ptr: *const u8, total: usize, mut sp: usize, mut load: impl FnMut(*const u8) -> V, mut nmask: impl FnMut(V) -> u64) -> Option<usize> {
        // SAFETY: `total >= W` guarantees `bp + W <= total`.
        unsafe {
            loop {
                if sp >= self.block_end {
                    let bp = if total - sp >= W { sp } else { total - W };
                    self.dat = load(ptr.add(bp));
                    (self.block_end, self.bad_name, self.mask_state) = (bp + W, nmask(self.dat), (self.mask_state & 4) | 1);
                } else if (self.mask_state & 1) == 0 {
                    (self.bad_name, self.mask_state) = (nmask(self.dat), self.mask_state | 1);
                }
                let comb = self.bad_name >> (W - (self.block_end - sp));
                if comb != 0 {
                    return Some(sp + comb.trailing_zeros() as usize);
                }
                if self.block_end >= total {
                    return None;
                }
                sp = self.block_end;
            }
        }
    }
    /// # Safety
    /// Caller guarantees `ptr` is valid for `total >= W` bytes and `sp < total`.
    #[inline(always)]
    pub(crate) unsafe fn scan_value(&mut self, ptr: *const u8, total: usize, mut sp: usize, eof_err: Error, mut load: impl FnMut(*const u8) -> V, mut vmask: impl FnMut(V) -> u64) -> Result<(usize, bool, usize), Error> {
        loop {
            if sp >= self.block_end {
                loop {
                    let full = total - sp >= W;
                    let bp = if full { sp } else { total - W };
                    // SAFETY: `total >= W` guarantees `bp + W <= total`.
                    self.dat = load(unsafe { ptr.add(bp) });
                    let m = vmask(self.dat);
                    if full && m == 0 {
                        sp += W;
                        if sp >= total {
                            return Err(eof_err);
                        }
                        continue;
                    }
                    (self.block_end, self.bad_val, self.mask_state) = (bp + W, m, (self.mask_state & 4) | 2);
                    break;
                }
            } else if (self.mask_state & 2) == 0 {
                (self.bad_val, self.mask_state) = (vmask(self.dat), self.mask_state | 2);
            }
            let comb = self.bad_val >> (W - (self.block_end - sp));
            if comb == 0 {
                if self.block_end >= total {
                    return Err(eof_err);
                }
                sp = self.block_end;
                continue;
            }
            let at = sp + comb.trailing_zeros() as usize;
            // SAFETY: `at < self.block_end <= total` and `ptr` is valid for `total` bytes.
            match unsafe { check_val_eol(ptr, total, at) } {
                ValEol::Done(a, cr, nx) => return Ok((a, cr, nx)),
                ValEol::Cont => sp = at + 1,
                ValEol::Eof | ValEol::CrEof => return Err(eof_err),
                ValEol::Inv => return Err(Error::Invalid),
            }
        }
    }
}
/// # Safety
/// Caller guarantees `sl.len() >= W`, `hs <= sl.len()`, and target SIMD features required by closures.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn for_each_header_block_x86<V: Copy, const W: usize>(
    sl: &[u8], hs: usize, zero: V, mut load: impl FnMut(*const u8) -> V, mut bad_name: impl FnMut(V) -> u64, mut bad_val: impl FnMut(V) -> u64, mut on_hdr: impl FnMut(*const u8, usize, usize, usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let (he, ptr, mut pos) = (sl.len(), sl.as_ptr(), hs);
    let mut sc = X86BlockScanner::<V, W>::new(zero, 0);
    // SAFETY: Caller guarantees `he >= W` and `hs <= he`.
    unsafe {
        while pos < he {
            let cp = sc.scan_name(ptr, he, pos, &mut load, &mut bad_name).ok_or(Error::Invalid)?;
            ensure!(cp != pos && *ptr.add(cp) == b':', Error::Invalid);
            ensure!(cp + 1 < he, Error::Invalid);
            let (le, _, next_pos) = sc.scan_value(ptr, he, cp + 1, Error::Invalid, &mut load, &mut bad_val)?;
            on_hdr(ptr, pos, cp, le)?;
            pos = next_pos;
        }
    }
    Ok(())
}
/// # Safety
/// Caller guarantees target SIMD features required by closures and `hs <= sl.len()`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn checked_lookup_x86<V: Copy, const W: usize>(
    sl: &[u8], hs: usize, name: &[u8], zero: V, load: impl FnMut(*const u8) -> V, bad_name: impl FnMut(V) -> u64, bad_val: impl FnMut(V) -> u64,
) -> Result<Option<Span>, Error> {
    if sl.len() < W {
        return checked_lookup_swar(sl, hs, name);
    }
    let (nlen, mut found) = (name.len(), None);
    // SAFETY: `sl.len() >= W` and caller guarantees target SIMD features.
    unsafe {
        for_each_header_block_x86::<V, W>(sl, hs, zero, load, bad_name, bad_val, |ptr, pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            Ok(())
        })?;
    }
    Ok(found)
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
    // SAFETY: SSE4.2 is enabled on this function and static LUTs are 16 bytes.
    let ((v1, v33, m0f, z), (mut ta, tb)) = unsafe { ((_mm_set1_epi8(1), _mm_set1_epi8(33), _mm_set1_epi8(15), _mm_setzero_si128()), (_mm_loadu_si128(tchar_a_ptr.cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()))) };
    let mut sc = X86BlockScanner::<__m128i, 16>::new(z, 4);
    let hstart = headers.as_mut_ptr().cast::<Header>();
    // SAFETY: `headers.len()` is the exact slice capacity starting at `hstart`.
    let (mut hcur, hend) = (hstart, unsafe { hstart.add(headers.len()) });
    let slm = if IS_RESP { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ };
    let (mut sec_mask, mut sec_ok, mut us_idx) = (0u64, FUSED, usize::MAX);
    loop {
        ensure!(pos < total, Error::Incomplete);
        // SAFETY: SSE4.2 is enabled on this function and `total >= 16`.
        let colon_pos = unsafe { sc.scan_name(ptr, total, pos, |p| _mm_loadu_si128(p.cast()), |d| _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(ta, tb, m0f, d), z)) as u16 as u64) }.ok_or(if hcur >= hend {
            Error::TooManyHeaders
        } else {
            Error::Incomplete
        })?;
        let b = buf[colon_pos];
        if colon_pos == pos && matches!(b, b'\r' | b'\n') {
            sc.mask_state &= !(u8::from(FUSED && b == b'\n') << 2);
            pos = consume_eol(buf, pos, b == b'\r')?;
            break;
        }
        if FUSED && b == b'_' {
            ensure!(hcur < hend, Error::TooManyHeaders);
            // SAFETY: `hstart <= hcur < hend` and `TCHAR_A` is a 16-byte static LUT.
            (us_idx, sec_ok, ta, sc.block_end) = unsafe { (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr().cast()), 0) };
            continue;
        }
        ensure!(colon_pos != pos, Error::Invalid);
        ensure!(hcur < hend, Error::TooManyHeaders);
        ensure!(b == b':', Error::Invalid);
        ensure!(colon_pos + 1 < total, Error::Incomplete);
        // SAFETY: SSE4.2 is enabled on this function and `colon_pos + 1 < total`.
        let (eol_pos, is_cr, next_pos) =
            unsafe { sc.scan_value(ptr, total, colon_pos + 1, Error::Incomplete, |p| _mm_loadu_si128(p.cast()), |d| _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u16 as u64) }?;
        sc.mask_state &= !(u8::from(FUSED && !is_cr) << 2);
        // SAFETY: `colon_pos + 1 <= eol_pos <= total` and `hstart <= hcur < hend`.
        let i = unsafe {
            let (vs, ve) = trim_ows_fast::<false>(ptr, colon_pos, eol_pos);
            write_header_at(hcur, pos, colon_pos, vs, ve);
            let idx = hcur.offset_from(hstart) as usize;
            hcur = hcur.add(1);
            idx
        };
        if FUSED {
            let n = colon_pos - pos;
            sec_ok &= (i | n) < 64;
            sec_mask |= ((slm >> (n & 63)) & 1) << (i & 63);
        }
        pos = next_pos;
    }
    // SAFETY: `hstart <= hcur <= hend`.
    let cnt = unsafe { hcur.offset_from(hstart) as usize };
    Ok((pos, cnt, !FUSED || (sc.mask_state & 4) != 0, us_idx.min(cnt), sec_mask, sec_ok))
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
        for_each_header_block_x86::<__m128i, 16>(
            sl,
            hs,
            z,
            |p| _mm_loadu_si128(p.cast()),
            |d| _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z)) as u16 as u64,
            |d| _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u16 as u64,
            |ptr, pos, cp, le| {
                ensure!(slot < out.len(), Error::TooManyHeaders);
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
                record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
                slot += 1;
                Ok(())
            },
        )?;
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
        checked_lookup_x86::<__m128i, 16>(
            sl,
            hs,
            name,
            z,
            |p| _mm_loadu_si128(p.cast()),
            |d| _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z)) as u16 as u64,
            |d| _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u16 as u64,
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
