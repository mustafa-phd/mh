//! SSE2 and SSE4.2 HTTP/1.x header, block, and lookup kernels.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::*;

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
            if w == u16::from_le_bytes(*b"\r\n") {
                return ValEol::Done(at, true, at + 2);
            }
            if (w as u8) == b'\n' {
                return ValEol::Done(at, false, at + 1);
            }
            return if (w as u8) == b'\t' || (w as u8) >= 0x80 { ValEol::Cont } else { ValEol::Inv };
        }
        match *ptr.add(at) {
            b'\n' => ValEol::Done(at, false, at + 1),
            b'\r' => ValEol::CrEof,
            b'\t' | 0x80..=0xff => ValEol::Eof,
            _ => ValEol::Inv,
        }
    }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
pub(crate) unsafe fn trim_ows_ptr_slow<const RELAXED: bool>(ptr: *const u8, mut vs: usize, mut ve: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `vs <= ve <= buf.len()`.
    unsafe {
        while vs < ve && is_ows_trim::<RELAXED>(*ptr.add(vs)) {
            vs += 1;
        }
        while ve > vs && is_ows_trim::<RELAXED>(*ptr.add(ve - 1)) {
            ve -= 1;
        }
        (vs, ve)
    }
}
/// Trims leading and trailing OWS from a header value slice `[colon_pos + 1..eol_pos)`.
///
/// # Safety
/// Caller must guarantee `colon_pos + 1 <= eol_pos <= buf.len()` and that `ptr` is valid for reads up to `eol_pos`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn trim_ows_fast<const RELAXED: bool>(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `colon_pos + 1 <= eol_pos <= buf.len()`.
    unsafe {
        if colon_pos + 1 >= eol_pos {
            return (eol_pos, eol_pos);
        }
        let mut vs = colon_pos + 1 + usize::from(*ptr.add(colon_pos + 1) == b' ');
        let mut ve = eol_pos;
        if vs >= ve {
            return (ve, ve);
        }
        let needs_slow = if RELAXED { is_ows_trim::<true>(*ptr.add(vs)) || is_ows_trim::<true>(*ptr.add(ve - 1)) } else { (*ptr.add(vs) <= b' ') | (*ptr.add(ve - 1) <= b' ') };
        if needs_slow {
            (vs, ve) = trim_ows_ptr_slow::<RELAXED>(ptr, vs, ve);
        }
        (vs, ve)
    }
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
            if pos >= total {
                return Err(Error::Incomplete);
            }
            let mut sp = pos;
            let colon_pos = simd_block_scanner!(@scan_name sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state,
                return Err(if hcur >= hend { Error::TooManyHeaders } else { Error::Incomplete }));
            let b = *ptr.add(colon_pos);
            if colon_pos == pos {
                if b == b'\r' {
                    if pos + 1 >= total {
                        return Err(Error::Incomplete);
                    }
                    if *ptr.add(pos + 1) != b'\n' {
                        return Err(Error::Invalid);
                    }
                    pos += 2;
                    break;
                }
                if b == b'\n' {
                    if FUSED {
                        mask_state &= !4;
                    }
                    pos += 1;
                    break;
                }
                if FUSED && b == b'_' {
                    if hcur >= hend {
                        return Err(Error::TooManyHeaders);
                    }
                    (us_idx, sec_ok, sc.4, block_end) = (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i), 0);
                    continue;
                }
                return Err(Error::Invalid);
            }
            if hcur >= hend {
                return Err(Error::TooManyHeaders);
            }
            if b != b':' {
                if FUSED && b == b'_' {
                    (us_idx, sec_ok, sc.4, block_end) = (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i), 0);
                    continue;
                }
                return Err(Error::Invalid);
            }
            let mut vsp = colon_pos + 1;
            if vsp >= total {
                return Err(Error::Incomplete);
            }
            let (eol_pos, is_cr, next_pos) = simd_block_scanner!(@scan_value sc, ptr, total, vsp, block_end, bad_val_mask, mask_state,
                return Err(Error::Incomplete), |_at| return Err(Error::Incomplete));
            if FUSED {
                mask_state &= !((!is_cr as u8) << 2);
            }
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
macro_rules! for_each_header_block_sse42 {
    ($sl:expr, $hs:expr, |$ptr:ident, $pos:ident, $cp:ident, $le:ident| $body:expr) => {{
        let (he, $ptr, mut $pos) = ($sl.len(), $sl.as_ptr(), $hs);
        simd_block_scanner!(@init sc, TCHAR_A.as_ptr(), be, bn, bv, ms);
        while $pos < he {
            let mut sp = $pos;
            let $cp = simd_block_scanner!(@scan_name sc, $ptr, he, sp, be, bn, bv, ms, return Err(Error::Invalid));
            if $cp == $pos || *$ptr.add($cp) != b':' {
                return Err(Error::Invalid);
            }
            let mut vsp = $cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let ($le, _, next_pos) = simd_block_scanner!(@scan_value sc, $ptr, he, vsp, be, bv, ms, return Err(Error::Invalid), |_cr| return Err(Error::Invalid));
            $body;
            $pos = next_pos;
        }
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
        for_each_header_block_sse42!(sl, hs, |ptr, pos, cp, le| {
            if slot >= out.len() {
                return Err(Error::TooManyHeaders);
            }
            let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
            slot += 1;
        });
    }
    Ok(slot)
}
/// # Safety
/// CPU must support SSE4.2/SSSE3.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
pub(crate) unsafe fn checked_lookup_sse42(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    if sl.len() < 16 {
        return checked_lookup_swar(sl, hs, name);
    }
    let (nlen, mut found) = (name.len(), None);
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `sl.len() >= 16` with `hs <= sl.len()`.
    unsafe {
        for_each_header_block_sse42!(sl, hs, |ptr, pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
        });
    }
    Ok(found)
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
macro_rules! def_sse42_batch_fn {
    ($name:ident, $Msg:ident, $Head:ident, $parse:ident, $reset:ident, |$o:ident, $h:ident| $assign:expr) => {
        /// # Safety
        /// CPU must support SSE4.2.
        #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
        #[inline(never)]
        pub(crate) unsafe fn $name<const N: usize>(buf: &[u8], out: &mut [crate::span::$Msg<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: SSE4.2 is enabled on this function.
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
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_sse42_batch_fn!(parse_requests_batch_sse42, RequestN, RequestHead, parse_request_sse42, reset_request, |o, h| (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count));
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_sse42_batch_fn!(parse_responses_batch_sse42, ResponseN, ResponseHead, parse_response_sse42, reset_response, |o, h| (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count));
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
macro_rules! def_sse42_secure_batch_fn {
    ($name:ident, $Msg:ident, $Out:ident, $Status:ident, $parse_with:ident, $parse_fused:ident, $reset:path, |$x:ident, $hd:ident| $parse_line:expr) => {
        /// # Safety
        /// CPU must support SSE4.2.
        #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
        #[inline(never)]
        pub(crate) unsafe fn $name<const N: usize>(
            buf: &[u8], out: &mut [crate::span::$Msg<N>], outcomes: &mut [Option<crate::span::$Out>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
        ) -> Result<(usize, usize), crate::span::SecureError> {
            // SAFETY: SSE4.2 is enabled on this function; `hdr_ptrs` produces valid header bounds from `hs.buf`.
            unsafe {
                batch_secure_loop!($Status, buf, out, outcomes, offsets, |sl, o| {
                    crate::span::$parse_with(sl, o, cfg, |s, h, hs| {
                        let (hstart, hend) = hdr_ptrs(hs.buf);
                        let raw = $parse_fused(s, h, hstart, hend);
                        finish_fused_dispatch(s, h, hs, raw, |x| &mut x.count, |$x, $hd| $parse_line, $reset)
                    })
                })
            }
        }
    };
}
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_sse42_secure_batch_fn!(parse_requests_secure_batch_sse42, RequestN, SecureOutcome, SecureStatus, parse_req_secure_with_fused, parse_request_sse42_fused, crate::span::reset_request_head, |x, hd| {
    let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
    (hd.method, hd.path, hd.version) = (m, p, ver);
    Ok((pos, meta))
});
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_sse42_secure_batch_fn!(
    parse_responses_secure_batch_sse42,
    ResponseN,
    SecureResponseOutcome,
    SecureResponseStatus,
    parse_resp_secure_with_fused,
    parse_response_sse42_fused,
    crate::span::reset_response_head,
    |x, hd| {
        let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
        (hd.version, hd.code, hd.reason) = (ver, code, r);
        Ok((pos, meta))
    }
);
/// # Safety
/// CPU must support SSE4.2.
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
pub(crate) unsafe fn parse_lazy_heads_batch_sse42(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
        parse_lazy_head_fallback_direct(head).map(|(h, n)| {
            *slot = h;
            n
        })
    })
}
