//! x86 / x86_64 SIMD tiers: AVX-512 (64-byte blocks, x86_64-only),
//! AVX2 (32-byte blocks), and SSE4.2 (16-byte value scan over SWAR).

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

#[cfg(any(test, not(target_feature = "avx2")))]
use crate::simd::swar::parse_headers_into_with;
use crate::simd::swar::{
    swar_name_scan, swar_parse_headers_into_const, swar_value_scan, HeaderScanner, SwarNameScan,
    SwarValueScan,
};
use crate::simd::MAX_TOTAL;
use crate::span::{Error, Header, RequestHead, ResponseHead};
#[cfg(target_arch = "x86_64")]
use crate::span::Span;
use marbhttp_header_secure::FramingState;

// ---------------------------------------------------------------------------
// AVX-512 tier (x86_64 only)
// ---------------------------------------------------------------------------

define_tier_entry! {
    @request
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw"),
    entry: parse_request_tight,
    fused: parse_request_tight_fused,
    accum: parse_request_tight_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| unsafe { parse_request_line_masks(buf) },
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw"),
    entry: parse_response_tight,
    fused: parse_response_tight_fused,
    accum: parse_response_tight_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2"),
    entry: parse_response_tight_small,
    fused: parse_response_tight_small_fused,
    accum: parse_response_tight_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, _total, pos, version_val, hptr, hcap, accum| {
        let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
        unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline(never)]
pub(crate) unsafe fn avx512_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    hptr: *mut Header,
    hcap: usize,
) -> u64 {
    let total = buf.len();
    let le32_vec = _mm512_set1_epi8(32i8);
    let tab_vec = _mm512_set1_epi8(9i8);
    let del_vec = _mm512_set1_epi8(127i8);
    let lo_vec = _mm512_set1_epi8(15i8);
    let zero_vec = _mm512_setzero_si512();
    let us_vec = _mm512_set1_epi8(b'_' as i8);
    let tchar_a_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_end = 0usize;
    let mut bad_name_mask: u64 = 0;
    let mut bad_val_mask: u64 = 0;
    let mut us_mask: u64 = 0;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its name mask.
    let mut cur_dat = _mm512_setzero_si512();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 64 { $p } else { total - 64 };
                block_end = bp + 64;
                let dat = unsafe { _mm512_loadu_si512(buf.as_ptr().add(bp) as *const __m512i) };
                cur_dat = dat;
                let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                if FUSED {
                    us_mask = _mm512_cmpeq_epu8_mask(dat, us_vec);
                }
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                if FUSED {
                    us_mask = _mm512_cmpeq_epu8_mask(dat, us_vec);
                }
                mask_state |= 1;
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                let ptr = buf.as_ptr();
                loop {
                    let is_full = total - $p >= 64;
                    let bp = if is_full { $p } else { total - 64 };
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
                    let m = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    if is_full && m == 0 {
                        $p += 64;
                        if $p >= total { return Err(Error::Incomplete); }
                        continue;
                    }
                    block_end = bp + 64;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                bad_val_mask = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                mask_state |= 2;
            }
        }};
    }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        let (end, hcur, hend, all_crlf, has_underscore) = tier_loop!(buf, hptr, hcap, pos, total, block_end, 64usize, bad_name_mask, bad_val_mask, us_mask, u64, FUSED)?;
        // SAFETY: hcur <= hend and both point into the same Header array.
        Ok((end, unsafe { hend.offset_from(hcur) as usize }, all_crlf, has_underscore))
    })();
    crate::simd::encode_hdr_res(res)
}

// Small-input entry: AVX512 request line plus the AVX2 header
// loop. Caller guarantees 32 <= total < 64, so the AVX2 tail
// loads stay in bounds. Kept separate so parse_request_tight
// stays byte-identical for the >= 64B path.
define_tier_entry! {
    @request
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2"),
    entry: parse_request_tight_small,
    fused: parse_request_tight_small_fused,
    accum: parse_request_tight_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| unsafe { parse_request_line_masks(buf) },
    headers: |buf, _total, pos, version_val, hptr, hcap, accum| {
        let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
        unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline(never)]
unsafe fn parse_request_line_masks_long(buf: &[u8], pstart: usize, q: usize) -> Result<usize, Error> {
    let total = buf.len();
    // Validate the 16-byte (or shorter) SWAR prefix that contained no space.
    // Must run before checking `q >= total` so `Error::Invalid` beats `Error::Incomplete`.
    if !crate::span::path_valid(&buf[pstart..q]) {
        return Err(Error::Invalid);
    }
    if q >= total {
        return Err(Error::Incomplete);
    }
    let sp_v = _mm512_set1_epi8(32i8);
    let lt32_v = _mm512_set1_epi8(32i8);
    let del_v = _mm512_set1_epi8(127i8);
    let hi_v = _mm512_set1_epi8(-128i8);
    let mut bs = q;
    loop {
        if bs >= total {
            return Err(Error::Incomplete);
        }
        let (dat, keep) = if bs + 64 <= total {
            (unsafe { _mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i) }, u64::MAX)
        } else {
            let rem = total - bs;
            let keep = (1u64 << rem) - 1;
            // SAFETY: `rem` is in `1..=63`, so `keep` masks only in-bounds bytes `bs..total`;
            // `_mm512_maskz_loadu_epi8` suppresses faults on masked-off lanes.
            let dat = unsafe { _mm512_maskz_loadu_epi8(keep, buf.as_ptr().add(bs) as *const i8) };
            (dat, keep)
        };
        let sp_m = _mm512_cmpeq_epu8_mask(dat, sp_v) & keep;
        let bad_m = (_mm512_cmplt_epu8_mask(dat, lt32_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep;
        let hi_m = _mm512_cmpge_epu8_mask(dat, hi_v) & keep;
        let sp_idx = if sp_m != 0 { Some(sp_m.trailing_zeros() as usize) } else { None };
        let bad_idx = if bad_m != 0 { Some(bad_m.trailing_zeros() as usize) } else { None };
        match (sp_idx, bad_idx) {
            (Some(s), Some(b)) if b < s => return Err(Error::Invalid),
            (Some(s), _) => {
                if s > 0 && (hi_m & ((1u64 << s) - 1)) != 0 {
                    return Err(Error::Invalid);
                }
                return Ok(bs + s);
            }
            (None, Some(_)) => return Err(Error::Invalid),
            (None, None) => {
                if hi_m != 0 {
                    return Err(Error::Invalid);
                }
                bs += 64;
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn request_line_invalid() -> Result<(Span, Span, u8, usize), Error> {
    Err(Error::Invalid)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
pub(crate) unsafe fn parse_request_line_masks(buf: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    let total = buf.len();
    let (method_span, pos) = crate::span::request_line_prefix(buf, 0)?;
    let pstart = pos;
    // Short path: scalar scan for the space in the first 16
    // bytes. Vector setup costs more than a short path saves,
    // so paths that end here skip the mask path entirely.
    let mut q = pstart;
    let mut short_end: Option<usize> = None;
    while q + 8 <= total && q + 8 <= pstart + 16 {
        let chunk = u64::from_le_bytes(buf[q..q + 8].try_into().unwrap());
        let x = chunk ^ 0x2020202020202020u64;
        let has = (x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has != 0 { short_end = Some(q + (has.trailing_zeros() as usize / 8)); break; }
        q += 8;
    }
    if short_end.is_none() {
        while q < total && q < pstart + 16 {
            if buf[q] == b' ' { short_end = Some(q); break; }
            q += 1;
        }
    }
    let path_end = if let Some(pe) = short_end {
        if pe == pstart || !crate::span::path_valid(&buf[pstart..pe]) {
            return request_line_invalid();
        }
        pe
    } else {
        unsafe { parse_request_line_masks_long(buf, pstart, q) }?
    };
    let path_span = Span { off: pstart as u32, len: (path_end - pstart) as u32 };
    let (version_val, pos) = crate::span::version_and_crlf(buf, path_end + 1)?;
    Ok((method_span, path_span, version_val, pos))
}

// ---------------------------------------------------------------------------
// AVX2 tier (x86 / x86_64)
// ---------------------------------------------------------------------------

define_tier_entry! {
    @request
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_request_avx2,
    fused: parse_request_avx2_fused,
    accum: parse_request_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(any(target_arch = "x86", target_arch = "x86_64")),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_response_avx2,
    fused: parse_response_avx2_fused,
    accum: parse_response_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            let r = unsafe { avx2_parse_headers_into::<FUSED>(buf, pos, hptr, hcap) };
            unsafe { crate::simd::decode_hdr_res::<FUSED>(r, buf, version_val, hptr, hcap, accum) }
        }
    }
}

#[target_feature(enable = "avx2")]
#[inline(never)]
pub(crate) unsafe fn avx2_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    hptr: *mut Header,
    hcap: usize,
) -> u64 {
    let total = buf.len();
    let lt20_vec = _mm256_set1_epi8(0x1f);
    let eq127_vec = _mm256_set1_epi8(127);
    let tab_vec = _mm256_set1_epi8(9);
    let lo_vec = _mm256_set1_epi8(15);
    let zero_vec = _mm256_setzero_si256();
    let us_vec = _mm256_set1_epi8(b'_' as i8);
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_end = 0usize;
    let mut bad_name_mask: u32 = 0;
    let mut bad_val_mask: u32 = 0;
    let mut us_mask: u32 = 0;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    // Last block's bytes, kept in a register: a header that
    // starts inside a value block reuses it instead of
    // reloading the block for its name mask.
    let mut cur_dat = _mm256_setzero_si256();
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 32 { $p } else { total - 32 };
                block_end = bp + 32;
                let dat = unsafe { _mm256_loadu_si256(buf.as_ptr().add(bp) as *const __m256i) };
                cur_dat = dat;
                // Shuffle A indexes by dat itself: vpshufb
                // takes the low nibble and zeroes on bit 7,
                // which is A[lo] for bytes < 128 and 0
                // (fail) for high bytes. Saves the lo AND.
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                if FUSED {
                    us_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, us_vec)) as u32;
                }
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                if FUSED {
                    us_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, us_vec)) as u32;
                }
                mask_state |= 1;
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                let ptr = buf.as_ptr();
                loop {
                    let is_full = total - $p >= 32;
                    let bp = if is_full { $p } else { total - 32 };
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    let m = _mm256_movemask_epi8(bad_v) as u32;
                    if is_full && m == 0 {
                        $p += 32;
                        if $p >= total { return Err(Error::Incomplete); }
                        continue;
                    }
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                mask_state |= 2;
            }
        }};
    }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        let (end, hcur, hend, all_crlf, has_underscore) = tier_loop!(buf, hptr, hcap, pos, total, block_end, 32usize, bad_name_mask, bad_val_mask, us_mask, u32, FUSED)?;
        // SAFETY: hcur <= hend and both point into the same Header array.
        Ok((end, unsafe { hend.offset_from(hcur) as usize }, all_crlf, has_underscore))
    })();
    crate::simd::encode_hdr_res(res)
}

// ---------------------------------------------------------------------------
// SSE4.2 tier (x86 / x86_64)
// ---------------------------------------------------------------------------

/// 16-byte SSE value scan using a single `_mm_movemask_epi8` per block
/// via range checks (`(b <= 0x1f && b != '\t') || b == 0x7f`), then scalar tail.
/// Matches `swar_value_scan` semantics: first stop lane decides (CR/LF ends,
/// other forbidden bytes are Invalid, TAB never stops), EOF returns `Eof`.
#[target_feature(enable = "sse4.2")]
#[inline]
pub(crate) unsafe fn sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let lt20_vec = _mm_set1_epi8(0x1f);
    let eq127_vec = _mm_set1_epi8(127);
    let tab_vec = _mm_set1_epi8(9);
    let total = buf.len();
    let ptr = buf.as_ptr();
    while total - pos >= 16 {
        // SAFETY: pos + 16 <= total.
        let dat = unsafe { _mm_loadu_si128(ptr.add(pos) as *const __m128i) };
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(dat, lt20_vec), dat);
        let tab = _mm_cmpeq_epi8(dat, tab_vec);
        let del = _mm_cmpeq_epi8(dat, eq127_vec);
        let bad_v = _mm_or_si128(_mm_andnot_si128(tab, lt20), del);
        let m = _mm_movemask_epi8(bad_v) as u32;
        if m == 0 {
            pos += 16;
            continue;
        }
        let at = pos + m.trailing_zeros() as usize;
        // SAFETY: at < pos + 16 <= total.
        let b = unsafe { *ptr.add(at) };
        if b == b'\r' {
            return SwarValueScan::Eol(at, true);
        }
        if b == b'\n' {
            return SwarValueScan::Eol(at, false);
        }
        return SwarValueScan::Invalid;
    }
    while pos < total {
        // SAFETY: pos < total.
        let b = unsafe { *ptr.add(pos) };
        if b == b'\r' || b == b'\n' {
            return SwarValueScan::Eol(pos, b == b'\r');
        }
        if !(b == 9 || b > 31) || b == 127 {
            return SwarValueScan::Invalid;
        }
        pos += 1;
    }
    SwarValueScan::Eof
}

/// Value scan entry for the SSE4.2 tier: uses 16-byte SSE blocks whenever
/// at least 16 bytes remain in the buffer, otherwise falls back to SWAR.
///
/// # Safety
/// Caller must have `sse4.2` enabled (e.g. via `#[target_feature(enable = "sse4.2")]`).
#[inline(always)]
pub(crate) unsafe fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
    if buf.len() - vstart >= 16 {
        return unsafe { sse42_value_tail(buf, vstart) };
    }
    swar_value_scan(buf, vstart)
}

pub(crate) struct Sse42HeaderScanner;

impl HeaderScanner for Sse42HeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        swar_name_scan(buf, nstart)
    }

    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        // SAFETY: only called from `#[target_feature(enable = "sse4.2")]` functions.
        unsafe { sse42_value_scan(buf, vstart) }
    }
}

define_tier_entry! {
    @request
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2")))),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_request_sse42,
    fused: parse_request_sse42_fused,
    accum: parse_request_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

define_tier_entry! {
    @response
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2")))),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_response_sse42,
    fused: parse_response_sse42_fused,
    accum: parse_response_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 32 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn sse42_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    // SAFETY: `hptr`/`hcap` contract is upheld by the caller, and `sse4.2` is enabled here.
    unsafe { parse_headers_into_with::<FUSED, Sse42HeaderScanner>(buf, pos, version_val, hptr, hcap, accum) }
}
