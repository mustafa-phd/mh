//! Real lazy parsing: parse request line + find end of headers only.
//! Headers are parsed on demand by `get_header`, not upfront.
//! `parse_head` costs request-line + blank-line search only.
//!
//! Security note for high-sensitivity use: `parse_head` validates the
//! request line (full method bytes, path control rejection) and finds
//! the blank line correctly (see below), but it does NOT validate
//! header names or values. `get_header` returns None both when a header
//! is absent and when its line is malformed (no colon, or a CR not
//! followed by LF in the line it scans), so a caller must not treat
//! None as proof of absence for security decisions such as
//! Content-Length or Transfer-Encoding. For those decisions, use
//! `get_header_checked` (which returns Err on a malformed line, so
//! None really means absent) or, preferably, the primary span API
//! `span::parse_request_secure`, which parses all headers and
//! validates framing in one call. Use raw lazy mode for trusted hot
//! paths or for non-security headers.
use crate::span::{Span, Error, parse_request_line};
/// The output of `parse_head`: request-line spans plus the header
/// range. Headers are parsed on demand with `get_header`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyHead { pub method: Span, pub path: Span, pub version: u8, pub headers_start: u32, pub headers_end: u32 }
// SAFETY: caller must have checked has_avx512(), total >= 64,
// and 1 <= headers_start <= total with buf[headers_start - 1] == b'\n'.
// All loads are in bounds: non-final blocks are 64 bytes inside the
// buffer, the final block is the tail at total-64. This function is
// target_feature, not a plain function, so the AVX512 intrinsics are
// valid without target-cpu=native.
// not double-CRLF only: a blank is a line whose first byte
// is a terminator, and a line starts only after LF, so a blank at
// b needs prev LF and (buf[b] is LF, or CR followed by LF):
// (L << 1) & (L | (C & (L >> 1))). Covers LF-LF, LF-CRLF,
// CRLF-LF; earliest wins. Anchoring at headers_start - 1 puts the
// preceding byte in bit 0 of every block so bits 1..=62 have both
// b-1 and b+1 in-register with zero boundary carry checks.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn blank_search_avx512(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    use core::arch::x86_64::*;
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let ptr = buf.as_ptr();
    // Anchor at headers_start - 1 (guaranteed '\n' from request line), so
    // every block's bit 0 holds the previous byte and bits 1..=62 have
    // both b-1 and b+1 in-register with zero boundary carry checks.
    let mut bp = headers_start - 1;
    while bp + 1 < total {
        let actual_bp = if bp + 64 <= total { bp } else { total - 64 };
        let is_last = actual_bp + 64 >= total;
        let dat = unsafe { _mm512_loadu_si512(ptr.add(actual_bp) as *const __m512i) };
        let crm = _mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm = _mm512_cmpeq_epu8_mask(dat, lf_vec);
        let mut blank = (lfm << 1) & (lfm | (crm & (lfm >> 1)));
        if is_last {
            let skip = (bp + 1) - actual_bp;
            if skip >= 64 { break; }
            blank &= !((1u64 << skip) - 1);
        } else {
            // Bits 1..=62 have both b-1 and b+1 in-register; bit 63
            // becomes bit 1 of the next block at bp + 62.
            blank &= (1u64 << 63) - 1;
        }
        if blank != 0 { return Some(actual_bp + blank.trailing_zeros() as usize); }
        if is_last { break; }
        bp += 62;
    }
    None
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn blank_search_avx2(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let cr_vec = _mm256_set1_epi8(b'\r' as i8);
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let ptr = buf.as_ptr();
    // Anchor at headers_start - 1 (guaranteed '\n' from request line), so
    // every block's bit 0 holds the previous byte and bits 1..=62 (or 1..=30)
    // have both b-1 and b+1 in-register with zero boundary carry checks.
    let mut bp = headers_start - 1;
    // 64-byte (2x AVX2) main loop.
    while bp + 64 <= total {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let cr0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, cr_vec)) as u32 as u64;
        let cr1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, cr_vec)) as u32 as u64;
        let lf0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf_vec)) as u32 as u64;
        let lf1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf_vec)) as u32 as u64;
        let crm = cr0 | (cr1 << 32);
        let lfm = lf0 | (lf1 << 32);
        let blank = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & ((1u64 << 63) - 1);
        if blank != 0 {
            return Some(bp + blank.trailing_zeros() as usize);
        }
        bp += 62;
    }
    // 32-byte blocks + overlapping tail at total - 32.
    while bp + 1 < total {
        let actual_bp = if bp + 32 <= total { bp } else { total - 32 };
        let is_last = actual_bp + 32 >= total;
        let dat = unsafe { _mm256_loadu_si256(ptr.add(actual_bp) as *const __m256i) };
        let crm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, cr_vec)) as u32;
        let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32;
        let mut blank = (lfm << 1) & (lfm | (crm & (lfm >> 1)));
        if is_last {
            let skip = (bp + 1) - actual_bp;
            if skip >= 32 { break; }
            blank &= !((1u32 << skip) - 1);
        } else {
            blank &= (1u32 << 31) - 1;
        }
        if blank != 0 {
            return Some(actual_bp + blank.trailing_zeros() as usize);
        }
        if is_last { break; }
        bp += 30;
    }
    None
}
// SAFETY: caller must have checked has_sse42(), total >= 16,
// and 1 <= headers_start <= total with buf[headers_start - 1] == b'\n'.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn blank_search_sse42(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let ptr = buf.as_ptr();
    // Anchor at headers_start - 1 (guaranteed '\n' from request line), so
    // every block's bit 0 holds the previous byte and bits 1..=14 have
    // both b-1 and b+1 in-register with zero boundary carry checks.
    let mut bp = headers_start - 1;
    while bp + 1 < total {
        let actual_bp = if bp + 16 <= total { bp } else { total - 16 };
        let is_last = actual_bp + 16 >= total;
        let dat = unsafe { _mm_loadu_si128(ptr.add(actual_bp) as *const __m128i) };
        let crm = (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, cr_vec)) as u32) & 0xFFFF;
        let lfm = (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec)) as u32) & 0xFFFF;
        let mut blank = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & 0xFFFF;
        if is_last {
            let skip = (bp + 1) - actual_bp;
            if skip >= 16 { break; }
            blank &= !((1u32 << skip) - 1);
        } else {
            blank &= (1u32 << 15) - 1;
        }
        if blank != 0 {
            return Some(actual_bp + blank.trailing_zeros() as usize);
        }
        if is_last { break; }
        bp += 14;
    }
    None
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn blank_search_neon(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    use core::arch::aarch64::*;
    let lf_vec = vdupq_n_u8(b'\n');
    let ptr = buf.as_ptr();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { return Some(j); }
        if buf[j] == b'\n' { return Some(j); }
        while j + 16 <= total {
            let dat = unsafe { vld1q_u8(ptr.add(j)) };
            if vmaxvq_u8(vceqq_u8(dat, lf_vec)) == 0 {
                j += 16;
                continue;
            }
            break;
        }
        while j < total && buf[j] != b'\n' { j += 1; }
        if j < total { j += 1; }
    }
    None
}
#[inline]
fn blank_search_swar(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { return Some(j); }
        if buf[j] == b'\n' { return Some(j); }
        while j + 8 <= total {
            let chunk = u64::from_le_bytes(buf[j..j + 8].try_into().unwrap());
            let x = chunk ^ 0x0a0a_0a0a_0a0a_0a0au64;
            let has = x.wrapping_sub(0x0101_0101_0101_0101u64) & !x & 0x8080_8080_8080_8080u64;
            if has != 0 {
                j += (has.trailing_zeros() as usize) / 8;
                break;
            }
            j += 8;
        }
        while j < total && buf[j] != b'\n' { j += 1; }
        if j < total { j += 1; }
    }
    None
}
#[cfg(any(test, debug_assertions))]
fn scalar_blank_scan(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { return Some(j); }
        if buf[j] == b'\n' { return Some(j); }
        while j < total && buf[j] != b'\n' { j += 1; }
        if j < total { j += 1; }
    }
    None
}
/// Parses the request line and finds the header range without parsing
/// any header. Returns the head and the consumed head length.
/// `Incomplete` when no blank line is present yet; `Invalid` on a
/// malformed request line or on a head that does not complete within
/// 1 MiB (a larger buffer with a small head still parses).
#[inline]
pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
    let oversized = buf.len() > crate::simd::MAX_TOTAL;
    // The cap bounds the HEAD, not the buffer (matching span::parse_request_internal):
    // every scanned offset stays within MAX_TOTAL so `as u32` below is bounded.
    let head = if oversized { &buf[..crate::simd::MAX_TOTAL] } else { buf };
    let total = head.len();
    // Request line via the shared helper, not a local copy.
    // Same verdicts: validate before Incomplete,
    // bad path byte with no space before EOF is Invalid.
    let (method, path, version, headers_start) = match parse_request_line(head, 0) {
        Ok(v) => v,
        Err(Error::Incomplete) if oversized => return Err(Error::Invalid),
        Err(e) => return Err(e),
    };
    // Blank-line search, fastest first, correctness preserved by fallback.
    // Immediate check first:
    // for "\r\n\r\n" starting AT headers_start, but the real pattern
    // starts 2 bytes earlier (request-line CRLF + blank CRLF), so it
    // missed the blank and swallowed a second pipelined request as
    // headers of the first. Checking the immediate blank fixes it.
    // no scalar rescan when SIMD found nothing: the mask proof
    // plus property tests (SIMD == scalar on truncations, random
    // requests, block boundaries) mean None is "no blank yet"
    // (Incomplete), not a missed blank. The scalar scan survives
    // only as a debug_assert and as the non-SIMD path.
    let mut end: Option<usize> = None;
    if headers_start < total && unsafe { *head.get_unchecked(headers_start) } == b'\n' { end = Some(headers_start); }
    if end.is_none() && headers_start + 1 < total && unsafe { *head.get_unchecked(headers_start) } == b'\r' && unsafe { *head.get_unchecked(headers_start + 1) } == b'\n' { end = Some(headers_start); }
    let mut used_simd = false;
    if end.is_none() {
        #[cfg(target_arch = "x86_64")]
        {
            let f = crate::simd::runtime::feature_bits();
            if f & crate::simd::runtime::FEAT_AVX512 != 0 && total >= 64 {
                used_simd = true;
                end = unsafe { blank_search_avx512(head, headers_start, total) };
            } else if f & crate::simd::runtime::FEAT_AVX2 != 0 && total >= 32 {
                used_simd = true;
                end = unsafe { blank_search_avx2(head, headers_start, total) };
            } else if f & crate::simd::runtime::FEAT_SSE42 != 0 && total >= 16 {
                used_simd = true;
                end = unsafe { blank_search_sse42(head, headers_start, total) };
            }
        }
        #[cfg(target_arch = "x86")]
        {
            let f = crate::simd::runtime::feature_bits();
            if f & crate::simd::runtime::FEAT_AVX2 != 0 && total >= 32 {
                used_simd = true;
                end = unsafe { blank_search_avx2(head, headers_start, total) };
            } else if f & crate::simd::runtime::FEAT_SSE42 != 0 && total >= 16 {
                used_simd = true;
                end = unsafe { blank_search_sse42(head, headers_start, total) };
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if total >= 16 {
                used_simd = true;
                end = unsafe { blank_search_neon(head, headers_start, total) };
            }
        }
    }
    if end.is_none() {
        if used_simd {
            // no rescan on Partial: SIMD None is proven (see
            // above) to mean "no blank yet". A full scalar
            // rescan would make a 64KiB slowloris Partial cost
            // O(n) scalar on top of SIMD. Debug builds still
            // assert the scalar scan finds nothing, catching
            // regressions.
            #[cfg(debug_assertions)]
            debug_assert_eq!(scalar_blank_scan(head, headers_start), None);
            return Err(if oversized { Error::Invalid } else { Error::Incomplete });
        }
        end = blank_search_swar(head, headers_start);
    }
    let e = match end {
        Some(x) => x,
        None => return Err(if oversized { Error::Invalid } else { Error::Incomplete }),
    };
    let consumed = if e + 1 < total && head[e] == b'\r' && head[e + 1] == b'\n' { e + 2 } else { e + 1 };
    Ok((LazyHead { method, path, version, headers_start: headers_start as u32, headers_end: e as u32 }, consumed))
}
// SAFETY: caller must have checked NEON availability and passed a valid
// 16-byte compare result mask (each lane 0x00 or 0xFF) plus bit_mask =
// [1,2,4,8,16,32,64,128, 1,2,4,8,16,32,64,128].
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask(v: core::arch::aarch64::uint8x16_t, bit_mask: core::arch::aarch64::uint8x16_t) -> u16 {
    use core::arch::aarch64::*;
    let masked = vandq_u8(v, bit_mask);
    let lo = vaddv_u8(vget_low_u8(masked)) as u16;
    let hi = vaddv_u8(vget_high_u8(masked)) as u16;
    lo | (hi << 8)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! folded_line_tail {
    ($width:literal, $ty:ty, $bp:expr, $hs:expr, $he:expr, $total:expr, $prev_lf:expr, |$at:ident| $load:expr) => {{
        if $bp + $width <= $total {
            let $at = $bp;
            let (lfm, wsm): ($ty, $ty) = $load;
            let valid: $ty = ((1 as $ty) << ($he - $bp)) - 1;
            return (((lfm << 1) | $prev_lf) & wsm & valid) != 0;
        }
        let actual_bp = $total - $width;
        let skip = $bp - actual_bp;
        let start_bit = if $bp == $hs { skip + 1 } else { skip };
        let end_bit = $he - actual_bp;
        if start_bit < end_bit {
            let $at = actual_bp;
            let (lfm, wsm): ($ty, $ty) = $load;
            let hi: $ty = if end_bit >= $width { <$ty>::MAX } else { ((1 as $ty) << end_bit) - 1 };
            let valid = hi & !(((1 as $ty) << start_bit) - 1);
            return ((lfm << 1) & wsm & valid) != 0;
        }
    }};
}

// SAFETY: caller must have checked has_avx512(), hs < he <= buf.len(),
// buf.len() >= 64, and already checked buf[hs] for SP/HT.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn has_folded_line_avx512(buf: &[u8], hs: usize, he: usize) -> bool {
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let sp_vec = _mm512_set1_epi8(b' ' as i8);
    let ht_vec = _mm512_set1_epi8(b'\t' as i8);
    let mut bp = hs;
    let mut prev_lf = 0u64;
    while bp + 64 <= he {
        let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
        let lfm = _mm512_cmpeq_epu8_mask(dat, lf_vec);
        let wsm = _mm512_cmpeq_epu8_mask(dat, sp_vec) | _mm512_cmpeq_epu8_mask(dat, ht_vec);
        if (((lfm << 1) | prev_lf) & wsm) != 0 {
            return true;
        }
        prev_lf = lfm >> 63;
        bp += 64;
    }
    if bp < he {
        folded_line_tail!(64, u64, bp, hs, he, total, prev_lf, |at| {
            let dat = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) };
            (
                _mm512_cmpeq_epu8_mask(dat, lf_vec),
                _mm512_cmpeq_epu8_mask(dat, sp_vec) | _mm512_cmpeq_epu8_mask(dat, ht_vec),
            )
        });
    }
    false
}

// SAFETY: caller must have checked has_avx2(), hs < he <= buf.len(),
// buf.len() >= 32, and already checked buf[hs] for SP/HT.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn has_folded_line_avx2(buf: &[u8], hs: usize, he: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let sp_vec = _mm256_set1_epi8(b' ' as i8);
    let ht_vec = _mm256_set1_epi8(b'\t' as i8);
    let mut bp = hs;
    let mut prev_lf = 0u64;
    // 64-byte (2x AVX2) main loop.
    while bp + 64 <= he {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let lf0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf_vec)) as u32 as u64;
        let lf1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf_vec)) as u32 as u64;
        let ws0 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d0, sp_vec), _mm256_cmpeq_epi8(d0, ht_vec))) as u32 as u64;
        let ws1 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d1, sp_vec), _mm256_cmpeq_epi8(d1, ht_vec))) as u32 as u64;
        let lfm = lf0 | (lf1 << 32);
        let wsm = ws0 | (ws1 << 32);
        if (((lfm << 1) | prev_lf) & wsm) != 0 {
            return true;
        }
        prev_lf = lfm >> 63;
        bp += 64;
    }
    let mut prev_lf32 = prev_lf as u32;
    if bp + 32 <= he {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32;
        let wsm = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(dat, sp_vec), _mm256_cmpeq_epi8(dat, ht_vec))) as u32;
        if (((lfm << 1) | prev_lf32) & wsm) != 0 {
            return true;
        }
        prev_lf32 = lfm >> 31;
        bp += 32;
    }
    if bp < he {
        folded_line_tail!(32, u32, bp, hs, he, total, prev_lf32, |at| {
            let dat = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) };
            (
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32,
                _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(dat, sp_vec), _mm256_cmpeq_epi8(dat, ht_vec))) as u32,
            )
        });
    }
    false
}

// SAFETY: caller must have checked has_sse42(), hs < he <= buf.len(),
// buf.len() >= 16, and already checked buf[hs] for SP/HT.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn has_folded_line_sse42(buf: &[u8], hs: usize, he: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let sp_vec = _mm_set1_epi8(b' ' as i8);
    let ht_vec = _mm_set1_epi8(b'\t' as i8);
    let mut bp = hs;
    let mut prev_lf = 0u16;
    while bp + 16 <= he {
        let dat = unsafe { _mm_loadu_si128(ptr.add(bp) as *const __m128i) };
        let lfm = _mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec)) as u16;
        let wsm = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(dat, sp_vec), _mm_cmpeq_epi8(dat, ht_vec))) as u16;
        if (((lfm << 1) | prev_lf) & wsm) != 0 {
            return true;
        }
        prev_lf = lfm >> 15;
        bp += 16;
    }
    if bp < he {
        folded_line_tail!(16, u16, bp, hs, he, total, prev_lf, |at| {
            let dat = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) };
            (
                _mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec)) as u16,
                _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(dat, sp_vec), _mm_cmpeq_epi8(dat, ht_vec))) as u16,
            )
        });
    }
    false
}

// SAFETY: caller must be on aarch64 with NEON, hs < he <= buf.len(),
// buf.len() >= 16, and already checked buf[hs] for SP/HT.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn has_folded_line_neon(buf: &[u8], hs: usize, he: usize) -> bool {
    use core::arch::aarch64::*;
    const BIT_MASK: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let total = buf.len();
    let ptr = buf.as_ptr();
    let bit_mask = unsafe { vld1q_u8(BIT_MASK.as_ptr()) };
    let lf_vec = vdupq_n_u8(b'\n');
    let sp_vec = vdupq_n_u8(b' ');
    let ht_vec = vdupq_n_u8(b'\t');
    let mut bp = hs;
    let mut prev_lf = 0u16;
    while bp + 16 <= he {
        let dat = unsafe { vld1q_u8(ptr.add(bp)) };
        let lfm = unsafe { neon_movemask(vceqq_u8(dat, lf_vec), bit_mask) };
        let wsm = unsafe { neon_movemask(vorrq_u8(vceqq_u8(dat, sp_vec), vceqq_u8(dat, ht_vec)), bit_mask) };
        if (((lfm << 1) | prev_lf) & wsm) != 0 {
            return true;
        }
        prev_lf = lfm >> 15;
        bp += 16;
    }
    if bp < he {
        folded_line_tail!(16, u16, bp, hs, he, total, prev_lf, |at| {
            let dat = unsafe { vld1q_u8(ptr.add(at)) };
            (
                unsafe { neon_movemask(vceqq_u8(dat, lf_vec), bit_mask) },
                unsafe { neon_movemask(vorrq_u8(vceqq_u8(dat, sp_vec), vceqq_u8(dat, ht_vec)), bit_mask) },
            )
        });
    }
    false
}

#[inline]
fn has_folded_line_swar(buf: &[u8], hs: usize, he: usize) -> bool {
    if hs >= he {
        return false;
    }
    let ptr = buf.as_ptr();
    // SAFETY: caller ensures hs < he <= buf.len().
    let b0 = unsafe { *ptr.add(hs) };
    if b0 == b' ' || b0 == b'\t' {
        return true;
    }
    let mut pos = hs;
    while pos + 8 <= he {
        // SAFETY: pos + 8 <= he <= buf.len().
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let xn = chunk ^ 0x0a0a_0a0a_0a0a_0a0au64;
        let mut has = xn.wrapping_sub(0x0101_0101_0101_0101u64) & !xn & 0x8080_8080_8080_8080u64;
        while has != 0 {
            let nl = pos + (has.trailing_zeros() as usize) / 8;
            if nl + 1 < he {
                // SAFETY: nl + 1 < he <= buf.len().
                let next = unsafe { *ptr.add(nl + 1) };
                if next == b' ' || next == b'\t' {
                    return true;
                }
            }
            has &= has - 1;
        }
        pos += 8;
    }
    while pos < he {
        // SAFETY: pos < he <= buf.len().
        if unsafe { *ptr.add(pos) } == b'\n' && pos + 1 < he {
            let next = unsafe { *ptr.add(pos + 1) };
            if next == b' ' || next == b'\t' {
                return true;
            }
        }
        pos += 1;
    }
    false
}

/// Returns true if any header line in `head`'s range starts with SP or HT.
/// Such a line is an obs-fold continuation (RFC 9112), not a new header.
/// Callers using lazy results for a security header must reject when
/// this returns true.
pub fn has_folded_line(buf: &[u8], head: &LazyHead) -> bool {
    let hs = head.headers_start as usize;
    let he = head.headers_end as usize;
    if hs > he || he > buf.len() { return true; }
    if hs == he { return false; }
    // SAFETY: hs < he <= buf.len().
    let b0 = unsafe { *buf.get_unchecked(hs) };
    if b0 == b' ' || b0 == b'\t' { return true; }
    if he - hs == 1 { return false; }
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX512 != 0 && buf.len() >= 64 {
            return unsafe { has_folded_line_avx512(buf, hs, he) };
        }
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { has_folded_line_avx2(buf, hs, he) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { has_folded_line_sse42(buf, hs, he) };
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { has_folded_line_avx2(buf, hs, he) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { has_folded_line_sse42(buf, hs, he) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if buf.len() >= 16 {
            return unsafe { has_folded_line_neon(buf, hs, he) };
        }
    }
    has_folded_line_swar(buf, hs, he)
}

#[inline(always)]
fn name_has_forbidden_byte(name: &[u8]) -> bool {
    let ptr = name.as_ptr();
    let len = name.len();
    let mut i = 0usize;
    while i < len {
        // SAFETY: i < len == name.len().
        let b = unsafe { *ptr.add(i) };
        if b == b':' || b == b'\r' || b == b'\n' {
            return true;
        }
        i += 1;
    }
    false
}

#[inline(always)]
fn name_eq_ci_safe(hay: &[u8], name: &[u8]) -> bool {
    let len = name.len();
    let hp = hay.as_ptr();
    let np = name.as_ptr();
    let mut i = 0usize;
    while i < len {
        // SAFETY: caller ensures hay.len() == name.len() == len.
        let b = unsafe { *np.add(i) };
        if b == b':' || b == b'\r' || b == b'\n' {
            return false;
        }
        let a = unsafe { *hp.add(i) };
        if a != b {
            let d = a ^ b;
            if d != 0x20 || (a | 0x20).wrapping_sub(b'a') > 25 {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// SWAR 8-byte ASCII case-insensitive equality that folds ONLY `A-Z`/`a-z`.
/// Non-alphabetic bytes (such as `\r` 0x0D vs `-` 0x2D) are never folded.
#[inline(always)]
fn swar_eq_ci_u64(wa: u64, wb: u64) -> bool {
    let diff = wa ^ wb;
    if diff == 0 {
        return true;
    }
    if (diff & !0x2020_2020_2020_2020u64) != 0 {
        return false;
    }
    let lc = wa | 0x2020_2020_2020_2020u64;
    let lo = lc & 0x7f7f_7f7f_7f7f_7f7fu64;
    let is_alpha = (!lc)
        & (lo + 0x1f1f_1f1f_1f1f_1f1fu64)
        & !(lo + 0x0505_0505_0505_0505u64)
        & 0x8080_8080_8080_8080u64;
    ((diff << 2) & !is_alpha) == 0
}

/// SWAR 4-byte ASCII case-insensitive equality that folds ONLY `A-Z`/`a-z`.
#[inline(always)]
fn swar_eq_ci_u32(wa: u32, wb: u32) -> bool {
    let diff = wa ^ wb;
    if diff == 0 {
        return true;
    }
    if (diff & !0x2020_2020u32) != 0 {
        return false;
    }
    let lc = wa | 0x2020_2020u32;
    let lo = lc & 0x7f7f_7f7fu32;
    let is_alpha = (!lc)
        & (lo + 0x1f1f_1f1fu32)
        & !(lo + 0x0505_0505u32)
        & 0x8080_8080u32;
    ((diff << 2) & !is_alpha) == 0
}

/// SWAR ASCII case-insensitive equality for pre-validated header names
/// (caller guarantees `hay.len() == name.len()` and `name` contains no
/// `:`, `\r`, or `\n`). Folds ONLY ASCII `A-Z`/`a-z`.
#[inline(always)]
fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool {
    let len = name.len();
    let hp = hay.as_ptr();
    let np = name.as_ptr();
    if len >= 8 {
        let mut i = 0usize;
        while i + 8 <= len {
            // SAFETY: i + 8 <= len == hay.len() == name.len().
            let wa = unsafe { core::ptr::read_unaligned(hp.add(i) as *const u64) };
            let wb = unsafe { core::ptr::read_unaligned(np.add(i) as *const u64) };
            if !swar_eq_ci_u64(wa, wb) {
                return false;
            }
            i += 8;
        }
        if i < len {
            let tail = len - 8;
            // SAFETY: tail + 8 == len == hay.len() == name.len().
            let wa = unsafe { core::ptr::read_unaligned(hp.add(tail) as *const u64) };
            let wb = unsafe { core::ptr::read_unaligned(np.add(tail) as *const u64) };
            return swar_eq_ci_u64(wa, wb);
        }
        return true;
    }
    if len >= 4 {
        // SAFETY: 4 <= len == hay.len() == name.len().
        let wa0 = unsafe { core::ptr::read_unaligned(hp as *const u32) };
        let wb0 = unsafe { core::ptr::read_unaligned(np as *const u32) };
        if !swar_eq_ci_u32(wa0, wb0) {
            return false;
        }
        if len > 4 {
            let tail = len - 4;
            let wa1 = unsafe { core::ptr::read_unaligned(hp.add(tail) as *const u32) };
            let wb1 = unsafe { core::ptr::read_unaligned(np.add(tail) as *const u32) };
            return swar_eq_ci_u32(wa1, wb1);
        }
        return true;
    }
    let mut i = 0usize;
    while i < len {
        // SAFETY: i < len == hay.len() == name.len().
        let a = unsafe { *hp.add(i) };
        let b = unsafe { *np.add(i) };
        if a != b {
            let d = a ^ b;
            if d != 0x20 || (a | 0x20).wrapping_sub(b'a') > 25 {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Skips leading OWS (` ` and `\t`) starting at `val_start` within `he`.
///
/// # Safety
/// Caller ensures `val_start <= he <= buf.len()` where `ptr == buf.as_ptr()`.
#[inline(always)]
unsafe fn trim_leading_ows(ptr: *const u8, val_start: usize, he: usize) -> usize {
    let mut vs = val_start;
    if vs < he && unsafe { *ptr.add(vs) } == b' ' {
        vs += 1;
    }
    while vs < he {
        let b = unsafe { *ptr.add(vs) };
        if b != b' ' && b != b'\t' {
            break;
        }
        vs += 1;
    }
    vs
}

/// Trims trailing OWS (` ` and `\t`) from `vs..line_end` and returns the value `Span`.
///
/// # Safety
/// Caller ensures `vs <= line_end <= buf.len()` where `ptr == buf.as_ptr()`.
#[inline(always)]
unsafe fn finish_value_span(ptr: *const u8, vs: usize, line_end: usize) -> Span {
    let mut vend = line_end;
    while vend > vs {
        let b = unsafe { *ptr.add(vend - 1) };
        if b != b' ' && b != b'\t' {
            break;
        }
        vend -= 1;
    }
    Span { off: vs as u32, len: (vend - vs) as u32 }
}

/// Finds the first `\r` or `\n` in `start..he` (or returns `he`) using 8-byte SWAR + scalar tail.
///
/// # Safety
/// Caller ensures `start <= he <= buf.len()` where `ptr == buf.as_ptr()`.
#[inline(always)]
unsafe fn find_eol_swar(ptr: *const u8, start: usize, he: usize) -> usize {
    let mut p = start;
    while p + 8 <= he {
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let xr = chunk ^ 0x0d0d_0d0d_0d0d_0d0du64;
        let xn = chunk ^ 0x0a0a_0a0a_0a0a_0a0au64;
        let hr = xr.wrapping_sub(0x0101_0101_0101_0101u64) & !xr;
        let hn = xn.wrapping_sub(0x0101_0101_0101_0101u64) & !xn;
        let has = (hr | hn) & 0x8080_8080_8080_8080u64;
        if has != 0 {
            return p + (has.trailing_zeros() as usize) / 8;
        }
        p += 8;
    }
    while p < he {
        let b = unsafe { *ptr.add(p) };
        if b == b'\r' || b == b'\n' {
            return p;
        }
        p += 1;
    }
    he
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn find_eol_avx512(ptr: *const u8, start: usize, he: usize) -> usize {
    use core::arch::x86_64::*;
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let mut p = start;
    while p + 64 <= he {
        let dat = unsafe { _mm512_loadu_si512(ptr.add(p) as *const __m512i) };
        let eolm = _mm512_cmpeq_epu8_mask(dat, cr_vec) | _mm512_cmpeq_epu8_mask(dat, lf_vec);
        if eolm != 0 {
            return p + eolm.trailing_zeros() as usize;
        }
        p += 64;
    }
    unsafe { find_eol_swar(ptr, p, he) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline]
unsafe fn extract_value_span_avx512(ptr: *const u8, val_start: usize, he: usize) -> Span {
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let line_end = unsafe { find_eol_avx512(ptr, vs, he) };
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn find_eol_avx2(ptr: *const u8, start: usize, he: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let cr_vec = _mm256_set1_epi8(b'\r' as i8);
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let mut p = start;
    if p + 32 <= he {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(p) as *const __m256i) };
        let e = _mm256_or_si256(_mm256_cmpeq_epi8(dat, cr_vec), _mm256_cmpeq_epi8(dat, lf_vec));
        let m = _mm256_movemask_epi8(e) as u32;
        if m != 0 {
            return p + m.trailing_zeros() as usize;
        }
        p += 32;
    }
    while p + 64 <= he {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(p) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(p + 32) as *const __m256i) };
        let e0 = _mm256_or_si256(_mm256_cmpeq_epi8(d0, cr_vec), _mm256_cmpeq_epi8(d0, lf_vec));
        let e1 = _mm256_or_si256(_mm256_cmpeq_epi8(d1, cr_vec), _mm256_cmpeq_epi8(d1, lf_vec));
        if _mm256_movemask_epi8(_mm256_or_si256(e0, e1)) != 0 {
            let m0 = _mm256_movemask_epi8(e0) as u32;
            if m0 != 0 {
                return p + m0.trailing_zeros() as usize;
            }
            let m1 = _mm256_movemask_epi8(e1) as u32;
            return p + 32 + m1.trailing_zeros() as usize;
        }
        p += 64;
    }
    if p + 32 <= he {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(p) as *const __m256i) };
        let e = _mm256_or_si256(_mm256_cmpeq_epi8(dat, cr_vec), _mm256_cmpeq_epi8(dat, lf_vec));
        let m = _mm256_movemask_epi8(e) as u32;
        if m != 0 {
            return p + m.trailing_zeros() as usize;
        }
        p += 32;
    }
    unsafe { find_eol_swar(ptr, p, he) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn extract_value_span_avx2(ptr: *const u8, val_start: usize, he: usize) -> Span {
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let line_end = unsafe { find_eol_avx2(ptr, vs, he) };
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn find_eol_sse42(ptr: *const u8, start: usize, he: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let mut p = start;
    if p + 16 <= he {
        let dat = unsafe { _mm_loadu_si128(ptr.add(p) as *const __m128i) };
        let e = _mm_or_si128(_mm_cmpeq_epi8(dat, cr_vec), _mm_cmpeq_epi8(dat, lf_vec));
        let m = _mm_movemask_epi8(e) as u32;
        if m != 0 {
            return p + m.trailing_zeros() as usize;
        }
        p += 16;
    }
    while p + 32 <= he {
        let d0 = unsafe { _mm_loadu_si128(ptr.add(p) as *const __m128i) };
        let d1 = unsafe { _mm_loadu_si128(ptr.add(p + 16) as *const __m128i) };
        let e0 = _mm_or_si128(_mm_cmpeq_epi8(d0, cr_vec), _mm_cmpeq_epi8(d0, lf_vec));
        let e1 = _mm_or_si128(_mm_cmpeq_epi8(d1, cr_vec), _mm_cmpeq_epi8(d1, lf_vec));
        if _mm_movemask_epi8(_mm_or_si128(e0, e1)) != 0 {
            let m0 = _mm_movemask_epi8(e0) as u32;
            if m0 != 0 {
                return p + m0.trailing_zeros() as usize;
            }
            let m1 = _mm_movemask_epi8(e1) as u32;
            return p + 16 + m1.trailing_zeros() as usize;
        }
        p += 32;
    }
    if p + 16 <= he {
        let dat = unsafe { _mm_loadu_si128(ptr.add(p) as *const __m128i) };
        let e = _mm_or_si128(_mm_cmpeq_epi8(dat, cr_vec), _mm_cmpeq_epi8(dat, lf_vec));
        let m = _mm_movemask_epi8(e) as u32;
        if m != 0 {
            return p + m.trailing_zeros() as usize;
        }
        p += 16;
    }
    unsafe { find_eol_swar(ptr, p, he) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn extract_value_span_sse42(ptr: *const u8, val_start: usize, he: usize) -> Span {
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let line_end = unsafe { find_eol_sse42(ptr, vs, he) };
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn find_eol_neon(ptr: *const u8, start: usize, he: usize) -> usize {
    use core::arch::aarch64::*;
    let cr_vec = vdupq_n_u8(b'\r');
    let lf_vec = vdupq_n_u8(b'\n');
    let mut p = start;
    while p + 32 <= he {
        let d0 = unsafe { vld1q_u8(ptr.add(p)) };
        let d1 = unsafe { vld1q_u8(ptr.add(p + 16)) };
        let e0 = vorrq_u8(vceqq_u8(d0, cr_vec), vceqq_u8(d0, lf_vec));
        let e1 = vorrq_u8(vceqq_u8(d1, cr_vec), vceqq_u8(d1, lf_vec));
        if vmaxvq_u8(vorrq_u8(e0, e1)) != 0 {
            return unsafe { find_eol_swar(ptr, p, he) };
        }
        p += 32;
    }
    if p + 16 <= he {
        let dat = unsafe { vld1q_u8(ptr.add(p)) };
        let e = vorrq_u8(vceqq_u8(dat, cr_vec), vceqq_u8(dat, lf_vec));
        if vmaxvq_u8(e) != 0 {
            return unsafe { find_eol_swar(ptr, p, he) };
        }
        p += 16;
    }
    unsafe { find_eol_swar(ptr, p, he) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn extract_value_span_neon(ptr: *const u8, val_start: usize, he: usize) -> Span {
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let line_end = unsafe { find_eol_neon(ptr, vs, he) };
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[inline(never)]
unsafe fn find_eol_simd(ptr: *const u8, start: usize, he: usize) -> usize {
    let rem = he - start;
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX512 != 0 && rem >= 64 {
            return unsafe { find_eol_avx512(ptr, start, he) };
        }
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && rem >= 32 {
            return unsafe { find_eol_avx2(ptr, start, he) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && rem >= 16 {
            return unsafe { find_eol_sse42(ptr, start, he) };
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && rem >= 32 {
            return unsafe { find_eol_avx2(ptr, start, he) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && rem >= 16 {
            return unsafe { find_eol_sse42(ptr, start, he) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if rem >= 16 {
            return unsafe { find_eol_neon(ptr, start, he) };
        }
    }
    let _ = rem;
    unsafe { find_eol_swar(ptr, start, he) }
}

/// Scans from `val_start` (the byte immediately after `:`) to the first `\r`
/// or `\n` (or `he`) and returns the OWS-trimmed value span. Uses a 32-byte
/// SWAR fast path for short values and dispatches longer values to SIMD.
#[inline(always)]
fn extract_value_span(buf: &[u8], val_start: usize, he: usize) -> Span {
    let ptr = buf.as_ptr();
    // SAFETY: caller ensures val_start <= he <= buf.len().
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let mut line_end = vs;
    let swar_end = if he - vs > 32 { vs + 32 } else { he };
    while line_end + 8 <= swar_end {
        // SAFETY: line_end + 8 <= swar_end <= he <= buf.len().
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(line_end) as *const u64) }.to_le();
        let xr = chunk ^ 0x0d0d_0d0d_0d0d_0d0du64;
        let xn = chunk ^ 0x0a0a_0a0a_0a0a_0a0au64;
        let hr = xr.wrapping_sub(0x0101_0101_0101_0101u64) & !xr;
        let hn = xn.wrapping_sub(0x0101_0101_0101_0101u64) & !xn;
        let has = (hr | hn) & 0x8080_8080_8080_8080u64;
        if has != 0 {
            line_end += (has.trailing_zeros() as usize) / 8;
            return unsafe { finish_value_span(ptr, vs, line_end) };
        }
        line_end += 8;
    }
    if line_end + 16 <= he {
        line_end = unsafe { find_eol_simd(ptr, line_end, he) };
    } else {
        while line_end < he {
            // SAFETY: line_end < he <= buf.len().
            let b = unsafe { *ptr.add(line_end) };
            if b == b'\r' || b == b'\n' {
                break;
            }
            line_end += 1;
        }
    }
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! check_candidates {
    ($ptr:expr, $base:expr, $cand:expr, $nlen:expr, $he:expr, $name:expr, $last_fold:expr, $last_target:expr, $extract:ident) => {{
        let mut cand = $cand;
        while cand != 0 {
            let bit = cand.trailing_zeros() as usize;
            cand &= cand - 1;
            let pos = $base + bit;
            if pos + $nlen < $he
                && unsafe { *$ptr.add(pos + $nlen) } == b':'
                && (unsafe { *$ptr.add(pos + $nlen - 1) } | $last_fold) == $last_target
                && ($nlen <= 2
                    || name_eq_ci_unchecked(
                        unsafe { core::slice::from_raw_parts($ptr.add(pos), $nlen) },
                        $name,
                    ))
            {
                return Some(unsafe { $extract($ptr, pos + $nlen + 1, $he) });
            }
        }
    }};
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! header_tail_window {
    ($width:literal, $ty:ty, $bp:expr, $hs:expr, $he:expr, $total:expr) => {
        if $bp + $width <= $total {
            ($bp, ((1 as $ty) << ($he - $bp)) - 1)
        } else {
            let actual_bp = $total - $width;
            let skip = $bp - actual_bp;
            let start_bit = if $bp == $hs { skip + 1 } else { skip };
            let end_bit = $he - actual_bp;
            if start_bit >= end_bit {
                return None;
            }
            let hi: $ty = if end_bit >= $width { <$ty>::MAX } else { ((1 as $ty) << end_bit) - 1 };
            (actual_bp, hi & !(((1 as $ty) << start_bit) - 1))
        }
    };
}

// SAFETY: caller must have checked has_avx512(), hs < he <= buf.len(),
// buf.len() >= 64, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
// Note on line-start mask: a line start is ((lfm << 1) | ((crm << 1) & !lfm))
// with cross-block carry. Since `name` contains no '\n', `fm & lfm == 0`, so
// intersecting with `fm` simplifies identically to `((eolm << 1) | prev_eol) & fm`
// where `eolm = lfm | crm`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn get_header_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let b0 = unsafe { *name.get_unchecked(0) };
    let (fold_mask, target) = if b0.is_ascii_alphabetic() { (0x20u8, b0 | 0x20) } else { (0x00u8, b0) };
    let blast = unsafe { *name.get_unchecked(nlen - 1) };
    let (last_fold, last_target) = if blast.is_ascii_alphabetic() { (0x20u8, blast | 0x20) } else { (0x00u8, blast) };
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let fold_vec = _mm512_set1_epi8(fold_mask as i8);
    let target_vec = _mm512_set1_epi8(target as i8);
    let mut bp = hs;
    let mut prev_eol = 0u64;
    while bp + 64 <= he {
        let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
        let eolm = _mm512_cmpeq_epu8_mask(dat, lf_vec) | _mm512_cmpeq_epu8_mask(dat, cr_vec);
        let line_starts = (eolm << 1) | prev_eol;
        prev_eol = eolm >> 63;
        if line_starts != 0 {
            let fm = _mm512_cmpeq_epu8_mask(_mm512_or_si512(dat, fold_vec), target_vec);
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_avx512);
            }
        }
        bp += 64;
    }
    if bp < he {
        let (actual_bp, valid_mask) = header_tail_window!(64, u64, bp, hs, he, total);
        let dat = unsafe { _mm512_loadu_si512(ptr.add(actual_bp) as *const __m512i) };
        let eolm = _mm512_cmpeq_epu8_mask(dat, lf_vec) | _mm512_cmpeq_epu8_mask(dat, cr_vec);
        let line_starts = ((eolm << 1) | prev_eol) & valid_mask;
        if line_starts != 0 {
            let fm = _mm512_cmpeq_epu8_mask(_mm512_or_si512(dat, fold_vec), target_vec);
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, actual_bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_avx512);
            }
        }
    }
    None
}

// SAFETY: caller must have checked has_avx2(), hs < he <= buf.len(),
// buf.len() >= 32, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn get_header_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let b0 = unsafe { *name.get_unchecked(0) };
    let (fold_mask, target) = if b0.is_ascii_alphabetic() { (0x20u8, b0 | 0x20) } else { (0x00u8, b0) };
    let blast = unsafe { *name.get_unchecked(nlen - 1) };
    let (last_fold, last_target) = if blast.is_ascii_alphabetic() { (0x20u8, blast | 0x20) } else { (0x00u8, blast) };
    let cr_vec = _mm256_set1_epi8(b'\r' as i8);
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let fold_vec = _mm256_set1_epi8(fold_mask as i8);
    let target_vec = _mm256_set1_epi8(target as i8);
    let mut bp = hs;
    let mut prev_eol = 0u64;
    // 64-byte (2x AVX2) main loop gated on line_starts (CR/LF + carry).
    while bp + 64 <= he {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let eol0 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d0, lf_vec), _mm256_cmpeq_epi8(d0, cr_vec))) as u32 as u64;
        let eol1 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d1, lf_vec), _mm256_cmpeq_epi8(d1, cr_vec))) as u32 as u64;
        let eolm = eol0 | (eol1 << 32);
        let line_starts = (eolm << 1) | prev_eol;
        prev_eol = eolm >> 63;
        if line_starts != 0 {
            let fm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(d0, fold_vec), target_vec)) as u32 as u64;
            let fm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(d1, fold_vec), target_vec)) as u32 as u64;
            let cand = line_starts & (fm0 | (fm1 << 32));
            if cand != 0 {
                check_candidates!(ptr, bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_avx2);
            }
        }
        bp += 64;
    }
    let mut prev_eol32 = prev_eol as u32;
    if bp + 32 <= he {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let eolm = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(dat, lf_vec), _mm256_cmpeq_epi8(dat, cr_vec))) as u32;
        let line_starts = (eolm << 1) | prev_eol32;
        prev_eol32 = eolm >> 31;
        if line_starts != 0 {
            let fm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(dat, fold_vec), target_vec)) as u32;
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_avx2);
            }
        }
        bp += 32;
    }
    if bp < he {
        let (actual_bp, valid_mask) = header_tail_window!(32, u32, bp, hs, he, total);
        let dat = unsafe { _mm256_loadu_si256(ptr.add(actual_bp) as *const __m256i) };
        let eolm = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(dat, lf_vec), _mm256_cmpeq_epi8(dat, cr_vec))) as u32;
        let line_starts = ((eolm << 1) | prev_eol32) & valid_mask;
        if line_starts != 0 {
            let fm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(dat, fold_vec), target_vec)) as u32;
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, actual_bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_avx2);
            }
        }
    }
    None
}

// SAFETY: caller must have checked has_sse42(), hs < he <= buf.len(),
// buf.len() >= 16, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn get_header_sse42(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let b0 = unsafe { *name.get_unchecked(0) };
    let (fold_mask, target) = if b0.is_ascii_alphabetic() { (0x20u8, b0 | 0x20) } else { (0x00u8, b0) };
    let blast = unsafe { *name.get_unchecked(nlen - 1) };
    let (last_fold, last_target) = if blast.is_ascii_alphabetic() { (0x20u8, blast | 0x20) } else { (0x00u8, blast) };
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let fold_vec = _mm_set1_epi8(fold_mask as i8);
    let target_vec = _mm_set1_epi8(target as i8);
    let mut bp = hs;
    let mut prev_eol = 0u16;
    while bp + 16 <= he {
        let dat = unsafe { _mm_loadu_si128(ptr.add(bp) as *const __m128i) };
        let eolm = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(dat, lf_vec), _mm_cmpeq_epi8(dat, cr_vec))) as u16;
        let line_starts = (eolm << 1) | prev_eol;
        prev_eol = eolm >> 15;
        if line_starts != 0 {
            let fm = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(dat, fold_vec), target_vec)) as u16;
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_sse42);
            }
        }
        bp += 16;
    }
    if bp < he {
        let (actual_bp, valid_mask) = header_tail_window!(16, u16, bp, hs, he, total);
        let dat = unsafe { _mm_loadu_si128(ptr.add(actual_bp) as *const __m128i) };
        let eolm = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(dat, lf_vec), _mm_cmpeq_epi8(dat, cr_vec))) as u16;
        let line_starts = ((eolm << 1) | prev_eol) & valid_mask;
        if line_starts != 0 {
            let fm = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(dat, fold_vec), target_vec)) as u16;
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, actual_bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_sse42);
            }
        }
    }
    None
}

// SAFETY: caller must be on aarch64 with NEON, hs < he <= buf.len(),
// buf.len() >= 16, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn get_header_neon(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    use core::arch::aarch64::*;
    const BIT_MASK: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let b0 = unsafe { *name.get_unchecked(0) };
    let (fold_mask, target) = if b0.is_ascii_alphabetic() { (0x20u8, b0 | 0x20) } else { (0x00u8, b0) };
    let blast = unsafe { *name.get_unchecked(nlen - 1) };
    let (last_fold, last_target) = if blast.is_ascii_alphabetic() { (0x20u8, blast | 0x20) } else { (0x00u8, blast) };
    let bit_mask = unsafe { vld1q_u8(BIT_MASK.as_ptr()) };
    let cr_vec = vdupq_n_u8(b'\r');
    let lf_vec = vdupq_n_u8(b'\n');
    let fold_vec = vdupq_n_u8(fold_mask);
    let target_vec = vdupq_n_u8(target);
    let mut bp = hs;
    let mut prev_eol = 0u16;
    while bp + 16 <= he {
        let dat = unsafe { vld1q_u8(ptr.add(bp)) };
        let eol_v = vorrq_u8(vceqq_u8(dat, lf_vec), vceqq_u8(dat, cr_vec));
        if vmaxvq_u8(eol_v) != 0 || prev_eol != 0 {
            let eolm = unsafe { neon_movemask(eol_v, bit_mask) };
            let line_starts = (eolm << 1) | prev_eol;
            prev_eol = eolm >> 15;
            if line_starts != 0 {
                let fm = unsafe { neon_movemask(vceqq_u8(vorrq_u8(dat, fold_vec), target_vec), bit_mask) };
                let cand = line_starts & fm;
                if cand != 0 {
                    check_candidates!(ptr, bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_neon);
                }
            }
        }
        bp += 16;
    }
    if bp < he {
        let (actual_bp, valid_mask) = header_tail_window!(16, u16, bp, hs, he, total);
        let dat = unsafe { vld1q_u8(ptr.add(actual_bp)) };
        let eol_v = vorrq_u8(vceqq_u8(dat, lf_vec), vceqq_u8(dat, cr_vec));
        let eolm = unsafe { neon_movemask(eol_v, bit_mask) };
        let line_starts = ((eolm << 1) | prev_eol) & valid_mask;
        if line_starts != 0 {
            let fm = unsafe { neon_movemask(vceqq_u8(vorrq_u8(dat, fold_vec), target_vec), bit_mask) };
            let cand = line_starts & fm;
            if cand != 0 {
                check_candidates!(ptr, actual_bp, cand, nlen, he, name, last_fold, last_target, extract_value_span_neon);
            }
        }
    }
    None
}
#[inline(never)]
fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    let nlen = name.len();
    let mut pos = hs;
    while pos < he {
        let mut line_end = pos;
        while line_end + 8 <= he {
            let chunk = u64::from_le_bytes(buf[line_end..line_end + 8].try_into().unwrap());
            let xr = chunk ^ 0x0d0d_0d0d_0d0d_0d0du64;
            let xn = chunk ^ 0x0a0a_0a0a_0a0a_0a0au64;
            let hr = xr.wrapping_sub(0x0101_0101_0101_0101u64) & !xr;
            let hn = xn.wrapping_sub(0x0101_0101_0101_0101u64) & !xn;
            let has = (hr | hn) & 0x8080_8080_8080_8080u64;
            if has != 0 {
                line_end += (has.trailing_zeros() as usize) / 8;
                break;
            }
            line_end += 8;
        }
        while line_end < he && buf[line_end] != b'\r' && buf[line_end] != b'\n' { line_end += 1; }
        if pos + nlen < line_end && buf[pos + nlen] == b':' {
            let mut colon = pos;
            while colon < pos + nlen && buf[colon] != b':' { colon += 1; }
            if colon == pos + nlen && buf[pos..colon].eq_ignore_ascii_case(name) {
                let mut vs = colon + 1;
                while vs < line_end && (buf[vs] == b' ' || buf[vs] == b'\t') { vs += 1; }
                let mut vend = line_end;
                while vend > vs && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
                return Some(Span { off: vs as u32, len: (vend - vs) as u32 });
            }
        }
        if line_end >= he { break; }
        if buf[line_end] == b'\r' && line_end + 1 < he && buf[line_end + 1] == b'\n' { pos = line_end + 2; } else { pos = line_end + 1; }
    }
    None
}
#[inline(always)]
fn first_line_match_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    let nlen = name.len();
    let ptr = buf.as_ptr();
    if hs + nlen >= he || unsafe { *ptr.add(hs + nlen) } != b':' {
        return None;
    }
    if !name_eq_ci_safe(unsafe { core::slice::from_raw_parts(ptr.add(hs), nlen) }, name) {
        return None;
    }
    Some(extract_value_span(buf, hs + nlen + 1, he))
}

/// Returns the value span of the first header named `name`
/// (case-insensitive), or `None` when absent or malformed. `None`
/// is never proof of absence: for security decisions use
/// `get_header_checked` or `span::parse_request_secure`.
#[inline]
pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
    // head is caller-constructed; guard first.
    let hs = head.headers_start as usize;
    let he = head.headers_end as usize;
    if hs >= he || he > buf.len() { return None; }
    // Fast path for first header (e.g. Host: ...), skipping SIMD setup.
    if let Some(v) = first_line_match_fast(buf, hs, he, name) {
        return Some(v);
    }
    if name.is_empty() {
        return get_header_swar(buf, hs, he, name);
    }
    if name_has_forbidden_byte(name) {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX512 != 0 && buf.len() >= 64 {
            return unsafe { get_header_avx512(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { get_header_avx2(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { get_header_sse42(buf, hs, he, name) };
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { get_header_avx2(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { get_header_sse42(buf, hs, he, name) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if buf.len() >= 16 {
            return unsafe { get_header_neon(buf, hs, he, name) };
        }
    }
    get_header_swar(buf, hs, he, name)
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn get_header_checked_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let le32_vec = _mm512_set1_epi8(32i8);
    let tab_vec = _mm512_set1_epi8(9i8);
    let del_vec = _mm512_set1_epi8(127i8);
    let lo_vec = _mm512_set1_epi8(15i8);
    let zero_vec = _mm512_setzero_si512();
    let tchar_a_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let nlen = name.len();
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u64;
    let mut bad_val_mask = 0u64;
    let mut value_only = false;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end && !(block_end - $p < 16 && total - $p >= 64) {
                    let dat = cur_dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    value_only = false;
                } else {
                    if total - $p >= 64 { block_ptr = $p; block_end = $p + 64; } else { block_ptr = total - 64; block_end = total; }
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(block_ptr) as *const __m512i) };
                    cur_dat = dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    bad_val_mask = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    value_only = false;
                }
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                loop {
                    let is_full = total - $p >= 64;
                    let bp = if is_full { $p } else { total - 64 };
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
                    let m = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    if is_full && m == 0 {
                        $p += 64;
                        if $p >= he { return Err(Error::Invalid); }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 64;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        // Name scan: every byte before ':' must be RFC 9110 tchar.
        // Rejects SP/HT (obs-fold), CR/LF (empty line), empty name, non-tchar, or missing colon.
        let colon: usize;
        let mut sp = pos;
        loop {
            ensure_name!(sp);
            let off = sp - block_ptr;
            let comb = bad_name_mask >> off;
            if comb != 0 {
                let idx = comb.trailing_zeros() as usize;
                let at = sp + idx;
                if at >= he { return Err(Error::Invalid); }
                if unsafe { *ptr.add(at) } == b':' {
                    colon = at;
                    break;
                }
                return Err(Error::Invalid);
            }
            if block_end >= he { return Err(Error::Invalid); }
            sp = block_end;
        }
        if colon == pos { return Err(Error::Invalid); }
        // Value scan: every byte in colon+1..line_end must be valid value byte (TAB or >= 0x20 and != 0x7f).
        const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
        let line_end: usize;
        let next_pos: usize;
        let mut sp = colon + 1;
        if sp >= he { return Err(Error::Invalid); }
        loop {
            ensure_value!(sp);
            let off = sp - block_ptr;
            let comb = bad_val_mask >> off;
            if comb != 0 {
                let idx = comb.trailing_zeros() as usize;
                let at = sp + idx;
                if at >= he { return Err(Error::Invalid); }
                if at + 1 < he {
                    let w = unsafe { core::ptr::read_unaligned(ptr.add(at) as *const u16) }.to_le();
                    if w == CRLF {
                        line_end = at;
                        next_pos = at + 2;
                        break;
                    }
                    if (w as u8) == b'\n' {
                        line_end = at;
                        next_pos = at + 1;
                        break;
                    }
                    return Err(Error::Invalid);
                }
                if unsafe { *ptr.add(at) } == b'\n' {
                    line_end = at;
                    next_pos = at + 1;
                    break;
                }
                return Err(Error::Invalid);
            }
            if block_end >= he { return Err(Error::Invalid); }
            sp = block_end;
        }
        if found.is_none()
            && colon - pos == nlen
            && name_eq_ci_unchecked(unsafe { core::slice::from_raw_parts(ptr.add(pos), nlen) }, name)
        {
            let mut vs = colon + 1;
            while vs < line_end && (unsafe { *buf.get_unchecked(vs) } == b' ' || unsafe { *buf.get_unchecked(vs) } == b'\t') { vs += 1; }
            let mut vend = line_end;
            while vend > vs && (unsafe { *buf.get_unchecked(vend - 1) } == b' ' || unsafe { *buf.get_unchecked(vend - 1) } == b'\t') { vend -= 1; }
            found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
        }
        pos = next_pos;
    }
    Ok(found)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn get_header_checked_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lt20_vec = _mm256_set1_epi8(0x1f);
    let tab_vec = _mm256_set1_epi8(0x09);
    let del_vec = _mm256_set1_epi8(0x7f);
    let lo_vec = _mm256_set1_epi8(0x0f);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let nlen = name.len();
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u32;
    let mut bad_val_mask = 0u32;
    let mut value_only = false;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end && !(block_end - $p < 16 && total - $p >= 32) {
                    let dat = cur_dat;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    value_only = false;
                } else {
                    if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
                    cur_dat = dat;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, del_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                    value_only = false;
                }
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                loop {
                    let is_full = total - $p >= 32;
                    let bp = if is_full { $p } else { total - 32 };
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, del_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    let m = _mm256_movemask_epi8(bad_v) as u32;
                    if is_full && m == 0 {
                        $p += 32;
                        if $p >= he { return Err(Error::Invalid); }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        // Name scan: every byte before ':' must be RFC 9110 tchar.
        // Rejects SP/HT (obs-fold), CR/LF (empty line), empty name, non-tchar, or missing colon.
        let colon: usize;
        let mut sp = pos;
        loop {
            ensure_name!(sp);
            let off = sp - block_ptr;
            let comb = bad_name_mask >> off;
            if comb != 0 {
                let idx = comb.trailing_zeros() as usize;
                let at = sp + idx;
                if at >= he { return Err(Error::Invalid); }
                if unsafe { *ptr.add(at) } == b':' {
                    colon = at;
                    break;
                }
                return Err(Error::Invalid);
            }
            if block_end >= he { return Err(Error::Invalid); }
            sp = block_end;
        }
        if colon == pos { return Err(Error::Invalid); }
        // Value scan: every byte in colon+1..line_end must be valid value byte (TAB or >= 0x20 and != 0x7f).
        const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
        let line_end: usize;
        let next_pos: usize;
        let mut sp = colon + 1;
        if sp >= he { return Err(Error::Invalid); }
        loop {
            ensure_value!(sp);
            let off = sp - block_ptr;
            let comb = bad_val_mask >> off;
            if comb != 0 {
                let idx = comb.trailing_zeros() as usize;
                let at = sp + idx;
                if at >= he { return Err(Error::Invalid); }
                if at + 1 < he {
                    let w = unsafe { core::ptr::read_unaligned(ptr.add(at) as *const u16) }.to_le();
                    if w == CRLF {
                        line_end = at;
                        next_pos = at + 2;
                        break;
                    }
                    if (w as u8) == b'\n' {
                        line_end = at;
                        next_pos = at + 1;
                        break;
                    }
                    return Err(Error::Invalid);
                }
                if unsafe { *ptr.add(at) } == b'\n' {
                    line_end = at;
                    next_pos = at + 1;
                    break;
                }
                return Err(Error::Invalid);
            }
            if block_end >= he { return Err(Error::Invalid); }
            sp = block_end;
        }
        if found.is_none()
            && colon - pos == nlen
            && name_eq_ci_unchecked(unsafe { core::slice::from_raw_parts(ptr.add(pos), nlen) }, name)
        {
            let mut vs = colon + 1;
            while vs < line_end && (unsafe { *buf.get_unchecked(vs) } == b' ' || unsafe { *buf.get_unchecked(vs) } == b'\t') { vs += 1; }
            let mut vend = line_end;
            while vend > vs && (unsafe { *buf.get_unchecked(vend - 1) } == b' ' || unsafe { *buf.get_unchecked(vend - 1) } == b'\t') { vend -= 1; }
            found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
        }
        pos = next_pos;
    }
    Ok(found)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn get_header_checked_sse42(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let slice = &buf[..he];
    let nlen = name.len();
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        if slice[pos] == b' ' || slice[pos] == b'\t' { return Err(Error::Invalid); }
        let colon = match crate::simd::swar::swar_name_scan(slice, pos) {
            crate::simd::swar::SwarNameScan::Colon(c) => c,
            crate::simd::swar::SwarNameScan::Invalid | crate::simd::swar::SwarNameScan::Eof => return Err(Error::Invalid),
        };
        if colon == pos { return Err(Error::Invalid); }
        let (line_end, is_cr) = match unsafe { crate::simd::sse42::sse42_value_scan(slice, colon + 1) } {
            crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
            crate::simd::swar::SwarValueScan::Invalid | crate::simd::swar::SwarValueScan::Eof => return Err(Error::Invalid),
        };
        if is_cr && (line_end + 1 >= he || slice[line_end + 1] != b'\n') { return Err(Error::Invalid); }
        if found.is_none() && colon - pos == nlen && name_eq_ci_unchecked(&slice[pos..colon], name) {
            let mut vs = colon + 1;
            while vs < line_end && (slice[vs] == b' ' || slice[vs] == b'\t') { vs += 1; }
            let mut vend = line_end;
            while vend > vs && (slice[vend - 1] == b' ' || slice[vend - 1] == b'\t') { vend -= 1; }
            found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
        }
        pos = if is_cr { line_end + 2 } else { line_end + 1 };
    }
    Ok(found)
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn get_header_checked_neon(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    use core::arch::aarch64::*;
    let slice = &buf[..he];
    let nlen = name.len();
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        if slice[pos] == b' ' || slice[pos] == b'\t' { return Err(Error::Invalid); }
        let nstart = pos;
        let colon: usize;
        {
            let mut sp = pos;
            loop {
                if sp + 16 <= he {
                    let dat = unsafe { vld1q_u8(slice.as_ptr().add(sp)) };
                    let cm = vceqq_u8(dat, vdupq_n_u8(b':'));
                    let lt = vcleq_u8(dat, vdupq_n_u8(32));
                    let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                    let bm = vorrq_u8(lt, eq127);
                    if vmaxvq_u8(cm) != 0 || vmaxvq_u8(bm) != 0 {
                        colon = crate::simd::swar::neon_exact_name(slice, sp).map_err(|_| Error::Invalid)?;
                        break;
                    }
                    sp += 16;
                } else {
                    colon = crate::simd::swar::neon_exact_name(slice, sp).map_err(|_| Error::Invalid)?;
                    break;
                }
            }
        }
        if colon == nstart { return Err(Error::Invalid); }
        for &b in &slice[nstart..colon] {
            if !crate::TOKEN_MAP[b as usize] { return Err(Error::Invalid); }
        }
        let mut sp = colon + 1;
        if sp >= he { return Err(Error::Invalid); }
        let (line_end, is_cr): (usize, bool);
        loop {
            if sp + 16 <= he {
                let dat = unsafe { vld1q_u8(slice.as_ptr().add(sp)) };
                let crm = vceqq_u8(dat, vdupq_n_u8(b'\r'));
                let lfm = vceqq_u8(dat, vdupq_n_u8(b'\n'));
                let lt = vcltq_u8(dat, vdupq_n_u8(32));
                let tab = vceqq_u8(dat, vdupq_n_u8(9));
                let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                let bm = vorrq_u8(vandq_u8(lt, vmvnq_u8(tab)), eq127);
                if vmaxvq_u8(crm) != 0 || vmaxvq_u8(lfm) != 0 || vmaxvq_u8(bm) != 0 {
                    let (e, c) = crate::simd::swar::neon_exact_value(slice, sp).map_err(|_| Error::Invalid)?;
                    line_end = e;
                    is_cr = c;
                    break;
                }
                sp += 16;
            } else {
                let (e, c) = crate::simd::swar::neon_exact_value(slice, sp).map_err(|_| Error::Invalid)?;
                line_end = e;
                is_cr = c;
                break;
            }
        }
        if is_cr && (line_end + 1 >= he || slice[line_end + 1] != b'\n') { return Err(Error::Invalid); }
        if found.is_none() && colon - nstart == nlen && name_eq_ci_unchecked(&slice[nstart..colon], name) {
            let mut vs = colon + 1;
            while vs < line_end && (slice[vs] == b' ' || slice[vs] == b'\t') { vs += 1; }
            let mut vend = line_end;
            while vend > vs && (slice[vend - 1] == b' ' || slice[vend - 1] == b'\t') { vend -= 1; }
            found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
        }
        pos = if is_cr { line_end + 2 } else { line_end + 1 };
    }
    Ok(found)
}
#[inline]
fn get_header_checked_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let slice = &buf[..he];
    let nlen = name.len();
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        if buf[pos] == b' ' || buf[pos] == b'\t' { return Err(Error::Invalid); }
        let colon = match crate::simd::swar::swar_name_scan(slice, pos) {
            crate::simd::swar::SwarNameScan::Colon(c) => c,
            crate::simd::swar::SwarNameScan::Invalid | crate::simd::swar::SwarNameScan::Eof => return Err(Error::Invalid),
        };
        if colon == pos { return Err(Error::Invalid); }
        let (line_end, is_cr) = match crate::simd::swar::swar_value_scan(slice, colon + 1) {
            crate::simd::swar::SwarValueScan::Eol(e, cr) => (e, cr),
            crate::simd::swar::SwarValueScan::Invalid | crate::simd::swar::SwarValueScan::Eof => return Err(Error::Invalid),
        };
        if is_cr && (line_end + 1 >= he || buf[line_end + 1] != b'\n') { return Err(Error::Invalid); }
        if found.is_none() && colon - pos == nlen && name_eq_ci_unchecked(&buf[pos..colon], name) {
            let mut vs = colon + 1;
            while vs < line_end && (buf[vs] == b' ' || buf[vs] == b'\t') { vs += 1; }
            let mut vend = line_end;
            while vend > vs && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
            found = Some(Span { off: vs as u32, len: (vend - vs) as u32 });
        }
        pos = if is_cr { line_end + 2 } else { line_end + 1 };
    }
    Ok(found)
}
// Keep runtime::has_avx2 referenced so simd/runtime.rs stays warning-free under -D warnings.
const _: fn() -> bool = crate::simd::runtime::has_avx2;

/// Checked `get_header`: like `get_header`, but Err(Invalid) if any
/// line in the header range is malformed, so Ok(None) really means
/// "absent and all lines well-formed". Malformed means: a line with
/// no colon, a space/tab before the colon, a line starting with
/// SP/HT (obs-fold), a CR not followed by LF at a line end, an
/// empty line inside the range, a non-tchar name byte (RFC 9110
/// `TOKEN_MAP`), or a value byte that is a control other than TAB
/// or 127. This is the lazy answer to the None caveat: raw
/// `get_header` cannot distinguish absent from malformed, this
/// function can. For framing decisions, prefer
/// `span::parse_request_secure`, which checks all headers.
pub fn get_header_checked(buf: &[u8], head: &LazyHead, name: &[u8]) -> Result<Option<Span>, Error> {
    let hs = head.headers_start as usize;
    let he = head.headers_end as usize;
    if hs > he || he > buf.len() { return Err(Error::Invalid); }
    if hs == he { return Ok(None); }
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX512 != 0 && buf.len() >= 64 {
            return unsafe { get_header_checked_avx512(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { get_header_checked_avx2(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { get_header_checked_sse42(buf, hs, he, name) };
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let f = crate::simd::runtime::feature_bits();
        if f & crate::simd::runtime::FEAT_AVX2 != 0 && buf.len() >= 32 {
            return unsafe { get_header_checked_avx2(buf, hs, he, name) };
        }
        if f & crate::simd::runtime::FEAT_SSE42 != 0 && buf.len() >= 16 {
            return unsafe { get_header_checked_sse42(buf, hs, he, name) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if buf.len() >= 16 {
            return unsafe { get_header_checked_neon(buf, hs, he, name) };
        }
    }
    get_header_checked_swar(buf, hs, he, name)
}

#[cfg(test)]
mod lazy_tests {
    use super::*;
    fn scalar_head(buf: &[u8]) -> Result<(usize, usize), Error> {
        // Independent scalar reference: request line via the same
        // method/path/version rules, blank via line scan only.
        // It never uses SIMD, so SIMD vs scalar comparison is real.
        // it keeps its own method copy, unlike production
        // code: the test reference must NOT share
        // method_token_len, or a bug in method_token_len
        // would pass both sides and the SIMD vs scalar test
        // would be circular.
        let total = buf.len();
        let mut pos = 0usize;
        loop {
            if pos >= total { return Err(Error::Incomplete); }
            if buf[pos] == b'\r' {
                if pos + 1 >= total { return Err(Error::Incomplete); }
                if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
                pos += 2;
                continue;
            }
            if buf[pos] == b'\n' { pos += 1; continue; }
            break;
        }
        let mstart = pos;
        while pos < total && buf[pos] != b' ' { if !crate::TOKEN_MAP[buf[pos] as usize] { return Err(Error::Invalid); } pos += 1; }
        if pos >= total { return Err(Error::Incomplete); }
        if pos == mstart { return Err(Error::Invalid); }
        pos += 1;
        let pstart = pos;
        while pos < total && buf[pos] != b' ' { if buf[pos] < 33 || buf[pos] == 127 { return Err(Error::Invalid); } pos += 1; }
        if pos >= total { return Err(Error::Incomplete); }
        if pos == pstart { return Err(Error::Invalid); }
        pos += 1;
        if total - pos < 8 { return Err(Error::Incomplete); }
        let v = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        if v != u64::from_le_bytes(*b"HTTP/1.0") && v != u64::from_le_bytes(*b"HTTP/1.1") { return Err(Error::Invalid); }
        pos += 8;
        if pos >= total { return Err(Error::Incomplete); }
        if buf[pos] == b'\r' {
            if pos + 1 >= total { return Err(Error::Incomplete); }
            if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos += 2;
        } else if buf[pos] == b'\n' {
            pos += 1;
        } else {
            return Err(Error::Invalid);
        }
        let hs = pos;
        let mut j = hs;
        while j < total {
            if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' { let e = j; let consumed = e + 2; return Ok((e, consumed)); }
            if buf[j] == b'\n' { let e = j; return Ok((e, e + 1)); }
            while j < total && buf[j] != b'\n' { j += 1; }
            if j < total { j += 1; }
        }
        Err(Error::Incomplete)
    }
    #[test]
    fn immediate_blank_not_swallowed() {
        let buf = b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n";
        let (h, n) = parse_head(buf).unwrap();
        assert_eq!(h.headers_start, 16); assert_eq!(h.headers_end, 16); assert_eq!(n, 18);
        assert_eq!(scalar_head(buf).unwrap(), (16, 18));
    }
    #[test]
    fn lf_and_mixed_blanks_are_earliest() {
        let lf = b"GET / HTTP/1.1\nHost: a\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n";
        let (h, _) = parse_head(lf).unwrap(); assert_eq!(scalar_head(lf).unwrap().0, h.headers_end as usize);
        let mixed = b"GET / HTTP/1.1\r\nHost: a\r\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n";
        let (h2, _) = parse_head(mixed).unwrap(); assert_eq!(scalar_head(mixed).unwrap().0, h2.headers_end as usize);
        let crlf = b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\nbody";
        let (hlast, nlast) = parse_head(crlf).unwrap(); assert_eq!(scalar_head(crlf).unwrap(), (hlast.headers_end as usize, nlast));
    }
    #[test]
    fn truncations_match_scalar() {
        let bases: &[&[u8]] = &[
            b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n",
            b"GET / HTTP/1.1\nHost: a\nX: y\n\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\n",
        ];
        for b in bases {
            for len in 0..=b.len() {
                let t = &b[..len];
                let simd = parse_head(t).map(|(h, n)| (h.headers_end as usize, n));
                let scal = scalar_head(t);
                assert_eq!(simd, scal, "trunc {} of {:?}", len, b);
            }
        }
    }
    #[test]
    fn random_requests_match_scalar() {
        // Deterministic xorshift, no external crates.
        let mut state: u64 = 0x123456789abcdef;
        let mut next = move || { state ^= state << 13; state ^= state >> 7; state ^= state << 17; state };
        for _ in 0..20_000 {
            let mut buf = b"GET /x HTTP/1.1".to_vec();
            let nh = 1 + (next() % 5) as usize;
            for _ in 0..nh {
                let term = if next() % 2 == 0 { b"\r\n" as &[u8] } else { b"\n" as &[u8] };
                buf.extend_from_slice(term);
                let nlen = 3 + (next() % 6) as usize;
                for _ in 0..nlen { buf.push(b'a' + (next() % 26) as u8); }
                buf.extend_from_slice(b": ");
                let vlen = 1 + (next() % 20) as usize;
                for _ in 0..vlen { buf.push(b'a' + (next() % 26) as u8); }
            }
            if next() % 2 == 0 { buf.extend_from_slice(b"\r\n\r\n"); } else { buf.extend_from_slice(b"\n\n"); }
            // Note: random terminators mean the blank line is the
            // first empty line; scalar reference handles it.
            let simd = parse_head(&buf).map(|(h, n)| (h.headers_end as usize, n));
            let scal = scalar_head(&buf);
            assert_eq!(simd, scal, "buf {:?}", buf);
        }
    }
    #[test]
    fn blank_at_block_boundaries_matches_scalar() {
        // Blank position at headers_start + 61*k + offset, for
        // k=0..3 and offset 0..63, covering step-61 block
        // boundaries and the final tail block.
        for k in 0..4 {
            for offset in 0..64 {
                let pad_len = k * 61 + offset;
                let mut buf = b"GET /x HTTP/1.1\r\n".to_vec();
                // Pad with a single long header value so the
                // blank position moves, then blank, then body.
                buf.extend_from_slice(b"X: ");
                buf.resize(buf.len() + pad_len, b'a');
                buf.extend_from_slice(b"\r\n\r\nBODY");
                let simd = parse_head(&buf).map(|(h, n)| (h.headers_end as usize, n));
                let scal = scalar_head(&buf);
                assert_eq!(simd, scal, "k={} offset={} pad={} buf_len={}", k, offset, pad_len, buf.len());
            }
        }
    }
    #[test]
    fn pipelined_blank_at_last_block_boundary() {
        // Blank at bp = headers_start+61, previous byte LF,
        // remaining buffer exactly 64 bytes (total = bp+64),
        // with a second pipelined request whose own blank is
        // later in that last block. The first blank must be
        // returned, not the second. Construction: request line
        // 17 bytes, headers_start=17, bp=78. A header "X: " +
        // 56 pad + CRLF = 61 bytes, ending with LF at 77.
        // Blank CRLF at 78..79. Then a second request padded
        // so total = 142 = 78+64.
        for k in [1usize, 2] {
            let hs = 17usize;
            let bp = hs + 61 * k;
            let mut buf = b"GET /x HTTP/1.1\r\n".to_vec();
            // First header block: fill up to bp-2, then CRLF so
            // the line ends at bp-1 with LF. For k=1 this is one
            // header; for k=2 the fill is longer, same shape.
            let fill_len = bp - hs - 2;
            buf.extend_from_slice(b"X: ");
            // "X: " is 3 bytes, need fill_len total header bytes
            // before CRLF? Header line length = bp-hs = 61*k, so
            // value pad = 61*k - 3 - 2.
            let pad = 61 * k - 5;
            buf.resize(buf.len() + pad, b'a');
            buf.extend_from_slice(b"\r\n");
            assert_eq!(buf.len(), bp, "k={} len={} bp={}", k, buf.len(), bp);
            buf.extend_from_slice(b"\r\n");
            // Second pipelined request, padded to total = bp+64.
            let mut second = b"GET /y HTTP/1.1\r\nHost: b\r\n".to_vec();
            let target_total = bp + 64;
            // Second request needs a blank later; add a header
            // "Y: " + pad + CRLF + blank CRLF to reach target.
            let second_fixed = second.len() + 2; // blank CRLF
            let second_pad = target_total - (buf.len() + second_fixed) - 5; // "Y: " 3 + CRLF 2
            second.extend_from_slice(b"Y: ");
            second.resize(second.len() + second_pad, b'c');
            second.extend_from_slice(b"\r\n\r\n");
            buf.extend_from_slice(&second);
            assert_eq!(buf.len(), target_total, "k={} total={} target={}", k, buf.len(), target_total);
            let (h, n) = parse_head(&buf).unwrap();
            assert_eq!(h.headers_end as usize, bp, "k={} AVX returned second blank", k);
            assert_eq!(n, bp + 2);
            assert_eq!(scalar_head(&buf).unwrap().0, bp);
            let _ = fill_len;
        }
    }
    #[test]
    fn get_header_cr_does_not_match_dash_and_line_bound() {
        let buf = b"GET / HTTP/1.1\r\nContent\rLength: 5\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header(buf, &h, b"Content-Length"), None);
        assert!(matches!(get_header_checked(buf, &h, b"Content-Length"), Err(Error::Invalid)));
        // Colon-less lines do not block later headers.
        let buf2 = b"GET / HTTP/1.1\r\nbadline\r\nHost: a\r\n\r\n";
        let (h2, _) = parse_head(buf2).unwrap();
        let v = get_header(buf2, &h2, b"Host").unwrap();
        assert_eq!(&buf2[v.off as usize..(v.off + v.len) as usize], b"a");
        assert!(matches!(get_header_checked(buf2, &h2, b"Host"), Err(Error::Invalid)));
    }
    #[test]
    fn get_header_cr_alone_value_matches_scalar() {
        // Pad to >=64 bytes after headers_start so the first-line
        // AVX path runs, then check CR-alone gives "a", not "a\rb".
        let mut buf = b"GET / HTTP/1.1\r\nHost: a\rb\nX: y\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17\r\n\r\n".to_vec();
        assert!(buf.len() > 64);
        let (h, _) = parse_head(&buf).unwrap();
        let v = get_header(&buf, &h, b"Host").unwrap();
        assert_eq!(&buf[v.off as usize..(v.off + v.len) as usize], b"a");
        buf[0] = b'G';
    }
    #[test]
    fn simd_none_equals_scalar_none_on_partial() {
        // Partial shortcut: when SIMD ran and found no blank,
        // parse_head returns Incomplete WITHOUT a scalar
        // rescan. These inputs are >=64 bytes, so SIMD runs;
        // the scalar scan must also find nothing, and a
        // completed version of the same input must find the
        // blank.
        let cases: &[&[u8]] = &[
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie",
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX: y",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for buf in cases {
            assert!(buf.len() >= 64, "len {}", buf.len());
            assert!(matches!(parse_head(buf), Err(Error::Incomplete)), "{:?}", buf);
            // Scalar blank scan from the end of the request line
            // (first LF + 1) must also find nothing: SIMD None
            // == scalar None, which is what justifies skipping
            // the scalar rescan in the release path.
            let nl = buf.iter().position(|&b| b == b'\n').unwrap() + 1;
            assert_eq!(scalar_blank_scan(buf, nl), None, "{:?}", buf);
            let mut full = buf.to_vec(); full.extend_from_slice(b"\r\n\r\n");
            assert!(parse_head(&full).is_ok(), "{:?}", buf);
        }
        // Direct scalar comparison on truncated inputs of every length, >=64-byte base.
        let base = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n";
        for len in 64..=base.len() {
            let t = &base[..len];
            let simd = parse_head(t).map(|(h, n)| (h.headers_end as usize, n));
            let scal = scalar_head(t);
            assert_eq!(simd, scal, "trunc {} of base", len);
        }
    }
    #[test]
    fn get_header_checked_empty_name_is_malformed() {
        // An empty-name line is malformed, not a
        // vacuous match to skip. Any query against a head
        // containing one must Err, so Ok(None) keeps meaning
        // "absent and all lines well-formed".
        let buf = b"GET / HTTP/1.1\r\n: v\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert!(matches!(get_header_checked(buf, &h, b"Host"), Err(Error::Invalid)));
        assert!(matches!(get_header_checked(buf, &h, b"Cookie"), Err(Error::Invalid)));
        assert!(matches!(get_header_checked(buf, &h, b""), Err(Error::Invalid)));
        // Raw get_header is unchanged: it still finds Host past
        // the empty-name line (raw None means absent-or-bad).
        assert_eq!(get_header(buf, &h, b"Host").map(|v| &buf[v.off as usize..(v.off + v.len) as usize]), Some(b"a".as_slice()));
    }
    #[test]
    fn get_header_checked_scans_lines_after_match() {
        // checked validates every line: a malformed line after
        // the match is an error. The first match is remembered
        // and returned only if all lines pass.
        for tail in [&b": v\r\n"[..], &b"badline\r\n"[..], &b"\tFold: v\r\n"[..]] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec(); buf.extend_from_slice(tail); buf.extend_from_slice(b"\r\n");
            let (h, _) = parse_head(&buf).unwrap();
            assert!(matches!(get_header_checked(&buf, &h, b"Host"), Err(Error::Invalid)), "{:?}", tail);
            assert!(matches!(get_header_checked(&buf, &h, b"Cookie"), Err(Error::Invalid)), "{:?}", tail);
        }
        // Clean head still returns Some for present, None for absent.
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header_checked(buf, &h, b"Host").unwrap().map(|v| &buf[v.off as usize..(v.off + v.len) as usize]), Some(b"a".as_slice()));
        assert_eq!(get_header_checked(buf, &h, b"Cookie").unwrap(), None);
    }
    #[test]
    fn lazy_truncated_high_byte_path_is_invalid() {
        // Lazy path: same verdict as the span parser. A high byte is
        // invalid truncated or complete; only a clean ASCII
        // prefix is Incomplete.
        assert!(matches!(parse_head(b"GET /caf\xc3"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /\xe2\x82"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /abc"), Err(Error::Incomplete)));
    }
    #[test]
    fn lazy_path_bad_byte_truncated_is_invalid() {
        // Same path desync as the span parser: bad byte, no space before
        // EOF, must be Invalid (scalar verdict), not Incomplete.
        assert!(matches!(parse_head(b"GET /a\x00b"), Err(Error::Invalid)));
        assert!(matches!(parse_head(b"GET /0123456789\x00abc"), Err(Error::Invalid)));
        assert_eq!(scalar_head(b"GET /a\x00b"), Err(Error::Invalid));
        // Clean truncation stays Incomplete.
        assert!(matches!(parse_head(b"GET /coo"), Err(Error::Incomplete)));
    }
    #[test]
    fn get_header_checked_absent_vs_malformed() {
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let (h, _) = parse_head(buf).unwrap();
        assert_eq!(get_header_checked(buf, &h, b"Cookie").unwrap(), None);
        let buf2 = b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\n";
        let (h2, _) = parse_head(buf2).unwrap();
        assert!(matches!(get_header_checked(buf2, &h2, b"Content-Length"), Err(Error::Invalid)));
        assert_eq!(get_header(buf2, &h2, b"Content-Length"), None);
    }
    #[test]
    fn get_header_checked_rejects_rfc9110_non_tchar_names() {
        // Test every non-tchar byte (separators, controls, high bytes) on both
        // short (<32B SWAR) and long (>=32B AVX2) buffers.
        let bad_bytes: &[u8] = &[
            b'(', b')', b'<', b'>', b'@', b',', b';', b'\\', b'"', b'/',
            b'[', b']', b'?', b'=', b'{', b'}', b' ', b'\t', 0x00, 0x1f, 0x7f, 0x80, 0xff,
        ];
        for &bad in bad_bytes {
            // Short buffer (<32B)
            let mut short = b"GET / HTTP/1.1\r\nX".to_vec();
            short.push(bad);
            short.extend_from_slice(b": v\r\n\r\n");
            let (hs, _) = parse_head(&short).unwrap();
            assert!(matches!(get_header_checked(&short, &hs, b"Host"), Err(Error::Invalid)), "short bad byte {:#x}", bad);
            // Long buffer (>=64B, exercises AVX2 path)
            let mut long = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX".to_vec();
            long.push(bad);
            long.extend_from_slice(b"Y: val\r\n\r\n");
            assert!(long.len() >= 64);
            let (hl, _) = parse_head(&long).unwrap();
            assert!(matches!(get_header_checked(&long, &hl, b"Host"), Err(Error::Invalid)), "long bad byte {:#x}", bad);
        }
    }
    #[test]
    fn get_header_and_checked_multi_line_and_long_value_parity() {
        let mut buf = b"GET /search HTTP/1.1\r\nHost: www.example.com\r\n".to_vec();
        buf.extend_from_slice(b"X-Long: ");
        buf.resize(buf.len() + 120, b'v');
        buf.extend_from_slice(b"\r\nX-Target:   found-value \t \r\nX-Last: ok\r\n\r\n");
        let (h, _) = parse_head(&buf).unwrap();
        for (q, expected) in [
            (&b"host"[..], Some(&b"www.example.com"[..])),
            (&b"X-Target"[..], Some(&b"found-value"[..])),
            (&b"x-last"[..], Some(&b"ok"[..])),
            (&b"X-Missing"[..], None),
        ] {
            let r1 = get_header(&buf, &h, q).map(|s| &buf[s.off as usize..(s.off + s.len) as usize]);
            let r2 = get_header_checked(&buf, &h, q).unwrap().map(|s| &buf[s.off as usize..(s.off + s.len) as usize]);
            let r3 = get_header_swar(&buf, h.headers_start as usize, h.headers_end as usize, q).map(|s| &buf[s.off as usize..(s.off + s.len) as usize]);
            let r4 = get_header_checked_swar(&buf, h.headers_start as usize, h.headers_end as usize, q).unwrap().map(|s| &buf[s.off as usize..(s.off + s.len) as usize]);
            assert_eq!(r1, expected, "get_header {:?}", q);
            assert_eq!(r2, expected, "get_header_checked {:?}", q);
            assert_eq!(r3, expected, "get_header_swar {:?}", q);
            assert_eq!(r4, expected, "get_header_checked_swar {:?}", q);
        }
    }
    #[test]
    fn blank_search_all_tiers_match_scalar_at_boundaries() {
        let blanks: &[&[u8]] = &[b"\r\n\r\nBODY", b"\n\nBODY", b"\r\n\nBODY", b"\n\r\nBODY", b"\r\n\r\n"];
        for &tail in blanks {
            for pad in 0..=160 {
                let mut buf = b"GET /x HTTP/1.1\r\nX: ".to_vec();
                buf.resize(buf.len() + pad, b'a');
                buf.extend_from_slice(tail);
                let hs = 17usize;
                let expected = scalar_blank_scan(&buf, hs);
                assert_eq!(blank_search_swar(&buf, hs), expected, "swar pad={} tail={:?}", pad, tail);
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                {
                    if crate::simd::runtime::has_sse42() && buf.len() >= 16 {
                        assert_eq!(unsafe { blank_search_sse42(&buf, hs, buf.len()) }, expected, "sse42 pad={} tail={:?}", pad, tail);
                    }
                    if crate::simd::runtime::has_avx2() && buf.len() >= 32 {
                        assert_eq!(unsafe { blank_search_avx2(&buf, hs, buf.len()) }, expected, "avx2 pad={} tail={:?}", pad, tail);
                    }
                }
                #[cfg(target_arch = "x86_64")]
                {
                    if crate::simd::runtime::has_avx512() && buf.len() >= 64 {
                        assert_eq!(unsafe { blank_search_avx512(&buf, hs, buf.len()) }, expected, "avx512 pad={} tail={:?}", pad, tail);
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    if buf.len() >= 16 {
                        assert_eq!(unsafe { blank_search_neon(&buf, hs, buf.len()) }, expected, "neon pad={} tail={:?}", pad, tail);
                    }
                }
            }
        }
    }

    #[test]
    fn swar_name_eq_ci_unchecked_exhaustive_byte_pairs() {
        // Exhaustively verify all 256x256 byte pairs across swar_eq_ci_u64,
        // swar_eq_ci_u32, and name_eq_ci_unchecked.
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                let expected = [a].eq_ignore_ascii_case(&[b]);
                let wa64 = u64::from_le_bytes([a, b'x', b'x', b'x', b'x', b'x', b'x', a]);
                let wb64 = u64::from_le_bytes([b, b'X', b'x', b'X', b'x', b'X', b'x', b]);
                assert_eq!(swar_eq_ci_u64(wa64, wb64), expected, "u64 a={:#x} b={:#x}", a, b);
                let wa32 = u32::from_le_bytes([a, b'z', b'A', a]);
                let wb32 = u32::from_le_bytes([b, b'Z', b'a', b]);
                assert_eq!(swar_eq_ci_u32(wa32, wb32), expected, "u32 a={:#x} b={:#x}", a, b);
                assert_eq!(name_eq_ci_unchecked(&[a], &[b]), expected, "len1 a={:#x} b={:#x}", a, b);
            }
        }
        // Explicitly verify non-alpha pairs separated by 0x20 never fold.
        assert!(!name_eq_ci_unchecked(b"Content\rLength", b"Content-Length"));
        assert!(!name_eq_ci_unchecked(b"X@Header", b"X`Header"));
        assert!(!name_eq_ci_unchecked(b"X[Header", b"X{Header"));
        assert!(!name_eq_ci_unchecked(b"X_Header", b"X\x7fHeader"));
        // Verify all lengths 1..=24 (covering 1..3, 4..7, 8..15, 16..24 paths).
        let lower = b"abcdefghijklmnopqrstuvwx";
        let upper = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        for len in 1..=lower.len() {
            assert!(name_eq_ci_unchecked(&lower[..len], &upper[..len]), "len={}", len);
            let mut mutated = upper[..len].to_vec();
            mutated[len - 1] ^= 0x01;
            assert!(!name_eq_ci_unchecked(&lower[..len], &mutated), "mutated len={}", len);
        }
    }

    fn assert_get_header_all_tiers(buf: &[u8], head: &LazyHead, name: &[u8], ctx: &str) {
        let hs = head.headers_start as usize;
        let he = head.headers_end as usize;
        let expected = if hs < he && he <= buf.len() {
            get_header_swar(buf, hs, he, name)
        } else {
            None
        };
        assert_eq!(get_header(buf, head, name), expected, "get_header {}", ctx);
        if hs < he && he <= buf.len() && !name.is_empty() && !name_has_forbidden_byte(name) {
            let first = first_line_match_fast(buf, hs, he, name);
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if crate::simd::runtime::has_sse42() && buf.len() >= 16 {
                    let r = first.or_else(|| unsafe { get_header_sse42(buf, hs, he, name) });
                    assert_eq!(r, expected, "sse42 {}", ctx);
                }
                if crate::simd::runtime::has_avx2() && buf.len() >= 32 {
                    let r = first.or_else(|| unsafe { get_header_avx2(buf, hs, he, name) });
                    assert_eq!(r, expected, "avx2 {}", ctx);
                }
            }
            #[cfg(target_arch = "x86_64")]
            {
                if crate::simd::runtime::has_avx512() && buf.len() >= 64 {
                    let r = first.or_else(|| unsafe { get_header_avx512(buf, hs, he, name) });
                    assert_eq!(r, expected, "avx512 {}", ctx);
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                if buf.len() >= 16 {
                    let r = first.or_else(|| unsafe { get_header_neon(buf, hs, he, name) });
                    assert_eq!(r, expected, "neon {}", ctx);
                }
            }
        }
    }

    #[test]
    fn get_header_all_tiers_boundary_and_terminator_parity() {
        let terms: &[&[u8]] = &[b"\r\n", b"\n", b"\r", b"\r\r\n"];
        for &term in terms {
            for pad in 0..=160 {
                let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                buf.resize(buf.len() + pad, b'a');
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"badline-without-colon");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"Content\rLength: 999");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"X-Target:  first-val \t ");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"x-target: second-val");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"-Dash: dash-val");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"Z: single-char");
                buf.extend_from_slice(term);
                let he = buf.len();
                buf.extend_from_slice(b"\r\n");
                let head = LazyHead {
                    method: Span::default(),
                    path: Span::default(),
                    version: 1,
                    headers_start: 16,
                    headers_end: he as u32,
                };
                for q in [
                    &b"Host"[..],
                    &b"host"[..],
                    &b"X-Target"[..],
                    &b"x-target"[..],
                    &b"Content-Length"[..],
                    &b"-Dash"[..],
                    &b"Z"[..],
                    &b"z"[..],
                    &b"X-Missing"[..],
                    &b""[..],
                    &b"X-Target:bad"[..],
                    &b"X-Target\r"[..],
                    &b"X-Target\n"[..],
                ] {
                    assert_get_header_all_tiers(&buf, &head, q, "terminator_parity");
                }
            }
        }
        // Empty header name at line 0 and at a later line across offsets.
        for pad in [0usize, 15, 16, 31, 32, 63, 64, 127, 128] {
            let mut b0 = b"GET / HTTP/1.1\r\n: line0-val\r\nHost: ".to_vec();
            b0.resize(b0.len() + pad, b'x');
            b0.extend_from_slice(b"\r\n\r\n");
            let (h0, _) = parse_head(&b0).unwrap();
            assert_get_header_all_tiers(&b0, &h0, b"", "empty_name_line0");
            assert_get_header_all_tiers(&b0, &h0, b"Host", "host_after_empty_line0");

            let mut b1 = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            b1.resize(b1.len() + pad, b'x');
            b1.extend_from_slice(b"\r\n: later-val\r\n\r\n");
            let (h1, _) = parse_head(&b1).unwrap();
            assert_get_header_all_tiers(&b1, &h1, b"", "empty_name_later");
        }
        // Malformed / truncated LazyHead ranges and no-trailing-CRLF range.
        let sample = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: c=1";
        let head_no_eol = LazyHead { headers_start: 16, headers_end: sample.len() as u32, ..LazyHead::default() };
        assert_get_header_all_tiers(sample, &head_no_eol, b"Cookie", "no_trailing_eol");
        assert_get_header_all_tiers(sample, &head_no_eol, b"Host", "no_trailing_eol_host");
        let head_empty = LazyHead { headers_start: 16, headers_end: 16, ..LazyHead::default() };
        assert_get_header_all_tiers(sample, &head_empty, b"Host", "empty_range");
        let head_inv = LazyHead { headers_start: 20, headers_end: 16, ..LazyHead::default() };
        assert_get_header_all_tiers(sample, &head_inv, b"Host", "hs_gt_he");
        let head_oob = LazyHead { headers_start: 16, headers_end: 999, ..LazyHead::default() };
        assert_get_header_all_tiers(sample, &head_oob, b"Host", "he_gt_len");
    }

    #[test]
    fn get_header_all_tiers_multi_kb_values_parity() {
        // Test 4KB+ header values both on line 0 (first_line_match_fast -> SIMD)
        // and on later lines (get_header_* -> tier SIMD EOL scanner), across
        // varying tail alignments and terminators.
        for &term in &[&b"\r\n"[..], &b"\n"[..], &b"\r"[..]] {
            for &val_len in &[4095usize, 4096, 4097, 4127, 4128, 4159, 4160, 4200] {
                // Case 1: 4KB+ value on the very first header line.
                let mut first_big = b"GET / HTTP/1.1\r\nX-Big:   ".to_vec();
                first_big.resize(first_big.len() + val_len, b'a');
                first_big.extend_from_slice(b" \t ");
                first_big.extend_from_slice(term);
                first_big.extend_from_slice(b"Host: example.com");
                first_big.extend_from_slice(term);
                let he1 = first_big.len();
                first_big.extend_from_slice(b"\r\n");
                let h1 = LazyHead { headers_start: 16, headers_end: he1 as u32, ..LazyHead::default() };
                let s1 = get_header(&first_big, &h1, b"X-Big").unwrap();
                assert_eq!(s1.len as usize, val_len);
                assert_get_header_all_tiers(&first_big, &h1, b"X-Big", "first_line_4kb");
                assert_get_header_all_tiers(&first_big, &h1, b"x-big", "first_line_4kb_ci");
                assert_get_header_all_tiers(&first_big, &h1, b"Host", "after_first_line_4kb");
                assert_get_header_all_tiers(&first_big, &h1, b"Z-Missing", "missing_after_first_4kb");

                // Case 2: 4KB+ value on a later header line, preceded by another long value.
                let mut later_big = b"GET / HTTP/1.1\r\nHost: example.com".to_vec();
                later_big.extend_from_slice(term);
                later_big.extend_from_slice(b"Cookie: ");
                later_big.resize(later_big.len() + 2048, b'z');
                later_big.extend_from_slice(term);
                later_big.extend_from_slice(b"X-Big: \t ");
                later_big.resize(later_big.len() + val_len, b'b');
                later_big.extend_from_slice(b"  ");
                later_big.extend_from_slice(term);
                later_big.extend_from_slice(b"X-After: ok");
                later_big.extend_from_slice(term);
                let he2 = later_big.len();
                later_big.extend_from_slice(b"\r\n");
                let h2 = LazyHead { headers_start: 16, headers_end: he2 as u32, ..LazyHead::default() };
                let s2 = get_header(&later_big, &h2, b"X-Big").unwrap();
                assert_eq!(s2.len as usize, val_len);
                assert_get_header_all_tiers(&later_big, &h2, b"X-Big", "later_line_4kb");
                assert_get_header_all_tiers(&later_big, &h2, b"Cookie", "cookie_2kb");
                assert_get_header_all_tiers(&later_big, &h2, b"X-After", "after_later_4kb");
                assert_get_header_all_tiers(&later_big, &h2, b"Z-Missing", "z_missing_later_4kb");
                assert_get_header_all_tiers(&later_big, &h2, b"!-Missing", "bang_missing_later_4kb");
            }
        }
    }

    #[test]
    fn get_header_all_tiers_shared_prefix_and_short_names_parity() {
        let mut buf = b"GET /api HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        for i in 0..40usize {
            let line = format!("X-Header-{:02}: value-number-{:02}\r\n", i, i);
            buf.extend_from_slice(line.as_bytes());
        }
        buf.extend_from_slice(b"X-Alpha-A: alpha-a\r\n");
        buf.extend_from_slice(b"X-Alpha-B: alpha-b\r\n");
        buf.extend_from_slice(b"A-: two-byte-nonalpha\r\n");
        buf.extend_from_slice(b"Ab: two-byte-alpha\r\n");
        buf.extend_from_slice(b"K: one-byte\r\n");
        buf.extend_from_slice(b"Cookie: session=abc123\r\n\r\n");
        let (head, _) = parse_head(&buf).unwrap();

        for i in 0..40usize {
            let name = format!("X-Header-{:02}", i);
            let lower = format!("x-header-{:02}", i);
            let expected_val = format!("value-number-{:02}", i);
            let span = get_header(&buf, &head, name.as_bytes()).unwrap();
            assert_eq!(&buf[span.off as usize..(span.off + span.len) as usize], expected_val.as_bytes());
            assert_get_header_all_tiers(&buf, &head, name.as_bytes(), "shared_prefix_exact");
            assert_get_header_all_tiers(&buf, &head, lower.as_bytes(), "shared_prefix_ci");
        }
        for q in [
            &b"X-Header-99"[..],
            &b"X-Missing"[..],
            &b"X-Alpha-a"[..],
            &b"X-Alpha-b"[..],
            &b"X-Alpha-c"[..],
            &b"a-"[..],
            &b"A\r"[..],
            &b"aB"[..],
            &b"k"[..],
            &b"Cookie"[..],
            &b"Z-Missing"[..],
        ] {
            assert_get_header_all_tiers(&buf, &head, q, "shared_prefix_extra");
        }
    }

    fn scalar_has_folded_line(buf: &[u8], hs: usize, he: usize) -> bool {
        if hs > he || he > buf.len() { return true; }
        let mut pos = hs;
        while pos < he {
            if buf[pos] == b' ' || buf[pos] == b'\t' { return true; }
            while pos < he && buf[pos] != b'\n' { pos += 1; }
            if pos < he { pos += 1; }
        }
        false
    }

    fn assert_has_folded_all_tiers(buf: &[u8], head: &LazyHead, ctx: &str) {
        let hs = head.headers_start as usize;
        let he = head.headers_end as usize;
        let expected = scalar_has_folded_line(buf, hs, he);
        assert_eq!(has_folded_line(buf, head), expected, "has_folded_line {}", ctx);
        if hs < he && he <= buf.len() {
            assert_eq!(has_folded_line_swar(buf, hs, he), expected, "swar {}", ctx);
            if buf[hs] != b' ' && buf[hs] != b'\t' {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                {
                    if crate::simd::runtime::has_sse42() && buf.len() >= 16 {
                        assert_eq!(unsafe { has_folded_line_sse42(buf, hs, he) }, expected, "sse42 {}", ctx);
                    }
                    if crate::simd::runtime::has_avx2() && buf.len() >= 32 {
                        assert_eq!(unsafe { has_folded_line_avx2(buf, hs, he) }, expected, "avx2 {}", ctx);
                    }
                }
                #[cfg(target_arch = "x86_64")]
                {
                    if crate::simd::runtime::has_avx512() && buf.len() >= 64 {
                        assert_eq!(unsafe { has_folded_line_avx512(buf, hs, he) }, expected, "avx512 {}", ctx);
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    if buf.len() >= 16 {
                        assert_eq!(unsafe { has_folded_line_neon(buf, hs, he) }, expected, "neon {}", ctx);
                    }
                }
            }
        }
    }

    #[test]
    fn has_folded_line_all_tiers_boundary_and_malformed_parity() {
        for pad in 0..=160 {
            // Clean headers (no fold) across every offset 0..=160.
            let mut clean = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            clean.resize(clean.len() + pad, b'a');
            clean.extend_from_slice(b"\r\nX-Next: ok\r\n\r\n");
            let (hc, _) = parse_head(&clean).unwrap();
            assert!(!has_folded_line(&clean, &hc));
            assert_has_folded_all_tiers(&clean, &hc, "clean");

            // Folded with SP or HT at every offset 0..=160.
            for &ws in b" \t" {
                let mut folded = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                folded.resize(folded.len() + pad, b'a');
                folded.extend_from_slice(b"\r\n");
                folded.push(ws);
                folded.extend_from_slice(b"continued\r\n\r\n");
                let (hf, _) = parse_head(&folded).unwrap();
                assert!(has_folded_line(&folded, &hf));
                assert_has_folded_all_tiers(&folded, &hf, "folded");
            }

            // Bare CR followed by SP/HT is NOT a fold in scalar reference.
            let mut bare_cr = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            bare_cr.resize(bare_cr.len() + pad, b'a');
            bare_cr.extend_from_slice(b"\r not-a-fold\r\n\r\n");
            let (hb, _) = parse_head(&bare_cr).unwrap();
            assert!(!has_folded_line(&bare_cr, &hb));
            assert_has_folded_all_tiers(&bare_cr, &hb, "bare_cr_sp");
        }

        // First header line itself starting with SP or HT.
        for &ws in b" \t" {
            let mut buf = b"GET / HTTP/1.1\r\n".to_vec();
            buf.push(ws);
            buf.extend_from_slice(b"Host: example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n");
            let (h, _) = parse_head(&buf).unwrap();
            assert!(has_folded_line(&buf, &h));
            assert_has_folded_all_tiers(&buf, &h, "first_byte_fold");
        }

        // '\n' at he - 1 followed by SP at buf[he] (outside range) must return false.
        let mut edge = b"GET / HTTP/1.1\r\nHost: 0123456789abcdef0123456789abcdef\r\n".to_vec();
        let he = edge.len();
        edge.extend_from_slice(b" body-starts-with-space");
        let head_edge = LazyHead { headers_start: 16, headers_end: he as u32, ..LazyHead::default() };
        assert!(!has_folded_line(&edge, &head_edge));
        assert_has_folded_all_tiers(&edge, &head_edge, "sp_after_he");

        // Empty range, 1-byte range, and malformed LazyHead ranges (hs > he, he > buf.len()).
        let sample = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_has_folded_all_tiers(sample, &LazyHead { headers_start: 16, headers_end: 16, ..LazyHead::default() }, "empty");
        assert_has_folded_all_tiers(sample, &LazyHead { headers_start: 16, headers_end: 17, ..LazyHead::default() }, "one_byte");
        assert!(has_folded_line(sample, &LazyHead { headers_start: 20, headers_end: 16, ..LazyHead::default() }));
        assert!(has_folded_line(sample, &LazyHead { headers_start: 16, headers_end: 999, ..LazyHead::default() }));
        assert!(has_folded_line(sample, &LazyHead { headers_start: 999, headers_end: 999, ..LazyHead::default() }));
    }

    #[test]
    fn parse_head_accepts_small_head_with_large_body_and_rejects_oversized_head() {
        let head_bytes = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2097152\r\n\r\n";
        let mut large_body_buf = Vec::with_capacity(head_bytes.len() + 2 * 1024 * 1024);
        large_body_buf.extend_from_slice(head_bytes);
        large_body_buf.resize(head_bytes.len() + 2 * 1024 * 1024, b'x');

        let (h_large, consumed_large) = parse_head(&large_body_buf).unwrap();
        let (h_small, consumed_small) = parse_head(head_bytes).unwrap();
        assert_eq!(consumed_large, head_bytes.len());
        assert_eq!(consumed_large, consumed_small);
        assert_eq!(h_large, h_small);

        // Head exceeding MAX_TOTAL without a blank line must return Invalid, not Incomplete.
        let mut oversized_head = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
        oversized_head.resize(crate::simd::MAX_TOTAL + 64, b'a');
        assert_eq!(parse_head(&oversized_head), Err(Error::Invalid));

        // Request line itself exceeding MAX_TOTAL without CRLF must also return Invalid.
        let mut oversized_req_line = b"GET /".to_vec();
        oversized_req_line.resize(crate::simd::MAX_TOTAL + 64, b'a');
        assert_eq!(parse_head(&oversized_req_line), Err(Error::Invalid));
    }

    fn assert_get_header_checked_all_tiers(buf: &[u8], head: &LazyHead, name: &[u8], ctx: &str) {
        let hs = head.headers_start as usize;
        let he = head.headers_end as usize;
        let expected = if hs > he || he > buf.len() {
            Err(Error::Invalid)
        } else if hs == he {
            Ok(None)
        } else {
            get_header_checked_swar(buf, hs, he, name)
        };
        assert_eq!(get_header_checked(buf, head, name), expected, "get_header_checked {}", ctx);
        if hs < he && he <= buf.len() {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if crate::simd::runtime::has_sse42() && buf.len() >= 16 {
                    assert_eq!(
                        unsafe { get_header_checked_sse42(buf, hs, he, name) },
                        expected,
                        "sse42 {}",
                        ctx
                    );
                }
                if crate::simd::runtime::has_avx2() && buf.len() >= 32 {
                    assert_eq!(
                        unsafe { get_header_checked_avx2(buf, hs, he, name) },
                        expected,
                        "avx2 {}",
                        ctx
                    );
                }
            }
            #[cfg(target_arch = "x86_64")]
            {
                if crate::simd::runtime::has_avx512() && buf.len() >= 64 {
                    assert_eq!(
                        unsafe { get_header_checked_avx512(buf, hs, he, name) },
                        expected,
                        "avx512 {}",
                        ctx
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                if buf.len() >= 16 {
                    assert_eq!(
                        unsafe { get_header_checked_neon(buf, hs, he, name) },
                        expected,
                        "neon {}",
                        ctx
                    );
                }
            }
        }
    }

    #[test]
    fn get_header_checked_all_tiers_boundary_and_malformed_parity() {
        // 1. Clean headers across padding offsets 0..=160 with both CRLF and LF terminators.
        for &term in &[&b"\r\n"[..], &b"\n"[..]] {
            for pad in 0..=160 {
                let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                buf.resize(buf.len() + pad, b'a');
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"X-Target:  \t first-val \t ");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"x-target: second-val");
                buf.extend_from_slice(term);
                buf.extend_from_slice(b"Z: single");
                buf.extend_from_slice(term);
                let he = buf.len();
                buf.extend_from_slice(b"\r\n");
                let head = LazyHead {
                    headers_start: 16,
                    headers_end: he as u32,
                    ..LazyHead::default()
                };
                for q in [
                    &b"Host"[..],
                    &b"host"[..],
                    &b"X-Target"[..],
                    &b"x-target"[..],
                    &b"Z"[..],
                    &b"z"[..],
                    &b"X-Missing"[..],
                    &b""[..],
                ] {
                    assert_get_header_checked_all_tiers(&buf, &head, q, "clean_pad");
                }
            }
        }

        // 2. Malformed headers BEFORE and AFTER a matching header across padding offsets 0..=160.
        let malformed_lines: &[&[u8]] = &[
            b": empty-name\r\n",
            b"no-colon-line\r\n",
            b" obs-fold-sp: v\r\n",
            b"\tobs-fold-ht: v\r\n",
            b"Space-Before : v\r\n",
            b"Bare-CR: a\rb\r\n",
        ];
        for &bad_line in malformed_lines {
            for pad in [0usize, 1, 7, 15, 16, 31, 32, 47, 48, 63, 64, 95, 127, 128, 160] {
                // Malformed line BEFORE match
                let mut before = b"GET / HTTP/1.1\r\n".to_vec();
                before.extend_from_slice(bad_line);
                before.extend_from_slice(b"Host: ");
                before.resize(before.len() + pad, b'b');
                before.extend_from_slice(b"\r\n\r\n");
                let (hb, _) = parse_head(&before).unwrap();
                assert_eq!(get_header_checked(&before, &hb, b"Host"), Err(Error::Invalid));
                assert_get_header_checked_all_tiers(&before, &hb, b"Host", "malformed_before_match");
                assert_get_header_checked_all_tiers(&before, &hb, b"X-Missing", "malformed_before_miss");

                // Malformed line AFTER match (must not return early on match)
                let mut after = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                after.resize(after.len() + pad, b'c');
                after.extend_from_slice(b"\r\n");
                after.extend_from_slice(bad_line);
                after.extend_from_slice(b"\r\n");
                let (ha, _) = parse_head(&after).unwrap();
                assert_eq!(get_header_checked(&after, &ha, b"Host"), Err(Error::Invalid));
                assert_get_header_checked_all_tiers(&after, &ha, b"Host", "malformed_after_match");
                assert_get_header_checked_all_tiers(&after, &ha, b"X-Missing", "malformed_after_miss");
            }
        }

        // 3. Non-tchar name bytes across short and long buffers.
        let bad_name_bytes: &[u8] = &[
            b'(', b')', b'<', b'>', b'@', b',', b';', b'\\', b'"', b'/',
            b'[', b']', b'?', b'=', b'{', b'}', b' ', b'\t', 0x00, 0x1f, 0x7f, 0x80, 0xff,
        ];
        for &bad in bad_name_bytes {
            for pad in [0usize, 15, 16, 31, 32, 63, 64, 128] {
                let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                buf.resize(buf.len() + pad, b'd');
                buf.extend_from_slice(b"\r\nX");
                buf.push(bad);
                buf.extend_from_slice(b"Y: val\r\n\r\n");
                let (h, _) = parse_head(&buf).unwrap();
                assert_eq!(get_header_checked(&buf, &h, b"Host"), Err(Error::Invalid));
                assert_get_header_checked_all_tiers(&buf, &h, b"Host", "non_tchar_name");
            }
        }

        // 4. Invalid value bytes (controls other than TAB, and DEL) vs allowed TAB & obs-text.
        for &bad_val in &[0x00u8, 0x01, 0x08, 0x0b, 0x0c, 0x1f, 0x7f] {
            for pad in [0usize, 15, 16, 31, 32, 63, 64, 128] {
                let mut buf = b"GET / HTTP/1.1\r\nHost: ok\r\nX-Val: ".to_vec();
                buf.resize(buf.len() + pad, b'e');
                buf.push(bad_val);
                buf.extend_from_slice(b"tail\r\n\r\n");
                let (h, _) = parse_head(&buf).unwrap();
                assert_eq!(get_header_checked(&buf, &h, b"Host"), Err(Error::Invalid));
                assert_get_header_checked_all_tiers(&buf, &h, b"Host", "bad_val_byte");
            }
        }
        for &ok_val in &[b'\t', 0x80u8, 0xffu8] {
            for pad in [0usize, 32, 64, 128] {
                let mut buf = b"GET / HTTP/1.1\r\nHost: ok\r\nX-Val: ".to_vec();
                buf.resize(buf.len() + pad, b'f');
                buf.push(ok_val);
                buf.extend_from_slice(b"tail\r\n\r\n");
                let (h, _) = parse_head(&buf).unwrap();
                assert!(get_header_checked(&buf, &h, b"X-Val").unwrap().is_some());
                assert_get_header_checked_all_tiers(&buf, &h, b"X-Val", "ok_val_byte");
            }
        }

        // 5. he < buf.len() with trailing body bytes (tests fast-skip and tail-load bounding against he).
        for pad in [0usize, 15, 16, 31, 32, 63, 64, 127, 128] {
            // Valid headers followed by malformed/binary trailing body
            let mut valid_with_body = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            valid_with_body.resize(valid_with_body.len() + pad, b'g');
            valid_with_body.extend_from_slice(b"\r\nX-Last: yes\r\n");
            let he = valid_with_body.len();
            valid_with_body.extend_from_slice(b"\r\n\x00\x01BAD_BODY_BYTES_NO_COLON_1234567890123456789012345678901234567890");
            let head = LazyHead { headers_start: 16, headers_end: he as u32, ..LazyHead::default() };
            assert!(get_header_checked(&valid_with_body, &head, b"Host").unwrap().is_some());
            assert_get_header_checked_all_tiers(&valid_with_body, &head, b"Host", "he_lt_len_valid");
            assert_get_header_checked_all_tiers(&valid_with_body, &head, b"X-Last", "he_lt_len_valid_last");

            // Unterminated value at he, followed by CRLF in buf[he..] (must be Invalid, not read past he)
            let mut unterminated = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            unterminated.resize(unterminated.len() + pad, b'h');
            let he_unterm = unterminated.len();
            unterminated.extend_from_slice(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n");
            let head_unterm = LazyHead { headers_start: 16, headers_end: he_unterm as u32, ..LazyHead::default() };
            assert_eq!(get_header_checked(&unterminated, &head_unterm, b"Host"), Err(Error::Invalid));
            assert_get_header_checked_all_tiers(&unterminated, &head_unterm, b"Host", "he_lt_len_unterminated");

            // CR at he - 1 with LF at buf[he] (split CRLF across he must be Invalid)
            let mut split_cr = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            split_cr.resize(split_cr.len() + pad, b'i');
            split_cr.push(b'\r');
            let he_split = split_cr.len();
            split_cr.extend_from_slice(b"\n\r\nBODY_PADDING_0123456789abcdef0123456789abcdef0123456789abcdef");
            let head_split = LazyHead { headers_start: 16, headers_end: he_split as u32, ..LazyHead::default() };
            assert_eq!(get_header_checked(&split_cr, &head_split, b"Host"), Err(Error::Invalid));
            assert_get_header_checked_all_tiers(&split_cr, &head_split, b"Host", "he_lt_len_split_cr");
        }

        // 6. Empty and malformed LazyHead ranges.
        let sample = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_get_header_checked_all_tiers(sample, &LazyHead { headers_start: 16, headers_end: 16, ..LazyHead::default() }, b"Host", "empty_range");
        assert_get_header_checked_all_tiers(sample, &LazyHead { headers_start: 20, headers_end: 16, ..LazyHead::default() }, b"Host", "hs_gt_he");
        assert_get_header_checked_all_tiers(sample, &LazyHead { headers_start: 16, headers_end: 999, ..LazyHead::default() }, b"Host", "he_gt_len");
    }
}
