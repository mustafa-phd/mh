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
//!
//! ```
//! use marbhttp_header::lazy::{get_header_checked, parse_head};
//!
//! let raw = b"GET /ping HTTP/1.1\r\nHost: example.com\r\nX-Trace: 42\r\n\r\n";
//! let (head, consumed) = parse_head(raw).unwrap();
//! assert_eq!((consumed, head.path.as_slice(raw)), (raw.len(), b"/ping".as_slice()));
//! let trace = get_header_checked(raw, &head, b"x-trace").unwrap().unwrap();
//! assert_eq!(trace.as_slice(raw), b"42");
//! ```
use crate::simd::dispatch_simd;
use crate::span::{parse_request_line, Error, Span};
/// The output of `parse_head`: request-line spans plus the header
/// range. Headers are parsed on demand with `get_header`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyHead {
    pub method: Span,
    pub path: Span,
    pub version: u8,
    pub headers_start: u32,
    pub headers_end: u32,
}

/// Borrow-free SWAR zero-byte detector: sets bit 7 of each lane equal to `0x00`.
#[inline(always)]
fn swar_zero_mask(x: u64) -> u64 {
    x.wrapping_sub(0x0101_0101_0101_0101u64) & !x & 0x8080_8080_8080_8080u64
}

/// Borrow-free SWAR CR/LF detector: sets bit 7 of each lane equal to `\r` or `\n`.
#[inline(always)]
fn swar_eol_mask(chunk: u64) -> u64 {
    swar_zero_mask(chunk ^ 0x0d0d_0d0d_0d0d_0d0du64)
        | swar_zero_mask(chunk ^ 0x0a0a_0a0a_0a0a_0a0au64)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! blank_search_tail_loop {
    ($width:literal, $step:literal, $ty:ty, $mask_clip:expr, $bp:ident, $total:expr, |$at:ident| $load_cr_lf:expr) => {
        while $bp + 1 < $total {
            let actual_bp = if $bp + $width <= $total { $bp } else { $total - $width };
            let is_last = actual_bp + $width >= $total;
            let $at = actual_bp;
            let (crm, lfm): ($ty, $ty) = $load_cr_lf;
            let mut blank: $ty = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & $mask_clip;
            if is_last {
                let skip = ($bp + 1) - actual_bp;
                if skip >= $width {
                    break;
                }
                blank &= !(((1 as $ty) << skip) - 1);
            } else {
                blank &= ((1 as $ty) << ($width - 1)) - 1;
            }
            if blank != 0 {
                return Some(actual_bp + blank.trailing_zeros() as usize);
            }
            if is_last {
                break;
            }
            $bp += $step;
        }
    };
}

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
#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn blank_search_avx512(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    use core::arch::x86_64::*;
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let ptr = buf.as_ptr();
    let mut bp = headers_start - 1;
    blank_search_tail_loop!(64, 62, u64, u64::MAX, bp, total, |at| {
        let dat = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) };
        (_mm512_cmpeq_epu8_mask(dat, cr_vec), _mm512_cmpeq_epu8_mask(dat, lf_vec))
    });
    None
}
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
unsafe fn blank_search_avx2(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (cr_vec, lf_vec) = (_mm256_set1_epi8(b'\r' as i8), _mm256_set1_epi8(b'\n' as i8));
    let (ptr, mut bp) = (buf.as_ptr(), headers_start - 1);
    // 64-byte (2x AVX2) main loop.
    while bp + 64 <= total {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let crm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, cr_vec)) as u32 as u64)
            | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, cr_vec)) as u32 as u64) << 32);
        let lfm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf_vec)) as u32 as u64)
            | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf_vec)) as u32 as u64) << 32);
        let blank = (lfm << 1) & (lfm | (crm & (lfm >> 1)));
        if blank != 0 {
            return Some(bp + blank.trailing_zeros() as usize);
        }
        bp += 62;
    }
    // 32-byte blocks + overlapping tail at total - 32.
    blank_search_tail_loop!(32, 30, u32, u32::MAX, bp, total, |at| {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) };
        (
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, cr_vec)) as u32,
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32,
        )
    });
    None
}
// SAFETY: caller must have checked has_sse42(), total >= 16,
// and 1 <= headers_start <= total with buf[headers_start - 1] == b'\n'.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn blank_search_sse42(buf: &[u8], headers_start: usize, total: usize) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (cr_vec, lf_vec) = (_mm_set1_epi8(b'\r' as i8), _mm_set1_epi8(b'\n' as i8));
    let (ptr, mut bp) = (buf.as_ptr(), headers_start - 1);
    blank_search_tail_loop!(16, 14, u32, 0xFFFFu32, bp, total, |at| {
        let dat = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) };
        (
            (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, cr_vec)) as u32) & 0xFFFF,
            (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec)) as u32) & 0xFFFF,
        )
    });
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
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' {
            return Some(j);
        }
        if buf[j] == b'\n' {
            return Some(j);
        }
        while j + 16 <= total {
            let dat = unsafe { vld1q_u8(ptr.add(j)) };
            if vmaxvq_u8(vceqq_u8(dat, lf_vec)) == 0 {
                j += 16;
                continue;
            }
            break;
        }
        while j < total && buf[j] != b'\n' {
            j += 1;
        }
        if j < total {
            j += 1;
        }
    }
    None
}
#[inline]
fn blank_search_swar(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' {
            return Some(j);
        }
        if buf[j] == b'\n' {
            return Some(j);
        }
        while j + 8 <= total {
            let chunk = u64::from_le_bytes(buf[j..j + 8].try_into().unwrap());
            let has = swar_zero_mask(chunk ^ 0x0a0a_0a0a_0a0a_0a0au64);
            if has != 0 {
                j += (has.trailing_zeros() as usize) / 8;
                break;
            }
            j += 8;
        }
        while j < total && buf[j] != b'\n' {
            j += 1;
        }
        if j < total {
            j += 1;
        }
    }
    None
}
#[cfg(any(test, debug_assertions))]
fn scalar_blank_scan(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let mut j = headers_start;
    while j < total {
        if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' {
            return Some(j);
        }
        if buf[j] == b'\n' {
            return Some(j);
        }
        while j < total && buf[j] != b'\n' {
            j += 1;
        }
        if j < total {
            j += 1;
        }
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
    if headers_start < total && unsafe { *head.get_unchecked(headers_start) } == b'\n' {
        end = Some(headers_start);
    }
    if end.is_none()
        && headers_start + 1 < total
        && unsafe { *head.get_unchecked(headers_start) } == b'\r'
        && unsafe { *head.get_unchecked(headers_start + 1) } == b'\n'
    {
        end = Some(headers_start);
    }
    let mut used_simd = false;
    if end.is_none() {
        dispatch_simd!(
            total,
            avx512: {
                used_simd = true;
                end = unsafe { blank_search_avx512(head, headers_start, total) };
            },
            avx2: {
                used_simd = true;
                end = unsafe { blank_search_avx2(head, headers_start, total) };
            },
            sse42: {
                used_simd = true;
                end = unsafe { blank_search_sse42(head, headers_start, total) };
            },
            neon: {
                used_simd = true;
                end = unsafe { blank_search_neon(head, headers_start, total) };
            },
        );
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
    let consumed =
        if e + 1 < total && head[e] == b'\r' && head[e + 1] == b'\n' { e + 2 } else { e + 1 };
    Ok((
        LazyHead {
            method,
            path,
            version,
            headers_start: headers_start as u32,
            headers_end: e as u32,
        },
        consumed,
    ))
}
// SAFETY: caller must have checked NEON availability and passed a valid
// 16-byte compare result mask (each lane 0x00 or 0xFF) plus bit_mask =
// [1,2,4,8,16,32,64,128, 1,2,4,8,16,32,64,128].
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask(
    v: core::arch::aarch64::uint8x16_t,
    bit_mask: core::arch::aarch64::uint8x16_t,
) -> u16 {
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! has_folded_line_loop {
    ($width:literal, $ty:ty, $bp:ident, $prev_lf:ident, $hs:expr, $he:expr, $total:expr, |$at:ident| $load:expr) => {{
        while $bp + $width <= $he {
            let $at = $bp;
            let (lfm, wsm): ($ty, $ty) = $load;
            if (((lfm << 1) | $prev_lf) & wsm) != 0 {
                return true;
            }
            $prev_lf = lfm >> ($width - 1);
            $bp += $width;
        }
        if $bp < $he {
            folded_line_tail!($width, $ty, $bp, $hs, $he, $total, $prev_lf, |$at| $load);
        }
    }};
}

// SAFETY: caller must have checked has_avx512(), hs < he <= buf.len(),
// buf.len() >= 64, and already checked buf[hs] for SP/HT.
#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn has_folded_line_avx512(buf: &[u8], hs: usize, he: usize) -> bool {
    use core::arch::x86_64::*;
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let (lf_vec, sp_vec, ht_vec) = (
        _mm512_set1_epi8(b'\n' as i8),
        _mm512_set1_epi8(b' ' as i8),
        _mm512_set1_epi8(b'\t' as i8),
    );
    let (mut bp, mut prev_lf) = (hs, 0u64);
    has_folded_line_loop!(64, u64, bp, prev_lf, hs, he, total, |at| {
        let dat = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) };
        (
            _mm512_cmpeq_epu8_mask(dat, lf_vec),
            _mm512_cmpeq_epu8_mask(dat, sp_vec) | _mm512_cmpeq_epu8_mask(dat, ht_vec),
        )
    });
    false
}

// SAFETY: caller must have checked has_avx2(), hs < he <= buf.len(),
// buf.len() >= 32, and already checked buf[hs] for SP/HT.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
unsafe fn has_folded_line_avx2(buf: &[u8], hs: usize, he: usize) -> bool {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let (lf_vec, sp_vec, ht_vec) = (
        _mm256_set1_epi8(b'\n' as i8),
        _mm256_set1_epi8(b' ' as i8),
        _mm256_set1_epi8(b'\t' as i8),
    );
    let (mut bp, mut prev_lf) = (hs, 0u64);
    while bp + 64 <= he {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let lfm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf_vec)) as u32 as u64)
            | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf_vec)) as u32 as u64) << 32);
        let wsm = (_mm256_movemask_epi8(_mm256_or_si256(
            _mm256_cmpeq_epi8(d0, sp_vec),
            _mm256_cmpeq_epi8(d0, ht_vec),
        )) as u32 as u64)
            | ((_mm256_movemask_epi8(_mm256_or_si256(
                _mm256_cmpeq_epi8(d1, sp_vec),
                _mm256_cmpeq_epi8(d1, ht_vec),
            )) as u32 as u64)
                << 32);
        if (((lfm << 1) | prev_lf) & wsm) != 0 {
            return true;
        }
        prev_lf = lfm >> 63;
        bp += 64;
    }
    let mut prev_lf32 = prev_lf as u32;
    has_folded_line_loop!(32, u32, bp, prev_lf32, hs, he, total, |at| {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) };
        (
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, lf_vec)) as u32,
            _mm256_movemask_epi8(_mm256_or_si256(
                _mm256_cmpeq_epi8(dat, sp_vec),
                _mm256_cmpeq_epi8(dat, ht_vec),
            )) as u32,
        )
    });
    false
}

// SAFETY: caller must have checked has_sse42(), hs < he <= buf.len(),
// buf.len() >= 16, and already checked buf[hs] for SP/HT.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn has_folded_line_sse42(buf: &[u8], hs: usize, he: usize) -> bool {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let (lf_vec, sp_vec, ht_vec) =
        (_mm_set1_epi8(b'\n' as i8), _mm_set1_epi8(b' ' as i8), _mm_set1_epi8(b'\t' as i8));
    let (mut bp, mut prev_lf) = (hs, 0u16);
    has_folded_line_loop!(16, u16, bp, prev_lf, hs, he, total, |at| {
        let dat = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) };
        (
            _mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec)) as u16,
            _mm_movemask_epi8(_mm_or_si128(
                _mm_cmpeq_epi8(dat, sp_vec),
                _mm_cmpeq_epi8(dat, ht_vec),
            )) as u16,
        )
    });
    false
}

// SAFETY: caller must be on aarch64 with NEON, hs < he <= buf.len(),
// buf.len() >= 16, and already checked buf[hs] for SP/HT.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn has_folded_line_neon(buf: &[u8], hs: usize, he: usize) -> bool {
    use core::arch::aarch64::*;
    const BIT_MASK: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let bit_mask = unsafe { vld1q_u8(BIT_MASK.as_ptr()) };
    let (lf_vec, sp_vec, ht_vec) = (vdupq_n_u8(b'\n'), vdupq_n_u8(b' '), vdupq_n_u8(b'\t'));
    let (mut bp, mut prev_lf) = (hs, 0u16);
    has_folded_line_loop!(16, u16, bp, prev_lf, hs, he, total, |at| {
        let dat = unsafe { vld1q_u8(ptr.add(at)) };
        (unsafe { neon_movemask(vceqq_u8(dat, lf_vec), bit_mask) }, unsafe {
            neon_movemask(vorrq_u8(vceqq_u8(dat, sp_vec), vceqq_u8(dat, ht_vec)), bit_mask)
        })
    });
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
        let mut has = swar_zero_mask(chunk ^ 0x0a0a_0a0a_0a0a_0a0au64);
        while has != 0 {
            let nl = pos + (has.trailing_zeros() as usize) / 8;
            // SAFETY: nl + 1 < he <= buf.len().
            if nl + 1 < he && matches!(unsafe { *ptr.add(nl + 1) }, b' ' | b'\t') {
                return true;
            }
            has &= has - 1;
        }
        pos += 8;
    }
    while pos < he {
        // SAFETY: pos < he <= buf.len().
        if unsafe { *ptr.add(pos) } == b'\n'
            && pos + 1 < he
            && matches!(unsafe { *ptr.add(pos + 1) }, b' ' | b'\t')
        {
            return true;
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
    if hs > he || he > buf.len() {
        return true;
    }
    if hs == he {
        return false;
    }
    // SAFETY: hs < he <= buf.len().
    let b0 = unsafe { *buf.get_unchecked(hs) };
    if b0 == b' ' || b0 == b'\t' {
        return true;
    }
    if he - hs == 1 {
        return false;
    }
    dispatch_simd!(
        buf.len(),
        avx512: return unsafe { has_folded_line_avx512(buf, hs, he) },
        avx2: return unsafe { has_folded_line_avx2(buf, hs, he) },
        sse42: return unsafe { has_folded_line_sse42(buf, hs, he) },
        neon: return unsafe { has_folded_line_neon(buf, hs, he) },
    );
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
fn has_forbidden_u64(w: u64) -> bool {
    let x1 = w ^ 0x3a3a_3a3a_3a3a_3a3au64; // ':'
    let x2 = w ^ 0x0d0d_0d0d_0d0d_0d0du64; // '\r'
    let x3 = w ^ 0x0a0a_0a0a_0a0a_0a0au64; // '\n'
    (((x1.wrapping_sub(0x0101_0101_0101_0101u64) & !x1)
        | (x2.wrapping_sub(0x0101_0101_0101_0101u64) & !x2)
        | (x3.wrapping_sub(0x0101_0101_0101_0101u64) & !x3))
        & 0x8080_8080_8080_8080u64)
        != 0
}

#[inline(always)]
fn has_forbidden_u32(w: u32) -> bool {
    let x1 = w ^ 0x3a3a_3a3au32; // ':'
    let x2 = w ^ 0x0d0d_0d0du32; // '\r'
    let x3 = w ^ 0x0a0a_0a0au32; // '\n'
    (((x1.wrapping_sub(0x0101_0101u32) & !x1)
        | (x2.wrapping_sub(0x0101_0101u32) & !x2)
        | (x3.wrapping_sub(0x0101_0101u32) & !x3))
        & 0x8080_8080u32)
        != 0
}

/// SWAR ASCII case-insensitive equality (`hay.len() == name.len()`).
/// Folds ONLY ASCII `A-Z`/`a-z`. When `CHECK_FORBIDDEN` is true, rejects
/// `name` containing `:`, `\r`, or `\n`.
#[inline(always)]
fn name_eq_ci_impl<const CHECK_FORBIDDEN: bool>(hay: &[u8], name: &[u8]) -> bool {
    let len = name.len();
    let hp = hay.as_ptr();
    let np = name.as_ptr();
    if len >= 8 {
        let mut i = 0usize;
        while i + 8 <= len {
            // SAFETY: i + 8 <= len == hay.len() == name.len().
            let wa = unsafe { core::ptr::read_unaligned(hp.add(i) as *const u64) };
            // SAFETY: i + 8 <= len == name.len().
            let wb = unsafe { core::ptr::read_unaligned(np.add(i) as *const u64) };
            if (CHECK_FORBIDDEN && has_forbidden_u64(wb)) || !swar_eq_ci_u64(wa, wb) {
                return false;
            }
            i += 8;
        }
        if i < len {
            let tail = len - 8;
            // SAFETY: tail + 8 == len == hay.len() == name.len().
            let wa = unsafe { core::ptr::read_unaligned(hp.add(tail) as *const u64) };
            // SAFETY: tail + 8 == len == name.len().
            let wb = unsafe { core::ptr::read_unaligned(np.add(tail) as *const u64) };
            return (!CHECK_FORBIDDEN || !has_forbidden_u64(wb)) && swar_eq_ci_u64(wa, wb);
        }
        return true;
    }
    if len >= 4 {
        // SAFETY: 4 <= len == hay.len() == name.len().
        let wa0 = unsafe { core::ptr::read_unaligned(hp as *const u32) };
        // SAFETY: 4 <= len == name.len().
        let wb0 = unsafe { core::ptr::read_unaligned(np as *const u32) };
        if (CHECK_FORBIDDEN && has_forbidden_u32(wb0)) || !swar_eq_ci_u32(wa0, wb0) {
            return false;
        }
        if len > 4 {
            let tail = len - 4;
            // SAFETY: tail + 4 == len == hay.len() == name.len().
            let wa1 = unsafe { core::ptr::read_unaligned(hp.add(tail) as *const u32) };
            // SAFETY: tail + 4 == len == name.len().
            let wb1 = unsafe { core::ptr::read_unaligned(np.add(tail) as *const u32) };
            return (!CHECK_FORBIDDEN || !has_forbidden_u32(wb1)) && swar_eq_ci_u32(wa1, wb1);
        }
        return true;
    }
    let mut i = 0usize;
    while i < len {
        // SAFETY: i < len == name.len().
        let b = unsafe { *np.add(i) };
        if CHECK_FORBIDDEN && (b == b':' || b == b'\r' || b == b'\n') {
            return false;
        }
        // SAFETY: i < len == hay.len().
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

#[inline(always)]
fn name_eq_ci_safe(hay: &[u8], name: &[u8]) -> bool {
    name_eq_ci_impl::<true>(hay, name)
}

/// Defines SWAR ASCII case-insensitive equality that folds ONLY `A-Z`/`a-z`.
/// Non-alphabetic bytes (such as `\r` 0x0D vs `-` 0x2D) are never folded.
macro_rules! define_swar_eq_ci {
    ($fn_name:ident, $ty:ty, $c20:literal, $c7f:literal, $c1f:literal, $c05:literal, $c80:literal) => {
        #[inline(always)]
        fn $fn_name(wa: $ty, wb: $ty) -> bool {
            let diff = wa ^ wb;
            if diff == 0 {
                return true;
            }
            if (diff & !$c20) != 0 {
                return false;
            }
            let lc = wa | $c20;
            let lo = lc & $c7f;
            let is_alpha = (!lc) & (lo + $c1f) & !(lo + $c05) & $c80;
            ((diff << 2) & !is_alpha) == 0
        }
    };
}

define_swar_eq_ci!(
    swar_eq_ci_u64,
    u64,
    0x2020_2020_2020_2020u64,
    0x7f7f_7f7f_7f7f_7f7fu64,
    0x1f1f_1f1f_1f1f_1f1fu64,
    0x0505_0505_0505_0505u64,
    0x8080_8080_8080_8080u64
);
define_swar_eq_ci!(
    swar_eq_ci_u32,
    u32,
    0x2020_2020u32,
    0x7f7f_7f7fu32,
    0x1f1f_1f1fu32,
    0x0505_0505u32,
    0x8080_8080u32
);

/// SWAR ASCII case-insensitive equality for pre-validated header names
/// (caller guarantees `hay.len() == name.len()`). Folds ONLY ASCII `A-Z`/`a-z`.
#[inline(always)]
pub(crate) fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool {
    name_eq_ci_impl::<false>(hay, name)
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
        let has = swar_eol_mask(chunk);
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

#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! find_eol_unrolled {
    ($w:literal, $w2:literal, $ptr:expr, $start:expr, $he:expr, load_eol: |$at:ident| $load:expr, movemask: |$v:ident| $mm:expr, or_vec: |$a:ident, $b:ident| $or:expr $(,)?) => {{
        let mut p = $start;
        if p + $w <= $he {
            let $at = p;
            let $v = $load;
            let m = ($mm) as u32;
            if m != 0 {
                return p + m.trailing_zeros() as usize;
            }
            p += $w;
        }
        while p + $w2 <= $he {
            let $at = p;
            let e0 = $load;
            let $at = p + $w;
            let e1 = $load;
            let ($a, $b) = (e0, e1);
            let $v = $or;
            if ($mm) != 0 {
                let $v = e0;
                let m0 = ($mm) as u32;
                if m0 != 0 {
                    return p + m0.trailing_zeros() as usize;
                }
                let $v = e1;
                return p + $w + (($mm) as u32).trailing_zeros() as usize;
            }
            p += $w2;
        }
        if p + $w <= $he {
            let $at = p;
            let $v = $load;
            let m = ($mm) as u32;
            if m != 0 {
                return p + m.trailing_zeros() as usize;
            }
            p += $w;
        }
        unsafe { find_eol_swar($ptr, p, $he) }
    }};
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn find_eol_avx2(ptr: *const u8, start: usize, he: usize) -> usize {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (cr_vec, lf_vec) = (_mm256_set1_epi8(b'\r' as i8), _mm256_set1_epi8(b'\n' as i8));
    find_eol_unrolled!(32, 64, ptr, start, he,
        load_eol: |at| { let d = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) }; _mm256_or_si256(_mm256_cmpeq_epi8(d, cr_vec), _mm256_cmpeq_epi8(d, lf_vec)) },
        movemask: |v| _mm256_movemask_epi8(v),
        or_vec: |a, b| _mm256_or_si256(a, b))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn find_eol_sse42(ptr: *const u8, start: usize, he: usize) -> usize {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let (cr_vec, lf_vec) = (_mm_set1_epi8(b'\r' as i8), _mm_set1_epi8(b'\n' as i8));
    find_eol_unrolled!(16, 32, ptr, start, he,
        load_eol: |at| { let d = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }; _mm_or_si128(_mm_cmpeq_epi8(d, cr_vec), _mm_cmpeq_epi8(d, lf_vec)) },
        movemask: |v| _mm_movemask_epi8(v),
        or_vec: |a, b| _mm_or_si128(a, b))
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

#[inline(never)]
unsafe fn find_eol_simd(ptr: *const u8, start: usize, he: usize) -> usize {
    let rem = he - start;
    dispatch_simd!(
        rem,
        avx512: return unsafe { find_eol_avx512(ptr, start, he) },
        avx2: return unsafe { find_eol_avx2(ptr, start, he) },
        sse42: return unsafe { find_eol_sse42(ptr, start, he) },
        neon: return unsafe { find_eol_neon(ptr, start, he) },
    );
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
    let swar_end = if he - vs > 32 { vs + 32 } else { he };
    let mut line_end = unsafe { find_eol_swar(ptr, vs, swar_end) };
    if line_end == swar_end && swar_end < he {
        if line_end + 16 <= he {
            line_end = unsafe { find_eol_simd(ptr, line_end, he) };
        } else {
            line_end = unsafe { find_eol_swar(ptr, line_end, he) };
        }
    }
    unsafe { finish_value_span(ptr, vs, line_end) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! check_candidates {
    ($ptr:expr, $base:expr, $cand:expr, $nlen:expr, $he:expr, $name:expr, $last_fold:expr, $last_target:expr, $find_eol:ident) => {{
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
                let vs = unsafe { trim_leading_ows($ptr, pos + $nlen + 1, $he) };
                let line_end = unsafe { $find_eol($ptr, vs, $he) };
                return Some(unsafe { finish_value_span($ptr, vs, line_end) });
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn fold_byte(b: u8) -> (u8, u8) {
    if b.is_ascii_alphabetic() {
        (0x20u8, b | 0x20)
    } else {
        (0x00u8, b)
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! get_header_tail_check {
    (
        $width:literal,
        $ty:ty,
        $ptr:expr,
        $bp:expr,
        $hs:expr,
        $he:expr,
        $total:expr,
        load: |$at:ident| $load:expr,
        fm: |$dat_fm:ident| $fm:expr,
        eolm: |$dat_eol:ident| $eolm:expr,
        on_cand: |$base:ident, $cand:ident| $on_cand:expr $(,)?
    ) => {
        if $bp < $he {
            let (actual_bp, valid_mask) = header_tail_window!($width, $ty, $bp, $hs, $he, $total);
            let $at = actual_bp;
            let dat = $load;
            let $dat_fm = dat;
            let fm: $ty = ($fm) & valid_mask;
            if fm != 0 {
                let $dat_eol = dat;
                let eolm: $ty = $eolm;
                let prev_eol: $ty = if actual_bp > $hs {
                    let pb = unsafe { *$ptr.add(actual_bp - 1) };
                    (pb == b'\n' || pb == b'\r') as $ty
                } else {
                    0 as $ty
                };
                let $cand = ((eolm << 1) | prev_eol) & fm;
                if $cand != 0 {
                    let $base = actual_bp;
                    $on_cand;
                }
            }
        }
    };
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! get_header_simd_body {
    (
        $width:literal,
        $ty:ty,
        $ptr:expr,
        $hs:expr,
        $he:expr,
        $total:expr,
        $nlen:expr,
        $name:expr,
        $last_fold:expr,
        $last_target:expr,
        $find_eol:ident,
        load: |$at:ident| $load:expr,
        main_fm: |$dat_mfm:ident| $main_fm:expr,
        tail_fm: |$dat_tfm:ident| $tail_fm:expr,
        eolm: |$dat_eol:ident| $eolm:expr $(,)?
    ) => {{
        let mut bp = $hs;
        while bp + $width <= $he {
            let $at = bp;
            let dat = $load;
            let $dat_mfm = dat;
            let fm: $ty = $main_fm;
            if fm != 0 {
                let $dat_eol = dat;
                let eolm: $ty = $eolm;
                let prev_eol: $ty = if bp > $hs {
                    let pb = unsafe { *$ptr.add(bp - 1) };
                    (pb == b'\n' || pb == b'\r') as $ty
                } else {
                    0 as $ty
                };
                let cand = ((eolm << 1) | prev_eol) & fm;
                if cand != 0 {
                    check_candidates!($ptr, bp, cand, $nlen, $he, $name, $last_fold, $last_target, $find_eol);
                }
            }
            bp += $width;
        }
        get_header_tail_check!(
            $width,
            $ty,
            $ptr,
            bp,
            $hs,
            $he,
            $total,
            load: |$at| $load,
            fm: |$dat_tfm| $tail_fm,
            eolm: |$dat_eol| $eolm,
            on_cand: |base, cand| {
                check_candidates!($ptr, base, cand, $nlen, $he, $name, $last_fold, $last_target, $find_eol);
            },
        );
        None
    }};
}

// SAFETY: caller must have checked has_avx512(), hs < he <= buf.len(),
// buf.len() >= 64, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
// Note on line-start mask: a line start is ((lfm << 1) | ((crm << 1) & !lfm))
// with cross-block carry. Since `name` contains no '\n', `fm & lfm == 0`, so
// intersecting with `fm` simplifies identically to `((eolm << 1) | prev_eol) & fm`
// where `eolm = lfm | crm`.
#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn get_header_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let (fold_mask, target) = fold_byte(unsafe { *name.get_unchecked(0) });
    let (last_fold, last_target) = fold_byte(unsafe { *name.get_unchecked(nlen - 1) });
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let fold_vec = _mm512_set1_epi8(fold_mask as i8);
    let target_vec = _mm512_set1_epi8(target as i8);
    get_header_simd_body!(
        64, u64, ptr, hs, he, total, nlen, name, last_fold, last_target, find_eol_avx512,
        load: |at| unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) },
        main_fm: |dat| _mm512_cmpeq_epu8_mask(_mm512_or_si512(dat, fold_vec), target_vec),
        tail_fm: |dat| _mm512_cmpeq_epu8_mask(_mm512_or_si512(dat, fold_vec), target_vec),
        eolm: |dat| _mm512_cmpeq_epu8_mask(dat, lf_vec) | _mm512_cmpeq_epu8_mask(dat, cr_vec),
    )
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[cold]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn extract_value_avx2(ptr: *const u8, val_start: usize, he: usize) -> Option<Span> {
    let vs = unsafe { trim_leading_ows(ptr, val_start, he) };
    let line_end = unsafe { find_eol_avx2(ptr, vs, he) };
    Some(unsafe { finish_value_span(ptr, vs, line_end) })
}

// SAFETY: caller must have checked has_avx2(), hs < he <= buf.len(),
// buf.len() >= 32, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
unsafe fn get_header_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let (fold_mask, target) = fold_byte(unsafe { *name.get_unchecked(0) });
    let (fold1_mask, target1) =
        fold_byte(if nlen >= 2 { unsafe { *name.get_unchecked(1) } } else { b':' });
    let (last_fold, last_target) = fold_byte(unsafe { *name.get_unchecked(nlen - 1) });
    let cr_vec = _mm256_set1_epi8(b'\r' as i8);
    let lf_vec = _mm256_set1_epi8(b'\n' as i8);
    let fold_vec = _mm256_set1_epi8(fold_mask as i8);
    let target_vec = _mm256_set1_epi8(target as i8);
    let fold1_vec = _mm256_set1_epi8(fold1_mask as i8);
    let target1_vec = _mm256_set1_epi8(target1 as i8);
    macro_rules! check_avx2_cand {
        ($base:expr, $cand:expr) => {{
            let mut c = $cand;
            while c != 0 {
                let bit = c.trailing_zeros() as usize;
                c &= c - 1;
                let pos = $base + bit;
                if pos + nlen < he
                    && unsafe { *ptr.add(pos + nlen) } == b':'
                    && (unsafe { *ptr.add(pos + nlen - 1) } | last_fold) == last_target
                    && (nlen <= 2
                        || name_eq_ci_unchecked(
                            unsafe { core::slice::from_raw_parts(ptr.add(pos), nlen) },
                            name,
                        ))
                {
                    return unsafe { extract_value_avx2(ptr, pos + nlen + 1, he) };
                }
            }
        }};
    }
    let mut bp = hs;
    let mut prev_eol = 0u64;
    // 64-byte (2x AVX2) main loop with register-carried prev_eol, EOL-aware
    // line-start filtering, 2-byte pre-filtering, inline candidate rejection,
    // and terminal cold value extraction (zero YMM spills / vzeroupper on misses).
    while bp + 64 <= he {
        let d0 = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let d1 = unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) };
        let eol0 = _mm256_movemask_epi8(_mm256_or_si256(
            _mm256_cmpeq_epi8(d0, lf_vec),
            _mm256_cmpeq_epi8(d0, cr_vec),
        )) as u32 as u64;
        let eol1 = _mm256_movemask_epi8(_mm256_or_si256(
            _mm256_cmpeq_epi8(d1, lf_vec),
            _mm256_cmpeq_epi8(d1, cr_vec),
        )) as u32 as u64;
        let eolm = eol0 | (eol1 << 32);
        let line_starts = (eolm << 1) | prev_eol;
        prev_eol = eolm >> 63;
        let fm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(d0, fold_vec), target_vec))
            as u32 as u64;
        let fm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(d1, fold_vec), target_vec))
            as u32 as u64;
        let mut cand = line_starts & (fm0 | (fm1 << 32));
        if cand != 0 {
            let s0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
                _mm256_or_si256(d0, fold1_vec),
                target1_vec,
            )) as u32 as u64;
            let s1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
                _mm256_or_si256(d1, fold1_vec),
                target1_vec,
            )) as u32 as u64;
            cand &= ((s0 | (s1 << 32)) >> 1) | (1u64 << 63);
            if cand != 0 {
                check_avx2_cand!(bp, cand);
            }
        }
        bp += 64;
    }
    if bp + 32 <= he {
        let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
        let eolm = _mm256_movemask_epi8(_mm256_or_si256(
            _mm256_cmpeq_epi8(dat, lf_vec),
            _mm256_cmpeq_epi8(dat, cr_vec),
        )) as u32;
        let line_starts = (eolm << 1) | (prev_eol as u32);
        let fm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(dat, fold_vec), target_vec))
            as u32;
        let mut cand = line_starts & fm;
        if cand != 0 {
            let sm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
                _mm256_or_si256(dat, fold1_vec),
                target1_vec,
            )) as u32;
            cand &= (sm >> 1) | (1u32 << 31);
            if cand != 0 {
                check_avx2_cand!(bp, cand);
            }
        }
        bp += 32;
    }
    get_header_tail_check!(
        32, u32, ptr, bp, hs, he, total,
        load: |at| unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) },
        fm: |dat| _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(dat, fold_vec), target_vec)) as u32,
        eolm: |dat| _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(dat, lf_vec), _mm256_cmpeq_epi8(dat, cr_vec))) as u32,
        on_cand: |base, cand| {
            check_avx2_cand!(base, cand);
        },
    );
    None
}

// SAFETY: caller must have checked has_sse42(), hs < he <= buf.len(),
// buf.len() >= 16, !name.is_empty(), and !name_has_forbidden_byte(name).
// Assumes line 0 (at hs) was already checked by first_line_match_fast.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn get_header_sse42(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let (fold_mask, target) = fold_byte(unsafe { *name.get_unchecked(0) });
    let (last_fold, last_target) = fold_byte(unsafe { *name.get_unchecked(nlen - 1) });
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let fold_vec = _mm_set1_epi8(fold_mask as i8);
    let target_vec = _mm_set1_epi8(target as i8);
    get_header_simd_body!(
        16, u16, ptr, hs, he, total, nlen, name, last_fold, last_target, find_eol_sse42,
        load: |at| unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) },
        main_fm: |dat| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(dat, fold_vec), target_vec)) as u16,
        tail_fm: |dat| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(dat, fold_vec), target_vec)) as u16,
        eolm: |dat| _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(dat, lf_vec), _mm_cmpeq_epi8(dat, cr_vec))) as u16,
    )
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
    let (fold_mask, target) = fold_byte(unsafe { *name.get_unchecked(0) });
    let (last_fold, last_target) = fold_byte(unsafe { *name.get_unchecked(nlen - 1) });
    let bit_mask = unsafe { vld1q_u8(BIT_MASK.as_ptr()) };
    let cr_vec = vdupq_n_u8(b'\r');
    let lf_vec = vdupq_n_u8(b'\n');
    let fold_vec = vdupq_n_u8(fold_mask);
    let target_vec = vdupq_n_u8(target);
    get_header_simd_body!(
        16, u16, ptr, hs, he, total, nlen, name, last_fold, last_target, find_eol_neon,
        load: |at| unsafe { vld1q_u8(ptr.add(at)) },
        main_fm: |dat| {
            let fm_v = vceqq_u8(vorrq_u8(dat, fold_vec), target_vec);
            if vmaxvq_u8(fm_v) != 0 { unsafe { neon_movemask(fm_v, bit_mask) } } else { 0u16 }
        },
        tail_fm: |dat| {
            let fm_v = vceqq_u8(vorrq_u8(dat, fold_vec), target_vec);
            unsafe { neon_movemask(fm_v, bit_mask) }
        },
        eolm: |dat| {
            let eol_v = vorrq_u8(vceqq_u8(dat, lf_vec), vceqq_u8(dat, cr_vec));
            unsafe { neon_movemask(eol_v, bit_mask) }
        },
    )
}
#[inline(never)]
fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    let ptr = buf.as_ptr();
    let nlen = name.len();
    let mut pos = hs;
    while pos < he {
        // SAFETY: pos < he <= buf.len().
        let line_end = unsafe { find_eol_swar(ptr, pos, he) };
        if pos + nlen < line_end && buf[pos + nlen] == b':' {
            let mut colon = pos;
            while colon < pos + nlen && buf[colon] != b':' {
                colon += 1;
            }
            if colon == pos + nlen && buf[pos..colon].eq_ignore_ascii_case(name) {
                let vs = unsafe { trim_leading_ows(ptr, colon + 1, line_end) };
                return Some(unsafe { finish_value_span(ptr, vs, line_end) });
            }
        }
        if line_end >= he {
            break;
        }
        if buf[line_end] == b'\r' && line_end + 1 < he && buf[line_end + 1] == b'\n' {
            pos = line_end + 2;
        } else {
            pos = line_end + 1;
        }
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

#[inline(never)]
fn get_header_slow(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    if name.is_empty() {
        return get_header_swar(buf, hs, he, name);
    }
    if name_has_forbidden_byte(name) {
        return None;
    }
    dispatch_simd!(
        buf.len(),
        avx512: return unsafe { get_header_avx512(buf, hs, he, name) },
        avx2: return unsafe { get_header_avx2(buf, hs, he, name) },
        sse42: return unsafe { get_header_sse42(buf, hs, he, name) },
        neon: return unsafe { get_header_neon(buf, hs, he, name) },
    );
    get_header_swar(buf, hs, he, name)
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
    if hs >= he || he > buf.len() {
        return None;
    }
    // Fast path for first header (e.g. Host: ...), skipping SIMD setup.
    if let Some(v) = first_line_match_fast(buf, hs, he, name) {
        return Some(v);
    }
    get_header_slow(buf, hs, he, name)
}

/// Cold target-feature OWS-trimming helper for checked AVX-512 header lookup.
/// Keeps AVX-512 target features to avoid `vzeroupper` and vector reloads.
#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
#[cold]
#[inline(never)]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn trim_checked_value_avx512(ptr: *const u8, val_start: usize, line_end: usize) -> u64 {
    let vs = unsafe { trim_leading_ows(ptr, val_start, line_end) };
    let span = unsafe { finish_value_span(ptr, vs, line_end) };
    (span.off as u64) | ((span.len as u64) << 32)
}

/// Cold target-feature OWS-trimming helper for checked AVX2 header lookup.
/// Keeps AVX2 target features to avoid `vzeroupper` and YMM constant reloads.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[cold]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn trim_checked_value_avx2(ptr: *const u8, val_start: usize, line_end: usize) -> u64 {
    let vs = unsafe { trim_leading_ows(ptr, val_start, line_end) };
    let span = unsafe { finish_value_span(ptr, vs, line_end) };
    (span.off as u64) | ((span.len as u64) << 32)
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
macro_rules! get_header_checked_mask_loop {
    ($ptr:expr, $hs:expr, $he:expr, $name:expr, $nlen:expr, $block_end:ident, $block_w:expr, $bad_name_mask:ident, $bad_val_mask:ident, $ensure_name:ident, $ensure_value:ident, $trim_fn:ident) => {{
        let filter: u32 = if $nlen > 0 {
            let (ff, ft) = fold_byte(unsafe { *$name.get_unchecked(0) });
            let (lf, lt) = fold_byte(unsafe { *$name.get_unchecked($nlen - 1) });
            (ff as u32) | ((ft as u32) << 8) | ((lf as u32) << 16) | ((lt as u32) << 24)
        } else { 0 };
        let (mut pos, mut found) = ($hs, u64::MAX);
        while pos < $he {
            // Name scan: every byte before ':' must be RFC 9110 tchar.
            let mut sp = pos;
            let colon = loop {
                $ensure_name!(sp);
                let comb = $bad_name_mask >> ($block_w - ($block_end - sp));
                if comb != 0 {
                    let at = sp + comb.trailing_zeros() as usize;
                    if at >= $he || unsafe { *$ptr.add(at) } != b':' { return Err(Error::Invalid); }
                    break at;
                }
                if $block_end >= $he { return Err(Error::Invalid); }
                sp = $block_end;
            };
            if colon == pos { return Err(Error::Invalid); }
            // Value scan: every byte in colon+1..line_end must be valid value byte (TAB or >= 0x20 and != 0x7f).
            const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
            let mut sp = colon + 1;
            if sp >= $he { return Err(Error::Invalid); }
            let (line_end, next_pos) = loop {
                $ensure_value!(sp);
                let comb = $bad_val_mask >> ($block_w - ($block_end - sp));
                if comb != 0 {
                    let at = sp + comb.trailing_zeros() as usize;
                    if at >= $he { return Err(Error::Invalid); }
                    if at + 1 < $he {
                        let w = unsafe { core::ptr::read_unaligned($ptr.add(at) as *const u16) }.to_le();
                        if w == CRLF { break (at, at + 2); }
                        if (w as u8) == b'\n' { break (at, at + 1); }
                        return Err(Error::Invalid);
                    }
                    if unsafe { *$ptr.add(at) } == b'\n' { break (at, at + 1); }
                    return Err(Error::Invalid);
                }
                if $block_end >= $he { return Err(Error::Invalid); }
                sp = $block_end;
            };
            if found == u64::MAX
                && colon - pos == $nlen
                && (unsafe { *$ptr.add(pos) } | (filter as u8)) == ((filter >> 8) as u8)
                && (unsafe { *$ptr.add(colon - 1) } | ((filter >> 16) as u8)) == ((filter >> 24) as u8)
                && ($nlen <= 2 || name_eq_ci_unchecked(unsafe { core::slice::from_raw_parts($ptr.add(pos), $nlen) }, $name))
            {
                found = unsafe { $trim_fn($ptr, colon + 1, line_end) };
            }
            pos = next_pos;
        }
        Ok(if found == u64::MAX { None } else { Some(Span { off: found as u32, len: (found >> 32) as u32 }) })
    }};
}

#[cfg(all(
    target_arch = "x86_64",
    any(
        test,
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"),
        not(any(target_feature = "sse4.2", target_feature = "avx2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn get_header_checked_avx512(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    let (total, ptr, nlen) = (buf.len(), buf.as_ptr(), name.len());
    crate::simd::simd_block_scanner!(@init avx512, lazy, sc, crate::simd::TCHAR_A.as_ptr(), block_end, bad_name_mask, bad_val_mask, mask_state = 0);
    macro_rules! ensure_name { ($p:expr) => { crate::simd::simd_block_scanner!(@ensure_name avx512, 64, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 0) }; }
    macro_rules! ensure_value { ($p:ident) => { crate::simd::simd_block_scanner!(@ensure_value avx512, 64, lazy, sc, ptr, total, he, $p, block_end, bad_val_mask, mask_state, 0, Err(Error::Invalid)) }; }
    get_header_checked_mask_loop!(
        ptr,
        hs,
        he,
        name,
        nlen,
        block_end,
        64usize,
        bad_name_mask,
        bad_val_mask,
        ensure_name,
        ensure_value,
        trim_checked_value_avx512
    )
}

#[cfg(all(
    target_arch = "x86_64",
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn get_header_checked_avx2_64(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    let (total, ptr, nlen) = (buf.len(), buf.as_ptr(), name.len());
    crate::simd::simd_block_scanner!(@init avx2_64, lazy, sc, crate::simd::TCHAR_A.as_ptr(), block_end, bad_name_mask, bad_val_mask, mask_state = 0);
    macro_rules! ensure_name { ($p:expr) => { crate::simd::simd_block_scanner!(@ensure_name avx2_64, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 0) }; }
    macro_rules! ensure_value { ($p:ident) => { crate::simd::simd_block_scanner!(@ensure_value avx2_64, lazy, sc, ptr, total, he, $p, block_end, bad_val_mask, mask_state, 0, Err(Error::Invalid)) }; }
    get_header_checked_mask_loop!(
        ptr,
        hs,
        he,
        name,
        nlen,
        block_end,
        64usize,
        bad_name_mask,
        bad_val_mask,
        ensure_name,
        ensure_value,
        trim_checked_value_avx2
    )
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn get_header_checked_avx2_32(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    let (total, ptr, nlen) = (buf.len(), buf.as_ptr(), name.len());
    crate::simd::simd_block_scanner!(@init avx2, lazy, sc, crate::simd::TCHAR_A.as_ptr(), block_end, bad_name_mask, bad_val_mask, mask_state = 0);
    macro_rules! ensure_name { ($p:expr) => { crate::simd::simd_block_scanner!(@ensure_name avx2, 32, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 0) }; }
    macro_rules! ensure_value { ($p:ident) => { crate::simd::simd_block_scanner!(@ensure_value avx2, 32, lazy, sc, ptr, total, he, $p, block_end, bad_val_mask, mask_state, 0, Err(Error::Invalid)) }; }
    get_header_checked_mask_loop!(
        ptr,
        hs,
        he,
        name,
        nlen,
        block_end,
        32usize,
        bad_name_mask,
        bad_val_mask,
        ensure_name,
        ensure_value,
        trim_checked_value_avx2
    )
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, target_feature = "avx2", not(target_feature = "sse4.2"))
))]
#[target_feature(enable = "avx2")]
unsafe fn get_header_checked_avx2(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 64 {
        return unsafe { get_header_checked_avx2_64(buf, hs, he, name) };
    }
    unsafe { get_header_checked_avx2_32(buf, hs, he, name) }
}
/// Shared checked header lookup loop parameterized by `HeaderScanner` so
/// SSE4.2, NEON, and SWAR share one source of truth with zero abstraction overhead.
///
/// # Safety
/// Any target features required by `S` must be enabled in the caller.
#[inline(always)]
unsafe fn get_header_checked_with<S: crate::simd::HeaderScanner>(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    let slice = &buf[..he];
    let ptr = slice.as_ptr();
    let nlen = name.len();
    let mut pos = hs;
    let mut found: Option<Span> = None;
    while pos < he {
        if slice[pos] == b' ' || slice[pos] == b'\t' {
            return Err(Error::Invalid);
        }
        let colon = match unsafe { S::scan_name(slice, pos) } {
            crate::simd::SwarNameScan::Colon(c) => c,
            crate::simd::SwarNameScan::Invalid | crate::simd::SwarNameScan::Eof => {
                return Err(Error::Invalid)
            }
        };
        if colon == pos {
            return Err(Error::Invalid);
        }
        let (line_end, is_cr) = match unsafe { S::scan_value(slice, colon + 1) } {
            crate::simd::SwarValueScan::Eol(e, cr) => (e, cr),
            crate::simd::SwarValueScan::Invalid | crate::simd::SwarValueScan::Eof => {
                return Err(Error::Invalid)
            }
        };
        if is_cr && (line_end + 1 >= he || slice[line_end + 1] != b'\n') {
            return Err(Error::Invalid);
        }
        if found.is_none() && colon - pos == nlen && name_eq_ci_unchecked(&slice[pos..colon], name)
        {
            let vs = unsafe { trim_leading_ows(ptr, colon + 1, line_end) };
            found = Some(unsafe { finish_value_span(ptr, vs, line_end) });
        }
        pos = if is_cr { line_end + 2 } else { line_end + 1 };
    }
    Ok(found)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn get_header_checked_sse42(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    // SAFETY: `sse4.2` target feature is enabled in this function.
    unsafe { get_header_checked_with::<crate::simd::Sse42HeaderScanner>(buf, hs, he, name) }
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn get_header_checked_neon(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    // SAFETY: `neon` target feature is enabled in this function.
    unsafe { get_header_checked_with::<crate::simd::NeonHeaderScanner>(buf, hs, he, name) }
}
#[cold]
#[inline(never)]
fn get_header_checked_swar(
    buf: &[u8],
    hs: usize,
    he: usize,
    name: &[u8],
) -> Result<Option<Span>, Error> {
    // SAFETY: `SwarHeaderScanner` requires no target features.
    unsafe { get_header_checked_with::<crate::simd::SwarHeaderScanner>(buf, hs, he, name) }
}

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
    if hs > he || he > buf.len() {
        return Err(Error::Invalid);
    }
    if hs == he {
        return Ok(None);
    }
    dispatch_simd!(
        buf.len(),
        avx512: return unsafe { get_header_checked_avx512(buf, hs, he, name) },
        avx2: return unsafe { get_header_checked_avx2(buf, hs, he, name) },
        sse42: return unsafe { get_header_checked_sse42(buf, hs, he, name) },
        neon: return unsafe { get_header_checked_neon(buf, hs, he, name) },
    );
    get_header_checked_swar(buf, hs, he, name)
}

#[cfg(test)]
mod lazy_tests {
    use super::*;

    fn padded(pre: &[u8], pad: usize, fill: u8, suf: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(pre.len() + pad + suf.len());
        b.extend_from_slice(pre);
        b.resize(b.len() + pad, fill);
        b.extend_from_slice(suf);
        b
    }
    fn span_bytes(buf: &[u8], s: Span) -> &[u8] {
        &buf[s.off as usize..(s.off + s.len) as usize]
    }
    fn head_at(he: usize) -> LazyHead {
        LazyHead { headers_start: 16, headers_end: he as u32, ..LazyHead::default() }
    }

    fn scalar_head(buf: &[u8]) -> Result<(usize, usize), Error> {
        let (total, mut pos) = (buf.len(), 0usize);
        loop {
            if pos >= total {
                return Err(Error::Incomplete);
            }
            match buf[pos] {
                b'\r' => {
                    if pos + 1 >= total {
                        return Err(Error::Incomplete);
                    } else if buf[pos + 1] != b'\n' {
                        return Err(Error::Invalid);
                    }
                    pos += 2;
                }
                b'\n' => pos += 1,
                _ => break,
            }
        }
        let m0 = pos;
        while pos < total && buf[pos] != b' ' {
            if !crate::TOKEN_MAP[buf[pos] as usize] {
                return Err(Error::Invalid);
            }
            pos += 1;
        }
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if pos == m0 {
            return Err(Error::Invalid);
        }
        pos += 1;
        let p0 = pos;
        while pos < total && buf[pos] != b' ' {
            if buf[pos] < 33 || buf[pos] == 127 {
                return Err(Error::Invalid);
            }
            pos += 1;
        }
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if pos == p0 {
            return Err(Error::Invalid);
        }
        pos += 1;
        if total - pos < 8 {
            return Err(Error::Incomplete);
        }
        let v = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        if v != u64::from_le_bytes(*b"HTTP/1.0") && v != u64::from_le_bytes(*b"HTTP/1.1") {
            return Err(Error::Invalid);
        }
        pos += 8;
        if pos >= total {
            return Err(Error::Incomplete);
        }
        match buf[pos] {
            b'\r' => {
                if pos + 1 >= total {
                    return Err(Error::Incomplete);
                } else if buf[pos + 1] != b'\n' {
                    return Err(Error::Invalid);
                }
                pos += 2;
            }
            b'\n' => pos += 1,
            _ => return Err(Error::Invalid),
        }
        let mut j = pos;
        while j < total {
            if buf[j] == b'\r' && j + 1 < total && buf[j + 1] == b'\n' {
                return Ok((j, j + 2));
            }
            if buf[j] == b'\n' {
                return Ok((j, j + 1));
            }
            while j < total && buf[j] != b'\n' {
                j += 1;
            }
            if j < total {
                j += 1;
            }
        }
        Err(Error::Incomplete)
    }

    macro_rules! assert_all_simd_tiers {
        ($buf:expr, $exp:expr, $sse:expr, $avx2:expr, $avx512:expr, $neon:expr) => {{
            let _l = $buf.len();
            let _e = &$exp;
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if crate::simd::has_sse42() && _l >= 16 {
                    assert_eq!($sse, *_e);
                }
                if crate::simd::has_avx2() && _l >= 32 {
                    assert_eq!($avx2, *_e);
                }
            }
            #[cfg(target_arch = "x86_64")]
            if crate::simd::has_avx512() && _l >= 64 {
                assert_eq!($avx512, *_e);
            }
            #[cfg(target_arch = "aarch64")]
            if _l >= 16 {
                assert_eq!($neon, *_e);
            }
        }};
    }

    fn assert_get_all(buf: &[u8], head: &LazyHead, name: &[u8]) {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        let exp =
            if hs < he && he <= buf.len() { get_header_swar(buf, hs, he, name) } else { None };
        assert_eq!(get_header(buf, head, name), exp);
        if hs < he && he <= buf.len() && !name.is_empty() && !name_has_forbidden_byte(name) {
            assert_all_simd_tiers!(
                buf,
                exp,
                first_line_match_fast(buf, hs, he, name)
                    .or_else(|| unsafe { get_header_sse42(buf, hs, he, name) }),
                first_line_match_fast(buf, hs, he, name)
                    .or_else(|| unsafe { get_header_avx2(buf, hs, he, name) }),
                first_line_match_fast(buf, hs, he, name)
                    .or_else(|| unsafe { get_header_avx512(buf, hs, he, name) }),
                first_line_match_fast(buf, hs, he, name)
                    .or_else(|| unsafe { get_header_neon(buf, hs, he, name) })
            );
        }
    }

    fn assert_folded_all(buf: &[u8], head: &LazyHead) {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        let exp = if hs > he || he > buf.len() {
            true
        } else {
            let (mut p, mut f) = (hs, false);
            while p < he {
                if buf[p] == b' ' || buf[p] == b'\t' {
                    f = true;
                    break;
                }
                while p < he && buf[p] != b'\n' {
                    p += 1;
                }
                if p < he {
                    p += 1;
                }
            }
            f
        };
        assert_eq!(has_folded_line(buf, head), exp);
        if hs < he && he <= buf.len() {
            assert_eq!(has_folded_line_swar(buf, hs, he), exp);
            if buf[hs] != b' ' && buf[hs] != b'\t' {
                assert_all_simd_tiers!(
                    buf,
                    exp,
                    unsafe { has_folded_line_sse42(buf, hs, he) },
                    unsafe { has_folded_line_avx2(buf, hs, he) },
                    unsafe { has_folded_line_avx512(buf, hs, he) },
                    unsafe { has_folded_line_neon(buf, hs, he) }
                );
            }
        }
    }

    fn assert_checked_all(buf: &[u8], head: &LazyHead, name: &[u8]) {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        let exp = if hs > he || he > buf.len() {
            Err(Error::Invalid)
        } else if hs == he {
            Ok(None)
        } else {
            get_header_checked_swar(buf, hs, he, name)
        };
        assert_eq!(get_header_checked(buf, head, name), exp);
        if hs < he && he <= buf.len() {
            assert_all_simd_tiers!(
                buf,
                exp,
                unsafe { get_header_checked_sse42(buf, hs, he, name) },
                unsafe { get_header_checked_avx2(buf, hs, he, name) },
                unsafe { get_header_checked_avx512(buf, hs, he, name) },
                unsafe { get_header_checked_neon(buf, hs, he, name) }
            );
        }
    }

    #[test]
    fn parse_head_parity_random_pipelined_partial_and_caps() {
        let imm = b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n";
        let (h, n) = parse_head(imm).unwrap();
        assert_eq!((h.headers_start, h.headers_end, n), (16, 16, 18));
        assert_eq!(scalar_head(imm).unwrap(), (16, 18));
        for &b in &[
            &b"GET / HTTP/1.1\nHost: a\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: a\r\n\nGET /x HTTP/1.1\r\nHost: b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\nbody",
        ] {
            let (h, n) = parse_head(b).unwrap();
            assert_eq!(scalar_head(b).unwrap(), (h.headers_end as usize, n));
        }
        for &b in &[
            imm.as_slice(),
            b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n",
            b"GET / HTTP/1.1\nHost: a\nX: y\n\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\n",
        ] {
            for len in 0..=b.len() {
                assert_eq!(
                    parse_head(&b[..len]).map(|(h, n)| (h.headers_end as usize, n)),
                    scalar_head(&b[..len])
                );
            }
        }
        let mut st = 0x123456789abcdefu64;
        let mut next = move || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for _ in 0..20_000 {
            let mut buf = b"GET /x HTTP/1.1".to_vec();
            for _ in 0..(1 + (next() % 5) as usize) {
                buf.extend_from_slice(if next() % 2 == 0 { b"\r\n" } else { b"\n" });
                for _ in 0..(3 + (next() % 6) as usize) {
                    buf.push(b'a' + (next() % 26) as u8);
                }
                buf.extend_from_slice(b": ");
                for _ in 0..(1 + (next() % 20) as usize) {
                    buf.push(b'a' + (next() % 26) as u8);
                }
            }
            buf.extend_from_slice(if next() % 2 == 0 { b"\r\n\r\n" } else { b"\n\n" });
            assert_eq!(
                parse_head(&buf).map(|(h, n)| (h.headers_end as usize, n)),
                scalar_head(&buf)
            );
        }
        for k in 0..4 {
            for off in 0..64 {
                let b = padded(b"GET /x HTTP/1.1\r\nX: ", k * 61 + off, b'a', b"\r\n\r\nBODY");
                assert_eq!(
                    parse_head(&b).map(|(h, n)| (h.headers_end as usize, n)),
                    scalar_head(&b)
                );
            }
        }
        for k in [1usize, 2] {
            let bp = 17 + 61 * k;
            let mut b = padded(b"GET /x HTTP/1.1\r\nX: ", 61 * k - 5, b'a', b"\r\n\r\n");
            let sec = b"GET /y HTTP/1.1\r\nHost: b\r\nY: ";
            b.extend_from_slice(&padded(sec, bp + 64 - b.len() - sec.len() - 4, b'c', b"\r\n\r\n"));
            let (h, n) = parse_head(&b).unwrap();
            assert_eq!((h.headers_end as usize, n, scalar_head(&b).unwrap().0), (bp, bp + 2, bp));
        }
        for &b in &[
            &b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie"[..],
            b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example\r\nX: y",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(parse_head(b), Err(Error::Incomplete));
            assert_eq!(scalar_blank_scan(b, b.iter().position(|&x| x == b'\n').unwrap() + 1), None);
            assert!(parse_head(&[b, b"\r\n\r\n"].concat()).is_ok());
        }
        let hb = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2097152\r\n\r\n";
        assert_eq!(parse_head(&padded(hb, 2 * 1024 * 1024, b'x', b"")), parse_head(hb));
        assert_eq!(
            parse_head(&padded(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ",
                crate::simd::MAX_TOTAL + 64,
                b'a',
                b""
            )),
            Err(Error::Invalid)
        );
        assert_eq!(
            parse_head(&padded(b"GET /", crate::simd::MAX_TOTAL + 64, b'a', b"")),
            Err(Error::Invalid)
        );
        for &bad in &[
            &b"GET /caf\xc3"[..],
            b"GET /\xe2\x82",
            b"GET /caf\xc3 HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /a\x00b",
            b"GET /0123456789\x00abc",
        ] {
            assert_eq!(parse_head(bad), Err(Error::Invalid));
        }
        assert_eq!(
            (scalar_head(b"GET /a\x00b"), parse_head(b"GET /abc"), parse_head(b"GET /coo")),
            (Err(Error::Invalid), Err(Error::Incomplete), Err(Error::Incomplete))
        );
    }

    #[test]
    fn blank_search_and_swar_eq_ci_exhaustive() {
        for &tail in &[&b"\r\n\r\nBODY"[..], b"\n\nBODY", b"\r\n\nBODY", b"\n\r\nBODY", b"\r\n\r\n"]
        {
            for pad in 0..=160 {
                let b = padded(b"GET /x HTTP/1.1\r\nX: ", pad, b'a', tail);
                let exp = scalar_blank_scan(&b, 17);
                assert_eq!(blank_search_swar(&b, 17), exp);
                assert_all_simd_tiers!(
                    b,
                    exp,
                    unsafe { blank_search_sse42(&b, 17, b.len()) },
                    unsafe { blank_search_avx2(&b, 17, b.len()) },
                    unsafe { blank_search_avx512(&b, 17, b.len()) },
                    unsafe { blank_search_neon(&b, 17, b.len()) }
                );
            }
        }
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                let exp = [a].eq_ignore_ascii_case(&[b]);
                assert_eq!(
                    swar_eq_ci_u64(
                        u64::from_le_bytes([a, b'x', b'x', b'x', b'x', b'x', b'x', a]),
                        u64::from_le_bytes([b, b'X', b'x', b'X', b'x', b'X', b'x', b])
                    ),
                    exp
                );
                assert_eq!(
                    swar_eq_ci_u32(
                        u32::from_le_bytes([a, b'z', b'A', a]),
                        u32::from_le_bytes([b, b'Z', b'a', b])
                    ),
                    exp
                );
                assert_eq!(name_eq_ci_unchecked(&[a], &[b]), exp);
            }
        }
        for &(a, b) in &[
            (&b"Content\rLength"[..], &b"Content-Length"[..]),
            (b"X@Header", b"X`Header"),
            (b"X[Header", b"X{Header"),
            (b"X_Header", b"X\x7fHeader"),
        ] {
            assert!(!name_eq_ci_unchecked(a, b));
        }
        let (lo, hi) = (b"abcdefghijklmnopqrstuvwx", b"ABCDEFGHIJKLMNOPQRSTUVWX");
        for len in 1..=lo.len() {
            assert!(name_eq_ci_unchecked(&lo[..len], &hi[..len]));
            assert!(name_eq_ci_safe(&lo[..len], &hi[..len]));
            let mut m = hi[..len].to_vec();
            m[len - 1] ^= 1;
            assert!(!name_eq_ci_unchecked(&lo[..len], &m));
            // Forbidden bytes (':', '\r', '\n') rejected across scalar (1..=3), u32 (4..=7), and u64 (8+) tiers.
            for &fb in b":\r\n" {
                for pos in [0, len / 2, len - 1] {
                    let mut bad = lo[..len].to_vec();
                    bad[pos] = fb;
                    assert!(!name_eq_ci_safe(&bad, &bad));
                }
            }
        }
    }

    #[test]
    fn get_header_and_folded_all_tiers_matrix() {
        let cr = b"GET / HTTP/1.1\r\nHost: a\rb\nX: y\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17\r\n\r\n";
        let (hc, _) = parse_head(cr).unwrap();
        assert_eq!(span_bytes(cr, get_header(cr, &hc, b"Host").unwrap()), b"a");
        let long_b = padded(
            b"GET /search HTTP/1.1\r\nHost: www.example.com\r\nX-Long: ",
            120,
            b'v',
            b"\r\nX-Target:   found-value \t \r\nX-Last: ok\r\n\r\n",
        );
        let (hl, _) = parse_head(&long_b).unwrap();
        for &(q, exp) in &[
            (&b"host"[..], Some(&b"www.example.com"[..])),
            (b"X-Target", Some(b"found-value")),
            (b"x-last", Some(b"ok")),
            (b"X-Missing", None),
        ] {
            assert_eq!(get_header(&long_b, &hl, q).map(|s| span_bytes(&long_b, s)), exp);
            assert_eq!(
                get_header_checked(&long_b, &hl, q).unwrap().map(|s| span_bytes(&long_b, s)),
                exp
            );
            assert_get_all(&long_b, &hl, q);
            assert_checked_all(&long_b, &hl, q);
        }
        for &term in &[&b"\r\n"[..], b"\n", b"\r", b"\r\r\n"] {
            for pad in 0..=160 {
                let mut b = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'a', term);
                for line in [
                    &b"badline-without-colon"[..],
                    b"Content\rLength: 999",
                    b"X-Target:  first-val \t ",
                    b"x-target: second-val",
                    b"-Dash: dash-val",
                    b"Z: single-char",
                ] {
                    b.extend_from_slice(line);
                    b.extend_from_slice(term);
                }
                let head = head_at(b.len());
                b.extend_from_slice(b"\r\n");
                for q in [
                    &b"Host"[..],
                    b"host",
                    b"X-Target",
                    b"x-target",
                    b"Content-Length",
                    b"-Dash",
                    b"Z",
                    b"z",
                    b"X-Missing",
                    b"",
                    b"X-Target:bad",
                    b"X-Target\r",
                    b"X-Target\n",
                ] {
                    assert_get_all(&b, &head, q);
                }
            }
        }
        for pad in [0usize, 15, 16, 31, 32, 63, 64, 127, 128] {
            let b0 = padded(b"GET / HTTP/1.1\r\n: line0-val\r\nHost: ", pad, b'x', b"\r\n\r\n");
            let (h0, _) = parse_head(&b0).unwrap();
            assert_get_all(&b0, &h0, b"");
            assert_get_all(&b0, &h0, b"Host");
            let b1 = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'x', b"\r\n: later-val\r\n\r\n");
            let (h1, _) = parse_head(&b1).unwrap();
            assert_get_all(&b1, &h1, b"");
        }
        for &term in &[&b"\r\n"[..], b"\n", b"\r"] {
            for &vl in &[4095usize, 4096, 4097, 4127, 4128, 4159, 4160, 4200] {
                let mut b1 = padded(b"GET / HTTP/1.1\r\nX-Big:   ", vl, b'a', b" \t ");
                b1.extend_from_slice(term);
                b1.extend_from_slice(b"Host: example.com");
                b1.extend_from_slice(term);
                let h1 = head_at(b1.len());
                b1.extend_from_slice(b"\r\n");
                assert_eq!(get_header(&b1, &h1, b"X-Big").unwrap().len as usize, vl);
                for q in [&b"X-Big"[..], b"x-big", b"Host", b"Z-Missing"] {
                    assert_get_all(&b1, &h1, q);
                }
                let mut b2 = [
                    &b"GET / HTTP/1.1\r\nHost: example.com"[..],
                    term,
                    &padded(b"Cookie: ", 2048, b'z', term),
                    &padded(b"X-Big: \t ", vl, b'b', b"  "),
                    term,
                    b"X-After: ok",
                    term,
                ]
                .concat();
                let h2 = head_at(b2.len());
                b2.extend_from_slice(b"\r\n");
                assert_eq!(get_header(&b2, &h2, b"X-Big").unwrap().len as usize, vl);
                for q in [&b"X-Big"[..], b"Cookie", b"X-After", b"Z-Missing", b"!-Missing"] {
                    assert_get_all(&b2, &h2, q);
                }
            }
        }
        let mut sp_buf = b"GET /api HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        for i in 0..40usize {
            sp_buf
                .extend_from_slice(format!("X-Header-{i:02}: value-number-{i:02}\r\n").as_bytes());
        }
        sp_buf.extend_from_slice(b"X-Alpha-A: alpha-a\r\nX-Alpha-B: alpha-b\r\nA-: two-byte-nonalpha\r\nAb: two-byte-alpha\r\nK: one-byte\r\nCookie: session=abc123\r\n\r\n");
        let (sph, _) = parse_head(&sp_buf).unwrap();
        for i in 0..40usize {
            assert_get_all(&sp_buf, &sph, format!("X-Header-{i:02}").as_bytes());
            assert_get_all(&sp_buf, &sph, format!("x-header-{i:02}").as_bytes());
        }
        for q in [
            &b"X-Header-99"[..],
            b"X-Missing",
            b"X-Alpha-a",
            b"X-Alpha-b",
            b"X-Alpha-c",
            b"a-",
            b"A\r",
            b"aB",
            b"k",
            b"Cookie",
            b"Z-Missing",
        ] {
            assert_get_all(&sp_buf, &sph, q);
        }

        // Folded lines across boundaries
        for pad in 0..=160 {
            let clean = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'a', b"\r\nX-Next: ok\r\n\r\n");
            assert_folded_all(&clean, &parse_head(&clean).unwrap().0);
            for &ws in b" \t" {
                let mut f = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'a', b"\r\n");
                f.push(ws);
                f.extend_from_slice(b"continued\r\n\r\n");
                assert_folded_all(&f, &parse_head(&f).unwrap().0);
            }
            let bcr = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'a', b"\r not-a-fold\r\n\r\n");
            assert_folded_all(&bcr, &parse_head(&bcr).unwrap().0);
        }
        for &ws in b" \t" {
            let b = [
                &b"GET / HTTP/1.1\r\n"[..],
                &[ws],
                b"Host: example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n",
            ]
            .concat();
            assert_folded_all(&b, &parse_head(&b).unwrap().0);
        }
        let mut edge = b"GET / HTTP/1.1\r\nHost: 0123456789abcdef0123456789abcdef\r\n".to_vec();
        let he = head_at(edge.len());
        edge.extend_from_slice(b" body-starts-with-space");
        assert_folded_all(&edge, &he);
        let sample = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: c=1";
        for h in [
            head_at(sample.len()),
            head_at(16),
            head_at(17),
            LazyHead { headers_start: 20, headers_end: 16, ..LazyHead::default() },
            head_at(999),
            LazyHead { headers_start: 999, headers_end: 999, ..LazyHead::default() },
        ] {
            assert_get_all(sample, &h, b"Cookie");
            assert_get_all(sample, &h, b"Host");
            assert_folded_all(sample, &h);
            assert_checked_all(sample, &h, b"Host");
        }
    }

    #[test]
    fn get_header_checked_all_tiers_and_collision_matrix() {
        for &b in &[
            &b"GET / HTTP/1.1\r\nContent\rLength: 5\r\nHost: a\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nbadline\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\n: v\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\n",
        ] {
            let (h, _) = parse_head(b).unwrap();
            assert_eq!(get_header_checked(b, &h, b"Host"), Err(Error::Invalid));
            assert_eq!(get_header_checked(b, &h, b"Content-Length"), Err(Error::Invalid));
        }
        for &term in &[&b"\r\n"[..], b"\n"] {
            for pad in 0..=160 {
                let mut b = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'a', term);
                for line in
                    [&b"X-Target:  \t first-val \t "[..], b"x-target: second-val", b"Z: single"]
                {
                    b.extend_from_slice(line);
                    b.extend_from_slice(term);
                }
                let head = head_at(b.len());
                b.extend_from_slice(b"\r\n");
                for q in
                    [&b"Host"[..], b"host", b"X-Target", b"x-target", b"Z", b"z", b"X-Missing", b""]
                {
                    assert_checked_all(&b, &head, q);
                }
            }
        }
        for &bad_line in &[
            &b": empty-name\r\n"[..],
            b"no-colon-line\r\n",
            b" obs-fold-sp: v\r\n",
            b"\tobs-fold-ht: v\r\n",
            b"Space-Before : v\r\n",
            b"Bare-CR: a\rb\r\n",
        ] {
            for pad in [0usize, 1, 7, 15, 16, 31, 32, 47, 48, 63, 64, 95, 127, 128, 160] {
                let bef = [
                    &b"GET / HTTP/1.1\r\n"[..],
                    bad_line,
                    &padded(b"Host: ", pad, b'b', b"\r\n\r\n"),
                ]
                .concat();
                let (hb, _) = parse_head(&bef).unwrap();
                assert_checked_all(&bef, &hb, b"Host");
                assert_checked_all(&bef, &hb, b"X-Missing");
                let aft =
                    [&padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'c', b"\r\n"), bad_line, b"\r\n"]
                        .concat();
                let (ha, _) = parse_head(&aft).unwrap();
                assert_checked_all(&aft, &ha, b"Host");
                assert_checked_all(&aft, &ha, b"X-Missing");
            }
        }
        for &bad in &[
            b'(', b')', b'<', b'>', b'@', b',', b';', b'\\', b'"', b'/', b'[', b']', b'?', b'=',
            b'{', b'}', b' ', b'\t', 0x00, 0x1f, 0x7f, 0x80, 0xff,
        ] {
            let short = [&b"GET / HTTP/1.1\r\nX"[..], &[bad], b": v\r\n\r\n"].concat();
            assert_eq!(
                get_header_checked(&short, &parse_head(&short).unwrap().0, b"Host"),
                Err(Error::Invalid)
            );
            for pad in [0usize, 15, 16, 31, 32, 63, 64, 128] {
                let b = [
                    &padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'd', b"\r\nX")[..],
                    &[bad],
                    b"Y: val\r\n\r\n",
                ]
                .concat();
                assert_checked_all(&b, &parse_head(&b).unwrap().0, b"Host");
            }
        }
        for &bv in &[0x00u8, 0x01, 0x08, 0x0b, 0x0c, 0x1f, 0x7f] {
            for pad in [0usize, 15, 16, 31, 32, 63, 64, 128] {
                let b = [
                    &padded(b"GET / HTTP/1.1\r\nHost: ok\r\nX-Val: ", pad, b'e', b"")[..],
                    &[bv],
                    b"tail\r\n\r\n",
                ]
                .concat();
                assert_checked_all(&b, &parse_head(&b).unwrap().0, b"Host");
            }
        }
        for &ov in &[b'\t', 0x80u8, 0xffu8] {
            for pad in [0usize, 32, 64, 128] {
                let b = [
                    &padded(b"GET / HTTP/1.1\r\nHost: ok\r\nX-Val: ", pad, b'f', b"")[..],
                    &[ov],
                    b"tail\r\n\r\n",
                ]
                .concat();
                assert_checked_all(&b, &parse_head(&b).unwrap().0, b"X-Val");
            }
        }
        for pad in [0usize, 15, 16, 31, 32, 63, 64, 127, 128] {
            let mut v = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'g', b"\r\nX-Last: yes\r\n");
            let hv = head_at(v.len());
            v.extend_from_slice(
                b"\r\n\x00\x01BAD_BODY_BYTES_NO_COLON_1234567890123456789012345678901234567890",
            );
            assert_checked_all(&v, &hv, b"Host");
            assert_checked_all(&v, &hv, b"X-Last");
            let mut u = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'h', b"");
            let hu = head_at(u.len());
            u.extend_from_slice(
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n",
            );
            assert_checked_all(&u, &hu, b"Host");
            let mut s = padded(b"GET / HTTP/1.1\r\nHost: ", pad, b'i', b"\r");
            let hs = head_at(s.len());
            s.extend_from_slice(
                b"\n\r\nBODY_PADDING_0123456789abcdef0123456789abcdef0123456789abcdef",
            );
            assert_checked_all(&s, &hs, b"Host");
        }
        for pad in 0..=140 {
            let mut b = padded(b"GET / HTTP/1.1\r\nX-Pad: ", pad, b'p', b"\r\nX-Same:   \t  \r\nx-same: second-ignored\r\nX-Othr: not-target\r\nX-Case: MiXeD-First\r\nx-CASE: MiXeD-Second\r\nX-Empty:\r\n");
            let h = head_at(b.len());
            b.extend_from_slice(b"\r\n");
            assert_eq!(get_header_checked(&b, &h, b"x-same").unwrap().unwrap().len, 0);
            assert_eq!(
                span_bytes(&b, get_header_checked(&b, &h, b"x-case").unwrap().unwrap()),
                b"MiXeD-First"
            );
            for q in [&b"X-Same"[..], b"x-same", b"X-CASE", b"x-case", b"x-empty", b"X-Empty"] {
                assert_get_all(&b, &h, q);
                assert_checked_all(&b, &h, q);
            }
        }
        for exact in [32usize, 64] {
            let b = padded(b"A: \r\nB: ", exact - 10, b'v', b"\r\n");
            let h = LazyHead { headers_start: 0, headers_end: exact as u32, ..LazyHead::default() };
            for q in [&b"A"[..], b"B"] {
                assert_get_all(&b, &h, q);
                assert_checked_all(&b, &h, q);
            }
        }
        for pad in [0usize, 15, 16, 31, 32, 63, 64, 96] {
            let b = padded(b"GET / HTTP/1.1\r\nX-Pad: ", pad, b'x', b"\r\nH: 1\r\nHo: 2\r\nHoot: wrong\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nAccept-Language: en\r\nAccept-Charset: utf-8\r\nContent-Type: text/plain\r\nContent-Length: 42\r\nConnection: keep-alive\r\nCookie: sid=xyz\r\nX-Aa-Z: miss1\r\nX-Bb-Z: hit1\r\nX-Val-Hit: Host: fake\r\nHost: real.example\r\nX-0-Test: num\r\nX-Long-Shared-Prefix-A: no\r\nX-Long-Shared-Prefix-B: yes\r\n\r\n");
            let (h, _) = parse_head(&b).unwrap();
            for &(q, exp) in &[
                (&b"h"[..], Some(&b"1"[..])),
                (b"HO", Some(b"2")),
                (b"host", Some(b"real.example")),
                (b"accept-charset", Some(b"utf-8")),
                (b"content-length", Some(b"42")),
                (b"cookie", Some(b"sid=xyz")),
                (b"x-bb-z", Some(b"hit1")),
                (b"X-Cc-Z", None),
                (b"X-P-Test", None),
                (b"x-0-test", Some(b"num")),
                (b"x-long-shared-prefix-b", Some(b"yes")),
                (b"x-long-shared-prefix-c", None),
            ] {
                assert_eq!(get_header(&b, &h, q).map(|s| span_bytes(&b, s)), exp);
                assert_get_all(&b, &h, q);
                assert_checked_all(&b, &h, q);
            }
        }
        // 64-byte block transition: header name starts inside a block loaded for value scanning and vice versa.
        for vlen in 48..=80usize {
            let b = padded(b"GET / HTTP/1.1\r\nX-Val: ", vlen, b'v', b"\r\nX-Target: ok\r\nX-Next: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n");
            let (h, _) = parse_head(&b).unwrap();
            assert_eq!(
                span_bytes(&b, get_header_checked(&b, &h, b"X-Target").unwrap().unwrap()),
                b"ok"
            );
            assert_checked_all(&b, &h, b"X-Target");
            assert_checked_all(&b, &h, b"X-Next");
        }
    }
}
