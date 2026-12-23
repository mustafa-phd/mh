//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.
//! Contains x86/x86_64 (AVX-512, AVX2, SSE4.2), aarch64 NEON, and SWAR fallback.
//! The shared `tier_loop!` serves AVX-512, AVX2, and SSE4.2; SWAR and NEON share
//! `parse_headers_into_with` via `HeaderScanner`.

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;
#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

#[cfg(not(any(
    target_arch = "aarch64",
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(target_feature = "sse4.2", target_feature = "avx2")
    )
)))]
use crate::span::{
    scalar_parse_request, scalar_parse_request_fused, scalar_parse_response,
    scalar_parse_response_fused,
};
use crate::span::{Error, Header, ParseCursor, RequestHead, ResponseHead, Span};
use marbhttp_header_secure::FramingState;

pub const MAX_TOTAL: usize = 1_048_576;

// Tchar nibble tables for AVX-512/AVX2/SSE4.2/NEON name masks: a byte is tchar
// iff (A[lo] & B[hi]) != 0. Brute-force verified over all 256 bytes against TOKEN_MAP.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) static TCHAR_A: [u8; 16] =
    [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_A_NO_US: [u8; 16] =
    [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) static TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
pub(crate) unsafe fn fused_underscore_tail(
    buf: &[u8],
    nstart: usize,
    mut hcur: *mut Header,
    hend: *mut Header,
    mut all_crlf: bool,
) -> Result<(usize, *mut Header, bool, bool), Error> {
    let total = buf.len();
    let mut pos = nstart;
    let mut first = true;
    loop {
        if !first {
            if pos >= total {
                return Err(Error::Incomplete);
            }
            let b0 = unsafe { *buf.get_unchecked(pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if pos + 1 >= total {
                        return Err(Error::Incomplete);
                    }
                    if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' {
                        return Err(Error::Invalid);
                    }
                    pos += 2;
                    break;
                }
                if b0 == b'\n' {
                    pos += 1;
                    break;
                }
                return Err(Error::Invalid);
            }
            if hcur >= hend {
                return Err(if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders });
            }
        }
        first = false;
        let line_nstart = pos;
        let colon_pos = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::Invalid),
            SwarNameScan::Eof => return Err(Error::Incomplete),
        };
        if colon_pos == line_nstart {
            return Err(Error::Invalid);
        }
        let nlen = colon_pos - line_nstart;
        if colon_pos + 1 >= total {
            return Err(Error::Incomplete);
        }
        let (eol_pos, is_cr) = match swar_value_scan(buf, colon_pos + 1) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        let next_pos = if is_cr {
            if eol_pos + 1 >= total {
                return Err(Error::Incomplete);
            }
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' {
                return Err(Error::Invalid);
            }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let mut vstart = colon_pos + 1;
        while vstart < eol_pos && unsafe { *buf.get_unchecked(vstart) } <= b' ' {
            vstart += 1;
        }
        let mut vend = eol_pos;
        while vend > vstart && unsafe { *buf.get_unchecked(vend - 1) } <= 32 {
            vend -= 1;
        }
        unsafe {
            core::ptr::write(
                hcur,
                Header {
                    name: Span { off: line_nstart as u32, len: nlen as u32 },
                    value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
                },
            );
            hcur = hcur.add(1);
        }
        all_crlf &= is_cr;
        pos = next_pos;
    }
    Ok((pos, hcur, all_crlf, true))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! simd_block_scanner {
    (@name_mask avx512, $sc:ident, $dat:expr) => {{
        use core::arch::x86_64::*;
        let hi = _mm512_and_si512(_mm512_srli_epi16::<4>($dat), $sc.3);
        let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8($sc.5, $dat), _mm512_shuffle_epi8($sc.6, hi));
        _mm512_cmpeq_epi8_mask(tchar_ok, $sc.4)
    }};
    (@val_mask avx512, $sc:ident, $dat:expr) => {{
        use core::arch::x86_64::*;
        (_mm512_cmplt_epu8_mask($dat, $sc.0) & !_mm512_cmpeq_epu8_mask($dat, $sc.1)) | _mm512_cmpeq_epu8_mask($dat, $sc.2)
    }};
    (@name_mask avx2, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        let hi = _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.3);
        let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8($sc.5, $dat), _mm256_shuffle_epi8($sc.6, hi));
        _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, $sc.4)) as u32
    }};
    (@val_mask avx2, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8($dat, $sc.0), $dat);
        let tab = _mm256_cmpeq_epi8($dat, $sc.1);
        let del = _mm256_cmpeq_epi8($dat, $sc.2);
        _mm256_movemask_epi8(_mm256_or_si256(_mm256_andnot_si256(tab, lt20), del)) as u32
    }};
    (@name_mask sse42, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        let hi = _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.3);
        let tchar_ok = _mm_and_si128(_mm_shuffle_epi8($sc.5, $dat), _mm_shuffle_epi8($sc.6, hi));
        _mm_movemask_epi8(_mm_cmpeq_epi8(tchar_ok, $sc.4)) as u16
    }};
    (@val_mask sse42, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8($dat, $sc.0), $dat);
        let tab = _mm_cmpeq_epi8($dat, $sc.1);
        let del = _mm_cmpeq_epi8($dat, $sc.2);
        _mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(tab, lt20), del)) as u16
    }};
    (@init avx512, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            use core::arch::x86_64::*;
            let z = _mm512_setzero_si512();
            (_mm512_set1_epi8(32i8), _mm512_set1_epi8(9i8), _mm512_set1_epi8(127i8), _mm512_set1_epi8(15i8), z,
             unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
             unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) }, z)
        };
        let (mut $block_end, mut $bad_name_mask, mut $bad_val_mask, mut $mask_state): (usize, u64, u64, u8) = (0, 0, 0, $init_state);
    };
    (@init avx2_64, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            use core::arch::x86_64::*;
            let z = _mm256_setzero_si256();
            (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(9), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z,
             unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
             unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) }, z, z)
        };
        let (mut $block_end, mut $bad_name_mask, mut $bad_val_mask, mut $mask_state): (usize, u64, u64, u8) = (0, 0, 0, $init_state);
    };
    (@init avx2, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
            #[cfg(target_arch = "x86")] use core::arch::x86::*;
            let z = _mm256_setzero_si256();
            (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(9), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z,
             unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
             unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) }, z)
        };
        let (mut $block_end, mut $bad_name_mask, mut $bad_val_mask, mut $mask_state): (usize, u32, u32, u8) = (0, 0, 0, $init_state);
    };
    (@init sse42, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
            #[cfg(target_arch = "x86")] use core::arch::x86::*;
            let z = _mm_setzero_si128();
            (_mm_set1_epi8(0x1f), _mm_set1_epi8(9), _mm_set1_epi8(127), _mm_set1_epi8(15), z,
             unsafe { _mm_loadu_si128($tchar_a_ptr as *const __m128i) },
             unsafe { _mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i) }, z)
        };
        let (mut $block_end, mut $bad_name_mask, mut $bad_val_mask, mut $mask_state): (usize, u16, u16, u8) = (0, 0, 0, $init_state);
    };
    (@load avx512, $ptr:expr, $bp:expr) => {
        unsafe { core::arch::x86_64::_mm512_loadu_si512(($ptr).add($bp) as *const core::arch::x86_64::__m512i) }
    };
    (@load avx2, $ptr:expr, $bp:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) }
    }};
    (@load sse42, $ptr:expr, $bp:expr) => {{
        #[cfg(target_arch = "x86_64")] use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")] use core::arch::x86::*;
        unsafe { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) }
    }};
    (@ensure_name $isa:ident, $width:literal, lazy, $sc:ident, $ptr:expr, $total:expr, $p:expr, $block_end:ident, $bad_name_mask:ident, $mask_state:ident, $preserve:expr) => {{
        if !($p < $block_end) {
            let bp = if $total - $p >= $width { $p } else { $total - $width };
            $block_end = bp + $width;
            let dat = crate::simd::simd_block_scanner!(@load $isa, $ptr, bp);
            $sc.7 = dat;
            $bad_name_mask = crate::simd::simd_block_scanner!(@name_mask $isa, $sc, dat);
            $mask_state = ($mask_state & $preserve) | 1;
        } else if ($mask_state & 1) == 0 {
            let dat = $sc.7;
            $bad_name_mask = crate::simd::simd_block_scanner!(@name_mask $isa, $sc, dat);
            $mask_state |= 1;
        }
    }};
    (@ensure_name avx2_64, lazy, $sc:ident, $ptr:expr, $total:expr, $p:expr, $block_end:ident, $bad_name_mask:ident, $mask_state:ident, $preserve:expr) => {{
        if !($p < $block_end) {
            let bp = if $total - $p >= 64 { $p } else { $total - 64 };
            $block_end = bp + 64;
            let d0 = crate::simd::simd_block_scanner!(@load avx2, $ptr, bp);
            let d1 = crate::simd::simd_block_scanner!(@load avx2, $ptr, bp + 32);
            $sc.7 = d0;
            $sc.8 = d1;
            $bad_name_mask = (crate::simd::simd_block_scanner!(@name_mask avx2, $sc, d0) as u64)
                | ((crate::simd::simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32);
            $mask_state = ($mask_state & $preserve) | 1;
        } else if ($mask_state & 1) == 0 {
            $bad_name_mask = (crate::simd::simd_block_scanner!(@name_mask avx2, $sc, $sc.7) as u64)
                | ((crate::simd::simd_block_scanner!(@name_mask avx2, $sc, $sc.8) as u64) << 32);
            $mask_state |= 1;
        }
    }};
    (@ensure_value $isa:ident, $width:literal, lazy, $sc:ident, $ptr:expr, $total:expr, $eof_bound:expr, $p:ident, $block_end:ident, $bad_val_mask:ident, $mask_state:ident, $preserve:expr, $eof_ret:expr) => {{
        if !($p < $block_end) {
            let ptr = $ptr;
            loop {
                let is_full = $total - $p >= $width;
                let bp = if is_full { $p } else { $total - $width };
                let dat = crate::simd::simd_block_scanner!(@load $isa, ptr, bp);
                let m = crate::simd::simd_block_scanner!(@val_mask $isa, $sc, dat);
                if is_full && m == 0 {
                    $p += $width;
                    if $p >= $eof_bound { return $eof_ret; }
                    continue;
                }
                $block_end = bp + $width;
                $sc.7 = dat;
                $bad_val_mask = m;
                $mask_state = ($mask_state & $preserve) | 2;
                break;
            }
        } else if ($mask_state & 2) == 0 {
            let dat = $sc.7;
            $bad_val_mask = crate::simd::simd_block_scanner!(@val_mask $isa, $sc, dat);
            $mask_state |= 2;
        }
    }};
    (@ensure_value avx2_64, lazy, $sc:ident, $ptr:expr, $total:expr, $eof_bound:expr, $p:ident, $block_end:ident, $bad_val_mask:ident, $mask_state:ident, $preserve:expr, $eof_ret:expr) => {{
        if !($p < $block_end) {
            let ptr = $ptr;
            loop {
                let is_full = $total - $p >= 64;
                let bp = if is_full { $p } else { $total - 64 };
                let d0 = crate::simd::simd_block_scanner!(@load avx2, ptr, bp);
                let d1 = crate::simd::simd_block_scanner!(@load avx2, ptr, bp + 32);
                let m = (crate::simd::simd_block_scanner!(@val_mask avx2, $sc, d0) as u64)
                    | ((crate::simd::simd_block_scanner!(@val_mask avx2, $sc, d1) as u64) << 32);
                if is_full && m == 0 {
                    $p += 64;
                    if $p >= $eof_bound { return $eof_ret; }
                    continue;
                }
                $block_end = bp + 64;
                $sc.7 = d0;
                $sc.8 = d1;
                $bad_val_mask = m;
                $mask_state = ($mask_state & $preserve) | 2;
                break;
            }
        } else if ($mask_state & 2) == 0 {
            $bad_val_mask = (crate::simd::simd_block_scanner!(@val_mask avx2, $sc, $sc.7) as u64)
                | ((crate::simd::simd_block_scanner!(@val_mask avx2, $sc, $sc.8) as u64) << 32);
            $mask_state |= 2;
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) use simd_block_scanner;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! tier_loop {
    ($buf:ident, $headers:ident, $pos:ident, $total:ident, $block_end:ident, $block_w:expr, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident, $fused:expr) => {
        'tier: {
            let hptr = $headers.as_mut_ptr().cast::<Header>();
            let mut hcur = hptr;
            // SAFETY: `hptr` points to `$headers.len()` writable `Header` slots.
            let hend = unsafe { hptr.add($headers.len()) };
            loop {
                if $pos >= $total {
                    return Err(Error::Incomplete);
                }
                // SAFETY: pos < total, checked above.
                let b0 = unsafe { *$buf.get_unchecked($pos) };
                if b0 < 32 {
                    if b0 == b'\r' {
                        if $pos + 1 >= $total {
                            return Err(Error::Incomplete);
                        }
                        if unsafe { *$buf.get_unchecked($pos + 1) } != b'\n' {
                            return Err(Error::Invalid);
                        }
                        $pos += 2;
                        break;
                    }
                    if b0 == b'\n' {
                        $pos += 1;
                        break;
                    }
                    return Err(Error::Invalid);
                }
                if hcur >= hend {
                    return Err(if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders });
                }
                let nstart = $pos;
                let colon_pos: usize;
                {
                    let mut sp = $pos;
                    loop {
                        ensure_name!(sp);
                        let off = $block_w - ($block_end - sp);
                        let comb = $bad_name_mask >> off;
                        if comb == 0 {
                            if $block_end >= $total {
                                return Err(Error::Incomplete);
                            }
                            sp = $block_end;
                            continue;
                        }
                        let idx = comb.trailing_zeros() as usize;
                        // SAFETY: sp + idx < block_end <= total.
                        let b = unsafe { *$buf.get_unchecked(sp + idx) };
                        if b == b':' {
                            colon_pos = sp + idx;
                            break;
                        }
                        if $fused && b == b'_' {
                            break 'tier unsafe {
                                fused_underscore_tail(
                                    $buf,
                                    nstart,
                                    hcur,
                                    hend,
                                    ($mask_state & 4) != 0,
                                )
                            }
                            .map(|(p, hc, ac, us)| {
                                (p, unsafe { hc.offset_from(hptr) as usize }, ac, us)
                            });
                        }
                        return Err(Error::Invalid);
                    }
                }
                if colon_pos == nstart {
                    return Err(Error::Invalid);
                }
                let nlen = colon_pos - nstart;
                if colon_pos + 1 >= $total {
                    return Err(Error::Incomplete);
                }
                let name_packed = (nstart as u32 as u64) | ((nlen as u32 as u64) << 32);
                const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
                let (eol_pos, is_cr, next_pos): (usize, bool, usize);
                {
                    let mut sp = colon_pos + 1;
                    loop {
                        ensure_value!(sp);
                        let off = $block_w - ($block_end - sp);
                        let comb = $bad_val_mask >> off;
                        if comb == 0 {
                            if $block_end >= $total {
                                return Err(Error::Incomplete);
                            }
                            sp = $block_end;
                            continue;
                        }
                        let idx = comb.trailing_zeros() as usize;
                        let at = sp + idx;
                        // SAFETY: at < block_end <= total.
                        if at + 1 < $total {
                            let w = unsafe {
                                core::ptr::read_unaligned($buf.as_ptr().add(at) as *const u16)
                            }
                            .to_le();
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
                        return Err(if eb == b'\r' { Error::Incomplete } else { Error::Invalid });
                    }
                }
                let mut vstart = colon_pos + 1;
                vstart += (unsafe { *$buf.get_unchecked(vstart) } == b' ') as usize;
                if vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                    vstart += 1;
                    while vstart < eol_pos && unsafe { *$buf.get_unchecked(vstart) } <= b' ' {
                        vstart += 1;
                    }
                }
                let mut vend = eol_pos;
                while vend > vstart && unsafe { *$buf.get_unchecked(vend - 1) } <= 32 {
                    vend -= 1;
                }
                $pos = next_pos;
                unsafe {
                    let val_packed =
                        (vstart as u32 as u64) | (((vend - vstart) as u32 as u64) << 32);
                    let p = hcur as *mut u64;
                    core::ptr::write_unaligned(p, name_packed);
                    core::ptr::write_unaligned(p.add(1), val_packed);
                }
                if $fused {
                    $mask_state &= !((!is_cr as u8) << 2);
                }
                // SAFETY: hcur < hend was checked above.
                hcur = unsafe { hcur.add(1) };
            }
            // SAFETY: hcur >= hptr and both point into `$headers`.
            Ok(($pos, unsafe { hcur.offset_from(hptr) as usize }, ($mask_state & 4) != 0, false))
        }
    };
}

macro_rules! define_tier_entry {
    (@request $($rest:tt)*) => {
        define_tier_entry!(@impl RequestHead, reset_request_head,
            (method_span, path_span, version_val, pos),
            |o| { o.method = method_span; o.path = path_span; o.version = version_val; },
            version_val, pos; $($rest)*);
    };
    (@response $($rest:tt)*) => {
        define_tier_entry!(@impl ResponseHead, reset_response_head,
            (version_val, code, reason_span, pos),
            |o| { o.version = version_val; o.code = code; o.reason = reason_span; },
            version_val, pos; $($rest)*);
    };
    (
        @impl $Head:ty, $reset:ident, $line_pat:pat, |$out_bind:ident| $assign:block, $ver_id:ident, $pos_id:ident;
        cfg: $cfg:meta,
        target_feature: $tf:meta,
        entry: $entry:ident,
        fused: $fused:ident,
        accum: $accum:ident,
        check_total: |$total:ident, $out:ident| $check_total:block,
        line: |$lbuf:ident| $line_expr:expr,
        headers: |$hbuf:ident, $htotal:ident, $hpos:ident, $hver:ident, $headers:ident, $hacc:ident| $hdr_expr:expr
    ) => {
        #[$cfg] #[$tf] #[inline]
        pub(crate) unsafe fn $entry(buf: &[u8], out: &mut $Head, headers: &mut [core::mem::MaybeUninit<Header>]) -> Result<usize, Error> {
            unsafe { $accum::<false>(buf, out, headers, None) }
        }
        #[$cfg] #[$tf] #[inline]
        pub(crate) unsafe fn $fused(buf: &[u8], out: &mut $Head, headers: &mut [core::mem::MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> {
            unsafe { $accum::<true>(buf, out, headers, Some(accum)) }
        }
        #[$cfg] #[$tf] #[inline]
        unsafe fn $accum<const FUSED: bool>(buf: &[u8], out: &mut $Head, headers: &mut [core::mem::MaybeUninit<Header>], accum: Option<&mut FramingState>) -> Result<usize, Error> {
            let $total = buf.len();
            let $out = out;
            $check_total
            let $lbuf = buf;
            let $line_pat = match $line_expr {
                Ok(v) => v,
                Err(e) => { crate::span::$reset($out); return Err(e); }
            };
            { let $out_bind = &mut *$out; $assign }
            let ($hbuf, $htotal, $hpos, $hver, $headers, $hacc) = (buf, $total, $pos_id, $ver_id, headers, accum);
            match $hdr_expr {
                Ok((end, count)) => { $out.count = count; Ok(end) }
                Err(e) => { crate::span::$reset($out); Err(e) }
            }
        }
    };
}

macro_rules! simd_cfg_dispatch {
    (
        x86_64_avx512: $x64_512:expr,
        x86_64_avx2: $x64_2:expr,
        x86_64_sse42: $x64_s42:expr,
        x86_64_none: $x64_none:expr,
        x86_avx2: $x86_2:expr,
        x86_sse42: $x86_s42:expr,
        x86_none: $x86_none:expr,
        aarch64: $a64:expr,
        other: $other:expr $(,)?
    ) => {{
        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx2"
        ))]
        {
            $x64_512
        }
        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "avx2",
            not(all(target_feature = "avx512f", target_feature = "avx512bw"))
        ))]
        {
            $x64_2
        }
        #[cfg(all(
            target_arch = "x86_64",
            target_feature = "sse4.2",
            not(target_feature = "avx2")
        ))]
        {
            $x64_s42
        }
        #[cfg(all(
            target_arch = "x86_64",
            not(any(target_feature = "sse4.2", target_feature = "avx2"))
        ))]
        {
            $x64_none
        }
        #[cfg(all(target_arch = "x86", target_feature = "avx2"))]
        {
            $x86_2
        }
        #[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
        {
            $x86_s42
        }
        #[cfg(all(
            target_arch = "x86",
            not(any(target_feature = "sse4.2", target_feature = "avx2"))
        ))]
        {
            $x86_none
        }
        #[cfg(target_arch = "aarch64")]
        {
            $a64
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            $other
        }
    }};
}
pub(crate) use simd_cfg_dispatch;

macro_rules! dispatch_simd {
    ($len:expr, avx512: $avx512:expr, avx2: $avx2:expr, sse42: $sse42:expr, neon: $neon:expr $(,)?) => {
        crate::simd::simd_cfg_dispatch! {
            x86_64_avx512: if $len >= 64 { $avx512 } else if $len >= 32 { $avx2 } else if $len >= 16 { $sse42 },
            x86_64_avx2: if $len >= 32 { $avx2 } else if $len >= 16 { $sse42 },
            x86_64_sse42: if $len >= 16 { $sse42 },
            x86_64_none: {
                let f = crate::simd::feature_bits();
                if f & crate::simd::FEAT_AVX512 != 0 && $len >= 64 { $avx512 }
                else if f & crate::simd::FEAT_AVX2 != 0 && $len >= 32 { $avx2 }
                else if f & crate::simd::FEAT_SSE42 != 0 && $len >= 16 { $sse42 }
            },
            x86_avx2: if $len >= 32 { $avx2 } else if $len >= 16 { $sse42 },
            x86_sse42: if $len >= 16 { $sse42 },
            x86_none: {
                let f = crate::simd::feature_bits();
                if f & crate::simd::FEAT_AVX2 != 0 && $len >= 32 { $avx2 }
                else if f & crate::simd::FEAT_SSE42 != 0 && $len >= 16 { $sse42 }
            },
            aarch64: if $len >= 16 { $neon },
            other: {},
        }
    };
    (@feat $feat:expr, $len:expr, avx512($a512_min:expr): $avx512:expr, avx2($a2_min:expr): $avx2:expr, sse42($s42_min:expr): $sse42:expr, neon($neon_min:expr): $neon:expr $(,)?) => {{
        #[cfg(target_arch = "x86_64")]
        {
            if ($feat & crate::simd::FEAT_AVX512) != 0 && $len >= $a512_min { $avx512 }
            if ($feat & crate::simd::FEAT_AVX2) != 0 && $len >= $a2_min { $avx2 }
            if ($feat & crate::simd::FEAT_SSE42) != 0 && $len >= $s42_min { $sse42 }
        }
        #[cfg(target_arch = "x86")]
        {
            if ($feat & crate::simd::FEAT_AVX2) != 0 && $len >= $a2_min { $avx2 }
            if ($feat & crate::simd::FEAT_SSE42) != 0 && $len >= $s42_min { $sse42 }
        }
        #[cfg(target_arch = "aarch64")] { let _ = $feat; if $len >= $neon_min { $neon } }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))] { let _ = ($feat, $len); }
    }};
}
pub(crate) use dispatch_simd;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) fn encode_hdr_res(res: Result<(usize, usize, bool, bool), Error>) -> u64 {
    match res {
        Ok((end, count, all_crlf, has_underscore)) => {
            debug_assert!(count <= 0x1fff_ffff);
            (end as u32 as u64)
                | (((count as u64) & 0x1fff_ffff) << 32)
                | ((has_underscore as u64) << 61)
                | ((all_crlf as u64) << 62)
        }
        Err(Error::Incomplete) => u64::MAX,
        Err(Error::Invalid) => u64::MAX - 1,
        Err(Error::TooManyHeaders) => u64::MAX - 2,
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
fn decode_hdr_res_with_underscores(
    buf: &[u8],
    version_val: u8,
    headers: &[Header],
    all_crlf: bool,
    a: &mut FramingState,
) {
    for &h in headers {
        a.header(buf, h.name, h.value, version_val, all_crlf);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn decode_hdr_res<const FUSED: bool>(
    r: u64,
    buf: &[u8],
    version_val: u8,
    headers: &mut [core::mem::MaybeUninit<Header>],
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    if r >= u64::MAX - 2 {
        return Err(match r {
            u64::MAX => Error::Incomplete,
            x if x == u64::MAX - 1 => Error::Invalid,
            _ => Error::TooManyHeaders,
        });
    }
    let end = (r as u32) as usize;
    let count = ((r >> 32) & 0x1fff_ffff) as usize;
    debug_assert!(count <= headers.len());
    if FUSED {
        if let Some(a) = accum {
            let has_underscore = ((r >> 61) & 1) != 0;
            let all_crlf = (r >> 62) != 0;
            a.record_crlf(all_crlf);
            // SAFETY: 0..count were initialized by the SIMD header loop.
            let init =
                unsafe { core::slice::from_raw_parts(headers.as_ptr().cast::<Header>(), count) };
            if !has_underscore {
                a.headers_no_underscores(buf, init, version_val);
            } else {
                decode_hdr_res_with_underscores(buf, version_val, init, all_crlf, a);
            }
        }
    }
    Ok((end, count))
}

// ---------------------------------------------------------------------------
// Runtime CPU feature detection and span parse dispatch
// ---------------------------------------------------------------------------

pub(crate) const FEAT_SSE42: u8 = 1;
pub(crate) const FEAT_AVX2: u8 = 2;
pub(crate) const FEAT_AVX512: u8 = 4;

#[inline(always)]
pub(crate) fn feature_bits() -> u8 {
    static CACHED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    let v = CACHED.load(core::sync::atomic::Ordering::Relaxed);
    if v != 0 {
        return v - 1;
    }
    let bits = compute_feature_bits();
    CACHED.store(bits + 1, core::sync::atomic::Ordering::Relaxed);
    bits
}

#[cold]
#[inline(never)]
fn compute_feature_bits() -> u8 {
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
    {
        let mut b = 0u8;
        if std::is_x86_feature_detected!("sse4.2") {
            b |= FEAT_SSE42;
        }
        if std::is_x86_feature_detected!("avx2") {
            b |= FEAT_AVX2;
        }
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512f") {
            b |= FEAT_AVX512;
        }
        b
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
    unsafe {
        let leaf1 = __cpuid_count(1, 0);
        let mut b = 0u8;
        if (leaf1.ecx >> 20) & 1 == 1 {
            b |= FEAT_SSE42;
        }
        if (leaf1.ecx >> 27) & 1 == 1 && (leaf1.ecx >> 28) & 1 == 1 {
            let xcr0 = _xgetbv(0);
            if (xcr0 & 0x6) == 0x6 {
                let leaf7 = __cpuid_count(7, 0);
                if (leaf7.ebx >> 5) & 1 == 1 {
                    b |= FEAT_AVX2;
                }
                if (xcr0 & 0xe6) == 0xe6
                    && ((leaf7.ebx >> 16) & 1 == 1)
                    && ((leaf7.ebx >> 30) & 1 == 1)
                {
                    b |= FEAT_AVX512;
                }
            }
        }
        b
    }
    #[cfg(not(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(target_arch = "x86_64", not(feature = "std"))
    )))]
    {
        0
    }
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn has_avx512() -> bool {
    cfg!(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw"))
        || (feature_bits() & FEAT_AVX512 != 0)
}
#[cfg(test)]
#[inline(always)]
pub(crate) fn has_avx2() -> bool {
    cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2"))
        || (feature_bits() & FEAT_AVX2 != 0)
}
#[cfg(test)]
#[inline(always)]
pub(crate) fn has_sse42() -> bool {
    cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse4.2"))
        || (feature_bits() & FEAT_SSE42 != 0)
}

macro_rules! define_dispatch {
    (@guard $buf:ident, $scalar:path, ($($arg:ident),*), ) => {};
    (@guard $buf:ident, $scalar:path, ($($arg:ident),*), $min_len:expr) => {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if $buf.len() < $min_len { return unsafe { $scalar($buf $(, $arg)*) }; }
    };
    (@avx512 $buf:ident, $small:path, $big:path, ($($arg:ident),*)) => {
        if $buf.len() >= 32 && $buf.len() < 64 { unsafe { $small($buf $(, $arg)*) } } else { unsafe { $big($buf $(, $arg)*) } }
    };
    (@avx2 $buf:ident, $small:path, $big:path, ($($arg:ident),*)) => {
        if $buf.len() < 80 { unsafe { $small($buf $(, $arg)*) } } else { unsafe { $big($buf $(, $arg)*) } }
    };
    (
        fn $name:ident(buf: &[u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty {
            $(min_simd_len: $min_len:expr,)?
            avx512_small: $avx512_small:path,
            avx512: $avx512:path,
            avx2_small: $avx2_small:path,
            avx2: $avx2:path,
            sse42: $sse42:path,
            neon: $neon:path,
            scalar: $scalar:path,
        }
    ) => {
        #[inline(always)]
        pub(crate) unsafe fn $name(buf: &[u8] $(, $arg: $ty)*) -> $ret {
            define_dispatch!(@guard buf, $scalar, ($($arg),*), $($min_len)?);
            simd_cfg_dispatch! {
                x86_64_avx512: define_dispatch!(@avx512 buf, $avx512_small, $avx512, ($($arg),*)),
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 {
                    define_dispatch!(@avx512 buf, $avx512_small, $avx512, ($($arg),*))
                } else {
                    define_dispatch!(@avx2 buf, $avx2_small, $avx2, ($($arg),*))
                },
                x86_64_sse42: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $avx512_small, $avx512, ($($arg),*)) }
                    else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $avx2_small, $avx2, ($($arg),*)) }
                    else { unsafe { $sse42(buf $(, $arg)*) } }
                },
                x86_64_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $avx512_small, $avx512, ($($arg),*)) }
                    else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $avx2_small, $avx2, ($($arg),*)) }
                    else if f & FEAT_SSE42 != 0 { unsafe { $sse42(buf $(, $arg)*) } }
                    else { unsafe { $scalar(buf $(, $arg)*) } }
                },
                x86_avx2: unsafe { $avx2(buf $(, $arg)*) },
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { unsafe { $avx2(buf $(, $arg)*) } } else { unsafe { $sse42(buf $(, $arg)*) } },
                x86_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX2 != 0 { unsafe { $avx2(buf $(, $arg)*) } }
                    else if f & FEAT_SSE42 != 0 { unsafe { $sse42(buf $(, $arg)*) } }
                    else { unsafe { $scalar(buf $(, $arg)*) } }
                },
                aarch64: unsafe { $neon(buf $(, $arg)*) },
                other: unsafe { $scalar(buf $(, $arg)*) },
            }
        }
    };
}

define_dispatch! {
    fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut [core::mem::MaybeUninit<Header>]) -> Result<usize, Error> {
        avx512_small: parse_request_tight_small, avx512: parse_request_tight,
        avx2_small: parse_request_avx2_small, avx2: parse_request_avx2,
        sse42: parse_request_sse42, neon: parse_request_neon, scalar: scalar_parse_request,
    }
}
define_dispatch! {
    fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut [core::mem::MaybeUninit<Header>]) -> Result<usize, Error> {
        avx512_small: parse_response_tight_small, avx512: parse_response_tight,
        avx2_small: parse_response_avx2_small, avx2: parse_response_avx2,
        sse42: parse_response_sse42, neon: parse_response_neon, scalar: scalar_parse_response,
    }
}
define_dispatch! {
    fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [core::mem::MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: parse_request_tight_small_fused, avx512: parse_request_tight_fused,
        avx2_small: parse_request_avx2_small_fused, avx2: parse_request_avx2_fused,
        sse42: parse_request_sse42_fused, neon: parse_request_neon_fused, scalar: scalar_parse_request_fused,
    }
}
define_dispatch! {
    fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [core::mem::MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: parse_response_tight_small_fused, avx512: parse_response_tight_fused,
        avx2_small: parse_response_avx2_small_fused, avx2: parse_response_avx2_fused,
        sse42: parse_response_sse42_fused, neon: parse_response_neon_fused, scalar: scalar_parse_response_fused,
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_headers_avx512_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    let r = unsafe { avx512_parse_headers_into::<false>(buf, 0, headers) };
    unsafe { decode_hdr_res::<false>(r, buf, 0, headers, None) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_headers_avx2_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    let r = unsafe { avx2_parse_headers_into::<false>(buf, 0, headers) };
    unsafe { decode_hdr_res::<false>(r, buf, 0, headers, None) }
}
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, not(target_feature = "avx2"))
))]
#[inline(always)]
unsafe fn parse_headers_sse42_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    unsafe { sse42_parse_headers_into::<false>(buf, 0, 0, headers, None) }
}
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn parse_headers_neon_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    if buf.len() >= 64 {
        unsafe { neon_parse_headers_into::<false>(buf, 0, 0, headers, None) }
    } else {
        unsafe { parse_headers_swar_raw(buf, headers) }
    }
}
#[cold]
#[inline(never)]
unsafe fn parse_headers_swar_raw(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    swar_parse_headers_into_const::<false>(buf, 0, 0, headers, None)
}

#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) unsafe fn parse_headers_avx512(
    buf: &[u8],
    out: &mut [Header],
) -> Result<(usize, usize), Error> {
    let h = crate::span::headers_as_uninit_mut(out);
    if buf.len() >= 64 {
        unsafe { parse_headers_avx512_raw(buf, h) }
    } else {
        unsafe { parse_headers_swar_raw(buf, h) }
    }
}
#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) unsafe fn parse_headers_avx2(
    buf: &[u8],
    out: &mut [Header],
) -> Result<(usize, usize), Error> {
    let h = crate::span::headers_as_uninit_mut(out);
    if buf.len() >= 32 {
        unsafe { parse_headers_avx2_raw(buf, h) }
    } else {
        unsafe { parse_headers_swar_raw(buf, h) }
    }
}
#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) unsafe fn parse_headers_sse42(
    buf: &[u8],
    out: &mut [Header],
) -> Result<(usize, usize), Error> {
    let h = crate::span::headers_as_uninit_mut(out);
    if buf.len() >= 16 {
        unsafe { parse_headers_sse42_raw(buf, h) }
    } else {
        unsafe { parse_headers_swar_raw(buf, h) }
    }
}
#[cfg(all(test, target_arch = "aarch64"))]
pub(crate) unsafe fn parse_headers_neon(
    buf: &[u8],
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> Result<(usize, usize), Error> {
    unsafe { parse_headers_neon_raw(buf, headers) }
}

define_dispatch! {
    fn dispatch_parse_headers(buf: &[u8], headers: &mut [core::mem::MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
        min_simd_len: 32,
        avx512_small: parse_headers_avx2_raw, avx512: parse_headers_avx512_raw,
        avx2_small: parse_headers_avx2_raw, avx2: parse_headers_avx2_raw,
        sse42: parse_headers_sse42_raw, neon: parse_headers_neon_raw, scalar: parse_headers_swar_raw,
    }
}

// ---------------------------------------------------------------------------
// x86 / x86_64 SIMD tiers: AVX-512, AVX2, SSE4.2
// ---------------------------------------------------------------------------

/// Shared 16-byte SWAR short-path prefix scan for AVX-512 and AVX2 request lines.
/// Returns `Ok(Ok(space_pos))` on finding SP, `Ok(Err(next_q))` to continue on
/// the long SIMD path, or `Err(Error::Invalid)` on an invalid byte.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
fn path_scan_short_16<const SCALAR_TAIL: bool>(
    buf: &[u8],
    pstart: usize,
) -> Result<Result<usize, usize>, Error> {
    let total = buf.len();
    let ptr = buf.as_ptr();
    let mut q = pstart;
    let limit = pstart + 16;
    while q + 8 <= total && q + 8 <= limit {
        // SAFETY: q + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(q) as *const u64) }.to_le();
        let stop = crate::span::path_stop_mask(chunk);
        if stop != 0 {
            let at = q + (stop.trailing_zeros() as usize) / 8;
            // SAFETY: at < q + 8 <= total.
            return if unsafe { *ptr.add(at) } == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) };
        }
        q += 8;
    }
    if SCALAR_TAIL {
        while q < total && q < limit {
            // SAFETY: q < total.
            let b = unsafe { *ptr.add(q) };
            if b == b' ' {
                return Ok(Ok(q));
            }
            if !(33..=126).contains(&b) {
                return Err(Error::Invalid);
            }
            q += 1;
        }
    }
    Ok(Err(q))
}

#[cfg(target_arch = "x86_64")]
define_tier_entry! {
    @request
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw"),
    entry: parse_request_tight, fused: parse_request_tight_fused, accum: parse_request_tight_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| unsafe { parse_request_line_masks(buf) },
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 64 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { let r = unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, headers) }; unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) } }
    }
}
#[cfg(target_arch = "x86_64")]
define_tier_entry! {
    @response
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw"),
    entry: parse_response_tight, fused: parse_response_tight_fused, accum: parse_response_tight_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 64 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { let r = unsafe { avx512_parse_headers_into::<FUSED>(buf, pos, headers) }; unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) } }
    }
}
#[cfg(target_arch = "x86_64")]
define_tier_entry! {
    @response
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2"),
    entry: parse_response_tight_small, fused: parse_response_tight_small_fused, accum: parse_response_tight_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, _total, pos, version_val, headers, accum| {
        let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) };
        unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) }
    }
}
#[cfg(target_arch = "x86_64")]
define_tier_entry! {
    @request
    cfg: cfg(target_arch = "x86_64"),
    target_feature: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2"),
    entry: parse_request_tight_small, fused: parse_request_tight_small_fused, accum: parse_request_tight_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| unsafe { parse_request_line_masks(buf) },
    headers: |buf, _total, pos, version_val, headers, accum| {
        let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) };
        unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline(never)]
pub(crate) unsafe fn avx512_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> u64 {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let tchar_a_ptr = if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() };
    simd_block_scanner!(@init avx512, lazy, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state = 4);
    macro_rules! ensure_name { ($p:expr) => { simd_block_scanner!(@ensure_name avx512, 64, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 4) }; }
    macro_rules! ensure_value { ($p:ident) => { simd_block_scanner!(@ensure_value avx512, 64, lazy, sc, ptr, total, total, $p, block_end, bad_val_mask, mask_state, 4, Err(Error::Incomplete)) }; }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        tier_loop!(
            buf,
            headers,
            pos,
            total,
            block_end,
            64usize,
            bad_name_mask,
            bad_val_mask,
            mask_state,
            FUSED
        )
    })();
    encode_hdr_res(res)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline(never)]
unsafe fn parse_request_line_masks_long(buf: &[u8], q: usize) -> Result<usize, Error> {
    let total = buf.len();
    if q >= total {
        return Err(Error::Incomplete);
    }
    let (sp_v, lt32_v, del_v, hi_v) = (
        _mm512_set1_epi8(32i8),
        _mm512_set1_epi8(32i8),
        _mm512_set1_epi8(127i8),
        _mm512_set1_epi8(-128i8),
    );
    let mut bs = q;
    loop {
        if bs >= total {
            return Err(Error::Incomplete);
        }
        let (dat, keep) = if bs + 64 <= total {
            (unsafe { _mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i) }, u64::MAX)
        } else {
            let keep = (1u64 << (total - bs)) - 1;
            // SAFETY: `total - bs` is in `1..=63`; masked-off lanes do not fault.
            (unsafe { _mm512_maskz_loadu_epi8(keep, buf.as_ptr().add(bs) as *const i8) }, keep)
        };
        let sp_m = _mm512_cmpeq_epu8_mask(dat, sp_v) & keep;
        let bad_m =
            (_mm512_cmplt_epu8_mask(dat, lt32_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep;
        let hi_m = _mm512_cmpge_epu8_mask(dat, hi_v) & keep;
        match (
            if sp_m != 0 { Some(sp_m.trailing_zeros() as usize) } else { None },
            if bad_m != 0 { Some(bad_m.trailing_zeros() as usize) } else { None },
        ) {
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
pub(crate) unsafe fn parse_request_line_masks(
    buf: &[u8],
) -> Result<(Span, Span, u8, usize), Error> {
    let (method_span, pstart) = crate::span::request_line_prefix(buf, 0)?;
    let path_end = match path_scan_short_16::<true>(buf, pstart) {
        Ok(Ok(pe)) => {
            if pe == pstart {
                return request_line_invalid();
            }
            pe
        }
        Ok(Err(q)) => unsafe { parse_request_line_masks_long(buf, q) }?,
        Err(_) => return request_line_invalid(),
    };
    let path_span = Span { off: pstart as u32, len: (path_end - pstart) as u32 };
    let (version_val, pos) = crate::span::version_and_crlf(buf, path_end + 1)?;
    Ok((method_span, path_span, version_val, pos))
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(
        test,
        not(all(
            target_arch = "x86_64",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx2"
        ))
    )
))]
#[cold]
#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn path_scan_avx2_long(buf: &[u8], mut q: usize) -> crate::span::PathScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if q + 32 <= total {
        let (sp_vec, del_vec) = (_mm256_set1_epi8(0x20), _mm256_set1_epi8(0x7f));
        while q + 32 <= total {
            let dat = unsafe { _mm256_loadu_si256(ptr.add(q) as *const __m256i) };
            let stop = _mm256_movemask_epi8(_mm256_or_si256(
                _mm256_cmpeq_epi8(_mm256_min_epu8(dat, sp_vec), dat),
                _mm256_cmpeq_epi8(_mm256_max_epu8(dat, del_vec), dat),
            )) as u32;
            if stop != 0 {
                let at = q + stop.trailing_zeros() as usize;
                return if unsafe { *ptr.add(at) } == b' ' {
                    crate::span::PathScan::Space(at)
                } else {
                    crate::span::PathScan::Invalid
                };
            }
            q += 32;
        }
    }
    crate::span::path_scan(buf, q)
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(
        test,
        not(all(
            target_arch = "x86_64",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx2"
        ))
    )
))]
#[inline(always)]
unsafe fn parse_request_line_avx2(buf: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    let (method_span, pstart) = crate::span::request_line_prefix(buf, 0)?;
    let pe = match path_scan_short_16::<false>(buf, pstart)? {
        Ok(pe) => {
            if pe == pstart {
                return Err(Error::Invalid);
            }
            pe
        }
        Err(q) => match unsafe { path_scan_avx2_long(buf, q) } {
            crate::span::PathScan::Space(p) => {
                if p == pstart {
                    return Err(Error::Invalid);
                }
                p
            }
            crate::span::PathScan::Invalid => return Err(Error::Invalid),
            crate::span::PathScan::Eof => return Err(Error::Incomplete),
        },
    };
    let path_span = Span { off: pstart as u32, len: (pe - pstart) as u32 };
    let (version_val, next_pos) = crate::span::version_and_crlf(buf, pe + 1)?;
    Ok((method_span, path_span, version_val, next_pos))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @request
    cfg: cfg(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_request_avx2_small, fused: parse_request_avx2_small_fused, accum: parse_request_avx2_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 32 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) }; unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) } }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @response
    cfg: cfg(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_response_avx2_small, fused: parse_response_avx2_small_fused, accum: parse_response_avx2_small_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 32 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) }; unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) } }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @request
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))))),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_request_avx2, fused: parse_request_avx2_fused, accum: parse_request_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| unsafe { parse_request_line_avx2(buf) },
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 32 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else {
            #[cfg(target_arch = "x86_64")]
            let r = if total >= 64 { unsafe { avx2_parse_headers_into_64::<FUSED>(buf, pos, headers) } } else { unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) } };
            #[cfg(target_arch = "x86")]
            let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) };
            unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) }
        }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @response
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))))),
    target_feature: target_feature(enable = "avx2"),
    entry: parse_response_avx2, fused: parse_response_avx2_fused, accum: parse_response_avx2_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 32 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else {
            #[cfg(target_arch = "x86_64")]
            let r = if total >= 64 { unsafe { avx2_parse_headers_into_64::<FUSED>(buf, pos, headers) } } else { unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) } };
            #[cfg(target_arch = "x86")]
            let r = unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) };
            unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_parse_headers_into_64<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> u64 {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let tchar_a_ptr = if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() };
    simd_block_scanner!(@init avx2_64, lazy, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state = 4);
    macro_rules! ensure_name { ($p:expr) => { simd_block_scanner!(@ensure_name avx2_64, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 4) }; }
    macro_rules! ensure_value { ($p:ident) => { simd_block_scanner!(@ensure_value avx2_64, lazy, sc, ptr, total, total, $p, block_end, bad_val_mask, mask_state, 4, Err(Error::Incomplete)) }; }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        tier_loop!(
            buf,
            headers,
            pos,
            total,
            block_end,
            64usize,
            bad_name_mask,
            bad_val_mask,
            mask_state,
            FUSED
        )
    })();
    encode_hdr_res(res)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_parse_headers_into_32<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> u64 {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let tchar_a_ptr = if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() };
    simd_block_scanner!(@init avx2, lazy, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state = 4);
    macro_rules! ensure_name { ($p:expr) => { simd_block_scanner!(@ensure_name avx2, 32, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 4) }; }
    macro_rules! ensure_value { ($p:ident) => { simd_block_scanner!(@ensure_value avx2, 32, lazy, sc, ptr, total, total, $p, block_end, bad_val_mask, mask_state, 4, Err(Error::Incomplete)) }; }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        tier_loop!(
            buf,
            headers,
            pos,
            total,
            block_end,
            32usize,
            bad_name_mask,
            bad_val_mask,
            mask_state,
            FUSED
        )
    })();
    encode_hdr_res(res)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) unsafe fn avx2_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    headers: &mut [core::mem::MaybeUninit<Header>],
) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if buf.len().saturating_sub(pos) >= 64 {
        return unsafe { avx2_parse_headers_into_64::<FUSED>(buf, pos, headers) };
    }
    unsafe { avx2_parse_headers_into_32::<FUSED>(buf, pos, headers) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
pub(crate) unsafe fn sse42_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if total - pos >= 16 {
        let (lo_vec, zero_vec) = (_mm_set1_epi8(15), _mm_setzero_si128());
        let tchar_a_vec = unsafe { _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i) };
        let tchar_b_vec = unsafe { _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i) };
        while total - pos >= 16 {
            let dat = unsafe { _mm_loadu_si128(ptr.add(pos) as *const __m128i) };
            let hi = _mm_and_si128(_mm_srli_epi16::<4>(dat), lo_vec);
            let tchar_ok = _mm_and_si128(
                _mm_shuffle_epi8(tchar_a_vec, dat),
                _mm_shuffle_epi8(tchar_b_vec, hi),
            );
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
            if m == 0 {
                pos += 16;
                continue;
            }
            let at = pos + m.trailing_zeros() as usize;
            return if unsafe { *ptr.add(at) } == b':' {
                SwarNameScan::Colon(at)
            } else {
                SwarNameScan::Invalid
            };
        }
    }
    swar_name_scan(buf, pos)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
pub(crate) unsafe fn sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let (lt20_vec, eq127_vec, tab_vec) =
        (_mm_set1_epi8(0x1f), _mm_set1_epi8(127), _mm_set1_epi8(9));
    let (total, ptr) = (buf.len(), buf.as_ptr());
    while total - pos >= 16 {
        let dat = unsafe { _mm_loadu_si128(ptr.add(pos) as *const __m128i) };
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(dat, lt20_vec), dat);
        let m = _mm_movemask_epi8(_mm_or_si128(
            _mm_andnot_si128(_mm_cmpeq_epi8(dat, tab_vec), lt20),
            _mm_cmpeq_epi8(dat, eq127_vec),
        )) as u32;
        if m == 0 {
            pos += 16;
            continue;
        }
        let at = pos + m.trailing_zeros() as usize;
        return match unsafe { *ptr.add(at) } {
            b'\r' => SwarValueScan::Eol(at, true),
            b'\n' => SwarValueScan::Eol(at, false),
            _ => SwarValueScan::Invalid,
        };
    }
    while pos < total {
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

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) unsafe fn sse42_value_scan(buf: &[u8], vstart: usize) -> SwarValueScan {
    if buf.len() - vstart >= 16 {
        return unsafe { sse42_value_tail(buf, vstart) };
    }
    swar_value_scan(buf, vstart)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) struct Sse42HeaderScanner;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl HeaderScanner for Sse42HeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        unsafe { sse42_name_scan(buf, nstart) }
    }
    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        unsafe { sse42_value_scan(buf, vstart) }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @request
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2")))),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_request_sse42, fused: parse_request_sse42_fused, accum: parse_request_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 16 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, headers, accum) } }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_tier_entry! {
    @response
    cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2")))),
    target_feature: target_feature(enable = "sse4.2"),
    entry: parse_response_sse42, fused: parse_response_sse42_fused, accum: parse_response_sse42_accum,
    check_total: |total, _out| { debug_assert!(total <= MAX_TOTAL); },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 16 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { unsafe { sse42_parse_headers_into::<FUSED>(buf, pos, version_val, headers, accum) } }
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(test, not(target_feature = "avx2"))
))]
#[target_feature(enable = "sse4.2")]
pub(crate) unsafe fn sse42_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    headers: &mut [core::mem::MaybeUninit<Header>],
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    let tchar_a_ptr = if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() };
    simd_block_scanner!(@init sse42, lazy, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state = 4);
    macro_rules! ensure_name { ($p:expr) => { simd_block_scanner!(@ensure_name sse42, 16, lazy, sc, ptr, total, $p, block_end, bad_name_mask, mask_state, 4) }; }
    macro_rules! ensure_value { ($p:ident) => { simd_block_scanner!(@ensure_value sse42, 16, lazy, sc, ptr, total, total, $p, block_end, bad_val_mask, mask_state, 4, Err(Error::Incomplete)) }; }
    let res: Result<(usize, usize, bool, bool), Error> = (|| {
        tier_loop!(
            buf,
            headers,
            pos,
            total,
            block_end,
            16usize,
            bad_name_mask,
            bad_val_mask,
            mask_state,
            FUSED
        )
    })();
    let r = encode_hdr_res(res);
    unsafe { decode_hdr_res::<FUSED>(r, buf, version_val, headers, accum) }
}

// ---------------------------------------------------------------------------
// SWAR fallback & aarch64 NEON tier
// ---------------------------------------------------------------------------

pub(crate) enum SwarNameScan {
    Colon(usize),
    Invalid,
    Eof,
}

#[inline(always)]
pub(crate) fn swar_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    while pos + 4 <= total {
        // SAFETY: pos + 4 <= total.
        let (b0, b1, b2, b3) =
            unsafe { (*ptr.add(pos), *ptr.add(pos + 1), *ptr.add(pos + 2), *ptr.add(pos + 3)) };
        let (ok0, ok1, ok2, ok3) = (
            crate::TOKEN_MAP[b0 as usize],
            crate::TOKEN_MAP[b1 as usize],
            crate::TOKEN_MAP[b2 as usize],
            crate::TOKEN_MAP[b3 as usize],
        );
        if ok0 & ok1 & ok2 & ok3 {
            pos += 4;
            continue;
        }
        let (fp, fb) = if !ok0 {
            (pos, b0)
        } else if !ok1 {
            (pos + 1, b1)
        } else if !ok2 {
            (pos + 2, b2)
        } else {
            (pos + 3, b3)
        };
        return if fb == b':' { SwarNameScan::Colon(fp) } else { SwarNameScan::Invalid };
    }
    while pos < total {
        let b = unsafe { *ptr.add(pos) };
        if crate::TOKEN_MAP[b as usize] {
            pos += 1;
            continue;
        }
        return if b == b':' { SwarNameScan::Colon(pos) } else { SwarNameScan::Invalid };
    }
    SwarNameScan::Eof
}

pub(crate) enum SwarValueScan {
    Eol(usize, bool),
    Invalid,
    Eof,
}

#[inline(always)]
pub(crate) fn value_stop_mask(chunk: u64) -> u64 {
    let lt = chunk.wrapping_sub(0x2020202020202020) & !chunk;
    let xd = chunk ^ 0x7f7f7f7f7f7f7f7f;
    (lt | (xd.wrapping_sub(0x0101010101010101) & !xd)) & 0x8080808080808080
}

#[inline(always)]
pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    while pos + 16 <= total {
        let a = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let sa = value_stop_mask(a);
        if sa == 0 {
            let b = unsafe { core::ptr::read_unaligned(ptr.add(pos + 8) as *const u64) }.to_le();
            let sb = value_stop_mask(b);
            if sb == 0 {
                pos += 16;
                continue;
            }
            let at = pos + 8 + (sb.trailing_zeros() as usize) / 8;
            match unsafe { *ptr.add(at) } {
                b'\r' => return SwarValueScan::Eol(at, true),
                b'\n' => return SwarValueScan::Eol(at, false),
                9 => {
                    pos = at + 1;
                    continue;
                }
                _ => return SwarValueScan::Invalid,
            }
        }
        let at = pos + (sa.trailing_zeros() as usize) / 8;
        match unsafe { *ptr.add(at) } {
            b'\r' => return SwarValueScan::Eol(at, true),
            b'\n' => return SwarValueScan::Eol(at, false),
            9 => pos = at + 1,
            _ => return SwarValueScan::Invalid,
        }
    }
    while pos + 8 <= total {
        let stop = value_stop_mask(
            unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le(),
        );
        if stop == 0 {
            pos += 8;
            continue;
        }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        match unsafe { *ptr.add(at) } {
            b'\r' => return SwarValueScan::Eol(at, true),
            b'\n' => return SwarValueScan::Eol(at, false),
            9 => pos = at + 1,
            _ => return SwarValueScan::Invalid,
        }
    }
    while pos < total {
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

pub(crate) trait HeaderScanner {
    /// # Safety
    /// Caller must ensure any target features required by this scanner are enabled.
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan;
    /// # Safety
    /// Caller must ensure any target features required by this scanner are enabled.
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan;
}

pub(crate) struct SwarHeaderScanner;
impl HeaderScanner for SwarHeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        swar_name_scan(buf, nstart)
    }
    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        swar_value_scan(buf, vstart)
    }
}

/// # Safety
/// Any target features required by `S` must be enabled in the caller.
#[inline(always)]
pub(crate) unsafe fn parse_headers_into_with<const FUSED: bool, S: HeaderScanner>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    headers: &mut [core::mem::MaybeUninit<Header>],
    mut accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let (total, hcap, mut count) = (buf.len(), headers.len(), 0usize);
    loop {
        if pos >= total {
            return Err(Error::Incomplete);
        }
        if buf[pos] == b'\r' {
            if pos + 1 >= total {
                return Err(Error::Incomplete);
            }
            if buf[pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' {
            pos += 1;
            break;
        }
        if buf[pos] <= 32 {
            return Err(Error::Invalid);
        }
        if count >= hcap {
            return Err(Error::TooManyHeaders);
        }
        let nstart = pos;
        let colon_pos = match unsafe { S::scan_name(buf, pos) } {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::Invalid),
            SwarNameScan::Eof => return Err(Error::Incomplete),
        };
        if colon_pos == nstart {
            return Err(Error::Invalid);
        }
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total && (buf[vstart] == b' ' || buf[vstart] == b'\t') {
            vstart += 1;
        }
        if vstart >= total {
            return Err(Error::Incomplete);
        }
        let (eol_pos, is_cr) = match unsafe { S::scan_value(buf, vstart) } {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') {
            vend -= 1;
        }
        pos = if is_cr {
            if eol_pos + 1 >= total {
                return Err(Error::Incomplete);
            }
            if buf[eol_pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let (nspan, vspan) = (
            Span { off: nstart as u32, len: nlen as u32 },
            Span { off: vstart as u32, len: (vend - vstart) as u32 },
        );
        headers[count].write(Header { name: nspan, value: vspan });
        if FUSED {
            if let Some(a) = accum.as_deref_mut() {
                a.header(buf, nspan, vspan, version_val, is_cr);
            }
        }
        count += 1;
    }
    Ok((pos, count))
}

pub(crate) fn swar_parse_headers_into_const<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    headers: &mut [core::mem::MaybeUninit<Header>],
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    // SAFETY: `SwarHeaderScanner` requires no target features.
    unsafe {
        parse_headers_into_with::<FUSED, SwarHeaderScanner>(buf, pos, version_val, headers, accum)
    }
}

pub(crate) trait HeaderSlot: Sized {
    fn write_header(&mut self, h: Header);
    fn slice_as_uninit_mut(slice: &mut [Self]) -> &mut [core::mem::MaybeUninit<Header>];
}
impl HeaderSlot for Header {
    #[inline(always)]
    fn write_header(&mut self, h: Header) {
        *self = h;
    }
    #[inline(always)]
    fn slice_as_uninit_mut(slice: &mut [Self]) -> &mut [core::mem::MaybeUninit<Header>] {
        crate::span::headers_as_uninit_mut(slice)
    }
}
impl HeaderSlot for core::mem::MaybeUninit<Header> {
    #[inline(always)]
    fn write_header(&mut self, h: Header) {
        self.write(h);
    }
    #[inline(always)]
    fn slice_as_uninit_mut(slice: &mut [Self]) -> &mut [core::mem::MaybeUninit<Header>] {
        slice
    }
}

pub(crate) fn swar_parse_headers_resume<H: HeaderSlot>(
    buf: &[u8],
    mut pos: usize,
    headers: &mut [H],
    cursor: &mut ParseCursor,
    mut count: usize,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if count > headers.len() || pos > total || (pos == 0 && count > 0) || cursor.phase > 2 {
        return Err(Error::Invalid);
    }
    macro_rules! incomplete {
        ($ls:expr, $ph:expr, $sc:expr, $ax:expr) => {{
            *cursor = ParseCursor {
                offset: $ls as u32,
                count: count as u32,
                phase: $ph,
                scan: $sc as u32,
                aux: $ax as u32,
            };
            return Err(Error::Incomplete);
        }};
    }
    let (mut hint_phase, mut hint_scan, mut hint_aux) = (0u8, 0usize, 0usize);
    if cursor.offset as usize == pos {
        (hint_phase, hint_scan, hint_aux) =
            (cursor.phase, cursor.scan as usize, cursor.aux as usize);
        match hint_phase {
            0 => {}
            1 if hint_scan >= pos && hint_scan <= total => {}
            2 if hint_aux > pos
                && hint_aux < total
                && buf[hint_aux] == b':'
                && hint_scan > hint_aux
                && hint_scan <= total => {}
            _ => return Err(Error::Invalid),
        }
    }
    loop {
        if pos >= total {
            if hint_phase != 0 {
                incomplete!(pos, hint_phase, hint_scan, hint_aux);
            }
            incomplete!(pos, 0, 0, 0);
        }
        if buf[pos] == b'\r' {
            if pos + 1 >= total {
                incomplete!(pos, 0, 0, 0);
            }
            if buf[pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' {
            pos += 1;
            break;
        }
        if buf[pos] <= 32 {
            return Err(Error::Invalid);
        }
        if count >= headers.len() {
            return Err(Error::TooManyHeaders);
        }
        let nstart = pos;
        let (colon_pos, value_from) = if hint_phase == 2 {
            (hint_aux, hint_scan)
        } else {
            let scan_from = if hint_phase == 1 { hint_scan } else { pos };
            match swar_name_scan(buf, scan_from) {
                SwarNameScan::Colon(c) => (c, 0),
                SwarNameScan::Invalid => return Err(Error::Invalid),
                SwarNameScan::Eof => incomplete!(nstart, 1, total, 0),
            }
        };
        hint_phase = 0;
        if colon_pos == nstart {
            return Err(Error::Invalid);
        }
        let nlen = colon_pos - nstart;
        let vscan = value_from.max(colon_pos + 1);
        if vscan >= total {
            incomplete!(nstart, 2, total, colon_pos);
        }
        let (eol_pos, is_cr) = match swar_value_scan(buf, vscan) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => incomplete!(nstart, 2, total, colon_pos),
        };
        pos = if is_cr {
            if eol_pos + 1 >= total {
                incomplete!(nstart, 2, eol_pos, colon_pos);
            }
            if buf[eol_pos + 1] != b'\n' {
                return Err(Error::Invalid);
            }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let mut vstart = colon_pos + 1;
        while vstart < eol_pos && (buf[vstart] == b' ' || buf[vstart] == b'\t') {
            vstart += 1;
        }
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') {
            vend -= 1;
        }
        headers[count].write_header(Header {
            name: Span { off: nstart as u32, len: nlen as u32 },
            value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
        });
        count += 1;
    }
    Ok((pos, count))
}

#[cfg(target_arch = "aarch64")]
define_tier_entry! {
    @request
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_request_neon, fused: parse_request_neon_fused, accum: parse_request_neon_accum,
    check_total: |total, out| { if total > MAX_TOTAL { crate::span::reset_request_head(out); return Err(Error::Invalid); } },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 64 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, headers, accum) } }
    }
}
#[cfg(target_arch = "aarch64")]
define_tier_entry! {
    @response
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_response_neon, fused: parse_response_neon_fused, accum: parse_response_neon_accum,
    check_total: |total, out| { if total > MAX_TOTAL { crate::span::reset_response_head(out); return Err(Error::Invalid); } },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, headers, accum| {
        if total < 64 { swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, headers, accum) }
        else { unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, headers, accum) } }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
    let (total, ptr, mut sp) = (buf.len(), buf.as_ptr(), nstart);
    if sp + 16 <= total {
        let (tchar_a, tchar_b) =
            unsafe { (vld1q_u8(TCHAR_A.as_ptr()), vld1q_u8(TCHAR_B.as_ptr())) };
        let (lo_mask, zero) = (vdupq_n_u8(0x0f), vdupq_n_u8(0));
        while sp + 16 <= total {
            let dat = unsafe { vld1q_u8(ptr.add(sp)) };
            let ok = vandq_u8(
                vqtbl1q_u8(tchar_a, vandq_u8(dat, lo_mask)),
                vqtbl1q_u8(tchar_b, vshrq_n_u8::<4>(dat)),
            );
            if vmaxvq_u8(vceqq_u8(ok, zero)) != 0 {
                break;
            }
            sp += 16;
        }
    }
    swar_name_scan(buf, sp)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
    let (total, mut sp) = (buf.len(), vstart);
    while sp + 16 <= total {
        let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
        let bm = vorrq_u8(
            vandq_u8(vcltq_u8(dat, vdupq_n_u8(32)), vmvnq_u8(vceqq_u8(dat, vdupq_n_u8(9)))),
            vceqq_u8(dat, vdupq_n_u8(127)),
        );
        if vmaxvq_u8(bm) != 0 {
            break;
        }
        sp += 16;
    }
    swar_value_scan(buf, sp)
}

#[cfg(target_arch = "aarch64")]
pub(crate) struct NeonHeaderScanner;
#[cfg(target_arch = "aarch64")]
impl HeaderScanner for NeonHeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        unsafe { neon_scan_name(buf, nstart) }
    }
    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        unsafe { neon_scan_value(buf, vstart) }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    headers: &mut [core::mem::MaybeUninit<Header>],
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    unsafe {
        parse_headers_into_with::<FUSED, NeonHeaderScanner>(buf, pos, version_val, headers, accum)
    }
}
