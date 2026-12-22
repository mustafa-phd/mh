//! SIMD tiers and runtime CPU feature detection / parse dispatch.
//! `src/simd/`: `x86` (AVX-512, AVX2, SSE4.2) and `swar` (SWAR + aarch64 NEON).
//! The shared `tier_loop!` serves AVX-512 and AVX2, which differ only in block
//! width and mask computation; SSE4.2 and NEON share `parse_headers_into_with`
//! via `HeaderScanner`.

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
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) static TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) static TCHAR_A_NO_US: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) static TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
pub(crate) unsafe fn fused_underscore_tail(
    buf: &[u8],
    nstart: usize,
    mut hcur: *mut crate::span::Header,
    hend: *mut crate::span::Header,
    mut all_crlf: bool,
) -> Result<(usize, *mut crate::span::Header, *mut crate::span::Header, bool, bool), crate::span::Error> {
    use crate::simd::swar::{swar_name_scan, swar_value_scan, SwarNameScan, SwarValueScan};
    use crate::span::{Error, Header, Span};

    let total = buf.len();
    let mut pos = nstart;
    let mut first = true;
    loop {
        if !first {
            if pos >= total { return Err(Error::Incomplete); }
            let b0 = unsafe { *buf.get_unchecked(pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if pos + 1 >= total { return Err(Error::Incomplete); }
                    if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::Invalid); }
                    pos += 2;
                    break;
                }
                if b0 == b'\n' { pos += 1; break; }
                return Err(Error::Invalid);
            }
            if hcur >= hend {
                if b0 == b' ' { return Err(Error::Invalid); }
                return Err(Error::TooManyHeaders);
            }
        }
        first = false;
        let line_nstart = pos;
        let colon_pos = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::Invalid),
            SwarNameScan::Eof => return Err(Error::Incomplete),
        };
        if colon_pos == line_nstart { return Err(Error::Invalid); }
        let nlen = colon_pos - line_nstart;
        if colon_pos + 1 >= total { return Err(Error::Incomplete); }
        let (eol_pos, is_cr) = match swar_value_scan(buf, colon_pos + 1) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        let next_pos = if is_cr {
            if eol_pos + 1 >= total { return Err(Error::Incomplete); }
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' { return Err(Error::Invalid); }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let mut vstart = colon_pos + 1;
        while vstart < eol_pos && unsafe { *buf.get_unchecked(vstart) } <= b' ' { vstart += 1; }
        let mut vend = eol_pos;
        while vend > vstart && unsafe { *buf.get_unchecked(vend - 1) } <= 32 { vend -= 1; }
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
    Ok((pos, hcur, hend, all_crlf, true))
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! simd_block_scanner {
    // ---- Mask computation helpers ----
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
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        let hi = _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.3);
        let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8($sc.5, $dat), _mm256_shuffle_epi8($sc.6, hi));
        _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, $sc.4)) as u32
    }};
    (@val_mask avx2, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8($dat, $sc.0), $dat);
        let tab = _mm256_cmpeq_epi8($dat, $sc.1);
        let del = _mm256_cmpeq_epi8($dat, $sc.2);
        let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
        _mm256_movemask_epi8(bad_v) as u32
    }};
    (@name_mask sse42, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        let hi = _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.3);
        let tchar_ok = _mm_and_si128(_mm_shuffle_epi8($sc.5, $dat), _mm_shuffle_epi8($sc.6, hi));
        _mm_movemask_epi8(_mm_cmpeq_epi8(tchar_ok, $sc.4)) as u16
    }};
    (@val_mask sse42, $sc:ident, $dat:expr) => {{
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8($dat, $sc.0), $dat);
        let tab = _mm_cmpeq_epi8($dat, $sc.1);
        let del = _mm_cmpeq_epi8($dat, $sc.2);
        let bad_v = _mm_or_si128(_mm_andnot_si128(tab, lt20), del);
        _mm_movemask_epi8(bad_v) as u16
    }};
    // ---- Vector constant & state initialization ----
    (@init avx512, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            use core::arch::x86_64::*;
            let zero_vec = _mm512_setzero_si512();
            (
                _mm512_set1_epi8(32i8),
                _mm512_set1_epi8(9i8),
                _mm512_set1_epi8(127i8),
                _mm512_set1_epi8(15i8),
                zero_vec,
                unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
                unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) },
                zero_vec,
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u64;
        let mut $bad_val_mask = 0u64;
        let mut $mask_state: u8 = $init_state;
    };
    (@init avx512, eager, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident) => {
        let $sc = {
            use core::arch::x86_64::*;
            (
                _mm512_set1_epi8(32i8),
                _mm512_set1_epi8(9i8),
                _mm512_set1_epi8(127i8),
                _mm512_set1_epi8(15i8),
                _mm512_setzero_si512(),
                unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
                unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) },
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u64;
        let mut $bad_val_mask = 0u64;
    };
    (@init avx2_64, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            use core::arch::x86_64::*;
            let zero_vec = _mm256_setzero_si256();
            (
                _mm256_set1_epi8(0x1f),
                _mm256_set1_epi8(9),
                _mm256_set1_epi8(127),
                _mm256_set1_epi8(15),
                zero_vec,
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) },
                zero_vec,
                zero_vec,
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u64;
        let mut $bad_val_mask = 0u64;
        let mut $mask_state: u8 = $init_state;
    };
    (@init avx2, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            #[cfg(target_arch = "x86_64")]
            use core::arch::x86_64::*;
            #[cfg(target_arch = "x86")]
            use core::arch::x86::*;
            let zero_vec = _mm256_setzero_si256();
            (
                _mm256_set1_epi8(0x1f),
                _mm256_set1_epi8(9),
                _mm256_set1_epi8(127),
                _mm256_set1_epi8(15),
                zero_vec,
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) },
                zero_vec,
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u32;
        let mut $bad_val_mask = 0u32;
        let mut $mask_state: u8 = $init_state;
    };
    (@init avx2, eager, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident) => {
        let $sc = {
            #[cfg(target_arch = "x86_64")]
            use core::arch::x86_64::*;
            #[cfg(target_arch = "x86")]
            use core::arch::x86::*;
            (
                _mm256_set1_epi8(0x1f),
                _mm256_set1_epi8(9),
                _mm256_set1_epi8(127),
                _mm256_set1_epi8(15),
                _mm256_setzero_si256(),
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($tchar_a_ptr as *const __m128i)) },
                unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) },
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u32;
        let mut $bad_val_mask = 0u32;
    };
    (@init sse42, lazy, $sc:ident, $tchar_a_ptr:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident = $init_state:expr) => {
        let mut $sc = {
            #[cfg(target_arch = "x86_64")]
            use core::arch::x86_64::*;
            #[cfg(target_arch = "x86")]
            use core::arch::x86::*;
            let zero_vec = _mm_setzero_si128();
            (
                _mm_set1_epi8(0x1f),
                _mm_set1_epi8(9),
                _mm_set1_epi8(127),
                _mm_set1_epi8(15),
                zero_vec,
                unsafe { _mm_loadu_si128($tchar_a_ptr as *const __m128i) },
                unsafe { _mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i) },
                zero_vec,
            )
        };
        let mut $block_end = 0usize;
        let mut $bad_name_mask = 0u16;
        let mut $bad_val_mask = 0u16;
        let mut $mask_state: u8 = $init_state;
    };
    // ---- Single-vector load helpers ----
    (@load avx512, $ptr:expr, $bp:expr) => {
        unsafe { core::arch::x86_64::_mm512_loadu_si512(($ptr).add($bp) as *const core::arch::x86_64::__m512i) }
    };
    (@load avx2, $ptr:expr, $bp:expr) => {{
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) }
    }};
    (@load sse42, $ptr:expr, $bp:expr) => {{
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::*;
        #[cfg(target_arch = "x86")]
        use core::arch::x86::*;
        unsafe { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) }
    }};
    // ---- ensure_name! ----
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
    (@ensure_name $isa:ident, $width:literal, eager, $sc:ident, $ptr:expr, $total:expr, $p:expr, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident) => {{
        if !($p < $block_end) {
            let bp = if $total - $p >= $width { $p } else { $total - $width };
            $block_end = bp + $width;
            let dat = crate::simd::simd_block_scanner!(@load $isa, $ptr, bp);
            $bad_name_mask = crate::simd::simd_block_scanner!(@name_mask $isa, $sc, dat);
            $bad_val_mask = crate::simd::simd_block_scanner!(@val_mask $isa, $sc, dat);
        }
    }};
    // ---- ensure_value! ----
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
    (@ensure_value $isa:ident, $width:literal, eager, $sc:ident, $ptr:expr, $total:expr, $eof_bound:expr, $p:ident, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident, $eof_ret:expr) => {{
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
                $bad_val_mask = m;
                $bad_name_mask = crate::simd::simd_block_scanner!(@name_mask $isa, $sc, dat);
                break;
            }
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) use simd_block_scanner;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! tier_loop {
    ($buf:ident, $hptr:ident, $hcap:ident, $pos:ident, $total:ident, $block_end:ident, $block_w:expr, $bad_name_mask:ident, $bad_val_mask:ident, $mask_state:ident, $fused:expr) => {'tier: {
        let mut hcur = $hptr;
        // SAFETY: caller guarantees $hptr points to at least $hcap writable Header slots.
        let hend = unsafe { $hptr.add($hcap) };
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
                    // Name scan: ':' is not a tchar (and in FUSED mode '_' is also
                    // excluded from TCHAR_A_NO_US), so bad_name_mask has a set bit at
                    // the first ':', '_', or invalid/EOL byte.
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
                            crate::simd::fused_underscore_tail($buf, nstart, hcur, hend, ($mask_state & 4) != 0)
                        };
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
                $mask_state &= !((!is_cr as u8) << 2);
            }
            // SAFETY: hcur < hend was checked above.
            hcur = unsafe { hcur.add(1) };
        }
        Ok(($pos, hcur, hend, ($mask_state & 4) != 0, false))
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
        #[inline]
        pub(crate) unsafe fn $entry(
            buf: &[u8],
            out: &mut RequestHead,
            hptr: *mut Header,
            hcap: usize,
        ) -> Result<usize, Error> {
            unsafe { $accum::<false>(buf, out, hptr, hcap, None) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        pub(crate) unsafe fn $fused(
            buf: &[u8],
            out: &mut RequestHead,
            hptr: *mut Header,
            hcap: usize,
            accum: &mut FramingState,
        ) -> Result<usize, Error> {
            unsafe { $accum::<true>(buf, out, hptr, hcap, Some(accum)) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        unsafe fn $accum<const FUSED: bool>(
            buf: &[u8],
            out: &mut RequestHead,
            hptr: *mut Header,
            hcap: usize,
            accum: Option<&mut FramingState>,
        ) -> Result<usize, Error> {
            let $total = buf.len();
            let $out = out;
            $check_total
            let $lbuf = buf;
            let (method_span, path_span, version_val, pos) = match $line_expr {
                Ok(v) => v,
                Err(e) => {
                    crate::span::reset_request_head($out);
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
            let $hptr = hptr;
            let $hcap = hcap;
            let $hacc = accum;
            match $hdr_expr {
                Ok((end, count)) => {
                    $out.count = count;
                    Ok(end)
                }
                Err(e) => {
                    crate::span::reset_request_head($out);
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
        #[inline]
        pub(crate) unsafe fn $entry(
            buf: &[u8],
            out: &mut ResponseHead,
            hptr: *mut Header,
            hcap: usize,
        ) -> Result<usize, Error> {
            unsafe { $accum::<false>(buf, out, hptr, hcap, None) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        pub(crate) unsafe fn $fused(
            buf: &[u8],
            out: &mut ResponseHead,
            hptr: *mut Header,
            hcap: usize,
            accum: &mut FramingState,
        ) -> Result<usize, Error> {
            unsafe { $accum::<true>(buf, out, hptr, hcap, Some(accum)) }
        }

        #[$cfg]
        #[$tf]
        #[inline]
        unsafe fn $accum<const FUSED: bool>(
            buf: &[u8],
            out: &mut ResponseHead,
            hptr: *mut Header,
            hcap: usize,
            accum: Option<&mut FramingState>,
        ) -> Result<usize, Error> {
            let $total = buf.len();
            let $out = out;
            $check_total
            let $lbuf = buf;
            let (version_val, code, reason_span, pos) = match $line_expr {
                Ok(v) => v,
                Err(e) => {
                    crate::span::reset_response_head($out);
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
            let $hptr = hptr;
            let $hcap = hcap;
            let $hacc = accum;
            match $hdr_expr {
                Ok((end, count)) => {
                    $out.count = count;
                    Ok(end)
                }
                Err(e) => {
                    crate::span::reset_response_head($out);
                    Err(e)
                }
            }
        }
    };
}

/// Single underlying multi-architecture `#[cfg]` target-feature dispatch ladder
/// shared by `dispatch_simd!` (compile-time floor) and `define_dispatch!`
/// (runtime AVX-512/AVX2 upgrade).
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
        #[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))]
        { $x64_512 }
        #[cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw"))))]
        { $x64_2 }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2")))]
        { $x64_s42 }
        #[cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
        { $x64_none }
        #[cfg(all(target_arch = "x86", target_feature = "avx2"))]
        { $x86_2 }
        #[cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2")))]
        { $x86_s42 }
        #[cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2"))))]
        { $x86_none }
        #[cfg(target_arch = "aarch64")]
        { $a64 }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        { $other }
    }};
}
pub(crate) use simd_cfg_dispatch;

/// Multi-architecture SIMD dispatch macro shared by `lazy` and `headers`.
///
/// - Default form: uses compile-time `target_feature` floors where available
///   and falls back to cached `feature_bits()` runtime detection otherwise,
///   with 64/32/16-byte thresholds.
/// - `@feat` form: dispatches using an explicit `feat: u8` bitmask and
///   per-tier minimum buffer lengths (used by `parse_headers_simd`).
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
    (
        @feat $feat:expr,
        $len:expr,
        avx512($a512_min:expr): $avx512:expr,
        avx2($a2_min:expr): $avx2:expr,
        sse42($s42_min:expr): $sse42:expr,
        neon($neon_min:expr): $neon:expr $(,)?
    ) => {{
        #[cfg(target_arch = "x86_64")]
        {
            if ($feat & crate::simd::FEAT_AVX512) != 0 && $len >= $a512_min {
                $avx512
            }
            if ($feat & crate::simd::FEAT_AVX2) != 0 && $len >= $a2_min {
                $avx2
            }
            if ($feat & crate::simd::FEAT_SSE42) != 0 && $len >= $s42_min {
                $sse42
            }
        }
        #[cfg(target_arch = "x86")]
        {
            if ($feat & crate::simd::FEAT_AVX2) != 0 && $len >= $a2_min {
                $avx2
            }
            if ($feat & crate::simd::FEAT_SSE42) != 0 && $len >= $s42_min {
                $sse42
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let _ = $feat;
            if $len >= $neon_min {
                $neon
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = ($feat, $len);
        }
    }};
}
pub(crate) use dispatch_simd;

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
                    // SAFETY: 0..count were initialized by the SIMD header loop;
                    // `hptr` is non-null and aligned for `Header`.
                    let headers = unsafe { core::slice::from_raw_parts(hptr, count) };
                    a.headers_no_underscores(buf, headers, version_val);
                } else {
                    // SAFETY: 0..count were initialized by the SIMD header loop.
                    unsafe { decode_hdr_res_with_underscores(buf, version_val, hptr, count, all_crlf, a) };
                }
            }
        }
        Ok((end, count))
    }
}

// ---------------------------------------------------------------------------
// Runtime CPU feature detection and span parse dispatch
// ---------------------------------------------------------------------------

use crate::span::{Error, Header, RequestHead, ResponseHead};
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
use marbhttp_header_secure::FramingState;

pub(crate) const FEAT_SSE42: u8 = 1;
pub(crate) const FEAT_AVX2: u8 = 2;
pub(crate) const FEAT_AVX512: u8 = 4;

#[inline(always)]
pub(crate) fn feature_bits() -> u8 {
    static CACHED: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    let v = CACHED.load(core::sync::atomic::Ordering::Relaxed);
    if v != 0 { return v - 1; }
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
        if std::is_x86_feature_detected!("sse4.2") { b |= FEAT_SSE42; }
        if std::is_x86_feature_detected!("avx2") { b |= FEAT_AVX2; }
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512f") { b |= FEAT_AVX512; }
        b
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
    unsafe {
        use core::arch::x86_64::*;
        let leaf1 = __cpuid_count(1, 0);
        let mut b = 0u8;
        if (leaf1.ecx >> 20) & 1 == 1 { b |= FEAT_SSE42; }
        if (leaf1.ecx >> 27) & 1 == 1 && (leaf1.ecx >> 28) & 1 == 1 {
            let xcr0 = _xgetbv(0);
            if (xcr0 & 0x6) == 0x6 {
                let leaf7 = __cpuid_count(7, 0);
                if (leaf7.ebx >> 5) & 1 == 1 { b |= FEAT_AVX2; }
                if (xcr0 & 0xe6) == 0xe6 && ((leaf7.ebx >> 16) & 1 == 1) && ((leaf7.ebx >> 30) & 1 == 1) { b |= FEAT_AVX512; }
            }
        }
        b
    }
    #[cfg(not(any(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))]
    { 0 }
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn has_avx512() -> bool {
    if cfg!(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw")) {
        return true;
    }
    feature_bits() & FEAT_AVX512 != 0
}
#[cfg(test)]
#[inline(always)]
pub(crate) fn has_avx2() -> bool {
    if cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2")) {
        return true;
    }
    feature_bits() & FEAT_AVX2 != 0
}
#[cfg(test)]
#[inline(always)]
pub(crate) fn has_sse42() -> bool {
    if cfg!(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse4.2")) {
        return true;
    }
    feature_bits() & FEAT_SSE42 != 0
}

macro_rules! define_dispatch {
    (@guard $buf:ident, $scalar:path, ($($arg:ident),*), ) => {};
    (@guard $buf:ident, $scalar:path, ($($arg:ident),*), $min_len:expr) => {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if $buf.len() < $min_len {
            return unsafe { $scalar($buf $(, $arg)*) };
        }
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
                x86_64_avx512: if buf.len() >= 32 && buf.len() < 64 {
                    unsafe { $avx512_small(buf $(, $arg)*) }
                } else {
                    unsafe { $avx512(buf $(, $arg)*) }
                },
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 {
                    if buf.len() >= 32 && buf.len() < 64 {
                        unsafe { $avx512_small(buf $(, $arg)*) }
                    } else {
                        unsafe { $avx512(buf $(, $arg)*) }
                    }
                } else if buf.len() < 80 {
                    unsafe { $avx2_small(buf $(, $arg)*) }
                } else {
                    unsafe { $avx2(buf $(, $arg)*) }
                },
                x86_64_sse42: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 {
                        if buf.len() >= 32 && buf.len() < 64 {
                            unsafe { $avx512_small(buf $(, $arg)*) }
                        } else {
                            unsafe { $avx512(buf $(, $arg)*) }
                        }
                    } else if f & FEAT_AVX2 != 0 {
                        if buf.len() < 80 {
                            unsafe { $avx2_small(buf $(, $arg)*) }
                        } else {
                            unsafe { $avx2(buf $(, $arg)*) }
                        }
                    } else {
                        unsafe { $sse42(buf $(, $arg)*) }
                    }
                },
                x86_64_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 {
                        if buf.len() >= 32 && buf.len() < 64 {
                            unsafe { $avx512_small(buf $(, $arg)*) }
                        } else {
                            unsafe { $avx512(buf $(, $arg)*) }
                        }
                    } else if f & FEAT_AVX2 != 0 {
                        if buf.len() < 80 {
                            unsafe { $avx2_small(buf $(, $arg)*) }
                        } else {
                            unsafe { $avx2(buf $(, $arg)*) }
                        }
                    } else if f & FEAT_SSE42 != 0 {
                        unsafe { $sse42(buf $(, $arg)*) }
                    } else {
                        unsafe { $scalar(buf $(, $arg)*) }
                    }
                },
                x86_avx2: unsafe { $avx2(buf $(, $arg)*) },
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 {
                    unsafe { $avx2(buf $(, $arg)*) }
                } else {
                    unsafe { $sse42(buf $(, $arg)*) }
                },
                x86_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX2 != 0 {
                        unsafe { $avx2(buf $(, $arg)*) }
                    } else if f & FEAT_SSE42 != 0 {
                        unsafe { $sse42(buf $(, $arg)*) }
                    } else {
                        unsafe { $scalar(buf $(, $arg)*) }
                    }
                },
                aarch64: unsafe { $neon(buf $(, $arg)*) },
                other: unsafe { $scalar(buf $(, $arg)*) },
            }
        }
    };
}

define_dispatch! {
    fn dispatch_parse(buf: &[u8], out: &mut RequestHead, hptr: *mut Header, hcap: usize) -> Result<usize, Error> {
        avx512_small: crate::simd::x86::parse_request_tight_small,
        avx512: crate::simd::x86::parse_request_tight,
        avx2_small: crate::simd::x86::parse_request_avx2_small,
        avx2: crate::simd::x86::parse_request_avx2,
        sse42: crate::simd::x86::parse_request_sse42,
        neon: crate::simd::swar::parse_request_neon,
        scalar: scalar_parse_request,
    }
}

define_dispatch! {
    fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, hptr: *mut Header, hcap: usize) -> Result<usize, Error> {
        avx512_small: crate::simd::x86::parse_response_tight_small,
        avx512: crate::simd::x86::parse_response_tight,
        avx2_small: crate::simd::x86::parse_response_avx2_small,
        avx2: crate::simd::x86::parse_response_avx2,
        sse42: crate::simd::x86::parse_response_sse42,
        neon: crate::simd::swar::parse_response_neon,
        scalar: scalar_parse_response,
    }
}

define_dispatch! {
    fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, hptr: *mut Header, hcap: usize, accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: crate::simd::x86::parse_request_tight_small_fused,
        avx512: crate::simd::x86::parse_request_tight_fused,
        avx2_small: crate::simd::x86::parse_request_avx2_small_fused,
        avx2: crate::simd::x86::parse_request_avx2_fused,
        sse42: crate::simd::x86::parse_request_sse42_fused,
        neon: crate::simd::swar::parse_request_neon_fused,
        scalar: scalar_parse_request_fused,
    }
}

define_dispatch! {
    fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, hptr: *mut Header, hcap: usize, accum: &mut FramingState) -> Result<usize, Error> {
        avx512_small: crate::simd::x86::parse_response_tight_small_fused,
        avx512: crate::simd::x86::parse_response_tight_fused,
        avx2_small: crate::simd::x86::parse_response_avx2_small_fused,
        avx2: crate::simd::x86::parse_response_avx2_fused,
        sse42: crate::simd::x86::parse_response_sse42_fused,
        neon: crate::simd::swar::parse_response_neon_fused,
        scalar: scalar_parse_response_fused,
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_headers_avx512_raw(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
    let r = unsafe { crate::simd::x86::avx512_parse_headers_into::<false>(buf, 0, hptr, hcap) };
    unsafe { decode_hdr_res::<false>(r, buf, 0, hptr, hcap, None) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_headers_avx2_raw(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
    let r = unsafe { crate::simd::x86::avx2_parse_headers_into::<false>(buf, 0, hptr, hcap) };
    unsafe { decode_hdr_res::<false>(r, buf, 0, hptr, hcap, None) }
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))]
#[inline(always)]
unsafe fn parse_headers_sse42_raw(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
    unsafe { crate::simd::x86::sse42_parse_headers_into::<false>(buf, 0, 0, hptr, hcap, None) }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn parse_headers_neon_raw(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
    if buf.len() >= 64 {
        unsafe { crate::simd::swar::neon_parse_headers_into::<false>(buf, 0, 0, hptr, hcap, None) }
    } else {
        unsafe { parse_headers_swar_raw(buf, hptr, hcap) }
    }
}

#[cold]
#[inline(never)]
unsafe fn parse_headers_swar_raw(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
    crate::simd::swar::swar_parse_headers_into_const::<false>(buf, 0, 0, hptr, hcap, None)
}

#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) unsafe fn parse_headers_avx512(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 64 {
        unsafe { parse_headers_avx512_raw(buf, out.as_mut_ptr(), out.len()) }
    } else {
        unsafe { parse_headers_swar_raw(buf, out.as_mut_ptr(), out.len()) }
    }
}

#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) unsafe fn parse_headers_avx2(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 32 {
        unsafe { parse_headers_avx2_raw(buf, out.as_mut_ptr(), out.len()) }
    } else {
        unsafe { parse_headers_swar_raw(buf, out.as_mut_ptr(), out.len()) }
    }
}

#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) unsafe fn parse_headers_sse42(buf: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> {
    if buf.len() >= 16 {
        unsafe { parse_headers_sse42_raw(buf, out.as_mut_ptr(), out.len()) }
    } else {
        unsafe { parse_headers_swar_raw(buf, out.as_mut_ptr(), out.len()) }
    }
}

define_dispatch! {
    fn dispatch_parse_headers(buf: &[u8], hptr: *mut Header, hcap: usize) -> Result<(usize, usize), Error> {
        min_simd_len: 32,
        avx512_small: parse_headers_avx2_raw,
        avx512: parse_headers_avx512_raw,
        avx2_small: parse_headers_avx2_raw,
        avx2: parse_headers_avx2_raw,
        sse42: parse_headers_sse42_raw,
        neon: parse_headers_neon_raw,
        scalar: parse_headers_swar_raw,
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod x86;
pub mod swar;
