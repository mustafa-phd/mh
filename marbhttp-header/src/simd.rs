//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.

use crate::{def_items, ensure};
def_items! {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] use arch::*;
    #[cfg(target_arch = "aarch64")] pub(crate) use core::arch::aarch64 as arch;
    #[cfg(target_arch = "x86")] pub(crate) use core::arch::x86 as arch;
    #[cfg(target_arch = "x86_64")] pub(crate) use core::arch::x86_64 as arch;
    #[cfg(not(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2")))))]
    use crate::span::{scalar_parse_request, scalar_parse_request_fused, scalar_parse_response, scalar_parse_response_fused};
    use crate::span::{Error, Header, ParseCursor, RequestHead, ResponseHead, Span};
    use core::mem::MaybeUninit;
    use marbhttp_header_secure::{_swar::word_has_mask, trim_ows as trim_ows_slice, HeadMeta};
    pub(crate) const MAX_TOTAL: usize = 1_048_576;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] const TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] const TCHAR_A_NO_US: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] const TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

    pub(crate) trait HeaderOut<'b> {
        type Item;
        unsafe fn write_at(dst: *mut Self::Item, buf: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize);
    }
    pub(crate) struct SpanOut;
    impl<'b> HeaderOut<'b> for SpanOut {
        type Item = Header;
        #[inline(always)]
        unsafe fn write_at(dst: *mut Header, _buf: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize) {
            // SAFETY: `dst` points to a valid writable `MaybeUninit<Header>` slot.
            unsafe {
                dst.write(Header {
                    name: Span { off: ns as u32, len: (ne - ns) as u32 },
                    value: Span { off: vs as u32, len: (ve - vs) as u32 },
                });
            }
        }
    }
    pub(crate) struct CompatOut;
    impl<'b> HeaderOut<'b> for CompatOut {
        type Item = crate::Header<'b>;
        #[inline(always)]
        unsafe fn write_at(dst: *mut crate::Header<'b>, buf: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize) {
            let ptr = buf.as_ptr();
            // SAFETY: `ns..ne` and `vs..ve` are in bounds of `buf`; `ns..ne` passed ASCII tchar validation; `dst` is writable.
            unsafe {
                dst.write(crate::Header {
                    name: core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ns), ne - ns)),
                    value: core::slice::from_raw_parts(ptr.add(vs), ve - vs),
                });
            }
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[cold] #[inline(never)]
    unsafe fn fused_underscore_tail<'b, O: HeaderOut<'b>>(buf: &'b [u8], nstart: usize, hcur: *mut O::Item, hend: *mut O::Item, all_crlf: bool) -> Result<(usize, *mut O::Item, bool), Error> {
        // SAFETY: `hcur..hend` is a valid subslice of caller's uninitialized header output slice.
        let rem = unsafe { core::slice::from_raw_parts_mut(hcur.cast::<MaybeUninit<O::Item>>(), hend.offset_from(hcur) as usize) };
        // SAFETY: `SwarHeaderScanner` only reads within `buf` bounds and writes within `rem`.
        let (end, c, crlf) = unsafe { parse_headers_into_with::<SwarHeaderScanner, O>(buf, nstart, rem) }?;
        // SAFETY: `c <= rem.len()` so `hcur.add(c) <= hend`.
        Ok((end, unsafe { hcur.add(c) }, all_crlf & crlf))
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! simd_block_scanner {
        (@name_mask avx512, $sc:ident, $dat:expr) => { _mm512_cmpeq_epi8_mask(_mm512_and_si512(_mm512_shuffle_epi8($sc.4, $dat), _mm512_shuffle_epi8($sc.5, _mm512_and_si512(_mm512_srli_epi16::<4>($dat), $sc.2))), $sc.3) };
        (@val_mask avx512, $sc:ident, $dat:expr) => { _mm512_cmplt_epu8_mask($dat, $sc.0) | _mm512_cmpeq_epu8_mask($dat, $sc.1) };
        (@name_mask avx2_64, $sc:ident, $dat:expr) => { (simd_block_scanner!(@name_mask avx2, $sc, $dat.0) as u64) | ((simd_block_scanner!(@name_mask avx2, $sc, $dat.1) as u64) << 32) };
        (@name_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8($sc.4, $dat), _mm256_shuffle_epi8($sc.5, _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.2))), $sc.3)) as u32 };
        (@val_vec avx2, $sc:ident, $dat:expr) => { _mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8($dat, $sc.0), $dat), _mm256_cmpeq_epi8($dat, $sc.1)) };
        (@val_mask avx2_64, $sc:ident, $dat:expr) => { (simd_block_scanner!(@val_mask avx2, $sc, $dat.0) as u64) | ((simd_block_scanner!(@val_mask avx2, $sc, $dat.1) as u64) << 32) };
        (@val_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(simd_block_scanner!(@val_vec avx2, $sc, $dat)) as u32 };
        (@name_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8($sc.4, $dat), _mm_shuffle_epi8($sc.5, _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.2))), $sc.3)) as u16 };
        (@val_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8($dat, $sc.0), $dat), _mm_cmpeq_epi8($dat, $sc.1))) as u16 };
        (@init avx512, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            // SAFETY: `$ta` and `TCHAR_B` point to static 16-byte lookup tables.
            let mut $sc = { let z = _mm512_setzero_si512(); (_mm512_set1_epi8(32i8), _mm512_set1_epi8(127i8), _mm512_set1_epi8(15i8), z, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4);
        };
        (@init avx2_64, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            // SAFETY: `$ta` and `TCHAR_B` point to static 16-byte lookup tables.
            let mut $sc = { let z = _mm256_setzero_si256(); (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, (z, z)) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4);
        };
        (@init avx2, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            // SAFETY: `$ta` and `TCHAR_B` point to static 16-byte lookup tables.
            let mut $sc = { let z = _mm256_setzero_si256(); (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u32, u32, u8) = (0, 0, 0, 4);
        };
        (@init sse42, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            // SAFETY: `$ta` and `TCHAR_B` point to static 16-byte lookup tables.
            let mut $sc = { let z = _mm_setzero_si128(); (_mm_set1_epi8(0x1f), _mm_set1_epi8(127), _mm_set1_epi8(15), z, unsafe { _mm_loadu_si128($ta as *const __m128i) }, unsafe { _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u16, u16, u8) = (0, 0, 0, 4);
        };
        // SAFETY: caller ensures `$bp + width <= total`.
        (@load avx512, $ptr:expr, $bp:expr) => { unsafe { _mm512_loadu_si512(($ptr).add($bp) as *const __m512i) } };
        // SAFETY: caller ensures `$bp + 64 <= total`.
        (@load avx2_64, $ptr:expr, $bp:expr) => { (unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) }, unsafe { _mm256_loadu_si256(($ptr).add($bp + 32) as *const __m256i) }) };
        // SAFETY: caller ensures `$bp + width <= total`.
        (@load avx2, $ptr:expr, $bp:expr) => { unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) } };
        // SAFETY: caller ensures `$bp + width <= total`.
        (@load sse42, $ptr:expr, $bp:expr) => { unsafe { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) } };
        (@set_tchar_a avx512, $sc:ident) => {
            // SAFETY: `TCHAR_A` is a 16-byte static table.
            $sc.4 = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)) };
        };
        (@set_tchar_a avx2_64, $sc:ident) => {
            // SAFETY: `TCHAR_A` is a 16-byte static table.
            $sc.4 = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)) };
        };
        (@set_tchar_a avx2, $sc:ident) => {
            // SAFETY: `TCHAR_A` is a 16-byte static table.
            $sc.4 = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)) };
        };
        (@set_tchar_a sse42, $sc:ident) => {
            // SAFETY: `TCHAR_A` is a 16-byte static table.
            $sc.4 = unsafe { _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i) };
        };
        (@val_refill avx2_64, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop {
                let full = $total - $sp >= 64; let bp = if full { $sp } else { $total - 64 };
                let d = simd_block_scanner!(@load avx2_64, $ptr, bp);
                let v0 = simd_block_scanner!(@val_vec avx2, $sc, d.0);
                let v1 = simd_block_scanner!(@val_vec avx2, $sc, d.1);
                let v01 = _mm256_or_si256(v0, v1);
                if full && _mm256_testz_si256(v01, v01) != 0 { $sp += 64; if $sp >= $total { $on_eof; } continue; }
                $sc.6 = d; $be = bp + 64; $bv = (_mm256_movemask_epi8(v0) as u32 as u64) | ((_mm256_movemask_epi8(v1) as u32 as u64) << 32); $ms = ($ms & 4) | 2; break;
            }
        };
        (@val_refill $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop {
                let full = $total - $sp >= $w; let bp = if full { $sp } else { $total - $w };
                $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp); let m = simd_block_scanner!(@val_mask $isa, $sc, $sc.6);
                if full && m == 0 { $sp += $w; if $sp >= $total { $on_eof; } continue; }
                $be = bp + $w; $bv = m; $ms = ($ms & 4) | 2; break;
            }
        };
        (@scan_name avx2, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bn:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop {
                if !($sp < $be) { let bp = if $total - $sp >= 32 { $sp } else { $total - 32 }; $be = bp + 32; $sc.6 = simd_block_scanner!(@load avx2, $ptr, bp); $bn = simd_block_scanner!(@name_mask avx2, $sc, $sc.6); $bv = simd_block_scanner!(@val_mask avx2, $sc, $sc.6); $ms = ($ms & 4) | 3; }
                else if ($ms & 1) == 0 { $bn = simd_block_scanner!(@name_mask avx2, $sc, $sc.6); $ms |= 1; }
                let comb = $bn >> (32 - ($be - $sp));
                if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; }
                break $sp + comb.trailing_zeros() as usize;
            }
        };
        (@scan_name $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bn:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop {
                if !($sp < $be) { let bp = if $total - $sp >= $w { $sp } else { $total - $w }; $be = bp + $w; $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp); $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6); $ms = ($ms & 4) | 1; }
                else if ($ms & 1) == 0 { $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6); $ms |= 1; }
                let comb = $bn >> ($w - ($be - $sp));
                if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; }
                break $sp + comb.trailing_zeros() as usize;
            }
        };
        (@scan_value $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr) => {
            loop {
                if !($sp < $be) {
                    simd_block_scanner!(@val_refill $isa, $w, $sc, $ptr, $total, $sp, $be, $bv, $ms, $on_eof);
                } else if ($ms & 2) == 0 { $bv = simd_block_scanner!(@val_mask $isa, $sc, $sc.6); $ms |= 2; }
                let comb = $bv >> ($w - ($be - $sp));
                if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; }
                let at = $sp + comb.trailing_zeros() as usize;
                if at + 1 < $total {
                    // SAFETY: `at + 1 < total`, so reading 2 bytes at `$ptr.add(at)` is in bounds.
                    let w = unsafe { core::ptr::read_unaligned($ptr.add(at) as *const u16) }.to_le();
                    if w == u16::from_le_bytes(*b"\r\n") { break (at, true, at + 2); }
                    if (w as u8) == b'\n' { break (at, false, at + 1); }
                    if (w as u8) == b'\t' { $sp = at + 1; continue; }
                    return Err(Error::Invalid);
                }
                // SAFETY: `at < be <= total`.
                match unsafe { *$ptr.add(at) } { b'\n' => break (at, false, at + 1), b'\r' => { let $cr_at = at; $on_cr_eof; } b'\t' => { $on_eof; } _ => return Err(Error::Invalid) }
            }
        };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[cold] #[inline(never)]
    unsafe fn trim_ows_slow(ptr: *const u8, mut vstart: usize, mut vend: usize) -> (usize, usize) {
        // SAFETY: caller guarantees `vstart <= vend <= buf.len()`.
        while vstart < vend && unsafe { *ptr.add(vstart) } <= b' ' { vstart += 1; }
        // SAFETY: `vend > vstart` implies `vend - 1 >= vstart`.
        while vend > vstart && unsafe { *ptr.add(vend - 1) } <= b' ' { vend -= 1; }
        (vstart, vend)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! packed_headers_loop {
        ($lbl:lifetime, $fused:expr, $O:ty, $buf:ident, $pos:ident, $headers:ident, $total:ident, $ptr:ident, $all_crlf:expr, $on_lf:expr, $on_val_cr:ident => $upd_cr:expr, $scan_name:expr, |$sp_init:ident| $scan_val:expr) => {{
            let hptr = $headers.as_mut_ptr().cast::<<$O as HeaderOut<'_>>::Item>();
            let hlen = $headers.len();
            // SAFETY: `hlen` is the exact length of the slice starting at `hptr`.
            let (mut hcur, hend) = (hptr, unsafe { hptr.add(hlen) });
            loop {
                if $pos >= $total { break $lbl Err(Error::Incomplete); }
                // SAFETY: `$pos < $total`.
                let b0 = unsafe { *$ptr.add($pos) };
                if b0 < 32 {
                    if b0 == b'\r' {
                        if $pos + 1 >= $total { break $lbl Err(Error::Incomplete); }
                        // SAFETY: `$pos + 1 < $total`.
                        if unsafe { *$ptr.add($pos + 1) } != b'\n' { break $lbl Err(Error::Invalid); }
                        $pos += 2; break;
                    }
                    if b0 == b'\n' { if $fused { $on_lf; } $pos += 1; break; }
                    break $lbl Err(Error::Invalid);
                }
                if hcur >= hend { break $lbl Err(if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders }); }
                let colon_pos = $scan_name;
                // SAFETY: `colon_pos < $total`.
                let b = unsafe { *$ptr.add(colon_pos) };
                if b != b':' {
                    if $fused && b == b'_' {
                        // SAFETY: `hcur` and `hend` derive from `$headers`.
                        let us_idx = hlen - unsafe { hend.offset_from(hcur) as usize };
                        // SAFETY: `hcur..hend` is within `$headers`.
                        let (p, hc, ac) = match unsafe { fused_underscore_tail::<$O>($buf, $pos, hcur, hend, $all_crlf) } {
                            Ok(v) => v,
                            Err(e) => break $lbl Err(e),
                        };
                        // SAFETY: `hc <= hend` and both derive from `$headers`.
                        break $lbl Ok((p, hlen - unsafe { hend.offset_from(hc) as usize }, ac, us_idx));
                    }
                    break $lbl Err(Error::Invalid);
                }
                if colon_pos == $pos { break $lbl Err(Error::Invalid); }
                if colon_pos + 1 >= $total { break $lbl Err(Error::Incomplete); }
                let (eol_pos, $on_val_cr, next_pos) = { let $sp_init = colon_pos + 1; $scan_val };
                if $fused { $upd_cr; }
                let mut vstart = colon_pos + 1;
                let mut vend = eol_pos;
                // SAFETY: `vstart <= eol_pos < $total`.
                vstart += (unsafe { *$ptr.add(vstart) } == b' ') as usize;
                // SAFETY: `vstart <= eol_pos < $total` and `vend = eol_pos >= colon_pos + 1 >= 1`.
                if (unsafe { *$ptr.add(vstart) } <= b' ') | (unsafe { *$ptr.add(vend - 1) } <= b' ') {
                    // SAFETY: `vstart <= vend <= $total`.
                    (vstart, vend) = unsafe { trim_ows_slow($ptr, vstart, vend) };
                }
                // SAFETY: `hcur < hend`, `$pos..colon_pos` are valid ASCII tchars, and `vstart..vend` are in bounds.
                unsafe { <$O>::write_at(hcur, $buf, $pos, colon_pos, vstart, vend); }
                $pos = next_pos;
                // SAFETY: `hcur < hend`, so `hcur.add(1) <= hend`.
                hcur = unsafe { hcur.add(1) };
            }
            // SAFETY: `hcur <= hend` and both derive from `$headers`.
            let cnt = hlen - unsafe { hend.offset_from(hcur) as usize };
            Ok(($pos, cnt, if $fused { $all_crlf } else { true }, cnt))
        }};
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
    macro_rules! packed_headers_avx2_eager {
        (@load_both 64, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
            let d0 = simd_block_scanner!(@load avx2, $ptr, $bp);
            let n0 = simd_block_scanner!(@name_mask avx2, $sc, d0) as u64;
            let v0 = simd_block_scanner!(@val_mask avx2, $sc, d0) as u64;
            let d1 = simd_block_scanner!(@load avx2, $ptr, $bp + 32);
            $bn = n0 | ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32);
            $bv = v0 | ((simd_block_scanner!(@val_mask avx2, $sc, d1) as u64) << 32);
        }};
        (@load_both 32, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
            let d = simd_block_scanner!(@load avx2, $ptr, $bp);
            $bn = simd_block_scanner!(@name_mask avx2, $sc, d);
            $bv = simd_block_scanner!(@val_mask avx2, $sc, d);
        }};
        (@val_refill $lbl:lifetime, 64, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
            loop {
                let full = $total - $sp >= 64;
                let bp = if full { $sp } else { $total - 64 };
                let d0 = simd_block_scanner!(@load avx2, $ptr, bp);
                let d1 = simd_block_scanner!(@load avx2, $ptr, bp + 32);
                let v0 = simd_block_scanner!(@val_vec avx2, $sc, d0);
                let v1 = simd_block_scanner!(@val_vec avx2, $sc, d1);
                let v01 = _mm256_or_si256(v0, v1);
                if full && _mm256_testz_si256(v01, v01) != 0 {
                    $sp += 64;
                    if $sp >= $total { break $lbl Err(Error::Incomplete); }
                    continue;
                }
                $bs = bp;
                $bv = (_mm256_movemask_epi8(v0) as u32 as u64) | ((_mm256_movemask_epi8(v1) as u32 as u64) << 32);
                let n0 = simd_block_scanner!(@name_mask avx2, $sc, d0) as u64;
                $bn = n0 | ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32);
                break;
            }
        };
        (@val_refill $lbl:lifetime, 32, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
            loop {
                let full = $total - $sp >= 32;
                let bp = if full { $sp } else { $total - 32 };
                let d = simd_block_scanner!(@load avx2, $ptr, bp);
                let m = simd_block_scanner!(@val_mask avx2, $sc, d);
                if full && m == 0 {
                    $sp += 32;
                    if $sp >= $total { break $lbl Err(Error::Incomplete); }
                    continue;
                }
                $bs = bp;
                $bv = m;
                $bn = simd_block_scanner!(@name_mask avx2, $sc, d);
                break;
            }
        };
        ($lbl:lifetime, $w:tt, $mty:ty, $fused:expr, $O:ty, $buf:expr, $pos:expr, $headers:expr, $head_bits:ident) => { $lbl: {
            let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            let sc = {
                let z = _mm256_setzero_si256();
                // SAFETY: `tchar_a_ptr` and `TCHAR_B` are 16-byte constant tables.
                let (ta, tb) = unsafe {
                    (
                        _mm256_broadcastsi128_si256(_mm_loadu_si128(tchar_a_ptr as *const __m128i)),
                        _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)),
                    )
                };
                (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, ta, tb)
            };
            let mut block_start = if total - pos >= $w { pos } else { total - $w };
            let (mut bn, mut bv): ($mty, $mty);
            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
            packed_headers_loop!(
                $lbl, $fused, $O, buf, pos, headers, total, ptr, ($head_bits & (1u64 << 37)) != 0, $head_bits &= !(1u64 << 37), _is_cr => {},
                {
                    let mut sp = pos;
                    let off = sp - block_start;
                    let mut comb = if off < $w { bn >> off } else { 0 };
                    if comb == 0 {
                        if off < $w { sp = block_start + $w; }
                        loop {
                            if sp >= total { break $lbl Err(Error::Incomplete); }
                            block_start = if total - sp >= $w { sp } else { total - $w };
                            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
                            comb = bn >> (sp - block_start);
                            if comb != 0 { break; }
                            sp = block_start + $w;
                        }
                    }
                    sp + comb.trailing_zeros() as usize
                },
                |sp_init| {
                    let mut sp = sp_init;
                    loop {
                        let off = sp - block_start;
                        let mut comb = if off < $w { bv >> off } else { 0 };
                        if comb == 0 {
                            if off < $w { sp = block_start + $w; }
                            if sp >= total { break $lbl Err(Error::Incomplete); }
                            packed_headers_avx2_eager!(@val_refill $lbl, $w, sc, ptr, total, sp, block_start, bn, bv);
                            comb = bv >> (sp - block_start);
                            if comb == 0 { break $lbl Err(Error::Incomplete); }
                        }
                        let at = sp + comb.trailing_zeros() as usize;
                        if at + 1 < total {
                            // SAFETY: `at + 1 < total`.
                            let w = unsafe { core::ptr::read_unaligned(ptr.add(at) as *const u16) }.to_le();
                            if w == u16::from_le_bytes(*b"\r\n") { break (at, true, at + 2); }
                            if (w as u8) == b'\n' { if $fused { $head_bits &= !(1u64 << 37); } break (at, false, at + 1); }
                            if (w as u8) == b'\t' { sp = at + 1; continue; }
                            break $lbl Err(Error::Invalid);
                        }
                        // SAFETY: `at < total`.
                        match unsafe { *ptr.add(at) } { b'\n' => { if $fused { $head_bits &= !(1u64 << 37); } break (at, false, at + 1); } b'\r' | b'\t' => break $lbl Err(Error::Incomplete), _ => break $lbl Err(Error::Invalid) }
                    }
                }
            )
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! packed_headers_body {
        ($isa:ident, $w:tt, $fused:expr, $O:ty, $buf:expr, $pos:expr, $headers:expr) => { 'hdrs: {
            let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
            packed_headers_loop!(
                'hdrs, $fused, $O, buf, pos, headers, total, ptr, (mask_state & 4) != 0, mask_state &= !4, is_cr => { mask_state &= !((!is_cr as u8) << 2); },
                { let mut sp = pos; simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, return Err(Error::Incomplete)) },
                |sp_init| { let mut sp = sp_init; simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, return Err(Error::Incomplete), |_at| return Err(Error::Incomplete)) }
            )
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_packed_headers_into {
        ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* $vis unsafe fn $name<'b, const FUSED: bool, O: HeaderOut<'b>>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> {
                packed_headers_body!($isa, $w, FUSED, O, buf, pos, headers)
            }
        };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_resume_headers_into {
        ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* $vis unsafe fn $name<const FUSED: bool>(buf: &[u8], mut pos: usize, headers: &mut [Header], cur: &mut ParseCursor, mut cnt: usize) -> Result<(usize, usize), Error> {
                let (total, ptr, hcap) = (buf.len(), buf.as_ptr(), headers.len());
                ensure!(cnt <= hcap && pos <= total && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 7, Error::Invalid);
                let mut flags = cur.flags;
                macro_rules! inc { ($o:expr, $p:expr, $s:expr, $a:expr) => {{ *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, flags }; return Err(Error::Incomplete); }}; }
                let (mut hp, mut hs, mut ha) = (0u8, 0usize, 0usize);
                if cur.offset as usize == pos {
                    (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize);
                    ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= total) || (hp == 2 && ha > pos && ha < total && buf[ha] == b':' && hs > ha && hs <= total), Error::Invalid);
                }
                let tchar_a_ptr = if FUSED && (flags & crate::span::CUR_US) == 0 { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() };
                simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
                loop {
                    if pos >= total { inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 }); }
                    // SAFETY: `pos < total`.
                    let b0 = unsafe { *buf.get_unchecked(pos) };
                    if b0 < 32 {
                        if b0 == b'\r' {
                            if pos + 1 >= total { inc!(pos, 0, 0, 0); }
                            // SAFETY: `pos + 1 < total`.
                            if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::Invalid); }
                            pos += 2; break;
                        }
                        if b0 == b'\n' { if FUSED { flags |= crate::span::CUR_NON_CRLF; } pos += 1; break; }
                        return Err(Error::Invalid);
                    }
                    if cnt >= hcap { return Err(if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders }); }
                    let ns = pos;
                    let (cp, vf) = if hp == 2 { (ha, hs) } else {
                        let mut sp = if hp == 1 { hs } else { pos };
                        let c = loop {
                            if sp >= total { inc!(ns, 1, total, 0); }
                            let c = simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, inc!(ns, 1, total, 0));
                            // SAFETY: `c < total`.
                            let ch = unsafe { *buf.get_unchecked(c) };
                            if ch == b':' { break c; }
                            if FUSED && ch == b'_' {
                                flags |= crate::span::CUR_US;
                                simd_block_scanner!(@set_tchar_a $isa, sc);
                                mask_state &= !1;
                                sp = c + 1;
                                continue;
                            }
                            return Err(Error::Invalid);
                        };
                        if c == ns { return Err(Error::Invalid); }
                        (c, 0)
                    };
                    hp = 0;
                    let mut sp = vf.max(cp + 1);
                    if sp >= total { inc!(ns, 2, total, cp); }
                    let (eol_pos, is_cr, next_pos) = simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, inc!(ns, 2, total, cp), |at| inc!(ns, 2, at, cp));
                    if FUSED && !is_cr { flags |= crate::span::CUR_NON_CRLF; }
                    let mut vs = cp + 1;
                    let mut ve = eol_pos;
                    // SAFETY: `vs <= eol_pos < total`.
                    vs += (unsafe { *ptr.add(vs) } == b' ') as usize;
                    // SAFETY: `vs <= eol_pos < total` and `ve = eol_pos >= cp + 1 >= 1`.
                    if (unsafe { *ptr.add(vs) } <= b' ') | (unsafe { *ptr.add(ve - 1) } <= b' ') {
                        // SAFETY: `vs <= ve <= total`.
                        (vs, ve) = unsafe { trim_ows_slow(ptr, vs, ve) };
                    }
                    // SAFETY: `cnt < hcap == headers.len()`.
                    unsafe { SpanOut::write_at(headers.as_mut_ptr().add(cnt), buf, ns, cp, vs, ve); }
                    cnt += 1;
                    pos = next_pos;
                }
                cur.flags = flags;
                Ok((pos, cnt))
            }
        };
    }
    pub(crate) const FUSED_ERR_BIT: u64 = 1u64 << 63;
    #[inline(always)] pub(crate) const fn pack_fused(end: usize, us_idx: usize, path_ok: bool, meta: HeadMeta) -> u64 {
        (end as u64)
            | ((us_idx as u64) << 18)
            | ((path_ok as u64) << 36)
            | ((meta.strict_crlf as u64) << 37)
            | (((meta.known_method as u64) & 0xf) << 38)
            | ((meta.leading_empty_lines as u64) << 42)
    }
    #[inline(always)] pub(crate) const fn pack_fused_err(e: Error) -> u64 {
        FUSED_ERR_BIT | match e { Error::Incomplete => 0, Error::Invalid => 1, Error::TooManyHeaders => 2 }
    }
    #[inline(always)] pub(crate) const fn unpack_fused_err(v: u64) -> Error {
        match v & 3 { 0 => Error::Incomplete, 1 => Error::Invalid, _ => Error::TooManyHeaders }
    }
    #[inline(always)] pub(crate) const fn unpack_fused(v: u64) -> (usize, usize, bool, HeadMeta) {
        let end = (v & 0x3_ffff) as usize;
        let us_idx = ((v >> 18) & 0x3_ffff) as usize;
        let path_ok = ((v >> 36) & 1) != 0;
        let strict_crlf = ((v >> 37) & 1) != 0;
        let known_method = ((v >> 38) & 0xf) as u8;
        let leading_empty_lines = ((v >> 42) & 0xffff) as u16;
        (end, us_idx, path_ok, HeadMeta::new(known_method, strict_crlf, leading_empty_lines))
    }
    macro_rules! define_tier_pair {
        (cfg: $cfg:meta, tf: $tf:meta, req: ($req_e:ident, $req_f:ident, $req_a:ident, |$rbuf:ident| $rline:expr), resp: ($resp_e:ident, $resp_f:ident, $resp_a:ident),
         headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hhdrs:ident $(, $hbits:ident)?| $hexpr:expr) => {
            define_tier_pair!(@one $cfg, $tf, RequestHead, reset_request_head, $req_e, $req_f, $req_a, (m, p, ver, pos, meta, pok), |o| { (o.method, o.path, o.version) = (m, p, ver); }, pos, meta, pok, |$rbuf| $rline, |$hbuf, $htot, $hpos, $hhdrs $(, $hbits)?| $hexpr);
            define_tier_pair!(@one $cfg, $tf, ResponseHead, reset_response_head, $resp_e, $resp_f, $resp_a, (ver, code, r, pos, meta, pok), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, pos, meta, pok, |buf| crate::span::parse_response_line_meta(buf, 0).map(|(v, c, r, p, m)| (v, c, r, p, m, false)), |$hbuf, $htot, $hpos, $hhdrs $(, $hbits)?| $hexpr);
        };
        (@one $cfg:meta, $tf:meta, $Head:ty, $reset:ident, $entry:ident, $fused:ident, $accum:ident, $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
         |$lbuf:ident| $lexpr:expr, |$hbuf:ident, $htot:ident, $hpos:ident, $hhdrs:ident $(, $hbits:ident)?| $hexpr:expr) => {
            #[$cfg] #[$tf] #[inline] unsafe fn $entry<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut $Head, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
                // SAFETY: caller guarantees the target feature is supported on the current CPU.
                let v = unsafe { $accum::<false, O>(buf, out, headers) };
                if (v & FUSED_ERR_BIT) == 0 { Ok(v as usize) } else { Err(unpack_fused_err(v)) }
            }
            // SAFETY: caller guarantees the target feature is supported on the current CPU.
            #[$cfg] #[$tf] #[inline] unsafe fn $fused(buf: &[u8], out: &mut $Head, headers: &mut [MaybeUninit<Header>]) -> u64 { unsafe { $accum::<true, SpanOut>(buf, out, headers) } }
            #[$cfg] #[$tf] #[inline] unsafe fn $accum<'b, const FUSED: bool, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut $Head, headers: &mut [MaybeUninit<O::Item>]) -> u64 {
                let tot = buf.len(); debug_assert!(tot <= MAX_TOTAL);
                let $lbuf = buf; let $lpat = match $lexpr { Ok(v) => v, Err(e) => { crate::span::$reset(out); return pack_fused_err(e); } };
                { let $ob = &mut *out; $assign }
                let head_bits = if FUSED { pack_fused(0, 0, $pok, $mid) } else { 0 };
                $( let mut $hbits = head_bits; )?
                let ($hbuf, $htot, $hpos, $hhdrs) = (buf, tot, $pid, headers);
                match $hexpr {
                    Ok((end, count, crlf, us_idx)) => {
                        out.count = count;
                        if FUSED {
                            let hb = define_tier_pair!(@hb head_bits $(, $hbits)?);
                            let bits = if crlf { hb } else { hb & !(1u64 << 37) };
                            (end as u64) | ((us_idx as u64) << 18) | bits
                        } else {
                            end as u64
                        }
                    }
                    Err(e) => { crate::span::$reset(out); pack_fused_err(e) }
                }
            }
        };
        (@hb $default:expr) => { $default };
        (@hb $_default:expr, $hbits:ident) => { $hbits };
    }
    macro_rules! simd_cfg_dispatch {
        (@arms $($c:meta => $e:expr),* $(,)?) => {{ $(#[$c] { $e })* }};
        (x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr, x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?) => {
            crate::simd::simd_cfg_dispatch!(@arms
                cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $a5,
                cfg(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))) => $a2,
                cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $s4,
                cfg(all(target_arch = "x86_64", not(target_feature = "sse4.2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xn,
                cfg(all(target_arch = "x86", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $x2,
                cfg(all(target_arch = "x86", target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xs,
                cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))) => $x0,
                cfg(target_arch = "aarch64") => $a64, cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))) => $ot)
        };
    }
    pub(crate) use simd_cfg_dispatch;
    macro_rules! dispatch_simd {
        ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
            crate::simd::simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_64_sse42: if $len >= 16 { $s4 },
                x86_64_none: { let f = crate::simd::feature_bits(); if f & crate::simd::FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & crate::simd::FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & crate::simd::FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_sse42: if $len >= 16 { $s4 },
                x86_none: { let f = crate::simd::feature_bits(); if f & crate::simd::FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & crate::simd::FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                aarch64: if $len >= 16 { $ne }, other: {},
            }
        };
    }
    pub(crate) use dispatch_simd;
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))] pub(crate) const FEAT_SSE42: u8 = 1;
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] pub(crate) const FEAT_AVX2: u8 = 2;
    #[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] pub(crate) const FEAT_AVX512: u8 = 4;
    #[cfg(any(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))), all(target_arch = "x86", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
    #[inline(always)] pub(crate) fn feature_bits() -> u8 {
        use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        let v = CACHED.load(Relaxed); if v != 0 { return v - 1; }
        let b = compute_feature_bits(); CACHED.store(b + 1, Relaxed); b
    }
    #[cfg(any(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))), all(target_arch = "x86", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
    #[cold] #[inline(never)] fn compute_feature_bits() -> u8 {
        #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
        {
            let mut b = (std::is_x86_feature_detected!("sse4.2") as u8)
                | (((std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")) as u8) * 2);
            #[cfg(target_arch = "x86_64")]
            if (b & 2) != 0 && std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512vl") { b |= 4; }
            b
        }
        #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
        // SAFETY: `cpuid` is always available on x86_64; `_xgetbv(0)` is only called when OSXSAVE (ECX bit 27) and AVX (bit 28) are set.
        unsafe {
            let l1 = __cpuid_count(1, 0);
            let mut b = ((l1.ecx >> 20) & 1) as u8;
            if ((l1.ecx >> 27) & 3) == 3 && (_xgetbv(0) & 6) == 6 {
                let (xcr0, l7) = (_xgetbv(0), __cpuid_count(7, 0));
                // Leaf 7 EBX: BMI1 (bit 3), AVX2 (bit 5), BMI2 (bit 8) => 0x128.
                let has_avx2 = (l7.ebx & 0x128) == 0x128;
                b |= (has_avx2 as u8) * 2;
                // Leaf 7 EBX: AVX512F (bit 16), AVX512BW (bit 30), AVX512VL (bit 31).
                const AVX512_MASK: u32 = (1 << 16) | (1 << 30) | (1 << 31);
                if has_avx2 && (xcr0 & 0xe6) == 0xe6 && (l7.ebx & AVX512_MASK) == AVX512_MASK { b |= 4; }
            }
            b
        }
        #[cfg(not(any(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))] { 0 }
    }
    macro_rules! define_dispatch {
        (@avx512 $buf:ident, $sm:expr, $bg:expr, ($($arg:ident),*)) => {
            // SAFETY: caller verified AVX-512 (and AVX2 for small) support via cfg or runtime CPUID.
            unsafe { if (32..64).contains(&$buf.len()) { ($sm)($buf $(, $arg)*) } else { ($bg)($buf $(, $arg)*) } }
        };
        (@avx2 $buf:ident, $sm:expr, $bg:expr, ($($arg:ident),*)) => {
            // SAFETY: caller verified AVX2+BMI1+BMI2 support via cfg or runtime CPUID.
            unsafe { if (32..64).contains(&$buf.len()) { ($sm)($buf $(, $arg)*) } else { ($bg)($buf $(, $arg)*) } }
        };
        (fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty { $a512s:expr, $a512:expr, $a2s:expr, $a2:expr, $s42:expr, $neon:expr, $sc:expr $(,)? }) => {
            #[inline(always)] pub(crate) unsafe fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret {
                simd_cfg_dispatch! {
                    x86_64_avx512: define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)),
                    x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) } else { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) },
                    x86_64_sse42: {
                        let f = feature_bits();
                        if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) }
                        else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) }
                        else {
                            // SAFETY: SSE4.2 is enabled via compile-time target feature.
                            unsafe { ($s42)(buf $(, $arg)*) }
                        }
                    },
                    x86_64_none: {
                        let f = feature_bits();
                        if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) }
                        else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) }
                        else if f & FEAT_SSE42 != 0 {
                            // SAFETY: SSE4.2 verified via `feature_bits()`.
                            unsafe { ($s42)(buf $(, $arg)*) }
                        } else {
                            // SAFETY: scalar fallback requires no SIMD features.
                            unsafe { ($sc)(buf $(, $arg)*) }
                        }
                    },
                    x86_avx2: define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)),
                    x86_sse42: if feature_bits() & FEAT_AVX2 != 0 {
                        define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*))
                    } else {
                        // SAFETY: SSE4.2 is enabled via compile-time target feature.
                        unsafe { ($s42)(buf $(, $arg)*) }
                    },
                    x86_none: {
                        let f = feature_bits();
                        if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) }
                        else if f & FEAT_SSE42 != 0 {
                            // SAFETY: SSE4.2 verified via `feature_bits()`.
                            unsafe { ($s42)(buf $(, $arg)*) }
                        } else {
                            // SAFETY: scalar fallback requires no SIMD features.
                            unsafe { ($sc)(buf $(, $arg)*) }
                        }
                    },
                    aarch64: {
                        // SAFETY: NEON is mandatory on aarch64.
                        unsafe { ($neon)(buf $(, $arg)*) }
                    },
                    other: {
                        // SAFETY: scalar fallback requires no SIMD features.
                        unsafe { ($sc)(buf $(, $arg)*) }
                    },
                }
            }
        };
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    unsafe fn short_masks_from(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees `16 <= total <= base + 64` and `base <= 16`.
        unsafe {
            let (v1f, v7f, v20, v31, vm103, vdash) = (
                _mm_set1_epi8(0x1f),
                _mm_set1_epi8(127),
                _mm_set1_epi8(0x20),
                _mm_set1_epi8(31),
                _mm_set1_epi8(-103),
                _mm_set1_epi8(b'-' as i8),
            );
            macro_rules! m16 { ($p:expr) => {{
                let d = _mm_loadu_si128($p as *const __m128i);
                let vm = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, v1f), d), _mm_cmpeq_epi8(d, v7f))) as u32;
                let na = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, v20), v31), vm103);
                let nm = _mm_movemask_epi8(_mm_andnot_si128(_mm_cmpeq_epi8(d, vdash), na)) as u32;
                (vm, nm)
            }}; }
            if total >= base + 16 {
                let (v0, n0) = m16!(ptr.add(base));
                if total <= base + 32 {
                    let (v1, n1) = m16!(ptr.add(total - 16));
                    let sh = base + 32 - total;
                    ((v0 as u64) | (((v1 >> sh) as u64) << 16), (n0 as u64) | (((n1 >> sh) as u64) << 16))
                } else {
                    let (v1, n1) = m16!(ptr.add(base + 16));
                    if total <= base + 48 {
                        let (v2, n2) = m16!(ptr.add(total - 16));
                        let sh = base + 48 - total;
                        (
                            (v0 as u64) | ((v1 as u64) << 16) | (((v2 >> sh) as u64) << 32),
                            (n0 as u64) | ((n1 as u64) << 16) | (((n2 >> sh) as u64) << 32),
                        )
                    } else {
                        let (v2, n2) = m16!(ptr.add(base + 32));
                        let (v3, n3) = m16!(ptr.add(total - 16));
                        let sh = base + 64 - total;
                        (
                            (v0 as u64) | ((v1 as u64) << 16) | ((v2 as u64) << 32) | (((v3 >> sh) as u64) << 48),
                            (n0 as u64) | ((n1 as u64) << 16) | ((n2 as u64) << 32) | (((n3 >> sh) as u64) << 48),
                        )
                    }
                }
            } else {
                let (v0, n0) = m16!(ptr.add(total - 16));
                let sh = base + 16 - total;
                ((v0 >> sh) as u64, (n0 >> sh) as u64)
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    pub(crate) const SHORT_OK_BIT: u64 = 1u64 << 63;
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    unsafe fn short_host_ok_sse2(ptr: *const u8, vstart: usize, eol_pos: usize) -> bool {
        let hlen = eol_pos - vstart;
        if !(1..=16).contains(&hlen) {
            return false;
        }
        // SAFETY: caller guarantees `eol_pos >= 16` and `eol_pos <= total`, so `eol_pos - 16..eol_pos` is in bounds; SSE2 is baseline on x86_64.
        let (bad_h, dots) = unsafe {
            let hd = _mm_loadu_si128(ptr.add(eol_pos - 16) as *const __m128i);
            let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(hd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
            let bad_n = _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(hd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)), _mm_cmpeq_epi8(hd, _mm_set1_epi8(b'/' as i8)));
            let bh = (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32) >> (16 - hlen);
            let dm = (_mm_movemask_epi8(_mm_cmpeq_epi8(hd, _mm_set1_epi8(b'.' as i8))) as u32) >> (16 - hlen);
            (bh, dm)
        };
        if bad_h == 0 && ((dots & 1) | (dots & (dots >> 1)) | (dots >> (hlen - 1))) == 0 {
            let ls = if dots == 0 { 0 } else { 32 - dots.leading_zeros() as usize };
            // SAFETY: `ls < hlen`, so `vstart + ls < eol_pos <= total`.
            !unsafe { *ptr.add(vstart + ls) }.is_ascii_digit()
        } else {
            false
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) unsafe fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
        let (off, mut len) = (hs.off as usize, hs.len as usize);
        if len == 0 || len > 255 || off + len > buf.len() || buf.len() < 16 {
            return false;
        }
        let ptr = buf.as_ptr();
        // SAFETY: `off + len <= buf.len()` and `len >= 1`.
        if len > 1 && unsafe { *ptr.add(off + len - 1) } == b'.' {
            len -= 1;
        }
        if len == 0 || len > 63 {
            return false;
        }
        macro_rules! host16 { ($p:expr) => {{
            let hd = _mm_loadu_si128($p as *const __m128i);
            let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(hd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
            let bad_n = _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(hd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)), _mm_cmpeq_epi8(hd, _mm_set1_epi8(b'/' as i8)));
            let bh = _mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32;
            let dm = _mm_movemask_epi8(_mm_cmpeq_epi8(hd, _mm_set1_epi8(b'.' as i8))) as u32;
            (bh, dm)
        }}; }
        if len <= 16 {
            let (bh, dm) = if off + len >= 16 {
                // SAFETY: `16 <= off + len <= buf.len()` and SSE2 is baseline on x86_64.
                let (b, d) = unsafe { host16!(ptr.add(off + len - 16)) };
                let sh = 16 - len;
                (b >> sh, d >> sh)
            } else {
                // SAFETY: `buf.len() >= 16` and `off + len < 16`; SSE2 is baseline on x86_64.
                let (b, d) = unsafe { host16!(ptr) };
                let mask = (1u32 << len) - 1;
                ((b >> off) & mask, (d >> off) & mask)
            };
            if bh != 0 || ((dm & 1) | (dm & (dm >> 1)) | (dm >> (len - 1))) != 0 {
                return false;
            }
            let ls = if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize };
            // SAFETY: `ls < len`, so `off + ls < off + len <= buf.len()`.
            return !unsafe { *ptr.add(off + ls) }.is_ascii_digit();
        }
        if len <= 32 {
            // SAFETY: `17 <= len <= 32` and `off + len <= buf.len()`, so both 16-byte loads are in bounds; SSE2 is baseline on x86_64.
            let ((b0, d0), (b1, d1)) = unsafe { (host16!(ptr.add(off)), host16!(ptr.add(off + len - 16))) };
            let dup = (d0 & (d0 >> 1)) | (d1 & (d1 >> 1)) | if len == 32 { (d0 >> 15) & (d1 & 1) } else { 0 };
            if (b0 | b1) != 0 || (d0 & 1) != 0 || (d1 >> 15) != 0 || dup != 0 {
                return false;
            }
            let ls = if d1 != 0 {
                len - (d1.leading_zeros() as usize - 16)
            } else if d0 != 0 {
                16 - (d0.leading_zeros() as usize - 16)
            } else {
                0
            };
            // SAFETY: `ls < len`, so `off + ls < off + len <= buf.len()`.
            return !unsafe { *ptr.add(off + ls) }.is_ascii_digit();
        }
        let (mut i, mut prev_dot, mut ls) = (0usize, 0u32, 0usize);
        loop {
            // SAFETY: `i + 16 <= len` and `off + len <= buf.len()`; SSE2 is baseline on x86_64.
            let (b, d) = unsafe { host16!(ptr.add(off + i)) };
            if b != 0 || ((d & (d >> 1)) | (prev_dot & (d & 1))) != 0 {
                return false;
            }
            if i == 0 && (d & 1) != 0 {
                return false;
            }
            if d != 0 {
                ls = i + 32 - d.leading_zeros() as usize;
            }
            if i + 16 == len {
                if (d >> 15) != 0 {
                    return false;
                }
                break;
            }
            (prev_dot, i) = if i + 32 <= len { (d >> 15, i + 16) } else { (0, len - 16) };
        }
        // SAFETY: `ls < len`, so `off + ls < off + len <= buf.len()`.
        !unsafe { *ptr.add(off + ls) }.is_ascii_digit()
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    unsafe fn parse_short_headers_loop<
        'b,
        const SECURE: bool,
        const IS_REQ: bool,
        const MASK_BASE: usize,
        O: HeaderOut<'b>,
    >(
        buf: &'b [u8],
        headers: &mut [MaybeUninit<O::Item>],
        mut pos: usize,
        mut meta: u64,
        val_mask: u64,
        name_mask: u64,
    ) -> Result<(usize, u64, u64, bool), usize> {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        let mut hcur = headers.as_mut_ptr().cast::<O::Item>();
        // SAFETY: `hcur.add(headers.len())` is the one-past-the-end pointer of `headers`.
        let hend = unsafe { hcur.add(headers.len()) };
        let mut host_packed = 0u64;
        let mut host_ok = false;
        macro_rules! fail {
            () => {
                return Err((meta >> 24) as usize);
            };
        }
        loop {
            if pos + 2 > total { fail!(); }
            // SAFETY: `pos + 2 <= total`.
            if unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u16) }.to_le() == u16::from_le_bytes(*b"\r\n") {
                pos += 2;
                break;
            }
            if hcur >= hend { fail!(); }
            let nm = name_mask >> (pos - MASK_BASE);
            if nm == 0 { fail!(); }
            let k = nm.trailing_zeros() as usize;
            let cp = pos + k;
            // SAFETY: `cp < total` checked before dereference.
            if k == 0 || cp >= total || unsafe { *ptr.add(cp) } != b':' { fail!(); }
            let sp = cp + 1;
            if sp >= total { fail!(); }
            let m = val_mask >> (sp - MASK_BASE);
            if m == 0 { fail!(); }
            let eol_pos = sp + m.trailing_zeros() as usize;
            // SAFETY: `eol_pos + 2 <= total` checked before unaligned `u16` load.
            if eol_pos + 2 > total || unsafe { core::ptr::read_unaligned(ptr.add(eol_pos) as *const u16) }.to_le() != u16::from_le_bytes(*b"\r\n") { fail!(); }
            // SAFETY: `sp <= eol_pos < total`.
            let vstart = sp + (unsafe { *ptr.add(sp) } == b' ') as usize;
            // SAFETY: when `vstart < eol_pos`, both `vstart` and `eol_pos - 1` are `< total`.
            if vstart < eol_pos && unsafe { *ptr.add(vstart) <= b' ' || *ptr.add(eol_pos - 1) <= 32 } { fail!(); }
            if SECURE {
                if IS_REQ {
                    if k == 4 {
                        // SAFETY: `k == 4` implies `pos + 4 <= cp < total`.
                        let w4 = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u32) }.to_le() | 0x2020_2020;
                        if marbhttp_header_secure::_swar::is_host_w4(w4) {
                            if host_packed != 0 { fail!(); }
                            host_packed = (vstart as u64) | (((eol_pos - vstart) as u64) << 32);
                            // SAFETY: `IS_REQ` guarantees `pos >= 16`, so `eol_pos >= sp >= 18 >= 16` and `eol_pos < total`.
                            host_ok = unsafe { short_host_ok_sse2(ptr, vstart, eol_pos) };
                        }
                    } else if marbhttp_header_secure::_swar::maybe_security_header_first(k, unsafe {
                        // SAFETY: `k > 0` implies `pos < cp < total`.
                        *ptr.add(pos)
                    }) {
                        fail!();
                    }
                } else if k != 4
                    && marbhttp_header_secure::_swar::maybe_security_header_first(k, unsafe {
                        // SAFETY: `k > 0` implies `pos < cp < total`.
                        *ptr.add(pos)
                    })
                {
                    fail!();
                }
            }
            // SAFETY: `hcur < hend`, `pos..cp` are valid ASCII alpha/hyphen tchars, and `vstart..eol_pos` are in bounds.
            unsafe { O::write_at(hcur, buf, pos, cp, vstart, eol_pos); }
            // SAFETY: `hcur < hend`, so `hcur.add(1) <= hend`.
            hcur = unsafe { hcur.add(1) };
            meta += 1u64 << 24;
            pos = eol_pos + 2;
        }
        Ok((pos, meta, host_packed, host_ok))
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    unsafe fn parse_request_short_body<'b, const SECURE: bool, O: HeaderOut<'b>>(
        buf: &'b [u8],
        headers: &mut [MaybeUninit<O::Item>],
        val_mask: u64,
        name_mask: u64,
    ) -> (u64, u64) {
        let ptr = buf.as_ptr();
        // SAFETY: caller guarantees `32 <= buf.len() <= 80`.
        if unsafe { core::ptr::read_unaligned(ptr as *const u32) }.to_le() != u32::from_le_bytes(*b"GET ") { return (0, 0); }
        // SAFETY: `4 + 8 = 12 <= 32 <= buf.len()`.
        let pw0 = unsafe { core::ptr::read_unaligned(ptr.add(4) as *const u64) }.to_le();
        let pstop0 = crate::span::path_stop_mask(pw0);
        let pe = if pstop0 != 0 {
            4 + ((pstop0.trailing_zeros() as usize) >> 3)
        } else {
            // SAFETY: `12 + 8 = 20 <= 32 <= buf.len()`.
            let pstop1 = crate::span::path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(12) as *const u64) }.to_le());
            if pstop1 == 0 { return (0, 0); }
            12 + ((pstop1.trailing_zeros() as usize) >> 3)
        };
        let plen = pe - 4;
        // SAFETY: `pe < 20` and `pe + 11 <= 31 < 32 <= buf.len()`.
        if plen == 0 || unsafe { *ptr.add(pe) } != b' ' { return (0, 0); }
        if SECURE {
            if (pw0 as u8) != b'/' { return (0, 0); }
            if plen > 1 {
                if ((pw0 >> 8) as u8) == b'/' { return (0, 0); }
                // SAFETY: `4 + 16 = 20 <= 32 <= buf.len()`, SSE2 is baseline on x86_64.
                let bad_pm = unsafe {
                    let pd = _mm_loadu_si128(ptr.add(4) as *const __m128i);
                    let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(pd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
                    let bad_n = _mm_cmpgt_epi8(_mm_add_epi8(pd, _mm_set1_epi8(83)), _mm_set1_epi8(-116));
                    _mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32
                };
                if (bad_pm & ((1u32 << plen) - 1)) != 0 { return (0, 0); }
            }
        }
        // SAFETY: `pe + 11 <= 31 < 32 <= buf.len()`, so `pe + 1..pe + 11` is in bounds.
        let (vw, nl) = unsafe {
            (
                core::ptr::read_unaligned(ptr.add(pe + 1) as *const u64).to_le(),
                core::ptr::read_unaligned(ptr.add(pe + 9) as *const u16).to_le(),
            )
        };
        if ((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || nl != u16::from_le_bytes(*b"\r\n") { return (0, 0); }
        let meta = ((plen as u64) << 8) | (((vw >> 56) & 1) << 16);
        // SAFETY: `32 <= buf.len() <= 80`, `pe + 11 >= 16`, and `val_mask`/`name_mask` cover `16..buf.len()`.
        match unsafe { parse_short_headers_loop::<SECURE, true, 16, O>(buf, headers, pe + 11, meta, val_mask, name_mask) } {
            Ok((pos, meta, host_packed, host_ok)) => (SHORT_OK_BIT | (pos as u64) | meta | ((host_ok as u64) << 32), host_packed),
            Err(cnt) => (cnt as u64, 0),
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline(never)]
    unsafe fn parse_request_short_avx2<'b, const SECURE: bool, O: HeaderOut<'b>>(
        buf: &'b [u8],
        headers: &mut [MaybeUninit<O::Item>],
    ) -> (u64, u64) {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        let (v1f, v7f, v20, v31, vm103, vdash) = (
            _mm256_set1_epi8(0x1f),
            _mm256_set1_epi8(127),
            _mm256_set1_epi8(0x20),
            _mm256_set1_epi8(31),
            _mm256_set1_epi8(-103),
            _mm256_set1_epi8(b'-' as i8),
        );
        macro_rules! masks32 { ($off:expr) => {{
            // SAFETY: caller guarantees `32 <= total <= 80`, so `ptr.add(16)` (when `total > 48`) and `ptr.add(total - 32)` are in bounds.
            let d = unsafe { _mm256_loadu_si256(ptr.add($off) as *const __m256i) };
            let vm = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8(d, v1f), d), _mm256_cmpeq_epi8(d, v7f))) as u32;
            let na = _mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_or_si256(d, v20), v31), vm103);
            let nm = _mm256_movemask_epi8(_mm256_andnot_si256(_mm256_cmpeq_epi8(d, vdash), na)) as u32;
            (vm, nm)
        }}; }
        let (val_mask, name_mask): (u64, u64) = if total > 48 {
            let (v0, n0) = masks32!(16);
            let (v1, n1) = masks32!(total - 32);
            let sh = 80 - total;
            ((v0 as u64) | (((v1 >> sh) as u64) << 32), (n0 as u64) | (((n1 >> sh) as u64) << 32))
        } else {
            let (v0, n0) = masks32!(total - 32);
            let sh = 48 - total;
            ((v0 >> sh) as u64, (n0 >> sh) as u64)
        };
        // SAFETY: `32 <= total <= 80` and masks cover `16..total`.
        unsafe { parse_request_short_body::<SECURE, O>(buf, headers, val_mask, name_mask) }
    }
    #[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
    #[inline(never)]
    unsafe fn parse_request_short_sse2<'b, const SECURE: bool, O: HeaderOut<'b>>(
        buf: &'b [u8],
        headers: &mut [MaybeUninit<O::Item>],
    ) -> (u64, u64) {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `32 <= total <= 64`.
        let (val_mask, name_mask) = unsafe { short_masks_from(ptr, total, 16) };
        // SAFETY: `32 <= total <= 64` and masks cover `16..total`.
        unsafe { parse_request_short_body::<SECURE, O>(buf, headers, val_mask, name_mask) }
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    unsafe fn parse_request_short_tiny<'b, const SECURE: bool, O: HeaderOut<'b>>(
        buf: &'b [u8],
        headers: &mut [MaybeUninit<O::Item>],
    ) -> (u64, u64) {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `16 <= total < 32`.
        let (val_mask, name_mask) = unsafe { short_masks_from(ptr, total, 16) };
        // SAFETY: caller guarantees `total >= 16`.
        if unsafe { core::ptr::read_unaligned(ptr as *const u32) }.to_le() != u32::from_le_bytes(*b"GET ") { return (0, 0); }
        // SAFETY: `4 + 8 = 12 <= 16 <= total`.
        let pw0 = unsafe { core::ptr::read_unaligned(ptr.add(4) as *const u64) }.to_le();
        let pstop0 = crate::span::path_stop_mask(pw0);
        let pe = if pstop0 != 0 {
            4 + ((pstop0.trailing_zeros() as usize) >> 3)
        } else {
            if total < 20 { return (0, 0); }
            // SAFETY: `12 + 8 = 20 <= total`.
            let pstop1 = crate::span::path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(12) as *const u64) }.to_le());
            if pstop1 == 0 { return (0, 0); }
            12 + ((pstop1.trailing_zeros() as usize) >> 3)
        };
        let plen = pe - 4;
        // SAFETY: `pe < total` checked via `pe + 11 <= total` before version loads.
        if plen == 0 || pe + 11 > total || unsafe { *ptr.add(pe) } != b' ' { return (0, 0); }
        if SECURE {
            if (pw0 as u8) != b'/' { return (0, 0); }
            if plen > 1 {
                if total < 20 || ((pw0 >> 8) as u8) == b'/' { return (0, 0); }
                // SAFETY: `4 + 16 = 20 <= total`, SSE2 is baseline on x86_64.
                let bad_pm = unsafe {
                    let pd = _mm_loadu_si128(ptr.add(4) as *const __m128i);
                    let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(pd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
                    let bad_n = _mm_cmpgt_epi8(_mm_add_epi8(pd, _mm_set1_epi8(83)), _mm_set1_epi8(-116));
                    _mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32
                };
                if (bad_pm & ((1u32 << plen) - 1)) != 0 { return (0, 0); }
            }
        }
        // SAFETY: `pe + 11 <= total`, so `pe + 1..pe + 11` is in bounds.
        let (vw, nl) = unsafe {
            (
                core::ptr::read_unaligned(ptr.add(pe + 1) as *const u64).to_le(),
                core::ptr::read_unaligned(ptr.add(pe + 9) as *const u16).to_le(),
            )
        };
        if ((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || nl != u16::from_le_bytes(*b"\r\n") { return (0, 0); }
        let meta = ((plen as u64) << 8) | (((vw >> 56) & 1) << 16);
        // SAFETY: `16 <= total < 32`, `pe + 11 >= 16`, and `val_mask`/`name_mask` cover `16..total`.
        match unsafe { parse_short_headers_loop::<SECURE, true, 16, O>(buf, headers, pe + 11, meta, val_mask, name_mask) } {
            Ok((pos, meta, host_packed, host_ok)) => (SHORT_OK_BIT | (pos as u64) | meta | ((host_ok as u64) << 32), host_packed),
            Err(cnt) => (cnt as u64, 0),
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) unsafe fn parse_request_short_fast<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> (u64, u64) {
        let len = buf.len();
        if len < 32 {
            // SAFETY: caller guarantees `16 <= len <= 80`, so `16 <= len < 32`.
            return unsafe { parse_request_short_tiny::<SECURE, O>(buf, headers) };
        }
        simd_cfg_dispatch! {
            x86_64_avx512: {
                // SAFETY: `32 <= len <= 80` and AVX2+BMI1+BMI2 are enabled by compile-time cfg.
                unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
            },
            x86_64_avx2: {
                // SAFETY: `32 <= len <= 80` and AVX2+BMI1+BMI2 are enabled by compile-time cfg.
                unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
            },
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 {
                // SAFETY: `32 <= len <= 80` and AVX2+BMI1+BMI2 verified via `feature_bits()`.
                unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
            } else if len <= 64 {
                // SAFETY: `32 <= len <= 64` and SSE2 is baseline on x86_64.
                unsafe { parse_request_short_sse2::<SECURE, O>(buf, headers) }
            } else { (0, 0) },
            x86_64_none: if feature_bits() & FEAT_AVX2 != 0 {
                // SAFETY: `32 <= len <= 80` and AVX2+BMI1+BMI2 verified via `feature_bits()`.
                unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
            } else if len <= 64 {
                // SAFETY: `32 <= len <= 64` and SSE2 is baseline on x86_64.
                unsafe { parse_request_short_sse2::<SECURE, O>(buf, headers) }
            } else { (0, 0) },
            x86_avx2: (0, 0), x86_sse42: (0, 0), x86_none: (0, 0), aarch64: (0, 0), other: (0, 0),
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) unsafe fn parse_response_short_fast<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, u8, u16, Span, usize), usize> {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // Ultra-compact inline SSE2 fast path for short responses (16..=76B), including non-200 status lines.
        // SAFETY: caller guarantees `16 <= total <= 76`, so `short_masks_from(..., 12)` loads stay in bounds.
        let (val_mask, name_mask) = unsafe { short_masks_from(ptr, total, 12) };
        // SAFETY: `total >= 16`, so bytes `0..16` are in bounds.
        let (vw, sp8, d0, d1, d2, b12, crlf12) = unsafe {
            (
                core::ptr::read_unaligned(ptr as *const u64).to_le(),
                *ptr.add(8),
                *ptr.add(9),
                *ptr.add(10),
                *ptr.add(11),
                *ptr.add(12),
                core::ptr::read_unaligned(ptr.add(12) as *const u16).to_le(),
            )
        };
        if ((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || sp8 != b' ' { return Err(0); }
        let ver = ((vw >> 56) & 1) as u8;
        let Some(code) = crate::span::parse_status_code_3(d0, d1, d2) else { return Err(0); };
        if SECURE && code.wrapping_sub(100) >= 500 { return Err(0); }
        let (reason, pos) = if b12 == b' ' {
            let m = val_mask >> 1;
            if m == 0 { return Err(0); }
            let eol = 13 + m.trailing_zeros() as usize;
            // SAFETY: `eol + 2 <= total` checked before unaligned `u16` load.
            if eol + 2 > total || unsafe { core::ptr::read_unaligned(ptr.add(eol) as *const u16) }.to_le() != u16::from_le_bytes(*b"\r\n") { return Err(0); }
            (Span { off: 13, len: (eol - 13) as u32 }, eol + 2)
        } else if crlf12 == u16::from_le_bytes(*b"\r\n") {
            (Span { off: 12, len: 0 }, 14)
        } else {
            return Err(0);
        };
        // SAFETY: `16 <= total <= 76`, `pos >= 14 >= 12`, and `val_mask`/`name_mask` cover `12..total`.
        let (pos, meta, _, _) = unsafe { parse_short_headers_loop::<SECURE, false, 12, O>(buf, headers, pos, 0, val_mask, name_mask) }?;
        Ok((pos, ver, code, reason, (meta >> 24) as usize))
    }
    define_dispatch! { fn dispatch_parse_out_simd<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> { parse_request_tight_small::<O>, parse_request_tight::<O>, parse_request_avx2_small::<O>, parse_request_avx2::<O>, parse_request_sse42::<O>, parse_request_neon::<O>, scalar_parse_request::<O> } }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_simd(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
        // SAFETY: delegates to `dispatch_parse_out_simd` with `SpanOut`.
        unsafe { dispatch_parse_out_simd::<SpanOut>(buf, out, headers) }
    }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
        #[cfg(target_arch = "x86_64")]
        if (16..=80).contains(&buf.len()) {
            // SAFETY: SSE2 is baseline on x86_64 and `16 <= buf.len() <= 80`.
            let (r, _) = unsafe { parse_request_short_fast::<false, O>(buf, headers) };
            if (r & SHORT_OK_BIT) != 0 {
                (out.method, out.path, out.version, out.count) = (Span { off: 0, len: 3 }, Span { off: 4, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize);
                return Ok((r & 0xff) as usize);
            }
        }
        // SAFETY: delegates to SIMD dispatch.
        unsafe { dispatch_parse_out_simd::<O>(buf, out, headers) }
    }
    define_dispatch! { fn dispatch_parse_response_out_simd<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> { parse_response_tight_small::<O>, parse_response_tight::<O>, parse_response_avx2_small::<O>, parse_response_avx2::<O>, parse_response_sse42::<O>, parse_response_neon::<O>, scalar_parse_response::<O> } }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_response_simd(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
        // SAFETY: delegates to `dispatch_parse_response_out_simd` with `SpanOut`.
        unsafe { dispatch_parse_response_out_simd::<SpanOut>(buf, out, headers) }
    }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_response_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
        #[cfg(target_arch = "x86_64")]
        if (16..=76).contains(&buf.len()) {
            // SAFETY: SSE2 is baseline on x86_64 and `16 <= buf.len() <= 76`.
            if let Ok((pos, ver, code, reason, cnt)) = unsafe { parse_response_short_fast::<false, O>(buf, headers) } {
                (out.version, out.code, out.reason, out.count) = (ver, code, reason, cnt);
                return Ok(pos);
            }
        }
        // SAFETY: delegates to SIMD dispatch.
        unsafe { dispatch_parse_response_out_simd::<O>(buf, out, headers) }
    }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
        // SAFETY: delegates to `dispatch_parse_out` with `SpanOut`.
        unsafe { dispatch_parse_out::<SpanOut>(buf, out, headers) }
    }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
        // SAFETY: delegates to `dispatch_parse_response_out` with `SpanOut`.
        unsafe { dispatch_parse_response_out::<SpanOut>(buf, out, headers) }
    }
    define_dispatch! { fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> u64 { parse_request_tight_small_fused, parse_request_tight_fused, parse_request_avx2_small_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_neon_fused, scalar_parse_request_fused } }
    define_dispatch! { fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> u64 { parse_response_tight_small_fused, parse_response_tight_fused, parse_response_avx2_small_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_neon_fused, scalar_parse_response_fused } }
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    #[inline(always)] unsafe fn parse_headers_avx512_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: caller verified AVX-512 support and `b.len() >= 64`.
        unsafe { avx512_parse_headers_into::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c))
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    #[inline(always)] unsafe fn parse_headers_avx2_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        #[cfg(target_arch = "x86_64")]
        if b.len() >= 64 {
            // SAFETY: caller verified AVX2+BMI1+BMI2 support and `b.len() >= 64`.
            return unsafe { avx2_parse_headers_into_64::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c));
        }
        // SAFETY: caller verified AVX2 support and `b.len() >= 32`.
        unsafe { avx2_parse_headers_into_32::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c))
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[inline(always)] unsafe fn parse_headers_sse42_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: caller verified SSE4.2 support and `b.len() >= 16`.
        unsafe { sse42_parse_headers_into::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c))
    }
    #[cfg(target_arch = "aarch64")] #[inline(always)] unsafe fn parse_headers_neon<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: NEON is mandatory on aarch64; length guard keeps loads in bounds.
        if b.len() >= 64 { unsafe { neon_parse_headers_into::<O>(b, 0, h) }.map(|(e, c, _, _)| (e, c)) } else { unsafe { parse_headers_swar_raw::<O>(b, h) } }
    }
    #[cold] #[inline(never)] unsafe fn parse_headers_swar_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> { swar_parse_headers_into_const::<O>(b, 0, h).map(|(e, c, _, _)| (e, c)) }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_headers_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        dispatch_simd!(buf.len(),
            avx512: {
                // SAFETY: `dispatch_simd!` verified AVX-512 support and `buf.len() >= 64`.
                return unsafe { parse_headers_avx512_raw::<O>(buf, headers) };
            },
            avx2: {
                // SAFETY: `dispatch_simd!` verified AVX2 support and `buf.len() >= 32`.
                return unsafe { parse_headers_avx2_raw::<O>(buf, headers) };
            },
            sse42: {
                // SAFETY: `dispatch_simd!` verified SSE4.2 support and `buf.len() >= 16`.
                return unsafe { parse_headers_sse42_raw::<O>(buf, headers) };
            },
            neon: {
                // SAFETY: `dispatch_simd!` verified aarch64 NEON and `buf.len() >= 16`.
                return unsafe { parse_headers_neon::<O>(buf, headers) };
            },
        );
        // SAFETY: SWAR fallback requires no CPU target features.
        unsafe { parse_headers_swar_raw::<O>(buf, headers) }
    }
    #[inline(always)] pub(crate) unsafe fn dispatch_parse_headers(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
        // SAFETY: delegates to `dispatch_parse_headers_out` with `SpanOut`.
        unsafe { dispatch_parse_headers_out::<SpanOut>(buf, headers) }
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    fn path_scan_short_16(buf: &[u8], pstart: usize) -> Result<Result<usize, usize>, Error> {
        let (total, ptr, mut q, limit) = (buf.len(), buf.as_ptr(), pstart, pstart + 16);
        while q + 8 <= total && q + 8 <= limit {
            // SAFETY: `q + 8 <= total`, so reading 8 bytes at `ptr.add(q)` is in bounds.
            let stop = crate::span::path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(q) as *const u64) }.to_le());
            if stop != 0 {
                let at = q + (stop.trailing_zeros() as usize) / 8;
                // SAFETY: `at < q + 8 <= total`.
                return if unsafe { *ptr.add(at) } == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) };
            }
            q += 8;
        }
        while q < total && q < limit {
            // SAFETY: `q < total`.
            let b = unsafe { *ptr.add(q) };
            if b == b' ' { return Ok(Ok(q)); }
            ensure!((33..=126).contains(&b), Error::Invalid);
            q += 1;
        }
        Ok(Err(q))
    }
    define_tier_pair! {
        cfg: cfg(target_arch = "x86_64"),
        tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"),
        req: (parse_request_tight, parse_request_tight_fused, parse_request_tight_accum, |b| {
            // SAFETY: AVX-512F/BW/VL are enabled on this function.
            unsafe { parse_request_line_masks::<FUSED>(b) }
        }),
        resp: (parse_response_tight, parse_response_tight_fused, parse_response_tight_accum),
        headers: |b, t, p, h| if t < 64 {
            swar_parse_headers_into_const::<O>(b, p, h)
        } else {
            // SAFETY: AVX-512F/BW/VL are enabled and `t >= 64`.
            unsafe { avx512_parse_headers_into::<FUSED, O>(b, p, h) }
        }
    }
    define_tier_pair! {
        cfg: cfg(target_arch = "x86_64"),
        tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"),
        req: (parse_request_tight_small, parse_request_tight_small_fused, parse_request_tight_small_accum, |b| {
            // SAFETY: AVX-512F/BW/VL are enabled on this function.
            unsafe { parse_request_line_masks::<FUSED>(b) }
        }),
        resp: (parse_response_tight_small, parse_response_tight_small_fused, parse_response_tight_small_accum),
        headers: |b, _t, p, h| {
            // SAFETY: AVX2 is enabled and caller guarantees `b.len() >= 32`.
            unsafe { avx2_parse_headers_into_32::<FUSED, O>(b, p, h) }
        }
    }
    #[cfg(target_arch = "x86_64")] define_packed_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] fn avx512_parse_headers_into, avx512, 64);
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    define_packed_headers_into!(#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline] fn avx2_parse_headers_into_64, avx2_64, 64);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] define_packed_headers_into!(#[target_feature(enable = "avx2")] #[inline] fn avx2_parse_headers_into_32, avx2, 32);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] define_packed_headers_into!(#[target_feature(enable = "sse4.2")] #[inline] fn sse42_parse_headers_into, sse42, 16);
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    define_resume_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline(never)] fn avx512_parse_headers_resume, avx512, 64);
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    define_resume_headers_into!(#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline] fn avx2_parse_headers_resume_64, avx2_64, 64);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    define_resume_headers_into!(#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline] fn avx2_parse_headers_resume_32, avx2, 32);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline(never)]
    unsafe fn avx2_parse_headers_resume<const FUSED: bool>(b: &[u8], pos: usize, h: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        #[cfg(target_arch = "x86_64")]
        if b.len() >= 64 {
            // SAFETY: AVX2 is enabled and `b.len() >= 64`.
            return unsafe { avx2_parse_headers_resume_64::<FUSED>(b, pos, h, cur, cnt) };
        }
        // SAFETY: AVX2 is enabled and caller guarantees `b.len() >= 32`.
        unsafe { avx2_parse_headers_resume_32::<FUSED>(b, pos, h, cur, cnt) }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    define_resume_headers_into!(#[target_feature(enable = "sse4.2")] #[inline(never)] fn sse42_parse_headers_resume, sse42, 16);
    #[inline] pub(crate) fn dispatch_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        dispatch_simd!(buf.len(),
            avx512: {
                // SAFETY: `dispatch_simd!` verified AVX-512 support and `buf.len() >= 64`.
                return unsafe { avx512_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) };
            },
            avx2: {
                // SAFETY: `dispatch_simd!` verified AVX2 support and `buf.len() >= 32`.
                return unsafe { avx2_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) };
            },
            sse42: {
                // SAFETY: `dispatch_simd!` verified SSE4.2 support and `buf.len() >= 16`.
                return unsafe { sse42_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) };
            },
            neon: {
                // SAFETY: `dispatch_simd!` verified aarch64 NEON and `buf.len() >= 16`.
                return unsafe { neon_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) };
            },
        );
        swar_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_checked_lookup {
        ($(#[$attr:meta])* $fn:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* pub(crate) unsafe fn $fn(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
                let (total, ptr, nlen, mut pos, mut found) = (sl.len(), sl.as_ptr(), name.len(), hs, None);
                simd_block_scanner!(@init $isa, sc, TCHAR_A.as_ptr(), block_end, bad_name_mask, bad_val_mask, mask_state);
                while pos < total {
                    // SAFETY: `pos < total`.
                    if unsafe { *sl.get_unchecked(pos) } <= 32 { return Err(Error::Invalid); }
                    let (nstart, mut sp) = (pos, pos);
                    let colon_pos = simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, return Err(Error::Invalid));
                    // SAFETY: `colon_pos < total`.
                    if unsafe { *sl.get_unchecked(colon_pos) } != b':' || colon_pos == nstart || colon_pos + 1 >= total { return Err(Error::Invalid); }
                    let mut sp = colon_pos + 1;
                    let (eol_pos, _, next_pos) = simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, return Err(Error::Invalid), |_at| return Err(Error::Invalid));
                    if found.is_none() && colon_pos - nstart == nlen && crate::lazy::name_eq_ci_unchecked(&sl[nstart..colon_pos], name) {
                        let (vs, ve) = trim_ows(sl, colon_pos + 1, eol_pos); found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
                    }
                    pos = next_pos;
                }
                Ok(found)
            }
        };
    }
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    define_checked_lookup!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline(never)] checked_lookup_avx512, avx512, 64);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    define_checked_lookup!(#[target_feature(enable = "avx2")] #[inline(never)] checked_lookup_avx2, avx2, 32);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    define_checked_lookup!(#[target_feature(enable = "sse4.2")] #[inline(never)] checked_lookup_sse42, sse42, 16);
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")]
    pub(crate) unsafe fn checked_lookup_neon(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
        let (he, nlen, mut pos, mut found) = (sl.len(), name.len(), hs, None);
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            // SAFETY: NEON is enabled on this function and `pos < he`.
            let SwarNameScan::Colon(cp) = (unsafe { NeonHeaderScanner::scan_name(sl, pos) }) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            // SAFETY: NEON is enabled on this function and `cp + 1 <= he`.
            let SwarValueScan::Eol(le, cr) = (unsafe { NeonHeaderScanner::scan_value(sl, cp + 1) }) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            if found.is_none() && cp - pos == nlen && crate::lazy::name_eq_ci_unchecked(&sl[pos..cp], name) { let (vs, ve) = trim_ows(sl, cp + 1, le); found = Some(Span { off: vs as u32, len: (ve - vs) as u32 }); }
            pos = le + 1 + usize::from(cr);
        }
        Ok(found)
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline(never)]
    unsafe fn parse_request_line_masks_long(buf: &[u8], mut bs: usize) -> Result<usize, Error> {
        let (tot, sp_v, del_v, hi_v) = (buf.len(), _mm512_set1_epi8(32), _mm512_set1_epi8(127), _mm512_set1_epi8(-128));
        while bs < tot {
            let (dat, keep) = if bs + 64 <= tot {
                // SAFETY: `bs + 64 <= tot`, so an unaligned 64-byte load at `bs` is in bounds.
                (unsafe { _mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i) }, u64::MAX)
            } else {
                let k = (1u64 << (tot - bs)) - 1;
                // SAFETY: masked load only accesses the remaining `tot - bs` bytes at `bs`.
                (unsafe { _mm512_maskz_loadu_epi8(k, buf.as_ptr().add(bs) as *const i8) }, k)
            };
            let (sp_m, bad_m, hi_m) = (_mm512_cmpeq_epu8_mask(dat, sp_v) & keep, (_mm512_cmplt_epu8_mask(dat, sp_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep, _mm512_cmpge_epu8_mask(dat, hi_v) & keep);
            if sp_m != 0 { let s = sp_m.trailing_zeros() as usize; return if (bad_m != 0 && (bad_m.trailing_zeros() as usize) < s) || (s > 0 && (hi_m & ((1u64 << s) - 1)) != 0) { Err(Error::Invalid) } else { Ok(bs + s) }; }
            ensure!(bad_m == 0 && hi_m == 0, Error::Invalid); bs += 64;
        }
        Err(Error::Incomplete)
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
    unsafe fn parse_request_line_masks<const FUSED: bool>(buf: &[u8]) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
        let (ms, ps, mut meta) = crate::span::request_line_prefix_meta::<FUSED>(buf, 0)?;
        // SAFETY: AVX-512F, AVX-512BW, and AVX-512VL are enabled on this function.
        let pe = match path_scan_short_16(buf, ps) { Ok(Ok(pe)) if pe > ps => pe, Ok(Err(q)) => unsafe { parse_request_line_masks_long(buf, q) }?, _ => return Err(Error::Invalid) };
        let (v, pos, crlf) = crate::span::version_and_crlf_meta(buf, pe + 1)?;
        if FUSED { meta.strict_crlf &= crlf; }
        Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, false))
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
    macro_rules! parse_request_line_avx2_body {
        ($lbl:lifetime, $fused:expr, $buf:expr) => { $lbl: {
            let buf = $buf;
            let (ms, ps, mut meta) = match crate::span::request_line_prefix_meta::<$fused>(buf, 0) { Ok(v) => v, Err(e) => break $lbl Err(e) };
            let (tot, ptr, mut q) = (buf.len(), buf.as_ptr(), ps);
            let mut path_ok = $fused;
            let pe = if q + 32 <= tot {
                let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
                macro_rules! bad_path_vec { ($d:expr) => {{
                    let bad_a = _mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_or_si256($d, _mm256_set1_epi8(0x20)), _mm256_set1_epi8(31)), _mm256_set1_epi8(-103i8));
                    let bad_lo = _mm256_or_si256(_mm256_cmpgt_epi8(_mm256_add_epi8($d, _mm256_set1_epi8(90)), _mm256_set1_epi8(-103i8)), _mm256_cmpeq_epi8(_mm256_or_si256($d, _mm256_set1_epi8(2)), _mm256_set1_epi8(b'>' as i8)));
                    _mm256_andnot_si256(_mm256_cmpeq_epi8($d, _mm256_set1_epi8(b'_' as i8)), _mm256_and_si256(bad_a, bad_lo))
                }}; }
                loop {
                    // SAFETY: `q + 32 <= tot`.
                    let d = unsafe { _mm256_loadu_si256(ptr.add(q) as *const __m256i) };
                    let s = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32;
                    if s != 0 {
                        let off = s.trailing_zeros() as usize;
                        let at = q + off;
                        // SAFETY: `at < q + 32 <= tot`.
                        if at > ps && unsafe { *ptr.add(at) } == b' ' {
                            if $fused && path_ok && off > 0 {
                                let bm = _mm256_movemask_epi8(bad_path_vec!(d)) as u32;
                                path_ok = (bm & ((1u32 << off) - 1)) == 0;
                            }
                            break at;
                        }
                        break $lbl Err(Error::Invalid);
                    }
                    if $fused && path_ok { path_ok = _mm256_movemask_epi8(bad_path_vec!(d)) == 0; }
                    q += 32;
                    if q + 32 > tot {
                        path_ok = false;
                        match crate::span::path_scan(buf, q) { crate::span::PathScan::Space(p) if p > ps => break p, crate::span::PathScan::Eof => break $lbl Err(Error::Incomplete), _ => break $lbl Err(Error::Invalid) }
                    }
                }
            } else {
                path_ok = false;
                match crate::span::path_scan(buf, q) { crate::span::PathScan::Space(p) if p > ps => p, crate::span::PathScan::Eof => break $lbl Err(Error::Incomplete), _ => break $lbl Err(Error::Invalid) }
            };
            if $fused && path_ok {
                // SAFETY: `ps < pe < tot`, so `ps` and (when `pe - ps > 1`) `ps + 1` are in bounds.
                path_ok = unsafe { *ptr.add(ps) } == b'/' && (pe - ps == 1 || unsafe { *ptr.add(ps + 1) } != b'/');
            }
            let (v, pos, crlf) = match crate::span::version_and_crlf_meta(buf, pe + 1) { Ok(v) => v, Err(e) => break $lbl Err(e) };
            if $fused { meta.strict_crlf &= crlf; }
            Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok))
        }};
    }
    // SAFETY: generated AVX2 tier functions carry `#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]` and guard buffer lengths before SIMD loads.
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))), tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), req: (parse_request_avx2, parse_request_avx2_fused, parse_request_avx2_accum, |b| parse_request_line_avx2_body!('rline, FUSED, b)), resp: (parse_response_avx2, parse_response_avx2_fused, parse_response_avx2_accum), headers: |b, t, p, h, hb| if t < 64 { swar_parse_headers_into_const::<O>(b, p, h) } else { #[cfg(target_arch = "x86_64")] { packed_headers_avx2_eager!('hdrs, 64, u64, FUSED, O, b, p, h, hb) } #[cfg(target_arch = "x86")] { packed_headers_avx2_eager!('hdrs, 32, u32, FUSED, O, b, p, h, hb) } } }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))), tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), req: (parse_request_avx2_small, parse_request_avx2_small_fused, parse_request_avx2_small_accum, |b| parse_request_line_avx2_body!('rline, FUSED, b)), resp: (parse_response_avx2_small, parse_response_avx2_small_fused, parse_response_avx2_small_accum), headers: |b, _t, p, h, hb| packed_headers_avx2_eager!('hdrs, 32, u32, FUSED, O, b, p, h, hb) }
    define_tier_pair! {
        cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))),
        tf: target_feature(enable = "sse4.2"),
        req: (parse_request_sse42, parse_request_sse42_fused, parse_request_sse42_accum, |b| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
        resp: (parse_response_sse42, parse_response_sse42_fused, parse_response_sse42_accum),
        headers: |b, t, p, h| if t < 16 {
            swar_parse_headers_into_const::<O>(b, p, h)
        } else {
            // SAFETY: SSE4.2 is enabled on this function and `t >= 16`.
            unsafe { sse42_parse_headers_into::<FUSED, O>(b, p, h) }
        }
    }
    pub(crate) enum SwarNameScan { Colon(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn swar_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
        let (tot, ptr) = (buf.len(), buf.as_ptr());
        while pos + 4 <= tot {
            // SAFETY: `pos + 4 <= tot`, so offsets `pos..pos + 4` are in bounds.
            let bs = unsafe { [0, 1, 2, 3].map(|k| *ptr.add(pos + k)) }; let ok = bs.map(|b| crate::TOKEN_MAP[b as usize]);
            if ok[0] & ok[1] & ok[2] & ok[3] { pos += 4; continue; }
            let k = match ok { [false, ..] => 0, [_, false, ..] => 1, [_, _, false, _] => 2, _ => 3 };
            return if bs[k] == b':' { SwarNameScan::Colon(pos + k) } else { SwarNameScan::Invalid };
        }
        while pos < tot {
            // SAFETY: `pos < tot`.
            let b = unsafe { *ptr.add(pos) };
            if !crate::TOKEN_MAP[b as usize] { return if b == b':' { SwarNameScan::Colon(pos) } else { SwarNameScan::Invalid }; }
            pos += 1;
        }
        SwarNameScan::Eof
    }
    pub(crate) enum SwarValueScan { Eol(usize, bool), Invalid, Eof }
    #[inline(always)] fn value_stop_mask(c: u64) -> u64 { (c.wrapping_sub(0x2020_2020_2020_2020) & !c & 0x8080_8080_8080_8080) | word_has_mask(c, 0x7f) }
    #[inline(always)] pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
        let (tot, ptr) = (buf.len(), buf.as_ptr());
        macro_rules! chk8 { ($o:expr) => {{
            // SAFETY: loop guard ensures `$o + 8 <= tot`.
            let s = value_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add($o) as *const u64) }.to_le());
            if s != 0 {
                let at = $o + (s.trailing_zeros() as usize) / 8;
                // SAFETY: `at < $o + 8 <= tot`.
                match unsafe { *ptr.add(at) } { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => { pos = at + 1; continue; } _ => return SwarValueScan::Invalid }
            }
        }}; }
        while pos + 16 <= tot { chk8!(pos); chk8!(pos + 8); pos += 16; }
        while pos + 8 <= tot { chk8!(pos); pos += 8; }
        while pos < tot {
            // SAFETY: `pos < tot`.
            let b = unsafe { *ptr.add(pos) };
            if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); }
            else if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; }
            pos += 1;
        }
        SwarValueScan::Eof
    }
    trait HeaderScanner { unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan; unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan; }
    struct SwarHeaderScanner;
    impl HeaderScanner for SwarHeaderScanner { #[inline(always)] unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan { swar_name_scan(b, p) } #[inline(always)] unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan { swar_value_scan(b, p) } }
    #[inline(always)] fn trim_ows(b: &[u8], s: usize, e: usize) -> (usize, usize) {
        let t = trim_ows_slice(&b[s..e]);
        let ns = t.as_ptr() as usize - b.as_ptr() as usize;
        (ns, ns + t.len())
    }
    #[inline(always)] fn hdr_span(ns: usize, cp: usize, vs: usize, ve: usize) -> Header { Header { name: Span { off: ns as u32, len: (cp - ns) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } } }
    #[inline(always)] fn consume_eol(b: &[u8], eol: usize, cr: bool) -> Result<usize, Error> { if !cr { return Ok(eol + 1); } match b.get(eol + 1) { Some(b'\n') => Ok(eol + 2), None => Err(Error::Incomplete), Some(_) => Err(Error::Invalid) } }
    #[inline(always)] unsafe fn parse_headers_into_with<'b, S: HeaderScanner, O: HeaderOut<'b>>(buf: &'b [u8], mut pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool), Error> {
        let (tot, hcap, mut cnt, mut all_crlf) = (buf.len(), headers.len(), 0usize, true);
        loop {
            match *buf.get(pos).ok_or(Error::Incomplete)? { b'\r' => { pos = consume_eol(buf, pos, true)?; break; } b'\n' => { all_crlf = false; pos += 1; break; } b if b <= 32 => return Err(Error::Invalid), _ => {} }
            ensure!(cnt < hcap, Error::TooManyHeaders); let ns = pos;
            // SAFETY: caller guarantees target features required by `S` are available.
            let cp = match unsafe { S::scan_name(buf, pos) } { SwarNameScan::Colon(c) if c > ns => c, SwarNameScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) };
            let mut vs = cp + 1; while vs < tot && matches!(buf[vs], b' ' | b'\t') { vs += 1; } ensure!(vs < tot, Error::Incomplete);
            // SAFETY: caller guarantees target features required by `S` are available.
            let (eol, cr) = match unsafe { S::scan_value(buf, vs) } { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => return Err(Error::Incomplete) };
            let (_, ve) = trim_ows(buf, vs, eol); pos = consume_eol(buf, eol, cr)?;
            // SAFETY: `cnt < hcap == headers.len()`, `ns..cp` passed tchar validation, and `vs..ve` are in bounds.
            unsafe { O::write_at(headers.as_mut_ptr().add(cnt).cast(), buf, ns, cp, vs, ve); }
            all_crlf &= cr; cnt += 1;
        }
        Ok((pos, cnt, all_crlf))
    }
    #[cold] #[inline(never)] pub(crate) fn swar_parse_headers_into_const<'b, O: HeaderOut<'b>>(b: &'b [u8], pos: usize, h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> {
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { parse_headers_into_with::<SwarHeaderScanner, O>(b, pos, h) }.map(|(e, c, crlf)| (e, c, crlf, 0))
    }
    #[inline(always)] unsafe fn parse_headers_resume_with<const FUSED: bool, S: HeaderScanner>(buf: &[u8], mut pos: usize, headers: &mut [Header], cur: &mut ParseCursor, mut cnt: usize) -> Result<(usize, usize), Error> {
        let tot = buf.len(); ensure!(cnt <= headers.len() && pos <= tot && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 7, Error::Invalid);
        let mut flags = cur.flags;
        macro_rules! inc { ($o:expr, $p:expr, $s:expr, $a:expr) => {{ *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, flags }; return Err(Error::Incomplete); }}; }
        let (mut hp, mut hs, mut ha) = (0u8, 0usize, 0usize);
        if cur.offset as usize == pos { (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize); ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= tot) || (hp == 2 && ha > pos && ha < tot && buf[ha] == b':' && hs > ha && hs <= tot), Error::Invalid); }
        loop {
            if pos >= tot { inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 }); }
            match buf[pos] { b'\r' => match consume_eol(buf, pos, true) { Ok(n) => { pos = n; break; } Err(Error::Incomplete) => inc!(pos, 0, 0, 0), Err(e) => return Err(e) }, b'\n' => { if FUSED { flags |= crate::span::CUR_NON_CRLF; } pos += 1; break; } b if b <= 32 => return Err(Error::Invalid), _ => {} }
            ensure!(cnt < headers.len(), Error::TooManyHeaders); let ns = pos;
            // SAFETY: caller guarantees target features required by `S` are available.
            let (cp, vf) = if hp == 2 { (ha, hs) } else { match unsafe { S::scan_name(buf, if hp == 1 { hs } else { pos }) } { SwarNameScan::Colon(c) if c > ns => (c, 0), SwarNameScan::Eof => inc!(ns, 1, tot, 0), _ => return Err(Error::Invalid) } };
            if FUSED && (flags & crate::span::CUR_US) == 0 && buf[ns..cp].contains(&b'_') { flags |= crate::span::CUR_US; }
            hp = 0; let vsc = vf.max(cp + 1); if vsc >= tot { inc!(ns, 2, tot, cp); }
            // SAFETY: caller guarantees target features required by `S` are available.
            let (eol, cr) = match unsafe { S::scan_value(buf, vsc) } { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => inc!(ns, 2, tot, cp) };
            pos = match consume_eol(buf, eol, cr) { Ok(n) => n, Err(Error::Incomplete) => inc!(ns, 2, eol, cp), Err(e) => return Err(e) };
            if FUSED && !cr { flags |= crate::span::CUR_NON_CRLF; }
            let (vs, ve) = trim_ows(buf, cp + 1, eol); headers[cnt] = hdr_span(ns, cp, vs, ve); cnt += 1;
        }
        cur.flags = flags;
        Ok((pos, cnt))
    }
    fn swar_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { parse_headers_resume_with::<FUSED, SwarHeaderScanner>(buf, pos, headers, cur, cnt) }
    }
    define_tier_pair! {
        cfg: cfg(target_arch = "aarch64"),
        tf: target_feature(enable = "neon"),
        req: (parse_request_neon, parse_request_neon_fused, parse_request_neon_accum, |b| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
        resp: (parse_response_neon, parse_response_neon_fused, parse_response_neon_accum),
        headers: |b, t, p, h| if t < 64 {
            swar_parse_headers_into_const::<O>(b, p, h)
        } else {
            // SAFETY: NEON is enabled on this function and `t >= 64`.
            unsafe { neon_parse_headers_into::<O>(b, p, h) }
        }
    }
    #[cfg(target_arch = "aarch64")] struct NeonHeaderScanner;
    #[cfg(target_arch = "aarch64")] impl HeaderScanner for NeonHeaderScanner {
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_name(buf: &[u8], mut sp: usize) -> SwarNameScan {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if sp + 16 <= total {
                // SAFETY: `TCHAR_A` and `TCHAR_B` are 16-byte static tables; `sp + 16 <= total` in loop.
                let (ta, tb, lo, zero) = (unsafe { vld1q_u8(TCHAR_A.as_ptr()) }, unsafe { vld1q_u8(TCHAR_B.as_ptr()) }, vdupq_n_u8(0x0f), vdupq_n_u8(0));
                while sp + 16 <= total {
                    let dat = unsafe { vld1q_u8(ptr.add(sp)) };
                    if vmaxvq_u8(vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero)) != 0 { break; }
                    sp += 16;
                }
            }
            swar_name_scan(buf, sp)
        }
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_value(buf: &[u8], mut sp: usize) -> SwarValueScan {
            while sp + 16 <= buf.len() {
                // SAFETY: `sp + 16 <= buf.len()`.
                let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
                if vmaxvq_u8(vorrq_u8(vandq_u8(vcltq_u8(dat, vdupq_n_u8(32)), vmvnq_u8(vceqq_u8(dat, vdupq_n_u8(9)))), vceqq_u8(dat, vdupq_n_u8(127)))) != 0 { break; }
                sp += 16;
            }
            swar_value_scan(buf, sp)
        }
    }
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] unsafe fn neon_parse_headers_into<'b, O: HeaderOut<'b>>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> {
        // SAFETY: NEON is enabled on this function.
        unsafe { parse_headers_into_with::<NeonHeaderScanner, O>(buf, pos, headers) }.map(|(e, c, crlf)| (e, c, crlf, 0))
    }
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] unsafe fn neon_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        // SAFETY: NEON is enabled on this function.
        unsafe { parse_headers_resume_with::<FUSED, NeonHeaderScanner>(buf, pos, headers, cur, cnt) }
    }
}

#[cfg(all(test, target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
mod tier_tests {
    use super::*;
    #[test]
    fn direct_simd_tier_parity() {
        let reqs: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /api/v1/items?limit=20&offset=40 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n",
            b"POST /up HTTP/1.1\r\nHost: ex.com\r\nX_Under: 1\r\nContent-Length: 4\r\n\r\nbody",
            b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: \x01\r\n\r\n",
        ];
        let resps: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nX-Long: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n",
        ];
        #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
        let has_sse42 = {
            #[cfg(target_feature = "sse4.2")]
            {
                true
            }
            #[cfg(not(target_feature = "sse4.2"))]
            {
                feature_bits() & FEAT_SSE42 != 0
            }
        };
        #[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
        let has_avx2 = {
            #[cfg(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))]
            {
                true
            }
            #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
            {
                feature_bits() & FEAT_AVX2 != 0
            }
        };
        for &b in reqs {
            let (mut h_disp, mut buf_disp) = (RequestHead::default(), [Header::default(); 16]);
            // SAFETY: `dispatch_parse` checks CPU features internally.
            let r_disp = unsafe { dispatch_parse(b, &mut h_disp, crate::span::headers_as_uninit_mut(&mut buf_disp)) };
            #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
            if has_sse42 {
                let (mut hs, mut bs) = (RequestHead::default(), [Header::default(); 16]);
                // SAFETY: SSE4.2 verified above.
                let rs = unsafe { parse_request_sse42::<SpanOut>(b, &mut hs, crate::span::headers_as_uninit_mut(&mut bs)) };
                assert_eq!((rs, hs, &bs[..hs.count]), (r_disp, h_disp, &buf_disp[..h_disp.count]));
            }
            #[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
            if has_avx2 {
                let (mut ha, mut ba) = (RequestHead::default(), [Header::default(); 16]);
                // SAFETY: AVX2+BMI1+BMI2 verified above.
                let ra = unsafe { parse_request_avx2::<SpanOut>(b, &mut ha, crate::span::headers_as_uninit_mut(&mut ba)) };
                assert_eq!((ra, ha, &ba[..ha.count]), (r_disp, h_disp, &buf_disp[..h_disp.count]));
                if b.len() >= 32 {
                    let (mut hm, mut bm) = (RequestHead::default(), [Header::default(); 16]);
                    // SAFETY: AVX2+BMI1+BMI2 verified above and `b.len() >= 32`.
                    let rm = unsafe { parse_request_avx2_small::<SpanOut>(b, &mut hm, crate::span::headers_as_uninit_mut(&mut bm)) };
                    assert_eq!((rm, hm, &bm[..hm.count]), (r_disp, h_disp, &buf_disp[..h_disp.count]));
                }
            }
        }
        for &b in resps {
            let (mut h_disp, mut buf_disp) = (ResponseHead::default(), [Header::default(); 16]);
            // SAFETY: `dispatch_parse_response` checks CPU features internally.
            let r_disp = unsafe { dispatch_parse_response(b, &mut h_disp, crate::span::headers_as_uninit_mut(&mut buf_disp)) };
            #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
            if has_sse42 {
                let (mut hs, mut bs) = (ResponseHead::default(), [Header::default(); 16]);
                // SAFETY: SSE4.2 verified above.
                let rs = unsafe { parse_response_sse42::<SpanOut>(b, &mut hs, crate::span::headers_as_uninit_mut(&mut bs)) };
                assert_eq!((rs, hs, &bs[..hs.count]), (r_disp, h_disp, &buf_disp[..h_disp.count]));
            }
            #[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
            if has_avx2 {
                let (mut ha, mut ba) = (ResponseHead::default(), [Header::default(); 16]);
                // SAFETY: AVX2+BMI1+BMI2 verified above.
                let ra = unsafe { parse_response_avx2::<SpanOut>(b, &mut ha, crate::span::headers_as_uninit_mut(&mut ba)) };
                assert_eq!((ra, ha, &ba[..ha.count]), (r_disp, h_disp, &buf_disp[..h_disp.count]));
            }
        }
    }
}
