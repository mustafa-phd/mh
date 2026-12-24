//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.

use crate::{def_items, ensure};
def_items! {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] use arch::*;
    #[cfg(target_arch = "aarch64")] use core::arch::aarch64 as arch;
    #[cfg(target_arch = "x86")] use core::arch::x86 as arch;
    #[cfg(target_arch = "x86_64")] use core::arch::x86_64 as arch;
    use crate::span::{Error, Header, ParseCursor, RequestHead, ResponseHead, Span};
    use core::mem::MaybeUninit;
    use marbhttp_header_secure::{_swar::word_has_mask, trim_ows as trim_ows_slice, HeadMeta};
    pub(crate) const MAX_TOTAL: usize = 1_048_576;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] const TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] const TCHAR_A_NO_US: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] const TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

    macro_rules! def_get_le { ($($fn:ident : $ty:ty, $n:literal);* $(,)?) => { $(#[inline(always)] pub(crate) fn $fn(b: &[u8], off: usize) -> Option<$ty> { b.get(off..)?.first_chunk::<$n>().copied().map(<$ty>::from_le_bytes) })* }; }
    def_get_le!(get_le_u16: u16, 2; get_le_u32: u32, 4; get_le_u64: u64, 8);
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn load16_sse2(b: &[u8], off: usize) -> __m128i {
        let s = b[off..].first_chunk::<16>().unwrap();
        // SAFETY: SSE2 is baseline on x86_64 and `s` is a valid 16-byte array reference.
        unsafe { _mm_loadu_si128(s.as_ptr().cast()) }
    }
    #[inline(always)] pub(crate) fn path_stop_mask(x: u64) -> u64 { ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64)) & 0x8080_8080_8080_8080u64 }
    pub(crate) enum PathScan { Space(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
        let total = buf.len();
        #[cfg(target_arch = "x86_64")] if total.saturating_sub(pos) >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; each `chunk` from `first_chunk::<16>()` is 16 bytes.
            unsafe {
                let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
                while let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<16>) {
                    let s = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(_mm_loadu_si128(c.as_ptr().cast()), v_off), v_lim)) as u32;
                    if s != 0 { let o = (s.trailing_zeros() as usize) & 15; return if c[o] == b' ' { PathScan::Space(pos + o) } else { PathScan::Invalid }; }
                    pos += 16;
                }
            }
        }
        while pos + 8 <= total { let w = read_le_u64(buf, pos); let stop = path_stop_mask(w); if stop != 0 { let sh = stop.trailing_zeros() & !7; return if (w >> sh) as u8 == b' ' { PathScan::Space(pos + (sh as usize >> 3)) } else { PathScan::Invalid }; } pos += 8; }
        while pos < total { let b = buf[pos]; if b == b' ' { return PathScan::Space(pos); } else if !(33..=126).contains(&b) { return PathScan::Invalid; } pos += 1; }
        PathScan::Eof
    }
    #[inline(always)] pub(crate) fn read_le_u16(b: &[u8], off: usize) -> u16 { get_le_u16(b, off).unwrap_or(0) }
    #[inline(always)] pub(crate) fn read_le_u32(b: &[u8], off: usize) -> u32 { get_le_u32(b, off).unwrap_or(0) }
    #[inline(always)] pub(crate) fn read_le_u64(b: &[u8], off: usize) -> u64 { get_le_u64(b, off).unwrap_or(0) }
    #[inline(always)] pub(crate) fn slice_as_uninit_mut<T: Copy>(s: &mut [T]) -> &mut [MaybeUninit<T>] {
        // SAFETY: `T: Copy` has identical layout to `MaybeUninit<T>` and `s` is uniquely borrowed.
        unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast(), s.len()) }
    }
    #[inline(always)] pub(crate) unsafe fn assume_init_slice<T>(s: &[MaybeUninit<T>], n: usize) -> &[T] {
        assert!(n <= s.len());
        // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
        unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<T>(), n) }
    }
    #[inline(always)] pub(crate) unsafe fn assume_init_slice_mut<T>(s: &mut [MaybeUninit<T>], n: usize) -> &mut [T] {
        assert!(n <= s.len());
        // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
        unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast::<T>(), n) }
    }
    #[inline(always)] pub(crate) unsafe fn ascii_str_unchecked(b: &[u8]) -> &str {
        // SAFETY: caller guarantees `b` is valid ASCII/UTF-8.
        unsafe { core::str::from_utf8_unchecked(b) }
    }
    #[inline(always)] pub(crate) fn ascii_or_empty(sl: &[u8]) -> &str {
        if sl.is_ascii() {
            // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
            unsafe { core::str::from_utf8_unchecked(sl) }
        } else { "" }
    }
    #[inline(always)] pub(crate) fn fold_byte(b: u8) -> (u8, u8) { if b.is_ascii_alphabetic() { (0x20, b | 0x20) } else { (0, b) } }
    #[cfg(target_arch = "x86_64")] #[inline(always)] pub(crate) fn range_nondigit_mask_sse2(input: &[u8]) -> u64 {
        let len = input.len(); if !(22..=38).contains(&len) { return 0; }
        let ((rem, sh), (v0, v1)) = ((len - 6, 32 - (len - 6)), (load16_sse2(input, 6), load16_sse2(input, len - 16)));
        // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics.
        unsafe { let (v80, vm119) = (_mm_set1_epi8(80), _mm_set1_epi8(-119)); (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(v0, v80), vm119)) as u32 as u64) | ((((_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(v1, v80), vm119)) as u32) >> sh) as u64) << 16) | (1u64 << rem) }
    }
    #[inline(always)] pub(crate) fn find_etag_stop(b: &[u8], mut i: usize) -> Option<usize> {
        let len = b.len();
        #[cfg(target_arch = "x86_64")] if len >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` bounds-checks loads.
            unsafe {
                let (v20, v22, v7f) = (_mm_set1_epi8(0x20), _mm_set1_epi8(b'"' as i8), _mm_set1_epi8(0x7f));
                let stop = |d| _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, v20), d), _mm_cmpeq_epi8(d, v22)), _mm_cmpeq_epi8(d, v7f))) as u32;
                while i + 16 <= len { let m = stop(load16_sse2(b, i)); if m != 0 { return Some(i + m.trailing_zeros() as usize); } i += 16; }
                if i < len { let m = stop(load16_sse2(b, len - 16)) >> (i - (len - 16)); if m != 0 { return Some(i + m.trailing_zeros() as usize); } }
            }
            return None;
        }
        while i + 8 <= len { let w = read_le_u64(b, i); let bad = (w.wrapping_sub(0x2121_2121_2121_2121) & !w & 0x8080_8080_8080_8080) | word_has_mask(w, b'"') | word_has_mask(w, 0x7f); if bad != 0 { return Some(i + ((bad.trailing_zeros() as usize) >> 3)); } i += 8; }
        while i < len { let c = b[i]; if c == b'"' || c < 0x21 || c == 0x7f { return Some(i); } i += 1; }
        None
    }
    #[inline(always)] pub(crate) fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
        #[cfg(target_arch = "x86_64")] if rs + 16 <= buf.len() {
            let d = load16_sse2(buf, rs);
            // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics.
            let m = unsafe { _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, _mm_set1_epi8(0x1f)), d), _mm_cmpeq_epi8(d, _mm_set1_epi8(127)))) as u32 };
            if m != 0 { let at = rs + m.trailing_zeros() as usize; if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") { return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true)); } }
        }
        #[cfg(not(target_arch = "x86_64"))] let _ = (buf, rs);
        None
    }
    #[inline(always)] pub(crate) fn eq_lo4(b: &[u8], off: usize, lit: &[u8; 4]) -> bool { (read_le_u32(b, off) | 0x2020_2020) == u32::from_le_bytes(*lit) }
    #[inline(always)] pub(crate) fn eq_lo8(b: &[u8], off: usize, lit: &[u8; 8]) -> bool { (read_le_u64(b, off) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*lit) }
    #[inline(always)] const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 { const B: u64 = 0x0101_0101_0101_0101; !((w | 0x8080_8080_8080_8080).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B) }
    #[inline(always)] const fn swar_bad_alnum_dash8(w: u64) -> u64 { (w | (swar_out8(w | 0x2020_2020_2020_2020, b'a', b'z') & swar_out8(w, b'0', b'9') & !word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080 }
    #[inline] pub(crate) fn scan_token_end(input: &[u8], mut i: usize) -> usize {
        let len = input.len();
        while i + 8 <= len {
            let bad = swar_bad_alnum_dash8(read_le_u64(input, i));
            if bad != 0 {
                i += (bad.trailing_zeros() as usize) >> 3;
                if !crate::TOKEN_MAP[input[i] as usize] { return i; }
                i += 1;
                continue;
            }
            i += 8;
        }
        while i < len && crate::TOKEN_MAP[input[i] as usize] { i += 1; }
        i
    }
    #[inline] pub(crate) fn scan_quoted_string_end(b: &[u8], mut i: usize) -> Option<usize> {
        let len = b.len();
        #[cfg(target_arch = "x86_64")]
        // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` bounds-checks loads.
        unsafe {
            let (v1f, v7f, vq, vbs) = (_mm_set1_epi8(0x1f), _mm_set1_epi8(0x7f), _mm_set1_epi8(b'"' as i8), _mm_set1_epi8(b'\\' as i8));
            while i + 16 <= len {
                let d = load16_sse2(b, i);
                let stop = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, v1f), d), _mm_cmpeq_epi8(d, v7f)), _mm_or_si128(_mm_cmpeq_epi8(d, vq), _mm_cmpeq_epi8(d, vbs)));
                let m = _mm_movemask_epi8(stop) as u32;
                if m == 0 { i += 16; continue; }
                i += m.trailing_zeros() as usize;
                match b[i] {
                    b'"' => return Some(i),
                    b'\\' => { i += 1; if i >= len { return None; } let e = b[i]; if !(e == b'\t' || (0x20..=0x7e).contains(&e) || e >= 0x80) { return None; } i += 1; }
                    b'\t' => i += 1,
                    _ => return None,
                }
            }
        }
        while i + 8 <= len {
            let w = read_le_u64(b, i);
            let m = value_stop_mask(w) | word_has_mask(w, b'"') | word_has_mask(w, b'\\');
            if m == 0 { i += 8; continue; }
            i += (m.trailing_zeros() as usize) >> 3;
            match b[i] {
                b'"' => return Some(i),
                b'\\' => { i += 1; if i >= len { return None; } let e = b[i]; if !(e == b'\t' || (0x20..=0x7e).contains(&e) || e >= 0x80) { return None; } i += 1; }
                b'\t' => i += 1,
                _ => return None,
            }
        }
        while i < len {
            let c = b[i];
            if c == b'"' { return Some(i); }
            let chk = if c == b'\\' { i += 1; if i >= len { return None; } b[i] } else { c };
            if !(chk == b'\t' || (0x20..=0x7e).contains(&chk) || chk >= 0x80) { return None; }
            i += 1;
        }
        None
    }
    #[inline(always)] pub(crate) fn find_byte_fast(b: &[u8], mut i: usize, needle: u8) -> Option<usize> {
        let len = b.len();
        #[cfg(target_arch = "x86_64")] if len - i >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` bounds-checks loads.
            unsafe {
                let vn = _mm_set1_epi8(needle as i8);
                while i + 16 <= len {
                    let m = _mm_movemask_epi8(_mm_cmpeq_epi8(load16_sse2(b, i), vn)) as u32;
                    if m != 0 { return Some(i + m.trailing_zeros() as usize); }
                    i += 16;
                }
            }
        }
        while i + 8 <= len {
            let m = word_has_mask(read_le_u64(b, i), needle);
            if m != 0 { return Some(i + ((m.trailing_zeros() as usize) >> 3)); }
            i += 8;
        }
        while i < len { if b[i] == needle { return Some(i); } i += 1; }
        None
    }
    pub(crate) trait HeaderOut<'b> { type Item; unsafe fn write_at(dst: *mut Self::Item, buf: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize); }
    pub(crate) struct SpanOut;
    impl<'b> HeaderOut<'b> for SpanOut {
        type Item = Header;
        #[inline(always)] unsafe fn write_at(dst: *mut Header, _: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize) {
            // SAFETY: `dst` points to a valid writable `MaybeUninit<Header>` slot.
            unsafe { dst.write(Header { name: Span { off: ns as u32, len: (ne - ns) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } }); }
        }
    }
    pub(crate) struct CompatOut;
    impl<'b> HeaderOut<'b> for CompatOut {
        type Item = crate::Header<'b>;
        #[inline(always)] unsafe fn write_at(dst: *mut crate::Header<'b>, buf: &'b [u8], ns: usize, ne: usize, vs: usize, ve: usize) {
            let p = buf.as_ptr();
            // SAFETY: `ns..ne` and `vs..ve` are in bounds of `buf`; `ns..ne` passed ASCII tchar validation; `dst` is writable.
            unsafe { dst.write(crate::Header { name: core::str::from_utf8_unchecked(core::slice::from_raw_parts(p.add(ns), ne - ns)), value: core::slice::from_raw_parts(p.add(vs), ve - vs) }); }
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
        (@name_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8($sc.4, $dat), _mm256_shuffle_epi8($sc.5, _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.2))), $sc.3)) as u32 };
        (@val_vec avx2, $sc:ident, $dat:expr) => { _mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8($dat, $sc.0), $dat), _mm256_cmpeq_epi8($dat, $sc.1)) };
        (@val_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(simd_block_scanner!(@val_vec avx2, $sc, $dat)) as u32 };
        (@name_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8($sc.4, $dat), _mm_shuffle_epi8($sc.5, _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.2))), $sc.3)) as u16 };
        (@val_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8($dat, $sc.0), $dat), _mm_cmpeq_epi8($dat, $sc.1))) as u16 };
        (@init avx512, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            // SAFETY: `$ta` and `TCHAR_B` point to static 16-byte lookup tables.
            let mut $sc = { let z = _mm512_setzero_si512(); (_mm512_set1_epi8(32i8), _mm512_set1_epi8(127i8), _mm512_set1_epi8(15i8), z, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z) };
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
        // SAFETY: caller ensures `$bp + width <= total`.
        (@load avx2, $ptr:expr, $bp:expr) => { unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) } };
        // SAFETY: caller ensures `$bp + width <= total`.
        (@load sse42, $ptr:expr, $bp:expr) => { unsafe { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) } };
        // SAFETY: `TCHAR_A` is a 16-byte static table.
        (@set_tchar_a avx512, $sc:ident) => { $sc.4 = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)) }; };
        // SAFETY: `TCHAR_A` is a 16-byte static table.
        (@set_tchar_a avx2, $sc:ident) => { $sc.4 = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)) }; };
        // SAFETY: `TCHAR_A` is a 16-byte static table.
        (@set_tchar_a sse42, $sc:ident) => { $sc.4 = unsafe { _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i) }; };
        (@val_refill $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop {
                let (full, bp) = ($total - $sp >= $w, if $total - $sp >= $w { $sp } else { $total - $w });
                $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp); let m = simd_block_scanner!(@val_mask $isa, $sc, $sc.6);
                if full && m == 0 { $sp += $w; if $sp >= $total { $on_eof; } continue; }
                ($be, $bv, $ms) = (bp + $w, m, ($ms & 4) | 2); break;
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
        (@check_val_eol $ptr:expr, $total:expr, $sp:ident, $at:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr, $on_inv:expr) => {
            if $at + 1 < $total {
                // SAFETY: `$at + 1 < $total`, so reading 2 bytes at `$ptr.add($at)` is in bounds.
                let w = unsafe { core::ptr::read_unaligned($ptr.add($at) as *const u16) }.to_le();
                if w == u16::from_le_bytes(*b"\r\n") { break ($at, true, $at + 2); }
                if (w as u8) == b'\n' { break ($at, false, $at + 1); }
                if (w as u8) == b'\t' { $sp = $at + 1; continue; }
                $on_inv;
            }
            // SAFETY: `$at < $total`.
            match unsafe { *$ptr.add($at) } { b'\n' => break ($at, false, $at + 1), b'\r' => { let $cr_at = $at; $on_cr_eof; } b'\t' => { $on_eof; } _ => $on_inv }
        };
        (@check_head_end $ptr:expr, $total:expr, $pos:ident, $fused:expr, $on_lf:expr, $on_cr_eof:expr, $at_cap:expr, |$err:ident| $on_err:expr) => {
            // SAFETY: `$pos < $total`.
            let b0 = unsafe { *$ptr.add($pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if $pos + 1 >= $total { $on_cr_eof; }
                    // SAFETY: `$pos + 1 < $total`.
                    if unsafe { *$ptr.add($pos + 1) } != b'\n' { let $err = Error::Invalid; $on_err; }
                    $pos += 2; break;
                }
                if b0 == b'\n' { if $fused { $on_lf; } $pos += 1; break; }
                let $err = Error::Invalid; $on_err;
            }
            if $at_cap { let $err = if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders }; $on_err; }
        };
        (@scan_value $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr) => {
            loop {
                if !($sp < $be) { simd_block_scanner!(@val_refill $isa, $w, $sc, $ptr, $total, $sp, $be, $bv, $ms, $on_eof); } else if ($ms & 2) == 0 { $bv = simd_block_scanner!(@val_mask $isa, $sc, $sc.6); $ms |= 2; }
                let comb = $bv >> ($w - ($be - $sp));
                if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; }
                let at = $sp + comb.trailing_zeros() as usize;
                simd_block_scanner!(@check_val_eol $ptr, $total, $sp, at, $on_eof, |$cr_at| $on_cr_eof, return Err(Error::Invalid));
            }
        };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[cold] #[inline(never)]
    unsafe fn trim_ows_slow(ptr: *const u8, mut vstart: usize, mut vend: usize) -> (usize, usize) {
        // SAFETY: caller guarantees `vstart <= vend <= buf.len()`.
        while vstart < vend && unsafe { *ptr.add(vstart) } <= b' ' { vstart += 1; }
        // SAFETY: `vend > vstart` implies `vend - 1 >= vstart`.
        while vend > vstart && unsafe { *ptr.add(vend - 1) } <= b' ' { vend -= 1; }
        (vstart, vend)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[inline(always)]
    unsafe fn trim_ows_fast(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
        // SAFETY: caller guarantees `colon_pos + 1 <= eol_pos < buf.len()`.
        let (mut vs, mut ve) = (colon_pos + 1 + (unsafe { *ptr.add(colon_pos + 1) } == b' ') as usize, eol_pos);
        // SAFETY: `vs <= eol_pos < buf.len()` and `ve = eol_pos >= colon_pos + 1 >= 1`.
        if (unsafe { *ptr.add(vs) } <= b' ') | (unsafe { *ptr.add(ve - 1) } <= b' ') { (vs, ve) = unsafe { trim_ows_slow(ptr, vs, ve) }; }
        (vs, ve)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! packed_headers_loop {
        ($lbl:lifetime, $fused:expr, $O:ty, $buf:ident, $pos:ident, $headers:ident, $total:ident, $ptr:ident, $all_crlf:expr, $on_lf:expr, $on_val_cr:ident => $upd_cr:expr, |$hcur_e:ident, $hend_e:ident| $scan_name:expr, |$sp_init:ident| $scan_val:expr) => {{
            let hptr = $headers.as_mut_ptr().cast::<<$O as HeaderOut<'_>>::Item>();
            // SAFETY: `$headers.len()` is the exact length of the slice starting at `hptr`.
            let (mut hcur, hend) = (hptr, unsafe { hptr.add($headers.len()) });
            macro_rules! do_us { () => {{
                // SAFETY: `hcur` and `hptr` derive from `$headers`.
                let us_idx = unsafe { hcur.offset_from(hptr) as usize };
                // SAFETY: `hcur..hend` is within `$headers`.
                let (p, hc, ac) = match unsafe { fused_underscore_tail::<$O>($buf, $pos, hcur, hend, $all_crlf) } { Ok(v) => v, Err(e) => break $lbl Err(e) };
                // SAFETY: `hc >= hptr` and both derive from `$headers`.
                break $lbl Ok((p, unsafe { hc.offset_from(hptr) as usize }, ac, us_idx));
            }}; }
            loop {
                if $pos >= $total { break $lbl Err(Error::Incomplete); }
                let ($hcur_e, $hend_e) = (hcur, hend);
                let colon_pos = $scan_name;
                // SAFETY: `colon_pos < $total`.
                let b = unsafe { *$ptr.add(colon_pos) };
                if colon_pos == $pos {
                    if b == b'\r' {
                        if $pos + 1 >= $total { break $lbl Err(Error::Incomplete); }
                        // SAFETY: `$pos + 1 < $total`.
                        if unsafe { *$ptr.add($pos + 1) } != b'\n' { break $lbl Err(Error::Invalid); }
                        $pos += 2; break;
                    }
                    if b == b'\n' { if $fused { $on_lf; } $pos += 1; break; }
                    if $fused && b == b'_' { if hcur >= hend { break $lbl Err(Error::TooManyHeaders); } do_us!(); }
                    break $lbl Err(Error::Invalid);
                }
                if hcur >= hend { break $lbl Err(Error::TooManyHeaders); }
                if b != b':' { if $fused && b == b'_' { do_us!(); } break $lbl Err(Error::Invalid); }
                let (eol_pos, $on_val_cr, next_pos) = { let $sp_init = colon_pos + 1; $scan_val };
                if $fused { $upd_cr; }
                // SAFETY: `colon_pos + 1 <= eol_pos < $total`.
                let (vstart, vend) = unsafe { trim_ows_fast($ptr, colon_pos, eol_pos) };
                // SAFETY: `hcur < hend`, `$pos..colon_pos` are valid ASCII tchars, and `vstart..vend` are in bounds.
                unsafe { <$O>::write_at(hcur, $buf, $pos, colon_pos, vstart, vend); }
                $pos = next_pos;
                // SAFETY: `hcur < hend`, so `hcur.add(1) <= hend`.
                hcur = unsafe { hcur.add(1) };
            }
            // SAFETY: `hcur >= hptr` and both derive from `$headers`.
            let cnt = unsafe { hcur.offset_from(hptr) as usize };
            Ok(($pos, cnt, if $fused { $all_crlf } else { true }, cnt))
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! packed_headers_avx2_eager {
        (@load_both 64, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
            let d0 = simd_block_scanner!(@load avx2, $ptr, $bp);
            let (n0, v0) = (simd_block_scanner!(@name_mask avx2, $sc, d0) as u64, simd_block_scanner!(@val_mask avx2, $sc, d0) as u64);
            let d1 = simd_block_scanner!(@load avx2, $ptr, $bp + 32);
            $bn = n0 | ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32);
            $bv = v0 | ((simd_block_scanner!(@val_mask avx2, $sc, d1) as u64) << 32);
        }};
        (@load_both 32, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
            let d = simd_block_scanner!(@load avx2, $ptr, $bp);
            ($bn, $bv) = (simd_block_scanner!(@name_mask avx2, $sc, d), simd_block_scanner!(@val_mask avx2, $sc, d));
        }};
        (@val_refill $lbl:lifetime, 64, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
            loop {
                let (full, bp) = ($total - $sp >= 64, if $total - $sp >= 64 { $sp } else { $total - 64 });
                let (d0, d1) = (simd_block_scanner!(@load avx2, $ptr, bp), simd_block_scanner!(@load avx2, $ptr, bp + 32));
                let (v0, v1) = (simd_block_scanner!(@val_vec avx2, $sc, d0), simd_block_scanner!(@val_vec avx2, $sc, d1));
                let v01 = _mm256_or_si256(v0, v1);
                if full && _mm256_testz_si256(v01, v01) != 0 {
                    $sp += 64;
                    while $sp + 64 <= $total {
                        let (a0, a1) = (simd_block_scanner!(@load avx2, $ptr, $sp), simd_block_scanner!(@load avx2, $ptr, $sp + 32));
                        let mn = _mm256_min_epu8(a0, a1);
                        let any = _mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8(mn, $sc.0), mn), _mm256_or_si256(_mm256_cmpeq_epi8(a0, $sc.1), _mm256_cmpeq_epi8(a1, $sc.1)));
                        if _mm256_testz_si256(any, any) == 0 { break; }
                        $sp += 64;
                    }
                    if $sp >= $total { break $lbl Err(Error::Incomplete); }
                    continue;
                }
                $bs = bp;
                let m0 = _mm256_movemask_epi8(v0) as u32;
                $bv = (m0 as u64) | ((_mm256_movemask_epi8(v1) as u32 as u64) << 32);
                $bn = ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32) | if !full || m0 != 0 { simd_block_scanner!(@name_mask avx2, $sc, d0) as u64 } else { 0 };
                break;
            }
        };
        (@val_refill $lbl:lifetime, 32, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
            loop {
                let (full, bp) = ($total - $sp >= 32, if $total - $sp >= 32 { $sp } else { $total - 32 });
                let d = simd_block_scanner!(@load avx2, $ptr, bp);
                let m = simd_block_scanner!(@val_mask avx2, $sc, d);
                if full && m == 0 { $sp += 32; if $sp >= $total { break $lbl Err(Error::Incomplete); } continue; }
                ($bs, $bv, $bn) = (bp, m, simd_block_scanner!(@name_mask avx2, $sc, d));
                break;
            }
        };
        (@body $w:tt, $mty:ty, $fused:expr, $O:ty, $buf:expr, $pos:expr, $headers:expr) => {{
            let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            let sc = {
                let z = _mm256_setzero_si256();
                // SAFETY: AVX2 is enabled on this function; `tchar_a_ptr` and `TCHAR_B` are 16-byte static tables.
                let (ta, tb) = unsafe { (_mm256_broadcastsi128_si256(_mm_loadu_si128(tchar_a_ptr as *const __m128i)), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i))) };
                (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, ta, tb)
            };
            let mut block_start = pos.min(total - $w);
            let (mut bn, mut bv): ($mty, $mty);
            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
            let mut all_crlf = true;
            'hdrs: {
                packed_headers_loop!(
                    'hdrs, $fused, $O, buf, pos, headers, total, ptr, all_crlf, all_crlf = false, is_cr => { all_crlf &= is_cr; },
                    |hc, he| {
                        let (mut sp, off) = (pos, pos - block_start); let mut comb = if off < $w { bn >> off } else { 0 };
                        if comb == 0 {
                            if off < $w { sp = block_start + $w; }
                            loop {
                                if sp >= total { break 'hdrs Err(if hc >= he { Error::TooManyHeaders } else { Error::Incomplete }); }
                                block_start = sp.min(total - $w); packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
                                comb = bn >> (sp - block_start); if comb != 0 { break; } sp = block_start + $w;
                            }
                        }
                        sp + comb.trailing_zeros() as usize
                    },
                    |sp_init| {
                        let mut sp = sp_init;
                        loop {
                            let off = sp - block_start; let mut comb = if off < $w { bv >> off } else { 0 };
                            if comb == 0 {
                                if off < $w { sp = block_start + $w; } if sp >= total { break 'hdrs Err(Error::Incomplete); }
                                packed_headers_avx2_eager!(@val_refill 'hdrs, $w, sc, ptr, total, sp, block_start, bn, bv);
                                comb = bv >> (sp - block_start); if comb == 0 { break 'hdrs Err(Error::Incomplete); }
                            }
                            let at = sp + comb.trailing_zeros() as usize;
                            simd_block_scanner!(@check_val_eol ptr, total, sp, at, break 'hdrs Err(Error::Incomplete), |_cr| break 'hdrs Err(Error::Incomplete), break 'hdrs Err(Error::Invalid));
                        }
                    }
                )
            }
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] macro_rules! packed_headers_body {
        ($isa:ident, $w:tt, $fused:expr, $O:ty, $buf:expr, $pos:expr, $headers:expr) => { 'hdrs: {
            let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
            packed_headers_loop!('hdrs, $fused, $O, buf, pos, headers, total, ptr, (mask_state & 4) != 0, mask_state &= !4, is_cr => { mask_state &= !((!is_cr as u8) << 2); },
                |hc, he| { let mut sp = pos; simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, return Err(if hc >= he { Error::TooManyHeaders } else { Error::Incomplete })) },
                |sp_init| { let mut sp = sp_init; if sp >= total { return Err(Error::Incomplete); } simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, return Err(Error::Incomplete), |_at| return Err(Error::Incomplete)) })
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] macro_rules! define_packed_headers_into {
        ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => { $(#[$attr])* $vis unsafe fn $name<'b, const FUSED: bool, O: HeaderOut<'b>>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> { packed_headers_body!($isa, $w, FUSED, O, buf, pos, headers) } };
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
                    simd_block_scanner!(@check_head_end ptr, total, pos, FUSED, flags |= crate::span::CUR_NON_CRLF, inc!(pos, 0, 0, 0), cnt >= hcap, |e| return Err(e));
                    let ns = pos;
                    let (cp, vf) = if hp == 2 { (ha, hs) } else {
                        let mut sp = if hp == 1 { hs } else { pos };
                        let c = loop {
                            if sp >= total { inc!(ns, 1, total, 0); }
                            let c = simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, inc!(ns, 1, total, 0));
                            // SAFETY: `c < total`.
                            match unsafe { *buf.get_unchecked(c) } {
                                b':' => break c,
                                b'_' if FUSED => { flags |= crate::span::CUR_US; simd_block_scanner!(@set_tchar_a $isa, sc); mask_state &= !1; sp = c + 1; }
                                _ => return Err(Error::Invalid),
                            }
                        };
                        ensure!(c != ns, Error::Invalid);
                        (c, 0)
                    };
                    hp = 0;
                    let mut sp = vf.max(cp + 1);
                    if sp >= total { inc!(ns, 2, total, cp); }
                    let (eol_pos, is_cr, next_pos) = simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, inc!(ns, 2, total, cp), |at| inc!(ns, 2, at, cp));
                    if FUSED && !is_cr { flags |= crate::span::CUR_NON_CRLF; }
                    // SAFETY: `cp + 1 <= eol_pos < total`.
                    let (vs, ve) = unsafe { trim_ows_fast(ptr, cp, eol_pos) };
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
    const FUSED_END_MASK: u64 = 0x1f_ffff;
    const FUSED_US_SHIFT: u32 = 21;
    const FUSED_US_MASK: u64 = 0x7_ffff;
    const FUSED_CRLF_SHIFT: u32 = 41;
    #[inline(always)] pub(crate) const fn pack_fused(end: usize, us_idx: usize, path_ok: bool, meta: HeadMeta) -> u64 { (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((path_ok as u64) << 40) | ((meta.strict_crlf as u64) << FUSED_CRLF_SHIFT) | (((meta.known_method as u64) & 0xf) << 42) | ((meta.leading_empty_lines as u64) << 46) }
    #[inline(always)] pub(crate) const fn pack_fused_err(e: Error) -> u64 { FUSED_ERR_BIT | match e { Error::Incomplete => 0, Error::Invalid => 1, Error::TooManyHeaders => 2 } }
    #[inline(always)] pub(crate) const fn unpack_fused_err(v: u64) -> Error { match v & 3 { 0 => Error::Incomplete, 1 => Error::Invalid, _ => Error::TooManyHeaders } }
    #[inline(always)] pub(crate) const fn unpack_fused(v: u64) -> (usize, usize, bool, HeadMeta) { ((v & FUSED_END_MASK) as usize, ((v >> FUSED_US_SHIFT) & FUSED_US_MASK) as usize, ((v >> 40) & 1) != 0, HeadMeta::new(((v >> 42) & 0xf) as u8, ((v >> FUSED_CRLF_SHIFT) & 1) != 0, ((v >> 46) & 0xffff) as u16)) }
    macro_rules! define_tier_pair {
        (cfg: $cfg:meta, tf: $tf:meta, req: ($req_e:ident, $req_f:ident, $req_a:ident, |$rbuf:ident| $rline:expr), resp: ($resp_e:ident, $resp_f:ident, $resp_a:ident),
         headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hhdrs:ident| $hexpr:expr) => {
            define_tier_pair!(@one $cfg, $tf, RequestHead, reset_request_head, $req_e, $req_f, (m, p, ver, pos, meta, pok), |o| { (o.method, o.path, o.version) = (m, p, ver); }, pos, meta, pok, |$rbuf| $rline, |$hbuf, $htot, $hpos, $hhdrs| $hexpr);
            define_tier_pair!(@one $cfg, $tf, ResponseHead, reset_response_head, $resp_e, $resp_f, (ver, code, r, pos, meta, pok), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, pos, meta, pok, |buf| crate::span::parse_response_line_meta(buf, 0).map(|(v, c, r, p, m)| (v, c, r, p, m, false)), |$hbuf, $htot, $hpos, $hhdrs| $hexpr);
        };
        (@one $cfg:meta, $tf:meta, $Head:ty, $reset:ident, $entry:ident, $fused:ident, $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
         |$lbuf:ident| $lexpr:expr, |$hbuf:ident, $htot:ident, $hpos:ident, $hhdrs:ident| $hexpr:expr) => {
            #[$cfg] #[$tf] #[inline] unsafe fn $entry<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut $Head, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
                const FUSED: bool = false;
                let tot = buf.len(); debug_assert!(tot <= MAX_TOTAL);
                let $lbuf = buf; let $lpat = match $lexpr { Ok(v) => v, Err(e) => { crate::span::$reset(out); return Err(e); } };
                let _ = ($mid, $pok, FUSED);
                { let $ob = &mut *out; $assign }
                let ($hbuf, $htot, $hpos, $hhdrs) = (buf, tot, $pid, headers);
                match $hexpr {
                    Ok((end, count, _, _)) => { out.count = count; Ok(end) }
                    Err(e) => { crate::span::$reset(out); Err(e) }
                }
            }
            #[$cfg] #[$tf] #[inline] unsafe fn $fused(buf: &[u8], out: &mut $Head, headers: &mut [MaybeUninit<Header>]) -> u64 {
                const FUSED: bool = true;
                let _ = FUSED;
                type O = SpanOut;
                let tot = buf.len(); debug_assert!(tot <= MAX_TOTAL);
                let $lbuf = buf; let $lpat = match $lexpr { Ok(v) => v, Err(e) => { crate::span::$reset(out); return pack_fused_err(e); } };
                { let $ob = &mut *out; $assign }
                let head_bits = pack_fused(0, 0, $pok, $mid);
                let ($hbuf, $htot, $hpos, $hhdrs) = (buf, tot, $pid, headers);
                match $hexpr {
                    Ok((end, count, crlf, us_idx)) => { out.count = count; (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) } }
                    Err(e) => { crate::span::$reset(out); pack_fused_err(e) }
                }
            }
        };
    }
    macro_rules! simd_cfg_dispatch {
        (@arms $($c:meta => $e:expr),* $(,)?) => {{ $(#[$c] { $e })* }};
        (x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr, x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?) => {
            simd_cfg_dispatch!(@arms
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
    macro_rules! dispatch_simd {
        ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
            simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_64_sse42: if $len >= 16 { $s4 },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_sse42: if $len >= 16 { $s4 },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                aarch64: if $len >= 16 { $ne }, other: {},
            }
        };
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))] const FEAT_SSE42: u8 = 1;
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] const FEAT_AVX2: u8 = 2;
    #[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] const FEAT_AVX512: u8 = 4;
    #[cfg(any(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))), all(target_arch = "x86", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
    #[inline(always)] fn feature_bits() -> u8 {
        use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        let v = CACHED.load(Relaxed); if v != 0 { return v - 1; }
        let b = compute_feature_bits(); CACHED.store(b + 1, Relaxed); b
    }
    #[cfg(any(all(target_arch = "x86_64", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))), all(target_arch = "x86", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
    #[cold] #[inline(never)] fn compute_feature_bits() -> u8 {
        #[cfg(miri)] { 0 }
        #[cfg(all(not(miri), any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))] {
            let mut b = (std::is_x86_feature_detected!("sse4.2") as u8) | (((std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")) as u8) * 2);
            #[cfg(target_arch = "x86_64")] if (b & 2) != 0 && std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512vl") { b |= 4; }
            b
        }
        #[cfg(all(not(miri), target_arch = "x86_64", not(feature = "std")))]
        // SAFETY: `cpuid` is always available on x86_64; `_xgetbv(0)` is only called when OSXSAVE (ECX bit 27) and AVX (bit 28) are set.
        unsafe {
            let l1 = __cpuid_count(1, 0); let mut b = ((l1.ecx >> 20) & 1) as u8;
            if ((l1.ecx >> 27) & 3) == 3 && (_xgetbv(0) & 6) == 6 {
                let (xcr0, l7) = (_xgetbv(0), __cpuid_count(7, 0));
                let has_avx2 = (l7.ebx & 0x128) == 0x128; b |= (has_avx2 as u8) * 2;
                const AVX512_MASK: u32 = (1 << 16) | (1 << 30) | (1 << 31);
                if has_avx2 && (xcr0 & 0xe6) == 0xe6 && (l7.ebx & AVX512_MASK) == AVX512_MASK { b |= 4; }
            }
            b
        }
        #[cfg(not(any(miri, all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))] { 0 }
    }
    macro_rules! define_dispatch {
        (@sz $buf:ident, $sm:expr, $bg:expr, ($($arg:ident),*)) => {
            // SAFETY: caller verified target feature support via cfg or runtime CPUID.
            unsafe { if (32..64).contains(&$buf.len()) { ($sm)($buf $(, $arg)*) } else { ($bg)($buf $(, $arg)*) } }
        };
        (@call $f:expr, $buf:ident, ($($arg:ident),*)) => {
            // SAFETY: caller verified target feature (or scalar fallback) before invoking `$f`.
            unsafe { ($f)($buf $(, $arg)*) }
        };
        (fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty { $a512s:expr, $a512:expr, $a2s:expr, $a2:expr, $s42:expr, $neon:expr, $sc:expr $(,)? }) => {
            #[inline(always)] pub(crate) fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret {
                simd_cfg_dispatch! {
                    x86_64_avx512: define_dispatch!(@sz buf, $a512s, $a512, ($($arg),*)),
                    x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { define_dispatch!(@sz buf, $a512s, $a512, ($($arg),*)) } else { define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)) },
                    x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@sz buf, $a512s, $a512, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)) } else { define_dispatch!(@call $s42, buf, ($($arg),*)) } },
                    x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@sz buf, $a512s, $a512, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)) } else if f & FEAT_SSE42 != 0 { define_dispatch!(@call $s42, buf, ($($arg),*)) } else { define_dispatch!(@call $sc, buf, ($($arg),*)) } },
                    x86_avx2: define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)),
                    x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)) } else { define_dispatch!(@call $s42, buf, ($($arg),*)) },
                    x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 { define_dispatch!(@sz buf, $a2s, $a2, ($($arg),*)) } else if f & FEAT_SSE42 != 0 { define_dispatch!(@call $s42, buf, ($($arg),*)) } else { define_dispatch!(@call $sc, buf, ($($arg),*)) } },
                    aarch64: define_dispatch!(@call $neon, buf, ($($arg),*)),
                    other: define_dispatch!(@call $sc, buf, ($($arg),*)),
                }
            }
        };
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    unsafe fn short_masks_from(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
        // SAFETY: SSE2 is baseline on x86_64; caller guarantees `16 <= total <= base + 64` and `base <= 16`.
        unsafe {
            let (v1f, v7f, v20, v31, vm103, vdash) = (_mm_set1_epi8(0x1f), _mm_set1_epi8(127), _mm_set1_epi8(0x20), _mm_set1_epi8(31), _mm_set1_epi8(-103), _mm_set1_epi8(b'-' as i8));
            macro_rules! m16 { ($p:expr) => {{
                let d = _mm_loadu_si128($p as *const __m128i);
                let vm = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(_mm_min_epu8(d, v1f), d), _mm_cmpeq_epi8(d, v7f))) as u32;
                let na = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, v20), v31), vm103);
                (vm, _mm_movemask_epi8(_mm_andnot_si128(_mm_cmpeq_epi8(d, vdash), na)) as u32)
            }}; }
            if total < base + 16 { let ((v0, n0), sh) = (m16!(ptr.add(total - 16)), base + 16 - total); return ((v0 >> sh) as u64, (n0 >> sh) as u64); }
            let (v0, n0) = m16!(ptr.add(base));
            if total <= base + 32 { let ((v1, n1), sh) = (m16!(ptr.add(total - 16)), base + 32 - total); return ((v0 as u64) | (((v1 >> sh) as u64) << 16), (n0 as u64) | (((n1 >> sh) as u64) << 16)); }
            let (v1, n1) = m16!(ptr.add(base + 16));
            if total <= base + 48 { let ((v2, n2), sh) = (m16!(ptr.add(total - 16)), base + 48 - total); return ((v0 as u64) | ((v1 as u64) << 16) | (((v2 >> sh) as u64) << 32), (n0 as u64) | ((n1 as u64) << 16) | (((n2 >> sh) as u64) << 32)); }
            let ((v2, n2), (v3, n3), sh) = (m16!(ptr.add(base + 32)), m16!(ptr.add(total - 16)), base + 64 - total);
            ((v0 as u64) | ((v1 as u64) << 16) | ((v2 as u64) << 32) | (((v3 >> sh) as u64) << 48), (n0 as u64) | ((n1 as u64) << 16) | ((n2 as u64) << 32) | (((n3 >> sh) as u64) << 48))
        }
    }
    #[cfg(target_arch = "x86_64")] pub(crate) const SHORT_OK_BIT: u64 = 1u64 << 63;
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn host16_sse2(b: &[u8], off: usize) -> (u32, u32) {
        let hd = load16_sse2(b, off);
        // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics.
        unsafe {
            let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(hd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
            let bad_n = _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(hd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)), _mm_cmpeq_epi8(hd, _mm_set1_epi8(b'/' as i8)));
            (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32, _mm_movemask_epi8(_mm_cmpeq_epi8(hd, _mm_set1_epi8(b'.' as i8))) as u32)
        }
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn host_short_check(b: &[u8], off: usize, len: usize, bh: u32, dm: u32) -> bool {
        bh == 0 && ((dm & 1) | (dm & (dm >> 1)) | (dm >> (len - 1))) == 0 && !b[off + if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize }].is_ascii_digit()
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn short_host_ok_sse2(b: &[u8], vs: usize, eol: usize) -> bool {
        let hlen = eol - vs; if !(1..=16).contains(&hlen) || eol < 16 || eol > b.len() { return false; }
        // SAFETY: SSE2 is baseline on x86_64; `16 <= eol <= b.len()`, so `eol - 16..eol` is in bounds.
        let (bh, dm) = unsafe {
            let hd = _mm_loadu_si128(b.as_ptr().add(eol - 16) as *const __m128i);
            let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(hd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
            let bad_n = _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(hd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)), _mm_cmpeq_epi8(hd, _mm_set1_epi8(b'/' as i8)));
            (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32, _mm_movemask_epi8(_mm_cmpeq_epi8(hd, _mm_set1_epi8(b'.' as i8))) as u32)
        };
        let sh = 16 - hlen;
        let (bh, dm) = (bh >> sh, dm >> sh);
        if bh != 0 || ((dm & 1) | (dm & (dm >> 1)) | (dm >> (hlen - 1))) != 0 { return false; }
        let ls = if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize };
        // SAFETY: `dm >> (hlen - 1) == 0` implies `ls < hlen`, so `vs + ls < eol <= b.len()`.
        !unsafe { *b.as_ptr().add(vs + ls) }.is_ascii_digit()
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn parse_v4_oct_fast(s: &[u8], i: usize) -> Option<usize> {
        let l = s.len(); if i >= l { return None; }
        let d0 = s[i].wrapping_sub(b'0'); if d0 > 9 { return None; }
        if d0 == 0 || i + 1 >= l || s[i + 1] == b'.' { return Some(i + 1); }
        let d1 = s[i + 1].wrapping_sub(b'0'); if d1 > 9 { return None; }
        if i + 2 >= l || s[i + 2] == b'.' { return Some(i + 2); }
        let d2 = s[i + 2].wrapping_sub(b'0');
        (d2 <= 9 && (d0 as u32) * 100 + (d1 as u32) * 10 + (d2 as u32) <= 255).then_some(i + 3)
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn fast_canonical_ipv4(s: &[u8]) -> bool {
        let l = s.len(); if !(7..=15).contains(&l) { return false; }
        let mut i = 0;
        for _ in 0..3 { let Some(n) = parse_v4_oct_fast(s, i) else { return false }; if n >= l || s[n] != b'.' { return false; } i = n + 1; }
        parse_v4_oct_fast(s, i) == Some(l)
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn strip_valid_port(s: &[u8]) -> Option<&[u8]> {
        let (l, mut i, b) = (s.len(), s.len() - 1, s.len().saturating_sub(6));
        while i > b {
            i -= 1; let c = s[i];
            if c == b':' {
                if i == 0 || (l - i == 6 && ((s[i + 1] - b'0') as u32 * 10_000 + (s[i + 2] - b'0') as u32 * 1_000 + (s[i + 3] - b'0') as u32 * 100 + (s[i + 4] - b'0') as u32 * 10 + (s[i + 5] - b'0') as u32) > 65_535) { return None; }
                return Some(&s[..i]);
            }
            if c.wrapping_sub(b'0') > 9 { break; }
        }
        Some(s)
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
        let (off, mut len) = (hs.off as usize, hs.len as usize);
        if len == 0 || len > 255 || off + len > buf.len() || buf.len() < 16 { return false; }
        if buf[off + len - 1].is_ascii_digit() {
            if buf[off] == b'[' { return false; }
            let Some(ho) = strip_valid_port(&buf[off..off + len]) else { return false };
            len = ho.len(); if ho[len - 1].is_ascii_digit() && fast_canonical_ipv4(ho) { return true; }
        }
        if len > 1 && buf[off + len - 1] == b'.' { len -= 1; }
        if len == 0 || len > 63 { return false; }
        if len <= 16 {
            let (bh, dm) = if off + len >= 16 { let ((b, d), sh) = (host16_sse2(buf, off + len - 16), 16 - len); (b >> sh, d >> sh) } else { let ((b, d), m) = (host16_sse2(buf, 0), (1u32 << len) - 1); ((b >> off) & m, (d >> off) & m) };
            return host_short_check(buf, off, len, bh, dm);
        }
        let (mut i, mut prev_dot, mut ls) = (0usize, 0u32, 0usize);
        loop {
            let (b, d) = host16_sse2(buf, off + i);
            if b != 0 || ((d & (d >> 1)) | (prev_dot & (d & 1))) != 0 || (i == 0 && (d & 1) != 0) { return false; }
            if d != 0 { ls = i + 32 - d.leading_zeros() as usize; }
            if i + 16 == len { if (d >> 15) != 0 { return false; } break; }
            (prev_dot, i) = if i + 32 <= len { (d >> 15, i + 16) } else { (0, len - 16) };
        }
        !buf[off + ls].is_ascii_digit()
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    unsafe fn parse_short_headers_loop<'b, const SECURE: bool, const IS_REQ: bool, const MASK_BASE: usize, O: HeaderOut<'b>>(
        buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>], mut pos: usize, val_mask: u64, name_mask: u64,
    ) -> Result<(usize, usize, u64), usize> {
        let (total, ptr, hptr) = (buf.len(), buf.as_ptr(), headers.as_mut_ptr().cast::<O::Item>());
        // SAFETY: `hptr.add(headers.len())` is the one-past-the-end pointer of `headers`.
        let (mut hcur, hend, mut host_packed) = (hptr, unsafe { hptr.add(headers.len()) }, 0u64);
        macro_rules! fail { () => {
            // SAFETY: `hcur >= hptr` and both derive from `headers`.
            return Err(unsafe { hcur.offset_from(hptr) as usize });
        }; }
        loop {
            let nm = name_mask >> (pos - MASK_BASE); if nm == 0 { fail!(); }
            let k = nm.trailing_zeros() as usize;
            if k == 0 {
                // SAFETY: `pos + 2 <= total` checked before unaligned `u16` load.
                if hcur == hptr && pos + 2 <= total && unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u16) }.to_le() == u16::from_le_bytes(*b"\r\n") { return Ok((pos + 2, 0, host_packed)); }
                fail!();
            }
            if hcur >= hend { fail!(); }
            let cp = pos + k;
            // SAFETY: `nm != 0` guarantees `cp < total`.
            if cp + 4 >= total || unsafe { *ptr.add(cp) } != b':' { fail!(); }
            let (sp, m) = (cp + 1, val_mask >> (cp + 1 - MASK_BASE)); if m == 0 { fail!(); }
            let eol_pos = sp + m.trailing_zeros() as usize; if eol_pos + 4 > total { fail!(); }
            // SAFETY: `eol_pos + 4 <= total` checked above before unaligned `u32` load.
            let w32 = unsafe { core::ptr::read_unaligned(ptr.add(eol_pos) as *const u32) }.to_le();
            if (w32 as u16) != u16::from_le_bytes(*b"\r\n") { fail!(); }
            // SAFETY: `sp <= eol_pos < total`.
            let vstart = sp + (unsafe { *ptr.add(sp) } == b' ') as usize;
            // SAFETY: when `vstart < eol_pos`, both `vstart` and `eol_pos - 1` are `< total`.
            if vstart < eol_pos && unsafe { *ptr.add(vstart) <= b' ' || *ptr.add(eol_pos - 1) <= 32 } { fail!(); }
            if SECURE {
                if IS_REQ && k == 4 {
                    // SAFETY: `k == 4` implies `pos + 4 <= cp < total`.
                    if marbhttp_header_secure::_swar::is_host_w4(unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u32) }.to_le() | 0x2020_2020) {
                        if host_packed != 0 { fail!(); }
                        host_packed = (vstart as u64) | (((eol_pos - vstart) as u64) << 32);
                    }
                } else if k != 4 {
                    // SAFETY: `k >= 1` and `pos + k == cp < total`, so `pos < total`.
                    if marbhttp_header_secure::_swar::maybe_security_header_first(k, unsafe { *ptr.add(pos) }) { fail!(); }
                }
            }
            // SAFETY: `hcur < hend`, `pos..cp` are valid ASCII alpha/hyphen tchars, and `vstart..eol_pos` are in bounds.
            unsafe { O::write_at(hcur, buf, pos, cp, vstart, eol_pos); hcur = hcur.add(1); }
            if w32 == u32::from_le_bytes(*b"\r\n\r\n") { pos = eol_pos + 4; break; }
            pos = eol_pos + 2;
        }
        // SAFETY: `hcur >= hptr` and both derive from `headers`.
        Ok((pos, unsafe { hcur.offset_from(hptr) as usize }, host_packed))
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    unsafe fn parse_request_short_body<'b, const SECURE: bool, const TINY: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>], val_mask: u64, name_mask: u64) -> (u64, u64) {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // SAFETY: caller guarantees `total >= 16` (and `>= 32` when `!TINY`).
        if unsafe { core::ptr::read_unaligned(ptr as *const u32) }.to_le() != u32::from_le_bytes(*b"GET ") { return (0, 0); }
        // SAFETY: `4 + 8 = 12 <= 16 <= total`.
        let pw0 = unsafe { core::ptr::read_unaligned(ptr.add(4) as *const u64) }.to_le();
        let pstop0 = path_stop_mask(pw0);
        let pe = if pstop0 != 0 { 4 + ((pstop0.trailing_zeros() as usize) >> 3) } else {
            if TINY && total < 20 { return (0, 0); }
            // SAFETY: `12 + 8 = 20 <= total` (guaranteed by `!TINY` or check above).
            let pstop1 = path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(12) as *const u64) }.to_le());
            if pstop1 == 0 { return (0, 0); }
            12 + ((pstop1.trailing_zeros() as usize) >> 3)
        };
        let plen = pe - 4;
        // SAFETY: `pe < 20` and `pe + 11 <= total` (guaranteed by `!TINY` since `31 < 32`, or checked when `TINY`).
        if plen == 0 || (TINY && pe + 11 > total) { return (0, 0); }
        // SAFETY: `pe + 11 <= total`, so `pe..pe + 8` and `pe + 7..pe + 11` are in bounds.
        let (w8, w4) = unsafe { (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le()) };
        if w8 != u64::from_le_bytes(*b" HTTP/1.") || ((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) != 0 { return (0, 0); }
        if SECURE {
            if (pw0 as u8) != b'/' { return (0, 0); }
            if plen > 1 {
                if (TINY && total < 20) || ((pw0 >> 8) as u8) == b'/' { return (0, 0); }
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
        let meta = ((plen as u64) << 8) | ((((w4 >> 8) & 1) as u64) << 16);
        if pe + 11 >= total { return (0, 0); }
        // SAFETY: `16 <= total <= 80`, `pe + 11 < total`, `pe + 11 >= 16`, and `val_mask`/`name_mask` cover `16..total`.
        match unsafe { parse_short_headers_loop::<SECURE, true, 16, O>(buf, headers, pe + 11, val_mask, name_mask) } {
            Ok((pos, cnt, host_packed)) => {
                let host_ok = if SECURE && host_packed != 0 {
                    let (vs, hl) = (host_packed as u32 as usize, (host_packed >> 32) as usize);
                    short_host_ok_sse2(buf, vs, vs + hl)
                } else { false };
                (SHORT_OK_BIT | (pos as u64) | meta | ((cnt as u64) << 24) | ((host_ok as u64) << 32), host_packed)
            }
            Err(cnt) => (cnt as u64, 0),
        }
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline]
    unsafe fn short_masks_from_avx2(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
        let (v1f, v7f, v20, v31, vm103, vdash) = (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(127), _mm256_set1_epi8(0x20), _mm256_set1_epi8(31), _mm256_set1_epi8(-103), _mm256_set1_epi8(b'-' as i8));
        macro_rules! masks32 { ($off:expr) => {{
            // SAFETY: caller guarantees `32 <= total <= base + 64`, so `ptr.add(base)` (when `total > base + 32`) and `ptr.add(total - 32)` are in bounds.
            let d = unsafe { _mm256_loadu_si256(ptr.add($off) as *const __m256i) };
            let vm = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8(d, v1f), d), _mm256_cmpeq_epi8(d, v7f))) as u32;
            let na = _mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_or_si256(d, v20), v31), vm103);
            (vm, _mm256_movemask_epi8(_mm256_andnot_si256(_mm256_cmpeq_epi8(d, vdash), na)) as u32)
        }}; }
        if total > base + 32 {
            let ((v0, n0), (v1, n1), sh) = (masks32!(base), masks32!(total - 32), base + 64 - total);
            ((v0 as u64) | (((v1 >> sh) as u64) << 32), (n0 as u64) | (((n1 >> sh) as u64) << 32))
        } else {
            let ((v0, n0), sh) = (masks32!(total - 32), base + 32 - total);
            ((v0 >> sh) as u64, (n0 >> sh) as u64)
        }
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline]
    unsafe fn parse_request_short_avx2<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> (u64, u64) {
        // SAFETY: `32 <= buf.len() <= 80` and AVX2+BMI1+BMI2 are enabled on this function.
        let (vm, nm) = unsafe { short_masks_from_avx2(buf.as_ptr(), buf.len(), 16) };
        // SAFETY: `vm`/`nm` cover `16..buf.len()` and `buf.len() >= 32`.
        unsafe { parse_request_short_body::<SECURE, false, O>(buf, headers, vm, nm) }
    }
    #[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] #[inline(never)]
    unsafe fn parse_request_short_sse2<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> (u64, u64) {
        // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `32 <= buf.len() <= 64`.
        let (vm, nm) = unsafe { short_masks_from(buf.as_ptr(), buf.len(), 16) };
        // SAFETY: `vm`/`nm` cover `16..buf.len()` and `buf.len() >= 32`.
        unsafe { parse_request_short_body::<SECURE, false, O>(buf, headers, vm, nm) }
    }
    #[cfg(target_arch = "x86_64")] #[cold] #[inline(never)]
    unsafe fn parse_request_short_tiny<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> (u64, u64) {
        // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `16 <= buf.len() < 32`.
        let (vm, nm) = unsafe { short_masks_from(buf.as_ptr(), buf.len(), 16) };
        // SAFETY: `vm`/`nm` cover `16..buf.len()` and `16 <= buf.len() < 32`.
        unsafe { parse_request_short_body::<SECURE, true, O>(buf, headers, vm, nm) }
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    pub(crate) fn parse_request_short_fast<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> (u64, u64) {
        let len = buf.len(); if !(16..=80).contains(&len) { return (0, 0); }
        // SAFETY: `16 <= len < 32` checked above.
        if len < 32 { return unsafe { parse_request_short_tiny::<SECURE, O>(buf, headers) }; }
        #[cfg(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))] {
            // SAFETY: AVX2+BMI1+BMI2 enabled at compile time and `32 <= len <= 80`.
            unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
        }
        #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))] {
            if feature_bits() & FEAT_AVX2 != 0 {
                // SAFETY: AVX2+BMI1+BMI2 verified via `feature_bits()` and `32 <= len <= 80`.
                unsafe { parse_request_short_avx2::<SECURE, O>(buf, headers) }
            } else if len <= 64 {
                // SAFETY: SSE2 is baseline on x86_64 and `32 <= len <= 64`.
                unsafe { parse_request_short_sse2::<SECURE, O>(buf, headers) }
            } else { (0, 0) }
        }
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    unsafe fn parse_response_short_body<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>], val_mask: u64, name_mask: u64) -> u64 {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // SAFETY: `total >= 16`, so bytes `0..16` are in bounds.
        let (vw, sp8, d0, d1, d2, b12, crlf12) = unsafe { (core::ptr::read_unaligned(ptr as *const u64).to_le(), *ptr.add(8), *ptr.add(9), *ptr.add(10), *ptr.add(11), *ptr.add(12), core::ptr::read_unaligned(ptr.add(12) as *const u16).to_le()) };
        if ((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || sp8 != b' ' { return 0; }
        let (ver, Some(code)) = ((vw >> 56) & 1, crate::span::parse_status_code_3(d0, d1, d2)) else { return 0; };
        if SECURE && code.wrapping_sub(100) >= 500 { return 0; }
        let (roff, rlen, pos) = if b12 == b' ' {
            let m = val_mask >> 1; if m == 0 { return 0; }
            let eol = 13 + m.trailing_zeros() as usize;
            // SAFETY: `eol + 2 <= total` checked before unaligned `u16` load.
            if eol + 2 > total || unsafe { core::ptr::read_unaligned(ptr.add(eol) as *const u16) }.to_le() != u16::from_le_bytes(*b"\r\n") { return 0; }
            (13u64, (eol - 13) as u64, eol + 2)
        } else if crlf12 == u16::from_le_bytes(*b"\r\n") { (12u64, 0u64, 14) } else { return 0; };
        // SAFETY: `16 <= total <= 76`, `pos >= 14 >= 12`, and `val_mask`/`name_mask` cover `12..total`.
        match unsafe { parse_short_headers_loop::<SECURE, false, 12, O>(buf, headers, pos, val_mask, name_mask) } {
            Ok((end, cnt, _)) => SHORT_OK_BIT | (end as u64) | ((cnt as u64) << 8) | ((code as u64) << 16) | (ver << 26) | (roff << 27) | (rlen << 34),
            Err(w) => w as u64,
        }
    }
    #[cfg(target_arch = "x86_64")] #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))] #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    unsafe fn parse_response_short_avx2<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> u64 {
        // SAFETY: `32 <= buf.len() <= 76` and AVX2+BMI1+BMI2 are enabled on this function.
        let (vm, nm) = unsafe { short_masks_from_avx2(buf.as_ptr(), buf.len(), 12) };
        // SAFETY: `vm`/`nm` cover `12..buf.len()` and `buf.len() >= 32`.
        unsafe { parse_response_short_body::<SECURE, O>(buf, headers, vm, nm) }
    }
    #[cfg(target_arch = "x86_64")] #[cold] #[inline(never)]
    unsafe fn parse_response_short_sse2<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> u64 {
        // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `16 <= buf.len() <= 76`.
        let (vm, nm) = unsafe { short_masks_from(buf.as_ptr(), buf.len(), 12) };
        // SAFETY: `vm`/`nm` cover `12..buf.len()` and `buf.len() >= 16`.
        unsafe { parse_response_short_body::<SECURE, O>(buf, headers, vm, nm) }
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)]
    pub(crate) fn parse_response_short_fast<'b, const SECURE: bool, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> u64 {
        if !(16..=76).contains(&buf.len()) { return 0; }
        // SAFETY: SSE2 is baseline on x86_64 and `16 <= buf.len() < 32`.
        if buf.len() < 32 { return unsafe { parse_response_short_sse2::<SECURE, O>(buf, headers) }; }
        #[cfg(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))] {
            // SAFETY: AVX2+BMI1+BMI2 enabled at compile time and `32 <= buf.len() <= 76`.
            unsafe { parse_response_short_avx2::<SECURE, O>(buf, headers) }
        }
        #[cfg(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))] {
            if feature_bits() & FEAT_AVX2 != 0 {
                // SAFETY: AVX2+BMI1+BMI2 verified via `feature_bits()` and `32 <= buf.len() <= 76`.
                unsafe { parse_response_short_avx2::<SECURE, O>(buf, headers) }
            } else {
                // SAFETY: SSE2 is baseline on x86_64 and `32 <= buf.len() <= 76`.
                unsafe { parse_response_short_sse2::<SECURE, O>(buf, headers) }
            }
        }
    }
    define_dispatch! { fn dispatch_parse_out_simd<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> { parse_request_tight_small::<O>, parse_request_tight::<O>, parse_request_avx2_small::<O>, parse_request_avx2::<O>, parse_request_sse42::<O>, parse_request_neon::<O>, scalar_parse_request::<O> } }
    #[inline(always)] pub(crate) fn dispatch_parse_simd(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { dispatch_parse_out_simd::<SpanOut>(buf, out, headers) }
    #[inline(always)] pub(crate) fn dispatch_parse_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
        #[cfg(target_arch = "x86_64")] if (16..=80).contains(&buf.len()) { let (r, _) = parse_request_short_fast::<false, O>(buf, headers); if (r & SHORT_OK_BIT) != 0 { (out.method, out.path, out.version, out.count) = (Span { off: 0, len: 3 }, Span { off: 4, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize); return Ok((r & 0xff) as usize); } }
        dispatch_parse_out_simd::<O>(buf, out, headers)
    }
    define_dispatch! { fn dispatch_parse_response_out_simd<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> { parse_response_tight_small::<O>, parse_response_tight::<O>, parse_response_avx2_small::<O>, parse_response_avx2::<O>, parse_response_sse42::<O>, parse_response_neon::<O>, scalar_parse_response::<O> } }
    #[inline(always)] pub(crate) fn dispatch_parse_response_simd(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { dispatch_parse_response_out_simd::<SpanOut>(buf, out, headers) }
    #[inline(always)] pub(crate) fn dispatch_parse_response_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<O::Item>]) -> Result<usize, Error> {
        #[cfg(target_arch = "x86_64")] if (16..=76).contains(&buf.len()) { let r = parse_response_short_fast::<false, O>(buf, headers); if (r & SHORT_OK_BIT) != 0 { (out.version, out.code, out.reason, out.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0xff) as u32 }, ((r >> 8) & 0xff) as usize); return Ok((r & 0xff) as usize); } }
        dispatch_parse_response_out_simd::<O>(buf, out, headers)
    }
    #[inline(always)] pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { dispatch_parse_out::<SpanOut>(buf, out, headers) }
    #[inline(always)] pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { dispatch_parse_response_out::<SpanOut>(buf, out, headers) }
    define_dispatch! { fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> u64 { parse_request_tight_small_fused, parse_request_tight_fused, parse_request_avx2_small_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_neon_fused, scalar_parse_request_fused } }
    define_dispatch! { fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> u64 { parse_response_tight_small_fused, parse_response_tight_fused, parse_response_avx2_small_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_neon_fused, scalar_parse_response_fused } }
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    #[inline(always)] unsafe fn parse_headers_avx512_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: caller verified AVX-512 support and `b.len() >= 64`.
        unsafe { avx512_parse_headers_into::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c))
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline]
    unsafe fn parse_headers_avx2_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        #[cfg(target_arch = "x86_64")] if b.len() >= 64 { return packed_headers_avx2_eager!(@body 64, u64, false, O, b, 0, h).map(|(e, c, _, _)| (e, c)); }
        packed_headers_avx2_eager!(@body 32, u32, false, O, b, 0, h).map(|(e, c, _, _)| (e, c))
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[inline(always)] unsafe fn parse_headers_sse42_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: caller verified SSE4.2 support and `b.len() >= 16`.
        unsafe { sse42_parse_headers_into::<false, O>(b, 0, h) }.map(|(e, c, _, _)| (e, c))
    }
    #[cfg(target_arch = "aarch64")] #[inline(always)] unsafe fn parse_headers_neon<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: NEON is mandatory on aarch64; length guard keeps loads in bounds.
        if b.len() >= 64 { unsafe { neon_parse_headers_into::<O>(b, 0, h) }.map(|(e, c, _, _)| (e, c)) } else { parse_headers_swar_raw::<O>(b, h) }
    }
    #[cold] #[inline(never)] fn parse_headers_swar_raw<'b, O: HeaderOut<'b>>(b: &'b [u8], h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> { swar_parse_headers_into_const::<O>(b, 0, h).map(|(e, c, _, _)| (e, c)) }
    #[inline(always)] pub(crate) fn dispatch_parse_headers_out<'b, O: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize), Error> {
        // SAFETY: `dispatch_simd!` checks CPU feature availability and minimum buffer length.
        dispatch_simd!(buf.len(), avx512: return unsafe { parse_headers_avx512_raw::<O>(buf, headers) }, avx2: return unsafe { parse_headers_avx2_raw::<O>(buf, headers) }, sse42: return unsafe { parse_headers_sse42_raw::<O>(buf, headers) }, neon: return unsafe { parse_headers_neon::<O>(buf, headers) });
        parse_headers_swar_raw::<O>(buf, headers)
    }
    #[inline(always)] pub(crate) fn dispatch_parse_headers(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { dispatch_parse_headers_out::<SpanOut>(buf, headers) }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn path_scan_short_16(buf: &[u8], pstart: usize) -> Result<Result<usize, usize>, Error> {
        let (total, mut q, limit) = (buf.len(), pstart, pstart + 16);
        while q + 8 <= total && q + 8 <= limit {
            let stop = path_stop_mask(read_le_u64(buf, q));
            if stop != 0 { let at = q + ((stop.trailing_zeros() as usize) >> 3); return if buf[at] == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) }; }
            q += 8;
        }
        while q < total && q < limit { let b = buf[q]; if b == b' ' { return Ok(Ok(q)); } ensure!((33..=126).contains(&b), Error::Invalid); q += 1; }
        Ok(Err(q))
    }
    define_tier_pair! { cfg: cfg(target_arch = "x86_64"), tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"), req: (parse_request_tight, parse_request_tight_fused, parse_request_tight_accum, |b| {
        // SAFETY: AVX-512F/BW/VL are enabled on this function.
        unsafe { parse_request_line_masks::<FUSED>(b) }
    }), resp: (parse_response_tight, parse_response_tight_fused, parse_response_tight_accum), headers: |b, t, p, h| if t < 64 { swar_parse_headers_into_const::<O>(b, p, h) } else {
        // SAFETY: AVX-512F/BW/VL are enabled and `t >= 64`.
        unsafe { avx512_parse_headers_into::<FUSED, O>(b, p, h) }
    } }
    define_tier_pair! { cfg: cfg(target_arch = "x86_64"), tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"), req: (parse_request_tight_small, parse_request_tight_small_fused, parse_request_tight_small_accum, |b| {
        // SAFETY: AVX-512F/BW/VL are enabled on this function.
        unsafe { parse_request_line_masks::<FUSED>(b) }
    }), resp: (parse_response_tight_small, parse_response_tight_small_fused, parse_response_tight_small_accum), headers: |b, _t, p, h| packed_headers_avx2_eager!(@body 32, u32, FUSED, O, b, p, h) }
    #[cfg(target_arch = "x86_64")] define_packed_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] fn avx512_parse_headers_into, avx512, 64);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] define_packed_headers_into!(#[target_feature(enable = "sse4.2")] #[inline] fn sse42_parse_headers_into, sse42, 16);
    #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    define_resume_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline(never)] fn avx512_parse_headers_resume, avx512, 64);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))]
    define_resume_headers_into!(#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline(never)] fn avx2_parse_headers_resume, avx2, 32);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    define_resume_headers_into!(#[target_feature(enable = "sse4.2")] #[inline(never)] fn sse42_parse_headers_resume, sse42, 16);
    #[inline] pub(crate) fn dispatch_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        // SAFETY: `dispatch_simd!` checks CPU feature availability and minimum buffer length.
        dispatch_simd!(buf.len(), avx512: return unsafe { avx512_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) }, avx2: return unsafe { avx2_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) }, sse42: return unsafe { sse42_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) }, neon: return unsafe { neon_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt) });
        swar_parse_headers_resume::<FUSED>(buf, pos, headers, cur, cnt)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_checked_lookup {
        ($(#[$attr:meta])* $fn:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* unsafe fn $fn(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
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
                    if found.is_none() && colon_pos - nstart == nlen && name_eq_ci_unchecked(&sl[nstart..colon_pos], name) {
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
    #[inline(always)] unsafe fn for_each_checked_header<S: HeaderScanner>(sl: &[u8], hs: usize, mut on_hdr: impl FnMut(Span, Span) -> Result<(), Error>) -> Result<(), Error> {
        let (he, mut pos) = (sl.len(), hs);
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            // SAFETY: caller guarantees CPU features required by `S` are available and `pos < he`.
            let SwarNameScan::Colon(cp) = (unsafe { S::scan_name(sl, pos) }) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            // SAFETY: caller guarantees CPU features required by `S` are available and `cp + 1 <= he`.
            let SwarValueScan::Eol(le, cr) = (unsafe { S::scan_value(sl, cp + 1) }) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            let (vs, ve) = trim_ows(sl, cp + 1, le);
            on_hdr(Span { off: pos as u32, len: (cp - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 })?;
            pos = le + 1 + usize::from(cr);
        }
        Ok(())
    }
    pub(crate) fn for_each_checked_header_swar(sl: &[u8], hs: usize, on_hdr: impl FnMut(Span, Span) -> Result<(), Error>) -> Result<(), Error> {
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { for_each_checked_header::<SwarHeaderScanner>(sl, hs, on_hdr) }
    }
    #[inline(always)] unsafe fn checked_lookup_with<S: HeaderScanner>(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
        let (nlen, mut found) = (name.len(), None);
        // SAFETY: caller guarantees CPU features required by `S` are available.
        unsafe {
            for_each_checked_header::<S>(sl, hs, |ns, vs| {
                if found.is_none() && ns.len as usize == nlen && name_eq_ci_unchecked(ns.as_slice(sl), name) { found = Some(vs); }
                Ok(())
            })?;
        }
        Ok(found)
    }
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")]
    // SAFETY: NEON is enabled on this function.
    unsafe fn checked_lookup_neon(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> { unsafe { checked_lookup_with::<NeonHeaderScanner>(sl, hs, name) } }
    pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
        let sl = &buf[..he];
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - hs >= 64/32/16` (so `sl.len() >= 64/32/16`).
        dispatch_simd!(he - hs, avx512: return unsafe { checked_lookup_avx512(sl, hs, name) }, avx2: return unsafe { checked_lookup_avx2(sl, hs, name) }, sse42: return unsafe { checked_lookup_sse42(sl, hs, name) }, neon: return unsafe { checked_lookup_neon(sl, hs, name) });
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { checked_lookup_with::<SwarHeaderScanner>(sl, hs, name) }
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
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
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
                        let off = s.trailing_zeros() as usize; let at = q + off;
                        // SAFETY: `at < q + 32 <= tot`.
                        if at > ps && unsafe { *ptr.add(at) } == b' ' {
                            if $fused && path_ok && off > 0 { path_ok = ((_mm256_movemask_epi8(bad_path_vec!(d)) as u32) & ((1u32 << off) - 1)) == 0; }
                            break at;
                        }
                        break $lbl Err(Error::Invalid);
                    }
                    if $fused && path_ok { path_ok = _mm256_movemask_epi8(bad_path_vec!(d)) == 0; }
                    q += 32;
                    if q + 32 > tot { path_ok = false; match path_scan(buf, q) { PathScan::Space(p) if p > ps => break p, PathScan::Eof => break $lbl Err(Error::Incomplete), _ => break $lbl Err(Error::Invalid) } }
                }
            } else { path_ok = false; match path_scan(buf, q) { PathScan::Space(p) if p > ps => p, PathScan::Eof => break $lbl Err(Error::Incomplete), _ => break $lbl Err(Error::Invalid) } };
            // SAFETY: `ps < pe < tot`, so `ps` and (when `pe - ps > 1`) `ps + 1` are in bounds.
            if $fused && path_ok { path_ok = unsafe { *ptr.add(ps) } == b'/' && (pe - ps == 1 || unsafe { *ptr.add(ps + 1) } != b'/'); }
            let (v, pos, crlf) = match crate::span::version_and_crlf_meta(buf, pe + 1) { Ok(v) => v, Err(e) => break $lbl Err(e) };
            if $fused { meta.strict_crlf &= crlf; }
            Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok))
        }};
    }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))), tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), req: (parse_request_avx2, parse_request_avx2_fused, parse_request_avx2_accum, |b| parse_request_line_avx2_body!('rline, FUSED, b)), resp: (parse_response_avx2, parse_response_avx2_fused, parse_response_avx2_accum), headers: |b, t, p, h| if t < 64 { swar_parse_headers_into_const::<O>(b, p, h) } else { #[cfg(target_arch = "x86_64")] { packed_headers_avx2_eager!(@body 64, u64, FUSED, O, b, p, h) } #[cfg(target_arch = "x86")] { packed_headers_avx2_eager!(@body 32, u32, FUSED, O, b, p, h) } } }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))), tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), req: (parse_request_avx2_small, parse_request_avx2_small_fused, parse_request_avx2_small_accum, |b| parse_request_line_avx2_body!('rline, FUSED, b)), resp: (parse_response_avx2_small, parse_response_avx2_small_fused, parse_response_avx2_small_accum), headers: |b, _t, p, h| packed_headers_avx2_eager!(@body 32, u32, FUSED, O, b, p, h) }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))), tf: target_feature(enable = "sse4.2"), req: (parse_request_sse42, parse_request_sse42_fused, parse_request_sse42_accum, |b| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))), resp: (parse_response_sse42, parse_response_sse42_fused, parse_response_sse42_accum), headers: |b, t, p, h| if t < 16 { swar_parse_headers_into_const::<O>(b, p, h) } else {
        // SAFETY: SSE4.2 is enabled on this function and `t >= 16`.
        unsafe { sse42_parse_headers_into::<FUSED, O>(b, p, h) }
    } }
    pub(crate) enum SwarNameScan { Colon(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn swar_name_scan(buf: &[u8], pos: usize) -> SwarNameScan {
        let e = scan_token_end(buf, pos);
        if e < buf.len() { if buf[e] == b':' { SwarNameScan::Colon(e) } else { SwarNameScan::Invalid } } else { SwarNameScan::Eof }
    }
    pub(crate) enum SwarValueScan { Eol(usize, bool), Invalid, Eof }
    #[inline(always)] fn value_stop_mask(c: u64) -> u64 { (c.wrapping_sub(0x2020_2020_2020_2020) & !c & 0x8080_8080_8080_8080) | word_has_mask(c, 0x7f) }
    #[inline(always)] pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
        let tot = buf.len();
        macro_rules! chk8 { ($o:expr) => {{ let s = value_stop_mask(read_le_u64(buf, $o)); if s != 0 { let at = $o + ((s.trailing_zeros() as usize) >> 3); match buf[at] { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => { pos = at + 1; continue; } _ => return SwarValueScan::Invalid } } }}; }
        while pos + 16 <= tot { chk8!(pos); chk8!(pos + 8); pos += 16; }
        while pos + 8 <= tot { chk8!(pos); pos += 8; }
        while pos < tot { let b = buf[pos]; if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); } else if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; } pos += 1; }
        SwarValueScan::Eof
    }
    trait HeaderScanner { unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan; unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan; }
    struct SwarHeaderScanner;
    impl HeaderScanner for SwarHeaderScanner { #[inline(always)] unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan { swar_name_scan(b, p) } #[inline(always)] unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan { swar_value_scan(b, p) } }
    #[inline(always)] fn trim_ows(b: &[u8], s: usize, e: usize) -> (usize, usize) { let t = trim_ows_slice(&b[s..e]); let ns = t.as_ptr() as usize - b.as_ptr() as usize; (ns, ns + t.len()) }
    #[inline(always)] fn consume_eol(b: &[u8], eol: usize, cr: bool) -> Result<usize, Error> { if !cr { return Ok(eol + 1); } match b.get(eol + 1) { Some(b'\n') => Ok(eol + 2), None => Err(Error::Incomplete), Some(_) => Err(Error::Invalid) } }
    #[inline(always)] unsafe fn parse_headers_with<'b, const RESUME: bool, const FUSED: bool, S: HeaderScanner, O: HeaderOut<'b>>(
        buf: &'b [u8], mut pos: usize, headers: &mut [MaybeUninit<O::Item>], cur: &mut ParseCursor, mut cnt: usize,
    ) -> Result<(usize, usize, bool), Error> {
        let (tot, hcap, mut all_crlf) = (buf.len(), headers.len(), true);
        let (mut flags, mut hp, mut hs, mut ha) = (0u8, 0u8, 0usize, 0usize);
        if RESUME {
            ensure!(cnt <= hcap && pos <= tot && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 7, Error::Invalid);
            flags = cur.flags;
            if cur.offset as usize == pos {
                (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize);
                ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= tot) || (hp == 2 && ha > pos && ha < tot && buf[ha] == b':' && hs > ha && hs <= tot), Error::Invalid);
            }
        }
        macro_rules! inc { ($o:expr, $p:expr, $s:expr, $a:expr) => {{ if RESUME { *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, flags }; } return Err(Error::Incomplete); }}; }
        loop {
            if pos >= tot { inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 }); }
            match buf[pos] {
                b'\r' => match consume_eol(buf, pos, true) { Ok(n) => { pos = n; break; } Err(Error::Incomplete) => inc!(pos, 0, 0, 0), Err(e) => return Err(e) },
                b'\n' => { all_crlf = false; if RESUME && FUSED { flags |= crate::span::CUR_NON_CRLF; } pos += 1; break; }
                b if b <= 32 => return Err(Error::Invalid),
                _ => {}
            }
            ensure!(cnt < hcap, Error::TooManyHeaders);
            let ns = pos;
            // SAFETY: caller guarantees target features required by `S` are available.
            let (cp, vf) = if RESUME && hp == 2 { (ha, hs) } else { match unsafe { S::scan_name(buf, if RESUME && hp == 1 { hs } else { pos }) } { SwarNameScan::Colon(c) if c > ns => (c, 0), SwarNameScan::Eof => inc!(ns, 1, tot, 0), _ => return Err(Error::Invalid) } };
            if RESUME && FUSED && (flags & crate::span::CUR_US) == 0 && buf[ns..cp].contains(&b'_') { flags |= crate::span::CUR_US; }
            hp = 0;
            let vsc = if RESUME { vf.max(cp + 1) } else { cp + 1 };
            if vsc >= tot { inc!(ns, 2, tot, cp); }
            // SAFETY: caller guarantees target features required by `S` are available.
            let (eol, cr) = match unsafe { S::scan_value(buf, vsc) } { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => inc!(ns, 2, tot, cp) };
            pos = match consume_eol(buf, eol, cr) { Ok(n) => n, Err(Error::Incomplete) => inc!(ns, 2, eol, cp), Err(e) => return Err(e) };
            all_crlf &= cr;
            if RESUME && FUSED && !cr { flags |= crate::span::CUR_NON_CRLF; }
            let (vs, ve) = trim_ows(buf, cp + 1, eol);
            // SAFETY: `cnt < hcap == headers.len()`, `ns..cp` passed tchar validation, and `vs..ve` are in bounds.
            unsafe { O::write_at(headers.as_mut_ptr().add(cnt).cast(), buf, ns, cp, vs, ve); }
            cnt += 1;
        }
        if RESUME { cur.flags = flags; }
        Ok((pos, cnt, all_crlf))
    }
    #[inline(always)] unsafe fn parse_headers_into_with<'b, S: HeaderScanner, O: HeaderOut<'b>>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool), Error> {
        let mut dummy = ParseCursor::default();
        // SAFETY: caller guarantees target features required by `S` are available.
        unsafe { parse_headers_with::<false, false, S, O>(buf, pos, headers, &mut dummy, 0) }
    }
    #[cold] #[inline(never)] pub(crate) fn swar_parse_headers_into_const<'b, O: HeaderOut<'b>>(b: &'b [u8], pos: usize, h: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> {
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { parse_headers_into_with::<SwarHeaderScanner, O>(b, pos, h) }.map(|(e, c, crlf)| (e, c, crlf, 0))
    }
    #[inline(always)] unsafe fn parse_headers_resume_with<const FUSED: bool, S: HeaderScanner>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        // SAFETY: caller guarantees target features required by `S` are available.
        unsafe { parse_headers_with::<true, FUSED, S, SpanOut>(buf, pos, slice_as_uninit_mut(headers), cur, cnt) }.map(|(p, c, _)| (p, c))
    }
    fn swar_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
        // SAFETY: `SwarHeaderScanner` requires no special CPU features.
        unsafe { parse_headers_resume_with::<FUSED, SwarHeaderScanner>(buf, pos, headers, cur, cnt) }
    }
    define_tier_pair! { cfg: cfg(target_arch = "aarch64"), tf: target_feature(enable = "neon"), req: (parse_request_neon, parse_request_neon_fused, parse_request_neon_accum, |b| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))), resp: (parse_response_neon, parse_response_neon_fused, parse_response_neon_accum), headers: |b, t, p, h| if t < 64 { swar_parse_headers_into_const::<O>(b, p, h) } else {
        // SAFETY: NEON is enabled on this function and `t >= 64`.
        unsafe { neon_parse_headers_into::<O>(b, p, h) }
    } }
    #[cfg(target_arch = "aarch64")] struct NeonHeaderScanner;
    #[cfg(target_arch = "aarch64")] impl HeaderScanner for NeonHeaderScanner {
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_name(buf: &[u8], mut sp: usize) -> SwarNameScan {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if sp + 16 <= total {
                // SAFETY: `TCHAR_A` and `TCHAR_B` are 16-byte static tables; NEON is enabled on this function.
                let (ta, tb, lo, zero) = (unsafe { vld1q_u8(TCHAR_A.as_ptr()) }, unsafe { vld1q_u8(TCHAR_B.as_ptr()) }, vdupq_n_u8(0x0f), vdupq_n_u8(0));
                // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
                while sp + 16 <= total { let dat = unsafe { vld1q_u8(ptr.add(sp)) }; if vmaxvq_u8(vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero)) != 0 { break; } sp += 16; }
            }
            swar_name_scan(buf, sp)
        }
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_value(buf: &[u8], mut sp: usize) -> SwarValueScan {
            // SAFETY: `sp + 16 <= buf.len()`.
            while sp + 16 <= buf.len() { let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) }; if vmaxvq_u8(vorrq_u8(vandq_u8(vcltq_u8(dat, vdupq_n_u8(32)), vmvnq_u8(vceqq_u8(dat, vdupq_n_u8(9)))), vceqq_u8(dat, vdupq_n_u8(127)))) != 0 { break; } sp += 16; }
            swar_value_scan(buf, sp)
        }
    }
    // SAFETY: NEON is enabled on this function.
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] unsafe fn neon_parse_headers_into<'b, O: HeaderOut<'b>>(buf: &'b [u8], pos: usize, headers: &mut [MaybeUninit<O::Item>]) -> Result<(usize, usize, bool, usize), Error> { unsafe { parse_headers_into_with::<NeonHeaderScanner, O>(buf, pos, headers) }.map(|(e, c, crlf)| (e, c, crlf, 0)) }
    // SAFETY: NEON is enabled on this function.
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] unsafe fn neon_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> { unsafe { parse_headers_resume_with::<FUSED, NeonHeaderScanner>(buf, pos, headers, cur, cnt) } }
    define_tier_pair! { cfg: cfg(not(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2"))))), tf: cold, req: (scalar_parse_request, scalar_parse_request_fused, scalar_parse_request_accum, |b| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))), resp: (scalar_parse_response, scalar_parse_response_fused, scalar_parse_response_accum), headers: |b, _t, p, h| swar_parse_headers_into_const::<O>(b, p, h) }

    // --- Consolidated lazy SIMD/SWAR kernels (safe pub(crate) wrappers) ---
    #[inline(always)] fn swar_eol_mask(c: u64) -> u64 { word_has_mask(c, b'\r') | word_has_mask(c, b'\n') }
    macro_rules! cfg_tier {
        (avx512 $i:item) => { #[cfg(all(target_arch = "x86_64", any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))] $i };
        (avx2 $i:item) => { #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(target_feature = "sse4.2"))))] $i };
        (sse42 $i:item) => { #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i };
        (neon $i:item) => { #[cfg(target_arch = "aarch64")] $i };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! blank_search_tail_loop {
        ($w:literal, $step:literal, $ty:ty, $clip:expr, $bp:ident, $tot:expr, |$at:ident| $load:expr) => {
            while $bp + 1 < $tot {
                let abp = if $bp + $w <= $tot { $bp } else { $tot - $w };
                let (last, $at) = (abp + $w >= $tot, abp);
                let (crm, lfm): ($ty, $ty) = $load;
                let mut blank: $ty = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & $clip;
                if last { let sk = ($bp + 1) - abp; if sk >= $w { break; } blank &= !(((1 as $ty) << sk) - 1); } else { blank &= ((1 as $ty) << ($w - 1)) - 1; }
                if blank != 0 { return Some(abp + blank.trailing_zeros() as usize); }
                if last { break; } $bp += $step;
            }
        };
    }
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] unsafe fn blank_search_avx512(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        let (cr, lf, ptr, mut bp) = (_mm512_set1_epi8(13), _mm512_set1_epi8(10), buf.as_ptr(), hs - 1);
        // SAFETY: `tot >= 64` and `at + 64 <= tot`.
        blank_search_tail_loop!(64, 62, u64, u64::MAX, bp, tot, |at| { let d = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }; (_mm512_cmpeq_epu8_mask(d, cr), _mm512_cmpeq_epu8_mask(d, lf)) });
        None
    });
    cfg_tier!(avx2 macro_rules! avx2_scan_128 {
        ($ptr:expr, $start:expr, $end:expr, |$o:ident| $hit32:expr, |$b:ident, $m:ident| $chk:expr, |$sb:ident| $scalar:expr) => {{
            let mut bp = $start;
            while bp + 128 <= $end {
                let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 });
                let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
                if _mm256_testz_si256(any, any) == 0 {
                    let m01 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32); if m01 != 0 { let ($b, $m) = (bp, m01); $chk; }
                    let m23 = (_mm256_movemask_epi8(h2) as u32 as u64) | ((_mm256_movemask_epi8(h3) as u32 as u64) << 32); if m23 != 0 { let ($b, $m) = (bp + 64, m23); $chk; }
                }
                bp += 128;
            }
            if bp + 64 <= $end { let (h0, h1) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }); let any = _mm256_or_si256(h0, h1); if _mm256_testz_si256(any, any) == 0 { let ($b, $m) = (bp, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32)); $chk; } bp += 64; }
            if bp + 32 <= $end { let h = { let $o = bp; $hit32 }; if _mm256_testz_si256(h, h) == 0 { let ($b, $m) = (bp, _mm256_movemask_epi8(h) as u32 as u64); $chk; } bp += 32; }
            if bp < $end {
                if $end >= 33 { let (at, skip) = ($end - 32, bp - ($end - 32)); let h = { let $o = at; $hit32 }; if _mm256_testz_si256(h, h) == 0 { let m = ((_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)) as u64; if m != 0 { let ($b, $m) = (at, m); $chk; } } }
                else { while bp < $end { let $sb = bp; $scalar; bp += 1; } }
            }
        }};
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        let (lf, v14, ptr) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), buf.as_ptr());
        avx2_scan_128!(ptr, hs, tot,
            // SAFETY: `o >= 1` and `o + 32 <= tot <= buf.len()`.
            |o| _mm256_and_si256(_mm256_cmpeq_epi8(unsafe { _mm256_loadu_si256(ptr.add(o - 1) as *const __m256i) }, lf), _mm256_cmpgt_epi8(v14, unsafe { _mm256_loadu_si256(ptr.add(o) as *const __m256i) })),
            |base, m| { let mut m = m; while m != 0 { let at = base + m.trailing_zeros() as usize;
                // SAFETY: `at >= hs >= 1` and `at < tot <= buf.len()`; `at + 1 < tot` checked before dereference.
                let (b, is_crlf) = unsafe { (*ptr.add(at), at + 1 < tot && *ptr.add(at + 1) == b'\n') }; if b == b'\n' || (b == b'\r' && is_crlf) { return Some(at); } m &= m - 1; } },
            // SAFETY: `1 <= sb < tot <= buf.len()`; `sb + 1 < tot` checked before dereference.
            |sb| { let (prev, b, is_crlf) = unsafe { (*ptr.add(sb - 1), *ptr.add(sb), sb + 1 < tot && *ptr.add(sb + 1) == b'\n') }; if prev == b'\n' && (b == b'\n' || (b == b'\r' && is_crlf)) { return Some(sb); } });
        None
    });
    cfg_tier!(sse42 #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))] #[inline(always)] unsafe fn blank_search_sse2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        // SAFETY: SSE2 is baseline on x86_64 (and enabled via SSE4.2 on x86); `tot >= 16` and `at + 16 <= tot`.
        unsafe {
            let (cr, lf, ptr, mut bp) = (_mm_set1_epi8(13), _mm_set1_epi8(10), buf.as_ptr(), hs - 1);
            blank_search_tail_loop!(16, 14, u32, 0xFFFF, bp, tot, |at| { let d = _mm_loadu_si128(ptr.add(at) as *const __m128i); ((_mm_movemask_epi8(_mm_cmpeq_epi8(d, cr)) as u32) & 0xFFFF, (_mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u32) & 0xFFFF) });
        }
        None
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] unsafe fn blank_search_neon(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        let (lf, ptr, mut j) = (vdupq_n_u8(10), buf.as_ptr(), hs);
        while j < tot {
            if (buf[j] == b'\r' && j + 1 < tot && buf[j + 1] == b'\n') || buf[j] == b'\n' { return Some(j); }
            // SAFETY: `j + 16 <= tot`.
            while j + 16 <= tot && vmaxvq_u8(vceqq_u8(unsafe { vld1q_u8(ptr.add(j)) }, lf)) == 0 { j += 16; }
            while j < tot && buf[j] != b'\n' { j += 1; }
            j += usize::from(j < tot);
        }
        None
    });
    #[inline] fn blank_search_swar(buf: &[u8], hs: usize) -> Option<usize> {
        let (tot, mut j) = (buf.len(), hs);
        while j < tot {
            if (buf[j] == b'\r' && j + 1 < tot && buf[j + 1] == b'\n') || buf[j] == b'\n' { return Some(j); }
            while j + 8 <= tot { let h = word_has_mask(read_le_u64(buf, j), b'\n'); if h != 0 { j += (h.trailing_zeros() as usize) / 8; break; } j += 8; }
            while j < tot && buf[j] != b'\n' { j += 1; }
            j += usize::from(j < tot);
        }
        None
    }
    #[inline(always)] pub(crate) fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
        let tot = head.len();
        // SAFETY: SSE2 is baseline on x86_64, `tot >= 16`, and `hs >= 1`.
        #[cfg(target_arch = "x86_64")] if (16..32).contains(&tot) { return unsafe { blank_search_sse2(head, hs, tot) }; }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and minimum length (`64/32/16`); `hs >= 1`.
        dispatch_simd!(tot, avx512: return unsafe { blank_search_avx512(head, hs, tot) }, avx2: return unsafe { blank_search_avx2(head, hs, tot) }, sse42: return unsafe { blank_search_sse2(head, hs, tot) }, neon: return unsafe { blank_search_neon(head, hs, tot) });
        blank_search_swar(head, hs)
    }
    cfg_tier!(avx2 #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline] unsafe fn parse_lazy_head_avx2(head: &[u8]) -> Result<(Span, Span, u8, usize, usize), Error> {
        let (ms, ps, ver, hs, _, _) = parse_request_line_avx2_body!('rline, false, head)?;
        let tot = head.len();
        if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { return Ok((ms, ps, ver, hs, hs)); }
        // SAFETY: AVX2 is enabled on this function and `hs >= 1`.
        let end = unsafe { blank_search_avx2(head, hs, tot) }.ok_or(Error::Incomplete)?;
        Ok((ms, ps, ver, hs, end))
    });
    #[inline(always)] pub(crate) fn parse_lazy_head(head: &[u8]) -> Result<(Span, Span, u8, usize, usize), Error> {
        // SAFETY: `simd_cfg_dispatch!` / `feature_bits()` verified AVX2+BMI1+BMI2 support.
        if head.len() >= 36 { simd_cfg_dispatch! { x86_64_avx512: return unsafe { parse_lazy_head_avx2(head) }, x86_64_avx2: return unsafe { parse_lazy_head_avx2(head) }, x86_64_sse42: {}, x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { return unsafe { parse_lazy_head_avx2(head) }; }, x86_avx2: return unsafe { parse_lazy_head_avx2(head) }, x86_sse42: {}, x86_none: if feature_bits() & FEAT_AVX2 != 0 { return unsafe { parse_lazy_head_avx2(head) }; }, aarch64: {}, other: {} } }
        let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
        let tot = head.len();
        let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
        end.map(|e| (m, p, v, hs, e)).ok_or(Error::Incomplete)
    }
    #[inline(always)] fn advance_eol_idx(buf: &[u8], le: usize, he: usize) -> usize {
        if le >= he { he } else { le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n') }
    }
    #[inline] fn build_header_index_swar(buf: &[u8], mut pos: usize, he: usize, mut slot: usize, mut idx: marbhttp_header_secure::HeaderIndex) -> marbhttp_header_secure::HeaderIndex {
        while pos < he {
            let (at, is_colon) = find_colon_or_eol_swar_slice(buf, pos, he);
            let le = if is_colon {
                if let Some(kh) = marbhttp_header_secure::classify_known_header(&buf[pos..at]) { idx.record_slot(kh, slot); }
                slot += 1;
                find_eol_swar(buf, at + 1, he)
            } else { at };
            pos = advance_eol_idx(buf, le, he);
        }
        idx
    }
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn build_header_index_avx2(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
        let (ptr, vcol, vcr, vlf) = (buf.as_ptr(), _mm256_set1_epi8(b':' as i8), _mm256_set1_epi8(13), _mm256_set1_epi8(10));
        let (mut base, mut pos, mut line_start, mut slot, mut in_val, mut idx) = (hs, hs, hs, 0usize, false, marbhttp_header_secure::HeaderIndex::empty());
        while base + 64 <= he {
            // SAFETY: `base + 64 <= he <= buf.len()`.
            let (d0, d1) = (unsafe { _mm256_loadu_si256(ptr.add(base) as *const __m256i) }, unsafe { _mm256_loadu_si256(ptr.add(base + 32) as *const __m256i) });
            let cm0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vcol)) as u32 as u64;
            let cm1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, vcol)) as u32 as u64;
            let em0 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d0, vcr), _mm256_cmpeq_epi8(d0, vlf))) as u32 as u64;
            let em1 = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d1, vcr), _mm256_cmpeq_epi8(d1, vlf))) as u32 as u64;
            let off = pos.saturating_sub(base);
            let valid = u64::MAX << off;
            let (mut cm, mut em) = ((cm0 | (cm1 << 32)) & valid, (em0 | (em1 << 32)) & valid);
            loop {
                if !in_val {
                    let m = cm | em;
                    if m == 0 { break; }
                    let bit = m.trailing_zeros() as usize;
                    let at = base + bit;
                    if ((cm >> bit) & 1) != 0 {
                        if let Some(kh) = marbhttp_header_secure::classify_known_header(&buf[line_start..at]) { idx.record_slot(kh, slot); }
                        slot += 1;
                        in_val = true;
                        em &= if bit < 63 { u64::MAX << (bit + 1) } else { 0 };
                    } else {
                        let next = advance_eol_idx(buf, at, he);
                        (line_start, pos) = (next, next);
                        let rel = next - base;
                        if rel >= 64 { break; }
                        let after = u64::MAX << rel;
                        (cm, em) = (cm & after, em & after);
                    }
                } else {
                    if em == 0 { break; }
                    let bit = em.trailing_zeros() as usize;
                    let next = advance_eol_idx(buf, base + bit, he);
                    (line_start, pos, in_val) = (next, next, false);
                    let rel = next - base;
                    if rel >= 64 { break; }
                    let after = u64::MAX << rel;
                    (cm, em) = (cm & after, em & after);
                }
            }
            base += 64;
        }
        let mut tail = pos.max(base);
        if in_val {
            let le = find_eol_swar(buf, tail, he);
            tail = advance_eol_idx(buf, le, he);
        } else if line_start < tail && tail < he {
            let (at, is_colon) = find_colon_or_eol_swar_slice(buf, tail, he);
            let le = if is_colon {
                if let Some(kh) = marbhttp_header_secure::classify_known_header(&buf[line_start..at]) { idx.record_slot(kh, slot); }
                slot += 1;
                find_eol_swar(buf, at + 1, he)
            } else { at };
            tail = advance_eol_idx(buf, le, he);
        }
        build_header_index_swar(buf, tail, he, slot, idx)
    });
    pub(crate) fn build_header_index_simd(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
        if hs >= he || he > buf.len() { return marbhttp_header_secure::HeaderIndex::empty(); }
        // SAFETY: `simd_cfg_dispatch!` / `feature_bits()` verified AVX2 support and `he - hs >= 64`.
        if he - hs >= 64 { simd_cfg_dispatch! { x86_64_avx512: return unsafe { build_header_index_avx2(buf, hs, he) }, x86_64_avx2: return unsafe { build_header_index_avx2(buf, hs, he) }, x86_64_sse42: {}, x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { return unsafe { build_header_index_avx2(buf, hs, he) }; }, x86_avx2: return unsafe { build_header_index_avx2(buf, hs, he) }, x86_sse42: {}, x86_none: if feature_bits() & FEAT_AVX2 != 0 { return unsafe { build_header_index_avx2(buf, hs, he) }; }, aarch64: {}, other: {} } }
        build_header_index_swar(buf, hs, he, 0, marbhttp_header_secure::HeaderIndex::empty())
    }
    #[inline(always)] fn has_folded_tail(buf: &[u8], mut pos: usize, he: usize) -> bool {
        while pos + 8 <= he {
            let mut h = word_has_mask(read_le_u64(buf, pos), b'\n');
            while h != 0 {
                let nl = pos + ((h.trailing_zeros() as usize) >> 3);
                if nl + 1 < he && matches!(buf[nl + 1], b' ' | b'\t') { return true; }
                h &= h - 1;
            }
            pos += 8;
        }
        (pos..he).any(|p| buf[p] == b'\n' && p + 1 < he && matches!(buf[p + 1], b' ' | b'\t'))
    }
    macro_rules! define_has_folded {
        ($tier:ident, $tf:meta, $fn:ident, $w:literal, $sh:literal, $ty:ty, $init:stmt, |$ptr:ident, $pos:ident| $load:expr, |$dl:ident| $lfm:expr, |$do:ident| $ows:expr) => {
            cfg_tier!($tier #[$tf] #[inline] unsafe fn $fn(buf: &[u8], mut $pos: usize, he: usize) -> bool {
                let $ptr = buf.as_ptr();
                $init let mut prev: $ty = 0;
                while $pos + $w <= he {
                    let d = $load; let $dl = d; let lfm: $ty = $lfm; let $do = d; let ows: $ty = $ows;
                    if (((lfm << 1) | prev) & ows) != 0 { return true; }
                    prev = lfm >> $sh; $pos += $w;
                }
                if prev != 0 && $pos < he && matches!(buf[$pos], b' ' | b'\t') { return true; }
                has_folded_tail(buf, $pos, he)
            });
        };
    }
    define_has_folded!(avx512, target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"), has_folded_avx512, 64, 63, u64, let (lf, sp, tab) = (_mm512_set1_epi8(10), _mm512_set1_epi8(32), _mm512_set1_epi8(9)), |p, i| {
        // SAFETY: `i + 64 <= he <= buf.len()`.
        unsafe { _mm512_loadu_si512(p.add(i) as *const __m512i) }
    }, |d| _mm512_cmpeq_epu8_mask(d, lf), |d| _mm512_cmpeq_epu8_mask(d, sp) | _mm512_cmpeq_epu8_mask(d, tab));
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn has_folded_avx2(buf: &[u8], mut pos: usize, he: usize) -> bool {
        let (ptr, lf, sp, tab, mut prev) = (buf.as_ptr(), _mm256_set1_epi8(10), _mm256_set1_epi8(32), _mm256_set1_epi8(9), 0u64);
        macro_rules! lfm { ($d:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8($d, lf)) as u32 }; }
        macro_rules! owsm { ($d:expr) => { _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8($d, sp), _mm256_cmpeq_epi8($d, tab))) as u32 }; }
        while pos + 64 <= he {
            // SAFETY: `pos + 64 <= he <= buf.len()`.
            let (d0, d1) = (unsafe { _mm256_loadu_si256(ptr.add(pos) as *const __m256i) }, unsafe { _mm256_loadu_si256(ptr.add(pos + 32) as *const __m256i) });
            let (lfm, ows) = ((lfm!(d0) as u64) | ((lfm!(d1) as u64) << 32), (owsm!(d0) as u64) | ((owsm!(d1) as u64) << 32));
            if (((lfm << 1) | prev) & ows) != 0 { return true; }
            prev = lfm >> 63; pos += 64;
        }
        if pos + 32 <= he {
            // SAFETY: `pos + 32 <= he <= buf.len()`.
            let d = unsafe { _mm256_loadu_si256(ptr.add(pos) as *const __m256i) };
            let (lfm, ows) = (lfm!(d), owsm!(d));
            if (((lfm << 1) | (prev as u32)) & ows) != 0 { return true; }
            prev = (lfm >> 31) as u64; pos += 32;
        }
        (prev != 0 && pos < he && matches!(buf[pos], b' ' | b'\t')) || has_folded_tail(buf, pos, he)
    });
    define_has_folded!(sse42, target_feature(enable = "sse4.2"), has_folded_sse42, 16, 15, u16, let (lf, sp, tab) = (_mm_set1_epi8(10), _mm_set1_epi8(32), _mm_set1_epi8(9)), |p, i| {
        // SAFETY: `i + 16 <= he <= buf.len()`.
        unsafe { _mm_loadu_si128(p.add(i) as *const __m128i) }
    }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u16, |d| _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, sp), _mm_cmpeq_epi8(d, tab))) as u16);
    define_has_folded!(neon, target_feature(enable = "neon"), has_folded_neon, 16, 15, u16, let (bm, lf, sp, tab) = ({
        // SAFETY: static 16-byte bitmask array and NEON is enabled on this function.
        unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }
    }, vdupq_n_u8(10), vdupq_n_u8(32), vdupq_n_u8(9)), |p, i| {
        // SAFETY: `i + 16 <= he <= buf.len()`.
        unsafe { vld1q_u8(p.add(i)) }
    }, |d| {
        let v = vceqq_u8(d, lf);
        // SAFETY: NEON is enabled on this function.
        if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 }
    }, |d| {
        // SAFETY: NEON is enabled on this function.
        unsafe { neon_movemask(vorrq_u8(vceqq_u8(d, sp), vceqq_u8(d, tab)), bm) }
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn neon_movemask(v: uint8x16_t, bm: uint8x16_t) -> u16 {
        let m = vandq_u8(v, bm); (vaddv_u8(vget_low_u8(m)) as u16) | ((vaddv_u8(vget_high_u8(m)) as u16) << 8)
    });
    pub(crate) fn has_folded_line_simd(buf: &[u8], hs: usize, he: usize) -> bool {
        if hs > he || he > buf.len() { return true; }
        if hs == he || matches!(buf[hs], b' ' | b'\t') { return hs < he; }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - hs >= 64/32/16`.
        dispatch_simd!(he - hs, avx512: return unsafe { has_folded_avx512(buf, hs, he) }, avx2: return unsafe { has_folded_avx2(buf, hs, he) }, sse42: return unsafe { has_folded_sse42(buf, hs, he) }, neon: return unsafe { has_folded_neon(buf, hs, he) });
        has_folded_tail(buf, hs, he)
    }
    macro_rules! define_swar_name_ops {
        ($($eq:ident, $forb:ident, $ty:ty, $rep:expr);* $(,)?) => { $(
            #[inline(always)] fn $forb(w: $ty) -> bool { let (a, b, c) = (w ^ ($rep * 0x3a), w ^ ($rep * 0x0d), w ^ ($rep * 0x0a)); (((a.wrapping_sub($rep) & !a) | (b.wrapping_sub($rep) & !b) | (c.wrapping_sub($rep) & !c)) & ($rep * 0x80)) != 0 }
            #[inline(always)] fn $eq(wa: $ty, wb: $ty) -> bool {
                let d = wa ^ wb; if d == 0 { return true; } if (d & !($rep * 0x20)) != 0 { return false; }
                let lc = wa | ($rep * 0x20); let lo = lc & ($rep * 0x7f);
                ((d << 2) & !((!lc) & (lo + $rep * 0x1f) & !(lo + $rep * 0x05) & ($rep * 0x80))) == 0
            }
        )* };
    }
    define_swar_name_ops!(swar_eq_ci_u64, has_forbidden_u64, u64, 0x0101_0101_0101_0101u64; swar_eq_ci_u32, has_forbidden_u32, u32, 0x0101_0101u32);
    #[inline(always)] fn name_eq_ci_impl<const CHK: bool>(hay: &[u8], name: &[u8]) -> bool {
        let len = name.len();
        macro_rules! eq_at { ($rd:ident, $forb:ident, $eq:ident, $off:expr) => {{
            let (wa, wb) = ($rd(hay, $off), $rd(name, $off));
            $eq(wa, wb) && (!CHK || !$forb(wb))
        }}; }
        if len >= 8 { let mut i = 0; while i + 8 <= len { if !eq_at!(read_le_u64, has_forbidden_u64, swar_eq_ci_u64, i) { return false; } i += 8; } return i == len || eq_at!(read_le_u64, has_forbidden_u64, swar_eq_ci_u64, len - 8); }
        if len >= 4 { return eq_at!(read_le_u32, has_forbidden_u32, swar_eq_ci_u32, 0) && (len == 4 || eq_at!(read_le_u32, has_forbidden_u32, swar_eq_ci_u32, len - 4)); }
        (0..len).all(|i| { let (a, b) = (hay[i], name[i]); (a == b || ((a ^ b) == 0x20 && (a | 0x20).wrapping_sub(b'a') <= 25)) && !(CHK && matches!(b, b':' | b'\r' | b'\n')) })
    }
    #[inline(always)] pub(crate) fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool { name_eq_ci_impl::<false>(hay, name) }
    #[cold] #[inline(never)] fn trim_leading_ows_slow(buf: &[u8], mut vs: usize, he: usize) -> usize { while vs < he && matches!(buf[vs], b' ' | b'\t') { vs += 1; } vs }
    #[inline(always)] fn trim_leading_ows(buf: &[u8], mut vs: usize, he: usize) -> usize {
        if vs < he && buf[vs] == b' ' { vs += 1; }
        if vs < he && matches!(buf[vs], b' ' | b'\t') { return trim_leading_ows_slow(buf, vs + 1, he); }
        vs
    }
    #[cold] #[inline(never)] fn trim_trailing_ows_slow(buf: &[u8], vs: usize, mut ve: usize) -> usize { while ve > vs && matches!(buf[ve - 1], b' ' | b'\t') { ve -= 1; } ve }
    #[inline(always)] fn finish_value_span(buf: &[u8], vs: usize, mut ve: usize) -> Span { if ve > vs && matches!(buf[ve - 1], b' ' | b'\t') { ve = trim_trailing_ows_slow(buf, vs, ve - 1); } Span { off: vs as u32, len: (ve - vs) as u32 } }
    #[inline(always)] fn find_eol_swar(buf: &[u8], mut p: usize, he: usize) -> usize {
        while p + 8 <= he { let h = swar_eol_mask(read_le_u64(buf, p)); if h != 0 { return p + ((h.trailing_zeros() as usize) >> 3); } p += 8; }
        while p < he { if matches!(buf[p], b'\r' | b'\n') { return p; } p += 1; }
        he
    }
    #[inline(always)] fn find_colon_or_eol_swar_slice(buf: &[u8], start: usize, end: usize) -> (usize, bool) {
        let (end, mut p) = (end.min(buf.len()), start);
        while p + 8 <= end { let w = read_le_u64(buf, p); let h = word_has_mask(w, b':') | swar_eol_mask(w); if h != 0 { let at = p + ((h.trailing_zeros() as usize) >> 3); return (at, buf[at] == b':'); } p += 8; }
        while p < end { let b = buf[p]; if matches!(b, b':' | b'\r' | b'\n') { return (p, b == b':'); } p += 1; }
        (end, false)
    }
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] unsafe fn find_eol_avx512(buf: &[u8], mut p: usize, he: usize) -> usize {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm512_set1_epi8(13), _mm512_set1_epi8(10));
        while p + 64 <= he {
            // SAFETY: `p + 64 <= he <= buf.len()`.
            let d = unsafe { _mm512_loadu_si512(ptr.add(p) as *const __m512i) };
            let m = _mm512_cmpeq_epu8_mask(d, cr) | _mm512_cmpeq_epu8_mask(d, lf);
            if m != 0 { return p + m.trailing_zeros() as usize; }
            p += 64;
        }
        find_eol_swar(buf, p, he)
    });
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! find_eol_unrolled {
        ($w:literal, $w2:literal, $buf:expr, $start:expr, $he:expr, |$at:ident| $load:expr, |$v:ident| $mm:expr, |$a:ident, $b:ident| $or:expr) => {{
            let mut p = $start;
            macro_rules! s1 { () => { if p + $w <= $he { let $at = p; let $v = $load; let m = ($mm) as u32; if m != 0 { return p + m.trailing_zeros() as usize; } p += $w; } }; }
            s1!();
            while p + $w2 <= $he {
                let ($at, e0) = (p, { let $at = p; $load }); let e1 = { let $at = $at + $w; $load }; let ($a, $b) = (e0, e1); let $v = $or;
                if ($mm) != 0 { let $v = e0; let m0 = ($mm) as u32; if m0 != 0 { return p + m0.trailing_zeros() as usize; } let $v = e1; return p + $w + (($mm) as u32).trailing_zeros() as usize; }
                p += $w2;
            }
            s1!();
            find_eol_swar($buf, p, $he)
        }};
    }
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn find_eol_avx2(buf: &[u8], start: usize, he: usize) -> usize {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm256_set1_epi8(13), _mm256_set1_epi8(10));
        find_eol_unrolled!(32, 64, buf, start, he, |at| {
            // SAFETY: `at + 32 <= he <= buf.len()`.
            let d = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) };
            _mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))
        }, |v| _mm256_movemask_epi8(v), |a, b| _mm256_or_si256(a, b))
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] #[inline] unsafe fn find_eol_sse42(buf: &[u8], start: usize, he: usize) -> usize {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm_set1_epi8(13), _mm_set1_epi8(10));
        find_eol_unrolled!(16, 32, buf, start, he, |at| {
            // SAFETY: `at + 16 <= he <= buf.len()`.
            let d = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) };
            _mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))
        }, |v| _mm_movemask_epi8(v), |a, b| _mm_or_si128(a, b))
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn find_eol_neon(buf: &[u8], mut p: usize, he: usize) -> usize {
        let (ptr, cr, lf) = (buf.as_ptr(), vdupq_n_u8(13), vdupq_n_u8(10));
        while p + 16 <= he {
            // SAFETY: `p + 16 <= he <= buf.len()`.
            let d = unsafe { vld1q_u8(ptr.add(p)) };
            if vmaxvq_u8(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf))) != 0 { break; }
            p += 16;
        }
        find_eol_swar(buf, p, he)
    });
    #[cfg(not(target_arch = "x86_64"))]
    #[cold] #[inline(never)] fn find_eol_simd(buf: &[u8], start: usize, he: usize) -> usize {
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - start >= 64/32/16`.
        dispatch_simd!(he - start, avx512: return unsafe { find_eol_avx512(buf, start, he) }, avx2: return unsafe { find_eol_avx2(buf, start, he) }, sse42: return unsafe { find_eol_sse42(buf, start, he) }, neon: return unsafe { find_eol_neon(buf, start, he) });
        find_eol_swar(buf, start, he)
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! check_candidates_inline {
        ($chk:expr, $buf:expr, $base:expr, $cand:expr, $he:expr, $name:expr, $lf:expr, $lt:expr, |$vs:ident| $on:expr) => {{
            let mut cand: u64 = $cand as u64;
            let nlen = $name.len();
            while cand != 0 {
                let pos = $base + cand.trailing_zeros() as usize;
                cand &= cand - 1;
                if pos + nlen < $he && $buf[pos + nlen] == b':' && ($buf[pos + nlen - 1] | $lf) == $lt && name_eq_ci_impl::<$chk>(&$buf[pos..pos + nlen], $name) {
                    let $vs = pos + nlen + 1;
                    $on;
                }
            }
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] macro_rules! get_header_tail_check {
        ($w:literal, $ty:ty, $buf:expr, $bp:expr, $hs:expr, $he:expr, $tot:expr, |$at:ident| $load:expr, |$df:ident| $fm:expr, |$de:ident| $eolm:expr, |$base:ident, $cand:ident| $on:expr) => {
            if $bp < $he {
                let (abp, vm) = if $bp + $w <= $tot { ($bp, ((1 as $ty) << ($he - $bp)) - 1) } else {
                    let (abp, sb, eb) = ($tot - $w, $bp - ($tot - $w) + ($bp == $hs) as usize, $he - ($tot - $w));
                    if sb >= eb { return None; } (abp, (if eb >= $w { <$ty>::MAX } else { ((1 as $ty) << eb) - 1 }) & !(((1 as $ty) << sb) - 1))
                };
                let $at = abp; let d = $load; let $df = d; let fm: $ty = ($fm) & vm;
                if fm != 0 { let $de = d; let pe: $ty = if abp > $hs { ($buf[abp - 1] == b'\n') as $ty } else { 0 }; let $cand = (($eolm << 1) | pe) & fm; if $cand != 0 { let $base = abp; $on; } }
            }
        };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] macro_rules! get_header_simd_body {
        ($chk:expr, $w:literal, $ty:ty, $buf:expr, $hs:expr, $he:expr, $name:expr, $feol:ident, |$fm0:ident, $t0:ident, $ptr:ident| ($fv:ident, $tv:ident) = $setup:expr, |$at:ident| $load:expr, |$dm:ident| $mfm:expr, |$dt:ident| $tfm:expr, |$de:ident| $eolm:expr) => {{
            let (tot, $ptr, (($fm0, $t0), (lf0, lt0))) = ($buf.len(), $buf.as_ptr(), (fold_byte($name[0]), fold_byte($name[$name.len() - 1])));
            let (($fv, $tv), mut bp) = ($setup, $hs);
            macro_rules! chk { ($b:expr, $c:expr) => { check_candidates_inline!($chk, $buf, $b, $c, $he, $name, lf0, lt0, |v0| { let vs = trim_leading_ows($buf, v0, $he);
                // SAFETY: caller enabled the SIMD feature for `$feol`.
                let le = unsafe { $feol($buf, vs, $he) }; return Some((finish_value_span($buf, vs, le), le)); }); }; }
            while bp + $w <= $he {
                let $at = bp; let d = $load; let $dm = d; let fm: $ty = $mfm;
                if fm != 0 { let $de = d; let pe: $ty = if bp > $hs { ($buf[bp - 1] == b'\n') as $ty } else { 0 }; let cand = (($eolm << 1) | pe) & fm; if cand != 0 { chk!(bp, cand); } }
                bp += $w;
            }
            get_header_tail_check!($w, $ty, $buf, bp, $hs, $he, tot, |$at| $load, |$dt| $tfm, |$de| $eolm, |b, c| chk!(b, c)); None
        }};
    }
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] unsafe fn get_header_avx512<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let lf = _mm512_set1_epi8(10);
        get_header_simd_body!(CHK, 64, u64, buf, hs, he, name, find_eol_avx512, |fm0, t0, ptr| (fv, tv) = (_mm512_set1_epi8(fm0 as i8), _mm512_set1_epi8(t0 as i8)), |at| {
            // SAFETY: `at + 64 <= buf.len()` in both main loop and tail check.
            unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }
        }, |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(d, lf))
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn get_header_avx2<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let buf = buf.get(..he)?;
        let (ptr, nlen) = (buf.as_ptr(), name.len());
        let ((fm0, t0), (lf0, lt0)) = (fold_byte(name[0]), fold_byte(name[nlen - 1]));
        let (lf, fv, tv) = (_mm256_set1_epi8(10), _mm256_set1_epi8(fm0 as i8), _mm256_set1_epi8(t0 as i8));
        let v0 = 'hit: {
            avx2_scan_128!(
                ptr, hs + 1, he,
                |o| {
                    // SAFETY: `o >= 1` and `o + 32 <= he == buf.len()`.
                    let prev = unsafe { _mm256_loadu_si256(ptr.add(o - 1) as *const __m256i) };
                    // SAFETY: `o + 32 <= he == buf.len()`.
                    let cur = unsafe { _mm256_loadu_si256(ptr.add(o) as *const __m256i) };
                    _mm256_and_si256(_mm256_cmpeq_epi8(prev, lf), _mm256_cmpeq_epi8(_mm256_or_si256(cur, fv), tv))
                },
                |base, m| check_candidates_inline!(CHK, buf, base, m, he, name, lf0, lt0, |vs| break 'hit vs),
                |sb| if buf[sb - 1] == b'\n' && (buf[sb] | fm0) == t0 {
                    check_candidates_inline!(CHK, buf, sb, 1u64, he, name, lf0, lt0, |vs| break 'hit vs);
                }
            );
            return None;
        };
        let vs = trim_leading_ows(buf, v0, he);
        // SAFETY: AVX2 is enabled on this function.
        let le = unsafe { find_eol_avx2(buf, vs, he) };
        Some((finish_value_span(buf, vs, le), le))
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] #[inline] unsafe fn get_header_sse42<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let lf = _mm_set1_epi8(10);
        get_header_simd_body!(CHK, 16, u16, buf, hs, he, name, find_eol_sse42, |fm0, t0, ptr| (fv, tv) = (_mm_set1_epi8(fm0 as i8), _mm_set1_epi8(t0 as i8)), |at| {
            // SAFETY: `at + 16 <= buf.len()` in both main loop and tail check.
            unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }
        }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u16)
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn get_header_neon<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        // SAFETY: static 16-byte bitmask array and NEON is enabled on this function.
        let (bm, lf) = (unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }, vdupq_n_u8(10));
        get_header_simd_body!(CHK, 16, u16, buf, hs, he, name, find_eol_neon, |fm0, t0, ptr| (fv, tv) = (vdupq_n_u8(fm0), vdupq_n_u8(t0)), |at| {
            // SAFETY: NEON is enabled on this function and `at + 16 <= buf.len()`.
            unsafe { vld1q_u8(ptr.add(at)) }
        }, |d| {
            let v = vceqq_u8(vorrq_u8(d, fv), tv);
            // SAFETY: NEON is enabled on this function.
            if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 }
        }, |d| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_movemask(vceqq_u8(vorrq_u8(d, fv), tv), bm) }
        }, |d| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_movemask(vceqq_u8(d, lf), bm) }
        })
    });
    #[inline(never)] fn get_header_swar<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let (nlen, mut pos) = (name.len(), hs);
        while pos < he {
            let le = find_eol_swar(buf, pos, he);
            if pos + nlen < le && buf[pos + nlen] == b':' && name_eq_ci_impl::<CHK>(&buf[pos..pos + nlen], name) {
                let vs = trim_leading_ows(buf, pos + nlen + 1, le);
                return Some((finish_value_span(buf, vs, le), le));
            }
            if le >= he { break; } pos = le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n');
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)] fn find_eol_first_line(buf: &[u8], mut p: usize, he: usize) -> usize {
        if p >= he { return he; }
        let tot = buf.len();
        if tot >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics and `load16_sse2` bounds-checks loads.
            unsafe {
                let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                let at = p.min(tot - 16);
                let d = load16_sse2(buf, at);
                let m = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32) >> (p - at);
                if m != 0 { return (p + m.trailing_zeros() as usize).min(he); }
                p = at + 16;
                while p < he {
                    let at = p.min(tot - 16);
                    let d = load16_sse2(buf, at);
                    let m = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32) >> (p - at);
                    if m != 0 { return (p + m.trailing_zeros() as usize).min(he); }
                    p = at + 16;
                }
                return he;
            }
        }
        find_eol_swar(buf, p, he)
    }
    #[cfg(not(target_arch = "x86_64"))]
    #[inline(always)] fn find_eol_first_line(buf: &[u8], vs: usize, he: usize) -> usize {
        let swar_end = he.min(vs + 32);
        let mut le = find_eol_swar(buf, vs, swar_end);
        if le == swar_end && swar_end < he { le = find_eol_simd(buf, le, he); }
        le
    }
    #[inline(always)] pub(crate) fn first_line_match_fast<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let sl = buf.get(..he)?;
        let tail = sl.get(hs..)?;
        let nlen = name.len();
        if tail.len() <= nlen || tail[nlen] != b':' || !name_eq_ci_impl::<CHK>(&tail[..nlen], name) { return None; }
        let vs = trim_leading_ows(sl, hs + nlen + 1, he);
        let le = find_eol_first_line(sl, vs, he);
        Some((finish_value_span(sl, vs, le), le))
    }
    #[inline(never)] pub(crate) fn get_header_slow<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        if name.is_empty() { return get_header_swar::<CHK>(buf, hs, he, name); }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `buf.len() >= 64/32/16`; `name` is non-empty.
        dispatch_simd!(buf.len(), avx512: return unsafe { get_header_avx512::<CHK>(buf, hs, he, name) }, avx2: return unsafe { get_header_avx2::<CHK>(buf, hs, he, name) }, sse42: return unsafe { get_header_sse42::<CHK>(buf, hs, he, name) }, neon: return unsafe { get_header_neon::<CHK>(buf, hs, he, name) });
        get_header_swar::<CHK>(buf, hs, he, name)
    }

    #[inline(always)] fn parse_port_until_delim(ps: &[u8], mut p: usize) -> Option<(Option<u16>, usize)> {
        let len = ps.len(); if p == len || ps[p] == b'/' || ps[p] == b'?' { return Some((None, p)); }
        let (start, mut val) = (p, 0u32);
        while p < len { let (b, d) = (ps[p], ps[p].wrapping_sub(b'0')); if d <= 9 { val = val * 10 + d as u32; p += 1; if p - start > 5 { return None; } } else if b == b'/' || b == b'?' { break; } else { return None; } }
        (val <= 65_535).then_some((Some(val as u16), p))
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn pchar16_bad_sse2(d: __m128i) -> __m128i {
        // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics.
        unsafe {
            let bad_a = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
            let bad_m = _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(d, _mm_set1_epi8(90)), _mm_set1_epi8(-103)), _mm_cmpeq_epi8(_mm_or_si128(d, _mm_set1_epi8(2)), _mm_set1_epi8(b'>' as i8)));
            _mm_andnot_si128(_mm_cmpeq_epi8(d, _mm_set1_epi8(b'_' as i8)), _mm_and_si128(bad_a, bad_m))
        }
    }
    #[inline(always)] fn build_pq(base: u32, len: usize, qpos: Option<usize>) -> marbhttp_header_secure::uri::PathAndQuery {
        match qpos { Some(q) => marbhttp_header_secure::uri::PathAndQuery { path: Span { off: base, len: q as u32 }, query: Some(Span { off: base + q as u32 + 1, len: (len - q - 1) as u32 }) }, None => marbhttp_header_secure::uri::PathAndQuery { path: Span { off: base, len: len as u32 }, query: None } }
    }
    #[inline(always)] const fn swar_bad_pchar8(w: u64) -> u64 { (w | (swar_out8(w | 0x2020_2020_2020_2020, b'a', b'z') & (swar_out8(w, 0x26, 0x3f) | word_has_mask(w | 0x0202_0202_0202_0202, b'>')) & !word_has_mask(w, b'_'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 { const B: u32 = 0x0101_0101; !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B) }
    #[inline(always)] const fn word_has_mask4(w: u32, c: u8) -> u32 { let z = w ^ (c as u32 * 0x0101_0101); z.wrapping_sub(0x0101_0101) & !z & 0x8080_8080 }
    #[inline(always)] const fn swar_bad_pchar4(w: u32) -> u32 { (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & (swar_out4(w, 0x26, 0x3f) | word_has_mask4(w | 0x0202_0202, b'>')) & !word_has_mask4(w, b'_'))) & 0x8080_8080 }
    #[inline(always)] pub(crate) fn scan_pq_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
        let len = s.len();
        #[cfg(target_arch = "x86_64")] if len >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` bounds-checks loads.
            unsafe {
                let vq = _mm_set1_epi8(b'?' as i8);
                if len <= 32 {
                    let (d0, d1) = (load16_sse2(s, 0), load16_sse2(s, len - 16));
                    if _mm_movemask_epi8(_mm_or_si128(pchar16_bad_sse2(d0), pchar16_bad_sse2(d1))) != 0 { return None; }
                    let q0 = _mm_movemask_epi8(_mm_cmpeq_epi8(d0, vq)) as u32;
                    let qp = if q0 != 0 { Some(q0.trailing_zeros() as usize) } else { let q1 = _mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32; (q1 != 0).then(|| len - 16 + q1.trailing_zeros() as usize) };
                    return Some(build_pq(base_off, len, qp));
                }
                let (mut i, mut qp) = (0usize, None);
                loop {
                    let off = if i + 16 <= len { i } else { len - 16 };
                    let d = load16_sse2(s, off);
                    if _mm_movemask_epi8(pchar16_bad_sse2(d)) != 0 { return None; }
                    if qp.is_none() { let q = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32; if q != 0 { qp = Some(off + q.trailing_zeros() as usize); } }
                    if off + 16 == len { break; }
                    i += 16;
                }
                return Some(build_pq(base_off, len, qp));
            }
        }
        macro_rules! swar_pq { ($n:literal, $rd:ident, $bad:ident, $has:ident) => { if len >= $n { let (w0, w1) = ($rd(s, 0), $rd(s, len - $n)); if ($bad(w0) | $bad(w1)) != 0 { return None; } let q0 = $has(w0, b'?'); let qp = if q0 != 0 { Some((q0.trailing_zeros() as usize) >> 3) } else { let q1 = $has(w1, b'?'); (q1 != 0).then(|| len - $n + ((q1.trailing_zeros() as usize) >> 3)) }; return Some(build_pq(base_off, len, qp)); } }; }
        swar_pq!(8, read_le_u64, swar_bad_pchar8, word_has_mask);
        swar_pq!(4, read_le_u32, swar_bad_pchar4, word_has_mask4);
        let mut qp = None;
        for (i, &b) in s.iter().enumerate() { if !(((b | 0x20).wrapping_sub(b'a') <= 25) || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_') { return None; } else if qp.is_none() && b == b'?' { qp = Some(i); } }
        Some(build_pq(base_off, len, qp))
    }
    #[inline(always)] const fn swar_bad_host8(w: u64) -> u64 { (w | (swar_out8(w | 0x2020_2020_2020_2020, b'a', b'z') & swar_out8(w, b'0', b'9') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] fn scan_regname_prefix(ps: &[u8], a_start: usize) -> Option<usize> {
        let (len, rem) = (ps.len(), ps.len() - a_start);
        #[cfg(target_arch = "x86_64")] if rem >= 16 {
            let (bh0, dm0) = host16_sse2(ps, a_start);
            if bh0 != 0 { let hlen = bh0.trailing_zeros() as usize; return (hlen != 0 && host_short_check(ps, a_start, hlen, 0, dm0 & ((1u32 << hlen) - 1))).then_some(hlen); }
            if (dm0 & 1) != 0 || (dm0 & (dm0 >> 1)) != 0 { return None; }
            let (mut off, mut prev_dot, mut last_dot, max_end) = (16usize, (dm0 >> 15) != 0, if dm0 != 0 { 32 - dm0.leading_zeros() as usize } else { 0 }, rem.min(255));
            while off + 16 <= max_end {
                let (bh, dm) = host16_sse2(ps, a_start + off);
                if bh != 0 {
                    let (h, d) = { let h = bh.trailing_zeros() as usize; (h, dm & ((1u32 << h) - 1)) };
                    let hlen = off + h;
                    if (prev_dot && (h == 0 || (d & 1) != 0)) || (d & (d >> 1)) != 0 || (h > 0 && ((d >> (h - 1)) & 1) != 0) { return None; }
                    let (mut cur_ld, mut di) = (last_dot, d);
                    while di != 0 {
                        let dp = off + di.trailing_zeros() as usize;
                        if dp - cur_ld > 63 { return None; }
                        cur_ld = dp + 1;
                        di &= di - 1;
                    }
                    return (hlen - cur_ld <= 63 && !ps[a_start + cur_ld].is_ascii_digit()).then_some(hlen);
                }
                if (prev_dot && (dm & 1) != 0) || (dm & (dm >> 1)) != 0 { return None; }
                if dm != 0 {
                    let mut di = dm;
                    while di != 0 {
                        let dp = off + di.trailing_zeros() as usize;
                        if dp - last_dot > 63 { return None; }
                        last_dot = dp + 1;
                        di &= di - 1;
                    }
                } else if off + 16 - last_dot > 63 { return None; }
                prev_dot = (dm >> 15) != 0;
                off += 16;
            }
            let mut i = off;
            while i < max_end {
                let b = ps[a_start + i];
                if b == b'.' { if prev_dot || i - last_dot > 63 { return None; } (prev_dot, last_dot) = (true, i + 1); }
                else if ((b | 0x20).wrapping_sub(b'a') <= 25) || b.wrapping_sub(b'0') <= 9 || b == b'-' { prev_dot = false; } else { break; }
                i += 1;
            }
            if i == 255 && rem > 255 {
                let b = ps[a_start + 255];
                if b == b'.' || ((b | 0x20).wrapping_sub(b'a') <= 25) || b.wrapping_sub(b'0') <= 9 || b == b'-' { return None; }
            }
            return (!prev_dot && i - last_dot <= 63 && !ps[a_start + last_dot].is_ascii_digit()).then_some(i);
        }
        if rem >= 8 {
            let (w0, b0) = { let w = read_le_u64(ps, a_start); (w, swar_bad_host8(w)) };
            if b0 != 0 {
                let hlen = (b0.trailing_zeros() as usize) >> 3; if hlen == 0 { return None; }
                let d0 = word_has_mask(w0, b'.') & (u64::MAX >> (64 - (hlen << 3)));
                if (d0 & 0x80) != 0 || (d0 & (d0 >> 8)) != 0 || ((d0 >> ((hlen - 1) << 3)) & 0x80) != 0 { return None; }
                return (!ps[a_start + if d0 == 0 { 0 } else { 8 - (d0.leading_zeros() as usize >> 3) }].is_ascii_digit()).then_some(hlen);
            }
            if rem <= 15 {
                let (w1, b1) = { let w = read_le_u64(ps, len - 8); (w, swar_bad_host8(w)) };
                let hlen = if b1 != 0 { rem - 8 + ((b1.trailing_zeros() as usize) >> 3) } else { rem };
                if hlen < 8 { return None; }
                let (d0, tn) = (word_has_mask(w0, b'.'), hlen - (rem - 8));
                let d1 = word_has_mask(w1, b'.') & (u64::MAX >> (64 - (tn << 3)));
                if (d0 & 0x80) != 0 || (d0 & (d0 >> 8)) != 0 || (d1 & (d1 >> 8)) != 0 || ((d1 >> ((tn - 1) << 3)) & 0x80) != 0 { return None; }
                let ls = if d1 != 0 { rem - (d1.leading_zeros() as usize >> 3) } else if d0 != 0 { 8 - (d0.leading_zeros() as usize >> 3) } else { 0 };
                return (!ps[a_start + ls].is_ascii_digit()).then_some(hlen);
            }
        }
        let (mut i, mut prev_dot, mut ls) = (a_start, false, a_start);
        while i < len {
            let b = ps[i];
            if b == b'.' { if i == a_start || prev_dot || i - ls > 63 { return None; } (prev_dot, ls) = (true, i + 1); }
            else if ((b | 0x20).wrapping_sub(b'a') <= 25) || b.wrapping_sub(b'0') <= 9 || b == b'-' { prev_dot = false; } else { break; }
            i += 1;
        }
        let hlen = i - a_start;
        (hlen > 0 && hlen <= 255 && i - ls <= 63 && !prev_dot && !ps[ls].is_ascii_digit()).then_some(hlen)
    }
    #[cfg(target_arch = "x86_64")] #[inline(always)] fn scan_ipv6_fast_sse2(ps: &[u8], start: usize) -> Option<usize> {
        let (len, mut off, mut rb, mut col, mut bad) = (ps.len(), start, 0u64, 0u64, 0u64);
        // SAFETY: SSE2 is baseline on x86_64; register-only intrinsics and `load16_sse2` bounds-checks loads.
        unsafe {
            let (vrb, vcol, v80, vn119, v20, v31, vn123) = (_mm_set1_epi8(b']' as i8), _mm_set1_epi8(b':' as i8), _mm_set1_epi8(80), _mm_set1_epi8(-119), _mm_set1_epi8(0x20), _mm_set1_epi8(31), _mm_set1_epi8(-123));
            let mut shift = 0u32;
            while shift < 48 && off + 16 <= len {
                let d = load16_sse2(ps, off);
                let cv = _mm_cmpeq_epi8(d, vcol);
                let bd = _mm_cmpgt_epi8(_mm_add_epi8(d, v80), vn119);
                let bh = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, v20), v31), vn123);
                let r = (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vrb)) as u32) as u64;
                rb |= r << shift;
                col |= ((_mm_movemask_epi8(cv) as u32) as u64) << shift;
                bad |= ((_mm_movemask_epi8(_mm_andnot_si128(cv, _mm_and_si128(bd, bh))) as u32) as u64) << shift;
                off += 16; shift += 16;
                if r != 0 { break; }
            }
            if rb == 0 && shift < 48 && off < len {
                for (i, &b) in ps[off..len.min(start + 48)].iter().enumerate() {
                    let bit = 1u64 << (shift as usize + i);
                    if b == b']' { rb |= bit; break; } else if b == b':' { col |= bit; } else if !b.is_ascii_hexdigit() { bad |= bit; }
                }
            }
        }
        if rb == 0 { return None; }
        let n = rb.trailing_zeros() as usize;
        if !(2..=39).contains(&n) { return None; }
        let mask = (1u64 << n) - 1;
        if (bad & mask) != 0 { return None; }
        let (c, last) = (col & mask, 1u64 << (n - 1));
        let dc = c & (c >> 1);
        if (c & (c >> 1) & (c >> 2)) != 0 || (dc & dc.wrapping_sub(1)) != 0 || ((c & 1) != 0 && (c & 2) == 0) || ((c & last) != 0 && (c & (last >> 1)) == 0) { return None; }
        let h = (!c) & mask; let h1 = h & (h >> 1);
        if (h1 & (h1 >> 2) & (h >> 4)) != 0 { return None; }
        let g = (h & !(h << 1)).count_ones();
        (if dc != 0 { g < 8 } else { g == 8 }).then_some(start + n)
    }
    #[inline(always)] fn scan_host_kind(ps: &[u8], a_start: usize) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
        if ps[a_start] == b'[' {
            #[cfg(target_arch = "x86_64")] return scan_ipv6_fast_sse2(ps, a_start + 1).map(|c| (c - a_start + 1, marbhttp_header_secure::uri::HostKind::Ipv6));
            #[cfg(not(target_arch = "x86_64"))] return None;
        }
        scan_regname_prefix(ps, a_start).map(|h| (h, marbhttp_header_secure::uri::HostKind::RegName))
    }
    #[inline(always)] pub(crate) fn parse_target_fast(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
        use marbhttp_header_secure::uri::{Authority, ParsedTarget, PathAndQuery, TargetForm};
        let len = ps.len(); if len == 0 { return None; }
        if ps[0] == b'/' {
            let pq = if len == 1 { PathAndQuery { path: Span { off: base_off, len: 1 }, query: None } } else if ps[1] == b'/' { return None; } else { scan_pq_fast(ps, base_off)? };
            return Some(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(pq) });
        }
        if len < 8 { return None; }
        let w = read_le_u64(ps, 0);
        let ss = if w == u64::from_le_bytes(*b"https://") { 5 } else if (w & 0xFF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"http://\0") { 4 } else { return None };
        let a_start = ss + 3; if a_start >= len { return None; }
        let (host_len, kind) = scan_host_kind(ps, a_start)?;
        let mut p = a_start + host_len;
        let port = if p < len && ps[p] == b':' { let (pt, np) = parse_port_until_delim(ps, p + 1)?; p = np; pt } else { None };
        let pq = if p == len { None } else if ps[p] == b'/' || ps[p] == b'?' { Some(scan_pq_fast(&ps[p..], base_off + p as u32)?) } else { return None };
        Some(ParsedTarget { form: TargetForm::Absolute, scheme: Some(Span { off: base_off, len: ss as u32 }), authority: Some(Authority { host: Span { off: base_off + a_start as u32, len: host_len as u32 }, port, kind }), path_and_query: pq })
    }
    #[inline(always)] pub(crate) fn parse_authority_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::Authority> {
        let len = s.len(); if len == 0 || len > 255 { return None; }
        let (hl, kind) = scan_host_kind(s, 0)?;
        let port = if hl == len { None } else if s[hl] == b':' { let (pt, np) = parse_port_until_delim(s, hl + 1)?; if np != len { return None; } pt } else { return None };
        Some(marbhttp_header_secure::uri::Authority { host: Span { off: base_off, len: hl as u32 }, port, kind })
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub(crate) enum PathScanResult { Clean, NeedsNorm(usize), HasNul }
    #[inline(always)] fn is_dot_segment_at(p: &[u8], d: usize) -> bool { match p.get(d + 1) { None | Some(b'/') => true, Some(b'.') => matches!(p.get(d + 2), None | Some(b'/')), _ => false } }
    #[inline(always)] fn scan_path_impl<const NORM: bool>(path: &[u8]) -> PathScanResult {
        let (len, mut i, mut prev_sl) = (path.len(), 0usize, false);
        #[cfg(target_arch = "x86_64")] if len >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` bounds-checks loads.
            unsafe {
                let (vz, vp, vs, vd, mut ps) = (_mm_setzero_si128(), _mm_set1_epi8(b'%' as i8), _mm_set1_epi8(b'/' as i8), _mm_set1_epi8(b'.' as i8), 0u32);
                while i + 16 <= len {
                    let d = load16_sse2(path, i);
                    if _mm_movemask_epi8(_mm_cmpeq_epi8(d, vz)) != 0 { return PathScanResult::HasNul; }
                    let mut dirty = usize::MAX;
                    let pm = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vp)) as u32;
                    if pm != 0 { dirty = i + pm.trailing_zeros() as usize; }
                    if NORM {
                        let sm = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vs)) as u32; let aft = (sm << 1) | ps;
                        let dd = aft & sm;
                        if dd != 0 { dirty = dirty.min(i + dd.trailing_zeros() as usize); }
                        let mut da = aft & (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vd)) as u32);
                        while da != 0 {
                            let at = i + da.trailing_zeros() as usize;
                            if at >= dirty { break; }
                            if is_dot_segment_at(path, at) { dirty = at; break; }
                            da &= da - 1;
                        }
                        ps = (sm >> 15) & 1;
                    }
                    if dirty != usize::MAX { return PathScanResult::NeedsNorm(dirty); }
                    i += 16;
                }
                prev_sl = ps != 0;
            }
        }
        while i + 8 <= len {
            let w = read_le_u64(path, i);
            if word_has_mask(w, 0) != 0 { return PathScanResult::HasNul; }
            let mut dirty = usize::MAX;
            let pm = word_has_mask(w, b'%');
            if pm != 0 { dirty = i + ((pm.trailing_zeros() as usize) >> 3); }
            if NORM {
                let sm = word_has_mask(w, b'/'); let aft = (sm << 8) | if prev_sl { 0x80 } else { 0 };
                let dd = aft & sm;
                if dd != 0 { dirty = dirty.min(i + ((dd.trailing_zeros() as usize) >> 3)); }
                let mut da = aft & word_has_mask(w, b'.');
                while da != 0 {
                    let at = i + ((da.trailing_zeros() as usize) >> 3);
                    if at >= dirty { break; }
                    if is_dot_segment_at(path, at) { dirty = at; break; }
                    da &= da - 1;
                }
                prev_sl = (sm & (0x80u64 << 56)) != 0;
            }
            if dirty != usize::MAX { return PathScanResult::NeedsNorm(dirty); }
            i += 8;
        }
        while i < len {
            let b = path[i]; if b == 0 { return PathScanResult::HasNul; } else if b == b'%' { return PathScanResult::NeedsNorm(i); }
            if NORM { if b == b'/' { if prev_sl { return PathScanResult::NeedsNorm(i); } prev_sl = true; } else { if prev_sl && b == b'.' && is_dot_segment_at(path, i) { return PathScanResult::NeedsNorm(i); } prev_sl = false; } }
            i += 1;
        }
        PathScanResult::Clean
    }
    #[inline(always)] pub(crate) fn scan_percent_or_nul(input: &[u8]) -> PathScanResult { scan_path_impl::<false>(input) }
    #[inline(always)] pub(crate) fn scan_path_fast(path: &[u8]) -> PathScanResult { scan_path_impl::<true>(path) }
}
