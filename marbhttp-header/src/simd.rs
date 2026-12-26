//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.

use crate::ensure;

use crate::span::{Error, Header, ParseCursor, RequestHead, ResponseHead, Span};
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use arch::*;
#[cfg(target_arch = "aarch64")]
use core::arch::aarch64 as arch;
#[cfg(target_arch = "x86")]
use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64 as arch;
use core::mem::MaybeUninit;
use marbhttp_header_secure::{
    _swar::{swar_bad_alnum8, word_has_mask},
    trim_ows as trim_ows_slice, HeadMeta,
};
pub(crate) const MAX_TOTAL: usize = 1_048_576;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const TCHAR_A_NO_US: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];
macro_rules! def_get_le {
    ($($g:ident, $r:ident : $ty:ty, $n:literal);* $(,)?) => {
        $(
            #[inline(always)]
            pub(crate) fn $g(b: &[u8], off: usize) -> Option<$ty> {
                b.get(off..)?.first_chunk::<$n>().copied().map(<$ty>::from_le_bytes)
            }
            #[inline(always)]
            pub(crate) fn $r(b: &[u8], off: usize) -> $ty {
                $g(b, off).unwrap_or(0)
            }
        )*
    };
}
def_get_le!(
    get_le_u16, read_le_u16: u16, 2;
    get_le_u32, read_le_u32: u32, 4;
    get_le_u64, read_le_u64: u64, 8
);
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load16_sse2(b: &[u8], off: usize) -> __m128i {
    // SAFETY: SSE2 baseline on x86_64; caller guarantees `off + 16 <= b.len()`.
    unsafe { _mm_loadu_si128(b.as_ptr().add(off).cast()) }
}
#[inline(always)]
pub(crate) fn path_stop_mask(x: u64) -> u64 {
    ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64)) & 0x8080_8080_8080_8080u64
}
pub(crate) enum PathScan {
    Space(usize),
    Invalid,
    Eof,
}
#[inline(always)]
pub(crate) fn path_scan(buf: &[u8], mut pos: usize) -> PathScan {
    let total = buf.len();
    // SAFETY: SSE2 is baseline on x86_64; each `c` from `first_chunk::<16>()` is 16 bytes.
    #[cfg(target_arch = "x86_64")]
    if total.saturating_sub(pos) >= 16 {
        unsafe {
            let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
            while let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<16>) {
                let s = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(_mm_loadu_si128(c.as_ptr().cast()), v_off), v_lim)) as u32;
                if s != 0 {
                    let o = (s.trailing_zeros() as usize) & 15;
                    return if c[o] == b' ' { PathScan::Space(pos + o) } else { PathScan::Invalid };
                }
                pos += 16;
            }
        }
    }
    while pos + 8 <= total {
        let w = read_le_u64(buf, pos);
        let stop = path_stop_mask(w);
        if stop != 0 {
            let sh = stop.trailing_zeros() & !7;
            return if (w >> sh) as u8 == b' ' { PathScan::Space(pos + (sh as usize >> 3)) } else { PathScan::Invalid };
        }
        pos += 8;
    }
    while pos < total {
        let b = buf[pos];
        if b == b' ' {
            return PathScan::Space(pos);
        } else if !(33..=126).contains(&b) {
            return PathScan::Invalid;
        }
        pos += 1;
    }
    PathScan::Eof
}
#[inline(always)]
pub(crate) fn slice_as_uninit_mut<T: Copy>(s: &mut [T]) -> &mut [MaybeUninit<T>] {
    // SAFETY: `T: Copy` has identical layout to `MaybeUninit<T>` and `s` is uniquely borrowed.
    unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast(), s.len()) }
}
#[inline(always)]
pub(crate) unsafe fn assume_init_slice<T>(s: &[MaybeUninit<T>], n: usize) -> &[T] {
    debug_assert!(n <= s.len());
    // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
    unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<T>(), n) }
}
#[inline(always)]
pub(crate) unsafe fn assume_init_slice_mut<T>(s: &mut [MaybeUninit<T>], n: usize) -> &mut [T] {
    debug_assert!(n <= s.len());
    // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
    unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast::<T>(), n) }
}
#[inline(always)]
pub(crate) unsafe fn ascii_str_unchecked(b: &[u8]) -> &str {
    // SAFETY: caller guarantees `b` is valid ASCII/UTF-8.
    unsafe { core::str::from_utf8_unchecked(b) }
}
#[inline(always)]
pub(crate) unsafe fn span_str_unchecked(b: &[u8], s: Span) -> &str {
    // SAFETY: caller guarantees `b[s]` is valid ASCII/UTF-8 and in bounds.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(b.as_ptr().add(s.off as usize), s.len as usize)) }
}
#[inline(always)]
pub(crate) fn ascii_or_empty(sl: &[u8]) -> &str {
    if sl.is_ascii() {
        // SAFETY: `sl.is_ascii()` guarantees valid UTF-8.
        unsafe { core::str::from_utf8_unchecked(sl) }
    } else {
        ""
    }
}
#[inline(always)]
pub(crate) fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && name_eq_ci_unchecked(a, b)
}
#[inline(always)]
pub(crate) const fn is_qdtext(c: u8) -> bool {
    !marbhttp_header_secure::_swar::is_ctl_byte(c)
}
#[inline(always)]
pub(crate) fn fold_byte(b: u8) -> (u8, u8) {
    if b.is_ascii_alphabetic() {
        (0x20, b | 0x20)
    } else {
        (0, b)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn dec_range_u64(end: *const u8, n: usize) -> u64 {
    use crate::range::{swar_dec4_le, swar_dec8_le};
    // SAFETY: caller guarantees `base >= 6`, `o >= n`, and `1 <= n <= 18`, keeping all backward loads within `input` at offset >= 3.
    unsafe {
        macro_rules! d4 {
            ($p:expr, $k:expr) => {
                swar_dec4_le(core::ptr::read_unaligned(($p).sub(4).cast::<u32>()).to_le() & (0x0f0f_0f0fu32 << ((4 - ($k)) << 3)))
            };
        }
        macro_rules! d8 {
            ($p:expr, $k:expr) => {
                swar_dec8_le(core::ptr::read_unaligned(($p).sub(8).cast::<u64>()).to_le() & (0x0f0f_0f0f_0f0f_0f0fu64 << ((8 - ($k)) << 3)))
            };
        }
        if n <= 4 {
            d4!(end, n)
        } else if n <= 8 {
            d8!(end, n)
        } else if n <= 16 {
            (if n <= 12 { d4!(end.sub(8), n - 8) } else { d8!(end.sub(8), n - 8) }) * 100_000_000 + d8!(end, 8)
        } else {
            d4!(end.sub(16), n - 16) * 10_000_000_000_000_000 + d8!(end.sub(8), 8) * 100_000_000 + d8!(end, 8)
        }
    }
}
#[inline(always)]
pub(crate) fn find_etag_stop(b: &[u8], mut i: usize) -> Option<usize> {
    let len = b.len();
    while i + 8 <= len {
        let w = read_le_u64(b, i);
        let bad = (w.wrapping_sub(0x2121_2121_2121_2121) & !w & 0x8080_8080_8080_8080) | word_has_mask(w, b'"') | word_has_mask(w, 0x7f);
        if bad != 0 {
            return Some(i + ((bad.trailing_zeros() as usize) >> 3));
        }
        i += 8;
    }
    while i < len {
        if b[i] == b'"' || b[i] < 0x21 || b[i] == 0x7f {
            return Some(i);
        }
        i += 1;
    }
    None
}
#[inline]
pub(crate) fn scan_token_end(input: &[u8], mut i: usize) -> usize {
    while let Some(c) = input.get(i..).and_then(<[u8]>::first_chunk::<8>) {
        let w = u64::from_le_bytes(*c);
        let ok = word_has_mask(w, b'-') | word_has_mask(w, b'.') | word_has_mask(w, b'+') | word_has_mask(w, b'_');
        let bad = swar_bad_alnum8(w) & !ok;
        if bad != 0 {
            let o = (bad.trailing_zeros() as usize) >> 3;
            i += o;
            if !crate::TOKEN_MAP[c[o] as usize] {
                return i;
            }
            i += 1;
            continue;
        }
        i += 8;
    }
    while i < input.len() && crate::TOKEN_MAP[input[i] as usize] {
        i += 1;
    }
    i
}
#[inline(always)]
pub(crate) fn scan_quoted_string_end(b: &[u8], i: usize) -> Option<usize> {
    marbhttp_header_secure::_swar::scan_quoted_end(b, i)
}
#[inline(always)]
unsafe fn write_header_at(dst: *mut Header, ns: usize, ne: usize, vs: usize, ve: usize) {
    // SAFETY: caller guarantees `dst` is valid for writes.
    unsafe {
        dst.write(Header { name: Span { off: ns as u32, len: (ne - ns) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } });
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
trait HeaderOut<'b>: Sized {
    unsafe fn write_at(dst: *mut Self, ptr: *const u8, ns: usize, ne: usize, vs: usize, ve: usize);
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<'b> HeaderOut<'b> for Header {
    #[inline(always)]
    unsafe fn write_at(dst: *mut Self, _: *const u8, ns: usize, ne: usize, vs: usize, ve: usize) {
        // SAFETY: caller guarantees `dst` is valid for writes.
        unsafe {
            write_header_at(dst, ns, ne, vs, ve);
        }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<'b> HeaderOut<'b> for crate::Header<'b> {
    #[inline(always)]
    unsafe fn write_at(dst: *mut Self, ptr: *const u8, ns: usize, ne: usize, vs: usize, ve: usize) {
        // SAFETY: caller guarantees `dst` is valid for writes and `ptr..` covers valid ASCII name `[ns..ne]` and value `[vs..ve]` for `'b`.
        unsafe {
            dst.write(crate::Header { name: core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ns), ne - ns)), value: core::slice::from_raw_parts(ptr.add(vs), ve - vs) });
        }
    }
}
#[inline(always)]
fn parse_compat_in_place<'b, const RESTORE_ON_ERR: bool, R>(
    buf: &'b [u8], dst: &mut [MaybeUninit<crate::Header<'b>>], parse: impl FnOnce(&mut [MaybeUninit<Header>]) -> Result<(R, usize), Error>,
) -> Result<(R, usize), Error> {
    const {
        assert!(core::mem::size_of::<crate::Header<'static>>() >= core::mem::size_of::<Header>() && core::mem::align_of::<crate::Header<'static>>() >= core::mem::align_of::<Header>());
    }
    let (len, base_ptr) = (dst.len(), dst.as_mut_ptr());
    // SAFETY: `crate::Header` has size >= and alignment >= `Header`; `base_ptr` is uniquely borrowed for `len` `crate::Header` elements.
    let spans = unsafe { core::slice::from_raw_parts_mut(base_ptr.cast::<MaybeUninit<Header>>(), len) };
    match parse(spans) {
        Ok((ret, count)) => {
            debug_assert!(count <= len);
            // SAFETY: `spans` is no longer used; expanding backwards from `count - 1` down to `0` ensures writes to `crate::Header` never clobber unread `Header` elements.
            unsafe {
                let (bptr, sp_ptr, out_ptr, mut i) = (buf.as_ptr(), base_ptr.cast::<Header>(), base_ptr.cast::<crate::Header<'b>>(), count);
                while i > 0 {
                    i -= 1;
                    let h = sp_ptr.add(i).read();
                    out_ptr.add(i).write(crate::Header {
                        name: core::str::from_utf8_unchecked(core::slice::from_raw_parts(bptr.add(h.name.off as usize), h.name.len as usize)),
                        value: core::slice::from_raw_parts(bptr.add(h.value.off as usize), h.value.len as usize),
                    });
                }
            }
            Ok((ret, count))
        }
        Err(e) => {
            if RESTORE_ON_ERR {
                let dirty = len.min(buf.len() / 2 + 1);
                // SAFETY: restoring valid `EMPTY_HEADER` into any prefix slots that `parse` may have overwritten with `Header` bytes.
                unsafe {
                    let out_ptr = base_ptr.cast::<crate::Header<'b>>();
                    for i in 0..dirty {
                        out_ptr.add(i).write(crate::EMPTY_HEADER);
                    }
                }
            }
            Err(e)
        }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! simd_block_scanner {
    (@name_mask avx512, $sc:ident, $dat:expr) => {
        _mm512_cmpeq_epi8_mask(
            _mm512_and_si512(
                _mm512_shuffle_epi8($sc.4, $dat),
                _mm512_shuffle_epi8($sc.5, _mm512_and_si512(_mm512_srli_epi16::<4>($dat), $sc.2)),
            ),
            $sc.3,
        )
    };
    (@val_mask avx512, $sc:ident, $dat:expr) => {
        _mm512_cmplt_epu8_mask($dat, $sc.0) | _mm512_cmpeq_epu8_mask($dat, $sc.1)
    };
    (@name_mask avx2, $sc:ident, $dat:expr) => {
        _mm256_movemask_epi8(_mm256_cmpeq_epi8(
            _mm256_and_si256(
                _mm256_shuffle_epi8($sc.4, $dat),
                _mm256_shuffle_epi8($sc.5, _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.2)),
            ),
            $sc.3,
        )) as u32
    };
    (@val_vec avx2, $sc:ident, $dat:expr) => {
        _mm256_cmpgt_epi8($sc.1, _mm256_add_epi8($dat, $sc.0))
    };
    (@val_mask avx2, $sc:ident, $dat:expr) => {
        _mm256_movemask_epi8(simd_block_scanner!(@val_vec avx2, $sc, $dat)) as u32
    };
    (@name_mask sse42, $sc:ident, $dat:expr) => {
        _mm_movemask_epi8(_mm_cmpeq_epi8(
            _mm_and_si128(
                _mm_shuffle_epi8($sc.4, $dat),
                _mm_shuffle_epi8($sc.5, _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.2)),
            ),
            $sc.3,
        )) as u16
    };
    (@val_mask sse42, $sc:ident, $dat:expr) => {
        _mm_movemask_epi8(_mm_cmpgt_epi8($sc.1, _mm_add_epi8($dat, $sc.0))) as u16
    };
    (@init avx512, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
        let mut $sc = {
            let z = _mm512_setzero_si512();
            (
                _mm512_set1_epi8(32i8),
                _mm512_set1_epi8(127i8),
                _mm512_set1_epi8(15i8),
                z,
                _mm512_broadcast_i32x4(_mm_loadu_si128($ta as *const __m128i)),
                _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)),
                z,
            )
        };
        let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4);
    };
    (@init avx2, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
        let mut $sc = {
            let z = _mm256_setzero_si256();
            (
                _mm256_set1_epi8(1),
                _mm256_set1_epi8(33),
                _mm256_set1_epi8(15),
                z,
                _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)),
                z,
            )
        };
        let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u32, u32, u8) = (0, 0, 0, 4);
    };
    (@init sse42, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
        let mut $sc = {
            let z = _mm_setzero_si128();
            (
                _mm_set1_epi8(1),
                _mm_set1_epi8(33),
                _mm_set1_epi8(15),
                z,
                _mm_loadu_si128($ta as *const __m128i),
                _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i),
                z,
            )
        };
        let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u16, u16, u8) = (0, 0, 0, 4);
    };
    (@load avx512, $ptr:expr, $bp:expr) => {
        _mm512_loadu_si512(($ptr).add($bp) as *const __m512i)
    };
    (@load avx2, $ptr:expr, $bp:expr) => {
        _mm256_loadu_si256(($ptr).add($bp) as *const __m256i)
    };
    (@load sse42, $ptr:expr, $bp:expr) => {
        _mm_loadu_si128(($ptr).add($bp) as *const __m128i)
    };
    (@val_refill $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
        loop {
            let (full, bp) = ($total - $sp >= $w, if $total - $sp >= $w { $sp } else { $total - $w });
            $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp);
            let m = simd_block_scanner!(@val_mask $isa, $sc, $sc.6);
            if full && m == 0 {
                $sp += $w;
                if $sp >= $total {
                    $on_eof;
                }
                continue;
            }
            ($be, $bv, $ms) = (bp + $w, m, ($ms & 4) | 2);
            break;
        }
    };
    (@scan_name $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bn:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
        loop {
            if !($sp < $be) {
                let bp = if $total - $sp >= $w { $sp } else { $total - $w };
                $be = bp + $w;
                $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp);
                $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6);
                $ms = ($ms & 4) | 1;
            } else if ($ms & 1) == 0 {
                $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6);
                $ms |= 1;
            }
            let comb = $bn >> ($w - ($be - $sp));
            if comb == 0 {
                if $be >= $total {
                    $on_eof;
                }
                $sp = $be;
                continue;
            }
            break $sp + comb.trailing_zeros() as usize;
        }
    };
    (@check_val_eol $ptr:expr, $total:expr, $sp:ident, $at:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr, $on_inv:expr) => {
        if $at + 1 < $total {
            let w = core::ptr::read_unaligned($ptr.add($at) as *const u16).to_le();
            if w == u16::from_le_bytes(*b"\r\n") {
                break ($at, true, $at + 2);
            }
            if (w as u8) == b'\n' {
                break ($at, false, $at + 1);
            }
            if (w as u8) == b'\t' || (w as u8) >= 0x80 {
                $sp = $at + 1;
                continue;
            }
            $on_inv;
        }
        match *$ptr.add($at) {
            b'\n' => break ($at, false, $at + 1),
            b'\r' => {
                let $cr_at = $at;
                $on_cr_eof;
            }
            b'\t' | 0x80..=0xff => {
                $on_eof;
            }
            _ => $on_inv,
        }
    };
    (@scan_value $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr) => {
        loop {
            if !($sp < $be) {
                simd_block_scanner!(@val_refill $isa, $w, $sc, $ptr, $total, $sp, $be, $bv, $ms, $on_eof);
            } else if ($ms & 2) == 0 {
                $bv = simd_block_scanner!(@val_mask $isa, $sc, $sc.6);
                $ms |= 2;
            }
            let comb = $bv >> ($w - ($be - $sp));
            if comb == 0 {
                if $be >= $total {
                    $on_eof;
                }
                $sp = $be;
                continue;
            }
            let at = $sp + comb.trailing_zeros() as usize;
            simd_block_scanner!(@check_val_eol $ptr, $total, $sp, at, $on_eof, |$cr_at| $on_cr_eof, return Err(Error::Invalid));
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
unsafe fn trim_ows_slow(ptr: *const u8, mut vs: usize, mut ve: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `vs <= ve <= buf.len()`.
    unsafe {
        while vs < ve && *ptr.add(vs) <= b' ' {
            vs += 1;
        }
        while ve > vs && *ptr.add(ve - 1) <= b' ' {
            ve -= 1;
        }
        (vs, ve)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn trim_ows_fast(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `colon_pos + 1 <= eol_pos < buf.len()`.
    unsafe {
        let (mut vs, mut ve) = (colon_pos + 1 + (*ptr.add(colon_pos + 1) == b' ') as usize, eol_pos);
        if (*ptr.add(vs) <= b' ') | (*ptr.add(ve - 1) <= b' ') {
            (vs, ve) = trim_ows_slow(ptr, vs, ve);
        }
        (vs, ve)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! hdr_line_check {
    ($stop_us:expr, $track_crlf:expr, $ptr:expr, $total:expr, $pos:expr, $cp:expr, $full:expr, $on_inc:expr, $on_inv:expr, $on_tmh:expr, $on_lf:expr, $on_done:expr, $on_us:expr) => {{
        let b = *$ptr.add($cp);
        if $cp == $pos {
            if b == b'\r' {
                if $pos + 1 >= $total {
                    $on_inc;
                } else if *$ptr.add($pos + 1) != b'\n' {
                    $on_inv;
                } else {
                    $pos += 2;
                    $on_done;
                }
            }
            if b == b'\n' {
                if $track_crlf {
                    $on_lf;
                }
                $pos += 1;
                $on_done;
            }
            if $stop_us && b == b'_' {
                if $full {
                    $on_tmh;
                }
                $on_us;
            }
            $on_inv;
        }
        if $full {
            $on_tmh;
        }
        if b != b':' {
            if $stop_us && b == b'_' {
                $on_us;
            }
            $on_inv;
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! packed_headers_loop {
    (
        $lbl:lifetime, $fused:expr, $is_resp:expr, $buf:ident, $pos:ident, $headers:ident, $total:ident, $ptr:ident,
        $all_crlf:expr, $on_lf:expr, $on_val_cr:ident => $upd_cr:expr,
        |$hcur_e:ident, $hend_e:ident| $scan_name:expr,
        |$sp_init:ident| $scan_val:expr
    ) => {{
        let hstart = $headers.as_mut_ptr().cast::<Header>();
        let (mut hcur, hend) = (hstart, hstart.add($headers.len()));
        let slm = if $is_resp {
            marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP
        } else {
            marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ
        };
        let (mut sec_mask, mut sec_ok) = (0u64, $fused);
        macro_rules! do_us {
            () => {{
                let us_idx = hcur.offset_from(hstart) as usize;
                let (p, hc, ac) = match fused_underscore_tail($buf, $pos, hcur, hend, $all_crlf) {
                    Ok(v) => v,
                    Err(e) => break $lbl Err(e),
                };
                break $lbl Ok((p, hc.offset_from(hstart) as usize, ac, us_idx, 0u64, false));
            }};
        }
        loop {
            if $pos >= $total {
                break $lbl Err(Error::Incomplete);
            }
            let ($hcur_e, $hend_e) = (hcur, hend);
            let colon_pos = $scan_name;
            hdr_line_check!(
                $fused,
                $fused,
                $ptr,
                $total,
                $pos,
                colon_pos,
                hcur >= hend,
                break $lbl Err(Error::Incomplete),
                break $lbl Err(Error::Invalid),
                break $lbl Err(Error::TooManyHeaders),
                $on_lf,
                break,
                do_us!()
            );
            let (eol_pos, $on_val_cr, next_pos) = {
                let $sp_init = colon_pos + 1;
                $scan_val
            };
            if $fused {
                $upd_cr;
            }
            let (vs, ve) = trim_ows_fast($ptr, colon_pos, eol_pos);
            write_header_at(hcur, $pos, colon_pos, vs, ve);
            if $fused {
                let _i = hcur.offset_from(hstart) as usize;
                let _n = colon_pos - $pos;
                sec_ok &= (_i | _n) < 64;
                sec_mask |= ((slm >> (_n & 63)) & 1) << (_i & 63);
            }
            hcur = hcur.add(1);
            $pos = next_pos;
        }
        let cnt = hcur.offset_from(hstart) as usize;
        Ok(($pos, cnt, if $fused { $all_crlf } else { true }, cnt, sec_mask, sec_ok))
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! avx2_init_sc {
    ($sc:ident, $ta:expr) => {
        let $sc = (
            _mm256_set1_epi8(1),
            _mm256_set1_epi8(33),
            _mm256_set1_epi8(15),
            _mm256_setzero_si256(),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(($ta).cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! packed_headers_avx2_eager {
    (@load_both 64, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
        let (d0, d1) = (
            simd_block_scanner!(@load avx2, $ptr, $bp),
            simd_block_scanner!(@load avx2, $ptr, $bp + 32),
        );
        $bn = (simd_block_scanner!(@name_mask avx2, $sc, d0) as u64)
            | ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32);
        $bv = (simd_block_scanner!(@val_mask avx2, $sc, d0) as u64)
            | ((simd_block_scanner!(@val_mask avx2, $sc, d1) as u64) << 32);
    }};
    (@load_both 32, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{
        let d = simd_block_scanner!(@load avx2, $ptr, $bp);
        $bn = simd_block_scanner!(@name_mask avx2, $sc, d);
        $bv = simd_block_scanner!(@val_mask avx2, $sc, d);
    }};
    (@val_refill $lbl:lifetime, 64, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
        'vr: loop {
            macro_rules! set_hit {
                ($at:expr, $v0:expr, $v1:expr, $m0:expr, $m1:expr) => {{
                    $bs = $at;
                    $bv = ($m0 as u64) | (($m1 as u64) << 32);
                    $bn = ((simd_block_scanner!(@name_mask avx2, $sc, $v1) as u64) << 32)
                        | if $m0 != 0 {
                            simd_block_scanner!(@name_mask avx2, $sc, $v0) as u64
                        } else {
                            0
                        };
                    break 'vr;
                }};
            }
            let (full, bp) = ($total - $sp >= 64, if $total - $sp >= 64 { $sp } else { $total - 64 });
            let (d0, d1) = (
                simd_block_scanner!(@load avx2, $ptr, bp),
                simd_block_scanner!(@load avx2, $ptr, bp + 32),
            );
            let (m0, m1) = (
                simd_block_scanner!(@val_mask avx2, $sc, d0),
                simd_block_scanner!(@val_mask avx2, $sc, d1),
            );
            if full && (m0 | m1) == 0 {
                $sp += 64;
                while $sp + 128 <= $total {
                    let (a0, a1, a2, a3) = (
                        simd_block_scanner!(@load avx2, $ptr, $sp),
                        simd_block_scanner!(@load avx2, $ptr, $sp + 32),
                        simd_block_scanner!(@load avx2, $ptr, $sp + 64),
                        simd_block_scanner!(@load avx2, $ptr, $sp + 96),
                    );
                    let any = _mm256_cmpgt_epi8(
                        $sc.1,
                        _mm256_min_epi8(
                            _mm256_min_epi8(_mm256_add_epi8(a0, $sc.0), _mm256_add_epi8(a1, $sc.0)),
                            _mm256_min_epi8(_mm256_add_epi8(a2, $sc.0), _mm256_add_epi8(a3, $sc.0)),
                        ),
                    );
                    if _mm256_testz_si256(any, any) == 0 {
                        let (m0, m1) = (
                            simd_block_scanner!(@val_mask avx2, $sc, a0),
                            simd_block_scanner!(@val_mask avx2, $sc, a1),
                        );
                        if (m0 | m1) != 0 {
                            set_hit!($sp, a0, a1, m0, m1);
                        }
                        let (m2, m3) = (
                            simd_block_scanner!(@val_mask avx2, $sc, a2),
                            simd_block_scanner!(@val_mask avx2, $sc, a3),
                        );
                        if (m2 | m3) != 0 {
                            $sp += 64;
                            set_hit!($sp, a2, a3, m2, m3);
                        }
                    }
                    $sp += 128;
                }
                while $sp + 64 <= $total {
                    let (a0, a1) = (
                        simd_block_scanner!(@load avx2, $ptr, $sp),
                        simd_block_scanner!(@load avx2, $ptr, $sp + 32),
                    );
                    let (m0, m1) = (
                        simd_block_scanner!(@val_mask avx2, $sc, a0),
                        simd_block_scanner!(@val_mask avx2, $sc, a1),
                    );
                    if (m0 | m1) != 0 {
                        set_hit!($sp, a0, a1, m0, m1);
                    }
                    $sp += 64;
                }
                if $sp >= $total {
                    break $lbl Err(Error::Incomplete);
                }
                continue;
            }
            set_hit!(bp, d0, d1, m0, m1);
        }
    };
    (@val_refill $lbl:lifetime, 32, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
        loop {
            let (full, bp) = ($total - $sp >= 32, if $total - $sp >= 32 { $sp } else { $total - 32 });
            let d = simd_block_scanner!(@load avx2, $ptr, bp);
            let m = simd_block_scanner!(@val_mask avx2, $sc, d);
            if full && m == 0 {
                $sp += 32;
                if $sp >= $total {
                    break $lbl Err(Error::Incomplete);
                }
                continue;
            }
            ($bs, $bn, $bv) = (bp, simd_block_scanner!(@name_mask avx2, $sc, d), m);
            break;
        }
    };
    (@scan_val_loop $w:tt, $sc:ident, $ptr:expr, $lim:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr, $on_inv:expr) => {
        loop {
            if $sp >= $bs + $w {
                if $sp >= $lim {
                    $on_eof;
                }
                if 'vr_wrap: {
                    packed_headers_avx2_eager!(@val_refill 'vr_wrap, $w, $sc, $ptr, $lim, $sp, $bs, $bn, $bv);
                    Ok::<(), Error>(())
                }
                .is_err()
                {
                    $on_eof;
                }
            }
            let comb = $bv >> ($sp - $bs);
            if comb == 0 {
                $sp = $bs + $w;
                continue;
            }
            let at = $sp + comb.trailing_zeros() as usize;
            simd_block_scanner!(@check_val_eol $ptr, $lim, $sp, at, $on_eof, |$cr_at| $on_cr_eof, $on_inv);
        }
    };
    (@init_crlf true, $all_crlf:ident) => {
        let $all_crlf = true;
    };
    (@init_crlf false, $all_crlf:ident) => {
        let mut $all_crlf = true;
    };
    (@after_val true, $track_crlf:expr, $all_crlf:ident, $is_cr:ident, $hcur:ident, $pos:ident, $next_pos:ident, $do_us:ident) => {
        if !$is_cr {
            $hcur = $hcur.add(1);
            $pos = $next_pos;
            $do_us!(false);
        }
    };
    (@after_val false, $track_crlf:expr, $all_crlf:ident, $is_cr:ident, $hcur:ident, $pos:ident, $next_pos:ident, $do_us:ident) => {
        if $track_crlf {
            $all_crlf &= $is_cr;
        }
    };
    (@body_inner $lbl:lifetime, $w:tt, $mty:ty, $stop_us:tt, $track_crlf:expr, $buf:expr, $pos:ident, $hstart:ident, $hcur:ident, $hend:ident, $do_us:ident) => {{
        let (total, ptr, tchar_a_ptr) = (
            $buf.len(),
            $buf.as_ptr(),
            if $stop_us { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() },
        );
        avx2_init_sc!(sc, tchar_a_ptr);
        let mut block_start = $pos.min(total - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
        packed_headers_avx2_eager!(@init_crlf $stop_us, all_crlf);
        loop {
            while $pos < block_start + $w {
                let off = $pos - block_start;
                let nm = bn >> off;
                if nm != 0 {
                    let nlen = nm.trailing_zeros() as usize;
                    let (cp, b) = ($pos + nlen, *ptr.add($pos + nlen));
                    if nlen == 0 {
                        if b == b'\r' {
                            if $pos + 1 >= total {
                                break $lbl Err(Error::Incomplete);
                            } else if *ptr.add($pos + 1) != b'\n' {
                                break $lbl Err(Error::Invalid);
                            } else {
                                $pos += 2;
                                let cnt = $hcur.offset_from($hstart) as usize;
                                break $lbl Ok(($pos, cnt, if $track_crlf && !$stop_us { all_crlf } else { true }, cnt, 0u64, false));
                            }
                        }
                        if b == b'\n' {
                            $pos += 1;
                            let cnt = $hcur.offset_from($hstart) as usize;
                            break $lbl Ok(($pos, cnt, !$track_crlf, cnt, 0u64, false));
                        }
                        if $stop_us && b == b'_' {
                            if $hcur >= $hend {
                                break $lbl Err(Error::TooManyHeaders);
                            }
                            $do_us!(true);
                        }
                        break $lbl Err(Error::Invalid);
                    }
                    if $hcur >= $hend {
                        break $lbl Err(Error::TooManyHeaders);
                    }
                    if b != b':' {
                        if $stop_us && b == b'_' {
                            $do_us!(true);
                        }
                        break $lbl Err(Error::Invalid);
                    }
                    let vm = bv >> off;
                    if vm != 0 {
                        let at = $pos + vm.trailing_zeros() as usize;
                        if at + 1 < total && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let (vs, ve) = trim_ows_fast(ptr, cp, at);
                            HeaderOut::write_at($hcur, ptr, $pos, cp, vs, ve);
                            $hcur = $hcur.add(1);
                            $pos = at + 2;
                            continue;
                        }
                    }
                    let mut vsp = if vm == 0 { block_start + $w } else { cp + 1 };
                    let (eol_pos, is_cr, next_pos) = packed_headers_avx2_eager!(
                        @scan_val_loop $w, sc, ptr, total, vsp, block_start, bn, bv,
                        break $lbl Err(Error::Incomplete),
                        |_cr_at| break $lbl Err(Error::Incomplete),
                        break $lbl Err(Error::Invalid)
                    );
                    let (vs, ve) = trim_ows_fast(ptr, cp, eol_pos);
                    HeaderOut::write_at($hcur, ptr, $pos, cp, vs, ve);
                    packed_headers_avx2_eager!(@after_val $stop_us, $track_crlf, all_crlf, is_cr, $hcur, $pos, next_pos, $do_us);
                    $hcur = $hcur.add(1);
                    $pos = next_pos;
                    continue;
                }
                let mut sp = block_start + $w;
                let cp = loop {
                    if sp >= total {
                        break $lbl Err(if $hcur >= $hend { Error::TooManyHeaders } else { Error::Incomplete });
                    }
                    block_start = sp.min(total - $w);
                    packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
                    let comb = bn >> (sp - block_start);
                    if comb != 0 {
                        break sp + comb.trailing_zeros() as usize;
                    }
                    sp = block_start + $w;
                };
                hdr_line_check!(
                    $stop_us,
                    $track_crlf,
                    ptr,
                    total,
                    $pos,
                    cp,
                    $hcur >= $hend,
                    break $lbl Err(Error::Incomplete),
                    break $lbl Err(Error::Invalid),
                    break $lbl Err(Error::TooManyHeaders),
                    {
                        let cnt = $hcur.offset_from($hstart) as usize;
                        break $lbl Ok(($pos, cnt, false, cnt, 0u64, false));
                    },
                    {
                        let cnt = $hcur.offset_from($hstart) as usize;
                        break $lbl Ok(($pos, cnt, if $track_crlf && !$stop_us { all_crlf } else { true }, cnt, 0u64, false));
                    },
                    $do_us!(true)
                );
                let mut vsp = cp + 1;
                let (eol_pos, is_cr, next_pos) = packed_headers_avx2_eager!(
                    @scan_val_loop $w, sc, ptr, total, vsp, block_start, bn, bv,
                    break $lbl Err(Error::Incomplete),
                    |_cr_at| break $lbl Err(Error::Incomplete),
                    break $lbl Err(Error::Invalid)
                );
                let (vs, ve) = trim_ows_fast(ptr, cp, eol_pos);
                HeaderOut::write_at($hcur, ptr, $pos, cp, vs, ve);
                packed_headers_avx2_eager!(@after_val $stop_us, $track_crlf, all_crlf, is_cr, $hcur, $pos, next_pos, $do_us);
                $hcur = $hcur.add(1);
                $pos = next_pos;
            }
            if $pos >= total {
                break $lbl Err(Error::Incomplete);
            }
            block_start = $pos.min(total - $w);
            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
        }
    }};
    (@body $w:tt, $mty:ty, true, $track_crlf:expr, $is_resp:expr, $buf:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
        let (buf, mut pos, hstart, mut hcur, hend, _) = ($buf, $pos, $hstart, $hstart, $hend, $is_resp);
        // SAFETY: AVX2 is enabled on this function; static tables are 16 bytes; `buf.len() >= $w` and `hstart..hend` is valid.
        unsafe {
            'hdrs: {
                let us_ac: bool = 'us: {
                    macro_rules! do_us {
                        ($ac:expr) => {
                            break 'us $ac
                        };
                    }
                    packed_headers_avx2_eager!(@body_inner 'hdrs, $w, $mty, true, $track_crlf, buf, pos, hstart, hcur, hend, do_us);
                };
                let us_idx = hcur.offset_from(hstart) as usize;
                let (p, hc, ac) = match fused_underscore_tail(buf, pos, hcur, hend, us_ac) {
                    Ok(v) => v,
                    Err(e) => break 'hdrs Err(e),
                };
                break 'hdrs Ok((p, hc.offset_from(hstart) as usize, ac, us_idx, 0u64, false));
            }
        }
    }};
    (@body $w:tt, $mty:ty, false, $track_crlf:expr, $buf:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
        let (buf, mut pos, hstart, mut hcur, hend) = ($buf, $pos, $hstart, $hstart, $hend);
        // SAFETY: AVX2 is enabled on this function; static tables are 16 bytes; `buf.len() >= $w` and `hstart..hend` is valid.
        unsafe {
            'hdrs: {
                macro_rules! no_us {
                    ($ac:expr) => {
                        let _ = $ac;
                        unreachable!()
                    };
                }
                packed_headers_avx2_eager!(@body_inner 'hdrs, $w, $mty, false, $track_crlf, buf, pos, hstart, hcur, hend, no_us);
            }
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! packed_headers_body {
    ($isa:ident, $w:tt, $fused:expr, $is_resp:expr, $buf:expr, $pos:expr, $headers:expr) => {
        'hdrs: {
            let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (
                buf.len(),
                buf.as_ptr(),
                if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() },
            );
            // SAFETY: target ISA is enabled on this function; `total >= $w`; static tables are 16 bytes; `headers` is valid.
            unsafe {
                simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
                packed_headers_loop!(
                    'hdrs,
                    $fused,
                    $is_resp,
                    buf,
                    pos,
                    headers,
                    total,
                    ptr,
                    (mask_state & 4) != 0,
                    mask_state &= !4,
                    is_cr => {
                        mask_state &= !((!is_cr as u8) << 2);
                    },
                    |hc, he| {
                        let mut sp = pos;
                        simd_block_scanner!(
                            @scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state,
                            return Err(if hc >= he { Error::TooManyHeaders } else { Error::Incomplete })
                        )
                    },
                    |sp_init| {
                        let mut sp = sp_init;
                        if sp >= total {
                            return Err(Error::Incomplete);
                        }
                        simd_block_scanner!(
                            @scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state,
                            return Err(Error::Incomplete),
                            |_at| return Err(Error::Incomplete)
                        )
                    }
                )
            }
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! define_packed_headers_into {
    ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => {
        $(#[$attr])*
        $vis unsafe fn $name<const FUSED: bool, const IS_RESP: bool>(
            buf: &[u8],
            pos: usize,
            headers: &mut [MaybeUninit<Header>],
        ) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
            packed_headers_body!($isa, $w, FUSED, IS_RESP, buf, pos, headers)
        }
    };
}
pub(crate) const FUSED_ERR_BIT: u64 = 1u64 << 63;
pub(crate) const FUSED_SEC_MASK_BIT: u64 = 1u64 << 62;
const FUSED_END_MASK: u64 = 0x1f_ffff;
const FUSED_US_SHIFT: u32 = 21;
const FUSED_US_MASK: u64 = 0x7_ffff;
const FUSED_CRLF_SHIFT: u32 = 41;
#[inline(always)]
pub(crate) const fn pack_fused(end: usize, us_idx: usize, path_ok: bool, meta: HeadMeta) -> u64 {
    (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((path_ok as u64) << 40) | ((meta.strict_crlf as u64) << FUSED_CRLF_SHIFT) | (((meta.known_method as u64) & 0xf) << 42)
}
#[inline(always)]
pub(crate) const fn pack_fused_err(e: Error) -> u64 {
    FUSED_ERR_BIT
        | match e {
            Error::Incomplete => 0,
            Error::Invalid => 1,
            Error::TooManyHeaders => 2,
        }
}
#[inline(always)]
pub(crate) const fn unpack_fused_err(v: u64) -> Error {
    match v & 3 {
        0 => Error::Incomplete,
        1 => Error::Invalid,
        _ => Error::TooManyHeaders,
    }
}
#[inline(always)]
pub(crate) const fn unpack_fused(v: u64) -> (usize, usize, bool, HeadMeta) {
    ((v & FUSED_END_MASK) as usize, ((v >> FUSED_US_SHIFT) & FUSED_US_MASK) as usize, ((v >> 40) & 1) != 0, HeadMeta::new(((v >> 42) & 0xf) as u8, ((v >> FUSED_CRLF_SHIFT) & 1) != 0, 0))
}
macro_rules! define_tier_pair {
    (
        cfg: $cfg:meta,
        tf: $tf:meta,
        assume_avx2: $a2:expr,
        req: ($req_e:ident, $req_f:ident, |$rbuf:ident, $rfused:ident| $rline:expr),
        resp: ($resp_e:ident, $resp_f:ident),
        headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr $(,)?
    ) => {
        define_tier_pair!(
            @one $cfg, $tf, false, RequestHead, reset_request_head, $req_e, $req_f,
            (m, p, ver, pos, meta, pok),
            |o| { (o.method, o.path, o.version) = (m, p, ver); },
            pos, meta, pok,
            |$rbuf, $rfused| $rline,
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
        define_tier_pair!(
            @one $cfg, $tf, true, ResponseHead, reset_response_head, $resp_e, $resp_f,
            (ver, code, r, pos, meta, rasc),
            |o| { (o.version, o.code, o.reason) = (ver, code, r); },
            pos, meta, rasc,
            |buf, _F| {
                // SAFETY: `$a2` is `true` only on AVX2/AVX-512 tiers where AVX2+BMI1+BMI2 are enabled.
                unsafe { crate::span::parse_response_line_meta::<$a2>(buf, 0) }
            },
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
    };
    (
        @fn_eager $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        #[$cfg]
        #[$tf]
        #[inline(never)]
        unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> u64 {
            const IS_RESP: bool = $is_resp;
            let tot = buf.len();
            debug_assert!(tot <= MAX_TOTAL);
            let $lpat = match {
                const $lfused: bool = false;
                let _ = $lfused;
                let $lbuf = buf;
                $lexpr
            } {
                Ok(v) => v,
                Err(e) => {
                    crate::span::$reset(out);
                    return pack_fused_err(e);
                }
            };
            {
                let $ob = &mut *out;
                $assign
            }
            let _ = $mid;
            match {
                const $hfused: bool = false;
                let _ = $hfused;
                let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend);
                $hexpr
            } {
                Ok((end, count, _, _, _, _)) => {
                    out.count = count;
                    (end as u64) | if IS_RESP { ($pok as u64) << 40 } else { 0 }
                }
                Err(e) => {
                    crate::span::$reset(out);
                    pack_fused_err(e)
                }
            }
        }
    };
    (
        @fn_fused $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        #[$cfg]
        #[$tf]
        #[inline(never)]
        unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
            const IS_RESP: bool = $is_resp;
            let tot = buf.len();
            debug_assert!(tot <= MAX_TOTAL);
            let $lpat = match {
                const $lfused: bool = true;
                let _ = $lfused;
                let $lbuf = buf;
                $lexpr
            } {
                Ok(v) => v,
                Err(e) => {
                    crate::span::$reset(out);
                    return (pack_fused_err(e), 0);
                }
            };
            {
                let $ob = &mut *out;
                $assign
            }
            let head_bits = pack_fused(0, 0, !IS_RESP && $pok, $mid);
            match {
                const $hfused: bool = true;
                let _ = $hfused;
                let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend);
                $hexpr
            } {
                Ok((end, count, crlf, us_idx, sec_mask, sec_ok)) => {
                    out.count = count;
                    let p = (end as u64)
                        | ((us_idx as u64) << FUSED_US_SHIFT)
                        | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) }
                        | if sec_ok { FUSED_SEC_MASK_BIT } else { 0 };
                    (p, sec_mask)
                }
                Err(e) => {
                    crate::span::$reset(out);
                    (pack_fused_err(e), 0)
                }
            }
        }
    };
    (
        @one $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $entry:ident, $fused:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        define_tier_pair!(@fn_eager $cfg, $tf, $is_resp, $Head, $reset, $entry, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
        define_tier_pair!(@fn_fused $cfg, $tf, $is_resp, $Head, $reset, $fused, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
    };
}
macro_rules! simd_cfg_dispatch {
    (@arms $($c:meta => $e:expr),* $(,)?) => {{
        $(#[$c] { $e })*
    }};
    (
        x86_64_avx512: $a5:expr,
        x86_64_avx2: $a2:expr,
        x86_64_sse42: $s4:expr,
        x86_64_none: $xn:expr,
        x86_avx2: $x2:expr,
        x86_sse42: $xs:expr,
        x86_none: $x0:expr,
        aarch64: $a64:expr,
        other: $ot:expr $(,)?
    ) => {
        simd_cfg_dispatch!(
            @arms
            cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $a5,
            cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))) => $a2,
            cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $s4,
            cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", all(not(target_feature = "sse4.2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $xn,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $x2,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xs,
            cfg(all(target_arch = "x86", any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $x0,
            cfg(target_arch = "aarch64") => $a64,
            cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))) => $ot,
        )
    };
}
macro_rules! dispatch_simd {
    ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
        // SAFETY: each branch verifies CPU feature support and minimum length `$len` before invoking the tier kernel.
        unsafe {
            simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_sse42: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 && $len >= 64 {
                        $a5
                    } else if f & FEAT_AVX2 != 0 && $len >= 32 {
                        $a2
                    } else if $len >= 16 {
                        $s4
                    }
                },
                x86_64_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 && $len >= 64 {
                        $a5
                    } else if f & FEAT_AVX2 != 0 && $len >= 32 {
                        $a2
                    } else if f & FEAT_SSE42 != 0 && $len >= 16 {
                        $s4
                    }
                },
                x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX2 != 0 && $len >= 32 {
                        $a2
                    } else if f & FEAT_SSE42 != 0 && $len >= 16 {
                        $s4
                    }
                },
                aarch64: if $len >= 16 { $ne },
                other: {},
            }
        }
    };
}
macro_rules! cfg_tier {
    (avx512 $($i:item)+) => {
        $(
            #[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
            $i
        )+
    };
    (avx2 $($i:item)+) => {
        $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+
    };
    (sse42 $($i:item)+) => {
        $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+
    };
    (neon $($i:item)+) => {
        $(#[cfg(target_arch = "aarch64")] $i)+
    };
}
macro_rules! dispatch_avx2 {
    (@u $call:expr) => {
        // SAFETY: AVX2+BMI1+BMI2 verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx2!(@u $call),
            x86_64_avx2: dispatch_avx2!(@u $call),
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_avx2: dispatch_avx2!(@u $call),
            x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            aarch64: {},
            other: {},
        }
    };
}
macro_rules! dispatch_sse42 {
    (@u $call:expr) => {
        // SAFETY: SSE4.2 (implying SSSE3) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call),
            x86_64_avx2: dispatch_sse42!(@u $call),
            x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) },
            x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call),
            x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) },
            aarch64: {},
            other: {},
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_byte_ranges_x86_body {
    ($avx2:tt, $input:expr, $out:expr) => {{
        use crate::range::{swar_dec4_le, ByteRangeSpec};
        let (input, out) = ($input, $out);
        let (len, out_ptr, mut base, mut count) = (input.len(), out.as_mut_ptr(), 6usize, 0usize);
        if len < 20 {
            return Err((6, 0));
        }
        const MAX_CHUNK: usize = if $avx2 { 63 } else { 32 };
        let bptr = input.as_ptr();
        macro_rules! range_m {
            ($v:expr, $mm:ident, $gt:ident, $add:ident, $eq:ident, $s1:ident) => {
                (
                    $mm($gt($add($v, $s1(80)), $s1(-119))) as u32,
                    $mm($eq($v, $s1(b'-' as i8))) as u32,
                    $mm($eq($v, $s1(b',' as i8))) as u32,
                    $mm($eq($v, $s1(b' ' as i8))) as u32,
                )
            };
        }
        loop {
            let (rem, is_last) = ((len - base).min(MAX_CHUNK), len - base <= MAX_CHUNK);
            let m16 = |v| range_m!(v, _mm_movemask_epi8, _mm_cmpgt_epi8, _mm_add_epi8, _mm_cmpeq_epi8, _mm_set1_epi8);
            macro_rules! pair_w {
                ($m:ident, $ld:ident, $w:literal) => {{
                    let ((a0, b0, c0, s0), (a1, b1, c1, s1), sh) = (
                        $m($ld(bptr.add(base).cast())),
                        $m($ld(bptr.add(base + rem - $w).cast())),
                        rem - $w,
                    );
                    (
                        a0 as u64 | ((a1 as u64) << sh),
                        b0 as u64 | ((b1 as u64) << sh),
                        c0 as u64 | ((c1 as u64) << sh),
                        s0 as u64 | ((s1 as u64) << sh),
                    )
                }};
            }
            macro_rules! tail_w {
                ($m:ident, $ld:ident, $w:literal) => {{
                    let ((a, b, c, s), r) = ($m($ld(bptr.add(base + rem - $w).cast())), $w - rem);
                    ((a >> r) as u64, (b >> r) as u64, (c >> r) as u64, (s >> r) as u64)
                }};
            }
            let (nd, mut dash, comma, space): (u64, u64, u64, u64) =
                parse_byte_ranges_x86_body!(@masks $avx2, rem, base, m16, range_m, pair_w, tail_w);
            let (end_bit, vm, mut sep) = if is_last {
                (rem, !0u64, comma | (1u64 << rem))
            } else {
                if comma == 0 {
                    return Err((base, count));
                }
                let eb = 63 - comma.leading_zeros() as usize;
                (eb, (1u64 << eb) - 1, comma)
            };
            let num_ranges = sep.count_ones() as usize;
            dash &= vm;
            if (((nd & !(dash | comma | space)) | (space & !(comma << 1))) & vm) != 0
                || dash.count_ones() as usize != num_ranges
                || count + num_ranges > out.len()
            {
                return Err((base, count));
            }
            let (ptr, mut pos) = (bptr.add(base), 0usize);
            macro_rules! dec4 {
                ($o:expr, $n:expr) => {
                    swar_dec4_le(
                        core::ptr::read_unaligned(ptr.add($o).sub(4).cast::<u32>()).to_le()
                            & (0x0f0f_0f0fu32 << ((4 - $n) << 3)),
                    )
                };
            }
            while sep != 0 {
                let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
                dash &= dash - 1;
                sep &= sep - 1;
                if d1 < pos || d1 >= after {
                    return Err((base + pos, count));
                }
                let (n1, n2) = (d1 - pos, after - d1 - 1);
                let spec = if ((n1.wrapping_sub(1)) | (n2.wrapping_sub(1))) < 4 {
                    let (s, e) = (dec4!(d1, n1), dec4!(after, n2));
                    if s <= e {
                        ByteRangeSpec::FromTo(s, e)
                    } else {
                        return Err((base + pos, count));
                    }
                } else if (n1 | n2) == 0 || n1 > 18 || n2 > 18 {
                    return Err((base + pos, count));
                } else if n1 == 0 {
                    ByteRangeSpec::Suffix(dec_range_u64(ptr.add(after), n2))
                } else if n2 == 0 {
                    ByteRangeSpec::From(dec_range_u64(ptr.add(d1), n1))
                } else {
                    let (s, e) = (dec_range_u64(ptr.add(d1), n1), dec_range_u64(ptr.add(after), n2));
                    if s <= e {
                        ByteRangeSpec::FromTo(s, e)
                    } else {
                        return Err((base + pos, count));
                    }
                };
                out_ptr.add(count).write(spec);
                count += 1;
                if sep != 0 {
                    pos = after + 1 + (((space >> (after + 1)) & 1) as usize);
                }
            }
            if is_last {
                return Ok(count);
            }
            base += end_bit + 1 + usize::from(base + end_bit + 1 < len && input[base + end_bit + 1] == b' ');
            if base >= len {
                return Err((len, count));
            }
        }
    }};
    (@masks true, $rem:ident, $base:ident, $m16:ident, $range_m:ident, $pair_w:ident, $tail_w:ident) => {{
        let m32 = |v| $range_m!(v, _mm256_movemask_epi8, _mm256_cmpgt_epi8, _mm256_add_epi8, _mm256_cmpeq_epi8, _mm256_set1_epi8);
        if $rem > 32 {
            $pair_w!(m32, _mm256_loadu_si256, 32)
        } else if $base + $rem >= 32 {
            $tail_w!(m32, _mm256_loadu_si256, 32)
        } else if $rem > 16 {
            $pair_w!($m16, _mm_loadu_si128, 16)
        } else {
            $tail_w!($m16, _mm_loadu_si128, 16)
        }
    }};
    (@masks false, $rem:ident, $base:ident, $m16:ident, $range_m:ident, $pair_w:ident, $tail_w:ident) => {{
        if $rem > 16 {
            $pair_w!($m16, _mm_loadu_si128, 16)
        } else {
            $tail_w!($m16, _mm_loadu_si128, 16)
        }
    }};
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_byte_ranges_avx2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    unsafe { parse_byte_ranges_x86_body!(true, input, out) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn parse_byte_ranges_sse2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; length/bounds checks in macro body keep all loads in bounds.
    unsafe { parse_byte_ranges_x86_body!(false, input, out) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_byte_ranges_fast_x86(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    if input.len() >= 32 {
        dispatch_avx2!(return parse_byte_ranges_avx2(input, out));
    }
    parse_byte_ranges_sse2(input, out)
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[cfg_attr(target_feature = "sse4.2", inline(always))]
// SAFETY: caller verified SSE4.2 (implying SSSE3) support and function-specific length invariants.
unsafe fn path_scan_fused_ssse3(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> Result<PathScan, usize> {
    unsafe {
        let (v_off, v_lim, lo_t, hi_t, m0f, z) =
            (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8), _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128());
        let bad_pchar_mask = |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8(lo_t, d), _mm_shuffle_epi8(hi_t, _mm_and_si128(_mm_srli_epi16(d, 4), m0f))), z)) as u32;
        while let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<16>) {
            let d = _mm_loadu_si128(c.as_ptr().cast());
            let s = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d, v_off), v_lim)) as u32;
            if s != 0 {
                let o = (s.trailing_zeros() as usize) & 15;
                if c[o] != b' ' {
                    return Ok(PathScan::Invalid);
                }
                if *path_ok && o > 0 {
                    *path_ok = (bad_pchar_mask(d) & ((1u32 << o) - 1)) == 0;
                }
                return Ok(PathScan::Space(pos + o));
            }
            if *path_ok {
                *path_ok = bad_pchar_mask(d) == 0;
            }
            pos += 16;
        }
        Err(pos)
    }
}
#[inline(always)]
pub(crate) fn path_scan_fused(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> PathScan {
    let total = buf.len();
    #[cfg(target_arch = "x86_64")]
    if total.saturating_sub(pos) >= 16 {
        dispatch_sse42!(match path_scan_fused_ssse3(buf, pos, path_ok) {
            Ok(r) => return r,
            Err(np) => pos = np,
        });
        #[cfg(any(feature = "simd-tier-override", not(target_feature = "sse4.2")))]
        if total.saturating_sub(pos) >= 16 {
            // SAFETY: SSE2 is baseline on x86_64; each `c` from `first_chunk::<16>()` is 16 bytes.
            unsafe {
                let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
                while let Some(c) = buf.get(pos..).and_then(<[u8]>::first_chunk::<16>) {
                    let s = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(_mm_loadu_si128(c.as_ptr().cast()), v_off), v_lim)) as u32;
                    if s != 0 {
                        let o = (s.trailing_zeros() as usize) & 15;
                        if c[o] != b' ' {
                            return PathScan::Invalid;
                        }
                        if *path_ok && o > 0 {
                            *path_ok = c[..o].iter().all(|&b| (b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_');
                        }
                        return PathScan::Space(pos + o);
                    }
                    if *path_ok {
                        *path_ok = (marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(c, 0)) | marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(c, 8))) == 0;
                    }
                    pos += 16;
                }
            }
        }
    }
    while pos + 8 <= total {
        let w = read_le_u64(buf, pos);
        let stop = path_stop_mask(w);
        if stop != 0 {
            let o = (stop.trailing_zeros() as usize) >> 3;
            if ((w >> (o << 3)) as u8) != b' ' {
                return PathScan::Invalid;
            }
            if *path_ok && o > 0 {
                *path_ok = (marbhttp_header_secure::uri::_swar_bad_pchar8(w) & (u64::MAX >> (64 - (o << 3)))) == 0;
            }
            return PathScan::Space(pos + o);
        }
        if *path_ok {
            *path_ok = marbhttp_header_secure::uri::_swar_bad_pchar8(w) == 0;
        }
        pos += 8;
    }
    while pos < total {
        let b = buf[pos];
        if b == b' ' {
            return PathScan::Space(pos);
        } else if !(33..=126).contains(&b) {
            return PathScan::Invalid;
        }
        if *path_ok {
            *path_ok = (b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_';
        }
        pos += 1;
    }
    PathScan::Eof
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn scan_reason_fast_avx2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    unsafe {
        let m = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8(33), _mm256_add_epi8(_mm256_loadu_si256(buf.as_ptr().add(rs).cast()), _mm256_set1_epi8(1)))) as u32;
        if m != 0 {
            let at = rs + m.trailing_zeros() as usize;
            if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
                return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
            }
        }
        None
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn scan_reason_fast_sse2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    if rs + 16 <= buf.len() {
        // SAFETY: SSE2 is baseline on x86_64; `rs + 16 <= buf.len()`.
        let m = unsafe { _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(load16_sse2(buf, rs), _mm_set1_epi8(1)))) as u32 };
        if m != 0 {
            let at = rs + m.trailing_zeros() as usize;
            if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
                return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
            }
        }
    }
    None
}
#[inline(always)]
pub(crate) unsafe fn scan_reason_fast_tier<const ASSUME_AVX2: bool>(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    {
        if ASSUME_AVX2 && rs + 32 <= buf.len() {
            // SAFETY: caller guarantees AVX2+BMI1+BMI2 when `ASSUME_AVX2` is true and `rs + 32 <= buf.len()`.
            return unsafe { scan_reason_fast_avx2(buf, rs) };
        }
        scan_reason_fast_sse2(buf, rs)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (buf, rs);
        None
    }
}
#[inline(always)]
pub(crate) fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    {
        if rs + 32 <= buf.len() {
            dispatch_avx2!(return scan_reason_fast_avx2(buf, rs));
        }
        scan_reason_fast_sse2(buf, rs)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (buf, rs);
        None
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn path_scan_avx2_32<const FUSED: bool>(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> PathScan {
    unsafe {
        let (total, ptr, v_off, v_lim) = (buf.len(), buf.as_ptr(), _mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        let (lo_t, hi_t, m0f, z) = if FUSED {
            (_mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256())
        } else {
            (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256())
        };
        while pos + 32 <= total {
            let d = _mm256_loadu_si256(ptr.add(pos).cast());
            let s = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32;
            if s != 0 {
                let o = s.trailing_zeros() as usize;
                if *ptr.add(pos + o) != b' ' {
                    return PathScan::Invalid;
                }
                if FUSED && *path_ok && o > 0 {
                    *path_ok = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8(lo_t, d), _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(d, 4), m0f))), z)) as u32)
                        & ((1u32 << o) - 1))
                        == 0;
                }
                return PathScan::Space(pos + o);
            }
            if FUSED && *path_ok {
                *path_ok = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8(lo_t, d), _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(d, 4), m0f))), z)) == 0;
            }
            pos += 32;
        }
        if FUSED {
            path_scan_fused(buf, pos, path_ok)
        } else {
            path_scan(buf, pos)
        }
    }
}
#[inline(always)]
pub(crate) fn path_scan_resume(buf: &[u8], pos: usize) -> PathScan {
    if buf.len().saturating_sub(pos) >= 32 {
        dispatch_avx2!({
            let mut pok = false;
            return path_scan_avx2_32::<false>(buf, pos, &mut pok);
        });
    }
    path_scan(buf, pos)
}
#[inline(always)]
pub(crate) fn path_scan_resume_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    if buf.len().saturating_sub(pos) >= 32 {
        dispatch_avx2!(return path_scan_avx2_32::<true>(buf, pos, path_ok));
    }
    path_scan_fused(buf, pos, path_ok)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[cold]
#[inline(never)]
unsafe fn fused_underscore_tail_avx2(buf: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    #[cfg(target_arch = "x86_64")]
    {
        if buf.len() >= 64 {
            packed_headers_avx2_eager!(@body 64, u64, false, true, buf, pos, hstart, hend)
        } else {
            packed_headers_avx2_eager!(@body 32, u32, false, true, buf, pos, hstart, hend)
        }
    }
    #[cfg(target_arch = "x86")]
    {
        packed_headers_avx2_eager!(@body 32, u32, false, true, buf, pos, hstart, hend)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
unsafe fn fused_underscore_tail(buf: &[u8], nstart: usize, hcur: *mut Header, hend: *mut Header, all_crlf: bool) -> Result<(usize, *mut Header, bool), Error> {
    if buf.len() >= 32 {
        dispatch_avx2!({
            let (end, c, crlf, _, _, _) = fused_underscore_tail_avx2(buf, nstart, hcur, hend)?;
            return Ok((end, hcur.add(c), all_crlf & crlf));
        });
    }
    // SAFETY: `SwarHeaderScanner` requires no special CPU features and `hcur..hend` is valid.
    unsafe {
        let dst = core::slice::from_raw_parts_mut(hcur.cast::<MaybeUninit<Header>>(), hend.offset_from(hcur) as usize);
        let (end, c, crlf, _) = parse_headers_with::<false, false, SwarHeaderScanner>(buf, nstart, dst, &mut ParseCursor::default(), 0, 0)?;
        Ok((end, hcur.add(c), all_crlf & crlf))
    }
}
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
const FEAT_SSE42: u8 = 1;
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
const FEAT_AVX2: u8 = 2;
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
const FEAT_AVX512: u8 = 4;
#[cfg(feature = "simd-tier-override")]
static SIMD_TIER_CAP: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
#[cfg(feature = "simd-tier-override")]
#[inline]
pub(crate) fn set_simd_tier_cap(mask: u8) -> u8 {
    SIMD_TIER_CAP.swap(mask, core::sync::atomic::Ordering::Relaxed)
}
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(always)]
fn feature_bits() -> u8 {
    use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
    static CACHED: AtomicU8 = AtomicU8::new(0);
    let v = CACHED.load(Relaxed);
    let raw = if v != 0 {
        v - 1
    } else {
        let b = compute_feature_bits();
        CACHED.store(b + 1, Relaxed);
        b
    };
    #[cfg(feature = "simd-tier-override")]
    {
        raw & SIMD_TIER_CAP.load(Relaxed)
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        raw
    }
}
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[cold]
#[inline(never)]
fn compute_feature_bits() -> u8 {
    #[cfg(miri)]
    {
        0
    }
    #[cfg(all(not(miri), any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
    {
        let mut b = (std::is_x86_feature_detected!("sse4.2") as u8) | (((std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")) as u8) * 2);
        #[cfg(target_arch = "x86_64")]
        if (b & 2) != 0 && std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512vl") {
            b |= 4;
        }
        b
    }
    #[cfg(all(not(miri), target_arch = "x86_64", not(feature = "std")))]
    // SAFETY: `cpuid` is always available on x86_64; `_xgetbv(0)` is only called when OSXSAVE (ECX bit 27) and AVX (bit 28) are set.
    unsafe {
        let l1 = __cpuid_count(1, 0);
        let mut b = ((l1.ecx >> 20) & 1) as u8;
        if ((l1.ecx >> 27) & 3) == 3 && (_xgetbv(0) & 6) == 6 {
            let (xcr0, l7) = (_xgetbv(0), __cpuid_count(7, 0));
            let has_avx2 = (l7.ebx & 0x128) == 0x128;
            b |= (has_avx2 as u8) * 2;
            const AVX512_MASK: u32 = (1 << 16) | (1 << 30) | (1 << 31);
            if has_avx2 && (xcr0 & 0xe6) == 0xe6 && (l7.ebx & AVX512_MASK) == AVX512_MASK {
                b |= 4;
            }
        }
        b
    }
    #[cfg(not(any(miri, all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))]
    {
        0
    }
}
macro_rules! define_dispatch {
    (@call $f:expr, $buf:ident, ($($arg:ident),*)) => {
        // SAFETY: caller verified target feature (or scalar fallback) before invoking `$f`.
        unsafe { ($f)($buf $(, $arg)*) }
    };
    (fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty { $a512:expr, $a2:expr, $s42:expr, $neon:expr, $sc:expr $(,)? }) => {
        #[inline(always)]
        pub(crate) fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret {
            simd_cfg_dispatch! {
                x86_64_avx512: define_dispatch!(@call $a512, buf, ($($arg),*)),
                x86_64_avx2: define_dispatch!(@call $a2, buf, ($($arg),*)),
                x86_64_sse42: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 {
                        define_dispatch!(@call $a512, buf, ($($arg),*))
                    } else if f & FEAT_AVX2 != 0 {
                        define_dispatch!(@call $a2, buf, ($($arg),*))
                    } else {
                        define_dispatch!(@call $s42, buf, ($($arg),*))
                    }
                },
                x86_64_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX512 != 0 {
                        define_dispatch!(@call $a512, buf, ($($arg),*))
                    } else if f & FEAT_AVX2 != 0 {
                        define_dispatch!(@call $a2, buf, ($($arg),*))
                    } else if f & FEAT_SSE42 != 0 {
                        define_dispatch!(@call $s42, buf, ($($arg),*))
                    } else {
                        define_dispatch!(@call $sc, buf, ($($arg),*))
                    }
                },
                x86_avx2: define_dispatch!(@call $a2, buf, ($($arg),*)),
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 {
                    define_dispatch!(@call $a2, buf, ($($arg),*))
                } else {
                    define_dispatch!(@call $s42, buf, ($($arg),*))
                },
                x86_none: {
                    let f = feature_bits();
                    if f & FEAT_AVX2 != 0 {
                        define_dispatch!(@call $a2, buf, ($($arg),*))
                    } else if f & FEAT_SSE42 != 0 {
                        define_dispatch!(@call $s42, buf, ($($arg),*))
                    } else {
                        define_dispatch!(@call $sc, buf, ($($arg),*))
                    }
                },
                aarch64: define_dispatch!(@call $neon, buf, ($($arg),*)),
                other: define_dispatch!(@call $sc, buf, ($($arg),*)),
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn short_masks_from(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
    // SAFETY: SSE2 baseline on x86_64; caller guarantees `16 <= total <= base + 64`.
    unsafe {
        let (v1, v33, v20, v31, vm103, vdash, v80, vm119) =
            (_mm_set1_epi8(1), _mm_set1_epi8(33), _mm_set1_epi8(0x20), _mm_set1_epi8(31), _mm_set1_epi8(-103), _mm_set1_epi8(b'-' as i8), _mm_set1_epi8(80), _mm_set1_epi8(-119));
        let m16 = |p: *const u8| {
            let d = _mm_loadu_si128(p.cast());
            let vm = _mm_movemask_epi8(_mm_cmpgt_epi8(v33, _mm_add_epi8(d, v1))) as u32;
            let na = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, v20), v31), vm103);
            let nd = _mm_cmpgt_epi8(_mm_add_epi8(d, v80), vm119);
            (vm, _mm_movemask_epi8(_mm_and_si128(_mm_andnot_si128(_mm_cmpeq_epi8(d, vdash), na), nd)) as u32)
        };
        let (mut vm, mut nm, mut off) = (0u64, 0u64, 0usize);
        while base + off + 16 < total {
            let (v, n) = m16(ptr.add(base + off));
            vm |= (v as u64) << off;
            nm |= (n as u64) << off;
            off += 16;
        }
        let ((v, n), sh) = (m16(ptr.add(total - 16)), base + off + 16 - total);
        (vm | (((v >> sh) as u64) << off), nm | (((n >> sh) as u64) << off))
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) const SHORT_OK_BIT: u64 = 1u64 << 63;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn host16_sse2(b: &[u8], off: usize) -> (u32, u32) {
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `off + 16 <= b.len()`.
    unsafe {
        let hd = load16_sse2(b, off);
        let (bad_a, bad_n) = (
            _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(hd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103)),
            _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(hd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)), _mm_cmpeq_epi8(hd, _mm_set1_epi8(b'/' as i8))),
        );
        (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32, _mm_movemask_epi8(_mm_cmpeq_epi8(hd, _mm_set1_epi8(b'.' as i8))) as u32)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn port_valid_fast(p: &[u8]) -> bool {
    let n = p.len();
    if n == 0 || n > 5 {
        return false;
    }
    let mut v = 0u32;
    for &c in p {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return false;
        }
        v = v * 10 + d as u32;
    }
    v <= 65_535
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn host_short_check(b: &[u8], off: usize, len: usize, bh: u32, dm: u32) -> bool {
    // SAFETY: caller guarantees `off + len <= b.len()` and `len >= 1`; when `dm >> (len - 1) == 0`, `32 - dm.leading_zeros() < len`.
    bh == 0 && ((dm & 1) | (dm & (dm >> 1)) | (dm >> (len - 1))) == 0 && unsafe { !(*b.as_ptr().add(off + if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize })).is_ascii_digit() }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    let (bh, mut dm): (u32, u32) = if len <= 16 {
        if off + len >= 16 {
            let ((b, d), sh) = (host16_sse2(buf, off + len - 16), 16 - len);
            (b >> sh, d >> sh)
        } else {
            let ((b, d), m) = (host16_sse2(buf, 0), (1u32 << len) - 1);
            ((b >> off) & m, (d >> off) & m)
        }
    } else {
        let ((b0, d0), (b1, d1), sh) = (host16_sse2(buf, off), host16_sse2(buf, off + len - 16), len - 16);
        (b0 | (b1 << sh), d0 | (d1 << sh))
    };
    let mut hlen = len;
    if bh != 0 {
        let cp = bh.trailing_zeros() as usize;
        if cp == 0 || cp >= len || buf[off + cp] != b':' || !port_valid_fast(&buf[off + cp + 1..off + len]) {
            return false;
        }
        hlen = cp;
        dm &= (1u32 << hlen) - 1;
    }
    let had_tdot = hlen > 1 && buf[off + hlen - 1] == b'.';
    let rlen = hlen - usize::from(had_tdot);
    if had_tdot {
        dm &= (1u32 << rlen) - 1;
    }
    if ((dm & 1) | (dm & (dm >> 1)) | (dm >> (rlen - 1))) != 0 {
        return false;
    }
    let last_off = if dm == 0 { 0 } else { 32 - dm.leading_zeros() as usize };
    if !buf[off + last_off].is_ascii_digit() {
        return true;
    }
    !had_tdot && (7..=15).contains(&hlen) && marbhttp_header_secure::uri::_fast_canonical_ipv4(&buf[off..off + hlen])
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_short_headers_loop<const SECURE: bool, const IS_REQ: bool, const MASK_BASE: usize>(
    buf: &[u8], headers: &mut [MaybeUninit<Header>], mut pos: usize, val_mask: u64, name_mask: u64,
) -> Result<(usize, usize, u64, bool), usize> {
    // SAFETY: `hptr.add(headers.len())` is one-past-the-end; all unaligned loads/reads are bounds-checked below.
    unsafe {
        let (total, ptr, hptr) = (buf.len(), buf.as_ptr(), headers.as_mut_ptr().cast::<Header>());
        let (mut hcur, hend, mut host_packed, mut has_sec) = (hptr, hptr.add(headers.len()), 0u64, false);
        macro_rules! fail {
            () => {
                return Err(hcur.offset_from(hptr) as usize);
            };
        }
        let init_off = pos - MASK_BASE;
        if init_off >= 64 {
            fail!();
        }
        let (mut nm, mut vm) = (name_mask >> init_off, val_mask >> init_off);
        loop {
            if nm == 0 {
                fail!();
            }
            let k = nm.trailing_zeros() as usize;
            if k == 0 {
                if hcur == hptr && pos + 2 <= total && core::ptr::read_unaligned(ptr.add(pos) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                    return Ok((pos + 2, 0, host_packed, has_sec));
                }
                fail!();
            }
            if hcur >= hend {
                fail!();
            }
            let cp = pos + k;
            if *ptr.add(cp) != b':' || vm == 0 {
                fail!();
            }
            let llen = vm.trailing_zeros() as usize;
            let (sp, eol_pos) = (cp + 1, pos + llen);
            if eol_pos + 4 > total {
                fail!();
            }
            let w32 = core::ptr::read_unaligned(ptr.add(eol_pos) as *const u32).to_le();
            if (w32 as u16) != u16::from_le_bytes(*b"\r\n") {
                fail!();
            }
            let vstart = sp + (*ptr.add(sp) == b' ') as usize;
            if (vstart < eol_pos) & ((*ptr.add(vstart) <= b' ') | (*ptr.add(eol_pos - 1) <= 32)) {
                fail!();
            }
            if SECURE {
                if IS_REQ && k == 4 {
                    if marbhttp_header_secure::_swar::is_host_w4(core::ptr::read_unaligned(ptr.add(pos) as *const u32).to_le() | 0x2020_2020) {
                        if host_packed != 0 {
                            fail!();
                        }
                        host_packed = (vstart as u64) | (((eol_pos - vstart) as u64) << 32);
                    }
                } else if (((if IS_REQ { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP }) >> k) & 1) != 0
                    && marbhttp_header_secure::_swar::maybe_security_header_first(k, *ptr.add(pos))
                {
                    if k == 10 || k == 14 {
                        has_sec = true;
                    } else {
                        fail!();
                    }
                }
            }
            write_header_at(hcur, pos, cp, vstart, eol_pos);
            hcur = hcur.add(1);
            if w32 == u32::from_le_bytes(*b"\r\n\r\n") {
                pos = eol_pos + 4;
                break;
            }
            let adv = llen + 2;
            pos += adv;
            nm >>= adv;
            vm >>= adv;
        }
        Ok((pos, hcur.offset_from(hptr) as usize, host_packed, has_sec))
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_request_short_body<const SECURE: bool, const TINY: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>], mlen: usize, val_mask: u64, name_mask: u64) -> (u64, u64) {
    // SAFETY: `16 <= total <= 80`, `mlen` is `3..=7`, SSE2 baseline on x86_64, all loads guarded by `TINY`/length checks.
    unsafe {
        let (total, ptr, ps) = (buf.len(), buf.as_ptr(), mlen + 1);
        let pw0 = core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le();
        let pstop0 = path_stop_mask(pw0);
        let pe = if pstop0 != 0 {
            ps + ((pstop0.trailing_zeros() as usize) >> 3)
        } else {
            if TINY && total < ps + 16 {
                return (0, 0);
            }
            let pstop1 = path_stop_mask(core::ptr::read_unaligned(ptr.add(ps + 8) as *const u64).to_le());
            if pstop1 == 0 {
                return (0, 0);
            }
            ps + 8 + ((pstop1.trailing_zeros() as usize) >> 3)
        };
        let plen = pe - ps;
        if plen == 0 || pe + 11 >= total {
            return (0, 0);
        }
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
            return (0, 0);
        }
        if SECURE {
            if (pw0 as u8) != b'/' {
                return (0, 0);
            }
            if plen > 1 {
                if (TINY && total < ps + 16) || ((pw0 >> 8) as u8) == b'/' {
                    return (0, 0);
                }
                let pd = _mm_loadu_si128(ptr.add(ps) as *const __m128i);
                let (bad_a, bad_n) =
                    (_mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(pd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103)), _mm_cmpgt_epi8(_mm_add_epi8(pd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)));
                if (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32 & ((1u32 << plen) - 1)) != 0 {
                    return (0, 0);
                }
            }
        }
        let meta = ((plen as u64) << 8) | ((((w4 >> 8) & 1) as u64) << 16) | ((mlen as u64) << 17);
        match parse_short_headers_loop::<SECURE, true, 16>(buf, headers, pe + 11, val_mask, name_mask) {
            Ok((pos, cnt, hp, has_sec)) => {
                let hok = SECURE && hp != 0 && {
                    let (ho, hl) = (hp as u32 as usize, (hp >> 32) as usize);
                    if hl > 0 && hl <= 16 && ho + hl >= 16 && *ptr.add(ho + hl - 1) != b'.' {
                        let ((b, d), sh) = (host16_sse2(buf, ho + hl - 16), 16 - hl);
                        host_short_check(buf, ho, hl, b >> sh, d >> sh)
                    } else {
                        false
                    }
                };
                (SHORT_OK_BIT | (pos as u64) | meta | ((cnt as u64) << 24) | ((hok as u64) << 32) | ((has_sec as u64) << 33), hp)
            }
            Err(cnt) => (cnt as u64, 0),
        }
    }
}
// SAFETY: caller guarantees `32 <= total <= base + 64` and AVX2+BMI1+BMI2 are enabled.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn short_masks_from_avx2(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
    unsafe {
        avx2_init_sc!(sc, TCHAR_A_NO_US.as_ptr());
        macro_rules! masks32 {
            ($off:expr) => {{
                let d = _mm256_loadu_si256(ptr.add($off) as *const __m256i);
                (
                    simd_block_scanner!(@val_mask avx2, sc, d),
                    simd_block_scanner!(@name_mask avx2, sc, d),
                )
            }};
        }
        if total > base + 32 {
            let ((v0, n0), (v1, n1), sh) = (masks32!(base), masks32!(total - 32), base + 64 - total);
            ((v0 as u64) | (((v1 >> sh) as u64) << 32), (n0 as u64) | (((n1 >> sh) as u64) << 32))
        } else {
            let ((v0, n0), sh) = (masks32!(total - 32), base + 32 - total);
            ((v0 >> sh) as u64, (n0 >> sh) as u64)
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_request_short_avx2<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>], mlen: usize) -> (u64, u64) {
    unsafe {
        let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 16);
        parse_request_short_body::<SECURE, false>(buf, headers, mlen, vm, nm)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn parse_request_short_sse2<const SECURE: bool, const TINY: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>], mlen: usize) -> (u64, u64) {
    // SAFETY: SSE2 baseline on x86_64 and `16 <= buf.len() <= 64`.
    unsafe {
        let (vm, nm) = short_masks_from(buf.as_ptr(), buf.len(), 16);
        parse_request_short_body::<SECURE, TINY>(buf, headers, mlen, vm, nm)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_request_short_fast<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> (u64, u64) {
    let len = buf.len();
    if !(16..=80).contains(&len) {
        return (0, 0);
    }
    let Some((mlen, _, tag)) = crate::span::match_known_method_u64(read_le_u64(buf, 0)) else {
        return (0, 0);
    };
    if tag == HeadMeta::METHOD_CONNECT {
        return (0, 0);
    }
    if len < 32 {
        return parse_request_short_sse2::<SECURE, true>(buf, headers, mlen);
    }
    if len >= 32 {
        dispatch_avx2!(return parse_request_short_avx2::<SECURE>(buf, headers, mlen));
    }
    if len <= 64 {
        return parse_request_short_sse2::<SECURE, false>(buf, headers, mlen);
    }
    (0, 0)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_response_short_body<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>], val_mask: u64, name_mask: u64) -> u64 {
    // SAFETY: `16 <= total <= 76`, all loads bounds-checked below.
    unsafe {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        let (vw, sp8, d0, d1, d2, b12, crlf12) =
            (core::ptr::read_unaligned(ptr as *const u64).to_le(), *ptr.add(8), *ptr.add(9), *ptr.add(10), *ptr.add(11), *ptr.add(12), core::ptr::read_unaligned(ptr.add(12) as *const u16).to_le());
        if sp8 != b' ' {
            return 0;
        }
        let (ver, Some(code)) = ((vw >> 56) & 1, crate::span::parse_status_code_3(d0, d1, d2)) else {
            return 0;
        };
        if SECURE && code.wrapping_sub(100) >= 500 {
            return 0;
        }
        let (roff, rlen, pos) = if b12 == b' ' {
            let m = val_mask >> 1;
            if m == 0 {
                return 0;
            }
            let eol = 13 + m.trailing_zeros() as usize;
            if eol + 4 > total || core::ptr::read_unaligned(ptr.add(eol) as *const u16).to_le() != u16::from_le_bytes(*b"\r\n") {
                return 0;
            }
            (13u64, (eol - 13) as u64, eol + 2)
        } else if crlf12 == u16::from_le_bytes(*b"\r\n") {
            (12u64, 0u64, 14)
        } else {
            return 0;
        };
        match parse_short_headers_loop::<SECURE, false, 12>(buf, headers, pos, val_mask, name_mask) {
            Ok((end, cnt, _, has_sec)) => SHORT_OK_BIT | (end as u64) | ((cnt as u64) << 8) | ((code as u64) << 16) | (ver << 26) | (roff << 27) | (rlen << 34) | ((has_sec as u64) << 41),
            Err(w) => w as u64,
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_response_short_avx2<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> u64 {
    unsafe {
        let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 12);
        parse_response_short_body::<SECURE>(buf, headers, vm, nm)
    }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn parse_response_short_sse2<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> u64 {
    // SAFETY: SSE2 baseline on x86_64 and `16 <= buf.len() <= 76`.
    unsafe {
        let (vm, nm) = short_masks_from(buf.as_ptr(), buf.len(), 12);
        parse_response_short_body::<SECURE>(buf, headers, vm, nm)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_response_short_fast<const SECURE: bool>(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> u64 {
    if !(16..=76).contains(&buf.len()) || ((read_le_u64(buf, 0) ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 {
        return 0;
    }
    if buf.len() >= 32 {
        dispatch_avx2!(return parse_response_short_avx2::<SECURE>(buf, headers));
    }
    parse_response_short_sse2::<SECURE>(buf, headers)
}
#[inline(always)]
fn unpack_parse_res(v: u64) -> Result<usize, Error> {
    if (v & FUSED_ERR_BIT) == 0 {
        Ok((v & FUSED_END_MASK) as usize)
    } else {
        Err(unpack_fused_err(v))
    }
}
#[inline(always)]
fn unpack_parse_res_ascii(v: u64) -> Result<(usize, bool), Error> {
    if (v & FUSED_ERR_BIT) == 0 {
        Ok(((v & FUSED_END_MASK) as usize, ((v >> 40) & 1) != 0))
    } else {
        Err(unpack_fused_err(v))
    }
}
#[inline(always)]
fn hdr_ptrs(headers: &mut [MaybeUninit<Header>]) -> (*mut Header, *mut Header) {
    let p = headers.as_mut_ptr().cast::<Header>();
    // SAFETY: `p.add(headers.len())` is one-past-the-end of `headers`.
    (p, unsafe { p.add(headers.len()) })
}
define_dispatch! {
    fn dispatch_parse_simd_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_request_tight,
        parse_request_avx2,
        parse_request_sse42,
        parse_request_neon,
        scalar_parse_request
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_simd(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res(dispatch_parse_simd_raw(buf, out, hs, he))
}
#[inline(always)]
pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    #[cfg(target_arch = "x86_64")]
    if (16..=80).contains(&buf.len()) {
        let (r, _) = parse_request_short_fast::<false>(buf, headers);
        if (r & SHORT_OK_BIT) != 0 {
            let mlen = ((r >> 17) & 7) as u32;
            (out.method, out.path, out.version, out.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize);
            return Ok((r & 0xff) as usize);
        }
    }
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res(dispatch_parse_simd_raw(buf, out, hs, he))
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! parse_request_line_avx2_body {
    ($lbl:lifetime, $fused:expr, $buf:expr) => {
        $lbl: {
            let buf = $buf;
            let (ms, ps, mut meta) = match crate::span::request_line_prefix_meta::<$fused>(buf, 0) {
                Ok(v) => v,
                Err(e) => break $lbl Err(e),
            };
            let (tot, ptr, mut q, mut path_ok) = (buf.len(), buf.as_ptr(), ps, $fused);
            let pe = if q + 32 <= tot {
                let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
                let (lo_t, hi_t, m0f, z) = if $fused {
                    (
                        _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
                        _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
                        _mm256_set1_epi8(0x0f),
                        _mm256_setzero_si256(),
                    )
                } else {
                    (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256())
                };
                macro_rules! bad_path_vec {
                    ($d:expr) => {
                        _mm256_cmpeq_epi8(
                            _mm256_and_si256(
                                _mm256_shuffle_epi8(lo_t, $d),
                                _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16($d, 4), m0f)),
                            ),
                            z,
                        )
                    };
                }
                loop {
                    let d = _mm256_loadu_si256(ptr.add(q) as *const __m256i);
                    let s = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32;
                    if s != 0 {
                        let off = s.trailing_zeros() as usize;
                        let at = q + off;
                        if at > ps && *ptr.add(at) == b' ' {
                            if $fused && path_ok && off > 0 {
                                path_ok = ((_mm256_movemask_epi8(bad_path_vec!(d)) as u32) & ((1u32 << off) - 1)) == 0;
                            }
                            break at;
                        }
                        break $lbl Err(Error::Invalid);
                    }
                    if $fused && path_ok {
                        path_ok = _mm256_movemask_epi8(bad_path_vec!(d)) == 0;
                    }
                    q += 32;
                    if q + 32 > tot {
                        path_ok = false;
                        break match path_scan_tail(buf, q, ps) {
                            Ok(p) => p,
                            Err(e) => break $lbl Err(e),
                        };
                    }
                }
            } else {
                path_ok = false;
                match path_scan_tail(buf, q, ps) {
                    Ok(p) => p,
                    Err(e) => break $lbl Err(e),
                }
            };
            if $fused && path_ok {
                path_ok = buf[ps] == b'/' && (pe - ps == 1 || buf[ps + 1] != b'/');
            }
            let (v, pos, crlf) = match crate::span::version_and_crlf_meta(buf, pe + 1) {
                Ok(v) => v,
                Err(e) => break $lbl Err(e),
            };
            if $fused {
                meta.strict_crlf &= crlf;
            }
            Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok))
        }
    };
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_request_avx2_compat<'b>(buf: &'b [u8], out: &mut RequestHead, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> u64 {
    debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `buf.len() >= 32`.
    let (m, p, ver, pos, _, _) = match unsafe { parse_request_line_avx2_body!('rline, false, buf) } {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request_head(out);
            return pack_fused_err(e);
        }
    };
    (out.method, out.path, out.version) = (m, p, ver);
    match if buf.len() >= 64 { packed_headers_avx2_eager!(@body 64, u64, false, false, buf, pos, hstart, hend) } else { packed_headers_avx2_eager!(@body 32, u32, false, false, buf, pos, hstart, hend) } {
        Ok((end, count, _, _, _, _)) => {
            out.count = count;
            end as u64
        }
        Err(e) => {
            crate::span::reset_request_head(out);
            pack_fused_err(e)
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_response_avx2_compat<'b>(buf: &'b [u8], out: &mut ResponseHead, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> u64 {
    debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `buf.len() >= 32`.
    let (ver, code, r, pos, _, rasc) = match unsafe { crate::span::parse_response_line_meta::<true>(buf, 0) } {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response_head(out);
            return pack_fused_err(e);
        }
    };
    (out.version, out.code, out.reason) = (ver, code, r);
    match if buf.len() >= 64 { packed_headers_avx2_eager!(@body 64, u64, false, false, buf, pos, hstart, hend) } else { packed_headers_avx2_eager!(@body 32, u32, false, false, buf, pos, hstart, hend) } {
        Ok((end, count, _, _, _, _)) => {
            out.count = count;
            (end as u64) | ((rasc as u64) << 40)
        }
        Err(e) => {
            crate::span::reset_response_head(out);
            pack_fused_err(e)
        }
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<usize, Error> {
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2!({
            let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            let res = unpack_parse_res(parse_request_avx2_compat(buf, out, hs, hs.add(headers.len())));
            if RESTORE_ON_ERR && res.is_err() {
                for h in headers.iter_mut() {
                    h.write(crate::EMPTY_HEADER);
                }
            }
            return res;
        });
    }
    parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, headers, |sp| dispatch_parse(buf, out, sp).map(|pos| (pos, out.count))).map(|(pos, _)| pos)
}
define_dispatch! {
    fn dispatch_parse_response_simd_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_response_tight,
        parse_response_avx2,
        parse_response_sse42,
        parse_response_neon,
        scalar_parse_response
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_simd(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res(dispatch_parse_response_simd_raw(buf, out, hs, he))
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_ascii(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, bool), Error> {
    #[cfg(target_arch = "x86_64")]
    if (16..=76).contains(&buf.len()) {
        let r = parse_response_short_fast::<false>(buf, headers);
        if (r & SHORT_OK_BIT) != 0 {
            (out.version, out.code, out.reason, out.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, ((r >> 8) & 0xff) as usize);
            return Ok(((r & 0xff) as usize, true));
        }
    }
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res_ascii(dispatch_parse_response_simd_raw(buf, out, hs, he))
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_compat_ascii<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, bool), Error> {
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2!({
            let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            let res = unpack_parse_res_ascii(parse_response_avx2_compat(buf, out, hs, hs.add(headers.len())));
            if RESTORE_ON_ERR && res.is_err() {
                for h in headers.iter_mut() {
                    h.write(crate::EMPTY_HEADER);
                }
            }
            return res;
        });
    }
    parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, headers, |sp| dispatch_parse_response_ascii(buf, out, sp).map(|r| (r, out.count))).map(|(r, _)| r)
}
#[inline(always)]
pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    dispatch_parse_response_ascii(buf, out, headers).map(|(p, _)| p)
}
define_dispatch! {
    fn dispatch_parse_fused_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_request_tight_fused,
        parse_request_avx2_fused,
        parse_request_sse42_fused,
        parse_request_neon_fused,
        scalar_parse_request_fused
    }
}
define_dispatch! {
    fn dispatch_parse_response_fused_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_response_tight_fused,
        parse_response_avx2_fused,
        parse_response_sse42_fused,
        parse_response_neon_fused,
        scalar_parse_response_fused
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers);
    dispatch_parse_fused_raw(buf, out, hs, he)
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers);
    dispatch_parse_response_fused_raw(buf, out, hs, he)
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_headers_short_avx2(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Option<(usize, usize)> {
    unsafe {
        let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 0);
        parse_short_headers_loop::<false, false, 0>(buf, headers, 0, vm, nm).ok().map(|(e, c, _, _)| (e, c))
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn parse_headers_short_fast(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Option<(usize, usize)> {
    let len = buf.len();
    if !(16..=64).contains(&len) {
        return None;
    }
    if len >= 32 {
        dispatch_avx2!(return parse_headers_short_avx2(buf, headers));
    }
    // SAFETY: SSE2 is baseline on x86_64 and `16 <= len <= 64`.
    unsafe {
        let (vm, nm) = short_masks_from(buf.as_ptr(), len, 0);
        parse_short_headers_loop::<false, false, 0>(buf, headers, 0, vm, nm).ok().map(|(e, c, _, _)| (e, c))
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_headers_avx2_at(b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    #[cfg(target_arch = "x86_64")]
    {
        if b.len() >= 64 {
            packed_headers_avx2_eager!(@body 64, u64, false, false, b, pos, hstart, hend)
        } else {
            packed_headers_avx2_eager!(@body 32, u32, false, false, b, pos, hstart, hend)
        }
    }
    #[cfg(target_arch = "x86")]
    {
        packed_headers_avx2_eager!(@body 32, u32, false, false, b, pos, hstart, hend)
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_from(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    if pos == 0
        && let Some(r) = parse_headers_short_fast(buf, headers)
    {
        return Ok(r);
    }
    let r = 'd: {
        dispatch_simd!(
            buf.len(),
            avx512: break 'd avx512_parse_headers_into::<false, false>(buf, pos, headers),
            avx2: {
                let (hs, he) = hdr_ptrs(headers);
                break 'd parse_headers_avx2_at(buf, pos, hs, he)
            },
            sse42: break 'd sse42_parse_headers_into::<false, false>(buf, pos, headers),
            neon: break 'd if buf.len() >= 64 {
                neon_parse_headers_into(buf, pos, headers)
            } else {
                swar_parse_headers_into_const(buf, pos, headers)
            }
        );
        swar_parse_headers_into_const(buf, pos, headers)
    };
    r.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    dispatch_parse_headers_from(buf, 0, headers)
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_compat<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, usize), Error> {
    parse_compat_in_place::<true, _>(buf, headers, |sp| dispatch_parse_headers(buf, sp))
}
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "simd-tier-override",
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
        not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
#[inline(always)]
fn path_scan_short_16(buf: &[u8], pstart: usize) -> Result<Result<usize, usize>, Error> {
    let (total, mut q, limit) = (buf.len(), pstart, pstart + 16);
    while q + 8 <= total && q + 8 <= limit {
        let stop = path_stop_mask(read_le_u64(buf, q));
        if stop != 0 {
            let at = q + ((stop.trailing_zeros() as usize) >> 3);
            return if buf[at] == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) };
        }
        q += 8;
    }
    while q < total && q < limit {
        let b = buf[q];
        if b == b' ' {
            return Ok(Ok(q));
        }
        ensure!((33..=126).contains(&b), Error::Invalid);
        q += 1;
    }
    Ok(Err(q))
}
define_tier_pair! {
    cfg: cfg(all(
        target_arch = "x86_64",
        any(
            feature = "simd-tier-override",
            all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
            not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    )),
    tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"),
    assume_avx2: true,
    req: (parse_request_tight, parse_request_tight_fused, |b, FUSED| {
        // SAFETY: AVX-512F/BW/VL enabled on this function.
        unsafe { parse_request_line_masks::<FUSED>(b) }
    }),
    resp: (parse_response_tight, parse_response_tight_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: `hs..he` is a valid mutable slice of `MaybeUninit<Header>`.
        let h = unsafe { core::slice::from_raw_parts_mut(hs.cast::<MaybeUninit<Header>>(), he.offset_from(hs) as usize) };
        if t < 64 {
            swar_parse_headers_into_const(b, p, h)
        } else {
            // SAFETY: AVX-512F/BW/VL enabled and `t >= 64`.
            unsafe { avx512_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
        }
    }
}
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "simd-tier-override",
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
        not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
define_packed_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] fn avx512_parse_headers_into, avx512, 64);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_packed_headers_into!(#[target_feature(enable = "sse4.2")] #[inline] fn sse42_parse_headers_into, sse42, 16);
pub(crate) fn for_each_checked_header_swar(sl: &[u8], hs: usize, mut on_hdr: impl FnMut(Span, Span) -> Result<(), Error>) -> Result<(), Error> {
    let (he, mut pos) = (sl.len(), hs);
    while pos < he {
        ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
        let SwarNameScan::Colon(cp) = swar_name_scan(sl, pos) else { return Err(Error::Invalid) };
        ensure!(cp != pos, Error::Invalid);
        let SwarValueScan::Eol(le, cr) = swar_value_scan(sl, cp + 1) else { return Err(Error::Invalid) };
        ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
        let (vs, ve) = trim_ows(sl, cp + 1, le);
        on_hdr(Span { off: pos as u32, len: (cp - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 })?;
        pos = le + 1 + usize::from(cr);
    }
    Ok(())
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! checked_lookup_avx2_body {
    ($w:tt, $mty:ty, $sl:expr, $hs:expr, $name:expr) => {{
        let (sl, name) = ($sl, $name);
        let (he, ptr, nlen, mut pos, mut found) = (sl.len(), sl.as_ptr(), name.len(), $hs, None);
        let (fm0, t0) = if nlen > 0 { fold_byte(name[0]) } else { (0, 0) };
        avx2_init_sc!(sc, TCHAR_A.as_ptr());
        let mut bs = pos.min(he - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
        'chk: {
            while pos < he {
                if pos >= bs + $w {
                    bs = pos.min(he - $w);
                    packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                }
                let off = pos - bs;
                let (nm, vm) = (bn >> off, bv >> off);
                let (cp, refilled) = if nm != 0 {
                    (pos + nm.trailing_zeros() as usize, false)
                } else {
                    let mut sp = bs + $w;
                    let c = loop {
                        if sp >= he {
                            break 'chk Err(Error::Invalid);
                        }
                        bs = sp.min(he - $w);
                        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                        let m = bn >> (sp - bs);
                        if m != 0 {
                            break sp + m.trailing_zeros() as usize;
                        }
                        sp = bs + $w;
                    };
                    (c, true)
                };
                if cp == pos || *ptr.add(cp) != b':' {
                    return Err(Error::Invalid);
                }
                let (le, _, next_pos) = if !refilled
                    && vm != 0
                    && {
                        let at = pos + vm.trailing_zeros() as usize;
                        at + 1 < he && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n")
                    }
                {
                    let at = pos + vm.trailing_zeros() as usize;
                    (at, true, at + 2)
                } else {
                    let mut sp = if !refilled && vm == 0 { bs + $w } else { cp + 1 };
                    packed_headers_avx2_eager!(
                        @scan_val_loop $w, sc, ptr, he, sp, bs, bn, bv,
                        break 'chk Err(Error::Invalid),
                        |_cr| break 'chk Err(Error::Invalid),
                        break 'chk Err(Error::Invalid)
                    )
                };
                if found.is_none()
                    && cp - pos == nlen
                    && (nlen == 0 || (*ptr.add(pos) | fm0) == t0)
                    && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name)
                {
                    let (vs, ve) = trim_ows_fast(ptr, cp, le);
                    found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
                }
                pos = next_pos;
            }
            Ok(found)
        }
        .map_err(|_| Error::Invalid)
    }};
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn checked_lookup_avx2_64(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    unsafe { checked_lookup_avx2_body!(64, u64, sl, hs, name) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn checked_lookup_avx2(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    unsafe { checked_lookup_avx2_body!(32, u32, sl, hs, name) }
}
pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (sl, nlen, mut found) = (&buf[..he], name.len(), None);
    #[cfg(target_arch = "x86_64")]
    if he - hs >= 64 {
        dispatch_avx2!(return checked_lookup_avx2_64(sl, hs, name));
    }
    if he - hs >= 32 {
        dispatch_avx2!(return checked_lookup_avx2(sl, hs, name));
    }
    for_each_checked_header_swar(sl, hs, |ns, vs| {
        if found.is_none() && ns.len as usize == nlen && name_eq_ci_unchecked(ns.as_slice(sl), name) {
            found = Some(vs);
        }
        Ok(())
    })?;
    Ok(found)
}
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "simd-tier-override",
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
        not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
#[inline(never)]
unsafe fn parse_request_line_masks_long(buf: &[u8], mut bs: usize) -> Result<usize, Error> {
    // SAFETY: AVX-512F/BW/VL enabled; loads stay within `0..tot`.
    unsafe {
        let (tot, sp_v, del_v, hi_v) = (buf.len(), _mm512_set1_epi8(32), _mm512_set1_epi8(127), _mm512_set1_epi8(-128));
        while bs < tot {
            let (dat, keep) = if bs + 64 <= tot {
                (_mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i), u64::MAX)
            } else {
                let k = (1u64 << (tot - bs)) - 1;
                (_mm512_maskz_loadu_epi8(k, buf.as_ptr().add(bs) as *const i8), k)
            };
            let (sp_m, bad_m, hi_m) = (_mm512_cmpeq_epu8_mask(dat, sp_v) & keep, (_mm512_cmplt_epu8_mask(dat, sp_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep, _mm512_cmpge_epu8_mask(dat, hi_v) & keep);
            if sp_m != 0 {
                let s = sp_m.trailing_zeros() as usize;
                return if (bad_m != 0 && (bad_m.trailing_zeros() as usize) < s) || (s > 0 && (hi_m & ((1u64 << s) - 1)) != 0) { Err(Error::Invalid) } else { Ok(bs + s) };
            }
            ensure!(bad_m == 0 && hi_m == 0, Error::Invalid);
            bs += 64;
        }
        Err(Error::Incomplete)
    }
}
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "simd-tier-override",
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
        not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
unsafe fn parse_request_line_masks<const FUSED: bool>(buf: &[u8]) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
    let (ms, ps, mut meta) = crate::span::request_line_prefix_meta::<FUSED>(buf, 0)?;
    let pe = match path_scan_short_16(buf, ps) {
        Ok(Ok(pe)) if pe > ps => pe,
        Ok(Err(q)) => {
            // SAFETY: AVX-512F/BW/VL enabled on this function.
            unsafe { parse_request_line_masks_long(buf, q) }?
        }
        _ => return Err(Error::Invalid),
    };
    let (v, pos, crlf) = crate::span::version_and_crlf_meta(buf, pe + 1)?;
    if FUSED {
        meta.strict_crlf &= crlf;
    }
    Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, false))
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
fn path_scan_tail(buf: &[u8], q: usize, ps: usize) -> Result<usize, Error> {
    match path_scan(buf, q) {
        PathScan::Space(p) if p > ps => Ok(p),
        PathScan::Eof => Err(Error::Incomplete),
        _ => Err(Error::Invalid),
    }
}
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[cold]
#[inline(never)]
unsafe fn parse_headers_avx2_32_eager(b: &[u8], p: usize, hs: *mut Header, he: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    packed_headers_avx2_eager!(@body 32, u32, false, false, b, p, hs, he)
}
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[cold]
#[inline(never)]
unsafe fn parse_headers_avx2_32_fused<const IS_RESP: bool>(b: &[u8], p: usize, hs: *mut Header, he: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    packed_headers_avx2_eager!(@body 32, u32, true, true, IS_RESP, b, p, hs, he)
}
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    any(
        feature = "simd-tier-override",
        not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
macro_rules! avx2_tier_headers {
    ($b:expr, $t:expr, $p:expr, $hs:expr, $he:expr, $fused:ident, $is_resp:ident) => {{
        if $t < 32 {
            // SAFETY: `hs..he` is a valid mutable slice of `MaybeUninit<Header>`.
            let h = unsafe { core::slice::from_raw_parts_mut($hs.cast::<MaybeUninit<Header>>(), $he.offset_from($hs) as usize) };
            swar_parse_headers_into_const($b, $p, h)
        } else if $fused {
            #[cfg(target_arch = "x86_64")]
            {
                if $t >= 64 {
                    packed_headers_avx2_eager!(@body 64, u64, true, true, $is_resp, $b, $p, $hs, $he)
                } else {
                    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `$t >= 32`.
                    unsafe { parse_headers_avx2_32_fused::<$is_resp>($b, $p, $hs, $he) }
                }
            }
            #[cfg(target_arch = "x86")]
            {
                packed_headers_avx2_eager!(@body 32, u32, true, true, $is_resp, $b, $p, $hs, $he)
            }
        } else {
            #[cfg(target_arch = "x86_64")]
            {
                if $t >= 64 {
                    packed_headers_avx2_eager!(@body 64, u64, false, false, $b, $p, $hs, $he)
                } else {
                    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `$t >= 32`.
                    unsafe { parse_headers_avx2_32_eager($b, $p, $hs, $he) }
                }
            }
            #[cfg(target_arch = "x86")]
            {
                packed_headers_avx2_eager!(@body 32, u32, false, false, $b, $p, $hs, $he)
            }
        }
    }};
}
define_tier_pair! {
    cfg: cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    )),
    tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"),
    assume_avx2: true,
    req: (parse_request_avx2, parse_request_avx2_fused, |b, FUSED| {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
        unsafe { parse_request_line_avx2_body!('rline, FUSED, b) }
    }),
    resp: (parse_response_avx2, parse_response_avx2_fused),
    headers: |b, t, p, hs, he, FUSED| avx2_tier_headers!(b, t, p, hs, he, FUSED, IS_RESP)
}
define_tier_pair! {
    cfg: cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    )),
    tf: target_feature(enable = "sse4.2"),
    assume_avx2: false,
    req: (parse_request_sse42, parse_request_sse42_fused, |b, _F| {
        crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))
    }),
    resp: (parse_response_sse42, parse_response_sse42_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: `hs..he` is a valid mutable slice of `MaybeUninit<Header>`.
        let h = unsafe { core::slice::from_raw_parts_mut(hs.cast::<MaybeUninit<Header>>(), he.offset_from(hs) as usize) };
        if t < 16 {
            swar_parse_headers_into_const(b, p, h)
        } else {
            // SAFETY: SSE4.2 is enabled on this function and `t >= 16`.
            unsafe { sse42_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
        }
    }
}
pub(crate) enum SwarNameScan {
    Colon(usize),
    Invalid,
    Eof,
}
#[inline(always)]
pub(crate) fn swar_name_scan(buf: &[u8], pos: usize) -> SwarNameScan {
    let e = scan_token_end(buf, pos);
    if e < buf.len() {
        if buf[e] == b':' {
            SwarNameScan::Colon(e)
        } else {
            SwarNameScan::Invalid
        }
    } else {
        SwarNameScan::Eof
    }
}
pub(crate) enum SwarValueScan {
    Eol(usize, bool),
    Invalid,
    Eof,
}
#[inline(always)]
fn value_stop_mask(c: u64) -> u64 {
    (c.wrapping_sub(0x2020_2020_2020_2020) & !c & 0x8080_8080_8080_8080) | word_has_mask(c, 0x7f)
}
#[inline(always)]
pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let tot = buf.len();
    macro_rules! chk8 {
        ($o:expr) => {{
            let s = value_stop_mask(read_le_u64(buf, $o));
            if s != 0 {
                let at = $o + ((s.trailing_zeros() as usize) >> 3);
                match buf[at] {
                    b'\r' => return SwarValueScan::Eol(at, true),
                    b'\n' => return SwarValueScan::Eol(at, false),
                    9 => {
                        pos = at + 1;
                        continue;
                    }
                    _ => return SwarValueScan::Invalid,
                }
            }
        }};
    }
    while pos + 16 <= tot {
        chk8!(pos);
        chk8!(pos + 8);
        pos += 16;
    }
    while pos + 8 <= tot {
        chk8!(pos);
        pos += 8;
    }
    while pos < tot {
        let b = buf[pos];
        if b == b'\r' || b == b'\n' {
            return SwarValueScan::Eol(pos, b == b'\r');
        } else if !(b == 9 || b > 31) || b == 127 {
            return SwarValueScan::Invalid;
        }
        pos += 1;
    }
    SwarValueScan::Eof
}
trait HeaderScanner {
    unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan;
    unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan;
}
struct SwarHeaderScanner;
impl HeaderScanner for SwarHeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan {
        swar_name_scan(b, p)
    }
    #[inline(always)]
    unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan {
        swar_value_scan(b, p)
    }
}
#[inline(always)]
fn trim_ows(b: &[u8], s: usize, e: usize) -> (usize, usize) {
    let t = trim_ows_slice(&b[s..e]);
    let ns = t.as_ptr() as usize - b.as_ptr() as usize;
    (ns, ns + t.len())
}
#[inline(always)]
fn consume_eol(b: &[u8], eol: usize, cr: bool) -> Result<usize, Error> {
    if !cr {
        return Ok(eol + 1);
    }
    match b.get(eol + 1) {
        Some(b'\n') => Ok(eol + 2),
        None => Err(Error::Incomplete),
        Some(_) => Err(Error::Invalid),
    }
}
#[inline(always)]
unsafe fn parse_headers_with<const RESUME: bool, const ONE: bool, S: HeaderScanner>(
    buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>], cur: &mut ParseCursor, mut cnt: usize, sec_len_mask: u64,
) -> Result<(usize, usize, bool, bool), Error> {
    let (tot, hcap, mut all_crlf, mut flags, mut sec_mask, mut hp, mut hs, mut ha) = (buf.len(), headers.len(), true, 0u8, 0u64, 0u8, 0usize, 0usize);
    let fused = sec_len_mask != 0;
    if RESUME {
        ensure!(cnt <= hcap && pos <= tot && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 31, Error::Invalid);
        (flags, sec_mask) = (cur.flags, cur.sec_mask);
        if cur.offset as usize == pos {
            (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize);
            ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= tot) || (hp == 2 && ha > pos && ha < tot && buf[ha] == b':' && hs > ha && hs <= tot), Error::Invalid);
        }
    }
    macro_rules! inc {
        ($o:expr, $p:expr, $s:expr, $a:expr) => {{
            if RESUME {
                *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, sec_mask, flags };
            }
            return Err(Error::Incomplete);
        }};
    }
    loop {
        if pos >= tot {
            inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 });
        }
        match buf[pos] {
            b'\r' => match consume_eol(buf, pos, true) {
                Ok(n) => {
                    pos = n;
                    break;
                }
                Err(Error::Incomplete) => inc!(pos, 0, 0, 0),
                Err(e) => return Err(e),
            },
            b'\n' => {
                all_crlf = false;
                if RESUME && fused {
                    flags |= crate::span::CUR_NON_CRLF;
                }
                pos += 1;
                break;
            }
            b if b <= 32 => return Err(Error::Invalid),
            _ => {}
        }
        ensure!(cnt < hcap, Error::TooManyHeaders);
        let ns = pos;
        // SAFETY: caller guarantees target features required by `S` are available; `cnt < hcap`.
        unsafe {
            let (cp, vf) = if RESUME && hp == 2 {
                (ha, hs)
            } else {
                let nstart = if RESUME && hp == 1 { hs } else { pos };
                match S::scan_name(buf, nstart) {
                    SwarNameScan::Colon(c) if c > ns => {
                        if RESUME && fused && (flags & crate::span::CUR_US) == 0 && marbhttp_header_secure::_swar::find_byte_from_swar(&buf[..c], nstart, b'_').is_some() {
                            flags |= crate::span::CUR_US;
                        }
                        (c, 0)
                    }
                    SwarNameScan::Eof => {
                        if RESUME && fused && (flags & crate::span::CUR_US) == 0 && marbhttp_header_secure::_swar::find_byte_from_swar(buf, nstart, b'_').is_some() {
                            flags |= crate::span::CUR_US;
                        }
                        inc!(ns, 1, tot, 0);
                    }
                    _ => return Err(Error::Invalid),
                }
            };
            hp = 0;
            let vsc = if RESUME { vf.max(cp + 1) } else { cp + 1 };
            if vsc >= tot {
                inc!(ns, 2, tot, cp);
            }
            let (eol, cr) = match S::scan_value(buf, vsc) {
                SwarValueScan::Eol(e, c) => (e, c),
                SwarValueScan::Invalid => return Err(Error::Invalid),
                SwarValueScan::Eof => inc!(ns, 2, tot, cp),
            };
            pos = match consume_eol(buf, eol, cr) {
                Ok(n) => n,
                Err(Error::Incomplete) => inc!(ns, 2, eol, cp),
                Err(e) => return Err(e),
            };
            all_crlf &= cr;
            if RESUME && fused {
                if !cr {
                    flags |= crate::span::CUR_NON_CRLF;
                }
                let nlen = cp - ns;
                if nlen >= 64 {
                    flags |= crate::span::CUR_LONG_NAME;
                } else if cnt < 64 {
                    sec_mask |= ((sec_len_mask >> nlen) & 1) << cnt;
                }
            }
            let (vs, ve) = trim_ows(buf, cp + 1, eol);
            write_header_at(headers.as_mut_ptr().add(cnt).cast(), ns, cp, vs, ve);
            cnt += 1;
        }
        if ONE {
            *cur = ParseCursor { offset: pos as u32, count: cnt as u32, phase: 0, scan: 0, aux: 0, sec_mask, flags };
            return Ok((pos, cnt, all_crlf, false));
        }
    }
    if RESUME {
        cur.flags = flags;
        cur.sec_mask = sec_mask;
    }
    Ok((pos, cnt, all_crlf, true))
}
#[cold]
#[inline(never)]
pub(crate) fn swar_parse_headers_into_const(b: &[u8], pos: usize, h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: `SwarHeaderScanner` requires no special CPU features.
    unsafe { parse_headers_with::<false, false, SwarHeaderScanner>(b, pos, h, &mut ParseCursor::default(), 0, 0) }.map(|(e, c, crlf, _)| (e, c, crlf, 0, 0, false))
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! parse_headers_avx2_resume_body {
    ($w:tt, $mty:ty, $buf:expr, $pos:expr, $headers:expr, $cur:expr, $cnt:expr, $sec_len_mask:expr) => {{
        let (buf, mut pos, headers, cur, mut cnt, sec_len_mask) = ($buf, $pos, $headers, $cur, $cnt, $sec_len_mask);
        let (fused, total, ptr, hcap, mut fl, mut sec_mask) = (sec_len_mask != 0, buf.len(), buf.as_ptr(), headers.len(), cur.flags, cur.sec_mask);
        ensure!(cnt <= hcap && pos <= total && !(pos == 0 && cnt > 0) && cur.phase <= 2 && fl <= 31, Error::Invalid);
        let (hp, hs, ha) = if cur.offset as usize == pos {
            let (p, s, a) = (cur.phase, cur.scan as usize, cur.aux as usize);
            ensure!(
                p == 0 || (p == 1 && s >= pos && s <= total) || (p == 2 && a > pos && a < total && *ptr.add(a) == b':' && s > a && s <= total),
                Error::Invalid
            );
            (p, s, a)
        } else {
            (0, 0, 0)
        };
        macro_rules! save_inc {
            ($p:expr, $s:expr, $a:expr) => {{
                *cur = ParseCursor {
                    offset: pos as u32,
                    count: cnt as u32,
                    phase: $p,
                    scan: $s as u32,
                    aux: $a as u32,
                    sec_mask,
                    flags: fl,
                };
                return Err(Error::Incomplete);
            }};
        }
        macro_rules! rec_sec {
            ($nlen:expr) => {
                if fused {
                    if $nlen >= 64 {
                        fl |= crate::span::CUR_LONG_NAME;
                    } else if cnt < 64 {
                        sec_mask |= ((sec_len_mask >> $nlen) & 1) << cnt;
                    }
                }
            };
        }
        let mut stop_us = fused && (fl & crate::span::CUR_US) == 0;
        let mut sc = (
            _mm256_set1_epi8(1),
            _mm256_set1_epi8(33),
            _mm256_set1_epi8(15),
            _mm256_setzero_si256(),
            _mm256_broadcastsi128_si256(_mm_loadu_si128((if stop_us { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() }).cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
        let mut bs = (if hp != 0 { hs } else { pos }).min(total - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
        macro_rules! scan_val_resume {
            ($cp:expr, $val_start:expr) => {{
                let val_res: Result<(usize, bool, usize), (Error, usize)> = 'val: {
                    let mut sp = $val_start;
                    Ok(packed_headers_avx2_eager!(
                        @scan_val_loop $w, sc, ptr, total, sp, bs, bn, bv,
                        break 'val Err((Error::Incomplete, total)),
                        |cr_at| break 'val Err((Error::Incomplete, cr_at)),
                        break 'val Err((Error::Invalid, 0))
                    ))
                };
                let (le, is_cr, next_pos) = match val_res {
                    Ok(v) => v,
                    Err((Error::Incomplete, sc_at)) => save_inc!(2, sc_at, $cp),
                    Err((e, _)) => return Err(e),
                };
                if fused && !is_cr {
                    fl |= crate::span::CUR_NON_CRLF;
                }
                let ((vs, ve), nlen) = (trim_ows_fast(ptr, $cp, le), $cp - pos);
                rec_sec!(nlen);
                *headers.as_mut_ptr().add(cnt) = Header {
                    name: Span { off: pos as u32, len: nlen as u32 },
                    value: Span { off: vs as u32, len: (ve - vs) as u32 },
                };
                cnt += 1;
                pos = next_pos;
            }};
        }
        macro_rules! scan_name_slow {
            ($nsp_init:expr) => {{
                let mut nsp = $nsp_init;
                loop {
                    if nsp >= bs + $w {
                        if nsp >= total {
                            if cnt >= hcap {
                                return Err(Error::TooManyHeaders);
                            }
                            save_inc!(1, total, 0);
                        }
                        bs = nsp.min(total - $w);
                        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                    }
                    let nm = bn >> (nsp - bs);
                    let cpos = if nm != 0 {
                        nsp + nm.trailing_zeros() as usize
                    } else {
                        let mut sp = bs + $w;
                        loop {
                            if sp >= total {
                                if cnt >= hcap {
                                    return Err(Error::TooManyHeaders);
                                }
                                save_inc!(1, total, 0);
                            }
                            bs = sp.min(total - $w);
                            packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                            let m = bn >> (sp - bs);
                            if m != 0 {
                                break sp + m.trailing_zeros() as usize;
                            }
                            sp = bs + $w;
                        }
                    };
                    let b = *ptr.add(cpos);
                    if cpos == pos {
                        if b == b'\r' {
                            if pos + 1 >= total {
                                save_inc!(0, 0, 0);
                            } else if *ptr.add(pos + 1) != b'\n' {
                                return Err(Error::Invalid);
                            } else {
                                pos += 2;
                                if fused {
                                    cur.flags = fl;
                                    cur.sec_mask = sec_mask;
                                }
                                return Ok((pos, cnt));
                            }
                        }
                        if b == b'\n' {
                            if fused {
                                fl |= crate::span::CUR_NON_CRLF;
                                cur.flags = fl;
                                cur.sec_mask = sec_mask;
                            }
                            pos += 1;
                            return Ok((pos, cnt));
                        }
                        if fused && stop_us && b == b'_' {
                            if cnt >= hcap {
                                return Err(Error::TooManyHeaders);
                            }
                            fl |= crate::span::CUR_US;
                            stop_us = false;
                            sc.4 = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast()));
                            packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                            nsp = cpos + 1;
                            continue;
                        }
                        return Err(Error::Invalid);
                    }
                    if cnt >= hcap {
                        return Err(Error::TooManyHeaders);
                    }
                    if b == b':' {
                        break cpos;
                    }
                    if fused && stop_us && b == b'_' {
                        fl |= crate::span::CUR_US;
                        stop_us = false;
                        sc.4 = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast()));
                        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                        nsp = cpos + 1;
                        continue;
                    }
                    return Err(Error::Invalid);
                }
            }};
        }
        if hp != 0 {
            let (cp, val_start) = if hp == 2 {
                (ha, hs)
            } else {
                let c = scan_name_slow!(hs);
                (c, c + 1)
            };
            scan_val_resume!(cp, val_start);
        }
        loop {
            if pos >= total {
                save_inc!(0, 0, 0);
            }
            if pos >= bs + $w {
                bs = pos.min(total - $w);
                packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
            }
            let off = pos - bs;
            let (nm, vm) = (bn >> off, bv >> off);
            let (cp, val_start) = if nm != 0 {
                let c = pos + nm.trailing_zeros() as usize;
                let b = *ptr.add(c);
                if c != pos && b == b':' {
                    if cnt >= hcap {
                        return Err(Error::TooManyHeaders);
                    }
                    if vm != 0 {
                        let at = pos + vm.trailing_zeros() as usize;
                        if at + 1 < total && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let ((vs, ve), nlen) = (trim_ows_fast(ptr, c, at), c - pos);
                            rec_sec!(nlen);
                            *headers.as_mut_ptr().add(cnt) = Header {
                                name: Span { off: pos as u32, len: nlen as u32 },
                                value: Span { off: vs as u32, len: (ve - vs) as u32 },
                            };
                            cnt += 1;
                            pos = at + 2;
                            continue;
                        }
                    }
                    (c, if vm == 0 { bs + $w } else { c + 1 })
                } else {
                    let c = scan_name_slow!(pos);
                    (c, c + 1)
                }
            } else {
                let c = scan_name_slow!(bs + $w);
                (c, c + 1)
            };
            scan_val_resume!(cp, val_start);
        }
    }};
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_headers_avx2_resume_64(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    unsafe { parse_headers_avx2_resume_body!(64, u64, buf, pos, headers, cur, cnt, sec_len_mask) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_headers_avx2_resume(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    unsafe { parse_headers_avx2_resume_body!(32, u32, buf, pos, headers, cur, cnt, sec_len_mask) }
}
#[cold]
#[inline(never)]
fn swar_parse_headers_resume(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    // SAFETY: `SwarHeaderScanner` requires no special CPU features.
    unsafe { parse_headers_with::<true, false, SwarHeaderScanner>(buf, pos, slice_as_uninit_mut(headers), cur, cnt, sec_len_mask) }.map(|(p, c, _, _)| (p, c))
}
#[inline]
pub(crate) fn dispatch_parse_headers_resume(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    if buf.len() >= 32 {
        dispatch_avx2!({
            #[cfg(target_arch = "x86_64")]
            return if buf.len() >= 64 { parse_headers_avx2_resume_64(buf, pos, headers, cur, cnt, sec_len_mask) } else { parse_headers_avx2_resume(buf, pos, headers, cur, cnt, sec_len_mask) };
            #[cfg(not(target_arch = "x86_64"))]
            return parse_headers_avx2_resume(buf, pos, headers, cur, cnt, sec_len_mask);
        });
    }
    swar_parse_headers_resume(buf, pos, headers, cur, cnt, sec_len_mask)
}
define_tier_pair! {
    cfg: cfg(target_arch = "aarch64"),
    tf: target_feature(enable = "neon"),
    assume_avx2: false,
    req: (parse_request_neon, parse_request_neon_fused, |b, _F| {
        crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))
    }),
    resp: (parse_response_neon, parse_response_neon_fused),
    headers: |b, t, p, hs, he, _F| {
        // SAFETY: `hs..he` is a valid mutable slice of `MaybeUninit<Header>`.
        let h = unsafe { core::slice::from_raw_parts_mut(hs.cast::<MaybeUninit<Header>>(), he.offset_from(hs) as usize) };
        if t < 64 {
            swar_parse_headers_into_const(b, p, h)
        } else {
            // SAFETY: NEON is enabled on this function and `t >= 64`.
            unsafe { neon_parse_headers_into(b, p, h) }
        }
    }
}
#[cfg(target_arch = "aarch64")]
struct NeonHeaderScanner;
#[cfg(target_arch = "aarch64")]
impl HeaderScanner for NeonHeaderScanner {
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn scan_name(buf: &[u8], mut sp: usize) -> SwarNameScan {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        // SAFETY: `TCHAR_A`/`TCHAR_B` are 16-byte static tables; `sp + 16 <= total == buf.len()`; NEON is enabled.
        if sp + 16 <= total {
            unsafe {
                let (ta, tb, lo, zero) = (vld1q_u8(TCHAR_A.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0));
                while sp + 16 <= total {
                    let dat = vld1q_u8(ptr.add(sp));
                    if vmaxvq_u8(vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero)) != 0 {
                        break;
                    }
                    sp += 16;
                }
            }
        }
        swar_name_scan(buf, sp)
    }
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn scan_value(buf: &[u8], mut sp: usize) -> SwarValueScan {
        // SAFETY: `sp + 16 <= buf.len()`.
        while sp + 16 <= buf.len() {
            let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
            if vmaxvq_u8(vorrq_u8(vandq_u8(vcltq_u8(dat, vdupq_n_u8(32)), vmvnq_u8(vceqq_u8(dat, vdupq_n_u8(9)))), vceqq_u8(dat, vdupq_n_u8(127)))) != 0 {
                break;
            }
            sp += 16;
        }
        swar_value_scan(buf, sp)
    }
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_parse_headers_into(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: NEON is enabled on this function.
    unsafe { parse_headers_with::<false, false, NeonHeaderScanner>(buf, pos, headers, &mut ParseCursor::default(), 0, 0) }.map(|(e, c, crlf, _)| (e, c, crlf, 0, 0, false))
}
define_tier_pair! {
    cfg: cfg(any(
        feature = "simd-tier-override",
        not(any(
            target_arch = "aarch64",
            all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2"))
        ))
    )),
    tf: cold,
    assume_avx2: false,
    req: (scalar_parse_request, scalar_parse_request_fused, |b, _F| {
        crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))
    }),
    resp: (scalar_parse_response, scalar_parse_response_fused),
    headers: |b, _t, p, hs, he, _F| {
        // SAFETY: `hs..he` is a valid mutable slice of `MaybeUninit<Header>`.
        let h = unsafe { core::slice::from_raw_parts_mut(hs.cast::<MaybeUninit<Header>>(), he.offset_from(hs) as usize) };
        swar_parse_headers_into_const(b, p, h)
    }
}
// --- Consolidated lazy SIMD/SWAR kernels behind zero-cost SimdBlock trait ---
#[inline(always)]
fn swar_eol_mask(c: u64) -> u64 {
    word_has_mask(c, b'\r') | word_has_mask(c, b'\n')
}
trait SimdBlock: Copy {
    const LANES: usize;
    type Vec: Copy;
    unsafe fn load(ptr: *const u8) -> Self::Vec;
    unsafe fn splat(b: u8) -> Self::Vec;
    unsafe fn eq_mask(v: Self::Vec, t: Self::Vec) -> u64;
    unsafe fn folded_eq_mask(v: Self::Vec, f: Self::Vec, t: Self::Vec) -> u64;
}
#[inline(always)]
fn pack_swar_bits(m: u64) -> u64 {
    (m.wrapping_mul(0x0002_0408_1020_4081) >> 56) & 0xFF
}
macro_rules! impl_simd_block {
    (@w u, $e:expr) => {
        // SAFETY: caller upholds `SimdBlock` pointer/ISA invariants.
        unsafe { $e }
    };
    (@w s, $e:expr) => {
        $e
    };
    ($w:ident, $name:ident, $lanes:expr, $vec:ty, |$p:ident| $load:expr, |$b:ident| $splat:expr, |$ve:ident, $te:ident| $eq:expr, |$vf:ident, $ff:ident, $tf:ident| $folded:expr) => {
        #[derive(Clone, Copy)]
        struct $name;
        impl SimdBlock for $name {
            const LANES: usize = $lanes;
            type Vec = $vec;
            #[inline(always)]
            unsafe fn load($p: *const u8) -> $vec {
                impl_simd_block!(@w u, $load)
            }
            #[inline(always)]
            unsafe fn splat($b: u8) -> $vec {
                impl_simd_block!(@w $w, $splat)
            }
            #[inline(always)]
            unsafe fn eq_mask($ve: $vec, $te: $vec) -> u64 {
                impl_simd_block!(@w $w, $eq)
            }
            #[inline(always)]
            unsafe fn folded_eq_mask($vf: $vec, $ff: $vec, $tf: $vec) -> u64 {
                impl_simd_block!(@w $w, $folded)
            }
        }
    };
}
impl_simd_block!(s, SwarBlock, 8, u64, |p| u64::from_le(core::ptr::read_unaligned(p.cast())), |b| b as u64, |v, t| pack_swar_bits(word_has_mask(v, t as u8)), |v, f, t| pack_swar_bits(word_has_mask(
    v | (f * 0x0101_0101_0101_0101),
    t as u8
)));
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl_simd_block!(u, Sse2Block, 16, __m128i, |p| _mm_loadu_si128(p.cast()), |b| _mm_set1_epi8(b as i8), |v, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(v, t)) as u32 & 0xFFFF) as u64, |v, f, t| (_mm_movemask_epi8(
    _mm_cmpeq_epi8(_mm_or_si128(v, f), t)
) as u32
    & 0xFFFF) as u64);
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "simd-tier-override",
        all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"),
        not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
    )
))]
impl_simd_block!(u, Avx512Block, 64, __m512i, |p| _mm512_loadu_si512(p.cast()), |b| _mm512_set1_epi8(b as i8), |v, t| _mm512_cmpeq_epu8_mask(v, t), |v, f, t| _mm512_cmpeq_epu8_mask(_mm512_or_si512(v, f), t));
#[cfg(target_arch = "aarch64")]
impl_simd_block!(u, NeonBlock, 16, uint8x16_t, |p| vld1q_u8(p), |b| vdupq_n_u8(b), |v, t| neon_mask_nonzero(vceqq_u8(v, t)), |v, f, t| neon_mask_nonzero(vceqq_u8(vorrq_u8(v, f), t)));
#[inline(always)]
unsafe fn blank_search_tier<B: SimdBlock>(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
    // SAFETY: caller verified `tot >= B::LANES`, `hs >= 1`, and CPU feature support for `B`.
    unsafe {
        let (cr, lf, ptr, mut bp, clip) = (B::splat(13), B::splat(10), buf.as_ptr(), hs - 1, if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 });
        while bp + 1 < tot {
            let abp = if bp + B::LANES <= tot { bp } else { tot - B::LANES };
            let (last, d) = (abp + B::LANES >= tot, B::load(ptr.add(abp)));
            let (crm, lfm) = (B::eq_mask(d, cr), B::eq_mask(d, lf));
            let mut blank = ((lfm << 1) & (lfm | (crm & (lfm >> 1)))) & clip;
            if last {
                let sk = (bp + 1) - abp;
                if sk >= B::LANES {
                    break;
                }
                blank &= !((1u64 << sk) - 1);
            } else {
                blank &= (1u64 << (B::LANES - 1)) - 1;
            }
            if blank != 0 {
                return Some(abp + blank.trailing_zeros() as usize);
            } else if last {
                break;
            }
            bp += B::LANES - 2;
        }
        None
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn find_eol_avx2(buf: &[u8], mut p: usize, he: usize) -> usize {
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm256_set1_epi8(13), _mm256_set1_epi8(10));
        macro_rules! eol32 {
            ($o:expr) => {{
                let d = _mm256_loadu_si256(ptr.add($o).cast());
                _mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))
            }};
        }
        while p + 128 <= he {
            let (h0, h1, h2, h3) = (eol32!(p), eol32!(p + 32), eol32!(p + 64), eol32!(p + 96));
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                let m0 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                if m0 != 0 {
                    return p + m0.trailing_zeros() as usize;
                }
                let m1 = (_mm256_movemask_epi8(h2) as u32 as u64) | ((_mm256_movemask_epi8(h3) as u32 as u64) << 32);
                return p + 64 + m1.trailing_zeros() as usize;
            }
            p += 128;
        }
        while p + 32 <= he {
            let h = eol32!(p);
            if _mm256_testz_si256(h, h) == 0 {
                return p + (_mm256_movemask_epi8(h) as u32).trailing_zeros() as usize;
            }
            p += 32;
        }
        find_eol_swar(buf, p, he)
    }
}
#[inline(always)]
unsafe fn get_header_tier<B: SimdBlock, const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    // SAFETY: caller verified `buf.len() >= B::LANES`, `he <= buf.len()`, and CPU feature support for `B`.
    unsafe {
        let (tot, ptr, lf, fv, tv, mut bp) = (buf.len(), buf.as_ptr(), B::splat(10), B::splat(fm0), B::splat(t0), hs);
        let full_mask = if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 };
        let v0 = 'hit: {
            while bp + B::LANES <= he {
                let d = B::load(ptr.add(bp));
                let fm = B::folded_eq_mask(d, fv, tv);
                if fm != 0 {
                    let pe = if bp > hs { u64::from(buf[bp - 1] == b'\n') } else { 0 };
                    let cand = (((B::eq_mask(d, lf) << 1) | pe) & full_mask) & fm;
                    if cand != 0
                        && let Some(v) = check_candidates::<CHK>(buf, bp, cand, he, name, lf0, lt0)
                    {
                        break 'hit v;
                    }
                }
                bp += B::LANES;
            }
            if bp < he {
                let (abp, vm) = if bp + B::LANES <= tot {
                    (bp, (1u64 << (he - bp)) - 1)
                } else {
                    let (abp, sb, eb) = (tot - B::LANES, bp - (tot - B::LANES) + usize::from(bp == hs), he - (tot - B::LANES));
                    if sb >= eb {
                        return None;
                    }
                    (abp, (if eb >= B::LANES { full_mask } else { (1u64 << eb) - 1 }) & !((1u64 << sb) - 1))
                };
                let d = B::load(ptr.add(abp));
                let fm = B::folded_eq_mask(d, fv, tv) & vm;
                if fm != 0 {
                    let pe = if abp > hs { u64::from(buf[abp - 1] == b'\n') } else { 0 };
                    let cand = (((B::eq_mask(d, lf) << 1) | pe) & full_mask) & fm;
                    if cand != 0
                        && let Some(v) = check_candidates::<CHK>(buf, abp, cand, he, name, lf0, lt0)
                    {
                        break 'hit v;
                    }
                }
            }
            return None;
        };
        Some(extract_value_span(buf, v0, he))
    }
}
macro_rules! def_tier_wrappers {
    ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident) => {
        cfg_tier!($tier
            $(#[$attr])*
            #[inline]
            unsafe fn $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { blank_search_tier::<$blk>(buf, hs, tot) }
            }
            $(#[$attr])*
            #[inline]
            unsafe fn $gh<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
                // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                unsafe { get_header_tier::<$blk, CHK>(buf, hs, he, name, name_pre(name)) }
            }
        );
    };
}
def_tier_wrappers!(
    avx512,
    #[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
    Avx512Block,
    blank_search_avx512,
    get_header_avx512
);
def_tier_wrappers!(
    sse42,
    #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
    Sse2Block,
    blank_search_sse2,
    get_header_sse42
);
def_tier_wrappers!(
    neon,
    #[target_feature(enable = "neon")]
    NeonBlock,
    blank_search_neon,
    get_header_neon
);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! avx2_scan_128 {
    ($ptr:expr, $start:expr, $end:expr, |$o:ident| $hit32:expr, |$b:ident, $m:ident| $chk:expr, |$sb:ident| $scalar:expr) => {{
        macro_rules! chk64 {
            ($base:expr, $a:expr, $b2:expr) => {{
                let m = (_mm256_movemask_epi8($a) as u32 as u64) | ((_mm256_movemask_epi8($b2) as u32 as u64) << 32);
                if m != 0 {
                    let ($b, $m) = ($base, m);
                    $chk;
                }
            }};
        }
        let mut bp = $start;
        while bp + 256 <= $end {
            let (h0, h1, h2, h3, h4, h5, h6, h7) = (
                {
                    let $o = bp;
                    $hit32
                },
                {
                    let $o = bp + 32;
                    $hit32
                },
                {
                    let $o = bp + 64;
                    $hit32
                },
                {
                    let $o = bp + 96;
                    $hit32
                },
                {
                    let $o = bp + 128;
                    $hit32
                },
                {
                    let $o = bp + 160;
                    $hit32
                },
                {
                    let $o = bp + 192;
                    $hit32
                },
                {
                    let $o = bp + 224;
                    $hit32
                },
            );
            let (any0, any1) = (_mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3)), _mm256_or_si256(_mm256_or_si256(h4, h5), _mm256_or_si256(h6, h7)));
            let any = _mm256_or_si256(any0, any1);
            if _mm256_testz_si256(any, any) == 0 {
                if _mm256_testz_si256(any0, any0) == 0 {
                    chk64!(bp, h0, h1);
                    chk64!(bp + 64, h2, h3);
                }
                chk64!(bp + 128, h4, h5);
                chk64!(bp + 192, h6, h7);
            }
            bp += 256;
        }
        if bp + 128 <= $end {
            let (h0, h1, h2, h3) = (
                {
                    let $o = bp;
                    $hit32
                },
                {
                    let $o = bp + 32;
                    $hit32
                },
                {
                    let $o = bp + 64;
                    $hit32
                },
                {
                    let $o = bp + 96;
                    $hit32
                },
            );
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                chk64!(bp, h0, h1);
                chk64!(bp + 64, h2, h3);
            }
            bp += 128;
        }
        if bp + 64 <= $end {
            let (h0, h1) = (
                {
                    let $o = bp;
                    $hit32
                },
                {
                    let $o = bp + 32;
                    $hit32
                },
            );
            let any = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any, any) == 0 {
                chk64!(bp, h0, h1);
            }
            bp += 64;
        }
        if bp < $end {
            if $end >= 33 {
                if bp + 32 < $end {
                    let (at, (h0, h1)) = (
                        $end - 32,
                        (
                            {
                                let $o = bp;
                                $hit32
                            },
                            {
                                let $o = $end - 32;
                                $hit32
                            },
                        ),
                    );
                    let any = _mm256_or_si256(h0, h1);
                    if _mm256_testz_si256(any, any) == 0 {
                        let m0 = _mm256_movemask_epi8(h0) as u32 as u64;
                        if m0 != 0 {
                            let ($b, $m) = (bp, m0);
                            $chk;
                        }
                        let m1 = ((_mm256_movemask_epi8(h1) as u32) & !((1u32 << (bp + 32 - at)) - 1)) as u64;
                        if m1 != 0 {
                            let ($b, $m) = (at, m1);
                            $chk;
                        }
                    }
                } else {
                    let (at, skip) = ($end - 32, bp - ($end - 32));
                    let h = {
                        let $o = at;
                        $hit32
                    };
                    if _mm256_testz_si256(h, h) == 0 {
                        let m = ((_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)) as u64;
                        if m != 0 {
                            let ($b, $m) = (at, m);
                            $chk;
                        }
                    }
                }
            } else {
                while bp < $end {
                    let $sb = bp;
                    $scalar;
                    bp += 1;
                }
            }
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! avx2_blank_hit32 {
    ($ptr:expr, $lf:expr, $v14:expr, $o:expr) => {
        _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256($ptr.add($o - 1).cast()), $lf), _mm256_cmpgt_epi8($v14, _mm256_loadu_si256($ptr.add($o).cast())))
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! avx2_blank_check {
    ($ptr:expr, $tot:expr, $at:expr, |$e:ident, $c:ident| $on:expr) => {{
        let b = *$ptr.add($at);
        if b == b'\r' {
            if $at + 1 < $tot && *$ptr.add($at + 1) == b'\n' {
                let ($e, $c) = ($at, $at + 2);
                $on;
            }
        } else if b == b'\n' {
            let ($e, $c) = ($at, $at + 1);
            $on;
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! blank_search_avx2_body {
    ($buf:expr, $hs:expr, $tot:expr) => {{
        let (lf, v14, ptr, mut found) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), $buf.as_ptr(), None);
        'bs: {
            avx2_scan_128!(
                ptr,
                $hs,
                $tot,
                |o| avx2_blank_hit32!(ptr, lf, v14, o),
                |base, m| {
                    let mut m = m;
                    while m != 0 {
                        let at = base + m.trailing_zeros() as usize;
                        avx2_blank_check!(ptr, $tot, at, |e, c| {
                            found = Some((e, c));
                            break 'bs;
                        });
                        m &= m - 1;
                    }
                },
                |sb| if *ptr.add(sb - 1) == b'\n' {
                    avx2_blank_check!(ptr, $tot, sb, |e, c| {
                        found = Some((e, c));
                        break 'bs;
                    });
                }
            );
        }
        found
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
    unsafe { blank_search_avx2_body!(buf, hs, tot).map(|(at, _)| at) }
}
#[inline]
fn blank_search_swar(buf: &[u8], hs: usize) -> Option<usize> {
    let (tot, mut j) = (buf.len(), hs);
    if tot >= 8 && hs > 0 {
        // SAFETY: `SwarBlock` requires no SIMD features and `tot >= 8`, `hs >= 1`.
        return unsafe { blank_search_tier::<SwarBlock>(buf, hs, tot) };
    }
    while j < tot {
        if (buf[j] == b'\r' && j + 1 < tot && buf[j + 1] == b'\n') || buf[j] == b'\n' {
            return Some(j);
        }
        while j < tot && buf[j] != b'\n' {
            j += 1;
        }
        j += usize::from(j < tot);
    }
    None
}
#[inline(always)]
pub(crate) fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
    let tot = head.len();
    #[cfg(target_arch = "x86_64")]
    if (16..32).contains(&tot) {
        // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`.
        return unsafe { blank_search_sse2(head, hs, tot) };
    }
    dispatch_simd!(tot, avx512: return blank_search_avx512(head, hs, tot), avx2: return blank_search_avx2(head, hs, tot), sse42: return blank_search_sse2(head, hs, tot), neon: return blank_search_neon(head, hs, tot));
    blank_search_swar(head, hs)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn parse_lazy_head_avx2(head: &[u8]) -> Result<(Span, Span, u8, usize, usize, usize), Error> {
    unsafe {
        let (ms, ps, ver, hs, _, _) = parse_request_line_avx2_body!('rline, false, head)?;
        let (tot, ptr) = (head.len(), head.as_ptr());
        if hs >= tot {
            return Err(Error::Incomplete);
        }
        if tot - hs <= 64 {
            let (lf, v14) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14));
            macro_rules! scan32 {
                ($o:expr) => {
                    _mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, $o)) as u32
                };
            }
            let (base, mut m) = if tot - hs <= 32 {
                let at = tot - 32;
                (at, (scan32!(at) & !((1u32 << (hs - at)) - 1)) as u64)
            } else {
                let (m0, m1, sh) = (scan32!(hs), scan32!(tot - 32), tot - 32 - hs);
                (hs, (m0 as u64) | ((m1 as u64) << sh))
            };
            while m != 0 {
                let p = base + m.trailing_zeros() as usize;
                avx2_blank_check!(ptr, tot, p, |e, c| return Ok((ms, ps, ver, hs, e, c)));
                m &= m - 1;
            }
            return Err(Error::Incomplete);
        }
        let (end, consumed) = blank_search_avx2_body!(head, hs, tot).ok_or(Error::Incomplete)?;
        Ok((ms, ps, ver, hs, end, consumed))
    }
}
#[inline(always)]
pub(crate) fn parse_lazy_head(head: &[u8]) -> Result<(Span, Span, u8, usize, usize, usize), Error> {
    if head.len() >= 36 {
        dispatch_avx2!(return parse_lazy_head_avx2(head));
    }
    let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
    let tot = head.len();
    let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
    end.map(|e| (m, p, v, hs, e, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r'))).ok_or(Error::Incomplete)
}
#[inline(always)]
pub(crate) fn advance_eol_idx(buf: &[u8], le: usize, he: usize) -> usize {
    if le >= he {
        he
    } else {
        le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n')
    }
}
#[inline]
fn build_header_index_swar(buf: &[u8], mut pos: usize, he: usize, mut slot: usize, mut idx: marbhttp_header_secure::HeaderIndex) -> marbhttp_header_secure::HeaderIndex {
    while pos < he {
        let (at, is_colon) = find_colon_or_eol_swar_slice(buf, pos, he);
        let le = if is_colon {
            if let Some(kh) = marbhttp_header_secure::classify_known_header(&buf[pos..at]) {
                idx.record_slot(kh, slot);
            }
            slot += 1;
            find_eol_swar(buf, at + 1, he)
        } else {
            at
        };
        pos = advance_eol_idx(buf, le, he);
    }
    idx
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! build_header_index_avx2_body {
    (@refill 64, $ptr:expr, $he:expr, $vcol:expr, $vcr:expr, $vlf:expr, $bs:ident, $cm:ident, $em:ident, $p:expr) => {{
        $bs = ($p).min($he - 64);
        let (d0, d1) = (_mm256_loadu_si256($ptr.add($bs).cast()), _mm256_loadu_si256($ptr.add($bs + 32).cast()));
        $cm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, $vcol)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, $vcol)) as u32 as u64) << 32);
        $em = (_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d0, $vcr), _mm256_cmpeq_epi8(d0, $vlf))) as u32 as u64)
            | ((_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d1, $vcr), _mm256_cmpeq_epi8(d1, $vlf))) as u32 as u64) << 32);
    }};
    (@refill 32, $ptr:expr, $he:expr, $vcol:expr, $vcr:expr, $vlf:expr, $bs:ident, $cm:ident, $em:ident, $p:expr) => {{
        $bs = ($p).min($he - 32);
        let d = _mm256_loadu_si256($ptr.add($bs).cast());
        $cm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, $vcol)) as u32;
        $em = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d, $vcr), _mm256_cmpeq_epi8(d, $vlf))) as u32;
    }};
    (@eol_refill 64, $ptr:expr, $he:expr, $vcol:expr, $vcr:expr, $vlf:expr, $bs:ident, $cm:ident, $em:ident, $ep:ident) => {{
        let v14 = _mm256_set1_epi8(14);
        macro_rules! eol_pair {
            ($at:expr, $d0:expr, $d1:expr) => {{
                let (e0, e1) = (
                    _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8($d0, $vcr), _mm256_cmpeq_epi8($d0, $vlf))) as u32,
                    _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8($d1, $vcr), _mm256_cmpeq_epi8($d1, $vlf))) as u32,
                );
                if (e0 | e1) != 0 {
                    $bs = $at;
                    $em = (e0 as u64) | ((e1 as u64) << 32);
                    $cm = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8($d1, $vcol)) as u32 as u64) << 32)
                        | if e0 != 0 { _mm256_movemask_epi8(_mm256_cmpeq_epi8($d0, $vcol)) as u32 as u64 } else { 0 };
                    true
                } else {
                    false
                }
            }};
        }
        'er: {
            while $ep + 128 <= $he {
                let (a0, a1, a2, a3) = (
                    _mm256_loadu_si256($ptr.add($ep).cast()),
                    _mm256_loadu_si256($ptr.add($ep + 32).cast()),
                    _mm256_loadu_si256($ptr.add($ep + 64).cast()),
                    _mm256_loadu_si256($ptr.add($ep + 96).cast()),
                );
                let lt14 = _mm256_subs_epu8(v14, _mm256_min_epu8(_mm256_min_epu8(a0, a1), _mm256_min_epu8(a2, a3)));
                if _mm256_testz_si256(lt14, lt14) == 0 {
                    if eol_pair!($ep, a0, a1) {
                        break 'er;
                    }
                    if eol_pair!($ep + 64, a2, a3) {
                        $ep += 64;
                        break 'er;
                    }
                }
                $ep += 128;
            }
            while $ep + 64 <= $he {
                let (d0, d1) = (_mm256_loadu_si256($ptr.add($ep).cast()), _mm256_loadu_si256($ptr.add($ep + 32).cast()));
                if eol_pair!($ep, d0, d1) {
                    break 'er;
                }
                $ep += 64;
            }
        }
        if $ep >= $bs + 64 {
            if $ep >= $he {
                break $he;
            }
            build_header_index_avx2_body!(@refill 64, $ptr, $he, $vcol, $vcr, $vlf, $bs, $cm, $em, $ep);
        }
    }};
    (@eol_refill 32, $ptr:expr, $he:expr, $vcol:expr, $vcr:expr, $vlf:expr, $bs:ident, $cm:ident, $em:ident, $ep:ident) => {{
        build_header_index_avx2_body!(@refill 32, $ptr, $he, $vcol, $vcr, $vlf, $bs, $cm, $em, $ep);
    }};
    ($w:tt, $mty:ty, $buf:expr, $hs:expr, $he:expr) => {{
        let (buf, hs, he) = ($buf, $hs, $he);
        let (ptr, vcol, vcr, vlf, mut pos, mut slot, mut idx) = (
            buf.as_ptr(),
            _mm256_set1_epi8(b':' as i8),
            _mm256_set1_epi8(b'\r' as i8),
            _mm256_set1_epi8(b'\n' as i8),
            hs,
            0usize,
            marbhttp_header_secure::HeaderIndex::empty(),
        );
        let (mut bs, mut cm, mut em): (usize, $mty, $mty);
        macro_rules! adv_le {
            ($le:expr) => {
                if $le >= he {
                    he
                } else if $le + 1 < he && core::ptr::read_unaligned(ptr.add($le) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                    $le + 2
                } else {
                    $le + 1
                }
            };
        }
        macro_rules! rec_hdr {
            ($nlen:expr) => {{
                record_known_header(&mut idx, core::slice::from_raw_parts(ptr.add(pos), $nlen), slot);
                slot += 1;
            }};
        }
        macro_rules! scan_eol {
            ($ep0:expr) => {{
                let mut ep = $ep0;
                loop {
                    if ep >= he {
                        break he;
                    }
                    if ep >= bs + $w {
                        build_header_index_avx2_body!(@eol_refill $w, ptr, he, vcol, vcr, vlf, bs, cm, em, ep);
                    }
                    let m = em >> (ep - bs);
                    if m != 0 {
                        break ep + m.trailing_zeros() as usize;
                    }
                    ep = bs + $w;
                }
            }};
        }
        build_header_index_avx2_body!(@refill $w, ptr, he, vcol, vcr, vlf, bs, cm, em, pos);
        while pos < he {
            while pos < bs + $w {
                let off = pos - bs;
                let (cm_s, em_s) = (cm >> off, em >> off);
                if cm_s != 0 && (em_s == 0 || cm_s.trailing_zeros() < em_s.trailing_zeros()) {
                    rec_hdr!(cm_s.trailing_zeros() as usize);
                    if em_s != 0 {
                        pos = adv_le!(pos + em_s.trailing_zeros() as usize);
                        continue;
                    }
                    let le = scan_eol!(bs + $w);
                    pos = adv_le!(le);
                    continue;
                }
                if em_s != 0 {
                    pos = adv_le!(pos + em_s.trailing_zeros() as usize);
                    continue;
                }
                let mut sp = bs + $w;
                let (at, is_col) = loop {
                    if sp >= he {
                        break (he, false);
                    }
                    build_header_index_avx2_body!(@refill $w, ptr, he, vcol, vcr, vlf, bs, cm, em, sp);
                    let m = (cm | em) >> (sp - bs);
                    if m != 0 {
                        let p = sp + m.trailing_zeros() as usize;
                        break (p, ((cm >> (p - bs)) & 1) != 0);
                    }
                    sp = bs + $w;
                };
                if at >= he {
                    return idx;
                }
                let le = if is_col {
                    rec_hdr!(at - pos);
                    scan_eol!(at + 1)
                } else {
                    at
                };
                pos = adv_le!(le);
            }
            if pos >= he {
                break;
            }
            build_header_index_avx2_body!(@refill $w, ptr, he, vcol, vcr, vlf, bs, cm, em, pos);
        }
        idx
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(never)]
fn record_known_header(idx: &mut marbhttp_header_secure::HeaderIndex, name: &[u8], slot: usize) {
    if let Some(kh) = marbhttp_header_secure::classify_known_header(name) {
        idx.record_slot(kh, slot);
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn build_header_index_avx2_64(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    unsafe { build_header_index_avx2_body!(64, u64, buf, hs, he) }
}
// SAFETY: caller verified AVX2+BMI1+BMI2 support and `he - hs >= 32` with `he <= buf.len()`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn build_header_index_avx2(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    unsafe { build_header_index_avx2_body!(32, u32, buf, hs, he) }
}
#[inline]
pub(crate) fn build_header_index_simd(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    if hs >= he || he > buf.len() {
        return marbhttp_header_secure::HeaderIndex::empty();
    }
    #[cfg(target_arch = "x86_64")]
    if he - hs >= 64 {
        dispatch_avx2!(return build_header_index_avx2_64(buf, hs, he));
    }
    if he - hs >= 32 {
        dispatch_avx2!(return build_header_index_avx2(buf, hs, he));
    }
    build_header_index_swar(buf, hs, he, 0, marbhttp_header_secure::HeaderIndex::empty())
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! index_headers_avx2_body {
    ($w:tt, $mty:ty, $buf:expr, $pos:expr, $out:expr) => {{
        let (buf, mut pos, out) = ($buf, $pos, $out);
        let (total, ptr, mut idx, hstart) = (buf.len(), buf.as_ptr(), marbhttp_header_secure::HeaderIndex::empty(), out.as_mut_ptr());
        let (mut hcur, hend) = (hstart, hstart.add(out.len()));
        avx2_init_sc!(sc, TCHAR_A.as_ptr());
        let mut bs = pos.min(total - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
        macro_rules! emit_idx_hdr {
            ($cp:expr, $nlen:expr, $le:expr, $next_pos:expr) => {{
                let ((vs, ve), slot) = (trim_ows_fast(ptr, $cp, $le), hcur.offset_from(hstart) as usize);
                hcur.write(Header {
                    name: Span { off: pos as u32, len: $nlen as u32 },
                    value: Span { off: vs as u32, len: (ve - vs) as u32 },
                });
                record_known_header(&mut idx, core::slice::from_raw_parts(ptr.add(pos), $nlen), slot);
                hcur = hcur.add(1);
                pos = $next_pos;
            }};
        }
        'idx: {
            loop {
                while pos < bs + $w {
                    let off = pos - bs;
                    let nm = bn >> off;
                    if nm != 0 {
                        let nlen = nm.trailing_zeros() as usize;
                        let (cp, b) = (pos + nlen, *ptr.add(pos + nlen));
                        if nlen == 0 {
                            if b == b'\r' {
                                if pos + 1 >= total || *ptr.add(pos + 1) != b'\n' {
                                    break 'idx Err(Error::Invalid);
                                }
                                pos += 2;
                                break 'idx if pos == total {
                                    Ok((idx, hcur.offset_from(hstart) as usize))
                                } else {
                                    Err(Error::Invalid)
                                };
                            }
                            if b == b'\n' {
                                pos += 1;
                                break 'idx if pos == total {
                                    Ok((idx, hcur.offset_from(hstart) as usize))
                                } else {
                                    Err(Error::Invalid)
                                };
                            }
                            break 'idx Err(Error::Invalid);
                        }
                        if hcur >= hend {
                            break 'idx Err(Error::TooManyHeaders);
                        }
                        if b != b':' {
                            break 'idx Err(Error::Invalid);
                        }
                        let vm = bv >> off;
                        if vm != 0 {
                            let at = pos + vm.trailing_zeros() as usize;
                            if at + 1 < total && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                                emit_idx_hdr!(cp, nlen, at, at + 2);
                                continue;
                            }
                        }
                        let mut sp = if vm == 0 { bs + $w } else { cp + 1 };
                        let (le, _, next_pos) = packed_headers_avx2_eager!(
                            @scan_val_loop $w, sc, ptr, total, sp, bs, bn, bv,
                            break 'idx Err(Error::Invalid),
                            |_cr| break 'idx Err(Error::Invalid),
                            break 'idx Err(Error::Invalid)
                        );
                        emit_idx_hdr!(cp, nlen, le, next_pos);
                        continue;
                    }
                    let mut sp = bs + $w;
                    let cp = loop {
                        if sp >= total {
                            break 'idx Err(if hcur >= hend { Error::TooManyHeaders } else { Error::Invalid });
                        }
                        bs = sp.min(total - $w);
                        packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
                        let m = bn >> (sp - bs);
                        if m != 0 {
                            break sp + m.trailing_zeros() as usize;
                        }
                        sp = bs + $w;
                    };
                    hdr_line_check!(
                        false,
                        false,
                        ptr,
                        total,
                        pos,
                        cp,
                        hcur >= hend,
                        break 'idx Err(Error::Invalid),
                        break 'idx Err(Error::Invalid),
                        break 'idx Err(Error::TooManyHeaders),
                        {},
                        break 'idx if pos == total {
                            Ok((idx, hcur.offset_from(hstart) as usize))
                        } else {
                            Err(Error::Invalid)
                        },
                        {}
                    );
                    let mut vsp = cp + 1;
                    let (le, _, next_pos) = packed_headers_avx2_eager!(
                        @scan_val_loop $w, sc, ptr, total, vsp, bs, bn, bv,
                        break 'idx Err(Error::Invalid),
                        |_cr| break 'idx Err(Error::Invalid),
                        break 'idx Err(Error::Invalid)
                    );
                    emit_idx_hdr!(cp, cp - pos, le, next_pos);
                }
                if pos >= total {
                    break 'idx Err(Error::Invalid);
                }
                bs = pos.min(total - $w);
                packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv);
            }
        }
        .map_err(|e| if e == Error::TooManyHeaders { e } else { Error::Invalid })
    }};
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn index_headers_avx2_64(buf: &[u8], pos: usize, out: &mut [Header]) -> Result<(marbhttp_header_secure::HeaderIndex, usize), Error> {
    unsafe { index_headers_avx2_body!(64, u64, buf, pos, out) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn index_headers_avx2(buf: &[u8], pos: usize, out: &mut [Header]) -> Result<(marbhttp_header_secure::HeaderIndex, usize), Error> {
    unsafe { index_headers_avx2_body!(32, u32, buf, pos, out) }
}
#[inline]
pub(crate) fn index_headers_simd(buf: &[u8], hs: usize, end: usize, out: &mut [Header]) -> Option<Result<(marbhttp_header_secure::HeaderIndex, usize), Error>> {
    let sl = &buf[..end];
    #[cfg(target_arch = "x86_64")]
    if end >= 64 {
        dispatch_avx2!(return Some(index_headers_avx2_64(sl, hs, out)));
    }
    if end >= 32 {
        dispatch_avx2!(return Some(index_headers_avx2(sl, hs, out)));
    }
    None
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_mask_nonzero(m: uint8x16_t) -> u64 {
    if vmaxvq_u8(m) != 0 {
        let b = vandq_u8(m, vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()));
        ((vaddv_u8(vget_low_u8(b)) as u16) | ((vaddv_u8(vget_high_u8(b)) as u16) << 8)) as u64
    } else {
        0
    }
}
// SAFETY: caller verified AVX2+BMI1+BMI2 support and `hs + 1 < he <= buf.len()`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn has_folded_line_avx2(buf: &[u8], hs: usize, he: usize) -> bool {
    unsafe {
        let (lf, sp, tb, ptr) = (_mm256_set1_epi8(10), _mm256_set1_epi8(b' ' as i8), _mm256_set1_epi8(b'\t' as i8), buf.as_ptr());
        avx2_scan_128!(
            ptr,
            hs + 1,
            he,
            |o| {
                let cur = _mm256_loadu_si256(ptr.add(o).cast());
                _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256(ptr.add(o - 1).cast()), lf), _mm256_or_si256(_mm256_cmpeq_epi8(cur, sp), _mm256_cmpeq_epi8(cur, tb)))
            },
            |_b, _m| return true,
            |sb| if *ptr.add(sb - 1) == b'\n' && matches!(*ptr.add(sb), b' ' | b'\t') {
                return true;
            }
        );
        false
    }
}
pub(crate) fn has_folded_line_simd(buf: &[u8], mut pos: usize, he: usize) -> bool {
    if pos > he || he > buf.len() {
        return true;
    }
    if pos == he || matches!(buf[pos], b' ' | b'\t') {
        return pos < he;
    }
    if he - pos >= 33 {
        dispatch_avx2!(return has_folded_line_avx2(buf, pos, he));
    }
    while pos + 8 <= he {
        let mut h = word_has_mask(read_le_u64(buf, pos), b'\n');
        while h != 0 {
            let nl = pos + ((h.trailing_zeros() as usize) >> 3);
            if nl + 1 < he && matches!(buf[nl + 1], b' ' | b'\t') {
                return true;
            }
            h &= h - 1;
        }
        pos += 8;
    }
    (pos..he).any(|p| buf[p] == b'\n' && p + 1 < he && matches!(buf[p + 1], b' ' | b'\t'))
}
macro_rules! define_swar_name_ops {
    ($($eq:ident, $forb:ident, $ty:ty, $rep:expr);* $(,)?) => {
        $(
            #[inline(always)]
            fn $forb(w: $ty) -> bool {
                let (a, b, c) = (w ^ ($rep * 0x3a), w ^ ($rep * 0x0d), w ^ ($rep * 0x0a));
                (((a.wrapping_sub($rep) & !a) | (b.wrapping_sub($rep) & !b) | (c.wrapping_sub($rep) & !c)) & ($rep * 0x80)) != 0
            }
            #[inline(always)]
            fn $eq(wa: $ty, wb: $ty) -> bool {
                let d = wa ^ wb;
                if d == 0 {
                    return true;
                }
                if (d & !($rep * 0x20)) != 0 {
                    return false;
                }
                let lc = wa | ($rep * 0x20);
                let lo = lc & ($rep * 0x7f);
                ((d << 2) & !((!lc) & (lo + $rep * 0x1f) & !(lo + $rep * 0x05) & ($rep * 0x80))) == 0
            }
        )*
    };
}
define_swar_name_ops!(
    swar_eq_ci_u64, has_forbidden_u64, u64, 0x0101_0101_0101_0101u64;
    swar_eq_ci_u32, has_forbidden_u32, u32, 0x0101_0101u32
);
#[inline(always)]
fn name_eq_ci_impl<const CHK: bool>(hay: &[u8], name: &[u8]) -> bool {
    let len = name.len();
    macro_rules! eq_at {
        ($rd:ident, $forb:ident, $eq:ident, $off:expr) => {{
            let (wa, wb) = ($rd(hay, $off), $rd(name, $off));
            $eq(wa, wb) && (!CHK || !$forb(wb))
        }};
    }
    if len >= 8 {
        let mut i = 0;
        while i + 8 <= len {
            if !eq_at!(read_le_u64, has_forbidden_u64, swar_eq_ci_u64, i) {
                return false;
            }
            i += 8;
        }
        return i == len || eq_at!(read_le_u64, has_forbidden_u64, swar_eq_ci_u64, len - 8);
    }
    if len >= 4 {
        return eq_at!(read_le_u32, has_forbidden_u32, swar_eq_ci_u32, 0) && (len == 4 || eq_at!(read_le_u32, has_forbidden_u32, swar_eq_ci_u32, len - 4));
    }
    (0..len).all(|i| {
        let (a, b) = (hay[i], name[i]);
        (a == b || ((a ^ b) == 0x20 && (a | 0x20).wrapping_sub(b'a') <= 25)) && !(CHK && matches!(b, b':' | b'\r' | b'\n'))
    })
}
#[inline(always)]
pub(crate) fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool {
    name_eq_ci_impl::<false>(hay, name)
}
#[cold]
#[inline(never)]
fn trim_ows_slice_slow(buf: &[u8], s: usize, e: usize) -> (usize, usize) {
    trim_ows(buf, s, e)
}
#[inline(always)]
fn trim_leading_ows(buf: &[u8], mut vs: usize, he: usize) -> usize {
    vs += usize::from(vs < he && buf[vs] == b' ');
    if vs < he && matches!(buf[vs], b' ' | b'\t') {
        vs = trim_ows_slice_slow(buf, vs + 1, he).0;
    }
    vs
}
#[inline(always)]
fn finish_value_span(buf: &[u8], vs: usize, mut ve: usize) -> Span {
    if ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
        ve = trim_ows_slice_slow(buf, vs, ve - 1).1;
    }
    Span { off: vs as u32, len: (ve - vs) as u32 }
}
#[inline(always)]
fn find_eol_swar(buf: &[u8], p: usize, he: usize) -> usize {
    marbhttp_header_secure::_swar::find_eol_swar(&buf[..he], p).unwrap_or(he)
}
#[inline(always)]
fn find_colon_or_eol_swar_slice(buf: &[u8], start: usize, end: usize) -> (usize, bool) {
    let (end, mut p) = (end.min(buf.len()), start);
    while p + 8 <= end {
        let w = read_le_u64(buf, p);
        let h = word_has_mask(w, b':') | swar_eol_mask(w);
        if h != 0 {
            let at = p + ((h.trailing_zeros() as usize) >> 3);
            return (at, buf[at] == b':');
        }
        p += 8;
    }
    while p < end {
        let b = buf[p];
        if matches!(b, b':' | b'\r' | b'\n') {
            return (p, b == b':');
        }
        p += 1;
    }
    (end, false)
}
#[cold]
#[inline(never)]
fn extract_value_span_slow(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let vs = trim_leading_ows(buf, v0, he);
    let le = 'eol: {
        if he.saturating_sub(vs) >= 32 {
            dispatch_avx2!(break 'eol find_eol_avx2(buf, vs, he));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut p = vs;
            if p + 16 <= he {
                // SAFETY: SSE2 is baseline on x86_64 and `p + 16 <= he <= buf.len()`.
                unsafe {
                    let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                    while p + 16 <= he {
                        let d = load16_sse2(buf, p);
                        let m = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32;
                        if m != 0 {
                            break 'eol p + m.trailing_zeros() as usize;
                        }
                        p += 16;
                    }
                }
            }
            break 'eol find_eol_swar(buf, p, he);
        }
        #[cfg(not(target_arch = "x86_64"))]
        find_eol_swar(buf, vs, he)
    };
    (finish_value_span(buf, vs, le), le)
}
#[inline(always)]
fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    {
        let (tot, vs) = (buf.len(), v0 + usize::from(v0 < he && buf[v0] == b' '));
        if tot >= 16 && vs < he && buf[vs] > b' ' {
            // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`.
            let m = unsafe {
                let (at, cr, lf) = (vs.min(tot - 16), _mm_set1_epi8(13), _mm_set1_epi8(10));
                let d = load16_sse2(buf, at);
                let m0 = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32) >> (vs - at);
                if m0 != 0 {
                    m0
                } else if vs + 32 <= tot {
                    let d1 = load16_sse2(buf, vs + 16);
                    (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d1, cr), _mm_cmpeq_epi8(d1, lf))) as u32) << 16
                } else {
                    0
                }
            };
            if m != 0 {
                let le = (vs + m.trailing_zeros() as usize).min(he);
                if le > vs && buf[le - 1] > b' ' {
                    return (Span { off: vs as u32, len: (le - vs) as u32 }, le);
                }
            }
        }
    }
    extract_value_span_slow(buf, v0, he)
}
#[inline(always)]
fn check_candidates<const CHK: bool>(buf: &[u8], base: usize, mut cand: u64, he: usize, name: &[u8], lf: u8, lt: u8) -> Option<usize> {
    let nlen = name.len();
    while cand != 0 {
        let pos = base + cand.trailing_zeros() as usize;
        cand &= cand - 1;
        if pos + nlen < he && buf[pos + nlen] == b':' && (buf[pos + nlen - 1] | lf) == lt && name_eq_ci_impl::<CHK>(&buf[pos..pos + nlen], name) {
            return Some(pos + nlen + 1);
        }
    }
    None
}
#[inline(always)]
pub(crate) fn name_pre(name: &[u8]) -> (u8, u8, u8, u8) {
    let ((a, b), (c, d)) = (fold_byte(name[0]), fold_byte(name[name.len() - 1]));
    (a, b, c, d)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! avx2_header_cand_loop {
    ($buf:expr, $hs:expr, $he:expr, $nlen:expr, $fm0:expr, $t0:expr, $lf0:expr, $lt0:expr, |$base:ident, $m:ident, $bp_id:ident| $on:expr) => {{
        let (ptr, scan_end) = ($buf.as_ptr(), $he.saturating_sub($nlen));
        let (lf, fv, tv, lfv, ltv, mut $bp_id) = (_mm256_set1_epi8(10), _mm256_set1_epi8($fm0 as i8), _mm256_set1_epi8($t0 as i8), _mm256_set1_epi8($lf0 as i8), _mm256_set1_epi8($lt0 as i8), $hs + 1);
        macro_rules! load_hit32 {
            ($o:expr) => {{
                let (d, dl) = (_mm256_loadu_si256(ptr.add($o).cast()), _mm256_loadu_si256(ptr.add($o + $nlen - 1).cast()));
                (d, _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_or_si256(d, fv), tv), _mm256_cmpeq_epi8(_mm256_or_si256(dl, lfv), ltv)))
            }};
        }
        while $bp_id < scan_end {
            let ($base, mut $m) = if $bp_id + 64 <= scan_end {
                let ((d0, h0), (d1, h1), b) = (load_hit32!($bp_id), load_hit32!($bp_id + 32), $bp_id);
                $bp_id += 64;
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) != 0 {
                    continue;
                }
                let lf64 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf)) as u32 as u64) << 32);
                let hm = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                let m = ((lf64 << 1) | u64::from(*ptr.add(b - 1) == b'\n')) & hm;
                if m == 0 {
                    continue;
                }
                (b, m)
            } else if $bp_id + 32 <= scan_end {
                let ((d, h), b) = (load_hit32!($bp_id), $bp_id);
                $bp_id += 32;
                if _mm256_testz_si256(h, h) != 0 {
                    continue;
                }
                let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                let m = (((lfm << 1) | u32::from(*ptr.add(b - 1) == b'\n')) & (_mm256_movemask_epi8(h) as u32)) as u64;
                if m == 0 {
                    continue;
                }
                (b, m)
            } else if scan_end >= 32 {
                let (at, skip) = (scan_end - 32, $bp_id - (scan_end - 32));
                $bp_id = scan_end;
                let (d, h) = load_hit32!(at);
                if _mm256_testz_si256(h, h) != 0 {
                    break;
                }
                let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                let plf = u32::from(at > 0 && *ptr.add(at - 1) == b'\n');
                let m = ((((lfm << 1) | plf) & (_mm256_movemask_epi8(h) as u32)) & !((1u32 << skip) - 1)) as u64;
                if m == 0 {
                    break;
                }
                (at, m)
            } else {
                let (mut m, b) = (0u64, $bp_id);
                while $bp_id < scan_end {
                    if *ptr.add($bp_id - 1) == b'\n' && (*ptr.add($bp_id) | $fm0) == $t0 && (*ptr.add($bp_id + $nlen - 1) | $lf0) == $lt0 {
                        m |= 1u64 << ($bp_id - b);
                    }
                    $bp_id += 1;
                }
                if m == 0 {
                    break;
                }
                (b, m)
            };
            let _ = &mut $m;
            $on
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn get_header_avx2_pre<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    unsafe {
        let buf = buf.get(..he)?;
        let nlen = name.len();
        let v0 = 'hit: {
            avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, _bp| if let Some(v) = check_candidates::<CHK>(buf, base, m, he, name, lf0, lt0) {
                break 'hit v;
            });
            return None;
        };
        let vs = trim_leading_ows(buf, v0, he);
        let le = find_eol_avx2(buf, vs, he);
        Some((finish_value_span(buf, vs, le), le))
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
// SAFETY: caller verified AVX2+BMI1+BMI2 support and function-specific length invariants.
unsafe fn fold_header_matches_avx2<B, F: FnMut(B, Span) -> B>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8), mut acc: B, mut f: F) -> B {
    unsafe {
        let Some(buf) = buf.get(..he) else {
            return acc;
        };
        let nlen = name.len();
        avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, bp| while m != 0 {
            let pos = base + m.trailing_zeros() as usize;
            m &= m - 1;
            if pos + nlen < he && buf[pos + nlen] == b':' && name_eq_ci_impl::<false>(&buf[pos..pos + nlen], name) {
                let vs = trim_leading_ows(buf, pos + nlen + 1, he);
                let le = find_eol_avx2(buf, vs, he);
                acc = f(acc, finish_value_span(buf, vs, le));
                let nxt = advance_eol_idx(buf, le, he);
                if nxt > bp {
                    bp = nxt;
                    break;
                }
                let rel = nxt.saturating_sub(base);
                if rel < 64 {
                    m &= !((1u64 << rel) - 1);
                } else {
                    break;
                }
            }
        });
        acc
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
#[inline]
unsafe fn get_header_sse2_pre<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    // SAFETY: SSE2 is available and caller upholds length invariants.
    unsafe { get_header_tier::<Sse2Block, CHK>(buf, hs, he, name, pre) }
}
#[cfg(all(target_arch = "x86_64", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), not(feature = "simd-tier-override")))]
#[inline(always)]
pub(crate) fn get_header_sse2_fast<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `!name.is_empty() && buf.len() >= 16`.
    unsafe { get_header_sse2_pre::<CHK>(buf, hs, he, name, name_pre(name)) }
}
#[inline(never)]
fn get_header_swar<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if !name.is_empty() && buf.len() >= 8 {
        // SAFETY: `SwarBlock` requires no SIMD features and `buf.len() >= 8`.
        return unsafe { get_header_tier::<SwarBlock, CHK>(buf, hs, he, name, name_pre(name)) };
    }
    let (nlen, mut pos) = (name.len(), hs);
    while pos < he {
        let le = find_eol_swar(buf, pos, he);
        if pos + nlen < le && buf[pos + nlen] == b':' && name_eq_ci_impl::<CHK>(&buf[pos..pos + nlen], name) {
            return Some((finish_value_span(buf, trim_leading_ows(buf, pos + nlen + 1, le), le), le));
        }
        if le >= he {
            break;
        }
        pos = advance_eol_idx(buf, le, he);
    }
    None
}
#[inline(always)]
pub(crate) fn first_line_match_fast<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    let nlen = name.len();
    if hs + nlen >= he || buf[hs + nlen] != b':' || !name_eq_ci_impl::<CHK>(&buf[hs..hs + nlen], name) {
        return None;
    }
    Some(extract_value_span(buf, hs + nlen + 1, he))
}
#[inline(always)]
pub(crate) fn has_head_terminator(b: &[u8]) -> bool {
    let len = b.len();
    if len < 14 {
        return false;
    }
    if read_le_u32(b, len - 4) == u32::from_le_bytes(*b"\r\n\r\n") || read_le_u16(b, len - 2) == u16::from_le_bytes(*b"\n\n") {
        return true;
    }
    let mut i = 0usize;
    while i + 8 <= len {
        let mut m = word_has_mask(read_le_u64(b, i), b'\n');
        while m != 0 {
            let p = i + ((m.trailing_zeros() as usize) >> 3);
            if p + 1 < len && (b[p + 1] == b'\n' || (b[p + 1] == b'\r' && p + 2 < len && b[p + 2] == b'\n')) {
                return true;
            }
            m &= m - 1;
        }
        i += 8;
    }
    while i + 1 < len {
        if b[i] == b'\n' && (b[i + 1] == b'\n' || (b[i + 1] == b'\r' && i + 2 < len && b[i + 2] == b'\n')) {
            return true;
        }
        i += 1;
    }
    false
}
#[inline(always)]
pub(crate) fn next_header_match(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    if let Some(m) = first_line_match_fast::<false>(buf, pos, end, name) {
        return Some(m);
    }
    #[cfg(target_arch = "x86_64")]
    if !name.is_empty() && buf.len() >= 16 {
        if end - pos >= 32 && buf.len() >= 32 {
            dispatch_avx2!(return get_header_avx2_pre::<false>(buf, pos, end, name, pre));
        }
        // SAFETY: SSE2 is baseline on x86_64 and `buf.len() >= 16`.
        return unsafe { get_header_sse2_pre::<false>(buf, pos, end, name, pre) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = pre;
    get_header_slow::<false>(buf, pos, end, name)
}
#[inline]
pub(crate) fn fold_header_matches<B, F: FnMut(B, Span) -> B>(buf: &[u8], mut pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8), mut acc: B, mut f: F) -> B {
    if !name.is_empty() && end > pos && buf.len() >= 32 {
        while let Some((sp, le)) = first_line_match_fast::<false>(buf, pos, end, name) {
            acc = f(acc, sp);
            pos = advance_eol_idx(buf, le, end);
            if pos >= end {
                return acc;
            }
        }
        dispatch_avx2!(return fold_header_matches_avx2(buf, pos, end, name, pre, acc, f));
    }
    while pos < end {
        let Some((sp, le)) = next_header_match(buf, pos, end, name, pre) else {
            break;
        };
        acc = f(acc, sp);
        pos = advance_eol_idx(buf, le, end);
    }
    acc
}
#[inline(never)]
pub(crate) fn get_header_slow<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if name.is_empty() {
        return get_header_swar::<CHK>(buf, hs, he, name);
    }
    dispatch_simd!(
        buf.len(),
        avx512: return get_header_avx512::<CHK>(buf, hs, he, name),
        avx2: return get_header_avx2_pre::<CHK>(buf, hs, he, name, name_pre(name)),
        sse42: return get_header_sse42::<CHK>(buf, hs, he, name),
        neon: return get_header_neon::<CHK>(buf, hs, he, name)
    );
    get_header_swar::<CHK>(buf, hs, he, name)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const PCHAR_LO_T: [u8; 16] = [46, 63, 62, 62, 63, 62, 63, 63, 63, 63, 63, 23, 21, 23, 53, 31];
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn step_origin_special(s: &[u8], i: usize, br: bool) -> usize {
    match marbhttp_header_secure::_swar::CHAR_FLAGS_CONST[s[i] as usize] & 3 {
        1 => 1,
        2 if br => 1,
        3 if s.get(i + 1..i + 3).is_some_and(|x| (crate::HEX_LUT[x[0] as usize] | crate::HEX_LUT[x[1] as usize]) != 0xFF) => 3,
        _ => 0,
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[cfg_attr(target_feature = "sse4.2", inline(always))]
// SAFETY: caller verified SSE4.2 (implying SSSE3) support and function-specific length invariants.
unsafe fn parse_origin_slow_ssse3(s: &[u8], mut i: usize, mut qp: Option<usize>, br: bool) -> Result<(usize, Option<usize>), ()> {
    unsafe {
        let (len, lo_t, hi_t, m0f, z, vq) = (s.len(), _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_set1_epi8(b'?' as i8));
        let bad_m = |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8(lo_t, d), _mm_shuffle_epi8(hi_t, _mm_and_si128(_mm_srli_epi16(d, 4), m0f))), z)) as u32;
        while len - i >= 16 {
            let d = load16_sse2(s, i);
            let bm = bad_m(d);
            if bm == 0 {
                if qp.is_none() {
                    let qm = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32;
                    if qm != 0 {
                        qp = Some(i + qm.trailing_zeros() as usize);
                    }
                }
                i += 16;
                continue;
            }
            let adv = bm.trailing_zeros() as usize;
            if qp.is_none() && adv > 0 {
                let qm = (_mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32) & ((1u32 << adv) - 1);
                if qm != 0 {
                    qp = Some(i + qm.trailing_zeros() as usize);
                }
            }
            i += adv;
            let st = step_origin_special(s, i, br);
            if st == 0 {
                return Err(());
            }
            i += st;
        }
        Ok((i, qp))
    }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn parse_origin_slow(s: &[u8], mut i: usize, mut qp: Option<usize>, br: bool) -> u32 {
    let len = s.len();
    if len - i >= 16 {
        dispatch_sse42!(match parse_origin_slow_ssse3(s, i, qp, br) {
            Ok((ni, nqp)) => {
                (i, qp) = (ni, nqp);
            }
            Err(()) => return u32::MAX,
        });
    }
    while i < len {
        let st = step_origin_special(s, i, br);
        if st == 0 {
            return u32::MAX;
        }
        if qp.is_none() && s[i] == b'?' {
            qp = Some(i);
        }
        i += st;
    }
    qp.map_or(u32::MAX - 1, |q| q as u32)
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[cfg_attr(target_feature = "sse4.2", inline(always))]
// SAFETY: caller verified SSE4.2 (implying SSSE3) support and function-specific length invariants.
unsafe fn scan_pq_origin_ssse3(s: &[u8], br: bool) -> u32 {
    unsafe {
        let (len, vq, lo_t, hi_t, m0f, z, mut i, mut qp) =
            (s.len(), _mm_set1_epi8(b'?' as i8), _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), 0usize, None);
        let ok = |d| _mm_and_si128(_mm_shuffle_epi8(lo_t, d), _mm_shuffle_epi8(hi_t, _mm_and_si128(_mm_srli_epi16(d, 4), m0f)));
        loop {
            let off = i.min(len - 16);
            let d = load16_sse2(s, off);
            if _mm_movemask_epi8(_mm_cmpeq_epi8(ok(d), z)) != 0 {
                return parse_origin_slow(s, off, qp, br);
            }
            if qp.is_none() {
                let q = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32;
                if q != 0 {
                    qp = Some(off + q.trailing_zeros() as usize);
                }
            }
            if off + 16 == len {
                return qp.map_or(u32::MAX - 1, |q| q as u32);
            }
            i += 16;
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn scan_pq_origin(s: &[u8], br: bool) -> u32 {
    let len = s.len();
    if len >= 16 {
        #[cfg(all(not(feature = "simd-tier-override"), target_feature = "sse4.2"))]
        // SAFETY: SSE4.2/SSSE3 is enabled at compile time and `len >= 16`.
        return unsafe { scan_pq_origin_ssse3(s, br) };
        #[cfg(any(feature = "simd-tier-override", not(target_feature = "sse4.2")))]
        {
            #[inline(always)]
            unsafe fn bad_pchar_sse2(d: __m128i) -> __m128i {
                // SAFETY: SSE2 is baseline on x86_64.
                unsafe {
                    let (a, m) = (
                        _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103)),
                        _mm_or_si128(_mm_cmpgt_epi8(_mm_add_epi8(d, _mm_set1_epi8(90)), _mm_set1_epi8(-103)), _mm_cmpeq_epi8(_mm_or_si128(d, _mm_set1_epi8(2)), _mm_set1_epi8(b'>' as i8))),
                    );
                    _mm_andnot_si128(_mm_cmpeq_epi8(d, _mm_set1_epi8(b'_' as i8)), _mm_and_si128(a, m))
                }
            }
            if len <= 64 {
                // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` loads are within `s` (`len >= 16`).
                unsafe {
                    let vq = _mm_set1_epi8(b'?' as i8);
                    if len <= 32 {
                        let (d0, d1) = (load16_sse2(s, 0), load16_sse2(s, len - 16));
                        if _mm_movemask_epi8(_mm_or_si128(bad_pchar_sse2(d0), bad_pchar_sse2(d1))) != 0 {
                            return parse_origin_slow(s, 0, None, br);
                        }
                        let qm = (_mm_movemask_epi8(_mm_cmpeq_epi8(d0, vq)) as u32) | ((_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32) << (len - 16));
                        return if qm != 0 { qm.trailing_zeros() } else { u32::MAX - 1 };
                    }
                    let (d0, d1, d2, d3) = (load16_sse2(s, 0), load16_sse2(s, 16), load16_sse2(s, len - 32), load16_sse2(s, len - 16));
                    if _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(bad_pchar_sse2(d0), bad_pchar_sse2(d1)), _mm_or_si128(bad_pchar_sse2(d2), bad_pchar_sse2(d3)))) != 0 {
                        return parse_origin_slow(s, 0, None, br);
                    }
                    let qm = (_mm_movemask_epi8(_mm_cmpeq_epi8(d0, vq)) as u32 as u64)
                        | ((_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32 as u64) << 16)
                        | ((_mm_movemask_epi8(_mm_cmpeq_epi8(d2, vq)) as u32 as u64) << (len - 32))
                        | ((_mm_movemask_epi8(_mm_cmpeq_epi8(d3, vq)) as u32 as u64) << (len - 16));
                    return if qm != 0 { qm.trailing_zeros() } else { u32::MAX - 1 };
                }
            }
            dispatch_sse42!(return scan_pq_origin_ssse3(s, br));
            // SAFETY: SSE2 is baseline on x86_64; `load16_sse2` loads are within `s` (`len >= 16`).
            unsafe {
                let (vq, mut i, mut qp) = (_mm_set1_epi8(b'?' as i8), 0usize, None);
                loop {
                    let off = i.min(len - 16);
                    let d = load16_sse2(s, off);
                    if _mm_movemask_epi8(bad_pchar_sse2(d)) != 0 {
                        return parse_origin_slow(s, off, qp, br);
                    }
                    if qp.is_none() {
                        let q = _mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32;
                        if q != 0 {
                            qp = Some(off + q.trailing_zeros() as usize);
                        }
                    }
                    if off + 16 == len {
                        return qp.map_or(u32::MAX - 1, |q| q as u32);
                    }
                    i += 16;
                }
            }
        }
    } else if len >= 8 {
        let (w0, w1) = (read_le_u64(s, 0), read_le_u64(s, len - 8));
        if (marbhttp_header_secure::uri::_swar_bad_pchar8(w0) | marbhttp_header_secure::uri::_swar_bad_pchar8(w1)) != 0 {
            return parse_origin_slow(s, 0, None, br);
        }
        let q0 = word_has_mask(w0, b'?');
        let qp = if q0 != 0 {
            Some((q0.trailing_zeros() >> 3) as usize)
        } else {
            let q1 = word_has_mask(w1, b'?');
            (q1 != 0).then(|| len - 8 + ((q1.trailing_zeros() >> 3) as usize))
        };
        return qp.map_or(u32::MAX - 1, |q| q as u32);
    }
    let mut qp = None;
    for (i, &b) in s.iter().enumerate() {
        if (marbhttp_header_secure::_swar::CHAR_FLAGS_CONST[b as usize] & 3) != 1 {
            return parse_origin_slow(s, i, qp, br);
        }
        if b == b'?' && qp.is_none() {
            qp = Some(i);
        }
    }
    qp.map_or(u32::MAX - 1, |q| q as u32)
}
