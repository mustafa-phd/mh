//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.

use crate::ensure;
pub(crate) use crate::scalar::*;
#[inline(always)]
pub(crate) fn fold_byte(b: u8) -> (u8, u8) {
    crate::scalar::fold_byte(b)
}
#[inline(always)]
pub(crate) fn find_colon_or_eol_swar_slice(buf: &[u8], start: usize, end: usize) -> (usize, bool) {
    crate::scalar::find_colon_or_eol_swar_slice(buf, start, end)
}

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
use marbhttp_header_secure::{_swar::word_has_mask, HeadMeta};
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[repr(C, align(64))]
struct SimdLuts {
    tchar_a: [u8; 16],
    tchar_b: [u8; 16],
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    tchar_a_no_us: [u8; 16],
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    pchar_lo_t: [u8; 16],
    #[cfg(target_arch = "x86_64")]
    host_lo_t: [u8; 16],
    #[cfg(target_arch = "x86_64")]
    hex_col_lo_t: [u8; 16],
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
static SIMD_LUTS: SimdLuts = SimdLuts {
    tchar_a: [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28],
    tchar_b: [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0],
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    tchar_a_no_us: [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20],
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    pchar_lo_t: [46, 63, 62, 62, 63, 62, 63, 63, 63, 63, 63, 23, 21, 23, 53, 31],
    #[cfg(target_arch = "x86_64")]
    host_lo_t: [42, 62, 62, 62, 62, 62, 62, 62, 62, 62, 60, 20, 20, 21, 21, 20],
    #[cfg(target_arch = "x86_64")]
    hex_col_lo_t: [2, 22, 22, 22, 22, 22, 22, 2, 2, 2, 2, 0, 0, 0, 0, 0],
};
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_A: &[u8; 16] = &SIMD_LUTS.tchar_a;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_A_NO_US: &[u8; 16] = &SIMD_LUTS.tchar_a_no_us;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_B: &[u8; 16] = &SIMD_LUTS.tchar_b;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const PCHAR_LO_T: &[u8; 16] = &SIMD_LUTS.pchar_lo_t;
#[cfg(target_arch = "x86_64")]
const HOST_LO_T: &[u8; 16] = &SIMD_LUTS.host_lo_t;
#[cfg(target_arch = "x86_64")]
const HEX_COL_LO_T: &[u8; 16] = &SIMD_LUTS.hex_col_lo_t;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load16_ptr(ptr: *const u8, off: usize) -> __m128i {
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `ptr.add(off)` is valid for a 16-byte unaligned read.
    unsafe { _mm_loadu_si128(ptr.add(off).cast()) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load16_sse2(b: &[u8], off: usize) -> __m128i {
    debug_assert!(off + 16 <= b.len());
    // SAFETY: SSE2 baseline on x86_64; caller guarantees `off + 16 <= b.len()`.
    unsafe { load16_ptr(b.as_ptr(), off) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn read_unaligned_ptr<T: Copy>(ptr: *const u8, off: usize) -> T {
    // SAFETY: caller guarantees `ptr.add(off)` is valid for a `size_of::<T>()`-byte unaligned read.
    unsafe { core::ptr::read_unaligned(ptr.add(off).cast::<T>()) }
}
#[inline(always)]
unsafe fn uninit_headers_from_raw<'a>(hs: *mut Header, he: *mut Header) -> &'a mut [MaybeUninit<Header>] {
    // SAFETY: caller guarantees `hs..he` is a valid uniquely-borrowed range of `Header` slots for `'a`.
    unsafe { core::slice::from_raw_parts_mut(hs.cast::<MaybeUninit<Header>>(), he.offset_from(hs) as usize) }
}
#[inline(always)]
pub(crate) fn path_scan(buf: &[u8], pos: usize) -> PathScan {
    let mut unused = false;
    path_scan_inner::<false>(buf, pos, &mut unused)
}
#[inline(always)]
pub(crate) fn slice_as_uninit_mut<T: Copy>(s: &mut [T]) -> &mut [MaybeUninit<T>] {
    // SAFETY: `T: Copy` has identical layout to `MaybeUninit<T>` and `s` is uniquely borrowed.
    unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast(), s.len()) }
}
#[inline(always)]
unsafe fn assume_init_slice<T>(s: &[MaybeUninit<T>], n: usize) -> &[T] {
    debug_assert!(n <= s.len());
    // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
    unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<T>(), n) }
}
#[inline(always)]
unsafe fn assume_init_slice_mut<T>(s: &mut [MaybeUninit<T>], n: usize) -> &mut [T] {
    debug_assert!(n <= s.len());
    // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
    unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast::<T>(), n) }
}
/// Safe prefix-initialized header buffer confining `MaybeUninit` soundness to `simd.rs`.
pub(crate) struct InitBuf<'a, T> {
    buf: &'a mut [MaybeUninit<T>],
    init: usize,
}
impl<'a, T> InitBuf<'a, T> {
    #[inline(always)]
    pub(crate) fn new(buf: &'a mut [MaybeUninit<T>]) -> Self {
        Self { buf, init: 0 }
    }
    #[inline(always)]
    pub(crate) fn from_slice(s: &'a mut [T]) -> Self
    where
        T: Copy,
    {
        Self { buf: slice_as_uninit_mut(s), init: 0 }
    }
    #[inline(always)]
    pub(crate) fn cap(&self) -> usize {
        self.buf.len()
    }
    #[inline(always)]
    pub(crate) fn push(&mut self, idx: usize, val: T) {
        self.buf[idx].write(val);
        if idx == self.init {
            self.init = idx + 1;
        }
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        if idx < self.init {
            // SAFETY: `self.init <= self.buf.len()` and `self.buf[..self.init]` is initialized.
            Some(unsafe { self.buf[idx].assume_init_mut() })
        } else {
            None
        }
    }
    #[inline(always)]
    pub(crate) fn as_init(&self) -> &[T] {
        // SAFETY: `self.init <= self.buf.len()` and `self.buf[..self.init]` is initialized.
        unsafe { assume_init_slice(self.buf, self.init) }
    }
    #[inline(always)]
    pub(crate) fn as_init_mut(&mut self) -> &mut [T] {
        // SAFETY: `self.init <= self.buf.len()` and `self.buf[..self.init]` is initialized.
        unsafe { assume_init_slice_mut(self.buf, self.init) }
    }
    #[inline(always)]
    pub(crate) fn into_init(self) -> &'a [T] {
        // SAFETY: `self.init <= self.buf.len()` and `self.buf[..self.init]` is initialized.
        unsafe { assume_init_slice(self.buf, self.init) }
    }
    #[inline(always)]
    pub(crate) fn into_init_mut(self) -> &'a mut [T] {
        // SAFETY: `self.init <= self.buf.len()` and `self.buf[..self.init]` is initialized.
        unsafe { assume_init_slice_mut(self.buf, self.init) }
    }
    #[inline(always)]
    pub(crate) fn clear(&mut self) {
        self.init = 0;
    }
    #[inline(always)]
    pub(crate) fn set_init(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len());
        self.init = n;
    }
}
#[inline(always)]
unsafe fn ascii_str_unchecked(b: &[u8]) -> &str {
    // SAFETY: caller guarantees `b` is valid ASCII/UTF-8.
    unsafe { core::str::from_utf8_unchecked(b) }
}
#[inline(always)]
unsafe fn span_str_unchecked(b: &[u8], s: Span) -> &str {
    // SAFETY: caller guarantees `b[s]` is valid ASCII/UTF-8 and in bounds.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(b.as_ptr().add(s.off as usize), s.len as usize)) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn range_dec_shift32(n: usize) -> u32 {
    debug_assert!((1..=4).contains(&n));
    (((4usize.wrapping_sub(n)) & 3) << 3) as u32
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn range_dec_shift64(n: usize) -> u32 {
    debug_assert!((1..=8).contains(&n));
    (((8usize.wrapping_sub(n)) & 7) << 3) as u32
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn dec_range_u32_tail(end: *const u8, n: usize) -> u64 {
    let shift = range_dec_shift32(n);
    // SAFETY: caller guarantees `end.sub(4)` is valid for a 4-byte unaligned read and `1 <= n <= 4` (so `shift < 32`).
    let w = unsafe { core::ptr::read_unaligned(end.sub(4).cast::<u32>()).to_le() };
    crate::range::swar_dec4_le(w & (0x0f0f_0f0fu32 << shift))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn dec_range_u64_tail(end: *const u8, n: usize) -> u64 {
    let shift = range_dec_shift64(n);
    // SAFETY: caller guarantees `end.sub(8)` is valid for an 8-byte unaligned read and `1 <= n <= 8` (so `shift < 64`).
    let w = unsafe { core::ptr::read_unaligned(end.sub(8).cast::<u64>()).to_le() };
    crate::range::swar_dec8_le(w & (0x0f0f_0f0f_0f0f_0f0fu64 << shift))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn dec_range_u64(end: *const u8, n: usize) -> u64 {
    // SAFETY: caller guarantees `base >= 6`, `o >= n`, and `1 <= n <= 18`, keeping all backward loads within `input` at offset >= 3.
    unsafe {
        if n <= 4 {
            dec_range_u32_tail(end, n)
        } else if n <= 8 {
            dec_range_u64_tail(end, n)
        } else if n <= 16 {
            let hi = if n <= 12 { dec_range_u32_tail(end.sub(8), n - 8) } else { dec_range_u64_tail(end.sub(8), n - 8) };
            hi * 100_000_000 + dec_range_u64_tail(end, 8)
        } else {
            dec_range_u32_tail(end.sub(16), n - 16) * 10_000_000_000_000_000 + dec_range_u64_tail(end.sub(8), 8) * 100_000_000 + dec_range_u64_tail(end, 8)
        }
    }
}
#[inline(always)]
unsafe fn write_header_len(dst: *mut Header, noff: usize, nlen: usize, voff: usize, vlen: usize) {
    // SAFETY: caller guarantees `dst` is valid for writes; `Header` is `#[repr(C)]` with four `u32` fields `(name.off, name.len, value.off, value.len)`.
    unsafe {
        #[cfg(target_endian = "little")]
        {
            let p = dst.cast::<u64>();
            p.write_unaligned((noff as u64) | ((nlen as u64) << 32));
            p.add(1).write_unaligned((voff as u64) | ((vlen as u64) << 32));
        }
        #[cfg(not(target_endian = "little"))]
        {
            dst.write(Header { name: Span { off: noff as u32, len: nlen as u32 }, value: Span { off: voff as u32, len: vlen as u32 } });
        }
    }
}
#[inline(always)]
unsafe fn write_header_at(dst: *mut Header, ns: usize, ne: usize, vs: usize, ve: usize) {
    // SAFETY: caller guarantees `dst` is valid for writes and `ns <= ne`, `vs <= ve`.
    unsafe { write_header_len(dst, ns, ne - ns, vs, ve - vs) }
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
#[inline]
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
                let max_spans = len.min(buf.len() / 3);
                let dirty = (max_spans * core::mem::size_of::<Header>()).div_ceil(core::mem::size_of::<crate::Header<'static>>()).min(len);
                for slot in &mut dst[..dirty] {
                    slot.write(crate::EMPTY_HEADER);
                }
            }
            Err(e)
        }
    }
}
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
macro_rules! simd_block_scanner {
        (@name_mask avx512, $sc:ident, $dat:expr) => { _mm512_cmpeq_epi8_mask(_mm512_and_si512(_mm512_shuffle_epi8($sc.4, $dat), _mm512_shuffle_epi8($sc.5, _mm512_and_si512(_mm512_srli_epi16::<4>($dat), $sc.2))), $sc.3) };
        (@val_mask avx512, $sc:ident, $dat:expr) => { _mm512_cmplt_epu8_mask($dat, $sc.0) | _mm512_cmpeq_epu8_mask($dat, $sc.1) };
        (@name_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8(nibble_and_256!($sc.4, $sc.5, $sc.2, $dat), $sc.3)) as u32 };
        (@val_vec avx2, $sc:ident, $dat:expr) => { _mm256_cmpgt_epi8($sc.1, _mm256_add_epi8($dat, $sc.0)) }; (@val_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(simd_block_scanner!(@val_vec avx2, $sc, $dat)) as u32 };
        (@name_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!($sc.4, $sc.5, $sc.2, $dat), $sc.3)) as u16 };
        (@val_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_cmpgt_epi8($sc.1, _mm_add_epi8($dat, $sc.0))) as u16 };
        (@init avx512, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => { let mut $sc = { let z = _mm512_setzero_si512(); (_mm512_set1_epi8(32i8), _mm512_set1_epi8(127i8), _mm512_set1_epi8(15i8), z, _mm512_broadcast_i32x4(_mm_loadu_si128($ta as *const __m128i)), _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)), z) }; let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4); };
        (@init avx2, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => { let mut $sc = { let z = _mm256_setzero_si256(); (_mm256_set1_epi8(1), _mm256_set1_epi8(33), _mm256_set1_epi8(15), z, _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)), z) }; let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u32, u32, u8) = (0, 0, 0, 4); };
        (@init sse42, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => { let mut $sc = { let z = _mm_setzero_si128(); (_mm_set1_epi8(1), _mm_set1_epi8(33), _mm_set1_epi8(15), z, _mm_loadu_si128($ta as *const __m128i), _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i), z) }; let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u16, u16, u8) = (0, 0, 0, 4); };
        (@load avx512, $ptr:expr, $bp:expr) => { _mm512_loadu_si512(($ptr).add($bp) as *const __m512i) }; (@load avx2, $ptr:expr, $bp:expr) => { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) };
        (@load sse42, $ptr:expr, $bp:expr) => { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) };
        (@allow_us avx512, $sc:ident) => { $sc.4 = _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i)); };
        (@allow_us sse42, $sc:ident) => { $sc.4 = _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i); }; (@val_refill $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
            loop { let (full, bp) = ($total - $sp >= $w, if $total - $sp >= $w { $sp } else { $total - $w }); $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp); let m = simd_block_scanner!(@val_mask $isa, $sc, $sc.6); if full && m == 0 { $sp += $w; if $sp >= $total { $on_eof; } continue; } ($be, $bv, $ms) = (bp + $w, m, ($ms & 4) | 2); break; }
        }; (@scan_name $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bn:ident, $bv:ident, $ms:ident, $on_eof:expr) => { loop {
                if !($sp < $be) { let bp = if $total - $sp >= $w { $sp } else { $total - $w }; $be = bp + $w; $sc.6 = simd_block_scanner!(@load $isa, $ptr, bp); $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6); $ms = ($ms & 4) | 1; } else if ($ms & 1) == 0 { $bn = simd_block_scanner!(@name_mask $isa, $sc, $sc.6); $ms |= 1; }
                let comb = $bn >> ($w - ($be - $sp)); if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; } break $sp + comb.trailing_zeros() as usize; }
        }; (@check_val_eol $ptr:expr, $total:expr, $sp:ident, $at:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr, $on_inv:expr) => { if $at + 1 < $total {
                let w = core::ptr::read_unaligned($ptr.add($at) as *const u16).to_le(); if w == u16::from_le_bytes(*b"\r\n") { break ($at, true, $at + 2); }
                if (w as u8) == b'\n' { break ($at, false, $at + 1); }
                if (w as u8) == b'\t' || (w as u8) >= 0x80 { $sp = $at + 1; continue; } $on_inv; } match *$ptr.add($at) { b'\n' => break ($at, false, $at + 1), b'\r' => { let $cr_at = $at; $on_cr_eof; } b'\t' | 0x80..=0xff => { $on_eof; } _ => $on_inv } };
        (@scan_value $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr) => { loop {
                if !($sp < $be) { simd_block_scanner!(@val_refill $isa, $w, $sc, $ptr, $total, $sp, $be, $bv, $ms, $on_eof); } else if ($ms & 2) == 0 { $bv = simd_block_scanner!(@val_mask $isa, $sc, $sc.6); $ms |= 2; }
                let comb = $bv >> ($w - ($be - $sp)); if comb == 0 { if $be >= $total { $on_eof; } $sp = $be; continue; } let at = $sp + comb.trailing_zeros() as usize;
                simd_block_scanner!(@check_val_eol $ptr, $total, $sp, at, $on_eof, |$cr_at| $on_cr_eof, return Err(Error::Invalid)); } }; }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[cold]
#[inline(never)]
unsafe fn trim_ows_ptr_slow<const RELAXED: bool>(ptr: *const u8, mut vs: usize, mut ve: usize) -> (usize, usize) {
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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn trim_ows_fast<const RELAXED: bool>(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `colon_pos + 1 <= eol_pos < buf.len()`.
    unsafe {
        let (mut vs, mut ve) = (colon_pos + 1 + (*ptr.add(colon_pos + 1) == b' ') as usize, eol_pos);
        let needs_slow = if RELAXED { is_ows_trim::<true>(*ptr.add(vs)) || is_ows_trim::<true>(*ptr.add(ve - 1)) } else { (*ptr.add(vs) <= b' ') | (*ptr.add(ve - 1) <= b' ') };
        if needs_slow {
            (vs, ve) = trim_ows_ptr_slow::<RELAXED>(ptr, vs, ve);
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
        ($lbl:lifetime, $fused:expr, $is_resp:expr, $buf:ident, $pos:ident, $headers:ident, $total:ident, $ptr:ident, $all_crlf:expr, $on_lf:expr, $on_us_switch:expr, $on_val_cr:ident => $upd_cr:expr, |$hcur_e:ident, $hend_e:ident| $scan_name:expr, |$sp_init:ident| $scan_val:expr) => {{
            let hstart = $headers.as_mut_ptr().cast::<Header>(); let (mut hcur, hend) = (hstart, hstart.add($headers.len())); let slm = if $is_resp { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ };
            let (mut sec_mask, mut sec_ok, mut us_idx) = (0u64, $fused, usize::MAX);
            macro_rules! do_us { () => {{ us_idx = hcur.offset_from(hstart) as usize; sec_ok = false; $on_us_switch; continue; }}; }
            loop { if $pos >= $total { break $lbl Err(Error::Incomplete); } let ($hcur_e, $hend_e) = (hcur, hend); let colon_pos = $scan_name;
                hdr_line_check!($fused, $fused, $ptr, $total, $pos, colon_pos, hcur >= hend, break $lbl Err(Error::Incomplete), break $lbl Err(Error::Invalid), break $lbl Err(Error::TooManyHeaders), $on_lf, break, do_us!());
                let (eol_pos, $on_val_cr, next_pos) = { let $sp_init = colon_pos + 1; $scan_val }; if $fused { $upd_cr; } let (vs, ve) = trim_ows_fast::<false>($ptr, colon_pos, eol_pos); write_header_at(hcur, $pos, colon_pos, vs, ve);
                if $fused { let _i = hcur.offset_from(hstart) as usize; let _n = colon_pos - $pos; sec_ok &= (_i | _n) < 64; sec_mask |= ((slm >> (_n & 63)) & 1) << (_i & 63); } hcur = hcur.add(1); $pos = next_pos;
            } let cnt = hcur.offset_from(hstart) as usize; Ok(($pos, cnt, if $fused { $all_crlf } else { true }, us_idx.min(cnt), sec_mask, sec_ok)) }}; }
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
        (@load_both 64, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{ let (d0, d1) = (simd_block_scanner!(@load avx2, $ptr, $bp), simd_block_scanner!(@load avx2, $ptr, $bp + 32)); $bn = (simd_block_scanner!(@name_mask avx2, $sc, d0) as u64) | ((simd_block_scanner!(@name_mask avx2, $sc, d1) as u64) << 32); $bv = (simd_block_scanner!(@val_mask avx2, $sc, d0) as u64) | ((simd_block_scanner!(@val_mask avx2, $sc, d1) as u64) << 32); }};
        (@load_both 32, $sc:ident, $ptr:expr, $bp:expr, $bn:ident, $bv:ident) => {{ let d = simd_block_scanner!(@load avx2, $ptr, $bp); $bn = simd_block_scanner!(@name_mask avx2, $sc, d); $bv = simd_block_scanner!(@val_mask avx2, $sc, d); }};
        (@val_refill $lbl:lifetime, 64, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => { 'vr: loop {
                macro_rules! set_hit { ($at:expr, $v0:expr, $v1:expr, $m0:expr, $m1:expr) => {{ $bs = $at; $bv = ($m0 as u64) | (($m1 as u64) << 32); $bn = ((simd_block_scanner!(@name_mask avx2, $sc, $v1) as u64) << 32) | if $m0 != 0 { simd_block_scanner!(@name_mask avx2, $sc, $v0) as u64 } else { 0 }; break 'vr; }}; }
                let (full, bp) = ($total - $sp >= 64, if $total - $sp >= 64 { $sp } else { $total - 64 }); let (d0, d1) = (simd_block_scanner!(@load avx2, $ptr, bp), simd_block_scanner!(@load avx2, $ptr, bp + 32));
                let (m0, m1) = (simd_block_scanner!(@val_mask avx2, $sc, d0), simd_block_scanner!(@val_mask avx2, $sc, d1)); if full && (m0 | m1) == 0 { $sp += 64; while $sp + 128 <= $total {
                        let (a0, a1, a2, a3) = (simd_block_scanner!(@load avx2, $ptr, $sp), simd_block_scanner!(@load avx2, $ptr, $sp + 32), simd_block_scanner!(@load avx2, $ptr, $sp + 64), simd_block_scanner!(@load avx2, $ptr, $sp + 96));
                        let (p0, p1, p2, p3) = (_mm256_add_epi8(a0, $sc.0), _mm256_add_epi8(a1, $sc.0), _mm256_add_epi8(a2, $sc.0), _mm256_add_epi8(a3, $sc.0));
                        let any = _mm256_cmpgt_epi8($sc.1, _mm256_min_epi8(_mm256_min_epi8(p0, p1), _mm256_min_epi8(p2, p3)));
                        if _mm256_testz_si256(any, any) == 0 {
                            let (m0, m1) = (_mm256_movemask_epi8(_mm256_cmpgt_epi8($sc.1, p0)) as u32, _mm256_movemask_epi8(_mm256_cmpgt_epi8($sc.1, p1)) as u32);
                            if (m0 | m1) != 0 { set_hit!($sp, a0, a1, m0, m1); }
                            let (m2, m3) = (_mm256_movemask_epi8(_mm256_cmpgt_epi8($sc.1, p2)) as u32, _mm256_movemask_epi8(_mm256_cmpgt_epi8($sc.1, p3)) as u32);
                            if (m2 | m3) != 0 { $sp += 64; set_hit!($sp, a2, a3, m2, m3); }
                        } $sp += 128; } while $sp + 64 <= $total {
                        let (a0, a1) = (simd_block_scanner!(@load avx2, $ptr, $sp), simd_block_scanner!(@load avx2, $ptr, $sp + 32)); let (m0, m1) = (simd_block_scanner!(@val_mask avx2, $sc, a0), simd_block_scanner!(@val_mask avx2, $sc, a1));
                        if (m0 | m1) != 0 { set_hit!($sp, a0, a1, m0, m1); } $sp += 64; }
                        if $sp >= $total { break $lbl Err(Error::Incomplete); } continue; } set_hit!(bp, d0, d1, m0, m1); }
        };
        (@val_refill $lbl:lifetime, 32, $sc:ident, $ptr:expr, $total:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident) => {
            loop { let (full, bp) = ($total - $sp >= 32, if $total - $sp >= 32 { $sp } else { $total - 32 }); let d = simd_block_scanner!(@load avx2, $ptr, bp); let m = simd_block_scanner!(@val_mask avx2, $sc, d); if full && m == 0 { $sp += 32; if $sp >= $total { break $lbl Err(Error::Incomplete); } continue; } ($bs, $bn, $bv) = (bp, simd_block_scanner!(@name_mask avx2, $sc, d), m); break; }
        };
        (@scan_val_loop $w:tt, $sc:ident, $ptr:expr, $lim:expr, $sp:ident, $bs:ident, $bn:ident, $bv:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr, $on_inv:expr) => { loop {
                if $sp >= $bs + $w { if $sp >= $lim { $on_eof; }
                if 'vr_wrap: { packed_headers_avx2_eager!(@val_refill 'vr_wrap, $w, $sc, $ptr, $lim, $sp, $bs, $bn, $bv); Ok::<(), Error>(()) }.is_err() { $on_eof; } }
                let comb = $bv >> ($sp - $bs); if comb == 0 { $sp = $bs + $w; continue; } let at = $sp + comb.trailing_zeros() as usize; simd_block_scanner!(@check_val_eol $ptr, $lim, $sp, at, $on_eof, |$cr_at| $on_cr_eof, $on_inv); }
        };
        (@init_crlf true, $all_crlf:ident) => { let $all_crlf = true; };
        (@init_crlf false, $all_crlf:ident) => { let mut $all_crlf = true; };
        (@init_sec true, $is_resp:expr, $sm:ident, $sok:ident) => {
            let (mut $sm, mut $sok) = (0u64, true);
        };
        (@init_sec false, $is_resp:expr, $sm:ident, $sok:ident) => {};
        (@chk_long_name true, $nlen:expr, $sok:ident) => {
            if $nlen >= 64 {
                $sok = false;
            }
        };
        (@chk_long_name false, $nlen:expr, $sok:ident) => {};
        (@upd_sec true, $is_resp:expr, $ptr:ident, $pos:ident, $nlen:expr, $sm:ident) => {
            let _shm: u64 = if $is_resp {
                (1u64 << 13) | (1u64 << 17) | (1u64 << 28) | (1u64 << 37)
            } else {
                (1u64 << 11) | (1u64 << 12) | (1u64 << 13) | (1u64 << 17) | (1u64 << 22) | (1u64 << 28) | (1u64 << 37)
            };
            let _h = ($nlen + ((*$ptr.add($pos) & 31) as usize)) & 63;
            $sm = ($sm << 1) | ((_shm >> _h) & 1);
        };
        (@upd_sec false, $is_resp:expr, $ptr:ident, $pos:ident, $nlen:expr, $sm:ident) => {};
        (@ret_sec true, $cnt:expr, $sm:ident, $sok:ident) => {
            if $sok && $cnt <= 64 {
                (if $cnt == 0 { 0 } else { $sm.reverse_bits() >> (64 - $cnt) }, true)
            } else {
                (0u64, false)
            }
        };
        (@ret_sec false, $cnt:expr, $sm:ident, $sok:ident) => { (0u64, false) };
        (@emit_hdr $stop_us:tt, $is_resp:expr, $ptr:ident, $hcur:ident, $pos:ident, $cp:expr, $eol:expr, $sm:ident) => {{
            let (vs, ve) = trim_ows_fast::<false>($ptr, $cp, $eol);
            HeaderOut::write_at($hcur, $ptr, $pos, $cp, vs, ve);
            packed_headers_avx2_eager!(@upd_sec $stop_us, $is_resp, $ptr, $pos, $cp - $pos, $sm);
        }};
        (@after_val true, $track_crlf:expr, $all_crlf:ident, $is_cr:ident, $hcur:ident, $pos:ident, $next_pos:ident, $do_us:ident) => {
            if !$is_cr {
                $hcur = $hcur.add(1);
                $pos = $next_pos;
                $do_us!(false);
            }
        };
        (@after_val false, $track_crlf:expr, $all_crlf:ident, $is_cr:ident, $hcur:ident, $pos:ident, $next_pos:ident, $do_us:ident) => { if $track_crlf { $all_crlf &= $is_cr; } };
        (@body_inner $lbl:lifetime, $w:tt, $mty:ty, $stop_us:tt, $track_crlf:expr, $is_resp:expr, $buf:expr, $pos:ident, $hstart:ident, $hcur:ident, $hend:ident, $do_us:ident) => {{
            let (total, ptr, tchar_a_ptr) = ($buf.len(), $buf.as_ptr(), if $stop_us { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            avx2_init_sc!(sc, tchar_a_ptr);
            let mut block_start = $pos.min(total - $w);
            let (mut bn, mut bv): ($mty, $mty);
            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
            packed_headers_avx2_eager!(@init_crlf $stop_us, all_crlf);
            packed_headers_avx2_eager!(@init_sec $stop_us, $is_resp, sec_mask, sec_ok);
            loop {
                while $pos - block_start < $w {
                    let off = $pos - block_start;
                    let nm = bn >> off;
                    let (cp, mut vsp) = if nm != 0 {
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
                                    let (sm, sok) = packed_headers_avx2_eager!(@ret_sec $stop_us, cnt, sec_mask, sec_ok);
                                    break $lbl Ok(($pos, cnt, if $track_crlf && !$stop_us { all_crlf } else { true }, cnt, sm, sok));
                                }
                            }
                            if b == b'\n' {
                                $pos += 1;
                                let cnt = $hcur.offset_from($hstart) as usize;
                                let (sm, sok) = packed_headers_avx2_eager!(@ret_sec $stop_us, cnt, sec_mask, sec_ok);
                                break $lbl Ok(($pos, cnt, !$track_crlf, cnt, sm, sok));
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
                                packed_headers_avx2_eager!(@emit_hdr $stop_us, $is_resp, ptr, $hcur, $pos, cp, at, sec_mask);
                                $hcur = $hcur.add(1);
                                $pos = at + 2;
                                continue;
                            }
                        }
                        (cp, if vm == 0 { block_start + $w } else { cp + 1 })
                    } else {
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
                                let (sm, sok) = packed_headers_avx2_eager!(@ret_sec $stop_us, cnt, sec_mask, sec_ok);
                                break $lbl Ok(($pos + 1, cnt, false, cnt, sm, sok));
                            },
                            {
                                let cnt = $hcur.offset_from($hstart) as usize;
                                let (sm, sok) = packed_headers_avx2_eager!(@ret_sec $stop_us, cnt, sec_mask, sec_ok);
                                break $lbl Ok(($pos, cnt, if $track_crlf && !$stop_us { all_crlf } else { true }, cnt, sm, sok));
                            },
                            $do_us!(true)
                        );
                        packed_headers_avx2_eager!(@chk_long_name $stop_us, cp - $pos, sec_ok);
                        (cp, cp + 1)
                    };
                    let (eol_pos, is_cr, next_pos) = packed_headers_avx2_eager!(@scan_val_loop $w, sc, ptr, total, vsp, block_start, bn, bv, break $lbl Err(Error::Incomplete), |_cr_at| break $lbl Err(Error::Incomplete), break $lbl Err(Error::Invalid));
                    packed_headers_avx2_eager!(@emit_hdr $stop_us, $is_resp, ptr, $hcur, $pos, cp, eol_pos, sec_mask);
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
            let (buf, mut pos, hstart, mut hcur, hend) = ($buf, $pos, $hstart, $hstart, $hend);
            // SAFETY: AVX2 is enabled on this function; static tables are 16 bytes; `buf.len() >= $w` and `hstart..hend` is valid.
            unsafe {
                'hdrs: {
                    macro_rules! do_us {
                        ($ac:expr) => {
                            break 'hdrs Ok((0, hcur.offset_from(hstart) as usize, $ac, pos, 0u64, false))
                        };
                    }
                    packed_headers_avx2_eager!(@body_inner 'hdrs, $w, $mty, true, $track_crlf, $is_resp, buf, pos, hstart, hcur, hend, do_us);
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
                            break 'hdrs Err(Error::Invalid)
                        };
                    }
                    packed_headers_avx2_eager!(@body_inner 'hdrs, $w, $mty, false, $track_crlf, false, buf, pos, hstart, hcur, hend, no_us);
                }
            }
        }};
        (@body_compat $w:tt, $mty:ty, $buf:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
            let (buf, mut pos, hstart, mut hcur, hend) = ($buf, $pos, $hstart, $hstart, $hend);
            // SAFETY: AVX2 is enabled on this function; static tables are 16 bytes; `buf.len() >= $w` and `hstart..hend` is valid.
            unsafe {
                let r: Result<(usize, usize, bool, usize, u64, bool), Error> = 'hdrs: {
                    macro_rules! no_us {
                        ($ac:expr) => {
                            let _ = $ac;
                            break 'hdrs Err(Error::Invalid)
                        };
                    }
                    packed_headers_avx2_eager!(@body_inner 'hdrs, $w, $mty, false, false, false, buf, pos, hstart, hcur, hend, no_us);
                };
                match r {
                    Ok((end, cnt, _, _, _, _)) => Ok((end, cnt)),
                    Err(e) => Err((e, hcur.offset_from(hstart) as usize)),
                }
            }
        }}; }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! packed_headers_body { ($isa:ident, $w:tt, $fused:expr, $is_resp:expr, $buf:expr, $pos:expr, $headers:expr) => { 'hdrs: { let (buf, mut pos, headers) = ($buf, $pos, &mut *$headers);
            let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if $fused { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
            // SAFETY: target ISA is enabled on this function; `total >= $w`; static tables are 16 bytes; `headers` is valid.
            unsafe { simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
                packed_headers_loop!('hdrs, $fused, $is_resp, buf, pos, headers, total, ptr, (mask_state & 4) != 0, mask_state &= !4, { simd_block_scanner!(@allow_us $isa, sc); block_end = 0; }, is_cr => { mask_state &= !((!is_cr as u8) << 2); },
                    |hc, he| { let mut sp = pos; simd_block_scanner!(@scan_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state, return Err(if hc >= he { Error::TooManyHeaders } else { Error::Incomplete })) },
                    |sp_init| { let mut sp = sp_init; if sp >= total { return Err(Error::Incomplete); } simd_block_scanner!(@scan_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state, return Err(Error::Incomplete), |_at| return Err(Error::Incomplete)) })
            } }}; }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! define_packed_headers_into {
        ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => { $(#[$attr])* $vis unsafe fn $name<const FUSED: bool, const IS_RESP: bool>(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> { packed_headers_body!($isa, $w, FUSED, IS_RESP, buf, pos, headers) } };
    }
macro_rules! define_tier_pair {
        (cfg: $cfg:meta, tf: $tf:meta, assume_avx2: $a2:expr, req: ($req_e:ident, $req_f:ident, |$rbuf:ident, $rfused:ident| $rline:expr), resp: ($resp_e:ident, $resp_f:ident), headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr) => {
            define_tier_pair!(@one $cfg, $tf, false, RequestHead, reset_request_head, $req_e, $req_f, (m, p, ver, pos, meta, pok), |o| { (o.method, o.path, o.version) = (m, p, ver); }, pos, meta, pok, |$rbuf, $rfused| $rline, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
            define_tier_pair!(@one $cfg, $tf, true, ResponseHead, reset_response_head, $resp_e, $resp_f, (ver, code, r, pos, meta, rasc), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, pos, meta, rasc, |buf, _F| {
                crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
                    // SAFETY: `$a2` is `true` only on AVX2/AVX-512 tiers where AVX2+BMI1+BMI2 are enabled.
                    unsafe { scan_reason_fast_tier::<$a2>(b, rs) }
                }) }, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr); };
        (@fn_eager $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident, $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident, |$lbuf:ident, $lfused:ident| $lexpr:expr, |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr) => {
            #[$cfg] #[$tf] #[inline(never)] unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> u64 { const IS_RESP: bool = $is_resp; let tot = buf.len(); debug_assert!(tot <= MAX_TOTAL);
                let $lpat = match { const $lfused: bool = false; let _ = $lfused; let $lbuf = buf; $lexpr } { Ok(v) => v, Err(e) => { crate::span::$reset(out); return pack_fused_err(e); } }; { let $ob = &mut *out; $assign } let _ = $mid;
                match { const $hfused: bool = false; let _ = $hfused; let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend); $hexpr } { Ok((end, count, _, _, _, _)) => { out.count = count; (end as u64) | if IS_RESP { ($pok as u64) << 40 } else { 0 } } Err(e) => { crate::span::$reset(out); pack_fused_err(e) } }
            } };
        (@fn_fused $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident, $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident, |$lbuf:ident, $lfused:ident| $lexpr:expr, |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr) => {
            #[$cfg] #[$tf] #[inline(never)] unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> (u64, u64) { const IS_RESP: bool = $is_resp; let tot = buf.len(); debug_assert!(tot <= MAX_TOTAL);
                let $lpat = match { const $lfused: bool = true; let _ = $lfused; let $lbuf = buf; $lexpr } { Ok(v) => v, Err(e) => { return (pack_fused_err(e), 0); } }; { let $ob = &mut *out; $assign }
                match { const $hfused: bool = true; let _ = $hfused; let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend); $hexpr } { Ok((end, count, crlf, us_idx, sec_mask, sec_ok)) => { let head_bits = pack_fused(0, 0, !IS_RESP && $pok, $mid); if count > 0xffff { return (FUSED_FALLBACK_ERR, 0); } if end == 0 { return (FUSED_FALLBACK_ERR, (1u64 << 63) | ((crlf as u64) << 46) | head_bits | ((count as u64) << 24) | (us_idx as u64)); }
                    let p = (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((count as u64) << 46) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) } | if sec_ok { FUSED_SEC_MASK_BIT } else { 0 }; (p, sec_mask)
                } Err(e) => (pack_fused_err(e), 0) } } };
        (@one $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $entry:ident, $fused:ident, $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident, |$lbuf:ident, $lfused:ident| $lexpr:expr, |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr) => {
            define_tier_pair!(@fn_eager $cfg, $tf, $is_resp, $Head, $reset, $entry, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
            define_tier_pair!(@fn_fused $cfg, $tf, $is_resp, $Head, $reset, $fused, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr); }; }
macro_rules! simd_cfg_dispatch {
        (@arms $($c:meta => $e:expr),* $(,)?) => {{ $(#[$c] { $e })* }};
        (x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr, x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?) => { simd_cfg_dispatch!(@arms
                cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $a5,
                cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))) => $a2,
                cfg(all(target_arch = "x86_64", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $s4,
                cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", all(not(target_feature = "sse4.2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $xn,
                cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $x2,
                cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xs,
                cfg(all(target_arch = "x86", any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $x0,
                cfg(target_arch = "aarch64") => $a64, cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))) => $ot) }; }
macro_rules! dispatch_simd {
    ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
        // SAFETY: each branch verifies CPU feature support and minimum length `$len` before invoking the tier kernel.
        unsafe {
            simd_cfg_dispatch! { x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
            x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 } },
            x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
            x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 }, x86_sse42: if feature_bits() & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 },
            x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
            aarch64: {
                if allow_neon_fast() && $len >= 16 { $ne }
            },
            other: {}, }
        }
    };
}
macro_rules! cfg_tier {
        (avx512 $($i:item)+) => { $(#[cfg(target_arch = "x86_64")] $i)+ };
        (avx2 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ }; (sse42 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ }; (neon $($i:item)+) => { $(#[cfg(target_arch = "aarch64")] $i)+ }; }
macro_rules! def_avx2_fn {
    (@emit $(#[$a:meta])* fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
        $(#[$a])*
        unsafe fn $name $(<$($g)*>)? ($($args)*) -> $ret {
            $($body)*
        }
    };
        (x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => { #[cfg(target_arch = "x86_64")] def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }); };
        (noinline_x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => { #[cfg(target_arch = "x86_64")] def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }); };
        (noinline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => { cfg_tier!(avx2 def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });); };
        (inline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => { cfg_tier!(avx2 def_avx2_fn!(@emit #[inline] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });); };
        (fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => { cfg_tier!(avx2 def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });); }; }
macro_rules! dispatch_avx2 { (@u $call:expr) => {
            // SAFETY: AVX2+BMI1+BMI2 verified at compile time or via `feature_bits()`.
            unsafe { $call } };
        ($call:expr) => { simd_cfg_dispatch! { x86_64_avx512: dispatch_avx2!(@u $call), x86_64_avx2: dispatch_avx2!(@u $call), x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, x86_avx2: dispatch_avx2!(@u $call), x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, x86_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, aarch64: {}, other: {} } }; }
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_avx512 {
    (@u $call:expr) => {
        // SAFETY: AVX-512F/BW/VL (+ AVX2+BMI1+BMI2) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $call),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_64_sse42: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_64_none: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_avx2: {},
            x86_sse42: {},
            x86_none: {},
            aarch64: {},
            other: {}
        }
    };
}
macro_rules! def_sse42_fn {
    (x64 fn $name:ident ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg(target_arch = "x86_64")]
        #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
        #[cfg_attr(target_feature = "sse4.2", inline(always))]
        unsafe fn $name($($args)*) -> $ret {
            $($body)*
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_sse42 { (@u $call:expr) => {
            // SAFETY: SSE4.2 (implying SSSE3) verified at compile time or via `feature_bits()`.
            unsafe { $call } };
        ($call:expr) => { simd_cfg_dispatch! { x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call), x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, x86_avx2: dispatch_sse42!(@u $call), x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, aarch64: {}, other: {} } }; }
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
macro_rules! try_x86_64_sse42 {
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call),
            x86_64_avx2: dispatch_sse42!(@u $call),
            x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { None },
            x86_avx2: None,
            x86_sse42: None,
            x86_none: None,
            aarch64: None,
            other: None
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! try_x86_64_avx2_only {
    ($call:expr) => {
        try_x86_64_avx2_only!($call, None)
    };
    ($call:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: $miss,
            x86_64_avx2: if has_avx512_fast() { $miss } else { dispatch_avx2!(@u $call) },
            x86_64_sse42: if (feature_bits() & (FEAT_AVX512 | FEAT_AVX2)) == FEAT_AVX2 { dispatch_avx2!(@u $call) } else { $miss },
            x86_64_none: if (feature_bits() & (FEAT_AVX512 | FEAT_AVX2)) == FEAT_AVX2 { dispatch_avx2!(@u $call) } else { $miss },
            x86_avx2: $miss,
            x86_sse42: $miss,
            x86_none: $miss,
            aarch64: $miss,
            other: $miss
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_avx2_only {
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: {},
            x86_64_avx2: if !has_avx512_fast() { dispatch_avx2!(@u $call) },
            x86_64_sse42: if (feature_bits() & (FEAT_AVX512 | FEAT_AVX2)) == FEAT_AVX2 { dispatch_avx2!(@u $call) },
            x86_64_none: if (feature_bits() & (FEAT_AVX512 | FEAT_AVX2)) == FEAT_AVX2 { dispatch_avx2!(@u $call) },
            x86_avx2: {},
            x86_sse42: {},
            x86_none: {},
            aarch64: {},
            other: {}
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! try_x86_64_avx2 {
    ($call:expr) => {
        try_x86_64_avx2!($call, None)
    };
    ($call:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx2!(@u $call),
            x86_64_avx2: dispatch_avx2!(@u $call),
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) } else { $miss },
            x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) } else { $miss },
            x86_avx2: $miss,
            x86_sse42: $miss,
            x86_none: $miss,
            aarch64: $miss,
            other: $miss
        }
    };
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn range_tail_shift(width: usize, rem: usize) -> u32 {
    debug_assert!((1..=width).contains(&rem) && width <= 32);
    (width.wrapping_sub(rem) & 31) as u32
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn range_pair_shift(width: usize, rem: usize) -> u32 {
    debug_assert!(rem > width && rem <= width * 2 && rem <= 63);
    (rem.wrapping_sub(width) & 63) as u32
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn shift_range_tail((a, b, c, s): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
    let r = range_tail_shift(width, rem);
    ((a >> r) as u64, (b >> r) as u64, (c >> r) as u64, (s >> r) as u64)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn merge_range_pair((a0, b0, c0, s0): (u32, u32, u32, u32), (a1, b1, c1, s1): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
    let sh = range_pair_shift(width, rem);
    (a0 as u64 | ((a1 as u64) << sh), b0 as u64 | ((b1 as u64) << sh), c0 as u64 | ((c1 as u64) << sh), s0 as u64 | ((s1 as u64) << sh))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn range_ows_span_clean(ows: u64, p0: usize, end: usize) -> bool {
    debug_assert!(p0 <= end && end <= 63);
    let p0_sh = (p0 & 63) as u32;
    let span_sh = (end.saturating_sub(p0) & 63) as u32;
    ((ows >> p0_sh) & ((1u64 << span_sh) - 1)) == 0
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn dec_range_spec_inline(ptr: *const u8, d1: usize, after: usize, n1: usize, n2: usize) -> Option<crate::range::ByteRangeSpec> {
    use crate::range::ByteRangeSpec;
    // SAFETY: caller guarantees `ptr` points at `base >= 6` inside `input`, `d1 >= n1`, and `after >= n2`.
    unsafe {
        if ((n1.wrapping_sub(1)) | (n2.wrapping_sub(1))) < 4 {
            let s = dec_range_u32_tail(ptr.add(d1), n1);
            let e = dec_range_u32_tail(ptr.add(after), n2);
            return (s <= e).then_some(ByteRangeSpec::FromTo(s, e));
        }
        if (n1 | n2) == 0 || n1 > 18 || n2 > 18 {
            return None;
        }
        if n1 == 0 {
            let v = if n2 <= 4 { dec_range_u32_tail(ptr.add(after), n2) } else { dec_range_u64(ptr.add(after), n2) };
            Some(ByteRangeSpec::Suffix(v))
        } else if n2 == 0 {
            let v = if n1 <= 4 { dec_range_u32_tail(ptr.add(d1), n1) } else { dec_range_u64(ptr.add(d1), n1) };
            Some(ByteRangeSpec::From(v))
        } else {
            let (s, e) = (dec_range_u64(ptr.add(d1), n1), dec_range_u64(ptr.add(after), n2));
            (s <= e).then_some(ByteRangeSpec::FromTo(s, e))
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn decode_range_chunk_ows_slow(ptr: *const u8, base: usize, rem: usize, (mut dash, ows, mut sep): (u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize) -> Result<usize, (usize, usize)> {
    let mut pos = 0usize;
    // SAFETY: Caller upholds all preconditions of `decode_range_chunk_inline`.
    unsafe {
        while sep != 0 {
            let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
            dash &= dash.wrapping_sub(1);
            sep &= sep - 1;
            let p0 = (pos + ((!(ows >> (pos & 63))).trailing_zeros() as usize)).min(after);
            if d1 < p0 || d1 >= after || (dash.trailing_zeros() as usize) < after {
                return Err((base + pos, count));
            }
            let mut end = after;
            while end > p0 && ((ows >> ((end - 1) & 63)) & 1) != 0 {
                end -= 1;
            }
            if !range_ows_span_clean(ows, p0, end) {
                return Err((base + pos, count));
            }
            let (n1, n2) = (d1 - p0, end - d1 - 1);
            let Some(spec) = dec_range_spec_inline(ptr, d1, end, n1, n2) else {
                return Err((base + pos, count));
            };
            out_ptr.add(count).write(spec);
            count += 1;
            if sep != 0 {
                let next_pos = (after + 1).min(rem);
                pos = (next_pos + ((!(ows >> (next_pos & 63))).trailing_zeros() as usize)).min(rem);
            }
        }
    }
    Ok(count)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn decode_range_chunk_inline(
    ptr: *const u8, base: usize, rem: usize, (mut dash, comma, ows, vm, mut sep): (u64, u64, u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize,
) -> Result<usize, (usize, usize)> {
    debug_assert!((1..=63).contains(&rem));
    let mut pos = 0usize;
    // SAFETY: Caller guarantees `ptr` points at `base >= 6` inside `input` with at least `rem` valid bytes (`1 <= rem <= 63`),
    // and `out_ptr.add(count..count + sep.count_ones())` is valid for writes.
    unsafe {
        if ((ows & !(comma << 1)) & vm) != 0 {
            return decode_range_chunk_ows_slow(ptr, base, rem, (dash, ows, sep), out_ptr, count);
        }
        while sep != 0 {
            let (d1, after) = (dash.trailing_zeros() as usize, sep.trailing_zeros() as usize);
            dash &= dash.wrapping_sub(1);
            sep &= sep - 1;
            if d1 < pos || d1 >= after || (dash.trailing_zeros() as usize) < after {
                return Err((base + pos, count));
            }
            let (n1, n2) = (d1 - pos, after - d1 - 1);
            let Some(spec) = dec_range_spec_inline(ptr, d1, after, n1, n2) else {
                return Err((base + pos, count));
            };
            out_ptr.add(count).write(spec);
            count += 1;
            if sep != 0 {
                let next_bit = ((after + 1) & 63) as u32;
                pos = after + 1 + (((ows >> next_bit) & 1) as usize);
            }
        }
    }
    Ok(count)
}
#[cfg(target_arch = "x86_64")]
macro_rules! range_classify_vec {
    ($v:expr, $mm:ident, $gt:ident, $add:ident, $eq:ident, $or:ident, $andnot:ident, $s1:ident) => {{
        let (vd, vc, vows) = ($eq($v, $s1(b'-' as i8)), $eq($v, $s1(b',' as i8)), $or($eq($v, $s1(b' ' as i8)), $eq($v, $s1(b'\t' as i8))));
        let vbad = $andnot($or($or(vd, vc), vows), $gt($add($v, $s1(80)), $s1(-119)));
        ($mm(vbad) as u32, $mm(vd) as u32, $mm(vc) as u32, $mm(vows) as u32)
    }};
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load_range_masks_sse2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
    unsafe {
        let m16 = |off: usize| range_classify_vec!(load16_ptr(bptr, off), _mm_movemask_epi8, _mm_cmpgt_epi8, _mm_add_epi8, _mm_cmpeq_epi8, _mm_or_si128, _mm_andnot_si128, _mm_set1_epi8);
        if rem > 16 {
            merge_range_pair(m16(base), m16(base + rem - 16), 16, rem)
        } else {
            shift_range_tail(m16(base + rem - 16), 16, rem)
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn load_range_masks_avx2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    debug_assert!((1..=63).contains(&rem) && base + rem >= 16);
    // SAFETY: Caller verified AVX2 and guarantees `1 <= rem <= 63` and `base + rem >= 16` within `input`.
    unsafe {
        let m32 =
            |off: usize| range_classify_vec!(_mm256_loadu_si256(bptr.add(off).cast()), _mm256_movemask_epi8, _mm256_cmpgt_epi8, _mm256_add_epi8, _mm256_cmpeq_epi8, _mm256_or_si256, _mm256_andnot_si256, _mm256_set1_epi8);
        if rem > 32 {
            merge_range_pair(m32(base), m32(base + rem - 32), 32, rem)
        } else if base + rem >= 32 {
            shift_range_tail(m32(base + rem - 32), 32, rem)
        } else {
            load_range_masks_sse2(bptr, base, rem)
        }
    }
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_byte_ranges_x86_body {
    (@validate_decode $bptr:expr, $base:expr, $rem:expr, $is_last:expr, $masks:expr, $out:expr, $count:expr) => {{
        debug_assert!((1..=63).contains(&$rem));
        let (bad, mut dash, comma, ows) = $masks;
        let (end_bit, vm, sep) = if $is_last {
            ($rem, !0u64, comma | (1u64 << ($rem & 63)))
        } else {
            if comma == 0 {
                return Err(($base, $count));
            }
            let eb = 63 - comma.leading_zeros() as usize;
            (eb, (1u64 << (eb & 63)) - 1, comma)
        };
        let num_ranges = sep.count_ones() as usize;
        dash &= vm;
        if (bad & vm) != 0 || dash.count_ones() as usize != num_ranges || $count + num_ranges > $out.len() {
            return Err(($base, $count));
        }
        let next_count = decode_range_chunk_inline($bptr.add($base), $base, $rem, (dash, comma, ows, vm, sep), $out.as_mut_ptr(), $count)?;
        (end_bit, next_count)
    }};
    (loop $avx2:tt, $input:expr, $out:expr) => {{
        let (input, out) = ($input, $out);
        let (len, mut base, mut count) = (input.len(), 6usize, 0usize);
        if len < 16 {
            return Err((6, 0));
        }
        const MAX_CHUNK: usize = if $avx2 { 63 } else { 32 };
        let bptr = input.as_ptr();
        loop {
            let (rem, is_last) = ((len - base).min(MAX_CHUNK), len - base <= MAX_CHUNK);
            let masks = parse_byte_ranges_x86_body!(@masks $avx2, bptr, base, rem);
            let (end_bit, next_count) = parse_byte_ranges_x86_body!(@validate_decode bptr, base, rem, is_last, masks, out, count);
            count = next_count;
            if is_last {
                return Ok(count);
            }
            base += end_bit + 1;
            while base < len && (input[base] == b' ' || input[base] == b'\t') {
                base += 1;
            }
            if base >= len {
                return Err((len, count));
            }
        }
    }};
    (single $avx2:tt, $input:expr, $out:expr) => {{
        let (input, out) = ($input, $out);
        let len = input.len();
        debug_assert!((16..=38).contains(&len));
        let rem = len - 6;
        let bptr = input.as_ptr();
        let masks = if $avx2 && len >= 32 {
            shift_range_tail(
                range_classify_vec!(_mm256_loadu_si256(bptr.add(len - 32).cast()), _mm256_movemask_epi8, _mm256_cmpgt_epi8, _mm256_add_epi8, _mm256_cmpeq_epi8, _mm256_or_si256, _mm256_andnot_si256, _mm256_set1_epi8),
                32,
                rem,
            )
        } else if $avx2 && rem > 16 {
            let v = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(load16_ptr(bptr, 6)), load16_ptr(bptr, len - 16));
            let (b, d, c, s) = range_classify_vec!(v, _mm256_movemask_epi8, _mm256_cmpgt_epi8, _mm256_add_epi8, _mm256_cmpeq_epi8, _mm256_or_si256, _mm256_andnot_si256, _mm256_set1_epi8);
            let sh = rem - 16;
            (
                ((b & 0xffff) as u64) | (((b >> 16) as u64) << sh),
                ((d & 0xffff) as u64) | (((d >> 16) as u64) << sh),
                ((c & 0xffff) as u64) | (((c >> 16) as u64) << sh),
                ((s & 0xffff) as u64) | (((s >> 16) as u64) << sh),
            )
        } else {
            load_range_masks_sse2(bptr, 6, rem)
        };
        let (_, count) = parse_byte_ranges_x86_body!(@validate_decode bptr, 6, rem, true, masks, out, 0);
        Ok(count)
    }};
    (@masks true, $bptr:expr, $base:expr, $rem:expr) => {
        load_range_masks_avx2($bptr, $base, $rem)
    };
    (@masks false, $bptr:expr, $base:expr, $rem:expr) => {
        load_range_masks_sse2($bptr, $base, $rem)
    };
}
def_avx2_fn!(noinline_x64 fn parse_byte_ranges_avx2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `len >= 16` and bounds on all loads/writes.
    unsafe { parse_byte_ranges_x86_body!(loop true, input, out) }
});
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(never)]
fn parse_byte_ranges_sse2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; length/bounds checks in macro body keep all loads in bounds.
    unsafe { parse_byte_ranges_x86_body!(loop false, input, out) }
}
def_avx2_fn!(x64 fn parse_byte_ranges_avx2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `16 <= len <= 38` and bounds on all loads/writes.
    unsafe { parse_byte_ranges_x86_body!(single true, input, out) }
});
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(always)]
fn parse_byte_ranges_sse2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; macro enforces `16 <= len <= 38`, so `10 <= rem <= 32` and all 16-byte loads are in-bounds.
    unsafe { parse_byte_ranges_x86_body!(single false, input, out) }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_byte_ranges_fast_x86(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    if !allow_sse2_fast() || input.len() < 16 {
        return Err((6, 0));
    }
    if input.len() <= 38 {
        return try_x86_64_avx2!(parse_byte_ranges_avx2_single(input, out), parse_byte_ranges_sse2_single(input, out));
    }
    try_x86_64_avx2!(parse_byte_ranges_avx2(input, out), parse_byte_ranges_sse2(input, out))
}
def_sse42_fn!(x64 fn path_scan_fused_ssse3(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> Result<PathScan, usize> {
    // SAFETY: caller verified SSE4.2/SSSE3; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and each `c` is 16 bytes.
    unsafe {
        let (v_off, v_lim, lo_t, hi_t, m0f, z) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8), _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128());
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
    }
    Err(pos)
});
#[inline]
fn path_scan_inner<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    #[cfg(target_arch = "x86_64")]
    let mut pos = pos;
    #[cfg(target_arch = "x86_64")]
    let total = buf.len();
    #[cfg(target_arch = "x86_64")]
    if total.saturating_sub(pos) >= 16 {
        if FUSED {
            dispatch_sse42!(match path_scan_fused_ssse3(buf, pos, path_ok) {
                Ok(r) => return r,
                Err(np) => pos = np,
            });
        }
        if allow_sse2_fast() && total.saturating_sub(pos) >= 16 {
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
                        if FUSED && *path_ok && o > 0 {
                            *path_ok = c[..o].iter().all(|&b| (b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_');
                        }
                        return PathScan::Space(pos + o);
                    }
                    if FUSED && *path_ok {
                        *path_ok = (marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(c, 0)) | marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(c, 8))) == 0;
                    }
                    pos += 16;
                }
            }
        }
    }
    path_scan_swar_tail::<FUSED>(buf, pos, path_ok)
}
#[inline(always)]
pub(crate) fn path_scan_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    path_scan_inner::<true>(buf, pos, path_ok)
}
def_avx2_fn!(x64 fn scan_reason_fast_avx2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: caller verified AVX2 and `rs + 32 <= buf.len()`.
    let m = unsafe { _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8(33), _mm256_add_epi8(_mm256_loadu_si256(buf.as_ptr().add(rs).cast()), _mm256_set1_epi8(1)))) as u32 };
    if m != 0 {
        let at = rs + m.trailing_zeros() as usize;
        if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
            return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
        }
    }
    None
});
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn scan_reason_fast_sse2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    if allow_sse2_fast() && rs + 16 <= buf.len() {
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
pub(crate) fn scan_reason_fast_baseline(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    {
        scan_reason_fast_sse2(buf, rs)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (buf, rs);
        None
    }
}
#[inline(always)]
unsafe fn scan_reason_fast_tier<const ASSUME_AVX2: bool>(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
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
def_avx2_fn!(fn path_scan_avx2_32[const FUSED: bool](buf: &[u8], mut pos: usize, path_ok: &mut bool) -> PathScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    // SAFETY: caller verified AVX2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and loop checks `pos + 32 <= total`.
    unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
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
                if buf[pos + o] != b' ' {
                    return PathScan::Invalid;
                }
                if FUSED && *path_ok && o > 0 {
                    *path_ok = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8(lo_t, d), _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(d, 4), m0f))), z)) as u32) & ((1u32 << o) - 1)) == 0;
                }
                return PathScan::Space(pos + o);
            }
            if FUSED && *path_ok {
                *path_ok = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8(lo_t, d), _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(d, 4), m0f))), z)) == 0;
            }
            pos += 32;
        }
    }
    if FUSED { path_scan_fused(buf, pos, path_ok) } else { path_scan(buf, pos) }
});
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
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
const FEAT_SSE42: u8 = 1;
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
const FEAT_AVX2: u8 = 2;
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
const FEAT_AVX512: u8 = 4;
#[cfg(feature = "simd-tier-override")]
static SIMD_TIER_CAP: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0xFF);
#[cfg(feature = "simd-tier-override")]
#[inline]
pub(crate) fn set_simd_tier_cap(mask: u8) -> u8 {
    SIMD_TIER_CAP.swap(mask, core::sync::atomic::Ordering::Relaxed)
}
#[cfg(target_arch = "aarch64")]
const FEAT_NEON: u8 = 1;
#[cfg(target_arch = "aarch64")]
const FEAT_SVE2: u8 = 2;
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn aarch64_feature_bits() -> u8 {
    #[cfg(all(not(miri), feature = "std"))]
    let raw = u8::from(std::arch::is_aarch64_feature_detected!("neon")) | (u8::from(std::arch::is_aarch64_feature_detected!("sve2")) << 1);
    #[cfg(all(not(miri), not(feature = "std")))]
    let raw = FEAT_NEON | if cfg!(target_feature = "sve2") { FEAT_SVE2 } else { 0 };
    #[cfg(miri)]
    let raw = 0u8;
    #[cfg(feature = "simd-tier-override")]
    {
        raw & SIMD_TIER_CAP.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        raw
    }
}
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn allow_neon_fast() -> bool {
    (aarch64_feature_bits() & FEAT_NEON) != 0
}
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
const FEAT_INIT: u8 = 1 << 7;
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
static CACHED_FEATURES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
#[cold]
#[inline(never)]
fn init_feature_bits() -> u8 {
    let b = compute_feature_bits() | FEAT_INIT;
    CACHED_FEATURES.store(b, core::sync::atomic::Ordering::Relaxed);
    b
}
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
#[inline(always)]
fn feature_bits() -> u8 {
    use core::sync::atomic::Ordering::Relaxed;
    let v = CACHED_FEATURES.load(Relaxed);
    let raw = (if v != 0 { v } else { init_feature_bits() }) & !FEAT_INIT;
    #[cfg(feature = "simd-tier-override")]
    {
        raw & SIMD_TIER_CAP.load(Relaxed)
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        raw
    }
}
#[cfg(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))))]
#[inline(always)]
fn has_avx512_fast() -> bool {
    #[cfg(feature = "simd-tier-override")]
    {
        (feature_bits() & FEAT_AVX512) != 0
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        let v = CACHED_FEATURES.load(core::sync::atomic::Ordering::Relaxed);
        if (v & (FEAT_INIT | FEAT_AVX512)) == FEAT_INIT {
            return false;
        }
        let bits = if v != 0 { v } else { init_feature_bits() };
        (bits & FEAT_AVX512) != 0
    }
}
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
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
macro_rules! define_dispatch { (@call $f:expr, $buf:ident, ($($arg:ident),*)) => {
            // SAFETY: caller verified target feature (or scalar fallback) before invoking `$f`.
            unsafe { ($f)($buf $(, $arg)*) } }; (fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty { $a512:expr, $a2:expr, $s42:expr, $neon:expr, $sc:expr $(,)? }) => {
            #[inline(always)] pub(crate) fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret { simd_cfg_dispatch! {
                x86_64_avx512: define_dispatch!(@call $a512, buf, ($($arg),*)), x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { define_dispatch!(@call $a512, buf, ($($arg),*)) } else { define_dispatch!(@call $a2, buf, ($($arg),*)) },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@call $a512, buf, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@call $a2, buf, ($($arg),*)) } else { define_dispatch!(@call $s42, buf, ($($arg),*)) } },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@call $a512, buf, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@call $a2, buf, ($($arg),*)) } else if f & FEAT_SSE42 != 0 { define_dispatch!(@call $s42, buf, ($($arg),*)) } else { define_dispatch!(@call $sc, buf, ($($arg),*)) } },
                x86_avx2: define_dispatch!(@call $a2, buf, ($($arg),*)), x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { define_dispatch!(@call $a2, buf, ($($arg),*)) } else { define_dispatch!(@call $s42, buf, ($($arg),*)) },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 { define_dispatch!(@call $a2, buf, ($($arg),*)) } else if f & FEAT_SSE42 != 0 { define_dispatch!(@call $s42, buf, ($($arg),*)) } else { define_dispatch!(@call $sc, buf, ($($arg),*)) } },
                aarch64: {
                    if allow_neon_fast() {
                        define_dispatch!(@call $neon, buf, ($($arg),*))
                    } else {
                        define_dispatch!(@call $sc, buf, ($($arg),*))
                    }
                },
                other: define_dispatch!(@call $sc, buf, ($($arg),*)), } } }; }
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
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn host_valid_fast_neon(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    // SAFETY: NEON is enabled; `buf.len() >= 16` and `off + len <= buf.len()`.
    let (bh, mut dm): (u32, u32) = unsafe {
        let ptr = buf.as_ptr();
        let (v20, va, v25, v0, v9, vdash, vdot) = (vdupq_n_u8(0x20), vdupq_n_u8(b'a'), vdupq_n_u8(25), vdupq_n_u8(b'0'), vdupq_n_u8(9), vdupq_n_u8(b'-'), vdupq_n_u8(b'.'));
        let scan16 = |at: usize| -> (u32, u32) {
            let d = vld1q_u8(ptr.add(at));
            let is_a = vcleq_u8(vsubq_u8(vorrq_u8(d, v20), va), v25);
            let is_d = vcleq_u8(vsubq_u8(d, v0), v9);
            let is_dot = vceqq_u8(d, vdot);
            let ok = vorrq_u8(vorrq_u8(is_a, is_d), vorrq_u8(vceqq_u8(d, vdash), is_dot));
            (neon_mask_nonzero(vmvnq_u8(ok)) as u32, neon_mask_nonzero(is_dot) as u32)
        };
        if len <= 16 {
            if off + len >= 16 {
                let ((b, d), sh) = (scan16(off + len - 16), 16 - len);
                (b >> sh, d >> sh)
            } else {
                let ((b, d), m) = (scan16(0), (1u32 << len) - 1);
                ((b >> off) & m, (d >> off) & m)
            }
        } else {
            let ((b0, d0), (b1, d1), sh) = (scan16(off), scan16(off + len - 16), len - 16);
            (b0 | (b1 << sh), d0 | (d1 << sh))
        }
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
    let last_ls = (32 - dm.leading_zeros()) as usize;
    !buf[off + last_ls].is_ascii_digit()
}
#[inline(always)]
pub(crate) fn host_valid_fast(buf: &[u8], hs: Span) -> bool {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && host_valid_fast_sse2(buf, hs) {
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        if unsafe { host_valid_fast_neon(buf, hs) } {
            return true;
        }
    }
    host_valid_cold(buf, hs)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    let (bh, mut dm): (u32, u32) = {
        #[cfg(all(target_feature = "avx2", not(feature = "simd-tier-override")))]
        let avx2_hit = if buf.len() >= 32 {
            // SAFETY: AVX2 is enabled at compile time and `buf.len() >= 32`, `off + len <= buf.len()`.
            unsafe {
                let (at, sh) = if off + len >= 32 { (off + len - 32, 32 - len) } else { (0, off) };
                let hd = _mm256_loadu_si256(buf.as_ptr().add(at).cast());
                let (bad_a, bad_n) = (
                    _mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_or_si256(hd, _mm256_set1_epi8(0x20)), _mm256_set1_epi8(31)), _mm256_set1_epi8(-103)),
                    _mm256_or_si256(_mm256_cmpgt_epi8(_mm256_add_epi8(hd, _mm256_set1_epi8(83)), _mm256_set1_epi8(-116)), _mm256_cmpeq_epi8(hd, _mm256_set1_epi8(b'/' as i8))),
                );
                let (b, d) = (_mm256_movemask_epi8(_mm256_and_si256(bad_a, bad_n)) as u32, _mm256_movemask_epi8(_mm256_cmpeq_epi8(hd, _mm256_set1_epi8(b'.' as i8))) as u32);
                Some(if off + len >= 32 {
                    (b >> sh, d >> sh)
                } else {
                    let m = if len == 32 { u32::MAX } else { (1u32 << len) - 1 };
                    ((b >> sh) & m, (d >> sh) & m)
                })
            }
        } else {
            None
        };
        #[cfg(not(all(target_feature = "avx2", not(feature = "simd-tier-override"))))]
        let avx2_hit: Option<(u32, u32)> = None;
        if let Some(pair) = avx2_hit {
            pair
        } else if len <= 16 {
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
        }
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
    !buf[off + last_off].is_ascii_digit() || (!had_tdot && rlen <= 15 && dm.count_ones() == 3 && buf[off].is_ascii_digit() && fast_ipv4_inline(&buf[off..off + rlen]))
}
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn parse_short_headers_loop<'b, const SECURE: bool, const IS_REQ: bool, const MASK_BASE: usize, H: HeaderOut<'b>>(
    buf: &'b [u8], headers: &mut [MaybeUninit<H>], mut pos: usize, val_mask: u64, name_mask: u64,
) -> Result<(usize, usize, u64, bool), (usize, usize)> {
    // SAFETY: `hptr.add(headers.len())` is one-past-the-end; all unaligned loads/reads are bounds-checked below.
    unsafe {
        let (total, ptr, hptr) = (buf.len(), buf.as_ptr(), headers.as_mut_ptr().cast::<H>());
        let (mut hcur, hend, mut host_packed, mut has_sec) = (hptr, hptr.add(headers.len()), 0u64, false);
        macro_rules! fail {
            () => {
                return Err((pos, hcur.offset_from(hptr) as usize));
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
                } else {
                    let slm: u32 = if IS_REQ { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ as u32 } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP as u32 };
                    if k < 18 && ((slm >> k) & 1) != 0 && marbhttp_header_secure::_swar::maybe_security_header_first(k, *ptr.add(pos)) {
                        if k == 10 || k == 14 {
                            has_sec = true;
                        } else {
                            fail!();
                        }
                    }
                }
            }
            H::write_at(hcur, ptr, pos, cp, vstart, eol_pos);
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
#[inline]
unsafe fn scan_request_line_short<const SECURE: bool>(buf: &[u8], mlen: usize) -> Option<(usize, u64)> {
    // SAFETY: `16 <= total <= 80`, `mlen` is `3..=7`, SSE2 baseline on x86_64, all unaligned loads are bounds-checked below.
    unsafe {
        let (total, ptr, ps) = (buf.len(), buf.as_ptr(), mlen + 1);
        let pw0 = core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le();
        let pstop0 = path_stop_mask(pw0);
        let pe = if pstop0 != 0 {
            ps + ((pstop0.trailing_zeros() as usize) >> 3)
        } else {
            let limit = total - 11;
            let mut p = ps + 8;
            loop {
                if p >= limit {
                    return None;
                }
                let pstop = path_stop_mask(core::ptr::read_unaligned(ptr.add(p) as *const u64).to_le());
                if pstop != 0 {
                    break p + ((pstop.trailing_zeros() as usize) >> 3);
                }
                p += 8;
            }
        };
        let plen = pe - ps;
        if plen == 0 || pe + 11 >= total {
            return None;
        }
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
            return None;
        }
        if SECURE {
            if (pw0 as u8) != b'/' {
                return None;
            }
            if plen > 1 {
                if ((pw0 >> 8) as u8) == b'/' {
                    return None;
                }
                if plen <= 8 {
                    let mask = !0u64 >> ((8 - plen) << 3);
                    let w = (pw0 & mask) | (0x6161_6161_6161_6161 & !mask);
                    const H80: u64 = 0x8080_8080_8080_8080;
                    let a = w | 0x2020_2020_2020_2020;
                    let bad_a = !((a | H80) - 0x6161_6161_6161_6161) | (a + 0x0505_0505_0505_0505);
                    let bad_n = !((w | H80) - 0x2d2d_2d2d_2d2d_2d2d) | (w + 0x4646_4646_4646_4646);
                    if (bad_a & bad_n & H80) != 0 && !marbhttp_header_secure::uri::_origin_target_fast(buf, ps, plen) {
                        return None;
                    }
                } else if plen <= 16 && ps + 16 <= total {
                    let pd = _mm_loadu_si128(ptr.add(ps) as *const __m128i);
                    let (bad_a, bad_n) =
                        (_mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(pd, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103)), _mm_cmpgt_epi8(_mm_add_epi8(pd, _mm_set1_epi8(83)), _mm_set1_epi8(-116)));
                    if (_mm_movemask_epi8(_mm_and_si128(bad_a, bad_n)) as u32 & ((1u32 << plen) - 1)) != 0 && !marbhttp_header_secure::uri::_origin_target_fast(buf, ps, plen) {
                        return None;
                    }
                } else if !marbhttp_header_secure::uri::_origin_target_fast(buf, ps, plen) {
                    return None;
                }
            }
        }
        let meta = ((plen as u64) << 8) | ((((w4 >> 8) & 1) as u64) << 16) | ((mlen as u64) << 17);
        Some((pe + 11, meta))
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_request_short_body<'b, const SECURE: bool, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>], hstart: usize, meta: u64, val_mask: u64, name_mask: u64) -> (u64, u64) {
    // SAFETY: `16 <= buf.len() <= 80`, `16 <= hstart < buf.len()`, SSE2 baseline on x86_64.
    unsafe {
        let ptr = buf.as_ptr();
        match parse_short_headers_loop::<SECURE, true, 16, H>(buf, headers, hstart, val_mask, name_mask) {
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
            Err((pos, cnt)) => (SHORT_PARTIAL_BIT | (pos as u64) | meta | ((cnt as u64) << 24), 0),
        }
    }
}
def_avx2_fn!(x64 fn short_masks_from_avx2(ptr: *const u8, total: usize, base: usize) -> (u64, u64) {
    // SAFETY: caller guarantees `32 <= total <= base + 64` and `ptr` is valid for `total` bytes.
    unsafe {
        avx2_init_sc!(sc, TCHAR_A_NO_US.as_ptr());
        macro_rules! masks32 { ($off:expr) => {{ let d = _mm256_loadu_si256(ptr.add($off) as *const __m256i); (simd_block_scanner!(@val_mask avx2, sc, d), simd_block_scanner!(@name_mask avx2, sc, d)) }}; }
        if total > base + 32 { let ((v0, n0), (v1, n1), sh) = (masks32!(base), masks32!(total - 32), base + 64 - total); ((v0 as u64) | (((v1 >> sh) as u64) << 32), (n0 as u64) | (((n1 >> sh) as u64) << 32)) } else { let ((v0, n0), sh) = (masks32!(total - 32), base + 32 - total); ((v0 >> sh) as u64, (n0 >> sh) as u64) }
    }
});
def_avx2_fn!(x64 fn parse_request_short_avx2['b, const SECURE: bool, H: HeaderOut<'b>](buf: &'b [u8], headers: &mut [MaybeUninit<H>], hstart: usize, meta: u64) -> (u64, u64) {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `32 <= buf.len() <= 80`.
    unsafe {
        let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 16);
        parse_request_short_body::<SECURE, H>(buf, headers, hstart, meta, vm, nm)
    }
});
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn parse_request_short_sse2<'b, const SECURE: bool, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>], hstart: usize, meta: u64) -> (u64, u64) {
    // SAFETY: SSE2 baseline on x86_64 and `16 <= buf.len() <= 64`.
    unsafe {
        let (vm, nm) = short_masks_from(buf.as_ptr(), buf.len(), 16);
        parse_request_short_body::<SECURE, H>(buf, headers, hstart, meta, vm, nm)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn allow_sse2_fast() -> bool {
    #[cfg(feature = "simd-tier-override")]
    {
        (feature_bits() & FEAT_SSE42) != 0
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        true
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn parse_request_short_fast_into<'b, const SECURE: bool, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> (u64, u64) {
    if !allow_sse2_fast() {
        return (0, 0);
    }
    let len = buf.len();
    if !(16..=80).contains(&len) {
        return (0, 0);
    }
    let w8 = read_le_u64(buf, 0);
    let mlen = if (w8 as u32) == u32::from_le_bytes(*b"GET ") {
        3
    } else {
        let Some((mlen, _, tag)) = crate::span::match_known_method_u64(w8) else {
            return (0, 0);
        };
        if tag == HeadMeta::METHOD_CONNECT {
            return (0, 0);
        }
        mlen
    };
    // SAFETY: `16 <= buf.len() <= 80`, `mlen` is `3..=7`, and SSE2 is baseline on x86_64.
    let Some((hstart, meta)) = (unsafe { scan_request_line_short::<SECURE>(buf, mlen) }) else {
        return (0, 0);
    };
    if len < 32 {
        return parse_request_short_sse2::<SECURE, H>(buf, headers, hstart, meta);
    }
    if len >= 32 {
        dispatch_avx2!(return parse_request_short_avx2::<SECURE, H>(buf, headers, hstart, meta));
    }
    if len <= 64 {
        return parse_request_short_sse2::<SECURE, H>(buf, headers, hstart, meta);
    }
    (0, 0)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_request_short_fast<const SECURE: bool>(buf: &[u8], headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (r, hp) = parse_request_short_fast_into::<SECURE, Header>(buf, headers.buf);
    if (r & (SHORT_OK_BIT | SHORT_PARTIAL_BIT)) != 0 {
        let cnt = ((r >> 24) & 0xff) as usize;
        headers.set_init(cnt);
    }
    (r, hp)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_response_short_body_base<'b, const SECURE: bool, const MASK_BASE: usize, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>], val_mask: u64, name_mask: u64) -> u64 {
    // SAFETY: `16 <= total <= MASK_BASE + 64`, all loads bounds-checked below.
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
        let (roff, rlen, pos) = if MASK_BASE == 16 {
            if b12 != b' ' || core::ptr::read_unaligned(ptr.add(13) as *const u32).to_le() != u32::from_le_bytes(*b"OK\r\n") {
                return 0;
            }
            (13u64, 2u64, 17usize)
        } else if b12 == b' ' {
            let m = val_mask >> 1;
            if m == 0 {
                return 0;
            }
            let eol = 13 + m.trailing_zeros() as usize;
            if eol + 4 > total || core::ptr::read_unaligned(ptr.add(eol) as *const u16).to_le() != u16::from_le_bytes(*b"\r\n") {
                return 0;
            }
            (13u64, (eol - 13) as u64, eol + 2)
        } else if !SECURE && crlf12 == u16::from_le_bytes(*b"\r\n") {
            (12u64, 0u64, 14)
        } else {
            return 0;
        };
        match parse_short_headers_loop::<SECURE, false, MASK_BASE, H>(buf, headers, pos, val_mask, name_mask) {
            Ok((end, cnt, _, has_sec)) => SHORT_OK_BIT | (end as u64) | ((cnt as u64) << 8) | ((code as u64) << 16) | (ver << 26) | (roff << 27) | (rlen << 34) | ((has_sec as u64) << 41),
            Err((bail_pos, cnt)) => SHORT_PARTIAL_BIT | (bail_pos as u64) | ((cnt as u64) << 8) | ((code as u64) << 16) | (ver << 26) | (roff << 27) | (rlen << 34),
        }
    }
}
def_avx2_fn!(x64 fn parse_response_short_avx2['b, const SECURE: bool, H: HeaderOut<'b>](buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> u64 {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `32 <= buf.len() <= 80`.
    unsafe {
        if buf.len() > 76 {
            let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 16);
            parse_response_short_body_base::<SECURE, 16, H>(buf, headers, vm, nm)
        } else {
            let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 12);
            parse_response_short_body_base::<SECURE, 12, H>(buf, headers, vm, nm)
        }
    }
});
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn parse_response_short_sse2<'b, const SECURE: bool, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> u64 {
    // SAFETY: SSE2 baseline on x86_64 and `16 <= buf.len() <= 80`.
    unsafe {
        if buf.len() > 76 {
            let (vm, nm) = short_masks_from(buf.as_ptr(), buf.len(), 16);
            parse_response_short_body_base::<SECURE, 16, H>(buf, headers, vm, nm)
        } else {
            let (vm, nm) = short_masks_from(buf.as_ptr(), buf.len(), 12);
            parse_response_short_body_base::<SECURE, 12, H>(buf, headers, vm, nm)
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn parse_response_short_fast_into<'b, const SECURE: bool, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> u64 {
    if !allow_sse2_fast() || !(16..=80).contains(&buf.len()) || ((read_le_u64(buf, 0) ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 {
        return 0;
    }
    if buf.len() >= 32 {
        dispatch_avx2!(return parse_response_short_avx2::<SECURE, H>(buf, headers));
    }
    parse_response_short_sse2::<SECURE, H>(buf, headers)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn parse_response_short_fast<const SECURE: bool>(buf: &[u8], headers: &mut InitBuf<'_, Header>) -> u64 {
    let r = parse_response_short_fast_into::<SECURE, Header>(buf, headers.buf);
    if (r & (SHORT_OK_BIT | SHORT_PARTIAL_BIT)) != 0 {
        let cnt = ((r >> 8) & 0xff) as usize;
        headers.set_init(cnt);
    }
    r
}
#[inline(always)]
fn hdr_ptrs(headers: &mut [MaybeUninit<Header>]) -> (*mut Header, *mut Header) {
    let p = headers.as_mut_ptr().cast::<Header>();
    // SAFETY: `p.add(headers.len())` is one-past-the-end of `headers`.
    (p, unsafe { p.add(headers.len()) })
}
define_dispatch! { fn dispatch_parse_simd_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> u64 { parse_request_tight, parse_request_avx2, parse_request_sse42, parse_request_neon, scalar_parse_request } }
#[inline(always)]
pub(crate) fn dispatch_parse_simd(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers.buf);
    let res = unpack_parse_res(dispatch_parse_simd_raw(buf, out, hs, he));
    if res.is_ok() {
        headers.set_init(out.count);
    }
    res
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cold]
#[inline(never)]
fn parse_request_native_fallback<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
    let (prev, mut h) = (o.count.min(N), RequestHead::default());
    let cap = if b.len() > MAX_TOTAL { &b[..MAX_TOTAL] } else { b };
    let r = dispatch_parse_simd(cap, &mut h, &mut InitBuf::from_slice(&mut o.headers)).map_err(|e| {
        crate::span::reset_request_head(&mut h);
        if e == Error::Incomplete && b.len() > MAX_TOTAL {
            Error::Invalid
        } else {
            e
        }
    });
    (o.count, o.method, o.path, o.version) = (h.count, h.method, h.path, h.version);
    if h.count < prev {
        crate::span::clear_headers_tail(&mut o.headers[h.count..prev]);
    }
    r
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
fn finish_native_req<const N: usize>(o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
    let ps = mlen + 1;
    (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
    if cnt < prev {
        crate::span::clear_headers_tail(&mut o.headers[cnt..prev]);
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
fn finish_native_resp<const N: usize>(o: &mut crate::span::ResponseN<N>, ver: u8, code: u16, reason: Span, prev: usize, cnt: usize) {
    (o.version, o.code, o.reason, o.count) = (ver, code, reason, cnt);
    if cnt < prev {
        crate::span::clear_headers_tail(&mut o.headers[cnt..prev]);
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cold]
#[inline(never)]
fn parse_response_native_fallback<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Result<usize, Error> {
    let (prev, mut h) = (o.count.min(N), ResponseHead::default());
    let cap = if b.len() > MAX_TOTAL { &b[..MAX_TOTAL] } else { b };
    let r = dispatch_parse_response_simd(cap, &mut h, &mut InitBuf::from_slice(&mut o.headers)).map_err(|e| {
        crate::span::reset_response_head(&mut h);
        if e == Error::Incomplete && b.len() > MAX_TOTAL {
            Error::Invalid
        } else {
            e
        }
    });
    (o.count, o.version, o.code, o.reason) = (h.count, h.version, h.code, h.reason);
    if h.count < prev {
        crate::span::clear_headers_tail(&mut o.headers[h.count..prev]);
    }
    r
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cold]
#[inline(never)]
unsafe fn parse_req_method_slow(ptr: *const u8, w0: u32) -> Option<usize> {
    // SAFETY: Caller guarantees `total >= 32`.
    unsafe {
        if w0 == u32::from_le_bytes(*b"PUT ") {
            Some(3)
        } else if (w0 == u32::from_le_bytes(*b"POST") || w0 == u32::from_le_bytes(*b"HEAD")) && *ptr.add(4) == b' ' {
            Some(4)
        } else {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") {
                Some(5)
            } else if (w8 & 0x00FF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") {
                Some(6)
            } else if w8 == u64::from_le_bytes(*b"OPTIONS ") {
                Some(7)
            } else {
                None
            }
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn parse_req_line_native_avx2(ptr: *const u8, total: usize) -> Option<(usize, usize, u8)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
    unsafe {
        let w0 = core::ptr::read_unaligned(ptr as *const u32).to_le();
        let mlen = if w0 == u32::from_le_bytes(*b"GET ") { 3usize } else { parse_req_method_slow(ptr, w0)? };
        let ps = mlen + 1;
        let pstop = path_stop_mask(core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le());
        let pe = if pstop != 0 {
            let at = ps + ((pstop.trailing_zeros() as usize) >> 3);
            if at == ps {
                return None;
            }
            at
        } else {
            let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
            let mut q = ps + 8;
            loop {
                if q + 32 > total {
                    return None;
                }
                let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(q).cast()), v_off), v_lim)) as u32;
                if sm != 0 {
                    break q + sm.trailing_zeros() as usize;
                }
                q += 32;
            }
        };
        if pe + 11 >= total {
            return None;
        }
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
            return None;
        }
        Some((mlen, pe, ((w4 >> 8) & 1) as u8))
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn parse_resp_line_native_avx2(ptr: *const u8, total: usize) -> Option<(u8, u16, Span, usize)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
    unsafe {
        let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
        if ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) != 0 || *ptr.add(8) != b' ' {
            return None;
        }
        let ver = ((w8 >> 56) & 1) as u8;
        let (d0, d1, d2) = ((*ptr.add(9)).wrapping_sub(b'0'), (*ptr.add(10)).wrapping_sub(b'0'), (*ptr.add(11)).wrapping_sub(b'0'));
        if d0 > 9 || d1 > 9 || d2 > 9 || *ptr.add(12) != b' ' {
            return None;
        }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        if core::ptr::read_unaligned(ptr.add(13) as *const u32).to_le() == u32::from_le_bytes(*b"OK\r\n") {
            return Some((ver, code, Span { off: 13, len: 2 }, 17));
        }
        let d16 = _mm_loadu_si128(ptr.add(13).cast());
        let bad = _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d16, _mm_set1_epi8(96)), _mm_set1_epi8(-34))) as u32;
        if bad != 0 {
            let rlen = bad.trailing_zeros() as usize;
            let eol = 13 + rlen;
            if eol + 2 < total && core::ptr::read_unaligned(ptr.add(eol) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                return Some((ver, code, Span { off: 13, len: rlen as u32 }, eol + 2));
            }
        }
        None
    }
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_mask_256 {
    ($d:expr, $v1:expr, $v33:expr) => {
        _mm256_movemask_epi8(_mm256_cmpgt_epi8($v33, _mm256_add_epi8($d, $v1))) as u32
    };
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn hdr_tail_window(total: usize, pos: usize) -> (usize, u32) {
    debug_assert!(total >= 16 && pos < total);
    let shift = (pos + 16).saturating_sub(total);
    (pos - shift, (shift & 15) as u32)
}
#[cfg(target_arch = "x86_64")]
enum Avx2CtlTailPlan {
    Full64 { lo: usize, hi: usize },
    Tail32 { off: usize, rshift: u32 },
    Overlap64 { lo: usize, hi: usize, lshift: u32 },
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn avx2_ctl_tail_plan(total: usize, chunk_base: usize) -> Avx2CtlTailPlan {
    debug_assert!(total >= 32 && chunk_base < total);
    let rem = total - chunk_base;
    if rem >= 64 {
        Avx2CtlTailPlan::Full64 { lo: chunk_base, hi: chunk_base + 32 }
    } else if rem <= 32 {
        Avx2CtlTailPlan::Tail32 { off: total - 32, rshift: ((32 - rem) & 31) as u32 }
    } else {
        Avx2CtlTailPlan::Overlap64 { lo: chunk_base, hi: total - 32, lshift: ((rem - 32) & 31) as u32 }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn finish_hdr_fast<const CHECK_EOL: bool>(ptr: *const u8, ls: usize, at: usize, nlen: usize, dst: *mut Header) -> bool {
    let cp = ls + nlen;
    let vs = cp + 2;
    if vs >= at {
        return false;
    }
    // SAFETY: Caller guarantees `ls < at` and `at + 2 <= total`, and `dst` is valid for writing a `Header`.
    // Because `vs = cp + 2 < at`, we have `cp + 4 < at + 2 <= total`, `at - 1 >= vs > ls`, and `at + 2 <= total`,
    // so the unaligned 4-byte read at `cp`, 2-byte read at `at`, and byte read at `at - 1` are all in bounds.
    unsafe {
        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
        if ((w & 0xffff) != u16::from_le_bytes(*b": ") as u32) | (((w >> 16) as u8) == b' ') | (*ptr.add(at - 1) == b' ') || (CHECK_EOL && read_unaligned_ptr::<u16>(ptr, at).to_le() != u16::from_le_bytes(*b"\r\n")) {
            return false;
        }
        write_header_len(dst, ls, nlen, vs, at - vs);
    }
    true
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn alnum_dash_mask_16(d: __m128i) -> u32 {
    // SAFETY: Caller guarantees SSE2 (baseline on x86_64).
    unsafe {
        let na = _mm_cmpgt_epi8(_mm_add_epi8(_mm_or_si128(d, _mm_set1_epi8(0x20)), _mm_set1_epi8(31)), _mm_set1_epi8(-103));
        let nd = _mm_cmpgt_epi8(_mm_add_epi8(d, _mm_set1_epi8(80)), _mm_set1_epi8(-119));
        _mm_movemask_epi8(_mm_and_si128(_mm_andnot_si128(_mm_cmpeq_epi8(d, _mm_set1_epi8(b'-' as i8)), na), nd)) as u32
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn alnum_dash_mask_256(d: __m256i) -> u32 {
    // SAFETY: Caller guarantees AVX2.
    unsafe {
        let na = _mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_or_si256(d, _mm256_set1_epi8(0x20)), _mm256_set1_epi8(31)), _mm256_set1_epi8(-103));
        let nd = _mm256_cmpgt_epi8(_mm256_add_epi8(d, _mm256_set1_epi8(80)), _mm256_set1_epi8(-119));
        _mm256_movemask_epi8(_mm256_and_si256(_mm256_andnot_si256(_mm256_cmpeq_epi8(d, _mm256_set1_epi8(b'-' as i8)), na), nd)) as u32
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_hdr_tail<'b, H: HeaderOut<'b>>(ptr: *const u8, (total, line_start, at): (usize, usize, usize), dst: *mut H) -> usize {
    // SAFETY: Caller guarantees SSE2 (baseline on x86_64), `total >= 16`, `line_start < at < total`, and `dst` is valid for writing an `H`.
    // `hdr_tail_window(total, pos)` yields `(off, shift)` with `off + 16 <= total` and `shift < 16`.
    // If `nm16 == 0 && shift == 0 && line_start + 16 < at`, `p2 = line_start + 16 < at < total`, so `hdr_tail_window(total, p2)` is also in bounds.
    // The guard `vs < at` ensures `cp + 2 < at < total`, so `read_le_u16_ptr(ptr, cp)`, `*ptr.add(vs)`, and `*ptr.add(at - 1)` are in bounds.
    unsafe {
        let (off1, shift) = hdr_tail_window(total, line_start);
        let nm16 = alnum_dash_mask_16(load16_ptr(ptr, off1)) >> shift;
        let mut nlen = nm16.trailing_zeros() as usize;
        if nlen.wrapping_sub(1) >= 15 {
            if nlen == 0 || shift != 0 || line_start + 16 >= at {
                return 0;
            }
            let (off2, sh2) = hdr_tail_window(total, line_start + 16);
            let nm2 = alnum_dash_mask_16(load16_ptr(ptr, off2)) >> sh2;
            if nm2 == 0 {
                return 0;
            }
            nlen = 16 + nm2.trailing_zeros() as usize;
        }
        let (cp, vs) = (line_start + nlen, line_start + nlen + 2);
        if vs >= at || read_unaligned_ptr::<u16>(ptr, cp).to_le() != u16::from_le_bytes(*b": ") || ((*ptr.add(vs) == b' ') | (*ptr.add(at - 1) == b' ')) {
            return 0;
        }
        H::write_at(dst, ptr, line_start, cp, vs, at);
        nlen
    }
}
#[cfg(target_arch = "x86_64")]
const CTL_HOOK_NONE: u8 = 0;
#[cfg(target_arch = "x86_64")]
const CTL_HOOK_SEC_REQ: u8 = 1;
#[cfg(target_arch = "x86_64")]
const CTL_HOOK_SEC_RESP: u8 = 2;
#[cfg(target_arch = "x86_64")]
const CTL_HOOK_INDEX: u8 = 3;
/// Single-mask CTL-first AVX2 header loop with dependency-free `skip_bit0` and inline 32B header-name validation.
/// Scans 64B chunks (with 128B `vpminsb` fast-skip on zero-CTL stretches), validates up to 31-byte header names
/// inline via `alnum_dash_mask_256` (zero `vzeroupper` / calls), and resumes cleanly on bailout.
/// When `STOP_ON_EMPTY` is true, returns `Ok((end, count, sec_mask))` on empty CRLF line;
/// when false (pre-framed header block), returns `Ok((total, count, sec_mask))` when `line_start == total`.
/// On bailout, returns `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_headers_avx2_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
    buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
) -> Result<(usize, usize, u64), (usize, usize)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2, `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart..hend` is valid for writes.
    // Main loop enforces `chunk_base + 64 <= total.saturating_sub(36)`, so every `line_start < at <= total - 37` satisfies
    // `line_start + 36 <= total`, making 32B loads at `line_start`, `u32` at `line_start + nlen` (`nlen <= 31`), and `u16` at `at`
    // strictly in bounds. Tail uses `avx2_ctl_tail_plan` + `parse_hdr_tail`.
    unsafe {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
        let mut hcur = hstart;
        let mut line_start = hs;
        let mut chunk_base = hs;
        let mut skip_bit0 = 0u64;
        let (mut sec_mask, mut slot_bit) = (0u64, 1u64);
        let safe_end = total.saturating_sub(20);
        let crlf = u16::from_le_bytes(*b"\r\n");
        let colon_sp = u16::from_le_bytes(*b": ") as u32;
        macro_rules! run_hook {
            ($ls:expr, $nlen:expr, $slot_ptr:expr) => {
                if HOOK == CTL_HOOK_SEC_REQ || HOOK == CTL_HOOK_SEC_RESP {
                    let first = *ptr.add($ls);
                    let hit = if HOOK == CTL_HOOK_SEC_RESP { sec_first_hit::<true>($nlen, first) } else { sec_first_hit::<false>($nlen, first) };
                    if hit {
                        sec_mask |= slot_bit;
                    }
                    slot_bit = slot_bit.wrapping_add(slot_bit);
                } else if HOOK == CTL_HOOK_INDEX
                    && let Some(ref mut hi) = idx
                {
                    let slot = $slot_ptr.offset_from(hstart) as usize;
                    record_known_header_slot(hi, core::slice::from_raw_parts(ptr.add($ls), $nlen), slot);
                }
            };
        }
        'main: {
            while chunk_base + 64 <= safe_end {
                let mut vm = ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(chunk_base).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(chunk_base + 32).cast()), v1, v33) as u64) << 32)) & !skip_bit0;
                if vm == 0 {
                    chunk_base += 64;
                    skip_bit0 = 0;
                    while chunk_base + 128 <= safe_end {
                        let p0 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(chunk_base).cast()), v1);
                        let p1 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(chunk_base + 32).cast()), v1);
                        let p2 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(chunk_base + 64).cast()), v1);
                        let p3 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(chunk_base + 96).cast()), v1);
                        let any = _mm256_cmpgt_epi8(v33, _mm256_min_epi8(_mm256_min_epi8(p0, p1), _mm256_min_epi8(p2, p3)));
                        if _mm256_testz_si256(any, any) == 0 {
                            vm = (_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p0)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p1)) as u32 as u64) << 32);
                            if vm == 0 {
                                chunk_base += 64;
                                vm = (_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p2)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, p3)) as u32 as u64) << 32);
                            }
                            break;
                        }
                        chunk_base += 128;
                    }
                    if vm == 0 {
                        continue;
                    }
                }
                let next_skip = u64::from(*ptr.add(chunk_base + 63) == b'\r');
                while vm != 0 {
                    let bit = vm.trailing_zeros() as usize;
                    let at = chunk_base + bit;
                    if read_unaligned_ptr::<u16>(ptr, at).to_le() != crlf {
                        break 'main;
                    }
                    vm &= vm.wrapping_sub(1);
                    vm &= vm.wrapping_sub(1);
                    if at == line_start {
                        if STOP_ON_EMPTY {
                            return Ok((at + 2, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        break 'main;
                    }
                    if hcur == hend {
                        break 'main;
                    }
                    let nlen = alnum_dash_mask_16(load16_ptr(ptr, line_start)).trailing_zeros() as usize;
                    if nlen.wrapping_sub(1) >= 15 {
                        break 'main;
                    }
                    let cp = line_start + nlen;
                    let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                    if ((w & 0xffff) != colon_sp) | (((w >> 16) as u8) == b' ') | (*ptr.add(at - 1) == b' ') {
                        break 'main;
                    }
                    H::write_at(hcur, ptr, line_start, cp, cp + 2, at);
                    run_hook!(line_start, nlen, hcur);
                    hcur = hcur.add(1);
                    line_start = at + 2;
                }
                chunk_base += 64;
                skip_bit0 = next_skip;
            }
            loop {
                if chunk_base >= total {
                    if !STOP_ON_EMPTY && line_start == total {
                        return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                    }
                    break 'main;
                }
                let (mut vm, is_last) = match avx2_ctl_tail_plan(total, chunk_base) {
                    Avx2CtlTailPlan::Full64 { lo, hi } => {
                        (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << 32)) & !skip_bit0, false)
                    }
                    Avx2CtlTailPlan::Tail32 { off, rshift } => (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(off).cast()), v1, v33) >> rshift) as u64) & !skip_bit0, true),
                    Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => {
                        (((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << lshift)) & !skip_bit0, true)
                    }
                };
                while vm != 0 {
                    let bit = vm.trailing_zeros() as usize;
                    let at = chunk_base + bit;
                    if at + 1 >= total || read_unaligned_ptr::<u16>(ptr, at).to_le() != crlf {
                        break 'main;
                    }
                    vm &= vm.wrapping_sub(1);
                    vm &= vm.wrapping_sub(1);
                    if at == line_start {
                        if STOP_ON_EMPTY {
                            return Ok((at + 2, hcur.offset_from(hstart) as usize, sec_mask));
                        }
                        break 'main;
                    }
                    if hcur == hend {
                        break 'main;
                    }
                    let nlen = parse_hdr_tail::<H>(ptr, (total, line_start, at), hcur);
                    if nlen == 0 {
                        break 'main;
                    }
                    run_hook!(line_start, nlen, hcur);
                    hcur = hcur.add(1);
                    line_start = at + 2;
                }
                if is_last {
                    if !STOP_ON_EMPTY && line_start == total {
                        return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                    }
                    break 'main;
                }
                chunk_base += 64;
                skip_bit0 = u64::from(line_start > chunk_base);
            }
        }
        Err((line_start, hcur.offset_from(hstart) as usize))
    }
}
/// Single-mask CTL-first AVX2 header loop. Returns `Ok((end, count))` on fast-path completion
/// (strict CRLF, standard `: ` separator without extra leading/trailing spaces),
/// or `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_headers_avx2_ctl_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H) -> Result<(usize, usize), (usize, usize)> {
    // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
    unsafe { parse_headers_avx2_ctl_core::<H, true, CTL_HOOK_NONE>(buf, hs, hstart, hend, None).map(|(end, cnt, _)| (end, cnt)) }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SEC_FIRST_MASK_REQ: [u32; 32] = [
    0,
    0,
    0,
    0,
    1 << (b'h' - b'a'),
    0,
    1 << (b'e' - b'a'),
    1 << (b'u' - b'a'),
    0,
    0,
    1 << (b'c' - b'a'),
    0,
    0,
    0,
    (1 << (b'c' - b'a')) | (1 << (b'h' - b'a')),
    0,
    0,
    1 << (b't' - b'a'),
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SEC_FIRST_MASK_RESP: [u32; 32] = [0, 0, 0, 0, 0, 0, 0, 1 << (b'u' - b'a'), 0, 0, 1 << (b'c' - b'a'), 0, 0, 0, 1 << (b'c' - b'a'), 0, 0, 1 << (b't' - b'a'), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn sec_first_hit<const IS_RESP: bool>(nlen: usize, first: u8) -> bool {
    let table = if IS_RESP { &SEC_FIRST_MASK_RESP } else { &SEC_FIRST_MASK_REQ };
    let bit = ((first | 0x20).wrapping_sub(b'a') & 31) as u32;
    ((table[nlen & 31] >> bit) & 1) != 0
}
/// Single-mask CTL-first AVX2 header loop for fused secure parsing.
/// Computes the 64-bit `sec_mask` branchlessly on the fly during header writes with zero extra SIMD masks.
/// Because `parse_headers_avx2_ctl_core` only accepts non-underscore `tchar` names of length `1..=31`
/// and strict `\r\n` line endings, `Ok((end, cnt, sec_mask))` guarantees zero underscores,
/// `strict_crlf == true`, and exact `sec_mask` whenever `cnt <= 64`.
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_headers_avx2_ctl_fused<const IS_RESP: bool>(buf: &[u8], hs: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, u64), (usize, usize)> {
    // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
    unsafe {
        if IS_RESP {
            parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(buf, hs, hstart, hend, None)
        } else {
            parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(buf, hs, hstart, hend, None)
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
fn pack_secure_req_native(end: usize, cnt: usize, mlen: usize, pe: usize, ver: u8) -> u64 {
    (end as u64) | ((cnt as u64) << 17) | ((mlen as u64) << 25) | ((pe as u64) << 28) | ((ver as u64) << 44)
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn parse_req_line_secure_native_avx2(ptr: *const u8, total: usize) -> Option<(usize, usize, u8)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
    unsafe {
        let w0 = core::ptr::read_unaligned(ptr as *const u32).to_le();
        let mlen = if w0 == u32::from_le_bytes(*b"GET ") || w0 == u32::from_le_bytes(*b"PUT ") {
            3usize
        } else if (w0 == u32::from_le_bytes(*b"POST") || w0 == u32::from_le_bytes(*b"HEAD")) && *ptr.add(4) == b' ' {
            4usize
        } else {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            if (w8 & 0x0000_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"PATCH \0\0") {
                5usize
            } else if (w8 & 0x00FF_FFFF_FFFF_FFFF) == u64::from_le_bytes(*b"DELETE \0") {
                6usize
            } else if w8 == u64::from_le_bytes(*b"OPTIONS ") {
                7usize
            } else {
                return None;
            }
        };
        let ps = mlen + 1;
        let pw0 = core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le();
        if (pw0 as u8) != b'/' {
            return None;
        }
        let pstop = path_stop_mask(pw0);
        let pe = if pstop != 0 {
            let plen = (pstop.trailing_zeros() as usize) >> 3;
            let at = ps + plen;
            if plen > 1 {
                if ((pw0 >> 8) as u8) == b'/' {
                    return None;
                }
                let mask = !0u64 >> ((8 - plen) << 3);
                let w = (pw0 & mask) | (0x6161_6161_6161_6161 & !mask);
                const H80: u64 = 0x8080_8080_8080_8080;
                let a = w | 0x2020_2020_2020_2020;
                let bad_a = !((a | H80) - 0x6161_6161_6161_6161) | (a + 0x0505_0505_0505_0505);
                let bad_n = !((w | H80) - 0x2d2d_2d2d_2d2d_2d2d) | (w + 0x4646_4646_4646_4646);
                if (bad_a & bad_n & H80) != 0 && !marbhttp_header_secure::uri::_origin_target_fast(core::slice::from_raw_parts(ptr, total), ps, plen) {
                    return None;
                }
            }
            at
        } else {
            if ((pw0 >> 8) as u8) == b'/' {
                return None;
            }
            let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
            let (lo_t, hi_t, m0f, z) =
                (_mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let mut q = ps;
            loop {
                if q + 32 > total {
                    return None;
                }
                let d = _mm256_loadu_si256(ptr.add(q).cast());
                let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32;
                let bad_v = _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, d), z);
                if sm != 0 {
                    let off = sm.trailing_zeros() as usize;
                    if off > 0 && ((_mm256_movemask_epi8(bad_v) as u32) & ((1u32 << off) - 1)) != 0 {
                        return None;
                    }
                    break q + off;
                }
                if _mm256_testz_si256(bad_v, bad_v) == 0 {
                    return None;
                }
                q += 32;
            }
        };
        if pe + 11 >= total {
            return None;
        }
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
            return None;
        }
        Some((mlen, pe, ((w4 >> 8) & 1) as u8))
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_request_secure_native_long<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= pre.len() <= MAX_TOTAL`; `pe + 11 < pre.len()`.
    unsafe {
        let (hs, prev, hstart) = (pe + 11, o.count.min(N), o.headers.as_mut_ptr());
        match parse_headers_avx2_ctl_fused::<false>(pre, hs, hstart, hstart.add(N)) {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_req_native(end, cnt, mlen, pe, ver), sec_mask),
            Ok((_, cnt, _)) => {
                if cnt > prev {
                    o.count = cnt;
                }
                (0, 0)
            }
            Err((_, written)) => {
                if written > prev {
                    o.count = written;
                }
                (0, 0)
            }
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_request_secure_native_med<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `68 <= rem0 <= 96`; `N >= 3`.
    // Therefore `hs + 64 < total`, `tail_rem = rem0 - 64` is in `4..=32`, and in the match branch
    // `ls1 + 16 < ls2 + 16 = hs + b1 + 18 <= total`, `eol0 + 2 <= total`, `eol2 + 4 == total`,
    // and `hstart.add(1)` / `hstart.add(2)` are within `o.headers[..N]` since `N >= 3`.
    unsafe {
        let (total, ptr, hs, prev) = (pre.len(), pre.as_ptr(), pe + 11, o.count.min(N));
        let rem0 = total - hs;
        let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
        let m0 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs).cast()), v1, v33) as u64;
        let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs + 32).cast()), v1, v33) as u64;
        let m2 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33);
        let ctl0 = m0 | (m1 << 32);
        let tail_rem = rem0 - 64;
        let ctl_tail = m2 >> (32 - tail_rem);
        let b0 = ctl0.trailing_zeros() as usize;
        let r0 = ctl0 & !(3u64.wrapping_shl(b0 as u32));
        let b1 = r0.trailing_zeros() as usize;
        if (7..62).contains(&b0) && b1 > b0 + 4 && b1 + 18 <= rem0 && b1 < 62 && ctl0 == ((3u64 << b0) | (3u64 << b1)) && ctl_tail == (0xFu32 << (tail_rem - 4)) {
            let (eol0, eol1, eol2) = (hs + b0, hs + b1, total - 4);
            let hw = core::ptr::read_unaligned(ptr.add(hs) as *const u64).to_le();
            if (hw & 0x0000_ffff_ffff_ffff) == u64::from_le_bytes(*b"Host: \0\0")
                && ((hw >> 48) as u8) != b' '
                && *ptr.add(eol0 - 1) != b' '
                && core::ptr::read_unaligned(ptr.add(eol0) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n")
                && core::ptr::read_unaligned(ptr.add(eol2) as *const u32).to_le() == u32::from_le_bytes(*b"\r\n\r\n")
            {
                let (ls1, ls2) = (eol0 + 2, eol1 + 2);
                let d = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(_mm_loadu_si128(ptr.add(ls1).cast())), _mm_loadu_si128(ptr.add(ls2).cast()));
                let nm = alnum_dash_mask_256(d);
                let (n1, n2) = (nm.trailing_zeros() as usize, (nm >> 16).trailing_zeros() as usize);
                if n1.wrapping_sub(1) < 15 && n2.wrapping_sub(1) < 15 {
                    let hstart = o.headers.as_mut_ptr();
                    if finish_hdr_fast::<true>(ptr, ls1, eol1, n1, hstart.add(1)) && finish_hdr_fast::<false>(ptr, ls2, eol2, n2, hstart.add(2)) {
                        write_header_len(hstart, hs, 4, hs + 6, eol0 - (hs + 6));
                        let sec_mask = 1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1) | (u64::from(sec_first_hit::<false>(n2, *ptr.add(ls2))) << 2);
                        return (pack_secure_req_native(total, 3, mlen, pe, ver), sec_mask);
                    }
                    if 3 > prev {
                        o.count = 3;
                    }
                    return (0, 0);
                }
            }
        }
        parse_request_secure_native_long(pre, o, mlen, pe, ver)
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_request_secure_native_avx2<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
    let total = pre.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return (0, 0);
    }
    let ptr = pre.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let Some((mlen, pe, ver)) = parse_req_line_secure_native_avx2(ptr, total) else {
            return (0, 0);
        };
        let (hs, rem) = (pe + 11, total - (pe + 11));
        if rem <= 32 {
            if rem >= 11 && N >= 1 {
                let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                let ctl = ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33) >> (32 - rem);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let ok_host = ((hw & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"Host: \0\0"))
                    | u64::from(((hw >> 48) as u8) == b' ')
                    | u64::from(*ptr.add(total - 5) == b' ')
                    | u64::from(read_unaligned_ptr::<u32>(ptr, total - 4).to_le() ^ u32::from_le_bytes(*b"\r\n\r\n"))
                    | u64::from(ctl ^ (0xFu32 << (rem - 4)));
                if ok_host == 0 {
                    write_header_len(o.headers.as_mut_ptr(), hs, 4, hs + 6, total - 4 - (hs + 6));
                    return (pack_secure_req_native(total, 1, mlen, pe, ver), 1u64);
                }
            }
            return parse_request_secure_native_long(pre, o, mlen, pe, ver);
        }
        if rem <= 64 && N >= 2 {
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let ctl = (ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33) as u64) << (rem - 32));
            let b0 = ctl.trailing_zeros() as usize;
            if b0 >= 7 && b0 + 18 <= rem && ctl == ((3u64 << b0) | (0xFu64 << (rem - 4))) {
                let (eol0, eol1) = (hs + b0, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let ok_host = ((hw & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"Host: \0\0"))
                    | u64::from(((hw >> 48) as u8) == b' ')
                    | u64::from(*ptr.add(eol0 - 1) == b' ')
                    | u64::from(read_unaligned_ptr::<u16>(ptr, eol0).to_le() ^ u16::from_le_bytes(*b"\r\n"))
                    | u64::from(read_unaligned_ptr::<u32>(ptr, eol1).to_le() ^ u32::from_le_bytes(*b"\r\n\r\n"));
                if ok_host == 0 {
                    let ls1 = eol0 + 2;
                    let n1 = alnum_dash_mask_16(load16_ptr(ptr, ls1)).trailing_zeros() as usize;
                    if n1.wrapping_sub(1) < 15 {
                        let hstart = o.headers.as_mut_ptr();
                        if finish_hdr_fast::<false>(ptr, ls1, eol1, n1, hstart.add(1)) {
                            write_header_len(hstart, hs, 4, hs + 6, eol0 - (hs + 6));
                            let sec_mask = 1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1);
                            return (pack_secure_req_native(total, 2, mlen, pe, ver), sec_mask);
                        }
                    }
                }
            }
        }
        if (68..=96).contains(&rem) && N >= 3 {
            return parse_request_secure_native_med(pre, o, mlen, pe, ver);
        }
        parse_request_secure_native_long(pre, o, mlen, pe, ver)
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_response_secure_native_avx2<const N: usize>(pre: &[u8], o: &mut crate::span::ResponseN<N>) -> (u64, u64) {
    let total = pre.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return (0, 0);
    }
    let ptr = pre.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return (0, 0);
        };
        if hs >= total || code.wrapping_sub(100) >= 500 || reason.off > 31 || reason.len > u16::MAX as u32 {
            return (0, 0);
        }
        let (prev, hstart) = (o.count.min(N), o.headers.as_mut_ptr());
        match parse_headers_avx2_ctl_fused::<true>(pre, hs, hstart, hstart.add(N)) {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => {
                let packed = (end as u64) | ((cnt as u64) << 17) | ((code as u64) << 25) | ((ver as u64) << 35) | ((reason.off as u64) << 36) | ((reason.len as u64) << 41);
                (packed, sec_mask)
            }
            Ok((_, cnt, _)) => {
                if cnt > prev {
                    o.count = cnt;
                }
                (0, 0)
            }
            Err((_, written)) => {
                if written > prev {
                    o.count = written;
                }
                (0, 0)
            }
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_avx2_only!(parse_request_secure_native_avx2(pre, o), (0, 0))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::ResponseN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_avx2_only!(parse_response_secure_native_avx2(pre, o), (0, 0))
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_request_native_med<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `68 <= rem0 <= 96`; `N >= 3`.
    // Therefore `hs + 64 < total`, `total >= 32`, `tail_rem = rem0 - 64` is in `4..=32` (so `32 - tail_rem` is in `0..=28` and `tail_rem - 4` is in `0..=28`).
    // In the match branch: `7 <= b0 < 62`, `b0 + 4 < b1 < 62`, and `b1 + 18 <= rem0`, which guarantees
    // `ls1 + 16 < ls2 + 16 = hs + b1 + 18 <= total` for both 16-byte loads, `eol0 + 2 <= total`, `eol2 + 4 == total`,
    // and `hstart.add(1)` / `hstart.add(2)` are within `o.headers[..N]` since `N >= 3`.
    unsafe {
        let (total, ptr, hs, prev) = (b.len(), b.as_ptr(), pe + 11, o.count.min(N));
        let rem0 = total - hs;
        let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
        let m0 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs).cast()), v1, v33) as u64;
        let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs + 32).cast()), v1, v33) as u64;
        let m2 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33);
        let ctl0 = m0 | (m1 << 32);
        let tail_rem = rem0 - 64;
        let ctl_tail = m2 >> (32 - tail_rem);
        let b0 = ctl0.trailing_zeros() as usize;
        let r0 = ctl0 & !(3u64.wrapping_shl(b0 as u32));
        let b1 = r0.trailing_zeros() as usize;
        if (7..62).contains(&b0) && b1 > b0 + 4 && b1 + 18 <= rem0 && b1 < 62 && ctl0 == ((3u64 << b0) | (3u64 << b1)) && ctl_tail == (0xFu32 << (tail_rem - 4)) {
            let (eol0, eol1, eol2) = (hs + b0, hs + b1, total - 4);
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            if (hw & 0x0000_ffff_ffff_ffff) == u64::from_le_bytes(*b"Host: \0\0")
                && ((hw >> 48) as u8) != b' '
                && *ptr.add(eol0 - 1) != b' '
                && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n")
                && read_unaligned_ptr::<u32>(ptr, eol2).to_le() == u32::from_le_bytes(*b"\r\n\r\n")
            {
                let (ls1, ls2) = (eol0 + 2, eol1 + 2);
                let d = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(load16_ptr(ptr, ls1)), load16_ptr(ptr, ls2));
                let nm = alnum_dash_mask_256(d);
                let (n1, n2) = (nm.trailing_zeros() as usize, (nm >> 16).trailing_zeros() as usize);
                if n1.wrapping_sub(1) < 15 && n2.wrapping_sub(1) < 15 {
                    let hstart = o.headers.as_mut_ptr();
                    if finish_hdr_fast::<true>(ptr, ls1, eol1, n1, hstart.add(1)) && finish_hdr_fast::<false>(ptr, ls2, eol2, n2, hstart.add(2)) {
                        write_header_len(hstart, hs, 4, hs + 6, eol0 - (hs + 6));
                        finish_native_req(o, mlen, pe, ver, prev, 3);
                        return Ok(total);
                    }
                    if 3 > prev {
                        o.count = 3;
                    }
                    return parse_request_native_fallback(b, o);
                }
            }
        }
        parse_request_native_long(b, o, mlen, pe, ver)
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cold]
#[inline(never)]
fn parse_request_native_long_bail<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, (mlen, pe, ver, prev): (usize, usize, u8, usize), (line_start, written): (usize, usize)) -> Result<usize, Error> {
    match dispatch_parse_headers_from_raw(b, line_start, slice_as_uninit_mut(&mut o.headers[written..])) {
        Ok((end, more)) => {
            finish_native_req(o, mlen, pe, ver, prev, written + more);
            Ok(end)
        }
        Err(e) => {
            o.count = written.max(prev);
            crate::span::reset_request(o);
            Err(e)
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_request_native_long<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `pe + 11 < total`.
    unsafe {
        let (hs, prev) = (pe + 11, o.count.min(N));
        let hstart = o.headers.as_mut_ptr();
        match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
            Ok((end, cnt)) => {
                finish_native_req(o, mlen, pe, ver, prev, cnt);
                Ok(end)
            }
            Err(bail) => parse_request_native_long_bail(b, o, (mlen, pe, ver, prev), bail),
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_request_native_long_path<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize) -> Result<usize, Error> {
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`; `mlen <= 7`.
    unsafe {
        let (total, ptr) = (b.len(), b.as_ptr());
        let mut q = mlen + 9;
        let pe = if *ptr.add(q) == b' ' {
            q
        } else {
            let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
            loop {
                if q + 32 > total {
                    return parse_request_native_fallback(b, o);
                }
                let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(q).cast()), v_off), v_lim)) as u32;
                if sm != 0 {
                    break q + sm.trailing_zeros() as usize;
                }
                q += 32;
            }
        };
        if pe + 11 >= total {
            return parse_request_native_fallback(b, o);
        }
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
            return parse_request_native_fallback(b, o);
        }
        let ver = ((w4 >> 8) & 1) as u8;
        let rem = total - (pe + 11);
        if (68..=96).contains(&rem) && N >= 3 {
            return parse_request_native_med(b, o, mlen, pe, ver);
        }
        let (hs, prev) = (pe + 11, o.count.min(N));
        let hstart = o.headers.as_mut_ptr();
        match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
            Ok((end, cnt)) => {
                finish_native_req(o, mlen, pe, ver, prev, cnt);
                Ok(end)
            }
            Err(bail) => parse_request_native_long_bail(b, o, (mlen, pe, ver, prev), bail),
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_request_native_avx2<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
    let total = b.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return parse_request_native_fallback(b, o);
    }
    let ptr = b.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let q0 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
        let (mlen, pe, ver) = if q0 == u64::from_le_bytes(*b"GET / HT") {
            let q1 = read_unaligned_ptr::<u64>(ptr, 8).to_le();
            if ((q1 ^ u64::from_le_bytes(*b"TP/1.0\r\n")) & !(1u64 << 40)) != 0 {
                return parse_request_native_fallback(b, o);
            }
            (3usize, 5usize, ((q1 >> 40) & 1) as u8)
        } else {
            let w0 = q0 as u32;
            let mlen = if w0 == u32::from_le_bytes(*b"GET ") {
                3usize
            } else {
                let Some(m) = parse_req_method_slow(ptr, w0) else {
                    return parse_request_native_fallback(b, o);
                };
                m
            };
            let ps = mlen + 1;
            let pstop = path_stop_mask(core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le());
            if pstop == 0 {
                return parse_request_native_long_path(b, o, mlen);
            }
            let plen = (pstop.trailing_zeros() as usize) >> 3;
            if plen == 0 {
                return parse_request_native_fallback(b, o);
            }
            let pe = ps + plen;
            if pe + 11 >= total {
                return parse_request_native_fallback(b, o);
            }
            let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
            if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) != 0 {
                return parse_request_native_fallback(b, o);
            }
            (mlen, pe, ((w4 >> 8) & 1) as u8)
        };
        let (hs, rem) = (pe + 11, total - (pe + 11));
        if rem <= 32 {
            if rem >= 11 && N >= 1 {
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let ctl_bad = if rem <= 26 {
                    let d = _mm_loadu_si128(ptr.add(total - 20).cast());
                    ((_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(d, _mm_set1_epi8(1)))) as u32) >> (26 - rem)) as u64
                } else {
                    let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                    let ctl = ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33) >> (32 - rem);
                    u64::from(ctl ^ (0xFu32 << (rem - 4)))
                };
                let ok_host = ((hw & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"Host: \0\0"))
                    | u64::from(((hw >> 48) as u8) == b' ')
                    | u64::from(((tail8 >> 24) as u8) == b' ')
                    | u64::from(((tail8 >> 32) as u32) ^ u32::from_le_bytes(*b"\r\n\r\n"))
                    | ctl_bad;
                if ok_host == 0 {
                    let prev = o.count.min(N);
                    write_header_len(o.headers.as_mut_ptr(), hs, 4, hs + 6, total - 4 - (hs + 6));
                    finish_native_req(o, mlen, pe, ver, prev, 1);
                    return Ok(total);
                }
            }
            return parse_request_native_long(b, o, mlen, pe, ver);
        }
        if rem <= 64 && N >= 2 {
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let m0 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hs).cast()), v1, v33);
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), v1, v33);
            let ctl = (m0 as u64) | ((m1 as u64) << (rem - 32));
            let b0 = m0.trailing_zeros() as usize;
            if m0 != 0 && b0.wrapping_sub(7) <= rem - 25 && ctl == ((3u64 << b0) | (0xFu64 << (rem - 4))) {
                let (eol0, eol1) = (hs + b0, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let e0w = read_unaligned_ptr::<u32>(ptr, eol0 - 1).to_le();
                if (hw & 0x0000_ffff_ffff_ffff) == u64::from_le_bytes(*b"Host: \0\0")
                    && ((hw >> 48) as u8) != b' '
                    && (e0w as u8) != b' '
                    && ((e0w >> 8) as u16) == u16::from_le_bytes(*b"\r\n")
                    && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n")
                    && ((tail8 >> 24) as u8) != b' '
                {
                    let ls1 = eol0 + 2;
                    let n1 = alnum_dash_mask_16(load16_ptr(ptr, ls1)).trailing_zeros() as usize;
                    if n1.wrapping_sub(1) < 15 {
                        let cp = ls1 + n1;
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' && cp + 2 < eol1 {
                            let (prev, hstart) = (o.count.min(N), o.headers.as_mut_ptr());
                            write_header_len(hstart.add(1), ls1, n1, cp + 2, eol1 - (cp + 2));
                            write_header_len(hstart, hs, 4, hs + 6, eol0 - (hs + 6));
                            finish_native_req(o, mlen, pe, ver, prev, 2);
                            return Ok(total);
                        }
                    }
                }
            }
        }
        parse_request_native_long(b, o, mlen, pe, ver)
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_response_native_long<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Result<usize, Error> {
    let total = b.len();
    let ptr = b.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return parse_response_native_fallback(b, o);
        };
        if hs >= total {
            return parse_response_native_fallback(b, o);
        }
        let prev = o.count.min(N);
        let hstart = o.headers.as_mut_ptr();
        match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
            Ok((end, cnt)) => {
                finish_native_resp(o, ver, code, reason, prev, cnt);
                Ok(end)
            }
            Err((line_start, written)) => match dispatch_parse_headers_from_raw(b, line_start, slice_as_uninit_mut(&mut o.headers[written..])) {
                Ok((end, more)) => {
                    finish_native_resp(o, ver, code, reason, prev, written + more);
                    Ok(end)
                }
                Err(e) => {
                    o.count = written.max(prev);
                    crate::span::reset_response(o);
                    Err(e)
                }
            },
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
unsafe fn parse_response_native_avx2<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Result<usize, Error> {
    let total = b.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return parse_response_native_fallback(b, o);
    }
    let ptr = b.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        if (44..=76).contains(&total) && N >= 1 {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            let w4 = core::ptr::read_unaligned(ptr.add(9) as *const u32).to_le();
            let (d0, d1, d2) = ((w4 as u8).wrapping_sub(b'0'), ((w4 >> 8) as u8).wrapping_sub(b'0'), ((w4 >> 16) as u8).wrapping_sub(b'0'));
            let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
            if pre_bad == 0 && d0 <= 9 && d1 <= 9 && d2 <= 9 {
                let (c1, c33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                let v0 = _mm256_loadu_si256(ptr.add(12).cast());
                let v1 = _mm256_loadu_si256(ptr.add(total - 32).cast());
                let ctl_all = (ctl_mask_256!(v0, c1, c33) as u64) | ((ctl_mask_256!(v1, c1, c33) as u64) << (total - 44));
                let rem12 = total - 12;
                let b0 = ctl_all.trailing_zeros() as usize;
                if b0 >= 1 && b0 + 18 <= rem12 && ctl_all == ((3u64 << b0) | (0xFu64 << (rem12 - 4))) {
                    let (eol0, hs) = (12 + b0, 14 + b0);
                    let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                    let n0 = alnum_dash_mask_16(load16_ptr(ptr, hs)).trailing_zeros() as usize;
                    if read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n")
                        && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n")
                        && ((tail8 >> 24) as u8) != b' '
                        && n0.wrapping_sub(1) < 15
                    {
                        let cp = hs + n0;
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' && cp + 2 < total - 4 {
                            let ver = ((w8 >> 56) & 1) as u8;
                            let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
                            let reason = Span { off: 13, len: (b0 - 1) as u32 };
                            let prev = o.count.min(N);
                            write_header_len(o.headers.as_mut_ptr(), hs, n0, cp + 2, total - 4 - (cp + 2));
                            finish_native_resp(o, ver, code, reason, prev, 1);
                            return Ok(total);
                        }
                    }
                }
            }
        }
        parse_response_native_long(b, o)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_native<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Option<Result<usize, Error>> {
    let _ = (&b, &o);
    try_x86_64_avx2_only!(Some(parse_response_native_avx2(b, o)))
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_request_compat_native_avx2_inner<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<(&'b str, &'b str, u8, usize, usize)> {
    let total = buf.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return None;
    }
    let ptr = buf.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let (mlen, pe, ver) = parse_req_line_native_avx2(ptr, total)?;
        let ps = mlen + 1;
        let hs = pe + 11;
        let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
        match parse_headers_avx2_ctl_fast::<crate::Header<'b>>(buf, hs, hstart, hstart.add(headers.len())) {
            Ok((end, cnt)) => {
                let m = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, mlen));
                let p = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ps), pe - ps));
                Some((m, p, ver, end, cnt))
            }
            Err((_, written)) => {
                if written > 0 {
                    restore_compat_count(headers, written);
                }
                None
            }
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_response_compat_native_avx2_inner<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<(u8, u16, &'b str, usize, usize)> {
    let total = buf.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return None;
    }
    let ptr = buf.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let (ver, code, reason, hs) = parse_resp_line_native_avx2(ptr, total)?;
        if hs >= total {
            return None;
        }
        let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
        match parse_headers_avx2_ctl_fast::<crate::Header<'b>>(buf, hs, hstart, hstart.add(headers.len())) {
            Ok((end, cnt)) => {
                let r = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(reason.off as usize), reason.len as usize));
                Some((ver, code, r, end, cnt))
            }
            Err((_, written)) => {
                if written > 0 {
                    restore_compat_count(headers, written);
                }
                None
            }
        }
    }
}
#[inline(always)]
pub(crate) fn try_parse_request_compat_native<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<(&'b str, &'b str, u8, usize, usize)> {
    let _ = (&buf, &headers);
    #[cfg(target_arch = "x86_64")]
    {
        try_x86_64_avx2_only!(parse_request_compat_native_avx2_inner(buf, headers))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}
#[inline(always)]
pub(crate) fn try_parse_response_compat_native<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<(u8, u16, &'b str, usize, usize)> {
    let _ = (&buf, &headers);
    #[cfg(target_arch = "x86_64")]
    {
        try_x86_64_avx2_only!(parse_response_compat_native_avx2_inner(buf, headers))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_request_resume_fresh_avx2_inner<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, c: &mut ParseCursor) -> Option<Result<usize, Error>> {
    let total = b.len();
    if !(32..=MAX_TOTAL).contains(&total) {
        return None;
    }
    let ptr = b.as_ptr();
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
    unsafe {
        let (mlen, pe, ver) = parse_req_line_native_avx2(ptr, total)?;
        let (hs, prev, hstart) = (pe + 11, o.count.min(N), o.headers.as_mut_ptr());
        match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
            Ok((end, cnt)) => {
                finish_native_req(o, mlen, pe, ver, prev, cnt);
                Some(Ok(end))
            }
            Err((line_start, written)) => {
                finish_native_req(o, mlen, pe, ver, prev, written);
                *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                None
            }
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_headers_resume_ctl_avx2_inner(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
    let total = b.len();
    let (pos, cnt) = (c.offset as usize, c.count as usize);
    if !(32..=MAX_TOTAL).contains(&total) || pos == 0 || pos >= total || cnt > headers.len() || c.phase != 0 {
        return None;
    }
    // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`, `pos < total`, `cnt <= headers.len()`.
    unsafe {
        let hstart = headers.as_mut_ptr().add(cnt);
        let hend = headers.as_mut_ptr().add(headers.len());
        match parse_headers_avx2_ctl_fast::<Header>(b, pos, hstart, hend) {
            Ok((end, more)) => {
                c.count = (cnt + more) as u32;
                Some(end)
            }
            Err((line_start, more)) => {
                if more > 0 {
                    c.offset = line_start as u32;
                    c.count = (cnt + more) as u32;
                }
                None
            }
        }
    }
}
#[inline(always)]
pub(crate) fn try_parse_request_resume_fresh<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, c: &mut ParseCursor) -> Option<Result<usize, Error>> {
    let _ = (&b, &o, &c);
    #[cfg(target_arch = "x86_64")]
    {
        try_x86_64_avx2_only!(parse_request_resume_fresh_avx2_inner(b, o, c))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}
#[inline(always)]
pub(crate) fn try_parse_headers_resume_ctl(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
    let _ = (&b, &headers, &c);
    #[cfg(target_arch = "x86_64")]
    {
        try_x86_64_avx2_only!(parse_headers_resume_ctl_avx2_inner(b, headers, c))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_requests_batch_avx2<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>]) -> Result<(usize, usize), Error> {
    let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
    // SAFETY: Caller verified AVX2+BMI1+BMI2.
    unsafe {
        while count < out.len() && off < total_len {
            let sl = &buf[off..];
            let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
            let o = &mut out[count];
            let res = if head.len() >= 32 {
                let ptr = head.as_ptr();
                if let Some((mlen, pe, ver)) = parse_req_line_native_avx2(ptr, head.len()) {
                    let (hs, prev) = (pe + 11, o.count.min(N));
                    let hstart = o.headers.as_mut_ptr();
                    match parse_headers_avx2_ctl_fast::<Header>(head, hs, hstart, hstart.add(N)) {
                        Ok((end, cnt)) => {
                            finish_native_req(o, mlen, pe, ver, prev, cnt);
                            Ok(end)
                        }
                        Err(bail) => parse_request_native_long_bail(head, o, (mlen, pe, ver, prev), bail).map_err(|e| if e == Error::Incomplete && sl.len() > MAX_TOTAL { Error::Invalid } else { e }),
                    }
                } else {
                    parse_request_native_fallback(sl, o)
                }
            } else {
                parse_request_native_fallback(sl, o)
            };
            match res {
                Ok(n) => {
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok((count, off))
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_responses_batch_avx2<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>]) -> Result<(usize, usize), Error> {
    let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
    // SAFETY: Caller verified AVX2+BMI1+BMI2.
    unsafe {
        while count < out.len() && off < total_len {
            let sl = &buf[off..];
            let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
            let o = &mut out[count];
            let res = if head.len() >= 32 {
                let ptr = head.as_ptr();
                if let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(ptr, head.len())
                    && hs < head.len()
                {
                    let prev = o.count.min(N);
                    let hstart = o.headers.as_mut_ptr();
                    match parse_headers_avx2_ctl_fast::<Header>(head, hs, hstart, hstart.add(N)) {
                        Ok((end, cnt)) => {
                            finish_native_resp(o, ver, code, reason, prev, cnt);
                            Ok(end)
                        }
                        Err(_) => parse_response_native_fallback(sl, o),
                    }
                } else {
                    parse_response_native_fallback(sl, o)
                }
            } else {
                parse_response_native_fallback(sl, o)
            };
            match res {
                Ok(n) => {
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok((count, off))
}
macro_rules! def_tier_batch_req {
    ($(#[$attr:meta])* $name:ident, $inner:path) => {
        $(#[$attr])*
        #[inline(never)]
        unsafe fn $name<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>]) -> Result<(usize, usize), Error> {
            let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
            while count < out.len() && off < total_len {
                let sl = &buf[off..];
                let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
                let o = &mut out[count];
                let mut h = RequestHead::default();
                let hstart = o.headers.as_mut_ptr();
                // SAFETY: caller verified target feature; `hstart..hstart.add(N)` is valid for writes.
                let res = unpack_parse_res(unsafe { $inner(head, &mut h, hstart, hstart.add(N)) });
                match res {
                    Ok(n) => {
                        let prev = o.count.min(N);
                        if h.count < prev {
                            o.headers[h.count..prev].fill(Header::default());
                        }
                        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
                        off += n;
                        count += 1;
                    }
                    Err(Error::Incomplete) if sl.len() <= MAX_TOTAL => {
                        crate::span::reset_request(o);
                        break;
                    }
                    Err(Error::Incomplete) => {
                        crate::span::reset_request(o);
                        return Err(Error::Invalid);
                    }
                    Err(e) => {
                        crate::span::reset_request(o);
                        return Err(e);
                    }
                }
            }
            Ok((count, off))
        }
    };
}
macro_rules! def_tier_batch_resp {
    ($(#[$attr:meta])* $name:ident, $inner:path) => {
        $(#[$attr])*
        #[inline(never)]
        unsafe fn $name<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>]) -> Result<(usize, usize), Error> {
            let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
            while count < out.len() && off < total_len {
                let sl = &buf[off..];
                let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
                let o = &mut out[count];
                let mut h = ResponseHead::default();
                let hstart = o.headers.as_mut_ptr();
                // SAFETY: caller verified target feature; `hstart..hstart.add(N)` is valid for writes.
                let res = unpack_parse_res(unsafe { $inner(head, &mut h, hstart, hstart.add(N)) });
                match res {
                    Ok(n) => {
                        let prev = o.count.min(N);
                        if h.count < prev {
                            o.headers[h.count..prev].fill(Header::default());
                        }
                        (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count);
                        off += n;
                        count += 1;
                    }
                    Err(Error::Incomplete) if sl.len() <= MAX_TOTAL => {
                        crate::span::reset_response(o);
                        break;
                    }
                    Err(Error::Incomplete) => {
                        crate::span::reset_response(o);
                        return Err(Error::Invalid);
                    }
                    Err(e) => {
                        crate::span::reset_response(o);
                        return Err(e);
                    }
                }
            }
            Ok((count, off))
        }
    };
}
cfg_tier!(avx512 def_tier_batch_req!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] parse_requests_batch_avx512, parse_request_tight););
cfg_tier!(avx512 def_tier_batch_resp!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] parse_responses_batch_avx512, parse_response_tight););
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_tier_batch_req!(
    #[target_feature(enable = "sse4.2")]
    parse_requests_batch_sse42,
    parse_request_sse42
);
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_tier_batch_resp!(
    #[target_feature(enable = "sse4.2")]
    parse_responses_batch_sse42,
    parse_response_sse42
);
cfg_tier!(neon def_tier_batch_req!(#[target_feature(enable = "neon")] parse_requests_batch_neon, parse_request_neon););
cfg_tier!(neon def_tier_batch_resp!(#[target_feature(enable = "neon")] parse_responses_batch_neon, parse_response_neon););
#[cfg(any(
    feature = "simd-tier-override",
    not(all(
        target_arch = "x86_64",
        any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"), all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), target_feature = "sse4.2")
    ))
))]
fn parse_requests_batch_scalar<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>]) -> Result<(usize, usize), Error> {
    let (mut off, mut count) = (0usize, 0usize);
    while count < out.len() && off < buf.len() {
        match crate::span::parse_request(&buf[off..], &mut out[count]) {
            Ok(n) => {
                off += n;
                count += 1;
            }
            Err(Error::Incomplete) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((count, off))
}
#[cfg(any(
    feature = "simd-tier-override",
    not(all(
        target_arch = "x86_64",
        any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"), all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), target_feature = "sse4.2")
    ))
))]
fn parse_responses_batch_scalar<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>]) -> Result<(usize, usize), Error> {
    let (mut off, mut count) = (0usize, 0usize);
    while count < out.len() && off < buf.len() {
        match crate::span::parse_response(&buf[off..], &mut out[count]) {
            Ok(n) => {
                off += n;
                count += 1;
            }
            Err(Error::Incomplete) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((count, off))
}
pub(crate) fn parse_requests_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>]) -> Result<(usize, usize), Error> {
    if buf.is_empty() || out.is_empty() {
        return Ok((0, 0));
    }
    simd_cfg_dispatch! {
        x86_64_avx512: dispatch_avx512!(@u parse_requests_batch_avx512(buf, out)),
        x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_requests_batch_avx512(buf, out)) } else { dispatch_avx2!(@u parse_requests_batch_avx2(buf, out)) },
        x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_requests_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_requests_batch_avx2(buf, out)) } else { dispatch_sse42!(@u parse_requests_batch_sse42(buf, out)) } },
        x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_requests_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_requests_batch_avx2(buf, out)) } else if f & FEAT_SSE42 != 0 { dispatch_sse42!(@u parse_requests_batch_sse42(buf, out)) } else { parse_requests_batch_scalar(buf, out) } },
        x86_avx2: parse_requests_batch_scalar(buf, out),
        x86_sse42: if feature_bits() & FEAT_AVX2 == 0 { dispatch_sse42!(@u parse_requests_batch_sse42(buf, out)) } else { parse_requests_batch_scalar(buf, out) },
        x86_none: if (feature_bits() & (FEAT_AVX2 | FEAT_SSE42)) == FEAT_SSE42 { dispatch_sse42!(@u parse_requests_batch_sse42(buf, out)) } else { parse_requests_batch_scalar(buf, out) },
        aarch64: if allow_neon_fast() {
            // SAFETY: NEON verified by `allow_neon_fast()`.
            unsafe { parse_requests_batch_neon(buf, out) }
        } else {
            parse_requests_batch_scalar(buf, out)
        },
        other: parse_requests_batch_scalar(buf, out)
    }
}
pub(crate) fn parse_responses_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>]) -> Result<(usize, usize), Error> {
    if buf.is_empty() || out.is_empty() {
        return Ok((0, 0));
    }
    simd_cfg_dispatch! {
        x86_64_avx512: dispatch_avx512!(@u parse_responses_batch_avx512(buf, out)),
        x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_responses_batch_avx512(buf, out)) } else { dispatch_avx2!(@u parse_responses_batch_avx2(buf, out)) },
        x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_responses_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_responses_batch_avx2(buf, out)) } else { dispatch_sse42!(@u parse_responses_batch_sse42(buf, out)) } },
        x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_responses_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_responses_batch_avx2(buf, out)) } else if f & FEAT_SSE42 != 0 { dispatch_sse42!(@u parse_responses_batch_sse42(buf, out)) } else { parse_responses_batch_scalar(buf, out) } },
        x86_avx2: parse_responses_batch_scalar(buf, out),
        x86_sse42: if feature_bits() & FEAT_AVX2 == 0 { dispatch_sse42!(@u parse_responses_batch_sse42(buf, out)) } else { parse_responses_batch_scalar(buf, out) },
        x86_none: if (feature_bits() & (FEAT_AVX2 | FEAT_SSE42)) == FEAT_SSE42 { dispatch_sse42!(@u parse_responses_batch_sse42(buf, out)) } else { parse_responses_batch_scalar(buf, out) },
        aarch64: if allow_neon_fast() {
            // SAFETY: NEON verified by `allow_neon_fast()`.
            unsafe { parse_responses_batch_neon(buf, out) }
        } else {
            parse_responses_batch_scalar(buf, out)
        },
        other: parse_responses_batch_scalar(buf, out)
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_native<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Option<Result<usize, Error>> {
    let _ = (&b, &o);
    try_x86_64_avx2_only!(Some(parse_request_native_avx2(b, o)))
}
#[inline(always)]
fn dispatch_parse_raw(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    #[cfg(target_arch = "x86_64")]
    if (16..=80).contains(&buf.len()) {
        let (r, _) = parse_request_short_fast_into::<false, Header>(buf, headers);
        if (r & SHORT_OK_BIT) != 0 {
            let mlen = ((r >> 17) & 7) as u32;
            (out.method, out.path, out.version, out.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize);
            return Ok((r & 0xff) as usize);
        }
    }
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res(dispatch_parse_simd_raw(buf, out, hs, he))
}
#[inline(always)]
pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_raw(buf, out, headers.buf);
    if res.is_ok() {
        headers.set_init(out.count);
    }
    res
}
#[cfg(any(target_arch = "x86", all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))))))]
macro_rules! parse_request_line_avx2_body { ($lbl:lifetime, $fused:expr, $buf:expr) => { $lbl: {
            let buf = $buf; let (ms, ps, mut meta) = match crate::span::request_line_prefix_meta::<$fused>(buf, 0) { Ok(v) => v, Err(e) => break $lbl Err(e) };
            let (tot, ptr, mut q, mut path_ok) = (buf.len(), buf.as_ptr(), ps, $fused); let pe = if q + 32 <= tot { let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8)); let (lo_t, hi_t, m0f, z) = if $fused {
                    (_mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256())
                } else { (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256()) };
                macro_rules! bad_path_vec { ($d:expr) => { _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, $d), z) }; } loop {
                    let d = _mm256_loadu_si256(ptr.add(q) as *const __m256i); let s = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32; if s != 0 { let off = s.trailing_zeros() as usize; let at = q + off;
                        if at > ps && *ptr.add(at) == b' ' { if $fused && path_ok && off > 0 { path_ok = ((_mm256_movemask_epi8(bad_path_vec!(d)) as u32) & ((1u32 << off) - 1)) == 0; } break at; } break $lbl Err(Error::Invalid); }
                    if $fused && path_ok { path_ok = _mm256_movemask_epi8(bad_path_vec!(d)) == 0; } q += 32; if q + 32 > tot { path_ok = false; break match path_scan_tail(buf, q, ps) { Ok(p) => p, Err(e) => break $lbl Err(e) }; } }
            } else { path_ok = false; match path_scan_tail(buf, q, ps) { Ok(p) => p, Err(e) => break $lbl Err(e) } }; if $fused && path_ok { path_ok = *ptr.add(ps) == b'/' && (pe - ps == 1 || *ptr.add(ps + 1) != b'/'); }
            let (v, pos, crlf) = if pe + 11 <= tot {
                let vw = core::ptr::read_unaligned(ptr.add(pe + 1) as *const u64).to_le();
                let nl = core::ptr::read_unaligned(ptr.add(pe + 9) as *const u16).to_le();
                if (((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | ((nl ^ u16::from_le_bytes(*b"\r\n")) as u64)) == 0 {
                    (((vw >> 56) & 1) as u8, pe + 11, true)
                } else {
                    match crate::span::version_and_crlf_meta(buf, pe + 1) { Ok(v) => v, Err(e) => break $lbl Err(e) }
                }
            } else {
                match crate::span::version_and_crlf_meta(buf, pe + 1) { Ok(v) => v, Err(e) => break $lbl Err(e) }
            }; if $fused { meta.strict_crlf &= crlf; } Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok)) }}; }
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[cold]
#[inline(never)]
unsafe fn parse_headers_avx2_32_compat<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Result<(usize, usize), (Error, usize)> {
    packed_headers_avx2_eager!(@body_compat 32, u32, buf, pos, hstart, hend)
}
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn restore_compat_count<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], written: usize) {
    let lim = written.min(headers.len());
    for h in &mut headers[..lim] {
        h.write(crate::EMPTY_HEADER);
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cold]
#[inline(never)]
fn restore_compat_written<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], raw: u64, extra: usize) {
    let written = (((raw >> 16) & 0xFFFF_FFFF) as usize).max(extra);
    restore_compat_count(headers, written);
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_request_avx2_compat<'b>(buf: &'b [u8], out: &mut RequestHead, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> u64 {
    debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= buf.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
    unsafe {
        let (m, p, ver, pos, _, _) = match parse_request_line_avx2_body!('rline, false, buf) {
            Ok(v) => v,
            Err(e) => {
                crate::span::reset_request_head(out);
                return pack_compat_err(e, 0);
            }
        };
        (out.method, out.path, out.version) = (m, p, ver);
        match parse_headers_avx2_compat(buf, pos, hstart, hend) {
            Ok((end, count)) => {
                out.count = count;
                end as u64
            }
            Err((e, written)) => {
                crate::span::reset_request_head(out);
                pack_compat_err(e, written)
            }
        }
    }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_response_avx2_compat<'b>(buf: &'b [u8], out: &mut ResponseHead, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> u64 {
    debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `buf.len() >= 32`.
    let (ver, code, r, pos, _, rasc) = match crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
        unsafe { scan_reason_fast_tier::<true>(b, rs) }
    }) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response_head(out);
            return pack_compat_err(e, 0);
        }
    };
    (out.version, out.code, out.reason) = (ver, code, r);
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `buf.len() >= 32`.
    match unsafe { parse_headers_avx2_compat(buf, pos, hstart, hend) } {
        Ok((end, count)) => {
            out.count = count;
            (end as u64) | ((rasc as u64) << 40)
        }
        Err((e, written)) => {
            crate::span::reset_response_head(out);
            pack_compat_err(e, written)
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
#[inline(never)]
unsafe fn parse_headers_avx2_compat<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Result<(usize, usize), (Error, usize)> {
    debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
    if pos < buf.len() {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= buf.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
        if let Ok((end, count)) = unsafe { parse_headers_avx2_ctl_fast::<crate::Header<'b>>(buf, pos, hstart, hend) } {
            return Ok((end, count));
        }
    }
    // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= buf.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
    unsafe { parse_headers_avx2_32_compat(buf, pos, hstart, hend) }
}
#[inline(always)]
pub(crate) fn dispatch_parse_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str, &'b str), Error> {
    let raw_headers = &mut *headers.buf;
    #[cfg(target_arch = "x86_64")]
    let mut short_written = 0usize;
    #[cfg(target_arch = "x86_64")]
    if (16..=80).contains(&buf.len()) {
        let (r, _) = parse_request_short_fast_into::<false, crate::Header<'b>>(buf, raw_headers);
        if (r & SHORT_OK_BIT) != 0 {
            let mlen = ((r >> 17) & 7) as u32;
            (out.method, out.path, out.version, out.count) = (Span { off: 0, len: mlen }, Span { off: mlen + 1, len: ((r >> 8) & 0xff) as u32 }, ((r >> 16) & 1) as u8, ((r >> 24) & 0xff) as usize);
            // SAFETY: short fast path validated `out.method`/`out.path` as in-bounds ASCII spans and initialized `out.count` headers.
            let (m, p) = unsafe {
                headers.set_init(out.count);
                (span_str_unchecked(buf, out.method), span_str_unchecked(buf, out.path))
            };
            return Ok(((r & 0xff) as usize, m, p));
        }
        short_written = if (r & SHORT_PARTIAL_BIT) != 0 { ((r >> 24) & 0xff) as usize } else { 0 };
    }
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2_only!({
            let hs = raw_headers.as_mut_ptr().cast::<crate::Header<'b>>();
            let raw = parse_request_avx2_compat(buf, out, hs, hs.add(raw_headers.len()));
            let res = unpack_parse_res(raw);
            if RESTORE_ON_ERR && res.is_err() {
                restore_compat_written(raw_headers, raw, short_written);
            }
            return res.map(|pos| {
                // SAFETY: `parse_request_avx2_compat` validated `out.method`/`out.path` as in-bounds ASCII spans and initialized `out.count` headers.
                headers.set_init(out.count);
                (pos, span_str_unchecked(buf, out.method), span_str_unchecked(buf, out.path))
            });
        });
    }
    let res = parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, raw_headers, |sp| dispatch_parse_raw(buf, out, sp).map(|pos| (pos, out.count))).map(|(pos, _)| pos);
    #[cfg(target_arch = "x86_64")]
    if RESTORE_ON_ERR && res.is_err() && short_written > 0 {
        restore_compat_count(raw_headers, short_written);
    }
    res.map(|pos| {
        // SAFETY: `dispatch_parse_raw` validated `out.method`/`out.path` as in-bounds ASCII spans and `parse_compat_in_place` initialized `out.count` headers.
        unsafe {
            headers.set_init(out.count);
            (pos, span_str_unchecked(buf, out.method), span_str_unchecked(buf, out.path))
        }
    })
}
define_dispatch! { fn dispatch_parse_response_simd_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> u64 { parse_response_tight, parse_response_avx2, parse_response_sse42, parse_response_neon, scalar_parse_response } }
#[inline(always)]
pub(crate) fn dispatch_parse_response_simd(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers.buf);
    let res = unpack_parse_res(dispatch_parse_response_simd_raw(buf, out, hs, he));
    if res.is_ok() {
        headers.set_init(out.count);
    }
    res
}
#[inline(always)]
fn dispatch_parse_response_ascii(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, bool), Error> {
    #[cfg(target_arch = "x86_64")]
    if (16..=80).contains(&buf.len()) {
        let r = parse_response_short_fast_into::<false, Header>(buf, headers);
        if (r & SHORT_OK_BIT) != 0 {
            (out.version, out.code, out.reason, out.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, ((r >> 8) & 0xff) as usize);
            return Ok(((r & 0xff) as usize, true));
        }
    }
    let (hs, he) = hdr_ptrs(headers);
    unpack_parse_res_ascii(dispatch_parse_response_simd_raw(buf, out, hs, he))
}
#[cold]
#[inline(never)]
fn reason_non_ascii_fallback(sl: &[u8]) -> &str {
    ascii_or_empty(sl)
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str), Error> {
    let raw_headers = &mut *headers.buf;
    #[cfg(target_arch = "x86_64")]
    let mut short_written = 0usize;
    #[cfg(target_arch = "x86_64")]
    if (16..=80).contains(&buf.len()) {
        let r = parse_response_short_fast_into::<false, crate::Header<'b>>(buf, raw_headers);
        if (r & SHORT_OK_BIT) != 0 {
            (out.version, out.code, out.reason, out.count) = (((r >> 26) & 1) as u8, ((r >> 16) & 0x3ff) as u16, Span { off: ((r >> 27) & 0x7f) as u32, len: ((r >> 34) & 0x7f) as u32 }, ((r >> 8) & 0xff) as usize);
            // SAFETY: short fast path proved `out.reason` is in-bounds ASCII and initialized `out.count` headers.
            let reason = unsafe {
                headers.set_init(out.count);
                span_str_unchecked(buf, out.reason)
            };
            return Ok(((r & 0xff) as usize, reason));
        }
        short_written = if (r & SHORT_PARTIAL_BIT) != 0 { ((r >> 8) & 0xff) as usize } else { 0 };
    }
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2_only!({
            let hs = raw_headers.as_mut_ptr().cast::<crate::Header<'b>>();
            let raw = parse_response_avx2_compat(buf, out, hs, hs.add(raw_headers.len()));
            let res = unpack_parse_res_ascii(raw);
            if RESTORE_ON_ERR && res.is_err() {
                restore_compat_written(raw_headers, raw, short_written);
            }
            return res.map(|(pos, ascii)| {
                headers.set_init(out.count);
                let sl = out.reason.as_slice(buf);
                // SAFETY: `ascii` is `true` only when SIMD scanning proved every byte of `out.reason` is ASCII.
                let reason = if ascii { ascii_str_unchecked(sl) } else { reason_non_ascii_fallback(sl) };
                (pos, reason)
            });
        });
    }
    let res = parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, raw_headers, |sp| dispatch_parse_response_ascii(buf, out, sp).map(|r| (r, out.count))).map(|(r, _)| r);
    #[cfg(target_arch = "x86_64")]
    if RESTORE_ON_ERR && res.is_err() && short_written > 0 {
        restore_compat_count(raw_headers, short_written);
    }
    res.map(|(pos, ascii)| {
        let sl = out.reason.as_slice(buf);
        // SAFETY: `parse_compat_in_place` initialized `out.count` headers, and `ascii` is `true` only when `out.reason` was validated ASCII.
        unsafe {
            headers.set_init(out.count);
            let reason = if ascii { ascii_str_unchecked(sl) } else { reason_non_ascii_fallback(sl) };
            (pos, reason)
        }
    })
}
#[inline(always)]
pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_response_ascii(buf, out, headers.buf).map(|(p, _)| p);
    if res.is_ok() {
        headers.set_init(out.count);
    }
    res
}
define_dispatch! { fn dispatch_parse_fused_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) { parse_request_tight_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_neon_fused, scalar_parse_request_fused } }
define_dispatch! { fn dispatch_parse_response_fused_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) { parse_response_tight_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_neon_fused, scalar_parse_response_fused } }
#[inline]
fn finish_fallback_fused(buf: &[u8], pos: usize, meta: HeadMeta, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, u64), u64> {
    let head_bits = pack_fused(0, 0, false, meta);
    match swar_parse_headers_into_const(buf, pos, headers) {
        Ok((end, count, crlf, us_idx, _, _)) => Ok((count, (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) })),
        Err(e) => Err(pack_fused_err(e)),
    }
}
#[cold]
#[inline(never)]
fn fallback_parse_request_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>], state: u64) -> (u64, u64) {
    if state != 0 {
        return match continue_parse_fused(buf, headers, state) {
            Ok((count, bits)) => {
                out.count = count;
                (bits, 0)
            }
            Err(e) => {
                crate::span::reset_request_head(out);
                (e, 0)
            }
        };
    }
    let (m, p, ver, pos, meta) = match crate::span::parse_request_line_meta(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_request_head(out);
            return (pack_fused_err(e), 0);
        }
    };
    (out.method, out.path, out.version) = (m, p, ver);
    match finish_fallback_fused(buf, pos, meta, headers) {
        Ok((count, bits)) => {
            out.count = count;
            (bits, 0)
        }
        Err(e) => {
            crate::span::reset_request_head(out);
            (e, 0)
        }
    }
}
#[cold]
#[inline(never)]
fn fallback_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>], state: u64) -> (u64, u64) {
    if state != 0 {
        return match continue_parse_fused(buf, headers, state) {
            Ok((count, bits)) => {
                out.count = count;
                (bits, 0)
            }
            Err(e) => {
                crate::span::reset_response_head(out);
                (e, 0)
            }
        };
    }
    let (ver, code, r, pos, meta, _) = match crate::span::parse_response_line_meta_scalar(buf, 0) {
        Ok(v) => v,
        Err(e) => {
            crate::span::reset_response_head(out);
            return (pack_fused_err(e), 0);
        }
    };
    (out.version, out.code, out.reason) = (ver, code, r);
    match finish_fallback_fused(buf, pos, meta, headers) {
        Ok((count, bits)) => {
            out.count = count;
            (bits, 0)
        }
        Err(e) => {
            crate::span::reset_response_head(out);
            (e, 0)
        }
    }
}
#[cold]
#[inline(never)]
fn continue_parse_fused(buf: &[u8], headers: &mut [MaybeUninit<Header>], state: u64) -> Result<(usize, u64), u64> {
    let pos = (state & 0xff_ffff) as usize;
    let count = ((state >> 24) & 0xffff) as usize;
    let head_bits = state & (0x3fu64 << 40);
    let all_crlf = ((state >> 46) & 1) != 0;
    let us_idx = if all_crlf { count } else { usize::MAX };
    match swar_parse_headers_into_const(buf, pos, &mut headers[count..]) {
        Ok((end, more, tail_crlf, _, _, _)) => {
            let final_count = count + more;
            let final_crlf = all_crlf & tail_crlf;
            let final_us_idx = if us_idx != usize::MAX {
                us_idx
            } else {
                // SAFETY: `swar_parse_headers_into_const` initialized `headers[count..final_count]`.
                let tail = unsafe { assume_init_slice(&headers[count..], more) };
                tail.iter().position(|h| h.name.as_slice(buf).contains(&b'_')).map_or(final_count, |i| count + i)
            };
            Ok((final_count, (end as u64) | ((final_us_idx as u64) << FUSED_US_SHIFT) | if final_crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) }))
        }
        Err(e) => Err(pack_fused_err(e)),
    }
}
#[inline(always)]
pub(crate) fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    let r = dispatch_parse_fused_raw(buf, out, hs, he);
    let res = if (r.0 & FUSED_ERR_BIT) == 0 {
        out.count = ((r.0 >> 46) & 0xffff) as usize;
        r
    } else if r.0 == FUSED_FALLBACK_ERR {
        fallback_parse_request_fused(buf, out, headers.buf, r.1)
    } else {
        crate::span::reset_request_head(out);
        r
    };
    if (res.0 & FUSED_ERR_BIT) == 0 {
        headers.set_init(out.count);
    }
    res
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    let r = dispatch_parse_response_fused_raw(buf, out, hs, he);
    let res = if (r.0 & FUSED_ERR_BIT) == 0 {
        out.count = ((r.0 >> 46) & 0xffff) as usize;
        r
    } else if r.0 == FUSED_FALLBACK_ERR {
        fallback_parse_response_fused(buf, out, headers.buf, r.1)
    } else {
        crate::span::reset_response_head(out);
        r
    };
    if (res.0 & FUSED_ERR_BIT) == 0 {
        headers.set_init(out.count);
    }
    res
}
def_avx2_fn!(x64 fn parse_headers_short_avx2['b, H: HeaderOut<'b>](buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> Result<(usize, usize), usize> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `32 <= buf.len() <= 64`.
    unsafe {
        let (vm, nm) = short_masks_from_avx2(buf.as_ptr(), buf.len(), 0);
        parse_short_headers_loop::<false, false, 0, H>(buf, headers, 0, vm, nm).map(|(e, c, _, _)| (e, c)).map_err(|(_, c)| c)
    }
});
#[cfg(target_arch = "x86_64")]
#[inline]
fn parse_headers_short_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], headers: &mut [MaybeUninit<H>]) -> Result<(usize, usize), usize> {
    if !allow_sse2_fast() {
        return Err(0);
    }
    let len = buf.len();
    if !(16..=64).contains(&len) {
        return Err(0);
    }
    if len >= 32 {
        dispatch_avx2!(return parse_headers_short_avx2::<H>(buf, headers));
    }
    // SAFETY: SSE2 is baseline on x86_64 and `16 <= len <= 64`.
    unsafe {
        let (vm, nm) = short_masks_from(buf.as_ptr(), len, 0);
        parse_short_headers_loop::<false, false, 0, H>(buf, headers, 0, vm, nm).map(|(e, c, _, _)| (e, c)).map_err(|(_, c)| c)
    }
}
cfg_tier!(avx2 #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")] #[inline(never)] unsafe fn parse_headers_avx2_at(b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        #[cfg(target_arch = "x86_64")] { if b.len() >= 64 { packed_headers_avx2_eager!(@body 64, u64, false, false, b, pos, hstart, hend) } else {
            // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `b.len() >= 32`.
            unsafe { parse_headers_avx2_32_eager(b, pos, hstart, hend) } } }
        #[cfg(target_arch = "x86")] { packed_headers_avx2_eager!(@body 32, u32, false, false, b, pos, hstart, hend) } });
#[inline(always)]
fn dispatch_parse_headers_from_raw(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    if pos == 0
        && let Ok(r) = parse_headers_short_fast(buf, headers)
    {
        return Ok(r);
    }
    let r = 'd: {
        dispatch_simd!(buf.len(), avx512: break 'd avx512_parse_headers_into::<false, false>(buf, pos, headers), avx2: { let (hs, he) = hdr_ptrs(headers); break 'd parse_headers_avx2_at(buf, pos, hs, he) }, sse42: break 'd sse42_parse_headers_into::<false, false>(buf, pos, headers), neon: break 'd neon_parse_headers_into::<false, false>(buf, pos, headers));
        swar_parse_headers_into_const(buf, pos, headers)
    };
    r.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_from(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    let res = dispatch_parse_headers_from_raw(buf, pos, headers.buf);
    if let Ok((_, cnt)) = res {
        headers.set_init(cnt);
    }
    res
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    dispatch_parse_headers_from(buf, 0, headers)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn swar_parse_headers_tail(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>, cnt: usize) -> Result<(usize, bool), Error> {
    let (end, more, crlf, _, _, _) = swar_parse_headers_into_const(buf, pos, &mut headers.buf[cnt..])?;
    headers.set_init(cnt + more);
    Ok((end, crlf))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_compat<'b>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    let mut short_written = 0usize;
    #[cfg(target_arch = "x86_64")]
    if (16..=64).contains(&buf.len()) {
        match parse_headers_short_fast(buf, headers) {
            Ok(v) => return Ok(v),
            Err(w) => short_written = w,
        }
    }
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2!({
            let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            return match parse_headers_avx2_compat(buf, 0, hs, hs.add(headers.len())) {
                Ok(v) => Ok(v),
                Err((e, written)) => {
                    restore_compat_count(headers, written.max(short_written));
                    Err(e)
                }
            };
        });
    }
    let res = parse_compat_in_place::<true, _>(buf, headers, |sp| dispatch_parse_headers_from_raw(buf, 0, sp));
    #[cfg(target_arch = "x86_64")]
    if res.is_err() && short_written > 0 {
        restore_compat_count(headers, short_written);
    }
    res
}
cfg_tier!(avx512 #[inline(always)] fn path_scan_short_16(buf: &[u8], pstart: usize) -> Result<Result<usize, usize>, Error> { let (total, mut q, limit) = (buf.len(), pstart, pstart + 16);
        while q + 8 <= total && q + 8 <= limit { let stop = path_stop_mask(read_le_u64(buf, q)); if stop != 0 { let at = q + ((stop.trailing_zeros() as usize) >> 3); return if buf[at] == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) }; } q += 8; }
        while q < total && q < limit { let b = buf[q]; if b == b' ' { return Ok(Ok(q)); } ensure!((33..=126).contains(&b), Error::Invalid); q += 1; } Ok(Err(q)) });
define_tier_pair! { cfg: cfg(target_arch = "x86_64"), tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"), assume_avx2: true, req: (parse_request_tight, parse_request_tight_fused, |b, FUSED| {
// SAFETY: AVX-512F/BW/VL enabled on this function.
unsafe { parse_request_line_masks::<FUSED>(b) } }), resp: (parse_response_tight, parse_response_tight_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: AVX-512F/BW/VL enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 64 { swar_parse_headers_into_const(b, p, h) } else { avx512_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
cfg_tier!(avx512 define_packed_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] fn avx512_parse_headers_into, avx512, 64););
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
define_packed_headers_into!(#[target_feature(enable = "sse4.2")] #[inline] fn sse42_parse_headers_into, sse42, 16);
cfg_tier!(avx2 macro_rules! checked_headers_avx2_body {
    ($w:tt, $mty:ty, $sl:expr, $hs:expr, |$ptr:ident, $pos:ident, $cp:ident, $le:ident| $on_hdr:expr) => {{
        let sl = $sl;
        let (he, $ptr, mut $pos) = (sl.len(), sl.as_ptr(), $hs);
        avx2_init_sc!(sc, TCHAR_A.as_ptr());
        let mut bs = $pos.min(he - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, $ptr, bs, bn, bv);
        'chk: {
            while $pos < he {
                if $pos >= bs + $w {
                    bs = $pos.min(he - $w);
                    packed_headers_avx2_eager!(@load_both $w, sc, $ptr, bs, bn, bv);
                }
                let off = $pos - bs;
                let (nm, vm) = (bn >> off, bv >> off);
                let ($cp, refilled) = if nm != 0 {
                    ($pos + nm.trailing_zeros() as usize, false)
                } else {
                    let mut sp = bs + $w;
                    let c = loop {
                        if sp >= he {
                            break 'chk Err(Error::Invalid);
                        }
                        bs = sp.min(he - $w);
                        packed_headers_avx2_eager!(@load_both $w, sc, $ptr, bs, bn, bv);
                        let m = bn >> (sp - bs);
                        if m != 0 {
                            break sp + m.trailing_zeros() as usize;
                        }
                        sp = bs + $w;
                    };
                    (c, true)
                };
                if $cp == $pos || *$ptr.add($cp) != b':' {
                    break 'chk Err(Error::Invalid);
                }
                let ($le, _, next_pos) = if !refilled
                    && vm != 0
                    && {
                        let at = $pos + vm.trailing_zeros() as usize;
                        at + 1 < he && core::ptr::read_unaligned($ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n")
                    } {
                    let at = $pos + vm.trailing_zeros() as usize;
                    (at, true, at + 2)
                } else {
                    let mut sp = if !refilled && vm == 0 { bs + $w } else { $cp + 1 };
                    packed_headers_avx2_eager!(@scan_val_loop $w, sc, $ptr, he, sp, bs, bn, bv, break 'chk Err(Error::Invalid), |_cr| break 'chk Err(Error::Invalid), break 'chk Err(Error::Invalid))
                };
                $on_hdr;
                $pos = next_pos;
            }
            Ok(())
        }
    }};
});
def_avx2_fn!(noinline fn checked_lookup_avx2(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (nlen, mut found) = (name.len(), None);
    let (fm0, t0) = if nlen > 0 { fold_byte(name[0]) } else { (0, 0) };
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `sl.len() >= 32`.
    unsafe {
        checked_headers_avx2_body!(32, u32, sl, hs, |ptr, pos, cp, le| {
            if found.is_none() && cp - pos == nlen && (nlen == 0 || (*ptr.add(pos) | fm0) == t0) && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
        })?;
    }
    Ok(found)
});
def_avx2_fn!(noinline_x64 fn parse_header_block_avx2_64(sl: &[u8], hs: usize, start_slot: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = start_slot;
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `sl.len() >= 64`.
    unsafe {
        checked_headers_avx2_body!(64, u64, sl, hs, |ptr, pos, cp, le| {
            if slot >= out.len() {
                return Err(Error::TooManyHeaders);
            }
            let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
            slot += 1;
        })?;
    }
    Ok(slot)
});
def_avx2_fn!(noinline fn parse_header_block_avx2(sl: &[u8], hs: usize, start_slot: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = start_slot;
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `sl.len() >= 32`.
    unsafe {
        checked_headers_avx2_body!(32, u32, sl, hs, |ptr, pos, cp, le| {
            if slot >= out.len() {
                return Err(Error::TooManyHeaders);
            }
            let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
            slot += 1;
        })?;
    }
    Ok(slot)
});
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
unsafe fn parse_header_block_sse42(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `sl.len() >= 16` with `hs < sl.len()`.
    unsafe {
        let (he, ptr, mut pos, mut slot) = (sl.len(), sl.as_ptr(), hs, 0usize);
        simd_block_scanner!(@init sse42, sc, TCHAR_A.as_ptr(), be, bn, bv, ms);
        while pos < he {
            let mut sp = pos;
            let cp = simd_block_scanner!(@scan_name sse42, 16, sc, ptr, he, sp, be, bn, bv, ms, return Err(Error::Invalid));
            if cp == pos || *ptr.add(cp) != b':' {
                return Err(Error::Invalid);
            }
            if slot >= out.len() {
                return Err(Error::TooManyHeaders);
            }
            let mut vsp = cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let (le, _, next_pos) = simd_block_scanner!(@scan_value sse42, 16, sc, ptr, he, vsp, be, bv, ms, return Err(Error::Invalid), |_cr| return Err(Error::Invalid));
            let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
            slot += 1;
            pos = next_pos;
        }
        Ok(slot)
    }
}
pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (sl, nlen, mut found) = (&buf[..he], name.len(), None);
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
cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline(never)] unsafe fn parse_request_line_masks_long(buf: &[u8], mut bs: usize) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL enabled; loads stay within `0..tot`.
        unsafe { let (tot, sp_v, del_v, hi_v) = (buf.len(), _mm512_set1_epi8(32), _mm512_set1_epi8(127), _mm512_set1_epi8(-128)); while bs < tot {
                let (dat, keep) = if bs + 64 <= tot { (_mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i), u64::MAX) } else { let k = (1u64 << (tot - bs)) - 1; (_mm512_maskz_loadu_epi8(k, buf.as_ptr().add(bs) as *const i8), k) };
                let (sp_m, bad_m, hi_m) = (_mm512_cmpeq_epu8_mask(dat, sp_v) & keep, (_mm512_cmplt_epu8_mask(dat, sp_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep, _mm512_cmpge_epu8_mask(dat, hi_v) & keep);
                if sp_m != 0 { let s = sp_m.trailing_zeros() as usize; return if (bad_m != 0 && (bad_m.trailing_zeros() as usize) < s) || (s > 0 && (hi_m & ((1u64 << s) - 1)) != 0) { Err(Error::Invalid) } else { Ok(bs + s) }; }
                ensure!(bad_m == 0 && hi_m == 0, Error::Invalid); bs += 64; } Err(Error::Incomplete) } } #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
    unsafe fn parse_request_line_masks<const FUSED: bool>(buf: &[u8]) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> { let (ms, ps, mut meta) = crate::span::request_line_prefix_meta::<FUSED>(buf, 0)?;
        let pe = match path_scan_short_16(buf, ps) { Ok(Ok(pe)) if pe > ps => pe, Ok(Err(q)) => {
            // SAFETY: AVX-512F/BW/VL enabled on this function.
            unsafe { parse_request_line_masks_long(buf, q) }? }, _ => return Err(Error::Invalid) }; let (v, pos, crlf) = crate::span::version_and_crlf_meta(buf, pe + 1)?;
        if FUSED { meta.strict_crlf &= crlf; } Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, false)) });
#[cfg(any(target_arch = "x86", all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))))))]
#[cold]
#[inline(never)]
fn path_scan_tail(buf: &[u8], q: usize, ps: usize) -> Result<usize, Error> {
    match path_scan(buf, q) {
        PathScan::Space(p) if p > ps => Ok(p),
        PathScan::Eof => Err(Error::Incomplete),
        _ => Err(Error::Invalid),
    }
}
#[cfg(target_arch = "x86_64")]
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
            // SAFETY: `$hs..$he` is a valid mutable slice of `Header`.
            swar_parse_headers_into_const($b, $p, unsafe { uninit_headers_from_raw($hs, $he) })
        } else if $fused {
            #[cfg(target_arch = "x86_64")]
            {
                if $p < $t {
                    // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= $t <= MAX_TOTAL`, `$p < $t`, and `$hs..$he` is valid for writes.
                    unsafe {
                        match parse_headers_avx2_ctl_fused::<$is_resp>($b, $p, $hs, $he) {
                            Ok((end, cnt, sec_mask)) => Ok((end, cnt, true, cnt, sec_mask, cnt <= 64)),
                            Err((line_start, written)) if written > 0 && line_start <= 0xff_ffff && written <= 0xffff => Ok((0, written, true, line_start, 0, false)),
                            Err(_) => parse_headers_avx2_32_fused::<$is_resp>($b, $p, $hs, $he),
                        }
                    }
                } else {
                    Err(Error::Incomplete)
                }
            }
            #[cfg(target_arch = "x86")]
            {
                packed_headers_avx2_eager!(@body 32, u32, true, true, $is_resp, $b, $p, $hs, $he)
            }
        } else {
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= $t <= MAX_TOTAL`, and `$hs..$he` is valid for writes.
                unsafe {
                    if $p < $t
                        && let Ok((end, cnt)) = parse_headers_avx2_ctl_fast::<Header>($b, $p, $hs, $he)
                    {
                        Ok((end, cnt, true, cnt, 0, false))
                    } else {
                        parse_headers_avx2_32_eager($b, $p, $hs, $he)
                    }
                }
            }
            #[cfg(target_arch = "x86")]
            {
                packed_headers_avx2_eager!(@body 32, u32, false, false, $b, $p, $hs, $he)
            }
        }
    }};
}
define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))), tf: target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), assume_avx2: true, req: (parse_request_avx2, parse_request_avx2_fused, |b, FUSED| {
// SAFETY: AVX2+BMI1+BMI2 enabled on this function.
unsafe { parse_request_line_avx2_body!('rline, FUSED, b) } }), resp: (parse_response_avx2, parse_response_avx2_fused), headers: |b, t, p, hs, he, FUSED| avx2_tier_headers!(b, t, p, hs, he, FUSED, IS_RESP) }
define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))), tf: target_feature(enable = "sse4.2"), assume_avx2: false, req: (parse_request_sse42, parse_request_sse42_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))), resp: (parse_response_sse42, parse_response_sse42_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: SSE4.2 is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 16 { swar_parse_headers_into_const(b, p, h) } else { sse42_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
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
#[inline]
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
                } else if cnt < 64 && ((sec_len_mask >> nlen) & 1) != 0 && marbhttp_header_secure::_swar::maybe_security_header_first(nlen, buf[ns]) {
                    sec_mask |= 1u64 << cnt;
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
cfg_tier!(avx2 macro_rules! parse_headers_avx2_resume_body {
        ($fused:expr, $w:tt, $mty:ty, $buf:expr, $pos:expr, $headers:expr, $cur:expr, $cnt:expr, $sec_len_mask:expr) => {{
            const FUSED: bool = $fused;
            let (buf, mut pos, headers, cur, mut cnt, sec_len_mask) = ($buf, $pos, $headers, $cur, $cnt, $sec_len_mask);
            let (total, ptr, hcap) = (buf.len(), buf.as_ptr(), headers.len());
            let (mut fl, mut sec_mask) = if FUSED { (cur.flags, cur.sec_mask) } else { (0u8, 0u64) };
            ensure!(cnt <= hcap && pos <= total && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 31, Error::Invalid);
            let (hp, hs, ha) = if cur.offset as usize == pos { let (p, s, a) = (cur.phase, cur.scan as usize, cur.aux as usize); ensure!(p == 0 || (p == 1 && s >= pos && s <= total) || (p == 2 && a > pos && a < total && *ptr.add(a) == b':' && s > a && s <= total), Error::Invalid); (p, s, a) } else { (0, 0, 0) };
            macro_rules! save_inc { ($p:expr, $s:expr, $a:expr) => {{ *cur = ParseCursor { offset: pos as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, sec_mask: if FUSED { sec_mask } else { cur.sec_mask }, flags: if FUSED { fl } else { cur.flags } }; return Err(Error::Incomplete); }}; }
            macro_rules! rec_sec { ($nlen:expr) => { if FUSED { if $nlen >= 64 { fl |= crate::span::CUR_LONG_NAME; } else if cnt < 64 && ((sec_len_mask >> $nlen) & 1) != 0 && marbhttp_header_secure::_swar::maybe_security_header_first($nlen, *ptr.add(pos)) { sec_mask |= 1u64 << cnt; } } }; }
            let mut stop_us = FUSED && (fl & crate::span::CUR_US) == 0;
            let mut sc = (_mm256_set1_epi8(1), _mm256_set1_epi8(33), _mm256_set1_epi8(15), _mm256_setzero_si256(), _mm256_broadcastsi128_si256(_mm_loadu_si128((if stop_us { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() }).cast())), _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())));
            let mut bs = (if hp != 0 { hs } else { pos }).min(total - $w); let (mut bn, mut bv): ($mty, $mty); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); macro_rules! scan_val_resume { ($cp:expr, $val_start:expr) => {{
                let val_res: Result<(usize, bool, usize), (Error, usize)> = 'val: { let mut sp = $val_start; Ok(packed_headers_avx2_eager!(@scan_val_loop $w, sc, ptr, total, sp, bs, bn, bv, break 'val Err((Error::Incomplete, total)), |cr_at| break 'val Err((Error::Incomplete, cr_at)), break 'val Err((Error::Invalid, 0)))) };
                let (le, is_cr, next_pos) = match val_res { Ok(v) => v, Err((Error::Incomplete, sc_at)) => save_inc!(2, sc_at, $cp), Err((e, _)) => return Err(e) };
                if FUSED && !is_cr { fl |= crate::span::CUR_NON_CRLF; } let ((vs, ve), nlen) = (trim_ows_fast::<false>(ptr, $cp, le), $cp - pos); rec_sec!(nlen);
                debug_assert!(cnt < hcap); *headers.as_mut_ptr().add(cnt) = Header { name: Span { off: pos as u32, len: nlen as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } }; cnt += 1; pos = next_pos; }}; } macro_rules! scan_name_slow { ($nsp_init:expr) => {{
                let mut nsp = $nsp_init; loop { if nsp >= bs + $w { if nsp >= total { if cnt >= hcap { return Err(Error::TooManyHeaders); } save_inc!(1, total, 0); } bs = nsp.min(total - $w); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); }
                    let nm = bn >> (nsp - bs);
                    let cpos = if nm != 0 { nsp + nm.trailing_zeros() as usize } else { let mut sp = bs + $w; loop { if sp >= total { if cnt >= hcap { return Err(Error::TooManyHeaders); } save_inc!(1, total, 0); } bs = sp.min(total - $w); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); let m = bn >> (sp - bs); if m != 0 { break sp + m.trailing_zeros() as usize; } sp = bs + $w; } };
                    let b = *ptr.add(cpos); if cpos == pos {
                        if b == b'\r' { if pos + 1 >= total { save_inc!(0, 0, 0); } else if *ptr.add(pos + 1) != b'\n' { return Err(Error::Invalid); } else { pos += 2; if FUSED { cur.flags = fl; cur.sec_mask = sec_mask; } return Ok((pos, cnt)); } }
                        if b == b'\n' { if FUSED { fl |= crate::span::CUR_NON_CRLF; cur.flags = fl; cur.sec_mask = sec_mask; } pos += 1; return Ok((pos, cnt)); }
                        if FUSED && stop_us && b == b'_' { if cnt >= hcap { return Err(Error::TooManyHeaders); } fl |= crate::span::CUR_US; stop_us = false; sc.4 = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast())); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); nsp = cpos + 1; continue; } return Err(Error::Invalid);
                    }
                    if cnt >= hcap { return Err(Error::TooManyHeaders); }
                    if b == b':' { break cpos; }
                    if FUSED && stop_us && b == b'_' { fl |= crate::span::CUR_US; stop_us = false; sc.4 = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast())); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); nsp = cpos + 1; continue; } return Err(Error::Invalid);
                } }}; }
                if hp != 0 { let (cp, val_start) = if hp == 2 { if cnt >= hcap { return Err(Error::TooManyHeaders); } (ha, hs) } else { let c = scan_name_slow!(hs); (c, c + 1) }; scan_val_resume!(cp, val_start); } loop {
                if pos >= total { save_inc!(0, 0, 0); }
                if pos >= bs + $w { bs = pos.min(total - $w); packed_headers_avx2_eager!(@load_both $w, sc, ptr, bs, bn, bv); } let off = pos - bs; let (nm, vm) = (bn >> off, bv >> off);
                let (cp, val_start) = if nm != 0 { let c = pos + nm.trailing_zeros() as usize; let b = *ptr.add(c); if c != pos && b == b':' { if cnt >= hcap { return Err(Error::TooManyHeaders); }
                        if vm != 0 { let at = pos + vm.trailing_zeros() as usize; if at + 1 < total && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") { let ((vs, ve), nlen) = (trim_ows_fast::<false>(ptr, c, at), c - pos); rec_sec!(nlen); *headers.as_mut_ptr().add(cnt) = Header { name: Span { off: pos as u32, len: nlen as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } }; cnt += 1; pos = at + 2; continue; } }
                        (c, if vm == 0 { bs + $w } else { c + 1 }) } else { let c = scan_name_slow!(pos); (c, c + 1) } } else { let c = scan_name_slow!(bs + $w); (c, c + 1) }; scan_val_resume!(cp, val_start); } }}; });
def_avx2_fn!(noinline_x64 fn parse_headers_avx2_resume_64(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 64`.
    unsafe { parse_headers_avx2_resume_body!(false, 64, u64, buf, pos, headers, cur, cnt, 0) }
});
def_avx2_fn!(noinline fn parse_headers_avx2_resume_32(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize) -> Result<(usize, usize), Error> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 32`.
    unsafe { parse_headers_avx2_resume_body!(false, 32, u32, buf, pos, headers, cur, cnt, 0) }
});
def_avx2_fn!(noinline_x64 fn parse_headers_avx2_resume_64_fused(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 64`.
    unsafe { parse_headers_avx2_resume_body!(true, 64, u64, buf, pos, headers, cur, cnt, sec_len_mask) }
});
def_avx2_fn!(noinline fn parse_headers_avx2_resume_32_fused(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 32`.
    unsafe { parse_headers_avx2_resume_body!(true, 32, u32, buf, pos, headers, cur, cnt, sec_len_mask) }
});
#[cold]
#[inline(never)]
fn swar_parse_headers_resume(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    // SAFETY: `SwarHeaderScanner` requires no special CPU features.
    unsafe { parse_headers_with::<true, false, SwarHeaderScanner>(buf, pos, slice_as_uninit_mut(headers), cur, cnt, sec_len_mask) }.map(|(p, c, _, _)| (p, c))
}
cfg_tier!(avx2 macro_rules! parse_headers_avx2_partial_body {
    ($w:tt, $mty:ty, $relaxed:expr, $buf:expr, $pos:expr, $headers:expr, $cnt:expr) => {{
        let (buf, mut pos, headers, mut cnt) = ($buf, $pos, $headers, $cnt);
        let (total, ptr, hcap) = (buf.len(), buf.as_ptr(), headers.len());
        if pos >= total {
            return PartialHeaders::Incomplete(pos, cnt);
        }
        let hptr = headers.as_mut_ptr().cast::<Header>();
        avx2_init_sc!(sc, TCHAR_A.as_ptr());
        let mut block_start = pos.min(total - $w);
        let (mut bn, mut bv): ($mty, $mty);
        packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
        loop {
            while pos - block_start < $w {
                let off = pos - block_start;
                let nm = bn >> off;
                let (cp, mut vsp) = if nm != 0 {
                    let nlen = nm.trailing_zeros() as usize;
                    let (cp, b) = (pos + nlen, *ptr.add(pos + nlen));
                    if nlen == 0 {
                        if b == b'\r' {
                            if pos + 1 >= total {
                                return PartialHeaders::Incomplete(pos, cnt);
                            } else if *ptr.add(pos + 1) != b'\n' {
                                return PartialHeaders::Stop(pos, cnt);
                            } else {
                                return PartialHeaders::Done(pos + 2, cnt);
                            }
                        }
                        if b == b'\n' {
                            return PartialHeaders::Done(pos + 1, cnt);
                        }
                        return PartialHeaders::Stop(pos, cnt);
                    }
                    if cnt >= hcap {
                        return PartialHeaders::TooManyHeaders(pos, cnt);
                    }
                    if b != b':' {
                        return PartialHeaders::Stop(pos, cnt);
                    }
                    let vm = bv >> off;
                    if vm != 0 {
                        let at = pos + vm.trailing_zeros() as usize;
                        if at + 1 < total && core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let (vs, ve) = trim_ows_fast::<$relaxed>(ptr, cp, at);
                            write_header_at(hptr.add(cnt), pos, cp, vs, ve);
                            cnt += 1;
                            pos = at + 2;
                            continue;
                        }
                    }
                    (cp, if vm == 0 { block_start + $w } else { cp + 1 })
                } else {
                    let mut sp = block_start + $w;
                    let cp = loop {
                        if sp >= total {
                            return if cnt >= hcap { PartialHeaders::TooManyHeaders(pos, cnt) } else { PartialHeaders::Incomplete(pos, cnt) };
                        }
                        block_start = sp.min(total - $w);
                        packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
                        let comb = bn >> (sp - block_start);
                        if comb != 0 {
                            break sp + comb.trailing_zeros() as usize;
                        }
                        sp = block_start + $w;
                    };
                    if cnt >= hcap {
                        return PartialHeaders::TooManyHeaders(pos, cnt);
                    }
                    if *ptr.add(cp) != b':' {
                        return PartialHeaders::Stop(pos, cnt);
                    }
                    (cp, cp + 1)
                };
                let (eol_pos, next_pos) = loop {
                    if vsp >= block_start + $w {
                        if vsp >= total {
                            return PartialHeaders::Incomplete(pos, cnt);
                        }
                        if 'vr_wrap: {
                            packed_headers_avx2_eager!(@val_refill 'vr_wrap, $w, sc, ptr, total, vsp, block_start, bn, bv);
                            Ok::<(), Error>(())
                        }
                        .is_err()
                        {
                            return PartialHeaders::Incomplete(pos, cnt);
                        }
                    }
                    let comb = bv >> (vsp - block_start);
                    if comb == 0 {
                        vsp = block_start + $w;
                        continue;
                    }
                    let at = vsp + comb.trailing_zeros() as usize;
                    if at + 1 < total {
                        let w = core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le();
                        if w == u16::from_le_bytes(*b"\r\n") {
                            break (at, at + 2);
                        }
                        let b = w as u8;
                        if b == b'\n' {
                            break (at, at + 1);
                        }
                        if $relaxed {
                            if b != 0 && b != b'\r' {
                                vsp = at + 1;
                                continue;
                            }
                        } else if b == b'\t' || b >= 0x80 {
                            vsp = at + 1;
                            continue;
                        }
                        return PartialHeaders::Stop(pos, cnt);
                    }
                    match *ptr.add(at) {
                        b'\n' => break (at, at + 1),
                        b'\r' => return PartialHeaders::Incomplete(pos, cnt),
                        0 if $relaxed => return PartialHeaders::Stop(pos, cnt),
                        _ if $relaxed => return PartialHeaders::Incomplete(pos, cnt),
                        b'\t' | 0x80..=0xff => return PartialHeaders::Incomplete(pos, cnt),
                        _ => return PartialHeaders::Stop(pos, cnt),
                    }
                };
                let (vs, ve) = trim_ows_fast::<$relaxed>(ptr, cp, eol_pos);
                write_header_at(hptr.add(cnt), pos, cp, vs, ve);
                cnt += 1;
                pos = next_pos;
            }
            if pos >= total {
                return PartialHeaders::Incomplete(pos, cnt);
            }
            block_start = pos.min(total - $w);
            packed_headers_avx2_eager!(@load_both $w, sc, ptr, block_start, bn, bv);
        }
    }};
});
def_avx2_fn!(noinline_x64 fn parse_headers_avx2_partial_64[const RELAXED: bool](buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>], cnt: usize) -> PartialHeaders {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 64`.
    unsafe { parse_headers_avx2_partial_body!(64, u64, RELAXED, buf, pos, headers, cnt) }
});
def_avx2_fn!(noinline fn parse_headers_avx2_partial_32[const RELAXED: bool](buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>], cnt: usize) -> PartialHeaders {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf.len() >= 32`.
    unsafe { parse_headers_avx2_partial_body!(32, u32, RELAXED, buf, pos, headers, cnt) }
});
#[inline]
pub(crate) fn dispatch_parse_headers_partial(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>, cnt: usize, relaxed: bool) -> PartialHeaders {
    let raw = &mut *headers.buf;
    let res = {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let mut simd_res: Option<PartialHeaders> = None;
        #[cfg(target_arch = "x86_64")]
        if buf.len() >= 64 {
            dispatch_avx2!(simd_res = Some(if relaxed { parse_headers_avx2_partial_64::<true>(buf, pos, raw, cnt) } else { parse_headers_avx2_partial_64::<false>(buf, pos, raw, cnt) }));
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if simd_res.is_none() && buf.len() >= 32 {
            dispatch_avx2!(simd_res = Some(if relaxed { parse_headers_avx2_partial_32::<true>(buf, pos, raw, cnt) } else { parse_headers_avx2_partial_32::<false>(buf, pos, raw, cnt) }));
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let Some(r) = simd_res {
            r
        } else if relaxed {
            swar_parse_headers_partial::<true>(buf, pos, raw, cnt)
        } else {
            swar_parse_headers_partial::<false>(buf, pos, raw, cnt)
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        if relaxed {
            swar_parse_headers_partial::<true>(buf, pos, raw, cnt)
        } else {
            swar_parse_headers_partial::<false>(buf, pos, raw, cnt)
        }
    };
    let new_cnt = match res {
        PartialHeaders::Done(_, n) | PartialHeaders::Incomplete(_, n) | PartialHeaders::TooManyHeaders(_, n) | PartialHeaders::Stop(_, n) => n,
    };
    headers.set_init(new_cnt);
    res
}
#[inline]
pub(crate) fn dispatch_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 64 {
        if FUSED {
            dispatch_avx2!(return parse_headers_avx2_resume_64_fused(buf, pos, headers, cur, cnt, sec_len_mask));
        } else {
            dispatch_avx2!(return parse_headers_avx2_resume_64(buf, pos, headers, cur, cnt));
        }
    }
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        if FUSED {
            dispatch_avx2!(return parse_headers_avx2_resume_32_fused(buf, pos, headers, cur, cnt, sec_len_mask));
        } else {
            dispatch_avx2!(return parse_headers_avx2_resume_32(buf, pos, headers, cur, cnt));
        }
    }
    swar_parse_headers_resume(buf, pos, headers, cur, cnt, sec_len_mask)
}
define_tier_pair! { cfg: cfg(target_arch = "aarch64"), tf: target_feature(enable = "neon"), assume_avx2: false, req: (parse_request_neon, parse_request_neon_fused, |b, FUSED| {
    crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| {
        let pok = if FUSED {
            // SAFETY: NEON is enabled on this function and `p` is an in-bounds span of `b`.
            unsafe { check_origin_path_neon(b, p.off as usize, (p.off + p.len) as usize) }
        } else {
            false
        };
        (m, p, v, pos, meta, pok)
    })
}), resp: (parse_response_neon, parse_response_neon_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: NEON is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 16 { swar_parse_headers_into_const(b, p, h) } else { neon_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn check_origin_path_neon(buf: &[u8], ps: usize, pe: usize) -> bool {
    let plen = pe.saturating_sub(ps);
    if plen == 0 || pe > buf.len() || buf[ps] != b'/' || (plen > 1 && buf[ps + 1] == b'/') {
        return false;
    }
    let mut q = ps;
    if plen >= 16 {
        // SAFETY: NEON is enabled; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static tables; `q + 16 <= pe <= buf.len()`.
        unsafe {
            let (ptr, lo_t, hi_t, m0f, zero) = (buf.as_ptr(), vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0));
            while q + 16 <= pe {
                let d = vld1q_u8(ptr.add(q));
                let ok = vandq_u8(vqtbl1q_u8(lo_t, vandq_u8(d, m0f)), vqtbl1q_u8(hi_t, vshrq_n_u8::<4>(d)));
                if vmaxvq_u8(vceqq_u8(ok, zero)) != 0 {
                    return false;
                }
                q += 16;
            }
        }
    }
    while q < pe {
        let b = buf[q];
        if (PCHAR_LO_T[(b & 0x0f) as usize] & TCHAR_B[(b >> 4) as usize]) == 0 {
            return false;
        }
        q += 1;
    }
    true
}
#[cfg(target_arch = "aarch64")]
struct NeonHeaderScanner;
#[cfg(target_arch = "aarch64")]
impl HeaderScanner for NeonHeaderScanner {
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn scan_name(buf: &[u8], mut sp: usize) -> SwarNameScan {
        let (total, ptr) = (buf.len(), buf.as_ptr());
        if sp + 16 <= total {
            // SAFETY: `TCHAR_A`/`TCHAR_B` are 16-byte static tables; `sp + 16 <= total == buf.len()`; NEON is enabled.
            unsafe {
                let (ta, tb, lo, zero) = (vld1q_u8(TCHAR_A.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0));
                while sp + 16 <= total {
                    let dat = vld1q_u8(ptr.add(sp));
                    let bad = vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero);
                    let mask = neon_mask_nonzero(bad);
                    if mask != 0 {
                        let at = sp + mask.trailing_zeros() as usize;
                        return if *ptr.add(at) == b':' { SwarNameScan::Colon(at) } else { SwarNameScan::Invalid };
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
        let (total, ptr) = (buf.len(), buf.as_ptr());
        if sp + 16 <= total {
            // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
            unsafe {
                let (v32, v9, v127) = (vdupq_n_u8(32), vdupq_n_u8(9), vdupq_n_u8(127));
                while sp + 16 <= total {
                    let dat = vld1q_u8(ptr.add(sp));
                    let bad = vorrq_u8(vandq_u8(vcltq_u8(dat, v32), vmvnq_u8(vceqq_u8(dat, v9))), vceqq_u8(dat, v127));
                    let mask = neon_mask_nonzero(bad);
                    if mask != 0 {
                        let at = sp + mask.trailing_zeros() as usize;
                        return match *ptr.add(at) {
                            b'\r' => SwarValueScan::Eol(at, true),
                            b'\n' => SwarValueScan::Eol(at, false),
                            _ => SwarValueScan::Invalid,
                        };
                    }
                    sp += 16;
                }
            }
        }
        swar_value_scan(buf, sp)
    }
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_scan_name_no_us(buf: &[u8], mut sp: usize) -> (SwarNameScan, bool) {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if sp + 16 <= total {
        // SAFETY: `TCHAR_A_NO_US`/`TCHAR_B` are 16-byte static tables; `sp + 16 <= total == buf.len()`; NEON is enabled.
        unsafe {
            let (ta, tb, lo, zero) = (vld1q_u8(TCHAR_A_NO_US.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0));
            while sp + 16 <= total {
                let dat = vld1q_u8(ptr.add(sp));
                let bad = vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero);
                let mask = neon_mask_nonzero(bad);
                if mask != 0 {
                    let at = sp + mask.trailing_zeros() as usize;
                    let b = *ptr.add(at);
                    if b == b':' {
                        return (SwarNameScan::Colon(at), false);
                    }
                    if b == b'_' {
                        return (NeonHeaderScanner::scan_name(buf, at + 1), true);
                    }
                    return (SwarNameScan::Invalid, false);
                }
                sp += 16;
            }
        }
    }
    let scan = swar_name_scan(buf, sp);
    let saw_us = matches!(scan, SwarNameScan::Colon(c) if marbhttp_header_secure::_swar::find_byte_from_swar(&buf[..c], sp, b'_').is_some());
    (scan, saw_us)
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    if !FUSED {
        // SAFETY: NEON is enabled on this function.
        return unsafe { parse_headers_with::<false, false, NeonHeaderScanner>(buf, pos, headers, &mut ParseCursor::default(), 0, 0) }.map(|(e, c, crlf, _)| (e, c, crlf, 0, 0, false));
    }
    let (tot, hcap) = (buf.len(), headers.len());
    let (mut cnt, mut all_crlf, mut us_idx, mut sec_mask, mut sec_ok) = (0usize, true, usize::MAX, 0u64, true);
    loop {
        ensure!(pos < tot, Error::Incomplete);
        match buf[pos] {
            b'\r' => {
                pos = consume_eol(buf, pos, true)?;
                break;
            }
            b'\n' => {
                all_crlf = false;
                pos += 1;
                break;
            }
            b if b <= 32 => return Err(Error::Invalid),
            _ => {}
        }
        ensure!(cnt < hcap, Error::TooManyHeaders);
        let ns = pos;
        // SAFETY: NEON is enabled on this function; `cnt < hcap` guarantees `headers.as_mut_ptr().add(cnt)` is in bounds.
        let cp = unsafe {
            if us_idx == usize::MAX {
                let (scan, saw_us) = neon_scan_name_no_us(buf, pos);
                match scan {
                    SwarNameScan::Colon(c) if c > ns => {
                        if saw_us {
                            us_idx = cnt;
                            sec_ok = false;
                        }
                        c
                    }
                    SwarNameScan::Eof => return Err(Error::Incomplete),
                    _ => return Err(Error::Invalid),
                }
            } else {
                match NeonHeaderScanner::scan_name(buf, pos) {
                    SwarNameScan::Colon(c) if c > ns => c,
                    SwarNameScan::Eof => return Err(Error::Incomplete),
                    _ => return Err(Error::Invalid),
                }
            }
        };
        let vsc = cp + 1;
        ensure!(vsc < tot, Error::Incomplete);
        // SAFETY: NEON is enabled on this function.
        let (eol, cr) = match unsafe { NeonHeaderScanner::scan_value(buf, vsc) } {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        pos = consume_eol(buf, eol, cr)?;
        all_crlf &= cr;
        let nlen = cp - ns;
        sec_ok &= (cnt | nlen) < 64;
        if cnt < 64 && nlen < 32 && sec_first_hit::<IS_RESP>(nlen, buf[ns]) {
            sec_mask |= 1u64 << cnt;
        }
        let (vs, ve) = trim_ows(buf, vsc, eol);
        // SAFETY: `cnt < hcap` guarantees `headers.as_mut_ptr().add(cnt)` is valid for writes.
        unsafe { write_header_at(headers.as_mut_ptr().add(cnt).cast(), ns, cp, vs, ve) };
        cnt += 1;
    }
    Ok((pos, cnt, all_crlf, us_idx.min(cnt), sec_mask, sec_ok))
}
define_tier_pair! { cfg: cfg(any(feature = "simd-tier-override", not(any(target_arch = "aarch64", all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2")))))), tf: cold, assume_avx2: false, req: (scalar_parse_request, scalar_parse_request_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))), resp: (scalar_parse_response, scalar_parse_response_fused), headers: |b, _t, p, hs, he, _F| {
    // SAFETY: `hs..he` is a valid mutable slice of `Header`.
    swar_parse_headers_into_const(b, p, unsafe { uninit_headers_from_raw(hs, he) })
} }
// --- Consolidated lazy SIMD/SWAR kernels behind zero-cost SimdBlock trait ---
trait SimdBlock: Copy {
    const LANES: usize;
    type Vec: Copy;
    unsafe fn load(ptr: *const u8) -> Self::Vec;
    unsafe fn splat(b: u8) -> Self::Vec;
    unsafe fn eq_mask(v: Self::Vec, t: Self::Vec) -> u64;
    unsafe fn folded_eq_mask(v: Self::Vec, f: Self::Vec, t: Self::Vec) -> u64;
}
macro_rules! impl_simd_block { (@w u, $e:expr) => {
            // SAFETY: caller upholds `SimdBlock` pointer/ISA invariants.
            unsafe { $e } }; (@w s, $e:expr) => { $e }; ($w:ident, $name:ident, $lanes:expr, $vec:ty, |$p:ident| $load:expr, |$b:ident| $splat:expr, |$ve:ident, $te:ident| $eq:expr, |$vf:ident, $ff:ident, $tf:ident| $folded:expr) => {
            #[derive(Clone, Copy)] struct $name; impl SimdBlock for $name { const LANES: usize = $lanes; type Vec = $vec;
                #[inline(always)] unsafe fn load($p: *const u8) -> $vec { impl_simd_block!(@w u, $load) } #[inline(always)] unsafe fn splat($b: u8) -> $vec { impl_simd_block!(@w $w, $splat) } #[inline(always)] unsafe fn eq_mask($ve: $vec, $te: $vec) -> u64 { impl_simd_block!(@w $w, $eq) } #[inline(always)] unsafe fn folded_eq_mask($vf: $vec, $ff: $vec, $tf: $vec) -> u64 { impl_simd_block!(@w $w, $folded) }
            } }; }
impl_simd_block!(s, SwarBlock, 8, u64, |p| u64::from_le(core::ptr::read_unaligned(p.cast())), |b| b as u64, |v, t| pack_swar_bits(word_has_mask(v, t as u8)), |v, f, t| pack_swar_bits(word_has_mask(
    v | (f * 0x0101_0101_0101_0101),
    t as u8
)));
cfg_tier!(sse42 impl_simd_block!(u, Sse2Block, 16, __m128i, |p| _mm_loadu_si128(p.cast()), |b| _mm_set1_epi8(b as i8), |v, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(v, t)) as u32 & 0xFFFF) as u64, |v, f, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(v, f), t)) as u32 & 0xFFFF) as u64););
cfg_tier!(avx512 impl_simd_block!(u, Avx512Block, 64, __m512i, |p| _mm512_loadu_si512(p.cast()), |b| _mm512_set1_epi8(b as i8), |v, t| _mm512_cmpeq_epu8_mask(v, t), |v, f, t| _mm512_cmpeq_epu8_mask(_mm512_or_si512(v, f), t)););
cfg_tier!(neon impl_simd_block!(u, NeonBlock, 16, uint8x16_t, |p| vld1q_u8(p), |b| vdupq_n_u8(b), |v, t| neon_mask_nonzero(vceqq_u8(v, t)), |v, f, t| neon_mask_nonzero(vceqq_u8(vorrq_u8(v, f), t))););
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
def_avx2_fn!(inline fn find_eol_avx2(buf: &[u8], mut p: usize, he: usize) -> usize {
    let ptr = buf.as_ptr();
    // SAFETY: caller verified AVX2 and `he <= buf.len()`; loop bounds guard all 32-byte loads.
    unsafe {
        let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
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
    }
    find_eol_swar(buf, p, he)
});
#[inline]
unsafe fn get_header_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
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
                        && let Some(v) = check_candidates(buf, bp, cand, he, name, lf0, lt0)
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
                        && let Some(v) = check_candidates(buf, abp, cand, he, name, lf0, lt0)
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
macro_rules! def_tier_wrappers { ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident) => { cfg_tier!($tier
                $(#[$attr])* #[inline] unsafe fn $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { blank_search_tier::<$blk>(buf, hs, tot) } } $(#[$attr])* #[inline] unsafe fn $gh(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { get_header_tier::<$blk>(buf, hs, he, name, name_pre(name)) } } ); }; }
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
cfg_tier!(avx2 macro_rules! avx2_scan_128 { ($ptr:expr, $start:expr, $end:expr, |$o:ident| $hit32:expr, |$b:ident, $m:ident| $chk:expr, |$sb:ident| $scalar:expr) => {{
            macro_rules! chk64 { ($base:expr, $a:expr, $b2:expr) => {{ let m = (_mm256_movemask_epi8($a) as u32 as u64) | ((_mm256_movemask_epi8($b2) as u32 as u64) << 32); if m != 0 { let ($b, $m) = ($base, m); $chk; } }}; } let mut bp = $start;
            while bp + 256 <= $end {
                let (h0, h1, h2, h3, h4, h5, h6, h7) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 }, { let $o = bp + 128; $hit32 }, { let $o = bp + 160; $hit32 }, { let $o = bp + 192; $hit32 }, { let $o = bp + 224; $hit32 });
                let (any0, any1) = (_mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3)), _mm256_or_si256(_mm256_or_si256(h4, h5), _mm256_or_si256(h6, h7))); let any = _mm256_or_si256(any0, any1);
                if _mm256_testz_si256(any, any) == 0 { if _mm256_testz_si256(any0, any0) == 0 { chk64!(bp, h0, h1); chk64!(bp + 64, h2, h3); } chk64!(bp + 128, h4, h5); chk64!(bp + 192, h6, h7); } bp += 256; }
            if bp + 128 <= $end { let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 }); let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3)); if _mm256_testz_si256(any, any) == 0 { chk64!(bp, h0, h1); chk64!(bp + 64, h2, h3); } bp += 128; }
            if bp + 64 <= $end { let (h0, h1) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }); let any = _mm256_or_si256(h0, h1); if _mm256_testz_si256(any, any) == 0 { chk64!(bp, h0, h1); } bp += 64; }
            if bp < $end { if $end >= 33 { if bp + 32 < $end { let (at, (h0, h1)) = ($end - 32, ({ let $o = bp; $hit32 }, { let $o = $end - 32; $hit32 })); let any = _mm256_or_si256(h0, h1); if _mm256_testz_si256(any, any) == 0 { let m0 = _mm256_movemask_epi8(h0) as u32 as u64; if m0 != 0 { let ($b, $m) = (bp, m0); $chk; } let m1 = ((_mm256_movemask_epi8(h1) as u32) & !((1u32 << (bp + 32 - at)) - 1)) as u64; if m1 != 0 { let ($b, $m) = (at, m1); $chk; } } } else { let (at, skip) = ($end - 32, bp - ($end - 32)); let h = { let $o = at; $hit32 }; if _mm256_testz_si256(h, h) == 0 { let m = ((_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)) as u64; if m != 0 { let ($b, $m) = (at, m); $chk; } } } } else { while bp < $end { let $sb = bp; $scalar; bp += 1; } } }
        }}; });
cfg_tier!(avx2 macro_rules! avx2_blank_hit32 { ($ptr:expr, $lf:expr, $v14:expr, $o:expr) => { _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256($ptr.add($o - 1).cast()), $lf), _mm256_cmpgt_epi8($v14, _mm256_loadu_si256($ptr.add($o).cast()))) }; });
cfg_tier!(avx2 macro_rules! avx2_blank_check { ($ptr:expr, $tot:expr, $at:expr, |$e:ident, $c:ident| $on:expr) => {{ if $at + 1 < $tot && core::ptr::read_unaligned($ptr.add($at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") { let ($e, $c) = ($at, $at + 2); $on; } else if *$ptr.add($at) == b'\n' { let ($e, $c) = ($at, $at + 1); $on; } }}; });
#[cfg(any(target_arch = "x86", target_arch = "x86_64", kani))]
#[inline(always)]
const fn avx2_align32_advance(addr: usize, bp: usize) -> usize {
    32 - (addr.wrapping_add(bp) & 31)
}
cfg_tier!(avx2 macro_rules! blank_search_avx2_body { ($buf:expr, $hs:expr, $tot:expr) => {{
    let (lf, v14, v23, ptr, mut found) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), _mm256_set1_epi8(23), $buf.as_ptr(), None);
    macro_rules! pair_score { ($o:expr) => {{ let a = _mm256_loadu_si256(ptr.add($o - 1).cast()); _mm256_adds_epu8(a, _mm256_avg_epu8(a, _mm256_loadu_si256(ptr.add($o).cast()))) }}; }
    let mut bp = $hs;
    if bp + 2560 <= $tot {
        let hit0 = _mm256_subs_epu8(v23, pair_score!(bp));
        if _mm256_testz_si256(hit0, hit0) != 0 {
            bp += avx2_align32_advance(ptr.addr(), bp);
        }
    }
    while bp + 256 <= $tot {
        let m0 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)), _mm256_min_epu8(pair_score!(bp + 64), pair_score!(bp + 96)));
        let m1 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp + 128), pair_score!(bp + 160)), _mm256_min_epu8(pair_score!(bp + 192), pair_score!(bp + 224)));
        let hit = _mm256_subs_epu8(v23, _mm256_min_epu8(m0, m1));
        if _mm256_testz_si256(hit, hit) == 0 { break; }
        bp += 256;
    }
    if bp + 128 < $tot {
        let m0 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)), _mm256_min_epu8(pair_score!(bp + 64), pair_score!(bp + 96)));
        let hit = _mm256_subs_epu8(v23, m0);
        if _mm256_testz_si256(hit, hit) != 0 { bp += 128; }
    }
    if bp + 64 < $tot {
        let hit = _mm256_subs_epu8(v23, _mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)));
        if _mm256_testz_si256(hit, hit) != 0 { bp += 64; }
    }
    if bp + 64 >= $tot && $tot >= 33 {
        if bp < $tot {
            if bp + 32 < $tot {
                let mut m0 = _mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, bp)) as u32;
                while m0 != 0 {
                    let at = bp + m0.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, $tot, at, |e, c| { found = Some((e, c)); break; });
                    m0 &= m0 - 1;
                }
            }
            if found.is_none() {
                let at0 = $tot - 32;
                let skip = bp.saturating_sub(at0);
                let mut m1 = (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, at0)) as u32) & !((1u32 << skip) - 1);
                while m1 != 0 {
                    let at = at0 + m1.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, $tot, at, |e, c| { found = Some((e, c)); break; });
                    m1 &= m1 - 1;
                }
            }
        }
        found
    } else {
        'bs: { avx2_scan_128!(ptr, bp, $tot, |o| avx2_blank_hit32!(ptr, lf, v14, o), |base, m| { let mut m = m; while m != 0 { let at = base + m.trailing_zeros() as usize; avx2_blank_check!(ptr, $tot, at, |e, c| { found = Some((e, c)); break 'bs; }); m &= m - 1; } }, |sb| if *ptr.add(sb - 1) == b'\n' { avx2_blank_check!(ptr, $tot, sb, |e, c| { found = Some((e, c)); break 'bs; }); }); }
        found
    }
}}; });
def_avx2_fn!(
    fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `tot >= 32`, `hs < tot <= buf.len()`.
        unsafe { blank_search_avx2_body!(buf, hs, tot) }.map(|(at, _)| at)
    }
);
#[inline]
fn blank_search_swar(buf: &[u8], hs: usize) -> Option<usize> {
    let tot = buf.len();
    if tot >= 8 && hs > 0 {
        // SAFETY: `SwarBlock` requires no SIMD features and `tot >= 8`, `hs >= 1`.
        return unsafe { blank_search_tier::<SwarBlock>(buf, hs, tot) };
    }
    blank_search_scalar_tail(buf, hs)
}
#[inline(always)]
pub(crate) fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
    let tot = head.len();
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && (16..32).contains(&tot) {
        // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`.
        return unsafe { blank_search_sse2(head, hs, tot) };
    }
    dispatch_simd!(tot, avx512: return blank_search_avx512(head, hs, tot), avx2: return blank_search_avx2(head, hs, tot), sse42: return blank_search_sse2(head, hs, tot), neon: return blank_search_neon(head, hs, tot));
    blank_search_swar(head, hs)
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cold]
#[inline(never)]
unsafe fn parse_lazy_req_line_slow(head: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe {
        match parse_request_line_avx2_body!('rline, false, head) {
            Ok((m, p, v, h, _, _)) => Ok((m, p, v, h)),
            Err(e) => Err(e),
        }
    }
}
#[cfg(any(target_arch = "x86", all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))))))]
macro_rules! parse_lazy_head_avx2_impl {
    ($head:expr, |$ms:ident, $ps:ident, $ver:ident, $hs:ident, $e:ident, $c:ident| $on_ok:expr, |$err:ident| $on_err:expr) => {{
        let (tot, ptr) = ($head.len(), $head.as_ptr());
        let ($ms, $ps, $ver, $hs) = 'r: {
            if core::ptr::read_unaligned(ptr as *const u32).to_le() == u32::from_le_bytes(*b"GET ") {
                let pw0 = core::ptr::read_unaligned(ptr.add(4) as *const u64).to_le();
                let pstop = path_stop_mask(pw0);
                let pe = if pstop != 0 {
                    4 + ((pstop.trailing_zeros() as usize) >> 3)
                } else {
                    let mut q = 12usize;
                    if *ptr.add(q) == b' ' {
                        q
                    } else {
                        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
                        loop {
                            if q + 32 > tot {
                                break 4usize;
                            }
                            let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(q).cast()), v_off), v_lim)) as u32;
                            if sm != 0 {
                                break q + sm.trailing_zeros() as usize;
                            }
                            q += 32;
                        }
                    }
                };
                if pe > 4 && pe + 11 < tot {
                    let w8 = core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le();
                    let w4 = core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le();
                    if ((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) == 0 {
                        break 'r (Span { off: 0, len: 3 }, Span { off: 4, len: (pe - 4) as u32 }, ((w4 >> 8) & 1) as u8, pe + 11);
                    }
                }
            }
            match parse_lazy_req_line_slow($head) {
                Ok(res) => res,
                Err($err) => return $on_err,
            }
        };
        if $hs >= tot {
            let $err = Error::Incomplete;
            return $on_err;
        }
        if tot - $hs <= 64 {
            let (lf, v14) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14));
            let mut m: u64 = if tot - $hs <= 32 {
                ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32) >> ($hs - (tot - 32))) as u64
            } else {
                (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, $hs)) as u32 as u64)
                    | ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32 as u64) << (tot - 32 - $hs))
            };
            while m != 0 {
                let p = $hs + m.trailing_zeros() as usize;
                avx2_blank_check!(ptr, tot, p, |e, c| {
                    let ($e, $c) = (e, c);
                    return $on_ok;
                });
                m &= m - 1;
            }
            let $err = Error::Incomplete;
            return $on_err;
        }
        if tot - $hs <= 96 {
            let (lf, v14) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14));
            let (h0, h1, h2) = (avx2_blank_hit32!(ptr, lf, v14, $hs), avx2_blank_hit32!(ptr, lf, v14, $hs + 32), avx2_blank_hit32!(ptr, lf, v14, tot - 32));
            let any01 = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any01, any01) == 0 {
                let mut m01 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                while m01 != 0 {
                    let p = $hs + m01.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, tot, p, |e, c| {
                        let ($e, $c) = (e, c);
                        return $on_ok;
                    });
                    m01 &= m01 - 1;
                }
            }
            let mut m2 = _mm256_movemask_epi8(h2) as u32;
            while m2 != 0 {
                let p = (tot - 32) + m2.trailing_zeros() as usize;
                avx2_blank_check!(ptr, tot, p, |e, c| {
                    let ($e, $c) = (e, c);
                    return $on_ok;
                });
                m2 &= m2 - 1;
            }
            let $err = Error::Incomplete;
            return $on_err;
        }
        let Some(($e, $c)) = blank_search_avx2_body!($head, $hs, tot) else {
            let $err = Error::Incomplete;
            return $on_err;
        };
        $on_ok
    }};
}
#[cfg(all(
    any(target_arch = "x86", all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))))),
    not(all(
        target_arch = "x86_64",
        target_feature = "avx2",
        target_feature = "bmi1",
        target_feature = "bmi2",
        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")),
        not(feature = "simd-tier-override")
    ))
))]
def_avx2_fn!(
    fn parse_lazy_head_avx2(head: &[u8]) -> (u64, u64) {
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
        unsafe { parse_lazy_head_avx2_impl!(head, |ms, ps, ver, hs, e, c| pack_lazy_head_ok(ms, ps, ver, hs, e, c), |err| pack_lazy_head_err(err)) }
    }
);
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")),
    not(feature = "simd-tier-override")
))]
#[inline(always)]
pub(crate) fn parse_lazy_head_native(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    if head.len() >= 36 {
        if has_avx512_fast() {
            return parse_lazy_head_fallback_direct(head);
        }
        // SAFETY: AVX2+BMI1+BMI2 verified at compile time and `head.len() >= 36`.
        unsafe { parse_lazy_head_avx2_impl!(head, |ms, ps, ver, hs, e, c| Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c)), |err| Err(err)) }
    } else {
        parse_lazy_head_fallback_direct(head)
    }
}
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")),
    not(feature = "simd-tier-override")
))]
#[cold]
#[inline(never)]
fn parse_lazy_head_fallback_direct(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
    let tot = head.len();
    let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
    let e = end.ok_or(Error::Incomplete)?;
    Ok((crate::lazy::LazyHead { method: m, path: p, version: v, headers_start: hs as u32, headers_end: e as u32 }, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r')))
}
#[cfg(not(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")),
    not(feature = "simd-tier-override")
)))]
#[cold]
#[inline(never)]
fn parse_lazy_head_fallback(head: &[u8]) -> (u64, u64) {
    let (m, p, v, hs) = match crate::span::parse_request_line(head, 0) {
        Ok(res) => res,
        Err(e) => return pack_lazy_head_err(e),
    };
    let tot = head.len();
    let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
    match end {
        Some(e) => pack_lazy_head_ok(m, p, v, hs, e, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r')),
        None => pack_lazy_head_err(Error::Incomplete),
    }
}
#[cfg(not(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")),
    not(feature = "simd-tier-override")
)))]
#[inline(always)]
pub(crate) fn parse_lazy_head(head: &[u8]) -> (u64, u64) {
    #[cfg(target_arch = "x86_64")]
    if head.len() >= 36 {
        dispatch_avx2_only!(return parse_lazy_head_avx2(head));
    }
    #[cfg(target_arch = "x86")]
    if head.len() >= 36 {
        dispatch_avx2!(return parse_lazy_head_avx2(head));
    }
    parse_lazy_head_fallback(head)
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[inline(always)]
unsafe fn parse_lazy_head_avx2_one(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe { parse_lazy_head_avx2_impl!(head, |ms, ps, ver, hs, e, c| Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c)), |err| Err(err)) }
}
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")))))]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_lazy_heads_batch_avx2(buf: &[u8], out: &mut [crate::lazy::LazyHead]) -> Result<(usize, usize), Error> {
    let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
    // SAFETY: Caller verified AVX2+BMI1+BMI2.
    unsafe {
        while count < out.len() && off < total_len {
            let sl = &buf[off..];
            let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
            let res = if head.len() >= 36 { parse_lazy_head_avx2_one(head) } else { crate::lazy::parse_head(sl) };
            match res {
                Ok((h, n)) => {
                    out[count] = h;
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) if sl.len() <= MAX_TOTAL => break,
                Err(Error::Incomplete) => return Err(Error::Invalid),
                Err(e) => return Err(e),
            }
        }
    }
    Ok((count, off))
}
macro_rules! def_tier_batch_lazy {
    ($(#[$attr:meta])* $name:ident, $bs:path) => {
        $(#[$attr])*
        #[inline(never)]
        unsafe fn $name(buf: &[u8], out: &mut [crate::lazy::LazyHead]) -> Result<(usize, usize), Error> {
            let (mut off, mut count, total_len) = (0usize, 0usize, buf.len());
            while count < out.len() && off < total_len {
                let sl = &buf[off..];
                let head = if sl.len() > MAX_TOTAL { &sl[..MAX_TOTAL] } else { sl };
                let (m, p, v, hs) = match crate::span::parse_request_line(head, 0) {
                    Ok(res) => res,
                    Err(Error::Incomplete) if sl.len() <= MAX_TOTAL => break,
                    Err(Error::Incomplete) => return Err(Error::Invalid),
                    Err(e) => return Err(e),
                };
                let tot = head.len();
                let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) {
                    Some(hs)
                } else if tot >= 64 {
                    // SAFETY: caller verified target feature and `tot >= 64`.
                    unsafe { $bs(head, hs, tot) }
                } else {
                    find_blank_line(head, hs)
                };
                let Some(e) = end else {
                    if sl.len() > MAX_TOTAL {
                        return Err(Error::Invalid);
                    }
                    break;
                };
                let consumed = e + 1 + usize::from(e + 1 < tot && head[e] == b'\r');
                out[count] = crate::lazy::LazyHead { method: m, path: p, version: v, headers_start: hs as u32, headers_end: e as u32 };
                off += consumed;
                count += 1;
            }
            Ok((count, off))
        }
    };
}
cfg_tier!(avx512 def_tier_batch_lazy!(#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] parse_lazy_heads_batch_avx512, blank_search_avx512););
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
def_tier_batch_lazy!(
    #[target_feature(enable = "sse4.2")]
    parse_lazy_heads_batch_sse42,
    blank_search_sse2
);
cfg_tier!(neon def_tier_batch_lazy!(#[target_feature(enable = "neon")] parse_lazy_heads_batch_neon, blank_search_neon););
#[cfg(any(
    feature = "simd-tier-override",
    not(all(
        target_arch = "x86_64",
        any(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"), all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), target_feature = "sse4.2")
    ))
))]
fn parse_lazy_heads_batch_scalar(buf: &[u8], out: &mut [crate::lazy::LazyHead]) -> Result<(usize, usize), Error> {
    let (mut off, mut count) = (0usize, 0usize);
    while count < out.len() && off < buf.len() {
        match crate::lazy::parse_head(&buf[off..]) {
            Ok((h, n)) => {
                out[count] = h;
                off += n;
                count += 1;
            }
            Err(Error::Incomplete) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((count, off))
}
pub(crate) fn parse_lazy_heads_batch_simd(buf: &[u8], out: &mut [crate::lazy::LazyHead]) -> Result<(usize, usize), Error> {
    if buf.is_empty() || out.is_empty() {
        return Ok((0, 0));
    }
    simd_cfg_dispatch! {
        x86_64_avx512: dispatch_avx512!(@u parse_lazy_heads_batch_avx512(buf, out)),
        x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_lazy_heads_batch_avx512(buf, out)) } else { dispatch_avx2!(@u parse_lazy_heads_batch_avx2(buf, out)) },
        x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_lazy_heads_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_lazy_heads_batch_avx2(buf, out)) } else { dispatch_sse42!(@u parse_lazy_heads_batch_sse42(buf, out)) } },
        x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { dispatch_avx512!(@u parse_lazy_heads_batch_avx512(buf, out)) } else if f & FEAT_AVX2 != 0 { dispatch_avx2!(@u parse_lazy_heads_batch_avx2(buf, out)) } else if f & FEAT_SSE42 != 0 { dispatch_sse42!(@u parse_lazy_heads_batch_sse42(buf, out)) } else { parse_lazy_heads_batch_scalar(buf, out) } },
        x86_avx2: parse_lazy_heads_batch_scalar(buf, out),
        x86_sse42: if feature_bits() & FEAT_AVX2 == 0 { dispatch_sse42!(@u parse_lazy_heads_batch_sse42(buf, out)) } else { parse_lazy_heads_batch_scalar(buf, out) },
        x86_none: if (feature_bits() & (FEAT_AVX2 | FEAT_SSE42)) == FEAT_SSE42 { dispatch_sse42!(@u parse_lazy_heads_batch_sse42(buf, out)) } else { parse_lazy_heads_batch_scalar(buf, out) },
        aarch64: if allow_neon_fast() {
            // SAFETY: NEON verified by `allow_neon_fast()`.
            unsafe { parse_lazy_heads_batch_neon(buf, out) }
        } else {
            parse_lazy_heads_batch_scalar(buf, out)
        },
        other: parse_lazy_heads_batch_scalar(buf, out)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
trait HeaderIndexBlock {
    const WIDTH: usize;
    type State: Copy;
    unsafe fn init() -> Self::State;
    unsafe fn refill(st: Self::State, ptr: *const u8, he: usize, p: usize) -> (usize, u64, u64);
    #[inline(always)]
    unsafe fn eol_refill(st: Self::State, ptr: *const u8, he: usize, ep: &mut usize) -> (usize, u64, u64) {
        // SAFETY: caller upholds `HeaderIndexBlock::refill` preconditions.
        unsafe { Self::refill(st, ptr, he, *ep) }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! impl_header_index_single {
    ($(#[$cfg:meta])* $name:ident, $w:literal, $vec:ty, $set1:ident, $load:ident, $eq:ident, $or:ident, $mask:ident) => {
        $(#[$cfg])*
        struct $name;
        $(#[$cfg])*
        impl HeaderIndexBlock for $name {
            const WIDTH: usize = $w;
            type State = ($vec, $vec, $vec);
            #[inline(always)]
            unsafe fn init() -> Self::State {
                // SAFETY: caller verified required x86 SIMD feature support.
                unsafe { ($set1(b':' as i8), $set1(b'\r' as i8), $set1(b'\n' as i8)) }
            }
            #[inline(always)]
            unsafe fn refill((vcol, vcr, vlf): Self::State, ptr: *const u8, he: usize, p: usize) -> (usize, u64, u64) {
                // SAFETY: caller verified required x86 SIMD feature support and `he >= $w` with `bs + $w <= he`.
                unsafe {
                    let bs = p.min(he - $w);
                    let d = $load(ptr.add(bs).cast());
                    let cm = $mask($eq(d, vcol)) as u32 as u64;
                    let em = $mask($or($eq(d, vcr), $eq(d, vlf))) as u32 as u64;
                    (bs, cm, em)
                }
            }
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl_header_index_single!(
    #[cfg(target_arch = "x86_64")]
    HeaderIndexSse2,
    16,
    __m128i,
    _mm_set1_epi8,
    _mm_loadu_si128,
    _mm_cmpeq_epi8,
    _mm_or_si128,
    _mm_movemask_epi8
);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl_header_index_single!(HeaderIndexAvx2_32, 32, __m256i, _mm256_set1_epi8, _mm256_loadu_si256, _mm256_cmpeq_epi8, _mm256_or_si256, _mm256_movemask_epi8);
#[cfg(target_arch = "x86_64")]
struct HeaderIndexAvx2_64;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn eol_refill_avx2_64((vcol, vcr, vlf): (__m256i, __m256i, __m256i), ptr: *const u8, he: usize, ep: &mut usize) -> (usize, u64, u64) {
    // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 64`; every load is guarded by `<= he`.
    unsafe {
        let eol_vec = |d: __m256i| _mm256_or_si256(_mm256_cmpeq_epi8(d, vcr), _mm256_cmpeq_epi8(d, vlf));
        let set_eol_hit = |at: usize, v0: __m256i, v1: __m256i, e0: u32, e1: u32| {
            let em = (e0 as u64) | ((e1 as u64) << 32);
            let cm = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, vcol)) as u32 as u64) << 32) | if e0 != 0 { _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, vcol)) as u32 as u64 } else { 0 };
            (at, cm, em)
        };
        while *ep + 128 <= he {
            let (a0, a1, a2, a3) = (_mm256_loadu_si256(ptr.add(*ep).cast()), _mm256_loadu_si256(ptr.add(*ep + 32).cast()), _mm256_loadu_si256(ptr.add(*ep + 64).cast()), _mm256_loadu_si256(ptr.add(*ep + 96).cast()));
            let (v0, v1, v2, v3) = (eol_vec(a0), eol_vec(a1), eol_vec(a2), eol_vec(a3));
            let any = _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3));
            if _mm256_testz_si256(any, any) == 0 {
                let (e0, e1) = (_mm256_movemask_epi8(v0) as u32, _mm256_movemask_epi8(v1) as u32);
                if (e0 | e1) != 0 {
                    return set_eol_hit(*ep, a0, a1, e0, e1);
                }
                let (e2, e3) = (_mm256_movemask_epi8(v2) as u32, _mm256_movemask_epi8(v3) as u32);
                *ep += 64;
                return set_eol_hit(*ep, a2, a3, e2, e3);
            }
            *ep += 128;
        }
        while *ep + 64 <= he {
            let (a0, a1) = (_mm256_loadu_si256(ptr.add(*ep).cast()), _mm256_loadu_si256(ptr.add(*ep + 32).cast()));
            let (e0, e1) = (_mm256_movemask_epi8(eol_vec(a0)) as u32, _mm256_movemask_epi8(eol_vec(a1)) as u32);
            if (e0 | e1) != 0 {
                return set_eol_hit(*ep, a0, a1, e0, e1);
            }
            *ep += 64;
        }
        if *ep < he {
            HeaderIndexAvx2_64::refill((vcol, vcr, vlf), ptr, he, *ep)
        } else {
            (he - 64, 0, 0)
        }
    }
}
#[cfg(target_arch = "x86_64")]
impl HeaderIndexBlock for HeaderIndexAvx2_64 {
    const WIDTH: usize = 64;
    type State = (__m256i, __m256i, __m256i);
    #[inline(always)]
    unsafe fn init() -> Self::State {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support.
        unsafe { HeaderIndexAvx2_32::init() }
    }
    #[inline(always)]
    unsafe fn refill((vcol, vcr, vlf): Self::State, ptr: *const u8, he: usize, p: usize) -> (usize, u64, u64) {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 64` with `bs + 64 <= he`.
        unsafe {
            let bs = p.min(he - 64);
            let (d0, d1) = (_mm256_loadu_si256(ptr.add(bs).cast()), _mm256_loadu_si256(ptr.add(bs + 32).cast()));
            let cm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vcol)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, vcol)) as u32 as u64) << 32);
            let e0 = _mm256_or_si256(_mm256_cmpeq_epi8(d0, vcr), _mm256_cmpeq_epi8(d0, vlf));
            let e1 = _mm256_or_si256(_mm256_cmpeq_epi8(d1, vcr), _mm256_cmpeq_epi8(d1, vlf));
            let em = (_mm256_movemask_epi8(e0) as u32 as u64) | ((_mm256_movemask_epi8(e1) as u32 as u64) << 32);
            (bs, cm, em)
        }
    }
    #[inline(always)]
    unsafe fn eol_refill(st: Self::State, ptr: *const u8, he: usize, ep: &mut usize) -> (usize, u64, u64) {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 64`.
        unsafe { eol_refill_avx2_64(st, ptr, he, ep) }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
unsafe fn build_header_index_tier<B: HeaderIndexBlock>(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    // SAFETY: caller verified CPU feature support for `B` and `he >= B::WIDTH` with `hs < he <= buf.len()`.
    unsafe {
        let (ptr, st, mut pos, mut slot) = (buf.as_ptr(), B::init(), hs, 0usize);
        let (mut bs, mut cm, mut em) = B::refill(st, ptr, he, pos);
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
        while pos < he {
            if pos >= bs + B::WIDTH {
                (bs, cm, em) = B::refill(st, ptr, he, pos);
            }
            let off = pos - bs;
            let (cm_s, em_s) = (cm >> off, em >> off);
            let (nlen, eol_start) = if cm_s != 0 {
                let ctz = cm_s.trailing_zeros() as usize;
                let etz = em_s.trailing_zeros() as usize;
                if em_s != 0 && ctz < etz {
                    record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), ctz), slot);
                    slot += 1;
                    pos = adv_le!(pos + etz);
                    continue;
                }
                if em_s != 0 {
                    pos = adv_le!(pos + etz);
                    continue;
                }
                (ctz, bs + B::WIDTH)
            } else if em_s != 0 {
                pos = adv_le!(pos + em_s.trailing_zeros() as usize);
                continue;
            } else {
                let mut sp = bs + B::WIDTH;
                let (at, is_col) = loop {
                    if sp >= he {
                        break (he, false);
                    }
                    (bs, cm, em) = B::refill(st, ptr, he, sp);
                    let soff = sp - bs;
                    let (cm_r, em_r) = (cm >> soff, em >> soff);
                    if cm_r != 0 {
                        let ctz = cm_r.trailing_zeros() as usize;
                        let etz = em_r.trailing_zeros() as usize;
                        if em_r == 0 || ctz < etz {
                            break (sp + ctz, true);
                        }
                        break (sp + etz, false);
                    }
                    if em_r != 0 {
                        break (sp + em_r.trailing_zeros() as usize, false);
                    }
                    sp = bs + B::WIDTH;
                };
                if at >= he {
                    return;
                }
                if !is_col {
                    pos = adv_le!(at);
                    continue;
                }
                (at - pos, at + 1)
            };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), nlen), slot);
            slot += 1;
            let mut ep = eol_start;
            let le = loop {
                if ep >= he {
                    break he;
                }
                if ep >= bs + B::WIDTH {
                    (bs, cm, em) = B::eol_refill(st, ptr, he, &mut ep);
                    if ep >= he {
                        break he;
                    }
                }
                let m = em >> (ep - bs);
                if m != 0 {
                    break ep + m.trailing_zeros() as usize;
                }
                ep = bs + B::WIDTH;
            };
            pos = adv_le!(le);
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[inline(never)]
unsafe fn build_header_index_sse2(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    // SAFETY: SSE2 is baseline on x86_64 and caller verified `he - hs >= 16` with `he <= buf.len()`.
    unsafe { build_header_index_tier::<HeaderIndexSse2>(buf, hs, he, idx) };
}
def_avx2_fn!(
    noinline_x64 fn build_header_index_avx2_64(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) -> () {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 64` with `hs < he <= buf.len()`.
        unsafe { build_header_index_tier::<HeaderIndexAvx2_64>(buf, hs, he, idx) };
    }
);
def_avx2_fn!(
    noinline fn build_header_index_avx2_32(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) -> () {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 32` with `hs < he <= buf.len()`.
        unsafe { build_header_index_tier::<HeaderIndexAvx2_32>(buf, hs, he, idx) };
    }
);
#[inline]
pub(crate) fn build_header_index_simd(buf: &[u8], hs: usize, he: usize) -> marbhttp_header_secure::HeaderIndex {
    let mut idx = marbhttp_header_secure::HeaderIndex::empty();
    if hs >= he || he > buf.len() {
        return idx;
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx2!({
            build_header_index_avx2_64(buf, hs, he, &mut idx);
            return idx;
        });
    }
    if he >= 32 {
        dispatch_avx2!({
            build_header_index_avx2_32(buf, hs, he, &mut idx);
            return idx;
        });
    }
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he - hs >= 16 {
        // SAFETY: SSE2 is baseline on x86_64 and `he - hs >= 16` with `he <= buf.len()`.
        unsafe { build_header_index_sse2(buf, hs, he, &mut idx) };
        return idx;
    }
    build_header_index_swar(buf, hs, he, 0, &mut idx);
    idx
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn parse_header_block_avx2_ctl_fast(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 support and `32 <= sl.len()` with `hs < sl.len()`.
    // `hstart..hend` spans `out`, and the callback only reads `ptr[line_start..line_start + nlen]` which was just validated in bounds.
    unsafe {
        let hstart = out.as_mut_ptr();
        let hend = hstart.add(out.len());
        match parse_headers_avx2_ctl_core::<Header, false, CTL_HOOK_INDEX>(sl, hs, hstart, hend, Some(idx)) {
            Ok((_, written, _)) => Ok(written),
            Err((line_start, written)) => {
                if sl.len() >= 64 {
                    parse_header_block_avx2_64(sl, line_start, written, out, idx)
                } else {
                    parse_header_block_avx2(sl, line_start, written, out, idx)
                }
            }
        }
    }
}
#[inline]
pub(crate) fn parse_header_block_into(buf: &[u8], hs: usize, he: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let sl = &buf[..he];
    #[cfg(target_arch = "x86_64")]
    if he >= 32 {
        dispatch_avx2!(return parse_header_block_avx2_ctl_fast(sl, hs, out, idx));
    }
    #[cfg(not(target_arch = "x86_64"))]
    if he >= 32 {
        dispatch_avx2!(return parse_header_block_avx2(sl, hs, 0, out, idx));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 16 {
        dispatch_sse42!(return parse_header_block_sse42(sl, hs, out, idx));
    }
    parse_header_block_swar(sl, hs, out, idx)
}
cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn neon_mask_nonzero(m: uint8x16_t) -> u64 {
    // SAFETY: NEON is enabled on this function; bit-weight array has 16 bytes.
    unsafe {
        if vmaxvq_u8(m) != 0 {
            let weights: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
            let b = vandq_u8(m, vld1q_u8(weights.as_ptr()));
            ((vaddv_u8(vget_low_u8(b)) as u16) | ((vaddv_u8(vget_high_u8(b)) as u16) << 8)) as u64
        } else {
            0
        }
    }
});
def_avx2_fn!(inline fn has_folded_line_avx2(buf: &[u8], hs: usize, he: usize) -> bool {
    let ptr = buf.as_ptr();
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `hs + 1 < he <= buf.len()`.
    unsafe {
        let (lf, sp, tb) = (_mm256_set1_epi8(10), _mm256_set1_epi8(b' ' as i8), _mm256_set1_epi8(b'\t' as i8));
        avx2_scan_128!(
            ptr,
            hs + 1,
            he,
            |o| {
                let (cur, prev) = (_mm256_loadu_si256(ptr.add(o).cast()), _mm256_loadu_si256(ptr.add(o - 1).cast()));
                _mm256_and_si256(_mm256_cmpeq_epi8(prev, lf), _mm256_or_si256(_mm256_cmpeq_epi8(cur, sp), _mm256_cmpeq_epi8(cur, tb)))
            },
            |_b, _m| return true,
            |sb| if buf[sb - 1] == b'\n' && matches!(buf[sb], b' ' | b'\t') {
                return true;
            }
        );
    }
    false
});
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn has_folded_line_sse2(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), _mm_set1_epi8(10), _mm_set1_epi8(b' ' as i8), _mm_set1_epi8(b'\t' as i8));
        macro_rules! hit16 {
            ($o:expr) => {{
                let cur = _mm_loadu_si128(ptr.add($o).cast());
                _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add($o - 1).cast()), lf), _mm_or_si128(_mm_cmpeq_epi8(cur, sp), _mm_cmpeq_epi8(cur, tb)))
            }};
        }
        let mut p = hs + 1;
        if p + 16 > he {
            let at = he - 16;
            let skip = p - at;
            return ((_mm_movemask_epi8(hit16!(at)) as u32) >> skip) != 0;
        }
        while p + 16 <= he {
            if _mm_movemask_epi8(hit16!(p)) != 0 {
                return true;
            }
            p += 16;
        }
        p < he && _mm_movemask_epi8(hit16!(he - 16)) != 0
    }
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn has_folded_line_neon(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: NEON is enabled and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), vdupq_n_u8(10), vdupq_n_u8(b' '), vdupq_n_u8(b'\t'));
        macro_rules! hit16 {
            ($o:expr) => {{
                let cur = vld1q_u8(ptr.add($o));
                vandq_u8(vceqq_u8(vld1q_u8(ptr.add($o - 1)), lf), vorrq_u8(vceqq_u8(cur, sp), vceqq_u8(cur, tb)))
            }};
        }
        let mut p = hs + 1;
        if p + 16 > he {
            let at = he - 16;
            let skip = p - at;
            return (neon_mask_nonzero(hit16!(at)) >> skip) != 0;
        }
        while p + 16 <= he {
            if vmaxvq_u8(hit16!(p)) != 0 {
                return true;
            }
            p += 16;
        }
        p < he && vmaxvq_u8(hit16!(he - 16)) != 0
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
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he >= 17 {
        // SAFETY: SSE2 is baseline on x86_64, `he >= 17`, and `pos < he <= buf.len()`.
        return unsafe { has_folded_line_sse2(buf, pos, he) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he >= 17 {
        // SAFETY: NEON verified by `allow_neon_fast()`, `he >= 17`, and `pos < he <= buf.len()`.
        return unsafe { has_folded_line_neon(buf, pos, he) };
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
#[cold]
#[inline(never)]
fn extract_value_span_slow(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let vs = trim_leading_ows(buf, v0, he);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let le = 'eol: {
        if he.saturating_sub(vs) >= 32 {
            dispatch_avx2!(break 'eol find_eol_avx2(buf, vs, he));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut p = vs;
            if allow_sse2_fast() && p + 16 <= he {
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
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let le = find_eol_swar(buf, vs, he);
    (finish_value_span(buf, vs, le), le)
}
#[inline(always)]
fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() {
        let tot = buf.len();
        if tot >= 16 && he <= tot && v0 < he {
            #[cfg(all(target_feature = "avx2", not(feature = "simd-tier-override")))]
            if tot >= 32 {
                let ptr = buf.as_ptr();
                // SAFETY: AVX2 is enabled at compile time, `tot >= 32`, and `v0 < he <= tot`.
                unsafe {
                    let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
                    let (at, sh) = if v0 + 32 <= tot { (v0, 0) } else { (tot - 32, v0 - (tot - 32)) };
                    let d = _mm256_loadu_si256(ptr.add(at).cast());
                    let m = (_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))) as u32) >> sh;
                    let vs_off = usize::from(*ptr.add(v0) == b' ');
                    if m != 0 {
                        let rel_le = m.trailing_zeros() as usize;
                        let vs = v0 + vs_off;
                        let le = v0 + rel_le;
                        if rel_le > vs_off && le <= he && *ptr.add(vs) > b' ' && *ptr.add(le - 1) > b' ' {
                            return (Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le);
                        }
                    }
                }
            }
            #[cfg(not(all(target_feature = "avx2", not(feature = "simd-tier-override"))))]
            {
                let b0 = buf[v0];
                let vs = v0 + usize::from(b0 == b' ');
                let vs_non_ws = vs < he && buf[vs] > b' ';
                if vs_non_ws {
                    // SAFETY: SSE2 is baseline on x86_64 and `tot >= 16`.
                    let found_le = unsafe {
                        let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                        let mut p = vs;
                        let mut res = 0usize;
                        let at = p.min(tot - 16);
                        let d0 = load16_sse2(buf, at);
                        let m0 = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32) >> (p - at);
                        if m0 != 0 {
                            res = (p + m0.trailing_zeros() as usize).min(he);
                        } else {
                            p = at + 16;
                            while p + 16 <= he {
                                let d = load16_sse2(buf, p);
                                let m = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32;
                                if m != 0 {
                                    res = p + m.trailing_zeros() as usize;
                                    break;
                                }
                                p += 16;
                            }
                            if res == 0 && p < he {
                                let d = load16_sse2(buf, he - 16);
                                let m = (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32) >> (p - (he - 16));
                                res = if m != 0 { p + m.trailing_zeros() as usize } else { he };
                            }
                        }
                        res
                    };
                    if found_le > vs && buf[found_le - 1] > b' ' {
                        return (Span { off: vs as u32, len: (found_le - vs) as u32 }, found_le);
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() {
        let tot = buf.len();
        if tot >= 16 && he <= tot && v0 < he {
            let vs = v0 + usize::from(buf[v0] == b' ');
            if vs < he && buf[vs] > b' ' {
                // SAFETY: NEON verified by `allow_neon_fast()` and `tot >= 16`, `vs < he <= tot`.
                let found_le = unsafe {
                    let (ptr, cr, lf) = (buf.as_ptr(), vdupq_n_u8(13), vdupq_n_u8(10));
                    let at = vs.min(tot - 16);
                    let d = vld1q_u8(ptr.add(at));
                    let m = neon_mask_nonzero(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf))) >> (vs - at);
                    if m != 0 {
                        (vs + m.trailing_zeros() as usize).min(he)
                    } else {
                        0
                    }
                };
                if found_le > vs && buf[found_le - 1] > b' ' {
                    return (Span { off: vs as u32, len: (found_le - vs) as u32 }, found_le);
                }
            }
        }
    }
    extract_value_span_slow(buf, v0, he)
}
cfg_tier!(avx2 macro_rules! avx2_header_cand_loop {
        ($buf:expr, $hs:expr, $he:expr, $nlen:expr, $fm0:expr, $t0:expr, $lf0:expr, $lt0:expr, |$base:ident, $m:ident, $bp_id:ident| $on:expr) => {{
            let (ptr, scan_end) = ($buf.as_ptr(), $he.saturating_sub($nlen));
            let (lf, fv, tv, lfv, ltv, mut $bp_id) = (_mm256_set1_epi8(10), _mm256_set1_epi8($fm0 as i8), _mm256_set1_epi8($t0 as i8), _mm256_set1_epi8($lf0 as i8), _mm256_set1_epi8($lt0 as i8), $hs + 1);
            macro_rules! load_hit32 {
                ($o:expr) => {{
                    let (d, dl) = (_mm256_loadu_si256(ptr.add($o).cast()), _mm256_loadu_si256(ptr.add($o + $nlen - 1).cast()));
                    (d, _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_or_si256(d, fv), tv), _mm256_cmpeq_epi8(_mm256_or_si256(dl, lfv), ltv)))
                }};
            }
            while $bp_id + 64 <= scan_end {
                let ((d0, h0), (d1, h1), $base) = (load_hit32!($bp_id), load_hit32!($bp_id + 32), $bp_id);
                $bp_id += 64;
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) != 0 {
                    continue;
                }
                let lf64 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, lf)) as u32 as u64) | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, lf)) as u32 as u64) << 32);
                let hm = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                let mut $m = ((lf64 << 1) | u64::from(*ptr.add($base - 1) == b'\n')) & hm;
                if $m != 0 {
                    let _ = &mut $m;
                    $on
                }
            }
            if $bp_id + 32 <= scan_end {
                let ((d, h), $base) = (load_hit32!($bp_id), $bp_id);
                $bp_id += 32;
                if _mm256_testz_si256(h, h) == 0 {
                    let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                    let mut $m = (((lfm << 1) | u32::from(*ptr.add($base - 1) == b'\n')) & (_mm256_movemask_epi8(h) as u32)) as u64;
                    if $m != 0 {
                        let _ = &mut $m;
                        $on
                    }
                }
            }
            if $bp_id < scan_end {
                if scan_end >= 32 {
                    let ($base, skip) = (scan_end - 32, $bp_id - (scan_end - 32));
                    $bp_id = scan_end;
                    let (d, h) = load_hit32!($base);
                    if _mm256_testz_si256(h, h) == 0 {
                        let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                        let plf = u32::from($base > 0 && *ptr.add($base - 1) == b'\n');
                        let mut $m = ((((lfm << 1) | plf) & (_mm256_movemask_epi8(h) as u32)) & !((1u32 << skip) - 1)) as u64;
                        if $m != 0 {
                            let _ = &mut $m;
                            $on
                        }
                    }
                } else {
                    let (mut $m, $base) = (0u64, $bp_id);
                    while $bp_id < scan_end {
                        if *ptr.add($bp_id - 1) == b'\n' && (*ptr.add($bp_id) | $fm0) == $t0 && (*ptr.add($bp_id + $nlen - 1) | $lf0) == $lt0 {
                            $m |= 1u64 << ($bp_id - $base);
                        }
                        $bp_id += 1;
                    }
                    if $m != 0 {
                        let _ = &mut $m;
                        $on
                    }
                }
            }
            let _ = $bp_id;
        }}; });
def_avx2_fn!(
    fn get_header_avx2_pre(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
        let buf = buf.get(..he)?;
        let nlen = name.len();
        let v0 = 'hit: {
            // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
            unsafe {
                avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, _bp| if let Some(v) = check_candidates(buf, base, m, he, name, lf0, lt0) {
                    break 'hit v;
                });
            }
            return None;
        };
        let vs = trim_leading_ows(buf, v0, he);
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `vs <= he <= buf.len()`.
        let le = unsafe { find_eol_avx2(buf, vs, he) };
        Some((finish_value_span(buf, vs, le), le))
    }
);
def_avx2_fn!(
    fn get_header_avx2_span(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<Span> {
        let buf = buf.get(..he)?;
        let nlen = name.len();
        let v0 = 'hit: {
            // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
            unsafe {
                avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, _bp| if let Some(v) = check_candidates(buf, base, m, he, name, lf0, lt0) {
                    break 'hit v;
                });
            }
            return None;
        };
        Some(extract_value_span(buf, v0, he).0)
    }
);
def_avx2_fn!(noinline fn next_header_matches_batch_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8), out: &mut [Span]) -> (usize, usize) {
    let Some(buf) = buf.get(..he) else { return (0, he); };
    let (nlen, cap, mut cnt) = (name.len(), out.len(), 0usize);
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
    unsafe {
        avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, bp| {
            while m != 0 {
                let pos = base + m.trailing_zeros() as usize;
                m &= m - 1;
                if pos + nlen < he && buf[pos + nlen] == b':' && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
                    let (sp, le) = extract_value_span(buf, pos + nlen + 1, he);
                    out[cnt] = sp;
                    cnt += 1;
                    let nxt = advance_eol_idx(buf, le, he);
                    if cnt >= cap {
                        return (cnt, nxt);
                    }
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
            }
        });
    }
    (cnt, he)
});
cfg_tier!(sse42 #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))] #[inline] unsafe fn get_header_sse2_pre(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
        // SAFETY: SSE2 is available and caller upholds length invariants.
        unsafe { get_header_tier::<Sse2Block>(buf, hs, he, name, pre) } });
#[cold]
#[inline(never)]
fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if !name.is_empty() && buf.len() >= 8 {
        // SAFETY: `SwarBlock` requires no SIMD features and `buf.len() >= 8`.
        return unsafe { get_header_tier::<SwarBlock>(buf, hs, he, name, name_pre(name)) };
    }
    get_header_scalar_tail(buf, hs, he, name)
}
#[inline(always)]
pub(crate) fn first_line_match_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    let nlen = name.len();
    if he > buf.len() || hs + nlen >= he {
        return None;
    }
    let ptr = buf.as_ptr();
    // SAFETY: `hs + nlen < he <= buf.len()`.
    unsafe {
        if *ptr.add(hs + nlen) != b':' {
            return None;
        }
        let matched = if nlen == 4 && name[0].is_ascii_alphabetic() && name[1].is_ascii_alphabetic() && name[2].is_ascii_alphabetic() && name[3].is_ascii_alphabetic() {
            let a = core::ptr::read_unaligned(ptr.add(hs) as *const u32);
            let b = core::ptr::read_unaligned(name.as_ptr() as *const u32);
            ((a ^ b) & !0x2020_2020) == 0
        } else {
            name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(hs), nlen), name) && !has_header_name_delim(name)
        };
        if !matched {
            return None;
        }
    }
    Some(extract_value_span(buf, hs + nlen + 1, he))
}
#[inline(never)]
pub(crate) fn get_header_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    #[cfg(target_arch = "x86_64")]
    let found = 'hit: {
        if !name.is_empty() && allow_sse2_fast() {
            if he - hs >= 64 {
                dispatch_avx512!(break 'hit get_header_avx512(buf, hs, he, name).map(|(sp, _)| sp));
            }
            if he - hs >= 32 {
                dispatch_avx2!(break 'hit get_header_avx2_span(buf, hs, he, name, name_pre(name)));
            }
            if buf.len() >= 16 {
                // SAFETY: SSE2 is baseline on x86_64 and `buf.len() >= 16`.
                break 'hit unsafe { get_header_sse2_pre(buf, hs, he, name, name_pre(name)) }.map(|(sp, _)| sp);
            }
        }
        get_header_slow(buf, hs, he, name).map(|(sp, _)| sp)
    };
    #[cfg(target_arch = "aarch64")]
    let found = if !name.is_empty() && allow_neon_fast() && buf.len() >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() >= 16`.
        unsafe { get_header_neon(buf, hs, he, name) }.map(|(sp, _)| sp)
    } else {
        get_header_slow(buf, hs, he, name).map(|(sp, _)| sp)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let found = get_header_slow(buf, hs, he, name).map(|(sp, _)| sp);
    found.filter(|_| !has_header_name_delim(name))
}
#[inline]
pub(crate) fn next_header_match(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    if let Some(m) = first_line_match_fast(buf, pos, end, name) {
        return Some(m);
    }
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && !name.is_empty() && buf.len() >= 16 {
        if end.saturating_sub(pos) >= 64 {
            dispatch_avx512!(return get_header_avx512(buf, pos, end, name));
        }
        if buf.len() >= 32 {
            dispatch_avx2!(return get_header_avx2_pre(buf, pos, end, name, pre));
        }
        // SAFETY: SSE2 is baseline on x86_64 and `buf.len() >= 16`.
        return unsafe { get_header_sse2_pre(buf, pos, end, name, pre) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && !name.is_empty() && buf.len() >= 16 {
        let _ = pre;
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() >= 16`.
        return unsafe { get_header_neon(buf, pos, end, name) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = pre;
    get_header_slow(buf, pos, end, name)
}
#[inline(never)]
pub(crate) fn next_header_matches_batch(buf: &[u8], mut pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8), out: &mut [Span; 8]) -> (usize, usize) {
    let mut cnt = 0usize;
    while cnt < 8 && pos < end {
        let Some((sp, le)) = first_line_match_fast(buf, pos, end, name) else {
            break;
        };
        out[cnt] = sp;
        cnt += 1;
        pos = advance_eol_idx(buf, le, end);
    }
    if cnt >= 8 || pos >= end {
        return (cnt, pos);
    }
    if !name.is_empty() && buf.len() >= 32 {
        dispatch_avx2!({
            let (added, next_pos) = next_header_matches_batch_avx2(buf, pos, end, name, pre, &mut out[cnt..]);
            return (cnt + added, next_pos);
        });
    }
    while cnt < 8 && pos < end {
        let Some((sp, le)) = next_header_match(buf, pos, end, name, pre) else {
            return (cnt, end);
        };
        out[cnt] = sp;
        cnt += 1;
        pos = advance_eol_idx(buf, le, end);
    }
    (cnt, pos)
}
#[cold]
#[inline(never)]
pub(crate) fn get_header_slow(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    if name.is_empty() {
        return get_header_swar(buf, hs, he, name);
    }
    dispatch_simd!(buf.len(), avx512: return get_header_avx512(buf, hs, he, name), avx2: return get_header_avx2_pre(buf, hs, he, name, name_pre(name)), sse42: return get_header_sse42(buf, hs, he, name), neon: return get_header_neon(buf, hs, he, name));
    get_header_swar(buf, hs, he, name)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
unsafe fn check_pct_mask_ptr(ptr: *const u8, len: usize, base: usize, mut mask: u32) -> bool {
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes and every set bit `k` in `mask` satisfies `base + k < len`.
    // Guarding `idx + 2 < len` before dereferencing `idx + 1` and `idx + 2` keeps all loads in bounds.
    unsafe {
        while mask != 0 {
            let idx = base + mask.trailing_zeros() as usize;
            if idx + 2 >= len || !is_ascii_hex_pair(*ptr.add(idx + 1), *ptr.add(idx + 2)) {
                return false;
            }
            mask &= mask.wrapping_sub(1);
        }
        true
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn scan_uri_pq_avx2_chunk(ptr: *const u8, len: usize, off: usize, (lo_t, hi_t, m0f, z, vq): (__m256i, __m256i, __m256i, __m256i, __m256i), q: &mut Option<usize>) -> bool {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `off + 32 <= len`.
    unsafe {
        let d = _mm256_loadu_si256(ptr.add(off).cast());
        let b = _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, d), z);
        if _mm256_testz_si256(b, b) == 0 {
            let m = _mm256_movemask_epi8(b) as u32;
            let p = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, _mm256_set1_epi8(b'%' as i8))) as u32;
            if (m & !p) != 0 || !check_pct_mask_ptr(ptr, len, off, m) {
                return false;
            }
        }
        if q.is_none() {
            let qm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vq)) as u32;
            if qm != 0 {
                *q = Some(off + qm.trailing_zeros() as usize);
            }
        }
        true
    }
}
#[cfg(any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))]
def_sse42_fn!(x64 fn scan_uri_pq_ssse3_16_32(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let (ptr, len) = (s.as_ptr(), s.len());
    // SAFETY: caller verified SSE4.2/SSSE3 and `16 <= len <= 32`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    let q = unsafe {
        let (lo_t, hi_t, m0f, z, vq) = (_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_set1_epi8(b'?' as i8));
        let (d0, d1) = (_mm_loadu_si128(ptr.cast()), _mm_loadu_si128(ptr.add(len - 16).cast()));
        let b0 = _mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d0), z);
        let b1 = _mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d1), z);
        let bad = _mm_or_si128(b0, b1);
        if _mm_testz_si128(bad, bad) == 0 {
            let vpct = _mm_set1_epi8(b'%' as i8);
            let m0 = _mm_movemask_epi8(b0) as u32;
            let p0 = _mm_movemask_epi8(_mm_cmpeq_epi8(d0, vpct)) as u32;
            let m1 = _mm_movemask_epi8(b1) as u32;
            let p1 = _mm_movemask_epi8(_mm_cmpeq_epi8(d1, vpct)) as u32;
            if ((m0 & !p0) | (m1 & !p1)) != 0 || !check_pct_mask_ptr(ptr, len, 0, m0) || !check_pct_mask_ptr(ptr, len, len - 16, m1) {
                return None;
            }
        }
        let qm = (_mm_movemask_epi8(_mm_cmpeq_epi8(d0, vq)) as u32) | ((_mm_movemask_epi8(_mm_cmpeq_epi8(d1, vq)) as u32) << (len - 16));
        (qm != 0).then(|| qm.trailing_zeros() as usize)
    };
    Some(make_uri_pq(base_off, len, q))
});
def_avx2_fn!(x64 fn scan_uri_pq_avx2_16_32(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let (ptr, len) = (s.as_ptr(), s.len());
    // SAFETY: caller verified AVX2 and `16 <= len <= 32`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    let q = unsafe {
        let lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()));
        let hi_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast()));
        let (m0f, z, vq) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256(), _mm256_set1_epi8(b'?' as i8));
        let d = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(_mm_loadu_si128(ptr.cast())), _mm_loadu_si128(ptr.add(len - 16).cast()));
        let bad = _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, d), z);
        if _mm256_testz_si256(bad, bad) == 0 {
            let bm = _mm256_movemask_epi8(bad) as u32;
            let pm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, _mm256_set1_epi8(b'%' as i8))) as u32;
            if (bm & !pm) != 0 || !check_pct_mask_ptr(ptr, len, 0, bm & 0xffff) || !check_pct_mask_ptr(ptr, len, len - 16, bm >> 16) {
                return None;
            }
        }
        let raw_q = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vq)) as u32;
        let qm = (raw_q & 0xffff) | ((raw_q >> 16) << (len - 16));
        (qm != 0).then(|| qm.trailing_zeros() as usize)
    };
    Some(make_uri_pq(base_off, len, q))
});
def_avx2_fn!(noinline_x64 fn scan_uri_pq_avx2(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let (ptr, len) = (s.as_ptr(), s.len());
    let mut q: Option<usize> = None;
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `len >= 32`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let vecs = (
            _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
            _mm256_set1_epi8(0x0f),
            _mm256_setzero_si256(),
            _mm256_set1_epi8(b'?' as i8),
        );
        let mut off = 0usize;
        while off + 32 < len {
            if !scan_uri_pq_avx2_chunk(ptr, len, off, vecs, &mut q) {
                return None;
            }
            off += 32;
        }
        if !scan_uri_pq_avx2_chunk(ptr, len, len - 32, vecs, &mut q) {
            return None;
        }
    }
    Some(make_uri_pq(base_off, len, q))
});
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn scan_uri_pq_neon_chunk(ptr: *const u8, len: usize, off: usize, (lo_t, hi_t, m0f, zero, vpct, vq): (uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t), q: &mut Option<usize>) -> bool {
    // SAFETY: Caller guarantees NEON is enabled and `off + 16 <= len`.
    unsafe {
        let d = vld1q_u8(ptr.add(off));
        let bad_v = vceqq_u8(vandq_u8(vqtbl1q_u8(lo_t, vandq_u8(d, m0f)), vqtbl1q_u8(hi_t, vshrq_n_u8::<4>(d))), zero);
        if vmaxvq_u8(bad_v) != 0 {
            let m = neon_mask_nonzero(bad_v) as u32;
            let p = neon_mask_nonzero(vceqq_u8(d, vpct)) as u32;
            if (m & !p) != 0 || !check_pct_mask_ptr(ptr, len, off, m) {
                return false;
            }
        }
        if q.is_none() {
            let qm = neon_mask_nonzero(vceqq_u8(d, vq)) as u32;
            if qm != 0 {
                *q = Some(off + qm.trailing_zeros() as usize);
            }
        }
        true
    }
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn scan_uri_pq_neon(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let (ptr, len) = (s.as_ptr(), s.len());
    let mut q: Option<usize> = None;
    // SAFETY: NEON is enabled; `len >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let vecs = (vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b'%'), vdupq_n_u8(b'?'));
        let mut off = 0usize;
        while off + 16 < len {
            if !scan_uri_pq_neon_chunk(ptr, len, off, vecs, &mut q) {
                return None;
            }
            off += 16;
        }
        if !scan_uri_pq_neon_chunk(ptr, len, len - 16, vecs, &mut q) {
            return None;
        }
    }
    Some(make_uri_pq(base_off, len, q))
}
#[inline(always)]
pub(crate) fn scan_uri_pq_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let len = s.len();
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        if len <= 32 {
            return try_x86_64_avx2!(scan_uri_pq_avx2_16_32(s, base_off), try_x86_64_sse42!(scan_uri_pq_ssse3_16_32(s, base_off)));
        }
        return try_x86_64_avx2!(scan_uri_pq_avx2(s, base_off));
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `len >= 16`.
        return unsafe { scan_uri_pq_neon(s, base_off) };
    }
    scan_uri_pq_short(s, base_off)
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cold]
#[inline(never)]
unsafe fn scan_abs_ipv6_cold(ptr: *const u8, auth_start: usize) -> Option<usize> {
    // SAFETY: Caller verified AVX2+SSSE3 and `auth_start + 17 <= len`.
    unsafe {
        let d = _mm_loadu_si128(ptr.add(auth_start + 1).cast());
        let rb_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(d, _mm_set1_epi8(b']' as i8))) as u32;
        if rb_mask == 0 || (rb_mask & 3) != 0 {
            return None;
        }
        let n = rb_mask.trailing_zeros() as usize;
        let mask = (1u32 << n) - 1;
        let hex_lo_t = _mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast());
        let hi_128 = _mm_loadu_si128(TCHAR_B.as_ptr().cast());
        let bad_raw = _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!(hex_lo_t, hi_128, _mm_set1_epi8(0x0f), d), _mm_setzero_si128())) as u32;
        let col = (_mm_movemask_epi8(_mm_cmpeq_epi8(d, _mm_set1_epi8(b':' as i8))) as u32) & mask;
        if (bad_raw & mask) != 0 || !ipv6_struct_valid(col as u64, n) {
            return None;
        }
        Some(n + 2)
    }
}
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[cold]
#[inline(never)]
unsafe fn scan_abs_long_host_cold(ptr: *const u8, len: usize, auth_start: usize, rem_auth: usize, dm0: u32) -> Option<usize> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `rem_auth > 32`.
    unsafe {
        if ((dm0 & 1) | (dm0 & (dm0 >> 1))) != 0 {
            return None;
        }
        let host_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(HOST_LO_T.as_ptr().cast()));
        let hi_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast()));
        let (m0f, z, vdot) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256(), _mm256_set1_epi8(b'.' as i8));
        let mut last_ls = (32 - dm0.leading_zeros()) as usize;
        let mut prev_dot = (dm0 >> 31) != 0;
        let max_host = rem_auth.min(255);
        let mut off = 32usize;
        while off < max_host {
            let avail = (max_host - off).min(32);
            let (dc, sh) = if auth_start + off + 32 <= len { (_mm256_loadu_si256(ptr.add(auth_start + off).cast()), 0usize) } else { (_mm256_loadu_si256(ptr.add(len - 32).cast()), 32 - (len - (auth_start + off))) };
            let amask = if avail == 32 { u32::MAX } else { (1u32 << avail) - 1 };
            let c_nh = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(nibble_and_256!(host_lo_t, hi_t, m0f, dc), z)) as u32) >> sh) & amask;
            let c_dm = ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(dc, vdot)) as u32) >> sh) & amask;
            if c_nh != 0 {
                let h = c_nh.trailing_zeros() as usize;
                let d = if h == 0 { 0 } else { c_dm & ((1u32 << h) - 1) };
                if (prev_dot && (h == 0 || (d & 1) != 0)) || (d & (d >> 1)) != 0 || (h > 0 && ((d >> (h - 1)) & 1) != 0) {
                    return None;
                }
                last_ls = check_host_dots_u32(d, off, last_ls)?;
                let hlen = off + h;
                if hlen - last_ls > 63 || (*ptr.add(auth_start + last_ls)).is_ascii_digit() {
                    return None;
                }
                return Some(hlen);
            }
            if (prev_dot && (c_dm & 1) != 0) || (c_dm & (c_dm >> 1)) != 0 {
                return None;
            }
            last_ls = check_host_dots_u32(c_dm, off, last_ls)?;
            if off + avail - last_ls > 63 {
                return None;
            }
            prev_dot = ((c_dm >> (avail - 1)) & 1) != 0;
            off += avail;
        }
        if max_host == 255 && auth_start + 255 < len {
            let nb = *ptr.add(auth_start + 255);
            if nb.is_ascii_alphanumeric() || matches!(nb, b'-' | b'.') {
                return None;
            }
        }
        if prev_dot || max_host - last_ls > 63 || (*ptr.add(auth_start + last_ls)).is_ascii_digit() {
            return None;
        }
        Some(max_host)
    }
}
#[cfg(target_arch = "x86_64")]
def_avx2_fn!(noinline_x64 fn scan_abs_http_avx2(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::{Authority, HostKind, ParsedTarget, TargetForm};
    let (ptr, len) = (ps.as_ptr(), ps.len());
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `len >= 32`; all pointer loads below stay within `0..len`.
    unsafe {
    let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
    let auth_start = scheme_len + 3;
    let (hi_t, m0f, z, vq) = (
        _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        _mm256_set1_epi8(0x0f),
        _mm256_setzero_si256(),
        _mm256_set1_epi8(b'?' as i8),
    );
    let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
        (scan_abs_ipv6_cold(ptr, auth_start)?, HostKind::Ipv6)
    } else {
        let host_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(HOST_LO_T.as_ptr().cast()));
        let vdot = _mm256_set1_epi8(b'.' as i8);
        let rem_auth = len - auth_start;
        let (d0, avail0, shift0) = if rem_auth >= 32 {
            (_mm256_loadu_si256(ptr.add(auth_start).cast()), 32usize, 0usize)
        } else {
            (_mm256_loadu_si256(ptr.add(len - 32).cast()), rem_auth, 32 - rem_auth)
        };
        let nh0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(nibble_and_256!(host_lo_t, hi_t, m0f, d0), z)) as u32) >> shift0;
        let dm0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vdot)) as u32) >> shift0;
        let hlen = if nh0 != 0 {
            if (nh0 & 1) != 0 {
                return None;
            }
            let h = nh0.trailing_zeros() as usize;
            let dots = dm0 & ((1u32 << h) - 1);
            let last_ls = (32 - dots.leading_zeros()) as usize;
            if ((dots & 1) | (dots & (1u32 << (h - 1))) | (dots & (dots >> 1))) != 0 || (*ptr.add(auth_start + last_ls)).is_ascii_digit() {
                return None;
            }
            h
        } else if avail0 == rem_auth {
            let last_ls = (32 - dm0.leading_zeros()) as usize;
            if ((dm0 & 1) | (dm0 & (1u32 << (avail0 - 1))) | (dm0 & (dm0 >> 1))) != 0 || (*ptr.add(auth_start + last_ls)).is_ascii_digit() {
                return None;
            }
            avail0
        } else {
            scan_abs_long_host_cold(ptr, len, auth_start, rem_auth, dm0)?
        };
        (hlen, HostKind::RegName)
    };
    let end = auth_start + host_len;
    let (port, a_end) = if end == len {
        (None, end)
    } else {
        let b_end = *ptr.add(end);
        if b_end == b'/' || b_end == b'?' {
            (None, end)
        } else if b_end == b':' {
            parse_abs_port_inline(ps, end + 1)?
        } else {
            return None;
        }
    };
    let pq = if a_end == len {
        None
    } else if *ptr.add(a_end) == b'/' || *ptr.add(a_end) == b'?' {
        let pq_len = len - a_end;
        if pq_len <= 32 {
            let d1 = _mm256_loadu_si256(ptr.add(len - 32).cast());
            let pchar_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()));
            let bad_pq_v = _mm256_cmpeq_epi8(nibble_and_256!(pchar_lo_t, hi_t, m0f, d1), z);
            let shift = 32 - pq_len;
            let bad_m = (_mm256_movemask_epi8(bad_pq_v) as u32) >> shift;
            if bad_m != 0 {
                let pct_m = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, _mm256_set1_epi8(b'%' as i8))) as u32) >> shift;
                if (bad_m & !pct_m) != 0 || !check_pct_mask_ptr(ptr, len, a_end, bad_m) {
                    return None;
                }
            }
            let qm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, vq)) as u32) >> shift;
            let q = (qm != 0).then(|| qm.trailing_zeros() as usize);
            Some(make_uri_pq(base_off + a_end as u32, pq_len, q))
        } else {
            Some(scan_uri_pq_avx2(&ps[a_end..], base_off + a_end as u32)?)
        }
    } else {
        return None;
    };
    Some(ParsedTarget {
        form: TargetForm::Absolute,
        scheme: Some(Span { off: base_off, len: scheme_len as u32 }),
        authority: Some(Authority { host: Span { off: base_off + auth_start as u32, len: host_len as u32 }, port, kind }),
        path_and_query: pq,
    })
    }
});
#[inline(always)]
pub(crate) fn scan_abs_http_uri_fast(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    if ps.len() < 8 {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if ps.len() >= 32 {
        return try_x86_64_avx2!(scan_abs_http_avx2(ps, base_off), scan_abs_http_short(ps, base_off));
    }
    scan_abs_http_short(ps, base_off)
}

#[cfg(kani)]
#[path = "kani_proofs.rs"]
mod kani_proofs;
