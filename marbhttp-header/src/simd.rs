//! SIMD tiers, SWAR fallback, and runtime CPU feature detection / parse dispatch.

#[cfg(target_arch = "aarch64")]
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
#[inline(always)]
pub(crate) fn parse_headers_with<const RESUME: bool, const TRACK_US: bool>(
    buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64,
) -> Result<(usize, usize, bool, usize), Error> {
    crate::scalar::parse_headers_with::<RESUME, TRACK_US>(buf, pos, headers, cur, cnt, sec_len_mask)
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
    tchar_a_no_us: [u8; 16],
    pchar_lo_t: [u8; 16],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    host_lo_t: [u8; 16],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    hex_col_lo_t: [u8; 16],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    alnum_dash_lo: [u8; 16],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    alnum_dash_hi: [u8; 16],
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
static SIMD_LUTS: SimdLuts = SimdLuts {
    tchar_a: [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28],
    tchar_b: [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0],
    tchar_a_no_us: [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20],
    pchar_lo_t: [46, 63, 62, 62, 63, 62, 63, 63, 63, 63, 63, 23, 21, 23, 53, 31],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    host_lo_t: [42, 62, 62, 62, 62, 62, 62, 62, 62, 62, 60, 20, 20, 21, 21, 20],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    hex_col_lo_t: [2, 22, 22, 22, 22, 22, 22, 2, 2, 2, 2, 0, 0, 0, 0, 0],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    alnum_dash_lo: [10, 14, 14, 14, 14, 14, 14, 14, 14, 14, 12, 4, 4, 5, 4, 4],
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    alnum_dash_hi: [0, 0, 1, 2, 4, 8, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0],
};
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_A: &[u8; 16] = &SIMD_LUTS.tchar_a;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_A_NO_US: &[u8; 16] = &SIMD_LUTS.tchar_a_no_us;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const TCHAR_B: &[u8; 16] = &SIMD_LUTS.tchar_b;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
const PCHAR_LO_T: &[u8; 16] = &SIMD_LUTS.pchar_lo_t;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const HOST_LO_T: &[u8; 16] = &SIMD_LUTS.host_lo_t;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const HEX_COL_LO_T: &[u8; 16] = &SIMD_LUTS.hex_col_lo_t;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const ALNUM_DASH_LO: &[u8; 16] = &SIMD_LUTS.alnum_dash_lo;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const ALNUM_DASH_HI: &[u8; 16] = &SIMD_LUTS.alnum_dash_hi;
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load16_ptr(ptr: *const u8, off: usize) -> __m128i {
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `ptr.add(off)` is valid for a 16-byte unaligned read.
    unsafe { _mm_loadu_si128(ptr.add(off).cast()) }
}
/// # Safety
/// CPU must support SSE2 and all buffer offsets must stay in bounds.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load16_sse2(b: &[u8], off: usize) -> __m128i {
    debug_assert!(off + 16 <= b.len());
    // SAFETY: SSE2 baseline on x86_64; caller guarantees `off + 16 <= b.len()`.
    unsafe { load16_ptr(b.as_ptr(), off) }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn read_unaligned_ptr<T: Copy>(ptr: *const u8, off: usize) -> T {
    // SAFETY: caller guarantees `ptr.add(off)` is valid for a `size_of::<T>()`-byte unaligned read.
    unsafe { core::ptr::read_unaligned(ptr.add(off).cast::<T>()) }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
fn slice_as_uninit_mut<T: Copy>(s: &mut [T]) -> &mut [MaybeUninit<T>] {
    // SAFETY: `T: Copy` has identical layout to `MaybeUninit<T>` and `s` is uniquely borrowed.
    unsafe { core::slice::from_raw_parts_mut(s.as_mut_ptr().cast(), s.len()) }
}
/// # Safety
/// the first `n` elements of `s` must be initialized.
#[inline(always)]
unsafe fn assume_init_slice<T>(s: &[MaybeUninit<T>], n: usize) -> &[T] {
    debug_assert!(n <= s.len());
    // SAFETY: caller guarantees the first `n <= s.len()` elements of `s` are initialized.
    unsafe { core::slice::from_raw_parts(s.as_ptr().cast::<T>(), n) }
}
/// # Safety
/// the first `n` elements of `s` must be initialized.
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
    /// Marks the first `n` slots of `self.buf` as initialized.
    ///
    /// # Safety
    /// Caller must guarantee `n <= self.buf.len()` and that `self.buf[..n]` have all been initialized.
    #[inline(always)]
    unsafe fn set_init(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len());
        self.init = n;
    }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline(always)]
unsafe fn ascii_str_unchecked(b: &[u8]) -> &str {
    // SAFETY: caller guarantees `b` is valid ASCII/UTF-8.
    unsafe { core::str::from_utf8_unchecked(b) }
}
/// # Safety
/// `s` must lie within `b` and contain valid UTF-8.
#[inline(always)]
unsafe fn span_str_unchecked(b: &[u8], s: Span) -> &str {
    // SAFETY: caller guarantees `b[s]` is valid ASCII/UTF-8 and in bounds.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(b.as_ptr().add(s.off as usize), s.len as usize)) }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[inline(always)]
unsafe fn write_header_at(dst: *mut Header, ns: usize, ne: usize, vs: usize, ve: usize) {
    // SAFETY: caller guarantees `dst` is valid for writes and `ns <= ne`, `vs <= ve`.
    unsafe { write_header_len(dst, ns, ne - ns, vs, ve - vs) }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub trait HeaderOut<'b>: Sized {
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    unsafe fn write_at(dst: *mut Self, ptr: *const u8, ns: usize, ne: usize, vs: usize, ve: usize);
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
impl<'b> HeaderOut<'b> for Header {
    #[inline(always)]
    unsafe fn write_at(dst: *mut Self, _: *const u8, ns: usize, ne: usize, vs: usize, ve: usize) {
        // SAFETY: caller guarantees `dst` is valid for writes.
        unsafe {
            write_header_at(dst, ns, ne, vs, ve);
        }
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
impl<'b> HeaderOut<'b> for crate::Header<'b> {
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    unsafe fn write_at(dst: *mut Self, ptr: *const u8, ns: usize, ne: usize, vs: usize, ve: usize) {
        // SAFETY: caller guarantees `dst` is valid for writes and `ptr..` covers valid ASCII name `[ns..ne]` and value `[vs..ve]` for `'b`.
        unsafe {
            dst.write(crate::Header { name: core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ns), ne - ns)), value: core::slice::from_raw_parts(ptr.add(vs), ve - vs) });
        }
    }
}
/// Runs a `Span`-based header parser in place inside a `crate::Header` slice and expands spans backwards.
///
/// # Safety
/// Caller must guarantee that `parse` initializes `spans[..count]` with `count <= dst.len()` on `Ok((_, count))`,
/// and that every written `Header` has in-bounds spans in `buf` with valid UTF-8 header names.
#[inline]
unsafe fn parse_compat_in_place<'b, const RESTORE_ON_ERR: bool, R>(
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
            if count > len {
                return Err(Error::Invalid);
            }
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

#[macro_use]
mod dispatch;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! simd_block_scanner {
    (@name_mask $sc:ident, $dat:expr) => {
        _mm_movemask_epi8(_mm_cmpeq_epi8(nibble_and_128!($sc.4, $sc.5, $sc.2, $dat), $sc.3)) as u16
    };
    (@val_mask $sc:ident, $dat:expr) => {
        _mm_movemask_epi8(_mm_cmpgt_epi8($sc.1, _mm_add_epi8($dat, $sc.0))) as u16
    };
    (@init $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
        let mut $sc = {
            let z = _mm_setzero_si128();
            (_mm_set1_epi8(1), _mm_set1_epi8(33), _mm_set1_epi8(15), z, _mm_loadu_si128($ta as *const __m128i), _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i), z)
        };
        let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u16, u16, u8) = (0, 0, 0, 4);
    };
    (@scan_name $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bn:ident, $bv:ident, $ms:ident, $on_eof:expr) => {
        loop {
            if !($sp < $be) {
                let bp = if $total - $sp >= 16 { $sp } else { $total - 16 };
                $be = bp + 16;
                $sc.6 = _mm_loadu_si128(($ptr).add(bp) as *const __m128i);
                $bn = simd_block_scanner!(@name_mask $sc, $sc.6);
                $ms = ($ms & 4) | 1;
            } else if ($ms & 1) == 0 {
                $bn = simd_block_scanner!(@name_mask $sc, $sc.6);
                $ms |= 1;
            }
            let comb = $bn >> (16 - ($be - $sp));
            if comb == 0 {
                if $be >= $total { $on_eof; }
                $sp = $be;
                continue;
            }
            break $sp + comb.trailing_zeros() as usize;
        }
    };
    (@scan_value $sc:ident, $ptr:expr, $total:expr, $sp:ident, $be:ident, $bv:ident, $ms:ident, $on_eof:expr, |$cr_at:ident| $on_cr_eof:expr) => {
        loop {
            if !($sp < $be) {
                loop {
                    let (full, bp) = ($total - $sp >= 16, if $total - $sp >= 16 { $sp } else { $total - 16 });
                    $sc.6 = _mm_loadu_si128(($ptr).add(bp) as *const __m128i);
                    let m = simd_block_scanner!(@val_mask $sc, $sc.6);
                    if full && m == 0 {
                        $sp += 16;
                        if $sp >= $total { $on_eof; }
                        continue;
                    }
                    ($be, $bv, $ms) = (bp + 16, m, ($ms & 4) | 2);
                    break;
                }
            } else if ($ms & 2) == 0 {
                $bv = simd_block_scanner!(@val_mask $sc, $sc.6);
                $ms |= 2;
            }
            let comb = $bv >> (16 - ($be - $sp));
            if comb == 0 {
                if $be >= $total { $on_eof; }
                $sp = $be;
                continue;
            }
            let at = $sp + comb.trailing_zeros() as usize;
            match check_val_eol($ptr, $total, at) {
                ValEol::Done(a, cr, nx) => break (a, cr, nx),
                ValEol::Cont => { $sp = at + 1; continue; }
                ValEol::Eof => { $on_eof; }
                ValEol::CrEof => { let $cr_at = at; $on_cr_eof; }
                ValEol::Inv => return Err(Error::Invalid),
            }
        }
    };
}

#[cfg(all(
    target_arch = "x86_64",
    any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
))]
macro_rules! parse_byte_ranges_x86_body {
    (loop true, $input:expr, $out:expr) => {
        parse_byte_ranges_loop::<63>($input, $out, |bptr, base, rem| load_range_masks_avx2(bptr, base, rem))
    };
    (loop false, $input:expr, $out:expr) => {
        parse_byte_ranges_loop::<32>($input, $out, |bptr, base, rem| load_range_masks_sse2(bptr, base, rem))
    };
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
            merge_range_pair((b & 0xffff, d & 0xffff, c & 0xffff, s & 0xffff), (b >> 16, d >> 16, c >> 16, s >> 16), 16, rem)
        } else {
            load_range_masks_sse2(bptr, 6, rem)
        };
        let (_, count) = validate_and_decode_range_chunk(bptr, 6, rem, true, masks, out, 0)?;
        Ok(count)
    }};
}

cfg_tier!(avx2 macro_rules! avx2_blank_hit32 {
    ($ptr:expr, $lf:expr, $v14:expr, $o:expr) => {
        _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256($ptr.add($o - 1).cast()), $lf), _mm256_cmpgt_epi8($v14, _mm256_loadu_si256($ptr.add($o).cast())))
    };
});

#[macro_use]
mod sse;
#[macro_use]
mod uri_range;
#[macro_use]
mod avx2;
#[cfg(any(target_arch = "x86_64", kani))]
mod avx512;
mod lazy_scan;
#[cfg(target_arch = "aarch64")]
mod neon;

pub(crate) use avx2::*;
#[cfg(any(target_arch = "x86_64", kani))]
pub(crate) use avx512::*;
pub(crate) use dispatch::*;
pub(crate) use lazy_scan::*;
#[cfg(target_arch = "aarch64")]
pub(crate) use neon::*;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) use sse::*;
pub(crate) use uri_range::*;

// Re-exports of symbols formally cited by verification/antt/*.antt for `kani_proofs`.
#[cfg(all(kani, target_arch = "x86_64"))]
pub use avx2::{
    avx2_ctl_tail_plan, hdr_tail_window, parse_hdr_tail, parse_headers_avx2_ctl_core, parse_request_compat_native_avx2_inner, parse_request_native_avx2, parse_request_native_med, parse_response_compat_native_avx2_inner,
    restore_compat_count,
};
#[cfg(kani)]
pub use lazy_scan::next_header_matches_batch;
#[cfg(all(kani, target_arch = "aarch64"))]
pub use lazy_scan::HeaderIndexNeon;
#[cfg(all(kani, target_arch = "x86_64"))]
pub use lazy_scan::{restore_compat_written, HeaderIndexAvx512};
#[cfg(all(kani, any(target_arch = "x86", target_arch = "x86_64")))]
pub use uri_range::path_scan_avx2_32;
#[cfg(all(kani, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub use uri_range::{dec_range_spec_inline, dec_range_u64, decode_range_chunk_inline, range_ows_span_clean};
#[cfg(all(kani, target_arch = "x86_64"))]
pub use uri_range::{
    load_range_masks_avx2, load_range_masks_sse2, nibble_lut_bad_512_mask, parse_byte_ranges_avx2, parse_byte_ranges_avx2_single, parse_byte_ranges_sse2, path_scan_avx512_64, scan_abs_http_avx2, scan_reason_fast_sse2,
    scan_uri_pq_avx512,
};
#[cfg(kani)]
pub use uri_range::{path_scan_inner, scan_abs_http_uri_fast, scan_uri_pq_fast};
#[cfg(all(kani, target_arch = "aarch64"))]
pub use uri_range::{range_classify_neon, scan_abs_http_neon};

#[cfg(kani)]
#[path = "kani_proofs.rs"]
mod kani_proofs;
