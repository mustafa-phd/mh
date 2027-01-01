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
        if !(16..=38).contains(&len) {
            return Err((6, 0));
        }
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

#[forbid(unsafe_code)]
mod safe_plan {
    use super::InitBuf;
    use super::{
        ascii_or_empty, dispatch_parse, dispatch_parse_headers_from_raw, dispatch_parse_response, find_blank_line, for_each_checked_header_swar, name_eq_ci_unchecked, pack_fused, pack_fused_err, read_le_u16,
        read_le_u64, slice_as_uninit_mut, swar_parse_headers_into_const, swar_parse_headers_into_track_us, FUSED_CRLF_SHIFT, FUSED_FALLBACK_ERR, FUSED_SEC_MASK_BIT, FUSED_US_SHIFT, MAX_TOTAL,
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use super::{fast_ipv4_inline, ipv6_struct_valid, port_valid_fast};
    use crate::span::{Error, Header, ParseCursor, RequestHead, ResponseHead, Span};
    use core::mem::MaybeUninit;
    use marbhttp_header_secure::HeadMeta;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const MAX_SECURE_NATIVE_TOTAL: usize = u16::MAX as usize;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const CTL_HOOK_NONE: u8 = 0;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const CTL_HOOK_SEC_REQ: u8 = 1;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const CTL_HOOK_SEC_RESP: u8 = 2;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const CTL_HOOK_INDEX: u8 = 3;
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx512_ctl_tail_mask(rem: usize) -> u64 {
        if rem >= 64 {
            u64::MAX
        } else {
            (1u64 << rem) - 1
        }
    }
    #[cfg(kani)]
    #[inline(always)]
    pub fn hdr_tail_window(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 16 && pos < total);
        let shift = (pos + 16).saturating_sub(total);
        (pos - shift, (shift & 15) as u32)
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) fn hdr_tail_window_32(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 32 && pos < total);
        let shift = (pos + 32).saturating_sub(total);
        (pos - shift, (shift & 31) as u32)
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    pub enum Avx2CtlTailPlan {
        Full64 { lo: usize, hi: usize },
        Tail32 { off: usize, rshift: u32 },
        Overlap64 { lo: usize, hi: usize, lshift: u32 },
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub fn avx2_ctl_tail_plan(total: usize, chunk_base: usize) -> Avx2CtlTailPlan {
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
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_safe_end(total: usize) -> usize {
        total.saturating_sub(31)
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 64 <= safe_end
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_window_offsets(chunk_base: usize) -> (usize, usize) {
        (chunk_base, chunk_base + 32)
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_fast_skip_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 128 <= safe_end
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_fast_skip_offsets(chunk_base: usize) -> [usize; 4] {
        [chunk_base, chunk_base + 32, chunk_base + 64, chunk_base + 96]
    }
    #[cfg(kani)]
    #[inline(always)]
    pub(crate) const fn avx2_ctl_main_hdr_offsets(chunk_base: usize, bit: usize, line_start: usize, nlen: usize) -> (usize, usize) {
        (chunk_base + bit, line_start + nlen)
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[derive(Clone, Copy)]
    pub(crate) enum Avx2NativeReqPlan {
        OneHdrSmall { load_off: usize, rshift: u32 },
        OneHdrWide { load_off: usize, ctl_rshift: u32, host_rshift: u32, tail_shift: u32 },
        TwoHdr { lo_off: usize, hi_off: usize, hi_lshift: u32, tail_shift: u32 },
        ThreeHdrMed { lo_off: usize, mid_off: usize, hi_off: usize, tail_rshift: u32, tail_shift: u32 },
        Long,
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_native_req_plan(total: usize, hs: usize) -> Avx2NativeReqPlan {
        let rem = total - hs;
        if rem >= 11 && rem <= 26 {
            Avx2NativeReqPlan::OneHdrSmall { load_off: total - 20, rshift: (26 - rem) as u32 }
        } else if rem >= 27 && rem <= 32 {
            Avx2NativeReqPlan::OneHdrWide { load_off: total - 32, ctl_rshift: (32 - rem) as u32, host_rshift: (38 - rem) as u32, tail_shift: (rem - 4) as u32 }
        } else if rem >= 33 && rem <= 64 {
            Avx2NativeReqPlan::TwoHdr { lo_off: hs, hi_off: total - 32, hi_lshift: (rem - 32) as u32, tail_shift: (rem - 4) as u32 }
        } else if rem >= 68 && rem <= 96 {
            let tail_rem = rem - 64;
            Avx2NativeReqPlan::ThreeHdrMed { lo_off: hs, mid_off: hs + 32, hi_off: total - 32, tail_rshift: (32 - tail_rem) as u32, tail_shift: (tail_rem - 4) as u32 }
        } else {
            Avx2NativeReqPlan::Long
        }
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn host_colon_sp_diff(hw: u64) -> u64 {
        ((hw | 0x0000_0000_2020_2020) & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"host: \0\0")
    }
    #[cfg(any(target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn is_host_colon_sp(hw: u64) -> bool {
        host_colon_sp_diff(hw) == 0
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", kani))]
    #[inline(always)]
    pub(crate) const fn avx2_align32_advance(addr: usize, bp: usize) -> usize {
        32 - (addr.wrapping_add(bp) & 31)
    }
    #[inline(always)]
    pub(crate) const fn simd_block_window(he: usize, p: usize, width: usize) -> (usize, usize) {
        let lim = he - width;
        let bs = if p < lim { p } else { lim };
        (bs, p - bs)
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(super) fn sec_first_hit<const IS_RESP: bool>(nlen: usize, first: u8) -> bool {
        const SEC_FIRST_32: [u8; 32] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let f = first | 0x20;
        let exp = SEC_FIRST_32[nlen & 31];
        if IS_RESP {
            (nlen.wrapping_sub(7) < 25) & (f == exp)
        } else {
            (nlen < 32) & ((f == exp) | ((nlen == 14) & (f == b'h')))
        }
    }
    #[inline(always)]
    pub(super) fn finish_tier_eager<const IS_RESP: bool, H>(out: &mut H, reset: fn(&mut H), set_count: fn(&mut H, usize), pok: bool, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> u64 {
        match hdr_res {
            Ok((end, count, _, _, _, _)) => {
                set_count(out, count);
                (end as u64) | if IS_RESP { (pok as u64) << 40 } else { 0 }
            }
            Err(e) => {
                reset(out);
                pack_fused_err(e)
            }
        }
    }
    #[inline]
    pub(super) fn finish_tier_fused<const IS_RESP: bool>(pok: bool, meta: HeadMeta, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> (u64, u64) {
        match hdr_res {
            Ok((end, count, crlf, us_idx, sec_mask, sec_ok)) => {
                let head_bits = pack_fused(0, 0, !IS_RESP && pok, meta);
                if count > 0xffff {
                    return (FUSED_FALLBACK_ERR, 0);
                }
                if end == 0 {
                    return (FUSED_FALLBACK_ERR, (1u64 << 63) | ((crlf as u64) << 46) | head_bits | ((count as u64) << 24) | (us_idx as u64));
                }
                let p = (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((count as u64) << 46) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) } | if sec_ok { FUSED_SEC_MASK_BIT } else { 0 };
                (p, sec_mask)
            }
            Err(e) => (pack_fused_err(e), 0),
        }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn finish_request_line_simd<const FUSED: bool>(buf: &[u8], ms: Span, ps: usize, pe: usize, mut meta: HeadMeta, mut path_ok: bool) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
        if FUSED && path_ok {
            path_ok = buf[ps] == b'/' && (pe - ps == 1 || buf[ps + 1] != b'/');
        }
        let (v, pos, crlf) = if pe + 11 <= buf.len() {
            let vw = read_le_u64(buf, pe + 1);
            let nl = u16::from_le_bytes([buf[pe + 9], buf[pe + 10]]);
            if (((vw ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | ((nl ^ u16::from_le_bytes(*b"\r\n")) as u64)) == 0 {
                (((vw >> 56) & 1) as u8, pe + 11, true)
            } else {
                crate::span::version_and_crlf_meta(buf, pe + 1)?
            }
        } else {
            crate::span::version_and_crlf_meta(buf, pe + 1)?
        };
        if FUSED {
            meta.strict_crlf &= crlf;
        }
        Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos, meta, path_ok))
    }
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn parse_native_fallback<H: Default>(
        b: &[u8], prev: usize, headers: &mut [Header], dispatch: impl FnOnce(&[u8], &mut H, &mut InitBuf<'_, Header>) -> Result<usize, Error>, reset: fn(&mut H), finish: impl FnOnce(H) -> usize,
    ) -> Result<usize, Error> {
        let mut h = H::default();
        let cap = if b.len() > MAX_TOTAL { &b[..MAX_TOTAL] } else { b };
        let r = dispatch(cap, &mut h, &mut InitBuf::from_slice(headers)).map_err(|e| {
            reset(&mut h);
            if e == Error::Incomplete && b.len() > MAX_TOTAL {
                Error::Invalid
            } else {
                e
            }
        });
        let cnt = finish(h);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
        r
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_fallback(b: &[u8], o: &mut RequestHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse, crate::span::reset_request_head, |h| {
            *o = h;
            h.count
        })
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn finish_native_req(o: &mut RequestHead, headers: &mut [Header], mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let ps = mlen + 1;
        (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn finish_native_req_n<const N: usize>(o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let mut h = RequestHead::default();
        finish_native_req(&mut h, &mut o.headers, mlen, pe, ver, prev, cnt);
        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_fallback_n<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        let r = parse_request_native_fallback(b, &mut h, &mut o.headers);
        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        r
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn finish_native_resp(o: &mut ResponseHead, headers: &mut [Header], ver: u8, code: u16, reason: Span, prev: usize, cnt: usize) {
        (o.version, o.code, o.reason, o.count) = (ver, code, reason, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_response_native_fallback(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse_response, crate::span::reset_response_head, |h| {
            *o = h;
            h.count
        })
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn pack_secure_req_native(end: usize, cnt: usize, mlen: usize, pe: usize, ver: u8, host0_valid: bool) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && mlen <= 7 && pe <= MAX_SECURE_NATIVE_TOTAL && ver <= 1);
        (end as u64) | ((cnt as u64) << 17) | ((mlen as u64) << 25) | ((pe as u64) << 28) | ((ver as u64) << 44) | (u64::from(host0_valid) << 45)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn pack_secure_resp_native(end: usize, cnt: usize, code: u16, ver: u8, reason: Span) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && code <= 0x3ff && ver <= 1 && reason.off <= 31 && reason.len <= u16::MAX as u32);
        (end as u64) | ((cnt as u64) << 17) | ((code as u64) << 25) | ((ver as u64) << 35) | ((reason.off as u64) << 36) | ((reason.len as u64) << 41)
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_secure_native_bail<const IS_RESP: bool>(pre: &[u8], headers: &mut [Header], count: &mut usize, (line_start, written, mut sec_mask): (usize, usize, u64)) -> Option<(usize, usize, u64)> {
        if written > headers.len() || line_start >= pre.len() {
            *count = (*count).min(headers.len()).max(written);
            return None;
        }
        match swar_parse_headers_into_track_us(pre, line_start, slice_as_uninit_mut(&mut headers[written..])) {
            Ok((end, more, strict_crlf, us_idx)) => {
                let cnt = written + more;
                if strict_crlf && us_idx == more && cnt <= 64 && end <= MAX_SECURE_NATIVE_TOTAL {
                    for (i, h) in headers.iter().enumerate().take(cnt).skip(written) {
                        let name = h.name.as_slice(pre);
                        if name.len() > 63 {
                            *count = (*count).min(headers.len()).max(cnt);
                            return None;
                        }
                        if !name.is_empty() && sec_first_hit::<IS_RESP>(name.len(), name[0]) {
                            sec_mask |= 1u64 << i;
                        }
                    }
                    return Some((end, cnt, sec_mask));
                }
                *count = (*count).min(headers.len()).max(cnt);
                None
            }
            Err(_) => {
                *count = headers.len();
                None
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_native_long_bail<H>(
        b: &[u8], o: &mut H, headers: &mut [Header], (line_start, written): (usize, usize), on_ok: impl FnOnce(&mut H, &mut [Header], usize), on_err: impl FnOnce(&mut H, &mut [Header]),
    ) -> Result<usize, Error> {
        match dispatch_parse_headers_from_raw(b, line_start, slice_as_uninit_mut(&mut headers[written..])) {
            Ok((end, more)) => {
                on_ok(o, headers, written + more);
                Ok(end)
            }
            Err(e) => {
                on_err(o, headers);
                Err(e)
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_request_native_long_bail(b: &[u8], o: &mut RequestHead, headers: &mut [Header], (mlen, pe, ver, prev): (usize, usize, u8, usize), bail: (usize, usize)) -> Result<usize, Error> {
        parse_native_long_bail(
            b,
            o,
            headers,
            bail,
            |x, hdrs, cnt| finish_native_req(x, hdrs, mlen, pe, ver, prev, cnt),
            |x, hdrs| {
                let clear = bail.1.max(prev).min(hdrs.len());
                crate::span::clear_headers_tail(&mut hdrs[..clear]);
                crate::span::reset_request_head(x);
            },
        )
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub fn restore_compat_count<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], written: usize) {
        let lim = written.min(headers.len());
        for h in &mut headers[..lim] {
            h.write(crate::EMPTY_HEADER);
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[cold]
    #[inline(never)]
    pub fn restore_compat_written<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], raw: u64) {
        restore_compat_count(headers, ((raw >> 16) & 0xFFFF_FFFF) as usize);
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn checked_lookup_swar(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
        let (nlen, mut found) = (name.len(), None);
        for_each_checked_header_swar(sl, hs, |ns, vs| {
            if found.is_none() && ns.len as usize == nlen && name_eq_ci_unchecked(ns.as_slice(sl), name) {
                found = Some(vs);
            }
            Ok(())
        })?;
        Ok(found)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn parse_lazy_head_fallback_direct(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
        let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
        let tot = head.len();
        let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
        let e = end.ok_or(Error::Incomplete)?;
        Ok((crate::lazy::LazyHead { method: m, path: p, version: v, headers_start: hs as u32, headers_end: e as u32 }, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r')))
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(super) fn with_resp_head<const N: usize>(o: &mut crate::span::ResponseN<N>, f: impl FnOnce(&mut ResponseHead, &mut [Header]) -> Result<usize, Error>) -> Result<usize, Error> {
        let mut h = ResponseHead { count: o.count.min(N), ..ResponseHead::default() };
        let res = f(&mut h, &mut o.headers);
        (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count);
        res
    }
    #[cfg(any(feature = "simd-tier-override", not(all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))))]
    #[inline]
    pub(crate) fn parse_batch_scalar<T>(buf: &[u8], out: &mut [T], mut offsets: Option<&mut [usize]>, mut parse_one: impl FnMut(&[u8], &mut T) -> Result<usize, Error>) -> Result<(usize, usize), Error> {
        let cap = offsets.as_ref().map_or(out.len(), |o| out.len().min(o.len()));
        let (mut off, mut count) = (0usize, 0usize);
        while count < cap && off < buf.len() {
            match parse_one(&buf[off..], &mut out[count]) {
                Ok(n) => {
                    if let Some(ref mut offs) = offsets {
                        offs[count] = off;
                    }
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
        Ok((count, off))
    }
    #[cold]
    #[inline(never)]
    pub(super) fn reason_non_ascii_fallback(sl: &[u8]) -> &str {
        ascii_or_empty(sl)
    }
    #[inline]
    pub(super) fn finish_fallback_fused(buf: &[u8], pos: usize, meta: HeadMeta, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, u64), u64> {
        let head_bits = pack_fused(0, 0, false, meta);
        match swar_parse_headers_into_const(buf, pos, headers) {
            Ok((end, count, crlf, us_idx, _, _)) => Ok((count, (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | if crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) })),
            Err(e) => Err(pack_fused_err(e)),
        }
    }
    #[cold]
    #[inline(never)]
    pub(super) fn fallback_parse_fused<H>(
        buf: &[u8], out: &mut H, headers: &mut [MaybeUninit<Header>], state: u64, parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, set_count: impl FnOnce(&mut H, usize),
        reset: impl FnOnce(&mut H),
    ) -> (u64, u64) {
        let res = if state != 0 {
            continue_parse_fused(buf, headers, state)
        } else {
            match parse_line(buf, out) {
                Ok((pos, meta)) => finish_fallback_fused(buf, pos, meta, headers),
                Err(e) => Err(pack_fused_err(e)),
            }
        };
        match res {
            Ok((count, bits)) => {
                set_count(out, count);
                (bits, 0)
            }
            Err(e) => {
                reset(out);
                (e, 0)
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(super) fn continue_parse_fused(buf: &[u8], headers: &mut [MaybeUninit<Header>], state: u64) -> Result<(usize, u64), u64> {
        let pos = (state & 0xff_ffff) as usize;
        let count = ((state >> 24) & 0xffff) as usize;
        let head_bits = state & (0x3fu64 << 40);
        let all_crlf = ((state >> 46) & 1) != 0;
        let us_idx = if all_crlf { count } else { usize::MAX };
        let res = if us_idx != usize::MAX {
            swar_parse_headers_into_const(buf, pos, &mut headers[count..]).map(|(e, m, c, _, _, _)| (e, m, c, us_idx))
        } else {
            swar_parse_headers_into_track_us(buf, pos, &mut headers[count..]).map(|(e, m, c, u)| (e, m, c, count + u))
        };
        match res {
            Ok((end, more, tail_crlf, final_us_idx)) => {
                let final_count = count + more;
                let final_crlf = all_crlf & tail_crlf;
                Ok((final_count, (end as u64) | ((final_us_idx as u64) << FUSED_US_SHIFT) | if final_crlf { head_bits } else { head_bits & !(1u64 << FUSED_CRLF_SHIFT) }))
            }
            Err(e) => Err(pack_fused_err(e)),
        }
    }
    // --- Pure-safe range, reason, host, and IPv6 mask helpers (extracted from simd/uri_range.rs) ---
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
    #[inline(always)]
    pub(crate) fn range_dec_shift32(n: usize) -> u32 {
        debug_assert!((1..=4).contains(&n));
        (((4usize.wrapping_sub(n)) & 3) << 3) as u32
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
    #[inline(always)]
    pub(crate) fn range_dec_shift64(n: usize) -> u32 {
        debug_assert!((1..=8).contains(&n));
        (((8usize.wrapping_sub(n)) & 7) << 3) as u32
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64", kani),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn range_tail_shift(width: usize, rem: usize) -> u32 {
        debug_assert!((1..=width).contains(&rem) && width <= 32);
        (width.wrapping_sub(rem) & 31) as u32
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64", kani),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn range_pair_shift(width: usize, rem: usize) -> u32 {
        debug_assert!(rem > width && rem <= width * 2 && rem <= 63);
        (rem.wrapping_sub(width) & 63) as u32
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64", kani),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn shift_range_tail((a, b, c, s): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
        let r = range_tail_shift(width, rem);
        ((a >> r) as u64, (b >> r) as u64, (c >> r) as u64, (s >> r) as u64)
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64", kani),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn merge_range_pair((a0, b0, c0, s0): (u32, u32, u32, u32), (a1, b1, c1, s1): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
        let sh = range_pair_shift(width, rem);
        (a0 as u64 | ((a1 as u64) << sh), b0 as u64 | ((b1 as u64) << sh), c0 as u64 | ((c1 as u64) << sh), s0 as u64 | ((s1 as u64) << sh))
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
    #[inline(always)]
    pub fn range_ows_span_clean(ows: u64, p0: usize, end: usize) -> bool {
        debug_assert!(p0 <= end && end <= 63);
        let p0_sh = (p0 & 63) as u32;
        let span_sh = (end.saturating_sub(p0) & 63) as u32;
        ((ows >> p0_sh) & ((1u64 << span_sh) - 1)) == 0
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn load_range_masks_16(base: usize, rem: usize, mut m16: impl FnMut(usize) -> (u32, u32, u32, u32)) -> (u64, u64, u64, u64) {
        if rem > 16 {
            merge_range_pair(m16(base), m16(base + rem - 16), 16, rem)
        } else {
            shift_range_tail(m16(base + rem - 16), 16, rem)
        }
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn finish_reason_mask(buf: &[u8], rs: usize, mask: u32) -> Option<(Span, usize, bool)> {
        if mask != 0 {
            let at = rs + mask.trailing_zeros() as usize;
            if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
                return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
            }
        }
        None
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn host_valid_from_masks(buf: &[u8], off: usize, len: usize, bh: u32, mut dm: u32) -> bool {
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
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        any(
            feature = "simd-tier-override",
            not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
        )
    ))]
    #[inline(always)]
    pub(crate) fn finish_abs_ipv6_short(rb: u32, bad: u32, col: u32) -> Option<usize> {
        if (rb & 3) != 0 {
            return None;
        }
        let n = rb.trailing_zeros() as usize;
        let mask = (1u32 << n) - 1;
        if (bad & mask) != 0 || !ipv6_struct_valid((col & mask) as u64, n) {
            return None;
        }
        Some(n + 2)
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn finish_secure_native_req_ctl<const N: usize>(
        pre: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8, host0_valid: bool, res: Result<(usize, usize, u64), (usize, usize, u64)>,
    ) -> (u64, u64) {
        match res {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid), sec_mask),
            Ok((_, written, _)) => {
                o.count = o.count.min(N).max(written);
                (0, 0)
            }
            Err(bail) => match parse_secure_native_bail::<false>(pre, &mut o.headers, &mut o.count, bail) {
                Some((end, cnt, sec_mask)) => (pack_secure_req_native(end, cnt, mlen, pe, ver, host0_valid), sec_mask),
                None => (0, 0),
            },
        }
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn finish_request_resume_fresh(
        o: &mut RequestHead, headers: &mut [Header], (ms, ps, ver): (Span, Span, u8), prev: usize, c: &mut ParseCursor, res: Result<(usize, usize), (usize, usize)>,
    ) -> Option<Result<usize, Error>> {
        match res {
            Ok((end, cnt)) => {
                (o.method, o.path, o.version, o.count) = (ms, ps, ver, cnt);
                if cnt < prev {
                    crate::span::clear_headers_tail(&mut headers[cnt..prev]);
                }
                Some(Ok(end))
            }
            Err((line_start, written)) => {
                (o.method, o.path, o.version, o.count) = (ms, ps, ver, written);
                if written < prev {
                    crate::span::clear_headers_tail(&mut headers[written..prev]);
                }
                *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                None
            }
        }
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn finish_headers_resume_ctl(c: &mut ParseCursor, cnt: usize, res: Result<(usize, usize), (usize, usize)>) -> Option<usize> {
        match res {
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
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline(always)]
    pub(crate) fn with_req_head_resume<const N: usize>(
        o: &mut crate::span::RequestN<N>, c: &mut ParseCursor, f: impl FnOnce(&mut RequestHead, &mut [Header], &mut ParseCursor) -> Option<Result<usize, Error>>,
    ) -> Option<Result<usize, Error>> {
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        let res = f(&mut h, &mut o.headers, c);
        if res.is_some() || c.offset != 0 {
            (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        }
        res
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn parse_compat_with_line<'b, H, Extra, const RESTORE_ON_ERR: bool>(
        buf: &'b [u8], out: &mut H, headers: &mut [MaybeUninit<crate::Header<'b>>], parse_line: impl FnOnce(&'b [u8], &mut H) -> Result<(usize, Extra), Error>,
        parse_hdrs: impl FnOnce(&'b [u8], usize, &mut [MaybeUninit<crate::Header<'b>>]) -> Result<(usize, usize), (Error, usize)>, set_count: fn(&mut H, usize), reset: fn(&mut H),
    ) -> Result<(usize, Extra), Error> {
        let (pos, extra) = match parse_line(buf, out) {
            Ok(v) => v,
            Err(e) => {
                reset(out);
                return Err(e);
            }
        };
        match parse_hdrs(buf, pos, headers) {
            Ok((end, count)) => {
                set_count(out, count);
                Ok((end, extra))
            }
            Err((e, written)) => {
                if RESTORE_ON_ERR && written > 0 {
                    restore_compat_count(headers, written);
                }
                reset(out);
                Err(e)
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(crate) fn finish_compat_headers_err<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], res: Result<(usize, usize), (Error, usize)>) -> Result<(usize, usize), Error> {
        match res {
            Ok(v) => Ok(v),
            Err((e, written)) => {
                restore_compat_written(headers, (written as u64) << 16);
                Err(e)
            }
        }
    }
}

#[macro_use]
mod sse;
#[macro_use]
mod uri_range;
#[macro_use]
mod avx2;
#[cfg(target_arch = "x86_64")]
mod avx512;
mod lazy_scan;
#[cfg(target_arch = "aarch64")]
mod neon;

pub(crate) use avx2::*;
#[cfg(target_arch = "x86_64")]
pub(crate) use avx512::*;
pub(crate) use dispatch::*;
pub(crate) use lazy_scan::*;
#[cfg(target_arch = "aarch64")]
pub(crate) use neon::*;
pub(crate) use safe_plan::*;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) use sse::*;
pub(crate) use uri_range::*;

// Symbol-citation anchors for verification/antt/*.antt and verification/rattle/*.rt
// (the unconditional `pub(crate) use <submod>::*;` globs above already expose all items to `simd` and `kani_proofs`).
#[cfg(any())]
pub use crate::scalar::parse_headers_with;
#[cfg(any())]
pub use avx2::{parse_hdr_tail, parse_headers_avx2_ctl_core, parse_request_compat_native_avx2_inner, parse_request_native_avx2, parse_request_native_med, parse_response_compat_native_avx2_inner};
#[cfg(any())]
pub use lazy_scan::{next_header_matches_batch, HeaderIndexAvx512, HeaderIndexNeon};
#[cfg(any())]
pub use safe_plan::{avx2_ctl_tail_plan, hdr_tail_window, range_ows_span_clean, restore_compat_count, restore_compat_written};
#[cfg(any())]
pub use uri_range::{
    dec_range_spec_inline, dec_range_u64, decode_range_chunk_inline, load_range_masks_avx2, load_range_masks_sse2, nibble_lut_bad_512_mask, parse_byte_ranges_avx2, parse_byte_ranges_avx2_single, parse_byte_ranges_sse2,
    path_scan_avx2_32, path_scan_avx512_64, path_scan_inner, range_classify_neon, scan_abs_http_avx2, scan_abs_http_neon, scan_abs_http_uri_fast, scan_reason_fast_sse2, scan_uri_pq_avx512, scan_uri_pq_fast,
};

#[cfg(kani)]
#[path = "kani_proofs.rs"]
mod kani_proofs;
