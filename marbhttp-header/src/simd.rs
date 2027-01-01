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
    #[cfg(target_arch = "x86_64")]
    alnum_dash_lo: [u8; 16],
    #[cfg(target_arch = "x86_64")]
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
    #[cfg(target_arch = "x86_64")]
    alnum_dash_lo: [10, 14, 14, 14, 14, 14, 14, 14, 14, 14, 12, 4, 4, 5, 4, 4],
    #[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
const ALNUM_DASH_LO: &[u8; 16] = &SIMD_LUTS.alnum_dash_lo;
#[cfg(target_arch = "x86_64")]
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
#[cfg(target_arch = "x86_64")]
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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
trait HeaderOut<'b>: Sized {
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
enum ValEol {
    Done(usize, bool, usize),
    Cont,
    Eof,
    CrEof,
    Inv,
}
/// # Safety
/// `at < total` and `ptr` must be valid for reads up to `total`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn check_val_eol(ptr: *const u8, total: usize, at: usize) -> ValEol {
    // SAFETY: caller guarantees `at < total` and `ptr` is valid for `total` bytes.
    unsafe {
        if at + 1 < total {
            let w = core::ptr::read_unaligned(ptr.add(at) as *const u16).to_le();
            if w == u16::from_le_bytes(*b"\r\n") {
                return ValEol::Done(at, true, at + 2);
            }
            if (w as u8) == b'\n' {
                return ValEol::Done(at, false, at + 1);
            }
            return if (w as u8) == b'\t' || (w as u8) >= 0x80 { ValEol::Cont } else { ValEol::Inv };
        }
        match *ptr.add(at) {
            b'\n' => ValEol::Done(at, false, at + 1),
            b'\r' => ValEol::CrEof,
            b'\t' | 0x80..=0xff => ValEol::Eof,
            _ => ValEol::Inv,
        }
    }
}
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
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
/// Trims leading and trailing OWS from a header value slice `[colon_pos + 1..eol_pos)`.
///
/// # Safety
/// Caller must guarantee `colon_pos + 1 <= eol_pos <= buf.len()` and that `ptr` is valid for reads up to `eol_pos`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn trim_ows_fast<const RELAXED: bool>(ptr: *const u8, colon_pos: usize, eol_pos: usize) -> (usize, usize) {
    // SAFETY: caller guarantees `colon_pos + 1 <= eol_pos <= buf.len()`.
    unsafe {
        if colon_pos + 1 >= eol_pos {
            return (eol_pos, eol_pos);
        }
        let mut vs = colon_pos + 1 + usize::from(*ptr.add(colon_pos + 1) == b' ');
        let mut ve = eol_pos;
        if vs >= ve {
            return (ve, ve);
        }
        let needs_slow = if RELAXED { is_ows_trim::<true>(*ptr.add(vs)) || is_ows_trim::<true>(*ptr.add(ve - 1)) } else { (*ptr.add(vs) <= b' ') | (*ptr.add(ve - 1) <= b' ') };
        if needs_slow {
            (vs, ve) = trim_ows_ptr_slow::<RELAXED>(ptr, vs, ve);
        }
        (vs, ve)
    }
}
/// # Safety
/// Caller must ensure SSE4.2 is enabled on the current CPU and `buf.len() >= 16`.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline]
unsafe fn sse42_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
    // SAFETY: SSE4.2 is enabled on this function; `total >= 16`; static tables are 16 bytes; `headers` is valid.
    unsafe {
        simd_block_scanner!(@init sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
        let hstart = headers.as_mut_ptr().cast::<Header>();
        let (mut hcur, hend) = (hstart, hstart.add(headers.len()));
        let slm = if IS_RESP { marbhttp_header_secure::_swar::SEC_LEN_MASK_RESP } else { marbhttp_header_secure::_swar::SEC_LEN_MASK_REQ };
        let (mut sec_mask, mut sec_ok, mut us_idx) = (0u64, FUSED, usize::MAX);
        loop {
            if pos >= total {
                return Err(Error::Incomplete);
            }
            let mut sp = pos;
            let colon_pos = simd_block_scanner!(@scan_name sc, ptr, total, sp, block_end, bad_name_mask, bad_val_mask, mask_state,
                return Err(if hcur >= hend { Error::TooManyHeaders } else { Error::Incomplete }));
            let b = *ptr.add(colon_pos);
            if colon_pos == pos {
                if b == b'\r' {
                    if pos + 1 >= total {
                        return Err(Error::Incomplete);
                    }
                    if *ptr.add(pos + 1) != b'\n' {
                        return Err(Error::Invalid);
                    }
                    pos += 2;
                    break;
                }
                if b == b'\n' {
                    if FUSED {
                        mask_state &= !4;
                    }
                    pos += 1;
                    break;
                }
                if FUSED && b == b'_' {
                    if hcur >= hend {
                        return Err(Error::TooManyHeaders);
                    }
                    (us_idx, sec_ok, sc.4, block_end) = (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i), 0);
                    continue;
                }
                return Err(Error::Invalid);
            }
            if hcur >= hend {
                return Err(Error::TooManyHeaders);
            }
            if b != b':' {
                if FUSED && b == b'_' {
                    (us_idx, sec_ok, sc.4, block_end) = (hcur.offset_from(hstart) as usize, false, _mm_loadu_si128(TCHAR_A.as_ptr() as *const __m128i), 0);
                    continue;
                }
                return Err(Error::Invalid);
            }
            let mut vsp = colon_pos + 1;
            if vsp >= total {
                return Err(Error::Incomplete);
            }
            let (eol_pos, is_cr, next_pos) = simd_block_scanner!(@scan_value sc, ptr, total, vsp, block_end, bad_val_mask, mask_state,
                return Err(Error::Incomplete), |_at| return Err(Error::Incomplete));
            if FUSED {
                mask_state &= !((!is_cr as u8) << 2);
            }
            let (vs, ve) = trim_ows_fast::<false>(ptr, colon_pos, eol_pos);
            write_header_at(hcur, pos, colon_pos, vs, ve);
            if FUSED {
                let (i, n) = (hcur.offset_from(hstart) as usize, colon_pos - pos);
                sec_ok &= (i | n) < 64;
                sec_mask |= ((slm >> (n & 63)) & 1) << (i & 63);
            }
            hcur = hcur.add(1);
            pos = next_pos;
        }
        let cnt = hcur.offset_from(hstart) as usize;
        Ok((pos, cnt, !FUSED || (mask_state & 4) != 0, us_idx.min(cnt), sec_mask, sec_ok))
    }
}
#[inline(always)]
fn finish_tier_eager<const IS_RESP: bool, H>(out: &mut H, reset: fn(&mut H), set_count: fn(&mut H, usize), pok: bool, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> u64 {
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
#[inline(always)]
fn finish_tier_fused<const IS_RESP: bool>(pok: bool, meta: HeadMeta, hdr_res: Result<(usize, usize, bool, usize, u64, bool), Error>) -> (u64, u64) {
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
macro_rules! define_tier_pair {
    (
        cfg: $cfg:meta, tf: $tf:meta, assume_avx2: $a2:expr,
        req: ($req_e:ident, $req_f:ident, |$rbuf:ident, $rfused:ident| $rline:expr),
        resp: ($resp_e:ident, $resp_f:ident),
        headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        define_tier_pair!(
            @one $cfg, $tf, false, RequestHead, reset_request_head, $req_e, $req_f,
            (m, p, ver, pos, meta, pok), |o| { (o.method, o.path, o.version) = (m, p, ver); }, pos, meta, pok,
            |$rbuf, $rfused| $rline,
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
        define_tier_pair!(
            @one $cfg, $tf, true, ResponseHead, reset_response_head, $resp_e, $resp_f,
            (ver, code, r, pos, meta, rasc), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, pos, meta, rasc,
            |buf, _F| {
                crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
                    // SAFETY: `$a2` is `true` only on AVX2/AVX-512 tiers where AVX2+BMI1+BMI2 are enabled.
                    unsafe { scan_reason_fast_tier::<$a2>(b, rs) }
                })
            },
            |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr
        );
    };
    (
        @fn $mode:ident, $ret:ty, $fused_val:expr, $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $name:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        /// # Safety
        /// Caller must ensure the required target features are enabled and `hstart..hend` is a valid mutable `Header` range.
        #[$cfg]
        #[$tf]
        #[inline(never)]
        unsafe fn $name(buf: &[u8], out: &mut $Head, hstart: *mut Header, hend: *mut Header) -> $ret {
            const IS_RESP: bool = $is_resp;
            let tot = buf.len();
            debug_assert!(tot <= MAX_TOTAL);
            let $lpat = match { const $lfused: bool = $fused_val; let _ = $lfused; let $lbuf = buf; $lexpr } {
                Ok(v) => v,
                Err(e) => return define_tier_pair!(@err $mode, out, $reset, e),
            };
            { let $ob = &mut *out; $assign }
            let hdr_res = { const $hfused: bool = $fused_val; let _ = $hfused; let ($hbuf, $htot, $hpos, $hstart, $hend) = (buf, tot, $pid, hstart, hend); $hexpr };
            define_tier_pair!(@fin $mode, IS_RESP, $Head, $reset, out, $pok, $mid, hdr_res)
        }
    };
    (@err eager, $out:ident, $reset:ident, $e:ident) => {{ crate::span::$reset($out); pack_fused_err($e) }};
    (@err fused, $_out:ident, $_reset:ident, $e:ident) => { (pack_fused_err($e), 0) };
    (@fin eager, $ir:ident, $Head:ty, $reset:ident, $out:ident, $pok:ident, $mid:ident, $res:ident) => {{ let _ = $mid; finish_tier_eager::<$ir, $Head>($out, crate::span::$reset, |o, c| o.count = c, $pok, $res) }};
    (@fin fused, $ir:ident, $_Head:ty, $_reset:ident, $_out:ident, $pok:ident, $mid:ident, $res:ident) => { finish_tier_fused::<$ir>($pok, $mid, $res) };
    (
        @one $cfg:meta, $tf:meta, $is_resp:expr, $Head:ty, $reset:ident, $entry:ident, $fused:ident,
        $lpat:pat, |$ob:ident| $assign:block, $pid:ident, $mid:ident, $pok:ident,
        |$lbuf:ident, $lfused:ident| $lexpr:expr,
        |$hbuf:ident, $htot:ident, $hpos:ident, $hstart:ident, $hend:ident, $hfused:ident| $hexpr:expr
    ) => {
        define_tier_pair!(@fn eager, u64, false, $cfg, $tf, $is_resp, $Head, $reset, $entry, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
        define_tier_pair!(@fn fused, (u64, u64), true, $cfg, $tf, $is_resp, $Head, $reset, $fused, $lpat, |$ob| $assign, $pid, $mid, $pok, |$lbuf, $lfused| $lexpr, |$hbuf, $htot, $hpos, $hstart, $hend, $hfused| $hexpr);
    };
}
macro_rules! simd_cfg_dispatch {
    (@arms $($c:meta => $e:expr),* $(,)?) => {{
        $(#[$c] { $e })*
    }};
    (
        x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr,
        x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?
    ) => {
        simd_cfg_dispatch!(@arms
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl",
                target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"
            )) => $a5,
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2",
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl"))
            )) => $a2,
            cfg(all(
                target_arch = "x86_64", not(feature = "simd-tier-override"),
                target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))
            )) => $s4,
            cfg(all(
                target_arch = "x86_64",
                any(feature = "simd-tier-override", all(not(target_feature = "sse4.2"), not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
            )) => $xn,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")) => $x2,
            cfg(all(target_arch = "x86", not(feature = "simd-tier-override"), target_feature = "sse4.2", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))) => $xs,
            cfg(all(target_arch = "x86", any(feature = "simd-tier-override", not(any(target_feature = "sse4.2", all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))) => $x0,
            cfg(target_arch = "aarch64") => $a64,
            cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))) => $ot
        )
    };
}
macro_rules! dispatch_simd {
    ($len:expr, avx512: $a5:expr, avx2: $a2:expr, sse42: $s4:expr, neon: $ne:expr $(,)?) => {
        // SAFETY: each branch verifies CPU feature support and minimum length `$len` before invoking the tier kernel.
        unsafe {
            simd_cfg_dispatch! {
                x86_64_avx512: if $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 } },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 && $len >= 64 { $a5 } else if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                x86_avx2: if $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if $len >= 16 { $s4 },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 && $len >= 32 { $a2 } else if f & FEAT_SSE42 != 0 && $len >= 16 { $s4 } },
                aarch64: {
                    if allow_neon_fast() && $len >= 16 { $ne }
                },
                other: {},
            }
        }
    };
}
macro_rules! cfg_tier {
    (avx512 $($i:item)+) => { $(#[cfg(target_arch = "x86_64")] $i)+ };
    (avx2 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ };
    (sse42 $($i:item)+) => { $(#[cfg(any(target_arch = "x86", target_arch = "x86_64"))] $i)+ };
    (neon $($i:item)+) => { $(#[cfg(target_arch = "aarch64")] $i)+ };
}
macro_rules! cfg_not_static_avx512 {
    ($($i:item)+) => {
        $(
            #[cfg(any(
                feature = "simd-tier-override",
                not(all(
                    target_arch = "x86_64",
                    target_feature = "avx512f",
                    target_feature = "avx512bw",
                    target_feature = "avx512vl",
                    target_feature = "avx2",
                    target_feature = "bmi1",
                    target_feature = "bmi2"
                ))
            ))]
            $i
        )+
    };
}
macro_rules! cfg_not_static_avx2 {
    ($($i:item)+) => {
        $(#[cfg(any(feature = "simd-tier-override", not(all(target_arch = "x86_64", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))] $i)+
    };
}
macro_rules! def_avx2_fn {
    (@emit $(#[$a:meta])* fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        /// # Safety
        /// Caller must ensure AVX2+BMI1+BMI2 are enabled and all buffer/pointer preconditions are upheld.
        #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
        $(#[$a])*
        unsafe fn $name $(<$($g)*>)? ($($args)*) -> $ret {
            $($body)*
        }
    };
    (x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg(target_arch = "x86_64")]
        def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });
    };
    (noinline_x64 fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        #[cfg(target_arch = "x86_64")]
        def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* });
    };
    (noinline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[inline(never)] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
    (inline fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[inline] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
    (fn $name:ident $([$($g:tt)*])? ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        cfg_tier!(avx2 def_avx2_fn!(@emit #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))] fn $name $([$($g)*])? ($($args)*) -> $ret { $($body)* }););
    };
}
macro_rules! dispatch_avx2 {
    (@u $call:expr) => {
        // SAFETY: AVX2+BMI1+BMI2 verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx2!(@u $call), x86_64_avx2: dispatch_avx2!(@u $call),
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_avx2: dispatch_avx2!(@u $call), x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) },
            x86_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) }, aarch64: {}, other: {}
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_avx512 {
    (@u $call:expr) => {
        // SAFETY: AVX-512F/BW/VL (+ AVX2+BMI1+BMI2) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $call), x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_64_sse42: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) }, x86_64_none: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $call) },
            x86_avx2: {}, x86_sse42: {}, x86_none: {}, aarch64: {}, other: {}
        }
    };
}
macro_rules! def_neon_fn {
    (inline $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[inline] $($item)* };
    (never $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[inline(never)] $($item)* };
    (cold_never $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] #[cold] #[inline(never)] $($item)* };
    (plain $($item:tt)*) => { /// # Safety
 /// CPU must support ARM64 NEON.
 #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] $($item)* };
}
macro_rules! def_sse42_fn {
    (x64 fn $name:ident ($($args:tt)*) -> $ret:ty { $($body:tt)* }) => {
        /// # Safety
        /// Caller must ensure SSE4.2 is enabled and all buffer/pointer preconditions are upheld.
        #[cfg(target_arch = "x86_64")]
        #[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
        #[cfg_attr(target_feature = "sse4.2", inline(always))]
        unsafe fn $name($($args)*) -> $ret { $($body)* }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_sse42 {
    (@u $call:expr) => {
        // SAFETY: SSE4.2 (implying SSSE3) verified at compile time or via `feature_bits()`.
        unsafe { $call }
    };
    ($call:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) }, aarch64: {}, other: {}
        }
    };
    ($call:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_sse42!(@u $call), x86_64_avx2: dispatch_sse42!(@u $call), x86_64_sse42: dispatch_sse42!(@u $call),
            x86_64_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, x86_avx2: dispatch_sse42!(@u $call),
            x86_sse42: dispatch_sse42!(@u $call), x86_none: if feature_bits() & FEAT_SSE42 != 0 { dispatch_sse42!(@u $call) } else { $miss }, aarch64: { $miss }, other: { $miss }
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
            x86_64_avx512: dispatch_avx2!(@u $call), x86_64_avx2: dispatch_avx2!(@u $call),
            x86_64_sse42: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) } else { $miss },
            x86_64_none: if feature_bits() & FEAT_AVX2 != 0 { dispatch_avx2!(@u $call) } else { $miss },
            x86_avx2: $miss, x86_sse42: $miss, x86_none: $miss, aarch64: $miss, other: $miss
        }
    };
}
#[cfg(not(target_arch = "x86_64"))]
macro_rules! try_x86_64_avx2 {
    ($call:expr) => {
        None
    };
    ($call:expr, $miss:expr) => {
        $miss
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! try_x86_64_simd {
    ($a512:expr, $a2:expr) => {
        try_x86_64_simd!($a512, $a2, None)
    };
    ($a512:expr, $a2:expr, $miss:expr) => {
        simd_cfg_dispatch! {
            x86_64_avx512: dispatch_avx512!(@u $a512),
            x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { dispatch_avx512!(@u $a512) } else { dispatch_avx2!(@u $a2) },
            x86_64_sse42: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else {
                    $miss
                }
            },
            x86_64_none: {
                let f = feature_bits();
                if f & FEAT_AVX512 != 0 {
                    dispatch_avx512!(@u $a512)
                } else if f & FEAT_AVX2 != 0 {
                    dispatch_avx2!(@u $a2)
                } else {
                    $miss
                }
            },
            x86_avx2: $miss, x86_sse42: $miss, x86_none: $miss, aarch64: $miss, other: $miss
        }
    };
}
#[cfg(not(target_arch = "x86_64"))]
macro_rules! try_x86_64_simd {
    ($a512:expr, $a2:expr) => {
        None
    };
    ($a512:expr, $a2:expr, $miss:expr) => {
        $miss
    };
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
mod simd_range {
    #[inline(always)]
    pub(super) fn range_dec_shift32(n: usize) -> u32 {
        debug_assert!((1..=4).contains(&n));
        (((4usize.wrapping_sub(n)) & 3) << 3) as u32
    }
    #[inline(always)]
    pub(super) fn range_dec_shift64(n: usize) -> u32 {
        debug_assert!((1..=8).contains(&n));
        (((8usize.wrapping_sub(n)) & 7) << 3) as u32
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(super) unsafe fn dec_range_u32_tail(end: *const u8, n: usize) -> u64 {
        let shift = range_dec_shift32(n);
        // SAFETY: caller guarantees `end.sub(4)` is valid for a 4-byte unaligned read and `1 <= n <= 4` (so `shift < 32`).
        let w = unsafe { core::ptr::read_unaligned(end.sub(4).cast::<u32>()).to_le() };
        crate::range::swar_dec4_le(w & (0x0f0f_0f0fu32 << shift))
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(super) unsafe fn dec_range_u64_tail(end: *const u8, n: usize) -> u64 {
        let shift = range_dec_shift64(n);
        // SAFETY: caller guarantees `end.sub(8)` is valid for an 8-byte unaligned read and `1 <= n <= 8` (so `shift < 64`).
        let w = unsafe { core::ptr::read_unaligned(end.sub(8).cast::<u64>()).to_le() };
        crate::range::swar_dec8_le(w & (0x0f0f_0f0f_0f0f_0f0fu64 << shift))
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(super) unsafe fn dec_range_u64(end: *const u8, n: usize) -> u64 {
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
    pub(super) fn range_tail_shift(width: usize, rem: usize) -> u32 {
        debug_assert!((1..=width).contains(&rem) && width <= 32);
        (width.wrapping_sub(rem) & 31) as u32
    }
    #[inline(always)]
    pub(super) fn range_pair_shift(width: usize, rem: usize) -> u32 {
        debug_assert!(rem > width && rem <= width * 2 && rem <= 63);
        (rem.wrapping_sub(width) & 63) as u32
    }
    #[inline(always)]
    pub(super) fn shift_range_tail((a, b, c, s): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
        let r = range_tail_shift(width, rem);
        ((a >> r) as u64, (b >> r) as u64, (c >> r) as u64, (s >> r) as u64)
    }
    #[inline(always)]
    pub(super) fn merge_range_pair((a0, b0, c0, s0): (u32, u32, u32, u32), (a1, b1, c1, s1): (u32, u32, u32, u32), width: usize, rem: usize) -> (u64, u64, u64, u64) {
        let sh = range_pair_shift(width, rem);
        (a0 as u64 | ((a1 as u64) << sh), b0 as u64 | ((b1 as u64) << sh), c0 as u64 | ((c1 as u64) << sh), s0 as u64 | ((s1 as u64) << sh))
    }
    #[inline(always)]
    pub(super) fn range_ows_span_clean(ows: u64, p0: usize, end: usize) -> bool {
        debug_assert!(p0 <= end && end <= 63);
        let p0_sh = (p0 & 63) as u32;
        let span_sh = (end.saturating_sub(p0) & 63) as u32;
        ((ows >> p0_sh) & ((1u64 << span_sh) - 1)) == 0
    }
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(super) unsafe fn dec_range_spec_inline(ptr: *const u8, d1: usize, after: usize, n1: usize, n2: usize) -> Option<crate::range::ByteRangeSpec> {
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
    /// # Safety
    /// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
    #[inline]
    pub(super) unsafe fn decode_range_chunk_ows_slow(
        ptr: *const u8, base: usize, rem: usize, (mut dash, ows, mut sep): (u64, u64, u64), out_ptr: *mut crate::range::ByteRangeSpec, mut count: usize,
    ) -> Result<usize, (usize, usize)> {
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
                let end = if after > p0 {
                    let tail_ows = (!ows) << (64 - after);
                    after - (tail_ows.leading_zeros() as usize).min(after - p0)
                } else {
                    after
                };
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
    /// # Safety
    /// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
    #[inline]
    pub(super) unsafe fn decode_range_chunk_inline(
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
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", kani))]
use simd_range::*;
#[cfg(target_arch = "x86_64")]
macro_rules! range_classify_vec {
    ($v:expr, $mm:ident, $gt:ident, $add:ident, $eq:ident, $or:ident, $andnot:ident, $s1:ident) => {{
        let (vd, vc, vows) = ($eq($v, $s1(b'-' as i8)), $eq($v, $s1(b',' as i8)), $or($eq($v, $s1(b' ' as i8)), $eq($v, $s1(b'\t' as i8))));
        let vbad = $andnot($or($or(vd, vc), vows), $gt($add($v, $s1(80)), $s1(-119)));
        ($mm(vbad) as u32, $mm(vd) as u32, $mm(vc) as u32, $mm(vows) as u32)
    }};
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn load_range_masks_16(base: usize, rem: usize, mut m16: impl FnMut(usize) -> (u32, u32, u32, u32)) -> (u64, u64, u64, u64) {
    if rem > 16 {
        merge_range_pair(m16(base), m16(base + rem - 16), 16, rem)
    } else {
        shift_range_tail(m16(base + rem - 16), 16, rem)
    }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load_range_masks_sse2(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
    unsafe { load_range_masks_16(base, rem, |off| range_classify_vec!(load16_ptr(bptr, off), _mm_movemask_epi8, _mm_cmpgt_epi8, _mm_add_epi8, _mm_cmpeq_epi8, _mm_or_si128, _mm_andnot_si128, _mm_set1_epi8)) }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
/// # Safety
/// `bptr` must be valid for `base + rem` bytes (`1 <= rem <= 63`, `base >= 6`), and `out` must have room for decoded ranges.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn validate_and_decode_range_chunk(
    bptr: *const u8, base: usize, rem: usize, is_last: bool, (bad, mut dash, comma, ows): (u64, u64, u64, u64), out: &mut [crate::range::ByteRangeSpec], count: usize,
) -> Result<(usize, usize), (usize, usize)> {
    debug_assert!((1..=63).contains(&rem));
    let (end_bit, vm, sep) = if is_last {
        (rem, !0u64, comma | (1u64 << (rem & 63)))
    } else {
        if comma == 0 {
            return Err((base, count));
        }
        let eb = 63 - comma.leading_zeros() as usize;
        (eb, (1u64 << (eb & 63)) - 1, comma)
    };
    let num_ranges = sep.count_ones() as usize;
    dash &= vm;
    if (bad & vm) != 0 || dash.count_ones() as usize != num_ranges || count + num_ranges > out.len() {
        return Err((base, count));
    }
    // SAFETY: Caller guarantees `bptr` is valid for `base + rem` bytes and `count + num_ranges <= out.len()`.
    let next_count = unsafe { decode_range_chunk_inline(bptr.add(base), base, rem, (dash, comma, ows, vm, sep), out.as_mut_ptr(), count)? };
    Ok((end_bit, next_count))
}
/// # Safety
/// `input.len() >= 16` and `load_masks(bptr, base, rem)` must return valid classification masks for `base..base + rem`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn parse_byte_ranges_loop<const MAX_CHUNK: usize>(
    input: &[u8], out: &mut [crate::range::ByteRangeSpec], mut load_masks: impl FnMut(*const u8, usize, usize) -> (u64, u64, u64, u64),
) -> Result<usize, (usize, usize)> {
    let (len, mut base, mut count) = (input.len(), 6usize, 0usize);
    if len < 16 {
        return Err((6, 0));
    }
    let bptr = input.as_ptr();
    loop {
        let (rem, is_last) = ((len - base).min(MAX_CHUNK), len - base <= MAX_CHUNK);
        let masks = load_masks(bptr, base, rem);
        // SAFETY: `len >= 16`, `base >= 6`, and `1 <= rem <= MAX_CHUNK <= 63`.
        let (end_bit, next_count) = unsafe { validate_and_decode_range_chunk(bptr, base, rem, is_last, masks, out, count)? };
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
}
#[cfg(target_arch = "x86_64")]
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
def_avx2_fn!(noinline_x64 fn parse_byte_ranges_avx2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `len >= 16` and bounds on all loads/writes.
    unsafe { parse_byte_ranges_x86_body!(loop true, input, out) }
});
def_avx2_fn!(x64 fn parse_byte_ranges_avx2_single(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: caller verified AVX2+BMI1+BMI2; macro enforces `16 <= len <= 38` and bounds on all loads/writes.
    unsafe { parse_byte_ranges_x86_body!(single true, input, out) }
});
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[inline(never)]
fn parse_byte_ranges_sse2(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: SSE2 is baseline on x86_64; length/bounds checks in macro body keep all loads in bounds.
    unsafe { parse_byte_ranges_x86_body!(loop false, input, out) }
}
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
def_neon_fn!(inline unsafe fn range_classify_neon(v: uint8x16_t) -> (u32, u32, u32, u32) {
    // SAFETY: NEON is enabled on this function.
    unsafe {
        let vd = vceqq_u8(v, vdupq_n_u8(b'-'));
        let vc = vceqq_u8(v, vdupq_n_u8(b','));
        let vows = vorrq_u8(vceqq_u8(v, vdupq_n_u8(b' ')), vceqq_u8(v, vdupq_n_u8(b'\t')));
        let vdig = vcleq_u8(vsubq_u8(v, vdupq_n_u8(b'0')), vdupq_n_u8(9));
        let vbad = vmvnq_u8(vorrq_u8(vorrq_u8(vd, vc), vorrq_u8(vows, vdig)));
        (neon_mask_nonzero(vbad) as u32, neon_mask_nonzero(vd) as u32, neon_mask_nonzero(vc) as u32, neon_mask_nonzero(vows) as u32)
    }
});
def_neon_fn!(inline unsafe fn load_range_masks_neon(bptr: *const u8, base: usize, rem: usize) -> (u64, u64, u64, u64) {
    debug_assert!((1..=32).contains(&rem) && base + rem >= 16);
    // SAFETY: NEON is enabled; caller guarantees `1 <= rem <= 32` and `base + rem >= 16` within `input`.
    unsafe { load_range_masks_16(base, rem, |off| range_classify_neon(vld1q_u8(bptr.add(off)))) }
});
def_neon_fn!(never unsafe fn parse_byte_ranges_neon(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    // SAFETY: NEON is enabled; `parse_byte_ranges_loop` enforces `len >= 16` and `1 <= rem <= 32`.
    unsafe { parse_byte_ranges_loop::<32>(input, out, |bptr, base, rem| load_range_masks_neon(bptr, base, rem)) }
});
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn parse_byte_ranges_fast_neon(input: &[u8], out: &mut [crate::range::ByteRangeSpec]) -> Result<usize, (usize, usize)> {
    if !allow_neon_fast() || input.len() < 16 {
        return Err((6, 0));
    }
    // SAFETY: NEON verified by `allow_neon_fast()` and `input.len() >= 16`.
    unsafe { parse_byte_ranges_neon(input, out) }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn nibble_lut_bad_128(lo_t: __m128i, hi_t: __m128i, m0f: __m128i, z: __m128i, d: __m128i) -> __m128i {
    // SAFETY: Caller guarantees SSSE3/SSE4.2 is enabled.
    unsafe { _mm_cmpeq_epi8(nibble_and_128!(lo_t, hi_t, m0f, d), z) }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn nibble_lut_bad_256(lo_t: __m256i, hi_t: __m256i, m0f: __m256i, z: __m256i, d: __m256i) -> __m256i {
    // SAFETY: Caller guarantees AVX2 is enabled.
    unsafe { _mm256_cmpeq_epi8(nibble_and_256!(lo_t, hi_t, m0f, d), z) }
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn nibble_lut_bad_512_mask(lo_t: __m512i, hi_t: __m512i, m0f: __m512i, z: __m512i, d: __m512i) -> u64 {
    // SAFETY: Caller guarantees AVX-512F/BW/VL are enabled.
    unsafe {
        let ok = _mm512_and_si512(_mm512_shuffle_epi8(lo_t, d), _mm512_shuffle_epi8(hi_t, _mm512_and_si512(_mm512_srli_epi16::<4>(d), m0f)));
        _mm512_cmpeq_epi8_mask(ok, z)
    }
}
def_neon_fn!(inline unsafe fn nibble_lut_bad_neon(lo_t: uint8x16_t, hi_t: uint8x16_t, m0f: uint8x16_t, zero: uint8x16_t, d: uint8x16_t) -> uint8x16_t {
    let ok = vandq_u8(vqtbl1q_u8(lo_t, vandq_u8(d, m0f)), vqtbl1q_u8(hi_t, vshrq_n_u8::<4>(d)));
    vceqq_u8(ok, zero)
});
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! path_scan_chunks {
    ($w:expr, $fused:expr, $buf:expr, $pos:expr, $path_ok:expr, |$ptr:ident, $p:ident| $load_stop:expr, |$d1:ident| $bad_mask:expr, |$d2:ident| $all_ok:expr) => {{
        let (total, $ptr, mut $p) = ($buf.len(), $buf.as_ptr(), $pos);
        'psc: {
            while $p + $w <= total {
                let (d, s): (_, u64) = $load_stop;
                if s != 0 {
                    let o = s.trailing_zeros() as usize;
                    if $buf[$p + o] != b' ' {
                        break 'psc Ok(PathScan::Invalid);
                    }
                    if $fused && *$path_ok && o > 0 {
                        let $d1 = &d;
                        *$path_ok = ($bad_mask & ((1u64 << o) - 1)) == 0;
                    }
                    break 'psc Ok(PathScan::Space($p + o));
                }
                if $fused && *$path_ok {
                    let $d2 = &d;
                    *$path_ok = $all_ok;
                }
                $p += $w;
            }
            Err($p)
        }
    }};
}
def_sse42_fn!(x64 fn path_scan_fused_ssse3(buf: &[u8], pos: usize, path_ok: &mut bool) -> Result<PathScan, usize> {
    // SAFETY: caller verified SSE4.2/SSSE3; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 16 <= total`.
    unsafe {
        let (v_off, v_lim, lo_t, hi_t, m0f, z) = (
            _mm_set1_epi8(0x5f),
            _mm_set1_epi8(-35i8),
            _mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()),
            _mm_loadu_si128(TCHAR_B.as_ptr().cast()),
            _mm_set1_epi8(0x0f),
            _mm_setzero_si128(),
        );
        path_scan_chunks!(
            16,
            true,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm_loadu_si128(ptr.add(p).cast());
                (d, (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d, v_off), v_lim)) as u32) as u64)
            },
            |d| (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, *d)) as u32) as u64,
            |d| (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, *d)) as u32) == 0
        )
    }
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
            // SAFETY: SSE2 is baseline on x86_64; `path_scan_chunks!` guards `p + 16 <= buf.len()`.
            let r = unsafe {
                let (v_off, v_lim) = (_mm_set1_epi8(0x5f), _mm_set1_epi8(-35i8));
                path_scan_chunks!(
                    16,
                    FUSED,
                    buf,
                    pos,
                    path_ok,
                    |ptr, p| {
                        let d = _mm_loadu_si128(ptr.add(p).cast());
                        (p, (_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_add_epi8(d, v_off), v_lim)) as u32) as u64)
                    },
                    |p| {
                        let c = &buf[*p..*p + 16];
                        let mut bad = 0u64;
                        for (i, &b) in c.iter().enumerate() {
                            if !((b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_') {
                                bad |= 1u64 << i;
                            }
                        }
                        bad
                    },
                    |p| (marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p)) | marbhttp_header_secure::uri::_swar_bad_pchar8(read_le_u64(buf, *p + 8))) == 0
                )
            };
            match r {
                Ok(scan) => return scan,
                Err(np) => pos = np,
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && buf.len().saturating_sub(pos) >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() - pos >= 16`.
        return unsafe { path_scan_neon_16::<FUSED>(buf, pos, path_ok) };
    }
    path_scan_swar_tail::<FUSED>(buf, pos, path_ok)
}
#[inline(always)]
pub(crate) fn path_scan_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    path_scan_inner::<true>(buf, pos, path_ok)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn finish_reason_mask(buf: &[u8], rs: usize, mask: u32) -> Option<(Span, usize, bool)> {
    if mask != 0 {
        let at = rs + mask.trailing_zeros() as usize;
        if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
            return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
        }
    }
    None
}
def_avx2_fn!(x64 fn scan_reason_fast_avx2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: caller verified AVX2 and `rs + 32 <= buf.len()`.
    let mask = unsafe { _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8(33), _mm256_add_epi8(_mm256_loadu_si256(buf.as_ptr().add(rs).cast()), _mm256_set1_epi8(1)))) as u32 };
    finish_reason_mask(buf, rs, mask)
});
/// # Safety
/// CPU must support AVX-512F/BW/VL and `rs + 64 <= buf.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
unsafe fn scan_reason_fast_avx512(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: caller verified AVX-512F/BW/VL and `rs + 64 <= buf.len()`.
    let mask = unsafe { _mm512_cmplt_epi8_mask(_mm512_add_epi8(_mm512_loadu_si512(buf.as_ptr().add(rs).cast()), _mm512_set1_epi8(1)), _mm512_set1_epi8(33)) };
    if mask != 0 {
        let at = rs + mask.trailing_zeros() as usize;
        if at + 1 < buf.len() && read_le_u16(buf, at) == u16::from_le_bytes(*b"\r\n") {
            return Some((Span { off: rs as u32, len: (at - rs) as u32 }, at + 2, true));
        }
    }
    None
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn scan_reason_fast_sse2(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    if allow_sse2_fast() && rs + 16 <= buf.len() {
        // SAFETY: SSE2 is baseline on x86_64; `rs + 16 <= buf.len()`.
        let mask = unsafe { _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(load16_sse2(buf, rs), _mm_set1_epi8(1)))) as u32 };
        return finish_reason_mask(buf, rs, mask);
    }
    None
}
def_neon_fn!(inline unsafe fn scan_reason_fast_neon(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    // SAFETY: Caller verified NEON support and `rs + 16 <= buf.len()`.
    // Any byte `< 32` or `>= 127` (including DEL and all non-ASCII `0x80..=0xFF`) sets a mask bit,
    // so non-ASCII reason phrases fall back to scalar UTF-8 validation rather than claiming `ascii = true`.
    let mask = unsafe {
        let d = vld1q_u8(buf.as_ptr().add(rs));
        let ctl = vcltq_u8(d, vdupq_n_u8(32));
        let non_ascii = vcgeq_u8(d, vdupq_n_u8(127));
        neon_mask_nonzero(vorrq_u8(ctl, non_ascii)) as u32
    };
    finish_reason_mask(buf, rs, mask)
});
#[inline(always)]
pub(crate) fn scan_reason_fast_baseline(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    return scan_reason_fast_sse2(buf, rs);
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && rs + 16 <= buf.len() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `rs + 16 <= buf.len()`.
        return unsafe { scan_reason_fast_neon(buf, rs) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (buf, rs);
        None
    }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2 and all buffer offsets must stay in bounds.
#[inline(always)]
unsafe fn scan_reason_fast_tier<const ASSUME_AVX2: bool>(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if ASSUME_AVX2 && rs + 32 <= buf.len() {
        // SAFETY: caller guarantees AVX2+BMI1+BMI2 when `ASSUME_AVX2` is true and `rs + 32 <= buf.len()`.
        return unsafe { scan_reason_fast_avx2(buf, rs) };
    }
    scan_reason_fast_baseline(buf, rs)
}
#[inline(always)]
pub(crate) fn scan_reason_fast(buf: &[u8], rs: usize) -> Option<(Span, usize, bool)> {
    #[cfg(target_arch = "x86_64")]
    if rs + 64 <= buf.len() {
        dispatch_avx512!(return scan_reason_fast_avx512(buf, rs));
    }
    #[cfg(target_arch = "x86_64")]
    if rs + 32 <= buf.len() {
        dispatch_avx2!(return scan_reason_fast_avx2(buf, rs));
    }
    scan_reason_fast_baseline(buf, rs)
}
def_avx2_fn!(fn path_scan_avx2_32[const FUSED: bool](buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 32 <= total`.
    let r = unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        let (lo_t, hi_t, m0f, z) = if FUSED {
            (
                _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
                _mm256_set1_epi8(0x0f),
                _mm256_setzero_si256(),
            )
        } else {
            (_mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256(), _mm256_setzero_si256())
        };
        path_scan_chunks!(
            32,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm256_loadu_si256(ptr.add(p).cast());
                (d, (_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(d, v_off), v_lim)) as u32) as u64)
            },
            |d| (_mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, *d)) as u32) as u64,
            |d| (_mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, *d)) as u32) == 0
        )
    };
    match r {
        Ok(scan) => scan,
        Err(np) if FUSED => path_scan_fused(buf, np, path_ok),
        Err(np) => path_scan(buf, np),
    }
});
/// # Safety
/// CPU must support AVX-512F/BW/VL + AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(
    not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
    target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
)]
#[inline]
unsafe fn path_scan_avx512_64<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: caller verified AVX-512F/BW/VL + AVX2+BMI1+BMI2; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs and `path_scan_chunks!` guards `p + 64 <= total`.
    let np = match unsafe {
        let (v33, v127) = (_mm512_set1_epi8(33i8), _mm512_set1_epi8(127i8));
        let (lo_t, hi_t, m0f, z) = if FUSED {
            (_mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())), _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm512_set1_epi8(0x0f), _mm512_setzero_si512())
        } else {
            (_mm512_setzero_si512(), _mm512_setzero_si512(), _mm512_setzero_si512(), _mm512_setzero_si512())
        };
        path_scan_chunks!(
            64,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = _mm512_loadu_si512(ptr.add(p).cast());
                (d, _mm512_cmplt_epu8_mask(d, v33) | _mm512_cmpge_epu8_mask(d, v127))
            },
            |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, *d),
            |d| nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, *d) == 0
        )
    } {
        Ok(scan) => return scan,
        Err(np) => np,
    };
    if np + 32 <= buf.len() {
        // SAFETY: AVX2+BMI1+BMI2 verified by caller.
        return unsafe { path_scan_avx2_32::<FUSED>(buf, np, path_ok) };
    }
    if FUSED {
        path_scan_fused(buf, np, path_ok)
    } else {
        path_scan(buf, np)
    }
}
def_neon_fn!(inline unsafe fn path_scan_neon_16<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    // SAFETY: Caller verified NEON support; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs; `path_scan_chunks!` guards `p + 16 <= total`.
    let np = match unsafe {
        let (v33, v127) = (vdupq_n_u8(33), vdupq_n_u8(127));
        let (lo_t, hi_t, m0f, z) = if FUSED { (vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0)) } else { (vdupq_n_u8(0), vdupq_n_u8(0), vdupq_n_u8(0), vdupq_n_u8(0)) };
        path_scan_chunks!(
            16,
            FUSED,
            buf,
            pos,
            path_ok,
            |ptr, p| {
                let d = vld1q_u8(ptr.add(p));
                (d, neon_mask_nonzero(vorrq_u8(vcltq_u8(d, v33), vcgeq_u8(d, v127))))
            },
            |d| neon_mask_nonzero(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)),
            |d| vmaxvq_u8(nibble_lut_bad_neon(lo_t, hi_t, m0f, z, *d)) == 0
        )
    } {
        Ok(scan) => return scan,
        Err(np) => np,
    };
    path_scan_swar_tail::<FUSED>(buf, np, path_ok)
});
#[inline(always)]
fn path_scan_resume_inner<const FUSED: bool>(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    let rem = buf.len().saturating_sub(pos);
    #[cfg(target_arch = "x86_64")]
    if rem >= 64 {
        dispatch_avx512!(return path_scan_avx512_64::<FUSED>(buf, pos, path_ok));
    }
    if rem >= 32 {
        dispatch_avx2!(return path_scan_avx2_32::<FUSED>(buf, pos, path_ok));
    }
    #[cfg(target_arch = "aarch64")]
    if rem >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `rem >= 16`.
        return unsafe { path_scan_neon_16::<FUSED>(buf, pos, path_ok) };
    }
    if FUSED {
        path_scan_fused(buf, pos, path_ok)
    } else {
        path_scan(buf, pos)
    }
}
#[inline(always)]
pub(crate) fn path_scan_resume(buf: &[u8], pos: usize) -> PathScan {
    let mut pok = false;
    path_scan_resume_inner::<false>(buf, pos, &mut pok)
}
#[inline(always)]
pub(crate) fn path_scan_resume_fused(buf: &[u8], pos: usize, path_ok: &mut bool) -> PathScan {
    path_scan_resume_inner::<true>(buf, pos, path_ok)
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
#[inline(always)]
fn aarch64_feature_bits() -> u8 {
    #[cfg(all(not(miri), feature = "std"))]
    let raw = u8::from(std::arch::is_aarch64_feature_detected!("neon"));
    #[cfg(all(not(miri), not(feature = "std")))]
    let raw = FEAT_NEON;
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
mod feat_cache {
    pub(super) const FEAT_INIT: u8 = 1 << 7;
    pub(super) static CACHED_FEATURES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    #[cold]
    #[inline(never)]
    pub(super) fn init_feature_bits() -> u8 {
        let b = compute_feature_bits() | FEAT_INIT;
        CACHED_FEATURES.store(b, core::sync::atomic::Ordering::Relaxed);
        b
    }
    #[inline(always)]
    pub(super) fn feature_bits() -> u8 {
        use core::sync::atomic::Ordering::Relaxed;
        let v = CACHED_FEATURES.load(Relaxed);
        let raw = (if v != 0 { v } else { init_feature_bits() }) & !FEAT_INIT;
        #[cfg(feature = "simd-tier-override")]
        {
            raw & super::SIMD_TIER_CAP.load(Relaxed)
        }
        #[cfg(not(feature = "simd-tier-override"))]
        {
            raw
        }
    }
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
            let l1 = super::__cpuid_count(1, 0);
            let mut b = ((l1.ecx >> 20) & 1) as u8;
            if ((l1.ecx >> 27) & 3) == 3 && (super::_xgetbv(0) & 6) == 6 {
                let (xcr0, l7) = (super::_xgetbv(0), super::__cpuid_count(7, 0));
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
}
#[cfg(any(
    all(
        target_arch = "x86_64",
        any(feature = "simd-tier-override", not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    ),
    all(target_arch = "x86", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))))
))]
use feat_cache::*;
macro_rules! define_dispatch {
    (
        fn $name:ident $(<$($lt:lifetime,)? $($g:ident : $gb:path),*>)? (buf: &$($blt:lifetime)? [u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty
        { $a512:expr, $a2:expr, $s42:expr, $neon:expr, $sc:expr $(,)? }
    ) => {
        /// # Safety
        /// Caller must ensure any raw pointer arguments (`hstart..hend`) denote a valid, uniquely borrowed mutable `Header` range.
        #[inline]
        unsafe fn $name $(<$($lt,)? $($g : $gb),*>)? (buf: &$($blt)? [u8] $(, $arg: $ty)*) -> $ret {
            macro_rules! c {
                ($f:expr) => {{
                    // SAFETY: caller verified target feature (or scalar fallback) before invoking `$f`.
                    unsafe { ($f)(buf $(, $arg)*) }
                }};
            }
            simd_cfg_dispatch! {
                x86_64_avx512: c!($a512),
                x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { c!($a512) } else { c!($a2) },
                x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { c!($a512) } else if f & FEAT_AVX2 != 0 { c!($a2) } else { c!($s42) } },
                x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { c!($a512) } else if f & FEAT_AVX2 != 0 { c!($a2) } else if f & FEAT_SSE42 != 0 { c!($s42) } else { c!($sc) } },
                x86_avx2: c!($a2),
                x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { c!($a2) } else { c!($s42) },
                x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 { c!($a2) } else if f & FEAT_SSE42 != 0 { c!($s42) } else { c!($sc) } },
                aarch64: if allow_neon_fast() { c!($neon) } else { c!($sc) },
                other: c!($sc),
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! host_char_masks_body {
    ($bytes:expr, $set1:ident, $or:ident, $and:ident, $add:ident, $cmpgt:ident, $cmpeq:ident, $mask:ident) => {{
        let lower = $or($bytes, $set1(0x20));
        let not_alpha = $cmpgt($add(lower, $set1(31)), $set1(-103));
        let not_num_dot_dash = $or($cmpgt($add($bytes, $set1(83)), $set1(-116)), $cmpeq($bytes, $set1(b'/' as i8)));
        ($mask($and(not_alpha, not_num_dot_dash)) as u32, $mask($cmpeq($bytes, $set1(b'.' as i8))) as u32)
    }};
}
/// Classifies 16 bytes of a `Host` header value into `(bad_mask, dot_mask)` using SSE2.
///
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn host_char_masks_128(bytes: __m128i) -> (u32, u32) {
    // SAFETY: SSE2 is baseline on x86_64.
    unsafe { host_char_masks_body!(bytes, _mm_set1_epi8, _mm_or_si128, _mm_and_si128, _mm_add_epi8, _mm_cmpgt_epi8, _mm_cmpeq_epi8, _mm_movemask_epi8) }
}
/// Classifies 32 bytes of a `Host` header value into `(bad_mask, dot_mask)` using AVX2.
///
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn host_char_masks_256(bytes: __m256i) -> (u32, u32) {
    host_char_masks_body!(bytes, _mm256_set1_epi8, _mm256_or_si256, _mm256_and_si256, _mm256_add_epi8, _mm256_cmpgt_epi8, _mm256_cmpeq_epi8, _mm256_movemask_epi8)
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn host16_sse2(b: &[u8], off: usize) -> (u32, u32) {
    // SAFETY: SSE2 is baseline on x86_64; caller guarantees `off + 16 <= b.len()`.
    unsafe { host_char_masks_128(load16_sse2(b, off)) }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! host_masks_16 {
    ($off:expr, $len:expr, |$at:ident| $scan16:expr) => {{
        let (off, len) = ($off, $len);
        if len <= 16 {
            if off + len >= 16 {
                let $at = off + len - 16;
                let ((b, d), sh) = ($scan16, 16 - len);
                (b >> sh, d >> sh)
            } else {
                let $at = 0usize;
                let ((b, d), m) = ($scan16, (1u32 << len) - 1);
                ((b >> off) & m, (d >> off) & m)
            }
        } else {
            let $at = off;
            let (b0, d0) = $scan16;
            let $at = off + len - 16;
            let (b1, d1) = $scan16;
            let sh = len - 16;
            (b0 | (b1 << sh), d0 | (d1 << sh))
        }
    }};
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn host_valid_from_masks(buf: &[u8], off: usize, len: usize, bh: u32, mut dm: u32) -> bool {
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
def_neon_fn!(inline unsafe fn host_valid_fast_neon(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    // SAFETY: NEON is enabled; `buf.len() >= 16` and `off + len <= buf.len()`.
    let (bh, dm) = unsafe {
        let ptr = buf.as_ptr();
        let (v20, va, v25, v0, v9, vdash, vdot) = (vdupq_n_u8(0x20), vdupq_n_u8(b'a'), vdupq_n_u8(25), vdupq_n_u8(b'0'), vdupq_n_u8(9), vdupq_n_u8(b'-'), vdupq_n_u8(b'.'));
        host_masks_16!(off, len, |at| {
            let d = vld1q_u8(ptr.add(at));
            let is_a = vcleq_u8(vsubq_u8(vorrq_u8(d, v20), va), v25);
            let is_d = vcleq_u8(vsubq_u8(d, v0), v9);
            let is_dot = vceqq_u8(d, vdot);
            let ok = vorrq_u8(vorrq_u8(is_a, is_d), vorrq_u8(vceqq_u8(d, vdash), is_dot));
            (neon_mask_nonzero(vmvnq_u8(ok)) as u32, neon_mask_nonzero(is_dot) as u32)
        })
    };
    host_valid_from_masks(buf, off, len, bh, dm)
});
def_avx2_fn!(x64 fn host_valid_fast_avx2(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 32 {
        return false;
    }
    // SAFETY: Caller verified AVX2 and `buf.len() >= 32`, `off + len <= buf.len()`.
    let (bh, dm) = unsafe {
        let (at, sh) = if off + len >= 32 { (off + len - 32, 32 - len) } else { (0, off) };
        let (b, d) = host_char_masks_256(_mm256_loadu_si256(buf.as_ptr().add(at).cast()));
        if off + len >= 32 {
            (b >> sh, d >> sh)
        } else {
            let m = if len == 32 { u32::MAX } else { (1u32 << len) - 1 };
            ((b >> sh) & m, (d >> sh) & m)
        }
    };
    host_valid_from_masks(buf, off, len, bh, dm)
});
#[inline(always)]
pub(crate) fn host_valid_fast(buf: &[u8], hs: Span) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if buf.len() >= 32 {
            dispatch_avx2!(return host_valid_fast_avx2(buf, hs) || host_valid_cold(buf, hs));
        }
        if allow_sse2_fast() && host_valid_fast_sse2(buf, hs) {
            return true;
        }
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
#[inline]
pub(crate) fn host_valid_fast_sse2(buf: &[u8], hs: Span) -> bool {
    let (off, len) = (hs.off as usize, hs.len as usize);
    if len == 0 || len > 32 || off + len > buf.len() || buf.len() < 16 {
        return false;
    }
    let (bh, dm) = host_masks_16!(off, len, |at| host16_sse2(buf, at));
    host_valid_from_masks(buf, off, len, bh, dm)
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
#[inline(always)]
fn hdr_ptrs(headers: &mut [MaybeUninit<Header>]) -> (*mut Header, *mut Header) {
    let p = headers.as_mut_ptr().cast::<Header>();
    // SAFETY: `p.add(headers.len())` is one-past-the-end of `headers`.
    (p, unsafe { p.add(headers.len()) })
}
define_dispatch! {
    fn dispatch_parse_simd_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_request_tight, parse_request_avx2, parse_request_sse42, parse_request_neon, scalar_parse_request
    }
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_http1_ver_crlf(ptr: *const u8, pe: usize, total: usize) -> Option<u8> {
    if pe + 11 >= total {
        return None;
    }
    // SAFETY: `pe + 11 < total` guarantees reads at `pe..pe + 11` are in bounds.
    unsafe {
        let (w8, w4) = (core::ptr::read_unaligned(ptr.add(pe) as *const u64).to_le(), core::ptr::read_unaligned(ptr.add(pe + 7) as *const u32).to_le());
        (((w8 ^ u64::from_le_bytes(*b" HTTP/1.")) | (((w4 ^ u32::from_le_bytes(*b".0\r\n")) & !(1u32 << 8)) as u64)) == 0).then_some(((w4 >> 8) & 1) as u8)
    }
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn scan_path_stop_avx2(ptr: *const u8, mut pos: usize, total: usize) -> Option<usize> {
    // SAFETY: Caller guarantees AVX2 is enabled and `ptr` is valid for `total` bytes.
    unsafe {
        let (v_off, v_lim) = (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8));
        while pos + 32 <= total {
            let sm = _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(pos).cast()), v_off), v_lim)) as u32;
            if sm != 0 {
                return Some(pos + sm.trailing_zeros() as usize);
            }
            pos += 32;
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
macro_rules! ctl_run_hook {
    ($hook:expr, $ptr:expr, $hstart:expr, $sec_mask:ident, $idx:ident, $ls:expr, $nlen:expr, $slot_ptr:expr) => {
        if $hook == CTL_HOOK_SEC_REQ || $hook == CTL_HOOK_SEC_RESP {
            let first = *$ptr.add($ls);
            let hit = if $hook == CTL_HOOK_SEC_RESP { sec_first_hit::<true>($nlen, first) } else { sec_first_hit::<false>($nlen, first) };
            let slot = $slot_ptr.offset_from($hstart) as u32;
            $sec_mask |= u64::from(hit).wrapping_shl(slot);
        } else if $hook == CTL_HOOK_INDEX
            && let Some(ref mut hi) = $idx
        {
            let slot = $slot_ptr.offset_from($hstart) as usize;
            record_known_header_slot(hi, core::slice::from_raw_parts($ptr.add($ls), $nlen), slot);
        }
    };
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_parse_loop {
    ($buf:expr, $out:expr, $offsets:ident, |$sl:ident, $head:ident, $slot:ident| $parse:expr) => {{
        let cap = $offsets.as_ref().map_or($out.len(), |o| $out.len().min(o.len()));
        let (mut off, mut count) = (0usize, 0usize);
        while count < cap && off < $buf.len() {
            let $sl = &$buf[off..];
            let $head = if $sl.len() > MAX_TOTAL { &$sl[..MAX_TOTAL] } else { $sl };
            let $slot = &mut $out[count];
            match $parse {
                Ok(n) => {
                    if let Some(ref mut offs) = $offsets {
                        offs[count] = off;
                    }
                    off += n;
                    count += 1;
                }
                Err(Error::Incomplete) if $sl.len() > MAX_TOTAL => return Err(Error::Invalid),
                Err(Error::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
        Ok((count, off))
    }};
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! batch_secure_loop {
    ($Status:ident, $buf:expr, $out:expr, $outcomes:expr, $offsets:ident, |$sl:ident, $o:ident| $parse_one:expr) => {{
        let cap = $offsets.as_ref().map_or($out.len().min($outcomes.len()), |offs| $out.len().min($outcomes.len()).min(offs.len()));
        let (mut off, mut count) = (0usize, 0usize);
        while count < cap && off < $buf.len() {
            let ($sl, $o) = (&$buf[off..], &mut $out[count]);
            match $parse_one? {
                crate::span::$Status::Complete(outcome) => {
                    if let Some(offs) = $offsets.as_deref_mut() {
                        offs[count] = off;
                    }
                    off += outcome.consumed;
                    $outcomes[count] = Some(outcome);
                    count += 1;
                }
                crate::span::$Status::Partial => break,
            }
        }
        Ok((count, off))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_req_secure_native_body {
    ($pre:expr, $o:expr, $n:ident, $tail_call:expr) => {{
        let total = $pre.len();
        if !(32..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        let Some((mlen, pe, ver)) = parse_req_line_native_core::<true>(ptr, total) else {
            return (0, 0);
        };
        let (hs, rem, hstart) = (pe + 11, total - (pe + 11), $o.headers.as_mut_ptr());
        if rem <= 32 {
            if rem >= 11 && $n >= 1 && try_parse_req_1hdr_avx2::<Header, true>(ptr, total, hs, hstart) {
                return (pack_secure_req_native(total, 1, mlen, pe, ver, true), 1u64);
            }
            return $tail_call(mlen, pe, ver, hs, hstart);
        }
        if rem <= 64
            && $n >= 2
            && let Some((sec_mask, host_valid)) = try_parse_req_2hdr_avx2::<Header, true>(ptr, total, hs, hstart)
        {
            return (pack_secure_req_native(total, 2, mlen, pe, ver, host_valid), sec_mask);
        }
        if (68..=96).contains(&rem) && $n >= 3 {
            match try_parse_req_3hdr_med_avx2::<true>(ptr, total, hs, hstart) {
                Some(Ok((sec_mask, host_valid))) => return (pack_secure_req_native(total, 3, mlen, pe, ver, host_valid), sec_mask),
                Some(Err(())) => {
                    $o.count = $o.count.min($n).max(3);
                    return (0, 0);
                }
                None => {}
            }
        }
        $tail_call(mlen, pe, ver, hs, hstart)
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_secure_native_body {
    ($pre:expr, $headers:expr, $count:expr, $ctl_call:expr) => {{
        let (total, cap) = ($pre.len(), $headers.len());
        if !(32..=MAX_SECURE_NATIVE_TOTAL).contains(&total) {
            return (0, 0);
        }
        let ptr = $pre.as_ptr();
        if total <= 76
            && cap >= 1
            && let Some((ver, code, reason, sec_mask)) = try_parse_resp_1hdr_avx2::<true>(ptr, total, $headers.as_mut_ptr())
        {
            return (pack_secure_resp_native(total, 1, code, ver, reason), sec_mask);
        }
        let Some((ver, code, reason, hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return (0, 0);
        };
        if hs >= total || code.wrapping_sub(100) >= 500 || reason.off > 31 || reason.len > u16::MAX as u32 {
            return (0, 0);
        }
        let (prev, hstart) = ((*$count).min(cap), $headers.as_mut_ptr());
        match $ctl_call(hs, hstart, hstart.add(cap)) {
            Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
            Ok((_, written, _)) => {
                *$count = prev.max(written);
                (0, 0)
            }
            Err(bail) => match parse_secure_native_bail::<true>($pre, $headers, $count, bail) {
                Some((end, cnt, sec_mask)) => (pack_secure_resp_native(end, cnt, code, ver, reason), sec_mask),
                None => (0, 0),
            },
        }
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_emit_loop {
    (
        $lbl:lifetime, $check_eof:expr, $ptr:expr, $total:expr, $chunk_base:expr, $vm:ident, $crlf:expr,
        $line_start:ident, $hstart:expr, $hcur:ident, $hend:expr, $sec_mask:ident, $stop_on_empty:expr, |$at:ident| $emit:block
    ) => {
        while $vm != 0 {
            let $at = $chunk_base + ($vm.trailing_zeros() as usize);
            if ($check_eof && $at + 1 >= $total) || read_unaligned_ptr::<u16>($ptr, $at).to_le() != $crlf {
                break $lbl;
            }
            $vm &= $vm.wrapping_sub(1);
            $vm &= $vm.wrapping_sub(1);
            if $at == $line_start {
                if $stop_on_empty {
                    return Ok(($at + 2, $hcur.offset_from($hstart) as usize, $sec_mask));
                }
                break $lbl;
            }
            if $hcur == $hend {
                break $lbl;
            }
            $emit
            $hcur = $hcur.add(1);
            $line_start = $at + 2;
        }
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_write_checked_hdr {
    ($lbl:lifetime, $H:ty, $hook:expr, $ptr:expr, $hstart:expr, $hcur:expr, $sec_mask:ident, $idx:ident, $line_start:expr, $at:expr, $nlen:expr, $colon_sp:expr) => {{
        let cp = $line_start + $nlen;
        if $nlen.wrapping_sub(1) >= 31 || cp + 2 >= $at {
            break $lbl;
        }
        let w = read_unaligned_ptr::<u32>($ptr, cp).to_le();
        if ((w & 0xffff) != $colon_sp) | (((w >> 16) as u8) == b' ') | (*$ptr.add($at - 1) == b' ') {
            break $lbl;
        }
        <$H>::write_at($hcur, $ptr, $line_start, cp, cp + 2, $at);
        ctl_run_hook!($hook, $ptr, $hstart, $sec_mask, $idx, $line_start, $nlen, $hcur);
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_req_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, |$hstart:ident, $hs:ident, $m:ident, $p:ident, $ver:ident| $fast:expr) => {{
        let total = $buf.len();
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = $buf.as_ptr();
        let (mlen, pe, $ver) = parse_req_line_native_core::<false>(ptr, total)?;
        let (ps, $hs) = (mlen + 1, pe + 11);
        let $hstart = $headers.as_mut_ptr().cast::<crate::Header<'b>>();
        let $m = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, mlen));
        let $p = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(ps), pe - ps));
        $fast;
        Some(parse_headers_compat_native_avx2::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($m, $p, $ver, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_compat_native_body {
    ($buf:expr, $headers:expr, $restore:expr, |$hstart:ident, $hs:ident, $ver:ident, $code:ident, $r:ident| $fast:expr) => {{
        let total = $buf.len();
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = $buf.as_ptr();
        let ($ver, $code, reason, $hs) = parse_resp_line_native_avx2(ptr, total)?;
        if $hs >= total {
            return None;
        }
        let $hstart = $headers.as_mut_ptr().cast::<crate::Header<'b>>();
        let $r = core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr.add(reason.off as usize), reason.len as usize));
        $fast;
        Some(parse_headers_compat_native_avx2::<$restore>($buf, $hs, $headers).map(|(end, cnt)| ($ver, $code, $r, end, cnt)))
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_native_body {
    ($b:expr, $o:expr, $headers:expr, $long:expr) => {{
        let (total, cap) = ($b.len(), $headers.len());
        if !(32..=MAX_TOTAL).contains(&total) {
            return parse_response_native_fallback($b, $o, $headers);
        }
        if total <= 76
            && cap >= 1
            && let Some((ver, code, reason, _)) = try_parse_resp_1hdr_avx2::<false>($b.as_ptr(), total, $headers.as_mut_ptr())
        {
            let prev = $o.count.min(cap);
            finish_native_resp($o, $headers, ver, code, reason, prev, 1);
            return Ok(total);
        }
        $long
    }};
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_x86_batch_tier_fns {
    ($req_fn:ident, $resp_fn:ident, $sreq_fn:ident, $sresp_fn:ident, $lazy_fn:ident, $req_one:ident, $resp_one:ident, $sreq_one:ident, $sresp_one:ident, $lazy_one:ident, $wrap:ident) => {
        $wrap!(
            pub(super) unsafe fn $req_fn<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe { batch_parse_loop!(buf, out, offsets, |_sl, head, o| $req_one(head, o)) }
            }
        );
        $wrap!(
            pub(super) unsafe fn $resp_fn<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe { batch_parse_loop!(buf, out, offsets, |_sl, head, o| with_resp_head(o, |h, hdrs| $resp_one(head, h, hdrs))) }
            }
        );
        $wrap!(
            pub(super) unsafe fn $sreq_fn<const N: usize>(
                buf: &[u8], out: &mut [crate::span::RequestN<N>], outcomes: &mut [Option<crate::span::SecureOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
            ) -> Result<(usize, usize), crate::span::SecureError> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_secure_loop!(SecureStatus, buf, out, outcomes, offsets, |sl, o| {
                        let ((pre, mh), prev) = (crate::span::secure_native_prefix(sl, cfg), o.count.min(N));
                        let pk = $sreq_one(pre, o);
                        crate::span::finish_secure_req_native_packed(sl, pre, mh, o, prev, pk, cfg).unwrap_or_else(|| crate::span::parse_request_secure(sl, o, cfg))
                    })
                }
            }
        );
        $wrap!(
            pub(super) unsafe fn $sresp_fn<const N: usize>(
                buf: &[u8], out: &mut [crate::span::ResponseN<N>], outcomes: &mut [Option<crate::span::SecureResponseOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
            ) -> Result<(usize, usize), crate::span::SecureError> {
                let no_len = !cfg.has_response_leniency();
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_secure_loop!(SecureResponseStatus, buf, out, outcomes, offsets, |sl, o| {
                        if no_len {
                            let ((pre, mh), prev) = (crate::span::secure_native_prefix(sl, cfg), o.count.min(N));
                            let pk = $sresp_one(pre, &mut o.headers, &mut o.count);
                            crate::span::finish_secure_resp_native_packed(sl, pre, mh, o, prev, pk, cfg).unwrap_or_else(|| crate::span::parse_response_secure(sl, o, cfg))
                        } else {
                            crate::span::parse_response_secure(sl, o, cfg)
                        }
                    })
                }
            }
        );
        $wrap!(
            pub(super) unsafe fn $lazy_fn(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
                // SAFETY: Caller verified target SIMD features for this tier.
                unsafe {
                    batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
                        (if head.len() >= 36 { $lazy_one(head) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
                            *slot = h;
                            n
                        })
                    })
                }
            }
        );
    };
}
#[cfg(target_arch = "x86_64")]
macro_rules! parse_resp_native_long_body {
    ($b:expr, $o:expr, $headers:expr, |$hs:ident, $hstart:ident, $hend:ident| $scan:expr) => {{
        let (total, cap) = ($b.len(), $headers.len());
        let ptr = $b.as_ptr();
        let Some((ver, code, reason, $hs)) = parse_resp_line_native_avx2(ptr, total) else {
            return parse_response_native_fallback($b, $o, $headers);
        };
        if $hs >= total {
            return parse_response_native_fallback($b, $o, $headers);
        }
        let (prev, $hstart) = ($o.count.min(cap), $headers.as_mut_ptr());
        let $hend = $hstart.add(cap);
        match $scan {
            Ok((end, cnt)) => {
                finish_native_resp($o, $headers, ver, code, reason, prev, cnt);
                Ok(end)
            }
            Err(bail) => parse_native_long_bail(
                $b,
                $o,
                $headers,
                bail,
                |x, hdrs, cnt| finish_native_resp(x, hdrs, ver, code, reason, prev, cnt),
                |x, hdrs| {
                    let clear = bail.1.max(prev).min(hdrs.len());
                    crate::span::clear_headers_tail(&mut hdrs[..clear]);
                    crate::span::reset_response_head(x);
                },
            ),
        }
    }};
}
#[cfg(target_arch = "x86_64")]
mod x86_64_ctl {
    use super::*;
    #[cfg(kani)]
    #[inline(always)]
    pub(super) fn hdr_tail_window(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 16 && pos < total);
        let shift = (pos + 16).saturating_sub(total);
        (pos - shift, (shift & 15) as u32)
    }
    #[inline(always)]
    pub(super) fn hdr_tail_window_32(total: usize, pos: usize) -> (usize, u32) {
        debug_assert!(total >= 32 && pos < total);
        let shift = (pos + 32).saturating_sub(total);
        (pos - shift, (shift & 31) as u32)
    }
    pub(super) enum Avx2CtlTailPlan {
        Full64 { lo: usize, hi: usize },
        Tail32 { off: usize, rshift: u32 },
        Overlap64 { lo: usize, hi: usize, lshift: u32 },
    }
    #[inline(always)]
    pub(super) fn avx2_ctl_tail_plan(total: usize, chunk_base: usize) -> Avx2CtlTailPlan {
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
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[inline(always)]
    pub(super) unsafe fn finish_hdr_fast<const CHECK_EOL: bool>(ptr: *const u8, ls: usize, at: usize, nlen: usize, dst: *mut Header) -> bool {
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
    macro_rules! alnum_dash_mask_256_tbl {
        ($d:expr, $lo_tbl:expr, $hi_tbl:expr, $m0f:expr, $zero:expr) => {{
            let d = $d;
            let lo = _mm256_shuffle_epi8($lo_tbl, _mm256_and_si256(d, $m0f));
            let hi = _mm256_shuffle_epi8($hi_tbl, _mm256_and_si256(_mm256_srli_epi16(d, 4), $m0f));
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo, hi), $zero)) as u32
        }};
    }
    pub(super) use alnum_dash_mask_256_tbl;
    /// # Safety
    /// CPU must support AVX2.
    #[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"))]
    #[inline]
    pub(super) unsafe fn alnum_dash_mask_256(d: __m256i) -> u32 {
        // SAFETY: Caller guarantees AVX2. `ALNUM_DASH_LO` and `ALNUM_DASH_HI` are 16-byte-aligned fields inside `#[repr(C, align(64))]` `SIMD_LUTS`.
        unsafe {
            let m0f = _mm256_set1_epi8(0x0f);
            let lo_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            alnum_dash_mask_256_tbl!(d, lo_tbl, hi_tbl, m0f, _mm256_setzero_si256())
        }
    }
    /// Computes the safe upper bound for the AVX2 CTL main loop (`total.saturating_sub(31)`).
    #[inline(always)]
    pub(super) const fn avx2_ctl_safe_end(total: usize) -> usize {
        total.saturating_sub(31)
    }
    /// Returns whether the AVX2 CTL main loop's 64-byte window `[chunk_base..chunk_base+64]` stays within `safe_end`.
    #[inline(always)]
    pub(super) const fn avx2_ctl_main_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 64 <= safe_end
    }
    /// Computes the two 32-byte load offsets for the AVX2 CTL main loop.
    #[inline(always)]
    pub(super) const fn avx2_ctl_main_window_offsets(chunk_base: usize) -> (usize, usize) {
        (chunk_base, chunk_base + 32)
    }
    /// Returns whether the 128-byte `vpminsb` fast-skip window stays within `safe_end`.
    #[inline(always)]
    pub(super) const fn avx2_ctl_fast_skip_in_bounds(safe_end: usize, chunk_base: usize) -> bool {
        chunk_base + 128 <= safe_end
    }
    /// Computes the four 32-byte load offsets for the 128-byte `vpminsb` fast-skip.
    #[inline(always)]
    pub(super) const fn avx2_ctl_fast_skip_offsets(chunk_base: usize) -> [usize; 4] {
        [chunk_base, chunk_base + 32, chunk_base + 64, chunk_base + 96]
    }
    /// Computes the header EOL and colon offsets `(at, cp)` for a CTL main-loop iteration.
    #[cfg(kani)]
    #[inline(always)]
    pub(super) const fn avx2_ctl_main_hdr_offsets(chunk_base: usize, bit: usize, line_start: usize, nlen: usize) -> (usize, usize) {
        (chunk_base + bit, line_start + nlen)
    }
    /// Precomputed load offsets and shift counts for native AVX2 1-, 2-, and 3-header request fast paths.
    #[derive(Clone, Copy)]
    pub(super) enum Avx2NativeReqPlan {
        OneHdrSmall { load_off: usize, rshift: u32 },
        OneHdrWide { load_off: usize, ctl_rshift: u32, host_rshift: u32, tail_shift: u32 },
        TwoHdr { lo_off: usize, hi_off: usize, hi_lshift: u32, tail_shift: u32 },
        ThreeHdrMed { lo_off: usize, mid_off: usize, hi_off: usize, tail_rshift: u32, tail_shift: u32 },
        Long,
    }
    /// Computes load offsets and shift counts for `try_parse_req_{1,2,3}hdr_avx2` given `total >= 32` and `hs < total`.
    #[inline(always)]
    pub(super) const fn avx2_native_req_plan(total: usize, hs: usize) -> Avx2NativeReqPlan {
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
    /// # Safety
    /// CPU must support AVX2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"))]
    #[inline]
    pub(super) unsafe fn parse_hdr_tail<'b, H: HeaderOut<'b>>(ptr: *const u8, (total, line_start, at): (usize, usize, usize), dst: *mut H) -> usize {
        // SAFETY: Caller guarantees AVX2, `total >= 32`, `line_start < at < total`, and `dst` is valid for writing an `H`.
        // `hdr_tail_window_32(total, line_start)` yields `(off, shift)` with `off + 32 <= total` and `shift < 32`.
        // The guard `vs < at` ensures `cp + 2 < at < total`, so `read_unaligned_ptr::<u16>(ptr, cp)`, `*ptr.add(vs)`, and `*ptr.add(at - 1)` are in bounds.
        unsafe {
            let (off, shift) = hdr_tail_window_32(total, line_start);
            let nlen = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off).cast())) >> shift).trailing_zeros() as usize;
            if nlen.wrapping_sub(1) >= 31 {
                return 0;
            }
            let (cp, vs) = (line_start + nlen, line_start + nlen + 2);
            if vs >= at || read_unaligned_ptr::<u16>(ptr, cp).to_le() != u16::from_le_bytes(*b": ") || ((*ptr.add(vs) == b' ') | (*ptr.add(at - 1) == b' ')) {
                return 0;
            }
            H::write_at(dst, ptr, line_start, cp, vs, at);
            nlen
        }
    }
    pub(super) const CTL_HOOK_NONE: u8 = 0;
    pub(super) const CTL_HOOK_SEC_REQ: u8 = 1;
    pub(super) const CTL_HOOK_SEC_RESP: u8 = 2;
    pub(super) const CTL_HOOK_INDEX: u8 = 3;
    /// Single-mask CTL-first AVX2 header loop with dependency-free `skip_bit0` and inline 32B header-name validation.
    /// Scans 64B chunks (with 128B `vpminsb` fast-skip on zero-CTL stretches), validates up to 31-byte header names
    /// inline via `alnum_dash_mask_256` (zero `vzeroupper` / calls), and resumes cleanly on bailout.
    /// When `STOP_ON_EMPTY` is true, returns `Ok((end, count, sec_mask))` on empty CRLF line;
    /// when false (pre-framed header block), returns `Ok((total, count, sec_mask))` when `line_start == total`.
    /// On bailout, returns `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
    #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    pub(super) unsafe fn parse_headers_avx2_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, mut hcur: *mut H, hend: *mut H, mut sec_mask: u64, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2, `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart <= hcur <= hend` is valid for writes.
        // Main loop enforces `chunk_base + 64 <= total.saturating_sub(31)`, so `lo + 32 <= total`, `hi + 32 <= total`, every `at = chunk_base + bit`
        // satisfies `at + 32 <= total`, and `line_start <= at` guarantees `line_start + 32 <= total` for the branchless 32B name load.
        // Guarding `cp + 2 < at` ensures `cp + 4 <= at + 1 < at + 2 <= total` before reading `u32` at `cp`.
        // Tail uses `avx2_ctl_tail_plan` + `hdr_tail_window_32` with hoisted LUT registers.
        unsafe {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let (m0f, zero) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let lo_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            let mut line_start = hs;
            let mut chunk_base = hs;
            let mut skip_bit0 = 0u64;
            let safe_end = avx2_ctl_safe_end(total);
            let crlf = u16::from_le_bytes(*b"\r\n");
            let colon_sp = u16::from_le_bytes(*b": ") as u32;
            'main: {
                while avx2_ctl_main_in_bounds(safe_end, chunk_base) {
                    let (lo, hi) = avx2_ctl_main_window_offsets(chunk_base);
                    let mut vm = ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(lo).cast()), v1, v33) as u64) | ((ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi).cast()), v1, v33) as u64) << 32)) & !skip_bit0;
                    if vm == 0 {
                        chunk_base += 64;
                        skip_bit0 = 0;
                        while avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
                            let [o0, o1, o2, o3] = avx2_ctl_fast_skip_offsets(chunk_base);
                            let p0 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o0).cast()), v1);
                            let p1 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o1).cast()), v1);
                            let p2 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o2).cast()), v1);
                            let p3 = _mm256_add_epi8(_mm256_loadu_si256(ptr.add(o3).cast()), v1);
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
                    ctl_emit_loop!('main, false, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(line_start).cast()), lo_tbl, hi_tbl, m0f, zero).trailing_zeros() as usize;
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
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
                            let (d0, d1) = (_mm256_loadu_si256(ptr.add(lo).cast()), _mm256_loadu_si256(ptr.add(hi).cast()));
                            (((ctl_mask_256!(d0, v1, v33) as u64) | ((ctl_mask_256!(d1, v1, v33) as u64) << 32)) & !skip_bit0, false)
                        }
                        Avx2CtlTailPlan::Tail32 { off, rshift } => {
                            let d0 = _mm256_loadu_si256(ptr.add(off).cast());
                            (((ctl_mask_256!(d0, v1, v33) >> rshift) as u64) & !skip_bit0, true)
                        }
                        Avx2CtlTailPlan::Overlap64 { lo, hi, lshift } => {
                            let (d0, d1) = (_mm256_loadu_si256(ptr.add(lo).cast()), _mm256_loadu_si256(ptr.add(hi).cast()));
                            (((ctl_mask_256!(d0, v1, v33) as u64) | ((ctl_mask_256!(d1, v1, v33) as u64) << lshift)) & !skip_bit0, true)
                        }
                    };
                    ctl_emit_loop!('main, true, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let (off, rshift) = hdr_tail_window_32(total, line_start);
                        let nlen = (alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(off).cast()), lo_tbl, hi_tbl, m0f, zero) >> rshift).trailing_zeros() as usize;
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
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
            Err((line_start, hcur.offset_from(hstart) as usize, sec_mask))
        }
    }
    /// Single-mask CTL-first AVX2 header loop. Returns `Ok((end, count))` on fast-path completion
    /// (strict CRLF, standard `: ` separator without extra leading/trailing spaces),
    /// or `Err((line_start, written))` so callers can resume from `line_start` without re-parsing.
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
    #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    pub(super) unsafe fn parse_headers_avx2_ctl_fast<'b, H: HeaderOut<'b>>(buf: &'b [u8], hs: usize, hstart: *mut H, hend: *mut H) -> Result<(usize, usize), (usize, usize)> {
        // SAFETY: Caller upholds all preconditions of `parse_headers_avx2_ctl_core`.
        unsafe { parse_headers_avx2_ctl_core::<H, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hend, 0, None).map(|(end, cnt, _)| (end, cnt)).map_err(|(ls, w, _)| (ls, w)) }
    }
}
#[cfg(target_arch = "x86_64")]
use x86_64_ctl::*;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn sec_first_hit<const IS_RESP: bool>(nlen: usize, first: u8) -> bool {
    // Branchless 32-byte table (1/8th the size of the old 256B table, 0 cross-crate calls) matching
    // `marbhttp_header_secure::_swar::maybe_security_header_first`:
    //   Request:  4='h', 6='e', 7='u', 10='c', 14='c'|'h', 17='t'
    //   Response: 7='u', 10='c', 14='c', 17='t'
    const SEC_FIRST_32: [u8; 32] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let f = first | 0x20;
    let exp = SEC_FIRST_32[nlen & 31];
    if IS_RESP {
        (nlen.wrapping_sub(7) < 25) & (f == exp)
    } else {
        (nlen < 32) & ((f == exp) | ((nlen == 14) & (f == b'h')))
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) const SEC_NATIVE_HOST0_VALID_BIT: u64 = 1u64 << 45;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_simd!(parse_request_secure_native_avx512(pre, o), parse_request_secure_native_avx2(pre, o), (0, 0))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_secure_native<const N: usize>(pre: &[u8], o: &mut crate::span::ResponseN<N>) -> (u64, u64) {
    let _ = (&pre, &o);
    try_x86_64_simd!(parse_response_secure_native_avx512(pre, &mut o.headers, &mut o.count), parse_response_secure_native_avx2(pre, &mut o.headers, &mut o.count), (0, 0))
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn with_resp_head<const N: usize>(o: &mut crate::span::ResponseN<N>, f: impl FnOnce(&mut ResponseHead, &mut [Header]) -> Result<usize, Error>) -> Result<usize, Error> {
    let mut h = ResponseHead { count: o.count.min(N), ..ResponseHead::default() };
    let res = f(&mut h, &mut o.headers);
    (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count);
    res
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_response_native<const N: usize>(b: &[u8], o: &mut crate::span::ResponseN<N>) -> Option<Result<usize, Error>> {
    let _ = (&b, &o);
    try_x86_64_simd!(Some(with_resp_head(o, |h, hdrs| parse_response_native_avx512(b, h, hdrs))), Some(with_resp_head(o, |h, hdrs| parse_response_native_avx2(b, h, hdrs))))
}
pub(crate) type CompatReqNative<'b> = Result<(&'b str, &'b str, u8, usize, usize), Error>;
pub(crate) type CompatRespNative<'b> = Result<(u8, u16, &'b str, usize, usize), Error>;
macro_rules! def_try_compat_native {
    ($fn:ident, $Ret:ident, $a512:ident, $a2:ident) => {
        #[inline(always)]
        pub(crate) fn $fn<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut InitBuf<'_, crate::Header<'b>>) -> Option<$Ret<'b>> {
            let _ = (&buf, &headers);
            let res = try_x86_64_simd!($a512::<RESTORE_ON_ERR>(buf, headers.buf), $a2::<RESTORE_ON_ERR>(buf, headers.buf));
            if let Some(Ok((_, _, _, _, c))) = res {
                // SAFETY: `parse_*_compat_native_*_inner` initialized `headers.buf[..c]` with `c <= headers.buf.len()`.
                unsafe { headers.set_init(c) };
            }
            res
        }
    };
}
def_try_compat_native!(try_parse_request_compat_native, CompatReqNative, parse_request_compat_native_avx512_inner, parse_request_compat_native_avx2_inner);
def_try_compat_native!(try_parse_response_compat_native, CompatRespNative, parse_response_compat_native_avx512_inner, parse_response_compat_native_avx2_inner);
#[inline(always)]
pub(crate) fn try_parse_request_resume_fresh<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, c: &mut ParseCursor) -> Option<Result<usize, Error>> {
    let _ = (&b, &o, &c);
    try_x86_64_avx2!({
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        let res = parse_request_resume_fresh_avx2_inner(b, &mut h, &mut o.headers, c);
        if res.is_some() || c.offset != 0 {
            (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        }
        res
    })
}
#[inline(always)]
pub(crate) fn try_parse_headers_resume_ctl(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
    let _ = (&b, &headers, &c);
    try_x86_64_avx2!(parse_headers_resume_ctl_avx2_inner(b, headers, c))
}
cfg_not_static_avx2! {
    #[inline(always)]
    fn parse_batch_scalar<T>(buf: &[u8], out: &mut [T], mut offsets: Option<&mut [usize]>, mut parse_one: impl FnMut(&[u8], &mut T) -> Result<usize, Error>) -> Result<(usize, usize), Error> {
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
}
macro_rules! dispatch_batch_simd {
    ($buf:expr, $out:expr, $offsets:expr, $a512:expr, $a2:expr, $neon:expr, $scalar:expr) => {{
        if $buf.is_empty() || $out.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) {
            return Ok((0, 0));
        }
        try_x86_64_simd!($a512, $a2, {
            #[cfg(target_arch = "aarch64")]
            if allow_neon_fast() {
                // SAFETY: NEON is baseline on aarch64.
                return unsafe { $neon };
            }
            $scalar
        })
    }};
    (sec $buf:expr, $out:expr, $outcomes:expr, $offsets:expr, $a512:expr, $a2:expr, $neon:expr, $scalar:expr) => {{
        if $buf.is_empty() || $out.is_empty() || $outcomes.is_empty() || $offsets.as_ref().is_some_and(|o| o.is_empty()) {
            return Ok((0, 0));
        }
        try_x86_64_simd!($a512, $a2, {
            #[cfg(target_arch = "aarch64")]
            if allow_neon_fast() {
                // SAFETY: NEON is baseline on aarch64 and verified by `allow_neon_fast()`.
                return unsafe { $neon };
            }
            $scalar
        })
    }};
}
pub(crate) fn parse_requests_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::RequestN<N>], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_requests_batch_avx512(buf, out, offsets),
        parse_requests_batch_avx2(buf, out, offsets),
        parse_requests_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, crate::span::parse_request)
    )
}
pub(crate) fn parse_responses_batch_simd<const N: usize>(buf: &[u8], out: &mut [crate::span::ResponseN<N>], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_responses_batch_avx512(buf, out, offsets),
        parse_responses_batch_avx2(buf, out, offsets),
        parse_responses_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, crate::span::parse_response)
    )
}
pub(crate) fn parse_requests_secure_batch_simd<const N: usize>(
    buf: &[u8], out: &mut [crate::span::RequestN<N>], outcomes: &mut [Option<crate::span::SecureOutcome>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    dispatch_batch_simd!(
        sec buf, out, outcomes, offsets,
        parse_requests_secure_batch_avx512(buf, out, outcomes, offsets, cfg),
        parse_requests_secure_batch_avx2(buf, out, outcomes, offsets, cfg),
        parse_requests_secure_batch_neon(buf, out, outcomes, offsets, cfg),
        crate::span::parse_secure_batch_core(buf, out, outcomes, offsets, |s, o| crate::span::parse_req_secure_one(s, o, cfg))
    )
}
pub(crate) fn parse_responses_secure_batch_simd<const N: usize>(
    buf: &[u8], out: &mut [crate::span::ResponseN<N>], outcomes: &mut [Option<crate::span::SecureResponseOutcome>], offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    dispatch_batch_simd!(
        sec buf, out, outcomes, offsets,
        parse_responses_secure_batch_avx512(buf, out, outcomes, offsets, cfg),
        parse_responses_secure_batch_avx2(buf, out, outcomes, offsets, cfg),
        parse_responses_secure_batch_neon(buf, out, outcomes, offsets, cfg),
        crate::span::parse_secure_batch_core(buf, out, outcomes, offsets, |s, o| crate::span::parse_resp_secure_one(s, o, cfg))
    )
}
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn try_parse_request_native<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Option<Result<usize, Error>> {
    let _ = (&b, &o);
    try_x86_64_simd!(Some(parse_request_native_avx512(b, o)), Some(parse_request_native_avx2(b, o)))
}
#[inline(always)]
fn dispatch_parse_raw(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> {
    let (hs, he) = hdr_ptrs(headers);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers`.
    unpack_parse_res(unsafe { dispatch_parse_simd_raw(buf, out, hs, he) })
}
#[inline(always)]
pub(crate) fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_raw(buf, out, headers.buf);
    if res.is_ok() {
        // SAFETY: `dispatch_parse_raw` initialized `headers.buf[..out.count]` with `out.count <= headers.buf.len()`.
        unsafe { headers.set_init(out.count) };
    }
    res
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn finish_request_line_simd<const FUSED: bool>(buf: &[u8], ms: Span, ps: usize, pe: usize, mut meta: HeadMeta, mut path_ok: bool) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! parse_request_line_avx2_body {
    ($lbl:lifetime, $fused:expr, $buf:expr) => {
        $lbl: {
            let buf = $buf;
            let (ms, ps, meta) = match crate::span::request_line_prefix_meta::<$fused>(buf, 0) {
                Ok(v) => v,
                Err(e) => break $lbl Err(e),
            };
            let mut path_ok = $fused;
            let pe = match path_scan_avx2_32::<$fused>(buf, ps, &mut path_ok) {
                PathScan::Space(p) if p > ps => p,
                PathScan::Eof => break $lbl Err(Error::Incomplete),
                _ => break $lbl Err(Error::Invalid),
            };
            finish_request_line_simd::<$fused>(buf, ms, ps, pe, meta, path_ok)
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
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
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[inline(always)]
unsafe fn parse_get_root_line(ptr: *const u8) -> Option<u8> {
    // SAFETY: Caller guarantees `total >= 16`.
    unsafe {
        let q1 = read_unaligned_ptr::<u64>(ptr, 8).to_le();
        (((q1 ^ u64::from_le_bytes(*b"TP/1.0\r\n")) & !(1u64 << 40)) == 0).then_some(((q1 >> 40) & 1) as u8)
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; `ptr` must be valid for `total >= 32` bytes.
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn parse_req_line_native_core<const SECURE: bool>(ptr: *const u8, total: usize) -> Option<(usize, usize, u8)> {
    // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
    unsafe {
        let q0 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
        if q0 == u64::from_le_bytes(*b"GET / HT") {
            return Some((3usize, 5usize, parse_get_root_line(ptr)?));
        }
        let w0 = q0 as u32;
        let mlen = if w0 == u32::from_le_bytes(*b"GET ") { 3usize } else { parse_req_method_slow(ptr, w0)? };
        let ps = mlen + 1;
        let pw0 = core::ptr::read_unaligned(ptr.add(ps) as *const u64).to_le();
        if SECURE && (pw0 as u8) != b'/' {
            return None;
        }
        let pstop = path_stop_mask(pw0);
        let pe = if pstop != 0 {
            let plen = (pstop.trailing_zeros() as usize) >> 3;
            let at = ps + plen;
            if !SECURE && plen == 0 {
                return None;
            }
            if SECURE && plen > 1 {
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
        } else if SECURE {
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
                let bad_v = nibble_lut_bad_256(lo_t, hi_t, m0f, z, d);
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
        } else {
            let pstop2 = path_stop_mask(core::ptr::read_unaligned(ptr.add(ps + 8) as *const u64).to_le());
            if pstop2 != 0 {
                ps + 8 + ((pstop2.trailing_zeros() as usize) >> 3)
            } else {
                scan_path_stop_avx2(ptr, ps + 16, total)?
            }
        };
        let ver = parse_http1_ver_crlf(ptr, pe, total)?;
        Some((mlen, pe, ver))
    }
}
#[cfg(target_arch = "x86_64")]
mod avx2_only {
    use super::*;
    macro_rules! def_avx2_ctl_fn {
        (inline $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[inline]
            $($item)*
        };
        (inline_always $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
            #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
            $($item)*
        };
        (always_only $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
            $($item)*
        };
        (never $($item:tt)*) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2.
            #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
            #[inline(never)]
            $($item)*
        };
    }
    #[inline]
    pub(super) fn parse_native_fallback<H: Default>(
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
    #[cold]
    #[inline(never)]
    pub(super) fn parse_request_native_fallback(b: &[u8], o: &mut RequestHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse, crate::span::reset_request_head, |h| {
            *o = h;
            h.count
        })
    }
    #[inline(always)]
    pub(super) fn finish_native_req(o: &mut RequestHead, headers: &mut [Header], mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let ps = mlen + 1;
        (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[inline(always)]
    pub(super) fn finish_native_req_n<const N: usize>(o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8, prev: usize, cnt: usize) {
        let ps = mlen + 1;
        (o.method, o.path, o.version, o.count) = (Span { off: 0, len: mlen as u32 }, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut o.headers[cnt..prev]);
        }
    }
    #[cold]
    #[inline(never)]
    pub(super) fn parse_request_native_fallback_n<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
        let mut h = RequestHead { count: o.count.min(N), ..RequestHead::default() };
        let r = parse_request_native_fallback(b, &mut h, &mut o.headers);
        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
        r
    }
    #[inline(always)]
    pub(super) fn finish_native_resp(o: &mut ResponseHead, headers: &mut [Header], ver: u8, code: u16, reason: Span, prev: usize, cnt: usize) {
        (o.version, o.code, o.reason, o.count) = (ver, code, reason, cnt);
        if cnt < prev {
            crate::span::clear_headers_tail(&mut headers[cnt..prev]);
        }
    }
    #[cold]
    #[inline(never)]
    pub(super) fn parse_response_native_fallback(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        let prev = o.count.min(headers.len());
        parse_native_fallback(b, prev, headers, dispatch_parse_response, crate::span::reset_response_head, |h| {
            *o = h;
            h.count
        })
    }
    def_avx2_ctl_fn!(inline pub(super) unsafe fn parse_resp_line_native_avx2(ptr: *const u8, total: usize) -> Option<(u8, u16, Span, usize)> {
        // SAFETY: Caller guarantees AVX2+BMI1+BMI2 and `total >= 32`.
        unsafe {
            let w8 = core::ptr::read_unaligned(ptr as *const u64).to_le();
            let w9 = core::ptr::read_unaligned(ptr.add(9) as *const u64).to_le();
            if (((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | (w9 ^ u64::from_le_bytes(*b"200 OK\r\n"))) == 0 {
                return Some((((w8 >> 56) & 1) as u8, 200, Span { off: 13, len: 2 }, 17));
            }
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
    });
    /// Single-mask CTL-first AVX2 header loop for fused secure parsing.
    pub(super) const MAX_SECURE_NATIVE_TOTAL: usize = u16::MAX as usize;
    #[inline(always)]
    pub(super) fn pack_secure_req_native(end: usize, cnt: usize, mlen: usize, pe: usize, ver: u8, host0_valid: bool) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && mlen <= 7 && pe <= MAX_SECURE_NATIVE_TOTAL && ver <= 1);
        (end as u64) | ((cnt as u64) << 17) | ((mlen as u64) << 25) | ((pe as u64) << 28) | ((ver as u64) << 44) | (u64::from(host0_valid) << 45)
    }
    /// Fast-path validation for a port-less, non-IPv4 reg-name `Host` using precomputed character masks.
    ///
    /// # Safety
    /// Caller must guarantee `ptr` is valid for reads across `off..off + host_len` when `host_len <= 32`.
    #[inline(always)]
    pub(super) unsafe fn host_valid_simple_masks(ptr: *const u8, off: usize, host_len: usize, bad_mask: u32, dot_mask: u32) -> bool {
        if bad_mask != 0 || host_len == 0 || host_len > 32 || ((dot_mask & 1) | (dot_mask & (dot_mask >> 1)) | (dot_mask >> (host_len - 1))) != 0 {
            return false;
        }
        let last_label_off = if dot_mask == 0 { 0 } else { 32 - dot_mask.leading_zeros() as usize };
        // SAFETY: `dot_mask >> (host_len - 1) == 0` ensures `last_label_off < host_len`, so `ptr.add(off + last_label_off)` is in bounds.
        !unsafe { *ptr.add(off + last_label_off) }.is_ascii_digit()
    }
    #[inline(always)]
    pub(super) fn pack_secure_resp_native(end: usize, cnt: usize, code: u16, ver: u8, reason: Span) -> u64 {
        debug_assert!(end <= MAX_SECURE_NATIVE_TOTAL && cnt <= 64 && code <= 0x3ff && ver <= 1 && reason.off <= 31 && reason.len <= u16::MAX as u32);
        (end as u64) | ((cnt as u64) << 17) | ((code as u64) << 25) | ((ver as u64) << 35) | ((reason.off as u64) << 36) | ((reason.len as u64) << 41)
    }
    #[cold]
    #[inline(never)]
    pub(super) fn parse_secure_native_bail<const IS_RESP: bool>(pre: &[u8], headers: &mut [Header], count: &mut usize, (line_start, written, mut sec_mask): (usize, usize, u64)) -> Option<(usize, usize, u64)> {
        if written == 0 || written > headers.len() || line_start >= pre.len() {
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
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; `v0` must hold the 32 bytes starting at `ptr.add(hs)` with `hs + 6 + host_len <= total` and `1 <= host_len <= 26`.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    unsafe fn host_masks_from_v0(ptr: *const u8, hs: usize, host_len: usize, v0: __m256i) -> (bool, u32, u32) {
        // SAFETY: Caller verified AVX2 and in-bounds `ptr` for `hs + 6 + host_len`.
        unsafe {
            let (raw_bad, raw_dots) = host_char_masks_256(v0);
            let len_mask = (1u32 << host_len) - 1;
            let (bad_mask, dot_mask) = ((raw_bad >> 6) & len_mask, (raw_dots >> 6) & len_mask);
            (host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask), bad_mask, dot_mask)
        }
    }
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; `v0` must hold the 32 bytes starting at `ptr.add(hs)` with `hs + 6 + host_len <= total` and `1 <= host_len <= 26`.
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    #[inline]
    unsafe fn host_valid_from_v0(ptr: *const u8, total: usize, hs: usize, host_len: usize, v0: __m256i) -> bool {
        // SAFETY: Caller verified AVX2 and `ptr` is valid for `total` bytes.
        unsafe {
            let (simple, bad_mask, dot_mask) = host_masks_from_v0(ptr, hs, host_len, v0);
            simple || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask)
        }
    }
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub(super) unsafe fn parse_request_secure_native_long<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= pre.len() <= MAX_TOTAL`; `pe + 11 < pre.len()`.
            unsafe {
                let (hs, hstart, total, ptr) = (pe + 11, o.headers.as_mut_ptr(), pre.len(), pre.as_ptr());
                let (mut scan_hs, mut hcur, mut init_sec, mut host0_valid) = (hs, hstart, 0u64, false);
                if N >= 1 && hs + 32 <= total {
                    let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                    if (hw & 0x0000_ffff_ffff_ffff) == u64::from_le_bytes(*b"Host: \0\0") {
                        let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                        let v0 = _mm256_loadu_si256(ptr.add(hs).cast());
                        let b0 = ctl_mask_256!(v0, v1, v33).trailing_zeros() as usize;
                        if (7..=29).contains(&b0) && read_unaligned_ptr::<u16>(ptr, hs + b0).to_le() == u16::from_le_bytes(*b"\r\n") {
                            let host_len = b0 - 6;
                            let (simple_valid, bad_mask, dot_mask) = host_masks_from_v0(ptr, hs, host_len, v0);
                            if simple_valid || (((hw >> 48) as u8) != b' ' && *ptr.add(hs + b0 - 1) != b' ') {
                                write_header_len(hstart, hs, 4, hs + 6, host_len);
                                host0_valid = simple_valid || host_valid_from_masks(pre, hs + 6, host_len, bad_mask, dot_mask);
                                scan_hs = hs + b0 + 2;
                                hcur = hstart.add(1);
                                init_sec = 1u64;
                            }
                        }
                    }
                }
                match parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, scan_hs, hstart, hcur, hstart.add(N), init_sec, None) {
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
        });
    }
    def_avx2_ctl_fn!(inline_always pub(super) unsafe fn try_parse_req_1hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> bool {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `11 <= total - hs <= 32`, and `hstart` is valid for 1 write.
        unsafe {
            let rem = total - hs;
            let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
            let host_len = rem - 10;
            let plan = avx2_native_req_plan(total, hs);
            if SECURE {
                let tail4 = read_unaligned_ptr::<u32>(ptr, total - 4).to_le();
                if ((hw & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"Host: \0\0")) | u64::from(tail4 ^ u32::from_le_bytes(*b"\r\n\r\n")) != 0 {
                    return false;
                }
                let (bad_mask, dot_mask) = match plan {
                    Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                        let (raw_bad, raw_dots) = host_char_masks_128(_mm_loadu_si128(ptr.add(load_off).cast()));
                        (raw_bad >> rshift, raw_dots >> rshift)
                    }
                    Avx2NativeReqPlan::OneHdrWide { load_off, host_rshift, .. } => {
                        let (raw_bad, raw_dots) = host_char_masks_256(_mm256_loadu_si256(ptr.add(load_off).cast()));
                        let len_mask = (1u32 << host_len) - 1;
                        ((raw_bad >> host_rshift) & len_mask, (raw_dots >> host_rshift) & len_mask)
                    }
                    _ => return false,
                };
                if host_valid_simple_masks(ptr, hs + 6, host_len, bad_mask, dot_mask) || host_valid_from_masks(core::slice::from_raw_parts(ptr, total), hs + 6, host_len, bad_mask, dot_mask) {
                    H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4);
                    return true;
                }
                return false;
            }
            let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
            let ctl_bad = match plan {
                Avx2NativeReqPlan::OneHdrSmall { load_off, rshift } => {
                    let d = _mm_loadu_si128(ptr.add(load_off).cast());
                    ((_mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(33), _mm_add_epi8(d, _mm_set1_epi8(1)))) as u32) >> rshift) as u64
                }
                Avx2NativeReqPlan::OneHdrWide { load_off, ctl_rshift, tail_shift, .. } => {
                    let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
                    let ctl = ctl_mask_256!(_mm256_loadu_si256(ptr.add(load_off).cast()), v1, v33) >> ctl_rshift;
                    u64::from(ctl ^ (0xFu32 << tail_shift))
                }
                _ => return false,
            };
            let ok_host = ((hw & 0x0000_ffff_ffff_ffff) ^ u64::from_le_bytes(*b"Host: \0\0"))
                | u64::from(((hw >> 48) as u8) == b' ')
                | u64::from(((tail8 >> 24) as u8) == b' ')
                | u64::from(((tail8 >> 32) as u32) ^ u32::from_le_bytes(*b"\r\n\r\n"))
                | ctl_bad;
            if ok_host == 0 {
                H::write_at(hstart, ptr, hs, hs + 4, hs + 6, total - 4);
                return true;
            }
            false
        }
    });
    def_avx2_ctl_fn!(inline_always pub(super) unsafe fn try_parse_req_2hdr_avx2<'b, H: HeaderOut<'b>, const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut H) -> Option<(u64, bool)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `33 <= total - hs <= 64`, and `hstart` is valid for 2 writes.
        // In the match branch `b0 <= rem - 18`, so `ls1 + 16 = hs + b0 + 18 <= total` and `eol0 + 2 <= total`.
        unsafe {
            let Avx2NativeReqPlan::TwoHdr { lo_off, hi_off, hi_lshift, tail_shift } = avx2_native_req_plan(total, hs) else {
                return None;
            };
            let rem = total - hs;
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            let m0 = ctl_mask_256!(v0, v1, v33);
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33);
            let ctl = (m0 as u64) | ((m1 as u64) << hi_lshift);
            let b0 = m0.trailing_zeros() as usize;
            if ctl == ((3u64 << b0) | (0xFu64 << tail_shift)) && m0 != 0 && b0.wrapping_sub(7) <= rem - 25 {
                let (eol0, eol1) = (hs + b0, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let e0w = read_unaligned_ptr::<u32>(ptr, eol0 - 1).to_le();
                if (hw as u32) == u32::from_le_bytes(*b"Host")
                    && ((hw >> 32) as u16) == u16::from_le_bytes(*b": ")
                    && ((hw >> 48) as u8) != b' '
                    && (e0w as u8) != b' '
                    && ((e0w >> 8) as u16) == u16::from_le_bytes(*b"\r\n")
                    && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n")
                    && ((tail8 >> 24) as u8) != b' '
                {
                    let ls1 = eol0 + 2;
                    let (off1, sh1) = hdr_tail_window_32(total, ls1);
                    let n1 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize;
                    let cp = ls1 + n1;
                    if n1.wrapping_sub(1) < 31 && cp + 2 < eol1 {
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                            H::write_at(hstart.add(1), ptr, ls1, cp, cp + 2, eol1);
                            H::write_at(hstart, ptr, hs, hs + 4, hs + 6, eol0);
                            let (sec_mask, host_valid) = if SECURE { (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1), host_valid_from_v0(ptr, total, hs, b0 - 6, v0)) } else { (0, false) };
                            return Some((sec_mask, host_valid));
                        }
                    }
                }
            }
            None
        }
    });
    def_avx2_ctl_fn!(inline pub(super) unsafe fn try_parse_req_3hdr_med_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hs: usize, hstart: *mut Header) -> Option<Result<(u64, bool), ()>> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= MAX_TOTAL`, `68 <= total - hs <= 96`, and `hstart` is valid for 3 writes.
        unsafe {
            let Avx2NativeReqPlan::ThreeHdrMed { lo_off, mid_off, hi_off, tail_rshift, tail_shift } = avx2_native_req_plan(total, hs) else {
                return None;
            };
            let rem0 = total - hs;
            let (v1, v33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let v0 = _mm256_loadu_si256(ptr.add(lo_off).cast());
            let m0 = ctl_mask_256!(v0, v1, v33) as u64;
            let m1 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(mid_off).cast()), v1, v33) as u64;
            let m2 = ctl_mask_256!(_mm256_loadu_si256(ptr.add(hi_off).cast()), v1, v33);
            let (ctl0, ctl_tail) = (m0 | (m1 << 32), m2 >> tail_rshift);
            let b0 = ctl0.trailing_zeros() as usize;
            let b1 = (ctl0 & !(3u64.wrapping_shl(b0 as u32))).trailing_zeros() as usize;
            if (7..62).contains(&b0) && b1 > b0 + 4 && b1 + 18 <= rem0 && b1 < 62 && ctl0 == ((3u64 << b0) | (3u64 << b1)) && ctl_tail == (0xFu32 << tail_shift) {
                let (eol0, eol1, eol2) = (hs + b0, hs + b1, total - 4);
                let hw = read_unaligned_ptr::<u64>(ptr, hs).to_le();
                if (hw & 0x0000_ffff_ffff_ffff) == u64::from_le_bytes(*b"Host: \0\0")
                    && ((hw >> 48) as u8) != b' '
                    && *ptr.add(eol0 - 1) != b' '
                    && read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n")
                    && read_unaligned_ptr::<u32>(ptr, eol2).to_le() == u32::from_le_bytes(*b"\r\n\r\n")
                {
                    let (ls1, ls2) = (eol0 + 2, eol1 + 2);
                    let ((off1, sh1), (off2, sh2)) = (hdr_tail_window_32(total, ls1), hdr_tail_window_32(total, ls2));
                    let n1 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off1).cast())) >> sh1).trailing_zeros() as usize;
                    let n2 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off2).cast())) >> sh2).trailing_zeros() as usize;
                    if n1.wrapping_sub(1) < 31 && n2.wrapping_sub(1) < 31 {
                        if finish_hdr_fast::<true>(ptr, ls1, eol1, n1, hstart.add(1)) && finish_hdr_fast::<false>(ptr, ls2, eol2, n2, hstart.add(2)) {
                            let host_len = b0 - 6;
                            write_header_len(hstart, hs, 4, hs + 6, host_len);
                            let (sec_mask, host_valid) = if SECURE {
                                let host_valid = b0 <= 32 && host_valid_from_v0(ptr, total, hs, host_len, v0);
                                (1u64 | (u64::from(sec_first_hit::<false>(n1, *ptr.add(ls1))) << 1) | (u64::from(sec_first_hit::<false>(n2, *ptr.add(ls2))) << 2), host_valid)
                            } else {
                                (0, false)
                            };
                            return Some(Ok((sec_mask, host_valid)));
                        }
                        return Some(Err(()));
                    }
                }
            }
            None
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(always_only pub(super) unsafe fn parse_request_secure_native_avx2<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_req_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_req_secure_native_body!(pre, o, N, |mlen, pe, ver, _hs, _hstart| parse_request_secure_native_long(pre, o, mlen, pe, ver)) }
        });
    }
    def_avx2_ctl_fn!(inline_always pub(super) unsafe fn try_parse_resp_1hdr_avx2<const SECURE: bool>(ptr: *const u8, total: usize, hstart: *mut Header) -> Option<(u8, u16, Span, u64)> {
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= total <= 76`, and `hstart` is valid for 1 write.
        unsafe {
            let w8 = read_unaligned_ptr::<u64>(ptr, 0).to_le();
            let w4 = read_unaligned_ptr::<u32>(ptr, 9).to_le();
            let (d0, d1, d2) = ((w4 as u8).wrapping_sub(b'0'), ((w4 >> 8) as u8).wrapping_sub(b'0'), ((w4 >> 16) as u8).wrapping_sub(b'0'));
            let pre_bad = ((w8 ^ u64::from_le_bytes(*b"HTTP/1.0")) & !(1u64 << 56)) | u64::from(*ptr.add(8) ^ b' ') | u64::from((w4 >> 24) ^ (b' ' as u32));
            if pre_bad != 0 || d0 > 9 || d1 > 9 || d2 > 9 {
                return None;
            }
            let (c1, c33) = (_mm256_set1_epi8(1), _mm256_set1_epi8(33));
            let rem12 = total - 12;
            let ctl_all = if total >= 44 {
                let v0 = _mm256_loadu_si256(ptr.add(12).cast());
                let v1 = _mm256_loadu_si256(ptr.add(total - 32).cast());
                (ctl_mask_256!(v0, c1, c33) as u64) | ((ctl_mask_256!(v1, c1, c33) as u64) << (total - 44))
            } else {
                (ctl_mask_256!(_mm256_loadu_si256(ptr.add(total - 32).cast()), c1, c33) >> (44 - total)) as u64
            };
            let b0 = ctl_all.trailing_zeros() as usize;
            if b0 >= 1 && b0 + 7 <= rem12 && ctl_all == ((3u64 << b0) | (0xFu64 << (rem12 - 4))) {
                let (eol0, hs) = (12 + b0, 14 + b0);
                let tail8 = read_unaligned_ptr::<u64>(ptr, total - 8).to_le();
                let (off0, sh0) = hdr_tail_window_32(total, hs);
                let n0 = (alnum_dash_mask_256(_mm256_loadu_si256(ptr.add(off0).cast())) >> sh0).trailing_zeros() as usize;
                if read_unaligned_ptr::<u16>(ptr, eol0).to_le() == u16::from_le_bytes(*b"\r\n") && ((tail8 >> 32) as u32) == u32::from_le_bytes(*b"\r\n\r\n") && ((tail8 >> 24) as u8) != b' ' && n0.wrapping_sub(1) < 31 {
                    let cp = hs + n0;
                    if cp + 2 < total - 4 {
                        let w = read_unaligned_ptr::<u32>(ptr, cp).to_le();
                        if (w as u16) == u16::from_le_bytes(*b": ") && ((w >> 16) as u8) != b' ' {
                            let ver = ((w8 >> 56) & 1) as u8;
                            let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
                            if !SECURE || code.wrapping_sub(100) < 500 {
                                let reason = Span { off: 13, len: (b0 - 1) as u32 };
                                write_header_len(hstart, hs, n0, cp + 2, total - 4 - (cp + 2));
                                let sec_mask = if SECURE { u64::from(sec_first_hit::<true>(n0, *ptr.add(hs))) } else { 0 };
                                return Some((ver, code, reason, sec_mask));
                            }
                        }
                    }
                }
            }
            None
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub(super) unsafe fn parse_response_secure_native_avx2(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
            unsafe { parse_resp_secure_native_body!(pre, headers, count, |hs, hstart, hend| parse_headers_avx2_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
        });
        def_avx2_ctl_fn!(inline pub(super) unsafe fn parse_request_native_med<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= b.len() <= MAX_TOTAL`; `68 <= b.len() - (pe + 11) <= 96`; `N >= 3`.
            unsafe {
                let prev = o.count.min(N);
                match try_parse_req_3hdr_med_avx2::<false>(b.as_ptr(), b.len(), pe + 11, o.headers.as_mut_ptr()) {
                    Some(Ok(_)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, 3);
                        Ok(b.len())
                    }
                    Some(Err(())) => {
                        o.count = prev.max(3);
                        parse_request_native_fallback_n(b, o)
                    }
                    None => parse_request_native_long(b, o, mlen, pe, ver),
                }
            }
        });
    }
    #[cold]
    #[inline(never)]
    pub(super) fn parse_native_long_bail<H>(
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
    #[cold]
    #[inline(never)]
    pub(super) fn parse_request_native_long_bail(b: &[u8], o: &mut RequestHead, headers: &mut [Header], (mlen, pe, ver, prev): (usize, usize, u8, usize), bail: (usize, usize)) -> Result<usize, Error> {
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
    def_avx2_ctl_fn!(inline_always pub(super) unsafe fn try_parse_req_short_native<'b, H: HeaderOut<'b>>(ptr: *const u8, msg_total: usize, hs: usize, cap: usize, hstart: *mut H) -> Option<usize> {
        let rem = msg_total - hs;
        // SAFETY: Caller verified AVX2+BMI1+BMI2, `32 <= msg_total <= MAX_TOTAL`, and `hstart` valid for `cap` writes.
        unsafe {
            if rem <= 32 {
                (rem >= 11 && cap >= 1 && try_parse_req_1hdr_avx2::<H, false>(ptr, msg_total, hs, hstart)).then_some(1)
            } else if rem <= 64 && cap >= 2 && try_parse_req_2hdr_avx2::<H, false>(ptr, msg_total, hs, hstart).is_some() {
                Some(2)
            } else {
                None
            }
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub(super) unsafe fn parse_request_native_long<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>, mlen: usize, pe: usize, ver: u8) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`; `pe + 11 < total`.
            unsafe {
                let (hs, prev) = (pe + 11, o.count.min(N));
                let hstart = o.headers.as_mut_ptr();
                match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(N)) {
                    Ok((end, cnt)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                        Ok(end)
                    }
                    Err(bail) => {
                        let mut h = RequestHead { count: prev, ..RequestHead::default() };
                        let r = parse_request_native_long_bail(b, &mut h, &mut o.headers, (mlen, pe, ver, prev), bail);
                        (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
                        r
                    }
                }
            }
        });
        def_avx2_ctl_fn!(always_only pub(super) unsafe fn parse_request_native_avx2<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
            let total = b.len();
            if !(32..=MAX_TOTAL).contains(&total) {
                return parse_request_native_fallback_n(b, o);
            }
            let ptr = b.as_ptr();
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
            unsafe {
                let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>(ptr, total) else {
                    return parse_request_native_fallback_n(b, o);
                };
                let hs = pe + 11;
                if let Some(cnt) = try_parse_req_short_native(ptr, total, hs, N, o.headers.as_mut_ptr()) {
                    let prev = o.count.min(N);
                    finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                    return Ok(total);
                }
                if (68..=96).contains(&(total - hs)) && N >= 3 {
                    return parse_request_native_med(b, o, mlen, pe, ver);
                }
                parse_request_native_long(b, o, mlen, pe, ver)
            }
        });
        def_avx2_ctl_fn!(inline pub(super) unsafe fn parse_response_native_long(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_long_body!(b, o, headers, |hs, hstart, hend| parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hend)) }
        });
        def_avx2_ctl_fn!(always_only pub(super) unsafe fn parse_response_native_avx2(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_native_body!(b, o, headers, parse_response_native_long(b, o, headers)) }
        });
    }
    def_avx2_ctl_fn!(
        inline
        pub(super) unsafe fn parse_headers_compat_native_avx2<'b, const RESTORE_ON_ERR: bool>(
            buf: &'b [u8], hs: usize, headers: &mut [MaybeUninit<crate::Header<'b>>],
        ) -> Result<(usize, usize), Error> {
        let hstart = headers.as_mut_ptr().cast::<crate::Header<'b>>();
        // SAFETY: AVX2+BMI1+BMI2 verified by caller; `hstart.add(headers.len())` is one-past-the-end.
        unsafe {
            match parse_headers_avx2_compat(buf, hs, hstart, hstart.add(headers.len())) {
                Ok(ok) => Ok(ok),
                Err((e, final_written)) => {
                    if RESTORE_ON_ERR && final_written > 0 {
                        restore_compat_count(headers, final_written);
                    }
                    Err(e)
                }
            }
        }
    });
    cfg_not_static_avx512! {
        def_avx2_ctl_fn!(never pub(super) unsafe fn parse_request_compat_native_avx2_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe {
                parse_req_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, m, p, ver| {
                    if let Some(cnt) = try_parse_req_short_native(buf.as_ptr(), buf.len(), hs, headers.len(), hstart) {
                        return Some(Ok((m, p, ver, buf.len(), cnt)));
                    }
                })
            }
        });
        def_avx2_ctl_fn!(never pub(super) unsafe fn parse_response_compat_native_avx2_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
            // SAFETY: AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
            unsafe { parse_resp_compat_native_body!(buf, headers, RESTORE_ON_ERR, |_hstart, _hs, _ver, _code, _r| {}) }
        });
    }
    def_avx2_ctl_fn!(inline pub(super) unsafe fn parse_request_resume_fresh_avx2_inner(b: &[u8], o: &mut RequestHead, headers: &mut [Header], c: &mut ParseCursor) -> Option<Result<usize, Error>> {
        let (total, cap) = (b.len(), headers.len());
        if !(32..=MAX_TOTAL).contains(&total) {
            return None;
        }
        let ptr = b.as_ptr();
        // SAFETY: AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
        unsafe {
            let (mlen, pe, ver) = parse_req_line_native_core::<false>(ptr, total)?;
            let (hs, prev, hstart) = (pe + 11, o.count.min(cap), headers.as_mut_ptr());
            match parse_headers_avx2_ctl_fast::<Header>(b, hs, hstart, hstart.add(cap)) {
                Ok((end, cnt)) => {
                    finish_native_req(o, headers, mlen, pe, ver, prev, cnt);
                    Some(Ok(end))
                }
                Err((line_start, written)) => {
                    finish_native_req(o, headers, mlen, pe, ver, prev, written);
                    *c = ParseCursor { offset: line_start as u32, count: written as u32, scan: 0, aux: 0, sec_mask: 0, phase: 0, flags: 0 };
                    None
                }
            }
        }
    });
    def_avx2_ctl_fn!(inline pub(super) unsafe fn parse_headers_resume_ctl_avx2_inner(b: &[u8], headers: &mut [Header], c: &mut ParseCursor) -> Option<usize> {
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
    });
    cfg_not_static_avx512! {
        macro_rules! def_avx2_batch_fn {
            ($($item:tt)*) => {
                /// # Safety
                /// CPU must support AVX2+BMI1+BMI2.
                #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
                #[inline(never)]
                $($item)*
            };
        }
        def_x86_batch_tier_fns!(
            parse_requests_batch_avx2,
            parse_responses_batch_avx2,
            parse_requests_secure_batch_avx2,
            parse_responses_secure_batch_avx2,
            parse_lazy_heads_batch_avx2,
            parse_request_native_avx2,
            parse_response_native_avx2,
            parse_request_secure_native_avx2,
            parse_response_secure_native_avx2,
            parse_lazy_head_avx2_core,
            def_avx2_batch_fn
        );
    }
    #[cold]
    #[inline(never)]
    pub(super) fn restore_compat_count<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], written: usize) {
        let lim = written.min(headers.len());
        for h in &mut headers[..lim] {
            h.write(crate::EMPTY_HEADER);
        }
    }
    macro_rules! def_avx2_compat_fn {
        ($name:ident, $Head:ty, $Ret:ty, $reset:path, |$buf:ident, $out:ident| $parse_line:expr => |$end:ident, $extra:ident| $ret_ok:expr) => {
            /// # Safety
            /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
            #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
            #[inline(never)]
            pub(super) unsafe fn $name<'b, const RESTORE_ON_ERR: bool>($buf: &'b [u8], $out: &mut $Head, headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Result<$Ret, Error> {
                debug_assert!($buf.len() >= 32 && $buf.len() <= MAX_TOTAL);
                let (pos, $extra) = match $parse_line {
                    Ok(v) => v,
                    Err(e) => {
                        $reset($out);
                        return Err(e);
                    }
                };
                // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
                match unsafe { parse_headers_compat_native_avx2::<RESTORE_ON_ERR>($buf, pos, headers) } {
                    Ok(($end, count)) => {
                        $out.count = count;
                        Ok($ret_ok)
                    }
                    Err(e) => {
                        $reset($out);
                        Err(e)
                    }
                }
            }
        };
    }
    def_avx2_compat_fn!(
        parse_request_avx2_compat,
        RequestHead,
        usize,
        crate::span::reset_request_head,
        |buf, out| {
            // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `32 <= buf.len() <= MAX_TOTAL`.
            unsafe { parse_request_line_avx2_body!('rline, false, buf) }.map(|(m, p, ver, pos, _, _)| {
                (out.method, out.path, out.version) = (m, p, ver);
                (pos, ())
            })
        } => |end, _u| end
    );
    def_avx2_compat_fn!(
        parse_response_avx2_compat,
        ResponseHead,
        (usize, bool),
        crate::span::reset_response_head,
        |buf, out| {
            crate::span::parse_response_line_meta_with(buf, 0, |b, rs| {
                // SAFETY: AVX2+BMI1+BMI2 enabled on this function.
                unsafe { scan_reason_fast_tier::<true>(b, rs) }
            })
            .map(|(ver, code, r, pos, _, rasc)| {
                (out.version, out.code, out.reason) = (ver, code, r);
                (pos, rasc)
            })
        } => |end, rasc| (end, rasc)
    );
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline(never)]
    pub(super) unsafe fn parse_headers_avx2_compat<'b>(buf: &'b [u8], pos: usize, hstart: *mut crate::Header<'b>, hend: *mut crate::Header<'b>) -> Result<(usize, usize), (Error, usize)> {
        debug_assert!(buf.len() >= 32 && buf.len() <= MAX_TOTAL);
        let (cur_pos, written) = if pos < buf.len() {
            // SAFETY: AVX2+BMI1+BMI2 enabled on this function, `32 <= buf.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
            match unsafe { parse_headers_avx2_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, pos, hstart, hstart, hend, 0, None) } {
                Ok((end, count, _)) => return Ok((end, count)),
                Err((ls, w, _)) => (ls, w),
            }
        } else {
            (pos, 0)
        };
        // SAFETY: `hstart.add(written)..hend` is a valid uniquely-borrowed slice of uninitialized `crate::Header<'b>` slots.
        let rem = unsafe { core::slice::from_raw_parts_mut(hstart.add(written).cast::<MaybeUninit<crate::Header<'b>>>(), hend.offset_from(hstart) as usize - written) };
        // SAFETY: `swar_parse_headers_into_const` initializes `sp[..more]` with in-bounds ASCII header names.
        unsafe { parse_compat_in_place::<true, _>(buf, rem, |sp| swar_parse_headers_into_const(buf, cur_pos, sp).map(|(end, more, _, _, _, _)| (end, more))) }
            .map(|(end, more)| (end, written + more))
            .map_err(|e| (e, written))
    }
}
#[cfg(target_arch = "x86_64")]
use avx2_only::*;
#[cfg(any(target_arch = "x86_64", kani))]
#[inline(always)]
pub(crate) const fn avx512_ctl_tail_mask(rem: usize) -> u64 {
    if rem >= 64 {
        u64::MAX
    } else {
        (1u64 << rem) - 1
    }
}
#[cfg(target_arch = "x86_64")]
mod avx512_only {
    use super::*;
    macro_rules! alnum_dash_mask_512_tbl {
        ($v:expr, $lo_tbl:expr, $hi_tbl:expr, $m0f:expr, $zero:expr) => {{
            let v = $v;
            let lo = _mm512_shuffle_epi8($lo_tbl, _mm512_and_si512(v, $m0f));
            let hi = _mm512_shuffle_epi8($hi_tbl, _mm512_and_si512(_mm512_srli_epi16(v, 4), $m0f));
            _mm512_cmpeq_epi8_mask(_mm512_and_si512(lo, hi), $zero)
        }};
    }
    /// 64-byte control-first AVX-512 header loop with 128B fast-skip and masked short tail loads.
    /// # Safety
    /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2; `32 <= buf.len() <= MAX_TOTAL`, `hs < buf.len()`, and `hstart <= hcur <= hend` valid for writes.
    #[cfg_attr(
        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
        target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
    )]
    #[inline]
    pub(super) unsafe fn parse_headers_avx512_ctl_core<'b, H: HeaderOut<'b>, const STOP_ON_EMPTY: bool, const HOOK: u8>(
        buf: &'b [u8], hs: usize, hstart: *mut H, mut hcur: *mut H, hend: *mut H, mut sec_mask: u64, mut idx: Option<&mut marbhttp_header_secure::HeaderIndex>,
    ) -> Result<(usize, usize, u64), (usize, usize, u64)> {
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and valid slice/header output bounds.
        unsafe {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            let (v1, v33) = (_mm512_set1_epi8(1), _mm512_set1_epi8(33));
            let (m0f, zero) = (_mm512_set1_epi8(0x0f), _mm512_setzero_si512());
            let lo_tbl = _mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_tbl = _mm512_broadcast_i32x4(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            let (m0f_256, zero_256) = (_mm256_set1_epi8(0x0f), _mm256_setzero_si256());
            let lo_256 = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_LO.as_ptr().cast()));
            let hi_256 = _mm256_broadcastsi128_si256(_mm_load_si128(ALNUM_DASH_HI.as_ptr().cast()));
            let mut line_start = hs;
            let mut chunk_base = hs;
            let mut skip_bit0 = 0u64;
            let safe_end = avx2_ctl_safe_end(total);
            let crlf = u16::from_le_bytes(*b"\r\n");
            let colon_sp = u16::from_le_bytes(*b": ") as u32;
            'main: {
                while avx2_ctl_main_in_bounds(safe_end, chunk_base) {
                    let mut v = _mm512_loadu_si512(ptr.add(chunk_base).cast());
                    let mut vm = _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(v, v1)) & !skip_bit0;
                    if vm == 0 {
                        chunk_base += 64;
                        skip_bit0 = 0;
                        while avx2_ctl_fast_skip_in_bounds(safe_end, chunk_base) {
                            let r0 = _mm512_loadu_si512(ptr.add(chunk_base).cast());
                            let r1 = _mm512_loadu_si512(ptr.add(chunk_base + 64).cast());
                            let p0 = _mm512_add_epi8(r0, v1);
                            let p1 = _mm512_add_epi8(r1, v1);
                            if _mm512_cmpgt_epi8_mask(v33, _mm512_min_epi8(p0, p1)) != 0 {
                                vm = _mm512_cmpgt_epi8_mask(v33, p0);
                                if vm != 0 {
                                    v = r0;
                                } else {
                                    chunk_base += 64;
                                    v = r1;
                                    vm = _mm512_cmpgt_epi8_mask(v33, p1);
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
                    let non_alnum = alnum_dash_mask_512_tbl!(v, lo_tbl, hi_tbl, m0f, zero);
                    ctl_emit_loop!('main, false, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        let nlen = if line_start >= chunk_base {
                            (non_alnum >> (line_start - chunk_base)).trailing_zeros() as usize
                        } else {
                            alnum_dash_mask_256_tbl!(_mm256_loadu_si256(ptr.add(line_start).cast()), lo_256, hi_256, m0f_256, zero_256).trailing_zeros() as usize
                        };
                        ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                    });
                    chunk_base += 64;
                    skip_bit0 = next_skip;
                }
                while chunk_base < total {
                    let rem = total - chunk_base;
                    let k = avx512_ctl_tail_mask(rem);
                    let v = if rem >= 64 { _mm512_loadu_si512(ptr.add(chunk_base).cast()) } else { _mm512_maskz_loadu_epi8(k, ptr.add(chunk_base).cast()) };
                    let mut vm = _mm512_mask_cmpgt_epi8_mask(k, v33, _mm512_add_epi8(v, v1)) & !skip_bit0;
                    let non_alnum = alnum_dash_mask_512_tbl!(v, lo_tbl, hi_tbl, m0f, zero) | !k;
                    ctl_emit_loop!('main, true, ptr, total, chunk_base, vm, crlf, line_start, hstart, hcur, hend, sec_mask, STOP_ON_EMPTY, |at| {
                        if line_start >= chunk_base {
                            let nlen = (non_alnum >> (line_start - chunk_base)).trailing_zeros() as usize;
                            ctl_write_checked_hdr!('main, H, HOOK, ptr, hstart, hcur, sec_mask, idx, line_start, at, nlen, colon_sp);
                        } else {
                            let nlen = parse_hdr_tail::<H>(ptr, (total, line_start, at), hcur);
                            if nlen == 0 {
                                break 'main;
                            }
                            ctl_run_hook!(HOOK, ptr, hstart, sec_mask, idx, line_start, nlen, hcur);
                        }
                    });
                    if rem < 64 {
                        break;
                    }
                    chunk_base += 64;
                    skip_bit0 = u64::from(*ptr.add(chunk_base - 1) == b'\r');
                }
                if !STOP_ON_EMPTY && line_start == total {
                    return Ok((total, hcur.offset_from(hstart) as usize, sec_mask));
                }
            }
            Err((line_start, hcur.offset_from(hstart) as usize, sec_mask))
        }
    }
    macro_rules! def_avx512_ctl_fn {
        (inline_dyn $($fn_item:tt)*) => {
            /// # Safety
            /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
            #[cfg_attr(
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
                target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"),
                inline(never)
            )]
            #[cfg_attr(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline)]
            $($fn_item)*
        };
        (never $($fn_item:tt)*) => {
            /// # Safety
            /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2.
            #[cfg_attr(
                not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
                target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
            )]
            #[inline(never)]
            $($fn_item)*
        };
    }
    def_avx512_ctl_fn!(inline_dyn pub(super) unsafe fn parse_request_native_avx512<const N: usize>(b: &[u8], o: &mut crate::span::RequestN<N>) -> Result<usize, Error> {
        let total = b.len();
        if !(32..=MAX_TOTAL).contains(&total) {
            return parse_request_native_fallback_n(b, o);
        }
        let ptr = b.as_ptr();
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `32 <= total <= MAX_TOTAL`.
        unsafe {
            let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>(ptr, total) else {
                return parse_request_native_fallback_n(b, o);
            };
            let (hs, prev, hstart) = (pe + 11, o.count.min(N), o.headers.as_mut_ptr());
            if let Some(cnt) = try_parse_req_short_native(ptr, total, hs, N, hstart) {
                finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                return Ok(total);
            }
            if (68..=96).contains(&(total - hs)) && N >= 3 {
                match try_parse_req_3hdr_med_avx2::<false>(ptr, total, hs, hstart) {
                    Some(Ok(_)) => {
                        finish_native_req_n(o, mlen, pe, ver, prev, 3);
                        return Ok(total);
                    }
                    Some(Err(())) => {
                        o.count = prev.max(3);
                        return parse_request_native_fallback_n(b, o);
                    }
                    None => {}
                }
            }
            match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hstart.add(N), 0, None) {
                Ok((end, cnt, _)) => {
                    finish_native_req_n(o, mlen, pe, ver, prev, cnt);
                    Ok(end)
                }
                Err((ls, w, _)) => {
                    let mut h = RequestHead { count: prev, ..RequestHead::default() };
                    let r = parse_request_native_long_bail(b, &mut h, &mut o.headers, (mlen, pe, ver, prev), (ls, w));
                    (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count);
                    r
                }
            }
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(super) unsafe fn parse_response_native_avx512(b: &[u8], o: &mut ResponseHead, headers: &mut [Header]) -> Result<usize, Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_resp_native_body!` checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_resp_native_body!(b, o, headers, parse_resp_native_long_body!(b, o, headers, |hs, hstart, hend| {
                parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_NONE>(b, hs, hstart, hstart, hend, 0, None).map(|(e, c, _)| (e, c)).map_err(|(ls, w, _)| (ls, w))
            }))
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(super) unsafe fn parse_request_secure_native_avx512<const N: usize>(pre: &[u8], o: &mut crate::span::RequestN<N>) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_req_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
        unsafe {
            parse_req_secure_native_body!(pre, o, N, |mlen, pe, ver, hs, hstart| {
                match parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_REQ>(pre, hs, hstart, hstart, hstart.add(N), 0, None) {
                    Ok((end, cnt, sec_mask)) if cnt <= 64 => (pack_secure_req_native(end, cnt, mlen, pe, ver, false), sec_mask),
                    Ok((_, written, _)) => {
                        o.count = o.count.min(N).max(written);
                        (0, 0)
                    }
                    Err(bail) => match parse_secure_native_bail::<false>(pre, &mut o.headers, &mut o.count, bail) {
                        Some((end, cnt, sec_mask)) => (pack_secure_req_native(end, cnt, mlen, pe, ver, false), sec_mask),
                        None => (0, 0),
                    },
                }
            })
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(super) unsafe fn parse_response_secure_native_avx512(pre: &[u8], headers: &mut [Header], count: &mut usize) -> (u64, u64) {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; `parse_resp_secure_native_body!` checks `32 <= total <= MAX_SECURE_NATIVE_TOTAL`.
        unsafe { parse_resp_secure_native_body!(pre, headers, count, |hs, hstart, hend| parse_headers_avx512_ctl_core::<Header, true, CTL_HOOK_SEC_RESP>(pre, hs, hstart, hstart, hend, 0, None)) }
    });
    def_avx512_ctl_fn!(never pub(super) unsafe fn parse_request_compat_native_avx512_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatReqNative<'b>> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_req_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, m, p, ver| {
                if hs < buf.len()
                    && let Ok((end, cnt, _)) = parse_headers_avx512_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hstart.add(headers.len()), 0, None)
                {
                    return Some(Ok((m, p, ver, end, cnt)));
                }
            })
        }
    });
    def_avx512_ctl_fn!(never pub(super) unsafe fn parse_response_compat_native_avx512_inner<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], headers: &mut [MaybeUninit<crate::Header<'b>>]) -> Option<CompatRespNative<'b>> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 verified by caller; macro checks `32 <= total <= MAX_TOTAL`.
        unsafe {
            parse_resp_compat_native_body!(buf, headers, RESTORE_ON_ERR, |hstart, hs, ver, code, r| {
                if let Ok((end, cnt, _)) = parse_headers_avx512_ctl_core::<crate::Header<'b>, true, CTL_HOOK_NONE>(buf, hs, hstart, hstart, hstart.add(headers.len()), 0, None) {
                    return Some(Ok((ver, code, r, end, cnt)));
                }
            })
        }
    });
    def_avx512_ctl_fn!(inline_dyn pub(super) unsafe fn parse_lazy_head_avx512_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
        let (tot, ptr) = (head.len(), head.as_ptr());
        // SAFETY: Caller verified AVX-512F/BW/VL+AVX2+BMI1+BMI2 and `head.len() >= 36`.
        unsafe {
            let (ms, ps, ver, hs) = if let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>(ptr, tot) {
                let pstart = mlen + 1;
                (Span { off: 0, len: mlen as u32 }, Span { off: pstart as u32, len: (pe - pstart) as u32 }, ver, pe + 11)
            } else {
                parse_lazy_req_line_slow(head)?
            };
            if hs >= tot {
                return Err(Error::Incomplete);
            }
            let (lf, cr) = (_mm512_set1_epi8(10), _mm512_set1_epi8(13));
            let mut off = hs;
            while off < tot {
                let rem = tot - off;
                let k = avx512_ctl_tail_mask(rem);
                let (prev, curr) = if rem >= 64 {
                    (_mm512_loadu_si512(ptr.add(off - 1).cast()), _mm512_loadu_si512(ptr.add(off).cast()))
                } else {
                    (_mm512_maskz_loadu_epi8(k, ptr.add(off - 1).cast()), _mm512_maskz_loadu_epi8(k, ptr.add(off).cast()))
                };
                let mut hit = _mm512_mask_cmpeq_epi8_mask(k, prev, lf) & (_mm512_cmpeq_epi8_mask(curr, cr) | _mm512_cmpeq_epi8_mask(curr, lf));
                while hit != 0 {
                    let p = off + hit.trailing_zeros() as usize;
                    if p + 1 < tot && read_unaligned_ptr::<u16>(ptr, p).to_le() == u16::from_le_bytes(*b"\r\n") {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: p as u32 }, p + 2));
                    } else if *ptr.add(p) == b'\n' {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: p as u32 }, p + 1));
                    }
                    hit &= hit - 1;
                }
                if rem < 64 {
                    break;
                }
                off += 64;
            }
            Err(Error::Incomplete)
        }
    });
    macro_rules! def_avx512_batch_fn {
        ($($item:tt)*) => { def_avx512_ctl_fn!(never $($item)*); };
    }
    def_x86_batch_tier_fns!(
        parse_requests_batch_avx512,
        parse_responses_batch_avx512,
        parse_requests_secure_batch_avx512,
        parse_responses_secure_batch_avx512,
        parse_lazy_heads_batch_avx512,
        parse_request_native_avx512,
        parse_response_native_avx512,
        parse_request_secure_native_avx512,
        parse_response_secure_native_avx512,
        parse_lazy_head_avx512_core,
        def_avx512_batch_fn
    );
}
#[cfg(target_arch = "x86_64")]
use avx512_only::*;
#[inline(always)]
fn dispatch_compat_core<'b, H, R, const RESTORE_ON_ERR: bool>(
    buf: &'b [u8], out: &mut H, headers: &mut InitBuf<'_, crate::Header<'b>>, avx2_try: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<crate::Header<'b>>]) -> Option<Result<R, Error>>,
    fallback: impl FnOnce(&'b [u8], &mut H, &mut [MaybeUninit<Header>]) -> Result<(R, usize), Error>,
) -> Result<R, Error> {
    let raw_headers = &mut *headers.buf;
    (buf.len() >= 32).then(|| avx2_try(buf, out, raw_headers)).flatten().unwrap_or_else(|| {
        // SAFETY: `fallback` initializes `sp[..count]` with in-bounds ASCII header names.
        unsafe { parse_compat_in_place::<RESTORE_ON_ERR, _>(buf, raw_headers, |sp| fallback(buf, out, sp)) }.map(|(r, _)| r)
    })
}
#[inline(always)]
pub(crate) fn dispatch_parse_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut RequestHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str, &'b str), Error> {
    let res = dispatch_compat_core::<_, _, RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o, raw| {
            let _ = (&b, &o, &raw);
            try_x86_64_avx2!(Some(parse_request_avx2_compat::<RESTORE_ON_ERR>(b, o, raw)), None)
        },
        |b, o, sp| dispatch_parse_raw(b, o, sp).map(|pos| (pos, o.count)),
    );
    res.map(|pos| {
        // SAFETY: Both native and fallback paths initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
        // SAFETY: `out.method`/`out.path` were validated as in-bounds ASCII spans.
        unsafe { (pos, span_str_unchecked(buf, out.method), span_str_unchecked(buf, out.path)) }
    })
}
define_dispatch! {
    fn dispatch_parse_response_simd_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> u64 {
        parse_response_tight, parse_response_avx2, parse_response_sse42, parse_response_neon, scalar_parse_response
    }
}
#[inline(always)]
fn dispatch_parse_response_ascii(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, bool), Error> {
    let (hs, he) = hdr_ptrs(headers);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers`.
    unpack_parse_res_ascii(unsafe { dispatch_parse_response_simd_raw(buf, out, hs, he) })
}
#[cold]
#[inline(never)]
fn reason_non_ascii_fallback(sl: &[u8]) -> &str {
    ascii_or_empty(sl)
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_compat<'b, const RESTORE_ON_ERR: bool>(buf: &'b [u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, crate::Header<'b>>) -> Result<(usize, &'b str), Error> {
    let res = dispatch_compat_core::<_, _, RESTORE_ON_ERR>(
        buf,
        out,
        headers,
        |b, o, raw| {
            let _ = (&b, &o, &raw);
            try_x86_64_avx2!(Some(parse_response_avx2_compat::<RESTORE_ON_ERR>(b, o, raw)), None)
        },
        |b, o, sp| dispatch_parse_response_ascii(b, o, sp).map(|r| (r, o.count)),
    );
    res.map(|(pos, ascii)| {
        // SAFETY: Both native and fallback paths initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
        let sl = out.reason.as_slice(buf);
        // SAFETY: `ascii` is `true` only when SIMD scanning proved every byte of `out.reason` is ASCII.
        let reason = if ascii { unsafe { ascii_str_unchecked(sl) } } else { reason_non_ascii_fallback(sl) };
        (pos, reason)
    })
}
#[inline(always)]
pub(crate) fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> Result<usize, Error> {
    let res = dispatch_parse_response_ascii(buf, out, headers.buf).map(|(p, _)| p);
    if res.is_ok() {
        // SAFETY: `dispatch_parse_response_ascii` initialized `headers.buf[..out.count]` on `Ok`.
        unsafe { headers.set_init(out.count) };
    }
    res
}
define_dispatch! {
    fn dispatch_parse_fused_raw(buf: &[u8], out: &mut RequestHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_request_tight_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_neon_fused, scalar_parse_request_fused
    }
}
define_dispatch! {
    fn dispatch_parse_response_fused_raw(buf: &[u8], out: &mut ResponseHead, hstart: *mut Header, hend: *mut Header) -> (u64, u64) {
        parse_response_tight_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_neon_fused, scalar_parse_response_fused
    }
}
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
fn fallback_parse_fused<H>(
    buf: &[u8], out: &mut H, headers: &mut [MaybeUninit<Header>], state: u64, parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, set_count: impl FnOnce(&mut H, usize), reset: impl FnOnce(&mut H),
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
fn continue_parse_fused(buf: &[u8], headers: &mut [MaybeUninit<Header>], state: u64) -> Result<(usize, u64), u64> {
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
#[inline(always)]
fn finish_fused_dispatch<H>(
    buf: &[u8], out: &mut H, headers: &mut InitBuf<'_, Header>, raw: (u64, u64), count_mut: fn(&mut H) -> &mut usize, parse_line: impl FnOnce(&[u8], &mut H) -> Result<(usize, HeadMeta), Error>, reset: fn(&mut H),
) -> (u64, u64) {
    let res = if (raw.0 & FUSED_ERR_BIT) == 0 {
        *count_mut(out) = ((raw.0 >> 46) & 0xffff) as usize;
        raw
    } else if raw.0 == FUSED_FALLBACK_ERR {
        fallback_parse_fused(buf, out, headers.buf, raw.1, parse_line, |h, c| *count_mut(h) = c, reset)
    } else {
        reset(out);
        raw
    };
    if (res.0 & FUSED_ERR_BIT) == 0 {
        // SAFETY: Fused parse/fallback initialized `headers.buf[..*count_mut(out)]` when error bit is clear.
        unsafe { headers.set_init(*count_mut(out)) };
    }
    res
}
#[inline(always)]
pub(crate) fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers.buf`.
    let raw = unsafe { dispatch_parse_fused_raw(buf, out, hs, he) };
    finish_fused_dispatch(
        buf,
        out,
        headers,
        raw,
        |o| &mut o.count,
        |x, h| {
            let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
            (h.method, h.path, h.version) = (m, p, ver);
            Ok((pos, meta))
        },
        crate::span::reset_request_head,
    )
}
#[inline(always)]
pub(crate) fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut InitBuf<'_, Header>) -> (u64, u64) {
    let (hs, he) = hdr_ptrs(headers.buf);
    // SAFETY: `hs..he` is derived from uniquely borrowed `headers.buf`.
    let raw = unsafe { dispatch_parse_response_fused_raw(buf, out, hs, he) };
    finish_fused_dispatch(
        buf,
        out,
        headers,
        raw,
        |o| &mut o.count,
        |x, h| {
            let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
            (h.version, h.code, h.reason) = (ver, code, r);
            Ok((pos, meta))
        },
        crate::span::reset_response_head,
    )
}
#[cfg(target_arch = "x86_64")]
macro_rules! ctl_or_sse42_headers_body {
    ($core_fn:ident, $b:expr, $pos:expr, $hstart:expr, $hend:expr) => {{
        if FUSED {
            if $pos >= $b.len() {
                return Err(Error::Incomplete);
            }
            let r = if IS_RESP { $core_fn::<Header, true, CTL_HOOK_SEC_RESP>($b, $pos, $hstart, $hstart, $hend, 0, None) } else { $core_fn::<Header, true, CTL_HOOK_SEC_REQ>($b, $pos, $hstart, $hstart, $hend, 0, None) };
            match r {
                Ok((end, cnt, sec_mask)) => return Ok((end, cnt, true, cnt, sec_mask, cnt <= 64)),
                Err((line_start, written, _)) if written > 0 && line_start <= 0xff_ffff && written <= 0xffff => return Ok((0, written, true, line_start, 0, false)),
                Err(_) => {}
            }
        } else if $pos < $b.len()
            && let Ok((end, cnt, _)) = $core_fn::<Header, true, CTL_HOOK_NONE>($b, $pos, $hstart, $hstart, $hend, 0, None)
        {
            return Ok((end, cnt, true, cnt, 0, false));
        }
        sse42_parse_headers_into::<FUSED, IS_RESP>($b, $pos, uninit_headers_from_raw($hstart, $hend))
    }};
}
cfg_tier!(avx2
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline]
    unsafe fn avx2_ctl_or_sse42_headers<const FUSED: bool, const IS_RESP: bool>(
        b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header,
    ) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX2+BMI1+BMI2 (implying SSE4.2) enabled on this function, `32 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            { ctl_or_sse42_headers_body!(parse_headers_avx2_ctl_core, b, pos, hstart, hend) }
            #[cfg(not(target_arch = "x86_64"))]
            sse42_parse_headers_into::<FUSED, IS_RESP>(b, pos, uninit_headers_from_raw(hstart, hend))
        }
    }
);
cfg_tier!(avx512
    /// # Safety
    /// CPU must support AVX-512F/BW/VL+AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline]
    unsafe fn avx512_ctl_or_sse42_headers<const FUSED: bool, const IS_RESP: bool>(
        b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header,
    ) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX-512F/BW/VL+AVX2+BMI1+BMI2 enabled on this function, `32 <= b.len() <= MAX_TOTAL`, and `hstart..hend` is valid for writes.
        unsafe { ctl_or_sse42_headers_body!(parse_headers_avx512_ctl_core, b, pos, hstart, hend) }
    }
);
cfg_tier!(avx2
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `hstart..hend` must be a valid mutable `Header` range.
    #[target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2")]
    #[inline(never)]
    unsafe fn parse_headers_avx2_at(b: &[u8], pos: usize, hstart: *mut Header, hend: *mut Header) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `hstart..hend` is valid for writes.
        unsafe { avx2_ctl_or_sse42_headers::<false, false>(b, pos, hstart, hend) }
    }
);
#[inline(always)]
fn dispatch_parse_headers_from_raw(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> {
    let r = 'd: {
        dispatch_simd!(
            buf.len(),
            avx512: {
                let (hs, he) = hdr_ptrs(headers);
                break 'd avx512_ctl_or_sse42_headers::<false, false>(buf, pos, hs, he)
            },
            avx2: {
                let (hs, he) = hdr_ptrs(headers);
                break 'd parse_headers_avx2_at(buf, pos, hs, he)
            },
            sse42: break 'd sse42_parse_headers_into::<false, false>(buf, pos, headers),
            neon: break 'd neon_parse_headers_into::<false, false>(buf, pos, headers)
        );
        swar_parse_headers_into_const(buf, pos, headers)
    };
    r.map(|(e, c, _, _, _, _)| (e, c))
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_from(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    let res = dispatch_parse_headers_from_raw(buf, pos, headers.buf);
    if let Ok((_, cnt)) = res {
        // SAFETY: `dispatch_parse_headers_from_raw` initialized `headers.buf[..cnt]` on `Ok`.
        unsafe { headers.set_init(cnt) };
    }
    res
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers(buf: &[u8], headers: &mut InitBuf<'_, Header>) -> Result<(usize, usize), Error> {
    dispatch_parse_headers_from(buf, 0, headers)
}
#[inline(always)]
pub(crate) fn dispatch_parse_headers_compat<'b>(buf: &'b [u8], dst: &mut [crate::Header<'b>]) -> Result<(usize, usize), Error> {
    let headers = slice_as_uninit_mut(dst);
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 32 {
        dispatch_avx2!({
            let hs = headers.as_mut_ptr().cast::<crate::Header<'b>>();
            return match parse_headers_avx2_compat(buf, 0, hs, hs.add(headers.len())) {
                Ok(v) => Ok(v),
                Err((e, written)) => {
                    restore_compat_written(headers, (written as u64) << 16);
                    Err(e)
                }
            };
        });
    }
    // SAFETY: `dispatch_parse_headers_from_raw` initializes `sp[..cnt]` with in-bounds ASCII header names.
    unsafe { parse_compat_in_place::<true, _>(buf, headers, |sp| dispatch_parse_headers_from_raw(buf, 0, sp)) }
}
define_tier_pair! {
    cfg: cfg(target_arch = "x86_64"),
    tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2"),
    assume_avx2: true,
    req: (parse_request_tight, parse_request_tight_fused, |b, FUSED| {
// SAFETY: AVX-512F/BW/VL + AVX2+BMI1+BMI2 enabled on this function.
unsafe { parse_request_line_avx2_body!('rline, FUSED, b) } }), resp: (parse_response_tight, parse_response_tight_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: AVX-512F/BW/VL + AVX2+BMI1+BMI2 enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        if t >= 64 {
            avx512_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he)
        } else if t >= 32 {
            avx2_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he)
        } else if t >= 16 {
            sse42_parse_headers_into::<FUSED, IS_RESP>(b, p, uninit_headers_from_raw(hs, he))
        } else {
            swar_parse_headers_into_const(b, p, uninit_headers_from_raw(hs, he))
        }
    }
} }
#[cfg(target_arch = "x86_64")]
macro_rules! for_each_header_block_sse42 {
    ($sl:expr, $hs:expr, |$ptr:ident, $pos:ident, $cp:ident, $le:ident| $body:expr) => {{
        let (he, $ptr, mut $pos) = ($sl.len(), $sl.as_ptr(), $hs);
        simd_block_scanner!(@init sc, TCHAR_A.as_ptr(), be, bn, bv, ms);
        while $pos < he {
            let mut sp = $pos;
            let $cp = simd_block_scanner!(@scan_name sc, $ptr, he, sp, be, bn, bv, ms, return Err(Error::Invalid));
            if $cp == $pos || *$ptr.add($cp) != b':' {
                return Err(Error::Invalid);
            }
            let mut vsp = $cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let ($le, _, next_pos) = simd_block_scanner!(@scan_value sc, $ptr, he, vsp, be, bv, ms, return Err(Error::Invalid), |_cr| return Err(Error::Invalid));
            $body;
            $pos = next_pos;
        }
    }};
}
/// # Safety
/// CPU must support SSE4.2/SSSE3.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
unsafe fn parse_header_block_sse42(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = 0usize;
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `sl.len() >= 16` with `hs < sl.len()`.
    unsafe {
        for_each_header_block_sse42!(sl, hs, |ptr, pos, cp, le| {
            if slot >= out.len() {
                return Err(Error::TooManyHeaders);
            }
            let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), cp - pos), slot);
            slot += 1;
        });
    }
    Ok(slot)
}
/// # Safety
/// CPU must support SSE4.2/SSSE3.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline(never)]
unsafe fn checked_lookup_sse42(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (nlen, mut found) = (name.len(), None);
    // SAFETY: caller verified SSE4.2 (implying SSSE3) support and `sl.len() >= 16` with `hs <= sl.len()`.
    unsafe {
        for_each_header_block_sse42!(sl, hs, |ptr, pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
        });
    }
    Ok(found)
}
def_neon_fn!(inline unsafe fn for_each_checked_header_neon(sl: &[u8], hs: usize, mut on_hdr: impl FnMut(usize, usize, usize) -> Result<(), Error>) -> Result<(), Error> {
    // SAFETY: NEON is enabled on this function.
    let c = unsafe { NeonHdrConsts::load() };
    let (he, mut pos) = (sl.len(), hs);
    while pos < he {
        ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
        // SAFETY: NEON is enabled on this function and `pos < he == sl.len()`.
        let (SwarNameScan::Colon(cp), _) = (unsafe { neon_scan_name_with_consts::<false>(sl, pos, &c) }) else {
            return Err(Error::Invalid);
        };
        ensure!(cp > pos && cp + 1 < he, Error::Invalid);
        // SAFETY: NEON is enabled on this function and `cp + 1 < he == sl.len()`.
        let SwarValueScan::Eol(le, cr) = (unsafe { neon_scan_value_with_consts(sl, cp + 1, &c) }) else {
            return Err(Error::Invalid);
        };
        ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
        on_hdr(pos, cp, le)?;
        pos = le + 1 + usize::from(cr);
    }
    Ok(())
});
def_neon_fn!(never unsafe fn parse_header_block_neon(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = 0usize;
    // SAFETY: NEON is enabled on this function.
    unsafe {
        for_each_checked_header_neon(sl, hs, |pos, cp, le| {
            ensure!(slot < out.len(), Error::TooManyHeaders);
            let (vs, ve) = trim_ows(sl, cp + 1, le);
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } };
            record_known_header_slot(idx, &sl[pos..cp], slot);
            slot += 1;
            Ok(())
        })?;
    }
    Ok(slot)
});
def_neon_fn!(never unsafe fn checked_lookup_neon(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (nlen, mut found) = (name.len(), None);
    // SAFETY: NEON is enabled on this function.
    unsafe {
        for_each_checked_header_neon(sl, hs, |pos, cp, le| {
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(&sl[pos..cp], name) {
                let (vs, ve) = trim_ows(sl, cp + 1, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            Ok(())
        })?;
    }
    Ok(found)
});
/// # Safety
/// CPU must support AVX2+BMI1+BMI2 and `sl.len() >= 32` with `hs <= sl.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline(never)]
unsafe fn checked_lookup_avx2(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (he, ptr, nlen, mut pos, mut found) = (sl.len(), sl.as_ptr(), name.len(), hs, None);
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `sl.len() >= 32`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 32 <= he`.
    unsafe {
        let (v1, v33, m0f, z, lo_t, hi_t) = (
            _mm256_set1_epi8(1),
            _mm256_set1_epi8(33),
            _mm256_set1_epi8(0x0f),
            _mm256_setzero_si256(),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_A.as_ptr().cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
        let (mut dat, mut be, mut bn, mut bv, mut ms) = (z, 0usize, 0u32, 0u32, 0u8);
        while pos < he {
            let mut sp = pos;
            let cp = loop {
                if sp >= be {
                    let bp = if he - sp >= 32 { sp } else { he - 32 };
                    be = bp + 32;
                    dat = _mm256_loadu_si256(ptr.add(bp).cast());
                    bn = _mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, dat)) as u32;
                    ms = 1;
                } else if (ms & 1) == 0 {
                    bn = _mm256_movemask_epi8(nibble_lut_bad_256(lo_t, hi_t, m0f, z, dat)) as u32;
                    ms |= 1;
                }
                let comb = bn >> (32 - (be - sp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    sp = be;
                    continue;
                }
                break sp + comb.trailing_zeros() as usize;
            };
            if cp == pos || *ptr.add(cp) != b':' {
                return Err(Error::Invalid);
            }
            let mut vsp = cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let (le, next_pos) = loop {
                if vsp >= be {
                    loop {
                        let full = he - vsp >= 32;
                        let bp = if full { vsp } else { he - 32 };
                        dat = _mm256_loadu_si256(ptr.add(bp).cast());
                        let m = _mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, _mm256_add_epi8(dat, v1))) as u32;
                        if full && m == 0 {
                            vsp += 32;
                            if vsp >= he {
                                return Err(Error::Invalid);
                            }
                            continue;
                        }
                        (be, bv, ms) = (bp + 32, m, 2);
                        break;
                    }
                } else if (ms & 2) == 0 {
                    bv = _mm256_movemask_epi8(_mm256_cmpgt_epi8(v33, _mm256_add_epi8(dat, v1))) as u32;
                    ms |= 2;
                }
                let comb = bv >> (32 - (be - vsp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    vsp = be;
                    continue;
                }
                let at = vsp + comb.trailing_zeros() as usize;
                match check_val_eol(ptr, he, at) {
                    ValEol::Done(a, _, nx) => break (a, nx),
                    ValEol::Cont => vsp = at + 1,
                    ValEol::Eof | ValEol::CrEof | ValEol::Inv => return Err(Error::Invalid),
                }
            };
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            pos = next_pos;
        }
    }
    Ok(found)
}
/// # Safety
/// CPU must support AVX-512F/BW/VL and `sl.len() >= 64` with `hs <= sl.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline(never)]
unsafe fn checked_lookup_avx512(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let (he, ptr, nlen, mut pos, mut found) = (sl.len(), sl.as_ptr(), name.len(), hs, None);
    // SAFETY: Caller verified AVX-512F/BW/VL and `sl.len() >= 64`; `TCHAR_A`/`TCHAR_B` are 16-byte static LUTs and `bp + 64 <= he`.
    unsafe {
        let (v1, v33, m0f, z, lo_t, hi_t) = (
            _mm512_set1_epi8(1),
            _mm512_set1_epi8(33),
            _mm512_set1_epi8(0x0f),
            _mm512_setzero_si512(),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_A.as_ptr().cast())),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
        );
        let (mut dat, mut be, mut bn, mut bv, mut ms) = (z, 0usize, 0u64, 0u64, 0u8);
        while pos < he {
            let mut sp = pos;
            let cp = loop {
                if sp >= be {
                    let bp = if he - sp >= 64 { sp } else { he - 64 };
                    be = bp + 64;
                    dat = _mm512_loadu_si512(ptr.add(bp).cast());
                    bn = nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, dat);
                    ms = 1;
                } else if (ms & 1) == 0 {
                    bn = nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, dat);
                    ms |= 1;
                }
                let comb = bn >> (64 - (be - sp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    sp = be;
                    continue;
                }
                break sp + comb.trailing_zeros() as usize;
            };
            if cp == pos || *ptr.add(cp) != b':' {
                return Err(Error::Invalid);
            }
            let mut vsp = cp + 1;
            if vsp >= he {
                return Err(Error::Invalid);
            }
            let (le, next_pos) = loop {
                if vsp >= be {
                    loop {
                        let full = he - vsp >= 64;
                        let bp = if full { vsp } else { he - 64 };
                        dat = _mm512_loadu_si512(ptr.add(bp).cast());
                        let m = _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(dat, v1));
                        if full && m == 0 {
                            vsp += 64;
                            if vsp >= he {
                                return Err(Error::Invalid);
                            }
                            continue;
                        }
                        (be, bv, ms) = (bp + 64, m, 2);
                        break;
                    }
                } else if (ms & 2) == 0 {
                    bv = _mm512_cmpgt_epi8_mask(v33, _mm512_add_epi8(dat, v1));
                    ms |= 2;
                }
                let comb = bv >> (64 - (be - vsp));
                if comb == 0 {
                    if be >= he {
                        return Err(Error::Invalid);
                    }
                    vsp = be;
                    continue;
                }
                let at = vsp + comb.trailing_zeros() as usize;
                match check_val_eol(ptr, he, at) {
                    ValEol::Done(a, _, nx) => break (a, nx),
                    ValEol::Cont => vsp = at + 1,
                    ValEol::Eof | ValEol::CrEof | ValEol::Inv => return Err(Error::Invalid),
                }
            };
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(core::slice::from_raw_parts(ptr.add(pos), nlen), name) {
                let (vs, ve) = trim_ows_fast::<false>(ptr, cp, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            pos = next_pos;
        }
    }
    Ok(found)
}
pub(crate) fn checked_lookup(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Result<Option<Span>, Error> {
    let sl = &buf[..he];
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx512!(return checked_lookup_avx512(sl, hs, name));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 32 {
        dispatch_avx2!(return checked_lookup_avx2(sl, hs, name));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 16 {
        dispatch_sse42!(return checked_lookup_sse42(sl, hs, name));
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he.saturating_sub(hs) >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()`.
        return unsafe { checked_lookup_neon(sl, hs, name) };
    }
    let (nlen, mut found) = (name.len(), None);
    for_each_checked_header_swar(sl, hs, |ns, vs| {
        if found.is_none() && ns.len as usize == nlen && name_eq_ci_unchecked(ns.as_slice(sl), name) {
            found = Some(vs);
        }
        Ok(())
    })?;
    Ok(found)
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
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `hs..he` is a valid mutable slice of `Header`.
        unsafe {
            if t < 32 {
                swar_parse_headers_into_const(b, p, uninit_headers_from_raw(hs, he))
            } else {
                avx2_ctl_or_sse42_headers::<FUSED, IS_RESP>(b, p, hs, he)
            }
        }
    }
}
define_tier_pair! {
    cfg: cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))
    )),
    tf: target_feature(enable = "sse4.2"),
    assume_avx2: false,
    req: (parse_request_sse42, parse_request_sse42_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
    resp: (parse_response_sse42, parse_response_sse42_fused),
    headers: |b, t, p, hs, he, FUSED| {
        // SAFETY: SSE4.2 is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
        unsafe {
            let h = uninit_headers_from_raw(hs, he);
            if t < 16 { swar_parse_headers_into_const(b, p, h) } else { sse42_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
        }
    }
}
#[inline]
pub(crate) fn dispatch_parse_headers_partial(buf: &[u8], pos: usize, headers: &mut InitBuf<'_, Header>, cnt: usize, relaxed: bool) -> PartialHeaders {
    let raw = &mut *headers.buf;
    let res = if relaxed { swar_parse_headers_partial::<true>(buf, pos, raw, cnt) } else { swar_parse_headers_partial::<false>(buf, pos, raw, cnt) };
    let new_cnt = match res {
        PartialHeaders::Done(_, n) | PartialHeaders::Incomplete(_, n) | PartialHeaders::TooManyHeaders(_, n) | PartialHeaders::Stop(_, n) => n,
    };
    // SAFETY: `swar_parse_headers_partial` initialized `headers.buf[..new_cnt]`.
    unsafe { headers.set_init(new_cnt) };
    res
}
#[inline]
pub(crate) fn dispatch_parse_headers_resume<const FUSED: bool>(buf: &[u8], pos: usize, headers: &mut [Header], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    let _ = parse_headers_with::<false, false>;
    swar_parse_headers_resume(buf, pos, slice_as_uninit_mut(headers), cur, cnt, if FUSED { sec_len_mask } else { 0 })
}
def_neon_fn!(inline unsafe fn parse_request_line_neon<const FUSED: bool>(buf: &[u8]) -> Result<(Span, Span, u8, usize, HeadMeta, bool), Error> {
    let (ms, ps, meta) = crate::span::request_line_prefix_meta::<FUSED>(buf, 0)?;
    let mut path_ok = FUSED;
    // SAFETY: NEON is enabled on this function.
    let pe = match unsafe { path_scan_neon_16::<FUSED>(buf, ps, &mut path_ok) } {
        PathScan::Space(p) if p > ps => p,
        PathScan::Eof => return Err(Error::Incomplete),
        _ => return Err(Error::Invalid),
    };
    finish_request_line_simd::<FUSED>(buf, ms, ps, pe, meta, path_ok)
});
define_tier_pair! { cfg: cfg(target_arch = "aarch64"), tf: target_feature(enable = "neon"), assume_avx2: false, req: (parse_request_neon, parse_request_neon_fused, |b, FUSED| {
    // SAFETY: NEON is enabled on this function.
    unsafe { parse_request_line_neon::<FUSED>(b) }
}), resp: (parse_response_neon, parse_response_neon_fused), headers: |b, t, p, hs, he, FUSED| {
    // SAFETY: NEON is enabled on this function and `hs..he` is a valid mutable slice of `Header`.
    unsafe {
        let h = uninit_headers_from_raw(hs, he);
        if t < 16 { swar_parse_headers_into_const(b, p, h) } else { neon_parse_headers_into::<FUSED, IS_RESP>(b, p, h) }
    }
} }
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct NeonHdrConsts {
    ta: uint8x16_t,
    ta_no_us: uint8x16_t,
    tb: uint8x16_t,
    m0f: uint8x16_t,
    zero: uint8x16_t,
    v32: uint8x16_t,
    v9: uint8x16_t,
    v127: uint8x16_t,
}
#[cfg(target_arch = "aarch64")]
impl NeonHdrConsts {
    /// # Safety
    /// Caller must ensure NEON is enabled.
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn load() -> Self {
        // SAFETY: NEON is enabled and `TCHAR_A`/`TCHAR_A_NO_US`/`TCHAR_B` are 16-byte static tables.
        unsafe {
            Self {
                ta: vld1q_u8(TCHAR_A.as_ptr()),
                ta_no_us: vld1q_u8(TCHAR_A_NO_US.as_ptr()),
                tb: vld1q_u8(TCHAR_B.as_ptr()),
                m0f: vdupq_n_u8(0x0f),
                zero: vdupq_n_u8(0),
                v32: vdupq_n_u8(32),
                v9: vdupq_n_u8(9),
                v127: vdupq_n_u8(127),
            }
        }
    }
}
def_neon_fn!(inline unsafe fn neon_scan_name_with_consts<const STOP_US: bool>(buf: &[u8], mut sp: usize, c: &NeonHdrConsts) -> (SwarNameScan, bool) {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if sp + 16 <= total {
        let ta = if STOP_US { c.ta_no_us } else { c.ta };
        // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
        unsafe {
            while sp + 16 <= total {
                let mask = neon_nibble_mask(nibble_lut_bad_neon(ta, c.tb, c.m0f, c.zero, vld1q_u8(ptr.add(sp))));
                if mask != 0 {
                    let at = sp + ((mask.trailing_zeros() >> 2) as usize);
                    let b = *ptr.add(at);
                    if b == b':' {
                        return (SwarNameScan::Colon(at), false);
                    }
                    if STOP_US && b == b'_' {
                        return (neon_scan_name_with_consts::<false>(buf, at + 1, c).0, true);
                    }
                    return (SwarNameScan::Invalid, false);
                }
                sp += 16;
            }
        }
    }
    if STOP_US {
        swar_name_scan_track_us(buf, sp)
    } else {
        (swar_name_scan(buf, sp), false)
    }
});
def_neon_fn!(inline unsafe fn neon_scan_value_with_consts(buf: &[u8], mut sp: usize, c: &NeonHdrConsts) -> SwarValueScan {
    let (total, ptr) = (buf.len(), buf.as_ptr());
    if sp + 16 <= total {
        // SAFETY: `sp + 16 <= total == buf.len()` and NEON is enabled.
        unsafe {
            while sp + 16 <= total {
                let dat = vld1q_u8(ptr.add(sp));
                let bad = vorrq_u8(vandq_u8(vcltq_u8(dat, c.v32), vmvnq_u8(vceqq_u8(dat, c.v9))), vceqq_u8(dat, c.v127));
                let mask = neon_nibble_mask(bad);
                if mask != 0 {
                    let at = sp + ((mask.trailing_zeros() >> 2) as usize);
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
});
def_neon_fn!(plain unsafe fn neon_parse_headers_into<const FUSED: bool, const IS_RESP: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    // SAFETY: NEON is enabled on this function.
    let c = unsafe { NeonHdrConsts::load() };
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
        // SAFETY: NEON is enabled on this function.
        let (scan, saw_us) = unsafe {
            if FUSED && us_idx == usize::MAX {
                neon_scan_name_with_consts::<true>(buf, pos, &c)
            } else {
                neon_scan_name_with_consts::<false>(buf, pos, &c)
            }
        };
        let cp = match scan {
            SwarNameScan::Colon(col) if col > ns => {
                if FUSED && saw_us {
                    us_idx = cnt;
                    sec_ok = false;
                }
                col
            }
            SwarNameScan::Eof => return Err(Error::Incomplete),
            _ => return Err(Error::Invalid),
        };
        let vsc = cp + 1;
        ensure!(vsc < tot, Error::Incomplete);
        // SAFETY: NEON is enabled on this function.
        let (eol, cr) = match unsafe { neon_scan_value_with_consts(buf, vsc, &c) } {
            SwarValueScan::Eol(e, has_cr) => (e, has_cr),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        pos = consume_eol(buf, eol, cr)?;
        all_crlf &= cr;
        if FUSED {
            let nlen = cp - ns;
            sec_ok &= (cnt | nlen) < 64;
            if cnt < 64 && nlen < 32 && sec_first_hit::<IS_RESP>(nlen, buf[ns]) {
                sec_mask |= 1u64 << cnt;
            }
        }
        let (vs, ve) = trim_ows(buf, vsc, eol);
        // SAFETY: `cnt < hcap` guarantees `headers.as_mut_ptr().add(cnt)` is valid for writes.
        unsafe { write_header_at(headers.as_mut_ptr().add(cnt).cast(), ns, cp, vs, ve) };
        cnt += 1;
    }
    if FUSED {
        Ok((pos, cnt, all_crlf, us_idx.min(cnt), sec_mask, sec_ok))
    } else {
        Ok((pos, cnt, all_crlf, 0, 0, false))
    }
});
define_tier_pair! {
    cfg: cfg(any(
        feature = "simd-tier-override",
        target_arch = "aarch64",
        not(all(any(target_arch = "x86", target_arch = "x86_64"), any(target_feature = "sse4.2", target_feature = "avx2")))
    )),
    tf: cold,
    assume_avx2: false,
    req: (scalar_parse_request, scalar_parse_request_fused, |b, _F| crate::span::parse_request_line_meta(b, 0).map(|(m, p, v, pos, meta)| (m, p, v, pos, meta, false))),
    resp: (scalar_parse_response, scalar_parse_response_fused),
    headers: |b, _t, p, hs, he, _F| {
        // SAFETY: `hs..he` is a valid mutable slice of `Header`.
        swar_parse_headers_into_const(b, p, unsafe { uninit_headers_from_raw(hs, he) })
    }
}
// --- Consolidated lazy SIMD/SWAR kernels behind zero-cost SimdBlock trait ---
trait SimdBlock: Copy {
    const LANES: usize;
    type Vec: Copy;
    /// # Safety
    /// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
    unsafe fn load(ptr: *const u8) -> Self::Vec;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn splat(b: u8) -> Self::Vec;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn eq_mask(v: Self::Vec, t: Self::Vec) -> u64;
    /// # Safety
    /// caller must uphold the target CPU feature invariants for this SIMD block.
    unsafe fn folded_eq_mask(v: Self::Vec, f: Self::Vec, t: Self::Vec) -> u64;
}
macro_rules! impl_simd_block {
    (@w u, $e:expr) => {
        // SAFETY: caller upholds `SimdBlock` pointer/ISA invariants.
        unsafe { $e }
    };
    (@w s, $e:expr) => { $e };
    ($w:ident, $name:ident, $lanes:expr, $vec:ty, $(#[$tf:meta])*, |$p:ident| $load:expr, |$b:ident| $splat:expr, |$ve:ident, $te:ident| $eq:expr, |$vf:ident, $ff:ident, $tfv:ident| $folded:expr) => {
        #[derive(Clone, Copy)]
        struct $name;
        impl SimdBlock for $name {
            const LANES: usize = $lanes;
            type Vec = $vec;
            $(#[$tf])* #[inline] unsafe fn load($p: *const u8) -> $vec { impl_simd_block!(@w u, $load) }
            $(#[$tf])* #[inline] unsafe fn splat($b: u8) -> $vec { impl_simd_block!(@w $w, $splat) }
            $(#[$tf])* #[inline] unsafe fn eq_mask($ve: $vec, $te: $vec) -> u64 { impl_simd_block!(@w $w, $eq) }
            $(#[$tf])* #[inline] unsafe fn folded_eq_mask($vf: $vec, $ff: $vec, $tfv: $vec) -> u64 { impl_simd_block!(@w $w, $folded) }
        }
    };
}
impl_simd_block!(s, SwarBlock, 8, u64, , |p| u64::from_le(core::ptr::read_unaligned(p.cast())), |b| b as u64, |v, t| pack_swar_bits(word_has_mask(v, t as u8)), |v, f, t| pack_swar_bits(word_has_mask(
    v | (f * 0x0101_0101_0101_0101),
    t as u8
)));
cfg_tier!(sse42
    impl_simd_block!(
        s, Sse2Block, 16, __m128i, #[target_feature(enable = "sse2")],
        |p| _mm_loadu_si128(p.cast()),
        |b| _mm_set1_epi8(b as i8),
        |v, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(v, t)) as u32 & 0xFFFF) as u64,
        |v, f, t| (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(v, f), t)) as u32 & 0xFFFF) as u64
    );
);
cfg_tier!(avx2
    impl_simd_block!(
        s, Avx2Block, 32, __m256i, #[target_feature(enable = "avx2")],
        |p| _mm256_loadu_si256(p.cast()),
        |b| _mm256_set1_epi8(b as i8),
        |v, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, t)) as u32) as u64,
        |v, f, t| (_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(v, f), t)) as u32) as u64
    );
);
cfg_tier!(avx512
    impl_simd_block!(
        s, Avx512Block, 64, __m512i, #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")],
        |p| _mm512_loadu_si512(p.cast()),
        |b| _mm512_set1_epi8(b as i8),
        |v, t| _mm512_cmpeq_epu8_mask(v, t),
        |v, f, t| _mm512_cmpeq_epu8_mask(_mm512_or_si512(v, f), t)
    );
);
cfg_tier!(
    neon
    impl_simd_block!(
        s,
        NeonBlock,
        16,
        uint8x16_t,
        #[target_feature(enable = "neon")],
        |p| vld1q_u8(p),
        |b| vdupq_n_u8(b),
        |v, t| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_mask_nonzero(vceqq_u8(v, t)) }
        },
        |v, f, t| {
            // SAFETY: NEON is enabled on this function.
            unsafe { neon_mask_nonzero(vceqq_u8(vorrq_u8(v, f), t)) }
        }
    );
);
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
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
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[inline]
unsafe fn get_header_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    // SAFETY: caller verified `buf.len() >= B::LANES`, `he <= buf.len()`, and CPU feature support for `B`.
    unsafe {
        let (tot, ptr, lf, fv, tv, mut bp) = (buf.len(), buf.as_ptr(), B::splat(10), B::splat(fm0), B::splat(t0), hs);
        let full_mask = if B::LANES == 64 { u64::MAX } else { (1u64 << B::LANES) - 1 };
        let v0 = 'hit: {
            macro_rules! check_block {
                ($at:expr, $vm:expr) => {{
                    let d = B::load(ptr.add($at));
                    let fm = B::folded_eq_mask(d, fv, tv) & $vm;
                    if fm != 0 {
                        let pe = if $at > hs { u64::from(buf[$at - 1] == b'\n') } else { 0 };
                        let cand = (((B::eq_mask(d, lf) << 1) | pe) & full_mask) & fm;
                        if cand != 0
                            && let Some(v) = check_candidates(buf, $at, cand, he, name, lf0, lt0)
                        {
                            break 'hit v;
                        }
                    }
                }};
            }
            while bp + B::LANES <= he {
                check_block!(bp, full_mask);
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
                check_block!(abp, vm);
            }
            return None;
        };
        Some(extract_value_span(buf, v0, he))
    }
}
macro_rules! def_tier_wrappers { ($tier:ident, $(#[$attr:meta])* $blk:ty, $bs:ident, $gh:ident, $bhi:ident) => { cfg_tier!($tier
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline] unsafe fn $bs(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { blank_search_tier::<$blk>(buf, hs, tot) } }
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline] unsafe fn $gh(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { get_header_tier::<$blk>(buf, hs, he, name, pre) } }
                /// # Safety
                /// Caller must ensure the required SIMD target features are enabled and buffer length invariants hold.
                $(#[$attr])* #[inline(never)] unsafe fn $bhi(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
                    // SAFETY: target feature enabled by attribute; caller upholds length invariants.
                    unsafe { build_header_index_tier::<$blk>(buf, hs, he, idx) }; } ); }; }
#[cfg(target_arch = "x86_64")]
type HeaderIndexAvx512 = Avx512Block;
#[cfg(target_arch = "aarch64")]
type HeaderIndexNeon = NeonBlock;
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
pub(crate) fn restore_compat_written<'b>(headers: &mut [MaybeUninit<crate::Header<'b>>], raw: u64) {
    avx2_only::restore_compat_count(headers, ((raw >> 16) & 0xFFFF_FFFF) as usize);
}
def_tier_wrappers!(
    avx512,
    #[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
    HeaderIndexAvx512,
    blank_search_avx512,
    get_header_avx512,
    build_header_index_avx512
);
def_tier_wrappers!(
    sse42,
    #[cfg_attr(target_arch = "x86", target_feature(enable = "sse4.2"))]
    Sse2Block,
    blank_search_sse2,
    get_header_sse42,
    build_header_index_sse2
);
def_tier_wrappers!(
    neon,
    #[target_feature(enable = "neon")]
    HeaderIndexNeon,
    blank_search_neon,
    get_header_neon,
    build_header_index_neon
);
cfg_tier!(avx2 macro_rules! avx2_scan_128 {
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
            let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 });
            let (h4, h5, h6, h7) = ({ let $o = bp + 128; $hit32 }, { let $o = bp + 160; $hit32 }, { let $o = bp + 192; $hit32 }, { let $o = bp + 224; $hit32 });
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
            let (h0, h1, h2, h3) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 }, { let $o = bp + 64; $hit32 }, { let $o = bp + 96; $hit32 });
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                chk64!(bp, h0, h1);
                chk64!(bp + 64, h2, h3);
            }
            bp += 128;
        }
        if bp + 64 <= $end {
            let (h0, h1) = ({ let $o = bp; $hit32 }, { let $o = bp + 32; $hit32 });
            if _mm256_testz_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h0, h1)) == 0 {
                chk64!(bp, h0, h1);
            }
            bp += 64;
        }
        if bp < $end {
            if $end >= 33 {
                if bp + 32 < $end {
                    let h0 = { let $o = bp; $hit32 };
                    if _mm256_testz_si256(h0, h0) == 0 {
                        let ($b, $m) = (bp, _mm256_movemask_epi8(h0) as u32 as u64);
                        $chk;
                    }
                    bp += 32;
                }
                let (at, skip) = ($end - 32, bp - ($end - 32));
                let h = { let $o = at; $hit32 };
                if _mm256_testz_si256(h, h) == 0 {
                    let m = ((_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)) as u64;
                    if m != 0 {
                        let ($b, $m) = (at, m);
                        $chk;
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
});
cfg_tier!(avx2 macro_rules! avx2_blank_hit32 {
    ($ptr:expr, $lf:expr, $v14:expr, $o:expr) => {
        _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256($ptr.add($o - 1).cast()), $lf), _mm256_cmpgt_epi8($v14, _mm256_loadu_si256($ptr.add($o).cast())))
    };
});
cfg_tier!(avx2 macro_rules! avx2_blank_check {
    ($ptr:expr, $tot:expr, $at:expr, |$e:ident, $c:ident| $on:expr) => {{
        if $at + 1 < $tot && core::ptr::read_unaligned($ptr.add($at) as *const u16).to_le() == u16::from_le_bytes(*b"\r\n") {
            let ($e, $c) = ($at, $at + 2);
            $on;
        } else if *$ptr.add($at) == b'\n' {
            let ($e, $c) = ($at, $at + 1);
            $on;
        }
    }};
});
#[cfg(any(target_arch = "x86", target_arch = "x86_64", kani))]
#[inline(always)]
const fn avx2_align32_advance(addr: usize, bp: usize) -> usize {
    32 - (addr.wrapping_add(bp) & 31)
}
cfg_tier!(avx2 macro_rules! blank_search_avx2_body {
    ($buf:expr, $hs:expr, $tot:expr) => {{
        let (lf, v14, v23, ptr, mut found) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), _mm256_set1_epi8(23), $buf.as_ptr(), None);
        macro_rules! pair_score {
            ($o:expr) => {{
                let a = _mm256_loadu_si256(ptr.add($o - 1).cast());
                _mm256_adds_epu8(a, _mm256_avg_epu8(a, _mm256_loadu_si256(ptr.add($o).cast())))
            }};
        }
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
            if _mm256_testz_si256(hit, hit) == 0 {
                break;
            }
            bp += 256;
        }
        if bp + 128 < $tot {
            let m0 = _mm256_min_epu8(_mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)), _mm256_min_epu8(pair_score!(bp + 64), pair_score!(bp + 96)));
            let hit = _mm256_subs_epu8(v23, m0);
            if _mm256_testz_si256(hit, hit) != 0 {
                bp += 128;
            }
        }
        if bp + 64 < $tot {
            let hit = _mm256_subs_epu8(v23, _mm256_min_epu8(pair_score!(bp), pair_score!(bp + 32)));
            if _mm256_testz_si256(hit, hit) != 0 {
                bp += 64;
            }
        }
        if bp + 64 >= $tot && $tot >= 33 {
            if bp < $tot {
                macro_rules! scan_m {
                    ($base:expr, $mask:expr) => {{
                        let mut m: u32 = $mask;
                        while m != 0 {
                            let at = $base + m.trailing_zeros() as usize;
                            avx2_blank_check!(ptr, $tot, at, |e, c| {
                                found = Some((e, c));
                                break;
                            });
                            m &= m - 1;
                        }
                    }};
                }
                if bp + 32 < $tot {
                    scan_m!(bp, _mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, bp)) as u32);
                }
                if found.is_none() {
                    let at0 = $tot - 32;
                    let skip = bp.saturating_sub(at0);
                    scan_m!(at0, (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, at0)) as u32) & !((1u32 << (skip & 31)) - 1));
                }
            }
            found
        } else {
            'bs: {
                avx2_scan_128!(
                    ptr,
                    bp,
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
        }
    }};
});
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
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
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
cfg_not_static_avx512! {
    /// # Safety
    /// CPU must support AVX2+BMI1+BMI2 and `head.len() >= 36`.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"), inline)]
    #[cfg_attr(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"), inline(always))]
    unsafe fn parse_lazy_head_avx2_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (tot, ptr) = (head.len(), head.as_ptr());
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `head.len() >= 36`.
    unsafe {
        let (ms, ps, ver, hs) = if let Some((mlen, pe, ver)) = parse_req_line_native_core::<false>(ptr, tot) {
            let pstart = mlen + 1;
            (Span { off: 0, len: mlen as u32 }, Span { off: pstart as u32, len: (pe - pstart) as u32 }, ver, pe + 11)
        } else {
            parse_lazy_req_line_slow(head)?
        };
        if hs >= tot {
            return Err(Error::Incomplete);
        }
        macro_rules! scan_blank_mask {
            ($base:expr, $mask:expr) => {{
                let mut m: u64 = $mask;
                while m != 0 {
                    let p = $base + m.trailing_zeros() as usize;
                    avx2_blank_check!(ptr, tot, p, |e, c| {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c));
                    });
                    m &= m - 1;
                }
            }};
        }
        let (lf, v14) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14));
        if tot - hs <= 96 {
            if tot - hs <= 64 {
                let m: u64 = if tot - hs <= 32 {
                    ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32) >> (hs - (tot - 32))) as u64
                } else {
                    (_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, hs)) as u32 as u64) | ((_mm256_movemask_epi8(avx2_blank_hit32!(ptr, lf, v14, tot - 32)) as u32 as u64) << (tot - 32 - hs))
                };
                scan_blank_mask!(hs, m);
            } else {
                let (h0, h1, h2) = (avx2_blank_hit32!(ptr, lf, v14, hs), avx2_blank_hit32!(ptr, lf, v14, hs + 32), avx2_blank_hit32!(ptr, lf, v14, tot - 32));
                let any01 = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any01, any01) == 0 {
                    scan_blank_mask!(hs, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
                }
                scan_blank_mask!(tot - 32, _mm256_movemask_epi8(h2) as u32 as u64);
            }
            return Err(Error::Incomplete);
        }
        {
            let (h0, h1) = (avx2_blank_hit32!(ptr, lf, v14, hs), avx2_blank_hit32!(ptr, lf, v14, hs + 32));
            let any01 = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any01, any01) == 0 {
                scan_blank_mask!(hs, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
            }
        }
        let Some((e, c)) = blank_search_avx2_body!(head, hs + 64, tot) else {
            return Err(Error::Incomplete);
        };
            Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: e as u32 }, c))
        }
    }
}
#[cold]
#[inline(never)]
fn parse_lazy_head_fallback_direct(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (m, p, v, hs) = crate::span::parse_request_line(head, 0)?;
    let tot = head.len();
    let end = if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { Some(hs) } else { find_blank_line(head, hs) };
    let e = end.ok_or(Error::Incomplete)?;
    Ok((crate::lazy::LazyHead { method: m, path: p, version: v, headers_start: hs as u32, headers_end: e as u32 }, e + 1 + usize::from(e + 1 < tot && head[e] == b'\r')))
}
#[inline(always)]
pub(crate) fn parse_lazy_head(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    #[cfg(target_arch = "x86_64")]
    if head.len() >= 36 {
        try_x86_64_simd!(return parse_lazy_head_avx512_core(head), return parse_lazy_head_avx2_core(head), {});
    }
    #[cfg(target_arch = "x86")]
    if head.len() >= 36 {
        dispatch_avx2!(return parse_lazy_head_avx2_core(head));
    }
    #[cfg(target_arch = "aarch64")]
    if head.len() >= 18 && allow_neon_fast() {
        // SAFETY: NEON is baseline on aarch64 and `head.len() >= 18`.
        return unsafe { parse_lazy_head_neon_core(head) };
    }
    parse_lazy_head_fallback_direct(head)
}
pub(crate) fn parse_lazy_heads_batch_simd(buf: &[u8], out: &mut [crate::lazy::LazyHead], offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    dispatch_batch_simd!(
        buf,
        out,
        offsets,
        parse_lazy_heads_batch_avx512(buf, out, offsets),
        parse_lazy_heads_batch_avx2(buf, out, offsets),
        parse_lazy_heads_batch_neon(buf, out, offsets),
        parse_batch_scalar(buf, out, offsets, |sl, slot| {
            let (h, n) = crate::lazy::parse_head(sl)?;
            *slot = h;
            Ok(n)
        })
    )
}
#[inline(always)]
pub(crate) const fn simd_block_window(he: usize, p: usize, width: usize) -> (usize, usize) {
    let lim = he - width;
    let bs = if p < lim { p } else { lim };
    (bs, p - bs)
}
/// # Safety
/// caller must uphold the target CPU feature and buffer/pointer bounds invariants.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
unsafe fn build_header_index_tier<B: SimdBlock>(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    // SAFETY: caller verified CPU feature support for `B` and `he >= B::LANES` with `hs < he <= buf.len()`.
    unsafe {
        let (ptr, vcol, vcr, vlf) = (buf.as_ptr(), B::splat(b':'), B::splat(b'\r'), B::splat(b'\n'));
        let (mut pos, mut slot) = (hs, 0usize);
        macro_rules! refill {
            ($p:expr) => {{
                let (bs, _) = simd_block_window(he, $p, B::LANES);
                let d = B::load(ptr.add(bs));
                let cm = B::eq_mask(d, vcol);
                let em = B::eq_mask(d, vcr) | B::eq_mask(d, vlf);
                (bs, cm, em)
            }};
        }
        let (mut bs, mut cm, mut em) = refill!(pos);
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
            let mut sp = pos;
            let (nlen, eol_start) = loop {
                if sp >= bs + B::LANES {
                    if sp >= he {
                        return;
                    }
                    (bs, cm, em) = refill!(sp);
                }
                let off = sp - bs;
                let (cm_s, em_s) = (cm >> off, em >> off);
                if (cm_s | em_s) != 0 {
                    let (ctz, etz) = (cm_s.trailing_zeros() as usize, em_s.trailing_zeros() as usize);
                    if cm_s != 0 && (em_s == 0 || ctz < etz) {
                        if em_s != 0 {
                            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), sp - pos + ctz), slot);
                            slot += 1;
                            pos = adv_le!(sp + etz);
                            break (usize::MAX, 0);
                        }
                        break (sp - pos + ctz, bs + B::LANES);
                    }
                    pos = adv_le!(sp + etz);
                    break (usize::MAX, 0);
                }
                sp = bs + B::LANES;
            };
            if nlen == usize::MAX {
                continue;
            }
            record_known_header_slot(idx, core::slice::from_raw_parts(ptr.add(pos), nlen), slot);
            slot += 1;
            let mut ep = eol_start;
            let le = loop {
                if ep >= he {
                    break he;
                }
                if ep >= bs + B::LANES {
                    (bs, cm, em) = refill!(ep);
                }
                let m = em >> (ep - bs);
                if m != 0 {
                    break ep + m.trailing_zeros() as usize;
                }
                ep = bs + B::LANES;
            };
            pos = adv_le!(le);
        }
    }
}
def_avx2_fn!(
    noinline fn build_header_index_avx2_32(buf: &[u8], hs: usize, he: usize, idx: &mut marbhttp_header_secure::HeaderIndex) -> () {
        // SAFETY: caller verified AVX2+BMI1+BMI2 support and `he >= 32` with `hs < he <= buf.len()`.
        unsafe { build_header_index_tier::<Avx2Block>(buf, hs, he, idx) };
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
        dispatch_avx512!({
            build_header_index_avx512(buf, hs, he, &mut idx);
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
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he - hs >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `he - hs >= 16` with `he <= buf.len()`.
        unsafe { build_header_index_neon(buf, hs, he, &mut idx) };
        return idx;
    }
    build_header_index_swar(buf, hs, he, 0, &mut idx);
    idx
}
#[cfg(target_arch = "x86_64")]
macro_rules! def_parse_header_block_ctl_fast {
    ($(#[$attr:meta])* $name:ident, $core:ident) => {
        /// # Safety
        /// Caller must ensure the required SIMD target features are enabled and `hs < sl.len()`.
        #[cfg(target_arch = "x86_64")]
        $(#[$attr])*
        #[inline(never)]
        unsafe fn $name(sl: &[u8], hs: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
            // SAFETY: Caller verified target features and buffer bounds.
            unsafe {
                let hstart = out.as_mut_ptr();
                match $core::<Header, false, CTL_HOOK_INDEX>(sl, hs, hstart, hstart, hstart.add(out.len()), 0, Some(idx)) {
                    Ok((_, written, _)) => Ok(written),
                    Err((line_start, written, _)) => parse_header_block_swar(sl, line_start, written, out, idx),
                }
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
def_parse_header_block_ctl_fast!(
    #[cfg_attr(
        not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl", target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")),
        target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl", enable = "avx2", enable = "bmi1", enable = "bmi2")
    )]
    parse_header_block_avx512_ctl_fast,
    parse_headers_avx512_ctl_core
);
#[cfg(target_arch = "x86_64")]
def_parse_header_block_ctl_fast!(
    #[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
    parse_header_block_avx2_ctl_fast,
    parse_headers_avx2_ctl_core
);
#[inline]
pub(crate) fn parse_header_block_into(buf: &[u8], hs: usize, he: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let sl = &buf[..he];
    #[cfg(target_arch = "x86_64")]
    if he >= 64 {
        dispatch_avx512!(return parse_header_block_avx512_ctl_fast(sl, hs, out, idx));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 32 {
        dispatch_avx2!(return parse_header_block_avx2_ctl_fast(sl, hs, out, idx));
    }
    #[cfg(target_arch = "x86_64")]
    if he >= 16 {
        dispatch_sse42!(return parse_header_block_sse42(sl, hs, out, idx));
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && he >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `he >= 16`.
        return unsafe { parse_header_block_neon(sl, hs, out, idx) };
    }
    parse_header_block_swar(sl, hs, 0, out, idx)
}
#[cfg(target_arch = "aarch64")]
static NEON_BIT_WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
// 2-instruction NEON nibble movemask: maps each 0xFF/0x00 lane `i` to nibble `i` (`0xF`/`0x0`) in a `u64`.
def_neon_fn!(inline unsafe fn neon_nibble_mask(m: uint8x16_t) -> u64 {
    vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(m))))
});
def_neon_fn!(inline unsafe fn neon_mask_nonzero(m: uint8x16_t) -> u64 {
    // SAFETY: NEON is enabled on this function; `NEON_BIT_WEIGHTS` has 16 bytes.
    unsafe {
        if neon_nibble_mask(m) != 0 {
            let b = vandq_u8(m, vld1q_u8(NEON_BIT_WEIGHTS.as_ptr()));
            ((vaddv_u8(vget_low_u8(b)) as u16) | ((vaddv_u8(vget_high_u8(b)) as u16) << 8)) as u64
        } else {
            0
        }
    }
});
// Native AArch64 NEON lazy head parser using 2-instruction nibble movemask blank-line scanning.
def_neon_fn!(inline unsafe fn parse_lazy_head_neon_core(head: &[u8]) -> Result<(crate::lazy::LazyHead, usize), Error> {
    let (tot, ptr) = (head.len(), head.as_ptr());
    // SAFETY: NEON is enabled on this function and `head.len() >= 18`.
    unsafe {
        let (ms, ps, ver, hs, _, _) = parse_request_line_neon::<false>(head)?;
        if hs >= tot {
            return Err(Error::Incomplete);
        }
        let (lf, cr) = (vdupq_n_u8(10), vdupq_n_u8(13));
        macro_rules! check_nm {
            ($base:expr, $nm_expr:expr) => {{
                let mut nm = $nm_expr;
                while nm != 0 {
                    let idx = (nm.trailing_zeros() >> 2) as usize;
                    let at = $base + idx;
                    if at + 1 < tot && *ptr.add(at) == b'\r' && *ptr.add(at + 1) == b'\n' {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: at as u32 }, at + 2));
                    } else if *ptr.add(at) == b'\n' {
                        return Ok((crate::lazy::LazyHead { method: ms, path: ps, version: ver, headers_start: hs as u32, headers_end: at as u32 }, at + 1));
                    }
                    nm &= !(0xFu64 << (idx << 2));
                }
            }};
        }
        let mut p = hs;
        while p + 16 <= tot {
            let (prev, curr) = (vld1q_u8(ptr.add(p - 1)), vld1q_u8(ptr.add(p)));
            check_nm!(p, neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(curr, cr), vceqq_u8(curr, lf)))));
            p += 16;
        }
        if p < tot {
            let at0 = tot - 16;
            let (prev, curr) = (vld1q_u8(ptr.add(at0 - 1)), vld1q_u8(ptr.add(at0)));
            check_nm!(p, neon_nibble_mask(vandq_u8(vceqq_u8(prev, lf), vorrq_u8(vceqq_u8(curr, cr), vceqq_u8(curr, lf)))) >> ((p - at0) << 2));
        }
        Err(Error::Incomplete)
    }
});
def_neon_fn!(never unsafe fn parse_lazy_heads_batch_neon(buf: &[u8], out: &mut [crate::lazy::LazyHead], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
    // SAFETY: NEON is enabled on this function.
    unsafe {
        batch_parse_loop!(buf, out, offsets, |_sl, head, slot| {
            (if head.len() >= 18 { parse_lazy_head_neon_core(head) } else { parse_lazy_head_fallback_direct(head) }).map(|(h, n)| {
                *slot = h;
                n
            })
        })
    }
});
#[cfg(target_arch = "aarch64")]
macro_rules! def_neon_batch_fn {
    ($name:ident, $Msg:ident, $Head:ident, $parse:ident, $reset:ident, |$o:ident, $h:ident| $assign:expr) => {
        /// # Safety
        /// CPU must support ARM64 NEON.
        #[cfg(target_arch = "aarch64")]
        #[target_feature(enable = "neon")]
        #[inline(never)]
        unsafe fn $name<const N: usize>(buf: &[u8], out: &mut [crate::span::$Msg<N>], mut offsets: Option<&mut [usize]>) -> Result<(usize, usize), Error> {
            // SAFETY: NEON is enabled on this function.
            unsafe {
                batch_parse_loop!(buf, out, offsets, |_sl, head, $o| {
                    let prev = $o.count.min(N);
                    let mut $h = $Head::default();
                    let (hs, he) = hdr_ptrs(slice_as_uninit_mut(&mut $o.headers));
                    match unpack_parse_res($parse(head, &mut $h, hs, he)) {
                        Ok(n) => {
                            $assign;
                            if $h.count < prev {
                                crate::span::clear_headers_tail(&mut $o.headers[$h.count..prev]);
                            }
                            Ok(n)
                        }
                        Err(e) => {
                            crate::span::$reset($o);
                            Err(e)
                        }
                    }
                })
            }
        }
    };
}
#[cfg(target_arch = "aarch64")]
def_neon_batch_fn!(parse_requests_batch_neon, RequestN, RequestHead, parse_request_neon, reset_request, |o, h| (o.method, o.path, o.version, o.count) = (h.method, h.path, h.version, h.count));
#[cfg(target_arch = "aarch64")]
def_neon_batch_fn!(parse_responses_batch_neon, ResponseN, ResponseHead, parse_response_neon, reset_response, |o, h| (o.version, o.code, o.reason, o.count) = (h.version, h.code, h.reason, h.count));
def_neon_fn!(never unsafe fn parse_requests_secure_batch_neon<const N: usize>(
    buf: &[u8], out: &mut [crate::span::RequestN<N>], outcomes: &mut [Option<crate::span::SecureOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    // SAFETY: NEON is enabled on this function; `hdr_ptrs` produces valid header bounds from `hs.buf`.
    unsafe {
        batch_secure_loop!(SecureStatus, buf, out, outcomes, offsets, |sl, o| {
            crate::span::parse_req_secure_with_fused(sl, o, cfg, |s, h, hs| {
                let (hstart, hend) = hdr_ptrs(hs.buf);
                let raw = parse_request_neon_fused(s, h, hstart, hend);
                finish_fused_dispatch(
                    s,
                    h,
                    hs,
                    raw,
                    |x| &mut x.count,
                    |x, hd| {
                        let (m, p, ver, pos, meta) = crate::span::parse_request_line_meta(x, 0)?;
                        (hd.method, hd.path, hd.version) = (m, p, ver);
                        Ok((pos, meta))
                    },
                    crate::span::reset_request_head,
                )
            })
        })
    }
});
def_neon_fn!(never unsafe fn parse_responses_secure_batch_neon<const N: usize>(
    buf: &[u8], out: &mut [crate::span::ResponseN<N>], outcomes: &mut [Option<crate::span::SecureResponseOutcome>], mut offsets: Option<&mut [usize]>, cfg: &crate::span::SecureConfig,
) -> Result<(usize, usize), crate::span::SecureError> {
    // SAFETY: NEON is enabled on this function; `hdr_ptrs` produces valid header bounds from `hs.buf`.
    unsafe {
        batch_secure_loop!(SecureResponseStatus, buf, out, outcomes, offsets, |sl, o| {
            crate::span::parse_resp_secure_with_fused(sl, o, cfg, |s, h, hs| {
                let (hstart, hend) = hdr_ptrs(hs.buf);
                let raw = parse_response_neon_fused(s, h, hstart, hend);
                finish_fused_dispatch(
                    s,
                    h,
                    hs,
                    raw,
                    |x| &mut x.count,
                    |x, hd| {
                        let (ver, code, r, pos, meta, _) = crate::span::parse_response_line_meta_scalar(x, 0)?;
                        (hd.version, hd.code, hd.reason) = (ver, code, r);
                        Ok((pos, meta))
                    },
                    crate::span::reset_response_head,
                )
            })
        })
    }
});
/// # Safety
/// CPU must support AVX-512F/BW/VL and `hs + 1 < he <= buf.len()` with `he - hs >= 65`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
unsafe fn has_folded_line_avx512(buf: &[u8], hs: usize, he: usize) -> bool {
    let (ptr, mut p) = (buf.as_ptr(), hs + 1);
    // SAFETY: Caller verified AVX-512F/BW/VL and `he - hs >= 65`, `he <= buf.len()`, so `p >= 1` and all 64-byte loads stay in bounds.
    unsafe {
        let (lf, sp, tb) = (_mm512_set1_epi8(10), _mm512_set1_epi8(b' ' as i8), _mm512_set1_epi8(b'\t' as i8));
        while p + 64 <= he {
            let cur = _mm512_loadu_si512(ptr.add(p).cast());
            let prev = _mm512_loadu_si512(ptr.add(p - 1).cast());
            if (_mm512_cmpeq_epi8_mask(prev, lf) & (_mm512_cmpeq_epi8_mask(cur, sp) | _mm512_cmpeq_epi8_mask(cur, tb))) != 0 {
                return true;
            }
            p += 64;
        }
        if p < he {
            let o = he - 64;
            let cur = _mm512_loadu_si512(ptr.add(o).cast());
            let prev = _mm512_loadu_si512(ptr.add(o - 1).cast());
            let hit = _mm512_cmpeq_epi8_mask(prev, lf) & (_mm512_cmpeq_epi8_mask(cur, sp) | _mm512_cmpeq_epi8_mask(cur, tb));
            if (hit >> (p - o)) != 0 {
                return true;
            }
        }
    }
    false
}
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! has_folded_line_16 {
    ($hs:expr, $he:expr, |$o:ident| $hit_mask:expr) => {{
        let (he, mut p) = ($he, $hs + 1);
        'hfl: {
            if p + 16 > he {
                let $o = he - 16;
                break 'hfl ($hit_mask >> (p - $o)) != 0;
            }
            while p + 16 <= he {
                let $o = p;
                if $hit_mask != 0 {
                    break 'hfl true;
                }
                p += 16;
            }
            if p < he {
                let $o = he - 16;
                ($hit_mask) != 0
            } else {
                false
            }
        }
    }};
}
/// # Safety
/// CPU must support SSE2 and all buffer offsets must stay in bounds.
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn has_folded_line_sse2(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: SSE2 is baseline on x86_64 and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), _mm_set1_epi8(10), _mm_set1_epi8(b' ' as i8), _mm_set1_epi8(b'\t' as i8));
        has_folded_line_16!(hs, he, |o| {
            let cur = _mm_loadu_si128(ptr.add(o).cast());
            let hit = _mm_and_si128(_mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(o - 1).cast()), lf), _mm_or_si128(_mm_cmpeq_epi8(cur, sp), _mm_cmpeq_epi8(cur, tb)));
            _mm_movemask_epi8(hit) as u32
        })
    }
}
def_neon_fn!(inline unsafe fn has_folded_line_neon(buf: &[u8], hs: usize, he: usize) -> bool {
    // SAFETY: NEON is enabled and caller guarantees `he >= 17` and `hs < he <= buf.len()`.
    unsafe {
        let (ptr, lf, sp, tb) = (buf.as_ptr(), vdupq_n_u8(10), vdupq_n_u8(b' '), vdupq_n_u8(b'\t'));
        has_folded_line_16!(hs, he, |o| {
            let cur = vld1q_u8(ptr.add(o));
            let hit = vandq_u8(vceqq_u8(vld1q_u8(ptr.add(o - 1)), lf), vorrq_u8(vceqq_u8(cur, sp), vceqq_u8(cur, tb)));
            u32::from(neon_nibble_mask(hit) != 0)
        })
    }
});
pub(crate) fn has_folded_line_simd(buf: &[u8], mut pos: usize, he: usize) -> bool {
    if pos > he || he > buf.len() {
        return true;
    }
    if pos == he || matches!(buf[pos], b' ' | b'\t') {
        return pos < he;
    }
    #[cfg(target_arch = "x86_64")]
    if he - pos >= 65 {
        dispatch_avx512!(return has_folded_line_avx512(buf, pos, he));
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
def_neon_fn!(inline unsafe fn find_eol_neon(buf: &[u8], mut p: usize, he: usize) -> usize {
    // SAFETY: Caller verified NEON support and `he <= buf.len()`; loop checks `p + 16 <= he`.
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), vdupq_n_u8(13), vdupq_n_u8(10));
        while p + 16 <= he {
            let d = vld1q_u8(ptr.add(p));
            let m = neon_nibble_mask(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf)));
            if m != 0 {
                return p + ((m.trailing_zeros() >> 2) as usize);
            }
            p += 16;
        }
    }
    find_eol_swar(buf, p, he)
});
/// # Safety
/// CPU must support AVX-512F/BW/VL and `p <= he <= buf.len()`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
unsafe fn find_eol_avx512(buf: &[u8], mut p: usize, he: usize) -> usize {
    // SAFETY: Caller verified AVX-512F/BW/VL and `he <= buf.len()`; loop checks `p + 64 <= he`.
    unsafe {
        let (ptr, cr, lf) = (buf.as_ptr(), _mm512_set1_epi8(13), _mm512_set1_epi8(10));
        while p + 64 <= he {
            let d = _mm512_loadu_si512(ptr.add(p).cast());
            let m = _mm512_cmpeq_epi8_mask(d, cr) | _mm512_cmpeq_epi8_mask(d, lf);
            if m != 0 {
                return p + m.trailing_zeros() as usize;
            }
            p += 64;
        }
    }
    find_eol_swar(buf, p, he)
}
#[cold]
#[inline(never)]
fn extract_value_span_slow(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    let vs = trim_leading_ows(buf, v0, he);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let le = 'eol: {
        #[cfg(target_arch = "x86_64")]
        if he.saturating_sub(vs) >= 64 {
            dispatch_avx512!(break 'eol find_eol_avx512(buf, vs, he));
        }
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
    #[cfg(target_arch = "aarch64")]
    let le = if allow_neon_fast() && vs + 16 <= he {
        // SAFETY: NEON verified by `allow_neon_fast()` and `vs + 16 <= he <= buf.len()`.
        unsafe { find_eol_neon(buf, vs, he) }
    } else {
        find_eol_swar(buf, vs, he)
    };
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let le = find_eol_swar(buf, vs, he);
    (finish_value_span(buf, vs, le), le)
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn finish_extract_value_mask(ptr: *const u8, v0: usize, he: usize, mask: u32) -> Option<(Span, usize)> {
    // SAFETY: Caller guarantees `v0 < he <= buf.len()` and `mask` marks CR/LF bytes starting at `v0`.
    unsafe {
        let vs_off = usize::from(*ptr.add(v0) == b' ');
        if mask != 0 {
            let rel_le = mask.trailing_zeros() as usize;
            let vs = v0 + vs_off;
            let le = v0 + rel_le;
            if rel_le > vs_off && le <= he && *ptr.add(vs) > b' ' && *ptr.add(le - 1) > b' ' {
                return Some((Span { off: vs as u32, len: (rel_le - vs_off) as u32 }, le));
            }
        }
        None
    }
}
#[inline]
fn extract_value_span(buf: &[u8], v0: usize, he: usize) -> (Span, usize) {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() {
        let tot = buf.len();
        if tot >= 16 && he <= tot && v0 < he {
            let ptr = buf.as_ptr();
            if v0 + 16 <= tot {
                // SAFETY: SSE2 is baseline on x86_64 and `v0 + 16 <= tot`.
                let mask = unsafe {
                    let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                    let d0 = _mm_loadu_si128(ptr.add(v0).cast());
                    _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32
                };
                if mask != 0 {
                    // SAFETY: `v0 < he <= tot` and `mask` was computed from bytes starting at `v0`.
                    if let Some(found) = unsafe { finish_extract_value_mask(ptr, v0, he, mask) } {
                        return found;
                    }
                }
            }
            if tot >= 32 {
                let (at, sh) = if v0 + 32 <= tot { (v0, 0) } else { (tot - 32, v0 - (tot - 32)) };
                #[cfg(all(target_feature = "avx2", not(feature = "simd-tier-override")))]
                // SAFETY: AVX2 is enabled at compile time, `tot >= 32`, and `v0 < he <= tot`.
                let mask = unsafe {
                    let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
                    let d = _mm256_loadu_si256(ptr.add(at).cast());
                    (_mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf))) as u32) >> sh
                };
                #[cfg(not(all(target_feature = "avx2", not(feature = "simd-tier-override"))))]
                // SAFETY: SSE2 is baseline on x86_64, `tot >= 32`, and `v0 < he <= tot`.
                let mask = unsafe {
                    let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
                    let d0 = _mm_loadu_si128(ptr.add(at).cast());
                    let d1 = _mm_loadu_si128(ptr.add(at + 16).cast());
                    let m0 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d0, cr), _mm_cmpeq_epi8(d0, lf))) as u32;
                    let m1 = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d1, cr), _mm_cmpeq_epi8(d1, lf))) as u32;
                    (m0 | (m1 << 16)) >> sh
                };
                // SAFETY: `v0 < he <= tot` and `mask` was computed from bytes starting at `v0`.
                if let Some(found) = unsafe { finish_extract_value_mask(ptr, v0, he, mask) } {
                    return found;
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
                    let m = neon_nibble_mask(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf))) >> ((vs - at) << 2);
                    if m != 0 {
                        (vs + ((m.trailing_zeros() >> 2) as usize)).min(he)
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
            macro_rules! emit_cand32 {
                ($at:expr, $keep:expr) => {{
                    let ($base, (d, h)) = ($at, load_hit32!($at));
                    if _mm256_testz_si256(h, h) == 0 {
                        let lfm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(d, lf)) as u32;
                        let plf = u32::from($base > 0 && *ptr.add($base - 1) == b'\n');
                        let mut $m = ((((lfm << 1) | plf) & (_mm256_movemask_epi8(h) as u32)) & $keep) as u64;
                        if $m != 0 {
                            let _ = &mut $m;
                            $on
                        }
                    }
                }};
            }
            if $bp_id + 32 <= scan_end {
                let at = $bp_id;
                $bp_id += 32;
                emit_cand32!(at, u32::MAX);
            }
            if $bp_id < scan_end {
                if scan_end >= 32 {
                    let (at, skip) = (scan_end - 32, $bp_id - (scan_end - 32));
                    $bp_id = scan_end;
                    emit_cand32!(at, !((1u32 << skip) - 1));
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
def_avx2_fn!(inline fn find_header_v0_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8], (fm0, t0, lf0, lt0): (u8, u8, u8, u8)) -> Option<usize> {
    let nlen = name.len();
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
    unsafe {
        avx2_header_cand_loop!(buf, hs, he, nlen, fm0, t0, lf0, lt0, |base, m, _bp| if let Some(v) = check_candidates(buf, base, m, he, name, lf0, lt0) {
            return Some(v);
        });
    }
    None
});
def_avx2_fn!(
    fn get_header_avx2_pre(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
        let buf = buf.get(..he)?;
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
        let v0 = unsafe { find_header_v0_avx2(buf, hs, he, name, pre) }?;
        let vs = trim_leading_ows(buf, v0, he);
        // SAFETY: AVX2+BMI1+BMI2 enabled on this function and `vs <= he <= buf.len()`.
        let le = unsafe { find_eol_avx2(buf, vs, he) };
        Some((finish_value_span(buf, vs, le), le))
    }
);
def_avx2_fn!(
    fn get_header_avx2_span(buf: &[u8], hs: usize, he: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<Span> {
        let buf = buf.get(..he)?;
        // SAFETY: caller verified AVX2+BMI1+BMI2 and `buf` is bounded to `..he`.
        let v0 = unsafe { find_header_v0_avx2(buf, hs, he, name, pre) }?;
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
#[inline(always)]
fn dispatch_get_header_tier(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && !name.is_empty() && buf.len() >= 16 {
        if end.saturating_sub(pos) >= 64 {
            dispatch_avx512!(return get_header_avx512(buf, pos, end, name, pre));
        }
        if buf.len() >= 32 {
            dispatch_avx2!(return get_header_avx2_pre(buf, pos, end, name, pre));
        }
        // SAFETY: SSE2 is baseline on x86_64 and `buf.len() >= 16`.
        return unsafe { get_header_sse42(buf, pos, end, name, pre) };
    }
    #[cfg(target_arch = "aarch64")]
    if allow_neon_fast() && !name.is_empty() && buf.len() >= 16 {
        // SAFETY: NEON verified by `allow_neon_fast()` and `buf.len() >= 16`.
        return unsafe { get_header_neon(buf, pos, end, name, pre) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = pre;
    get_header_slow(buf, pos, end, name)
}
#[inline(never)]
pub(crate) fn get_header_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    if name.is_empty() {
        return get_header_slow(buf, hs, he, name).map(|(sp, _)| sp);
    }
    let pre = name_pre(name);
    #[cfg(target_arch = "x86_64")]
    if allow_sse2_fast() && he - hs >= 32 && he - hs < 64 {
        dispatch_avx2!(return get_header_avx2_span(buf, hs, he, name, pre).filter(|_| !has_header_name_delim(name)));
    }
    dispatch_get_header_tier(buf, hs, he, name, pre).map(|(sp, _)| sp).filter(|_| !has_header_name_delim(name))
}
#[inline]
pub(crate) fn next_header_match(buf: &[u8], pos: usize, end: usize, name: &[u8], pre: (u8, u8, u8, u8)) -> Option<(Span, usize)> {
    first_line_match_fast(buf, pos, end, name).or_else(|| dispatch_get_header_tier(buf, pos, end, name, pre))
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
    let pre = name_pre(name);
    dispatch_simd!(
        buf.len(),
        avx512: return get_header_avx512(buf, hs, he, name, pre),
        avx2: return get_header_avx2_pre(buf, hs, he, name, pre),
        sse42: return get_header_sse42(buf, hs, he, name, pre),
        neon: return get_header_neon(buf, hs, he, name, pre)
    );
    get_header_swar(buf, hs, he, name)
}
/// # Safety
/// all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
unsafe fn check_pct_mask_ptr(ptr: *const u8, len: usize, base: usize, mut mask: u64) -> bool {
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! scan_uri_pq_loop {
    ($w:expr, $s:expr, $base_off:expr, |$ptr:ident, $len:ident, $off:ident| $scan_chunk:expr) => {{
        let ($ptr, $len) = ($s.as_ptr(), $s.len());
        let mut q: Option<usize> = None;
        let mut cur_off = 0usize;
        'pq: loop {
            let $off = if cur_off + $w < $len { cur_off } else { $len - $w };
            let Some(qm): Option<u64> = $scan_chunk else {
                break 'pq None;
            };
            if q.is_none() && qm != 0 {
                q = Some($off + qm.trailing_zeros() as usize);
            }
            if cur_off + $w >= $len {
                break 'pq Some(make_uri_pq($base_off, $len, q));
            }
            cur_off += $w;
        }
    }};
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn check_pchar_pct_avx2(ptr: *const u8, len: usize, off: usize, d: __m256i, bad_m: u32, shift: usize) -> bool {
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `ptr` is valid for `len` bytes.
    unsafe {
        let pct_m = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, _mm256_set1_epi8(b'%' as i8))) as u32) >> shift;
        (bad_m & !pct_m) == 0 && check_pct_mask_ptr(ptr, len, off, u64::from(bad_m))
    }
}
def_avx2_fn!(x64 fn scan_uri_pq_avx2(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `s.len() >= 32`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, z, vq) = (
            _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
            _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
            _mm256_set1_epi8(0x0f),
            _mm256_setzero_si256(),
            _mm256_set1_epi8(b'?' as i8),
        );
        scan_uri_pq_loop!(32, s, base_off, |ptr, len, off| {
            let d = _mm256_loadu_si256(ptr.add(off).cast());
            let b = nibble_lut_bad_256(lo_t, hi_t, m0f, z, d);
            if _mm256_testz_si256(b, b) == 0 && !check_pchar_pct_avx2(ptr, len, off, d, _mm256_movemask_epi8(b) as u32, 0) {
                None
            } else {
                Some(_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vq)) as u32 as u64)
            }
        })
    }
});
/// # Safety
/// CPU must support AVX-512F/BW/VL.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx512vl")), target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"))]
#[inline]
unsafe fn scan_uri_pq_avx512(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: caller verified AVX-512F/BW/VL and `s.len() >= 64`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, z, vpct, vq) = (
            _mm512_broadcast_i32x4(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast())),
            _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr().cast())),
            _mm512_set1_epi8(0x0f),
            _mm512_setzero_si512(),
            _mm512_set1_epi8(b'%' as i8),
            _mm512_set1_epi8(b'?' as i8),
        );
        scan_uri_pq_loop!(64, s, base_off, |ptr, len, off| {
            let d = _mm512_loadu_si512(ptr.add(off).cast());
            let m = nibble_lut_bad_512_mask(lo_t, hi_t, m0f, z, d);
            if m != 0 && ((m & !_mm512_cmpeq_epu8_mask(d, vpct)) != 0 || !check_pct_mask_ptr(ptr, len, off, m)) {
                None
            } else {
                Some(_mm512_cmpeq_epu8_mask(d, vq))
            }
        })
    }
}
def_neon_fn!(inline unsafe fn scan_uri_pq_neon(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: NEON is enabled; `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, zero, vpct, vq) = (vld1q_u8(PCHAR_LO_T.as_ptr()), vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b'%'), vdupq_n_u8(b'?'));
        scan_uri_pq_loop!(16, s, base_off, |ptr, len, off| {
            let d = vld1q_u8(ptr.add(off));
            let bad_v = nibble_lut_bad_neon(lo_t, hi_t, m0f, zero, d);
            if vmaxvq_u8(bad_v) != 0 {
                let m = neon_mask_nonzero(bad_v);
                if (m & !neon_mask_nonzero(vceqq_u8(d, vpct))) != 0 || !check_pct_mask_ptr(ptr, len, off, m) {
                    None
                } else {
                    Some(neon_mask_nonzero(vceqq_u8(d, vq)))
                }
            } else {
                Some(neon_mask_nonzero(vceqq_u8(d, vq)))
            }
        })
    }
});
/// # Safety
/// CPU must support SSE4.2/SSSE3 and `s.len() >= 16`.
#[cfg(all(target_arch = "x86_64", any(feature = "simd-tier-override", not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))))]
#[cfg_attr(not(target_feature = "sse4.2"), target_feature(enable = "sse4.2"))]
#[inline]
unsafe fn scan_uri_pq_sse42(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    // SAFETY: caller verified SSE4.2/SSSE3 and `s.len() >= 16`; `PCHAR_LO_T`/`TCHAR_B` are 16-byte static LUTs.
    unsafe {
        let (lo_t, hi_t, m0f, z, vpct, vq) =
            (_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()), _mm_loadu_si128(TCHAR_B.as_ptr().cast()), _mm_set1_epi8(0x0f), _mm_setzero_si128(), _mm_set1_epi8(b'%' as i8), _mm_set1_epi8(b'?' as i8));
        scan_uri_pq_loop!(16, s, base_off, |ptr, len, off| {
            let d = _mm_loadu_si128(ptr.add(off).cast());
            let m = (_mm_movemask_epi8(nibble_lut_bad_128(lo_t, hi_t, m0f, z, d)) as u32) as u64;
            if m != 0 && ((m & !((_mm_movemask_epi8(_mm_cmpeq_epi8(d, vpct)) as u32) as u64)) != 0 || !check_pct_mask_ptr(ptr, len, off, m)) {
                None
            } else {
                Some((_mm_movemask_epi8(_mm_cmpeq_epi8(d, vq)) as u32) as u64)
            }
        })
    }
}
#[cfg(target_arch = "x86_64")]
#[inline]
fn scan_uri_pq_long_x86(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    if s.len() >= 64 {
        dispatch_avx512!(return scan_uri_pq_avx512(s, base_off));
    }
    try_x86_64_avx2!(scan_uri_pq_avx2(s, base_off), dispatch_sse42!(scan_uri_pq_sse42(s, base_off), None))
}
#[inline(always)]
pub(crate) fn scan_uri_pq_fast(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    #[cfg(target_arch = "x86_64")]
    if s.len() > 32 {
        return scan_uri_pq_long_x86(s, base_off);
    }
    #[cfg(target_arch = "aarch64")]
    if s.len() >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `s.len() >= 16`.
        return unsafe { scan_uri_pq_neon(s, base_off) };
    }
    marbhttp_header_secure::uri::_scan_pq_fast(s, base_off)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
fn finish_abs_ipv6_short(rb: u32, bad: u32, col: u32) -> Option<usize> {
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! finish_abs_http_target {
    ($short_max:expr, $ps:expr, $base_off:expr, ($scheme_len:expr, $auth_start:expr, $host_len:expr), $kind:expr, |$a_end:ident, $pq_len:ident| $scan_short:expr, |$tail:ident, $off:ident| $scan_long:expr) => {{
        let len = $ps.len();
        'fat: {
            let Some((port, $a_end)) = parse_abs_port_after_host($ps, $auth_start + $host_len) else {
                break 'fat None;
            };
            let pq = if $a_end == len {
                None
            } else if $ps[$a_end] == b'/' || $ps[$a_end] == b'?' {
                let $pq_len = len - $a_end;
                if $pq_len < 16 {
                    let Some(p) = marbhttp_header_secure::uri::_scan_pq_fast(&$ps[$a_end..], $base_off + $a_end as u32) else {
                        break 'fat None;
                    };
                    Some(p)
                } else if $pq_len <= $short_max {
                    let Some(q) = $scan_short else {
                        break 'fat None;
                    };
                    Some(make_uri_pq($base_off + $a_end as u32, $pq_len, q))
                } else {
                    let $tail = &$ps[$a_end..];
                    let $off = $base_off + $a_end as u32;
                    let Some(p) = $scan_long else {
                        break 'fat None;
                    };
                    Some(p)
                }
            } else {
                break 'fat None;
            };
            Some(build_abs_target($base_off, $scheme_len, $auth_start, $host_len, port, $kind, pq))
        }
    }};
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2; all raw pointers, offsets, and output ranges must be valid and in bounds for the accessed lengths.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn scan_abs_ipv6_avx2(ptr: *const u8, auth_start: usize, len: usize) -> Option<usize> {
    let start = auth_start + 1;
    let rem = len.saturating_sub(start);
    if rem < 3 {
        return None;
    }
    // SAFETY: Caller verified AVX2+BMI1+BMI2 and `len >= 32`; all loads stay within `0..len`.
    unsafe {
        let (hi_t, m0f, z) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
        let (hex_lo_t, vrb, vcol) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(HEX_COL_LO_T.as_ptr().cast())), _mm256_set1_epi8(b']' as i8), _mm256_set1_epi8(b':' as i8));
        let (d0, sh0) = if rem >= 32 { (_mm256_loadu_si256(ptr.add(start).cast()), 0usize) } else { (_mm256_loadu_si256(ptr.add(len - 32).cast()), 32 - rem) };
        let rb0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vrb)) as u32) >> sh0;
        let bad0 = (_mm256_movemask_epi8(nibble_lut_bad_256(hex_lo_t, hi_t, m0f, z, d0)) as u32) >> sh0;
        let col0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vcol)) as u32) >> sh0;
        if rb0 != 0 {
            return finish_abs_ipv6_short(rb0, bad0, col0);
        }
        if rem <= 32 || bad0 != 0 {
            return None;
        }
        let rem1 = rem - 32;
        let (d1, sh1) = if rem1 >= 16 { (_mm_loadu_si128(ptr.add(start + 32).cast()), 0usize) } else { (_mm_loadu_si128(ptr.add(len - 16).cast()), 16 - rem1) };
        let rb1 = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vrb))) as u32) >> sh1;
        if rb1 == 0 {
            return None;
        }
        let n1 = rb1.trailing_zeros() as usize;
        let n = 32 + n1;
        if n > 45 {
            return None;
        }
        let m1 = (1u32 << n1) - 1;
        let bad1 = (_mm_movemask_epi8(nibble_lut_bad_128(_mm256_castsi256_si128(hex_lo_t), _mm256_castsi256_si128(hi_t), _mm256_castsi256_si128(m0f), _mm256_castsi256_si128(z), d1)) as u32) >> sh1;
        let col1 = (_mm_movemask_epi8(_mm_cmpeq_epi8(d1, _mm256_castsi256_si128(vcol))) as u32) >> sh1;
        if (bad1 & m1) != 0 {
            return None;
        }
        let col = (col0 as u64) | (((col1 & m1) as u64) << 32);
        if !ipv6_struct_valid(col, n) {
            return None;
        }
        Some(n + 2)
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! scan_abs_long_host_loop {
    ($w:literal, $ptr:expr, $auth_start:expr, $len:expr, $init_off:expr, $init_ls:expr, $init_prev_dot:expr, |$off:ident, $rem:ident| $scan_chunk:expr) => {{
        use marbhttp_header_secure::uri::HostKind;
        let (mut $off, mut last_ls, mut prev_dot) = ($init_off, $init_ls, $init_prev_dot);
        let rem_total = $len - $auth_start;
        let max_scan = rem_total.min(256);
        while $off < max_scan {
            let $rem = rem_total - $off;
            let (nh, dm, avail): (u32, u32, usize) = $scan_chunk;
            let (chunk_len, done) = if nh != 0 { (nh.trailing_zeros() as usize, true) } else { (avail, avail == $rem) };
            let dots = if chunk_len < $w { dm & ((1u32 << chunk_len) - 1) } else { dm };
            if (prev_dot && (dots & 1) != 0) || (dots & (dots >> 1)) != 0 {
                return None;
            }
            if dots != 0 {
                let (mut dtmp, mut cur_ls) = (dots, last_ls);
                while dtmp != 0 {
                    let dp = $off + dtmp.trailing_zeros() as usize;
                    if dp - cur_ls > 63 {
                        return None;
                    }
                    cur_ls = dp + 1;
                    dtmp &= dtmp - 1;
                }
                last_ls = cur_ls;
            }
            let total_h = $off + chunk_len;
            if done {
                if total_h > 255 || total_h == last_ls || total_h - last_ls > 63 || (*$ptr.add($auth_start + last_ls)).is_ascii_digit() {
                    return None;
                }
                return Some((total_h, HostKind::RegName));
            }
            if total_h - last_ls > 63 {
                return None;
            }
            prev_dot = (dots >> ($w - 1)) != 0;
            $off += $w;
        }
        None
    }};
}
/// # Safety
/// CPU must support AVX2+BMI1+BMI2.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(all(target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")), target_feature(enable = "avx2", enable = "bmi1", enable = "bmi2"))]
#[inline]
unsafe fn scan_abs_long_host_avx2(
    ptr: *const u8, auth_start: usize, len: usize, (host_lo_t, hi_t, m0f, z, vdot): (__m256i, __m256i, __m256i, __m256i, __m256i), dm0: u32,
) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    // SAFETY: Caller verified AVX2+BMI1+BMI2, `auth_start + 32 < len`, and bytes `auth_start..auth_start + 32` are all valid host chars with dot mask `dm0`.
    unsafe {
        if ((dm0 & 1) | (dm0 & (dm0 >> 1))) != 0 {
            return None;
        }
        scan_abs_long_host_loop!(32, ptr, auth_start, len, 32usize, (32 - dm0.leading_zeros()) as usize, (dm0 >> 31) != 0, |off, rem| {
            let (d, avail, sh) = if rem >= 32 { (_mm256_loadu_si256(ptr.add(auth_start + off).cast()), 32usize, 0usize) } else { (_mm256_loadu_si256(ptr.add(len - 32).cast()), rem, 32 - rem) };
            ((_mm256_movemask_epi8(nibble_lut_bad_256(host_lo_t, hi_t, m0f, z, d)) as u32) >> sh, (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d, vdot)) as u32) >> sh, avail)
        })
    }
}
/// # Safety
/// `ptr` must be valid for reads up to `auth_start + avail` bytes.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
unsafe fn classify_abs_short_host<const ALLOW_IPV4: bool>(ptr: *const u8, auth_start: usize, nh: u32, dm: u32, avail: usize) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    use marbhttp_header_secure::uri::HostKind;
    let (host_len, dots) = if nh != 0 {
        if (nh & 1) != 0 {
            return None;
        }
        let h = nh.trailing_zeros() as usize;
        (h, dm & ((1u32 << h) - 1))
    } else {
        (avail, dm)
    };
    let last_ls = (32 - dots.leading_zeros()) as usize;
    if ((dots & 1) | (dots & (1u32 << ((host_len - 1) & 31))) | (dots & (dots >> 1))) != 0 {
        return None;
    }
    // SAFETY: `last_ls < host_len <= avail` and caller guarantees `ptr` is valid for `auth_start + avail`.
    let last_is_digit = unsafe { (*ptr.add(auth_start + last_ls)).is_ascii_digit() };
    if last_is_digit {
        // SAFETY: `auth_start + host_len <= len`.
        if ALLOW_IPV4 && dots.count_ones() == 3 && marbhttp_header_secure::uri::_fast_canonical_ipv4(unsafe { core::slice::from_raw_parts(ptr.add(auth_start), host_len) }) {
            Some((host_len, HostKind::Ipv4))
        } else {
            None
        }
    } else {
        Some((host_len, HostKind::RegName))
    }
}
#[cfg(target_arch = "x86_64")]
def_avx2_fn!(noinline_x64 fn scan_abs_http_avx2(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::HostKind;
    let (ptr, len) = (ps.as_ptr(), ps.len());
    // SAFETY: caller verified AVX2+BMI1+BMI2 and `len >= 32`; all pointer loads below stay within `0..len`.
    unsafe {
        let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
        let auth_start = scheme_len + 3;
        let (hi_t, m0f, z) = (_mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr().cast())), _mm256_set1_epi8(0x0f), _mm256_setzero_si256());
        let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
            (scan_abs_ipv6_avx2(ptr, auth_start, len)?, HostKind::Ipv6)
        } else {
            let host_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(HOST_LO_T.as_ptr().cast()));
            let vdot = _mm256_set1_epi8(b'.' as i8);
            let rem_auth = len - auth_start;
            let (d0, avail0, shift0) = if rem_auth >= 32 {
                (_mm256_loadu_si256(ptr.add(auth_start).cast()), 32usize, 0usize)
            } else {
                (_mm256_loadu_si256(ptr.add(len - 32).cast()), rem_auth, 32 - rem_auth)
            };
            let nh0 = (_mm256_movemask_epi8(nibble_lut_bad_256(host_lo_t, hi_t, m0f, z, d0)) as u32) >> shift0;
            let dm0 = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d0, vdot)) as u32) >> shift0;
            if nh0 == 0 && avail0 < rem_auth {
                scan_abs_long_host_avx2(ptr, auth_start, len, (host_lo_t, hi_t, m0f, z, vdot), dm0)?
            } else {
                classify_abs_short_host::<true>(ptr, auth_start, nh0, dm0, avail0)?
            }
        };
        finish_abs_http_target!(
            32,
            ps,
            base_off,
            (scheme_len, auth_start, host_len),
            kind,
            |a_end, pq_len| {
                let d1 = _mm256_loadu_si256(ptr.add(len - 32).cast());
                let pchar_lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(PCHAR_LO_T.as_ptr().cast()));
                let shift = 32 - pq_len;
                let bad_m = (_mm256_movemask_epi8(nibble_lut_bad_256(pchar_lo_t, hi_t, m0f, z, d1)) as u32) >> shift;
                if bad_m != 0 && !check_pchar_pct_avx2(ptr, len, a_end, d1, bad_m, shift) {
                    None
                } else {
                    let qm = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(d1, _mm256_set1_epi8(b'?' as i8))) as u32) >> shift;
                    Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                }
            },
            |tail, off| scan_uri_pq_avx2(tail, off)
        )
    }
});
def_neon_fn!(cold_never unsafe fn scan_abs_ipv6_neon(ptr: *const u8, auth_start: usize) -> Option<usize> {
    // SAFETY: Caller verified NEON and `auth_start + 17 <= len`.
    unsafe {
        let d = vld1q_u8(ptr.add(auth_start + 1));
        let rb_mask = neon_mask_nonzero(vceqq_u8(d, vdupq_n_u8(b']'))) as u32;
        if rb_mask == 0 {
            return None;
        }
        let hex_lo_t = vld1q_u8(HEX_COL_LO_T.as_ptr());
        let hi_t = vld1q_u8(TCHAR_B.as_ptr());
        let bad_raw = neon_mask_nonzero(nibble_lut_bad_neon(hex_lo_t, hi_t, vdupq_n_u8(0x0f), vdupq_n_u8(0), d)) as u32;
        let col = neon_mask_nonzero(vceqq_u8(d, vdupq_n_u8(b':'))) as u32;
        finish_abs_ipv6_short(rb_mask, bad_raw, col)
    }
});
// Scans an absolute-form HTTP reg-name host beyond 32 bytes (up to 255 bytes) in 16-byte NEON chunks.
def_neon_fn!(cold_never unsafe fn scan_abs_long_host_neon(
    ptr: *const u8, auth_start: usize, len: usize, host_lo_t: uint8x16_t, hi_t: uint8x16_t, m0f: uint8x16_t, zero: uint8x16_t, vdot: uint8x16_t,
) -> Option<(usize, marbhttp_header_secure::uri::HostKind)> {
    // SAFETY: Caller verified NEON and `len >= 16`; all 16B loads stay within `0..len`.
    unsafe {
        scan_abs_long_host_loop!(16, ptr, auth_start, len, 0usize, 0usize, false, |off, rem| {
            let (d, avail, sh) = if rem >= 16 { (vld1q_u8(ptr.add(auth_start + off)), 16usize, 0usize) } else { (vld1q_u8(ptr.add(len - 16)), rem, 16 - rem) };
            ((neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d)) as u32) >> sh, (neon_mask_nonzero(vceqq_u8(d, vdot)) as u32) >> sh, avail)
        })
    }
});
def_neon_fn!(inline unsafe fn scan_abs_http_neon(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::HostKind;
    let (ptr, len) = (ps.as_ptr(), ps.len());
    // SAFETY: caller verified NEON and `len >= 16`; all pointer loads below stay within `0..len`.
    unsafe {
        let scheme_len = parse_http_scheme_len(core::ptr::read_unaligned(ptr.cast::<u64>()).to_le())?;
        let auth_start = scheme_len + 3;
        let (hi_t, m0f, zero, vq) = (vld1q_u8(TCHAR_B.as_ptr()), vdupq_n_u8(0x0f), vdupq_n_u8(0), vdupq_n_u8(b'?'));
        let (host_len, kind) = if *ptr.add(auth_start) == b'[' {
            if auth_start + 17 > len {
                return None;
            }
            (scan_abs_ipv6_neon(ptr, auth_start)?, HostKind::Ipv6)
        } else {
            let (host_lo_t, vdot) = (vld1q_u8(HOST_LO_T.as_ptr()), vdupq_n_u8(b'.'));
            let rem_auth = len - auth_start;
            let (nh, dm, avail) = if rem_auth < 16 {
                let d0 = vld1q_u8(ptr.add(len - 16));
                let sh = 16 - rem_auth;
                ((neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d0)) as u32) >> sh, (neon_mask_nonzero(vceqq_u8(d0, vdot)) as u32) >> sh, rem_auth)
            } else {
                let d0 = vld1q_u8(ptr.add(auth_start));
                let nh0 = neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d0)) as u32;
                let dm0 = neon_mask_nonzero(vceqq_u8(d0, vdot)) as u32;
                if nh0 != 0 || rem_auth == 16 {
                    (nh0, dm0, 16usize)
                } else {
                    let (d1, sh1, av) = if rem_auth >= 32 { (vld1q_u8(ptr.add(auth_start + 16)), 0usize, 32usize) } else { (vld1q_u8(ptr.add(len - 16)), 32 - rem_auth, rem_auth) };
                    let nh1 = (neon_mask_nonzero(nibble_lut_bad_neon(host_lo_t, hi_t, m0f, zero, d1)) as u32) >> sh1;
                    let dm1 = (neon_mask_nonzero(vceqq_u8(d1, vdot)) as u32) >> sh1;
                    (nh1 << 16, dm0 | (dm1 << 16), av)
                }
            };
            if nh == 0 && avail != rem_auth {
                scan_abs_long_host_neon(ptr, auth_start, len, host_lo_t, hi_t, m0f, zero, vdot)?
            } else {
                classify_abs_short_host::<true>(ptr, auth_start, nh, dm, avail)?
            }
        };
        finish_abs_http_target!(
            16,
            ps,
            base_off,
            (scheme_len, auth_start, host_len),
            kind,
            |a_end, pq_len| {
                let d1 = vld1q_u8(ptr.add(len - 16));
                let pchar_lo_t = vld1q_u8(PCHAR_LO_T.as_ptr());
                let shift = 16 - pq_len;
                let bad_m = (neon_mask_nonzero(nibble_lut_bad_neon(pchar_lo_t, hi_t, m0f, zero, d1)) as u32) >> shift;
                if bad_m != 0 && ((bad_m & !((neon_mask_nonzero(vceqq_u8(d1, vdupq_n_u8(b'%'))) as u32) >> shift)) != 0 || !check_pct_mask_ptr(ptr, len, a_end, u64::from(bad_m))) {
                    None
                } else {
                    let qm = (neon_mask_nonzero(vceqq_u8(d1, vq)) as u32) >> shift;
                    Some((qm != 0).then(|| qm.trailing_zeros() as usize))
                }
            },
            |tail, off| scan_uri_pq_neon(tail, off)
        )
    }
});
#[inline(always)]
pub(crate) fn scan_abs_http_uri_fast(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    if ps.len() < 8 {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    if ps.len() >= 64 {
        return try_x86_64_avx2!(scan_abs_http_avx2(ps, base_off), marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off));
    }
    #[cfg(target_arch = "aarch64")]
    if ps.len() >= 16 && allow_neon_fast() {
        // SAFETY: NEON verified by `allow_neon_fast()` and `ps.len() >= 16`.
        return unsafe { scan_abs_http_neon(ps, base_off) };
    }
    marbhttp_header_secure::uri::_parse_abs_http_fast(ps, base_off)
}

#[cfg(kani)]
#[path = "kani_proofs.rs"]
mod kani_proofs;
