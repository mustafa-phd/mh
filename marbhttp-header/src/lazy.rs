//! Real lazy parsing: parse request line + find end of headers only.
//! Headers are parsed on demand by `get_header`; for security decisions use `get_header_checked` or `span::parse_request_secure`.
//!
//! ```
//! use marbhttp_header::lazy::{get_header_checked, parse_head};
//! let raw = b"GET /ping HTTP/1.1\r\nHost: example.com\r\nX-Trace: 42\r\n\r\n";
//! let (head, consumed) = parse_head(raw).unwrap();
//! assert_eq!((consumed, head.path.as_slice(raw)), (raw.len(), b"/ping".as_slice()));
//! assert_eq!(get_header_checked(raw, &head, b"x-trace").unwrap().unwrap().as_slice(raw), b"42");
//! ```
use crate::simd::dispatch_simd;
use crate::span::{parse_request_line, Error, Span};
use crate::{def_items, ensure};

def_items! {
    /// Parsed request line and byte bounds of the raw header block for lazy lookup.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct LazyHead {
        /// Span of the HTTP request method.
        pub method: Span,
        /// Span of the HTTP request target/path.
        pub path: Span,
        /// HTTP/1.x minor version (`0` or `1`).
        pub version: u8,
        /// Byte offset where the raw header block starts.
        pub headers_start: u32,
        /// Byte offset where the terminating blank line starts.
        pub headers_end: u32,
    }
    #[inline(always)] fn swar_zero_mask(x: u64) -> u64 { x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080 }
    #[inline(always)] fn swar_eol_mask(c: u64) -> u64 { swar_zero_mask(c ^ 0x0d0d_0d0d_0d0d_0d0d) | swar_zero_mask(c ^ 0x0a0a_0a0a_0a0a_0a0a) }
    macro_rules! cfg_tier {
        (avx512 $i:item) => { #[cfg(all(target_arch = "x86_64", any(test, all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))] $i };
        (avx2 $i:item) => { #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, target_feature = "avx2", not(target_feature = "sse4.2"))))] $i };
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
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw")] unsafe fn blank_search_avx512(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        use crate::simd::arch::*; let (cr, lf, ptr, mut bp) = (_mm512_set1_epi8(13), _mm512_set1_epi8(10), buf.as_ptr(), hs - 1);
        // SAFETY: `tot >= 64` and `at + 64 <= tot`.
        blank_search_tail_loop!(64, 62, u64, u64::MAX, bp, tot, |at| { let d = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }; (_mm512_cmpeq_epu8_mask(d, cr), _mm512_cmpeq_epu8_mask(d, lf)) });
        None
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] unsafe fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        use crate::simd::arch::*; let (cr, lf, ptr, mut bp) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10), buf.as_ptr(), hs - 1);
        macro_rules! eqm { ($d:expr, $v:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8($d, $v)) as u32 }; }
        while bp + 64 <= tot {
            // SAFETY: `bp + 64 <= tot`.
            let (d0, d1) = (unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) }, unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) });
            let lfm = (eqm!(d0, lf) as u64) | ((eqm!(d1, lf) as u64) << 32);
            if ((lfm << 1) & (lfm | (lfm >> 1))) != 0 {
                let crm = (eqm!(d0, cr) as u64) | ((eqm!(d1, cr) as u64) << 32);
                let blank = (lfm << 1) & (lfm | (crm & (lfm >> 1)));
                if blank != 0 { return Some(bp + blank.trailing_zeros() as usize); }
            }
            bp += 62;
        }
        // SAFETY: `tot >= 32` and `at + 32 <= tot`.
        blank_search_tail_loop!(32, 30, u32, u32::MAX, bp, tot, |at| { let d = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) }; (eqm!(d, cr), eqm!(d, lf)) });
        None
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] unsafe fn blank_search_sse42(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        use crate::simd::arch::*; let (cr, lf, ptr, mut bp) = (_mm_set1_epi8(13), _mm_set1_epi8(10), buf.as_ptr(), hs - 1);
        // SAFETY: `tot >= 16` and `at + 16 <= tot`.
        blank_search_tail_loop!(16, 14, u32, 0xFFFF, bp, tot, |at| { let d = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }; ((_mm_movemask_epi8(_mm_cmpeq_epi8(d, cr)) as u32) & 0xFFFF, (_mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u32) & 0xFFFF) });
        None
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] unsafe fn blank_search_neon(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        use crate::simd::arch::*; let (lf, ptr, mut j) = (vdupq_n_u8(10), buf.as_ptr(), hs);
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
            while j + 8 <= tot { let h = swar_zero_mask(u64::from_le_bytes(buf[j..j + 8].try_into().unwrap()) ^ 0x0a0a_0a0a_0a0a_0a0a); if h != 0 { j += (h.trailing_zeros() as usize) / 8; break; } j += 8; }
            while j < tot && buf[j] != b'\n' { j += 1; }
            j += usize::from(j < tot);
        }
        None
    }
    #[inline(always)] fn finish_head(head: &[u8], method: Span, path: Span, version: u8, hs: usize, end: Option<usize>, over: bool) -> Result<(LazyHead, usize), Error> {
        let e = end.ok_or(if over { Error::Invalid } else { Error::Incomplete })?;
        Ok((LazyHead { method, path, version, headers_start: hs as u32, headers_end: e as u32 }, e + 1 + usize::from(e + 1 < head.len() && head[e] == b'\r')))
    }
    /// Parses the HTTP/1.x request line and locates the terminating blank line without eagerly parsing headers.
    #[inline] pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
        let (over, head) = (buf.len() > crate::simd::MAX_TOTAL, &buf[..buf.len().min(crate::simd::MAX_TOTAL)]);
        let tot = head.len();
        let (method, path, version, hs) = parse_request_line(head, 0).map_err(|e| if matches!(e, Error::Incomplete) && over { Error::Invalid } else { e })?;
        if hs < tot && (head[hs] == b'\n' || (hs + 1 < tot && head[hs] == b'\r' && head[hs + 1] == b'\n')) { return finish_head(head, method, path, version, hs, Some(hs), over); }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `tot >= 64/32/16`; `hs >= 1` from `parse_request_line`.
        dispatch_simd!(tot, avx512: return finish_head(head, method, path, version, hs, unsafe { blank_search_avx512(head, hs, tot) }, over), avx2: return finish_head(head, method, path, version, hs, unsafe { blank_search_avx2(head, hs, tot) }, over), sse42: return finish_head(head, method, path, version, hs, unsafe { blank_search_sse42(head, hs, tot) }, over), neon: return finish_head(head, method, path, version, hs, unsafe { blank_search_neon(head, hs, tot) }, over));
        finish_head(head, method, path, version, hs, blank_search_swar(head, hs), over)
    }
    #[inline(always)] unsafe fn has_folded_tail(ptr: *const u8, mut pos: usize, he: usize) -> bool {
        while pos + 8 <= he {
            // SAFETY: `pos + 8 <= he` and caller guarantees `he <= buf.len()`.
            let mut h = swar_zero_mask(unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le() ^ 0x0a0a_0a0a_0a0a_0a0a);
            while h != 0 {
                let nl = pos + (h.trailing_zeros() as usize) / 8;
                // SAFETY: `nl + 1 < he <= buf.len()`.
                if nl + 1 < he && matches!(unsafe { *ptr.add(nl + 1) }, b' ' | b'\t') { return true; }
                h &= h - 1;
            }
            pos += 8;
        }
        // SAFETY: `p < he` and `p + 1 < he <= buf.len()`.
        (pos..he).any(|p| unsafe { *ptr.add(p) } == b'\n' && p + 1 < he && matches!(unsafe { *ptr.add(p + 1) }, b' ' | b'\t'))
    }
    /// Returns `true` if the raw header block contains an obsolete folded (`obs-fold`) line or invalid bounds.
    pub fn has_folded_line(buf: &[u8], head: &LazyHead) -> bool {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs > he || he > buf.len() { return true; }
        let ptr = buf.as_ptr();
        // SAFETY: `hs < he <= buf.len()` when `hs != he`.
        if hs == he || matches!(unsafe { *ptr.add(hs) }, b' ' | b'\t') { return hs < he; }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - hs >= 64/32/16`.
        dispatch_simd!(he - hs, avx512: return unsafe { has_folded_avx512(ptr, hs, he) }, avx2: return unsafe { has_folded_avx2(ptr, hs, he) }, sse42: return unsafe { has_folded_sse42(ptr, hs, he) }, neon: return unsafe { has_folded_neon(ptr, hs, he) });
        // SAFETY: `hs <= he <= buf.len()`.
        unsafe { has_folded_tail(ptr, hs, he) }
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
        let (len, hp, np) = (name.len(), hay.as_ptr(), name.as_ptr());
        macro_rules! eq_at { ($ty:ty, $forb:ident, $eq:ident, $off:expr) => {{
            // SAFETY: caller ensures `hay.len() >= len` and `$off + size_of::<$ty>() <= len`.
            let (wa, wb) = unsafe { (core::ptr::read_unaligned(hp.add($off) as *const $ty), core::ptr::read_unaligned(np.add($off) as *const $ty)) };
            $eq(wa, wb) && (!CHK || !$forb(wb))
        }}; }
        if len >= 8 { let mut i = 0; while i + 8 <= len { if !eq_at!(u64, has_forbidden_u64, swar_eq_ci_u64, i) { return false; } i += 8; } return i == len || eq_at!(u64, has_forbidden_u64, swar_eq_ci_u64, len - 8); }
        if len >= 4 { return eq_at!(u32, has_forbidden_u32, swar_eq_ci_u32, 0) && (len == 4 || eq_at!(u32, has_forbidden_u32, swar_eq_ci_u32, len - 4)); }
        // SAFETY: `i < len <= hay.len()`.
        (0..len).all(|i| { let (a, b) = unsafe { (*hp.add(i), *np.add(i)) }; (a == b || ((a ^ b) == 0x20 && (a | 0x20).wrapping_sub(b'a') <= 25)) && !(CHK && matches!(b, b':' | b'\r' | b'\n')) })
    }
    #[inline(always)] pub(crate) fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool { name_eq_ci_impl::<false>(hay, name) }
    #[inline(always)] unsafe fn trim_leading_ows(ptr: *const u8, mut vs: usize, he: usize) -> usize {
        // SAFETY: `vs < he <= buf.len()`.
        if vs < he && unsafe { *ptr.add(vs) } == b' ' { vs += 1; }
        // SAFETY: `vs < he <= buf.len()`.
        while vs < he && matches!(unsafe { *ptr.add(vs) }, b' ' | b'\t') { vs += 1; }
        vs
    }
    #[inline(always)] unsafe fn finish_value_span(ptr: *const u8, vs: usize, mut ve: usize) -> Span {
        // SAFETY: `ve > vs` and `ve <= buf.len()`, so `ve - 1` is in bounds.
        while ve > vs && matches!(unsafe { *ptr.add(ve - 1) }, b' ' | b'\t') { ve -= 1; }
        Span { off: vs as u32, len: (ve - vs) as u32 }
    }
    #[inline(always)] unsafe fn find_eol_swar(ptr: *const u8, mut p: usize, he: usize) -> usize {
        while p + 8 <= he {
            // SAFETY: `p + 8 <= he <= buf.len()`.
            let h = swar_eol_mask(unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le());
            if h != 0 { return p + (h.trailing_zeros() as usize) / 8; }
            p += 8;
        }
        while p < he {
            // SAFETY: `p < he <= buf.len()`.
            if matches!(unsafe { *ptr.add(p) }, b'\r' | b'\n') { return p; }
            p += 1;
        }
        he
    }
    macro_rules! define_has_folded {
        ($tier:ident, $tf:meta, $fn:ident, $w:literal, $sh:literal, $ty:ty, $init:stmt, |$ptr:ident, $pos:ident| $load:expr, |$dl:ident| $lfm:expr, |$do:ident| $ows:expr) => {
            cfg_tier!($tier #[$tf] #[inline] unsafe fn $fn($ptr: *const u8, mut $pos: usize, he: usize) -> bool {
                use crate::simd::arch::*; $init let mut prev: $ty = 0;
                while $pos + $w <= he {
                    let d = $load; let $dl = d; let lfm: $ty = $lfm; let $do = d; let ows: $ty = $ows;
                    if (((lfm << 1) | prev) & ows) != 0 { return true; }
                    prev = lfm >> $sh; $pos += $w;
                }
                // SAFETY: `$pos < he <= buf.len()`.
                if prev != 0 && $pos < he && matches!(unsafe { *$ptr.add($pos) }, b' ' | b'\t') { return true; }
                // SAFETY: `$pos <= he <= buf.len()`.
                unsafe { has_folded_tail($ptr, $pos, he) }
            });
        };
    }
    // SAFETY: SIMD loads in `define_has_folded!` are guarded by `pos + width <= he <= buf.len()`.
    define_has_folded!(avx512, target_feature(enable = "avx512f", enable = "avx512bw"), has_folded_avx512, 64, 63, u64, let (lf, sp, tab) = (_mm512_set1_epi8(10), _mm512_set1_epi8(32), _mm512_set1_epi8(9)), |p, i| unsafe { _mm512_loadu_si512(p.add(i) as *const __m512i) }, |d| _mm512_cmpeq_epu8_mask(d, lf), |d| _mm512_cmpeq_epu8_mask(d, sp) | _mm512_cmpeq_epu8_mask(d, tab));
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn has_folded_avx2(ptr: *const u8, mut pos: usize, he: usize) -> bool {
        use crate::simd::arch::*;
        let (lf, sp, tab, mut prev) = (_mm256_set1_epi8(10), _mm256_set1_epi8(32), _mm256_set1_epi8(9), 0u64);
        macro_rules! lfm { ($d:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8($d, lf)) as u32 }; }
        macro_rules! owsm { ($d:expr) => { _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8($d, sp), _mm256_cmpeq_epi8($d, tab))) as u32 }; }
        while pos + 64 <= he {
            // SAFETY: `pos + 64 <= he <= buf.len()`.
            let (d0, d1) = (unsafe { _mm256_loadu_si256(ptr.add(pos) as *const __m256i) }, unsafe { _mm256_loadu_si256(ptr.add(pos + 32) as *const __m256i) });
            let lfm = (lfm!(d0) as u64) | ((lfm!(d1) as u64) << 32);
            let ows = (owsm!(d0) as u64) | ((owsm!(d1) as u64) << 32);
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
        // SAFETY: `pos < he <= buf.len()`.
        if prev != 0 && pos < he && matches!(unsafe { *ptr.add(pos) }, b' ' | b'\t') { return true; }
        // SAFETY: `pos <= he <= buf.len()`.
        unsafe { has_folded_tail(ptr, pos, he) }
    });
    // SAFETY: SIMD loads in `define_has_folded!` are guarded by `pos + width <= he <= buf.len()`.
    define_has_folded!(sse42, target_feature(enable = "sse4.2"), has_folded_sse42, 16, 15, u16, let (lf, sp, tab) = (_mm_set1_epi8(10), _mm_set1_epi8(32), _mm_set1_epi8(9)), |p, i| unsafe { _mm_loadu_si128(p.add(i) as *const __m128i) }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u16, |d| _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, sp), _mm_cmpeq_epi8(d, tab))) as u16);
    // SAFETY: NEON loads are guarded by `pos + 16 <= he <= buf.len()`.
    define_has_folded!(neon, target_feature(enable = "neon"), has_folded_neon, 16, 15, u16, let (bm, lf, sp, tab) = (unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }, vdupq_n_u8(10), vdupq_n_u8(32), vdupq_n_u8(9)), |p, i| unsafe { vld1q_u8(p.add(i)) }, |d| { let v = vceqq_u8(d, lf); if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 } }, |d| unsafe { neon_movemask(vorrq_u8(vceqq_u8(d, sp), vceqq_u8(d, tab)), bm) });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn neon_movemask(v: crate::simd::arch::uint8x16_t, bm: crate::simd::arch::uint8x16_t) -> u16 {
        use crate::simd::arch::*; let m = vandq_u8(v, bm); (vaddv_u8(vget_low_u8(m)) as u16) | ((vaddv_u8(vget_high_u8(m)) as u16) << 8)
    });
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw")] #[inline] unsafe fn find_eol_avx512(ptr: *const u8, mut p: usize, he: usize) -> usize {
        use core::arch::x86_64::*; let (cr, lf) = (_mm512_set1_epi8(13), _mm512_set1_epi8(10));
        while p + 64 <= he {
            // SAFETY: `p + 64 <= he <= buf.len()`.
            let d = unsafe { _mm512_loadu_si512(ptr.add(p) as *const __m512i) };
            let m = _mm512_cmpeq_epu8_mask(d, cr) | _mm512_cmpeq_epu8_mask(d, lf);
            if m != 0 { return p + m.trailing_zeros() as usize; }
            p += 64;
        }
        // SAFETY: `p <= he <= buf.len()`.
        unsafe { find_eol_swar(ptr, p, he) }
    });
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! find_eol_unrolled {
        ($w:literal, $w2:literal, $ptr:expr, $start:expr, $he:expr, |$at:ident| $load:expr, |$v:ident| $mm:expr, |$a:ident, $b:ident| $or:expr) => {{
            let mut p = $start;
            macro_rules! s1 { () => { if p + $w <= $he { let $at = p; let $v = $load; let m = ($mm) as u32; if m != 0 { return p + m.trailing_zeros() as usize; } p += $w; } }; }
            s1!();
            while p + $w2 <= $he {
                let ($at, e0) = (p, { let $at = p; $load }); let e1 = { let $at = $at + $w; $load }; let ($a, $b) = (e0, e1); let $v = $or;
                if ($mm) != 0 { let $v = e0; let m0 = ($mm) as u32; if m0 != 0 { return p + m0.trailing_zeros() as usize; } let $v = e1; return p + $w + (($mm) as u32).trailing_zeros() as usize; }
                p += $w2;
            }
            s1!();
            // SAFETY: `p <= he <= buf.len()`.
            unsafe { find_eol_swar($ptr, p, $he) }
        }};
    }
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn find_eol_avx2(ptr: *const u8, start: usize, he: usize) -> usize {
        use crate::simd::arch::*; let (cr, lf) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10));
        // SAFETY: `at + 32 <= he <= buf.len()`.
        find_eol_unrolled!(32, 64, ptr, start, he, |at| { let d = unsafe { _mm256_loadu_si256(ptr.add(at) as *const __m256i) }; _mm256_or_si256(_mm256_cmpeq_epi8(d, cr), _mm256_cmpeq_epi8(d, lf)) }, |v| _mm256_movemask_epi8(v), |a, b| _mm256_or_si256(a, b))
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] #[inline] unsafe fn find_eol_sse42(ptr: *const u8, start: usize, he: usize) -> usize {
        use crate::simd::arch::*; let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
        // SAFETY: `at + 16 <= he <= buf.len()`.
        find_eol_unrolled!(16, 32, ptr, start, he, |at| { let d = unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }; _mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf)) }, |v| _mm_movemask_epi8(v), |a, b| _mm_or_si128(a, b))
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn find_eol_neon(ptr: *const u8, mut p: usize, he: usize) -> usize {
        use core::arch::aarch64::*; let (cr, lf) = (vdupq_n_u8(13), vdupq_n_u8(10));
        while p + 16 <= he {
            // SAFETY: `p + 16 <= he <= buf.len()`.
            let d = unsafe { vld1q_u8(ptr.add(p)) };
            if vmaxvq_u8(vorrq_u8(vceqq_u8(d, cr), vceqq_u8(d, lf))) != 0 { break; }
            p += 16;
        }
        // SAFETY: `p <= he <= buf.len()`.
        unsafe { find_eol_swar(ptr, p, he) }
    });
    #[cold] #[inline(never)] unsafe fn find_eol_simd(ptr: *const u8, start: usize, he: usize) -> usize {
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - start >= 64/32/16`.
        dispatch_simd!(he - start, avx512: return unsafe { find_eol_avx512(ptr, start, he) }, avx2: return unsafe { find_eol_avx2(ptr, start, he) }, sse42: return unsafe { find_eol_sse42(ptr, start, he) }, neon: return unsafe { find_eol_neon(ptr, start, he) });
        // SAFETY: `start <= he <= buf.len()`.
        unsafe { find_eol_swar(ptr, start, he) }
    }
    #[inline(always)] pub(crate) fn fold_byte(b: u8) -> (u8, u8) { if b.is_ascii_alphabetic() { (0x20, b | 0x20) } else { (0, b) } }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! check_candidates {
        ($ptr:expr, $base:expr, $cand:expr, $nlen:expr, $he:expr, $name:expr, $lf:expr, $lt:expr, |$vs:ident| $on:expr) => {{
            let mut c = $cand;
            while c != 0 {
                let pos = $base + c.trailing_zeros() as usize; c &= c - 1;
                // SAFETY: `pos + nlen < he <= buf.len()`, so `pos..pos + nlen + 1` is in bounds.
                if pos + $nlen < $he && unsafe { *$ptr.add(pos + $nlen) } == b':' && (unsafe { *$ptr.add(pos + $nlen - 1) } | $lf) == $lt && ($nlen <= 2 || name_eq_ci_unchecked(unsafe { core::slice::from_raw_parts($ptr.add(pos), $nlen) }, $name)) {
                    let $vs = pos + $nlen + 1; $on;
                }
            }
        }};
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! get_header_tail_check {
        ($w:literal, $ty:ty, $ptr:expr, $bp:expr, $hs:expr, $he:expr, $tot:expr, |$at:ident| $load:expr, |$df:ident| $fm:expr, |$de:ident| $eolm:expr, |$base:ident, $cand:ident| $on:expr) => {
            if $bp < $he {
                let (abp, vm) = if $bp + $w <= $tot { ($bp, ((1 as $ty) << ($he - $bp)) - 1) } else {
                    let (abp, sb, eb) = ($tot - $w, $bp - ($tot - $w) + ($bp == $hs) as usize, $he - ($tot - $w));
                    if sb >= eb { return None; }
                    (abp, (if eb >= $w { <$ty>::MAX } else { ((1 as $ty) << eb) - 1 }) & !(((1 as $ty) << sb) - 1))
                };
                let $at = abp; let d = $load; let $df = d; let fm: $ty = ($fm) & vm;
                if fm != 0 {
                    let $de = d;
                    // SAFETY: `abp > hs` guarantees `abp - 1` is in bounds of `buf`.
                    let pe: $ty = if abp > $hs { matches!(unsafe { *$ptr.add(abp - 1) }, b'\n' | b'\r') as $ty } else { 0 };
                    let $cand = (($eolm << 1) | pe) & fm;
                    if $cand != 0 { let $base = abp; $on; }
                }
            }
        };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! get_header_simd_body {
        ($w:literal, $ty:ty, $buf:expr, $hs:expr, $he:expr, $name:expr, $feol:ident, |$fm0:ident, $t0:ident, $ptr:ident| ($fv:ident, $tv:ident) = $setup:expr, |$at:ident| $load:expr, |$dm:ident| $mfm:expr, |$dt:ident| $tfm:expr, |$de:ident| $eolm:expr) => {{
            let (tot, $ptr, nlen, (($fm0, $t0), (lf0, lt0))) = ($buf.len(), $buf.as_ptr(), $name.len(), (fold_byte($name[0]), fold_byte($name[$name.len() - 1])));
            let (($fv, $tv), mut bp) = ($setup, $hs);
            // SAFETY: `v0 <= he <= buf.len()` and caller enabled the SIMD feature for `$feol`.
            macro_rules! chk { ($b:expr, $c:expr) => { check_candidates!($ptr, $b, $c, nlen, $he, $name, lf0, lt0, |v0| { let vs = unsafe { trim_leading_ows($ptr, v0, $he) }; return Some(unsafe { finish_value_span($ptr, vs, $feol($ptr, vs, $he)) }); }); }; }
            while bp + $w <= $he {
                let $at = bp; let d = $load; let $dm = d; let fm: $ty = $mfm;
                if fm != 0 {
                    let $de = d;
                    // SAFETY: `bp > hs` guarantees `bp - 1` is in bounds of `buf`.
                    let pe: $ty = if bp > $hs { matches!(unsafe { *$ptr.add(bp - 1) }, b'\n' | b'\r') as $ty } else { 0 };
                    let cand = (($eolm << 1) | pe) & fm;
                    if cand != 0 { chk!(bp, cand); }
                }
                bp += $w;
            }
            get_header_tail_check!($w, $ty, $ptr, bp, $hs, $he, tot, |$at| $load, |$dt| $tfm, |$de| $eolm, |b, c| chk!(b, c)); None
        }};
    }
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw")] #[inline] unsafe fn get_header_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        use core::arch::x86_64::*; let (cr, lf) = (_mm512_set1_epi8(13), _mm512_set1_epi8(10));
        // SAFETY: `at + 64 <= buf.len()` in both main loop and tail check.
        get_header_simd_body!(64, u64, buf, hs, he, name, find_eol_avx512, |fm0, t0, ptr| (fv, tv) = (_mm512_set1_epi8(fm0 as i8), _mm512_set1_epi8(t0 as i8)), |at| unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }, |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(d, lf) | _mm512_cmpeq_epu8_mask(d, cr))
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn get_header_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        use crate::simd::arch::*; let (tot, ptr, nlen) = (buf.len(), buf.as_ptr(), name.len());
        // SAFETY: `get_header_slow` rejects empty `name`, so `nlen >= 1`.
        let ((fm0, t0), (lf0, lt0)) = (fold_byte(unsafe { *name.get_unchecked(0) }), fold_byte(unsafe { *name.get_unchecked(nlen - 1) }));
        let (cr, lf, fv, tv) = (_mm256_set1_epi8(13), _mm256_set1_epi8(10), _mm256_set1_epi8(fm0 as i8), _mm256_set1_epi8(t0 as i8));
        macro_rules! eolm { ($d:expr) => { _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8($d, lf), _mm256_cmpeq_epi8($d, cr))) as u32 }; }
        macro_rules! foldm { ($d:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256($d, fv), tv)) as u32 }; }
        let v0 = 'hit: {
            macro_rules! chk { ($b:expr, $c:expr) => { check_candidates!(ptr, $b, $c, nlen, he, name, lf0, lt0, |v| break 'hit v); }; }
            let (mut bp, mut prev_eol) = (hs, 0u64);
            while bp + 64 <= he {
                // SAFETY: `bp + 64 <= he <= buf.len()`.
                let (d0, d1) = (unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) }, unsafe { _mm256_loadu_si256(ptr.add(bp + 32) as *const __m256i) });
                let fm = (foldm!(d0) as u64) | ((foldm!(d1) as u64) << 32);
                let (em0, em1) = (eolm!(d0), eolm!(d1));
                let em = (em0 as u64) | ((em1 as u64) << 32);
                let cand = ((em << 1) | prev_eol) & fm;
                if cand != 0 { chk!(bp, cand); }
                prev_eol = (em1 >> 31) as u64;
                bp += 64;
            }
            if bp + 32 <= he {
                // SAFETY: `bp + 32 <= he <= buf.len()`.
                let d = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                let (fm, em) = (foldm!(d), eolm!(d));
                let cand = ((em << 1) | (prev_eol as u32)) & fm;
                if cand != 0 { chk!(bp, cand); }
                prev_eol = (em >> 31) as u64;
                bp += 32;
            }
            if bp < he {
                let (abp, vm) = if bp + 32 <= tot { (bp, (1u32 << (he - bp)) - 1) } else {
                    let (abp, sb, eb) = (tot - 32, bp - (tot - 32) + usize::from(bp == hs), he - (tot - 32));
                    if sb >= eb { return None; }
                    (abp, (if eb >= 32 { u32::MAX } else { (1u32 << eb) - 1 }) & !((1u32 << sb) - 1))
                };
                // SAFETY: `abp + 32 <= tot == buf.len()`.
                let d = unsafe { _mm256_loadu_si256(ptr.add(abp) as *const __m256i) };
                let fm = foldm!(d) & vm;
                if fm != 0 {
                    let cand = ((eolm!(d) << 1) | (prev_eol as u32)) & fm;
                    if cand != 0 { chk!(abp, cand); }
                }
            }
            return None;
        };
        // SAFETY: `v0 <= he <= buf.len()` and AVX2 is enabled on this function.
        let vs = unsafe { trim_leading_ows(ptr, v0, he) };
        Some(unsafe { finish_value_span(ptr, vs, find_eol_avx2(ptr, vs, he)) })
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] #[inline] unsafe fn get_header_sse42(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        use crate::simd::arch::*; let (cr, lf) = (_mm_set1_epi8(13), _mm_set1_epi8(10));
        // SAFETY: `at + 16 <= buf.len()` in both main loop and tail check.
        get_header_simd_body!(16, u16, buf, hs, he, name, find_eol_sse42, |fm0, t0, ptr| (fv, tv) = (_mm_set1_epi8(fm0 as i8), _mm_set1_epi8(t0 as i8)), |at| unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, lf), _mm_cmpeq_epi8(d, cr))) as u16)
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn get_header_neon(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        use core::arch::aarch64::*;
        // SAFETY: static 16-byte bitmask array; loads in `get_header_simd_body!` are guarded by `at + 16 <= buf.len()`.
        let (bm, cr, lf) = (unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }, vdupq_n_u8(13), vdupq_n_u8(10));
        get_header_simd_body!(16, u16, buf, hs, he, name, find_eol_neon, |fm0, t0, ptr| (fv, tv) = (vdupq_n_u8(fm0), vdupq_n_u8(t0)), |at| unsafe { vld1q_u8(ptr.add(at)) }, |d| { let v = vceqq_u8(vorrq_u8(d, fv), tv); if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 } }, |d| unsafe { neon_movemask(vceqq_u8(vorrq_u8(d, fv), tv), bm) }, |d| unsafe { neon_movemask(vorrq_u8(vceqq_u8(d, lf), vceqq_u8(d, cr)), bm) })
    });
    #[inline(never)] fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        let (ptr, nlen, mut pos) = (buf.as_ptr(), name.len(), hs);
        while pos < he {
            // SAFETY: `pos < he <= buf.len()`.
            let le = unsafe { find_eol_swar(ptr, pos, he) };
            if pos + nlen < le && buf[pos + nlen] == b':' && !buf[pos..pos + nlen].contains(&b':') && buf[pos..pos + nlen].eq_ignore_ascii_case(name) {
                // SAFETY: `pos + nlen + 1 <= le <= he <= buf.len()`.
                let vs = unsafe { trim_leading_ows(ptr, pos + nlen + 1, le) }; return Some(unsafe { finish_value_span(ptr, vs, le) });
            }
            if le >= he { break; } pos = le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n');
        }
        None
    }
    #[inline(always)] fn first_line_match_fast(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        let (nlen, ptr) = (name.len(), buf.as_ptr());
        // SAFETY: `hs + nlen < he <= buf.len()`, so `hs..hs + nlen + 1` is in bounds.
        if hs + nlen >= he || unsafe { *ptr.add(hs + nlen) } != b':' || !name_eq_ci_impl::<true>(unsafe { core::slice::from_raw_parts(ptr.add(hs), nlen) }, name) { return None; }
        // SAFETY: `hs + nlen + 1 <= he <= buf.len()`.
        let vs = unsafe { trim_leading_ows(ptr, hs + nlen + 1, he) };
        let swar_end = he.min(vs + 32);
        // SAFETY: `vs <= swar_end <= he <= buf.len()`.
        let mut le = unsafe { find_eol_swar(ptr, vs, swar_end) };
        // SAFETY: `le <= he <= buf.len()`.
        if le == swar_end && swar_end < he { le = unsafe { find_eol_simd(ptr, le, he) }; }
        // SAFETY: `vs <= le <= he <= buf.len()`.
        Some(unsafe { finish_value_span(ptr, vs, le) })
    }
    /// Finds the first header matching `name` (ASCII case-insensitive) without validating other headers.
    #[inline(always)] pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs >= he || he > buf.len() { return None; }
        first_line_match_fast(buf, hs, he, name).or_else(|| get_header_slow(buf, hs, he, name))
    }
    /// Validates every header in the block with SIMD/SWAR syntax checks and returns the first match for `name`.
    pub fn get_header_checked(buf: &[u8], head: &LazyHead, name: &[u8]) -> Result<Option<Span>, Error> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        ensure!(hs <= he && he <= buf.len(), Error::Invalid);
        if hs == he { return Ok(None); }
        let sl = &buf[..he];
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `he - hs >= 64/32/16` (so `sl.len() >= 64/32/16`).
        dispatch_simd!(he - hs, avx512: return unsafe { crate::simd::checked_lookup_avx512(sl, hs, name) }, avx2: return unsafe { crate::simd::checked_lookup_avx2(sl, hs, name) }, sse42: return unsafe { crate::simd::checked_lookup_sse42(sl, hs, name) }, neon: return unsafe { crate::simd::checked_lookup_neon(sl, hs, name) });
        let (nlen, mut pos, mut found, ptr) = (name.len(), hs, None, sl.as_ptr());
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            let crate::simd::SwarNameScan::Colon(cp) = crate::simd::swar_name_scan(sl, pos) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            let crate::simd::SwarValueScan::Eol(le, cr) = crate::simd::swar_value_scan(sl, cp + 1) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            if found.is_none() && cp - pos == nlen && name_eq_ci_unchecked(&sl[pos..cp], name) {
                // SAFETY: `cp + 1 <= le <= he == sl.len()`.
                let vs = unsafe { trim_leading_ows(ptr, cp + 1, le) }; found = Some(unsafe { finish_value_span(ptr, vs, le) });
            }
            pos = le + 1 + usize::from(cr);
        }
        Ok(found)
    }
    #[inline(never)] fn get_header_slow(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
        if name.is_empty() { return get_header_swar(buf, hs, he, name); }
        if name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n')) { return None; }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `buf.len() >= 64/32/16`; `name` is non-empty.
        dispatch_simd!(buf.len(), avx512: return unsafe { get_header_avx512(buf, hs, he, name) }, avx2: return unsafe { get_header_avx2(buf, hs, he, name) }, sse42: return unsafe { get_header_sse42(buf, hs, he, name) }, neon: return unsafe { get_header_neon(buf, hs, he, name) });
        get_header_swar(buf, hs, he, name)
    }
}

#[cfg(test)]
mod lazy_tests {
    use super::*;
    crate::def_items! {
        macro_rules! assert_tiers {
            ($b:expr, $exp:expr, $s:expr, $a2:expr, $a5:expr, $n:expr) => {{
                let (l, e) = ($b.len(), &$exp);
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] { if crate::simd::has_sse42() && l >= 16 { assert_eq!($s, *e); } if crate::simd::has_avx2() && l >= 32 { assert_eq!($a2, *e); } }
                #[cfg(target_arch = "x86_64")] if crate::simd::has_avx512() && l >= 64 { assert_eq!($a5, *e); }
                #[cfg(target_arch = "aarch64")] if l >= 16 { assert_eq!($n, *e); }
            }};
        }
        fn pad(pre: &[u8], n: usize, f: u8, suf: &[u8]) -> Vec<u8> { let mut b = pre.to_vec(); b.resize(b.len() + n, f); b.extend_from_slice(suf); b }
        fn head_at(he: usize) -> LazyHead { LazyHead { headers_start: 16, headers_end: he as u32, ..Default::default() } }
        fn scalar_blank(b: &[u8], mut j: usize) -> Option<usize> {
            while j < b.len() { if (b[j] == b'\r' && b.get(j + 1) == Some(&b'\n')) || b[j] == b'\n' { return Some(j); } j += b[j..].iter().position(|&c| c == b'\n').map_or(b.len() - j, |k| k + 1); } None
        }
        fn chk_get(b: &[u8], h: &LazyHead, n: &[u8]) {
            let (hs, he) = (h.headers_start as usize, h.headers_end as usize);
            let exp = if hs < he && he <= b.len() { get_header_swar(b, hs, he, n) } else { None };
            assert_eq!(get_header(b, h, n), exp);
            if hs < he && he <= b.len() && !n.is_empty() && !n.iter().any(|&c| matches!(c, b':' | b'\r' | b'\n')) {
                let f = || first_line_match_fast(b, hs, he, n);
                // SAFETY: `assert_tiers!` checks CPU feature availability and minimum buffer length.
                assert_tiers!(b, exp, f().or_else(|| unsafe { get_header_sse42(b, hs, he, n) }), f().or_else(|| unsafe { get_header_avx2(b, hs, he, n) }), f().or_else(|| unsafe { get_header_avx512(b, hs, he, n) }), f().or_else(|| unsafe { get_header_neon(b, hs, he, n) }));
            }
        }
        #[test] fn lazy_simd_tiers_and_swar_parity() {
            for tail in [&b"\r\n\r\nBODY"[..], b"\n\nBODY", b"\r\n\nBODY", b"\n\r\nBODY"] {
                for p in 0..=140 {
                    let b = pad(b"GET /x HTTP/1.1\r\nX: ", p, b'a', tail); let exp = scalar_blank(&b, 17); assert_eq!(blank_search_swar(&b, 17), exp);
                    // SAFETY: `assert_tiers!` checks CPU feature availability and minimum buffer length.
                    assert_tiers!(b, exp, unsafe { blank_search_sse42(&b, 17, b.len()) }, unsafe { blank_search_avx2(&b, 17, b.len()) }, unsafe { blank_search_avx512(&b, 17, b.len()) }, unsafe { blank_search_neon(&b, 17, b.len()) });
                }
            }
            for a in 0u8..=255 { for b in 0u8..=255 {
                let e = [a].eq_ignore_ascii_case(&[b]);
                let (w8, w4) = ((u64::from_le_bytes([a, b'x', b'x', b'x', b'x', b'x', b'x', a]), u64::from_le_bytes([b, b'X', b'x', b'X', b'x', b'X', b'x', b])), (u32::from_le_bytes([a, b'z', b'A', a]), u32::from_le_bytes([b, b'Z', b'a', b])));
                assert_eq!((swar_eq_ci_u64(w8.0, w8.1), swar_eq_ci_u32(w4.0, w4.1), name_eq_ci_unchecked(&[a], &[b])), (e, e, e));
            } }
            for len in 1..=20 {
                let (lo, hi) = (&b"abcdefghijklmnopqrst"[..len], &b"ABCDEFGHIJKLMNOPQRST"[..len]);
                assert!(name_eq_ci_unchecked(lo, hi) && name_eq_ci_impl::<true>(lo, hi));
                for &fb in b":\r\n" { let mut bad = lo.to_vec(); bad[len / 2] = fb; assert!(!name_eq_ci_impl::<true>(&bad, &bad)); }
            }
            for term in [&b"\r\n"[..], b"\n", b"\r"] { for p in [0usize, 15, 16, 31, 32, 63, 64, 127, 128, 160] {
                let mut b = pad(b"GET / HTTP/1.1\r\nHost: ", p, b'a', term);
                for l in [&b"X-Target:  first-val \t "[..], b"x-target: second", b"-Dash: d", b"Z: 1"] { b.extend_from_slice(l); b.extend_from_slice(term); }
                let h = head_at(b.len()); b.extend_from_slice(b"\r\n");
                for q in "Host|host|X-Target|x-target|-Dash|Z|z|Missing||X:bad".split('|') { let qb = q.as_bytes(); chk_get(&b, &h, qb); if term != b"\r" { assert_eq!(get_header_checked(&b, &h, qb), Ok(get_header_swar(&b, 16, h.headers_end as usize, qb))); } }
            } }
            for vl in [4095usize, 4096, 4128, 4160] {
                let mut b = [pad(b"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", 128, b'z', b"\r\n"), pad(b"X-Big: \t ", vl, b'b', b"  \r\nX-End: ok\r\n")].concat();
                let h = head_at(b.len()); b.extend_from_slice(b"\r\n");
                for q in "X-Big|Cookie|X-End|Z-Missing".split('|') { chk_get(&b, &h, q.as_bytes()); }
            }
            for p in [0usize, 15, 16, 31, 32, 63, 64, 128, 160] {
                for (suf, fold) in [(&b"\r\nX: 1\r\n\r\n"[..], false), (b"\r\n cont\r\n\r\n", true), (b"\r\n\tcont\r\n\r\n", true), (b"\r nofold\r\n\r\n", false)] {
                    let f = pad(b"GET / HTTP/1.1\r\nHost: ", p, b'a', suf); let hd = parse_head(&f).unwrap().0; let (hs, he) = (hd.headers_start as usize, hd.headers_end as usize);
                    // SAFETY: `assert_tiers!` checks CPU feature availability and minimum buffer length.
                    assert_tiers!(f, fold, unsafe { has_folded_sse42(f.as_ptr(), hs, he) }, unsafe { has_folded_avx2(f.as_ptr(), hs, he) }, unsafe { has_folded_avx512(f.as_ptr(), hs, he) }, unsafe { has_folded_neon(f.as_ptr(), hs, he) });
                    let (sl, ce) = (&f[..he], get_header_checked(&f, &hd, b"Host"));
                    // SAFETY: `assert_tiers!` checks CPU feature availability and minimum buffer length.
                    assert_tiers!(sl, ce, unsafe { crate::simd::checked_lookup_sse42(sl, hs, b"Host") }, unsafe { crate::simd::checked_lookup_avx2(sl, hs, b"Host") }, unsafe { crate::simd::checked_lookup_avx512(sl, hs, b"Host") }, unsafe { crate::simd::checked_lookup_neon(sl, hs, b"Host") });
                }
            }
            let s = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: c=1";
            for h in [head_at(s.len()), head_at(16), LazyHead { headers_start: 20, headers_end: 16, ..Default::default() }, head_at(999)] { chk_get(s, &h, b"Host"); }
        }
    }
}
