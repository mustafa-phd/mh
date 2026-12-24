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
use crate::span::{parse_request_line, Error, Header, Span};
use crate::{def_items, ensure};
use marbhttp_header_secure::_swar::word_has_mask;
use marbhttp_header_secure::{classify_known_header, uri, HeaderIndex, IndexedHeaderValuesIter, KnownHeader, SecureError};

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
        use crate::simd::arch::*; let (cr, lf, ptr, mut bp) = (_mm512_set1_epi8(13), _mm512_set1_epi8(10), buf.as_ptr(), hs - 1);
        // SAFETY: `tot >= 64` and `at + 64 <= tot`.
        blank_search_tail_loop!(64, 62, u64, u64::MAX, bp, tot, |at| { let d = unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }; (_mm512_cmpeq_epu8_mask(d, cr), _mm512_cmpeq_epu8_mask(d, lf)) });
        None
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn blank_search_avx2(buf: &[u8], hs: usize, tot: usize) -> Option<usize> {
        use crate::simd::arch::*;
        let (lf, v14, ptr, mut bp) = (_mm256_set1_epi8(10), _mm256_set1_epi8(14), buf.as_ptr(), hs);
        // SAFETY: callers guarantee `o - 1` and `o + 32 <= tot <= buf.len()`.
        macro_rules! ld { ($o:expr) => { unsafe { _mm256_loadu_si256(ptr.add($o) as *const __m256i) } }; }
        macro_rules! hit32 { ($o:expr) => { _mm256_and_si256(_mm256_cmpeq_epi8(ld!($o - 1), lf), _mm256_cmpgt_epi8(v14, ld!($o))) }; }
        macro_rules! chk { ($base:expr, $m:expr) => {{
            let mut m = $m;
            while m != 0 {
                let at = $base + m.trailing_zeros() as usize;
                // SAFETY: `at >= hs >= 1` and `at < tot <= buf.len()`.
                let b = unsafe { *ptr.add(at) };
                if b == b'\n' || (b == b'\r' && at + 1 < tot && unsafe { *ptr.add(at + 1) } == b'\n') { return Some(at); }
                m &= m - 1;
            }
        }}; }
        while bp + 128 <= tot {
            // SAFETY: `bp >= 1` and `bp + 128 <= tot`.
            let (h0, h1, h2, h3) = (hit32!(bp), hit32!(bp + 32), hit32!(bp + 64), hit32!(bp + 96));
            let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
            if _mm256_testz_si256(any, any) == 0 {
                let m01 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                if m01 != 0 { chk!(bp, m01); }
                let m23 = (_mm256_movemask_epi8(h2) as u32 as u64) | ((_mm256_movemask_epi8(h3) as u32 as u64) << 32);
                if m23 != 0 { chk!(bp + 64, m23); }
            }
            bp += 128;
        }
        while bp + 64 <= tot {
            // SAFETY: `bp >= 1` and `bp + 64 <= tot`.
            let (h0, h1) = (hit32!(bp), hit32!(bp + 32));
            let any = _mm256_or_si256(h0, h1);
            if _mm256_testz_si256(any, any) == 0 {
                chk!(bp, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32));
            }
            bp += 64;
        }
        if bp + 32 <= tot {
            // SAFETY: `bp >= 1` and `bp + 32 <= tot`.
            let h = hit32!(bp);
            if _mm256_testz_si256(h, h) == 0 { chk!(bp, _mm256_movemask_epi8(h) as u32); }
            bp += 32;
        }
        if bp < tot {
            if tot >= 33 {
                let (at, skip) = (tot - 32, bp - (tot - 32));
                // SAFETY: `tot >= 33` implies `at >= 1` and `at + 32 == tot`.
                let h = hit32!(at);
                if _mm256_testz_si256(h, h) == 0 { chk!(at, (_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1)); }
            } else {
                while bp < tot {
                    // SAFETY: `1 <= bp < tot`.
                    if unsafe { *ptr.add(bp - 1) } == b'\n' {
                        let b = unsafe { *ptr.add(bp) };
                        if b == b'\n' || (b == b'\r' && bp + 1 < tot && unsafe { *ptr.add(bp + 1) } == b'\n') { return Some(bp); }
                    }
                    bp += 1;
                }
            }
        }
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
            while j + 8 <= tot { let h = word_has_mask(u64::from_le_bytes(buf[j..j + 8].try_into().unwrap()), b'\n'); if h != 0 { j += (h.trailing_zeros() as usize) / 8; break; } j += 8; }
            while j < tot && buf[j] != b'\n' { j += 1; }
            j += usize::from(j < tot);
        }
        None
    }
    #[cold] #[inline(never)] fn parse_head_err(e: Error, over: bool) -> Error {
        if matches!(e, Error::Incomplete) && over { Error::Invalid } else { e }
    }
    #[inline(always)] fn find_blank_line(head: &[u8], hs: usize) -> Option<usize> {
        let tot = head.len();
        dispatch_simd!(tot,
            avx512: {
                // SAFETY: `dispatch_simd!` verified AVX-512 support and `tot >= 64`; `hs >= 1`.
                return unsafe { blank_search_avx512(head, hs, tot) };
            },
            avx2: {
                // SAFETY: `dispatch_simd!` verified AVX2 support and `tot >= 32`; `hs >= 1`.
                return unsafe { blank_search_avx2(head, hs, tot) };
            },
            sse42: {
                // SAFETY: `dispatch_simd!` verified SSE4.2 support and `tot >= 16`; `hs >= 1`.
                return unsafe { blank_search_sse42(head, hs, tot) };
            },
            neon: {
                // SAFETY: `dispatch_simd!` verified aarch64 NEON and `tot >= 16`; `hs >= 1`.
                return unsafe { blank_search_neon(head, hs, tot) };
            }
        );
        blank_search_swar(head, hs)
    }
    #[inline(always)] fn finish_head(head: &[u8], full_len: usize, method: Span, path: Span, ver_hs: u64, end: Option<usize>) -> Result<(LazyHead, usize), Error> {
        let Some(e) = end else { return Err(parse_head_err(Error::Incomplete, full_len > crate::simd::MAX_TOTAL)); };
        // SAFETY: every `blank_search_*` and the empty-header check guarantee `e < head.len()`.
        let consumed = e + 1 + usize::from(e + 1 < head.len() && unsafe { *head.get_unchecked(e) } == b'\r');
        Ok((LazyHead { method, path, version: (ver_hs >> 32) as u8, headers_start: ver_hs as u32, headers_end: e as u32 }, consumed))
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))]
    #[inline(always)] unsafe fn parse_head_avx2(head: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
        use crate::simd::arch::*;
        let (ms, ps, _) = crate::span::request_line_prefix_meta::<false>(head, 0)?;
        let (tot, ptr, mut q) = (head.len(), head.as_ptr(), ps);
        let pe = if q + 32 <= tot {
            // SAFETY: AVX2 is enabled at compile time via `#[cfg(target_feature = "avx2")]`.
            let (v_off, v_lim) = unsafe { (_mm256_set1_epi8(0x5f), _mm256_set1_epi8(-35i8)) };
            loop {
                // SAFETY: `q + 32 <= tot` and AVX2 is enabled at compile time.
                let s = unsafe { _mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_add_epi8(_mm256_loadu_si256(ptr.add(q) as *const __m256i), v_off), v_lim)) } as u32;
                if s != 0 {
                    let at = q + s.trailing_zeros() as usize;
                    // SAFETY: `at < q + 32 <= tot`.
                    if at > ps && unsafe { *ptr.add(at) } == b' ' { break at; }
                    return Err(Error::Invalid);
                }
                q += 32;
                if q + 32 > tot {
                    match crate::span::path_scan(head, q) { crate::span::PathScan::Space(p) if p > ps => break p, crate::span::PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) }
                }
            }
        } else {
            match crate::span::path_scan(head, q) { crate::span::PathScan::Space(p) if p > ps => p, crate::span::PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) }
        };
        let (ver, hs, _) = crate::span::version_and_crlf_meta(head, pe + 1)?;
        Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, ver, hs))
    }
    /// Parses the HTTP/1.x request line and locates the terminating blank line without eagerly parsing headers.
    #[inline(always)] pub fn parse_head(buf: &[u8]) -> Result<(LazyHead, usize), Error> {
        let tot = buf.len().min(crate::simd::MAX_TOTAL);
        let head = &buf[..tot];
        #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2"))]
        let line = if tot >= 64 {
            // SAFETY: compile-time AVX2 target feature enabled.
            unsafe { parse_head_avx2(head) }
        } else { parse_request_line(head, 0) };
        #[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "avx2", target_feature = "bmi1", target_feature = "bmi2")))]
        let line = parse_request_line(head, 0);
        let (method, path, version, hs) = match line { Ok(v) => v, Err(e) => return Err(parse_head_err(e, buf.len() > crate::simd::MAX_TOTAL)) };
        let ver_hs = (hs as u64) | ((version as u64) << 32);
        // SAFETY: `hs < tot` checked before unchecked indexing.
        let end = if hs < tot && (unsafe { *head.get_unchecked(hs) } == b'\n' || (hs + 1 < tot && unsafe { *head.get_unchecked(hs) } == b'\r' && unsafe { *head.get_unchecked(hs + 1) } == b'\n')) {
            Some(hs)
        } else { find_blank_line(head, hs) };
        finish_head(head, buf.len(), method, path, ver_hs, end)
    }
    #[inline(always)] unsafe fn has_folded_tail(ptr: *const u8, mut pos: usize, he: usize) -> bool {
        while pos + 8 <= he {
            // SAFETY: `pos + 8 <= he` and caller guarantees `he <= buf.len()`.
            let mut h = word_has_mask(unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le(), b'\n');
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
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    #[cold] #[inline(never)] fn name_eq_ci_cold(hay: &[u8], name: &[u8]) -> bool { name_eq_ci_impl::<false>(hay, name) }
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
    // SAFETY: AVX-512 loads are guarded by `i + 64 <= he <= buf.len()`.
    define_has_folded!(avx512, target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl"), has_folded_avx512, 64, 63, u64, let (lf, sp, tab) = (_mm512_set1_epi8(10), _mm512_set1_epi8(32), _mm512_set1_epi8(9)), |p, i| unsafe { _mm512_loadu_si512(p.add(i) as *const __m512i) }, |d| _mm512_cmpeq_epu8_mask(d, lf), |d| _mm512_cmpeq_epu8_mask(d, sp) | _mm512_cmpeq_epu8_mask(d, tab));
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn has_folded_avx2(ptr: *const u8, mut pos: usize, he: usize) -> bool {
        use crate::simd::arch::*;
        let (lf, sp, tab, mut prev) = (_mm256_set1_epi8(10), _mm256_set1_epi8(32), _mm256_set1_epi8(9), 0u64);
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
        // SAFETY: `pos < he <= buf.len()` when `pos < he`.
        (prev != 0 && pos < he && matches!(unsafe { *ptr.add(pos) }, b' ' | b'\t')) || unsafe { has_folded_tail(ptr, pos, he) }
    });
    // SAFETY: SSE4.2 loads are guarded by `i + 16 <= he <= buf.len()`.
    define_has_folded!(sse42, target_feature(enable = "sse4.2"), has_folded_sse42, 16, 15, u16, let (lf, sp, tab) = (_mm_set1_epi8(10), _mm_set1_epi8(32), _mm_set1_epi8(9)), |p, i| unsafe { _mm_loadu_si128(p.add(i) as *const __m128i) }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u16, |d| _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, sp), _mm_cmpeq_epi8(d, tab))) as u16);
    // SAFETY: NEON loads are guarded by `pos + 16 <= he <= buf.len()`.
    define_has_folded!(neon, target_feature(enable = "neon"), has_folded_neon, 16, 15, u16, let (bm, lf, sp, tab) = (unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }, vdupq_n_u8(10), vdupq_n_u8(32), vdupq_n_u8(9)), |p, i| unsafe { vld1q_u8(p.add(i)) }, |d| { let v = vceqq_u8(d, lf); if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 } }, |d| unsafe { neon_movemask(vorrq_u8(vceqq_u8(d, sp), vceqq_u8(d, tab)), bm) });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn neon_movemask(v: crate::simd::arch::uint8x16_t, bm: crate::simd::arch::uint8x16_t) -> u16 {
        use crate::simd::arch::*; let m = vandq_u8(v, bm); (vaddv_u8(vget_low_u8(m)) as u16) | ((vaddv_u8(vget_high_u8(m)) as u16) << 8)
    });
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] unsafe fn find_eol_avx512(ptr: *const u8, mut p: usize, he: usize) -> usize {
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
                if pos + $nlen < $he && unsafe { *$ptr.add(pos + $nlen) } == b':' && (unsafe { *$ptr.add(pos + $nlen - 1) } | $lf) == $lt && ($nlen <= 2 || name_eq_ci_cold(unsafe { core::slice::from_raw_parts($ptr.add(pos), $nlen) }, $name)) {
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
                    let pe: $ty = if abp > $hs { (unsafe { *$ptr.add(abp - 1) } == b'\n') as $ty } else { 0 };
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
            macro_rules! chk {
                ($b:expr, $c:expr) => {
                    check_candidates!($ptr, $b, $c, nlen, $he, $name, lf0, lt0, |v0| {
                        // SAFETY: `v0 <= he <= buf.len()` and caller enabled the SIMD feature for `$feol`.
                        let (span, le) = unsafe {
                            let vs = trim_leading_ows($ptr, v0, $he);
                            let le = $feol($ptr, vs, $he);
                            (finish_value_span($ptr, vs, le), le)
                        };
                        return Some((span, le));
                    });
                };
            }
            while bp + $w <= $he {
                let $at = bp; let d = $load; let $dm = d; let fm: $ty = $mfm;
                if fm != 0 {
                    let $de = d;
                    // SAFETY: `bp > hs` guarantees `bp - 1` is in bounds of `buf`.
                    let pe: $ty = if bp > $hs { (unsafe { *$ptr.add(bp - 1) } == b'\n') as $ty } else { 0 };
                    let cand = (($eolm << 1) | pe) & fm;
                    if cand != 0 { chk!(bp, cand); }
                }
                bp += $w;
            }
            get_header_tail_check!($w, $ty, $ptr, bp, $hs, $he, tot, |$at| $load, |$dt| $tfm, |$de| $eolm, |b, c| chk!(b, c)); None
        }};
    }
    cfg_tier!(avx512 #[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")] #[inline] unsafe fn get_header_avx512(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        use core::arch::x86_64::*; let lf = _mm512_set1_epi8(10);
        // SAFETY: `at + 64 <= buf.len()` in both main loop and tail check.
        get_header_simd_body!(64, u64, buf, hs, he, name, find_eol_avx512, |fm0, t0, ptr| (fv, tv) = (_mm512_set1_epi8(fm0 as i8), _mm512_set1_epi8(t0 as i8)), |at| unsafe { _mm512_loadu_si512(ptr.add(at) as *const __m512i) }, |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(_mm512_or_si512(d, fv), tv), |d| _mm512_cmpeq_epu8_mask(d, lf))
    });
    cfg_tier!(avx2 #[target_feature(enable = "avx2")] #[inline] unsafe fn get_header_avx2(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        use crate::simd::arch::*; let (ptr, nlen) = (buf.as_ptr(), name.len());
        // SAFETY: `get_header_slow` rejects empty `name`, so `nlen >= 1`.
        let ((fm0, t0), (lf0, lt0)) = (fold_byte(unsafe { *name.get_unchecked(0) }), fold_byte(unsafe { *name.get_unchecked(nlen - 1) }));
        let (lf, fv, tv) = (_mm256_set1_epi8(10), _mm256_set1_epi8(fm0 as i8), _mm256_set1_epi8(t0 as i8));
        macro_rules! hit32_ptr {
            ($p:expr, $off:expr) => {{
                // SAFETY: caller ensures `$p.offset($off - 1) >= ptr` and `$p.offset($off + 32) <= ptr.add(he)`.
                let (prev, d) = unsafe { (_mm256_loadu_si256($p.offset($off - 1) as *const __m256i), _mm256_loadu_si256($p.offset($off) as *const __m256i)) };
                _mm256_and_si256(_mm256_cmpeq_epi8(prev, lf), _mm256_cmpeq_epi8(_mm256_or_si256(d, fv), tv))
            }};
        }
        let v0 = 'hit: {
            macro_rules! chk { ($b:expr, $c:expr) => { check_candidates!(ptr, $b, $c, nlen, he, name, lf0, lt0, |v| break 'hit v); }; }
            // SAFETY: `hs < he <= buf.len()`, so `ptr.add(hs + 1)` and `ptr.add(he)` are within `buf`.
            let mut p = unsafe { ptr.add(hs + 1) };
            if he >= hs + 129 {
                // SAFETY: `he >= hs + 129 > 128`, so `ptr.add(he - 128)` is within `buf`.
                let end128 = unsafe { ptr.add(he - 128) };
                while p <= end128 {
                    let (h0, h1, h2, h3) = (hit32_ptr!(p, 0), hit32_ptr!(p, 32), hit32_ptr!(p, 64), hit32_ptr!(p, 96));
                    let any = _mm256_or_si256(_mm256_or_si256(h0, h1), _mm256_or_si256(h2, h3));
                    if _mm256_testz_si256(any, any) == 0 {
                        // SAFETY: `p` is within `ptr..=ptr.add(he)`.
                        let base = unsafe { p.offset_from(ptr) as usize };
                        let m01 = (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32);
                        let m23 = (_mm256_movemask_epi8(h2) as u32 as u64) | ((_mm256_movemask_epi8(h3) as u32 as u64) << 32);
                        if m01 != 0 { chk!(base, m01); }
                        if m23 != 0 { chk!(base + 64, m23); }
                    }
                    // SAFETY: `p <= ptr.add(he - 128)`, so `p.add(128) <= ptr.add(he)`.
                    p = unsafe { p.add(128) };
                }
            }
            // SAFETY: `p` is within `ptr..=ptr.add(he)`.
            let mut bp = unsafe { p.offset_from(ptr) as usize };
            if bp + 64 <= he {
                let (h0, h1) = (hit32_ptr!(p, 0), hit32_ptr!(p, 32));
                let any = _mm256_or_si256(h0, h1);
                if _mm256_testz_si256(any, any) == 0 { chk!(bp, (_mm256_movemask_epi8(h0) as u32 as u64) | ((_mm256_movemask_epi8(h1) as u32 as u64) << 32)); }
                bp += 64;
                // SAFETY: `bp <= he <= buf.len()`.
                p = unsafe { p.add(64) };
            }
            if bp + 32 <= he {
                let h = hit32_ptr!(p, 0);
                if _mm256_testz_si256(h, h) == 0 { chk!(bp, _mm256_movemask_epi8(h) as u32); }
                bp += 32;
            }
            if bp < he {
                if he >= 33 {
                    let (abp, skip) = (he - 32, bp - (he - 32));
                    // SAFETY: `abp >= 1` and `abp + 32 == he <= buf.len()`.
                    let h = hit32_ptr!(ptr.add(abp), 0);
                    if _mm256_testz_si256(h, h) == 0 { let m = (_mm256_movemask_epi8(h) as u32) & !((1u32 << skip) - 1); if m != 0 { chk!(abp, m); } }
                } else {
                    while bp < he {
                        // SAFETY: `1 <= bp < he <= buf.len()`.
                        if unsafe { *ptr.add(bp - 1) } == b'\n' && (unsafe { *ptr.add(bp) } | fm0) == t0 { chk!(bp, 1u32); }
                        bp += 1;
                    }
                }
            }
            return None;
        };
        // SAFETY: `v0 <= he <= buf.len()` and AVX2 is enabled on this function.
        Some(unsafe { let vs = trim_leading_ows(ptr, v0, he); let le = find_eol_avx2(ptr, vs, he); (finish_value_span(ptr, vs, le), le) })
    });
    cfg_tier!(sse42 #[target_feature(enable = "sse4.2")] #[inline] unsafe fn get_header_sse42(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        use crate::simd::arch::*; let lf = _mm_set1_epi8(10);
        // SAFETY: `at + 16 <= buf.len()` in both main loop and tail check.
        get_header_simd_body!(16, u16, buf, hs, he, name, find_eol_sse42, |fm0, t0, ptr| (fv, tv) = (_mm_set1_epi8(fm0 as i8), _mm_set1_epi8(t0 as i8)), |at| unsafe { _mm_loadu_si128(ptr.add(at) as *const __m128i) }, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d, fv), tv)) as u16, |d| _mm_movemask_epi8(_mm_cmpeq_epi8(d, lf)) as u16)
    });
    cfg_tier!(neon #[target_feature(enable = "neon")] #[inline] unsafe fn get_header_neon(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        use core::arch::aarch64::*;
        // SAFETY: static 16-byte bitmask array; loads in `get_header_simd_body!` are guarded by `at + 16 <= buf.len()`.
        let (bm, lf) = (unsafe { vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr()) }, vdupq_n_u8(10));
        get_header_simd_body!(16, u16, buf, hs, he, name, find_eol_neon, |fm0, t0, ptr| (fv, tv) = (vdupq_n_u8(fm0), vdupq_n_u8(t0)), |at| unsafe { vld1q_u8(ptr.add(at)) }, |d| { let v = vceqq_u8(vorrq_u8(d, fv), tv); if vmaxvq_u8(v) != 0 { unsafe { neon_movemask(v, bm) } } else { 0 } }, |d| unsafe { neon_movemask(vceqq_u8(vorrq_u8(d, fv), tv), bm) }, |d| unsafe { neon_movemask(vceqq_u8(d, lf), bm) })
    });
    #[inline(never)] fn get_header_swar(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let (ptr, nlen, mut pos) = (buf.as_ptr(), name.len(), hs);
        while pos < he {
            // SAFETY: `pos < he <= buf.len()`.
            let le = unsafe { find_eol_swar(ptr, pos, he) };
            if pos + nlen < le && buf[pos + nlen] == b':' && !buf[pos..pos + nlen].contains(&b':') && buf[pos..pos + nlen].eq_ignore_ascii_case(name) {
                // SAFETY: `pos + nlen + 1 <= le <= he <= buf.len()`.
                let vs = unsafe { trim_leading_ows(ptr, pos + nlen + 1, le) }; return Some((unsafe { finish_value_span(ptr, vs, le) }, le));
            }
            if le >= he { break; } pos = le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n');
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    #[inline(always)] unsafe fn find_eol_first_line(ptr: *const u8, mut p: usize, he: usize, tot: usize) -> usize {
        use core::arch::x86_64::*;
        if p >= he { return he; }
        // SAFETY: SSE2 is baseline on x86_64.
        let (cr, lf) = unsafe { (_mm_set1_epi8(13), _mm_set1_epi8(10)) };
        if p + 16 <= tot {
            // SAFETY: SSE2 is baseline on x86_64 and `p + 16 <= tot`.
            let m = unsafe { let d = _mm_loadu_si128(ptr.add(p) as *const __m128i); _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32 };
            if m != 0 { return (p + m.trailing_zeros() as usize).min(he); }
            p += 16;
            if p >= he { return he; }
            if p + 16 <= tot {
                // SAFETY: SSE2 is baseline on x86_64 and `p + 16 <= tot`.
                let m = unsafe { let d = _mm_loadu_si128(ptr.add(p) as *const __m128i); _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32 };
                if m != 0 { return (p + m.trailing_zeros() as usize).min(he); }
                p += 16;
                if p >= he { return he; }
            }
            // SAFETY: `p < he <= tot`.
            return unsafe { find_eol_simd(ptr, p, he) };
        }
        if tot >= 16 {
            let base = tot - 16;
            // SAFETY: SSE2 is baseline on x86_64 and `base + 16 == tot`, `p >= base` since `p + 16 > tot`.
            let m = unsafe { let d = _mm_loadu_si128(ptr.add(base) as *const __m128i); (_mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(d, cr), _mm_cmpeq_epi8(d, lf))) as u32) >> (p - base) };
            return if m != 0 { (p + m.trailing_zeros() as usize).min(he) } else { he };
        }
        // SAFETY: `p < he <= tot`.
        unsafe { find_eol_swar(ptr, p, he) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    #[inline(always)] unsafe fn find_eol_first_line(ptr: *const u8, vs: usize, he: usize, _tot: usize) -> usize {
        let swar_end = he.min(vs + 32);
        // SAFETY: `vs <= swar_end <= he <= buf.len()`.
        let mut le = unsafe { find_eol_swar(ptr, vs, swar_end) };
        // SAFETY: `le <= he <= buf.len()`.
        if le == swar_end && swar_end < he { le = unsafe { find_eol_simd(ptr, le, he) }; }
        le
    }
    #[inline(always)] fn first_line_match_fast<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        let (nlen, ptr) = (name.len(), buf.as_ptr());
        // SAFETY: `hs + nlen < he <= buf.len()`, so `hs..hs + nlen + 1` is in bounds.
        if hs + nlen >= he || unsafe { *ptr.add(hs + nlen) } != b':' || !name_eq_ci_impl::<CHK>(unsafe { core::slice::from_raw_parts(ptr.add(hs), nlen) }, name) { return None; }
        // SAFETY: `hs + nlen + 1 <= he <= buf.len()`.
        let vs = unsafe { trim_leading_ows(ptr, hs + nlen + 1, he) };
        // SAFETY: `vs <= he <= buf.len()`.
        let le = unsafe { find_eol_first_line(ptr, vs, he, buf.len()) };
        // SAFETY: `vs <= le <= he <= buf.len()`.
        Some((unsafe { finish_value_span(ptr, vs, le) }, le))
    }
    /// Finds the first header matching `name` (ASCII case-insensitive) without validating other headers.
    #[inline(always)] pub fn get_header(buf: &[u8], head: &LazyHead, name: &[u8]) -> Option<Span> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs >= he || he > buf.len() { return None; }
        first_line_match_fast::<true>(buf, hs, he, name).or_else(|| get_header_slow::<true>(buf, hs, he, name)).map(|(sp, _)| sp)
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
    #[inline(never)] fn get_header_slow<const CHK: bool>(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
        if name.is_empty() { return get_header_swar(buf, hs, he, name); }
        if CHK && name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n')) { return None; }
        // SAFETY: `dispatch_simd!` checks CPU feature availability and `buf.len() >= 64/32/16`; `name` is non-empty.
        dispatch_simd!(buf.len(), avx512: return unsafe { get_header_avx512(buf, hs, he, name) }, avx2: return unsafe { get_header_avx2(buf, hs, he, name) }, sse42: return unsafe { get_header_sse42(buf, hs, he, name) }, neon: return unsafe { get_header_neon(buf, hs, he, name) });
        get_header_swar(buf, hs, he, name)
    }
    /// Zero-allocation iterator yielding every [`Span`] matching a header name in a [`LazyHead`].
    #[derive(Clone, Debug)] pub struct LazyHeaderValuesIter<'a, 'n> { buf: &'a [u8], pos: usize, end: usize, name: &'n [u8] }
    impl Iterator for LazyHeaderValuesIter<'_, '_> {
        type Item = Span;
        #[inline] fn next(&mut self) -> Option<Span> {
            if self.pos >= self.end { return None; }
            let Some((sp, le)) = first_line_match_fast::<false>(self.buf, self.pos, self.end, self.name).or_else(|| get_header_slow::<false>(self.buf, self.pos, self.end, self.name)) else { self.pos = self.end; return None; };
            self.pos = if le < self.end { le + 1 + usize::from(self.buf[le] == b'\r' && le + 1 < self.end && self.buf[le + 1] == b'\n') } else { self.end };
            Some(sp)
        }
    }
    impl core::iter::FusedIterator for LazyHeaderValuesIter<'_, '_> {}
    /// Returns an iterator yielding all header value spans matching `name` (ASCII case-insensitive), such as repeated `Set-Cookie` or `Connection` headers.
    #[inline] pub fn get_all<'a, 'n>(buf: &'a [u8], head: &LazyHead, name: &'n [u8]) -> LazyHeaderValuesIter<'a, 'n> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        let (pos, end) = if hs < he && he <= buf.len() && !name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n')) { (hs, he) } else { (0, 0) };
        LazyHeaderValuesIter { buf, pos, end, name }
    }
    #[inline(always)] fn advance_eol(buf: &[u8], le: usize, he: usize) -> usize {
        if le >= he { he } else { le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n') }
    }
    #[inline(always)] unsafe fn find_colon_swar(ptr: *const u8, start: usize, end: usize) -> Option<usize> {
        let mut p = start;
        while p + 8 <= end {
            // SAFETY: `p + 8 <= end <= buf.len()`.
            let h = word_has_mask(unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le(), b':');
            if h != 0 { return Some(p + ((h.trailing_zeros() as usize) >> 3) - start); }
            p += 8;
        }
        while p < end {
            // SAFETY: `p < end <= buf.len()`.
            if unsafe { *ptr.add(p) } == b':' { return Some(p - start); }
            p += 1;
        }
        None
    }
    /// Scans a [`LazyHead`] header block in a single pass and builds a stack-allocated [`HeaderIndex`].
    pub fn build_header_index(buf: &[u8], head: &LazyHead) -> HeaderIndex {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        if hs >= he || he > buf.len() { return HeaderIndex::empty(); }
        let (ptr, mut pos, mut slot, mut idx) = (buf.as_ptr(), hs, 0usize, HeaderIndex::empty());
        while pos < he {
            // SAFETY: `pos < he <= buf.len()`.
            let le = unsafe { find_eol_swar(ptr, pos, he) };
            // SAFETY: `pos <= le <= he <= buf.len()`.
            if let Some(c) = unsafe { find_colon_swar(ptr, pos, le) } {
                if let Some(kh) = classify_known_header(&buf[pos..pos + c]) { idx.record_slot(kh, slot); }
                slot += 1;
            }
            pos = advance_eol(buf, le, he);
        }
        idx
    }
    /// Scans and RFC 9110/9112-validates a [`LazyHead`] header block once into `out`, returning `(HeaderIndex, active_headers)` for O(1) standard header access.
    pub fn index_headers<'h>(buf: &[u8], head: &LazyHead, out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> {
        let (hs, he) = (head.headers_start as usize, head.headers_end as usize);
        ensure!(hs <= he && he <= buf.len(), Error::Invalid);
        if hs == he { return Ok((HeaderIndex::empty(), &[])); }
        let blank_len = if he < buf.len() {
            if buf[he] == b'\n' { 1 } else if he + 1 < buf.len() && buf[he] == b'\r' && buf[he + 1] == b'\n' { 2 } else { 0 }
        } else { 0 };
        if blank_len != 0 && he - hs >= 32 {
            // SAFETY: `dispatch_parse_headers` verifies CPU features and writes `<= out.len()` headers.
            let (consumed, cnt) = unsafe { crate::simd::dispatch_parse_headers(&buf[hs..he + blank_len], crate::span::headers_as_uninit_mut(out)) }?;
            ensure!(consumed == (he - hs) + blank_len, Error::Invalid);
            let mut idx = HeaderIndex::empty();
            for (slot, h) in out[..cnt].iter_mut().enumerate() {
                h.name.off += hs as u32;
                h.value.off += hs as u32;
                if let Some(kh) = classify_known_header(h.name.as_slice(buf)) { idx.record_slot(kh, slot); }
            }
            return Ok((idx, &out[..cnt]));
        }
        let (sl, ptr, mut pos, mut slot, mut idx) = (&buf[..he], buf.as_ptr(), hs, 0usize, HeaderIndex::empty());
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            let crate::simd::SwarNameScan::Colon(cp) = crate::simd::swar_name_scan(sl, pos) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            let crate::simd::SwarValueScan::Eol(le, cr) = crate::simd::swar_value_scan(sl, cp + 1) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            ensure!(slot < out.len(), Error::TooManyHeaders);
            // SAFETY: `cp + 1 <= le <= he <= buf.len()`.
            out[slot] = Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: unsafe { let vs = trim_leading_ows(ptr, cp + 1, le); finish_value_span(ptr, vs, le) } };
            if let Some(kh) = classify_known_header(&sl[pos..cp]) { idx.record_slot(kh, slot); }
            slot += 1;
            pos = le + 1 + usize::from(cr);
        }
        Ok((idx, &out[..slot]))
    }
    impl LazyHead {
        /// Returns the typed HTTP [`Method`](crate::Method) if `self.method` is a standard HTTP method.
        #[inline] pub fn method_enum(&self, buf: &[u8]) -> Option<crate::Method> { self.method.get(buf).and_then(crate::Method::from_bytes) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] using strict RFC 3986 rules.
        #[inline] pub fn parse_target(&self, buf: &[u8]) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target(buf, self.path) }
        /// Parses `self.path` into a zero-copy [`uri::ParsedTarget`] with configurable browser-target leniency.
        #[inline] pub fn parse_target_with_browser(&self, buf: &[u8], allow_browser_target: bool) -> Result<uri::ParsedTarget, SecureError> { uri::parse_target_with_browser(buf, self.path, allow_browser_target) }
        /// Builds a stack-allocated [`HeaderIndex`] over this lazy head's header block.
        #[inline] pub fn header_index(&self, buf: &[u8]) -> HeaderIndex { build_header_index(buf, self) }
        /// Scans this lazy head's header block into `out` and returns `(HeaderIndex, active_headers)` for O(1) lookups.
        #[inline] pub fn index_headers<'h>(&self, buf: &[u8], out: &'h mut [Header]) -> Result<(HeaderIndex, &'h [Header]), Error> { index_headers(buf, self, out) }
        /// Looks up a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`].
        #[inline] pub fn get_indexed(&self, buf: &[u8], index: &HeaderIndex, headers: &[Header], header: KnownHeader) -> Option<Span> { index.get_span(header, buf, headers) }
        /// Iterates over all values of a [`KnownHeader`] in O(1) via a prebuilt `(index, headers)` pair from [`Self::index_headers`].
        #[inline] pub fn get_all_indexed<'a>(&self, buf: &'a [u8], index: &HeaderIndex, headers: &'a [Header], header: KnownHeader) -> IndexedHeaderValuesIter<'a> { index.get_all(header, buf, headers) }
    }
}
