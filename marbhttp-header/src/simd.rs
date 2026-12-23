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
    use marbhttp_header_secure::FramingState;
    pub const MAX_TOTAL: usize = 1_048_576;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] pub(crate) static TCHAR_A: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 28];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] pub(crate) static TCHAR_A_NO_US: [u8; 16] = [58, 63, 62, 63, 63, 63, 63, 63, 62, 62, 61, 21, 52, 21, 61, 20];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))] pub(crate) static TCHAR_B: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[cold] #[inline(never)]
    pub(crate) unsafe fn fused_underscore_tail(buf: &[u8], nstart: usize, hcur: *mut Header, hend: *mut Header, all_crlf: bool) -> Result<(usize, *mut Header, bool, bool), Error> {
        let rem = unsafe { core::slice::from_raw_parts_mut(hcur.cast::<MaybeUninit<Header>>(), hend.offset_from(hcur) as usize) };
        let (end, c, crlf) = unsafe { parse_headers_into_with::<false, SwarHeaderScanner>(buf, nstart, 0, rem, None) }?;
        Ok((end, unsafe { hcur.add(c) }, all_crlf & crlf, true))
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! simd_block_scanner {
        (@name_mask avx512, $sc:ident, $dat:expr) => { _mm512_cmpeq_epi8_mask(_mm512_and_si512(_mm512_shuffle_epi8($sc.5, $dat), _mm512_shuffle_epi8($sc.6, _mm512_and_si512(_mm512_srli_epi16::<4>($dat), $sc.3))), $sc.4) };
        (@val_mask avx512, $sc:ident, $dat:expr) => { (_mm512_cmplt_epu8_mask($dat, $sc.0) & !_mm512_cmpeq_epu8_mask($dat, $sc.1)) | _mm512_cmpeq_epu8_mask($dat, $sc.2) };
        (@name_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(_mm256_shuffle_epi8($sc.5, $dat), _mm256_shuffle_epi8($sc.6, _mm256_and_si256(_mm256_srli_epi16::<4>($dat), $sc.3))), $sc.4)) as u32 };
        (@val_mask avx2, $sc:ident, $dat:expr) => { _mm256_movemask_epi8(_mm256_or_si256(_mm256_andnot_si256(_mm256_cmpeq_epi8($dat, $sc.1), _mm256_cmpeq_epi8(_mm256_min_epu8($dat, $sc.0), $dat)), _mm256_cmpeq_epi8($dat, $sc.2))) as u32 };
        (@name_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(_mm_shuffle_epi8($sc.5, $dat), _mm_shuffle_epi8($sc.6, _mm_and_si128(_mm_srli_epi16::<4>($dat), $sc.3))), $sc.4)) as u16 };
        (@val_mask sse42, $sc:ident, $dat:expr) => { _mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(_mm_cmpeq_epi8($dat, $sc.1), _mm_cmpeq_epi8(_mm_min_epu8($dat, $sc.0), $dat)), _mm_cmpeq_epi8($dat, $sc.2))) as u16 };
        (@init avx512, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            let mut $sc = { let z = _mm512_setzero_si512(); (_mm512_set1_epi8(32i8), _mm512_set1_epi8(9i8), _mm512_set1_epi8(127i8), _mm512_set1_epi8(15i8), z, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4);
        };
        (@init avx2_64, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            let mut $sc = { let z = _mm256_setzero_si256(); (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(9), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u64, u64, u8) = (0, 0, 0, 4);
        };
        (@init avx2, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            let mut $sc = { let z = _mm256_setzero_si256(); (_mm256_set1_epi8(0x1f), _mm256_set1_epi8(9), _mm256_set1_epi8(127), _mm256_set1_epi8(15), z, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128($ta as *const __m128i)) }, unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i)) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u32, u32, u8) = (0, 0, 0, 4);
        };
        (@init sse42, $sc:ident, $ta:expr, $be:ident, $bn:ident, $bv:ident, $ms:ident) => {
            let mut $sc = { let z = _mm_setzero_si128(); (_mm_set1_epi8(0x1f), _mm_set1_epi8(9), _mm_set1_epi8(127), _mm_set1_epi8(15), z, unsafe { _mm_loadu_si128($ta as *const __m128i) }, unsafe { _mm_loadu_si128(TCHAR_B.as_ptr() as *const __m128i) }, z) };
            let (mut $be, mut $bn, mut $bv, mut $ms): (usize, u16, u16, u8) = (0, 0, 0, 4);
        };
        (@load avx512, $ptr:expr, $bp:expr) => { unsafe { _mm512_loadu_si512(($ptr).add($bp) as *const __m512i) } };
        (@load avx2, $ptr:expr, $bp:expr) => { unsafe { _mm256_loadu_si256(($ptr).add($bp) as *const __m256i) } };
        (@load sse42, $ptr:expr, $bp:expr) => { unsafe { _mm_loadu_si128(($ptr).add($bp) as *const __m128i) } };
        (@ensure_name $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $p:expr, $be:ident, $bn:ident, $ms:ident) => {{
            if !($p < $be) { let bp = if $total - $p >= $w { $p } else { $total - $w }; $be = bp + $w; simd_block_scanner!(@load_blk $isa, $sc, $ptr, bp); $bn = simd_block_scanner!(@blk_name $isa, $sc); $ms = ($ms & 4) | 1; }
            else if ($ms & 1) == 0 { $bn = simd_block_scanner!(@blk_name $isa, $sc); $ms |= 1; }
        }};
        (@ensure_value $isa:ident, $w:literal, $sc:ident, $ptr:expr, $total:expr, $p:ident, $be:ident, $bv:ident, $ms:ident) => {{
            if !($p < $be) {
                loop {
                    let full = $total - $p >= $w; let bp = if full { $p } else { $total - $w };
                    simd_block_scanner!(@load_blk $isa, $sc, $ptr, bp); let m = simd_block_scanner!(@blk_val $isa, $sc);
                    if full && m == 0 { $p += $w; if $p >= $total { return Err(Error::Incomplete); } continue; }
                    $be = bp + $w; $bv = m; $ms = ($ms & 4) | 2; break;
                }
            } else if ($ms & 2) == 0 { $bv = simd_block_scanner!(@blk_val $isa, $sc); $ms |= 2; }
        }};
        (@load_blk avx2_64, $sc:ident, $ptr:expr, $bp:expr) => { $sc.7 = simd_block_scanner!(@load avx2, $ptr, $bp); $sc.8 = simd_block_scanner!(@load avx2, $ptr, $bp + 32); };
        (@load_blk $isa:ident, $sc:ident, $ptr:expr, $bp:expr) => { $sc.7 = simd_block_scanner!(@load $isa, $ptr, $bp); };
        (@blk_name avx2_64, $sc:ident) => { (simd_block_scanner!(@name_mask avx2, $sc, $sc.7) as u64) | ((simd_block_scanner!(@name_mask avx2, $sc, $sc.8) as u64) << 32) };
        (@blk_name $isa:ident, $sc:ident) => { simd_block_scanner!(@name_mask $isa, $sc, $sc.7) };
        (@blk_val avx2_64, $sc:ident) => { (simd_block_scanner!(@val_mask avx2, $sc, $sc.7) as u64) | ((simd_block_scanner!(@val_mask avx2, $sc, $sc.8) as u64) << 32) };
        (@blk_val $isa:ident, $sc:ident) => { simd_block_scanner!(@val_mask $isa, $sc, $sc.7) };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_packed_headers_into {
        ($(#[$attr:meta])* $vis:vis fn $name:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* $vis unsafe fn $name<const FUSED: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>]) -> u64 {
                const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
                let (total, ptr, tchar_a_ptr) = (buf.len(), buf.as_ptr(), if FUSED { TCHAR_A_NO_US.as_ptr() } else { TCHAR_A.as_ptr() });
                simd_block_scanner!(@init $isa, sc, tchar_a_ptr, block_end, bad_name_mask, bad_val_mask, mask_state);
                let res: Result<(usize, usize, bool, bool), Error> = (|| 'tier: {
                    let hptr = headers.as_mut_ptr().cast::<Header>();
                    let (mut hcur, hend) = (hptr, unsafe { hptr.add(headers.len()) });
                    loop {
                        if pos >= total { return Err(Error::Incomplete); }
                        let b0 = unsafe { *buf.get_unchecked(pos) };
                        if b0 < 32 {
                            if b0 == b'\r' { if pos + 1 >= total { return Err(Error::Incomplete); } if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::Invalid); } pos += 2; break; }
                            if b0 == b'\n' { pos += 1; break; }
                            return Err(Error::Invalid);
                        }
                        if hcur >= hend { return Err(if b0 == b' ' { Error::Invalid } else { Error::TooManyHeaders }); }
                        let (nstart, mut sp) = (pos, pos);
                        let colon_pos = loop {
                            simd_block_scanner!(@ensure_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, mask_state);
                            let comb = bad_name_mask >> ($w - (block_end - sp));
                            if comb == 0 { if block_end >= total { return Err(Error::Incomplete); } sp = block_end; continue; }
                            let at = sp + comb.trailing_zeros() as usize;
                            let b = unsafe { *buf.get_unchecked(at) };
                            if b == b':' { break at; }
                            if FUSED && b == b'_' { break 'tier unsafe { fused_underscore_tail(buf, nstart, hcur, hend, (mask_state & 4) != 0) }.map(|(p, hc, ac, us)| (p, unsafe { hc.offset_from(hptr) as usize }, ac, us)); }
                            return Err(Error::Invalid);
                        };
                        if colon_pos == nstart { return Err(Error::Invalid); }
                        if colon_pos + 1 >= total { return Err(Error::Incomplete); }
                        let name_packed = (nstart as u32 as u64) | (((colon_pos - nstart) as u32 as u64) << 32);
                        let mut sp = colon_pos + 1;
                        let (eol_pos, is_cr, next_pos) = loop {
                            simd_block_scanner!(@ensure_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state);
                            let comb = bad_val_mask >> ($w - (block_end - sp));
                            if comb == 0 { if block_end >= total { return Err(Error::Incomplete); } sp = block_end; continue; }
                            let at = sp + comb.trailing_zeros() as usize;
                            if at + 1 < total {
                                // SAFETY: `at + 1 < total`, so reading 2 bytes at `ptr.add(at)` is in-bounds.
                                let w = unsafe { core::ptr::read_unaligned(ptr.add(at) as *const u16) }.to_le();
                                if w == CRLF { break (at, true, at + 2); }
                                if (w as u8) == b'\n' { break (at, false, at + 1); }
                                return Err(Error::Invalid);
                            }
                            // SAFETY: `at < total` because `comb` only has bits within `block_end <= total`.
                            match unsafe { *buf.get_unchecked(at) } { b'\n' => break (at, false, at + 1), b'\r' => return Err(Error::Incomplete), _ => return Err(Error::Invalid) }
                        };
                        let mut vstart = colon_pos + 1;
                        // SAFETY: `vstart < total` and `eol_pos < total`.
                        vstart += (unsafe { *buf.get_unchecked(vstart) } == b' ') as usize;
                        while vstart < eol_pos && unsafe { *buf.get_unchecked(vstart) } <= b' ' { vstart += 1; }
                        let mut vend = eol_pos;
                        while vend > vstart && unsafe { *buf.get_unchecked(vend - 1) } <= 32 { vend -= 1; }
                        pos = next_pos;
                        // SAFETY: `hcur < hend`, so writing both 8-byte spans of `Header` at `hcur` is in-bounds.
                        unsafe {
                            let p = hcur as *mut u64;
                            core::ptr::write_unaligned(p, name_packed);
                            core::ptr::write_unaligned(p.add(1), (vstart as u32 as u64) | (((vend - vstart) as u32 as u64) << 32));
                        }
                        if FUSED { mask_state &= !((!is_cr as u8) << 2); }
                        hcur = unsafe { hcur.add(1) };
                    }
                    Ok((pos, unsafe { hcur.offset_from(hptr) as usize }, (mask_state & 4) != 0, false))
                })();
                encode_hdr_res(res)
            }
        };
    }
    macro_rules! define_tier_pair {
        (cfg: $cfg:meta, tf: $tf:meta, req: ($req_e:ident, $req_f:ident, $req_a:ident, |$rbuf:ident| $rline:expr), resp: ($resp_e:ident, $resp_f:ident, $resp_a:ident),
         $(check: |$ctot:ident, $cout:ident, $reset_fn:ident| $chk:block,)? headers: |$hbuf:ident, $htot:ident, $hpos:ident, $hver:ident, $hhdrs:ident, $hacc:ident| $hexpr:expr) => {
            define_tier_pair!(@one $cfg, $tf, RequestHead, reset_request_head, $req_e, $req_f, $req_a, (m, p, ver, pos), |o| { (o.method, o.path, o.version) = (m, p, ver); }, ver, pos, |$rbuf| $rline, $(chk: |$ctot, $cout, $reset_fn| $chk,)? |$hbuf, $htot, $hpos, $hver, $hhdrs, $hacc| $hexpr);
            define_tier_pair!(@one $cfg, $tf, ResponseHead, reset_response_head, $resp_e, $resp_f, $resp_a, (ver, code, r, pos), |o| { (o.version, o.code, o.reason) = (ver, code, r); }, ver, pos, |buf| crate::span::parse_response_line(buf, 0), $(chk: |$ctot, $cout, $reset_fn| $chk,)? |$hbuf, $htot, $hpos, $hver, $hhdrs, $hacc| $hexpr);
        };
        (@chk $tot:ident, $out:ident, $reset:ident, ) => { debug_assert!($tot <= MAX_TOTAL); };
        (@chk $tot:ident, $out:ident, $reset:ident, |$ctot:ident, $cout:ident, $rfn:ident| $chk:block) => { let ($ctot, $cout, $rfn) = ($tot, &mut *$out, crate::span::$reset); $chk };
        (@one $cfg:meta, $tf:meta, $Head:ty, $reset:ident, $entry:ident, $fused:ident, $accum:ident, $lpat:pat, |$ob:ident| $assign:block, $vid:ident, $pid:ident,
         |$lbuf:ident| $lexpr:expr, $(chk: |$ctot:ident, $cout:ident, $rfn:ident| $chk:block,)? |$hbuf:ident, $htot:ident, $hpos:ident, $hver:ident, $hhdrs:ident, $hacc:ident| $hexpr:expr) => {
            #[$cfg] #[$tf] #[inline] pub(crate) unsafe fn $entry(buf: &[u8], out: &mut $Head, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { unsafe { $accum::<false>(buf, out, headers, None) } }
            #[$cfg] #[$tf] #[inline] pub(crate) unsafe fn $fused(buf: &[u8], out: &mut $Head, headers: &mut [MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> { unsafe { $accum::<true>(buf, out, headers, Some(accum)) } }
            #[$cfg] #[$tf] #[inline] unsafe fn $accum<const FUSED: bool>(buf: &[u8], out: &mut $Head, headers: &mut [MaybeUninit<Header>], accum: Option<&mut FramingState>) -> Result<usize, Error> {
                let tot = buf.len(); define_tier_pair!(@chk tot, out, $reset, $(|$ctot, $cout, $rfn| $chk)?);
                let $lbuf = buf; let $lpat = match $lexpr { Ok(v) => v, Err(e) => { crate::span::$reset(out); return Err(e); } };
                { let $ob = &mut *out; $assign }
                let ($hbuf, $htot, $hpos, $hver, $hhdrs, $hacc) = (buf, tot, $pid, $vid, headers, accum);
                match $hexpr { Ok((end, count)) => { out.count = count; Ok(end) } Err(e) => { crate::span::$reset(out); Err(e) } }
            }
        };
    }
    macro_rules! simd_cfg_dispatch {
        (@arms $($c:meta => $e:expr),* $(,)?) => {{ $(#[$c] { $e })* }};
        (x86_64_avx512: $a5:expr, x86_64_avx2: $a2:expr, x86_64_sse42: $s4:expr, x86_64_none: $xn:expr, x86_avx2: $x2:expr, x86_sse42: $xs:expr, x86_none: $x0:expr, aarch64: $a64:expr, other: $ot:expr $(,)?) => {
            crate::simd::simd_cfg_dispatch!(@arms
                cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")) => $a5,
                cfg(all(target_arch = "x86_64", target_feature = "avx2", not(all(target_feature = "avx512f", target_feature = "avx512bw")))) => $a2,
                cfg(all(target_arch = "x86_64", target_feature = "sse4.2", not(target_feature = "avx2"))) => $s4,
                cfg(all(target_arch = "x86_64", not(any(target_feature = "sse4.2", target_feature = "avx2")))) => $xn,
                cfg(all(target_arch = "x86", target_feature = "avx2")) => $x2,
                cfg(all(target_arch = "x86", target_feature = "sse4.2", not(target_feature = "avx2"))) => $xs,
                cfg(all(target_arch = "x86", not(any(target_feature = "sse4.2", target_feature = "avx2")))) => $x0,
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
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[inline(always)]
    pub(crate) fn encode_hdr_res(res: Result<(usize, usize, bool, bool), Error>) -> u64 {
        match res {
            Ok((end, cnt, crlf, us)) => (end as u32 as u64) | (((cnt as u64) & 0x1fff_ffff) << 32) | ((us as u64) << 61) | ((crlf as u64) << 62),
            Err(Error::Incomplete) => u64::MAX, Err(Error::Invalid) => u64::MAX - 1, Err(Error::TooManyHeaders) => u64::MAX - 2,
        }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[cold] #[inline(never)]
    fn decode_hdr_us(buf: &[u8], v: u8, hdrs: &[Header], crlf: bool, a: &mut FramingState) { for &h in hdrs { a.header(buf, h.name, h.value, v, crlf); } }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[inline(always)]
    pub(crate) unsafe fn decode_hdr_res<const FUSED: bool>(r: u64, buf: &[u8], ver: u8, headers: &mut [MaybeUninit<Header>], accum: Option<&mut FramingState>) -> Result<(usize, usize), Error> {
        if r >= u64::MAX - 2 { return Err(if r == u64::MAX { Error::Incomplete } else if r == u64::MAX - 1 { Error::Invalid } else { Error::TooManyHeaders }); }
        let (end, cnt) = ((r as u32) as usize, ((r >> 32) & 0x1fff_ffff) as usize);
        if FUSED {
            if let Some(a) = accum {
                let (us, crlf) = (((r >> 61) & 1) != 0, (r >> 62) != 0); a.record_crlf(crlf);
                let init = unsafe { core::slice::from_raw_parts(headers.as_ptr().cast(), cnt) };
                if !us { a.headers_no_underscores(buf, init, ver); } else { decode_hdr_us(buf, ver, init, crlf, a); }
            }
        }
        Ok((end, cnt))
    }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(any(target_feature = "sse4.2", target_feature = "avx2")))))] pub(crate) const FEAT_SSE42: u8 = 1;
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))] pub(crate) const FEAT_AVX2: u8 = 2;
    #[cfg(all(target_arch = "x86_64", any(test, not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))))] pub(crate) const FEAT_AVX512: u8 = 4;
    #[cfg(any(all(target_arch = "x86_64", any(test, not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))), all(target_arch = "x86", any(test, not(target_feature = "avx2")))))]
    #[inline(always)] pub(crate) fn feature_bits() -> u8 {
        use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        let v = CACHED.load(Relaxed); if v != 0 { return v - 1; }
        let b = compute_feature_bits(); CACHED.store(b + 1, Relaxed); b
    }
    #[cfg(any(all(target_arch = "x86_64", any(test, not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))), all(target_arch = "x86", any(test, not(target_feature = "avx2")))))]
    #[cold] #[inline(never)] fn compute_feature_bits() -> u8 {
        #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
        { let mut b = (std::is_x86_feature_detected!("sse4.2") as u8) | ((std::is_x86_feature_detected!("avx2") as u8) * 2); #[cfg(target_arch = "x86_64")] if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512f") { b |= 4; } b }
        #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
        // SAFETY: `cpuid` and `xgetbv` (guarded by OSXSAVE) are architectural x86_64 instructions.
        unsafe {
            let l1 = __cpuid_count(1, 0); let mut b = ((l1.ecx >> 20) & 1) as u8;
            if ((l1.ecx >> 27) & 3) == 3 && (_xgetbv(0) & 6) == 6 { let (xcr0, l7) = (_xgetbv(0), __cpuid_count(7, 0)); b |= (((l7.ebx >> 5) & 1) as u8) * 2; if (xcr0 & 0xe6) == 0xe6 && ((l7.ebx >> 16) & 1 == 1) && ((l7.ebx >> 30) & 1 == 1) { b |= 4; } }
            b
        }
        #[cfg(not(any(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"), all(target_arch = "x86_64", not(feature = "std")))))] { 0 }
    }
    #[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
    pub(crate) fn has_sse42() -> bool { cfg!(target_feature = "sse4.2") || (feature_bits() & FEAT_SSE42 != 0) }
    #[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
    pub(crate) fn has_avx2() -> bool { cfg!(target_feature = "avx2") || (feature_bits() & FEAT_AVX2 != 0) }
    #[cfg(all(test, target_arch = "x86_64"))]
    pub(crate) fn has_avx512() -> bool { cfg!(all(target_feature = "avx512f", target_feature = "avx512bw")) || (feature_bits() & FEAT_AVX512 != 0) }
    macro_rules! define_dispatch {
        (@guard $buf:ident, $scalar:path, ($($arg:ident),*), ) => {};
        (@guard $buf:ident, $scalar:path, ($($arg:ident),*), $min:expr) => { #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] if $buf.len() < $min { return unsafe { $scalar($buf $(, $arg)*) }; } };
        (@avx512 $buf:ident, $sm:path, $bg:path, ($($arg:ident),*)) => { if (32..64).contains(&$buf.len()) { unsafe { $sm($buf $(, $arg)*) } } else { unsafe { $bg($buf $(, $arg)*) } } };
        (@avx2 $buf:ident, $sm:path, $bg:path, ($($arg:ident),*)) => { if $buf.len() < 80 { unsafe { $sm($buf $(, $arg)*) } } else { unsafe { $bg($buf $(, $arg)*) } } };
        (fn $name:ident(buf: &[u8] $(, $arg:ident : $ty:ty)*) -> $ret:ty { $(@min $min:expr,)? $a512s:path, $a512:path, $a2s:path, $a2:path, $s42:path, $neon:path, $sc:path $(,)? }) => {
            #[inline(always)] pub(crate) unsafe fn $name(buf: &[u8] $(, $arg: $ty)*) -> $ret {
                define_dispatch!(@guard buf, $sc, ($($arg),*), $($min)?);
                simd_cfg_dispatch! {
                    x86_64_avx512: define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)),
                    x86_64_avx2: if feature_bits() & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) } else { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) },
                    x86_64_sse42: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) } else { unsafe { $s42(buf $(, $arg)*) } } },
                    x86_64_none: { let f = feature_bits(); if f & FEAT_AVX512 != 0 { define_dispatch!(@avx512 buf, $a512s, $a512, ($($arg),*)) } else if f & FEAT_AVX2 != 0 { define_dispatch!(@avx2 buf, $a2s, $a2, ($($arg),*)) } else if f & FEAT_SSE42 != 0 { unsafe { $s42(buf $(, $arg)*) } } else { unsafe { $sc(buf $(, $arg)*) } } },
                    x86_avx2: unsafe { $a2(buf $(, $arg)*) }, x86_sse42: if feature_bits() & FEAT_AVX2 != 0 { unsafe { $a2(buf $(, $arg)*) } } else { unsafe { $s42(buf $(, $arg)*) } },
                    x86_none: { let f = feature_bits(); if f & FEAT_AVX2 != 0 { unsafe { $a2(buf $(, $arg)*) } } else if f & FEAT_SSE42 != 0 { unsafe { $s42(buf $(, $arg)*) } } else { unsafe { $sc(buf $(, $arg)*) } } },
                    aarch64: unsafe { $neon(buf $(, $arg)*) }, other: unsafe { $sc(buf $(, $arg)*) },
                }
            }
        };
    }
    define_dispatch! { fn dispatch_parse(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { parse_request_tight_small, parse_request_tight, parse_request_avx2_small, parse_request_avx2, parse_request_sse42, parse_request_neon, scalar_parse_request } }
    define_dispatch! { fn dispatch_parse_response(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>]) -> Result<usize, Error> { parse_response_tight_small, parse_response_tight, parse_response_avx2_small, parse_response_avx2, parse_response_sse42, parse_response_neon, scalar_parse_response } }
    define_dispatch! { fn dispatch_parse_fused(buf: &[u8], out: &mut RequestHead, headers: &mut [MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> { parse_request_tight_small_fused, parse_request_tight_fused, parse_request_avx2_small_fused, parse_request_avx2_fused, parse_request_sse42_fused, parse_request_neon_fused, scalar_parse_request_fused } }
    define_dispatch! { fn dispatch_parse_response_fused(buf: &[u8], out: &mut ResponseHead, headers: &mut [MaybeUninit<Header>], accum: &mut FramingState) -> Result<usize, Error> { parse_response_tight_small_fused, parse_response_tight_fused, parse_response_avx2_small_fused, parse_response_avx2_fused, parse_response_sse42_fused, parse_response_neon_fused, scalar_parse_response_fused } }
    macro_rules! def_hdr_raw {
        ($(#[$c:meta])* $raw:ident, $tname:ident, $min:expr, |$b:ident, $h:ident| $body:expr) => {
            $(#[$c])* #[inline(always)] unsafe fn $raw($b: &[u8], $h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { $body }
            #[cfg(test)] $(#[$c])* pub(crate) unsafe fn $tname(b: &[u8], out: &mut [Header]) -> Result<(usize, usize), Error> { let h = crate::span::headers_as_uninit_mut(out); if b.len() >= $min { unsafe { $raw(b, h) } } else { unsafe { parse_headers_swar_raw(b, h) } } }
        };
    }
    def_hdr_raw! { #[cfg(target_arch = "x86_64")] parse_headers_avx512_raw, parse_headers_avx512, 64, |b, h| unsafe { decode_hdr_res::<false>(avx512_parse_headers_into::<false>(b, 0, h), b, 0, h, None) } }
    def_hdr_raw! { #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] parse_headers_avx2_raw, parse_headers_avx2, 32, |b, h| unsafe { decode_hdr_res::<false>(avx2_parse_headers_into::<false>(b, 0, h), b, 0, h, None) } }
    def_hdr_raw! { #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))] parse_headers_sse42_raw, parse_headers_sse42, 16, |b, h| unsafe { sse42_parse_headers_into::<false>(b, 0, 0, h, None) } }
    #[cfg(target_arch = "aarch64")] #[inline(always)] pub(crate) unsafe fn parse_headers_neon(b: &[u8], h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { if b.len() >= 64 { unsafe { neon_parse_headers_into::<false>(b, 0, 0, h, None) } } else { unsafe { parse_headers_swar_raw(b, h) } } }
    #[cold] #[inline(never)] unsafe fn parse_headers_swar_raw(b: &[u8], h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { swar_parse_headers_into_const::<false>(b, 0, 0, h, None) }
    define_dispatch! { fn dispatch_parse_headers(buf: &[u8], headers: &mut [MaybeUninit<Header>]) -> Result<(usize, usize), Error> { @min 32, parse_headers_avx2_raw, parse_headers_avx512_raw, parse_headers_avx2_raw, parse_headers_avx2_raw, parse_headers_sse42_raw, parse_headers_neon, parse_headers_swar_raw } }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[inline(always)]
    fn path_scan_short_16<const SCALAR_TAIL: bool>(buf: &[u8], pstart: usize) -> Result<Result<usize, usize>, Error> {
        let (total, ptr, mut q, limit) = (buf.len(), buf.as_ptr(), pstart, pstart + 16);
        while q + 8 <= total && q + 8 <= limit {
            let stop = crate::span::path_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add(q) as *const u64) }.to_le());
            if stop != 0 { let at = q + (stop.trailing_zeros() as usize) / 8; return if unsafe { *ptr.add(at) } == b' ' { Ok(Ok(at)) } else { Err(Error::Invalid) }; }
            q += 8;
        }
        if SCALAR_TAIL { while q < total && q < limit { let b = unsafe { *ptr.add(q) }; if b == b' ' { return Ok(Ok(q)); } ensure!((33..=126).contains(&b), Error::Invalid); q += 1; } }
        Ok(Err(q))
    }
    define_tier_pair! { cfg: cfg(target_arch = "x86_64"), tf: target_feature(enable = "avx512f", enable = "avx512bw"), req: (parse_request_tight, parse_request_tight_fused, parse_request_tight_accum, |b| unsafe { parse_request_line_masks(b) }), resp: (parse_response_tight, parse_response_tight_fused, parse_response_tight_accum), headers: |b, t, p, v, h, a| if t < 64 { swar_parse_headers_into_const::<FUSED>(b, p, v, h, a) } else { unsafe { decode_hdr_res::<FUSED>(avx512_parse_headers_into::<FUSED>(b, p, h), b, v, h, a) } } }
    define_tier_pair! { cfg: cfg(target_arch = "x86_64"), tf: target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx2"), req: (parse_request_tight_small, parse_request_tight_small_fused, parse_request_tight_small_accum, |b| unsafe { parse_request_line_masks(b) }), resp: (parse_response_tight_small, parse_response_tight_small_fused, parse_response_tight_small_accum), headers: |b, _t, p, v, h, a| unsafe { decode_hdr_res::<FUSED>(avx2_parse_headers_into_32::<FUSED>(b, p, h), b, v, h, a) } }
    #[cfg(target_arch = "x86_64")] define_packed_headers_into!(#[target_feature(enable = "avx512f", enable = "avx512bw")] #[inline(never)] pub(crate) fn avx512_parse_headers_into, avx512, 64);
    #[cfg(target_arch = "x86_64")] define_packed_headers_into!(#[target_feature(enable = "avx2")] #[inline] fn avx2_parse_headers_into_64, avx2_64, 64);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] define_packed_headers_into!(#[target_feature(enable = "avx2")] #[inline] fn avx2_parse_headers_into_32, avx2, 32);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))] define_packed_headers_into!(#[target_feature(enable = "sse4.2")] #[inline] fn sse42_parse_headers_into_packed, sse42, 16);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    macro_rules! define_checked_lookup {
        ($(#[$attr:meta])* $fn:ident, $isa:ident, $w:tt) => {
            $(#[$attr])* pub(crate) unsafe fn $fn(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
                const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
                let (total, ptr, nlen, mut pos, mut found) = (sl.len(), sl.as_ptr(), name.len(), hs, None);
                simd_block_scanner!(@init $isa, sc, TCHAR_A.as_ptr(), block_end, bad_name_mask, bad_val_mask, mask_state);
                (|| {
                    while pos < total {
                        // SAFETY: `pos < total`.
                        if unsafe { *sl.get_unchecked(pos) } <= 32 { return Err(Error::Invalid); }
                        let (nstart, mut sp) = (pos, pos);
                        let colon_pos = loop {
                            simd_block_scanner!(@ensure_name $isa, $w, sc, ptr, total, sp, block_end, bad_name_mask, mask_state);
                            let comb = bad_name_mask >> ($w - (block_end - sp));
                            if comb == 0 { if block_end >= total { return Err(Error::Invalid); } sp = block_end; continue; }
                            let at = sp + comb.trailing_zeros() as usize;
                            // SAFETY: `at < block_end <= total`.
                            if unsafe { *sl.get_unchecked(at) } == b':' { break at; }
                            return Err(Error::Invalid);
                        };
                        if colon_pos == nstart || colon_pos + 1 >= total { return Err(Error::Invalid); }
                        let mut sp = colon_pos + 1;
                        let (eol_pos, next_pos) = loop {
                            simd_block_scanner!(@ensure_value $isa, $w, sc, ptr, total, sp, block_end, bad_val_mask, mask_state);
                            let comb = bad_val_mask >> ($w - (block_end - sp));
                            if comb == 0 { if block_end >= total { return Err(Error::Invalid); } sp = block_end; continue; }
                            let at = sp + comb.trailing_zeros() as usize;
                            if at + 1 < total {
                                // SAFETY: `at + 1 < total`.
                                let w = unsafe { core::ptr::read_unaligned(ptr.add(at) as *const u16) }.to_le();
                                if w == CRLF { break (at, at + 2); }
                                if (w as u8) == b'\n' { break (at, at + 1); }
                                return Err(Error::Invalid);
                            }
                            // SAFETY: `at < total`.
                            if unsafe { *sl.get_unchecked(at) } == b'\n' { break (at, at + 1); }
                            return Err(Error::Invalid);
                        };
                        if found.is_none() && colon_pos - nstart == nlen && crate::lazy::name_eq_ci_unchecked(&sl[nstart..colon_pos], name) {
                            let (mut vs, mut ve) = (colon_pos + 1, eol_pos);
                            // SAFETY: `vs <= eol_pos < total`.
                            while vs < ve && matches!(unsafe { *sl.get_unchecked(vs) }, b' ' | b'\t') { vs += 1; }
                            while ve > vs && matches!(unsafe { *sl.get_unchecked(ve - 1) }, b' ' | b'\t') { ve -= 1; }
                            found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
                        }
                        pos = next_pos;
                    }
                    Ok(found)
                })().map_err(|_| Error::Invalid)
            }
        };
    }
    #[cfg(all(target_arch = "x86_64", any(test, all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"), not(any(target_feature = "sse4.2", target_feature = "avx2")))))]
    define_checked_lookup!(#[target_feature(enable = "avx512f", enable = "avx512bw")] #[inline(never)] checked_lookup_avx512, avx512, 64);
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, target_feature = "avx2", not(target_feature = "sse4.2"))))]
    define_checked_lookup!(#[target_feature(enable = "avx2")] #[inline(never)] checked_lookup_avx2, avx2, 32);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    define_checked_lookup!(#[target_feature(enable = "sse4.2")] #[inline(never)] checked_lookup_sse42, sse42, 16);
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")]
    pub(crate) unsafe fn checked_lookup_neon(sl: &[u8], hs: usize, name: &[u8]) -> Result<Option<Span>, Error> {
        let (he, nlen, mut pos, mut found) = (sl.len(), name.len(), hs, None);
        while pos < he {
            ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
            let SwarNameScan::Colon(cp) = (unsafe { NeonHeaderScanner::scan_name(sl, pos) }) else { return Err(Error::Invalid) };
            ensure!(cp != pos, Error::Invalid);
            let SwarValueScan::Eol(le, cr) = (unsafe { NeonHeaderScanner::scan_value(sl, cp + 1) }) else { return Err(Error::Invalid) };
            ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
            if found.is_none() && cp - pos == nlen && crate::lazy::name_eq_ci_unchecked(&sl[pos..cp], name) {
                let (vs, ve) = trim_ows(sl, cp + 1, le);
                found = Some(Span { off: vs as u32, len: (ve - vs) as u32 });
            }
            pos = le + 1 + usize::from(cr);
        }
        Ok(found)
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx512f", enable = "avx512bw")] #[inline(never)]
    unsafe fn parse_request_line_masks_long(buf: &[u8], mut bs: usize) -> Result<usize, Error> {
        let (tot, sp_v, del_v, hi_v) = (buf.len(), _mm512_set1_epi8(32), _mm512_set1_epi8(127), _mm512_set1_epi8(-128));
        while bs < tot {
            let (dat, keep) = if bs + 64 <= tot { (unsafe { _mm512_loadu_si512(buf.as_ptr().add(bs) as *const __m512i) }, u64::MAX) }
            else { let k = (1u64 << (tot - bs)) - 1; (unsafe { _mm512_maskz_loadu_epi8(k, buf.as_ptr().add(bs) as *const i8) }, k) };
            let (sp_m, bad_m, hi_m) = (_mm512_cmpeq_epu8_mask(dat, sp_v) & keep, (_mm512_cmplt_epu8_mask(dat, sp_v) | _mm512_cmpeq_epu8_mask(dat, del_v)) & keep, _mm512_cmpge_epu8_mask(dat, hi_v) & keep);
            if sp_m != 0 { let s = sp_m.trailing_zeros() as usize; return if (bad_m != 0 && (bad_m.trailing_zeros() as usize) < s) || (s > 0 && (hi_m & ((1u64 << s) - 1)) != 0) { Err(Error::Invalid) } else { Ok(bs + s) }; }
            ensure!(bad_m == 0 && hi_m == 0, Error::Invalid); bs += 64;
        }
        Err(Error::Incomplete)
    }
    #[cfg(target_arch = "x86_64")] #[target_feature(enable = "avx512f", enable = "avx512bw")]
    pub(crate) unsafe fn parse_request_line_masks(buf: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
        let (ms, ps) = crate::span::request_line_prefix(buf, 0)?;
        let pe = match path_scan_short_16::<true>(buf, ps) { Ok(Ok(pe)) if pe > ps => pe, Ok(Err(q)) => unsafe { parse_request_line_masks_long(buf, q) }?, _ => return Err(Error::Invalid) };
        let (v, pos) = crate::span::version_and_crlf(buf, pe + 1)?;
        Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos))
    }
    macro_rules! cfg_avx2_only { ($($i:item)*) => { $(#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2")))))] $i)* }; }
    cfg_avx2_only! {
        #[inline] #[target_feature(enable = "avx2")]
        unsafe fn path_scan_avx2_long(buf: &[u8], mut q: usize) -> crate::span::PathScan {
            let (tot, ptr) = (buf.len(), buf.as_ptr());
            if q + 32 <= tot {
                let (sp, del) = (_mm256_set1_epi8(0x20), _mm256_set1_epi8(0x7f));
                while q + 32 <= tot {
                    // SAFETY: `q + 32 <= tot`.
                    let d = unsafe { _mm256_loadu_si256(ptr.add(q) as *const __m256i) };
                    let s = _mm256_movemask_epi8(_mm256_or_si256(_mm256_cmpeq_epi8(_mm256_min_epu8(d, sp), d), _mm256_cmpeq_epi8(_mm256_max_epu8(d, del), d))) as u32;
                    if s != 0 { let at = q + s.trailing_zeros() as usize; return if unsafe { *ptr.add(at) } == b' ' { crate::span::PathScan::Space(at) } else { crate::span::PathScan::Invalid }; }
                    q += 32;
                }
            }
            crate::span::path_scan(buf, q)
        }
        #[inline(always)] unsafe fn parse_request_line_avx2(buf: &[u8]) -> Result<(Span, Span, u8, usize), Error> {
            let (ms, ps) = crate::span::request_line_prefix(buf, 0)?;
            let pe = match path_scan_short_16::<false>(buf, ps)? { Ok(pe) if pe > ps => pe, Ok(_) => return Err(Error::Invalid), Err(q) => match unsafe { path_scan_avx2_long(buf, q) } { crate::span::PathScan::Space(p) if p > ps => p, crate::span::PathScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) } };
            let (v, pos) = crate::span::version_and_crlf(buf, pe + 1)?;
            Ok((ms, Span { off: ps as u32, len: (pe - ps) as u32 }, v, pos))
        }
    }
    define_tier_pair! { cfg: cfg(all(target_arch = "x86_64", any(test, not(all(target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))))), tf: target_feature(enable = "avx2"), req: (parse_request_avx2_small, parse_request_avx2_small_fused, parse_request_avx2_small_accum, |b| crate::span::parse_request_line(b, 0)), resp: (parse_response_avx2_small, parse_response_avx2_small_fused, parse_response_avx2_small_accum), headers: |b, t, p, v, h, a| if t < 32 { swar_parse_headers_into_const::<FUSED>(b, p, v, h, a) } else { unsafe { decode_hdr_res::<FUSED>(avx2_parse_headers_into_32::<FUSED>(b, p, h), b, v, h, a) } } }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "avx2"))))), tf: target_feature(enable = "avx2"), req: (parse_request_avx2, parse_request_avx2_fused, parse_request_avx2_accum, |b| unsafe { parse_request_line_avx2(b) }), resp: (parse_response_avx2, parse_response_avx2_fused, parse_response_avx2_accum), headers: |b, t, p, v, h, a| if t < 32 { swar_parse_headers_into_const::<FUSED>(b, p, v, h, a) } else { #[cfg(target_arch = "x86_64")] let r = if t - p >= 64 { unsafe { avx2_parse_headers_into_64::<FUSED>(b, p, h) } } else { unsafe { avx2_parse_headers_into_32::<FUSED>(b, p, h) } }; #[cfg(target_arch = "x86")] let r = unsafe { avx2_parse_headers_into_32::<FUSED>(b, p, h) }; unsafe { decode_hdr_res::<FUSED>(r, b, v, h, a) } } }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))] #[target_feature(enable = "avx2")] #[inline]
    pub(crate) unsafe fn avx2_parse_headers_into<const FUSED: bool>(b: &[u8], pos: usize, h: &mut [MaybeUninit<Header>]) -> u64 {
        #[cfg(target_arch = "x86_64")] if b.len().saturating_sub(pos) >= 64 { return unsafe { avx2_parse_headers_into_64::<FUSED>(b, pos, h) }; }
        unsafe { avx2_parse_headers_into_32::<FUSED>(b, pos, h) }
    }
    define_tier_pair! { cfg: cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2")))), tf: target_feature(enable = "sse4.2"), req: (parse_request_sse42, parse_request_sse42_fused, parse_request_sse42_accum, |b| crate::span::parse_request_line(b, 0)), resp: (parse_response_sse42, parse_response_sse42_fused, parse_response_sse42_accum), headers: |b, t, p, v, h, a| if t < 16 { swar_parse_headers_into_const::<FUSED>(b, p, v, h, a) } else { unsafe { sse42_parse_headers_into::<FUSED>(b, p, v, h, a) } } }
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), any(test, not(target_feature = "avx2"))))] #[target_feature(enable = "sse4.2")]
    pub(crate) unsafe fn sse42_parse_headers_into<const FUSED: bool>(b: &[u8], pos: usize, ver: u8, h: &mut [MaybeUninit<Header>], acc: Option<&mut FramingState>) -> Result<(usize, usize), Error> { unsafe { decode_hdr_res::<FUSED>(sse42_parse_headers_into_packed::<FUSED>(b, pos, h), b, ver, h, acc) } }
    pub(crate) enum SwarNameScan { Colon(usize), Invalid, Eof }
    #[inline(always)] pub(crate) fn swar_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
        let (tot, ptr) = (buf.len(), buf.as_ptr());
        while pos + 4 <= tot {
            let bs = unsafe { [0, 1, 2, 3].map(|k| *ptr.add(pos + k)) }; let ok = bs.map(|b| crate::TOKEN_MAP[b as usize]);
            if ok[0] & ok[1] & ok[2] & ok[3] { pos += 4; continue; }
            let k = match ok { [false, ..] => 0, [_, false, ..] => 1, [_, _, false, _] => 2, _ => 3 };
            return if bs[k] == b':' { SwarNameScan::Colon(pos + k) } else { SwarNameScan::Invalid };
        }
        while pos < tot { let b = unsafe { *ptr.add(pos) }; if !crate::TOKEN_MAP[b as usize] { return if b == b':' { SwarNameScan::Colon(pos) } else { SwarNameScan::Invalid }; } pos += 1; }
        SwarNameScan::Eof
    }
    pub(crate) enum SwarValueScan { Eol(usize, bool), Invalid, Eof }
    #[inline(always)] pub(crate) fn value_stop_mask(c: u64) -> u64 { let (lt, xd) = (c.wrapping_sub(0x2020_2020_2020_2020) & !c, c ^ 0x7f7f_7f7f_7f7f_7f7f); (lt | (xd.wrapping_sub(0x0101_0101_0101_0101) & !xd)) & 0x8080_8080_8080_8080 }
    #[inline(always)] pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
        let (tot, ptr) = (buf.len(), buf.as_ptr());
        macro_rules! chk8 { ($o:expr) => {{ let s = value_stop_mask(unsafe { core::ptr::read_unaligned(ptr.add($o) as *const u64) }.to_le()); if s != 0 { let at = $o + (s.trailing_zeros() as usize) / 8; match unsafe { *ptr.add(at) } { b'\r' => return SwarValueScan::Eol(at, true), b'\n' => return SwarValueScan::Eol(at, false), 9 => { pos = at + 1; continue; } _ => return SwarValueScan::Invalid } } }}; }
        while pos + 16 <= tot { chk8!(pos); chk8!(pos + 8); pos += 16; }
        while pos + 8 <= tot { chk8!(pos); pos += 8; }
        while pos < tot { let b = unsafe { *ptr.add(pos) }; if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); } else if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; } pos += 1; }
        SwarValueScan::Eof
    }
    pub(crate) trait HeaderScanner { unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan; unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan; }
    pub(crate) struct SwarHeaderScanner;
    impl HeaderScanner for SwarHeaderScanner { #[inline(always)] unsafe fn scan_name(b: &[u8], p: usize) -> SwarNameScan { swar_name_scan(b, p) } #[inline(always)] unsafe fn scan_value(b: &[u8], p: usize) -> SwarValueScan { swar_value_scan(b, p) } }
    #[inline(always)] fn trim_ows(b: &[u8], mut s: usize, mut e: usize) -> (usize, usize) { while s < e && matches!(b[s], b' ' | b'\t') { s += 1; } while e > s && matches!(b[e - 1], b' ' | b'\t') { e -= 1; } (s, e) }
    #[inline(always)] fn hdr_span(ns: usize, cp: usize, vs: usize, ve: usize) -> Header { Header { name: Span { off: ns as u32, len: (cp - ns) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } } }
    #[inline(always)] fn consume_eol(b: &[u8], eol: usize, cr: bool) -> Result<usize, Error> { if !cr { return Ok(eol + 1); } match b.get(eol + 1) { Some(b'\n') => Ok(eol + 2), None => Err(Error::Incomplete), Some(_) => Err(Error::Invalid) } }
    #[inline(always)] pub(crate) unsafe fn parse_headers_into_with<const FUSED: bool, S: HeaderScanner>(buf: &[u8], mut pos: usize, ver: u8, headers: &mut [MaybeUninit<Header>], mut accum: Option<&mut FramingState>) -> Result<(usize, usize, bool), Error> {
        let (tot, hcap, mut cnt, mut all_crlf) = (buf.len(), headers.len(), 0usize, true);
        loop {
            match *buf.get(pos).ok_or(Error::Incomplete)? { b'\r' => { pos = consume_eol(buf, pos, true)?; break; } b'\n' => { pos += 1; break; } b if b <= 32 => return Err(Error::Invalid), _ => {} }
            ensure!(cnt < hcap, Error::TooManyHeaders); let ns = pos;
            let cp = match unsafe { S::scan_name(buf, pos) } { SwarNameScan::Colon(c) if c > ns => c, SwarNameScan::Eof => return Err(Error::Incomplete), _ => return Err(Error::Invalid) };
            let mut vs = cp + 1; while vs < tot && matches!(buf[vs], b' ' | b'\t') { vs += 1; } ensure!(vs < tot, Error::Incomplete);
            let (eol, cr) = match unsafe { S::scan_value(buf, vs) } { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => return Err(Error::Incomplete) };
            let (_, ve) = trim_ows(buf, vs, eol); pos = consume_eol(buf, eol, cr)?;
            let h = hdr_span(ns, cp, vs, ve); headers[cnt].write(h);
            if FUSED { if let Some(a) = accum.as_deref_mut() { a.header(buf, h.name, h.value, ver, cr); } }
            all_crlf &= cr; cnt += 1;
        }
        Ok((pos, cnt, all_crlf))
    }
    pub(crate) fn swar_parse_headers_into_const<const FUSED: bool>(b: &[u8], pos: usize, ver: u8, h: &mut [MaybeUninit<Header>], acc: Option<&mut FramingState>) -> Result<(usize, usize), Error> { unsafe { parse_headers_into_with::<FUSED, SwarHeaderScanner>(b, pos, ver, h, acc) }.map(|(e, c, _)| (e, c)) }
    pub(crate) fn swar_parse_headers_resume(buf: &[u8], mut pos: usize, headers: &mut [Header], cur: &mut ParseCursor, mut cnt: usize) -> Result<(usize, usize), Error> {
        let tot = buf.len(); ensure!(cnt <= headers.len() && pos <= tot && !(pos == 0 && cnt > 0) && cur.phase <= 2, Error::Invalid);
        macro_rules! inc { ($o:expr, $p:expr, $s:expr, $a:expr) => {{ *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32 }; return Err(Error::Incomplete); }}; }
        let (mut hp, mut hs, mut ha) = (0u8, 0usize, 0usize);
        if cur.offset as usize == pos { (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize); ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= tot) || (hp == 2 && ha > pos && ha < tot && buf[ha] == b':' && hs > ha && hs <= tot), Error::Invalid); }
        loop {
            if pos >= tot { inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 }); }
            match buf[pos] { b'\r' => match consume_eol(buf, pos, true) { Ok(n) => { pos = n; break; } Err(Error::Incomplete) => inc!(pos, 0, 0, 0), Err(e) => return Err(e) }, b'\n' => { pos += 1; break; } b if b <= 32 => return Err(Error::Invalid), _ => {} }
            ensure!(cnt < headers.len(), Error::TooManyHeaders); let ns = pos;
            let (cp, vf) = if hp == 2 { (ha, hs) } else { match swar_name_scan(buf, if hp == 1 { hs } else { pos }) { SwarNameScan::Colon(c) if c > ns => (c, 0), SwarNameScan::Eof => inc!(ns, 1, tot, 0), _ => return Err(Error::Invalid) } };
            hp = 0; let vsc = vf.max(cp + 1); if vsc >= tot { inc!(ns, 2, tot, cp); }
            let (eol, cr) = match swar_value_scan(buf, vsc) { SwarValueScan::Eol(e, c) => (e, c), SwarValueScan::Invalid => return Err(Error::Invalid), SwarValueScan::Eof => inc!(ns, 2, tot, cp) };
            pos = match consume_eol(buf, eol, cr) { Ok(n) => n, Err(Error::Incomplete) => inc!(ns, 2, eol, cp), Err(e) => return Err(e) };
            let (vs, ve) = trim_ows(buf, cp + 1, eol); headers[cnt] = hdr_span(ns, cp, vs, ve); cnt += 1;
        }
        Ok((pos, cnt))
    }
    define_tier_pair! { cfg: cfg(target_arch = "aarch64"), tf: target_feature(enable = "neon"), req: (parse_request_neon, parse_request_neon_fused, parse_request_neon_accum, |b| crate::span::parse_request_line(b, 0)), resp: (parse_response_neon, parse_response_neon_fused, parse_response_neon_accum), check: |total, out, reset| { if total > MAX_TOTAL { reset(out); return Err(Error::Invalid); } }, headers: |b, t, p, v, h, a| if t < 64 { swar_parse_headers_into_const::<FUSED>(b, p, v, h, a) } else { unsafe { neon_parse_headers_into::<FUSED>(b, p, v, h, a) } } }
    #[cfg(target_arch = "aarch64")] pub(crate) struct NeonHeaderScanner;
    #[cfg(target_arch = "aarch64")] impl HeaderScanner for NeonHeaderScanner {
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_name(buf: &[u8], mut sp: usize) -> SwarNameScan {
            let (total, ptr) = (buf.len(), buf.as_ptr());
            if sp + 16 <= total { let (ta, tb, lo, zero) = (unsafe { vld1q_u8(TCHAR_A.as_ptr()) }, unsafe { vld1q_u8(TCHAR_B.as_ptr()) }, vdupq_n_u8(0x0f), vdupq_n_u8(0)); while sp + 16 <= total { let dat = unsafe { vld1q_u8(ptr.add(sp)) }; if vmaxvq_u8(vceqq_u8(vandq_u8(vqtbl1q_u8(ta, vandq_u8(dat, lo)), vqtbl1q_u8(tb, vshrq_n_u8::<4>(dat))), zero)) != 0 { break; } sp += 16; } }
            swar_name_scan(buf, sp)
        }
        #[target_feature(enable = "neon")] #[inline] unsafe fn scan_value(buf: &[u8], mut sp: usize) -> SwarValueScan {
            while sp + 16 <= buf.len() { let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) }; if vmaxvq_u8(vorrq_u8(vandq_u8(vcltq_u8(dat, vdupq_n_u8(32)), vmvnq_u8(vceqq_u8(dat, vdupq_n_u8(9)))), vceqq_u8(dat, vdupq_n_u8(127)))) != 0 { break; } sp += 16; }
            swar_value_scan(buf, sp)
        }
    }
    #[cfg(target_arch = "aarch64")] #[target_feature(enable = "neon")] pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool>(buf: &[u8], pos: usize, ver: u8, headers: &mut [MaybeUninit<Header>], accum: Option<&mut FramingState>) -> Result<(usize, usize), Error> { unsafe { parse_headers_into_with::<FUSED, NeonHeaderScanner>(buf, pos, ver, headers, accum) }.map(|(e, c, _)| (e, c)) }
}
