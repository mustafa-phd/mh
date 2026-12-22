use crate::{Error, Header, Result, Status, is_header_value_token, is_method_token, is_uri_token};
#[derive(Clone, Copy, Debug, Default)]
pub struct Cfg {
    pub spaces_after_name: bool,
    pub folding: bool,
    pub space_before_first: bool,
    pub ignore: bool,
    pub multi_req: bool,
    pub multi_resp: bool,
}
impl Cfg {
    #[inline(always)]
    pub fn is_header_simd(&self) -> bool {
        !self.spaces_after_name && !self.folding && !self.ignore
    }
}
pub enum ValueScan { Eol(usize, bool), Invalid(()), Eof }
pub enum SpaceScan { Space(usize, bool), Invalid(()), Eof }
pub enum MethodScan { Space(usize), Invalid(()), Eof }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
fn keep_mask(offset: usize) -> u32 { if offset == 0 { u32::MAX } else { !((1u32 << offset) - 1) } }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
fn before_mask(n: usize) -> u32 { if n == 0 { 0 } else if n >= 32 { u32::MAX } else { (1u32 << n) - 1 } }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn scan_value_avx2(buf: &[u8], start: usize, want_high: bool) -> (ValueScan, bool) {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let sp_vec = _mm256_set1_epi8(0x20);
    let tab_vec = _mm256_set1_epi8(0x09);
    let del_vec = _mm256_set1_epi8(0x7f);
    let mut p = start;
    let mut high = false;
    while p < total {
        let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
        let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
        let ge20 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, sp_vec), dat);
        let tab = _mm256_cmpeq_epi8(dat, tab_vec);
        let del = _mm256_cmpeq_epi8(dat, del_vec);
        let vok = _mm256_andnot_si256(del, _mm256_or_si256(ge20, tab));
        let inv = !(_mm256_movemask_epi8(vok) as u32) & keep_mask(offset);
        if inv != 0 {
            let at = block_ptr + inv.trailing_zeros() as usize;
            let b = unsafe { *buf.get_unchecked(at) };
            if b == b'\r' || b == b'\n' {
                if want_high && !high {
                    let high_all = _mm256_movemask_epi8(dat) as u32;
                    let before = before_mask(at - block_ptr);
                    high = (high_all & keep_mask(offset) & before) != 0;
                }
                return (ValueScan::Eol(at, b == b'\r'), high);
            }
            return (ValueScan::Invalid(()), high);
        }
        if want_high && !high {
            let high_all = _mm256_movemask_epi8(dat) as u32;
            high = (high_all & keep_mask(offset)) != 0;
        }
        if total - p >= 32 { p += 32; continue; }
        return (ValueScan::Eof, high);
    }
    (ValueScan::Eof, high)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn scan_uri_avx2(buf: &[u8], start: usize) -> SpaceScan {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let low21_vec = _mm256_set1_epi8(0x21);
    let del_vec = _mm256_set1_epi8(0x7f);
    let mut p = start;
    let mut high = false;
    while p < total {
        let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
        let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
        let high_all = _mm256_movemask_epi8(dat) as u32;
        let low21 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, low21_vec), dat);
        let del = _mm256_cmpeq_epi8(dat, del_vec);
        let ubit = _mm256_andnot_si256(del, low21);
        let inv = !(_mm256_movemask_epi8(ubit) as u32) & keep_mask(offset);
        if inv != 0 {
            let at = block_ptr + inv.trailing_zeros() as usize;
            let b = unsafe { *buf.get_unchecked(at) };
            let before = before_mask(at - block_ptr);
            high = high || ((high_all & keep_mask(offset) & before) != 0);
            if b == b' ' { return SpaceScan::Space(at, high); }
            return SpaceScan::Invalid(());
        }
        high = high || ((high_all & keep_mask(offset)) != 0);
        if total - p >= 32 { p += 32; continue; }
        return SpaceScan::Eof;
    }
    SpaceScan::Eof
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn scan_method_avx2(buf: &[u8], start: usize) -> MethodScan {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lo_vec = _mm256_set1_epi8(0x0f);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut p = start;
    while p < total {
        let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
        let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
        let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
        let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
        let inv = (_mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32) & keep_mask(offset);
        if inv != 0 {
            let at = block_ptr + inv.trailing_zeros() as usize;
            let b = unsafe { *buf.get_unchecked(at) };
            if b == b' ' { return MethodScan::Space(at); }
            return MethodScan::Invalid(());
        }
        if total - p >= 32 { p += 32; continue; }
        return MethodScan::Eof;
    }
    MethodScan::Eof
}
#[inline(always)]
pub fn scan_value(buf: &[u8], start: usize, feat: u8, want_high: bool) -> (ValueScan, bool) {
    let total = buf.len();
    let ptr = buf.as_ptr();
    let mut p = start;
    let mut high = false;
    // Inline SWAR 8-byte prefix scan so short/medium reason phrases avoid entering
    // non-inlined scan_value_avx2 while tracking obs-text (>= 0x80) and HTAB.
    let swar_limit = start.saturating_add(64);
    while p + 8 <= total {
        // SAFETY: p + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = ((chunk.wrapping_sub(0x2020_2020_2020_2020) & !chunk)
            | chunk
            | chunk.wrapping_add(0x0101_0101_0101_0101))
            & 0x8080_8080_8080_8080;
        if stop == 0 {
            p += 8;
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if p >= swar_limit && (feat & crate::simd::runtime::FEAT_AVX2) != 0 && total - p >= 64 {
                let (scan, h) = unsafe { scan_value_avx2(buf, p, want_high && !high) };
                return (scan, high || h);
            }
            continue;
        }
        let at = p + (stop.trailing_zeros() as usize) / 8;
        // SAFETY: at < p + 8 <= total.
        let b = unsafe { *ptr.add(at) };
        if b == b'\r' || b == b'\n' {
            return (ValueScan::Eol(at, b == b'\r'), high);
        }
        if b == b'\t' {
            p = at + 1;
            continue;
        }
        if b >= 0x80 {
            if want_high {
                high = true;
            }
            p = at + 1;
            continue;
        }
        return (ValueScan::Invalid(()), high);
    }
    let _ = (feat, swar_limit);
    while p < total {
        // SAFETY: p < total.
        let b = unsafe { *ptr.add(p) };
        if b == b'\r' || b == b'\n' {
            return (ValueScan::Eol(p, b == b'\r'), high);
        }
        if !is_header_value_token(b) {
            return (ValueScan::Invalid(()), high);
        }
        if want_high && b >= 0x80 {
            high = true;
        }
        p += 1;
    }
    (ValueScan::Eof, high)
}
#[inline(always)]
pub fn scan_uri(buf: &[u8], start: usize, feat: u8) -> SpaceScan {
    let total = buf.len();
    let ptr = buf.as_ptr();
    let mut p = start;
    let mut high = false;
    // Inline SWAR 8-byte prefix scan so short/medium paths avoid entering
    // non-inlined scan_uri_avx2 while preserving has_high for UTF-8 validation.
    let swar_limit = start.saturating_add(64);
    while p + 8 <= total {
        // SAFETY: p + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = ((chunk.wrapping_sub(0x2121_2121_2121_2121) & !chunk)
            | chunk
            | chunk.wrapping_add(0x0101_0101_0101_0101))
            & 0x8080_8080_8080_8080;
        if stop == 0 {
            p += 8;
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if p >= swar_limit && (feat & crate::simd::runtime::FEAT_AVX2) != 0 && total - p >= 64 {
                return match unsafe { scan_uri_avx2(buf, p) } {
                    SpaceScan::Space(at, h) => SpaceScan::Space(at, high || h),
                    other => other,
                };
            }
            continue;
        }
        let at = p + (stop.trailing_zeros() as usize) / 8;
        // SAFETY: at < p + 8 <= total.
        let b = unsafe { *ptr.add(at) };
        if b == b' ' {
            return SpaceScan::Space(at, high);
        }
        if b >= 0x80 {
            high = true;
            p = at + 1;
            continue;
        }
        return SpaceScan::Invalid(());
    }
    let _ = (feat, swar_limit);
    while p < total {
        // SAFETY: p < total.
        let b = unsafe { *ptr.add(p) };
        if b == b' ' { return SpaceScan::Space(p, high); }
        if !is_uri_token(b) { return SpaceScan::Invalid(()); }
        if b >= 0x80 { high = true; }
        p += 1;
    }
    SpaceScan::Eof
}
#[inline(always)]
pub fn scan_method(buf: &[u8], start: usize, feat: u8) -> MethodScan {
    let total = buf.len();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if (feat & crate::simd::runtime::FEAT_AVX2) != 0 && total >= 32 {
            return unsafe { scan_method_avx2(buf, start) };
        }
    }
    let _ = feat;
    let mut p = start;
    while p < total {
        let b = buf[p];
        if b == b' ' { return MethodScan::Space(p); }
        if !is_method_token(b) { return MethodScan::Invalid(()); }
        p += 1;
    }
    MethodScan::Eof
}
/// # Safety
/// Caller must ensure `count < dst_len` and `dst_ptr.add(count)` is valid for writes.
#[inline(always)]
pub unsafe fn write_header<'a>(dst_ptr: *mut Header<'a>, dst_len: usize, count: usize, name: &'a str, value: &'a [u8]) {
    debug_assert!(count < dst_len);
    let _ = dst_len;
    unsafe { dst_ptr.add(count).write(Header { name, value }); }
}
#[inline]
pub fn skip_empty_lines(buf: &[u8], pos: &mut usize) -> Result<()> {
    loop {
        if *pos >= buf.len() { return Ok(Status::Partial); }
        let b = buf[*pos];
        if b == b'\r' {
            if *pos + 1 >= buf.len() { return Ok(Status::Partial); }
            if buf[*pos + 1] != b'\n' { return Err(Error::NewLine); }
            *pos += 2;
            continue;
        }
        if b == b'\n' { *pos += 1; continue; }
        return Ok(Status::Complete(()));
    }
}
#[inline]
pub fn skip_spaces(buf: &[u8], pos: &mut usize) -> Result<()> {
    loop {
        if *pos >= buf.len() { return Ok(Status::Partial); }
        if buf[*pos] == b' ' { *pos += 1; continue; }
        return Ok(Status::Complete(()));
    }
}
#[inline]
pub fn parse_version_at(buf: &[u8], pos: &mut usize) -> Result<u8> {
    if buf.len() - *pos >= 8 {
        let chunk: [u8; 8] = buf[*pos..*pos + 8].try_into().unwrap();
        let v = u64::from_ne_bytes(chunk);
        if v == u64::from_ne_bytes(*b"HTTP/1.0") { *pos += 8; return Ok(Status::Complete(0)); }
        if v == u64::from_ne_bytes(*b"HTTP/1.1") { *pos += 8; return Ok(Status::Complete(1)); }
        return Err(Error::Version);
    }
    let prefix = b"HTTP/1.";
    let rem = buf.len() - *pos;
    let mut i = 0;
    while i < rem {
        if buf[*pos + i] != prefix[i] { return Err(Error::Version); }
        i += 1;
    }
    Ok(Status::Partial)
}
#[inline]
pub fn read_newline(buf: &[u8], pos: &mut usize) -> Result<()> {
    if *pos >= buf.len() { return Ok(Status::Partial); }
    let b = buf[*pos];
    if b == b'\r' {
        if *pos + 1 >= buf.len() { return Ok(Status::Partial); }
        if buf[*pos + 1] != b'\n' { return Err(Error::NewLine); }
        *pos += 2;
        return Ok(Status::Complete(()));
    }
    if b == b'\n' { *pos += 1; return Ok(Status::Complete(())); }
    Err(Error::NewLine)
}
