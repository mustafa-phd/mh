use crate::{Error, Header, Result, Status, is_header_name_token, is_header_value_token, is_method_token, is_uri_token};
#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub spaces_after_name: bool,
    pub folding: bool,
    pub space_before_first: bool,
    pub ignore: bool,
    pub multi_req: bool,
    pub multi_resp: bool,
}
impl Default for Cfg {
    fn default() -> Self { Cfg { spaces_after_name: false, folding: false, space_before_first: false, ignore: false, multi_req: false, multi_resp: false } }
}
impl Cfg {
    pub fn is_simd(&self) -> bool { !self.spaces_after_name && !self.folding && !self.space_before_first && !self.ignore && !self.multi_req && !self.multi_resp }
}
pub enum NameScan { Colon(usize), Eol, Invalid(()), Eof }
pub enum ValueScan { Eol(usize, bool), Invalid(()), Eof }
pub enum SpaceScan { Space(usize, bool), Invalid(()), Eof }
pub enum MethodScan { Space(usize), Invalid(()), Eof }
#[inline]
fn keep_mask(offset: usize) -> u32 { if offset == 0 { u32::MAX } else { !((1u32 << offset) - 1) } }
#[inline]
fn before_mask(n: usize) -> u32 { if n == 0 { 0 } else if n >= 32 { u32::MAX } else { (1u32 << n) - 1 } }
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn scan_name_avx2(buf: &[u8], start: usize) -> NameScan {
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
            if b == b':' { return NameScan::Colon(at); }
            if b == b'\r' || b == b'\n' { return NameScan::Eol; }
            return NameScan::Invalid(());
        }
        if total - p >= 32 { p += 32; continue; }
        return NameScan::Eof;
    }
    NameScan::Eof
}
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
pub fn scan_name(buf: &[u8], start: usize, avx: bool) -> NameScan {
    let total = buf.len();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if avx && total >= 32 { return unsafe { scan_name_avx2(buf, start) }; }
    }
    let _ = avx;
    let mut p = start;
    while p < total {
        let b = buf[p];
        if b == b':' { return NameScan::Colon(p); }
        if b == b'\r' || b == b'\n' { return NameScan::Eol; }
        if !is_header_name_token(b) { return NameScan::Invalid(()); }
        p += 1;
    }
    NameScan::Eof
}
#[inline(always)]
pub fn scan_value(buf: &[u8], start: usize, avx: bool, want_high: bool) -> (ValueScan, bool) {
    let total = buf.len();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if avx && total >= 32 { return unsafe { scan_value_avx2(buf, start, want_high) }; }
    }
    let _ = avx;
    let mut p = start;
    let mut high = false;
    while p < total {
        let b = buf[p];
        if b == b'\r' || b == b'\n' { return (ValueScan::Eol(p, b == b'\r'), high); }
        if !is_header_value_token(b) { return (ValueScan::Invalid(()), high); }
        if want_high && b >= 0x80 { high = true; }
        p += 1;
    }
    (ValueScan::Eof, high)
}
#[inline(always)]
pub fn scan_uri(buf: &[u8], start: usize, avx: bool) -> SpaceScan {
    let total = buf.len();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if avx && total >= 32 { return unsafe { scan_uri_avx2(buf, start) }; }
    }
    let _ = avx;
    let mut p = start;
    let mut high = false;
    while p < total {
        let b = buf[p];
        if b == b' ' { return SpaceScan::Space(p, high); }
        if !is_uri_token(b) { return SpaceScan::Invalid(()); }
        if b >= 0x80 { high = true; }
        p += 1;
    }
    SpaceScan::Eof
}
#[inline(always)]
pub fn scan_method(buf: &[u8], start: usize, avx: bool) -> MethodScan {
    let total = buf.len();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if avx && total >= 32 { return unsafe { scan_method_avx2(buf, start) }; }
    }
    let _ = avx;
    let mut p = start;
    while p < total {
        let b = buf[p];
        if b == b' ' { return MethodScan::Space(p); }
        if !is_method_token(b) { return MethodScan::Invalid(()); }
        p += 1;
    }
    MethodScan::Eof
}
#[inline]
pub unsafe fn write_header<'a>(dst_ptr: *mut Header<'a>, dst_len: usize, count: usize, name: &'a str, value: &'a [u8]) {
    // SAFETY: panic rather than writing past the header array.
    assert!(count < dst_len);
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
