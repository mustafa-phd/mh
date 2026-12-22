use crate::simd::swar::{
    HeaderScanner, SwarHeaderScanner, SwarNameScan, SwarValueScan,
};
use crate::{
    Error, Header, Result, Status, is_header_name_token, is_header_value_token,
    is_method_token, is_uri_token,
};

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
pub fn scan_value(buf: &[u8], start: usize, feat: u8) -> (ValueScan, bool) {
    let total = buf.len();
    let ptr = buf.as_ptr();
    let mut p = start;
    let mut high = false;
    // Phase 1: bounded 64-byte SWAR prefix loop with zero AVX2/feat checks inside
    // so all three 64-bit SWAR constants stay in registers.
    let prefix_end = start.saturating_add(64).min(total);
    while p + 8 <= prefix_end {
        // SAFETY: p + 8 <= prefix_end <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = ((chunk.wrapping_sub(0x2020_2020_2020_2020) & !chunk)
            | chunk
            | chunk.wrapping_add(0x0101_0101_0101_0101))
            & 0x8080_8080_8080_8080;
        if stop == 0 {
            p += 8;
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
            high = true;
            p = at + 1;
            continue;
        }
        return (ValueScan::Invalid(()), high);
    }
    // Phase 2: single post-prefix AVX2 handoff check for long values.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if (feat & crate::simd::FEAT_AVX2) != 0 && total - p >= 64 {
        let (scan, h) = unsafe { scan_value_avx2(buf, p, !high) };
        return (scan, high || h);
    }
    let _ = feat;
    // Phase 3: clean SWAR continuation loop + scalar tail.
    while p + 8 <= total {
        // SAFETY: p + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = ((chunk.wrapping_sub(0x2020_2020_2020_2020) & !chunk)
            | chunk
            | chunk.wrapping_add(0x0101_0101_0101_0101))
            & 0x8080_8080_8080_8080;
        if stop == 0 {
            p += 8;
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
            high = true;
            p = at + 1;
            continue;
        }
        return (ValueScan::Invalid(()), high);
    }
    while p < total {
        // SAFETY: p < total.
        let b = unsafe { *ptr.add(p) };
        if b == b'\r' || b == b'\n' {
            return (ValueScan::Eol(p, b == b'\r'), high);
        }
        if !is_header_value_token(b) {
            return (ValueScan::Invalid(()), high);
        }
        if b >= 0x80 {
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
    // Phase 1: bounded 64-byte SWAR prefix loop with zero AVX2/feat checks inside.
    let prefix_end = start.saturating_add(64).min(total);
    while p + 8 <= prefix_end {
        // SAFETY: p + 8 <= prefix_end <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = crate::span::path_stop_mask(chunk);
        if stop == 0 {
            p += 8;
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
    // Phase 2: single post-prefix AVX2 handoff check for long URIs.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if (feat & crate::simd::FEAT_AVX2) != 0 && total - p >= 64 {
        return match unsafe { scan_uri_avx2(buf, p) } {
            SpaceScan::Space(at, h) => SpaceScan::Space(at, high || h),
            other => other,
        };
    }
    let _ = feat;
    // Phase 3: clean SWAR continuation loop + scalar tail.
    while p + 8 <= total {
        // SAFETY: p + 8 <= total.
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(p) as *const u64) }.to_le();
        let stop = crate::span::path_stop_mask(chunk);
        if stop == 0 {
            p += 8;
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
        if (feat & crate::simd::FEAT_AVX2) != 0 && total >= 32 {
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

#[inline(always)]
pub fn parse_request_core<'b, const DEFAULT_CFG: bool>(
    method_out: &mut Option<&'b str>,
    path_out: &mut Option<&'b str>,
    version_out: &mut Option<u8>,
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst: (*mut Header<'b>, usize),
) -> Result<(usize, usize)> {
    let (dst_ptr, dst_len) = dst;
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
    const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

    *method_out = None;
    *path_out = None;
    *version_out = None;

    let mut pos = 0usize;
    let method: &'b str = if buf.len() >= 4
        && unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const u32) }.to_le() == GET_SP
    {
        pos = 4;
        // SAFETY: bytes 0..3 are "GET", valid ASCII/UTF-8.
        unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(0..3)) }
    } else {
        match skip_empty_lines(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
        if pos >= buf.len() {
            return Ok(Status::Partial);
        }
        if let Some((mlen, mws)) = crate::span::match_known_method(buf, pos) {
            // SAFETY: match_known_method guarantees pos + mlen <= buf.len() and ASCII bytes.
            let m = unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(pos..pos + mlen)) };
            pos += mws;
            m
        } else {
            match scan_method(buf, pos, feat) {
                MethodScan::Space(sp) => {
                    if sp == pos {
                        return Err(Error::Token);
                    }
                    // SAFETY: scan_method guarantees pos <= sp < buf.len() and ASCII token bytes.
                    let m = unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(pos..sp)) };
                    pos = sp + 1;
                    m
                }
                MethodScan::Invalid(_) => return Err(Error::Token),
                MethodScan::Eof => return Ok(Status::Partial),
            }
        }
    };
    *method_out = Some(method);
    if !DEFAULT_CFG && cfg.multi_req {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    let path: &'b str = match scan_uri(buf, pos, feat) {
        SpaceScan::Space(sp, has_high) => {
            if sp == pos {
                return Err(Error::Token);
            }
            // SAFETY: scan_uri guarantees pos <= sp < buf.len().
            let slice = unsafe { buf.get_unchecked(pos..sp) };
            let p = if has_high {
                match core::str::from_utf8(slice) {
                    Ok(s) => s,
                    Err(_) => return Err(Error::Token),
                }
            } else {
                unsafe { core::str::from_utf8_unchecked(slice) }
            };
            pos = sp + 1;
            p
        }
        SpaceScan::Invalid(_) => return Err(Error::Token),
        SpaceScan::Eof => return Ok(Status::Partial),
    };
    *path_out = Some(path);
    if !DEFAULT_CFG && cfg.multi_req {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    if buf.len() - pos >= 10 {
        // SAFETY: buf.len() - pos >= 10, so pos..pos+10 is in bounds.
        let v = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos) as *const u64) }.to_le();
        if (v ^ H10) & !(1u64 << 56) != 0 {
            return Err(Error::Version);
        }
        let version = ((v >> 56) & 1) as u8;
        *version_out = Some(version);
        let nl = unsafe { core::ptr::read_unaligned(buf.as_ptr().add(pos + 8) as *const u16) }.to_le();
        if nl == CRLF {
            pos += 10;
        } else if (nl as u8) == b'\n' {
            pos += 9;
        } else {
            return Err(Error::NewLine);
        }
    } else {
        let version: u8 = match parse_version_at(buf, &mut pos) {
            Ok(Status::Complete(v)) => v,
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        };
        *version_out = Some(version);
        match read_newline(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    if DEFAULT_CFG {
        parse_headers_simd(buf, pos, dst_ptr, dst_len, feat)
    } else {
        parse_headers_with_cfg(buf, pos, dst_ptr, dst_len, cfg, feat)
    }
}

#[inline(always)]
pub fn parse_response_core<'b, const DEFAULT_CFG: bool>(
    version_out: &mut Option<u8>,
    code_out: &mut Option<u16>,
    reason_out: &mut Option<&'b str>,
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst: (*mut Header<'b>, usize),
) -> Result<(usize, usize)> {
    let (dst_ptr, dst_len) = dst;
    const RESP_200_OK_16: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");

    *version_out = None;
    *code_out = None;
    *reason_out = None;

    if (DEFAULT_CFG || !cfg.multi_resp)
        && buf.len() >= 17
        && unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const u128) }.to_le() == RESP_200_OK_16
        && unsafe { *buf.get_unchecked(16) } == b'\n'
    {
        *version_out = Some(1);
        *code_out = Some(200);
        // SAFETY: bytes 13..15 are "OK", valid ASCII/UTF-8.
        *reason_out = Some(unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(13..15)) });
        return if DEFAULT_CFG {
            parse_headers_simd(buf, 17, dst_ptr, dst_len, feat)
        } else {
            parse_headers_with_cfg(buf, 17, dst_ptr, dst_len, cfg, feat)
        };
    }

    let mut pos = 0usize;
    match skip_empty_lines(buf, &mut pos) {
        Ok(Status::Complete(())) => {}
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    let version: u8 = match parse_version_at(buf, &mut pos) {
        Ok(Status::Complete(v)) => v,
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    };
    *version_out = Some(version);
    if pos >= buf.len() {
        return Ok(Status::Partial);
    }
    // SAFETY: pos < buf.len(), checked above.
    if unsafe { *buf.get_unchecked(pos) } != b' ' {
        return Err(Error::Version);
    }
    pos += 1;
    if !DEFAULT_CFG && cfg.multi_resp {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    let code: u16 = if buf.len() - pos >= 3 {
        // SAFETY: buf.len() - pos >= 3, so pos..pos+3 are in bounds.
        let Some(c) = crate::span::parse_status_code_3(
            unsafe { *buf.get_unchecked(pos) },
            unsafe { *buf.get_unchecked(pos + 1) },
            unsafe { *buf.get_unchecked(pos + 2) },
        ) else {
            return Err(Error::Status);
        };
        pos += 3;
        c
    } else {
        for &b in &buf[pos..] {
            if !b.is_ascii_digit() {
                return Err(Error::Status);
            }
        }
        return Ok(Status::Partial);
    };
    *code_out = Some(code);
    if pos >= buf.len() {
        return Ok(Status::Partial);
    }
    // SAFETY: pos < buf.len(), checked above.
    let b = unsafe { *buf.get_unchecked(pos) };
    if b == b' ' {
        pos += 1;
        if !DEFAULT_CFG && cfg.multi_resp {
            match skip_spaces(buf, &mut pos) {
                Ok(Status::Complete(())) => {}
                Ok(Status::Partial) => return Ok(Status::Partial),
                Err(e) => return Err(e),
            }
        }
        let reason_start = pos;
        let (scan, has_high) = scan_value(buf, reason_start, feat);
        let (eol_pos, is_cr) = match scan {
            ValueScan::Eol(e, c) => (e, c),
            ValueScan::Invalid(_) => return Err(Error::Status),
            ValueScan::Eof => return Ok(Status::Partial),
        };
        let after = if is_cr {
            if eol_pos + 1 >= buf.len() {
                return Ok(Status::Partial);
            }
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' {
                return Err(Error::Status);
            }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let reason: &'b str = if has_high {
            ""
        } else {
            // SAFETY: scan_value verified reason_start <= eol_pos < buf.len() and all bytes < 0x80.
            unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(reason_start..eol_pos)) }
        };
        *reason_out = Some(reason);
        pos = after;
    } else if b == b'\r' {
        if pos + 1 >= buf.len() {
            return Ok(Status::Partial);
        }
        if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' {
            return Err(Error::Status);
        }
        *reason_out = Some("");
        pos += 2;
    } else if b == b'\n' {
        *reason_out = Some("");
        pos += 1;
    } else {
        return Err(Error::Status);
    }
    if DEFAULT_CFG {
        parse_headers_simd(buf, pos, dst_ptr, dst_len, feat)
    } else {
        parse_headers_with_cfg(buf, pos, dst_ptr, dst_len, cfg, feat)
    }
}

#[inline]
fn trim_end_slow(buf: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && (buf[e - 1] == b' ' || buf[e - 1] == b'\t' || buf[e - 1] == b'\r' || buf[e - 1] == b'\n') { e -= 1; }
    e
}

#[inline(always)]
fn trim_end(buf: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    // SAFETY: Caller validated every byte in [start, end) as a header value byte,
    // which rejects all bytes <= 32 except SP (32) and HTAB (9).
    while e > start && unsafe { *buf.get_unchecked(e - 1) } <= 32 {
        e -= 1;
    }
    e
}

#[inline(always)]
fn skip_ows_before_eol(buf: &[u8], colon: usize, eol_pos: usize) -> usize {
    // Branchless fast path for the common case: single SP after ':'.
    // buf[eol_pos] is CR or LF (!= ' '), so this never steps past eol_pos.
    // All bytes in [colon + 1, eol_pos) are validated header value bytes,
    // so <= b' ' is exact for SP (32) and HTAB (9).
    let mut vstart = colon + 1;
    vstart += (unsafe { *buf.get_unchecked(vstart) } == b' ') as usize;
    if vstart < eol_pos && unsafe { *buf.get_unchecked(vstart) } <= b' ' {
        vstart += 1;
        while vstart < eol_pos && unsafe { *buf.get_unchecked(vstart) } <= b' ' {
            vstart += 1;
        }
    }
    vstart
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HDR_PARTIAL: u64 = u64::MAX;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HDR_ERR_NAME: u64 = u64::MAX - 1;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HDR_ERR_VALUE: u64 = u64::MAX - 2;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HDR_ERR_NEWLINE: u64 = u64::MAX - 3;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const HDR_ERR_TOO_MANY: u64 = u64::MAX - 4;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
fn encode_strict_hdr_ok(pos: usize, rem: usize) -> u64 {
    (pos as u32 as u64) | ((rem as u32 as u64) << 32)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
fn decode_strict_hdr_res(r: u64, dst_len: usize) -> Result<(usize, usize)> {
    if r >= HDR_ERR_TOO_MANY {
        match r {
            HDR_PARTIAL => Ok(Status::Partial),
            HDR_ERR_NAME => Err(Error::HeaderName),
            HDR_ERR_VALUE => Err(Error::HeaderValue),
            HDR_ERR_NEWLINE => Err(Error::NewLine),
            _ => Err(Error::TooManyHeaders),
        }
    } else {
        let pos = (r as u32) as usize;
        let rem = (r >> 32) as usize;
        Ok(Status::Complete((pos, dst_len - rem)))
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! strict_tier_loop {
    ($buf:ident, $ptr:ident, $total:ident, $pos:ident, $dst_ptr:ident, $dst_len:ident, $block_end:ident, $block_w:expr, $bad_name_mask:ident, $bad_val_mask:ident) => {{
        const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
        let mut hcur = $dst_ptr;
        // SAFETY: caller guarantees $dst_ptr points to at least $dst_len writable Header slots.
        let hend = unsafe { $dst_ptr.add($dst_len) };
        loop {
            if $pos >= $total {
                return HDR_PARTIAL;
            }
            // SAFETY: pos < total, checked above.
            let b0 = unsafe { *$buf.get_unchecked($pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if $pos + 1 >= $total {
                        return HDR_PARTIAL;
                    }
                    if unsafe { *$buf.get_unchecked($pos + 1) } != b'\n' {
                        return HDR_ERR_NEWLINE;
                    }
                    $pos += 2;
                    // SAFETY: hcur <= hend and both are derived from $dst_ptr.
                    let rem = unsafe { hend.offset_from(hcur) as usize };
                    return encode_strict_hdr_ok($pos, rem);
                }
                if b0 == b'\n' {
                    $pos += 1;
                    // SAFETY: hcur <= hend and both are derived from $dst_ptr.
                    let rem = unsafe { hend.offset_from(hcur) as usize };
                    return encode_strict_hdr_ok($pos, rem);
                }
                return HDR_ERR_NAME;
            }
            let line_start = $pos;
            let colon: usize;
            {
                let mut sp = line_start;
                loop {
                    // ':' is not a tchar, so bad_name_mask already has a set bit at ':'.
                    ensure_name!(sp);
                    let off = $block_w - ($block_end - sp);
                    let comb = $bad_name_mask >> off;
                    if comb != 0 {
                        let idx = comb.trailing_zeros() as usize;
                        // SAFETY: sp + idx < block_end <= total.
                        if unsafe { *$buf.get_unchecked(sp + idx) } == b':' {
                            colon = sp + idx;
                            break;
                        }
                        return HDR_ERR_NAME;
                    }
                    if $block_end >= $total {
                        return HDR_PARTIAL;
                    }
                    sp = $block_end;
                }
            }
            if colon == line_start {
                return HDR_ERR_NAME;
            }
            if colon + 1 >= $total {
                return HDR_PARTIAL;
            }
            // Scan EOL from colon + 1 before OWS skipping: SP and HTAB are never
            // flagged in bad_val_mask, so EOL tzcnt does not wait on OWS loads.
            let eol_pos: usize;
            let next_pos: usize;
            {
                let mut sp = colon + 1;
                loop {
                    ensure_value!(sp);
                    let off = $block_w - ($block_end - sp);
                    let comb = $bad_val_mask >> off;
                    if comb != 0 {
                        let idx = comb.trailing_zeros() as usize;
                        let at = sp + idx;
                        if at + 1 < $total {
                            // SAFETY: at + 1 < total, so at..at+2 is in bounds.
                            let w = unsafe { core::ptr::read_unaligned($ptr.add(at) as *const u16) }.to_le();
                            if w == CRLF {
                                eol_pos = at;
                                next_pos = at + 2;
                                break;
                            }
                            if (w as u8) == b'\n' {
                                eol_pos = at;
                                next_pos = at + 1;
                                break;
                            }
                            return HDR_ERR_VALUE;
                        }
                        // SAFETY: at < block_end <= total.
                        let eb = unsafe { *$buf.get_unchecked(at) };
                        if eb == b'\n' {
                            eol_pos = at;
                            next_pos = at + 1;
                            break;
                        }
                        if eb == b'\r' {
                            return HDR_PARTIAL;
                        }
                        return HDR_ERR_VALUE;
                    }
                    if $block_end >= $total {
                        return HDR_PARTIAL;
                    }
                    sp = $block_end;
                }
            }
            let vstart = skip_ows_before_eol($buf, colon, eol_pos);
            let vend = trim_end($buf, vstart, eol_pos);
            if hcur >= hend {
                return HDR_ERR_TOO_MANY;
            }
            // SAFETY: line_start..colon contains only ASCII tchars; vstart..vend <= total;
            // hcur < hend was checked above.
            let name = unsafe { core::str::from_utf8_unchecked($buf.get_unchecked(line_start..colon)) };
            let value = unsafe { $buf.get_unchecked(vstart..vend) };
            unsafe {
                hcur.write(Header { name, value });
                hcur = hcur.add(1);
            }
            $pos = next_pos;
        }
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
#[inline(never)]
unsafe fn parse_headers_avx512_packed<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> u64 {
    use core::arch::x86_64::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let le32_vec = _mm512_set1_epi8(32i8);
    let tab_vec = _mm512_set1_epi8(9i8);
    let del_vec = _mm512_set1_epi8(127i8);
    let lo_vec = _mm512_set1_epi8(15i8);
    let zero_vec = _mm512_setzero_si512();
    let tchar_a_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm512_broadcast_i32x4(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u64;
    let mut bad_val_mask = 0u64;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 64 { $p } else { total - 64 };
                block_end = bp + 64;
                let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
                cur_dat = dat;
                let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                mask_state |= 1;
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                loop {
                    let is_full = total - $p >= 64;
                    let bp = if is_full { $p } else { total - 64 };
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(bp) as *const __m512i) };
                    let m = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    if is_full && m == 0 {
                        $p += 64;
                        if $p >= total {
                            return HDR_PARTIAL;
                        }
                        continue;
                    }
                    block_end = bp + 64;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                bad_val_mask = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                mask_state |= 2;
            }
        }};
    }
    let mut pos = start;
    strict_tier_loop!(buf, ptr, total, pos, dst_ptr, dst_len, block_end, 64usize, bad_name_mask, bad_val_mask)
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_headers_avx512<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    decode_strict_hdr_res(unsafe { parse_headers_avx512_packed(buf, start, dst_ptr, dst_len) }, dst_len)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn parse_headers_avx2_packed<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> u64 {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lt20_vec = _mm256_set1_epi8(0x1f);
    let tab_vec = _mm256_set1_epi8(0x09);
    let eq127_vec = _mm256_set1_epi8(0x7f);
    let lo_vec = _mm256_set1_epi8(0x0f);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u32;
    let mut bad_val_mask = 0u32;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 32 { $p } else { total - 32 };
                block_end = bp + 32;
                let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                cur_dat = dat;
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                mask_state |= 1;
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                loop {
                    let is_full = total - $p >= 32;
                    let bp = if is_full { $p } else { total - 32 };
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(bp) as *const __m256i) };
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    let m = _mm256_movemask_epi8(bad_v) as u32;
                    if is_full && m == 0 {
                        $p += 32;
                        if $p >= total {
                            return HDR_PARTIAL;
                        }
                        continue;
                    }
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                mask_state |= 2;
            }
        }};
    }
    let mut pos = start;
    strict_tier_loop!(buf, ptr, total, pos, dst_ptr, dst_len, block_end, 32usize, bad_name_mask, bad_val_mask)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_headers_avx2<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    decode_strict_hdr_res(unsafe { parse_headers_avx2_packed(buf, start, dst_ptr, dst_len) }, dst_len)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
#[inline(never)]
unsafe fn parse_headers_sse42_packed<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> u64 {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let total = buf.len();
    let ptr = buf.as_ptr();
    let lt20_vec = _mm_set1_epi8(0x1f);
    let tab_vec = _mm_set1_epi8(0x09);
    let eq127_vec = _mm_set1_epi8(0x7f);
    let lo_vec = _mm_set1_epi8(0x0f);
    let zero_vec = _mm_setzero_si128();
    let tchar_a_vec = unsafe { _mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i) };
    let tchar_b_vec = unsafe { _mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i) };
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u16;
    let mut bad_val_mask = 0u16;
    // Bit 0 = bad_name_mask valid for cur_dat; bit 1 = bad_val_mask valid for cur_dat.
    let mut mask_state: u8 = 0;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) {
                let bp = if total - $p >= 16 { $p } else { total - 16 };
                block_end = bp + 16;
                let dat = unsafe { _mm_loadu_si128(ptr.add(bp) as *const __m128i) };
                cur_dat = dat;
                let hi = _mm_and_si128(_mm_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm_and_si128(_mm_shuffle_epi8(tchar_a_vec, dat), _mm_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(tchar_ok, zero_vec)) as u16;
                mask_state = 1;
            } else if (mask_state & 1) == 0 {
                let dat = cur_dat;
                let hi = _mm_and_si128(_mm_srli_epi16::<4>(dat), lo_vec);
                let tchar_ok = _mm_and_si128(_mm_shuffle_epi8(tchar_a_vec, dat), _mm_shuffle_epi8(tchar_b_vec, hi));
                bad_name_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(tchar_ok, zero_vec)) as u16;
                mask_state |= 1;
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:ident) => {{
            if !($p < block_end) {
                loop {
                    let is_full = total - $p >= 16;
                    let bp = if is_full { $p } else { total - 16 };
                    let dat = unsafe { _mm_loadu_si128(ptr.add(bp) as *const __m128i) };
                    let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm_cmpeq_epi8(dat, tab_vec);
                    let del = _mm_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm_or_si128(_mm_andnot_si128(tab, lt20), del);
                    let m = _mm_movemask_epi8(bad_v) as u16;
                    if is_full && m == 0 {
                        $p += 16;
                        if $p >= total {
                            return HDR_PARTIAL;
                        }
                        continue;
                    }
                    block_end = bp + 16;
                    cur_dat = dat;
                    bad_val_mask = m;
                    mask_state = 2;
                    break;
                }
            } else if (mask_state & 2) == 0 {
                let dat = cur_dat;
                let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(dat, lt20_vec), dat);
                let tab = _mm_cmpeq_epi8(dat, tab_vec);
                let del = _mm_cmpeq_epi8(dat, eq127_vec);
                let bad_v = _mm_or_si128(_mm_andnot_si128(tab, lt20), del);
                bad_val_mask = _mm_movemask_epi8(bad_v) as u16;
                mask_state |= 2;
            }
        }};
    }
    let mut pos = start;
    strict_tier_loop!(buf, ptr, total, pos, dst_ptr, dst_len, block_end, 16usize, bad_name_mask, bad_val_mask)
}

/// Shared strict header parsing loop parameterized by `HeaderScanner` so
/// SWAR, SSE4.2, and NEON share one source of truth with zero overhead.
///
/// # Safety
/// - `dst_ptr` must be valid for up to `dst_len` writes of `Header`.
/// - Any target features required by `S` must be enabled in the caller.
#[inline(always)]
unsafe fn parse_headers_with<'a, S: HeaderScanner>(
    buf: &'a [u8],
    start: usize,
    dst_ptr: *mut Header<'a>,
    dst_len: usize,
) -> Result<(usize, usize)> {
    let total = buf.len();
    let mut pos = start;
    let mut count = 0usize;
    loop {
        if pos >= total { return Ok(Status::Partial); }
        let b0 = unsafe { *buf.get_unchecked(pos) };
        if b0 < 32 {
            if b0 == b'\r' {
                if pos + 1 >= total { return Ok(Status::Partial); }
                if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::NewLine); }
                pos += 2;
                return Ok(Status::Complete((pos, count)));
            }
            if b0 == b'\n' { pos += 1; return Ok(Status::Complete((pos, count))); }
            return Err(Error::HeaderName);
        }
        let line_start = pos;
        let colon = match unsafe { S::scan_name(buf, pos) } {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::HeaderName),
            SwarNameScan::Eof => return Ok(Status::Partial),
        };
        if colon == line_start { return Err(Error::HeaderName); }
        if colon + 1 >= total { return Ok(Status::Partial); }
        let (eol_pos, is_cr) = match unsafe { S::scan_value(buf, colon + 1) } {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::HeaderValue),
            SwarValueScan::Eof => return Ok(Status::Partial),
        };
        let next_pos = if is_cr {
            if eol_pos + 1 >= total { return Ok(Status::Partial); }
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' { return Err(Error::HeaderValue); }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let vstart = skip_ows_before_eol(buf, colon, eol_pos);
        let vend = trim_end(buf, vstart, eol_pos);
        if count >= dst_len { return Err(Error::TooManyHeaders); }
        let name = unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(line_start..colon)) };
        let value = unsafe { buf.get_unchecked(vstart..vend) };
        unsafe { write_header(dst_ptr, dst_len, count, name, value); }
        count += 1;
        pos = next_pos;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_headers_sse42<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    if buf.len() >= 16 {
        decode_strict_hdr_res(unsafe { parse_headers_sse42_packed(buf, start, dst_ptr, dst_len) }, dst_len)
    } else {
        parse_headers_swar(buf, start, dst_ptr, dst_len)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn parse_headers_neon<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    // SAFETY: caller upholds `dst_ptr`/`dst_len`, and `neon` is enabled here.
    unsafe { parse_headers_with::<crate::simd::swar::NeonHeaderScanner>(buf, start, dst_ptr, dst_len) }
}

fn parse_headers_swar<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    // SAFETY: caller upholds `dst_ptr`/`dst_len`; `SwarHeaderScanner` requires no target features.
    unsafe { parse_headers_with::<SwarHeaderScanner>(buf, start, dst_ptr, dst_len) }
}

#[inline(always)]
pub fn parse_headers_simd<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize, feat: u8) -> Result<(usize, usize)> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if (buf.len() as u64) > (u32::MAX as u64) || dst_len > (u32::MAX as usize - 5) {
        return parse_headers_swar(buf, start, dst_ptr, dst_len);
    }
    crate::simd::dispatch_simd!(
        @feat feat,
        buf.len(),
        avx512(64): return unsafe { parse_headers_avx512(buf, start, dst_ptr, dst_len) },
        avx2(32): return unsafe { parse_headers_avx2(buf, start, dst_ptr, dst_len) },
        sse42(16): return unsafe { parse_headers_sse42(buf, start, dst_ptr, dst_len) },
        neon(16): return unsafe { parse_headers_neon(buf, start, dst_ptr, dst_len) },
    );
    parse_headers_swar(buf, start, dst_ptr, dst_len)
}
#[inline(always)]
pub fn parse_headers_with_cfg<'a>(
    buf: &'a [u8],
    mut start: usize,
    dst_ptr: *mut Header<'a>,
    dst_len: usize,
    cfg: Cfg,
    feat: u8,
) -> Result<(usize, usize)> {
    if cfg.is_header_simd() {
        if cfg.space_before_first {
            while start < buf.len() && (buf[start] == b' ' || buf[start] == b'\t') {
                start += 1;
            }
        }
        parse_headers_simd(buf, start, dst_ptr, dst_len, feat)
    } else {
        parse_headers_scalar(buf, start, dst_ptr, dst_len, cfg)
    }
}
pub fn parse_headers_scalar<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize, cfg: Cfg) -> Result<(usize, usize)> {
    let mut pos = start;
    let mut count = 0usize;
    'headers: loop {
        if pos >= buf.len() { return Ok(Status::Partial); }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= buf.len() { return Ok(Status::Partial); }
            if buf[pos + 1] != b'\n' { return Err(Error::NewLine); }
            pos += 2;
            return Ok(Status::Complete((pos, count)));
        }
        if b == b'\n' { pos += 1; return Ok(Status::Complete((pos, count))); }
        if !is_header_name_token(b) {
            if cfg.space_before_first && count == 0 && (b == b' ' || b == b'\t') {
                while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') { pos += 1; }
                continue 'headers;
            }
            if !cfg.ignore { return Err(Error::HeaderName); }
            skip_invalid_line(buf, &mut pos, Error::HeaderName)?;
            continue 'headers;
        }
        let line_start = pos;
        let mut name_end = line_start;
        let mut colon_pos: Option<usize> = None;
        let mut name_err: Option<Error> = None;
        let mut p = line_start + 1;
        while p < buf.len() {
            let c = buf[p];
            if is_header_name_token(c) { p += 1; continue; }
            if c == b':' { colon_pos = Some(p); name_end = p; break; }
            if cfg.spaces_after_name && (c == b' ' || c == b'\t') {
                let mut q = p;
                while q < buf.len() && (buf[q] == b' ' || buf[q] == b'\t') { q += 1; }
                if q >= buf.len() { return Ok(Status::Partial); }
                if buf[q] == b':' { colon_pos = Some(q); name_end = line_start + (p - line_start); break; }
                name_err = Some(Error::HeaderName);
                pos = q;
                break;
            }
            name_err = Some(Error::HeaderName);
            pos = p;
            break;
        }
        if name_err.is_some() {
            if !cfg.ignore { return Err(Error::HeaderName); }
            skip_invalid_line(buf, &mut pos, Error::HeaderName)?;
            continue 'headers;
        }
        if colon_pos.is_none() {
            if p >= buf.len() { return Ok(Status::Partial); }
            if !cfg.ignore { return Err(Error::HeaderName); }
            skip_invalid_line(buf, &mut pos, Error::HeaderName)?;
            continue 'headers;
        }
        let colon = colon_pos.unwrap();
        let _ = name_end;
        let name = unsafe { core::str::from_utf8_unchecked(&buf[line_start..name_end]) };
        let mut vpos = colon + 1;
        let mut value_start: usize = 0;
        let mut value_end: usize = 0;
        let mut after: usize = 0;
        let mut value_err: Option<Error> = None;
        let mut value_is_empty = false;
        loop {
            while vpos < buf.len() && (buf[vpos] == b' ' || buf[vpos] == b'\t') { vpos += 1; }
            if vpos >= buf.len() { return Ok(Status::Partial); }
            let c = buf[vpos];
            if is_header_value_token(c) { break; }
            if c == b'\r' {
                if vpos + 1 >= buf.len() { return Ok(Status::Partial); }
                if buf[vpos + 1] != b'\n' { value_err = Some(Error::HeaderValue); break; }
                if cfg.folding {
                    let nxt = vpos + 2;
                    if nxt >= buf.len() { return Ok(Status::Partial); }
                    if buf[nxt] == b' ' || buf[nxt] == b'\t' { vpos = nxt; continue; }
                }
                value_is_empty = true;
                value_start = vpos;
                value_end = vpos;
                after = vpos + 2;
                break;
            }
            if c == b'\n' {
                if cfg.folding {
                    let nxt = vpos + 1;
                    if nxt >= buf.len() { return Ok(Status::Partial); }
                    if buf[nxt] == b' ' || buf[nxt] == b'\t' { vpos = nxt; continue; }
                }
                value_is_empty = true;
                value_start = vpos;
                value_end = vpos;
                after = vpos + 1;
                break;
            }
            value_err = Some(Error::HeaderValue);
            pos = vpos;
            break;
        }
        if value_err.is_some() {
            if !cfg.ignore { return Err(Error::HeaderValue); }
            skip_invalid_line(buf, &mut pos, Error::HeaderValue)?;
            continue 'headers;
        }
        if !value_is_empty {
            value_start = vpos;
            let mut cur = vpos;
            let final_end: usize;
            let final_after: usize;
            loop {
                while cur < buf.len() {
                    let c = buf[cur];
                    if c == b'\r' || c == b'\n' { break; }
                    if !is_header_value_token(c) { value_err = Some(Error::HeaderValue); pos = cur; break; }
                    cur += 1;
                }
                if value_err.is_some() { break; }
                if cur >= buf.len() { return Ok(Status::Partial); }
                let is_cr = buf[cur] == b'\r';
                let eol = cur;
                let mut nxt_after = cur + 1;
                if is_cr {
                    if cur + 1 >= buf.len() { return Ok(Status::Partial); }
                    if buf[cur + 1] != b'\n' { value_err = Some(Error::HeaderValue); pos = cur; break; }
                    nxt_after = cur + 2;
                }
                if cfg.folding {
                    if nxt_after >= buf.len() { return Ok(Status::Partial); }
                    if buf[nxt_after] == b' ' || buf[nxt_after] == b'\t' { cur = nxt_after; continue; }
                }
                final_end = eol;
                final_after = nxt_after;
                value_end = trim_end_slow(buf, value_start, final_end);
                after = final_after;
                break;
            }
            if value_err.is_some() {
                if !cfg.ignore { return Err(Error::HeaderValue); }
                skip_invalid_line(buf, &mut pos, Error::HeaderValue)?;
                continue 'headers;
            }
        }
        if count >= dst_len { return Err(Error::TooManyHeaders); }
        let value = &buf[value_start..value_end];
        unsafe { write_header(dst_ptr, dst_len, count, name, value); }
        count += 1;
        pos = after;
    }
}
fn skip_invalid_line(buf: &[u8], pos: &mut usize, err: Error) -> core::result::Result<(), Error> {
    loop {
        if *pos >= buf.len() { return Ok(()); }
        let b = buf[*pos];
        if b == b'\r' {
            if *pos + 1 >= buf.len() { return Ok(()); }
            if buf[*pos + 1] != b'\n' { return Err(err); }
            *pos += 2;
            return Ok(());
        }
        if b == b'\n' { *pos += 1; return Ok(()); }
        if b == 0 { return Err(err); }
        *pos += 1;
        if *pos >= buf.len() { return Ok(()); }
    }
}

#[cfg(test)]
mod tier_parity_tests {
    use super::*;
    use crate::EMPTY_HEADER;
    use std::string::String;
    use std::vec::Vec;

    type Snap = (Result<(usize, usize)>, Vec<(String, Vec<u8>)>);

    fn snapshot<'a>(res: Result<(usize, usize)>, headers: &[Header<'a>]) -> Snap {
        let parsed = match res {
            Ok(Status::Complete((_, count))) => headers[..count]
                .iter()
                .map(|h| (String::from(h.name), h.value.to_vec()))
                .collect(),
            _ => Vec::new(),
        };
        (res, parsed)
    }

    fn run_scalar(buf: &[u8], start: usize, cap: usize) -> Snap {
        let mut hs = vec![EMPTY_HEADER; cap];
        let res = parse_headers_scalar(buf, start, hs.as_mut_ptr(), cap, Cfg::default());
        snapshot(res, &hs)
    }

    fn assert_all_tiers_match_scalar(buf: &[u8], start: usize, cap: usize) {
        let expected = run_scalar(buf, start, cap);
        macro_rules! check {
            ($label:expr, $call:expr) => {{
                let mut hs = vec![EMPTY_HEADER; cap];
                let res = ($call)(hs.as_mut_ptr());
                assert_eq!(snapshot(res, &hs), expected, "{} mismatch on start={} cap={} buf={:?}", $label, start, cap, buf);
            }};
        }

        check!("SWAR", |p| parse_headers_swar(buf, start, p, cap));
        check!("simd(0)", |p| parse_headers_simd(buf, start, p, cap, 0));
        check!("simd(runtime)", |p| parse_headers_simd(buf, start, p, cap, crate::simd::feature_bits()));

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if crate::simd::has_sse42() {
                check!("SSE4.2", |p| unsafe { parse_headers_sse42(buf, start, p, cap) });
                check!("simd(SSE4.2)", |p| parse_headers_simd(buf, start, p, cap, crate::simd::FEAT_SSE42));
            }
            if crate::simd::has_avx2() {
                if buf.len() >= 32 {
                    check!("AVX2", |p| unsafe { parse_headers_avx2(buf, start, p, cap) });
                }
                check!("simd(AVX2)", |p| parse_headers_simd(buf, start, p, cap, crate::simd::FEAT_AVX2));
            }
        }

        #[cfg(target_arch = "x86_64")]
        if crate::simd::has_avx512() {
            if buf.len() >= 64 {
                check!("AVX-512", |p| unsafe { parse_headers_avx512(buf, start, p, cap) });
            }
            check!("simd(AVX-512)", |p| {
                parse_headers_simd(buf, start, p, cap, crate::simd::FEAT_AVX512 | crate::simd::FEAT_AVX2)
            });
        }

        #[cfg(target_arch = "aarch64")]
        if buf.len() >= 64 {
            check!("NEON", |p| unsafe { parse_headers_neon(buf, start, p, cap) });
        }
    }

    #[test]
    fn test_strict_tiers_valid_and_truncated_prefixes() {
        let cases: &[&[u8]] = &[
            b"\r\n",
            b"\n",
            b"Host: example.com\r\n\r\n",
            b"Host: example.com\n\n",
            b"A: \r\nB:\t\r\nC:no-space\r\nD: \t val\twith\ttabs \t \r\n\r\n",
            b"X-Obs: \x80\xff\xe3\x81\xb2\r\nContent-Length: 42\r\n\r\n",
            b"Host: www.kittyhell.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6)\r\nAccept: */*\r\n\r\n",
        ];
        for &case in cases {
            for len in 0..=case.len() {
                assert_all_tiers_match_scalar(&case[..len], 0, 16);
            }
        }
    }

    #[test]
    fn test_strict_tiers_malformed_and_error_variants() {
        let cases: &[(&[u8], usize)] = &[
            // Leading invalid bytes -> HeaderName / NewLine
            (b"\rX", 4),
            (b"Host: a\r\n\rX", 4),
            (b" Host: a\r\n\r\n", 4),
            (b"\tHost: a\r\n\r\n", 4),
            (b"\x00Host: a\r\n\r\n", 4),
            (b"\x7fHost: a\r\n\r\n", 4),
            (b": value\r\n\r\n", 4),
            (b"(Bad): value\r\n\r\n", 4),
            (b"\x80Bad: value\r\n\r\n", 4),
            // Mid-name invalid bytes -> HeaderName
            (b"Bad Name: value\r\n\r\n", 4),
            (b"Bad(Name): value\r\n\r\n", 4),
            (b"Bad\r\nHost: a\r\n\r\n", 4),
            (b"Bad\nHost: a\r\n\r\n", 4),
            (b"Bad\x00Name: value\r\n\r\n", 4),
            (b"Bad\x80Name: value\r\n\r\n", 4),
            // Value invalid bytes -> HeaderValue
            (b"Host: foo\rbar\r\n\r\n", 4),
            (b"Host: foo\x00bar\r\n\r\n", 4),
            (b"Host: foo\x08bar\r\n\r\n", 4),
            (b"Host: foo\x0bbar\r\n\r\n", 4),
            (b"Host: foo\x1fbar\r\n\r\n", 4),
            (b"Host: foo\x7fbar\r\n\r\n", 4),
            // TooManyHeaders vs malformed/partial ordering
            (b"A: 1\r\nB: 2\r\n\r\n", 0),
            (b"A: 1\r\nB: 2\r\n\r\n", 1),
            (b"A: 1\r\nB: 2\r\n\r\n", 2),
            (b"A: 1\r\nBad Name: 2\r\n\r\n", 1),
            (b"A: 1\r\nB: bad\x00val\r\n\r\n", 1),
            (b"A: 1\r\nB: partial", 1),
        ];
        for &(base, cap) in cases {
            assert_all_tiers_match_scalar(base, 0, cap);
            // Also pad to >= 32 and >= 64 bytes so AVX2 and AVX-512 execute on every malformed case
            for target_len in [32usize, 64usize] {
                if base.len() < target_len {
                    let mut padded = base.to_vec();
                    padded.resize(target_len, b'a');
                    assert_all_tiers_match_scalar(&padded, 0, cap);
                }
            }
        }
    }

    #[test]
    fn test_strict_tiers_boundary_lengths_31_32_63_64() {
        for target_len in [31usize, 32, 33, 63, 64, 65] {
            // Valid header filling exact length: "X: " (3) + val + "\r\n\r\n" (4)
            let vlen = target_len - 7;
            let mut valid = Vec::with_capacity(target_len);
            valid.extend_from_slice(b"X: ");
            valid.resize(3 + vlen, b'v');
            valid.extend_from_slice(b"\r\n\r\n");
            assert_eq!(valid.len(), target_len);
            assert_all_tiers_match_scalar(&valid, 0, 8);

            // Truncated at exact length (missing final \n)
            let mut trunc = valid.clone();
            trunc[target_len - 1] = b'z';
            assert_all_tiers_match_scalar(&trunc, 0, 8);

            // Bad byte in value at the very last byte before \r\n\r\n
            let mut bad_val = valid.clone();
            bad_val[target_len - 5] = 0x7f;
            assert_all_tiers_match_scalar(&bad_val, 0, 8);

            // Long header name crossing 31/32/63/64
            let nlen = target_len - 6; // name + ": v\r\n\r\n" -> wait: ":v\r\n\r\n" is 6
            let mut long_name = vec![b'N'; nlen];
            long_name.extend_from_slice(b":v\r\n\r\n");
            assert_eq!(long_name.len(), target_len);
            assert_all_tiers_match_scalar(&long_name, 0, 8);

            // Non-zero start offset (simulating start-line prefix)
            let mut with_prefix = vec![b'P'; 17];
            with_prefix.extend_from_slice(&valid);
            assert_all_tiers_match_scalar(&with_prefix, 17, 8);
        }
    }

    #[test]
    fn test_strict_tiers_long_values_over_128_and_1024() {
        for vlen in [64usize, 128, 200, 1024, 1200] {
            let mut buf = Vec::with_capacity(vlen + 32);
            buf.extend_from_slice(b"X-Long: ");
            buf.resize(buf.len() + vlen, b'a');
            buf.extend_from_slice(b"\r\nX-Next: ok\r\n\r\n");
            assert_all_tiers_match_scalar(&buf, 0, 8);

            // With HTAB inside the first 128B (exercises SSE4.2 probe TAB fallback)
            let mut with_tab = buf.clone();
            with_tab[20] = b'\t';
            assert_all_tiers_match_scalar(&with_tab, 0, 8);

            // With invalid byte after 128B (exercises SSE4.2 tail + AVX2/AVX-512 ensure_value! loop)
            if vlen >= 200 {
                let mut bad_tail = buf.clone();
                bad_tail[8 + 160] = 0x01;
                assert_all_tiers_match_scalar(&bad_tail, 0, 8);
            }

            // Truncated mid-value
            assert_all_tiers_match_scalar(&buf[..8 + vlen], 0, 8);
        }
    }

    fn run_scalar_cfg(buf: &[u8], start: usize, cap: usize, cfg: Cfg) -> Snap {
        let mut hs = vec![EMPTY_HEADER; cap];
        let res = parse_headers_scalar(buf, start, hs.as_mut_ptr(), cap, cfg);
        snapshot(res, &hs)
    }

    fn assert_with_cfg_matches_scalar(buf: &[u8], start: usize, cap: usize, cfg: Cfg) {
        let expected = run_scalar_cfg(buf, start, cap, cfg);
        let mut feats = vec![0u8, crate::simd::feature_bits()];
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if crate::simd::has_sse42() {
                feats.push(crate::simd::FEAT_SSE42);
            }
            if crate::simd::has_avx2() {
                feats.push(crate::simd::FEAT_AVX2);
            }
        }
        #[cfg(target_arch = "x86_64")]
        if crate::simd::has_avx512() {
            feats.push(crate::simd::FEAT_AVX512 | crate::simd::FEAT_AVX2);
        }
        for feat in feats {
            let mut hs = vec![EMPTY_HEADER; cap];
            let res = parse_headers_with_cfg(buf, start, hs.as_mut_ptr(), cap, cfg, feat);
            assert_eq!(
                snapshot(res, &hs),
                expected,
                "parse_headers_with_cfg mismatch feat={} cfg={:?} start={} cap={} buf={:?}",
                feat,
                cfg,
                start,
                cap,
                buf
            );
        }
    }

    #[test]
    fn test_parse_headers_with_cfg_decoupled_simd_parity() {
        let cfgs = [
            Cfg { multi_req: true, ..Cfg::default() },
            Cfg { multi_resp: true, ..Cfg::default() },
            Cfg { space_before_first: true, ..Cfg::default() },
            Cfg { multi_req: true, space_before_first: true, ..Cfg::default() },
            Cfg { multi_resp: true, space_before_first: true, ..Cfg::default() },
            Cfg { space_before_first: true, ignore: true, ..Cfg::default() },
            Cfg { space_before_first: true, folding: true, ..Cfg::default() },
            Cfg { space_before_first: true, spaces_after_name: true, ..Cfg::default() },
        ];
        assert!(cfgs[0].is_header_simd());
        assert!(cfgs[1].is_header_simd());
        assert!(cfgs[2].is_header_simd());
        assert!(cfgs[3].is_header_simd());
        assert!(cfgs[4].is_header_simd());
        assert!(!cfgs[5].is_header_simd());
        assert!(!cfgs[6].is_header_simd());
        assert!(!cfgs[7].is_header_simd());

        let spaces_64 = vec![b' '; 64];
        let mut long_space_first = vec![b' '; 8];
        long_space_first.extend_from_slice(
            b"Host: example.com\r\nUser-Agent: marbhttp-test/1.0\r\nAccept: */*\r\n\r\n",
        );
        let cases: Vec<&[u8]> = vec![
            b"",
            b"   ",
            b" \t \t",
            &spaces_64,
            b" \t\r\n",
            b" \t\n",
            b" \t\r",
            b" \t\rX",
            b" Host: a\r\n\r\n",
            b"\t \tHost: a\r\nX-Two: b\r\n\r\n",
            b" Host: a\r\n Second: b\r\n\r\n",
            b"Host: a\r\n\tSecond: b\r\n\r\n",
            b" BadName\r\n Host: a\r\n\r\n",
            b" Host : a\r\n\r\n",
            &long_space_first,
        ];

        for cfg in cfgs {
            for &case in &cases {
                for len in 0..=case.len() {
                    assert_with_cfg_matches_scalar(&case[..len], 0, 8, cfg);
                }
                if case.len() < 64 {
                    let mut padded = vec![b'P'; 17];
                    padded.extend_from_slice(case);
                    assert_with_cfg_matches_scalar(&padded, 17, 8, cfg);
                }
            }
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn test_packed_strict_hdr_res_roundtrip_and_boundaries() {
        assert_eq!(decode_strict_hdr_res(HDR_PARTIAL, 16), Ok(Status::Partial));
        assert_eq!(decode_strict_hdr_res(HDR_ERR_NAME, 16), Err(Error::HeaderName));
        assert_eq!(decode_strict_hdr_res(HDR_ERR_VALUE, 16), Err(Error::HeaderValue));
        assert_eq!(decode_strict_hdr_res(HDR_ERR_NEWLINE, 16), Err(Error::NewLine));
        assert_eq!(decode_strict_hdr_res(HDR_ERR_TOO_MANY, 16), Err(Error::TooManyHeaders));

        let max_dst = u32::MAX as usize - 5;
        let max_pos = u32::MAX as usize;
        for &(pos, dst_len, count) in &[
            (0usize, 0usize, 0usize),
            (1, 1, 0),
            (1, 1, 1),
            (703, 64, 10),
            (max_pos, max_dst, 0),
            (max_pos, max_dst, max_dst),
            (max_pos, max_dst, 42),
            (0, max_dst, max_dst - 1),
        ] {
            let rem = dst_len - count;
            let encoded = encode_strict_hdr_ok(pos, rem);
            assert!(encoded < HDR_ERR_TOO_MANY, "encoded collided with sentinel: {encoded:#x}");
            assert_eq!(decode_strict_hdr_res(encoded, dst_len), Ok(Status::Complete((pos, count))));
        }
    }

    #[test]
    fn test_strict_tiers_short_tail_1_to_15_boundaries() {
        // Place the second header's name start so that `block_end - sp` falls in 1..=15
        // after the first header's value triggers `ensure_value!` on both 32B (AVX2) and
        // 64B (AVX-512) windows, with at least a full vector remaining after the second header.
        for window in [32usize, 64usize] {
            for tail in 1usize..=15 {
                // First header value spans into a fresh `ensure_value!` block whose end is
                // `window + (window - tail)` from start of first header, leaving `tail` bytes
                // before `block_end` when the second header begins.
                let prefix = b"X-First: ";
                let first_total = 2 * window - tail;
                let vlen = first_total - prefix.len() - 2; // "\r\n"
                let mut base = Vec::with_capacity(first_total + 160);
                base.extend_from_slice(prefix);
                base.resize(prefix.len() + vlen, b'a');
                base.extend_from_slice(b"\r\n");
                assert_eq!(base.len(), first_total);

                // 1. Valid multi-header with >= 64B remaining after second header
                let mut valid = base.clone();
                valid.extend_from_slice(b"X-Second-Header: some-value\r\n");
                valid.extend_from_slice(b"X-Third: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n");
                assert_all_tiers_match_scalar(&valid, 0, 8);
                // TooManyHeaders with cap=1 (first succeeds, second exceeds cap)
                assert_all_tiers_match_scalar(&valid, 0, 1);
                // Every truncation prefix around the boundary
                for cut in (first_total.saturating_sub(2))..=(first_total + 32).min(valid.len()) {
                    assert_all_tiers_match_scalar(&valid[..cut], 0, 8);
                }

                // 2. Empty value on the boundary header
                let mut empty_val = base.clone();
                empty_val.extend_from_slice(b"X-Empty:   \r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n");
                assert_all_tiers_match_scalar(&empty_val, 0, 8);

                // 3. Invalid name byte on the boundary header (must be HeaderName even when cap=1)
                let mut bad_name = base.clone();
                bad_name.extend_from_slice(b"Bad Name: v\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n");
                assert_all_tiers_match_scalar(&bad_name, 0, 8);
                assert_all_tiers_match_scalar(&bad_name, 0, 1);

                // 4. Invalid value byte on the boundary header (must be HeaderValue even when cap=1)
                let mut bad_val = base.clone();
                bad_val.extend_from_slice(b"X-BadVal: ok\x00bad\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n");
                assert_all_tiers_match_scalar(&bad_val, 0, 8);
                assert_all_tiers_match_scalar(&bad_val, 0, 1);
            }
        }
    }
}
