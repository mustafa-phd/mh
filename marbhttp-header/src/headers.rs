use crate::scan::*;
use crate::simd::swar::{swar_name_scan, swar_value_scan, SwarNameScan, SwarValueScan};
use crate::{Error, Header, Result, Status, is_header_name_token, is_header_value_token};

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
macro_rules! strict_tier_loop {
    ($buf:ident, $ptr:ident, $total:ident, $pos:ident, $count:ident, $dst_ptr:ident, $dst_len:ident, $block_ptr:ident, $block_end:ident, $bad_name_mask:ident, $bad_val_mask:ident) => {{
        const CRLF: u16 = u16::from_le_bytes(*b"\r\n");
        loop {
            if $pos >= $total {
                return Ok(Status::Partial);
            }
            // SAFETY: pos < total, checked above.
            let b0 = unsafe { *$buf.get_unchecked($pos) };
            if b0 < 32 {
                if b0 == b'\r' {
                    if $pos + 1 >= $total {
                        return Ok(Status::Partial);
                    }
                    if unsafe { *$buf.get_unchecked($pos + 1) } != b'\n' {
                        return Err(Error::NewLine);
                    }
                    $pos += 2;
                    return Ok(Status::Complete(($pos, $count)));
                }
                if b0 == b'\n' {
                    $pos += 1;
                    return Ok(Status::Complete(($pos, $count)));
                }
                return Err(Error::HeaderName);
            }
            let line_start = $pos;
            let colon: usize;
            {
                let mut sp = line_start;
                loop {
                    // ':' is not a tchar, so bad_name_mask already has a set bit at ':'.
                    ensure_name!(sp);
                    let off = sp - $block_ptr;
                    let comb = $bad_name_mask >> off;
                    if comb != 0 {
                        let idx = comb.trailing_zeros() as usize;
                        // SAFETY: sp + idx < block_end <= total.
                        if unsafe { *$buf.get_unchecked(sp + idx) } == b':' {
                            colon = sp + idx;
                            break;
                        }
                        return Err(Error::HeaderName);
                    }
                    if $block_end >= $total {
                        return Ok(Status::Partial);
                    }
                    sp = $block_end;
                }
            }
            if colon == line_start {
                return Err(Error::HeaderName);
            }
            if colon + 1 >= $total {
                return Ok(Status::Partial);
            }
            // Scan EOL from colon + 1 before OWS skipping: SP and HTAB are never
            // flagged in bad_val_mask, so EOL tzcnt does not wait on OWS loads.
            let eol_pos: usize;
            let next_pos: usize;
            {
                let mut sp = colon + 1;
                loop {
                    ensure_value!(sp);
                    let off = sp - $block_ptr;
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
                            return Err(Error::HeaderValue);
                        }
                        // SAFETY: at < block_end <= total.
                        let eb = unsafe { *$buf.get_unchecked(at) };
                        if eb == b'\n' {
                            eol_pos = at;
                            next_pos = at + 1;
                            break;
                        }
                        if eb == b'\r' {
                            return Ok(Status::Partial);
                        }
                        return Err(Error::HeaderValue);
                    }
                    if $block_end >= $total {
                        return Ok(Status::Partial);
                    }
                    sp = $block_end;
                }
            }
            let vstart = skip_ows_before_eol($buf, colon, eol_pos);
            let vend = trim_end($buf, vstart, eol_pos);
            if $count >= $dst_len {
                return Err(Error::TooManyHeaders);
            }
            // SAFETY: line_start..colon contains only ASCII tchars; vstart..vend <= total.
            let name = unsafe { core::str::from_utf8_unchecked($buf.get_unchecked(line_start..colon)) };
            let value = unsafe { $buf.get_unchecked(vstart..vend) };
            unsafe { write_header($dst_ptr, $dst_len, $count, name, value); }
            $count += 1;
            $pos = next_pos;
        }
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw")]
unsafe fn parse_headers_avx512<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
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
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u64;
    let mut bad_val_mask = 0u64;
    let mut value_only = false;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end {
                    let dat = cur_dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    value_only = false;
                } else {
                    if total - $p >= 64 { block_ptr = $p; block_end = $p + 64; } else { block_ptr = total - 64; block_end = total; }
                    let dat = unsafe { _mm512_loadu_si512(ptr.add(block_ptr) as *const __m512i) };
                    cur_dat = dat;
                    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm512_and_si512(_mm512_shuffle_epi8(tchar_a_vec, dat), _mm512_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm512_cmpeq_epi8_mask(tchar_ok, zero_vec);
                    bad_val_mask = (_mm512_cmplt_epu8_mask(dat, le32_vec) & !_mm512_cmpeq_epu8_mask(dat, tab_vec)) | _mm512_cmpeq_epu8_mask(dat, del_vec);
                    value_only = false;
                }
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
                            return Ok(Status::Partial);
                        }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 64;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    let mut pos = start;
    let mut count = 0usize;
    strict_tier_loop!(buf, ptr, total, pos, count, dst_ptr, dst_len, block_ptr, block_end, bad_name_mask, bad_val_mask)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn parse_headers_avx2<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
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
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut bad_name_mask = 0u32;
    let mut bad_val_mask = 0u32;
    let mut value_only = false;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end {
                    let dat = cur_dat;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    value_only = false;
                } else {
                    if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
                    cur_dat = dat;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(dat, lt20_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, eq127_vec);
                    let bad_v = _mm256_or_si256(_mm256_andnot_si256(tab, lt20), del);
                    bad_val_mask = _mm256_movemask_epi8(bad_v) as u32;
                    value_only = false;
                }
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
                            return Ok(Status::Partial);
                        }
                        continue;
                    }
                    block_ptr = bp;
                    block_end = bp + 32;
                    cur_dat = dat;
                    bad_val_mask = m;
                    value_only = true;
                    break;
                }
            }
        }};
    }
    let mut pos = start;
    let mut count = 0usize;
    strict_tier_loop!(buf, ptr, total, pos, count, dst_ptr, dst_len, block_ptr, block_end, bad_name_mask, bad_val_mask)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn strict_sse42_value_tail(buf: &[u8], mut pos: usize) -> SwarValueScan {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    let cr_vec = _mm_set1_epi8(b'\r' as i8);
    let lf_vec = _mm_set1_epi8(b'\n' as i8);
    let lo_vec = _mm_set1_epi8(15);
    let zero_vec = _mm_setzero_si128();
    let badval_c_vec = unsafe { _mm_loadu_si128(crate::simd::BADVAL_C.as_ptr() as *const __m128i) };
    let badval_d_vec = unsafe { _mm_loadu_si128(crate::simd::BADVAL_D.as_ptr() as *const __m128i) };
    let total = buf.len();
    while total - pos >= 16 {
        let dat = unsafe { _mm_loadu_si128(buf.as_ptr().add(pos) as *const __m128i) };
        let crlf = (_mm_movemask_epi8(_mm_cmpeq_epi8(dat, cr_vec)) | _mm_movemask_epi8(_mm_cmpeq_epi8(dat, lf_vec))) as u32;
        let hi = _mm_and_si128(_mm_srli_epi16::<4>(dat), lo_vec);
        let bad_ok = _mm_and_si128(_mm_shuffle_epi8(badval_c_vec, dat), _mm_shuffle_epi8(badval_d_vec, hi));
        let bad = (!_mm_movemask_epi8(_mm_cmpeq_epi8(bad_ok, zero_vec)) & 0xFFFF) as u32;
        let comb = bad | crlf;
        if comb == 0 { pos += 16; continue; }
        let idx = comb.trailing_zeros() as usize;
        let at = pos + idx;
        if (crlf >> idx) & 1 == 1 { return SwarValueScan::Eol(at, buf[at] == b'\r'); }
        return SwarValueScan::Invalid;
    }
    while pos < total {
        let b = buf[pos];
        if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); }
        if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; }
        pos += 1;
    }
    SwarValueScan::Eof
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn strict_sse42_value_probe(buf: &[u8], vstart: usize) -> SwarValueScan {
    let mut p = vstart;
    while p < vstart + 128 {
        let m1 = crate::simd::swar::value_stop_mask(u64::from_le_bytes(buf[p..p + 8].try_into().unwrap()));
        if m1 != 0 {
            let at = p + (m1.trailing_zeros() as usize) / 8;
            return match buf[at] {
                b'\r' => SwarValueScan::Eol(at, true),
                b'\n' => SwarValueScan::Eol(at, false),
                9 => swar_value_scan(buf, vstart),
                _ => SwarValueScan::Invalid,
            };
        }
        let m2 = crate::simd::swar::value_stop_mask(u64::from_le_bytes(buf[p + 8..p + 16].try_into().unwrap()));
        if m2 != 0 {
            let at = p + 8 + (m2.trailing_zeros() as usize) / 8;
            return match buf[at] {
                b'\r' => SwarValueScan::Eol(at, true),
                b'\n' => SwarValueScan::Eol(at, false),
                9 => swar_value_scan(buf, vstart),
                _ => SwarValueScan::Invalid,
            };
        }
        p += 16;
    }
    unsafe { strict_sse42_value_tail(buf, p) }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn parse_headers_sse42<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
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
        let colon = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::HeaderName),
            SwarNameScan::Eof => return Ok(Status::Partial),
        };
        if colon == line_start { return Err(Error::HeaderName); }
        if colon + 1 >= total { return Ok(Status::Partial); }
        let vscan = if total - (colon + 1) >= 1024 {
            unsafe { strict_sse42_value_probe(buf, colon + 1) }
        } else {
            swar_value_scan(buf, colon + 1)
        };
        let (eol_pos, is_cr) = match vscan {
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

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn parse_headers_neon<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
    use core::arch::aarch64::*;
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
        let colon: usize;
        {
            let mut sp = pos;
            loop {
                if sp + 16 <= total {
                    let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
                    let cm = vceqq_u8(dat, vdupq_n_u8(b':'));
                    let lt = vcleq_u8(dat, vdupq_n_u8(32));
                    let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                    let bm = vorrq_u8(lt, eq127);
                    if vmaxvq_u8(cm) != 0 || vmaxvq_u8(bm) != 0 {
                        match swar_name_scan(buf, sp) {
                            SwarNameScan::Colon(c) => { colon = c; break; }
                            SwarNameScan::Invalid => return Err(Error::HeaderName),
                            SwarNameScan::Eof => {
                                if !crate::simd::swar::partial_name_is_tchar(buf, line_start) {
                                    return Err(Error::HeaderName);
                                }
                                return Ok(Status::Partial);
                            }
                        }
                    }
                    sp += 16;
                } else {
                    match swar_name_scan(buf, sp) {
                        SwarNameScan::Colon(c) => { colon = c; break; }
                        SwarNameScan::Invalid => return Err(Error::HeaderName),
                        SwarNameScan::Eof => {
                            if !crate::simd::swar::partial_name_is_tchar(buf, line_start) {
                                return Err(Error::HeaderName);
                            }
                            return Ok(Status::Partial);
                        }
                    }
                }
            }
        }
        if colon == line_start { return Err(Error::HeaderName); }
        for &b in &buf[line_start..colon] {
            if !is_header_name_token(b) { return Err(Error::HeaderName); }
        }
        if colon + 1 >= total { return Ok(Status::Partial); }
        let (eol_pos, is_cr): (usize, bool);
        {
            let mut sp = colon + 1;
            loop {
                if sp + 16 <= total {
                    let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
                    let crm = vceqq_u8(dat, vdupq_n_u8(b'\r'));
                    let lfm = vceqq_u8(dat, vdupq_n_u8(b'\n'));
                    let lt = vcltq_u8(dat, vdupq_n_u8(32));
                    let tab = vceqq_u8(dat, vdupq_n_u8(9));
                    let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
                    let bm = vorrq_u8(vandq_u8(lt, vmvnq_u8(tab)), eq127);
                    if vmaxvq_u8(crm) != 0 || vmaxvq_u8(lfm) != 0 || vmaxvq_u8(bm) != 0 {
                        match swar_value_scan(buf, sp) {
                            SwarValueScan::Eol(e, c) => { eol_pos = e; is_cr = c; break; }
                            SwarValueScan::Invalid => return Err(Error::HeaderValue),
                            SwarValueScan::Eof => return Ok(Status::Partial),
                        }
                    }
                    sp += 16;
                } else {
                    match swar_value_scan(buf, sp) {
                        SwarValueScan::Eol(e, c) => { eol_pos = e; is_cr = c; break; }
                        SwarValueScan::Invalid => return Err(Error::HeaderValue),
                        SwarValueScan::Eof => return Ok(Status::Partial),
                    }
                }
            }
        }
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

fn parse_headers_swar<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize) -> Result<(usize, usize)> {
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
        let colon = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::HeaderName),
            SwarNameScan::Eof => return Ok(Status::Partial),
        };
        if colon == line_start { return Err(Error::HeaderName); }
        if colon + 1 >= total { return Ok(Status::Partial); }
        let (eol_pos, is_cr) = match swar_value_scan(buf, colon + 1) {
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

#[inline(always)]
pub fn parse_headers_simd<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize, feat: u8) -> Result<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    {
        if (feat & crate::simd::runtime::FEAT_AVX512) != 0 && buf.len() >= 64 {
            return unsafe { parse_headers_avx512(buf, start, dst_ptr, dst_len) };
        }
        if (feat & crate::simd::runtime::FEAT_AVX2) != 0 && buf.len() >= 32 {
            return unsafe { parse_headers_avx2(buf, start, dst_ptr, dst_len) };
        }
        if (feat & crate::simd::runtime::FEAT_SSE42) != 0 && buf.len() >= 64 {
            return unsafe { parse_headers_sse42(buf, start, dst_ptr, dst_len) };
        }
    }
    #[cfg(target_arch = "x86")]
    {
        if (feat & crate::simd::runtime::FEAT_AVX2) != 0 && buf.len() >= 32 {
            return unsafe { parse_headers_avx2(buf, start, dst_ptr, dst_len) };
        }
        if (feat & crate::simd::runtime::FEAT_SSE42) != 0 && buf.len() >= 64 {
            return unsafe { parse_headers_sse42(buf, start, dst_ptr, dst_len) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = feat;
        if buf.len() >= 64 {
            return unsafe { parse_headers_neon(buf, start, dst_ptr, dst_len) };
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = feat;
    }
    parse_headers_swar(buf, start, dst_ptr, dst_len)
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

        // SWAR tier (always available on all architectures)
        {
            let mut hs = vec![EMPTY_HEADER; cap];
            let res = parse_headers_swar(buf, start, hs.as_mut_ptr(), cap);
            assert_eq!(snapshot(res, &hs), expected, "SWAR mismatch on start={} cap={} buf={:?}", start, cap, buf);
        }

        // Dispatch with feat = 0 (SWAR)
        {
            let mut hs = vec![EMPTY_HEADER; cap];
            let res = parse_headers_simd(buf, start, hs.as_mut_ptr(), cap, 0);
            assert_eq!(snapshot(res, &hs), expected, "simd(0) mismatch on start={} cap={} buf={:?}", start, cap, buf);
        }

        // Dispatch with runtime feature_bits()
        {
            let mut hs = vec![EMPTY_HEADER; cap];
            let res = parse_headers_simd(buf, start, hs.as_mut_ptr(), cap, crate::simd::strict::feature_bits());
            assert_eq!(snapshot(res, &hs), expected, "simd(runtime) mismatch on start={} cap={} buf={:?}", start, cap, buf);
        }

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if crate::simd::runtime::has_sse42() {
                let mut hs = vec![EMPTY_HEADER; cap];
                let res = unsafe { parse_headers_sse42(buf, start, hs.as_mut_ptr(), cap) };
                assert_eq!(snapshot(res, &hs), expected, "SSE4.2 mismatch on start={} cap={} buf={:?}", start, cap, buf);

                let mut hs2 = vec![EMPTY_HEADER; cap];
                let res2 = parse_headers_simd(buf, start, hs2.as_mut_ptr(), cap, crate::simd::runtime::FEAT_SSE42);
                assert_eq!(snapshot(res2, &hs2), expected, "simd(SSE4.2) mismatch on start={} cap={} buf={:?}", start, cap, buf);
            }
            if crate::simd::runtime::has_avx2() {
                if buf.len() >= 32 {
                    let mut hs = vec![EMPTY_HEADER; cap];
                    let res = unsafe { parse_headers_avx2(buf, start, hs.as_mut_ptr(), cap) };
                    assert_eq!(snapshot(res, &hs), expected, "AVX2 mismatch on start={} cap={} buf={:?}", start, cap, buf);
                }
                let mut hs2 = vec![EMPTY_HEADER; cap];
                let res2 = parse_headers_simd(buf, start, hs2.as_mut_ptr(), cap, crate::simd::runtime::FEAT_AVX2);
                assert_eq!(snapshot(res2, &hs2), expected, "simd(AVX2) mismatch on start={} cap={} buf={:?}", start, cap, buf);
            }
        }

        #[cfg(target_arch = "x86_64")]
        {
            if crate::simd::runtime::has_avx512() {
                if buf.len() >= 64 {
                    let mut hs = vec![EMPTY_HEADER; cap];
                    let res = unsafe { parse_headers_avx512(buf, start, hs.as_mut_ptr(), cap) };
                    assert_eq!(snapshot(res, &hs), expected, "AVX-512 mismatch on start={} cap={} buf={:?}", start, cap, buf);
                }
                let mut hs2 = vec![EMPTY_HEADER; cap];
                let res2 = parse_headers_simd(
                    buf,
                    start,
                    hs2.as_mut_ptr(),
                    cap,
                    crate::simd::runtime::FEAT_AVX512 | crate::simd::runtime::FEAT_AVX2,
                );
                assert_eq!(snapshot(res2, &hs2), expected, "simd(AVX-512) mismatch on start={} cap={} buf={:?}", start, cap, buf);
            }
        }

        #[cfg(target_arch = "aarch64")]
        {
            if buf.len() >= 64 {
                let mut hs = vec![EMPTY_HEADER; cap];
                let res = unsafe { parse_headers_neon(buf, start, hs.as_mut_ptr(), cap) };
                assert_eq!(snapshot(res, &hs), expected, "NEON mismatch on start={} cap={} buf={:?}", start, cap, buf);
            }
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
}
