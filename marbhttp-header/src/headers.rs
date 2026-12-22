use crate::scan::*;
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
    while e > start && (unsafe { *buf.get_unchecked(e - 1) } == b' ' || unsafe { *buf.get_unchecked(e - 1) } == b'\t') { e -= 1; }
    e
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
    let colon_vec = _mm256_set1_epi8(b':' as i8);
    let sp_vec = _mm256_set1_epi8(0x20);
    let tab_vec = _mm256_set1_epi8(0x09);
    let del_vec = _mm256_set1_epi8(0x7f);
    let lo_vec = _mm256_set1_epi8(0x0f);
    let zero_vec = _mm256_setzero_si256();
    let tchar_a_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_A.as_ptr() as *const __m128i)) };
    let tchar_b_vec = unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(crate::simd::TCHAR_B.as_ptr() as *const __m128i)) };
    let mut block_ptr = usize::MAX;
    let mut block_end = 0usize;
    let mut colon_mask = 0u32;
    let mut bad_name_mask = 0u32;
    let mut bad_val_mask = 0u32;
    let mut value_only = false;
    let mut cur_dat = zero_vec;
    macro_rules! ensure_name {
        ($p:expr) => {{
            if !($p < block_end) || value_only {
                if $p < block_end {
                    let dat = cur_dat;
                    colon_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, colon_vec)) as u32;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    value_only = false;
                } else {
                    if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                    let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
                    cur_dat = dat;
                    colon_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(dat, colon_vec)) as u32;
                    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(dat), lo_vec);
                    let tchar_ok = _mm256_and_si256(_mm256_shuffle_epi8(tchar_a_vec, dat), _mm256_shuffle_epi8(tchar_b_vec, hi));
                    bad_name_mask = _mm256_movemask_epi8(_mm256_cmpeq_epi8(tchar_ok, zero_vec)) as u32;
                    let ge20 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, sp_vec), dat);
                    let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                    let del = _mm256_cmpeq_epi8(dat, del_vec);
                    let vok = _mm256_andnot_si256(del, _mm256_or_si256(ge20, tab));
                    bad_val_mask = !(_mm256_movemask_epi8(vok) as u32);
                    value_only = false;
                }
            }
        }};
    }
    macro_rules! ensure_value {
        ($p:expr) => {{
            if !($p < block_end) {
                if total - $p >= 32 { block_ptr = $p; block_end = $p + 32; } else { block_ptr = total - 32; block_end = total; }
                let dat = unsafe { _mm256_loadu_si256(ptr.add(block_ptr) as *const __m256i) };
                cur_dat = dat;
                let ge20 = _mm256_cmpeq_epi8(_mm256_max_epu8(dat, sp_vec), dat);
                let tab = _mm256_cmpeq_epi8(dat, tab_vec);
                let del = _mm256_cmpeq_epi8(dat, del_vec);
                let vok = _mm256_andnot_si256(del, _mm256_or_si256(ge20, tab));
                bad_val_mask = !(_mm256_movemask_epi8(vok) as u32);
                value_only = true;
            }
        }};
    }
    let mut pos = start;
    let mut count = 0usize;
    loop {
        if pos >= total { return Ok(Status::Partial); }
        let b = unsafe { *buf.get_unchecked(pos) };
        if b == b'\r' {
            if pos + 1 >= total { return Ok(Status::Partial); }
            if unsafe { *buf.get_unchecked(pos + 1) } != b'\n' { return Err(Error::NewLine); }
            pos += 2;
            return Ok(Status::Complete((pos, count)));
        }
        if b == b'\n' { pos += 1; return Ok(Status::Complete((pos, count))); }
        if !is_header_name_token(b) { return Err(Error::HeaderName); }
        let line_start = pos;
        let colon: usize;
        {
            let mut sp = line_start;
            loop {
                ensure_name!(sp);
                let off = sp - block_ptr;
                let comb = (colon_mask | bad_name_mask) >> off;
                if comb != 0 {
                    let idx = comb.trailing_zeros() as usize;
                    if (colon_mask >> (off + idx)) & 1 == 1 {
                        colon = sp + idx;
                        break;
                    }
                    return Err(Error::HeaderName);
                }
                if block_end >= total { return Ok(Status::Partial); }
                sp = block_end;
            }
        }
        if colon == line_start { return Err(Error::HeaderName); }
        let mut vpos = colon + 1;
        while vpos < total && (unsafe { *buf.get_unchecked(vpos) } == b' ' || unsafe { *buf.get_unchecked(vpos) } == b'\t') { vpos += 1; }
        if vpos >= total { return Ok(Status::Partial); }
        let value_start = vpos;
        let eol_pos: usize;
        let is_cr: bool;
        {
            let mut sp = value_start;
            loop {
                ensure_value!(sp);
                let off = sp - block_ptr;
                let comb = bad_val_mask >> off;
                if comb != 0 {
                    let idx = comb.trailing_zeros() as usize;
                    let at = sp + idx;
                    let eb = unsafe { *buf.get_unchecked(at) };
                    if eb == b'\r' || eb == b'\n' {
                        eol_pos = at;
                        is_cr = eb == b'\r';
                        break;
                    }
                    return Err(Error::HeaderValue);
                }
                if block_end >= total { return Ok(Status::Partial); }
                sp = block_end;
            }
        }
        let mut after = eol_pos + 1;
        if is_cr {
            if eol_pos + 1 >= total { return Ok(Status::Partial); }
            if unsafe { *buf.get_unchecked(eol_pos + 1) } != b'\n' { return Err(Error::HeaderValue); }
            after = eol_pos + 2;
        }
        let name = unsafe { core::str::from_utf8_unchecked(&buf[line_start..colon]) };
        let value_end = trim_end(buf, value_start, eol_pos);
        let value = &buf[value_start..value_end];
        if count >= dst_len { return Err(Error::TooManyHeaders); }
        unsafe { write_header(dst_ptr, dst_len, count, name, value); }
        count += 1;
        pos = after;
    }
}
#[inline(always)]
pub fn parse_headers_simd<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize, avx: bool) -> Result<(usize, usize)> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if avx && buf.len() >= 32 {
            return unsafe { parse_headers_avx2(buf, start, dst_ptr, dst_len) };
        }
    }
    let mut pos = start;
    let mut count = 0usize;
    loop {
        if pos >= buf.len() { return Ok(Status::Partial); }
        let b = buf[pos];
        if b == b'\r' {
            if pos + 1 >= buf.len() { return Ok(Status::Partial); }
            if buf[pos + 1] != b'\n' { return Err(Error::NewLine); }
            pos += 2;
            return Ok(Status::Complete((pos, count)));
        }
        if b == b'\n' { pos += 1; return Ok(Status::Complete((pos, count))); }
        if !is_header_name_token(b) { return Err(Error::HeaderName); }
        let line_start = pos;
        let colon = match scan_name(buf, pos, false) {
            NameScan::Eof => return Ok(Status::Partial),
            NameScan::Invalid(_) => return Err(Error::HeaderName),
            NameScan::Eol => return Err(Error::HeaderName),
            NameScan::Colon(c) => c,
        };
        if colon == line_start { return Err(Error::HeaderName); }
        let name = unsafe { core::str::from_utf8_unchecked(&buf[line_start..colon]) };
        let mut vpos = colon + 1;
        while vpos < buf.len() && (buf[vpos] == b' ' || buf[vpos] == b'\t') { vpos += 1; }
        if vpos >= buf.len() { return Ok(Status::Partial); }
        let value_start = vpos;
        let (scan, _) = scan_value(buf, vpos, false, false);
        let (eol_pos, is_cr) = match scan {
            ValueScan::Eof => return Ok(Status::Partial),
            ValueScan::Invalid(_) => return Err(Error::HeaderValue),
            ValueScan::Eol(e, c) => (e, c),
        };
        let mut after = eol_pos + 1;
        if is_cr {
            if eol_pos + 1 >= buf.len() { return Ok(Status::Partial); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::HeaderValue); }
            after = eol_pos + 2;
        }
        let value_end = trim_end(buf, value_start, eol_pos);
        let value = &buf[value_start..value_end];
        if count >= dst_len { return Err(Error::TooManyHeaders); }
        unsafe { write_header(dst_ptr, dst_len, count, name, value); }
        count += 1;
        pos = after;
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
            let err = skip_invalid_line(buf, &mut pos, Error::HeaderName);
            if let Err(e) = err { return Err(e); }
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
            let err = skip_invalid_line(buf, &mut pos, Error::HeaderName);
            if let Err(e) = err { return Err(e); }
            continue 'headers;
        }
        if colon_pos.is_none() {
            if p >= buf.len() { return Ok(Status::Partial); }
            if !cfg.ignore { return Err(Error::HeaderName); }
            let err = skip_invalid_line(buf, &mut pos, Error::HeaderName);
            if let Err(e) = err { return Err(e); }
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
            let err = skip_invalid_line(buf, &mut pos, Error::HeaderValue);
            if let Err(e) = err { return Err(e); }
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
                let err = skip_invalid_line(buf, &mut pos, Error::HeaderValue);
                if let Err(e) = err { return Err(e); }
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
