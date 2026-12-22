use crate::scan::*;
use crate::{Error, Header, Result, Status, is_header_name_token, is_header_value_token};
#[inline]
fn trim_end_slow(buf: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && (buf[e - 1] == b' ' || buf[e - 1] == b'\t' || buf[e - 1] == b'\r' || buf[e - 1] == b'\n') { e -= 1; }
    e
}
fn trim_end(buf: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && (buf[e - 1] == b' ' || buf[e - 1] == b'\t') { e -= 1; }
    e
}
#[inline(always)]
pub fn parse_headers_simd<'a>(buf: &'a [u8], start: usize, dst_ptr: *mut Header<'a>, dst_len: usize, avx: bool) -> Result<(usize, usize)> {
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
        if avx && buf.len() - line_start >= 32 {
            let ptr = unsafe { buf.as_ptr().add(line_start) };
            let token_inv = crate::simd::strict::token_invalid_mask(ptr, true);
            if token_inv != 0 {
                let cidx = token_inv.trailing_zeros() as usize;
                let cb = buf[line_start + cidx];
                if cb == b':' && cidx > 0 {
                    let v_all = crate::simd::strict::value_invalid_mask(ptr, true);
                    let after_mask: u32 = if cidx + 1 >= 32 { 0 } else { !(((1u32 << (cidx + 1)) - 1)) };
                    let v_inv = v_all & after_mask;
                    if v_inv != 0 {
                        let eidx = v_inv.trailing_zeros() as usize;
                        let eb = buf[line_start + eidx];
                        if eb == b'\r' || eb == b'\n' {
                            let eol_pos = line_start + eidx;
                            let is_cr = eb == b'\r';
                            let mut vpos = line_start + cidx + 1;
                            while vpos < eol_pos && (buf[vpos] == b' ' || buf[vpos] == b'\t') { vpos += 1; }
                            let value_start = vpos;
                            let mut after = eol_pos + 1;
                            if is_cr {
                                if eol_pos + 1 >= buf.len() { return Ok(Status::Partial); }
                                if buf[eol_pos + 1] != b'\n' { return Err(Error::HeaderValue); }
                                after = eol_pos + 2;
                            }
                            let name = unsafe { core::str::from_utf8_unchecked(&buf[line_start..line_start + cidx]) };
                            let value_end = trim_end(buf, value_start, eol_pos);
                            let value = &buf[value_start..value_end];
                            if count >= dst_len { return Err(Error::TooManyHeaders); }
                            unsafe { write_header(dst_ptr, dst_len, count, name, value); }
                            count += 1;
                            pos = after;
                            continue;
                        } else {
                            return Err(Error::HeaderValue);
                        }
                    }
                } else if cb == b'\r' || cb == b'\n' {
                    return Err(Error::HeaderName);
                } else {
                    return Err(Error::HeaderName);
                }
            }
        }
        let colon = match scan_name(buf, pos, avx) {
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
        let (scan, _) = scan_value(buf, vpos, avx, false);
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
