use crate::scan::*;
use crate::headers::*;
use crate::{Error, Header, Result, Status};

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn parse_request_core<'b>(
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst_ptr: *mut Header<'b>,
    dst_len: usize,
    method_out: &mut Option<&'b str>,
    path_out: &mut Option<&'b str>,
    version_out: &mut Option<u8>,
) -> Result<(usize, usize)> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
    const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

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
        if let Some((mlen, mws)) = crate::span::line::match_known_method(buf, pos) {
            let m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + mlen]) };
            pos += mws;
            m
        } else {
            match scan_method(buf, pos, feat) {
                MethodScan::Space(sp) => {
                    if sp == pos {
                        return Err(Error::Token);
                    }
                    let m = unsafe { core::str::from_utf8_unchecked(&buf[pos..sp]) };
                    pos = sp + 1;
                    m
                }
                MethodScan::Invalid(_) => return Err(Error::Token),
                MethodScan::Eof => return Ok(Status::Partial),
            }
        }
    };
    *method_out = Some(method);
    if cfg.multi_req {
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
            let slice = &buf[pos..sp];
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
    if cfg.multi_req {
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
    let headers_res = if cfg.is_simd() {
        parse_headers_simd(buf, pos, dst_ptr, dst_len, feat)
    } else {
        parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg)
    };
    match headers_res {
        Ok(Status::Complete((final_pos, count))) => Ok(Status::Complete((final_pos, count))),
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn parse_response_core<'b>(
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst_ptr: *mut Header<'b>,
    dst_len: usize,
    version_out: &mut Option<u8>,
    code_out: &mut Option<u16>,
    reason_out: &mut Option<&'b str>,
) -> Result<(usize, usize)> {
    const RESP_200_OK_16: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");

    if !cfg.multi_resp
        && buf.len() >= 17
        && unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const u128) }.to_le() == RESP_200_OK_16
        && unsafe { *buf.get_unchecked(16) } == b'\n'
    {
        *version_out = Some(1);
        *code_out = Some(200);
        // SAFETY: bytes 13..15 are "OK", valid ASCII/UTF-8.
        *reason_out = Some(unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(13..15)) });
        return if cfg.is_simd() {
            parse_headers_simd(buf, 17, dst_ptr, dst_len, feat)
        } else {
            parse_headers_scalar(buf, 17, dst_ptr, dst_len, cfg)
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
    if buf[pos] != b' ' {
        return Err(Error::Version);
    }
    pos += 1;
    if cfg.multi_resp {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {}
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    // Unrolled 3-digit status code arithmetic (single range check branch).
    let code: u16 = if buf.len() - pos >= 3 {
        let d0 = buf[pos].wrapping_sub(b'0');
        let d1 = buf[pos + 1].wrapping_sub(b'0');
        let d2 = buf[pos + 2].wrapping_sub(b'0');
        if (d0 > 9) | (d1 > 9) | (d2 > 9) {
            return Err(Error::Status);
        }
        pos += 3;
        (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16)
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
    let b = buf[pos];
    if b == b' ' {
        pos += 1;
        if cfg.multi_resp {
            match skip_spaces(buf, &mut pos) {
                Ok(Status::Complete(())) => {}
                Ok(Status::Partial) => return Ok(Status::Partial),
                Err(e) => return Err(e),
            }
        }
        let reason_start = pos;
        // scalar prefix for short reasons (typical: OK, Not Found) - avoids AVX setup for <16 bytes
        let mut has_h = false;
        let mut prefix_done: Option<crate::Result<(usize, bool)>> = None;
        {
            let mut i = 0usize;
            while i < 16 {
                if reason_start + i >= buf.len() {
                    prefix_done = Some(Ok(Status::Partial));
                    break;
                }
                let bb = buf[reason_start + i];
                if bb == b'\r' || bb == b'\n' {
                    prefix_done = Some(Ok(Status::Complete((reason_start + i, bb == b'\r'))));
                    break;
                }
                if !crate::is_header_value_token(bb) {
                    prefix_done = Some(Err(Error::Status));
                    break;
                }
                if bb >= 0x80 {
                    has_h = true;
                }
                i += 1;
            }
        }
        if let Some(res) = prefix_done {
            match res {
                Ok(Status::Partial) => return Ok(Status::Partial),
                Err(e) => return Err(e),
                Ok(Status::Complete((eol_pos, is_cr))) => {
                    let mut after = eol_pos + 1;
                    if is_cr {
                        if eol_pos + 1 >= buf.len() {
                            return Ok(Status::Partial);
                        }
                        if buf[eol_pos + 1] != b'\n' {
                            return Err(Error::Status);
                        }
                        after = eol_pos + 2;
                    }
                    let reason: &'b str = if has_h {
                        ""
                    } else {
                        unsafe { core::str::from_utf8_unchecked(&buf[reason_start..eol_pos]) }
                    };
                    *reason_out = Some(reason);
                    pos = after;
                    let headers_res = if cfg.is_simd() {
                        parse_headers_simd(buf, pos, dst_ptr, dst_len, feat)
                    } else {
                        parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg)
                    };
                    return match headers_res {
                        Ok(Status::Complete((fp, c))) => Ok(Status::Complete((fp, c))),
                        Ok(Status::Partial) => Ok(Status::Partial),
                        Err(e) => Err(e),
                    };
                }
            }
        }
        let (scan, tail_high) = scan_value(buf, reason_start + 16, feat, !has_h);
        let has_high = has_h || tail_high;
        let (eol_pos, is_cr) = match scan {
            ValueScan::Eol(e, c) => (e, c),
            ValueScan::Invalid(_) => return Err(Error::Status),
            ValueScan::Eof => return Ok(Status::Partial),
        };
        let mut after = eol_pos + 1;
        if is_cr {
            if eol_pos + 1 >= buf.len() {
                return Ok(Status::Partial);
            }
            if buf[eol_pos + 1] != b'\n' {
                return Err(Error::Status);
            }
            after = eol_pos + 2;
        }
        let reason: &'b str = if has_high {
            ""
        } else {
            unsafe { core::str::from_utf8_unchecked(&buf[reason_start..eol_pos]) }
        };
        *reason_out = Some(reason);
        pos = after;
    } else if b == b'\r' {
        if pos + 1 >= buf.len() {
            return Ok(Status::Partial);
        }
        if buf[pos + 1] != b'\n' {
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
    let headers_res = if cfg.is_simd() {
        parse_headers_simd(buf, pos, dst_ptr, dst_len, feat)
    } else {
        parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg)
    };
    match headers_res {
        Ok(Status::Complete((final_pos, count))) => Ok(Status::Complete((final_pos, count))),
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}
