use crate::scan::*;
use crate::headers::*;
use crate::{Error, Header, Request, Response, Result, Status};

#[inline(always)]
pub fn parse_request_core<'b, const DEFAULT_CFG: bool>(
    req: &mut Request<'_, 'b>,
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst_ptr: *mut Header<'b>,
    dst_len: usize,
) -> Result<(usize, usize)> {
    const GET_SP: u32 = u32::from_le_bytes(*b"GET ");
    const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
    const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

    req.method = None;
    req.path = None;
    req.version = None;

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
    req.method = Some(method);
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
    req.path = Some(path);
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
        req.version = Some(version);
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
        req.version = Some(version);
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
    resp: &mut Response<'_, 'b>,
    buf: &'b [u8],
    cfg: Cfg,
    feat: u8,
    dst_ptr: *mut Header<'b>,
    dst_len: usize,
) -> Result<(usize, usize)> {
    const RESP_200_OK_16: u128 = u128::from_le_bytes(*b"HTTP/1.1 200 OK\r");

    resp.version = None;
    resp.code = None;
    resp.reason = None;

    if (DEFAULT_CFG || !cfg.multi_resp)
        && buf.len() >= 17
        && unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const u128) }.to_le() == RESP_200_OK_16
        && unsafe { *buf.get_unchecked(16) } == b'\n'
    {
        resp.version = Some(1);
        resp.code = Some(200);
        // SAFETY: bytes 13..15 are "OK", valid ASCII/UTF-8.
        resp.reason = Some(unsafe { core::str::from_utf8_unchecked(buf.get_unchecked(13..15)) });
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
    resp.version = Some(version);
    if pos >= buf.len() {
        return Ok(Status::Partial);
    }
    if buf[pos] != b' ' {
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
    resp.code = Some(code);
    if pos >= buf.len() {
        return Ok(Status::Partial);
    }
    let b = buf[pos];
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
        let (scan, has_high) = scan_value(buf, reason_start, feat, true);
        let (eol_pos, is_cr) = match scan {
            ValueScan::Eol(e, c) => (e, c),
            ValueScan::Invalid(_) => return Err(Error::Status),
            ValueScan::Eof => return Ok(Status::Partial),
        };
        let after = if is_cr {
            if eol_pos + 1 >= buf.len() {
                return Ok(Status::Partial);
            }
            if buf[eol_pos + 1] != b'\n' {
                return Err(Error::Status);
            }
            eol_pos + 2
        } else {
            eol_pos + 1
        };
        let reason: &'b str = if has_high {
            ""
        } else {
            // SAFETY: scan_value verified all bytes in reason_start..eol_pos are ASCII (< 0x80).
            unsafe { core::str::from_utf8_unchecked(&buf[reason_start..eol_pos]) }
        };
        resp.reason = Some(reason);
        pos = after;
    } else if b == b'\r' {
        if pos + 1 >= buf.len() {
            return Ok(Status::Partial);
        }
        if buf[pos + 1] != b'\n' {
            return Err(Error::Status);
        }
        resp.reason = Some("");
        pos += 2;
    } else if b == b'\n' {
        resp.reason = Some("");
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
