use crate::scan::*;
use crate::headers::*;
use crate::{Error, Header, Result, Status};
pub fn parse_request_core<'b>(buf: &'b [u8], cfg: Cfg, avx: bool, dst_ptr: *mut Header<'b>, dst_len: usize, method_out: &mut Option<&'b str>, path_out: &mut Option<&'b str>, version_out: &mut Option<u8>) -> Result<(usize, usize)> {
    let mut pos = 0usize;
    match skip_empty_lines(buf, &mut pos) {
        Ok(Status::Complete(())) => {},
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    if pos >= buf.len() { return Ok(Status::Partial); }
    let method: &'b str;
    if buf.len() - pos >= 4 && &buf[pos..pos + 4] == b"GET " { method = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 3]) }; pos += 4; }
    else if buf.len() - pos >= 5 && &buf[pos..pos + 5] == b"POST " { method = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 4]) }; pos += 5; }
    else {
        let mut handled = false;
        let mut m = "";
        let first = buf[pos];
        if first == b'H' && buf.len() - pos >= 5 && &buf[pos..pos + 4] == b"HEAD" && buf[pos + 4] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 4]) }; pos += 5; handled = true; }
        if !handled && first == b'P' && buf.len() - pos >= 4 && &buf[pos..pos + 3] == b"PUT" && buf[pos + 3] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 3]) }; pos += 4; handled = true; }
        if !handled && first == b'P' && buf.len() - pos >= 6 && &buf[pos..pos + 5] == b"PATCH" && buf[pos + 5] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 5]) }; pos += 6; handled = true; }
        if !handled && first == b'D' && buf.len() - pos >= 7 && &buf[pos..pos + 6] == b"DELETE" && buf[pos + 6] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 6]) }; pos += 7; handled = true; }
        if !handled && first == b'O' && buf.len() - pos >= 8 && &buf[pos..pos + 7] == b"OPTIONS" && buf[pos + 7] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 7]) }; pos += 8; handled = true; }
        if !handled && first == b'C' && buf.len() - pos >= 8 && &buf[pos..pos + 7] == b"CONNECT" && buf[pos + 7] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 7]) }; pos += 8; handled = true; }
        if !handled && first == b'T' && buf.len() - pos >= 6 && &buf[pos..pos + 5] == b"TRACE" && buf[pos + 5] == b' ' { m = unsafe { core::str::from_utf8_unchecked(&buf[pos..pos + 5]) }; pos += 6; handled = true; }
        if handled { method = m; }
        else {
            match scan_method(buf, pos, avx) {
                MethodScan::Space(sp) => {
                    if sp == pos { return Err(Error::Token); }
                    method = unsafe { core::str::from_utf8_unchecked(&buf[pos..sp]) };
                    pos = sp + 1;
                }
                MethodScan::Invalid(_) => return Err(Error::Token),
                MethodScan::Eof => return Ok(Status::Partial),
            }
        }
    }
    *method_out = Some(method);
    if cfg.multi_req {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {},
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    let path: &'b str;
    match scan_uri(buf, pos, avx) {
        SpaceScan::Space(sp, has_high) => {
            if sp == pos { return Err(Error::Token); }
            let slice = &buf[pos..sp];
            if has_high {
                match core::str::from_utf8(slice) {
                    Ok(s) => path = s,
                    Err(_) => return Err(Error::Token),
                }
            } else {
                path = unsafe { core::str::from_utf8_unchecked(slice) };
            }
            pos = sp + 1;
        }
        SpaceScan::Invalid(_) => return Err(Error::Token),
        SpaceScan::Eof => return Ok(Status::Partial),
    }
    *path_out = Some(path);
    if cfg.multi_req {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {},
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    let version: u8;
    match parse_version_at(buf, &mut pos) {
        Ok(Status::Complete(v)) => version = v,
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    *version_out = Some(version);
    match read_newline(buf, &mut pos) {
        Ok(Status::Complete(())) => {},
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    let headers_res = if cfg.is_simd() { parse_headers_simd(buf, pos, dst_ptr, dst_len, avx) } else { parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg) };
    match headers_res {
        Ok(Status::Complete((final_pos, count))) => Ok(Status::Complete((final_pos, count))),
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}
pub fn parse_response_core<'b>(buf: &'b [u8], cfg: Cfg, avx: bool, dst_ptr: *mut Header<'b>, dst_len: usize, version_out: &mut Option<u8>, code_out: &mut Option<u16>, reason_out: &mut Option<&'b str>) -> Result<(usize, usize)> {
    let mut pos = 0usize;
    match skip_empty_lines(buf, &mut pos) {
        Ok(Status::Complete(())) => {},
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    let version: u8;
    match parse_version_at(buf, &mut pos) {
        Ok(Status::Complete(v)) => version = v,
        Ok(Status::Partial) => return Ok(Status::Partial),
        Err(e) => return Err(e),
    }
    *version_out = Some(version);
    if pos >= buf.len() { return Ok(Status::Partial); }
    if buf[pos] != b' ' { return Err(Error::Version); }
    pos += 1;
    if cfg.multi_resp {
        match skip_spaces(buf, &mut pos) {
            Ok(Status::Complete(())) => {},
            Ok(Status::Partial) => return Ok(Status::Partial),
            Err(e) => return Err(e),
        }
    }
    let mut code: u16 = 0;
    let mut i = 0;
    while i < 3 {
        if pos >= buf.len() { return Ok(Status::Partial); }
        let b = buf[pos];
        if b < b'0' || b > b'9' { return Err(Error::Status); }
        code = code * 10 + (b - b'0') as u16;
        pos += 1;
        i += 1;
    }
    *code_out = Some(code);
    if pos >= buf.len() { return Ok(Status::Partial); }
    let b = buf[pos];
    if b == b' ' {
        pos += 1;
        if cfg.multi_resp {
            match skip_spaces(buf, &mut pos) {
                Ok(Status::Complete(())) => {},
                Ok(Status::Partial) => return Ok(Status::Partial),
                Err(e) => return Err(e),
            }
        }
        let reason_start = pos;
        // scalar prefix for short reasons (typical: OK, Not Found) - avoids AVX setup for <16 bytes
        let mut prefix_done: Option<crate::Result<(usize, bool, bool)>> = None;
        {
            let mut has_h = false;
            let mut i = 0usize;
            while i < 16 {
                if reason_start + i >= buf.len() { prefix_done = Some(Ok(Status::Partial)); break; }
                let bb = buf[reason_start + i];
                if bb == b'\r' || bb == b'\n' { prefix_done = Some(Ok(Status::Complete((reason_start + i, bb == b'\r', has_h)))); break; }
                if !crate::is_header_value_token(bb) { prefix_done = Some(Err(Error::Status)); break; }
                if bb >= 0x80 { has_h = true; }
                i += 1;
            }
        }
        if let Some(res) = prefix_done {
            match res {
                Ok(Status::Partial) => return Ok(Status::Partial),
                Err(e) => return Err(e),
                Ok(Status::Complete((eol_pos, is_cr, has_high))) => {
                    let mut after = eol_pos + 1;
                    if is_cr {
                        if eol_pos + 1 >= buf.len() { return Ok(Status::Partial); }
                        if buf[eol_pos + 1] != b'\n' { return Err(Error::Status); }
                        after = eol_pos + 2;
                    }
                    let reason: &'b str;
                    if has_high { reason = ""; } else { reason = unsafe { core::str::from_utf8_unchecked(&buf[reason_start..eol_pos]) }; }
                    *reason_out = Some(reason);
                    pos = after;
                    let headers_res = if cfg.is_simd() { parse_headers_simd(buf, pos, dst_ptr, dst_len, avx) } else { parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg) };
                    return match headers_res { Ok(Status::Complete((fp, c))) => Ok(Status::Complete((fp, c))), Ok(Status::Partial) => Ok(Status::Partial), Err(e) => Err(e) };
                }
            }
        }
        let (scan, has_high) = scan_value(buf, pos, avx, true);
        let (eol_pos, is_cr) = match scan {
            ValueScan::Eol(e, c) => (e, c),
            ValueScan::Invalid(_) => return Err(Error::Status),
            ValueScan::Eof => return Ok(Status::Partial),
        };
        let mut after = eol_pos + 1;
        if is_cr {
            if eol_pos + 1 >= buf.len() { return Ok(Status::Partial); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::Status); }
            after = eol_pos + 2;
        }
        let reason: &'b str;
        if has_high { reason = ""; } else { reason = unsafe { core::str::from_utf8_unchecked(&buf[reason_start..eol_pos]) }; }
        *reason_out = Some(reason);
        pos = after;
    } else if b == b'\r' {
        if pos + 1 >= buf.len() { return Ok(Status::Partial); }
        if buf[pos + 1] != b'\n' { return Err(Error::Status); }
        *reason_out = Some("");
        pos += 2;
    } else if b == b'\n' {
        *reason_out = Some("");
        pos += 1;
    } else {
        return Err(Error::Status);
    }
    let headers_res = if cfg.is_simd() { parse_headers_simd(buf, pos, dst_ptr, dst_len, avx) } else { parse_headers_scalar(buf, pos, dst_ptr, dst_len, cfg) };
    match headers_res {
        Ok(Status::Complete((final_pos, count))) => Ok(Status::Complete((final_pos, count))),
        Ok(Status::Partial) => Ok(Status::Partial),
        Err(e) => Err(e),
    }
}
