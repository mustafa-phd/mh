use crate::{simd::strict, Error, Header, Result, Status, is_header_name_token, is_header_value_token, is_method_token, is_uri_token};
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
#[inline(always)]
pub fn scan_name(buf: &[u8], start: usize, avx: bool) -> NameScan {
    let total = buf.len();
    let mut p = start;
    while p < total {
        if avx && total >= 32 {
            let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
            let inv = strict::token_invalid_mask(unsafe { buf.as_ptr().add(block_ptr) }, true) & keep_mask(offset);
            if inv != 0 {
                let at = block_ptr + inv.trailing_zeros() as usize;
                let b = buf[at];
                if b == b':' { return NameScan::Colon(at); }
                if b == b'\r' || b == b'\n' { return NameScan::Eol; }
                return NameScan::Invalid(());
            }
            if total - p >= 32 { p += 32; continue; }
            return NameScan::Eof;
        }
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
    let mut p = start;
    let mut high = false;
    while p < total {
        if avx && total >= 32 {
            let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
            let inv = strict::value_invalid_mask(unsafe { buf.as_ptr().add(block_ptr) }, true) & keep_mask(offset);
            if inv != 0 {
                let at = block_ptr + inv.trailing_zeros() as usize;
                let b = buf[at];
                if b == b'\r' || b == b'\n' {
                    if want_high {
                        let mut i = p;
                        while i < at { if buf[i] >= 0x80 { high = true; break; } i += 1; }
                    }
                    return (ValueScan::Eol(at, b == b'\r'), high);
                }
                return (ValueScan::Invalid(()), high);
            }
            if want_high {
                let mut i = p;
                let end = if total - p >= 32 { p + 32 } else { total };
                while i < end { if buf[i] >= 0x80 { high = true; break; } i += 1; }
            }
            if total - p >= 32 { p += 32; continue; }
            return (ValueScan::Eof, high);
        }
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
    let mut p = start;
    let mut high = false;
    while p < total {
        if avx && total >= 32 {
            let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
            let (inv_all, high_all) = strict::uri_invalid_high(unsafe { buf.as_ptr().add(block_ptr) }, true);
            let inv = inv_all & keep_mask(offset);
            if inv != 0 {
                let at = block_ptr + inv.trailing_zeros() as usize;
                let b = buf[at];
                let before = before_mask(at - block_ptr);
                high = high || ((high_all & keep_mask(offset) & before) != 0);
                if b == b' ' { return SpaceScan::Space(at, high); }
                return SpaceScan::Invalid(());
            }
            high = high || ((high_all & keep_mask(offset)) != 0);
            if total - p >= 32 { p += 32; continue; }
            return SpaceScan::Eof;
        }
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
    let mut p = start;
    while p < total {
        if avx && total >= 32 {
            let (block_ptr, offset) = if total - p >= 32 { (p, 0usize) } else { (total - 32, p - (total - 32)) };
            let inv = strict::token_invalid_mask(unsafe { buf.as_ptr().add(block_ptr) }, true) & keep_mask(offset);
            if inv != 0 {
                let at = block_ptr + inv.trailing_zeros() as usize;
                let b = buf[at];
                if b == b' ' { return MethodScan::Space(at); }
                return MethodScan::Invalid(());
            }
            if total - p >= 32 { p += 32; continue; }
            return MethodScan::Eof;
        }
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
