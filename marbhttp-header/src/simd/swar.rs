//! SWAR fallback and aarch64 NEON tier: plain integer blocks (no intrinsics,
//! no feature detection) plus NEON 16-byte block-skipping over the shared SWAR
//! exact-position scanners. Reference for every SIMD tier: SIMD and SWAR must
//! agree on every verdict.

use crate::span::{Error, Header, ParseCursor, Span};
use marbhttp_header_secure::FramingState;
#[cfg(target_arch = "aarch64")]
use {
    crate::simd::MAX_TOTAL,
    crate::span::{RequestHead, ResponseHead},
    core::arch::aarch64::*,
};

// The production fallback when SIMD is disabled or absent,
// on every target. from_le_bytes is used deliberately: on
// any endianness the least-significant byte is the first
// memory byte, so trailing_zeros/8 is the first memory
// byte index.
pub(crate) enum SwarNameScan { Colon(usize), Invalid, Eof }

// Truncated-name / skipped-prefix tchar check for NEON (`neon_scan_name`):
// NEON's 16-byte range check skips separators and high bytes, so any
// skipped prefix must be verified against `TOKEN_MAP` before returning
// `SwarNameScan::Eof` or advancing to the colon.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn partial_name_is_tchar(buf: &[u8], nstart: usize) -> bool {
    buf[nstart..].iter().all(|&b| crate::TOKEN_MAP[b as usize])
}

#[inline(always)]
pub(crate) fn swar_name_scan(buf: &[u8], mut pos: usize) -> SwarNameScan {
    // The 256-byte token map stays hot in 4 L1D cache lines:
    // the first non-token byte decides — ':' ends the name,
    // anything else is malformed — and running out of input
    // leaves a prefix that is already proven token bytes.
    let total = buf.len();
    let ptr = buf.as_ptr();
    while pos + 4 <= total {
        // SAFETY: pos + 4 <= total.
        let b0 = unsafe { *ptr.add(pos) };
        let b1 = unsafe { *ptr.add(pos + 1) };
        let b2 = unsafe { *ptr.add(pos + 2) };
        let b3 = unsafe { *ptr.add(pos + 3) };
        let ok0 = crate::TOKEN_MAP[b0 as usize];
        let ok1 = crate::TOKEN_MAP[b1 as usize];
        let ok2 = crate::TOKEN_MAP[b2 as usize];
        let ok3 = crate::TOKEN_MAP[b3 as usize];
        if ok0 & ok1 & ok2 & ok3 {
            pos += 4;
            continue;
        }
        let (fail_pos, fail_byte) = if !ok0 {
            (pos, b0)
        } else if !ok1 {
            (pos + 1, b1)
        } else if !ok2 {
            (pos + 2, b2)
        } else {
            (pos + 3, b3)
        };
        return if fail_byte == b':' {
            SwarNameScan::Colon(fail_pos)
        } else {
            SwarNameScan::Invalid
        };
    }
    while pos < total {
        // SAFETY: pos < total.
        let b = unsafe { *ptr.add(pos) };
        if crate::TOKEN_MAP[b as usize] {
            pos += 1;
            continue;
        }
        if b == b':' {
            return SwarNameScan::Colon(pos);
        }
        return SwarNameScan::Invalid;
    }
    SwarNameScan::Eof
}

pub(crate) enum SwarValueScan { Eol(usize, bool), Invalid, Eof }

// Per-lane high bits for the bytes that stop a value scan:
// control bytes (TAB included) and DEL.
#[inline(always)]
pub(crate) fn value_stop_mask(chunk: u64) -> u64 {
    let lt = chunk.wrapping_sub(0x2020202020202020) & !chunk;
    let xd = chunk ^ 0x7f7f7f7f7f7f7f7f;
    (lt | (xd.wrapping_sub(0x0101010101010101) & !xd)) & 0x8080808080808080
}

#[inline(always)]
pub(crate) fn swar_value_scan(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let total = buf.len();
    let ptr = buf.as_ptr();
    // Stop lanes are the control bytes and DEL, in one mask.
    // Subtraction borrows can only flag a lane that follows a
    // real stop byte, so the first stop lane always holds a
    // byte that ends or breaks the value: CR, LF, TAB, or a
    // forbidden byte, told apart at that lane.
    while pos + 16 <= total {
        let a = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let sa = value_stop_mask(a);
        if sa == 0 {
            let b = unsafe { core::ptr::read_unaligned(ptr.add(pos + 8) as *const u64) }.to_le();
            let sb = value_stop_mask(b);
            if sb == 0 { pos += 16; continue; }
            let at = pos + 8 + (sb.trailing_zeros() as usize) / 8;
            match unsafe { *ptr.add(at) } {
                b'\r' => return SwarValueScan::Eol(at, true),
                b'\n' => return SwarValueScan::Eol(at, false),
                9 => { pos = at + 1; continue; }
                _ => return SwarValueScan::Invalid,
            }
        }
        let at = pos + (sa.trailing_zeros() as usize) / 8;
        match unsafe { *ptr.add(at) } {
            b'\r' => return SwarValueScan::Eol(at, true),
            b'\n' => return SwarValueScan::Eol(at, false),
            9 => pos = at + 1,
            _ => return SwarValueScan::Invalid,
        }
    }
    while pos + 8 <= total {
        let chunk = unsafe { core::ptr::read_unaligned(ptr.add(pos) as *const u64) }.to_le();
        let stop = value_stop_mask(chunk);
        if stop == 0 { pos += 8; continue; }
        let at = pos + (stop.trailing_zeros() as usize) / 8;
        match unsafe { *ptr.add(at) } {
            b'\r' => return SwarValueScan::Eol(at, true),
            b'\n' => return SwarValueScan::Eol(at, false),
            9 => pos = at + 1,
            _ => return SwarValueScan::Invalid,
        }
    }
    while pos < total {
        let b = unsafe { *ptr.add(pos) };
        if b == b'\r' || b == b'\n' { return SwarValueScan::Eol(pos, b == b'\r'); }
        if !(b == 9 || b > 31) || b == 127 { return SwarValueScan::Invalid; }
        pos += 1;
    }
    SwarValueScan::Eof
}

/// Strategy for scanning a header name and value so SWAR, SSE4.2, and NEON
/// share unified parsing loops with zero abstraction overhead.
pub(crate) trait HeaderScanner {
    /// # Safety
    /// Caller must ensure any target features required by this scanner are enabled.
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan;

    /// # Safety
    /// Caller must ensure any target features required by this scanner are enabled.
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan;
}

pub(crate) struct SwarHeaderScanner;

impl HeaderScanner for SwarHeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        swar_name_scan(buf, nstart)
    }

    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        swar_value_scan(buf, vstart)
    }
}

/// Shared non-resumable header parsing loop parameterized by `FUSED` and the
/// `HeaderScanner` `S` so SWAR, SSE4.2, and NEON share one source of truth
/// with zero abstraction overhead.
///
/// # Safety
/// - `hptr` must be valid for up to `hcap` writes of `Header`.
/// - Any target features required by `S` must be enabled in the caller.
#[inline(always)]
pub(crate) unsafe fn parse_headers_into_with<const FUSED: bool, S: HeaderScanner>(
    buf: &[u8],
    mut pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    mut accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    let mut count = 0usize;
    loop {
        if pos >= total { return Err(Error::Incomplete); }
        if buf[pos] == b'\r' {
            if pos + 1 >= total { return Err(Error::Incomplete); }
            if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' { pos += 1; break; }
        if buf[pos] <= 32 { return Err(Error::Invalid); }
        if count >= hcap { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        let colon_pos = match unsafe { S::scan_name(buf, pos) } {
            SwarNameScan::Colon(c) => c,
            SwarNameScan::Invalid => return Err(Error::Invalid),
            SwarNameScan::Eof => return Err(Error::Incomplete),
        };
        if colon_pos == nstart { return Err(Error::Invalid); }
        let nlen = colon_pos - nstart;
        let mut vstart = colon_pos + 1;
        while vstart < total && (buf[vstart] == b' ' || buf[vstart] == b'\t') { vstart += 1; }
        if vstart >= total { return Err(Error::Incomplete); }
        let (eol_pos, is_cr) = match unsafe { S::scan_value(buf, vstart) } {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => return Err(Error::Incomplete),
        };
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
        if is_cr {
            if eol_pos + 1 >= total { return Err(Error::Incomplete); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos = eol_pos + 2;
        } else {
            pos = eol_pos + 1;
        }
        unsafe {
            core::ptr::write(
                hptr.add(count),
                Header {
                    name: Span { off: nstart as u32, len: nlen as u32 },
                    value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
                },
            );
        }
        if FUSED {
            if let Some(a) = accum.as_deref_mut() {
                a.header(
                    buf,
                    Span { off: nstart as u32, len: nlen as u32 },
                    Span { off: vstart as u32, len: (vend - vstart) as u32 },
                    version_val,
                    is_cr,
                );
            }
        }
        count += 1;
    }
    Ok((pos, count))
}

/// Non-resumable SWAR header scanner shared by request and response parsers,
/// specialized on `FUSED` so non-fused callers skip per-header framing checks.
pub(crate) fn swar_parse_headers_into_const<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    // SAFETY: callers supply a valid `hptr` with capacity `hcap`; `SwarHeaderScanner`
    // requires no target features.
    unsafe { parse_headers_into_with::<FUSED, SwarHeaderScanner>(buf, pos, version_val, hptr, hcap, accum) }
}

/// Safe slot abstraction allowing `swar_parse_headers_resume` to write into
/// either initialized `&mut [Header]` or `&mut [MaybeUninit<Header>]` without
/// introducing `unsafe` code.
pub(crate) trait HeaderSlot {
    fn write_header(&mut self, h: Header);
}

impl HeaderSlot for Header {
    #[inline(always)]
    fn write_header(&mut self, h: Header) {
        *self = h;
    }
}

impl HeaderSlot for core::mem::MaybeUninit<Header> {
    #[inline(always)]
    fn write_header(&mut self, h: Header) {
        self.write(h);
    }
}

/// Shared resumable SWAR header loop used by `parse_request_resume`,
/// `parse_response_resume`, `parse_headers_resume`, and their slice variants.
pub(crate) fn swar_parse_headers_resume<H: HeaderSlot>(
    buf: &[u8],
    mut pos: usize,
    headers: &mut [H],
    cursor: &mut ParseCursor,
    mut count: usize,
) -> Result<(usize, usize), Error> {
    let total = buf.len();
    if count > headers.len()
        || pos > total
        || (pos == 0 && count > 0)
        || cursor.phase > 2
    {
        return Err(Error::Invalid);
    }
    macro_rules! incomplete {
        ($line_start:expr, $phase:expr, $scan:expr, $aux:expr) => {{
            cursor.offset = $line_start as u32;
            cursor.count = count as u32;
            cursor.phase = $phase;
            cursor.scan = $scan as u32;
            cursor.aux = $aux as u32;
            return Err(Error::Incomplete);
        }};
    }
    let mut hint_phase = 0u8;
    let mut hint_scan = 0usize;
    let mut hint_aux = 0usize;
    if cursor.offset as usize == pos {
        hint_phase = cursor.phase;
        hint_scan = cursor.scan as usize;
        hint_aux = cursor.aux as usize;
        match hint_phase {
            0 => {}
            1 => {
                if hint_scan < pos || hint_scan > total {
                    return Err(Error::Invalid);
                }
            }
            2 => {
                if hint_aux <= pos
                    || hint_aux >= total
                    || buf[hint_aux] != b':'
                    || hint_scan <= hint_aux
                    || hint_scan > total
                {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Invalid),
        }
    }
    loop {
        if pos >= total {
            if hint_phase != 0 { incomplete!(pos, hint_phase, hint_scan, hint_aux); }
            incomplete!(pos, 0, 0, 0);
        }
        if buf[pos] == b'\r' {
            if pos + 1 >= total { incomplete!(pos, 0, 0, 0); }
            if buf[pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' { pos += 1; break; }
        if buf[pos] <= 32 { return Err(Error::Invalid); }
        if count >= headers.len() { return Err(Error::TooManyHeaders); }
        let nstart = pos;
        let (colon_pos, value_from) = if hint_phase == 2 {
            (hint_aux, hint_scan)
        } else {
            let scan_from = if hint_phase == 1 { hint_scan } else { pos };
            match swar_name_scan(buf, scan_from) {
                SwarNameScan::Colon(c) => (c, 0),
                SwarNameScan::Invalid => return Err(Error::Invalid),
                SwarNameScan::Eof => incomplete!(nstart, 1, total, 0),
            }
        };
        hint_phase = 0;
        if colon_pos == nstart { return Err(Error::Invalid); }
        let nlen = colon_pos - nstart;
        // Scan directly from the proven value frontier (at least colon_pos + 1).
        // `swar_value_scan` accepts SP and HTAB, so deferring leading-OWS trimming
        // until EOL arrives avoids O(n^2) rescanning of leading whitespace.
        let vscan = value_from.max(colon_pos + 1);
        if vscan >= total { incomplete!(nstart, 2, total, colon_pos); }
        let (eol_pos, is_cr) = match swar_value_scan(buf, vscan) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => incomplete!(nstart, 2, total, colon_pos),
        };
        if is_cr {
            if eol_pos + 1 >= total { incomplete!(nstart, 2, eol_pos, colon_pos); }
            if buf[eol_pos + 1] != b'\n' { return Err(Error::Invalid); }
            pos = eol_pos + 2;
        } else {
            pos = eol_pos + 1;
        }
        let mut vstart = colon_pos + 1;
        while vstart < eol_pos && (buf[vstart] == b' ' || buf[vstart] == b'\t') { vstart += 1; }
        let mut vend = eol_pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
        headers[count].write_header(Header {
            name: Span { off: nstart as u32, len: nlen as u32 },
            value: Span { off: vstart as u32, len: (vend - vstart) as u32 },
        });
        count += 1;
    }
    Ok((pos, count))
}

// ---------------------------------------------------------------------------
// NEON tier (aarch64 only): 16-byte block-skipping over the SWAR scanners
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
define_tier_entry! {
    @request
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_request_neon,
    fused: parse_request_neon_fused,
    accum: parse_request_neon_accum,
    check_total: |total, out| {
        if total > MAX_TOTAL {
            crate::span::reset_request_head(out);
            return Err(Error::Invalid);
        }
    },
    line: |buf| crate::span::parse_request_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

#[cfg(target_arch = "aarch64")]
define_tier_entry! {
    @response
    cfg: cfg(target_arch = "aarch64"),
    target_feature: target_feature(enable = "neon"),
    entry: parse_response_neon,
    fused: parse_response_neon_fused,
    accum: parse_response_neon_accum,
    check_total: |total, out| {
        if total > MAX_TOTAL {
            crate::span::reset_response_head(out);
            return Err(Error::Invalid);
        }
    },
    line: |buf| crate::span::parse_response_line(buf, 0),
    headers: |buf, total, pos, version_val, hptr, hcap, accum| {
        if total < 64 {
            swar_parse_headers_into_const::<FUSED>(buf, pos, version_val, hptr, hcap, accum)
        } else {
            unsafe { neon_parse_headers_into::<FUSED>(buf, pos, version_val, hptr, hcap, accum) }
        }
    }
}

/// NEON 16-byte header-name scanner with RFC 9110 tchar validation.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
    let total = buf.len();
    let mut sp = nstart;
    while sp + 16 <= total {
        // SAFETY: sp + 16 <= total.
        let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
        let cm = vceqq_u8(dat, vdupq_n_u8(b':'));
        let lt = vcleq_u8(dat, vdupq_n_u8(32));
        let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
        let bm = vorrq_u8(lt, eq127);
        if vmaxvq_u8(vorrq_u8(cm, bm)) != 0 {
            break;
        }
        sp += 16;
    }
    if sp > nstart && !partial_name_is_tchar(&buf[..sp], nstart) {
        return SwarNameScan::Invalid;
    }
    swar_name_scan(buf, sp)
}

/// NEON 16-byte header-value scanner.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
pub(crate) unsafe fn neon_scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
    let total = buf.len();
    let mut sp = vstart;
    while sp + 16 <= total {
        // SAFETY: sp + 16 <= total.
        let dat = unsafe { vld1q_u8(buf.as_ptr().add(sp)) };
        let lt = vcltq_u8(dat, vdupq_n_u8(32));
        let tab = vceqq_u8(dat, vdupq_n_u8(9));
        let eq127 = vceqq_u8(dat, vdupq_n_u8(127));
        let bm = vorrq_u8(vandq_u8(lt, vmvnq_u8(tab)), eq127);
        if vmaxvq_u8(bm) != 0 {
            break;
        }
        sp += 16;
    }
    swar_value_scan(buf, sp)
}

#[cfg(target_arch = "aarch64")]
pub(crate) struct NeonHeaderScanner;

#[cfg(target_arch = "aarch64")]
impl HeaderScanner for NeonHeaderScanner {
    #[inline(always)]
    unsafe fn scan_name(buf: &[u8], nstart: usize) -> SwarNameScan {
        // SAFETY: only called from `#[target_feature(enable = "neon")]` functions.
        unsafe { neon_scan_name(buf, nstart) }
    }

    #[inline(always)]
    unsafe fn scan_value(buf: &[u8], vstart: usize) -> SwarValueScan {
        // SAFETY: only called from `#[target_feature(enable = "neon")]` functions.
        unsafe { neon_scan_value(buf, vstart) }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn neon_parse_headers_into<const FUSED: bool>(
    buf: &[u8],
    pos: usize,
    version_val: u8,
    hptr: *mut Header,
    hcap: usize,
    accum: Option<&mut FramingState>,
) -> Result<(usize, usize), Error> {
    // SAFETY: `hptr`/`hcap` contract is upheld by the caller, and `neon` is enabled here.
    unsafe { parse_headers_into_with::<FUSED, NeonHeaderScanner>(buf, pos, version_val, hptr, hcap, accum) }
}
