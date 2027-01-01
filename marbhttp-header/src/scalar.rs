#![forbid(unsafe_code)]
//! Pure-safe scalar/SWAR parsing, bit-packing, header lookup, and URI grammar helpers.
//!
//! Extracted from `simd.rs` so that non-SIMD logic is statically guaranteed free of `unsafe`.

use crate::ensure;
use crate::span::{Error, Header, ParseCursor, Span};
use core::mem::MaybeUninit;
use marbhttp_header_secure::{_swar::word_has_mask, trim_ows as trim_ows_slice, HeadMeta};

pub(crate) const MAX_TOTAL: usize = 1_048_576;

macro_rules! def_get_le {
    ($($g:ident, $r:ident : $ty:ty, $n:literal);* $(,)?) => {
        $(
            #[inline(always)]
            pub(crate) fn $g(b: &[u8], off: usize) -> Option<$ty> {
                b.get(off..)?.first_chunk::<$n>().copied().map(<$ty>::from_le_bytes)
            }
            #[inline(always)]
            pub(crate) fn $r(b: &[u8], off: usize) -> $ty {
                $g(b, off).unwrap_or(0)
            }
        )*
    };
}
def_get_le!(get_le_u16, read_le_u16: u16, 2; get_le_u32, read_le_u32: u32, 4; get_le_u64, read_le_u64: u64, 8);

// --- Bit-packing & parse result codecs ---

pub(crate) const FUSED_ERR_BIT: u64 = 1u64 << 63;
pub(crate) const FUSED_SEC_MASK_BIT: u64 = 1u64 << 62;
pub(crate) const FUSED_FALLBACK_ERR: u64 = FUSED_ERR_BIT | 3;
pub(crate) const FUSED_END_MASK: u64 = 0x1f_ffff;
pub(crate) const FUSED_US_SHIFT: u32 = 21;
pub(crate) const FUSED_US_MASK: u64 = 0x7_ffff;
pub(crate) const FUSED_CRLF_SHIFT: u32 = 41;

#[inline(always)]
pub(crate) const fn pack_fused(end: usize, us_idx: usize, path_ok: bool, meta: HeadMeta) -> u64 {
    (end as u64) | ((us_idx as u64) << FUSED_US_SHIFT) | ((path_ok as u64) << 40) | ((meta.strict_crlf as u64) << FUSED_CRLF_SHIFT) | (((meta.known_method as u64) & 0xf) << 42)
}
#[inline(always)]
pub(crate) const fn pack_fused_err(e: Error) -> u64 {
    FUSED_ERR_BIT
        | match e {
            Error::Incomplete => 0,
            Error::Invalid => 1,
            Error::TooManyHeaders => 2,
        }
}
#[inline(always)]
pub(crate) const fn unpack_fused_err(v: u64) -> Error {
    match v & 3 {
        0 => Error::Incomplete,
        1 => Error::Invalid,
        _ => Error::TooManyHeaders,
    }
}
#[inline(always)]
pub(crate) const fn unpack_fused(v: u64) -> (usize, usize, bool, HeadMeta) {
    ((v & FUSED_END_MASK) as usize, ((v >> FUSED_US_SHIFT) & FUSED_US_MASK) as usize, ((v >> 40) & 1) != 0, HeadMeta::new(((v >> 42) & 0xf) as u8, ((v >> FUSED_CRLF_SHIFT) & 1) != 0, 0))
}

#[inline(always)]
pub(crate) fn unpack_parse_res(v: u64) -> Result<usize, Error> {
    if (v & FUSED_ERR_BIT) == 0 {
        Ok((v & FUSED_END_MASK) as usize)
    } else {
        Err(unpack_fused_err(v))
    }
}
#[inline(always)]
pub(crate) fn unpack_parse_res_ascii(v: u64) -> Result<(usize, bool), Error> {
    if (v & FUSED_ERR_BIT) == 0 {
        Ok(((v & FUSED_END_MASK) as usize, ((v >> 40) & 1) != 0))
    } else {
        Err(unpack_fused_err(v))
    }
}

// --- Pure-safe string, token, ETag, OWS & path helpers ---

#[inline(always)]
pub(crate) fn path_stop_mask(x: u64) -> u64 {
    ((x.wrapping_sub(0x2121_2121_2121_2121u64) & !x) | x | x.wrapping_add(0x0101_0101_0101_0101u64)) & 0x8080_8080_8080_8080u64
}
pub(crate) enum PathScan {
    Space(usize),
    Invalid,
    Eof,
}
#[inline(always)]
pub(crate) fn path_scan_swar_tail<const FUSED: bool>(buf: &[u8], mut pos: usize, path_ok: &mut bool) -> PathScan {
    let total = buf.len();
    while pos + 8 <= total {
        let w = read_le_u64(buf, pos);
        let stop = path_stop_mask(w);
        if stop != 0 {
            let o = (stop.trailing_zeros() as usize) >> 3;
            if ((w >> (o << 3)) as u8) != b' ' {
                return PathScan::Invalid;
            }
            if FUSED && *path_ok && o > 0 {
                *path_ok = (marbhttp_header_secure::uri::_swar_bad_pchar8(w) & (u64::MAX >> (64 - (o << 3)))) == 0;
            }
            return PathScan::Space(pos + o);
        }
        if FUSED && *path_ok {
            *path_ok = marbhttp_header_secure::uri::_swar_bad_pchar8(w) == 0;
        }
        pos += 8;
    }
    while pos < total {
        let b = buf[pos];
        if b == b' ' {
            return PathScan::Space(pos);
        } else if !(33..=126).contains(&b) {
            return PathScan::Invalid;
        }
        if FUSED && *path_ok {
            *path_ok = (b | 0x20).wrapping_sub(b'a') <= 25 || (b.wrapping_sub(0x26) <= 25 && (b | 2) != b'>') || b == b'_';
        }
        pos += 1;
    }
    PathScan::Eof
}
#[inline(always)]
pub(crate) fn ascii_or_empty(sl: &[u8]) -> &str {
    if sl.is_ascii() {
        core::str::from_utf8(sl).unwrap_or("")
    } else {
        ""
    }
}
#[inline(always)]
pub(crate) fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && (a.is_empty() || (((a[0] ^ b[0]) & !0x20) == 0 && marbhttp_header_secure::_swar::eq_ascii_ci(a, b)))
}
#[inline(always)]
pub(crate) fn fold_byte(b: u8) -> (u8, u8) {
    if b.is_ascii_alphabetic() {
        (0x20, b | 0x20)
    } else {
        (0, b)
    }
}
#[inline(always)]
pub(crate) fn scan_token_end(input: &[u8], i: usize) -> usize {
    marbhttp_header_secure::_swar::scan_token_end(input, i)
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
pub(crate) const fn is_ows_trim<const RELAXED: bool>(b: u8) -> bool {
    if RELAXED {
        matches!(b, b' ' | b'\t')
    } else {
        b <= b' '
    }
}
#[inline(always)]
pub(crate) fn trim_ows(b: &[u8], s: usize, e: usize) -> (usize, usize) {
    let t = trim_ows_slice(&b[s..e]);
    let ns = t.as_ptr().addr() - b.as_ptr().addr();
    (ns, ns + t.len())
}
#[inline(always)]
pub(crate) fn consume_eol(b: &[u8], eol: usize, cr: bool) -> Result<usize, Error> {
    if !cr {
        return Ok(eol + 1);
    }
    match b.get(eol + 1) {
        Some(b'\n') => Ok(eol + 2),
        None => Err(Error::Incomplete),
        Some(_) => Err(Error::Invalid),
    }
}

// --- SWAR header/value scanners, partial parser, block parser & index builder ---

pub(crate) enum SwarNameScan {
    Colon(usize),
    Invalid,
    Eof,
}
#[inline(always)]
pub(crate) fn swar_name_scan(buf: &[u8], pos: usize) -> SwarNameScan {
    let e = scan_token_end(buf, pos);
    if e < buf.len() {
        if buf[e] == b':' {
            SwarNameScan::Colon(e)
        } else {
            SwarNameScan::Invalid
        }
    } else {
        SwarNameScan::Eof
    }
}
#[inline(always)]
pub(crate) fn swar_name_scan_track_us(buf: &[u8], mut pos: usize) -> (SwarNameScan, bool) {
    let mut saw_us = false;
    while pos < buf.len() {
        let b = buf[pos];
        if crate::is_tchar_byte(b) {
            saw_us |= b == b'_';
            pos += 1;
        } else if b == b':' {
            return (SwarNameScan::Colon(pos), saw_us);
        } else {
            return (SwarNameScan::Invalid, saw_us);
        }
    }
    (SwarNameScan::Eof, saw_us)
}
#[inline]
pub(crate) fn parse_headers_with<const RESUME: bool, const TRACK_US: bool>(
    buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>], cur: &mut ParseCursor, mut cnt: usize, sec_len_mask: u64,
) -> Result<(usize, usize, bool, usize), Error> {
    let (tot, hcap, mut all_crlf, mut flags, mut sec_mask, mut hp, mut hs, mut ha) = (buf.len(), headers.len(), true, 0u8, 0u64, 0u8, 0usize, 0usize);
    let mut us_idx = usize::MAX;
    let fused = sec_len_mask != 0;
    if RESUME {
        ensure!(cnt <= hcap && pos <= tot && !(pos == 0 && cnt > 0) && cur.phase <= 2 && cur.flags <= 31, Error::Invalid);
        (flags, sec_mask) = (cur.flags, cur.sec_mask);
        if cur.offset as usize == pos {
            (hp, hs, ha) = (cur.phase, cur.scan as usize, cur.aux as usize);
            ensure!(matches!(hp, 0) || (hp == 1 && hs >= pos && hs <= tot) || (hp == 2 && ha > pos && ha < tot && buf[ha] == b':' && hs > ha && hs <= tot), Error::Invalid);
        }
    }
    macro_rules! inc {
        ($o:expr, $p:expr, $s:expr, $a:expr) => {{
            if RESUME {
                *cur = ParseCursor { offset: $o as u32, count: cnt as u32, phase: $p, scan: $s as u32, aux: $a as u32, sec_mask, flags };
            }
            return Err(Error::Incomplete);
        }};
    }
    loop {
        if pos >= tot {
            inc!(pos, hp, if hp != 0 { hs } else { 0 }, if hp != 0 { ha } else { 0 });
        }
        match buf[pos] {
            b'\r' => match consume_eol(buf, pos, true) {
                Ok(n) => {
                    pos = n;
                    break;
                }
                Err(Error::Incomplete) => inc!(pos, 0, 0, 0),
                Err(e) => return Err(e),
            },
            b'\n' => {
                all_crlf = false;
                if RESUME && fused {
                    flags |= crate::span::CUR_NON_CRLF;
                }
                pos += 1;
                break;
            }
            b if b <= 32 => return Err(Error::Invalid),
            _ => {}
        }
        ensure!(cnt < hcap, Error::TooManyHeaders);
        let ns = pos;
        let (cp, vf) = if RESUME && hp == 2 {
            (ha, hs)
        } else {
            let nstart = if RESUME && hp == 1 { hs } else { pos };
            let need_us = (RESUME && fused && (flags & crate::span::CUR_US) == 0) || (TRACK_US && us_idx == usize::MAX);
            let (scan, saw_us) = if need_us { swar_name_scan_track_us(buf, nstart) } else { (swar_name_scan(buf, nstart), false) };
            match scan {
                SwarNameScan::Colon(c) if c > ns => {
                    if saw_us {
                        if RESUME && fused {
                            flags |= crate::span::CUR_US;
                        }
                        if TRACK_US && us_idx == usize::MAX {
                            us_idx = cnt;
                        }
                    }
                    (c, 0)
                }
                SwarNameScan::Eof => {
                    if RESUME && fused && saw_us {
                        flags |= crate::span::CUR_US;
                    }
                    inc!(ns, 1, tot, 0);
                }
                _ => return Err(Error::Invalid),
            }
        };
        hp = 0;
        let vsc = if RESUME { vf.max(cp + 1) } else { cp + 1 };
        if vsc >= tot {
            inc!(ns, 2, tot, cp);
        }
        let (eol, cr) = match swar_value_scan(buf, vsc) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return Err(Error::Invalid),
            SwarValueScan::Eof => inc!(ns, 2, tot, cp),
        };
        pos = match consume_eol(buf, eol, cr) {
            Ok(n) => n,
            Err(Error::Incomplete) => inc!(ns, 2, eol, cp),
            Err(e) => return Err(e),
        };
        all_crlf &= cr;
        if RESUME && fused {
            if !cr {
                flags |= crate::span::CUR_NON_CRLF;
            }
            let nlen = cp - ns;
            if nlen >= 64 {
                flags |= crate::span::CUR_LONG_NAME;
            } else if cnt < 64 && ((sec_len_mask >> nlen) & 1) != 0 && marbhttp_header_secure::_swar::maybe_security_header_first(nlen, buf[ns]) {
                sec_mask |= 1u64 << cnt;
            }
        }
        let (vs, ve) = trim_ows(buf, cp + 1, eol);
        headers[cnt].write(Header { name: Span { off: ns as u32, len: (cp - ns) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } });
        cnt += 1;
    }
    if RESUME {
        cur.flags = flags;
        cur.sec_mask = sec_mask;
    }
    Ok((pos, cnt, all_crlf, us_idx.min(cnt)))
}
#[cold]
#[inline(never)]
pub(crate) fn swar_parse_headers_into_const(b: &[u8], pos: usize, h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize, u64, bool), Error> {
    parse_headers_with::<false, false>(b, pos, h, &mut ParseCursor::default(), 0, 0).map(|(e, c, crlf, _)| (e, c, crlf, 0, 0, false))
}
#[cold]
#[inline(never)]
pub(crate) fn swar_parse_headers_into_track_us(b: &[u8], pos: usize, h: &mut [MaybeUninit<Header>]) -> Result<(usize, usize, bool, usize), Error> {
    parse_headers_with::<false, true>(b, pos, h, &mut ParseCursor::default(), 0, 0)
}
#[cold]
#[inline(never)]
pub(crate) fn swar_parse_headers_resume(buf: &[u8], pos: usize, headers: &mut [MaybeUninit<Header>], cur: &mut ParseCursor, cnt: usize, sec_len_mask: u64) -> Result<(usize, usize), Error> {
    parse_headers_with::<true, false>(buf, pos, headers, cur, cnt, sec_len_mask).map(|(p, c, _, _)| (p, c))
}
pub(crate) enum SwarValueScan {
    Eol(usize, bool),
    Invalid,
    Eof,
}
#[inline(always)]
fn value_stop_mask(c: u64) -> u64 {
    (c.wrapping_sub(0x2020_2020_2020_2020) & !c & 0x8080_8080_8080_8080) | word_has_mask(c, 0x7f)
}
#[inline]
fn swar_value_scan_inner<const RELAXED: bool>(buf: &[u8], mut pos: usize) -> SwarValueScan {
    let tot = buf.len();
    macro_rules! chk8 {
        ($o:expr) => {{
            let w = read_le_u64(buf, $o);
            let s = if RELAXED { word_has_mask(w, b'\r') | word_has_mask(w, b'\n') | word_has_mask(w, 0) } else { value_stop_mask(w) };
            if s != 0 {
                let at = $o + ((s.trailing_zeros() as usize) >> 3);
                match buf[at] {
                    b'\r' => return SwarValueScan::Eol(at, true),
                    b'\n' => return SwarValueScan::Eol(at, false),
                    9 if !RELAXED => {
                        pos = at + 1;
                        continue;
                    }
                    _ => return SwarValueScan::Invalid,
                }
            }
        }};
    }
    if !RELAXED {
        while pos + 16 <= tot {
            chk8!(pos);
            chk8!(pos + 8);
            pos += 16;
        }
    }
    while pos + 8 <= tot {
        chk8!(pos);
        pos += 8;
    }
    while pos < tot {
        match buf[pos] {
            b'\r' => return SwarValueScan::Eol(pos, true),
            b'\n' => return SwarValueScan::Eol(pos, false),
            0 if RELAXED => return SwarValueScan::Invalid,
            b if !RELAXED && (!(b == 9 || b > 31) || b == 127) => return SwarValueScan::Invalid,
            _ => pos += 1,
        }
    }
    SwarValueScan::Eof
}
#[inline]
pub(crate) fn swar_value_scan(buf: &[u8], pos: usize) -> SwarValueScan {
    swar_value_scan_inner::<false>(buf, pos)
}
pub(crate) enum PartialHeaders {
    Done(usize, usize),
    Stop(usize, usize),
    Incomplete(usize, usize),
    TooManyHeaders(usize, usize),
}
#[cold]
#[inline(never)]
pub(crate) fn swar_parse_headers_partial<const RELAXED: bool>(buf: &[u8], mut pos: usize, headers: &mut [MaybeUninit<Header>], mut cnt: usize) -> PartialHeaders {
    let (tot, hcap) = (buf.len(), headers.len());
    loop {
        if pos >= tot {
            return PartialHeaders::Incomplete(pos, cnt);
        }
        match buf[pos] {
            b'\r' => match consume_eol(buf, pos, true) {
                Ok(n) => return PartialHeaders::Done(n, cnt),
                Err(Error::Incomplete) => return PartialHeaders::Incomplete(pos, cnt),
                Err(_) => return PartialHeaders::Stop(pos, cnt),
            },
            b'\n' => return PartialHeaders::Done(pos + 1, cnt),
            b if b <= 32 => return PartialHeaders::Stop(pos, cnt),
            _ => {}
        }
        if cnt >= hcap {
            return PartialHeaders::TooManyHeaders(pos, cnt);
        }
        let cp = match swar_name_scan(buf, pos) {
            SwarNameScan::Colon(c) if c > pos => c,
            SwarNameScan::Eof => return PartialHeaders::Incomplete(pos, cnt),
            _ => return PartialHeaders::Stop(pos, cnt),
        };
        let (eol, cr) = match swar_value_scan_inner::<RELAXED>(buf, cp + 1) {
            SwarValueScan::Eol(e, c) => (e, c),
            SwarValueScan::Invalid => return PartialHeaders::Stop(pos, cnt),
            SwarValueScan::Eof => return PartialHeaders::Incomplete(pos, cnt),
        };
        let next_pos = match consume_eol(buf, eol, cr) {
            Ok(n) => n,
            Err(Error::Incomplete) => return PartialHeaders::Incomplete(pos, cnt),
            Err(_) => return PartialHeaders::Stop(pos, cnt),
        };
        let (vs, ve) = trim_ows(buf, cp + 1, eol);
        headers[cnt].write(Header { name: Span { off: pos as u32, len: (cp - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } });
        cnt += 1;
        pos = next_pos;
    }
}
pub(crate) fn for_each_checked_header_swar(sl: &[u8], hs: usize, mut on_hdr: impl FnMut(Span, Span) -> Result<(), Error>) -> Result<(), Error> {
    let (he, mut pos) = (sl.len(), hs);
    while pos < he {
        ensure!(!matches!(sl[pos], b' ' | b'\t'), Error::Invalid);
        let SwarNameScan::Colon(cp) = swar_name_scan(sl, pos) else { return Err(Error::Invalid) };
        ensure!(cp != pos, Error::Invalid);
        let SwarValueScan::Eol(le, cr) = swar_value_scan(sl, cp + 1) else { return Err(Error::Invalid) };
        ensure!(!cr || (le + 1 < he && sl[le + 1] == b'\n'), Error::Invalid);
        let (vs, ve) = trim_ows(sl, cp + 1, le);
        on_hdr(Span { off: pos as u32, len: (cp - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 })?;
        pos = le + 1 + usize::from(cr);
    }
    Ok(())
}
#[inline(always)]
pub(crate) fn swar_eol_mask(c: u64) -> u64 {
    word_has_mask(c, b'\r') | word_has_mask(c, b'\n')
}
#[inline(always)]
pub(crate) fn pack_swar_bits(m: u64) -> u64 {
    (m.wrapping_mul(0x0002_0408_1020_4081) >> 56) & 0xFF
}
#[inline(always)]
pub(crate) fn blank_search_scalar_tail(buf: &[u8], mut j: usize) -> Option<usize> {
    let tot = buf.len();
    while j < tot {
        if (buf[j] == b'\r' && j + 1 < tot && buf[j + 1] == b'\n') || buf[j] == b'\n' {
            return Some(j);
        }
        while j < tot && buf[j] != b'\n' {
            j += 1;
        }
        j += usize::from(j < tot);
    }
    None
}
#[inline(always)]
pub(crate) fn advance_eol_idx(buf: &[u8], le: usize, he: usize) -> usize {
    if le >= he {
        he
    } else {
        le + 1 + usize::from(buf[le] == b'\r' && le + 1 < he && buf[le + 1] == b'\n')
    }
}
#[inline(always)]
pub(crate) fn record_known_header_slot(idx: &mut marbhttp_header_secure::HeaderIndex, name: &[u8], slot: usize) {
    if let Some(kh) = marbhttp_header_secure::classify_known_header(name) {
        idx.record_slot(kh, slot);
    }
}
#[inline]
pub(crate) fn build_header_index_swar(buf: &[u8], mut pos: usize, he: usize, mut slot: usize, idx: &mut marbhttp_header_secure::HeaderIndex) {
    while pos < he {
        let (at, is_colon) = crate::simd::find_colon_or_eol_swar_slice(buf, pos, he);
        let le = if is_colon {
            if let Some(kh) = marbhttp_header_secure::classify_known_header(&buf[pos..at]) {
                idx.record_slot(kh, slot);
            }
            slot += 1;
            find_eol_swar(buf, at + 1, he)
        } else {
            at
        };
        pos = advance_eol_idx(buf, le, he);
    }
}
#[cold]
#[inline(never)]
pub(crate) fn parse_header_block_swar(sl: &[u8], hs: usize, start_slot: usize, out: &mut [Header], idx: &mut marbhttp_header_secure::HeaderIndex) -> Result<usize, Error> {
    let mut slot = start_slot;
    for_each_checked_header_swar(sl, hs, |name, value| {
        ensure!(slot < out.len(), Error::TooManyHeaders);
        out[slot] = Header { name, value };
        record_known_header_slot(idx, name.as_slice(sl), slot);
        slot += 1;
        Ok(())
    })?;
    Ok(slot)
}

// --- Scalar header name/value lookup helpers ---

#[inline(always)]
fn word32_has_delim(w: u32) -> bool {
    const LO: u32 = 0x0101_0101;
    const HI: u32 = 0x8080_8080;
    let c = w ^ 0x3a3a_3a3a;
    let r = w ^ 0x0d0d_0d0d;
    let n = w ^ 0x0a0a_0a0a;
    (((c.wrapping_sub(LO) & !c) | (r.wrapping_sub(LO) & !r) | (n.wrapping_sub(LO) & !n)) & HI) != 0
}
#[inline(always)]
pub(crate) fn has_header_name_delim(name: &[u8]) -> bool {
    let len = name.len();
    if len == 4 {
        return word32_has_delim(read_le_u32(name, 0));
    }
    if len >= 8 {
        let has_delim = |w| (word_has_mask(w, b':') | word_has_mask(w, b'\r') | word_has_mask(w, b'\n')) != 0;
        let mut p = 0usize;
        while p + 8 <= len {
            if has_delim(read_le_u64(name, p)) {
                return true;
            }
            p += 8;
        }
        return has_delim(read_le_u64(name, len - 8));
    }
    if len >= 4 {
        return word32_has_delim(read_le_u32(name, 0)) || word32_has_delim(read_le_u32(name, len - 4));
    }
    name.iter().any(|&b| matches!(b, b':' | b'\r' | b'\n'))
}
#[inline(always)]
pub(crate) fn name_eq_ci_unchecked(hay: &[u8], name: &[u8]) -> bool {
    marbhttp_header_secure::_swar::eq_ascii_ci(hay, name)
}
#[cold]
#[inline(never)]
fn trim_ows_slice_slow(buf: &[u8], s: usize, e: usize) -> (usize, usize) {
    trim_ows(buf, s, e)
}
#[inline(always)]
pub(crate) fn trim_leading_ows(buf: &[u8], mut vs: usize, he: usize) -> usize {
    vs += usize::from(vs < he && buf[vs] == b' ');
    if vs < he && matches!(buf[vs], b' ' | b'\t') {
        vs = trim_ows_slice_slow(buf, vs + 1, he).0;
    }
    vs
}
#[inline(always)]
pub(crate) fn finish_value_span(buf: &[u8], vs: usize, mut ve: usize) -> Span {
    if ve > vs && matches!(buf[ve - 1], b' ' | b'\t') {
        ve = trim_ows_slice_slow(buf, vs, ve - 1).1;
    }
    Span { off: vs as u32, len: (ve - vs) as u32 }
}
#[inline(always)]
pub(crate) fn find_eol_swar(buf: &[u8], p: usize, he: usize) -> usize {
    marbhttp_header_secure::_swar::find_eol_swar(&buf[..he], p).unwrap_or(he)
}
#[inline]
pub(crate) fn find_colon_or_eol_swar_slice(buf: &[u8], start: usize, end: usize) -> (usize, bool) {
    let (end, mut p) = (end.min(buf.len()), start);
    while p + 8 <= end {
        let w = read_le_u64(buf, p);
        let h = word_has_mask(w, b':') | swar_eol_mask(w);
        if h != 0 {
            let at = p + ((h.trailing_zeros() as usize) >> 3);
            return (at, buf[at] == b':');
        }
        p += 8;
    }
    while p < end {
        let b = buf[p];
        if matches!(b, b':' | b'\r' | b'\n') {
            return (p, b == b':');
        }
        p += 1;
    }
    (end, false)
}
#[inline(always)]
pub(crate) fn check_candidates(buf: &[u8], base: usize, mut cand: u64, he: usize, name: &[u8], lf: u8, lt: u8) -> Option<usize> {
    let nlen = name.len();
    while cand != 0 {
        let pos = base + cand.trailing_zeros() as usize;
        cand &= cand - 1;
        if pos + nlen < he && buf[pos + nlen] == b':' && (buf[pos + nlen - 1] | lf) == lt && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
            return Some(pos + nlen + 1);
        }
    }
    None
}
#[inline(always)]
pub(crate) fn name_pre(name: &[u8]) -> (u8, u8, u8, u8) {
    let ((a, b), (c, d)) = (fold_byte(name[0]), fold_byte(name[name.len() - 1]));
    (a, b, c, d)
}
#[inline(always)]
pub(crate) fn get_header_scalar_tail(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<(Span, usize)> {
    let (nlen, mut pos) = (name.len(), hs);
    while pos < he {
        let le = find_eol_swar(buf, pos, he);
        if pos + nlen < le && buf[pos + nlen] == b':' && name_eq_ci_unchecked(&buf[pos..pos + nlen], name) {
            return Some((finish_value_span(buf, trim_leading_ows(buf, pos + nlen + 1, le), le), le));
        }
        if le >= he {
            break;
        }
        pos = advance_eol_idx(buf, le, he);
    }
    None
}

// --- Pure-safe host, IPv4, port & URI grammar helpers ---

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(always)]
pub(crate) fn port_valid_fast(p: &[u8]) -> bool {
    let n = p.len();
    if n == 0 || n > 5 {
        return false;
    }
    let mut v = 0u32;
    for &c in p {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return false;
        }
        v = v * 10 + d as u32;
    }
    v <= 65_535
}
#[cold]
#[inline(never)]
pub(crate) fn host_valid_cold(buf: &[u8], hs: Span) -> bool {
    marbhttp_header_secure::host_valid(hs.as_slice(buf))
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
/// Validates a dotted-quad IPv4 literal (`0.0.0.0`..`255.255.255.255`) with no leading zeros.
#[cold]
#[inline(never)]
pub(crate) fn fast_ipv4_inline(s: &[u8]) -> bool {
    let (mut i, len) = (0usize, s.len());
    for octet in 0..4 {
        if i >= len {
            return false;
        }
        let d0 = s[i].wrapping_sub(b'0');
        if d0 > 9 {
            return false;
        }
        let mut val = u16::from(d0);
        i += 1;
        if d0 != 0 {
            while i < len && s[i] != b'.' {
                let d = s[i].wrapping_sub(b'0');
                if d > 9 || val > 25 {
                    return false;
                }
                val = val * 10 + u16::from(d);
                i += 1;
            }
            if val > 255 {
                return false;
            }
        }
        if octet < 3 {
            if i >= len || s[i] != b'.' {
                return false;
            }
            i += 1;
        }
    }
    i == len
}
#[inline(always)]
pub(crate) fn is_ascii_hex_pair(b1: u8, b2: u8) -> bool {
    ((b1.wrapping_sub(b'0') <= 9) | ((b1 | 0x20).wrapping_sub(b'a') <= 5)) & ((b2.wrapping_sub(b'0') <= 9) | ((b2 | 0x20).wrapping_sub(b'a') <= 5))
}
#[inline(always)]
pub(crate) fn check_pct_swar_mask(s: &[u8], base: usize, mut mask: u64) -> bool {
    while mask != 0 {
        let idx = base + ((mask.trailing_zeros() >> 3) as usize);
        if idx + 2 >= s.len() || !is_ascii_hex_pair(s[idx + 1], s[idx + 2]) {
            return false;
        }
        mask &= mask.wrapping_sub(1);
    }
    true
}
#[inline(always)]
pub(crate) fn make_uri_pq(base_off: u32, len: usize, q: Option<usize>) -> marbhttp_header_secure::uri::PathAndQuery {
    match q {
        Some(qi) => marbhttp_header_secure::uri::PathAndQuery { path: Span { off: base_off, len: qi as u32 }, query: Some(Span { off: base_off + qi as u32 + 1, len: (len - qi - 1) as u32 }) },
        None => marbhttp_header_secure::uri::PathAndQuery { path: Span { off: base_off, len: len as u32 }, query: None },
    }
}
#[inline(always)]
pub(crate) fn scan_uri_pq_short(s: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::PathAndQuery> {
    let len = s.len();
    if (8..16).contains(&len) {
        let (w0, w1) = (read_le_u64(s, 0), read_le_u64(s, len - 8));
        let (bm0, bm1) = (marbhttp_header_secure::uri::_swar_bad_pchar8(w0), marbhttp_header_secure::uri::_swar_bad_pchar8(w1));
        if (bm0 | bm1) != 0 {
            let (p0, p1) = (word_has_mask(w0, b'%'), word_has_mask(w1, b'%'));
            if ((bm0 & !p0) | (bm1 & !p1)) != 0 || !check_pct_swar_mask(s, 0, bm0) || !check_pct_swar_mask(s, len - 8, bm1) {
                return None;
            }
        }
        let q0 = word_has_mask(w0, b'?');
        let q = if q0 != 0 {
            Some((q0.trailing_zeros() >> 3) as usize)
        } else {
            let q1 = word_has_mask(w1, b'?');
            (q1 != 0).then(|| len - 8 + ((q1.trailing_zeros() >> 3) as usize))
        };
        return Some(make_uri_pq(base_off, len, q));
    }
    if len < 8 {
        let (mut i, mut q) = (0usize, None);
        while i < len {
            let b = s[i];
            if b == b'?' {
                if q.is_none() {
                    q = Some(i);
                }
                i += 1;
            } else if b == b'%' {
                if i + 2 >= len || !is_ascii_hex_pair(s[i + 1], s[i + 2]) {
                    return None;
                }
                i += 3;
            } else if (b | 0x20).wrapping_sub(b'a') <= 25 || b.wrapping_sub(b'0') <= 9 || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
                i += 1;
            } else {
                return None;
            }
        }
        return Some(make_uri_pq(base_off, len, q));
    }
    None
}
#[inline(always)]
pub(crate) fn parse_http_scheme_len(w: u64) -> Option<usize> {
    if (w | 0x0000_0020_2020_2020) == u64::from_le_bytes(*b"https://") {
        Some(5)
    } else if ((w & 0x00FF_FFFF_FFFF_FFFF) | 0x0000_0000_2020_2020) == u64::from_le_bytes(*b"http://\0") {
        Some(4)
    } else {
        None
    }
}
#[inline(always)]
pub(crate) fn ipv6_struct_valid(col: u64, n: usize) -> bool {
    let mask = (1u64 << n) - 1;
    let dc = col & (col >> 1);
    let hex = mask & !col;
    let h2 = hex & (hex >> 1);
    let groups = (hex & !(hex >> 1)).count_ones();
    let bad_struct = (dc & (dc >> 1))
        | (dc & dc.wrapping_sub(1))
        | (h2 & (h2 >> 2) & (hex >> 4))
        | ((col & 1) & !(col >> 1))
        | (((col >> (n - 1)) & 1) & !(col >> (n - 2)))
        | u64::from(if dc != 0 { groups >= 8 } else { groups != 8 });
    bad_struct == 0
}
#[inline(always)]
pub(crate) fn parse_abs_port_inline(ps: &[u8], i: usize) -> Option<(Option<u16>, usize)> {
    let len = ps.len();
    if i >= len || ps[i] == b'/' || ps[i] == b'?' {
        return Some((None, i));
    }
    if i + 4 < len {
        let term = ps[i + 4];
        if term == b'/' || term == b'?' {
            let w = u32::from_le_bytes([ps[i], ps[i + 1], ps[i + 2], ps[i + 3]]);
            let sub = w.wrapping_sub(0x3030_3030);
            if ((sub | w.wrapping_add(0x4646_4646)) & 0x8080_8080) == 0 {
                return Some((Some(crate::range::swar_dec4_le(sub) as u16), i + 4));
            }
        }
    }
    let d0 = ps[i].wrapping_sub(b'0');
    if d0 > 9 {
        return None;
    }
    let (mut p, mut k, lim) = (d0 as u32, i + 1, len.min(i + 5));
    while k < lim {
        let b = ps[k];
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            (p, k) = (p * 10 + d as u32, k + 1);
        } else if b == b'/' || b == b'?' {
            return (p <= 65_535).then_some((Some(p as u16), k));
        } else {
            return None;
        }
    }
    if (k < len && ps[k] != b'/' && ps[k] != b'?') || p > 65_535 {
        return None;
    }
    Some((Some(p as u16), k))
}
#[inline(always)]
pub(crate) fn parse_abs_port_after_host(ps: &[u8], end: usize) -> Option<(Option<u16>, usize)> {
    match ps.get(end).copied() {
        None | Some(b'/' | b'?') => Some((None, end)),
        Some(b':') => parse_abs_port_inline(ps, end + 1),
        _ => None,
    }
}
#[inline(always)]
pub(crate) fn build_abs_target(
    base_off: u32, scheme_len: usize, auth_start: usize, host_len: usize, port: Option<u16>, kind: marbhttp_header_secure::uri::HostKind, pq: Option<marbhttp_header_secure::uri::PathAndQuery>,
) -> marbhttp_header_secure::uri::ParsedTarget {
    use marbhttp_header_secure::uri::{Authority, ParsedTarget, TargetForm};
    ParsedTarget {
        form: TargetForm::Absolute,
        scheme: Some(Span { off: base_off, len: scheme_len as u32 }),
        authority: Some(Authority { host: Span { off: base_off + auth_start as u32, len: host_len as u32 }, port, kind }),
        path_and_query: pq,
    }
}
#[inline(never)]
pub(crate) fn scan_abs_http_short(ps: &[u8], base_off: u32) -> Option<marbhttp_header_secure::uri::ParsedTarget> {
    use marbhttp_header_secure::uri::HostKind;
    let len = ps.len();
    let scheme_len = parse_http_scheme_len(read_le_u64(ps, 0))?;
    let auth_start = scheme_len + 3;
    if auth_start >= len {
        return None;
    }
    let (host_len, kind) = if ps[auth_start] == b'[' {
        let s_off = auth_start + 1;
        let max_end = len.min(s_off + 40);
        let (mut i, mut colon_mask, mut close_bracket) = (s_off, 0u64, None);
        while i < max_end {
            match ps[i] {
                b']' => {
                    close_bracket = Some(i - s_off);
                    break;
                }
                b':' => colon_mask |= 1u64 << (i - s_off),
                b if b.is_ascii_hexdigit() => {}
                _ => return None,
            }
            i += 1;
        }
        let addr_len = close_bracket.filter(|&n| (2..=39).contains(&n) && ipv6_struct_valid(colon_mask, n))?;
        (addr_len + 2, HostKind::Ipv6)
    } else {
        if ps[auth_start] == b'.' {
            return None;
        }
        let max_end = len.min(auth_start + 255);
        let (mut i, mut prev_dot, mut last_ls) = (auth_start, false, auth_start);
        while i < max_end {
            let b = ps[i];
            if b == b'.' {
                if prev_dot || i - last_ls > 63 {
                    return None;
                }
                (prev_dot, last_ls) = (true, i + 1);
            } else if (b | 0x20).wrapping_sub(b'a') <= 25 || b.wrapping_sub(b'0') <= 9 || b == b'-' {
                prev_dot = false;
            } else {
                break;
            }
            i += 1;
        }
        let hlen = i - auth_start;
        if hlen == 0 || prev_dot || i - last_ls > 63 || ps[last_ls].is_ascii_digit() {
            return None;
        }
        if hlen == 255 && i < len && (ps[i].is_ascii_alphanumeric() || matches!(ps[i], b'-' | b'.')) {
            return None;
        }
        (hlen, HostKind::RegName)
    };
    let (port, a_end) = parse_abs_port_after_host(ps, auth_start + host_len)?;
    let pq = match ps.get(a_end).copied() {
        None => None,
        Some(b'/' | b'?') => Some(crate::simd::scan_uri_pq_fast(&ps[a_end..], base_off + a_end as u32)?),
        _ => return None,
    };
    Some(build_abs_target(base_off, scheme_len, auth_start, host_len, port, kind, pq))
}
